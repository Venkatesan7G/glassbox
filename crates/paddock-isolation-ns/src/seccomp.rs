//! The default system call filter (SEC-3, SEC-4).
//!
//! Denied calls are not answered by the kernel directly: they are reported to
//! the supervisor through a seccomp notification descriptor, which records an
//! event (TRN-1) and answers "operation not permitted". If the supervisor
//! goes away the kernel answers "not implemented", so the filter stays closed
//! (FAIL-2).
//!
//! File and network calls ([`OBSERVED`]) are reported on the same descriptor
//! only so that refusals made by the kernel can be explained (TRN-1, see
//! [`crate::observe`]). The supervisor lets exactly these calls continue,
//! chosen by the call number the kernel reports, never by anything read from
//! the box's memory: the kernel then applies every protection as if the
//! filter had allowed the call. Every other notified call is denied.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use libc::sock_filter;

use crate::sys::{cvt, cvt_long};

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

const LOAD_WORD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const JUMP_EQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const JUMP_GE: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
const JUMP_SET: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
const RETURN: u16 = 0x06; // BPF_RET | BPF_K

pub const RET_ALLOW: u32 = 0x7fff_0000;
pub const RET_ERRNO: u32 = 0x0005_0000;
pub const RET_NOTIFY: u32 = 0x7fc0_0000;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0: u32 = 16;
const OFFSET_ARG1: u32 = 24;
/// Low and high half of the fifth argument (`sendto`'s address).
const OFFSET_ARG4: u32 = 48;
const OFFSET_ARG4_HIGH: u32 = 52;

#[cfg(target_arch = "x86_64")]
const X32_BIT: u32 = 0x4000_0000;

/// `clone`/`unshare` flags that create namespaces.
const NAMESPACE_FLAGS: u32 = 0x7e02_0000; // NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET

const AF_ALG: u32 = 38;
const AF_VSOCK: u32 = 40;
const AF_PACKET: u32 = 17;
/// Socket families allowed by the stricter profile: Unix, IPv4, IPv6, netlink.
const STRICT_FAMILIES: [u32; 4] = [1, 2, 10, 16];

const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541c;

/// Calls denied in every box.
const DENIED: &[(i64, &str)] = &[
    // SEC-4
    (libc::SYS_io_uring_setup, "io_uring_setup"),
    (libc::SYS_io_uring_enter, "io_uring_enter"),
    (libc::SYS_io_uring_register, "io_uring_register"),
    (libc::SYS_bpf, "bpf"),
    (libc::SYS_userfaultfd, "userfaultfd"),
    (libc::SYS_keyctl, "keyctl"),
    (libc::SYS_perf_event_open, "perf_event_open"),
    (libc::SYS_mount, "mount"),
    (libc::SYS_ptrace, "ptrace"),
    // Same powers as the calls above.
    (libc::SYS_add_key, "add_key"),
    (libc::SYS_request_key, "request_key"),
    (libc::SYS_process_vm_readv, "process_vm_readv"),
    (libc::SYS_process_vm_writev, "process_vm_writev"),
    (438, "pidfd_getfd"),
    (libc::SYS_umount2, "umount2"),
    (libc::SYS_pivot_root, "pivot_root"),
    (428, "open_tree"),
    (429, "move_mount"),
    (430, "fsopen"),
    (431, "fsconfig"),
    (432, "fsmount"),
    (433, "fspick"),
    (442, "mount_setattr"),
    // Administration of the machine.
    (libc::SYS_setns, "setns"),
    (libc::SYS_kexec_load, "kexec_load"),
    (libc::SYS_init_module, "init_module"),
    (libc::SYS_finit_module, "finit_module"),
    (libc::SYS_delete_module, "delete_module"),
    (libc::SYS_reboot, "reboot"),
    (libc::SYS_swapon, "swapon"),
    (libc::SYS_swapoff, "swapoff"),
    (libc::SYS_acct, "acct"),
    (libc::SYS_quotactl, "quotactl"),
    (libc::SYS_syslog, "syslog"),
    (libc::SYS_open_by_handle_at, "open_by_handle_at"),
    (libc::SYS_settimeofday, "settimeofday"),
    (libc::SYS_clock_settime, "clock_settime"),
];

/// Allowed calls that the supervisor watches (TRN-1): it lets them continue
/// unchanged and later explains the ones the kernel refused. `sendto` is
/// watched only when it carries an address.
#[cfg(target_arch = "x86_64")]
pub const OBSERVED: &[i64] = &[
    libc::SYS_open,
    libc::SYS_openat,
    437, // openat2
    libc::SYS_creat,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_mkdir,
    libc::SYS_mkdirat,
    libc::SYS_mknod,
    libc::SYS_mknodat,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_rmdir,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_link,
    libc::SYS_linkat,
    libc::SYS_symlink,
    libc::SYS_symlinkat,
    libc::SYS_truncate,
    libc::SYS_chmod,
    libc::SYS_fchmodat,
    libc::SYS_chown,
    libc::SYS_lchown,
    libc::SYS_fchownat,
    libc::SYS_connect,
    libc::SYS_sendto,
];
#[cfg(target_arch = "aarch64")]
pub const OBSERVED: &[i64] = &[
    libc::SYS_openat,
    437, // openat2
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_mkdirat,
    libc::SYS_mknodat,
    libc::SYS_unlinkat,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_linkat,
    libc::SYS_symlinkat,
    libc::SYS_truncate,
    libc::SYS_fchmodat,
    libc::SYS_fchownat,
    libc::SYS_connect,
    libc::SYS_sendto,
];

/// Whether the filter reports this call only to have it watched. Decided on
/// the processor type and call number the kernel reports, which the box
/// cannot change after the filter ran.
pub fn observed(nr: i32, arch: u32) -> bool {
    arch == AUDIT_ARCH && OBSERVED.contains(&i64::from(nr))
}

/// Additionally denied by the stricter profile.
const DENIED_STRICT: &[(i64, &str)] = &[
    (libc::SYS_kcmp, "kcmp"),
    (libc::SYS_name_to_handle_at, "name_to_handle_at"),
    (libc::SYS_mbind, "mbind"),
    (libc::SYS_migrate_pages, "migrate_pages"),
    (libc::SYS_move_pages, "move_pages"),
    (440, "process_madvise"),
    (447, "memfd_secret"),
];

fn insn(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

/// Builds the filter program.
pub fn program(strict: bool) -> Vec<sock_filter> {
    // Calls made through another architecture's table are reported and denied.
    let mut p = vec![
        insn(LOAD_WORD, OFFSET_ARCH, 0, 0),
        insn(JUMP_EQ, AUDIT_ARCH, 1, 0),
        insn(RETURN, RET_NOTIFY, 0, 0),
        insn(LOAD_WORD, OFFSET_NR, 0, 0),
    ];
    #[cfg(target_arch = "x86_64")]
    {
        p.push(insn(JUMP_GE, X32_BIT, 0, 1));
        p.push(insn(RETURN, RET_NOTIFY, 0, 0));
    }

    let extra: &[(i64, &str)] = if strict { DENIED_STRICT } else { &[] };
    for (nr, _) in DENIED.iter().chain(extra) {
        p.push(insn(JUMP_EQ, *nr as u32, 0, 1));
        p.push(insn(RETURN, RET_NOTIFY, 0, 0));
    }

    // clone3 passes its flags in memory, which a filter cannot read. Report it
    // as unavailable so that programs fall back to clone.
    p.push(insn(JUMP_EQ, libc::SYS_clone3 as u32, 0, 1));
    p.push(insn(RETURN, RET_ERRNO | libc::ENOSYS as u32, 0, 0));

    // New namespaces are not allowed inside a box.
    for nr in [libc::SYS_clone, libc::SYS_unshare] {
        p.push(insn(JUMP_EQ, nr as u32, 0, 4));
        p.push(insn(LOAD_WORD, OFFSET_ARG0, 0, 0));
        p.push(insn(JUMP_SET, NAMESPACE_FLAGS, 0, 1));
        p.push(insn(RETURN, RET_NOTIFY, 0, 0));
        p.push(insn(RETURN, RET_ALLOW, 0, 0));
    }

    // Terminal input injection.
    p.push(insn(JUMP_EQ, libc::SYS_ioctl as u32, 0, 5));
    p.push(insn(LOAD_WORD, OFFSET_ARG1, 0, 0));
    p.push(insn(JUMP_EQ, TIOCSTI, 1, 0));
    p.push(insn(JUMP_EQ, TIOCLINUX, 0, 1));
    p.push(insn(RETURN, RET_NOTIFY, 0, 0));
    p.push(insn(RETURN, RET_ALLOW, 0, 0));

    // Socket families. AF_VSOCK is not confined by network namespaces.
    if strict {
        let n = STRICT_FAMILIES.len() as u8;
        p.push(insn(JUMP_EQ, libc::SYS_socket as u32, 0, n + 3));
        p.push(insn(LOAD_WORD, OFFSET_ARG0, 0, 0));
        for (i, family) in STRICT_FAMILIES.iter().enumerate() {
            // A match jumps over the remaining tests and the deny.
            p.push(insn(JUMP_EQ, *family, n - i as u8, 0));
        }
        p.push(insn(RETURN, RET_NOTIFY, 0, 0));
        p.push(insn(RETURN, RET_ALLOW, 0, 0));
    } else {
        p.push(insn(JUMP_EQ, libc::SYS_socket as u32, 0, 6));
        p.push(insn(LOAD_WORD, OFFSET_ARG0, 0, 0));
        p.push(insn(JUMP_EQ, AF_VSOCK, 2, 0));
        p.push(insn(JUMP_EQ, AF_ALG, 1, 0));
        p.push(insn(JUMP_EQ, AF_PACKET, 0, 1));
        p.push(insn(RETURN, RET_NOTIFY, 0, 0));
        p.push(insn(RETURN, RET_ALLOW, 0, 0));
    }

    // Watched calls (TRN-1). `sendto` without an address is the common way
    // to write to a connected socket and is not watched.
    p.push(insn(JUMP_EQ, libc::SYS_sendto as u32, 0, 6));
    p.push(insn(LOAD_WORD, OFFSET_ARG4, 0, 0));
    p.push(insn(JUMP_EQ, 0, 0, 2));
    p.push(insn(LOAD_WORD, OFFSET_ARG4_HIGH, 0, 0));
    p.push(insn(JUMP_EQ, 0, 1, 0));
    p.push(insn(RETURN, RET_NOTIFY, 0, 0));
    p.push(insn(RETURN, RET_ALLOW, 0, 0));
    for nr in OBSERVED.iter().filter(|nr| **nr != libc::SYS_sendto) {
        p.push(insn(JUMP_EQ, *nr as u32, 0, 1));
        p.push(insn(RETURN, RET_NOTIFY, 0, 0));
    }

    p.push(insn(RETURN, RET_ALLOW, 0, 0));
    p
}

/// Installs the filter on the calling thread and returns the descriptor on
/// which denied calls are reported. Requires `no_new_privs`.
pub fn install(strict: bool) -> io::Result<OwnedFd> {
    const SET_MODE_FILTER: libc::c_ulong = 1;
    const FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;
    let mut filter = program(strict);
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `prog` and the filter it points to live across the call.
    let fd = cvt_long(unsafe {
        libc::syscall(libc::SYS_seccomp, SET_MODE_FILTER, FLAG_NEW_LISTENER, &prog)
    })?;
    // SAFETY: the call returned a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// The name of a denied system call.
pub fn syscall_name(nr: i32, arch: u32, args: &[u64; 6]) -> String {
    if arch != AUDIT_ARCH {
        return "a call for a different processor type".to_string();
    }
    let nr = i64::from(nr);
    if let Some((_, name)) = DENIED.iter().chain(DENIED_STRICT).find(|(n, _)| *n == nr) {
        return name.to_string();
    }
    if nr == libc::SYS_clone || nr == libc::SYS_unshare {
        return "creating a new namespace".to_string();
    }
    if nr == libc::SYS_socket {
        return match args[0] as u32 {
            AF_VSOCK => "socket(AF_VSOCK)".to_string(),
            AF_ALG => "socket(AF_ALG)".to_string(),
            AF_PACKET => "socket(AF_PACKET)".to_string(),
            family => format!("socket(family {family})"),
        };
    }
    if nr == libc::SYS_ioctl {
        return "terminal input injection".to_string();
    }
    format!("system call number {nr}")
}

#[repr(C)]
#[derive(Default)]
struct Notification {
    id: u64,
    pid: u32,
    flags: u32,
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
struct Answer {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

/// One denied call.
#[derive(Debug, Clone, PartialEq)]
pub struct Denied {
    /// Process id as seen outside the box.
    pub pid: u32,
    pub call: String,
}

/// A call waiting for the supervisor's answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Waiting {
    pub id: u64,
    /// Thread id as seen outside the box.
    pub pid: u32,
    pub nr: i32,
    pub arch: u32,
    pub args: [u64; 6],
}

const IOCTL_RECEIVE: u64 = 0xc050_2100;
const IOCTL_ANSWER: u64 = 0xc018_2101;
const IOCTL_ID_VALID: u64 = 0x4008_2102;
const FLAG_CONTINUE: u32 = 1;

/// Reads one reported call. Call only when the descriptor is readable.
/// `Ok(None)` when the calling process vanished before it could be read.
pub fn receive(listener: &OwnedFd) -> io::Result<Option<Waiting>> {
    let mut request = Notification::default();
    // SAFETY: the struct matches the kernel's `seccomp_notif` and is zeroed.
    let received =
        cvt(unsafe { libc::ioctl(listener.as_raw_fd(), IOCTL_RECEIVE as _, &mut request) });
    match received {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
        Ok(_) => Ok(Some(Waiting {
            id: request.id,
            pid: request.pid,
            nr: request.nr,
            arch: request.arch,
            args: request.args,
        })),
    }
}

/// Whether the call is still waiting, so that what was read about its
/// process (memory, folders) belongs to that call and not to a process that
/// reused the id.
pub fn still_waiting(listener: &OwnedFd, id: u64) -> io::Result<bool> {
    let mut id = id;
    // SAFETY: the kernel reads one u64.
    match cvt(unsafe { libc::ioctl(listener.as_raw_fd(), IOCTL_ID_VALID as _, &mut id) }) {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

fn send(listener: &OwnedFd, mut answer: Answer) -> io::Result<()> {
    // SAFETY: matches `seccomp_notif_resp`.
    let sent = cvt(unsafe { libc::ioctl(listener.as_raw_fd(), IOCTL_ANSWER as _, &mut answer) });
    match sent {
        // The process went away meanwhile.
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Ok(()),
    }
}

/// Answers "operation not permitted".
pub fn deny(listener: &OwnedFd, call: &Waiting) -> io::Result<()> {
    send(
        listener,
        Answer {
            id: call.id,
            val: 0,
            error: -libc::EPERM,
            flags: 0,
        },
    )
}

/// Lets a watched call continue. Refuses (by denying) any call that the
/// filter does not report only for watching, so a mistake here can never
/// allow a denied call (FAIL-2).
pub fn continue_watched(listener: &OwnedFd, call: &Waiting) -> io::Result<()> {
    if !observed(call.nr, call.arch) {
        return deny(listener, call);
    }
    send(
        listener,
        Answer {
            id: call.id,
            val: 0,
            error: 0,
            flags: FLAG_CONTINUE,
        },
    )
}

/// Reads one denied call and answers it with "operation not permitted".
/// Call only when the descriptor is readable. `Ok(None)` when the calling
/// process vanished before it could be answered, or the call was a watched
/// one (which is let through unchanged).
pub fn handle_one(listener: &OwnedFd) -> io::Result<Option<Denied>> {
    let Some(call) = receive(listener)? else {
        return Ok(None);
    };
    if observed(call.nr, call.arch) {
        continue_watched(listener, &call)?;
        return Ok(None);
    }
    deny(listener, &call)?;
    Ok(Some(Denied {
        pid: call.pid,
        call: syscall_name(call.nr, call.arch, &call.args),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the filter the way the kernel would.
    fn run(program: &[sock_filter], arch: u32, nr: i64, args: [u64; 6]) -> u32 {
        let load = |offset: u32| -> u32 {
            match offset {
                OFFSET_NR => nr as u32,
                OFFSET_ARCH => arch,
                o => {
                    assert!(o >= OFFSET_ARG0 && (o - OFFSET_ARG0).is_multiple_of(4));
                    let arg = args[((o - OFFSET_ARG0) / 8) as usize];
                    if (o - OFFSET_ARG0).is_multiple_of(8) {
                        arg as u32
                    } else {
                        (arg >> 32) as u32
                    }
                }
            }
        };
        let mut a = 0u32;
        let mut pc = 0usize;
        loop {
            let i = program[pc];
            pc += 1;
            let taken = match i.code {
                LOAD_WORD => {
                    a = load(i.k);
                    continue;
                }
                RETURN => return i.k,
                JUMP_EQ => a == i.k,
                JUMP_GE => a >= i.k,
                JUMP_SET => a & i.k != 0,
                other => panic!("unknown instruction {other:#x}"),
            };
            pc += usize::from(if taken { i.jt } else { i.jf });
        }
    }

    fn check(strict: bool, nr: i64, arg0: u64) -> u32 {
        run(&program(strict), AUDIT_ARCH, nr, [arg0, 0, 0, 0, 0, 0])
    }

    #[test]
    fn sec4_calls_are_denied_in_both_profiles() {
        for nr in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_bpf,
            libc::SYS_userfaultfd,
            libc::SYS_keyctl,
            libc::SYS_perf_event_open,
            libc::SYS_mount,
            libc::SYS_ptrace,
        ] {
            for strict in [false, true] {
                assert_eq!(check(strict, nr, 0), RET_NOTIFY, "{nr}");
            }
        }
    }

    #[test]
    fn ordinary_calls_are_allowed() {
        for strict in [false, true] {
            for nr in [
                libc::SYS_read,
                libc::SYS_write,
                libc::SYS_close,
                libc::SYS_getpid,
                libc::SYS_mmap,
            ] {
                assert_eq!(check(strict, nr, 0), RET_ALLOW);
            }
        }
    }

    #[test]
    fn namespaces_cannot_be_created_but_threads_can() {
        let thread = (libc::CLONE_VM | libc::CLONE_THREAD | libc::CLONE_SIGHAND) as u64;
        for strict in [false, true] {
            assert_eq!(check(strict, libc::SYS_clone, thread), RET_ALLOW);
            assert_eq!(
                check(strict, libc::SYS_clone, libc::SIGCHLD as u64),
                RET_ALLOW
            );
            for flag in [
                libc::CLONE_NEWUSER,
                libc::CLONE_NEWNS,
                libc::CLONE_NEWNET,
                libc::CLONE_NEWPID,
                libc::CLONE_NEWUTS,
                libc::CLONE_NEWIPC,
                libc::CLONE_NEWCGROUP,
            ] {
                assert_eq!(check(strict, libc::SYS_clone, flag as u64), RET_NOTIFY);
                assert_eq!(check(strict, libc::SYS_unshare, flag as u64), RET_NOTIFY);
            }
            assert_eq!(
                check(strict, libc::SYS_clone3, 0),
                RET_ERRNO | libc::ENOSYS as u32
            );
        }
    }

    #[test]
    fn socket_families() {
        for family in [AF_VSOCK, AF_ALG, AF_PACKET] {
            assert_eq!(check(false, libc::SYS_socket, family.into()), RET_NOTIFY);
            assert_eq!(check(true, libc::SYS_socket, family.into()), RET_NOTIFY);
        }
        for family in STRICT_FAMILIES {
            assert_eq!(check(false, libc::SYS_socket, family.into()), RET_ALLOW);
            assert_eq!(check(true, libc::SYS_socket, family.into()), RET_ALLOW);
        }
        // Bluetooth: normal profile allows it, the stricter one does not.
        assert_eq!(check(false, libc::SYS_socket, 31), RET_ALLOW);
        assert_eq!(check(true, libc::SYS_socket, 31), RET_NOTIFY);
    }

    #[test]
    fn watched_calls_are_reported_and_never_overlap_denied_ones() {
        for strict in [false, true] {
            for nr in OBSERVED.iter().filter(|nr| **nr != libc::SYS_sendto) {
                assert_eq!(check(strict, *nr, 0), RET_NOTIFY, "{nr}");
                assert!(observed(*nr as i32, AUDIT_ARCH));
            }
            let p = program(strict);
            let sendto =
                |address: u64| run(&p, AUDIT_ARCH, libc::SYS_sendto, [3, 0, 0, 0, address, 16]);
            assert_eq!(sendto(0), RET_ALLOW, "send on a connected socket");
            assert_eq!(sendto(0x7fff_0000_1000), RET_NOTIFY);
            assert_eq!(sendto(0x1_0000_0000), RET_NOTIFY, "high half only");
        }
        for (nr, name) in DENIED.iter().chain(DENIED_STRICT) {
            assert!(!observed(*nr as i32, AUDIT_ARCH), "{name} must stay denied");
        }
        for nr in [
            libc::SYS_clone,
            libc::SYS_unshare,
            libc::SYS_socket,
            libc::SYS_ioctl,
            libc::SYS_clone3,
        ] {
            assert!(!observed(nr as i32, AUDIT_ARCH));
        }
        // Another processor type's numbers are never let through.
        assert!(!observed(libc::SYS_openat as i32, 0x4000_0003));
        #[cfg(target_arch = "x86_64")]
        assert!(!observed(
            (i64::from(X32_BIT) | libc::SYS_openat) as i32,
            AUDIT_ARCH
        ));
    }

    #[test]
    fn terminal_injection_and_foreign_architectures_are_denied() {
        for strict in [false, true] {
            let p = program(strict);
            for request in [TIOCSTI, TIOCLINUX] {
                let args = [0, u64::from(request), 0, 0, 0, 0];
                assert_eq!(run(&p, AUDIT_ARCH, libc::SYS_ioctl, args), RET_NOTIFY);
            }
            assert_eq!(run(&p, AUDIT_ARCH, libc::SYS_ioctl, [0; 6]), RET_ALLOW);
            assert_eq!(run(&p, 0x4000_0003, libc::SYS_read, [0; 6]), RET_NOTIFY);
            #[cfg(target_arch = "x86_64")]
            assert_eq!(
                run(&p, AUDIT_ARCH, i64::from(X32_BIT) | 101, [0; 6]),
                RET_NOTIFY
            );
        }
    }
}
