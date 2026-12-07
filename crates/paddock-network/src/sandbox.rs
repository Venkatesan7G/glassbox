//! What `glassbox-dns` takes away from itself before it reads anything
//! (phase 2 design §1.1, L10, PLG-6).
//!
//! The module can only start it as its own user, so being a separate process
//! without capabilities is not enough by itself: a process of the module's user
//! could end the module and connect to the core in its place. Therefore it also
//! gives up every capability, may create no file access at all (Landlock) and
//! no socket but an Internet one, and may not signal or trace another process
//! (seccomp). All of it only restricts this process and changes nothing of the
//! machine (SEC-5). Any step that fails ends the process (FAIL-2).

use std::io;

use paddock_isolation_ns::{landlock, FsRules};

/// Everything above, for the calling process. Call before any thread starts.
pub fn confine_resolver() -> Result<(), String> {
    drop_capabilities()?;
    restrict_calls()
}

fn last(what: &str) -> String {
    format!("{what}: {}", io::Error::last_os_error())
}

/// Gives up every capability and checks that none is left.
fn drop_capabilities() -> Result<(), String> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    /// `_LINUX_CAPABILITY_VERSION_3`
    const VERSION: u32 = 0x2008_0522;
    let header = Header {
        version: VERSION,
        pid: 0,
    };
    let none = [Data {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: the structures have the kernel's layout and live over the calls.
    unsafe {
        if libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ) != 0
        {
            return Err(last("the ambient capabilities could not be cleared"));
        }
        if libc::syscall(libc::SYS_capset, &header, none.as_ptr()) != 0 {
            return Err(last("the capabilities could not be given up"));
        }
    }
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("the process's rights cannot be read: {e}"))?;
    check_no_rights(&status)
}

fn check_no_rights(status: &str) -> Result<(), String> {
    let mut seen = 0;
    for line in status.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "Uid" => {
                seen += 1;
                if value.split_whitespace().any(|u| u == "0") {
                    return Err("the name server never runs as root".into());
                }
            }
            "CapEff" | "CapPrm" | "CapAmb" | "CapInh" => {
                seen += 1;
                if value.bytes().any(|b| b != b'0') {
                    return Err(format!("a capability is left in {key} ({value})"));
                }
            }
            _ => {}
        }
    }
    if seen != 5 {
        return Err("the process's rights cannot be read".into());
    }
    Ok(())
}

/// No new privileges, no file access, and the system call filter, for the
/// calling thread and every thread it starts.
fn restrict_calls() -> Result<(), String> {
    // SAFETY: prctl with plain arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(last("no_new_privs could not be set"));
    }
    let abi = landlock::abi()
        .map_err(|e| format!("Landlock cannot be asked for: {e}"))?
        .ok_or("this kernel has no Landlock")?;
    let nothing = FsRules {
        list: Vec::new(),
        read: Vec::new(),
        devices: Vec::new(),
        write: Vec::new(),
    };
    landlock::restrict(&nothing, abi)
        .map_err(|e| format!("file access could not be taken away: {e}"))?;
    // SAFETY: getpid cannot fail.
    let pid = unsafe { libc::getpid() };
    let program = filter(pid as u32)?;
    let prog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: `prog` points at `program`, which lives over the call.
    let installed = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0u32,
            &prog,
        )
    };
    if installed != 0 {
        return Err(last("the system call filter could not be set"));
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
const ARCH: Option<u32> = Some(0xc000_003e);
#[cfg(target_arch = "aarch64")]
const ARCH: Option<u32> = Some(0xc000_00b7);
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const ARCH: Option<u32> = None;

/// Calls the name server never needs and that reach outside of it.
const REFUSED: &[libc::c_long] = &[
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_kill,
    libc::SYS_tkill,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_tgsigqueueinfo,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_send_signal,
    libc::SYS_pidfd_getfd,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_socketpair,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
];

/// Offsets in `struct seccomp_data` (little endian).
const NR: u32 = 0;
const ARCH_AT: u32 = 4;
const ARG0: u32 = 16;

fn op(code: u32, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}

fn filter(pid: u32) -> Result<Vec<libc::sock_filter>, String> {
    let arch = ARCH.ok_or("there is no system call filter for this processor")?;
    let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
    let ret = libc::BPF_RET | libc::BPF_K;
    let refuse = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let mut p = vec![
        op(load, ARCH_AT),
        jump(equal, arch, 1, 0),
        op(ret, libc::SECCOMP_RET_KILL_PROCESS),
        op(load, NR),
    ];
    if cfg!(target_arch = "x86_64") {
        // the x32 calls of the same processor have numbers of their own
        let at_least = libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K;
        p.push(jump(at_least, 0x4000_0000, 0, 1));
        p.push(op(ret, libc::SECCOMP_RET_KILL_PROCESS));
    }
    for &nr in REFUSED {
        p.push(jump(equal, nr as u32, 0, 1));
        p.push(op(ret, refuse));
    }
    // sockets: of the Internet only, so never one to the core's socket
    p.push(jump(equal, libc::SYS_socket as u32, 0, 5));
    p.push(op(load, ARG0));
    p.push(jump(equal, libc::AF_INET as u32, 2, 0));
    p.push(jump(equal, libc::AF_INET6 as u32, 1, 0));
    p.push(op(ret, refuse));
    p.push(op(ret, libc::SECCOMP_RET_ALLOW));
    // a signal to itself only (how a program ends itself)
    p.push(jump(equal, libc::SYS_tgkill as u32, 0, 4));
    p.push(op(load, ARG0));
    p.push(jump(equal, pid, 0, 1));
    p.push(op(ret, libc::SECCOMP_RET_ALLOW));
    p.push(op(ret, refuse));
    // limits of itself only
    p.push(jump(equal, libc::SYS_prlimit64 as u32, 0, 4));
    p.push(op(load, ARG0));
    p.push(jump(equal, 0, 0, 1));
    p.push(op(ret, libc::SECCOMP_RET_ALLOW));
    p.push(op(ret, refuse));
    p.push(op(ret, libc::SECCOMP_RET_ALLOW));
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn a_confined_thread_reaches_nothing_but_the_internet() {
        // The restrictions hold for the thread that set them: the rest of the
        // test process is unaffected.
        std::thread::spawn(|| {
            // controls: all of this works before
            assert!(UnixDatagram::unbound().is_ok());
            assert!(std::fs::read_to_string("/proc/self/status").is_ok());
            // SAFETY: signal 0 only asks whether signalling is possible.
            assert_eq!(unsafe { libc::kill(libc::getpid(), 0) }, 0);

            restrict_calls().unwrap();

            let denied = |e: io::Error| e.kind() == io::ErrorKind::PermissionDenied;
            assert!(denied(UnixDatagram::unbound().unwrap_err()), "AF_UNIX");
            assert!(
                denied(std::fs::read_to_string("/proc/self/status").unwrap_err()),
                "files"
            );
            assert!(
                denied(std::fs::File::create("/tmp/glassbox-dns-test").unwrap_err()),
                "new files"
            );
            // SAFETY: as above.
            assert_eq!(unsafe { libc::kill(libc::getppid(), 0) }, -1, "signals");
            assert!(denied(io::Error::last_os_error()));
            assert!(std::process::Command::new("/bin/true").status().is_err());
            // what it needs stays
            // a thread, which reporting a poisoned lock starts (A5)
            std::thread::Builder::new()
                .spawn(|| {})
                .unwrap()
                .join()
                .unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_left_capability_or_root_is_refused() {
        let good = "Uid:\t5\t5\t5\t5\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
                    CapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n";
        assert!(check_no_rights(good).is_ok());
        for (from, to) in [
            ("CapEff:\t0000000000000000", "CapEff:\t0000000000001000"),
            ("CapAmb:\t0000000000000000", "CapAmb:\t0000000000001000"),
            ("Uid:\t5\t5", "Uid:\t5\t0"),
        ] {
            assert!(check_no_rights(&good.replace(from, to)).is_err(), "{to}");
        }
        assert!(check_no_rights("Name:\tx\n").is_err());
    }
}
