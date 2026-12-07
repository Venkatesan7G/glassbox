//! Checks on a network namespace before it is handed to anyone to wire
//! (phase 2 design §2 step 1, L1; threat T32).
//!
//! Wiring moves an interface into the namespace it is given and changes
//! addresses and routes there. Handed the machine's own namespace by mistake
//! or by a fault, it would change the machine's network (SEC-5). A box's
//! namespace is always new and owned by the box's own user namespace, so
//! anything else is refused.
//!
//! Two entry points, for two kinds of caller (API request N9):
//! - [`check_box_netns`]: the core and a box's monitor (root). Process 1's
//!   namespaces **must** be read and compared; if they cannot be, the
//!   namespace is refused.
//! - [`check_box_netns_without_process_1_access`]: only for a caller that
//!   may not read process 1's namespaces (the network module, without ptrace
//!   rights over process 1). Process 1 is compared when readable; every
//!   other part is the same.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

use crate::sys::cvt;

/// `NS_GET_USERNS` from `linux/nsfs.h`: `_IO(0xb7, 0x1)`.
const NS_GET_USERNS: libc::c_ulong = 0xb701;
/// `NS_GET_NSTYPE`: `_IO(0xb7, 0x3)`.
const NS_GET_NSTYPE: libc::c_ulong = 0xb703;
/// `PROC_USER_INIT_INO` from `linux/proc_ns.h`: the inode number of the
/// initial user namespace, fixed since Linux 3.8. Lets a caller that cannot
/// read process 1 still recognise the initial user namespace (N9).
const PROC_USER_INIT_INO: u64 = 0xEFFF_FFFD;

/// How process 1's namespaces are treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Process1 {
    /// Read and compared; unreadable is a refusal (the core, monitors).
    MustBeRead,
    /// Compared when readable; only "permission denied" counts as not
    /// readable, any other failure is a refusal (the network module).
    ComparedWhenReadable,
}

type Identity = (u64, u64);

fn identity(fd: BorrowedFd<'_>) -> io::Result<Identity> {
    // SAFETY: fstat into a zeroed struct of the right type.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        cvt(libc::fstat(fd.as_raw_fd(), &mut st))?;
        Ok((st.st_dev, st.st_ino))
    }
}

fn identity_of(path: &str) -> io::Result<Identity> {
    let m = fs::metadata(path)?;
    Ok((m.dev(), m.ino()))
}

fn refused(why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("the network namespace handed to wiring was refused: {why}"),
    )
}

/// Refuses `netns` unless it is a network namespace that is neither ours nor
/// that of process 1, and whose owning user namespace is neither ours, nor
/// process 1's, nor the initial one. Fails closed: anything it cannot tell,
/// **including process 1's namespaces when they cannot be read**, is
/// refused. For the core and box monitors (L1).
pub fn check_box_netns(netns: BorrowedFd<'_>) -> io::Result<()> {
    check(netns, Process1::MustBeRead, &identity_of)
}

/// The same check for a caller that may not read process 1's namespaces
/// (`/proc/1/ns/*` gives `EACCES` without ptrace rights over process 1):
/// the network module (API request N9). Process 1 is compared when it can be
/// read. Everything else still holds: an nsfs network namespace, not the
/// caller's own, owned by a user namespace that is neither the caller's own
/// nor the initial one, so the machine's namespaces stay refused.
///
/// The core never calls this: it can read process 1 and must
/// ([`check_box_netns`]).
pub fn check_box_netns_without_process_1_access(netns: BorrowedFd<'_>) -> io::Result<()> {
    check(netns, Process1::ComparedWhenReadable, &identity_of)
}

/// Process 1's namespace at `path`, or `None` when it may not be read and
/// `process1` allows that.
fn process_1(
    process1: Process1,
    path: &str,
    look: &dyn Fn(&str) -> io::Result<Identity>,
) -> io::Result<Option<Identity>> {
    match look(path) {
        Ok(id) => Ok(Some(id)),
        Err(e)
            if process1 == Process1::ComparedWhenReadable
                && e.kind() == io::ErrorKind::PermissionDenied =>
        {
            Ok(None)
        }
        Err(e) => Err(refused(&format!(
            "process 1's namespace {path} cannot be read to compare: {e}"
        ))),
    }
}

fn check(
    netns: BorrowedFd<'_>,
    process1: Process1,
    look: &dyn Fn(&str) -> io::Result<Identity>,
) -> io::Result<()> {
    let ns = identity(netns)?;
    let ours = look("/proc/self/ns/net")?;
    let first = process_1(process1, "/proc/1/ns/net", look)?;
    // An fd of another kind (a file, another namespace type) has no
    // NS_GET_USERNS of a network namespace; check the type first.
    // SAFETY: NS_GET_NSTYPE takes no argument and returns a CLONE_* flag.
    let kind = unsafe { libc::ioctl(netns.as_raw_fd(), NS_GET_NSTYPE as _) };
    if kind != libc::CLONE_NEWNET {
        return Err(refused("it is not a network namespace"));
    }
    if ns == ours {
        return Err(refused(
            "it is the network namespace of the machine (this process's)",
        ));
    }
    if first == Some(ns) {
        return Err(refused(
            "it is the network namespace of the machine (process 1's)",
        ));
    }
    // SAFETY: NS_GET_USERNS returns a new descriptor or -1.
    let owner = unsafe { libc::ioctl(netns.as_raw_fd(), NS_GET_USERNS as _) };
    let owner = cvt(owner).map_err(|e| refused(&format!("its owner cannot be found: {e}")))?;
    // SAFETY: a fresh descriptor we own from here on.
    let owner = unsafe { OwnedFd::from_raw_fd(owner) };
    let user = identity(std::os::fd::AsFd::as_fd(&owner))?;
    let our_user = look("/proc/self/ns/user")?;
    let first_user = process_1(process1, "/proc/1/ns/user", look)?;
    // The owner came from NS_GET_USERNS, so it is an nsfs inode: its number
    // alone tells the initial user namespace.
    if user == our_user || first_user == Some(user) || user.1 == PROC_USER_INIT_INO {
        return Err(refused(
            "it belongs to the machine's user namespace, not to a box's",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn the_machines_own_namespace_is_refused() {
        let ours = fs::File::open("/proc/self/ns/net").unwrap();
        let e = check_box_netns(ours.as_fd()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        // Not a network namespace at all.
        let user = fs::File::open("/proc/self/ns/user").unwrap();
        assert!(check_box_netns(user.as_fd()).is_err());
        let file = fs::File::open("/proc/self/status").unwrap();
        assert!(check_box_netns(file.as_fd()).is_err());
        assert!(check_box_netns_without_process_1_access(ours.as_fd()).is_err());
        assert!(check_box_netns_without_process_1_access(user.as_fd()).is_err());
        assert!(check_box_netns_without_process_1_access(file.as_fd()).is_err());
    }

    /// A process in a new user and network namespace, as a box's: the
    /// network namespace is owned by a user namespace that is not ours.
    /// Needs no privilege. Killed when dropped.
    struct BoxLike {
        pid: libc::pid_t,
        net: fs::File,
    }

    impl BoxLike {
        fn new() -> BoxLike {
            let mut pipe = [0; 2];
            // SAFETY: a pipe into a two-element array.
            assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
            // SAFETY: the child only makes system calls and exits.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
            if pid == 0 {
                // SAFETY: single-threaded child; raw system calls only.
                unsafe {
                    let ok = libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) == 0;
                    let byte = if ok { b'y' } else { b'n' };
                    libc::write(pipe[1], (&byte as *const u8).cast(), 1);
                    libc::pause();
                    libc::_exit(0);
                }
            }
            let mut byte = 0u8;
            // SAFETY: reads one byte into a local.
            let n = unsafe { libc::read(pipe[0], (&mut byte as *mut u8).cast(), 1) };
            // SAFETY: both ends are ours.
            unsafe {
                libc::close(pipe[0]);
                libc::close(pipe[1]);
            }
            // Made first, so that the child is killed if anything below fails.
            let mut child = BoxLike {
                pid,
                net: fs::File::open("/proc/self/status").unwrap(),
            };
            assert!(
                n == 1 && byte == b'y',
                "a user and network namespace could not be made, so this test cannot run"
            );
            child.net = fs::File::open(format!("/proc/{pid}/ns/net")).unwrap();
            child
        }

        fn user(&self) -> Identity {
            identity_of(&format!("/proc/{}/ns/user", self.pid)).unwrap()
        }
    }

    impl Drop for BoxLike {
        fn drop(&mut self) {
            // SAFETY: our own child.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, std::ptr::null_mut(), 0);
            }
        }
    }

    fn denied() -> io::Error {
        io::Error::from_raw_os_error(libc::EACCES)
    }

    /// As the module sees it: process 1 cannot be read, the rest can.
    fn process_1_unreadable(path: &str) -> io::Result<Identity> {
        if path.starts_with("/proc/1/") {
            Err(denied())
        } else {
            identity_of(path)
        }
    }

    /// Process 1 readable and in our namespaces (whoever runs the tests).
    fn process_1_like_us(path: &str) -> io::Result<Identity> {
        identity_of(&path.replace("/proc/1/", "/proc/self/"))
    }

    #[test]
    fn a_box_namespace_passes_both_checks_when_process_1_can_be_read() {
        let b = BoxLike::new();
        assert_eq!(
            check(b.net.as_fd(), Process1::MustBeRead, &process_1_like_us)
                .map_err(|e| e.to_string()),
            Ok(())
        );
        assert_eq!(
            check(
                b.net.as_fd(),
                Process1::ComparedWhenReadable,
                &process_1_like_us
            )
            .map_err(|e| e.to_string()),
            Ok(())
        );
    }

    #[test]
    fn the_core_refuses_when_process_1_cannot_be_read() {
        // N9: the core's check is not weakened. Same box namespace as above,
        // only process 1 unreadable: refused.
        let b = BoxLike::new();
        let e = check(b.net.as_fd(), Process1::MustBeRead, &process_1_unreadable).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(e.to_string().contains("process 1"), "{e}");
        // Only /proc/1/ns/user unreadable: refused as well.
        let user_only = |p: &str| {
            if p == "/proc/1/ns/user" {
                Err(denied())
            } else {
                process_1_like_us(p)
            }
        };
        assert!(check(b.net.as_fd(), Process1::MustBeRead, &user_only).is_err());
    }

    #[test]
    fn the_module_variant_accepts_a_box_namespace_when_process_1_cannot_be_read() {
        let b = BoxLike::new();
        assert_eq!(
            check(
                b.net.as_fd(),
                Process1::ComparedWhenReadable,
                &process_1_unreadable
            )
            .map_err(|e| e.to_string()),
            Ok(())
        );
    }

    #[test]
    fn the_module_variant_still_refuses_its_own_the_initial_and_the_hosts() {
        let b = BoxLike::new();
        let ours = fs::File::open("/proc/self/ns/net").unwrap();
        let mode = Process1::ComparedWhenReadable;
        // Its own namespace.
        assert!(check(ours.as_fd(), mode, &process_1_unreadable).is_err());
        // The initial user namespace's: a caller that is itself elsewhere
        // (its own namespaces pretended to be others) is handed the machine's
        // network namespace and cannot read process 1. Refused by the owner
        // alone.
        assert_eq!(
            identity_of("/proc/self/ns/user").unwrap().1,
            PROC_USER_INIT_INO,
            "the tests must run in the initial user namespace for this part"
        );
        let elsewhere = |p: &str| match p {
            "/proc/self/ns/net" => Ok((0, 1)),
            "/proc/self/ns/user" => Ok((0, 2)),
            _ => process_1_unreadable(p),
        };
        let e = check(ours.as_fd(), mode, &elsewhere).unwrap_err();
        assert!(e.to_string().contains("user namespace"), "{e}");
        // A namespace owned by the caller's own user namespace (as one the
        // machine's root makes): the box's owner taken as the caller's.
        let theirs = b.user();
        let same_owner = |p: &str| match p {
            "/proc/self/ns/user" => Ok(theirs),
            _ => process_1_unreadable(p),
        };
        assert!(check(b.net.as_fd(), mode, &same_owner).is_err());
        // Process 1 readable after all: compared, and its namespaces refused.
        let net = identity(b.net.as_fd()).unwrap();
        let first_net = |p: &str| match p {
            "/proc/1/ns/net" => Ok(net),
            _ => process_1_like_us(p),
        };
        assert!(check(b.net.as_fd(), mode, &first_net).is_err());
        let first_user = |p: &str| match p {
            "/proc/1/ns/user" => Ok(theirs),
            _ => process_1_like_us(p),
        };
        assert!(check(b.net.as_fd(), mode, &first_user).is_err());
        // Any failure other than "permission denied" still refuses.
        let gone = |p: &str| {
            if p.starts_with("/proc/1/") {
                Err(io::Error::from_raw_os_error(libc::ENOENT))
            } else {
                identity_of(p)
            }
        };
        assert!(check(b.net.as_fd(), mode, &gone).is_err());
        // Not a network namespace.
        let user = fs::File::open("/proc/self/ns/user").unwrap();
        assert!(check(user.as_fd(), mode, &process_1_unreadable).is_err());
    }
}
