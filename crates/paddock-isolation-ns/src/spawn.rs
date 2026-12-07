//! Parent side: creates the namespaces, maps the box user, applies resource
//! limits and starts `paddock-init` inside.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::cgroup::{Cgroup, CgroupLimits};
use crate::ipc::Channel;
use crate::sys::{context, cstring, cvt, cvt_long};
use crate::{BoxConfig, NetSettings};

/// Descriptor number of the supervisor channel inside init.
pub const CHANNEL_FD: RawFd = 3;

/// Connects a box's network namespace to the outside (phase 2 design §2).
pub trait NetworkWiring {
    /// Called after the namespaces exist, the user is mapped and the box is
    /// in its resource group, and before init may continue: the app cannot
    /// have started. `netns` is the box's own network namespace, opened by
    /// the caller from its unreaped child; check it with
    /// [`crate::netns::check_box_netns`] before handing it on (L1). What it
    /// returns goes into the box's synthesized `/etc` (N3). Any error stops
    /// the start at the stage "network" (SEC-8).
    fn wire(
        &mut self,
        init_pid: libc::pid_t,
        netns: BorrowedFd<'_>,
    ) -> io::Result<Option<NetSettings>>;
}

/// The box keeps its own, empty network.
pub struct NoNetwork;

impl NetworkWiring for NoNetwork {
    fn wire(
        &mut self,
        _init_pid: libc::pid_t,
        _netns: BorrowedFd<'_>,
    ) -> io::Result<Option<NetSettings>> {
        Ok(None)
    }
}

pub struct SpawnRequest<'a> {
    /// The `paddock-init` binary.
    pub init: &'a Path,
    pub config: &'a BoxConfig,
    /// The unprivileged user and group the box's root maps to (SEC-2).
    pub uid: u32,
    pub gid: u32,
    pub cgroup: &'a Cgroup,
    pub limits: CgroupLimits,
    pub stdout: OwnedFd,
    pub stderr: OwnedFd,
}

#[derive(Debug)]
pub struct StartError {
    pub stage: &'static str,
    pub error: io::Error,
}

/// A started box.
///
/// Once its filter is in place init sends `InitMsg::SyscallListener` with the
/// filter's listener on `channel`. Whoever receives it must answer every
/// reported call promptly (`seccomp::handle_one` or `observe::handle_one`),
/// including init's own calls before the app starts: the kernel holds each
/// reported call until it is answered, so a holder that neither answers nor
/// closes the listener leaves the box waiting for ever. Closing it is safe:
/// the kernel then answers every reported call "not implemented" (FAIL-2).
pub struct Spawned {
    /// PID 1 of the box, as seen outside.
    pub pid: libc::pid_t,
    pub channel: Channel,
}

fn stage<T>(name: &'static str, result: io::Result<T>) -> Result<T, StartError> {
    result.map_err(|error| StartError { stage: name, error })
}

/// A copy of `fd` numbered 100 or higher, close-on-exec.
fn move_up(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: plain fcntl; the result is a new descriptor.
    unsafe {
        let new = cvt(libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 100))?;
        Ok(OwnedFd::from_raw_fd(new))
    }
}

fn pipe() -> io::Result<(File, File)> {
    let mut fds = [0; 2];
    // SAFETY: room for two descriptors, which are then owned by the files.
    unsafe {
        cvt(libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC))?;
        Ok((File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])))
    }
}

/// Starts the box. Must be called from a single-threaded process.
///
/// On success init has been started and has its configuration; it reports
/// further progress on the channel. On failure nothing of the box remains.
pub fn spawn(
    request: SpawnRequest<'_>,
    network: &mut dyn NetworkWiring,
) -> Result<Spawned, StartError> {
    if request.uid == 0 || request.gid == 0 {
        return Err(StartError {
            stage: "user namespace",
            error: io::Error::new(
                io::ErrorKind::InvalidInput,
                "the box user must not be the machine's root user",
            ),
        });
    }
    // A group left half configured is removed like any other failure.
    let result = stage("resource limits", request.cgroup.create(&request.limits))
        .and_then(|()| spawn_in(&request, network));
    if let Err(first) = result {
        return match request.cgroup.kill_and_remove() {
            Ok(()) => Err(first),
            Err(cleanup) => Err(StartError {
                stage: first.stage,
                error: io::Error::new(
                    first.error.kind(),
                    format!("{}; cleanup also failed: {cleanup}", first.error),
                ),
            }),
        };
    }
    result
}

fn spawn_in(
    request: &SpawnRequest<'_>,
    network: &mut dyn NetworkWiring,
) -> Result<Spawned, StartError> {
    const PREPARE: &str = "prepare";
    let init = stage(
        PREPARE,
        context(
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH)
                .open(request.init),
            || format!("open {}", request.init.display()),
        ),
    )?;
    let null = stage(PREPARE, fs::OpenOptions::new().read(true).open("/dev/null"))?;
    let (ours, theirs) = stage(PREPARE, Channel::pair())?;
    let (go_read, mut go_write) = stage(PREPARE, pipe())?;
    let (mut failed_read, failed_write) = stage(PREPARE, pipe())?;

    // Everything the child needs is prepared now: after clone it only makes
    // system calls.
    let init_fd = stage(PREPARE, move_up(init.as_raw_fd()))?;
    let null_fd = stage(PREPARE, move_up(null.as_raw_fd()))?;
    let out_fd = stage(PREPARE, move_up(request.stdout.as_raw_fd()))?;
    let err_fd = stage(PREPARE, move_up(request.stderr.as_raw_fd()))?;
    let channel_fd = stage(PREPARE, move_up(theirs.raw()))?;
    let go_fd = stage(PREPARE, move_up(go_read.as_raw_fd()))?;
    let failed_fd = stage(PREPARE, move_up(failed_write.as_raw_fd()))?;
    drop((theirs, go_read, failed_write));
    let name = stage(PREPARE, cstring("paddock-init"))?;
    let empty = stage(PREPARE, cstring(""))?;
    let argv = [name.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null::<libc::c_char>()];

    let flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::SIGCHLD;
    // SAFETY: with a null stack, clone behaves like fork. The child below
    // makes only raw system calls on prepared data and ends in exec or _exit.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone,
            flags as libc::c_ulong,
            0usize,
            0usize,
            0usize,
            0usize,
        )
    };
    if pid == 0 {
        // SAFETY: see above.
        unsafe {
            // Only the parent may hold the writing end, so that its death is
            // seen as end of file.
            libc::close(go_write.as_raw_fd());
            let fail = |step: u8| -> ! {
                let errno = *libc::__errno_location();
                let mut report = [step, 0, 0, 0, 0];
                report[1..].copy_from_slice(&errno.to_le_bytes());
                libc::write(failed_fd.as_raw_fd(), report.as_ptr().cast(), report.len());
                libc::_exit(127)
            };
            let mut byte = 0u8;
            if libc::read(go_fd.as_raw_fd(), (&mut byte as *mut u8).cast(), 1) != 1 {
                libc::_exit(126); // the parent gave up
            }
            if libc::syscall(libc::SYS_setgroups, 0usize, 0usize) != 0 {
                fail(1);
            }
            if libc::syscall(libc::SYS_setresgid, 0, 0, 0) != 0 {
                fail(2);
            }
            if libc::syscall(libc::SYS_setresuid, 0, 0, 0) != 0 {
                fail(3);
            }
            for (from, to) in [
                (null_fd.as_raw_fd(), 0),
                (out_fd.as_raw_fd(), 1),
                (err_fd.as_raw_fd(), 2),
                (channel_fd.as_raw_fd(), CHANNEL_FD),
            ] {
                if libc::dup2(from, to) < 0 {
                    fail(4);
                }
            }
            if crate::sys::close_on_exec_from(CHANNEL_FD as u32 + 1).is_err() {
                fail(5);
            }
            libc::syscall(
                libc::SYS_execveat,
                init_fd.as_raw_fd(),
                empty.as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            fail(6);
        }
    }
    let pid = stage("namespaces", cvt_long(pid))? as libc::pid_t;
    drop((go_fd, failed_fd, channel_fd, out_fd, err_fd));

    let configure = |go_write: &mut File, network: &mut dyn NetworkWiring| {
        let proc = format!("/proc/{pid}");
        stage(
            "user namespace",
            context(
                fs::write(format!("{proc}/uid_map"), format!("0 {} 1\n", request.uid)),
                || "map the box user".into(),
            ),
        )?;
        stage(
            "user namespace",
            context(
                fs::write(format!("{proc}/gid_map"), format!("0 {} 1\n", request.gid)),
                || "map the box group".into(),
            ),
        )?;
        stage("resource limits", request.cgroup.add(pid))?;
        // Our own unreaped child: this is its namespace, not a reused pid's.
        let netns = stage(
            "network",
            context(
                fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_CLOEXEC)
                    .open(format!("{proc}/ns/net")),
                || "open the box's network namespace".into(),
            ),
        )?;
        let settings = stage("network", network.wire(pid, netns.as_fd()))?;
        drop(netns);
        stage("start", go_write.write_all(b"g"))?;
        Ok(settings)
    };
    let result = configure(&mut go_write, network).and_then(|settings| {
        // End of file without data means init was executed.
        let mut report = Vec::new();
        stage("start", failed_read.read_to_end(&mut report))?;
        if report.len() == 5 {
            let errno = i32::from_le_bytes([report[1], report[2], report[3], report[4]]);
            let (name, what) = match report[0] {
                1..=3 => ("user namespace", "switch to the box user"),
                4 | 5 => ("start", "prepare descriptors"),
                _ => ("start", "run paddock-init"),
            };
            return Err(StartError {
                stage: name,
                error: io::Error::other(format!("{what}: {}", io::Error::from_raw_os_error(errno))),
            });
        }
        let mut config = request.config.clone();
        if settings.is_some() {
            config.network = settings;
        }
        stage(
            "start",
            context(ours.send(&config, None), || {
                "send the box configuration".into()
            }),
        )
    });

    match result {
        Ok(()) => Ok(Spawned { pid, channel: ours }),
        Err(error) => kill_and_reap(pid)
            .map_err(|e| StartError {
                stage: error.stage,
                error: io::Error::new(
                    e.kind(),
                    format!("{}; cleanup also failed: {e}", error.error),
                ),
            })
            .and(Err(error)),
    }
}

/// Kills a direct child and waits for it.
pub fn kill_and_reap(pid: libc::pid_t) -> io::Result<()> {
    // SAFETY: `pid` is our unreaped child, so it cannot have been reused.
    unsafe {
        cvt(libc::kill(pid, libc::SIGKILL))?;
        let mut status = 0;
        cvt(libc::waitpid(pid, &mut status, 0))?;
    }
    Ok(())
}
