//! `paddock-init`: PID 1 inside a box (DESIGN §4.3 steps 3 and 5).
//!
//! It finishes building the sandbox in the fixed order, starts the app,
//! forwards signals, reaps children and reports the app's end. If any step
//! fails the app is never started (SEC-8, FAIL-2).

use std::ffi::CString;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use paddock_isolation_ns::ipc::Channel;
use paddock_isolation_ns::spawn::CHANNEL_FD;
use paddock_isolation_ns::sys::{self, cstring, cvt};
use paddock_isolation_ns::{landlock, sandbox, seccomp, BoxConfig, InitMsg};

const FORWARDED: [libc::c_int; 6] = [
    libc::SIGTERM,
    libc::SIGINT,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

struct Failure {
    stage: &'static str,
    error: io::Error,
}

fn stage<T>(name: &'static str, result: io::Result<T>) -> Result<T, Failure> {
    result.map_err(|error| Failure { stage: name, error })
}

fn other(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

/// Writes to the box's error stream, which the supervisor records. Used when
/// the channel to the supervisor cannot be used.
fn last_resort(message: &str) {
    let line = format!("glassbox init: {message}\n");
    // SAFETY: pointer and length describe `line`. If even this fails there is
    // nowhere left to report to; the non-zero exit status still reaches the
    // supervisor.
    unsafe { libc::write(2, line.as_ptr().cast(), line.len()) };
}

fn blocked_signals() -> io::Result<libc::sigset_t> {
    // SAFETY: the set is initialised before use.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        cvt(libc::sigemptyset(&mut set))?;
        for signal in FORWARDED.iter().chain(&[libc::SIGCHLD]) {
            cvt(libc::sigaddset(&mut set, *signal))?;
        }
        cvt(libc::sigprocmask(
            libc::SIG_BLOCK,
            &set,
            std::ptr::null_mut(),
        ))?;
        Ok(set)
    }
}

/// Finds the program the way a shell would, using the box's PATH.
fn find_program(program: &str, env: &[(String, String)]) -> io::Result<String> {
    if program.contains('/') {
        return Ok(program.to_string());
    }
    let path = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map_or("/usr/bin:/bin", |(_, v)| v.as_str());
    for dir in path.split(':').filter(|d| !d.is_empty()) {
        let candidate = format!("{dir}/{program}");
        let c = cstring(&candidate)?;
        // SAFETY: valid string.
        if unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0 {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("the program \"{program}\" is not in the box"),
    ))
}

/// Builds the sandbox. Returns the Landlock version applied (0 when the kernel
/// has none).
fn build_sandbox(config: &BoxConfig, channel: &Channel) -> Result<i32, Failure> {
    // Asked before /proc and the filesystem change underneath.
    let abi = stage("file access rules", landlock::abi())?;
    stage("files", sandbox::setup_files(config))?;
    stage("network", sandbox::setup_loopback())?;
    stage("host name", sandbox::setup_names(&config.hostname))?;
    stage("capabilities", sandbox::drop_capabilities())?;
    stage("no new privileges", sandbox::set_no_new_privileges())?;
    let listener = stage("system call filter", seccomp::install(config.strict))?;
    stage(
        "system call filter",
        channel.send(&InitMsg::SyscallListener, Some(listener.as_raw_fd())),
    )?;
    drop(listener);
    match abi {
        Some(abi) => {
            stage(
                "file access rules",
                landlock::restrict(&config.fs_rules, abi),
            )?;
            Ok(abi)
        }
        None => {
            let reason = "This machine's kernel has no Landlock, so one of the two layers that \
                          limit which files the app can touch is missing."
                .to_string();
            stage(
                "file access rules",
                channel.send(&InitMsg::Degraded { reason }, None),
            )?;
            Ok(0)
        }
    }
}

/// Starts the app as a child of init.
fn start_app(config: &BoxConfig) -> io::Result<libc::pid_t> {
    let first = config
        .argv
        .first()
        .ok_or_else(|| other("no command to run"))?;
    sys::context(std::env::set_current_dir("/app"), || "enter /app".into())?;
    let program = find_program(first, &config.env)?;
    let argv: Vec<CString> = config.argv.iter().map(cstring).collect::<io::Result<_>>()?;
    let env: Vec<CString> = config
        .env
        .iter()
        .map(|(k, v)| cstring(format!("{k}={v}")))
        .collect::<io::Result<_>>()?;
    let program_c = cstring(&program)?;
    let mut argv_ptr: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptr.push(std::ptr::null());
    let mut env_ptr: Vec<*const libc::c_char> = env.iter().map(|e| e.as_ptr()).collect();
    env_ptr.push(std::ptr::null());

    let mut fds = [0; 2];
    // SAFETY: room for two descriptors, then owned.
    let (mut failed_read, failed_write) = unsafe {
        cvt(libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC))?;
        (
            std::fs::File::from_raw_fd(fds[0]),
            OwnedFd::from_raw_fd(fds[1]),
        )
    };
    // SAFETY: init is single threaded, so the child may continue freely until
    // it calls exec.
    let pid = cvt(unsafe { libc::fork() })?;
    if pid == 0 {
        let error = (|| -> io::Error {
            // SAFETY: plain system calls.
            if let Err(e) = unsafe { cvt(libc::setsid()) } {
                return e;
            }
            // SAFETY: as above.
            unsafe { libc::umask(0o022) };
            if let Err(e) = sys::reset_signals() {
                return e;
            }
            // Nothing but the three standard streams reaches the app.
            if let Err(e) = sys::close_on_exec_from(3) {
                return e;
            }
            // SAFETY: both arrays are null terminated and outlive the call.
            unsafe { libc::execve(program_c.as_ptr(), argv_ptr.as_ptr(), env_ptr.as_ptr()) };
            io::Error::last_os_error()
        })();
        let errno = error.raw_os_error().unwrap_or(libc::EIO).to_le_bytes();
        // SAFETY: writes a local buffer; the exit status reports the failure
        // even if the write does not arrive.
        unsafe {
            libc::write(failed_write.as_raw_fd(), errno.as_ptr().cast(), errno.len());
            libc::_exit(127)
        }
    }
    drop(failed_write);
    let mut report = Vec::new();
    failed_read.read_to_end(&mut report)?;
    if let Ok(bytes) = <[u8; 4]>::try_from(report.as_slice()) {
        let error = io::Error::from_raw_os_error(i32::from_le_bytes(bytes));
        return Err(other(format!("cannot run {program}: {error}")));
    }
    Ok(pid)
}

/// Waits for the app to end, forwarding signals and reaping orphans.
fn supervise(app: libc::pid_t, signals: &libc::sigset_t) -> io::Result<(Option<i32>, Option<i32>)> {
    loop {
        // SAFETY: `signals` is an initialised set.
        let signal = unsafe { libc::sigwaitinfo(signals, std::ptr::null_mut()) };
        if signal < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if signal != libc::SIGCHLD {
            // The app leads its own process group.
            // SAFETY: plain system call.
            if let Err(e) = cvt(unsafe { libc::kill(-app, signal) }) {
                if e.raw_os_error() != Some(libc::ESRCH) {
                    return Err(e);
                }
            }
            continue;
        }
        loop {
            let mut status = 0;
            // SAFETY: `status` is valid.
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid == 0 {
                break;
            }
            if pid < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ECHILD) {
                    break;
                }
                return Err(error);
            }
            if pid == app {
                if libc::WIFEXITED(status) {
                    return Ok((Some(libc::WEXITSTATUS(status)), None));
                }
                if libc::WIFSIGNALED(status) {
                    return Ok((None, Some(libc::WTERMSIG(status))));
                }
            }
        }
    }
}

/// Ties init's life to the supervisor's and hides init from the app.
fn guard_self() -> io::Result<()> {
    let zero: libc::c_ulong = 0;
    // SAFETY: plain prctl calls. Set after the privilege changes, which would
    // otherwise clear the parent death signal.
    unsafe {
        cvt(libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            zero,
            zero,
            zero,
        ))?;
        cvt(libc::prctl(libc::PR_SET_DUMPABLE, zero, zero, zero, zero))?;
    }
    Ok(())
}

fn run(channel: &Channel) -> Result<i32, Failure> {
    let signals = stage("start", blocked_signals())?;
    let (config, _) = stage("start", channel.receive::<BoxConfig>())?.ok_or(Failure {
        stage: "start",
        error: other("the supervisor closed the channel"),
    })?;
    if std::process::id() != 1 {
        return Err(Failure {
            stage: "process namespace",
            error: other("init is not the first process of a new process namespace"),
        });
    }
    let abi = build_sandbox(&config, channel)?;
    stage("start", guard_self())?;
    let app = stage("start the app", start_app(&config))?;
    stage(
        "start",
        channel.send(&InitMsg::Ready { landlock_abi: abi }, None),
    )?;
    let (code, signal) = stage("run", supervise(app, &signals))?;
    stage("run", channel.send(&InitMsg::Exit { code, signal }, None))?;
    Ok(code.unwrap_or_else(|| 128 + signal.unwrap_or(0)))
}

fn main() {
    // Only the supervisor can start init: it needs the channel on this number.
    if !Path::new(&format!("/proc/self/fd/{CHANNEL_FD}")).exists() {
        last_resort("this program is started by glassbox and cannot be run by hand");
        std::process::exit(2);
    }
    // Started through a descriptor, the process would be named after its
    // number.
    // SAFETY: a NUL-terminated name.
    if unsafe { libc::prctl(libc::PR_SET_NAME, c"paddock-init".as_ptr()) } != 0 {
        last_resort("cannot set the process name");
    }
    // SAFETY: the descriptor was set up for us and is owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(CHANNEL_FD) };
    if let Err(e) = sys::close_on_exec_from(CHANNEL_FD as u32) {
        last_resort(&format!("cannot protect the supervisor channel: {e}"));
        std::process::exit(125);
    }
    let channel = Channel::from_fd(fd);
    let status = match run(&channel) {
        Ok(status) => status,
        Err(failure) => {
            let message = InitMsg::Failed {
                stage: failure.stage.to_string(),
                error: failure.error.to_string(),
            };
            if let Err(e) = channel.send(&message, None) {
                last_resort(&format!(
                    "{} failed: {}; and the supervisor could not be told: {e}",
                    failure.stage, failure.error
                ));
            }
            125
        }
    };
    std::process::exit(status);
}
