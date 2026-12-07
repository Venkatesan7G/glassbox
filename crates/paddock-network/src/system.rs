//! The existing tools the module drives (ARCH-1): `ip`, `tc`, `bridge` and
//! `nft`. Behind a trait so that the fail-closed paths can be tested without
//! privileges.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use paddock_api::util::lock;

use crate::events::{EventSink, Kind, NetEvent};

/// Number under which a passed namespace descriptor appears in the tool.
pub const PASSED_FD: i32 = 9;
/// Path of the passed descriptor as seen by the tool.
pub const PASSED_PATH: &str = "/proc/self/fd/9";

const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_OUTPUT: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Ip,
    Tc,
    Nft,
    Bridge,
    /// conntrack-tools: removes the open connections of an address.
    Conntrack,
}

impl Tool {
    pub fn program(self) -> &'static str {
        match self {
            Tool::Ip => "ip",
            Tool::Tc => "tc",
            Tool::Nft => "nft",
            Tool::Bridge => "bridge",
            Tool::Conntrack => "conntrack",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolError {
    pub command: String,
    pub message: String,
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "`{}` failed: {}", self.command, self.message)
    }
}

impl std::error::Error for ToolError {}

pub trait System: Send + Sync {
    /// Runs a tool and returns its standard output. `pass` is made available
    /// to the tool as [`PASSED_PATH`].
    fn run(
        &self,
        tool: Tool,
        args: &[&str],
        input: Option<&str>,
        pass: Option<BorrowedFd<'_>>,
    ) -> Result<String, ToolError>;

    /// A file of the running system, such as one below `/proc`.
    fn read(&self, path: &str) -> io::Result<String>;

    /// Identifies a network namespace. Fails unless the descriptor is a network
    /// namespace that can be a box's (L1): not the one this process is in, and
    /// not owned by the machine's own user namespace. Wiring the machine's
    /// network as if it were a box would change it (SEC-5).
    fn netns_id(&self, fd: BorrowedFd<'_>) -> io::Result<u64>;
}

/// Runs the installed tools.
pub struct HostSystem;

fn drain(mut from: impl Read + Send + 'static) -> std::thread::JoinHandle<io::Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        (&mut from).take(MAX_OUTPUT).read_to_end(&mut out)?;
        // keep the tool from blocking if it writes more than that
        let rest = io::copy(&mut from, &mut io::sink())?;
        if rest > 0 {
            return Err(io::Error::other("the output is too large"));
        }
        Ok(out)
    })
}

impl System for HostSystem {
    fn run(
        &self,
        tool: Tool,
        args: &[&str],
        input: Option<&str>,
        pass: Option<BorrowedFd<'_>>,
    ) -> Result<String, ToolError> {
        let command_text = format!("{} {}", tool.program(), args.join(" "));
        let fail = |message: String| ToolError {
            command: command_text.clone(),
            message,
        };
        let mut command = Command::new(tool.program());
        command
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(fd) = pass {
            let raw = fd.as_raw_fd();
            // SAFETY: only async-signal-safe calls between fork and exec. The
            // descriptor outlives the spawn because `pass` borrows it.
            unsafe {
                command.pre_exec(move || {
                    let ok = if raw == PASSED_FD {
                        libc::fcntl(raw, libc::F_SETFD, 0)
                    } else {
                        libc::dup2(raw, PASSED_FD)
                    };
                    if ok < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut child = command.spawn().map_err(|e| fail(e.to_string()))?;
        let writer = match (input, child.stdin.take()) {
            (Some(text), Some(mut stdin)) => {
                let text = text.to_string();
                Some(std::thread::spawn(move || stdin.write_all(text.as_bytes())))
            }
            _ => None,
        };
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(fail("no output pipes".into()));
        };
        let stdout = drain(stdout);
        let stderr = drain(stderr);
        let began = Instant::now();
        let mut pause = Duration::from_micros(200);
        let status = loop {
            match child.try_wait().map_err(|e| fail(e.to_string()))? {
                Some(status) => break status,
                None if began.elapsed() > TIMEOUT => {
                    let ended = child.kill().and_then(|()| child.wait().map(|_| ()));
                    return Err(fail(match ended {
                        Ok(()) => "it did not finish in time".into(),
                        Err(e) => format!("it did not finish in time and could not be ended: {e}"),
                    }));
                }
                None => {
                    std::thread::sleep(pause);
                    pause = (pause * 2).min(Duration::from_millis(10));
                }
            }
        };
        let collect = |h: std::thread::JoinHandle<io::Result<Vec<u8>>>| match h.join() {
            Ok(Ok(data)) => Ok(String::from_utf8_lossy(&data).into_owned()),
            Ok(Err(e)) => Err(fail(e.to_string())),
            Err(_) => Err(fail("reading its output failed".into())),
        };
        let out = collect(stdout)?;
        let err = collect(stderr)?;
        if !status.success() {
            let message = err.trim();
            return Err(fail(if message.is_empty() {
                status.to_string()
            } else {
                message.chars().take(500).collect()
            }));
        }
        if let Some(writer) = writer {
            match writer.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(fail(format!("sending its input failed: {e}"))),
                Err(_) => return Err(fail("sending its input failed".into())),
            }
        }
        Ok(out)
    }

    fn read(&self, path: &str) -> io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn netns_id(&self, fd: BorrowedFd<'_>) -> io::Result<u64> {
        const NSFS_MAGIC: i64 = 0x6e73_6673;
        const NS_GET_NSTYPE: u32 = 0xb703;
        /// `NS_GET_USERNS` from `linux/nsfs.h`.
        const NS_GET_USERNS: u32 = 0xb701;
        /// `PROC_USER_INIT_INO`: the machine's first user namespace.
        const INITIAL_USER_NAMESPACE: u64 = 0xEFFF_FFFD;
        let refuse = |why: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, why.to_string()));
        // SAFETY: both calls only write into the zeroed structure or return.
        unsafe {
            let mut fs: libc::statfs = std::mem::zeroed();
            if libc::fstatfs(fd.as_raw_fd(), &mut fs) != 0 {
                return Err(io::Error::last_os_error());
            }
            if fs.f_type != NSFS_MAGIC
                || libc::ioctl(fd.as_raw_fd(), NS_GET_NSTYPE as _) != libc::CLONE_NEWNET
            {
                return refuse("the descriptor is not a network namespace");
            }
        }
        let inode = |fd: i32| -> io::Result<u64> {
            // SAFETY: fstat only writes into the zeroed structure.
            unsafe {
                let mut st: libc::stat = std::mem::zeroed();
                if libc::fstat(fd, &mut st) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(st.st_ino)
            }
        };
        let own = std::fs::File::open("/proc/self/ns/net")?;
        let (theirs, ours) = (inode(fd.as_raw_fd())?, inode(own.as_raw_fd())?);
        if theirs == ours {
            return refuse("that is the network of the machine, not of a box");
        }
        // A box's network namespace belongs to the box's own user namespace.
        // `paddock_isolation_ns::netns::check_box_netns` also compares with
        // process 1, which an unprivileged process cannot read; the owner
        // test covers process 1's namespace, which the machine's user
        // namespace owns. The shared variant for such callers runs below.
        // SAFETY: NS_GET_USERNS returns a new descriptor or -1.
        let owner = unsafe { libc::ioctl(fd.as_raw_fd(), NS_GET_USERNS as _) };
        if owner < 0 {
            let e = io::Error::last_os_error();
            return refuse(&format!(
                "that is not a box's network namespace: its owner cannot be found: {e}"
            ));
        }
        // SAFETY: a fresh descriptor that nothing else holds.
        let owner = unsafe { OwnedFd::from_raw_fd(owner) };
        let user = inode(owner.as_raw_fd())?;
        let own_user = std::fs::File::open("/proc/self/ns/user")?;
        if user == INITIAL_USER_NAMESPACE || user == inode(own_user.as_raw_fd())? {
            return refuse(
                "that is a network of the machine, not of a box: the machine's user \
                 namespace owns it",
            );
        }
        // N9: the shared check as well. It compares device and inode (not the
        // inode alone) and, when readable, process 1's network and user
        // namespaces too; unreadable ones (no ptrace right over process 1)
        // are the only thing it lets pass. Ours above stays: the messages
        // the core shows, and the filesystem-type test the shared one lacks.
        paddock_isolation_ns::netns::check_box_netns_without_process_1_access(fd)?;
        Ok(theirs)
    }
}

/// Only a read that failed sooner than this is made again, so never one that
/// timed out.
const QUICK: Duration = Duration::from_secs(1);

/// A [`System`] whose `nft` and `ip` reads are made once more after a quick
/// failure, before anything is decided from them (owner decision 2026-12-05).
/// What fails twice is the caller's error as before (FAIL-2).
pub struct Reread {
    inner: Arc<dyn System>,
    events: Arc<EventSink>,
    /// Reads whose failure was said and that have not worked since.
    failing: Mutex<BTreeSet<String>>,
}

impl Reread {
    pub fn new(inner: Arc<dyn System>, events: Arc<EventSink>) -> Reread {
        Reread {
            inner,
            events,
            failing: Mutex::default(),
        }
    }
}

impl System for Reread {
    fn run(
        &self,
        tool: Tool,
        args: &[&str],
        input: Option<&str>,
        pass: Option<BorrowedFd<'_>>,
    ) -> Result<String, ToolError> {
        let read = matches!(tool, Tool::Ip | Tool::Nft)
            && args.iter().any(|a| *a == "list" || *a == "show");
        if !read {
            return self.inner.run(tool, args, input, pass);
        }
        let command = format!("{} {}", tool.program(), args.join(" "));
        let began = Instant::now();
        let mut result = self.inner.run(tool, args, input, pass);
        if let Err(e) = &result {
            if began.elapsed() >= QUICK {
                return result;
            }
            // FAIL-1; once, not at every check while it stays broken. No ": "
            // before the details: events about the machine are cut there (L5).
            if lock(&self.failing).insert(command.clone()) {
                self.events.emit(NetEvent::new(
                    Kind::Warning,
                    format!("A read of this machine's network settings failed once and is made again: {e}"),
                    "Nothing to do unless this repeats. Then check that nft and ip work on this machine.",
                ));
            }
            result = self.inner.run(tool, args, input, pass);
        }
        if result.is_ok() {
            lock(&self.failing).remove(&command);
        }
        result
    }

    fn read(&self, path: &str) -> io::Result<String> {
        self.inner.read(path)
    }

    fn netns_id(&self, fd: BorrowedFd<'_>) -> io::Result<u64> {
        self.inner.netns_id(fd)
    }
}

/// Runs a tool that prints JSON.
pub fn json(
    system: &dyn System,
    tool: Tool,
    args: &[&str],
) -> Result<serde_json::Value, ToolError> {
    let out = system.run(tool, args, None, None)?;
    if out.trim().is_empty() {
        return Ok(serde_json::Value::Array(Vec::new()));
    }
    serde_json::from_str(&out).map_err(|e| ToolError {
        command: format!("{} {}", tool.program(), args.join(" ")),
        message: format!("its output could not be read: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_failing_tool_is_an_error() {
        // `ip` may or may not be installed; an unknown argument always fails.
        let e = HostSystem
            .run(Tool::Ip, &["definitely-not-a-command"], None, None)
            .unwrap_err();
        assert!(e.to_string().contains("definitely-not-a-command"));
    }
}
