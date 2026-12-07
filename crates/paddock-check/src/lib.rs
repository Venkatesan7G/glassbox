//! Host and app compatibility check (DESIGN §11.4) and runtime detection
//! (§4.3 step 2, USE-1).
//!
//! Runs as the calling user. It reads files and asks the machine's own tools;
//! it never runs the project's code and never changes a setting (SEC-5).

pub mod app;
pub mod detect;
pub mod elf;
pub mod host;
pub mod version;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    /// The marks DESIGN §11.4 asks for.
    pub fn mark(self) -> &'static str {
        match self {
            Status::Ok => "\u{2705}",
            Status::Warn => "\u{26a0}\u{fe0f}",
            Status::Fail => "\u{274c}",
        }
    }
}

/// One line of a report. Every warning and failure carries a fix (USE-3).
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub status: Status,
    pub message: String,
    pub fix: String,
}

impl Line {
    pub fn ok(message: impl Into<String>) -> Line {
        Line {
            status: Status::Ok,
            message: message.into(),
            fix: String::new(),
        }
    }

    pub fn warn(message: impl Into<String>, fix: impl Into<String>) -> Line {
        Line {
            status: Status::Warn,
            message: message.into(),
            fix: fix.into(),
        }
    }

    pub fn fail(message: impl Into<String>, fix: impl Into<String>) -> Line {
        Line {
            status: Status::Fail,
            message: message.into(),
            fix: fix.into(),
        }
    }
}

/// Time a tool may take.
const TOOL_TIME: std::time::Duration = std::time::Duration::from_secs(60);
/// Output of a tool that is read; more is an error (a zip bomb read with
/// `unzip -p`, code review 16).
const TOOL_OUTPUT: u64 = 16 * 1024 * 1024;

/// Runs a tool for at most `limit`, taking at most [`TOOL_OUTPUT`] bytes of
/// what it writes. The check runs as its caller on folders that may not be
/// theirs, so neither its memory nor its time is the folder's to decide.
fn run_tool(
    program: &str,
    args: &[&std::ffi::OsStr],
    limit: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    use std::io::{Error, Read};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    let cannot = |e: Error| Error::new(e.kind(), format!("cannot run {program}: {e}"));
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        // The Go tool must report what is installed, never fetch the
        // toolchain a project's go.mod names (B4).
        .env("GOTOOLCHAIN", "local")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(cannot)?;
    let too_much = Arc::new(AtomicBool::new(false));
    let drain = |pipe: Option<Box<dyn Read + Send>>, max: u64, flag: Arc<AtomicBool>| {
        std::thread::Builder::new()
            .name("tool output".into())
            .spawn(move || -> std::io::Result<Vec<u8>> {
                let mut data = Vec::new();
                if let Some(pipe) = pipe {
                    pipe.take(max + 1).read_to_end(&mut data)?;
                }
                if data.len() as u64 > max {
                    flag.store(true, Ordering::SeqCst);
                    data.truncate(max as usize);
                }
                Ok(data)
            })
    };
    let boxed = |p: Option<Box<dyn Read + Send>>| p;
    let out = drain(
        boxed(child.stdout.take().map(|p| Box::new(p) as _)),
        TOOL_OUTPUT,
        too_much.clone(),
    )
    .map_err(cannot)?;
    let err = drain(
        boxed(child.stderr.take().map(|p| Box::new(p) as _)),
        64 * 1024,
        Arc::new(AtomicBool::new(false)),
    )
    .map_err(cannot)?;
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let over = too_much.load(Ordering::SeqCst);
        if over || Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(Error::other(if over {
                format!("{program} wrote more than {} MB", TOOL_OUTPUT >> 20)
            } else {
                format!("{program} took longer than {} seconds", limit.as_secs())
            }));
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    let joined = |h: std::thread::JoinHandle<std::io::Result<Vec<u8>>>| {
        h.join()
            .map_err(|_| Error::other(format!("reading what {program} wrote failed")))?
    };
    let stdout = joined(out)?;
    if too_much.load(Ordering::SeqCst) {
        return Err(Error::other(format!(
            "{program} wrote more than {} MB",
            TOOL_OUTPUT >> 20
        )));
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr: joined(err)?,
    })
}

pub(crate) fn tool_output_within(
    program: &str,
    args: &[&std::ffi::OsStr],
    limit: std::time::Duration,
) -> std::io::Result<Vec<u8>> {
    let output = run_tool(program, args, limit)?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}

/// The output of a program, or why it could not be had.
pub(crate) fn tool_output(program: &str, args: &[&std::ffi::OsStr]) -> std::io::Result<Vec<u8>> {
    tool_output_within(program, args, TOOL_TIME)
}

/// Whether a system package is installed on this machine.
pub(crate) fn package_installed(name: &str) -> std::io::Result<bool> {
    let args = ["-W", "-f=${db:Status-Abbrev}", name].map(std::ffi::OsStr::new);
    let output = run_tool("dpkg-query", &args, TOOL_TIME)?;
    match output.status.code() {
        Some(0) => Ok(output.stdout.starts_with(b"ii")),
        Some(1) => Ok(false), // unknown package
        _ => Err(std::io::Error::other(format!(
            "dpkg-query failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))),
    }
}

#[cfg(test)]
mod tool_tests {
    use super::*;
    use std::ffi::OsStr;
    use std::time::{Duration, Instant};

    #[test]
    fn a_tool_cannot_flood_or_hold_the_check() {
        // Code review 16: `unzip -p` of a zip bomb, read whole into memory,
        // and tools without a time limit.
        let flood = tool_output(
            "head",
            &[
                OsStr::new("-c"),
                OsStr::new("100M"),
                OsStr::new("/dev/zero"),
            ],
        );
        assert!(flood.is_err(), "100 MB of output was taken");
        let began = Instant::now();
        let slow = tool_output_within("sleep", &[OsStr::new("3")], Duration::from_millis(300));
        assert!(slow.is_err());
        assert!(began.elapsed() < Duration::from_secs(5));
        assert_eq!(tool_output("echo", &[OsStr::new("hi")]).unwrap(), b"hi\n");
    }

    #[test]
    fn go_never_fetches_the_toolchain_a_project_names() {
        // B4: with Go's default (auto), `go version` in a module whose go.mod
        // names a newer toolchain downloads and reports that one.
        let seen = tool_output("sh", &[OsStr::new("-c"), OsStr::new("echo $GOTOOLCHAIN")]);
        assert_eq!(seen.unwrap(), b"local\n");
    }
}
