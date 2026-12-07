//! cgroup v2 resource limits and usage.
//!
//! Layout under the root glassbox is given: `boxes/<id>` per box and
//! `monitors/<run>` per box monitor. `shims` held all monitors before; it is
//! kept for monitors started by an earlier version (REL-1). Only that subtree
//! is written (SEC-5).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sys::context;

const CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
const CPU_PERIOD_US: u64 = 100_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CgroupLimits {
    pub memory_bytes: u64,
    pub cpus: Option<f64>,
    pub pids: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CgroupStats {
    /// Processes killed by the kernel for lack of memory.
    pub oom_kills: u64,
    /// Periods in which the CPU limit held the box back.
    pub throttled_periods: u64,
    /// Times a new process was refused because of the process limit.
    pub pids_refused: u64,
    pub memory_current: u64,
}

fn write(path: &Path, value: &str) -> io::Result<()> {
    context(fs::write(path, value), || {
        format!("write \"{value}\" to {}", path.display())
    })
}

fn read(path: &Path) -> io::Result<String> {
    context(fs::read_to_string(path), || {
        format!("read {}", path.display())
    })
}

/// The value of `key` in a "key value" per line file.
fn field(text: &str, key: &str) -> io::Result<u64> {
    text.lines()
        .find_map(|line| {
            let mut parts = line.split_ascii_whitespace();
            (parts.next() == Some(key)).then(|| parts.next())?
        })
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("no {key} value")))
}

fn enable_controllers(dir: &Path) -> io::Result<()> {
    let available = read(&dir.join("cgroup.controllers"))?;
    for c in CONTROLLERS {
        if !available.split_ascii_whitespace().any(|a| a == c) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "the {c} resource controller is not available in {}",
                    dir.display()
                ),
            ));
        }
    }
    write(&dir.join("cgroup.subtree_control"), "+cpu +memory +pids")
}

/// Prepares the subtree glassbox works in. Safe to repeat.
pub fn setup_root(root: &Path) -> io::Result<()> {
    context(fs::create_dir_all(root), || {
        format!("create {}", root.display())
    })?;
    enable_controllers(root)?;
    for sub in ["boxes", "shims", MONITORS] {
        let path = root.join(sub);
        context(fs::create_dir_all(&path), || {
            format!("create {}", path.display())
        })?;
    }
    enable_controllers(&root.join("boxes"))?;
    enable_controllers(&root.join(MONITORS))
}

const MONITORS: &str = "monitors";

/// The group of one box monitor. `name` is the run's id.
fn monitor_group(root: &Path, name: &str) -> io::Result<PathBuf> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a group name must be letters, digits and dashes",
        ));
    }
    Ok(root.join(MONITORS).join(name))
}

/// Moves the calling box monitor into a group of its own, without a limit
/// yet, so that starting the box is not slowed.
pub fn join_monitor(root: &Path, name: &str) -> io::Result<()> {
    let group = monitor_group(root, name)?;
    match fs::create_dir(&group) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return context(Err(e), || format!("create {}", group.display()))
        }
        _ => {}
    }
    write(&group.join("cgroup.procs"), &std::process::id().to_string())
}

/// Holds a box monitor to its box's processor limit. Every call the box's
/// filter reports is work for its monitor; without this a box held to a
/// tenth of a processor could make its monitor use far more, in a group
/// shared with every other box's monitor (red-team RT1-2). A box without a
/// processor limit leaves its monitor without one too.
pub fn limit_monitor(root: &Path, name: &str, cpus: Option<f64>) -> io::Result<()> {
    write(&monitor_group(root, name)?.join("cpu.max"), &cpu_max(cpus))
}

fn cpu_max(cpus: Option<f64>) -> String {
    let quota = match cpus {
        Some(cpus) => ((cpus * CPU_PERIOD_US as f64) as u64).to_string(),
        None => "max".to_string(),
    };
    format!("{quota} {CPU_PERIOD_US}")
}

/// Removes monitor groups that no process uses any more and that are older
/// than `age` (a monitor creates its group just before joining it). Returns
/// how many were removed.
pub fn remove_idle_monitor_groups(root: &Path, age: Duration) -> io::Result<usize> {
    let dir = root.join(MONITORS);
    let entries = match fs::read_dir(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        entries => context(entries, || format!("read {}", dir.display()))?,
    };
    let mut removed = 0;
    for entry in entries {
        let path = entry?.path();
        if !path.is_dir() {
            continue;
        }
        let events = match fs::read_to_string(path.join("cgroup.events")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue, // removed meanwhile
            events => context(events, || format!("read {}", path.display()))?,
        };
        if field(&events, "populated")? != 0 {
            continue;
        }
        let modified = fs::metadata(&path)?.modified()?;
        if modified.elapsed().unwrap_or_default() < age {
            continue;
        }
        match fs::remove_dir(&path) {
            Ok(()) => removed += 1,
            // Gone, or a process joined it meanwhile.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EBUSY)) => {}
            Err(e) => return context(Err(e), || format!("remove {}", path.display())),
        }
    }
    Ok(removed)
}

#[derive(Debug, Clone)]
pub struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    pub fn of_box(root: &Path, id: &str) -> Cgroup {
        Cgroup {
            path: root.join("boxes").join(id),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Creates the group and applies every limit; any limit that cannot be
    /// applied is an error (SEC-8).
    pub fn create(&self, limits: &CgroupLimits) -> io::Result<()> {
        if self.exists() {
            self.kill_and_remove()?;
        }
        context(fs::create_dir(&self.path), || {
            format!("create {}", self.path.display())
        })?;
        write(
            &self.path.join("memory.max"),
            &limits.memory_bytes.to_string(),
        )?;
        let swap = self.path.join("memory.swap.max");
        if swap.try_exists()? {
            write(&swap, "0")?;
        } else if read(Path::new("/proc/swaps"))?.lines().count() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the memory limit cannot include swap on this machine",
            ));
        }
        write(&self.path.join("pids.max"), &limits.pids.to_string())?;
        write(&self.path.join("cpu.max"), &cpu_max(limits.cpus))
    }

    pub fn add(&self, pid: libc::pid_t) -> io::Result<()> {
        write(&self.path.join("cgroup.procs"), &pid.to_string())
    }

    pub fn exists(&self) -> bool {
        self.path.is_dir()
    }

    pub fn stats(&self) -> io::Result<CgroupStats> {
        let current = read(&self.path.join("memory.current"))?;
        Ok(CgroupStats {
            oom_kills: field(&read(&self.path.join("memory.events"))?, "oom_kill")?,
            throttled_periods: field(&read(&self.path.join("cpu.stat"))?, "nr_throttled")?,
            pids_refused: field(&read(&self.path.join("pids.events"))?, "max")?,
            memory_current: current.trim().parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "memory.current is not a number")
            })?,
        })
    }

    /// Kills every process in the group. A group that is already gone has no
    /// processes left: the monitor and the core may both be removing it
    /// (REL-3).
    pub fn kill(&self) -> io::Result<()> {
        match write(&self.path.join("cgroup.kill"), "1") {
            Err(_) if !self.exists() => Ok(()),
            result => result,
        }
    }

    /// Kills what is left and removes the group. Succeeds if it is already
    /// gone (REL-3).
    pub fn kill_and_remove(&self) -> io::Result<()> {
        if !self.exists() {
            return Ok(());
        }
        self.kill()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match fs::remove_dir(&self.path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) if Instant::now() > deadline => {
                    return context(Err(e), || format!("remove {}", self.path.display()))
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn killing_or_removing_a_group_that_is_gone_succeeds() {
        let gone = Cgroup::of_box(Path::new("/nonexistent"), "x");
        gone.kill().unwrap();
        gone.kill_and_remove().unwrap();
    }

    #[test]
    fn monitor_groups_have_plain_names_and_box_limits() {
        let root = Path::new("/g");
        assert!(monitor_group(root, "r-1a2b").is_ok());
        for bad in ["", "..", "a/b", "a b", "x\n"] {
            assert!(monitor_group(root, bad).is_err(), "{bad:?}");
        }
        assert_eq!(cpu_max(Some(0.1)), "10000 100000");
        assert_eq!(cpu_max(None), "max 100000");
    }

    #[test]
    fn reads_event_counters() {
        let text = "low 0\nhigh 0\nmax 3\noom 1\noom_kill 2\n";
        assert_eq!(field(text, "oom_kill").unwrap(), 2);
        assert_eq!(field(text, "oom").unwrap(), 1);
        assert!(field(text, "missing").is_err());
    }
}
