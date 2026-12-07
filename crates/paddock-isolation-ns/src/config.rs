use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Size of `/dev/shm` in a box.
pub const SHARED_MEMORY_BYTES: u64 = 64 * 1024 * 1024;

/// Everything init needs to build the inside of a box.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoxConfig {
    pub hostname: String,
    /// Directory holding the box's system files (`usr/`, `etc/`).
    pub closure: PathBuf,
    /// Empty directory, owned by the box user, on which the new root is built.
    pub stage: PathBuf,
    /// The project files; writable, mounted at `/app`.
    pub app: PathBuf,
    /// Mounted at `/var/crash` for runtime crash reports.
    pub crash: PathBuf,
    /// Mounted at `/var/cache/app` for build caches.
    pub cache: PathBuf,
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub tmp_bytes: u64,
    /// The stricter profile used when a stronger tier was intended (TRN-2).
    pub strict: bool,
    pub fs_rules: FsRules,
    /// Set by wiring (phase 2 design §2 step 5, N3): the box's network
    /// files. Absent: the box has loopback only and says so.
    #[serde(default)]
    pub network: Option<NetSettings>,
}

/// What a wired box's synthesized `/etc` holds about its network (N3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetSettings {
    /// The whole `/etc/resolv.conf`.
    pub resolv_conf: String,
    /// Lines added to `/etc/hosts` (may be empty).
    pub hosts: String,
}

/// Landlock rules, as paths inside the box (SEC-3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsRules {
    /// May list directories only.
    pub list: Vec<String>,
    /// May read and execute.
    pub read: Vec<String>,
    /// May read and write existing files (device nodes).
    pub devices: Vec<String>,
    /// Full access.
    pub write: Vec<String>,
}

impl Default for FsRules {
    fn default() -> Self {
        let v = |paths: &[&str]| paths.iter().map(|p| p.to_string()).collect();
        FsRules {
            list: v(&["/"]),
            read: v(&["/usr", "/etc", "/proc"]),
            devices: v(&["/dev"]),
            write: v(&[
                "/app",
                "/tmp",
                "/home/app",
                "/dev/shm",
                "/var/crash",
                "/var/cache/app",
            ]),
        }
    }
}

/// Messages from init to the supervisor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InitMsg {
    /// Carries the seccomp notification descriptor.
    SyscallListener,
    /// The sandbox is weaker than intended (TRN-2). The box still starts.
    Degraded { reason: String },
    /// Sandbox built; the app has been started.
    Ready { landlock_abi: i32 },
    /// A step failed. The app was not started (SEC-8).
    Failed { stage: String, error: String },
    /// The app ended.
    Exit {
        code: Option<i32>,
        signal: Option<i32>,
    },
}
