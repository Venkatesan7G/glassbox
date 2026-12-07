//! Private protocol between the core and a box monitor (shim). JSON lines over
//! a root-only Unix socket. Not part of the public API.

use std::path::{Path, PathBuf};

use paddock_api::{Class, CrashReport, ExitInfo, Kind, LogLine};
use paddock_isolation_ns::cgroup::CgroupLimits;
use paddock_isolation_ns::BoxConfig;
use serde::{Deserialize, Serialize};

pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;

/// Why a monitor failed after its box had started. Left in a file beside the
/// socket, because the core may not be connected, or running, at that moment
/// (FAIL-1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fault {
    pub box_id: String,
    pub reason: String,
}

/// Where the monitor of this socket leaves its [`Fault`].
pub fn fault_path(socket: &Path) -> PathBuf {
    socket.with_extension("fault")
}

/// Sent to a new shim on its standard input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShimConfig {
    pub run: String,
    pub box_id: String,
    pub socket: PathBuf,
    pub cgroup_root: PathBuf,
    pub init: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub sandbox: BoxConfig,
    pub limits: CgroupLimits,
    pub buffer_lines: usize,
    /// How long the monitor's loop may stand still before the box is
    /// stopped (FAIL-2). Absent from an older core: the default.
    #[serde(default = "default_stall_ms")]
    pub stall_ms: u64,
    /// The monitor's own processor limit (`glassboxd --monitor-cpus`, C12).
    /// Absent: the box's limit, as before (RT1-2).
    #[serde(default)]
    pub monitor_cpus: Option<f64>,
    /// Set when the box is wired (phase 2 design §2). Absent: loopback only.
    #[serde(default)]
    pub network: Option<ShimNet>,
}

/// What the monitor needs to wire its box.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShimNet {
    /// The machine's `ip`, found by the core at start (absolute path).
    pub ip: PathBuf,
}

/// From the monitor on its control socket (its standard input) while the
/// box is built, with the box's network namespace as one descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WiringRequest {
    NeedWiring,
}

/// The core's answer: settings it has checked (§2 step 3), or why not.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WiringAnswer {
    Wired {
        config: paddock_api::plugin::BoxNetConfig,
    },
    Refused {
        reason: String,
    },
}

pub const DEFAULT_STALL_MS: u64 = 20_000;

fn default_stall_ms() -> u64 {
    DEFAULT_STALL_MS
}

/// The shim's one answer on its standard output.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Startup {
    Ready {
        sandbox_ms: u64,
        /// Why the sandbox is weaker than intended (TRN-2).
        degraded: Vec<String>,
    },
    Failed {
        stage: String,
        error: String,
    },
}

/// An event noticed by the shim; the core adds the box and assigns the id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Draft {
    pub time: u64,
    pub kind: Kind,
    pub reason: String,
    pub class: Class,
    pub suggested_fix: String,
    pub requires_human: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finished {
    pub exit: ExitInfo,
    pub last_lines: Vec<LogLine>,
    pub crash_reports: Vec<CrashReport>,
    pub lines_total: u64,
    pub lines_lost: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromShim {
    Lines {
        lines: Vec<LogLine>,
    },
    /// The ports the box listens on now (phase 2 design §7), read from
    /// `/proc/<init>/net/*` in the box's own network namespace; sent when
    /// they change and on every new connection.
    Listening {
        ports: Vec<paddock_api::Listening>,
    },
    /// Log lines dropped so far in this run (FAIL-4).
    Lost {
        total: u64,
    },
    Event {
        seq: u64,
        draft: Draft,
    },
    /// Sent once every line and event has been acknowledged.
    Finished(Box<Finished>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToShim {
    /// Everything up to these positions is stored. 0 acknowledges nothing.
    Ack { line: u64, event: u64 },
    /// Ask the app to end; kill it after the grace period.
    Stop { grace_ms: u64 },
    /// The end of the run is stored; the shim may clean up and exit.
    FinishedStored,
}
