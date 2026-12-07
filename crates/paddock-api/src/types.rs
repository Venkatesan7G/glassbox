use serde::{Deserialize, Serialize};

/// API role. A client can only ever lower its own privilege (SEC-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Human,
    Agent,
}

/// Event kinds (DESIGN §7.1). The first block is the initial list from the
/// design; the second block was added in phase 1 (see STATUS.md Decisions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    #[serde(rename = "denied.file")]
    DeniedFile,
    #[serde(rename = "denied.network")]
    DeniedNetwork,
    #[serde(rename = "denied.syscall")]
    DeniedSyscall,
    #[serde(rename = "oom_killed")]
    OomKilled,
    #[serde(rename = "cpu_throttled")]
    CpuThrottled,
    #[serde(rename = "disk_quota")]
    DiskQuota,
    #[serde(rename = "port.never_opened")]
    PortNeverOpened,
    #[serde(rename = "dns.blocked")]
    DnsBlocked,
    #[serde(rename = "dns.nxdomain")]
    DnsNxdomain,
    #[serde(rename = "health.failed")]
    HealthFailed,
    #[serde(rename = "restarted")]
    Restarted,
    #[serde(rename = "exited")]
    Exited,
    #[serde(rename = "tier.degraded")]
    TierDegraded,
    #[serde(rename = "plugin.down")]
    PluginDown,
    #[serde(rename = "logs.lost")]
    LogsLost,
    #[serde(rename = "grant.approved")]
    GrantApproved,
    #[serde(rename = "grant.revoked")]
    GrantRevoked,
    #[serde(rename = "spec.changed")]
    SpecChanged,
    #[serde(rename = "spec.verified")]
    SpecVerified,
    #[serde(rename = "spec.failed")]
    SpecFailed,
    #[serde(rename = "core.error")]
    CoreError,

    #[serde(rename = "core.started")]
    CoreStarted,
    #[serde(rename = "core.warning")]
    CoreWarning,
    #[serde(rename = "box.started")]
    BoxStarted,
    #[serde(rename = "box.start_failed")]
    BoxStartFailed,
    #[serde(rename = "box.stopped")]
    BoxStopped,
    #[serde(rename = "box.removed")]
    BoxRemoved,
    #[serde(rename = "denied.api")]
    DeniedApi,
    #[serde(rename = "pids.limit")]
    PidsLimit,
    #[serde(rename = "cli.usage_error")]
    UsageError,
    /// A plugin answers again after `plugin.down` (phase 2 design §1.4, §10).
    #[serde(rename = "plugin.up")]
    PluginUp,
    /// The network module switched boxes off because its firewall rules
    /// were changed by another program (phase 2 design §5, §10; N12).
    #[serde(rename = "network.cut")]
    NetworkCut,
    /// The rules are back and the boxes connected again (§5, §10; N12).
    #[serde(rename = "network.restored")]
    NetworkRestored,
}

impl Kind {
    /// The wire name, for example `denied.syscall`.
    pub fn name(self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(s)) => s,
            _ => format!("{self:?}"),
        }
    }

    pub fn from_name(name: &str) -> Option<Kind> {
        serde_json::from_value(serde_json::Value::String(name.to_string())).ok()
    }
}

/// Grant class of the thing an event is about (DESIGN §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    None,
    Safe,
    Neutral,
    Sensitive,
    IsolationBreaking,
}

/// DESIGN §7.1.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Assigned by the core; increases over time.
    pub id: u64,
    /// Milliseconds since the Unix epoch.
    pub time: u64,
    pub project: String,
    /// Box name; empty for events about glassbox itself.
    #[serde(rename = "box")]
    pub box_name: String,
    pub kind: Kind,
    /// Plain language (USE-3).
    pub reason: String,
    pub class: Class,
    pub suggested_fix: String,
    pub requires_human: bool,
    pub source_component: String,
}

/// Isolation tier of a box (TRN-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Namespace,
    MicroVm,
    Gvisor,
}

impl Tier {
    pub fn name(self) -> &'static str {
        match self {
            Tier::Namespace => "namespace",
            Tier::MicroVm => "microvm",
            Tier::Gvisor => "gvisor",
        }
    }
}

/// The tier badge: what runs now, what was intended, and why it is weaker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierInfo {
    pub tier: Tier,
    pub intended: Tier,
    /// Empty when the box has the intended protection.
    pub weaker_because: Vec<String>,
}

impl TierInfo {
    pub fn badge(&self) -> String {
        if self.weaker_because.is_empty() && self.tier == self.intended {
            self.tier.name().to_string()
        } else {
            format!("{} (weaker)", self.tier.name())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BoxState {
    Starting,
    Running,
    /// Exited with a failure; waiting to be started again.
    Restarting,
    /// The app ended and will not be restarted.
    Exited,
    /// The box could not be started.
    Failed,
    /// Stopped by a user.
    Stopped,
    Removed,
}

impl BoxState {
    pub fn name(self) -> &'static str {
        match self {
            BoxState::Starting => "starting",
            BoxState::Running => "running",
            BoxState::Restarting => "restarting",
            BoxState::Exited => "exited",
            BoxState::Failed => "failed",
            BoxState::Stopped => "stopped",
            BoxState::Removed => "removed",
        }
    }

    pub fn from_name(s: &str) -> Option<BoxState> {
        [
            BoxState::Starting,
            BoxState::Running,
            BoxState::Restarting,
            BoxState::Exited,
            BoxState::Failed,
            BoxState::Stopped,
            BoxState::Removed,
        ]
        .into_iter()
        .find(|v| v.name() == s)
    }

    /// True when nothing more will happen without a new request.
    pub fn is_final(self) -> bool {
        matches!(
            self,
            BoxState::Exited | BoxState::Failed | BoxState::Stopped | BoxState::Removed
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    Never,
    OnFailure,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Limits {
    pub memory_bytes: u64,
    /// Number of CPUs; `None` means no CPU limit.
    pub cpus: Option<f64>,
    pub pids: u32,
    /// Size of the private temporary space.
    pub tmp_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            memory_bytes: 1024 * 1024 * 1024,
            cpus: None,
            pids: 512,
            tmp_bytes: 256 * 1024 * 1024,
        }
    }
}

/// What a client asks the core to run. The core reads `source` with the
/// caller's own file permissions and runs `command` only inside the box.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunSpec {
    pub name: String,
    pub project: String,
    /// Absolute path of the project folder or of a single file.
    pub source: String,
    /// Program and arguments, run inside the box with the project as the
    /// working folder (`/app`).
    pub command: Vec<String>,
    /// Programs from the machine that the box needs, by name (`python3`).
    #[serde(default)]
    pub programs: Vec<String>,
    /// Installed system packages the box needs.
    #[serde(default)]
    pub packages: Vec<String>,
    /// Shared libraries a prebuilt program needs, by soname.
    #[serde(default)]
    pub libraries: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    pub port: Option<u16>,
    pub restart: RestartPolicy,
    #[serde(default)]
    pub limits: Limits,
    /// True for programs that were not built here (DESIGN §6.1).
    #[serde(default)]
    pub untrusted: bool,
    /// Plain description of what was detected, for example "Python, port 5000".
    #[serde(default)]
    pub detected: String,
    /// Plain-language warnings found during detection: (reason, suggested fix).
    #[serde(default)]
    pub warnings: Vec<(String, String)>,
    /// The project file `glassbox.yaml` of the folder, as the client read it
    /// with the caller's rights (phase 2 design §4.3): what may connect in
    /// this project. Absent: the project's file applied earlier stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_file: Option<String>,
    /// What a person answered on a terminal about lines of that file
    /// (phase 2 design §4.4). Taken out with it; never part of the box record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<Answer>,
    /// A person's "yes, this folder is that project": the `confirm` of
    /// [`ProjectPlace`] as `Access` gave it (audit item 1). Taken out with
    /// the answers; never part of the box record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_as: Option<String>,
    /// The app's dependencies are downloaded first, in a separate build box
    /// (phase 2 design §4.6, C1). The core chooses the build box's command,
    /// files, registries and what comes back; the client only names the
    /// kind of project and the system packages the build needs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<Build>,
    /// Set by the core on a build box's own record: the app box it
    /// downloads for. Refused in a client's request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builds_for: Option<String>,
}

/// The kinds of project whose dependencies a build box downloads (C1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Python,
    Node,
    Go,
    Java,
}

impl Ecosystem {
    pub fn name(self) -> &'static str {
        match self {
            Ecosystem::Python => "Python",
            Ecosystem::Node => "Node.js",
            Ecosystem::Go => "Go",
            Ecosystem::Java => "Java (Maven)",
        }
    }

    /// The standard registry hosts of the ecosystem, reached on TCP 443 by
    /// its build box only (§4.6, §4.8). Neutral, never safe: they also take
    /// uploads (DESIGN §6.2).
    pub fn registries(self) -> &'static [&'static str] {
        match self {
            Ecosystem::Python => &["pypi.org", "files.pythonhosted.org"],
            Ecosystem::Node => &["registry.npmjs.org"],
            Ecosystem::Go => &["proxy.golang.org", "sum.golang.org"],
            Ecosystem::Java => &["repo.maven.apache.org"],
        }
    }
}

/// What a run asks to have downloaded before its app starts (C1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Build {
    pub ecosystem: Ecosystem,
    /// Installed system packages the build needs besides the app's
    /// (`python3-venv`, `npm`, `maven`), by name.
    #[serde(default)]
    pub packages: Vec<String>,
}

/// The build box of an app box: `<app>-build`, when that is a valid name.
pub fn build_box_name(app: &str) -> Option<String> {
    let name = format!("{app}-build");
    crate::util::valid_name(&name).then_some(name)
}

/// A build box named in `Access`, so that its registry lines are shown and
/// asked with the project file's (§4.6: asked like any outside access).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildBox {
    #[serde(rename = "box")]
    pub box_name: String,
    pub ecosystem: Ecosystem,
}

/// Where a folder stands with the project name it is run or applied under
/// (audit item 1; red-team F1, F4, F8, F10): one folder per project, and a
/// project's approvals never reach another folder unless a person says it
/// is the same app.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectPlace {
    /// `here`: the project is this folder's. `renamed`: this folder is
    /// already the project `project` (a numbered name). `elsewhere`: the
    /// name is the app in `bound_folder`. `unbound`: the name has approvals
    /// from before folders were recorded. `new`: nothing is known of it.
    /// A folder that is a numbered project with no approvals or trust of
    /// its own is `elsewhere` or `unbound` again, with `again` set.
    pub state: String,
    /// This folder is already the numbered project `project`, which has no
    /// approvals or trust of its own: a person may still say it is the name
    /// asked for (red-team F12, second half). Without a "yes" it stays
    /// `project`; a client without a person to ask need not show anything.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
    /// The project a run or apply now would use without an answer.
    pub project: String,
    /// The folder the name is bound to, for `elsewhere`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_folder: Option<String>,
    /// What would carry over on "yes": the name's approved lines, as
    /// "box: line".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub carry: Vec<String>,
    /// To send as `same_as` for "yes" (`elsewhere`, `unbound`); absent when
    /// this caller may not say yes (an agent, a folder of another user).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<String>,
    /// The owner of this folder.
    pub folder_owner: u32,
    /// Users other than its owner may write into this folder.
    #[serde(default)]
    pub shared: bool,
}

/// One approval of a line as recorded (TRN-3), for the UI and `approvals`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalInfo {
    #[serde(rename = "box")]
    pub box_name: String,
    pub line: String,
    pub by_uid: u32,
    /// The role the approver's client claimed.
    pub claimed: Role,
    /// How: terminal question, approve command, trusted app, approved agent.
    pub how: String,
    pub at_ms: u64,
    /// Kept for later runs; false: for one run only.
    pub standing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_ms: Option<u64>,
    /// The line is open now.
    pub open_now: bool,
}

/// Longest project file a client may send (phase 2 design §4.1).
pub const MAX_PROJECT_FILE: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExitInfo {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    /// The kernel killed something in the box because it ran out of memory.
    pub oom: bool,
    /// Highest memory use seen, sampled; 0 when unknown.
    pub memory_peak: u64,
    pub at_ms: u64,
}

impl ExitInfo {
    pub fn success(&self) -> bool {
        self.code == Some(0) && self.signal.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoxInfo {
    pub id: String,
    pub name: String,
    pub project: String,
    pub state: BoxState,
    pub tier: TierInfo,
    pub restarts: u32,
    pub created_ms: u64,
    /// Start of the current or last run.
    pub started_ms: Option<u64>,
    pub exit: Option<ExitInfo>,
    /// Log lines that could not be kept, over all runs (FAIL-4).
    pub lines_lost: u64,
    pub port: Option<u16>,
    pub owner_uid: u32,
    /// Why the box could not start, when `state` is `failed`.
    pub problem: Option<String>,
    pub detected: String,
    /// The box's address in its project network (phase 2 design §7);
    /// absent when it has none or from an earlier core.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// `none`, `wired`, `cut: <reason>` or `waits for restart` (§2, §7);
    /// absent from an earlier core.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogLine {
    /// Identifies one start of a box.
    pub run: String,
    /// Position of the line within its run, starting at 1. Gaps mean loss.
    pub seq: u64,
    pub time: u64,
    pub stream: Stream,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrashReport {
    pub file: String,
    pub content: String,
    pub truncated: bool,
}

/// Time spent starting a box, for FST-1.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct StartTimings {
    pub resolve_ms: u64,
    pub copy_ms: u64,
    /// Building the sandbox until the app was started.
    pub sandbox_ms: u64,
    /// From the request reaching the core until the app was started.
    pub total_ms: u64,
}

/// DESIGN §7.4.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunRecord {
    pub run: String,
    pub started_ms: u64,
    pub exit: Option<ExitInfo>,
    pub lines_total: u64,
    pub lines_lost: u64,
    pub last_lines: Vec<LogLine>,
    pub crash_reports: Vec<CrashReport>,
    pub timings: StartTimings,
}

/// A condition the user should know about right now (FAIL-3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Warning {
    pub reason: String,
    pub suggested_fix: String,
    pub since_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhyReport {
    pub info: BoxInfo,
    /// One or two plain sentences.
    pub summary: String,
    pub suggested_fix: String,
    pub run: Option<RunRecord>,
    /// While `run` has not ended: the run that ended before it.
    pub earlier: Option<RunRecord>,
    pub events: Vec<Event>,
    /// The box's lines of its project file: open (who approved it and how)
    /// or closed (phase 2 design §4.4, TRN-3). Absent from earlier cores.
    #[serde(default)]
    pub access: Vec<AccessLine>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoreStatus {
    pub version: String,
    pub started_ms: u64,
    pub pid: u32,
    pub warnings: Vec<Warning>,
    /// Plugins and their health (phase 2 design §1.4, §7; PLG-4, FAIL-3),
    /// filtered for the caller (L5). Absent from earlier cores.
    #[serde(default)]
    pub plugins: Vec<PluginHealth>,
}

/// A plugin as the core sees it now (§1.4, §7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginHealth {
    pub name: String,
    /// Connected and answering pings.
    pub up: bool,
    /// Since when it is up, or down.
    pub since_ms: u64,
    /// What the plugin last reported as not working: about the machine, or
    /// about boxes of the caller only (L5).
    pub problems: Vec<crate::plugin::Problem>,
    pub checks: Vec<crate::plugin::Check>,
}

/// Which box a request is about. `project` is needed only when two projects
/// of the caller have a box with the same name. Without `owner` only the
/// caller's own boxes (live or removed) are looked at; `owner` (a user id) is
/// how root reaches another user's box, and the only way (owner decision
/// 2026-11-30, "Root's by-name commands"). Absent by default: an earlier
/// client reaches only the caller's own boxes (fail closed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoxRef {
    pub name: String,
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Hello {
        version: u32,
        role: Role,
    },
    /// Make one box run this spec. Repeating a `request_id` returns the first
    /// result instead of starting again (REL-3).
    Run {
        request_id: String,
        spec: Box<RunSpec>,
    },
    Ps,
    Logs {
        target: BoxRef,
        tail: Option<u32>,
        follow: bool,
        search: Option<String>,
        /// Only lines written at or after this time (milliseconds).
        #[serde(default)]
        since_ms: Option<u64>,
    },
    Why {
        target: BoxRef,
    },
    Events {
        target: Option<BoxRef>,
        limit: u32,
    },
    Stop {
        target: BoxRef,
    },
    Remove {
        target: BoxRef,
        /// Deleting another user's box (only root can reach one) needs the
        /// caller to confirm by naming that box's owner; the core refuses
        /// otherwise, and always for an agent. Absent for a user's own box.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_owner: Option<u32>,
    },
    /// A failure a client hit before the core could see it (FAIL-1). The core
    /// records it as `box.start_failed` from the component `cli`.
    ReportFailure {
        project: String,
        box_name: String,
        reason: String,
        suggested_fix: String,
    },
    /// A command a client could not understand (FAIL-1). The core records it
    /// as `cli.usage_error` from the component `cli`.
    ReportUsageError {
        reason: String,
        suggested_fix: String,
    },
    /// Approving grants arrives in phase 3. The role rule (SEC-7) is already
    /// enforced here.
    ApproveGrant {
        target: BoxRef,
        class: Class,
        grant: String,
    },
    Status,
    /// Applies a project file (`glassbox.yaml`, read by the client as the
    /// caller) to the caller's project of this name (phase 2 design §4.3).
    /// Answered `Ok` only once the network module reports the project
    /// applied; boxes it newly names are connected when they start again.
    ApplyProject {
        project: String,
        content: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        answers: Vec<Answer>,
        /// The folder the file was read from (trust is bound to it, §4.7).
        /// Required since audit item 1: an apply without one is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder: Option<String>,
        /// A person's "yes, this folder is that project" ([`ProjectPlace`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        same_as: Option<String>,
    },
    /// What would be decided about each line of a project file if it were
    /// applied now by this caller (§4.4): open, asked, or waiting for a
    /// person. Nothing is stored. `folder`: the project folder the file
    /// was read from. An empty `content` with a `folder` stands for a
    /// folder without `glassbox.yaml`: only `place` is answered, no lines.
    Access {
        project: String,
        content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder: Option<String>,
        /// As in `ApplyProject`: the lines are then decided as if the
        /// person had said "yes".
        #[serde(default, skip_serializing_if = "Option::is_none")]
        same_as: Option<String>,
        /// The build box a run would start first (C1): its registry lines
        /// are decided with the file's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        build: Option<BuildBox>,
    },
    /// A person takes back the approval of one line (audit item 2; TRN-3,
    /// O9): every standing approval of it ends and the line closes at once,
    /// open connections included. `line` as typed for `ApproveLine`.
    /// `owner`: root taking back a line of another user's project.
    Revoke {
        project: String,
        #[serde(rename = "box")]
        box_name: String,
        line: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<u32>,
    },
    /// A person frees one of their projects (RT5-1): its folder binding,
    /// project file, decided lines and trust are no longer kept and its
    /// standing approvals are taken back, so that it no longer counts
    /// toward the per-user limit of projects. Refused while a box of it is
    /// not removed, and for agent-role clients. `owner`: root freeing
    /// another user's project.
    Forget {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<u32>,
    },
    /// The recorded approvals of a project (TRN-3), revoked ones included:
    /// of the caller's own projects, or with `owner` (root only) of that
    /// user's.
    Approvals {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<u32>,
    },
    /// A person approves one line of an applied project file (§4.4,
    /// TRN-3): `line` as typed, such as `egress api.example.com`. The
    /// approver is taken from the peer credentials. `owner`: root approving
    /// a line of an agent user's project (§4.8).
    ApproveLine {
        project: String,
        #[serde(rename = "box")]
        box_name: String,
        line: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<u32>,
    },
    /// The caller's own setting (§4.4): "ask me first" (`true`) also asks
    /// about `needs` between own boxes; "allow as written" (`false`, the
    /// default) does not. `None` only reports it. Changed only by a person,
    /// for themselves (SEC-7, L6).
    Setting {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ask_first: Option<bool>,
    },
    /// Marks the caller's project in this folder a trusted app, or no
    /// longer (§4.7): its file's lines then open without asking. Only a
    /// person, for their own projects (SEC-7, L6).
    Trust {
        project: String,
        folder: String,
        trusted: bool,
    },
    /// The administrator approves an agent user, or revokes the approval
    /// (§4.8): while approved, its outside lines open without asking;
    /// revoking closes them at once (O9). Root as a person only.
    Agent {
        uid: u32,
        approved: bool,
    },
    /// The administrator assigns a public host name or a machine port to a
    /// user (I7, OD-B; `what` as `shop.example.com`, `2222` or `53/udp`),
    /// or with `uid` absent takes it back. Root as a person only.
    IngressAssign {
        what: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uid: Option<u32>,
    },
    /// The assignments: all for root, the caller's own for anyone else (L5).
    Ingresses,
    /// What is declared, open, listening and in use per box of one project
    /// (phase 2 design §7, C13, NET-8): of the caller's own, or with `owner`
    /// (root only) of that user's. `content`: the project file as the
    /// client reads it now, to say whether it changed since applied.
    Network {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<String>,
    },
    /// The edges of a project's activity map (§7, NET-8).
    Activity {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<u32>,
    },
}

/// A public host name or machine port and the user it is assigned to (I7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngressAssignment {
    /// `shop.example.com` or `2222/tcp`.
    pub what: String,
    pub uid: u32,
    pub by_uid: u32,
    pub at_ms: u64,
}

/// A port a box listens on, as its monitor last saw it (§7).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Listening {
    pub port: u16,
    /// `tcp` or `udp`.
    pub protocol: String,
    /// Only on the box's own loopback address: nothing outside the box can
    /// reach it.
    pub local_only: bool,
}

/// One box in [`Response::Network`]. Unknown values are null, never 0 (A4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoxNetwork {
    #[serde(rename = "box")]
    pub box_name: String,
    pub state: BoxState,
    pub address: Option<String>,
    /// As [`BoxInfo::network`].
    pub network: String,
    /// Declared lines (needs, egress, ingress, listens) with what is
    /// decided and who approved them.
    pub lines: Vec<AccessLine>,
    /// Ports it listens on; null when not known (not running, or not seen).
    pub listening: Option<Vec<Listening>>,
    /// Traffic counters; null when the module did not report them.
    pub sent_packets: Option<u64>,
    pub sent_bytes: Option<u64>,
    pub received_packets: Option<u64>,
    pub received_bytes: Option<u64>,
    pub refused: Option<u64>,
    pub last_seen_ms: Option<u64>,
}

/// Answer to [`Request::Network`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectNetwork {
    pub project: String,
    pub owner: u32,
    /// The project file applied, if any.
    pub applied: bool,
    /// The file sent with the request differs from the one applied; null
    /// when none was sent or none is applied.
    pub changed_since_applied: Option<bool>,
    /// The module put the project in force (its latest word); null when it
    /// has not reported on it.
    pub in_force: Option<bool>,
    pub boxes: Vec<BoxNetwork>,
}

/// One edge of the activity map (§7): boxes by name; the other end outside
/// the project by `peer` (an outside name, `machine`, a public host name).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivityEdge {
    pub from: Option<String>,
    pub to: Option<String>,
    pub peer: Option<String>,
    /// `needs`, `egress`, `ingress`, `listens` or `undeclared`.
    pub kind: String,
    pub port: Option<u16>,
    pub packets: u64,
    pub bytes: u64,
    pub refused: u64,
    pub last_seen_ms: Option<u64>,
}

/// A person's answer about one line (§4.4): `always` keeps the approval
/// for later runs, otherwise it holds for this run only (O10).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    #[serde(rename = "box")]
    pub box_name: String,
    /// The line as [`AccessLine::line`] gives it.
    pub line: String,
    pub always: bool,
}

/// One line of a project file and what is decided about it (§4.4, §7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessLine {
    #[serde(rename = "box")]
    pub box_name: String,
    /// `egress api.example.com:443/tcp` or `needs db`.
    pub line: String,
    /// Outside access (egress), rather than a link between own boxes.
    pub outside: bool,
    pub state: LineState,
    /// Who opened it and how, or why it is asked, or who must approve it.
    pub note: String,
    /// An answer holds for this run only, whatever is chosen: root runs
    /// another user's folder (§4.4 rule 4).
    #[serde(default)]
    pub once_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LineState {
    /// In force (or would be).
    Open,
    /// The caller may answer it now.
    Ask,
    /// Closed until someone else (a person, the administrator) approves it.
    Waits,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Hello {
        version: u32,
        role: Role,
    },
    Ok {
        message: String,
    },
    Started {
        info: Box<BoxInfo>,
        timings: StartTimings,
    },
    Boxes {
        boxes: Vec<BoxInfo>,
        warnings: Vec<Warning>,
    },
    /// Part of a `Logs` stream.
    Lines {
        lines: Vec<LogLine>,
    },
    /// Part of a followed `Logs` stream: an event about the box.
    Event {
        event: Box<Event>,
    },
    /// Part of a followed `Logs` stream: this viewer fell behind (FAIL-4).
    Skipped {
        lines: u64,
    },
    /// Last message of a `Logs` stream.
    End {
        lines_lost: u64,
        info: Box<BoxInfo>,
        warnings: Vec<Warning>,
    },
    Why {
        report: Box<WhyReport>,
    },
    Events {
        events: Vec<Event>,
        warnings: Vec<Warning>,
    },
    Status {
        status: CoreStatus,
    },
    Access {
        lines: Vec<AccessLine>,
        /// Where the folder stands with the project name (audit item 1);
        /// absent when no folder was named, or root runs another user's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        place: Option<ProjectPlace>,
    },
    Approvals {
        approvals: Vec<ApprovalInfo>,
    },
    Ingresses {
        assignments: Vec<IngressAssignment>,
    },
    Network {
        network: Box<ProjectNetwork>,
    },
    /// `at_ms`: when the module read the counters; null when it never did.
    Activity {
        edges: Vec<ActivityEdge>,
        at_ms: Option<u64>,
    },
    Error {
        message: String,
        suggested_fix: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_wire_format_matches_design_7_1() {
        let event = Event {
            id: 1,
            time: 2,
            project: "p".into(),
            box_name: "web".into(),
            kind: Kind::DeniedSyscall,
            reason: "r".into(),
            class: Class::IsolationBreaking,
            suggested_fix: "f".into(),
            requires_human: false,
            source_component: "supervisor".into(),
        };
        let v = serde_json::to_value(&event).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "box",
                "class",
                "id",
                "kind",
                "project",
                "reason",
                "requires_human",
                "source_component",
                "suggested_fix",
                "time"
            ]
        );
        assert_eq!(v["kind"], "denied.syscall");
        assert_eq!(v["class"], "isolation-breaking");
    }

    #[test]
    fn all_design_kinds_have_their_wire_names() {
        for name in [
            "denied.file",
            "denied.network",
            "denied.syscall",
            "oom_killed",
            "cpu_throttled",
            "disk_quota",
            "port.never_opened",
            "dns.blocked",
            "dns.nxdomain",
            "health.failed",
            "restarted",
            "exited",
            "tier.degraded",
            "plugin.down",
            "logs.lost",
            "grant.approved",
            "grant.revoked",
            "spec.changed",
            "spec.verified",
            "spec.failed",
            "core.error",
        ] {
            assert_eq!(Kind::from_name(name).map(Kind::name).as_deref(), Some(name));
        }
        // Added with phase 2 (design §10).
        assert_eq!(Kind::from_name("plugin.up"), Some(Kind::PluginUp));
        assert_eq!(Kind::PluginUp.name(), "plugin.up");
        // N12: the network module's cut and restore (design §5, §10).
        assert_eq!(Kind::from_name("network.cut"), Some(Kind::NetworkCut));
        assert_eq!(Kind::NetworkCut.name(), "network.cut");
        assert_eq!(
            Kind::from_name("network.restored"),
            Some(Kind::NetworkRestored)
        );
        assert_eq!(Kind::NetworkRestored.name(), "network.restored");
    }

    #[test]
    fn every_kind_a_shipped_plugin_may_emit_is_a_kind_the_core_knows() {
        // A kind in the manifest table the core cannot read would be dropped
        // without ever reaching a history (N12, FAIL-1).
        for shipped in crate::plugin::SHIPPED {
            for name in shipped.events {
                assert!(Kind::from_name(name).is_some(), "{name} is not a Kind");
            }
        }
    }

    #[test]
    fn a_status_of_an_earlier_core_reads_without_plugins() {
        let earlier: CoreStatus =
            serde_json::from_str(r#"{"version":"1","started_ms":1,"pid":2,"warnings":[]}"#)
                .unwrap();
        assert!(earlier.plugins.is_empty());
    }

    #[test]
    fn a_box_ref_without_an_owner_reads_and_writes_as_before() {
        let earlier: BoxRef = serde_json::from_str(r#"{"name":"web","project":null}"#).unwrap();
        assert_eq!(earlier.owner, None);
        assert_eq!(
            serde_json::to_string(&earlier).unwrap(),
            r#"{"name":"web","project":null}"#
        );
        let with: BoxRef =
            serde_json::from_str(r#"{"name":"web","project":null,"owner":7}"#).unwrap();
        assert_eq!(with.owner, Some(7));
    }

    #[test]
    fn builds_are_optional_on_the_wire_and_named_after_their_app() {
        // C1: earlier clients send neither field; an unknown kind is refused.
        let access: Request =
            serde_json::from_str(r#"{"op":"access","project":"p","content":""}"#).unwrap();
        assert!(matches!(access, Request::Access { build: None, .. }));
        let build: Build =
            serde_json::from_str(r#"{"ecosystem":"go","packages":["golang-go"]}"#).unwrap();
        assert_eq!(build.ecosystem, Ecosystem::Go);
        assert!(serde_json::from_str::<Build>(r#"{"ecosystem":"cobol"}"#).is_err());
        assert_eq!(build_box_name("web").as_deref(), Some("web-build"));
        assert_eq!(build_box_name(&"a".repeat(35)), None, "over 40 characters");
        for e in [
            Ecosystem::Python,
            Ecosystem::Node,
            Ecosystem::Go,
            Ecosystem::Java,
        ] {
            assert!(!e.registries().is_empty());
            assert!(e
                .registries()
                .iter()
                .all(|h| h.contains('.') && !h.starts_with('*')));
        }
    }

    #[test]
    fn unknown_request_is_rejected() {
        assert!(serde_json::from_str::<Request>(r#"{"op":"approve_everything"}"#).is_err());
    }
}
