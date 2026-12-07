//! The supervisor: starts, stops, restarts and removes boxes, listens to their
//! monitors, and makes reality match the desired state in the store
//! (REL-1 to REL-4).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufReader};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use paddock_api::build_box_name;
use paddock_api::util::{self, now_ms, printable, random_id};
use paddock_api::{
    BoxInfo, BoxRef, BoxState, Class, ExitInfo, Kind, RestartPolicy, Role, RunRecord, RunSpec,
    StartTimings, Tier, TierInfo, WhyReport,
};
use paddock_isolation_ns::cgroup::{self, Cgroup, CgroupLimits};
use paddock_isolation_ns::closure::{self, PackageDb};
use paddock_isolation_ns::{BoxConfig, FsRules};

use crate::events::{About, Bus, NewEvent};
use crate::netstate;
use crate::network::Network;
use crate::policy::{self, Action, Caller};
use crate::shimproto::{
    Fault, Finished, FromShim, ShimConfig, ShimNet, Startup, ToShim, WiringRequest, MAX_MESSAGE,
};
use crate::storage::{self, BoxDirs};
use crate::store::{BoxRow, LogFiles, State};
use crate::writer::{AckHandle, Health, Job};
use crate::{lock, unpoison, Problem};

mod asking;
mod building;
mod folders;
mod netsup;
mod netview;
pub use netsup::Numbers;
pub use netsup::WiringPlan;

/// The first user id given to a box; one per box (SEC-2).
pub const BOX_UID_BASE: u32 = 0x7000_0000;
const BOX_SLOTS: u32 = 4096;
/// Restarts in a row before glassbox gives up.
pub const MAX_FAILURES: u32 = 5;
/// A run this long counts as healthy again.
const STABLE_RUN_MS: u64 = 60_000;
const START_TIMEOUT: Duration = Duration::from_secs(45);
/// Warnings a client may attach to a run; each becomes an event.
const MAX_WARNINGS: usize = 32;
/// Boxes, and projects they are in, that one user other than root may have,
/// so that nobody takes all box user ids or makes a history limit of their
/// own for every project name (code review 10, 5).
pub const MAX_BOXES_PER_USER: usize = 64;
pub const MAX_PROJECTS_PER_USER: usize = 8;
/// What to do when wiring a box failed (phase 2 design §2).
const MODULE_FIX_SHORT: &str =
    "Check that the network module runs (glassbox check), then run again";
/// An unused monitor group younger than this may be one a monitor is about
/// to join.
const MONITOR_GROUP_AGE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Settings {
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub cgroup_root: PathBuf,
    /// The `paddock-init` binary.
    pub init: PathBuf,
    /// The binary started as `<it> shim`.
    pub shim: PathBuf,
    pub buffer_lines: usize,
    /// How long run records are kept (default 24 h).
    pub keep_records_ms: u64,
    pub stop_grace_ms: u64,
    /// How long a box monitor may stop answering before its box is stopped
    /// (FAIL-2); see `shim::Watchdog`.
    pub monitor_stall_ms: u64,
    /// Each box monitor's processor limit (C12); `None`: its box's limit,
    /// so a box and its monitor together use at most twice `--cpus`.
    pub monitor_cpus: Option<f64>,
    /// A certificate authority (PEM) build boxes trust besides the
    /// machine's (`--registry-ca`, C1).
    pub registry_ca: Option<String>,
    /// How long a removed box's address and a quarantined subnet are held
    /// before another box may get them (I6 a; default 1 h 5 s).
    pub release_hold_ms: u64,
}

impl Settings {
    pub fn boxes_dir(&self) -> PathBuf {
        self.data_dir.join("boxes")
    }
    pub fn closures_dir(&self) -> PathBuf {
        self.data_dir.join("closures")
    }
    /// The assigned host names the root proxy oneshot reads (`--assigned`,
    /// phase 2 design §6); `/var/lib/glassbox/ingress-hosts` by default.
    pub fn ingress_hosts(&self) -> PathBuf {
        self.data_dir.join("ingress-hosts")
    }
    pub fn sockets_dir(&self) -> PathBuf {
        self.runtime_dir.join("shims")
    }
    fn socket(&self, run: &str) -> PathBuf {
        self.sockets_dir().join(format!("{run}.sock"))
    }
}

/// A connection to a box monitor, owned by one listening thread.
struct Link {
    run: String,
    ack: Option<AckHandle>,
}

/// Removes a listener's link when it ends.
struct Release<'a> {
    supervisor: &'a Arc<Supervisor>,
    id: &'a str,
    run: &'a str,
}

impl Drop for Release<'_> {
    fn drop(&mut self) {
        let mut links = lock(&self.supervisor.links);
        if links.get(self.id).is_some_and(|l| l.run == self.run) {
            links.remove(self.id);
        }
    }
}

/// A run's claim on the id of a new name; given up when the run ends.
struct Claim<'a> {
    supervisor: &'a Supervisor,
    key: NameKey,
    id: String,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut names = lock(&self.supervisor.names);
        // A retired claim was replaced by a new one, which is not ours.
        if let Some((_, holders)) = names.get_mut(&self.key).filter(|(id, _)| *id == self.id) {
            *holders -= 1;
            if *holders == 0 {
                names.remove(&self.key);
            }
        }
    }
}

pub struct Supervisor {
    pub settings: Settings,
    pub state: State,
    pub files: LogFiles,
    pub bus: Bus,
    pub health: Health,
    /// One lock per box for operations on it.
    boxes: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Guards choosing names and user ids. Holds the ids claimed for new
    /// names, (owner, project, name) -> (id, runs holding the claim). Held
    /// only briefly, never while waiting for a box.
    names: Mutex<HashMap<NameKey, (String, usize)>>,
    /// Guards read-modify-write of box records.
    rows: Mutex<()>,
    links: Mutex<HashMap<String, Link>>,
    /// Also serialises building closures.
    packages: Mutex<Option<PackageDb>>,
    /// Monitor processes with the box each one watches.
    monitors: Mutex<Vec<(About, Child)>>,
    /// The network module's connection (phase 2 design §1).
    pub network: Network,
    /// Serialises changes to network projects and their numbers.
    netlock: Mutex<()>,
    /// Serialises building and sending the desired state, so that one built
    /// before a revoke is never sent after it (red-team F2).
    desired: Mutex<()>,
    /// When refused Detaches are sent again (§1.5, REL-2).
    detach_retries: Mutex<netsup::Retries>,
    /// Live box numbers the module's newest `Status` reports not connected
    /// (§1.5: shown as `network: cut`).
    unconnected: Mutex<std::collections::BTreeSet<u32>>,
    /// The machine's `ip`, found at start; wiring needs it (§2 step 4).
    ip: Option<PathBuf>,
    /// Users that are agents whatever they say (`--agent-uid`, SEC-7);
    /// root answers for their projects (phase 2 design §4.8).
    agent_uids: Vec<u32>,
    /// Ports each running box listens on, as its monitor last saw them
    /// (phase 2 design §7), by box id and run. Not stored: a monitor says
    /// it again on every new connection.
    listening: Mutex<HashMap<String, (String, Vec<paddock_api::Listening>)>>,
}

/// What an exit means, in plain words, with a suggested action.
/// Why the loader or the shell could not start a program, from the app's
/// last lines (exit code 127).
fn not_started(last: &[paddock_api::LogLine]) -> Option<(String, String)> {
    for line in last.iter().rev() {
        let text = &line.text;
        if let Some((_, rest)) = text.split_once("error while loading shared libraries: ") {
            let library = printable(rest.split(':').next().unwrap_or(rest).trim());
            return Some((
                format!(
                    "The app could not start: the library {library} is not in the box (exit \
                     code 127)."
                ),
                format!(
                    "glassbox puts in the libraries the start command's program names. If \
                     another program needs {library}, start that one directly, or install the \
                     system package that provides it; run glassbox check to see what is missing"
                ),
            ));
        }
        if let Some(program) = text
            .strip_suffix(": not found")
            .and_then(|t| t.rsplit(": ").next())
        {
            let program = printable(program.trim());
            return Some((
                format!("The app ended because the program {program} is not in the box (exit code 127)."),
                format!(
                    "A program must be in the project (for example its virtual environment) or \
                     be an installed system package named in the start command; check the \
                     spelling of {program}"
                ),
            ));
        }
    }
    None
}

pub fn describe_exit(
    name: &str,
    exit: &ExitInfo,
    last: &[paddock_api::LogLine],
) -> (String, String) {
    let logs = format!("Read what it printed last: glassbox logs {name}");
    if exit.success() {
        return (
            "The app ended normally.".into(),
            "Nothing to do. Run it again with glassbox run".into(),
        );
    }
    if exit.oom {
        return (
            format!(
                "The app ran out of memory and was killed (it used up to {}).",
                util::human_bytes(exit.memory_peak)
            ),
            "Give the box more memory: glassbox run . --memory 2G".into(),
        );
    }
    match (exit.code, exit.signal) {
        (Some(127), _) => not_started(last).unwrap_or_else(|| {
            (
            "The app ended because a command it needs was not found (exit code 127).".into(),
            "Check the start command: a program must be in the project (for example its virtual \
             environment) or be an installed system package"
                .into(),
        )
        }),
        (Some(code), _) => (format!("The app ended with exit code {code}."), logs),
        (None, Some(signal)) => {
            let what = match signal {
                libc::SIGSEGV => "it crashed (invalid memory access)",
                libc::SIGABRT => "it aborted itself",
                libc::SIGKILL => "it was killed",
                libc::SIGTERM => "it was asked to stop",
                libc::SIGBUS => "it crashed (bus error)",
                libc::SIGILL => "it ran an instruction this processor does not have",
                libc::SIGSYS => "it used a system call that is not allowed",
                _ => "it was ended by a signal",
            };
            (format!("The app ended: {what} (signal {signal})."), logs)
        }
        (None, None) => ("The app ended for an unknown reason.".into(), logs),
    }
}

/// Whether the box chosen for a run (`id`; `seen` is the live box of the name
/// when choosing) is still the right one, now that its lock is held. `now`
/// is the live box of the name at this moment.
/// What names a box: its owner, project and name. Two users' projects of
/// one name are separate projects (owner answer 2026-11-30), so their boxes
/// of one name are separate boxes; nobody's box can take or hold a name in
/// another user's project (RT3-1).
type NameKey = (u32, String, String);

/// Whether `row` is the box of `owner` with the project and name of `spec`.
fn named(row: &BoxRow, owner: u32, spec: &RunSpec) -> bool {
    row.owner_uid == owner && row.name == spec.name && row.project == spec.project
}

/// Which of the boxes a by-name request matches the request is about. They
/// are all of one owner: the caller, or the user named with --user (owner
/// decision 2026-11-30), so no other user's box can make a caller's commands
/// on its own box ambiguous (RT3-1) or be reached by name alone (RT3-4).
#[derive(Debug)]
enum Pick<'a> {
    None,
    One(&'a BoxRow),
    /// Boxes of one owner in several projects.
    SeveralProjects,
}

/// `matches` are boxes of one owner only (`Supervisor::resolve`).
fn pick(matches: &[BoxRow]) -> Pick<'_> {
    match matches {
        [] => Pick::None,
        [one] => Pick::One(one),
        _ => Pick::SeveralProjects,
    }
}

/// No box of `owner` has the name. `seen` are the boxes of that name the
/// caller may see, of any owner: other users' only for root (SEC-7), so a
/// user other than root is never told about anyone else's box. Root is told
/// whose boxes have the name and how to reach one with --user (USE-3).
fn not_found(owner: u32, name: &str, seen: &[BoxRow]) -> Problem {
    let mut users: Vec<u32> = seen
        .iter()
        .map(|r| r.owner_uid)
        .filter(|u| *u != owner)
        .collect();
    users.sort_unstable();
    users.dedup();
    let list = users
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    match users.as_slice() {
        [] => Problem::new(
            format!("There is no box called {}.", printable(name)),
            "See your boxes with glassbox ps",
        ),
        [user] => Problem::new(
            format!(
                "You have no box called {}; user {user} has one. Another user's box is \
                 reached only by naming that user. Nothing was done.",
                printable(name)
            ),
            format!("To act on that user's box, run the same command again with --user {user}"),
        ),
        _ => Problem::new(
            format!(
                "You have no box called {}, and several users have one (users {list}). Another \
                 user's box is reached only by naming that user. Nothing was done.",
                printable(name)
            ),
            format!(
                "To act on one of them, run the same command again with --user <user id> (one \
                 of {list})"
            ),
        ),
    }
}

/// Whether the run that ended is the one the box record still names: only
/// then may its end detach the box or decide what the box does next.
fn is_current_run(row: &BoxRow, run: &str) -> bool {
    row.run.as_deref() == Some(run) && row.removed_ms.is_none()
}

fn choice_holds(seen: Option<&str>, now: Option<&str>, id: &str, id_has_record: bool) -> bool {
    match (seen, now) {
        (_, Some(now)) => now == id,
        // A new name: only while nobody has made, and perhaps removed, a box
        // with this id meanwhile (CR-A).
        (None, None) => !id_has_record,
        // Removed meanwhile.
        (Some(_), None) => false,
    }
}

/// Whether a failed connection to a box's monitor means the monitor is gone:
/// its socket is missing, or nothing listens on it any more.
fn monitor_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}

/// What happens to a box whose app ended by itself.
#[derive(Debug, PartialEq)]
pub struct Next {
    pub state: BoxState,
    pub wanted: bool,
    pub failures: u32,
    pub delay_ms: u64,
    pub gave_up: bool,
}

pub fn after_exit(
    wanted: bool,
    policy: RestartPolicy,
    failures: u32,
    success: bool,
    ran_ms: u64,
) -> Next {
    let end = |state, failures, gave_up| Next {
        state,
        wanted: false,
        failures,
        delay_ms: 0,
        gave_up,
    };
    if !wanted {
        return end(BoxState::Stopped, 0, false);
    }
    let failures = if ran_ms >= STABLE_RUN_MS { 0 } else { failures };
    if success || policy == RestartPolicy::Never {
        return end(BoxState::Exited, failures, false);
    }
    if failures >= MAX_FAILURES {
        return end(BoxState::Exited, failures, true);
    }
    Next {
        state: BoxState::Restarting,
        wanted: true,
        failures: failures + 1,
        delay_ms: 1000 << failures,
        gave_up: false,
    }
}

fn about(row: &BoxRow) -> About {
    About {
        owner: row.owner_uid,
        project: row.project.clone(),
        box_id: row.id.clone(),
        box_name: row.name.clone(),
    }
}

fn validate(spec: &RunSpec) -> Result<(), Problem> {
    let bad = |message: &str, fix: &str| Err(Problem::new(message, fix));
    if !util::valid_name(&spec.name) || !util::valid_name(&spec.project) {
        return bad(
            "Box and project names may use lowercase letters, digits and dashes (at most 40).",
            "Choose another name with --name or --project",
        );
    }
    if spec.command.first().is_none_or(|c| c.is_empty()) {
        return bad(
            "There is no command to run.",
            "Give one: glassbox run . -- <program>",
        );
    }
    let texts = spec
        .command
        .iter()
        .chain(spec.env.iter().flat_map(|(k, v)| [k, v]));
    if texts.clone().any(|t| t.contains('\0'))
        || texts.map(String::len).sum::<usize>() > 64 * 1024
        || spec
            .env
            .iter()
            .any(|(k, _)| k.is_empty() || k.contains('='))
    {
        return bad(
            "The command or environment is not usable (too long, or a bad variable name).",
            "Shorten it and use NAME=value for variables",
        );
    }
    // Names only, never paths: the core takes whole installed packages, so a
    // name cannot point at an arbitrary file of the machine (SEC-1).
    let plain = |name: &String| {
        !name.is_empty()
            && name.len() <= 128
            && !name.starts_with(['-', '.'])
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._+-:".contains(c))
    };
    if spec.programs.len() + spec.packages.len() + spec.libraries.len() > 1000
        || !spec
            .packages
            .iter()
            .chain(&spec.programs)
            .chain(&spec.libraries)
            .all(plain)
    {
        return bad(
            "The list of needed software is not usable.",
            "Run glassbox check",
        );
    }
    // C1: only the core makes a build box; a client names the kind of
    // project and installed packages, never a command or a registry.
    if spec.builds_for.is_some() {
        return bad(
            "A run cannot ask to be a build box; glassbox makes those itself.",
            "Update the glassbox client",
        );
    }
    if let Some(build) = &spec.build {
        if build.packages.len() > crate::build::MAX_BUILD_PACKAGES
            || !build.packages.iter().all(plain)
        {
            return bad(
                "The list of software the build needs is not usable.",
                "Run glassbox check",
            );
        }
        if paddock_api::build_box_name(&spec.name).is_none() {
            return bad(
                "The box name is too long to have a build box (at most 34 characters when its \
                 dependencies are downloaded).",
                "Choose a shorter name with --name",
            );
        }
    }
    // What the client describes is shown to others (root's `ps`) and turned
    // into events, so it is bounded (code review 10).
    if spec.source.len() > 4096
        || spec.detected.len() > 512
        || spec.warnings.len() > MAX_WARNINGS
        || spec
            .warnings
            .iter()
            .any(|(reason, fix)| reason.len() + fix.len() > 2048)
    {
        return bad(
            "The description of the app is too long.",
            "Update the glassbox client",
        );
    }
    let l = &spec.limits;
    if l.memory_bytes < 4 * 1024 * 1024
        || l.pids < 2
        || l.tmp_bytes < 1024 * 1024
        || l.cpus.is_some_and(|c| !(0.01..=4096.0).contains(&c))
    {
        return bad(
            "A resource limit is too small or not a number.",
            "Use at least --memory 4M, --pids 2 and --cpus 0.01",
        );
    }
    Ok(())
}

impl Supervisor {
    pub fn new(
        settings: Settings,
        state: State,
        files: LogFiles,
        bus: Bus,
        health: Health,
        network: Network,
        agent_uids: Vec<u32>,
    ) -> Arc<Supervisor> {
        Arc::new(Supervisor {
            agent_uids,
            settings,
            state,
            files,
            bus,
            health,
            boxes: Mutex::default(),
            names: Mutex::default(),
            rows: Mutex::default(),
            links: Mutex::default(),
            packages: Mutex::default(),
            monitors: Mutex::default(),
            network,
            netlock: Mutex::default(),
            desired: Mutex::default(),
            detach_retries: Mutex::default(),
            unconnected: Mutex::default(),
            listening: Mutex::default(),
            ip: netsup::find_ip(),
        })
    }

    fn box_lock(&self, id: &str) -> Arc<Mutex<()>> {
        lock(&self.boxes).entry(id.to_string()).or_default().clone()
    }

    fn row(&self, id: &str) -> Result<BoxRow, Problem> {
        self.state
            .find(id)
            .map_err(|e| Problem::internal("read the box record", e))?
            .ok_or_else(|| Problem::new("That box no longer exists.", "See glassbox ps"))
    }

    fn rows(&self) -> Result<Vec<BoxRow>, Problem> {
        self.state
            .boxes()
            .map_err(|e| Problem::internal("read the box records", e))
    }

    /// Changes one box record.
    fn update(&self, id: &str, change: impl FnOnce(&mut BoxRow)) -> Result<BoxRow, Problem> {
        let _guard = lock(&self.rows);
        let mut row = self.row(id)?;
        change(&mut row);
        self.state
            .save_box(&row)
            .map_err(|e| Problem::internal("save the box record", e))?;
        Ok(row)
    }

    fn save_run(&self, box_id: &str, run: &RunRecord) -> Result<(), Problem> {
        self.state
            .save_run(box_id, run)
            .map_err(|e| Problem::internal("save the run record", e))
    }

    fn run_record(&self, run: &str) -> Result<Option<RunRecord>, Problem> {
        self.state
            .run(run)
            .map_err(|e| Problem::internal("read the run record", e))
    }

    pub fn info(&self, row: &BoxRow) -> Result<BoxInfo, Problem> {
        self.info_among(row, &Numbers::default())
    }

    /// [`Supervisor::info`] for one of many boxes: `numbers` are shared, so
    /// that they are read once for all of them.
    pub fn info_among(&self, row: &BoxRow, numbers: &Numbers) -> Result<BoxInfo, Problem> {
        let run = match &row.run {
            Some(run) => self.run_record(run)?,
            None => None,
        };
        let lost = self
            .state
            .lines_lost(&row.id)
            .map_err(|e| Problem::internal("count lost lines", e))?;
        Ok(BoxInfo {
            id: row.id.clone(),
            name: row.name.clone(),
            project: row.project.clone(),
            state: row.state,
            tier: row.tier.clone(),
            restarts: row.restarts,
            created_ms: row.created_ms,
            started_ms: run.as_ref().map(|r| r.started_ms),
            exit: run.and_then(|r| r.exit),
            lines_lost: lost,
            port: row.spec.port,
            owner_uid: row.owner_uid,
            problem: self
                .network_cut(row, numbers)
                .or_else(|| row.problem.clone()),
            detected: row.spec.detected.clone(),
            address: self.box_address(row, numbers),
            network: Some(self.network_state(row, numbers)),
        })
    }

    /// The box a request refers to, among those the caller may see. Only
    /// boxes of `target.owner` are looked at, and without one only the
    /// caller's own, live or removed: root reaches another user's box only by
    /// naming that user (owner decision 2026-11-30, "Root's by-name
    /// commands"; RT3-4). When root names a box only other users have, the
    /// refusal says how to add --user (USE-3); the daemon records it (FAIL-1).
    pub fn resolve(
        &self,
        caller: &Caller,
        target: &BoxRef,
        include_removed: bool,
    ) -> Result<BoxRow, Problem> {
        let owner = target.owner.unwrap_or(caller.uid);
        let named = |row: &BoxRow| {
            row.name == target.name
                && target.project.as_ref().is_none_or(|p| *p == row.project)
                && policy::may_access(caller, row.owner_uid)
        };
        let mut seen: Vec<BoxRow> = self.rows()?.into_iter().filter(named).collect();
        let live: Vec<BoxRow> = seen
            .iter()
            .filter(|r| r.owner_uid == owner)
            .cloned()
            .collect();
        let mut removed = Vec::new();
        if live.is_empty() && include_removed {
            let since = now_ms().saturating_sub(self.settings.keep_records_ms);
            let mut gone = self
                .state
                .removed_boxes(since)
                .map_err(|e| Problem::internal("read removed boxes", e))?;
            gone.retain(named);
            // The most recently removed one.
            removed = gone
                .iter()
                .filter(|r| r.owner_uid == owner)
                .cloned()
                .collect();
            removed.sort_by_key(|r| r.removed_ms);
            removed = removed.pop().into_iter().collect();
            seen.extend(gone);
        }
        let found = if live.is_empty() { &removed } else { &live };
        match pick(found) {
            Pick::One(row) => Ok(row.clone()),
            Pick::SeveralProjects => Err(Problem::new(
                format!(
                    "Several projects have a box called {}.",
                    printable(&target.name)
                ),
                "Add --project <name>",
            )),
            Pick::None if owner != caller.uid => Err(not_found(owner, &target.name, &[])),
            Pick::None => Err(not_found(owner, &target.name, &seen)),
        }
    }

    /// A box the caller has already found, by its id, also once removed.
    /// The owner of a record never changes, so this only fails for a record
    /// purged meanwhile; access is still checked (fail closed).
    pub fn box_by_id(&self, caller: &Caller, id: &str) -> Result<BoxRow, Problem> {
        let row = self.row(id)?;
        if !policy::may_access(caller, row.owner_uid) {
            return Err(Problem::new(
                format!("There is no box called {}.", printable(&row.name)),
                "See your boxes with glassbox ps",
            ));
        }
        Ok(row)
    }

    // ---- running --------------------------------------------------------

    /// Makes one box run `spec`. The caller's own box of the same name is
    /// started again; another user's is never touched.
    pub fn run(
        self: &Arc<Self>,
        caller: &Caller,
        request_id: &str,
        spec: RunSpec,
    ) -> Result<(BoxInfo, StartTimings), Problem> {
        validate(&spec)?;
        if request_id.is_empty() || request_id.len() > 128 {
            return Err(Problem::new(
                "The request has no usable identifier.",
                "Update the glassbox client",
            ));
        }
        self.run_checked(caller, request_id, spec)
    }

    /// A run whose spec has passed [`validate`], or a build box's spec made
    /// by the core (C1).
    fn run_checked(
        self: &Arc<Self>,
        caller: &Caller,
        request_id: &str,
        spec: RunSpec,
    ) -> Result<(BoxInfo, StartTimings), Problem> {
        let began = Instant::now();
        // The project the folder is run under (audit item 1, F1): every run,
        // with or without a project file. Found here without keeping
        // anything; bound below once the source passed its checks, where it
        // is pinned again and must still be this folder.
        let mut spec = spec;
        let requested = spec.project.clone();
        let same_as = spec.same_as.take();
        let early = self.early_folder(caller, &spec.source);
        if let Ok(folder) = &early {
            if spec.project_file.is_some() && !folder.is_dir {
                return Err(Problem::new(
                    "A project file came with a single file to run; glassbox.yaml belongs to a \
                     project folder. Nothing was started.",
                    "Run the project folder instead",
                ));
            }
            (spec.project, _) =
                self.project_place(caller, &requested, folder, same_as.as_deref())?;
        }
        let binding = early
            .as_ref()
            .map(|f| (f, requested.as_str(), same_as.as_deref()));
        // The choice of box is checked again once its lock is held: the box
        // may have been removed or replaced while waiting (code review 3).
        for _ in 0..5 {
            let (id, seen, claim) = self.choose(caller.uid, &spec)?;
            let box_lock = self.box_lock(&id);
            let _box = lock(&box_lock);
            let Some(existing) = self.still_chosen(caller.uid, &spec, &id, seen.as_deref())? else {
                continue;
            };
            let result = self.run_locked(caller, request_id, spec, id, existing, began, binding);
            drop(claim);
            return result;
        }
        Err(Problem::new(
            format!(
                "The box {} kept changing while it was being started.",
                printable(&spec.name)
            ),
            "Try again in a moment",
        ))
    }

    /// Chooses the box a run is for. The names lock is held only for this,
    /// never while waiting for a box or doing slow work, so that one user's
    /// start or stop cannot hold up anyone else's (code review 4). Concurrent
    /// first runs of a new name agree on one id through a claim. Only the
    /// caller's own boxes are looked at: another user's box of the same
    /// project and name is a different box (RT3-1).
    fn choose(
        &self,
        owner: u32,
        spec: &RunSpec,
    ) -> Result<(String, Option<String>, Option<Claim<'_>>), Problem> {
        let mut names = lock(&self.names);
        let key = (owner, spec.project.clone(), spec.name.clone());
        let seen = self
            .rows()?
            .into_iter()
            .find(|r| named(r, owner, spec))
            .map(|r| r.id);
        if let Some(id) = seen {
            return Ok((id.clone(), Some(id), None));
        }
        // A claimed id that already has a record (a box made with it and
        // removed since) is retired: it must never be used again, or a later
        // run would take over that box's history (coordinator review CR-A).
        let reusable = match names.get(&key) {
            Some((id, _)) => !self.has_record(id)?,
            None => false,
        };
        let id = match names.get_mut(&key) {
            Some((id, holders)) if reusable => {
                *holders += 1;
                id.clone()
            }
            _ => {
                let id = random_id(8).map_err(|e| Problem::internal("make an identifier", e))?;
                names.insert(key.clone(), (id.clone(), 1));
                id
            }
        };
        Ok((
            id.clone(),
            None,
            Some(Claim {
                supervisor: self,
                key,
                id,
            }),
        ))
    }

    /// With the box's lock held: the current record of the chosen box, or
    /// `None` when the choice no longer holds and must be made again.
    #[allow(clippy::option_option)]
    fn still_chosen(
        &self,
        owner: u32,
        spec: &RunSpec,
        id: &str,
        seen: Option<&str>,
    ) -> Result<Option<Option<BoxRow>>, Problem> {
        let now = self.rows()?.into_iter().find(|r| named(r, owner, spec));
        let holds = choice_holds(
            seen,
            now.as_ref().map(|r| r.id.as_str()),
            id,
            self.has_record(id)?,
        );
        Ok(holds.then_some(now))
    }

    /// Whether any record, also of a removed box, has this id.
    fn has_record(&self, id: &str) -> Result<bool, Problem> {
        Ok(self
            .state
            .find(id)
            .map_err(|e| Problem::internal("read the box record", e))?
            .is_some())
    }

    /// The source of a run, pinned as the caller to find its project
    /// (audit item 1). When it cannot be, the check of the source below
    /// refuses the run with its own event; a run whose source can be pinned
    /// there but not here is refused with this reason (FAIL-1, FAIL-2).
    fn early_folder(&self, caller: &Caller, source: &str) -> Result<asking::Folder, Problem> {
        let cannot = |e: io::Error| {
            Problem::new(
                format!("The folder {} cannot be opened: {e}", printable(source)),
                "Check the path, and that your user may read it",
            )
        };
        let resolved = storage::resolve_as(caller, source).map_err(cannot)?;
        let pinned = storage::pin(&resolved).map_err(cannot)?;
        asking::Folder::of(&pinned)
    }

    /// The rest of a run, with the box's lock held.
    #[allow(clippy::too_many_arguments)]
    fn run_locked(
        self: &Arc<Self>,
        caller: &Caller,
        request_id: &str,
        mut spec: RunSpec,
        id: String,
        existing: Option<BoxRow>,
        began: Instant,
        binding: Result<(&asking::Folder, &str, Option<&str>), &Problem>,
    ) -> Result<(BoxInfo, StartTimings), Problem> {
        if let Some((box_id, timings)) = self
            .state
            .request(caller.uid, request_id)
            .map_err(|e| Problem::internal("look up the request", e))?
        {
            // A repeated request: report the first result (REL-3).
            let row = self.row(&box_id)?;
            return Ok((self.info(&row)?, timings));
        }
        // What this request causes is kept in the caller's own history: of
        // the box's project when the box exists. Before it does, in the
        // caller's `_clients`, naming the project in the reason, so that a
        // refused run naming a new project never makes a project history
        // (RT3-3; the per-user limit of projects holds for history too).
        let (target, in_project) = match &existing {
            Some(_) => (
                About {
                    owner: caller.uid,
                    project: spec.project.clone(),
                    box_id: id.clone(),
                    box_name: spec.name.clone(),
                },
                String::new(),
            ),
            None => (
                About {
                    box_name: spec.name.clone(),
                    ..About::client(caller.uid)
                },
                format!(" (box {} in project {})", spec.name, spec.project),
            ),
        };
        if let Some(row) = &existing {
            // Nobody, root included, replaces another user's box (owner
            // decision 2026-11-30): a run only ever finds its caller's own
            // box (`choose`), and another user's box of the same project and
            // name is a separate box that this run never touches (RT3-1).
            // Checked again here, failing closed; the failure becomes an
            // event through the request's answer (FAIL-1).
            if !policy::may_reuse_name(caller, row.owner_uid) {
                return Err(Problem::internal(
                    "choose the box to start",
                    "the box found is not the caller's",
                ));
            }
            if caller.role == Role::Agent && row.owner_role == Role::Human {
                self.bus.emit_limited(
                    caller.uid,
                    &target,
                    NewEvent::new(
                        Kind::DeniedApi,
                        "An agent tried to replace a box that a person started; this was refused.",
                        "Replace it yourself, or let the agent use another name",
                    )
                    .human(),
                    "core",
                );
                return Err(Problem::new(
                    "Agents may not replace a box started by a person.",
                    "Use another name with --name",
                ));
            }
        }

        // The owner of a box record never changes (DESIGN §4.2, §6.2; code
        // review 8, CR-B): a run reuses a box only of its own caller (checked
        // above), so everything stored or published under an id (lines,
        // events, run records, the live feed) always belongs to the owner its
        // record names, and a reader that checked its access once can read by
        // that id for as long as it likes.
        let source = self.check_source(caller, &spec, &target, &in_project)?;
        // The folder the project was chosen for is the one copied (audit
        // item 1): one swapped in between is refused, nothing started.
        let pinned = asking::Folder::of(&source)?;
        let same = binding.is_ok_and(|(f, _, _)| f.id() == pinned.id());
        if !same && !(caller.uid == 0 && pinned.owner != 0) {
            let problem = match binding {
                Err(early) => Problem::new(
                    format!(
                        "The folder {} could not be looked at to find its project: {} Nothing was \
                         started.",
                        printable(&pinned.path),
                        early.message
                    ),
                    early.fix.clone(),
                ),
                Ok(_) => Problem::new(
                    format!(
                        "The folder {} changed while the box was being started. Nothing was \
                         started.",
                        printable(&pinned.path)
                    ),
                    "Run it again",
                ),
            };
            self.bus.emit_limited(
                caller.uid,
                &target,
                NewEvent::new(
                    Kind::BoxStartFailed,
                    format!("The box did not start{in_project}. {}", problem.message),
                    problem.fix.clone(),
                ),
                "core",
            );
            return Err(problem.recorded());
        }
        // A new box that cannot be had (no free box user id, or the user's
        // limit) is refused before anything is done, a numbered project's
        // binding included (review 2026-12-06). Checked again below, where
        // the choice is saved.
        if existing.is_none() {
            let _names = lock(&self.names);
            if caller.uid != 0 {
                self.room_for_another(caller.uid, &spec.project)?;
            }
            self.free_slot()?;
        }
        // The file the run brings, and the network the box needs, before
        // anything is bound or kept (red-team R3: a refused run or a raw
        // client's invalid file binds nothing, so takes no project place).
        let incoming = self.precheck_project_file(caller, &spec, &target, &in_project, &source)?;
        self.net_admission(
            caller.uid,
            &spec.project,
            &spec.name,
            &id,
            incoming.as_ref(),
            spec.builds_for.is_some(),
        )
        .map_err(|problem| self.refused_start(caller, &target, &in_project, problem))?;
        // Bound now (F5: one step in the store); a binding changed since the
        // box was chosen above is refused rather than run under another name.
        if let Ok((folder, requested, same_as)) = binding {
            let (project, _) = self.bind_project(caller, requested, folder, same_as)?;
            if project != spec.project {
                return Err(Problem::new(
                    format!(
                        "Project {requested} changed while the box was being started. Nothing \
                         was started."
                    ),
                    "Run it again",
                ));
            }
        }
        // The answers about a build box's registry lines (C1, §4.6): a build
        // box's own, or those the app's run brought for its build box.
        let build_answers: Vec<paddock_api::Answer> = match &spec.builds_for {
            Some(_) => std::mem::take(&mut spec.answers),
            None => match spec.build.as_ref().and_then(|_| build_box_name(&spec.name)) {
                Some(name) => spec
                    .answers
                    .iter()
                    .filter(|a| a.box_name == name)
                    .cloned()
                    .collect(),
                None => Vec::new(),
            },
        };
        // The project file comes with the run, read by the client as the
        // caller (phase 2 design §4.3); it is not part of the box record.
        self.take_project_file(caller, &mut spec, &target, &in_project, &source)?;
        // C1: the dependencies are downloaded first, in the app's build box;
        // an earlier copy of the app keeps running meanwhile. A build that
        // fails starts nothing of the app.
        let built = match (&spec.build, &spec.builds_for) {
            (Some(build), None) => Some(
                self.build_first(caller, request_id, &spec, build, build_answers.clone())
                    .map_err(|problem| self.refused_start(caller, &target, &in_project, problem))?,
            ),
            _ => None,
        };

        // DESIGN §6.1: what an agent runs counts as not built here, whatever
        // its client says (RT1-3).
        let intended = if spec.untrusted || caller.role == Role::Agent {
            Tier::MicroVm
        } else {
            Tier::Namespace
        };
        let made = (|| -> Result<BoxRow, Problem> {
            if let Some(row) = &existing {
                self.stop_locked(&row.id)?;
            }
            // The new record never meets the old copy: an interruption from
            // here on leaves a box without any copy, which does not start
            // (code review 2).
            if existing.is_some() {
                storage::remove_tree(&BoxDirs::new(&self.settings.boxes_dir(), &id).app)
                    .map_err(|e| Problem::internal("remove the box's earlier copy", e))?;
            }
            // A new box of a user other than root in a project without
            // history gets room for it first (RT3-3). Not under the names
            // lock: the store writer does it one at a time, and may be slow.
            if existing.is_none() && caller.uid != 0 {
                self.make_room(caller.uid, &spec.project)?;
            }
            // The record exists before anything is built, so that a crash
            // leaves something to reconcile. Choosing a free user id and
            // saving it is one step under the names lock, so two new boxes
            // never get the same one.
            let names = lock(&self.names);
            if existing.is_none() && caller.uid != 0 {
                self.room_for_another(caller.uid, &spec.project)?;
            }
            let slot = match &existing {
                Some(row) => row.slot,
                None => self.free_slot()?,
            };
            let row = BoxRow {
                id: id.clone(),
                project: spec.project.clone(),
                name: spec.name.clone(),
                owner_uid: caller.uid,
                owner_gid: caller.gid,
                owner_role: caller.role,
                state: BoxState::Starting,
                wanted: true,
                restarts: existing.as_ref().map_or(0, |r| r.restarts),
                failures: 0,
                next_restart_ms: 0,
                slot,
                run: existing.as_ref().and_then(|r| r.run.clone()),
                closure: None,
                tier: TierInfo {
                    tier: Tier::Namespace,
                    intended,
                    weaker_because: Vec::new(),
                },
                problem: None,
                created_ms: existing.as_ref().map_or_else(now_ms, |r| r.created_ms),
                removed_ms: None,
                spec,
            };
            {
                let _rows = lock(&self.rows);
                self.state
                    .save_box(&row)
                    .map_err(|e| Problem::internal("save the box record", e))?;
            }
            drop(names);
            Ok(row)
        })();
        let row = made?;

        let started = (|| {
            // A build box's registry lines are decided once its record
            // exists, so that they can be approved by its name (§4.6).
            let building = netstate::build_of(&row);
            if building.is_some() {
                self.decide_build(caller, &row, &build_answers, &source)?;
            }
            let (uid, gid) = box_user(row.slot);
            let dirs = BoxDirs::new(&self.settings.boxes_dir(), &row.id);
            dirs.prepare(uid, gid)
                .map_err(|e| Problem::internal("create the box's folders", e))?;
            let copy_began = Instant::now();
            let copied = dirs
                .copy_project(&self.settings.shim, caller, &source, uid, gid)
                .map_err(|e| {
                    Problem::new(
                        format!("The project could not be copied into the box: {e}"),
                        "Make sure you can read every file in the project, then run again",
                    )
                })?;
            if !copied.skipped.is_empty() {
                let more = if copied.more > 0 {
                    format!(" and {} more", copied.more)
                } else {
                    String::new()
                };
                self.bus.emit(
                    &about(&row),
                    NewEvent::new(
                        Kind::CoreWarning,
                        format!(
                            "Sockets and device files of the project are not copied into the \
                             box: {}{more}.",
                            copied.skipped.join(", ")
                        ),
                        "Nothing to do, unless the app needs them; it can make its own",
                    ),
                );
            }
            // C1, §4.6: a build box keeps only the files its build needs,
            // never a secret; the app box gets what its build made.
            if let Some(ecosystem) = building {
                self.prepare_build_copy(&dirs, ecosystem, uid, gid)?;
            }
            if let Some(build) = &built {
                self.add_build_outputs(&dirs, build, uid, gid)?;
            }
            // Checked before it is put in place, so that an interrupted
            // start never runs an unchecked copy (DESIGN §6.2, FAIL-2).
            let inspection = self.inspect(&dirs.fresh())?;
            // A prebuilt program in the project is not built here either
            // (DESIGN §6.1), decided by the core from what the copy holds,
            // however the start command names it (RT1-3, RT2-3), and
            // recorded before the copy can be used (code review 2). The
            // core only ever raises the tier.
            if let Some(program) = &inspection.prebuilt {
                if row.tier.intended == Tier::Namespace {
                    self.update(&row.id, |r| r.tier.intended = Tier::MicroVm)?;
                    self.bus.emit(
                        &about(&row),
                        NewEvent::new(
                            Kind::CoreWarning,
                            format!(
                                "The project holds a program or library of machine code (an \
                                 ELF file: {}, perhaps more), which may not have been built \
                                 here, so the box runs as for a program not built here.",
                                printable(&program.display().to_string())
                            ),
                            "Nothing to do; see the tier of the box",
                        ),
                    );
                }
            }
            dirs.commit_copy()
                .map_err(|e| Problem::internal("put the project copy in place", e))?;
            let copy_ms = copy_began.elapsed().as_millis() as u64;
            if existing.is_some() {
                self.bus.emit(
                    &about(&row),
                    NewEvent::new(
                        Kind::CoreWarning,
                        "The box got a fresh copy of your project. Files the earlier box had \
                         saved inside itself were discarded.",
                        "Keeping saved data between versions arrives with specs in a later version",
                    ),
                );
            }
            self.start_run(&row.id, began, copy_ms)
        })();

        match started {
            Ok(timings) => {
                self.state
                    .remember_request(caller.uid, request_id, &row.id, &timings, now_ms())
                    .map_err(|e| Problem::internal("remember the request", e))?;
                let row = self.row(&row.id)?;
                Ok((self.info(&row)?, timings))
            }
            Err(problem) => {
                self.start_failed(&row.id, &problem, caller.uid)?;
                Err(problem.recorded())
            }
        }
    }

    /// `cause`: the user whose request failed (0 for glassbox's own
    /// restarts), whose budget the event is held to (RT2-1).
    fn start_failed(&self, id: &str, problem: &Problem, cause: u32) -> Result<(), Problem> {
        let row = self.row(id)?;
        self.bus.emit_limited(
            cause,
            &about(&row),
            NewEvent::new(
                Kind::BoxStartFailed,
                format!("The box did not start. {problem}"),
                problem.fix.clone(),
            )
            .human(),
            "supervisor",
        );
        self.update(id, |r| {
            r.state = BoxState::Failed;
            r.wanted = false;
            r.problem = Some(problem.message.clone());
        })?;
        Ok(())
    }

    /// The source policy (DESIGN §6.2), applied to the real location.
    /// `in_project` names the box and project in each event when `target`
    /// is the caller's `_clients` (the box does not exist yet).
    fn check_source(
        &self,
        caller: &Caller,
        spec: &RunSpec,
        target: &About,
        in_project: &str,
    ) -> Result<storage::Source, Problem> {
        let source = storage::resolve_as(caller, &spec.source).map_err(|e| {
            let problem = Problem::new(
                format!("The project cannot be opened: {e}"),
                "Check the path, and that your user may read it",
            );
            self.bus.emit_limited(
                caller.uid,
                target,
                NewEvent::new(
                    Kind::BoxStartFailed,
                    format!("The box did not start{in_project}. {}", problem.message),
                    problem.fix.clone(),
                ),
                "core",
            );
            problem.recorded()
        })?;
        // Held open from here on: the copy reads exactly this (SEC-1).
        let pinned = storage::pin(&source).map_err(|e| {
            let problem = Problem::new(
                format!("The project cannot be used: {e}"),
                "Make sure nobody changes the folders above the project while it starts, then \
                 run again",
            );
            self.bus.emit_limited(
                caller.uid,
                target,
                NewEvent::new(
                    Kind::DeniedFile,
                    format!("The box did not start{in_project}. {}", problem.message),
                    problem.fix.clone(),
                )
                .class(Class::Sensitive)
                .human(),
                "core",
            );
            problem.recorded()
        })?;
        let owner = pinned.owner;
        let passwd = fs::read_to_string("/etc/passwd")
            .map_err(|e| Problem::internal("read the list of users", e))?;
        let own = [
            self.settings.data_dir.clone(),
            self.settings.runtime_dir.clone(),
        ];
        policy::check_source(&source, owner, caller, &policy::home_folders(&passwd), &own)
            .map_err(|(class, problem)| {
                self.bus.emit_limited(
                    caller.uid,
                    target,
                    NewEvent::new(
                        Kind::DeniedFile,
                        format!("{}{in_project}", problem.message),
                        problem.fix.clone(),
                    )
                    .class(class)
                    .human(),
                    "policy",
                );
                problem.recorded()
            })?;
        Ok(pinned)
    }

    /// Looks through a fresh copy. A project must not carry key folders
    /// into the box, at any depth.
    fn inspect(&self, copy: &Path) -> Result<storage::Inspection, Problem> {
        let inspection = storage::inspect_copy(copy, policy::SECRET_FOLDERS)
            .map_err(|e| Problem::internal("look through the project copy", e))?;
        let Some(path) = &inspection.secret_folder else {
            return Ok(inspection);
        };
        let name = printable(&path.display().to_string());
        storage::remove_tree(copy).map_err(|e| Problem::internal("delete the project copy", e))?;
        Err(Problem::new(
            format!(
                "The project contains the folder {name}, which holds keys or passwords. A box \
                 may not see it without your approval, which this version cannot give."
            ),
            "Move that folder out of the project",
        ))
    }

    /// Makes the history of `project` for a new box of `owner`, deleting
    /// (counted, with an event) the least recently written histories of
    /// that user's projects without a box beyond the per-user limit of
    /// projects (RT3-3, Decisions "Limits per user").
    fn make_room(&self, owner: u32, project: &str) -> Result<(), Problem> {
        let keep: Vec<String> = self
            .rows()?
            .into_iter()
            .filter(|r| r.owner_uid == owner)
            .map(|r| r.project)
            .collect();
        let (done, wait) = sync_channel(1);
        let failed = |e: String| {
            Problem::new(
                format!("glassbox could not make room for the history of project {project}: {e}"),
                "Check the glassbox service log; remove boxes you no longer need",
            )
        };
        self.bus
            .jobs
            .send(Job::MakeRoom {
                owner,
                project: project.to_string(),
                keep,
                done,
            })
            .map_err(|_| failed("the store writer stopped".into()))?;
        wait.recv()
            .map_err(|e| e.to_string())
            .and_then(|r| r)
            .map_err(failed)
    }

    /// Whether a user other than root may have one more box, in `project`.
    fn room_for_another(&self, uid: u32, project: &str) -> Result<(), Problem> {
        let mine: Vec<BoxRow> = self
            .rows()?
            .into_iter()
            .filter(|r| r.owner_uid == uid)
            .collect();
        if mine.len() >= MAX_BOXES_PER_USER {
            return Err(Problem::new(
                format!("You already have {MAX_BOXES_PER_USER} boxes."),
                "Remove boxes you no longer need: glassbox rm <box>",
            ));
        }
        let projects: HashSet<&str> = mine.iter().map(|r| r.project.as_str()).collect();
        if !projects.contains(project) && projects.len() >= MAX_PROJECTS_PER_USER {
            return Err(Problem::new(
                format!("Your boxes are already in {MAX_PROJECTS_PER_USER} projects."),
                "Put the box into one of your projects with --project, or remove boxes you no \
                 longer need",
            ));
        }
        Ok(())
    }

    fn free_slot(&self) -> Result<u32, Problem> {
        let used: HashSet<u32> = self.rows()?.iter().map(|r| r.slot).collect();
        let mut taken = Vec::new();
        for file in ["/etc/subuid", "/etc/subgid"] {
            match fs::read_to_string(file) {
                Ok(text) => taken.extend(text.lines().filter_map(|l| {
                    let mut f = l.split(':').skip(1);
                    let start: u64 = f.next()?.parse().ok()?;
                    let count: u64 = f.next()?.parse().ok()?;
                    Some((start, start + count))
                })),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(Problem::internal("read the reserved user ids", e)),
            }
        }
        (0..BOX_SLOTS)
            .find(|slot| {
                let id = u64::from(box_user(*slot).0);
                !used.contains(slot) && !taken.iter().any(|(a, b)| (*a..*b).contains(&id))
            })
            .ok_or_else(|| {
                Problem::new(
                    "No free box user id is left.",
                    "Remove boxes you no longer need: glassbox rm <box>",
                )
            })
    }

    fn closure_for(&self, spec: &RunSpec) -> Result<PathBuf, Problem> {
        let fix = "Install the missing software with your package manager, then run again";
        let problem = |e: io::Error| {
            Problem::new(
                format!("The software the box needs could not be gathered: {e}"),
                fix,
            )
        };
        let mut packages = lock(&self.packages);
        let stale = match packages.as_ref() {
            Some(db) => db.stale().map_err(problem)?,
            None => true,
        };
        if stale {
            *packages = Some(PackageDb::load().map_err(problem)?);
        }
        let Some(db) = packages.as_mut() else {
            return Err(Problem::internal("read the package list", "not loaded"));
        };
        let mut roots = spec.packages.clone();
        for program in &spec.programs {
            roots.extend(db.program(program).map_err(problem)?);
        }
        for library in &spec.libraries {
            roots.extend(db.library(library).map_err(problem)?);
        }
        closure::build(db, &self.settings.closures_dir(), &roots).map_err(problem)
    }

    /// Builds the sandbox for a box whose files are in place and starts its
    /// monitor.
    fn start_run(
        self: &Arc<Self>,
        id: &str,
        began: Instant,
        copy_ms: u64,
    ) -> Result<StartTimings, Problem> {
        let row = self.row(id)?;
        let app = BoxDirs::new(&self.settings.boxes_dir(), &row.id).app;
        match fs::symlink_metadata(&app) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(Problem::internal(
                    "find the box's copy of the project",
                    "not a folder",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Problem::new(
                    "The box has no checked copy of the project: glassbox was interrupted while \
                     copying it.",
                    "Run it again with glassbox run",
                ))
            }
            Err(e) => return Err(Problem::internal("find the box's copy of the project", e)),
        }
        let resolve_began = Instant::now();
        let closure = self.closure_for(&row.spec)?;
        let resolve_ms = resolve_began.elapsed().as_millis() as u64;
        let run = random_id(8).map_err(|e| Problem::internal("make an identifier", e))?;
        let (uid, gid) = box_user(row.slot);
        let dirs = BoxDirs::new(&self.settings.boxes_dir(), &row.id);
        dirs.prepare(uid, gid)
            .map_err(|e| Problem::internal("create the box's folders", e))?;
        let mut env: Vec<(String, String)> = [
            ("PATH", "/usr/local/bin:/usr/bin:/bin"),
            ("HOME", "/home/app"),
            ("TMPDIR", "/tmp"),
            ("LANG", "C.UTF-8"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        for (key, value) in &row.spec.env {
            env.retain(|(k, _)| k != key);
            env.push((key.clone(), value.clone()));
        }
        let limits = row.spec.limits;
        // Wired when its project file mentions it (OD-E); the module has
        // applied its project before the box is built (§1.5, §2).
        let plan = match self.wiring_plan(&row) {
            Ok(plan) => plan,
            Err((problem, key)) => {
                if let Some(key) = key {
                    self.net_detach(key, &about(&row));
                }
                return Err(problem);
            }
        };
        let network = match (&plan, &self.ip) {
            (Some(_), Some(ip)) => Some(ShimNet { ip: ip.clone() }),
            _ => None,
        };
        let config = ShimConfig {
            run: run.clone(),
            box_id: row.id.clone(),
            socket: self.settings.socket(&run),
            cgroup_root: self.settings.cgroup_root.clone(),
            init: self.settings.init.clone(),
            uid,
            gid,
            sandbox: BoxConfig {
                hostname: row.name.clone(),
                closure: closure.clone(),
                stage: dirs.stage,
                app: dirs.app,
                crash: dirs.crash,
                cache: dirs.cache,
                argv: row.spec.command.clone(),
                env,
                tmp_bytes: limits.tmp_bytes,
                strict: row.tier.intended != row.tier.tier,
                fs_rules: FsRules::default(),
                network: None,
            },
            limits: CgroupLimits {
                memory_bytes: limits.memory_bytes,
                cpus: limits.cpus,
                pids: limits.pids,
            },
            buffer_lines: self.settings.buffer_lines,
            stall_ms: self.settings.monitor_stall_ms,
            monitor_cpus: self.settings.monitor_cpus,
            network,
        };
        // Recorded before the monitor exists, so that it is never mistaken
        // for an orphan.
        self.update(id, |r| {
            r.run = Some(run.clone());
            r.closure = Some(closure.clone());
        })?;
        let mut record = RunRecord {
            run: run.clone(),
            started_ms: now_ms(),
            exit: None,
            lines_total: 0,
            lines_lost: 0,
            last_lines: Vec::new(),
            crash_reports: Vec::new(),
            timings: StartTimings::default(),
        };
        self.save_run(id, &record)?;

        let (child, startup) = match self.spawn_monitor(&config, plan) {
            Ok(started) => started,
            Err(problem) => {
                if let Some(plan) = &plan {
                    self.net_detach(plan.key, &about(&row));
                }
                return Err(problem);
            }
        };
        let watched = about(&self.row(id)?);
        lock(&self.monitors).push((watched, child));
        if let (Some(plan), Startup::Failed { .. }) = (&plan, &startup) {
            // The app never ran; whatever the module made goes (§2).
            self.net_detach(plan.key, &about(&row));
        }
        let (sandbox_ms, degraded) =
            match startup {
                Startup::Ready {
                    sandbox_ms,
                    degraded,
                } => (sandbox_ms, degraded),
                Startup::Failed { stage, error } if stage == "network" => {
                    return Err(Problem::new(
                        format!(
                            "The box could not be connected to its project's network: {error}. \
                             Nothing of the app ran."
                        ),
                        MODULE_FIX_SHORT,
                    ))
                }
                Startup::Failed { stage, error } => return Err(Problem::new(
                    format!(
                        "Building the box's protection failed at the step \"{stage}\": {error}. \
                         Nothing of the app ran."
                    ),
                    match stage.as_str() {
                        "start the app" => "Check the start command; see glassbox check",
                        "resource limits" => {
                            "Check the limits you gave, and that cgroup v2 works (glassbox check)"
                        }
                        _ => "Run glassbox check to see what this machine supports",
                    },
                )),
            };
        let timings = StartTimings {
            resolve_ms,
            copy_ms,
            sandbox_ms,
            total_ms: began.elapsed().as_millis() as u64,
        };
        record.timings = timings;
        self.save_run(id, &record)?;

        let mut weaker = Vec::new();
        if row.tier.intended == Tier::MicroVm {
            weaker.push(
                "This program was not built here, so it should run in a microvm, which this \
                 version does not have yet. It runs in a namespace box with the stricter profile."
                    .to_string(),
            );
        }
        weaker.extend(degraded);
        let row = self.update(id, |r| {
            r.state = BoxState::Running;
            r.problem = None;
            r.tier.weaker_because = weaker.clone();
        })?;
        let target = about(&row);
        self.bus.emit_from(
            &target,
            NewEvent::new(
                Kind::BoxStarted,
                format!(
                    "Started in a {} box. It sees a copy of your project, the software it needs, \
                     and private temporary space; changes it makes stay in the box. {} It may \
                     use {} of memory and {} processes.",
                    row.tier.tier.name(),
                    match &plan {
                        Some(plan) => format!(
                            "It is connected to its project's network as {}, and reaches only \
                             what the project file allows.",
                            plan.address
                        ),
                        None => "It has no network yet.".to_string(),
                    },
                    util::human_bytes(limits.memory_bytes),
                    limits.pids
                ),
                "Nothing to do",
            ),
            "supervisor",
        );
        self.bus.emit_from(
            &target,
            NewEvent::new(
                Kind::GrantApproved,
                "glassbox allowed these safe items by itself: certificate authorities, time \
                 zones and language settings.",
                "Nothing to do",
            )
            .class(Class::Safe),
            "policy",
        );
        for reason in &weaker {
            self.bus.emit_from(
                &target,
                NewEvent::new(
                    Kind::TierDegraded,
                    reason.clone(),
                    "Only run programs you trust this way; see glassbox check",
                )
                .human(),
                "supervisor",
            );
        }
        if let Some(port) = row.spec.port {
            self.bus.emit_from(
                &target,
                NewEvent::new(
                    Kind::CoreWarning,
                    format!(
                        "The app is expected to listen on port {port}, but boxes have no network \
                         yet, so only programs inside the box can reach it."
                    ),
                    "Networking arrives in the next version",
                ),
                "supervisor",
            );
        }
        for (reason, fix) in &row.spec.warnings {
            self.bus.emit_from(
                &target,
                NewEvent::new(Kind::CoreWarning, reason.clone(), fix.clone()),
                "check",
            );
        }
        self.attach(&row.id, &run);
        Ok(timings)
    }

    /// Starts a box's monitor. Its standard input is a socket of the core
    /// (control): the configuration goes over it, and, for a wired box, the
    /// monitor's wiring request comes back over it (§2 steps 1-3).
    fn spawn_monitor(
        self: &Arc<Self>,
        config: &ShimConfig,
        plan: Option<WiringPlan>,
    ) -> Result<(Child, Startup), Problem> {
        let internal = |e: io::Error| Problem::internal("start watching the box", e);
        let (control, theirs) = UnixStream::pair().map_err(internal)?;
        let mut command = Command::new(&self.settings.shim);
        command
            .arg("shim")
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
            .stdout(Stdio::piped());
        // SAFETY: setsid is async-signal-safe. The monitor gets its own
        // session so that stopping the core does not signal it (REL-1).
        unsafe {
            command.pre_exec(|| {
                paddock_isolation_ns::sys::reset_signals()?;
                paddock_isolation_ns::sys::cvt(libc::setsid()).map(drop)
            });
        }
        let mut child = command.spawn().map_err(internal)?;
        // The child holds its own copy now.
        drop(command);
        let answer = (|| {
            paddock_api::plugin::fdio::send_message(&control, config, &[])?;
            match plan {
                Some(plan) => {
                    let supervisor = self.clone();
                    std::thread::Builder::new()
                        .name("wiring".into())
                        .spawn(move || supervisor.serve_wiring(control, plan))?;
                }
                // Nothing more to say; the monitor sees the end.
                None => drop(control),
            }
            let output = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("no output pipe"))?;
            let (send, receive) = sync_channel(1);
            std::thread::spawn(move || {
                let read =
                    paddock_api::read_message::<Startup>(&mut BufReader::new(output), MAX_MESSAGE);
                if send.send(read).is_err() {
                    crate::events::log("core.error: the process watching a box answered too late");
                }
            });
            match receive.recv_timeout(START_TIMEOUT) {
                Ok(read) => read?.ok_or_else(|| io::Error::other("it ended without saying why")),
                Err(RecvTimeoutError::Timeout) => {
                    Err(io::Error::other("it did not answer in time"))
                }
                Err(RecvTimeoutError::Disconnected) => {
                    Err(io::Error::other("it could not be read"))
                }
            }
        })();
        match answer {
            Ok(startup) => Ok((child, startup)),
            Err(e) => {
                let mut problem = internal(e);
                if let Err(kill) = child.kill().and_then(|()| child.wait().map(drop)) {
                    problem.message =
                        format!("{} (and it could not be ended: {kill})", problem.message);
                }
                let cgroup = Cgroup::of_box(&self.settings.cgroup_root, &config.box_id);
                if let Err(left) = cgroup.kill_and_remove() {
                    problem.message = format!("{} (cleanup failed: {left})", problem.message);
                }
                Err(problem)
            }
        }
    }

    // ---- listening to monitors -----------------------------------------

    /// Starts listening to the monitor of a run, unless that already happens.
    fn attach(self: &Arc<Self>, box_id: &str, run: &str) {
        {
            let mut links = lock(&self.links);
            if links.get(box_id).is_some_and(|l| l.run == run) {
                return;
            }
            links.insert(
                box_id.to_string(),
                Link {
                    run: run.to_string(),
                    ack: None,
                },
            );
        }
        let supervisor = self.clone();
        let (id, run_id) = (box_id.to_string(), run.to_string());
        let spawned = std::thread::Builder::new()
            .name(format!("box-{id}"))
            .spawn(move || {
                // Released also if listening panics, so that the next
                // reconciliation watches the box again.
                let release = Release {
                    supervisor: &supervisor,
                    id: &id,
                    run: &run_id,
                };
                release.supervisor.listen(&id, &run_id);
            });
        if let Err(e) = spawned {
            // The next reconciliation tries again.
            lock(&self.links).remove(box_id);
            self.bus.internal_error(&About::core(), "watch a box", e);
        }
    }

    /// Receives from one monitor until its run is stored.
    fn listen(self: &Arc<Self>, box_id: &str, run: &str) {
        let socket = self.settings.socket(run);
        let mut refused = 0;
        loop {
            // Another run replaced this one.
            if lock(&self.links).get(box_id).is_none_or(|l| l.run != run) {
                return;
            }
            let stream = match UnixStream::connect(&socket) {
                Ok(s) => s,
                // A passing fault on this side, such as too many open files,
                // says nothing about the box (code review 12).
                Err(error) if !monitor_gone(&error) => {
                    self.bus
                        .internal_error(&About::core(), "reach a box", error);
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
                Err(error) => {
                    refused += 1;
                    if refused < 3 {
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                    if let Err(e) = self.vanished(box_id, run, &error) {
                        self.bus
                            .internal_error(&About::core(), "record a vanished box", e);
                    }
                    return;
                }
            };
            refused = 0;
            match self.converse(box_id, run, stream) {
                Ok(true) => return,
                Ok(false) => std::thread::sleep(Duration::from_millis(500)),
                Err(problem) => {
                    self.bus
                        .internal_error(&About::core(), "follow a box", problem);
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }

    /// One connection. `Ok(true)` when the run is over and stored.
    fn converse(&self, box_id: &str, run: &str, stream: UnixStream) -> Result<bool, Problem> {
        let internal = |e: io::Error| Problem::internal("hear from a box", e);
        let ack = AckHandle::new(stream.try_clone().map_err(internal)?).map_err(internal)?;
        if let Some(link) = lock(&self.links).get_mut(box_id) {
            link.ack = Some(ack.clone());
        }
        let row = self.row(box_id)?;
        let target = about(&row);
        if !row.wanted {
            self.send_stop(&ack)?;
        }
        let writer_gone = || Problem::internal("store box output", "the store writer stopped");
        let mut reader = BufReader::new(stream);
        loop {
            let message = match paddock_api::read_message::<FromShim>(&mut reader, MAX_MESSAGE) {
                Ok(Some(m)) => m,
                // The monitor closed the connection, or storing failed and we
                // closed it; connect again.
                Ok(None) => return Ok(false),
                Err(e) if ack.poisoned() || e.kind() != io::ErrorKind::InvalidData => {
                    return Ok(false)
                }
                Err(e) => return Err(internal(e)),
            };
            match message {
                FromShim::Lines { lines } => {
                    self.bus
                        .jobs
                        .send(Job::Lines {
                            owner: target.owner,
                            project: target.project.clone(),
                            box_id: box_id.to_string(),
                            lines: lines.clone(),
                            ack: ack.clone(),
                        })
                        .map_err(|_| writer_gone())?;
                    // Queued for storing first, so a new viewer that asks the
                    // store to catch up cannot miss them.
                    self.bus.hub.lines(box_id, &lines);
                }
                FromShim::Listening { ports } => {
                    let mut ports = ports;
                    ports.truncate(netview::MAX_LISTENING);
                    lock(&self.listening).insert(box_id.to_string(), (run.to_string(), ports));
                }
                FromShim::Lost { total } => {
                    if let Some(mut record) = self.run_record(run)? {
                        record.lines_lost = record.lines_lost.max(total);
                        self.save_run(box_id, &record)?;
                    }
                }
                FromShim::Event { seq, draft } => {
                    let event = self.bus.compose(
                        &target,
                        NewEvent {
                            kind: draft.kind,
                            reason: draft.reason,
                            suggested_fix: draft.suggested_fix,
                            class: draft.class,
                            requires_human: draft.requires_human,
                        },
                        "supervisor",
                        draft.time,
                    );
                    crate::events::service_log(&event);
                    self.bus.hub.event(box_id, &event);
                    self.bus
                        .jobs
                        .send(Job::Event {
                            owner: target.owner,
                            box_id: box_id.to_string(),
                            event,
                            dedupe: Some(format!("{run}:{seq}")),
                            ack: Some((ack.clone(), seq)),
                        })
                        .map_err(|_| writer_gone())?;
                }
                FromShim::Finished(finished) => {
                    // Only this connection matters: trouble storing another
                    // project must not hold back this box.
                    if !self.bus.sync() || ack.poisoned() {
                        ack.disconnect();
                        return Ok(false);
                    }
                    self.finished(box_id, run, *finished)?;
                    ack.send(&ToShim::FinishedStored).map_err(internal)?;
                    return Ok(true);
                }
            }
        }
    }

    /// Records the end of a run and decides what happens next.
    fn finished(&self, box_id: &str, run: &str, finished: Finished) -> Result<(), Problem> {
        let Some(mut record) = self.run_record(run)? else {
            return Ok(()); // the box was removed
        };
        if record
            .exit
            .as_ref()
            .is_some_and(|e| e.code.is_some() || e.signal.is_some())
        {
            return Ok(()); // already stored; the monitor missed the answer
        }
        record.exit = Some(finished.exit.clone());
        record.last_lines = finished.last_lines;
        record.crash_reports = finished.crash_reports;
        record.lines_total = finished.lines_total;
        record.lines_lost = finished.lines_lost;
        self.save_run(box_id, &record)?;

        let row = self.row(box_id)?;
        // An old run's end leaves the network alone: the key is the box's,
        // so a newer run uses it now (I5), and `rm` detaches a removed box.
        if !is_current_run(&row, run) {
            return Ok(());
        }
        // The run is over and its group gone: the module lets go (§2).
        self.net_ended(&row);
        let exit = finished.exit;
        let (reason, fix) = describe_exit(&row.name, &exit, &record.last_lines);
        let ran = exit.at_ms.saturating_sub(record.started_ms);
        let target = about(&row);
        self.update(box_id, |r| {
            let stopped = !r.wanted;
            let next = after_exit(r.wanted, r.spec.restart, r.failures, exit.success(), ran);
            let mut event = if stopped {
                NewEvent::new(
                    Kind::Exited,
                    "The app ended because the box was stopped.",
                    "Nothing to do",
                )
            } else if next.gave_up {
                NewEvent::new(
                    Kind::Exited,
                    format!(
                        "{reason} It failed {MAX_FAILURES} restarts in a row, so glassbox \
                         stopped trying."
                    ),
                    fix.clone(),
                )
            } else {
                NewEvent::new(Kind::Exited, reason.clone(), fix.clone())
            };
            if !stopped && !exit.success() && next.state != BoxState::Restarting {
                event = event.human();
            }
            self.bus.emit_from(&target, event, "supervisor");
            r.state = next.state;
            r.wanted = next.wanted;
            r.failures = next.failures;
            r.next_restart_ms = now_ms() + next.delay_ms;
        })?;
        Ok(())
    }

    /// The monitor of a running box is gone without a word: the machine
    /// restarted or the monitor was killed.
    fn vanished(&self, box_id: &str, run: &str, error: &io::Error) -> Result<(), Problem> {
        let row = self.row(box_id)?;
        if row.run.as_deref() == Some(run) && row.state.is_final() {
            return match fs::remove_file(self.settings.socket(run)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    Err(Problem::internal("remove a stale socket", e))
                }
                _ => Ok(()),
            };
        }
        if row.run.as_deref() != Some(run)
            || !matches!(row.state, BoxState::Running | BoxState::Starting)
        {
            return Ok(());
        }
        // Why it stopped, if the monitor could say.
        self.record_faults();
        let cgroup = Cgroup::of_box(&self.settings.cgroup_root, box_id);
        cgroup
            .kill_and_remove()
            .map_err(|e| Problem::internal("end the leftovers of a box", e))?;
        self.net_ended(&row);
        match fs::remove_file(self.settings.socket(run)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(Problem::internal("remove a stale socket", e))
            }
            _ => {}
        }
        if let Some(mut record) = self.run_record(run)? {
            record.exit = Some(ExitInfo {
                code: None,
                signal: None,
                oom: false,
                memory_peak: 0,
                at_ms: now_ms(),
            });
            self.save_run(box_id, &record)?;
        }
        let row = self.update(box_id, |r| {
            if !r.wanted {
                r.state = BoxState::Stopped;
            } else if r.spec.restart == RestartPolicy::OnFailure {
                r.state = BoxState::Restarting;
                r.next_restart_ms = now_ms();
            } else {
                r.state = BoxState::Exited;
                r.wanted = false;
            }
        })?;
        let target = about(&row);
        self.bus.emit_from(
            &target,
            NewEvent::new(
                Kind::CoreError,
                format!(
                    "The box stopped while glassbox was not watching it, for example because the \
                     machine restarted or glassbox's watch over it was killed ({error})."
                ),
                if row.state == BoxState::Restarting {
                    "Nothing to do: the box is being started again"
                } else {
                    "Start it again with glassbox run"
                },
            )
            .human(),
            "supervisor",
        );
        self.bus.emit_from(
            &target,
            NewEvent::new(
                Kind::LogsLost,
                "Output the box had not yet delivered is lost; how many lines cannot be known.",
                "Check the app's own files if it keeps any",
            ),
            "supervisor",
        );
        Ok(())
    }

    // ---- stopping and removing -----------------------------------------

    fn send_stop(&self, ack: &AckHandle) -> Result<(), Problem> {
        let message = ToShim::Stop {
            grace_ms: self.settings.stop_grace_ms,
        };
        if let Err(e) = ack.send(&message) {
            // The caller falls back to killing the box.
            self.bus
                .internal_error(&About::core(), "ask a box to stop", e);
            ack.disconnect();
        }
        Ok(())
    }

    fn wait_until_final(&self, id: &str, limit: Duration) -> Result<bool, Problem> {
        let deadline = Instant::now() + limit;
        loop {
            if self.row(id)?.state.is_final() {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// Stops a box. The caller holds its lock. Returns false when it was not
    /// running.
    fn stop_locked(&self, id: &str) -> Result<bool, Problem> {
        let before = self.row(id)?;
        let was_active = !before.state.is_final();
        let row = self.update(id, |r| r.wanted = false)?;
        if !was_active {
            return Ok(false);
        }
        let ack = lock(&self.links).get(id).and_then(|l| l.ack.clone());
        if row.state == BoxState::Running {
            if let Some(ack) = &ack {
                self.send_stop(ack)?;
                let grace = Duration::from_millis(self.settings.stop_grace_ms);
                if self.wait_until_final(id, grace + Duration::from_secs(5))? {
                    return Ok(true);
                }
            }
        }
        // No monitor to ask, or it could not finish in time.
        let cgroup = Cgroup::of_box(&self.settings.cgroup_root, id);
        if cgroup.exists() {
            cgroup
                .kill()
                .map_err(|e| Problem::internal("kill the box", e))?;
        }
        if row.state != BoxState::Running || !self.wait_until_final(id, Duration::from_secs(5))? {
            self.update(id, |r| r.state = BoxState::Stopped)?;
        }
        Ok(true)
    }

    /// With the box's lock held: the box as it is now, if the caller may
    /// still act on it (code review 3). A record's owner never changes, so
    /// this is a fail-closed check of the rule, not the rule itself.
    fn recheck(&self, caller: &Caller, target: &BoxRef, id: &str) -> Result<BoxRow, Problem> {
        let row = self.row(id)?;
        if !policy::may_access(caller, row.owner_uid) {
            return Err(Problem::new(
                format!("There is no box called {}.", printable(&target.name)),
                "See your boxes with glassbox ps",
            ));
        }
        Ok(row)
    }

    pub fn stop(&self, caller: &Caller, target: &BoxRef) -> Result<String, Problem> {
        let row = self.resolve(caller, target, false)?;
        let box_lock = self.box_lock(&row.id);
        let _box = lock(&box_lock);
        let row = self.recheck(caller, target, &row.id)?;
        if !self.stop_locked(&row.id)? {
            return Ok(format!("{} was not running.", row.name));
        }
        self.bus.emit_from(
            &about(&row),
            NewEvent::new(
                Kind::BoxStopped,
                format!("Stopped by user {}.", caller.uid),
                "Start it again with glassbox run",
            ),
            "supervisor",
        );
        Ok(format!("{} is stopped.", row.name))
    }

    /// Deletes a box. Its events and the last run record are kept for the
    /// retention time; everything else goes. Another user's box (only root
    /// reaches one) is deleted only when `confirmed_owner` names its owner;
    /// an agent can never confirm (owner decision 2026-11-30, SEC-7).
    pub fn remove(
        &self,
        caller: &Caller,
        target: &BoxRef,
        confirmed_owner: Option<u32>,
    ) -> Result<String, Problem> {
        let row = match self.resolve(caller, target, false) {
            Ok(row) => row,
            Err(problem) => {
                // Removing what was just removed succeeds (REL-3).
                return match self.resolve(caller, target, true) {
                    Ok(gone) if gone.removed_ms.is_some() => {
                        Ok(format!("{} was already removed.", gone.name))
                    }
                    _ => Err(problem),
                };
            }
        };
        let box_lock = self.box_lock(&row.id);
        let _box = lock(&box_lock);
        if self.row(&row.id)?.removed_ms.is_some() {
            return Ok(format!("{} was already removed.", row.name));
        }
        let row = self.recheck(caller, target, &row.id)?;
        // Decided with the box's lock held and before anything is stopped:
        // without a confirmation nothing of the box is touched (FAIL-2).
        let refusal = match policy::removal(caller, row.owner_uid, confirmed_owner, target.owner) {
            policy::Removal::Allowed => None,
            policy::Removal::NeedsConfirmation => Some((
                format!(
                    "The box {} in project {} belongs to user {}; deleting another user's box \
                     needs a confirmation that names that user. Nothing was stopped or deleted.",
                    printable(&row.name),
                    printable(&row.project),
                    row.owner_uid
                ),
                format!(
                    "Run glassbox rm {} --user {} and confirm (in scripts add --yes), or only \
                     stop it with glassbox stop",
                    printable(&row.name),
                    row.owner_uid
                ),
                false,
            )),
            policy::Removal::AgentRefused => Some((
                format!(
                    "An agent may not delete another user's box ({} in project {}, of user {}). \
                     Nothing was stopped or deleted.",
                    printable(&row.name),
                    printable(&row.project),
                    row.owner_uid
                ),
                "Ask a person to remove it".to_string(),
                true,
            )),
        };
        if let Some((message, fix, human)) = refusal {
            let event = NewEvent::new(
                Kind::DeniedApi,
                format!("rm was refused: {message}"),
                fix.clone(),
            );
            self.bus.emit_limited(
                caller.uid,
                &About {
                    owner: caller.uid,
                    project: row.project.clone(),
                    box_id: row.id.clone(),
                    box_name: row.name.clone(),
                },
                if human { event.human() } else { event },
                "core",
            );
            return Err(Problem::new(message, fix));
        }
        self.stop_locked(&row.id)?;
        self.delete_box_locked(&row)?;
        self.update(&row.id, |r| {
            r.state = BoxState::Removed;
            r.wanted = false;
            r.removed_ms = Some(now_ms());
            r.closure = None;
        })?;
        // In the owner's own history, also when root removed it.
        let who = if caller.uid == row.owner_uid {
            format!("Removed by user {}.", caller.uid)
        } else {
            format!(
                "Removed by user {}, who confirmed deleting a box of another user.",
                caller.uid
            )
        };
        self.bus.emit_from(
            &about(&row),
            NewEvent::new(
                Kind::BoxRemoved,
                format!(
                    "{who} Its files and logs are deleted; the record of its last run is kept \
                     for a while."
                ),
                "Nothing to do",
            ),
            "supervisor",
        );
        {
            let _packages = lock(&self.packages);
            // Closures chosen by a start in progress are recorded under this
            // same lock order, so only truly unused ones are removed.
            let keep: Vec<PathBuf> = self.rows()?.into_iter().filter_map(|r| r.closure).collect();
            let starting = self.rows()?.iter().any(|r| r.state == BoxState::Starting);
            if !starting {
                closure::collect_garbage(&self.settings.closures_dir(), &keep)
                    .map_err(|e| Problem::internal("delete system files that no box uses", e))?;
            }
        }
        Ok(format!("{} is removed.", row.name))
    }

    /// With the box's lock held and the box stopped: deletes everything of
    /// it but its record, its events and its last run record. The record is
    /// marked removed by the caller.
    fn delete_box_locked(&self, row: &BoxRow) -> Result<(), Problem> {
        // A monitor still holding unstored output is told to give up; the
        // output is being deleted anyway.
        let link = lock(&self.links).remove(&row.id);
        if let Some(ack) = link.and_then(|l| l.ack) {
            if ack.send(&ToShim::FinishedStored).is_err() {
                ack.disconnect(); // it has already gone
            }
        }
        Cgroup::of_box(&self.settings.cgroup_root, &row.id)
            .kill_and_remove()
            .map_err(|e| Problem::internal("remove the box's resource limits", e))?;
        self.net_removed(row);
        storage::remove_tree(&BoxDirs::new(&self.settings.boxes_dir(), &row.id).base)
            .map_err(|e| Problem::internal("delete the box's files", e))?;
        let (done, wait) = sync_channel(1);
        self.bus
            .jobs
            .send(Job::DeleteLogs {
                owner: row.owner_uid,
                project: row.project.clone(),
                box_id: row.id.clone(),
                done,
            })
            .map_err(|_| Problem::internal("delete the box's logs", "the store writer stopped"))?;
        wait.recv()
            .map_err(|e| e.to_string())
            .and_then(|r| r)
            .map_err(|e| Problem::internal("delete the box's logs", e))?;
        self.state
            .keep_last_run_only(&row.id)
            .map_err(|e| Problem::internal("tidy the run records", e))?;
        Ok(())
    }

    // ---- reconciliation --------------------------------------------------

    /// Makes reality match the desired state (REL-2). Called at start and
    /// then every second; every step can be repeated safely.
    pub fn reconcile(self: &Arc<Self>) {
        self.reap_monitors();
        self.record_faults();
        if let Err(e) =
            cgroup::remove_idle_monitor_groups(&self.settings.cgroup_root, MONITOR_GROUP_AGE)
        {
            self.bus
                .internal_error(&About::core(), "tidy up after boxes that ended", e);
        }
        let rows = match self.rows() {
            Ok(r) => r,
            Err(e) => {
                self.bus
                    .internal_error(&About::core(), "check the boxes", e);
                return;
            }
        };
        for row in &rows {
            let box_lock = self.box_lock(&row.id);
            let _box = match box_lock.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::Poisoned(p)) => unpoison(p),
                Err(TryLockError::WouldBlock) => continue, // being worked on
            };
            if let Err(problem) = self.converge(&row.id) {
                self.bus
                    .internal_error(&about(row), "bring the box to its wanted state", problem);
            }
        }
        if let Err(problem) = self.remove_orphans() {
            self.bus
                .internal_error(&About::core(), "look for leftover boxes", problem);
        }
        // After the boxes: one found dead above is owed its Detach now.
        self.retry_detaches();
        self.release_held();
    }

    fn converge(self: &Arc<Self>, id: &str) -> Result<(), Problem> {
        let row = self.row(id)?;
        if row.removed_ms.is_some() {
            return Ok(());
        }
        let monitor_there = || {
            row.run
                .as_ref()
                .is_some_and(|run| UnixStream::connect(self.settings.socket(run)).is_ok())
        };
        let linked = lock(&self.links).contains_key(id);
        match row.state {
            BoxState::Running => {
                if let Some(run) = &row.run {
                    if !linked {
                        self.attach(id, run);
                    } else if !row.wanted {
                        let ack = lock(&self.links).get(id).and_then(|l| l.ack.clone());
                        if let Some(ack) = ack {
                            self.send_stop(&ack)?;
                        }
                    }
                }
            }
            // The core ended in the middle of a start.
            BoxState::Starting => {
                if monitor_there() {
                    self.update(id, |r| r.state = BoxState::Running)?;
                } else if row.wanted {
                    self.update(id, |r| {
                        r.state = BoxState::Restarting;
                        r.next_restart_ms = now_ms();
                    })?;
                } else {
                    self.update(id, |r| r.state = BoxState::Stopped)?;
                }
            }
            BoxState::Restarting => {
                if !row.wanted {
                    self.update(id, |r| r.state = BoxState::Stopped)?;
                } else if now_ms() >= row.next_restart_ms {
                    self.restart(id)?;
                }
            }
            // A monitor that has not heard that its run is stored.
            BoxState::Exited | BoxState::Failed | BoxState::Stopped => {
                if let Some(run) = &row.run {
                    if !linked && self.settings.socket(run).exists() {
                        self.attach(id, run);
                    }
                }
            }
            BoxState::Removed => {}
        }
        Ok(())
    }

    fn restart(self: &Arc<Self>, id: &str) -> Result<(), Problem> {
        let row = self.update(id, |r| {
            r.state = BoxState::Starting;
            r.restarts += 1;
        })?;
        self.bus.emit_from(
            &about(&row),
            NewEvent::new(
                Kind::Restarted,
                format!("Starting the box again (restart {}).", row.restarts),
                format!("See why it ended: glassbox why {}", row.name),
            ),
            "supervisor",
        );
        let Err(problem) = self.start_run(id, Instant::now(), 0) else {
            return Ok(());
        };
        if row.failures >= MAX_FAILURES {
            return self.start_failed(id, &problem, 0);
        }
        self.bus.emit_from(
            &about(&row),
            NewEvent::new(
                Kind::BoxStartFailed,
                format!("The restart failed and will be tried again. {problem}"),
                problem.fix.clone(),
            ),
            "supervisor",
        );
        self.update(id, |r| {
            r.state = BoxState::Restarting;
            r.next_restart_ms = now_ms() + (1000 << r.failures);
            r.failures += 1;
        })?;
        Ok(())
    }

    /// Ends monitors and resource groups that no box record accounts for.
    fn remove_orphans(&self) -> Result<(), Problem> {
        let internal = |e: io::Error| Problem::internal("look for leftover boxes", e);
        // Listed before the records are read: a box appearing in between is in
        // the records.
        let list = |dir: PathBuf| -> io::Result<Vec<PathBuf>> {
            fs::read_dir(dir)?.map(|e| e.map(|e| e.path())).collect()
        };
        let sockets = list(self.settings.sockets_dir()).map_err(internal)?;
        let groups = list(self.settings.cgroup_root.join("boxes")).map_err(internal)?;
        let rows = self.rows()?;
        for socket in sockets {
            // Failure reports are handled by `record_faults`.
            if socket.extension() != self.settings.socket("x").extension() {
                continue;
            }
            let run = socket.file_stem().map(|s| s.to_string_lossy().into_owned());
            if rows.iter().any(|r| r.run == run) {
                continue;
            }
            match UnixStream::connect(&socket) {
                Ok(stream) => {
                    let ack = AckHandle::new(stream).map_err(internal)?;
                    for message in [ToShim::Stop { grace_ms: 0 }, ToShim::FinishedStored] {
                        if ack.send(&message).is_err() {
                            break; // it ended while we were talking
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => match fs::remove_file(&socket) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(internal(e)),
                    _ => {}
                },
            }
        }
        for path in groups.into_iter().filter(|p| p.is_dir()) {
            let id = path
                .file_name()
                .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
            if rows.iter().any(|r| r.id == id) {
                continue;
            }
            Cgroup::of_box(&self.settings.cgroup_root, &id)
                .kill_and_remove()
                .map_err(internal)?;
            self.bus.emit(
                &About::core(),
                NewEvent::new(
                    Kind::CoreError,
                    format!("Ended a leftover box ({id}) that no record accounts for."),
                    "Nothing to do",
                ),
            );
        }
        Ok(())
    }

    fn reap_monitors(&self) {
        let mut failed = Vec::new();
        lock(&self.monitors).retain_mut(|(target, child)| {
            let ended = match child.try_wait() {
                Ok(None) => return true,
                Ok(Some(status)) if status.success() => return false,
                Ok(Some(status)) => format!("ended with {status}"),
                Err(e) => format!("cannot be checked: {e}"),
            };
            failed.push((target.clone(), ended));
            false
        });
        // A monitor that failed to start already produced its own event; this
        // records ones that broke later.
        for (target, ended) in failed {
            self.bus.emit_from(
                &target,
                NewEvent::new(
                    Kind::CoreError,
                    format!("The process watching this box {ended}."),
                    "See the other events of this box, and the glassbox service log",
                ),
                "supervisor",
            );
        }
    }

    /// Turns what failed monitors left behind into events (FAIL-1). Each file
    /// is recorded once: whoever removes it reports it.
    fn record_faults(&self) {
        let entries = match fs::read_dir(self.settings.sockets_dir()).and_then(|d| {
            d.map(|e| e.map(|e| e.path()))
                .collect::<io::Result<Vec<_>>>()
        }) {
            Ok(entries) => entries,
            Err(e) => {
                self.bus
                    .internal_error(&About::core(), "look for failed boxes", e);
                return;
            }
        };
        for path in entries {
            if path.extension().is_none_or(|x| x != "fault") {
                continue;
            }
            let content = fs::read(&path);
            match fs::remove_file(&path) {
                Ok(()) => {}
                // Someone else just reported it.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => self
                    .bus
                    .internal_error(&About::core(), "remove a failure report", e),
            }
            let fault = content.and_then(|c| Ok(serde_json::from_slice::<Fault>(&c)?));
            let fault = match fault {
                Ok(f) => f,
                Err(e) => {
                    self.bus
                        .internal_error(&About::core(), "read why a box failed", e);
                    continue;
                }
            };
            // A box removed meanwhile is recorded under glassbox itself.
            let (target, name) = match self.row(&fault.box_id) {
                Ok(row) => (about(&row), String::new()),
                Err(_) => (About::core(), format!(" ({})", fault.box_id)),
            };
            self.bus.emit_from(
                &target,
                NewEvent::new(
                    Kind::CoreError,
                    format!(
                        "glassbox's watch over this box{name} failed: {}",
                        printable(&fault.reason)
                    ),
                    "Start the box again with glassbox run, and check the glassbox service log",
                )
                .human(),
                "supervisor",
            );
        }
    }

    /// Deletes run records past their retention time.
    pub fn purge(&self) {
        let before = now_ms().saturating_sub(self.settings.keep_records_ms);
        if let Err(e) = self.state.purge(before) {
            self.bus
                .internal_error(&About::core(), "delete old run records", e);
        }
    }

    // ---- reporting ---------------------------------------------------------

    pub fn why(&self, caller: &Caller, target: &BoxRef) -> Result<WhyReport, Problem> {
        let row = self.resolve(caller, target, true)?;
        let info = self.info(&row)?;
        let run = match &row.run {
            Some(run) => self.run_record(run)?,
            None => None,
        };
        self.bus.flush(); // a failure shows up as a warning
        let events = self
            .files
            .events(&[(row.owner_uid, row.project.clone())], Some(&row.id), 40)
            .map_err(|e| Problem::internal("read the events", e))?
            .into_iter()
            .map(|(_, e)| e)
            .collect::<Vec<_>>();
        let (summary, suggested_fix) = summarize(&info, run.as_ref(), &events);
        let earlier = match &run {
            Some(current) if current.exit.is_none() => self
                .state
                .last_ended_run(&row.id)
                .map_err(|e| Problem::internal("read the run records", e))?,
            _ => None,
        };
        let access = self.box_lines(&row)?;
        Ok(WhyReport {
            info,
            summary,
            suggested_fix,
            run,
            earlier,
            events,
            access,
        })
    }

    pub fn may(&self, caller: &Caller, action: Action) -> Result<(), Problem> {
        if policy::allowed(caller.role, action) {
            return Ok(());
        }
        // In the agent's own history and held to its budget: an agent
        // cannot fill glassbox's history (RT2-1).
        self.bus.emit_limited(
            caller.uid,
            &About::client(caller.uid),
            NewEvent::new(
                Kind::DeniedApi,
                format!(
                    "An agent (user {}) tried to {action:?} a box; agents may not do that.",
                    caller.uid
                )
                .to_lowercase(),
                "A person must do this",
            )
            .human(),
            "policy",
        );
        Err(Problem::new(
            "Agents may run and inspect boxes, but not stop or remove them.",
            "Ask a person to do this",
        )
        .recorded())
    }
}

pub fn box_user(slot: u32) -> (u32, u32) {
    (BOX_UID_BASE + slot, BOX_UID_BASE + slot)
}

/// One or two sentences answering "why is my box like this?".
pub fn summarize(
    info: &BoxInfo,
    run: Option<&RunRecord>,
    events: &[paddock_api::Event],
) -> (String, String) {
    let name = &info.name;
    let exit = run.and_then(|r| r.exit.as_ref());
    let last = run.map_or(&[][..], |r| r.last_lines.as_slice());
    match info.state {
        BoxState::Running => {
            let attention = events
                .iter()
                .rev()
                .find(|e| e.requires_human && run.is_none_or(|r| e.time >= r.started_ms));
            match attention {
                Some(e) => (
                    format!("{name} is running, but needs attention: {}", e.reason),
                    e.suggested_fix.clone(),
                ),
                None => (
                    format!("{name} is running."),
                    format!("Watch its output with glassbox logs {name} -f"),
                ),
            }
        }
        BoxState::Starting => (format!("{name} is starting."), "Wait a moment".into()),
        BoxState::Failed => {
            let fix = events
                .iter()
                .rev()
                .find(|e| matches!(e.kind, Kind::BoxStartFailed | Kind::DeniedFile))
                .map_or_else(
                    || "Run glassbox check".to_string(),
                    |e| e.suggested_fix.clone(),
                );
            (
                format!(
                    "{name} could not start. {}",
                    info.problem.as_deref().unwrap_or("The reason is unknown.")
                ),
                fix,
            )
        }
        BoxState::Removed => {
            let (reason, _) = exit.map_or_else(
                || ("It never finished a run.".to_string(), String::new()),
                |e| describe_exit(name, e, last),
            );
            (
                format!("{name} was removed. Its last run: {reason}"),
                "Create it again with glassbox run".into(),
            )
        }
        BoxState::Restarting | BoxState::Exited | BoxState::Stopped => {
            let (reason, fix) = exit.map_or_else(
                || {
                    (
                        "No ending was recorded.".to_string(),
                        "Start it again with glassbox run".to_string(),
                    )
                },
                |e| {
                    if e.code.is_none() && e.signal.is_none() {
                        (
                            "It stopped while glassbox was not watching.".to_string(),
                            "See the events below".to_string(),
                        )
                    } else {
                        describe_exit(name, e, last)
                    }
                },
            );
            let prefix = match info.state {
                BoxState::Restarting => "is about to be started again",
                BoxState::Stopped => "was stopped",
                _ => "is not running",
            };
            (format!("{name} {prefix}. {reason}"), fix)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> RunSpec {
        RunSpec {
            name: "web".into(),
            project: "default".into(),
            source: "/srv/app".into(),
            command: vec!["python3".into(), "app.py".into()],
            programs: vec!["python3".into()],
            packages: vec![],
            libraries: vec![],
            env: vec![],
            port: Some(5000),
            restart: RestartPolicy::OnFailure,
            limits: paddock_api::Limits::default(),
            untrusted: false,
            detected: "Python, port 5000".into(),
            warnings: vec![("a reason".into(), "a fix".into())],
            project_file: None,
            answers: Vec::new(),
            same_as: None,
            build: None,
            builds_for: None,
        }
    }

    fn box_of(owner_uid: u32, project: &str) -> BoxRow {
        BoxRow {
            id: format!("{owner_uid}-{project}"),
            project: project.into(),
            name: "web".into(),
            owner_uid,
            owner_gid: owner_uid,
            owner_role: Role::Human,
            spec: RunSpec {
                project: project.into(),
                ..spec()
            },
            state: BoxState::Running,
            wanted: true,
            restarts: 0,
            failures: 0,
            next_restart_ms: 0,
            slot: 0,
            run: None,
            closure: None,
            tier: TierInfo {
                tier: Tier::Namespace,
                intended: Tier::Namespace,
                weaker_because: vec![],
            },
            problem: None,
            created_ms: 0,
            removed_ms: None,
        }
    }

    #[test]
    fn a_run_finds_only_its_callers_own_box_of_a_name() {
        // RT3-1: another user's box of the same project and name is never
        // the box a run starts again, so it neither blocks nor is replaced.
        let theirs = box_of(65534, "default");
        assert!(!named(&theirs, 0, &spec()));
        assert!(!named(&theirs, 4242, &spec()));
        assert!(named(&theirs, 65534, &spec()));
        assert!(!named(&box_of(65534, "prod"), 65534, &spec()));
    }

    #[test]
    fn by_name_commands_reach_another_users_box_only_by_naming_the_user() {
        // Owner decision 2026-11-30: boxes of one owner are picked from;
        // without --user that owner is the caller.
        let (a, b) = (box_of(65534, "default"), box_of(4242, "default"));
        assert!(matches!(pick(std::slice::from_ref(&a)), Pick::One(r) if r.id == a.id));
        assert!(matches!(
            pick(&[a.clone(), box_of(65534, "prod")]),
            Pick::SeveralProjects
        ));
        assert!(matches!(pick(&[]), Pick::None));
        // Root with no box of the name is told whose boxes have it and how
        // to add --user (USE-3); nobody is told about a box they cannot see.
        let one = not_found(0, "web", std::slice::from_ref(&a));
        assert!(
            one.message.contains("user 65534 has one"),
            "{}",
            one.message
        );
        assert!(one.fix.contains("--user 65534"), "{}", one.fix);
        let several = not_found(0, "web", &[a.clone(), b.clone(), a.clone()]);
        assert!(
            several.message.contains("(users 4242, 65534)"),
            "{}",
            several.message
        );
        assert!(several.fix.contains("--user"), "{}", several.fix);
        let nothing = not_found(4242, "web", &[]);
        assert_eq!(nothing.message, "There is no box called web.");
        // The caller's own boxes are never listed as "another user's".
        let own = not_found(65534, "web", std::slice::from_ref(&a));
        assert_eq!(own.message, "There is no box called web.");
    }

    #[test]
    fn a_removed_box_is_never_taken_over_by_a_waiting_run() {
        // Code review 3 and CR-A: A and B run a new name and share id X; A
        // makes the box and removes it while B waits. B must choose again.
        assert!(!choice_holds(None, None, "x", true));
        assert!(choice_holds(None, None, "x", false));
        // Seen live, then removed.
        assert!(!choice_holds(Some("x"), None, "x", true));
        // Made by the other run meanwhile: a replacement of it.
        assert!(choice_holds(None, Some("x"), "x", true));
        // Replaced by another box of the same name.
        assert!(!choice_holds(Some("x"), Some("y"), "x", true));
    }

    #[test]
    fn a_late_end_of_an_old_run_does_not_touch_the_running_one() {
        // REL-1, REL-3, N10: a Finished of run "old" arriving while run "new"
        // runs must not detach the box's key (shared by both runs).
        let mut row = box_of(65534, "default");
        row.run = Some("new".into());
        assert!(is_current_run(&row, "new"));
        assert!(!is_current_run(&row, "old"), "old run: no detach");
        row.run = None;
        assert!(!is_current_run(&row, "old"));
        row.run = Some("new".into());
        row.removed_ms = Some(1);
        assert!(!is_current_run(&row, "new"), "removed: rm detaches it");
    }

    #[test]
    fn only_a_missing_monitor_counts_as_a_vanished_box() {
        // Code review 12: any connection error, three times in 400 ms, ended
        // a running box as "vanished".
        let errno = |n| io::Error::from_raw_os_error(n);
        assert!(monitor_gone(&errno(libc::ENOENT)));
        assert!(monitor_gone(&errno(libc::ECONNREFUSED)));
        for passing in [
            libc::EMFILE,
            libc::ENFILE,
            libc::EAGAIN,
            libc::ENOMEM,
            libc::EINTR,
        ] {
            assert!(!monitor_gone(&errno(passing)), "{passing}");
        }
    }

    #[test]
    fn what_a_client_describes_is_bounded() {
        // Code review 10: large `detected` texts broke root's `ps`, and
        // ~100k warnings each became an event.
        assert!(validate(&spec()).is_ok());
        let mut big = spec();
        big.detected = "x".repeat(100_000);
        assert!(validate(&big).is_err(), "detected");
        let mut many = spec();
        many.warnings = vec![("w".into(), "f".into()); 100_000];
        assert!(validate(&many).is_err(), "warnings");
        let mut long = spec();
        long.warnings = vec![("w".repeat(10_000), "f".into())];
        assert!(validate(&long).is_err(), "a long warning");
        let mut path = spec();
        path.source = format!("/{}", "p".repeat(10_000));
        assert!(validate(&path).is_err(), "source");
    }

    fn exit(code: Option<i32>, signal: Option<i32>, oom: bool) -> ExitInfo {
        ExitInfo {
            code,
            signal,
            oom,
            memory_peak: 1,
            at_ms: 0,
        }
    }

    #[test]
    fn restarts_back_off_and_end() {
        let mut failures = 0;
        let mut delays = Vec::new();
        loop {
            let next = after_exit(true, RestartPolicy::OnFailure, failures, false, 10);
            if next.state != BoxState::Restarting {
                assert!(next.gave_up);
                assert!(!next.wanted);
                break;
            }
            failures = next.failures;
            delays.push(next.delay_ms);
        }
        assert_eq!(delays, [1000, 2000, 4000, 8000, 16000]);
        // A long healthy run starts the count again.
        let next = after_exit(true, RestartPolicy::OnFailure, 5, false, STABLE_RUN_MS);
        assert_eq!(next.delay_ms, 1000);
    }

    #[test]
    fn success_never_and_stopped_do_not_restart() {
        let state = |wanted, policy, success| after_exit(wanted, policy, 0, success, 1).state;
        assert_eq!(
            state(true, RestartPolicy::OnFailure, true),
            BoxState::Exited
        );
        assert_eq!(state(true, RestartPolicy::Never, false), BoxState::Exited);
        assert_eq!(
            state(false, RestartPolicy::OnFailure, false),
            BoxState::Stopped
        );
    }

    #[test]
    fn every_exit_has_a_reason_and_a_fix() {
        for e in [
            exit(Some(0), None, false),
            exit(Some(1), None, false),
            exit(Some(127), None, false),
            exit(None, Some(9), true),
            exit(None, Some(11), false),
            exit(None, Some(63), false),
            exit(None, None, false),
        ] {
            let (reason, fix) = describe_exit("web", &e, &[]);
            assert!(!reason.is_empty() && !fix.is_empty(), "{e:?}");
        }
        let line = |text: &str| paddock_api::LogLine {
            run: "r".into(),
            seq: 1,
            time: 0,
            stream: paddock_api::Stream::Stderr,
            text: text.into(),
        };
        let (reason, fix) = describe_exit(
            "w",
            &exit(Some(127), None, false),
            &[line("/app/tool: error while loading shared libraries: libstdc++.so.6: cannot open shared object file: No such file or directory")],
        );
        assert!(
            reason.contains("library libstdc++.so.6 is not in the box"),
            "{reason}"
        );
        assert!(!fix.contains("virtual environment"));
        let (reason, _) = describe_exit(
            "w",
            &exit(Some(127), None, false),
            &[line("sh: 1: gunicorn: not found")],
        );
        assert!(
            reason.contains("program gunicorn is not in the box"),
            "{reason}"
        );
        assert!(describe_exit("w", &exit(None, Some(9), true), &[])
            .0
            .contains("memory"));
    }

    #[test]
    fn box_users_are_never_root_and_never_shared() {
        assert_ne!(box_user(0).0, 0);
        assert_ne!(box_user(0), box_user(1));
        assert!(box_user(BOX_SLOTS - 1).0 < u32::MAX - 1);
    }
}
