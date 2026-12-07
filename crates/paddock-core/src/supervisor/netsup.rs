//! The supervisor's network parts (phase 2 design §1.5, §2, §4.3): project
//! files, admission, the desired state, wiring a box and detaching it.

use std::net::Ipv4Addr;
use std::os::fd::BorrowedFd;

use paddock_api::plugin::{self, NetKey, NetProject, Outcome};
use paddock_spec::project::{parse_project, ProjectFile};

use super::*;
use crate::netstate::{self, HELD, QUARANTINED};
use crate::network::{self, Host, MODULE_FIX, WIRING_LIMIT};
use crate::shimproto::WiringAnswer;

/// How long a detach is waited for.
const DETACH_LIMIT: Duration = Duration::from_secs(5);

/// The machine's `ip` (iproute2), looked for in the usual places only.
pub fn find_ip() -> Option<PathBuf> {
    ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

/// The desired state as built from the store (§1.5).
struct Desired {
    projects: Vec<NetProject>,
    reserved: Vec<Ipv4Addr>,
    ingress: Vec<plugin::NetIngress>,
}

/// What a box's monitor needs from the core to wire it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WiringPlan {
    pub key: NetKey,
    pub address: Ipv4Addr,
    pub subnet: Ipv4Addr,
    /// The whole wiring, from the desired state sent to the module's
    /// settings checked, ends by then (§2: 10 s in total).
    pub deadline: Instant,
}

const NOT_YET_FIX: &str = "Nothing to do now; a later version puts these lines in force";

/// What a file declares that this version does not put in force yet:
/// replicas run one copy. Said (USE-3). Egress and ingress are asked about
/// and approved (§4.4); ingress also needs the administrator's assignment
/// (I7), said per line.
pub fn not_yet(file: &ProjectFile) -> Option<String> {
    file.boxes.values().any(|b| b.replicas > 1).then(|| {
        "The project file asks for several copies of a box (replicas). This version runs one \
         copy."
            .into()
    })
}

const WAYS_IN_FIX: &str = "Ask the administrator to assign the host name or port to you \
                           (glassbox ingress assign <name or port> --user <you>); a host name \
                           also needs the box's port under listens";

/// Ways in that no approval opens now (I7, §4.1): one sentence for the whole
/// file, bounded, said once per run instead of per line (RT2-1 budget).
pub fn closed_ways(decisions: &[crate::access::Decision]) -> Option<String> {
    let closed: Vec<String> = decisions
        .iter()
        .filter(|d| !d.open)
        .filter_map(|d| {
            let why = d.note.strip_prefix("closed: ")?;
            Some(format!("{}: {} ({why})", d.line.box_name, d.line.text))
        })
        .collect();
    if closed.is_empty() {
        return None;
    }
    let more = closed.len().saturating_sub(8);
    let mut list = closed.into_iter().take(8).collect::<Vec<_>>().join("; ");
    if more > 0 {
        list = format!("{list}; and {more} more");
    }
    Some(format!(
        "The project file lists ways in from outside that no approval opens yet; glassbox keeps \
         them closed: {list}."
    ))
}

/// Admission said no (§1.5): the limit's own sentence, whole.
fn refused_network(reason: &str, fix: &str) -> Problem {
    Problem::new(
        format!(
            "The box needs its project's network and cannot have it: {reason} Nothing of the app \
             ran."
        ),
        fix,
    )
}

fn net_problem(reason: &str, fix: &str) -> Problem {
    Problem::new(
        format!("The box needs its project's network, but {reason}. Nothing of the app ran."),
        fix,
    )
}

impl Supervisor {
    /// The project file applied for (owner, project), parsed.
    pub(super) fn declared(
        &self,
        owner: u32,
        project: &str,
    ) -> Result<Option<ProjectFile>, Problem> {
        let Some(content) = self
            .state
            .declaration(owner, project)
            .map_err(|e| Problem::internal("read the project file applied earlier", e))?
        else {
            return Ok(None);
        };
        parse_project(&content)
            .map(Some)
            .map_err(|e| Problem::internal("read the project file applied earlier", e))
    }

    /// The whole desired state from the store (REL-4), projects oldest first,
    /// with the ways in that are open and assigned (NET-6, I7).
    fn build_desired(&self) -> Result<Desired, Problem> {
        let rows = self
            .state
            .net_projects()
            .map_err(|e| Problem::internal("read the network projects", e))?;
        let numbers = self
            .state
            .net_boxes()
            .map_err(|e| Problem::internal("read the network numbers", e))?;
        let records = self.rows()?;
        let assigned: std::collections::BTreeMap<String, u32> = self
            .state
            .ingress_assignments()
            .map_err(|e| Problem::internal("read the names and ports assigned", e))?
            .into_iter()
            .map(|a| (a.what, a.uid))
            .collect();
        let mut projects = Vec::new();
        let mut ingress = Vec::new();
        for row in rows.iter().filter(|r| r.state == HELD) {
            // One read: a new file never meets the earlier decisions (audit
            // item 3, FAIL-2).
            let (content, lines) = self
                .state
                .declaration_with_lines(row.owner, &row.project)
                .map_err(|e| Problem::internal("read the project file and what is open", e))?;
            let file = match content {
                Some(c) => parse_project(&c)
                    .map_err(|e| Problem::internal("read the project file applied earlier", e))?,
                None => ProjectFile::default(),
            };
            let project = netstate::net_project(row, &file, &records, &numbers, &lines);
            // Files are checked when they are applied; one that fails now is
            // a fault of glassbox and is left out alone (H1).
            match project.validate() {
                Ok(()) => {
                    ingress.extend(netstate::net_ingress(&project, &file, &lines, &assigned));
                    projects.push(project);
                }
                Err(e) => self.bus.internal_error(
                    &About::core(),
                    &format!("describe network project {}", row.net_id),
                    e,
                ),
            }
        }
        // Each way in alone (H1): one that clashes is left out and said; the
        // projects stay.
        let checked = plugin::validate_ingress(&projects, &ingress);
        let mut kept = Vec::new();
        for (way, result) in ingress.into_iter().zip(checked) {
            match result {
                Ok(()) => kept.push(way),
                Err(e) => self.bus.internal_error(
                    &About::core(),
                    &format!("describe a way in of network project {}", way.net_id),
                    e,
                ),
            }
        }
        Ok(Desired {
            projects,
            reserved: netstate::reserved_subnets(&rows),
            ingress: kept,
        })
    }

    /// Sends the whole desired state to the module; its generation.
    pub fn push_desired(&self) -> Result<u64, Problem> {
        let _one = lock(&self.desired);
        let built_ms = after_releases(&self.netlock);
        let d = self.build_desired()?;
        let (generation, sent) = self
            .network
            .send_desired(built_ms, d.projects, d.reserved, d.ingress);
        sent.map(|()| generation)
            .map_err(|e| Problem::new(e, MODULE_FIX))
    }

    /// Checks a project file a caller sends: the strict parser, then the
    /// shared validator on what the module would get (H1). Nothing is stored.
    pub(super) fn check_file(
        &self,
        owner: u32,
        project: &str,
        content: &str,
    ) -> Result<ProjectFile, Problem> {
        if content.len() > paddock_api::MAX_PROJECT_FILE {
            return Err(Problem::new(
                "The project file is too large.",
                "A project file is a short list of boxes; check that this is the right file",
            ));
        }
        let file = parse_project(content).map_err(|e| {
            Problem::new(
                format!("The project file was refused: {e}. Nothing was changed."),
                e.fix.clone(),
            )
        })?;
        // A build box's name is glassbox's (C1): a file declaring it would
        // give that box the file's lines, or the file's box the registries.
        let records = self.rows()?;
        if let Some(b) = records.iter().find(|r| {
            r.owner_uid == owner
                && r.project == project
                && r.removed_ms.is_none()
                && netstate::build_of(r).is_some()
                && file.boxes.contains_key(&r.name)
        }) {
            return Err(Problem::new(
                format!(
                    "The project file was refused: {} is the build box of {} (it downloads its \
                     dependencies). Nothing was changed.",
                    b.name,
                    b.spec.builds_for.as_deref().unwrap_or("")
                ),
                "Give the box in glassbox.yaml another name",
            ));
        }
        let rows = self
            .state
            .net_projects()
            .map_err(|e| Problem::internal("read the network projects", e))?;
        if let Some(row) = rows
            .iter()
            .find(|r| r.owner == owner && r.project == project)
        {
            let numbers = self
                .state
                .net_boxes()
                .map_err(|e| Problem::internal("read the network numbers", e))?;
            // Every outside line as if open: a file is refused for what it
            // could put in force, not only for what is approved now (H1).
            let all_open: Vec<crate::store::NetLineRow> = crate::access::lines(&file)
                .into_iter()
                .map(|l| crate::store::NetLineRow {
                    owner,
                    project: project.into(),
                    box_name: l.box_name,
                    line: l.text,
                    open: true,
                    how: String::new(),
                    by_uid: None,
                    claimed: None,
                    at_ms: 0,
                })
                .collect();
            netstate::net_project(row, &file, &records, &numbers, &all_open)
                .validate()
                .map_err(|e| {
                    Problem::new(
                        format!(
                            "The project file was refused: {}. Nothing was changed.",
                            printable(&e)
                        ),
                        "Fix the project file and try again",
                    )
                })?;
        }
        Ok(file)
    }

    /// A run refused before its box started: an event in the caller's
    /// history (FAIL-1), budgeted (RT2-1).
    pub(super) fn refused_start(
        &self,
        caller: &Caller,
        target: &About,
        in_project: &str,
        problem: Problem,
    ) -> Problem {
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
    }

    /// The project file a run brings, checked before the run binds or keeps
    /// anything (red-team R3: a raw client's invalid file binds nothing).
    /// Nothing is stored; [`Self::take_project_file`] checks it again.
    pub(super) fn precheck_project_file(
        &self,
        caller: &Caller,
        spec: &RunSpec,
        target: &About,
        in_project: &str,
        source: &storage::Source,
    ) -> Result<Option<ProjectFile>, Problem> {
        let Some(content) = &spec.project_file else {
            return Ok(None);
        };
        let refuse = |problem| self.refused_start(caller, target, in_project, problem);
        if !source.is_dir {
            return Err(refuse(Problem::new(
                "A project file came with a single file to run; glassbox.yaml belongs to a \
                 project folder. Nothing was started.",
                "Run the project folder instead",
            )));
        }
        self.check_file(caller.uid, &spec.project, content)
            .map(Some)
            .map_err(refuse)
    }

    /// Takes the project file out of a run's spec (it is not part of the
    /// box record), checks and stores it. A refusal is an event in the
    /// caller's history (FAIL-1), budgeted (RT2-1).
    pub(super) fn take_project_file(
        &self,
        caller: &Caller,
        spec: &mut RunSpec,
        target: &About,
        in_project: &str,
        source: &storage::Source,
    ) -> Result<(), Problem> {
        let answers = std::mem::take(&mut spec.answers);
        let Some(content) = spec.project_file.take() else {
            return Ok(());
        };
        let refuse = |problem| self.refused_start(caller, target, in_project, problem);
        if !source.is_dir {
            // A project is a folder (audit item 1, F1): its file and the
            // approvals it is bound to come with a folder only.
            return Err(refuse(Problem::new(
                "A project file came with a single file to run; glassbox.yaml belongs to a \
                 project folder. Nothing was started.",
                "Run the project folder instead",
            )));
        }
        let file = self
            .check_file(caller.uid, &spec.project, &content)
            .map_err(refuse)?;
        if let Some(note) = not_yet(&file) {
            self.bus
                .emit(target, NewEvent::new(Kind::CoreWarning, note, NOT_YET_FIX));
        }
        let hash = netstate::content_hash(&content);
        let before = self
            .state
            .declaration(caller.uid, &spec.project)
            .map_err(|e| Problem::internal("read the project file applied earlier", e))?;
        let new_file = before.as_deref().map(netstate::content_hash).as_deref() != Some(&hash);
        // Each run decides again: an approval for one run ends here (O10).
        // The folder is the one the run pinned (§4.7, I4).
        let folder = super::asking::Folder::of(source).map_err(refuse)?;
        let (decisions, decided) = self
            .decide_project(
                caller,
                &spec.project,
                &file,
                Some(&content),
                &answers,
                Some(&folder),
            )
            .map_err(refuse)?;
        if let Some(note) = closed_ways(&decisions) {
            self.bus
                .emit(target, NewEvent::new(Kind::CoreWarning, note, WAYS_IN_FIX));
        }
        // Running boxes of the project follow at once (removals included);
        // the box itself waits for its own wiring below.
        if (new_file || decided) && self.network.connected() {
            if let Err(problem) = self.push_desired() {
                self.bus.emit(
                    target,
                    NewEvent::new(Kind::CoreWarning, problem.message, problem.fix),
                );
            }
        }
        Ok(())
    }

    /// Whether a box about to run may be wired, before anything is made
    /// (§1.5 admission per user; H6). `incoming`: the project file the run
    /// brings, which replaces the applied one (red-team R3: decided before
    /// the run binds or keeps anything).
    pub(super) fn net_admission(
        &self,
        owner: u32,
        project: &str,
        name: &str,
        box_id: &str,
        incoming: Option<&ProjectFile>,
        build: bool,
    ) -> Result<(), Problem> {
        // A build box always has its project's network (§4.6).
        let wired = build
            || match incoming {
                Some(file) => file.wired(name),
                None => self
                    .declared(owner, project)?
                    .is_some_and(|f| f.wired(name)),
            };
        if !wired {
            return Ok(());
        }
        let _net = lock(&self.netlock);
        let rows = self
            .state
            .net_projects()
            .map_err(|e| Problem::internal("read the network projects", e))?;
        if !rows
            .iter()
            .any(|r| r.owner == owner && r.project == project)
        {
            netstate::admit_project(&rows, owner).map_err(|e| {
                Problem::new(
                    format!(
                        "The box needs its project's network and cannot have it: {e} Nothing was \
                         started."
                    ),
                    "Remove projects you no longer need with glassbox rm, or ask the \
                     administrator",
                )
            })?;
        }
        let numbers = self
            .state
            .net_boxes()
            .map_err(|e| Problem::internal("read the network numbers", e))?;
        netstate::admit_box(&rows, &numbers, owner, box_id).map_err(|e| {
            Problem::new(
                format!(
                    "The box needs its project's network and cannot have it: {e} Nothing was \
                     started."
                ),
                "Remove boxes you no longer need with glassbox rm",
            )
        })
    }

    /// Makes a box's place in its project's network and has the module
    /// apply it (§1.5, §2). `None`: its project file does not mention it,
    /// so it keeps loopback only (OD-E). On failure, the key to detach, if
    /// one was made.
    pub(super) fn wiring_plan(
        &self,
        row: &BoxRow,
    ) -> Result<Option<WiringPlan>, (Problem, Option<NetKey>)> {
        let fail = |p: Problem| (p, None);
        let build = netstate::build_of(row).is_some();
        let wired = build
            || self
                .declared(row.owner_uid, &row.project)
                .map_err(fail)?
                .is_some_and(|f| f.wired(&row.name));
        if !wired {
            return Ok(None);
        }
        let key = {
            let _net = lock(&self.netlock);
            let rows = self
                .state
                .net_projects()
                .map_err(|e| fail(Problem::internal("read the network projects", e)))?;
            let net_id = match rows
                .iter()
                .find(|r| r.owner == row.owner_uid && r.project == row.project)
            {
                Some(r) => {
                    if r.state == QUARANTINED {
                        self.state
                            .set_net_project_state(r.net_id, HELD, now_ms())
                            .map_err(|e| fail(Problem::internal("keep the network project", e)))?;
                    }
                    r.net_id
                }
                None => {
                    netstate::admit_project(&rows, row.owner_uid).map_err(|e| {
                        fail(refused_network(
                            &e,
                            "Remove projects you no longer need, or ask the administrator",
                        ))
                    })?;
                    self.state
                        .add_net_project(row.owner_uid, &row.project, now_ms())
                        .map_err(|e| fail(Problem::internal("make the network project", e)))?
                }
            };
            let numbers = self
                .state
                .net_boxes()
                .map_err(|e| fail(Problem::internal("read the network numbers", e)))?;
            netstate::admit_box(&rows, &numbers, row.owner_uid, &row.id).map_err(|e| {
                fail(refused_network(
                    &e,
                    "Remove boxes you no longer need with glassbox rm",
                ))
            })?;
            let net_box = self
                .state
                .net_box_for(&row.id, net_id, now_ms())
                .map_err(|e| fail(Problem::internal("number the box", e)))?;
            let key = NetKey {
                net_id,
                net_box,
                instance: 0,
            };
            // Before anything reaches the module: a Detach missed later
            // is still sent (REL-2, REL-4).
            self.state
                .mark_attached(&key, now_ms())
                .map_err(|e| fail(Problem::internal("note the box's network connection", e)))?;
            key
        };
        let failed = |p: Problem| (p, Some(key));
        if self.ip.is_none() {
            return Err(failed(net_problem(
                "the program ip (iproute2) was not found on this machine",
                "Install iproute2, then restart glassbox",
            )));
        }
        // O3: a machine that does not forward cannot connect boxes; never
        // set here (SEC-5), only read and said.
        let forwarding = fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map_err(|e| failed(Problem::internal("read whether this machine forwards", e)))?;
        if forwarding.trim() != "1" {
            return Err(failed(net_problem(
                "this machine does not forward network traffic, so boxes cannot reach each other",
                "Turn on forwarding: sudo sysctl -w net.ipv4.ip_forward=1, and keep it with a \
                 line net.ipv4.ip_forward=1 in /etc/sysctl.d/; then run again",
            )));
        }
        if !self.network.connected() {
            return Err(failed(net_problem(
                "the network module is not connected",
                MODULE_FIX,
            )));
        }
        let began = Instant::now();
        let generation = self
            .push_desired()
            .map_err(|p| failed(net_problem(&p.message, MODULE_FIX)))?;
        let results = self
            .network
            .wait_status(generation, WIRING_LIMIT)
            .map_err(|e| failed(net_problem(&e, MODULE_FIX)))?;
        let deadline = began + WIRING_LIMIT;
        match results
            .iter()
            .find(|r| r.net_id == key.net_id)
            .map(|r| &r.result)
        {
            Some(Outcome::Applied) => {}
            Some(Outcome::Refused { reason }) => {
                return Err(failed(net_problem(
                    &format!(
                        "the network module refused its project: {}",
                        shorten_text(reason)
                    ),
                    MODULE_FIX,
                )))
            }
            None => {
                return Err(failed(net_problem(
                    "the network module did not report on its project",
                    MODULE_FIX,
                )))
            }
        }
        let address = self
            .state
            .net_boxes()
            .map_err(|e| failed(Problem::internal("read the network numbers", e)))?
            .into_iter()
            .find(|n| n.net_box == key.net_box)
            .and_then(|n| n.address);
        let subnet = self
            .state
            .net_projects()
            .map_err(|e| failed(Problem::internal("read the network projects", e)))?
            .into_iter()
            .find(|r| r.net_id == key.net_id)
            .and_then(|r| r.subnet);
        match (address, subnet) {
            (Some(address), Some(subnet)) => Ok(Some(WiringPlan {
                key,
                address,
                subnet,
                deadline,
            })),
            _ => Err(failed(net_problem(
                "the network module gave it no address",
                MODULE_FIX,
            ))),
        }
    }

    /// The core's part of wiring (§2 steps 2-3): hands the namespace to the
    /// module and checks what comes back against what the core stored.
    pub(super) fn wire_box(&self, plan: &WiringPlan, netns: BorrowedFd<'_>) -> WiringAnswer {
        let deadline = plan.deadline;
        // L1 again on this side: the monitor is trusted, but cheap to check.
        if let Err(e) = paddock_isolation_ns::netns::check_box_netns(netns) {
            return WiringAnswer::Refused {
                reason: e.to_string(),
            };
        }
        match self.network.attach(plan.key, netns, deadline) {
            Ok(config) => match config.check(plan.address, plan.subnet) {
                Ok(()) => {
                    // Connected now, whatever an earlier Status said (§1.5).
                    lock(&self.unconnected).remove(&plan.key.net_box);
                    WiringAnswer::Wired { config }
                }
                Err(e) => WiringAnswer::Refused {
                    reason: format!(
                        "the network module gave settings glassbox does not accept: {}",
                        shorten_text(&e)
                    ),
                },
            },
            Err(reason) => WiringAnswer::Refused { reason },
        }
    }

    /// Answers a monitor's wiring request on its control socket, until the
    /// monitor closes it (after its start) or the start limit.
    pub(super) fn serve_wiring(&self, control: UnixStream, plan: WiringPlan) {
        use std::os::fd::AsFd;
        if let Err(e) = control.set_read_timeout(Some(START_TIMEOUT)) {
            self.bus
                .internal_error(&About::core(), "listen to a box's monitor", e);
            return;
        }
        let mut reader = paddock_api::plugin::fdio::FdReader::new(control, MAX_MESSAGE);
        loop {
            let answer = match reader.read::<WiringRequest>() {
                Ok(Some((WiringRequest::NeedWiring, fds))) => match fds.as_slice() {
                    [netns] => self.wire_box(&plan, netns.as_fd()),
                    _ => WiringAnswer::Refused {
                        reason: "a wiring request must carry exactly one namespace".into(),
                    },
                },
                Ok(None) => return,
                // The monitor took no wiring in the whole start time: it
                // failed or ended its start without it, and says so itself.
                Err(e) if e.kind() == io::ErrorKind::TimedOut => return,
                Err(e) => {
                    self.bus.internal_error(
                        &About::core(),
                        "hear a box's monitor during wiring",
                        e,
                    );
                    return;
                }
            };
            if let Err(e) = paddock_api::plugin::fdio::send_message(reader.get_ref(), &answer, &[])
            {
                self.bus
                    .internal_error(&About::core(), "answer a box's monitor during wiring", e);
                return;
            }
        }
    }

    /// Tells the module a box is gone (idempotent), with the address stored
    /// for it (N10): every detach (end of a run, `rm`, a failed start, a
    /// retry) goes through here. True when the module confirmed it; until
    /// then the key stays noted in the store and [`Self::retry_detaches`]
    /// sends it again (§1.5, REL-2). A module that is not connected keeps its
    /// rules in the kernel, so the key waits for it (its outage is said by
    /// `plugin.down`); a refusal is said once per key until it succeeds.
    pub(super) fn net_detach(&self, key: NetKey, about: &About) -> bool {
        if !self.network.connected() {
            return false;
        }
        // Unreadable numbers: said, and the detach still goes out without
        // the address (the module then deletes what it knows of the key).
        let address = match self.state.net_boxes() {
            Ok(numbers) => netstate::stored_address(&numbers, &key),
            Err(e) => {
                self.bus
                    .internal_error(about, "read the box's stored address to disconnect it", e);
                None
            }
        };
        match self.network.detach(key, address, DETACH_LIMIT) {
            Ok(()) => {
                lock(&self.detach_retries).forget(key.net_box);
                if let Err(e) = self.state.unmark_attached(&key) {
                    // Only a harmless extra Detach follows (REL-3).
                    self.bus
                        .internal_error(about, "note that the box is disconnected", e);
                }
                true
            }
            Err(e) => {
                if lock(&self.detach_retries).failed(key.net_box, Instant::now()) {
                    self.bus.emit(
                        about,
                        NewEvent::new(
                            Kind::CoreWarning,
                            format!(
                                "The network module was not able to disconnect the box: {e}. \
                                 glassbox tries again until it succeeds."
                            ),
                            "Nothing to do; if this lasts, check the network module \
                             (journalctl -u glassbox-network)",
                        ),
                    );
                }
                false
            }
        }
    }

    /// Sends again every Detach still owed (§1.5 "Detach keys of boxes not
    /// live", §2 "Boxes found dead at core start", REL-2): boxes that ended
    /// while the module was away or the core was stopped, and refused ones,
    /// each after its wait. A box that runs or is starting is left alone. One
    /// failure ends the pass, so that a module that does not answer holds up
    /// the reconciliation once per wait at most.
    pub(super) fn retry_detaches(&self) {
        if !self.network.connected() {
            return;
        }
        let owed = self
            .state
            .attached_keys()
            .and_then(|keys| Ok((keys, self.state.net_boxes()?)));
        let (keys, numbers) = match owed {
            Ok(k) => k,
            Err(e) => {
                self.bus
                    .internal_error(&About::core(), "read the boxes to disconnect", e);
                return;
            }
        };
        for key in keys {
            if !lock(&self.detach_retries).due(key.net_box, Instant::now()) {
                continue;
            }
            let box_id = numbers
                .iter()
                .find(|n| n.net_box == key.net_box)
                .map(|n| n.box_id.clone());
            // Under the box's lock, as starts are: a start of the same box
            // attaches this key again (I5) and must not cross a Detach.
            let box_lock = box_id.as_deref().map(|id| self.box_lock(id));
            let _box = match box_lock.as_ref().map(|l| l.try_lock()) {
                None => None,
                Some(Ok(guard)) => Some(guard),
                Some(Err(TryLockError::Poisoned(p))) => Some(unpoison(p)),
                Some(Err(TryLockError::WouldBlock)) => continue, // next pass
            };
            let row = match box_id.as_deref().map(|id| self.state.find(id)).transpose() {
                Ok(row) => row.flatten(),
                Err(e) => {
                    self.bus
                        .internal_error(&About::core(), "read a box to disconnect", e);
                    continue;
                }
            };
            if still_wired(row.as_ref()) {
                lock(&self.detach_retries).forget(key.net_box);
                continue;
            }
            let target = row.as_ref().map_or_else(About::core, about);
            if !self.net_detach(key, &target) {
                return;
            }
        }
    }

    /// Gives back to the pool what I6 allows (N13): released addresses and
    /// quarantined subnets held for the hold (a) whose Detach succeeded (b),
    /// and (c) for a project whose applied file names any ingress, only once
    /// the module said the proxy serves a state sent after the release
    /// (§6): released boxes are in no later state, so no route of it names
    /// them. Without such a word (no proxy, a core restart) they stay held
    /// (fail closed). Then tells the module. Called by `reconcile`.
    pub(super) fn release_held(&self) {
        let now = now_ms();
        let hold = self.settings.release_hold_ms;
        let freed = {
            let _net = lock(&self.netlock);
            let read = self
                .state
                .net_projects()
                .and_then(|p| Ok((p, self.state.net_boxes()?, self.state.attached_keys()?)));
            let (projects, numbers, attached) = match read {
                Ok(r) => r,
                Err(e) => {
                    self.bus
                        .internal_error(&About::core(), "read what the network holds", e);
                    return;
                }
            };
            let none = std::collections::BTreeSet::new();
            let (numbers_due, subnets_due) =
                netstate::to_free(&projects, &numbers, &attached, &none, now, hold);
            if numbers_due.is_empty() && subnets_due.is_empty() {
                return;
            }
            // (c): only the projects concerned are read.
            let concerned: std::collections::BTreeSet<u32> = numbers
                .iter()
                .filter(|n| numbers_due.contains(&n.net_box))
                .map(|n| n.net_id)
                .chain(subnets_due)
                .collect();
            let mut proxy_may_name = std::collections::BTreeSet::new();
            for net_id in concerned {
                let Some(p) = projects.iter().find(|p| p.net_id == net_id) else {
                    proxy_may_name.insert(net_id);
                    continue;
                };
                match self.declared(p.owner, &p.project) {
                    Ok(f)
                        if f.as_ref()
                            .is_none_or(|f| f.boxes.values().all(|b| b.ingress.is_empty())) => {}
                    Ok(_) => {
                        proxy_may_name.insert(net_id);
                    }
                    Err(problem) => {
                        self.bus.internal_error(
                            &About::core(),
                            "read a project file before giving its addresses back",
                            problem,
                        );
                        proxy_may_name.insert(net_id);
                    }
                }
            }
            // (c) confirmed: what was released before the confirmed state
            // was sent is no longer named; only that is freed here.
            let confirmed = self.network.proxy_confirmed_ms();
            let cutoff = now.saturating_sub(hold);
            let cutoff_named = confirmed.unwrap_or(0);
            let (numbers_due, subnets_due) =
                netstate::to_free(&projects, &numbers, &attached, &proxy_may_name, now, hold);
            let (mut numbers_due, mut subnets_due) = (numbers_due, subnets_due);
            if confirmed.is_some() && !proxy_may_name.is_empty() {
                // Those of a project with ingress, released before `confirmed`.
                let named_ok = netstate::to_free(
                    &projects,
                    &numbers,
                    &attached,
                    &Default::default(),
                    now,
                    hold,
                );
                let before = |since: u64| since < cutoff_named;
                for n in &numbers {
                    if proxy_may_name.contains(&n.net_id)
                        && named_ok.0.contains(&n.net_box)
                        && before(n.since_ms)
                    {
                        numbers_due.push(n.net_box);
                    }
                }
                for p in &projects {
                    if proxy_may_name.contains(&p.net_id)
                        && named_ok.1.contains(&p.net_id)
                        && before(p.since_ms)
                    {
                        subnets_due.push(p.net_id);
                    }
                }
            }
            let mut freed = 0usize;
            for n in numbers_due {
                match self.state.free_net_box(n, cutoff, now) {
                    Ok(done) => freed += usize::from(done),
                    Err(e) => self.bus.internal_error(
                        &About::core(),
                        "give a removed box's address back",
                        e,
                    ),
                }
            }
            for net_id in subnets_due {
                match self.state.free_net_project(net_id, cutoff, now) {
                    Ok(done) => freed += usize::from(done),
                    Err(e) => {
                        self.bus
                            .internal_error(&About::core(), "give a project's subnet back", e)
                    }
                }
            }
            freed
        };
        if freed > 0 && self.network.connected() {
            if let Err(problem) = self.push_desired() {
                self.bus.internal_error(
                    &About::core(),
                    "tell the network module what is free",
                    problem,
                );
            }
        }
    }

    /// §1.5: a running wired box the module last reported not connected is
    /// shown as `network: cut`, with the module's reason about it if any.
    /// `numbers` are read at most once for all boxes of one `ps`.
    pub(super) fn network_cut(&self, row: &BoxRow, numbers: &Numbers) -> Option<String> {
        if row.state != BoxState::Running || lock(&self.unconnected).is_empty() {
            return None;
        }
        let numbers = numbers.get_or_init(|| self.read_numbers()).as_deref()?;
        let key = live_key(numbers, &row.id)?;
        if !lock(&self.unconnected).contains(&key.net_box) {
            return None;
        }
        let reason = self
            .network
            .health(|p| p.net_box == Some(key.net_box))
            .problems
            .into_iter()
            .next()
            .map_or_else(
                || "the network module reports it not connected".to_string(),
                |p| p.reason,
            );
        Some(format!("network: cut: {reason}"))
    }

    /// The key of a box record that has a network number, if any.
    pub(super) fn net_key(&self, box_id: &str) -> Option<NetKey> {
        live_key(&self.read_numbers()?, box_id)
    }

    /// Every network number; none after an error, which is said (FAIL-1).
    pub(super) fn read_numbers(&self) -> Option<Vec<crate::store::NetBoxRow>> {
        match self.state.net_boxes() {
            Ok(numbers) => Some(numbers),
            Err(e) => {
                self.bus
                    .internal_error(&About::core(), "read the network numbers", e);
                None
            }
        }
    }

    /// After a box's run ended: detach it (§2 "Detach").
    pub(super) fn net_ended(&self, row: &BoxRow) {
        if let Some(key) = self.net_key(&row.id) {
            self.net_detach(key, &about(row));
        }
    }

    /// After `rm`: the box's number is released (its address held, I6), and
    /// a project left without boxes keeps its subnet only in quarantine.
    pub(super) fn net_removed(&self, row: &BoxRow) {
        let Some(key) = self.net_key(&row.id) else {
            return;
        };
        self.net_detach(key, &about(row));
        let _net = lock(&self.netlock);
        let released = self.state.release_net_box(&row.id, now_ms());
        let others = self.rows().map(|rows| {
            rows.iter()
                .any(|r| r.owner_uid == row.owner_uid && r.project == row.project && r.id != row.id)
        });
        let result = released
            .map_err(|e| e.to_string())
            .and_then(|()| others.map_err(|p| p.message))
            .and_then(|others| {
                if others {
                    Ok(())
                } else {
                    self.state
                        .set_net_project_state(key.net_id, QUARANTINED, now_ms())
                        .map_err(|e| e.to_string())
                }
            });
        drop(_net);
        if let Err(e) = result {
            self.bus
                .internal_error(&about(row), "release the box's network number", e);
        }
        if self.network.connected() {
            if let Err(problem) = self.push_desired() {
                self.bus.emit(
                    &About::core(),
                    NewEvent::new(Kind::CoreWarning, problem.message, problem.fix),
                );
            }
        }
    }

    /// The network module's health for `caller` (§1.4, §7, L5); nothing
    /// when no module can connect (no user for it).
    pub fn plugins(&self, caller: &Caller) -> Result<Vec<paddock_api::PluginHealth>, Problem> {
        if self.network.user.is_none() {
            return Ok(vec![]);
        }
        let rows = self.rows()?;
        let numbers = self
            .state
            .net_boxes()
            .map_err(|e| Problem::internal("read the network numbers", e))?;
        let projects = self
            .state
            .net_projects()
            .map_err(|e| Problem::internal("read the network projects", e))?;
        Ok(vec![self.network.health(|p| {
            netstate::sees_module_problem(caller.uid, p, &rows, &numbers, &projects)
        })])
    }

    /// `plugin.down` or `plugin.up` (§1.4): in glassbox's own history and in
    /// that of each owner with a wired box; held to the module's budget, so
    /// that a module coming and going cannot flood every history.
    fn module_changed(&self, new: NewEvent) {
        let budget = self.network.user.map_or(u32::MAX, |u| u.uid);
        if !self
            .bus
            .within_budget(budget, "network module outages and returns")
        {
            return;
        }
        let owners = self
            .state
            .net_boxes()
            .map_err(|e| Problem::internal("read the network numbers", e))
            .and_then(|numbers| Ok(netstate::wired_owners(&self.rows()?, &numbers)));
        let owners = match owners {
            Ok(o) => o,
            Err(problem) => {
                // Still said in glassbox's own history below (FAIL-1).
                self.bus.internal_error(
                    &About::core(),
                    "find the owners to tell about the network module",
                    problem,
                );
                vec![]
            }
        };
        for owner in owners {
            self.bus
                .emit_from(&About::client(owner), new.clone(), network::NAME);
        }
        self.bus.emit_from(&About::core(), new, network::NAME);
    }

    /// `apply` (§4.3): checks and stores a project file, and answers
    /// "applied" only once the module's `Status` says so (H1).
    pub fn apply_project(
        &self,
        caller: &Caller,
        project: &str,
        content: &str,
        answers: &[paddock_api::Answer],
        folder: Option<&str>,
        same_as: Option<&str>,
    ) -> Result<String, Problem> {
        if !paddock_api::util::valid_name(project) {
            return Err(Problem::new(
                "That is not a valid project name.",
                "Use lowercase letters, digits and '-'",
            ));
        }
        if let (Role::Agent, Some(answer)) = (caller.role, answers.first()) {
            // Refused before anything is kept (SEC-7).
            return Err(self.agent_may_not_approve(caller, project, &answer.line));
        }
        // A project's approvals belong to its folder (audit item 1, F1): an
        // apply from no folder would decide with them for any.
        let Some(folder) = folder else {
            return Err(Problem::new(
                "An apply must name the project folder its glassbox.yaml was read from. Nothing \
                 was changed.",
                "Update the glassbox client, or run glassbox apply in the project folder",
            ));
        };
        let folder = self.pin_folder(caller, folder)?;
        // A file that is refused binds nothing (review 2026-12-06): checked
        // first for the project it would be applied to, again once bound.
        let (found, _) = self.project_place(caller, project, &folder, same_as)?;
        self.check_file(caller.uid, &found, content)?;
        let (project, note) = self.bind_project(caller, project, &folder, same_as)?;
        let project = project.as_str();
        let before = self.declared(caller.uid, project)?;
        let file = self.check_file(caller.uid, project, content)?;
        let (decided, _) = self.decide_project(
            caller,
            project,
            &file,
            Some(content),
            answers,
            Some(&folder),
        )?;
        let closed: Vec<String> = decided
            .iter()
            .filter(|d| !d.open && !d.note.starts_with("closed: "))
            .map(|d| format!("{}: {}", d.line.box_name, d.line.text))
            .collect();
        // Running boxes the file now names but that were not wired: the
        // namespace is handed over only at a start (Q3).
        let waiting: Vec<String> = self
            .rows()?
            .into_iter()
            .filter(|r| {
                r.owner_uid == caller.uid
                    && r.project == project
                    && matches!(r.state, BoxState::Running | BoxState::Starting)
                    && file.wired(&r.name)
                    && !before.as_ref().is_some_and(|b| b.wired(&r.name))
            })
            .map(|r| r.name)
            .collect();
        let mut later = note.map(|n| format!(" {n}")).unwrap_or_default();
        if !waiting.is_empty() {
            later = format!(
                "{later} {} will be connected when started again: run glassbox run again.",
                waiting.join(", ")
            );
        }
        if let Some(note) = not_yet(&file) {
            later = format!("{later} {note}");
        }
        if let Some(note) = closed_ways(&decided) {
            later = format!("{later} {note}");
        }
        if !closed.is_empty() {
            later = format!(
                "{later} Closed until approved ({}): {}. See glassbox events; approve with \
                 glassbox approve <box> <line> --project {project}.",
                closed.len(),
                closed.join("; ")
            );
        }
        match self.in_force(caller.uid, project) {
            Ok(true) => Ok(format!("The project file of {project} is applied.{later}")),
            Ok(false) => Ok(format!(
                "The project file of {project} is kept; boxes it names are connected when they \
                 start.{later}"
            )),
            Err(reason) => Err(Problem::new(
                format!(
                    "The project file of {project} is kept, but the network module has not put it \
                     in force: {reason}. What was in force before still is."
                ),
                MODULE_FIX,
            )),
        }
    }

    /// Sends the desired state and waits for the module's word on the
    /// network project of (owner, project) (H1). False: it has none yet, so
    /// what is kept applies when a box of it starts.
    pub(super) fn in_force(&self, owner: u32, project: &str) -> Result<bool, String> {
        let net = self
            .state
            .net_projects()
            .map_err(|e| format!("glassbox could not read the network projects: {e}"))?
            .into_iter()
            .find(|r| r.owner == owner && r.project == project && r.state == HELD);
        let Some(net) = net else {
            return Ok(false);
        };
        let generation = self.push_desired().map_err(|p| p.message)?;
        let results = self.network.wait_status(generation, WIRING_LIMIT)?;
        match results
            .iter()
            .find(|r| r.net_id == net.net_id)
            .map(|r| &r.result)
        {
            Some(Outcome::Applied) => Ok(true),
            Some(Outcome::Refused { reason }) => Err(shorten_text(reason)),
            None => Err("it did not report on this project".into()),
        }
    }
}

/// The network numbers, read once on first need and shared by the boxes of
/// one `ps` (FST-1: one read, not one per box, during a cut).
pub type Numbers = std::cell::OnceCell<Option<Vec<crate::store::NetBoxRow>>>;

/// The live key of a box record among `numbers`.
pub(super) fn live_key(numbers: &[crate::store::NetBoxRow], box_id: &str) -> Option<NetKey> {
    numbers
        .iter()
        .find(|n| n.box_id == box_id && n.state == netstate::LIVE)
        .map(|n| NetKey {
            net_id: n.net_id,
            net_box: n.net_box,
            instance: n.instance,
        })
}

fn shorten_text(text: &str) -> String {
    paddock_api::util::shorten(&printable(text), 512)
}

impl Supervisor {
    /// Whether the box record numbered `net_box` runs or is starting; an
    /// unreadable record counts as running (it is looked at again later).
    fn wired_now(&self, numbers: &[crate::store::NetBoxRow], net_box: u32) -> bool {
        let Some(n) = numbers.iter().find(|n| n.net_box == net_box) else {
            return false;
        };
        match self.state.find(&n.box_id) {
            Ok(row) => still_wired(row.as_ref()),
            Err(e) => {
                self.bus
                    .internal_error(&About::core(), "read a box the network module holds", e);
                true
            }
        }
    }
}

/// Whether a box record still needs its network: it runs or is starting
/// (a start attaches its key itself). Gone, removed, ended, stopped or
/// waiting to restart: it does not, so its key is detached (§1.5, §2).
fn still_wired(row: Option<&BoxRow>) -> bool {
    row.is_some_and(|r| {
        r.removed_ms.is_none() && matches!(r.state, BoxState::Running | BoxState::Starting)
    })
}

/// The first wait before a refused Detach is sent again, and the longest.
const FIRST_RETRY: Duration = Duration::from_secs(1);
const LAST_RETRY: Duration = Duration::from_secs(60);

/// When each owed Detach that failed is sent again, by `net_box`, and
/// whether its failure was said (once until it succeeds; FAIL-1 without a
/// flood). Not stored: after a restart every owed key is tried at once.
#[derive(Debug, Default)]
pub struct Retries(HashMap<u32, Retry>);

#[derive(Debug, Clone, Copy)]
struct Retry {
    due: Instant,
    wait: Duration,
    told: bool,
}

impl Retries {
    pub fn due(&self, net_box: u32, now: Instant) -> bool {
        self.0.get(&net_box).is_none_or(|r| now >= r.due)
    }

    /// A try failed: the wait doubles, up to a minute. True for the first
    /// failure since the key last succeeded: that one is said.
    pub fn failed(&mut self, net_box: u32, now: Instant) -> bool {
        let r = self.0.entry(net_box).or_insert(Retry {
            due: now,
            wait: Duration::ZERO,
            told: false,
        });
        r.wait = (r.wait * 2).clamp(FIRST_RETRY, LAST_RETRY);
        r.due = now + r.wait;
        !std::mem::replace(&mut r.told, true)
    }

    /// It succeeded, or the box runs again.
    pub fn forget(&mut self, net_box: u32) {
        self.0.remove(&net_box);
    }

    /// The module is back: everything owed is tried now, not said again.
    pub fn all_due(&mut self, now: Instant) {
        for r in self.0.values_mut() {
            r.due = now;
        }
    }
}

/// Where an event of the module goes (§1.3, H7, N8).
#[derive(Debug, PartialEq, Eq)]
enum Placement<B, P> {
    /// The box record its `net_box` names: its owner's history.
    Box(B),
    /// No such box, but the project its `net_id` names: its owner's.
    Project(P),
    /// It names neither: about the machine, `_core`.
    Machine,
    /// It names a number glassbox does not know.
    Unknown,
}

/// `record` and `project`: what the event's numbers were found to be.
fn placement<B, P>(
    e: &plugin::PluginEvent,
    record: Option<B>,
    project: Option<P>,
) -> Placement<B, P> {
    match (record, project) {
        (Some(row), _) => Placement::Box(row),
        (None, Some(p)) => Placement::Project(p),
        (None, None) if e.net_box.is_none() && e.net_id.is_none() => Placement::Machine,
        (None, None) => Placement::Unknown,
    }
}

/// An event of the module about no box or project, as glassbox's own
/// warning (§1.3, N8): its kind is named in the text, its reason, fix,
/// class and "needs a person" are kept.
fn about_the_machine(e: &plugin::PluginEvent) -> NewEvent {
    NewEvent {
        kind: Kind::CoreWarning,
        reason: shorten_text(&format!(
            "The network module reported {} about no box or project: {}",
            printable(&e.kind),
            e.reason
        )),
        class: e.class,
        suggested_fix: shorten_text(&e.suggested_fix),
        requires_human: e.requires_human,
    }
}

impl Host for Supervisor {
    fn network(&self) -> &Network {
        &self.network
    }

    fn refused(&self, uid: u32, reason: &str) {
        self.bus.emit_limited(
            uid,
            &About::core(),
            NewEvent::new(
                Kind::DeniedApi,
                format!(
                    "A plugin connection of user {uid} was refused: {}",
                    shorten_text(reason)
                ),
                "Only the network module shipped with glassbox, running as its own user with \
                 the network capability alone, may connect",
            )
            .class(Class::Sensitive),
            "plugin",
        );
    }

    fn trouble(&self, what: &str, error: &str) {
        self.bus.emit_from(
            &About::core(),
            NewEvent::new(
                Kind::CoreWarning,
                format!("glassbox could not {what}: {}", shorten_text(error)),
                MODULE_FIX,
            ),
            "plugin",
        );
    }

    fn desired_due(&self) {
        let built_ms = after_releases(&self.netlock);
        let d = match self.build_desired() {
            Ok(d) => d,
            Err(problem) => {
                self.bus
                    .internal_error(&About::core(), "describe the network", problem);
                return;
            }
        };
        // Stored as the latest; the connection sends it after Welcome.
        let (_generation, sent) = self
            .network
            .send_desired(built_ms, d.projects, d.reserved, d.ingress);
        if let Err(e) = sent {
            self.trouble("send the desired state to the network module", &e);
        }
        // A module that is back gets every owed Detach at once.
        lock(&self.detach_retries).all_due(Instant::now());
    }

    fn assignments(&self, status: &plugin::ModuleStatus) {
        let projects = match self.state.net_projects() {
            Ok(p) => p,
            Err(e) => {
                self.bus
                    .internal_error(&About::core(), "read the network projects", e);
                return;
            }
        };
        for s in &status.subnets {
            if !projects.iter().any(|p| p.net_id == s.net_id) {
                continue;
            }
            match self.state.first_subnet(s.net_id, s.subnet) {
                Ok(Some(kept)) if kept != s.subnet => self.trouble(
                    "keep the network module to its subnets",
                    &format!(
                        "it uses {} for network project {}, which has {kept}",
                        s.subnet, s.net_id
                    ),
                ),
                Ok(_) => {}
                Err(e) => self.bus.internal_error(&About::core(), "keep a subnet", e),
            }
        }
        let numbers = match self.state.net_boxes() {
            Ok(n) => n,
            Err(e) => {
                self.bus
                    .internal_error(&About::core(), "read the network numbers", e);
                return;
            }
        };
        for b in &status.boxes {
            // Only a number this core gave, in the project it gave it to.
            let ours = numbers
                .iter()
                .any(|n| n.net_box == b.key.net_box && n.net_id == b.key.net_id);
            if !ours {
                continue;
            }
            // §1.5: the module holds a box that does not run (it ended
            // while nobody told the module, or a Detach was lost): owed.
            // Keys that are not ours are not in Desired; the module drops
            // those itself.
            if b.connected && !self.wired_now(&numbers, b.key.net_box) {
                if let Err(e) = self.state.mark_attached(&b.key, now_ms()) {
                    self.bus
                        .internal_error(&About::core(), "note a box to disconnect", e);
                }
            }
            match self.state.first_address(b.key.net_box, b.address) {
                Ok(Some(kept)) if kept != b.address => self.trouble(
                    "keep the network module to its addresses",
                    &format!(
                        "it uses {} for box number {}, which has {kept}",
                        b.address, b.key.net_box
                    ),
                ),
                Ok(_) => {}
                Err(e) => self
                    .bus
                    .internal_error(&About::core(), "keep an address", e),
            }
        }
        // §1.5: the newest word on which live boxes are not connected.
        *lock(&self.unconnected) = status
            .boxes
            .iter()
            .filter(|b| {
                !b.connected
                    && numbers.iter().any(|n| {
                        n.net_box == b.key.net_box
                            && n.net_id == b.key.net_id
                            && n.state == netstate::LIVE
                    })
            })
            .map(|b| b.key.net_box)
            .collect();
    }

    fn events(&self, events: Vec<plugin::PluginEvent>, allowed: &[String]) {
        let known = self
            .state
            .net_boxes()
            .and_then(|n| Ok((n, self.state.net_projects()?)));
        let (numbers, projects) = match known {
            Ok(k) => k,
            Err(e) => {
                // Not placed by guess: said as glassbox's own failure, with
                // how many were lost (FAIL-4).
                self.bus.internal_error(
                    &About::core(),
                    &format!("place {} events of the network module", events.len()),
                    e,
                );
                return;
            }
        };
        let mut dropped = 0u64;
        for e in events {
            let kind = if allowed.contains(&e.kind) {
                serde_json::from_value::<Kind>(serde_json::Value::String(e.kind.clone())).ok()
            } else {
                None
            };
            let Some(kind) = kind else {
                dropped += 1;
                continue;
            };
            // H7: by number; the history of the box record's owner.
            let record = match e
                .net_box
                .and_then(|n| numbers.iter().find(|x| x.net_box == n))
            {
                Some(n) => match self.state.find(&n.box_id) {
                    Ok(found) => found,
                    Err(err) => {
                        self.bus
                            .internal_error(&About::core(), "find the box of an event", err);
                        None
                    }
                },
                None => None,
            };
            let project = e
                .net_id
                .and_then(|id| projects.iter().find(|p| p.net_id == id));
            let (owner, about) = match placement(&e, record, project) {
                Placement::Box(row) => (row.owner_uid, about(&row)),
                // The owner's client history in that project: what a user
                // other than root reads besides their boxes (H7).
                Placement::Project(p) => (
                    p.owner,
                    About {
                        project: p.project.clone(),
                        ..About::client(p.owner)
                    },
                ),
                Placement::Machine => {
                    // §1.3, N8: about no box or project (a missing tool,
                    // packets that belong to no box): glassbox's own history,
                    // content kept, held to the module's budget so that it
                    // cannot flood `_core`.
                    let budget = self.network.user.map_or(u32::MAX, |u| u.uid);
                    if self
                        .bus
                        .within_budget(budget, "network module events about no box or project")
                    {
                        self.bus
                            .emit_from(&About::core(), about_the_machine(&e), network::NAME);
                    }
                    continue;
                }
                Placement::Unknown => {
                    self.trouble(
                        "place an event of the network module",
                        "it names a box or project glassbox does not know",
                    );
                    continue;
                }
            };
            self.bus.emit_limited(
                owner,
                &about,
                NewEvent {
                    kind,
                    reason: shorten_text(&e.reason),
                    class: e.class,
                    suggested_fix: paddock_api::util::shorten(&printable(&e.suggested_fix), 512),
                    requires_human: e.requires_human,
                },
                network::NAME,
            );
        }
        if dropped > 0 {
            self.trouble(
                "take events from the network module",
                &format!("{dropped} were of kinds its manifest does not list, and were dropped"),
            );
        }
    }

    fn plugin_down(&self, why: &str) {
        // Its word on connections ends with it; the outage is said instead.
        lock(&self.unconnected).clear();
        self.module_changed(module_down(why));
    }

    fn plugin_up(&self, since_ms: u64) {
        self.module_changed(module_up(now_ms().saturating_sub(since_ms)));
    }
}

/// `plugin.down` (§1.4); the event's own time is when it was noticed.
fn module_down(why: &str) -> NewEvent {
    NewEvent::new(
        Kind::PluginDown,
        format!(
            "The network module stopped. {why} Running boxes keep their connections as they \
             are; names are not answered; boxes that need a network will not start until it is \
             back."
        ),
        MODULE_FIX,
    )
    .human()
}

/// `plugin.up` with the outage's length (§1.4).
fn module_up(down_ms: u64) -> NewEvent {
    NewEvent::new(
        Kind::PluginUp,
        format!(
            "The network module is back after {}; boxes that need a network can start again.",
            length(down_ms)
        ),
        "Nothing to do",
    )
}

/// A length of time in plain words, rounded down.
fn length(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        0..120 => format!("{s} s"),
        120..7200 => format!("{} min", s / 60),
        _ => format!("{} h", s / 3600),
    }
}

/// I6 (c): the time a desired state is dated from, read before it is built.
/// Releases are dated and stored under the network lock, so one dated before
/// this time is stored before the state is read and is left out of it; the
/// wait for the next millisecond makes "before" strict even when a release
/// came just before (in the same millisecond: test_64 "then the address is
/// freed"). A clock set back gives an earlier time, which frees less (FAIL-2).
fn after_releases(netlock: &Mutex<()>) -> u64 {
    let _net = lock(netlock);
    let then = now_ms();
    loop {
        let now = now_ms();
        if now != then {
            return now;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_is_dated_after_a_release_just_before_it() {
        // I6 (c): `since < built` must hold for a release made just before.
        let netlock = Mutex::new(());
        for _ in 0..200 {
            let since = {
                let _net = lock(&netlock);
                now_ms()
            };
            assert!(since < after_releases(&netlock));
        }
    }

    fn module_event(net_id: Option<u32>, net_box: Option<u32>) -> plugin::PluginEvent {
        plugin::PluginEvent {
            time: 1,
            kind: "denied.network".into(),
            net_id,
            net_box,
            reason: "12 packets from outside towards a box were dropped".into(),
            class: Class::Sensitive,
            suggested_fix: "Nothing to do unless you expected them".into(),
            requires_human: true,
        }
    }

    #[test]
    fn an_event_naming_no_box_or_project_is_placed_with_glassbox_not_dropped() {
        // N8 (§1.3): names neither number -> `_core`; names a number that is
        // unknown -> the "does not know" warning, as before.
        let p = |e: &plugin::PluginEvent, row: Option<u8>, project: Option<u8>| {
            placement(e, row, project)
        };
        assert_eq!(p(&module_event(None, None), None, None), Placement::Machine);
        let unknown = [(None, Some(4)), (Some(2), None), (Some(2), Some(4))];
        for (net_id, net_box) in unknown {
            let e = module_event(net_id, net_box);
            assert_eq!(
                p(&e, None, None),
                Placement::Unknown,
                "{net_id:?} {net_box:?}"
            );
        }
        // Found numbers keep their place (H7).
        let both = module_event(Some(2), Some(4));
        assert_eq!(p(&both, Some(1), Some(2)), Placement::Box(1));
        assert_eq!(p(&both, None, Some(2)), Placement::Project(2));
        let project = module_event(Some(2), None);
        assert_eq!(p(&project, None, Some(2)), Placement::Project(2));
    }

    #[test]
    fn an_event_about_the_machine_keeps_its_kind_reason_and_fix() {
        // N8: a core.warning in `_core` that still says what the module said.
        let e = module_event(None, None);
        let w = about_the_machine(&e);
        assert_eq!(w.kind, Kind::CoreWarning);
        assert!(w.reason.contains("denied.network"), "{}", w.reason);
        assert!(w.reason.contains(&e.reason), "{}", w.reason);
        assert_eq!(w.suggested_fix, e.suggested_fix);
        assert_eq!(w.class, Class::Sensitive);
        assert!(w.requires_human);
        // The module's text is made printable and bounded, as for boxes.
        let mut long = module_event(None, None);
        long.reason = format!("\u{1b}[31m{}", "x".repeat(4000));
        long.suggested_fix = "y".repeat(4000);
        let w = about_the_machine(&long);
        assert!(!w.reason.contains('\u{1b}'), "{}", w.reason);
        assert!(w.reason.len() <= 600 && w.suggested_fix.len() <= 600);
    }

    #[test]
    fn the_modules_coming_and_going_is_said_plainly() {
        // §1.4: what still works, what does not, and how long it was away.
        let down = module_down(network::SILENT);
        assert_eq!(down.kind, Kind::PluginDown);
        assert!(down.requires_human);
        for part in ["stopped answering", "Running boxes keep", "will not start"] {
            assert!(down.reason.contains(part), "{}", down.reason);
        }
        let up = module_up(95_500);
        assert_eq!(up.kind, Kind::PluginUp);
        assert!(up.reason.contains("after 95 s"), "{}", up.reason);
        assert_eq!(length(0), "0 s");
        assert_eq!(length(120_000), "2 min");
        assert_eq!(length(3 * 3_600_000 + 1), "3 h");
    }

    #[test]
    fn a_refused_detach_is_tried_again_ever_more_slowly_and_said_once() {
        // §1.5, REL-2, FAIL-1: retried until it succeeds, without a flood.
        let mut r = Retries::default();
        let t = Instant::now();
        assert!(r.due(7, t), "never tried: due");
        assert!(r.failed(7, t), "the first failure is said");
        assert!(!r.due(7, t) && r.due(7, t + FIRST_RETRY));
        let mut now = t;
        for _ in 0..20 {
            now += Duration::from_secs(1000);
            assert!(!r.failed(7, now), "later failures are not said");
        }
        assert!(!r.due(7, now + LAST_RETRY - Duration::from_millis(1)));
        assert!(r.due(7, now + LAST_RETRY), "a minute at most");
        assert!(r.due(8, now), "another key is not held up");
        r.all_due(now);
        assert!(r.due(7, now), "the module is back: at once");
        assert!(!r.failed(7, now), "and not said again");
        r.forget(7);
        assert!(r.due(7, now));
        assert!(r.failed(7, now), "after a success a new failure is said");
    }

    #[test]
    fn only_a_box_that_runs_or_starts_keeps_its_network() {
        // §1.5 "Detach keys of boxes not live"; §2 boxes found dead.
        let mut row = crate::netstate::tests::record("a", 5, "p", "a");
        for (state, wired) in [
            (BoxState::Running, true),
            (BoxState::Starting, true),
            (BoxState::Restarting, false),
            (BoxState::Stopped, false),
            (BoxState::Exited, false),
            (BoxState::Failed, false),
            (BoxState::Removed, false),
        ] {
            row.state = state;
            assert_eq!(still_wired(Some(&row)), wired, "{state:?}");
        }
        row.state = BoxState::Running;
        row.removed_ms = Some(1);
        assert!(!still_wired(Some(&row)), "removed");
        assert!(!still_wired(None), "no record");
    }

    #[test]
    fn ways_in_no_approval_opens_are_said_in_one_bounded_sentence() {
        // I7, §4.1, RT2-1: one warning per run, whatever the number of lines.
        let file = parse_project(
            "boxes:\n  web:\n    listens: [5000]\n    ingress: [a.example.com]\n    egress: \
             [x.example.com]\n  bare:\n    ingress: [b.example.com]\n",
        )
        .unwrap();
        let ctx = crate::access::Context {
            assigned_to: 7,
            ..Default::default()
        };
        let d = crate::access::decide(&crate::access::lines(&file), &[], &[], &[], &ctx);
        let note = closed_ways(&d).unwrap();
        assert!(note.contains("keeps them closed"), "{note}");
        assert!(
            note.contains("web: ingress a.example.com (a.example.com is not assigned to user 7")
        );
        assert!(note.contains("bare: ingress b.example.com (the box lists no TCP port"));
        assert!(
            !note.contains("x.example.com"),
            "an egress line is asked, not here"
        );
        let many: String = (0..20)
            .map(|i| format!("      - h{i}.example.com\n"))
            .collect();
        let file = parse_project(&format!(
            "boxes:\n  web:\n    listens: [5000]\n    ingress:\n{many}"
        ))
        .unwrap();
        let d = crate::access::decide(&crate::access::lines(&file), &[], &[], &[], &ctx);
        assert!(closed_ways(&d).unwrap().contains("and 12 more"));
        let none = parse_project("boxes:\n  web:\n    egress: [x.example.com]\n").unwrap();
        let d = crate::access::decide(&crate::access::lines(&none), &[], &[], &[], &ctx);
        assert_eq!(closed_ways(&d), None);
    }

    #[test]
    fn what_is_not_in_force_yet_is_said() {
        // Fail closed and visible (USE-3): outside access and replicas.
        let file = |text: &str| parse_project(text).unwrap();
        assert_eq!(
            not_yet(&file("boxes:\n  a:\n    needs: [b]\n  b: {}\n")),
            None
        );
        // Egress is asked about now (§4.4), not "not yet".
        assert_eq!(
            not_yet(&file("boxes:\n  a:\n    egress: [x.example.com]\n")),
            None
        );
        // Slice 4: ingress is decided per line (asked, approved, and open
        // only when the administrator assigned it, I7); unassigned lines say
        // so themselves (`access` tests), not here.
        assert_eq!(
            not_yet(&file("boxes:\n  a:\n    ingress: [a.example.com]\n")),
            None
        );
        let copies = not_yet(&file("boxes:\n  a:\n    replicas: 2\n")).unwrap();
        assert!(copies.contains("one copy"), "{copies}");
        let both = not_yet(&file(
            "boxes:\n  a:\n    replicas: 2\n    ingress: [a.example.com]\n",
        ))
        .unwrap();
        assert!(both.contains("one copy"), "{both}");
    }
}
