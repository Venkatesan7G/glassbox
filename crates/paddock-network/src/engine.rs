//! Makes the machine's network match the desired state, and keeps it so
//! (REL-2, REL-3). Every failure leaves less connectivity, never more
//! (FAIL-2), and becomes an event (FAIL-1).
//!
//! The desired state is applied per network project (H1): a project that
//! cannot be applied exactly is refused alone. For it only the removals are
//! applied (what its earlier and its new description both hold), and it never
//! holds up another project.
//!
//! Boxes and projects are known by the numbers the core assigns (I1); names
//! are display text and the DNS names of one project.
//!
//! Order matters: rules exist before the bridge or interface they govern, and
//! interfaces are removed before their rules. A box has rules only while it is
//! connected. Its interface is switched on only after its address filter and
//! port settings have been read back. If the rules cannot be applied, every box
//! interface is switched off. A removed box's connection entries are deleted
//! before it counts as detached (I6 b).
//!
//! The module keeps nothing on disk (REL-4). After a restart it learns what it
//! had set up from the names it put on the interfaces and the comments on the
//! learnt addresses, until the core sends the desired state again.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::BorrowedFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use paddock_api::plugin::{
    validate_each, Activity, BoxTraffic, Flow, FlowKind, NetKey, NetProject, Outcome,
    ProjectResult, SubnetAssignment, MAX_ACTIVITY_ITEMS,
};
use paddock_api::util::lock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::boxside::{BoxNetConfig, BOX_INTERFACE};
use crate::dns::names::{Local, NameService};
use crate::dns::server::{Allow, Client, Shared, Zone, MAX_TTL};
use crate::dns::split::FromChild;
use crate::events::{now_ms, Class, EventSink, Kind, NetEvent};
use crate::host::{self, Check};
use crate::ingress;
use crate::model::{domain_matches, BoxDef, Egress, Ingress, Need, Protocol, Route};
use crate::nft::{self, Destination, Entry, Refill};
use crate::pool::{self, Allocation, Limits, Net};
use crate::proxy;
use crate::routing;
use crate::system::{self, Reread, System, Tool, ToolError, PASSED_PATH};
use crate::{bpf, DNS_PORT, TABLE};

/// Extra time an address stays allowed beyond the lifetime given to the box.
const GRACE_SECONDS: u32 = 5;
/// Start of the label on every interface the module made.
const OWNED: &str = "glassbox:";
/// How long a connected box's interface may be missing before it is reported:
/// a box that ends takes its interface along shortly before the core says so.
const MISSING_MS: u64 = 5_000;
/// Longest text taken from the name server's process.
const MAX_TEXT: usize = 600;
/// Seconds before the next attempt to restore, by the number of failed ones.
/// The first retry comes with the next check, at most a second later.
const RETRY_SECONDS: [u64; 7] = [0, 1, 2, 4, 8, 16, 30];
/// What an asker is told while the network is cut off.
const CUT_REFUSED: &str = "glassbox's firewall or routing rules are not, or may not be, as it \
                           wrote them, so the network of every box is switched off until they are \
                           restored";
/// Why boxes are cut, and what to do, when the rules cannot be read. Who or
/// what is behind it is not known.
const UNCHECKED: &str = "glassbox's firewall rules could not be checked and may have been changed";
const UNCHECKED_FIX: &str = "Check that nft works on this machine. glassbox tries again by itself.";
/// The same when the routing rules cannot be put in place.
/// How long the reload program may take before its silence is reported.
const PROXY_WAIT_MS: u64 = 30_000;
const UNROUTED: &str = "glassbox's routing rules are not in place and could not be put back";
const UNROUTED_FIX: &str =
    "Read the network module's log for the reason. glassbox tries again by itself.";
const CUT_FIX: &str = "Find out what else changes this machine's firewall (for example a service \
                       that reloads nftables). Nothing else to do: glassbox restores its rules.";
/// What an asker is told when the rules cannot be set.
const RULES_REFUSED: &str = "the firewall rules for boxes could not be set, so the network of \
                             every box is switched off; the network module's log says why";

#[derive(Debug, Clone)]
pub struct Config {
    /// Project subnets are taken from here.
    pub pool: Net,
    /// Where the reverse proxy configuration is written.
    pub ingress_file: Option<PathBuf>,
    /// Where the reload program writes what happened to the proposal (§6).
    pub proxy_result: Option<PathBuf>,
    /// The user the reverse proxy runs as: it alone, besides root, reaches the
    /// ingress ports of boxes (I9). `None`: it reaches none (FAIL-2).
    pub proxy_uid: Option<u32>,
    /// Outside resolvers. `None`: those in `/etc/resolv.conf`.
    pub upstreams: Option<Vec<SocketAddr>>,
    /// Names are served only when this is set (tests without a network clear
    /// it).
    pub serve_names: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            pool: Net::new(Ipv4Addr::new(10, 213, 0, 0), 16),
            ingress_file: None,
            proxy_result: None,
            proxy_uid: None,
            upstreams: None,
            serve_names: true,
        }
    }
}

/// The whole desired state, as the core sends it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Wanted {
    pub projects: Vec<NetProject>,
    /// Subnets no project may get (N7, I6).
    pub reserved_subnets: Vec<Ipv4Addr>,
    /// Ingress by network project number. The core sends none before the
    /// administrator can assign names and ports (slice 4).
    pub ingress: Vec<(u32, Ingress)>,
}

/// Something that is not working now, and since when (PLG-4, FAIL-3).
pub use paddock_api::plugin::Problem;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assignment {
    pub key: NetKey,
    pub subnet: Ipv4Addr,
    pub connected: bool,
    pub config: BoxNetConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// Subnets and addresses to be kept by the core and sent back in the
    /// desired state.
    pub subnets: Vec<SubnetAssignment>,
    pub boxes: Vec<Assignment>,
    pub problems: Vec<Problem>,
    pub checks: Vec<Check>,
}

/// What one `sync` did: a result for every project sent (H1).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Synced {
    pub per_project: Vec<ProjectResult>,
    pub status: Status,
}

/// What an event or a problem is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum About {
    Machine,
    Project(u32),
    Box(NetKey),
}

#[derive(Debug, Clone, PartialEq)]
struct Attached {
    /// Unknown after a restart of the module.
    netns: Option<u64>,
    missing_since: Option<u64>,
}

/// What was taken from a connected box, while the open connections it allowed
/// are not deleted yet (T25).
#[derive(Debug, Clone, Copy, Default)]
struct Revoked {
    needs: bool,
    egress: bool,
    /// Connections from the machine to the box (I9).
    machine: bool,
    /// Switched off because they could not be deleted.
    cut: bool,
}

/// The firewall or routing rules are not, or may not be, as written: every box
/// and bridge interface is off until they are restored (phase 2 design §5,
/// FAIL-2).
#[derive(Debug, Clone, Copy)]
struct Cut {
    since_ms: u64,
    fix: &'static str,
    /// Attempts to restore that failed.
    failures: u32,
    retry_at_ms: u64,
}

/// Names and owners, for messages. Kept apart from the state so that events of
/// the name server can be named while the engine is busy. Entries of removed
/// boxes stay: late events are still theirs (I8).
#[derive(Default)]
struct Directory {
    /// Number to (owner, name).
    projects: BTreeMap<u32, (u32, String)>,
    boxes: BTreeMap<NetKey, String>,
    /// Boxes the desired state holds now.
    current: BTreeSet<NetKey>,
}

/// The desired state in force.
#[derive(Debug, Clone, Default, PartialEq)]
struct InForce {
    projects: BTreeMap<u32, NetProject>,
    ingress: Vec<(u32, Ingress)>,
}

impl InForce {
    fn boxes(&self) -> impl Iterator<Item = (NetKey, &NetProject, &BoxDef)> {
        self.projects.values().flat_map(|p| {
            p.project
                .boxes
                .iter()
                .filter_map(move |b| Some((p.key(&b.name, b.instance)?, p, b)))
        })
    }

    /// The ports of a box that the reverse proxy serves.
    fn proxy_ports(&self, net_id: u32, box_name: &str) -> BTreeSet<u16> {
        self.ingress
            .iter()
            .filter(|(id, i)| {
                *id == net_id && i.box_name == box_name && matches!(i.route, Route::Http { .. })
            })
            .map(|(_, i)| i.port)
            .collect()
    }

    fn find(&self, key: &NetKey) -> Option<(&NetProject, &BoxDef)> {
        let p = self.projects.get(&key.net_id)?;
        let b = p
            .project
            .boxes
            .iter()
            .find(|b| p.key(&b.name, b.instance) == Some(*key))?;
        Some((p, b))
    }
}

fn seen<'a>(s: &'a State, comment: &str) -> Option<&'a Usage> {
    s.usage.get(comment)
}

#[derive(Default)]
struct Usage {
    packets: u64,
    bytes: u64,
    last_seen_ms: Option<u64>,
}

#[derive(Default)]
struct State {
    desired: Option<InForce>,
    alloc: Allocation,
    /// Projects of the last desired state that were not applied, and why.
    refused_projects: BTreeMap<u32, String>,
    attached: BTreeMap<NetKey, Attached>,
    /// Learnt destinations: box -> (destination, name) -> expiry.
    learnt: BTreeMap<NetKey, BTreeMap<(Destination, String), u64>>,
    /// Addresses of removed boxes whose connection entries are not deleted
    /// yet: not given to another box, and tried again.
    unflushed: BTreeMap<NetKey, Ipv4Addr>,
    /// Connected boxes whose revoked connections are still to be deleted.
    revoked: BTreeMap<NetKey, Revoked>,
    /// The table as it was right after the last successful change.
    applied: Option<(nft::View, Value)>,
    /// The routing rules were in place once: from then on, putting one back is
    /// something to say.
    routed: bool,
    cut: Option<Cut>,
    problems: BTreeMap<String, (Problem, About)>,
    checks: Vec<Check>,
    counters: BTreeMap<String, u64>,
    usage: BTreeMap<String, Usage>,
    /// Per box: packets it had sent when last counted, and when that grew.
    link_seen: BTreeMap<NetKey, (u64, Option<u64>)>,
    /// When the last proposal to the reverse proxy was written.
    proxy_since: Option<u64>,
    /// The generation Caddy was last confirmed to run.
    proxy_confirmed: Option<String>,
    /// The generation of the newest proposal.
    proxy_proposed: Option<String>,
    refused: BTreeSet<(NetKey, Ipv4Addr, &'static str, u16)>,
    filtered: BTreeMap<NetKey, u64>,
}

pub struct Engine {
    system: Arc<dyn System>,
    pub events: Arc<EventSink>,
    /// Counts repeated reports instead of repeating them.
    reports: Arc<Shared>,
    names: Arc<dyn NameService>,
    config: Config,
    state: Mutex<State>,
    directory: Mutex<Directory>,
}

/// Gives the name servers a way back to the engine without keeping it alive.
struct Back(Weak<Engine>);

impl Allow for Back {
    fn allow(
        &self,
        key: &NetKey,
        name: &str,
        addresses: &[Ipv4Addr],
        seconds: u32,
    ) -> Result<(), String> {
        match self.0.upgrade() {
            Some(engine) => engine.allow(key, name, addresses, seconds),
            None => Err("the network module is stopping".into()),
        }
    }
}

impl FromChild for Engine {
    fn allow(
        &self,
        key: &NetKey,
        name: &str,
        addresses: &[Ipv4Addr],
        seconds: u32,
    ) -> Result<(), String> {
        Engine::allow(self, key, name, addresses, seconds)
    }

    fn event(&self, event: NetEvent) {
        self.accept_resolver_event(event);
    }
}

fn bridge_label(net_id: u32, owner: u32, project: &str, subnet: Net) -> String {
    format!("{OWNED}bridge:{project}:{}:{net_id}:{owner}", subnet.base)
}

fn veth_label(key: &NetKey, project: &str, name: &str, address: Ipv4Addr) -> String {
    format!(
        "{OWNED}box:{project}:{name}:{}:{address}:{}:{}",
        key.instance, key.net_id, key.net_box
    )
}

enum Label {
    Bridge {
        net_id: u32,
        owner: u32,
        project: String,
        subnet: Net,
    },
    Box {
        key: NetKey,
        name: String,
        address: Ipv4Addr,
    },
}

fn parse_label(text: &str) -> Option<Label> {
    let parts: Vec<&str> = text.strip_prefix(OWNED)?.split(':').collect();
    match parts.as_slice() {
        ["bridge", project, base, net_id, owner] => Some(Label::Bridge {
            net_id: net_id.parse().ok()?,
            owner: owner.parse().ok()?,
            project: project.to_string(),
            subnet: Net::new(base.parse().ok()?, 24),
        }),
        ["box", _project, name, instance, address, net_id, net_box] => Some(Label::Box {
            key: NetKey {
                net_id: net_id.parse().ok()?,
                net_box: net_box.parse().ok()?,
                instance: instance.parse().ok()?,
            },
            name: name.to_string(),
            address: address.parse().ok()?,
        }),
        _ => None,
    }
}

/// The network interfaces of the machine, by name.
type Links = BTreeMap<String, Value>;

fn label_of(link: &Value) -> &str {
    link["ifalias"].as_str().unwrap_or("")
}

fn is_up(link: &Value) -> bool {
    link["flags"]
        .as_array()
        .is_some_and(|f| f.iter().any(|v| v == "UP"))
}

fn problem_text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// How the table differs from what was written, if it does.
fn tampering(listing: Option<&Value>, written: &Value) -> Option<&'static str> {
    match listing {
        None => Some("had been removed"),
        Some(l) if nft::fingerprint(l) != *written => Some("had been changed"),
        Some(_) => None,
    }
}

/// The ports both needs lines open. `None`: none, so the edge goes. An empty
/// list means every port.
fn common_ports(old: &[u16], new: &[u16]) -> Option<Vec<u16>> {
    match (old.is_empty(), new.is_empty()) {
        (true, true) => Some(Vec::new()),
        (true, false) => Some(new.to_vec()),
        (false, true) => Some(old.to_vec()),
        (false, false) => {
            let both: Vec<u16> = old.iter().filter(|p| new.contains(p)).copied().collect();
            (!both.is_empty()).then_some(both)
        }
    }
}

/// What an earlier and a new description of a project both hold: all that is
/// applied of a project that is refused, so that removals always take effect
/// and nothing new is opened (H1).
fn removals_only(old: &NetProject, new: &NetProject, reserved: &[Ipv4Addr]) -> Option<NetProject> {
    if old.owner != new.owner || old.net_id != new.net_id {
        return None;
    }
    let mut out = old.clone();
    out.project.boxes = old
        .project
        .boxes
        .iter()
        .filter_map(|was| {
            let key = old.key(&was.name, was.instance)?;
            let now = new.project.boxes.iter().find(|b| {
                new.box_ids.get(&b.name) == Some(&key.net_box) && b.instance == key.instance
            })?;
            let needs: Vec<Need> = was
                .needs
                .iter()
                .flat_map(|a| {
                    now.needs
                        .iter()
                        .filter(|b| b.box_name == a.box_name)
                        .filter_map(|b| {
                            Some(Need {
                                box_name: a.box_name.clone(),
                                ports: common_ports(&a.ports, &b.ports)?,
                            })
                        })
                })
                .collect();
            let egress: Vec<Egress> = was
                .egress
                .iter()
                .filter_map(|a| {
                    let ports: Vec<u16> = a
                        .ports
                        .iter()
                        .filter(|port| {
                            now.egress.iter().any(|b| {
                                b.domain == a.domain
                                    && b.protocol == a.protocol
                                    && b.ports.contains(port)
                            })
                        })
                        .copied()
                        .collect();
                    (!ports.is_empty()).then(|| Egress { ports, ..a.clone() })
                })
                .collect();
            let mut listens = was.listens.clone();
            listens.retain(|l| now.listens.contains(l));
            Some(BoxDef {
                needs,
                egress,
                listens,
                ..was.clone()
            })
        })
        .collect();
    let kept: BTreeSet<&str> = out.project.boxes.iter().map(|b| b.name.as_str()).collect();
    out.box_ids.retain(|name, _| kept.contains(name.as_str()));
    // a subnet the core holds back is nobody's any more
    if out.project.subnet.is_some_and(|s| reserved.contains(&s)) {
        return None;
    }
    Some(out)
}

fn all_refused(projects: &[NetProject], reason: &str) -> Vec<ProjectResult> {
    projects
        .iter()
        .map(|p| ProjectResult {
            net_id: p.net_id,
            result: Outcome::Refused {
                reason: reason.to_string(),
            },
        })
        .collect()
}

impl Engine {
    /// An engine whose name servers run in this process.
    pub fn new(system: Arc<dyn System>, events: Arc<EventSink>, config: Config) -> Arc<Engine> {
        let system: Arc<dyn System> = Arc::new(Reread::new(system, events.clone()));
        let reports = Arc::new(Shared::new(
            events.clone(),
            config.upstreams.clone().unwrap_or_default(),
        ));
        Arc::new_cyclic(|this: &Weak<Engine>| Engine {
            system,
            events,
            names: Arc::new(Local::new(reports.clone(), Arc::new(Back(this.clone())))),
            reports,
            config,
            state: Mutex::default(),
            directory: Mutex::default(),
        })
    }

    /// An engine whose names are served by `names`.
    pub fn with_names(
        system: Arc<dyn System>,
        events: Arc<EventSink>,
        config: Config,
        names: Arc<dyn NameService>,
    ) -> Arc<Engine> {
        let system: Arc<dyn System> = Arc::new(Reread::new(system, events.clone()));
        let reports = Arc::new(Shared::new(events.clone(), Vec::new()));
        names.upstreams(config.upstreams.clone().unwrap_or_default());
        Arc::new(Engine {
            system,
            events,
            reports,
            names,
            config,
            state: Mutex::default(),
            directory: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // after a panic elsewhere the next reconciliation repairs what is wrong
        lock(&self.state)
    }

    fn directory(&self) -> MutexGuard<'_, Directory> {
        lock(&self.directory)
    }

    /// The owner of every network project heard of.
    pub fn owners(&self) -> BTreeMap<u32, u32> {
        self.directory()
            .projects
            .iter()
            .map(|(id, (owner, _))| (*id, *owner))
            .collect()
    }

    fn project_name(&self, net_id: u32) -> String {
        self.directory()
            .projects
            .get(&net_id)
            .map_or_else(|| format!("number {net_id}"), |(_, n)| n.clone())
    }

    fn box_name(&self, key: &NetKey) -> String {
        let name = self
            .directory()
            .boxes
            .get(key)
            .cloned()
            .unwrap_or_else(|| format!("number {}", key.net_box));
        if key.instance == 0 {
            name
        } else {
            format!("{name} (copy {})", key.instance)
        }
    }

    /// Fills in what an event is about.
    fn place(&self, event: NetEvent, about: About) -> NetEvent {
        match about {
            About::Machine => event,
            About::Project(id) => event
                .about(&self.project_name(id), "")
                .numbered(Some(id), None),
            About::Box(key) => event
                .about(&self.project_name(key.net_id), &self.box_name(&key))
                .numbered(Some(key.net_id), Some(key.net_box)),
        }
    }

    /// Records a problem; an event is emitted when it appears or changes.
    fn trouble(&self, s: &mut State, what: &str, reason: String, fix: &str, about: About) {
        // the same words about another box are another problem (L5)
        if s.problems
            .get(what)
            .is_some_and(|p| p.0.reason == reason && p.1 == about)
        {
            return;
        }
        let event = NetEvent::new(Kind::Error, reason.clone(), fix);
        self.events.emit(self.place(event, about));
        let since_ms = s.problems.get(what).map_or_else(now_ms, |p| p.0.since_ms);
        // L5: the core shows a problem to the owner of what it names
        let (net_id, net_box) = match about {
            About::Machine => (None, None),
            About::Project(id) => (Some(id), None),
            About::Box(key) => (Some(key.net_id), Some(key.net_box)),
        };
        s.problems.insert(
            what.to_string(),
            (
                Problem {
                    what: what.to_string(),
                    since_ms,
                    reason,
                    suggested_fix: fix.to_string(),
                    net_box,
                    net_id,
                },
                about,
            ),
        );
    }

    fn solved(&self, s: &mut State, what: &str) {
        if let Some((p, about)) = s.problems.remove(what) {
            let event = NetEvent::new(
                Kind::Warning,
                format!("Working again: {}", p.reason),
                "Nothing to do.",
            );
            self.events.emit(self.place(event, about));
        }
    }

    fn repaired(&self, reason: String, about: About) {
        let event = NetEvent::new(
            Kind::Warning,
            reason,
            "Find out what else changes glassbox's network settings on this machine.",
        );
        self.events.emit(self.place(event, about));
    }

    fn ip(&self, args: &[&str]) -> Result<String, ToolError> {
        self.system.run(Tool::Ip, args, None, None)
    }

    fn links(&self) -> Result<Links, ToolError> {
        Ok(system::json(
            self.system.as_ref(),
            Tool::Ip,
            &["-d", "-j", "link", "show"],
        )?
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| Some((l["ifname"].as_str()?.to_string(), l.clone())))
        .collect())
    }

    fn nft_apply(&self, transaction: &Value) -> Result<(), ToolError> {
        self.system.run(
            Tool::Nft,
            &["-j", "-f", "-"],
            Some(&transaction.to_string()),
            None,
        )?;
        Ok(())
    }

    /// The table as it is, or `None` if it does not exist.
    fn nft_listing(&self) -> Result<Option<Value>, ToolError> {
        if !self.table_present()? {
            return Ok(None);
        }
        match system::json(
            self.system.as_ref(),
            Tool::Nft,
            &["-j", "list", "table", "inet", TABLE],
        ) {
            Ok(listing) => Ok(Some(listing)),
            // removed between the two commands: that is an answer, not an error
            Err(e) => match self.table_present() {
                Ok(false) => Ok(None),
                _ => Err(e),
            },
        }
    }

    fn table_present(&self) -> Result<bool, ToolError> {
        let tables = system::json(self.system.as_ref(), Tool::Nft, &["-j", "list", "tables"])?;
        Ok(tables["nftables"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|o| o["table"]["family"] == "inet" && o["table"]["name"] == TABLE))
    }

    /// Puts the routing rules and the dummy interface in place (design §5), or
    /// takes them away where there is no box network (`wanted`). What had been
    /// there and was gone is said (FAIL-1), and so is a machine they are left
    /// out on (FAIL-3).
    fn ensure_routing(&self, s: &mut State, wanted: bool) -> Result<(), ToolError> {
        if !wanted {
            routing::remove(self.system.as_ref(), self.config.pool)?;
            s.routed = false;
            self.solved(s, "backstop strict");
            return Ok(());
        }
        let own: Vec<String> = s
            .alloc
            .subnets
            .keys()
            .map(|id| pool::bridge_name(*id))
            .chain(s.attached.keys().map(pool::veth_name))
            .collect();
        let added = match routing::ensure(self.system.as_ref(), self.config.pool, &own)? {
            routing::Backstop::InPlace { added, beside } => {
                if !beside.is_empty() {
                    self.events.emit(NetEvent::new(
                        Kind::Warning,
                        format!(
                            "Another dummy interface appeared while glassbox made its own ({}). \
                             Loading the kernel's dummy driver makes one unless the machine sets \
                             numdummies=0. glassbox does not use it and leaves it as it is.",
                            beside.join(", ")
                        ),
                        "If nothing else uses it, the administrator can remove it with ip link \
                         delete, and stop it coming back with the line options dummy numdummies=0 \
                         in a file in /etc/modprobe.d.",
                    ));
                }
                added
            }
            routing::Backstop::Strict(place) => {
                s.routed = false;
                // no ": " in it: events about the machine are cut there (L5)
                self.trouble(
                    s,
                    "backstop strict",
                    format!(
                        "The routing backstop is left out, because the reverse-path filter \
                         (rp_filter) is strict for {place} and the backstop would drop allowed \
                         traffic. Boxes work as declared. If another program removes \
                         glassbox's firewall rules, box traffic is not held back until \
                         glassbox notices and cuts it off."
                    ),
                    "To have the backstop, the administrator can set rp_filter to loose (2) or \
                     off (0). glassbox never changes it.",
                    About::Machine,
                );
                return Ok(());
            }
        };
        self.solved(s, "backstop strict");
        if s.routed && !added.is_empty() {
            self.events.emit(NetEvent::new(
                Kind::Warning,
                format!(
                    "Another program removed or changed parts of glassbox's routing rules, now \
                     put back ({}). Meanwhile box traffic was held back by the firewall rules \
                     only.",
                    added.join(" and ")
                ),
                CUT_FIX,
            ));
        }
        s.routed = true;
        Ok(())
    }

    /// The routing rules under a table that is in place; where they cannot be
    /// put back every box is cut off (FAIL-2). `false`: cut.
    fn check_routing(&self, s: &mut State) -> bool {
        let Some((view, _)) = &s.applied else {
            return true;
        };
        let wanted = !view.projects.is_empty();
        match self.ensure_routing(s, wanted) {
            Ok(()) => {
                self.solved(s, "routing");
                true
            }
            Err(e) => {
                self.trouble(
                    s,
                    "routing",
                    format!("glassbox's routing rules are not in place: {e}"),
                    "Check what else changes this machine's routing rules.",
                    About::Machine,
                );
                self.cut(s, UNROUTED, UNROUTED_FIX);
                false
            }
        }
    }

    /// Switches every box interface off: no connectivity is better than
    /// unfiltered connectivity.
    fn quarantine(&self, s: &mut State) {
        s.applied = None;
        let names: Vec<(String, NetKey)> = match self.links() {
            Ok(links) => links
                .iter()
                .filter_map(|(name, l)| match parse_label(label_of(l)) {
                    Some(Label::Box { key, .. }) => Some((name.clone(), key)),
                    _ => None,
                })
                .collect(),
            // fall back to the names the module would have used
            Err(e) => {
                self.trouble(
                    s,
                    "links",
                    format!("The network interfaces cannot be listed: {e}"),
                    "Check the network module's permissions.",
                    About::Machine,
                );
                s.attached
                    .keys()
                    .map(|k| (pool::veth_name(k), *k))
                    .collect()
            }
        };
        for (name, key) in names {
            if let Err(e) = self.ip(&["link", "set", "dev", &name, "down"]) {
                self.trouble(
                    s,
                    &format!("quarantine {name}"),
                    format!(
                        "A box interface could not be switched off although its rules are \
                         not in place: {e}"
                    ),
                    "Stop the box until the network module is healthy.",
                    About::Box(key),
                );
            }
        }
    }

    /// Switches every bridge and box interface off, and again what is still on
    /// (§5, L7): an interface that went meanwhile does not stop the rest.
    fn links_down(&self, s: &State) -> Result<(), String> {
        let mut ours: BTreeSet<String> = s
            .alloc
            .subnets
            .keys()
            .map(|id| pool::bridge_name(*id))
            .chain(s.attached.keys().map(pool::veth_name))
            .collect();
        let mut failure = String::from("an interface is still on after it was switched off");
        for attempt in 0..4 {
            let up: Vec<String> = match self.links() {
                Ok(links) => {
                    ours.extend(
                        links
                            .iter()
                            .filter(|(_, l)| parse_label(label_of(l)).is_some())
                            .map(|(name, _)| name.clone()),
                    );
                    ours.iter()
                        .filter(|name| links.get(*name).is_some_and(is_up))
                        .cloned()
                        .collect()
                }
                // what cannot be seen is taken to be on
                Err(e) => {
                    failure = e.to_string();
                    ours.iter().cloned().collect()
                }
            };
            if up.is_empty() {
                return Ok(());
            }
            if attempt == 3 {
                break;
            }
            let batch: String = up
                .iter()
                .map(|name| format!("link set dev {name} down\n"))
                .collect();
            if let Err(e) =
                self.system
                    .run(Tool::Ip, &["-force", "-batch", "-"], Some(&batch), None)
            {
                failure = e.to_string();
            }
        }
        Err(failure)
    }

    fn keep_down(&self, s: &mut State) {
        match self.links_down(s) {
            Ok(()) => self.solved(s, "cut"),
            Err(e) => self.trouble(
                s,
                "cut",
                format!(
                    "Not every box interface could be switched off although glassbox's firewall \
                     rules are not as it wrote them: {e}"
                ),
                "Stop the boxes until the network module is healthy.",
                About::Machine,
            ),
        }
    }

    /// One event for each owner with a connected box, naming those boxes (§5,
    /// L5).
    fn tell_owners(&self, s: &State, kind: Kind, text: &str, fix: &str) {
        let owners = self.owners();
        // owner -> (one of their projects, which places the event; boxes)
        let mut by_owner: BTreeMap<u32, (u32, Vec<String>)> = BTreeMap::new();
        for key in s.attached.keys() {
            let Some(owner) = owners.get(&key.net_id) else {
                continue;
            };
            by_owner
                .entry(*owner)
                .or_insert((key.net_id, Vec::new()))
                .1
                .push(format!(
                    "{} of project {}",
                    self.box_name(key),
                    self.project_name(key.net_id)
                ));
        }
        for (net_id, boxes) in by_owner.into_values() {
            let event = NetEvent::new(kind, format!("{text} Boxes: {}.", boxes.join(", ")), fix);
            self.events.emit(self.place(event, About::Project(net_id)));
        }
    }

    /// Cuts every box off because the rules are not, or may not be, what was
    /// written (§5, FAIL-2); `why` says which. Said once; `restore` ends it.
    /// Each owner gets `network.cut` (§10), the machine's own history
    /// `core.error`.
    fn cut(&self, s: &mut State, why: &str, fix: &'static str) {
        s.applied = None;
        let first = s.cut.is_none();
        if first {
            s.cut = Some(Cut {
                since_ms: now_ms(),
                fix,
                failures: 0,
                retry_at_ms: 0,
            });
        }
        // off first, then talk
        self.keep_down(s);
        if first {
            let reason =
                format!("{why}. The network of every box is switched off until they are restored.");
            self.events.emit(NetEvent::new(Kind::Error, reason, fix));
            self.tell_owners(
                s,
                Kind::NetworkCut,
                &format!("Network cut off, because {why}."),
                fix,
            );
        }
    }

    /// A change that was seen (`how`, from `tampering`): only this is another
    /// program's doing for certain.
    fn cut_changed(&self, s: &mut State, how: &str) {
        let why = format!("glassbox's firewall rules {how} by another program");
        self.cut(s, &why, CUT_FIX);
    }

    /// The whole table, then the open connections of the cut boxes, then the
    /// interfaces. While the first two fail everything stays off.
    fn restore(&self, s: &mut State, desired: &InForce) {
        let Some(cut) = s.cut else { return };
        if now_ms() < cut.retry_at_ms {
            self.keep_down(s);
            return;
        }
        if let Err(e) = self.restore_rules(s, desired) {
            self.keep_down(s);
            if let Some(c) = s.cut.as_mut() {
                let wait = RETRY_SECONDS[(c.failures as usize).min(RETRY_SECONDS.len() - 1)];
                c.failures = c.failures.saturating_add(1);
                c.retry_at_ms = now_ms() + wait * 1000;
            }
            self.trouble(
                s,
                "restore",
                format!(
                    "The firewall rules could not be restored, so the network of every box \
                     stays switched off: {e}"
                ),
                "Check that nftables and conntrack work on this machine.",
                About::Machine,
            );
            return;
        }
        s.cut = None;
        self.solved(s, "restore");
        self.solved(s, "routing");
        self.solved(s, "cut");
        self.links_up(s, desired);
        let seconds = now_ms().saturating_sub(cut.since_ms) / 1000;
        let text = format!(
            "glassbox's firewall rules are restored after {seconds} s, and the connections of \
             boxes open before were closed."
        );
        self.events
            .emit(NetEvent::new(Kind::Warning, text.clone(), cut.fix));
        let own = format!("Network restored: {text}");
        self.tell_owners(s, Kind::NetworkRestored, &own, cut.fix);
    }

    fn restore_rules(&self, s: &mut State, desired: &InForce) -> Result<(), String> {
        let links = self.links().map_err(problem_text)?;
        let own = Self::own_names(s, &links);
        let view = self.view(s, desired, &own);
        let now = now_ms();
        let mut refill = Refill::default();
        for (key, entries) in &s.learnt {
            refill.entries.insert(*key, entries_of(entries, now));
        }
        self.apply(s, view, refill)?;
        // what passed while the rules were not ours does not go on
        for key in s.attached.keys() {
            if let Some(&address) = s.alloc.addresses.get(key) {
                self.delete_connections(address).map_err(problem_text)?;
            }
        }
        Ok(())
    }

    /// Switches the bridges and box interfaces on again. A box that cannot be
    /// secured stays off alone; reconciliation tries it again.
    fn links_up(&self, s: &mut State, desired: &InForce) {
        let links = match self.links() {
            Ok(l) => l,
            Err(e) => {
                self.trouble(
                    s,
                    "links",
                    format!("The network interfaces cannot be listed: {e}"),
                    "Check the network module's permissions.",
                    About::Machine,
                );
                return;
            }
        };
        for (id, subnet) in s.alloc.subnets.clone() {
            let Some(project) = desired.projects.get(&id) else {
                continue;
            };
            let what = format!("bridge {id}");
            match self.ensure_bridge(project, subnet, &links) {
                Ok(()) => self.solved(s, &what),
                Err(e) => self.trouble(
                    s,
                    &what,
                    format!(
                        "The network of project {} could not be set up: {e}",
                        project.project.name
                    ),
                    "Check the network module's health.",
                    About::Project(id),
                ),
            }
        }
        let keys: Vec<NetKey> = s.attached.keys().copied().collect();
        for key in keys {
            let veth = pool::veth_name(&key);
            let Some(&address) = s.alloc.addresses.get(&key) else {
                continue;
            };
            // cut off for its own reason, or gone, or not ours: `close_revoked`
            // and `verify_box` look after those
            if s.revoked.get(&key).is_some_and(|r| r.cut)
                || links
                    .get(&veth)
                    .is_none_or(|l| label_of(l) != self.label_for(&key, address))
            {
                continue;
            }
            let what = format!("box {key}");
            match self.secure_port(&key, address) {
                Ok(()) => self.solved(s, &what),
                // it ended just now: `verify_box` says so
                Err(_) if self.links().is_ok_and(|now| !now.contains_key(&veth)) => {}
                Err(e) => self.trouble(
                    s,
                    &what,
                    format!(
                        "The network of box {} stays switched off because it cannot be \
                         secured: {e}",
                        self.box_name(&key)
                    ),
                    "Check the network module's health, then restart the box.",
                    About::Box(key),
                ),
            }
        }
    }

    /// The rules cannot even be read: nothing may pass unfiltered.
    fn unreadable(&self, s: &mut State, e: ToolError) {
        self.trouble(
            s,
            "rules",
            format!(
                "The firewall rules cannot be checked, so the network of every box is \
                 switched off: {e}"
            ),
            "Check that nftables works on this machine.",
            About::Machine,
        );
        // rules that were in place and cannot be read may have been changed:
        // a cut, so that the connections end too
        if s.applied.is_some() || s.cut.is_some() {
            self.cut(s, UNCHECKED, UNCHECKED_FIX);
        } else {
            self.quarantine(s);
        }
    }

    /// Looks at the table and the cut only: for every change the watch sees,
    /// and once a second besides (§5).
    pub fn check_firewall(&self) {
        let mut guard = self.lock();
        let s = &mut *guard;
        let Some(desired) = s.desired.clone() else {
            return;
        };
        if s.cut.is_some() {
            self.restore(s, &desired);
            return;
        }
        // nothing in place: `reconcile` writes it
        if s.applied.is_none() {
            return;
        }
        match self.nft_listing() {
            Ok(listing) => {
                let how = s
                    .applied
                    .as_ref()
                    .and_then(|(_, written)| tampering(listing.as_ref(), written));
                if let Some(how) = how {
                    self.cut_changed(s, how);
                    self.restore(s, &desired);
                } else if !self.check_routing(s) {
                    self.restore(s, &desired);
                }
            }
            Err(e) => self.unreadable(s, e),
        }
    }

    /// Whether changes of the firewall or the routing rules (`what`) are noticed
    /// at once (FAIL-3).
    pub fn watch_state(&self, what: &str, failure: Option<String>) {
        let mut guard = self.lock();
        let s = &mut *guard;
        let key = format!("watch {what}");
        match failure {
            None => self.solved(s, &key),
            Some(why) => self.trouble(
                s,
                &key,
                format!(
                    "The {what} watch stopped, so changes by other programs are noticed \
                     only by the check once a second ({why})."
                ),
                "Check that nft and ip work for the network module; the watch is started again.",
                About::Machine,
            ),
        }
    }

    /// The rules wanted now: every project in force, and the boxes that are
    /// connected.
    fn view(&self, s: &mut State, desired: &InForce, own: &[String]) -> nft::View {
        let mut view = nft::View {
            proxy_uid: self.config.proxy_uid,
            ..nft::View::default()
        };
        for p in desired.projects.values() {
            let Some(&subnet) = s.alloc.subnets.get(&p.net_id) else {
                continue;
            };
            let boxes = p
                .project
                .boxes
                .iter()
                .filter_map(|def| {
                    let key = p.key(&def.name, def.instance)?;
                    s.attached.get(&key)?;
                    Some(nft::BoxView {
                        address: *s.alloc.addresses.get(&key)?,
                        name: def.name.clone(),
                        needs: def.needs.clone(),
                        proxy_ports: desired
                            .proxy_ports(p.net_id, &def.name)
                            .into_iter()
                            .collect(),
                        listens: def.listens.clone(),
                        key,
                    })
                })
                .collect();
            view.projects.push(nft::ProjectView {
                net_id: p.net_id,
                owner: p.owner,
                bridge: pool::bridge_name(p.net_id),
                subnet,
                boxes,
            });
        }
        for (net_id, route) in &desired.ingress {
            let Route::Forward {
                host_port,
                protocol,
                addresses,
            } = &route.route
            else {
                continue;
            };
            let what = format!("forward {host_port}/{}", protocol.name());
            let target = desired
                .boxes()
                .filter(|(k, _, b)| {
                    k.net_id == *net_id && b.name == route.box_name && s.attached.contains_key(k)
                })
                .find_map(|(k, ..)| Some((k, *s.alloc.addresses.get(&k)?)));
            let Some((key, target)) = target else {
                continue;
            };
            let about = About::Box(key);
            match host::port_in_use(self.system.as_ref(), *host_port, *protocol) {
                Ok(false) => {}
                Ok(true) => {
                    self.trouble(
                        s,
                        &what,
                        format!(
                            "Port {host_port} is not forwarded to box {}: a program of this \
                             machine already uses it.",
                            route.box_name
                        ),
                        "Choose another port, or stop that program.",
                        about,
                    );
                    continue;
                }
                Err(e) => {
                    self.trouble(
                        s,
                        &what,
                        format!(
                            "Port {host_port} is not forwarded: it cannot be seen whether it \
                             is free: {e}"
                        ),
                        "Check the network module's access to /proc/net.",
                        about,
                    );
                    continue;
                }
            }
            let listen = if addresses.is_empty() {
                match host::addresses(self.system.as_ref(), own) {
                    Ok(a) => a,
                    Err(e) => {
                        self.trouble(
                            s,
                            &what,
                            format!("Port {host_port} is not forwarded: {e}"),
                            "Check the network module's health.",
                            about,
                        );
                        continue;
                    }
                }
            } else {
                addresses.clone()
            };
            self.solved(s, &what);
            view.forwards.push(nft::Forward {
                listen,
                host_port: *host_port,
                protocol: *protocol,
                bridge: pool::bridge_name(*net_id),
                target,
                port: route.port,
            });
        }
        view
    }

    fn own_names(s: &State, links: &Links) -> Vec<String> {
        let mut own: Vec<String> = links
            .iter()
            .filter(|(_, l)| label_of(l).starts_with(OWNED))
            .map(|(n, _)| n.clone())
            .collect();
        own.extend(s.alloc.subnets.keys().map(|id| pool::bridge_name(*id)));
        own
    }

    /// Turns the counts and lists kept by the kernel into events (TRN-1).
    fn collect(&self, s: &mut State, listing: &Value) {
        let counters = nft::counters(listing);
        let grew = |s: &State, comment: &str| {
            let now = counters.get(comment).copied().unwrap_or(0);
            now.saturating_sub(s.counters.get(comment).copied().unwrap_or(0))
        };
        let boxes: Vec<(NetKey, Ipv4Addr)> =
            s.alloc.addresses.iter().map(|(k, a)| (*k, *a)).collect();
        for (key, _) in &boxes {
            let key = *key;
            let out = grew(s, &nft::deny_comment(&key));
            let machine = grew(s, &nft::host_comment(&key));
            let name = self.box_name(&key);
            let local = grew(s, &nft::local_comment(&key));
            if local > 0 {
                let event = NetEvent::new(
                    Kind::DeniedNetwork,
                    format!(
                        "{local} packets from programs on this machine to box {name} were \
                         refused: only root, the reverse proxy and, on the ports the box \
                         lists, its owner may connect to a box."
                    ),
                    "If the box is yours, add the port under listens in glassbox.yaml and \
                     run glassbox apply. Otherwise connect as root (for example with sudo), \
                     or from a box of the project that needs this one.",
                )
                .class(Class::Neutral);
                self.reports.report(
                    &key.to_string(),
                    "from the machine",
                    self.place(event, About::Box(key)),
                );
            }
            let mut listed = 0;
            for (address, protocol, port) in nft::denied(listing, &key) {
                if !s.refused.insert((key, address, protocol.name(), port)) {
                    continue;
                }
                listed += 1;
                let to = format!("{address} port {port}/{}", protocol.name());
                // a box is named only to its own project (I2, L5)
                let neighbour = boxes
                    .iter()
                    .find(|(k, a)| k.net_id == key.net_id && *a == address)
                    .map(|(k, _)| self.box_name(k));
                let subnet = s.alloc.subnets.get(&key.net_id);
                let (reason, fix, class) = if let Some(other) = neighbour {
                    (
                        format!(
                            "Box {name} was refused a connection to box {other} ({to}), which \
                             it has not declared."
                        ),
                        format!("If {name} should reach {other}, add it to the needs of {name}."),
                        Class::Neutral,
                    )
                } else if subnet.is_some_and(|n| pool::gateway(*n) == address) {
                    (
                        format!("Box {name} was refused a connection to this machine ({to})."),
                        "Boxes reach services of the machine only through a granted socket."
                            .to_string(),
                        Class::Sensitive,
                    )
                } else if !crate::dns::is_public(address) {
                    (
                        format!(
                            "Box {name} was refused a connection to {to}, an address of a \
                             private network, this machine or another project."
                        ),
                        "Boxes of one project reach each other with needs; private networks \
                         are not reachable."
                            .to_string(),
                        Class::Sensitive,
                    )
                } else {
                    (
                        format!(
                            "Box {name} was refused a connection to {to}, which is not an \
                             allowed destination."
                        ),
                        format!(
                            "Allow the host name it belongs to: glassbox grant {name} egress \
                             <host name>. Connections to bare addresses are not allowed."
                        ),
                        Class::Neutral,
                    )
                };
                let event = NetEvent::new(Kind::DeniedNetwork, reason, fix).class(class);
                self.reports
                    .report(&key.to_string(), &to, self.place(event, About::Box(key)));
            }
            // refused, but nothing new to list: say so once per window
            if listed == 0 && out + machine > 0 {
                let event = NetEvent::new(
                    Kind::DeniedNetwork,
                    format!("{} more packets of box {name} were refused.", out + machine),
                    "See the earlier network events of this box.",
                );
                self.reports.report(
                    &key.to_string(),
                    "refused",
                    self.place(event, About::Box(key)),
                );
            }
        }
        let projects: Vec<u32> = s.alloc.subnets.keys().copied().collect();
        let mut general = vec![
            (
                "deny:unknown".to_string(),
                About::Machine,
                "from a sender that is no connected box were dropped",
            ),
            (
                "host:unknown".to_string(),
                About::Machine,
                "to this machine from a sender that is no connected box were dropped",
            ),
            (
                "deny:inbound".to_string(),
                About::Machine,
                "from outside towards a box were dropped",
            ),
            (
                nft::MIDSTREAM.to_string(),
                About::Machine,
                "of connections that are not open here (such as ones just closed) were refused",
            ),
            (
                nft::LOCAL_OTHER.to_string(),
                About::Machine,
                "from programs on this machine towards a box network, at no connected box, \
                 were dropped",
            ),
            (
                nft::LOCAL_UNOWNED.to_string(),
                About::Machine,
                "of this machine's closed connections to boxes were dropped",
            ),
        ];
        for id in &projects {
            general.push((
                nft::local_dns_comment(*id),
                About::Machine,
                "from programs on this machine, other than root's, to the name server of a \
                 box network were dropped",
            ));
            general.push((
                nft::wrong_source_comment(*id),
                About::Project(*id),
                "from the project's network with an address outside it were dropped",
            ));
            general.push((
                nft::forged_comment(*id),
                About::Project(*id),
                "from elsewhere that claimed to come from a box were dropped",
            ));
        }
        for (comment, about, what) in general {
            let n = grew(s, &comment);
            if n > 0 {
                let event = NetEvent::new(
                    Kind::DeniedNetwork,
                    format!("{n} packets {what}."),
                    "Nothing to do unless this repeats.",
                );
                self.reports
                    .report("network", &comment, self.place(event, about));
            }
        }
        s.counters = counters;
        let now = now_ms();
        for (comment, (packets, bytes)) in nft::usage(listing) {
            let e = s.usage.entry(comment).or_default();
            if packets > e.packets {
                e.last_seen_ms = Some(now);
            }
            (e.packets, e.bytes) = (packets, bytes);
        }
    }

    /// What passed along each `needs` edge, in through each way in and out of
    /// each box's interface, and what was refused (NET-8). Counted by the
    /// kernel; "last seen" is when this module last saw a count grow, so it is
    /// never older than one round of `reconcile`.
    pub fn activity(&self) -> Option<Activity> {
        let mut guard = self.lock();
        let s = &mut *guard;
        let desired = s.desired.clone()?;
        let stats = match system::json(
            self.system.as_ref(),
            Tool::Ip,
            &["-j", "-s", "link", "show"],
        ) {
            Ok(v) => {
                self.solved(s, "activity");
                v
            }
            Err(e) => {
                self.trouble(
                    s,
                    "activity",
                    format!("The traffic of boxes cannot be counted: {e}"),
                    "Check the network module's permissions.",
                    About::Machine,
                );
                return None;
            }
        };
        let mut out = Activity {
            at_ms: now_ms(),
            ..Activity::default()
        };
        for (from, p, def) in desired.boxes() {
            if !s.attached.contains_key(&from) {
                continue;
            }
            // the box's host side: what it receives is what the box sent
            let veth = pool::veth_name(&from);
            let link = stats
                .as_array()
                .into_iter()
                .flatten()
                .find(|l| l["ifname"] == veth.as_str());
            let count = |dir: &str, what: &str| link.and_then(|l| l["stats64"][dir][what].as_u64());
            let refused: u64 = [nft::deny_comment(&from), nft::host_comment(&from)]
                .iter()
                .filter_map(|c| seen(s, c))
                .map(|u| u.packets)
                .sum();
            let (key, sent_packets) = (from, count("rx", "packets"));
            let last = s.link_seen.entry(key).or_default();
            if sent_packets.is_some_and(|n| n > last.0) {
                last.1 = Some(out.at_ms);
            }
            last.0 = sent_packets.unwrap_or(last.0);
            out.boxes.push(BoxTraffic {
                key,
                sent_packets: sent_packets.unwrap_or(0),
                sent_bytes: count("rx", "bytes").unwrap_or(0),
                received_packets: count("tx", "packets").unwrap_or(0),
                received_bytes: count("tx", "bytes").unwrap_or(0),
                refused,
                last_seen_ms: last.1,
            });
            let flow =
                |kind, to: Option<u32>, peer: Option<String>, port, u: Option<&Usage>| Flow {
                    net_id: from.net_id,
                    from: Some(from.net_box),
                    to,
                    peer,
                    kind,
                    port,
                    protocol: Protocol::Tcp,
                    packets: u.map_or(0, |u| u.packets),
                    bytes: u.map_or(0, |u| u.bytes),
                    refused: 0,
                    last_seen_ms: u.and_then(|u| u.last_seen_ms),
                };
            for need in &def.needs {
                for t in &p.project.boxes {
                    let Some(to) = p.key(&t.name, t.instance).filter(|k| *k != from) else {
                        continue;
                    };
                    if t.name != need.box_name || !s.attached.contains_key(&to) {
                        continue;
                    }
                    let port = match need.ports.as_slice() {
                        [one] => Some(*one),
                        _ => None,
                    };
                    let u = seen(s, &nft::edge_comment(&from, &to));
                    out.flows
                        .push(flow(FlowKind::Needs, Some(to.net_box), None, port, u));
                }
            }
            if refused > 0 {
                let mut f = flow(FlowKind::Undeclared, None, None, None, None);
                f.refused = refused;
                out.flows.push(f);
            }
        }
        // ways in: through the proxy and by address translation
        for (net_id, route) in &desired.ingress {
            for (key, _, def) in desired.boxes() {
                if key.net_id != *net_id || def.name != route.box_name {
                    continue;
                }
                let (comment, peer) = match &route.route {
                    Route::Http { hostname } => (nft::proxy_comment(&key), hostname.clone()),
                    Route::Forward {
                        host_port,
                        protocol,
                        ..
                    } => (
                        nft::forward_comment(*host_port, *protocol),
                        format!("port {host_port}/{}", protocol.name()),
                    ),
                };
                let u = seen(s, &comment);
                out.flows.push(Flow {
                    net_id: *net_id,
                    from: None,
                    to: Some(key.net_box),
                    peer: Some(peer),
                    kind: FlowKind::Ingress,
                    port: Some(route.port),
                    protocol: match &route.route {
                        Route::Forward { protocol, .. } => *protocol,
                        Route::Http { .. } => Protocol::Tcp,
                    },
                    packets: u.map_or(0, |u| u.packets),
                    bytes: u.map_or(0, |u| u.bytes),
                    refused: 0,
                    last_seen_ms: u.and_then(|u| u.last_seen_ms),
                });
            }
        }
        s.link_seen.retain(|k, _| s.attached.contains_key(k));
        out.boxes.truncate(MAX_ACTIVITY_ITEMS);
        out.flows.truncate(MAX_ACTIVITY_ITEMS);
        Some(out)
    }

    /// The generation of the newest proposal to the reverse proxy.
    pub fn proxy_proposed(&self) -> Option<String> {
        self.lock().proxy_proposed.clone()
    }

    /// The generation of the proxy file Caddy was last confirmed to run.
    pub fn proxy_confirmed(&self) -> Option<String> {
        self.lock().proxy_confirmed.clone()
    }

    /// Frames dropped by the address filters (NET-6), of one box or of all.
    fn collect_filtered(&self, s: &mut State, only: Option<&NetKey>) {
        let keys: Vec<NetKey> = s
            .attached
            .keys()
            .filter(|k| only.is_none_or(|o| o == *k))
            .copied()
            .collect();
        for key in keys {
            let veth = pool::veth_name(&key);
            let what = format!("count {veth}");
            let shown = system::json(
                self.system.as_ref(),
                Tool::Tc,
                &["-s", "-j", "qdisc", "show", "dev", &veth],
            );
            let drops = match shown {
                Ok(v) => v
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|q| q["kind"] == "clsact")
                    .and_then(|q| q["drops"].as_u64()),
                // gone with its box: `verify_box` looks after that
                Err(_) if s.attached[&key].missing_since.is_some() => continue,
                Err(e) => {
                    if self.links().is_ok_and(|l| !l.contains_key(&veth)) {
                        continue;
                    }
                    let name = self.box_name(&key);
                    self.trouble(
                        s,
                        &what,
                        format!("Frames blocked for box {name} cannot be counted: {e}"),
                        "Check the network module's health.",
                        About::Box(key),
                    );
                    continue;
                }
            };
            self.solved(s, &what);
            let Some(drops) = drops else { continue };
            let before = s.filtered.insert(key, drops).unwrap_or(0);
            if drops > before {
                let event = NetEvent::new(
                    Kind::DeniedNetwork,
                    format!(
                        "Box {} sent {} frames that were blocked: they did not carry its own \
                         addresses, or used a protocol that boxes do not have (such as IPv6).",
                        self.box_name(&key),
                        drops - before
                    ),
                    "An app does not do this by accident with IPv4. Check what runs in the box.",
                )
                .class(Class::Sensitive);
                self.reports.report(
                    &key.to_string(),
                    "frames",
                    self.place(event, About::Box(key)),
                );
            }
        }
    }

    /// Replaces the rules. On failure every box interface is switched off.
    fn apply(&self, s: &mut State, view: nft::View, mut refill: Refill) -> Result<(), String> {
        // Taken here, so that it also holds when an earlier attempt failed:
        // nothing of revoked outside access stays in a box's sets.
        let now = now_ms();
        for (key, _) in s.revoked.iter().filter(|(_, r)| r.egress) {
            refill.flush.insert(*key);
            if let Some(entries) = s.learnt.get(key) {
                refill.entries.insert(*key, entries_of(entries, now));
            }
        }
        let result = (|| {
            let listing = match self.nft_listing() {
                Ok(listing) => listing,
                Err(e) => {
                    if s.applied.is_some() {
                        self.cut(s, UNCHECKED, UNCHECKED_FIX);
                    }
                    return Err(e);
                }
            };
            // changed since it was written: not silently overwritten (§5)
            let how = s
                .applied
                .as_ref()
                .and_then(|(_, written)| tampering(listing.as_ref(), written));
            if let Some(how) = how {
                self.cut_changed(s, how);
            }
            if let Some(listing) = &listing {
                self.collect(s, listing);
            }
            let existing = listing.as_ref().map(nft::existing).unwrap_or_default();
            self.nft_apply(&nft::compile(&view, &existing, &refill))?;
            // the counts start again with the new rules
            s.counters.clear();
            // after the table that sets the mark, never before it
            self.ensure_routing(s, !view.projects.is_empty())?;
            self.nft_listing()?.ok_or_else(|| ToolError {
                command: "nft list table".into(),
                message: "the table is missing right after it was written".into(),
            })
        })();
        match result {
            Ok(listing) => {
                s.applied = Some((view, nft::fingerprint(&listing)));
                self.solved(s, "rules");
                Ok(())
            }
            Err(e) => {
                let reason = format!(
                    "The firewall rules for boxes could not be set, so the network of every \
                     box is switched off: {e}"
                );
                self.trouble(
                    s,
                    "rules",
                    reason.clone(),
                    "Check that nftables works on this machine and that the network module \
                     may use it.",
                    About::Machine,
                );
                self.quarantine(s);
                // this goes to whoever asked: the tool's own words, which can
                // name others' boxes, stay in the module's own log (L5)
                Err(RULES_REFUSED.into())
            }
        }
    }

    /// Creates the bridge of a project, or corrects it.
    fn ensure_bridge(
        &self,
        project: &NetProject,
        subnet: Net,
        links: &Links,
    ) -> Result<(), String> {
        let name = pool::bridge_name(project.net_id);
        let label = bridge_label(project.net_id, project.owner, &project.project.name, subnet);
        let gateway = pool::gateway(subnet);
        let mut link = links.get(&name);
        if let Some(l) = link {
            let found = label_of(l);
            if !found.is_empty() && !found.starts_with(OWNED) {
                return Err(format!(
                    "an interface named {name} exists that glassbox did not make"
                ));
            }
            if l["linkinfo"]["info_kind"] != "bridge" || (!found.is_empty() && found != label) {
                // another subnet, or not what was asked for: start again
                self.ip(&["link", "delete", "dev", &name])
                    .map_err(problem_text)?;
                link = None;
            }
        }
        if link.is_none() {
            let mac = pool::mac_text(pool::mac(gateway));
            self.ip(&[
                "link", "add", "name", &name, "address", &mac, "type", "bridge",
            ])
            .map_err(problem_text)?;
        }
        if link.is_none_or(|l| label_of(l) != label) {
            self.ip(&["link", "set", "dev", &name, "alias", &label])
                .map_err(problem_text)?;
            self.ip(&["link", "set", "dev", &name, "addrgenmode", "none"])
                .map_err(problem_text)?;
        }
        let shown = system::json(
            self.system.as_ref(),
            Tool::Ip,
            &["-j", "-4", "address", "show", "dev", &name],
        )
        .map_err(problem_text)?;
        let wanted = gateway.to_string();
        let has_address = shown[0]["addr_info"]
            .as_array()
            .is_some_and(|a| a.iter().any(|a| a["local"] == wanted.as_str()));
        if !has_address {
            self.ip(&["address", "replace", &format!("{gateway}/24"), "dev", &name])
                .map_err(problem_text)?;
        }
        if link.is_none_or(|l| !is_up(l)) {
            self.ip(&["link", "set", "dev", &name, "up"])
                .map_err(problem_text)?;
        }
        Ok(())
    }

    /// Whether the address filter on an interface is exactly the wanted one.
    fn filter_is(&self, veth: &str, address: Ipv4Addr) -> Result<bool, ToolError> {
        let shown = system::json(
            self.system.as_ref(),
            Tool::Tc,
            &["-j", "filter", "show", "dev", veth, "ingress"],
        )?;
        let filters: Vec<&Value> = shown
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| f.get("options").is_some())
            .collect();
        let wanted: Vec<Value> = bpf::program(pool::mac(address), address)
            .iter()
            .map(|i| json!({"code": i.code, "jt": i.jt, "jf": i.jf, "k": i.k}))
            .collect();
        Ok(matches!(filters.as_slice(), [f]
            if f["kind"] == "bpf"
                && f["protocol"] == "all"
                && f["options"]["direct-action"] == true
                && f["options"]["bytecode"]["insns"] == Value::Array(wanted.clone())))
    }

    fn port_is_closed(link: &Value, bridge: &str) -> bool {
        let port = &link["linkinfo"]["info_slave_data"];
        link["master"] == bridge
            && port["isolated"] == true
            && port["learning"] == false
            && port["flood"] == false
    }

    /// Sets up the machine's end of a box's veth pair and switches it on only
    /// when everything has been read back (NET-6, FAIL-2). The interface must
    /// be off.
    fn secure_port(&self, key: &NetKey, address: Ipv4Addr) -> Result<(), String> {
        let veth = pool::veth_name(key);
        let bridge = pool::bridge_name(key.net_id);
        let mac = pool::mac_text(pool::mac(address));
        let run = |tool: Tool, args: &[&str]| {
            self.system
                .run(tool, args, None, None)
                .map_err(problem_text)
        };
        run(
            Tool::Ip,
            &["link", "set", "dev", &veth, "addrgenmode", "none"],
        )?;
        let queues = system::json(
            self.system.as_ref(),
            Tool::Tc,
            &["-j", "qdisc", "show", "dev", &veth],
        )
        .map_err(problem_text)?;
        if !queues
            .as_array()
            .is_some_and(|q| q.iter().any(|q| q["kind"] == "clsact"))
        {
            run(Tool::Tc, &["qdisc", "add", "dev", &veth, "clsact"])?;
        } else if !self.filter_is(&veth, address).map_err(problem_text)? {
            run(Tool::Tc, &["filter", "delete", "dev", &veth, "ingress"])?;
        }
        if !self.filter_is(&veth, address).map_err(problem_text)? {
            let code = bpf::bytecode(&bpf::program(pool::mac(address), address));
            run(
                Tool::Tc,
                &[
                    "filter",
                    "add",
                    "dev",
                    &veth,
                    "ingress",
                    "protocol",
                    "all",
                    "pref",
                    "1",
                    "handle",
                    "1",
                    "bpf",
                    "direct-action",
                    "bytecode",
                    &code,
                ],
            )?;
        }
        run(Tool::Ip, &["link", "set", "dev", &veth, "master", &bridge])?;
        run(
            Tool::Ip,
            &[
                "link",
                "set",
                "dev",
                &veth,
                "type",
                "bridge_slave",
                "isolated",
                "on",
                "learning",
                "off",
                "flood",
                "off",
                "mcast_flood",
                "off",
            ],
        )?;
        // with learning off, the bridge is told where the box is
        run(
            Tool::Bridge,
            &["fdb", "replace", &mac, "dev", &veth, "master", "static"],
        )?;
        let text = address.to_string();
        run(
            Tool::Ip,
            &[
                "neigh",
                "replace",
                &text,
                "lladdr",
                &mac,
                "dev",
                &bridge,
                "nud",
                "permanent",
            ],
        )?;
        let links = self.links().map_err(problem_text)?;
        let closed = links
            .get(&veth)
            .is_some_and(|l| Self::port_is_closed(l, &bridge));
        if !closed {
            return Err("the bridge port did not take the isolation settings".into());
        }
        if !self.filter_is(&veth, address).map_err(problem_text)? {
            return Err("the address filter is not in place".into());
        }
        run(Tool::Ip, &["link", "set", "dev", &veth, "up"])?;
        Ok(())
    }

    fn label_for(&self, key: &NetKey, address: Ipv4Addr) -> String {
        let (project, name) = {
            let d = self.directory();
            (
                d.projects
                    .get(&key.net_id)
                    .map(|(_, n)| n.clone())
                    .unwrap_or_default(),
                d.boxes.get(key).cloned().unwrap_or_default(),
            )
        };
        veth_label(key, &project, &name, address)
    }

    /// Checks a connected box and corrects what has changed.
    fn verify_box(&self, s: &mut State, key: &NetKey, links: &Links) {
        if s.applied.is_none() {
            return;
        }
        let veth = pool::veth_name(key);
        let name = self.box_name(key);
        let what = format!("box {key}");
        let Some(&address) = s.alloc.addresses.get(key) else {
            return;
        };
        // switched off on purpose: `close_revoked` switches it on again
        let cut = s.revoked.get(key).is_some_and(|r| r.cut);
        let Some(link) = links.get(&veth) else {
            let now = now_ms();
            let Some(attached) = s.attached.get_mut(key) else {
                return;
            };
            let since = *attached.missing_since.get_or_insert(now);
            if now.saturating_sub(since) >= MISSING_MS {
                s.attached.remove(key);
                s.filtered.remove(key);
                // whatever ended it, its open connections end too (I6 b)
                s.unflushed.insert(*key, address);
                let event = NetEvent::new(
                    Kind::Warning,
                    format!("Box {name} lost its network connection: its interface is gone."),
                    "If the box is still running, restart it.",
                );
                self.events.emit(self.place(event, About::Box(*key)));
            }
            return;
        };
        if let Some(attached) = s.attached.get_mut(key) {
            attached.missing_since = None;
        }
        if cut {
            return;
        }
        let bridge = pool::bridge_name(key.net_id);
        if label_of(link) != self.label_for(key, address) {
            self.trouble(
                s,
                &what,
                format!("The interface {veth} of box {name} is not the one glassbox made."),
                "Remove that interface and restart the box.",
                About::Box(*key),
            );
            return;
        }
        let filter = self.filter_is(&veth, address);
        let good = Self::port_is_closed(link, &bridge) && matches!(filter, Ok(true));
        if good && is_up(link) {
            self.solved(s, &what);
            return;
        }
        // off first, so that nothing passes while it is wrong
        let result = self
            .ip(&["link", "set", "dev", &veth, "down"])
            .map_err(problem_text)
            .and_then(|_| self.secure_port(key, address));
        match result {
            Ok(()) => {
                self.solved(s, &what);
                self.repaired(
                    format!("The network settings of box {name} had changed and were restored."),
                    About::Box(*key),
                );
            }
            // a box that ends takes its interface along, also in the middle
            // of this check: then it is missing, and is reported as such if
            // nothing says in time that the box ended
            Err(_) if self.links().is_ok_and(|now| !now.contains_key(&veth)) => {
                if let Some(attached) = s.attached.get_mut(key) {
                    attached.missing_since.get_or_insert_with(now_ms);
                }
            }
            Err(e) => self.trouble(
                s,
                &what,
                format!(
                    "The network of box {name} stays switched off because it cannot be \
                     secured: {e}"
                ),
                "Check the network module's health, then restart the box.",
                About::Box(*key),
            ),
        }
    }

    /// Removes an interface the module made. Missing is success (REL-3).
    fn remove_link(&self, name: &str, links: &Links) -> Result<(), String> {
        let Some(link) = links.get(name) else {
            return Ok(());
        };
        let label = label_of(link);
        if !label.starts_with(OWNED) {
            return Err(format!(
                "the interface {name} was not made by glassbox and is left alone"
            ));
        }
        match self.ip(&["link", "delete", "dev", name]) {
            Ok(_) => Ok(()),
            // a box that ended takes its interface with it
            Err(e) => match self.links() {
                Ok(now) if !now.contains_key(name) => Ok(()),
                _ => Err(e.to_string()),
            },
        }
    }

    /// Deletes the connection entries of the addresses of removed boxes, both
    /// ways (I6 b, H5). What fails is recorded as a problem with an event,
    /// stays held and is tried again; the answer says why for `asked` only,
    /// never anything about another box (L5).
    fn flush_connections(&self, s: &mut State, asked: Option<&NetKey>) -> Option<String> {
        let waiting: Vec<(NetKey, Ipv4Addr)> = s.unflushed.iter().map(|(k, a)| (*k, *a)).collect();
        let mut failed = None;
        for (key, address) in waiting {
            let what = format!("connections {key}");
            match self.delete_connections(address) {
                Ok(()) => {
                    s.unflushed.remove(&key);
                    self.solved(s, &what);
                }
                Err(e) => {
                    let reason = format!(
                        "The open connections of box {} ({address}) could not be removed: {e}",
                        self.box_name(&key)
                    );
                    self.trouble(
                        s,
                        &what,
                        reason.clone(),
                        "Install the conntrack-tools package and check the network module's \
                         health.",
                        About::Box(key),
                    );
                    if asked == Some(&key) {
                        failed = Some(reason);
                    }
                }
            }
        }
        failed
    }

    fn delete_connections(&self, address: Ipv4Addr) -> Result<(), ToolError> {
        let address = address.to_string();
        // as sender and as receiver, before and after address translation
        for which in ["-s", "-d", "--reply-src", "--reply-dst"] {
            self.delete_entries(&[which, &address])?;
        }
        Ok(())
    }

    fn delete_entries(&self, matching: &[&str]) -> Result<(), ToolError> {
        let args = [&["-D"], matching].concat();
        match self.system.run(Tool::Conntrack, &args, None, None) {
            Ok(_) => Ok(()),
            // the tool ends with a failure when there was nothing to delete
            Err(e) if e.message.contains(" 0 flow entries have been deleted") => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Deletes the open connections that connected boxes may no longer have
    /// (T25). A box for which that fails is switched off until it works
    /// (FAIL-2), and it is tried again. Only with the new rules in place: else
    /// the next packet makes the entry again.
    fn close_revoked(&self, s: &mut State) {
        let Some(desired) = s.desired.clone() else {
            return;
        };
        // not while cut: it may switch an interface on
        if s.applied.is_none() || s.cut.is_some() {
            return;
        }
        let waiting: Vec<(NetKey, Revoked)> = s.revoked.iter().map(|(k, r)| (*k, *r)).collect();
        for (key, revoked) in waiting {
            let what = format!("revoked {key}");
            let (Some((_, def)), true, Some(&address)) = (
                desired.find(&key),
                s.attached.contains_key(&key),
                s.alloc.addresses.get(&key),
            ) else {
                // no longer connected: all its connections are deleted
                s.revoked.remove(&key);
                self.solved(s, &what);
                continue;
            };
            let veth = pool::veth_name(&key);
            let done = if revoked.needs || revoked.egress {
                self.delete_revoked(s, &desired, key, address, def, revoked)
            } else {
                Ok(())
            };
            let done = done.and_then(|()| {
                if revoked.machine {
                    self.delete_revoked_machine(s, &desired, key, address, def)
                } else {
                    Ok(())
                }
            });
            match done {
                Ok(()) => {
                    s.revoked.remove(&key);
                    self.solved(s, &what);
                    if revoked.cut {
                        let on = format!("box {key}");
                        match self.secure_port(&key, address) {
                            Ok(()) => self.solved(s, &on),
                            Err(e) => self.trouble(
                                s,
                                &on,
                                format!(
                                    "The network of box {} stays switched off because it cannot \
                                     be secured: {e}",
                                    self.box_name(&key)
                                ),
                                "Check the network module's health, then restart the box.",
                                About::Box(key),
                            ),
                        }
                    }
                }
                Err(e) => {
                    let off = match self.ip(&["link", "set", "dev", &veth, "down"]) {
                        Ok(_) => {
                            if let Some(r) = s.revoked.get_mut(&key) {
                                r.cut = true;
                            }
                            "so its network is switched off until they are".to_string()
                        }
                        Err(down) => format!("and its network could not be switched off: {down}"),
                    };
                    let reason = format!(
                        "Connections that box {} may no longer have could not be closed, {off}: {e}",
                        self.box_name(&key)
                    );
                    self.trouble(
                        s,
                        &what,
                        reason,
                        "Install the conntrack-tools package and check the network module's \
                         health.",
                        About::Box(key),
                    );
                }
            }
        }
    }

    /// Deletes the connections the box opened that its rules no longer allow.
    /// Those of others to it are theirs, and are judged with them.
    fn delete_revoked(
        &self,
        s: &State,
        desired: &InForce,
        key: NetKey,
        address: Ipv4Addr,
        def: &BoxDef,
        revoked: Revoked,
    ) -> Result<(), ToolError> {
        let from = address.to_string();
        let list = ["-L", "-f", "ipv4", "-s", &from];
        let listed = self.system.run(Tool::Conntrack, &list, None, None)?;
        // destination -> (protocol, port) -> may stay
        let mut flows: BTreeMap<Ipv4Addr, BTreeMap<(Protocol, u16), bool>> = BTreeMap::new();
        for line in listed.lines() {
            let protocol = match line.split_whitespace().next() {
                Some("tcp") => Protocol::Tcp,
                Some("udp") => Protocol::Udp,
                // no rule ever allowed anything else
                _ => continue,
            };
            // the first of each is the direction the connection was opened in
            let value = |name: &str| line.split_whitespace().find_map(|w| w.strip_prefix(name));
            let (Some(to), Some(port)) = (
                value("dst=").and_then(|v| v.parse::<Ipv4Addr>().ok()),
                value("dport=").and_then(|v| v.parse::<u16>().ok()),
            ) else {
                return Err(ToolError {
                    command: format!("conntrack {}", list.join(" ")),
                    message: "its list cannot be read".into(),
                });
            };
            let stays = if self.config.pool.contains(to) {
                !revoked.needs || self.needed(s, desired, key, def, to, protocol, port)
            } else {
                // The names of other connections are not known any more, so
                // only what a current lookup allows stays (FAIL-2).
                !revoked.egress
                    || s.learnt.get(&key).is_some_and(|learnt| {
                        let now = now_ms();
                        learnt.iter().any(|((d, _), expires)| {
                            *expires > now
                                && d.address == to
                                && d.protocol == protocol
                                && d.port == port
                        })
                    })
            };
            flows.entry(to).or_default().insert((protocol, port), stays);
        }
        for (to, ports) in flows {
            let to = to.to_string();
            if ports.values().all(|stays| !stays) {
                self.delete_entries(&["-s", &from, "-d", &to])?;
                continue;
            }
            for ((protocol, port), _) in ports.into_iter().filter(|(_, stays)| !stays) {
                let port = port.to_string();
                self.delete_entries(&[
                    "-p",
                    protocol.name(),
                    "-s",
                    &from,
                    "-d",
                    &to,
                    "--dport",
                    &port,
                ])?;
            }
        }
        Ok(())
    }

    /// Deletes the connections from the machine to a box that I9 no longer
    /// allows: all but root's, the proxy's to a port it still serves, and the
    /// owner's to a port the box still lists. The marks say which is which; an
    /// unmarked one was made without the rules.
    /// The rules judge each packet anyway: this stops the box's side too.
    fn delete_revoked_machine(
        &self,
        s: &State,
        desired: &InForce,
        key: NetKey,
        address: Ipv4Addr,
        def: &BoxDef,
    ) -> Result<(), ToolError> {
        let ports = match self.config.proxy_uid {
            Some(_) => desired.proxy_ports(key.net_id, &def.name),
            None => BTreeSet::new(),
        };
        let to = address.to_string();
        let list = ["-L", "-f", "ipv4", "-d", &to];
        let listed = self.system.run(Tool::Conntrack, &list, None, None)?;
        // (sender, protocol, port) -> (one may stay, source ports to delete)
        let mut flows: BTreeMap<(Ipv4Addr, Protocol, u16), (bool, Vec<u16>)> = BTreeMap::new();
        for line in listed.lines() {
            let protocol = match line.split_whitespace().next() {
                Some("tcp") => Protocol::Tcp,
                Some("udp") => Protocol::Udp,
                _ => continue,
            };
            let value = |name: &str| line.split_whitespace().find_map(|w| w.strip_prefix(name));
            let number = |name: &str| value(name).and_then(|v| v.parse::<u16>().ok());
            let ip = |name: &str| value(name).and_then(|v| v.parse::<Ipv4Addr>().ok());
            let (Some(from), Some(dst), Some(sport), Some(dport)) =
                (ip("src="), ip("dst="), number("sport="), number("dport="))
            else {
                return Err(ToolError {
                    command: format!("conntrack {}", list.join(" ")),
                    message: "its list cannot be read".into(),
                });
            };
            // connections of other boxes are judged with them
            if dst != address || s.alloc.addresses.values().any(|a| *a == from) {
                continue;
            }
            let mark = value("mark=").and_then(|v| v.parse::<u32>().ok());
            let stays = mark == Some(nft::ROOT_MARK)
                || (mark == Some(nft::PROXY_MARK)
                    && protocol == Protocol::Tcp
                    && ports.contains(&dport))
                || (mark == Some(nft::OWNER_MARK)
                    && def
                        .listens
                        .iter()
                        .any(|l| l.protocol == protocol && l.port == dport));
            let flow = flows.entry((from, protocol, dport)).or_default();
            if stays {
                flow.0 = true;
            } else {
                flow.1.push(sport);
            }
        }
        for ((from, protocol, port), (some_stay, gone)) in flows {
            let (from, port) = (from.to_string(), port.to_string());
            let flow = [
                "-p",
                protocol.name(),
                "-s",
                &from,
                "-d",
                &to,
                "--dport",
                &port,
            ];
            if !some_stay {
                self.delete_entries(&flow)?;
                continue;
            }
            for source in gone {
                let source = source.to_string();
                self.delete_entries(&[&flow[..], &["--sport", &source]].concat())?;
            }
        }
        Ok(())
    }

    /// Whether the rules let a box open this connection inside the pool.
    #[allow(clippy::too_many_arguments)]
    fn needed(
        &self,
        s: &State,
        desired: &InForce,
        key: NetKey,
        def: &BoxDef,
        to: Ipv4Addr,
        protocol: Protocol,
        port: u16,
    ) -> bool {
        let subnet = s.alloc.subnets.get(&key.net_id);
        if subnet.is_some_and(|n| pool::gateway(*n) == to) {
            return protocol == Protocol::Udp && (port == 53 || port == DNS_PORT);
        }
        s.alloc
            .addresses
            .iter()
            .filter(|(k, a)| k.net_id == key.net_id && **a == to && s.attached.contains_key(k))
            .filter_map(|(k, _)| desired.find(k))
            .any(|(_, target)| {
                def.needs.iter().any(|need| {
                    need.box_name == target.name
                        && (need.ports.is_empty() || need.ports.contains(&port))
                })
            })
    }

    /// Learns what an earlier run of the module had set up.
    fn adopt(&self, s: &mut State, links: &Links) {
        let mut directory = self.directory();
        for link in links.values() {
            match parse_label(label_of(link)) {
                Some(Label::Bridge {
                    net_id,
                    owner,
                    project,
                    subnet,
                }) => {
                    s.alloc.subnets.insert(net_id, subnet);
                    // what the core said counts; a label only fills the gaps
                    directory.projects.entry(net_id).or_insert((owner, project));
                }
                Some(Label::Box {
                    key, name, address, ..
                }) => {
                    s.alloc.addresses.insert(key, address);
                    directory.boxes.entry(key).or_insert(name);
                    s.attached.insert(
                        key,
                        Attached {
                            netns: None,
                            missing_since: None,
                        },
                    );
                }
                None => {}
            }
        }
    }

    /// Replaces the desired state, project by project (H1). A project that
    /// cannot be met exactly is refused: of it only the removals take effect.
    pub fn sync(&self, wanted: Wanted) -> Synced {
        let result = {
            let mut guard = self.lock();
            self.sync_locked(&mut guard, wanted)
        };
        self.names.join();
        result
    }

    /// Says that nothing of a desired state could be applied.
    fn nothing_applied(&self, s: &mut State, wanted: &Wanted, reason: String) -> Synced {
        let event = NetEvent::new(
            Kind::Error,
            format!("The new network settings were not applied: {reason}"),
            "Check the network module's health; glassbox sends the settings again.",
        );
        self.events.emit(event);
        Synced {
            per_project: all_refused(&wanted.projects, &reason),
            status: self.status_of(s),
        }
    }

    fn sync_locked(&self, s: &mut State, wanted: Wanted) -> Synced {
        if !pool::is_private(&self.config.pool) {
            let reason = format!(
                "the address pool {} is not a private range",
                self.config.pool
            );
            return self.nothing_applied(s, &wanted, reason);
        }
        // 0. Which projects are accepted, and what stays of the others.
        let mut refused: BTreeMap<u32, String> = validate_each(&wanted.projects)
            .into_iter()
            .filter_map(|(id, r)| r.err().map(|e| (id, e)))
            .collect();
        {
            let mut directory = self.directory();
            for p in &wanted.projects {
                // a refused project has an owner to be told, too
                directory
                    .projects
                    .insert(p.net_id, (p.owner, p.project.name.clone()));
                if !refused.contains_key(&p.net_id) {
                    for b in &p.project.boxes {
                        if let Some(key) = p.key(&b.name, b.instance) {
                            directory.boxes.insert(key, b.name.clone());
                        }
                    }
                }
            }
        }
        let before = s.desired.clone();
        let kept_of = |id: u32| -> Option<NetProject> {
            let old = before.as_ref()?.projects.get(&id)?;
            let new = wanted.projects.iter().find(|p| p.net_id == id)?;
            removals_only(old, new, &wanted.reserved_subnets)
        };
        if let (Some(before), Some(_)) = (&before, &s.applied) {
            // nothing sent can be applied and nothing goes: nothing to touch
            let unchanged = !wanted.projects.is_empty()
                && wanted
                    .projects
                    .iter()
                    .all(|p| refused.contains_key(&p.net_id))
                && wanted
                    .projects
                    .iter()
                    .filter_map(|p| kept_of(p.net_id))
                    .map(|p| (p.net_id, p))
                    .collect::<BTreeMap<_, _>>()
                    == before.projects;
            if unchanged {
                return self.report(s, &wanted, refused);
            }
        }
        let links = match self.links() {
            Ok(l) => l,
            Err(e) => return self.nothing_applied(s, &wanted, problem_text(e)),
        };
        let first = s.desired.is_none();
        if first {
            self.adopt(s, &links);
        }
        let own = Self::own_names(s, &links);
        let taken = match host::used_networks(self.system.as_ref(), &own) {
            Ok(t) => t,
            Err(e) => return self.nothing_applied(s, &wanted, problem_text(e)),
        };
        // no new box gets an address whose connections are not deleted yet,
        // nor one that is being taken from a connected box now (I6)
        let stays: BTreeSet<NetKey> = wanted
            .projects
            .iter()
            .flat_map(|p| {
                p.project
                    .boxes
                    .iter()
                    .filter_map(move |b| p.key(&b.name, b.instance))
            })
            .collect();
        let held: BTreeSet<Ipv4Addr> = s
            .unflushed
            .values()
            .copied()
            .chain(
                s.alloc
                    .addresses
                    .iter()
                    .filter(|(k, _)| !stays.contains(k))
                    .map(|(_, a)| *a),
            )
            .collect();
        // A project refused here keeps what it holds, which may push another
        // one out: until nothing changes.
        let alloc = loop {
            let accepted: Vec<&NetProject> = wanted
                .projects
                .iter()
                .filter(|p| !refused.contains_key(&p.net_id))
                .collect();
            let kept: BTreeSet<u32> = refused
                .keys()
                .copied()
                .filter(|id| kept_of(*id).is_some())
                .collect();
            let limits = Limits {
                taken: &taken,
                reserved_subnets: &wanted.reserved_subnets,
                held: &held,
            };
            match pool::allocate(self.config.pool, &accepted, &kept, &s.alloc, &limits) {
                Ok(placed) if placed.refused.is_empty() => break placed.alloc,
                Ok(placed) => refused.extend(placed.refused),
                Err(e) => return self.nothing_applied(s, &wanted, e),
            }
        };
        let mut next = InForce {
            projects: BTreeMap::new(),
            ingress: wanted.ingress.clone(),
        };
        for p in &wanted.projects {
            if !refused.contains_key(&p.net_id) {
                next.projects.insert(p.net_id, p.clone());
            } else if let Some(kept) = kept_of(p.net_id) {
                next.projects.insert(p.net_id, kept);
            }
        }
        let mut alloc = alloc;
        let keys: BTreeSet<NetKey> = next.boxes().map(|(k, ..)| k).collect();
        alloc.addresses.retain(|k, _| keys.contains(k));
        alloc.subnets.retain(|id, _| next.projects.contains_key(id));
        {
            let mut directory = self.directory();
            directory.current = keys;
        }
        if !first
            && s.applied.is_some()
            && before.as_ref() == Some(&next)
            && alloc == s.alloc
            && s.problems.keys().all(|w| w.starts_with("project "))
        {
            // the same again, and all is well: reconciliation does the rest
            return self.report(s, &wanted, refused);
        }
        // Which projects need their bridge and boxes looked at now.
        let changed: BTreeSet<u32> = next
            .projects
            .iter()
            .filter(|(id, p)| {
                first
                    || before.as_ref().and_then(|b| b.projects.get(*id)) != Some(*p)
                    || s.alloc.project(**id) != alloc.project(**id)
            })
            .map(|(id, _)| *id)
            .collect();

        // 1. Remove what is no longer wanted, interfaces before their rules.
        let names: BTreeMap<String, String> = alloc
            .addresses
            .iter()
            .map(|(k, a)| (pool::veth_name(k), self.label_for(k, *a)))
            .chain(alloc.subnets.iter().filter_map(|(id, n)| {
                let p = next.projects.get(id)?;
                Some((
                    pool::bridge_name(*id),
                    bridge_label(*id, p.owner, &p.project.name, *n),
                ))
            }))
            .collect();
        let mut stale: Vec<(&String, bool)> = links
            .iter()
            .filter(|(name, l)| {
                label_of(l).starts_with(OWNED)
                    // `ensure_routing` looks after the dummy interface
                    && name.as_str() != routing::SINK
                    && names.get(*name).map(String::as_str) != Some(label_of(l))
            })
            .map(|(name, l)| (name, l["linkinfo"]["info_kind"] == "bridge"))
            .collect();
        stale.sort_by_key(|(_, bridge)| *bridge);
        for (name, _) in stale {
            // Failing here would leave an interface without rules.
            if let Err(e) = self.remove_link(name, &links) {
                let reason = format!("an old interface could not be removed: {e}");
                return self.nothing_applied(s, &wanted, reason);
            }
        }
        // connected or not: a box that ended while nobody said so leaves
        // connections behind too (I6 b)
        let gone: Vec<(NetKey, Ipv4Addr)> = s
            .alloc
            .addresses
            .iter()
            .filter(|(k, old)| alloc.addresses.get(k) != Some(*old))
            .map(|(k, old)| (*k, *old))
            .collect();
        for (key, address) in gone {
            s.attached.remove(&key);
            s.unflushed.insert(key, address);
        }

        // 2. Which learnt addresses stay, and whose open connections go.
        let now = now_ms();
        if first {
            let listing = match self.nft_listing() {
                Ok(l) => l,
                Err(e) => return self.nothing_applied(s, &wanted, problem_text(e)),
            };
            for (key, _, def) in next.boxes() {
                let Some(listing) = &listing else { continue };
                for e in nft::allowed(listing, &key) {
                    if permits(def, &e.domain, &e.destination) {
                        s.learnt
                            .entry(key)
                            .or_default()
                            .insert((e.destination, e.domain), now + e.seconds * 1000);
                    }
                }
            }
            // what was taken away while the module did not run is not known
            // (T25, REL-2): every connection is judged again
            for key in s.attached.keys() {
                let revoked = s.revoked.entry(*key).or_default();
                revoked.needs = true;
                revoked.egress = true;
                revoked.machine = true;
            }
        } else if let Some(old) = &before {
            for (key, _, def) in next.boxes() {
                let Some((_, o)) = old.find(&key) else {
                    continue;
                };
                let needs = o.needs != def.needs;
                let egress = o.egress.iter().any(|r| !def.egress.contains(r));
                let machine = !old
                    .proxy_ports(key.net_id, &o.name)
                    .is_subset(&next.proxy_ports(key.net_id, &def.name))
                    || o.listens.iter().any(|l| !def.listens.contains(l));
                if (needs || egress || machine) && s.attached.contains_key(&key) {
                    let revoked = s.revoked.entry(key).or_default();
                    revoked.needs |= needs;
                    revoked.egress |= egress;
                    revoked.machine |= machine;
                }
            }
        }
        s.learnt.retain(|key, entries| {
            let Some((_, def)) = next.find(key) else {
                return false;
            };
            entries.retain(|(d, name), expires| *expires > now && permits(def, name, d));
            !entries.is_empty()
        });

        // 3. Rules, before anything new exists. The new state is the one to
        // keep to from here on, also if the rules fail: then everything is
        // cut, and what was just removed does not come back (FAIL-2).
        s.problems.retain(|_, (_, about)| match about {
            About::Machine => true,
            About::Project(id) => next.projects.contains_key(id) || refused.contains_key(id),
            // connections still to delete are reported until they are gone
            About::Box(key) => next.find(key).is_some() || s.unflushed.contains_key(key),
        });
        s.refused.retain(|(k, ..)| next.find(k).is_some());
        s.alloc = alloc;
        s.filtered.retain(|k, _| s.attached.contains_key(k));
        let own = Self::own_names(s, &links);
        let view = self.view(s, &next, &own);
        s.desired = Some(next);
        let applied = self.apply(s, view, Refill::default());
        if let Err(reason) = applied {
            s.refused_projects = wanted
                .projects
                .iter()
                .map(|p| (p.net_id, reason.clone()))
                .collect();
            return Synced {
                per_project: all_refused(&wanted.projects, &reason),
                status: self.status_of(s),
            };
        }

        // 4. Revoked connections first (T25: within 2 s), then bridges, box
        // ports, names, ingress; then open connections of what went.
        if let (true, Some(desired)) = (s.cut.is_some(), s.desired.clone()) {
            self.restore(s, &desired);
        }
        self.close_revoked(s);
        self.converge(s, Some(&changed));
        // nobody asked about one box: failures are recorded and tried again
        self.flush_connections(s, None);
        self.report(s, &wanted, refused)
    }

    /// The result of each project sent, and an event for each that is
    /// refused.
    fn report(&self, s: &mut State, wanted: &Wanted, refused: BTreeMap<u32, String>) -> Synced {
        let before = std::mem::take(&mut s.refused_projects);
        for (id, reason) in &refused {
            let what = format!("project {id}");
            let reason = format!(
                "The network settings of project {} were not applied: {reason}. Only what they \
                 remove took effect.",
                self.project_name(*id)
            );
            self.trouble(
                s,
                &what,
                reason,
                "Check the project file and run glassbox apply again.",
                About::Project(*id),
            );
        }
        for id in before.keys().filter(|id| !refused.contains_key(id)) {
            self.solved(s, &format!("project {id}"));
        }
        s.refused_projects = refused;
        let per_project = wanted
            .projects
            .iter()
            .map(|p| {
                // not "applied" while everything is off
                let cut = s.cut.map(|_| CUT_REFUSED.to_string());
                let reason = cut.or_else(|| s.refused_projects.get(&p.net_id).cloned());
                let reason = reason.or_else(|| {
                    ["bridge", "names"].iter().find_map(|what| {
                        s.problems
                            .get(&format!("{what} {}", p.net_id))
                            .map(|(p, _)| p.reason.clone())
                    })
                });
                ProjectResult {
                    net_id: p.net_id,
                    result: match reason {
                        Some(reason) => Outcome::Refused { reason },
                        None => Outcome::Applied,
                    },
                }
            })
            .collect();
        Synced {
            per_project,
            status: self.status_of(s),
        }
    }

    /// Makes bridges, box ports, name servers, ingress and checks match the
    /// desired state. With `only`, bridges and box ports of other projects are
    /// left to the next reconciliation, unless something is wrong with them.
    fn converge(&self, s: &mut State, only: Option<&BTreeSet<u32>>) {
        let Some(desired) = s.desired.clone() else {
            return;
        };
        // while cut, nothing here may switch an interface on
        if s.cut.is_none() {
            self.converge_links(s, &desired, only);
        }
        self.serve_names(s, &desired);
        self.write_ingress(s, &desired);
        self.check_host(s, &desired);
    }

    fn converge_links(&self, s: &mut State, desired: &InForce, only: Option<&BTreeSet<u32>>) {
        let subnets = s.alloc.subnets.clone();
        match self.links() {
            Ok(links) => {
                self.solved(s, "links");
                for (id, subnet) in &subnets {
                    let Some(project) = desired.projects.get(id) else {
                        continue;
                    };
                    let what = format!("bridge {id}");
                    if only.is_some_and(|o| !o.contains(id)) && !s.problems.contains_key(&what) {
                        continue;
                    }
                    match self.ensure_bridge(project, *subnet, &links) {
                        Ok(()) => self.solved(s, &what),
                        Err(e) => self.trouble(
                            s,
                            &what,
                            format!(
                                "The network of project {} could not be set up: {e}",
                                project.project.name
                            ),
                            "Check the network module's health and that no other program \
                             uses that address range.",
                            About::Project(*id),
                        ),
                    }
                }
                let keys: Vec<NetKey> = s
                    .attached
                    .keys()
                    .filter(|k| only.is_none_or(|o| o.contains(&k.net_id)))
                    .copied()
                    .collect();
                for key in keys {
                    self.verify_box(s, &key, &links);
                }
            }
            Err(e) => self.trouble(
                s,
                "links",
                format!("The network interfaces cannot be listed: {e}"),
                "Check the network module's permissions.",
                About::Machine,
            ),
        }
    }

    /// The names of one network project, and nothing of any other (I2).
    fn zone(s: &State, project: &NetProject) -> Zone {
        let mut zone = Zone {
            net_id: project.net_id,
            project: project.project.name.clone(),
            ..Zone::default()
        };
        for def in &project.project.boxes {
            let Some(key) = project.key(&def.name, def.instance) else {
                continue;
            };
            let addresses = zone.names.entry(def.name.clone()).or_default();
            if !s.attached.contains_key(&key) {
                continue;
            }
            let Some(&address) = s.alloc.addresses.get(&key) else {
                continue;
            };
            addresses.push(address);
            zone.clients.insert(
                address,
                Client {
                    key,
                    owner: project.owner,
                    name: def.name.clone(),
                    egress: def.egress.clone(),
                },
            );
        }
        zone
    }

    fn refresh_upstreams(&self, s: &mut State) {
        if self.config.upstreams.is_some() {
            return;
        }
        match self.system.read("/etc/resolv.conf") {
            Ok(text) => {
                let found = host::resolvers(&text);
                if found.is_empty() {
                    self.trouble(
                        s,
                        "upstream",
                        "The machine names no resolver, so boxes cannot look up outside names."
                            .into(),
                        "Add a nameserver line to /etc/resolv.conf.",
                        About::Machine,
                    );
                } else {
                    self.solved(s, "upstream");
                }
                self.names.upstreams(found);
            }
            Err(e) => self.trouble(
                s,
                "upstream",
                format!("The machine's resolver settings cannot be read: {e}"),
                "Make /etc/resolv.conf readable for the network module.",
                About::Machine,
            ),
        }
    }

    /// One zone per project, served on its bridge address (NET-3).
    fn serve_names(&self, s: &mut State, desired: &InForce) {
        if !self.config.serve_names {
            return;
        }
        self.refresh_upstreams(s);
        let subnets = s.alloc.subnets.clone();
        self.names
            .retain(&subnets.keys().copied().collect::<BTreeSet<_>>());
        for p in desired.projects.values() {
            let Some(&subnet) = subnets.get(&p.net_id) else {
                continue;
            };
            let what = format!("names {}", p.net_id);
            // no bridge, no address to serve on: that is reported already
            if s.problems.contains_key(&format!("bridge {}", p.net_id)) {
                continue;
            }
            let address = SocketAddr::from((pool::gateway(subnet), DNS_PORT));
            match self.names.serve(address, Self::zone(s, p)) {
                Ok(()) => self.solved(s, &what),
                Err(e) => self.trouble(
                    s,
                    &what,
                    format!(
                        "Boxes of project {} cannot look up names: {e}",
                        p.project.name
                    ),
                    "Stop the program that uses that port, or restart the network module.",
                    About::Project(p.net_id),
                ),
            }
        }
    }

    fn write_ingress(&self, s: &mut State, desired: &InForce) {
        let mut routes = ingress::Routes::new();
        for (net_id, route) in &desired.ingress {
            let Route::Http { hostname } = &route.route else {
                continue;
            };
            let upstreams = routes.entry(hostname.clone()).or_default();
            for (key, _, def) in desired.boxes() {
                if key.net_id == *net_id
                    && def.name == route.box_name
                    && s.attached.contains_key(&key)
                {
                    if let Some(a) = s.alloc.addresses.get(&key) {
                        if !upstreams.contains(&(*a, route.port)) {
                            upstreams.push((*a, route.port));
                        }
                    }
                }
            }
        }
        s.proxy_proposed = Some(ingress::generation_of(&routes));
        if !routes.is_empty() && self.config.proxy_uid.is_none() {
            self.trouble(
                s,
                "proxy user",
                "Host names are declared, but the network module does not know which user \
                 the reverse proxy runs as, so the proxy cannot connect to any box."
                    .into(),
                "Start the network module with --proxy-uid and the proxy's user number.",
                About::Machine,
            );
        } else {
            self.solved(s, "proxy user");
        }
        let Some(path) = &self.config.ingress_file else {
            if !routes.is_empty() {
                self.trouble(
                    s,
                    "ingress",
                    "Host names are declared, but no reverse proxy file is configured.".into(),
                    "Start the network module with --ingress-file.",
                    About::Machine,
                );
            }
            return;
        };
        match ingress::write(path, &ingress::caddyfile(&routes)).and_then(|changed| {
            ingress::write(
                &path.with_file_name("routes.json"),
                &ingress::routes_json(&routes),
            )
            .map(|_| changed)
        }) {
            Ok(changed) => {
                self.solved(s, "ingress");
                if changed {
                    s.proxy_since = Some(now_ms());
                }
            }
            Err(e) => self.trouble(
                s,
                "ingress",
                format!(
                    "The reverse proxy settings could not be written to {}: {e}",
                    path.display()
                ),
                "Check that the folder exists and the network module may write to it.",
                About::Machine,
            ),
        }
        self.read_proxy_result(s, &routes);
    }

    /// What the reload program made of the last proposal (§6): confirmed,
    /// refused, or not answered yet.
    fn read_proxy_result(&self, s: &mut State, routes: &ingress::Routes) {
        let Some(path) = &self.config.proxy_result else {
            return;
        };
        let hosts = routes.keys().cloned().collect::<Vec<_>>().join(", ");
        let wanted = ingress::generation_of(routes);
        s.proxy_confirmed = None;
        match proxy::read_result(path) {
            Err(e) => self.trouble(
                s,
                "proxy reload",
                format!("The result of the reverse proxy reload cannot be read: {e}"),
                "Check glassbox-proxy-reload.service with systemctl status.",
                About::Machine,
            ),
            Ok(Some(r)) if r.generation == wanted => {
                for host in &r.dropped {
                    self.trouble(
                        s,
                        &format!("proxy site {host}"),
                        format!(
                            "The host name {host} is also defined in the machine's own Caddyfile,                              so glassbox's site of that name is not served."
                        ),
                        "Remove the name from one of the two, or ask the administrator to                          assign another name.",
                        About::Machine,
                    );
                }
                if r.ok() {
                    s.proxy_confirmed = Some(r.generation.clone());
                    self.solved(s, "proxy reload");
                } else {
                    self.trouble(
                        s,
                        "proxy reload",
                        format!("The reverse proxy did not take the host names ({hosts}): {}", r.message),
                        "Read the message and fix the Caddy setup; glassbox proposes the file again by itself.",
                        About::Machine,
                    );
                }
            }
            Ok(_) if routes.is_empty() => self.solved(s, "proxy reload"),
            Ok(_) => {
                // no answer for this proposal yet: say so after a while
                if s.proxy_since
                    .is_some_and(|t| now_ms().saturating_sub(t) > PROXY_WAIT_MS)
                {
                    self.trouble(
                        s,
                        "proxy reload",
                        format!("The reverse proxy has not confirmed the host names ({hosts})."),
                        &format!(
                            "Check that glassbox-proxy-reload.path is enabled and that Caddy imports {}.",
                            crate::proxy::INSTALLED_FRAGMENT
                        ),
                        About::Machine,
                    );
                }
            }
        }
    }

    fn check_host(&self, s: &mut State, desired: &InForce) {
        let routing = !desired.ingress.is_empty()
            || desired
                .boxes()
                .any(|(_, _, b)| !b.needs.is_empty() || !b.egress.is_empty());
        let mut checks = host::checks(self.system.as_ref(), routing);
        if routing {
            let own: Vec<String> = s
                .alloc
                .subnets
                .keys()
                .map(|id| pool::bridge_name(*id))
                .chain(s.attached.keys().map(pool::veth_name))
                .collect();
            checks.extend(host::routing_checks(
                self.system.as_ref(),
                self.config.pool,
                &own,
            ));
        }
        for c in checks.iter().filter(|c| !c.ok) {
            if !s.checks.contains(c) {
                self.events.emit(NetEvent::new(
                    Kind::Warning,
                    format!("Network check \"{}\": {}", c.name, c.detail),
                    c.suggested_fix.clone(),
                ));
            }
        }
        s.checks = checks;
    }

    /// Connects a box whose network namespace exists (NET-2). The caller then
    /// applies the returned configuration inside the box. Repeating the call for
    /// the same namespace changes nothing (REL-3). Only the namespace's number
    /// is kept: the descriptor is the caller's to close (L9).
    pub fn attach(&self, key: &NetKey, netns: BorrowedFd<'_>) -> Result<BoxNetConfig, String> {
        let result = self.attach_locked(key, netns);
        self.names.join();
        if let Err(reason) = &result {
            let event = NetEvent::new(
                Kind::Error,
                format!(
                    "Box {} was not connected to the network: {reason}",
                    self.box_name(key)
                ),
                "Fix the cause named here and start the box again.",
            );
            self.events.emit(self.place(event, About::Box(*key)));
        }
        result
    }

    fn attach_locked(&self, key: &NetKey, netns: BorrowedFd<'_>) -> Result<BoxNetConfig, String> {
        let inode = self.system.netns_id(netns).map_err(problem_text)?;
        let mut guard = self.lock();
        let s = &mut *guard;
        let Some(desired) = s.desired.clone() else {
            return Err("the desired network state has not been received yet".into());
        };
        let Some((project, _)) = desired.find(key) else {
            return Err(format!("box {key} is not part of the desired state"));
        };
        if let Some(reason) = s.refused_projects.get(&key.net_id) {
            return Err(format!(
                "its project's network settings are refused: {reason}"
            ));
        }
        if s.cut.is_some() {
            return Err(CUT_REFUSED.into());
        }
        if s.applied.is_none() {
            return Err("the firewall rules are not in place".into());
        }
        let (Some(&address), Some(&subnet)) =
            (s.alloc.addresses.get(key), s.alloc.subnets.get(&key.net_id))
        else {
            return Err(format!("box {key} has no address"));
        };
        let links = self.links().map_err(problem_text)?;
        let same: Vec<NetKey> = s
            .attached
            .iter()
            .filter(|(k, a)| *k != key && a.netns == Some(inode))
            .map(|(k, _)| *k)
            .collect();
        for other in same {
            // the number of a namespace that has ended may be used again
            if links.contains_key(&pool::veth_name(&other)) {
                return Err("another box already uses that network namespace".into());
            }
            s.attached.remove(&other);
        }
        let config = box_config(&project.project.name, address, subnet);
        let veth = pool::veth_name(key);
        let bridge = pool::bridge_name(key.net_id);
        self.ensure_bridge(project, subnet, &links)?;
        self.solved(s, &format!("bridge {}", key.net_id));
        if let Some(link) = links.get(&veth) {
            let same = s.attached.get(key).is_some_and(|a| a.netns == Some(inode));
            if same
                && is_up(link)
                && label_of(link) == self.label_for(key, address)
                && Self::port_is_closed(link, &bridge)
                && matches!(self.filter_is(&veth, address), Ok(true))
            {
                return Ok(config);
            }
            if label_of(link).is_empty() && link["linkinfo"]["info_kind"] == "veth" {
                // left behind half made: the name is this box's own
                self.ip(&["link", "delete", "dev", &veth])
                    .map_err(problem_text)?;
            } else {
                self.remove_link(&veth, &links)?;
            }
        }
        s.attached.remove(key);
        s.filtered.remove(key);
        // nothing of an earlier connection at this address stays
        if s.revoked.remove(key).is_some() {
            self.solved(s, &format!("revoked {key}"));
            s.unflushed.insert(*key, address);
        }
        // I6 b, H5: nor of another box that had this address, even when the
        // desired state asks for it
        let left = |s: &State| s.unflushed.iter().any(|(k, a)| k == key || *a == address);
        if left(&*s) {
            self.flush_connections(s, None);
            if left(&*s) {
                // nothing about whose they were (L5)
                return Err(format!(
                    "the open connections of an earlier box at address {address} could not be \
                     removed"
                ));
            }
        }

        // the rules first, then the interface they govern
        s.attached.insert(
            *key,
            Attached {
                netns: Some(inode),
                missing_since: None,
            },
        );
        let result = self
            .rules_for_members(s, &desired)
            .and_then(|()| self.make_veth(key, address, netns));
        if let Err(e) = result {
            s.attached.remove(key);
            return Err(match self.rules_for_members(s, &desired) {
                Ok(()) => e,
                Err(cleanup) => format!("{e}; and the rules could not be restored: {cleanup}"),
            });
        }
        s.refused.retain(|(k, ..)| k != key);
        self.solved(s, &format!("box {key}"));
        self.after_membership(s, &desired)?;
        if let Some((p, _)) = s.problems.get(&format!("names {}", key.net_id)) {
            return Err(p.reason.clone());
        }
        Ok(config)
    }

    fn make_veth(
        &self,
        key: &NetKey,
        address: Ipv4Addr,
        netns: BorrowedFd<'_>,
    ) -> Result<(), String> {
        let veth = pool::veth_name(key);
        let mac = pool::mac_text(pool::mac(address));
        self.system
            .run(
                Tool::Ip,
                &[
                    "link",
                    "add",
                    &veth,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    BOX_INTERFACE,
                    "address",
                    &mac,
                    "netns",
                    PASSED_PATH,
                ],
                None,
                Some(netns),
            )
            .map_err(problem_text)?;
        let result = self
            .ip(&[
                "link",
                "set",
                "dev",
                &veth,
                "alias",
                &self.label_for(key, address),
            ])
            .map_err(problem_text)
            .and_then(|_| self.secure_port(key, address));
        result.map_err(|e| {
            // nothing half made stays
            match self.ip(&["link", "delete", "dev", &veth]) {
                Ok(_) => e,
                Err(cleanup) => format!("{e}; the interface could not be removed: {cleanup}"),
            }
        })
    }

    /// The rules follow which boxes are connected.
    fn rules_for_members(&self, s: &mut State, desired: &InForce) -> Result<(), String> {
        let links = self.links().map_err(problem_text)?;
        let own = Self::own_names(s, &links);
        let view = self.view(s, desired, &own);
        if s.applied.as_ref().map(|(v, _)| v) != Some(&view) {
            let now = now_ms();
            let mut refill = Refill::default();
            for (key, entries) in &s.learnt {
                refill.entries.insert(*key, entries_of(entries, now));
            }
            self.apply(s, view, refill)?;
        }
        Ok(())
    }

    /// Names, ingress and rules follow which boxes are connected.
    fn after_membership(&self, s: &mut State, desired: &InForce) -> Result<(), String> {
        self.serve_names(s, desired);
        self.write_ingress(s, desired);
        self.rules_for_members(s, desired)
    }

    /// Disconnects a box: interface, rules, learnt addresses, DNS name and
    /// connection entries both ways (N7, I6 b). `Ok` only when all of it is
    /// gone. Repeating it, or naming a box never connected, is harmless
    /// (REL-3).
    pub fn detach(&self, key: &NetKey) -> Result<(), String> {
        self.detach_with(key, None)
    }

    /// As [`Engine::detach`], with the address the core stored for the key
    /// (REL-4, N10). It is used only when the module knows no address of its
    /// own for the key (released while the module was down, then a restart),
    /// so that the connection entries of that address are still deleted.
    pub fn detach_with(&self, key: &NetKey, given: Option<Ipv4Addr>) -> Result<(), String> {
        let result = (|| {
            let mut guard = self.lock();
            let s = &mut *guard;
            let links = self.links().map_err(problem_text)?;
            let veth = pool::veth_name(key);
            // before the first desired state, the label is all that is known
            let labelled = links
                .get(&veth)
                .and_then(|l| match parse_label(label_of(l)) {
                    Some(Label::Box {
                        key: found,
                        address,
                        ..
                    }) if found == *key => Some(address),
                    _ => None,
                });
            let address = s
                .alloc
                .addresses
                .get(key)
                .or_else(|| s.unflushed.get(key))
                .copied()
                .or(labelled)
                .or(given);
            self.collect_filtered(s, Some(key));
            self.remove_link(&veth, &links)?;
            s.attached.remove(key);
            s.filtered.remove(key);
            s.learnt.remove(key);
            s.refused.retain(|(k, ..)| k != key);
            self.solved(s, &format!("box {key}"));
            // all its connections are deleted below
            s.revoked.remove(key);
            self.solved(s, &format!("revoked {key}"));
            // noted first: if the rules fail, reconcile still deletes them
            if let Some(address) = address {
                s.unflushed.insert(*key, address);
            }
            if let Some(desired) = s.desired.clone() {
                self.after_membership(s, &desired)?;
            }
            if let Some(reason) = self.flush_connections(s, Some(key)) {
                return Err(reason);
            }
            Ok(())
        })();
        self.names.join();
        if let Err(reason) = &result {
            let event = NetEvent::new(
                Kind::Error,
                format!(
                    "Box {} could not be disconnected cleanly: {reason}",
                    self.box_name(key)
                ),
                "The module tries again; check its health.",
            );
            self.events.emit(self.place(event, About::Box(*key)));
        }
        result
    }

    /// One round of checking, repairing and reporting (REL-2, FAIL-1).
    pub fn reconcile(&self) {
        {
            let mut guard = self.lock();
            let s = &mut *guard;
            self.reports.summarize(now_ms());
            if let Some(desired) = s.desired.clone() {
                self.reconcile_locked(s, &desired);
            }
        }
        self.names.join();
    }

    fn reconcile_locked(&self, s: &mut State, desired: &InForce) {
        let now = now_ms();
        s.learnt.retain(|_, entries| {
            entries.retain(|_, expires| *expires > now);
            !entries.is_empty()
        });
        if s.cut.is_some() {
            self.restore(s, desired);
            if s.cut.is_some() {
                self.flush_connections(s, None);
                return;
            }
        }
        let links = match self.links() {
            Ok(l) => l,
            Err(e) => {
                self.trouble(
                    s,
                    "links",
                    format!("The network interfaces cannot be listed: {e}"),
                    "Check the network module's permissions.",
                    About::Machine,
                );
                return;
            }
        };
        let own = Self::own_names(s, &links);
        let view = self.view(s, desired, &own);
        let intact = match (self.nft_listing(), s.applied.clone()) {
            (Ok(listing), Some((applied, written))) => {
                if let Some(how) = tampering(listing.as_ref(), &written) {
                    self.cut_changed(s, how);
                    self.restore(s, desired);
                    return;
                }
                if let Some(listing) = &listing {
                    self.collect(s, listing);
                }
                if !self.check_routing(s) {
                    self.restore(s, desired);
                    return;
                }
                applied == view
            }
            // not in place: try again
            (Ok(_), None) => false,
            (Err(e), _) => {
                self.unreadable(s, e);
                return;
            }
        };
        if !intact {
            // write everything again, including the learnt addresses
            let mut refill = Refill::default();
            for (key, entries) in &s.learnt {
                refill.entries.insert(*key, entries_of(entries, now));
            }
            if self.apply(s, view, refill).is_err() {
                // reported by `apply`
                return;
            }
        }
        // interfaces of ours that nothing asks for
        for (name, link) in &links {
            let extra = match parse_label(label_of(link)) {
                Some(Label::Box { key, .. }) => {
                    (!s.attached.contains_key(&key)).then_some(About::Box(key))
                }
                Some(Label::Bridge { net_id, .. }) => {
                    (!s.alloc.subnets.contains_key(&net_id)).then_some(About::Machine)
                }
                None => None,
            };
            if let Some(about) = extra {
                let what = format!("extra {name}");
                match self.remove_link(name, &links) {
                    Ok(()) => self.solved(s, &what),
                    Err(e) => self.trouble(
                        s,
                        &what,
                        format!("An interface that is no longer needed could not be removed: {e}"),
                        "Check the network module's health.",
                        about,
                    ),
                }
            }
        }
        self.flush_connections(s, None);
        self.close_revoked(s);
        self.collect_filtered(s, None);
        self.converge(s, None);
    }

    /// Allows addresses that were resolved for a box (NET-5). The policy is
    /// looked at again here, under the same lock as changes to it.
    pub fn allow(
        &self,
        key: &NetKey,
        name: &str,
        addresses: &[Ipv4Addr],
        seconds: u32,
    ) -> Result<(), String> {
        let mut guard = self.lock();
        let s = &mut *guard;
        if s.applied.is_none() {
            return Err("the firewall rules are not in place".into());
        }
        if !s.attached.contains_key(key) {
            return Err("the box is not connected".into());
        }
        let (_, def) = s
            .desired
            .as_ref()
            .and_then(|d| d.find(key))
            .ok_or("the box is no longer declared")?;
        let lasting = seconds.min(MAX_TTL).saturating_add(GRACE_SECONDS);
        let mut entries = Vec::new();
        for rule in def
            .egress
            .iter()
            .filter(|r| domain_matches(&r.domain, name))
        {
            for &address in addresses.iter().filter(|a| crate::dns::is_public(**a)) {
                for &port in &rule.ports {
                    entries.push(Entry {
                        destination: Destination {
                            protocol: rule.protocol,
                            address,
                            port,
                        },
                        seconds: u64::from(lasting),
                        domain: name.to_string(),
                    });
                }
            }
        }
        if entries.is_empty() {
            return Err("no rule allows this any more".into());
        }
        // one element per destination in a transaction
        entries.sort_by(|a, b| a.destination.cmp(&b.destination));
        entries.dedup_by(|a, b| a.destination == b.destination);
        self.nft_apply(&nft::allow(key, &entries))
            .map_err(problem_text)?;
        let expires = now_ms() + u64::from(lasting) * 1000;
        let learnt = s.learnt.entry(*key).or_default();
        for e in entries {
            // allowed again: it may be reported again if refused later
            s.refused.remove(&(
                *key,
                e.destination.address,
                e.destination.protocol.name(),
                e.destination.port,
            ));
            learnt.insert((e.destination, e.domain), expires);
        }
        Ok(())
    }

    /// Takes an event of the name server's process, which handles hostile
    /// input and is believed no further than this: only its kinds, only about
    /// boxes and projects that exist, with names from here.
    pub fn accept_resolver_event(&self, event: NetEvent) {
        let allowed = matches!(
            event.kind,
            Kind::DnsBlocked | Kind::DnsNxdomain | Kind::Warning | Kind::Error
        );
        let about = {
            let directory = self.directory();
            match (event.net_id, event.net_box) {
                (Some(net_id), Some(net_box)) => directory
                    .current
                    .iter()
                    .find(|k| k.net_id == net_id && k.net_box == net_box)
                    .map(|k| About::Box(*k)),
                (Some(net_id), None) => directory
                    .projects
                    .contains_key(&net_id)
                    .then_some(About::Project(net_id)),
                (None, None) => Some(About::Machine),
                (None, Some(_)) => None,
            }
        };
        let (true, Some(about)) = (allowed, about) else {
            self.reports.report(
                "resolver",
                "odd",
                NetEvent::new(
                    Kind::Warning,
                    "The name server sent an event that was not accepted: it is of a kind it \
                     may not send, or about a box that does not exist.",
                    "If this repeats, restart the network module.",
                ),
            );
            return;
        };
        let short = |text: &str| -> String {
            text.chars()
                .filter(|c| !c.is_control())
                .take(MAX_TEXT)
                .collect()
        };
        // About the whole machine it would reach every owner: its own words
        // stay in the log, and glassbox says it in its own (L5, L10).
        let (reason, fix) = if about == About::Machine {
            eprintln!("glassbox-network: the name server says: {:?}", event.reason);
            (
                "The name server reports a problem; the network module's log has the details."
                    .to_string(),
                "Restart the network module if this continues.".to_string(),
            )
        } else {
            (short(&event.reason), short(&event.suggested_fix))
        };
        let mut taken = NetEvent::new(event.kind, reason, fix);
        if matches!(event.class, Class::Neutral | Class::Sensitive) {
            taken.class = event.class;
        }
        self.events.emit(self.place(taken, about));
    }

    fn status_of(&self, s: &State) -> Status {
        let Some(desired) = &s.desired else {
            return Status::default();
        };
        let subnets = s
            .alloc
            .subnets
            .iter()
            .map(|(net_id, subnet)| SubnetAssignment {
                net_id: *net_id,
                subnet: subnet.base,
            })
            .collect();
        let boxes = s
            .alloc
            .addresses
            .iter()
            .filter_map(|(key, &address)| {
                let (project, _) = desired.find(key)?;
                let subnet = *s.alloc.subnets.get(&key.net_id)?;
                Some(Assignment {
                    key: *key,
                    subnet: subnet.base,
                    connected: s.attached.contains_key(key) && !is_cut(s, key),
                    config: box_config(&project.project.name, address, subnet),
                })
            })
            .collect();
        Status {
            subnets,
            boxes,
            problems: s.problems.values().map(|(p, _)| p.clone()).collect(),
            checks: s.checks.clone(),
        }
    }

    pub fn status(&self) -> Status {
        let s = self.lock();
        self.status_of(&s)
    }

    /// The attached boxes that are switched off on purpose now.
    pub fn cut_boxes(&self) -> BTreeSet<NetKey> {
        let s = self.lock();
        let attached = s.attached.keys().copied();
        attached.filter(|key| is_cut(&s, key)).collect()
    }

    /// Removes everything the module made (DESIGN §2 "Clean up"). Repeating it
    /// is harmless.
    pub fn teardown(&self) -> Result<(), String> {
        let result = (|| {
            let mut guard = self.lock();
            let s = &mut *guard;
            self.names.retain(&BTreeSet::new());
            let links = self.links().map_err(problem_text)?;
            let mut ours: Vec<(&String, bool)> = links
                .iter()
                // the dummy interface goes with its rules, below
                .filter(|(n, l)| label_of(l).starts_with(OWNED) && n.as_str() != routing::SINK)
                .map(|(n, l)| (n, l["linkinfo"]["info_kind"] == "bridge"))
                .collect();
            ours.sort_by_key(|(_, bridge)| *bridge);
            for (name, _) in ours {
                // the rules stay if anything is left that they protect
                self.remove_link(name, &links)?;
            }
            self.nft_apply(&nft::remove_table()).map_err(problem_text)?;
            routing::remove(self.system.as_ref(), self.config.pool).map_err(problem_text)?;
            *s = State::default();
            if let Some(path) = &self.config.ingress_file {
                ingress::write(path, &ingress::caddyfile(&ingress::Routes::new()))
                    .map_err(problem_text)?;
            }
            Ok(())
        })();
        self.names.join();
        if let Err(reason) = &result {
            self.events.emit(NetEvent::new(
                Kind::Error,
                format!("The network could not be removed completely: {reason}"),
                "Check the network module's health and try again.",
            ));
        }
        result
    }
}

fn box_config(project: &str, address: Ipv4Addr, subnet: Net) -> BoxNetConfig {
    let gateway = pool::gateway(subnet);
    BoxNetConfig {
        interface: BOX_INTERFACE.to_string(),
        address,
        gateway,
        nameserver: gateway,
        search: format!("{project}.box"),
    }
}

/// Cut with every box (§5), or alone because its connections could not be
/// deleted: then `Status` calls it not connected (§1.5).
fn is_cut(s: &State, key: &NetKey) -> bool {
    s.cut.is_some() || s.revoked.get(key).is_some_and(|r| r.cut)
}

/// Whether a box's rules still allow a learnt destination.
fn permits(def: &BoxDef, name: &str, d: &Destination) -> bool {
    def.egress.iter().any(|r| {
        domain_matches(&r.domain, name) && r.protocol == d.protocol && r.ports.contains(&d.port)
    })
}

fn entries_of(learnt: &BTreeMap<(Destination, String), u64>, now: u64) -> Vec<Entry> {
    // one element per destination, with its longest remaining time
    let mut best: BTreeMap<&Destination, (u64, &str)> = BTreeMap::new();
    for ((d, name), expires) in learnt {
        let left = expires.saturating_sub(now) / 1000;
        if left > 0 && best.get(d).is_none_or(|(l, _)| *l < left) {
            best.insert(d, (left, name));
        }
    }
    best.into_iter()
        .map(|(d, (seconds, name))| Entry {
            destination: d.clone(),
            seconds,
            domain: name.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests;
