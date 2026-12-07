//! The plugin contract (DESIGN §10.2, PLG-1..6; phase 2 design §1).
//!
//! A plugin is its own process that connects to the core over its own Unix
//! socket (`<plugin dir>/<name>/<name>.sock`, PLG-3) and speaks the same
//! framing as clients ([`crate::write_message`], [`crate::read_message`]: one
//! JSON object per line, size limited). Descriptors travel beside a message as
//! `SCM_RIGHTS`; [`ToPlugin::fds`] says how many each message carries, and a
//! message with another number is an error.
//!
//! The first plugin is the network module ("network"). The network model and
//! its validator ([`model`]) live here so that the core and the module check a
//! desired state with the same code (H1). Keys are numbers the core assigns,
//! never names (I1): [`NetKey`].

pub mod fdio;
pub mod model;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Class;

/// Bumped on every incompatible change to the messages of this module.
pub const PLUGIN_API_VERSION: u32 = 1;

/// The project file in a project folder (phase 2 design §4.1).
pub const PROJECT_FILE: &str = "glassbox.yaml";

/// Default folder of the plugin sockets (phase 2 design §1.2).
pub const DEFAULT_PLUGIN_DIR: &str = "/run/glassbox/plugins";

/// Largest message either side accepts. A whole desired state is the largest;
/// the core's admission keeps it far below this.
pub const MAX_PLUGIN_MESSAGE: usize = 16 * 1024 * 1024;

/// A plugin must introduce itself within this time (§1.3).
pub const HELLO_TIMEOUT_MS: u64 = 10_000;
/// The core pings this often (PLG-4).
pub const PING_EVERY_MS: u64 = 5_000;
/// Without a `Pong` for this long a plugin is down (PLG-4).
pub const HEALTH_DEADLINE_MS: u64 = 15_000;

/// The socket of plugin `name` under `dir`.
pub fn socket_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(name).join(format!("{name}.sock"))
}

/// A plugin shipped with the core: the only kind that may hold capabilities
/// (PLG-6), and the event kinds it may emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shipped {
    pub name: &'static str,
    pub capabilities: &'static [&'static str],
    pub events: &'static [&'static str],
}

/// The built-in table of shipped plugins (§1.3).
pub const SHIPPED: &[Shipped] = &[Shipped {
    name: "network",
    capabilities: &["CAP_NET_ADMIN"],
    events: &[
        "denied.network",
        "dns.blocked",
        "dns.nxdomain",
        "network.cut",
        "network.restored",
        "core.warning",
        "core.error",
        "logs.lost",
    ],
}];

/// Event kinds any other plugin may declare: none of them speaks for the
/// security of a box. A plugin that is not shipped holds no capability.
pub const UNSHIPPED_EVENTS: &[&str] = &["core.warning", "core.error", "logs.lost"];

pub fn shipped(name: &str) -> Option<&'static Shipped> {
    SHIPPED.iter().find(|s| s.name == name)
}

/// What a plugin says about itself in `Hello` (PLG-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub api_version: u32,
    /// Linux capability names such as `CAP_NET_ADMIN`.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Event kinds (DESIGN §7.1 wire names) the plugin emits.
    #[serde(default)]
    pub events: Vec<String>,
}

pub const MAX_MANIFEST_ITEMS: usize = 32;

impl Manifest {
    /// Refuses a manifest the core must not accept (PLG-2, PLG-6). Fails
    /// closed: anything unknown is refused.
    pub fn check(&self) -> Result<(), String> {
        if !crate::util::valid_name(&self.name) {
            return Err(format!("{:?} is not a valid plugin name", self.name));
        }
        let name = &self.name;
        if self.version.is_empty()
            || self.version.len() > 64
            || !self.version.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(format!("plugin {name} gives no plain version"));
        }
        if self.api_version != PLUGIN_API_VERSION {
            return Err(format!(
                "plugin {name} speaks plugin API version {}; this glassbox speaks version \
                 {PLUGIN_API_VERSION}",
                self.api_version
            ));
        }
        if self.capabilities.len() > MAX_MANIFEST_ITEMS || self.events.len() > MAX_MANIFEST_ITEMS {
            return Err(format!("plugin {name} lists too much"));
        }
        if !unique(self.capabilities.iter().map(String::as_str))
            || !unique(self.events.iter().map(String::as_str))
        {
            return Err(format!("plugin {name} lists something twice"));
        }
        let (capabilities, events) = match shipped(name) {
            Some(s) => (s.capabilities, s.events),
            // PLG-6: only plugins shipped with the core hold privileges.
            None => (&[][..], UNSHIPPED_EVENTS),
        };
        if let Some(c) = self
            .capabilities
            .iter()
            .find(|c| !capabilities.contains(&c.as_str()))
        {
            return Err(match shipped(name) {
                Some(_) => format!("plugin {name} asks for {c}, which it may not hold"),
                None => format!(
                    "plugin {name} asks for {c}, but only plugins shipped with glassbox may \
                     hold privileges"
                ),
            });
        }
        if let Some(e) = self.events.iter().find(|e| !events.contains(&e.as_str())) {
            return Err(format!("plugin {name} may not emit events of kind {e:?}"));
        }
        Ok(())
    }
}

/// One box of one network project, by the numbers the core assigned (I1):
/// `net_id` per (owner, project), `net_box` per box record, `instance` per
/// replica. Never reused, so nothing meant for a removed box reaches a new one
/// (I6, I8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetKey {
    pub net_id: u32,
    pub net_box: u32,
    #[serde(default)]
    pub instance: u8,
}

impl std::fmt::Display for NetKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}.{}", self.net_id, self.net_box, self.instance)
    }
}

/// One network project as the core sends it: the project of [`model`] with
/// its owner and numbers. Names inside `project` are display text only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetProject {
    pub net_id: u32,
    pub owner: u32,
    /// The `net_box` of each box name of `project`; replicas share it.
    pub box_ids: BTreeMap<String, u32>,
    pub project: model::Project,
    /// Addresses of this project's subnet that the module must not give to
    /// any box (API request N7, I6): those of removed boxes still held by the
    /// core. Only the box record an address was given to gets it back, and
    /// it arrives in `project` with that box.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reserved_addresses: Vec<Ipv4Addr>,
}

impl NetProject {
    /// Checks this project alone (H1): the model's rules plus the numbers.
    pub fn validate(&self) -> Result<(), String> {
        let at = format!("network project {}", self.net_id);
        if self.net_id == 0 {
            return Err("network project number 0 is not assigned".into());
        }
        self.project.validate().map_err(|e| format!("{at}: {e}"))?;
        let names: BTreeSet<&str> = self.project.boxes.iter().map(|b| b.name.as_str()).collect();
        if let Some(name) = names.iter().find(|n| !self.box_ids.contains_key(**n)) {
            return Err(format!("{at}: box {name} has no number"));
        }
        if let Some(name) = self.box_ids.keys().find(|n| !names.contains(n.as_str())) {
            return Err(format!(
                "{at}: a number is given to {name:?}, which is not a box of it"
            ));
        }
        let mut ids = BTreeSet::new();
        for (name, id) in &self.box_ids {
            if *id == 0 {
                return Err(format!("{at}: box {name} has number 0"));
            }
            if !ids.insert(*id) {
                return Err(format!("{at}: box number {id} is given twice"));
            }
        }
        if self.reserved_addresses.len() > 256 {
            return Err(format!("{at}: too many held addresses"));
        }
        if let Some(a) = self
            .project
            .boxes
            .iter()
            .filter_map(|b| b.address)
            .find(|a| self.reserved_addresses.contains(a))
        {
            return Err(format!(
                "{at}: address {a} is given to a box and held for another"
            ));
        }
        Ok(())
    }

    /// The key of a box of this project, if it is one.
    pub fn key(&self, name: &str, instance: u8) -> Option<NetKey> {
        let known = self
            .project
            .boxes
            .iter()
            .any(|b| b.name == name && b.instance == instance);
        if !known {
            return None;
        }
        Some(NetKey {
            net_id: self.net_id,
            net_box: *self.box_ids.get(name)?,
            instance,
        })
    }
}

/// Checks each project of a desired state on its own, and the numbers across
/// projects. A project is refused, never the whole state (H1): projects whose
/// numbers or (owner, name) clash are all refused, and projects beyond
/// [`model::MAX_PROJECTS`] are refused, not the ones before them.
pub fn validate_each(projects: &[NetProject]) -> Vec<(u32, Result<(), String>)> {
    let mut net_ids: BTreeMap<u32, usize> = BTreeMap::new();
    let mut names: BTreeMap<(u32, &str), usize> = BTreeMap::new();
    let mut boxes: BTreeMap<u32, usize> = BTreeMap::new();
    for p in projects {
        *net_ids.entry(p.net_id).or_default() += 1;
        *names.entry((p.owner, p.project.name.as_str())).or_default() += 1;
        for id in BTreeSet::<&u32>::from_iter(p.box_ids.values()) {
            *boxes.entry(*id).or_default() += 1;
        }
    }
    projects
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let result = if i >= model::MAX_PROJECTS {
                Err(format!(
                    "network project {}: more than {} network projects on this machine",
                    p.net_id,
                    model::MAX_PROJECTS
                ))
            } else if net_ids.get(&p.net_id) > Some(&1) {
                Err(format!(
                    "network project number {} is given twice",
                    p.net_id
                ))
            } else if names.get(&(p.owner, p.project.name.as_str())) > Some(&1) {
                Err(format!(
                    "network project {}: user {} has project {} twice",
                    p.net_id, p.owner, p.project.name
                ))
            } else if let Some(id) = p.box_ids.values().find(|id| boxes.get(id) > Some(&1)) {
                Err(format!(
                    "network project {}: box number {id} is used by another project",
                    p.net_id
                ))
            } else {
                p.validate()
            };
            (p.net_id, result)
        })
        .collect()
}

/// One way in from outside to a box of a network project (NET-6, I7):
/// only names and ports the administrator assigned to the project's owner,
/// and only lines a person approved (§4.4), reach the module. `ingress.port`
/// is the port inside the box; `ingress.project` is display text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetIngress {
    pub net_id: u32,
    pub ingress: model::Ingress,
}

/// Checks each way in on its own against the projects it is sent with
/// (H1): it must name a box of a project sent, and no host name or machine
/// port may lead to two places. Every way in of a clash is refused, never
/// the projects themselves.
pub fn validate_ingress(
    projects: &[NetProject],
    ingress: &[NetIngress],
) -> Vec<Result<(), String>> {
    let key = |i: &NetIngress| match &i.ingress.route {
        model::Route::Http { hostname } => hostname.clone(),
        model::Route::Forward {
            host_port,
            protocol,
            ..
        } => format!("{host_port}/{}", protocol.name()),
    };
    let mut uses: BTreeMap<String, usize> = BTreeMap::new();
    for i in ingress {
        *uses.entry(key(i)).or_default() += 1;
    }
    ingress
        .iter()
        .enumerate()
        .map(|(n, i)| {
            if n >= model::MAX_INGRESS {
                return Err(format!("more than {} ways in", model::MAX_INGRESS));
            }
            if uses.get(&key(i)) > Some(&1) {
                return Err(format!("{} leads to two places", key(i)));
            }
            let Some(p) = projects.iter().find(|p| p.net_id == i.net_id) else {
                return Err(format!("network project {} is not sent", i.net_id));
            };
            if p.project.name != i.ingress.project {
                return Err(format!("a way in names another project than {}", i.net_id));
            }
            // The model's own rules, on this one way in alone.
            model::Desired {
                projects: vec![model::Project {
                    name: i.ingress.project.clone(),
                    subnet: None,
                    boxes: p.project.boxes.clone(),
                }],
                ingress: vec![i.ingress.clone()],
            }
            .validate()
        })
        .collect()
}

/// What the module saw of the boxes' traffic (NET-8, design §7 "in use").
/// Counters are totals since the module started counting (`since_ms`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Activity {
    /// When these counters were read.
    pub at_ms: u64,
    #[serde(default)]
    pub boxes: Vec<BoxTraffic>,
    #[serde(default)]
    pub flows: Vec<Flow>,
}

/// Per box interface (per-veth counters).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxTraffic {
    pub key: NetKey,
    pub sent_packets: u64,
    pub sent_bytes: u64,
    pub received_packets: u64,
    pub received_bytes: u64,
    /// Packets of this box refused by the rules.
    pub refused: u64,
    #[serde(default)]
    pub last_seen_ms: Option<u64>,
}

/// Which rule a flow went through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowKind {
    Needs,
    Egress,
    Ingress,
    Listens,
    /// Refused: no rule allows it.
    Undeclared,
}

/// One edge of the activity map (per-rule counters). A box is named by its
/// `net_box`; the other end, when it is not a box of the project, by `peer`
/// (an outside name, `machine` or a public host name), never an address of
/// another user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub net_id: u32,
    /// The box the flow comes from; `None`: from outside the project.
    #[serde(default)]
    pub from: Option<u32>,
    /// The box it goes to; `None`: outside the project.
    #[serde(default)]
    pub to: Option<u32>,
    #[serde(default)]
    pub peer: Option<String>,
    pub kind: FlowKind,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: model::Protocol,
    pub packets: u64,
    pub bytes: u64,
    #[serde(default)]
    pub refused: u64,
    #[serde(default)]
    pub last_seen_ms: Option<u64>,
}

/// Largest number of boxes and flows one `Activity` may carry.
pub const MAX_ACTIVITY_ITEMS: usize = 4096;

/// Settings of a box's own interface (NET-2), returned by the module and
/// applied inside the box by its monitor (§2 step 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxNetConfig {
    pub interface: String,
    /// With a `/32` prefix: everything else is reached through the gateway.
    pub address: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub nameserver: Ipv4Addr,
    pub search: String,
}

/// Name of the interface inside a box.
pub const BOX_INTERFACE: &str = "eth0";

impl BoxNetConfig {
    /// The core's own check of what the module returned (§2 step 3; T9):
    /// the stored address, inside the project's `/24`, gateway and name server
    /// the bridge address, interface `eth0`, a plain search domain.
    pub fn check(&self, address: Ipv4Addr, subnet: Ipv4Addr) -> Result<(), String> {
        let [a, b, c, d] = subnet.octets();
        if d != 0 {
            return Err(format!("{subnet} is not the start of a /24"));
        }
        let inside = |ip: Ipv4Addr| ip.octets()[..3] == [a, b, c];
        let bridge = Ipv4Addr::new(a, b, c, 1);
        let last = address.octets()[3];
        if !inside(address) || last <= 1 || last == 255 {
            return Err(format!(
                "address {address} is not one a box of {subnet}/24 can have"
            ));
        }
        if self.address != address {
            return Err(format!(
                "the network module gave the address {} instead of {address}",
                self.address
            ));
        }
        if self.gateway != bridge || self.nameserver != bridge {
            return Err(format!(
                "the network module gave gateway {} and name server {}, not the project's \
                 bridge address {bridge}",
                self.gateway, self.nameserver
            ));
        }
        if self.interface != BOX_INTERFACE {
            return Err(format!(
                "the network module named the interface {:?}, not {BOX_INTERFACE}",
                self.interface
            ));
        }
        let plain_search = !self.search.is_empty()
            && self.search.len() <= 253
            && self
                .search
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !plain_search {
            return Err(format!(
                "the network module gave the search domain {:?}",
                self.search
            ));
        }
        Ok(())
    }

    pub fn resolv_conf(&self) -> String {
        format!("nameserver {}\nsearch {}\n", self.nameserver, self.search)
    }

    /// Commands for `ip -batch`, in order. Only for a config that passed
    /// [`BoxNetConfig::check`].
    pub fn commands(&self) -> String {
        let BoxNetConfig {
            interface,
            address,
            gateway,
            ..
        } = self;
        format!(
            "link set dev lo up\n\
             link set dev {interface} addrgenmode none\n\
             address replace {address}/32 dev {interface}\n\
             link set dev {interface} up\n\
             route replace {gateway}/32 dev {interface} scope link\n\
             route replace default via {gateway} dev {interface}\n"
        )
    }
}

/// Whether something was done, or why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "lowercase", deny_unknown_fields)]
pub enum Outcome {
    Applied,
    Refused { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectResult {
    pub net_id: u32,
    pub result: Outcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "lowercase", deny_unknown_fields)]
pub enum AttachResult {
    Attached { config: BoxNetConfig },
    Refused { reason: String },
}

/// A subnet the module allocated; the core stores the first one (REL-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubnetAssignment {
    pub net_id: u32,
    pub subnet: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxAssignment {
    pub key: NetKey,
    pub address: Ipv4Addr,
    pub connected: bool,
}

/// Something that is not working now, and since when (PLG-4, FAIL-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Problem {
    pub what: String,
    pub since_ms: u64,
    pub reason: String,
    pub suggested_fix: String,
    /// The box it is about, if any; the core shows it only to its owner (L5).
    #[serde(default)]
    pub net_box: Option<u32>,
    /// The project it is about when it is about no one box; the core shows
    /// it only to that project's owner. Neither: the machine, root only (L5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_id: Option<u32>,
}

/// A machine check (forwarding, tools, kernel features).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
    pub suggested_fix: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleStatus {
    #[serde(default)]
    pub subnets: Vec<SubnetAssignment>,
    #[serde(default)]
    pub boxes: Vec<BoxAssignment>,
    #[serde(default)]
    pub problems: Vec<Problem>,
    #[serde(default)]
    pub checks: Vec<Check>,
    /// I6 (c), §6: the newest `Desired` generation whose ways in the reverse
    /// proxy confirmed it serves (a reload of the routes written for it, or
    /// for a later generation, succeeded). Absent: never confirmed, or no
    /// proxy; the core then never gives back an address a proxy route may
    /// have named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_confirmed: Option<u64>,
}

/// An event from a plugin: DESIGN §7.1 without `id`, project and box, which
/// the core fills in from `net_box` or `net_id` (H7: stored in the history of
/// the box record's owner; unknown ids go to `_core`). `source_component` is
/// the plugin's name, set by the core.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginEvent {
    /// Milliseconds since the Unix epoch.
    pub time: u64,
    /// DESIGN §7.1 wire name; must be listed in the manifest.
    pub kind: String,
    #[serde(default)]
    pub net_id: Option<u32>,
    #[serde(default)]
    pub net_box: Option<u32>,
    pub reason: String,
    pub class: Class,
    pub suggested_fix: String,
    #[serde(default)]
    pub requires_human: bool,
}

/// Messages from a plugin to the core.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ToCore {
    /// First message, within [`HELLO_TIMEOUT_MS`].
    Hello {
        manifest: Manifest,
    },
    /// The result of applying `Desired` of this generation, per project (H1).
    Status {
        generation: u64,
        per_project: Vec<ProjectResult>,
        status: ModuleStatus,
    },
    Attached {
        req: u64,
        result: AttachResult,
    },
    /// Idempotent: detaching an unknown key is `Applied` (REL-3).
    Detached {
        req: u64,
        result: Outcome,
    },
    /// Batched, at most once a second or 100 events (§1.3).
    Events {
        seq: u64,
        events: Vec<PluginEvent>,
    },
    Pong {
        seq: u64,
        #[serde(default)]
        problems: Vec<Problem>,
        #[serde(default)]
        checks: Vec<Check>,
        /// Traffic counters for the activity map (NET-8, §7); absent from a
        /// module that does not count.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        activity: Option<Activity>,
    },
}

/// Messages from the core to a plugin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ToPlugin {
    Welcome {
        version: u32,
    },
    Refused {
        reason: String,
    },
    /// The whole state: after `Welcome`, on every change and every 60 s.
    /// Projects are sent oldest first (by `net_id`), so that a limit refuses
    /// the newest.
    Desired {
        generation: u64,
        projects: Vec<NetProject>,
        /// Subnets the module must not give to any project (API request N7,
        /// I6): those of projects the core holds in quarantine. A project's
        /// own subnet arrives in `projects`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reserved_subnets: Vec<Ipv4Addr>,
        /// Ways in from outside (NET-6, I7), checked with
        /// [`validate_ingress`]. Absent: none.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ingress: Vec<NetIngress>,
    },
    /// Carries the box's network namespace as one descriptor.
    Attach {
        req: u64,
        key: NetKey,
    },
    /// Idempotent (REL-3). `Detached{Applied}` means the box's veth, rules,
    /// set entries and DNS name are gone **and the conntrack entries of its
    /// address are deleted in both directions** (I6 b, API request N7): only
    /// then may the core count the address as released.
    Detach {
        req: u64,
        key: NetKey,
        /// The address the core stored for this key (REL-4, API request
        /// N10), so that a module that never heard of the key (it was
        /// released while the module was down, then the module restarted)
        /// can still delete its connection entries. Absent when the core
        /// stored none; an older core never sends it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<Ipv4Addr>,
    },
    EventsAck {
        seq: u64,
    },
    Ping {
        seq: u64,
    },
}

impl ToPlugin {
    /// How many descriptors travel with this message.
    pub fn fds(&self) -> usize {
        match self {
            ToPlugin::Attach { .. } => 1,
            _ => 0,
        }
    }

    /// A message received with `received` descriptors is an error unless that
    /// is exactly the number it carries (§1.3).
    pub fn check_fds(&self, received: usize) -> Result<(), String> {
        fds_match(self.fds(), received)
    }
}

impl ToCore {
    /// Plugins never send descriptors to the core.
    pub fn check_fds(&self, received: usize) -> Result<(), String> {
        fds_match(0, received)
    }
}

fn fds_match(wanted: usize, received: usize) -> Result<(), String> {
    if wanted == received {
        Ok(())
    } else {
        Err(format!(
            "a message that carries {wanted} descriptor(s) came with {received}"
        ))
    }
}

fn unique<'a>(items: impl IntoIterator<Item = &'a str>) -> bool {
    let mut seen = BTreeSet::new();
    items.into_iter().all(|i| seen.insert(i))
}
