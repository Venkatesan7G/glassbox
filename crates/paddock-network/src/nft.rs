//! The policy as nftables rules, in `nft`'s JSON form (NET-4, NET-5, NET-6,
//! ARCH-1).
//!
//! Everything lives in the table `inet glassbox`; no other table is read for
//! rules or changed (SEC-5). The base chains have policy `accept` and drop
//! only what involves a glassbox bridge or subnet, so they cannot affect other
//! traffic of the machine.
//!
//! The whole policy is replaced in one transaction. The table itself and the
//! per-box sets stay, so addresses learnt from DNS and open connections are
//! kept across a change that does not revoke them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::OnceLock;

use serde_json::{json, Value};

use paddock_api::plugin::NetKey;

use crate::model::{Listen, Need, Protocol};
use crate::pool::{box_id, gateway, mac, mac_text, Net};
use crate::{DNS_PORT, TABLE};

/// How long an open outside connection stays allowed without traffic after the
/// address entry from DNS has expired.
const FLOW_SECONDS: u64 = 3600;
/// How long a refused destination stays listed for reporting.
const DENIED_SECONDS: u64 = 600;
const EGRESS_SIZE: u64 = 1024;
const FLOW_SIZE: u64 = 4096;
const DENIED_SIZE: u64 = 64;

/// Connection mark of what root opened from the machine to a box (I9), of what
/// the reverse proxy's user did, and of what the box's owner did: root's are
/// never taken away.
pub const ROOT_MARK: u32 = 0x6762_0001;
pub const PROXY_MARK: u32 = 0x6762_0002;
pub const OWNER_MARK: u32 = 0x6762_0003;
/// `meta skuid` does not match at all for a packet without an owning socket,
/// so "differs from this" (no user has this number) means "has a user".
const NO_UID: u32 = u32::MAX;

/// Outside destinations that are never reachable through an egress rule, even
/// if an allowed name resolves to them (DNS rebinding).
pub const RESERVED: [&str; 9] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// [`RESERVED`] as networks, parsed once.
pub(crate) fn reserved() -> &'static [Net] {
    static PARSED: OnceLock<Vec<Net>> = OnceLock::new();
    PARSED.get_or_init(|| parse_reserved(&RESERVED))
}

/// An entry that cannot be read reserves every address (A3, FAIL-2).
pub(crate) fn parse_reserved(ranges: &[&str]) -> Vec<Net> {
    ranges
        .iter()
        .map(|r| Net::parse(r).unwrap_or(Net::new(Ipv4Addr::UNSPECIFIED, 0)))
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectView {
    pub net_id: u32,
    /// The user the project's boxes belong to (I9).
    pub owner: u32,
    pub bridge: String,
    pub subnet: Net,
    pub boxes: Vec<BoxView>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BoxView {
    pub key: NetKey,
    /// What `needs` lines name (replicas share it).
    pub name: String,
    pub address: Ipv4Addr,
    pub needs: Vec<Need>,
    /// TCP ports the reverse proxy may connect to (I9).
    pub proxy_ports: Vec<u16>,
    /// Ports the box's owner may connect to (I9).
    pub listens: Vec<Listen>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Forward {
    /// Addresses of the machine that are listened on.
    pub listen: Vec<Ipv4Addr>,
    pub host_port: u16,
    pub protocol: Protocol,
    pub bridge: String,
    pub target: Ipv4Addr,
    pub port: u16,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct View {
    pub projects: Vec<ProjectView>,
    pub forwards: Vec<Forward>,
    /// The reverse proxy's user. `None`: it reaches no box (FAIL-2).
    pub proxy_uid: Option<u32>,
}

/// One allowed outside destination of a box.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Destination {
    pub protocol: Protocol,
    pub address: Ipv4Addr,
    pub port: u16,
}

impl Destination {
    fn value(&self) -> Value {
        json!({"concat": [self.protocol.name(), self.address.to_string(), self.port]})
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub destination: Destination,
    pub seconds: u64,
    /// The name that was resolved, kept as the element's comment.
    pub domain: String,
}

pub fn egress_set(key: &NetKey) -> String {
    format!("e_{}", box_id(key))
}

pub fn flow_set(key: &NetKey) -> String {
    format!("f_{}", box_id(key))
}

pub fn denied_set(key: &NetKey) -> String {
    format!("d_{}", box_id(key))
}

fn box_chain(key: &NetKey) -> String {
    format!("box_{}", box_id(key))
}

/// Comment of the rule that counts packets from a bridge with a source outside
/// its project.
pub fn wrong_source_comment(net_id: u32) -> String {
    format!("wrong-source:{net_id}")
}

/// Comment of the rule that counts packets from elsewhere that claim to be from
/// a box.
pub fn forged_comment(net_id: u32) -> String {
    format!("forged:{net_id}")
}

/// Comment of the rule that counts what a box was refused on the way out.
pub fn deny_comment(key: &NetKey) -> String {
    format!("deny:{key}")
}

/// Comment of the rule that counts what a box sent along a `needs` edge (NET-8).
pub fn edge_comment(from: &NetKey, to: &NetKey) -> String {
    format!("edge:{from}>{to}")
}

/// Comment of the rule that counts what the reverse proxy sent to a box.
pub fn proxy_comment(key: &NetKey) -> String {
    format!("proxy:{key}")
}

/// Comment of the rule that counts what was translated to a box (NET-6, NET-8).
pub fn forward_comment(host_port: u16, protocol: Protocol) -> String {
    format!("forward:{host_port}/{}", protocol.name())
}

/// Comment of the rule that counts what a box was refused towards the machine.
pub fn host_comment(key: &NetKey) -> String {
    format!("host:{key}")
}

/// Comment of the rule that counts what a box sends on a connection that is not
/// open here.
pub const MIDSTREAM: &str = "midstream";

/// Comment of the rule that counts what programs of the machine were refused
/// towards a box (I9).
pub fn local_comment(key: &NetKey) -> String {
    format!("local:{key}")
}

/// Comments of the rules that count what else was refused from the machine
/// towards a box network: with a sending user, and without one.
pub const LOCAL_OTHER: &str = "local:other";
pub const LOCAL_UNOWNED: &str = "local:unowned";

/// Comment of the rule that counts what was refused before a box network's name
/// server (I9, L3).
pub fn local_dns_comment(net_id: u32) -> String {
    format!("local-dns:{net_id}")
}

fn meta(key: &str) -> Value {
    json!({"meta": {"key": key}})
}

fn field(protocol: &str, field: &str) -> Value {
    json!({"payload": {"protocol": protocol, "field": field}})
}

fn ct(key: &str) -> Value {
    json!({"ct": {"key": key}})
}

fn compare(op: &str, left: Value, right: Value) -> Value {
    json!({"match": {"op": op, "left": left, "right": right}})
}

fn eq(left: Value, right: Value) -> Value {
    compare("==", left, right)
}

fn ne(left: Value, right: Value) -> Value {
    compare("!=", left, right)
}

fn has(left: Value, right: &str) -> Value {
    compare("in", left, json!(right))
}

fn prefix(net: Net) -> Value {
    json!({"prefix": {"addr": net.base.to_string(), "len": net.len}})
}

fn tcp_or_udp() -> Value {
    eq(meta("l4proto"), json!({"set": ["tcp", "udp"]}))
}

fn accept() -> Value {
    json!({"accept": null})
}

fn drop_() -> Value {
    json!({"drop": null})
}

fn counter() -> Value {
    json!({"counter": null})
}

/// Tell the sender at once instead of letting it wait.
fn refuse() -> Value {
    json!({"reject": {"type": "icmpx", "expr": "admin-prohibited"}})
}

fn goto(chain: &str) -> Value {
    json!({"goto": {"target": chain}})
}

fn jump(chain: &str) -> Value {
    json!({"jump": {"target": chain}})
}

fn bridges() -> Value {
    json!("@bridges")
}

fn established_reply() -> [Value; 3] {
    [
        has(ct("state"), "established"),
        eq(ct("direction"), json!("reply")),
        accept(),
    ]
}

fn related_icmp() -> [Value; 3] {
    [
        has(ct("state"), "related"),
        eq(meta("l4proto"), json!("icmp")),
        accept(),
    ]
}

/// Records the refused destination for the next report.
fn remember_denied(key: &NetKey) -> Value {
    json!({"set": {
        "op": "update",
        "elem": {"elem": {
            "val": {"concat": [field("ip", "daddr"), meta("l4proto"), field("th", "dport")]},
            "timeout": DENIED_SECONDS,
        }},
        "set": format!("@{}", denied_set(key)),
    }})
}

struct Batch {
    commands: Vec<Value>,
}

impl Batch {
    fn push(&mut self, verb: &str, kind: &str, mut body: Value) {
        body["family"] = json!("inet");
        if kind == "table" {
            body["name"] = json!(TABLE);
        } else {
            body["table"] = json!(TABLE);
        }
        self.commands.push(json!({verb: {kind: body}}));
    }

    fn rule(&mut self, chain: &str, expr: impl Into<Vec<Value>>) {
        let expr: Vec<Value> = expr.into();
        self.push("add", "rule", json!({"chain": chain, "expr": expr}));
    }

    fn commented(&mut self, chain: &str, comment: &str, expr: impl Into<Vec<Value>>) {
        let expr: Vec<Value> = expr.into();
        self.push(
            "add",
            "rule",
            json!({"chain": chain, "expr": expr, "comment": comment}),
        );
    }

    fn finish(self) -> Value {
        json!({"nftables": self.commands})
    }
}

/// What is in the table now.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Existing {
    pub chains: BTreeSet<String>,
    pub sets: BTreeSet<String>,
}

/// Changes to the learnt egress addresses that go into the same transaction.
#[derive(Debug, Clone, Default)]
pub struct Refill {
    /// Boxes whose allowed addresses and open connections are forgotten first.
    pub flush: BTreeSet<NetKey>,
    /// Addresses (still) allowed.
    pub entries: BTreeMap<NetKey, Vec<Entry>>,
}

/// One transaction that turns whatever is in the table into the policy.
pub fn compile(view: &View, existing: &Existing, refill: &Refill) -> Value {
    let mut b = Batch {
        commands: Vec::new(),
    };
    b.push("add", "table", json!({}));

    // All chains first, so that rules can refer to any of them.
    let mut chains = BTreeSet::new();
    for (name, kind, hook, prio) in [
        ("raw_pre", "filter", "prerouting", -300),
        ("nat_pre", "nat", "prerouting", -100),
        ("nat_post", "nat", "postrouting", 100),
        ("input", "filter", "input", -10),
        ("forward", "filter", "forward", -10),
        ("output", "filter", "output", -10),
    ] {
        chains.insert(name.to_string());
        b.push(
            "add",
            "chain",
            json!({"name": name, "type": kind, "hook": hook, "prio": prio, "policy": "accept"}),
        );
    }
    let mut regular = vec![
        "box_input".to_string(),
        "from_box".into(),
        "to_box".into(),
        "machine_out".into(),
    ];
    for p in &view.projects {
        regular.extend(p.boxes.iter().map(|x| box_chain(&x.key)));
    }
    for name in regular {
        b.push("add", "chain", json!({"name": name}));
        chains.insert(name);
    }
    // Empty every chain, old ones included, before anything is removed.
    for name in chains.union(&existing.chains) {
        b.push("flush", "chain", json!({"name": name}));
    }

    let mut sets = BTreeSet::new();
    for (name, kind, flags) in [
        ("bridges", "ifname", None),
        ("reserved", "ipv4_addr", Some("interval")),
    ] {
        sets.insert(name.to_string());
        let mut body = json!({"name": name, "type": kind});
        if let Some(flag) = flags {
            body["flags"] = json!([flag]);
        }
        b.push("add", "set", body);
        b.push("flush", "set", json!({"name": name}));
    }
    if !view.projects.is_empty() {
        let names: Vec<&str> = view.projects.iter().map(|p| p.bridge.as_str()).collect();
        b.push("add", "element", json!({"name": "bridges", "elem": names}));
    }
    let reserved: Vec<Value> = reserved().iter().copied().map(prefix).collect();
    b.push(
        "add",
        "element",
        json!({"name": "reserved", "elem": reserved}),
    );

    for x in view.projects.iter().flat_map(|p| &p.boxes) {
        for (name, kind, flags, size) in [
            (
                egress_set(&x.key),
                json!(["inet_proto", "ipv4_addr", "inet_service"]),
                json!(["timeout"]),
                EGRESS_SIZE,
            ),
            (
                flow_set(&x.key),
                json!(["inet_proto", "ipv4_addr", "inet_service", "inet_service"]),
                json!(["timeout", "dynamic"]),
                FLOW_SIZE,
            ),
            (
                denied_set(&x.key),
                json!(["ipv4_addr", "inet_proto", "inet_service"]),
                json!(["timeout", "dynamic"]),
                DENIED_SIZE,
            ),
        ] {
            b.push(
                "add",
                "set",
                json!({"name": name, "type": kind, "flags": flags, "size": size}),
            );
            sets.insert(name);
        }
        if refill.flush.contains(&x.key) {
            b.push("flush", "set", json!({"name": egress_set(&x.key)}));
            b.push("flush", "set", json!({"name": flow_set(&x.key)}));
        }
        if let Some(entries) = refill.entries.get(&x.key) {
            add_entries(&mut b, &x.key, entries);
        }
    }

    base_rules(&mut b, view);
    for p in &view.projects {
        for x in &p.boxes {
            box_rules(&mut b, p, x);
        }
    }
    b.commented("from_box", "deny:unknown", [counter(), drop_()]);
    b.commented("box_input", "host:unknown", [counter(), drop_()]);
    b.commented("to_box", "deny:inbound", [counter(), drop_()]);
    machine_rules(&mut b, view);

    for name in existing.chains.difference(&chains) {
        b.push("delete", "chain", json!({"name": name}));
    }
    for name in existing.sets.difference(&sets) {
        b.push("delete", "set", json!({"name": name}));
    }
    b.finish()
}

fn base_rules(b: &mut Batch, view: &View) {
    // Anti-spoofing and IPv4 only (NET-6).
    b.rule(
        "raw_pre",
        [
            eq(meta("iifname"), bridges()),
            eq(meta("nfproto"), json!("ipv6")),
            drop_(),
        ],
    );
    for p in &view.projects {
        b.commented(
            "raw_pre",
            &wrong_source_comment(p.net_id),
            [
                eq(meta("iifname"), json!(p.bridge)),
                ne(field("ip", "saddr"), prefix(p.subnet)),
                counter(),
                drop_(),
            ],
        );
        // nobody else may claim to be a box of this project
        b.commented(
            "raw_pre",
            &forged_comment(p.net_id),
            [
                ne(meta("iifname"), json!(p.bridge)),
                ne(meta("iifname"), json!("lo")),
                eq(field("ip", "saddr"), prefix(p.subnet)),
                counter(),
                drop_(),
            ],
        );
        // names are answered to boxes only
        b.rule(
            "input",
            [
                ne(meta("iifname"), json!(p.bridge)),
                ne(meta("iifname"), json!("lo")),
                eq(field("ip", "daddr"), prefix(p.subnet)),
                eq(field("udp", "dport"), json!(DNS_PORT)),
                drop_(),
            ],
        );
        b.rule(
            "nat_pre",
            [
                eq(meta("iifname"), json!(p.bridge)),
                eq(field("ip", "daddr"), json!(gateway(p.subnet).to_string())),
                eq(field("udp", "dport"), json!(53)),
                json!({"redirect": {"port": DNS_PORT}}),
            ],
        );
        b.rule(
            "nat_post",
            [
                eq(field("ip", "saddr"), prefix(p.subnet)),
                ne(meta("oifname"), bridges()),
                ne(meta("oifname"), json!("lo")),
                json!({"masquerade": null}),
            ],
        );
    }
    // What a box sends is marked before it is routed: without the mark the
    // routing backstop drops it (design §5, `routing`).
    b.rule(
        "raw_pre",
        [
            eq(meta("iifname"), bridges()),
            json!({"mangle": {"key": meta("mark"),
                              "value": {"|": [meta("mark"), crate::routing::MARK]}}}),
        ],
    );
    b.rule("input", [eq(meta("iifname"), bridges()), jump("box_input")]);
    // The first rule that matters to a packet from a box: nothing from a bridge
    // leaves `from_box` without being accepted or dropped.
    b.rule(
        "forward",
        [eq(meta("iifname"), bridges()), jump("from_box")],
    );
    b.rule("forward", [eq(meta("oifname"), bridges()), jump("to_box")]);
    // The machine must not tell a box to bypass it.
    b.rule(
        "output",
        [
            eq(meta("oifname"), bridges()),
            eq(field("icmp", "type"), json!("redirect")),
            drop_(),
        ],
    );

    b.rule("from_box", [has(ct("state"), "invalid"), drop_()]);
    // A TCP connection of a box starts only with its first packet. Without
    // this, a connection whose entry was deleted (T25) is taken for a new one
    // and goes on along an edge declared the other way round.
    let flags = json!({"&": [field("tcp", "flags"), ["fin", "syn", "rst", "ack"]]});
    b.commented(
        "from_box",
        MIDSTREAM,
        [
            has(ct("state"), "new"),
            compare("!=", flags, json!("syn")),
            counter(),
            refuse(),
        ],
    );
    b.rule("box_input", [has(ct("state"), "invalid"), drop_()]);
    b.rule("box_input", established_reply());
    b.rule("box_input", related_icmp());
    b.rule("to_box", established_reply());
    b.rule("to_box", related_icmp());

    // Ingress without the reverse proxy (NET-6).
    for f in &view.forwards {
        if f.listen.is_empty() {
            continue;
        }
        let listen: Vec<String> = f.listen.iter().map(Ipv4Addr::to_string).collect();
        b.commented(
            "nat_pre",
            &forward_comment(f.host_port, f.protocol),
            [
                ne(meta("iifname"), bridges()),
                ne(meta("iifname"), json!("lo")),
                eq(field("ip", "daddr"), json!({ "set": listen })),
                eq(field(f.protocol.name(), "dport"), json!(f.host_port)),
                counter(),
                json!({"dnat": {"family": "ip", "addr": f.target.to_string(), "port": f.port}}),
            ],
        );
        b.rule(
            "to_box",
            [
                eq(meta("oifname"), json!(f.bridge)),
                eq(field("ip", "daddr"), json!(f.target.to_string())),
                eq(field(f.protocol.name(), "dport"), json!(f.port)),
                has(ct("status"), "dnat"),
                eq(ct("direction"), json!("original")),
                accept(),
            ],
        );
    }
}

fn box_rules(b: &mut Batch, p: &ProjectView, x: &BoxView) {
    let chain = box_chain(&x.key);
    let identity = [
        eq(meta("iifname"), json!(p.bridge)),
        eq(field("ip", "saddr"), json!(x.address.to_string())),
        eq(field("ether", "saddr"), json!(mac_text(mac(x.address)))),
    ];
    let mut dispatch = identity.to_vec();
    dispatch.push(goto(&chain));
    b.rule("from_box", dispatch);

    b.rule(&chain, established_reply());
    b.rule(&chain, related_icmp());
    // needs: edges (NET-4). An edge to a name covers every replica.
    for need in &x.needs {
        // only boxes of this network project are ever targets (I3)
        for target in p.boxes.iter().filter(|t| t.name == need.box_name) {
            if target.address == x.address {
                continue;
            }
            let mut rule = vec![
                eq(meta("oifname"), json!(p.bridge)),
                eq(field("ip", "daddr"), json!(target.address.to_string())),
                tcp_or_udp(),
            ];
            if !need.ports.is_empty() {
                rule.push(eq(field("th", "dport"), json!({"set": need.ports})));
            }
            rule.push(counter());
            rule.push(accept());
            b.commented(&chain, &edge_comment(&x.key, &target.key), rule);
        }
    }
    // Egress (NET-5): only to destinations learnt from DNS.
    let outside = [
        ne(meta("oifname"), bridges()),
        ne(field("ip", "daddr"), json!("@reserved")),
        tcp_or_udp(),
    ];
    let three = json!({"concat": [meta("l4proto"), field("ip", "daddr"), field("th", "dport")]});
    let four = json!({"concat": [
        meta("l4proto"), field("ip", "daddr"), field("th", "dport"), field("th", "sport")
    ]});
    let keep = json!({"set": {
        "op": "update",
        "elem": {"elem": {"val": four, "timeout": FLOW_SECONDS}},
        "set": format!("@{}", flow_set(&x.key)),
    }});
    let mut new = outside.to_vec();
    new.extend([
        eq(three, json!(format!("@{}", egress_set(&x.key)))),
        keep.clone(),
        accept(),
    ]);
    b.rule(&chain, new);
    let mut open = outside.to_vec();
    open.extend([
        has(ct("state"), "established"),
        eq(four, json!(format!("@{}", flow_set(&x.key)))),
        keep,
        accept(),
    ]);
    b.rule(&chain, open);
    // Everything else: remember, count, refuse (default deny, TRN-1).
    b.rule(&chain, [tcp_or_udp(), remember_denied(&x.key)]);
    b.commented(&chain, &deny_comment(&x.key), [counter(), refuse()]);

    // Towards the machine itself: names only.
    let mut names = identity.to_vec();
    names.extend([
        eq(field("ip", "daddr"), json!(gateway(p.subnet).to_string())),
        eq(field("udp", "dport"), json!(DNS_PORT)),
        accept(),
    ]);
    b.rule("box_input", names);
    let mut remember = identity.to_vec();
    remember.extend([tcp_or_udp(), remember_denied(&x.key)]);
    b.rule("box_input", remember);
    let mut refused = identity.to_vec();
    refused.extend([counter(), refuse()]);
    b.commented("box_input", &host_comment(&x.key), refused);
}

/// What the machine itself sends to boxes and to their name servers (I9, OD-C):
/// judged packet by packet by the sending user, with no accept of established
/// connections for a user (L2).
fn machine_rules(b: &mut Batch, view: &View) {
    let with_user = || ne(meta("skuid"), json!(NO_UID));
    let mark = |value: u32| json!({"mangle": {"key": ct("mark"), "value": value}});
    // names are for boxes: of the machine only root may send there (L3)
    for p in &view.projects {
        b.commented(
            "output",
            &local_dns_comment(p.net_id),
            [
                eq(field("ip", "daddr"), json!(gateway(p.subnet).to_string())),
                tcp_or_udp(),
                eq(field("th", "dport"), json!({"set": [53, DNS_PORT]})),
                ne(meta("skuid"), json!(0)),
                counter(),
                drop_(),
            ],
        );
    }
    b.rule(
        "output",
        [eq(meta("oifname"), bridges()), jump("machine_out")],
    );
    // the name server's answers to boxes, and nothing else of its kind
    b.rule(
        "machine_out",
        [
            eq(field("udp", "sport"), json!(DNS_PORT)),
            has(ct("state"), "established"),
            eq(ct("direction"), json!("reply")),
            accept(),
        ],
    );
    // such as "you were refused", sent by the kernel
    b.rule("machine_out", related_icmp());
    b.rule(
        "machine_out",
        [eq(meta("skuid"), json!(0)), mark(ROOT_MARK), accept()],
    );
    // To no box: IPv6, which boxes do not have, and multicast, which the
    // kernel and discovery services send on every interface. Dropped without
    // an event, else every new bridge reports itself.
    b.rule("machine_out", [eq(meta("nfproto"), json!("ipv6")), drop_()]);
    b.rule(
        "machine_out",
        [
            eq(
                field("ip", "daddr"),
                prefix(Net::new(Ipv4Addr::new(224, 0, 0, 0), 4)),
            ),
            drop_(),
        ],
    );
    for (owner, x) in view
        .projects
        .iter()
        .flat_map(|p| p.boxes.iter().map(move |x| (p.owner, x)))
    {
        let to_box = eq(field("ip", "daddr"), json!(x.address.to_string()));
        if let (Some(uid), false) = (view.proxy_uid, x.proxy_ports.is_empty()) {
            b.commented(
                "machine_out",
                &proxy_comment(&x.key),
                [
                    to_box.clone(),
                    eq(meta("skuid"), json!(uid)),
                    eq(field("tcp", "dport"), json!({"set": x.proxy_ports})),
                    counter(),
                    mark(PROXY_MARK),
                    accept(),
                ],
            );
        }
        // the owner, to the ports the box lists, each with its protocol
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let ports: Vec<u16> = x
                .listens
                .iter()
                .filter(|l| l.protocol == protocol)
                .map(|l| l.port)
                .collect();
            if ports.is_empty() {
                continue;
            }
            b.rule(
                "machine_out",
                [
                    to_box.clone(),
                    eq(meta("skuid"), json!(owner)),
                    eq(field(protocol.name(), "dport"), json!({"set": ports})),
                    mark(OWNER_MARK),
                    accept(),
                ],
            );
        }
        b.commented(
            "machine_out",
            &local_comment(&x.key),
            [to_box, with_user(), counter(), drop_()],
        );
    }
    b.commented(
        "machine_out",
        LOCAL_OTHER,
        [with_user(), counter(), drop_()],
    );
    // What is left has no user: the kernel finishing a connection whose program
    // has closed it. Only a connection that a user above was allowed to make
    // carries a mark, and a deleted one is not "established" again.
    b.rule(
        "machine_out",
        [
            eq(meta("l4proto"), json!("tcp")),
            eq(
                ct("mark"),
                json!({"set": [ROOT_MARK, PROXY_MARK, OWNER_MARK]}),
            ),
            has(ct("state"), "established"),
            eq(ct("direction"), json!("original")),
            accept(),
        ],
    );
    b.commented("machine_out", LOCAL_UNOWNED, [counter(), drop_()]);
}

fn add_entries(b: &mut Batch, key: &NetKey, entries: &[Entry]) {
    let name = egress_set(key);
    let full: Vec<Value> = entries
        .iter()
        .map(|e| {
            json!({"elem": {
                "val": e.destination.value(),
                "timeout": e.seconds.max(1),
                "comment": e.domain,
            }})
        })
        .collect();
    if full.is_empty() {
        return;
    }
    let plain: Vec<Value> = entries.iter().map(|e| e.destination.value()).collect();
    // `add` does not renew the timeout of an element that is already there, so:
    // make sure it exists, remove it, add it again, all in one transaction.
    b.push("add", "element", json!({"name": name, "elem": full}));
    b.push("delete", "element", json!({"name": name, "elem": plain}));
    b.push("add", "element", json!({"name": name, "elem": full}));
}

/// The transaction that adds or renews allowed destinations of one box.
pub fn allow(key: &NetKey, entries: &[Entry]) -> Value {
    let mut b = Batch {
        commands: Vec::new(),
    };
    add_entries(&mut b, key, entries);
    b.finish()
}

/// The transaction that removes the table.
pub fn remove_table() -> Value {
    let mut b = Batch {
        commands: Vec::new(),
    };
    // "add" first makes removing a missing table succeed (REL-3).
    b.push("add", "table", json!({}));
    b.push("delete", "table", json!({}));
    b.finish()
}

fn objects<'a>(listing: &'a Value, kind: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
    listing["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(move |o| o.get(kind))
}

/// Chain and set names in a listing of the table.
pub fn existing(listing: &Value) -> Existing {
    let names = |kind: &'static str| {
        objects(listing, kind)
            .filter_map(|o| o["name"].as_str())
            .map(str::to_string)
            .collect()
    };
    Existing {
        chains: names("chain"),
        sets: names("set"),
    }
}

fn strip(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("handle");
            if let Some(Value::Object(c)) = map.get_mut("counter") {
                c.remove("packets");
                c.remove("bytes");
            }
            map.values_mut().for_each(strip);
        }
        Value::Array(list) => list.iter_mut().for_each(strip),
        _ => {}
    }
}

/// A listing with everything removed that changes while the policy does not, to
/// notice that somebody else changed the table (REL-2).
pub fn fingerprint(listing: &Value) -> Value {
    let mut objects: Vec<Value> = listing["nftables"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|o| o.get("metainfo").is_none())
        .collect();
    for o in &mut objects {
        if let Some(set) = o.get_mut("set").and_then(Value::as_object_mut) {
            let changes = set
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| ["e_", "f_", "d_"].iter().any(|p| n.starts_with(p)));
            if changes {
                set.remove("elem");
            }
        }
        strip(o);
    }
    Value::Array(objects)
}

/// Packet counts of the commented rules.
pub fn counters(listing: &Value) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for rule in objects(listing, "rule") {
        let Some(comment) = rule["comment"].as_str() else {
            continue;
        };
        let packets = rule["expr"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|e| e["counter"]["packets"].as_u64());
        if let Some(packets) = packets {
            out.insert(comment.to_string(), packets);
        }
    }
    out
}

/// Packets and bytes of the commented rules (NET-8).
pub fn usage(listing: &Value) -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    for rule in objects(listing, "rule") {
        let Some(comment) = rule["comment"].as_str() else {
            continue;
        };
        let counter = rule["expr"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|e| e.get("counter"));
        if let Some(c) = counter {
            out.insert(
                comment.to_string(),
                (
                    c["packets"].as_u64().unwrap_or(0),
                    c["bytes"].as_u64().unwrap_or(0),
                ),
            );
        }
    }
    out
}

fn elements<'a>(listing: &'a Value, set: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
    objects(listing, "set")
        .filter(move |s| s["name"] == set)
        .flat_map(|s| s["elem"].as_array().into_iter().flatten())
}

fn protocol(value: &Value) -> Option<Protocol> {
    match value.as_str() {
        Some("tcp") => Some(Protocol::Tcp),
        Some("udp") => Some(Protocol::Udp),
        _ => None,
    }
}

fn port(value: &Value) -> Option<u16> {
    value.as_u64().and_then(|p| u16::try_from(p).ok())
}

/// The allowed destinations of a box that are in the kernel.
pub fn allowed(listing: &Value, key: &NetKey) -> Vec<Entry> {
    elements(listing, &egress_set(key))
        .filter_map(|e| {
            let e = &e["elem"];
            let parts = e["val"]["concat"].as_array()?;
            Some(Entry {
                destination: Destination {
                    protocol: protocol(parts.first()?)?,
                    address: parts.get(1)?.as_str()?.parse().ok()?,
                    port: port(parts.get(2)?)?,
                },
                seconds: e["expires"].as_u64()?,
                domain: e["comment"].as_str()?.to_string(),
            })
        })
        .collect()
}

/// Destinations that were refused: address, protocol, port.
pub fn denied(listing: &Value, key: &NetKey) -> Vec<(Ipv4Addr, Protocol, u16)> {
    elements(listing, &denied_set(key))
        .filter_map(|e| {
            // with or without the wrapper that carries the timeout
            let val = e.get("elem").map_or(e, |e| &e["val"]);
            let parts = val["concat"].as_array()?;
            Some((
                parts.first()?.as_str()?.parse().ok()?,
                protocol(parts.get(1)?)?,
                port(parts.get(2)?)?,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> NetKey {
        NetKey {
            net_id: 1,
            net_box: match name {
                "web" => 1,
                "db" => 2,
                _ => 3,
            },
            instance: 0,
        }
    }

    fn view() -> View {
        View {
            projects: vec![ProjectView {
                net_id: 1,
                owner: 1000,
                bridge: "gbp00000001".into(),
                subnet: Net::parse("10.213.7.0/24").unwrap(),
                boxes: vec![
                    BoxView {
                        key: key("web"),
                        name: "web".into(),
                        address: "10.213.7.2".parse().unwrap(),
                        needs: vec![
                            Need {
                                box_name: "db".into(),
                                ports: vec![5432],
                            },
                            Need {
                                box_name: "ghost".into(),
                                ports: vec![],
                            },
                        ],
                        proxy_ports: vec![8080],
                        listens: vec![],
                    },
                    BoxView {
                        key: key("db"),
                        name: "db".into(),
                        address: "10.213.7.3".parse().unwrap(),
                        needs: vec![],
                        proxy_ports: vec![],
                        listens: vec![Listen {
                            port: 5353,
                            protocol: Protocol::Udp,
                        }],
                    },
                ],
            }],
            forwards: vec![],
            proxy_uid: None,
        }
    }

    fn rules<'a>(t: &'a Value, chain: &str) -> Vec<&'a Value> {
        t["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["add"]["rule"]["chain"] == chain)
            .map(|c| &c["add"]["rule"]["expr"])
            .collect()
    }

    #[test]
    fn only_glassboxs_table_is_named_and_base_chains_accept() {
        let t = compile(&view(), &Existing::default(), &Refill::default());
        for command in t["nftables"].as_array().unwrap() {
            let (_, body) = command.as_object().unwrap().iter().next().unwrap();
            let (kind, body) = body.as_object().unwrap().iter().next().unwrap();
            assert_eq!(body["family"], "inet");
            let table = if kind == "table" { "name" } else { "table" };
            assert_eq!(body[table], "glassbox", "{command}");
            if body.get("hook").is_some() {
                assert_eq!(body["policy"], "accept", "{command}");
            }
        }
        assert!(!t.to_string().contains("flush\":{\"ruleset"));
    }

    #[test]
    fn declared_edges_are_the_only_way_between_boxes() {
        let t = compile(&view(), &Existing::default(), &Refill::default());
        let web = rules(&t, &box_chain(&key("web")));
        let edges: Vec<_> = web
            .iter()
            .filter(|r| r.to_string().contains("10.213.7.3"))
            .collect();
        assert_eq!(edges.len(), 1, "one rule for db, none for the unknown box");
        assert!(edges[0].to_string().contains("5432"));
        let db = rules(&t, &box_chain(&key("db")));
        assert!(!db.iter().any(|r| r.to_string().contains("10.213.7.2")));
        for chain in [box_chain(&key("web")), box_chain(&key("db"))] {
            let all = rules(&t, &chain);
            let last = all.last().unwrap().to_string();
            assert!(last.contains("reject"), "default deny: {last}");
        }
        for chain in ["from_box", "box_input", "to_box"] {
            let all = rules(&t, chain);
            assert!(all.last().unwrap().to_string().contains("drop"), "{chain}");
        }
    }

    #[test]
    fn stale_chains_and_sets_are_removed_after_flushing() {
        let existing = Existing {
            chains: ["forward".to_string(), "box_old".into()].into(),
            sets: ["e_old".to_string(), "bridges".into()].into(),
        };
        let t = compile(&view(), &existing, &Refill::default());
        let text: Vec<String> = t["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .map(Value::to_string)
            .collect();
        let at = |verb: &str, name: &str| {
            text.iter()
                .position(|c| c.starts_with(&format!("{{\"{verb}\"")) && c.contains(name))
        };
        assert!(at("flush", "\"box_old\"").unwrap() < at("delete", "\"box_old\"").unwrap());
        assert!(at("delete", "\"e_old\"").is_some());
        assert!(at("delete", "\"forward\"").is_none());
        assert!(at("delete", "\"bridges\"").is_none());
    }

    /// I9, L2, L3: from the machine, only root and the configured proxy user,
    /// judged per packet; nothing else with a user passes.
    #[test]
    fn from_the_machine_only_root_and_the_proxy_user() {
        let mut v = view();
        let text = |v: &View| {
            let t = compile(v, &Existing::default(), &Refill::default());
            rules(&t, "machine_out")
                .iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>()
        };
        // no proxy user: its ports open nothing (fail closed)
        let none = text(&v);
        assert!(!none.iter().any(|r| r.contains("8080")), "{none:?}");
        v.proxy_uid = Some(33);
        let with = text(&v);
        let proxy: Vec<_> = with.iter().filter(|r| r.contains("8080")).collect();
        assert_eq!(proxy.len(), 1);
        assert!(proxy[0].contains("skuid") && proxy[0].contains("10.213.7.2"));
        // an "established" accept without a user check: only the name server's
        // answers and the marked, ownerless end of an allowed connection
        for r in with.iter().filter(|r| r.contains("established")) {
            assert!(r.contains("5353") || r.contains("mark"), "{r}");
        }
        // root first, and the last word is a drop
        let at = |what: &str| with.iter().position(|r| r.contains(what)).unwrap();
        assert!(at(&ROOT_MARK.to_string()) < at("10.213.7.2"));
        assert!(with.last().unwrap().contains("drop"));
        let t = compile(&v, &Existing::default(), &Refill::default());
        let dns: Vec<_> = rules(&t, "output")
            .iter()
            .map(|r| r.to_string())
            .filter(|r| r.contains("10.213.7.1"))
            .collect();
        assert_eq!(dns.len(), 1);
        assert!(dns[0].contains("5353") && dns[0].contains("drop") && dns[0].contains("skuid"));
    }

    /// I9, T19: the owner's accept names the user, the box, the protocol and
    /// the listed ports; its closed connections end like the others'.
    #[test]
    fn the_owner_reaches_only_listed_ports() {
        let t = compile(&view(), &Existing::default(), &Refill::default());
        let all: Vec<String> = rules(&t, "machine_out")
            .iter()
            .map(|r| r.to_string())
            .collect();
        let owner: Vec<_> = all.iter().filter(|r| r.contains("1000")).collect();
        assert_eq!(owner.len(), 1, "{all:?}");
        let mark = OWNER_MARK.to_string();
        for part in ["skuid", "10.213.7.3", "udp", "5353", &mark] {
            assert!(owner[0].contains(part), "{part}: {}", owner[0]);
        }
        assert!(!owner[0].contains("\"tcp\""));
        let ownerless = all
            .iter()
            .find(|r| r.contains("established") && r.contains("original"))
            .unwrap();
        assert!(ownerless.contains(&mark), "{ownerless}");
    }

    #[test]
    fn listing_helpers() {
        let listing = json!({"nftables": [
            {"metainfo": {"version": "1"}},
            {"chain": {"name": "input", "handle": 3}},
            {"set": {"name": egress_set(&key("web")), "handle": 4, "elem": [
                {"elem": {"val": {"concat": ["tcp", "1.2.3.4", 443]},
                          "timeout": 65, "expires": 60, "comment": "a.com"}}]}},
            {"set": {"name": denied_set(&key("web")), "elem": [
                {"elem": {"val": {"concat": ["10.0.0.1", "udp", 9]}, "timeout": 600}}]}},
            {"rule": {"comment": "deny:1/1.0", "handle": 9,
                      "expr": [{"counter": {"packets": 7, "bytes": 1}}, {"reject": null}]}},
        ]});
        assert_eq!(deny_comment(&key("web")), "deny:1/1.0");
        assert_eq!(counters(&listing)["deny:1/1.0"], 7);
        assert_eq!(allowed(&listing, &key("web"))[0].seconds, 60);
        assert_eq!(denied(&listing, &key("web"))[0].2, 9);
        let mut later = listing.clone();
        later["nftables"][4]["rule"]["expr"][0]["counter"]["packets"] = json!(99);
        later["nftables"][2]["set"]["elem"] = json!([]);
        assert_eq!(fingerprint(&listing), fingerprint(&later));
        later["nftables"][4]["rule"]["expr"][1] = json!({"accept": null});
        assert_ne!(fingerprint(&listing), fingerprint(&later));
    }
}
