//! The engine against an imitation of `ip`, `tc`, `bridge` and `nft`, to test
//! ordering and fail-closed behaviour without privileges. The real tools are
//! exercised by `tests/e2e/test_20_network_isolation.sh` and `test_4*.sh`.

use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::os::fd::AsFd;

use paddock_api::plugin::{NetKey, NetProject, Outcome, ProjectResult};

use super::*;
use crate::model::Listen;
use crate::testing::{parse, projects};

#[derive(Default)]
struct Kernel {
    links: BTreeMap<String, Value>,
    filters: BTreeMap<String, Value>,
    clsact: BTreeSet<String>,
    table: Option<Value>,
    log: Vec<String>,
    /// What was fed to `nft`.
    inputs: Vec<String>,
    /// A command containing this text fails.
    failing: Vec<String>,
    /// An interface that goes just before the first command containing the
    /// first text runs.
    vanishing: Option<(String, String)>,
    /// What `/proc/net/tcp` says.
    tcp: String,
    /// What `conntrack -L` lists.
    conntrack: String,
    /// The table goes right after the next time the tables are listed.
    removed_after_listing: bool,
    /// Routing rules, as `ip -j rule show` lists them, and routes of tables.
    ip_rules: Vec<Value>,
    routes: Vec<Value>,
    /// `rp_filter` by interface (or `all`, `default`); 0 where not named.
    rp_filter: BTreeMap<String, String>,
    /// The next command containing this text fails, once.
    failing_once: Vec<String>,
    /// How long a failing command takes.
    failure_takes: std::time::Duration,
    /// Making a dummy interface makes `dummy0` too, as loading the module can.
    dummy_module_adds: bool,
}

#[derive(Default)]
struct Fake(Mutex<Kernel>);

impl Fake {
    fn kernel(&self) -> MutexGuard<'_, Kernel> {
        self.0.lock().unwrap()
    }

    fn fail(&self, text: &str) {
        self.kernel().failing.push(text.to_string());
    }

    fn heal(&self) {
        self.kernel().failing.clear();
    }

    fn veths_up(&self) -> usize {
        self.kernel()
            .links
            .iter()
            .filter(|(n, l)| n.starts_with("gbv") && is_up(l))
            .count()
    }

    fn position(&self, text: &str) -> Option<usize> {
        self.kernel().log.iter().position(|c| c.contains(text))
    }
}

/// A listing made from the `add` commands of a transaction.
fn listing_of(transaction: &Value) -> Value {
    let mut out = Vec::new();
    for command in transaction["nftables"].as_array().unwrap() {
        if let Some(add) = command.get("add") {
            if add.get("element").is_none() {
                out.push(add.clone());
            }
        }
    }
    json!({ "nftables": out })
}

impl System for Fake {
    fn run(
        &self,
        tool: Tool,
        args: &[&str],
        input: Option<&str>,
        _pass: Option<BorrowedFd<'_>>,
    ) -> Result<String, ToolError> {
        let command = format!("{} {}", tool.program(), args.join(" "));
        let mut k = self.kernel();
        k.log.push(command.clone());
        let error = |message: &str| ToolError {
            command: command.clone(),
            message: message.to_string(),
        };
        let full = format!("{command} {}", input.unwrap_or(""));
        if k.failing.iter().any(|f| full.contains(f)) {
            std::thread::sleep(k.failure_takes);
            return Err(error("made to fail"));
        }
        if let Some(i) = k.failing_once.iter().position(|f| full.contains(f)) {
            k.failing_once.remove(i);
            std::thread::sleep(k.failure_takes);
            return Err(error("made to fail"));
        }
        if k.vanishing
            .as_ref()
            .is_some_and(|(at, _)| command.contains(at))
        {
            if let Some((_, name)) = k.vanishing.take() {
                k.links.remove(&name);
                k.filters.remove(&name);
                k.clsact.remove(&name);
            }
        }
        let ok = |v: Value| Ok(v.to_string());
        let set = |k: &mut Kernel, name: &str, f: &dyn Fn(&mut Value)| {
            k.links
                .get_mut(name)
                .map(f)
                .ok_or_else(|| error("no such device"))
        };
        match (tool, args) {
            (Tool::Ip, ["-d", "-j", "link", "show"]) => {
                ok(Value::Array(k.links.values().cloned().collect()))
            }
            // a missing interface has no queues or filters to show
            (Tool::Tc, [.., "show", "dev", name] | [.., "show", "dev", name, "ingress"])
                if name.starts_with("gbv") && !k.links.contains_key(*name) =>
            {
                Err(error("Cannot find device"))
            }
            (Tool::Ip, ["-j", "-4", "address", "show", "dev", name]) => {
                ok(json!([k.links.get(*name).cloned().unwrap_or_default()]))
            }
            (Tool::Ip, ["-j", "-4", "rule", "show"]) => ok(Value::Array(k.ip_rules.clone())),
            (Tool::Ip, ["-j", "-4", "route", "show", "table", "all"]) => {
                ok(Value::Array(k.routes.clone()))
            }
            (Tool::Ip, ["-4", "rule", "add", "priority", priority, "from", from, rest @ ..]) => {
                let (src, len) = from.split_once('/').unwrap();
                let mut rule = json!({"priority": priority.parse::<u32>().unwrap(),
                    "src": src, "srclen": len.parse::<u8>().unwrap()});
                for pair in rest.chunks(2) {
                    match pair {
                        ["lookup", table] => rule["table"] = json!(table),
                        ["fwmark", mark] => {
                            let (value, mask) = mark.split_once('/').unwrap();
                            rule["fwmark"] = json!(value);
                            rule["fwmask"] = json!(mask);
                        }
                        [key, value] => rule[*key] = json!(value),
                        _ => {}
                    }
                }
                k.ip_rules.push(rule);
                Ok(String::new())
            }
            (Tool::Ip, ["-4", "rule", "delete", "priority", priority, ..]) => {
                let priority: u32 = priority.parse().unwrap();
                k.ip_rules.retain(|r| r["priority"] != priority);
                Ok(String::new())
            }
            (Tool::Ip, ["-4", "route", "replace", "default", "dev", dev, "table", table]) => {
                k.routes
                    .retain(|r| !(r["dst"] == "default" && r["table"] == *table));
                k.routes
                    .push(json!({"dst": "default", "dev": dev, "table": table}));
                Ok(String::new())
            }
            (Tool::Ip, ["link", "add", "name", name, "type", "dummy"]) => {
                if k.dummy_module_adds {
                    k.links.insert(
                        "dummy0".into(),
                        json!({"ifname": "dummy0", "flags": ["NOARP"],
                               "linkinfo": {"info_kind": "dummy"}}),
                    );
                }
                k.links.insert(
                    name.to_string(),
                    json!({"ifname": name, "flags": ["NOARP"],
                           "linkinfo": {"info_kind": "dummy"}}),
                );
                Ok(String::new())
            }
            (Tool::Ip, ["-j", ..]) => ok(json!([])),
            (Tool::Ip, ["link", "add", "name", name, "address", _, "type", "bridge"]) => {
                k.links.insert(
                    name.to_string(),
                    json!({"ifname": name, "flags": [], "linkinfo": {"info_kind": "bridge"}}),
                );
                Ok(String::new())
            }
            (Tool::Ip, ["link", "add", name, "type", "veth", ..]) => {
                k.links.insert(
                    name.to_string(),
                    json!({"ifname": name, "flags": [], "linkinfo": {
                        "info_kind": "veth",
                        "info_slave_data": {"isolated": false, "learning": true, "flood": true}}}),
                );
                Ok(String::new())
            }
            (Tool::Ip, ["link", "delete", "dev", name]) => {
                k.filters.remove(*name);
                k.clsact.remove(*name);
                // the routes through it go with it
                k.routes.retain(|r| r["dev"] != *name);
                k.links
                    .remove(*name)
                    .map(|_| String::new())
                    .ok_or_else(|| error("no such device"))
            }
            (Tool::Ip, ["link", "set", "dev", name, rest @ ..]) => {
                if rest == ["down"] {
                    k.routes.retain(|r| r["dev"] != *name);
                }
                set(&mut k, name, &|l| match rest {
                    ["up"] if l["linkinfo"]["info_kind"] == "dummy" => {
                        l["flags"] = json!(["UP", "NOARP"])
                    }
                    ["up"] => l["flags"] = json!(["UP"]),
                    ["down"] if l["linkinfo"]["info_kind"] == "dummy" => {
                        l["flags"] = json!(["NOARP"])
                    }
                    ["down"] => l["flags"] = json!([]),
                    ["alias", a] => l["ifalias"] = json!(a),
                    ["master", m] => l["master"] = json!(m),
                    ["nomaster"] => l["master"] = Value::Null,
                    ["type", "bridge_slave", ..] => {
                        l["linkinfo"]["info_slave_data"] =
                            json!({"isolated": true, "learning": false, "flood": false})
                    }
                    _ => {}
                })?;
                Ok(String::new())
            }
            (Tool::Ip, ["address", "replace", address, "dev", name]) => {
                let local = address.trim_end_matches("/24");
                set(&mut k, name, &|l| {
                    l["addr_info"] = json!([{"local": local, "prefixlen": 24}])
                })?;
                Ok(String::new())
            }
            (Tool::Tc, ["-j", "qdisc", "show", "dev", name]) => ok(if k.clsact.contains(*name) {
                json!([{"kind": "clsact"}])
            } else {
                json!([])
            }),
            (Tool::Tc, ["-s", "-j", "qdisc", "show", "dev", _]) => {
                ok(json!([{"kind": "clsact", "drops": 0}]))
            }
            (Tool::Tc, ["qdisc", "add", "dev", name, "clsact"]) => {
                k.clsact.insert(name.to_string());
                Ok(String::new())
            }
            (Tool::Tc, ["-j", "filter", "show", "dev", name, "ingress"]) => {
                ok(k.filters.get(*name).cloned().unwrap_or(json!([])))
            }
            (Tool::Tc, ["filter", "delete", "dev", name, "ingress"]) => {
                k.filters.remove(*name);
                Ok(String::new())
            }
            (Tool::Tc, ["filter", "add", "dev", name, .., code]) => {
                let insns: Vec<Value> = code
                    .split(',')
                    .skip(1)
                    .map(|i| {
                        let n: Vec<u64> = i.split(' ').map(|v| v.parse().unwrap()).collect();
                        json!({"code": n[0], "jt": n[1], "jf": n[2], "k": n[3]})
                    })
                    .collect();
                k.filters.insert(
                    name.to_string(),
                    json!([{"kind": "bpf", "protocol": "all", "options":
                        {"direct-action": true, "bytecode": {"insns": insns}}}]),
                );
                Ok(String::new())
            }
            (Tool::Nft, ["-j", "list", "tables"]) => {
                let tables = match k.table {
                    Some(_) => {
                        json!({"nftables": [{"table": {"family": "inet", "name": "glassbox"}}]})
                    }
                    None => json!({"nftables": []}),
                };
                if std::mem::take(&mut k.removed_after_listing) {
                    k.table = None;
                }
                ok(tables)
            }
            (Tool::Nft, ["-j", "list", "chains"])
            | (Tool::Nft, ["-j", "-t", "list", "ruleset"]) => ok(json!({"nftables": []})),
            (Tool::Nft, ["-j", "list", "table", ..]) => {
                k.table.clone().map_or_else(|| Err(error("none")), ok)
            }
            (Tool::Nft, ["-j", "-f", "-"]) => {
                k.inputs.push(input.unwrap().to_string());
                let t: Value = serde_json::from_str(input.unwrap()).unwrap();
                let commands = t["nftables"].as_array().unwrap();
                if commands.iter().any(|c| c["delete"].get("table").is_some()) {
                    k.table = None;
                } else if commands.iter().any(|c| c["add"].get("chain").is_some()) {
                    k.table = Some(listing_of(&t));
                }
                Ok(String::new())
            }
            // `-force`: the other lines are done when one fails
            (Tool::Ip, ["-force", "-batch", "-"]) => {
                let mut missing = false;
                for line in input.unwrap().lines() {
                    let name = line.split_whitespace().nth(3).unwrap();
                    match k.links.get_mut(name) {
                        Some(l) => l["flags"] = json!([]),
                        None => missing = true,
                    }
                }
                if missing {
                    Err(error("Cannot find device"))
                } else {
                    Ok(String::new())
                }
            }
            (Tool::Conntrack, ["-L", ..]) => Ok(k.conntrack.clone()),
            _ => Ok(String::new()),
        }
    }

    fn read(&self, path: &str) -> io::Result<String> {
        match path {
            "/proc/sys/net/ipv4/ip_forward" => Ok("0\n".into()),
            "/proc/net/tcp" => Ok(self.kernel().tcp.clone()),
            _ => {
                if let Some(name) = path
                    .strip_prefix("/proc/sys/net/ipv4/conf/")
                    .and_then(|p| p.strip_suffix("/rp_filter"))
                {
                    let k = self.kernel();
                    let value = k.rp_filter.get(name).map_or("0", String::as_str);
                    return Ok(format!("{value}\n"));
                }
                Ok(String::new())
            }
        }
    }

    fn netns_id(&self, fd: BorrowedFd<'_>) -> io::Result<u64> {
        use std::os::fd::AsRawFd;
        Ok(fd.as_raw_fd() as u64)
    }
}

fn setup() -> (Arc<Fake>, Arc<Engine>) {
    let fake = Arc::new(Fake::default());
    let engine = Engine::new(
        fake.clone(),
        Arc::new(EventSink::new(1000, false)),
        Config {
            serve_names: false,
            ..Config::default()
        },
    );
    (fake, engine)
}

fn wanted(json: &str) -> Wanted {
    Wanted {
        projects: projects(&parse(json)),
        ..Wanted::default()
    }
}

/// Project `p` (number 1) with web (box number 1) and db (2).
fn desired() -> Wanted {
    wanted(
        r#"{"projects":[{"name":"p","boxes":[
            {"name":"web","needs":[{"box":"db"}],
             "egress":[{"domain":"a.example.com","ports":[443]}]},
            {"name":"db"}]}]}"#,
    )
}

/// [`desired`] and a second project `q` of another owner.
fn two_owners() -> Wanted {
    let mut w = wanted(
        r#"{"projects":[
            {"name":"p","boxes":[
                {"name":"web","needs":[{"box":"db"}],
                 "egress":[{"domain":"a.example.com","ports":[443]}]},
                {"name":"db"}]},
            {"name":"q","boxes":[
                {"name":"app","needs":[{"box":"store","ports":[1,2]}]},
                {"name":"store"}]}]}"#,
    );
    w.projects[1].owner = 2000;
    w
}

const NAMES: [&str; 4] = ["web", "db", "app", "store"];

fn key(name: &str) -> NetKey {
    let (net_id, net_box) = match name {
        "web" => (1, 1),
        "db" => (1, 2),
        "app" => (2, 3),
        "store" => (2, 4),
        _ => (1, 99),
    };
    NetKey {
        net_id,
        net_box,
        instance: 0,
    }
}

fn applied(synced: &Synced) -> bool {
    synced
        .per_project
        .iter()
        .all(|p| p.result == Outcome::Applied)
}

fn netns() -> File {
    File::open("/dev/null").unwrap()
}

fn reasons(engine: &Engine) -> String {
    engine
        .events
        .drain()
        .iter()
        .map(|e| e.reason.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The rules in force, as one text.
fn rules(fake: &Fake) -> String {
    fake.kernel()
        .table
        .as_ref()
        .map_or_else(String::new, Value::to_string)
}

#[test]
fn rules_come_before_interfaces_and_the_filter_before_up() {
    let (fake, engine) = setup();
    let synced = engine.sync(desired());
    assert!(applied(&synced));
    assert_eq!(synced.status.boxes.len(), 2);
    assert!(synced.status.boxes.iter().all(|b| !b.connected));
    assert!(fake.position("nft -j -f").unwrap() < fake.position("type bridge").unwrap());
    let ns = netns();
    let config = engine.attach(&key("web"), ns.as_fd()).unwrap();
    assert_eq!(config.search, "p.box");
    assert_eq!(config.nameserver, config.gateway);
    let veth = pool::veth_name(&key("web"));
    let at = |t: String| fake.position(&t).unwrap();
    let up = at(format!("ip link set dev {veth} up"));
    assert!(at(format!("tc filter add dev {veth}")) < up);
    assert!(
        at(format!(
            "ip link set dev {veth} type bridge_slave isolated on"
        )) < up
    );
    assert_eq!(fake.veths_up(), 1);
    // again: nothing is made twice
    let made = |f: &Fake| {
        f.kernel()
            .log
            .iter()
            .filter(|c| c.contains("type veth"))
            .count()
    };
    engine.attach(&key("web"), ns.as_fd()).unwrap();
    assert_eq!(made(&fake), 1);
    engine.detach(&key("web")).unwrap();
    engine.detach(&key("web")).unwrap();
    assert_eq!(fake.veths_up(), 0);
    engine.teardown().unwrap();
    engine.teardown().unwrap();
    assert!(fake.kernel().links.is_empty());
    assert!(fake.kernel().table.is_none());
}

#[test]
fn nothing_is_connected_without_rules() {
    let (fake, engine) = setup();
    fake.fail("\"chain\"");
    let synced = engine.sync(desired());
    assert!(matches!(
        synced.per_project.as_slice(),
        [ProjectResult {
            net_id: 1,
            result: Outcome::Refused { .. }
        }]
    ));
    assert!(engine.attach(&key("web"), netns().as_fd()).is_err());
    assert!(fake.kernel().links.is_empty());
    assert!(reasons(&engine).contains("rules"));
    assert!(!engine.status().problems.is_empty());
}

#[test]
fn losing_the_rules_switches_boxes_off_until_they_are_back() {
    let (fake, engine) = setup();
    engine.sync(desired());
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    engine.events.drain();
    // somebody removes the table and nft stops working
    fake.kernel().table = None;
    fake.fail("\"chain\"");
    engine.reconcile();
    assert_eq!(fake.veths_up(), 0, "switched off");
    assert!(reasons(&engine).contains("switched off"));
    assert!(engine.attach(&key("db"), netns().as_fd()).is_err());
    fake.heal();
    engine.reconcile();
    assert!(fake.kernel().table.is_some());
    assert_eq!(fake.veths_up(), 1, "back on");
}

#[test]
fn a_box_that_cannot_be_secured_is_not_connected() {
    for step in [
        "filter add",
        "bridge_slave",
        "bridge fdb",
        "neigh replace",
        "alias glassbox:box",
        "gbv",
    ] {
        let (fake, engine) = setup();
        engine.sync(desired());
        // "gbv" makes every step on the interface fail, including its creation
        fake.fail(step);
        let result = engine.attach(&key("web"), netns().as_fd());
        assert!(result.is_err(), "{step}");
        assert_eq!(fake.veths_up(), 0, "{step}");
        assert!(
            !fake.kernel().links.keys().any(|n| n.starts_with("gbv")),
            "{step}: nothing half made stays"
        );
        assert!(
            !rules(&fake).contains(&nft::egress_set(&key("web"))),
            "{step}: no rules of the box stay"
        );
        assert!(reasons(&engine).contains("was not connected"), "{step}");
    }
}

#[test]
fn changed_port_settings_are_noticed_and_restored() {
    let (fake, engine) = setup();
    engine.sync(desired());
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    engine.events.drain();
    let veth = pool::veth_name(&key("web"));
    fake.kernel().filters.remove(&veth);
    engine.reconcile();
    assert!(fake.kernel().filters.contains_key(&veth));
    assert!(reasons(&engine).contains("restored"));
    // and if it cannot be restored the interface stays off
    fake.kernel().links.get_mut(&veth).unwrap()["linkinfo"]["info_slave_data"]["isolated"] =
        json!(false);
    fake.fail("bridge_slave");
    engine.reconcile();
    assert_eq!(fake.veths_up(), 0);
    assert!(reasons(&engine).contains("stays switched off"));
}

#[test]
fn a_box_that_ends_while_it_is_checked_is_no_failure() {
    // Found by repeating test_40: the interface was listed, and gone when it
    // was looked at.
    let (fake, engine) = setup();
    engine.sync(desired());
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    engine.events.drain();
    let veth = pool::veth_name(&key("web"));
    // it goes between the listing and the look at its address filter
    fake.kernel().vanishing = Some((format!("tc -j filter show dev {veth}"), veth));
    engine.reconcile();
    assert!(fake.kernel().vanishing.is_none(), "it did go");
    engine.reconcile();
    let events = engine.events.drain();
    assert!(events.iter().all(|e| e.kind != Kind::Error), "{events:?}");
    assert!(engine.status().problems.is_empty());
}

#[test]
fn foreign_interfaces_are_left_alone() {
    let (fake, engine) = setup();
    let name = pool::bridge_name(1);
    fake.kernel().links.insert(
        name.clone(),
        json!({"ifname": name, "ifalias": "someone else's", "flags": ["UP"]}),
    );
    let synced = engine.sync(desired());
    assert!(synced
        .status
        .problems
        .iter()
        .any(|p| p.reason.contains("did not make")));
    assert!(!applied(&synced), "a project without its bridge is refused");
    engine.teardown().unwrap();
    assert!(fake.kernel().links.contains_key(&name));
}

#[test]
fn a_bad_desired_state_changes_nothing() {
    let (fake, engine) = setup();
    engine.sync(desired());
    let before = fake.kernel().log.len();
    let mut bad = desired();
    let number = bad.projects[0].box_ids.remove("web").unwrap();
    bad.projects[0].box_ids.insert("Bad Name".into(), number);
    bad.projects[0].project.boxes[0].name = "Bad Name".into();
    assert!(!applied(&engine.sync(bad)));
    assert_eq!(fake.kernel().log.len(), before);
    assert_eq!(engine.status().boxes.len(), 2);
}

/// A different stand-in namespace for each box (the fake identifies one by its
/// descriptor's number, so the file is kept open).
fn attach_all(engine: &Engine) -> Vec<File> {
    NAMES
        .iter()
        .map(|name| {
            let ns = netns();
            engine.attach(&key(name), ns.as_fd()).unwrap();
            ns
        })
        .collect()
}

/// Whether the rules let `from` open connections to `to`.
fn edge(engine: &Engine, fake: &Fake, from: &str, to: &str) -> bool {
    let to = engine
        .status()
        .boxes
        .iter()
        .find(|b| b.key == key(to))
        .map(|b| b.config.address.to_string())
        .unwrap();
    let chain = format!("box_{}", pool::box_id(&key(from)));
    fake.kernel().table.as_ref().unwrap()["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o.get("rule"))
        .filter(|r| r["chain"] == chain.as_str())
        .any(|r| r.to_string().contains(&format!("\"{to}\"")))
}

#[test]
fn one_projects_error_never_blocks_another_not_even_its_removals() {
    // H1, T27: user 2000 sends nonsense; user 1000 revokes an edge, which
    // takes effect all the same.
    let (fake, engine) = setup();
    assert!(applied(&engine.sync(two_owners())));
    let _namespaces = attach_all(&engine);
    assert!(edge(&engine, &fake, "web", "db"), "control");
    assert!(edge(&engine, &fake, "app", "store"), "control");
    let mut next = two_owners();
    next.projects[0].project.boxes[0].needs.clear();
    next.projects[1].project.boxes[0].egress.push(Egress {
        domain: "not a name".into(),
        ports: vec![443],
        protocol: Default::default(),
    });
    let synced = engine.sync(next);
    assert_eq!(synced.per_project[0].result, Outcome::Applied);
    assert!(matches!(
        synced.per_project[1].result,
        Outcome::Refused { .. }
    ));
    assert!(
        !edge(&engine, &fake, "web", "db"),
        "the removal took effect"
    );
    assert!(
        edge(&engine, &fake, "app", "store"),
        "what was in force stays"
    );
    assert_eq!(fake.veths_up(), 4);
}

#[test]
fn no_box_of_one_project_gets_an_edge_to_another() {
    // I3, NET-1: a needs line naming a box of another project opens nothing.
    let (fake, engine) = setup();
    let mut w = two_owners();
    w.projects[0].project.boxes[0].needs.push(Need {
        box_name: "store".into(),
        ports: vec![],
    });
    assert!(applied(&engine.sync(w)));
    let _namespaces = attach_all(&engine);
    assert!(edge(&engine, &fake, "web", "db"), "control");
    assert!(!edge(&engine, &fake, "web", "store"));
}

#[test]
fn of_a_refused_project_only_removals_are_applied() {
    let old = two_owners().projects.remove(1);
    let need = |ports: &[u16]| {
        let mut p = old.clone();
        p.project.boxes[0].needs[0].ports = ports.to_vec();
        p
    };
    let ports = |kept: Option<NetProject>| -> Option<Vec<u16>> {
        kept.unwrap().project.boxes[0]
            .needs
            .first()
            .map(|n| n.ports.clone())
    };
    // old [1,2]; an empty list means every port
    assert_eq!(
        ports(removals_only(&old, &need(&[2, 3]), &[])),
        Some(vec![2])
    );
    assert_eq!(
        ports(removals_only(&old, &need(&[]), &[])),
        Some(vec![1, 2])
    );
    assert_eq!(
        ports(removals_only(&need(&[]), &need(&[7]), &[])),
        Some(vec![7])
    );
    // nothing in common is no edge, never "every port"
    assert_eq!(ports(removals_only(&old, &need(&[9]), &[])), None);
    // a box that went is gone; one that came is not added
    let mut new = old.clone();
    new.project.boxes.remove(1);
    new.box_ids.remove("store");
    new.project.boxes.push(BoxDef {
        name: "late".into(),
        instance: 0,
        address: None,
        needs: vec![],
        egress: vec![],
        listens: vec![],
    });
    new.box_ids.insert("late".into(), 50);
    let kept = removals_only(&old, &new, &[]).unwrap();
    assert_eq!(
        kept.project
            .boxes
            .iter()
            .map(|b| b.name.as_str())
            .collect::<Vec<_>>(),
        ["app"]
    );
    // a listed port that went is gone; one that came is not added
    let listening = |ports: &[u16]| {
        let mut p = old.clone();
        p.project.boxes[0].listens = ports
            .iter()
            .map(|&port| Listen {
                port,
                protocol: Protocol::Tcp,
            })
            .collect();
        p
    };
    let kept = removals_only(&listening(&[1, 2]), &listening(&[2, 3]), &[]).unwrap();
    assert_eq!(
        kept.project.boxes[0].listens,
        listening(&[2]).project.boxes[0].listens
    );
    // another owner's description of the number is not this project
    let mut other = old.clone();
    other.owner = 1;
    assert_eq!(removals_only(&old, &other, &[]), None);
}

#[test]
fn rules_exist_only_while_a_box_is_connected() {
    let (fake, engine) = setup();
    engine.sync(desired());
    let chain = format!("box_{}", pool::box_id(&key("web")));
    assert!(!rules(&fake).contains(&chain), "not before it is attached");
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    assert!(rules(&fake).contains(&chain));
    engine.detach(&key("web")).unwrap();
    assert!(!rules(&fake).contains(&chain), "not after");
    assert!(!rules(&fake).contains(&nft::egress_set(&key("web"))));
}

fn deletions(fake: &Fake, address: Ipv4Addr) -> usize {
    ["-s", "-d", "--reply-src", "--reply-dst"]
        .iter()
        .filter(|which| {
            fake.position(&format!("conntrack -D {which} {address}"))
                .is_some()
        })
        .count()
}

fn without_web() -> Wanted {
    let mut next = desired();
    next.projects[0].project.boxes.remove(0);
    next.projects[0].box_ids.remove("web");
    next
}

#[test]
fn detached_means_the_connections_are_deleted_both_ways() {
    // N7, I6 b, H5.
    let (fake, engine) = setup();
    let synced = engine.sync(desired());
    let address = synced.status.boxes[0].config.address;
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    assert_eq!(deletions(&fake, address), 0);
    fake.fail("conntrack -D --reply-dst");
    let refused = engine.detach(&key("web")).unwrap_err();
    assert!(refused.contains("open connections"), "{refused}");
    assert_eq!(fake.veths_up(), 0, "cut all the same");
    assert!(engine.detach(&key("web")).is_err(), "still not done");
    // the address is not given to a new box meanwhile
    let mut next = without_web();
    next.projects[0].project.boxes.push(BoxDef {
        name: "new".into(),
        instance: 0,
        address: None,
        needs: vec![],
        egress: vec![],
        listens: vec![],
    });
    next.projects[0].box_ids.insert("new".into(), 7);
    let synced = engine.sync(next);
    assert_eq!(synced.status.boxes.len(), 2);
    assert!(synced
        .status
        .boxes
        .iter()
        .all(|b| b.config.address != address));
    fake.heal();
    engine.reconcile();
    assert_eq!(deletions(&fake, address), 4);
    engine.detach(&key("web")).unwrap();
}

#[test]
fn a_box_removed_by_the_desired_state_loses_interface_and_connections() {
    let (fake, engine) = setup();
    let synced = engine.sync(desired());
    let address = synced.status.boxes[0].config.address;
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    assert!(applied(&engine.sync(without_web())));
    assert_eq!(fake.veths_up(), 0);
    assert_eq!(deletions(&fake, address), 4);
}

#[test]
fn a_box_that_ended_unannounced_loses_its_connections_too() {
    // I6 b: removed while not connected (it ended while nobody said so).
    let (fake, engine) = setup();
    let synced = engine.sync(desired());
    let address = synced.status.boxes[0].config.address;
    assert!(applied(&engine.sync(without_web())));
    assert_eq!(deletions(&fake, address), 4);
}

#[test]
fn detaching_what_was_never_connected_succeeds() {
    let (_, engine) = setup();
    engine.detach(&key("web")).unwrap();
    engine.sync(desired());
    engine.detach(&key("web")).unwrap();
    engine.detach(&key("nobody")).unwrap();
}

#[test]
fn a_detach_of_an_unknown_box_with_its_address_deletes_the_connections() {
    // N10, REL-4: released while the module was down, then a restart.
    let (fake, engine) = setup();
    let address = Ipv4Addr::new(10, 213, 0, 77);
    engine.detach_with(&key("ghost"), Some(address)).unwrap();
    assert_eq!(
        deletions(&fake, address),
        4,
        "both ways, before and after NAT"
    );
    // without the address nothing is known to delete
    let other = Ipv4Addr::new(10, 213, 0, 78);
    engine.detach_with(&key("ghost"), None).unwrap();
    assert_eq!(deletions(&fake, other), 0);
    // a failure is an answer of refusal, and is tried again
    fake.fail("conntrack -D --reply-dst");
    let refused = engine.detach_with(&key("ghost2"), Some(other)).unwrap_err();
    assert!(refused.contains("open connections"), "{refused}");
    fake.heal();
    engine.detach_with(&key("ghost2"), Some(other)).unwrap();
    assert_eq!(deletions(&fake, other), 4);
}

#[test]
fn a_detach_the_firewall_refused_still_deletes_the_connections_later() {
    // B1, REL-3, FAIL-2, N7: the address is noted before the rules are written.
    let (fake, engine) = setup();
    let synced = engine.sync(desired());
    let address = synced.status.boxes[0].config.address;
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    fake.fail("nft -j -f");
    engine.detach(&key("web")).unwrap_err();
    assert_eq!(fake.veths_up(), 0, "cut all the same");
    fake.heal();
    engine.reconcile();
    assert_eq!(deletions(&fake, address), 4);
}

fn address_of(engine: &Engine, name: &str) -> String {
    let status = engine.status();
    let found = status.boxes.iter().find(|b| b.key == key(name)).unwrap();
    found.config.address.to_string()
}

/// A line of `conntrack -L` for a connection opened from `from` to `to`.
fn flow(protocol: &str, from: &str, to: &str, port: u16) -> String {
    format!(
        "{protocol}      6 100 ESTABLISHED src={from} dst={to} sport=40000 dport={port} \
         src={to} dst={from} sport={port} dport=40000 [ASSURED] mark=0 use=1\n"
    )
}

/// web and db connected (web needs every port of db), with an open connection
/// from web to db on each of 5432 and 6000.
fn with_open_connections() -> (Arc<Fake>, Arc<Engine>, Vec<File>, String, String) {
    let (fake, engine) = setup();
    engine.sync(desired());
    let held: Vec<File> = ["web", "db"]
        .iter()
        .map(|name| {
            let ns = netns();
            engine.attach(&key(name), ns.as_fd()).unwrap();
            ns
        })
        .collect();
    let (web, db) = (address_of(&engine, "web"), address_of(&engine, "db"));
    fake.kernel().conntrack = flow("tcp", &web, &db, 5432) + &flow("tcp", &web, &db, 6000);
    fake.kernel().log.clear();
    engine.events.drain();
    (fake, engine, held, web, db)
}

fn needing(ports: Option<&[u16]>) -> Wanted {
    let mut next = desired();
    let needs = &mut next.projects[0].project.boxes[0].needs;
    match ports {
        Some(ports) => needs[0].ports = ports.to_vec(),
        None => needs.clear(),
    }
    next
}

fn removed_entries(fake: &Fake) -> Vec<String> {
    let log = fake.kernel().log.clone();
    log.into_iter()
        .filter(|c| c.starts_with("conntrack -D"))
        .collect()
}

#[test]
fn a_revoked_need_deletes_its_open_connections_after_the_rules() {
    // T25.
    let (fake, engine, _held, web, db) = with_open_connections();
    assert!(applied(&engine.sync(needing(None))));
    assert_eq!(
        removed_entries(&fake),
        [format!("conntrack -D -s {web} -d {db}")]
    );
    assert!(
        fake.position("nft -j -f").unwrap() < fake.position("conntrack -D").unwrap(),
        "else the next packet makes the entry again"
    );
    assert_eq!(fake.veths_up(), 2);
}

#[test]
fn of_narrowed_ports_only_the_revoked_ones_are_deleted() {
    let (fake, engine, _held, web, db) = with_open_connections();
    engine.sync(needing(Some(&[5432])));
    assert_eq!(
        removed_entries(&fake),
        [format!("conntrack -D -p tcp -s {web} -d {db} --dport 6000")]
    );
}

#[test]
fn connections_that_cannot_be_deleted_cut_the_box_until_they_are() {
    // FAIL-1, FAIL-2.
    for step in ["conntrack -L", "conntrack -D"] {
        let (fake, engine, _held, web, db) = with_open_connections();
        fake.fail(step);
        engine.sync(needing(None));
        assert_eq!(fake.veths_up(), 1, "{step}: web is switched off");
        assert!(reasons(&engine).contains("could not be closed"), "{step}");
        let web_connected = || {
            let boxes = engine.status().boxes;
            boxes.iter().any(|b| b.key == key("web") && b.connected)
        };
        assert!(!web_connected(), "{step}: and reported not connected");
        engine.reconcile();
        assert_eq!(fake.veths_up(), 1, "{step}: and stays off");
        fake.heal();
        fake.kernel().log.clear();
        engine.reconcile();
        assert_eq!(
            removed_entries(&fake),
            [format!("conntrack -D -s {web} -d {db}")],
            "{step}: tried again"
        );
        assert_eq!(fake.veths_up(), 2, "{step}");
        assert!(web_connected(), "{step}");
        assert!(engine.status().problems.is_empty(), "{step}");
    }
}

#[test]
fn revoked_egress_goes_also_when_the_rules_failed_at_first() {
    // T25, FAIL-2: a retry must still empty the box's sets.
    let (fake, engine, _held, web, _) = with_open_connections();
    let address: Ipv4Addr = "93.184.0.10".parse().unwrap();
    engine
        .allow(&key("web"), "a.example.com", &[address], 60)
        .unwrap();
    fake.kernel().conntrack = flow("tcp", &web, "93.184.0.10", 443);
    fake.kernel().log.clear();
    let mut next = desired();
    next.projects[0].project.boxes[0].egress.clear();
    fake.fail("\"chain\"");
    engine.sync(next);
    assert!(
        removed_entries(&fake).is_empty(),
        "not before the rules are in place"
    );
    fake.heal();
    engine.reconcile();
    assert_eq!(
        removed_entries(&fake),
        [format!("conntrack -D -s {web} -d 93.184.0.10")]
    );
    let last = fake.kernel().table.clone().unwrap().to_string();
    assert!(!last.contains("93.184.0.10"));
    let flush = format!(
        "\"flush\":{{\"set\":{{\"family\":\"inet\",\"name\":\"{}",
        nft::flow_set(&key("web"))
    );
    assert!(
        fake.kernel().inputs.iter().any(|i| i.contains(&flush)),
        "the flow set is emptied"
    );
}

#[test]
fn what_is_still_allowed_is_not_deleted() {
    let (fake, engine, _held, web, db) = with_open_connections();
    let address: Ipv4Addr = "93.184.0.10".parse().unwrap();
    engine
        .allow(&key("web"), "a.example.com", &[address], 60)
        .unwrap();
    let gateway = format!("{}.1", web.rsplit_once('.').unwrap().0);
    fake.kernel().conntrack = flow("tcp", &web, "93.184.0.10", 443)
        + &flow("udp", &web, &gateway, 53)
        + &flow("tcp", &web, &db, 5432);
    fake.kernel().log.clear();
    // a need is narrowed, egress stays
    engine.sync(needing(Some(&[5432])));
    assert!(removed_entries(&fake).is_empty());
}

/// I9, T25: taking a host name away deletes what the proxy had open to its
/// port, and what no rule allowed; never root's, nor another box's.
#[test]
fn a_revoked_proxy_port_deletes_the_machines_connections_to_it() {
    let fake = Arc::new(Fake::default());
    let engine = Engine::new(
        fake.clone(),
        Arc::new(EventSink::new(1000, false)),
        Config {
            serve_names: false,
            proxy_uid: Some(33),
            ..Config::default()
        },
    );
    let mut served = desired();
    served.ingress = vec![(
        1,
        Ingress {
            project: "p".into(),
            box_name: "db".into(),
            port: 80,
            route: Route::Http {
                hostname: "a.example.com".into(),
            },
        },
    )];
    engine.sync(served);
    let (web_ns, db_ns) = (netns(), netns());
    engine.attach(&key("web"), web_ns.as_fd()).unwrap();
    engine.attach(&key("db"), db_ns.as_fd()).unwrap();
    let (web, db) = (address_of(&engine, "web"), address_of(&engine, "db"));
    let gateway = format!("{}.1", db.rsplit_once('.').unwrap().0);
    let marked = |source: u16, port: u16, mark: u32| {
        format!(
            "tcp      6 100 ESTABLISHED src={gateway} dst={db} sport={source} dport={port} \
             src={db} dst={gateway} sport={port} dport={source} [ASSURED] mark={mark} use=1\n"
        )
    };
    fake.kernel().conntrack = marked(1000, 80, nft::ROOT_MARK)
        + &marked(1001, 80, nft::PROXY_MARK)
        + &marked(1002, 81, 0)
        + &flow("tcp", &web, &db, 80);
    fake.kernel().log.clear();
    engine.sync(desired());
    assert_eq!(
        removed_entries(&fake),
        [
            format!("conntrack -D -p tcp -s {gateway} -d {db} --dport 80 --sport 1001"),
            format!("conntrack -D -p tcp -s {gateway} -d {db} --dport 81"),
        ]
    );
}

/// I9, T19, T25, FAIL-2: a port taken from `listens` deletes the owner's
/// connections to it and what no rule allowed, never root's; if deleting
/// fails the box is cut off.
#[test]
fn a_removed_listens_port_deletes_the_owners_connections_or_cuts_the_box() {
    let listening = |ports: &[u16]| {
        let mut w = desired();
        w.projects[0].project.boxes[1].listens = ports
            .iter()
            .map(|&port| Listen {
                port,
                protocol: Protocol::Tcp,
            })
            .collect();
        w
    };
    for failing in [false, true] {
        let (fake, engine) = setup();
        engine.sync(listening(&[80, 81]));
        let db_ns = netns();
        engine.attach(&key("db"), db_ns.as_fd()).unwrap();
        let db = address_of(&engine, "db");
        let gateway = format!("{}.1", db.rsplit_once('.').unwrap().0);
        let marked = |source: u16, port: u16, mark: u32| {
            format!(
                "tcp      6 100 ESTABLISHED src={gateway} dst={db} sport={source} dport={port} \
                 src={db} dst={gateway} sport={port} dport={source} [ASSURED] mark={mark} use=1\n"
            )
        };
        fake.kernel().conntrack = marked(1000, 80, nft::OWNER_MARK)
            + &marked(1001, 81, nft::ROOT_MARK)
            + &marked(1002, 81, nft::OWNER_MARK);
        fake.kernel().log.clear();
        if failing {
            fake.fail("conntrack -D");
        }
        engine.sync(listening(&[80]));
        if failing {
            assert_eq!(fake.veths_up(), 0, "cut");
        } else {
            assert_eq!(
                removed_entries(&fake),
                [format!(
                    "conntrack -D -p tcp -s {gateway} -d {db} --dport 81 --sport 1002"
                )]
            );
            assert_eq!(fake.veths_up(), 1);
        }
    }
}

#[test]
fn a_host_name_without_a_proxy_user_is_said() {
    // FAIL-2, FAIL-3.
    let (_, engine) = setup();
    let mut served = desired();
    served.ingress = vec![(
        1,
        Ingress {
            project: "p".into(),
            box_name: "web".into(),
            port: 80,
            route: Route::Http {
                hostname: "a.example.com".into(),
            },
        },
    )];
    let problems = engine.sync(served).status.problems;
    assert!(
        problems
            .iter()
            .any(|p| p.suggested_fix.contains("--proxy-uid")),
        "{problems:?}"
    );
}

#[test]
fn a_namespace_in_use_is_refused_for_another_box() {
    let (_, engine) = setup();
    engine.sync(desired());
    let ns = netns();
    engine.attach(&key("web"), ns.as_fd()).unwrap();
    let e = engine.attach(&key("db"), ns.as_fd()).unwrap_err();
    assert!(e.contains("already uses"), "{e}");
}

#[test]
fn the_name_servers_events_are_checked_and_named_here() {
    // L10: the process that reads boxes' packets is not believed.
    let (_, engine) = setup();
    engine.sync(desired());
    engine.events.drain();
    let forged = |kind, net_id, net_box| {
        NetEvent::new(kind, "text\u{1b}[2J", "fix")
            .about("someone", "else")
            .numbered(net_id, net_box)
    };
    engine.accept_resolver_event(forged(Kind::DnsBlocked, Some(1), Some(1)));
    let taken = engine.events.drain();
    assert_eq!(taken.len(), 1);
    assert_eq!(
        (taken[0].project.as_str(), taken[0].box_name.as_str()),
        ("p", "web")
    );
    assert_eq!(taken[0].reason, "text[2J");
    engine.accept_resolver_event(forged(Kind::DnsBlocked, Some(1), Some(77)));
    engine.accept_resolver_event(forged(Kind::DeniedNetwork, Some(1), Some(1)));
    engine.accept_resolver_event(forged(Kind::DnsBlocked, Some(9), None));
    let taken = engine.events.drain();
    assert_eq!(taken.len(), 1, "one note, however many");
    assert!(taken[0].reason.contains("not accepted"));
}

#[test]
fn labels_carry_the_numbers() {
    let k = key("web");
    let address = "10.213.1.2".parse().unwrap();
    let text = veth_label(&k, &"p".repeat(40), &"b".repeat(40), address);
    assert!(text.len() < 256, "the kernel's limit");
    assert!(matches!(
        parse_label(&text),
        Some(Label::Box { key, .. }) if key == k
    ));
    let net = Net::new(address, 24);
    assert!(matches!(
        parse_label(&bridge_label(7, 1000, "p", net)),
        Some(Label::Bridge {
            net_id: 7,
            owner: 1000,
            ..
        })
    ));
    assert!(parse_label("glassbox:box:p:web:0:10.0.0.2").is_none());
}

#[test]
fn a_problem_about_a_box_carries_its_number() {
    // L5: without it the core shows a problem to root only.
    let (fake, engine) = setup();
    // port 8080 (0x1F90) is listened on by the machine
    fake.kernel().tcp = "header\n 0: 00000000:1F90 00000000:0000 0A\n".into();
    let mut w = desired();
    w.ingress = vec![(
        1,
        Ingress {
            project: "p".into(),
            box_name: "web".into(),
            port: 80,
            route: Route::Forward {
                host_port: 8080,
                protocol: crate::model::Protocol::Tcp,
                addresses: vec![],
            },
        },
    )];
    let address = engine.sync(w).status.boxes[1].config.address;
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    // an interface of a box that is not connected, and that stays
    let veth = pool::veth_name(&key("db"));
    let label = veth_label(&key("db"), "p", "db", address);
    fake.kernel()
        .links
        .insert(veth.clone(), json!({"ifname": veth, "ifalias": label}));
    fake.fail(&format!("link delete dev {veth}"));
    engine.reconcile();
    let problems = engine.status().problems;
    let box_of = |what: &str| {
        problems
            .iter()
            .find(|p| p.what.starts_with(what))
            .unwrap_or_else(|| panic!("no {what} in {problems:?}"))
            .net_box
    };
    assert_eq!(box_of("forward 8080"), Some(key("web").net_box));
    assert_eq!(box_of("extra "), Some(key("db").net_box));
}

#[test]
fn a_problem_about_a_project_carries_its_number() {
    // L5: without it the core shows a refused project or a broken bridge to
    // root only, not to the project's owner.
    let (fake, engine) = setup();
    fake.fail(&format!("link add name {}", pool::bridge_name(1)));
    let mut w = two_owners();
    w.projects[1].project.boxes[0].egress.push(Egress {
        domain: "not a name".into(),
        ports: vec![443],
        protocol: Default::default(),
    });
    let problems = engine.sync(w).status.problems;
    for (what, id) in [("bridge 1", 1), ("project 2", 2)] {
        let p = problems
            .iter()
            .find(|p| p.what == what)
            .unwrap_or_else(|| panic!("no {what} in {problems:?}"));
        assert_eq!((p.net_id, p.net_box), (Some(id), None), "{what}");
    }
    let mut s = State::default();
    engine.trouble(&mut s, "machine", "r".into(), "fix", About::Machine);
    assert_eq!(s.problems["machine"].0.net_id, None);
}

#[test]
fn a_problem_that_moves_to_another_box_takes_its_number_along() {
    // L5: one port, the same words, but now about another owner's box.
    let (_, engine) = setup();
    let mut s = State::default();
    for name in ["web", "app"] {
        engine.trouble(&mut s, "forward 1/tcp", "same".into(), "fix", {
            About::Box(key(name))
        });
        assert_eq!(
            s.problems["forward 1/tcp"].0.net_box,
            Some(key(name).net_box)
        );
    }
}

#[test]
fn missing_forwarding_is_reported_not_changed() {
    let (fake, engine) = setup();
    let status = engine.sync(desired()).status;
    let check = status
        .checks
        .iter()
        .find(|c| c.name == "ip forwarding")
        .unwrap();
    assert!(!check.ok);
    assert!(reasons(&engine).contains("does not forward"));
    assert!(fake.position("sysctl").is_none());
}

#[test]
fn learnt_addresses_follow_the_policy() {
    let (fake, engine) = setup();
    engine.sync(desired());
    let address: Ipv4Addr = "93.184.0.7".parse().unwrap();
    assert!(
        engine
            .allow(&key("web"), "a.example.com", &[address], 60)
            .is_err(),
        "not connected yet"
    );
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    engine
        .allow(&key("web"), "a.example.com", &[address], 60)
        .unwrap();
    assert!(engine
        .allow(&key("web"), "b.example.com", &[address], 60)
        .is_err());
    assert!(engine
        .allow(
            &key("web"),
            "a.example.com",
            &["10.0.0.1".parse().unwrap()],
            60
        )
        .is_err());
    // revoked: forgotten, and no longer allowed
    let mut revoked = desired();
    revoked.projects[0].project.boxes[0].egress.clear();
    engine.sync(revoked);
    assert!(engine
        .allow(&key("web"), "a.example.com", &[address], 60)
        .is_err());
    assert!(engine.lock().learnt.is_empty());
    assert!(
        fake.position("flush").is_none(),
        "flushes travel inside transactions"
    );
}

#[test]
fn a_restarted_module_adopts_what_exists() {
    let (fake, engine) = setup();
    let first = engine.sync(desired()).status;
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    let second = Engine::new(
        fake.clone(),
        Arc::new(EventSink::new(1000, false)),
        Config {
            serve_names: false,
            ..Config::default()
        },
    );
    let status = second.sync(desired()).status;
    for (a, b) in first.boxes.iter().zip(&status.boxes) {
        assert_eq!(a.config, b.config);
    }
    assert!(status
        .boxes
        .iter()
        .any(|b| b.key == key("web") && b.connected));
    assert_eq!(fake.veths_up(), 1);
    // a box that was removed meanwhile loses its interface
    second.sync(without_web());
    assert_eq!(fake.veths_up(), 0);
}

#[test]
fn an_address_with_connections_left_goes_to_no_other_box() {
    // I6 b, H5: also when the desired state asks for exactly that address.
    let (fake, engine) = setup();
    let address = engine.sync(desired()).status.boxes[0].config.address;
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    fake.fail("conntrack -D --reply-dst");
    engine.detach(&key("web")).unwrap_err();
    let mut next = without_web();
    next.projects[0].project.boxes.push(BoxDef {
        name: "new".into(),
        instance: 0,
        address: Some(address),
        needs: vec![],
        egress: vec![],
        listens: vec![],
    });
    next.projects[0].box_ids.insert("new".into(), 7);
    engine.sync(next);
    let new = NetKey {
        net_id: 1,
        net_box: 7,
        instance: 0,
    };
    let refused = engine.attach(&new, netns().as_fd()).unwrap_err();
    assert!(refused.contains("open connections"), "{refused}");
    assert_eq!(fake.veths_up(), 0);
    fake.heal();
    engine.attach(&new, netns().as_fd()).unwrap();
    assert_eq!(fake.veths_up(), 1);
}

// --- the firewall changed by another program (design §5, FAIL-2) -------------

fn bridges_up(fake: &Fake) -> usize {
    fake.kernel()
        .links
        .iter()
        .filter(|(n, l)| n.starts_with("gbp") && is_up(l))
        .count()
}

/// web of owner 1000 and app of owner 2000, connected.
fn two_connected() -> (Arc<Fake>, Arc<Engine>, Vec<File>, Ipv4Addr) {
    let (fake, engine) = setup();
    engine.sync(two_owners());
    let spaces: Vec<File> = vec![netns(), netns()];
    engine.attach(&key("web"), spaces[0].as_fd()).unwrap();
    engine.attach(&key("app"), spaces[1].as_fd()).unwrap();
    let web = address_of(&engine, "web").parse().unwrap();
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (2, 2));
    engine.events.drain();
    (fake, engine, spaces, web)
}

fn beginning<'a>(events: &'a [NetEvent], text: &str) -> Vec<&'a NetEvent> {
    events
        .iter()
        .filter(|e| e.reason.starts_with(text))
        .collect()
}

#[test]
fn a_table_removed_while_it_is_being_read_is_a_cut() {
    let (fake, engine, _spaces, _) = two_connected();
    fake.kernel().removed_after_listing = true;
    fake.fail("conntrack -D");
    engine.check_firewall();
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (0, 0), "cut");
    assert_eq!(beginning(&engine.events.drain(), "Network cut").len(), 2);
}

#[test]
fn rules_that_cannot_be_read_are_a_cut() {
    // what passed meanwhile is not known: the connections end too
    let (fake, engine, _spaces, web) = two_connected();
    fake.fail("list table");
    engine.check_firewall();
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (0, 0), "cut");
    assert_eq!(beginning(&engine.events.drain(), "Network cut").len(), 2);
    fake.heal();
    fake.kernel().log.clear();
    engine.check_firewall();
    assert_eq!(deletions(&fake, web), 4);
    assert_eq!(fake.veths_up(), 2);
}

#[test]
fn removed_rules_cut_every_box_until_they_and_the_connections_are_right() {
    let (fake, engine, _spaces, web) = two_connected();
    fake.kernel().table = None;
    // the rules can be written, the connections cannot be deleted
    fake.fail("conntrack -D");
    engine.reconcile();
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (0, 0), "cut");
    let events = engine.events.drain();
    // once for each owner, naming their boxes only
    let cut = beginning(&events, "Network cut");
    assert_eq!(cut.len(), 2, "{events:?}");
    let of = |id: u32| {
        let found = cut.iter().find(|e| e.net_id == Some(id)).unwrap();
        found.reason.clone()
    };
    assert!(of(1).contains("web") && !of(1).contains("app"), "{}", of(1));
    assert!(of(2).contains("app") && !of(2).contains("web"), "{}", of(2));
    assert!(events
        .iter()
        .any(|e| e.net_id.is_none() && e.kind == Kind::Error));
    // §10, N12: each owner's event has its own kind; `ps` is told through Status
    let named = |e: &NetEvent| serde_json::to_value(e.kind).unwrap();
    assert!(cut.iter().all(|e| named(e) == "network.cut"), "{cut:?}");
    let connected = |engine: &Engine| {
        let boxes = engine.status().boxes;
        boxes.iter().filter(|b| b.connected).count()
    };
    assert_eq!(connected(&engine), 0, "a cut box is not connected");
    // nothing starts meanwhile, and nothing is applied
    assert!(engine.attach(&key("db"), netns().as_fd()).is_err());
    assert!(!applied(&engine.sync(two_owners())));
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (0, 0), "still cut");
    assert!(
        beginning(&engine.events.drain(), "Network cut").is_empty(),
        "said once"
    );
    fake.heal();
    // the retry waits, at most as long as the backoff says
    let until = now_ms() + 5_000;
    while fake.veths_up() < 2 && now_ms() < until {
        std::thread::sleep(std::time::Duration::from_millis(200));
        engine.reconcile();
    }
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (2, 2), "restored");
    assert!(deletions(&fake, web) == 4);
    let events = engine.events.drain();
    let restored = beginning(&events, "Network restored");
    assert_eq!(restored.len(), 2);
    assert!(
        restored.iter().all(|e| named(e) == "network.restored"),
        "{restored:?}"
    );
    assert_eq!(connected(&engine), 2, "web and app again");
    assert!(applied(&engine.sync(two_owners())));
}

#[test]
fn a_rule_added_by_another_program_is_cut_and_removed() {
    let (fake, engine, _spaces, web) = two_connected();
    fake.kernel().table.as_mut().unwrap()["nftables"]
        .as_array_mut()
        .unwrap()
        .push(json!({"rule": {"chain": "from_box", "comment": "intruder"}}));
    engine.reconcile();
    assert!(!rules(&fake).contains("intruder"));
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (2, 2));
    assert_eq!(deletions(&fake, web), 4, "what passed meanwhile ends");
    assert!(fake.position("ip -force -batch -").is_some(), "was cut");
    let events = engine.events.drain();
    assert_eq!(beginning(&events, "Network cut").len(), 2);
    assert_eq!(beginning(&events, "Network restored").len(), 2);
}

#[test]
fn a_change_found_while_new_rules_are_written_is_a_cut_too() {
    let (fake, engine, _spaces, _) = two_connected();
    fake.kernel().table = None;
    let mut next = two_owners();
    next.projects[0].project.boxes[0].needs.clear();
    engine.sync(next);
    let events = engine.events.drain();
    assert_eq!(beginning(&events, "Network cut").len(), 2, "{events:?}");
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (2, 2));
}

#[test]
fn a_box_that_ends_during_the_cut_does_not_save_the_others() {
    // L7, T37
    let (fake, engine, _spaces, _) = two_connected();
    fake.kernel().table = None;
    fake.kernel().vanishing = Some(("-force -batch".into(), pool::veth_name(&key("web"))));
    fake.fail("conntrack -D");
    engine.reconcile();
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (0, 0));
    assert!(
        !engine.status().problems.iter().any(|p| p.what == "cut"),
        "everything that is left is off"
    );
}

#[test]
fn what_cannot_be_switched_off_is_said_and_tried_again() {
    let (fake, engine, _spaces, _) = two_connected();
    fake.kernel().table = None;
    fake.fail("-force -batch");
    fake.fail("conntrack -D");
    engine.reconcile();
    assert!(engine.status().problems.iter().any(|p| p.what == "cut"));
    fake.heal();
    fake.fail("conntrack -D");
    engine.reconcile();
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (0, 0));
}

/// The two rules of the routing backstop that are there now.
fn backstop(fake: &Fake) -> usize {
    let pool = Config::default().pool;
    let k = fake.kernel();
    k.ip_rules
        .iter()
        .filter(|r| crate::routing::ours(r, pool))
        .count()
}

#[test]
fn the_routing_rules_follow_the_table_and_are_put_back() {
    let (fake, engine, _spaces, _) = two_connected();
    assert_eq!(backstop(&fake), 2);
    assert!(rules(&fake).contains("mangle"), "the table sets the mark");
    assert!(fake.position("nft -j -f").unwrap() < fake.position("rule add").unwrap());
    // the machine's own packets first
    assert!(fake.position("priority 10212").unwrap() < fake.position("priority 10213").unwrap());
    engine.events.drain();
    fake.kernel().ip_rules.clear();
    engine.check_firewall();
    assert_eq!(backstop(&fake), 2);
    assert!(reasons(&engine).contains("routing rules, now put back"));
    assert_eq!(fake.veths_up(), 2, "the table stood: no cut");
    engine.teardown().unwrap();
    assert_eq!(backstop(&fake), 0);
    assert!(fake.kernel().routes.is_empty());
}

#[test]
fn routing_rules_that_cannot_be_put_back_cut_every_box() {
    let (fake, engine, _spaces, _) = two_connected();
    engine.events.drain();
    fake.kernel().ip_rules.clear();
    fake.fail("rule add");
    engine.check_firewall();
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (0, 0), "cut");
    assert!(engine.attach(&key("db"), netns().as_fd()).is_err());
    assert_eq!(beginning(&engine.events.drain(), "Network cut").len(), 2);
    fake.heal();
    let until = now_ms() + 5_000;
    while fake.veths_up() < 2 && now_ms() < until {
        std::thread::sleep(std::time::Duration::from_millis(200));
        engine.reconcile();
    }
    assert_eq!((fake.veths_up(), backstop(&fake)), (2, 2));
}

#[test]
fn another_route_in_the_backstops_table_or_network_in_the_pool_is_refused() {
    let (fake, engine) = setup();
    fake.kernel()
        .routes
        .push(json!({"dst": "10.213.99.0/24", "dev": "eth7", "table": "10213"}));
    assert!(!applied(&engine.sync(desired())));
    assert!(engine.attach(&key("web"), netns().as_fd()).is_err());
    assert!(reasons(&engine).contains("10.213.99.0/24"));

    let (fake, engine) = setup();
    fake.kernel()
        .routes
        .push(json!({"dst": "10.213.200.0/24", "dev": "eth7"}));
    assert!(!applied(&engine.sync(desired())));
    assert_eq!(backstop(&fake), 0, "never added over another network");
    assert!(reasons(&engine).contains("10.213.200.0/24"));
}

/// The dummy interface, if it is there.
fn sink(fake: &Fake) -> Option<Value> {
    fake.kernel().links.get(crate::routing::SINK).cloned()
}

fn rp_filter(fake: &Fake, name: &str, value: &str) {
    fake.kernel().rp_filter.insert(name.into(), value.into());
}

#[test]
fn the_dummy_interface_is_made_once_and_repaired() {
    let (fake, engine, _spaces, _) = two_connected();
    let made = |f: &Fake| {
        f.kernel()
            .log
            .iter()
            .filter(|c| c.ends_with("type dummy"))
            .count()
    };
    engine.check_firewall();
    engine.reconcile();
    // a new desired state removes old interfaces, never this one
    let mut changed = two_owners();
    changed.projects[0].project.boxes[0].needs.clear();
    engine.sync(changed);
    assert_eq!(made(&fake), 1);
    let found = sink(&fake).unwrap();
    assert_eq!(found["ifalias"], "glassbox:sink");
    assert!(is_up(&found));
    assert_eq!(fake.kernel().routes.len(), 1);
    // switched off and enslaved by another program
    {
        let mut k = fake.kernel();
        let link = k.links.get_mut(crate::routing::SINK).unwrap();
        link["flags"] = json!(["NOARP"]);
        link["master"] = json!("br0");
        k.routes.clear();
    }
    engine.events.drain();
    engine.check_firewall();
    let found = sink(&fake).unwrap();
    assert!(is_up(&found) && found["master"].is_null());
    assert_eq!(fake.kernel().routes.len(), 1);
    assert!(reasons(&engine).contains("now put back"));
    // removed
    fake.kernel().links.remove(crate::routing::SINK);
    fake.kernel().routes.clear();
    engine.check_firewall();
    assert!(sink(&fake).is_some());
    // one lock at a time: a guard in the tuple would still be held by `made`
    let routes = fake.kernel().routes.len();
    assert_eq!((routes, made(&fake)), (1, 2));
    assert_eq!(fake.veths_up(), 2, "no cut");
    engine.teardown().unwrap();
    assert!(sink(&fake).is_none());
}

#[test]
fn an_interface_of_the_dummys_name_that_is_not_glassboxs_is_left_alone() {
    for foreign in [
        json!({"ifalias": "someone else's", "flags": ["UP"], "linkinfo": {"info_kind": "dummy"}}),
        // no label, but in use: not one left behind half made
        json!({"flags": ["UP"], "linkinfo": {"info_kind": "dummy"}}),
        json!({"ifalias": "glassbox:sink", "flags": [], "linkinfo": {"info_kind": "veth"}}),
    ] {
        let (fake, engine) = setup();
        let mut link = foreign.clone();
        link["ifname"] = json!(crate::routing::SINK);
        fake.kernel()
            .links
            .insert(crate::routing::SINK.into(), link.clone());
        assert!(!applied(&engine.sync(desired())), "{foreign}");
        assert!(engine.attach(&key("web"), netns().as_fd()).is_err());
        assert!(reasons(&engine).contains(crate::routing::SINK));
        assert_eq!(sink(&fake).unwrap(), link, "not touched");
        assert!(fake.kernel().routes.is_empty());
    }
}

#[test]
fn where_rp_filter_is_strict_the_rules_are_left_out_and_said() {
    let (fake, engine) = setup();
    rp_filter(&fake, "all", "1");
    assert!(applied(&engine.sync(desired())));
    engine.attach(&key("web"), netns().as_fd()).unwrap();
    assert_eq!((backstop(&fake), fake.veths_up()), (0, 1));
    assert!(sink(&fake).is_none());
    assert!(reasons(&engine).contains("rp_filter"));
    engine.check_firewall();
    assert!(!reasons(&engine).contains("rp_filter"), "said once");
    assert!(engine
        .status()
        .problems
        .iter()
        .any(|p| p.what == "backstop strict"));

    rp_filter(&fake, "all", "2");
    engine.check_firewall();
    assert_eq!(backstop(&fake), 2);
    assert!(!engine
        .status()
        .problems
        .iter()
        .any(|p| p.what == "backstop strict"));

    // the effective value is the larger of `all` and the interface's own
    rp_filter(&fake, &pool::bridge_name(1), "1");
    engine.check_firewall();
    assert_eq!(backstop(&fake), 2, "'all' at 2 outweighs it");
    rp_filter(&fake, "all", "0");
    engine.check_firewall();
    assert_eq!(backstop(&fake), 0);
    assert!(sink(&fake).is_none() && fake.kernel().routes.is_empty());
    assert!(reasons(&engine).contains(&pool::bridge_name(1)));
    assert_eq!(fake.veths_up(), 1, "no cut");

    // what interfaces made later get counts too
    rp_filter(&fake, &pool::bridge_name(1), "0");
    rp_filter(&fake, "default", "1");
    engine.check_firewall();
    assert_eq!(backstop(&fake), 0);
}

#[test]
fn without_a_network_project_the_machines_routing_is_left_as_it_is() {
    let (fake, engine) = setup();
    engine.sync(desired());
    assert_eq!(backstop(&fake), 2);
    engine.sync(Wanted::default());
    assert_eq!(backstop(&fake), 0);
    assert!(sink(&fake).is_none());
}

// --- one failed read (owner decision 2026-12-05) -----------------------------

#[test]
fn one_quick_failed_read_is_read_again_and_said() {
    // FAIL-1, FAIL-2: both an `nft` and an `ip` read
    for read in ["nft -j list tables", "ip -j -4 rule show"] {
        let (fake, engine, _spaces, _) = two_connected();
        engine.events.drain();
        fake.kernel().failing_once.push(read.into());
        engine.check_firewall();
        assert_eq!(
            (fake.veths_up(), bridges_up(&fake)),
            (2, 2),
            "{read}: no cut"
        );
        let events = engine.events.drain();
        assert_eq!(events.len(), 1, "{read}: {events:?}");
        assert_eq!(events[0].kind, Kind::Warning);
        assert!(events[0].reason.contains(read), "{}", events[0].reason);
        assert_eq!(events[0].net_id, None, "the machine's, not an owner's");
    }
}

#[test]
fn a_read_that_keeps_failing_cuts_and_is_not_said_over_and_over() {
    let (fake, engine, _spaces, _) = two_connected();
    engine.events.drain();
    fake.fail("list tables");
    engine.check_firewall();
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (0, 0), "cut");
    engine.check_firewall();
    engine.check_firewall();
    let again = engine.events.drain();
    assert_eq!(beginning(&again, "A read of").len(), 1, "{again:?}");
}

#[test]
fn a_failed_read_that_was_slow_is_not_tried_again() {
    // never after a timeout: the check holds up everything else meanwhile
    let (fake, engine, _spaces, _) = two_connected();
    fake.kernel().log.clear();
    fake.kernel().failing_once.push("list tables".into());
    fake.kernel().failure_takes = std::time::Duration::from_millis(1100);
    engine.check_firewall();
    assert_eq!((fake.veths_up(), bridges_up(&fake)), (0, 0), "cut");
    let log = fake.kernel().log.clone();
    let first = log.iter().position(|c| c.contains("list tables")).unwrap();
    assert!(log[first + 1].starts_with("ip "), "cut at once: {log:?}");
}

#[test]
fn a_cut_names_another_program_only_when_a_change_was_seen() {
    let said = |break_it: &dyn Fn(&Fake)| {
        let (fake, engine, _spaces, _) = two_connected();
        engine.events.drain();
        break_it(&fake);
        engine.check_firewall();
        assert_eq!(fake.veths_up(), 0, "cut");
        let refusal = engine.attach(&key("db"), netns().as_fd()).unwrap_err();
        let mut text = refusal;
        for e in engine.events.drain() {
            text = format!("{text}\n{} {}", e.reason, e.suggested_fix);
        }
        text
    };
    let unread = said(&|f| f.fail("list table"));
    let unrouted = said(&|f| {
        f.kernel().ip_rules.clear();
        f.fail("rule add");
    });
    for text in [&unread, &unrouted] {
        assert!(!text.contains("another program"), "{text}");
        assert!(
            !text.contains("what else changes this machine's firewall"),
            "{text}"
        );
    }
    assert!(unrouted.contains("routing rules"), "{unrouted}");
    assert!(!unrouted.contains("firewall rules lost"), "{unrouted}");
    let removed = said(&|f| {
        f.kernel().table = None;
        f.fail("conntrack -D"); // so that it stays cut
    });
    assert!(
        removed.contains("had been removed by another program"),
        "{removed}"
    );
}

#[test]
fn another_interface_that_appears_with_the_dummy_is_said_and_left_alone() {
    // loading the kernel's `dummy` module makes `dummy0` unless numdummies=0
    let (fake, engine) = setup();
    fake.kernel().dummy_module_adds = true;
    assert!(applied(&engine.sync(desired())));
    let said = reasons(&engine);
    assert!(
        said.contains("dummy0") && said.contains("numdummies"),
        "{said}"
    );
    assert!(sink(&fake).is_some());
    engine.check_firewall();
    engine.teardown().unwrap();
    assert!(fake.kernel().links.contains_key("dummy0"), "not glassbox's");
    assert!(fake.position("dev dummy0").is_none(), "never touched");
}

#[test]
fn the_proxy_reload_result_is_confirmed_refused_or_awaited() {
    // §6: a failed reload becomes a problem naming the host; a confirmed one is
    // remembered for I6 (c); a result for another proposal confirms nothing.
    let dir = std::env::temp_dir().join(format!("paddock-proxy-engine-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fake = Arc::new(Fake::default());
    let engine = Engine::new(
        fake,
        Arc::new(EventSink::new(1000, false)),
        Config {
            serve_names: false,
            proxy_uid: Some(33),
            ingress_file: Some(dir.join("proposed.caddy")),
            proxy_result: Some(dir.join("result")),
            ..Config::default()
        },
    );
    let mut served = desired();
    served.ingress = vec![(
        1,
        Ingress {
            project: "p".into(),
            box_name: "web".into(),
            port: 80,
            route: Route::Http {
                hostname: "a.example.com".into(),
            },
        },
    )];
    engine.sync(served.clone());
    let generation = engine.proxy_proposed().unwrap();
    assert!(dir.join("routes.json").exists());
    let result = |generation: &str, outcome: &str| {
        std::fs::write(
            dir.join("result"),
            format!(
                r#"{{"generation":"{generation}","result":"{outcome}","message":"no way","dropped":[]}}"#
            ),
        )
        .unwrap();
        engine.reconcile();
    };
    result("other", "ok");
    assert_eq!(engine.proxy_confirmed(), None);
    result(&generation, "failed");
    let problems = engine.status().problems;
    assert!(
        problems
            .iter()
            .any(|p| p.reason.contains("a.example.com") && p.reason.contains("no way")),
        "{problems:?}"
    );
    assert_eq!(engine.proxy_confirmed(), None);
    result(&generation, "ok");
    assert_eq!(engine.proxy_confirmed(), Some(generation));
    assert!(!engine
        .status()
        .problems
        .iter()
        .any(|p| p.what == "proxy reload"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn without_a_proxy_user_the_trouble_is_said_and_nothing_is_opened() {
    // FAIL-2, FAIL-3, NET-6: the unit leaves the flag out when the user is missing
    let fake = Arc::new(Fake::default());
    let engine = Engine::new(
        fake,
        Arc::new(EventSink::new(1000, false)),
        Config {
            serve_names: false,
            proxy_uid: None,
            ..Config::default()
        },
    );
    let mut served = desired();
    served.ingress = vec![(
        1,
        Ingress {
            project: "p".into(),
            box_name: "web".into(),
            port: 80,
            route: Route::Http {
                hostname: "a.example.com".into(),
            },
        },
    )];
    engine.sync(served);
    let problems = engine.status().problems;
    assert!(
        problems.iter().any(|p| p.what == "proxy user"),
        "{problems:?}"
    );
}
