//! The backstop under the firewall table (phase 2 design §5; SEC-5, decision D
//! as widened by the owner 2026-12-04): two routing rules, both limited to the
//! pool. The table marks what boxes send; without the mark, and not sent by the
//! machine itself, a packet from the pool meets a routing table whose only route
//! is a default to a dummy interface, which discards everything. So without the
//! firewall table nothing of a box is forwarded, also while the module is not
//! running. A route, not `blackhole`, because the reverse-path filter in loose
//! mode looks the box's address up without the mark and needs to find one.
//!
//! In strict mode (`rp_filter` 1) it needs the route to lead back where the
//! packet came from, so allowed traffic would be dropped: the backstop is then
//! left out. No `rp_filter` is ever written.
//!
//! shortcut: a rule of another program with a priority before these two that
//! has a route for the packet wins over them, and a `tc` filter another program
//! puts on the dummy interface could send its packets on; neither is looked for.

use std::io;

use serde_json::Value;

use crate::pool::Net;
use crate::system::{self, System, Tool, ToolError};
use crate::{host, TABLE};

/// The packet mark of what a box sent, set by the table in prerouting.
pub const MARK: u32 = 0x4000_0000;
/// The dummy interface. Not `gb*`: those are bridges and box interfaces.
pub const SINK: &str = "glassbox-sink";
const SINK_LABEL: &str = "glassbox:sink";
/// Priority of the rule for the machine's own packets, which comes first.
const LOCAL: u64 = 10212;
/// Priority of the backstop, and the number of its routing table.
const DROP: u64 = 10213;
const ROUTES: &str = "10213";

/// What [`ensure`] found or did.
pub enum Backstop {
    /// In place; what had to be added, and other dummy interfaces that
    /// appeared while the interface was made.
    InPlace {
        added: Vec<&'static str>,
        beside: Vec<String>,
    },
    /// Left out and taken away, because `rp_filter` is strict there.
    Strict(String),
}

fn error(message: String) -> ToolError {
    ToolError {
        command: format!("glassbox's routing rules ({TABLE})"),
        message,
    }
}

fn ip(system: &dyn System, args: &[&str]) -> Result<(), ToolError> {
    system.run(Tool::Ip, args, None, None).map(|_output| ())
}

fn listed(system: &dyn System, args: &[&str]) -> Result<Vec<Value>, ToolError> {
    let listing = system::json(system, Tool::Ip, args)?;
    listing
        .as_array()
        .cloned()
        .ok_or_else(|| error(format!("`ip {}` gave no list", args.join(" "))))
}

fn rules(system: &dyn System) -> Result<Vec<Value>, ToolError> {
    listed(system, &["-j", "-4", "rule", "show"])
}

fn links(system: &dyn System) -> Result<Vec<Value>, ToolError> {
    listed(system, &["-d", "-j", "link", "show"])
}

fn from_pool(rule: &Value, priority: u64, pool: Net) -> bool {
    rule["priority"] == priority
        && rule["src"] == pool.base.to_string()
        && rule["srclen"] == pool.len
}

fn is_local(rule: &Value, pool: Net) -> bool {
    from_pool(rule, LOCAL, pool)
        && rule["iif"] == "lo"
        && rule["table"] == "main"
        && rule["fwmark"].is_null()
}

fn is_drop(rule: &Value, pool: Net) -> bool {
    from_pool(rule, DROP, pool)
        && rule["fwmark"] == "0"
        && rule["fwmask"] == format!("{MARK:#x}")
        && rule["table"] == ROUTES
        && rule["not"].is_null()
}

/// Whether a rule is one of the two.
pub fn ours(rule: &Value, pool: Net) -> bool {
    is_local(rule, pool) || is_drop(rule, pool)
}

/// Whether the interface of the dummy's name is glassbox's: a dummy with its
/// label, or one left behind half made (no label yet, never switched on).
fn sink_is_ours(link: &Value) -> bool {
    let label = link["ifalias"].as_str().unwrap_or("");
    link["linkinfo"]["info_kind"] == "dummy"
        && (label == SINK_LABEL || (label.is_empty() && !flag(link, "UP")))
}

fn flag(link: &Value, name: &str) -> bool {
    link["flags"]
        .as_array()
        .is_some_and(|f| f.iter().any(|v| v == name))
}

/// Whether the default to the dummy interface is in the backstop's table. Any
/// other route there would let unmarked packets through: an error (FAIL-2).
fn routed(system: &dyn System) -> Result<bool, ToolError> {
    // all tables: asking for one that does not exist yet is an error
    let listing = listed(system, &["-j", "-4", "route", "show", "table", "all"])?;
    let mut found = false;
    for route in listing.iter().filter(|r| r["table"] == ROUTES) {
        let unicast = route["type"].is_null() || route["type"] == "unicast";
        if unicast
            && route["dst"] == "default"
            && route["dev"] == SINK
            && route["gateway"].is_null()
        {
            found = true;
        } else {
            return Err(error(format!(
                "routing table {ROUTES} holds a route that is not glassbox's, to {}",
                route["dst"].as_str().unwrap_or("?")
            )));
        }
    }
    Ok(found)
}

/// One interface's `rp_filter`; `None` when it has just gone.
fn rp_filter(system: &dyn System, name: &str) -> Result<Option<u32>, ToolError> {
    let path = format!("/proc/sys/net/ipv4/conf/{name}/rp_filter");
    match system.read(&path) {
        Ok(text) => text
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| error(format!("{path} holds no number"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error(format!("{path} cannot be read ({e})"))),
    }
}

/// Where the effective reverse-path filter, the larger of `all` and the
/// interface's own, is strict. Interfaces in a bridge route nothing themselves.
fn strict(system: &dyn System, links: &[Value]) -> Result<Option<String>, ToolError> {
    let all = rp_filter(system, "all")?
        .ok_or_else(|| error("this machine's rp_filter cannot be read".into()))?;
    let routing = links
        .iter()
        .filter(|l| l["master"].is_null())
        .filter_map(|l| l["ifname"].as_str())
        .filter(|name| *name != "lo" && *name != SINK);
    // `default`: what a bridge made later gets
    for name in std::iter::once("default").chain(routing) {
        if rp_filter(system, name)?.is_some_and(|own| own.max(all) == 1) {
            return Ok(Some(match name {
                "default" => "interfaces made from now on".into(),
                _ => format!("interface {name}"),
            }));
        }
    }
    Ok(None)
}

/// Networks the machine itself has inside the pool, whose forwarded traffic the
/// backstop would drop.
pub fn overlapping(system: &dyn System, pool: Net, own: &[String]) -> Result<Vec<Net>, ToolError> {
    let mut found: Vec<Net> = host::used_networks(system, own)?
        .into_iter()
        .filter(|n| n.len >= pool.len && pool.overlaps(n))
        .collect();
    found.sort_by_key(|n| (n.base, n.len));
    found.dedup();
    Ok(found)
}

/// Puts what is missing in place. Never over another network of the machine
/// (`own`: glassbox's interfaces), and never on another's interface.
pub fn ensure(system: &dyn System, pool: Net, own: &[String]) -> Result<Backstop, ToolError> {
    let links = links(system)?;
    if let Some(place) = strict(system, &links)? {
        remove(system, pool)?;
        return Ok(Backstop::Strict(place));
    }
    let sink = links.iter().find(|l| l["ifname"] == SINK);
    if sink.is_some_and(|l| !sink_is_ours(l)) {
        return Err(error(format!(
            "an interface named {SINK} exists that glassbox did not make"
        )));
    }
    // NOARP and no multicast: nothing is asked or announced on it
    let good = sink.is_some_and(|l| {
        l["ifalias"] == SINK_LABEL
            && flag(l, "UP")
            && flag(l, "NOARP")
            && !flag(l, "MULTICAST")
            && l["master"].is_null()
    });
    let present = rules(system)?;
    let local = present.iter().any(|r| is_local(r, pool));
    let drop = present.iter().any(|r| is_drop(r, pool));
    let route = routed(system)?;
    let mut added = Vec::new();
    let mut beside = Vec::new();
    if good && local && drop && route {
        return Ok(Backstop::InPlace { added, beside });
    }
    if !drop {
        let others = overlapping(system, pool, own)?;
        if !others.is_empty() {
            let names: Vec<String> = others.iter().map(|n| n.to_string()).collect();
            return Err(error(format!(
                "this machine has another network inside glassbox's address range {pool}: {}",
                names.join(", ")
            )));
        }
    }
    let pool = pool.to_string();
    // the machine's own packets first: the backstop alone would stop them
    if !local {
        ip(
            system,
            &[
                "-4", "rule", "add", "priority", "10212", "from", &pool, "iif", "lo", "lookup",
                "main",
            ],
        )?;
        added.push("the rule for the machine's own packets");
    }
    if !good {
        let set = |rest: &[&str]| {
            let mut args = vec!["link", "set", "dev", SINK];
            args.extend_from_slice(rest);
            ip(system, &args)
        };
        if sink.is_none() {
            ip(system, &["link", "add", "name", SINK, "type", "dummy"])?;
            // loading the `dummy` driver makes `dummy0` unless the machine sets
            // numdummies=0. Not glassbox's to remove (SEC-5): the caller says it.
            beside = self::links(system)?
                .iter()
                .filter(|l| l["linkinfo"]["info_kind"] == "dummy")
                .filter_map(|l| l["ifname"].as_str())
                .filter(|name| *name != SINK && !links.iter().any(|l| l["ifname"] == *name))
                .map(String::from)
                .collect();
        }
        // the label first: it is what says the interface is glassbox's
        set(&["alias", SINK_LABEL])?;
        if sink.is_some_and(|l| !l["master"].is_null()) {
            set(&["nomaster"])?;
        }
        // before it is on, so that it never gets an IPv6 address
        set(&["addrgenmode", "none"])?;
        set(&["arp", "off"])?;
        set(&["multicast", "off"])?;
        set(&["up"])?;
        added.push("the interface unmarked box packets go into");
    }
    // an interface that was off has lost its route
    if !route || !good {
        ip(
            system,
            &[
                "-4", "route", "replace", "default", "dev", SINK, "table", ROUTES,
            ],
        )?;
        if !route {
            added.push("the route into it");
        }
    }
    if !drop {
        let mark = format!("0/{MARK:#x}");
        ip(
            system,
            &[
                "-4", "rule", "add", "priority", "10213", "from", &pool, "fwmark", &mark, "lookup",
                ROUTES,
            ],
        )?;
        added.push("the backstop rule");
    }
    Ok(Backstop::InPlace { added, beside })
}

/// Takes both rules and the dummy interface (and with it the route) away again;
/// what is not there, or not glassbox's, is left.
pub fn remove(system: &dyn System, pool: Net) -> Result<(), ToolError> {
    let present = rules(system)?;
    let range = pool.to_string();
    let mark = format!("0/{MARK:#x}");
    // the backstop first: without the other rule it would stop the machine.
    // Named in full: another program's rule may have the same priority.
    if present.iter().any(|r| is_drop(r, pool)) {
        ip(
            system,
            &[
                "-4", "rule", "delete", "priority", "10213", "from", &range, "fwmark", &mark,
                "lookup", ROUTES,
            ],
        )?;
    }
    if present.iter().any(|r| is_local(r, pool)) {
        ip(
            system,
            &[
                "-4", "rule", "delete", "priority", "10212", "from", &range, "iif", "lo", "lookup",
                "main",
            ],
        )?;
    }
    if links(system)?
        .iter()
        .any(|l| l["ifname"] == SINK && sink_is_ours(l))
    {
        ip(system, &["link", "delete", "dev", SINK])?;
    }
    Ok(())
}

/// Whether a value anywhere below holds a number with glassbox's bit.
fn has_bit(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.as_u64().is_some_and(|n| n & u64::from(MARK) != 0),
        Value::Array(a) => a.iter().any(has_bit),
        Value::Object(o) => o.values().any(has_bit),
        _ => false,
    }
}

/// Whether a statement reads or sets the packet mark with a number that holds
/// the bit.
fn marks_bit(expression: &Value) -> bool {
    let about_mark = expression
        .to_string()
        .contains(r#"{"meta":{"key":"mark"}}"#);
    about_mark && has_bit(expression)
}

fn hex(value: &Value) -> Option<u32> {
    let text = value.as_str()?;
    match text.strip_prefix("0x") {
        Some(digits) => u32::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Who else uses glassbox's mark bit: routing rules, and nftables rules outside
/// glassbox's table (rules made with the old iptables interface do not show).
pub fn mark_users(system: &dyn System, pool: Net) -> Result<Vec<String>, ToolError> {
    let mut found = Vec::new();
    for rule in rules(system)?.iter().filter(|r| !ours(r, pool)) {
        let Some(value) = hex(&rule["fwmark"]) else {
            continue;
        };
        // without a mask the whole mark is compared
        let mask = hex(&rule["fwmask"]);
        if value & MARK != 0 || mask.is_some_and(|m| m != u32::MAX && m & MARK != 0) {
            found.push(format!(
                "the routing rule at priority {}",
                rule["priority"].as_u64().unwrap_or(0)
            ));
        }
    }
    // terse: without the elements of sets, which can be many
    let ruleset = system::json(system, Tool::Nft, &["-j", "-t", "list", "ruleset"])?;
    for rule in ruleset["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o.get("rule"))
        .filter(|r| !(r["family"] == "inet" && r["table"] == TABLE))
    {
        if rule["expr"].as_array().into_iter().flatten().any(marks_bit) {
            found.push(format!(
                "a rule of the nftables table {} {}",
                rule["family"].as_str().unwrap_or("?"),
                rule["table"].as_str().unwrap_or("?")
            ));
        }
    }
    found.dedup();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pool() -> Net {
        Net::new("10.213.0.0".parse().unwrap(), 16)
    }

    #[test]
    fn only_the_two_exact_rules_count_as_ours() {
        let local = json!({"priority": 10212, "src": "10.213.0.0", "srclen": 16,
                           "iif": "lo", "table": "main"});
        let drop = json!({"priority": 10213, "src": "10.213.0.0", "srclen": 16,
                          "fwmark": "0", "fwmask": "0x40000000", "table": "10213"});
        assert!(ours(&local, pool()) && ours(&drop, pool()));
        for (rule, field, other) in [
            (&local, "iif", json!("eth0")),
            (&local, "table", json!("5")),
            (&local, "srclen", json!(8)),
            (&drop, "fwmask", json!("0x1")),
            (&drop, "table", json!("main")),
            (&drop, "priority", json!(30000)),
        ] {
            let mut changed = rule.clone();
            changed[field] = other;
            assert!(!ours(&changed, pool()), "{changed}");
        }
    }

    #[test]
    fn only_a_labelled_or_half_made_dummy_is_ours() {
        let dummy = |alias: &str, flags: &[&str]| json!({"ifalias": alias, "flags": flags, "linkinfo": {"info_kind": "dummy"}});
        assert!(sink_is_ours(&dummy(SINK_LABEL, &["UP"])));
        assert!(sink_is_ours(&dummy("", &["NOARP"])));
        assert!(!sink_is_ours(&dummy("", &["UP"])));
        assert!(!sink_is_ours(&dummy("other", &[])));
        assert!(!sink_is_ours(
            &json!({"ifalias": SINK_LABEL, "linkinfo": {"info_kind": "bridge"}})
        ));
    }

    #[test]
    fn a_mark_with_the_bit_is_seen_and_others_are_not() {
        let mark = json!({"meta": {"key": "mark"}});
        assert!(marks_bit(
            &json!({"mangle": {"key": mark, "value": 0x4000_0000_u32}})
        ));
        assert!(!marks_bit(
            &json!({"mangle": {"key": mark, "value": 0x4000}})
        ));
        // a large number that is not about the mark
        assert!(!marks_bit(&json!({"match": {"right": 0x4000_0000_u32}})));
    }
}
