//! What the module reads about the machine. It reports what it needs and
//! changes nothing (SEC-5).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde_json::Value;

use crate::model::Protocol;
use crate::pool::Net;
use crate::system::{self, System, Tool, ToolError};
use crate::{routing, TABLE};

/// One requirement of the machine and whether it is met.
pub use paddock_api::plugin::Check;

fn check(name: &str, ok: bool, detail: impl Into<String>, fix: &str) -> Check {
    Check {
        name: name.to_string(),
        ok,
        detail: detail.into(),
        suggested_fix: if ok { String::new() } else { fix.to_string() },
    }
}

/// Checks the host. `routing` is true when something declared needs the
/// machine to forward packets.
pub fn checks(system: &dyn System, routing: bool) -> Vec<Check> {
    let mut out = Vec::new();
    for (tool, argument) in [
        (Tool::Ip, "-V"),
        (Tool::Tc, "-V"),
        (Tool::Bridge, "-V"),
        (Tool::Nft, "--version"),
        (Tool::Conntrack, "--version"),
    ] {
        let result = system.run(tool, &[argument], None, None);
        out.push(check(
            &format!("tool {}", tool.program()),
            result.is_ok(),
            match result {
                Ok(v) => v.trim().to_string(),
                Err(e) => e.to_string(),
            },
            "Install the iproute2, nftables and conntrack (conntrack-tools) packages.",
        ));
    }
    if routing {
        let fix = "Ask the machine's administrator to enable IPv4 forwarding \
                   (sysctl net.ipv4.ip_forward=1, kept in /etc/sysctl.d). glassbox never \
                   changes this itself.";
        out.push(match system.read("/proc/sys/net/ipv4/ip_forward") {
            Ok(v) if v.trim() == "1" => check("ip forwarding", true, "enabled", fix),
            Ok(_) => check(
                "ip forwarding",
                false,
                "The machine does not forward IPv4, so boxes cannot reach each other or \
                 the outside, and port forwarding does not work.",
                fix,
            ),
            Err(e) => check(
                "ip forwarding",
                false,
                format!("It cannot be seen whether the machine forwards IPv4: {e}"),
                fix,
            ),
        });
    }
    out.push(firewall(system, routing));
    out
}

/// Conflicts with the routing backstop (phase 2 design §5).
pub fn routing_checks(system: &dyn System, pool: Net, own: &[String]) -> [Check; 2] {
    let fix = "Stop the other program from using that mark bit (0x40000000), or remove its rule.";
    let mark = match routing::mark_users(system, pool) {
        Ok(users) if users.is_empty() => check(
            "routing mark",
            true,
            "No routing rule or nftables rule of another program uses glassbox's mark bit.",
            fix,
        ),
        Ok(users) => check(
            "routing mark",
            false,
            format!(
                "The packet mark bit glassbox uses is also used by {}, so box traffic may be \
                 forwarded or stopped wrongly.",
                users.join(", ")
            ),
            fix,
        ),
        Err(e) => check(
            "routing mark",
            false,
            format!("It cannot be seen whether another program uses glassbox's mark bit: {e}"),
            fix,
        ),
    };
    let fix = "Move that network out of 10.213.0.0/16.";
    let range = match routing::overlapping(system, pool, own) {
        Ok(others) if others.is_empty() => check(
            "address range",
            true,
            format!("No other network of the machine is inside {pool}."),
            fix,
        ),
        Ok(others) => check(
            "address range",
            false,
            format!(
                "This machine has another network inside glassbox's address range {pool}: {}. \
                 What it forwards from there is stopped.",
                others
                    .iter()
                    .map(Net::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            fix,
        ),
        Err(e) => check(
            "address range",
            false,
            format!("The machine's networks cannot be read: {e}"),
            fix,
        ),
    };
    [mark, range]
}

/// Other firewall chains that refuse by default also apply to boxes.
fn firewall(system: &dyn System, routing: bool) -> Check {
    let fix = "Allow traffic of interfaces named gbp* and gbv* in that firewall (for example \
               in ufw, firewalld or Docker's rules). glassbox does not change other firewall \
               rules.";
    let listing = match system::json(system, Tool::Nft, &["-j", "list", "chains"]) {
        Ok(v) => v,
        Err(e) => {
            return check(
                "other firewalls",
                false,
                format!("Other firewall rules could not be read: {e}"),
                fix,
            )
        }
    };
    let blocking = blocking_chains(&listing, routing);
    if blocking.is_empty() {
        check(
            "other firewalls",
            true,
            "No other nftables chain refuses by default (rules made with the old iptables \
             interface are not visible here).",
            fix,
        )
    } else {
        check(
            "other firewalls",
            false,
            format!(
                "These firewall chains refuse traffic by default and may block boxes: {}.",
                blocking.join(", ")
            ),
            fix,
        )
    }
}

fn blocking_chains(listing: &Value, routing: bool) -> Vec<String> {
    listing["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o.get("chain"))
        .filter(|c| !(c["family"] == "inet" && c["table"] == TABLE))
        .filter(|c| c["policy"] == "drop")
        .filter(|c| c["hook"] == "input" || (routing && c["hook"] == "forward"))
        .map(|c| {
            let text = |v: &Value| v.as_str().unwrap_or("?").to_string();
            format!(
                "{} {} {}",
                text(&c["family"]),
                text(&c["table"]),
                text(&c["name"])
            )
        })
        .collect()
}

/// The machine's resolvers, from the text of `/etc/resolv.conf`.
pub fn resolvers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            // an interface suffix (`%eth0`) is not understood
            words.next()?.parse::<IpAddr>().ok()
        })
        .map(|ip| SocketAddr::new(ip, 53))
        .take(3)
        .collect()
}

/// Networks the machine already uses, ignoring glassbox's own interfaces.
pub fn used_networks(system: &dyn System, own: &[String]) -> Result<Vec<Net>, ToolError> {
    let ours = |dev: &Value| dev.as_str().is_some_and(|d| own.iter().any(|o| o == d));
    let mut out = Vec::new();
    for link in system::json(system, Tool::Ip, &["-j", "-4", "address", "show"])?
        .as_array()
        .into_iter()
        .flatten()
    {
        if ours(&link["ifname"]) {
            continue;
        }
        for a in link["addr_info"].as_array().into_iter().flatten() {
            let (Some(local), Some(len)) = (a["local"].as_str(), a["prefixlen"].as_u64()) else {
                continue;
            };
            if let Ok(address) = local.parse::<Ipv4Addr>() {
                out.push(Net::new(address, len.min(32) as u8));
            }
        }
    }
    for route in system::json(
        system,
        Tool::Ip,
        &["-j", "-4", "route", "show", "table", "all"],
    )?
    .as_array()
    .into_iter()
    .flatten()
    {
        if ours(&route["dev"]) {
            continue;
        }
        // "default" does not parse and so does not count
        if let Some(net) = route["dst"].as_str().and_then(Net::parse) {
            if net.len > 0 {
                out.push(net);
            }
        }
    }
    Ok(out)
}

/// The machine's own addresses that ingress listens on when none are named.
pub fn addresses(system: &dyn System, own: &[String]) -> Result<Vec<Ipv4Addr>, ToolError> {
    let listing = system::json(system, Tool::Ip, &["-j", "-4", "address", "show"])?;
    let mut out: Vec<Ipv4Addr> = listing
        .as_array()
        .into_iter()
        .flatten()
        .filter(|l| {
            l["ifname"]
                .as_str()
                .is_some_and(|d| !own.iter().any(|o| o == d))
        })
        .flat_map(|l| l["addr_info"].as_array().into_iter().flatten())
        .filter_map(|a| a["local"].as_str()?.parse::<Ipv4Addr>().ok())
        .filter(|a| !a.is_loopback())
        .collect();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Whether a program of the machine already receives on a port. Forwarding it
/// to a box would take it away from that program.
pub fn port_in_use(system: &dyn System, port: u16, protocol: Protocol) -> std::io::Result<bool> {
    let files: [&str; 2] = match protocol {
        Protocol::Tcp => ["/proc/net/tcp", "/proc/net/tcp6"],
        Protocol::Udp => ["/proc/net/udp", "/proc/net/udp6"],
    };
    for (i, file) in files.iter().enumerate() {
        let text = match system.read(file) {
            Ok(t) => t,
            // a machine without IPv6 has no second file
            Err(e) if i == 1 && e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if listening(&text, port, protocol) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn listening(table: &str, port: u16, protocol: Protocol) -> bool {
    table.lines().skip(1).any(|line| {
        let mut words = line.split_whitespace();
        let (Some(local), Some(state)) = (words.nth(1), words.nth(1)) else {
            return false;
        };
        let at_port = local
            .rsplit_once(':')
            .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
            == Some(port);
        // 0A is "listening"; UDP has no such state
        at_port && (protocol == Protocol::Udp || state == "0A")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_resolvers() {
        let r = resolvers("# x\nnameserver 127.0.0.53\nsearch a\nnameserver ::1\nnameserver x\n");
        assert_eq!(
            r,
            [
                "127.0.0.53:53".parse().unwrap(),
                "[::1]:53".parse::<SocketAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn finds_listening_ports() {
        let table = "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A 0\n   1: 0100007F:1F90 0100007F:9999 01 0\n";
        assert!(listening(table, 22, Protocol::Tcp));
        assert!(!listening(table, 8080, Protocol::Tcp), "only a connection");
        assert!(listening(table, 8080, Protocol::Udp));
        assert!(!listening(table, 23, Protocol::Tcp));
    }

    #[test]
    fn reports_other_chains_that_refuse() {
        let listing = json!({"nftables": [
            {"chain": {"family": "ip", "table": "filter", "name": "FORWARD",
                       "hook": "forward", "policy": "drop"}},
            {"chain": {"family": "inet", "table": "glassbox", "name": "x",
                       "hook": "forward", "policy": "drop"}},
            {"chain": {"family": "inet", "table": "fw", "name": "in",
                       "hook": "input", "policy": "accept"}},
        ]});
        assert_eq!(blocking_chains(&listing, true), ["ip filter FORWARD"]);
        assert!(blocking_chains(&listing, false).is_empty());
    }
}
