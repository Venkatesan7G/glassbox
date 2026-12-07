//! The desired state of the network, sent whole by the core (REL-2, REL-3,
//! REL-4: the core keeps it; the network module keeps nothing durable).
//!
//! Moved here from `paddock-network/src/model.rs` (phase 2 design §1.3, H1):
//! the core owns it and the module uses it, so both validate with the same
//! code. [`Project::validate`] checks one network project alone, which is what
//! the core's admission and the module's per-project apply need (§1.5).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Every `/24` of the pool `10.213.0.0/16` (STATUS Decisions 2026-11-29).
pub const POOL_SUBNETS: usize = 256;
/// `/24`s of the pool that only root's projects may hold (§1.5, H6): users
/// other than root together hold at most `POOL_SUBNETS - ROOT_RESERVED_SUBNETS`.
/// Enforced by the core's admission, never by this validator.
pub const ROOT_RESERVED_SUBNETS: usize = 32;
/// Tied to the pool (API request N6): with fewer, users other than root could
/// fill the whole machine below their own limits and root would lose its
/// reserve. Per-user limits are the core's admission (§1.5).
pub const MAX_PROJECTS: usize = POOL_SUBNETS;
pub const MAX_BOXES: usize = 200;
pub const MAX_RULES: usize = 64;
pub const MAX_PORTS: usize = 16;
pub const MAX_INGRESS: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Desired {
    #[serde(default)]
    pub projects: Vec<Project>,
    #[serde(default)]
    pub ingress: Vec<Ingress>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub name: String,
    /// The `/24` given to this project earlier, if any (kept by the core).
    #[serde(default)]
    pub subnet: Option<Ipv4Addr>,
    #[serde(default)]
    pub boxes: Vec<BoxDef>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxDef {
    /// DNS name. Replicas share a name and differ in `instance` (NET-3).
    pub name: String,
    #[serde(default)]
    pub instance: u8,
    /// The address given to this box earlier, if any.
    #[serde(default)]
    pub address: Option<Ipv4Addr>,
    /// Boxes of the same project this box may open connections to (NET-4).
    #[serde(default)]
    pub needs: Vec<Need>,
    /// Outside names this box may reach (NET-5). Empty: none.
    #[serde(default)]
    pub egress: Vec<Egress>,
    /// Ports of this box its owner's user may reach from the machine (I9,
    /// API request N11), in the order the project file writes them. Absent
    /// on the wire when empty, so a module of an earlier build still reads it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listens: Vec<Listen>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    pub port: u16,
    #[serde(default)]
    pub protocol: Protocol,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Need {
    #[serde(rename = "box")]
    pub box_name: String,
    /// Empty: every TCP and UDP port of that box.
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    /// `api.example.com`, or `*.example.com` for names below `example.com`.
    pub domain: String,
    /// At least one port; there is no "every port".
    pub ports: Vec<u16>,
    #[serde(default)]
    pub protocol: Protocol,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ingress {
    pub project: String,
    #[serde(rename = "box")]
    pub box_name: String,
    /// Port inside the box.
    pub port: u16,
    pub route: Route,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Route {
    /// Through the machine's reverse proxy, with automatic TLS (NET-6).
    Http { hostname: String },
    /// Address translation for other protocols (NET-6).
    Forward {
        host_port: u16,
        #[serde(default)]
        protocol: Protocol,
        /// Addresses of the machine to listen on. Empty: all of them.
        #[serde(default)]
        addresses: Vec<Ipv4Addr>,
    },
}

/// One box of one project.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BoxKey {
    pub project: String,
    pub name: String,
    #[serde(default)]
    pub instance: u8,
}

impl std::fmt::Display for BoxKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}.{}", self.project, self.name, self.instance)
    }
}

/// Box and project names: the same rule as the core's.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A lowercase host name of at least two labels, without a trailing dot.
pub fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                })
        })
        // an address is not a name; the last label is never all digits
        && name
            .rsplit('.')
            .next()
            .is_some_and(|l| !l.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether an egress rule for `pattern` covers `name` (both lowercase).
pub fn domain_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(parent) => name
            .strip_suffix(parent)
            .is_some_and(|head| head.len() > 1 && head.ends_with('.')),
        None => pattern == name,
    }
}

fn check_ports(ports: &[u16], what: &str) -> Result<(), String> {
    if ports.len() > MAX_PORTS {
        return Err(format!("{what} lists more than {MAX_PORTS} ports"));
    }
    if ports.contains(&0) {
        return Err(format!("{what} lists port 0"));
    }
    Ok(())
}

impl Project {
    /// Refuses anything in this one project that cannot be turned into rules
    /// exactly (H1: one project's error never blocks another's).
    pub fn validate(&self) -> Result<(), String> {
        let p = self;
        if !valid_name(&p.name) {
            return Err(format!("invalid project name {:?}", p.name));
        }
        if p.boxes.len() > MAX_BOXES {
            return Err(format!(
                "project {} has more than {MAX_BOXES} boxes",
                p.name
            ));
        }
        let mut boxes = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for b in &p.boxes {
            let at = format!("box {} of project {}", b.name, p.name);
            if !valid_name(&b.name) {
                return Err(format!("invalid box name {:?}", b.name));
            }
            if !boxes.insert((b.name.as_str(), b.instance)) {
                return Err(format!("{at} is listed twice"));
            }
            if let Some(a) = b.address {
                if !addresses.insert(a) {
                    return Err(format!("address {a} is given to two boxes"));
                }
            }
            if b.needs.len() > MAX_RULES
                || b.egress.len() > MAX_RULES
                || b.listens.len() > MAX_RULES
            {
                return Err(format!("{at} has more than {MAX_RULES} rules"));
            }
            let mut listens = BTreeSet::new();
            for l in &b.listens {
                if l.port == 0 {
                    return Err(format!("{at} listens on port 0"));
                }
                if !listens.insert(l) {
                    return Err(format!(
                        "{at} lists port {}/{} twice",
                        l.port,
                        l.protocol.name()
                    ));
                }
            }
            for n in &b.needs {
                if !valid_name(&n.box_name) {
                    return Err(format!("{at} needs an invalid name {:?}", n.box_name));
                }
                check_ports(&n.ports, &at)?;
            }
            for e in &b.egress {
                let plain = e.domain.strip_prefix("*.").unwrap_or(&e.domain);
                if !valid_domain(plain) {
                    return Err(format!(
                        "{at}: {:?} is not a host name such as api.example.com",
                        e.domain
                    ));
                }
                if plain == "box" || plain.ends_with(".box") {
                    return Err(format!(
                        "{at}: {} is a box name, which is allowed with needs",
                        e.domain
                    ));
                }
                if e.ports.is_empty() {
                    return Err(format!("{at}: {} lists no port", e.domain));
                }
                check_ports(&e.ports, &at)?;
            }
        }
        Ok(())
    }
}

impl Desired {
    /// Refuses anything that cannot be turned into rules exactly. The caller
    /// keeps the previous state when this fails (FAIL-2).
    pub fn validate(&self) -> Result<(), String> {
        if self.projects.len() > MAX_PROJECTS {
            return Err(format!("more than {MAX_PROJECTS} projects"));
        }
        let mut projects = BTreeSet::new();
        for p in &self.projects {
            if !valid_name(&p.name) {
                return Err(format!("invalid project name {:?}", p.name));
            }
            if !projects.insert(p.name.as_str()) {
                return Err(format!("project {} is listed twice", p.name));
            }
            p.validate()?;
        }
        self.validate_ingress()
    }

    fn validate_ingress(&self) -> Result<(), String> {
        if self.ingress.len() > MAX_INGRESS {
            return Err(format!("more than {MAX_INGRESS} ingress routes"));
        }
        let mut hostnames: BTreeMap<&str, (&str, &str, u16)> = BTreeMap::new();
        let mut forwards = BTreeSet::new();
        for i in &self.ingress {
            let known = self
                .projects
                .iter()
                .any(|p| p.name == i.project && p.boxes.iter().any(|b| b.name == i.box_name));
            if !known {
                return Err(format!(
                    "ingress names box {} of project {}, which does not exist",
                    i.box_name, i.project
                ));
            }
            if i.port == 0 {
                return Err("ingress names port 0".into());
            }
            match &i.route {
                Route::Http { hostname } => {
                    if !valid_domain(hostname) || hostname.contains('_') {
                        return Err(format!("{hostname:?} is not a valid public host name"));
                    }
                    let target = (i.project.as_str(), i.box_name.as_str(), i.port);
                    if hostnames
                        .insert(hostname, target)
                        .is_some_and(|old| old != target)
                    {
                        return Err(format!("{hostname} is routed to two places"));
                    }
                }
                Route::Forward {
                    host_port,
                    protocol,
                    addresses,
                } => {
                    if *host_port == 0 {
                        return Err("ingress listens on port 0".into());
                    }
                    if addresses.len() > MAX_PORTS {
                        return Err("ingress lists too many addresses".into());
                    }
                    if addresses
                        .iter()
                        .any(|a| a.is_unspecified() || a.is_loopback() || a.is_multicast())
                    {
                        return Err("ingress cannot listen on that address".into());
                    }
                    // One target per port keeps the meaning unambiguous.
                    if !forwards.insert((*host_port, *protocol)) {
                        return Err(format!(
                            "port {host_port}/{} is forwarded twice",
                            protocol.name()
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn boxes(&self) -> impl Iterator<Item = (BoxKey, &BoxDef)> {
        self.projects.iter().flat_map(|p| {
            p.boxes.iter().map(move |b| {
                (
                    BoxKey {
                        project: p.name.clone(),
                        name: b.name.clone(),
                        instance: b.instance,
                    },
                    b,
                )
            })
        })
    }

    pub fn find(&self, key: &BoxKey) -> Option<&BoxDef> {
        self.projects
            .iter()
            .find(|p| p.name == key.project)?
            .boxes
            .iter()
            .find(|b| b.name == key.name && b.instance == key.instance)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn parse(json: &str) -> Desired {
        serde_json::from_str(json).unwrap()
    }

    fn invalid(json: &str) -> bool {
        serde_json::from_str::<Desired>(json).map_or(true, |d| d.validate().is_err())
    }

    #[test]
    fn accepts_a_normal_project() {
        let d = parse(
            r#"{"projects":[{"name":"shop","boxes":[
                {"name":"web","needs":[{"box":"db","ports":[5432]}],
                 "egress":[{"domain":"api.stripe.com","ports":[443]}]},
                {"name":"db"},{"name":"db","instance":1}]}],
               "ingress":[{"project":"shop","box":"web","port":5000,
                           "route":{"type":"http","hostname":"shop.example.com"}}]}"#,
        );
        d.validate().unwrap();
        assert_eq!(d.boxes().count(), 3);
    }

    #[test]
    fn listens_is_optional_on_the_wire() {
        // N11: absent reads as none; none is not written, so a module of an
        // earlier build (deny_unknown_fields) still reads the state.
        let d = parse(
            r#"{"projects":[{"name":"p","boxes":[{"name":"a",
                "listens":[{"port":5000},{"port":53,"protocol":"udp"},{"port":53}]},
                {"name":"b"}]}]}"#,
        );
        d.validate().unwrap();
        let a = &d.projects[0].boxes[0];
        assert_eq!(
            a.listens,
            [
                Listen {
                    port: 5000,
                    protocol: Protocol::Tcp
                },
                Listen {
                    port: 53,
                    protocol: Protocol::Udp
                },
                Listen {
                    port: 53,
                    protocol: Protocol::Tcp
                },
            ]
        );
        assert!(d.projects[0].boxes[1].listens.is_empty());
        let wire = serde_json::to_string(&d).unwrap();
        assert_eq!(wire.matches("listens").count(), 1, "{wire}");
        assert_eq!(parse(&wire), d);
    }

    #[test]
    fn refuses_what_it_cannot_enforce_exactly() {
        let one = |inner: &str| format!(r#"{{"projects":[{{"name":"p","boxes":[{inner}]}}]}}"#);
        for bad in [
            one(r#"{"name":"A"}"#),
            one(r#"{"name":"a"},{"name":"a"}"#),
            one(r#"{"name":"a","egres":[]}"#),
            one(r#"{"name":"a","egress":[{"domain":"x.com","ports":[]}]}"#),
            one(r#"{"name":"a","egress":[{"domain":"x.com","ports":[0]}]}"#),
            one(r#"{"name":"a","egress":[{"domain":"*","ports":[443]}]}"#),
            one(r#"{"name":"a","egress":[{"domain":"*.com","ports":[443]}]}"#),
            one(r#"{"name":"a","egress":[{"domain":"10.0.0.1","ports":[443]}]}"#),
            one(r#"{"name":"a","egress":[{"domain":"db.p.box","ports":[443]}]}"#),
            one(r#"{"name":"a","egress":[{"domain":"x.com\n{","ports":[443]}]}"#),
            one(r#"{"name":"a","address":"10.0.0.2"},{"name":"b","address":"10.0.0.2"}"#),
            // N11: port 0, twice, another protocol, unknown fields, too many
            one(r#"{"name":"a","listens":[{"port":0}]}"#),
            one(r#"{"name":"a","listens":[{"port":80},{"port":80,"protocol":"tcp"}]}"#),
            one(r#"{"name":"a","listens":[{"port":80,"protocol":"sctp"}]}"#),
            one(r#"{"name":"a","listens":[{"port":80,"to":81}]}"#),
            one(r#"{"name":"a","listens":[{"port":65536}]}"#),
            one(&format!(
                r#"{{"name":"a","listens":[{}]}}"#,
                (1..=MAX_RULES + 1)
                    .map(|p| format!(r#"{{"port":{p}}}"#))
                    .collect::<Vec<_>>()
                    .join(",")
            )),
            r#"{"projects":[{"name":"p"},{"name":"p"}]}"#.to_string(),
            r#"{"ingress":[{"project":"p","box":"a","port":1,"route":{"type":"http","hostname":"a.com"}}]}"#.to_string(),
        ] {
            assert!(invalid(&bad), "{bad}");
        }
    }

    #[test]
    fn ingress_host_names_cannot_inject_proxy_configuration() {
        for hostname in [
            "a.com {",
            "a.com\nrespond",
            "*.a.com",
            "a_b.com",
            "a",
            ":80",
        ] {
            let d = Desired {
                projects: vec![Project {
                    name: "p".into(),
                    subnet: None,
                    boxes: vec![BoxDef {
                        name: "a".into(),
                        instance: 0,
                        address: None,
                        needs: vec![],
                        egress: vec![],
                        listens: vec![],
                    }],
                }],
                ingress: vec![Ingress {
                    project: "p".into(),
                    box_name: "a".into(),
                    port: 80,
                    route: Route::Http {
                        hostname: hostname.into(),
                    },
                }],
            };
            assert!(d.validate().is_err(), "{hostname:?}");
        }
    }

    #[test]
    fn wildcard_covers_only_names_below() {
        assert!(domain_matches("a.com", "a.com"));
        assert!(!domain_matches("a.com", "x.a.com"));
        assert!(domain_matches("*.a.com", "x.a.com"));
        assert!(domain_matches("*.a.com", "y.x.a.com"));
        assert!(!domain_matches("*.a.com", "a.com"));
        assert!(!domain_matches("*.a.com", ".a.com"));
        assert!(!domain_matches("*.a.com", "xa.com"));
        assert!(!domain_matches("*.a.com", "a.com.evil.net"));
    }
}
