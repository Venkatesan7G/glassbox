//! The project file `glassbox.yaml` (phase 2 design §4.1): what may connect,
//! for all boxes of one project, written by the user.
//!
//! ```yaml
//! format: 1
//! boxes:
//!   web:
//!     needs: [api]                     # every port of api
//!     replicas: 2
//!     ingress:
//!       - shop.example.com
//!       - { port: 2222, to: 22 }
//!   api:
//!     needs: [{ box: db, ports: [5432] }]
//!     egress:
//!       - api.stripe.com               # TCP 443 when no port is given
//!       - smtp.example.com:587
//!       - dns.example.net:853/udp      # UDP only when written
//!   db: {}
//! ```
//!
//! The file is hostile input (it may be written by anyone who can write the
//! folder, an agent included): the bounded reader of [`crate::yaml`] refuses
//! anchors, aliases, tags and oversized input; anything unknown or
//! unexpected refuses the whole file (FAIL-2). **An error never repeats the
//! file's content** beyond the line number and the offending key (H3: the
//! file may be a link to a secret, read by someone with more rights).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::error::{quote, ProblemKind};
pub use crate::types::{Listen, Proto};
use crate::yaml::{self, Node, Value};

/// The file's name in a project folder.
pub const PROJECT_FILE: &str = "glassbox.yaml";
/// The only format version.
pub const PROJECT_FORMAT: &str = "1";
/// Largest project file.
pub const MAX_PROJECT_BYTES: usize = 256 * 1024;
/// root, `boxes`, a box, a list, a `{box, ports}` entry, its `ports`.
const MAX_DEPTH: usize = 6;
/// The same limits as the network model (`paddock_api::plugin::model`), so
/// that a file this accepts is never refused there for its size.
pub const MAX_BOXES: usize = 200;
pub const MAX_RULES: usize = 64;
pub const MAX_PORTS: usize = 16;
pub const MAX_REPLICAS: u8 = 16;
/// An egress line without a port (STATUS Decisions 2026-12-01, E5).
pub const DEFAULT_EGRESS_PORT: u16 = 443;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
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

/// `needs`: another box of this project this box may connect to (NET-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Need {
    pub box_name: String,
    /// Empty: every TCP and UDP port of that box.
    pub ports: Vec<u16>,
}

/// One outside-access line (NET-5); the port is filled in (E5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Egress {
    /// Lowercase host name, or `*.` and one.
    pub domain: String,
    pub port: u16,
    pub protocol: Protocol,
}

/// One way in from outside (NET-6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ingress {
    /// HTTPS through the proxy to the box's first listening port.
    Http { hostname: String },
    /// A forwarded machine port.
    Forward {
        port: u16,
        to: u16,
        protocol: Protocol,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxDecl {
    pub needs: Vec<Need>,
    /// NET-3: copies of this one box; 1 when not written.
    pub replicas: u8,
    pub egress: Vec<Egress>,
    pub ingress: Vec<Ingress>,
    /// Ports the box listens on, as the run spec writes them (`5000`,
    /// `53/udp`), in the order written: the box owner's user reaches them
    /// from the machine (I9, N11), and ingress takes the first (§4.1).
    pub listens: Vec<Listen>,
}

/// A checked project file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectFile {
    pub boxes: BTreeMap<String, BoxDecl>,
}

impl ProjectFile {
    /// Whether the file mentions `name` so that it gets a network (phase 2
    /// design §2, OD-E): it needs, is needed, or has egress, ingress or
    /// listens (its owner reaches it over the network, I9). A box the file
    /// does not mention keeps loopback only.
    pub fn wired(&self, name: &str) -> bool {
        let own = self.boxes.get(name).is_some_and(|b| {
            !b.needs.is_empty()
                || !b.egress.is_empty()
                || !b.ingress.is_empty()
                || !b.listens.is_empty()
        });
        own || self
            .boxes
            .values()
            .any(|b| b.needs.iter().any(|n| n.box_name == name))
    }
}

/// Why a project file was refused: where, and what to do (USE-3). Never
/// holds the file's content beyond the line and the offending key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectError {
    pub line: Option<usize>,
    /// The field where it is, such as `boxes.web.egress[1]`. Keys only.
    pub field: String,
    pub reason: String,
    pub fix: String,
}

impl fmt::Display for ProjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PROJECT_FILE}")?;
        if let Some(line) = self.line {
            write!(f, ", line {line}")?;
        }
        if !self.field.is_empty() {
            write!(f, ", {}", self.field)?;
        }
        write!(f, ": {}", self.reason)
    }
}

impl std::error::Error for ProjectError {}

fn refuse(
    line: Option<usize>,
    field: &str,
    reason: impl Into<String>,
    fix: impl Into<String>,
) -> ProjectError {
    ProjectError {
        line,
        field: field.to_string(),
        reason: reason.into(),
        fix: fix.into(),
    }
}

/// Box and project names: the core's rule (`paddock_api::util::valid_name`).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A host name in canonical form (L11): lowercase ASCII, at least two
/// labels, no trailing dot, internationalized names only as `xn--`, the last
/// label never all digits (an address is not a name). `underscore` allows
/// `_` in labels (outbound names only).
pub fn canonical_host(name: &str, underscore: bool) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b == b'-'
                        || (underscore && b == b'_')
                })
        })
        && name
            .rsplit('.')
            .next()
            .is_some_and(|l| !l.bytes().all(|b| b.is_ascii_digit()))
}

/// Reads and checks a project file. The first problem refuses the whole file.
pub fn parse_project(text: &str) -> Result<ProjectFile, ProjectError> {
    if text.len() > MAX_PROJECT_BYTES {
        return Err(refuse(
            None,
            "",
            format!("the file is larger than {} KiB", MAX_PROJECT_BYTES / 1024),
            "A project file is a short list of boxes; check that this is the right file",
        ));
    }
    let root = yaml::read_nested(text, MAX_DEPTH).map_err(|e| {
        // The reader's own messages may quote the file; only the kind of
        // problem and its line are passed on (H3).
        let first = e.problems.first();
        let line = first.and_then(|p| p.line);
        let reason = match first.map(|p| p.kind) {
            Some(ProblemKind::TooLarge) => "the file is too large",
            Some(ProblemKind::InvalidYaml) => "this is not valid YAML",
            Some(ProblemKind::Duplicate) => "the same name appears twice in one place",
            Some(ProblemKind::NotASpec) => "the file is empty",
            _ => {
                "the file uses a YAML feature glassbox does not accept (anchors, aliases, tags, \
                 several documents, deep nesting, very long text or very many items)"
            }
        };
        refuse(
            line,
            "",
            reason,
            "Write the file as plain fields, lists and text, as in glassbox help",
        )
    })?;
    let entries = map(&root, "")?;
    let mut file = ProjectFile::default();
    let mut boxes_node = None;
    for (key, node) in entries {
        match key.as_str() {
            "format" => {
                let version = text_of(node, "format")?;
                if version != PROJECT_FORMAT {
                    return Err(refuse(
                        Some(node.line),
                        "format",
                        "this glassbox reads format 1 only",
                        "Write format: 1, or update glassbox",
                    ));
                }
            }
            "boxes" => boxes_node = Some(node),
            _ => return Err(unknown(node, "", key)),
        }
    }
    let Some(boxes_node) = boxes_node else {
        return Ok(file);
    };
    let boxes = match &boxes_node.value {
        Value::Null => return Ok(file),
        _ => map(boxes_node, "boxes")?,
    };
    if boxes.len() > MAX_BOXES {
        return Err(refuse(
            Some(boxes_node.line),
            "boxes",
            format!("more than {MAX_BOXES} boxes"),
            "Split the project",
        ));
    }
    for (name, node) in boxes {
        let field = format!("boxes.{}", shown(name));
        if !valid_name(name) {
            return Err(refuse(
                Some(node.line),
                &field,
                "a box name has lowercase letters, digits and '-' only, at most 40",
                "Rename the box",
            ));
        }
        file.boxes.insert(name.clone(), box_decl(node, &field)?);
    }
    check_needs(&file, boxes)?;
    Ok(file)
}

/// Only keys are ever shown, and only keys of the form of a name: a whole
/// line of a secret file reads as one key (`root:$6$...:::`), so anything
/// else is not repeated (H3).
fn shown(key: &str) -> String {
    if valid_name(key) {
        let quoted = quote(key);
        quoted[1..quoted.len() - 1].to_string()
    } else {
        "(a field whose name is not shown)".to_string()
    }
}

fn unknown(node: &Node, at: &str, key: &str) -> ProjectError {
    let field = if at.is_empty() {
        shown(key)
    } else {
        format!("{at}.{}", shown(key))
    };
    refuse(
        Some(node.line),
        &field,
        "this field is not part of the project file",
        "Remove it; the fields are format and boxes, and per box needs, replicas, egress, \
         ingress and listens",
    )
}

fn map<'a>(node: &'a Node, field: &str) -> Result<&'a [(String, Node)], ProjectError> {
    match &node.value {
        Value::Map(entries) => Ok(entries),
        _ => Err(refuse(
            Some(node.line),
            field,
            "a list of named fields is expected here",
            "Write name: value lines here",
        )),
    }
}

fn list<'a>(node: &'a Node, field: &str) -> Result<&'a [Node], ProjectError> {
    match &node.value {
        Value::List(items) => Ok(items),
        Value::Null => Ok(&[]),
        _ => Err(refuse(
            Some(node.line),
            field,
            "a list is expected here",
            "Write it as [a, b] or as lines starting with -",
        )),
    }
}

fn text_of<'a>(node: &'a Node, field: &str) -> Result<&'a str, ProjectError> {
    match &node.value {
        Value::Text(t) => Ok(t),
        _ => Err(refuse(
            Some(node.line),
            field,
            "a single value is expected here",
            "Write one value",
        )),
    }
}

fn number(node: &Node, field: &str, what: &str, min: u32, max: u32) -> Result<u32, ProjectError> {
    let text = text_of(node, field)?;
    let ok = !text.is_empty() && text.len() <= 5 && text.bytes().all(|b| b.is_ascii_digit());
    match text.parse::<u32>() {
        Ok(n) if ok && (min..=max).contains(&n) => Ok(n),
        _ => Err(refuse(
            Some(node.line),
            field,
            format!("this is not {what} from {min} to {max}"),
            format!("Write {what} from {min} to {max}"),
        )),
    }
}

fn port(node: &Node, field: &str) -> Result<u16, ProjectError> {
    number(node, field, "a port", 1, 65535).map(|p| p as u16)
}

fn box_decl(node: &Node, field: &str) -> Result<BoxDecl, ProjectError> {
    let mut decl = BoxDecl {
        needs: Vec::new(),
        replicas: 1,
        egress: Vec::new(),
        ingress: Vec::new(),
        listens: Vec::new(),
    };
    let entries = match &node.value {
        Value::Null => return Ok(decl),
        _ => map(node, field)?,
    };
    for (key, value) in entries {
        let at = format!("{field}.{key}");
        match key.as_str() {
            "needs" => decl.needs = needs(value, &at)?,
            "replicas" => {
                decl.replicas =
                    number(value, &at, "a number of copies", 1, MAX_REPLICAS.into())? as u8
            }
            "egress" => decl.egress = egress(value, &at)?,
            "ingress" => decl.ingress = ingress(value, &at)?,
            "listens" => decl.listens = listens(value, &at)?,
            _ => return Err(unknown(value, field, key)),
        }
    }
    Ok(decl)
}

fn too_many(node: &Node, field: &str, n: usize) -> Result<(), ProjectError> {
    if n > MAX_RULES {
        return Err(refuse(
            Some(node.line),
            field,
            format!("more than {MAX_RULES} lines"),
            "Keep the list shorter",
        ));
    }
    Ok(())
}

fn needs(node: &Node, field: &str) -> Result<Vec<Need>, ProjectError> {
    let items = list(node, field)?;
    too_many(node, field, items.len())?;
    let mut out: Vec<Need> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("{field}[{i}]");
        let need = match &item.value {
            Value::Text(name) => Need {
                box_name: name.clone(),
                ports: Vec::new(),
            },
            Value::Map(entries) => {
                let mut name = None;
                let mut ports = Vec::new();
                for (key, value) in entries {
                    match key.as_str() {
                        "box" => name = Some(text_of(value, &format!("{at}.box"))?.to_string()),
                        "ports" => {
                            let pat = format!("{at}.ports");
                            let list = list(value, &pat)?;
                            if list.len() > MAX_PORTS {
                                return Err(refuse(
                                    Some(item.line),
                                    &pat,
                                    format!("more than {MAX_PORTS} ports"),
                                    "Leave ports out to allow every port of that box",
                                ));
                            }
                            for p in list {
                                let p = port(p, &pat)?;
                                if ports.contains(&p) {
                                    return Err(refuse(
                                        Some(item.line),
                                        &pat,
                                        "a port is listed twice",
                                        "List each port once",
                                    ));
                                }
                                ports.push(p);
                            }
                        }
                        _ => return Err(unknown(value, &at, key)),
                    }
                }
                let Some(box_name) = name else {
                    return Err(refuse(
                        Some(item.line),
                        &at,
                        "the box it needs is not named",
                        "Write { box: <name>, ports: [<port>] }",
                    ));
                };
                Need { box_name, ports }
            }
            _ => {
                return Err(refuse(
                    Some(item.line),
                    &at,
                    "each line names a box, or is { box: <name>, ports: [...] }",
                    "Write the name of a box of this file",
                ))
            }
        };
        if out.iter().any(|n| n.box_name == need.box_name) {
            return Err(refuse(
                Some(item.line),
                &at,
                "the same box is needed twice",
                "Name each box once, with all its ports",
            ));
        }
        out.push(need);
    }
    Ok(out)
}

/// `needs` only between boxes of this file, never a box itself (I3).
fn check_needs(file: &ProjectFile, nodes: &[(String, Node)]) -> Result<(), ProjectError> {
    for (name, decl) in &file.boxes {
        let line = nodes.iter().find(|(n, _)| n == name).map(|(_, n)| n.line);
        for need in &decl.needs {
            let field = format!("boxes.{}.needs", shown(name));
            if need.box_name == *name {
                return Err(refuse(
                    line,
                    &field,
                    "a box cannot need itself",
                    "Remove that line",
                ));
            }
            if !file.boxes.contains_key(&need.box_name) {
                return Err(refuse(
                    line,
                    &field,
                    "it names a box that is not in this file",
                    "Add that box under boxes, or remove the line; boxes of other projects \
                     cannot be reached",
                ));
            }
        }
    }
    Ok(())
}

/// One egress entry as written (`api.example.com`, `x.example.com:587`,
/// `x.example.com:853/udp`), with the default port filled in (E5).
pub fn egress_entry(text: &str) -> Result<Egress, &'static str> {
    let (rest, protocol) = match text.rsplit_once('/') {
        Some((rest, "udp")) => (rest, Protocol::Udp),
        Some((rest, "tcp")) => (rest, Protocol::Tcp),
        Some(_) => return Err("the protocol after / is tcp or udp"),
        None => (text, Protocol::Tcp),
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, p)) => {
            let ok = !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit());
            match p.parse::<u16>() {
                Ok(n) if ok && n > 0 => (host, n),
                _ => return Err("the port after : is a number from 1 to 65535"),
            }
        }
        None if protocol == Protocol::Udp => return Err("an outbound UDP line needs its port"),
        None => (rest, DEFAULT_EGRESS_PORT),
    };
    let plain = host.strip_prefix("*.").unwrap_or(host);
    if plain.parse::<std::net::IpAddr>().is_ok()
        || plain.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || host.starts_with('[')
    {
        return Err("outbound access is given to host names, never to addresses");
    }
    if !canonical_host(plain, true) || plain.split('.').count() < 2 {
        return Err(
            "this is not a host name in lowercase, without a trailing dot (international names \
             in their xn-- form)",
        );
    }
    if plain == "box" || plain.ends_with(".box") {
        return Err("box names are reached with needs, not egress");
    }
    Ok(Egress {
        domain: host.to_string(),
        port,
        protocol,
    })
}

impl Egress {
    /// The line's identity for asking and approving (§4.4): a changed port
    /// or protocol is another line.
    pub fn line(&self) -> String {
        format!(
            "egress {}:{}/{}",
            self.domain,
            self.port,
            self.protocol.name()
        )
    }
}

impl Ingress {
    /// What the administrator assigns for it (I7, OD-B): the host name, or
    /// the machine's port as `2222/tcp`; see [`assignment_key`].
    pub fn key(&self) -> String {
        match self {
            Ingress::Http { hostname } => hostname.clone(),
            Ingress::Forward { port, protocol, .. } => format!("{port}/{}", protocol.name()),
        }
    }

    /// The line's identity, as [`Egress::line`]: `ingress shop.example.com`
    /// or `ingress 2222:22/tcp` (machine port, box port).
    pub fn line(&self) -> String {
        match self {
            Ingress::Http { hostname } => format!("ingress {hostname}"),
            Ingress::Forward { port, to, protocol } => {
                format!("ingress {port}:{to}/{}", protocol.name())
            }
        }
    }
}

/// A public host name or a machine port as the administrator types it for
/// `glassbox ingress assign` (I7), in canonical form (L11): a lowercase
/// ASCII host name without a trailing dot, international names only as
/// `xn--`, no wildcard; or `port[/tcp|/udp]` as `2222/tcp`. Never repeats
/// the input.
pub fn assignment_key(text: &str) -> Result<String, &'static str> {
    if text.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        let (port, protocol) = match text.split_once('/') {
            Some((p, "tcp")) => (p, Protocol::Tcp),
            Some((p, "udp")) => (p, Protocol::Udp),
            Some(_) => return Err("the protocol after / is tcp or udp"),
            None => (text, Protocol::Tcp),
        };
        let ok =
            port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && !port.starts_with('0');
        return match port.parse::<u16>() {
            Ok(p) if ok && p > 0 => Ok(format!("{p}/{}", protocol.name())),
            _ => Err("a port is a number from 1 to 65535"),
        };
    }
    if text.contains('*') {
        return Err("a public host name cannot be a wildcard");
    }
    if !canonical_host(text, false) {
        return Err(
            "this is not a public host name in lowercase, without a trailing dot (international \
             names in their xn-- form)",
        );
    }
    Ok(text.to_string())
}

impl Need {
    /// The line's identity, as [`Egress::line`].
    pub fn line(&self) -> String {
        if self.ports.is_empty() {
            format!("needs {}", self.box_name)
        } else {
            let ports: Vec<String> = self.ports.iter().map(u16::to_string).collect();
            format!("needs {}:{}", self.box_name, ports.join(","))
        }
    }
}

/// A line as a person types it after the box name (`egress api.example.com`,
/// `egress x.example.com:853/udp`, `needs db`, `needs db:5432`), in the form
/// [`Egress::line`] and [`Need::line`] give. Never repeats the input.
pub fn canonical_line(text: &str) -> Result<String, &'static str> {
    let mut words = text.split_whitespace();
    let (Some(kind), Some(what), None) = (words.next(), words.next(), words.next()) else {
        return Err("a line is egress <host name>[:port][/udp], or needs <box>");
    };
    match kind {
        "egress" => egress_entry(what).map(|e| e.line()),
        // `ingress shop.example.com`, `ingress 2222:22/tcp`, `ingress 2222`.
        "ingress" => {
            let (ports, protocol) = match what.rsplit_once('/') {
                Some((p, "tcp")) => (p, Protocol::Tcp),
                Some((p, "udp")) => (p, Protocol::Udp),
                Some(_) => return Err("the protocol after / is tcp or udp"),
                None => (what, Protocol::Tcp),
            };
            if !ports.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                return assignment_key(what).map(|h| format!("ingress {h}"));
            }
            let (from, to) = ports.split_once(':').unwrap_or((ports, ports));
            let port = |p: &str| {
                assignment_key(p)
                    .ok()
                    .and_then(|k| k.split_once('/').and_then(|(n, _)| n.parse::<u16>().ok()))
                    .ok_or("a port is a number from 1 to 65535")
            };
            Ok(Ingress::Forward {
                port: port(from)?,
                to: port(to)?,
                protocol,
            }
            .line())
        }
        "needs" => {
            let (name, ports) = match what.split_once(':') {
                Some((name, list)) => {
                    let mut ports = Vec::new();
                    for p in list.split(',') {
                        let ok =
                            !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit());
                        match p.parse::<u16>() {
                            Ok(n) if ok && n > 0 => ports.push(n),
                            _ => return Err("a port is a number from 1 to 65535"),
                        }
                    }
                    (name, ports)
                }
                None => (what, Vec::new()),
            };
            if !valid_name(name) {
                return Err("needs names a box");
            }
            Ok(Need {
                box_name: name.to_string(),
                ports,
            }
            .line())
        }
        _ => Err("a line is egress <host name>[:port][/udp], or needs <box>"),
    }
}

fn egress(node: &Node, field: &str) -> Result<Vec<Egress>, ProjectError> {
    let items = list(node, field)?;
    too_many(node, field, items.len())?;
    let mut out: Vec<Egress> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("{field}[{i}]");
        let text = text_of(item, &at)?;
        let bad = |reason: &str| {
            refuse(
                Some(item.line),
                &at,
                reason.to_string(),
                "Write a host name such as api.example.com, optionally with :port and /udp",
            )
        };
        let line = egress_entry(text).map_err(bad)?;
        if out.contains(&line) {
            return Err(bad("the same line appears twice"));
        }
        out.push(line);
    }
    Ok(out)
}

fn ingress(node: &Node, field: &str) -> Result<Vec<Ingress>, ProjectError> {
    let items = list(node, field)?;
    too_many(node, field, items.len())?;
    let mut out: Vec<Ingress> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("{field}[{i}]");
        let way = match &item.value {
            Value::Text(host) => {
                if host.contains('*') {
                    return Err(refuse(
                        Some(item.line),
                        &at,
                        "a public host name cannot be a wildcard",
                        "Name each host the box answers for",
                    ));
                }
                if !canonical_host(host, false) {
                    return Err(refuse(
                        Some(item.line),
                        &at,
                        "this is not a public host name in lowercase, without a trailing dot \
                         (international names in their xn-- form)",
                        "Write a host name such as shop.example.com",
                    ));
                }
                Ingress::Http {
                    hostname: host.clone(),
                }
            }
            Value::Map(entries) => {
                let mut from = None;
                let mut to = None;
                let mut protocol = Protocol::Tcp;
                for (key, value) in entries {
                    let kat = format!("{at}.{key}");
                    match key.as_str() {
                        "port" => from = Some(port(value, &kat)?),
                        "to" => to = Some(port(value, &kat)?),
                        "protocol" => {
                            protocol = match text_of(value, &kat)? {
                                "tcp" => Protocol::Tcp,
                                "udp" => Protocol::Udp,
                                _ => {
                                    return Err(refuse(
                                        Some(value.line),
                                        &kat,
                                        "the protocol is tcp or udp",
                                        "Write tcp or udp",
                                    ))
                                }
                            }
                        }
                        _ => return Err(unknown(value, &at, key)),
                    }
                }
                let Some(port) = from else {
                    return Err(refuse(
                        Some(item.line),
                        &at,
                        "the machine's port is not given",
                        "Write { port: <machine port>, to: <port in the box> }",
                    ));
                };
                Ingress::Forward {
                    port,
                    to: to.unwrap_or(port),
                    protocol,
                }
            }
            _ => {
                return Err(refuse(
                    Some(item.line),
                    &at,
                    "each line is a host name or { port: <n>, to: <n> }",
                    "Write a host name or a port",
                ))
            }
        };
        if out.contains(&way) {
            return Err(refuse(
                Some(item.line),
                &at,
                "the same line appears twice",
                "Keep one",
            ));
        }
        out.push(way);
    }
    Ok(out)
}

/// `listens: [5000, 53/udp]`: the run spec's form (`port[/tcp|/udp]`, no
/// leading zero), each (port, protocol) once, at most [`MAX_RULES`].
fn listens(node: &Node, field: &str) -> Result<Vec<Listen>, ProjectError> {
    let items = list(node, field)?;
    too_many(node, field, items.len())?;
    let mut out: Vec<Listen> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("{field}[{i}]");
        // The parser's own message quotes the text; never repeated (H3).
        let port = Listen::parse(text_of(item, &at)?).map_err(|_| {
            refuse(
                Some(item.line),
                &at,
                "this is not a port from 1 to 65535 (without a leading zero), optionally with \
                 /tcp or /udp",
                "Write a port such as 5000 or 53/udp",
            )
        })?;
        if out.contains(&port) {
            return Err(refuse(
                Some(item.line),
                &at,
                "the same port is listed twice",
                "List each port once",
            ));
        }
        out.push(port);
    }
    Ok(out)
}

impl Listen {
    /// The line's identity, as [`Egress::line`]: `listens 5000/tcp`.
    pub fn line(&self) -> String {
        format!("listens {}/{}", self.port, self.proto.as_str())
    }
}

/// `glassbox grant <box> egress <entry>` (§4.3, N5): the file's text with
/// one egress line added, comments and layout kept. `None`: the box
/// declares it already. The edit is checked by reading the result back: it
/// must be the old file plus exactly that line, or nothing is changed.
pub fn add_egress(text: &str, box_name: &str, entry: &str) -> Result<Option<String>, ProjectError> {
    let by_hand = |reason: &str| {
        refuse(
            None,
            &format!("boxes.{}.egress", shown(box_name)),
            reason.to_string(),
            "Add the line to glassbox.yaml by hand",
        )
    };
    if !valid_name(box_name) {
        return Err(by_hand(
            "a box name has lowercase letters, digits and '-' only",
        ));
    }
    let line = egress_entry(entry).map_err(by_hand)?;
    let written = match (line.protocol, line.port) {
        (Protocol::Tcp, DEFAULT_EGRESS_PORT) => line.domain.clone(),
        (Protocol::Tcp, port) => format!("{}:{port}", line.domain),
        (Protocol::Udp, port) => format!("{}:{port}/udp", line.domain),
    };
    if text.trim().is_empty() {
        return Ok(Some(format!(
            "format: 1\nboxes:\n  {box_name}:\n    egress: [{written}]\n"
        )));
    }
    let file = parse_project(text)?;
    let mut expected = file.clone();
    let decl = expected
        .boxes
        .entry(box_name.to_string())
        .or_insert(BoxDecl {
            needs: Vec::new(),
            replicas: 1,
            egress: Vec::new(),
            ingress: Vec::new(),
            listens: Vec::new(),
        });
    if decl.egress.contains(&line) {
        return Ok(None);
    }
    decl.egress.push(line);
    let edited = insert_egress(text, box_name, &written)
        .ok_or_else(|| by_hand("glassbox could not find where to add it in this layout"))?;
    // Read back: exactly the old file plus the line, or nothing (FAIL-2).
    match parse_project(&edited) {
        Ok(mut got) => {
            for d in got.boxes.values_mut() {
                d.egress.sort();
            }
            for d in expected.boxes.values_mut() {
                d.egress.sort();
            }
            if got == expected {
                Ok(Some(edited))
            } else {
                Err(by_hand("glassbox could not add it safely in this layout"))
            }
        }
        Err(_) => Err(by_hand("glassbox could not add it safely in this layout")),
    }
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Whether `line` is `<key>:` with only a comment after it.
fn key_line<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.trim_start().strip_prefix(key)?.strip_prefix(':')?;
    let rest = rest.trim();
    (rest.is_empty() || rest.starts_with('#')).then_some(rest)
}

/// The text edit for [`add_egress`]; checked by the caller.
fn insert_egress(text: &str, box_name: &str, written: &str) -> Option<String> {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let blank = |l: &str| l.trim().is_empty() || l.trim_start().starts_with('#');
    let Some(boxes) = lines
        .iter()
        .position(|l| indent(l) == 0 && key_line(l, "boxes").is_some())
    else {
        lines.push(format!("boxes:\n  {box_name}:\n    egress: [{written}]"));
        return Some(lines.join("\n") + "\n");
    };
    // the boxes' own indentation, from the first one
    let step = lines[boxes + 1..]
        .iter()
        .find(|l| !blank(l))
        .map(|l| indent(l))
        .filter(|&i| i > 0)
        .unwrap_or(2);
    let end_of = |start: usize, depth: usize, lines: &[String]| {
        lines[start + 1..]
            .iter()
            .position(|l| !blank(l) && indent(l) <= depth)
            .map_or(lines.len(), |p| start + 1 + p)
    };
    let boxes_end = end_of(boxes, 0, &lines);
    let found = (boxes + 1..boxes_end)
        .find(|&i| indent(&lines[i]) == step && key_line(&lines[i], box_name).is_some());
    let Some(at) = found else {
        // A new box at the end of `boxes`.
        let new = format!(
            "{}{box_name}:\n{}egress: [{written}]",
            " ".repeat(step),
            " ".repeat(step * 2)
        );
        lines.insert(boxes_end, new);
        return Some(lines.join("\n") + "\n");
    };
    let box_end = end_of(at, step, &lines);
    let child = lines[at + 1..box_end]
        .iter()
        .find(|l| !blank(l))
        .map_or(step * 2, |l| indent(l));
    let egress = (at + 1..box_end)
        .find(|&i| indent(&lines[i]) == child && lines[i].trim_start().starts_with("egress:"));
    match egress {
        None => lines.insert(at + 1, format!("{}egress: [{written}]", " ".repeat(child))),
        Some(e) if key_line(&lines[e], "egress").is_some() => {
            // A block list: a new first item, as indented as the others.
            let item = lines[e + 1..box_end]
                .iter()
                .find(|l| !blank(l))
                .filter(|l| l.trim_start().starts_with("- "))
                .map_or(child + 2, |l| indent(l));
            lines.insert(e + 1, format!("{}- {written}", " ".repeat(item)));
        }
        Some(e) => {
            // A one-line list: `egress: [a, b]`, perhaps with a comment.
            let l = &lines[e];
            let open = l.find('[')?;
            let close = l.rfind(']')?;
            let inside = l[open + 1..close].trim();
            let list = if inside.is_empty() {
                written.to_string()
            } else {
                format!("{inside}, {written}")
            };
            lines[e] = format!("{}[{list}]{}", &l[..open], &l[close + 1..]);
        }
    }
    Some(lines.join("\n") + "\n")
}

/// Only the set of keys of a file, for tests and messages.
pub fn box_names(file: &ProjectFile) -> BTreeSet<&str> {
    file.boxes.keys().map(String::as_str).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = "format: 1
boxes:
  web:
    needs: [api]
    replicas: 2
    ingress:
      - shop.example.com
      - { port: 2222, to: 22 }
  api:
    needs: [{ box: db, ports: [5432] }]
    egress:
      - api.stripe.com
      - smtp.example.com:587
      - dns.example.net:853/udp
  db: {}
";

    fn refused(text: &str) -> ProjectError {
        match parse_project(text) {
            Ok(f) => panic!("accepted: {f:?}\n{text}"),
            Err(e) => e,
        }
    }

    #[test]
    fn the_design_example_parses_as_written() {
        let f = parse_project(EXAMPLE).unwrap();
        assert_eq!(box_names(&f), BTreeSet::from(["api", "db", "web"]));
        let web = &f.boxes["web"];
        assert_eq!(web.replicas, 2);
        assert_eq!(
            web.needs,
            vec![Need {
                box_name: "api".into(),
                ports: vec![]
            }]
        );
        assert_eq!(
            web.ingress,
            vec![
                Ingress::Http {
                    hostname: "shop.example.com".into()
                },
                Ingress::Forward {
                    port: 2222,
                    to: 22,
                    protocol: Protocol::Tcp
                }
            ]
        );
        let api = &f.boxes["api"];
        assert_eq!(api.needs[0].ports, vec![5432]);
        assert_eq!(
            api.egress,
            vec![
                Egress {
                    domain: "api.stripe.com".into(),
                    port: 443,
                    protocol: Protocol::Tcp
                },
                Egress {
                    domain: "smtp.example.com".into(),
                    port: 587,
                    protocol: Protocol::Tcp
                },
                Egress {
                    domain: "dns.example.net".into(),
                    port: 853,
                    protocol: Protocol::Udp
                },
            ]
        );
        assert_eq!(f.boxes["db"].replicas, 1);
    }

    #[test]
    fn a_box_is_wired_when_the_file_mentions_it() {
        // OD-E: needs, is needed, egress or ingress.
        let f = parse_project(
            "boxes:\n  a:\n    needs: [b]\n  b:\n  c: {}\n  d:\n    egress: [x.example.com]\n  \
             e:\n    ingress: [e.example.com]\n",
        )
        .unwrap();
        for (name, wired) in [
            ("a", true),
            ("b", true),
            ("c", false),
            ("d", true),
            ("e", true),
        ] {
            assert_eq!(f.wired(name), wired, "{name}");
        }
        assert!(!f.wired("not-in-the-file"));
        assert!(parse_project("format: 1\n").unwrap().boxes.is_empty());
        assert!(parse_project("boxes:\n").unwrap().boxes.is_empty());
    }

    #[test]
    fn anything_unknown_or_unexpected_refuses_the_whole_file() {
        for (text, line) in [
            ("format: 2\n", Some(1)),
            ("formats: 1\n", Some(1)),
            ("boxes:\n  web:\n    need: [api]\n", Some(3)),
            ("boxes:\n  Web: {}\n", Some(2)),
            ("boxes:\n  web:\n    needs: [api]\n", None),
            ("boxes:\n  web:\n    needs: [web]\n", None),
            ("boxes:\n  web:\n    needs: [db, db]\n  db: {}\n", Some(3)),
            (
                "boxes:\n  web:\n    needs: [{ box: db, port: [1] }]\n  db: {}\n",
                Some(3),
            ),
            (
                "boxes:\n  web:\n    needs: [{ ports: [1] }]\n  db: {}\n",
                Some(3),
            ),
            (
                "boxes:\n  web:\n    needs: [{ box: db, ports: [0] }]\n  db: {}\n",
                Some(3),
            ),
            (
                "boxes:\n  web:\n    needs: [{ box: db, ports: [1, 1] }]\n  db: {}\n",
                Some(3),
            ),
            ("boxes:\n  web:\n    replicas: 0\n", Some(3)),
            ("boxes:\n  web:\n    replicas: 17\n", Some(3)),
            ("boxes:\n  web:\n    replicas: two\n", Some(3)),
            ("boxes:\n  web:\n    egress: [10.0.0.1]\n", Some(3)),
            ("boxes:\n  web:\n    egress: ['10.0.0.1:443']\n", Some(3)),
            ("boxes:\n  web:\n    egress: ['[::1]:443']\n", Some(3)),
            ("boxes:\n  web:\n    egress: [Api.Example.com]\n", Some(3)),
            ("boxes:\n  web:\n    egress: [api.example.com.]\n", Some(3)),
            ("boxes:\n  web:\n    egress: [localhost]\n", Some(3)),
            ("boxes:\n  web:\n    egress: ['*']\n", Some(3)),
            ("boxes:\n  web:\n    egress: ['*.com']\n", None),
            ("boxes:\n  web:\n    egress: [db.shop.box]\n", Some(3)),
            ("boxes:\n  web:\n    egress: ['x.example.com:0']\n", Some(3)),
            (
                "boxes:\n  web:\n    egress: ['x.example.com:99999']\n",
                Some(3),
            ),
            (
                "boxes:\n  web:\n    egress: ['x.example.com/udp']\n",
                Some(3),
            ),
            (
                "boxes:\n  web:\n    egress: ['x.example.com:53/icmp']\n",
                Some(3),
            ),
            (
                "boxes:\n  web:\n    egress: [a.example.com, a.example.com]\n",
                Some(3),
            ),
            (
                "boxes:\n  web:\n    egress: ['b\u{fc}cher.example']\n",
                Some(3),
            ),
            ("boxes:\n  web:\n    ingress: ['*.example.com']\n", Some(3)),
            ("boxes:\n  web:\n    ingress: [a_b.example.com]\n", Some(3)),
            ("boxes:\n  web:\n    ingress: [{ to: 22 }]\n", Some(3)),
            (
                "boxes:\n  web:\n    ingress: [{ port: 22, protocol: sctp }]\n",
                Some(3),
            ),
            (
                "boxes:\n  web:\n    ingress: [{ port: 22, host: x }]\n",
                Some(3),
            ),
            ("boxes: [web]\n", Some(1)),
            ("- a\n", Some(1)),
        ] {
            let e = refused(text);
            if let Some(line) = line {
                assert_eq!(e.line, Some(line), "{text}: {e}");
            }
            assert!(!e.fix.is_empty(), "{text}");
        }
        // '*.com' has one label below the wildcard: refused, line unchecked.
    }

    #[test]
    fn hostile_yaml_is_refused() {
        // T16: depth, size, aliases, anchors, tags, several documents.
        for text in [
            "a: &x 1\nb: *x\n".to_string(),
            "boxes: !!map {}\n".into(),
            "format: 1\n---\nformat: 1\n".into(),
            format!(
                "boxes:\n  web:\n    needs: {}{}\n",
                "[".repeat(8),
                "]".repeat(8)
            ),
            format!("# {}\n", "x".repeat(MAX_PROJECT_BYTES)),
            "boxes:\n  a: {}\n  a: {}\n".into(),
            String::new(),
        ] {
            refused(&text);
        }
        let mut many = String::from("boxes:\n");
        for i in 0..=MAX_BOXES {
            many.push_str(&format!("  b{i}: {{}}\n"));
        }
        refused(&many);
    }

    #[test]
    fn errors_never_repeat_the_files_content() {
        // H3: the file may be a link to a secret read with more rights.
        for text in [
            "root:$6$SECRETHASH:19000:0:99999:7:::\n",
            "AWS_SECRET_ACCESS_KEY: x\n",
            "boxes:\n  web:\n    SECRET.TOKEN: x\n",
            "boxes:\n  SECRET.TOKEN: {}\n",
            "boxes:\n  web:\n    egress: [SECRETTOKEN.example.com]\n",
            "boxes:\n  web:\n    egress: ['ghp_SECRETTOKEN']\n",
            "boxes:\n  web:\n    replicas: SECRETTOKEN\n",
            "boxes:\n  web:\n    needs: [SECRETTOKEN]\n",
            "boxes:\n  web:\n    ingress: [SECRETTOKEN]\n",
            "format: SECRETTOKEN\n",
            "a: \"SECRETTOKEN\n",
            "boxes:\n  web: SECRETTOKEN\n",
        ] {
            let e = refused(text);
            let shown = format!("{e} {}", e.fix);
            assert!(!shown.contains("SECRET"), "{text:?} -> {shown}");
        }
    }

    #[test]
    fn lines_have_one_canonical_form() {
        // §4.4: the identity of a line; a changed port or protocol is new.
        let f = parse_project(EXAMPLE).unwrap();
        let api = &f.boxes["api"];
        let lines: Vec<String> = api.egress.iter().map(Egress::line).collect();
        assert_eq!(
            lines,
            [
                "egress api.stripe.com:443/tcp",
                "egress smtp.example.com:587/tcp",
                "egress dns.example.net:853/udp"
            ]
        );
        assert_eq!(api.needs[0].line(), "needs db:5432");
        assert_eq!(f.boxes["web"].needs[0].line(), "needs api");
        for (typed, line) in [
            ("egress api.stripe.com", "egress api.stripe.com:443/tcp"),
            (
                "egress  api.stripe.com:443",
                "egress api.stripe.com:443/tcp",
            ),
            (
                "egress api.stripe.com:443/tcp",
                "egress api.stripe.com:443/tcp",
            ),
            (
                "egress dns.example.net:853/udp",
                "egress dns.example.net:853/udp",
            ),
            ("needs db", "needs db"),
            ("needs db:5432,5433", "needs db:5432,5433"),
            ("ingress shop.example.com", "ingress shop.example.com"),
            ("ingress 2222:22", "ingress 2222:22/tcp"),
            ("ingress 2222", "ingress 2222:2222/tcp"),
            ("ingress 5353:53/udp", "ingress 5353:53/udp"),
        ] {
            assert_eq!(canonical_line(typed).as_deref(), Ok(line), "{typed}");
        }
        for typed in [
            "",
            "egress",
            "egress 10.0.0.1",
            "egress API.example.com",
            "egress x.example.com/udp",
            "egress a.example.com b.example.com",
            // Slice 4: ingress lines are approved too, but only canonical.
            "ingress Shop.example.com",
            "ingress shop.example.com.",
            "ingress *.example.com",
            "ingress 0",
            "ingress 2222:0/tcp",
            "ingress 2222/sctp",
            "needs Db",
            "needs db:0",
            "needs db:x",
        ] {
            assert!(canonical_line(typed).is_err(), "{typed}");
        }
    }

    #[test]
    fn grant_adds_one_egress_line_and_keeps_the_layout() {
        // §4.3, N5: the result reads back as the old file plus the line.
        let add = |text: &str, b: &str, e: &str| add_egress(text, b, e).unwrap().unwrap();
        let block = "# shop\nformat: 1\nboxes:\n  web:   # front\n    egress:\n      - a.example.com  # pay\n  db: {}\n";
        let out = add(block, "web", "b.example.com:8443");
        assert!(out.contains("# pay") && out.contains("# shop") && out.contains("# front"));
        assert!(out.contains("      - b.example.com:8443\n"), "{out}");
        let flow = "boxes:\n  web:\n    needs: [db]\n    egress: [a.example.com]  # x\n  db: {}\n";
        let out = add(flow, "web", "x.example.net:53/udp");
        assert!(
            out.contains("egress: [a.example.com, x.example.net:53/udp]  # x"),
            "{out}"
        );
        let none = "boxes:\n  web:\n    needs: [db]\n  db: {}\n";
        assert!(add(none, "web", "a.example.com").contains("    egress: [a.example.com]\n"));
        assert!(add(none, "api", "a.example.com").contains("  api:\n    egress: [a.example.com]\n"));
        assert!(add("format: 1\n", "web", "a.example.com").contains("boxes:\n  web:\n"));
        assert_eq!(
            add("", "web", "a.example.com"),
            "format: 1\nboxes:\n  web:\n    egress: [a.example.com]\n"
        );
        // Every result parses to the file plus the line (checked inside).
        assert_eq!(
            add_egress(flow, "web", "a.example.com").unwrap(),
            None,
            "declared"
        );
        assert_eq!(add_egress(flow, "web", "a.example.com:443").unwrap(), None);
        // Layouts it does not edit, and bad input: refused, never guessed.
        for (text, entry) in [
            ("boxes:\n  web: {}\n", "a.example.com"),
            (block, "10.0.0.1"),
            (block, "A.example.com"),
            ("boxes: [", "a.example.com"),
        ] {
            assert!(add_egress(text, "web", entry).is_err(), "{text} {entry}");
        }
    }

    #[test]
    fn listens_is_the_run_specs_form_checked_strictly() {
        // N11, I9: order kept (ingress takes the first), TCP unless written.
        let f =
            parse_project("boxes:\n  web:\n    listens: [5000, 53/udp, 8080/tcp, 53]\n").unwrap();
        let lines: Vec<String> = f.boxes["web"].listens.iter().map(Listen::line).collect();
        assert_eq!(
            lines,
            [
                "listens 5000/tcp",
                "listens 53/udp",
                "listens 8080/tcp",
                "listens 53/tcp"
            ]
        );
        assert!(f.wired("web"), "a box with listens gets a network");
        assert!(parse_project("boxes:\n  web:\n    listens: []\n")
            .unwrap()
            .boxes["web"]
            .listens
            .is_empty());
        let many = (1..=MAX_RULES as u16 + 1)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        for bad in [
            "[0]".to_string(),
            "[65536]".into(),
            "[05000]".into(),
            "['5000/sctp']".into(),
            "['5000/']".into(),
            "[-1]".into(),
            "[5000, 5000]".into(),
            "[5000/tcp, 5000]".into(),
            "[{ port: 5000 }]".into(),
            "5000".into(),
            "[SECRETTOKEN]".into(),
            format!("[{many}]"),
        ] {
            let e = refused(&format!("boxes:\n  web:\n    listens: {bad}\n"));
            assert_eq!(e.line, Some(3), "{bad}: {e}");
            assert!(!format!("{e} {}", e.fix).contains("SECRET"), "{bad}: {e}");
        }
    }

    #[test]
    fn assignments_are_canonical_and_match_the_files_lines() {
        // T41, L11, I7: case, trailing dot, Unicode, wildcard, ports per
        // protocol; the key of a file's line is what the admin assigns.
        for (typed, key) in [
            ("shop.example.com", "shop.example.com"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("2222", "2222/tcp"),
            ("2222/tcp", "2222/tcp"),
            ("53/udp", "53/udp"),
        ] {
            assert_eq!(assignment_key(typed).as_deref(), Ok(key), "{typed}");
        }
        for typed in [
            "Shop.example.com",
            "shop.example.com.",
            "b\u{fc}cher.example",
            "*.example.com",
            "shop",
            "10.0.0.1",
            "0",
            "02222",
            "65536",
            "2222/sctp",
            "",
            "shop.example.com\n{",
        ] {
            assert!(assignment_key(typed).is_err(), "{typed:?}");
        }
        let f = parse_project(EXAMPLE).unwrap();
        let keys: Vec<String> = f.boxes["web"].ingress.iter().map(Ingress::key).collect();
        assert_eq!(keys, ["shop.example.com", "2222/tcp"]);
        let lines: Vec<String> = f.boxes["web"].ingress.iter().map(Ingress::line).collect();
        assert_eq!(lines, ["ingress shop.example.com", "ingress 2222:22/tcp"]);
    }

    #[test]
    fn names_are_canonical() {
        // L11
        assert!(canonical_host("shop.example.com", false));
        assert!(canonical_host("xn--bcher-kva.example", false));
        assert!(!canonical_host("Shop.example.com", false));
        assert!(!canonical_host("shop.example.com.", false));
        assert!(!canonical_host("a_b.example.com", false));
        assert!(canonical_host("a_b.example.com", true));
        assert!(!canonical_host("10.0.0.1", false));
        assert!(!canonical_host("example", false));
    }
}
