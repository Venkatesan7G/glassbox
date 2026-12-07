//! Answering the boxes of one project.
//!
//! Box names are answered from the project itself (NET-3). Outside names are
//! answered only if an egress rule of the asking box covers them, and only
//! after the addresses have been allowed for that box (NET-5). Which box is
//! asking follows from the source address, which a box cannot choose (NET-6).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use paddock_api::plugin::NetKey;
use paddock_api::util::{lock, unpoison};
use serde::{Deserialize, Serialize};

use super::wire::{self, Query, Reject};
use crate::events::{now_ms, Class, EventSink, Kind, NetEvent, Throttle};
use crate::model::{domain_matches, Egress};

/// Lifetime of answers about box names.
const BOX_TTL: u32 = 5;
/// Shortest and longest time an outside address stays allowed.
pub const MIN_TTL: u32 = 60;
pub const MAX_TTL: u32 = 3600;
/// Outside addresses used per answer.
const MAX_ADDRESSES: usize = 16;
/// Outside lookups in progress: per box, per owner and altogether. Each owner
/// has a share of its own, so one owner's slow names delay nobody else's (H7,
/// T29).
const PER_BOX: u32 = 8;
const PER_OWNER: u32 = 16;
const OVERALL: u32 = 256;
/// Lookups a box may send per second, and in one burst.
const RATE: f64 = 100.0;
const BURST: f64 = 200.0;
const UPSTREAM_WAIT: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(200);
/// Window in which repeated reports are counted instead of repeated.
pub const REPORT_WINDOW_MS: u64 = 60_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub key: NetKey,
    /// Whose box it is: shares and budgets are per owner (H7).
    pub owner: u32,
    /// Display text (I1).
    pub name: String,
    pub egress: Vec<Egress>,
}

/// What one project's server knows. Each network project, that is each
/// (owner, project), has a zone of its own: no zone holds a name of another
/// (I2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    pub net_id: u32,
    /// The project's name, for `<box>.<project>.box` and for messages.
    pub project: String,
    /// Connected boxes by their address.
    pub clients: HashMap<Ipv4Addr, Client>,
    /// Every declared box name, with the addresses of its connected replicas.
    pub names: HashMap<String, Vec<Ipv4Addr>>,
}

/// Lets a box reach addresses that were resolved for it. Must be done before
/// the answer is sent.
pub trait Allow: Send + Sync {
    fn allow(
        &self,
        key: &NetKey,
        name: &str,
        addresses: &[Ipv4Addr],
        seconds: u32,
    ) -> Result<(), String>;
}

/// What an event is about, kept for the summary of a window.
#[derive(Debug, Clone, Default)]
struct About {
    net_id: Option<u32>,
    net_box: Option<u32>,
    project: String,
    box_name: String,
}

/// State shared by the servers of all projects.
pub struct Shared {
    pub events: Arc<EventSink>,
    pub upstreams: RwLock<Vec<SocketAddr>>,
    throttle: Mutex<Throttle>,
    sources: Mutex<HashMap<String, About>>,
    rates: Mutex<HashMap<NetKey, (f64, Instant)>>,
    /// Lookups in progress per box and per owner.
    running: Mutex<(HashMap<NetKey, u32>, HashMap<u32, u32>)>,
    total: AtomicU32,
    turn: AtomicU32,
}

impl Shared {
    pub fn new(events: Arc<EventSink>, upstreams: Vec<SocketAddr>) -> Shared {
        Shared {
            events,
            upstreams: RwLock::new(upstreams),
            throttle: Mutex::new(Throttle::new(REPORT_WINDOW_MS)),
            sources: Mutex::new(HashMap::new()),
            rates: Mutex::new(HashMap::new()),
            running: Mutex::default(),
            total: AtomicU32::new(0),
            turn: AtomicU32::new(0),
        }
    }

    /// Emits the event unless the same was just reported (TRN-1 without a box
    /// being able to flood the history).
    pub fn report(&self, source: &str, subject: &str, event: NetEvent) {
        let allowed = lock(&self.throttle).allow(source, subject, now_ms());
        if allowed {
            lock(&self.sources).insert(
                source.to_string(),
                About {
                    net_id: event.net_id,
                    net_box: event.net_box,
                    project: event.project.clone(),
                    box_name: event.box_name.clone(),
                },
            );
            self.events.emit(event);
        }
    }

    /// Says how much was held back in finished windows (FAIL-4).
    pub fn summarize(&self, now: u64) {
        // a refilled allowance is the same as none: forget it
        lock(&self.rates)
            .retain(|_, (tokens, last)| *tokens + last.elapsed().as_secs_f64() * RATE < BURST);
        let held = lock(&self.throttle).expire(now);
        for s in held {
            let about = lock(&self.sources).remove(&s.source).unwrap_or_default();
            let who = match (about.box_name.as_str(), about.project.as_str()) {
                ("", "") => "the network".to_string(),
                ("", project) => format!("project {project}"),
                (name, _) => format!("box {name}"),
            };
            let event = NetEvent::new(
                Kind::Warning,
                format!(
                    "In the last minute {} repeated and {} further network reports about {who} \
                     were counted instead of listed.",
                    s.repeats, s.others
                ),
                "Fix the first reported problem; the others usually follow from it.",
            )
            .about(&about.project, &about.box_name)
            .numbered(about.net_id, about.net_box);
            self.events.emit(event);
        }
    }

    fn within_rate(&self, key: &NetKey) -> bool {
        let mut rates = lock(&self.rates);
        let now = Instant::now();
        let (tokens, last) = rates.entry(*key).or_insert((BURST, now));
        *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * RATE).min(BURST);
        *last = now;
        if *tokens < 1.0 {
            return false;
        }
        *tokens -= 1.0;
        true
    }

    fn begin(self: &Arc<Self>, client: &Client) -> Option<Slot> {
        let mut running = lock(&self.running);
        let (boxes, owners) = &mut *running;
        if boxes.get(&client.key).is_some_and(|n| *n >= PER_BOX)
            || owners.get(&client.owner).is_some_and(|n| *n >= PER_OWNER)
            || self.total.load(Ordering::SeqCst) >= OVERALL
        {
            return None;
        }
        *boxes.entry(client.key).or_insert(0) += 1;
        *owners.entry(client.owner).or_insert(0) += 1;
        self.total.fetch_add(1, Ordering::SeqCst);
        Some(Slot {
            shared: self.clone(),
            key: client.key,
            owner: client.owner,
        })
    }
}

/// One outside lookup in progress.
struct Slot {
    shared: Arc<Shared>,
    key: NetKey,
    owner: u32,
}

fn release<K: std::hash::Hash + Eq>(counts: &mut HashMap<K, u32>, key: &K) {
    if let Some(n) = counts.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            counts.remove(key);
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut running = lock(&self.shared.running);
        release(&mut running.0, &self.key);
        release(&mut running.1, &self.owner);
        self.shared.total.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug)]
pub enum Action {
    Silent,
    Reply(Vec<u8>),
    /// Ask outside on behalf of this box.
    Forward(Query, Client),
}

/// Decides what to do with a packet. Does no input or output except events.
pub fn decide(shared: &Shared, zone: &Zone, source: Ipv4Addr, packet: &[u8]) -> Action {
    let Some(client) = zone.clients.get(&source) else {
        shared.report(
            &zone.net_id.to_string(),
            "stranger",
            NetEvent::new(
                Kind::Warning,
                format!("A name lookup from {source}, which is no box, was ignored."),
                "Nothing to do unless this repeats; then check what uses that address.",
            )
            .about(&zone.project, "")
            .numbered(Some(zone.net_id), None),
        );
        return Action::Silent;
    };
    let source_name = client.key.to_string();
    let event = |kind, reason: String, fix: &str| {
        NetEvent::new(kind, reason, fix)
            .about(&zone.project, &client.name)
            .numbered(Some(client.key.net_id), Some(client.key.net_box))
    };
    if !shared.within_rate(&client.key) {
        shared.report(
            &source_name,
            "rate",
            event(
                Kind::Warning,
                format!(
                    "Box {} sends more name lookups than allowed; some are ignored.",
                    client.name
                ),
                "Check the app for a loop that looks up names again and again.",
            ),
        );
        return Action::Silent;
    }
    let query = match wire::parse_query(packet) {
        Ok(q) => q,
        Err(Reject::Silent) => {
            shared.report(
                &source_name,
                "junk",
                event(
                    Kind::Warning,
                    "A packet that is not a name lookup was ignored.".into(),
                    "Check what in the box sends to port 53.",
                ),
            );
            return Action::Silent;
        }
        Err(Reject::Code { id, code, why }) => {
            shared.report(
                &source_name,
                "malformed",
                event(
                    Kind::Warning,
                    format!("A name lookup was refused because it contained {why}."),
                    "Use ordinary host names.",
                ),
            );
            return Action::Reply(wire::error_answer(id, code));
        }
    };
    if query.class != wire::CLASS_IN || query.name.is_empty() {
        shared.report(
            &source_name,
            "class",
            event(
                Kind::Warning,
                "A name lookup of an unusual kind was refused.".into(),
                "Use ordinary host names.",
            ),
        );
        return Action::Reply(wire::answer(&query, wire::REFUSED, &[], 0));
    }

    // box names (NET-3): `<box>` and `<box>.<project>.box`
    let name = query.name.as_str();
    let suffix = format!(".{}.box", zone.project);
    let short = name.strip_suffix(&suffix).unwrap_or(name);
    if !short.contains('.') || name == "box" || name.ends_with(".box") {
        if let Some(addresses) = zone.names.get(short) {
            let mut addresses = addresses.clone();
            // replicas take turns
            if !addresses.is_empty() {
                let turn = shared.turn.fetch_add(1, Ordering::Relaxed) as usize;
                let by = turn % addresses.len();
                addresses.rotate_left(by);
            }
            if query.kind != wire::TYPE_A {
                addresses.clear();
            }
            return Action::Reply(wire::answer(&query, wire::NOERROR, &addresses, BOX_TTL));
        }
        shared.report(
            &source_name,
            name,
            event(
                Kind::DnsNxdomain,
                format!(
                    "Box {} looked up \"{name}\", but this project has no box of that name.",
                    client.name
                ),
                "Check the spelling, or add a box of that name to the project.",
            ),
        );
        return Action::Reply(wire::answer(&query, wire::NXDOMAIN, &[], 0));
    }

    // outside names (NET-5): denied unless a rule covers them
    if !client
        .egress
        .iter()
        .any(|e| domain_matches(&e.domain, name))
    {
        shared.report(
            &source_name,
            name,
            event(
                Kind::DnsBlocked,
                format!(
                    "Box {} tried to look up {name}, which it is not allowed to reach.",
                    client.name
                ),
                &format!(
                    "If the box should reach it, run: glassbox grant {} egress {name}",
                    client.name
                ),
            )
            .class(Class::Neutral),
        );
        return Action::Reply(wire::answer(&query, wire::REFUSED, &[], 0));
    }
    if query.kind != wire::TYPE_A {
        // boxes have no IPv6, and other record types are not passed on
        return Action::Reply(wire::answer(&query, wire::NOERROR, &[], 0));
    }
    Action::Forward(query, client.clone())
}

/// Asks outside, allows the addresses and builds the answer.
pub fn forward(
    shared: &Shared,
    zone_project: &str,
    client: &Client,
    query: &Query,
    allow: &dyn Allow,
) -> Vec<u8> {
    let name = query.name.as_str();
    let source = client.key.to_string();
    let event = |kind, reason: String, fix: &str| {
        NetEvent::new(kind, reason, fix)
            .about(zone_project, &client.name)
            .numbered(Some(client.key.net_id), Some(client.key.net_box))
    };
    let upstreams = shared.upstreams.read().unwrap_or_else(unpoison).clone();
    let failed = |reason: String| {
        shared.report(
            &source,
            &format!("fail {name}"),
            event(
                Kind::Warning,
                reason,
                "Check the machine's own name resolution (/etc/resolv.conf) and its connection.",
            ),
        );
        wire::answer(query, wire::SERVFAIL, &[], 0)
    };
    let resolved = match ask(&upstreams, name) {
        Ok(r) => r,
        Err(e) => return failed(format!("{name} could not be looked up: {e}")),
    };
    match resolved.code {
        wire::NOERROR => {}
        wire::NXDOMAIN => {
            shared.report(
                &source,
                name,
                event(
                    Kind::DnsNxdomain,
                    format!("The name {name} does not exist."),
                    "Check the spelling of the host name in the app's settings.",
                ),
            );
            return wire::answer(query, wire::NXDOMAIN, &[], 0);
        }
        code => {
            return failed(format!(
                "{name} could not be looked up (answer code {code})."
            ))
        }
    }
    let (mut public, private): (Vec<_>, Vec<_>) = resolved
        .addresses
        .into_iter()
        .partition(|a| super::is_public(*a));
    if !private.is_empty() {
        shared.report(
            &source,
            &format!("private {name}"),
            event(
                Kind::DnsBlocked,
                format!(
                    "{name} points to {}, an address of this machine or a private network. \
                     It was not given to box {}.",
                    private[0], client.name
                ),
                "Reach other boxes with needs. Private networks cannot be reached through \
                 an outside name.",
            )
            .class(Class::Sensitive),
        );
        if public.is_empty() {
            return wire::answer(query, wire::REFUSED, &[], 0);
        }
    }
    public.truncate(MAX_ADDRESSES);
    if public.is_empty() {
        return wire::answer(query, wire::NOERROR, &[], 0);
    }
    let seconds = resolved.ttl.clamp(MIN_TTL, MAX_TTL);
    if let Err(e) = allow.allow(&client.key, name, &public, seconds) {
        // fail closed: no answer without the rule (FAIL-2)
        shared.report(
            &source,
            &format!("allow {name}"),
            event(
                Kind::Error,
                format!(
                    "Box {} may reach {name}, but the rule could not be set: {e}",
                    client.name
                ),
                "Check the network module's health; the app can try again.",
            ),
        );
        return wire::answer(query, wire::SERVFAIL, &[], 0);
    }
    wire::answer(query, wire::NOERROR, &public, seconds)
}

fn random_id() -> io::Result<u16> {
    let mut b = [0u8; 2];
    // SAFETY: the buffer has the stated length.
    let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
    if n != 2 {
        return Err(io::Error::last_os_error());
    }
    Ok(u16::from_ne_bytes(b))
}

/// One lookup at the outside resolvers, in order.
pub fn ask(upstreams: &[SocketAddr], name: &str) -> Result<wire::Resolved, String> {
    let mut problem = "no outside resolver is known".to_string();
    for upstream in upstreams {
        match ask_one(*upstream, name) {
            Ok(r) => return Ok(r),
            Err(e) => problem = format!("{upstream}: {e}"),
        }
    }
    Err(problem)
}

fn ask_one(upstream: SocketAddr, name: &str) -> io::Result<wire::Resolved> {
    let id = random_id()?;
    let query = wire::upstream_query(id, name).ok_or_else(|| io::Error::other("unusable name"))?;
    let local: SocketAddr = match upstream.ip() {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    // a new socket per lookup: a random source port; only the resolver's
    // packets are received
    let socket = UdpSocket::bind(local)?;
    socket.connect(upstream)?;
    socket.send(&query)?;
    let deadline = Instant::now() + UPSTREAM_WAIT;
    let mut buffer = [0u8; 4096];
    let response = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no usable answer"));
        }
        socket.set_read_timeout(Some(left))?;
        let n = socket.recv(&mut buffer)?;
        // forged or stray packets are skipped until the time is up
        if let Some(r) = wire::parse_response(&buffer[..n], id, name) {
            break r;
        }
    };
    if !response.truncated {
        return Ok(response);
    }
    let mut stream = TcpStream::connect_timeout(&upstream, UPSTREAM_WAIT)?;
    stream.set_read_timeout(Some(UPSTREAM_WAIT))?;
    stream.set_write_timeout(Some(UPSTREAM_WAIT))?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend(&query);
    stream.write_all(&framed)?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length)?;
    let mut data = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut data)?;
    wire::parse_response(&data, id, name)
        .filter(|r| !r.truncated)
        .ok_or_else(|| io::Error::other("an unusable answer over TCP"))
}

/// A running server of one project.
pub struct Server {
    pub zone: Arc<RwLock<Zone>>,
    pub address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub fn start(
        address: SocketAddr,
        zone: Zone,
        shared: Arc<Shared>,
        allow: Arc<dyn Allow>,
    ) -> io::Result<Server> {
        Server::from_socket(UdpSocket::bind(address)?, zone, shared, allow)
    }

    /// Serves on a socket that is bound already (`glassbox-dns` gets it from
    /// the network module).
    pub fn from_socket(
        socket: UdpSocket,
        zone: Zone,
        shared: Arc<Shared>,
        allow: Arc<dyn Allow>,
    ) -> io::Result<Server> {
        socket.set_read_timeout(Some(POLL))?;
        let address = socket.local_addr()?;
        let zone = Arc::new(RwLock::new(zone));
        let stop = Arc::new(AtomicBool::new(false));
        let (z, s) = (zone.clone(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("dns".into())
            .spawn(move || serve(socket, z, shared, allow, s))?;
        Ok(Server {
            zone,
            address,
            stop,
            thread: Some(thread),
        })
    }

    pub fn alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    pub fn update(&self, zone: Zone) {
        *self.zone.write().unwrap_or_else(unpoison) = zone;
    }

    /// Asks the server to end. The returned handle is joined by the caller once
    /// it holds no lock the server may be waiting for.
    pub fn stop(mut self) -> Option<JoinHandle<()>> {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn serve(
    socket: UdpSocket,
    zone: Arc<RwLock<Zone>>,
    shared: Arc<Shared>,
    allow: Arc<dyn Allow>,
    stop: Arc<AtomicBool>,
) {
    let socket = Arc::new(socket);
    let mut buffer = [0u8; 4096];
    while !stop.load(Ordering::SeqCst) {
        let (n, from) = match socket.recv_from(&mut buffer) {
            Ok(r) => r,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(e) => {
                shared.report(
                    "dns",
                    "receive",
                    NetEvent::new(
                        Kind::Error,
                        format!("The name server could not receive lookups: {e}"),
                        "Restart the network module if this continues.",
                    ),
                );
                std::thread::sleep(POLL);
                continue;
            }
        };
        let IpAddr::V4(source) = from.ip() else {
            continue;
        };
        if from.port() == 0 {
            continue;
        }
        let current = zone.read().unwrap_or_else(unpoison).clone();
        let reply = match decide(&shared, &current, source, &buffer[..n]) {
            Action::Silent => None,
            Action::Reply(data) => Some(data),
            Action::Forward(query, client) => match shared.begin(&client) {
                Some(slot) => {
                    let (socket, shared2, allow) = (socket.clone(), shared.clone(), allow.clone());
                    let project = current.project.clone();
                    let spawned = std::thread::Builder::new().spawn(move || {
                        let data = forward(&shared2, &project, &client, &query, allow.as_ref());
                        send(&shared2, &socket, &data, from);
                        drop(slot);
                    });
                    if let Err(e) = spawned {
                        shared.report(
                            "dns",
                            "thread",
                            NetEvent::new(
                                Kind::Error,
                                format!("A name lookup could not be started: {e}"),
                                "Check the machine's load and process limits.",
                            ),
                        );
                    }
                    None
                }
                None => {
                    shared.report(
                        &client.key.to_string(),
                        "busy",
                        NetEvent::new(
                            Kind::Warning,
                            format!(
                                "Box {} has too many name lookups in progress; one was refused.",
                                client.name
                            ),
                            "The app can try again. Check it for lookups in a loop.",
                        )
                        .about(&current.project, &client.name)
                        .numbered(Some(client.key.net_id), Some(client.key.net_box)),
                    );
                    Some(wire::answer(&query, wire::SERVFAIL, &[], 0))
                }
            },
        };
        if let Some(data) = reply {
            send(&shared, &socket, &data, from);
        }
    }
}

fn send(shared: &Shared, socket: &UdpSocket, data: &[u8], to: SocketAddr) {
    if let Err(e) = socket.send_to(data, to) {
        shared.report(
            "dns",
            "send",
            NetEvent::new(
                Kind::Warning,
                format!("A name server answer to {to} could not be sent: {e}"),
                "The app will ask again. Check the box's network if this continues.",
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::tests::query;
    use crate::model::Protocol;

    fn zone() -> Zone {
        let key = NetKey {
            net_id: 1,
            net_box: 1,
            instance: 0,
        };
        Zone {
            net_id: 1,
            project: "shop".into(),
            clients: [(
                "10.0.0.2".parse().unwrap(),
                Client {
                    key,
                    owner: 1000,
                    name: "web".into(),
                    egress: vec![Egress {
                        domain: "api.example.com".into(),
                        ports: vec![443],
                        protocol: Protocol::Tcp,
                    }],
                },
            )]
            .into(),
            names: [
                ("web".to_string(), vec!["10.0.0.2".parse().unwrap()]),
                (
                    "db".to_string(),
                    vec!["10.0.0.3".parse().unwrap(), "10.0.0.4".parse().unwrap()],
                ),
                ("later".to_string(), vec![]),
            ]
            .into(),
        }
    }

    fn shared() -> Shared {
        Shared::new(Arc::new(EventSink::new(100, false)), vec![])
    }

    fn code_and_count(action: Action) -> (u8, u16) {
        match action {
            Action::Reply(d) => (d[3] & 0x0f, u16::from_be_bytes([d[6], d[7]])),
            other => panic!("{other:?}"),
        }
    }

    fn ask_zone(s: &Shared, name: &str, kind: u16) -> Action {
        decide(
            s,
            &zone(),
            "10.0.0.2".parse().unwrap(),
            &query(1, name, kind),
        )
    }

    #[test]
    fn box_names_including_replicas() {
        let s = shared();
        for name in ["db", "db.shop.box", "DB.Shop.Box"] {
            assert_eq!(
                code_and_count(ask_zone(&s, name, wire::TYPE_A)),
                (0, 2),
                "{name}"
            );
        }
        assert_eq!(code_and_count(ask_zone(&s, "db", 28)), (0, 0));
        assert_eq!(code_and_count(ask_zone(&s, "later", 1)), (0, 0));
        assert!(s.events.drain().is_empty());
    }

    #[test]
    fn unknown_and_other_projects_names_do_not_exist() {
        let s = shared();
        for name in [
            "cache",
            "db.other.box",
            "cache.shop.box",
            "a.db.shop.box",
            "shop.box",
            "box",
        ] {
            assert_eq!(
                code_and_count(ask_zone(&s, name, 1)),
                (wire::NXDOMAIN, 0),
                "{name}"
            );
        }
        assert!(s.events.drain().iter().all(|e| e.kind == Kind::DnsNxdomain));
    }

    #[test]
    fn outside_names_are_denied_by_default() {
        let s = shared();
        for name in [
            "evil.example.com",
            "api.example.com.evil.net",
            "x.api.example.com",
        ] {
            assert_eq!(
                code_and_count(ask_zone(&s, name, 1)),
                (wire::REFUSED, 0),
                "{name}"
            );
        }
        assert_eq!(
            code_and_count(ask_zone(&s, "evil.example.com", 16)),
            (wire::REFUSED, 0)
        );
        let events = s.events.drain();
        assert_eq!(events.len(), 3, "the repeat is counted");
        assert_eq!(events[0].kind, Kind::DnsBlocked);
        assert_eq!(events[0].box_name, "web");
        assert!(events[0]
            .suggested_fix
            .contains("glassbox grant web egress"));
        assert!(matches!(
            ask_zone(&s, "API.example.com", 1),
            Action::Forward(..)
        ));
        // other record types of an allowed name are not passed on
        assert_eq!(code_and_count(ask_zone(&s, "api.example.com", 16)), (0, 0));
    }

    #[test]
    fn one_owner_cannot_take_another_owners_lookup_share() {
        // H7, T29: per box 8, per owner 16, whatever the other owners do.
        let s = Arc::new(shared());
        let client = |owner: u32, net_box: u32| Client {
            key: NetKey {
                net_id: owner,
                net_box,
                instance: 0,
            },
            owner,
            name: "b".into(),
            egress: vec![],
        };
        let mut held = Vec::new();
        for _ in 0..PER_BOX {
            held.push(s.begin(&client(1, 1)).unwrap());
        }
        assert!(s.begin(&client(1, 1)).is_none(), "per box");
        for b in 2..100 {
            held.extend(s.begin(&client(1, b)));
        }
        assert_eq!(held.len() as u32, PER_OWNER);
        assert!(s.begin(&client(2, 100)).is_some(), "another owner");
        held.clear();
        assert!(s.begin(&client(1, 1)).is_some(), "slots come back");
    }

    #[test]
    fn strangers_get_no_answer_and_floods_are_bounded() {
        let s = shared();
        let a = decide(&s, &zone(), "10.0.0.9".parse().unwrap(), &query(1, "db", 1));
        assert!(matches!(a, Action::Silent));
        let mut silent = 0;
        for i in 0..1000 {
            if matches!(ask_zone(&s, &format!("n{i}.evil.net"), 1), Action::Silent) {
                silent += 1;
            }
        }
        assert!(silent > 700, "{silent}");
        assert!(s.events.drain().len() < 30);
        s.summarize(now_ms() + REPORT_WINDOW_MS + 1);
        assert!(s
            .events
            .drain()
            .iter()
            .any(|e| e.reason.contains("counted")));
    }

    #[test]
    fn rates_of_idle_boxes_are_forgotten() {
        // A4: one entry per box ever created would only grow.
        let s = shared();
        let key = NetKey {
            net_id: 1,
            net_box: 1,
            instance: 0,
        };
        for _ in 0..100 {
            assert!(s.within_rate(&key));
        }
        s.summarize(now_ms());
        assert_eq!(lock(&s.rates).len(), 1, "still limited");
        lock(&s.rates).get_mut(&key).unwrap().1 -= Duration::from_secs(60);
        s.summarize(now_ms());
        assert!(lock(&s.rates).is_empty());
    }

    struct Record(Mutex<Vec<(String, Vec<Ipv4Addr>, u32)>>, bool);

    impl Allow for Record {
        fn allow(
            &self,
            _: &NetKey,
            name: &str,
            addresses: &[Ipv4Addr],
            seconds: u32,
        ) -> Result<(), String> {
            lock(&self.0).push((name.into(), addresses.to_vec(), seconds));
            if self.1 {
                Err("no".into())
            } else {
                Ok(())
            }
        }
    }

    /// A resolver on loopback that gives the listed addresses with lifetime 5.
    fn upstream(addresses: Vec<Ipv4Addr>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut b) {
                let q = wire::parse_query(&b[..n]).unwrap();
                // a forged answer with another id first: it must be skipped
                let mut forged = wire::answer(&q, 0, &[Ipv4Addr::new(6, 6, 6, 6)], 5);
                forged[0] ^= 0xff;
                socket.send_to(&forged, from).unwrap();
                socket
                    .send_to(&wire::answer(&q, 0, &addresses, 5), from)
                    .unwrap();
            }
        });
        at
    }

    fn run_forward(addresses: &[&str], fail: bool) -> (u8, u16, Record, Vec<NetEvent>) {
        let s = shared();
        let addresses = addresses.iter().map(|a| a.parse().unwrap()).collect();
        *s.upstreams.write().unwrap() = vec![upstream(addresses)];
        let record = Record(Mutex::new(Vec::new()), fail);
        let Action::Forward(q, c) = ask_zone(&s, "api.example.com", 1) else {
            panic!("not forwarded");
        };
        let data = forward(&s, "shop", &c, &q, &record);
        let (code, count) = code_and_count(Action::Reply(data));
        (code, count, record, s.events.drain())
    }

    #[test]
    fn allowed_addresses_are_allowed_before_the_answer() {
        let (code, count, record, _) = run_forward(&["93.184.0.7", "93.184.0.8"], false);
        assert_eq!((code, count), (0, 2));
        let calls = lock(&record.0);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1.len(), 2);
        assert_eq!(calls[0].2, MIN_TTL);
    }

    #[test]
    fn a_name_pointing_inside_is_not_followed() {
        let (code, count, record, events) = run_forward(&["127.0.0.1", "169.254.169.254"], false);
        assert_eq!((code, count), (wire::REFUSED, 0));
        assert!(lock(&record.0).is_empty());
        assert_eq!(events[0].kind, Kind::DnsBlocked);
        let (_, count, record, _) = run_forward(&["10.0.0.1", "93.184.0.7"], false);
        assert_eq!(count, 1);
        assert_eq!(
            lock(&record.0)[0].1,
            ["93.184.0.7".parse::<Ipv4Addr>().unwrap()]
        );
    }

    #[test]
    fn no_answer_without_the_rule() {
        let (code, count, _, events) = run_forward(&["93.184.0.7"], true);
        assert_eq!((code, count), (wire::SERVFAIL, 0));
        assert_eq!(events[0].kind, Kind::Error);
    }
}
