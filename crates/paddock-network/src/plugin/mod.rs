//! The network module as a plugin of the core (PLG-1..6; phase 2 design §1):
//! it connects to the core's socket, introduces itself, keeps the machine's
//! network as the core says, wires and unwires boxes, and reports events.
//!
//! One thread reads the connection and answers pings at once, also while a box
//! is being attached; one thread does the work, in the order it arrived (so a
//! detach never overtakes the attach of the same box); one thread sends events.
//! Losing the core changes nothing in the kernel: running boxes keep their
//! network (REL-1), and the module connects again.

pub mod outbox;
mod watch;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use paddock_api::plugin::fdio::{send_message, FdReader};
use paddock_api::plugin::{
    shipped, validate_ingress, Activity, AttachResult, BoxAssignment, Check, Manifest,
    ModuleStatus, NetIngress, NetKey, NetProject, Outcome, PluginEvent, Problem, ProjectResult,
    ToCore, ToPlugin, HELLO_TIMEOUT_MS, MAX_PLUGIN_MESSAGE, PLUGIN_API_VERSION,
};
use paddock_api::util::lock;

use crate::dns::split::{FromChild, Resolver};
use crate::engine::{Config, Engine, Status, Wanted};
use crate::events::{now_ms, report_poisoned_locks, EventSink, Kind, NetEvent};
use crate::system::HostSystem;
use outbox::{Outbox, Owner};

/// Time between two reconciliations (REL-2).
const RECONCILE_EVERY: Duration = Duration::from_secs(2);
/// The core pings every few seconds: silence this long ends the connection.
const SILENCE_LIMIT: Duration = Duration::from_secs(30);
const SEND_LIMIT: Duration = Duration::from_secs(5);
const FIRST_PAUSE: Duration = Duration::from_millis(500);
const LONGEST_PAUSE: Duration = Duration::from_secs(5);
/// Events that may wait between the engine and the sender.
const SINK: usize = 10_000;
/// Longest reason sent with a refusal.
const MAX_REASON: usize = 600;

/// How the module was started.
#[derive(Debug, Clone)]
pub struct Options {
    /// The core's socket for the module.
    pub socket: PathBuf,
    /// Outside resolvers. `None`: those of the machine.
    pub upstreams: Option<Vec<SocketAddr>>,
    /// Where the reverse proxy's configuration is written.
    pub ingress_file: Option<PathBuf>,
    pub proxy_result: Option<PathBuf>,
    /// The reverse proxy's user, which may connect to ingress ports (I9).
    pub proxy_uid: Option<u32>,
    /// The `glassbox-dns` program.
    pub dns_program: PathBuf,
}

/// What the module says about itself (PLG-2).
pub fn manifest() -> Manifest {
    let kinds = shipped(crate::COMPONENT).map_or(&[][..], |s| s.events);
    // the kinds this version emits
    let ours = [
        "denied.network",
        "dns.blocked",
        "dns.nxdomain",
        "network.cut",
        "network.restored",
        "core.warning",
        "core.error",
        "logs.lost",
    ];
    Manifest {
        name: crate::COMPONENT.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        api_version: PLUGIN_API_VERSION,
        capabilities: vec!["CAP_NET_ADMIN".into()],
        events: ours
            .iter()
            .filter(|k| kinds.contains(k))
            .map(|k| k.to_string())
            .collect(),
    }
}

/// Work for the engine, with the connection it came on.
enum Job {
    Desired {
        connection: u64,
        generation: u64,
        projects: Vec<NetProject>,
        reserved_subnets: Vec<std::net::Ipv4Addr>,
        ingress: Vec<NetIngress>,
    },
    Attach {
        connection: u64,
        req: u64,
        key: NetKey,
        netns: OwnedFd,
    },
    Detach {
        connection: u64,
        req: u64,
        key: NetKey,
        /// The address the core stored for the key (REL-4, N10).
        address: Option<std::net::Ipv4Addr>,
    },
}

/// What the last `Status` answered, and which boxes were cut then.
struct Sent {
    connection: u64,
    generation: u64,
    per_project: Vec<ProjectResult>,
    cut: BTreeSet<NetKey>,
    proxy_confirmed: Option<u64>,
}

fn status_message(
    generation: u64,
    per_project: Vec<ProjectResult>,
    status: Status,
    proxy_confirmed: Option<u64>,
) -> ToCore {
    ToCore::Status {
        generation,
        per_project,
        status: ModuleStatus {
            subnets: status.subnets,
            boxes: status
                .boxes
                .iter()
                .map(|b| BoxAssignment {
                    key: b.key,
                    address: b.config.address,
                    connected: b.connected,
                })
                .collect(),
            problems: status.problems,
            checks: status.checks,
            proxy_confirmed,
        },
    }
}

/// The live connection, if any.
#[derive(Default)]
struct Link {
    current: Mutex<Option<(u64, UnixStream)>>,
    next: AtomicU64,
}

impl Link {
    fn is_current(&self, connection: u64) -> bool {
        lock(&self.current)
            .as_ref()
            .is_some_and(|(id, _)| *id == connection)
    }

    fn connected(&self) -> bool {
        lock(&self.current).is_some()
    }

    /// Sends on `connection` (or the current one). A connection that cannot be
    /// written to is shut down, which ends its reading too.
    fn send(&self, connection: Option<u64>, message: &ToCore) -> Result<(), String> {
        let guard = lock(&self.current);
        let Some((id, stream)) = guard.as_ref() else {
            return Err("glassbox is not connected".into());
        };
        if connection.is_some_and(|c| c != *id) {
            return Err("the connection it was asked on is gone".into());
        }
        send_message(stream, message, &[]).map_err(|e| {
            let shut = stream.shutdown(std::net::Shutdown::Both);
            match shut {
                Ok(()) => e.to_string(),
                Err(s) => format!("{e}; {s}"),
            }
        })
    }
}

#[derive(Default)]
struct Snapshot {
    problems: Vec<Problem>,
    checks: Vec<Check>,
    activity: Option<Activity>,
}

struct Module {
    engine: Arc<Engine>,
    link: Link,
    outbox: Mutex<Outbox>,
    /// For `Pong`, so that a ping never waits for the engine.
    snapshot: Mutex<Snapshot>,
    /// Which proposal to the reverse proxy each `Desired` generation led to,
    /// newest last (I6 c: the core is told the generation, Caddy confirms a
    /// proposal).
    proxy_gens: Mutex<Vec<(String, u64)>>,
}

impl Module {
    fn tell(&self, event: NetEvent) {
        self.engine.events.emit(event);
    }

    /// Answers on the connection the work came from. That the connection has
    /// gone is said; the core asks again on the next one.
    fn answer(&self, connection: u64, message: ToCore) {
        if let Err(e) = self.link.send(Some(connection), &message) {
            self.tell(NetEvent::new(
                Kind::Warning,
                format!("An answer of the network module could not be sent: {e}"),
                "Nothing to do; glassbox asks again after reconnecting.",
            ));
        }
    }

    /// Sends the last `Status` again, as things are now, when a box has been cut
    /// or no longer is: the core asks only when the desired state changes, and
    /// `ps` shows a cut from this (§1.5).
    fn report_cut(&self, sent: &mut Option<Sent>) {
        let Some(last) = sent else { return };
        // before the status: a change in between is then seen the next time
        let cut = self.engine.cut_boxes();
        let proxy_confirmed = self.proxy_confirmed();
        if (cut == last.cut && proxy_confirmed == last.proxy_confirmed)
            || !self.link.is_current(last.connection)
        {
            return;
        }
        let status = self.engine.status();
        self.keep(&status.problems, &status.checks);
        last.cut = cut;
        last.proxy_confirmed = proxy_confirmed;
        let message = status_message(
            last.generation,
            last.per_project.clone(),
            status,
            proxy_confirmed,
        );
        self.answer(last.connection, message);
    }

    /// The newest `Desired` generation whose ways in Caddy has confirmed.
    fn proxy_confirmed(&self) -> Option<u64> {
        let hash = self.engine.proxy_confirmed()?;
        lock(&self.proxy_gens)
            .iter()
            .rev()
            .find(|(h, _)| *h == hash)
            .map(|(_, g)| *g)
    }

    fn work(&self, job: Job, sent: &mut Option<Sent>) {
        match job {
            Job::Desired {
                connection,
                generation,
                projects,
                reserved_subnets,
                ingress,
            } => {
                if !self.link.is_current(connection) {
                    return;
                }
                let cut = self.engine.cut_boxes();
                // each way in on its own: a clash refuses its parties only (H1)
                let mut wanted = Vec::new();
                for (i, verdict) in ingress.iter().zip(validate_ingress(&projects, &ingress)) {
                    match verdict {
                        Ok(()) => wanted.push((i.net_id, i.ingress.clone())),
                        Err(reason) => self.tell(
                            NetEvent::new(
                                Kind::Warning,
                                format!("A way in from outside was not set up: {reason}."),
                                "Fix the ingress lines of glassbox.yaml and run glassbox apply.",
                            )
                            .numbered(Some(i.net_id), None),
                        ),
                    }
                }
                let synced = self.engine.sync(Wanted {
                    projects,
                    reserved_subnets,
                    ingress: wanted,
                });
                if let Some(hash) = self.engine.proxy_proposed() {
                    let mut gens = lock(&self.proxy_gens);
                    gens.retain(|(h, _)| *h != hash);
                    gens.push((hash, generation));
                    let excess = gens.len().saturating_sub(16);
                    gens.drain(..excess);
                }
                let status = synced.status;
                self.keep(&status.problems, &status.checks);
                *sent = Some(Sent {
                    connection,
                    generation,
                    per_project: synced.per_project.clone(),
                    cut,
                    proxy_confirmed: self.proxy_confirmed(),
                });
                let message = status_message(
                    generation,
                    synced.per_project,
                    status,
                    self.proxy_confirmed(),
                );
                self.answer(connection, message);
            }
            Job::Attach {
                connection,
                req,
                key,
                netns,
            } => {
                // nobody waits for it any more
                if !self.link.is_current(connection) {
                    return;
                }
                let result = match self.engine.attach(&key, netns.as_fd()) {
                    Ok(config) => AttachResult::Attached { config },
                    Err(reason) => AttachResult::Refused {
                        reason: short(&reason),
                    },
                };
                // only the namespace's number is kept (L9)
                drop(netns);
                self.answer(connection, ToCore::Attached { req, result });
            }
            Job::Detach {
                connection,
                req,
                key,
                address,
            } => {
                // done even when the asking connection has gone
                let result = match self.engine.detach_with(&key, address) {
                    Ok(()) => Outcome::Applied,
                    Err(reason) => Outcome::Refused {
                        reason: short(&reason),
                    },
                };
                if self.link.is_current(connection) {
                    self.answer(connection, ToCore::Detached { req, result });
                }
            }
        }
    }

    fn keep(&self, problems: &[Problem], checks: &[Check]) {
        let mut snapshot = lock(&self.snapshot);
        snapshot.problems = problems.to_vec();
        snapshot.checks = checks.to_vec();
    }

    /// Works through what arrives, and reconciles in between.
    fn worker(&self, jobs: Receiver<Job>) {
        let mut next = Instant::now() + RECONCILE_EVERY;
        let mut sent = None;
        loop {
            self.report_cut(&mut sent);
            match jobs.recv_timeout(next.saturating_duration_since(Instant::now())) {
                Ok(job) => self.work(job, &mut sent),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            // due after a job too: a stream of requests must not stop repairs
            if Instant::now() < next {
                continue;
            }
            self.engine.reconcile();
            let status = self.engine.status();
            self.keep(&status.problems, &status.checks);
            lock(&self.snapshot).activity = self.engine.activity();
            next = Instant::now() + RECONCILE_EVERY;
        }
    }

    /// Moves events from the engine to the core.
    fn send_events(&self) {
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let events = self.engine.events.drain();
            if !events.is_empty() {
                let owners = self.engine.owners();
                let mut outbox = lock(&self.outbox);
                for event in events {
                    for (owner, event) in place(event, &owners) {
                        outbox.push(owner, event);
                    }
                }
            }
            if !self.link.connected() {
                continue;
            }
            loop {
                let batch = lock(&self.outbox).batch(now_ms());
                let Some((seq, events)) = batch else { break };
                if let Err(e) = self.link.send(None, &ToCore::Events { seq, events }) {
                    // kept as unacknowledged, and sent again
                    eprintln!("glassbox-network: events could not be sent: {e}");
                    break;
                }
            }
        }
    }

    /// Reads one connection until it ends; why it ended.
    fn serve(
        &self,
        connection: u64,
        reader: &mut FdReader,
        jobs: &Sender<Job>,
    ) -> Result<(), String> {
        loop {
            let (message, mut fds) = match reader.read::<ToPlugin>() {
                Ok(Some(m)) => m,
                Ok(None) => return Err("glassbox closed the connection".into()),
                Err(e) if is_timeout(&e) => {
                    return Err("glassbox stopped sending".into());
                }
                Err(e) => return Err(format!("a message could not be read: {e}")),
            };
            message.check_fds(fds.len())?;
            let job = match message {
                ToPlugin::Ping { seq } => {
                    let pong = {
                        let snapshot = lock(&self.snapshot);
                        ToCore::Pong {
                            seq,
                            problems: snapshot.problems.clone(),
                            checks: snapshot.checks.clone(),
                            activity: snapshot.activity.clone(),
                        }
                    };
                    self.link.send(Some(connection), &pong)?;
                    continue;
                }
                ToPlugin::EventsAck { seq } => {
                    lock(&self.outbox).ack(seq);
                    continue;
                }
                ToPlugin::Desired {
                    generation,
                    projects,
                    reserved_subnets,
                    ingress,
                } => Job::Desired {
                    connection,
                    generation,
                    projects,
                    reserved_subnets,
                    ingress,
                },
                ToPlugin::Attach { req, key } => {
                    let Some(netns) = fds.pop() else {
                        return Err("an attach came without a namespace".into());
                    };
                    Job::Attach {
                        connection,
                        req,
                        key,
                        netns,
                    }
                }
                ToPlugin::Detach { req, key, address } => Job::Detach {
                    connection,
                    req,
                    key,
                    address,
                },
                ToPlugin::Welcome { .. } => return Err("glassbox welcomed twice".into()),
                ToPlugin::Refused { reason } => {
                    return Err(format!("glassbox refused the module: {reason}"))
                }
            };
            if jobs.send(job).is_err() {
                return Err("the module's worker has ended".into());
            }
        }
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn short(text: &str) -> String {
    text.chars().take(MAX_REASON).collect()
}

/// What is told to every owner about the machine, without the details: a
/// tool's message can name other owners' boxes (L5). The whole text is in the
/// module's log.
fn without_details(reason: &str) -> String {
    if reason.starts_with("Network check ") {
        return reason.to_string();
    }
    let (head, rest) = match reason.strip_prefix("Working again: ") {
        Some(rest) => ("Working again: ", rest),
        None => ("", reason),
    };
    match rest.split_once(": ") {
        Some((what, _)) => format!("{head}{what}. The network module's log has the details."),
        None => reason.to_string(),
    }
}

/// An event for the core, with whose it is. What concerns the whole machine
/// goes to each owner with a network project, once.
fn place(event: NetEvent, owners: &BTreeMap<u32, u32>) -> Vec<(Owner, PluginEvent)> {
    let kind = match serde_json::to_value(event.kind) {
        Ok(serde_json::Value::String(kind)) => kind,
        other => {
            eprintln!("glassbox-network: an event kind has no name: {other:?}");
            "core.error".into()
        }
    };
    let make = |net_id: Option<u32>, net_box: Option<u32>, reason: String| PluginEvent {
        time: event.time,
        kind: kind.clone(),
        net_id,
        net_box,
        reason,
        class: event.class,
        suggested_fix: event.suggested_fix.clone(),
        requires_human: event.requires_human,
    };
    if let Some(net_id) = event.net_id {
        let owner = owners.get(&net_id).copied();
        return vec![(
            owner,
            make(Some(net_id), event.net_box, event.reason.clone()),
        )];
    }
    let mut first: BTreeMap<u32, u32> = BTreeMap::new();
    for (net_id, owner) in owners {
        first.entry(*owner).or_insert(*net_id);
    }
    let machine = matches!(event.kind, Kind::Error | Kind::Warning);
    if !machine || first.is_empty() {
        return vec![(None, make(None, None, event.reason.clone()))];
    }
    let reason = without_details(&event.reason);
    first
        .into_iter()
        .map(|(owner, net_id)| (Some(owner), make(Some(net_id), None, reason.clone())))
        .collect()
}

/// Connects and introduces itself; the connection once welcomed.
fn connect(options: &Options) -> Result<(UnixStream, FdReader), String> {
    let at = options.socket.display();
    let stream = UnixStream::connect(&options.socket)
        .map_err(|e| format!("glassbox's socket {at} cannot be reached: {e}"))?;
    let failed = |e: io::Error| format!("the connection to glassbox: {e}");
    stream.set_write_timeout(Some(SEND_LIMIT)).map_err(failed)?;
    stream
        .set_read_timeout(Some(Duration::from_millis(HELLO_TIMEOUT_MS)))
        .map_err(failed)?;
    let hello = ToCore::Hello {
        manifest: manifest(),
    };
    // a refusal may arrive although sending failed: read it either way
    let sent = send_message(&stream, &hello, &[]);
    let mut reader = FdReader::new(stream.try_clone().map_err(failed)?, MAX_PLUGIN_MESSAGE);
    match reader.read::<ToPlugin>() {
        Ok(Some((ToPlugin::Welcome { version }, fds))) if fds.is_empty() => {
            if version != PLUGIN_API_VERSION {
                return Err(format!(
                    "glassbox speaks plugin API version {version}, this module \
                     {PLUGIN_API_VERSION}"
                ));
            }
        }
        Ok(Some((ToPlugin::Refused { reason }, _))) => {
            return Err(format!("glassbox refused the module: {reason}"))
        }
        Ok(_) => return Err("glassbox did not welcome the module".into()),
        Err(e) => {
            return Err(match sent {
                Ok(()) => format!("glassbox did not answer: {e}"),
                Err(s) => format!("the module could not introduce itself: {s}"),
            })
        }
    }
    sent.map_err(failed)?;
    stream
        .set_read_timeout(Some(SILENCE_LIMIT))
        .map_err(failed)?;
    Ok((stream, reader))
}

/// Runs the module until the process is ended.
pub fn run(options: Options) -> Result<(), String> {
    // SAFETY: getuid cannot fail.
    if unsafe { libc::getuid() } == 0 {
        return Err(
            "the network module never runs as root (PLG-6): start it as the user \
                    glassbox-net with CAP_NET_ADMIN only"
                .into(),
        );
    }
    // every event also goes to the service's log
    let events = Arc::new(EventSink::new(SINK, true));
    report_poisoned_locks(events.clone(), "the network module");
    let resolver = Arc::new(Resolver::new(options.dns_program.clone(), events.clone()));
    let config = Config {
        ingress_file: options.ingress_file.clone(),
        proxy_result: options.proxy_result.clone(),
        proxy_uid: options.proxy_uid,
        upstreams: options.upstreams.clone(),
        ..Config::default()
    };
    let engine = Engine::with_names(Arc::new(HostSystem), events, config, resolver.clone());
    let back: Weak<Engine> = Arc::downgrade(&engine);
    resolver.handler(back as Weak<dyn FromChild>);
    let module = Arc::new(Module {
        engine,
        link: Link::default(),
        outbox: Mutex::default(),
        snapshot: Mutex::default(),
        proxy_gens: Mutex::default(),
    });
    let (jobs, work) = mpsc::channel();
    let start = |name: &str, body: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new()
            .name(name.into())
            .spawn(body)
            .map_err(|e| format!("no thread for {name}: {e}"))
    };
    let m = module.clone();
    let worker = start("work", Box::new(move || m.worker(work)))?;
    let m = module.clone();
    let sender = start("events", Box::new(move || m.send_events()))?;
    let m = module.clone();
    let watcher = start(
        "watch",
        Box::new(move || watch::run(&m.engine, &watch::FIREWALL)),
    )?;
    let m = module.clone();
    let router = start(
        "watch-routes",
        Box::new(move || watch::run(&m.engine, &watch::ROUTING)),
    )?;
    let mut pause = FIRST_PAUSE;
    let mut said = String::new();
    loop {
        // a module without its threads is of no use: systemd starts it again
        if [&worker, &sender, &watcher, &router]
            .iter()
            .any(|t| t.is_finished())
        {
            return Err("a thread of the network module ended unexpectedly".into());
        }
        let problem = match connect(&options) {
            Ok((stream, mut reader)) => {
                let connection = module.link.next.fetch_add(1, Ordering::SeqCst) + 1;
                *lock(&module.link.current) = Some((connection, stream));
                eprintln!("glassbox-network: connected to glassbox");
                said.clear();
                pause = FIRST_PAUSE;
                let ended = module.serve(connection, &mut reader, &jobs);
                if let Some((_, stream)) = lock(&module.link.current).take() {
                    if let Err(e) = stream.shutdown(std::net::Shutdown::Both) {
                        if e.kind() != io::ErrorKind::NotConnected {
                            eprintln!("glassbox-network: closing the connection: {e}");
                        }
                    }
                }
                lock(&module.outbox).disconnected();
                let reason = ended.err().unwrap_or_else(|| "the connection ended".into());
                module.tell(NetEvent::new(
                    Kind::Warning,
                    format!(
                        "The network module lost its connection to glassbox: {reason}. Running \
                         boxes keep their network."
                    ),
                    "Nothing to do if glassbox was restarted; otherwise check that it runs.",
                ));
                reason
            }
            Err(e) => e,
        };
        // said once, not at every attempt
        if problem != said {
            eprintln!("glassbox-network: {problem}; trying again");
            said = problem;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_is_one_the_core_accepts() {
        let m = manifest();
        m.check().unwrap();
        assert_eq!(m.name, "network");
        assert_eq!(m.capabilities, ["CAP_NET_ADMIN"]);
        for kind in Kind::ALL {
            let name = serde_json::to_value(kind).unwrap();
            assert!(
                m.events.iter().any(|e| name == e.as_str()),
                "{name} is not in the manifest"
            );
        }
        assert_eq!(m.events.len(), Kind::ALL.len());
        for name in ["network.cut", "network.restored"] {
            assert!(m.events.iter().any(|e| e == name), "{name}");
        }
    }

    #[test]
    fn events_go_to_their_owner_and_machine_events_to_every_owner_once() {
        let owners = BTreeMap::from([(1, 1000), (2, 1000), (3, 2000)]);
        let boxed = NetEvent::new(Kind::DnsBlocked, "r", "f").numbered(Some(3), Some(9));
        let placed = place(boxed, &owners);
        assert_eq!(placed.len(), 1);
        assert_eq!(placed[0].0, Some(2000));
        assert_eq!(placed[0].1.kind, "dns.blocked");
        assert_eq!(
            (placed[0].1.net_id, placed[0].1.net_box),
            (Some(3), Some(9))
        );

        let machine = NetEvent::new(
            Kind::Error,
            "The rules could not be set: `ip link set alias glassbox:box:secret:db` failed",
            "f",
        );
        let placed = place(machine, &owners);
        assert_eq!(
            placed
                .iter()
                .map(|(o, e)| (*o, e.net_id))
                .collect::<Vec<_>>(),
            [(Some(1000), Some(1)), (Some(2000), Some(3))]
        );
        for (_, e) in &placed {
            // L5: nothing of another owner in what every owner reads
            assert!(!e.reason.contains("secret"), "{}", e.reason);
            assert!(e.reason.starts_with("The rules could not be set."));
        }
        assert_eq!(
            without_details("Working again: The rules could not be set: x secret"),
            "Working again: The rules could not be set. The network module's log has the \
             details."
        );
        // refused packets of nobody are never spread to owners
        let nobody = NetEvent::new(Kind::DeniedNetwork, "3 packets", "f");
        let placed = place(nobody, &owners);
        assert_eq!(placed.len(), 1);
        assert_eq!(placed[0].0, None);
    }
}
