//! The name server in a process of its own (`glassbox-dns`, phase 2 design
//! §1.1, L10): the code that reads hostile packets from boxes and from outside
//! holds no capability.
//!
//! The network module starts it with one end of a socket pair as its standard
//! input, binds each project's socket itself and hands it over, and says what
//! each zone holds. The name server asks the module to allow resolved
//! addresses and sends it events. The module believes neither further than it
//! checks them ([`crate::engine::Engine::allow`],
//! [`crate::engine::Engine::accept_resolver_event`]).
//!
//! If the process cannot start or ends, names stop (fail closed, FAIL-2) and
//! an event says so (FAIL-1); the module starts it again after a pause.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use paddock_api::plugin::fdio::{send_message, FdReader};
use paddock_api::plugin::NetKey;
use paddock_api::util::{lock, unpoison};
use serde::{Deserialize, Serialize};

use super::names::NameService;
use super::server::{Allow, Server, Shared, Zone};
use crate::events::{now_ms, report_poisoned_locks, EventSink, Kind, NetEvent};

/// Largest message either side accepts.
const MAX_MESSAGE: usize = 1024 * 1024;
/// A new process says it is confined and ready within this time.
const READY_LIMIT: Duration = Duration::from_secs(3);
/// A message that cannot be sent within this time ends the connection.
const SEND_LIMIT: Duration = Duration::from_secs(2);
/// How long a lookup waits for the module to allow its addresses.
const ALLOW_LIMIT: Duration = Duration::from_secs(5);
/// Shortest and longest pause before the process is started again.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);

/// From the network module to the name server.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum ToResolver {
    /// Carries the bound socket of the project.
    Serve {
        zone: Zone,
    },
    Update {
        zone: Zone,
    },
    Stop {
        net_id: u32,
    },
    Upstreams {
        addresses: Vec<SocketAddr>,
    },
    Allowed {
        req: u64,
        error: Option<String>,
    },
}

/// From the name server to the network module.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum FromResolver {
    /// Confined and listening for commands.
    Ready,
    /// It could not confine itself, and ends.
    Broken {
        reason: String,
    },
    Allow {
        req: u64,
        key: NetKey,
        name: String,
        addresses: Vec<Ipv4Addr>,
        seconds: u32,
    },
    Event {
        event: NetEvent,
    },
}

/// What the module does for the name server.
pub trait FromChild: Send + Sync {
    fn allow(
        &self,
        key: &NetKey,
        name: &str,
        addresses: &[Ipv4Addr],
        seconds: u32,
    ) -> Result<(), String>;
    fn event(&self, event: NetEvent);
}

/// The module's end of one running process.
struct Process {
    child: Child,
    writer: Arc<Mutex<UnixStream>>,
    /// Cleared by the reading thread when the connection ends.
    alive: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Default)]
struct State {
    process: Option<Process>,
    /// What the running process serves.
    served: BTreeMap<u32, (SocketAddr, Zone)>,
    upstreams: Vec<SocketAddr>,
    /// Not started again before this.
    not_before: Option<Instant>,
    pause: Option<Duration>,
}

/// Starts and feeds `glassbox-dns`.
pub struct Resolver {
    program: PathBuf,
    events: Arc<EventSink>,
    handler: OnceLock<Weak<dyn FromChild>>,
    state: Mutex<State>,
}

impl Resolver {
    pub fn new(program: PathBuf, events: Arc<EventSink>) -> Resolver {
        Resolver {
            program,
            events,
            handler: OnceLock::new(),
            state: Mutex::default(),
        }
    }

    /// Who answers the process's requests. Until this is set, nothing is
    /// started.
    pub fn handler(&self, handler: Weak<dyn FromChild>) {
        if self.handler.set(handler).is_err() {
            self.events.emit(NetEvent::new(
                Kind::Error,
                "The name server was connected twice.",
                "Report this: it is a fault in glassbox.",
            ));
        }
    }

    /// The process id of the running name server, if any.
    pub fn pid(&self) -> Option<u32> {
        lock(&self.state).process.as_ref().map(|p| p.child.id())
    }

    /// Ends the process that is no longer usable.
    fn discard(&self, s: &mut State) {
        s.served.clear();
        let Some(mut process) = s.process.take() else {
            return;
        };
        // an error here means it has ended by itself
        let killed = process.child.kill();
        match process.child.wait() {
            Ok(status) => {
                eprintln!("glassbox-network: glassbox-dns ended: {status}");
                self.events.emit(NetEvent::new(
                    Kind::Error,
                    "The name server of the network module stopped. Boxes cannot look up names \
                     until it runs again.",
                    "glassbox starts it again; if this repeats, read the network module's log.",
                ));
            }
            Err(e) => self.events.emit(NetEvent::new(
                Kind::Error,
                format!(
                    "The name server of the network module could not be ended: {e}{}",
                    killed.err().map(|k| format!("; {k}")).unwrap_or_default()
                ),
                "Restart the network module.",
            )),
        }
    }

    fn start(&self, s: &mut State) -> Result<(), String> {
        if let Some(until) = s.not_before {
            if Instant::now() < until {
                return Err(
                    "the name server process is not running; it is started again \
                            shortly"
                        .into(),
                );
            }
        }
        let pause = s.pause.map_or(FIRST_PAUSE, |p| (p * 2).min(LONGEST_PAUSE));
        s.pause = Some(pause);
        s.not_before = Some(Instant::now() + pause);
        let handler = self
            .handler
            .get()
            .cloned()
            .ok_or("the name server is not connected to the module yet")?;
        let failed = |e: std::io::Error| format!("the name server process: {e}");
        let (ours, theirs) = UnixStream::pair().map_err(failed)?;
        let mut command = Command::new(&self.program);
        command
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        // SAFETY: one async-signal-safe call between fork and exec. It takes
        // CAP_NET_ADMIN out of the ambient set, so that the new program starts
        // with no capability.
        unsafe {
            command.pre_exec(|| {
                if libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL,
                    0,
                    0,
                    0,
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command
            .spawn()
            .map_err(|e| format!("{} could not be started: {e}", self.program.display()))?;
        // `command` holds the other end: closed now, so that an end of the
        // process is seen.
        drop(command);
        let connected = (|| {
            ours.set_write_timeout(Some(SEND_LIMIT)).map_err(failed)?;
            ours.set_read_timeout(Some(READY_LIMIT)).map_err(failed)?;
            let mut reader = FdReader::new(ours.try_clone().map_err(failed)?, MAX_MESSAGE);
            match reader.read::<FromResolver>().map_err(failed)? {
                Some((FromResolver::Ready, _)) => {}
                Some((FromResolver::Broken { reason }, _)) => {
                    return Err(format!("the name server did not start: {reason}"))
                }
                _ => return Err("the name server did not say it is ready".into()),
            }
            ours.set_read_timeout(None).map_err(failed)?;
            Ok(reader)
        })();
        let reader = match connected {
            Ok(r) => r,
            Err(e) => {
                let ended = child.kill().and_then(|()| child.wait().map(|_| ()));
                return Err(match ended {
                    Ok(()) => e,
                    Err(k) => format!("{e}; it could not be ended: {k}"),
                });
            }
        };
        let writer = Arc::new(Mutex::new(ours));
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let spawned = {
            let (writer, alive, events) = (writer.clone(), alive.clone(), self.events.clone());
            std::thread::Builder::new()
                .name("dns-link".into())
                .spawn(move || {
                    listen(reader, &writer, handler, &events);
                    alive.store(false, Ordering::SeqCst);
                })
        };
        if let Err(e) = spawned {
            let ended = child.kill().and_then(|()| child.wait().map(|_| ()));
            return Err(match ended {
                Ok(()) => format!("the name server could not be listened to: {e}"),
                Err(k) => format!("the name server could not be listened to: {e}; {k}"),
            });
        }
        s.process = Some(Process {
            child,
            writer,
            alive,
        });
        s.served.clear();
        let upstreams = s.upstreams.clone();
        self.send(
            s,
            &ToResolver::Upstreams {
                addresses: upstreams,
            },
            None,
        )
    }

    fn send(
        &self,
        s: &mut State,
        message: &ToResolver,
        socket: Option<&UdpSocket>,
    ) -> Result<(), String> {
        let Some(process) = &s.process else {
            return Err("the name server process is not running".into());
        };
        let result = {
            let writer = lock(&process.writer);
            match socket {
                Some(socket) => send_message(&writer, message, &[socket.as_fd()]),
                None => send_message(&writer, message, &[]),
            }
        };
        result.map_err(|e| {
            self.discard(s);
            format!("the name server could not be told: {e}")
        })
    }

    /// A running process, started if needed.
    fn ready(&self, s: &mut State) -> Result<(), String> {
        let dead = s.process.as_mut().is_some_and(|p| {
            !p.alive.load(Ordering::SeqCst) || !matches!(p.child.try_wait(), Ok(None))
        });
        if dead {
            self.discard(s);
        }
        if s.process.is_none() {
            self.start(s)?;
        } else if s
            .not_before
            .is_some_and(|t| Instant::now() > t + LONGEST_PAUSE)
        {
            // it has run for a while: the next failure waits briefly again
            s.pause = None;
        }
        Ok(())
    }
}

impl NameService for Resolver {
    fn serve(&self, address: SocketAddr, zone: Zone) -> Result<(), String> {
        let mut guard = lock(&self.state);
        let s = &mut *guard;
        self.ready(s)?;
        let id = zone.net_id;
        match s.served.get(&id) {
            Some((at, old)) if *at == address => {
                if *old == zone {
                    return Ok(());
                }
                self.send(s, &ToResolver::Update { zone: zone.clone() }, None)?;
            }
            _ => {
                if s.served.remove(&id).is_some() {
                    self.send(s, &ToResolver::Stop { net_id: id }, None)?;
                }
                // bound here, where a failure can be reported at once
                let socket = UdpSocket::bind(address)
                    .map_err(|e| format!("the name server could not start on {address}: {e}"))?;
                self.send(s, &ToResolver::Serve { zone: zone.clone() }, Some(&socket))?;
            }
        }
        s.served.insert(id, (address, zone));
        Ok(())
    }

    fn retain(&self, wanted: &BTreeSet<u32>) {
        let mut guard = lock(&self.state);
        let s = &mut *guard;
        let gone: Vec<u32> = s
            .served
            .keys()
            .filter(|id| !wanted.contains(id))
            .copied()
            .collect();
        for net_id in gone {
            s.served.remove(&net_id);
            if let Err(e) = self.send(s, &ToResolver::Stop { net_id }, None) {
                // the process is ended by `send`, so nothing is served
                self.events.emit(NetEvent::new(
                    Kind::Warning,
                    e,
                    "glassbox starts the name server again.",
                ));
            }
        }
    }

    fn upstreams(&self, found: Vec<SocketAddr>) {
        let mut guard = lock(&self.state);
        let s = &mut *guard;
        if s.upstreams == found {
            return;
        }
        s.upstreams = found.clone();
        if s.process.is_some() {
            if let Err(e) = self.send(s, &ToResolver::Upstreams { addresses: found }, None) {
                self.events.emit(NetEvent::new(
                    Kind::Warning,
                    e,
                    "glassbox starts the name server again.",
                ));
            }
        }
    }
}

/// Serves the process's requests until the connection ends.
fn listen(
    mut reader: FdReader,
    writer: &Mutex<UnixStream>,
    handler: Weak<dyn FromChild>,
    events: &EventSink,
) {
    let trouble = |reason: String| {
        events.emit(NetEvent::new(
            Kind::Error,
            reason,
            "glassbox starts the name server again.",
        ));
    };
    loop {
        let message = match reader.read::<FromResolver>() {
            Ok(Some((message, fds))) if fds.is_empty() => message,
            Ok(Some(_)) => return trouble("The name server sent a descriptor.".into()),
            Ok(None) => return,
            Err(e) => return trouble(format!("The name server could not be heard: {e}")),
        };
        let Some(handler) = handler.upgrade() else {
            return;
        };
        match message {
            FromResolver::Ready => {}
            FromResolver::Broken { reason } => trouble(format!("The name server failed: {reason}")),
            FromResolver::Event { event } => handler.event(event),
            FromResolver::Allow {
                req,
                key,
                name,
                addresses,
                seconds,
            } => {
                let error = handler.allow(&key, &name, &addresses, seconds).err();
                let answer = ToResolver::Allowed { req, error };
                if let Err(e) = send_message(&lock(writer), &answer, &[]) {
                    return trouble(format!("The name server could not be answered: {e}"));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The other side: `glassbox-dns`.

type Waiting = Mutex<HashMap<u64, Sender<Option<String>>>>;

/// Asks the module to allow addresses, and waits for its answer.
struct AskModule {
    writer: Arc<Mutex<UnixStream>>,
    next: AtomicU64,
    waiting: Arc<Waiting>,
}

impl Allow for AskModule {
    fn allow(
        &self,
        key: &NetKey,
        name: &str,
        addresses: &[Ipv4Addr],
        seconds: u32,
    ) -> Result<(), String> {
        let req = self.next.fetch_add(1, Ordering::SeqCst);
        let (answer, answered) = mpsc::channel();
        lock(&self.waiting).insert(req, answer);
        let message = FromResolver::Allow {
            req,
            key: *key,
            name: name.to_string(),
            addresses: addresses.to_vec(),
            seconds,
        };
        let sent = send_message(&lock(&self.writer), &message, &[])
            .map_err(|e| format!("the network module could not be asked: {e}"));
        let result = sent.and_then(|()| match answered.recv_timeout(ALLOW_LIMIT) {
            Ok(None) => Ok(()),
            Ok(Some(e)) => Err(e),
            Err(_) => Err("the network module did not answer in time".into()),
        });
        lock(&self.waiting).remove(&req);
        result
    }
}

/// The body of `glassbox-dns`: serves what the module says over `control`
/// until it closes it. `confine` takes away everything the process does not
/// need, before it reads anything.
pub fn run_resolver(
    control: UnixStream,
    confine: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("the connection to the network module: {e}");
    control
        .set_write_timeout(Some(SEND_LIMIT))
        .map_err(failed)?;
    if let Err(reason) = confine() {
        send_message(
            &control,
            &FromResolver::Broken {
                reason: reason.clone(),
            },
            &[],
        )
        .map_err(|e| format!("{reason}; and the module could not be told: {e}"))?;
        return Err(reason);
    }
    let reader_stream = control.try_clone().map_err(failed)?;
    let writer = Arc::new(Mutex::new(control));
    let tell = |writer: &Mutex<UnixStream>, message: &FromResolver| {
        send_message(&lock(writer), message, &[]).map_err(failed)
    };
    tell(&writer, &FromResolver::Ready)?;
    let events = Arc::new(EventSink::new(4000, false));
    report_poisoned_locks(events.clone(), "the name server");
    let shared = Arc::new(Shared::new(events.clone(), Vec::new()));
    let waiting: Arc<Waiting> = Arc::default();
    let allow: Arc<dyn Allow> = Arc::new(AskModule {
        writer: writer.clone(),
        next: AtomicU64::new(1),
        waiting: waiting.clone(),
    });
    {
        let (writer, shared, events) = (writer.clone(), shared.clone(), events.clone());
        std::thread::Builder::new()
            .name("events".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_millis(100));
                shared.summarize(now_ms());
                for event in events.drain() {
                    let message = FromResolver::Event { event };
                    if let Err(e) = send_message(&lock(&writer), &message, &[]) {
                        eprintln!("glassbox-dns: an event could not be sent, ending: {e}");
                        std::process::exit(1);
                    }
                }
            })
            .map_err(|e| format!("no thread for events: {e}"))?;
    }
    let mut reader = FdReader::new(reader_stream, MAX_MESSAGE);
    let mut servers: BTreeMap<u32, Server> = BTreeMap::new();
    loop {
        let Some((message, mut fds)) = reader.read::<ToResolver>().map_err(failed)? else {
            return Ok(());
        };
        let wanted = usize::from(matches!(message, ToResolver::Serve { .. }));
        if fds.len() != wanted {
            return Err("a message came with the wrong number of descriptors".into());
        }
        match message {
            ToResolver::Serve { zone } => {
                let Some(fd) = fds.pop() else {
                    return Err("no socket to serve on".into());
                };
                let id = zone.net_id;
                let project = zone.project.clone();
                match Server::from_socket(UdpSocket::from(fd), zone, shared.clone(), allow.clone())
                {
                    Ok(server) => {
                        servers.insert(id, server);
                    }
                    // names of this project stop; the module hears why
                    Err(e) => events.emit(
                        NetEvent::new(
                            Kind::Error,
                            format!("The names of project {project} cannot be served: {e}"),
                            "Restart the network module.",
                        )
                        .numbered(Some(id), None),
                    ),
                }
            }
            ToResolver::Update { zone } => match servers.get(&zone.net_id) {
                Some(server) => server.update(zone),
                None => events.emit(
                    NetEvent::new(
                        Kind::Error,
                        format!(
                            "New names of project {} arrived for a name server that does not \
                             run.",
                            zone.project
                        ),
                        "Restart the network module.",
                    )
                    .numbered(Some(zone.net_id), None),
                ),
            },
            ToResolver::Stop { net_id } => {
                // the thread ends within its poll time
                if let Some(server) = servers.remove(&net_id) {
                    drop(server);
                }
            }
            ToResolver::Upstreams { addresses } => {
                *shared.upstreams.write().unwrap_or_else(unpoison) = addresses;
            }
            ToResolver::Allowed { req, error } => {
                // nobody waits: that lookup gave up already
                if let Some(answer) = lock(&waiting).remove(&req) {
                    if answer.send(error).is_err() {
                        eprintln!("glassbox-dns: answer {req} arrived after its lookup gave up");
                    }
                }
            }
        }
    }
}
