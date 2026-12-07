//! The core daemon: a Unix socket, verified peer credentials and the API
//! (SEC-6, SEC-7). There is no network listener.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use paddock_api::util::{now_ms, printable, shorten};
use paddock_api::{
    read_message, write_message, BoxInfo, BoxRef, Class, CoreStatus, Kind, LogLine, Request,
    Response, Role, Warning, API_VERSION, MAX_REQUEST,
};
use paddock_isolation_ns::cgroup;
use paddock_isolation_ns::sys::{context, cvt};

use crate::events::{About, Feed, NewEvent};
use crate::network;
use crate::policy::{self, Action, Caller};
use crate::store::{LogFiles, State};
use crate::supervisor::{Settings, Supervisor};
use crate::writer::{self, Retention};
use crate::{lock, Problem};

/// Connections of root, kept apart so that other users can never lock the
/// person in charge out (red-team RT1-6).
const ROOT_CONNECTIONS: usize = 32;
/// Connections one other user may hold (a `logs --follow` holds one for as
/// long as its box runs).
const USER_CONNECTIONS: usize = 16;
/// Connections all other users together may hold.
const SHARED_CONNECTIONS: usize = 96;
const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// A client must introduce itself within this time...
const HELLO_TIME: Duration = Duration::from_secs(10);
/// ...and send each whole request within this time of the last answer, so
/// that bytes trickled in cannot hold a connection.
const REQUEST_TIME: Duration = Duration::from_secs(60);
/// Refused connections are reported once per user and reason, then counted
/// and reported together at this interval.
const REFUSALS_EVERY: Duration = Duration::from_secs(60);

/// Who holds how many connections.
#[derive(Debug, Default)]
struct Admission {
    root: usize,
    others: usize,
    per_user: BTreeMap<u32, usize>,
}

/// Why a connection was not taken.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Full {
    /// This user holds as many as one user may.
    User,
    /// Every connection is taken.
    All,
}

impl Admission {
    fn admit(&mut self, uid: u32) -> Result<(), Full> {
        if uid == 0 {
            if self.root >= ROOT_CONNECTIONS {
                return Err(Full::All);
            }
            self.root += 1;
            return Ok(());
        }
        let held = self.per_user.get(&uid).copied().unwrap_or(0);
        if held >= USER_CONNECTIONS {
            return Err(Full::User);
        }
        if self.others >= SHARED_CONNECTIONS {
            return Err(Full::All);
        }
        self.others += 1;
        self.per_user.insert(uid, held + 1);
        Ok(())
    }

    fn release(&mut self, uid: u32) {
        if uid == 0 {
            self.root = self.root.saturating_sub(1);
            return;
        }
        self.others = self.others.saturating_sub(1);
        match self.per_user.get_mut(&uid) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                self.per_user.remove(&uid);
            }
        }
    }
}

/// Reads from a client until a deadline; the socket's read timeout follows
/// the time left.
struct DeadlineReader {
    stream: UnixStream,
    deadline: Instant,
}

fn too_slow() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "the client took too long to send its request",
    )
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(too_slow());
        }
        self.stream.set_read_timeout(Some(left.min(IO_TIMEOUT)))?;
        match self.stream.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(too_slow()),
            result => result,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub settings: Settings,
    pub socket: PathBuf,
    /// Group whose members may use the socket, besides root.
    pub socket_group: Option<u32>,
    /// Users whose requests always have the agent role.
    pub agent_uids: Vec<u32>,
    pub retention: Retention,
    /// Folder of the plugin sockets, one folder per plugin (phase 2 design
    /// §1.2; PLG-3). Separate from the client socket.
    pub plugin_dir: PathBuf,
    /// The user each shipped plugin must run as (`--plugin-uid
    /// network=<uid>`). A plugin without an entry is looked up by its system
    /// user when its socket is built (slice 1b); never uid 0.
    pub plugin_uids: BTreeMap<String, u32>,
}

/// The identity the kernel vouches for (`SO_PEERCRED`).
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
}

pub fn peer_credentials(stream: &UnixStream) -> io::Result<Peer> {
    // SAFETY: the kernel writes at most `length` bytes into `cred`.
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        cvt(libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut length,
        ))?;
        Ok(Peer {
            uid: cred.uid,
            gid: cred.gid,
            pid: cred.pid,
        })
    }
}

/// The supplementary groups of the peer (`SO_PEERGROUPS`).
fn peer_groups(stream: &UnixStream) -> io::Result<Vec<u32>> {
    const SO_PEERGROUPS: libc::c_int = 59;
    let mut groups = vec![0u32; 1024];
    let mut length = (groups.len() * 4) as libc::socklen_t;
    // SAFETY: the buffer has `length` bytes.
    cvt(unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERGROUPS,
            groups.as_mut_ptr().cast(),
            &mut length,
        )
    })?;
    groups.truncate(length as usize / 4);
    Ok(groups)
}

/// The socket is the only way in; its file permissions are the first check.
fn listen(path: &Path, group: Option<u32>) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        context(fs::create_dir_all(parent), || {
            format!("create {}", parent.display())
        })?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
    }
    // The lock file guarantees no other core is using it.
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    // The process umask keeps the socket private until it is set up.
    let listener = context(UnixListener::bind(path), || {
        format!("create {}", path.display())
    })?;
    if let Some(group) = group {
        chown(path, None, Some(group))?;
    }
    let mode = if group.is_some() { 0o660 } else { 0o600 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

fn private_dir(path: &Path, mode: u32) -> io::Result<()> {
    context(
        fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(path)
            .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode))),
        || format!("prepare {}", path.display()),
    )
}

/// The folder of the plugin sockets: root's, a real folder, writable by root
/// only (PLG-3; phase 2 design §1.2). Each plugin gets a folder of its own in
/// it when its socket is made. Anything else fails the start (FAIL-2).
fn plugin_dir(path: &Path) -> io::Result<()> {
    private_dir(path, 0o755)?;
    let meta = context(fs::symlink_metadata(path), || {
        format!("inspect {}", path.display())
    })?;
    use std::os::unix::fs::MetadataExt;
    if !meta.file_type().is_dir() || meta.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a folder owned by root for plugin sockets",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn single_instance(data: &Path) -> io::Result<File> {
    let path = data.join("lock");
    let file = context(File::create(&path), || format!("open {}", path.display()))?;
    // SAFETY: locking our own descriptor.
    context(
        cvt(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }),
        || "another glassbox service is already using this data folder".into(),
    )?;
    Ok(file)
}

/// Runs the core until SIGTERM or SIGINT. The signals must already be blocked
/// in every thread. Boxes keep running afterwards (REL-1).
pub fn run(options: Options, signals: libc::sigset_t) -> io::Result<()> {
    // SAFETY: trivially safe.
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the glassbox service must run as root",
        ));
    }
    // SAFETY: nothing is shared with other threads yet.
    unsafe { libc::umask(0o077) };
    // Descriptors inherited from whoever started the service must not travel
    // on to box monitors.
    paddock_isolation_ns::sys::close_on_exec_from(3)?;
    let settings = options.settings.clone();
    // Box users need to pass through, not to list.
    private_dir(&settings.data_dir, 0o711)?;
    let _instance = single_instance(&settings.data_dir)?;
    private_dir(&settings.boxes_dir(), 0o711)?;
    private_dir(&settings.closures_dir(), 0o711)?;
    let projects = settings.data_dir.join("projects");
    private_dir(&projects, 0o700)?;
    private_dir(&settings.runtime_dir, 0o755)?;
    private_dir(&settings.sockets_dir(), 0o700)?;
    plugin_dir(&options.plugin_dir)?;

    let files = LogFiles::new(projects);
    // Before the writer starts, so that nothing is written in between.
    let adopted = files.adopt_shared_history();
    let (bus, health, writer_thread) = writer::start(files.clone(), options.retention)?;
    match adopted {
        Ok(moved) if moved.is_empty() => {}
        Ok(moved) => bus.emit(
            &About::core(),
            NewEvent::new(
                Kind::CoreWarning,
                format!(
                    "History kept by an earlier version for all users together (projects {}) \
                     is now root's history only: other users no longer see their older log \
                     lines and events there.",
                    moved.join(", ")
                ),
                "Nothing to do; root can still read it",
            ),
        ),
        Err(e) => bus.internal_error(&About::core(), "move the earlier history", e),
    }
    let panic_bus = bus.clone();
    std::panic::set_hook(Box::new(move |panic| {
        panic_bus.internal_error(&About::core(), "continue (an internal fault)", panic);
    }));
    let poison_bus = bus.clone();
    let reporter = move || {
        let bus = poison_bus.clone();
        // The poisoned lock is still held here, and emitting takes locks.
        let spawned = std::thread::Builder::new()
            .name("poison-report".into())
            .spawn(move || {
                bus.internal_error(
                    &About::core(),
                    "trust a lock left by a thread that panicked",
                    "its data is used as it was left; later ones are not reported again",
                )
            });
        if let Err(e) = spawned {
            crate::events::log(&format!(
                "core.error: a lock was left by a thread that panicked; reporting it failed: {e}"
            ));
        }
    };
    if !paddock_api::util::on_poisoned_lock(reporter) {
        bus.internal_error(
            &About::core(),
            "watch for broken locks",
            "a reporter was set already",
        );
    }
    let state = State::open(&settings.data_dir.join("state.db"))
        .map_err(|e| io::Error::other(format!("open the state: {e}")))?;
    // Without its resource groups no box can be built; each start then fails
    // closed with this reason (SEC-8).
    if let Err(e) = cgroup::setup_root(&settings.cgroup_root) {
        bus.internal_error(&About::core(), "prepare resource limits", e);
    }
    // The network module's user (phase 2 design §1.2): --plugin-uid, else
    // the system user glassbox-net. Without one, no module can connect and
    // boxes that need a network do not start (SEC-8).
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_else(|e| {
        bus.internal_error(&About::core(), "read the list of users", e);
        String::new()
    });
    let module_user =
        network::plugin_user(options.plugin_uids.get(network::NAME).copied(), &passwd);
    // The proxy's folder (§6): without it ways in by host name cannot be
    // written, so none is open (FAIL-2); said, the rest works (FAIL-3).
    if let Some(user) = module_user {
        if let Err(e) = network::proxy_dir(&settings.data_dir, user) {
            bus.emit(
                &About::core(),
                NewEvent::new(
                    Kind::CoreError,
                    format!(
                        "glassbox could not prepare the reverse proxy's folder: {e}. Ways in by \
                         host name stay closed."
                    ),
                    format!(
                        "Make {} a folder (not a link), then restart glassbox",
                        settings.data_dir.join("proxy").display()
                    ),
                ),
            );
        }
    }
    let plugin_listener = match module_user {
        Some(user) => Some(network::listen(&options.plugin_dir, user)?),
        None => {
            bus.emit(
                &About::core(),
                NewEvent::new(
                    Kind::CoreWarning,
                    format!(
                        "There is no user {} for the network module, so it cannot connect; \
                         boxes whose project file connects them will not start.",
                        network::SYSTEM_USER
                    ),
                    "Install glassbox's network module",
                ),
            );
            None
        }
    };
    let supervisor = Supervisor::new(
        settings.clone(),
        state,
        files,
        bus.clone(),
        health,
        network::Network::new(module_user),
        options.agent_uids.clone(),
    );
    if let Some(plugin_listener) = plugin_listener {
        let host: Arc<dyn network::Host> = supervisor.clone();
        std::thread::Builder::new()
            .name("plugins".into())
            .spawn(move || network::serve(host, plugin_listener))?;
        let pinger = supervisor.clone();
        std::thread::Builder::new()
            .name("plugin-ping".into())
            .spawn(move || {
                let mut turns = 0u64;
                loop {
                    std::thread::sleep(Duration::from_millis(paddock_api::plugin::PING_EVERY_MS));
                    if let Err(e) = pinger.network.ping() {
                        network::Host::trouble(&*pinger, "ping the network module", &e);
                    }
                    if pinger.network.overdue() {
                        network::Host::plugin_down(&*pinger, network::NEVER);
                    }
                    turns += 1;
                    // The whole state again every minute (§1.5).
                    if turns.is_multiple_of(12) && pinger.network.connected() {
                        if let Err(problem) = pinger.push_desired() {
                            network::Host::trouble(
                                &*pinger,
                                "send the desired state to the network module",
                                &problem.message,
                            );
                        }
                    }
                }
            })?;
    }
    let listener = listen(&options.socket, options.socket_group)?;
    bus.emit(
        &About::core(),
        NewEvent::new(
            Kind::CoreStarted,
            format!(
                "The glassbox service started (version {}).",
                env!("CARGO_PKG_VERSION")
            ),
            "Nothing to do",
        ),
    );
    report_host(&supervisor);
    // Said as a core.error too; the core runs on: without the list the
    // proxy oneshot installs no name, which is closed (FAIL-2).
    if let Err(problem) = supervisor.publish_ingress_hosts() {
        eprintln!("core.error: {problem}");
    }
    supervisor.purge();
    supervisor.reconcile();

    let reconciler = supervisor.clone();
    std::thread::Builder::new()
        .name("reconcile".into())
        .spawn(move || {
            let mut turns = 0u64;
            loop {
                std::thread::sleep(Duration::from_secs(1));
                reconciler.reconcile();
                turns += 1;
                if turns.is_multiple_of(60) {
                    reconciler.purge();
                }
            }
        })?;
    let server = Arc::new(Server {
        supervisor,
        agent_uids: options.agent_uids.clone(),
        started_ms: now_ms(),
        admission: Mutex::default(),
    });
    let reporter = server.clone();
    std::thread::Builder::new()
        .name("refusals".into())
        .spawn(move || loop {
            std::thread::sleep(REFUSALS_EVERY);
            reporter.report_refusals();
        })?;
    std::thread::Builder::new()
        .name("accept".into())
        .spawn(move || server.accept(listener))?;

    let mut signal = 0;
    // SAFETY: waiting for the blocked signals of an initialised set.
    let error = unsafe { libc::sigwait(&signals, &mut signal) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    if !bus.flush() {
        crate::events::log("core.error: some history could not be stored while stopping");
    }
    drop(writer_thread); // it ends with the process
    match fs::remove_file(&options.socket) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Whether a release such as "5.4.0-1" is below 5.15.
fn older_than_tested(release: &str) -> bool {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(str::parse::<u32>);
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) < (5, 15),
        _ => true,
    }
}

/// Records what this machine cannot do (SEC-5: report, never change).
fn report_host(supervisor: &Supervisor) {
    let too_old = match fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(release) => older_than_tested(&release).then(|| {
            format!(
                "Linux kernel {} is older than glassbox is tested on (5.15), so known kernel \
                 faults may let an app out of its box.",
                release.trim()
            )
        }),
        Err(e) => Some(format!("Could not read the kernel version: {e}")),
    };
    if let Some(reason) = too_old {
        supervisor.bus.emit(
            &About::core(),
            NewEvent::new(Kind::CoreWarning, reason, "Update the system's kernel").human(),
        );
    }
    let landlock = paddock_isolation_ns::landlock::abi();
    let missing = match landlock {
        Ok(Some(_)) => None,
        Ok(None) => Some("The kernel has no Landlock; boxes are marked as weaker.".to_string()),
        Err(e) => Some(format!("Could not ask the kernel about Landlock: {e}")),
    };
    if let Some(reason) = missing {
        supervisor.bus.emit(
            &About::core(),
            NewEvent::new(Kind::CoreWarning, reason, "Run glassbox check for details"),
        );
    }
}

/// Which lines a `Logs` request asks for.
struct LineFilter<'a> {
    tail: Option<u32>,
    follow: bool,
    search: Option<&'a str>,
    since_ms: u64,
}

struct Server {
    supervisor: Arc<Supervisor>,
    agent_uids: Vec<u32>,
    started_ms: u64,
    admission: Mutex<Admission>,
}

/// Gives a connection back when its thread ends, however it ends.
struct Held {
    server: Arc<Server>,
    uid: u32,
}

impl Drop for Held {
    fn drop(&mut self) {
        lock(&self.server.admission).release(self.uid);
    }
}

impl Server {
    fn accept(self: Arc<Self>, listener: UnixListener) {
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    self.supervisor
                        .bus
                        .internal_error(&About::core(), "accept a connection", e);
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
            };
            // The kernel vouches for the user from the moment of connecting,
            // so connections are counted per user before any work is done.
            let uid = match peer_credentials(&stream) {
                Ok(peer) => peer.uid,
                Err(e) => {
                    self.supervisor
                        .bus
                        .internal_error(&About::core(), "identify a client", e);
                    continue;
                }
            };
            let admitted = lock(&self.admission).admit(uid);
            match admitted {
                Ok(()) => {}
                Err(Full::User) => {
                    let message = format!(
                        "You already have {USER_CONNECTIONS} connections open to glassbox."
                    );
                    self.refuse(
                        uid,
                        stream,
                        &message,
                        "Close other glassbox commands you started, such as logs --follow, and \
                         try again",
                    );
                    continue;
                }
                Err(Full::All) => {
                    self.refuse(uid, stream, "The service is busy.", "Try again in a moment");
                    continue;
                }
            }
            let held = Held {
                server: self.clone(),
                uid,
            };
            let spawned = std::thread::Builder::new()
                .name("client".into())
                .spawn(move || {
                    let server = &held.server;
                    if let Err(e) = server.serve(uid, stream) {
                        // A client that goes away or is too slow is normal;
                        // anything else is not.
                        if !matches!(
                            e.kind(),
                            io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                        ) {
                            server.supervisor.bus.internal_error(
                                &About::core(),
                                "serve a client",
                                e,
                            );
                        }
                    }
                    drop(held);
                });
            if let Err(e) = spawned {
                // The connection was given back when the closure was dropped.
                self.supervisor
                    .bus
                    .internal_error(&About::core(), "serve a client", e);
            }
        }
    }

    fn refuse(&self, uid: u32, mut stream: UnixStream, message: &str, fix: &str) {
        let refusals = &self.supervisor.bus.limits.refusals;
        if lock(refusals).note(uid, &format!("refused connections ({message})")) {
            // In that user's own history (RT2-1); root sees it too.
            self.supervisor.bus.emit(
                &About::client(uid),
                NewEvent::new(
                    Kind::CoreWarning,
                    format!("Refused a connection of user {uid}: {message}"),
                    fix,
                ),
            );
        }
        // A refused client is not waited for.
        if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(1))) {
            self.supervisor
                .bus
                .internal_error(&About::core(), "answer a refused connection", e);
            return;
        }
        let response = Response::Error {
            message: message.into(),
            suggested_fix: fix.into(),
        };
        if let Err(e) = write_message(&mut stream, &response) {
            // A refused client that has already gone is normal, as for any
            // client (`accept`); its refusal is recorded above. Shown as a
            // failure of glassbox it would let any user put a wrong fix on
            // root's screen (red-team round 2 note, USE-3).
            if !matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
            ) {
                self.supervisor.bus.internal_error(
                    &About::core(),
                    "answer a refused connection",
                    e,
                );
            }
        }
    }

    /// Refusals counted since the last report, as events.
    fn report_refusals(&self) {
        let repeats = lock(&self.supervisor.bus.limits.refusals).take();
        for (uid, reason, n) in repeats {
            let (who, about) = if uid == u32::MAX {
                ("further users".to_string(), About::core())
            } else {
                (format!("user {uid}"), About::client(uid))
            };
            self.supervisor.bus.emit(
                &about,
                NewEvent::new(
                    Kind::CoreWarning,
                    format!("Since the last report, {who} had {n} more {reason}."),
                    "Find out which program does this",
                ),
            );
        }
    }

    fn serve(&self, uid: u32, mut stream: UnixStream) -> io::Result<()> {
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        let peer = peer_credentials(&stream)?;
        let groups = peer_groups(&stream)?;
        let mut reader = BufReader::new(DeadlineReader {
            stream: stream.try_clone()?,
            deadline: Instant::now() + HELLO_TIME,
        });
        let hello = read_message::<Request>(&mut reader, MAX_REQUEST);
        let claimed = match hello {
            Ok(Some(Request::Hello { version, role })) if version == API_VERSION => role,
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(e),
            _ => {
                self.refuse(
                    uid,
                    stream,
                    "The client did not introduce itself with a supported version.",
                    "Update glassbox so that client and service match",
                );
                return Ok(());
            }
        };
        let caller = Caller {
            uid: peer.uid,
            gid: peer.gid,
            groups,
            role: policy::role(peer.uid, claimed, &self.agent_uids),
        };
        write_message(
            &mut stream,
            &Response::Hello {
                version: API_VERSION,
                role: caller.role,
            },
        )?;
        loop {
            reader.get_mut().deadline = Instant::now() + REQUEST_TIME;
            let request = match read_message::<Request>(&mut reader, MAX_REQUEST) {
                Ok(Some(r)) => r,
                Ok(None) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    self.refuse(
                        uid,
                        stream,
                        "The request could not be understood.",
                        "Update glassbox so that client and service match",
                    );
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if let Request::Logs {
                target,
                tail,
                follow,
                search,
                since_ms,
            } = &request
            {
                match self.logs(
                    &caller,
                    &mut stream,
                    target,
                    LineFilter {
                        tail: *tail,
                        follow: *follow,
                        search: search.as_deref(),
                        since_ms: since_ms.unwrap_or(0),
                    },
                ) {
                    Ok(sent) => sent?,
                    Err(problem) => write_message(&mut stream, &self.failure(&caller, problem))?,
                }
                continue;
            }
            let response = match self.handle(&caller, request) {
                Ok(response) => response,
                Err(problem) => self.failure(&caller, problem),
            };
            write_message(&mut stream, &response)?;
        }
    }

    /// Turns a failure into an answer, making sure it is also an event
    /// (FAIL-1).
    fn failure(&self, caller: &Caller, problem: Problem) -> Response {
        let bus = &self.supervisor.bus;
        if !problem.recorded && bus.within_budget(caller.uid, "failed requests") {
            bus.emit(
                &About::client(caller.uid),
                NewEvent::new(
                    Kind::CoreWarning,
                    format!("A request from user {} failed: {problem}", caller.uid),
                    problem.fix.clone(),
                ),
            );
        }
        Response::Error {
            message: problem.message,
            suggested_fix: problem.fix,
        }
    }

    fn warnings(&self) -> Vec<Warning> {
        let mut warnings: Vec<Warning> =
            lock(&self.supervisor.health).clone().into_iter().collect();
        // Said only once an outage was told, so never without a module user.
        warnings.extend(self.supervisor.network.warning());
        warnings.extend(self.supervisor.bus.recent_failures());
        warnings
    }

    fn visible_boxes(&self, caller: &Caller) -> Result<Vec<BoxInfo>, Problem> {
        let numbers = crate::supervisor::Numbers::default();
        self.supervisor
            .state
            .boxes()
            .map_err(|e| Problem::internal("read the box records", e))?
            .iter()
            .filter(|row| policy::may_access(caller, row.owner_uid))
            .map(|row| self.supervisor.info_among(row, &numbers))
            .collect()
    }

    fn handle(&self, caller: &Caller, request: Request) -> Result<Response, Problem> {
        let supervisor = &self.supervisor;
        Ok(match request {
            Request::Hello { .. } | Request::Logs { .. } => {
                return Err(Problem::new(
                    "That request is not valid here.",
                    "Update the glassbox client",
                ))
            }
            Request::Run { request_id, spec } => {
                supervisor.may(caller, Action::Run)?;
                let (info, timings) = supervisor.run(caller, &request_id, *spec)?;
                Response::Started {
                    info: Box::new(info),
                    timings,
                }
            }
            Request::Ps => {
                supervisor.may(caller, Action::Inspect)?;
                let mut warnings = self.warnings();
                // §4.8 "shown": root and the agent user itself see it.
                warnings.extend(supervisor.agent_notes(caller)?);
                Response::Boxes {
                    boxes: self.visible_boxes(caller)?,
                    warnings,
                }
            }
            Request::Why { target } => {
                supervisor.may(caller, Action::Inspect)?;
                Response::Why {
                    report: Box::new(supervisor.why(caller, &target)?),
                }
            }
            Request::Events { target, limit } => {
                supervisor.may(caller, Action::Inspect)?;
                Response::Events {
                    events: self.events(caller, target.as_ref(), limit.min(1000))?,
                    warnings: self.warnings(),
                }
            }
            Request::Stop { target } => {
                supervisor.may(caller, Action::Stop)?;
                Response::Ok {
                    message: supervisor.stop(caller, &target)?,
                }
            }
            Request::Remove {
                target,
                confirm_owner,
            } => {
                supervisor.may(caller, Action::Remove)?;
                Response::Ok {
                    message: supervisor.remove(caller, &target, confirm_owner)?,
                }
            }
            Request::ReportFailure {
                project,
                box_name,
                reason,
                suggested_fix,
            } => {
                supervisor.may(caller, Action::ReportFailure)?;
                if !supervisor.bus.within_budget(caller.uid, "failure reports") {
                    return Err(over_budget());
                }
                // Recorded whatever it says: refusing it would leave the
                // failure without an event (code review 18). The names are
                // only text here.
                let project = if paddock_api::util::valid_name(&project) {
                    project
                } else {
                    format!(
                        "\"{}\" (not a valid name)",
                        shorten(&printable(&project), 64)
                    )
                };
                let box_name = shorten(&printable(&box_name), 64);
                let (reason, suggested_fix) = report_texts(&reason, &suggested_fix);
                // The kind and source are fixed: a client cannot forge other
                // events.
                // Kept apart from the project's own history, which a client
                // must not be able to push out (code review 5).
                supervisor.bus.emit_from(
                    &About {
                        box_name,
                        ..About::client(caller.uid)
                    },
                    NewEvent::new(
                        Kind::BoxStartFailed,
                        format!("{reason} (project {project})"),
                        suggested_fix,
                    ),
                    "cli",
                );
                Response::Ok {
                    message: "Recorded.".into(),
                }
            }
            Request::ReportUsageError {
                reason,
                suggested_fix,
            } => {
                supervisor.may(caller, Action::ReportFailure)?;
                if !supervisor.bus.within_budget(caller.uid, "failure reports") {
                    return Err(over_budget());
                }
                let (reason, suggested_fix) = report_texts(&reason, &suggested_fix);
                supervisor.bus.emit_from(
                    &About::client(caller.uid),
                    NewEvent::new(Kind::UsageError, reason, suggested_fix),
                    "cli",
                );
                Response::Ok {
                    message: "Recorded.".into(),
                }
            }
            Request::ApproveGrant {
                target,
                class,
                grant,
            } => return Err(self.approve(caller, &target, class, &grant)),
            Request::ApplyProject {
                project,
                content,
                answers,
                folder,
                same_as,
            } => {
                supervisor.may(caller, Action::Run)?;
                Response::Ok {
                    message: supervisor.apply_project(
                        caller,
                        &project,
                        &content,
                        &answers,
                        folder.as_deref(),
                        same_as.as_deref(),
                    )?,
                }
            }
            Request::Access {
                project,
                content,
                folder,
                same_as,
                build,
            } => {
                supervisor.may(caller, Action::Inspect)?;
                let (lines, place) = supervisor.access(
                    caller,
                    &project,
                    &content,
                    folder.as_deref(),
                    same_as.as_deref(),
                    build.as_ref(),
                )?;
                Response::Access { lines, place }
            }
            // Agents and other users are refused inside, with an event
            // (SEC-7, audit item 2).
            Request::Revoke {
                project,
                box_name,
                line,
                owner,
            } => Response::Ok {
                message: supervisor.revoke_line(caller, &project, &box_name, &line, owner)?,
            },
            // Agents and other users are refused inside, with an event
            // (SEC-7, RT5-1).
            Request::Forget { project, owner } => Response::Ok {
                message: supervisor.forget_project(caller, &project, owner)?,
            },
            Request::Approvals { project, owner } => {
                supervisor.may(caller, Action::Inspect)?;
                Response::Approvals {
                    approvals: supervisor.approvals(caller, &project, owner)?,
                }
            }
            // Agents are refused inside, with an event (SEC-7).
            Request::Setting { ask_first } => Response::Ok {
                message: supervisor.setting(caller, ask_first)?,
            },
            Request::Trust {
                project,
                folder,
                trusted,
            } => Response::Ok {
                message: supervisor.trust(caller, &project, &folder, trusted)?,
            },
            Request::Agent { uid, approved } => Response::Ok {
                message: supervisor.agent(caller, uid, approved)?,
            },
            // Agents are refused inside, with an event (SEC-7).
            Request::ApproveLine {
                project,
                box_name,
                line,
                owner,
            } => Response::Ok {
                message: supervisor.approve_line(caller, &project, &box_name, &line, owner)?,
            },
            // Refused inside for anyone but root as a person (I7, SEC-7).
            Request::IngressAssign { what, uid } => Response::Ok {
                message: supervisor.ingress_assign(caller, &what, uid)?,
            },
            Request::Ingresses => Response::Ingresses {
                assignments: supervisor.ingresses(caller)?,
            },
            // Per owner (L5): another user's only for root, inside.
            Request::Network {
                project,
                owner,
                content,
            } => Response::Network {
                network: Box::new(supervisor.network_view(
                    caller,
                    &project,
                    owner,
                    content.as_deref(),
                )?),
            },
            Request::Activity { project, owner } => {
                let (edges, at_ms) = supervisor.activity_view(caller, &project, owner)?;
                Response::Activity { edges, at_ms }
            }
            Request::Status => {
                supervisor.may(caller, Action::Inspect)?;
                Response::Status {
                    status: CoreStatus {
                        version: env!("CARGO_PKG_VERSION").into(),
                        started_ms: self.started_ms,
                        pid: std::process::id(),
                        warnings: self.warnings(),
                        plugins: supervisor.plugins(caller)?,
                    },
                }
            }
        })
    }

    /// Grants arrive in phase 3. The rule about who may approve is enforced
    /// from the start (SEC-7).
    fn approve(&self, caller: &Caller, target: &BoxRef, class: Class, grant: &str) -> Problem {
        let row = match self.supervisor.resolve(caller, target, false) {
            Ok(row) => row,
            Err(problem) => return problem,
        };
        if caller.role == Role::Agent && !policy::may_approve(caller.role, class) {
            self.supervisor.bus.emit_limited(
                caller.uid,
                &About {
                    owner: row.owner_uid,
                    project: row.project,
                    box_id: row.id,
                    box_name: row.name,
                },
                NewEvent::new(
                    Kind::DeniedApi,
                    format!(
                        "An agent tried to approve the {class:?} grant \"{}\"; only a person may.",
                        printable(grant)
                    ),
                    "A person must decide about this grant",
                )
                .class(class)
                .human(),
                "policy",
            );
            return Problem::new(
                "Agents cannot approve sensitive or isolation-breaking grants.",
                "Ask a person to decide",
            )
            .recorded();
        }
        Problem::new(
            "Approving grants is not available in this version.",
            "Grants arrive in a later version; until then the access stays denied",
        )
    }

    /// The events a caller may see.
    fn events(
        &self,
        caller: &Caller,
        target: Option<&BoxRef>,
        limit: u32,
    ) -> Result<Vec<paddock_api::Event>, Problem> {
        let supervisor = &self.supervisor;
        supervisor.bus.flush(); // a failure shows up as a warning
        let internal = |e| Problem::internal("read the events", e);
        if let Some(target) = target {
            let row = supervisor.resolve(caller, target, true)?;
            return Ok(supervisor
                .files
                .events(
                    &[(row.owner_uid, row.project.clone())],
                    Some(&row.id),
                    limit,
                )
                .map_err(internal)?
                .into_iter()
                .map(|(_, e)| e)
                .collect());
        }
        if caller.uid == 0 {
            let projects = supervisor.files.projects().map_err(internal)?;
            return Ok(supervisor
                .files
                .events(&projects, None, limit)
                .map_err(internal)?
                .into_iter()
                .map(|(_, e)| e)
                .collect());
        }
        // Everything a user may see is in their own history.
        let projects = supervisor.files.projects_of(caller.uid).map_err(internal)?;
        let mut ids = vec![format!("uid:{}", caller.uid)];
        ids.extend(self.visible_boxes(caller)?.into_iter().map(|b| b.id));
        let mut events = Vec::new();
        for id in ids {
            let found = supervisor
                .files
                .events(&projects, Some(&id), limit)
                .map_err(internal)?;
            events.extend(found.into_iter().map(|(_, e)| e));
        }
        events.sort_by_key(|e| e.id);
        let skip = events.len().saturating_sub(limit as usize);
        Ok(events.split_off(skip))
    }

    /// Streams stored lines, then (when following) live ones until the box
    /// has ended.
    fn logs(
        &self,
        caller: &Caller,
        stream: &mut UnixStream,
        target: &BoxRef,
        filter: LineFilter<'_>,
    ) -> Result<io::Result<()>, Problem> {
        let LineFilter {
            tail,
            follow,
            search,
            since_ms,
        } = filter;
        let supervisor = &self.supervisor;
        supervisor.may(caller, Action::Inspect)?;
        // Access is checked once, here. Everything below reads by this id,
        // and a box record never changes its owner: a run reuses only its
        // caller's own box (owner decision 2026-11-30), so no page of the
        // history and nothing of the live feed read later can be another
        // user's (code review 8, CR-B; `Supervisor::run_locked`).
        let row = supervisor.resolve(caller, target, false)?;
        // Subscribe first, then let the store catch up: nothing falls between.
        let following = follow.then(|| supervisor.bus.hub.follow(&row.id));
        supervisor.bus.flush();
        // The highest line shown, per run.
        let mut shown: std::collections::HashMap<String, u64> = Default::default();
        let mut written: io::Result<()> = Ok(());
        supervisor
            .files
            .lines(
                row.owner_uid,
                &row.project,
                &row.id,
                tail,
                search,
                |mut lines| {
                    lines.retain(|l| l.time >= since_ms);
                    for line in &lines {
                        let last = shown.entry(line.run.clone()).or_default();
                        *last = (*last).max(line.seq);
                    }
                    written = write_message(stream, &Response::Lines { lines });
                    written.is_ok()
                },
            )
            .map_err(|e| Problem::internal("read the logs", e))?;
        if written.is_err() {
            return Ok(written);
        }
        if let Some(following) = following {
            let mut skipped_told = 0;
            loop {
                let wanted = |l: &LogLine| {
                    l.time >= since_ms
                        && shown.get(&l.run).is_none_or(|s| l.seq > *s)
                        && search.is_none_or(|q| l.text.contains(q))
                };
                match following.feed.recv_timeout(Duration::from_millis(200)) {
                    Ok(Feed::Lines(lines)) => {
                        let lines: Vec<LogLine> = lines.into_iter().filter(wanted).collect();
                        for line in &lines {
                            shown.insert(line.run.clone(), line.seq);
                        }
                        if !lines.is_empty() {
                            if let Err(e) = write_message(stream, &Response::Lines { lines }) {
                                return Ok(Err(e));
                            }
                        }
                    }
                    Ok(Feed::Event(event)) => {
                        let response = Response::Event {
                            event: Box::new(event),
                        };
                        if let Err(e) = write_message(stream, &response) {
                            return Ok(Err(e));
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        // The state is final only after the run's output has
                        // been published, so an empty queue now means done.
                        // This box, by its id, whatever now has its name.
                        if supervisor.box_by_id(caller, &row.id)?.state.is_final() {
                            break;
                        }
                        if gone(stream) {
                            return Ok(Ok(()));
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                let skipped = following.skipped.load(Ordering::SeqCst);
                if skipped > skipped_told {
                    let response = Response::Skipped {
                        lines: skipped - skipped_told,
                    };
                    skipped_told = skipped;
                    if let Err(e) = write_message(stream, &response) {
                        return Ok(Err(e));
                    }
                }
            }
        }
        let row = supervisor.box_by_id(caller, &row.id)?;
        let end = Response::End {
            lines_lost: supervisor.info(&row)?.lines_lost,
            info: Box::new(supervisor.info(&row)?),
            warnings: self.warnings(),
        };
        Ok(write_message(stream, &end))
    }
}

/// The reason and fix of a client's report, printable and of bounded size.
fn report_texts(reason: &str, fix: &str) -> (String, String) {
    (
        shorten(&printable(reason), REPORT_REASON),
        shorten(&printable(fix), REPORT_FIX),
    )
}

/// Longest reason and fix kept of a client's report.
pub const REPORT_REASON: usize = 4096;
pub const REPORT_FIX: usize = 1024;

fn over_budget() -> Problem {
    Problem::new(
        "Too many failure reports in a minute: this one was counted, not stored.",
        "Wait a minute",
    )
    .recorded()
}

/// Whether the client closed its side.
fn gone(stream: &UnixStream) -> bool {
    let mut byte = 0u8;
    // SAFETY: a one byte buffer; peeking does not consume.
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    n == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_users_can_never_lock_root_out() {
        // RT1-6: one user (an agent) holding every connection it can.
        let mut admission = Admission::default();
        for _ in 0..USER_CONNECTIONS {
            admission.admit(1000).unwrap();
        }
        assert_eq!(admission.admit(1000), Err(Full::User));
        // Many users together fill the shared connections...
        let mut uid = 2000;
        while admission.admit(uid).is_ok() {
            uid += 1;
        }
        assert_eq!(admission.admit(uid + 1), Err(Full::All));
        assert_eq!(admission.others, SHARED_CONNECTIONS);
        // ...and root still gets in.
        for _ in 0..ROOT_CONNECTIONS {
            admission.admit(0).unwrap();
        }
        assert_eq!(admission.admit(0), Err(Full::All));
        admission.release(1000);
        admission.release(0);
        assert!(admission.admit(0).is_ok());
        assert!(
            admission.admit(1000).is_ok(),
            "a released one can be used again"
        );
    }

    #[test]
    fn a_trickled_request_cannot_hold_a_connection() {
        // RT1-6 / code review 9: one byte at a time, each well within the
        // read timeout, never finishing the request.
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let trickle = std::thread::spawn(move || {
            for _ in 0..40 {
                if io::Write::write_all(&mut theirs, b" ").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let began = Instant::now();
        let mut reader = BufReader::new(DeadlineReader {
            stream: ours,
            deadline: Instant::now() + Duration::from_millis(300),
        });
        let error = read_message::<Request>(&mut reader, MAX_REQUEST).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            began.elapsed() < Duration::from_secs(1),
            "{:?}",
            began.elapsed()
        );
        drop(reader);
        trickle.join().unwrap();
    }

    #[test]
    fn old_and_unreadable_kernels_are_reported() {
        assert!(older_than_tested("5.4.0-150-generic"));
        assert!(older_than_tested("garbage"));
        assert!(!older_than_tested("5.15.146.1-microsoft-standard-WSL2\n"));
        assert!(!older_than_tested("6.8.0"));
    }
}
