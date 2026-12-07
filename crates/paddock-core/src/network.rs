//! The core's side of the network module (phase 2 design §1; PLG-1..6).
//!
//! The core listens on `<plugin dir>/network/network.sock` (0660, the
//! module's group; folder 0750) and the module connects. A connection is
//! accepted only from the module's user (never root), whose process holds
//! no capability beyond its manifest in any set (§1.2, L4), and only after a
//! manifest the core accepts (PLG-2, PLG-6). Anything else is closed with a
//! `denied.api` event in glassbox's own history (budgeted per user). One
//! connection at a time: a second is refused while the first answers pings.
//!
//! [`Network`] holds the live connection and lets the supervisor send the
//! desired state, wait for its `Status`, and attach and detach boxes, each
//! with a time limit; nothing here waits without one (FAIL-2).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use paddock_api::plugin::fdio::{self, FdReader};
use paddock_api::plugin::{
    self, AttachResult, BoxNetConfig, Manifest, NetKey, NetProject, Outcome, ProjectResult, ToCore,
    ToPlugin, MAX_PLUGIN_MESSAGE,
};
use paddock_api::{PluginHealth, Warning};
use paddock_isolation_ns::sys::context;

use crate::{lock, unpoison};

/// The name of the network plugin and its socket.
pub const NAME: &str = "network";
/// The system user the shipped module runs as, when no `--plugin-uid` says.
pub const SYSTEM_USER: &str = "glassbox-net";
/// Limit for anything one wiring waits for (§2: 10 s in total).
pub const WIRING_LIMIT: Duration = Duration::from_secs(10);
/// What to do when the module fails.
pub const MODULE_FIX: &str =
    "Check that the network module runs (glassbox check, journalctl -u glassbox-network), then \
     run again";
/// Problems and checks of one `Pong` kept, at most each.
const MAX_REPORTED: usize = 64;

/// Names of capability bits, for messages (`linux/capability.h`).
const CAPABILITIES: [&str; 41] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

/// The capability mask a manifest's names stand for; an unknown name is an
/// error (the manifest check refuses those already).
pub fn capability_mask(names: &[String]) -> Result<u64, String> {
    let mut mask = 0u64;
    for name in names {
        let bit = CAPABILITIES
            .iter()
            .position(|c| c == name)
            .ok_or_else(|| format!("{name} is not a capability glassbox knows"))?;
        mask |= 1 << bit;
    }
    Ok(mask)
}

fn capability_names(mask: u64) -> String {
    (0..64)
        .filter(|bit| mask & (1u64 << bit) != 0)
        .map(|bit| {
            CAPABILITIES
                .get(bit)
                .map_or_else(|| format!("capability {bit}"), |c| c.to_string())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Checks a peer's `/proc/<pid>/status` (L4): every uid is the module's,
/// and no capability set holds a bit outside `allowed`.
pub fn check_status(status: &str, uid: u32, allowed: u64) -> Result<(), String> {
    let mut seen = 0;
    for line in status.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "Uid" => {
                seen += 1;
                let all: Vec<&str> = value.split_whitespace().collect();
                if all.len() != 4 || all.iter().any(|u| u.parse::<u32>() != Ok(uid)) {
                    return Err(format!(
                        "its process does not run as user {uid} throughout ({value})"
                    ));
                }
            }
            "CapEff" | "CapPrm" | "CapAmb" | "CapBnd" | "CapInh" => {
                seen += 1;
                let mask = u64::from_str_radix(value, 16)
                    .map_err(|_| format!("its {key} cannot be read"))?;
                let extra = mask & !allowed;
                if extra != 0 {
                    return Err(format!(
                        "its process holds {} in {key}, beyond its manifest",
                        capability_names(extra)
                    ));
                }
            }
            _ => {}
        }
    }
    if seen != 6 {
        return Err("its process's identity cannot be read".into());
    }
    Ok(())
}

/// Who may be the network module.
#[derive(Debug, Clone, Copy)]
pub struct PluginUser {
    pub uid: u32,
    pub gid: u32,
}

/// The module's user: `--plugin-uid network=<uid>`, else the system user
/// `glassbox-net`; its group is its primary group, or the uid when the user
/// is not in `/etc/passwd` (test users). `None`: no module can connect.
pub fn plugin_user(configured: Option<u32>, passwd: &str) -> Option<PluginUser> {
    let entry = |pred: &dyn Fn(&[&str]) -> bool| -> Option<(u32, u32)> {
        passwd.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 4 || !pred(&f) {
                return None;
            }
            Some((f[2].parse().ok()?, f[3].parse().ok()?))
        })
    };
    let (uid, gid) = match configured {
        Some(uid) => {
            let gid = entry(&|f| f[2].parse() == Ok(uid)).map_or(uid, |(_, g)| g);
            (uid, gid)
        }
        None => entry(&|f| f[0] == SYSTEM_USER)?,
    };
    (uid != 0 && gid != 0).then_some(PluginUser { uid, gid })
}

/// The folder the module writes the reverse proxy's fragment and
/// `routes.json` in (phase 2 design §6): `<data dir>/proxy`, a real folder
/// owned by the module's user, 0755 (Caddy reads it; nobody else writes).
/// Made by the core, which runs as root, so that the module needs no right
/// beyond its own folder; a link or a file there is refused, never followed.
pub fn proxy_dir(data_dir: &Path, user: PluginUser) -> io::Result<std::path::PathBuf> {
    let folder = data_dir.join("proxy");
    match fs::DirBuilder::new().mode(0o755).create(&folder) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return context(Err(e), || format!("create {}", folder.display()))
        }
        _ => {}
    }
    let meta = fs::symlink_metadata(&folder)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} must be a folder", folder.display()),
        ));
    }
    chown(&folder, Some(user.uid), Some(user.gid))?;
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755))?;
    Ok(folder)
}

/// Makes `<dir>/network/` (0750 root:gid, a real folder) and the socket in
/// it (0660 root:gid).
pub fn listen(dir: &Path, user: PluginUser) -> io::Result<UnixListener> {
    let folder = dir.join(NAME);
    match fs::DirBuilder::new().mode(0o750).create(&folder) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return context(Err(e), || format!("create {}", folder.display()))
        }
        _ => {}
    }
    let meta = fs::symlink_metadata(&folder)?;
    if !meta.file_type().is_dir() || meta.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} must be a folder owned by root", folder.display()),
        ));
    }
    chown(&folder, Some(0), Some(user.gid))?;
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o750))?;
    let socket = plugin::socket_path(dir, NAME);
    match fs::remove_file(&socket) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = context(UnixListener::bind(&socket), || {
        format!("create {}", socket.display())
    })?;
    chown(&socket, Some(0), Some(user.gid))?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

/// The live connection.
struct Conn {
    id: u64,
    writer: Arc<Mutex<UnixStream>>,
    last_pong: Instant,
    manifest: Manifest,
}

/// An outage of the module (§1.4): since when, and whether `plugin.down`
/// was said for it (once per outage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Down {
    since_ms: u64,
    told: bool,
}

#[derive(Default)]
struct Inner {
    conn: Option<Conn>,
    /// `None` once a module was welcomed, until it goes away.
    down: Option<Down>,
    up_since_ms: u64,
    /// What the module said in its last `Pong` (§1.4).
    problems: Vec<plugin::Problem>,
    checks: Vec<plugin::Check>,
    /// The newest `Status`: generation and per-project results.
    status: Option<(u64, Vec<ProjectResult>)>,
    attaches: HashMap<u64, Option<AttachResult>>,
    detaches: HashMap<u64, Option<Outcome>>,
    /// The module's newest traffic counters (NET-8, §7); none while away.
    activity: Option<plugin::Activity>,
    /// When the latest generations were sent, to tell when the proxy's
    /// confirmation of one was (I6 c). Not kept across a restart: until a
    /// new confirmation nothing waiting for one is given back (FAIL-2).
    sent_ms: std::collections::VecDeque<(u64, u64)>,
    /// When the generation the proxy last confirmed was sent (I6 c, §6).
    proxy_confirmed_ms: Option<u64>,
}

/// Generations whose send time is kept for the proxy's confirmation.
const SENT_KEPT: usize = 256;

pub struct Network {
    pub user: Option<PluginUser>,
    inner: Mutex<Inner>,
    changed: Condvar,
    next: AtomicU64,
    generation: AtomicU64,
}

/// Why something sent to the module did not happen.
pub fn not_connected() -> String {
    "the network module is not connected".into()
}

impl Network {
    pub fn new(user: Option<PluginUser>) -> Network {
        Network {
            user,
            // Down from the start until a module is welcomed; said only once
            // it has been so for the health deadline (§1.4).
            inner: Mutex::new(Inner {
                down: Some(Down {
                    since_ms: paddock_api::util::now_ms(),
                    told: false,
                }),
                ..Inner::default()
            }),
            changed: Condvar::new(),
            next: AtomicU64::new(1),
            // Generations rise also across core restarts.
            generation: AtomicU64::new(paddock_api::util::now_ms()),
        }
    }

    pub fn connected(&self) -> bool {
        lock(&self.inner).conn.is_some()
    }

    /// The event kinds the connected module may emit.
    pub fn manifest_events(&self) -> Vec<String> {
        lock(&self.inner)
            .conn
            .as_ref()
            .map(|c| c.manifest.events.clone())
            .unwrap_or_default()
    }

    fn send(&self, message: &ToPlugin, fds: &[BorrowedFd<'_>]) -> Result<(), String> {
        let writer = lock(&self.inner)
            .conn
            .as_ref()
            .map(|c| c.writer.clone())
            .ok_or_else(not_connected)?;
        let stream = lock(&writer);
        fdio::send_message(&stream, message, fds)
            .map_err(|e| format!("the network module could not be reached: {e}"))
    }

    /// Sends a whole desired state; returns its generation. A module that
    /// connects later gets one built afresh ([`Host::desired_due`]).
    /// `built_ms`: when the state was read, strictly after every release it
    /// leaves out (I6 c); a confirmation of it frees only those.
    pub fn send_desired(
        &self,
        built_ms: u64,
        projects: Vec<NetProject>,
        reserved_subnets: Vec<std::net::Ipv4Addr>,
        ingress: Vec<plugin::NetIngress>,
    ) -> (u64, Result<(), String>) {
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut inner = lock(&self.inner);
            inner.sent_ms.push_back((generation, built_ms));
            while inner.sent_ms.len() > SENT_KEPT {
                inner.sent_ms.pop_front();
            }
        }
        let message = ToPlugin::Desired {
            generation,
            projects,
            reserved_subnets,
            ingress,
        };
        (generation, self.send(&message, &[]))
    }

    /// The module says the proxy serves the ways in of `generation` (§6).
    /// Only a generation this core sent counts (FAIL-2: a word about one it
    /// does not know frees nothing).
    fn proxy_confirmed(&self, generation: u64) {
        let mut inner = lock(&self.inner);
        let sent = inner
            .sent_ms
            .iter()
            .find(|(g, _)| *g == generation)
            .map(|(_, at)| *at);
        if let Some(at) = sent {
            if inner.proxy_confirmed_ms.is_none_or(|old| old < at) {
                inner.proxy_confirmed_ms = Some(at);
            }
        }
    }

    /// I6 (c): when the state the proxy last confirmed it serves was sent;
    /// everything released before then is no longer named by its routes.
    pub fn proxy_confirmed_ms(&self) -> Option<u64> {
        lock(&self.inner).proxy_confirmed_ms
    }

    /// The module's newest traffic counters (NET-8), if it sent any.
    pub fn activity(&self) -> Option<plugin::Activity> {
        lock(&self.inner).activity.clone()
    }

    /// The module's newest word on each project: generation and results.
    pub fn latest_status(&self) -> Option<(u64, Vec<ProjectResult>)> {
        lock(&self.inner).status.clone()
    }

    /// The module's results for `generation` or a later one.
    pub fn wait_status(
        &self,
        generation: u64,
        limit: Duration,
    ) -> Result<Vec<ProjectResult>, String> {
        let deadline = Instant::now() + limit;
        let mut inner = lock(&self.inner);
        loop {
            if let Some((g, results)) = &inner.status {
                if *g >= generation {
                    return Ok(results.clone());
                }
            }
            if inner.conn.is_none() {
                return Err(not_connected());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("the network module did not apply the change in time".into());
            }
            inner = self
                .changed
                .wait_timeout(inner, left)
                .unwrap_or_else(unpoison)
                .0;
        }
    }

    /// Hands a box's network namespace to the module and waits for its
    /// settings, until `deadline`.
    pub fn attach(
        &self,
        key: NetKey,
        netns: BorrowedFd<'_>,
        deadline: Instant,
    ) -> Result<BoxNetConfig, String> {
        let req = self.next.fetch_add(1, Ordering::SeqCst);
        lock(&self.inner).attaches.insert(req, None);
        let sent = self.send(&ToPlugin::Attach { req, key }, &[netns]);
        let result = sent.and_then(|()| {
            self.wait(deadline, |inner| match inner.attaches.get(&req) {
                Some(Some(result)) => Some(result.clone()),
                _ => None,
            })
        });
        lock(&self.inner).attaches.remove(&req);
        match result.map_err(|e| {
            if e.contains("in time") {
                "the network module did not answer in time".to_string()
            } else {
                e
            }
        })? {
            AttachResult::Attached { config } => Ok(config),
            AttachResult::Refused { reason } => Err(format!(
                "the network module refused: {}",
                paddock_api::util::shorten(&paddock_api::util::printable(&reason), 512)
            )),
        }
    }

    /// Asks the module to detach a box (idempotent, REL-3), with the address
    /// the core stored for it, if any (N10).
    pub fn detach(
        &self,
        key: NetKey,
        address: Option<std::net::Ipv4Addr>,
        limit: Duration,
    ) -> Result<(), String> {
        let req = self.next.fetch_add(1, Ordering::SeqCst);
        lock(&self.inner).detaches.insert(req, None);
        let sent = self.send(&ToPlugin::Detach { req, key, address }, &[]);
        let result = sent.and_then(|()| {
            self.wait(Instant::now() + limit, |inner| {
                match inner.detaches.get(&req) {
                    Some(Some(result)) => Some(result.clone()),
                    _ => None,
                }
            })
        });
        lock(&self.inner).detaches.remove(&req);
        match result? {
            Outcome::Applied => Ok(()),
            Outcome::Refused { reason } => Err(format!(
                "the network module refused to detach: {}",
                paddock_api::util::shorten(&paddock_api::util::printable(&reason), 512)
            )),
        }
    }

    fn wait<T>(
        &self,
        deadline: Instant,
        mut ready: impl FnMut(&Inner) -> Option<T>,
    ) -> Result<T, String> {
        let mut inner = lock(&self.inner);
        loop {
            if let Some(found) = ready(&inner) {
                return Ok(found);
            }
            if inner.conn.is_none() {
                return Err(not_connected());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("the network module did not answer in time".into());
            }
            inner = self
                .changed
                .wait_timeout(inner, left)
                .unwrap_or_else(unpoison)
                .0;
        }
    }

    /// Whether a new module may take over: none is connected, or the one
    /// that is has not answered a ping for the health deadline (§1.2).
    fn may_take_over(inner: &Inner) -> bool {
        match &inner.conn {
            None => true,
            Some(c) => c.last_pong.elapsed() > Duration::from_millis(plugin::HEALTH_DEADLINE_MS),
        }
    }

    /// Makes `stream` the live connection, checked and taken under one
    /// lock; the earlier one is closed. `Ok(None)`: another module is
    /// connected and answering.
    fn adopt(&self, stream: &UnixStream, manifest: Manifest) -> io::Result<Option<u64>> {
        let writer = Arc::new(Mutex::new(stream.try_clone()?));
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let mut inner = lock(&self.inner);
        if !Network::may_take_over(&inner) {
            return Ok(None);
        }
        if let Some(old) = inner.conn.take() {
            if let Err(e) = lock(&old.writer).shutdown(std::net::Shutdown::Both) {
                crate::events::log(&format!(
                    "core.warning: the earlier network module's connection could not be closed: {e}"
                ));
            }
        }
        inner.conn = Some(Conn {
            id,
            writer,
            last_pong: Instant::now(),
            manifest,
        });
        self.changed.notify_all();
        Ok(Some(id))
    }

    /// The connection `id` ended. True: an outage to be said now
    /// (`plugin.down`, once per outage, §1.4).
    fn dropped(&self, id: u64) -> bool {
        let mut inner = lock(&self.inner);
        let mut tell = false;
        if inner.conn.as_ref().is_some_and(|c| c.id == id) {
            inner.conn = None;
            inner.problems.clear();
            inner.checks.clear();
            inner.activity = None;
            let down = inner.down.get_or_insert(Down {
                since_ms: paddock_api::util::now_ms(),
                told: false,
            });
            tell = !std::mem::replace(&mut down.told, true);
        }
        self.changed.notify_all();
        tell
    }

    /// The connection `id` was welcomed: the outage ends. `Some(since)`:
    /// it had been said, so `plugin.up` is due (§1.4).
    fn welcomed(&self, id: u64) -> Option<u64> {
        let mut inner = lock(&self.inner);
        if !inner.conn.as_ref().is_some_and(|c| c.id == id) {
            return None;
        }
        inner.up_since_ms = paddock_api::util::now_ms();
        inner.down.take().filter(|d| d.told).map(|d| d.since_ms)
    }

    /// No module since the core started, for the health deadline: said once
    /// (§1.4). Called every few seconds.
    pub fn overdue(&self) -> bool {
        let mut inner = lock(&self.inner);
        if inner.conn.is_some() {
            return false;
        }
        let Some(down) = inner.down.as_mut() else {
            return false;
        };
        let late =
            paddock_api::util::now_ms().saturating_sub(down.since_ms) >= plugin::HEALTH_DEADLINE_MS;
        if down.told || !late {
            return false;
        }
        down.told = true;
        true
    }

    fn is_current(&self, id: u64) -> bool {
        lock(&self.inner).conn.as_ref().is_some_and(|c| c.id == id)
    }

    /// Whether connection `id` has answered no ping for the health deadline,
    /// whatever else it sent (§1.4).
    fn pong_overdue(&self, id: u64) -> bool {
        lock(&self.inner).conn.as_ref().is_some_and(|c| {
            c.id == id && c.last_pong.elapsed() > Duration::from_millis(plugin::HEALTH_DEADLINE_MS)
        })
    }

    fn pong(
        &self,
        id: u64,
        problems: Vec<plugin::Problem>,
        checks: Vec<plugin::Check>,
        activity: Option<plugin::Activity>,
    ) {
        let mut inner = lock(&self.inner);
        if !inner.conn.as_ref().is_some_and(|c| c.id == id) {
            return;
        }
        if let Some(mut a) = activity {
            // Bounded like problems; names are shortened and made printable.
            a.boxes.truncate(plugin::MAX_ACTIVITY_ITEMS);
            a.flows.truncate(plugin::MAX_ACTIVITY_ITEMS);
            for f in &mut a.flows {
                f.peer = f
                    .peer
                    .take()
                    .map(|p| paddock_api::util::shorten(&paddock_api::util::printable(&p), 253));
            }
            inner.activity = Some(a);
        }
        if let Some(c) = inner.conn.as_mut() {
            c.last_pong = Instant::now();
        }
        let text = |t: &str| paddock_api::util::shorten(&paddock_api::util::printable(t), 512);
        inner.problems = problems
            .into_iter()
            .take(MAX_REPORTED)
            .map(|p| plugin::Problem {
                what: text(&p.what),
                reason: text(&p.reason),
                suggested_fix: text(&p.suggested_fix),
                ..p
            })
            .collect();
        inner.checks = checks
            .into_iter()
            .take(MAX_REPORTED)
            .map(|c| plugin::Check {
                name: text(&c.name),
                detail: text(&c.detail),
                suggested_fix: text(&c.suggested_fix),
                ..c
            })
            .collect();
    }

    /// The module's health for a caller (§1.4, §7): problems only when
    /// `sees` allows them (L5), machine checks always.
    pub fn health(&self, sees: impl Fn(&plugin::Problem) -> bool) -> PluginHealth {
        let inner = lock(&self.inner);
        let up = inner.conn.is_some() && inner.down.is_none();
        PluginHealth {
            name: NAME.into(),
            up,
            since_ms: inner.down.map_or(inner.up_since_ms, |d| d.since_ms),
            problems: inner.problems.iter().filter(|p| sees(p)).cloned().collect(),
            checks: inner.checks.clone(),
        }
    }

    /// While an outage that was said lasts: a warning for `ps` and the
    /// other views (FAIL-3).
    pub fn warning(&self) -> Option<Warning> {
        let down = lock(&self.inner).down.filter(|d| d.told)?;
        Some(Warning {
            reason: "The network module is not connected. Running boxes keep their connections as \
                     they are; names are not answered; boxes that need a network do not start."
                .into(),
            suggested_fix: MODULE_FIX.into(),
            since_ms: down.since_ms,
        })
    }

    fn status(&self, generation: u64, results: Vec<ProjectResult>) {
        let mut inner = lock(&self.inner);
        if inner.status.as_ref().is_none_or(|(g, _)| *g <= generation) {
            inner.status = Some((generation, results));
        }
        self.changed.notify_all();
    }

    fn attached(&self, req: u64, result: AttachResult) -> bool {
        let mut inner = lock(&self.inner);
        let known = match inner.attaches.get_mut(&req) {
            Some(slot @ None) => {
                *slot = Some(result);
                true
            }
            _ => false,
        };
        self.changed.notify_all();
        known
    }

    fn detached(&self, req: u64, result: Outcome) -> bool {
        let mut inner = lock(&self.inner);
        let known = match inner.detaches.get_mut(&req) {
            Some(slot @ None) => {
                *slot = Some(result);
                true
            }
            _ => false,
        };
        self.changed.notify_all();
        known
    }

    /// Pings the live module (PLG-4); called every few seconds.
    pub fn ping(&self) -> Result<(), String> {
        if !self.connected() {
            return Ok(());
        }
        let seq = self.next.fetch_add(1, Ordering::SeqCst);
        self.send(&ToPlugin::Ping { seq }, &[])
    }
}

/// What the network side needs from the rest of the core.
pub trait Host: Send + Sync + 'static {
    fn network(&self) -> &Network;
    /// A connection refused or failed: `denied.api` (refused) or
    /// `core.warning`, in glassbox's own history, budgeted per `uid`.
    fn refused(&self, uid: u32, reason: &str);
    fn trouble(&self, what: &str, error: &str);
    /// After `Welcome`: the whole desired state is due.
    fn desired_due(&self);
    /// A `Status`: keep the first assignments (REL-4).
    fn assignments(&self, status: &plugin::ModuleStatus);
    /// Events from the module, by number (H7).
    fn events(&self, events: Vec<plugin::PluginEvent>, allowed: &[String]);
    /// `plugin.down`, once per outage (§1.4).
    fn plugin_down(&self, why: &str);
    /// `plugin.up` after an outage that began at `since_ms` (§1.4).
    fn plugin_up(&self, since_ms: u64);
}

/// Accepts module connections until the process ends.
pub fn serve(host: Arc<dyn Host>, listener: UnixListener) {
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                host.trouble("accept a connection of the network module", &e.to_string());
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        let host = host.clone();
        let spawned = std::thread::Builder::new()
            .name("plugin-network".into())
            .spawn(move || connection(host, stream));
        if let Err(e) = spawned {
            crate::events::log(&format!(
                "core.error: a connection of the network module could not be served: {e}"
            ));
        }
    }
}

fn refuse(host: &Arc<dyn Host>, stream: &UnixStream, uid: u32, reason: &str) {
    host.refused(uid, reason);
    // Told why, if it still listens; a peer that has gone is normal.
    if stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .is_ok()
    {
        let refusal = ToPlugin::Refused {
            reason: reason.to_string(),
        };
        if let Err(e) = fdio::send_message(stream, &refusal, &[]) {
            if !matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::WouldBlock
            ) {
                host.trouble("answer a refused network module", &e.to_string());
            }
        }
    }
}

/// Checks a peer and its manifest (§1.2); the manifest on success.
fn admit(
    host: &Arc<dyn Host>,
    stream: &UnixStream,
    reader: &mut FdReader,
) -> Result<Manifest, (u32, String)> {
    let peer = crate::daemon::peer_credentials(stream).map_err(|e| (u32::MAX, e.to_string()))?;
    let user = host.network().user;
    let Some(user) = user.filter(|u| u.uid == peer.uid && peer.uid != 0) else {
        return Err((
            peer.uid,
            format!(
                "only the network module's own user may connect here, and never root (user {})",
                peer.uid
            ),
        ));
    };
    stream
        .set_read_timeout(Some(Duration::from_millis(plugin::HELLO_TIMEOUT_MS)))
        .map_err(|e| (peer.uid, e.to_string()))?;
    let manifest = match reader.read::<ToCore>() {
        Ok(Some((ToCore::Hello { manifest }, fds))) if fds.is_empty() => manifest,
        Ok(Some(_)) => return Err((peer.uid, "it did not introduce itself first".into())),
        Ok(None) => return Err((peer.uid, "it closed the connection".into())),
        Err(e) => return Err((peer.uid, format!("its introduction could not be read: {e}"))),
    };
    manifest.check().map_err(|e| (peer.uid, e))?;
    if manifest.name != NAME {
        return Err((
            peer.uid,
            format!(
                "plugin {} cannot use the network module's socket",
                paddock_api::util::printable(&manifest.name)
            ),
        ));
    }
    let allowed = capability_mask(&manifest.capabilities).map_err(|e| (peer.uid, e))?;
    recheck(stream, user.uid, allowed).map_err(|e| (peer.uid, e))?;
    Ok(manifest)
}

/// The peer's process as it is now (L4): read while it is connected; its
/// uid is checked there as well, so a pid reused by another user's process
/// cannot pass. Done at `Hello` and again at every `Pong`.
fn recheck(stream: &UnixStream, uid: u32, allowed: u64) -> Result<(), String> {
    let peer = crate::daemon::peer_credentials(stream).map_err(|e| e.to_string())?;
    let status = fs::read_to_string(format!("/proc/{}/status", peer.pid))
        .map_err(|e| format!("its process cannot be inspected: {e}"))?;
    check_status(&status, uid, allowed)?;
    match crate::daemon::peer_credentials(stream) {
        Ok(again) if again.pid == peer.pid && again.uid == peer.uid => Ok(()),
        _ => Err("its process changed while it was checked".into()),
    }
}

/// Why a module is down, for `plugin.down` (§1.4).
pub const CLOSED: &str = "Its connection ended.";
pub const SILENT: &str = "It stopped answering.";
pub const NEVER: &str = "It has not connected since glassbox started.";

fn connection(host: Arc<dyn Host>, stream: UnixStream) {
    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            host.trouble("read from the network module", &e.to_string());
            return;
        }
    };
    let mut reader = FdReader::new(reader_stream, MAX_PLUGIN_MESSAGE);
    let manifest = match admit(&host, &stream, &mut reader) {
        Ok(m) => m,
        Err((uid, reason)) => {
            refuse(&host, &stream, uid, &reason);
            return;
        }
    };
    let network = host.network();
    let events = manifest.events.clone();
    let allowed_caps = manifest.capabilities.clone();
    // admit() checked it is the module's user.
    let uid = network.user.map_or(u32::MAX, |u| u.uid);
    let id = match network.adopt(&stream, manifest) {
        Ok(Some(id)) => id,
        Ok(None) => {
            refuse(
                &host,
                &stream,
                uid,
                "another network module is connected and answering",
            );
            return;
        }
        Err(e) => {
            host.trouble("take the network module's connection", &e.to_string());
            return;
        }
    };
    let welcome = ToPlugin::Welcome {
        version: plugin::PLUGIN_API_VERSION,
    };
    if let Err(e) = network.send(&welcome, &[]) {
        host.trouble("welcome the network module", &e);
        if network.dropped(id) {
            host.plugin_down(CLOSED);
        }
        return;
    }
    if let Some(since) = network.welcomed(id) {
        host.plugin_up(since);
    }
    // The whole state, built afresh from the store (REL-2, REL-4).
    host.desired_due();
    // Pings every few seconds keep it under watch; a silent module stops
    // the read here after the health deadline.
    if let Err(e) = stream.set_read_timeout(Some(Duration::from_millis(plugin::HEALTH_DEADLINE_MS)))
    {
        host.trouble("watch the network module", &e.to_string());
    }
    let mut why = CLOSED;
    loop {
        if !network.is_current(id) {
            break;
        }
        // §1.4: no Pong for the deadline is down, whatever else it sends.
        if network.pong_overdue(id) {
            host.trouble("hear from the network module", "it answered no ping");
            why = SILENT;
            break;
        }
        let (message, fds): (ToCore, Vec<OwnedFd>) = match reader.read::<ToCore>() {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                host.trouble("hear from the network module", "it stopped answering");
                why = SILENT;
                break;
            }
            Err(e) => {
                host.trouble("read from the network module", &e.to_string());
                break;
            }
        };
        if let Err(e) = message.check_fds(fds.len()) {
            host.trouble("read from the network module", &e);
            break;
        }
        match message {
            ToCore::Hello { .. } => {
                host.trouble("read from the network module", "it introduced itself twice");
                break;
            }
            ToCore::Status {
                generation,
                per_project,
                status,
            } => {
                if let Some(g) = status.proxy_confirmed {
                    network.proxy_confirmed(g);
                }
                host.assignments(&status);
                network.status(generation, per_project);
            }
            ToCore::Attached { req, result } => {
                if !network.attached(req, result) {
                    host.trouble(
                        "match an answer of the network module",
                        &format!("no attach {req} is waiting"),
                    );
                }
            }
            ToCore::Detached { req, result } => {
                if !network.detached(req, result) {
                    host.trouble(
                        "match an answer of the network module",
                        &format!("no detach {req} is waiting"),
                    );
                }
            }
            ToCore::Events { seq, events: list } => {
                host.events(list, &events);
                if let Err(e) = network.send(&ToPlugin::EventsAck { seq }, &[]) {
                    host.trouble("acknowledge the network module's events", &e);
                }
            }
            ToCore::Pong {
                problems,
                checks,
                activity,
                ..
            } => {
                // §1.2: the capability check holds while connected, not
                // only at Hello.
                let still = match capability_mask(&allowed_caps) {
                    Ok(mask) => recheck(&stream, uid, mask),
                    Err(e) => Err(e),
                };
                if let Err(reason) = still {
                    host.refused(uid, &format!("while connected: {reason}"));
                    break;
                }
                network.pong(id, problems, checks, activity);
            }
        }
    }
    if network.dropped(id) {
        host.plugin_down(why);
    }
    if let Err(e) = stream.shutdown(std::net::Shutdown::Both) {
        if e.kind() != io::ErrorKind::NotConnected {
            host.trouble("close the network module's connection", &e.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    const STATUS: &str =
        "Name:\tpython3\nUid:\t65510\t65510\t65510\t65510\nGid:\t65510\t65510\t65510\t65510\n\
CapInh:\t0000000000001000\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\n\
CapBnd:\t0000000000001000\nCapAmb:\t0000000000001000\n";

    #[test]
    fn a_peer_with_the_manifests_capabilities_only_passes() {
        let mask = capability_mask(&["CAP_NET_ADMIN".into()]).unwrap();
        assert_eq!(mask, 1 << 12);
        assert_eq!(check_status(STATUS, 65510, mask), Ok(()));
    }

    #[test]
    fn hidden_capabilities_and_other_users_are_refused() {
        // T35 / L4: any set, not only the effective one.
        let mask = 1 << 12;
        for (from, to, named) in [
            (
                "CapAmb:\t0000000000001000",
                "CapAmb:\t0000000000003000",
                "CAP_NET_RAW",
            ),
            (
                "CapPrm:\t0000000000001000",
                "CapPrm:\t0000000000201000",
                "CAP_SYS_ADMIN",
            ),
            (
                "CapBnd:\t0000000000001000",
                "CapBnd:\t000001ffffffffff",
                "CAP_CHOWN",
            ),
            (
                "CapInh:\t0000000000001000",
                "CapInh:\t0000000000001001",
                "CAP_CHOWN",
            ),
            (
                "CapEff:\t0000000000001000",
                "CapEff:\t0000000000001400",
                "CAP_NET_BIND_SERVICE",
            ),
        ] {
            let e = check_status(&STATUS.replace(from, to), 65510, mask).unwrap_err();
            assert!(e.contains(named), "{to}: {e}");
        }
        let e = check_status(
            &STATUS.replace("Uid:\t65510\t65510", "Uid:\t65510\t0"),
            65510,
            mask,
        )
        .unwrap_err();
        assert!(e.contains("user 65510"), "{e}");
        assert!(
            check_status("Name:\tx\n", 65510, mask).is_err(),
            "unreadable fails closed"
        );
        assert!(check_status(STATUS, 65511, mask).is_err());
    }

    #[test]
    fn the_modules_user_is_never_root() {
        let passwd = "root:x:0:0::/root:/bin/sh\nglassbox-net:x:998:997::/:/usr/sbin/nologin\n\
                      nobody:x:65534:65534::/:/bin/false\n";
        assert_eq!(
            plugin_user(None, passwd).map(|u| (u.uid, u.gid)),
            Some((998, 997))
        );
        assert_eq!(
            plugin_user(Some(65510), passwd).map(|u| (u.uid, u.gid)),
            Some((65510, 65510))
        );
        assert_eq!(
            plugin_user(Some(65534), passwd).map(|u| (u.uid, u.gid)),
            Some((65534, 65534))
        );
        assert!(plugin_user(Some(0), passwd).is_none());
        assert!(plugin_user(None, "root:x:0:0::/root:/bin/sh\n").is_none());
        assert!(plugin_user(None, "glassbox-net:x:0:0::/:/bin/sh\n").is_none());
    }

    #[test]
    fn waiting_for_the_module_always_ends() {
        // FAIL-2: no wait without a limit, also with nothing connected.
        let n = Network::new(None);
        let began = Instant::now();
        assert!(n.wait_status(1, Duration::from_millis(50)).is_err());
        assert!(n
            .detach(
                NetKey {
                    net_id: 1,
                    net_box: 1,
                    instance: 0
                },
                None,
                Duration::from_millis(50)
            )
            .is_err());
        let f = fs::File::open("/proc/self/ns/net").unwrap();
        assert!(n
            .attach(
                NetKey {
                    net_id: 1,
                    net_box: 1,
                    instance: 0
                },
                f.as_fd(),
                Instant::now() + Duration::from_millis(50)
            )
            .is_err());
        assert!(began.elapsed() < Duration::from_secs(2));
        let inner = lock(&n.inner);
        assert!(
            inner.attaches.is_empty() && inner.detaches.is_empty(),
            "nothing is left waiting"
        );
    }

    fn manifest() -> Manifest {
        Manifest {
            name: NAME.into(),
            version: "1".into(),
            api_version: plugin::PLUGIN_API_VERSION,
            capabilities: vec!["CAP_NET_ADMIN".into()],
            events: vec![],
        }
    }

    fn problem(net_box: Option<u32>) -> plugin::Problem {
        plugin::Problem {
            what: "w".into(),
            since_ms: 1,
            reason: "\u{1b}[31mr".into(),
            suggested_fix: "f".into(),
            net_box,
            net_id: None,
        }
    }

    #[test]
    fn an_outage_is_said_once_and_its_end_only_after_that() {
        // §1.4: plugin.down once per outage, plugin.up only for an outage
        // that was said; a module that is not there at start is said after
        // the health deadline, not before.
        let n = Network::new(None);
        assert!(!n.overdue(), "within the deadline after the core started");
        assert!(n.warning().is_none());
        lock(&n.inner).down = Some(Down {
            since_ms: paddock_api::util::now_ms() - plugin::HEALTH_DEADLINE_MS - 1,
            told: false,
        });
        assert!(n.overdue(), "no module for the deadline");
        assert!(!n.overdue(), "said once per outage");
        assert!(n.warning().is_some(), "shown while it lasts (FAIL-3)");
        assert!(!n.health(|_| true).up);

        let (a, _peer) = UnixStream::pair().unwrap();
        let id = n.adopt(&a, manifest()).unwrap().unwrap();
        assert!(!n.health(|_| true).up, "not up before Welcome");
        assert!(n.welcomed(id).is_some(), "plugin.up: its outage was said");
        assert!(n.health(|_| true).up && n.warning().is_none());
        assert!(n.welcomed(id).is_none(), "its outage is over");

        assert!(n.dropped(id), "its connection ending is said at once");
        assert!(!n.dropped(id), "once");
        assert!(!n.overdue(), "already said");
        assert!(n.warning().is_some());

        // Welcomed before the deadline at start: no plugin.up for an outage
        // never said; an earlier connection's end does not count.
        let fresh = Network::new(None);
        let (b, _peer) = UnixStream::pair().unwrap();
        let first = fresh.adopt(&b, manifest()).unwrap().unwrap();
        assert!(fresh.welcomed(first).is_none());
        lock(&fresh.inner).conn.as_mut().unwrap().last_pong =
            Instant::now() - Duration::from_millis(plugin::HEALTH_DEADLINE_MS + 1);
        assert!(fresh.pong_overdue(first), "no Pong for the deadline");
        let (c, _peer) = UnixStream::pair().unwrap();
        let second = fresh.adopt(&c, manifest()).unwrap().unwrap();
        assert!(!fresh.dropped(first), "a replaced connection is no outage");
        assert!(!fresh.pong_overdue(second));
        assert!(fresh.health(|_| true).up);
    }

    #[test]
    fn a_pong_is_kept_bounded_printable_and_shown_per_caller() {
        // §1.4, L5: problems about a box only to whom `sees` allows.
        let n = Network::new(None);
        let (a, _peer) = UnixStream::pair().unwrap();
        let id = n.adopt(&a, manifest()).unwrap().unwrap();
        let many = (0..200).map(|i| problem(Some(i))).collect();
        n.pong(id, many, vec![], None);
        let all = n.health(|_| true);
        assert_eq!(all.problems.len(), MAX_REPORTED);
        assert!(!all.problems[0].reason.contains('\u{1b}'));
        n.pong(
            id,
            vec![problem(Some(1)), problem(Some(2)), problem(None)],
            vec![],
            None,
        );
        let mine = n.health(|p| p.net_box == Some(2));
        assert_eq!(mine.problems.len(), 1);
        assert_eq!(mine.problems[0].net_box, Some(2));
        // Another connection's Pong is not taken.
        n.pong(id + 1000, vec![problem(Some(9))], vec![], None);
        assert_eq!(n.health(|_| true).problems.len(), 3);
        // Gone with the connection.
        assert!(n.dropped(id));
        assert!(n.health(|_| true).problems.is_empty());
    }

    #[test]
    fn activity_is_kept_bounded_and_goes_with_the_connection() {
        // NET-8: the newest counters; none while the module is away.
        let n = Network::new(None);
        let (a, _peer) = UnixStream::pair().unwrap();
        let id = n.adopt(&a, manifest()).unwrap().unwrap();
        assert!(n.activity().is_none(), "unknown is none, never zeros (A4)");
        let flow = plugin::Flow {
            net_id: 1,
            from: Some(1),
            to: None,
            peer: Some(format!("\u{1b}[31m{}", "x".repeat(600))),
            kind: plugin::FlowKind::Egress,
            port: Some(443),
            protocol: Default::default(),
            packets: 1,
            bytes: 2,
            refused: 0,
            last_seen_ms: None,
        };
        let activity = plugin::Activity {
            at_ms: 3,
            boxes: vec![],
            flows: vec![flow; plugin::MAX_ACTIVITY_ITEMS + 5],
        };
        n.pong(id, vec![], vec![], Some(activity));
        let kept = n.activity().unwrap();
        assert_eq!(kept.flows.len(), plugin::MAX_ACTIVITY_ITEMS);
        let peer = kept.flows[0].peer.as_deref().unwrap();
        assert!(!peer.contains('\u{1b}') && peer.len() <= 260, "{peer}");
        n.pong(id, vec![], vec![], None);
        assert!(
            n.activity().is_some(),
            "a Pong without counters keeps the last"
        );
        assert!(n.dropped(id));
        assert!(n.activity().is_none());
    }

    #[test]
    fn only_a_sent_generation_confirms_the_proxy_and_never_backwards() {
        // I6 (c): the confirmation dates from when that state was sent.
        let n = Network::new(None);
        assert_eq!(n.proxy_confirmed_ms(), None);
        n.proxy_confirmed(42);
        assert_eq!(n.proxy_confirmed_ms(), None, "a generation never sent");
        let (first, _) = n.send_desired(1, vec![], vec![], vec![]);
        let (second, _) = n.send_desired(2, vec![], vec![], vec![]);
        n.proxy_confirmed(second);
        let at = n.proxy_confirmed_ms().unwrap();
        n.proxy_confirmed(first);
        assert_eq!(n.proxy_confirmed_ms(), Some(at), "never backwards");
    }
}
