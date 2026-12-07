//! The box monitor ("shim"): one process per running box. It builds the box,
//! owns its output pipes, answers denied system calls, watches resource
//! limits, and hands everything to the core. It keeps running while the core
//! is stopped (REL-1) and never writes to the store itself. All work happens
//! on one thread; a second one only watches that the first keeps turning
//! ([`Watchdog`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use paddock_api::plugin::fdio::FdReader;
use paddock_api::util::{human_bytes, now_ms, printable};
use paddock_api::{Class, CrashReport, ExitInfo, Kind, LogLine, Stream};
use paddock_isolation_ns::cgroup::{self, Cgroup, CgroupStats};
use paddock_isolation_ns::ipc::Channel;
use paddock_isolation_ns::observe::{self, BoxView, Notice};
use paddock_isolation_ns::seccomp::Denied;
use paddock_isolation_ns::spawn::{self, NetworkWiring, NoNetwork, SpawnRequest};
use paddock_isolation_ns::sys::{context, cstring, cvt};
use paddock_isolation_ns::{InitMsg, SHARED_MEMORY_BYTES};

use crate::logbuf::{BufferLimits, LogBuffer, Splitter};
use crate::refusals::{Refusals, CHECK_SOON};
use crate::shimproto::{
    fault_path, Draft, Fault, Finished, FromShim, ShimConfig, Startup, ToShim, MAX_MESSAGE,
};
use crate::wiring::ShimWiring;

const START_TIMEOUT: Duration = Duration::from_secs(30);
const SAMPLE_EVERY: Duration = Duration::from_millis(100);
const REPORT_EVERY: Duration = Duration::from_secs(5);
const THROTTLE_EVERY: Duration = Duration::from_secs(60);
const PARTIAL_LINE_AFTER: Duration = Duration::from_millis(200);
/// Stop adding to the socket buffer beyond this; lines then wait (or are
/// dropped) in the log buffer.
const OUTGOING_LIMIT: usize = 512 * 1024;
const MAX_PENDING_EVENTS: usize = 2000;
const CRASH_FILES: usize = 5;
const CRASH_BYTES: usize = 64 * 1024;
/// Different blocked calls reported by name. The box chooses some of the
/// names, so their number is limited.
const MAX_DENIED_NAMES: usize = 64;
/// Reported calls handled in one turn before other work gets its share.
const CALLS_PER_TURN: usize = 256;
/// Different users whose refused attempts to attach are told apart.
const MAX_REFUSED_USERS: usize = 16;

fn pipe_for_box(uid: u32, gid: u32) -> io::Result<(File, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: room for two descriptors, which are then owned. fchown lets the
    // box user reopen its own /dev/stdout.
    unsafe {
        cvt(libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC))?;
        let read = File::from_raw_fd(fds[0]);
        let write = OwnedFd::from_raw_fd(fds[1]);
        cvt(libc::fchown(write.as_raw_fd(), uid, gid))?;
        cvt(libc::fcntl(
            read.as_raw_fd(),
            libc::F_SETFL,
            libc::O_NONBLOCK,
        ))?;
        Ok((read, write))
    }
}

struct Output {
    pipe: Option<File>,
    stream: Stream,
    splitter: Splitter,
    last_data: Instant,
}

/// Whether the filesystem at `path` has no free space.
fn is_full(path: &str) -> io::Result<bool> {
    let c = cstring(path)?;
    // SAFETY: statvfs fills the zeroed struct.
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        cvt(libc::statvfs(c.as_ptr(), &mut s))?;
        Ok(s.f_blocks > 0 && s.f_bavail == 0)
    }
}

#[derive(Default)]
struct DeniedCall {
    unreported: u64,
    program: String,
}

struct Connection {
    stream: UnixStream,
    incoming: Vec<u8>,
    outgoing: VecDeque<u8>,
    /// The highest `Lost` total sent on this connection.
    lost_sent: u64,
    events_sent: u64,
    finished_sent: bool,
    /// The listening ports last sent on this connection (§7).
    listening_sent: Option<Vec<paddock_api::Listening>>,
}

/// Watches that the monitor's loop keeps turning (FAIL-2, FAIL-1).
///
/// The kernel holds every call the box's filter reports (denied calls, and
/// file and network calls that are watched) until the loop answers it. A
/// loop that stands still, through a fault in glassbox or a read that never
/// returns, would leave the box waiting for ever and nobody would be told.
/// Past the limit the box is stopped, a fault is left for the core, which
/// makes it an event, and the monitor exits. That closes the listener, so
/// the kernel answers anything left "not implemented": no call is let
/// through by the failure.
///
/// Not covered: the whole monitor stopped by a signal (only root can send
/// one); the box then waits, its calls still held, until it is continued.
pub(crate) struct Watchdog {
    beat: Arc<AtomicU64>,
    began: Instant,
}

const DISARMED: u64 = u64::MAX;

impl Watchdog {
    /// Starts watching. `on_stall` runs on the watching thread with how long
    /// the loop stood still.
    pub(crate) fn start(
        limit: Duration,
        on_stall: impl FnOnce(Duration) + Send + 'static,
    ) -> io::Result<Watchdog> {
        let began = Instant::now();
        let beat = Arc::new(AtomicU64::new(0));
        let watched = beat.clone();
        let limit_ms = limit.as_millis() as u64;
        let every = (limit / 4).clamp(Duration::from_millis(10), Duration::from_secs(1));
        thread::Builder::new()
            .name("watchdog".into())
            .spawn(move || loop {
                thread::sleep(every);
                let last = watched.load(Ordering::SeqCst);
                if last == DISARMED {
                    return;
                }
                let now = began.elapsed().as_millis() as u64;
                if now.saturating_sub(last) > limit_ms {
                    on_stall(Duration::from_millis(now - last));
                    return;
                }
            })?;
        Ok(Watchdog { beat, began })
    }

    /// The loop is turning.
    pub(crate) fn beat(&self) {
        let now = (self.began.elapsed().as_millis() as u64).min(DISARMED - 1);
        // A disarmed watchdog stays disarmed.
        let mut current = self.beat.load(Ordering::SeqCst);
        while current != DISARMED {
            match self
                .beat
                .compare_exchange(current, now, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn disarm(&self) {
        self.beat.store(DISARMED, Ordering::SeqCst);
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.disarm();
    }
}

/// What the watchdog does when the loop stands still: stop the box, leave
/// the reason, exit.
fn stalled(cgroup: Cgroup, socket: std::path::PathBuf, box_id: String) -> impl FnOnce(Duration) {
    move |stood| {
        let mut reason = format!(
            "it stopped responding to the box for {} seconds, so the box was stopped: while \
             nothing answers, the box's file and network use is on hold",
            stood.as_secs()
        );
        if let Err(e) = cgroup.kill() {
            reason = format!("{reason}; ending the box failed: {e}");
        }
        let left = leave_fault(&socket, &Fault { box_id, reason });
        // Exiting closes the listener and, through init's parent death
        // signal, ends anything of the box the kill missed.
        std::process::exit(if left.is_ok() { 3 } else { 4 });
    }
}

struct Shim {
    config: ShimConfig,
    watchdog: Watchdog,
    cgroup: Cgroup,
    pid: libc::pid_t,
    channel: Option<Channel>,
    listener_fd: Option<OwnedFd>,
    outputs: [Output; 2],
    log: LogBuffer,
    events: VecDeque<(u64, Draft)>,
    event_seq: u64,
    events_dropped: u64,
    denied: BTreeMap<String, DeniedCall>,
    degraded: Vec<String>,
    ready: bool,
    failure: Option<(String, String)>,
    app_exit: Option<(Option<i32>, Option<i32>)>,
    init_status: Option<libc::c_int>,
    ended_at: Option<Instant>,
    finished: Option<Finished>,
    stats: CgroupStats,
    reported: CgroupStats,
    memory_peak: u64,
    /// Temporary spaces already reported.
    full: BTreeSet<&'static str>,
    lost_reported: u64,
    stop_deadline: Option<Instant>,
    next_sample: Instant,
    next_report: Instant,
    next_throttle_report: Instant,
    stats_unavailable: bool,
    /// Faults already recorded as events.
    reported_faults: BTreeSet<String>,
    /// The box seen from outside, to explain refused files and connections
    /// (TRN-1). Set once the box is built.
    view: Option<BoxView>,
    refusals: Refusals,
    /// Users refused attaching to this box's socket, with repeats not yet
    /// reported.
    refused_users: BTreeMap<u32, u64>,
    /// Ports the box listens on (phase 2 design §7); `None` until read, or
    /// when they cannot be (said once, FAIL-3).
    listening: Option<Vec<paddock_api::Listening>>,
    listening_unavailable: bool,
}

const MAX_REPORTED_FAULTS: usize = 32;

/// At most this many listening ports are told (bounded, as events are).
const MAX_LISTENING: usize = 256;

/// The listening sockets of one `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` file
/// (§7): TCP in state LISTEN (0A); UDP bound with no peer (07, remote port
/// 0). `local_only`: on a loopback address only. Lines it cannot read are
/// skipped (the kernel writes them; nothing here is trusted for security).
pub(crate) fn listening_in(text: &str, udp: bool) -> Vec<paddock_api::Listening> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let mut f = line.split_whitespace().skip(1);
        let (Some(local), Some(remote), Some(st)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let Some((address, port)) = local.split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port, 16) else {
            continue;
        };
        let wanted = if udp {
            st == "07" && remote.ends_with(":0000")
        } else {
            st == "0A"
        };
        if !wanted || port == 0 {
            continue;
        }
        // IPv4 is one little-endian word: 127.x.x.x ends in 7F; IPv6 ::1
        // and ::ffff:127.x.x.x likewise per word.
        let loopback = match address.len() {
            8 => address.ends_with("7F"),
            32 => {
                address == "00000000000000000000000001000000"
                    || (address.starts_with("0000000000000000FFFF0000") && address.ends_with("7F"))
            }
            _ => false,
        };
        out.push(paddock_api::Listening {
            port,
            protocol: if udp { "udp" } else { "tcp" }.into(),
            local_only: loopback,
        });
    }
    out
}

/// Several files' sockets as one list: a port reachable on any address is
/// not `local_only`; sorted, each (port, protocol) once.
pub(crate) fn merge_listening(all: Vec<paddock_api::Listening>) -> Vec<paddock_api::Listening> {
    let mut by: BTreeMap<(u16, String), bool> = BTreeMap::new();
    for l in all {
        let local = by.entry((l.port, l.protocol)).or_insert(true);
        *local &= l.local_only;
    }
    by.into_iter()
        .take(MAX_LISTENING)
        .map(|((port, protocol), local_only)| paddock_api::Listening {
            port,
            protocol,
            local_only,
        })
        .collect()
}

/// What went wrong while serving a box and cleaning up after it, if anything.
fn fault_reason(
    served: std::thread::Result<io::Result<()>>,
    cleanup: io::Result<()>,
    removed: io::Result<()>,
) -> Option<String> {
    let mut problems = Vec::new();
    match served {
        Ok(Ok(())) => {}
        Ok(Err(e)) => problems.push(format!("watching the box failed: {e}")),
        Err(panic) => {
            let text = panic
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "no description".into());
            problems.push(format!("an internal error: {text}"));
        }
    }
    if let Err(e) = cleanup {
        problems.push(format!("ending what was left of the box failed: {e}"));
    }
    match removed {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            problems.push(format!("removing its socket failed: {e}"));
        }
        _ => {}
    }
    (!problems.is_empty()).then(|| problems.join("; "))
}

/// Complete or absent: written aside, then renamed.
fn leave_fault(socket: &Path, fault: &Fault) -> io::Result<()> {
    let aside = socket.with_extension("fault-new");
    fs::write(&aside, serde_json::to_vec(fault)?)?;
    fs::rename(aside, fault_path(socket))
}

impl Shim {
    fn event(
        &mut self,
        kind: Kind,
        reason: impl Into<String>,
        fix: impl Into<String>,
        requires_human: bool,
    ) {
        self.event_with_class(kind, reason, fix, Class::None, requires_human);
    }

    fn event_with_class(
        &mut self,
        kind: Kind,
        reason: impl Into<String>,
        fix: impl Into<String>,
        class: Class,
        requires_human: bool,
    ) {
        self.event_seq += 1;
        self.events.push_back((
            self.event_seq,
            Draft {
                time: now_ms(),
                kind,
                reason: reason.into(),
                class,
                suggested_fix: fix.into(),
                requires_human,
            },
        ));
        if self.events.len() > MAX_PENDING_EVENTS {
            self.events.pop_front();
            self.events_dropped += 1;
        }
    }

    fn error(&mut self, what: &str, error: &io::Error) {
        self.event(
            Kind::CoreError,
            format!("glassbox could not {what} for this box: {error}"),
            "Restart the box: glassbox run, and check the glassbox service log",
            true,
        );
    }

    /// Records an event the first time only: the core reconnects and may
    /// repeat the same fault twice a second.
    fn event_once(&mut self, reason: String, fix: &str) {
        if self.reported_faults.len() < MAX_REPORTED_FAULTS
            && self.reported_faults.insert(reason.clone())
        {
            self.event(Kind::CoreError, reason, fix, true);
        }
    }

    fn unreadable_command(&mut self, why: &str) {
        self.event_once(
            format!(
                "glassbox could not understand a command for this box, so it was not \
                 carried out: {why}"
            ),
            "The glassbox service may be a different version from the one that started \
             this box: start the box again with glassbox run",
        );
    }

    /// The core closing the connection (a stop or restart) is not a fault.
    fn connection_failed(&mut self, error: &io::Error) {
        use io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
        if !matches!(error.kind(), BrokenPipe | ConnectionReset | UnexpectedEof) {
            self.event_once(
                format!("The connection between this box and glassbox failed: {error}"),
                "Check the glassbox service log",
            );
        }
    }

    fn read_outputs(&mut self) {
        let mut buffer = [0u8; 64 * 1024];
        for index in 0..self.outputs.len() {
            // A bounded number of reads per turn keeps the other work moving.
            for _ in 0..16 {
                let output = &mut self.outputs[index];
                let Some(pipe) = output.pipe.as_mut() else {
                    break;
                };
                match pipe.read(&mut buffer) {
                    Ok(0) => {
                        output.pipe = None;
                        let (log, stream) = (&mut self.log, output.stream);
                        output.splitter.finish(|l| log.push(stream, l, now_ms()));
                    }
                    Ok(n) => {
                        output.last_data = Instant::now();
                        let (log, stream, time) = (&mut self.log, output.stream, now_ms());
                        output
                            .splitter
                            .feed(&buffer[..n], |l| log.push(stream, l, time));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.outputs[index].pipe = None;
                        self.error("read the app's output", &e);
                    }
                }
            }
            let output = &mut self.outputs[index];
            if output.splitter.has_partial() && output.last_data.elapsed() > PARTIAL_LINE_AFTER {
                let (log, stream) = (&mut self.log, output.stream);
                output.splitter.finish(|l| log.push(stream, l, now_ms()));
            }
        }
    }

    fn read_init(&mut self) {
        let Some(channel) = &self.channel else {
            return;
        };
        match channel.receive::<InitMsg>() {
            Ok(Some((message, fd))) => match message {
                InitMsg::SyscallListener => match fd {
                    Some(fd) => self.listener_fd = Some(fd),
                    None => {
                        self.failure = Some((
                            "system call filter".into(),
                            "the filter's report channel did not arrive".into(),
                        ))
                    }
                },
                InitMsg::Degraded { reason } => self.degraded.push(reason),
                InitMsg::Ready { landlock_abi } => {
                    if self.listener_fd.is_some() {
                        self.ready = true;
                        self.open_view(landlock_abi);
                    } else {
                        self.failure = Some((
                            "system call filter".into(),
                            "the box reported ready without a system call filter".into(),
                        ));
                    }
                }
                InitMsg::Failed { stage, error } => self.failure = Some((stage, error)),
                InitMsg::Exit { code, signal } => {
                    self.app_exit = Some((code, signal));
                    // While the box still stands.
                    self.explain();
                }
            },
            Ok(None) => self.channel = None,
            Err(e) => {
                self.channel = None;
                self.error("hear from inside the box", &e);
            }
        }
    }

    /// The box as seen from outside, to explain refusals (TRN-1). Without
    /// it the box runs as protected as ever, but refusals cannot be explained,
    /// which is said once (FAIL-3).
    fn open_view(&mut self, landlock_abi: i32) {
        // The box has no network until the network module wires one.
        let network = false;
        match BoxView::open(
            self.pid,
            self.config.sandbox.fs_rules.clone(),
            landlock_abi,
            network,
        ) {
            Ok(view) => self.view = Some(view),
            Err(e) => self.refusals.unavailable(&e),
        }
    }

    /// Checks the watched calls that wait, and queues the events found.
    fn explain(&mut self) {
        if self.refusals.waiting() > 0 {
            self.refusals.check(self.view.as_ref());
        }
        self.flush_refusals();
    }

    fn flush_refusals(&mut self) {
        for note in self.refusals.take() {
            self.event_with_class(
                note.kind,
                note.reason,
                note.fix,
                note.class,
                note.requires_human,
            );
        }
    }

    /// Calls reported by the system call filter: denied ones (SEC-4, TRN-1)
    /// and watched ones, which continue unchanged (TRN-1). Handles what is
    /// waiting, up to a limit per turn.
    fn handle_calls(&mut self) {
        for _ in 0..CALLS_PER_TURN {
            let Some(listener) = &self.listener_fd else {
                return;
            };
            let refusals = &mut self.refusals;
            let view = self.view.as_ref();
            // A call naming /proc is checked while its caller waits: the
            // caller's own entries there are gone once it ends (TRN-1).
            let notice = observe::handle_one(listener, &mut |attempt| {
                refusals.note(attempt);
                refusals.check(view);
            });
            match notice {
                Ok(Notice::Denied(denied)) => self.denied_call(denied),
                Ok(Notice::Watched(attempt)) => self.refusals.note(attempt),
                Ok(Notice::Unreadable(e)) => self.refusals.unreadable(&e),
                Ok(Notice::Nothing) => {}
                Err(e) => {
                    // Closing the channel keeps the calls denied (FAIL-2);
                    // watched calls then fail too, which the app shows.
                    self.listener_fd = None;
                    self.error(
                        "answer a call of the box (its file and network use stops)",
                        &e,
                    );
                    return;
                }
            }
            if self.refusals.waiting() >= CHECK_SOON {
                self.explain();
            }
            match self.listener_fd.as_ref().map(|l| readable(l.as_raw_fd())) {
                Some(Ok(true)) => {}
                Some(Ok(false)) | None => return,
                Some(Err(e)) => {
                    self.error("wait for calls of the box", &e);
                    return;
                }
            }
        }
    }

    /// One denied system call. The first of each kind is reported at once;
    /// repeats are counted and reported together.
    fn denied_call(&mut self, mut denied: Denied) {
        if self.denied.len() >= MAX_DENIED_NAMES && !self.denied.contains_key(&denied.call) {
            denied.call = "other blocked calls".to_string();
        }
        if let Some(known) = self.denied.get_mut(&denied.call) {
            known.unreported += 1;
            return;
        }
        let program = match fs::read_to_string(format!("/proc/{}/comm", denied.pid)) {
            Ok(name) => printable(name.trim()),
            Err(_) => "a program".to_string(),
        };
        self.event(
            Kind::DeniedSyscall,
            format!(
                "Blocked: {program} in the box tried to use {}, which boxes may not use \
                 because it reaches deep into the system.",
                denied.call
            ),
            "Nothing to do if the app works; most programs use another way. If it fails, \
             check its logs.",
            false,
        );
        self.denied.insert(
            denied.call,
            DeniedCall {
                unreported: 0,
                program,
            },
        );
    }

    /// Only the core may attach to the box's socket (SEC-6). The socket's
    /// permissions already keep others out, so a refused attempt means
    /// something is wrong; it is recorded once per user, repeats counted.
    fn refused_attach(&mut self, uid: u32) {
        // Beyond the limit, further users are counted together.
        let uid = if self.refused_users.len() >= MAX_REFUSED_USERS
            && !self.refused_users.contains_key(&uid)
        {
            u32::MAX
        } else {
            uid
        };
        if let Some(n) = self.refused_users.get_mut(&uid) {
            *n += 1;
            return;
        }
        if uid == u32::MAX {
            self.refused_users.insert(uid, 1);
            return;
        }
        self.refused_users.insert(uid, 0);
        self.event(
            Kind::DeniedApi,
            format!(
                "A program running as user {uid} tried to connect to this box's control \
                 socket and was refused: only glassbox itself may."
            ),
            "Find out which program did this; check that nobody changed the permissions of \
             glassbox's runtime folder",
            true,
        );
    }

    fn report_repeats(&mut self) {
        let repeats: Vec<(String, String, u64)> = self
            .denied
            .iter_mut()
            .filter(|(_, d)| d.unreported > 0)
            .map(|(call, d)| {
                let n = std::mem::take(&mut d.unreported);
                (call.clone(), d.program.clone(), n)
            })
            .collect();
        for (call, program, n) in repeats {
            self.event(
                Kind::DeniedSyscall,
                format!("Blocked {call} {n} more times (first from {program})."),
                "Nothing to do if the app works.",
                false,
            );
        }
        let refused: Vec<(u32, u64)> = self
            .refused_users
            .iter_mut()
            .filter(|(_, n)| **n > 0)
            .map(|(uid, n)| (*uid, std::mem::take(n)))
            .collect();
        for (uid, n) in refused {
            let who = if uid == u32::MAX {
                "Programs of further users were".to_string()
            } else {
                format!("User {uid} was")
            };
            self.event(
                Kind::DeniedApi,
                format!("{who} refused connecting to this box's control socket {n} more times."),
                "Find out which program does this",
                true,
            );
        }
        self.explain();
        self.refusals.report();
        self.flush_refusals();
    }

    fn sample(&mut self) {
        if self.stats_unavailable {
            return;
        }
        let stats = match self.cgroup.stats() {
            Ok(s) => s,
            Err(e) => {
                // Observability fails visibly; the app keeps running (FAIL-3).
                self.stats_unavailable = true;
                self.event(
                    Kind::CoreError,
                    format!(
                        "Resource use of this box cannot be watched since now: {e}. Limits still \
                         apply."
                    ),
                    "Restart the box if you need memory and processor reports",
                    false,
                );
                return;
            }
        };
        self.stats = stats;
        self.memory_peak = self.memory_peak.max(stats.memory_current);
        if stats.oom_kills > self.reported.oom_kills {
            let limit = human_bytes(self.config.limits.memory_bytes);
            self.reported.oom_kills = stats.oom_kills;
            self.event(
                Kind::OomKilled,
                format!(
                    "The box ran out of memory (its limit is {limit}), so the system killed a \
                     process in it."
                ),
                "Give the box more memory (--memory), or reduce what the app uses",
                true,
            );
        }
        if stats.pids_refused > self.reported.pids_refused {
            if self.reported.pids_refused == 0 {
                self.event(
                    Kind::PidsLimit,
                    format!(
                        "The box tried to start more than its {} processes and threads; the extra \
                         ones were refused.",
                        self.config.limits.pids
                    ),
                    "Raise the limit with --pids if the app needs more",
                    true,
                );
            }
            self.reported.pids_refused = stats.pids_refused;
        }
        if stats.throttled_periods > self.reported.throttled_periods
            && Instant::now() >= self.next_throttle_report
        {
            let periods = stats.throttled_periods - self.reported.throttled_periods;
            self.reported.throttled_periods = stats.throttled_periods;
            self.next_throttle_report = Instant::now() + THROTTLE_EVERY;
            self.event(
                Kind::CpuThrottled,
                format!(
                    "The processor limit slowed the box down ({periods} time slices held back)."
                ),
                "Raise the limit with --cpus if the app is too slow",
                false,
            );
        }
    }

    /// The ports the box listens on, from its init's view of its own
    /// network namespace (§7). A box that is ending has none to read; any
    /// other failure is said once and the ports become unknown (FAIL-3).
    fn read_listening(&mut self) {
        if self.listening_unavailable || self.app_exit.is_some() {
            return;
        }
        let mut all = Vec::new();
        for (file, udp) in [
            ("tcp", false),
            ("tcp6", false),
            ("udp", true),
            ("udp6", true),
        ] {
            match fs::read_to_string(format!("/proc/{}/net/{file}", self.pid)) {
                Ok(text) => all.extend(listening_in(&text, udp)),
                // No IPv6 in the kernel, or the box is ending.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    self.listening_unavailable = true;
                    self.listening = None;
                    self.error("read the ports the box listens on", &e);
                    return;
                }
            }
        }
        self.listening = Some(merge_listening(all));
    }

    /// The box's three temporary spaces. A full one is reported once.
    fn check_temporary_space(&mut self) {
        if self.app_exit.is_some() {
            return;
        }
        for (place, size) in [
            ("/tmp", self.config.sandbox.tmp_bytes),
            ("/home/app", self.config.sandbox.tmp_bytes),
            ("/dev/shm", SHARED_MEMORY_BYTES),
        ] {
            if self.full.contains(place) {
                continue;
            }
            match is_full(&format!("/proc/{}/root{place}", self.pid)) {
                Ok(false) => {}
                Ok(true) => {
                    self.full.insert(place);
                    self.event(
                        Kind::DiskQuota,
                        format!(
                            "The box filled its temporary space {place} ({}), so further writes \
                             there fail.",
                            human_bytes(size)
                        ),
                        "Write large files to the app folder, or clean up temporary files",
                        true,
                    );
                }
                // A box that is ending has nothing left to look at.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    // Say once that this cannot be watched (FAIL-3).
                    self.full.insert(place);
                    self.error("watch the box's temporary space", &e);
                }
            }
        }
    }

    fn report_losses(&mut self) {
        let lost = self.log.lost();
        if lost > self.lost_reported {
            let more = lost - self.lost_reported;
            self.lost_reported = lost;
            self.event(
                Kind::LogsLost,
                format!(
                    "{more} log lines could not be kept because the app wrote faster than they \
                     could be stored ({lost} in total for this start)."
                ),
                "Make the app log less; the app itself was not slowed down",
                false,
            );
        }
        if self.events_dropped > 0 {
            let dropped = std::mem::take(&mut self.events_dropped);
            self.event(
                Kind::CoreError,
                format!("{dropped} older events were lost while glassbox could not store them."),
                "Check that the glassbox service is running and has disk space",
                true,
            );
        }
    }

    fn reap(&mut self) -> io::Result<()> {
        if self.init_status.is_some() {
            return Ok(());
        }
        let mut status = 0;
        // SAFETY: `status` is valid.
        let pid = cvt(unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) })?;
        if pid == self.pid {
            self.init_status = Some(status);
            self.ended_at = Some(Instant::now());
        }
        Ok(())
    }

    fn stop(&mut self, grace: Duration) {
        if self.init_status.is_some() || self.stop_deadline.is_some() {
            return;
        }
        self.stop_deadline = Some(Instant::now() + grace);
        // SAFETY: our unreaped child.
        if let Err(e) = cvt(unsafe { libc::kill(self.pid, libc::SIGTERM) }) {
            self.error("ask the app to stop", &e);
        }
    }

    fn enforce_stop(&mut self) {
        if self.init_status.is_none() && self.stop_deadline.is_some_and(|d| Instant::now() >= d) {
            self.stop_deadline = Some(Instant::now() + Duration::from_secs(1));
            if let Err(e) = self.cgroup.kill() {
                self.error("kill the box", &e);
            }
        }
    }

    /// Reads crash report files written by the app's runtime. The box controls
    /// this folder, so links and special files are refused.
    fn crash_reports(&mut self) -> Vec<CrashReport> {
        let folder = self.config.sandbox.crash.clone();
        match read_crash_reports(&folder) {
            Ok((reports, ignored)) => {
                if ignored > 0 {
                    self.event(
                        Kind::LogsLost,
                        format!(
                            "The app left more than {CRASH_FILES} crash report files: \
                             {ignored} were not added to the crash record."
                        ),
                        "Have the app write fewer crash reports",
                        false,
                    );
                }
                reports
            }
            Err(e) => {
                self.error("collect crash reports", &e);
                Vec::new()
            }
        }
    }

    /// Once the box has ended and its output is read, sums up the run (§7.4).
    fn finish_if_ended(&mut self) {
        if self.finished.is_some() {
            return;
        }
        let Some(status) = self.init_status else {
            return;
        };
        let drained = self.outputs.iter().all(|o| o.pipe.is_none());
        let waited = self
            .ended_at
            .is_some_and(|t| t.elapsed() > Duration::from_secs(2));
        if !(drained || waited) || (self.channel.is_some() && !waited) {
            return;
        }
        for output in &mut self.outputs {
            let (log, stream) = (&mut self.log, output.stream);
            output.splitter.finish(|l| log.push(stream, l, now_ms()));
            output.pipe = None;
        }
        self.sample();
        self.report_repeats();
        self.report_losses();
        // The box's mounts were kept for the last explanations.
        self.view = None;
        let (code, signal) = self.app_exit.unwrap_or_else(|| {
            // Init was ended from outside before it could report.
            if libc::WIFSIGNALED(status) {
                (None, Some(libc::WTERMSIG(status)))
            } else {
                (Some(libc::WEXITSTATUS(status)), None)
            }
        });
        let crash_reports = self.crash_reports();
        self.finished = Some(Finished {
            exit: ExitInfo {
                code,
                signal,
                oom: self.stats.oom_kills > 0,
                memory_peak: self.memory_peak,
                at_ms: now_ms(),
            },
            last_lines: self.log.last_lines(),
            crash_reports,
            lines_total: self.log.total(),
            lines_lost: self.log.lost(),
        });
    }
}

/// The reports with the last names, and how many other files were left out.
pub(crate) fn read_crash_reports(folder: &Path) -> io::Result<(Vec<CrashReport>, usize)> {
    // Only the last names are held while listing: the app decides how many
    // files there are (B5).
    let mut names = Vec::with_capacity(CRASH_FILES + 1);
    let mut ignored = 0;
    for entry in fs::read_dir(folder)? {
        names.push(entry?.file_name());
        names.sort();
        if names.len() > CRASH_FILES {
            names.remove(0);
            ignored += 1;
        }
    }
    let mut reports = Vec::new();
    for name in names.into_iter().rev().take(CRASH_FILES) {
        let path = folder.join(&name);
        let file = printable(&name.to_string_lossy());
        let opened = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path);
        let content = opened.and_then(|f| {
            let meta = f.metadata()?;
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not a regular file",
                ));
            }
            let mut data = Vec::new();
            f.take(CRASH_BYTES as u64).read_to_end(&mut data)?;
            Ok((data, meta.len() > CRASH_BYTES as u64))
        });
        reports.push(match content {
            Ok((data, truncated)) => CrashReport {
                file,
                content: String::from_utf8_lossy(&data).into_owned(),
                truncated,
            },
            Err(e) => CrashReport {
                file,
                content: format!("(not read: {e})"),
                truncated: true,
            },
        });
    }
    Ok((reports, ignored))
}

impl Connection {
    fn queue(&mut self, message: &FromShim) -> io::Result<()> {
        let data = serde_json::to_vec(message)?;
        self.outgoing.extend(data);
        self.outgoing.push_back(b'\n');
        Ok(())
    }

    fn write(&mut self) -> io::Result<()> {
        while !self.outgoing.is_empty() {
            let (front, _) = self.outgoing.as_slices();
            match self.stream.write(front) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => drop(self.outgoing.drain(..n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Commands that have fully arrived, and why any others could not be
    /// understood. An error means the connection is over.
    fn read(&mut self) -> io::Result<(Vec<ToShim>, Vec<String>)> {
        let mut buffer = [0u8; 4096];
        let mut closed = false;
        loop {
            match self.stream.read(&mut buffer) {
                // Commands sent just before closing still count.
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => self.incoming.extend_from_slice(&buffer[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
            if self.incoming.len() > MAX_MESSAGE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a command was too large",
                ));
            }
        }
        let mut commands = Vec::new();
        let mut unreadable = Vec::new();
        while let Some(end) = self.incoming.iter().position(|b| *b == b'\n') {
            match serde_json::from_slice(&self.incoming[..end]) {
                Ok(command) => commands.push(command),
                Err(e) => unreadable.push(e.to_string()),
            }
            self.incoming.drain(..=end);
        }
        if closed && commands.is_empty() && unreadable.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok((commands, unreadable))
    }
}

/// Largest message of lines sent again, far below what the core accepts
/// ([`MAX_MESSAGE`]); one line is at most [`crate::logbuf::MAX_LINE`] bytes,
/// six times that once escaped.
const RESEND_BYTES: usize = 1024 * 1024;

/// Queues lines in messages measured as they are sent: control bytes take
/// six bytes each once escaped, so counting lines or raw bytes is not enough
/// (code review 1).
fn queue_lines(connection: &mut Connection, lines: Vec<LogLine>) -> io::Result<()> {
    let mut chunk = Vec::new();
    let mut size = 0;
    for line in lines {
        let n = serde_json::to_vec(&line)?.len() + 1;
        if !chunk.is_empty() && size + n > RESEND_BYTES {
            connection.queue(&FromShim::Lines {
                lines: std::mem::take(&mut chunk),
            })?;
            size = 0;
        }
        size += n;
        chunk.push(line);
    }
    if !chunk.is_empty() {
        connection.queue(&FromShim::Lines { lines: chunk })?;
    }
    Ok(())
}

enum Accepted {
    Nobody,
    /// Someone other than the core, as this user; the connection is closed.
    Refused(u32),
    Core(Connection),
}

fn accept(listener: &UnixListener) -> io::Result<Accepted> {
    let (stream, _) = match listener.accept() {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Accepted::Nobody),
        Err(e) => return Err(e),
    };
    // Only the core, which runs as root, may attach.
    let uid = crate::daemon::peer_credentials(&stream)?.uid;
    if uid != 0 {
        return Ok(Accepted::Refused(uid));
    }
    stream.set_nonblocking(true)?;
    Ok(Accepted::Core(Connection {
        stream,
        incoming: Vec::new(),
        outgoing: VecDeque::new(),
        lost_sent: 0,
        events_sent: 0,
        finished_sent: false,
        listening_sent: None,
    }))
}

/// Whether a descriptor has something to read, without waiting.
fn readable(fd: RawFd) -> io::Result<bool> {
    let mut polled = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    let ready = cvt(unsafe { libc::poll(&mut polled, 1, 0) })?;
    Ok(ready > 0 && polled.revents & libc::POLLIN != 0)
}

impl Shim {
    /// Queues what the core still needs, within the socket buffer limit.
    fn fill(&mut self, connection: &mut Connection) -> io::Result<()> {
        if self.listening.is_some() && self.listening != connection.listening_sent {
            connection.listening_sent = self.listening.clone();
            connection.queue(&FromShim::Listening {
                ports: self.listening.clone().unwrap_or_default(),
            })?;
        }
        if self.log.lost() > connection.lost_sent {
            connection.lost_sent = self.log.lost();
            connection.queue(&FromShim::Lost {
                total: connection.lost_sent,
            })?;
        }
        for (seq, draft) in &self.events {
            if *seq > connection.events_sent && connection.outgoing.len() < OUTGOING_LIMIT {
                connection.events_sent = *seq;
                connection.queue(&FromShim::Event {
                    seq: *seq,
                    draft: draft.clone(),
                })?;
            }
        }
        while connection.outgoing.len() < OUTGOING_LIMIT {
            let lines = self.log.take(1000);
            if lines.is_empty() {
                break;
            }
            connection.queue(&FromShim::Lines { lines })?;
        }
        if let Some(finished) = &self.finished {
            if !connection.finished_sent && self.log.drained() && self.events.is_empty() {
                connection.finished_sent = true;
                connection.queue(&FromShim::Finished(Box::new(finished.clone())))?;
            }
        }
        Ok(())
    }

    /// Applies a command. Returns true when the shim is done.
    fn command(&mut self, command: ToShim) -> bool {
        match command {
            ToShim::Ack { line, event } => {
                self.log.acknowledge(line);
                while self.events.front().is_some_and(|(seq, _)| *seq <= event) {
                    self.events.pop_front();
                }
                false
            }
            ToShim::Stop { grace_ms } => {
                self.stop(Duration::from_millis(grace_ms));
                false
            }
            ToShim::FinishedStored => self.finished.is_some(),
        }
    }

    /// Waits for something to happen and handles what is not tied to the core
    /// connection.
    fn turn(&mut self, listener: &UnixListener, connection: Option<&Connection>) -> io::Result<()> {
        self.watchdog.beat();
        let mut polled: Vec<libc::pollfd> = Vec::with_capacity(6);
        let mut add = |fd: Option<RawFd>, events: i16| {
            polled.push(libc::pollfd {
                fd: fd.unwrap_or(-1),
                events,
                revents: 0,
            });
        };
        add(
            self.outputs[0].pipe.as_ref().map(AsRawFd::as_raw_fd),
            libc::POLLIN,
        );
        add(
            self.outputs[1].pipe.as_ref().map(AsRawFd::as_raw_fd),
            libc::POLLIN,
        );
        add(self.channel.as_ref().map(Channel::raw), libc::POLLIN);
        add(
            self.listener_fd.as_ref().map(AsRawFd::as_raw_fd),
            libc::POLLIN,
        );
        add(Some(listener.as_raw_fd()), libc::POLLIN);
        let writing = connection.is_some_and(|c| !c.outgoing.is_empty());
        add(
            connection.map(|c| c.stream.as_raw_fd()),
            if writing {
                libc::POLLIN | libc::POLLOUT
            } else {
                libc::POLLIN
            },
        );
        let timeout = if self.finished.is_some() { 100 } else { 50 };
        // SAFETY: the array lives across the call.
        let ready = unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as _, timeout) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        self.read_outputs();
        if polled[2].revents != 0 {
            self.read_init();
        }
        let denied = polled[3].revents;
        if denied & libc::POLLIN != 0 {
            self.handle_calls();
        } else if denied & (libc::POLLHUP | libc::POLLERR) != 0 {
            self.listener_fd = None; // every filtered process has ended
        }
        self.reap()?;
        let now = Instant::now();
        if self.ready && now >= self.next_sample && self.init_status.is_none() {
            self.next_sample = now + SAMPLE_EVERY;
            self.sample();
            self.read_listening();
            self.check_temporary_space();
            self.explain();
            self.report_losses_if_due(now);
        }
        self.enforce_stop();
        self.finish_if_ended();
        Ok(())
    }

    fn report_losses_if_due(&mut self, now: Instant) {
        if now >= self.next_report {
            self.next_report = now + REPORT_EVERY;
            self.report_repeats();
            self.report_losses();
        }
    }

    fn serve(&mut self, listener: &UnixListener) -> io::Result<()> {
        let mut connection: Option<Connection> = None;
        loop {
            self.turn(listener, connection.as_ref())?;
            let accepted = match accept(listener)? {
                Accepted::Nobody => None,
                Accepted::Refused(uid) => {
                    self.refused_attach(uid);
                    None
                }
                Accepted::Core(new) => Some(new),
            };
            if let Some(mut new) = accepted {
                // Send again what the earlier connection did not confirm.
                queue_lines(&mut new, self.log.unacknowledged())?;
                connection = Some(new);
            }
            let Some(active) = connection.as_mut() else {
                continue;
            };
            // Read first: the core may have sent a command and closed.
            let mut lost = false;
            match active.read() {
                Ok((commands, unreadable)) => {
                    for why in unreadable {
                        self.unreadable_command(&why);
                    }
                    for command in commands {
                        if self.command(command) {
                            return Ok(());
                        }
                    }
                }
                Err(e) => {
                    lost = true;
                    self.connection_failed(&e);
                }
            }
            if !lost {
                if let Err(e) = self.fill(active).and_then(|()| active.write()) {
                    lost = true;
                    self.connection_failed(&e);
                }
            }
            // The core stopped or dropped us; keep the box and wait.
            if lost {
                connection = None;
            }
        }
    }
}

/// Builds the box and waits until its app has started. `control` is the
/// core's end of the monitor's standard input, used for wiring.
fn start(
    config: ShimConfig,
    listener: &UnixListener,
    control: &mut FdReader,
) -> Result<(Shim, u64), (String, String)> {
    let began = Instant::now();
    let fail = |stage: &str, e: io::Error| (stage.to_string(), e.to_string());
    cgroup::join_monitor(&config.cgroup_root, &config.run)
        .map_err(|e| fail("resource limits", e))?;
    let (out_read, out_write) =
        pipe_for_box(config.uid, config.gid).map_err(|e| fail("output", e))?;
    let (err_read, err_write) =
        pipe_for_box(config.uid, config.gid).map_err(|e| fail("output", e))?;
    let cgroup = Cgroup::of_box(&config.cgroup_root, &config.box_id);
    let mut none = NoNetwork;
    let mut wired;
    let network: &mut dyn NetworkWiring = match &config.network {
        Some(net) => {
            wired = ShimWiring {
                control,
                ip: net.ip.clone(),
            };
            &mut wired
        }
        None => &mut none,
    };
    let spawned = spawn::spawn(
        SpawnRequest {
            init: &config.init,
            config: &config.sandbox,
            uid: config.uid,
            gid: config.gid,
            cgroup: &cgroup,
            limits: config.limits,
            stdout: out_write,
            stderr: err_write,
        },
        network,
    )
    .map_err(|e| (e.stage.to_string(), e.error.to_string()))?;
    // Started after the box: spawning needs a single-threaded process.
    let watchdog = match Watchdog::start(
        Duration::from_millis(config.stall_ms),
        stalled(cgroup.clone(), config.socket.clone(), config.box_id.clone()),
    ) {
        Ok(w) => w,
        Err(e) => {
            let mut error = format!("cannot watch the box: {e}");
            if let Err(cleanup) = cgroup.kill_and_remove() {
                error = format!("{error}; cleanup also failed: {cleanup}");
            }
            return Err(("start".into(), error));
        }
    };

    let output = |pipe, stream| Output {
        pipe: Some(pipe),
        stream,
        splitter: Splitter::default(),
        last_data: Instant::now(),
    };
    let now = Instant::now();
    let mut shim = Shim {
        log: LogBuffer::new(
            config.run.clone(),
            BufferLimits::with_lines(config.buffer_lines),
        ),
        config,
        watchdog,
        cgroup,
        pid: spawned.pid,
        channel: Some(spawned.channel),
        listener_fd: None,
        outputs: [
            output(out_read, Stream::Stdout),
            output(err_read, Stream::Stderr),
        ],
        events: VecDeque::new(),
        event_seq: 0,
        events_dropped: 0,
        denied: BTreeMap::new(),
        degraded: Vec::new(),
        ready: false,
        failure: None,
        app_exit: None,
        init_status: None,
        ended_at: None,
        finished: None,
        stats: CgroupStats::default(),
        reported: CgroupStats::default(),
        memory_peak: 0,
        full: BTreeSet::new(),
        lost_reported: 0,
        stop_deadline: None,
        next_sample: now,
        next_report: now,
        next_throttle_report: now,
        stats_unavailable: false,
        reported_faults: BTreeSet::new(),
        view: None,
        refusals: Refusals::default(),
        refused_users: BTreeMap::new(),
        listening: None,
        listening_unavailable: false,
    };
    while !shim.ready && shim.failure.is_none() {
        if let Err(e) = shim.turn(listener, None) {
            shim.failure = Some(("start".into(), e.to_string()));
        } else if shim.init_status.is_some() && shim.channel.is_none() && !shim.ready {
            let oom = shim.cgroup.stats().map(|s| s.oom_kills > 0);
            let why = match oom {
                Ok(true) => "the box ran out of memory while it was being built",
                _ => "the box ended while it was being built, before the app was started",
            };
            shim.failure.get_or_insert(("start".into(), why.into()));
        } else if began.elapsed() > START_TIMEOUT {
            shim.failure = Some(("start".into(), "timed out".into()));
        }
    }
    // From now on the work the box makes for its monitor counts against a
    // limit like the box's own (RT1-2), or the one the administrator set for
    // monitors (C12). Without it the box does not run.
    if shim.failure.is_none() {
        let root = &shim.config.cgroup_root;
        let cpus = shim.config.monitor_cpus.or(shim.config.limits.cpus);
        if let Err(e) = cgroup::limit_monitor(root, &shim.config.run, cpus) {
            shim.failure = Some(("resource limits".into(), e.to_string()));
        }
    }
    if let Some((stage, mut error)) = shim.failure.take() {
        shim.watchdog.disarm();
        if let Err(e) = shim.cgroup.kill_and_remove() {
            error = format!("{error}; cleanup also failed: {e}");
        }
        return Err((stage, error));
    }
    Ok((shim, began.elapsed().as_millis() as u64))
}

fn listen(path: &Path) -> io::Result<UnixListener> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = context(UnixListener::bind(path), || {
        format!("create {}", path.display())
    })?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn answer(startup: &Startup) -> io::Result<()> {
    let mut out = io::stdout();
    paddock_api::write_message(&mut out, startup)
}

/// Releases the pipes to the core, which may go away before the shim does.
fn detach_streams() -> io::Result<()> {
    let null = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    for fd in 0..3 {
        // SAFETY: replacing our own standard descriptors.
        cvt(unsafe { libc::dup2(null.as_raw_fd(), fd) })?;
    }
    Ok(())
}

/// Entry point of `glassboxd shim`. Returns the process exit status.
pub fn main() -> i32 {
    let run = || -> Result<(), (String, String)> {
        let fail = |e: io::Error| ("start".to_string(), e.to_string());
        paddock_isolation_ns::sys::reset_signals().map_err(fail)?;
        // SAFETY: ignoring SIGPIPE so that a lost reader is an error value.
        if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) } == libc::SIG_ERR {
            return Err(fail(io::Error::last_os_error()));
        }
        // Standard input is a socket of the core's (control): the
        // configuration arrives on it, and wiring talks over it (§2).
        // SAFETY: a copy of our own descriptor 0, owned from here on.
        let control = unsafe {
            let copy = cvt(libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3)).map_err(fail)?;
            UnixStream::from(OwnedFd::from_raw_fd(copy))
        };
        control
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(fail)?;
        let mut control = FdReader::new(control, MAX_MESSAGE);
        let config: ShimConfig = match control.read::<ShimConfig>().map_err(fail)? {
            Some((config, fds)) if fds.is_empty() => config,
            _ => return Err(fail(io::Error::other("no configuration was given"))),
        };
        let socket = config.socket.clone();
        let listener = listen(&socket).map_err(fail)?;
        let (mut shim, sandbox_ms) = match start(config, &listener, &mut control) {
            Ok(started) => started,
            Err((stage, mut error)) => {
                if let Err(e) = fs::remove_file(&socket) {
                    error = format!("{error}; cleanup also failed: {e}");
                }
                return Err((stage, error));
            }
        };
        // The core's wiring side ends when this closes.
        drop(control);
        let ready = Startup::Ready {
            sandbox_ms,
            degraded: shim.degraded.clone(),
        };
        // If the core vanished during the start, keep the box: the next core
        // finds it by its socket.
        if let Err(e) = answer(&ready) {
            shim.error("tell the core that the box started", &e);
        }
        if let Err(e) = detach_streams() {
            shim.error("detach from the core", &e);
        }
        // Whatever ends the monitor, a box must not outlive it (FAIL-2).
        let served =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| shim.serve(&listener)));
        // From here on the loop no longer turns.
        shim.watchdog.disarm();
        let cleanup = shim.cgroup.kill_and_remove();
        let removed = fs::remove_file(&socket);
        // Failures from here on cannot be sent any more: they are left in a
        // file that the core turns into an event (FAIL-1).
        if let Some(reason) = fault_reason(served, cleanup, removed) {
            let fault = Fault {
                box_id: shim.config.box_id.clone(),
                reason,
            };
            if leave_fault(&socket, &fault).is_err() {
                // Only the exit status is left; the core records that.
                std::process::exit(4);
            }
            std::process::exit(3);
        }
        Ok(())
    };
    match run() {
        Ok(()) => 0,
        Err((stage, error)) => {
            if answer(&Startup::Failed { stage, error }).is_err() {
                return 4; // the core sees the exit status
            }
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn watch(limit_ms: u64) -> (Watchdog, std::sync::mpsc::Receiver<Duration>) {
        let (fired, heard) = std::sync::mpsc::channel();
        let watchdog = Watchdog::start(Duration::from_millis(limit_ms), move |stood| {
            fired.send(stood).unwrap()
        })
        .unwrap();
        (watchdog, heard)
    }

    #[test]
    fn listening_ports_are_read_as_the_kernel_writes_them() {
        // §7: TCP LISTEN, UDP bound without a peer; loopback-only marked.
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1
   1: 00000000:1388 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2
   2: 0200D50A:1388 0100D50A:C350 01 00000000:00000000 00:00000000 00000000     0        0 3
   3: garbage
";
        let tcp6 = "  sl  local_address remote_address st
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A x
   1: 0000000000000000FFFF00000100007F:2328 00000000000000000000000000000000:0000 0A x
";
        let udp = "  sl  local_address rem_address   st
   0: 00000000:0035 00000000:0000 07 x
   1: 0200D50A:9C40 0100D50A:0035 01 x
";
        let mut all = listening_in(tcp, false);
        all.extend(listening_in(tcp6, false));
        all.extend(listening_in(udp, true));
        let merged = merge_listening(all.clone());
        let got: Vec<(u16, &str, bool)> = merged
            .iter()
            .map(|l| (l.port, l.protocol.as_str(), l.local_only))
            .collect();
        assert_eq!(
            got,
            [
                (53, "udp", false),
                (5000, "tcp", false),
                (8080, "tcp", true),
                (9000, "tcp", true)
            ]
        );
        // 8080 also on all addresses: no longer local only.
        all.push(paddock_api::Listening {
            port: 8080,
            protocol: "tcp".into(),
            local_only: false,
        });
        assert!(merge_listening(all)
            .iter()
            .all(|l| l.port == 9000 || !l.local_only));
    }

    #[test]
    fn a_loop_that_stands_still_is_caught() {
        // FAIL-2: the box must not wait for ever on a monitor that stopped.
        let (_watchdog, heard) = watch(100);
        let stood = heard.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(stood >= Duration::from_millis(100), "{stood:?}");
    }

    #[test]
    fn a_turning_loop_is_left_alone() {
        let (watchdog, heard) = watch(100);
        let until = Instant::now() + Duration::from_millis(600);
        while Instant::now() < until {
            watchdog.beat();
            thread::sleep(Duration::from_millis(10));
        }
        assert!(heard.try_recv().is_err());
        // Then it stops turning.
        assert!(heard.recv_timeout(Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn a_disarmed_watchdog_never_fires_and_stays_disarmed() {
        let (watchdog, heard) = watch(50);
        watchdog.disarm();
        watchdog.beat();
        assert!(heard.recv_timeout(Duration::from_millis(400)).is_err());
    }

    fn connection() -> (Connection, UnixStream) {
        let (ours, core) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let connection = Connection {
            stream: ours,
            incoming: Vec::new(),
            outgoing: VecDeque::new(),
            lost_sent: 0,
            events_sent: 0,
            finished_sent: false,
            listening_sent: None,
        };
        (connection, core)
    }

    #[test]
    fn lines_sent_again_fit_in_what_the_core_accepts() {
        // Code review 1: a full window of long lines of control bytes grows
        // six times when escaped; sent again after a reconnect in one
        // message it was refused by the core for ever (FAIL-4, REL-1).
        let mut log = LogBuffer::new("r".into(), BufferLimits::with_lines(20_000));
        let nul = "\0".repeat(crate::logbuf::MAX_LINE);
        for _ in 0..2000 {
            log.push(Stream::Stdout, nul.clone(), 0);
        }
        let mut sent = 0;
        loop {
            let batch = log.take(1000);
            if batch.is_empty() {
                break;
            }
            sent += batch.len();
            // The first sending is bounded by the buffer's own batch size.
            let message = serde_json::to_vec(&FromShim::Lines { lines: batch }).unwrap();
            assert!(message.len() <= MAX_MESSAGE, "{}", message.len());
        }
        let (mut connection, _core) = connection();
        let lines = log.unacknowledged();
        assert_eq!(lines.len(), sent);
        queue_lines(&mut connection, lines).unwrap();
        let data: Vec<u8> = connection.outgoing.iter().copied().collect();
        let mut resent = 0;
        for message in data.split(|b| *b == b'\n').filter(|m| !m.is_empty()) {
            assert!(
                message.len() <= MAX_MESSAGE,
                "a message of {} bytes",
                message.len()
            );
            match serde_json::from_slice::<FromShim>(message).unwrap() {
                FromShim::Lines { lines } => resent += lines.len(),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(resent, sent, "every line is sent again");
    }

    #[test]
    fn a_command_followed_by_a_close_is_not_lost() {
        let (ours, mut core) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let mut connection = Connection {
            stream: ours,
            incoming: Vec::new(),
            outgoing: VecDeque::new(),
            lost_sent: 0,
            events_sent: 0,
            finished_sent: false,
            listening_sent: None,
        };
        paddock_api::write_message(&mut core, &ToShim::FinishedStored).unwrap();
        drop(core);
        assert!(matches!(
            connection.read().unwrap().0.as_slice(),
            [ToShim::FinishedStored]
        ));
        assert!(connection.read().is_err());
    }

    #[test]
    fn an_unknown_command_is_reported_without_losing_the_others() {
        let (ours, mut core) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let mut connection = Connection {
            stream: ours,
            incoming: Vec::new(),
            outgoing: VecDeque::new(),
            lost_sent: 0,
            events_sent: 0,
            finished_sent: false,
            listening_sent: None,
        };
        core.write_all(b"{\"type\":\"from_a_newer_version\"}\n")
            .unwrap();
        paddock_api::write_message(&mut core, &ToShim::FinishedStored).unwrap();
        let (commands, unreadable) = connection.read().unwrap();
        assert!(matches!(commands.as_slice(), [ToShim::FinishedStored]));
        assert_eq!(unreadable.len(), 1);
        assert!(unreadable[0].contains("from_a_newer_version"));
    }

    #[test]
    fn the_reason_a_monitor_failed_is_kept() {
        let ok = || Ok(());
        assert_eq!(fault_reason(Ok(ok()), ok(), ok()), None);
        let gone = Err(io::ErrorKind::NotFound.into());
        assert_eq!(fault_reason(Ok(ok()), ok(), gone), None);
        let served = Ok(Err(io::Error::other("poll broke")));
        let cleanup = Err(io::Error::other("group busy"));
        let text = fault_reason(served, cleanup, ok()).unwrap();
        assert!(text.contains("poll broke") && text.contains("group busy"));
        let panic = std::panic::catch_unwind(|| -> io::Result<()> { panic!("bad state {}", 7) });
        assert!(fault_reason(panic, ok(), ok())
            .unwrap()
            .contains("bad state 7"));
    }

    #[test]
    fn crash_reports_never_follow_links_or_special_files() {
        let dir = std::env::temp_dir().join(format!(
            "glassbox-crash-{}",
            paddock_api::util::random_id(6).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("report.json"), "details").unwrap();
        symlink("/etc/passwd", dir.join("evil")).unwrap();
        let fifo = std::ffi::CString::new(dir.join("fifo").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (reports, ignored) = read_crash_reports(&dir).unwrap();
        assert_eq!(ignored, 0);
        let by_name = |n: &str| reports.iter().find(|r| r.file == n).unwrap();
        assert_eq!(by_name("report.json").content, "details");
        assert!(by_name("evil").content.starts_with("(not read"));
        assert!(by_name("fifo").content.starts_with("(not read"));
        for n in 0..4 {
            fs::write(dir.join(format!("extra-{n}")), "x").unwrap();
        }
        let (reports, ignored) = read_crash_reports(&dir).unwrap();
        assert_eq!((reports.len(), ignored), (CRASH_FILES, 2));
        // The last names, newest first.
        let names: Vec<&str> = reports.iter().map(|r| r.file.as_str()).collect();
        assert_eq!(
            names,
            ["report.json", "fifo", "extra-3", "extra-2", "extra-1"]
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
