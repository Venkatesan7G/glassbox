//! The one writer of the day files (DESIGN §7.2): collects log lines and
//! events, commits them about once a second, then acknowledges them to the box
//! monitors. When storage fails, apps keep running, the failure is visible
//! (FAIL-3) and nothing unconfirmed is considered stored (FAIL-4).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use paddock_api::util::{day, human_bytes, now_ms, timestamp};
use paddock_api::{Event, Kind, LogLine, Warning};
use rusqlite::Connection;

use crate::events::{service_log, About, Bus, Hub, Ids, NewEvent, CLIENTS_PROJECT};
use crate::lock;
use crate::shimproto::ToShim;
use crate::store::{self, LogFiles, Result, StoreError};
use crate::supervisor::MAX_PROJECTS_PER_USER;

const COMMIT_EVERY: Duration = Duration::from_secs(1);
/// Boxes told one by one what the size limit removed of them, per project
/// and round; the project's own event covers all of them.
const MAX_BOX_REPORTS: usize = 100;
const COMMIT_AT_LINES: usize = 4000;
/// Core events kept in memory while storage is unavailable.
const BACKLOG: usize = 1000;
const QUEUE: usize = 512;
/// How long an acknowledgement may wait for a box monitor.
const ACK_TIMEOUT: Duration = Duration::from_secs(5);
/// Projects whose records were kept in `_clients` that are remembered, so
/// that each is said once (bounded; forgetting only means saying it again).
const MERGED_NOTED: usize = 1024;
/// Day files kept open at once.
const OPEN_DAYS: usize = 32;

/// One connection to a box monitor. After a failed write the connection is
/// "poisoned": nothing more from it is stored or acknowledged, so the monitor
/// sends everything again on a new connection.
#[derive(Clone)]
pub struct AckHandle {
    stream: Arc<Mutex<UnixStream>>,
    poisoned: Arc<AtomicBool>,
}

impl AckHandle {
    pub fn new(stream: UnixStream) -> std::io::Result<AckHandle> {
        stream.set_write_timeout(Some(ACK_TIMEOUT))?;
        Ok(AckHandle {
            stream: Arc::new(Mutex::new(stream)),
            poisoned: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }

    pub fn send(&self, message: &ToShim) -> std::io::Result<()> {
        paddock_api::write_message(&mut *lock(&self.stream), message)
    }

    /// Ends the connection; the monitor keeps what was not acknowledged.
    pub fn disconnect(&self) {
        self.poisoned.store(true, Ordering::SeqCst);
        // Shutting down can only fail when the connection is already gone.
        if let Err(e) = lock(&self.stream).shutdown(std::net::Shutdown::Both) {
            if e.kind() != std::io::ErrorKind::NotConnected {
                crate::events::log(&format!("core.error: closing a box connection: {e}"));
            }
        }
    }
}

/// Day files are kept per owner and project (RT2-1): `owner` is the user
/// whose history a job writes to (see [`About::owner`]).
pub enum Job {
    Lines {
        owner: u32,
        project: String,
        box_id: String,
        lines: Vec<LogLine>,
        ack: AckHandle,
    },
    Event {
        owner: u32,
        box_id: String,
        event: Event,
        /// Identifies a monitor event so that redelivery stores it once.
        dedupe: Option<String>,
        ack: Option<(AckHandle, u64)>,
    },
    /// Commit now; answers whether everything waiting was stored.
    Flush(SyncSender<bool>),
    /// Removes the log lines of a deleted box.
    DeleteLogs {
        owner: u32,
        project: String,
        box_id: String,
        done: SyncSender<std::result::Result<u64, String>>,
    },
    /// Makes the history of `project` of a user other than root, for a new
    /// box there, without that user having more than
    /// [`MAX_PROJECTS_PER_USER`] project histories (RT3-3): the histories
    /// of projects in which the user has no box (`keep` lists those with
    /// one) are deleted, least recently written first, each with an event.
    MakeRoom {
        owner: u32,
        project: String,
        keep: Vec<String>,
        done: SyncSender<std::result::Result<(), String>>,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct Retention {
    /// Size cap per project of each owner (DESIGN §7.2, RT2-1).
    pub project_bytes: u64,
    pub days: u32,
    /// How often the limits are applied.
    pub every: Duration,
}

/// Why history storage is unavailable, if it is.
pub type Health = Arc<Mutex<Option<Warning>>>;

struct PendingLines {
    owner: u32,
    project: String,
    box_id: String,
    lines: Vec<LogLine>,
    ack: AckHandle,
}

struct PendingEvent {
    owner: u32,
    box_id: String,
    event: Event,
    dedupe: Option<String>,
    ack: Option<(AckHandle, u64)>,
}

struct Writer {
    files: LogFiles,
    /// Open day files (owner, project, day), with the inode each was
    /// opened on.
    open: HashMap<(u32, String, String), (Connection, u64)>,
    lines: Vec<PendingLines>,
    events: VecDeque<PendingEvent>,
    pending_lines: usize,
    events_dropped: u64,
    health: Health,
    hub: Arc<Hub>,
    ids: Arc<Ids>,
    retention: Retention,
    last_failure: Option<Instant>,
    /// The project whose file could not be written.
    failed_project: Option<(u32, String)>,
    /// (owner, project) whose records were kept in `_clients`, already said.
    merged: HashSet<(u32, String)>,
}

/// The inode of the regular file at `path`, if there is one.
fn inode_of(path: &std::path::Path) -> Result<Option<u64>> {
    match fs::metadata(path) {
        Ok(m) => Ok(m.is_file().then(|| m.ino())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn start(
    files: LogFiles,
    retention: Retention,
) -> std::io::Result<(Bus, Health, std::thread::JoinHandle<()>)> {
    let (jobs, receive) = sync_channel(QUEUE);
    let hub = Arc::new(Hub::default());
    let ids = Arc::new(Ids::default());
    let health = Health::default();
    let writer = Writer {
        files,
        open: HashMap::new(),
        lines: Vec::new(),
        events: VecDeque::new(),
        pending_lines: 0,
        events_dropped: 0,
        health: health.clone(),
        hub: hub.clone(),
        ids: ids.clone(),
        retention,
        last_failure: None,
        failed_project: None,
        merged: HashSet::new(),
    };
    let thread = std::thread::Builder::new()
        .name("store-writer".into())
        .spawn(move || writer.run(receive))?;
    Ok((
        Bus {
            jobs,
            hub,
            ids,
            failures: Arc::default(),
            repeats: Arc::default(),
            limits: Arc::default(),
        },
        health,
        thread,
    ))
}

impl Writer {
    fn run(mut self, jobs: Receiver<Job>) {
        let mut next_commit = Instant::now() + COMMIT_EVERY;
        let mut next_retention = Instant::now();
        loop {
            let wait = next_commit.saturating_duration_since(Instant::now());
            match jobs.recv_timeout(wait) {
                Ok(Job::Lines {
                    owner,
                    project,
                    box_id,
                    lines,
                    ack,
                }) => {
                    self.pending_lines += lines.len();
                    self.lines.push(PendingLines {
                        owner,
                        project,
                        box_id,
                        lines,
                        ack,
                    });
                    if self.pending_lines < COMMIT_AT_LINES {
                        continue;
                    }
                }
                Ok(Job::Event {
                    owner,
                    box_id,
                    event,
                    dedupe,
                    ack,
                }) => {
                    self.events.push_back(PendingEvent {
                        owner,
                        box_id,
                        event,
                        dedupe,
                        ack,
                    });
                    // Events are rare and matter: store them at once, but not
                    // faster than failing storage can be retried.
                    if self
                        .last_failure
                        .is_some_and(|t| t.elapsed() < COMMIT_EVERY)
                    {
                        self.trim_backlog();
                        continue;
                    }
                }
                Ok(Job::Flush(done)) => {
                    let stored = self.commit();
                    if done.send(stored).is_err() {
                        crate::events::log("core.error: a request stopped waiting for the store");
                    }
                }
                Ok(Job::DeleteLogs {
                    owner,
                    project,
                    box_id,
                    done,
                }) => {
                    self.commit();
                    let result = self.delete_logs(owner, &project, &box_id).map_err(|e| e.0);
                    if done.send(result).is_err() {
                        crate::events::log("core.error: a request stopped waiting for the store");
                    }
                }
                Ok(Job::MakeRoom {
                    owner,
                    project,
                    keep,
                    done,
                }) => {
                    // Nothing waiting may recreate a history deleted here.
                    self.commit();
                    let result = self.make_room(owner, &project, &keep).map_err(|e| e.0);
                    if done.send(result).is_err() {
                        crate::events::log("core.error: a request stopped waiting for the store");
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    self.commit();
                    return;
                }
            }
            self.commit();
            next_commit = Instant::now() + COMMIT_EVERY;
            if Instant::now() >= next_retention {
                next_retention = Instant::now() + self.retention.every;
                if let Err(e) = self.enforce_retention() {
                    self.own_event(
                        About::core(),
                        NewEvent::new(
                            Kind::CoreError,
                            format!("Old history could not be cleaned up: {e}"),
                            "Check the disk that holds the glassbox data",
                        ),
                    );
                }
            }
        }
    }

    /// An event raised by the writer itself.
    fn own_event(&mut self, about: About, new: NewEvent) {
        let event = Event {
            id: self.ids.next(),
            time: now_ms(),
            project: about.project,
            box_name: about.box_name,
            kind: new.kind,
            reason: new.reason,
            class: new.class,
            suggested_fix: new.suggested_fix,
            requires_human: new.requires_human,
            source_component: "store".into(),
        };
        service_log(&event);
        self.hub.event(&about.box_id, &event);
        self.events.push_back(PendingEvent {
            owner: about.owner,
            box_id: about.box_id,
            event,
            dedupe: None,
            ack: None,
        });
    }

    /// Where records of `project` of `owner` are kept. A user other than
    /// root has at most [`MAX_PROJECTS_PER_USER`] project histories besides
    /// `_clients` (Decisions "Limits per user", RT3-3). A new box gets room
    /// beforehand (`Job::MakeRoom`); anything else that would make one more
    /// project history is kept in the user's `_clients` instead, with the
    /// project named in each event, and said once (FAIL-4).
    fn home(&mut self, owner: u32, project: &str) -> Result<String> {
        if owner == 0
            || project.starts_with('_')
            || self.files.project_dir(owner, project).is_dir()
            || self.files.box_projects_of(owner)?.len() < MAX_PROJECTS_PER_USER
        {
            return Ok(project.to_string());
        }
        if self.merged.len() >= MERGED_NOTED {
            self.merged.clear();
        }
        if self.merged.insert((owner, project.to_string())) {
            self.own_event(
                About::client(owner),
                NewEvent::new(
                    Kind::CoreWarning,
                    format!(
                        "The history of user {owner} already holds {MAX_PROJECTS_PER_USER} \
                         projects, so records of project {project} are kept in that user's \
                         history of requests (_clients) instead."
                    ),
                    "Nothing to do; starting a box in that project makes room for its history",
                ),
            );
        }
        Ok(CLIENTS_PROJECT.to_string())
    }

    fn connection(&mut self, owner: u32, project: &str, day_name: &str) -> Result<&Connection> {
        let project = self.home(owner, project)?;
        let project = project.as_str();
        let key = (owner, project.to_string(), day_name.to_string());
        let path = self
            .files
            .project_dir(owner, project)
            .join(format!("{day_name}.db"));
        // A file removed or replaced behind our back must not keep receiving
        // writes that nobody could read.
        if let Some((_, inode)) = self.open.get(&key) {
            if inode_of(&path)? != Some(*inode) {
                self.open.remove(&key);
            }
        }
        if !self.open.contains_key(&key) {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(self.files.project_dir(owner, project))?;
            // The oldest day makes room (B6): closing all made many busy
            // projects reopen their files on every write.
            if self.open.len() >= OPEN_DAYS {
                if let Some(oldest) = self.open.keys().min_by_key(|(_, _, d)| d).cloned() {
                    self.open.remove(&oldest);
                }
            }
            let conn = store::open_day(&path)?;
            let inode =
                inode_of(&path)?.ok_or_else(|| StoreError("a new day file disappeared".into()))?;
            self.open.insert(key.clone(), (conn, inode));
        }
        self.open
            .get(&key)
            .map(|(conn, _)| conn)
            .ok_or_else(|| StoreError("day file not open".into()))
    }

    fn write_lines(&mut self, batch: &PendingLines) -> Result<()> {
        let mut start = 0;
        while start < batch.lines.len() {
            let date = day(batch.lines[start].time);
            let end = start
                + batch.lines[start..]
                    .iter()
                    .take_while(|l| day(l.time) == date)
                    .count();
            let conn = self.connection(batch.owner, &batch.project, &date)?;
            let transaction = conn.unchecked_transaction()?;
            for line in &batch.lines[start..end] {
                store::insert_line(&transaction, &batch.box_id, line)?;
            }
            transaction.commit()?;
            start = end;
        }
        Ok(())
    }

    fn write_event(&mut self, pending: &PendingEvent) -> Result<()> {
        let date = day(pending.event.time);
        let conn = self.connection(pending.owner, &pending.event.project, &date)?;
        store::insert_event(
            conn,
            &pending.box_id,
            &pending.event,
            pending.dedupe.as_deref(),
        )
    }

    fn trim_backlog(&mut self) {
        while self.events.len() > BACKLOG {
            if let Some(dropped) = self.events.pop_front() {
                match dropped.ack {
                    // The monitor still has it and will send it again.
                    Some((ack, _)) => ack.disconnect(),
                    None => self.events_dropped += 1,
                }
            }
        }
    }

    /// Stores everything waiting. True when all of it was stored.
    fn commit(&mut self) -> bool {
        let mut failure: Option<((u32, String), StoreError)> = None;
        let mut written: Vec<(u32, String)> = Vec::new();
        // Highest positions stored per connection.
        let mut acks: Vec<(AckHandle, u64, u64)> = Vec::new();
        fn note(acks: &mut Vec<(AckHandle, u64, u64)>, ack: &AckHandle, line: u64, event: u64) {
            match acks
                .iter_mut()
                .find(|(a, _, _)| Arc::ptr_eq(&a.stream, &ack.stream))
            {
                Some(entry) => {
                    entry.1 = entry.1.max(line);
                    entry.2 = entry.2.max(event);
                }
                None => acks.push((ack.clone(), line, event)),
            }
        }

        let lines = std::mem::take(&mut self.lines);
        self.pending_lines = 0;
        for batch in &lines {
            if batch.ack.poisoned() {
                continue;
            }
            match self.write_lines(batch) {
                Ok(()) => {
                    written.push((batch.owner, batch.project.clone()));
                    if let Some(last) = batch.lines.last() {
                        note(&mut acks, &batch.ack, last.seq, 0);
                    }
                }
                Err(e) => {
                    batch.ack.disconnect();
                    failure = Some(((batch.owner, batch.project.clone()), e));
                }
            }
        }

        let mut kept = VecDeque::new();
        while let Some(pending) = self.events.pop_front() {
            if pending.ack.as_ref().is_some_and(|(a, _)| a.poisoned()) {
                continue;
            }
            match self.write_event(&pending) {
                Ok(()) => {
                    written.push((pending.owner, pending.event.project.clone()));
                    if let Some((ack, seq)) = &pending.ack {
                        note(&mut acks, ack, 0, *seq);
                    }
                }
                Err(e) => {
                    failure = Some(((pending.owner, pending.event.project.clone()), e));
                    match &pending.ack {
                        Some((ack, _)) => ack.disconnect(),
                        None => kept.push_back(pending),
                    }
                }
            }
        }
        self.events = kept;
        self.trim_backlog();

        for (ack, line, event) in acks {
            if !ack.poisoned() {
                if let Err(e) = ack.send(&ToShim::Ack { line, event }) {
                    crate::events::log(&format!(
                        "core.error: a box could not be told its output is stored: {e}"
                    ));
                    ack.disconnect();
                }
            }
        }

        match failure {
            Some((project, error)) => {
                self.failed(project, error);
                false
            }
            None => {
                // Only a successful write to the place that failed proves that
                // storage works again.
                if self
                    .failed_project
                    .as_ref()
                    .is_some_and(|p| written.contains(p))
                {
                    self.recovered();
                }
                true
            }
        }
    }

    fn failed(&mut self, project: (u32, String), error: StoreError) {
        self.last_failure = Some(Instant::now());
        self.failed_project = Some(project);
        self.open.clear();
        let since = {
            let mut health = lock(&self.health);
            if health.is_some() {
                return;
            }
            let now = now_ms();
            *health = Some(Warning {
                reason: format!(
                    "History storage is unavailable since {} UTC: {error}. Apps keep running; \
                     their logs wait in memory and the oldest are dropped and counted.",
                    timestamp(now)
                ),
                suggested_fix: "Free disk space and check the glassbox data folder".into(),
                since_ms: now,
            });
            now
        };
        self.own_event(
            About::core(),
            NewEvent::new(
                Kind::CoreError,
                format!(
                    "History storage became unavailable at {} UTC: {error}",
                    timestamp(since)
                ),
                "Free disk space and check the glassbox data folder",
            )
            .human(),
        );
    }

    fn recovered(&mut self) {
        self.failed_project = None;
        let was = lock(&self.health).take();
        if let Some(warning) = was {
            self.last_failure = None;
            let dropped = std::mem::take(&mut self.events_dropped);
            let note = if dropped > 0 {
                format!(" {dropped} events could not be kept.")
            } else {
                String::new()
            };
            self.own_event(
                About::core(),
                NewEvent::new(
                    Kind::CoreError,
                    format!(
                        "History storage works again. It was unavailable from {} to {} UTC.{note}",
                        timestamp(warning.since_ms),
                        timestamp(now_ms())
                    ),
                    "Check `glassbox why <box>` for lines lost during that time",
                ),
            );
        }
    }

    fn delete_logs(&mut self, owner: u32, project: &str, box_id: &str) -> Result<u64> {
        let mut total = 0;
        for path in self.files.days(owner, project)? {
            self.open.clear();
            let conn = store::open_day(&path)?;
            total += conn.execute("DELETE FROM logs WHERE box_id=?1", [box_id])? as u64;
        }
        Ok(total)
    }

    /// See [`Job::MakeRoom`]. The history of `project` exists afterwards, so
    /// two new boxes made one after the other both count.
    fn make_room(&mut self, owner: u32, project: &str, keep: &[String]) -> Result<()> {
        let dir = self.files.project_dir(owner, project);
        if owner == 0 || project.starts_with('_') || dir.is_dir() {
            return Ok(());
        }
        let mut held = self.files.box_projects_of(owner)?;
        // Least recently written first.
        held.sort_by(|a, b| (a.written, &a.name).cmp(&(b.written, &b.name)));
        let mut count = held.len();
        // A history without any day is one made for a new box just now
        // (whose record may not be saved yet): never taken.
        for victim in &held {
            if count < MAX_PROJECTS_PER_USER {
                break;
            }
            let Some(newest) = &victim.newest_day else {
                continue;
            };
            if keep.contains(&victim.name) {
                continue;
            }
            self.drop_history(owner, &victim.name, newest)?;
            count -= 1;
        }
        if count >= MAX_PROJECTS_PER_USER {
            return Err(StoreError(format!(
                "user {owner} has {count} project histories, none of which may be deleted now"
            )));
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        Ok(())
    }

    /// Deletes one project history of a user, counted and said in the
    /// user's own `_clients` history (FAIL-4).
    fn drop_history(&mut self, owner: u32, project: &str, newest: &str) -> Result<()> {
        self.open.clear();
        let (mut lines, mut events) = (0, 0);
        let mut uncounted = Vec::new();
        for path in self.files.days(owner, project)? {
            match store::day_counts(&path) {
                Ok((l, e)) => {
                    lines += l;
                    events += e;
                }
                Err(e) => uncounted.push(format!(
                    "{}: {e}",
                    path.file_stem()
                        .map_or_else(String::new, |s| s.to_string_lossy().into_owned())
                )),
            }
        }
        fs::remove_dir_all(self.files.project_dir(owner, project))?;
        let uncounted = if uncounted.is_empty() {
            String::new()
        } else {
            format!(" Not counted: {}.", uncounted.join("; "))
        };
        let last = format!(", last written on {newest}");
        self.own_event(
            About::client(owner),
            NewEvent::new(
                Kind::LogsLost,
                format!(
                    "User {owner} has no box in project {project} and started a box in a new \
                     project; to keep at most {MAX_PROJECTS_PER_USER} project histories, the \
                     history of project {project} was deleted: {lines} log lines and {events} \
                     events{last}.{uncounted}"
                ),
                "Nothing to do; keep boxes in fewer projects to keep their history longer",
            ),
        );
        Ok(())
    }

    /// Retention: old days are deleted, and a project over its size cap loses
    /// its oldest history. Anything removed for size is reported (FAIL-4).
    /// Each owner's project has its own cap, so one user's output can only
    /// ever remove that user's own history (RT2-1).
    /// A project that fails is reported and the others are still handled
    /// (B2, FAIL-1, FAIL-4).
    fn enforce_retention(&mut self) -> Result<()> {
        let oldest = day(now_ms().saturating_sub(u64::from(self.retention.days) * 86_400_000));
        for (owner, project) in self.files.projects()? {
            if let Err(e) = self.retain_project(owner, &project, &oldest) {
                self.own_event(
                    About::core(),
                    NewEvent::new(
                        Kind::CoreError,
                        format!(
                            "Old history of project {project} of user {owner} could not be \
                             cleaned up: {e}"
                        ),
                        "Check the disk that holds the glassbox data; a damaged day file of \
                         that project can be deleted",
                    ),
                );
            }
        }
        Ok(())
    }

    fn retain_project(&mut self, owner: u32, project: &str, oldest: &str) -> Result<()> {
        let mut days = self.files.days(owner, project)?;
        while days.first().is_some_and(|p| {
            p.file_stem()
                .is_some_and(|s| s.to_string_lossy().as_ref() < oldest)
        }) {
            self.open.clear();
            store::delete_file(&days.remove(0))?;
        }
        let cap = self.retention.project_bytes;
        let size = |days: &[std::path::PathBuf]| -> Result<u64> {
            days.iter().map(|p| store::file_size(p)).sum()
        };
        let mut removed = Vec::new();
        // What each box lost (code review 13).
        let mut per_box = BTreeMap::<String, (u64, u64, String)>::new();
        let mut add = |counts: BTreeMap<String, (u64, u64, String)>| {
            for (id, (lines, events, name)) in counts {
                let entry = per_box.entry(id).or_default();
                entry.0 += lines;
                entry.1 += events;
                if !name.is_empty() {
                    entry.2 = name;
                }
            }
        };
        while days.len() > 1 && size(&days)? > cap {
            self.open.clear();
            let path = days.remove(0);
            // Counted before deleting (FAIL-4). A damaged file is still
            // deleted, and said to be uncounted.
            let held = match store::day_counts(&path) {
                Ok((lines, events)) => format!("{lines} log lines and {events} events"),
                Err(e) => format!("log lines and events that could not be counted: {e}"),
            };
            let held = match store::open_day(&path).and_then(|c| store::box_counts(&c, None)) {
                Ok(counts) => {
                    add(counts);
                    held
                }
                Err(e) => format!("{held}; not counted per box: {e}"),
            };
            store::delete_file(&path)?;
            removed.push(format!(
                "all history of {} ({held})",
                path.file_stem()
                    .map_or_else(String::new, |s| s.to_string_lossy().into())
            ));
        }
        // The one day left is usually today, but need not be (no output
        // yet today, or a lowered cap after a restart): name the day that
        // actually lost history (FAIL-4, USE-2).
        if let [last] = days.as_slice() {
            let stem = last
                .file_stem()
                .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
            let of = if stem == day(now_ms()) {
                "today".to_string()
            } else {
                stem
            };
            if size(&days)? > cap {
                self.open.clear();
                let conn = store::open_day(last)?;
                let half: i64 =
                    conn.query_row("SELECT (COUNT(*) + 1) / 2 FROM logs", [], |r| r.get(0))?;
                add(store::box_counts(&conn, Some((half as u64, 0)))?);
                let lines = conn.execute(
                    "DELETE FROM logs WHERE id IN (SELECT id FROM logs ORDER BY id
                       LIMIT (SELECT (COUNT(*) + 1) / 2 FROM logs))",
                    [],
                )?;
                if lines > 0 {
                    conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
                    removed.push(format!("the oldest {lines} log lines of {of}"));
                }
            }
            // Events count against the limit too (code review 5): with no
            // log lines left to give, that day's oldest events go.
            if size(&days)? > cap {
                self.open.clear();
                let conn = store::open_day(last)?;
                let half: i64 =
                    conn.query_row("SELECT (COUNT(*) + 1) / 2 FROM events", [], |r| r.get(0))?;
                add(store::box_counts(&conn, Some((0, half as u64)))?);
                let events = conn.execute(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id
                       LIMIT (SELECT (COUNT(*) + 1) / 2 FROM events))",
                    [],
                )?;
                if events > 0 {
                    conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
                    removed.push(format!("the oldest {events} events of {of}"));
                }
            }
        }
        if !removed.is_empty() {
            let about = About {
                owner,
                project: project.to_string(),
                ..About::default()
            };
            self.own_event(
                about,
                NewEvent::new(
                    Kind::LogsLost,
                    format!(
                        "Project {project} reached its history limit of {}: removed {}.",
                        human_bytes(cap),
                        removed.join(", ")
                    ),
                    "Log less, or raise the limit with glassboxd --project-cap-mb",
                ),
            );
        }
        // Each box is told in its own history, which its owner sees.
        for (box_id, (lines, events, name)) in per_box.into_iter().take(MAX_BOX_REPORTS) {
            if box_id.is_empty() || (lines == 0 && events == 0) {
                continue;
            }
            self.own_event(
                About {
                    owner,
                    project: project.to_string(),
                    box_id,
                    box_name: name,
                },
                NewEvent::new(
                    Kind::LogsLost,
                    format!(
                        "Project {project} reached its history limit of {}: {lines} log lines \
                         and {events} events of this box were removed.",
                        human_bytes(cap)
                    ),
                    "Log less, or raise the limit with glassboxd --project-cap-mb",
                ),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use paddock_api::Stream;
    use std::io::{BufRead, BufReader};

    type Running = (
        std::path::PathBuf,
        LogFiles,
        Bus,
        Health,
        std::thread::JoinHandle<()>,
    );

    fn setup(cap: u64) -> Running {
        setup_with(cap, |_| {})
    }

    /// `prepare` writes fixture files before the writer starts. Retention
    /// runs on every idle tick here (`every` is zero), so a fixture written
    /// after `start` would be cleaned up half-written.
    fn setup_with(cap: u64, prepare: impl FnOnce(&std::path::Path)) -> Running {
        let dir = std::env::temp_dir().join(format!(
            "glassbox-writer-{}",
            paddock_api::util::random_id(6).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        prepare(&dir);
        let files = LogFiles::new(dir.clone());
        let retention = Retention {
            project_bytes: cap,
            days: 30,
            every: Duration::ZERO,
        };
        let (bus, health, writer) = start(files.clone(), retention).unwrap();
        (dir, files, bus, health, writer)
    }

    /// Stops the writer, then removes the test's files. The writer keeps
    /// committing and running retention (every idle tick here) until its
    /// queue closes, so removing the folder while it runs raced with it
    /// creating day files: `remove_dir_all` then failed with "Directory not
    /// empty" (about 1 in 40 workspace runs on disk).
    fn finish(dir: std::path::PathBuf, bus: Bus, writer: std::thread::JoinHandle<()>) {
        drop(bus);
        writer.join().expect("the writer thread panicked");
        fs::remove_dir_all(dir).unwrap();
    }

    /// Yesterday's file of project `p` with 3000 log lines (box of line n
    /// is `box_of(n)`) and `events` events, written in one transaction.
    /// With `today` an empty file for today is created too, so that
    /// yesterday is not the only day.
    fn old_day(
        dir: &std::path::Path,
        box_of: impl Fn(u32) -> &'static str,
        events: u32,
        today: bool,
    ) -> std::path::PathBuf {
        let project = dir.join("0/p");
        fs::create_dir_all(&project).unwrap();
        let old = project.join(format!("{}.db", day(now_ms() - 86_400_000)));
        let mut conn = store::open_day(&old).unwrap();
        let tx = conn.transaction().unwrap();
        for n in 1..=3000 {
            tx.execute(
                "INSERT INTO logs(run, seq, box_id, time, stream, text)
                   VALUES ('old', ?1, ?2, 0, 0, ?3)",
                (n, box_of(n), "y".repeat(100)),
            )
            .unwrap();
        }
        for n in 1..=events {
            tx.execute(
                "INSERT INTO events(id, time, project, box_id, box, kind, reason, class,
                   suggested_fix, requires_human, source)
                   VALUES (?1, 0, 'p', 'b', 'b', 'restarted', '', 'none', '', 0, 'core')",
                [n],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        drop(conn);
        if today {
            drop(store::open_day(&project.join(format!("{}.db", day(now_ms())))).unwrap());
        }
        old
    }

    fn lines(from: u64, to: u64) -> Vec<LogLine> {
        (from..=to)
            .map(|seq| LogLine {
                run: "r".into(),
                seq,
                time: now_ms(),
                stream: Stream::Stdout,
                text: "x".repeat(100),
            })
            .collect()
    }

    fn send(bus: &Bus, ack: &AckHandle, batch: Vec<LogLine>) {
        bus.jobs
            .send(Job::Lines {
                owner: 0,
                project: "p".into(),
                box_id: "b".into(),
                lines: batch,
                ack: ack.clone(),
            })
            .unwrap();
    }

    #[test]
    fn acknowledges_only_after_storing_and_never_after_a_failure() {
        let (dir, files, bus, health, writer) = setup(1 << 30);
        let (ours, theirs) = UnixStream::pair().unwrap();
        let ack = AckHandle::new(ours).unwrap();
        send(&bus, &ack, lines(1, 10));
        assert!(bus.flush());
        let mut reader = BufReader::new(theirs);
        let mut reply = String::new();
        reader.read_line(&mut reply).unwrap();
        assert!(reply.contains("\"line\":10"), "{reply}");

        // A directory where today's file belongs makes storing impossible.
        let blocked = dir.join("0/p").join(format!("{}.db", day(now_ms())));
        store::delete_file(&blocked).unwrap();
        fs::create_dir(&blocked).unwrap();
        send(&bus, &ack, lines(11, 20));
        assert!(!bus.flush());
        assert!(
            health.lock().unwrap().is_some(),
            "the failure must be visible"
        );
        assert!(ack.poisoned());
        let mut rest = String::new();
        reader.read_line(&mut rest).unwrap();
        assert!(!rest.contains("\"line\":20"), "{rest}");

        // Recovery is noticed and recorded.
        fs::remove_dir(&blocked).unwrap();
        let (ours, _theirs) = UnixStream::pair().unwrap();
        send(&bus, &AckHandle::new(ours).unwrap(), lines(11, 20));
        assert!(bus.flush());
        assert!(health.lock().unwrap().is_none());
        assert!(bus.flush());
        let events = files.events(&[(0, "_core".into())], None, 10).unwrap();
        assert!(events
            .iter()
            .any(|(_, e)| e.reason.contains("unavailable at")));
        assert!(events.iter().any(|(_, e)| e.reason.contains("works again")));
        finish(dir, bus, writer);
    }

    #[test]
    fn a_whole_day_removed_for_size_is_counted() {
        let mut old = std::path::PathBuf::new();
        let (dir, files, bus, _, writer) = setup_with(200 * 1024, |dir| {
            old = old_day(dir, |_| "b", 2, true);
        });
        send(
            &bus,
            &AckHandle::new(UnixStream::pair().unwrap().0).unwrap(),
            lines(1, 1),
        );
        assert!(bus.flush());
        assert!(bus.flush());
        assert!(!old.exists());
        let events = files.events(&[(0, "p".into())], None, 10).unwrap();
        assert!(
            events.iter().any(|(_, e)| e.kind == Kind::LogsLost
                && e.reason.contains("(3000 log lines and 2 events)")),
            "{events:?}"
        );
        finish(dir, bus, writer);
    }

    #[test]
    fn a_damaged_history_does_not_stop_retention_of_the_others() {
        // B2: project a (sorted first) has a damaged file over the cap; p's
        // old day must still go, and a's failure is said (FAIL-1, FAIL-4).
        let mut old = std::path::PathBuf::new();
        let (dir, files, bus, _, writer) = setup_with(200 * 1024, |dir| {
            fs::create_dir_all(dir.join("0/a")).unwrap();
            let yesterday = day(now_ms() - 86_400_000);
            fs::write(
                dir.join(format!("0/a/{yesterday}.db")),
                "x".repeat(300 * 1024),
            )
            .unwrap();
            old = old_day(dir, |_| "b", 0, true);
        });
        assert!(bus.flush());
        assert!(bus.flush());
        assert!(!old.exists());
        let events = files.events(&[(0, "_core".into())], None, 10).unwrap();
        assert!(
            events
                .iter()
                .any(|(_, e)| e.kind == Kind::CoreError && e.reason.contains("project a")),
            "{events:?}"
        );
        finish(dir, bus, writer);
    }

    #[test]
    fn many_busy_projects_close_only_the_oldest_day() {
        // B6: at the limit of open day files one is closed, not all.
        let dir = std::env::temp_dir().join(format!(
            "glassbox-writer-{}",
            paddock_api::util::random_id(6).unwrap()
        ));
        let mut w = Writer {
            files: LogFiles::new(dir.clone()),
            open: HashMap::new(),
            lines: Vec::new(),
            events: VecDeque::new(),
            pending_lines: 0,
            events_dropped: 0,
            health: Health::default(),
            hub: Arc::new(Hub::default()),
            ids: Arc::new(Ids::default()),
            retention: Retention {
                project_bytes: 1 << 30,
                days: 30,
                every: Duration::ZERO,
            },
            last_failure: None,
            failed_project: None,
            merged: HashSet::new(),
        };
        w.connection(0, "p0", "2000-01-01").unwrap();
        for n in 1..=OPEN_DAYS {
            w.connection(0, &format!("p{n}"), "2000-01-02").unwrap();
        }
        assert_eq!(w.open.len(), OPEN_DAYS);
        assert!(!w.open.keys().any(|(_, p, _)| p == "p0"));
        drop(w);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn each_box_is_told_what_the_size_cap_removed_of_it() {
        // Code review 13: the event had no box, so `why` and the box's
        // owner never saw it.
        // Lines 1, 4, 7, ... are b1's, the others b2's: 1000 and 2000.
        let (dir, files, bus, _, writer) = setup_with(200 * 1024, |dir| {
            old_day(dir, |n| if n % 3 == 1 { "b1" } else { "b2" }, 0, true);
        });
        send(
            &bus,
            &AckHandle::new(UnixStream::pair().unwrap().0).unwrap(),
            lines(1, 1),
        );
        assert!(bus.flush());
        assert!(bus.flush());
        for (owner, count) in [("b1", "1000 log lines"), ("b2", "2000 log lines")] {
            let events = files.events(&[(0, "p".into())], Some(owner), 10).unwrap();
            assert!(
                events
                    .iter()
                    .any(|(_, e)| e.kind == Kind::LogsLost && e.reason.contains(count)),
                "{owner}: {events:?}"
            );
        }
        finish(dir, bus, writer);
    }

    #[test]
    fn an_older_day_left_alone_is_cut_and_named_by_its_date() {
        // With no file for today, the one day left over the cap is
        // yesterday: it loses its oldest half, and the report names that day
        // rather than calling it today (FAIL-4, USE-2).
        let (dir, files, bus, _, writer) = setup_with(200 * 1024, |dir| {
            old_day(dir, |_| "b", 0, false);
        });
        assert!(bus.flush());
        assert!(bus.flush());
        let yesterday = day(now_ms() - 86_400_000);
        let events = files.events(&[(0, "p".into())], None, 10).unwrap();
        assert!(
            events.iter().any(|(_, e)| e.kind == Kind::LogsLost
                && e.reason
                    .contains(&format!("the oldest 1500 log lines of {yesterday}"))),
            "{events:?}"
        );
        assert!(
            !events.iter().any(|(_, e)| e.reason.contains("of today")),
            "{events:?}"
        );
        finish(dir, bus, writer);
    }

    #[test]
    fn todays_events_are_held_to_the_size_cap_too() {
        // Code review 5: events alone could grow a project without bound.
        let (dir, files, bus, _, writer) = setup(100 * 1024);
        let about = About {
            owner: 0,
            project: "p".into(),
            box_id: "b".into(),
            box_name: "b".into(),
        };
        for n in 0..800 {
            let event = bus.compose(
                &about,
                NewEvent::new(Kind::CoreWarning, format!("{n} {}", "z".repeat(400)), ""),
                "test",
                now_ms(),
            );
            bus.jobs
                .send(Job::Event {
                    owner: 0,
                    box_id: "b".into(),
                    event,
                    dedupe: None,
                    ack: None,
                })
                .unwrap();
        }
        assert!(bus.flush());
        assert!(bus.flush());
        let path = dir.join("0/p").join(format!("{}.db", day(now_ms())));
        let (_, kept) = store::day_counts(&path).unwrap();
        assert!(kept < 800, "{kept} events kept");
        let events = files.events(&[(0, "p".into())], None, 5).unwrap();
        assert!(
            events
                .iter()
                .any(|(_, e)| e.kind == Kind::LogsLost && e.reason.contains("events of today")),
            "{events:?}"
        );
        finish(dir, bus, writer);
    }

    #[test]
    fn the_size_cap_removes_old_history_and_says_so() {
        let (dir, files, bus, _, writer) = setup(200 * 1024);
        fs::create_dir_all(dir.join("0/p")).unwrap();
        let (ours, _theirs) = UnixStream::pair().unwrap();
        send(&bus, &AckHandle::new(ours).unwrap(), lines(1, 3999));
        assert!(bus.flush());
        // The first flush ran retention; the second stores its report.
        assert!(bus.flush());
        let events = files.events(&[(0, "p".into())], None, 10).unwrap();
        assert!(
            events.iter().any(|(_, e)| e.kind == Kind::LogsLost),
            "{events:?}"
        );
        finish(dir, bus, writer);
    }

    #[test]
    fn one_users_flood_never_removes_another_users_history() {
        // RT2-1: both users' boxes are in the project `default`; only the
        // one over its limit loses lines.
        let (dir, files, bus, _, writer) = setup(200 * 1024);
        // The other end stays open, so that acknowledgements can be sent.
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let ack = AckHandle::new(ours).unwrap();
        let batch = |owner: u32, box_id: &str, from: u64, to: u64| Job::Lines {
            owner,
            project: "default".into(),
            box_id: box_id.into(),
            lines: lines(from, to),
            ack: ack.clone(),
        };
        bus.jobs.send(batch(0, "root-box", 1, 300)).unwrap();
        assert!(bus.flush());
        for n in 0..4 {
            bus.jobs
                .send(batch(65534, "flood", n * 1000 + 1, n * 1000 + 1000))
                .unwrap();
            assert!(bus.flush());
        }
        assert!(bus.flush());
        let mut kept = 0;
        files
            .lines(0, "default", "root-box", None, None, |l| {
                kept += l.len();
                true
            })
            .unwrap();
        assert_eq!(kept, 300, "root's lines are all kept");
        let theirs = files
            .events(&[(65534, "default".into())], None, 10)
            .unwrap();
        assert!(
            theirs.iter().any(|(_, e)| e.kind == Kind::LogsLost),
            "the flooding user's own project reached its limit: {theirs:?}"
        );
        let ours = files.events(&[(0, "default".into())], None, 10).unwrap();
        assert!(
            !ours.iter().any(|(_, e)| e.kind == Kind::LogsLost),
            "{ours:?}"
        );
        finish(dir, bus, writer);
    }

    /// An event of `owner` in `project`, sent to the writer.
    fn event_in(bus: &Bus, owner: u32, project: &str, text: &str) {
        let about = About {
            owner,
            project: project.into(),
            box_id: format!("box-{project}"),
            box_name: "b".into(),
        };
        let event = bus.compose(
            &about,
            NewEvent::new(Kind::CoreWarning, text, ""),
            "test",
            now_ms(),
        );
        bus.jobs
            .send(Job::Event {
                owner,
                box_id: about.box_id,
                event,
                dedupe: None,
                ack: None,
            })
            .unwrap();
    }

    fn make_room(
        bus: &Bus,
        owner: u32,
        project: &str,
        keep: &[&str],
    ) -> std::result::Result<(), String> {
        let (done, wait) = sync_channel(1);
        bus.jobs
            .send(Job::MakeRoom {
                owner,
                project: project.into(),
                keep: keep.iter().map(|k| k.to_string()).collect(),
                done,
            })
            .unwrap();
        wait.recv().unwrap()
    }

    #[test]
    fn a_user_never_has_more_project_histories_than_the_limit() {
        // RT3-3: records of a user other than root that would make one more
        // project history than the per-user limit go to the user's
        // `_clients`, each project said once; root has no such limit.
        let (dir, files, bus, _, writer) = setup(1 << 30);
        for n in 0..20 {
            event_in(&bus, 65534, &format!("p{n}"), &format!("record {n}"));
            event_in(&bus, 0, &format!("p{n}"), &format!("root's record {n}"));
        }
        event_in(&bus, 65534, "p15", "again");
        assert!(bus.flush());
        assert!(bus.flush());
        let held = files.box_projects_of(65534).unwrap();
        assert_eq!(held.len(), MAX_PROJECTS_PER_USER, "{held:?}");
        assert_eq!(files.box_projects_of(0).unwrap().len(), 20);
        // Nothing is lost: each record is in a project history or in
        // `_clients`, which names the project.
        let all = files
            .events(&files.projects_of(65534).unwrap(), None, 1000)
            .unwrap();
        for n in 0..20 {
            assert!(
                all.iter().any(|(_, e)| e.reason == format!("record {n}")),
                "record {n}: {all:?}"
            );
        }
        let kept = files
            .events(&[(65534, CLIENTS_PROJECT.into())], None, 1000)
            .unwrap();
        let said = |p: &str| {
            kept.iter()
                .filter(|(_, e)| {
                    e.reason
                        .contains(&format!("records of project {p} are kept"))
                })
                .count()
        };
        assert_eq!(said("p15"), 1, "{kept:?}");
        assert_eq!(said("p3"), 0, "{kept:?}");
        finish(dir, bus, writer);
    }

    #[test]
    fn room_for_a_new_box_takes_the_oldest_history_without_a_box_and_says_so() {
        let (dir, files, bus, _, writer) = setup(1 << 30);
        for n in 0..MAX_PROJECTS_PER_USER {
            event_in(&bus, 65534, &format!("p{n}"), "x");
        }
        assert!(bus.flush());
        // p0 was written two hours ago, p1 one hour ago, p2 (by name before
        // the others, last written now) not.
        let ago = |hours: u64| {
            std::time::SystemTime::now() - std::time::Duration::from_secs(hours * 3600)
        };
        for (project, hours) in [("p0", 2), ("p1", 1)] {
            for file in fs::read_dir(files.project_dir(65534, project)).unwrap() {
                fs::File::options()
                    .write(true)
                    .open(file.unwrap().path())
                    .unwrap()
                    .set_modified(ago(hours))
                    .unwrap();
            }
        }
        // p0 has a box: p1, the least recently written of the others, goes.
        assert_eq!(make_room(&bus, 65534, "new", &["p0"]), Ok(()));
        assert!(bus.flush());
        assert!(files.project_dir(65534, "new").is_dir());
        assert!(files.project_dir(65534, "p0").is_dir());
        assert!(!files.project_dir(65534, "p1").exists());
        assert_eq!(
            files.box_projects_of(65534).unwrap().len(),
            MAX_PROJECTS_PER_USER
        );
        let told = files
            .events(&[(65534, CLIENTS_PROJECT.into())], None, 10)
            .unwrap();
        assert!(
            told.iter().any(|(_, e)| e.kind == Kind::LogsLost
                && e.reason
                    .contains("history of project p1 was deleted: 0 log lines and 1 events")),
            "{told:?}"
        );
        // A history that exists already needs no room.
        assert_eq!(make_room(&bus, 65534, "p2", &[]), Ok(()));
        assert!(files.project_dir(65534, "p3").exists());
        // When every history is of a project with a box (or was just made
        // for one), nothing is taken and the new box is refused.
        let all: Vec<String> = files
            .box_projects_of(65534)
            .unwrap()
            .into_iter()
            .map(|p| p.name)
            .collect();
        let keep: Vec<&str> = all.iter().map(String::as_str).collect();
        assert!(make_room(&bus, 65534, "other", &keep).is_err());
        assert_eq!(
            files.box_projects_of(65534).unwrap().len(),
            MAX_PROJECTS_PER_USER
        );
        // Root has no such limit.
        assert_eq!(make_room(&bus, 0, "anything", &[]), Ok(()));
        finish(dir, bus, writer);
    }
}
