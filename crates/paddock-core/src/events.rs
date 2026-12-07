//! The event bus (FAIL-1): every event gets an id, goes to the service log, to
//! anyone watching the box, and to the store.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};

use paddock_api::util::{now_ms, printable};
use paddock_api::{Class, Event, Kind, LogLine, Warning};

use crate::limits::{Limits, RECORDS_PER_MINUTE};
use crate::lock;
use crate::writer::Job;

/// Project name used for events about glassbox itself. Box projects cannot
/// contain an underscore.
pub const CORE_PROJECT: &str = "_core";
/// Where what clients report (failures before a box exists, usage errors)
/// and their failed requests are kept: apart from box projects and from
/// glassbox's own history, so that a client's reports can never push either
/// out under the size limit (code review 5). Like every project it is kept
/// per user (RT2-1), so one user's reports never push out another's.
pub const CLIENTS_PROJECT: &str = "_clients";

/// How many batches a live viewer may fall behind.
const FOLLOW_QUEUE: usize = 256;

pub enum Feed {
    Lines(Vec<LogLine>),
    Event(Event),
}

struct Follower {
    box_id: String,
    sender: SyncSender<Feed>,
    skipped: Arc<AtomicU64>,
    /// Set when the viewer is gone.
    left: Arc<AtomicBool>,
}

/// Live viewers (DESIGN §7.3 "live tail"). A slow viewer loses lines from its
/// view, and is told how many (FAIL-4); nothing else waits for it.
#[derive(Default)]
pub struct Hub {
    followers: Mutex<Vec<Follower>>,
}

pub struct Following {
    pub feed: Receiver<Feed>,
    /// Lines this viewer missed so far.
    pub skipped: Arc<AtomicU64>,
    left: Arc<AtomicBool>,
}

impl Drop for Following {
    fn drop(&mut self) {
        self.left.store(true, Ordering::SeqCst);
    }
}

impl Hub {
    /// Viewers that left are forgotten here too, not only when their box
    /// has output, so that the list stays as long as the viewers that are
    /// still there (code review 7).
    pub fn follow(&self, box_id: &str) -> Following {
        let (sender, feed) = sync_channel(FOLLOW_QUEUE);
        let skipped = Arc::new(AtomicU64::new(0));
        let left = Arc::new(AtomicBool::new(false));
        let mut followers = lock(&self.followers);
        followers.retain(|f| !f.left.load(Ordering::SeqCst));
        followers.push(Follower {
            box_id: box_id.to_string(),
            sender,
            skipped: skipped.clone(),
            left: left.clone(),
        });
        Following {
            feed,
            skipped,
            left,
        }
    }

    /// Ends every viewer of a box at once, so that they do not wait for
    /// their next idle check. Not used by the core since another user's box
    /// can no longer be replaced (owner decision 2026-11-30).
    pub fn forget(&self, box_id: &str) {
        lock(&self.followers).retain(|f| f.box_id != box_id);
    }

    fn publish(&self, box_id: &str, lines: u64, feed: impl Fn() -> Feed) {
        lock(&self.followers).retain(|f| {
            if f.left.load(Ordering::SeqCst) {
                return false;
            }
            if f.box_id != box_id {
                return true;
            }
            match f.sender.try_send(feed()) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    f.skipped.fetch_add(lines, Ordering::SeqCst);
                    true
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        });
    }

    pub fn lines(&self, box_id: &str, lines: &[LogLine]) {
        self.publish(box_id, lines.len() as u64, || Feed::Lines(lines.to_vec()));
    }

    pub fn event(&self, box_id: &str, event: &Event) {
        self.publish(box_id, 0, || Feed::Event(event.clone()));
    }
}

/// Event ids: time based, always increasing, also across restarts.
#[derive(Default)]
pub struct Ids {
    last: AtomicU64,
}

impl Ids {
    pub fn next(&self) -> u64 {
        let floor = now_ms() * 1000;
        let mut previous = self.last.load(Ordering::SeqCst);
        loop {
            let id = floor.max(previous + 1);
            match self
                .last
                .compare_exchange(previous, id, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return id,
                Err(now) => previous = now,
            }
        }
    }
}

/// What a caller supplies for an event.
#[derive(Clone)]
pub struct NewEvent {
    pub kind: Kind,
    pub reason: String,
    pub suggested_fix: String,
    pub class: Class,
    pub requires_human: bool,
}

impl NewEvent {
    pub fn new(kind: Kind, reason: impl Into<String>, fix: impl Into<String>) -> NewEvent {
        NewEvent {
            kind,
            reason: reason.into(),
            suggested_fix: fix.into(),
            class: Class::None,
            requires_human: false,
        }
    }

    pub fn class(mut self, class: Class) -> NewEvent {
        self.class = class;
        self
    }

    pub fn human(mut self) -> NewEvent {
        self.requires_human = true;
        self
    }
}

/// Which box an event is about, and whose history it goes into: history is
/// kept per owner and project (DESIGN §7.2 with §6.2, red-team RT2-1), so
/// that nothing one user causes can fill, or push out, another user's.
#[derive(Debug, Clone, Default)]
pub struct About {
    /// The user whose history holds the event: the box's owner, the user
    /// whose request caused it, or root (0) for glassbox itself.
    pub owner: u32,
    pub project: String,
    pub box_id: String,
    pub box_name: String,
}

impl About {
    pub fn core() -> About {
        About {
            project: CORE_PROJECT.into(),
            ..About::default()
        }
    }

    /// What a user's client reported or caused before any box of theirs.
    pub fn client(uid: u32) -> About {
        About {
            owner: uid,
            project: CLIENTS_PROJECT.into(),
            box_id: format!("uid:{uid}"),
            box_name: String::new(),
        }
    }
}

/// Writes an event to the service log (collected by journald under systemd).
pub(crate) fn service_log(event: &Event) {
    let line = format!(
        "{} {}/{}: {}",
        event.kind.name(),
        event.project,
        event.box_name,
        printable(&event.reason)
    );
    log(&line);
}

/// A line in the service log. If the log itself cannot be written there is no
/// further place to report that; the store still holds the event.
pub(crate) fn log(line: &str) {
    static BROKEN: AtomicU64 = AtomicU64::new(0);
    if writeln!(std::io::stderr(), "{line}").is_err() {
        BROKEN.fetch_add(1, Ordering::Relaxed);
    }
}

/// How often one unchanged failure of glassbox is stored again.
const REPEAT_EVERY_MS: u64 = 60 * 1000;

/// Failures that keep happening, for example a store fault met by every
/// reconciliation. Repeats are counted into the next event.
#[derive(Default)]
pub(crate) struct Repeats(HashMap<(String, String), (u64, u64)>);

impl Repeats {
    /// `Some(repeats held back since the last event)` when an event is due.
    fn due(&mut self, box_id: &str, reason: &str, now: u64) -> Option<u64> {
        // Bounded; forgetting only means an extra event.
        if self.0.len() >= 256 {
            self.0.clear();
        }
        match self.0.get_mut(&(box_id.to_string(), reason.to_string())) {
            Some((last, held)) if now.saturating_sub(*last) < REPEAT_EVERY_MS => {
                *held += 1;
                None
            }
            Some((last, held)) => {
                *last = now;
                Some(std::mem::take(held))
            }
            None => {
                self.0
                    .insert((box_id.to_string(), reason.to_string()), (now, 0));
                Some(0)
            }
        }
    }
}

#[derive(Clone)]
pub struct Bus {
    pub(crate) jobs: SyncSender<Job>,
    pub hub: Arc<Hub>,
    pub(crate) ids: Arc<Ids>,
    /// Recent failures of glassbox itself.
    pub(crate) failures: Arc<Mutex<VecDeque<Event>>>,
    pub(crate) repeats: Arc<Mutex<Repeats>>,
    /// What each user may have recorded one by one.
    pub(crate) limits: Arc<Limits>,
}

/// How long, and how many, failures of glassbox are shown to users.
const FAILURE_SHOWN_MS: u64 = 15 * 60 * 1000;
const FAILURES_SHOWN: usize = 5;

impl Bus {
    /// Builds the full event of DESIGN §7.1.
    pub(crate) fn compose(&self, about: &About, new: NewEvent, source: &str, time: u64) -> Event {
        Event {
            id: self.ids.next(),
            time,
            project: about.project.clone(),
            box_name: about.box_name.clone(),
            kind: new.kind,
            reason: new.reason,
            class: new.class,
            suggested_fix: new.suggested_fix,
            requires_human: new.requires_human,
            source_component: source.to_string(),
        }
    }

    pub fn emit_from(&self, about: &About, new: NewEvent, source: &str) {
        let event = self.compose(about, new, source, now_ms());
        service_log(&event);
        if event.kind == Kind::CoreError && event.project == CORE_PROJECT {
            let mut failures = lock(&self.failures);
            failures.push_back(event.clone());
            if failures.len() > FAILURES_SHOWN {
                failures.pop_front();
            }
        }
        self.hub.event(&about.box_id, &event);
        let job = Job::Event {
            owner: about.owner,
            box_id: about.box_id.clone(),
            event,
            dedupe: None,
            ack: None,
        };
        if self.jobs.send(job).is_err() {
            log("core.error: the store writer has stopped; the event above is only in this log");
        }
    }

    pub fn emit(&self, about: &About, new: NewEvent) {
        self.emit_from(about, new, "core");
    }

    /// Whether a record caused by user `uid` may be stored one by one now
    /// (root: always). The first one over the budget is said once a minute
    /// in the user's own history; the rest are counted and reported
    /// together (FAIL-4).
    pub(crate) fn within_budget(&self, uid: u32, what: &str) -> bool {
        if lock(&self.limits.budget).allow(uid, std::time::Instant::now()) {
            return true;
        }
        let counted = format!("{what} beyond {RECORDS_PER_MINUTE} a minute, counted only");
        if lock(&self.limits.refusals).note(uid, &counted) {
            self.emit(
                &About::client(uid),
                NewEvent::new(
                    Kind::CoreWarning,
                    format!(
                        "User {uid} caused more than {RECORDS_PER_MINUTE} {what} in a minute; \
                         further ones are counted, not recorded one by one."
                    ),
                    "Find out which program does this",
                ),
            );
        }
        false
    }

    /// An event that a request of user `uid` caused by failing or being
    /// refused, held to that user's budget (RT2-1): whichever part of
    /// glassbox records it, a user's refused requests cannot flood any
    /// history.
    pub(crate) fn emit_limited(&self, uid: u32, about: &About, new: NewEvent, source: &str) {
        if self.within_budget(uid, "failed or refused requests") {
            self.emit_from(about, new, source);
        }
    }

    /// Recent failures of glassbox, as warnings for whoever asks (FAIL-1).
    pub fn recent_failures(&self) -> Vec<Warning> {
        let since = now_ms().saturating_sub(FAILURE_SHOWN_MS);
        lock(&self.failures)
            .iter()
            .filter(|e| e.time >= since)
            .map(|e| Warning {
                reason: e.reason.clone(),
                suggested_fix: e.suggested_fix.clone(),
                since_ms: e.time,
            })
            .collect()
    }

    /// An unexpected failure of glassbox itself.
    pub fn internal_error(&self, about: &About, what: &str, error: impl std::fmt::Display) {
        let mut reason = format!("glassbox could not {what}: {error}");
        let Some(held) = lock(&self.repeats).due(&about.box_id, &reason, now_ms()) else {
            return;
        };
        if held > 0 {
            reason = format!("{reason} (it happened {held} more times since last reported)");
        }
        self.emit(
            about,
            NewEvent::new(
                Kind::CoreError,
                reason,
                "Check the glassbox service log and free disk space",
            )
            .human(),
        );
    }

    /// Waits until the writer has dealt with everything sent so far, stored
    /// or not. False only when the writer is gone.
    pub fn sync(&self) -> bool {
        let (done, wait) = sync_channel(1);
        self.jobs.send(Job::Flush(done)).is_ok() && wait.recv().is_ok()
    }

    /// Waits until everything sent so far has been written. False when some of
    /// it could not be stored.
    pub fn flush(&self) -> bool {
        let (done, wait) = sync_channel(1);
        self.jobs.send(Job::Flush(done)).is_ok() && wait.recv().unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewers_that_left_are_forgotten_even_without_output() {
        // Code review 7: `logs -f` of an ended box, repeated, grew the core.
        let hub = Hub::default();
        for _ in 0..1000 {
            drop(hub.follow("ended"));
        }
        let kept = hub.follow("ended");
        assert!(
            lock(&hub.followers).len() <= 2,
            "{}",
            lock(&hub.followers).len()
        );
        drop(kept);
    }

    #[test]
    fn a_removed_box_cuts_off_its_viewers() {
        // Viewers of a removed box get nothing more under its id.
        let hub = Hub::default();
        let viewer = hub.follow("b");
        hub.forget("b");
        let line = LogLine {
            run: "r".into(),
            seq: 1,
            time: 0,
            stream: paddock_api::Stream::Stdout,
            text: "output after removal".into(),
        };
        hub.lines("b", &[line]);
        assert!(matches!(
            viewer.feed.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn a_repeating_failure_is_counted_not_repeated() {
        let mut repeats = Repeats::default();
        assert_eq!(repeats.due("a", "store fault", 1000), Some(0));
        assert_eq!(repeats.due("a", "store fault", 2000), None);
        assert_eq!(repeats.due("a", "store fault", 3000), None);
        assert_eq!(repeats.due("b", "store fault", 3000), Some(0));
        assert_eq!(repeats.due("a", "other fault", 3000), Some(0));
        let later = 1000 + REPEAT_EVERY_MS;
        assert_eq!(repeats.due("a", "store fault", later), Some(2));
    }

    #[test]
    fn ids_always_increase() {
        let ids = Ids::default();
        let mut last = 0;
        for _ in 0..5000 {
            let id = ids.next();
            assert!(id > last);
            last = id;
        }
    }

    #[test]
    fn a_slow_viewer_is_told_what_it_missed() {
        let hub = Hub::default();
        let following = hub.follow("b");
        let line = LogLine {
            run: "r".into(),
            seq: 1,
            time: 0,
            stream: paddock_api::Stream::Stdout,
            text: "x".into(),
        };
        for _ in 0..FOLLOW_QUEUE + 3 {
            hub.lines("b", std::slice::from_ref(&line));
        }
        hub.lines("other", std::slice::from_ref(&line));
        assert_eq!(following.skipped.load(Ordering::SeqCst), 3);
        assert_eq!(following.feed.try_iter().count(), FOLLOW_QUEUE);
    }
}
