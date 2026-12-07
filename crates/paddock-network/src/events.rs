//! Events as typed values (FAIL-1, TRN-1). The shape is that of DESIGN §7.1
//! without `id`, which the core assigns. The wire names of [`Kind`] and
//! [`Class`] are those of the core's API.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use paddock_api::util::lock;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    #[serde(rename = "denied.network")]
    DeniedNetwork,
    #[serde(rename = "dns.blocked")]
    DnsBlocked,
    #[serde(rename = "dns.nxdomain")]
    DnsNxdomain,
    #[serde(rename = "core.warning")]
    Warning,
    #[serde(rename = "core.error")]
    Error,
    #[serde(rename = "logs.lost")]
    Lost,
    #[serde(rename = "network.cut")]
    NetworkCut,
    #[serde(rename = "network.restored")]
    NetworkRestored,
}

impl Kind {
    pub const ALL: [Kind; 8] = [
        Kind::DeniedNetwork,
        Kind::DnsBlocked,
        Kind::DnsNxdomain,
        Kind::Warning,
        Kind::Error,
        Kind::Lost,
        Kind::NetworkCut,
        Kind::NetworkRestored,
    ];
}

/// Grant class: the API's own type. The module uses `none`, `neutral` and
/// `sensitive`.
pub use paddock_api::Class;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetEvent {
    /// Milliseconds since the Unix epoch.
    pub time: u64,
    /// Empty for events about the module itself.
    pub project: String,
    #[serde(rename = "box")]
    pub box_name: String,
    pub kind: Kind,
    /// Plain language (USE-3).
    pub reason: String,
    pub class: Class,
    pub suggested_fix: String,
    pub requires_human: bool,
    pub source_component: String,
    /// The core's numbers (I1, I8): the core places the event by these, never
    /// by `project` and `box_name`, which are display text.
    #[serde(default)]
    pub net_id: Option<u32>,
    #[serde(default)]
    pub net_box: Option<u32>,
}

impl NetEvent {
    pub fn new(kind: Kind, reason: impl Into<String>, fix: impl Into<String>) -> NetEvent {
        NetEvent {
            time: now_ms(),
            project: String::new(),
            box_name: String::new(),
            kind,
            reason: reason.into(),
            class: Class::None,
            suggested_fix: fix.into(),
            requires_human: false,
            source_component: crate::COMPONENT.to_string(),
            net_id: None,
            net_box: None,
        }
    }

    pub fn about(mut self, project: &str, box_name: &str) -> NetEvent {
        self.project = project.to_string();
        self.box_name = box_name.to_string();
        self
    }

    /// The network project, and the box of it if the event is about one.
    pub fn numbered(mut self, net_id: Option<u32>, net_box: Option<u32>) -> NetEvent {
        self.net_id = net_id;
        self.net_box = net_box;
        self
    }

    pub fn class(mut self, class: Class) -> NetEvent {
        self.class = class;
        self
    }
}

pub fn now_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 0,
    }
}

/// Events waiting to be fetched. Bounded; what does not fit is counted and
/// reported, never silently dropped (FAIL-4). Emitting never blocks on a
/// reader (FST-2).
pub struct EventSink {
    inner: Mutex<Queue>,
    capacity: usize,
    /// Also write each event to standard error (the service log).
    echo: bool,
}

#[derive(Default)]
struct Queue {
    events: VecDeque<NetEvent>,
    lost: u64,
}

impl EventSink {
    pub fn new(capacity: usize, echo: bool) -> EventSink {
        EventSink {
            inner: Mutex::new(Queue::default()),
            capacity: capacity.max(1),
            echo,
        }
    }

    pub fn emit(&self, event: NetEvent) {
        if self.echo {
            match serde_json::to_string(&event) {
                Ok(line) => eprintln!("event {line}"),
                Err(e) => eprintln!("event could not be written as text: {e}: {event:?}"),
            }
        }
        // A panic elsewhere while holding the lock leaves a usable queue.
        let mut q = lock(&self.inner);
        if q.events.len() >= self.capacity {
            q.events.pop_front();
            q.lost += 1;
        }
        q.events.push_back(event);
    }

    /// Takes the waiting events. If any were lost, the last event says how many.
    pub fn drain(&self) -> Vec<NetEvent> {
        let mut q = lock(&self.inner);
        let mut out: Vec<NetEvent> = q.events.drain(..).collect();
        if q.lost > 0 {
            out.push(NetEvent::new(
                Kind::Lost,
                format!(
                    "{} network events were lost because nothing collected them in time.",
                    q.lost
                ),
                "Check that the glassbox service is running and reading network events.",
            ));
            q.lost = 0;
        }
        out
    }
}

/// Makes the first poisoned lock of this process an event of `sink` (A5,
/// FAIL-3). `who` names the process in plain words.
pub fn report_poisoned_locks(sink: Arc<EventSink>, who: &'static str) {
    let events = sink.clone();
    let set = paddock_api::util::on_poisoned_lock(move || {
        let events = events.clone();
        let event = NetEvent::new(
            Kind::Error,
            format!(
                "A part of {who} failed while it was changing shared data; the data is used as \
                 it was left."
            ),
            "Restart the network module and read its log.",
        );
        // the poisoned lock is held here and may be the sink's own
        if let Err(e) = std::thread::Builder::new().spawn(move || events.emit(event)) {
            eprintln!("glassbox: a broken lock in {who} could not be reported as an event: {e}");
        }
    });
    if !set {
        sink.emit(NetEvent::new(
            Kind::Error,
            format!("Broken locks of {who} are not watched: a reporter was set already."),
            "Report this: it is a fault in glassbox.",
        ));
    }
}

/// How many different subjects one box may report per window before further
/// ones are only counted.
const SUBJECTS_PER_WINDOW: usize = 20;
/// Largest number of boxes tracked.
const MAX_SOURCES: usize = 4096;

/// Stops a box from flooding the event history: the first report of a subject
/// is let through, repeats within the window are counted.
pub struct Throttle {
    window_ms: u64,
    sources: HashMap<String, Window>,
}

#[derive(Default)]
struct Window {
    started: u64,
    /// Repeats per subject already reported in this window.
    subjects: HashMap<String, u64>,
    /// Reports of further subjects that were only counted.
    overflow: u64,
}

/// What was held back in a finished window.
#[derive(Debug, PartialEq)]
pub struct Suppressed {
    pub source: String,
    pub repeats: u64,
    pub others: u64,
}

impl Throttle {
    pub fn new(window_ms: u64) -> Throttle {
        Throttle {
            window_ms,
            sources: HashMap::new(),
        }
    }

    /// True if this report should become an event now.
    pub fn allow(&mut self, source: &str, subject: &str, now: u64) -> bool {
        if !self.sources.contains_key(source) && self.sources.len() >= MAX_SOURCES {
            return false;
        }
        let w = self.sources.entry(source.to_string()).or_default();
        if w.subjects.is_empty() && w.overflow == 0 {
            w.started = now;
        }
        if let Some(n) = w.subjects.get_mut(subject) {
            *n += 1;
            false
        } else if w.subjects.len() < SUBJECTS_PER_WINDOW {
            w.subjects.insert(subject.to_string(), 0);
            true
        } else {
            w.overflow += 1;
            false
        }
    }

    /// Ends the windows that are over and says what they held back (FAIL-4).
    pub fn expire(&mut self, now: u64) -> Vec<Suppressed> {
        let mut out = Vec::new();
        let window = self.window_ms;
        self.sources.retain(|source, w| {
            if now.saturating_sub(w.started) < window {
                return true;
            }
            let repeats: u64 = w.subjects.values().sum();
            if repeats > 0 || w.overflow > 0 {
                out.push(Suppressed {
                    source: source.clone(),
                    repeats,
                    others: w.overflow,
                });
            }
            false
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_queue_counts_what_it_loses() {
        let sink = EventSink::new(2, false);
        for i in 0..5 {
            sink.emit(NetEvent::new(Kind::Warning, format!("e{i}"), ""));
        }
        let events = sink.drain();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].reason, "e3");
        assert_eq!(events[2].kind, Kind::Lost);
        assert!(events[2].reason.starts_with("3 network events"));
        assert!(sink.drain().is_empty());
    }

    #[test]
    fn wire_names_are_those_of_the_core() {
        let names: Vec<String> = Kind::ALL
            .iter()
            .map(|k| serde_json::to_string(k).unwrap())
            .collect();
        assert_eq!(
            names.join(" "),
            "\"denied.network\" \"dns.blocked\" \"dns.nxdomain\" \"core.warning\" \"core.error\" \"logs.lost\" \"network.cut\" \"network.restored\""
        );
        let v = serde_json::to_value(NetEvent::new(Kind::DnsBlocked, "r", "f")).unwrap();
        for key in [
            "time",
            "project",
            "box",
            "kind",
            "reason",
            "class",
            "suggested_fix",
            "requires_human",
            "source_component",
        ] {
            assert!(v.get(key).is_some(), "{key}");
        }
    }

    #[test]
    fn throttle_limits_repeats_and_many_names() {
        let mut t = Throttle::new(1000);
        assert!(t.allow("a", "x", 0));
        assert!(!t.allow("a", "x", 1));
        assert!(t.allow("b", "x", 1));
        let allowed = (0..100)
            .filter(|i| t.allow("a", &format!("n{i}"), 2))
            .count();
        assert_eq!(allowed, SUBJECTS_PER_WINDOW - 1);
        assert!(t.expire(500).is_empty());
        let mut held = t.expire(5000);
        held.sort_by(|a, b| a.source.cmp(&b.source));
        assert_eq!(
            held,
            [Suppressed {
                source: "a".into(),
                repeats: 1,
                others: 81
            }]
        );
        assert!(t.allow("a", "x", 6000));
    }
}
