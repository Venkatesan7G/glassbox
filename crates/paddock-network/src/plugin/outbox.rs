//! Events on their way to the core (phase 2 design §1.3): at most one batch a
//! second or 100 events at once, kept until acknowledged, with a share for each
//! owner so that one owner's flood loses only that owner's events (H7), and
//! what does not fit counted and said (FAIL-4).

use std::collections::{BTreeMap, VecDeque};

use paddock_api::plugin::PluginEvent;
use paddock_api::Class;

/// Events of one owner sent per second.
pub const PER_OWNER_PER_SECOND: u32 = 50;
/// Events of all owners sent per second.
pub const TOTAL_PER_SECOND: u32 = 400;
/// Largest batch.
pub const BATCH: usize = 100;
/// Events of one owner that may wait.
const PER_OWNER_WAITING: usize = 500;
/// Events sent and not acknowledged that are kept.
const MAX_UNACKED: usize = 2000;
/// A batch smaller than [`BATCH`] is sent at most this often.
const PAUSE_MS: u64 = 1000;

/// Whose event it is. `None`: nobody's, for glassbox's own history.
pub type Owner = Option<u32>;

#[derive(Default)]
struct Queue {
    waiting: VecDeque<PluginEvent>,
    lost: u64,
    /// A project of this owner, so that the loss is told to them.
    net_id: Option<u32>,
    sent_now: u32,
}

#[derive(Default)]
pub struct Outbox {
    queues: BTreeMap<Owner, Queue>,
    unacked: BTreeMap<u64, Vec<(Owner, PluginEvent)>>,
    next_seq: u64,
    second: u64,
    sent_now: u32,
    last_sent: Option<u64>,
    /// The owner served last, so that all take turns.
    turn: Option<Owner>,
}

impl Outbox {
    pub fn push(&mut self, owner: Owner, event: PluginEvent) {
        let queue = self.queues.entry(owner).or_default();
        if event.net_id.is_some() {
            queue.net_id = event.net_id;
        }
        if queue.waiting.len() >= PER_OWNER_WAITING {
            queue.waiting.pop_front();
            queue.lost += 1;
        }
        queue.waiting.push_back(event);
    }

    fn waiting(&self) -> usize {
        self.queues.values().map(|q| q.waiting.len()).sum()
    }

    /// The next batch to send, if one is due.
    pub fn batch(&mut self, now_ms: u64) -> Option<(u64, Vec<PluginEvent>)> {
        if now_ms.saturating_sub(self.second) >= 1000 {
            self.second = now_ms;
            self.sent_now = 0;
            for q in self.queues.values_mut() {
                q.sent_now = 0;
            }
        }
        let due = self
            .last_sent
            .is_none_or(|t| now_ms.saturating_sub(t) >= PAUSE_MS);
        if !due && self.waiting() < BATCH {
            return None;
        }
        // owners after the one served last come first
        let mut order: Vec<Owner> = self.queues.keys().copied().collect();
        if let Some(turn) = self.turn {
            let after = order.iter().position(|o| *o > turn).unwrap_or(0);
            order.rotate_left(after);
        }
        let mut batch: Vec<(Owner, PluginEvent)> = Vec::new();
        let mut moved = true;
        while moved && batch.len() < BATCH && self.sent_now < TOTAL_PER_SECOND {
            moved = false;
            for owner in &order {
                if batch.len() >= BATCH || self.sent_now >= TOTAL_PER_SECOND {
                    break;
                }
                let Some(q) = self.queues.get_mut(owner) else {
                    continue;
                };
                if q.sent_now >= PER_OWNER_PER_SECOND {
                    continue;
                }
                let event = if q.lost > 0 {
                    let lost = std::mem::take(&mut q.lost);
                    lost_event(now_ms, q.net_id, lost)
                } else {
                    match q.waiting.pop_front() {
                        Some(e) => e,
                        None => continue,
                    }
                };
                q.sent_now += 1;
                self.sent_now += 1;
                self.turn = Some(*owner);
                batch.push((*owner, event));
                moved = true;
            }
        }
        if batch.is_empty() {
            return None;
        }
        self.next_seq += 1;
        self.last_sent = Some(now_ms);
        let events = batch.iter().map(|(_, e)| e.clone()).collect();
        self.unacked.insert(self.next_seq, batch);
        self.bound_unacked();
        Some((self.next_seq, events))
    }

    /// Drops the oldest unacknowledged batches beyond the bound, counting
    /// their events as lost to their owners.
    fn bound_unacked(&mut self) {
        while self.unacked.values().map(Vec::len).sum::<usize>() > MAX_UNACKED {
            let Some((_, oldest)) = self.unacked.pop_first() else {
                break;
            };
            for (owner, _) in oldest {
                self.queues.entry(owner).or_default().lost += 1;
            }
        }
    }

    pub fn ack(&mut self, seq: u64) {
        self.unacked.remove(&seq);
    }

    /// The connection is gone: what was not acknowledged is sent again.
    pub fn disconnected(&mut self) {
        let unacked = std::mem::take(&mut self.unacked);
        for (_, batch) in unacked.into_iter().rev() {
            for (owner, event) in batch.into_iter().rev() {
                let queue = self.queues.entry(owner).or_default();
                if queue.waiting.len() >= PER_OWNER_WAITING {
                    queue.lost += 1;
                } else {
                    queue.waiting.push_front(event);
                }
            }
        }
        self.last_sent = None;
    }
}

fn lost_event(time: u64, net_id: Option<u32>, count: u64) -> PluginEvent {
    PluginEvent {
        time,
        kind: "logs.lost".into(),
        net_id,
        net_box: None,
        reason: format!(
            "{count} network events were lost because more arrived than glassbox takes."
        ),
        class: Class::None,
        suggested_fix: "Fix the first reported problem; the others usually follow from it.".into(),
        requires_human: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(net_id: u32, text: &str) -> PluginEvent {
        PluginEvent {
            time: 0,
            kind: "denied.network".into(),
            net_id: Some(net_id),
            net_box: None,
            reason: text.into(),
            class: Class::None,
            suggested_fix: String::new(),
            requires_human: false,
        }
    }

    #[test]
    fn a_flood_of_one_owner_loses_only_that_owners_events() {
        // H7, T29, FAIL-4.
        let mut o = Outbox::default();
        for i in 0..2000 {
            o.push(Some(1), event(1, &format!("f{i}")));
        }
        for i in 0..10 {
            o.push(Some(2), event(2, &format!("q{i}")));
        }
        let (_, batch) = o.batch(5000).unwrap();
        assert_eq!(batch.len(), 60, "50 of the flooder, all 10 of the other");
        assert_eq!(batch.iter().filter(|e| e.net_id == Some(2)).count(), 10);
        let lost: Vec<_> = batch.iter().filter(|e| e.kind == "logs.lost").collect();
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].net_id, Some(1));
        assert!(lost[0].reason.starts_with("1500 "), "{}", lost[0].reason);
        // the flooder's budget for this second is used up
        assert!(o.batch(5500).is_none());
    }

    #[test]
    fn one_batch_a_second_or_a_full_one_and_never_over_the_budget() {
        let mut o = Outbox::default();
        o.push(Some(1), event(1, "a"));
        assert!(o.batch(10_000).is_some());
        o.push(Some(1), event(1, "b"));
        assert!(o.batch(10_100).is_none(), "wait");
        assert!(o.batch(11_000).is_some());
        for owner in 0..20 {
            for _ in 0..60 {
                o.push(Some(owner), event(owner, "x"));
            }
        }
        let mut sent = 0;
        while let Some((_, batch)) = o.batch(12_000) {
            assert!(batch.len() <= BATCH);
            sent += batch.len();
        }
        assert_eq!(sent as u32, TOTAL_PER_SECOND);
    }

    #[test]
    fn unacknowledged_events_are_sent_again_in_order() {
        let mut o = Outbox::default();
        o.push(Some(1), event(1, "a"));
        let (first, _) = o.batch(1000).unwrap();
        o.push(Some(1), event(1, "b"));
        let (_, _) = o.batch(2000).unwrap();
        o.push(Some(1), event(1, "c"));
        o.disconnected();
        let (_, again) = o.batch(3500).unwrap();
        let reasons: Vec<_> = again.iter().map(|e| e.reason.as_str()).collect();
        assert_eq!(reasons, ["a", "b", "c"]);
        o.ack(first);
        o.disconnected();
    }

    #[test]
    fn acknowledged_events_are_not_sent_again() {
        let mut o = Outbox::default();
        o.push(None, event(1, "a"));
        let (seq, _) = o.batch(1000).unwrap();
        o.ack(seq);
        o.disconnected();
        assert!(o.batch(5000).is_none());
    }
}
