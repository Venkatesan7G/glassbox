//! Limits on what one user other than root can have recorded (code review 5
//! and 10, red-team RT2-1): failure reports, failed requests and refusals are
//! recorded one by one up to a budget, then counted and reported together.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const MAX_REFUSAL_KEYS: usize = 256;

/// Refusals waiting to be reported: the first of each user and reason is an
/// event at once, repeats are counted (FAIL-4) and reported together, so
/// that refused connections cannot flood the history.
#[derive(Debug, Default)]
pub(crate) struct Refusals {
    /// (user, reason) -> repeats not yet reported.
    pending: BTreeMap<(u32, String), u64>,
}

impl Refusals {
    /// Whether this refusal is to be reported now.
    pub(crate) fn note(&mut self, uid: u32, reason: &str) -> bool {
        let mut key = (uid, reason.to_string());
        if self.pending.len() >= MAX_REFUSAL_KEYS && !self.pending.contains_key(&key) {
            // Beyond the limit everything is counted together.
            key = (u32::MAX, "further refusals".to_string());
            *self.pending.entry(key).or_default() += 1;
            return false;
        }
        match self.pending.get_mut(&key) {
            Some(n) => {
                *n += 1;
                false
            }
            None => {
                self.pending.insert(key, 0);
                true
            }
        }
    }

    /// Counted repeats; the next refusal of each starts a new report.
    pub(crate) fn take(&mut self) -> Vec<(u32, String, u64)> {
        std::mem::take(&mut self.pending)
            .into_iter()
            .filter(|(_, n)| *n > 0)
            .map(|((uid, reason), n)| (uid, reason, n))
            .collect()
    }
}

/// What one user (other than root) may have recorded one by one per minute:
/// failure reports and failed requests. Beyond it they are counted and
/// reported together (code review 5).
pub const RECORDS_PER_MINUTE: u32 = 20;
const MINUTE: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
pub(crate) struct Budget {
    /// user -> (start of the current minute, records in it)
    per_user: BTreeMap<u32, (Instant, u32)>,
}

impl Budget {
    pub(crate) fn allow(&mut self, uid: u32, now: Instant) -> bool {
        if uid == 0 {
            return true;
        }
        if self.per_user.len() >= 4096 {
            self.per_user
                .retain(|_, (start, _)| now.duration_since(*start) < MINUTE);
        }
        let entry = self.per_user.entry(uid).or_insert((now, 0));
        if now.duration_since(entry.0) >= MINUTE {
            *entry = (now, 0);
        }
        if entry.1 < RECORDS_PER_MINUTE {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}

/// The budgets and counted refusals of all users, shared by everything
/// that records what a user's request caused.
#[derive(Debug, Default)]
pub(crate) struct Limits {
    pub(crate) budget: Mutex<Budget>,
    pub(crate) refusals: Mutex<Refusals>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_user_has_a_budget_of_records_root_has_none() {
        let mut budget = Budget::default();
        let now = Instant::now();
        for _ in 0..RECORDS_PER_MINUTE {
            assert!(budget.allow(7, now));
        }
        assert!(!budget.allow(7, now));
        assert!(budget.allow(8, now), "another user has its own");
        assert!(budget.allow(7, now + MINUTE), "a new minute");
        for _ in 0..1000 {
            assert!(budget.allow(0, now));
        }
    }

    #[test]
    fn refusals_are_reported_once_then_counted() {
        let mut refusals = Refusals::default();
        assert!(refusals.note(7, "busy"));
        assert!(!refusals.note(7, "busy"));
        assert!(!refusals.note(7, "busy"));
        assert!(refusals.note(8, "busy"));
        assert_eq!(refusals.take(), vec![(7, "busy".to_string(), 2)]);
        assert!(refusals.note(7, "busy"), "a new interval reports again");
        // Bounded: beyond the limit refusals are counted together, not lost.
        let mut refusals = Refusals::default();
        for uid in 0..MAX_REFUSAL_KEYS as u32 {
            refusals.note(uid, "busy");
        }
        assert!(!refusals.note(99_999, "busy"));
        assert!(!refusals.note(99_998, "busy"));
        assert_eq!(
            refusals.take(),
            vec![(u32::MAX, "further refusals".to_string(), 2)]
        );
    }
}
