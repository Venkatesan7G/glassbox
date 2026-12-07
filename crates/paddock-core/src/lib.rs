//! The privileged core (DESIGN §4.1): supervisor, policy engine, event bus
//! and SQLite store.
//!
//! The supervisor is split in two. The core daemon keeps desired state and is
//! the only writer of the store. Each box has a small monitor process (the
//! "shim") that owns the box's output pipes and its init, so that boxes
//! survive a core restart (REL-1).

pub mod access;
pub mod build;
pub mod copy;
pub mod daemon;
pub mod events;
mod limits;
pub mod logbuf;
pub mod netstate;
pub mod network;
pub mod policy;
pub mod refusals;
pub mod shim;
pub mod shimproto;
pub mod storage;
pub mod store;
pub mod supervisor;
pub mod wiring;
pub mod writer;

/// Locks a mutex even if a thread panicked while holding it; the panic is
/// reported by the panic hook, the first poisoned lock once more (A5, FAIL-3).
pub(crate) use paddock_api::util::{lock, unpoison};

/// A failure with a plain-language explanation and fix (USE-3).
#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    pub message: String,
    pub fix: String,
    /// An event for this failure exists already.
    pub recorded: bool,
}

impl Problem {
    pub fn new(message: impl Into<String>, fix: impl Into<String>) -> Problem {
        Problem {
            message: message.into(),
            fix: fix.into(),
            recorded: false,
        }
    }

    pub fn recorded(mut self) -> Problem {
        self.recorded = true;
        self
    }

    /// An unexpected failure inside glassbox.
    pub fn internal(what: &str, error: impl std::fmt::Display) -> Problem {
        Problem::new(
            format!("glassbox could not {what}: {error}"),
            "Check the glassbox service log and free disk space, then try again",
        )
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
