//! Turns watched file and network calls into `denied.file` and
//! `denied.network` events (TRN-1), without flooding.
//!
//! Where the line is drawn:
//! * Every refusal the kernel makes because of the box is an enforcement
//!   decision: read-only parts, the Landlock rules, folders programs may not
//!   run from, moving files between folders, connections out of a box without
//!   network, and paths that are not part of the box.
//! * A path that is not part of the box is reported when it is a secret or a
//!   machine service ([`policy::hidden_class`]), or when the machine has it
//!   where any user could see it: the box hides it. A path that exists
//!   nowhere is an ordinary miss (programs probe many such paths) and no
//!   decision of glassbox; it is not reported. Looking up a name without
//!   opening it (`stat`, `access`) is not watched.
//! * Each different refusal is one event when first seen; repeats are
//!   counted into one event every few seconds. Beyond a fixed number of
//!   different ones per group, further ones are counted and summed up with
//!   examples instead of having an event each, so that ordinary misses never
//!   bury a secret: secrets have the largest allowance and need a person.
//! * Calls that could not be checked are counted and reported (FAIL-3,
//!   FAIL-4); so is a view of the box that cannot be had at all.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

use paddock_api::util::printable;
use paddock_api::{Class, Kind};
use paddock_isolation_ns::observe::{Attempt, BoxView, Finding, Refusal, What};

use crate::policy;

/// Different calls waiting to be checked. Beyond this, calls are counted as
/// not checked.
pub const MAX_PENDING: usize = 4096;
/// Check at once when this many wait, instead of at the next turn.
pub const CHECK_SOON: usize = 1024;
/// Calls found to be allowed, remembered so that they are not checked again.
const MAX_FINE: usize = 8192;
/// Different refusals remembered (for counting repeats) per box.
const MAX_KNOWN: usize = 1024;

/// Events with a description each, per group, before further different
/// refusals of the group are only summed up.
fn allowance(group: Group) -> usize {
    match group {
        Group::Secret => 64,
        Group::Missing => 10,
        _ => 32,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Group {
    Secret,
    Missing,
    ReadOnly,
    NoRun,
    Rules,
    Moved,
    Network,
}

/// An event for the box, before the core gives it an id.
#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub kind: Kind,
    pub reason: String,
    pub fix: String,
    pub class: Class,
    pub requires_human: bool,
}

struct Known {
    program: String,
    unreported: u64,
}

#[derive(Default)]
struct Summary {
    count: u64,
    examples: Vec<String>,
}

struct Waiting {
    attempt: Attempt,
    program: String,
    count: u64,
}

#[derive(Default)]
pub struct Refusals {
    pending: Vec<Waiting>,
    index: HashMap<What, usize>,
    fine: HashSet<What>,
    known: HashMap<Finding, Known>,
    described: HashMap<Group, usize>,
    more: HashMap<Group, Summary>,
    unchecked: u64,
    unchecked_total: u64,
    /// Why checking is not possible, once said.
    unavailable: Option<String>,
    notes: Vec<Note>,
}

fn program_of(pid: u32) -> String {
    match fs::read_to_string(format!("/proc/{pid}/comm")) {
        Ok(name) if !name.trim().is_empty() => printable(name.trim()),
        _ => "a program".to_string(),
    }
}

fn shown(path: &Path) -> String {
    printable(&path.to_string_lossy())
}

impl Refusals {
    /// Records a watched call that was let through.
    pub fn note(&mut self, attempt: Attempt) {
        if self.fine.contains(&attempt.what) {
            return;
        }
        if let Some(i) = self.index.get(&attempt.what) {
            self.pending[*i].count += 1;
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            self.unchecked += 1;
            return;
        }
        self.index.insert(attempt.what.clone(), self.pending.len());
        self.pending.push(Waiting {
            program: program_of(attempt.pid),
            attempt,
            count: 1,
        });
    }

    /// A watched call whose arguments could not be read.
    pub fn unreadable(&mut self, _error: &io::Error) {
        self.unchecked += 1;
    }

    pub fn waiting(&self) -> usize {
        self.pending.len()
    }

    /// The box cannot be looked at, so no call can be checked from now on.
    pub fn unavailable(&mut self, error: &io::Error) {
        if self.unavailable.is_some() {
            return;
        }
        let why = error.to_string();
        self.notes.push(Note {
            kind: Kind::CoreError,
            reason: format!(
                "From now on glassbox cannot tell which files and connections this box was \
                 refused ({why}). The protection itself is unchanged."
            ),
            fix: "Start the box again with glassbox run; if this repeats, check the glassbox \
                  service log"
                .into(),
            class: Class::None,
            requires_human: true,
        });
        self.unavailable = Some(why);
    }

    /// Checks every waiting call against the box.
    pub fn check(&mut self, view: Option<&BoxView>) {
        let waiting = std::mem::take(&mut self.pending);
        self.index.clear();
        let Some(view) = view else {
            if !waiting.is_empty() {
                self.unchecked += waiting.iter().map(|w| w.count).sum::<u64>();
            }
            return;
        };
        for w in waiting {
            match view.classify(&w.attempt) {
                Ok(Some(finding)) => self.found(finding, w.program, w.count),
                Ok(None) => {
                    if self.fine.len() >= MAX_FINE {
                        self.fine.clear();
                    }
                    self.fine.insert(w.attempt.what);
                }
                // The caller ended before its call was checked: counted.
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => self.unchecked += w.count,
                Err(e) => {
                    self.unchecked += w.count;
                    self.unavailable(&e);
                }
            }
        }
    }

    fn found(&mut self, finding: Finding, program: String, count: u64) {
        if let Some(known) = self.known.get_mut(&finding) {
            known.unreported += count;
            return;
        }
        let secret = match &finding.refusal {
            Refusal::Hidden { path, .. } => {
                policy::hidden_class(path, finding.verb == "connect to")
            }
            _ => None,
        };
        // Other system files and outbound connections are neutral (DESIGN
        // §6.2); the rest are about the box's own layout.
        let class = match &finding.refusal {
            Refusal::Hidden { .. } => secret.or(Some(Class::Neutral)),
            Refusal::Network { .. } => Some(Class::Neutral),
            _ => None,
        };
        let group = match (&finding.refusal, secret) {
            (Refusal::Hidden { .. }, Some(_)) => Group::Secret,
            // Not on this machine either: an ordinary miss.
            (
                Refusal::Hidden {
                    on_machine: false, ..
                },
                None,
            ) => return,
            (Refusal::Hidden { .. }, None) => Group::Missing,
            (Refusal::ReadOnly { .. }, _) => Group::ReadOnly,
            (Refusal::NoRun { .. }, _) => Group::NoRun,
            (Refusal::Rules { .. }, _) => Group::Rules,
            (Refusal::Moved { .. }, _) => Group::Moved,
            (Refusal::Network { .. }, _) => Group::Network,
        };
        let described = self.described.entry(group).or_default();
        if *described >= allowance(group) || self.known.len() >= MAX_KNOWN {
            let summary = self.more.entry(group).or_default();
            summary.count += count;
            if summary.examples.len() < 3 {
                summary.examples.push(target_of(&finding));
            }
            return;
        }
        *described += 1;
        self.notes
            .push(describe(&finding, &program, class.unwrap_or(Class::None)));
        self.known.insert(
            finding,
            Known {
                program,
                unreported: count.saturating_sub(1),
            },
        );
    }

    /// Repeats, summaries and unchecked calls since the last report.
    pub fn report(&mut self) {
        let mut repeats: Vec<(String, String, u64, Kind)> = Vec::new();
        for (finding, known) in &mut self.known {
            if known.unreported > 0 {
                let n = std::mem::take(&mut known.unreported);
                repeats.push((
                    format!("{} {}", finding.verb, target_of(finding)),
                    known.program.clone(),
                    n,
                    kind_of(&finding.refusal),
                ));
            }
        }
        repeats.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        for (what, program, n, kind) in repeats {
            self.notes.push(Note {
                kind,
                reason: format!(
                    "Blocked again {n} more {}: {program} tried to {what}.",
                    if n == 1 { "time" } else { "times" }
                ),
                fix: "Nothing to do if the app works.".into(),
                class: Class::None,
                requires_human: false,
            });
        }
        let mut groups: Vec<Group> = self.more.keys().copied().collect();
        groups.sort();
        for group in groups {
            let Some(summary) = self.more.remove(&group) else {
                continue;
            };
            let what = match group {
                Group::Secret => "tries to reach secrets or services of the machine",
                Group::Missing => "tries to use files that are on this machine but not in the box",
                Group::ReadOnly => "tries to change read-only files",
                Group::NoRun => "tries to run programs from where that is not allowed",
                Group::Rules => "tries to use files outside the box's file rules",
                Group::Moved => "tries to move files between folders",
                Group::Network => "tries to connect out of the box",
            };
            let secret = group == Group::Secret;
            self.notes.push(Note {
                kind: if group == Group::Network {
                    Kind::DeniedNetwork
                } else {
                    Kind::DeniedFile
                },
                reason: format!(
                    "Blocked {} more {what}, which are only counted here (for example {}).",
                    summary.count,
                    summary.examples.join(", ")
                ),
                fix: if secret {
                    "Find out why the app reaches for these; never copy secrets into the project"
                        .into()
                } else {
                    "Nothing to do if the app works.".into()
                },
                class: if secret {
                    Class::Sensitive
                } else {
                    Class::None
                },
                requires_human: secret,
            });
        }
        if self.unchecked > 0 {
            let n = std::mem::take(&mut self.unchecked);
            self.unchecked_total += n;
            self.notes.push(Note {
                kind: Kind::CoreWarning,
                reason: format!(
                    "{n} file or network actions of this box could not be checked ({} so far), \
                     so refusals among them are not shown. The protection itself is unchanged.",
                    self.unchecked_total
                ),
                fix: "Nothing to do; this happens when a box makes very many different file \
                      requests at once"
                    .into(),
                class: Class::None,
                requires_human: false,
            });
        }
    }

    /// Events ready to be sent.
    pub fn take(&mut self) -> Vec<Note> {
        std::mem::take(&mut self.notes)
    }
}

fn kind_of(refusal: &Refusal) -> Kind {
    match refusal {
        Refusal::Network { .. } => Kind::DeniedNetwork,
        _ => Kind::DeniedFile,
    }
}

fn target_of(finding: &Finding) -> String {
    match &finding.refusal {
        Refusal::Hidden { path, .. }
        | Refusal::ReadOnly { path }
        | Refusal::NoRun { path }
        | Refusal::Rules { path } => shown(path),
        Refusal::Moved { from, to } => format!("{} to {}", shown(from), shown(to)),
        Refusal::Network { address } => format!("{} port {}", address.ip(), address.port()),
    }
}

const OWN_SPACES: &str = "the project folder (/app), /tmp or /home/app";

/// The first event of a refusal: what was refused, why, and what to do.
fn describe(finding: &Finding, program: &str, class: Class) -> Note {
    let verb = finding.verb;
    let target = target_of(finding);
    let blocked = format!("Blocked: {program} in the box tried to {verb} {target}");
    let (reason, fix, requires_human) = match &finding.refusal {
        Refusal::Hidden { .. } if class == Class::IsolationBreaking => (
            format!(
                "{blocked}. That is a service of the machine that would give the box control \
                 over the machine, so boxes never see it."
            ),
            "Do not give this to the box. If you trust the app fully, it needs a grant, which \
             this version cannot give"
                .to_string(),
            true,
        ),
        Refusal::Hidden { .. } if class == Class::Sensitive => (
            format!(
                "{blocked}. That is outside the box and may hold secrets of the machine or its \
                 users, so boxes never see it."
            ),
            "Find out why the app reaches for it. Never copy secrets into the project; a grant \
             for them needs your explicit approval, which this version cannot give"
                .to_string(),
            true,
        ),
        Refusal::Hidden { .. } => (
            format!("{blocked}, which is on this machine but not part of the box."),
            "Nothing to do if the app works. If it fails without this file, it cannot be added \
             in this version: grants for it arrive later"
                .to_string(),
            false,
        ),
        Refusal::ReadOnly { .. } => (
            format!(
                "{blocked}, which is read-only in the box: the system files and the box's top \
                 folders cannot be changed."
            ),
            format!("Have the app write to {OWN_SPACES} instead"),
            false,
        ),
        Refusal::NoRun { .. } => (
            format!("{blocked}; programs cannot be run from that folder."),
            format!("Put programs in {OWN_SPACES}"),
            false,
        ),
        Refusal::Rules { .. } => (
            format!(
                "{blocked}. The box's file rules allow changes only in {OWN_SPACES}, /dev/shm, \
                 /var/crash and /var/cache/app, and reading only of system files and those \
                 places."
            ),
            format!("Have the app use {OWN_SPACES} instead"),
            false,
        ),
        Refusal::Moved { .. } => (
            format!(
                "{blocked}. On this machine's kernel a box may rename files only within one \
                 folder; most programs then copy the file instead."
            ),
            "Nothing to do if the app works. Otherwise a machine with Linux 5.19 or newer \
             allows it"
                .to_string(),
            false,
        ),
        Refusal::Network { .. } => (
            format!("{blocked}. Boxes have no network in this version."),
            "Nothing to do if the app works offline. Network access for boxes arrives in the \
             next version"
                .to_string(),
            false,
        ),
    };
    Note {
        kind: kind_of(&finding.refusal),
        reason,
        fix,
        class,
        requires_human,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn hidden(path: &str, on_machine: bool) -> Finding {
        Finding {
            refusal: Refusal::Hidden {
                path: PathBuf::from(path),
                on_machine,
            },
            verb: "read",
        }
    }

    #[test]
    fn secrets_and_hidden_machine_files_are_reported_but_ordinary_misses_are_not() {
        let mut r = Refusals::default();
        r.found(hidden("/etc/shadow", true), "cat".into(), 1);
        r.found(
            hidden("/usr/lib/python3/dist-packages/x.py", true),
            "python3".into(),
            1,
        );
        r.found(
            hidden("/usr/lib/nothing-anywhere", false),
            "python3".into(),
            1,
        );
        let notes = r.take();
        assert_eq!(notes.len(), 2, "{notes:#?}");
        assert_eq!(notes[0].kind, Kind::DeniedFile);
        assert_eq!(notes[0].class, Class::Sensitive);
        assert!(notes[0].requires_human);
        assert!(notes[0]
            .reason
            .contains("cat in the box tried to read /etc/shadow"));
        assert!(!notes[1].requires_human);
        assert!(notes.iter().all(|n| !n.fix.is_empty()));
    }

    #[test]
    fn repeats_are_counted_into_one_event() {
        let mut r = Refusals::default();
        for _ in 0..500 {
            r.found(hidden("/etc/shadow", true), "cat".into(), 1);
        }
        r.found(hidden("/etc/shadow", true), "cat".into(), 20);
        assert_eq!(r.take().len(), 1);
        r.report();
        let notes = r.take();
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].reason.contains("519 more times"),
            "{}",
            notes[0].reason
        );
        r.report();
        assert!(r.take().is_empty(), "nothing new");
    }

    #[test]
    fn a_flood_of_ordinary_misses_cannot_bury_a_secret() {
        let mut r = Refusals::default();
        for i in 0..5000 {
            r.found(hidden(&format!("/usr/share/x/{i}"), true), "p".into(), 1);
        }
        r.found(hidden("/root/.ssh/id_rsa", true), "p".into(), 1);
        let notes = r.take();
        assert_eq!(notes.len(), 10 + 1);
        assert!(notes.iter().any(|n| n.reason.contains("/root/.ssh/id_rsa")));
        r.report();
        let summary = r.take();
        assert_eq!(summary.len(), 1);
        assert!(
            summary[0].reason.contains("4990 more"),
            "{}",
            summary[0].reason
        );
        assert!(summary[0].reason.contains("/usr/share/x/10"));
    }

    #[test]
    fn calls_that_cannot_be_checked_are_counted() {
        let mut r = Refusals::default();
        r.unreadable(&io::Error::other("x"));
        r.check(None);
        r.report();
        let notes = r.take();
        assert_eq!(notes.len(), 1);
        assert!(notes[0].reason.starts_with("1 file or network"));
        r.unavailable(&io::Error::other("gone"));
        r.unavailable(&io::Error::other("gone again"));
        let notes = r.take();
        assert_eq!(notes.len(), 1, "said once");
        assert!(notes[0].requires_human && notes[0].reason.contains("gone"));
    }

    #[test]
    fn other_refusals_have_their_own_words() {
        let mut r = Refusals::default();
        let p = PathBuf::from;
        for refusal in [
            Refusal::ReadOnly { path: p("/usr/x") },
            Refusal::Rules {
                path: p("/proc/7/comm"),
            },
            Refusal::NoRun {
                path: p("/var/crash/x"),
            },
            Refusal::Moved {
                from: p("/app/a/f"),
                to: p("/app/b/f"),
            },
            Refusal::Network {
                address: "1.1.1.1:443".parse().unwrap(),
            },
        ] {
            r.found(
                Finding {
                    refusal,
                    verb: "change",
                },
                "p".into(),
                1,
            );
        }
        let notes = r.take();
        assert_eq!(notes.len(), 5);
        assert!(notes[0].reason.contains("read-only"));
        assert!(notes[1].reason.contains("file rules"));
        assert!(notes[3].reason.contains("within one folder"));
        assert_eq!(notes[4].kind, Kind::DeniedNetwork);
        assert!(notes[4].reason.contains("1.1.1.1 port 443"));
    }
}
