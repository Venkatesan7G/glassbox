//! One folder per project (audit item 1; red-team F1, F3, F4, F5, F10): a
//! project's approvals reach only the folder its name is bound to. A run or
//! apply of another folder under that name is asked "is this the same
//! app?"; without a person's "yes" it becomes a new project with a numbered
//! name and nothing imported; from an agent-role client it is refused (F12)
//! [SEC-7, NET-5, TRN-3, FAIL-2].

use paddock_api::ProjectPlace;

use super::asking::Folder;
use super::*;
use crate::store::{Binding, Bound, FolderId, Forgot, NewName, Room};

/// Where a folder stands with a project name of its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Place {
    /// The name is bound to this folder.
    Here,
    /// This folder is already the numbered project named here, which has
    /// approvals or trust of its own: not asked again.
    Renamed(String),
    /// This folder is the numbered project named here, with nothing of its
    /// own, and the name asked for is elsewhere or unbound (the boxed
    /// place): a person is asked again and may rebind it (red-team F12,
    /// second half; owner 2026-12-06, "P-N is not permanent").
    Again(String, Box<Place>),
    /// The name is bound to another folder.
    Elsewhere(Binding),
    /// The name has standing approvals from before folders were recorded.
    Unbound,
    /// Nothing that could carry over is known of the name.
    New,
}

/// What a person's "yes" names: the binding they saw (its generation, 0
/// for none; F10) and the folder shown to them (F4). The run refuses when
/// either differs.
fn confirm_token(generation: u64, f: &FolderId) -> String {
    format!(
        "{generation}:{}:{}:{}:{}:{}",
        f.dev,
        f.ino,
        f.btime.map_or_else(|| "-".into(), |b| b.to_string()),
        f.owner,
        f.path
    )
}

/// `name` is `base` with a number: `shop-2` for `shop`.
fn numbered(name: &str, base: &str) -> bool {
    name.strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|n| {
            !n.is_empty() && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit())
        })
}

/// A "yes" that does not name the binding and folder now (F4, F10).
fn stale(requested: &str) -> Problem {
    Problem::new(
        format!(
            "The answer was about another folder, or project {requested} changed since the \
             question. Nothing was started or changed."
        ),
        "Run it again to be asked again",
    )
}

/// Root running another user's folder neither binds nor rebinds: every
/// outside line is asked every time and nothing is kept (rule 4, I4).
pub(super) fn binds(caller: &Caller, folder: &Folder) -> bool {
    !(caller.uid == 0 && folder.owner != 0)
}

/// Only a person, for a folder of their own, may say "yes" (SEC-7, F4).
fn may_confirm(caller: &Caller, folder: &Folder) -> bool {
    caller.role == Role::Human && folder.owner == caller.uid
}

impl Supervisor {
    /// F12 (owner, 2026-12-06): an agent-role run or apply of a folder that
    /// is not the project it names is refused, never made a numbered project
    /// or rebound: only a person decides that. Nothing is kept, so no project
    /// slot is taken (H6) [SEC-7, FAIL-1, FAIL-2].
    fn agent_unbound(
        &self,
        caller: &Caller,
        requested: &str,
        folder: &Folder,
        was: Option<&str>,
    ) -> Problem {
        let where_ = was.map_or_else(
            || "was approved before folders were recorded".to_string(),
            |p| format!("is the app in {}", printable(p)),
        );
        let what = format!(
            "Folder {} is not project {requested}: project {requested} {where_}. Only a person \
             can say whether it is the same app or a new project.",
            printable(&folder.path)
        );
        self.bus.emit_limited(
            caller.uid,
            &About {
                project: requested.into(),
                ..About::client(caller.uid)
            },
            NewEvent::new(
                Kind::DeniedApi,
                format!("A client in the agent role was refused: {what}"),
                format!(
                    "A person runs it once: glassbox run {}",
                    printable(&folder.path)
                ),
            )
            .class(Class::Neutral)
            .human(),
            "policy",
        );
        Problem::new(
            format!("{what} Nothing was started or changed."),
            format!(
                "Ask a person to run it once (glassbox run {}); it is then a project of its own",
                printable(&folder.path)
            ),
        )
        .recorded()
    }

    /// A store failure while finding or binding a project's folder: a
    /// `core.error` (design of audit item 2, "Events"), and the run or
    /// apply is refused, never taken as "unbound" [FAIL-1, FAIL-2].
    fn store_failed(&self, owner: u32, what: &str, e: impl std::fmt::Display) -> Problem {
        let problem = Problem::internal(what, &e);
        self.bus.internal_error(&About::client(owner), what, e);
        problem.recorded()
    }

    pub(super) fn place(
        &self,
        owner: u32,
        project: &str,
        folder: &Folder,
    ) -> Result<Place, Problem> {
        let id = folder.id();
        let all = self
            .state
            .bindings(owner)
            .map_err(|e| self.store_failed(owner, "read the project folders", e))?;
        if all.iter().any(|b| b.project == project && b.folder == id) {
            return Ok(Place::Here);
        }
        let renamed = all
            .iter()
            .find(|b| b.folder == id && numbered(&b.project, project))
            .map(|b| b.project.clone());
        let other = match all.into_iter().find(|b| b.project == project) {
            Some(b) => Place::Elsewhere(b),
            None if self.carry(owner, project)?.is_empty() => Place::New,
            None => Place::Unbound,
        };
        let Some(name) = renamed else {
            return Ok(other);
        };
        let own = self
            .state
            .has_own(owner, &name)
            .map_err(|e| self.store_failed(owner, "read the approvals of the project", e))?;
        Ok(if own || other == Place::New {
            Place::Renamed(name)
        } else {
            Place::Again(name, Box::new(other))
        })
    }

    /// The standing approvals of a project, as "box: line": what a "yes"
    /// would carry over (owner decision F8: shown in the question).
    fn carry(&self, owner: u32, project: &str) -> Result<Vec<String>, Problem> {
        let mut lines: Vec<String> = self
            .state
            .standing_approvals(owner, project)
            .map_err(|e| self.store_failed(owner, "read the approvals of the project", e))?
            .into_iter()
            .map(|a| format!("{}: {}", a.box_name, a.line))
            .collect();
        lines.sort();
        lines.dedup();
        Ok(lines)
    }

    /// A new project of a user other than root who already keeps the most
    /// (RT5-1): refused with a `denied.api` event (budgeted), naming them and
    /// how a person frees one. Nothing was kept [FAIL-1, FAIL-2].
    fn full(&self, caller: &Caller, requested: &str, kept: &[String]) -> Problem {
        let what = format!(
            "You already keep {} projects ({}), the most a user may; a new project {} is not \
             kept.",
            kept.len(),
            kept.join(", "),
            printable(requested)
        );
        let fix = if caller.role == Role::Agent {
            "A person frees one that is no longer needed: glassbox forget <project>"
        } else {
            "Free one you no longer need: glassbox forget <project> (remove its boxes first \
             with glassbox rm), or use one of these with --project"
        };
        self.bus.emit_limited(
            caller.uid,
            &About::client(caller.uid),
            NewEvent::new(
                Kind::DeniedApi,
                format!("A request of user {} was refused: {what}", caller.uid),
                fix,
            )
            .class(Class::Neutral)
            .human(),
            "policy",
        );
        Problem::new(format!("{what} Nothing was started or changed."), fix).recorded()
    }

    /// Room for a new project of the caller (RT5-1): when they keep the
    /// most, the least recently used one without a box, an approval or
    /// trust is let go, said in their history. False when none can be: the
    /// new project is then refused ([`Self::full`]).
    fn make_project_room(&self, caller: &Caller, requested: &str) -> Result<bool, Problem> {
        let room = self
            .state
            .make_project_room(caller.uid)
            .map_err(|e| self.store_failed(caller.uid, "make room for a new project", e))?;
        let (project, folder) = match room {
            Room::Free => return Ok(true),
            Room::Full => return Ok(false),
            Room::Took { project, folder } => (project, folder),
        };
        let place = folder.map_or_else(String::new, |f| format!(" (the app in {})", printable(&f)));
        self.bus.emit_limited(
            caller.uid,
            &About::client(caller.uid),
            NewEvent::new(
                Kind::CoreWarning,
                format!(
                    "Project {project}{place} was let go to make room for a new project ({}): a \
                     user keeps at most {MAX_PROJECTS_PER_USER} projects, and it had no box, \
                     nothing approved and no trust. Its folder and project file are no longer \
                     kept; running it again makes it a project again.",
                    printable(requested)
                ),
                "Nothing to do. A project with a box or an approved line is never let go; free \
                 others yourself with glassbox forget <project>",
            )
            .class(Class::Neutral),
            "core",
        );
        Ok(true)
    }

    /// A numbered name for a folder that is not the project `base`; bound
    /// to it in the same step when `bind` (F3, F5). Never cut short into
    /// another name: too long is refused.
    fn numbered_name(
        &self,
        caller: &Caller,
        base: &str,
        folder: &Folder,
        bind: bool,
    ) -> Result<String, Problem> {
        let id = folder.id();
        let now = now_ms();
        let taken = |name: &str| self.files.project_dir(caller.uid, name).exists();
        let mut tries = 0;
        let why = loop {
            let name = self
                .state
                .new_name(
                    caller.uid,
                    base,
                    bind.then_some((&id, caller.uid, now)),
                    &taken,
                )
                .map_err(|e| {
                    self.store_failed(caller.uid, "choose a name for the new project", e)
                })?;
            tries += 1;
            match name {
                NewName::Name(name) => return Ok(name),
                NewName::Full(kept) if tries > 2 || !self.make_project_room(caller, base)? => {
                    return Err(self.full(caller, base, &kept))
                }
                NewName::Full(_) => {}
                NewName::TooLong => {
                    break format!("a name {base}-N would be too long for a project name")
                }
                NewName::AllUsed => {
                    break format!(
                        "every name from {base}-2 to {base}-999 is already used by a project of \
                         yours"
                    )
                }
            }
        };
        Err(Problem::new(
            format!(
                "This folder is not project {base}, and {why}. Nothing was started or changed."
            ),
            "Name the project yourself with --project <name>",
        ))
    }

    /// A "yes" from an agent-role client is refused wherever it is sent,
    /// with a `denied.api` event (SEC-7, F4).
    fn refuse_agent_yes(
        &self,
        caller: &Caller,
        requested: &str,
        folder: &Folder,
        same_as: Option<&str>,
    ) -> Result<(), Problem> {
        if same_as.is_none() || caller.role != Role::Agent {
            return Ok(());
        }
        self.bus.emit_limited(
            caller.uid,
            &About::client(caller.uid),
            NewEvent::new(
                Kind::DeniedApi,
                format!(
                    "A client in the agent role said that folder {} is project {requested}; \
                     only a person may say so.",
                    printable(&folder.path)
                ),
                "A person must answer whether a folder is the same project",
            )
            .class(Class::Sensitive)
            .human(),
            "policy",
        );
        Err(Problem::new(
            "Agents cannot say that a folder is an existing project; only a person can. \
             Nothing was started or changed.",
            "Run it without that answer: it then becomes a new project",
        )
        .recorded())
    }

    /// For `Access`: the project a run or apply of `folder` under
    /// `requested` would use with this answer, and where the folder stands.
    /// Nothing is kept.
    pub(super) fn project_place(
        &self,
        caller: &Caller,
        requested: &str,
        folder: &Folder,
        same_as: Option<&str>,
    ) -> Result<(String, Option<ProjectPlace>), Problem> {
        if !binds(caller, folder) {
            return Ok((requested.into(), None));
        }
        self.refuse_agent_yes(caller, requested, folder, same_as)?;
        let place = self.place(caller.uid, requested, folder)?;
        let shown = |state: &str, project: &str| ProjectPlace {
            state: state.into(),
            project: project.into(),
            again: false,
            bound_folder: None,
            carry: Vec::new(),
            confirm: None,
            folder_owner: folder.owner,
            shared: folder.shared,
        };
        let (place, again) = match place {
            Place::Here => return Ok((requested.into(), Some(shown("here", requested)))),
            Place::New => return Ok((requested.into(), Some(shown("new", requested)))),
            Place::Renamed(name) => return Ok((name.clone(), Some(shown("renamed", &name)))),
            Place::Again(name, other) => (*other, Some(name)),
            other => (other, None),
        };
        let generation = match &place {
            Place::Elsewhere(b) => b.generation,
            _ => 0,
        };
        if caller.role == Role::Agent {
            // An agent runs a numbered folder as it is; only a person rebinds.
            if let Some(name) = again {
                return Ok((name.clone(), Some(shown("renamed", &name))));
            }
            let was = match &place {
                Place::Elsewhere(b) => Some(b.folder.path.as_str()),
                _ => None,
            };
            return Err(self.agent_unbound(caller, requested, folder, was));
        }
        let token = confirm_token(generation, &folder.id());
        // Without a "yes", a folder asked again stays its numbered project.
        let other = match &again {
            Some(name) => name.clone(),
            None => self.numbered_name(caller, requested, folder, false)?,
        };
        let used = if same_as == Some(token.as_str()) && may_confirm(caller, folder) {
            requested.to_string()
        } else {
            other.clone()
        };
        let mut info = shown(
            if generation == 0 {
                "unbound"
            } else {
                "elsewhere"
            },
            &other,
        );
        info.again = again.is_some();
        if let Place::Elsewhere(b) = place {
            info.bound_folder = Some(b.folder.path);
        }
        info.carry = self.carry(caller.uid, requested)?;
        info.confirm = may_confirm(caller, folder).then_some(token);
        Ok((used, Some(info)))
    }

    /// At `run` and `apply`: the project `folder` is run or applied under,
    /// binding it as needed (audit item 1, F1: every run and apply, with or
    /// without a project file). `same_as`: a person's "yes". With a note
    /// when it is not `requested`.
    pub(super) fn bind_project(
        &self,
        caller: &Caller,
        requested: &str,
        folder: &Folder,
        same_as: Option<&str>,
    ) -> Result<(String, Option<String>), Problem> {
        if !binds(caller, folder) {
            return Ok((requested.into(), None));
        }
        self.refuse_agent_yes(caller, requested, folder, same_as)?;
        let id = folder.id();
        let renamed = |name: String| {
            let note =
                format!("This folder is project {name}; project {requested} is another folder.");
            Ok((name, Some(note)))
        };
        for _ in 0..3 {
            let (place, again) = match self.place(caller.uid, requested, folder)? {
                Place::Here => return Ok((requested.into(), None)),
                Place::Renamed(name) => {
                    if same_as.is_some() {
                        // Never asked about this folder: the answer was for another.
                        return Err(stale(requested));
                    }
                    return renamed(name);
                }
                Place::New => {
                    match self
                        .state
                        .bind(caller.uid, requested, &id, 0, caller.uid, now_ms())
                        .map_err(|e| {
                            self.store_failed(caller.uid, "keep the project's folder", e)
                        })? {
                        Bound::Done(_) => return Ok((requested.into(), None)),
                        Bound::Full(kept) => {
                            if !self.make_project_room(caller, requested)? {
                                return Err(self.full(caller, requested, &kept));
                            }
                            continue;
                        }
                        // Bound by another request meanwhile (F5).
                        Bound::Changed => continue,
                    }
                }
                Place::Again(name, other) => (*other, Some(name)),
                other => (other, None),
            };
            let (generation, was) = match place {
                Place::Elsewhere(b) => (b.generation, Some(b.folder.path)),
                _ => (0, None),
            };
            if caller.role == Role::Agent {
                if let Some(name) = again {
                    return renamed(name);
                }
                return Err(self.agent_unbound(caller, requested, folder, was.as_deref()));
            }
            let Some(answer) = same_as else {
                if let Some(name) = again {
                    // Asked again and not answered "yes": it stays as it is.
                    return renamed(name);
                }
                // No answer is "no" (owner, 2026-12-05): a new project.
                let name = self.numbered_name(caller, requested, folder, true)?;
                let where_ = was.as_deref().map_or_else(
                    || "was approved before folders were recorded".to_string(),
                    |p| format!("is the app in {}", printable(p)),
                );
                let note = format!(
                    "This folder ({}) is project {name}: project {requested} {where_}, and none \
                     of its approvals apply here.",
                    printable(&folder.path)
                );
                self.bus.emit_limited(
                    caller.uid,
                    &About {
                        project: name.clone(),
                        ..About::client(caller.uid)
                    },
                    NewEvent::new(
                        Kind::CoreWarning,
                        note.clone(),
                        // Only actions that work (review 2026-12-06, FAIL 1):
                        // a person's run on a terminal asks again.
                        format!(
                            "If it is the same app as project {requested}, run glassbox run {} \
                             --project {requested} on a terminal and answer yes",
                            printable(&folder.path)
                        ),
                    )
                    .class(Class::Neutral),
                    "core",
                );
                return Ok((name, Some(note)));
            };
            if !may_confirm(caller, folder) {
                return Err(Problem::new(
                    format!(
                        "Folder {} belongs to user {}: it cannot be made your project {requested}, \
                         whose approvals would then follow code that user can change. Nothing \
                         was started or changed.",
                        printable(&folder.path),
                        folder.owner
                    ),
                    "Run it without that answer (a new project), or copy it into a folder of \
                     your own",
                ));
            }
            if answer != confirm_token(generation, &id) {
                return Err(stale(requested));
            }
            let bound = match &again {
                Some(from) => self.state.rebind(
                    caller.uid,
                    requested,
                    &id,
                    generation,
                    from,
                    caller.uid,
                    now_ms(),
                ),
                None => {
                    self.state
                        .bind(caller.uid, requested, &id, generation, caller.uid, now_ms())
                }
            }
            .map_err(|e| self.store_failed(caller.uid, "keep the project's folder", e))?;
            match bound {
                Bound::Done(_) => {}
                Bound::Full(kept) => {
                    if !self.make_project_room(caller, requested)? {
                        return Err(self.full(caller, requested, &kept));
                    }
                    continue;
                }
                // Changed meanwhile: decided again, and refused above.
                Bound::Changed => continue,
            }
            let carried = self.carry(caller.uid, requested)?;
            self.bus.emit(
                &About {
                    project: requested.into(),
                    ..About::client(caller.uid)
                },
                NewEvent::new(
                    Kind::GrantApproved,
                    format!(
                        "User {} (a client that said it was a person) confirmed that folder {} is \
                         project {requested} ({}{}). Its approvals apply there{}.",
                        caller.uid,
                        printable(&folder.path),
                        was.as_deref().map_or_else(
                            || "approved before folders were recorded".into(),
                            |p| format!("it was {}", printable(p))
                        ),
                        again.as_deref().map_or_else(String::new, |n| format!(
                            "; this folder was project {n} until now"
                        )),
                        if carried.is_empty() {
                            String::new()
                        } else {
                            format!(": {}", carried.join("; "))
                        }
                    ),
                    "If it is not the same app: glassbox revoke <box> <line> for each line",
                )
                .class(Class::Sensitive),
            );
            return Ok((requested.into(), None));
        }
        Err(Problem::new(
            format!(
                "Project {requested} kept changing while it was being checked. Nothing was \
                 started or changed."
            ),
            "Try again in a moment",
        ))
    }

    /// "Project shop is the app in /a." for answers about a project's lines
    /// (red-team F11): an old habit of naming the project from another
    /// folder is then visible. Empty when it has no folder.
    pub(super) fn folder_note(&self, owner: u32, project: &str) -> Result<String, Problem> {
        Ok(self
            .state
            .bindings(owner)
            .map_err(|e| Problem::internal("read the project folders", e))?
            .into_iter()
            .find(|b| b.project == project)
            .map(|b| {
                format!(
                    " Project {project} is the app in {}.",
                    printable(&b.folder.path)
                )
            })
            .unwrap_or_default())
    }

    /// `forget` (RT5-1): a person frees one of their projects, so that it no
    /// longer counts toward the limit: its folder binding, file, decided
    /// lines and trust go, its standing approvals are taken back (kept as
    /// history, TRN-3). Its history and removed boxes stay. Refused while
    /// a box of it is not removed. Never an agent-role client (SEC-7); root
    /// for any user's with `owner`. Idempotent (REL-3).
    pub fn forget_project(
        &self,
        caller: &Caller,
        project: &str,
        owner: Option<u32>,
    ) -> Result<String, Problem> {
        let owner = owner.unwrap_or(caller.uid);
        let shown = printable(&paddock_api::util::shorten(project, 64));
        let denied = |reason: String, problem: Problem| {
            self.bus.emit_limited(
                caller.uid,
                &About::client(caller.uid),
                NewEvent::new(Kind::DeniedApi, reason, problem.fix.clone())
                    .class(Class::Neutral)
                    .human(),
                "policy",
            );
            problem.recorded()
        };
        if caller.role == Role::Agent {
            return Err(denied(
                format!(
                    "A client in the agent role tried to forget project {shown}; only a person \
                     may."
                ),
                Problem::new(
                    "Agents cannot forget projects; only a person can.",
                    "Ask a person to run glassbox forget",
                ),
            ));
        }
        if owner != caller.uid && caller.uid != 0 {
            return Err(denied(
                format!(
                    "User {} tried to forget a project of user {owner}; only that user and root \
                     may.",
                    caller.uid
                ),
                Problem::new(
                    "You may forget your own projects only.",
                    "Run it without --user",
                ),
            ));
        }
        if !paddock_api::util::valid_name(project) {
            return Err(Problem::new(
                "That is not a valid project name.",
                "Use lowercase letters, digits and '-'",
            ));
        }
        let forgot = self
            .state
            .forget(owner, project, caller.uid, now_ms())
            .map_err(|e| self.store_failed(owner, "forget the project", e))?;
        let (folder, approvals, trusted) = match forgot {
            Forgot::Nothing => {
                return Ok(format!(
                    "Nothing is kept for project {project}; there was nothing to forget."
                ))
            }
            Forgot::HasBoxes => {
                return Err(Problem::new(
                    format!("Project {project} still has boxes. Nothing was forgotten."),
                    format!(
                        "Remove them first: glassbox ps --project {project}, then glassbox rm \
                         <box> --project {project}"
                    ),
                ))
            }
            Forgot::Done {
                folder,
                approvals,
                trusted,
            } => (folder, approvals, trusted),
        };
        let mut gone = Vec::new();
        if let Some(path) = &folder {
            gone.push(format!("it is no longer the app in {}", printable(path)));
        }
        if approvals > 0 {
            gone.push(format!("{approvals} approvals were taken back"));
        }
        if trusted {
            gone.push("it is no longer trusted".into());
        }
        let said = if gone.is_empty() {
            String::new()
        } else {
            format!(" ({})", gone.join("; "))
        };
        // In the owner's `_clients` (never a new project history), and in
        // root's when root forgot another user's project.
        let new = NewEvent::new(
            Kind::GrantRevoked,
            format!(
                "Project {project} of user {owner} was forgotten by user {} (a client that said \
                 it was a person): its folder, project file and decided lines are no longer \
                 kept{said}.",
                caller.uid
            ),
            "A later run or apply makes it a new project, with nothing approved",
        )
        .class(Class::Neutral);
        self.bus.emit(&About::client(owner), new.clone());
        if owner != caller.uid {
            self.bus.emit(&About::core(), new);
        }
        Ok(format!(
            "Project {project} is forgotten{said}. A later run or apply makes it a new project, \
             with nothing approved."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(path: &str, ino: u64, btime: Option<i64>) -> FolderId {
        FolderId {
            path: path.into(),
            dev: 1,
            ino,
            btime,
            owner: 1000,
        }
    }

    #[test]
    fn a_numbered_name_is_the_base_a_dash_and_a_number() {
        assert!(numbered("shop-2", "shop"));
        assert!(numbered("shop-17", "shop"));
        for other in [
            "shop", "shop-", "shop-02", "shop-x", "shopx-2", "shop-2-3", "web-2",
        ] {
            assert!(!numbered(other, "shop"), "{other}");
        }
    }

    #[test]
    fn an_answer_names_the_binding_and_the_folder_it_was_shown() {
        // F4, F10: any field of the folder, or the binding's generation,
        // differs: another answer.
        let a = id("/a", 5, Some(9));
        let t = confirm_token(3, &a);
        assert_eq!(t, confirm_token(3, &a.clone()));
        assert_ne!(t, confirm_token(4, &a), "binding moved since");
        assert_ne!(t, confirm_token(3, &id("/a", 6, Some(9))), "recreated");
        assert_ne!(
            t,
            confirm_token(3, &id("/a", 5, Some(10))),
            "recreated, same inode"
        );
        assert_ne!(t, confirm_token(3, &id("/a", 5, None)), "no birth time now");
        assert_ne!(t, confirm_token(3, &id("/b", 5, Some(9))), "another path");
        let mut other = a.clone();
        other.owner = 1001;
        assert_ne!(t, confirm_token(3, &other), "chown");
    }
}
