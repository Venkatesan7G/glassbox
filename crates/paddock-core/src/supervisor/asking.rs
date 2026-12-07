//! The supervisor's part of asking a person about lines of a project file
//! (phase 2 design §4.4, §4.7, §4.8; NET-5, SEC-7, TRN-3): the context of a
//! request, deciding and storing at `run`/`apply`, `approve`, and the events
//! that say what opened, closed or waits.

use paddock_api::{AccessLine, Answer};
use paddock_spec::project::{canonical_line, ProjectFile};

use super::*;
use crate::access::{self, Context, Decision};
use crate::netstate;
use crate::store::{ApprovalRow, NetLineRow};

/// How often a decision is made again when what it read changed meanwhile.
const DECIDE_TRIES: usize = 8;

/// The command a person runs to approve a line (USE-3).
/// `for_agent`: the owner is an agent user, whose lines root approves (§4.8).
fn approve_command(
    owner: u32,
    for_agent: bool,
    project: &str,
    box_name: &str,
    line: &str,
) -> String {
    let user = if for_agent {
        format!(" --user {owner}")
    } else {
        String::new()
    };
    format!("glassbox approve {box_name} {line} --project {project}{user}")
}

/// Whether a decision adds an approval to the record (TRN-3), and whether
/// it stands for later runs. Trust and an approved agent open a line again
/// at every run without anyone approving anything new: recorded only when
/// the line opens that way, not again while it stays open (audit item 4).
/// A person's answer is always recorded.
fn to_record(d: &Decision, current: &[NetLineRow]) -> Option<bool> {
    let standing = d.record?;
    let again = matches!(
        d.how.as_str(),
        access::TRUSTED_APP | access::APPROVED_AGENT | access::REGISTRY_AGENT
    ) && current.iter().any(|l| {
        l.box_name == d.line.box_name
            && l.line == d.line.text
            && l.open
            && l.how == d.how
            && l.by_uid == d.by_uid
    });
    (!again).then_some(standing)
}

/// Lines by (box, line), their key in the store: looked up, not searched
/// per line (red-team 2026-12-06: re-applying a project of many lines took
/// quadratic time).
fn by_line(rows: &[NetLineRow]) -> std::collections::HashMap<(&str, &str), &NetLineRow> {
    rows.iter()
        .map(|l| ((l.box_name.as_str(), l.line.as_str()), l))
        .collect()
}

/// The time of an approval, as people read it.
fn when(at_ms: u64) -> String {
    util::timestamp(at_ms)
}

/// The project folder a request's file came from, as pinned (§4.7, I4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub owner: u32,
    /// Birth time (ns), where the file system keeps one (audit item 1).
    pub btime: Option<i64>,
    /// Users other than its owner may write into it (red-team F4).
    pub shared: bool,
    pub is_dir: bool,
}

impl Folder {
    pub(super) fn of(source: &storage::Source) -> Result<Folder, Problem> {
        let look = |e: io::Error| Problem::internal("look at the project folder", e);
        let (dev, ino) = source.identity().map_err(look)?;
        let (btime, mode) = source.birth_and_mode().map_err(look)?;
        Ok(Folder {
            path: source.path.display().to_string(),
            dev,
            ino,
            owner: source.owner,
            btime,
            shared: mode & 0o022 != 0,
            is_dir: source.is_dir,
        })
    }

    /// As bound to a project (audit item 1).
    pub fn id(&self) -> crate::store::FolderId {
        crate::store::FolderId {
            path: self.path.clone(),
            dev: self.dev,
            ino: self.ino,
            btime: self.btime,
            owner: self.owner,
        }
    }
}

impl Supervisor {
    /// The folder a client names, found and pinned with the caller's
    /// rights, as `run` does (§4.7): it must be a folder.
    pub(super) fn pin_folder(&self, caller: &Caller, path: &str) -> Result<Folder, Problem> {
        let cannot = |e: io::Error| {
            Problem::new(
                format!("The project folder cannot be opened: {e}"),
                "Check the path, and that your user may read it",
            )
        };
        let resolved = storage::resolve_as(caller, path).map_err(cannot)?;
        let source = storage::pin(&resolved).map_err(cannot)?;
        if !source.is_dir {
            return Err(Problem::new(
                "That is not a folder.",
                "Name the project folder that holds glassbox.yaml",
            ));
        }
        Folder::of(&source)
    }

    /// What is known about a request of `caller` for its own project
    /// (§4.4): its setting, whether the app in this folder is trusted
    /// (§4.7), whether root runs another user's folder (I4), and for an
    /// agent user whether the administrator approved it (§4.8).
    pub(super) fn context(
        &self,
        caller: &Caller,
        project: &str,
        folder: Option<&Folder>,
    ) -> Result<Context, Problem> {
        let owner_is_agent = self.agent_uids.contains(&caller.uid);
        let ask_first = self
            .state
            .ask_first(caller.uid)
            .map_err(|e| Problem::internal("read your setting", e))?;
        // O11: an agent user's apps are never trusted on their own.
        let trusted_by = match (folder, owner_is_agent) {
            (Some(f), false) => self
                .state
                .trust(caller.uid, project)
                .map_err(|e| Problem::internal("read whether the app is trusted", e))?
                .filter(|t| {
                    t.folder_path == f.path && t.folder_dev == f.dev && t.folder_ino == f.ino
                })
                .map(|t| (t.set_by_uid, t.claimed)),
            _ => None,
        };
        let agent_approved_by = if owner_is_agent {
            self.state
                .agent_approval(caller.uid)
                .map_err(|e| Problem::internal("read whether the agent is approved", e))?
                .map(|(by, _)| by)
        } else {
            None
        };
        let foreign_folder = folder
            .filter(|f| caller.uid == 0 && f.owner != 0)
            .map(|f| f.owner);
        // I4, H3: root running a user's folder is limited to that user's
        // names and ports; anyone else to their own (I7).
        let assigned_to = foreign_folder.unwrap_or(caller.uid);
        let assigned = self
            .state
            .ingress_assignments()
            .map_err(|e| Problem::internal("read the names and ports assigned", e))?
            .into_iter()
            .filter(|a| a.uid == assigned_to)
            .map(|a| a.what)
            .collect();
        Ok(Context {
            caller_uid: caller.uid,
            caller_agent: caller.role == Role::Agent,
            foreign_folder,
            ask_first,
            owner_is_agent,
            agent_approved_by,
            trusted_by,
            assigned,
            assigned_to,
        })
    }

    /// `agent approve` / `agent revoke` (§4.8): root as a person only, for a
    /// configured agent user. Logged in the agent's history and in
    /// glassbox's own (TRN-3). Revoking closes at once every line the
    /// approval opened, open connections included (O9).
    pub fn agent(&self, caller: &Caller, uid: u32, approved: bool) -> Result<String, Problem> {
        let verb = if approved { "approve" } else { "revoke" };
        if caller.uid != 0 || caller.role == Role::Agent {
            self.bus.emit_limited(
                caller.uid,
                &About::client(caller.uid),
                NewEvent::new(
                    Kind::DeniedApi,
                    format!(
                        "A request to {verb} agent user {uid} was refused: only the administrator \
                         (root), as a person, approves agents. It came from user {} in the {} \
                         role.",
                        caller.uid,
                        if caller.role == Role::Agent {
                            "agent"
                        } else {
                            "person"
                        }
                    ),
                    "Ask the administrator",
                )
                .class(Class::Sensitive)
                .human(),
                "policy",
            );
            return Err(Problem::new(
                "Only the administrator (root), as a person, approves or revokes agents.",
                "Ask the administrator",
            )
            .recorded());
        }
        if !self.agent_uids.contains(&uid) {
            return Err(Problem::new(
                format!("User {uid} is not an agent user of this glassbox."),
                "Agent users are named with --agent-uid when glassbox starts",
            ));
        }
        let now = now_ms();
        let say = |new: NewEvent| {
            self.bus.emit(&About::client(uid), new.clone());
            self.bus.emit(&About::core(), new);
        };
        if approved {
            let new = self
                .state
                .approve_agent(uid, caller.uid, now)
                .map_err(|e| Problem::internal("keep the agent's approval", e))?;
            if !new {
                return Ok(format!("Agent user {uid} is already approved."));
            }
            say(NewEvent::new(
                Kind::GrantApproved,
                format!(
                    "The agent user {uid} is approved by the administrator (user {}, a client \
                     that said it was a person): its outside access opens without asking from its \
                     next run or apply, and each line is logged.",
                    caller.uid
                ),
                format!("To end it: glassbox agent revoke {uid}"),
            )
            .class(Class::Neutral));
            return Ok(format!(
                "Agent user {uid} is approved: its outside access opens without asking from its \
                 next run or apply."
            ));
        }
        let closed = self
            .state
            .revoke_agent(uid, caller.uid, access::APPROVED_AGENT, now)
            .map_err(|e| Problem::internal("revoke the agent's approval", e))?;
        let Some(closed) = closed else {
            return Ok(format!("Agent user {uid} was not approved."));
        };
        say(NewEvent::new(
            Kind::GrantRevoked,
            format!(
                "The approval of agent user {uid} is revoked by the administrator (user {}): the \
                 {} outside lines it opened are closed now, open connections included; its next \
                 run asks the administrator again.",
                caller.uid,
                closed.len()
            ),
            "Nothing to do",
        )
        .class(Class::Neutral));
        for line in &closed {
            self.bus.emit(
                &About {
                    project: line.project.clone(),
                    ..About::client(uid)
                },
                NewEvent::new(
                    Kind::GrantRevoked,
                    format!(
                        "Box {} of project {}: the line \"{}\" is closed: the administrator \
                         revoked this agent's approval.",
                        line.box_name, line.project, line.line
                    ),
                    format!(
                        "To open it again: glassbox approve {} {} --project {} --user {uid}",
                        line.box_name, line.line, line.project
                    ),
                )
                .class(Class::Neutral),
            );
        }
        let done = format!(
            "The approval of agent user {uid} is revoked; {} lines it opened are closed.",
            closed.len()
        );
        self.close_now(!closed.is_empty(), done)
    }

    /// Lines just closed in the store are put out of force at once (O9):
    /// the module drops them and their open connections. `done` is the
    /// answer once it confirmed. With the module down they are closed in
    /// the store only, said in the answer with how to make it take effect
    /// now (red-team F9); the module gets them when it is back.
    fn close_now(&self, any: bool, done: String) -> Result<String, Problem> {
        if !any {
            return Ok(done);
        }
        let unconfirmed = |why: String| {
            Problem::new(
                format!(
                    "{done} The network module has not confirmed it ({why}): until it does, the \
                     boxes may still use them."
                ),
                format!(
                    "To make it take effect now, stop the boxes: glassbox stop <box>. {}",
                    crate::network::MODULE_FIX
                ),
            )
        };
        if !self.network.connected() {
            return Err(unconfirmed("it is not connected".into()));
        }
        let generation = self.push_desired()?;
        self.network
            .wait_status(generation, crate::network::WIRING_LIMIT)
            .map_err(unconfirmed)?;
        Ok(done)
    }

    /// A box's lines as decided at the last run or apply, with who opened
    /// each and how, for `why` (§4.4, TRN-3, T43). `needs` open as written
    /// are left out; only what was asked about is shown.
    pub(super) fn box_lines(&self, row: &BoxRow) -> Result<Vec<AccessLine>, Problem> {
        // The box's own ports (I9, N11): open as written, never asked.
        let listens: Vec<AccessLine> = self
            .declared(row.owner_uid, &row.project)?
            .and_then(|f| f.boxes.get(&row.name).map(|d| d.listens.clone()))
            .unwrap_or_default()
            .iter()
            .map(|l| AccessLine {
                box_name: row.name.clone(),
                line: l.line(),
                outside: false,
                state: paddock_api::LineState::Open,
                note: format!(
                    "the box's owner (user {}) may connect to it from this machine",
                    row.owner_uid
                ),
                once_only: false,
            })
            .collect();
        // F9: with the module away, a closed line may still be in force.
        let unconfirmed = if self.network.connected() {
            ""
        } else {
            "; not yet in force: the network module is not connected"
        };
        Ok(self
            .project_lines(row.owner_uid, &row.project)?
            .into_iter()
            .filter(|l| l.box_name == row.name && l.how != access::AS_WRITTEN)
            .map(|l| AccessLine {
                outside: l.line.starts_with("egress ") || l.line.starts_with("ingress "),
                state: if l.open {
                    paddock_api::LineState::Open
                } else {
                    paddock_api::LineState::Waits
                },
                note: match (l.open, l.how.as_str(), l.by_uid) {
                    (true, how, by) => access::opened_by(how, by, l.at_ms, when),
                    (false, access::TAKEN_BACK, Some(by)) => format!(
                        "closed: its approval was taken back by user {by} at {}{unconfirmed}",
                        when(l.at_ms)
                    ),
                    _ => format!("closed: not approved{unconfirmed}"),
                },
                once_only: false,
                box_name: l.box_name,
                line: l.line,
            })
            .chain(listens)
            .collect())
    }

    /// Approved agents, as warnings in `ps` (§4.8 "shown"): root sees all,
    /// an agent user its own.
    pub fn agent_notes(&self, caller: &Caller) -> Result<Vec<paddock_api::Warning>, Problem> {
        Ok(self
            .state
            .approved_agents()
            .map_err(|e| Problem::internal("read the approved agents", e))?
            .into_iter()
            .filter(|(uid, _, _)| caller.uid == 0 || caller.uid == *uid)
            .map(|(uid, by, at)| paddock_api::Warning {
                reason: format!(
                    "User {uid} is an approved agent (approved by user {by}): its outside access \
                     opens without asking."
                ),
                suggested_fix: format!("To end it: glassbox agent revoke {uid}"),
                since_ms: at,
            })
            .collect())
    }

    /// `trust`/`untrust` (§4.7): only a person, for their own project in a
    /// folder they can open; recorded with who, the claimed role and the
    /// folder (TRN-3). Turning it off closes at once what it opened (owner
    /// answer 6, 2026-12-06); the next run or apply asks again (O8).
    pub fn trust(
        &self,
        caller: &Caller,
        project: &str,
        folder: &str,
        trusted: bool,
    ) -> Result<String, Problem> {
        let about = About {
            project: project.into(),
            ..About::client(caller.uid)
        };
        if caller.role == Role::Agent {
            self.bus.emit_limited(
                caller.uid,
                &About::client(caller.uid),
                NewEvent::new(
                    Kind::DeniedApi,
                    format!(
                        "A client in the agent role tried to {} project {}; only a person may.",
                        if trusted { "trust" } else { "stop trusting" },
                        printable(&util::shorten(project, 64))
                    ),
                    "A person decides which apps are trusted",
                )
                .class(Class::Neutral)
                .human(),
                "policy",
            );
            return Err(Problem::new(
                "Agents cannot mark apps trusted or untrusted; only a person can.",
                "Ask a person",
            )
            .recorded());
        }
        if !util::valid_name(project) {
            return Err(Problem::new(
                "That is not a valid project name.",
                "Use lowercase letters, digits and '-'",
            ));
        }
        if !trusted {
            // Closed at once, open connections included (owner answer 6,
            // 2026-12-06; changes O8).
            let Some(closed) = self
                .state
                .remove_trust(caller.uid, project, access::TRUSTED_APP, now_ms())
                .map_err(|e| Problem::internal("forget the trust", e))?
            else {
                return Ok(format!("Project {project} was not trusted."));
            };
            let lines: Vec<String> = closed
                .iter()
                .map(|l| format!("{}: {}", l.box_name, l.line))
                .collect();
            self.bus.emit(
                &about,
                NewEvent::new(
                    Kind::GrantRevoked,
                    format!(
                        "Project {project} is no longer a trusted app (by user {}, a client that \
                         said it was a person). The {} lines it opened are closed now, open \
                         connections included{}; the next run or apply asks about them again.",
                        caller.uid,
                        closed.len(),
                        if lines.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", lines.join("; "))
                        }
                    ),
                    "Run glassbox apply in the project folder to be asked now",
                )
                .class(Class::Neutral),
            );
            let done = format!(
                "Project {project} is no longer trusted; {} lines it opened are closed, and its \
                 next run or apply asks about them.",
                closed.len()
            );
            return self.close_now(!closed.is_empty(), done);
        }
        let folder = self.pin_folder(caller, folder)?;
        if caller.uid == 0 && folder.owner != 0 {
            // Rule 4 asks root anyway; trust would say otherwise (O7).
            return Err(Problem::new(
                format!(
                    "That folder belongs to user {}; root is asked about every line of another \
                     user's folder, trusted or not.",
                    folder.owner
                ),
                "Trust apps in your own folders only",
            ));
        }
        self.state
            .set_trust(&crate::store::TrustRow {
                owner: caller.uid,
                project: project.into(),
                folder_path: folder.path.clone(),
                folder_dev: folder.dev,
                folder_ino: folder.ino,
                set_by_uid: caller.uid,
                claimed: Role::Human,
                at_ms: now_ms(),
            })
            .map_err(|e| Problem::internal("keep the trust", e))?;
        self.bus.emit(
            &about,
            NewEvent::new(
                Kind::GrantApproved,
                format!(
                    "Project {project} in folder {} is a trusted app (set by user {}, a client \
                     that said it was a person): every outside line its glassbox.yaml declares \
                     opens at run or apply without asking, and is logged. Host names and \
                     forwarded ports still need the administrator.",
                    printable(&folder.path),
                    caller.uid
                ),
                "To stop: glassbox untrust <project>",
            )
            .class(Class::Neutral),
        );
        Ok(format!(
            "Project {project} in {} is trusted: its lines open without asking from its next run \
             or apply.",
            printable(&folder.path)
        ))
    }

    /// The setting (§4.4): reported, or changed by a person for themselves.
    pub fn setting(&self, caller: &Caller, ask_first: Option<bool>) -> Result<String, Problem> {
        let shown = |ask: bool| {
            if ask {
                "ask me first (outside access and links between your own boxes are asked)"
            } else {
                "allow as written (outside access is asked once; links between your own boxes \
                 open as written)"
            }
        };
        let Some(ask) = ask_first else {
            let now = self
                .state
                .ask_first(caller.uid)
                .map_err(|e| Problem::internal("read your setting", e))?;
            return Ok(format!("Your setting: {}.", shown(now)));
        };
        if caller.role == Role::Agent {
            self.bus.emit_limited(
                caller.uid,
                &About::client(caller.uid),
                NewEvent::new(
                    Kind::DeniedApi,
                    "A client in the agent role tried to change the setting \"ask me first / \
                     allow as written\"; only a person may.",
                    "A person decides the setting",
                )
                .class(Class::Neutral)
                .human(),
                "policy",
            );
            return Err(Problem::new(
                "Agents cannot change the setting; only a person can.",
                "Ask a person",
            )
            .recorded());
        }
        self.state
            .set_ask_first(caller.uid, ask, Role::Human, now_ms())
            .map_err(|e| Problem::internal("keep your setting", e))?;
        Ok(format!(
            "Your setting is now: {}. It applies from your next run or apply.",
            shown(ask)
        ))
    }

    fn project_lines(&self, owner: u32, project: &str) -> Result<Vec<NetLineRow>, Problem> {
        self.state
            .project_net_lines(owner, project)
            .map_err(|e| Problem::internal("read what is open in the project", e))
    }

    /// Every line of a project: its file's, and the registry lines of its
    /// build boxes (§4.6), from their records; `extra` is one a run is
    /// about to make (`Access`). A box the file itself declares is the
    /// file's: a build refuses that name.
    pub(super) fn all_lines(
        &self,
        owner: u32,
        project: &str,
        file: &ProjectFile,
        extra: Option<&paddock_api::BuildBox>,
    ) -> Result<Vec<access::Line>, Problem> {
        let mut builds: Vec<(String, paddock_api::Ecosystem)> = self
            .rows()?
            .into_iter()
            .filter(|r| r.owner_uid == owner && r.project == project && r.removed_ms.is_none())
            .filter_map(|r| {
                r.spec.builds_for.as_ref()?;
                Some((r.name.clone(), r.spec.build.as_ref()?.ecosystem))
            })
            .collect();
        if let Some(b) = extra {
            if !builds.iter().any(|(n, _)| *n == b.box_name) {
                builds.push((b.box_name.clone(), b.ecosystem));
            }
        }
        builds.sort_by(|a, b| a.0.cmp(&b.0));
        let mut lines = access::lines(file);
        for (name, ecosystem) in builds {
            if !file.boxes.contains_key(&name) {
                lines.extend(access::build_lines(&name, ecosystem));
            }
        }
        Ok(lines)
    }

    /// Decides every line of `file` (and the project's build boxes) as if
    /// it were applied now (§4.4).
    fn decisions(
        &self,
        ctx: &Context,
        owner: u32,
        project: &str,
        file: &ProjectFile,
        answers: &[Answer],
        extra: Option<&paddock_api::BuildBox>,
    ) -> Result<(Vec<Decision>, Vec<NetLineRow>), Problem> {
        let standing: Vec<access::Approval> = self
            .state
            .standing_approvals(owner, project)
            .map_err(|e| Problem::internal("read the approvals of the project", e))?
            .into_iter()
            .map(|a| access::Approval {
                box_name: a.box_name,
                line: a.line,
                by_uid: a.by_uid,
                claimed: a.claimed,
                how: a.how,
                at_ms: a.at_ms,
            })
            .collect();
        let current = self.project_lines(owner, project)?;
        // How each line was last opened, also one closed since (O8, O9).
        let before: Vec<(String, String, String)> = current
            .iter()
            .filter(|l| !l.how.is_empty())
            .map(|l| (l.box_name.clone(), l.line.clone(), l.how.clone()))
            .collect();
        let lines = self.all_lines(owner, project, file, extra)?;
        let decided = access::decide(&lines, &standing, answers, &before, ctx);
        Ok((decided, current))
    }

    /// `Access`: what applying `content` now would open, ask or keep
    /// waiting, for the caller's own project. Nothing is stored.
    pub fn access(
        &self,
        caller: &Caller,
        project: &str,
        content: &str,
        folder: Option<&str>,
        same_as: Option<&str>,
        build: Option<&paddock_api::BuildBox>,
    ) -> Result<(Vec<AccessLine>, Option<paddock_api::ProjectPlace>), Problem> {
        if build.is_some_and(|b| !util::valid_name(&b.box_name)) {
            return Err(Problem::new(
                "That is not a valid box name.",
                "Use lowercase letters, digits and '-'",
            ));
        }
        if !util::valid_name(project) {
            return Err(Problem::new(
                "That is not a valid project name.",
                "Use lowercase letters, digits and '-'",
            ));
        }
        let folder = folder.map(|f| self.pin_folder(caller, f)).transpose()?;
        // Decided for the project a run or apply would use with this answer
        // (audit item 1): a new numbered one has nothing approved.
        let (project, place) = match &folder {
            Some(f) => self.project_place(caller, project, f, same_as)?,
            None => (project.to_string(), None),
        };
        // A folder without glassbox.yaml is asked "same app?" too (owner
        // answer 1; review 2026-12-06, FAIL 2): no lines to decide then.
        // A build box's registry lines are asked even then (C1).
        if content.is_empty() && folder.is_some() && build.is_none() {
            return Ok((Vec::new(), place));
        }
        let project = project.as_str();
        let file = if content.is_empty() && build.is_some() {
            ProjectFile::default()
        } else {
            self.check_file(caller.uid, project, content)?
        };
        let ctx = self.context(caller, project, folder.as_ref())?;
        let (decided, current) = self.decisions(&ctx, caller.uid, project, &file, &[], build)?;
        let current = by_line(&current);
        let lines = decided
            .iter()
            .map(|d| {
                let at = current
                    .get(&(d.line.box_name.as_str(), d.line.text.as_str()))
                    .map_or(0, |l| l.at_ms);
                d.shown(&ctx, when, at)
            })
            .collect();
        Ok((lines, place))
    }

    /// At `run` and `apply` of the caller's own project: decides every line
    /// of the applied file, keeps the decisions, the new approvals and the
    /// file itself in one step, and says what opened,
    /// closed or waits. True when what is in force changed. Answers of an
    /// agent-role caller are refused before anything is decided or kept
    /// (SEC-7; audit item 3).
    pub(super) fn decide_project(
        &self,
        caller: &Caller,
        project: &str,
        file: &ProjectFile,
        content: Option<&str>,
        answers: &[Answer],
        folder: Option<&Folder>,
    ) -> Result<(Vec<Decision>, bool), Problem> {
        if caller.role == Role::Agent && !answers.is_empty() {
            return Err(self.agent_may_not_approve(caller, project, &answers[0].line));
        }
        // Decided again when anything it read changed before it was kept
        // (red-team F2): a revoke, untrust or agent revoke in between must
        // never be undone by this earlier read.
        for _ in 0..DECIDE_TRIES {
            if let Some(done) = self.decide_once(caller, project, file, content, answers, folder)? {
                return Ok(done);
            }
        }
        Err(Problem::new(
            format!(
                "The lines of project {project} kept changing while they were being decided; \
                 nothing was changed."
            ),
            "Try again in a moment",
        ))
    }

    /// One try of [`Self::decide_project`]; `None` when what it read
    /// changed before it was kept, and nothing was kept.
    fn decide_once(
        &self,
        caller: &Caller,
        project: &str,
        file: &ProjectFile,
        content: Option<&str>,
        answers: &[Answer],
        folder: Option<&Folder>,
    ) -> Result<Option<(Vec<Decision>, bool)>, Problem> {
        let owner = caller.uid;
        let basis = self
            .state
            .epoch(owner)
            .map_err(|e| Problem::internal("read what is open in the project", e))?;
        // The project's approvals still reach this folder: a person's "yes"
        // for another folder after this run bound it moves them (binding
        // bumps the count, so this is read again then; review 2026-12-06).
        if let Some(f) = folder.filter(|f| super::folders::binds(caller, f)) {
            if self.place(owner, project, f)? != super::folders::Place::Here {
                return Err(Problem::new(
                    format!(
                        "Project {project} moved to another folder while this was being decided. \
                         Nothing was changed."
                    ),
                    "Run it again",
                ));
            }
        }
        let ctx = self.context(caller, project, folder)?;
        let (decided, current) = self.decisions(&ctx, owner, project, file, answers, None)?;
        let indexed = by_line(&current);
        let now_of = |d: &Decision| {
            indexed
                .get(&(d.line.box_name.as_str(), d.line.text.as_str()))
                .copied()
        };
        let now = now_ms();
        let rows: Vec<NetLineRow> = decided
            .iter()
            .map(|d| {
                let same = now_of(d)
                    .filter(|l| l.open == d.open && l.how == d.how && l.by_uid == d.by_uid);
                NetLineRow {
                    owner,
                    project: project.into(),
                    box_name: d.line.box_name.clone(),
                    line: d.line.text.clone(),
                    open: d.open,
                    how: d.how.clone(),
                    by_uid: d.by_uid,
                    claimed: d.claimed,
                    at_ms: same.map_or(now, |l| l.at_ms),
                }
            })
            .collect();
        // `None`: a build box decides its lines; the applied file stays.
        let hash = netstate::content_hash(content.unwrap_or(""));
        let approvals: Vec<ApprovalRow> = decided
            .iter()
            .filter_map(|d| {
                let standing = to_record(d, now_of(d).map_or(&[], std::slice::from_ref))?;
                let by_uid = d.by_uid.unwrap_or(caller.uid);
                Some(ApprovalRow {
                    box_name: d.line.box_name.clone(),
                    line: d.line.text.clone(),
                    by_uid,
                    claimed: d.claimed.unwrap_or(Role::Human),
                    by_agent_uid: self.agent_uids.contains(&by_uid),
                    how: d.how.clone(),
                    standing,
                    at_ms: now,
                    content_hash: hash.clone(),
                })
            })
            .collect();
        let kept = self
            .state
            .decide_lines(
                owner,
                project,
                content.map(|c| (c, hash.as_str(), now)),
                &rows,
                &approvals,
                basis,
            )
            .map_err(|e| Problem::internal("keep what is open in the project", e))?;
        if !kept {
            return Ok(None);
        }
        let changed = self.say_lines(caller, owner, project, &current, &rows, &decided);
        Ok(Some((decided, changed)))
    }

    /// The events of a decision (FAIL-1, TRN-3, USE-3): each outside line
    /// newly open is `grant.approved`, each closed `grant.revoked`, each
    /// waiting line one `requires_human` event with how to approve it. Held
    /// to the caller's budget. True when what is in force changed.
    fn say_lines(
        &self,
        caller: &Caller,
        owner: u32,
        project: &str,
        before: &[NetLineRow],
        after: &[NetLineRow],
        decided: &[Decision],
    ) -> bool {
        let about = About {
            project: project.into(),
            ..About::client(owner)
        };
        let say = |new: NewEvent| self.bus.emit_limited(caller.uid, &about, new, "core");
        let for_agent = self.agent_uids.contains(&owner);
        let mut changed = false;
        let earlier = by_line(before);
        let kept = by_line(after);
        for (row, d) in after.iter().zip(decided) {
            let was = earlier.get(&(row.box_name.as_str(), row.line.as_str()));
            // Undecided: `needs` open, outside access closed (FAIL-2).
            let was_open = was.map_or(!d.line.outside, |b| b.open);
            changed |= was_open != row.open;
            let line = &row.line;
            let name = &row.box_name;
            // A build box's registry line is glassbox's, not the file's (C1).
            let of = if d.line.registry {
                " (to download dependencies)"
            } else {
                " of glassbox.yaml"
            };
            match (was_open, row.open) {
                (false, true) => say(NewEvent::new(
                    Kind::GrantApproved,
                    format!(
                        "Box {name} of project {project}: the line \"{line}\"{of} is open, {}.",
                        access::opened_by(&row.how, row.by_uid, row.at_ms, when)
                    ),
                    if d.line.registry {
                        "Nothing to do; it is used only by the build box"
                    } else {
                        "Nothing to do; remove the line from glassbox.yaml and apply to close it"
                    },
                )
                .class(Class::Neutral)),
                (true, false) => say(NewEvent::new(
                    Kind::GrantRevoked,
                    format!(
                        "Box {name} of project {project}: the line \"{line}\"{of} is closed ({}). \
                         Open connections it allowed are closed too.",
                        d.note
                    ),
                    format!(
                        "To open it again: {}",
                        approve_command(owner, for_agent, project, name, line)
                    ),
                )
                .class(Class::Neutral)),
                _ => {}
            }
            // A way in no approval opens (not assigned, or no listens port;
            // I7, §4.1): said once per run in one warning, not per line, so
            // that it costs no share of the budget (RT2-1).
            if !row.open && d.note.starts_with("closed: ") {
                continue;
            }
            if !row.open {
                let command = approve_command(owner, for_agent, project, name, line);
                let fix = match (for_agent, caller.role) {
                    (true, _) => format!("The administrator must approve it: {command}"),
                    (false, Role::Agent) => format!("A person must approve it: {command}"),
                    (false, Role::Human) => command,
                };
                say(NewEvent::new(
                    Kind::DeniedNetwork,
                    format!(
                        "Box {name} of project {project}: the line \"{line}\"{of} is not approved, \
                         so it stays closed ({}).",
                        d.note
                    ),
                    fix,
                )
                .class(Class::Neutral)
                .human());
            }
        }
        for gone in before
            .iter()
            .filter(|b| !kept.contains_key(&(b.box_name.as_str(), b.line.as_str())))
        {
            changed = true;
            if gone.open && (gone.line.starts_with("egress ") || gone.line.starts_with("ingress "))
            {
                say(NewEvent::new(
                    Kind::GrantRevoked,
                    format!(
                        "Box {} of project {project}: the line \"{}\" was removed from \
                         glassbox.yaml and is closed. Open connections it allowed are closed too.",
                        gone.box_name, gone.line
                    ),
                    "Nothing to do",
                )
                .class(Class::Neutral));
            }
        }
        changed
    }

    /// An agent tried to approve outside access (SEC-7): refused, and said
    /// in the caller's history.
    pub(super) fn agent_may_not_approve(
        &self,
        caller: &Caller,
        project: &str,
        line: &str,
    ) -> Problem {
        self.bus.emit_limited(
            caller.uid,
            &About {
                project: project.into(),
                ..About::client(caller.uid)
            },
            NewEvent::new(
                Kind::DeniedApi,
                format!(
                    "A client in the agent role tried to approve \"{}\" in project {project}; \
                     only a person may.",
                    printable(&util::shorten(line, 300))
                ),
                "A person must approve outside access",
            )
            .class(Class::Neutral)
            .human(),
            "policy",
        );
        Problem::new(
            "Agents cannot approve outside access; only a person can.",
            "Ask a person to run the approve command",
        )
        .recorded()
    }

    /// `approve`: a person approves one line of an applied file (§4.4,
    /// TRN-3), kept for later runs, and it opens at once. Only the owner's
    /// person role; root only for an agent user's project (§4.8, L6).
    pub fn approve_line(
        &self,
        caller: &Caller,
        project: &str,
        box_name: &str,
        typed: &str,
        owner: Option<u32>,
    ) -> Result<String, Problem> {
        if caller.role == Role::Agent {
            return Err(self.agent_may_not_approve(caller, project, typed));
        }
        let owner = owner.unwrap_or(caller.uid);
        if owner != caller.uid {
            if caller.uid != 0 {
                return Err(Problem::new(
                    "You may approve lines of your own projects only.",
                    "Run it without --user",
                ));
            }
            if !self.agent_uids.contains(&owner) {
                return Err(Problem::new(
                    format!(
                        "Lines of user {owner}'s projects are approved by that user: only user \
                         {owner} may approve them."
                    ),
                    "Ask that user; root answers only for agent users",
                ));
            }
        }
        if !util::valid_name(project) || !util::valid_name(box_name) {
            return Err(Problem::new(
                "That is not a valid project or box name.",
                "Use lowercase letters, digits and '-'",
            ));
        }
        let line = canonical_line(typed).map_err(|reason| {
            Problem::new(
                format!("That is not a line of a project file: {reason}."),
                "Write it as in glassbox.yaml, for example: egress api.example.com",
            )
        })?;
        let no_box = || {
            Problem::new(
                format!(
                    "There is no box called {box_name} in the glassbox.yaml applied for project \
                     {project}."
                ),
                "Run glassbox apply in the project folder first",
            )
        };
        // A project without glassbox.yaml may still have a build box (C1).
        let content = self
            .state
            .declaration(owner, project)
            .map_err(|e| Problem::internal("read the project file applied earlier", e))?
            .unwrap_or_default();
        let file = if content.is_empty() {
            ProjectFile::default()
        } else {
            paddock_spec::project::parse_project(&content)
                .map_err(|e| Problem::internal("read the project file applied earlier", e))?
        };
        let lines = self.all_lines(owner, project, &file, None)?;
        if !lines.iter().any(|l| l.box_name == box_name) && !file.boxes.contains_key(box_name) {
            return Err(no_box());
        }
        let Some(found) = lines
            .into_iter()
            .find(|l| l.box_name == box_name && l.text == line)
        else {
            return Err(Problem::new(
                format!(
                    "The glassbox.yaml of project {project} does not declare \"{line}\" for box \
                     {box_name}."
                ),
                "Add the line to glassbox.yaml and run glassbox apply",
            ));
        };
        // A way in opens only once assigned and reachable (I7, §4.1): an
        // approval now would say "open" for what stays closed.
        if let Some(why) = &found.blocked {
            return Err(Problem::new(
                format!("The way in \"{line}\" of box {box_name} cannot open: {why}."),
                "Add the port the box serves under listens in glassbox.yaml, then apply",
            ));
        }
        if let Some(key) = &found.assignment {
            let assigned = self
                .state
                .ingress_assignments()
                .map_err(|e| Problem::internal("read the names and ports assigned", e))?
                .iter()
                .any(|a| a.what == *key && a.uid == owner);
            if !assigned {
                return Err(Problem::new(
                    format!(
                        "{key} is not assigned to user {owner} by the administrator, so the way \
                         in \"{line}\" stays closed whatever is approved. Nothing was changed."
                    ),
                    format!("Ask the administrator to run: glassbox ingress assign {key} --user {owner}"),
                ));
            }
        }
        let standing = self
            .state
            .standing_approvals(owner, project)
            .map_err(|e| Problem::internal("read the approvals of the project", e))?;
        let open = self
            .project_lines(owner, project)?
            .into_iter()
            .any(|l| l.box_name == box_name && l.line == line && l.open);
        if open
            && standing
                .iter()
                .any(|a| a.box_name == box_name && a.line == line)
        {
            return Ok(format!(
                "The line \"{line}\" of box {box_name} is already open; it was approved before."
            ));
        }
        let now = now_ms();
        let row = NetLineRow {
            owner,
            project: project.into(),
            box_name: box_name.into(),
            line: line.clone(),
            open: true,
            how: access::APPROVE_COMMAND.into(),
            by_uid: Some(caller.uid),
            claimed: Some(Role::Human),
            at_ms: now,
        };
        let approval = ApprovalRow {
            box_name: box_name.into(),
            line: line.clone(),
            by_uid: caller.uid,
            claimed: Role::Human,
            by_agent_uid: self.agent_uids.contains(&caller.uid),
            how: access::APPROVE_COMMAND.into(),
            standing: true,
            at_ms: now,
            content_hash: netstate::content_hash(&content),
        };
        self.state
            .approve_line(&row, &approval)
            .map_err(|e| Problem::internal("keep the approval", e))?;
        if found.outside || !open {
            self.bus.emit(
                &About {
                    project: project.into(),
                    ..About::client(owner)
                },
                NewEvent::new(
                    Kind::GrantApproved,
                    format!(
                        "Box {box_name} of project {project}: the line \"{line}\" of glassbox.yaml \
                         is open, {}.",
                        access::opened_by(&row.how, row.by_uid, now, when)
                    ),
                    "Nothing to do; remove the line from glassbox.yaml and apply to close it",
                )
                .class(Class::Neutral),
            );
        }
        let place = self.folder_note(owner, project)?;
        match self.in_force(owner, project) {
            Ok(true) => Ok(format!(
                "The line \"{line}\" of box {box_name} is approved and open.{place}"
            )),
            Ok(false) => Ok(format!(
                "The line \"{line}\" of box {box_name} is approved; it opens when the box \
                 starts.{place}"
            )),
            Err(reason) => Err(Problem::new(
                format!(
                    "The line \"{line}\" of box {box_name} is approved, but the network module has \
                     not put it in force: {reason}."
                ),
                crate::network::MODULE_FIX,
            )),
        }
    }

    /// A refused request about approvals (SEC-7, F7): `denied.api` in the
    /// caller's history, held to its budget.
    pub(super) fn denied(&self, caller: &Caller, reason: String, problem: Problem) -> Problem {
        self.bus.emit_limited(
            caller.uid,
            &About::client(caller.uid),
            NewEvent::new(Kind::DeniedApi, reason, problem.fix.clone())
                .class(Class::Neutral)
                .human(),
            "policy",
        );
        problem.recorded()
    }

    /// `revoke` (audit item 2; TRN-3, O9): a person takes back the approval
    /// of one line. Every standing approval of it ends (F6) and the line
    /// closes at once, open connections included. The owner's person role
    /// for their own projects; root for any user's (owner answer 4); never
    /// an agent-role client (owner answer 5).
    pub fn revoke_line(
        &self,
        caller: &Caller,
        project: &str,
        box_name: &str,
        typed: &str,
        owner: Option<u32>,
    ) -> Result<String, Problem> {
        let owner = owner.unwrap_or(caller.uid);
        let shown = printable(&util::shorten(typed, 300));
        if caller.role == Role::Agent {
            return Err(self.denied(
                caller,
                format!(
                    "A client in the agent role tried to take back \"{shown}\" in project {}; \
                     only a person may.",
                    printable(&util::shorten(project, 64))
                ),
                Problem::new(
                    "Agents cannot take back approvals; only a person can.",
                    "Ask a person to run the revoke command",
                ),
            ));
        }
        if owner != caller.uid && caller.uid != 0 {
            return Err(self.denied(
                caller,
                format!(
                    "User {} tried to take back an approval in a project of user {owner}; only \
                     that user and root may.",
                    caller.uid
                ),
                Problem::new(
                    "You may take back approvals of your own projects only.",
                    "Run it without --user",
                ),
            ));
        }
        if !util::valid_name(project) || !util::valid_name(box_name) {
            return Err(Problem::new(
                "That is not a valid project or box name.",
                "Use lowercase letters, digits and '-'",
            ));
        }
        // As `approve` reads it (F6): `egress x` and `egress x:443/tcp` are
        // one line.
        let line = canonical_line(typed).map_err(|reason| {
            Problem::new(
                format!("That is not a line of a project file: {reason}."),
                "Write it as in glassbox.yaml, for example: egress api.example.com",
            )
        })?;
        let lines = self.project_lines(owner, project)?;
        let now_open = lines
            .iter()
            .find(|l| l.box_name == box_name && l.line == line && l.open);
        let fix = match now_open.map(|l| l.how.as_str()) {
            Some(access::AS_WRITTEN) => Some((
                "it is open as written in glassbox.yaml, not by an approval",
                "Remove the line from glassbox.yaml and run glassbox apply".to_string(),
            )),
            Some(access::TRUSTED_APP) => Some((
                "it is open because the app is trusted",
                format!("Stop trusting the app: glassbox untrust {project}"),
            )),
            Some(access::APPROVED_AGENT) => Some((
                "it is open because the administrator approved this agent",
                format!("The administrator ends that: glassbox agent revoke {owner}"),
            )),
            Some(access::REGISTRY_AGENT) => Some((
                "an agent's build box may download from the standard registries without asking \
                 (phase 2 design §4.8)",
                format!("Remove the build box to end it: glassbox rm {box_name} --user {owner}"),
            )),
            _ => None,
        };
        if let Some((why, fix)) = fix {
            return Err(Problem::new(
                format!("The line \"{line}\" of box {box_name} cannot be taken back: {why}."),
                fix,
            ));
        }
        let by_person = [access::TERMINAL, access::APPROVE_COMMAND];
        let standing = self
            .state
            .standing_approvals(owner, project)
            .map_err(|e| Problem::internal("read the approvals of the project", e))?;
        let approved = standing
            .iter()
            .any(|a| a.box_name == box_name && a.line == line)
            || now_open.is_some();
        if !approved {
            // Idempotent (REL-3), but never a silent success for a typo (F6).
            let mut others: Vec<String> = standing
                .iter()
                .filter(|a| a.box_name == box_name)
                .map(|a| a.line.clone())
                .chain(
                    lines
                        .iter()
                        .filter(|l| {
                            l.box_name == box_name && l.open && by_person.contains(&l.how.as_str())
                        })
                        .map(|l| l.line.clone()),
                )
                .collect();
            others.sort();
            others.dedup();
            return Ok(if others.is_empty() {
                format!(
                    "The line \"{line}\" of box {box_name} in project {project} was not approved; \
                     the box has no approved line."
                )
            } else {
                format!(
                    "The line \"{line}\" of box {box_name} in project {project} was not approved. \
                     Approved lines of the box: {}.",
                    others.join("; ")
                )
            });
        }
        let (_, was_open) = self
            .state
            .revoke_line(
                owner,
                project,
                box_name,
                &line,
                &by_person,
                access::TAKEN_BACK,
                caller.uid,
                now_ms(),
            )
            .map_err(|e| Problem::internal("take back the approval", e))?;
        let new = NewEvent::new(
            Kind::GrantRevoked,
            format!(
                "Box {box_name} of project {project}: the approval of the line \"{line}\" was \
                 taken back by user {} (a client that said it was a person); it is closed now, \
                 open connections included, and the next run asks again.",
                caller.uid
            ),
            format!(
                "To open it again: {}",
                approve_command(
                    owner,
                    self.agent_uids.contains(&owner),
                    project,
                    box_name,
                    &line
                )
            ),
        )
        .class(Class::Neutral);
        // In the owner's history whoever took it back (F11), and in root's.
        self.bus.emit(
            &About {
                project: project.into(),
                ..About::client(owner)
            },
            new.clone(),
        );
        if owner != caller.uid {
            self.bus.emit(&About::core(), new);
        }
        let place = self.folder_note(owner, project)?;
        self.close_now(
            was_open,
            format!(
                "The approval of the line \"{line}\" of box {box_name} is taken back; the line is \
                 closed and the next run asks again.{place}"
            ),
        )
    }

    /// `Approvals` (TRN-3; for the UI): every approval recorded for a
    /// project, taken back ones included. The owner (either role) for their
    /// own projects; root for any (F7).
    pub fn approvals(
        &self,
        caller: &Caller,
        project: &str,
        owner: Option<u32>,
    ) -> Result<Vec<paddock_api::ApprovalInfo>, Problem> {
        let owner = owner.unwrap_or(caller.uid);
        if owner != caller.uid && caller.uid != 0 {
            return Err(self.denied(
                caller,
                format!(
                    "User {} tried to read the approvals of a project of user {owner}; only that \
                     user and root may.",
                    caller.uid
                ),
                Problem::new(
                    "You may read the approvals of your own projects only.",
                    "Run it without --user",
                ),
            ));
        }
        if !util::valid_name(project) {
            return Err(Problem::new(
                "That is not a valid project name.",
                "Use lowercase letters, digits and '-'",
            ));
        }
        let lines = self.project_lines(owner, project)?;
        Ok(self
            .state
            .approvals(owner, project)
            .map_err(|e| Problem::internal("read the approvals of the project", e))?
            .into_iter()
            .map(|(a, revoked_by, revoked_ms)| paddock_api::ApprovalInfo {
                open_now: lines
                    .iter()
                    .any(|l| l.box_name == a.box_name && l.line == a.line && l.open),
                box_name: a.box_name,
                line: a.line,
                by_uid: a.by_uid,
                claimed: a.claimed,
                how: a.how,
                at_ms: a.at_ms,
                standing: a.standing,
                revoked_by,
                revoked_ms,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(how: &str, record: Option<bool>) -> Decision {
        Decision {
            line: access::Line {
                box_name: "web".into(),
                text: "egress a.example.com:443/tcp".into(),
                outside: true,
                assignment: None,
                blocked: None,
                registry: false,
            },
            open: true,
            how: how.into(),
            by_uid: Some(1000),
            claimed: Some(Role::Human),
            record,
            note: String::new(),
        }
    }

    fn row(how: &str, open: bool, by_uid: u32) -> NetLineRow {
        NetLineRow {
            owner: 1000,
            project: "shop".into(),
            box_name: "web".into(),
            line: "egress a.example.com:443/tcp".into(),
            open,
            how: how.into(),
            by_uid: Some(by_uid),
            claimed: Some(Role::Human),
            at_ms: 1,
        }
    }

    #[test]
    fn trust_and_an_approved_agent_are_recorded_when_a_line_opens_not_at_every_run() {
        // Audit item 4, TRN-3: every run of a trusted app or approved agent
        // used to add one approval row per line.
        for how in [access::TRUSTED_APP, access::APPROVED_AGENT] {
            let d = decision(how, Some(false));
            assert_eq!(to_record(&d, &[]), Some(false), "{how}: first opened");
            assert_eq!(
                to_record(&d, &[row(how, false, 1000)]),
                Some(false),
                "{how}: opened again after it was closed"
            );
            assert_eq!(
                to_record(&d, &[row(how, true, 1001)]),
                Some(false),
                "{how}: opened by someone else now"
            );
            assert_eq!(
                to_record(&d, &[row(access::TERMINAL, true, 1000)]),
                Some(false),
                "{how}: open another way before"
            );
            assert_eq!(
                to_record(&d, &[row(how, true, 1000)]),
                None,
                "{how}: already open the same way"
            );
        }
        // A person's answer is an act of its own: always recorded (O10).
        for standing in [true, false] {
            let d = decision(access::TERMINAL, Some(standing));
            assert_eq!(
                to_record(&d, &[row(access::TERMINAL, true, 1000)]),
                Some(standing)
            );
        }
        assert_eq!(to_record(&decision(access::AS_WRITTEN, None), &[]), None);
    }
}
