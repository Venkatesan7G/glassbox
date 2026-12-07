//! Asking a person about lines of a project file (phase 2 design §4.4, §4.7,
//! §4.8; NET-5, SEC-7, TRN-3). Pure: the supervisor gathers what is known
//! (approvals, the setting, trust, the agent's approval) and stores what this
//! decides.

use std::collections::{BTreeSet, HashMap};

use paddock_api::{AccessLine, Answer, LineState, Role};
use paddock_spec::project::ProjectFile;

pub const AS_WRITTEN: &str = "as written";
pub const TERMINAL: &str = "terminal question";
pub const APPROVE_COMMAND: &str = "approve command";
pub const TRUSTED_APP: &str = "trusted app";
pub const APPROVED_AGENT: &str = "approved agent";
/// A closed line whose approval a person took back (audit item 2).
pub const TAKEN_BACK: &str = "taken back";
/// A registry line of an agent user's build box (§4.8, owner's agent
/// freedom): open without asking, recorded.
pub const REGISTRY_AGENT: &str = "registry, agent freedom";

/// One line of a file: `needs` between own boxes, or outside access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub box_name: String,
    /// [`paddock_spec::project::Egress::line`] or `Need::line`.
    pub text: String,
    pub outside: bool,
    /// An ingress line: what the administrator must have assigned to the
    /// owner for it to open (I7), whatever is approved.
    pub assignment: Option<String>,
    /// Why it cannot be put in force as written, whatever is approved.
    pub blocked: Option<String>,
    /// A registry line of a build box (§4.6), made by the core, never
    /// written in a file: the only line an agent user's freedom opens
    /// (§4.8). The same host written as an app box's egress is an ordinary
    /// line (T54).
    pub registry: bool,
}

/// The registry lines of a build box (§4.6): its kind's standard hosts,
/// TCP 443.
pub fn build_lines(box_name: &str, ecosystem: paddock_api::Ecosystem) -> Vec<Line> {
    ecosystem
        .registries()
        .iter()
        .map(|host| Line {
            box_name: box_name.to_string(),
            text: registry_line(host),
            outside: true,
            assignment: None,
            blocked: None,
            registry: true,
        })
        .collect()
}

/// `egress <host>:443/tcp`, as a file's egress line is written.
pub fn registry_line(host: &str) -> String {
    paddock_spec::project::Egress {
        domain: host.to_string(),
        port: 443,
        protocol: paddock_spec::project::Protocol::Tcp,
    }
    .line()
}

/// Every `needs`, `egress` and `ingress` line of a file. `listens` lines
/// open nothing outside the machine and are never asked (N11).
pub fn lines(file: &ProjectFile) -> Vec<Line> {
    let mut out = Vec::new();
    for (name, decl) in &file.boxes {
        for n in &decl.needs {
            out.push(Line {
                box_name: name.clone(),
                text: n.line(),
                outside: false,
                assignment: None,
                blocked: None,
                registry: false,
            });
        }
        for e in &decl.egress {
            out.push(Line {
                box_name: name.clone(),
                text: e.line(),
                outside: true,
                assignment: None,
                blocked: None,
                registry: false,
            });
        }
        // §4.1: a host name goes to the box's first TCP `listens` port.
        let proxied = decl
            .listens
            .iter()
            .any(|l| l.proto == paddock_spec::Proto::Tcp);
        for i in &decl.ingress {
            let http = matches!(i, paddock_spec::project::Ingress::Http { .. });
            out.push(Line {
                box_name: name.clone(),
                text: i.line(),
                outside: true,
                assignment: Some(i.key()),
                blocked: (http && !proxied).then(|| {
                    "the box lists no TCP port under listens for the proxy to reach".to_string()
                }),
                registry: false,
            });
        }
    }
    out
}

/// A standing approval of a line (TRN-3).
#[derive(Debug, Clone, PartialEq)]
pub struct Approval {
    pub box_name: String,
    pub line: String,
    pub by_uid: u32,
    pub claimed: Role,
    pub how: String,
    pub at_ms: u64,
}

/// What is known about the request and its project.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Context {
    /// Who sends the request (from the peer credentials).
    pub caller_uid: u32,
    /// The caller is in the agent role (claimed, or a configured agent uid).
    pub caller_agent: bool,
    /// Root runs a folder of this other user (I4, rule 4): every outside
    /// line is asked, every time; nothing is kept.
    pub foreign_folder: Option<u32>,
    /// The owner's setting is "ask me first": `needs` are asked too.
    pub ask_first: bool,
    /// The project's owner is a configured agent uid (§4.8): root answers.
    pub owner_is_agent: bool,
    /// The administrator who approved that agent, while approved.
    pub agent_approved_by: Option<u32>,
    /// Who marked this app (project in this folder) trusted, while it is.
    pub trusted_by: Option<(u32, Role)>,
    /// Host names and ports the administrator assigned to the user whose
    /// assignments count here (I7): the owner's, or for root running
    /// another user's folder that user's (I4).
    pub assigned: BTreeSet<String>,
    /// That user.
    pub assigned_to: u32,
}

/// What is decided about one line.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub line: Line,
    pub open: bool,
    /// How it was opened, or empty.
    pub how: String,
    pub by_uid: Option<u32>,
    pub claimed: Option<Role>,
    /// A new approval to record (TRN-3): `Some(true)` kept for later runs,
    /// `Some(false)` for this run only.
    pub record: Option<bool>,
    /// Why it waits, or is asked.
    pub note: String,
}

impl Decision {
    fn open(line: &Line, how: &str, by: Option<(u32, Role)>, record: Option<bool>) -> Decision {
        Decision {
            line: line.clone(),
            open: true,
            how: how.into(),
            by_uid: by.map(|b| b.0),
            claimed: by.map(|b| b.1),
            record,
            note: String::new(),
        }
    }

    fn closed(line: &Line, note: String) -> Decision {
        Decision {
            line: line.clone(),
            open: false,
            how: String::new(),
            by_uid: None,
            claimed: None,
            record: None,
            note,
        }
    }

    /// As the caller sees it: open, asked of it, or waiting for another.
    pub fn shown(&self, ctx: &Context, when: impl Fn(u64) -> String, at_ms: u64) -> AccessLine {
        // Closed until the administrator assigns it, or it can reach the
        // box (I7, §4.1): nobody's answer now opens it.
        let not_ours = self.line.blocked.is_some()
            || self
                .line
                .assignment
                .as_ref()
                .is_some_and(|k| !ctx.assigned.contains(k));
        let state = match (self.open, ctx.caller_agent || not_ours) {
            (true, _) => LineState::Open,
            (false, false) => LineState::Ask,
            (false, true) => LineState::Waits,
        };
        AccessLine {
            box_name: self.line.box_name.clone(),
            line: self.line.text.clone(),
            outside: self.line.outside,
            state,
            note: if self.open {
                opened_by(&self.how, self.by_uid, at_ms, when)
            } else {
                self.note.clone()
            },
            once_only: ctx.foreign_folder.is_some(),
        }
    }
}

/// "approved by user 1000 (a client that said it was a person) with the
/// approve command at ...": all glassbox can know (§4.4, §4.5, T43).
pub fn opened_by(how: &str, by: Option<u32>, at_ms: u64, when: impl Fn(u64) -> String) -> String {
    match (how, by) {
        (AS_WRITTEN, _) | (_, None) => "open as written".into(),
        (TRUSTED_APP, Some(uid)) => format!(
            "open because you trust this app (trusted by user {uid}, a client that said it was \
             a person)"
        ),
        (APPROVED_AGENT, Some(uid)) => {
            format!("open because the administrator (user {uid}) approved this agent")
        }
        (REGISTRY_AGENT, _) => {
            "open: an agent may download dependencies from the standard registries in its build \
             box without asking (agent freedom)"
                .into()
        }
        (how, Some(uid)) => format!(
            "approved by user {uid} (a client that said it was a person) with the {how} at {}",
            when(at_ms)
        ),
    }
}

/// Decides every line (§4.4 rules 1-4, §4.7, §4.8). `before`: how each line
/// was last opened (also one closed since), to say why it is asked again
/// (O8, O9).
pub fn decide(
    lines: &[Line],
    standing: &[Approval],
    answers: &[Answer],
    before: &[(String, String, String)],
    ctx: &Context,
) -> Vec<Decision> {
    // Looked up by (box, line), not searched per line: a project of many
    // lines was decided in quadratic time (red-team 2026-12-06, re-apply).
    let mut latest: HashMap<(&str, &str), &Approval> = HashMap::new();
    for a in standing {
        let e = latest
            .entry((a.box_name.as_str(), a.line.as_str()))
            .or_insert(a);
        // The newest; of equal times the last, as `max_by_key` chose.
        if a.at_ms >= e.at_ms {
            *e = a;
        }
    }
    let mut answered: HashMap<(&str, &str), &Answer> = HashMap::new();
    for a in answers {
        answered
            .entry((a.box_name.as_str(), a.line.as_str()))
            .or_insert(a);
    }
    let mut was: HashMap<(&str, &str), &str> = HashMap::new();
    for (b, l, how) in before {
        was.entry((b.as_str(), l.as_str())).or_insert(how.as_str());
    }
    lines
        .iter()
        .map(|line| {
            let key = (line.box_name.as_str(), line.text.as_str());
            let mut d = decide_one(
                line,
                latest.get(&key).copied(),
                answered.get(&key).copied(),
                was.get(&key).copied(),
                ctx,
            );
            // Shown as what it is for (§4.6), never as a line of the file.
            if line.registry && !d.open {
                d.note = format!("downloads the app's dependencies; {}", d.note);
            }
            d
        })
        .collect()
}

fn decide_one(
    line: &Line,
    approved: Option<&Approval>,
    answer: Option<&Answer>,
    was: Option<&str>,
    ctx: &Context,
) -> Decision {
    // Ways in: only what the administrator assigned (I7, OD-B), and only
    // what can be put in force; trust, approvals and approved agents do not
    // change that (§4.7, §4.8). Closed, and said (FAIL-2, USE-3).
    if let Some(why) = &line.blocked {
        return Decision::closed(line, format!("closed: {why}"));
    }
    if let Some(key) = line
        .assignment
        .as_ref()
        .filter(|k| !ctx.assigned.contains(*k))
    {
        return Decision::closed(
            line,
            format!(
                "closed: {key} is not assigned to user {} by the administrator (glassbox ingress \
                 assign {key} --user {})",
                ctx.assigned_to, ctx.assigned_to
            ),
        );
    }
    // `needs` between own boxes are asked only under "ask me first", never
    // for a trusted app or an agent's own projects (§4.7, §4.8).
    let asked = line.outside || (ctx.ask_first && ctx.trusted_by.is_none() && !ctx.owner_is_agent);
    if !asked {
        return Decision::open(line, AS_WRITTEN, None, None);
    }
    // Only a caller in the person's role answers; its claim is all there is.
    let caller = Some((ctx.caller_uid, Role::Human));
    if let Some(folder_owner) = ctx.foreign_folder {
        // Rule 4: whatever was approved before, never kept.
        return match answer {
            Some(_) if !ctx.caller_agent => Decision::open(line, TERMINAL, caller, Some(false)),
            _ => Decision::closed(
                line,
                format!(
                    "you run a folder of user {folder_owner}: each outside line is asked every \
                     time"
                ),
            ),
        };
    }
    if let Some(a) = approved {
        return Decision {
            line: line.clone(),
            open: true,
            how: a.how.clone(),
            by_uid: Some(a.by_uid),
            claimed: Some(a.claimed),
            record: None,
            note: String::new(),
        };
    }
    // §4.8: an agent user's build box downloads from its kind's standard
    // registries without asking; recorded, never kept as an approval. Only
    // a build box's registry line, never the same host written in a file
    // (T54).
    if line.registry && ctx.owner_is_agent {
        let by = Some((ctx.caller_uid, Role::Agent));
        return Decision::open(line, REGISTRY_AGENT, by, Some(false));
    }
    if ctx.owner_is_agent {
        if let Some(root) = ctx.agent_approved_by {
            return Decision::open(line, APPROVED_AGENT, Some((root, Role::Human)), Some(false));
        }
    }
    if ctx.caller_agent {
        let note = match (ctx.owner_is_agent, was) {
            (true, Some(APPROVED_AGENT)) => {
                "waits for the administrator, who revoked this agent's approval"
            }
            (true, _) => {
                "waits for the administrator: an agent's outside access is approved by root"
            }
            (false, _) => "waits for a person: an agent asked for it",
        };
        return Decision::closed(line, note.into());
    }
    if let Some(by) = ctx.trusted_by {
        return Decision::open(line, TRUSTED_APP, Some(by), Some(false));
    }
    if let Some(a) = answer {
        return Decision::open(line, TERMINAL, caller, Some(a.always));
    }
    let note = match was {
        Some(TRUSTED_APP) => "asked again: you no longer trust this app",
        Some(APPROVED_AGENT) => "asked again: the administrator revoked this agent's approval",
        Some(TAKEN_BACK) => "asked again: its approval was taken back",
        Some(AS_WRITTEN) | None => "new since you last approved",
        Some(_) => "asked again: it was approved for one run only",
    };
    Decision::closed(line, note.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use paddock_spec::project::parse_project;

    fn file() -> Vec<Line> {
        lines(
            &parse_project(
                "boxes:\n  web:\n    needs: [db]\n    egress: [a.example.com, b.example.com:25]\n  \
                 db: {}\n",
            )
            .unwrap(),
        )
    }

    fn approval(line: &str, how: &str, at_ms: u64) -> Approval {
        Approval {
            box_name: "web".into(),
            line: line.into(),
            by_uid: 1000,
            claimed: Role::Human,
            how: how.into(),
            at_ms,
        }
    }

    fn answer(line: &str, always: bool) -> Answer {
        Answer {
            box_name: "web".into(),
            line: line.into(),
            always,
        }
    }

    const A: &str = "egress a.example.com:443/tcp";
    const B: &str = "egress b.example.com:25/tcp";

    fn by_line(d: &[Decision], line: &str) -> Decision {
        d.iter().find(|x| x.line.text == line).unwrap().clone()
    }

    #[test]
    fn ingress_opens_only_when_assigned_and_reachable_whatever_trust_says() {
        // I7, OD-B, T17, T49: an unassigned way in is closed even for a
        // trusted app, an approved agent or with a standing approval; a host
        // name needs a TCP listens port (§4.1).
        let l = lines(
            &parse_project(
                "boxes:\n  web:\n    listens: [5000]\n    ingress: [a.example.com, { port: 2222, \
                 to: 22 }]\n  bare:\n    ingress: [b.example.com]\n",
            )
            .unwrap(),
        );
        let texts: Vec<(&str, Option<&str>, bool)> = l
            .iter()
            .map(|x| {
                (
                    x.text.as_str(),
                    x.assignment.as_deref(),
                    x.blocked.is_some(),
                )
            })
            .collect();
        assert_eq!(
            texts,
            [
                ("ingress b.example.com", Some("b.example.com"), true),
                ("ingress a.example.com", Some("a.example.com"), false),
                ("ingress 2222:22/tcp", Some("2222/tcp"), false)
            ]
        );
        let standing: Vec<Approval> = l
            .iter()
            .map(|x| Approval {
                box_name: x.box_name.clone(),
                ..approval(&x.text, APPROVE_COMMAND, 1)
            })
            .collect();
        let mut ctx = Context {
            trusted_by: Some((65534, Role::Human)),
            assigned_to: 65534,
            ..Context::default()
        };
        let d = decide(&l, &standing, &[], &[], &ctx);
        assert!(d.iter().all(|x| !x.open), "nothing is assigned");
        assert!(by_line(&d, "ingress a.example.com")
            .note
            .contains("glassbox ingress assign a.example.com --user 65534"));
        ctx.assigned = ["a.example.com", "b.example.com"].map(String::from).into();
        let d = decide(&l, &standing, &[], &[], &ctx);
        assert!(by_line(&d, "ingress a.example.com").open);
        assert!(
            !by_line(&d, "ingress 2222:22/tcp").open,
            "the port is not assigned"
        );
        let bare = by_line(&d, "ingress b.example.com");
        assert!(!bare.open && bare.note.contains("listens"), "{}", bare.note);
        // Assigned but never approved: asked like any outside line (§4.4).
        let d = decide(
            &l,
            &[],
            &[],
            &[],
            &Context {
                trusted_by: None,
                ..ctx
            },
        );
        assert!(!by_line(&d, "ingress a.example.com").open);
    }

    #[test]
    fn the_lines_of_a_file_are_its_needs_and_egress() {
        let l = file();
        let texts: Vec<(&str, bool)> = l.iter().map(|x| (x.text.as_str(), x.outside)).collect();
        assert_eq!(texts, [("needs db", false), (A, true), (B, true)]);
    }

    #[test]
    fn outside_lines_open_only_once_a_person_approved_them() {
        // §4.4 rules 1 and 2: first use and new lines are asked; needs are not.
        let ctx = Context::default();
        let d = decide(&file(), &[], &[], &[], &ctx);
        assert!(by_line(&d, "needs db").open, "needs as written");
        assert!(!by_line(&d, A).open && !by_line(&d, B).open);
        assert_eq!(by_line(&d, A).note, "new since you last approved");
        assert_eq!(
            by_line(&d, A).shown(&ctx, |_| String::new(), 0).state,
            LineState::Ask
        );
        // A standing approval re-opens it; the newest one names who.
        let standing = [approval(A, APPROVE_COMMAND, 1), approval(A, TERMINAL, 2)];
        let d = decide(&file(), &standing, &[], &[], &ctx);
        let a = by_line(&d, A);
        assert!(a.open && a.record.is_none());
        assert_eq!((a.how.as_str(), a.by_uid), (TERMINAL, Some(1000)));
        assert!(!by_line(&d, B).open, "a new line is asked (rule 2)");
        // Answers: always kept, or for this run only (O10).
        let d = decide(
            &file(),
            &[],
            &[answer(A, true), answer(B, false)],
            &[],
            &ctx,
        );
        assert_eq!(by_line(&d, A).record, Some(true));
        assert_eq!(by_line(&d, B).record, Some(false));
        let before = [("web".to_string(), B.to_string(), TERMINAL.to_string())];
        let d = decide(&file(), &[], &[], &before, &ctx);
        assert!(by_line(&d, B).note.contains("one run only"));
        // Taken back (audit item 2): asked again, saying why.
        let before = [("web".to_string(), A.to_string(), TAKEN_BACK.to_string())];
        let d = decide(&file(), &[], &[], &before, &ctx);
        assert!(!by_line(&d, A).open);
        assert_eq!(
            by_line(&d, A).note,
            "asked again: its approval was taken back"
        );
    }

    #[test]
    fn an_agent_role_caller_never_opens_a_new_line() {
        // Rule 3, SEC-7: even with answers, even for a trusted app.
        let ctx = Context {
            caller_agent: true,
            trusted_by: Some((1000, Role::Human)),
            ..Context::default()
        };
        let d = decide(&file(), &[], &[answer(A, true)], &[], &ctx);
        assert!(!by_line(&d, A).open);
        assert!(by_line(&d, A).note.contains("waits for a person"));
        assert_eq!(
            by_line(&d, A).shown(&ctx, |_| String::new(), 0).state,
            LineState::Waits
        );
        // What a person approved before stays open (H4 is about new lines).
        let d = decide(&file(), &[approval(A, TERMINAL, 1)], &[], &[], &ctx);
        assert!(by_line(&d, A).open);
        assert!(by_line(&d, "needs db").open);
    }

    #[test]
    fn a_trusted_app_opens_its_lines_and_says_so() {
        // §4.7: logged with who trusted it; not kept as an approval (O8).
        let ctx = Context {
            trusted_by: Some((1000, Role::Human)),
            ask_first: true,
            ..Context::default()
        };
        let d = decide(&file(), &[], &[], &[], &ctx);
        let a = by_line(&d, A);
        assert!(a.open && a.how == TRUSTED_APP && a.record == Some(false));
        assert!(
            by_line(&d, "needs db").open,
            "ask me first does not ask a trusted app"
        );
        assert!(a
            .shown(&ctx, |_| String::new(), 0)
            .note
            .contains("you trust this app"));
        // Trust off: asked again, saying why (O8).
        let before = [("web".to_string(), A.to_string(), TRUSTED_APP.to_string())];
        let d = decide(&file(), &[], &[], &before, &Context::default());
        assert!(!by_line(&d, A).open);
        assert!(by_line(&d, A).note.contains("no longer trust"));
    }

    #[test]
    fn registries_open_without_asking_only_for_an_agent_users_build_box() {
        // §4.6, §4.8, T50, T54: a person is asked (first use); an agent
        // user's build box downloads without asking, recorded; the same
        // host written as an app box's egress is asked like any line.
        let mut l = build_lines("web-build", paddock_api::Ecosystem::Go);
        assert_eq!(
            l.iter().map(|x| x.text.as_str()).collect::<Vec<_>>(),
            [
                "egress proxy.golang.org:443/tcp",
                "egress sum.golang.org:443/tcp"
            ]
        );
        l.extend(lines(
            &parse_project("boxes:\n  web:\n    egress: [proxy.golang.org]\n").unwrap(),
        ));
        let person = decide(&l, &[], &[], &[], &Context::default());
        assert!(person.iter().all(|d| !d.open));
        assert!(person[0]
            .note
            .starts_with("downloads the app's dependencies"));
        let agent = Context {
            caller_uid: 65533,
            caller_agent: true,
            owner_is_agent: true,
            ..Context::default()
        };
        let d = decide(&l, &[], &[], &[], &agent);
        for x in &d[..2] {
            assert!(x.open && x.how == REGISTRY_AGENT && x.record == Some(false));
            assert_eq!(x.by_uid, Some(65533));
            assert!(x
                .shown(&agent, |_| String::new(), 0)
                .note
                .contains("agent freedom"));
        }
        let app = &d[2];
        assert_eq!(app.line.box_name, "web");
        assert!(!app.open, "T54: the app box never gets a registry this way");
        assert!(app.note.contains("administrator"));
        // An agent-role client of a person's own account is not an agent
        // user: its build waits for that person (§4.5).
        let claimed = Context {
            caller_agent: true,
            ..Context::default()
        };
        assert!(decide(&l, &[], &[], &[], &claimed).iter().all(|d| !d.open));
        // Root running an agent user's folder asks every time (rule 4).
        let foreign = Context {
            foreign_folder: Some(65533),
            owner_is_agent: true,
            ..Context::default()
        };
        assert!(decide(&l, &[], &[], &[], &foreign).iter().all(|d| !d.open));
    }

    #[test]
    fn ask_me_first_also_asks_needs() {
        // §4.4 setting, O1.
        let ctx = Context {
            ask_first: true,
            ..Context::default()
        };
        let d = decide(&file(), &[], &[], &[], &ctx);
        assert!(!by_line(&d, "needs db").open);
        let d = decide(&file(), &[], &[answer("needs db", true)], &[], &ctx);
        assert!(by_line(&d, "needs db").open);
    }

    #[test]
    fn root_running_another_users_folder_is_asked_every_line_every_time() {
        // Rule 4, I4, H3: standing approvals and trust do not count, nothing
        // is kept.
        let ctx = Context {
            foreign_folder: Some(65534),
            trusted_by: Some((0, Role::Human)),
            ..Context::default()
        };
        let d = decide(&file(), &[approval(A, TERMINAL, 1)], &[], &[], &ctx);
        assert!(!by_line(&d, A).open);
        assert!(by_line(&d, A).note.contains("user 65534"));
        let d = decide(&file(), &[], &[answer(A, true)], &[], &ctx);
        assert_eq!(
            by_line(&d, A).record,
            Some(false),
            "never kept, even if always"
        );
        assert!(by_line(&d, "needs db").open);
    }

    #[test]
    fn an_agent_users_lines_wait_for_root_unless_the_agent_is_approved() {
        // §4.8, O2, O9, O11: no trust, needs always as written.
        let mut ctx = Context {
            caller_agent: true,
            owner_is_agent: true,
            ask_first: true,
            ..Context::default()
        };
        let d = decide(&file(), &[], &[], &[], &ctx);
        assert!(
            by_line(&d, "needs db").open,
            "needs inside its own projects"
        );
        assert!(!by_line(&d, A).open);
        assert!(by_line(&d, A).note.contains("administrator"));
        ctx.agent_approved_by = Some(0);
        let d = decide(&file(), &[], &[], &[], &ctx);
        let a = by_line(&d, A);
        assert!(a.open && a.how == APPROVED_AGENT && a.by_uid == Some(0));
        assert_eq!(a.record, Some(false), "asked again once revoked");
        ctx.agent_approved_by = None;
        let before = [("web".to_string(), A.to_string(), APPROVED_AGENT.to_string())];
        let d = decide(&file(), &[], &[], &before, &ctx);
        assert!(!by_line(&d, A).open);
        assert!(by_line(&d, A).note.contains("revoked"), "O9: says why");
    }
}
