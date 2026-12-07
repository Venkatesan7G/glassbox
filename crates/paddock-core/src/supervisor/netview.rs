//! What the network of a project looks like to its owner (phase 2 design
//! §7, C13, NET-8; L5) and the administrator's names and ports (§3 I7,
//! OD-B; TRN-3).

use paddock_api::plugin::{FlowKind, Outcome};
use paddock_api::{
    AccessLine, ActivityEdge, BoxNetwork, IngressAssignment, LineState, ProjectNetwork,
};
use paddock_spec::project::assignment_key;

use super::netsup::{live_key, Numbers};
use super::*;
use crate::access;
use crate::netstate::{self, HELD};

/// At most this many listening ports are kept per box.
pub(super) const MAX_LISTENING: usize = 256;

impl Supervisor {
    /// The box's address in its project network, while it holds one.
    pub(super) fn box_address(&self, row: &BoxRow, numbers: &Numbers) -> Option<String> {
        let numbers = numbers.get_or_init(|| self.read_numbers()).as_deref()?;
        numbers
            .iter()
            .find(|n| n.box_id == row.id && n.state == netstate::LIVE)
            .and_then(|n| n.address)
            .map(|a| a.to_string())
    }

    /// `none`, `wired`, `cut: <reason>` or `waits for restart` (§2, §7).
    pub(super) fn network_state(&self, row: &BoxRow, numbers: &Numbers) -> String {
        if let Some(cut) = self.network_cut(row, numbers) {
            return cut.trim_start_matches("network: ").to_string();
        }
        let live = numbers
            .get_or_init(|| self.read_numbers())
            .as_deref()
            .and_then(|n| live_key(n, &row.id))
            .is_some();
        let runs = matches!(row.state, BoxState::Running | BoxState::Starting);
        match (live, runs) {
            (true, true) => "wired".into(),
            // Q3: the namespace is handed over only at a start.
            (false, true) => match self.declared(row.owner_uid, &row.project) {
                Ok(Some(f)) if f.wired(&row.name) => "waits for restart".into(),
                Ok(_) => "none".into(),
                Err(problem) => {
                    self.bus.internal_error(
                        &about(row),
                        "read the project file to show the box's network",
                        problem,
                    );
                    "unknown".into()
                }
            },
            (_, false) => "none".into(),
        }
    }

    /// Reads of another user's project: root only (L5, F7).
    fn may_read_project(&self, caller: &Caller, owner: u32, what: &str) -> Result<(), Problem> {
        if owner == caller.uid || caller.uid == 0 {
            return Ok(());
        }
        Err(self.denied(
            caller,
            format!(
                "User {} tried to read the {what} of a project of user {owner}; only that user \
                 and root may.",
                caller.uid
            ),
            Problem::new(
                format!("You may read the {what} of your own projects only."),
                "Run it without --user",
            ),
        ))
    }

    /// `glassbox network` (§7, C13): per box what is declared and decided,
    /// whether it is in force, what it listens on and what it sent.
    pub fn network_view(
        &self,
        caller: &Caller,
        project: &str,
        owner: Option<u32>,
        content: Option<&str>,
    ) -> Result<ProjectNetwork, Problem> {
        let owner = owner.unwrap_or(caller.uid);
        self.may_read_project(caller, owner, "network")?;
        if !util::valid_name(project) {
            return Err(Problem::new(
                "That is not a valid project name.",
                "Use lowercase letters, digits and '-'",
            ));
        }
        let applied = self
            .state
            .declaration(owner, project)
            .map_err(|e| Problem::internal("read the project file applied earlier", e))?;
        let changed_since_applied = match (content, &applied) {
            (Some(now), Some(then)) => {
                Some(netstate::content_hash(now) != netstate::content_hash(then))
            }
            _ => None,
        };
        let net = self
            .state
            .net_projects()
            .map_err(|e| Problem::internal("read the network projects", e))?
            .into_iter()
            .find(|r| r.owner == owner && r.project == project && r.state == HELD);
        let in_force = net.as_ref().and_then(|n| {
            let (_, results) = self.network.latest_status()?;
            results
                .into_iter()
                .find(|r| r.net_id == n.net_id)
                .map(|r| r.result == Outcome::Applied)
        });
        let lines = self
            .state
            .project_net_lines(owner, project)
            .map_err(|e| Problem::internal("read what is open in the project", e))?;
        let numbers = Numbers::default();
        let activity = self.network.activity();
        let listening = lock(&self.listening).clone();
        let when = |ms: u64| util::timestamp(ms);
        let mut boxes = Vec::new();
        for row in self
            .rows()?
            .into_iter()
            .filter(|r| r.owner_uid == owner && r.project == project && r.removed_ms.is_none())
        {
            // Asked lines, listens (box_lines), and needs open as written.
            let mut shown: Vec<AccessLine> = lines
                .iter()
                .filter(|l| l.box_name == row.name && l.how == access::AS_WRITTEN && l.open)
                .map(|l| AccessLine {
                    box_name: l.box_name.clone(),
                    line: l.line.clone(),
                    outside: false,
                    state: LineState::Open,
                    note: access::opened_by(&l.how, l.by_uid, l.at_ms, when),
                    once_only: false,
                })
                .collect();
            shown.extend(self.box_lines(&row)?);
            let key = numbers
                .get_or_init(|| self.read_numbers())
                .as_deref()
                .and_then(|n| live_key(n, &row.id));
            let traffic = key.and_then(|k| {
                activity
                    .as_ref()?
                    .boxes
                    .iter()
                    .find(|b| b.key.net_box == k.net_box)
                    .cloned()
            });
            let runs = row.state == BoxState::Running;
            let ports = listening
                .get(&row.id)
                .filter(|(run, _)| runs && row.run.as_deref() == Some(run.as_str()))
                .map(|(_, p)| p.clone());
            boxes.push(BoxNetwork {
                box_name: row.name.clone(),
                state: row.state,
                address: self.box_address(&row, &numbers),
                network: self.network_state(&row, &numbers),
                lines: shown,
                listening: ports,
                sent_packets: traffic.as_ref().map(|t| t.sent_packets),
                sent_bytes: traffic.as_ref().map(|t| t.sent_bytes),
                received_packets: traffic.as_ref().map(|t| t.received_packets),
                received_bytes: traffic.as_ref().map(|t| t.received_bytes),
                refused: traffic.as_ref().map(|t| t.refused),
                last_seen_ms: traffic.and_then(|t| t.last_seen_ms),
            });
        }
        Ok(ProjectNetwork {
            project: project.into(),
            owner,
            applied: applied.is_some(),
            changed_since_applied,
            in_force,
            boxes,
        })
    }

    /// `Activity` (§7, NET-8): the project's edges as the module last
    /// counted them, boxes by name. Only numbers of this project are named
    /// (L5); anything else is left out.
    pub fn activity_view(
        &self,
        caller: &Caller,
        project: &str,
        owner: Option<u32>,
    ) -> Result<(Vec<ActivityEdge>, Option<u64>), Problem> {
        let owner = owner.unwrap_or(caller.uid);
        self.may_read_project(caller, owner, "activity")?;
        let Some(net) = self
            .state
            .net_projects()
            .map_err(|e| Problem::internal("read the network projects", e))?
            .into_iter()
            .find(|r| r.owner == owner && r.project == project && r.state != netstate::FREE)
        else {
            return Ok((Vec::new(), None));
        };
        let Some(activity) = self.network.activity() else {
            return Ok((Vec::new(), None));
        };
        let numbers = self
            .state
            .net_boxes()
            .map_err(|e| Problem::internal("read the network numbers", e))?;
        let rows = self.rows()?;
        let name = |net_box: u32| -> Option<String> {
            let n = numbers
                .iter()
                .find(|n| n.net_box == net_box && n.net_id == net.net_id)?;
            rows.iter()
                .find(|r| r.id == n.box_id && r.owner_uid == owner)
                .map(|r| r.name.clone())
        };
        let mut edges = Vec::new();
        for f in activity.flows.iter().filter(|f| f.net_id == net.net_id) {
            // A number not of this project is never shown, not even as one.
            let from = match f.from {
                Some(b) => match name(b) {
                    Some(n) => Some(n),
                    None => continue,
                },
                None => None,
            };
            let to = match f.to {
                Some(b) => match name(b) {
                    Some(n) => Some(n),
                    None => continue,
                },
                None => None,
            };
            edges.push(ActivityEdge {
                from,
                to,
                peer: f.peer.clone(),
                kind: match f.kind {
                    FlowKind::Needs => "needs",
                    FlowKind::Egress => "egress",
                    FlowKind::Ingress => "ingress",
                    FlowKind::Listens => "listens",
                    FlowKind::Undeclared => "undeclared",
                }
                .into(),
                port: f.port,
                packets: f.packets,
                bytes: f.bytes,
                refused: f.refused,
                last_seen_ms: f.last_seen_ms,
            });
        }
        Ok((edges, Some(activity.at_ms)))
    }

    /// `glassbox ingress list`: every assignment for root, one's own for
    /// anyone else (L5).
    pub fn ingresses(&self, caller: &Caller) -> Result<Vec<IngressAssignment>, Problem> {
        Ok(self
            .state
            .ingress_assignments()
            .map_err(|e| Problem::internal("read the names and ports assigned", e))?
            .into_iter()
            .filter(|a| caller.uid == 0 || a.uid == caller.uid)
            .map(|a| IngressAssignment {
                what: a.what,
                uid: a.uid,
                by_uid: a.by_uid,
                at_ms: a.at_ms,
            })
            .collect())
    }

    /// Writes the assigned host names for the root proxy oneshot, which
    /// installs no other name (phase 2 design §6, L10, I7). At core start
    /// and on every assign or unassign. A failure is a `core.error` and the
    /// caller's error (FAIL-1); the oneshot then keeps the last list, or
    /// refuses every name without one (FAIL-2).
    pub fn publish_ingress_hosts(&self) -> Result<(), Problem> {
        let path = self.settings.ingress_hosts();
        let written = self
            .state
            .ingress_assignments()
            .map_err(|e| e.to_string())
            .and_then(|rows| write_ingress_hosts(&path, &rows).map_err(|e| e.to_string()));
        written.map_err(|e| {
            let what = format!("write the assigned host names to {}", path.display());
            self.bus.internal_error(&About::core(), &what, &e);
            Problem::internal(&what, e)
        })
    }

    /// `glassbox ingress assign|unassign` (I7, OD-B): the administrator, as
    /// a person, gives a public host name or machine port to one user, or
    /// takes it back. Logged in that user's history and glassbox's own
    /// (TRN-3); a taken-back one closes at once (as a removed line, T25).
    pub fn ingress_assign(
        &self,
        caller: &Caller,
        typed: &str,
        uid: Option<u32>,
    ) -> Result<String, Problem> {
        if caller.uid != 0 || caller.role == Role::Agent {
            return Err(self.denied(
                caller,
                format!(
                    "User {} ({} role) tried to assign a public host name or machine port; only \
                     the administrator (root), as a person, may (SEC-7).",
                    caller.uid,
                    if caller.role == Role::Agent {
                        "agent"
                    } else {
                        "person"
                    }
                ),
                Problem::new(
                    "Only the administrator (root), as a person, assigns host names and ports.",
                    "Ask the administrator",
                ),
            ));
        }
        let what = assignment_key(typed).map_err(|why| {
            Problem::new(
                format!("That cannot be assigned: {why}."),
                "Write a host name such as shop.example.com, or a port such as 2222 or 53/udp",
            )
        })?;
        let before = self
            .state
            .set_ingress(&what, uid, caller.uid, now_ms())
            .map_err(|e| Problem::internal("keep the assignment", e))?;
        // Written even when nothing changed: it puts back a list that was
        // lost (REL-3). Its failure is said after the rest is done, so a
        // name taken back still leaves the module's state at once.
        let published = self.publish_ingress_hosts();
        if before == uid {
            return published.map(|()| match uid {
                Some(u) => format!("{what} is already assigned to user {u}."),
                None => format!("{what} is not assigned to anyone."),
            });
        }
        let say = |to: u32, new: NewEvent| {
            self.bus.emit(&About::client(to), new.clone());
            self.bus.emit(&About::core(), new);
        };
        if let Some(old) = before {
            say(
                old,
                NewEvent::new(
                    Kind::GrantRevoked,
                    format!(
                        "The administrator (user {}) took {what} back from user {old}: ways in \
                         that use it are closed now, open connections included.",
                        caller.uid
                    ),
                    "Ask the administrator if you still need it",
                )
                .class(Class::Neutral),
            );
        }
        let done = match uid {
            Some(u) => {
                say(
                    u,
                    NewEvent::new(
                        Kind::GrantApproved,
                        format!(
                            "The administrator (user {}, a client that said it was a person) \
                             assigned {what} to user {u}: a project of that user may use it as a \
                             way in once a person approves the line.",
                            caller.uid
                        ),
                        format!("To take it back: glassbox ingress unassign {what}"),
                    )
                    .class(Class::Neutral),
                );
                format!("{what} is assigned to user {u}.")
            }
            None => format!("{what} is no longer assigned."),
        };
        // Lines that use it close or may open at the next run; one taken
        // back is out of force at once.
        if before.is_none() {
            return published.map(|()| done);
        }
        let confirmed = if self.network.connected() {
            self.push_desired()
                .map_err(|p| p.message)
                .and_then(|generation| {
                    self.network
                        .wait_status(generation, crate::network::WIRING_LIMIT)
                })
        } else {
            Err(crate::network::not_connected())
        };
        match confirmed {
            Ok(_) => published.map(|()| done),
            Err(why) => Err(Problem::new(
                format!(
                    "{done} The network module has not confirmed it ({why}): until it does, ways \
                     in that use it may still be open."
                ),
                crate::network::MODULE_FIX,
            )),
        }
    }
}

/// One canonical host name per line, ports left out (the proxy takes only
/// names). A temporary file in the same folder, mode 0644, renamed over the
/// list, so the oneshot never reads half of one; neither file is followed
/// if it is a link (L10).
pub(crate) fn write_ingress_hosts(
    path: &Path,
    rows: &[crate::store::IngressRow],
) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut text =
        String::from("# Host names assigned with glassbox ingress assign; written by glassbox.\n");
    for row in rows.iter().filter(|r| !r.what.contains('/')) {
        text.push_str(&row.what);
        text.push('\n');
    }
    let mut temp = path.as_os_str().to_owned();
    temp.push(".new");
    let temp = PathBuf::from(temp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)?;
    // Not the umask's mode: the oneshot and the administrator read it.
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&temp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::IngressRow;
    use std::os::unix::fs::PermissionsExt;

    fn row(what: &str) -> IngressRow {
        IngressRow {
            what: what.into(),
            uid: 1000,
            by_uid: 0,
            at_ms: 1,
        }
    }

    fn names(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(String::from)
            .collect()
    }

    #[test]
    fn the_assigned_host_names_are_written_whole_and_an_unassigned_one_goes() {
        // §6, L10, I7: names only, one per line, mode 0644; written again
        // after an unassign without the name.
        let dir = std::env::temp_dir().join(format!("gb-hosts-{}-{}", std::process::id(), line!()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ingress-hosts");
        let rows = [
            row("2222/tcp"),
            row("a.example.com"),
            row("b.example.com"),
            row("53/udp"),
        ];
        write_ingress_hosts(&path, &rows).unwrap();
        assert_eq!(names(&path), ["a.example.com", "b.example.com"]);
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        write_ingress_hosts(&path, &[row("b.example.com")]).unwrap();
        assert_eq!(names(&path), ["b.example.com"]);
        write_ingress_hosts(&path, &[]).unwrap();
        assert!(names(&path).is_empty(), "the last name unassigned");
        assert!(!dir.join("ingress-hosts.new").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_list_that_cannot_be_written_is_an_error_and_no_link_is_followed() {
        // FAIL-1: an error, never swallowed; L10: a planted temporary link
        // is not written through.
        let dir = std::env::temp_dir().join(format!("gb-hosts-{}-{}", std::process::id(), line!()));
        fs::create_dir_all(dir.join("ingress-hosts")).unwrap();
        fs::write(dir.join("ingress-hosts/x"), "").unwrap();
        let path = dir.join("ingress-hosts");
        assert!(write_ingress_hosts(&path, &[row("a.example.com")]).is_err());
        let victim = dir.join("victim");
        fs::write(&victim, "kept").unwrap();
        let other = dir.join("list");
        std::os::unix::fs::symlink(&victim, dir.join("list.new")).unwrap();
        assert!(write_ingress_hosts(&other, &[row("a.example.com")]).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "kept");
        assert!(write_ingress_hosts(&dir.join("gone/list"), &[]).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
