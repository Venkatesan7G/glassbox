//! SQLite storage (DESIGN §7.2, REL-4).
//!
//! * `state.db`: desired state and run records.
//! * `projects/<project>/<day>.db`: events and log lines (FTS5), one file per
//!   project per day, so retention is deleting files.
//!
//! Only the core writes.

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use paddock_api::{
    BoxState, Class, Event, Kind, LogLine, Role, RunRecord, RunSpec, StartTimings, Stream, TierInfo,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::lock;
use crate::supervisor::MAX_PROJECTS_PER_USER;

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError(format!("database: {e}"))
    }
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError(format!("storage: {e}"))
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError(format!("stored record: {e}"))
    }
}

/// Everything the core knows about a box.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoxRow {
    pub id: String,
    pub project: String,
    pub name: String,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub owner_role: Role,
    pub spec: RunSpec,
    pub state: BoxState,
    /// Desired state: should this box be running? (REL-2)
    pub wanted: bool,
    pub restarts: u32,
    /// Failures in a row, for the restart backoff.
    pub failures: u32,
    pub next_restart_ms: u64,
    /// Selects the box's user id.
    pub slot: u32,
    /// The current or last run.
    pub run: Option<String>,
    pub closure: Option<PathBuf>,
    pub tier: TierInfo,
    pub problem: Option<String>,
    pub created_ms: u64,
    pub removed_ms: Option<u64>,
}

fn open(path: &Path, schema: &str, durable: bool) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    if mode != "wal" {
        return Err(StoreError(format!(
            "{} cannot use write-ahead logging",
            path.display()
        )));
    }
    conn.pragma_update(None, "synchronous", if durable { "FULL" } else { "NORMAL" })?;
    // One transaction: a reader sees either no tables or all of them.
    conn.execute_batch(&format!("BEGIN IMMEDIATE;{schema}COMMIT;"))?;
    Ok(conn)
}

const STATE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS boxes(
  id TEXT PRIMARY KEY, project TEXT NOT NULL, name TEXT NOT NULL,
  removed_ms INTEGER, data TEXT NOT NULL);
DROP INDEX IF EXISTS live_boxes;
CREATE UNIQUE INDEX IF NOT EXISTS live_boxes_per_owner
  ON boxes(json_extract(data, '$.owner_uid'), project, name) WHERE removed_ms IS NULL;
CREATE TABLE IF NOT EXISTS runs(
  run TEXT PRIMARY KEY, box_id TEXT NOT NULL, started_ms INTEGER NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS runs_by_box ON runs(box_id, started_ms);
CREATE TABLE IF NOT EXISTS requests(
  uid INTEGER NOT NULL, request_id TEXT NOT NULL, box_id TEXT NOT NULL,
  timings TEXT NOT NULL, time_ms INTEGER NOT NULL, PRIMARY KEY(uid, request_id));
CREATE TABLE IF NOT EXISTS net_projects(
  net_id INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER NOT NULL, project TEXT NOT NULL,
  subnet TEXT, state TEXT NOT NULL, since_ms INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS net_projects_live
  ON net_projects(owner, project) WHERE state != 'free';
CREATE TABLE IF NOT EXISTS net_boxes(
  net_box INTEGER PRIMARY KEY AUTOINCREMENT, box_id TEXT NOT NULL UNIQUE,
  net_id INTEGER NOT NULL, instance INTEGER NOT NULL, address TEXT, state TEXT NOT NULL,
  since_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS net_attached(
  net_box INTEGER PRIMARY KEY, net_id INTEGER NOT NULL, instance INTEGER NOT NULL,
  since_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS net_declarations(
  owner INTEGER NOT NULL, project TEXT NOT NULL, content TEXT NOT NULL, hash TEXT NOT NULL,
  applied_ms INTEGER NOT NULL, PRIMARY KEY(owner, project));
CREATE TABLE IF NOT EXISTS approvals(
  owner INTEGER NOT NULL, project TEXT NOT NULL, box TEXT NOT NULL, line TEXT NOT NULL,
  by_uid INTEGER NOT NULL, claimed TEXT NOT NULL, by_agent_uid INTEGER NOT NULL,
  how TEXT NOT NULL, standing INTEGER NOT NULL, at_ms INTEGER NOT NULL,
  content_hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS approvals_by_project ON approvals(owner, project);
CREATE TABLE IF NOT EXISTS net_lines(
  owner INTEGER NOT NULL, project TEXT NOT NULL, box TEXT NOT NULL, line TEXT NOT NULL,
  open INTEGER NOT NULL, how TEXT NOT NULL, by_uid INTEGER, claimed TEXT, at_ms INTEGER NOT NULL,
  PRIMARY KEY(owner, project, box, line));
CREATE TABLE IF NOT EXISTS user_settings(
  uid INTEGER PRIMARY KEY, ask_first INTEGER NOT NULL, claimed TEXT NOT NULL,
  at_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS trusted_apps(
  owner INTEGER NOT NULL, project TEXT NOT NULL, folder_path TEXT NOT NULL,
  folder_dev INTEGER NOT NULL, folder_ino INTEGER NOT NULL, set_by_uid INTEGER NOT NULL,
  claimed TEXT NOT NULL, at_ms INTEGER NOT NULL, PRIMARY KEY(owner, project));
CREATE TABLE IF NOT EXISTS agent_approvals(
  id INTEGER PRIMARY KEY AUTOINCREMENT, agent_uid INTEGER NOT NULL,
  approved_by INTEGER NOT NULL, approved_ms INTEGER NOT NULL,
  revoked_by INTEGER, revoked_ms INTEGER);
CREATE TABLE IF NOT EXISTS decision_epochs(
  owner INTEGER PRIMARY KEY, epoch INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ingress_assignments(
  what TEXT PRIMARY KEY, uid INTEGER NOT NULL, by_uid INTEGER NOT NULL, at_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS project_folders(
  owner INTEGER NOT NULL, project TEXT NOT NULL, path TEXT NOT NULL, dev INTEGER NOT NULL,
  ino INTEGER NOT NULL, btime INTEGER, folder_owner INTEGER NOT NULL,
  generation INTEGER NOT NULL, bound_ms INTEGER NOT NULL, bound_by INTEGER NOT NULL,
  PRIMARY KEY(owner, project));
";

/// Columns added to tables of an earlier state file (audit item 2:
/// approvals taken back). Rows written before read as not revoked.
const STATE_COLUMNS: &[(&str, &str, &str)] = &[
    ("approvals", "revoked_by", "INTEGER"),
    ("approvals", "revoked_ms", "INTEGER"),
];

fn add_columns(conn: &Connection) -> rusqlite::Result<()> {
    for (table, column, kind) in STATE_COLUMNS {
        let present: bool = conn.query_row(
            &format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name=?1"),
            params![column],
            |r| r.get::<_, i64>(0).map(|n| n > 0),
        )?;
        if !present {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"))?;
        }
    }
    Ok(())
}

/// Notes, in the writer's transaction, that something a decision about
/// `owner`'s lines reads has changed (red-team F2): a decision read before
/// is then refused at commit ([`State::decide_lines`]).
fn bump(conn: &Connection, owner: u32) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO decision_epochs(owner, epoch) VALUES(?1, 1)
         ON CONFLICT(owner) DO UPDATE SET epoch=epoch+1",
        params![owner],
    )?;
    Ok(())
}

fn epoch_of(conn: &Connection, owner: u32) -> rusqlite::Result<u64> {
    Ok(conn
        .query_row(
            "SELECT epoch FROM decision_epochs WHERE owner=?1",
            params![owner],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or(0) as u64)
}

/// A public host name or machine port and the user it is assigned to
/// (phase 2 design §3 I7): `what` in canonical form
/// (`paddock_spec::project::assignment_key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressRow {
    pub what: String,
    pub uid: u32,
    pub by_uid: u32,
    pub at_ms: u64,
}

impl State {
    /// Every assignment of names and ports (I7), by name.
    pub fn ingress_assignments(&self) -> Result<Vec<IngressRow>> {
        let conn = lock(&self.conn);
        let mut stmt =
            conn.prepare("SELECT what, uid, by_uid, at_ms FROM ingress_assignments ORDER BY what")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(IngressRow {
                    what: r.get(0)?,
                    uid: r.get(1)?,
                    by_uid: r.get(2)?,
                    at_ms: r.get::<_, i64>(3)? as u64,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Assigns `what` to `uid`, or with `None` takes it back; the user it
    /// was assigned to before, if any. Nothing changes when it is already
    /// so (REL-3). Decisions of both users are made again (red-team F2).
    pub fn set_ingress(
        &self,
        what: &str,
        uid: Option<u32>,
        by: u32,
        now_ms: u64,
    ) -> Result<Option<u32>> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        let before: Option<u32> = tx
            .query_row(
                "SELECT uid FROM ingress_assignments WHERE what=?1",
                params![what],
                |r| r.get(0),
            )
            .optional()?;
        if before == uid {
            return Ok(before);
        }
        match uid {
            Some(uid) => {
                tx.execute(
                    "INSERT INTO ingress_assignments(what, uid, by_uid, at_ms) VALUES(?1, ?2, ?3, ?4)
                     ON CONFLICT(what) DO UPDATE SET uid=?2, by_uid=?3, at_ms=?4",
                    params![what, uid, by, now_ms as i64],
                )?;
                bump(&tx, uid)?;
            }
            None => {
                tx.execute(
                    "DELETE FROM ingress_assignments WHERE what=?1",
                    params![what],
                )?;
            }
        }
        if let Some(old) = before {
            bump(&tx, old)?;
        }
        tx.commit()?;
        Ok(before)
    }

    /// The administrator who approved agent user `uid` and when, while the
    /// approval stands (phase 2 design §4.8; the newest row decides).
    pub fn agent_approval(&self, uid: u32) -> Result<Option<(u32, u64)>> {
        let row: Option<(u32, i64, Option<u32>)> = lock(&self.conn)
            .query_row(
                "SELECT approved_by, approved_ms, revoked_by FROM agent_approvals
                 WHERE agent_uid=?1 ORDER BY id DESC LIMIT 1",
                params![uid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(row
            .filter(|(_, _, revoked)| revoked.is_none())
            .map(|(by, at, _)| (by, at as u64)))
    }

    /// Every agent user approved now, with who and when.
    pub fn approved_agents(&self) -> Result<Vec<(u32, u32, u64)>> {
        let conn = lock(&self.conn);
        let mut s = conn.prepare(
            "SELECT a.agent_uid, a.approved_by, a.approved_ms FROM agent_approvals a
             WHERE a.revoked_by IS NULL
               AND a.id = (SELECT MAX(id) FROM agent_approvals b WHERE b.agent_uid = a.agent_uid)
             ORDER BY a.agent_uid",
        )?;
        let rows = s.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The count of changes to what `owner`'s decisions read, taken before
    /// reading them and handed to [`State::decide_lines`] (red-team F2).
    pub fn epoch(&self, owner: u32) -> Result<u64> {
        Ok(epoch_of(&lock(&self.conn), owner)?)
    }

    /// A new approval; false when one already stands (REL-3).
    pub fn approve_agent(&self, uid: u32, by: u32, now_ms: u64) -> Result<bool> {
        if self.agent_approval(uid)?.is_some() {
            return Ok(false);
        }
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO agent_approvals(agent_uid, approved_by, approved_ms) VALUES(?1, ?2, ?3)",
            params![uid, by, now_ms as i64],
        )?;
        bump(&tx, uid)?;
        tx.commit()?;
        Ok(true)
    }

    /// Ends the standing approval and closes every line it opened, in one
    /// transaction; the lines closed. Nothing when none stood (REL-3). A
    /// decision read before it can no longer reopen them (red-team F2).
    pub fn revoke_agent(
        &self,
        uid: u32,
        by: u32,
        how: &str,
        now_ms: u64,
    ) -> Result<Option<Vec<NetLineRow>>> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE agent_approvals SET revoked_by=?2, revoked_ms=?3
             WHERE agent_uid=?1 AND revoked_by IS NULL",
            params![uid, by, now_ms as i64],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        let closed = close_lines(&tx, uid, None, how, now_ms)?;
        tx.commit()?;
        Ok(Some(closed))
    }
}

/// Closes `owner`'s open lines opened `how` (in one project, or all), in
/// the caller's transaction, and notes the change for decisions read
/// before (red-team F2). The way it was opened stays, so that the next run
/// says why it is asked again (O8, O9). The lines closed.
fn close_lines(
    tx: &Connection,
    owner: u32,
    project: Option<&str>,
    how: &str,
    now_ms: u64,
) -> rusqlite::Result<Vec<NetLineRow>> {
    bump(tx, owner)?;
    let closed = {
        let mut s = tx.prepare(
            "SELECT owner, project, box, line, open, how, by_uid, claimed, at_ms FROM net_lines
             WHERE owner=?1 AND (?2 IS NULL OR project=?2) AND how=?3 AND open=1
             ORDER BY project, box, line",
        )?;
        let rows = s.query_map(params![owner, project, how], line_row)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    tx.execute(
        "UPDATE net_lines SET open=0, at_ms=?4
         WHERE owner=?1 AND (?2 IS NULL OR project=?2) AND how=?3 AND open=1",
        params![owner, project, how, now_ms as i64],
    )?;
    Ok(closed)
}

/// A trusted app (phase 2 design §4.7): one owner's project in one folder,
/// as pinned when trust was set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRow {
    pub owner: u32,
    pub project: String,
    pub folder_path: String,
    pub folder_dev: u64,
    pub folder_ino: u64,
    pub set_by_uid: u32,
    pub claimed: Role,
    pub at_ms: u64,
}

impl State {
    /// "Ask me first" (§4.4); a user who never chose has "allow as written".
    pub fn ask_first(&self, uid: u32) -> Result<bool> {
        Ok(lock(&self.conn)
            .query_row(
                "SELECT ask_first FROM user_settings WHERE uid=?1",
                params![uid],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    pub fn set_ask_first(
        &self,
        uid: u32,
        ask_first: bool,
        claimed: Role,
        now_ms: u64,
    ) -> Result<()> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO user_settings(uid, ask_first, claimed, at_ms) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(uid) DO UPDATE SET ask_first=?2, claimed=?3, at_ms=?4",
            params![uid, ask_first, role_name(claimed), now_ms as i64],
        )?;
        bump(&tx, uid)?;
        tx.commit()?;
        Ok(())
    }

    pub fn trust(&self, owner: u32, project: &str) -> Result<Option<TrustRow>> {
        Ok(lock(&self.conn)
            .query_row(
                "SELECT owner, project, folder_path, folder_dev, folder_ino, set_by_uid, claimed,
                   at_ms FROM trusted_apps WHERE owner=?1 AND project=?2",
                params![owner, project],
                |r| {
                    Ok(TrustRow {
                        owner: r.get(0)?,
                        project: r.get(1)?,
                        folder_path: r.get(2)?,
                        folder_dev: r.get::<_, i64>(3)? as u64,
                        folder_ino: r.get::<_, i64>(4)? as u64,
                        set_by_uid: r.get(5)?,
                        claimed: role_of(&r.get::<_, String>(6)?)?,
                        at_ms: r.get::<_, i64>(7)? as u64,
                    })
                },
            )
            .optional()?)
    }

    /// Trusts an app in one folder, replacing any earlier folder of it.
    pub fn set_trust(&self, t: &TrustRow) -> Result<()> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        bump(&tx, t.owner)?;
        tx.execute(
            "INSERT INTO trusted_apps(owner, project, folder_path, folder_dev, folder_ino,
               set_by_uid, claimed, at_ms) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(owner, project) DO UPDATE SET folder_path=?3, folder_dev=?4,
               folder_ino=?5, set_by_uid=?6, claimed=?7, at_ms=?8",
            params![
                t.owner,
                t.project,
                t.folder_path,
                t.folder_dev as i64,
                t.folder_ino as i64,
                t.set_by_uid,
                role_name(t.claimed),
                t.at_ms as i64
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Ends the trust and closes at once the lines it opened (owner answer
    /// 6, 2026-12-06; changes O8), in one transaction; the lines closed.
    /// `None` when there was no trust (REL-3).
    pub fn remove_trust(
        &self,
        owner: u32,
        project: &str,
        how: &str,
        now_ms: u64,
    ) -> Result<Option<Vec<NetLineRow>>> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        if tx.execute(
            "DELETE FROM trusted_apps WHERE owner=?1 AND project=?2",
            params![owner, project],
        )? == 0
        {
            return Ok(None);
        }
        let closed = close_lines(&tx, owner, Some(project), how, now_ms)?;
        tx.commit()?;
        Ok(Some(closed))
    }
}

/// What is in force for one line of an applied project file (phase 2
/// design §4.4): open, or waiting for a person; absent for a line glassbox
/// decided nothing about (files applied before slice 3: `needs` open,
/// outside access closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetLineRow {
    pub owner: u32,
    pub project: String,
    pub box_name: String,
    pub line: String,
    pub open: bool,
    pub how: String,
    pub by_uid: Option<u32>,
    pub claimed: Option<Role>,
    pub at_ms: u64,
}

/// An approval with who took it back and when, if anyone did.
pub type Recorded = (ApprovalRow, Option<u32>, Option<u64>);

/// One approval as recorded (TRN-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRow {
    pub box_name: String,
    pub line: String,
    pub by_uid: u32,
    pub claimed: Role,
    /// The approver's uid is a configured agent uid.
    pub by_agent_uid: bool,
    pub how: String,
    /// Kept for later runs, or for one run only.
    pub standing: bool,
    pub at_ms: u64,
    pub content_hash: String,
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Human => "human",
        Role::Agent => "agent",
    }
}

fn role_of(text: &str) -> rusqlite::Result<Role> {
    match text {
        "human" => Ok(Role::Human),
        "agent" => Ok(Role::Agent),
        _ => Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("unknown role {text:?}").into(),
        )),
    }
}

fn line_row(r: &rusqlite::Row) -> rusqlite::Result<NetLineRow> {
    Ok(NetLineRow {
        owner: r.get(0)?,
        project: r.get(1)?,
        box_name: r.get(2)?,
        line: r.get(3)?,
        open: r.get(4)?,
        how: r.get(5)?,
        by_uid: r.get(6)?,
        claimed: r
            .get::<_, Option<String>>(7)?
            .as_deref()
            .map(role_of)
            .transpose()?,
        at_ms: r.get::<_, i64>(8)? as u64,
    })
}

impl State {
    /// The decisions for the lines of one project (by its key, not a read
    /// of every user's lines).
    pub fn project_net_lines(&self, owner: u32, project: &str) -> Result<Vec<NetLineRow>> {
        let conn = lock(&self.conn);
        let mut s = conn.prepare(
            "SELECT owner, project, box, line, open, how, by_uid, claimed, at_ms FROM net_lines
             WHERE owner=?1 AND project=?2 ORDER BY box, line",
        )?;
        let rows = s.query_map(params![owner, project], line_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The decisions for every line of every project.
    pub fn net_lines(&self) -> Result<Vec<NetLineRow>> {
        let conn = lock(&self.conn);
        let mut s = conn.prepare(
            "SELECT owner, project, box, line, open, how, by_uid, claimed, at_ms FROM net_lines
             ORDER BY owner, project, box, line",
        )?;
        let rows = s.query_map([], line_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Replaces the decisions of one project, records the new approvals and
    /// stores the project file they were made for (`file`: content, hash,
    /// time), in one transaction: a crash leaves the earlier state or the
    /// new one, and nobody ever reads a file without its decisions (an
    /// undecided `needs` line counts as open; audit item 3, FAIL-2).
    /// `basis`: [`State::epoch`] of `owner`, taken before anything the
    /// decision read. False, and nothing kept, when an approval, revoke,
    /// trust, setting or other decision of that owner was kept since: the
    /// decision was made on what no longer holds and must be made again
    /// (red-team F2: a revoke undone by a run in flight).
    pub fn decide_lines(
        &self,
        owner: u32,
        project: &str,
        file: Option<(&str, &str, u64)>,
        lines: &[NetLineRow],
        approvals: &[ApprovalRow],
        basis: u64,
    ) -> Result<bool> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        if epoch_of(&tx, owner)? != basis {
            return Ok(false);
        }
        bump(&tx, owner)?;
        if let Some((content, hash, now_ms)) = file {
            tx.execute(
                "INSERT INTO net_declarations(owner, project, content, hash, applied_ms)
                 VALUES(?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(owner, project) DO UPDATE SET content=?3, hash=?4, applied_ms=?5",
                params![owner, project, content, hash, now_ms as i64],
            )?;
        }
        tx.execute(
            "DELETE FROM net_lines WHERE owner=?1 AND project=?2",
            params![owner, project],
        )?;
        // Prepared once for all lines (a file may have thousands).
        let mut insert = tx.prepare_cached(
            "INSERT INTO net_lines(owner, project, box, line, open, how, by_uid, claimed, at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for l in lines {
            insert.execute(params![
                owner,
                project,
                l.box_name,
                l.line,
                l.open,
                l.how,
                l.by_uid,
                l.claimed.map(role_name),
                l.at_ms as i64
            ])?;
        }
        drop(insert);
        for a in approvals {
            tx.execute(
                "INSERT INTO approvals(owner, project, box, line, by_uid, claimed, by_agent_uid,
                   how, standing, at_ms, content_hash)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    owner,
                    project,
                    a.box_name,
                    a.line,
                    a.by_uid,
                    role_name(a.claimed),
                    a.by_agent_uid,
                    a.how,
                    a.standing,
                    a.at_ms as i64,
                    a.content_hash
                ],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// One line approved by a person: open from now on, and the approval
    /// kept, in one transaction.
    pub fn approve_line(&self, line: &NetLineRow, approval: &ApprovalRow) -> Result<()> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        bump(&tx, line.owner)?;
        tx.execute(
            "INSERT INTO net_lines(owner, project, box, line, open, how, by_uid, claimed, at_ms)
             VALUES(?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8)
             ON CONFLICT(owner, project, box, line) DO UPDATE
               SET open=1, how=?5, by_uid=?6, claimed=?7, at_ms=?8",
            params![
                line.owner,
                line.project,
                line.box_name,
                line.line,
                line.how,
                line.by_uid,
                line.claimed.map(role_name),
                line.at_ms as i64
            ],
        )?;
        tx.execute(
            "INSERT INTO approvals(owner, project, box, line, by_uid, claimed, by_agent_uid,
               how, standing, at_ms, content_hash)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                line.owner,
                line.project,
                approval.box_name,
                approval.line,
                approval.by_uid,
                role_name(approval.claimed),
                approval.by_agent_uid,
                approval.how,
                approval.standing,
                approval.at_ms as i64,
                approval.content_hash
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The approvals of one project that hold for later runs.
    pub fn standing_approvals(&self, owner: u32, project: &str) -> Result<Vec<ApprovalRow>> {
        let conn = lock(&self.conn);
        let mut s = conn.prepare(
            "SELECT box, line, by_uid, claimed, by_agent_uid, how, standing, at_ms, content_hash
             FROM approvals WHERE owner=?1 AND project=?2 AND standing=1 AND revoked_by IS NULL
             ORDER BY at_ms, rowid",
        )?;
        let rows = s.query_map(params![owner, project], approval_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every approval recorded for a project, taken back ones included,
    /// oldest first, with who took it back and when (TRN-3).
    pub fn approvals(&self, owner: u32, project: &str) -> Result<Vec<Recorded>> {
        let conn = lock(&self.conn);
        let mut s = conn.prepare(
            "SELECT box, line, by_uid, claimed, by_agent_uid, how, standing, at_ms, content_hash,
               revoked_by, revoked_ms
             FROM approvals WHERE owner=?1 AND project=?2 ORDER BY at_ms, rowid",
        )?;
        let rows = s.query_map(params![owner, project], |r| {
            Ok((
                approval_row(r)?,
                r.get(9)?,
                r.get::<_, Option<i64>>(10)?.map(|v| v as u64),
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Takes back every standing approval of one line, and closes the line
    /// when it is open one of the ways in `closable`, noting `how` and who
    /// (audit item 2; red-team F6: an older standing row must not reopen
    /// it), in one transaction; a decision read before can no longer reopen
    /// it (F2). The approvals ended, and whether the line was open.
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_line(
        &self,
        owner: u32,
        project: &str,
        box_name: &str,
        line: &str,
        closable: &[&str],
        how: &str,
        by: u32,
        now_ms: u64,
    ) -> Result<(usize, bool)> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        bump(&tx, owner)?;
        let ended = tx.execute(
            "UPDATE approvals SET revoked_by=?5, revoked_ms=?6
             WHERE owner=?1 AND project=?2 AND box=?3 AND line=?4 AND standing=1
               AND revoked_by IS NULL",
            params![owner, project, box_name, line, by, now_ms as i64],
        )?;
        let mut was_open = false;
        for way in closable {
            was_open |= tx.execute(
                "UPDATE net_lines SET open=0, how=?6, by_uid=?7, claimed='human', at_ms=?8
                 WHERE owner=?1 AND project=?2 AND box=?3 AND line=?4 AND open=1 AND how=?5",
                params![owner, project, box_name, line, way, how, by, now_ms as i64],
            )? > 0;
        }
        tx.commit()?;
        Ok((ended, was_open))
    }
}

fn approval_row(r: &rusqlite::Row) -> rusqlite::Result<ApprovalRow> {
    Ok(ApprovalRow {
        box_name: r.get(0)?,
        line: r.get(1)?,
        by_uid: r.get(2)?,
        claimed: role_of(&r.get::<_, String>(3)?)?,
        by_agent_uid: r.get(4)?,
        how: r.get(5)?,
        standing: r.get(6)?,
        at_ms: r.get::<_, i64>(7)? as u64,
        content_hash: r.get(8)?,
    })
}

/// A folder as pinned (audit item 1): the same folder only when every field
/// is equal. A file system without a birth time gives `None`; a folder
/// recreated at the same path there may count as the same (owner answer 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderId {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub btime: Option<i64>,
    pub owner: u32,
}

/// The one folder a project name of one owner stands for (audit item 1).
/// `generation` counts its bindings: an answer names the one it saw (F10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub project: String,
    pub folder: FolderId,
    pub generation: u64,
}

/// Every name of `owner` that starts with `prefix` and has anything at all
/// kept under it: approvals (taken back included), decisions, a project
/// file, trust, a folder, a box record (removed included) or a network
/// project (freed included). Red-team F3: a numbered name with any of these
/// is not free. One read for all numbers (RT5-1: not eight queries for each
/// of up to 998 numbers inside the store's one transaction).
fn names_used_in(
    conn: &Connection,
    owner: u32,
    prefix: &str,
) -> rusqlite::Result<std::collections::HashSet<String>> {
    let mut s = conn.prepare_cached(
        "SELECT project FROM approvals WHERE owner=?1 AND substr(project, 1, ?2)=?3
         UNION SELECT project FROM net_lines WHERE owner=?1 AND substr(project, 1, ?2)=?3
         UNION SELECT project FROM net_declarations WHERE owner=?1 AND substr(project, 1, ?2)=?3
         UNION SELECT project FROM trusted_apps WHERE owner=?1 AND substr(project, 1, ?2)=?3
         UNION SELECT project FROM project_folders WHERE owner=?1 AND substr(project, 1, ?2)=?3
         UNION SELECT project FROM net_projects WHERE owner=?1 AND substr(project, 1, ?2)=?3
         UNION SELECT project FROM boxes
               WHERE json_extract(data, '$.owner_uid')=?1 AND substr(project, 1, ?2)=?3",
    )?;
    let rows = s.query_map(params![owner, prefix.chars().count() as i64, prefix], |r| {
        r.get(0)
    })?;
    rows.collect()
}

/// The projects of `owner` the core keeps something for: a folder
/// binding, a project file, decided lines, trust, a standing approval or a
/// box not removed (RT5-1). What is kept only as history (removed box
/// records, approvals taken back, a freed network project) does not count.
fn kept_projects_in(conn: &Connection, owner: u32) -> rusqlite::Result<Vec<String>> {
    let mut s = conn.prepare_cached(
        "SELECT project FROM project_folders WHERE owner=?1
         UNION SELECT project FROM net_declarations WHERE owner=?1
         UNION SELECT project FROM net_lines WHERE owner=?1
         UNION SELECT project FROM trusted_apps WHERE owner=?1
         UNION SELECT project FROM approvals
               WHERE owner=?1 AND standing=1 AND revoked_by IS NULL
         UNION SELECT project FROM boxes
               WHERE removed_ms IS NULL AND json_extract(data, '$.owner_uid')=?1
         ORDER BY 1",
    )?;
    let rows = s.query_map(params![owner], |r| r.get(0))?;
    rows.collect()
}

/// The kept projects of `owner` when `project` would be one too many
/// (RT5-1, Decisions "Limits per user": a user other than root keeps at
/// most [`MAX_PROJECTS_PER_USER`]); `None` when it may be kept.
fn full_in(conn: &Connection, owner: u32, project: &str) -> rusqlite::Result<Option<Vec<String>>> {
    if owner == 0 {
        return Ok(None);
    }
    let kept = kept_projects_in(conn, owner)?;
    let full = kept.len() >= MAX_PROJECTS_PER_USER && !kept.iter().any(|p| p == project);
    Ok(full.then_some(kept))
}

/// Whether (owner, project) has a box record not removed.
fn has_box_in(conn: &Connection, owner: u32, project: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM boxes WHERE removed_ms IS NULL AND project=?2
                         AND json_extract(data, '$.owner_uid')=?1)",
        params![owner, project],
        |r| r.get(0),
    )
}

/// Deletes the project file and decided lines of (owner, project).
fn forget_rows(conn: &Connection, owner: u32, project: &str) -> rusqlite::Result<()> {
    for table in ["net_declarations", "net_lines"] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE owner=?1 AND project=?2"),
            params![owner, project],
        )?;
    }
    Ok(())
}

/// When (owner, project) was last bound, applied or decided.
fn last_use_in(conn: &Connection, owner: u32, project: &str) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT MAX(
           COALESCE((SELECT bound_ms FROM project_folders WHERE owner=?1 AND project=?2), 0),
           COALESCE((SELECT applied_ms FROM net_declarations WHERE owner=?1 AND project=?2), 0),
           COALESCE((SELECT MAX(at_ms) FROM net_lines WHERE owner=?1 AND project=?2), 0))",
        params![owner, project],
        |r| r.get(0),
    )
}

/// What [`State::make_project_room`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Room {
    /// The owner keeps fewer than the most projects.
    Free,
    /// This idle project was let go; the folder it was bound to.
    Took {
        project: String,
        folder: Option<String>,
    },
    /// Every kept project has a box, an approval or trust.
    Full,
}

/// What [`State::forget`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forgot {
    /// The folder it was bound to, the standing approvals taken back, and
    /// whether it was trusted.
    Done {
        folder: Option<String>,
        approvals: usize,
        trusted: bool,
    },
    /// Nothing was kept for it (REL-3).
    Nothing,
    /// A box of it is not removed: nothing changed.
    HasBoxes,
}

/// Whether a project has approvals or trust of its own that still hold: a
/// numbered project with any is no longer asked "same app as ...?" again.
fn own_in(conn: &Connection, owner: u32, project: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM approvals WHERE owner=?1 AND project=?2 AND standing=1
                         AND revoked_by IS NULL)
           OR EXISTS(SELECT 1 FROM trusted_apps WHERE owner=?1 AND project=?2)",
        params![owner, project],
        |r| r.get(0),
    )
}

fn binding_row(r: &rusqlite::Row) -> rusqlite::Result<Binding> {
    Ok(Binding {
        project: r.get(0)?,
        folder: FolderId {
            path: r.get(1)?,
            dev: r.get::<_, i64>(2)? as u64,
            ino: r.get::<_, i64>(3)? as u64,
            btime: r.get(4)?,
            owner: r.get(5)?,
        },
        generation: r.get::<_, i64>(6)? as u64,
    })
}

/// What a binding did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bound {
    /// Bound; the new generation.
    Done(u64),
    /// Another binding came first (red-team F5).
    Changed,
    /// A new project of a user other than root, who already keeps the most
    /// projects (RT5-1): their names. Nothing was kept.
    Full(Vec<String>),
}

/// Binds (owner, project) to `folder` when its generation is still
/// `expected` (0: not bound), in the caller's transaction.
fn bind_in(
    tx: &Connection,
    owner: u32,
    project: &str,
    folder: &FolderId,
    expected: u64,
    by: u32,
    now_ms: u64,
) -> rusqlite::Result<Bound> {
    let now: u64 = tx
        .query_row(
            "SELECT generation FROM project_folders WHERE owner=?1 AND project=?2",
            params![owner, project],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or(0) as u64;
    if now != expected {
        return Ok(Bound::Changed);
    }
    if now == 0 {
        if let Some(kept) = full_in(tx, owner, project)? {
            return Ok(Bound::Full(kept));
        }
    }
    // Which folder a project's approvals reach is read by every decision: a
    // decision read before this binding is refused at commit (F2).
    bump(tx, owner)?;
    tx.execute(
        "INSERT INTO project_folders(owner, project, path, dev, ino, btime, folder_owner,
           generation, bound_ms, bound_by) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(owner, project) DO UPDATE SET path=?3, dev=?4, ino=?5, btime=?6,
           folder_owner=?7, generation=?8, bound_ms=?9, bound_by=?10",
        params![
            owner,
            project,
            folder.path,
            folder.dev as i64,
            folder.ino as i64,
            folder.btime,
            folder.owner,
            (expected + 1) as i64,
            now_ms as i64,
            by
        ],
    )?;
    Ok(Bound::Done(expected + 1))
}

/// A new numbered name ([`State::new_name`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewName {
    Name(String),
    /// See [`Bound::Full`].
    Full(Vec<String>),
    /// `base-N` is longer than a project name may be.
    TooLong,
    /// Every number is used by a project of the owner.
    AllUsed,
}

/// Numbered names tried for a new project (`shop-2` .. `shop-999`).
const NUMBERED: std::ops::RangeInclusive<u32> = 2..=999;

impl State {
    /// Every folder binding of one owner.
    pub fn bindings(&self, owner: u32) -> Result<Vec<Binding>> {
        let conn = lock(&self.conn);
        let mut s = conn.prepare(
            "SELECT project, path, dev, ino, btime, folder_owner, generation FROM project_folders
             WHERE owner=?1 ORDER BY project",
        )?;
        let rows = s.query_map(params![owner], binding_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// See [`bind_in`].
    pub fn bind(
        &self,
        owner: u32,
        project: &str,
        folder: &FolderId,
        expected: u64,
        by: u32,
        now_ms: u64,
    ) -> Result<Bound> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        let done = bind_in(&tx, owner, project, folder, expected, by, now_ms)?;
        tx.commit()?;
        Ok(done)
    }

    /// A person said that `folder`, so far the numbered project `from`, is
    /// project `project` (red-team F12, second half; owner 2026-12-06): in
    /// one transaction `project` is bound to it (generation still
    /// `expected`) and `from` lets go of it; without a box left, `from`'s
    /// file and decided lines go too, so it no longer counts as a kept
    /// project (RT5-1). `Changed`, nothing changed, when either binding
    /// changed meanwhile or `from` has approvals or trust of its own by now
    /// (they would be left behind).
    #[allow(clippy::too_many_arguments)]
    pub fn rebind(
        &self,
        owner: u32,
        project: &str,
        folder: &FolderId,
        expected: u64,
        from: &str,
        by: u32,
        now_ms: u64,
    ) -> Result<Bound> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        let still: Option<Binding> = tx
            .query_row(
                "SELECT project, path, dev, ino, btime, folder_owner, generation
                 FROM project_folders WHERE owner=?1 AND project=?2",
                params![owner, from],
                binding_row,
            )
            .optional()?;
        if !still.is_some_and(|b| &b.folder == folder) || own_in(&tx, owner, from)? {
            return Ok(Bound::Changed);
        }
        let done = bind_in(&tx, owner, project, folder, expected, by, now_ms)?;
        if !matches!(done, Bound::Done(_)) {
            return Ok(done);
        }
        tx.execute(
            "DELETE FROM project_folders WHERE owner=?1 AND project=?2",
            params![owner, from],
        )?;
        if !has_box_in(&tx, owner, from)? {
            forget_rows(&tx, owner, from)?;
        }
        tx.commit()?;
        Ok(done)
    }

    /// See [`own_in`].
    pub fn has_own(&self, owner: u32, project: &str) -> Result<bool> {
        Ok(own_in(&lock(&self.conn), owner, project)?)
    }

    /// The kept projects of `owner` ([`kept_projects_in`]).
    pub fn kept_projects(&self, owner: u32) -> Result<Vec<String>> {
        Ok(kept_projects_in(&lock(&self.conn), owner)?)
    }

    /// The lowest free numbered name after `base` (F3), also free for
    /// `taken` (a project history on disk), and when `folder` is given bound
    /// to it in the same transaction (F5), within the owner's limit (RT5-1).
    pub fn new_name(
        &self,
        owner: u32,
        base: &str,
        folder: Option<(&FolderId, u32, u64)>,
        taken: &dyn Fn(&str) -> bool,
    ) -> Result<NewName> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        let prefix = format!("{base}-");
        let used = names_used_in(&tx, owner, &prefix)?;
        for n in NUMBERED {
            let name = format!("{prefix}{n}");
            if !paddock_api::util::valid_name(&name) {
                return Ok(NewName::TooLong);
            }
            if used.contains(&name) || taken(&name) {
                continue;
            }
            if let Some((folder, by, now_ms)) = folder {
                match bind_in(&tx, owner, &name, folder, 0, by, now_ms)? {
                    Bound::Done(_) => tx.commit()?,
                    Bound::Changed => continue,
                    Bound::Full(kept) => return Ok(NewName::Full(kept)),
                }
            }
            return Ok(NewName::Name(name));
        }
        Ok(NewName::AllUsed)
    }

    /// Room for one more project of `owner` (RT5-1), as RT3-3 makes room
    /// for a history: when the owner keeps the most, the least recently
    /// used project without a box, a standing approval or trust is let go
    /// (its binding, file and decided lines), in one transaction. Nothing a
    /// person approved or trusted is ever let go this way.
    pub fn make_project_room(&self, owner: u32) -> Result<Room> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        let kept = kept_projects_in(&tx, owner)?;
        if owner == 0 || kept.len() < MAX_PROJECTS_PER_USER {
            return Ok(Room::Free);
        }
        let mut idle = Vec::new();
        for p in kept {
            if !has_box_in(&tx, owner, &p)? && !own_in(&tx, owner, &p)? {
                idle.push((last_use_in(&tx, owner, &p)?, p));
            }
        }
        let Some((_, project)) = idle.into_iter().min() else {
            return Ok(Room::Full);
        };
        let folder: Option<String> = tx
            .query_row(
                "SELECT path FROM project_folders WHERE owner=?1 AND project=?2",
                params![owner, project],
                |r| r.get(0),
            )
            .optional()?;
        bump(&tx, owner)?;
        tx.execute(
            "DELETE FROM project_folders WHERE owner=?1 AND project=?2",
            params![owner, project],
        )?;
        forget_rows(&tx, owner, &project)?;
        tx.commit()?;
        Ok(Room::Took { project, folder })
    }

    /// A person frees project `project` of `owner` (RT5-1): its folder
    /// binding, file, decided lines and trust are deleted and its standing
    /// approvals taken back (rows kept, TRN-3), in one transaction; a
    /// decision read before is refused at commit (F2). Refused, nothing
    /// changed, while a box of it is not removed.
    pub fn forget(&self, owner: u32, project: &str, by: u32, now_ms: u64) -> Result<Forgot> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        if has_box_in(&tx, owner, project)? {
            return Ok(Forgot::HasBoxes);
        }
        if !kept_projects_in(&tx, owner)?.iter().any(|p| p == project) {
            return Ok(Forgot::Nothing);
        }
        bump(&tx, owner)?;
        let folder: Option<String> = tx
            .query_row(
                "SELECT path FROM project_folders WHERE owner=?1 AND project=?2",
                params![owner, project],
                |r| r.get(0),
            )
            .optional()?;
        let ended = tx.execute(
            "UPDATE approvals SET revoked_by=?3, revoked_ms=?4
             WHERE owner=?1 AND project=?2 AND standing=1 AND revoked_by IS NULL",
            params![owner, project, by, now_ms as i64],
        )?;
        let trusted = tx.execute(
            "DELETE FROM trusted_apps WHERE owner=?1 AND project=?2",
            params![owner, project],
        )? > 0;
        tx.execute(
            "DELETE FROM project_folders WHERE owner=?1 AND project=?2",
            params![owner, project],
        )?;
        forget_rows(&tx, owner, project)?;
        tx.commit()?;
        Ok(Forgot::Done {
            folder,
            approvals: ended,
            trusted,
        })
    }
}

/// A network project (phase 2 design §1.5, REL-4): (owner, project) with the
/// number the core gave it (I1, never reused) and its subnet once the module
/// allocated one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetProjectRow {
    pub net_id: u32,
    pub owner: u32,
    pub project: String,
    pub subnet: Option<std::net::Ipv4Addr>,
    /// `held`, or `quarantined` once its last box was removed (I6, H6).
    pub state: String,
    pub since_ms: u64,
}

/// A box record's place in its network project (I1, I5: one per box record,
/// kept over re-runs, never reused).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetBoxRow {
    pub net_box: u32,
    pub box_id: String,
    pub net_id: u32,
    pub instance: u8,
    pub address: Option<std::net::Ipv4Addr>,
    /// `live`, `released` once the box record was removed, `free` once its
    /// address went back to the pool (I6).
    pub state: String,
    /// When it entered its state.
    pub since_ms: u64,
}

/// A stored address; one that does not read back is an error, never "none"
/// (that would let the module hand out a new one, REL-4).
fn address(text: Option<String>) -> rusqlite::Result<Option<std::net::Ipv4Addr>> {
    text.map(|t| {
        t.parse().map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })
    })
    .transpose()
}

impl State {
    pub fn net_projects(&self) -> Result<Vec<NetProjectRow>> {
        let conn = lock(&self.conn);
        let mut s = conn.prepare(
            "SELECT net_id, owner, project, subnet, state, since_ms FROM net_projects
             WHERE state != 'free' ORDER BY net_id",
        )?;
        let rows = s.query_map([], |r| {
            Ok(NetProjectRow {
                net_id: r.get(0)?,
                owner: r.get(1)?,
                project: r.get(2)?,
                subnet: address(r.get(3)?)?,
                state: r.get(4)?,
                since_ms: r.get::<_, i64>(5)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A new network project; its number is never given again.
    pub fn add_net_project(&self, owner: u32, project: &str, now_ms: u64) -> Result<u32> {
        let conn = lock(&self.conn);
        conn.execute(
            "INSERT INTO net_projects(owner, project, subnet, state, since_ms)
             VALUES(?1, ?2, NULL, 'held', ?3)",
            params![owner, project, now_ms as i64],
        )?;
        u32::try_from(conn.last_insert_rowid())
            .map_err(|_| StoreError("network project numbers are used up".into()))
    }

    pub fn set_net_project_state(&self, net_id: u32, state: &str, now_ms: u64) -> Result<()> {
        lock(&self.conn).execute(
            "UPDATE net_projects SET state=?2, since_ms=?3 WHERE net_id=?1 AND state != ?2",
            params![net_id, state, now_ms as i64],
        )?;
        Ok(())
    }

    /// Stores the module's first subnet for a project; later ones never
    /// replace it (REL-4). Returns the stored one.
    pub fn first_subnet(
        &self,
        net_id: u32,
        subnet: std::net::Ipv4Addr,
    ) -> Result<Option<std::net::Ipv4Addr>> {
        let conn = lock(&self.conn);
        conn.execute(
            "UPDATE net_projects SET subnet=?2 WHERE net_id=?1 AND subnet IS NULL",
            params![net_id, subnet.to_string()],
        )?;
        let stored: Option<Option<String>> = conn
            .query_row(
                "SELECT subnet FROM net_projects WHERE net_id=?1",
                params![net_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(address(stored.flatten())?)
    }

    pub fn net_boxes(&self) -> Result<Vec<NetBoxRow>> {
        let conn = lock(&self.conn);
        let mut s = conn.prepare(
            "SELECT net_box, box_id, net_id, instance, address, state, since_ms FROM net_boxes
             ORDER BY net_box",
        )?;
        let rows = s.query_map([], |r| {
            Ok(NetBoxRow {
                net_box: r.get(0)?,
                box_id: r.get(1)?,
                net_id: r.get(2)?,
                instance: r.get(3)?,
                address: address(r.get(4)?)?,
                state: r.get(5)?,
                since_ms: r.get::<_, i64>(6)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The box record's number, made on first use (I5: kept over re-runs).
    pub fn net_box_for(&self, box_id: &str, net_id: u32, now_ms: u64) -> Result<u32> {
        let conn = lock(&self.conn);
        conn.execute(
            "INSERT INTO net_boxes(box_id, net_id, instance, address, state, since_ms)
             VALUES(?1, ?2, 0, NULL, 'live', ?3) ON CONFLICT(box_id) DO NOTHING",
            params![box_id, net_id, now_ms as i64],
        )?;
        let (net_box, held_by, state): (u32, u32, String) = conn.query_row(
            "SELECT net_box, net_id, state FROM net_boxes WHERE box_id=?1",
            params![box_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if held_by != net_id {
            return Err(StoreError(format!(
                "box {box_id} is already in network project {held_by}"
            )));
        }
        // Its address may be someone else's now (I6).
        if state == "free" {
            return Err(StoreError(format!(
                "box {box_id}'s network number was given back"
            )));
        }
        conn.execute(
            "UPDATE net_boxes SET state='live', since_ms=?2 WHERE net_box=?1 AND state='released'",
            params![net_box, now_ms as i64],
        )?;
        Ok(net_box)
    }

    /// Stores the module's first address for a box; later ones never
    /// replace it. Returns the stored one.
    pub fn first_address(
        &self,
        net_box: u32,
        address_: std::net::Ipv4Addr,
    ) -> Result<Option<std::net::Ipv4Addr>> {
        let conn = lock(&self.conn);
        conn.execute(
            "UPDATE net_boxes SET address=?2 WHERE net_box=?1 AND address IS NULL",
            params![net_box, address_.to_string()],
        )?;
        let stored: Option<Option<String>> = conn
            .query_row(
                "SELECT address FROM net_boxes WHERE net_box=?1",
                params![net_box],
                |r| r.get(0),
            )
            .optional()?;
        Ok(address(stored.flatten())?)
    }

    pub fn release_net_box(&self, box_id: &str, now_ms: u64) -> Result<()> {
        lock(&self.conn).execute(
            "UPDATE net_boxes SET state='released', since_ms=?2 WHERE box_id=?1 AND state='live'",
            params![box_id, now_ms as i64],
        )?;
        Ok(())
    }

    /// I6 (a), (b): a number released at or before `cutoff_ms` whose Detach
    /// succeeded gives its address back to the pool. Checked again here, in
    /// one statement. True when it was freed now.
    pub fn free_net_box(&self, net_box: u32, cutoff_ms: u64, now_ms: u64) -> Result<bool> {
        let changed = lock(&self.conn).execute(
            "UPDATE net_boxes SET state='free', since_ms=?3
             WHERE net_box=?1 AND state='released' AND since_ms<=?2
               AND NOT EXISTS (SELECT 1 FROM net_attached a WHERE a.net_box=?1)",
            params![net_box, cutoff_ms as i64, now_ms as i64],
        )?;
        Ok(changed == 1)
    }

    /// I6, H6: a project quarantined at or before `cutoff_ms`, every number
    /// of it free, gives its subnet back and no longer counts. True when it
    /// was freed now.
    pub fn free_net_project(&self, net_id: u32, cutoff_ms: u64, now_ms: u64) -> Result<bool> {
        let changed = lock(&self.conn).execute(
            "UPDATE net_projects SET state='free', since_ms=?3
             WHERE net_id=?1 AND state='quarantined' AND since_ms<=?2
               AND NOT EXISTS (SELECT 1 FROM net_boxes b WHERE b.net_id=?1 AND b.state != 'free')",
            params![net_id, cutoff_ms as i64, now_ms as i64],
        )?;
        Ok(changed == 1)
    }

    /// Notes that the module may hold `key` from now on, before anything is
    /// sent (REL-4): it stays noted until a `Detach` of it succeeded, so that
    /// one missed while the module or the core was away is still sent.
    pub fn mark_attached(&self, key: &paddock_api::plugin::NetKey, now_ms: u64) -> Result<()> {
        lock(&self.conn).execute(
            "INSERT INTO net_attached(net_box, net_id, instance, since_ms) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(net_box) DO NOTHING",
            params![key.net_box, key.net_id, key.instance, now_ms as i64],
        )?;
        Ok(())
    }

    /// A `Detach` of `key` succeeded.
    pub fn unmark_attached(&self, key: &paddock_api::plugin::NetKey) -> Result<()> {
        lock(&self.conn).execute(
            "DELETE FROM net_attached WHERE net_box=?1",
            params![key.net_box],
        )?;
        Ok(())
    }

    /// Every key the module may still hold, oldest first.
    pub fn attached_keys(&self) -> Result<Vec<paddock_api::plugin::NetKey>> {
        let conn = lock(&self.conn);
        let mut s =
            conn.prepare("SELECT net_box, net_id, instance FROM net_attached ORDER BY net_box")?;
        let rows = s.query_map([], |r| {
            Ok(paddock_api::plugin::NetKey {
                net_box: r.get(0)?,
                net_id: r.get(1)?,
                instance: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn declaration(&self, owner: u32, project: &str) -> Result<Option<String>> {
        Ok(lock(&self.conn)
            .query_row(
                "SELECT content FROM net_declarations WHERE owner=?1 AND project=?2",
                params![owner, project],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// A project's file and the decisions about its lines, read together
    /// (one snapshot): never a new file with the earlier decisions, in which
    /// its new `needs` lines would count as open (audit item 3, FAIL-2).
    /// Files are stored only with their decisions ([`State::decide_lines`]).
    pub fn declaration_with_lines(
        &self,
        owner: u32,
        project: &str,
    ) -> Result<(Option<String>, Vec<NetLineRow>)> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        let content = tx
            .query_row(
                "SELECT content FROM net_declarations WHERE owner=?1 AND project=?2",
                params![owner, project],
                |r| r.get(0),
            )
            .optional()?;
        let lines = {
            let mut s = tx.prepare(
                "SELECT owner, project, box, line, open, how, by_uid, claimed, at_ms FROM net_lines
                 WHERE owner=?1 AND project=?2 ORDER BY box, line",
            )?;
            let rows = s.query_map(params![owner, project], line_row)?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        tx.commit()?;
        Ok((content, lines))
    }
}

/// The durable state of the core.
pub struct State {
    conn: Mutex<Connection>,
}

impl State {
    pub fn open(path: &Path) -> Result<State> {
        let conn = open(path, STATE_SCHEMA, true)?;
        add_columns(&conn)?;
        Ok(State {
            conn: Mutex::new(conn),
        })
    }

    pub fn save_box(&self, row: &BoxRow) -> Result<()> {
        lock(&self.conn).execute(
            "INSERT INTO boxes(id, project, name, removed_ms, data) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(id) DO UPDATE SET removed_ms=?4, data=?5",
            params![
                row.id,
                row.project,
                row.name,
                row.removed_ms.map(|v| v as i64),
                serde_json::to_string(row)?
            ],
        )?;
        Ok(())
    }

    fn query_boxes(&self, filter: &str, args: impl rusqlite::Params) -> Result<Vec<BoxRow>> {
        let conn = lock(&self.conn);
        let mut statement = conn.prepare(&format!(
            "SELECT data FROM boxes WHERE {filter} ORDER BY project, name"
        ))?;
        let rows = statement.query_map(args, |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    /// Boxes that have not been removed.
    pub fn boxes(&self) -> Result<Vec<BoxRow>> {
        self.query_boxes("removed_ms IS NULL", [])
    }

    /// Boxes removed at or after `since_ms`.
    pub fn removed_boxes(&self, since_ms: u64) -> Result<Vec<BoxRow>> {
        self.query_boxes("removed_ms >= ?1", params![since_ms as i64])
    }

    pub fn find(&self, id: &str) -> Result<Option<BoxRow>> {
        Ok(self.query_boxes("id = ?1", params![id])?.pop())
    }

    pub fn save_run(&self, box_id: &str, run: &RunRecord) -> Result<()> {
        lock(&self.conn).execute(
            "INSERT INTO runs(run, box_id, started_ms, data) VALUES(?1,?2,?3,?4)
             ON CONFLICT(run) DO UPDATE SET data=?4",
            params![
                run.run,
                box_id,
                run.started_ms as i64,
                serde_json::to_string(run)?
            ],
        )?;
        Ok(())
    }

    pub fn run(&self, run: &str) -> Result<Option<RunRecord>> {
        let data: Option<String> = lock(&self.conn)
            .query_row("SELECT data FROM runs WHERE run=?1", params![run], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(data.map(|d| serde_json::from_str(&d)).transpose()?)
    }

    /// The newest run of a box that has ended.
    pub fn last_ended_run(&self, box_id: &str) -> Result<Option<RunRecord>> {
        let conn = lock(&self.conn);
        let mut statement =
            conn.prepare("SELECT data FROM runs WHERE box_id=?1 ORDER BY started_ms DESC")?;
        let rows = statement.query_map(params![box_id], |r| r.get::<_, String>(0))?;
        for row in rows {
            let run: RunRecord = serde_json::from_str(&row?)?;
            if run.exit.is_some() {
                return Ok(Some(run));
            }
        }
        Ok(None)
    }

    /// Log lines lost over all kept runs of a box.
    pub fn lines_lost(&self, box_id: &str) -> Result<u64> {
        let conn = lock(&self.conn);
        let mut statement = conn.prepare("SELECT data FROM runs WHERE box_id=?1")?;
        let rows = statement.query_map(params![box_id], |r| r.get::<_, String>(0))?;
        let mut total = 0;
        for row in rows {
            total += serde_json::from_str::<RunRecord>(&row?)?.lines_lost;
        }
        Ok(total)
    }

    pub fn remember_request(
        &self,
        uid: u32,
        request_id: &str,
        box_id: &str,
        timings: &StartTimings,
        now_ms: u64,
    ) -> Result<()> {
        lock(&self.conn).execute(
            "INSERT OR REPLACE INTO requests(uid, request_id, box_id, timings, time_ms)
             VALUES(?1,?2,?3,?4,?5)",
            params![
                uid,
                request_id,
                box_id,
                serde_json::to_string(timings)?,
                now_ms as i64
            ],
        )?;
        Ok(())
    }

    pub fn request(&self, uid: u32, request_id: &str) -> Result<Option<(String, StartTimings)>> {
        let found: Option<(String, String)> = lock(&self.conn)
            .query_row(
                "SELECT box_id, timings FROM requests WHERE uid=?1 AND request_id=?2",
                params![uid, request_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        found
            .map(|(id, t)| Ok((id, serde_json::from_str(&t)?)))
            .transpose()
    }

    /// Retention of run records (DESIGN §4.3 step 8): records older than
    /// `before_ms` are deleted, except the latest run of each present box.
    /// Removed boxes disappear once their records have.
    pub fn purge(&self, before_ms: u64) -> Result<()> {
        let conn = lock(&self.conn);
        let before = before_ms as i64;
        conn.execute(
            "DELETE FROM runs WHERE started_ms < ?1 AND run NOT IN (
               SELECT r.run FROM runs r JOIN boxes b ON b.id = r.box_id
               WHERE b.removed_ms IS NULL AND r.started_ms =
                 (SELECT MAX(started_ms) FROM runs WHERE box_id = b.id))
             AND box_id NOT IN (SELECT id FROM boxes WHERE removed_ms >= ?1)",
            params![before],
        )?;
        conn.execute("DELETE FROM boxes WHERE removed_ms < ?1", params![before])?;
        conn.execute("DELETE FROM requests WHERE time_ms < ?1", params![before])?;
        Ok(())
    }

    /// Keeps only the newest run record of a box being removed.
    pub fn keep_last_run_only(&self, box_id: &str) -> Result<()> {
        lock(&self.conn).execute(
            "DELETE FROM runs WHERE box_id=?1 AND run NOT IN (
               SELECT run FROM runs WHERE box_id=?1 ORDER BY started_ms DESC LIMIT 1)",
            params![box_id],
        )?;
        Ok(())
    }
}

const DAY_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, time INTEGER NOT NULL, project TEXT NOT NULL, box_id TEXT NOT NULL,
  box TEXT NOT NULL, kind TEXT NOT NULL, reason TEXT NOT NULL, class TEXT NOT NULL,
  suggested_fix TEXT NOT NULL, requires_human INTEGER NOT NULL, source TEXT NOT NULL,
  dedupe TEXT UNIQUE);
CREATE INDEX IF NOT EXISTS events_by_box ON events(box_id, id);
CREATE TABLE IF NOT EXISTS logs(
  id INTEGER PRIMARY KEY, run TEXT NOT NULL, seq INTEGER NOT NULL, box_id TEXT NOT NULL,
  time INTEGER NOT NULL, stream INTEGER NOT NULL, text TEXT NOT NULL, UNIQUE(run, seq));
CREATE INDEX IF NOT EXISTS logs_by_box ON logs(box_id, id);
CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5(text, content='logs', content_rowid='id');
CREATE TRIGGER IF NOT EXISTS logs_added AFTER INSERT ON logs BEGIN
  INSERT INTO logs_fts(rowid, text) VALUES (new.id, new.text);
END;
CREATE TRIGGER IF NOT EXISTS logs_deleted AFTER DELETE ON logs BEGIN
  INSERT INTO logs_fts(logs_fts, rowid, text) VALUES ('delete', old.id, old.text);
END;
";

/// Opens a day file for writing.
pub fn open_day(path: &Path) -> Result<Connection> {
    open(path, DAY_SCHEMA, false)
}

/// How many log lines and events a day file holds.
pub fn day_counts(path: &Path) -> Result<(u64, u64)> {
    Ok(open_day(path)?.query_row(
        "SELECT (SELECT COUNT(*) FROM logs), (SELECT COUNT(*) FROM events)",
        [],
        |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
    )?)
}

/// Per box: (log lines, events) among the `first` oldest rows of each table
/// of a day (all when `None`), and the box's name if an event gives it.
/// Counted before history is removed for size, so that each box can be told
/// what it lost (code review 13).
pub fn box_counts(
    conn: &Connection,
    first: Option<(u64, u64)>,
) -> Result<std::collections::BTreeMap<String, (u64, u64, String)>> {
    let (lines_limit, events_limit) = first.map_or((-1, -1), |(l, e)| (l as i64, e as i64));
    let mut counts = std::collections::BTreeMap::<String, (u64, u64, String)>::new();
    let mut lines = conn.prepare(
        "SELECT box_id, COUNT(*) FROM (SELECT box_id FROM logs ORDER BY id LIMIT ?1)
           GROUP BY box_id",
    )?;
    for row in lines.query_map(params![lines_limit], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
    })? {
        let (id, n) = row?;
        counts.entry(id).or_default().0 += n;
    }
    let mut events = conn.prepare(
        "SELECT box_id, COUNT(*), MAX(box) FROM (SELECT box_id, box FROM events ORDER BY id
           LIMIT ?1) GROUP BY box_id",
    )?;
    for row in events.query_map(params![events_limit], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        ))
    })? {
        let (id, n, name) = row?;
        let entry = counts.entry(id).or_default();
        entry.1 += n;
        entry.2 = name;
    }
    Ok(counts)
}

pub fn insert_line(conn: &Connection, box_id: &str, line: &LogLine) -> Result<()> {
    // Ignoring a repeat makes redelivery after a reconnect harmless (REL-3).
    conn.prepare_cached(
        "INSERT OR IGNORE INTO logs(run, seq, box_id, time, stream, text)
         VALUES(?1,?2,?3,?4,?5,?6)",
    )?
    .execute(params![
        line.run,
        line.seq as i64,
        box_id,
        line.time as i64,
        i64::from(line.stream == Stream::Stderr),
        line.text
    ])?;
    Ok(())
}

fn class_name(class: Class) -> Result<String> {
    Ok(serde_json::to_string(&class)?)
}

pub fn insert_event(
    conn: &Connection,
    box_id: &str,
    event: &Event,
    dedupe: Option<&str>,
) -> Result<()> {
    conn.prepare_cached(
        "INSERT OR IGNORE INTO events(id, time, project, box_id, box, kind, reason, class,
           suggested_fix, requires_human, source, dedupe)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
    )?
    .execute(params![
        event.id as i64,
        event.time as i64,
        event.project,
        box_id,
        event.box_name,
        event.kind.name(),
        event.reason,
        class_name(event.class)?,
        event.suggested_fix,
        event.requires_human,
        event.source_component,
        dedupe
    ])?;
    Ok(())
}

/// The day files of the store: `<root>/<owner uid>/<project>/<day>.db`.
/// History is kept per owner and project (DESIGN §7.2 read with §6.2,
/// red-team RT2-1): users who use the same project name (every user's
/// default is `default`) share no file and no size limit, so one user's
/// boxes can never fill or push out another user's history.
#[derive(Clone)]
pub struct LogFiles {
    root: PathBuf,
}

/// One project history of an owner (see [`LogFiles::box_projects_of`]).
#[derive(Debug, Clone, PartialEq)]
pub struct HeldProject {
    pub name: String,
    /// The newest day file's name; `None` for a history made for a new box
    /// that has nothing in it yet.
    pub newest_day: Option<String>,
    /// When anything in it was last written.
    pub written: std::time::SystemTime,
}

/// Whether a name is a user id, as the owner folders are named.
fn owner_folder(name: &str) -> Option<u32> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    name.parse().ok()
}

impl LogFiles {
    pub fn new(root: PathBuf) -> LogFiles {
        LogFiles { root }
    }

    pub fn project_dir(&self, owner: u32, project: &str) -> PathBuf {
        self.root.join(owner.to_string()).join(project)
    }

    /// Every (owner, project) that has history.
    pub fn projects(&self) -> Result<Vec<(u32, String)>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(owner) = name.to_str().and_then(owner_folder) else {
                continue;
            };
            if !entry.file_type()?.is_dir() {
                continue;
            }
            for project in fs::read_dir(entry.path())? {
                let project = project?;
                if project.file_type()?.is_dir() {
                    out.push((owner, project.file_name().to_string_lossy().into_owned()));
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// The projects of one owner.
    pub fn projects_of(&self, owner: u32) -> Result<Vec<(u32, String)>> {
        Ok(self
            .projects()?
            .into_iter()
            .filter(|(o, _)| *o == owner)
            .collect())
    }

    /// The box projects (not `_clients` or `_core`) one owner has history
    /// of, so that the per-user limit on projects can be held for history
    /// too (RT3-3).
    pub fn box_projects_of(&self, owner: u32) -> Result<Vec<HeldProject>> {
        let entries = match fs::read_dir(self.root.join(owner.to_string())) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('_') || !entry.file_type()?.is_dir() {
                continue;
            }
            let newest_day = self
                .days(owner, &name)?
                .last()
                .and_then(|p| p.file_stem())
                .map(|s| s.to_string_lossy().into_owned());
            // Day files and their write-ahead logs; a file deleted while
            // looked at is left out.
            let mut written = std::time::SystemTime::UNIX_EPOCH;
            for file in fs::read_dir(entry.path())? {
                match file.and_then(|f| f.metadata()).and_then(|m| m.modified()) {
                    Ok(at) => written = written.max(at),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            out.push(HeldProject {
                name,
                newest_day,
                written,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Moves history kept by an earlier version (one folder per project
    /// name, shared by all users) into root's history: its files mix users,
    /// so only root may read them now. Answers the projects moved, which the
    /// caller reports (FAIL-4: nothing disappears silently).
    pub fn adopt_shared_history(&self) -> Result<Vec<String>> {
        let mut old = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            // An owner folder holds folders only; an earlier project
            // folder holds day files, whatever its name.
            let mut has_days = false;
            for inner in fs::read_dir(entry.path())? {
                has_days |= inner?.path().extension().is_some_and(|x| x == "db");
            }
            if owner_folder(&name).is_none() || has_days {
                old.push(name);
            }
        }
        old.sort();
        let mut moved = Vec::new();
        for name in old {
            // Moved aside first: an earlier project may be called "0".
            let aside = self.root.join(format!(".earlier-{name}"));
            fs::rename(self.root.join(&name), &aside)?;
            let into = self.root.join("0");
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&into)?;
            let target = into.join(&name);
            if target.exists() {
                return Err(StoreError(format!(
                    "earlier history of project {name} could not be moved: {} exists; it is \
                     kept in {}",
                    target.display(),
                    aside.display()
                )));
            }
            fs::rename(&aside, &target)?;
            moved.push(name);
        }
        Ok(moved)
    }

    /// Day files of a project, oldest first.
    pub fn days(&self, owner: u32, project: &str) -> Result<Vec<PathBuf>> {
        let entries = match fs::read_dir(self.project_dir(owner, project)) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "db") {
                out.push(path);
            }
        }
        out.sort();
        Ok(out)
    }

    /// Opens a listed day file to read. `None` when it holds nothing to
    /// read: retention deleted it after it was listed, or the writer is
    /// creating it and its tables (made in one transaction) are not there yet.
    fn reader(path: &Path) -> Result<Option<Connection>> {
        let opened = (|| -> Result<Option<Connection>> {
            let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            conn.busy_timeout(Duration::from_secs(5))?;
            let tables: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'events'",
                [],
                |r| r.get(0),
            )?;
            Ok((tables > 0).then_some(conn))
        })();
        Ok(skip_if_deleted(path, opened)?.flatten())
    }

    /// The events of one day file, newest first, at most `limit`.
    fn day_events(path: &Path, box_id: Option<&str>, limit: u32) -> Result<Vec<(String, Event)>> {
        let Some(conn) = Self::reader(path)? else {
            return Ok(Vec::new());
        };
        let mut statement = conn.prepare(
            "SELECT id, time, project, box, kind, reason, class, suggested_fix,
               requires_human, source, box_id
             FROM events WHERE ?1 IS NULL OR box_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![box_id, limit], |r| {
            Ok((
                r.get::<_, String>(10)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(6)?,
                Event {
                    id: r.get::<_, i64>(0)? as u64,
                    time: r.get::<_, i64>(1)? as u64,
                    project: r.get(2)?,
                    box_name: r.get(3)?,
                    kind: Kind::CoreError,
                    reason: r.get(5)?,
                    class: Class::None,
                    suggested_fix: r.get(7)?,
                    requires_human: r.get(8)?,
                    source_component: r.get(9)?,
                },
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, kind, class, mut event) = row?;
            event.kind = Kind::from_name(&kind)
                .ok_or_else(|| StoreError(format!("unknown event kind {kind}")))?;
            event.class = serde_json::from_str(&class)?;
            out.push((id, event));
        }
        Ok(out)
    }

    /// Calls `each` with the log lines of a box in the order they arrived, in
    /// batches. `tail` limits to the newest lines; `search` to lines
    /// containing a phrase.
    pub fn lines(
        &self,
        owner: u32,
        project: &str,
        box_id: &str,
        tail: Option<u32>,
        search: Option<&str>,
        mut each: impl FnMut(Vec<LogLine>) -> bool,
    ) -> Result<()> {
        const BATCH: i64 = 500;
        // The search words are one literal phrase, not a query language.
        let phrase = search.map(|s| format!("\"{}\"", s.replace('"', "\"\"")));
        let filter = if phrase.is_some() {
            "box_id = ?1 AND id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH ?2)"
        } else {
            "box_id = ?1 AND ?2 IS NULL"
        };
        // For a tail: walk back from the newest file to find where to begin.
        let days = self.days(owner, project)?;
        let mut start: Vec<(PathBuf, i64)> = Vec::new();
        let mut wanted = tail.map(i64::from);
        for path in days.iter().rev() {
            let first_id = match wanted {
                None => 0,
                Some(0) => break,
                Some(n) => {
                    let read = || -> Result<Vec<i64>> {
                        let Some(conn) = Self::reader(path)? else {
                            return Ok(Vec::new());
                        };
                        let mut statement = conn.prepare(&format!(
                            "SELECT id FROM logs WHERE {filter} ORDER BY id DESC LIMIT ?3"
                        ))?;
                        let ids = statement
                            .query_map(params![box_id, phrase, n], |r| r.get::<_, i64>(0))?
                            .collect::<std::result::Result<Vec<_>, _>>()?;
                        Ok(ids)
                    };
                    let Some(ids) = skip_if_deleted(path, read())? else {
                        continue;
                    };
                    wanted = Some(n - ids.len() as i64);
                    match ids.last() {
                        Some(oldest) => oldest - 1,
                        None => continue,
                    }
                }
            };
            start.push((path.clone(), first_id));
        }
        for (path, mut after) in start.into_iter().rev() {
            let Some(conn) = Self::reader(&path)? else {
                continue;
            };
            let prepared = conn
                .prepare(&format!(
                    "SELECT id, run, seq, time, stream, text FROM logs
                     WHERE {filter} AND id > ?3 ORDER BY id LIMIT ?4"
                ))
                .map_err(StoreError::from);
            let Some(mut statement) = skip_if_deleted(&path, prepared)? else {
                continue;
            };
            loop {
                let mut page = || -> Result<Vec<(i64, LogLine)>> {
                    let rows = statement
                        .query_map(params![box_id, phrase, after, BATCH], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                LogLine {
                                    run: r.get(1)?,
                                    seq: r.get::<_, i64>(2)? as u64,
                                    time: r.get::<_, i64>(3)? as u64,
                                    stream: if r.get::<_, i64>(4)? == 0 {
                                        Stream::Stdout
                                    } else {
                                        Stream::Stderr
                                    },
                                    text: r.get(5)?,
                                },
                            ))
                        })?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    Ok(rows)
                };
                // A day deleted part way through gives no more lines.
                let Some(rows) = skip_if_deleted(&path, page())? else {
                    break;
                };
                let Some((last, _)) = rows.last() else {
                    break;
                };
                after = *last;
                if !each(rows.into_iter().map(|(_, l)| l).collect()) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// The newest `limit` events, oldest first. `box_id` of `None` means all
    /// boxes of the projects, each given as (owner, project).
    pub fn events(
        &self,
        projects: &[(u32, String)],
        box_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<(String, Event)>> {
        let mut found: Vec<(String, Event)> = Vec::new();
        for (owner, project) in projects {
            let mut count = 0;
            for path in self.days(*owner, project)?.iter().rev() {
                if count >= limit {
                    break;
                }
                let read = Self::day_events(path, box_id, limit - count);
                let Some(rows) = skip_if_deleted(path, read)? else {
                    continue;
                };
                for row in rows {
                    found.push(row);
                    count += 1;
                }
            }
        }
        found.sort_by_key(|(_, e)| e.id);
        let skip = found.len().saturating_sub(limit as usize);
        Ok(found.split_off(skip))
    }
}

/// A day file can be deleted by retention between being listed and being
/// read (the writer thread runs retention while `logs`, `events` and `why`
/// read). Its history is then gone and was reported as `logs.lost`, so the
/// read goes on without it instead of failing the user's request (FAIL-1,
/// FAIL-4). Any other failure, or a failure with the file still there, is
/// returned as before.
fn skip_if_deleted<T>(path: &Path, result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) => match fs::symlink_metadata(path) {
            Err(m) if m.kind() == io::ErrorKind::NotFound => Ok(None),
            _ => Err(e),
        },
    }
}

/// Bytes used by a day file and its companions.
pub fn file_size(path: &Path) -> Result<u64> {
    let mut total = 0;
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        match fs::metadata(&name) {
            Ok(m) => total += m.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(total)
}

pub fn delete_file(path: &Path) -> Result<()> {
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        match fs::remove_file(&name) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use paddock_api::{Limits, RestartPolicy, Tier};

    pub(crate) fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "glassbox-{name}-{}",
            paddock_api::util::random_id(6).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn row(id: &str, name: &str) -> BoxRow {
        BoxRow {
            id: id.into(),
            project: "p".into(),
            name: name.into(),
            owner_uid: 1,
            owner_gid: 1,
            owner_role: Role::Human,
            spec: RunSpec {
                name: name.into(),
                project: "p".into(),
                source: "/s".into(),
                command: vec!["x".into()],
                programs: vec![],
                packages: vec![],
                libraries: vec![],
                env: vec![],
                port: None,
                restart: RestartPolicy::Never,
                limits: Limits::default(),
                untrusted: false,
                detected: String::new(),
                warnings: vec![],
                project_file: None,
                answers: Vec::new(),
                same_as: None,
                build: None,
                builds_for: None,
            },
            state: BoxState::Running,
            wanted: true,
            restarts: 0,
            failures: 0,
            next_restart_ms: 0,
            slot: 0,
            run: None,
            closure: None,
            tier: TierInfo {
                tier: Tier::Namespace,
                intended: Tier::Namespace,
                weaker_because: vec![],
            },
            problem: None,
            created_ms: 0,
            removed_ms: None,
        }
    }

    fn run(id: &str, started_ms: u64) -> RunRecord {
        RunRecord {
            run: id.into(),
            started_ms,
            exit: None,
            lines_total: 3,
            lines_lost: 1,
            last_lines: vec![],
            crash_reports: vec![],
            timings: StartTimings::default(),
        }
    }

    #[test]
    fn an_assignment_has_one_user_and_moving_it_decides_both_again() {
        // I7: one user per name or port; REL-3; red-team F2 (epochs).
        let dir = temp("ingress");
        let state = State::open(&dir.join("state.db")).unwrap();
        assert_eq!(
            state.set_ingress("a.example.com", Some(5), 0, 1).unwrap(),
            None
        );
        let (e5, e6) = (state.epoch(5).unwrap(), state.epoch(6).unwrap());
        assert_eq!(
            state.set_ingress("a.example.com", Some(5), 0, 2).unwrap(),
            Some(5)
        );
        assert_eq!(
            state.epoch(5).unwrap(),
            e5,
            "nothing changed: no new decision"
        );
        assert_eq!(
            state.set_ingress("a.example.com", Some(6), 0, 3).unwrap(),
            Some(5)
        );
        assert!(state.epoch(5).unwrap() > e5 && state.epoch(6).unwrap() > e6);
        state.set_ingress("2222/tcp", Some(5), 0, 4).unwrap();
        let rows = state.ingress_assignments().unwrap();
        let shown: Vec<(&str, u32)> = rows.iter().map(|r| (r.what.as_str(), r.uid)).collect();
        assert_eq!(shown, [("2222/tcp", 5), ("a.example.com", 6)]);
        assert_eq!(
            state.set_ingress("a.example.com", None, 0, 5).unwrap(),
            Some(6)
        );
        assert_eq!(
            state.set_ingress("a.example.com", None, 0, 6).unwrap(),
            None
        );
        assert_eq!(state.ingress_assignments().unwrap().len(), 1);
        drop(state);
        let state = State::open(&dir.join("state.db")).unwrap();
        assert_eq!(
            state.ingress_assignments().unwrap()[0].uid,
            5,
            "kept (REL-4)"
        );
    }

    #[test]
    fn state_survives_reopening_and_names_are_unique() {
        let dir = temp("state");
        let state = State::open(&dir.join("state.db")).unwrap();
        state.save_box(&row("a", "web")).unwrap();
        state.save_box(&row("a", "web")).unwrap();
        assert!(state.save_box(&row("b", "web")).is_err());
        drop(state);
        let state = State::open(&dir.join("state.db")).unwrap();
        assert_eq!(state.boxes().unwrap().len(), 1);
        let mut gone = row("a", "web");
        gone.removed_ms = Some(100);
        state.save_box(&gone).unwrap();
        state.save_box(&row("b", "web")).unwrap();
        assert_eq!(state.boxes().unwrap()[0].id, "b");
        assert_eq!(state.removed_boxes(50).unwrap().len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn settings_and_trust_are_per_user_and_survive_a_reopen() {
        // §4.4 setting, §4.7 trust bound to one folder (O6), REL-4.
        let dir = temp("settings");
        let path = dir.join("state.db");
        let state = State::open(&path).unwrap();
        assert!(!state.ask_first(5).unwrap(), "allow as written by default");
        state.set_ask_first(5, true, Role::Human, 1).unwrap();
        let t = TrustRow {
            owner: 5,
            project: "shop".into(),
            folder_path: "/home/u/shop".into(),
            folder_dev: 1,
            folder_ino: 2,
            set_by_uid: 5,
            claimed: Role::Human,
            at_ms: 3,
        };
        state.set_trust(&t).unwrap();
        let moved = TrustRow {
            folder_path: "/home/u/shop2".into(),
            folder_ino: 9,
            ..t.clone()
        };
        state.set_trust(&moved).unwrap();
        drop(state);
        let state = State::open(&path).unwrap();
        assert!(state.ask_first(5).unwrap());
        assert!(!state.ask_first(6).unwrap(), "another user's own");
        assert_eq!(
            state.trust(5, "shop").unwrap(),
            Some(moved),
            "one folder per app"
        );
        assert_eq!(state.trust(6, "shop").unwrap(), None);
        assert!(state
            .remove_trust(5, "shop", "trusted app", 1)
            .unwrap()
            .is_some());
        assert!(state
            .remove_trust(5, "shop", "trusted app", 1)
            .unwrap()
            .is_none());
        assert_eq!(state.trust(5, "shop").unwrap(), None);
    }

    #[test]
    fn an_agent_approval_is_revoked_with_the_lines_it_opened() {
        // §4.8, O9, REL-3: the newest row decides; only its lines close.
        let dir = temp("agents");
        let state = State::open(&dir.join("state.db")).unwrap();
        assert_eq!(state.agent_approval(7).unwrap(), None);
        assert!(state.approve_agent(7, 0, 1).unwrap());
        assert!(!state.approve_agent(7, 0, 2).unwrap(), "once");
        assert_eq!(state.agent_approval(7).unwrap(), Some((0, 1)));
        assert_eq!(state.approved_agents().unwrap(), vec![(7, 0, 1)]);
        let line = |owner, text: &str, how: &str| NetLineRow {
            owner,
            project: "p".into(),
            box_name: "web".into(),
            line: text.into(),
            open: true,
            how: how.into(),
            by_uid: Some(0),
            claimed: Some(Role::Human),
            at_ms: 1,
        };
        state
            .decide_lines(
                7,
                "p",
                None,
                &[
                    line(7, "egress a.x.com:443/tcp", "approved agent"),
                    line(7, "egress b.x.com:443/tcp", "approve command"),
                ],
                &[],
                state.epoch(7).unwrap(),
            )
            .unwrap();
        state
            .decide_lines(
                8,
                "p",
                None,
                &[line(8, "egress a.x.com:443/tcp", "approved agent")],
                &[],
                state.epoch(8).unwrap(),
            )
            .unwrap();
        let closed = state
            .revoke_agent(7, 0, "approved agent", 5)
            .unwrap()
            .unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].line, "egress a.x.com:443/tcp");
        let lines = state.net_lines().unwrap();
        let open: Vec<(u32, &str, bool, &str)> = lines
            .iter()
            .map(|l| (l.owner, l.line.as_str(), l.open, l.how.as_str()))
            .collect();
        assert_eq!(
            open,
            [
                (7, "egress a.x.com:443/tcp", false, "approved agent"),
                (7, "egress b.x.com:443/tcp", true, "approve command"),
                (8, "egress a.x.com:443/tcp", true, "approved agent"),
            ]
        );
        assert_eq!(state.agent_approval(7).unwrap(), None);
        assert!(state.approved_agents().unwrap().is_empty());
        assert_eq!(state.revoke_agent(7, 0, "approved agent", 6).unwrap(), None);
        assert!(state.approve_agent(7, 0, 9).unwrap(), "approved again");
        assert_eq!(state.agent_approval(7).unwrap(), Some((0, 9)));
    }

    #[test]
    fn a_decision_read_before_a_revoke_cannot_reopen_what_it_closed() {
        // Red-team F2 (TRN-3, O9, FAIL-2): a run or apply in flight read the
        // approval, the revoke committed, then the run committed.
        let dir = temp("stale");
        let state = State::open(&dir.join("state.db")).unwrap();
        let open = NetLineRow {
            owner: 7,
            project: "p".into(),
            box_name: "web".into(),
            line: "egress a.x.com:443/tcp".into(),
            open: true,
            how: "approved agent".into(),
            by_uid: Some(0),
            claimed: Some(Role::Human),
            at_ms: 1,
        };
        assert!(state.approve_agent(7, 0, 1).unwrap());
        let basis = state.epoch(7).unwrap();
        assert!(state
            .decide_lines(7, "p", None, std::slice::from_ref(&open), &[], basis)
            .unwrap());
        // The next decision reads, then the agent is revoked.
        let basis = state.epoch(7).unwrap();
        state
            .revoke_agent(7, 0, "approved agent", 2)
            .unwrap()
            .unwrap();
        assert!(
            !state
                .decide_lines(7, "p", None, std::slice::from_ref(&open), &[], basis)
                .unwrap(),
            "refused: decided on an approval revoked since"
        );
        assert!(!state.net_lines().unwrap()[0].open, "still closed");
        // Every other writer of what decisions read counts too; another
        // owner's changes do not.
        let folder = FolderId {
            path: "/a".into(),
            dev: 1,
            ino: 2,
            btime: None,
            owner: 7,
        };
        let generation = std::cell::Cell::new(0);
        let writers: [&dyn Fn(); 7] = [
            &|| state.set_ask_first(7, true, Role::Human, 3).unwrap(),
            // Which folder the approvals reach (review 2026-12-06 note).
            &|| {
                let Bound::Done(g) = state.bind(7, "p", &folder, generation.get(), 7, 3).unwrap()
                else {
                    panic!("not bound")
                };
                generation.set(g);
            },
            &|| {
                state
                    .set_trust(&TrustRow {
                        owner: 7,
                        project: "p".into(),
                        folder_path: "/a".into(),
                        folder_dev: 1,
                        folder_ino: 2,
                        set_by_uid: 7,
                        claimed: Role::Human,
                        at_ms: 3,
                    })
                    .unwrap()
            },
            &|| {
                state.remove_trust(7, "p", "trusted app", 4).unwrap();
            },
            &|| {
                state.approve_agent(7, 0, 5).unwrap();
            },
            &|| state.approve_line(&open, &approval_row()).unwrap(),
            &|| {
                let basis = state.epoch(7).unwrap();
                assert!(state.decide_lines(7, "p", None, &[], &[], basis).unwrap());
            },
        ];
        for (n, write) in writers.iter().enumerate() {
            let basis = state.epoch(7).unwrap();
            state.set_ask_first(8, true, Role::Human, 3).unwrap();
            assert_eq!(state.epoch(7).unwrap(), basis, "another owner's: {n}");
            write();
            assert!(
                !state.decide_lines(7, "p", None, &[], &[], basis).unwrap(),
                "writer {n}"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_folder_is_bound_once_and_moved_only_from_the_binding_seen() {
        // Audit item 1, red-team F5, F10.
        let dir = temp("bind");
        let state = State::open(&dir.join("state.db")).unwrap();
        let a = FolderId {
            path: "/a".into(),
            dev: 1,
            ino: 2,
            btime: Some(3),
            owner: 5,
        };
        let b = FolderId {
            path: "/b".into(),
            ino: 9,
            ..a.clone()
        };
        assert_eq!(state.bind(5, "shop", &a, 0, 5, 1).unwrap(), Bound::Done(1));
        assert_eq!(
            state.bind(5, "shop", &b, 0, 5, 1).unwrap(),
            Bound::Changed,
            "second first"
        );
        assert_eq!(
            state.bind(5, "shop", &b, 1, 5, 2).unwrap(),
            Bound::Done(2),
            "moved"
        );
        assert_eq!(
            state.bind(5, "shop", &a, 1, 5, 3).unwrap(),
            Bound::Changed,
            "stale answer"
        );
        assert_eq!(
            state.bind(6, "shop", &a, 0, 6, 1).unwrap(),
            Bound::Done(1),
            "another owner's"
        );
        let mine = state.bindings(5).unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!((mine[0].folder.clone(), mine[0].generation), (b.clone(), 2));
        // Red-team F12, second half: folder a became shop-2; a person says
        // it is shop after all. Not while shop-2 has an approval of its own,
        // nor from a stale binding; then shop moves and shop-2 lets go.
        assert_eq!(
            state.bind(5, "shop-2", &a, 0, 5, 4).unwrap(),
            Bound::Done(1)
        );
        let mut own = approval_row();
        own.at_ms = 5;
        let line = NetLineRow {
            owner: 5,
            project: "shop-2".into(),
            box_name: "web".into(),
            line: "egress a.x.com:443/tcp".into(),
            open: true,
            how: "approve command".into(),
            by_uid: Some(5),
            claimed: Some(Role::Human),
            at_ms: 5,
        };
        state.approve_line(&line, &own).unwrap();
        assert!(state.has_own(5, "shop-2").unwrap());
        assert_eq!(
            state.rebind(5, "shop", &a, 2, "shop-2", 5, 6).unwrap(),
            Bound::Changed,
            "shop-2 has an approval of its own"
        );
        state
            .revoke_line(5, "shop-2", "web", &line.line, &[], "taken back", 5, 7)
            .unwrap();
        assert!(!state.has_own(5, "shop-2").unwrap());
        assert_eq!(
            state.rebind(5, "shop", &a, 1, "shop-2", 5, 8).unwrap(),
            Bound::Changed,
            "stale"
        );
        assert_eq!(
            state.rebind(5, "shop", &b, 2, "shop-2", 5, 8).unwrap(),
            Bound::Changed,
            "shop-2 is not folder b"
        );
        assert_eq!(
            state.rebind(5, "shop", &a, 2, "shop-2", 5, 8).unwrap(),
            Bound::Done(3)
        );
        let mine = state.bindings(5).unwrap();
        assert_eq!(mine.len(), 1, "shop-2 let go: {mine:?}");
        assert_eq!((mine[0].project.as_str(), &mine[0].folder), ("shop", &a));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_new_name_skips_every_name_that_holds_anything() {
        // Red-team F3: approvals (taken back too), removed boxes, history.
        let dir = temp("names");
        let state = State::open(&dir.join("state.db")).unwrap();
        let f = FolderId {
            path: "/b".into(),
            dev: 1,
            ino: 2,
            btime: None,
            owner: 5,
        };
        let none = |_: &str| false;
        assert_eq!(
            state.new_name(5, "shop", None, &none).unwrap(),
            NewName::Name("shop-2".into())
        );
        let row = NetLineRow {
            owner: 5,
            project: "shop-2".into(),
            box_name: "web".into(),
            line: "egress a.x.com:443/tcp".into(),
            open: true,
            how: "approve command".into(),
            by_uid: Some(5),
            claimed: Some(Role::Human),
            at_ms: 1,
        };
        state.approve_line(&row, &approval_row()).unwrap();
        state
            .revoke_line(
                5,
                "shop-2",
                "web",
                &row.line,
                &["approve command"],
                "taken back",
                5,
                2,
            )
            .unwrap();
        assert!(state.standing_approvals(5, "shop-2").unwrap().is_empty());
        let mut removed = super::tests::row("rm1", "web");
        removed.project = "shop-3".into();
        removed.removed_ms = Some(3);
        removed.owner_uid = 5;
        state.save_box(&removed).unwrap();
        let history = |n: &str| n == "shop-4";
        assert_eq!(
            state
                .new_name(5, "shop", Some((&f, 5, 4)), &history)
                .unwrap(),
            NewName::Name("shop-5".into()),
            "a taken back approval, a removed box and a history count"
        );
        assert_eq!(
            state
                .new_name(5, "shop", Some((&f, 5, 4)), &history)
                .unwrap(),
            NewName::Name("shop-6".into()),
            "chosen and bound in one step: the next one gets another"
        );
        assert_eq!(
            state.new_name(6, "shop", None, &none).unwrap(),
            NewName::Name("shop-2".into()),
            "another owner's names are their own"
        );
        let long = "a".repeat(39);
        assert_eq!(
            state.new_name(5, &long, None, &none).unwrap(),
            NewName::TooLong,
            "never cut short"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_user_other_than_root_keeps_at_most_eight_projects_until_one_is_forgotten() {
        // RT5-1: bindings, files and lines count; root has no limit; a
        // forgotten project frees its place, never one with a box.
        let dir = temp("kept");
        let state = State::open(&dir.join("state.db")).unwrap();
        let f = FolderId {
            path: "/a".into(),
            dev: 1,
            ino: 2,
            btime: None,
            owner: 5,
        };
        for n in 0..MAX_PROJECTS_PER_USER {
            assert_eq!(
                state.bind(5, &format!("p{n}"), &f, 0, 5, 1).unwrap(),
                Bound::Done(1)
            );
        }
        let Bound::Full(kept) = state.bind(5, "p9", &f, 0, 5, 1).unwrap() else {
            panic!("a ninth project was kept");
        };
        assert_eq!(kept.len(), MAX_PROJECTS_PER_USER);
        assert!(state.bindings(5).unwrap().iter().all(|b| b.project != "p9"));
        assert!(matches!(
            state
                .new_name(5, "p0", Some((&f, 5, 1)), &|_: &str| false)
                .unwrap(),
            NewName::Full(_)
        ));
        let other = FolderId {
            ino: 3,
            ..f.clone()
        };
        assert_eq!(
            state.bind(5, "p0", &other, 1, 5, 2).unwrap(),
            Bound::Done(2),
            "a kept project moves within the limit"
        );
        for n in 0..2 * MAX_PROJECTS_PER_USER {
            assert_eq!(
                state.bind(0, &format!("r{n}"), &f, 0, 0, 1).unwrap(),
                Bound::Done(1),
                "root has no limit"
            );
        }
        // A box not removed keeps its project.
        let mut live = row("live", "web");
        live.project = "p1".into();
        live.owner_uid = 5;
        state.save_box(&live).unwrap();
        assert_eq!(state.forget(5, "p1", 5, 3).unwrap(), Forgot::HasBoxes);
        // Standing approvals are taken back, their rows kept (TRN-3).
        let line = NetLineRow {
            owner: 5,
            project: "p2".into(),
            box_name: "web".into(),
            line: "egress a.x.com:443/tcp".into(),
            open: true,
            how: "approve command".into(),
            by_uid: Some(5),
            claimed: Some(Role::Human),
            at_ms: 1,
        };
        state.approve_line(&line, &approval_row()).unwrap();
        assert_eq!(
            state.forget(5, "p2", 5, 3).unwrap(),
            Forgot::Done {
                folder: Some("/a".into()),
                approvals: 1,
                trusted: false
            }
        );
        assert!(state.standing_approvals(5, "p2").unwrap().is_empty());
        assert_eq!(state.approvals(5, "p2").unwrap().len(), 1);
        assert!(state.net_lines().unwrap().iter().all(|l| l.project != "p2"));
        assert_eq!(
            state.forget(5, "p2", 5, 3).unwrap(),
            Forgot::Nothing,
            "REL-3"
        );
        // A project file alone counts as well, and goes with forget.
        let basis = state.epoch(5).unwrap();
        assert!(state
            .decide_lines(5, "q", Some(("format: 1", "h", 4)), &[], &[], basis)
            .unwrap());
        assert!(matches!(
            state.bind(5, "p9", &f, 0, 5, 4).unwrap(),
            Bound::Full(k) if k.contains(&"q".to_string())
        ));
        state.forget(5, "q", 5, 5).unwrap();
        assert_eq!(state.declaration(5, "q").unwrap(), None);
        assert_eq!(state.bind(5, "p9", &f, 0, 5, 6).unwrap(), Bound::Done(1));
        // Room: the least recently used project without a box, approval or
        // trust is let go; p0 was bound again last, p1 has a box.
        assert_eq!(
            state.make_project_room(5).unwrap(),
            Room::Took {
                project: "p3".into(),
                folder: Some("/a".into()),
            }
        );
        assert_eq!(state.make_project_room(5).unwrap(), Room::Free);
        assert_eq!(state.bind(5, "p10", &f, 0, 5, 7).unwrap(), Bound::Done(1));
        let line = NetLineRow {
            project: "p10".into(),
            ..line
        };
        state.approve_line(&line, &approval_row()).unwrap();
        // Oldest first, of equal times by name: p4..p7 (1), p0 (2), p9 (6).
        for p in ["p4", "p5", "p6", "p7", "p0", "p9"] {
            assert!(matches!(
                state.make_project_room(5).unwrap(),
                Room::Took { project, .. } if project == p
            ));
            assert_eq!(
                state.bind(5, &format!("n{p}"), &f, 0, 5, 8).unwrap(),
                Bound::Done(1)
            );
        }
        // Never p1 (a box) or p10 (an approval).
        assert!(matches!(
            state.make_project_room(5).unwrap(),
            Room::Took { project, .. } if project.starts_with('n')
        ));
        let kept = state.kept_projects(5).unwrap();
        assert!(kept.contains(&"p1".to_string()) && kept.contains(&"p10".to_string()));
        assert_eq!(state.make_project_room(0).unwrap(), Room::Free, "root");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn room_for_a_project_never_lets_a_trusted_one_go() {
        // RT5-1 (SEC-7, REL-3): "Nothing a person approved or trusted is
        // ever let go". The trusted project has no box, no approval and is
        // the least recently used, so only its trust keeps it.
        let dir = temp("trustroom");
        let state = State::open(&dir.join("state.db")).unwrap();
        state
            .set_trust(&TrustRow {
                owner: 5,
                project: "t".into(),
                folder_path: "/t".into(),
                folder_dev: 1,
                folder_ino: 9,
                set_by_uid: 5,
                claimed: Role::Human,
                at_ms: 1,
            })
            .unwrap();
        let f = FolderId {
            path: "/a".into(),
            dev: 1,
            ino: 2,
            btime: None,
            owner: 5,
        };
        for n in 1..MAX_PROJECTS_PER_USER {
            assert_eq!(
                state.bind(5, &format!("p{n}"), &f, 0, 5, 5).unwrap(),
                Bound::Done(1)
            );
        }
        assert_eq!(state.kept_projects(5).unwrap().len(), MAX_PROJECTS_PER_USER);
        // Every idle project goes, one per new project, and then the new
        // ones; never "t".
        for n in 0..2 * MAX_PROJECTS_PER_USER {
            match state.make_project_room(5).unwrap() {
                Room::Took { project, .. } => assert_ne!(project, "t", "a trusted project let go"),
                other => panic!("room {n}: {other:?}"),
            }
            assert_eq!(
                state
                    .bind(5, &format!("n{n}"), &f, 0, 5, 6 + n as u64)
                    .unwrap(),
                Bound::Done(1)
            );
        }
        assert!(state.kept_projects(5).unwrap().contains(&"t".to_string()));
        assert!(state.trust(5, "t").unwrap().is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn every_number_used_is_said_so() {
        // RT5-1: "no free name" when every number is used, not "too long".
        let dir = temp("allused");
        let state = State::open(&dir.join("state.db")).unwrap();
        let all = |_: &str| true;
        assert_eq!(
            state.new_name(0, "web", None, &all).unwrap(),
            NewName::AllUsed
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn taking_an_approval_back_ends_every_standing_row_and_closes_the_line() {
        // Audit item 2, red-team F6: an older standing row must not reopen it.
        let dir = temp("revoke");
        let state = State::open(&dir.join("state.db")).unwrap();
        let row = NetLineRow {
            owner: 5,
            project: "shop".into(),
            box_name: "web".into(),
            line: "egress a.x.com:443/tcp".into(),
            open: true,
            how: "approve command".into(),
            by_uid: Some(5),
            claimed: Some(Role::Human),
            at_ms: 1,
        };
        state.approve_line(&row, &approval_row()).unwrap();
        state.approve_line(&row, &approval_row()).unwrap();
        assert_eq!(state.standing_approvals(5, "shop").unwrap().len(), 2);
        let (ended, open) = state
            .revoke_line(
                5,
                "shop",
                "web",
                &row.line,
                &["approve command"],
                "taken back",
                0,
                7,
            )
            .unwrap();
        assert_eq!((ended, open), (2, true));
        assert!(state.standing_approvals(5, "shop").unwrap().is_empty());
        let line = &state.net_lines().unwrap()[0];
        assert_eq!(
            (line.open, line.how.as_str(), line.by_uid),
            (false, "taken back", Some(0))
        );
        let all = state.approvals(5, "shop").unwrap();
        assert!(
            all.iter()
                .all(|(_, by, at)| *by == Some(0) && *at == Some(7)),
            "kept"
        );
        assert_eq!(
            state
                .revoke_line(
                    5,
                    "shop",
                    "web",
                    &row.line,
                    &["approve command"],
                    "taken back",
                    0,
                    8
                )
                .unwrap(),
            (0, false),
            "again: nothing (REL-3)"
        );
        // A line open another way is not closed by it.
        let trusted = NetLineRow {
            line: "egress b.x.com:443/tcp".into(),
            how: "trusted app".into(),
            ..row.clone()
        };
        state.approve_line(&trusted, &approval_row()).unwrap();
        let (_, closed) = state
            .revoke_line(
                5,
                "shop",
                "web",
                &trusted.line,
                &["approve command"],
                "taken back",
                0,
                9,
            )
            .unwrap();
        assert!(!closed, "open by trust: left to untrust");
        assert!(state.net_lines().unwrap()[1].open);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_earlier_state_file_gains_the_revoked_columns() {
        // Audit item 2: approvals written before read as not revoked.
        let dir = temp("columns");
        let path = dir.join("state.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE approvals(
                   owner INTEGER NOT NULL, project TEXT NOT NULL, box TEXT NOT NULL,
                   line TEXT NOT NULL, by_uid INTEGER NOT NULL, claimed TEXT NOT NULL,
                   by_agent_uid INTEGER NOT NULL, how TEXT NOT NULL, standing INTEGER NOT NULL,
                   at_ms INTEGER NOT NULL, content_hash TEXT NOT NULL);
                 INSERT INTO approvals VALUES(5, 'shop', 'web', 'egress a.x.com:443/tcp', 5,
                   'human', 0, 'approve command', 1, 1, 'h');",
            )
            .unwrap();
        }
        let state = State::open(&path).unwrap();
        assert_eq!(state.standing_approvals(5, "shop").unwrap().len(), 1);
        drop(state);
        let state = State::open(&path).unwrap();
        assert_eq!(
            state.approvals(5, "shop").unwrap()[0].1,
            None,
            "opened twice"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    fn approval_row() -> ApprovalRow {
        ApprovalRow {
            box_name: "web".into(),
            line: "egress a.x.com:443/tcp".into(),
            by_uid: 7,
            claimed: Role::Human,
            by_agent_uid: false,
            how: "approve command".into(),
            standing: true,
            at_ms: 1,
            content_hash: "h".into(),
        }
    }

    #[test]
    fn line_decisions_are_replaced_per_project_and_approvals_kept() {
        // §4.4, TRN-3, REL-4: one project's decisions never touch another's;
        // only standing approvals count for later runs; all survive a reopen.
        let dir = temp("netlines");
        let path = dir.join("state.db");
        let state = State::open(&path).unwrap();
        let line = |owner, project: &str, text: &str, open| NetLineRow {
            owner,
            project: project.into(),
            box_name: "web".into(),
            line: text.into(),
            open,
            how: "terminal question".into(),
            by_uid: Some(owner),
            claimed: Some(Role::Human),
            at_ms: 7,
        };
        let approval = |text: &str, standing| ApprovalRow {
            box_name: "web".into(),
            line: text.into(),
            by_uid: 5,
            claimed: Role::Human,
            by_agent_uid: false,
            how: "terminal question".into(),
            standing,
            at_ms: 7,
            content_hash: "h".into(),
        };
        let a = "egress a.example.com:443/tcp";
        let b = "egress b.example.com:443/tcp";
        state
            .decide_lines(
                5,
                "shop",
                None,
                &[line(5, "shop", a, true)],
                &[approval(a, true)],
                state.epoch(5).unwrap(),
            )
            .unwrap();
        state
            .decide_lines(
                6,
                "shop",
                None,
                &[line(6, "shop", a, false)],
                &[approval(b, false)],
                state.epoch(6).unwrap(),
            )
            .unwrap();
        state
            .decide_lines(
                5,
                "shop",
                None,
                &[line(5, "shop", b, false)],
                &[approval(b, false)],
                state.epoch(5).unwrap(),
            )
            .unwrap();
        let lines = state.net_lines().unwrap();
        assert_eq!(
            lines,
            vec![line(5, "shop", b, false), line(6, "shop", a, false)]
        );
        let mut approved = line(5, "shop", b, true);
        approved.how = "approve command".into();
        state.approve_line(&approved, &approval(b, true)).unwrap();
        drop(state);
        let state = State::open(&path).unwrap();
        assert_eq!(state.net_lines().unwrap()[0], approved);
        let standing: Vec<String> = state
            .standing_approvals(5, "shop")
            .unwrap()
            .into_iter()
            .map(|a| a.line)
            .collect();
        assert_eq!(standing, [a, b], "one run only is not kept");
        assert!(state.standing_approvals(6, "shop").unwrap().is_empty());
    }

    #[test]
    fn a_project_file_is_stored_and_read_only_with_its_decisions() {
        // Audit item 3, FAIL-2: an undecided `needs` line counts as open, so
        // a file is never stored or read without the decisions made for it.
        let dir = temp("declared");
        let state = State::open(&dir.join("state.db")).unwrap();
        let closed = NetLineRow {
            owner: 5,
            project: "pair".into(),
            box_name: "web".into(),
            line: "needs api".into(),
            open: false,
            how: String::new(),
            by_uid: None,
            claimed: None,
            at_ms: 3,
        };
        assert_eq!(
            state.declaration_with_lines(5, "pair").unwrap(),
            (None, vec![])
        );
        state
            .decide_lines(
                5,
                "pair",
                Some(("v2", "h2", 3)),
                std::slice::from_ref(&closed),
                &[],
                state.epoch(5).unwrap(),
            )
            .unwrap();
        state
            .decide_lines(
                6,
                "pair",
                Some(("other", "h", 3)),
                &[],
                &[],
                state.epoch(6).unwrap(),
            )
            .unwrap();
        assert_eq!(
            state.declaration_with_lines(5, "pair").unwrap(),
            (Some("v2".into()), vec![closed.clone()]),
            "together, and only this owner's"
        );
        // Deciding again without a new file keeps the stored one.
        state
            .decide_lines(5, "pair", None, &[], &[], state.epoch(5).unwrap())
            .unwrap();
        assert_eq!(
            state.declaration_with_lines(5, "pair").unwrap(),
            (Some("v2".into()), vec![])
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn network_numbers_are_never_reused_and_first_assignments_stay() {
        // I1, I5, REL-4 (phase 2 design §1.5, §3).
        use std::net::Ipv4Addr;
        let dir = temp("netstate");
        let path = dir.join("state.db");
        let state = State::open(&path).unwrap();
        let a = state.add_net_project(65534, "shop", 1).unwrap();
        assert!(
            state.add_net_project(65534, "shop", 1).is_err(),
            "one per owner and project"
        );
        let b = state.add_net_project(65533, "shop", 1).unwrap();
        assert_ne!(a, b);
        let s = Ipv4Addr::new(10, 213, 1, 0);
        assert_eq!(state.first_subnet(a, s).unwrap(), Some(s));
        assert_eq!(
            state.first_subnet(a, Ipv4Addr::new(10, 213, 2, 0)).unwrap(),
            Some(s),
            "the first stays"
        );
        let web = state.net_box_for("box-web", a, 1).unwrap();
        assert_eq!(
            state.net_box_for("box-web", a, 2).unwrap(),
            web,
            "a re-run keeps it"
        );
        assert!(state.net_box_for("box-web", b, 2).is_err(), "never moved");
        let addr = Ipv4Addr::new(10, 213, 1, 2);
        assert_eq!(state.first_address(web, addr).unwrap(), Some(addr));
        assert_eq!(
            state
                .first_address(web, Ipv4Addr::new(10, 213, 1, 3))
                .unwrap(),
            Some(addr)
        );
        let key = paddock_api::plugin::NetKey {
            net_id: a,
            net_box: web,
            instance: 0,
        };
        state.mark_attached(&key, 3).unwrap();
        state.mark_attached(&key, 4).unwrap();
        assert_eq!(state.attached_keys().unwrap(), vec![key], "noted once");
        state.release_net_box("box-web", 3).unwrap();
        let api = state.net_box_for("box-api", a, 4).unwrap();
        assert!(api > web);
        drop(state);
        // Numbers are not reused after a reopen either.
        let state = State::open(&path).unwrap();
        let c = state.add_net_project(0, "x", 5).unwrap();
        assert!(c > b);
        let numbers = state.net_boxes().unwrap();
        assert_eq!(numbers[0].state, "released");
        assert_eq!(numbers[0].address, Some(addr));
        // A key still to be detached survives a restart (REL-4).
        assert_eq!(state.attached_keys().unwrap(), vec![key]);
        state.unmark_attached(&key).unwrap();
        state.unmark_attached(&key).unwrap();
        assert!(state.attached_keys().unwrap().is_empty());
        state
            .decide_lines(
                65534,
                "shop",
                Some(("boxes: {}", "h", 6)),
                &[],
                &[],
                state.epoch(65534).unwrap(),
            )
            .unwrap();
        assert_eq!(
            state.declaration(65534, "shop").unwrap().as_deref(),
            Some("boxes: {}")
        );
        assert_eq!(state.declaration(65533, "shop").unwrap(), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_is_freed_is_freed_only_when_held_long_and_detached_and_never_comes_back() {
        // N13, I6 (a), (b), H6; I1: numbers are never given again. The store
        // checks the conditions again in the same statement.
        let dir = temp("netfree");
        let state = State::open(&dir.join("state.db")).unwrap();
        let a = state.add_net_project(65534, "shop", 1).unwrap();
        let web = state.net_box_for("box-web", a, 1).unwrap();
        let key = paddock_api::plugin::NetKey {
            net_id: a,
            net_box: web,
            instance: 0,
        };
        state.mark_attached(&key, 1).unwrap();
        assert!(!state.free_net_box(web, 1000, 1000).unwrap(), "live");
        state.release_net_box("box-web", 100).unwrap();
        state.set_net_project_state(a, "quarantined", 100).unwrap();
        assert!(
            !state.free_net_box(web, 99, 1000).unwrap(),
            "not held long enough"
        );
        assert!(!state.free_net_box(web, 100, 1000).unwrap(), "Detach owed");
        assert!(
            !state.free_net_project(a, 100, 1000).unwrap(),
            "a number in it is not free"
        );
        state.unmark_attached(&key).unwrap();
        assert!(state.free_net_box(web, 100, 1000).unwrap());
        assert!(!state.free_net_box(web, 100, 1000).unwrap(), "once");
        assert_eq!(state.net_boxes().unwrap()[0].state, "free");
        assert!(
            !state.free_net_project(a, 99, 1000).unwrap(),
            "not held long enough"
        );
        assert!(state.free_net_project(a, 100, 1000).unwrap());
        assert!(
            state.net_projects().unwrap().is_empty(),
            "a free subnet no longer counts (H6)"
        );
        let b = state.add_net_project(65534, "shop", 1001).unwrap();
        assert!(b > a, "the project gets a new number (I1)");
        // A held project is never freed; a freed number never comes back.
        let api = state.net_box_for("box-api", b, 1001).unwrap();
        state.release_net_box("box-api", 1001).unwrap();
        assert!(!state.free_net_project(b, 2000, 3000).unwrap(), "held");
        assert!(state.free_net_box(api, 2000, 3000).unwrap());
        assert!(
            state.net_box_for("box-api", b, 3001).is_err(),
            "a freed number is never live again"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn names_are_unique_per_owner_not_across_owners() {
        // RT3-1: two users' projects of one name are separate projects, so
        // each may have a box of the same name; one owner may not have two.
        let dir = temp("owners");
        let path = dir.join("state.db");
        // A state file of the earlier version, with names unique across all
        // owners, is changed on opening.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE boxes(id TEXT PRIMARY KEY, project TEXT NOT NULL,
                   name TEXT NOT NULL, removed_ms INTEGER, data TEXT NOT NULL);
                 CREATE UNIQUE INDEX live_boxes ON boxes(project, name)
                   WHERE removed_ms IS NULL;",
            )
            .unwrap();
        }
        let state = State::open(&path).unwrap();
        state.save_box(&row("a", "web")).unwrap();
        let mut other = row("b", "web");
        other.owner_uid = 2;
        state.save_box(&other).unwrap();
        let mut root = row("c", "web");
        root.owner_uid = 0;
        state.save_box(&root).unwrap();
        assert_eq!(state.boxes().unwrap().len(), 3);
        let mut again = row("d", "web");
        again.owner_uid = 2;
        assert!(state.save_box(&again).is_err());
        drop(state);
        assert_eq!(State::open(&path).unwrap().boxes().unwrap().len(), 3);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn old_run_records_are_purged_but_the_latest_of_a_box_stays() {
        let dir = temp("purge");
        let state = State::open(&dir.join("state.db")).unwrap();
        state.save_box(&row("a", "web")).unwrap();
        let mut gone = row("z", "old");
        gone.removed_ms = Some(10);
        state.save_box(&gone).unwrap();
        for (id, box_id, at) in [("1", "a", 1), ("2", "a", 2), ("3", "z", 3)] {
            state.save_run(box_id, &run(id, at)).unwrap();
        }
        assert_eq!(state.lines_lost("a").unwrap(), 2);
        state.purge(1000).unwrap();
        assert!(state.run("1").unwrap().is_none());
        assert!(state.run("2").unwrap().is_some());
        assert!(state.run("3").unwrap().is_none());
        assert!(state.find("z").unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lines_are_stored_once_searched_and_tailed_across_days() {
        let dir = temp("logs");
        let files = LogFiles::new(dir.clone());
        fs::create_dir_all(files.project_dir(0, "p")).unwrap();
        let line = |seq: u64, text: &str| LogLine {
            run: "r".into(),
            seq,
            time: seq,
            stream: Stream::Stdout,
            text: text.into(),
        };
        let one = open_day(&files.project_dir(0, "p").join("2026-01-01.db")).unwrap();
        let two = open_day(&files.project_dir(0, "p").join("2026-01-02.db")).unwrap();
        for seq in 1..=1200 {
            insert_line(&one, "b", &line(seq, "alpha")).unwrap();
        }
        insert_line(&one, "b", &line(1, "alpha")).unwrap();
        insert_line(&two, "b", &line(1201, "bravo \"quoted\"")).unwrap();
        insert_line(&two, "other", &line(5000, "alpha")).unwrap();
        let read = |tail, search: Option<&str>| {
            let mut out = Vec::new();
            files
                .lines(0, "p", "b", tail, search, |mut l| {
                    out.append(&mut l);
                    true
                })
                .unwrap();
            out
        };
        assert_eq!(read(None, None).len(), 1201);
        let tail: Vec<u64> = read(Some(3), None).iter().map(|l| l.seq).collect();
        assert_eq!(tail, [1199, 1200, 1201]);
        assert_eq!(read(None, Some("bravo")).len(), 1);
        assert_eq!(read(None, Some("\"quoted")).len(), 1);
        assert_eq!(read(None, Some("NOT AND (")).len(), 0);
        assert_eq!(read(Some(2), Some("alpha")).len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_day_deleted_while_history_is_read_is_left_out_not_an_error() {
        // FAIL-1, FAIL-4: retention may delete a day file between `days()`
        // listing it and a reader opening it; `logs`, `events` and `why`
        // must not fail for that (seen as "unable to open database file").
        let dir = temp("deleted");
        let gone = dir.join("2026-01-01.db");
        let missing = Connection::open_with_flags(&gone, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(StoreError::from);
        assert!(missing.is_err());
        assert!(skip_if_deleted(&gone, missing).unwrap().is_none());
        assert!(LogFiles::reader(&gone).unwrap().is_none());
        // A day being created, before its tables exist, holds nothing yet.
        let new = dir.join("2026-01-02.db");
        fs::write(&new, "").unwrap();
        assert!(LogFiles::reader(&new).unwrap().is_none());
        // A day that is there but cannot be read is still an error.
        let blocked = dir.join("2026-01-03.db");
        fs::create_dir(&blocked).unwrap();
        assert!(LogFiles::reader(&blocked).is_err());
        let failed: Result<()> = Err(StoreError("database: disk I/O error".into()));
        assert!(skip_if_deleted(&new, failed).is_err());

        // The race itself: days are created and deleted, each under a new
        // name as retention does, while history is read.
        let files = LogFiles::new(dir.clone());
        let project = files.project_dir(0, "p");
        fs::create_dir_all(&project).unwrap();
        let line = LogLine {
            run: "r".into(),
            seq: 1,
            time: 1,
            stream: Stream::Stdout,
            text: "kept".into(),
        };
        let today = open_day(&project.join("2026-01-09.db")).unwrap();
        insert_line(&today, "b", &line).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let churn = {
            let (stop, project, line) = (stop.clone(), project.clone(), line.clone());
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let path = project.join(format!("2026-01-01-{n}.db"));
                    open_day(&path)
                        .and_then(|c| insert_line(&c, "b", &line))
                        .unwrap();
                    delete_file(&path).unwrap();
                    n += 1;
                }
                n
            })
        };
        for _ in 0..300 {
            files.events(&[(0, "p".into())], None, 10).unwrap();
            let mut kept = 0;
            files
                .lines(0, "p", "b", None, None, |l| {
                    kept += l.iter().filter(|l| l.text == "kept").count();
                    true
                })
                .unwrap();
            assert!(kept >= 1, "today's line is always read");
            files.lines(0, "p", "b", Some(5), None, |_| true).unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            churn.join().unwrap() > 0,
            "no day was deleted during the reads"
        );
        drop(today);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn history_of_an_earlier_version_goes_to_root() {
        // RT2-1: an earlier version kept one folder per project name for all
        // users. Those files mix users, so they become root's.
        let dir = temp("adopt");
        let files = LogFiles::new(dir.clone());
        for name in ["default", "_core", "0"] {
            fs::create_dir_all(dir.join(name)).unwrap();
            fs::write(dir.join(name).join("2026-01-01.db"), "").unwrap();
        }
        fs::create_dir_all(files.project_dir(1000, "web")).unwrap();
        let moved = files.adopt_shared_history().unwrap();
        assert_eq!(moved, ["0", "_core", "default"]);
        for name in ["default", "_core", "0"] {
            assert!(
                files.project_dir(0, name).join("2026-01-01.db").exists(),
                "{name}"
            );
        }
        assert_eq!(
            files.projects().unwrap(),
            [
                (0, "0".to_string()),
                (0, "_core".to_string()),
                (0, "default".to_string()),
                (1000, "web".to_string())
            ]
        );
        assert!(
            files.adopt_shared_history().unwrap().is_empty(),
            "done once"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
