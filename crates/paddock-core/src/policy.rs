//! Policy: who may do what (SEC-6, SEC-7) and which folders may become a box
//! without a grant (DESIGN §6.2). Grants themselves arrive in phase 3; until
//! then everything in the sensitive and isolation-breaking classes is denied.

use std::path::{Component, Path, PathBuf};

use paddock_api::{Class, Role};

use crate::Problem;

/// The verified identity behind a request.
#[derive(Debug, Clone, PartialEq)]
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub role: Role,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action {
    Run,
    Inspect,
    ReportFailure,
    Stop,
    Remove,
}

/// The role of a connection. A user listed as an agent is an agent whatever it
/// says; anyone may ask to be treated as an agent; nobody can ask for more.
pub fn role(uid: u32, claimed: Role, agent_uids: &[u32]) -> Role {
    if agent_uids.contains(&uid) {
        Role::Agent
    } else {
        claimed
    }
}

/// DESIGN §11.5: agents run, inspect, read events and request grants.
pub fn allowed(role: Role, action: Action) -> bool {
    match role {
        Role::Human => true,
        Role::Agent => matches!(
            action,
            Action::Run | Action::Inspect | Action::ReportFailure
        ),
    }
}

/// Whether a role may approve a grant of a class (SEC-7). Agents never approve
/// sensitive or isolation-breaking grants.
pub fn may_approve(role: Role, class: Class) -> bool {
    match role {
        Role::Human => true,
        Role::Agent => matches!(class, Class::None | Class::Safe | Class::Neutral),
    }
}

/// Root manages every box; other users only their own.
pub fn may_access(caller: &Caller, owner_uid: u32) -> bool {
    caller.uid == 0 || caller.uid == owner_uid
}

/// Whether a run may reuse a box of this owner: only its own. Root does not
/// replace another user's box; it can run as that user (owner decision
/// 2026-11-30). A record's owner therefore never changes.
pub fn may_reuse_name(caller: &Caller, owner_uid: u32) -> bool {
    caller.uid == owner_uid
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Removal {
    Allowed,
    /// Another user's box, and the caller did not confirm that owner.
    NeedsConfirmation,
    /// Another user's box, and the caller is an agent: never (SEC-7).
    AgentRefused,
}

/// Whether `rm` may delete a box of `owner_uid` (owner decisions
/// 2026-11-30). Users' own boxes are unaffected. Another user's box (only
/// root may reach one) needs a confirmation naming its owner, which an
/// agent can never give, whatever it sends (fail closed), and the request
/// must have named that box by its owner (`named_owner`, `--user`): a
/// confirmation of a box found by name alone never deletes another user's
/// box, so a repeated `rm --yes` cannot reach one (RT3-4).
pub fn removal(
    caller: &Caller,
    owner_uid: u32,
    confirmed_owner: Option<u32>,
    named_owner: Option<u32>,
) -> Removal {
    if caller.uid == owner_uid {
        Removal::Allowed
    } else if caller.role == Role::Agent {
        Removal::AgentRefused
    } else if may_access(caller, owner_uid)
        && confirmed_owner == Some(owner_uid)
        && named_owner == Some(owner_uid)
    {
        Removal::Allowed
    } else {
        Removal::NeedsConfirmation
    }
}

/// Everything under these belongs to the system. A list of the folders that
/// hold secrets kept missing some (`/var/cache/debconf`, `/var/tmp`,
/// `/var/crash`: red-team RT1-5), so the whole trees are refused, except
/// [`PROJECT_PLACES`].
const SYSTEM_TREES: &[&str] = &[
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/run",
    "/var",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/snap",
    "/lost+found",
];
/// Folders inside the system trees where projects are usually kept. A
/// project inside one may be run; the place as a whole may not.
const PROJECT_PLACES: &[&str] = &["/var/www", "/usr/local/src"];
const SENSITIVE_EXACT: &[&str] = &["/", "/home", "/srv", "/opt", "/tmp", "/mnt", "/media"];
pub const SECRET_FOLDERS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube"];

/// Machine services whose socket gives control over the machine (DESIGN
/// §6.2, isolation-breaking).
const CONTROL_SOCKETS: &[&str] = &[
    "docker.sock",
    "containerd.sock",
    "podman.sock",
    "crio.sock",
    "libvirt-sock",
];
/// Files and folders outside a box that hold secrets of the machine or its
/// users. A box trying to reach one is always reported.
const SECRET_PLACES: &[&str] = &[
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/ssl/private",
    "/etc/security",
    "/etc/krb5.keytab",
    "/root",
    "/home",
    "/run",
    "/var/run",
    "/var/lib",
    "/var/log",
    "/var/spool",
    "/var/backups",
    "/var/mail",
    "/srv",
    "/mnt",
    "/media",
];
const SECRET_NAMES: &[&str] = &[".netrc", ".pgpass", ".git-credentials", ".docker"];

/// The grant class of a path a box tried to reach but does not have
/// (TRN-1): `Some` when the attempt is always worth an event, `None` for an
/// ordinary system file that is simply not part of the box. A Unix socket
/// outside the box is a machine service, at least sensitive.
pub fn hidden_class(path: &Path, socket: bool) -> Option<Class> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let names_secret = path.components().any(|c| {
        let c = c.as_os_str();
        SECRET_FOLDERS
            .iter()
            .chain(SECRET_NAMES)
            .any(|s| c == std::ffi::OsStr::new(s))
    });
    if CONTROL_SOCKETS.contains(&name) {
        Some(Class::IsolationBreaking)
    } else if socket
        || names_secret
        || name.starts_with("id_rsa")
        || name.starts_with("id_ed25519")
        || name.starts_with("id_ecdsa")
        || SECRET_PLACES.iter().any(|p| path.starts_with(p))
    {
        Some(Class::Sensitive)
    } else {
        None
    }
}

/// Home folders listed in a passwd file.
pub fn home_folders(passwd: &str) -> Vec<PathBuf> {
    passwd
        .lines()
        .filter_map(|l| l.split(':').nth(5))
        .filter(|h| h.len() > 1 && h.starts_with('/') && *h != "/nonexistent")
        .map(PathBuf::from)
        .collect()
}

/// Decides whether the resolved path `source` may be copied into a box.
/// `owner` is the user owning it; `own_data` are glassbox's own folders.
pub fn check_source(
    source: &Path,
    owner: u32,
    caller: &Caller,
    homes: &[PathBuf],
    own_data: &[PathBuf],
) -> Result<(), (Class, Problem)> {
    let denied = |class, why: String| {
        Err((
            class,
            Problem::new(
                format!(
                    "{why} A box may not see it without your explicit approval, which this \
                         version cannot give yet."
                ),
                "Move the app into its own project folder and run it from there",
            ),
        ))
    };
    let shown = source.display();
    if !source.is_absolute()
        || source
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return denied(
            Class::Sensitive,
            format!("{shown} is not a plain absolute path."),
        );
    }
    if source == Path::new("/") {
        return denied(
            Class::IsolationBreaking,
            "/ is the whole machine.".to_string(),
        );
    }
    if let Some(data) = own_data
        .iter()
        .find(|d| source.starts_with(d) || d.starts_with(source))
    {
        return denied(
            Class::IsolationBreaking,
            format!("{shown} overlaps glassbox's own folder {}.", data.display()),
        );
    }
    let in_project_place = PROJECT_PLACES
        .iter()
        .any(|p| source.starts_with(p) && source != Path::new(p));
    if SENSITIVE_EXACT.iter().any(|p| source == Path::new(p))
        || (SYSTEM_TREES.iter().any(|p| source.starts_with(p)) && !in_project_place)
    {
        return denied(Class::Sensitive, format!("{shown} belongs to the system."));
    }
    if source.components().any(|c| {
        SECRET_FOLDERS
            .iter()
            .any(|s| c.as_os_str() == std::ffi::OsStr::new(s))
    }) {
        return denied(
            Class::Sensitive,
            format!("{shown} holds keys or passwords."),
        );
    }
    // Keys, tokens and histories live in the hidden files of a home folder.
    let hidden_in_home = homes.iter().any(|home| {
        source
            .strip_prefix(home)
            .is_ok_and(|rest| rest.to_string_lossy().starts_with('.'))
    });
    if hidden_in_home {
        return denied(
            Class::Sensitive,
            format!("{shown} is a hidden file or folder of a user, which often holds secrets."),
        );
    }
    if homes.iter().any(|h| h.starts_with(source)) {
        return denied(
            Class::Sensitive,
            format!("{shown} is, or contains, a user's whole home folder."),
        );
    }
    if caller.uid != 0 && owner != caller.uid {
        return denied(
            Class::Sensitive,
            format!("{shown} belongs to another user."),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(uid: u32) -> Caller {
        Caller {
            uid,
            gid: uid,
            groups: vec![],
            role: Role::Human,
        }
    }

    #[test]
    fn sec7_agents_never_approve_sensitive_or_isolation_breaking_grants() {
        assert!(!may_approve(Role::Agent, Class::Sensitive));
        assert!(!may_approve(Role::Agent, Class::IsolationBreaking));
        assert!(may_approve(Role::Agent, Class::Safe));
        assert!(may_approve(Role::Agent, Class::Neutral));
        assert!(may_approve(Role::Human, Class::Sensitive));
    }

    #[test]
    fn nobody_reuses_the_name_of_another_users_box() {
        // Owner decision 2026-11-30: root does not replace another user's box.
        assert!(may_reuse_name(&caller(1000), 1000));
        assert!(may_reuse_name(&caller(0), 0));
        assert!(!may_reuse_name(&caller(0), 1000));
        assert!(!may_reuse_name(&caller(1000), 1001));
        assert!(!may_reuse_name(&caller(1000), 0));
    }

    #[test]
    fn deleting_another_users_box_needs_a_confirmation_an_agent_cannot_give() {
        let agent = |uid| Caller {
            role: Role::Agent,
            ..caller(uid)
        };
        let named = Some(1000);
        // Own boxes: unaffected, confirmation or not.
        assert_eq!(removal(&caller(1000), 1000, None, None), Removal::Allowed);
        assert_eq!(removal(&caller(0), 0, None, None), Removal::Allowed);
        // Root and another user's box: only with that owner confirmed and
        // named in the request.
        assert_eq!(
            removal(&caller(0), 1000, None, named),
            Removal::NeedsConfirmation
        );
        assert_eq!(
            removal(&caller(0), 1000, Some(1001), named),
            Removal::NeedsConfirmation
        );
        assert_eq!(
            removal(&caller(0), 1000, Some(1000), named),
            Removal::Allowed
        );
        // RT3-4: a confirmation of a box found by name alone, or named as
        // another user's, deletes nothing.
        assert_eq!(
            removal(&caller(0), 1000, Some(1000), None),
            Removal::NeedsConfirmation
        );
        assert_eq!(
            removal(&caller(0), 1000, Some(1000), Some(1001)),
            Removal::NeedsConfirmation
        );
        // An agent never confirms (SEC-7), also as root.
        assert_eq!(
            removal(&agent(0), 1000, Some(1000), named),
            Removal::AgentRefused
        );
        assert_eq!(removal(&agent(0), 1000, None, None), Removal::AgentRefused);
        // A user who is not root cannot confirm into another's box.
        assert_eq!(
            removal(&caller(1000), 1001, Some(1001), Some(1001)),
            Removal::NeedsConfirmation
        );
    }

    #[test]
    fn a_role_can_only_be_lowered() {
        assert_eq!(role(7, Role::Human, &[7]), Role::Agent);
        assert_eq!(role(7, Role::Agent, &[]), Role::Agent);
        assert_eq!(role(7, Role::Human, &[8]), Role::Human);
        assert!(!allowed(Role::Agent, Action::Stop));
        assert!(!allowed(Role::Agent, Action::Remove));
        assert!(allowed(Role::Agent, Action::Run));
    }

    #[test]
    fn hidden_secrets_are_classed_and_ordinary_files_are_not() {
        let class = |p: &str| hidden_class(Path::new(p), false);
        for secret in [
            "/etc/shadow",
            "/etc/sudoers.d/x",
            "/root/.bash_history",
            "/home/ann/notes.txt",
            "/srv/data/.ssh/id_rsa",
            "/opt/x/.aws/credentials",
            "/var/backups/passwd.bak",
            "/var/mail/ann",
            "/run/user/1000/bus",
            "/x/.netrc",
            "/x/id_ed25519.pub",
        ] {
            assert_eq!(class(secret), Some(Class::Sensitive), "{secret}");
        }
        assert_eq!(
            class("/var/run/docker.sock"),
            Some(Class::IsolationBreaking)
        );
        assert_eq!(
            hidden_class(Path::new("/tmp/x.sock"), true),
            Some(Class::Sensitive)
        );
        for ordinary in [
            "/usr/lib/python3/dist-packages/requests",
            "/etc/ld.so.preload",
            "/sys/devices/system/cpu/online",
            "/opt/tool/bin/x",
            "/etc/passwd-not",
        ] {
            assert_eq!(class(ordinary), None, "{ordinary}");
        }
    }

    #[test]
    fn users_only_reach_their_own_boxes() {
        assert!(may_access(&caller(0), 5));
        assert!(may_access(&caller(5), 5));
        assert!(!may_access(&caller(6), 5));
    }

    #[test]
    fn sensitive_folders_are_denied() {
        let homes = home_folders(
            "root:x:0:0:root:/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/sh\n\
             n:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
        );
        let data = [PathBuf::from("/var/lib/glassbox")];
        let check = |path: &str, owner, uid| {
            check_source(Path::new(path), owner, &caller(uid), &homes, &data)
        };
        for path in [
            "/etc",
            "/etc/ssl",
            "/home",
            "/home/ann",
            "/root",
            "/usr",
            "/var",
            "/var/lib",
            "/var/lib/glassbox/boxes/x",
            "/proc/1",
            "/run/user/1000",
            "/home/ann/.ssh",
            "/home/ann/.netrc",
            "/home/ann/.config/tool",
            "/root/.bash_history",
            "/var/log/app",
            "/var/lib/mysql",
            "/var/backups",
            "/var/backups/app",
            "/var/mail",
            "/var/mail/ann",
            "/srv/app/.aws",
            "/home/ann/../bob",
            "relative",
        ] {
            assert!(check(path, 0, 0).is_err(), "{path}");
        }
        assert_eq!(check("/", 0, 0).unwrap_err().0, Class::IsolationBreaking);
        // RT1-5: system folders not on any list are refused too.
        for path in [
            "/var/cache/debconf",
            "/var/tmp",
            "/var/crash",
            "/var/opt/x",
            "/var/local",
            "/usr/local/etc",
            "/usr/share/doc",
            "/usr/lib/x",
            "/lib/modules",
            "/lib64",
            "/bin",
            "/sbin",
        ] {
            assert_eq!(check(path, 0, 0).unwrap_err().0, Class::Sensitive, "{path}");
        }
        // The usual places for projects there stay allowed.
        assert!(check("/var/www/site", 33, 0).is_ok());
        assert!(check("/usr/local/src/tool", 0, 0).is_ok());
        assert!(check("/var/www", 0, 0).is_err(), "the whole web folder");
        assert!(check("/home/ann/app", 1000, 1000).is_ok());
        assert!(check("/root/app", 0, 0).is_ok());
        assert!(check("/home/ann/app", 1000, 0).is_ok());
        // Another user's files.
        assert_eq!(
            check("/home/ann/app", 1000, 1001).unwrap_err().0,
            Class::Sensitive
        );
    }
}
