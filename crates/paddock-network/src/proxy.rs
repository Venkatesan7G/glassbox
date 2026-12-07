//! The reverse proxy's reload (phase 2 design §6; NET-6, L10, H2, T26, T45).
//!
//! The module only proposes a fragment ([`crate::ingress`]). [`reload`] runs as
//! root in a systemd oneshot started by a path unit: it validates the
//! proposal, installs it as the file the administrator's Caddyfile imports,
//! drops sites whose name the administrator's own configuration defines, asks
//! Caddy to reload through its admin socket, and writes the outcome to the
//! result file the module reads. A proposal that fails leaves the installed
//! fragment as it was (FAIL-2).

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ingress::{self, Routes};
use crate::pool::Net;
use crate::safefs::{self, Owner};

/// Largest file the program reads.
const MAX: u64 = 1 << 20;

/// What the reload wrote: the generation of the proposal it concerns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyResult {
    pub generation: String,
    /// `ok` or `failed`.
    pub result: String,
    pub message: String,
    /// Host names left out because the administrator's own file defines them.
    #[serde(default)]
    pub dropped: Vec<String>,
}

impl ProxyResult {
    pub fn ok(&self) -> bool {
        self.result == "ok"
    }
}

pub fn read_result(path: &Path) -> Result<Option<ProxyResult>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub struct Reload {
    /// Written by the module.
    pub proposed: PathBuf,
    /// What the administrator's Caddyfile imports.
    pub fragment: PathBuf,
    pub result: PathBuf,
    pub caddyfile: PathBuf,
    /// Caddy's admin endpoint as in its `admin` option: `off` or `unix//path`.
    pub admin: String,
    pub pool: Net,
    /// The names the administrator assigned, one per line, written by the core as
    /// root (§6: the proposal may hold nothing else).
    pub assigned: PathBuf,
}

enum Admin {
    Socket(PathBuf),
    Off,
    /// The socket is not there: Caddy is not running.
    Down(PathBuf),
    /// Anyone on the machine may change routes (H2): why.
    Open(String),
}

fn admin_of(text: &str) -> Admin {
    if text == "off" {
        return Admin::Off;
    }
    let Some(path) = text.strip_prefix("unix/").filter(|p| p.starts_with('/')) else {
        return Admin::Open("Caddy's admin endpoint is a network address".into());
    };
    match std::fs::metadata(path) {
        Ok(m) if m.file_type().is_socket() && m.permissions().mode() & 0o002 == 0 => {
            Admin::Socket(path.into())
        }
        Ok(m) if m.file_type().is_socket() => {
            Admin::Open("Caddy's admin socket may be written by any user".into())
        }
        Ok(_) => Admin::Open(format!("{path} is not a socket")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Admin::Down(path.into()),
        Err(e) => Admin::Open(format!("Caddy's admin socket {path} cannot be read: {e}")),
    }
}

/// `ambiguous site definition: host` in Caddy's message.
fn ambiguous(message: &str) -> Option<&str> {
    let rest = message.split("ambiguous site definition: ").nth(1)?;
    rest.split([':', ' ', '"']).next().filter(|h| !h.is_empty())
}

/// Where the installed fragment lives: a folder only root can write, so the
/// module can neither replace what Caddy imports nor swap it between install and
/// validation (L10, FAIL-2). The administrator's Caddyfile imports this file.
pub const INSTALLED_FRAGMENT: &str = "/var/lib/glassbox/proxy-installed/glassbox.caddy";

/// The names the administrator assigned. No list: none. A list that cannot be
/// trusted is an error (fail closed).
fn assigned_names(r: &Reload) -> Result<std::collections::BTreeSet<String>, String> {
    let me = unsafe { libc::geteuid() };
    let text = match safefs::read(&r.assigned, MAX, Owner::ClosedUid(me)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("the list of assigned names cannot be used: {e}")),
    };
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect())
}

/// Refuses a proposal with a name the administrator did not assign (§6, L10, I7).
fn unassigned(r: &Reload, p: (String, Routes)) -> Result<(String, Routes), String> {
    let names = assigned_names(r)?;
    if let Some(h) = p.1.keys().find(|h| !names.contains(h.as_str())) {
        return Err(format!(
            "the host name {h} is not assigned by the administrator (glassbox ingress assign {h} --user N); nothing was installed"
        ));
    }
    Ok(p)
}

/// What is installed, without the names no longer assigned; `None` when nothing
/// has to change. Anything that cannot be trusted leaves nothing (§6, I7, FAIL-2).
fn pruned(r: &Reload) -> Option<(String, Routes)> {
    let me = unsafe { libc::geteuid() };
    let old = match safefs::read(&r.fragment, MAX, Owner::Uid(me)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some((String::new(), Routes::new())),
    };
    let Ok((generation, mut routes)) = ingress::parse(&old, r.pool) else {
        return Some((String::new(), Routes::new()));
    };
    let Ok(names) = assigned_names(r) else {
        return Some((generation, Routes::new()));
    };
    let before = routes.len();
    routes.retain(|h, _| names.contains(h));
    (routes.len() != before).then_some((generation, routes))
}

fn result_of(generation: &str, ok: bool, message: String, dropped: Vec<String>) -> ProxyResult {
    ProxyResult {
        generation: generation.into(),
        result: if ok { "ok" } else { "failed" }.into(),
        message,
        dropped,
    }
}

/// Writes the result the module reads.
fn publish(r: &Reload, result: ProxyResult) -> ProxyResult {
    let text = serde_json::to_string(&result).unwrap_or_default();
    match ingress::write(&r.result, &text) {
        Ok(_) => result,
        Err(e) => ProxyResult {
            message: format!("{}; the result could not be written: {e}", result.message),
            result: "failed".into(),
            ..result
        },
    }
}

/// `caddy` runs the program with these arguments; an error is its message.
/// Caddy's own words quote what it read, so they go to the log of this root
/// program and never into the result the module reads (L10, FAIL-2).
pub fn reload(r: &Reload, caddy: &dyn Fn(&[&str]) -> Result<(), String>) -> ProxyResult {
    let proposal = safefs::read(&r.proposed, MAX, Owner::Folder)
        .map_err(|e| e.to_string())
        .and_then(|t| ingress::parse(&t, r.pool))
        .and_then(|p| unassigned(r, p));
    let out = match proposal {
        Ok((generation, routes)) => apply(r, caddy, &generation, routes),
        Err(e) => {
            // a refused proposal still takes unassigned names out of what is served
            let refusal = format!("The proposed proxy file was refused: {e}");
            match pruned(r) {
                None => result_of("", false, refusal, vec![]),
                Some((generation, routes)) => {
                    let out = apply(r, caddy, &generation, routes);
                    let message = format!(
                        "{refusal} Names no longer assigned were taken out of what is served: {}",
                        out.message
                    );
                    result_of("", false, message, out.dropped)
                }
            }
        }
    };
    publish(r, out)
}

fn apply(
    r: &Reload,
    caddy: &dyn Fn(&[&str]) -> Result<(), String>,
    generation: &str,
    mut routes: Routes,
) -> ProxyResult {
    let done = result_of;
    let me = unsafe { libc::geteuid() };
    if let Err(e) = safefs::require_closed_folder(&r.fragment, me) {
        return done(
            generation,
            false,
            format!("The proxy file cannot be installed: {e}"),
            vec![],
        );
    }
    let admin = admin_of(&r.admin);
    if let Admin::Open(why) = &admin {
        // no http ingress is applied; what was installed is taken away
        let empty = ingress::caddyfile_as(&Routes::new(), generation);
        let msg = match ingress::write(&r.fragment, &empty) {
            Ok(_) => String::new(),
            Err(e) => format!(" The old routes could not be removed: {e}."),
        };
        return done(
            generation,
            false,
            format!(
                "Inbound HTTP is unavailable: {why}.{msg} Set `admin unix//run/caddy/admin.sock` \
                 in the global options of the Caddyfile and make the socket writable by \
                 root only."
            ),
            vec![],
        );
    }
    // Only a plain file of ours is put back; anything else is replaced, and said.
    let (previous, unreadable) = match safefs::read(&r.fragment, MAX, Owner::Uid(me)) {
        Ok(old) => (Some(old), String::new()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, String::new()),
        Err(e) => (
            None,
            format!(" The old proxy file cannot be put back ({e})."),
        ),
    };
    let restore = || match &previous {
        Some(old) => ingress::write(&r.fragment, old).map(|_| ()),
        None => safefs::remove(&r.fragment),
    };
    let caddyfile = r.caddyfile.to_string_lossy().into_owned();
    let mut dropped = Vec::new();
    loop {
        if let Err(e) = ingress::write(&r.fragment, &ingress::caddyfile_as(&routes, generation)) {
            return done(
                generation,
                false,
                format!("The proxy file could not be installed: {e}"),
                dropped,
            );
        }
        match caddy(&["validate", "--config", &caddyfile, "--adapter", "caddyfile"]) {
            Ok(()) => break,
            Err(e) => match ambiguous(&e).map(str::to_string) {
                Some(host) if routes.remove(&host).is_some() => dropped.push(host),
                _ => {
                    eprintln!("glassbox-proxy-reload: caddy validate: {e}");
                    let back = restore()
                        .err()
                        .map(|e| format!(" Putting back the old file failed: {e}."));
                    return done(
                        generation,
                        false,
                        format!(
                            "Caddy refused the new configuration (its message is in the journal of glassbox-proxy-reload).{}",
                            back.unwrap_or_default()
                        ),
                        dropped,
                    );
                }
            },
        }
    }
    let note = if dropped.is_empty() {
        String::new()
    } else {
        format!(
            " Left out, because your own Caddyfile defines them: {}.",
            dropped.join(", ")
        )
    };
    let note = format!("{note}{unreadable}");
    let socket = match admin {
        Admin::Socket(p) => p,
        Admin::Down(p) => {
            return done(
                generation,
                false,
                format!(
                    "Caddy is not running (its admin socket {} is missing). The host names are in place for its next start.{note}",
                    p.display()
                ),
                dropped,
            )
        }
        _ => {
            return done(
                generation,
                false,
                format!(
                    "Caddy's admin endpoint is off, so glassbox cannot reload Caddy; restart it \
                     (systemctl restart caddy).{note}"
                ),
                dropped,
            )
        }
    };
    let address = format!("unix/{}", socket.display());
    match caddy(&[
        "reload",
        "--config",
        &caddyfile,
        "--adapter",
        "caddyfile",
        "--address",
        &address,
    ]) {
        Ok(()) => done(generation, true, format!("Caddy reloaded.{note}"), dropped),
        Err(e) => {
            eprintln!("glassbox-proxy-reload: caddy reload: {e}");
            let back = restore()
                .err()
                .map(|e| format!(" Putting back the old file failed: {e}."));
            done(
                generation,
                false,
                format!(
                    "Caddy did not reload (its message is in the journal of glassbox-proxy-reload).{}{note}",
                    back.unwrap_or_default()
                ),
                dropped,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("paddock-proxy-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn setup(d: &Path, admin: &str) -> Reload {
        let routes: Routes = [
            (
                "a.example.com".to_string(),
                vec![("10.213.1.2".parse().unwrap(), 80)],
            ),
            ("b.example.com".to_string(), vec![]),
        ]
        .into();
        std::fs::write(d.join("proposed"), ingress::caddyfile(&routes)).unwrap();
        std::fs::write(d.join("assigned"), "a.example.com\nb.example.com\n").unwrap();
        Reload {
            proposed: d.join("proposed"),
            fragment: d.join("glassbox.caddy"),
            result: d.join("result"),
            caddyfile: d.join("Caddyfile"),
            admin: admin.into(),
            pool: Net::parse("10.213.0.0/16").unwrap(),
            assigned: d.join("assigned"),
        }
    }

    #[test]
    fn a_name_the_admin_defines_is_dropped_and_said() {
        let d = dir("drop");
        let r = setup(&d, "off");
        let calls = RefCell::new(Vec::new());
        let caddy = |args: &[&str]| {
            calls.borrow_mut().push(args[0].to_string());
            let text = std::fs::read_to_string(&r.fragment).unwrap();
            if args[0] == "validate" && text.contains("a.example.com {") {
                return Err("Error: adapting config using caddyfile: ambiguous site definition: a.example.com".into());
            }
            Ok(())
        };
        let out = reload(&r, &caddy);
        assert_eq!(out.dropped, ["a.example.com"]);
        let text = std::fs::read_to_string(&r.fragment).unwrap();
        assert!(!text.contains("a.example.com") && text.contains("b.example.com"));
        // the generation stays that of the proposal
        assert_eq!(
            out.generation,
            ingress::parse(&std::fs::read_to_string(&r.proposed).unwrap(), r.pool)
                .unwrap()
                .0
        );
        assert!(out.message.contains("a.example.com"));
        assert_eq!(read_result(&r.result).unwrap().unwrap(), out);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_open_admin_endpoint_applies_nothing() {
        // T26
        let d = dir("open");
        let r = setup(&d, "localhost:2019");
        std::fs::write(&r.fragment, "# old\n").unwrap();
        let caddy = |_: &[&str]| -> Result<(), String> { panic!("Caddy must not be called") };
        let out = reload(&r, &caddy);
        assert!(!out.ok() && out.message.contains("unavailable"));
        assert!(!std::fs::read_to_string(&r.fragment)
            .unwrap()
            .contains("example.com"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_refused_reload_puts_the_old_file_back() {
        let d = dir("back");
        let socket = d.join("admin.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let r = setup(&d, &format!("unix/{}", socket.display()));
        std::fs::write(&r.fragment, "# old\n").unwrap();
        let caddy = |a: &[&str]| {
            if a[0] == "reload" {
                Err("boom".to_string())
            } else {
                Ok(())
            }
        };
        let out = reload(&r, &caddy);
        // Caddy's words are not given to the module (L10)
        assert!(!out.ok() && !out.message.contains("boom"));
        assert_eq!(std::fs::read_to_string(&r.fragment).unwrap(), "# old\n");
        // a socket other users may write is refused (H2)
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(admin_of(&r.admin), Admin::Open(_)));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_crafted_proposal_is_refused_untouched() {
        // T40
        let d = dir("craft");
        let r = setup(&d, "off");
        std::fs::write(
            &r.proposed,
            "# generation 1\na.example.com {\n\tfile_server\n}\n",
        )
        .unwrap();
        let caddy = |_: &[&str]| -> Result<(), String> { panic!("Caddy must not be called") };
        let out = reload(&r, &caddy);
        assert!(!out.ok() && !r.fragment.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_link_as_proposal_leaks_nothing() {
        // L10, FAIL-2: root must not read through what the module places
        let d = dir("link");
        let r = setup(&d, "off");
        let secret = d.join("secret");
        std::fs::write(&secret, "SECRET-FIRST-LINE\nmore\n").unwrap();
        std::fs::remove_file(&r.proposed).unwrap();
        std::os::unix::fs::symlink(&secret, &r.proposed).unwrap();
        let caddy = |_: &[&str]| -> Result<(), String> { panic!("Caddy must not be called") };
        let out = reload(&r, &caddy);
        assert!(!out.ok() && !r.fragment.exists());
        let text = std::fs::read_to_string(&r.result).unwrap();
        assert!(!text.contains("SECRET") && text.contains("link"), "{text}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_planted_new_link_is_not_followed() {
        let d = dir("planted");
        let r = setup(&d, "off");
        let victim = d.join("victim");
        std::fs::write(&victim, "original\n").unwrap();
        std::os::unix::fs::symlink(&victim, d.join("glassbox.new")).unwrap();
        let out = reload(&r, &|_: &[&str]| Ok(()));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original\n");
        assert!(!out.message.is_empty());
        let meta = std::fs::symlink_metadata(&r.fragment).unwrap();
        assert!(meta.file_type().is_file());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_installed_link_is_not_put_back() {
        // the previous fragment is read only if it is a plain file of ours
        let d = dir("prevlink");
        let socket = d.join("admin.sock");
        let _l = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let r = setup(&d, &format!("unix/{}", socket.display()));
        let secret = d.join("secret");
        std::fs::write(&secret, "SECRET-FIRST-LINE\n").unwrap();
        std::os::unix::fs::symlink(&secret, &r.fragment).unwrap();
        let caddy = |a: &[&str]| {
            if a[0] == "reload" {
                Err("boom".to_string())
            } else {
                Ok(())
            }
        };
        let out = reload(&r, &caddy);
        assert!(!out.ok());
        assert!(!out.message.contains("SECRET"));
        assert!(
            !r.fragment.exists()
                || !std::fs::read_to_string(&r.fragment)
                    .unwrap()
                    .contains("SECRET")
        );
        assert_eq!(
            std::fs::read_to_string(&secret).unwrap(),
            "SECRET-FIRST-LINE\n"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_folder_that_is_a_link_is_refused() {
        // the folder swapped for a link to somewhere else
        let d = dir("dirlink");
        let mut r = setup(&d, "off");
        let real = d.join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, d.join("lnk")).unwrap();
        r.fragment = d.join("lnk/glassbox.caddy");
        let out = reload(&r, &|_: &[&str]| Ok(()));
        assert!(!out.ok());
        assert!(std::fs::read_dir(&real).unwrap().next().is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn only_assigned_names_are_installed() {
        // §6, L10: b.example.com is not on the list
        let d = dir("assigned");
        let r = setup(&d, "off");
        std::fs::write(d.join("assigned"), "# the list\na.example.com\n").unwrap();
        let caddy = |_: &[&str]| -> Result<(), String> { panic!("Caddy must not be called") };
        let out = reload(&r, &caddy);
        assert!(
            !out.ok() && out.message.contains("b.example.com is not assigned"),
            "{}",
            out.message
        );
        assert!(!r.fragment.exists());
        // no list at all: nothing is taken (FAIL-2)
        std::fs::remove_file(d.join("assigned")).unwrap();
        assert!(!reload(&r, &caddy).ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn caddys_words_never_reach_the_result() {
        // L10, FAIL-2: Caddy quotes what it read, e.g. the first line of a root file
        let d = dir("words");
        let r = setup(&d, "off");
        let caddy = |_: &[&str]| -> Result<(), String> {
            Err("subject does not qualify: 'root:$6$SECRETHASH:19000'".into())
        };
        let out = reload(&r, &caddy);
        assert!(!out.ok() && out.message.contains("refused"));
        let text = std::fs::read_to_string(&r.result).unwrap();
        assert!(!text.contains("SECRETHASH") && !out.message.contains("SECRETHASH"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_fragment_folder_others_can_write_is_refused() {
        // L10: the module must not be able to replace what Caddy imports
        let d = dir("openfolder");
        let mut r = setup(&d, "off");
        let inst = d.join("inst");
        std::fs::create_dir(&inst).unwrap();
        std::fs::set_permissions(&inst, std::fs::Permissions::from_mode(0o777)).unwrap();
        r.fragment = inst.join("glassbox.caddy");
        let caddy = |_: &[&str]| -> Result<(), String> { panic!("Caddy must not be called") };
        let out = reload(&r, &caddy);
        assert!(
            !out.ok() && out.message.contains("closed to other users"),
            "{}",
            out.message
        );
        assert!(!r.fragment.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_name_unassigned_stops_being_served_though_the_proposal_is_refused() {
        // §6, I7, FAIL-2: a and b installed, b unassigned, the module keeps proposing b
        let d = dir("unassign");
        let r = setup(&d, "off");
        let caddy = |_: &[&str]| Ok(());
        reload(&r, &caddy);
        let text = std::fs::read_to_string(&r.fragment).unwrap();
        assert!(text.contains("a.example.com") && text.contains("b.example.com"));
        std::fs::write(d.join("assigned"), "a.example.com\n").unwrap();
        let out = reload(&r, &caddy);
        assert!(!out.ok() && out.message.contains("b.example.com is not assigned"));
        let text = std::fs::read_to_string(&r.fragment).unwrap();
        assert!(
            text.contains("a.example.com") && !text.contains("b.example.com"),
            "{text}"
        );
        // and with the list gone, nothing stays served
        std::fs::remove_file(d.join("assigned")).unwrap();
        reload(&r, &caddy);
        assert!(!std::fs::read_to_string(&r.fragment)
            .unwrap()
            .contains("example.com"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_list_in_a_folder_others_can_write_is_refused() {
        // FAIL-2: a list the module could have changed means nothing is installed
        let d = dir("openlist");
        let mut r = setup(&d, "off");
        let open = d.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::write(open.join("assigned"), "a.example.com\nb.example.com\n").unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        r.assigned = open.join("assigned");
        let caddy = |_: &[&str]| -> Result<(), String> { panic!("Caddy must not be called") };
        let out = reload(&r, &caddy);
        assert!(
            !out.ok() && out.message.contains("not closed"),
            "{}",
            out.message
        );
        assert!(!r.fragment.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Runs the unit's ExecStart with the program replaced by `echo`.
    fn exec_start(user: &str) -> String {
        let unit = include_str!("../packaging/glassbox-network.service");
        let line = unit.lines().find(|l| l.starts_with("ExecStart=")).unwrap();
        let script = line.split('\'').nth(1).unwrap().replace("$$", "$");
        let script = script.replace("exec /usr/bin/glassbox-network", "exec echo");
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .env("GLASSBOX_PROXY_USER", user)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    #[test]
    fn the_module_unit_carries_the_proxy_user() {
        // NET-6, I9: without it Caddy's traffic to the boxes is dropped
        assert!(exec_start("root").contains("--proxy-uid 0"));
        // FAIL-2, FAIL-3: no such user means no flag, not `nobody`
        let none = exec_start("no-such-user-glassbox");
        assert!(
            !none.contains("--proxy-uid") && !none.contains("65534"),
            "{none}"
        );
        assert!(none.contains("--ingress-file"));
    }
}
