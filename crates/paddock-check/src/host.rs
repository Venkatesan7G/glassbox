//! Host compatibility (DESIGN §11.4, §6.3). Reads settings and reports them;
//! never changes one (SEC-5).

use std::ffi::CStr;
use std::fs;
use std::io;
use std::path::Path;

use paddock_isolation_ns::landlock;

use crate::{version, Line};

/// The oldest kernel glassbox is tested on.
pub const TESTED_KERNEL: (u64, u64) = (5, 15);

pub fn kernel_release() -> io::Result<String> {
    // SAFETY: uname fills the zeroed struct with NUL-terminated strings.
    unsafe {
        let mut name: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut name) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(CStr::from_ptr(name.release.as_ptr())
            .to_string_lossy()
            .into_owned())
    }
}

fn kernel() -> Line {
    match kernel_release() {
        Ok(release) => {
            let v = version::parse(&release);
            let found = (
                v.first().copied().unwrap_or(0),
                v.get(1).copied().unwrap_or(0),
            );
            if found >= TESTED_KERNEL {
                Line::ok(format!("Linux kernel {release}"))
            } else {
                Line::warn(
                    format!("Linux kernel {release} is older than glassbox is tested on"),
                    "Update the system to get a newer kernel",
                )
            }
        }
        Err(e) => Line::warn(
            format!("Could not read the kernel version: {e}"),
            "Check the system is a normal Linux installation",
        ),
    }
}

fn resource_limits() -> Line {
    let fix = "Boot the system with cgroup v2 (the default on current distributions)";
    match fs::read_to_string("/sys/fs/cgroup/cgroup.controllers") {
        Ok(text) => {
            let missing: Vec<&str> = ["cpu", "memory", "pids"]
                .into_iter()
                .filter(|c| !text.split_ascii_whitespace().any(|a| a == *c))
                .collect();
            if missing.is_empty() {
                Line::ok("Resource limits (cgroup v2) are available")
            } else {
                Line::fail(
                    format!("Resource limits are missing: {}", missing.join(", ")),
                    fix,
                )
            }
        }
        Err(e) => Line::fail(format!("cgroup v2 is not available: {e}"), fix),
    }
}

fn setting(path: &str) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(v) => Ok(Some(v.trim().to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn user_namespaces() -> Line {
    let fix = "An administrator must allow user namespaces; glassbox does not change this itself";
    let read = || -> io::Result<Line> {
        if setting("/proc/sys/user/max_user_namespaces")?.as_deref() == Some("0") {
            return Ok(Line::fail(
                "User namespaces are switched off on this machine",
                fix,
            ));
        }
        if !Path::new("/proc/self/ns/user").exists() {
            return Ok(Line::fail("This kernel has no user namespaces", fix));
        }
        let restricted = setting("/proc/sys/kernel/unprivileged_userns_clone")?.as_deref()
            == Some("0")
            || setting("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")?.as_deref()
                == Some("1");
        Ok(Line::ok(if restricted {
            "User namespaces are available to the glassbox service (restricted for ordinary users)"
        } else {
            "User namespaces are available"
        }))
    };
    read().unwrap_or_else(|e| Line::fail(format!("Could not check user namespaces: {e}"), fix))
}

fn file_rules() -> Line {
    match landlock::abi() {
        Ok(Some(abi)) => Line::ok(format!("Landlock file access rules (version {abi})")),
        Ok(None) => Line::warn(
            "The kernel has no Landlock, so boxes are marked as weaker",
            "Use a kernel with Landlock enabled (5.13 or newer)",
        ),
        Err(e) => Line::fail(
            format!("Could not ask the kernel about Landlock: {e}"),
            "Update the system's kernel",
        ),
    }
}

fn virtual_machines() -> Line {
    if Path::new("/dev/kvm").exists() {
        Line::ok("KVM is available (the microvm tier arrives in a later version)")
    } else {
        Line::warn(
            "No KVM: programs not built here cannot get the microvm tier",
            "Use a machine or VM with hardware virtualisation",
        )
    }
}

fn firewall() -> Line {
    if ["/usr/sbin/nft", "/sbin/nft"]
        .iter()
        .any(|p| Path::new(p).exists())
    {
        Line::ok("nftables is installed (used when networking arrives)")
    } else {
        Line::warn(
            "nftables is not installed; networking will need it",
            "sudo apt install nftables",
        )
    }
}

fn disk_limits(data_dir: &Path) -> Line {
    let fix = "Disk use of a box is not limited yet; watch free space";
    let mounts = match fs::read_to_string("/proc/mounts") {
        Ok(m) => m,
        Err(e) => return Line::warn(format!("Could not read the mounted filesystems: {e}"), fix),
    };
    // The mount holding the longest prefix of the data folder.
    let best = mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ').skip(1);
            Some((f.next()?, f.next()?, f.next()?))
        })
        .filter(|(at, _, _)| data_dir.starts_with(at))
        .max_by_key(|(at, _, _)| at.len());
    match best {
        Some((_, kind, options))
            if options.contains("prjquota") || options.contains("usrquota") =>
        {
            Line::ok(format!("The {kind} filesystem supports disk quotas"))
        }
        Some((_, kind, _)) => Line::warn(
            format!("The {kind} filesystem holding box data has no quotas enabled"),
            fix,
        ),
        None => Line::warn("Could not find the filesystem holding box data", fix),
    }
}

fn package_tools() -> Line {
    if Path::new("/usr/bin/dpkg-query").exists() {
        Line::ok("The package database (dpkg) is available")
    } else {
        Line::fail(
            "glassbox needs a Debian or Ubuntu style package database (dpkg)",
            "Use Debian or Ubuntu; other distributions are not supported yet",
        )
    }
}

/// The machine's Caddyfile; read only, never written (phase 2 design §6).
const CADDYFILE: &str = "/etc/caddy/Caddyfile";

/// What the Caddyfile must import: the fragment the root oneshot installs in a
/// folder only root writes (L10, FAIL-2). Fixed, not under the data dir; the
/// same as `paddock_network::proxy::INSTALLED_FRAGMENT` (a test holds the two
/// together; the network module is a dependency of the tests only).
const INSTALLED_FRAGMENT: &str = "/var/lib/glassbox/proxy-installed/glassbox.caddy";

/// Where the fragment was before (the module's own folder): importing it is
/// said, as the module could put anything in it (L10).
const OLD_FRAGMENT: &str = "/var/lib/glassbox/proxy/glassbox.caddy";

/// The reverse proxy for ways in by host name (phase 2 design §6, NET-6,
/// H2, T26): Caddy installed, its Caddyfile importing glassbox's fragment,
/// and an admin endpoint other local users cannot use. Read and said only;
/// glassbox never changes Caddy's configuration (SEC-5).
fn reverse_proxy() -> Vec<Line> {
    let installed = ["/usr/bin/caddy", "/usr/local/bin/caddy"]
        .iter()
        .any(|p| Path::new(p).exists());
    let text = match fs::read_to_string(CADDYFILE) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    };
    caddy_lines(installed, text, Path::new(INSTALLED_FRAGMENT), |p| {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(p).map(|m| m.mode())
    })
}

/// [`reverse_proxy`] on what was read: testable without a Caddy.
fn caddy_lines(
    installed: bool,
    caddyfile: io::Result<Option<String>>,
    fragment: &Path,
    mode_of: impl Fn(&Path) -> io::Result<u32>,
) -> Vec<Line> {
    let import = format!("import {}", fragment.display());
    if !installed {
        return vec![Line::warn(
            "Caddy is not installed: ways in by host name (ingress) are unavailable; forwarded \
             ports still work",
            format!("sudo apt install caddy, then add to {CADDYFILE}: {import}"),
        )];
    }
    let text = match caddyfile {
        Ok(Some(text)) => text,
        Ok(None) => {
            return vec![Line::warn(
                format!("Caddy is installed but has no {CADDYFILE}"),
                format!("Create it with the line: {import}"),
            )]
        }
        Err(e) => {
            return vec![Line::warn(
                format!("Could not read {CADDYFILE}: {e}"),
                "Check that it can be read",
            )]
        }
    };
    let words: Vec<Vec<&str>> = text
        .lines()
        .map(|l| {
            l.split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect()
        })
        .collect();
    let imports = |f: &Path| {
        words
            .iter()
            .any(|w| w.len() == 2 && w[0] == "import" && Path::new(w[1]) == f)
    };
    // The place before L10: the module's own folder, which it can write.
    let mut lines = vec![if imports(Path::new(OLD_FRAGMENT)) {
        Line::warn(
            format!(
                "Caddy imports {OLD_FRAGMENT}, a file the network module can write; glassbox \
                 no longer installs its sites there"
            ),
            format!("In {CADDYFILE}, replace that import line with this one, then reload Caddy: {import}"),
        )
    } else if imports(fragment) {
        Line::ok(format!("Caddy imports glassbox's sites ({import})"))
    } else {
        Line::warn(
            "Caddy does not import glassbox's sites, so ways in by host name are not served",
            format!("Add this line to {CADDYFILE}, then reload Caddy: {import}"),
        )
    }];
    // H2: only an endpoint other local users cannot reach is safe to manage.
    let admin = "{\n  admin unix//run/caddy/admin.sock\n}";
    let endpoint = words
        .iter()
        .find(|w| w.first() == Some(&"admin"))
        .and_then(|w| w.get(1).copied());
    lines.push(match endpoint {
        Some("off") => Line::warn(
            "Caddy's admin endpoint is off: glassbox cannot reload Caddy, so ways in by host name \
             are not confirmed and their addresses stay held",
            format!("Use a socket instead, at the top of {CADDYFILE}: {admin}"),
        ),
        Some(socket) if socket.starts_with("unix/") => {
            let path = socket
                .trim_start_matches("unix/")
                .split('|')
                .next()
                .unwrap_or("");
            match mode_of(Path::new(path)) {
                Ok(mode) if mode & 0o002 == 0 => Line::ok(format!(
                    "Caddy's admin endpoint is a socket other users cannot write ({path})"
                )),
                Ok(_) => Line::warn(
                    format!(
                        "Inbound HTTP unavailable: Caddy's admin socket {path} lets any local user \
                         change routes"
                    ),
                    "Make it mode 0600 or 0660 to a group of its own (unix//path|0600)",
                ),
                Err(e) => Line::warn(
                    format!("Caddy's admin socket {path} cannot be looked at: {e}"),
                    "Start Caddy, or check the admin line",
                ),
            }
        }
        _ => Line::warn(
            "Inbound HTTP unavailable: Caddy's admin endpoint lets any local user change routes",
            format!("Add at the top of {CADDYFILE}: {admin}"),
        ),
    });
    lines
}

/// What approvals mean for agents (phase 2 design §4.5): said, not checked.
fn agents() -> Line {
    Line::ok(
        "Agents with a user of their own wait for a person (or the administrator) before \
         outside access opens. An agent running under your own user is you to glassbox: it can \
         say it is a person and approve; such approvals are shown as \"a client that said it \
         was a person\". Give agents their own user to hold them back.",
    )
}

/// All host checks.
pub fn check(data_dir: &Path) -> Vec<Line> {
    let mut lines = vec![
        agents(),
        kernel(),
        resource_limits(),
        user_namespaces(),
        file_rules(),
        package_tools(),
        virtual_machines(),
        firewall(),
        disk_limits(data_dir),
    ];
    lines.extend(reverse_proxy());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Status;

    #[test]
    fn caddy_is_checked_for_the_import_line_and_a_closed_admin_endpoint() {
        // §6, H2, T26 core side: said, never changed.
        let fragment = Path::new(INSTALLED_FRAGMENT);
        let file = |t: &str| Ok(Some(t.to_string()));
        let socket = |mode: u32| move |_: &Path| -> io::Result<u32> { Ok(mode) };
        let good = "{\n admin unix//run/caddy/admin.sock\n}\nimport /var/lib/glassbox/proxy-installed/glassbox.caddy\n";
        let l = caddy_lines(true, file(good), fragment, socket(0o140600));
        assert!(l.iter().all(|x| x.status == Status::Ok), "{l:?}");
        // No import line; a commented one does not count.
        let l = caddy_lines(
            true,
            file("{\n admin unix//run/caddy/admin.sock\n}\n# import /var/lib/glassbox/proxy-installed/glassbox.caddy\n"),
            fragment,
            socket(0o140600),
        );
        assert_eq!(l[0].status, Status::Warn);
        assert!(l[0]
            .fix
            .contains("import /var/lib/glassbox/proxy-installed/glassbox.caddy"));
        // The default endpoint (TCP on localhost) and a socket others can write.
        let l = caddy_lines(true, file("example.com {\n}\n"), fragment, socket(0));
        assert!(l[1].message.contains("any local user"), "{l:?}");
        let l = caddy_lines(true, file(good), fragment, socket(0o140666));
        assert!(l[1].message.contains("any local user"), "{l:?}");
        let l = caddy_lines(true, file("{\n admin off\n}\n"), fragment, socket(0));
        assert!(l[1].message.contains("off"));
        // Not installed, no file, unreadable: said with a fix.
        for l in [
            caddy_lines(false, Ok(None), fragment, socket(0)),
            caddy_lines(true, Ok(None), fragment, socket(0)),
            caddy_lines(true, Err(io::Error::other("denied")), fragment, socket(0)),
        ] {
            assert!(l
                .iter()
                .all(|x| x.status == Status::Warn && !x.fix.is_empty()));
        }
    }

    #[test]
    fn the_import_line_names_the_fragment_the_oneshot_installs() {
        // L10: the module's own folder is not what Caddy may import.
        assert_eq!(
            INSTALLED_FRAGMENT,
            paddock_network::proxy::INSTALLED_FRAGMENT
        );
        let old = "{\n admin unix//run/caddy/admin.sock\n}\nimport /var/lib/glassbox/proxy/glassbox.caddy\n";
        let l = caddy_lines(
            true,
            Ok(Some(old.into())),
            Path::new(INSTALLED_FRAGMENT),
            |_| Ok(0o140600),
        );
        assert_eq!(
            l[0].status,
            Status::Warn,
            "the old import line is not enough: {l:?}"
        );
        assert!(
            l[0].fix.ends_with(&format!("import {INSTALLED_FRAGMENT}")),
            "{l:?}"
        );
        assert!(l[0].message.contains(OLD_FRAGMENT), "said precisely: {l:?}");
        // Both lines: the old one is still said, as the module could write it.
        let both = format!("{old}import {INSTALLED_FRAGMENT}\n");
        let l = caddy_lines(true, Ok(Some(both)), Path::new(INSTALLED_FRAGMENT), |_| {
            Ok(0o140600)
        });
        assert_eq!(l[0].status, Status::Warn, "{l:?}");
    }

    #[test]
    fn every_finding_that_is_not_ok_has_a_fix() {
        for line in check(Path::new("/var/lib/glassbox")) {
            assert!(!line.message.is_empty());
            assert!(
                line.status == Status::Ok || !line.fix.is_empty(),
                "{line:?}"
            );
        }
    }
}
