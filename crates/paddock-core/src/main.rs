//! `glassboxd`: the core daemon, (as `glassboxd shim`) the monitor of one
//! box, and (as `glassboxd copy`) the copy of a project into a box.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;

use paddock_core::daemon::{self, Options};
use paddock_core::supervisor::Settings;
use paddock_core::writer::Retention;

const USAGE: &str = "usage: glassboxd [--data-dir DIR] [--runtime-dir DIR] [--socket PATH]
  [--socket-group GID] [--agent-uid UID]... [--cgroup-root DIR] [--init PATH]
  [--project-cap-mb N] [--retention-days N] [--buffer-lines N]
  [--keep-records-seconds N] [--stop-grace-ms N] [--monitor-stall-ms N]
  [--monitor-cpus N] [--registry-ca FILE]
  [--release-hold-seconds N] [--plugin-dir DIR] [--plugin-uid PLUGIN=UID]...";

/// Under systemd with `DelegateSubgroup=core` the service's own group is the
/// root; otherwise a group of glassbox's own.
fn default_cgroup_root() -> io::Result<PathBuf> {
    let own = std::fs::read_to_string("/proc/self/cgroup")?;
    let path = own.lines().find_map(|l| l.strip_prefix("0::"));
    Ok(match path.and_then(|p| p.strip_suffix("/core")) {
        Some(parent) if !parent.is_empty() => PathBuf::from(format!("/sys/fs/cgroup{parent}")),
        _ => PathBuf::from("/sys/fs/cgroup/glassbox"),
    })
}

/// `--plugin-uid <plugin>=<uid>`: the user a shipped plugin must connect as
/// (phase 2 design §1.2). Never root, and only for plugins shipped with
/// glassbox (PLG-6).
fn plugin_uid(value: &str) -> Result<(String, u32), String> {
    let (name, uid) = value
        .split_once('=')
        .ok_or_else(|| format!("--plugin-uid needs <plugin>=<user number>, not {value}"))?;
    if paddock_api::plugin::shipped(name).is_none() {
        return Err(format!(
            "--plugin-uid: {name:?} is not a plugin shipped with glassbox"
        ));
    }
    let uid: u32 = uid
        .parse()
        .map_err(|_| format!("--plugin-uid {value}: needs a user number after ="))?;
    if uid == 0 {
        return Err(format!("--plugin-uid {value}: a plugin never runs as root"));
    }
    Ok((name.to_string(), uid))
}

fn options(args: &[String]) -> Result<Options, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find myself: {e}"))?;
    let mut options = Options {
        settings: Settings {
            data_dir: "/var/lib/glassbox".into(),
            runtime_dir: "/run/glassbox".into(),
            cgroup_root: PathBuf::new(),
            init: exe.with_file_name("paddock-init"),
            shim: exe,
            buffer_lines: 20_000,
            keep_records_ms: 24 * 3600 * 1000,
            stop_grace_ms: 10_000,
            monitor_stall_ms: paddock_core::shimproto::DEFAULT_STALL_MS,
            monitor_cpus: None,
            registry_ca: None,
            release_hold_ms: paddock_core::netstate::RELEASE_HOLD_MS,
        },
        socket: paddock_api::DEFAULT_SOCKET.into(),
        socket_group: None,
        agent_uids: Vec::new(),
        retention: Retention {
            project_bytes: 500 * 1024 * 1024,
            days: 30,
            every: std::time::Duration::from_secs(10),
        },
        plugin_dir: PathBuf::new(),
        plugin_uids: BTreeMap::new(),
    };
    let mut plugin_dir = None;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))?;
        let number = || -> Result<u64, String> {
            value
                .parse()
                .map_err(|_| format!("{flag} needs a number, not {value}"))
        };
        let id = || -> Result<u32, String> {
            u32::try_from(number()?).map_err(|_| format!("{value} is too large"))
        };
        let settings = &mut options.settings;
        match flag.as_str() {
            "--data-dir" => settings.data_dir = value.into(),
            "--runtime-dir" => settings.runtime_dir = value.into(),
            "--cgroup-root" => settings.cgroup_root = value.into(),
            "--init" => settings.init = value.into(),
            "--buffer-lines" => settings.buffer_lines = number()? as usize,
            "--keep-records-seconds" => settings.keep_records_ms = number()? * 1000,
            "--stop-grace-ms" => settings.stop_grace_ms = number()?,
            "--monitor-stall-ms" => settings.monitor_stall_ms = number()?.max(1),
            // C12: the processor limit of every box monitor; without it a
            // monitor has its box's (RT1-2). Bounded as a box's `--cpus`.
            "--monitor-cpus" => {
                let cpus: f64 = value
                    .parse()
                    .map_err(|_| format!("{flag} needs a number, not {value}"))?;
                if !(0.01..=4096.0).contains(&cpus) {
                    return Err(format!("{flag} must be between 0.01 and 4096"));
                }
                settings.monitor_cpus = Some(cpus);
            }
            // C1: a certificate authority build boxes also trust, for a site
            // whose registry traffic passes a TLS-inspecting proxy (and the
            // tests' pretend registry). Read now: a bad file stops the start.
            "--registry-ca" => {
                settings.registry_ca = Some(paddock_core::build::read_ca(value)?);
            }
            // Shorter than the longest name lifetime (1 h) lets a name cached
            // in another box reach the address's next holder: tests only.
            "--release-hold-seconds" => settings.release_hold_ms = number()?.saturating_mul(1000),
            "--socket" => options.socket = value.into(),
            "--socket-group" => options.socket_group = Some(id()?),
            "--agent-uid" => options.agent_uids.push(id()?),
            "--project-cap-mb" => options.retention.project_bytes = number()? * 1024 * 1024,
            "--retention-days" => options.retention.days = id()?,
            "--plugin-dir" => plugin_dir = Some(PathBuf::from(value)),
            "--plugin-uid" => {
                let (name, uid) = plugin_uid(value)?;
                if options.plugin_uids.insert(name.clone(), uid).is_some() {
                    return Err(format!("--plugin-uid names plugin {name} twice"));
                }
            }
            _ => return Err(format!("unknown option {flag}\n{USAGE}")),
        }
    }
    options.plugin_dir = plugin_dir.unwrap_or_else(|| options.settings.runtime_dir.join("plugins"));
    for path in [
        &options.settings.data_dir,
        &options.settings.runtime_dir,
        &options.settings.init,
        &options.socket,
        &options.plugin_dir,
    ] {
        if !path.is_absolute() {
            return Err(format!("{} must be an absolute path", path.display()));
        }
    }
    if options.settings.cgroup_root.as_os_str().is_empty() {
        options.settings.cgroup_root = default_cgroup_root()
            .map_err(|e| format!("cannot read the resource limits glassbox runs under: {e}"))?;
    }
    if !options.settings.cgroup_root.starts_with("/sys/fs/cgroup")
        || options.settings.cgroup_root == *"/sys/fs/cgroup"
    {
        return Err("--cgroup-root must be a folder inside /sys/fs/cgroup".into());
    }
    Ok(options)
}

/// Blocks the signals the daemon waits for, before any thread starts.
fn block_signals() -> io::Result<libc::sigset_t> {
    // SAFETY: the set is initialised before use.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut set) != 0
            || libc::sigaddset(&mut set, libc::SIGTERM) != 0
            || libc::sigaddset(&mut set, libc::SIGINT) != 0
        {
            return Err(io::Error::last_os_error());
        }
        match libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) {
            0 => Ok(set),
            e => Err(io::Error::from_raw_os_error(e)),
        }
    }
}

fn netns_check(args: &[String]) -> i32 {
    use paddock_isolation_ns::netns;
    use std::os::fd::AsFd;
    // `--without-process-1-access`: the network module's variant (N9), for
    // the tests that run it as the module's user.
    type Check = fn(std::os::fd::BorrowedFd<'_>) -> io::Result<()>;
    let (check, path): (Check, &String) = match args {
        [path] => (netns::check_box_netns, path),
        [flag, path] if flag == "--without-process-1-access" => {
            (netns::check_box_netns_without_process_1_access, path)
        }
        _ => {
            eprintln!(
                "usage: glassboxd netns-check [--without-process-1-access] <network namespace file>"
            );
            return 2;
        }
    };
    let checked = std::fs::File::open(path).and_then(|f| check(f.as_fd()));
    match checked {
        Ok(()) => {
            println!("accepted: {path} is a box's own network namespace");
            0
        }
        Err(e) => {
            println!("refused: {path}: {e}");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("shim") {
        std::process::exit(paddock_core::shim::main());
    }
    // Started by the core to copy a project (RT2-2).
    if args.first().map(String::as_str) == Some("copy") {
        std::process::exit(paddock_core::copy::main(&args[1..]));
    }
    // The check a box monitor makes before handing a network namespace on
    // (phase 2 design §2 step 1, L1), on a namespace file named here. Reads
    // only; for `glassbox check` and the tests of T32.
    if args.first().map(String::as_str) == Some("netns-check") {
        std::process::exit(netns_check(&args[1..]));
    }
    let result = options(&args).and_then(|options| {
        block_signals()
            .and_then(|signals| daemon::run(options, signals))
            .map_err(|e| e.to_string())
    });
    if let Err(message) = result {
        // The service cannot run, so the service log is the place to say it.
        eprintln!("core.error: the glassbox service cannot run: {message}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &[&str]) -> Result<Options, String> {
        let mut args: Vec<String> = [
            "--cgroup-root",
            "/sys/fs/cgroup/test",
            "--runtime-dir",
            "/r",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        args.extend(extra.iter().map(|s| s.to_string()));
        options(&args)
    }

    #[test]
    fn plugin_sockets_default_to_the_runtime_folder() {
        let o = parse(&[]).unwrap();
        assert_eq!(o.plugin_dir, PathBuf::from("/r/plugins"));
        assert!(o.plugin_uids.is_empty());
    }

    #[test]
    fn plugin_options_are_read() {
        let o = parse(&[
            "--plugin-dir",
            "/t/plugins",
            "--plugin-uid",
            "network=65510",
        ])
        .unwrap();
        assert_eq!(o.plugin_dir, PathBuf::from("/t/plugins"));
        assert_eq!(o.plugin_uids.get("network"), Some(&65510));
        assert_eq!(o.plugin_uids.len(), 1);
    }

    #[test]
    fn addresses_are_held_one_hour_and_five_seconds_unless_told_otherwise() {
        // I6 (a), N13.
        assert_eq!(parse(&[]).unwrap().settings.release_hold_ms, 3_605_000);
        let o = parse(&["--release-hold-seconds", "40"]).unwrap();
        assert_eq!(o.settings.release_hold_ms, 40_000);
        assert!(parse(&["--release-hold-seconds", "x"]).is_err());
    }

    #[test]
    fn monitors_keep_their_boxs_limit_unless_told_otherwise() {
        // C12: default unchanged (RT1-2); the switch is bounded like --cpus.
        assert_eq!(parse(&[]).unwrap().settings.monitor_cpus, None);
        let o = parse(&["--monitor-cpus", "0.5"]).unwrap();
        assert_eq!(o.settings.monitor_cpus, Some(0.5));
        for bad in ["0", "0.001", "5000", "x", "-1", "NaN", "inf"] {
            assert!(parse(&["--monitor-cpus", bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn plugin_options_that_would_weaken_the_checks_are_refused() {
        // PLG-6 and phase 2 design §1.2: never uid 0, only shipped plugins,
        // one user per plugin, an absolute folder.
        for bad in [
            &["--plugin-uid", "network=0"][..],
            &["--plugin-uid", "my-plugin=65510"],
            &["--plugin-uid", "network"],
            &["--plugin-uid", "network="],
            &["--plugin-uid", "=65510"],
            &["--plugin-uid", "network=abc"],
            &["--plugin-uid", "network=-1"],
            &["--plugin-uid", "network=4294967296"],
            &[
                "--plugin-uid",
                "network=65510",
                "--plugin-uid",
                "network=65511",
            ],
            &["--plugin-dir", "plugins"],
            &["--plugin-dir", ""],
        ] {
            assert!(parse(bad).is_err(), "{bad:?} was accepted");
        }
    }
}
