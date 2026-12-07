//! SEC-8 and FAIL-2 at every build step: when a step cannot be done, the app
//! never runs and nothing of the box remains.
//!
//! These tests create namespaces and resource groups, so they are ignored by
//! `cargo test` and run by `tests/e2e/test_06_driver.sh` in the dev VM. They
//! fail, rather than skip, when run without what they need.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use paddock_isolation_ns::cgroup::{self, Cgroup, CgroupLimits};
use paddock_isolation_ns::closure::{self, PackageDb};
use paddock_isolation_ns::seccomp;
use paddock_isolation_ns::spawn::{
    self, kill_and_reap, NetworkWiring, NoNetwork, SpawnRequest, Spawned,
};
use paddock_isolation_ns::{BoxConfig, FsRules, InitMsg};

const UID: u32 = 0x7100_0000;

struct Host {
    base: PathBuf,
    cgroups: PathBuf,
    closure: PathBuf,
    init: PathBuf,
}

fn host() -> &'static Host {
    static HOST: OnceLock<Host> = OnceLock::new();
    HOST.get_or_init(|| {
        assert!(
            Path::new("/etc/glassbox-dev-vm").exists(),
            "driver tests run only in the dev VM"
        );
        let base = PathBuf::from(
            std::env::var("GLASSBOX_DRIVER_DIR").expect("GLASSBOX_DRIVER_DIR is not set"),
        );
        let cgroups = PathBuf::from(
            std::env::var("GLASSBOX_DRIVER_CGROUP").expect("GLASSBOX_DRIVER_CGROUP is not set"),
        );
        let init = PathBuf::from(std::env::var("GLASSBOX_INIT").expect("GLASSBOX_INIT is not set"));
        fs::create_dir_all(base.join("closures")).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        cgroup::setup_root(&cgroups).unwrap();
        let db = PackageDb::load().unwrap();
        let closure = closure::build(&db, &base.join("closures"), &[]).unwrap();
        Host {
            base,
            cgroups,
            closure,
            init,
        }
    })
}

/// A box whose app creates `/app/ran`.
fn config(name: &str) -> BoxConfig {
    let host = host();
    let dir = host.base.join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let make = |sub: &str| {
        let path = dir.join(sub);
        fs::create_dir_all(&path).unwrap();
        chown(&path, Some(UID), Some(UID)).unwrap();
        path
    };
    BoxConfig {
        hostname: name.to_string(),
        closure: host.closure.clone(),
        stage: make("root"),
        app: make("app"),
        crash: make("crash"),
        cache: make("cache"),
        argv: vec!["sh".into(), "-c".into(), "touch /app/ran".into()],
        env: vec![("PATH".into(), "/usr/bin:/bin".into())],
        tmp_bytes: 1 << 24,
        strict: false,
        fs_rules: FsRules::default(),
        network: None,
    }
}

fn pipe() -> (File, OwnedFd) {
    let mut fds = [0; 2];
    // SAFETY: room for two descriptors, then owned.
    unsafe {
        assert_eq!(libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC), 0);
        (File::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
    }
}

#[derive(Debug)]
struct Outcome {
    /// The step that failed, if one did.
    failed: Option<String>,
    exit: Option<i32>,
}

struct Options<'a> {
    uid: u32,
    limits: CgroupLimits,
    init: &'a Path,
    cgroups: &'a Path,
}

fn defaults() -> Options<'static> {
    Options {
        uid: UID,
        limits: CgroupLimits {
            memory_bytes: 1 << 28,
            cpus: None,
            pids: 64,
        },
        init: &host().init,
        cgroups: &host().cgroups,
    }
}

/// What the test does with the system call listener, which the box's init
/// hands over once its filter is in place.
#[derive(Clone, Copy, PartialEq)]
enum Calls {
    /// Answered in a thread, as the box monitor does (allowed watched calls
    /// continue, denied ones get EPERM).
    Answer,
    /// Closed at once: nobody will ever answer (FAIL-2).
    Close,
}

/// Longest a test box may take. Every call the filter reports waits for an
/// answer, so a mistake in answering shows up as a box that never ends; it is
/// killed and the test fails instead of hanging (seen 2026-11-29: hung ~10 min).
const BOX_TIME_LIMIT: Duration = Duration::from_secs(20);

/// Answers the box's reported calls until every filtered process has ended
/// (the listener then reports a hang-up).
fn answer_calls(listener: OwnedFd) -> thread::JoinHandle<io::Result<()>> {
    thread::spawn(move || loop {
        let mut polled = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let ready = unsafe { libc::poll(&mut polled, 1, 100) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if polled.revents & libc::POLLIN != 0 {
            seccomp::handle_one(&listener)?;
        } else if polled.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(());
        }
    })
}

/// Kills the box's init when the box takes longer than [`BOX_TIME_LIMIT`].
/// Returns a flag set when it had to.
fn time_limit(pid: libc::pid_t, done: Arc<AtomicBool>) -> Arc<AtomicBool> {
    let fired = Arc::new(AtomicBool::new(false));
    let flag = fired.clone();
    thread::spawn(move || {
        let began = Instant::now();
        while !done.load(Ordering::SeqCst) {
            if began.elapsed() > BOX_TIME_LIMIT {
                flag.store(true, Ordering::SeqCst);
                // SAFETY: init is the test's unreaped child (`done` is set
                // before it is reaped), so the id cannot have been reused.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    fired
}

/// Starts a box and follows it to its end, answering its calls.
fn start(
    name: &str,
    config: &BoxConfig,
    options: Options<'_>,
    network: &mut dyn NetworkWiring,
) -> Outcome {
    start_with(name, config, options, network, Calls::Answer)
}

fn start_with(
    name: &str,
    config: &BoxConfig,
    options: Options<'_>,
    network: &mut dyn NetworkWiring,
    calls: Calls,
) -> Outcome {
    let (_out, out) = pipe();
    let (_err, err) = pipe();
    let group = Cgroup::of_box(options.cgroups, name);
    let spawned = spawn::spawn(
        SpawnRequest {
            init: options.init,
            config,
            uid: options.uid,
            gid: options.uid,
            cgroup: &group,
            limits: options.limits,
            stdout: out,
            stderr: err,
        },
        network,
    );
    let outcome = match spawned {
        Err(e) => Outcome {
            failed: Some(e.stage.to_string()),
            exit: None,
        },
        Ok(Spawned { pid, channel }) => {
            let mut outcome = Outcome {
                failed: None,
                exit: None,
            };
            let done = Arc::new(AtomicBool::new(false));
            let timed_out = time_limit(pid, done.clone());
            let mut answering = None;
            loop {
                match channel.receive::<InitMsg>().unwrap() {
                    Some((InitMsg::Failed { stage, .. }, _)) => outcome.failed = Some(stage),
                    Some((InitMsg::Exit { code, .. }, _)) => outcome.exit = code,
                    Some((InitMsg::SyscallListener, Some(fd))) => match calls {
                        Calls::Answer => answering = Some(answer_calls(fd)),
                        Calls::Close => drop(fd),
                    },
                    Some(_) => {}
                    None => break,
                }
            }
            // Init has closed the channel; make sure it is gone. Should it
            // hang here instead, the time limit kills it.
            let mut status = 0;
            // SAFETY: our child.
            if unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
                kill_and_reap(pid).unwrap();
            }
            done.store(true, Ordering::SeqCst);
            group.kill_and_remove().unwrap();
            if let Some(answering) = answering {
                answering.join().unwrap().unwrap();
            }
            assert!(
                !timed_out.load(Ordering::SeqCst),
                "the box {name} did not end within {BOX_TIME_LIMIT:?} and was killed"
            );
            outcome
        }
    };
    assert!(!group.exists(), "the resource group of {name} remains");
    outcome
}

fn expect_failure(name: &str, config: BoxConfig, options: Options<'_>, step: &str) {
    let outcome = start(name, &config, options, &mut NoNetwork);
    assert_eq!(outcome.failed.as_deref(), Some(step), "{outcome:?}");
    assert!(!config.app.join("ran").exists(), "the app ran");
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn a_complete_box_runs_the_app() {
    // The control for every failure below.
    let config = config("good");
    let outcome = start("good", &config, defaults(), &mut NoNetwork);
    assert_eq!(outcome.failed, None);
    assert_eq!(outcome.exit, Some(0));
    assert!(config.app.join("ran").exists());
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn nobody_to_answer_the_filter_means_nothing_runs() {
    // FAIL-2: once the listener is closed the kernel answers every reported
    // call "not implemented", so the box cannot open or run anything.
    let config = config("unanswered");
    let outcome = start_with(
        "unanswered",
        &config,
        defaults(),
        &mut NoNetwork,
        Calls::Close,
    );
    assert!(outcome.failed.is_some(), "{outcome:?}");
    assert_ne!(outcome.exit, Some(0), "{outcome:?}");
    assert!(!config.app.join("ran").exists(), "the app ran");
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn never_the_machines_root_user() {
    let options = Options {
        uid: 0,
        ..defaults()
    };
    expect_failure("rootuser", config("rootuser"), options, "user namespace");
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn resource_limit_failures() {
    let missing = host().base.join("no-cgroup-here");
    let options = Options {
        cgroups: &missing,
        ..defaults()
    };
    expect_failure("nolimit", config("nolimit"), options, "resource limits");
    // A limit the kernel rejects.
    let mut options = defaults();
    options.limits.cpus = Some(0.000_001);
    expect_failure("badcpu", config("badcpu"), options, "resource limits");
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn a_failing_network_module_stops_the_start() {
    struct Broken;
    impl NetworkWiring for Broken {
        fn wire(
            &mut self,
            _: libc::pid_t,
            _: std::os::fd::BorrowedFd<'_>,
        ) -> io::Result<Option<paddock_isolation_ns::NetSettings>> {
            Err(io::Error::other("no bridge"))
        }
    }
    let config = config("nonet");
    let outcome = start("nonet", &config, defaults(), &mut Broken);
    assert_eq!(outcome.failed.as_deref(), Some("network"));
    assert!(!config.app.join("ran").exists());
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn wiring_gets_the_boxs_own_namespace_and_its_settings_reach_etc() {
    // Phase 2 design §2 steps 1 and 5 (N2, N3, L1).
    struct Wired(Option<bool>);
    impl NetworkWiring for Wired {
        fn wire(
            &mut self,
            _: libc::pid_t,
            netns: std::os::fd::BorrowedFd<'_>,
        ) -> io::Result<Option<paddock_isolation_ns::NetSettings>> {
            self.0 = Some(paddock_isolation_ns::netns::check_box_netns(netns).is_ok());
            Ok(Some(paddock_isolation_ns::NetSettings {
                resolv_conf: "nameserver 10.213.9.1\nsearch shop.box\n".into(),
                hosts: String::new(),
            }))
        }
    }
    let mut config = config("wired");
    config.argv = vec![
        "sh".into(),
        "-c".into(),
        "cat /etc/resolv.conf > /app/ran".into(),
    ];
    let mut wired = Wired(None);
    let outcome = start("wired", &config, defaults(), &mut wired);
    assert_eq!(outcome.failed, None);
    assert_eq!(wired.0, Some(true), "the box's own namespace passes L1");
    assert_eq!(
        fs::read_to_string(config.app.join("ran")).unwrap(),
        "nameserver 10.213.9.1\nsearch shop.box\n"
    );
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn missing_init() {
    let options = Options {
        init: Path::new("/nonexistent/paddock-init"),
        ..defaults()
    };
    expect_failure("noinit", config("noinit"), options, "prepare");
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn file_view_failure() {
    let mut config = config("nofiles");
    config.closure = host().base.join("no-closure");
    expect_failure("nofiles", config, defaults(), "files");
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn host_name_failure() {
    let mut config = config("longname");
    config.hostname = "x".repeat(100);
    expect_failure("longname", config, defaults(), "host name");
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn system_call_filter_failure() {
    // A thread that already has a filter with a report channel passes it to
    // its children; the kernel then refuses a second one.
    std::thread::spawn(|| {
        let mut allow = [libc::sock_filter {
            code: 0x06, // return
            jt: 0,
            jf: 0,
            k: 0x7fff_0000, // allow
        }];
        let program = libc::sock_fprog {
            len: 1,
            filter: allow.as_mut_ptr(),
        };
        // SAFETY: a valid one instruction filter; it allows everything.
        let listener = unsafe { libc::syscall(libc::SYS_seccomp, 1u64, 8u64, &program) };
        assert!(listener >= 0, "{}", io::Error::last_os_error());
        let config = config("nofilter");
        expect_failure("nofilter", config, defaults(), "system call filter");
        // SAFETY: our descriptor.
        unsafe { libc::close(listener as i32) };
    })
    .join()
    .unwrap();
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn file_rule_failure() {
    let mut config = config("norules");
    config.fs_rules.write.push("/does/not/exist".into());
    expect_failure("norules", config, defaults(), "file access rules");
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn file_rules_are_enforced() {
    // The same write with and without the rule that allows it. Mount and
    // ownership allow it both times, so only Landlock makes the difference.
    let script = "echo x > /tmp/probe && touch /app/ran";
    let mut allowed = config("rule-on");
    allowed.argv = vec!["sh".into(), "-c".into(), script.into()];
    let outcome = start("rule-on", &allowed, defaults(), &mut NoNetwork);
    assert_eq!(outcome.exit, Some(0), "{outcome:?}");

    let mut denied = config("rule-off");
    denied.argv = allowed.argv.clone();
    denied.fs_rules.write.retain(|p| p != "/tmp");
    let outcome = start("rule-off", &denied, defaults(), &mut NoNetwork);
    assert_eq!(outcome.failed, None);
    assert_ne!(outcome.exit, Some(0));
    assert!(!denied.app.join("ran").exists());
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn app_that_cannot_be_started() {
    let mut config = config("noapp");
    config.argv = vec!["definitely-not-a-program".into()];
    expect_failure("noapp", config, defaults(), "start the app");
}

#[test]
#[ignore = "needs the dev VM; run by tests/e2e/test_06_driver.sh"]
fn a_closure_never_keeps_privileged_programs() {
    fn walk(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                walk(&path);
            } else if meta.is_file() {
                assert_eq!(meta.permissions().mode() & 0o6000, 0, "{}", path.display());
            }
        }
    }
    walk(&host().closure);
    // Nothing secret from /etc.
    for name in [
        "etc/shadow",
        "etc/gshadow",
        "etc/ssh",
        "etc/sudoers",
        "etc/passwd",
    ] {
        assert!(!host().closure.join(name).exists(), "{name}");
    }
    let mut text = String::new();
    File::open(host().closure.join("etc/ld.so.conf"))
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert!(text.contains("include"));
}
