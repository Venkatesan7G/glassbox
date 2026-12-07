//! Notices when another program changes the firewall (phase 2 design §5):
//! every line `nft monitor` prints about glassbox's table, every line
//! `ip monitor` prints about its routing rules, and once a second besides, has
//! the engine compare them with what it wrote.

use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::time::Duration;

use crate::engine::Engine;
use crate::TABLE;

const BACKSTOP: Duration = Duration::from_secs(1);

/// One watched thing.
pub struct Watch {
    program: &'static str,
    args: &'static [&'static str],
    /// A line with one of these is about glassbox.
    about: &'static [&'static str],
    /// What it watches, for the event when it ends.
    what: &'static str,
    /// Whether this watch also runs the check once a second. One does.
    timed: bool,
}

pub const FIREWALL: Watch = Watch {
    program: "nft",
    args: &["-j", "monitor"],
    about: &[TABLE],
    what: "firewall",
    timed: true,
};

/// The two routing rules and their table (their priorities and number), and the
/// dummy interface. A change of `rp_filter` is seen by the check once a second.
pub const ROUTING: Watch = Watch {
    program: "ip",
    args: &["-4", "monitor", "link", "rule", "route"],
    about: &["10212", "10213", crate::routing::SINK],
    what: "routing",
    // the firewall watch's timed check looks at the routing rules too
    timed: false,
};

/// Runs the watching program and tells `changes` when it speaks of glassbox.
/// The channel closes when the watch ends.
fn start(watch: &'static Watch) -> io::Result<(Child, Receiver<()>)> {
    let mut command = Command::new(watch.program);
    command
        .args(watch.args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        // what it says about its own end goes to the service's log
        .stderr(Stdio::inherit());
    // SAFETY: prctl is async-signal-safe. The watch must not outlive the
    // module.
    unsafe {
        command.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let Some(out) = child.stdout.take() else {
        return Err(io::Error::other("no output pipe"));
    };
    let (changes, received) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("watch-read".into())
        .spawn(move || read(out, watch.about, changes))?;
    Ok((child, received))
}

fn read(out: impl Read, about: &[&str], changes: SyncSender<()>) {
    for line in BufReader::new(out).split(b'\n') {
        let line = match line {
            Ok(line) => line,
            Err(e) => {
                // the closed channel makes this a reported end of the watch
                eprintln!("glassbox-network: reading the firewall watch: {e}");
                return;
            }
        };
        if !mentions(&line, about) {
            continue;
        }
        // full: a check is already waiting, which sees this change too
        if let Err(TrySendError::Disconnected(())) = changes.try_send(()) {
            return;
        }
    }
}

fn mentions(line: &[u8], about: &[&str]) -> bool {
    about
        .iter()
        .any(|a| line.windows(a.len()).any(|w| w == a.as_bytes()))
}

/// Ends a watch that has stopped talking, and says how it ended.
fn end(mut child: Child) -> String {
    let killed = child.kill();
    match (child.wait(), killed) {
        (Ok(status), _) => status.to_string(),
        (Err(e), Ok(())) => e.to_string(),
        (Err(e), Err(k)) => format!("{e}; {k}"),
    }
}

/// Runs `check` for every change, and when `every` passes without one if
/// `timed`. Returns when the watch ends and its channel closes.
fn follow(changes: &Receiver<()>, timed: bool, every: Duration, mut check: impl FnMut()) {
    loop {
        match changes.recv_timeout(every) {
            Ok(()) => check(),
            Err(RecvTimeoutError::Timeout) if timed => check(),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Watches until the process ends. A watch that stops is an event and is
/// started again (FAIL-3); the check once a second goes on meanwhile.
pub fn run(engine: &Engine, watch: &'static Watch) {
    loop {
        match start(watch) {
            Ok((child, changes)) => {
                engine.watch_state(watch.what, None);
                follow(&changes, watch.timed, BACKSTOP, || engine.check_firewall());
                engine.watch_state(watch.what, Some(format!("it ended, {}", end(child))));
            }
            Err(e) => engine.watch_state(watch.what, Some(format!("it could not be started, {e}"))),
        }
        engine.check_firewall();
        std::thread::sleep(BACKSTOP);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lines_about_the_table_wake_the_check_and_an_end_is_seen() {
        let (tx, rx) = mpsc::sync_channel(8);
        read(
            &b"{\"add\": {\"table\": {\"name\": \"other\"}}}\n{\"delete\": {\"table\": {\"name\": \"glassbox\"}}}\n"[..],
            FIREWALL.about,
            tx,
        );
        assert_eq!(rx.try_iter().count(), 1);
        assert!(mentions(
            b"Deleted 10212:\tfrom 10.213.0.0/16 iif lo lookup main",
            ROUTING.about
        ));
        assert!(mentions(
            b"Deleted default dev glassbox-sink table 10213 scope link ",
            ROUTING.about
        ));
        assert!(mentions(
            b"7: glassbox-sink: <BROADCAST,NOARP> mtu 1500 state DOWN ",
            ROUTING.about
        ));
        assert!(!mentions(b"default via 192.0.2.1 dev eth0 ", ROUTING.about));
        assert!(matches!(
            rx.recv_timeout(Duration::ZERO),
            Err(RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn only_one_watch_runs_the_timed_check_and_changes_wake_either() {
        assert_eq!((FIREWALL.timed, ROUTING.timed), (true, false));
        for timed in [true, false] {
            let (tx, rx) = mpsc::sync_channel(1);
            tx.send(()).unwrap();
            let end = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                drop(tx);
            });
            let mut checks = 0;
            follow(&rx, timed, Duration::from_millis(10), || checks += 1);
            end.join().unwrap();
            if timed {
                assert!(checks > 2, "{checks}");
            } else {
                assert_eq!(checks, 1, "the change only");
            }
        }
    }
}
