//! Small helpers shared by the core and its clients.

use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

type PoisonReport = Box<dyn Fn() + Send + Sync>;
static POISON_REPORT: OnceLock<PoisonReport> = OnceLock::new();
static POISON_SEEN: AtomicBool = AtomicBool::new(false);

/// Sets what [`unpoison`] does the first time it meets a poisoned lock,
/// typically emitting an event (A5, FAIL-3). It runs while that lock is held,
/// so it must not take locks itself: hand the work to another thread. False
/// when one was set already (the first stays).
pub fn on_poisoned_lock(report: impl Fn() + Send + Sync + 'static) -> bool {
    POISON_REPORT.set(Box::new(report)).is_ok()
}

/// The guard of a lock whose holder panicked: the data stays usable, and the
/// first poisoning in the process is made visible once (A5, FAIL-3). Use as
/// `m.lock().unwrap_or_else(unpoison)`, likewise for `RwLock`, `Condvar` waits
/// and `TryLockError::Poisoned`.
pub fn unpoison<G>(poisoned: PoisonError<G>) -> G {
    if !POISON_SEEN.swap(true, Ordering::SeqCst) {
        match POISON_REPORT.get() {
            Some(report) => report(),
            None => eprintln!(
                "glassbox: a thread panicked while holding a lock; its data is used as it was left"
            ),
        }
    }
    poisoned.into_inner()
}

/// Locks a mutex even if a thread panicked while holding it (see [`unpoison`]).
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(unpoison)
}

/// Milliseconds since the Unix epoch; 0 if the clock is set before 1970.
pub fn now_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 0,
    }
}

fn civil(ms: u64) -> libc::tm {
    let secs = (ms / 1000) as libc::time_t;
    // SAFETY: `tm` is plain data and gmtime_r only writes into it.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::gmtime_r(&secs, &mut tm);
        tm
    }
}

/// `YYYY-MM-DD` in UTC.
pub fn day(ms: u64) -> String {
    let t = civil(ms);
    format!(
        "{:04}-{:02}-{:02}",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday
    )
}

/// `YYYY-MM-DD HH:MM:SS` in UTC.
pub fn timestamp(ms: u64) -> String {
    let t = civil(ms);
    format!(
        "{} {:02}:{:02}:{:02}",
        day(ms),
        t.tm_hour,
        t.tm_min,
        t.tm_sec
    )
}

/// A random hexadecimal identifier of `bytes * 2` characters.
pub fn random_id(bytes: usize) -> std::io::Result<String> {
    let mut data = vec![0u8; bytes];
    File::open("/dev/urandom")?.read_exact(&mut data)?;
    Ok(data.iter().map(|b| format!("{b:02x}")).collect())
}

/// Box and project names: lowercase letters, digits and dashes.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Turns any text into a valid name.
pub fn slug(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 40 {
            break;
        }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() {
        "app".to_string()
    } else {
        out
    }
}

/// `text` cut to at most `max` bytes (on a character boundary), saying so.
pub fn shorten(text: &str, max: usize) -> String {
    const MARK: &str = " (shortened)";
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max.saturating_sub(MARK.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{MARK}", &text[..end])
}

/// Removes control characters so that text coming from a box cannot drive the
/// user's terminal.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() && c != '\t' { '?' } else { c })
        .collect()
}

pub fn human_bytes(n: u64) -> String {
    const M: u64 = 1024 * 1024;
    if n >= 1024 * M {
        format!("{:.1} GB", n as f64 / (1024 * M) as f64)
    } else if n >= M {
        format!("{} MB", n / M)
    } else {
        format!("{} KB", n / 1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_texts_are_shortened_and_say_so() {
        assert_eq!(shorten("short", 100), "short");
        let long = "é".repeat(5000);
        let cut = shorten(&long, 1000);
        assert!(
            cut.len() <= 1000 && cut.ends_with("(shortened)"),
            "{}",
            cut.len()
        );
    }

    #[test]
    fn formats_time_in_utc() {
        assert_eq!(timestamp(0), "1970-01-01 00:00:00");
        assert_eq!(day(1_700_000_000_000), "2023-11-14");
    }

    #[test]
    fn names() {
        assert_eq!(slug("My App_(v2)!"), "my-app-v2");
        assert_eq!(slug("..."), "app");
        assert!(valid_name(&slug(&"x".repeat(100))));
        for bad in ["", "-a", "a b", "A", "../x", "a/b"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn a_poisoned_lock_is_usable_and_said_once() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;
        static SAID: AtomicUsize = AtomicUsize::new(0);
        assert!(on_poisoned_lock(|| {
            SAID.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(!on_poisoned_lock(|| {}));
        let m = Arc::new(Mutex::new(7));
        let held = m.clone();
        let panicked = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("fault while holding the lock");
        })
        .join();
        assert!(panicked.is_err() && m.is_poisoned());
        assert_eq!(*lock(&m), 7);
        assert_eq!(*lock(&m), 7);
        assert_eq!(SAID.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn terminal_escapes_are_neutralised() {
        assert_eq!(printable("a\x1b[2Jb\tc"), "a?[2Jb\tc");
    }
}
