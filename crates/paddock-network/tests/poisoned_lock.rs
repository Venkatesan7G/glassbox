//! A5, FAIL-3: a poisoned lock becomes an event. In a process of its own,
//! because the reporter is set once per process.

use std::sync::Arc;
use std::time::{Duration, Instant};

use paddock_network::events::{report_poisoned_locks, EventSink, Kind};

#[test]
fn the_first_broken_lock_is_an_event() {
    let sink = Arc::new(EventSink::new(10, false));
    report_poisoned_locks(sink.clone(), "the network module");
    assert!(sink.drain().is_empty());
    let m = Arc::new(std::sync::Mutex::new(0));
    let held = m.clone();
    let panicked = std::thread::spawn(move || {
        let _guard = held.lock().unwrap();
        panic!("fault while holding the lock");
    })
    .join();
    assert!(panicked.is_err());
    drop(paddock_api::util::lock(&m));
    drop(paddock_api::util::lock(&m));
    let until = Instant::now() + Duration::from_secs(10);
    let mut events = sink.drain();
    while events.is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
        events = sink.drain();
    }
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].kind, Kind::Error);
    assert!(events[0].reason.contains("network module"));
}
