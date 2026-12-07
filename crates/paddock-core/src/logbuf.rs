//! The in-memory log buffer of a box monitor (DESIGN §7.3).
//!
//! The app's pipes are always drained; when the store cannot keep up the
//! oldest unsent lines are dropped and counted, so the app is never blocked
//! (FST-2) and nothing disappears silently (FAIL-4).
//!
//! A line is in one of two places: `unsent` (may be dropped) or `inflight`
//! (sent to the core, kept until acknowledged, sent again after a reconnect).
//! Because only unsent lines are dropped, stored lines + lost lines always
//! equals the lines the app wrote.

use std::collections::VecDeque;

use paddock_api::{LogLine, Stream};

/// Longer lines are split.
pub const MAX_LINE: usize = 8 * 1024;
/// Lines kept for the crash record (§7.4).
pub const LAST_LINES: usize = 50;

#[derive(Debug, Clone, Copy)]
pub struct BufferLimits {
    pub unsent_lines: usize,
    pub unsent_bytes: usize,
    pub inflight_lines: usize,
    pub inflight_bytes: usize,
}

impl BufferLimits {
    pub fn with_lines(lines: usize) -> BufferLimits {
        BufferLimits {
            unsent_lines: lines.max(1),
            unsent_bytes: 8 * 1024 * 1024,
            inflight_lines: 10_000,
            inflight_bytes: 4 * 1024 * 1024,
        }
    }
}

pub struct LogBuffer {
    run: String,
    limits: BufferLimits,
    unsent: VecDeque<LogLine>,
    unsent_bytes: usize,
    inflight: VecDeque<LogLine>,
    inflight_bytes: usize,
    last: VecDeque<LogLine>,
    total: u64,
    lost: u64,
}

impl LogBuffer {
    pub fn new(run: String, limits: BufferLimits) -> LogBuffer {
        LogBuffer {
            run,
            limits,
            unsent: VecDeque::new(),
            unsent_bytes: 0,
            inflight: VecDeque::new(),
            inflight_bytes: 0,
            last: VecDeque::new(),
            total: 0,
            lost: 0,
        }
    }

    pub fn push(&mut self, stream: Stream, text: String, time: u64) {
        self.total += 1;
        let line = LogLine {
            run: self.run.clone(),
            seq: self.total,
            time,
            stream,
            text,
        };
        self.last.push_back(line.clone());
        if self.last.len() > LAST_LINES {
            self.last.pop_front();
        }
        self.unsent_bytes += line.text.len();
        self.unsent.push_back(line);
        while self.unsent.len() > self.limits.unsent_lines
            || self.unsent_bytes > self.limits.unsent_bytes
        {
            let Some(dropped) = self.unsent.pop_front() else {
                break;
            };
            self.unsent_bytes -= dropped.text.len();
            self.lost += 1;
        }
    }

    /// Up to `max` lines to send now; empty while too much is unacknowledged.
    pub fn take(&mut self, max: usize) -> Vec<LogLine> {
        let mut batch = Vec::new();
        let mut bytes = 0;
        while batch.len() < max
            && bytes < 256 * 1024
            && self.inflight.len() < self.limits.inflight_lines
            && self.inflight_bytes < self.limits.inflight_bytes
        {
            let Some(line) = self.unsent.pop_front() else {
                break;
            };
            self.unsent_bytes -= line.text.len();
            self.inflight_bytes += line.text.len();
            bytes += line.text.len();
            batch.push(line.clone());
            self.inflight.push_back(line);
        }
        batch
    }

    /// Everything sent but not acknowledged, to send again.
    pub fn unacknowledged(&self) -> Vec<LogLine> {
        self.inflight.iter().cloned().collect()
    }

    /// The store holds every sent line up to `seq`.
    pub fn acknowledge(&mut self, seq: u64) {
        while self.inflight.front().is_some_and(|l| l.seq <= seq) {
            if let Some(line) = self.inflight.pop_front() {
                self.inflight_bytes -= line.text.len();
            }
        }
    }

    pub fn drained(&self) -> bool {
        self.unsent.is_empty() && self.inflight.is_empty()
    }

    /// Lines the app wrote.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Lines that will never be stored.
    pub fn lost(&self) -> u64 {
        self.lost
    }

    pub fn last_lines(&self) -> Vec<LogLine> {
        self.last.iter().cloned().collect()
    }
}

/// Cuts a byte stream into lines.
#[derive(Default)]
pub struct Splitter {
    partial: Vec<u8>,
}

impl Splitter {
    pub fn feed(&mut self, mut data: &[u8], mut line: impl FnMut(String)) {
        while !data.is_empty() {
            let room = MAX_LINE - self.partial.len();
            let window = &data[..data.len().min(room + 1)];
            match window.iter().position(|b| *b == b'\n') {
                Some(end) => {
                    self.partial.extend_from_slice(&data[..end]);
                    data = &data[end + 1..];
                    self.flush(&mut line);
                }
                None if data.len() > room => {
                    self.partial.extend_from_slice(&data[..room]);
                    data = &data[room..];
                    self.flush(&mut line);
                }
                None => {
                    self.partial.extend_from_slice(data);
                    data = &[];
                }
            }
        }
    }

    fn flush(&mut self, line: &mut impl FnMut(String)) {
        line(String::from_utf8_lossy(&self.partial).into_owned());
        self.partial.clear();
    }

    pub fn has_partial(&self) -> bool {
        !self.partial.is_empty()
    }

    /// Emits an unfinished line (a prompt, or the last words before an exit).
    pub fn finish(&mut self, mut line: impl FnMut(String)) {
        if self.has_partial() {
            self.flush(&mut line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buffer(unsent: usize, inflight: usize) -> LogBuffer {
        LogBuffer::new(
            "r".into(),
            BufferLimits {
                unsent_lines: unsent,
                unsent_bytes: 1 << 20,
                inflight_lines: inflight,
                inflight_bytes: 1 << 20,
            },
        )
    }

    fn push(b: &mut LogBuffer, n: usize) {
        for i in 0..n {
            b.push(Stream::Stdout, format!("{i}"), 0);
        }
    }

    #[test]
    fn overflow_drops_the_oldest_unsent_lines_and_counts_them() {
        let mut b = buffer(10, 4);
        push(&mut b, 25);
        assert_eq!(b.lost(), 15);
        let sent = b.take(100);
        assert_eq!(
            sent.iter().map(|l| l.seq).collect::<Vec<_>>(),
            [16, 17, 18, 19]
        );
        // The window is full until the core acknowledges.
        assert!(b.take(100).is_empty());
        push(&mut b, 20);
        // Sent lines are never dropped.
        assert_eq!(b.unacknowledged(), sent);
        b.acknowledge(19);
        let mut stored = 4;
        loop {
            let batch = b.take(100);
            if batch.is_empty() {
                break;
            }
            stored += batch.len() as u64;
            b.acknowledge(batch.last().unwrap().seq);
        }
        assert!(b.drained());
        assert_eq!(stored + b.lost(), b.total());
    }

    #[test]
    fn a_byte_limit_also_applies() {
        let mut b = LogBuffer::new(
            "r".into(),
            BufferLimits {
                unsent_lines: 100,
                unsent_bytes: 10,
                inflight_lines: 100,
                inflight_bytes: 100,
            },
        );
        for _ in 0..5 {
            b.push(Stream::Stderr, "abcd".into(), 0);
        }
        assert_eq!(b.lost(), 3);
        assert_eq!(b.last_lines().len(), 5);
    }

    #[test]
    fn splits_lines_across_reads_and_long_lines() {
        let mut s = Splitter::default();
        let mut out = Vec::new();
        s.feed(b"one\ntw", |l| out.push(l));
        s.feed(b"o\n\nrest", |l| out.push(l));
        assert_eq!(out, ["one", "two", ""]);
        s.finish(|l| out.push(l));
        assert_eq!(out.last().unwrap(), "rest");

        let mut out: Vec<String> = Vec::new();
        let mut long = vec![b'x'; MAX_LINE * 2 + 3];
        long.push(b'\n');
        s.feed(&long, |l| out.push(l));
        assert_eq!(
            out.iter().map(String::len).collect::<Vec<_>>(),
            [MAX_LINE, MAX_LINE, 3]
        );
        // Exactly the maximum is one line, not one line and an empty one.
        let mut out: Vec<String> = Vec::new();
        let mut exact = vec![b'y'; MAX_LINE];
        exact.push(b'\n');
        s.feed(&exact, |l| out.push(l));
        assert_eq!(out.len(), 1);
    }
}
