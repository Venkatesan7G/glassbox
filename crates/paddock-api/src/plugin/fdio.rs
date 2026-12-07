//! Messages with descriptors (`SCM_RIGHTS`) over a Unix stream socket, in the
//! same framing as [`crate::write_message`]: one JSON object per line (phase 2
//! design §1.3).
//!
//! A message that carries descriptors is sent with one `sendmsg`, the
//! descriptors in its first part. The kernel never delivers descriptors
//! together with bytes of a later message, and stops a read after the part
//! that carried them, so the reader gives each message exactly the
//! descriptors whose part ended inside that message's line. The receiver
//! checks the count against what the message carries
//! ([`super::ToPlugin::check_fds`]).

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

use serde::de::DeserializeOwned;
use serde::Serialize;

/// Most descriptors one message may carry.
pub const MAX_FDS: usize = 4;

/// Sends one message with `fds` beside it. Callers serialise writers of one
/// socket themselves.
pub fn send_message<T: Serialize>(
    stream: &UnixStream,
    message: &T,
    fds: &[BorrowedFd<'_>],
) -> io::Result<()> {
    if fds.len() > MAX_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many descriptors for one message",
        ));
    }
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    let mut sent = 0;
    if !fds.is_empty() {
        sent = send_with_fds(stream, &bytes, fds)?;
    }
    while sent < bytes.len() {
        // SAFETY: plain send from a live buffer; MSG_NOSIGNAL so that a
        // closed peer is an error value, never a signal.
        let n = unsafe {
            libc::send(
                stream.as_raw_fd(),
                bytes[sent..].as_ptr().cast(),
                bytes.len() - sent,
                libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        sent += n as usize;
    }
    Ok(())
}

fn send_with_fds(stream: &UnixStream, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
    let raw: Vec<libc::c_int> = fds.iter().map(|f| f.as_raw_fd()).collect();
    let payload = std::mem::size_of_val(raw.as_slice());
    // SAFETY: CMSG_SPACE only computes a size.
    let space = unsafe { libc::CMSG_SPACE(payload as u32) } as usize;
    let mut control = vec![0u8; space];
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    // SAFETY: the header points at live buffers of the given sizes, and the
    // control message is written inside `control`.
    unsafe {
        let mut header: libc::msghdr = std::mem::zeroed();
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&header);
        if cmsg.is_null() {
            return Err(io::Error::other("no room for the descriptors"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(payload as u32) as _;
        std::ptr::copy_nonoverlapping(raw.as_ptr().cast::<u8>(), libc::CMSG_DATA(cmsg), payload);
        loop {
            let n = libc::sendmsg(stream.as_raw_fd(), &header, libc::MSG_NOSIGNAL);
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

/// Reads messages and the descriptors that came with them.
pub struct FdReader {
    stream: UnixStream,
    max: usize,
    buf: Vec<u8>,
    /// Stream position of `buf[0]`.
    start: u64,
    /// Descriptors with the stream position just after the part that
    /// carried them.
    fds: Vec<(u64, OwnedFd)>,
}

impl FdReader {
    pub fn new(stream: UnixStream, max: usize) -> FdReader {
        FdReader {
            stream,
            max,
            buf: Vec::new(),
            start: 0,
            fds: Vec::new(),
        }
    }

    pub fn get_ref(&self) -> &UnixStream {
        &self.stream
    }

    /// The next message and its descriptors; `None` at a clean end. A line
    /// longer than the limit, or a message that does not parse, is
    /// `InvalidData`; the socket's read timeout gives `TimedOut`.
    pub fn read<T: DeserializeOwned>(&mut self) -> io::Result<Option<(T, Vec<OwnedFd>)>> {
        loop {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let end = self.start + i as u64 + 1;
                let line: Vec<u8> = self.buf.drain(..=i).collect();
                let begin = self.start;
                self.start = end;
                let (mine, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.fds)
                    .into_iter()
                    .partition(|(at, _)| *at > begin && *at <= end);
                self.fds = later;
                let message = serde_json::from_slice(&line[..line.len() - 1])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                return Ok(Some((
                    message,
                    mine.into_iter().map(|(_, fd)| fd).collect(),
                )));
            }
            if self.buf.len() > self.max {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a message is larger than allowed",
                ));
            }
            let received = self.receive()?;
            if received == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the connection ended inside a message",
                ));
            }
        }
    }

    fn receive(&mut self) -> io::Result<usize> {
        let mut chunk = vec![0u8; 64 * 1024];
        // SAFETY: CMSG_SPACE only computes a size.
        let space =
            unsafe { libc::CMSG_SPACE((MAX_FDS * std::mem::size_of::<libc::c_int>()) as u32) }
                as usize;
        let mut control = vec![0u8; space];
        let mut iov = libc::iovec {
            iov_base: chunk.as_mut_ptr().cast(),
            iov_len: chunk.len(),
        };
        // SAFETY: the header points at live buffers of the given sizes; every
        // descriptor the kernel put into `control` is taken into an OwnedFd.
        unsafe {
            let mut header: libc::msghdr = std::mem::zeroed();
            header.msg_iov = &mut iov;
            header.msg_iovlen = 1;
            header.msg_control = control.as_mut_ptr().cast();
            header.msg_controllen = space as _;
            let n = loop {
                let n = libc::recvmsg(self.stream.as_raw_fd(), &mut header, libc::MSG_CMSG_CLOEXEC);
                if n >= 0 {
                    break n as usize;
                }
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "no message in time",
                        ))
                    }
                    _ => return Err(e),
                }
            };
            let mut taken = Vec::new();
            let mut cmsg = libc::CMSG_FIRSTHDR(&header);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let data = libc::CMSG_DATA(cmsg);
                    let bytes = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    for k in 0..bytes / std::mem::size_of::<libc::c_int>() {
                        let fd = std::ptr::read_unaligned(data.cast::<libc::c_int>().add(k));
                        taken.push(OwnedFd::from_raw_fd(fd));
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&header, cmsg);
            }
            if header.msg_flags & libc::MSG_CTRUNC != 0 {
                // Descriptors were lost: the message they belong to cannot be
                // trusted (the taken ones close when dropped).
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a message came with more descriptors than allowed",
                ));
            }
            self.buf.extend_from_slice(&chunk[..n]);
            let at = self.start + self.buf.len() as u64;
            self.fds.extend(taken.into_iter().map(|fd| (at, fd)));
            // An unfinished message plus the next one's at most (B3): more
            // would let a peer fill our descriptor table.
            if self.fds.len() > 2 * MAX_FDS {
                self.fds.clear();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many descriptors are waiting for their message",
                ));
            }
            Ok(n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn descriptors_cannot_pile_up_inside_an_unfinished_line() {
        // B3: each part of a line may bring descriptors; without a limit a
        // peer that never ends the line fills the reader's descriptor table.
        let (a, b) = UnixStream::pair().unwrap();
        let (x, _y) = UnixStream::pair().unwrap();
        let four = [x.as_fd(), x.as_fd(), x.as_fd(), x.as_fd()];
        for _ in 0..3 {
            assert_eq!(send_with_fds(&a, b"x", &four).unwrap(), 1);
        }
        drop(a);
        let mut reader = FdReader::new(b, 64 * 1024);
        let e = reader.read::<serde_json::Value>().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert!(reader.fds.is_empty(), "the refused descriptors are closed");
    }
}
