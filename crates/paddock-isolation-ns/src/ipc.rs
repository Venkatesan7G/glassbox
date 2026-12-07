//! Message channel between the supervisor and init: a `SOCK_SEQPACKET` pair
//! carrying JSON, optionally with one file descriptor.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::sys::cvt;

const MAX_MESSAGE: usize = 128 * 1024;

pub struct Channel {
    fd: OwnedFd,
}

/// Room for one descriptor, aligned for `cmsghdr`.
#[repr(C, align(8))]
struct ControlBuf([u8; 64]);

impl Channel {
    pub fn pair() -> io::Result<(Channel, Channel)> {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors.
        cvt(unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        })?;
        // SAFETY: both descriptors are new and owned by nobody else.
        Ok(unsafe {
            (
                Channel::from_fd(OwnedFd::from_raw_fd(fds[0])),
                Channel::from_fd(OwnedFd::from_raw_fd(fds[1])),
            )
        })
    }

    pub fn from_fd(fd: OwnedFd) -> Channel {
        Channel { fd }
    }

    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn send<T: Serialize>(&self, message: &T, pass: Option<RawFd>) -> io::Result<()> {
        let data = serde_json::to_vec(message)?;
        if data.len() > MAX_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "message too large",
            ));
        }
        let mut iov = libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        };
        let mut control = ControlBuf([0; 64]);
        // SAFETY: `msg` points at `iov` and `control`, which outlive sendmsg;
        // the control header is built with the CMSG macros.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            if let Some(fd) = pass {
                let size = std::mem::size_of::<RawFd>() as u32;
                msg.msg_control = control.0.as_mut_ptr().cast();
                msg.msg_controllen = libc::CMSG_SPACE(size) as _;
                let header = libc::CMSG_FIRSTHDR(&msg);
                (*header).cmsg_level = libc::SOL_SOCKET;
                (*header).cmsg_type = libc::SCM_RIGHTS;
                (*header).cmsg_len = libc::CMSG_LEN(size) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<RawFd>(), fd);
            }
            if libc::sendmsg(self.raw(), &msg, libc::MSG_NOSIGNAL) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// `Ok(None)` when the other side closed the channel.
    pub fn receive<T: DeserializeOwned>(&self) -> io::Result<Option<(T, Option<OwnedFd>)>> {
        let mut data = vec![0u8; MAX_MESSAGE];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        let mut control = ControlBuf([0; 64]);
        let mut passed = None;
        // SAFETY: as in `send`; a received descriptor is wrapped exactly once.
        let n = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.0.as_mut_ptr().cast();
            msg.msg_controllen = control.0.len() as _;
            let n = loop {
                let n = libc::recvmsg(self.raw(), &mut msg, libc::MSG_CMSG_CLOEXEC);
                if n >= 0 {
                    break n as usize;
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            };
            let header = libc::CMSG_FIRSTHDR(&msg);
            if !header.is_null()
                && (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_RIGHTS
            {
                let fd = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<RawFd>());
                passed = Some(OwnedFd::from_raw_fd(fd));
            }
            if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "message truncated",
                ));
            }
            n
        };
        if n == 0 {
            return Ok(None);
        }
        Ok(Some((serde_json::from_slice(&data[..n])?, passed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn sends_a_message_and_a_descriptor() {
        let (a, b) = Channel::pair().unwrap();
        let (mut reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
        a.send(&"hello", Some(writer.as_raw_fd())).unwrap();
        drop(writer);
        let (text, fd) = b.receive::<String>().unwrap().unwrap();
        assert_eq!(text, "hello");
        let mut passed = std::os::unix::net::UnixStream::from(fd.unwrap());
        passed.write_all(b"x").unwrap();
        drop(passed);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"x");
        drop(a);
        assert!(b.receive::<String>().unwrap().is_none());
    }
}
