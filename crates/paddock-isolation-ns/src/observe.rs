//! Explaining refused file and network actions (TRN-1).
//!
//! Kernel 5.15 says nothing when a box is refused a file or a connection: the
//! program only gets an error number. To explain these refusals, the system
//! call filter reports file and network calls ([`seccomp::OBSERVED`]) to the
//! box monitor, which copies what the call names (a path, an address) and lets
//! the call continue at once. The kernel then carries the call out with every
//! protection in place: mounts, Landlock, permissions. Nothing here allows or
//! refuses anything.
//!
//! Because the copy is made while the program still runs, a program racing
//! itself can make the copy differ from what the kernel reads (TOCTOU). That
//! can only make an explanation wrong, never weaken a protection, which is why
//! the copy is used for observation only.
//!
//! Later, away from the call, [`BoxView::classify`] looks at the box from the
//! outside and works out whether the kernel refused the call and why:
//!
//! * the path does not exist in the box ([`Refusal::Hidden`]),
//! * it is on a read-only mount ([`Refusal::ReadOnly`]) or one where programs
//!   may not run ([`Refusal::NoRun`]),
//! * the Landlock rules do not cover it ([`Refusal::Rules`], and moving files
//!   between folders, which Landlock version 1 refuses: [`Refusal::Moved`]),
//! * a connection leaves a box that has no network ([`Refusal::Network`]).
//!
//! Which hidden paths are worth an event is the core's policy decision; this
//! module only says whether the same path exists on the machine where any user
//! could find it ([`visible_on_host`]), so that an event never reveals more
//! about the machine than an ordinary user could learn.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use crate::seccomp::{self, Denied, Waiting};
use crate::sys::{cpath, cstring, cvt, cvt_long};
use crate::FsRules;

const AT_FDCWD: i32 = -100;
const PATH_MAX: usize = 4096;
const PAGE: u64 = 4096;
/// As many links as the kernel follows in one path.
const MAX_LINKS: usize = 40;
const STATX_ATTR_AUTOMOUNT: u64 = 0x1000;
const READ_ONLY: libc::c_ulong = libc::ST_RDONLY as libc::c_ulong;
const NO_EXEC: libc::c_ulong = libc::ST_NOEXEC as libc::c_ulong;

/// What a watched call tries to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// `open` with these flags.
    Open(i32),
    Run,
    /// Create a folder, a special file or a link.
    Make,
    Remove,
    Rename,
    Link,
    Truncate,
    /// Change mode or owner.
    Attributes {
        follow: bool,
    },
    Connect,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    /// A path inside the box, made absolute with the caller's folder but not
    /// otherwise resolved.
    Path(PathBuf),
    Inet(SocketAddr),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct What {
    pub action: Action,
    pub target: Target,
    /// The new name of a rename or link.
    pub to: Option<PathBuf>,
}

/// One watched call, already let through.
#[derive(Debug, Clone, PartialEq)]
pub struct Attempt {
    /// Thread id as seen outside the box.
    pub pid: u32,
    pub what: What,
}

/// The outcome of one reported call.
#[derive(Debug)]
pub enum Notice {
    /// A denied call, answered "operation not permitted".
    Denied(Denied),
    /// A watched call, let through.
    Watched(Attempt),
    /// Nothing to look at: the process went away, the call names nothing
    /// glassbox explains, or its arguments are invalid (the kernel refuses
    /// those itself).
    Nothing,
    /// A watched call was let through, but what it names could not be read.
    Unreadable(io::Error),
}

/// What glassbox needs from the calling process.
trait Process {
    /// Up to `len` bytes of its memory at `address`; fewer at the end of a
    /// mapping.
    fn read(&mut self, address: u64, len: usize) -> io::Result<Vec<u8>>;
    /// The folder a relative path starts from, as a path inside the box:
    /// the working folder for `AT_FDCWD`, otherwise the open folder `dirfd`.
    fn folder(&mut self, dirfd: i32) -> io::Result<Option<PathBuf>>;
}

struct Live {
    pid: u32,
}

impl Process for Live {
    fn read(&mut self, address: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut buffer = vec![0u8; len];
        let local = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: len,
        };
        let remote = libc::iovec {
            iov_base: address as *mut libc::c_void,
            iov_len: len,
        };
        // SAFETY: `local` describes our own buffer; the kernel checks
        // `remote` against the other process and copies nothing into us
        // beyond `len`.
        let n = cvt_long(unsafe {
            libc::syscall(
                libc::SYS_process_vm_readv,
                self.pid as libc::pid_t,
                &local,
                1usize,
                &remote,
                1usize,
                0usize,
            )
        })?;
        buffer.truncate(n as usize);
        Ok(buffer)
    }

    fn folder(&mut self, dirfd: i32) -> io::Result<Option<PathBuf>> {
        let link = match dirfd {
            AT_FDCWD => format!("/proc/{}/cwd", self.pid),
            fd if fd >= 0 => format!("/proc/{}/fd/{fd}", self.pid),
            _ => return Ok(None),
        };
        // Seen from outside, the link names the folder as the box sees it,
        // because the box's root is the root of its own mount namespace.
        match fs::read_link(link) {
            Ok(path)
                if path.is_absolute() && !path.as_os_str().as_bytes().ends_with(b" (deleted)") =>
            {
                Ok(Some(path))
            }
            // Not a folder (a pipe, a socket) or a deleted one.
            Ok(_) => Ok(None),
            // A descriptor that is not open: the kernel refuses the call.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// Whether a call names something under /proc. The entries there of the
/// caller (`/proc/self`) are gone once it ends, which may be before a later
/// check, so such a call is explained while its caller still waits (TRN-1).
fn names_proc(what: &What) -> bool {
    let proc = |p: &Path| p.starts_with("/proc");
    matches!(&what.target, Target::Path(p) if proc(p)) || what.to.as_deref().is_some_and(proc)
}

/// Handles one reported call: denies it, or lets a watched one continue and
/// returns what it names. A watched call that names something under /proc
/// is given to `while_waiting` before it continues, and `Nothing` is
/// returned for it. Call only when the descriptor is readable. An error
/// means the descriptor itself failed.
pub fn handle_one(
    listener: &OwnedFd,
    while_waiting: &mut dyn FnMut(Attempt),
) -> io::Result<Notice> {
    let Some(call) = seccomp::receive(listener)? else {
        return Ok(Notice::Nothing);
    };
    if !seccomp::observed(call.nr, call.arch) {
        seccomp::deny(listener, &call)?;
        return Ok(Notice::Denied(Denied {
            pid: call.pid,
            call: seccomp::syscall_name(call.nr, call.arch, &call.args),
        }));
    }
    let decoded = decode(&call, &mut Live { pid: call.pid });
    // Only what was read while the call was still waiting is about it: the
    // id of a process that ended may already belong to another one.
    let waiting = seccomp::still_waiting(listener, call.id);
    let decoded = match (&waiting, decoded) {
        (Ok(true), Ok(Some(what))) if names_proc(&what) => {
            while_waiting(Attempt {
                pid: call.pid,
                what,
            });
            Ok(None)
        }
        (_, decoded) => decoded,
    };
    seccomp::continue_watched(listener, &call)?;
    match (waiting, decoded) {
        (Err(e), _) => Ok(Notice::Unreadable(e)),
        (Ok(false), _) => Ok(Notice::Nothing),
        (Ok(true), Ok(Some(what))) => Ok(Notice::Watched(Attempt {
            pid: call.pid,
            what,
        })),
        (Ok(true), Ok(None)) => Ok(Notice::Nothing),
        // A bad pointer is refused by the kernel too; a process that ended
        // did nothing.
        (Ok(true), Err(e)) if matches!(e.raw_os_error(), Some(libc::EFAULT | libc::ESRCH)) => {
            Ok(Notice::Nothing)
        }
        (Ok(true), Err(e)) => Ok(Notice::Unreadable(e)),
    }
}

/// A NUL-terminated string of the process, or `None` for a null pointer or
/// a string longer than any path the kernel accepts.
fn read_string(p: &mut dyn Process, address: u64) -> io::Result<Option<Vec<u8>>> {
    if address == 0 {
        return Ok(None);
    }
    let mut out = Vec::new();
    let mut at = address;
    while out.len() <= PATH_MAX {
        let room = (PAGE - at % PAGE) as usize;
        let chunk = p.read(at, room)?;
        if chunk.is_empty() {
            return Err(io::Error::from_raw_os_error(libc::EFAULT));
        }
        if let Some(end) = chunk.iter().position(|b| *b == 0) {
            out.extend_from_slice(&chunk[..end]);
            return Ok(Some(out));
        }
        out.extend_from_slice(&chunk);
        at += chunk.len() as u64;
    }
    Ok(None)
}

/// A path argument made absolute. `None` for an empty path (which names the
/// descriptor itself) or one that cannot be placed.
fn path_at(p: &mut dyn Process, dirfd: i32, address: u64) -> io::Result<Option<PathBuf>> {
    let Some(bytes) = read_string(p, address)? else {
        return Ok(None);
    };
    if bytes.is_empty() {
        return Ok(None);
    }
    let path = PathBuf::from(OsString::from_vec(bytes));
    if path.is_absolute() {
        return Ok(Some(path));
    }
    Ok(p.folder(dirfd)?.map(|base| base.join(path)))
}

/// The address of `connect` or `sendto`.
fn address(p: &mut dyn Process, at: u64, len: u64) -> io::Result<Option<Target>> {
    if at == 0 || len < 2 {
        return Ok(None);
    }
    let data = p.read(at, (len as usize).min(128))?;
    if data.len() < 2 {
        return Ok(None);
    }
    let family = i32::from(u16::from_ne_bytes([data[0], data[1]]));
    let port = |d: &[u8]| u16::from_be_bytes([d[2], d[3]]);
    Ok(match family {
        libc::AF_UNIX => {
            let name = &data[2..];
            // Abstract and unnamed sockets belong to the box's own network.
            if name.first().is_none_or(|b| *b == 0) {
                return Ok(None);
            }
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            let path = PathBuf::from(OsStr::from_bytes(&name[..end]));
            if path.is_absolute() {
                Some(Target::Path(path))
            } else {
                p.folder(AT_FDCWD)?
                    .map(|base| Target::Path(base.join(path)))
            }
        }
        libc::AF_INET if data.len() >= 8 => {
            let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
            Some(Target::Inet(SocketAddr::new(IpAddr::V4(ip), port(&data))))
        }
        libc::AF_INET6 if data.len() >= 24 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[8..24]);
            let ip = Ipv6Addr::from(octets);
            Some(Target::Inet(SocketAddr::new(IpAddr::V6(ip), port(&data))))
        }
        _ => None,
    })
}

/// What a watched call names. Only the call number and the registers come
/// from the kernel; everything else is read from the process.
fn decode(call: &Waiting, p: &mut dyn Process) -> io::Result<Option<What>> {
    let a = call.args;
    let fd = |i: usize| a[i] as i32;
    let one = |action, target: Option<PathBuf>| {
        target.map(|t| What {
            action,
            target: Target::Path(t),
            to: None,
        })
    };
    let two = |action, from: Option<PathBuf>, to: Option<PathBuf>| match (from, to) {
        (Some(from), Some(to)) => Some(What {
            action,
            target: Target::Path(from),
            to: Some(to),
        }),
        _ => None,
    };
    let open = |flags: i32| Action::Open(flags);
    Ok(match i64::from(call.nr) {
        #[cfg(target_arch = "x86_64")]
        libc::SYS_open => one(open(a[1] as i32), path_at(p, AT_FDCWD, a[0])?),
        libc::SYS_openat => one(open(a[2] as i32), path_at(p, fd(0), a[1])?),
        437 => {
            // openat2: the flags are the first field of `struct open_how`.
            let how = p.read(a[2], 8)?;
            let Ok(bytes) = <[u8; 8]>::try_from(how.as_slice()) else {
                return Ok(None);
            };
            let flags = u64::from_ne_bytes(bytes) as i32;
            one(open(flags), path_at(p, fd(0), a[1])?)
        }
        #[cfg(target_arch = "x86_64")]
        libc::SYS_creat => one(
            open(libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC),
            path_at(p, AT_FDCWD, a[0])?,
        ),
        libc::SYS_execve => one(Action::Run, path_at(p, AT_FDCWD, a[0])?),
        libc::SYS_execveat => one(Action::Run, path_at(p, fd(0), a[1])?),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_mkdir | libc::SYS_mknod => one(Action::Make, path_at(p, AT_FDCWD, a[0])?),
        libc::SYS_mkdirat | libc::SYS_mknodat => one(Action::Make, path_at(p, fd(0), a[1])?),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_unlink | libc::SYS_rmdir => one(Action::Remove, path_at(p, AT_FDCWD, a[0])?),
        libc::SYS_unlinkat => one(Action::Remove, path_at(p, fd(0), a[1])?),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_rename => two(
            Action::Rename,
            path_at(p, AT_FDCWD, a[0])?,
            path_at(p, AT_FDCWD, a[1])?,
        ),
        libc::SYS_renameat | libc::SYS_renameat2 => two(
            Action::Rename,
            path_at(p, fd(0), a[1])?,
            path_at(p, fd(2), a[3])?,
        ),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_link => two(
            Action::Link,
            path_at(p, AT_FDCWD, a[0])?,
            path_at(p, AT_FDCWD, a[1])?,
        ),
        libc::SYS_linkat => two(
            Action::Link,
            path_at(p, fd(0), a[1])?,
            path_at(p, fd(2), a[3])?,
        ),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_symlink => one(Action::Make, path_at(p, AT_FDCWD, a[1])?),
        libc::SYS_symlinkat => one(Action::Make, path_at(p, fd(1), a[2])?),
        libc::SYS_truncate => one(Action::Truncate, path_at(p, AT_FDCWD, a[0])?),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_chmod | libc::SYS_chown => one(
            Action::Attributes { follow: true },
            path_at(p, AT_FDCWD, a[0])?,
        ),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_lchown => one(
            Action::Attributes { follow: false },
            path_at(p, AT_FDCWD, a[0])?,
        ),
        libc::SYS_fchmodat => one(
            Action::Attributes { follow: true },
            path_at(p, fd(0), a[1])?,
        ),
        libc::SYS_fchownat => one(
            Action::Attributes {
                follow: a[4] as i32 & libc::AT_SYMLINK_NOFOLLOW == 0,
            },
            path_at(p, fd(0), a[1])?,
        ),
        libc::SYS_connect => address(p, a[1], a[2])?.map(|target| What {
            action: Action::Connect,
            target,
            to: None,
        }),
        libc::SYS_sendto => address(p, a[4], a[5])?.map(|target| What {
            action: Action::Connect,
            target,
            to: None,
        }),
        _ => None,
    })
}

/// Why the kernel refused a watched call.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The path is not part of the box. `on_machine`: the same path exists
    /// on the machine, and any user there could find that out.
    Hidden { path: PathBuf, on_machine: bool },
    /// On a read-only part of the box.
    ReadOnly { path: PathBuf },
    /// On a part of the box where programs may not be run.
    NoRun { path: PathBuf },
    /// Not covered by the box's Landlock rules.
    Rules { path: PathBuf },
    /// Moving or linking a file into another folder, which Landlock version 1
    /// always refuses.
    Moved { from: PathBuf, to: PathBuf },
    /// A connection out of a box without network.
    Network { address: SocketAddr },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    pub refusal: Refusal,
    /// What the program tried, in plain words: "read", "change", "create",
    /// "remove", "rename", "link", "run", "connect to".
    pub verb: &'static str,
}

enum Walk {
    /// The path exists; `fd` is an `O_PATH` descriptor of it.
    Found { fd: OwnedFd, at: PathBuf },
    /// `dir` is the deepest folder found; `rest` the names after it, the
    /// first of which does not exist.
    Missing {
        dir: OwnedFd,
        at: PathBuf,
        rest: Vec<OsString>,
    },
    /// The kernel fails the path for another reason (a file used as a
    /// folder, too many links); not a refusal glassbox explains.
    Unknown,
}

fn dup(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: plain fcntl; the result is a new descriptor.
    unsafe {
        Ok(OwnedFd::from_raw_fd(cvt(libc::fcntl(
            fd,
            libc::F_DUPFD_CLOEXEC,
            3,
        ))?))
    }
}

fn fstat(fd: &OwnedFd) -> io::Result<libc::stat> {
    // SAFETY: fstat fills the zeroed struct.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        cvt(libc::fstat(fd.as_raw_fd(), &mut st))?;
        Ok(st)
    }
}

fn mount_flags(fd: &OwnedFd) -> io::Result<libc::c_ulong> {
    // SAFETY: fstatvfs fills the zeroed struct; it works on O_PATH
    // descriptors.
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        cvt(libc::fstatvfs(fd.as_raw_fd(), &mut st))?;
        Ok(st.f_flag)
    }
}

fn mount_id(fd: &OwnedFd) -> io::Result<u64> {
    let empty = cstring("")?;
    // SAFETY: statx fills the zeroed struct.
    unsafe {
        let mut st: libc::statx = std::mem::zeroed();
        cvt(libc::statx(
            fd.as_raw_fd(),
            empty.as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut st,
        ))?;
        Ok(st.stx_mnt_id)
    }
}

fn kind(st: &libc::stat) -> libc::mode_t {
    st.st_mode & libc::S_IFMT
}

/// Whether `name` exists in the folder `dir`, without following a link.
fn exists_in(dir: &OwnedFd, name: &OsStr) -> io::Result<bool> {
    let c = cstring(name.as_bytes())?;
    // SAFETY: fstatat fills the zeroed struct.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        match cvt(libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )) {
            Ok(_) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

fn read_link_at(dir: RawFd, name: &OsStr) -> io::Result<Vec<u8>> {
    let c = cstring(name.as_bytes())?;
    let mut buffer = vec![0u8; PATH_MAX];
    // SAFETY: the buffer is PATH_MAX bytes long.
    let n = cvt_long(unsafe {
        libc::readlinkat(dir, c.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) as libc::c_long
    })?;
    buffer.truncate(n as usize);
    Ok(buffer)
}

/// The names of a path, with "." and empty names removed and ".." kept.
fn names(bytes: &[u8]) -> impl DoubleEndedIterator<Item = OsString> + '_ {
    bytes
        .split(|b| *b == b'/')
        .filter(|n| !n.is_empty() && *n != b".")
        .map(|n| OsString::from_vec(n.to_vec()))
}

fn joined(stack: &[(OsString, OwnedFd)]) -> PathBuf {
    let mut path = PathBuf::from("/");
    for (name, _) in stack {
        path.push(name);
    }
    path
}

/// The folder part and last name of a path; `None` when the last name is
/// "." or "..", which no call creates or removes.
fn split_last(path: &Path) -> Option<(PathBuf, OsString)> {
    match path.components().next_back()? {
        Component::Normal(name) => Some((path.parent()?.to_path_buf(), name.to_os_string())),
        _ => None,
    }
}

fn under(path: &Path, trees: &[String]) -> bool {
    trees.iter().any(|t| path.starts_with(t))
}

fn local(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    ip.is_loopback() || ip.is_unspecified()
}

/// Whether `path` exists on the machine, judged only through folders that
/// every user may search, never through a link or an automatic mount point:
/// the answer never tells more than an ordinary user of the machine could
/// find out, and looking never mounts anything (SEC-5).
pub fn visible_on_host(path: &Path) -> bool {
    let mut names = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => names.push(n),
            _ => return false,
        }
    }
    let mut current = PathBuf::from("/");
    for (i, name) in names.iter().enumerate() {
        current.push(name);
        let Ok(c) = cpath(&current) else {
            return false;
        };
        // SAFETY: statx fills the zeroed struct.
        let st = unsafe {
            let mut st: libc::statx = std::mem::zeroed();
            if libc::statx(
                libc::AT_FDCWD,
                c.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
                libc::STATX_TYPE | libc::STATX_MODE,
                &mut st,
            ) != 0
            {
                return false;
            }
            st
        };
        if st.stx_attributes & st.stx_attributes_mask & STATX_ATTR_AUTOMOUNT != 0 {
            return false;
        }
        let last = i + 1 == names.len();
        let mode = u32::from(st.stx_mode);
        if !last && (mode & libc::S_IFMT != libc::S_IFDIR || mode & 0o001 == 0) {
            return false;
        }
    }
    !names.is_empty()
}

/// The box as its monitor sees it from outside.
pub struct BoxView {
    /// The box's root folder.
    root: OwnedFd,
    /// Keeps the box's mounts in place until the last calls are explained,
    /// even after its processes ended.
    _mounts: Option<OwnedFd>,
    rules: FsRules,
    landlock_abi: i32,
    network: bool,
}

impl BoxView {
    /// The view of the running box whose init is `init_pid` (outside id).
    pub fn open(
        init_pid: libc::pid_t,
        rules: FsRules,
        landlock_abi: i32,
        network: bool,
    ) -> io::Result<BoxView> {
        let open = |path: String, flags| {
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags | libc::O_CLOEXEC)
                .open(&path)
                .map_err(|e| io::Error::new(e.kind(), format!("open {path}: {e}")))
        };
        let mounts = open(format!("/proc/{init_pid}/ns/mnt"), 0)?;
        let root = open(
            format!("/proc/{init_pid}/root"),
            libc::O_PATH | libc::O_DIRECTORY,
        )?;
        Ok(BoxView {
            root: root.into(),
            _mounts: Some(mounts.into()),
            rules,
            landlock_abi,
            network,
        })
    }

    /// A view rooted at any folder; for tests.
    pub fn at(root: &Path, rules: FsRules, landlock_abi: i32, network: bool) -> io::Result<Self> {
        let root = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(root)?;
        Ok(BoxView {
            root: root.into(),
            _mounts: None,
            rules,
            landlock_abi,
            network,
        })
    }

    /// Follows `path` inside the box the way the kernel would for the box,
    /// one name at a time, never leaving the box's root. `ids` gives the
    /// caller's process and thread id inside the box, for `/proc/self`.
    fn walk(
        &self,
        path: &Path,
        follow_last: bool,
        ids: &mut dyn FnMut() -> Option<(u32, u32)>,
    ) -> io::Result<Walk> {
        let mut queue: VecDeque<OsString> = names(path.as_os_str().as_bytes()).collect();
        let mut stack: Vec<(OsString, OwnedFd)> = Vec::new();
        let mut links = 0;
        while let Some(name) = queue.pop_front() {
            if name == ".." {
                stack.pop();
                continue;
            }
            let last = queue.is_empty();
            // `/proc/self` names the process looking, which would be the
            // monitor; it is followed for the caller instead.
            if stack.len() == 1 && stack[0].0 == "proc" && (name == "self" || name == "thread-self")
            {
                // The caller is gone: what it named cannot be told any more,
                // which the caller counts as not checked (FAIL-3).
                let Some((process, thread)) = ids() else {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                };
                let target = if name == "self" {
                    process.to_string()
                } else {
                    format!("{process}/task/{thread}")
                };
                for n in names(target.as_bytes()).rev() {
                    queue.push_front(n);
                }
                continue;
            }
            let top = stack
                .last()
                .map_or(self.root.as_raw_fd(), |(_, f)| f.as_raw_fd());
            let c = cstring(name.as_bytes())?;
            // SAFETY: valid string; the result is a new descriptor.
            let fd = unsafe {
                libc::openat(
                    top,
                    c.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ENOENT) {
                    return Ok(Walk::Unknown);
                }
                let mut rest = vec![name];
                rest.extend(queue);
                return Ok(Walk::Missing {
                    dir: dup(top)?,
                    at: joined(&stack),
                    rest,
                });
            }
            // SAFETY: a new descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            if kind(&fstat(&fd)?) == libc::S_IFLNK && (!last || follow_last) {
                links += 1;
                if links > MAX_LINKS {
                    return Ok(Walk::Unknown);
                }
                let Ok(target) = read_link_at(top, &name) else {
                    return Ok(Walk::Unknown);
                };
                if target.first() == Some(&b'/') {
                    stack.clear();
                }
                // A link such as "pipe:[12]" in /proc is not a path; it is
                // then looked up as a name and not found.
                for n in names(&target).rev() {
                    queue.push_front(n);
                }
                continue;
            }
            stack.push((name, fd));
        }
        let at = joined(&stack);
        let fd = match stack.pop() {
            Some((_, fd)) => fd,
            None => dup(self.root.as_raw_fd())?,
        };
        Ok(Walk::Found { fd, at })
    }

    /// The box's own spaces: what it may write, and its /proc and /dev. A
    /// missing name there is the app's own business, not a hidden file.
    fn own(&self, path: &Path) -> bool {
        under(path, &self.rules.write) || path.starts_with("/proc") || path.starts_with("/dev")
    }

    fn hidden(&self, path: PathBuf, verb: &'static str) -> Option<Finding> {
        if self.own(&path) {
            return None;
        }
        Some(Finding {
            refusal: Refusal::Hidden {
                on_machine: visible_on_host(&path),
                path,
            },
            verb,
        })
    }

    fn missing(&self, at: PathBuf, rest: &[OsString], verb: &'static str) -> Option<Finding> {
        let mut path = at;
        for name in rest {
            path.push(name);
        }
        self.hidden(path, verb)
    }

    /// Creating or removing `path` in the folder `dir` (at `at`).
    fn change_in(
        &self,
        dir: &OwnedFd,
        at: &Path,
        path: PathBuf,
        verb: &'static str,
    ) -> io::Result<Option<Finding>> {
        if mount_flags(dir)? & READ_ONLY != 0 {
            return Ok(Some(Finding {
                refusal: Refusal::ReadOnly { path },
                verb,
            }));
        }
        if !under(at, &self.rules.write) {
            return Ok(Some(Finding {
                refusal: Refusal::Rules { path },
                verb,
            }));
        }
        Ok(None)
    }

    /// Writing to the existing file `fd` (at `at`).
    fn write_to(&self, fd: &OwnedFd, at: PathBuf) -> io::Result<Option<Finding>> {
        let verb = "change";
        if mount_flags(fd)? & READ_ONLY != 0 {
            return Ok(Some(Finding {
                refusal: Refusal::ReadOnly { path: at },
                verb,
            }));
        }
        if !under(&at, &self.rules.write) && !under(&at, &self.rules.devices) {
            return Ok(Some(Finding {
                refusal: Refusal::Rules { path: at },
                verb,
            }));
        }
        Ok(None)
    }

    /// Explains a watched call the kernel refused, or `None` when it was not
    /// refused (or refused for a reason that is not glassbox's, such as a
    /// file that does not exist anywhere). `ESRCH`: the call names the
    /// caller's own /proc entry and the caller has ended.
    pub fn classify(&self, attempt: &Attempt) -> io::Result<Option<Finding>> {
        let pid = attempt.pid;
        let mut cached = None;
        let mut ids = move || *cached.get_or_insert_with(|| box_ids(pid));
        let what = &attempt.what;
        let path = match &what.target {
            Target::Inet(address) => {
                let refused = !self.network && !local(address.ip());
                return Ok(refused.then_some(Finding {
                    refusal: Refusal::Network { address: *address },
                    verb: "connect to",
                }));
            }
            Target::Path(path) => path,
        };
        match what.action {
            Action::Connect => match self.walk(path, true, &mut ids)? {
                Walk::Missing { at, rest, .. } => Ok(self.missing(at, &rest, "connect to")),
                _ => Ok(None),
            },
            Action::Open(flags) => {
                let write = flags & libc::O_ACCMODE != libc::O_RDONLY || flags & libc::O_TRUNC != 0;
                let create = flags & libc::O_CREAT != 0;
                let tmpfile = flags & libc::O_TMPFILE == libc::O_TMPFILE;
                let follow = flags & libc::O_NOFOLLOW == 0;
                match self.walk(path, follow, &mut ids)? {
                    Walk::Missing { dir, at, rest } if create && rest.len() == 1 => {
                        let target = at.join(&rest[0]);
                        self.change_in(&dir, &at, target, "create")
                    }
                    Walk::Missing { at, rest, .. } => {
                        Ok(self.missing(at, &rest, if write { "change" } else { "read" }))
                    }
                    Walk::Found { fd, at } => {
                        if flags & libc::O_PATH != 0
                            || create && flags & libc::O_EXCL != 0 && !tmpfile
                        {
                            return Ok(None);
                        }
                        let is_dir = kind(&fstat(&fd)?) == libc::S_IFDIR;
                        if tmpfile && is_dir {
                            let target = at.clone();
                            return self.change_in(&fd, &at, target, "create");
                        }
                        if write {
                            return if is_dir {
                                Ok(None)
                            } else {
                                self.write_to(&fd, at)
                            };
                        }
                        // Listing folders is allowed everywhere.
                        let readable = under(&at, &self.rules.read)
                            || under(&at, &self.rules.write)
                            || under(&at, &self.rules.devices);
                        Ok((!is_dir && !readable).then_some(Finding {
                            refusal: Refusal::Rules { path: at },
                            verb: "read",
                        }))
                    }
                    Walk::Unknown => Ok(None),
                }
            }
            Action::Run => match self.walk(path, true, &mut ids)? {
                Walk::Missing { at, rest, .. } => Ok(self.missing(at, &rest, "run")),
                Walk::Found { fd, at } => {
                    if mount_flags(&fd)? & NO_EXEC != 0 {
                        return Ok(Some(Finding {
                            refusal: Refusal::NoRun { path: at },
                            verb: "run",
                        }));
                    }
                    let allowed = under(&at, &self.rules.read) || under(&at, &self.rules.write);
                    Ok(
                        (!allowed && kind(&fstat(&fd)?) == libc::S_IFREG).then_some(Finding {
                            refusal: Refusal::Rules { path: at },
                            verb: "run",
                        }),
                    )
                }
                Walk::Unknown => Ok(None),
            },
            Action::Make | Action::Remove => {
                let verb = if what.action == Action::Make {
                    "create"
                } else {
                    "remove"
                };
                let Some((parent, name)) = split_last(path) else {
                    return Ok(None);
                };
                match self.walk(&parent, true, &mut ids)? {
                    Walk::Missing { at, mut rest, .. } => {
                        rest.push(name);
                        Ok(self.missing(at, &rest, verb))
                    }
                    Walk::Found { fd, at } => {
                        let exists = exists_in(&fd, &name)?;
                        let target = at.join(&name);
                        match (what.action, exists) {
                            // Already there, or nothing to remove: the kernel
                            // says so itself.
                            (Action::Make, true) => Ok(None),
                            (Action::Remove, false) => Ok(self.hidden(target, verb)),
                            _ => self.change_in(&fd, &at, target, verb),
                        }
                    }
                    Walk::Unknown => Ok(None),
                }
            }
            Action::Rename | Action::Link => {
                let rename = what.action == Action::Rename;
                let verb = if rename { "rename" } else { "link" };
                let Some(to) = &what.to else {
                    return Ok(None);
                };
                let (Some((from_dir, from_name)), Some((to_dir, to_name))) =
                    (split_last(path), split_last(to))
                else {
                    return Ok(None);
                };
                let (from, to) = (
                    self.walk(&from_dir, true, &mut ids)?,
                    self.walk(&to_dir, true, &mut ids)?,
                );
                let (from_fd, from_at, to_fd, to_at) = match (from, to) {
                    (Walk::Missing { at, mut rest, .. }, _) => {
                        rest.push(from_name);
                        return Ok(self.missing(at, &rest, verb));
                    }
                    (_, Walk::Missing { at, mut rest, .. }) => {
                        rest.push(to_name);
                        return Ok(self.missing(at, &rest, verb));
                    }
                    (Walk::Found { fd: f, at: fa }, Walk::Found { fd: t, at: ta }) => {
                        (f, fa, t, ta)
                    }
                    _ => return Ok(None),
                };
                let source = from_at.join(&from_name);
                if !exists_in(&from_fd, &from_name)? {
                    return Ok(self.hidden(source, verb));
                }
                let target = to_at.join(&to_name);
                if rename {
                    if let Some(f) = self.change_in(&from_fd, &from_at, source.clone(), verb)? {
                        return Ok(Some(f));
                    }
                }
                if let Some(f) = self.change_in(&to_fd, &to_at, target.clone(), verb)? {
                    return Ok(Some(f));
                }
                // Landlock version 1 refuses giving a file another folder on
                // the same mount; across mounts the kernel refuses anyway.
                if self.landlock_abi == 1
                    && from_at != to_at
                    && mount_id(&from_fd)? == mount_id(&to_fd)?
                {
                    return Ok(Some(Finding {
                        refusal: Refusal::Moved {
                            from: source,
                            to: target,
                        },
                        verb,
                    }));
                }
                Ok(None)
            }
            Action::Truncate | Action::Attributes { .. } => {
                let follow = match what.action {
                    Action::Attributes { follow } => follow,
                    _ => true,
                };
                match self.walk(path, follow, &mut ids)? {
                    Walk::Missing { at, rest, .. } => Ok(self.missing(at, &rest, "change")),
                    Walk::Found { fd, at } => {
                        if mount_flags(&fd)? & READ_ONLY != 0 {
                            return Ok(Some(Finding {
                                refusal: Refusal::ReadOnly { path: at },
                                verb: "change",
                            }));
                        }
                        // Truncating is a Landlock right from version 3.
                        let ruled = what.action == Action::Truncate
                            && self.landlock_abi >= 3
                            && !under(&at, &self.rules.write);
                        Ok(ruled.then_some(Finding {
                            refusal: Refusal::Rules { path: at },
                            verb: "change",
                        }))
                    }
                    Walk::Unknown => Ok(None),
                }
            }
        }
    }
}

/// The process and thread id of an outside thread id, as the box sees them.
fn box_ids(pid: u32) -> Option<(u32, u32)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let last = |key: &str| -> Option<u32> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))?
            .split_whitespace()
            .last()?
            .parse()
            .ok()
    };
    Some((last("NStgid:")?, last("NSpid:")?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Fake {
        memory: HashMap<u64, Vec<u8>>,
        cwd: Option<PathBuf>,
    }

    impl Process for Fake {
        fn read(&mut self, address: u64, len: usize) -> io::Result<Vec<u8>> {
            for (start, data) in &self.memory {
                if address >= *start && address < start + data.len() as u64 {
                    let from = (address - start) as usize;
                    let to = (from + len).min(data.len());
                    return Ok(data[from..to].to_vec());
                }
            }
            Err(io::Error::from_raw_os_error(libc::EFAULT))
        }
        fn folder(&mut self, dirfd: i32) -> io::Result<Option<PathBuf>> {
            Ok(if dirfd == AT_FDCWD {
                self.cwd.clone()
            } else {
                Some(PathBuf::from(format!("/fd{dirfd}")))
            })
        }
    }

    fn call(nr: i64, args: [u64; 6]) -> Waiting {
        Waiting {
            id: 1,
            pid: 1,
            nr: nr as i32,
            arch: 0,
            args,
        }
    }

    fn fake(strings: &[(u64, &[u8])]) -> Fake {
        Fake {
            memory: strings.iter().map(|(a, s)| (*a, s.to_vec())).collect(),
            cwd: Some(PathBuf::from("/app/sub")),
        }
    }

    #[test]
    fn paths_are_read_and_made_absolute() {
        let mut p = fake(&[(0x1000, b"/etc/shadow\0"), (0x2000, b"data/x\0")]);
        let what = decode(
            &call(libc::SYS_openat, [AT_FDCWD as u64, 0x1000, 0, 0, 0, 0]),
            &mut p,
        )
        .unwrap()
        .unwrap();
        assert_eq!(what.target, Target::Path("/etc/shadow".into()));
        assert_eq!(what.action, Action::Open(0));
        let what = decode(
            &call(libc::SYS_openat, [AT_FDCWD as u64, 0x2000, 1, 0, 0, 0]),
            &mut p,
        )
        .unwrap()
        .unwrap();
        assert_eq!(what.target, Target::Path("/app/sub/data/x".into()));
        let what = decode(&call(libc::SYS_openat, [7, 0x2000, 0, 0, 0, 0]), &mut p)
            .unwrap()
            .unwrap();
        assert_eq!(what.target, Target::Path("/fd7/data/x".into()));
        let what = decode(
            &call(
                libc::SYS_renameat2,
                [7, 0x2000, AT_FDCWD as u64, 0x1000, 0, 0],
            ),
            &mut p,
        )
        .unwrap()
        .unwrap();
        assert_eq!(what.action, Action::Rename);
        assert_eq!(what.to, Some("/etc/shadow".into()));
    }

    #[test]
    fn a_string_across_pages_and_bad_pointers() {
        // Starts 3 bytes before a page end; the reader stops at the page.
        let mut text = b"/usr/lib/x".to_vec();
        text.push(0);
        let mut p = fake(&[(0x1ffd, &text)]);
        assert_eq!(
            read_string(&mut p, 0x1ffd).unwrap().unwrap(),
            b"/usr/lib/x".to_vec()
        );
        let error = decode(&call(libc::SYS_openat, [0, 0x9000, 0, 0, 0, 0]), &mut p).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EFAULT));
        // No path: nothing to explain.
        assert_eq!(
            decode(&call(libc::SYS_openat, [0, 0, 0, 0, 0, 0]), &mut p).unwrap(),
            None
        );
        let long = vec![b'a'; 3 * 4096];
        let mut p = fake(&[(0x10000, &long)]);
        assert_eq!(read_string(&mut p, 0x10000).unwrap(), None);
    }

    #[test]
    fn addresses_are_read() {
        let mut inet = vec![2u8, 0, 0x01, 0xbb, 1, 1, 1, 1];
        inet.extend([0; 8]);
        let mut unix = vec![1u8, 0];
        unix.extend_from_slice(b"/run/docker.sock\0");
        let abstract_ = [1u8, 0, 0, b'x'];
        let mut p = fake(&[(0x1000, &inet), (0x2000, &unix), (0x3000, &abstract_)]);
        let what = decode(&call(libc::SYS_connect, [3, 0x1000, 16, 0, 0, 0]), &mut p)
            .unwrap()
            .unwrap();
        assert_eq!(what.target, Target::Inet("1.1.1.1:443".parse().unwrap()));
        let what = decode(&call(libc::SYS_connect, [3, 0x2000, 20, 0, 0, 0]), &mut p)
            .unwrap()
            .unwrap();
        assert_eq!(what.target, Target::Path("/run/docker.sock".into()));
        assert_eq!(
            decode(&call(libc::SYS_connect, [3, 0x3000, 4, 0, 0, 0]), &mut p).unwrap(),
            None
        );
        let what = decode(&call(libc::SYS_sendto, [3, 0, 0, 0, 0x1000, 16]), &mut p)
            .unwrap()
            .unwrap();
        assert_eq!(what.action, Action::Connect);
        assert!(local("127.0.0.1".parse().unwrap()));
        assert!(local("::ffff:127.0.0.2".parse().unwrap()));
        assert!(local("0.0.0.0".parse().unwrap()));
        assert!(!local("1.1.1.1".parse().unwrap()));
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("glassbox-observe-{name}-{}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn rules() -> FsRules {
        FsRules {
            list: vec!["/".into()],
            read: vec!["/usr".into(), "/etc".into(), "/proc".into()],
            devices: vec!["/dev".into()],
            write: vec!["/app".into(), "/tmp".into()],
        }
    }

    fn attempt(action: Action, path: &str) -> Attempt {
        Attempt {
            pid: std::process::id(),
            what: What {
                action,
                target: Target::Path(path.into()),
                to: None,
            },
        }
    }

    #[test]
    fn the_walk_never_leaves_the_box_root() {
        let root = scratch("walk");
        fs::create_dir_all(root.join("usr/lib")).unwrap();
        fs::create_dir_all(root.join("app")).unwrap();
        fs::write(root.join("usr/lib/real"), "x").unwrap();
        symlink("/usr/lib", root.join("lib")).unwrap();
        symlink("../../../../../../etc", root.join("app/up")).unwrap();
        symlink("loop", root.join("app/loop")).unwrap();
        fs::create_dir_all(root.join("proc")).unwrap();
        let view = BoxView::at(&root, rules(), 1, false).unwrap();
        let mut ids = || None;
        // The caller of a /proc/self call has ended: not silently fine.
        let gone = view.walk(Path::new("/proc/self/comm"), true, &mut ids);
        assert_eq!(gone.err().and_then(|e| e.raw_os_error()), Some(libc::ESRCH));
        // Absolute link targets are inside the box.
        match view.walk(Path::new("/lib/real"), true, &mut ids).unwrap() {
            Walk::Found { at, .. } => assert_eq!(at, Path::new("/usr/lib/real")),
            _ => panic!("not found"),
        }
        // ".." cannot climb above the box root, so this is the box's /etc,
        // which does not exist here, never the machine's.
        match view
            .walk(Path::new("/app/up/passwd"), true, &mut ids)
            .unwrap()
        {
            Walk::Missing { at, rest, .. } => {
                assert_eq!(at, Path::new("/"));
                assert_eq!(rest, ["etc", "passwd"]);
            }
            _ => panic!("escaped"),
        }
        match view.walk(Path::new("/../../etc"), true, &mut ids).unwrap() {
            Walk::Missing { at, .. } => assert_eq!(at, Path::new("/")),
            _ => panic!("escaped"),
        }
        assert!(matches!(
            view.walk(Path::new("/app/loop"), true, &mut ids).unwrap(),
            Walk::Unknown
        ));
        assert!(matches!(
            view.walk(Path::new("/usr/lib/real/x"), true, &mut ids)
                .unwrap(),
            Walk::Unknown
        ));
        // Not following the last link.
        match view.walk(Path::new("/lib"), false, &mut ids).unwrap() {
            Walk::Found { at, .. } => assert_eq!(at, Path::new("/lib")),
            _ => panic!("not found"),
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_files_outside_the_boxs_own_spaces_are_hidden() {
        let root = scratch("hidden");
        for d in ["usr", "app", "tmp", "etc"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        let view = BoxView::at(&root, rules(), 1, false).unwrap();
        let found = view
            .classify(&attempt(Action::Open(0), "/etc/shadow"))
            .unwrap()
            .unwrap();
        assert_eq!(found.verb, "read");
        assert!(
            matches!(found.refusal, Refusal::Hidden { ref path, .. } if path == Path::new("/etc/shadow"))
        );
        let found = view
            .classify(&attempt(Action::Open(0), "/root/.ssh/id_rsa"))
            .unwrap()
            .unwrap();
        assert!(
            matches!(found.refusal, Refusal::Hidden { ref path, .. } if path == Path::new("/root/.ssh/id_rsa"))
        );
        // The box's own spaces: a missing file there is the app's business.
        for own in ["/app/nothing", "/tmp/nothing", "/proc/77/x", "/dev/nothing"] {
            assert_eq!(
                view.classify(&attempt(Action::Open(0), own)).unwrap(),
                None,
                "{own}"
            );
        }
        // Creating in the app folder is allowed; listing a folder too.
        assert_eq!(
            view.classify(&attempt(
                Action::Open(libc::O_CREAT | libc::O_WRONLY),
                "/app/new"
            ))
            .unwrap(),
            None
        );
        assert_eq!(
            view.classify(&attempt(Action::Open(0), "/usr")).unwrap(),
            None
        );
        // Writing where the rules do not allow it.
        let found = view
            .classify(&attempt(Action::Make, "/usr/newdir"))
            .unwrap()
            .unwrap();
        assert!(matches!(found.refusal, Refusal::Rules { .. }), "{found:?}");
        // Network
        let mut net = attempt(Action::Connect, "/");
        net.what.target = Target::Inet("1.1.1.1:443".parse().unwrap());
        assert!(matches!(
            view.classify(&net).unwrap().unwrap().refusal,
            Refusal::Network { .. }
        ));
        net.what.target = Target::Inet("127.0.0.1:53".parse().unwrap());
        assert_eq!(view.classify(&net).unwrap(), None);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn moving_between_folders_is_explained_for_landlock_version_1() {
        let root = scratch("moved");
        fs::create_dir_all(root.join("app/a")).unwrap();
        fs::create_dir_all(root.join("app/b")).unwrap();
        fs::write(root.join("app/a/f"), "x").unwrap();
        let mut moved = attempt(Action::Rename, "/app/a/f");
        moved.what.to = Some("/app/b/f".into());
        let v1 = BoxView::at(&root, rules(), 1, false).unwrap();
        assert!(matches!(
            v1.classify(&moved).unwrap().unwrap().refusal,
            Refusal::Moved { .. }
        ));
        let v2 = BoxView::at(&root, rules(), 2, false).unwrap();
        assert_eq!(v2.classify(&moved).unwrap(), None);
        moved.what.to = Some("/app/a/g".into());
        assert_eq!(v1.classify(&moved).unwrap(), None, "same folder");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_paths_any_user_could_find_count_as_on_the_machine() {
        assert!(visible_on_host(Path::new("/usr/bin")));
        assert!(!visible_on_host(Path::new("/definitely/not/here")));
        assert!(!visible_on_host(Path::new("/usr/../etc")));
        let dir = scratch("visible");
        fs::write(dir.join("file"), "x").unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(visible_on_host(&dir.join("file")));
        // A folder others may not search hides what is in it.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!visible_on_host(&dir.join("file")));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        // Never through a link.
        symlink(&dir, dir.join("link")).unwrap();
        assert!(!visible_on_host(&dir.join("link/file")));
        assert!(visible_on_host(&dir.join("link")));
        fs::remove_dir_all(dir).unwrap();
    }
}
