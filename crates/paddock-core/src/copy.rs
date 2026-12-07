//! `glassboxd copy`: copies a checked project into a box's storage (SEC-1,
//! DESIGN §6.2, red-team RT2-2).
//!
//! The whole tree is walked from the descriptor of the checked project, one
//! name at a time, and nothing is ever opened by a path: every folder is
//! opened with `O_NOFOLLOW | O_DIRECTORY` from the descriptor of the folder
//! above, every file with `O_NOFOLLOW` from its folder's descriptor. A folder
//! inside the project that someone swaps for a link while the copy runs is
//! therefore never followed: the copy goes on inside the folder it already
//! holds, and a link is copied as a link. Links are recreated as they are,
//! never read through.
//!
//! The copy runs as its own process, started by the core as root. Before it
//! reads anything it takes the file rights of the reader the core chose (the
//! caller, or the folder's owner when root runs another user's folder) with
//! `setfsuid`/`setfsgid`/`setgroups` and drops every capability. Its real and
//! effective user stay root, so the reader can neither signal, trace nor open
//! the descriptors of this process (they could with the earlier `cp` run under
//! their own user id).
//!
//! Descriptor 3 is the empty target folder, descriptor 4 the checked source
//! (an `O_PATH` descriptor from `storage::pin`).
//!
//! Usage: `glassboxd copy <uid> <gid> <groups|-> <check-links|trust-links>
//! (dir | file <name>)`. Exit 0 on success; on failure one line on stderr.
//! Special files that are not copied (sockets, device files) are listed on
//! stdout, one `skipped <path>` line each, at most [`SHOWN_SKIPPED`], then
//! `skipped-more <n>`.

use std::ffi::{CStr, OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use paddock_api::util::printable;
use paddock_isolation_ns::sys::{cstring, cvt};

/// The target folder of a copy.
pub const TARGET_FD: RawFd = 3;
/// The checked project.
pub const SOURCE_FD: RawFd = 4;

/// Folders nested deeper are refused. Two descriptors are held per level, so
/// this stays well below the usual limit of 1024 open descriptors.
pub const MAX_DEPTH: usize = 256;
/// Skipped special files named one by one; the rest are counted.
pub const SHOWN_SKIPPED: usize = 20;

pub fn main(args: &[String]) -> i32 {
    match parse(args).and_then(|options| run(&options)) {
        Ok(()) => 0,
        Err(e) => {
            // The core reads this line and turns it into the start failure.
            if writeln!(io::stderr(), "{e}").is_err() {
                return 2;
            }
            1
        }
    }
}

struct Options {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    /// Refuse files with more than one name in folders other users can
    /// write (hosts with `fs.protected_hardlinks` off; see [`shared`]).
    check_links: bool,
    /// `Some(name)`: the source is a single file, copied as `name`.
    file: Option<OsString>,
}

fn parse(args: &[String]) -> io::Result<Options> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, "the copy was started wrongly");
    let number = |s: &String| s.parse::<u32>().map_err(|_| bad());
    let (uid, gid, groups, links, rest) = match args {
        [uid, gid, groups, links, rest @ ..] => (uid, gid, groups, links, rest),
        _ => return Err(bad()),
    };
    let groups = if groups == "-" {
        Vec::new()
    } else {
        groups
            .split(',')
            .map(|g| g.parse::<u32>().map_err(|_| bad()))
            .collect::<io::Result<_>>()?
    };
    let check_links = match links.as_str() {
        "check-links" => true,
        "trust-links" => false,
        _ => return Err(bad()),
    };
    let file = match rest {
        [kind] if kind == "dir" => None,
        [kind, name] if kind == "file" && !name.is_empty() && !name.contains('/') => {
            Some(OsString::from(name))
        }
        _ => return Err(bad()),
    };
    Ok(Options {
        uid: number(uid)?,
        gid: number(gid)?,
        groups,
        check_links,
        file,
    })
}

/// Takes the reader's file rights and drops every capability. Root as the
/// reader keeps root's rights: it reads with them anyway.
fn become_reader(options: &Options) -> io::Result<()> {
    if options.uid == 0 {
        return Ok(());
    }
    // SAFETY: plain system calls on values; this process has one thread, so
    // the per-thread file ids hold for everything below.
    unsafe {
        cvt(libc::setgroups(
            options.groups.len(),
            options.groups.as_ptr(),
        ))?;
        libc::syscall(libc::SYS_setfsgid, options.gid);
        libc::syscall(libc::SYS_setfsuid, options.uid);
        // Asking with an invalid id changes nothing and answers the current.
        let gid = libc::syscall(libc::SYS_setfsgid, u32::MAX) as u32;
        let uid = libc::syscall(libc::SYS_setfsuid, u32::MAX) as u32;
        if uid != options.uid || gid != options.gid {
            return Err(io::Error::other("could not take the reader's file rights"));
        }
    }
    paddock_isolation_ns::sandbox::drop_capabilities()
}

fn run(options: &Options) -> io::Result<()> {
    become_reader(options)?;
    let mut skipped = Skipped::default();
    match &options.file {
        Some(name) => copy_single(name)?,
        None => copy_tree(options.check_links, &mut skipped)?,
    }
    let mut out = io::stdout().lock();
    for path in &skipped.shown {
        writeln!(out, "skipped {path}")?;
    }
    if skipped.more > 0 {
        writeln!(out, "skipped-more {}", skipped.more)?;
    }
    out.flush()
}

#[derive(Default)]
struct Skipped {
    shown: Vec<String>,
    more: u64,
}

impl Skipped {
    fn add(&mut self, path: &Path) {
        if self.shown.len() < SHOWN_SKIPPED {
            self.shown.push(printable(&path.display().to_string()));
        } else {
            self.more += 1;
        }
    }
}

// ---- descriptor helpers, also used by the core's look at a copy ----------

pub(crate) fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    // SAFETY: fstat fills the zeroed struct.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        cvt(libc::fstat(fd, &mut st))?;
        Ok(st)
    }
}

/// `fstatat` without following a link.
pub(crate) fn stat_at(dir: RawFd, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: valid string; fstatat fills the zeroed struct.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        cvt(libc::fstatat(
            dir,
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        ))?;
        Ok(st)
    }
}

/// Opens `name` in `dir`; a link as the last name is never followed.
pub(crate) fn open_at(dir: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: valid string; the result is a new descriptor.
    let fd = cvt(unsafe {
        libc::openat(
            dir,
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    })?;
    // SAFETY: a new descriptor owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn open_dir_at(dir: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    open_at(dir, name, libc::O_RDONLY | libc::O_DIRECTORY)
}

pub(crate) fn kind(st: &libc::stat) -> libc::mode_t {
    st.st_mode & libc::S_IFMT
}

/// The names in a folder, read through its descriptor.
pub(crate) fn list(dir: RawFd) -> io::Result<Vec<OsString>> {
    // SAFETY: fdopendir takes over the duplicate and closedir releases it;
    // readdir's entries are read before the next call.
    unsafe {
        let copy = cvt(libc::fcntl(dir, libc::F_DUPFD_CLOEXEC, 0))?;
        let stream = libc::fdopendir(copy);
        if stream.is_null() {
            let error = io::Error::last_os_error();
            libc::close(copy);
            return Err(error);
        }
        // Read from the start whatever an earlier listing did.
        libc::rewinddir(stream);
        let mut names = Vec::new();
        let result = loop {
            *libc::__errno_location() = 0;
            let entry = libc::readdir(stream);
            if entry.is_null() {
                let errno = *libc::__errno_location();
                break if errno == 0 {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(errno))
                };
            }
            let name = CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes();
            if name != b"." && name != b".." {
                names.push(OsStr::from_bytes(name).to_owned());
            }
        };
        if libc::closedir(stream) != 0 && result.is_ok() {
            return Err(io::Error::last_os_error());
        }
        result.map(|()| names)
    }
}

/// The same object as the one listed, still of the same kind.
fn same(path: &Path, listed: &libc::stat, opened: &libc::stat) -> io::Result<()> {
    if listed.st_dev == opened.st_dev
        && listed.st_ino == opened.st_ino
        && kind(listed) == kind(opened)
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "{} changed while it was being copied; run again once nobody changes the project",
            printable(&path.display().to_string())
        ),
    ))
}

/// Whether users other than root may add names to a folder.
fn shared(owner: u32, mode: u32) -> bool {
    owner != 0 || mode & 0o022 != 0
}

/// On a host where `fs.protected_hardlinks` is off, anyone who may write a
/// folder can give a file they cannot read (`/etc/shadow`) a second name
/// in it, which root's copy would then read. Such a file is refused.
pub fn refuse_shared_link(
    path: &Path,
    links: u64,
    folder_owner: u32,
    folder_mode: u32,
) -> io::Result<()> {
    if links > 1 && shared(folder_owner, folder_mode) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} has more than one name and lies in a folder other users can write. On this \
                 machine (fs.protected_hardlinks is off) that may be a second name of a file \
                 you did not mean to share, so the project is not copied",
                printable(&path.display().to_string())
            ),
        ));
    }
    Ok(())
}

fn times(st: &libc::stat) -> [libc::timespec; 2] {
    [
        libc::timespec {
            tv_sec: st.st_atime,
            tv_nsec: st.st_atime_nsec,
        },
        libc::timespec {
            tv_sec: st.st_mtime,
            tv_nsec: st.st_mtime_nsec,
        },
    ]
}

fn copy_contents(from: OwnedFd, to: OwnedFd, st: &libc::stat) -> io::Result<()> {
    let mut from = File::from(from);
    let mut to = File::from(to);
    io::copy(&mut from, &mut to)?;
    let fd = to.as_raw_fd();
    // SAFETY: plain calls on an open descriptor. Set-user and set-group id
    // bits are never copied.
    unsafe {
        cvt(libc::fchmod(fd, st.st_mode & 0o1777))?;
        cvt(libc::futimens(fd, times(st).as_ptr()))?;
    }
    Ok(())
}

/// A single program file: reopened from its checked descriptor.
fn copy_single(name: &OsStr) -> io::Result<()> {
    let pinned = fstat(SOURCE_FD)?;
    let path = cstring(format!("/proc/self/fd/{SOURCE_FD}"))?;
    // SAFETY: valid string; the result is a new descriptor.
    let fd = cvt(unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    })?;
    // SAFETY: a new descriptor.
    let from = unsafe { OwnedFd::from_raw_fd(fd) };
    let opened = fstat(from.as_raw_fd())?;
    same(Path::new(name), &pinned, &opened)?;
    if kind(&opened) != libc::S_IFREG {
        return Err(io::Error::other("the program is not a plain file"));
    }
    let c = cstring(name.as_bytes())?;
    let to = open_at(TARGET_FD, &c, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
    copy_contents(from, to, &opened)
}

/// One folder being copied.
struct Level {
    src: OwnedFd,
    dst: OwnedFd,
    names: std::vec::IntoIter<OsString>,
    path: PathBuf,
    stat: libc::stat,
}

fn copy_tree(check_links: bool, skipped: &mut Skipped) -> io::Result<()> {
    let dot = cstring(".")?;
    let src = open_dir_at(SOURCE_FD, &dot)?;
    let stat = fstat(src.as_raw_fd())?;
    same(Path::new("the project"), &fstat(SOURCE_FD)?, &stat)?;
    let dst = open_dir_at(TARGET_FD, &dot)?;
    let names = list(src.as_raw_fd())?.into_iter();
    let mut stack = vec![Level {
        src,
        dst,
        names,
        path: PathBuf::new(),
        stat,
    }];
    while let Some(level) = stack.last_mut() {
        let Some(name) = level.names.next() else {
            if let Some(done) = stack.pop() {
                // The top folder keeps what the core gives it.
                if !stack.is_empty() {
                    let fd = done.dst.as_raw_fd();
                    // SAFETY: plain calls on an open descriptor; done after
                    // the folder's contents, which a read-only mode would
                    // otherwise keep out.
                    unsafe {
                        cvt(libc::fchmod(fd, done.stat.st_mode & 0o1777))?;
                        cvt(libc::futimens(fd, times(&done.stat).as_ptr()))?;
                    }
                }
            }
            continue;
        };
        let (src, dst, folder) = (level.src.as_raw_fd(), level.dst.as_raw_fd(), level.stat);
        let path = level.path.join(&name);
        let c = cstring(name.as_bytes())?;
        let listed = stat_at(src, &c).map_err(|e| described(&path, e))?;
        match kind(&listed) {
            libc::S_IFDIR => {
                if stack.len() >= MAX_DEPTH {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{} lies more than {MAX_DEPTH} folders deep",
                            printable(&path.display().to_string())
                        ),
                    ));
                }
                let child = open_dir_at(src, &c).map_err(|e| described(&path, e))?;
                let stat = fstat(child.as_raw_fd())?;
                same(&path, &listed, &stat)?;
                // SAFETY: valid string.
                cvt(unsafe { libc::mkdirat(dst, c.as_ptr(), 0o700) })
                    .map_err(|e| described(&path, e))?;
                let made = open_dir_at(dst, &c)?;
                let names = list(child.as_raw_fd())
                    .map_err(|e| described(&path, e))?
                    .into_iter();
                stack.push(Level {
                    src: child,
                    dst: made,
                    names,
                    path,
                    stat,
                });
            }
            libc::S_IFREG => {
                let from = open_at(src, &c, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY)
                    .map_err(|e| described(&path, e))?;
                let opened = fstat(from.as_raw_fd())?;
                same(&path, &listed, &opened)?;
                if check_links {
                    refuse_shared_link(
                        &path,
                        opened.st_nlink as u64,
                        folder.st_uid,
                        folder.st_mode,
                    )?;
                }
                let to = open_at(dst, &c, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
                copy_contents(from, to, &opened).map_err(|e| described(&path, e))?;
            }
            libc::S_IFLNK => {
                let target = read_link_at(src, &c).map_err(|e| described(&path, e))?;
                let target = cstring(&target)?;
                // SAFETY: valid strings; the link is made, never followed.
                unsafe {
                    cvt(libc::symlinkat(target.as_ptr(), dst, c.as_ptr()))?;
                    cvt(libc::utimensat(
                        dst,
                        c.as_ptr(),
                        times(&listed).as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    ))?;
                }
            }
            libc::S_IFIFO => {
                // SAFETY: valid string.
                unsafe {
                    cvt(libc::mkfifoat(dst, c.as_ptr(), listed.st_mode & 0o1777))?;
                    cvt(libc::utimensat(
                        dst,
                        c.as_ptr(),
                        times(&listed).as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    ))?;
                }
            }
            // Sockets and device files mean nothing in a copy.
            _ => skipped.add(&path),
        }
    }
    Ok(())
}

fn described(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(
        e.kind(),
        format!("{}: {e}", printable(&path.display().to_string())),
    )
}

pub(crate) fn read_link_at(dir: RawFd, name: &CStr) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; libc::PATH_MAX as usize + 1];
    // SAFETY: the buffer is as long as said.
    let n =
        unsafe { libc::readlinkat(dir, name.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n >= buffer.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a link is too long",
        ));
    }
    buffer.truncate(n);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_arguments_are_strict() {
        let ok = parse(&args(&["1000", "1000", "4,27", "check-links", "dir"])).unwrap();
        assert_eq!(
            (ok.uid, ok.gid, ok.groups, ok.check_links),
            (1000, 1000, vec![4, 27], true)
        );
        assert!(ok.file.is_none());
        let file = parse(&args(&["0", "0", "-", "trust-links", "file", "tool"])).unwrap();
        assert_eq!(file.file.as_deref(), Some(OsStr::new("tool")));
        for bad in [
            &["1000", "1000", "-", "check-links"][..],
            &["x", "1000", "-", "check-links", "dir"],
            &["1000", "1000", "-", "maybe", "dir"],
            &["1000", "1000", "-", "check-links", "file", "a/b"],
            &["1000", "1000", "-", "check-links", "file", ""],
            &["1000", "1000", "-", "check-links", "dir", "extra"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_second_name_in_a_folder_others_can_write_is_refused() {
        let dir = libc::S_IFDIR;
        assert!(refuse_shared_link(Path::new("a"), 2, 0, dir | 0o755).is_ok());
        assert!(refuse_shared_link(Path::new("a"), 2, 0, dir | 0o775).is_err());
        assert!(refuse_shared_link(Path::new("a"), 2, 0, dir | 0o1777).is_err());
        assert!(refuse_shared_link(Path::new("a"), 2, 33, dir | 0o755).is_err());
        assert!(refuse_shared_link(Path::new("a"), 1, 33, dir | 0o777).is_ok());
    }
}
