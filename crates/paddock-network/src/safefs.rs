//! File access that never follows a link (L10, FAIL-1, FAIL-2). The reverse
//! proxy's folder belongs to the unprivileged module, while the program that
//! reads and writes it runs as root: a link, a swapped folder or a file of
//! another owner must not make root read or overwrite anything else. Every
//! call opens the parent folder first (`O_NOFOLLOW`) and works relative to that
//! descriptor, so swapping the folder afterwards changes nothing. Errors name
//! the file and the reason, never what the file contains.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Who must own a file for it to be believed.
#[derive(Clone, Copy)]
pub enum Owner {
    /// The owner of the folder it is in (the module's folder).
    Folder,
    /// This user.
    Uid(u32),
    /// This user, and a folder that is this user's and closed to others (root's own list).
    ClosedUid(u32),
}

fn cstr(s: &std::ffi::OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad name"))
}

fn split(path: &Path) -> io::Result<(&Path, CString)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, "not a file path");
    let name = path.file_name().ok_or_else(bad)?;
    let dir = path.parent().ok_or_else(bad)?;
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    Ok((dir, cstr(name)?))
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn open_dir(dir: &Path) -> io::Result<OwnedFd> {
    let c = cstr(dir.as_os_str())?;
    // SAFETY: c is a valid NUL-terminated string; the result is checked.
    let fd = cvt(unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    // SAFETY: fd is a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: i32) -> io::Result<libc::stat> {
    // SAFETY: zeroed stat is a valid out-parameter; the result is checked.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(st)
}

fn openat(dir: &OwnedFd, name: &CString, flags: libc::c_int, mode: u32) -> io::Result<File> {
    // SAFETY: valid descriptor and string; the result is checked.
    let fd = cvt(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    })?;
    // SAFETY: fd is a new descriptor that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn refuse(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {why}", path.display()),
    )
}

/// The folder of `path` must be `uid`'s and closed to other users, or nothing is
/// installed there (the module must not be able to touch what Caddy imports).
pub fn require_closed_folder(path: &Path, uid: u32) -> io::Result<()> {
    let (dir, _) = split(path)?;
    let st = fstat(open_dir(dir)?.as_raw_fd())?;
    if st.st_uid != uid || st.st_mode & 0o022 != 0 {
        return Err(refuse(dir, "is not a folder closed to other users"));
    }
    Ok(())
}

/// The file's text. NotFound stays NotFound. Anything but a plain file of the
/// right owner, one name, at most `max` bytes, is refused.
pub fn read(path: &Path, max: u64, owner: Owner) -> io::Result<String> {
    let (dir, name) = split(path)?;
    let dirfd = open_dir(dir)?;
    let dst = fstat(dirfd.as_raw_fd())?;
    let mut file =
        openat(&dirfd, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0).map_err(|e| {
            match e.raw_os_error() {
                Some(libc::ELOOP) => refuse(path, "is a link"),
                _ => e,
            }
        })?;
    let st = fstat(file.as_raw_fd())?;
    let want = match owner {
        Owner::Folder => dst.st_uid,
        Owner::Uid(u) => u,
        Owner::ClosedUid(u) => {
            if dst.st_uid != u || dst.st_mode & 0o022 != 0 {
                return Err(refuse(path, "its folder is not closed to other users"));
            }
            u
        }
    };
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_nlink != 1 {
        return Err(refuse(path, "is not a plain file"));
    }
    if st.st_uid != want || st.st_mode & 0o022 != 0 {
        return Err(refuse(path, "does not belong to the expected user"));
    }
    let mut text = String::new();
    (&mut file)
        .take(max + 1)
        .read_to_string(&mut text)
        .map_err(|e| refuse(path, &format!("cannot be read: {e}")))?;
    if text.len() as u64 > max {
        return Err(refuse(path, "is too large"));
    }
    Ok(text)
}

/// Replaces the file in one step, if its content differs. True when it changed.
/// The new content goes to `<name>.new`, created fresh and never through a link.
pub fn write(path: &Path, content: &str) -> io::Result<bool> {
    let (dir, name) = split(path)?;
    let dirfd = open_dir(dir)?;
    // shortcut: compares only plain files of this user; any other is replaced
    let me = unsafe { libc::geteuid() };
    if let Ok(mut old) = openat(&dirfd, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        let st = fstat(old.as_raw_fd())?;
        if st.st_mode & libc::S_IFMT == libc::S_IFREG
            && st.st_uid == me
            && st.st_size as usize == content.len()
        {
            let mut text = String::new();
            if old.read_to_string(&mut text).is_ok() && text == content {
                return Ok(false);
            }
        }
    }
    let temp = cstr(
        path.with_extension("new")
            .file_name()
            .ok_or_else(|| refuse(path, "no name"))?,
    )?;
    // SAFETY: valid descriptor and string. A planted link is removed, not followed.
    let r = unsafe { libc::unlinkat(dirfd.as_raw_fd(), temp.as_ptr(), 0) };
    if r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::NotFound {
        return Err(io::Error::last_os_error());
    }
    let mut file = openat(
        &dirfd,
        &temp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o644,
    )?;
    let done = file
        .write_all(content.as_bytes())
        .and_then(|_| file.sync_all())
        .and_then(|_| {
            // SAFETY: valid descriptor and strings.
            cvt(unsafe {
                libc::renameat(
                    dirfd.as_raw_fd(),
                    temp.as_ptr(),
                    dirfd.as_raw_fd(),
                    name.as_ptr(),
                )
            })
            .map(|_| ())
        });
    if let Err(e) = done {
        // SAFETY: as above; the first error is the one reported.
        unsafe { libc::unlinkat(dirfd.as_raw_fd(), temp.as_ptr(), 0) };
        return Err(e);
    }
    Ok(true)
}

/// Removes the file itself (a link is removed, not followed).
pub fn remove(path: &Path) -> io::Result<()> {
    let (dir, name) = split(path)?;
    let dirfd = open_dir(dir)?;
    // SAFETY: valid descriptor and string.
    cvt(unsafe { libc::unlinkat(dirfd.as_raw_fd(), name.as_ptr(), 0) }).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("paddock-safefs-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn me() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn refused(r: io::Result<String>, why: &str) {
        let e = r.expect_err("must be refused");
        assert!(e.to_string().contains(why), "{e}");
    }

    #[test]
    fn a_file_with_two_links_is_refused() {
        // L10: a hard link may point at a file the module did not make
        let d = dir("nlink");
        std::fs::write(d.join("a"), "x").unwrap();
        assert_eq!(read(&d.join("a"), 10, Owner::Folder).unwrap(), "x");
        std::fs::hard_link(d.join("a"), d.join("b")).unwrap();
        refused(read(&d.join("a"), 10, Owner::Folder), "not a plain file");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_file_over_the_limit_is_refused() {
        let d = dir("size");
        std::fs::write(d.join("a"), "12345").unwrap();
        assert!(read(&d.join("a"), 5, Owner::Folder).is_ok());
        refused(read(&d.join("a"), 4, Owner::Folder), "too large");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_file_of_the_wrong_owner_or_mode_is_refused() {
        let d = dir("owner");
        std::fs::write(d.join("a"), "x").unwrap();
        refused(
            read(&d.join("a"), 10, Owner::Uid(me() + 1)),
            "expected user",
        );
        for mode in [0o664, 0o646] {
            std::fs::set_permissions(d.join("a"), std::fs::Permissions::from_mode(mode)).unwrap();
            refused(read(&d.join("a"), 10, Owner::Folder), "expected user");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_fifo_is_refused_without_waiting() {
        let d = dir("fifo");
        let c = cstr(d.join("f").as_os_str()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        refused(read(&d.join("f"), 10, Owner::Folder), "not a plain file");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_closed_folder_is_required_for_a_closed_owner() {
        let d = dir("closed");
        std::fs::write(d.join("a"), "x").unwrap();
        assert!(read(&d.join("a"), 10, Owner::ClosedUid(me())).is_ok());
        assert!(require_closed_folder(&d.join("a"), me()).is_ok());
        refused(
            read(&d.join("a"), 10, Owner::ClosedUid(me() + 1)),
            "not closed",
        );
        assert!(require_closed_folder(&d.join("a"), me() + 1).is_err());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        refused(read(&d.join("a"), 10, Owner::ClosedUid(me())), "not closed");
        assert!(require_closed_folder(&d.join("a"), me()).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
