//! Box storage on disk. The project is read with the rights of a user (never
//! the core's own, except for root's own projects) and copied into the box,
//! where the box user owns it. The user's folder is never changed.
//!
//! Nothing below the checked project is ever reached by a path (red-team
//! RT2-2): the copy (`glassboxd copy`, [`crate::copy`]), the look for key
//! folders and prebuilt programs ([`inspect_copy`]) and the rewrite of virtual
//! environment programs all walk from descriptors, one name at a time, and
//! never follow a link.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use paddock_api::util::printable;
use paddock_isolation_ns::sys::{context, cstring, cvt};

use crate::copy::{self, kind, list, open_at, open_dir_at, stat_at, SOURCE_FD, TARGET_FD};
use crate::policy::Caller;

/// Larger files in a virtual environment's `bin` are not programs pip
/// wrote; they are left alone (code review 6).
const MAX_SCRIPT: u64 = 1024 * 1024;

/// The folder at `name` in `dir`, or `None` when there is none (or a link or
/// something else has that name).
fn dir_or_none(dir: i32, name: &str) -> io::Result<Option<OwnedFd>> {
    let c = cstring(name)?;
    match open_dir_at(dir, &c) {
        Ok(fd) => Ok(Some(fd)),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Opens a folder of the box's storage without following a link in its
/// last name.
fn open_folder(path: &Path) -> io::Result<OwnedFd> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    Ok(OwnedFd::from(file))
}

/// pip writes `#!<project>/.venv/bin/python` into the programs of a virtual
/// environment. The box has the project at `/app`, so the copy's programs are
/// pointed there (USE-1). Only plain files that already belong to the box are
/// changed; links are never followed, and the folders are walked from
/// descriptors (RT2-2). `is_project` says whether a folder named in a
/// program is the project.
fn relocate_venv_scripts(
    app: &Path,
    uid: u32,
    is_project: &mut dyn FnMut(&Path) -> io::Result<bool>,
) -> io::Result<()> {
    let root = open_folder(app)?;
    for venv in [".venv", "venv"] {
        let Some(env) = dir_or_none(root.as_raw_fd(), venv)? else {
            continue;
        };
        let Some(bin) = dir_or_none(env.as_raw_fd(), "bin")? else {
            continue;
        };
        for name in list(bin.as_raw_fd())? {
            let c = cstring(name.as_bytes())?;
            if kind(&stat_at(bin.as_raw_fd(), &c)?) != libc::S_IFREG {
                continue;
            }
            let mut file = File::from(open_at(
                bin.as_raw_fd(),
                &c,
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_NOCTTY,
            )?);
            let meta = file.metadata()?;
            if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 {
                continue;
            }
            if meta.len() > MAX_SCRIPT {
                continue;
            }
            let mut start = [0u8; 2];
            if meta.len() < 2 {
                continue;
            }
            file.read_exact(&mut start)?;
            if &start != b"#!" {
                continue;
            }
            let mut data = start.to_vec();
            // Bounded even if the file grows meanwhile.
            (&mut file).take(MAX_SCRIPT).read_to_end(&mut data)?;
            if data.len() as u64 > MAX_SCRIPT {
                continue; // it grew: left alone rather than cut short
            }
            if let Some(changed) = relocated(&data, venv, is_project)? {
                file.rewind()?;
                file.write_all(&changed)?;
                file.set_len(changed.len() as u64)?;
            }
        }
    }
    Ok(())
}

/// The script with its interpreter moved from the project's folder to `/app`,
/// or `None` when it does not use the project's virtual environment. Handles
/// both forms pip writes: a `#!` line, and for long paths or paths with spaces
/// a `/bin/sh` script that runs `exec` on the second line.
fn relocated(
    script: &[u8],
    venv: &str,
    is_project: &mut dyn FnMut(&Path) -> io::Result<bool>,
) -> io::Result<Option<Vec<u8>>> {
    let Some((theirs, from, end, name)) = interpreter_of(script, venv) else {
        return Ok(None);
    };
    if !is_project(&theirs)? {
        return Ok(None);
    }
    let mut changed = script[..from].to_vec();
    changed.extend_from_slice(format!("/app/{venv}/bin/{name}").as_bytes());
    changed.extend_from_slice(&script[end..]);
    Ok(Some(changed))
}

/// The project folder a venv program's interpreter names, where that name
/// starts and ends in the script, and the interpreter's own name.
fn interpreter_of(script: &[u8], venv: &str) -> Option<(PathBuf, usize, usize, String)> {
    let first = script.iter().position(|b| *b == b'\n')?;
    let long = b"'''exec' ";
    let (from, end) = if script[..first].trim_ascii() == b"#!/bin/sh" {
        let line = first + 1;
        if !script[line..].starts_with(long) {
            return None;
        }
        let mut from = line + long.len();
        let quoted = script.get(from) == Some(&b'"');
        from += usize::from(quoted);
        let stop = if quoted { b'"' } else { b' ' };
        let length = script[from..]
            .iter()
            .position(|b| *b == stop || *b == b'\n')?;
        (from, from + length)
    } else {
        let from = 2 + script[2..first].iter().position(|b| *b != b' ')?;
        let length = script[from..first]
            .iter()
            .position(|b| b.is_ascii_whitespace())
            .unwrap_or(first - from);
        (from, from + length)
    };
    let interpreter = Path::new(OsStr::from_bytes(&script[from..end]));
    let name = interpreter.file_name()?.to_str()?;
    if !name.starts_with("python") {
        return None;
    }
    let theirs = project_of(interpreter.parent()?, venv)?;
    Some((theirs.to_path_buf(), from, end, name.to_string()))
}

/// `<x>` of a folder `<x>/<venv>/bin`.
fn project_of<'a>(bin: &'a Path, venv: &str) -> Option<&'a Path> {
    let folder = bin.parent()?;
    (bin.file_name()? == "bin" && folder.file_name()? == venv)
        .then(|| folder.parent())
        .flatten()
}

/// A project folder or file, held open from the moment it was checked, so
/// that what is copied is exactly what the source policy saw (SEC-1). A
/// folder above it that is swapped for a link later changes nothing.
#[derive(Debug)]
pub struct Source {
    /// The real path, as checked.
    pub path: PathBuf,
    fd: OwnedFd,
    pub is_dir: bool,
    pub owner: u32,
    /// Names the file has (for a single file).
    links: u64,
    /// Owner and mode of the folder that holds it.
    parent_owner: u32,
    parent_mode: u32,
}

impl Source {
    /// Device and inode of what is pinned: a folder replaced at the same
    /// path is another folder (phase 2 design §4.7, T47).
    pub fn identity(&self) -> io::Result<(u64, u64)> {
        let st = copy::fstat(self.fd.as_raw_fd())?;
        Ok((st.st_dev as u64, st.st_ino as u64))
    }

    /// Birth time in nanoseconds where the file system keeps one (audit
    /// item 1: a folder recreated at the same path is another folder), and
    /// the permission bits.
    pub fn birth_and_mode(&self) -> io::Result<(Option<i64>, u32)> {
        // SAFETY: an all-zero statx is a valid value to be filled in.
        let mut stx: libc::statx = unsafe { std::mem::zeroed() };
        // SAFETY: an empty path with AT_EMPTY_PATH names the open
        // descriptor itself; the buffer is a valid statx.
        let rc = unsafe {
            libc::statx(
                self.fd.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                libc::STATX_BTIME | libc::STATX_MODE,
                &mut stx,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let btime = (stx.stx_mask & libc::STATX_BTIME != 0)
            .then(|| stx.stx_btime.tv_sec * 1_000_000_000 + i64::from(stx.stx_btime.tv_nsec));
        Ok((btime, u32::from(stx.stx_mode) & 0o7777))
    }
}

/// Opens `resolved` one name at a time from `/`, refusing a link in any
/// component: a path that has changed since it was resolved is refused
/// rather than followed. The descriptor only pins the folder; reading it
/// still happens with a user's rights.
pub fn pin(resolved: &Path) -> io::Result<Source> {
    let changed = |what: String| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} changed while it was being checked: {what}",
                printable(&resolved.display().to_string())
            ),
        )
    };
    let mut fd = context(
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open("/"),
        || "open /".into(),
    )
    .map(OwnedFd::from)?;
    let names: Vec<_> = resolved.components().collect();
    let mut meta = copy::fstat(fd.as_raw_fd())?;
    let mut parent = meta;
    for (i, part) in names.iter().enumerate() {
        let name = match part {
            std::path::Component::RootDir if i == 0 => continue,
            std::path::Component::Normal(name) => *name,
            _ => return Err(changed("it is not a plain path".into())),
        };
        let c = cstring(name.as_bytes())?;
        // SAFETY: valid string; the result is a new descriptor.
        let next = cvt(unsafe {
            libc::openat(
                fd.as_raw_fd(),
                c.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })
        .map_err(|e| changed(format!("{}: {e}", printable(&name.to_string_lossy()))))?;
        // SAFETY: a new descriptor.
        fd = unsafe { OwnedFd::from_raw_fd(next) };
        parent = meta;
        meta = copy::fstat(fd.as_raw_fd())?;
        let kind = meta.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            return Err(changed(format!(
                "{} is now a link",
                printable(&name.to_string_lossy())
            )));
        }
        if i + 1 < names.len() && kind != libc::S_IFDIR {
            return Err(changed(format!(
                "{} is not a folder",
                printable(&name.to_string_lossy())
            )));
        }
    }
    let kind = meta.st_mode & libc::S_IFMT;
    if kind != libc::S_IFDIR && kind != libc::S_IFREG {
        return Err(changed("it is neither a folder nor a file".into()));
    }
    Ok(Source {
        path: resolved.to_path_buf(),
        fd,
        is_dir: kind == libc::S_IFDIR,
        owner: meta.st_uid,
        links: meta.st_nlink as u64,
        parent_owner: parent.st_uid,
        parent_mode: parent.st_mode,
    })
}

/// The user whose file rights a command runs with.
#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

impl Identity {
    pub fn of(caller: &Caller) -> Identity {
        Identity {
            uid: caller.uid,
            gid: caller.gid,
            groups: caller.groups.clone(),
        }
    }
}

/// The group of users without one of their own.
const NOGROUP: u32 = 65534;

/// A user's identity from the system's user and group lists: their own
/// group and the groups that list them. A user missing from the lists gets
/// no group rights at all.
pub fn user_identity(uid: u32, passwd: &str, group: &str) -> Identity {
    let entry = passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let found: u32 = fields.nth(1)?.parse().ok()?;
        let gid: u32 = fields.next()?.parse().ok()?;
        (found == uid && !name.is_empty()).then(|| (name.to_string(), gid))
    });
    let Some((name, gid)) = entry else {
        return Identity {
            uid,
            gid: NOGROUP,
            groups: Vec::new(),
        };
    };
    let mut groups = vec![gid];
    for line in group.lines() {
        let mut fields = line.split(':');
        let (Some(_), Some(_), Some(id), Some(members)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Ok(id) = id.parse::<u32>() else {
            continue;
        };
        if members.split(',').any(|m| m == name) && !groups.contains(&id) {
            groups.push(id);
        }
    }
    Identity { uid, gid, groups }
}

/// Whose rights read the project (RT2-2). A user reads their own; root reads
/// its own projects with root's rights; root running another user's folder
/// (allowed for now, OQ-2) reads it with that user's rights, so the copy can
/// never hold more than its owner could read.
pub fn reader_for(caller: &Caller, source: &Source) -> io::Result<Identity> {
    if caller.uid != 0 || source.owner == 0 {
        return Ok(Identity::of(caller));
    }
    let passwd = context(fs::read_to_string("/etc/passwd"), || {
        "read the list of users".into()
    })?;
    let group = context(fs::read_to_string("/etc/group"), || {
        "read the list of groups".into()
    })?;
    Ok(user_identity(source.owner, &passwd, &group))
}

/// Whether the kernel keeps users from giving other users' files a second
/// name (`fs.protected_hardlinks`). Only read (SEC-5); unreadable counts as
/// off.
fn hardlinks_protected() -> bool {
    fs::read_to_string("/proc/sys/fs/protected_hardlinks").is_ok_and(|s| s.trim() == "1")
}

/// Runs a command, for at most `limit`, as `identity` when one is given.
/// `target` becomes descriptor 3 and `source` descriptor 4 of the command.
fn run_as(
    identity: Option<&Identity>,
    command: &mut Command,
    target: Option<&File>,
    source: Option<&OwnedFd>,
    limit: Duration,
) -> io::Result<Output> {
    let identity = identity.cloned();
    let target = target.map(|f| f.as_raw_fd());
    let source = source.map(|f| f.as_raw_fd());
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin");
    // SAFETY: between fork and exec only async-signal-safe system calls are
    // made, on values prepared beforehand.
    unsafe {
        command.pre_exec(move || {
            paddock_isolation_ns::sys::reset_signals()?;
            // Moved out of the way first, so that placing one cannot
            // overwrite the other.
            let high = |fd: Option<i32>| -> io::Result<Option<i32>> {
                fd.map(|fd| cvt(libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10)))
                    .transpose()
            };
            let (target, source) = (high(target)?, high(source)?);
            if let Some(fd) = target {
                cvt(libc::dup2(fd, TARGET_FD))?;
            }
            if let Some(fd) = source {
                cvt(libc::dup2(fd, SOURCE_FD))?;
            }
            // Only the privileged core can and needs to change identity.
            if let Some(id) = &identity {
                if libc::geteuid() == 0 {
                    cvt(libc::setgroups(id.groups.len(), id.groups.as_ptr()))?;
                    cvt(libc::setresgid(id.gid, id.gid, id.gid))?;
                    cvt(libc::setresuid(id.uid, id.uid, id.uid))?;
                }
            }
            Ok(())
        });
    }
    let described = format!("{command:?}");
    context(output_within(command, limit), || format!("run {described}"))
}

/// Time a project path may take to resolve.
const RESOLVE_TIME: Duration = Duration::from_secs(30);
/// Time a project copy may take.
const COPY_TIME: Duration = Duration::from_secs(30 * 60);

/// Like `Command::output`, but a command still running after `limit` is
/// killed: one that runs as the caller can be stopped by the caller, which
/// must not hold up the core for ever (code review 4).
pub(crate) fn output_within(command: &mut Command, limit: Duration) -> io::Result<Output> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Each reader says when its pipe has closed, which a command does when
    // it ends; waiting for that costs nothing, where polling cost up to a
    // whole step per command (coordinator CR-D).
    let (closed, wait_closed) = std::sync::mpsc::channel::<()>();
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        let closed = closed.clone();
        std::thread::Builder::new()
            .name("output".into())
            .spawn(move || -> io::Result<Vec<u8>> {
                let mut data = Vec::new();
                let read = match pipe {
                    Some(mut pipe) => pipe.read_to_end(&mut data).map(drop),
                    None => Ok(()),
                };
                // The receiver may have given up already (a time-out).
                if closed.send(()).is_err() {
                    return Err(io::Error::other("nobody waits for the output any more"));
                }
                read.map(|()| data)
            })
    };
    let out = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    )?;
    let err = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    )?;
    drop(closed);
    let deadline = Instant::now() + limit;
    let timed_out = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("it took longer than {} seconds", limit.as_secs()),
        )
    };
    let mut open = 2;
    while open > 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        match wait_closed.recv_timeout(left) {
            Ok(()) => open -= 1,
            Err(_) => {
                child.kill()?;
                child.wait()?;
                return Err(timed_out());
            }
        }
    }
    // Its output is closed, so it has ended or is about to; one that keeps
    // running without output is still held to the limit.
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(timed_out());
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let joined = |handle: std::thread::JoinHandle<io::Result<Vec<u8>>>| {
        handle
            .join()
            .map_err(|_| io::Error::other("reading the output failed"))?
    };
    Ok(Output {
        status,
        stdout: joined(out)?,
        stderr: joined(err)?,
    })
}

fn failure(what: &str, output: &Output) -> io::Error {
    let text = String::from_utf8_lossy(&output.stderr);
    let first: Vec<&str> = text.lines().take(3).collect();
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{what}: {}", printable(&first.join("; "))),
    )
}

/// The real location of `path`, found with the caller's permissions.
pub fn resolve_as(caller: &Caller, path: &str) -> io::Result<PathBuf> {
    resolve_with(&Identity::of(caller), OsStr::new(path))
}

/// The real location of `path`, found with `identity`'s permissions.
fn resolve_with(identity: &Identity, path: &OsStr) -> io::Result<PathBuf> {
    let output = run_as(
        Some(identity),
        Command::new("realpath").args([OsStr::new("-e"), OsStr::new("-z"), OsStr::new("--"), path]),
        None,
        None,
        RESOLVE_TIME,
    )?;
    if !output.status.success() {
        return Err(failure("you cannot open that path", &output));
    }
    let bytes = output.stdout.strip_suffix(&[0]).unwrap_or(&output.stdout);
    let text = std::str::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the path is not valid text"))?;
    Ok(PathBuf::from(text))
}

/// Time a removal may take.
const REMOVE_TIME: Duration = Duration::from_secs(10 * 60);

/// Removes a folder and everything in it. A box decides how deep its own
/// folders go; `rm` (ARCH-1) does not hold a descriptor per level, as the
/// standard library's removal does, which ran out of them (code review 11).
/// Links are removed, never followed, and other file systems mounted inside
/// are left alone.
pub fn remove_tree(path: &Path) -> io::Result<()> {
    let removed = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => Err(e),
        // Nothing to spawn a program for (CR-D): a file, a link, or an
        // empty folder goes at once.
        Ok(meta) if !meta.is_dir() => fs::remove_file(path),
        Ok(_) => fs::remove_dir(path),
    };
    match removed {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOTEMPTY) => {}
        Err(e) => return context(Err(e), || format!("remove {}", path.display())),
    }
    let mut rm = Command::new("rm");
    rm.args(["-rf", "--one-file-system", "--"]).arg(path);
    let output = context(output_within(&mut rm, REMOVE_TIME), || {
        format!("remove {}", path.display())
    })?;
    if !output.status.success() {
        return Err(failure(
            &format!("{} could not be removed", path.display()),
            &output,
        ));
    }
    Ok(())
}

/// What the core found in a project copy.
#[derive(Debug, Default, PartialEq)]
pub struct Inspection {
    /// A folder with one of the key folder names, relative to the copy.
    pub secret_folder: Option<PathBuf>,
    /// The first program or library of machine code in the copy, relative
    /// to it (DESIGN §6.1 "binary not built here", RT2-3).
    pub prebuilt: Option<PathBuf>,
}

/// The ELF magic: the only part of an ELF header every loader of ELF files
/// checks.
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";

/// Whether a file's first bytes are those of machine code: any ELF file,
/// decided on the magic alone (DESIGN §6.1, TRN-2, RT3-2).
///
/// No other header field may change the decision, because the loaders that
/// run ELF files do not agree on which fields they read: Linux's
/// `load_elf_binary` ignores the class and byte order bytes (EI_CLASS,
/// EI_DATA, RT3-2) and reads the type in the machine's own order, while an
/// emulator registered with binfmt_misc matches its own bytes. Counting
/// object files and core dumps as well only ever raises a tier (fail
/// closed); a file without the magic is never run as ELF by the kernel.
pub fn machine_code(head: &[u8]) -> bool {
    head.starts_with(ELF_MAGIC)
}

/// The first bytes of the plain file `name` in `dir`, opened without
/// following a link.
fn head_of(dir: i32, name: &std::ffi::CStr, size: i64) -> io::Result<Vec<u8>> {
    let mut head = vec![0u8; ELF_MAGIC.len().min(size.max(0) as usize)];
    let mut file = File::from(open_at(
        dir,
        name,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY,
    )?);
    file.read_exact(&mut head)?;
    Ok(head)
}

/// Looks through a project copy for folders named `secret_names` and for
/// programs of machine code, walking from descriptors and never following a
/// link (RT2-2). The copy is in the core's own storage, which only root and
/// the box user (whose box is not running) can change, and it is no deeper
/// than the copy allows. Whether the project brings machine code is decided
/// from its contents, not from how its start command is spelled: a start
/// script, `sh -c` or a Procfile can name a program in any way (RT2-3).
pub fn inspect_copy(app: &Path, secret_names: &[&str]) -> io::Result<Inspection> {
    let root = open_folder(app)?;
    let names = list(root.as_raw_fd())?.into_iter();
    let mut stack = vec![(root, names, PathBuf::new())];
    let mut found = Inspection::default();
    while let Some((dir, names, path)) = stack.last_mut() {
        let Some(name) = names.next() else {
            stack.pop();
            continue;
        };
        let (dir, path) = (dir.as_raw_fd(), path.join(&name));
        let c = cstring(name.as_bytes())?;
        let st = stat_at(dir, &c)?;
        if kind(&st) == libc::S_IFREG {
            if found.prebuilt.is_none()
                && st.st_size >= ELF_MAGIC.len() as i64
                && machine_code(&head_of(dir, &c, st.st_size)?)
            {
                found.prebuilt = Some(path);
            }
            continue;
        }
        if kind(&st) != libc::S_IFDIR {
            continue;
        }
        if secret_names.iter().any(|s| OsStr::new(s) == name) {
            found.secret_folder = Some(path);
            return Ok(found);
        }
        if stack.len() > copy::MAX_DEPTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the copy is deeper than any copy can be",
            ));
        }
        let child = open_dir_at(dir, &c)?;
        let names = list(child.as_raw_fd())?.into_iter();
        stack.push((child, names, path));
    }
    Ok(found)
}

fn directory(path: &Path, mode: u32, uid: u32, gid: u32) -> io::Result<()> {
    match fs::DirBuilder::new().mode(mode).create(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return context(Err(e), || format!("create {}", path.display()))
        }
        _ => {}
    }
    context(
        chown(path, Some(uid), Some(gid))
            .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode))),
        || format!("prepare {}", path.display()),
    )
}

/// What a copy left out.
#[derive(Debug, Default)]
pub struct Copied {
    /// Special files (sockets, device files) not copied, named.
    pub skipped: Vec<String>,
    /// And how many more.
    pub more: u64,
}

/// Different folder names in venv programs looked up per copy.
const MAX_LOOKUPS: usize = 16;

/// The folders of one box under the data directory.
#[derive(Debug, Clone)]
pub struct BoxDirs {
    pub base: PathBuf,
    pub stage: PathBuf,
    pub app: PathBuf,
    pub crash: PathBuf,
    pub cache: PathBuf,
}

impl BoxDirs {
    pub fn new(boxes: &Path, id: &str) -> BoxDirs {
        let base = boxes.join(id);
        BoxDirs {
            stage: base.join("root"),
            app: base.join("app"),
            crash: base.join("crash"),
            cache: base.join("cache"),
            base,
        }
    }

    /// Creates the folders; only the box user and root get in.
    pub fn prepare(&self, uid: u32, gid: u32) -> io::Result<()> {
        directory(&self.base, 0o710, 0, gid)?;
        directory(&self.stage, 0o700, uid, gid)?;
        // Reports describe one run.
        remove_tree(&self.crash)?;
        directory(&self.crash, 0o700, uid, gid)?;
        directory(&self.cache, 0o700, uid, gid)
    }

    /// Where a new copy is made, until [`BoxDirs::commit_copy`].
    pub fn fresh(&self) -> PathBuf {
        self.base.join("app.new")
    }

    /// Makes a fresh copy of the checked project in [`BoxDirs::fresh`]. The
    /// earlier copy and the build cache are removed first: a box started
    /// again after an interruption then has no copy at all rather than an
    /// unchecked or outdated one, and nothing an earlier box (perhaps of
    /// another owner) left in the cache reaches the new one.
    ///
    /// The copy is made by `program copy` ([`crate::copy`]) with the rights of
    /// [`reader_for`], walking from the checked descriptor (RT2-2).
    pub fn copy_project(
        &self,
        program: &Path,
        caller: &Caller,
        source: &Source,
        uid: u32,
        gid: u32,
    ) -> io::Result<Copied> {
        remove_tree(&self.app)?;
        remove_tree(&self.cache)?;
        directory(&self.cache, 0o700, uid, gid)?;
        let fresh = self.fresh();
        remove_tree(&fresh)?;
        let reader = reader_for(caller, source)?;
        // Only a reader with root's rights can read a second name of a file
        // it should not (a user reads only what they may anyway).
        let check_links = reader.uid == 0 && !hardlinks_protected();
        if check_links && !source.is_dir {
            copy::refuse_shared_link(
                &source.path,
                source.links,
                source.parent_owner,
                source.parent_mode,
            )?;
        }
        directory(&fresh, 0o700, reader.uid, reader.gid)?;
        let target = context(File::open(&fresh), || format!("open {}", fresh.display()))?;
        let groups = if reader.groups.is_empty() {
            "-".to_string()
        } else {
            let list: Vec<String> = reader.groups.iter().map(u32::to_string).collect();
            list.join(",")
        };
        let mut command = Command::new(program);
        command
            .arg("copy")
            .arg(reader.uid.to_string())
            .arg(reader.gid.to_string())
            .arg(groups)
            .arg(if check_links {
                "check-links"
            } else {
                "trust-links"
            });
        if source.is_dir {
            command.arg("dir");
        } else {
            let name = source
                .path
                .file_name()
                .and_then(OsStr::to_str)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the program's name is not plain text",
                    )
                })?;
            command.args(["file", name]);
        }
        // The copy changes its own rights; it must not be started as the
        // reader, who could then reach into it.
        let output = run_as(
            None,
            &mut command,
            Some(&target),
            Some(&source.fd),
            COPY_TIME,
        )?;
        if !output.status.success() {
            let error = failure("not all project files could be read", &output);
            remove_tree(&fresh)?;
            return Err(error);
        }
        let mut copied = Copied::default();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Some(path) = line.strip_prefix("skipped ") {
                copied.skipped.push(path.to_string());
            } else if let Some(n) = line.strip_prefix("skipped-more ") {
                copied.more = n.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "the copy answered wrongly")
                })?;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the copy answered wrongly",
                ));
            }
        }
        // The box user takes ownership; links are changed, never followed.
        let mut chown = Command::new("chown");
        chown.args(["-R", "-h", "-P"]);
        // Only what the reader made changes hands.
        if reader.uid != 0 {
            chown.arg(format!("--from={}", reader.uid));
        }
        chown.arg("--").arg(format!("{uid}:{gid}")).arg(&fresh);
        let output = context(chown.output(), || "run chown".into())?;
        if !output.status.success() {
            return Err(failure("the copy could not be handed to the box", &output));
        }
        context(
            fs::set_permissions(&fresh, fs::Permissions::from_mode(0o700)),
            || format!("protect {}", fresh.display()),
        )?;
        if source.is_dir {
            // A folder named in a program is the project when it is the
            // checked path, or resolves to it with the reader's rights (a
            // bounded number of different names are looked up).
            let mut known: Vec<(PathBuf, bool)> = Vec::new();
            let mut is_project = |theirs: &Path| -> io::Result<bool> {
                if theirs == source.path {
                    return Ok(true);
                }
                if let Some((_, same)) = known.iter().find(|(p, _)| p == theirs) {
                    return Ok(*same);
                }
                if known.len() >= MAX_LOOKUPS {
                    return Ok(false);
                }
                let same = match resolve_with(&reader, theirs.as_os_str()) {
                    Ok(real) => real == source.path,
                    // It does not exist for the reader: not the project.
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => false,
                    Err(e) => return Err(e),
                };
                known.push((theirs.to_path_buf(), same));
                Ok(same)
            };
            context(relocate_venv_scripts(&fresh, uid, &mut is_project), || {
                "prepare the virtual environment's programs".into()
            })?;
        }
        Ok(copied)
    }

    /// Copies the folder `name` a finished build box made in its copy
    /// (`from`, written by the build box's user `builder`) into this box's
    /// fresh copy, replacing anything of that name (C1, §4.6). Copied as the
    /// project is (`glassboxd copy` with the builder's file rights, walking
    /// from descriptors, links kept as links, no set-user-id bits or special
    /// files), then handed to the box user. False when the build made none.
    pub fn add_output(
        &self,
        program: &Path,
        from: &Path,
        name: &str,
        builder: (u32, u32),
        uid: u32,
        gid: u32,
    ) -> io::Result<bool> {
        let source = match pin(&from.join(name)) {
            Ok(source) => source,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        if !source.is_dir {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("what the build made as {name} is not a folder"),
            ));
        }
        let target = self.fresh().join(name);
        remove_tree(&target)?;
        directory(&target, 0o755, builder.0, builder.1)?;
        let target_file = context(File::open(&target), || format!("open {}", target.display()))?;
        let mut command = Command::new(program);
        command.args([
            "copy",
            &builder.0.to_string(),
            &builder.1.to_string(),
            "-",
            "trust-links",
            "dir",
        ]);
        let output = run_as(
            None,
            &mut command,
            Some(&target_file),
            Some(&source.fd),
            COPY_TIME,
        )?;
        if !output.status.success() {
            let error = failure("what the build made could not be copied", &output);
            remove_tree(&target)?;
            return Err(error);
        }
        let mut chown = Command::new("chown");
        chown
            .args(["-R", "-h", "-P"])
            .arg(format!("--from={}", builder.0))
            .arg("--")
            .arg(format!("{uid}:{gid}"))
            .arg(&target);
        let output = context(chown.output(), || "run chown".into())?;
        if !output.status.success() {
            return Err(failure(
                "what the build made could not be handed to the box",
                &output,
            ));
        }
        Ok(true)
    }

    /// Puts a checked copy in place; only then can a box start from it.
    pub fn commit_copy(&self) -> io::Result<()> {
        remove_tree(&self.app)?;
        context(fs::rename(self.fresh(), &self.app), || {
            format!("finish {}", self.app.display())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moved(script: &str) -> Option<String> {
        let mut is_project = |p: &Path| Ok(p == Path::new("/home/u/my app"));
        relocated(script.as_bytes(), ".venv", &mut is_project)
            .unwrap()
            .map(|s| String::from_utf8(s).unwrap())
    }

    #[test]
    fn a_huge_venv_program_is_never_read_whole() {
        // Code review 6: a sparse 100 GB `.venv/bin/x` starting with `#!`
        // was read into the core's memory. Shown here with a file just over
        // the limit, which is left alone rather than read and rewritten.
        let dir = std::env::temp_dir().join(format!(
            "glassbox-venv-{}",
            paddock_api::util::random_id(6).unwrap()
        ));
        let bin = dir.join(".venv/bin");
        fs::create_dir_all(&bin).unwrap();
        let script = bin.join("huge");
        let head = format!("#!{}/.venv/bin/python3\n", dir.display());
        fs::write(&script, &head).unwrap();
        File::options()
            .write(true)
            .open(&script)
            .unwrap()
            .set_len(MAX_SCRIPT + 1)
            .unwrap();
        let small = bin.join("small");
        fs::write(&small, &head).unwrap();
        // SAFETY: plain call.
        let uid = unsafe { libc::geteuid() };
        let mut is_project = |p: &Path| Ok(p == dir);
        relocate_venv_scripts(&dir, uid, &mut is_project).unwrap();
        let mut start = vec![0u8; head.len()];
        File::open(&script).unwrap().read_exact(&mut start).unwrap();
        assert_eq!(start, head.as_bytes(), "the huge one is unchanged");
        assert_eq!(fs::metadata(&script).unwrap().len(), MAX_SCRIPT + 1);
        assert_eq!(
            fs::read_to_string(&small).unwrap(),
            "#!/app/.venv/bin/python3\n"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_command_that_does_not_end_is_stopped() {
        // Code review 4: a helper the caller can stop (SIGSTOP) must not hold
        // the core for ever.
        let began = Instant::now();
        let mut sleeper = Command::new("sleep");
        sleeper.arg("30");
        let error = output_within(&mut sleeper, Duration::from_millis(200)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(5));
        let mut echo = Command::new("sh");
        echo.args(["-c", "echo out; echo err >&2; exit 3"]);
        let output = output_within(&mut echo, Duration::from_secs(10)).unwrap();
        assert_eq!(output.stdout, b"out\n");
        assert_eq!(output.stderr, b"err\n");
        assert_eq!(output.status.code(), Some(3));
    }

    #[test]
    fn venv_programs_are_pointed_at_the_box_folder() {
        let mut is_project = |p: &Path| Ok(p == Path::new("/srv/p"));
        let plain = relocated(
            b"#!/srv/p/.venv/bin/python3.12 -E\nimport x\n",
            ".venv",
            &mut is_project,
        )
        .unwrap();
        assert_eq!(
            plain.unwrap(),
            b"#!/app/.venv/bin/python3.12 -E\nimport x\n"
        );
        let long = "#!/bin/sh\n'''exec' \"/home/u/my app/.venv/bin/python\" \"$0\" \"$@\"\n' '''\n";
        assert_eq!(
            moved(long).unwrap(),
            long.replace("/home/u/my app/", "/app/")
        );
    }

    #[test]
    fn other_scripts_are_left_alone() {
        for script in [
            "#!/usr/bin/python3\n",
            "#!/bin/sh\necho hello\n",
            "#!/other/.venv/bin/python\n",
            "#!/home/u/my app/.venv/bin/python\n",
            "#!\n",
        ] {
            assert_eq!(moved(script), None, "{script}");
        }
    }

    #[test]
    fn a_folders_owner_reads_with_their_own_groups() {
        let passwd = "root:x:0:0::/root:/bin/sh
alice:x:1000:1000::/home/alice:/bin/sh
";
        let group = "root:x:0:
alice:x:1000:
www-data:x:33:alice,bob
shadow:x:42:bob
";
        assert_eq!(
            user_identity(1000, passwd, group),
            Identity {
                uid: 1000,
                gid: 1000,
                groups: vec![1000, 33]
            }
        );
        // Unknown users get no group rights.
        assert_eq!(
            user_identity(4242, passwd, group),
            Identity {
                uid: 4242,
                gid: NOGROUP,
                groups: Vec::new()
            }
        );
    }

    #[test]
    fn the_look_at_a_copy_never_follows_a_link() {
        let dir = std::env::temp_dir().join(format!(
            "glassbox-inspect-{}",
            paddock_api::util::random_id(6).unwrap()
        ));
        let outside = dir.join("outside");
        let copy = dir.join("copy");
        fs::create_dir_all(outside.join(".ssh")).unwrap();
        fs::create_dir_all(copy.join("a/b")).unwrap();
        std::os::unix::fs::symlink(&outside, copy.join("a/b/link")).unwrap();
        std::os::unix::fs::symlink(outside.join(".ssh"), copy.join("a/.ssh")).unwrap();
        fs::write(copy.join(".aws"), "a file, not a folder").unwrap();
        let names = [".ssh", ".aws"];
        assert_eq!(inspect_copy(&copy, &names).unwrap(), Inspection::default());
        // A program outside, reached only through the link, is not seen.
        fs::copy("/bin/true", outside.join("tool")).unwrap();
        assert_eq!(inspect_copy(&copy, &names).unwrap().prebuilt, None);
        fs::copy("/bin/true", copy.join("a/b/tool")).unwrap();
        assert_eq!(
            inspect_copy(&copy, &names).unwrap().prebuilt,
            Some(PathBuf::from("a/b/tool"))
        );
        fs::create_dir_all(copy.join("a/b/c/.ssh")).unwrap();
        assert_eq!(
            inspect_copy(&copy, &names).unwrap().secret_folder,
            Some(PathBuf::from("a/b/c/.ssh"))
        );
        // The copy itself as a link is refused, not followed.
        std::os::unix::fs::symlink(&copy, dir.join("swapped")).unwrap();
        assert!(inspect_copy(&dir.join("swapped"), &names).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn machine_code_is_told_from_its_first_bytes() {
        let elf = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0".to_vec();
        assert!(machine_code(&elf));
        // RT3-2: no header field after the magic changes the decision, in
        // particular none the kernel does not read (class, byte order,
        // version, ABI) and none it reads differently (the type).
        for at in 4..elf.len() {
            for value in [0u8, 1, 2, 3, 0x7f, 0xff] {
                let mut head = elf.clone();
                head[at] = value;
                assert!(machine_code(&head), "byte {at} = {value}");
            }
        }
        assert!(machine_code(b"\x7fELF"));
        assert!(!machine_code(b"#!/bin/sh\nexec /app/tool\n"));
        assert!(!machine_code(b"\x7fEL"));
        assert!(!machine_code(
            b"\x7felf\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0"
        ));
        assert!(!machine_code(&[0u8; 18]));
    }

    #[test]
    fn a_copy_holding_an_elf_file_of_any_header_is_found() {
        // RT3-2: files with the ELF magic are found by inspect_copy whatever
        // the rest of their header says; a script is not.
        let dir = std::env::temp_dir().join(format!("glassbox-elf-{}", std::process::id()));
        let copy = dir.join("copy");
        fs::create_dir_all(copy.join("bin")).unwrap();
        fs::write(copy.join("run.sh"), b"#!/bin/sh\nexec ./bin/tool\n").unwrap();
        assert_eq!(inspect_copy(&copy, &[]).unwrap().prebuilt, None);
        let mut header = b"\x7fELF\x02\x00\x01\0\0\0\0\0\0\0\0\0\x00\x02".to_vec();
        header.resize(64, 0);
        fs::write(copy.join("bin/tool"), &header).unwrap();
        assert_eq!(
            inspect_copy(&copy, &[]).unwrap().prebuilt,
            Some(PathBuf::from("bin/tool"))
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
