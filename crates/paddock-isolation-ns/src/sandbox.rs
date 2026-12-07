//! Box side of the sandbox build. Runs in `paddock-init`, which is PID 1 of
//! the new namespaces and still holds every capability inside the box's user
//! namespace. Any error here aborts the start (SEC-8).

use std::fs;
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

use crate::sys::{self, bind, context, cstring, cvt, mount, remount};
use crate::{BoxConfig, SHARED_MEMORY_BYTES};

const NOSUID_NODEV: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;

fn dir(path: &Path) -> io::Result<()> {
    context(fs::create_dir_all(path), || {
        format!("create {}", path.display())
    })
}

fn file(path: &Path, content: &str, mode: u32) -> io::Result<()> {
    context(
        fs::write(path, content)
            .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode))),
        || format!("write {}", path.display()),
    )
}

fn tmpfs(target: &Path, mode: &str, size: u64, flags: libc::c_ulong) -> io::Result<()> {
    mount(
        None,
        target,
        Some("tmpfs"),
        flags,
        Some(&format!("mode={mode},size={size}")),
    )
}

fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    for entry in context(fs::read_dir(from), || format!("list {}", from.display()))? {
        let entry = entry?;
        let source = entry.path();
        let target = to.join(entry.file_name());
        let kind = entry.file_type()?;
        context(
            (|| {
                if kind.is_dir() {
                    fs::create_dir_all(&target)?;
                    copy_tree(&source, &target)
                } else if kind.is_symlink() {
                    symlink(fs::read_link(&source)?, &target)
                } else {
                    fs::copy(&source, &target).map(drop)
                }
            })(),
            || format!("copy {}", source.display()),
        )?;
    }
    Ok(())
}

/// The synthesized `/etc` (SEC-1): public items prepared with the box's system
/// files, plus files written for this box. Nothing else from the machine.
fn synthesize_etc(config: &BoxConfig, etc: &Path) -> io::Result<()> {
    let prepared = config.closure.join("etc");
    copy_tree(&prepared, etc)?;
    let host = &config.hostname;
    // A wired box names the project's resolver (N3); any other has none.
    let (resolv, extra_hosts) = match &config.network {
        Some(net) => (net.resolv_conf.clone(), net.hosts.clone()),
        None => (
            "# This box has no network yet.\n".to_string(),
            String::new(),
        ),
    };
    let files = [
        (
            "passwd",
            "root:x:0:0:root:/home/app:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
                .to_string(),
        ),
        ("group", "root:x:0:\nnogroup:x:65534:\n".to_string()),
        ("hostname", format!("{host}\n")),
        (
            "hosts",
            format!("127.0.0.1\tlocalhost {host}\n::1\tlocalhost ip6-localhost\n{extra_hosts}"),
        ),
        (
            "nsswitch.conf",
            "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\nservices: files\nprotocols: files\n"
                .to_string(),
        ),
        ("resolv.conf", resolv),
    ];
    for (name, content) in files {
        file(&etc.join(name), &content, 0o644)?;
    }
    Ok(())
}

fn build_dev(root: &Path, strict: bool) -> io::Result<()> {
    let dev = root.join("dev");
    tmpfs(&dev, "0755", 64 * 1024, libc::MS_NOSUID | libc::MS_NOEXEC)?;
    for node in ["null", "zero", "full", "random", "urandom", "tty"] {
        let target = dev.join(node);
        file(&target, "", 0o666)?;
        bind(&Path::new("/dev").join(node), &target, 0)?;
    }
    for (link, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        symlink(target, dev.join(link))?;
    }
    dir(&dev.join("shm"))?;
    tmpfs(&dev.join("shm"), "1777", SHARED_MEMORY_BYTES, NOSUID_NODEV)?;
    if !strict {
        dir(&dev.join("pts"))?;
        mount(
            None,
            &dev.join("pts"),
            Some("devpts"),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )?;
        symlink("pts/ptmx", dev.join("ptmx"))?;
    }
    remount(&dev, libc::MS_RDONLY)
}

fn build_proc(root: &Path) -> io::Result<()> {
    let proc = root.join("proc");
    let flags = NOSUID_NODEV | libc::MS_NOEXEC;
    mount(None, &proc, Some("proc"), flags, None)?;
    // Parts of /proc that describe or control the whole machine.
    for name in [
        "kcore",
        "keys",
        "timer_list",
        "sysrq-trigger",
        "sched_debug",
        "latency_stats",
    ] {
        let target = proc.join(name);
        if target.try_exists()? {
            bind(&root.join("dev/null"), &target, 0)?;
        }
    }
    bind(
        &proc.join("sys"),
        &proc.join("sys"),
        libc::MS_RDONLY | flags,
    )
}

/// Builds the box's root filesystem and switches to it. After this the old
/// root is no longer reachable.
pub fn setup_files(config: &BoxConfig) -> io::Result<()> {
    // Nothing done here may be visible outside the box.
    mount(
        None,
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    )?;
    let root = config.stage.as_path();
    tmpfs(root, "0755", 16 * 1024 * 1024, NOSUID_NODEV)?;
    for name in [
        "usr",
        "etc",
        "proc",
        "dev",
        "tmp",
        "app",
        "home/app",
        "run",
        "var/crash",
        "var/cache/app",
    ] {
        dir(&root.join(name))?;
    }

    // System files, read-only.
    bind(
        &config.closure.join("usr"),
        &root.join("usr"),
        libc::MS_RDONLY | NOSUID_NODEV,
    )?;
    for entry in context(fs::read_dir(&config.closure), || {
        format!("list {}", config.closure.display())
    })? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "usr" || name == "etc" {
            continue;
        }
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            symlink(fs::read_link(entry.path())?, root.join(&name))?;
        } else if kind.is_dir() {
            dir(&root.join(&name))?;
            bind(
                &entry.path(),
                &root.join(&name),
                libc::MS_RDONLY | NOSUID_NODEV,
            )?;
        }
    }

    synthesize_etc(config, &root.join("etc"))?;
    build_dev(root, config.strict)?;

    // Private temporary space.
    tmpfs(&root.join("tmp"), "1777", config.tmp_bytes, NOSUID_NODEV)?;
    tmpfs(
        &root.join("home/app"),
        "0700",
        config.tmp_bytes,
        NOSUID_NODEV,
    )?;
    symlink("/tmp", root.join("var/tmp"))?;

    // The project and the box's own storage.
    bind(&config.app, &root.join("app"), NOSUID_NODEV)?;
    bind(
        &config.crash,
        &root.join("var/crash"),
        NOSUID_NODEV | libc::MS_NOEXEC,
    )?;
    bind(&config.cache, &root.join("var/cache/app"), NOSUID_NODEV)?;

    // /proc must be mounted while the machine's /proc is still visible.
    build_proc(root)?;

    // Switch roots; "." for both arguments stacks the old root on the new one,
    // and detaching it removes it.
    let root_c = sys::cpath(root)?;
    let dot = cstring(".")?;
    // SAFETY: valid strings; plain system calls.
    unsafe {
        context(cvt(libc::chdir(root_c.as_ptr())), || {
            "enter the new root".into()
        })?;
        context(
            sys::cvt_long(libc::syscall(
                libc::SYS_pivot_root,
                dot.as_ptr(),
                dot.as_ptr(),
            )),
            || "switch to the new root".into(),
        )?;
        context(cvt(libc::umount2(dot.as_ptr(), libc::MNT_DETACH)), || {
            "detach the old root".into()
        })?;
        let slash = cstring("/")?;
        context(cvt(libc::chdir(slash.as_ptr())), || "enter /".into())?;
    }
    remount(Path::new("/"), libc::MS_RDONLY | NOSUID_NODEV)
}

/// Brings up the loopback device of the box's own network namespace. A network
/// module adds further devices from outside (phase 2).
pub fn setup_loopback() -> io::Result<()> {
    // SAFETY: `ifreq` is plain data; the ioctls read and write only into it.
    unsafe {
        let socket = cvt(libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
        ))?;
        let mut request: libc::ifreq = std::mem::zeroed();
        request.ifr_name[0] = b'l' as libc::c_char;
        request.ifr_name[1] = b'o' as libc::c_char;
        let result =
            cvt(libc::ioctl(socket, libc::SIOCGIFFLAGS as _, &mut request)).and_then(|_| {
                request.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
                cvt(libc::ioctl(socket, libc::SIOCSIFFLAGS as _, &request))
            });
        cvt(libc::close(socket))?;
        result.map(drop)
    }
}

/// Host name and a private view of control groups.
pub fn setup_names(hostname: &str) -> io::Result<()> {
    // SAFETY: pointer and length describe `hostname`.
    unsafe {
        context(
            cvt(libc::sethostname(hostname.as_ptr().cast(), hostname.len())),
            || "set the host name".into(),
        )?;
        context(cvt(libc::unshare(libc::CLONE_NEWCGROUP)), || {
            "separate the resource limit view".into()
        })?;
    }
    Ok(())
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Removes every capability and prevents regaining any (SEC-3).
pub fn drop_capabilities() -> io::Result<()> {
    // NOROOT, NO_SETUID_FIXUP and NO_CAP_AMBIENT_RAISE with their locks, and
    // KEEP_CAPS locked off: user 0 gets no special treatment on exec.
    const SECUREBITS: libc::c_ulong = 0xef;
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    // SAFETY: prctl and capset with arguments of the documented types.
    unsafe {
        context(
            cvt(libc::prctl(libc::PR_SET_SECUREBITS, SECUREBITS)),
            || "lock privilege rules".into(),
        )?;
        for cap in 0..64 as libc::c_ulong {
            if libc::prctl(libc::PR_CAPBSET_READ, cap) < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINVAL) && cap > 0 {
                    break; // past the last capability of this kernel
                }
                return Err(error);
            }
            context(cvt(libc::prctl(libc::PR_CAPBSET_DROP, cap)), || {
                format!("drop capability {cap}")
            })?;
        }
        context(
            cvt(libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )),
            || "clear ambient capabilities".into(),
        )?;
        let header = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [CapData::default(); 2];
        context(
            sys::cvt_long(libc::syscall(libc::SYS_capset, &header, data.as_ptr())),
            || "drop all capabilities".into(),
        )?;
    }
    Ok(())
}

pub fn set_no_new_privileges() -> io::Result<()> {
    let one: libc::c_ulong = 1;
    let zero: libc::c_ulong = 0;
    // SAFETY: plain prctl.
    cvt(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) }).map(drop)
}
