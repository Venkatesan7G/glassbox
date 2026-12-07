//! Landlock filesystem rules (SEC-3).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

use crate::sys::{context, cpath, cvt, cvt_long};
use crate::FsRules;

const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;

const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const MAKE_CHAR: u64 = 1 << 6;
const MAKE_BLOCK: u64 = 1 << 11;
/// All rights of ABI 1.
const ABI1: u64 = (1 << 13) - 1;
const REFER: u64 = 1 << 13; // ABI 2
const TRUNCATE: u64 = 1 << 14; // ABI 3

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// The Landlock version of this kernel, or `None` when the kernel has no
/// Landlock (not compiled in, or disabled at boot).
pub fn abi() -> io::Result<Option<i32>> {
    // SAFETY: with the version flag the pointer must be null and size zero.
    let ret = cvt_long(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    });
    match ret {
        Ok(v) => Ok(Some(v as i32)),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) => Ok(None),
        Err(e) => Err(e),
    }
}

fn handled(abi: i32) -> u64 {
    let mut rights = ABI1;
    if abi >= 2 {
        rights |= REFER;
    }
    if abi >= 3 {
        rights |= TRUNCATE;
    }
    rights
}

/// Restricts the calling thread, and everything it starts, to `rules`.
/// Requires `no_new_privs`. Any failure is an error: the caller must not
/// continue (FAIL-2).
pub fn restrict(rules: &FsRules, abi: i32) -> io::Result<()> {
    let all = handled(abi);
    let attr = RulesetAttr {
        handled_access_fs: all,
    };
    // SAFETY: `attr` is valid for the given size.
    let fd = cvt_long(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    })?;
    // SAFETY: a new descriptor.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };

    let write = all & !(MAKE_CHAR | MAKE_BLOCK);
    let groups: [(&[String], u64); 4] = [
        (&rules.list, READ_DIR),
        (&rules.read, EXECUTE | READ_FILE | READ_DIR),
        (&rules.devices, READ_FILE | WRITE_FILE | READ_DIR | TRUNCATE),
        (&rules.write, write),
    ];
    for (paths, rights) in groups {
        for path in paths {
            add_rule(&ruleset, Path::new(path), rights & all)?;
        }
    }
    // SAFETY: plain system call on our ruleset descriptor.
    cvt_long(unsafe {
        libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32)
    })?;
    Ok(())
}

fn add_rule(ruleset: &OwnedFd, path: &Path, rights: u64) -> io::Result<()> {
    let c = cpath(path)?;
    // SAFETY: `c` is a valid string.
    let fd = context(
        cvt(unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) }),
        || format!("open {} for a file access rule", path.display()),
    )?;
    // SAFETY: a new descriptor.
    let parent = unsafe { OwnedFd::from_raw_fd(fd) };
    let attr = PathBeneathAttr {
        allowed_access: rights,
        parent_fd: parent.as_raw_fd(),
    };
    // SAFETY: `attr` matches `landlock_path_beneath_attr`.
    context(
        cvt_long(unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                RULE_PATH_BENEATH,
                &attr,
                0u32,
            )
        }),
        || format!("add a file access rule for {}", path.display()),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_asks_for_rights_the_kernel_does_not_know() {
        assert_eq!(handled(1), 0x1fff);
        assert_eq!(handled(2), 0x3fff);
        assert_eq!(handled(7), 0x7fff);
    }
}
