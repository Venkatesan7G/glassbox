//! Namespace isolation driver (DESIGN §4.1, §4.3).
//!
//! Build order of a box: user namespace, mount namespace, PID namespace with a
//! tiny init, network namespace, UTS/IPC, cgroup limits, dropped capabilities,
//! `no_new_privs`, seccomp, Landlock, then the app. Every step fails closed
//! (SEC-8, FAIL-2).
//!
//! * Parent side (privileged supervisor): [`spawn`], [`cgroup`], [`closure`].
//! * Box side (run by `paddock-init`): [`sandbox`], [`seccomp`], [`landlock`].

pub mod cgroup;
pub mod closure;
mod config;
pub mod ipc;
pub mod landlock;
pub mod netns;
pub mod observe;
pub mod sandbox;
pub mod seccomp;
pub mod spawn;
pub mod sys;

pub use config::*;
