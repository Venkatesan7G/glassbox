//! Versioned API shared by the core, clients and plugins (DESIGN §4.2, §7.1).
//!
//! Transport: a local Unix socket only (SEC-6). One JSON object per line.
//! The first request on a connection MUST be [`Request::Hello`].

mod client;
pub mod plugin;
mod types;
pub mod util;

pub use client::{read_message, write_message, Client, ClientError, MAX_REQUEST, MAX_RESPONSE};
pub use types::*;

/// Bumped on every incompatible change to [`Request`] or [`Response`].
pub const API_VERSION: u32 = 1;

/// Default location of the core socket (DESIGN §4.2).
pub const DEFAULT_SOCKET: &str = "/run/glassbox/glassbox.sock";
