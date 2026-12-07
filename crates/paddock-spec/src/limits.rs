//! Limits for untrusted run specs. A spec outside them is refused, never cut
//! short. They are generous for real apps: a large Node app has a few thousand
//! packages; a spec file is usually a few KiB.

/// Largest spec file.
pub const MAX_BYTES: usize = 1024 * 1024;
/// Deepest nesting of lists and maps. The format needs 2 (fields, then a
/// list or map inside one); the rest is slack for a clear error message.
pub const MAX_DEPTH: usize = 4;
/// Most values, lists and maps in one file, counted together.
pub const MAX_NODES: usize = 50_000;
/// Longest single text value or field name.
pub const MAX_TEXT: usize = 16 * 1024;

/// Most `runtime` entries.
pub const MAX_RUNTIMES: usize = 16;
/// Most `packages` entries.
pub const MAX_PACKAGES: usize = 10_000;
/// Most `system` entries.
pub const MAX_SYSTEM: usize = 10_000;
/// Most `listens` entries.
pub const MAX_LISTENS: usize = 64;
/// Most `egress` entries.
pub const MAX_EGRESS: usize = 256;
/// Most `writes` entries.
pub const MAX_WRITES: usize = 64;

/// Most arguments in `run`, the program included.
pub const MAX_ARGS: usize = 256;
/// Longest single argument of `run`.
pub const MAX_ARG_BYTES: usize = 4096;
/// Longest `run`, all arguments together.
pub const MAX_RUN_BYTES: usize = 16 * 1024;

/// Longest version text.
pub const MAX_VERSION: usize = 128;
/// Longest language package name (npm allows 214).
pub const MAX_PACKAGE_NAME: usize = 214;
/// Longest system package name.
pub const MAX_SYSTEM_NAME: usize = 128;
/// Longest `writes` path, and most parts in it.
pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_PATH_PARTS: usize = 32;
/// Longest health check path.
pub const MAX_HEALTH_PATH: usize = 512;
