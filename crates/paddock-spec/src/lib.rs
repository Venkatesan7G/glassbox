//! Run specs (DESIGN §9): the shared type, its file format and parser.
//!
//! Done: [`RunSpec`] and its checked value types ([`types`]), the format
//! version ([`FORMAT_VERSION`]), a strict parser for hostile input
//! ([`parse`], [`parse_bytes`]) with limits ([`limits`]).
//! Not done yet: the writer, spec diff, the recorder and verify (they need
//! the core). See docs/STATUS.md handoff notes.

pub mod error;
pub mod limits;
mod parse;
pub mod project;
pub mod types;
mod yaml;

pub use error::{Problem, ProblemKind, SpecError};
pub use parse::{parse, parse_bytes, FIELDS};
pub use types::*;
