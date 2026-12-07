//! Run spec exporters (DESIGN §9 "Exports").
//!
//! One exporter exists so far: [`export_dockerfile`].
//!
//! Rules every exporter in this crate follows:
//!
//! - **Never guess silently.** Anything that cannot be carried over, or is
//!   carried over with different behavior, becomes a [`Mismatch`] with a
//!   suggested action (USE-3).
//! - **The spec is untrusted input.** No spec text reaches an instruction of an
//!   output file unless it passed an allow-list check for that place.
//! - **Every failure is a value** ([`ExportError`]), in plain language, so the
//!   caller can turn it into an event (FAIL-1). This crate has no event bus
//!   yet; see docs/STATUS.md "API requests".
//!
//! The library performs no I/O.

mod dockerfile;
pub mod provisional;
mod report;
mod yaml;

pub use report::{ExportError, Mismatch, Severity};

/// A finished Dockerfile export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// The Dockerfile text. Its leading comments repeat every mismatch.
    pub dockerfile: String,
    /// Everything that was not translated exactly, most serious first.
    pub mismatches: Vec<Mismatch>,
}

impl Export {
    /// True when something essential is missing. The Dockerfile then contains
    /// an instruction that makes `docker build` fail, so a partial translation
    /// cannot be used by accident.
    pub fn is_blocked(&self) -> bool {
        self.mismatches
            .iter()
            .any(|m| m.severity == Severity::Blocking)
    }

    /// Plain-text list of all mismatches, one block per entry.
    pub fn report(&self) -> String {
        report::render(&self.mismatches)
    }
}

/// Turns the text of a run spec (DESIGN §9) into a Dockerfile.
pub fn export_dockerfile(spec_text: &str) -> Result<Export, ExportError> {
    let parsed = provisional::parse_spec(spec_text)?;
    Ok(dockerfile::generate(&parsed.spec, parsed.mismatches))
}
