//! Mismatches and errors, in plain language (USE-3, FAIL-1).

use std::fmt;

/// Longest piece of spec text quoted back to the user.
const QUOTE_LIMIT: usize = 80;

/// How far the export is from the spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Something essential is missing; the Dockerfile refuses to build.
    Blocking,
    /// An item was left out of the Dockerfile.
    NotTranslated,
    /// Translated, but it does not behave exactly like the box.
    Different,
}

impl Severity {
    /// Short plain-language label.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Blocking => "MUST FIX",
            Severity::NotTranslated => "LEFT OUT",
            Severity::Different => "DIFFERENT",
        }
    }
}

/// One difference between the run spec and the exported file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub severity: Severity,
    /// Where in the spec, for example `system[2]` or `egress`.
    pub field: String,
    /// What is different, in plain language.
    pub problem: String,
    /// What the user can do about it (USE-3).
    pub action: String,
}

impl Mismatch {
    /// All three texts are cleaned here, so no caller can forget: they end up
    /// in Dockerfile comments and on terminals.
    pub(crate) fn new(
        severity: Severity,
        field: impl AsRef<str>,
        problem: impl AsRef<str>,
        action: impl AsRef<str>,
    ) -> Self {
        Mismatch {
            severity,
            field: clean(field.as_ref()),
            problem: clean(problem.as_ref()),
            action: clean(action.as_ref()),
        }
    }
}

/// Keeps printable ASCII only. Everything else, and the backslash (Dockerfile
/// line continuation), becomes `?`.
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\\' => '?',
            ' '..='~' => c,
            _ => '?',
        })
        .collect()
}

/// Untrusted spec text, cleaned, shortened and put in quotes for a message.
pub(crate) fn quote(text: &str) -> String {
    let mut short: String = text.chars().take(QUOTE_LIMIT).collect();
    if text.chars().nth(QUOTE_LIMIT).is_some() {
        short.push_str("... (shortened)");
    }
    format!("\"{}\"", clean(&short))
}

pub(crate) fn render(mismatches: &[Mismatch]) -> String {
    mismatches
        .iter()
        .map(|m| {
            format!(
                "[{}] {}: {}\n    What to do: {}\n",
                m.severity.label(),
                m.field,
                m.problem,
                m.action
            )
        })
        .collect()
}

/// The spec could not be read at all; nothing was exported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    /// The file is larger than the limit in bytes.
    TooLarge { limit: usize },
    /// Not valid YAML.
    InvalidYaml { line: usize, detail: String },
    /// Valid YAML that run specs must not use.
    Unsupported { line: usize, what: String },
    /// The top level is not a list of `name: value` fields.
    NotASpec,
}

impl ExportError {
    /// What the user can do about it (USE-3).
    pub fn suggested_action(&self) -> &'static str {
        match self {
            ExportError::TooLarge { .. } => {
                "Check that this is a glassbox run spec and remove anything that does not belong in it."
            }
            ExportError::InvalidYaml { .. } => {
                "Fix the named line, or let glassbox write the spec again."
            }
            ExportError::Unsupported { .. } => {
                "Write the value out in plain form on the named line."
            }
            ExportError::NotASpec => {
                "Pass a glassbox run spec: lines such as \"app: api\" and \"run: ...\"."
            }
        }
    }
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExportError::TooLarge { limit } => write!(
                f,
                "Nothing was exported: the spec is larger than {limit} bytes."
            )?,
            ExportError::InvalidYaml { line, detail } => write!(
                f,
                "Nothing was exported: the spec cannot be read at line {line} ({detail})."
            )?,
            ExportError::Unsupported { line, what } => write!(
                f,
                "Nothing was exported: line {line} of the spec uses {what}."
            )?,
            ExportError::NotASpec => {
                write!(f, "Nothing was exported: this file is not a run spec.")?
            }
        }
        write!(f, " {}", self.suggested_action())
    }
}

impl std::error::Error for ExportError {}
