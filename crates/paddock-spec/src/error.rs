//! Problems found in a run spec, in plain language with a suggested fix
//! (USE-3). A spec with any problem is refused as a whole (FAIL-2): nothing is
//! half-read.

use std::fmt;

/// Longest piece of spec text quoted back to the user.
const QUOTE_LIMIT: usize = 80;

/// What kind of problem it is, for programs that react to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProblemKind {
    /// The file is larger than [`crate::limits::MAX_BYTES`].
    TooLarge,
    /// Not UTF-8 text.
    NotText,
    /// The YAML itself does not parse.
    InvalidYaml,
    /// YAML features refused on purpose: anchors, aliases, tags, several
    /// documents, too deep nesting, too many items, too long text.
    Unsupported,
    /// The file is empty or is not a list of fields.
    NotASpec,
    /// `format` names a version this glassbox does not know.
    UnsupportedFormat,
    /// A field this format version does not have.
    UnknownField,
    /// A field that must be present is missing.
    MissingField,
    /// The same field, entry or name twice.
    Duplicate,
    /// A list where text was expected, and so on.
    WrongShape,
    /// The value does not have the required form.
    InvalidValue,
    /// Two fields do not agree with each other.
    Inconsistent,
}

/// One problem in a run spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub kind: ProblemKind,
    /// 1-based line in the file, when known.
    pub line: Option<usize>,
    /// Where in the spec, for example `system[2]` or `runtime.python`. Empty
    /// for the file as a whole.
    pub field: String,
    /// What is wrong, in plain language. Spec text in it is cleaned.
    pub reason: String,
    /// What the user can do (USE-3).
    pub fix: String,
}

impl Problem {
    pub(crate) fn new(
        kind: ProblemKind,
        line: Option<usize>,
        field: impl Into<String>,
        reason: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Problem {
            kind,
            line,
            field: clean(&field.into()),
            reason: reason.into(),
            fix: fix.into(),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.field.is_empty()) {
            (Some(line), false) => write!(f, "line {line}, {}: ", self.field)?,
            (Some(line), true) => write!(f, "line {line}: ")?,
            (None, false) => write!(f, "{}: ", self.field)?,
            (None, true) => {}
        }
        write!(f, "{} {}", self.reason, self.fix)
    }
}

/// Why a run spec was refused: every problem found, in file order where
/// possible. Never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecError {
    pub problems: Vec<Problem>,
}

impl SpecError {
    pub(crate) fn one(problem: Problem) -> Self {
        SpecError {
            problems: vec![problem],
        }
    }
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.problems.as_slice() {
            [] => write!(f, "The run spec was refused."),
            [one] => write!(f, "The run spec was refused: {one}"),
            many => {
                write!(f, "The run spec was refused ({} problems):", many.len())?;
                for problem in many {
                    write!(f, "\n- {problem}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for SpecError {}

/// Keeps printable ASCII; everything else becomes `?`, so spec text cannot
/// change a terminal or a log line.
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_removes_control_characters_and_shortens() {
        assert_eq!(quote("a\u{1b}[31mb\n"), "\"a?[31mb?\"");
        assert_eq!(quote("\u{202e}x"), "\"?x\"");
        let long = "x".repeat(200);
        let quoted = quote(&long);
        assert!(quoted.len() < 120, "{quoted}");
        assert!(quoted.contains("(shortened)"));
    }

    #[test]
    fn display_names_line_and_field() {
        let p = Problem::new(
            ProblemKind::InvalidValue,
            Some(3),
            "listens[0]",
            "\"x\" is not a port.",
            "Write a number.",
        );
        assert_eq!(
            p.to_string(),
            "line 3, listens[0]: \"x\" is not a port. Write a number."
        );
        let e = SpecError {
            problems: vec![p.clone(), p],
        };
        assert!(e.to_string().contains("2 problems"));
    }
}
