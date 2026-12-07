//! **PROVISIONAL** run spec types.
//!
//! The run spec belongs to `paddock-spec` (builder-core), which did not define
//! it yet when this was written. These types follow the example in DESIGN §9
//! and nothing else. They are not an agreed interface and are to be replaced by
//! the shared type; see docs/STATUS.md "API requests".
//!
//! Parsing only checks the shape of each field. Values stay untrusted: every
//! exporter must validate what it writes.

use crate::report::{quote, ExportError, Mismatch, Severity};
use crate::yaml::{self, Node};

/// PROVISIONAL. A run spec as written, values unvalidated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunSpec {
    pub app: Option<String>,
    pub arch: Option<String>,
    /// Runtime name and version.
    pub runtime: Vec<(String, String)>,
    /// Language package name and version.
    pub packages: Vec<(String, String)>,
    /// `name version` entries.
    pub system: Vec<String>,
    pub run: Option<String>,
    pub listens: Vec<String>,
    /// `None` when the field is absent.
    pub egress: Option<Vec<String>>,
    pub writes: Vec<String>,
    pub health: Option<String>,
    pub resources_observed: Vec<(String, String)>,
}

/// PROVISIONAL. A spec plus the parts of the file that could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedSpec {
    pub spec: RunSpec,
    pub mismatches: Vec<Mismatch>,
}

/// PROVISIONAL. Reads the YAML form shown in DESIGN §9.
pub fn parse_spec(text: &str) -> Result<ParsedSpec, ExportError> {
    let Node::Map(fields) = yaml::read(text)? else {
        return Err(ExportError::NotASpec);
    };
    let mut spec = RunSpec::default();
    let mut problems = Vec::new();

    for (name, value) in fields {
        if value == Node::Null {
            continue;
        }
        let p = &mut problems;
        match name.as_str() {
            "app" => spec.app = text_field(&name, value, Severity::NotTranslated, p),
            "arch" => spec.arch = text_field(&name, value, Severity::Blocking, p),
            "runtime" => spec.runtime = pairs(&name, value, Severity::Blocking, p),
            "packages" => spec.packages = pairs(&name, value, Severity::Blocking, p),
            "system" => spec.system = list(&name, value, Severity::NotTranslated, p),
            "run" => spec.run = text_field(&name, value, Severity::Blocking, p),
            "listens" => spec.listens = list(&name, value, Severity::NotTranslated, p),
            "egress" => spec.egress = Some(list(&name, value, Severity::NotTranslated, p)),
            "writes" => spec.writes = list(&name, value, Severity::NotTranslated, p),
            "health" => spec.health = text_field(&name, value, Severity::NotTranslated, p),
            "resources_observed" => {
                spec.resources_observed = pairs(&name, value, Severity::NotTranslated, p)
            }
            _ => problems.push(Mismatch::new(
                Severity::NotTranslated,
                "unknown field",
                format!("The exporter does not know the field {}.", quote(&name)),
                "Check whether the app needs it and add it to the Dockerfile yourself.",
            )),
        }
    }

    Ok(ParsedSpec {
        spec,
        mismatches: problems,
    })
}

fn wrong_shape(field: &str, severity: Severity, expected: &str) -> Mismatch {
    Mismatch::new(
        severity,
        field,
        format!("This should be {expected}, so it was not read."),
        format!("Rewrite \"{field}\" as {expected} and export again."),
    )
}

fn text_field(
    field: &str,
    value: Node,
    severity: Severity,
    problems: &mut Vec<Mismatch>,
) -> Option<String> {
    match value {
        Node::Text(text) => Some(text),
        _ => {
            problems.push(wrong_shape(field, severity, "a single line of text"));
            None
        }
    }
}

fn list(field: &str, value: Node, severity: Severity, problems: &mut Vec<Mismatch>) -> Vec<String> {
    let Node::List(items) = value else {
        problems.push(wrong_shape(field, severity, "a list"));
        return Vec::new();
    };
    let mut out = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        match item {
            Node::Text(text) => out.push(text),
            _ => problems.push(wrong_shape(
                &format!("{field}[{index}]"),
                severity,
                "plain text",
            )),
        }
    }
    out
}

fn pairs(
    field: &str,
    value: Node,
    severity: Severity,
    problems: &mut Vec<Mismatch>,
) -> Vec<(String, String)> {
    let Node::Map(entries) = value else {
        problems.push(wrong_shape(
            field,
            severity,
            "a list of \"name: value\" lines",
        ));
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name, value) in entries {
        match value {
            Node::Text(text) => out.push((name, text)),
            _ => problems.push(Mismatch::new(
                severity,
                field,
                format!("The entry {} has no plain value.", quote(&name)),
                "Give it a value, such as an exact version number.",
            )),
        }
    }
    out
}
