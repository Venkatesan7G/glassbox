//! A small, bounded reader for untrusted YAML on top of the `yaml-rust2` event
//! parser (ARCH-1: the parsing itself is not ours).
//!
//! A run spec can come from anywhere (another machine, a download, an agent),
//! so the input is treated as hostile:
//! - size, nesting depth, item count and text length are limited;
//! - anchors, aliases and tags are refused, so nothing expands ("billion
//!   laughs") and no type is chosen by the file;
//! - only one document;
//! - every scalar is kept as the text that was written: `3.10` stays `3.10`;
//! - a panic inside the third-party parser becomes an error, not a crash.

use std::panic::{self, AssertUnwindSafe};

use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

use crate::error::{clean, quote, Problem, ProblemKind, SpecError};
use crate::limits::{MAX_BYTES, MAX_DEPTH, MAX_NODES, MAX_TEXT};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    /// 1-based line where the node starts.
    pub line: usize,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    /// An empty value, or plain `~` / `null`.
    Null,
    Text(String),
    List(Vec<Node>),
    /// In file order; keys are unique.
    Map(Vec<(String, Node)>),
}

/// A list or map that is still being filled.
enum Open {
    List(usize, Vec<Node>),
    /// Line, entries, and the key waiting for its value.
    Map(usize, Vec<(String, Node)>, Option<String>),
}

fn unsupported(line: usize, what: &str) -> SpecError {
    SpecError::one(Problem::new(
        ProblemKind::Unsupported,
        Some(line),
        "",
        format!("The run spec uses {what}, which glassbox does not accept in a run spec."),
        "Write the spec as plain fields, lists and text, without these YAML features.",
    ))
}

pub(crate) fn read(text: &str) -> Result<Node, SpecError> {
    read_nested(text, MAX_DEPTH)
}

/// As [`read`], for a format that nests deeper (the project file, §4.1 of
/// the phase 2 design); every other limit is the same.
pub(crate) fn read_nested(text: &str, max_depth: usize) -> Result<Node, SpecError> {
    if text.len() > MAX_BYTES {
        return Err(too_large());
    }
    match panic::catch_unwind(AssertUnwindSafe(|| read_events(text, max_depth))) {
        Ok(result) => result,
        Err(_) => Err(SpecError::one(Problem::new(
            ProblemKind::InvalidYaml,
            None,
            "",
            "The YAML reader failed on this file.",
            "Check the file for unusual YAML and write it as plain fields, lists and text.",
        ))),
    }
}

pub(crate) fn too_large() -> SpecError {
    SpecError::one(Problem::new(
        ProblemKind::TooLarge,
        None,
        "",
        format!("The run spec is larger than {} KiB.", MAX_BYTES / 1024),
        "A run spec is a short summary; check that this is the right file.",
    ))
}

fn read_events(text: &str, max_depth: usize) -> Result<Node, SpecError> {
    let mut parser = Parser::new_from_str(text);
    let mut open: Vec<Open> = Vec::new();
    let mut root: Option<Node> = None;
    let mut documents = 0usize;
    let mut nodes = 0usize;

    loop {
        let (event, mark) = parser.next_token().map_err(|e| {
            SpecError::one(Problem::new(
                ProblemKind::InvalidYaml,
                Some(e.marker().line()),
                "",
                format!("This is not valid YAML: {}.", clean(e.info())),
                "Fix the YAML at this line.",
            ))
        })?;
        let line = mark.line();

        let finished = match event {
            Event::StreamEnd => break,
            Event::Nothing | Event::StreamStart | Event::DocumentEnd => continue,
            Event::DocumentStart => {
                documents += 1;
                if documents > 1 {
                    return Err(unsupported(line, "more than one document"));
                }
                continue;
            }
            Event::Alias(_) => return Err(unsupported(line, "a YAML alias (*name)")),
            Event::Scalar(value, style, anchor, tag) => {
                if anchor != 0 {
                    return Err(unsupported(line, "a YAML anchor (&name)"));
                }
                if tag.is_some() {
                    return Err(unsupported(line, "a YAML tag (!name)"));
                }
                if value.len() > MAX_TEXT {
                    return Err(unsupported(
                        line,
                        &format!("a text longer than {MAX_TEXT} characters"),
                    ));
                }
                let null = style == TScalarStyle::Plain
                    && matches!(value.as_str(), "" | "~" | "null" | "Null" | "NULL");
                Node {
                    line,
                    value: if null {
                        Value::Null
                    } else {
                        Value::Text(value)
                    },
                }
            }
            Event::SequenceStart(anchor, ref tag) | Event::MappingStart(anchor, ref tag) => {
                if anchor != 0 {
                    return Err(unsupported(line, "a YAML anchor (&name)"));
                }
                if tag.is_some() {
                    return Err(unsupported(line, "a YAML tag (!name)"));
                }
                if open.len() >= max_depth {
                    return Err(unsupported(line, "too many nested levels"));
                }
                open.push(if matches!(event, Event::SequenceStart(..)) {
                    Open::List(line, Vec::new())
                } else {
                    Open::Map(line, Vec::new(), None)
                });
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => match open.pop() {
                Some(Open::List(start, items)) => Node {
                    line: start,
                    value: Value::List(items),
                },
                Some(Open::Map(start, entries, None)) => Node {
                    line: start,
                    value: Value::Map(entries),
                },
                // the parser never ends a map between a key and its value
                Some(Open::Map(..)) | None => {
                    return Err(unsupported(line, "an unexpected end of a list or map"))
                }
            },
        };

        nodes += 1;
        if nodes > MAX_NODES {
            return Err(unsupported(
                line,
                &format!("more than {MAX_NODES} items in total"),
            ));
        }
        match open.last_mut() {
            None => {
                if root.is_some() {
                    return Err(unsupported(line, "more than one document"));
                }
                root = Some(finished);
            }
            Some(Open::List(_, items)) => items.push(finished),
            Some(Open::Map(_, entries, key)) => match key.take() {
                Some(name) => entries.push((name, finished)),
                None => {
                    let Value::Text(name) = finished.value else {
                        return Err(unsupported(
                            finished.line,
                            "a field name that is not plain text",
                        ));
                    };
                    // linear search is fine: MAX_NODES bounds the map
                    if entries.iter().any(|(existing, _)| *existing == name) {
                        return Err(SpecError::one(Problem::new(
                            ProblemKind::Duplicate,
                            Some(finished.line),
                            "",
                            format!("The name {} appears twice in the same place.", quote(&name)),
                            "Keep one of them.",
                        )));
                    }
                    *key = Some(name);
                }
            },
        }
    }

    root.ok_or_else(|| {
        SpecError::one(Problem::new(
            ProblemKind::NotASpec,
            None,
            "",
            "The file is empty.",
            "Write the run spec fields into it, or record a run to get one.",
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(text: &str) -> ProblemKind {
        match read(text) {
            Ok(node) => panic!("accepted: {node:?}"),
            Err(e) => e.problems[0].kind,
        }
    }

    fn text(node: &Node) -> &str {
        match &node.value {
            Value::Text(t) => t,
            other => panic!("not text: {other:?}"),
        }
    }

    #[test]
    fn keeps_scalars_as_written() {
        let node = read("a: 3.10\nb: 010\nc: yes\nd: 1e3\ne: 0x1F\nf: 1:20\n").unwrap();
        let Value::Map(entries) = node.value else {
            panic!()
        };
        let values: Vec<&str> = entries.iter().map(|(_, n)| text(n)).collect();
        assert_eq!(values, ["3.10", "010", "yes", "1e3", "0x1F", "1:20"]);
    }

    #[test]
    fn plain_null_is_null_but_quoted_null_is_text() {
        let node = read("a:\nb: ~\nc: null\nd: \"null\"\ne: ''\n").unwrap();
        let Value::Map(entries) = node.value else {
            panic!()
        };
        assert_eq!(entries[0].1.value, Value::Null);
        assert_eq!(entries[1].1.value, Value::Null);
        assert_eq!(entries[2].1.value, Value::Null);
        assert_eq!(entries[3].1.value, Value::Text("null".into()));
        assert_eq!(entries[4].1.value, Value::Text(String::new()));
    }

    #[test]
    fn lines_are_one_based() {
        let node = read("a: 1\nb:\n  - x\n").unwrap();
        assert_eq!(node.line, 1);
        let Value::Map(entries) = node.value else {
            panic!()
        };
        assert_eq!(entries[0].1.line, 1);
        let Value::List(items) = &entries[1].1.value else {
            panic!()
        };
        assert_eq!(items[0].line, 3);
    }

    #[test]
    fn refuses_anchors_aliases_and_tags() {
        assert_eq!(kind("a: &x 1\nb: *x\n"), ProblemKind::Unsupported);
        assert_eq!(kind("a: &x [1]\n"), ProblemKind::Unsupported);
        assert_eq!(kind("a: &x {b: 1}\n"), ProblemKind::Unsupported);
        assert_eq!(kind("a: !!str 1\n"), ProblemKind::Unsupported);
        assert_eq!(kind("a: !custom [1]\n"), ProblemKind::Unsupported);
        assert_eq!(kind("a: !!map {b: 1}\n"), ProblemKind::Unsupported);
        assert_eq!(kind("--- !!map\na: 1\n"), ProblemKind::Unsupported);
    }

    #[test]
    fn refuses_billion_laughs() {
        let mut doc = String::from("a: &a [x, x, x, x, x, x, x, x, x]\n");
        for (name, prev) in [("b", "a"), ("c", "b"), ("d", "c"), ("e", "d")] {
            doc.push_str(&format!("{name}: &{name} [*{prev}, *{prev}, *{prev}]\n"));
        }
        assert_eq!(kind(&doc), ProblemKind::Unsupported);
    }

    #[test]
    fn refuses_several_documents() {
        assert_eq!(kind("a: 1\n---\nb: 2\n"), ProblemKind::Unsupported);
        assert_eq!(kind("--- 1\n--- 2\n"), ProblemKind::Unsupported);
    }

    #[test]
    fn refuses_deep_nesting() {
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert_eq!(kind(&deep), ProblemKind::Unsupported);
        // far too deep: must fail early and not overflow anything
        let deeper = "[".repeat(MAX_BYTES / 2);
        assert!(read(&deeper).is_err());
        let block: String = (0..50).map(|i| format!("{}a:\n", " ".repeat(i))).collect();
        assert_eq!(kind(&block), ProblemKind::Unsupported);
    }

    #[test]
    fn refuses_too_many_items() {
        let many = format!("[{}]", vec!["1"; MAX_NODES + 1].join(","));
        assert!(many.len() < MAX_BYTES);
        assert_eq!(kind(&many), ProblemKind::Unsupported);
    }

    #[test]
    fn refuses_long_text_and_large_files() {
        let long = format!("a: {}\n", "x".repeat(MAX_TEXT + 1));
        assert_eq!(kind(&long), ProblemKind::Unsupported);
        let large = format!("# {}\na: 1\n", "x".repeat(MAX_BYTES));
        assert_eq!(kind(&large), ProblemKind::TooLarge);
    }

    #[test]
    fn refuses_duplicate_and_complex_keys() {
        assert_eq!(kind("a: 1\na: 2\n"), ProblemKind::Duplicate);
        assert_eq!(kind("? [a]\n: 1\n"), ProblemKind::Unsupported);
        assert_eq!(kind("? {a: 1}\n: 1\n"), ProblemKind::Unsupported);
        assert_eq!(kind("~: 1\n"), ProblemKind::Unsupported);
    }

    #[test]
    fn refuses_broken_and_empty_input() {
        assert_eq!(kind("a: [1, 2\n"), ProblemKind::InvalidYaml);
        assert_eq!(kind("a: \"x\n"), ProblemKind::InvalidYaml);
        assert_eq!(kind(""), ProblemKind::NotASpec);
        assert_eq!(kind("# only a comment\n"), ProblemKind::NotASpec);
    }

    #[test]
    fn error_text_is_clean() {
        let err = read("a: \"\u{1b}[31m\n").unwrap_err();
        let shown = err.to_string();
        assert!(!shown.contains('\u{1b}'), "{shown}");
    }
}
