//! A small, bounded reader for untrusted YAML, on top of the `yaml-rust2`
//! event parser (ARCH-1: the parsing itself is not ours).
//!
//! Anchors, aliases and tags are refused (no "billion laughs" expansion), and
//! size, depth and item count are limited. Every scalar is kept as the text
//! that was written, so a version such as `3.10` never turns into `3.1`.

use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

use crate::report::{clean, quote, ExportError};

pub(crate) const MAX_BYTES: usize = 64 * 1024;
const MAX_DEPTH: usize = 6;
const MAX_NODES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    /// An empty value, `~` or `null`.
    Null,
    Text(String),
    List(Vec<Node>),
    /// In file order; keys are unique.
    Map(Vec<(String, Node)>),
}

/// A list or map that is still being filled.
enum Open {
    List(Vec<Node>),
    Map(Vec<(String, Node)>, Option<String>),
}

pub(crate) fn read(text: &str) -> Result<Node, ExportError> {
    if text.len() > MAX_BYTES {
        return Err(ExportError::TooLarge { limit: MAX_BYTES });
    }
    let mut parser = Parser::new_from_str(text);
    let mut open: Vec<Open> = Vec::new();
    let mut root: Option<Node> = None;
    let mut documents = 0usize;
    let mut nodes = 0usize;

    loop {
        let (event, mark) = parser.next_token().map_err(|e| ExportError::InvalidYaml {
            line: e.marker().line(),
            detail: clean(e.info()),
        })?;
        let line = mark.line();
        let unsupported = |what: &str| ExportError::Unsupported {
            line,
            what: what.to_string(),
        };

        let finished = match event {
            Event::StreamEnd => break,
            Event::Nothing | Event::StreamStart | Event::DocumentEnd => continue,
            Event::DocumentStart => {
                documents += 1;
                if documents > 1 {
                    return Err(unsupported("more than one document"));
                }
                continue;
            }
            Event::Alias(_) => return Err(unsupported("a YAML alias (*name)")),
            Event::Scalar(value, style, anchor, tag) => {
                if anchor != 0 {
                    return Err(unsupported("a YAML anchor (&name)"));
                }
                if tag.is_some() {
                    return Err(unsupported("a YAML tag (!name)"));
                }
                let null = style == TScalarStyle::Plain
                    && matches!(value.as_str(), "" | "~" | "null" | "Null" | "NULL");
                if null {
                    Node::Null
                } else {
                    Node::Text(value)
                }
            }
            Event::SequenceStart(anchor, ref tag) | Event::MappingStart(anchor, ref tag) => {
                if anchor != 0 {
                    return Err(unsupported("a YAML anchor (&name)"));
                }
                if tag.is_some() {
                    return Err(unsupported("a YAML tag (!name)"));
                }
                if open.len() >= MAX_DEPTH {
                    return Err(unsupported("too many nested levels"));
                }
                open.push(if matches!(event, Event::SequenceStart(..)) {
                    Open::List(Vec::new())
                } else {
                    Open::Map(Vec::new(), None)
                });
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => match open.pop() {
                Some(Open::List(items)) => Node::List(items),
                Some(Open::Map(entries, _)) => Node::Map(entries),
                None => return Err(unsupported("an unexpected end of a list")),
            },
        };

        nodes += 1;
        if nodes > MAX_NODES {
            return Err(unsupported("too many items"));
        }
        match open.last_mut() {
            None => root = Some(finished),
            Some(Open::List(items)) => items.push(finished),
            Some(Open::Map(entries, key)) => match key.take() {
                Some(name) => entries.push((name, finished)),
                None => {
                    let Node::Text(name) = finished else {
                        return Err(unsupported("a field name that is not plain text"));
                    };
                    // linear search is fine: MAX_NODES bounds the map
                    if entries.iter().any(|(existing, _)| *existing == name) {
                        return Err(unsupported(&format!("the field {} twice", quote(&name))));
                    }
                    *key = Some(name);
                }
            },
        }
    }

    root.ok_or(ExportError::NotASpec)
}
