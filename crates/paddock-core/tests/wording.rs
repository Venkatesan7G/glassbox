//! USE-2: messages name no concept beyond box, project, grant, seal and tier.
//! Scans the source of everything that writes messages, comments left out.

use std::fs;
use std::path::Path;

const HIDDEN: [&str; 6] = [
    "box monitor",
    "its monitor",
    "a monitor",
    "resource group",
    "software cop",
    "box's init",
];

#[test]
fn messages_name_no_internal_parts() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    let mut scanned = 0;
    for name in ["core", "cli", "check", "api", "init", "isolation-ns"] {
        let src = crates.join(format!("paddock-{name}/src"));
        for entry in fs::read_dir(&src).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|x| x != "rs") {
                continue;
            }
            scanned += 1;
            // Comments are for developers. Continued strings are joined.
            let mut code = String::new();
            for line in fs::read_to_string(&path).unwrap().lines() {
                let line = line.trim();
                if line.starts_with("//") {
                    continue;
                }
                match line.strip_suffix('\\') {
                    Some(start) => code.push_str(start),
                    None => {
                        code.push_str(line);
                        code.push('\n');
                    }
                }
            }
            for word in HIDDEN {
                if code.to_lowercase().contains(word) {
                    found.push(format!("{}: {word}", path.display()));
                }
            }
        }
    }
    assert!(scanned > 20, "only {scanned} files scanned");
    assert!(found.is_empty(), "{found:#?}");
}

/// A string broken over lines without `\` keeps the next line's indentation
/// inside the message ("while              nothing answers"; second review of
/// phase 1). Code lines holding a string never need six spaces in a row.
#[test]
fn no_message_carries_a_line_break_indentation() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    let mut scanned = 0;
    for name in ["core", "cli", "check", "api", "init", "isolation-ns"] {
        let src = crates.join(format!("paddock-{name}/src"));
        for entry in fs::read_dir(&src).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|x| x != "rs") {
                continue;
            }
            scanned += 1;
            for (n, line) in fs::read_to_string(&path).unwrap().lines().enumerate() {
                let code = line.trim();
                if code.starts_with("//") || !code.contains('"') {
                    continue;
                }
                if code.contains("      ") {
                    found.push(format!("{}:{}", path.display(), n + 1));
                }
            }
        }
    }
    assert!(scanned > 20, "only {scanned} files scanned");
    assert!(found.is_empty(), "{found:#?}");
}
