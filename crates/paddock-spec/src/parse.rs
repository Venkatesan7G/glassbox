//! Run spec text to [`RunSpec`] (DESIGN §9), and the rules between fields.
//!
//! The parser is strict: an unknown field, a value of the wrong form or a
//! rule broken between fields refuses the whole spec (FAIL-2). It reports
//! every problem it finds, not only the first, each with a line and a fix
//! (USE-3).

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::error::{quote, Problem, ProblemKind, SpecError};
use crate::limits::*;
use crate::types::*;
use crate::yaml::{self, Node, Value};

/// Field names of format version 1, in the order the writer writes them.
pub const FIELDS: &[&str] = &[
    "format",
    "app",
    "arch",
    "distro",
    "runtime",
    "packages",
    "system",
    "run",
    "listens",
    "egress",
    "writes",
    "health",
    "resources_observed",
];

/// Reads a run spec from bytes, checking the size before anything else.
pub fn parse_bytes(bytes: &[u8]) -> Result<RunSpec, SpecError> {
    if bytes.len() > MAX_BYTES {
        return Err(yaml::too_large());
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => parse(text),
        Err(_) => Err(SpecError::one(Problem::new(
            ProblemKind::NotText,
            None,
            "",
            "The run spec is not UTF-8 text.",
            "Check that this is the right file and save it as UTF-8.",
        ))),
    }
}

/// Reads a run spec.
pub fn parse(text: &str) -> Result<RunSpec, SpecError> {
    let root = yaml::read(text)?;
    let Value::Map(fields) = root.value else {
        return Err(SpecError::one(Problem::new(
            ProblemKind::NotASpec,
            Some(root.line),
            "",
            "This is not a run spec: it is not a list of fields such as \"app: api\".",
            "Check that this is the right file.",
        )));
    };
    let mut r = Reader {
        problems: Vec::new(),
        lines: HashMap::new(),
        nulls: HashSet::new(),
    };
    let mut app = None;
    let mut arch = None;
    let mut run = None;
    let mut spec_parts = Parts::default();

    for (name, node) in fields {
        let line = node.line;
        r.lines.insert(name.clone(), line);
        if node.value == Value::Null && name != "format" {
            // an empty optional field is the same as a missing one
            r.nulls.insert(name);
            continue;
        }
        match name.as_str() {
            "format" => r.format(&node),
            "app" => app = r.text(&name, &node, AppName::parse),
            "arch" => arch = r.text(&name, &node, Arch::parse),
            "distro" => spec_parts.distro = r.text(&name, &node, Distro::parse),
            "runtime" => {
                spec_parts.runtime = r.pairs(
                    &name,
                    &node,
                    MAX_RUNTIMES,
                    RuntimeName::parse,
                    Version::parse,
                )
            }
            "packages" => {
                spec_parts.packages = r.pairs(
                    &name,
                    &node,
                    MAX_PACKAGES,
                    PackageName::parse,
                    Version::parse,
                )
            }
            "system" => spec_parts.system = r.list(&name, &node, MAX_SYSTEM, SystemPackage::parse),
            "run" => run = r.run(&node),
            "listens" => spec_parts.listens = r.list(&name, &node, MAX_LISTENS, Listen::parse),
            "egress" => spec_parts.egress = r.list(&name, &node, MAX_EGRESS, Egress::parse),
            "writes" => spec_parts.writes = r.list(&name, &node, MAX_WRITES, WritePath::parse),
            "health" => spec_parts.health = r.text(&name, &node, Health::parse),
            "resources_observed" => spec_parts.resources = r.resources(&node),
            _ => r.problems.push(Problem::new(
                ProblemKind::UnknownField,
                Some(line),
                name.clone(),
                format!(
                    "{} is not a field of a run spec (format {FORMAT_VERSION}).",
                    quote(&name)
                ),
                "Remove it, or check its spelling.",
            )),
        }
    }

    for (field, present) in [
        ("app", app.is_some()),
        ("arch", arch.is_some()),
        ("run", run.is_some()),
    ] {
        // a field that is present but invalid already has its own problem
        if !present && (!r.lines.contains_key(field) || r.nulls.contains(field)) {
            r.problems.push(Problem::new(
                ProblemKind::MissingField,
                r.lines.get(field).copied(),
                field,
                format!("The run spec has no \"{field}\"."),
                match field {
                    "app" => "Add the box name, for example \"app: api\".",
                    "arch" => "Add the architecture, for example \"arch: x86_64\".",
                    _ => "Add the start command, for example \"run: python app.py\".",
                },
            ));
        }
    }

    let (Some(app), Some(arch), Some(run), true) = (app, arch, run, r.problems.is_empty()) else {
        return Err(r.finish());
    };
    let spec = RunSpec {
        app,
        arch,
        distro: spec_parts.distro,
        runtime: spec_parts.runtime,
        packages: spec_parts.packages,
        system: spec_parts.system,
        run,
        listens: spec_parts.listens,
        egress: spec_parts.egress,
        writes: spec_parts.writes,
        health: spec_parts.health,
        resources_observed: spec_parts.resources,
    };
    if let Err(mut e) = spec.check() {
        for p in &mut e.problems {
            if p.line.is_none() {
                p.line = r.lines.get(&p.field).copied();
            }
        }
        return Err(e);
    }
    Ok(spec)
}

#[derive(Default)]
struct Parts {
    distro: Option<Distro>,
    runtime: BTreeMap<RuntimeName, Version>,
    packages: BTreeMap<PackageName, Version>,
    system: Vec<SystemPackage>,
    listens: Vec<Listen>,
    egress: Vec<Egress>,
    writes: Vec<WritePath>,
    health: Option<Health>,
    resources: Resources,
}

struct Reader {
    problems: Vec<Problem>,
    /// Line of every field path seen, for problems found later.
    lines: HashMap<String, usize>,
    /// Fields written as empty.
    nulls: HashSet<String>,
}

impl Reader {
    fn finish(mut self) -> SpecError {
        self.problems.sort_by_key(|p| p.line.unwrap_or(usize::MAX));
        SpecError {
            problems: self.problems,
        }
    }

    fn wrong_shape(&mut self, field: &str, line: usize, expected: &str) {
        self.problems.push(Problem::new(
            ProblemKind::WrongShape,
            Some(line),
            field,
            format!("This should be {expected}."),
            format!("Rewrite \"{field}\" as {expected}."),
        ));
    }

    fn invalid(&mut self, field: &str, line: usize, why: Invalid) {
        self.problems.push(Problem::new(
            ProblemKind::InvalidValue,
            Some(line),
            field,
            why.reason,
            why.fix,
        ));
    }

    fn format(&mut self, node: &Node) {
        match &node.value {
            Value::Text(t) if t == "1" => {}
            Value::Text(t) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) => {
                self.problems.push(Problem::new(
                    ProblemKind::UnsupportedFormat,
                    Some(node.line),
                    "format",
                    format!(
                        "This run spec has format {}; this glassbox reads format {FORMAT_VERSION} only.",
                        quote(t)
                    ),
                    "Update glassbox on this machine, or write the spec again with the glassbox that will read it.",
                ));
            }
            _ => self.invalid(
                "format",
                node.line,
                Invalid {
                    reason: "\"format\" must be a whole number.".into(),
                    fix: format!("Write \"format: {FORMAT_VERSION}\"."),
                },
            ),
        }
    }

    fn text<T>(
        &mut self,
        field: &str,
        node: &Node,
        parse: fn(&str) -> Result<T, Invalid>,
    ) -> Option<T> {
        let Value::Text(text) = &node.value else {
            self.wrong_shape(field, node.line, "a single line of text");
            return None;
        };
        match parse(text) {
            Ok(value) => Some(value),
            Err(why) => {
                self.invalid(field, node.line, why);
                None
            }
        }
    }

    fn list<T>(
        &mut self,
        field: &str,
        node: &Node,
        limit: usize,
        parse: fn(&str) -> Result<T, Invalid>,
    ) -> Vec<T> {
        let Value::List(items) = &node.value else {
            self.wrong_shape(field, node.line, "a list, for example [a, b]");
            return Vec::new();
        };
        if items.len() > limit {
            self.too_many(field, node.line, limit);
            return Vec::new();
        }
        let mut out = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let path = format!("{field}[{index}]");
            self.lines.insert(path.clone(), item.line);
            if let Some(value) = self.text(&path, item, parse) {
                out.push(value);
            }
        }
        out
    }

    fn too_many(&mut self, field: &str, line: usize, limit: usize) {
        self.problems.push(Problem::new(
            ProblemKind::Unsupported,
            Some(line),
            field,
            format!("\"{field}\" has more than {limit} entries."),
            "Check that this is the right file; a run spec lists only what the app needs.",
        ));
    }

    fn pairs<K: Ord, V>(
        &mut self,
        field: &str,
        node: &Node,
        limit: usize,
        key: fn(&str) -> Result<K, Invalid>,
        value: fn(&str) -> Result<V, Invalid>,
    ) -> BTreeMap<K, V> {
        let mut out = BTreeMap::new();
        let Value::Map(entries) = &node.value else {
            self.wrong_shape(field, node.line, "lines of \"name: version\"");
            return out;
        };
        if entries.len() > limit {
            self.too_many(field, node.line, limit);
            return out;
        }
        for (name, item) in entries {
            let path = format!("{field}.{name}");
            self.lines.insert(path.clone(), item.line);
            let k = match key(name) {
                Ok(k) => Some(k),
                Err(why) => {
                    self.invalid(&path, item.line, why);
                    None
                }
            };
            let v = self.text(&path, item, value);
            if let (Some(k), Some(v)) = (k, v) {
                out.insert(k, v);
            }
        }
        out
    }

    fn run(&mut self, node: &Node) -> Option<Command> {
        match &node.value {
            Value::Text(_) => self.text("run", node, Command::parse),
            Value::List(items) => {
                if items.len() > MAX_ARGS {
                    self.too_many("run", node.line, MAX_ARGS);
                    return None;
                }
                let mut args = Vec::new();
                for (index, item) in items.iter().enumerate() {
                    match &item.value {
                        Value::Text(t) => args.push(t.clone()),
                        _ => {
                            self.problems.push(Problem::new(
                                ProblemKind::WrongShape,
                                Some(item.line),
                                format!("run[{index}]"),
                                "Each argument of the start command must be text.",
                                "Put the argument in quotes, for example \"null\" or \"\".",
                            ));
                            return None;
                        }
                    }
                }
                match Command::from_args(args) {
                    Ok(c) => Some(c),
                    Err(why) => {
                        self.invalid("run", node.line, why);
                        None
                    }
                }
            }
            _ => {
                self.wrong_shape("run", node.line, "a command line or a list of arguments");
                None
            }
        }
    }

    fn resources(&mut self, node: &Node) -> Resources {
        let mut out = Resources::default();
        let Value::Map(entries) = &node.value else {
            self.wrong_shape(
                "resources_observed",
                node.line,
                "a map such as { memory_peak: 142M, cpu_avg: 0.08 }",
            );
            return out;
        };
        for (name, item) in entries {
            let path = format!("resources_observed.{name}");
            if item.value == Value::Null {
                continue;
            }
            match name.as_str() {
                "memory_peak" => out.memory_peak = self.text(&path, item, Resources::parse_memory),
                "cpu_avg" => out.cpu_avg_milli = self.text(&path, item, Resources::parse_cpu),
                _ => self.problems.push(Problem::new(
                    ProblemKind::UnknownField,
                    Some(item.line),
                    path,
                    format!("{} is not a measurement a run spec records.", quote(name)),
                    "Remove it; known measurements are memory_peak and cpu_avg.",
                )),
            }
        }
        out
    }
}

impl RunSpec {
    /// Checks the rules a spec must follow beyond each value's own form:
    /// list sizes, no duplicates, and a health check on a port the app
    /// listens on. The parser and the writer both run it.
    pub fn check(&self) -> Result<(), SpecError> {
        let mut problems = Vec::new();
        let mut limit = |field: &str, len: usize, max: usize| {
            if len > max {
                problems.push(Problem::new(
                    ProblemKind::Unsupported,
                    None,
                    field,
                    format!("\"{field}\" has more than {max} entries."),
                    "A run spec lists only what the app needs.",
                ));
            }
        };
        limit("runtime", self.runtime.len(), MAX_RUNTIMES);
        limit("packages", self.packages.len(), MAX_PACKAGES);
        limit("system", self.system.len(), MAX_SYSTEM);
        limit("listens", self.listens.len(), MAX_LISTENS);
        limit("egress", self.egress.len(), MAX_EGRESS);
        limit("writes", self.writes.len(), MAX_WRITES);

        duplicates(
            &mut problems,
            "system",
            self.system.iter().map(|p| p.name().to_string()),
        );
        duplicates(
            &mut problems,
            "listens",
            self.listens.iter().map(|l| l.to_string()),
        );
        duplicates(
            &mut problems,
            "egress",
            self.egress.iter().map(|e| e.to_string()),
        );
        duplicates(
            &mut problems,
            "writes",
            self.writes.iter().map(|w| w.to_string()),
        );

        if let Some(health) = &self.health {
            let tcp: Vec<u16> = self
                .listens
                .iter()
                .filter(|l| l.proto == Proto::Tcp)
                .map(|l| l.port)
                .collect();
            match health.port(&self.listens) {
                None => problems.push(Problem::new(
                    ProblemKind::Inconsistent,
                    None,
                    "health",
                    if tcp.is_empty() {
                        "The health check needs a TCP port, but \"listens\" has none."
                    } else {
                        "The health check does not say which port to check, and the app listens on several."
                    },
                    "Add the port to \"listens\", or write the check as GET :port/path.",
                )),
                Some(port) if !tcp.contains(&port) => problems.push(Problem::new(
                    ProblemKind::Inconsistent,
                    None,
                    "health",
                    format!("The health check uses port {port}, which is not a TCP port in \"listens\"."),
                    "Add the port to \"listens\", or check a port that is listed.",
                )),
                Some(_) => {}
            }
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(SpecError { problems })
        }
    }
}

fn duplicates(problems: &mut Vec<Problem>, field: &str, items: impl Iterator<Item = String>) {
    let mut seen = HashSet::new();
    for (index, item) in items.enumerate() {
        if !seen.insert(item.clone()) {
            problems.push(Problem::new(
                ProblemKind::Duplicate,
                None,
                format!("{field}[{index}]"),
                format!("{} is listed twice in \"{field}\".", quote(&item)),
                "Keep one of them.",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESIGN_EXAMPLE: &str = "# glassbox.spec \u{2014} generated, verified \u{2713}
app: api
arch: x86_64
runtime:
  python: 3.12.7
packages:
  flask: 3.0.3
  gunicorn: 22.0.0
system:
  - openssl 3.0.13
  - ca-certificates 2024.2
  - tzdata 2024a
run: gunicorn app:app -b 0.0.0.0:5000
listens: [5000]
egress: [api.stripe.com:443]
writes: [./data]
health: GET /healthz
resources_observed: { memory_peak: 142M, cpu_avg: 0.08 }
";

    fn kinds(text: &str) -> Vec<ProblemKind> {
        match parse(text) {
            Ok(spec) => panic!("accepted: {spec:?}"),
            Err(e) => e.problems.iter().map(|p| p.kind).collect(),
        }
    }

    #[test]
    fn reads_the_design_example() {
        let spec = parse(DESIGN_EXAMPLE).unwrap();
        assert_eq!(spec.app.as_str(), "api");
        assert_eq!(spec.arch, Arch::X86_64);
        let python = RuntimeName::parse("python").unwrap();
        assert_eq!(spec.runtime[&python].as_str(), "3.12.7");
        assert_eq!(spec.packages.len(), 2);
        assert_eq!(spec.system[2].to_string(), "tzdata 2024a");
        assert_eq!(
            spec.run.args(),
            ["gunicorn", "app:app", "-b", "0.0.0.0:5000"]
        );
        assert_eq!(spec.listens[0].port, 5000);
        assert_eq!(spec.egress[0].to_string(), "api.stripe.com:443");
        assert_eq!(spec.writes[0].to_string(), "./data");
        assert_eq!(spec.health.as_ref().unwrap().to_string(), "GET /healthz");
        assert_eq!(spec.resources_observed.memory_peak, Some(142 << 20));
        assert_eq!(spec.resources_observed.cpu_avg_milli, Some(80));
    }

    #[test]
    fn keeps_versions_as_written() {
        let spec = parse("app: a\narch: x86_64\nrun: python\nruntime: {python: 3.10}\n").unwrap();
        assert_eq!(spec.runtime.values().next().unwrap().as_str(), "3.10");
    }

    #[test]
    fn list_form_of_run() {
        let spec = parse("app: a\narch: x86_64\nrun: [python, -c, \"print('a b')\"]\n").unwrap();
        assert_eq!(spec.run.args()[2], "print('a b')");
        assert_eq!(
            kinds("app: a\narch: x86_64\nrun: [python, ~]\n"),
            [ProblemKind::WrongShape]
        );
    }

    #[test]
    fn format_version() {
        assert!(parse("format: 1\napp: a\narch: x86_64\nrun: x\n").is_ok());
        assert_eq!(
            kinds("format: 2\napp: a\narch: x86_64\nrun: x\n"),
            [ProblemKind::UnsupportedFormat]
        );
        assert_eq!(
            kinds("format: 1.0\napp: a\narch: x86_64\nrun: x\n"),
            [ProblemKind::InvalidValue]
        );
        assert_eq!(
            kinds("format:\napp: a\narch: x86_64\nrun: x\n"),
            [ProblemKind::InvalidValue]
        );
    }

    #[test]
    fn required_fields() {
        let k = kinds("listens: [5000]\n");
        assert_eq!(k, [ProblemKind::MissingField; 3]);
        assert_eq!(
            kinds("app:\narch: x86_64\nrun: x\n"),
            [ProblemKind::MissingField]
        );
        assert_eq!(
            kinds("app: Bad\narch: x86_64\nrun: x\n"),
            [ProblemKind::InvalidValue]
        );
    }

    #[test]
    fn refuses_unknown_fields_and_shapes() {
        let base = "app: a\narch: x86_64\nrun: x\n";
        assert_eq!(
            kinds(&format!("{base}env: {{A: 1}}\n")),
            [ProblemKind::UnknownField]
        );
        assert_eq!(
            kinds(&format!("{base}<<: {{a: 1}}\n")),
            [ProblemKind::UnknownField]
        );
        assert_eq!(
            kinds(&format!("{base}listens: 5000\n")),
            [ProblemKind::WrongShape]
        );
        assert_eq!(
            kinds(&format!("{base}listens: [[5000]]\n")),
            [ProblemKind::WrongShape]
        );
        assert_eq!(
            kinds(&format!("{base}runtime: [python]\n")),
            [ProblemKind::WrongShape]
        );
        assert_eq!(
            kinds(&format!("{base}resources_observed: {{disk: 1}}\n")),
            [ProblemKind::UnknownField]
        );
        assert_eq!(kinds("- a\n- b\n"), [ProblemKind::NotASpec]);
        assert_eq!(kinds("just text\n"), [ProblemKind::NotASpec]);
    }

    #[test]
    fn reports_every_problem_with_lines() {
        let e =
            parse("app: a\narch: arm64\nrun: x\nlistens: [0, 5000]\negress: [a]\n").unwrap_err();
        let lines: Vec<Option<usize>> = e.problems.iter().map(|p| p.line).collect();
        assert_eq!(lines, [Some(2), Some(4), Some(5)]);
    }

    #[test]
    fn rules_between_fields() {
        let base = "app: a\narch: x86_64\nrun: x\n";
        assert_eq!(
            kinds(&format!("{base}listens: [80, 80]\n")),
            [ProblemKind::Duplicate]
        );
        assert_eq!(
            kinds(&format!("{base}writes: [data, ./data/]\n")),
            [ProblemKind::Duplicate]
        );
        assert_eq!(
            kinds(&format!("{base}system: [a 1, a 2]\n")),
            [ProblemKind::Duplicate]
        );
        assert_eq!(
            kinds(&format!("{base}health: GET /\n")),
            [ProblemKind::Inconsistent]
        );
        assert_eq!(
            kinds(&format!("{base}listens: [80, 81]\nhealth: GET /\n")),
            [ProblemKind::Inconsistent]
        );
        assert_eq!(
            kinds(&format!("{base}listens: [80]\nhealth: TCP 81\n")),
            [ProblemKind::Inconsistent]
        );
        assert_eq!(
            kinds(&format!("{base}listens: [80/udp]\nhealth: TCP 80\n")),
            [ProblemKind::Inconsistent]
        );
        assert!(parse(&format!("{base}listens: [80, 81]\nhealth: GET :81/\n")).is_ok());
        let e = parse(&format!("{base}listens: [80, 80]\n")).unwrap_err();
        assert_eq!(e.problems[0].line, Some(4));
    }

    #[test]
    fn size_and_encoding() {
        assert_eq!(
            parse_bytes(&vec![b'#'; MAX_BYTES + 1])
                .unwrap_err()
                .problems[0]
                .kind,
            ProblemKind::TooLarge
        );
        assert_eq!(
            parse_bytes(b"app: \xff\n").unwrap_err().problems[0].kind,
            ProblemKind::NotText
        );
        let many: String = (0..=MAX_LISTENS).map(|i| format!("{},", i + 1)).collect();
        let text = format!("app: a\narch: x86_64\nrun: x\nlistens: [{many}]\n");
        assert_eq!(kinds(&text), [ProblemKind::Unsupported]);
    }
}
