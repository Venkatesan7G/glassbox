//! Run spec to Dockerfile (DESIGN §9, the "escape hatch" export).
//!
//! Injection rule: a value from the spec is written into an instruction only
//! after it passed an allow-list check made for that place. Nothing is escaped
//! and passed through; a value that fails is left out and reported.

use crate::provisional::RunSpec;
use crate::report::{quote, Mismatch, Severity};
use crate::Export;

/// Debian release used by every base image below, so that package names agree.
const DEBIAN: &str = "bookworm";
/// Unprivileged user the exported container runs as (compare SEC-2).
const USER: &str = "65534:65534";

/// System packages known to have the same name in Debian. Names are written
/// from this table, never from the spec.
const DEBIAN_PACKAGES: &[&str] = &["ca-certificates", "openssl", "tzdata"];

const GUARD: &str = "RUN echo 'This glassbox export is incomplete. Read the MUST FIX notes at the top of the Dockerfile.' >&2 && exit 1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Runtime {
    Python,
    Node { major: u32 },
    Go,
}

struct Out {
    mismatches: Vec<Mismatch>,
}

impl Out {
    fn blocking(&mut self, field: &str, problem: impl AsRef<str>, action: impl AsRef<str>) {
        self.push(Severity::Blocking, field, problem, action);
    }
    fn left_out(&mut self, field: &str, problem: impl AsRef<str>, action: impl AsRef<str>) {
        self.push(Severity::NotTranslated, field, problem, action);
    }
    fn different(&mut self, field: &str, problem: impl AsRef<str>, action: impl AsRef<str>) {
        self.push(Severity::Different, field, problem, action);
    }
    fn push(
        &mut self,
        severity: Severity,
        field: &str,
        problem: impl AsRef<str>,
        action: impl AsRef<str>,
    ) {
        self.mismatches
            .push(Mismatch::new(severity, field, problem, action));
    }
}

pub(crate) fn generate(spec: &RunSpec, parse_problems: Vec<Mismatch>) -> Export {
    let mut out = Out {
        mismatches: parse_problems,
    };
    general_differences(&mut out);

    let platform = platform(spec, &mut out);
    let (image, runtime) = base_image(spec, &mut out);
    let system = system_packages(spec, &mut out);
    let install = language_packages(spec, runtime, &mut out);
    let command = command(spec, &mut out);
    let ports = ports(spec, &mut out);
    let writes = writable_folders(spec, &mut out);
    let health = health_check(spec, runtime, &ports, &mut out);
    egress(spec, &mut out);
    for (name, _) in &spec.resources_observed {
        out.left_out(
            "resources_observed",
            format!(
                "{} is a measurement, not a limit; no limit was set.",
                quote(name)
            ),
            "If you want limits, pass them when starting the container, for example with --memory.",
        );
    }
    let app = app_name(spec, &mut out);

    out.mismatches.sort_by_key(|m| m.severity);

    let mut lines: Vec<String> = vec![
        "# Dockerfile written by the glassbox exporter from a run spec.".into(),
        "# It has not been built or tested. Read these notes before using it.".into(),
        "#".into(),
    ];
    for m in &out.mismatches {
        lines.push(format!(
            "# [{}] {}: {}",
            m.severity.label(),
            m.field,
            m.problem
        ));
        lines.push(format!("#     What to do: {}", m.action));
    }
    lines.push(String::new());

    let platform = platform.map_or(String::new(), |p| format!("--platform={p} "));
    lines.push(format!("FROM {platform}{image}"));
    if out
        .mismatches
        .iter()
        .any(|m| m.severity == Severity::Blocking)
    {
        lines.push(GUARD.into());
    }
    if let Some(app) = app {
        lines.push(format!("LABEL glassbox.app=\"{app}\""));
    }
    if !system.is_empty() {
        lines.push(format!(
            "RUN apt-get update && apt-get install -y --no-install-recommends {} && rm -rf /var/lib/apt/lists/*",
            system.join(" ")
        ));
    }
    lines.push("WORKDIR /app".into());
    // Python packages install system-wide, so they can come before the copy and
    // stay cached. npm installs into /app, so it has to come after.
    match (&install, runtime) {
        (Some(install), Some(Runtime::Node { .. })) => {
            lines.push("COPY . /app".into());
            lines.push(install.clone());
        }
        (Some(install), _) => {
            lines.push(install.clone());
            lines.push("COPY . /app".into());
        }
        (None, _) => lines.push("COPY . /app".into()),
    }
    if matches!(runtime, Some(Runtime::Node { .. })) {
        lines.push("ENV PATH=/app/node_modules/.bin:$PATH".into());
    }
    if !writes.is_empty() {
        let paths = writes.join(" ");
        // must come before VOLUME: later changes to a volume are discarded
        lines.push(format!("RUN mkdir -p {paths} && chown -R {USER} {paths}"));
        let quoted: Vec<String> = writes.iter().map(|p| format!("\"{p}\"")).collect();
        lines.push(format!("VOLUME [{}]", quoted.join(", ")));
    }
    lines.push("ENV HOME=/tmp".into());
    lines.push(format!("USER {USER}"));
    for port in &ports {
        lines.push(format!("EXPOSE {port}"));
    }
    if let Some(health) = health {
        lines.push(health);
    }
    if let Some(command) = command {
        lines.push(command);
    }
    lines.push(String::new());

    Export {
        dockerfile: lines.join("\n"),
        mismatches: out.mismatches,
    }
}

/// Differences that hold for every export.
fn general_differences(out: &mut Out) {
    out.different(
        "isolation",
        "The permissions and walls of the glassbox box are not part of a Dockerfile. Docker applies its own, which are usually looser.",
        "Review how you start the container: capabilities, mounts and network.",
    );
    out.different(
        "files",
        "\"COPY . /app\" copies the whole folder, which may include secrets, local settings or packages built for this machine.",
        "Add a .dockerignore file for anything that must not be in the image, such as .env, .git, node_modules and .venv.",
    );
    out.different(
        "user",
        "The container runs as an unprivileged user (65534) with HOME set to /tmp. Only declared writable folders are prepared for it.",
        "If the app cannot write a file it needs, add that folder to \"writes\" in the spec.",
    );
    out.different(
        "verification",
        "A \"verified\" mark on the spec applies to glassbox, not to this Dockerfile.",
        "Build the image and test the app before relying on it.",
    );
}

fn platform(spec: &RunSpec, out: &mut Out) -> Option<&'static str> {
    match spec.arch.as_deref() {
        Some("x86_64" | "amd64") => Some("linux/amd64"),
        Some("aarch64" | "arm64") => Some("linux/arm64"),
        Some(other) => {
            out.blocking(
                "arch",
                format!("Unknown processor type {}.", quote(other)),
                "Set \"arch\" to x86_64 or aarch64.",
            );
            None
        }
        None => {
            out.different(
                "arch",
                "The spec names no processor type, so the image follows the machine that builds it.",
                "Add \"arch\" to the spec if the app needs a particular one.",
            );
            None
        }
    }
}

/// One to three numbers separated by dots. Returns the parts.
fn numeric_version(text: &str) -> Option<Vec<u32>> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() > 3 {
        return None;
    }
    parts
        .iter()
        .map(|p| {
            if p.is_empty() || p.len() > 4 || !p.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                p.parse().ok()
            }
        })
        .collect()
}

/// The base image and which runtime it provides. When no image can be chosen,
/// a plain Debian image holds the place and the export is blocked.
fn base_image(spec: &RunSpec, out: &mut Out) -> (String, Option<Runtime>) {
    let placeholder = || (format!("debian:{DEBIAN}-slim"), None);
    let (name, version) = match spec.runtime.as_slice() {
        [one] => one,
        [] => {
            out.blocking(
                "runtime",
                "The spec names no runtime, so no base image can be chosen. The FROM line is only a placeholder.",
                "Choose a base image that can run the app, then remove the failing RUN line.",
            );
            return placeholder();
        }
        several => {
            let names: Vec<String> = several.iter().map(|(n, _)| quote(n)).collect();
            out.blocking(
                "runtime",
                format!(
                    "The spec needs several runtimes ({}). One base image cannot be chosen; the FROM line is only a placeholder.",
                    names.join(", ")
                ),
                "Write a multi-stage Dockerfile or pick an image that contains all of them.",
            );
            return placeholder();
        }
    };
    if !matches!(name.as_str(), "python" | "node" | "go") {
        out.blocking(
            "runtime",
            format!(
                "The exporter has no base image for the runtime {}. The FROM line is only a placeholder.",
                quote(name)
            ),
            "Choose a base image that can run the app, then remove the failing RUN line.",
        );
        return placeholder();
    }
    let Some(parts) = numeric_version(version) else {
        out.blocking(
            "runtime",
            format!(
                "{} is not a version number the exporter can turn into an image tag. The FROM line is only a placeholder.",
                quote(version)
            ),
            "Write the version as numbers, for example 3.12.7.",
        );
        return placeholder();
    };
    let (image, runtime) = match name.as_str() {
        "python" => (format!("python:{version}-slim-{DEBIAN}"), Runtime::Python),
        "node" => (
            format!("node:{version}-{DEBIAN}-slim"),
            Runtime::Node { major: parts[0] },
        ),
        _ => (format!("golang:{version}-{DEBIAN}"), Runtime::Go),
    };
    out.different(
        "runtime",
        format!("The runtime comes from the public image {image}, not from this machine. The exporter did not check that this tag exists."),
        "Build the image; if the tag is missing, pick the closest one and test the app.",
    );
    if parts.len() < 3 {
        out.different(
            "runtime",
            format!("Version {version} is not exact, so the image may change over time."),
            "Write the full version, for example 3.12.7.",
        );
    }
    if runtime == Runtime::Go {
        out.different(
            "runtime",
            "The spec does not say how the Go program is built. No build step was added; files are copied as they are.",
            "Add a \"RUN go build\" step if the run command expects a program that is not in the folder.",
        );
    }
    (image, Some(runtime))
}

fn system_packages(spec: &RunSpec, out: &mut Out) -> Vec<&'static str> {
    let mut selected = Vec::new();
    for (index, entry) in spec.system.iter().enumerate() {
        let field = format!("system[{index}]");
        let mut words = entry.split_whitespace();
        let name = words.next().unwrap_or("");
        match DEBIAN_PACKAGES.iter().find(|known| **known == name) {
            Some(known) => {
                if !selected.contains(known) {
                    selected.push(*known);
                }
                out.different(
                    &field,
                    format!(
                        "{}: Debian {DEBIAN} installs its own version of {known}, which may differ from the spec.",
                        quote(entry)
                    ),
                    "Compare the installed version in the built image if the exact version matters.",
                );
            }
            None => out.left_out(
                &field,
                format!(
                    "{} was not installed: the exporter does not know its Debian package name.",
                    quote(entry)
                ),
                "Find the matching Debian package and add it to an apt-get install line.",
            ),
        }
    }
    selected.sort_unstable();
    selected
}

fn all_chars(text: &str, allowed: &str) -> bool {
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || allowed.contains(c))
}

fn starts_alphanumeric(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphanumeric())
}

fn python_name(name: &str) -> bool {
    name.len() <= 100
        && starts_alphanumeric(name)
        && name.ends_with(|c: char| c.is_ascii_alphanumeric())
        && all_chars(name, "._-")
}

fn npm_name(name: &str) -> bool {
    let part = |p: &str| {
        starts_alphanumeric(p) && all_chars(p, "._-") && !p.bytes().any(|b| b.is_ascii_uppercase())
    };
    name.len() <= 214
        && match name.strip_prefix('@') {
            Some(scoped) => scoped
                .split_once('/')
                .is_some_and(|(scope, rest)| part(scope) && part(rest)),
            None => part(name),
        }
}

/// An exact version: starts with a digit, no ranges, wildcards or URLs.
fn exact_version(text: &str, punctuation: &str) -> bool {
    text.len() <= 64
        && text.starts_with(|c: char| c.is_ascii_digit())
        && all_chars(text, punctuation)
}

/// The single RUN line that installs the language packages, if any.
fn language_packages(spec: &RunSpec, runtime: Option<Runtime>, out: &mut Out) -> Option<String> {
    if spec.packages.is_empty() {
        return None;
    }
    let (valid_name, punctuation, separator, command): (fn(&str) -> bool, _, _, _) = match runtime {
        Some(Runtime::Python) => (python_name, ".+!_-", "==", "RUN pip install --no-cache-dir"),
        Some(Runtime::Node { .. }) => (npm_name, ".+-", "@", "RUN npm install --no-save"),
        Some(Runtime::Go) => {
            for (name, version) in &spec.packages {
                out.left_out(
                    "packages",
                    format!(
                        "{} {} was not pinned: Go takes module versions from go.mod.",
                        quote(name),
                        quote(version)
                    ),
                    "Check that go.mod and go.sum list this version.",
                );
            }
            return None;
        }
        None => {
            out.blocking(
                "packages",
                format!(
                    "{} packages were not installed because the exporter does not know which package tool to use.",
                    spec.packages.len()
                ),
                "Add the install commands that match your base image.",
            );
            return None;
        }
    };

    let mut arguments = Vec::new();
    for (name, version) in &spec.packages {
        if valid_name(name) && exact_version(version, punctuation) {
            arguments.push(format!("{name}{separator}{version}"));
        } else {
            out.blocking(
                "packages",
                format!(
                    "{} with version {} was not installed: it is not a plain package name with an exact version.",
                    quote(name),
                    quote(version)
                ),
                "Correct the entry in the spec, or add the install command yourself.",
            );
        }
    }
    if arguments.is_empty() {
        return None;
    }
    out.different(
        "packages",
        "Packages are downloaded from the public registry. Packages they depend on that the spec does not list are not pinned.",
        "List every package with its version, or install from your lockfile instead.",
    );
    Some(format!("{command} {}", arguments.join(" ")))
}

fn command(spec: &RunSpec, out: &mut Out) -> Option<String> {
    let Some(run) = spec.run.as_deref().map(|r| r.trim_matches(' ')) else {
        out.blocking(
            "run",
            "The spec has no start command, so the image would not start the app.",
            "Add \"run\" to the spec, or add a CMD line.",
        );
        return None;
    };
    // Split on spaces only: a newline or tab must fail the character check,
    // not silently join two commands into one.
    let words: Vec<&str> = run.split(' ').filter(|w| !w.is_empty()).collect();
    let plain = !words.is_empty()
        && words.iter().all(|w| all_chars(w, "_@%+=:,./-"))
        && !words[0].contains('=')
        && !words[0].starts_with('-');
    if !plain {
        out.blocking(
            "run",
            format!(
                "The start command {} uses quotes, variables, several commands or other shell features. The exporter does not guess what they mean.",
                quote(run)
            ),
            "Write the CMD line yourself, or put the steps in a script and make \"run\" start that script.",
        );
        return None;
    }
    let quoted: Vec<String> = words.iter().map(|w| format!("\"{w}\"")).collect();
    Some(format!("CMD [{}]", quoted.join(", ")))
}

fn ports(spec: &RunSpec, out: &mut Out) -> Vec<u16> {
    let mut ports = Vec::new();
    for (index, entry) in spec.listens.iter().enumerate() {
        let digits = !entry.is_empty() && entry.bytes().all(|b| b.is_ascii_digit());
        match entry.parse::<u16>() {
            Ok(port) if digits && port != 0 => {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
            _ => out.left_out(
                &format!("listens[{index}]"),
                format!("{} is not a port number from 1 to 65535.", quote(entry)),
                "Correct the port in the spec.",
            ),
        }
    }
    if !ports.is_empty() {
        out.different(
            "listens",
            "EXPOSE only documents a port; it does not make it reachable.",
            "Publish the port when starting the container, for example with -p.",
        );
    }
    if ports.iter().any(|p| *p < 1024) {
        out.different(
            "listens",
            "A port below 1024 may be refused to the unprivileged user, depending on the container engine.",
            "Test it, or change the app to a port of 1024 or higher.",
        );
    }
    ports
}

/// A folder below the app folder, as an absolute path inside the image.
fn folder(entry: &str) -> Option<String> {
    if entry.len() > 200 || entry.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for part in entry.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            p if !p.starts_with('-') && all_chars(p, "._-") => parts.push(p),
            _ => return None,
        }
    }
    (!parts.is_empty()).then(|| format!("/app/{}", parts.join("/")))
}

fn writable_folders(spec: &RunSpec, out: &mut Out) -> Vec<String> {
    let mut folders = Vec::new();
    for (index, entry) in spec.writes.iter().enumerate() {
        match folder(entry) {
            Some(path) => {
                if !folders.contains(&path) {
                    folders.push(path);
                }
            }
            None => out.left_out(
                &format!("writes[{index}]"),
                format!(
                    "{} was not prepared: only plain folder names inside the app folder are translated.",
                    quote(entry)
                ),
                "Add a volume and its ownership for this path yourself.",
            ),
        }
    }
    if !folders.is_empty() {
        out.different(
            "writes",
            "Each writable folder became a volume. Its data lives outside the container and is not removed with it unless you ask.",
            "Name the volume when starting the container, for example with -v, so you can find the data again.",
        );
    }
    folders
}

fn health_check(
    spec: &RunSpec,
    runtime: Option<Runtime>,
    ports: &[u16],
    out: &mut Out,
) -> Option<String> {
    let health = spec.health.as_deref()?;
    let mut skip = |why: &str| {
        out.left_out(
            "health",
            format!("The health check {} was not added: {why}", quote(health)),
            "Add a HEALTHCHECK line yourself.",
        );
        None
    };
    let Some(path) = health.strip_prefix("GET ") else {
        return skip("only checks written as \"GET /path\" are translated.");
    };
    if !(path.starts_with('/') && path.len() <= 200 && all_chars(path, "._~/?=&%-")) {
        return skip("the path contains characters the exporter does not accept.");
    }
    let [port] = ports else {
        return skip("the spec must name exactly one port so the exporter knows where to ask.");
    };
    let url = format!("http://127.0.0.1:{port}{path}");
    let check = match runtime {
        Some(Runtime::Python) => format!(
            "HEALTHCHECK CMD [\"python\", \"-c\", \"import urllib.request; urllib.request.urlopen('{url}', timeout=5)\"]"
        ),
        // `fetch` is built in from Node 18
        Some(Runtime::Node { major }) if major >= 18 => format!(
            "HEALTHCHECK CMD [\"node\", \"-e\", \"fetch('{url}').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))\"]"
        ),
        _ => return skip("this base image has no tool the exporter can rely on to make the request."),
    };
    out.different(
        "health",
        "Docker decides when to run the check and does not restart the app when it fails. Some image formats ignore HEALTHCHECK.",
        "Set up restarts in whatever runs the container.",
    );
    Some(check)
}

fn egress(spec: &RunSpec, out: &mut Out) {
    let action =
        "Limit outbound connections with your container network or a firewall if this matters.";
    match spec.egress.as_deref() {
        None | Some([]) => out.left_out(
            "egress",
            "The box blocks outbound connections unless allowed. The container will be able to reach any address.",
            action,
        ),
        Some(entries) => {
            for (index, entry) in entries.iter().enumerate() {
                out.left_out(
                    &format!("egress[{index}]"),
                    format!(
                        "The limit to {} is not enforced. The container will be able to reach any address.",
                        quote(entry)
                    ),
                    action,
                );
            }
        }
    }
}

fn app_name(spec: &RunSpec, out: &mut Out) -> Option<String> {
    let name = spec.app.as_deref()?;
    if name.len() <= 64 && starts_alphanumeric(name) && all_chars(name, "._-") {
        return Some(name.to_string());
    }
    out.left_out(
        "app",
        format!("The app name {} was not used as a label.", quote(name)),
        "Use letters, digits, dots, dashes or underscores.",
    );
    None
}
