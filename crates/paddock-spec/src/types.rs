//! The run spec (DESIGN §9) and its checked values.
//!
//! Every value type can only hold text of its required form: it is built by
//! its `parse` function, which refuses anything else. Exporters, the recorder
//! and verify can therefore rely on the forms documented here, and the writer
//! can never produce a file the parser refuses. All text in a spec is
//! printable ASCII.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::quote;
use crate::limits::*;

/// The version of the run spec file format, written as `format: 1`.
///
/// A file without `format` is read as version 1 (the DESIGN §9 example has
/// none). The writer always writes it. Any other value is refused, so an older
/// glassbox never misreads a newer file.
pub const FORMAT_VERSION: u32 = 1;

/// Why a value was refused, in plain language, with a fix (USE-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    pub reason: String,
    pub fix: String,
}

fn invalid<T>(reason: impl Into<String>, fix: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid {
        reason: reason.into(),
        fix: fix.into(),
    })
}

fn all_in(text: &str, extra: &str) -> bool {
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

fn starts_alnum(text: &str) -> bool {
    text.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
}

fn printable(text: &str) -> bool {
    text.chars().all(|c| (' '..='~').contains(&c))
}

/// A run spec. Lists are kept in file order; `runtime` and `packages` are
/// ordered by name. Build one by parsing or field by field; [`RunSpec::check`]
/// (also run by the parser and the writer) checks the rules between fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSpec {
    /// Required. The box name.
    pub app: AppName,
    /// Required. The CPU architecture the closure was built for.
    pub arch: Arch,
    /// The distribution whose package names `system` uses. Optional.
    pub distro: Option<Distro>,
    /// Language runtimes, name to exact version.
    pub runtime: BTreeMap<RuntimeName, Version>,
    /// Language packages, name to exact version.
    pub packages: BTreeMap<PackageName, Version>,
    /// System packages of the closure.
    pub system: Vec<SystemPackage>,
    /// Required. The start command.
    pub run: Command,
    /// Ports the app listens on.
    pub listens: Vec<Listen>,
    /// Allowed outbound destinations. Empty: none (the default, NET-5).
    pub egress: Vec<Egress>,
    /// Paths inside the app folder the app may write and that are kept.
    pub writes: Vec<WritePath>,
    /// The health check, if any.
    pub health: Option<Health>,
    /// Measurements from the last run. Not limits.
    pub resources_observed: Resources,
}

impl RunSpec {
    /// A spec with only the required fields.
    pub fn new(app: AppName, arch: Arch, run: Command) -> Self {
        RunSpec {
            app,
            arch,
            distro: None,
            runtime: BTreeMap::new(),
            packages: BTreeMap::new(),
            system: Vec::new(),
            run,
            listens: Vec::new(),
            egress: Vec::new(),
            writes: Vec::new(),
            health: None,
            resources_observed: Resources::default(),
        }
    }
}

/// Box name: 1 to 40 lowercase letters, digits and dashes, not starting with
/// a dash (the same rule as box names in `paddock-api`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppName(String);

impl AppName {
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let ok = !text.is_empty()
            && text.len() <= 40
            && !text.starts_with('-')
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok {
            Ok(AppName(text.to_string()))
        } else {
            invalid(
                format!("{} is not a valid box name.", quote(text)),
                "Use 1 to 40 lowercase letters, digits and dashes, not starting with a dash.",
            )
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// CPU architecture, in the names `uname -m` uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        match text {
            "x86_64" => Ok(Arch::X86_64),
            "aarch64" => Ok(Arch::Aarch64),
            "amd64" | "x64" | "x86-64" => invalid(
                format!(
                    "{} is not how a run spec names this architecture.",
                    quote(text)
                ),
                "Write x86_64.",
            ),
            "arm64" => invalid(
                "\"arm64\" is not how a run spec names this architecture.",
                "Write aarch64.",
            ),
            _ => invalid(
                format!("{} is not a supported architecture.", quote(text)),
                "Write x86_64 or aarch64.",
            ),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        }
    }
    /// The architecture this program was built for, if a run spec can name it.
    pub fn host() -> Option<Arch> {
        Arch::parse(std::env::consts::ARCH).ok()
    }
}

/// An exact version, kept as written (`3.10` is not `3.1`).
///
/// Form: 1 to 128 characters from letters, digits and `. + ~ : _ -`, starting
/// with a letter or digit. This covers Python, npm, Go, Maven, dpkg (with
/// epoch, `1:2.3-4ubuntu1~22.04`) and rpm versions. Version ranges are not
/// versions: `*`, `^`, `>=`, spaces, `x` parts and `latest` are refused.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(String);

impl Version {
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let fix = "Write the exact version that was used, for example 3.12.7.";
        if text.is_empty() || text.len() > MAX_VERSION {
            return invalid(
                format!("A version must have 1 to {MAX_VERSION} characters."),
                fix,
            );
        }
        if !starts_alnum(text) || !all_in(text, ".+~:_-") {
            return invalid(
                format!("{} is not an exact version.", quote(text)),
                format!("{fix} Ranges and other characters are not allowed."),
            );
        }
        let wildcard = text
            .split(['.', '-'])
            .any(|part| part == "x" || part == "X");
        if wildcard || text.eq_ignore_ascii_case("latest") {
            return invalid(
                format!("{} is a version range, not an exact version.", quote(text)),
                fix,
            );
        }
        Ok(Version(text.to_string()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Runtime name: 1 to 32 lowercase letters, digits, `_` and `-`, starting with
/// a letter. Names glassbox detects: `python`, `node`, `go`, `java`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuntimeName(String);

impl RuntimeName {
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let ok = text.len() <= 32
            && text.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            && text
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
        if ok {
            Ok(RuntimeName(text.to_string()))
        } else {
            invalid(
                format!("{} is not a runtime name.", quote(text)),
                "Use a lowercase name such as python, node, go or java.",
            )
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Language package name, as the package's own registry writes it.
///
/// Form: 1 to 214 characters from letters, digits and `. _ - + @ / :`,
/// starting with a letter, digit or `@`; `/` only between non-empty parts and
/// no `.` or `..` part. Covers PyPI, npm (`@scope/name`), Go module paths and
/// Maven `group:artifact`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageName(String);

impl PackageName {
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let fix =
            "Write the package name as its registry writes it, for example flask or @scope/name.";
        if text.is_empty() || text.len() > MAX_PACKAGE_NAME {
            return invalid(
                format!("A package name must have 1 to {MAX_PACKAGE_NAME} characters."),
                fix,
            );
        }
        let first_ok = starts_alnum(text) || text.starts_with('@');
        let parts_ok = text
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
        if !first_ok || !parts_ok || !all_in(text, "._-+@/:") {
            return invalid(format!("{} is not a package name.", quote(text)), fix);
        }
        Ok(PackageName(text.to_string()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The distribution the closure came from, written `<id> <version>` with the
/// `ID` and `VERSION_ID` of `/etc/os-release`, for example `ubuntu 24.04`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Distro {
    id: String,
    version: Version,
}

impl Distro {
    pub fn new(id: &str, version: &str) -> Result<Self, Invalid> {
        let id_ok = !id.is_empty()
            && id.len() <= 64
            && starts_alnum(id)
            && id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c));
        if !id_ok {
            return invalid(
                format!("{} is not a distribution id.", quote(id)),
                "Use the ID from /etc/os-release, for example ubuntu or debian.",
            );
        }
        Ok(Distro {
            id: id.to_string(),
            version: Version::parse(version)?,
        })
    }
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        match split_two_words(text) {
            Some((id, version)) => Distro::new(id, version),
            None => invalid(
                format!("{} is not a distribution and its version.", quote(text)),
                "Write the ID and VERSION_ID from /etc/os-release, for example \"ubuntu 24.04\".",
            ),
        }
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn version(&self) -> &Version {
        &self.version
    }
}

impl fmt::Display for Distro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.id, self.version)
    }
}

/// Splits `a b` with one or more spaces between; nothing else allowed.
fn split_two_words(text: &str) -> Option<(&str, &str)> {
    let mut words = text.split(' ').filter(|w| !w.is_empty());
    let first = words.next()?;
    let second = words.next()?;
    let only_spaces = !text.contains(|c: char| c.is_whitespace() && c != ' ');
    (words.next().is_none() && only_spaces).then_some((first, second))
}

/// One `system` entry: `<name> <version>`.
///
/// The name is the binary package name in the package manager of `distro`
/// (dpkg in phase 1), optionally with `:<arch>` as dpkg writes it. The version
/// is the one that package manager reports, kept as written. Names are not
/// translated between distributions: a consumer on another distribution maps
/// each name itself and reports every one it cannot map.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SystemPackage {
    name: String,
    version: Version,
}

impl SystemPackage {
    pub fn new(name: &str, version: &str) -> Result<Self, Invalid> {
        let ok = !name.is_empty()
            && name.len() <= MAX_SYSTEM_NAME
            && starts_alnum(name)
            && all_in(name, "._+-:");
        if !ok {
            return invalid(
                format!("{} is not a system package name.", quote(name)),
                "Write the package name as the package manager shows it, for example openssl.",
            );
        }
        Ok(SystemPackage {
            name: name.to_string(),
            version: Version::parse(version)?,
        })
    }
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        match split_two_words(text) {
            Some((name, version)) => SystemPackage::new(name, version),
            None => invalid(
                format!("{} is not a package name and a version.", quote(text)),
                "Write the package name, a space and its exact version, for example \"openssl 3.0.13\".",
            ),
        }
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn version(&self) -> &Version {
        &self.version
    }
}

impl fmt::Display for SystemPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.name, self.version)
    }
}

/// The start command: a program and its arguments. It is executed directly,
/// never through a shell.
///
/// Two written forms:
/// - text, split at spaces: `run: gunicorn app:app -b 0.0.0.0:5000`. Each
///   word may only contain letters, digits and `_ @ % + = : , . / -`, so
///   nothing in it looks like shell syntax (quotes, `$`, `&&`, `|`, `>`, `*`,
///   `~`, `#` ...) that would silently not work;
/// - a list, one item per argument: `run: [python, -c, "print('hi')"]`, for
///   arguments that need other characters. Any printable ASCII is allowed;
///   it is still not a shell.
///
/// The program (first item) must not be empty, start with `-` or contain `=`.
/// It is a path inside the box or a name looked up in the box's `PATH`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Command(Vec<String>);

/// Characters allowed in a word of the text form, besides letters and digits.
pub(crate) const PLAIN_WORD: &str = "_@%+=:,./-";

impl Command {
    /// The text form.
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let words: Vec<&str> = text.split(' ').filter(|w| !w.is_empty()).collect();
        if let Some(bad) = words.iter().find(|w| !all_in(w, PLAIN_WORD)) {
            return invalid(
                format!(
                    "The start command uses {}, which looks like shell syntax or has other characters. glassbox runs the command without a shell.",
                    quote(bad)
                ),
                "Write \"run\" as a list with one argument per item, or put the steps in a script and run that script.",
            );
        }
        Command::from_args(words.iter().map(|w| w.to_string()).collect())
    }

    /// The list form, or a command built by the recorder.
    pub fn from_args(args: Vec<String>) -> Result<Self, Invalid> {
        let fix = "Write the program to start, then its arguments.";
        let Some(program) = args.first() else {
            return invalid("The start command is empty.", fix);
        };
        if args.len() > MAX_ARGS {
            return invalid(
                format!("The start command has more than {MAX_ARGS} arguments."),
                "Put the steps in a script and run that script.",
            );
        }
        if program.is_empty() || program.starts_with('-') || program.contains('=') {
            return invalid(
                format!("{} is not a program to start.", quote(program)),
                format!("{fix} Settings such as NAME=value are not part of \"run\"."),
            );
        }
        let mut total = 0usize;
        for arg in &args {
            if arg.len() > MAX_ARG_BYTES {
                return invalid(
                    format!("An argument of the start command is longer than {MAX_ARG_BYTES} characters."),
                    "Put long values in a file the app reads.",
                );
            }
            if !printable(arg) {
                return invalid(
                    format!("The argument {} has a line break, tab or a character that is not plain ASCII.", quote(arg)),
                    "Use printable ASCII only; put other text in a file the app reads.",
                );
            }
            total += arg.len();
        }
        if total > MAX_RUN_BYTES {
            return invalid(
                format!("The start command is longer than {MAX_RUN_BYTES} characters."),
                "Put the steps in a script and run that script.",
            );
        }
        Ok(Command(args))
    }

    /// Program first, then the arguments.
    pub fn args(&self) -> &[String] {
        &self.0
    }
    pub fn program(&self) -> &str {
        &self.0[0]
    }
    /// True when the text form can hold this command exactly.
    pub fn is_plain(&self) -> bool {
        self.0
            .iter()
            .all(|a| !a.is_empty() && all_in(a, PLAIN_WORD))
    }
}

impl fmt::Display for Command {
    /// For messages: words joined by spaces, list items quoted when needed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let plain = self.is_plain();
        for (i, arg) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            if plain {
                f.write_str(arg)?;
            } else {
                write!(f, "{arg:?}")?;
            }
        }
        Ok(())
    }
}

/// Transport protocol of a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// A port from 1 to 65535, digits only, no leading zero (no YAML octal or hex
/// surprises).
fn parse_port(text: &str) -> Option<u16> {
    let digits = !text.is_empty()
        && text.len() <= 5
        && text.bytes().all(|b| b.is_ascii_digit())
        && !text.starts_with('0');
    if !digits {
        return None;
    }
    text.parse::<u16>().ok().filter(|p| *p != 0)
}

/// Splits an optional `/tcp` or `/udp`.
fn split_proto(text: &str) -> Option<(&str, Proto)> {
    match text.rsplit_once('/') {
        None => Some((text, Proto::Tcp)),
        Some((rest, "tcp")) => Some((rest, Proto::Tcp)),
        Some((rest, "udp")) => Some((rest, Proto::Udp)),
        Some(_) => None,
    }
}

/// A port the app listens on: `5000` (TCP), `5000/tcp` or `5353/udp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Listen {
    pub port: u16,
    pub proto: Proto,
}

impl Listen {
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let parsed = split_proto(text).and_then(|(port, proto)| Some((parse_port(port)?, proto)));
        match parsed {
            Some((port, proto)) => Ok(Listen { port, proto }),
            None => invalid(
                format!("{} is not a port.", quote(text)),
                "Write a port number from 1 to 65535, optionally followed by /tcp or /udp.",
            ),
        }
    }
}

impl fmt::Display for Listen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.proto {
            Proto::Tcp => write!(f, "{}", self.port),
            Proto::Udp => write!(f, "{}/udp", self.port),
        }
    }
}

/// Destination host of an egress entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Host {
    /// A full domain name, lowercase, at least two labels, no wildcard.
    Domain(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl Host {
    fn parse_domain(text: &str) -> Option<Host> {
        if text.is_empty() || text.len() > 253 {
            return None;
        }
        let labels: Vec<&str> = text.split('.').collect();
        if labels.len() < 2 {
            return None;
        }
        let labels_ok = labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        });
        let last_numeric = labels
            .last()
            .is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()));
        (labels_ok && !last_numeric).then(|| Host::Domain(text.to_string()))
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Domain(name) => f.write_str(name),
            Host::Ipv4(ip) => write!(f, "{ip}"),
            Host::Ipv6(ip) => write!(f, "[{ip}]"),
        }
    }
}

/// An allowed outbound destination: `<host>:<port>`, optionally followed by
/// `/udp` (TCP otherwise). The host is a lowercase domain name
/// (`api.stripe.com`), an IPv4 address (`10.0.0.5`) or an IPv6 address in
/// brackets (`[2001:db8::1]`). No wildcards; the port is required. The network
/// module resolves domains through the project DNS (NET-5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Egress {
    pub host: Host,
    pub port: u16,
    pub proto: Proto,
}

impl Egress {
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let fail = || {
            invalid(
                format!("{} is not a destination.", quote(text)),
                "Write a lowercase domain name or an IP address, a colon and a port, for example api.stripe.com:443.",
            )
        };
        let Some((rest, proto)) = split_proto(text) else {
            return fail();
        };
        let Some((host, port)) = rest.rsplit_once(':') else {
            return fail();
        };
        let Some(port) = parse_port(port) else {
            return fail();
        };
        let host = if let Some(inner) = host.strip_prefix('[') {
            match inner
                .strip_suffix(']')
                .and_then(|ip| ip.parse::<Ipv6Addr>().ok())
            {
                Some(ip) => Host::Ipv6(ip),
                None => return fail(),
            }
        } else if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
            // std refuses leading zeros, so 010.0.0.1 is not read as octal
            match host.parse::<Ipv4Addr>() {
                Ok(ip) => Host::Ipv4(ip),
                Err(_) => return fail(),
            }
        } else {
            match Host::parse_domain(host) {
                Some(domain) => domain,
                None => return fail(),
            }
        };
        Ok(Egress { host, port, proto })
    }
}

impl fmt::Display for Egress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)?;
        if self.proto == Proto::Udp {
            f.write_str("/udp")?;
        }
        Ok(())
    }
}

/// A file or folder inside the app folder that the app may write and that is
/// kept between runs. Written `./data` (the canonical form); `data` and
/// `data/` are read as the same. Absolute paths, `~`, `..` and the app folder
/// itself (`.`) are refused. Each part: letters, digits and `. _ @ + -`, not
/// starting with `-`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WritePath(Vec<String>);

impl WritePath {
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        if text.len() > MAX_PATH_BYTES {
            return invalid(
                format!("The path is longer than {MAX_PATH_BYTES} characters."),
                "Use a shorter folder name.",
            );
        }
        if text.starts_with('/') || text.starts_with('~') {
            return invalid(
                format!("{} is outside the app folder.", quote(text)),
                "Write a path inside the app folder, for example ./data.",
            );
        }
        let mut parts = Vec::new();
        for part in text.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    return invalid(
                        format!("{} leaves the app folder.", quote(text)),
                        "Write a path inside the app folder, without \"..\".",
                    )
                }
                p if !p.starts_with('-') && all_in(p, "._@+-") => parts.push(p.to_string()),
                _ => {
                    return invalid(
                        format!(
                            "{} has characters glassbox does not accept in a path.",
                            quote(text)
                        ),
                        "Use letters, digits and . _ @ + - in folder names.",
                    )
                }
            }
        }
        if parts.is_empty() {
            return invalid(
                "The whole app folder cannot be declared writable.",
                "Name the folder or file the app writes, for example ./data.",
            );
        }
        if parts.len() > MAX_PATH_PARTS {
            return invalid(
                format!("The path has more than {MAX_PATH_PARTS} parts."),
                "Use a shorter path.",
            );
        }
        Ok(WritePath(parts))
    }
    /// The path parts below the app folder.
    pub fn parts(&self) -> &[String] {
        &self.0
    }
}

impl fmt::Display for WritePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "./{}", self.0.join("/"))
    }
}

/// The health check.
///
/// - `GET /healthz`: an HTTP GET to the app's only TCP port in `listens`;
///   any 2xx or 3xx answer is healthy.
/// - `GET :8080/healthz`: the same on a named TCP port, which must be in
///   `listens`. Needed when the app listens on several TCP ports.
/// - `TCP 5432`: a TCP connection to that port opens. The port must be in
///   `listens`.
///
/// The path: starts with `/`, up to 512 characters from letters, digits and
/// `. _ ~ / ? = & % + , : @ -`; `%` must start a `%XX` escape.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Health {
    Http { port: Option<u16>, path: String },
    Tcp { port: u16 },
}

impl Health {
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let fix = "Write GET /path, GET :port/path or TCP port, for example GET /healthz.";
        if let Some(target) = text.strip_prefix("GET ") {
            let (port, path) = match target.strip_prefix(':') {
                Some(rest) => {
                    let split = rest.find('/').unwrap_or(rest.len());
                    let (port, path) = rest.split_at(split);
                    match parse_port(port) {
                        Some(port) => (Some(port), path),
                        None => return invalid(format!("{} is not a port.", quote(port)), fix),
                    }
                }
                None => (None, target),
            };
            if !health_path(path) {
                return invalid(
                    format!(
                        "{} is not a path glassbox accepts for a health check.",
                        quote(path)
                    ),
                    "Start the path with / and use letters, digits and . _ ~ / ? = & % + , : @ -.",
                );
            }
            return Ok(Health::Http {
                port,
                path: path.to_string(),
            });
        }
        if let Some(port) = text.strip_prefix("TCP ") {
            return match parse_port(port) {
                Some(port) => Ok(Health::Tcp { port }),
                None => invalid(format!("{} is not a port.", quote(port)), fix),
            };
        }
        invalid(
            format!("{} is not a health check glassbox knows.", quote(text)),
            fix,
        )
    }

    /// The TCP port checked, given the spec's `listens`. `None` when it cannot
    /// be decided (no port named and not exactly one TCP port listened on).
    pub fn port(&self, listens: &[Listen]) -> Option<u16> {
        match self {
            Health::Http {
                port: Some(port), ..
            }
            | Health::Tcp { port } => Some(*port),
            Health::Http { port: None, .. } => {
                let mut tcp = listens.iter().filter(|l| l.proto == Proto::Tcp);
                match (tcp.next(), tcp.next()) {
                    (Some(only), None) => Some(only.port),
                    _ => None,
                }
            }
        }
    }
}

fn health_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() > MAX_HEALTH_PATH || !all_in(path, "._~/?=&%+,:@-") {
        return false;
    }
    let bytes = path.as_bytes();
    bytes.iter().enumerate().all(|(i, b)| {
        *b != b'%'
            || (i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit())
    })
}

impl fmt::Display for Health {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Health::Http { port: None, path } => write!(f, "GET {path}"),
            Health::Http {
                port: Some(port),
                path,
            } => write!(f, "GET :{port}{path}"),
            Health::Tcp { port } => write!(f, "TCP {port}"),
        }
    }
}

/// What the last run used. These are measurements, not limits.
///
/// - `memory_peak`: bytes, written as digits with an optional binary unit
///   `K`, `M`, `G` or `T` (1024-based, as cgroups count): `142M`.
/// - `cpu_avg`: average number of CPUs used, a decimal with at most three
///   places: `0.08`. Kept in thousandths.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Resources {
    pub memory_peak: Option<u64>,
    pub cpu_avg_milli: Option<u32>,
}

impl Resources {
    pub fn is_empty(&self) -> bool {
        self.memory_peak.is_none() && self.cpu_avg_milli.is_none()
    }

    pub fn parse_memory(text: &str) -> Result<u64, Invalid> {
        let fail = || {
            invalid(
                format!("{} is not an amount of memory.", quote(text)),
                "Write a whole number of bytes, optionally followed by K, M, G or T, for example 142M.",
            )
        };
        let (digits, shift) = match text.as_bytes().last() {
            Some(b'K') => (&text[..text.len() - 1], 10),
            Some(b'M') => (&text[..text.len() - 1], 20),
            Some(b'G') => (&text[..text.len() - 1], 30),
            Some(b'T') => (&text[..text.len() - 1], 40),
            _ => (text, 0),
        };
        let ok = !digits.is_empty()
            && digits.len() <= 20
            && digits.bytes().all(|b| b.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'));
        if !ok {
            return fail();
        }
        match digits
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(1u64 << shift))
        {
            Some(bytes) => Ok(bytes),
            None => fail(),
        }
    }

    pub fn format_memory(bytes: u64) -> String {
        for (unit, shift) in [("T", 40), ("G", 30), ("M", 20), ("K", 10)] {
            let size = 1u64 << shift;
            if bytes != 0 && bytes.is_multiple_of(size) {
                return format!("{}{unit}", bytes / size);
            }
        }
        bytes.to_string()
    }

    pub fn parse_cpu(text: &str) -> Result<u32, Invalid> {
        let fail = || {
            invalid(
                format!("{} is not an average CPU use.", quote(text)),
                "Write a decimal number of CPUs with at most three places, for example 0.08.",
            )
        };
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let ok = !whole.is_empty()
            && whole.len() <= 4
            && whole.bytes().all(|b| b.is_ascii_digit())
            && (whole == "0" || !whole.starts_with('0'))
            && fraction.len() <= 3
            && fraction.bytes().all(|b| b.is_ascii_digit())
            && !(text.contains('.') && fraction.is_empty());
        if !ok {
            return fail();
        }
        let whole: u32 = match whole.parse() {
            Ok(n) => n,
            Err(_) => return fail(),
        };
        let mut milli = 0u32;
        for (i, digit) in fraction.bytes().enumerate() {
            milli += u32::from(digit - b'0') * [100, 10, 1][i];
        }
        Ok(whole * 1000 + milli)
    }

    pub fn format_cpu(milli: u32) -> String {
        let whole = milli / 1000;
        let fraction = milli % 1000;
        if fraction == 0 {
            return whole.to_string();
        }
        let digits = format!("{fraction:03}");
        format!("{whole}.{}", digits.trim_end_matches('0'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad<T: fmt::Debug>(r: Result<T, Invalid>) -> Invalid {
        match r {
            Ok(v) => panic!("accepted: {v:?}"),
            Err(e) => e,
        }
    }

    #[test]
    fn app_names() {
        assert!(AppName::parse("api").is_ok());
        assert!(AppName::parse("web-2").is_ok());
        for name in ["", "-x", "Api", "a_b", "a.b", "a b", &"a".repeat(41), "ä"] {
            bad(AppName::parse(name));
        }
    }

    #[test]
    fn arch_names() {
        assert_eq!(Arch::parse("x86_64").unwrap(), Arch::X86_64);
        assert_eq!(Arch::parse("aarch64").unwrap(), Arch::Aarch64);
        assert!(bad(Arch::parse("amd64")).fix.contains("x86_64"));
        assert!(bad(Arch::parse("arm64")).fix.contains("aarch64"));
        bad(Arch::parse("riscv64"));
        bad(Arch::parse("X86_64"));
    }

    #[test]
    fn versions_are_kept_exactly() {
        for v in [
            "3.10",
            "3.1",
            "010",
            "3.12.7",
            "2024a",
            "1:2.3-4ubuntu1~22.04",
            "1.0.0-rc.1+build.5",
            "v0.0.0-20240101120000-abcdef123456",
            "1.0-SNAPSHOT",
            "22.0.0",
        ] {
            assert_eq!(Version::parse(v).unwrap().as_str(), v);
        }
        assert_ne!(
            Version::parse("3.10").unwrap(),
            Version::parse("3.1").unwrap()
        );
    }

    #[test]
    fn version_ranges_and_odd_text_are_refused() {
        for v in [
            "", "^1.2", "~1.2", ">=1.0", "1.*", "*", "1.x", "1.2.X", "latest", "LATEST", "1.0 ",
            " 1.0", "1 2", "1.0\n", "1,2", "1|2", "=1.0", "v1;rm", "1.0$", "é",
        ] {
            bad(Version::parse(v));
        }
        bad(Version::parse(&"1".repeat(MAX_VERSION + 1)));
        assert!(Version::parse(&"1".repeat(MAX_VERSION)).is_ok());
    }

    #[test]
    fn runtime_and_package_names() {
        assert!(RuntimeName::parse("python").is_ok());
        for name in ["", "Python", "1py", "py thon", "py.thon", &"a".repeat(33)] {
            bad(RuntimeName::parse(name));
        }
        for name in [
            "flask",
            "Flask_SQLAlchemy",
            "zope.interface",
            "@types/node",
            "github.com/gin-gonic/gin",
            "org.slf4j:slf4j-api",
            "c++utils",
        ] {
            assert!(PackageName::parse(name).is_ok(), "{name}");
        }
        for name in [
            "", "-x", ".x", "/x", "x/", "a//b", "a/../b", "a/./b", "x y", "x\"", "x;y", "x\n",
            "x$", "x\\y",
        ] {
            bad(PackageName::parse(name));
        }
        bad(PackageName::parse(&"a".repeat(MAX_PACKAGE_NAME + 1)));
    }

    #[test]
    fn system_entries() {
        let p = SystemPackage::parse("openssl 3.0.13").unwrap();
        assert_eq!((p.name(), p.version().as_str()), ("openssl", "3.0.13"));
        let p = SystemPackage::parse("libc6:amd64   2.39-0ubuntu8.3").unwrap();
        assert_eq!(p.to_string(), "libc6:amd64 2.39-0ubuntu8.3");
        for entry in [
            "openssl",
            "openssl 3.0 extra",
            "openssl\t3.0",
            "openssl 3.0\n",
            " 3.0",
            "-x 1",
            "open$ssl 1",
            "openssl >=3",
            "",
        ] {
            bad(SystemPackage::parse(entry));
        }
    }

    #[test]
    fn distro() {
        let d = Distro::parse("ubuntu 24.04").unwrap();
        assert_eq!((d.id(), d.version().as_str()), ("ubuntu", "24.04"));
        assert_eq!(d.to_string(), "ubuntu 24.04");
        for text in [
            "ubuntu",
            "Ubuntu 24.04",
            "ubuntu 24.04 lts",
            "ub;untu 1",
            "",
        ] {
            bad(Distro::parse(text));
        }
    }

    #[test]
    fn command_text_form() {
        let c = Command::parse("gunicorn app:app -b 0.0.0.0:5000").unwrap();
        assert_eq!(c.args(), ["gunicorn", "app:app", "-b", "0.0.0.0:5000"]);
        assert_eq!(c.program(), "gunicorn");
        assert!(c.is_plain());
        let c = Command::parse("  node   server.js  --port=3000 ").unwrap();
        assert_eq!(c.args(), ["node", "server.js", "--port=3000"]);
        assert!(Command::parse("/app/.venv/bin/python -m app").is_ok());
        assert!(Command::parse("./run.sh").is_ok());
    }

    #[test]
    fn command_text_form_refuses_shell_syntax() {
        for text in [
            "",
            "   ",
            "python app.py && rm x",
            "python app.py; rm x",
            "python app.py | tee",
            "python app.py > out",
            "python $APP",
            "python `id`",
            "python 'app.py'",
            "python \"app.py\"",
            "python *.py",
            "python ~/app.py",
            "python app.py # comment",
            "python app.py &",
            "python\tapp.py",
            "python\napp.py",
            "(python)",
            "python {a,b}",
            "python a\\ b",
            "PORT=5000 python app.py",
            "-x",
            "python é",
        ] {
            bad(Command::parse(text));
        }
    }

    #[test]
    fn command_list_form() {
        let args = vec![
            "python".into(),
            "-c".into(),
            "print('hi')".into(),
            String::new(),
        ];
        let c = Command::from_args(args.clone()).unwrap();
        assert_eq!(c.args(), args.as_slice());
        assert!(!c.is_plain());
        bad(Command::from_args(vec![]));
        bad(Command::from_args(vec![String::new()]));
        bad(Command::from_args(vec!["-c".into()]));
        bad(Command::from_args(vec!["A=1".into()]));
        bad(Command::from_args(vec!["sh".into(), "a\nb".into()]));
        bad(Command::from_args(vec!["sh".into(), "a\0b".into()]));
        bad(Command::from_args(vec!["sh".into(), "\u{202e}".into()]));
        bad(Command::from_args(vec!["sh".into(); MAX_ARGS + 1]));
        bad(Command::from_args(vec![
            "sh".into(),
            "x".repeat(MAX_ARG_BYTES + 1),
        ]));
        let many = vec!["x".repeat(MAX_ARG_BYTES); MAX_RUN_BYTES / MAX_ARG_BYTES + 1];
        bad(Command::from_args(many));
    }

    #[test]
    fn listens() {
        assert_eq!(
            Listen::parse("5000").unwrap(),
            Listen {
                port: 5000,
                proto: Proto::Tcp
            }
        );
        assert_eq!(Listen::parse("5000/tcp").unwrap().to_string(), "5000");
        assert_eq!(Listen::parse("5353/udp").unwrap().to_string(), "5353/udp");
        assert_eq!(Listen::parse("65535").unwrap().port, 65535);
        for text in [
            "",
            "0",
            "65536",
            "05000",
            "0x50",
            "+80",
            "-1",
            "80.0",
            "80/sctp",
            "80/",
            "/udp",
            "1e3",
            "8 0",
            "99999999999",
        ] {
            bad(Listen::parse(text));
        }
    }

    #[test]
    fn egress_forms() {
        let e = Egress::parse("api.stripe.com:443").unwrap();
        assert_eq!(e.host, Host::Domain("api.stripe.com".into()));
        assert_eq!((e.port, e.proto), (443, Proto::Tcp));
        assert_eq!(
            Egress::parse("10.0.0.5:5432").unwrap().host,
            Host::Ipv4(Ipv4Addr::new(10, 0, 0, 5))
        );
        let e = Egress::parse("[2001:db8::1]:443").unwrap();
        assert_eq!(e.to_string(), "[2001:db8::1]:443");
        let e = Egress::parse("dns.example.org:853/udp").unwrap();
        assert_eq!(e.to_string(), "dns.example.org:853/udp");
        assert_eq!(
            Egress::parse("x-1.b2.io:80").unwrap().to_string(),
            "x-1.b2.io:80"
        );
    }

    #[test]
    fn egress_refuses_vague_or_odd_destinations() {
        for text in [
            "",
            "api.stripe.com",
            "api.stripe.com:",
            "api.stripe.com:0",
            "api.stripe.com:https",
            "API.stripe.com:443",
            "*.stripe.com:443",
            "localhost:80",
            "stripe:443",
            "-a.com:443",
            "a-.com:443",
            "a..com:443",
            ".a.com:443",
            "a.com.:443",
            "a.123:443",
            "1.2.3:80",
            "010.0.0.1:80",
            "256.0.0.1:80",
            "2001:db8::1:443",
            "[2001:db8::1:443",
            "[nothex]:443",
            "a_b.com:443",
            "http://a.com:443",
            "a.com:443/sctp",
            "a.com:443 ",
            "user@a.com:443",
            "xn--bcher-kva.ch:443/udp/udp",
        ] {
            bad(Egress::parse(text));
        }
        let long = format!("{}.com:443", "a".repeat(64));
        bad(Egress::parse(&long));
        assert!(Egress::parse("xn--bcher-kva.ch:443").is_ok());
    }

    #[test]
    fn write_paths() {
        for (text, canonical) in [
            ("./data", "./data"),
            ("data", "./data"),
            ("data/", "./data"),
            ("./data/uploads", "./data/uploads"),
            ("./a/./b", "./a/b"),
            ("app.db", "./app.db"),
            (".cache", "./.cache"),
        ] {
            assert_eq!(WritePath::parse(text).unwrap().to_string(), canonical);
        }
        assert_eq!(
            WritePath::parse("data").unwrap(),
            WritePath::parse("./data/").unwrap()
        );
        for text in [
            "",
            ".",
            "./",
            "/data",
            "/",
            "~/data",
            "~",
            "../data",
            "data/../..",
            "./a/../b",
            "data dir",
            "-rf",
            "./-x",
            "a\nb",
            "a\\b",
            "a*",
            "$HOME",
        ] {
            bad(WritePath::parse(text));
        }
        bad(WritePath::parse(&"a/".repeat(MAX_PATH_PARTS + 1)));
        bad(WritePath::parse(&"a".repeat(MAX_PATH_BYTES + 1)));
    }

    #[test]
    fn health_forms() {
        let h = Health::parse("GET /healthz").unwrap();
        assert_eq!(
            h,
            Health::Http {
                port: None,
                path: "/healthz".into()
            }
        );
        assert_eq!(h.to_string(), "GET /healthz");
        let h = Health::parse("GET :8080/ready?full=1&x=%2F").unwrap();
        assert_eq!(h.to_string(), "GET :8080/ready?full=1&x=%2F");
        assert_eq!(h.port(&[]), Some(8080));
        assert_eq!(
            Health::parse("TCP 5432").unwrap(),
            Health::Tcp { port: 5432 }
        );
        let one = [
            Listen::parse("5000").unwrap(),
            Listen::parse("53/udp").unwrap(),
        ];
        assert_eq!(Health::parse("GET /").unwrap().port(&one), Some(5000));
        let two = [
            Listen::parse("5000").unwrap(),
            Listen::parse("5001").unwrap(),
        ];
        assert_eq!(Health::parse("GET /").unwrap().port(&two), None);
        assert_eq!(Health::parse("GET /").unwrap().port(&[]), None);
    }

    #[test]
    fn health_refuses_other_forms() {
        for text in [
            "",
            "GET",
            "GET ",
            "get /healthz",
            "POST /healthz",
            "GET healthz",
            "GET  /healthz",
            "GET /health z",
            "GET /a\"b",
            "GET /a<b>",
            "GET /%",
            "GET /%2",
            "GET /%zz",
            "GET :0/x",
            "GET :99999/x",
            "GET :/x",
            "GET :80",
            "GET http://a.com/",
            "TCP",
            "TCP 0",
            "TCP 80 ",
            "curl localhost",
            "GET /x\n",
        ] {
            bad(Health::parse(text));
        }
        bad(Health::parse(&format!(
            "GET /{}",
            "a".repeat(MAX_HEALTH_PATH)
        )));
    }

    #[test]
    fn memory_amounts() {
        assert_eq!(Resources::parse_memory("142M").unwrap(), 142 << 20);
        assert_eq!(Resources::parse_memory("0").unwrap(), 0);
        assert_eq!(Resources::parse_memory("1023").unwrap(), 1023);
        assert_eq!(Resources::parse_memory("2G").unwrap(), 2 << 30);
        assert_eq!(Resources::format_memory(142 << 20), "142M");
        assert_eq!(Resources::format_memory(1536 << 10), "1536K");
        assert_eq!(Resources::format_memory(1000), "1000");
        assert_eq!(Resources::format_memory(0), "0");
        for text in [
            "",
            "M",
            "142MB",
            "142m",
            "142 M",
            "-1",
            "1.5G",
            "0142M",
            "99999999999T",
            "18446744073709551616",
        ] {
            bad(Resources::parse_memory(text));
        }
    }

    #[test]
    fn cpu_amounts() {
        assert_eq!(Resources::parse_cpu("0.08").unwrap(), 80);
        assert_eq!(Resources::parse_cpu("1").unwrap(), 1000);
        assert_eq!(Resources::parse_cpu("2.5").unwrap(), 2500);
        assert_eq!(Resources::parse_cpu("0.125").unwrap(), 125);
        assert_eq!(Resources::format_cpu(80), "0.08");
        assert_eq!(Resources::format_cpu(1000), "1");
        assert_eq!(Resources::format_cpu(2500), "2.5");
        assert_eq!(Resources::format_cpu(125), "0.125");
        assert_eq!(Resources::format_cpu(0), "0");
        for text in [
            "", ".5", "1.", "0.0001", "-1", "1e2", "01", "1,5", "99999", "0x1",
        ] {
            bad(Resources::parse_cpu(text));
        }
        assert_eq!(Resources::parse_cpu("9999.999").unwrap(), 9_999_999);
    }
}
