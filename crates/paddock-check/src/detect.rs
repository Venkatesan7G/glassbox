//! Finds out how to run a project: runtime, start command, port and what the
//! box needs from the machine (USE-1), with a check line per finding
//! (DESIGN §11.4).

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use paddock_api::{util, Limits, RestartPolicy, RunSpec};

use crate::{app, package_installed, tool_output, Line, Status};

/// Files larger than this are not scanned for ports or entry points.
const SCAN_LIMIT: u64 = 512 * 1024;
const WALK_LIMIT: usize = 20_000;

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Command given by the user, replacing the detected one.
    pub command: Option<Vec<String>>,
    pub limits: Limits,
}

#[derive(Debug)]
pub struct Detection {
    /// What to ask the core to run. `command` is empty when nothing runnable
    /// was found; the failing lines say why.
    pub spec: RunSpec,
    pub lines: Vec<Line>,
}

impl Detection {
    pub fn runnable(&self) -> bool {
        !self.spec.command.is_empty() && self.lines.iter().all(|l| l.status != Status::Fail)
    }

    pub(crate) fn ok(&mut self, message: impl Into<String>) {
        self.lines.push(Line::ok(message));
    }

    pub(crate) fn warn(&mut self, message: impl Into<String>, fix: impl Into<String>) {
        let (message, fix) = (message.into(), fix.into());
        self.spec.warnings.push((message.clone(), fix.clone()));
        self.lines.push(Line::warn(message, fix));
    }

    pub(crate) fn fail(&mut self, message: impl Into<String>, fix: impl Into<String>) {
        self.lines.push(Line::fail(message, fix));
    }

    pub(crate) fn program(&mut self, name: &str) {
        push_unique(&mut self.spec.programs, name.to_string());
    }

    pub(crate) fn package(&mut self, name: &str) {
        push_unique(&mut self.spec.packages, name.to_string());
    }

    pub(crate) fn env(&mut self, key: &str, value: impl Into<String>) {
        self.spec.env.retain(|(k, _)| k != key);
        self.spec.env.push((key.to_string(), value.into()));
    }
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn shell(script: String) -> Vec<String> {
    vec!["sh".into(), "-c".into(), script]
}

/// The text of a file if it exists and is small enough to scan.
pub(crate) fn read_text(path: &Path) -> io::Result<Option<String>> {
    let file = match crate::elf::open_regular(path) {
        Ok(Some(f)) => f,
        Ok(None) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("cannot read {}: {e}", path.display()),
            ))
        }
    };
    let mut data = Vec::new();
    file.take(SCAN_LIMIT).read_to_end(&mut data)?;
    Ok(Some(String::from_utf8_lossy(&data).into_owned()))
}

/// Files under `root`, relative to it, to a limited depth and count. Symbolic
/// links are not followed.
pub(crate) fn walk(root: &Path, depth: usize, skip: &[&str]) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0)];
    while let Some((dir, level)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            // A folder the user cannot read will also stop the copy, with its
            // own message.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() {
                let name = entry.file_name();
                if level < depth && !skip.iter().any(|s| name == OsStr::new(s)) {
                    stack.push((path, level + 1));
                }
            } else if kind.is_file() {
                if let Ok(relative) = path.strip_prefix(root) {
                    out.push(relative.to_path_buf());
                }
                if out.len() >= WALK_LIMIT {
                    return Ok(out);
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Looks for the port a program listens on.
pub fn find_port(text: &str) -> Option<u16> {
    const MARKERS: [&str; 12] = [
        "--bind 0.0.0.0:",
        "0.0.0.0:",
        "127.0.0.1:",
        "--port=",
        "--port ",
        "ServerSocket(",
        "InetSocketAddress(",
        ".listen(",
        "port=",
        "PORT = ",
        "port: ",
        "Addr(\":",
    ];
    // `":8080"` as used by Go servers.
    let quoted = text.match_indices("\":").find_map(|(i, _)| {
        let rest = &text[i + 2..];
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        (rest[digits.len()..].starts_with('"'))
            .then(|| digits.parse::<u16>().ok())
            .flatten()
    });
    MARKERS
        .iter()
        .find_map(|marker| {
            text.match_indices(marker).find_map(|(i, _)| {
                // Skip over `process.env.PORT || ` and similar up to a number
                // on the same line.
                let rest = &text[i + marker.len()..];
                let line = rest.split(['\n', ';', ')']).next().unwrap_or("");
                let start = line.find(|c: char| c.is_ascii_digit())?;
                if start > 40 {
                    return None;
                }
                let digits: String = line[start..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                digits.parse::<u16>().ok().filter(|p| *p >= 80)
            })
        })
        .or(quoted)
        .filter(|p| *p != 0)
}

pub(crate) fn tool_version(program: &str, args: &[&str]) -> io::Result<String> {
    let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    let text = String::from_utf8_lossy(&tool_output(program, &args)?).into_owned();
    text.split_whitespace()
        .map(|word| {
            word.trim_start_matches("go")
                .trim_start_matches('v')
                .trim_matches('"')
        })
        .find(|word| word.starts_with(|c: char| c.is_ascii_digit()) && word.contains('.'))
        .map(str::to_string)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("{program}: no version")))
}

/// Reports whether a program from the machine is available.
pub(crate) fn need_program(
    d: &mut Detection,
    label: &str,
    program: &str,
    args: &[&str],
    package: &str,
) -> Option<String> {
    d.program(program);
    match tool_version(program, args) {
        Ok(version) => {
            d.ok(format!("{label} {version} is installed"));
            Some(version)
        }
        Err(e) => {
            d.fail(
                format!("{label} is needed but not usable: {e}"),
                format!("Install it, for example: sudo apt install {package}"),
            );
            None
        }
    }
}

/// Examines `path`, a project folder or a single file.
pub fn detect(path: &Path, options: &Options) -> io::Result<Detection> {
    let source = fs::canonicalize(path)
        .map_err(|e| io::Error::new(e.kind(), format!("cannot open {}: {e}", path.display())))?;
    let source_text = source.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path contains characters glassbox cannot handle",
        )
    })?;
    let stem = if source.is_dir() {
        source.file_name()
    } else {
        source.file_stem()
    };
    let name = util::slug(&stem.map_or_else(String::new, |s| s.to_string_lossy().into_owned()));
    let mut d = Detection {
        spec: RunSpec {
            name,
            project: "default".into(),
            source: source_text.to_string(),
            command: Vec::new(),
            programs: Vec::new(),
            packages: Vec::new(),
            libraries: Vec::new(),
            env: Vec::new(),
            port: None,
            restart: RestartPolicy::OnFailure,
            limits: options.limits,
            untrusted: false,
            detected: String::new(),
            warnings: Vec::new(),
            project_file: None,
            answers: Vec::new(),
            same_as: None,
            build: None,
            builds_for: None,
        },
        lines: Vec::new(),
    };

    if source.is_dir() {
        detect_folder(&source, &mut d)?;
    } else {
        detect_file(&source, &mut d)?;
    }

    if let Some(command) = &options.command {
        // The user's command replaces ours, so "nothing to run" is settled.
        d.lines.retain(|l| l.message != NOTHING_FOUND);
        if let Some(first) = command.first() {
            if !first.contains('/') && first != "sh" {
                d.program(first);
            }
            if first.starts_with("python3") {
                app::python_packages(&mut d);
            }
        }
        d.spec.command = command.clone();
        if d.spec.detected.is_empty() {
            d.spec.detected = "your own command".into();
        }
    }
    if source.is_dir() {
        if let Some(word) = start_program(&d.spec.command) {
            app::command_program(&source, &word, &mut d)?;
        }
    }
    if source.join("glassbox.spec").is_file() {
        d.ok(
            "A glassbox.spec file is present (it is not used yet: specs arrive in a later version)",
        );
    }
    if let Some(port) = d.spec.port {
        d.env("PORT", port.to_string());
        d.spec.detected.push_str(&format!(", port {port}"));
    }
    Ok(d)
}

const NOTHING_FOUND: &str = "Could not tell how to run this folder";

/// The program a start command runs first: its first word, or for
/// `sh -c '<script>'` the first word of the script, after variable settings
/// and `exec`.
pub(crate) fn start_program(command: &[String]) -> Option<String> {
    let first = command.first()?;
    if (first == "sh" || first == "bash") && command.get(1).map(String::as_str) == Some("-c") {
        return script_program(command.get(2)?);
    }
    Some(first.clone())
}

pub(crate) fn script_program(script: &str) -> Option<String> {
    script
        .split_whitespace()
        .find(|w| *w != "exec" && !(w.contains('=') && !w.starts_with('=')))
        .map(|w| w.trim_matches(['\'', '"']).to_string())
}

fn detect_folder(dir: &Path, d: &mut Detection) -> io::Result<()> {
    let procfile = read_text(&dir.join("Procfile"))?.and_then(|text| {
        text.lines()
            .find_map(|l| l.strip_prefix("web:"))
            .map(|c| c.trim().to_string())
    });
    let files = walk(dir, 0, &[])?;
    let has = |name: &str| dir.join(name).is_file();
    let any_ext = |ext: &str| files.iter().any(|f| f.extension() == Some(OsStr::new(ext)));
    let jar = app::find_jar(dir)?;

    if has("go.mod") {
        app::go(dir, d)?;
    } else if has("package.json") {
        app::node(dir, d)?;
    } else if has("pyproject.toml") || has("requirements.txt") || any_ext("py") {
        app::python(dir, None, d)?;
    } else if has("pom.xml") || has("build.gradle") || has("build.gradle.kts") || jar.is_some() {
        app::java_project(dir, jar, d)?;
    } else if !walk(dir, 6, &[".git", "target", "build"])?
        .iter()
        .any(|f| f.extension() == Some(OsStr::new("java")))
    {
        if any_ext("js") {
            app::node(dir, d)?;
        }
    } else {
        app::java_sources(dir, d)?;
    }

    if let Some(command) = procfile {
        d.lines.retain(|l| l.message != NOTHING_FOUND);
        d.ok(format!("Procfile start command: {command}"));
        d.spec.port = find_port(&command).or(d.spec.port);
        d.spec.command = shell(command);
        if d.spec.detected.is_empty() {
            d.spec.detected = "Procfile".into();
        }
    }
    if d.spec.command.is_empty() && d.lines.iter().all(|l| l.status != Status::Fail) {
        d.fail(
            NOTHING_FOUND,
            "Tell glassbox the command: glassbox run . -- <program> <arguments>",
        );
    }
    Ok(())
}

fn detect_file(file: &Path, d: &mut Detection) -> io::Result<()> {
    let name = file
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unusable file name"))?
        .to_string();
    let inside = format!("/app/{name}");
    match file.extension().and_then(OsStr::to_str) {
        Some("py") => app::python(file.parent().unwrap_or(Path::new("/")), Some(&name), d)?,
        Some("js" | "mjs" | "cjs") => {
            if need_program(d, "Node.js", "node", &["--version"], "nodejs").is_some() {
                app::node_environment(d);
                d.spec.command = vec!["node".into(), inside];
                d.spec.port = read_text(file)?.and_then(|t| find_port(&t));
                d.spec.detected = "Node.js".into();
            }
        }
        Some("sh") => {
            d.spec.command = strings(&["sh", &inside]);
            d.spec.detected = "shell script".into();
            d.ok("Shell script");
        }
        Some("jar") => {
            d.spec.untrusted = true;
            app::jar(file, &inside, d)?;
        }
        _ if crate::elf::is_elf(file)? => {
            d.spec.untrusted = true;
            app::binary(file, &inside, d)?;
            let others = match file.parent().map(fs::read_dir) {
                Some(Ok(entries)) => entries.filter(|e| e.is_ok()).count().saturating_sub(1),
                _ => 0,
            };
            if others > 0 {
                let folder = file.parent().unwrap_or(Path::new("."));
                d.warn(
                    format!(
                        "Only {name} is put in the box, not the {others} other files in its folder"
                    ),
                    format!(
                        "If it needs them, run the folder instead: glassbox run {} -- ./{name}",
                        folder.display()
                    ),
                );
            }
        }
        _ => d.fail(
            format!("{name} is not a kind of file glassbox knows how to run"),
            "Point at a project folder, a program, a .jar, .py, .js or .sh file",
        ),
    }
    Ok(())
}

/// Whether a Debian package is installed, turned into a check line on error.
pub(crate) fn installed(d: &mut Detection, package: &str) -> bool {
    match package_installed(package) {
        Ok(v) => v,
        Err(e) => {
            d.warn(
                format!("Could not ask whether {package} is installed: {e}"),
                "Check that dpkg works on this machine",
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `f` on a thread and fails when it has not returned in time.
    fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(f()));
        wait.recv_timeout(std::time::Duration::from_secs(5))
            .expect("did not return: it hangs")
    }

    #[test]
    fn a_fifo_named_like_a_project_file_does_not_hang_the_check() {
        // Code review 15: opening a FIFO waits for a writer for ever.
        let dir =
            std::env::temp_dir().join(format!("glassbox-fifo-{}", util::random_id(6).unwrap()));
        fs::create_dir_all(&dir).unwrap();
        for name in ["Procfile", "package.json", "app.py", "tool"] {
            let path = std::ffi::CString::new(dir.join(name).to_str().unwrap()).unwrap();
            // SAFETY: a valid path.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        }
        let procfile = dir.join("Procfile");
        assert!(within(move || read_text(&procfile).unwrap()).is_none());
        let tool = dir.join("tool");
        assert!(!within(move || crate::elf::is_elf(&tool).unwrap()));
        let tool = dir.join("tool");
        assert!(within(move || crate::elf::read(&tool)).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn finds_ports() {
        for (text, port) in [
            ("app.run(host='0.0.0.0', port=8000)", 8000),
            ("server.listen(3000, () => {})", 3000),
            ("app.listen(process.env.PORT || 4000)", 4000),
            ("http.ListenAndServe(\":8080\", nil)", 8080),
            ("new ServerSocket(9000)", 9000),
            ("gunicorn app:app -b 0.0.0.0:5001", 5001),
            ("HttpServer.create(new InetSocketAddress(8081), 0)", 8081),
        ] {
            assert_eq!(find_port(text), Some(port), "{text}");
        }
        assert_eq!(find_port("print('hello')"), None);
        assert_eq!(find_port("port=999999"), None);
    }

    fn folder(files: &[(&str, &str)]) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("glassbox-detect-{}", util::random_id(6).unwrap()));
        for (name, content) in files {
            let path = dir.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        dir
    }

    #[test]
    fn an_empty_folder_is_a_failure_with_a_fix_and_a_command_settles_it() {
        let dir = folder(&[("README", "x")]);
        let d = detect(&dir, &Options::default()).unwrap();
        assert!(!d.runnable());
        assert!(d
            .lines
            .iter()
            .any(|l| l.status == Status::Fail && !l.fix.is_empty()));
        let options = Options {
            command: Some(strings(&["cat", "README"])),
            ..Options::default()
        };
        let d = detect(&dir, &options).unwrap();
        assert!(d.runnable(), "{:?}", d.lines);
        assert_eq!(d.spec.command, ["cat", "README"]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn every_warning_and_failure_has_a_fix() {
        let dir = folder(&[
            (
                "requirements.txt",
                "definitely-not-a-real-package==1\n-e .\n",
            ),
            ("pom.xml", "<project/>"),
        ]);
        let d = detect(&dir, &Options::default()).unwrap();
        for line in &d.lines {
            assert!(
                line.status == Status::Ok || !line.fix.is_empty(),
                "{line:?}"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_missing_path_is_an_error() {
        assert!(detect(Path::new("/definitely/not/here"), &Options::default()).is_err());
    }
}
