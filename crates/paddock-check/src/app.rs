//! Per-runtime detection and checks. Also sets the runtime flags that produce
//! crash information (DESIGN §5, §7.4).

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::detect::{find_port, installed, need_program, read_text, walk, Detection};
use crate::{elf, tool_output, version};
use paddock_api::{Build, Ecosystem};

/// Python distributions whose Debian package is not `python3-<name>`.
const PYTHON_NAMES: &[(&str, &str)] = &[
    ("pyyaml", "yaml"),
    ("pillow", "pil"),
    ("beautifulsoup4", "bs4"),
    ("python-dateutil", "dateutil"),
    ("psycopg2-binary", "psycopg2"),
    ("pyjwt", "jwt"),
];

/// "Flask_SQLAlchemy[x]>=2" is the distribution "flask-sqlalchemy".
fn distribution(requirement: &str) -> Option<String> {
    let name: String = requirement
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
        .collect();
    (!name.is_empty()).then(|| name.to_ascii_lowercase().replace(['_', '.'], "-"))
}

/// `requires-python` and `[project] dependencies` of a pyproject.toml.
fn pyproject(text: &str) -> (Option<String>, Vec<String>) {
    let mut requires = None;
    let mut dependencies = Vec::new();
    let (mut in_project, mut in_list) = (false, false);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if !in_list && line.starts_with('[') {
            in_project = line == "[project]";
            continue;
        }
        if !in_project {
            continue;
        }
        let mut rest = line;
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            match key.trim() {
                "requires-python" => requires = Some(value.trim_matches(['"', '\'']).to_string()),
                "dependencies" if value.starts_with('[') => {
                    in_list = true;
                    rest = &value[1..];
                }
                _ => {}
            }
        }
        if in_list {
            // Quoted strings; brackets inside them are extras.
            let mut quote = None;
            let mut item = String::new();
            for c in rest.chars() {
                match quote {
                    Some(q) if c == q => {
                        quote = None;
                        dependencies.push(std::mem::take(&mut item));
                    }
                    Some(_) => item.push(c),
                    None if c == '"' || c == '\'' => quote = Some(c),
                    None if c == ']' => {
                        in_list = false;
                        break;
                    }
                    None if c == '#' => break,
                    None => {}
                }
            }
        }
    }
    (requires, dependencies)
}

/// The shared libraries that compiled extensions under `dir` need from the
/// machine.
fn extension_libraries(dir: &Path, suffix: &str, d: &mut Detection) -> io::Result<()> {
    let files: Vec<PathBuf> = walk(dir, 8, &[])?
        .into_iter()
        .filter(|f| {
            let name = f.file_name().and_then(OsStr::to_str).unwrap_or("");
            name.ends_with(suffix) || name.contains(&format!("{suffix}."))
        })
        .take(200)
        .collect();
    if files.is_empty() {
        return Ok(());
    }
    let mut own: Vec<String> = Vec::new();
    let mut needed: Vec<String> = Vec::new();
    for file in &files {
        if let Some(name) = file.file_name().and_then(OsStr::to_str) {
            own.push(name.to_string());
        }
        match elf::read(&dir.join(file)) {
            Ok(e) if e.arch != std::env::consts::ARCH => d.warn(
                format!(
                    "{} is built for {}, not for this machine",
                    file.display(),
                    e.arch
                ),
                "Reinstall the project's dependencies on this machine",
            ),
            Ok(e) => needed.extend(e.needed),
            Err(e) => d.warn(
                format!(
                    "Could not read the compiled extension {}: {e}",
                    file.display()
                ),
                "Reinstall the project's dependencies on this machine",
            ),
        }
    }
    needed.sort();
    needed.dedup();
    let known = machine_libraries()?;
    for library in needed {
        if known.contains(&library) {
            if !d.spec.libraries.contains(&library) {
                d.spec.libraries.push(library);
            }
        } else if !own.contains(&library) && !library.starts_with("libpython") {
            d.warn(
                format!("A compiled extension needs {library}, which is not installed"),
                "Install the system package that provides it",
            );
        }
    }
    d.ok(format!("{} compiled extension(s) checked", files.len()));
    Ok(())
}

/// Sonames the machine's dynamic linker knows.
pub(crate) fn machine_libraries() -> io::Result<Vec<String>> {
    let ldconfig = if Path::new("/usr/sbin/ldconfig").exists() {
        "/usr/sbin/ldconfig"
    } else {
        "/sbin/ldconfig"
    };
    let text = tool_output(ldconfig, &[OsStr::new("-p")])?;
    Ok(String::from_utf8_lossy(&text)
        .lines()
        .filter_map(|l| l.trim().split_once(' '))
        .map(|(name, _)| name.to_string())
        .collect())
}

/// `python3` or `python3.<minor>`.
fn python_name(name: &str) -> bool {
    name.strip_prefix("python3").is_some_and(|rest| {
        rest.is_empty()
            || rest
                .strip_prefix('.')
                .is_some_and(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_digit()))
    })
}

pub(crate) fn python(dir: &Path, single: Option<&str>, d: &mut Detection) -> io::Result<()> {
    let venv = [".venv", "venv"]
        .into_iter()
        .find(|v| single.is_none() && dir.join(v).join("bin/python").symlink_metadata().is_ok());
    let mut program = "python3".to_string();
    let mut interpreter = "python3".to_string();
    if let Some(venv) = venv {
        match fs::canonicalize(dir.join(venv).join("bin/python")) {
            // Only a real Python is asked for its version: a link to any
            // other program would make check run it (code review 14).
            Ok(real)
                if real.starts_with("/usr")
                    && real
                        .file_name()
                        .and_then(OsStr::to_str)
                        .is_some_and(python_name) =>
            {
                if let Some(name) = real.file_name().and_then(OsStr::to_str) {
                    program = name.to_string();
                }
                interpreter = format!("/app/{venv}/bin/python");
                d.env("VIRTUAL_ENV", format!("/app/{venv}"));
                // As activating it would: its programs are found by name
                // (USE-1).
                d.env(
                    "PATH",
                    format!("/app/{venv}/bin:/usr/local/bin:/usr/bin:/bin"),
                );
                d.ok(format!("Uses the virtual environment {venv}"));
            }
            Ok(real) => d.fail(
                format!(
                    "The virtual environment {venv} uses a Python outside the system: {}",
                    real.display()
                ),
                "Recreate it with the system's Python: python3 -m venv --clear .venv",
            ),
            Err(e) => d.fail(
                format!("The virtual environment {venv} is broken: {e}"),
                "Recreate it: python3 -m venv --clear .venv",
            ),
        }
    }
    let Some(found) = need_program(d, "Python", &program, &["--version"], "python3") else {
        return Ok(());
    };
    d.spec.detected = format!("Python {found}");
    python_packages(d);
    d.env("PYTHONUNBUFFERED", "1");
    d.env("PYTHONFAULTHANDLER", "1");

    let (mut requires, mut requirements) = (None, Vec::new());
    if single.is_none() {
        if let Some(text) = read_text(&dir.join("pyproject.toml"))? {
            (requires, requirements) = pyproject(&text);
        }
        if let Some(text) = read_text(&dir.join("requirements.txt"))? {
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or("").trim();
                if line.starts_with('-') {
                    d.warn(
                        format!("requirements.txt option \"{line}\" is not checked"),
                        "Make sure what it refers to is installed in .venv",
                    );
                } else if !line.is_empty() {
                    requirements.push(line.to_string());
                }
            }
        }
    }
    if let Some(requirement) = requires {
        match version::satisfies(&found, &requirement) {
            Some(true) => d.ok(format!("Python {found} satisfies {requirement}")),
            Some(false) => d.fail(
                format!("The project needs Python {requirement} but this machine has {found}"),
                "Install a matching Python version from your distribution",
            ),
            None => d.warn(
                format!("Could not understand requires-python = {requirement}"),
                "Check the version requirement yourself",
            ),
        }
    }

    // Names installed in the virtual environment.
    let mut in_venv = Vec::new();
    if let Some(venv) = venv {
        let lib = dir.join(venv).join("lib");
        if lib.is_dir() {
            for file in walk(&lib, 3, &[])? {
                let Some(info) = file
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(OsStr::to_str)
                else {
                    continue;
                };
                if let Some(base) = info.strip_suffix(".dist-info") {
                    let base = base.rsplit_once('-').map_or(base, |(n, _)| n);
                    in_venv.extend(distribution(base));
                }
            }
            extension_libraries(&lib, ".so", d)?;
        }
    }
    let mut uses_flask = false;
    let mut uses_system = false;
    let mut missing = Vec::new();
    for requirement in &requirements {
        let Some(name) = distribution(requirement) else {
            continue;
        };
        uses_flask |= name == "flask";
        if in_venv.contains(&name) {
            d.ok(format!("Dependency {name} is in the virtual environment"));
            continue;
        }
        let debian = PYTHON_NAMES
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(name.as_str(), |(_, p)| p);
        let package = format!("python3-{debian}");
        if installed(d, &package) {
            d.package(&package);
            uses_system = true;
            d.ok(format!(
                "Dependency {name} comes from the system package {package}"
            ));
        } else {
            missing.push((name, package));
        }
    }
    // C1: what requirements.txt lists is downloaded into /app/.venv by a
    // build box before the app starts (phase 2 design §4.6).
    let can_build = single.is_none()
        && venv.is_none()
        && !missing.is_empty()
        && dir.join("requirements.txt").is_file();
    if can_build && installed(d, "python3-venv") {
        d.spec.build = Some(Build {
            ecosystem: Ecosystem::Python,
            packages: vec!["python3-venv".into()],
        });
        interpreter = "/app/.venv/bin/python".into();
        d.env("VIRTUAL_ENV", "/app/.venv");
        d.env("PATH", "/app/.venv/bin:/usr/local/bin:/usr/bin:/bin");
        d.ok(format!(
            "{} dependencies are downloaded from PyPI in a build box before the app starts \
             (you are asked first)",
            missing.len()
        ));
    } else {
        for (name, package) in &missing {
            d.warn(
                format!("Dependency {name} is not installed"),
                format!(
                    "Install it: python3 -m venv .venv && .venv/bin/pip install -r \
                     requirements.txt (or sudo apt install {package})."
                ),
            );
        }
        if can_build {
            d.warn(
                "glassbox can download the dependencies itself once python3-venv is installed",
                "sudo apt install python3-venv",
            );
        }
    }
    if uses_system && venv.is_some() {
        d.warn(
            "Some dependencies come from the system, which a virtual environment does not see \
             by default",
            "Install them into the virtual environment, or remove it",
        );
    }

    let entry = match single {
        Some(name) => Some(name.to_string()),
        None => python_entry(dir)?,
    };
    let Some(entry) = entry else {
        return Ok(()); // a Procfile or the user's command may still settle it
    };
    let text = read_text(&dir.join(&entry))?.unwrap_or_default();
    if entry == "manage.py" {
        d.spec.port = Some(8000);
        d.spec.command = vec![
            interpreter,
            "/app/manage.py".into(),
            "runserver".into(),
            "0.0.0.0:8000".into(),
            "--noreload".into(),
        ];
        d.spec.detected.push_str(", Django");
    } else if text.contains("Flask(") && !text.contains(".run(") {
        let port = find_port(&text).unwrap_or(5000);
        d.spec.port = Some(port);
        let module = entry.trim_end_matches(".py").to_string();
        d.spec.command = [
            interpreter.as_str(),
            "-m",
            "flask",
            "--app",
            &module,
            "run",
            "--host",
            "0.0.0.0",
            "--port",
            &port.to_string(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        d.spec.detected.push_str(", Flask");
    } else {
        d.spec.port = find_port(&text);
        if text.contains("Flask(") {
            d.spec.port = d.spec.port.or(Some(5000));
            d.spec.detected.push_str(", Flask");
        } else if uses_flask {
            d.spec.detected.push_str(", Flask");
        }
        d.spec.command = vec![interpreter, format!("/app/{entry}")];
    }
    d.ok(format!("Starts with {entry}"));
    Ok(())
}

/// The whole Python runtime: the interpreter's own package lacks most of the
/// standard library.
pub(crate) fn python_packages(d: &mut Detection) {
    if installed(d, "python3") {
        d.package("python3");
    }
}

/// A conventional entry file, or the only script of the folder.
fn python_entry(dir: &Path) -> io::Result<Option<String>> {
    let usual = [
        "manage.py",
        "main.py",
        "app.py",
        "server.py",
        "run.py",
        "__main__.py",
    ]
    .iter()
    .find(|n| dir.join(n).is_file());
    if let Some(name) = usual {
        return Ok(Some(name.to_string()));
    }
    let scripts: Vec<String> = walk(dir, 0, &[])?
        .iter()
        .filter_map(|f| f.to_str())
        .filter(|f| f.ends_with(".py") && *f != "setup.py")
        .map(str::to_string)
        .collect();
    Ok((scripts.len() == 1).then(|| scripts[0].clone()))
}

pub(crate) fn node_environment(d: &mut Detection) {
    d.env(
        "NODE_OPTIONS",
        "--report-on-fatalerror --report-directory=/var/crash",
    );
}

/// A start script that is simply "node file args" needs no shell.
fn plain_node_command(script: &str) -> Option<Vec<String>> {
    let simple = script
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " ./-_=:".contains(c));
    let words: Vec<String> = script.split_whitespace().map(str::to_string).collect();
    (simple && words.first().map(String::as_str) == Some("node")).then_some(words)
}

pub(crate) fn node(dir: &Path, d: &mut Detection) -> io::Result<()> {
    let Some(found) = need_program(d, "Node.js", "node", &["--version"], "nodejs") else {
        return Ok(());
    };
    d.spec.detected = format!("Node.js {found}");
    node_environment(d);
    let manifest: serde_json::Value = match read_text(&dir.join("package.json"))? {
        Some(text) => match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                d.fail(
                    format!("package.json is not valid: {e}"),
                    "Correct the file; the message says where the mistake is",
                );
                return Ok(());
            }
        },
        None => serde_json::Value::Null,
    };
    if let Some(engines) = manifest["engines"]["node"].as_str() {
        match version::satisfies(&found, engines) {
            Some(true) => d.ok(format!("Node.js {found} satisfies engines {engines}")),
            Some(false) => d.fail(
                format!("The project needs Node.js {engines} but this machine has {found}"),
                "Install a matching Node.js version",
            ),
            None => d.warn(
                format!("Could not understand engines.node = {engines}"),
                "Check the version requirement yourself",
            ),
        }
    }
    let mut missing = Vec::new();
    if let Some(dependencies) = manifest["dependencies"].as_object() {
        for name in dependencies.keys() {
            if dir.join("node_modules").join(name).is_dir() {
                continue;
            }
            let package = format!("node-{}", name.to_ascii_lowercase().replace(['@', '/'], ""));
            if installed(d, &package) {
                d.package(&package);
                d.ok(format!(
                    "Dependency {name} comes from the system package {package}"
                ));
            } else {
                missing.push(name.clone());
            }
        }
    }
    // C1: without node_modules, npm fills it in a build box before the app
    // starts (phase 2 design §4.6).
    let can_build = !missing.is_empty() && !dir.join("node_modules").exists();
    if can_build && installed(d, "npm") {
        d.spec.build = Some(Build {
            ecosystem: Ecosystem::Node,
            packages: vec!["npm".into()],
        });
        d.ok(format!(
            "{} dependencies are downloaded from the npm registry in a build box before the app \
             starts (you are asked first)",
            missing.len()
        ));
    } else {
        for name in &missing {
            d.warn(
                format!("Dependency {name} is not installed"),
                "Run npm install in the project first.",
            );
        }
        if can_build {
            d.warn(
                "glassbox can download the dependencies itself once npm is installed",
                "sudo apt install npm",
            );
        }
    }
    let modules = dir.join("node_modules");
    if modules.is_dir() {
        extension_libraries(&modules, ".node", d)?;
    }
    d.env(
        "PATH",
        "/app/node_modules/.bin:/usr/local/bin:/usr/bin:/bin",
    );

    let entry_text = |file: &str| -> io::Result<Option<u16>> {
        Ok(read_text(&dir.join(file.trim_start_matches("./")))?.and_then(|t| find_port(&t)))
    };
    if let Some(script) = manifest["scripts"]["start"].as_str() {
        d.ok(format!("Start script: {script}"));
        if let Some(words) = plain_node_command(script) {
            d.spec.port = match words.iter().skip(1).find(|w| !w.starts_with('-')) {
                Some(file) => entry_text(file)?,
                None => None,
            };
            d.spec.command = words;
        } else {
            if script.starts_with("npm ") || script.contains(" npm ") {
                d.program("npm");
            }
            script_tool(dir, script, d);
            d.spec.port = find_port(script);
            d.spec.command = vec!["sh".into(), "-c".into(), script.to_string()];
        }
        return Ok(());
    }
    let main = manifest["main"]
        .as_str()
        .map(str::to_string)
        .into_iter()
        .chain(["server.js", "index.js", "app.js", "main.js"].map(str::to_string))
        .find(|f| dir.join(f.trim_start_matches("./")).is_file());
    if let Some(main) = main {
        d.spec.port = entry_text(&main)?;
        d.ok(format!("Starts with {main}"));
        d.spec.command = vec!["node".into(), main];
    }
    Ok(())
}

/// The program a start script runs must be in the project (installed by npm)
/// or on the machine; `ts-node` or `vite` often is neither.
fn script_tool(dir: &Path, script: &str, d: &mut Detection) {
    let Some(mut tool) = crate::detect::script_program(script) else {
        return;
    };
    if tool == "npx" {
        match script
            .split_whitespace()
            .skip_while(|w| *w != "npx")
            .skip(1)
            .find(|w| !w.starts_with('-'))
        {
            Some(next) => tool = next.to_string(),
            None => return,
        }
    }
    if tool.contains('/') || ["node", "npm", "sh", "cd"].contains(&tool.as_str()) {
        return;
    }
    let in_project = dir.join("node_modules/.bin").join(&tool).exists();
    let on_machine = ["/usr/local/bin", "/usr/bin", "/bin"]
        .iter()
        .any(|p| Path::new(p).join(&tool).exists());
    if d.spec.build.is_some() && !on_machine {
        d.ok(format!(
            "The start script's program {tool} is expected in node_modules once the \
             dependencies are downloaded"
        ));
    } else if in_project {
        d.ok(format!(
            "The start script's program {tool} is in node_modules"
        ));
    } else if on_machine {
        d.program(&tool);
    } else {
        d.warn(
            format!(
                "The start script runs {tool}, which is neither in the project's node_modules \
                 nor installed on this machine"
            ),
            format!(
                "Run npm install in the project first (it should add {tool} to node_modules). \
                 Boxes have no network yet."
            ),
        );
    }
}

/// The main package folders of a Go module, relative to it.
fn go_main_packages(dir: &Path) -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    for file in walk(dir, 3, &["vendor", ".git", "testdata"])? {
        let name = file.to_str().unwrap_or("");
        if !name.ends_with(".go") || name.ends_with("_test.go") {
            continue;
        }
        let Some(text) = read_text(&dir.join(&file))? else {
            continue;
        };
        if text.lines().any(|l| l.trim() == "package main") && text.contains("func main(") {
            let parent = file.parent().and_then(Path::to_str).unwrap_or("");
            let package = if parent.is_empty() {
                ".".to_string()
            } else {
                format!("./{parent}")
            };
            if !found.contains(&package) {
                found.push(package);
            }
        }
    }
    Ok(found)
}

pub(crate) fn go(dir: &Path, d: &mut Detection) -> io::Result<()> {
    let Some(found) = need_program(d, "Go", "go", &["version"], "golang-go") else {
        return Ok(());
    };
    d.spec.detected = format!("Go {found}");
    let manifest = read_text(&dir.join("go.mod"))?.unwrap_or_default();
    if let Some(wanted) = manifest.lines().find_map(|l| l.strip_prefix("go ")) {
        if version::satisfies(&found, &format!(">={}", wanted.trim())) == Some(false) {
            d.fail(
                format!(
                    "go.mod needs Go {} but this machine has {found}",
                    wanted.trim()
                ),
                "Install a newer Go, or lower the version in go.mod",
            );
        }
    }
    // C1: modules not vendored are downloaded into the project's copy by a
    // build box before the app starts (phase 2 design §4.6); the app box
    // builds from them without any network.
    let downloads = manifest.contains("require") && !dir.join("vendor").is_dir();
    if downloads {
        d.spec.build = Some(Build {
            ecosystem: Ecosystem::Go,
            packages: Vec::new(),
        });
        d.ok(
            "The modules it uses are downloaded from the Go module proxy in a build box before \
             the app starts (you are asked first)",
        );
        if !dir.join("go.sum").is_file() {
            d.warn(
                "go.mod lists modules but there is no go.sum, so the build cannot check them",
                "Run `go mod tidy` in the project and keep go.sum with it",
            );
        }
    }
    let packages = go_main_packages(dir)?;
    let package = if packages.iter().any(|p| p == ".") {
        Some(".".to_string())
    } else if packages.len() == 1 {
        Some(packages[0].clone())
    } else {
        None
    };
    let Some(package) = package else {
        d.fail(
            if packages.is_empty() {
                "No Go program (package main with func main) was found".to_string()
            } else {
                format!("Several Go programs were found: {}", packages.join(", "))
            },
            "Choose one: glassbox run . -- sh -c 'go run ./cmd/name'",
        );
        return Ok(());
    };
    if !package
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "./-_".contains(c))
    {
        d.fail(
            format!("The folder name {package} contains unusual characters"),
            "Rename the folder",
        );
        return Ok(());
    }
    let mut port = None;
    for file in walk(&dir.join(&package), 0, &[])? {
        if file.extension() == Some(OsStr::new("go")) {
            if let Some(text) = read_text(&dir.join(&package).join(&file))? {
                port = port.or_else(|| find_port(&text));
            }
        }
    }
    d.spec.port = port;
    for (key, value) in [
        ("GOCACHE", "/var/cache/app/go-build"),
        ("GOPATH", "/var/cache/app/go"),
        ("GOTOOLCHAIN", "local"),
        ("GOPROXY", "off"),
        ("CGO_ENABLED", "0"),
        ("GOTRACEBACK", "all"),
    ] {
        d.env(key, value);
    }
    if downloads {
        // Where the build box put them (paddock-core `build::GO_DEPS`).
        d.env("GOMODCACHE", "/app/.glassbox-deps/go");
    }
    d.spec.command = vec![
        "sh".into(),
        "-c".into(),
        format!(
            "go build -buildvcs=false -o /var/cache/app/glassbox-app {package} && \
             exec /var/cache/app/glassbox-app"
        ),
    ];
    d.ok(format!("Builds and runs the Go program in {package}"));
    Ok(())
}

/// A built application archive in the usual places.
pub(crate) fn find_jar(dir: &Path) -> io::Result<Option<PathBuf>> {
    for folder in ["", "target", "build/libs"] {
        let base = dir.join(folder);
        if !base.is_dir() {
            continue;
        }
        let jar = walk(&base, 0, &[])?.into_iter().find(|f| {
            let name = f.to_str().unwrap_or("");
            name.ends_with(".jar")
                && !name.ends_with("-sources.jar")
                && !name.ends_with("-javadoc.jar")
                && !name.starts_with("original-")
                && !name.contains("gradle-wrapper")
        });
        if let Some(jar) = jar {
            return Ok(Some(Path::new(folder).join(jar)));
        }
    }
    Ok(None)
}

/// Memory settings for the Java virtual machine, which cannot see the box's
/// limit by itself.
fn heap(d: &Detection) -> String {
    let megabytes = (d.spec.limits.memory_bytes / (1024 * 1024) * 3 / 5).max(32);
    format!("-Xmx{megabytes}m")
}

/// The major version of the first class compiled into the archive.
fn jar_class_version(jar: &Path) -> io::Result<Option<(String, u16)>> {
    let manifest = tool_output(
        "unzip",
        &[
            OsStr::new("-p"),
            jar.as_os_str(),
            OsStr::new("META-INF/MANIFEST.MF"),
        ],
    )?;
    let main = String::from_utf8_lossy(&manifest)
        .lines()
        .find_map(|l| l.strip_prefix("Main-Class:").map(|m| m.trim().to_string()));
    let Some(main) = main else {
        return Ok(None);
    };
    let entry = format!("{}.class", main.replace('.', "/"));
    let class = tool_output(
        "unzip",
        &[OsStr::new("-p"), jar.as_os_str(), OsStr::new(&entry)],
    )?;
    if class.len() < 8 || class[..4] != [0xca, 0xfe, 0xba, 0xbe] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the main class is not a Java class file",
        ));
    }
    Ok(Some((main, u16::from_be_bytes([class[6], class[7]]))))
}

/// "17.0.2" is 17; "1.8.0" is 8.
fn java_major(version: &str) -> u64 {
    let parts = version::parse(version);
    match parts.as_slice() {
        [1, minor, ..] => *minor,
        [major, ..] => *major,
        [] => 0,
    }
}

pub(crate) fn jar(file: &Path, inside: &str, d: &mut Detection) -> io::Result<()> {
    let Some(found) = need_program(d, "Java", "java", &["--version"], "default-jre-headless")
    else {
        return Ok(());
    };
    d.spec.detected = format!("Java {found}");
    match jar_class_version(file) {
        Ok(Some((main, class))) => {
            let needed = u64::from(class.saturating_sub(44));
            if needed > java_major(&found) {
                d.fail(
                    format!("This archive needs Java {needed} but this machine has {found}"),
                    format!(
                        "Install Java {needed}: sudo apt install openjdk-{needed}-jre-headless"
                    ),
                );
            } else {
                d.ok(format!("Main class {main} needs Java {needed} or newer"));
            }
        }
        Ok(None) => d.fail(
            "The archive does not say which class to start (no Main-Class)",
            "Build a runnable archive, or give the command: glassbox run . -- java -cp ...",
        ),
        Err(e) => d.warn(
            format!("Could not check the Java version the archive needs: {e}"),
            "Install unzip, and check the archive is complete",
        ),
    }
    d.spec.command = vec![
        "java".into(),
        heap(d),
        "-XX:ErrorFile=/var/crash/hs_err_%p.log".into(),
        "-jar".into(),
        inside.to_string(),
    ];
    Ok(())
}

pub(crate) fn java_project(
    dir: &Path,
    found: Option<PathBuf>,
    d: &mut Detection,
) -> io::Result<()> {
    match found {
        Some(relative) => {
            let inside = format!("/app/{}", relative.display());
            jar(&dir.join(&relative), &inside, d)?;
            // The port can be read from the sources, when they are there.
            d.spec.port = source_port(&dir.join("src"))?;
            d.ok(format!("Runs the built archive {}", relative.display()));
        }
        // C1: a Maven project is built in a build box that reaches Maven
        // Central only (phase 2 design §4.6); the app box runs the archive.
        None if dir.join("pom.xml").is_file() && installed(d, "maven") => {
            let Some(found) =
                need_program(d, "Java", "java", &["--version"], "default-jre-headless")
            else {
                return Ok(());
            };
            d.spec.detected = format!("Java {found}");
            d.spec.build = Some(Build {
                ecosystem: Ecosystem::Java,
                packages: vec!["maven".into()],
            });
            d.spec.port = source_port(&dir.join("src"))?;
            let heap = heap(d);
            d.spec.command = vec![
                "sh".into(),
                "-c".into(),
                format!(
                    "for jar in /app/target/*.jar; do case $jar in *-sources.jar|*-javadoc.jar|\
                     */original-*) ;; *) exec java {heap} -XX:ErrorFile=/var/crash/hs_err_%p.log \
                     -jar \"$jar\" ;; esac; done; echo 'the build made no runnable archive' >&2; \
                     exit 1"
                ),
            ];
            d.ok(
                "It is built with Maven in a build box that downloads from Maven Central before \
                 the app starts (you are asked first); the build box sees the source, but no \
                 .env, .git or key files",
            );
        }
        None => d.fail(
            "This Java project has not been built, and glassbox builds only Maven projects, \
             with Maven installed",
            "Build it first (mvn package or gradle build), or install maven (sudo apt install \
             maven), then run glassbox again",
        ),
    }
    Ok(())
}

/// The first port mentioned in the Java sources under `dir`.
fn source_port(dir: &Path) -> io::Result<Option<u16>> {
    if !dir.is_dir() {
        return Ok(None);
    }
    for file in walk(dir, 8, &["test"])? {
        if file.extension() == Some(OsStr::new("java")) {
            if let Some(port) = read_text(&dir.join(&file))?.and_then(|t| find_port(&t)) {
                return Ok(Some(port));
            }
        }
    }
    Ok(None)
}

pub(crate) fn java_sources(dir: &Path, d: &mut Detection) -> io::Result<()> {
    let compiler = need_program(
        d,
        "The Java compiler",
        "javac",
        &["--version"],
        "default-jdk-headless",
    );
    let runtime = need_program(d, "Java", "java", &["--version"], "default-jre-headless");
    let (Some(_), Some(found)) = (compiler, runtime) else {
        return Ok(());
    };
    d.spec.detected = format!("Java {found}");
    let mut mains = Vec::new();
    let mut port = None;
    for file in walk(dir, 8, &[".git", "target", "build", "test"])? {
        if file.extension() != Some(OsStr::new("java")) {
            continue;
        }
        let Some(text) = read_text(&dir.join(&file))? else {
            continue;
        };
        port = port.or_else(|| find_port(&text));
        if !text.contains("static void main(") {
            continue;
        }
        let class = file.file_stem().and_then(OsStr::to_str).unwrap_or("");
        let package = text.lines().find_map(|l| {
            l.trim()
                .strip_prefix("package ")
                .map(|p| p.trim_end_matches(';').trim().to_string())
        });
        let full = match package {
            Some(p) => format!("{p}.{class}"),
            None => class.to_string(),
        };
        if full
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._".contains(c))
        {
            mains.push(full);
        }
    }
    let main = mains
        .iter()
        .find(|m| m.ends_with("Main") || m.ends_with("App"))
        .or_else(|| (mains.len() == 1).then(|| &mains[0]));
    let Some(main) = main else {
        d.fail(
            "Could not find the one Java class with a main method",
            "Give the command: glassbox run . -- sh -c 'javac ... && java ...'",
        );
        return Ok(());
    };
    d.spec.port = port;
    let heap = heap(d);
    d.spec.command = vec![
        "sh".into(),
        "-c".into(),
        format!(
            "mkdir -p /var/cache/app/classes && \
             find . -name '*.java' -not -path '*/test/*' > /tmp/sources && \
             javac -J{heap} -d /var/cache/app/classes @/tmp/sources && \
             exec java {heap} -XX:ErrorFile=/var/crash/hs_err_%p.log \
             -cp /var/cache/app/classes {main}"
        ),
    ];
    d.ok(format!("Compiles and runs {main}"));
    Ok(())
}

fn glibc_version() -> (u32, u32) {
    // SAFETY: returns a pointer to a static string.
    let text = unsafe { std::ffi::CStr::from_ptr(libc::gnu_get_libc_version()) };
    let parts = version::parse(&text.to_string_lossy());
    let at = |i: usize| parts.get(i).copied().unwrap_or(0) as u32;
    (at(0), at(1))
}

/// The folder an `$ORIGIN` library folder of `program` names, if it stays
/// inside `project`. Any other library folder is on the machine, which a box
/// never takes files from.
fn origin_folder(entry: &str, program: &Path, project: &Path) -> Option<PathBuf> {
    let rest = entry
        .strip_prefix("$ORIGIN")
        .or_else(|| entry.strip_prefix("${ORIGIN}"))?;
    let mut folder = program.parent()?.to_path_buf();
    for part in Path::new(rest.trim_start_matches('/')).components() {
        match part {
            std::path::Component::Normal(name) => folder.push(name),
            std::path::Component::ParentDir => {
                folder.pop();
            }
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    folder.starts_with(project).then_some(folder)
}

/// Whether `path`, with every link followed, is inside `project`.
fn really_inside(path: &Path, project: &Path) -> bool {
    match (fs::canonicalize(path), fs::canonicalize(project)) {
        (Ok(real), Ok(project)) => real.starts_with(project),
        _ => false,
    }
}

/// The shared libraries a program file of the project needs (SEC-1). A
/// library from the machine is taken only by its name, as an installed
/// system package: never a file named by path, never a folder the program
/// names (RPATH, RUNPATH) outside the project, never through a link leading
/// out of the project. Libraries the project brings itself (found through
/// `$ORIGIN`) are checked in turn.
pub(crate) fn program_libraries(project: &Path, file: &Path, d: &mut Detection) -> io::Result<()> {
    let known = machine_libraries()?;
    let mut todo = vec![file.to_path_buf()];
    let mut seen: Vec<PathBuf> = Vec::new();
    while let Some(current) = todo.pop() {
        if seen.contains(&current) || seen.len() >= 64 {
            continue;
        }
        seen.push(current.clone());
        let shown = current
            .strip_prefix(project)
            .unwrap_or(&current)
            .display()
            .to_string();
        let shown = if shown.is_empty() {
            current.display().to_string()
        } else {
            shown
        };
        let program = match elf::read(&current) {
            Ok(p) => p,
            Err(e) => {
                d.fail(
                    format!("{shown} cannot be read: {e}"),
                    "Download or build it again",
                );
                continue;
            }
        };
        let local: Vec<PathBuf> = program
            .search
            .iter()
            .filter_map(|s| origin_folder(s, &current, project))
            .collect();
        let outside: Vec<&str> = program
            .search
            .iter()
            .filter(|s| origin_folder(s, &current, project).is_none())
            .map(String::as_str)
            .collect();
        for library in &program.needed {
            if library.contains('/') {
                d.fail(
                    format!(
                        "{shown} names the library {library} by its path. glassbox puts only \
                         installed system libraries in a box, never a file by its path"
                    ),
                    "Build the program so that it names its libraries by name",
                );
                continue;
            }
            let bundled = local
                .iter()
                .map(|folder| folder.join(library))
                .find(|p| p.is_file() && really_inside(p, project));
            if let Some(path) = bundled {
                todo.push(path);
            } else if known.contains(library) {
                if !d.spec.libraries.contains(library) {
                    d.spec.libraries.push(library.clone());
                }
            } else {
                let looked = if outside.is_empty() {
                    String::new()
                } else {
                    format!(
                        " (it also looks in {}, which a box never has)",
                        outside.join(", ")
                    )
                };
                d.fail(
                    format!("{shown} needs {library}, which is not installed{looked}"),
                    "Install the system package that provides it, or put the library in the \
                     project and build the program with an $ORIGIN library folder",
                );
            }
        }
    }
    Ok(())
}

/// A program file of the project named by the start command: what the box
/// needs for it (its libraries, or the interpreter of a script). A program
/// not built here also gets the stricter tier (DESIGN §6.1). `word` is the
/// first word of the command.
pub(crate) fn command_program(project: &Path, word: &str, d: &mut Detection) -> io::Result<()> {
    let relative = if let Some(rest) = word.strip_prefix("/app/") {
        rest
    } else if word.starts_with('/') || !word.contains('/') {
        return Ok(()); // a program of the machine, found by name or path
    } else {
        word.trim_start_matches("./")
    };
    if Path::new(relative)
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Ok(());
    }
    let path = project.join(relative);
    if path.symlink_metadata().is_err() {
        d.warn(
            format!("The start command's program {word} is not in the project"),
            "Check the command: the box sees the project folder at /app",
        );
        return Ok(());
    }
    if !really_inside(&path, project) {
        // A link out of the project. A system program is put in the box by
        // name; anything else is never taken from the machine.
        let real = fs::canonicalize(&path)?;
        let system = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
            .iter()
            .any(|dir| real.parent() == Some(Path::new(dir)));
        match real.file_name().and_then(OsStr::to_str) {
            Some(name) if system => d.program(name),
            _ => d.warn(
                format!(
                    "{word} leads outside the project ({}); the box does not have that file",
                    real.display()
                ),
                "Copy the program into the project",
            ),
        }
        return Ok(());
    }
    if elf::is_elf(&path)? {
        d.spec.untrusted = true;
        d.ok(format!("{word} is a prebuilt program"));
        let program =
            elf::read(&path).map_err(|e| io::Error::new(e.kind(), format!("{word}: {e}")))?;
        if program.arch != std::env::consts::ARCH {
            d.fail(
                format!(
                    "{word} is built for {}, this machine is {}",
                    program.arch,
                    std::env::consts::ARCH
                ),
                "Get the version built for this machine",
            );
        } else if program.interpreter.is_some() {
            program_libraries(project, &path, d)?;
        }
        return Ok(());
    }
    // A script: its interpreter must be in the box.
    let Some(text) = crate::detect::read_text(&path)? else {
        return Ok(());
    };
    let Some(line) = text.lines().next().and_then(|l| l.strip_prefix("#!")) else {
        return Ok(());
    };
    let mut parts = line.split_whitespace();
    let interpreter = parts.next().unwrap_or("");
    let name = if interpreter == "/usr/bin/env" || interpreter == "/bin/env" {
        parts.find(|p| !p.starts_with('-')).unwrap_or("")
    } else {
        interpreter
    };
    let system = ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"]
        .iter()
        .any(|dir| name.strip_prefix(dir).is_some_and(|n| !n.contains('/')));
    if system || (!name.is_empty() && !name.contains('/')) {
        if let Some(program) = Path::new(name).file_name().and_then(OsStr::to_str) {
            d.program(program);
            if program.starts_with("python3") {
                python_packages(d);
            }
        }
    } else if let Some(python) = venv_python(project, Path::new(name)) {
        // The project's own virtual environment, named by any path to the
        // project (also through a link above it, C7). The core points the
        // program at /app; the box needs the system Python the venv uses,
        // and nothing else from outside the project (SEC-1).
        d.program(&python);
        python_packages(d);
    } else if !Path::new(name).starts_with(project) {
        d.warn(
            format!("{word} is run by {name}, which a box does not have"),
            "Start it with a system program, for example: #!/usr/bin/env python3",
        );
    }
    Ok(())
}

/// When `interpreter` is `<folder>/.venv/bin/<name>` (or `venv`) and
/// `<folder>` is the project, under this or another name of it (C7): the
/// system Python that the project's own venv program of that name leads
/// to, by its file name. Looked up inside the project, never through the
/// named path; only a Python under /usr counts, as in [`python`].
fn venv_python(project: &Path, interpreter: &Path) -> Option<String> {
    let name = interpreter.file_name()?;
    let bin = interpreter.parent()?;
    let venv = bin.parent()?;
    let venv_name = venv.file_name()?.to_str()?;
    if bin.file_name()? != "bin" || ![".venv", "venv"].contains(&venv_name) {
        return None;
    }
    let folder = fs::canonicalize(venv.parent()?).ok()?;
    if folder != fs::canonicalize(project).ok()? {
        return None;
    }
    let ours = project.join(venv_name).join("bin").join(name);
    if !really_inside(&project.join(venv_name), project) {
        return None;
    }
    let real = fs::canonicalize(ours).ok()?;
    let file = real.file_name()?.to_str()?;
    (real.starts_with("/usr") && python_name(file)).then(|| file.to_string())
}

/// A program that was not built from a project here.
pub(crate) fn binary(file: &Path, inside: &str, d: &mut Detection) -> io::Result<()> {
    let program = match elf::read(file) {
        Ok(p) => p,
        Err(e) => {
            d.fail(e.to_string(), "Download or build the program again");
            return Ok(());
        }
    };
    if program.arch != std::env::consts::ARCH {
        d.fail(
            format!(
                "The program is built for {}, this machine is {}",
                program.arch,
                std::env::consts::ARCH
            ),
            "Get the version built for this machine",
        );
        return Ok(());
    }
    d.ok(format!("Program built for {}", program.arch));
    match &program.interpreter {
        None => d.ok("Needs no system libraries (static program)"),
        Some(loader) if !Path::new(loader).exists() => d.fail(
            format!("The program needs the loader {loader}, which this machine does not have"),
            "Get a version built for this kind of Linux",
        ),
        Some(_) => {
            // Only the file itself goes into the box, so nothing beside it
            // can provide a library.
            program_libraries(file, file, d)?;
            if let Some(wanted) = program.min_glibc {
                let have = glibc_version();
                if wanted > have {
                    d.fail(
                        format!(
                            "The program needs glibc {}.{} but this machine has {}.{}",
                            wanted.0, wanted.1, have.0, have.1
                        ),
                        "Get a version built for an older system, or upgrade this one",
                    );
                } else {
                    d.ok(format!(
                        "glibc {}.{} or newer: satisfied",
                        wanted.0, wanted.1
                    ));
                }
            }
        }
    }
    // Go programs describe themselves; ask the Go tool if it is installed.
    if Path::new("/usr/bin/go").exists() {
        let args = [OsStr::new("version"), OsStr::new("-m"), file.as_os_str()];
        match tool_output("go", &args) {
            Ok(info) => {
                let info = String::from_utf8_lossy(&info);
                match info.lines().next().and_then(|l| l.rsplit_once(": ")) {
                    Some((_, built)) => d.ok(format!("Go program built with {built}")),
                    None => d.ok("No Go build information in this program"),
                }
            }
            // The tool answers with an error for programs not written in Go.
            Err(e) => d.ok(format!("No Go build information ({e})")),
        }
    }
    d.spec.detected = "prebuilt program".into();
    d.spec.command = vec![inside.to_string()];
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_pyproject() {
        let text = "[build-system]\nrequires=[\"x\"]\n[project]\nname = \"a\"\n\
                    requires-python = \">=3.10\"\ndependencies = [\n  \"flask[async]>=3\", # web\n  'gunicorn',\n]\n[tool.x]\ndependencies = [\"no\"]\n";
        let (requires, dependencies) = pyproject(text);
        assert_eq!(requires.as_deref(), Some(">=3.10"));
        assert_eq!(dependencies, ["flask[async]>=3", "gunicorn"]);
        assert_eq!(
            distribution("Flask_SQLAlchemy[x]>=2").as_deref(),
            Some("flask-sqlalchemy")
        );
    }

    #[test]
    fn only_simple_node_scripts_skip_the_shell() {
        assert!(plain_node_command("node server.js --port 3").is_some());
        assert!(plain_node_command("node a.js && node b.js").is_none());
        assert!(plain_node_command("vite").is_none());
    }

    #[test]
    fn a_venv_program_naming_the_project_by_any_name_needs_the_venvs_python() {
        // C7. Needs a system Python at /usr/bin/python3 (the dev VM has one).
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("glassbox-venv-link-{}", std::process::id()));
        let project = dir.join("real/p");
        fs::create_dir_all(project.join(".venv/bin")).unwrap();
        fs::create_dir_all(dir.join("other/.venv/bin")).unwrap();
        symlink("/usr/bin/python3", project.join(".venv/bin/python")).unwrap();
        symlink("/bin/sh", project.join(".venv/bin/shell")).unwrap();
        symlink("/usr/bin/python3", dir.join("other/.venv/bin/python")).unwrap();
        symlink(dir.join("real"), dir.join("alias")).unwrap();
        let python = fs::canonicalize("/usr/bin/python3")
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        for named in [&dir.join("alias/p"), &project] {
            assert_eq!(
                venv_python(&project, &named.join(".venv/bin/python")),
                Some(python.clone())
            );
        }
        // Run through the link, the program naming the real folder.
        assert_eq!(
            venv_python(&dir.join("alias/p"), &project.join(".venv/bin/python")),
            Some(python)
        );
        // Another folder's venv, a program that is not Python, not a venv.
        assert_eq!(
            venv_python(&project, &dir.join("other/.venv/bin/python")),
            None
        );
        assert_eq!(
            venv_python(&project, &project.join(".venv/bin/shell")),
            None
        );
        assert_eq!(venv_python(&project, &project.join("bin/python")), None);
        // A venv that is itself a link out of the project is not the project's.
        let linked = dir.join("linked");
        fs::create_dir_all(&linked).unwrap();
        symlink(dir.join("other/.venv"), linked.join(".venv")).unwrap();
        assert_eq!(venv_python(&linked, &linked.join(".venv/bin/python")), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn java_versions() {
        assert_eq!(java_major("17.0.2"), 17);
        assert_eq!(java_major("1.8.0_1"), 8);
    }
}
