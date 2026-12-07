//! Downloads and builds before an app runs (phase 2 design §4.6, §4.8; C1,
//! USE-1). A project that needs its dependencies downloaded gets a separate
//! **build box** `<app>-build` first: it sees only the files the build needs,
//! reaches only the standard registry hosts of its kind of project (TCP 443,
//! asked like any outside access, never safe: they also take uploads), and
//! nothing else. What it made is copied into the app box's copy; the app box
//! itself never gets registry access (T54).
//!
//! Everything that matters for safety is chosen here, by the core: the
//! command, the files the build box gets, the registries and what comes
//! back. A client only names the kind of project and system packages
//! ([`paddock_api::Build`]).

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::Path;

use paddock_api::{Build, Ecosystem, RestartPolicy, RunSpec};

use crate::policy::SECRET_FOLDERS;
use crate::storage::remove_tree;

/// Longest time a build box may take before the run is refused (it is then
/// stopped).
pub const BUILD_LIMIT: std::time::Duration = std::time::Duration::from_secs(20 * 60);
/// Where `--registry-ca` is put in a build box's copy.
pub const CA_FILE: &str = ".glassbox-registry-ca.pem";
const CA_IN_BOX: &str = "/app/.glassbox-registry-ca.pem";
/// The Go module cache a Go build box fills, inside the app's copy.
pub const GO_DEPS: &str = ".glassbox-deps";
/// Largest `--registry-ca` file.
const MAX_CA: u64 = 256 * 1024;
/// System packages a client may add for a build.
pub const MAX_BUILD_PACKAGES: usize = 16;

/// The files of the project a build box gets (§4.6): the manifest and lock
/// file for Python and Node, `go.mod`/`go.sum` for Go (its download needs
/// no source), the source without secrets for Java, which compiles it.
pub fn inputs(ecosystem: Ecosystem) -> Option<&'static [&'static str]> {
    match ecosystem {
        Ecosystem::Python => Some(&["requirements.txt"]),
        Ecosystem::Node => Some(&["package.json", "package-lock.json", "npm-shrinkwrap.json"]),
        Ecosystem::Go => Some(&["go.mod", "go.sum"]),
        Ecosystem::Java => None,
    }
}

/// What the build makes, copied into the app box's copy (top-level names).
pub fn outputs(ecosystem: Ecosystem) -> &'static [&'static str] {
    match ecosystem {
        Ecosystem::Python => &[".venv"],
        Ecosystem::Node => &["node_modules"],
        Ecosystem::Go => &[GO_DEPS],
        Ecosystem::Java => &["target"],
    }
}

/// Programs of the machine the build box needs, by name.
fn programs(ecosystem: Ecosystem) -> &'static [&'static str] {
    match ecosystem {
        Ecosystem::Python => &["python3"],
        Ecosystem::Node => &["node", "npm"],
        Ecosystem::Go => &["go"],
        Ecosystem::Java => &["mvn", "java"],
    }
}

fn command(ecosystem: Ecosystem) -> Vec<String> {
    let script = match ecosystem {
        Ecosystem::Python => {
            "python3 -m venv /app/.venv && exec /app/.venv/bin/python -m pip install --no-input \
             --disable-pip-version-check --no-cache-dir -r /app/requirements.txt"
        }
        Ecosystem::Node => {
            "if [ -e package-lock.json ] || [ -e npm-shrinkwrap.json ]; then exec npm ci \
             --no-audit --no-fund; else exec npm install --no-audit --no-fund; fi"
        }
        Ecosystem::Go => "exec go mod download",
        Ecosystem::Java => {
            "exec mvn -B -q -DskipTests -Dmaven.repo.local=/var/cache/app/m2 package"
        }
    };
    vec!["sh".into(), "-c".into(), script.into()]
}

fn environment(ecosystem: Ecosystem, ca: bool) -> Vec<(String, String)> {
    let mut env: Vec<(&str, &str)> = vec![("HOME", "/tmp")];
    match ecosystem {
        Ecosystem::Python => env.push(("PYTHONUNBUFFERED", "1")),
        Ecosystem::Node => env.extend([
            ("npm_config_cache", "/var/cache/app/npm"),
            ("npm_config_update_notifier", "false"),
        ]),
        Ecosystem::Go => env.extend([
            ("GOMODCACHE", "/app/.glassbox-deps/go"),
            ("GOPATH", "/var/cache/app/go"),
            ("GOCACHE", "/var/cache/app/go-build"),
            ("GOPROXY", "https://proxy.golang.org"),
            ("GOSUMDB", "sum.golang.org"),
            ("GOFLAGS", "-modcacherw"),
            ("GOTOOLCHAIN", "local"),
        ]),
        Ecosystem::Java => {}
    }
    if ca {
        // Added to what the box trusts (Go, Node); pip's replaces its own.
        env.extend([
            ("SSL_CERT_FILE", CA_IN_BOX),
            ("PIP_CERT", CA_IN_BOX),
            ("NODE_EXTRA_CA_CERTS", CA_IN_BOX),
        ]);
    }
    env.into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// The build box's own run spec, made by the core from the app's. Its
/// command, files, network and environment are the core's; the app's own
/// command, environment and warnings do not reach it.
pub fn spec(app: &RunSpec, build: &Build, name: String, ca: bool) -> RunSpec {
    let mut programs: Vec<String> = programs(build.ecosystem)
        .iter()
        .map(|p| p.to_string())
        .collect();
    programs.retain(|p| !app.programs.contains(p));
    programs.extend(app.programs.iter().cloned());
    let mut packages = app.packages.clone();
    for p in &build.packages {
        if !packages.contains(p) {
            packages.push(p.clone());
        }
    }
    RunSpec {
        name,
        project: app.project.clone(),
        source: app.source.clone(),
        command: command(build.ecosystem),
        programs,
        packages,
        libraries: app.libraries.clone(),
        env: environment(build.ecosystem, ca),
        port: None,
        restart: RestartPolicy::Never,
        limits: app.limits,
        // What registries send was not built here (DESIGN §6.1).
        untrusted: true,
        detected: format!(
            "downloads the dependencies of {} ({})",
            app.name,
            build.ecosystem.name()
        ),
        warnings: Vec::new(),
        project_file: None,
        answers: Vec::new(),
        same_as: None,
        build: Some(build.clone()),
        builds_for: Some(app.name.clone()),
    }
}

/// Whether a name in a build box's copy is never given to a build (§4.6:
/// never `.env`, `.git` or the secret patterns of phase 1).
fn secret(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        // Not plain text: left out rather than judged.
        return true;
    };
    let lower = name.to_ascii_lowercase();
    SECRET_FOLDERS.contains(&name)
        || [
            ".git",
            ".env",
            ".netrc",
            ".pgpass",
            ".git-credentials",
            ".docker",
            ".npmrc",
            ".pypirc",
            ".m2",
            "settings.xml",
            "settings-security.xml",
            "target",
        ]
        .contains(&name)
        || lower.starts_with(".env.")
        || ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"]
            .iter()
            .any(|k| lower.starts_with(k))
        || [
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            ".jks",
            ".keystore",
            ".gpg",
            ".asc",
        ]
        .iter()
        .any(|e| lower.ends_with(e))
}

/// Takes out of a build box's fresh copy everything its build does not get
/// (§4.6). Runs before the copy is put in place, so the build box never
/// sees it. Links are never followed: a link is removed as a link.
pub fn keep_inputs(copy: &Path, ecosystem: Ecosystem) -> io::Result<()> {
    match inputs(ecosystem) {
        Some(keep) => {
            for entry in fs::read_dir(copy)? {
                let entry = entry?;
                let name = entry.file_name();
                let wanted = keep.iter().any(|k| name == OsStr::new(k));
                if !(wanted && entry.file_type()?.is_file()) {
                    remove_tree(&entry.path())?;
                }
            }
            Ok(())
        }
        None => without_secrets(copy, 0),
    }
}

fn without_secrets(folder: &Path, depth: usize) -> io::Result<()> {
    if depth > crate::copy::MAX_DEPTH {
        return Err(io::Error::other("folders nested too deep"));
    }
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let path = entry.path();
        if secret(&entry.file_name()) {
            remove_tree(&path)?;
        } else if entry.file_type()?.is_dir() {
            without_secrets(&path, depth + 1)?;
        }
    }
    Ok(())
}

/// Reads `--registry-ca`: one or more PEM certificates, nothing else.
pub fn read_ca(path: &str) -> Result<String, String> {
    let fail = |e: &dyn std::fmt::Display| format!("--registry-ca {path}: {e}");
    let meta = fs::metadata(path).map_err(|e| fail(&e))?;
    if !meta.is_file() || meta.len() > MAX_CA {
        return Err(fail(&"not a certificate file of at most 256 KiB"));
    }
    let text = fs::read_to_string(path).map_err(|e| fail(&e))?;
    let trimmed = text.trim();
    if !trimmed.starts_with("-----BEGIN CERTIFICATE-----")
        || !trimmed.ends_with("-----END CERTIFICATE-----")
        || text.contains("PRIVATE KEY")
    {
        return Err(fail(&"not PEM certificates (a private key is never taken)"));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use paddock_api::Limits;

    fn app() -> RunSpec {
        RunSpec {
            name: "web".into(),
            project: "shop".into(),
            source: "/home/u/shop".into(),
            command: vec!["/app/.venv/bin/python".into(), "/app/app.py".into()],
            programs: vec!["python3".into()],
            packages: vec!["python3".into()],
            libraries: Vec::new(),
            env: vec![("SECRET_TOKEN".into(), "x".into())],
            port: Some(5000),
            restart: RestartPolicy::OnFailure,
            limits: Limits::default(),
            untrusted: false,
            detected: String::new(),
            warnings: vec![("w".into(), "f".into())],
            project_file: Some("boxes: {}".into()),
            answers: Vec::new(),
            same_as: None,
            build: None,
            builds_for: None,
        }
    }

    #[test]
    fn the_build_box_is_the_cores_not_the_clients() {
        // §4.6: command, environment and files are chosen here; the app's
        // command, variables (which may hold secrets) and file never reach it.
        let build = Build {
            ecosystem: Ecosystem::Python,
            packages: vec!["python3-venv".into()],
        };
        let s = spec(&app(), &build, "web-build".into(), false);
        assert_eq!(s.builds_for.as_deref(), Some("web"));
        assert!(s.command[2].contains("pip install") && s.command[2].contains("requirements.txt"));
        assert!(s.env.iter().all(|(k, _)| k != "SECRET_TOKEN"));
        assert!(s.project_file.is_none() && s.warnings.is_empty());
        assert!(s.untrusted && s.restart == RestartPolicy::Never && s.port.is_none());
        assert!(s.packages.contains(&"python3-venv".to_string()));
        assert_eq!(s.programs.iter().filter(|p| *p == "python3").count(), 1);
        assert!(
            s.env.iter().all(|(k, _)| k != "PIP_CERT"),
            "no CA unless set"
        );
        let with_ca = spec(&app(), &build, "web-build".into(), true);
        assert!(with_ca.env.contains(&("PIP_CERT".into(), CA_IN_BOX.into())));
        // Every kind has a command, registries and something to bring back.
        for e in [
            Ecosystem::Python,
            Ecosystem::Node,
            Ecosystem::Go,
            Ecosystem::Java,
        ] {
            assert!(!command(e)[2].is_empty() && !outputs(e).is_empty());
            assert!(!e.registries().is_empty());
        }
        let go = spec(
            &app(),
            &Build {
                ecosystem: Ecosystem::Go,
                packages: vec![],
            },
            "web-build".into(),
            false,
        );
        assert!(go
            .env
            .contains(&("GOPROXY".into(), "https://proxy.golang.org".into())));
    }

    fn tree(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "glassbox-build-{name}-{}",
            paddock_api::util::random_id(6).unwrap()
        ));
        for d in ["src/main/java", ".git", "deep/.ssh", "target", "sub"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        for f in [
            "requirements.txt",
            "app.py",
            ".env",
            ".env.local",
            "go.mod",
            "pom.xml",
            "src/main/java/App.java",
            "sub/server.key",
            "sub/id_ed25519",
            "sub/.npmrc",
            "deep/.ssh/config",
            ".git/config",
        ] {
            fs::write(dir.join(f), "x").unwrap();
        }
        std::os::unix::fs::symlink("/etc/shadow", dir.join("go.sum")).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap() {
                let e = e.unwrap();
                out.push(e.path().strip_prefix(dir).unwrap().display().to_string());
                if e.file_type().unwrap().is_dir() {
                    stack.push(e.path());
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn a_build_box_gets_only_what_its_build_needs_and_never_a_secret() {
        // §4.6, T42: manifests only for Python, Node and Go (a link in place
        // of one is not taken), the source without secrets for Java.
        let dir = tree("py");
        keep_inputs(&dir, Ecosystem::Python).unwrap();
        assert_eq!(names(&dir), ["requirements.txt"]);
        fs::remove_dir_all(&dir).unwrap();
        let dir = tree("go");
        keep_inputs(&dir, Ecosystem::Go).unwrap();
        assert_eq!(names(&dir), ["go.mod"], "go.sum was a link");
        fs::remove_dir_all(&dir).unwrap();
        let dir = tree("java");
        keep_inputs(&dir, Ecosystem::Java).unwrap();
        assert_eq!(
            names(&dir),
            [
                "app.py",
                "deep",
                "go.mod",
                "go.sum",
                "pom.xml",
                "requirements.txt",
                "src",
                "src/main",
                "src/main/java",
                "src/main/java/App.java",
                "sub"
            ]
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_certificates_are_taken_as_a_registry_authority() {
        let dir = std::env::temp_dir().join(format!(
            "glassbox-ca-{}",
            paddock_api::util::random_id(6).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ca.pem");
        fs::write(
            &ok,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(read_ca(ok.to_str().unwrap()).is_ok());
        let key = dir.join("key.pem");
        fs::write(
            &key,
            "-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n-----END CERTIFICATE-----",
        )
        .unwrap();
        assert!(read_ca(key.to_str().unwrap()).is_err());
        assert!(read_ca(dir.to_str().unwrap()).is_err(), "a folder");
        assert!(read_ca("/nonexistent/ca.pem").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
