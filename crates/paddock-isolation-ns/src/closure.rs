//! The closure of a box (SEC-1): whole installed packages, never the machine's
//! root. `dpkg` answers which packages exist, what they depend on and which
//! files they hold (ARCH-1). The files are hard linked into a directory that
//! is then mounted read-only in the box.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use crate::sys::{context, cpath};

/// Present in every box: the C library, a shell, basic tools, and the safe
/// grant class (CA certificates, time zones, locales).
pub const BASE_PACKAGES: &[&str] = &[
    "base-files",
    "ca-certificates",
    "coreutils",
    "dash",
    "findutils",
    "grep",
    "libc-bin",
    "libc6",
    "media-types",
    "netbase",
    "sed",
    "tzdata",
];

/// Changed whenever the layout of a built closure changes.
const LAYOUT: u32 = 3;
const DPKG_STATUS: &str = "/var/lib/dpkg/status";
const TOP_LEVEL: &[&str] = &["bin", "sbin", "lib", "lib32", "lib64", "libx32", "usr"];
const PROGRAM_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
/// Files under /etc that packages ship and their programs need. Everything
/// else under /etc stays outside.
const ETC_FROM_PACKAGES: &[&str] = &[
    "/etc/java-",
    // Maven's own configuration (its conf folder links here); for a Maven
    // build box (C1).
    "/etc/maven",
    "/etc/python3",
    "/etc/ssl/openssl.cnf",
    "/etc/ld.so.conf",
    "/etc/mime.types",
    "/etc/protocols",
    "/etc/services",
];

#[derive(Debug, Default, Clone)]
struct Package {
    version: String,
    /// Each entry is a list of alternatives; one of them is required.
    depends: Vec<Vec<String>>,
}

/// The installed packages of this machine.
#[derive(Debug, Default)]
pub struct PackageDb {
    packages: HashMap<String, Package>,
    provides: HashMap<String, Vec<String>>,
    stamp: Option<SystemTime>,
    /// Packages of a program, keyed by its name and the file it leads to.
    programs: HashMap<(String, PathBuf), Vec<String>>,
    libraries: HashMap<String, Vec<String>>,
}

fn command_output(command: &mut Command) -> io::Result<String> {
    let described = format!("{command:?}");
    let output = context(command.env("LC_ALL", "C").output(), || {
        format!("run {described}")
    })?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{described} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// "name:any (>= 1.0) [amd64]" is the package "name".
fn bare_name(entry: &str) -> &str {
    let entry = entry.trim();
    let end = entry
        .find(|c: char| c.is_whitespace() || c == '(' || c == ':' || c == '[')
        .unwrap_or(entry.len());
    &entry[..end]
}

fn stamp() -> io::Result<SystemTime> {
    context(fs::metadata(DPKG_STATUS).and_then(|m| m.modified()), || {
        format!("read {DPKG_STATUS}")
    })
}

impl PackageDb {
    pub fn load() -> io::Result<PackageDb> {
        let stamp = stamp()?;
        let text = command_output(Command::new("dpkg-query").arg("-W").arg(
            "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Pre-Depends}\t${Depends}\t${Provides}\n",
        ))?;
        let mut db = PackageDb::parse(&text);
        db.stamp = Some(stamp);
        Ok(db)
    }

    /// True when packages changed since [`PackageDb::load`].
    pub fn stale(&self) -> io::Result<bool> {
        Ok(self.stamp != Some(stamp()?))
    }

    pub fn parse(text: &str) -> PackageDb {
        let mut db = PackageDb::default();
        for line in text.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() != 6 || !fields[0].starts_with("ii") {
                continue;
            }
            let name = fields[1].to_string();
            let depends = [fields[3], fields[4]]
                .iter()
                .flat_map(|list| list.split(','))
                .filter(|group| !group.trim().is_empty())
                .map(|group| group.split('|').map(|a| bare_name(a).to_string()).collect())
                .collect();
            for provided in fields[5].split(',').filter(|p| !p.trim().is_empty()) {
                db.provides
                    .entry(bare_name(provided).to_string())
                    .or_default()
                    .push(name.clone());
            }
            let package = db.packages.entry(name).or_default();
            package.version = fields[2].to_string();
            package.depends = depends;
        }
        db
    }

    /// [`program_packages`], remembered: asking `dpkg` takes longer than the
    /// rest of a box start (FST-1).
    pub fn program(&mut self, program: &str) -> io::Result<Vec<String>> {
        let found = PROGRAM_DIRS
            .iter()
            .map(|d| Path::new(d).join(program))
            .find(|p| p.exists());
        // An alternative switched to another file is looked up again.
        let key = match found {
            Some(path) => Some((program.to_string(), fs::canonicalize(path)?)),
            None => None,
        };
        if let Some(known) = key.as_ref().and_then(|k| self.programs.get(k)) {
            return Ok(known.clone());
        }
        let packages = program_packages(program)?;
        if let Some(key) = key {
            self.programs.insert(key, packages.clone());
        }
        Ok(packages)
    }

    /// [`library_packages`] of one library, remembered.
    pub fn library(&mut self, soname: &str) -> io::Result<Vec<String>> {
        if let Some(known) = self.libraries.get(soname) {
            return Ok(known.clone());
        }
        let packages = library_packages(std::slice::from_ref(&soname.to_string()))?;
        self.libraries.insert(soname.to_string(), packages.clone());
        Ok(packages)
    }

    pub fn installed(&self, name: &str) -> bool {
        self.packages.contains_key(name)
    }

    fn pick(&self, alternatives: &[String]) -> Option<&str> {
        alternatives
            .iter()
            .find_map(|name| match self.packages.get_key_value(name) {
                Some((k, _)) => Some(k.as_str()),
                None => self.provides.get(name)?.first().map(String::as_str),
            })
    }

    /// The packages in `roots` and everything they depend on. A root that is
    /// not installed is an error.
    pub fn resolve(&self, roots: &[String]) -> io::Result<BTreeSet<String>> {
        let mut done = BTreeSet::new();
        let mut queue = VecDeque::new();
        for root in roots {
            let name = self.pick(std::slice::from_ref(root)).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("the package {root} is not installed on this machine"),
                )
            })?;
            queue.push_back(name.to_string());
        }
        while let Some(name) = queue.pop_front() {
            if !done.insert(name.clone()) {
                continue;
            }
            if let Some(package) = self.packages.get(&name) {
                for group in &package.depends {
                    // dpkg guarantees installed packages have their
                    // dependencies; a missing one would show up as a program
                    // that cannot start inside the box.
                    if let Some(next) = self.pick(group) {
                        queue.push_back(next.to_string());
                    }
                }
            }
        }
        Ok(done)
    }

    /// Identifies a set of packages and their versions.
    fn key(&self, set: &BTreeSet<String>) -> io::Result<String> {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        LAYOUT.hash(&mut hasher);
        for name in set {
            name.hash(&mut hasher);
            self.packages
                .get(name)
                .map(|p| &p.version)
                .hash(&mut hasher);
        }
        // Items copied from the machine's /etc.
        for path in ["/etc/ssl/certs/ca-certificates.crt", "/etc/alternatives"] {
            match fs::metadata(path) {
                Ok(m) => (m.mtime(), m.mtime_nsec()).hash(&mut hasher),
                Err(e) if e.kind() == io::ErrorKind::NotFound => 0.hash(&mut hasher),
                Err(e) => return context(Err(e), || format!("read {path}")),
            }
        }
        match fs::read_link("/etc/localtime") {
            Ok(target) => target.hash(&mut hasher),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
                ) =>
            {
                0.hash(&mut hasher)
            }
            Err(e) => return context(Err(e), || "read /etc/localtime".into()),
        }
        Ok(format!("{:016x}", hasher.finish()))
    }
}

/// The package that owns `path`, if any.
fn owner(path: &Path) -> io::Result<Option<String>> {
    // dpkg may record the path with or without the /usr prefix.
    let mut candidates = vec![path.to_path_buf()];
    if let Ok(rest) = path.strip_prefix("/usr") {
        candidates.push(Path::new("/").join(rest));
    }
    for candidate in candidates {
        let output = context(
            Command::new("dpkg-query")
                .arg("-S")
                .arg(&candidate)
                .env("LC_ALL", "C")
                .output(),
            || "run dpkg-query".into(),
        )?;
        match output.status.code() {
            Some(0) => {
                let text = String::from_utf8_lossy(&output.stdout);
                // "pkg:arch, other: /path"
                if let Some(line) = text.lines().find(|l| !l.starts_with("diversion ")) {
                    return Ok(Some(
                        bare_name(line.split(',').next().unwrap_or(line)).into(),
                    ));
                }
            }
            Some(1) => {} // no package has this path
            _ => {
                return Err(io::Error::other(format!(
                    "dpkg-query failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )))
            }
        }
    }
    Ok(None)
}

/// A program path and every link it points through: `/usr/bin/python3` and
/// the `python3.12` it names may belong to different packages.
fn link_chain(start: &Path) -> io::Result<Vec<PathBuf>> {
    let mut chain = vec![start.to_path_buf()];
    let mut current = start.to_path_buf();
    for _ in 0..16 {
        let meta = context(fs::symlink_metadata(&current), || {
            format!("read {}", current.display())
        })?;
        if !meta.file_type().is_symlink() {
            break;
        }
        let target = fs::read_link(&current)?;
        let parent = current.parent().unwrap_or(Path::new("/"));
        // Resolve "..", which may appear in relative targets.
        let mut next = PathBuf::new();
        for part in parent.join(target).components() {
            match part {
                Component::ParentDir => {
                    next.pop();
                }
                Component::CurDir => {}
                other => next.push(other),
            }
        }
        current = next;
        chain.push(current.clone());
    }
    let real = context(fs::canonicalize(start), || {
        format!("resolve {}", start.display())
    })?;
    if !chain.contains(&real) {
        chain.push(real);
    }
    Ok(chain)
}

/// The packages providing a program such as `python3` or `java`.
pub fn program_packages(program: &str) -> io::Result<Vec<String>> {
    if program.is_empty() || program.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{program:?} is not a program name"),
        ));
    }
    for dir in PROGRAM_DIRS {
        let path = Path::new(dir).join(program);
        if !path.try_exists()? {
            continue;
        }
        let mut packages = Vec::new();
        let chain = link_chain(&path)?;
        for link in &chain {
            if let Some(package) = owner(link)? {
                if !packages.contains(&package) {
                    packages.push(package);
                }
            }
        }
        // The program itself, at the end of the chain, must be packaged.
        let real = chain.last().map(PathBuf::as_path).unwrap_or(&path);
        if packages.is_empty() || owner(real)?.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "{program} does not come from a system package, so it cannot be put in a box"
                ),
            ));
        }
        return Ok(packages);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("{program} is not installed on this machine"),
    ))
}

/// The packages providing shared libraries, by soname.
pub fn library_packages(sonames: &[String]) -> io::Result<Vec<String>> {
    if sonames.is_empty() {
        return Ok(Vec::new());
    }
    let listing = command_output(Command::new("ldconfig").arg("-p"))?;
    let mut packages = Vec::new();
    for soname in sonames {
        // "	libz.so.1 (libc6,x86-64) => /lib/x86_64-linux-gnu/libz.so.1"
        let path = listing
            .lines()
            .filter_map(|line| line.trim().split_once(" => "))
            .find(|(left, _)| left.split(' ').next() == Some(soname.as_str()))
            .map(|(_, path)| PathBuf::from(path))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("the library {soname} is not installed on this machine"),
                )
            })?;
        let real = context(fs::canonicalize(&path), || {
            format!("resolve {}", path.display())
        })?;
        let found = match owner(&real)? {
            Some(p) => Some(p),
            None => owner(&path)?,
        };
        packages.push(found.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("the library {soname} does not come from a system package"),
            )
        })?);
    }
    Ok(packages)
}

/// Creates `root/relative` one level at a time with mode 0755, whatever the
/// umask is. Refuses to pass through a symbolic link.
fn make_dirs(root: &Path, relative: &Path) -> io::Result<PathBuf> {
    let mut path = root.to_path_buf();
    for part in relative.components() {
        match part {
            Component::RootDir => continue,
            Component::Normal(name) => path.push(name),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unexpected path {}", relative.display()),
                ))
            }
        }
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a directory", path.display()),
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                context(fs::create_dir(&path), || {
                    format!("create {}", path.display())
                })?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
            }
            Err(e) => return context(Err(e), || format!("read {}", path.display())),
        }
    }
    Ok(path)
}

fn has_file_capabilities(path: &Path) -> io::Result<bool> {
    let c = cpath(path)?;
    let name = b"security.capability\0";
    // SAFETY: valid strings; a null buffer of size zero only asks for the size.
    let n = unsafe { libc::lgetxattr(c.as_ptr(), name.as_ptr().cast(), std::ptr::null_mut(), 0) };
    if n >= 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENODATA | libc::EOPNOTSUPP) => Ok(false),
        _ => context(Err(error), || format!("inspect {}", path.display())),
    }
}

/// Copies the contents without extended attributes or special mode bits.
fn plain_copy(from: &Path, to: &Path, mode: u32) -> io::Result<()> {
    context(
        fs::copy(from, to)
            .and_then(|_| fs::set_permissions(to, fs::Permissions::from_mode(mode & 0o777))),
        || format!("copy {}", from.display()),
    )
}

/// Adds one file or symbolic link. A privileged file (setuid, setgid or with
/// capabilities) is copied without its privileges, so that the closure never
/// keeps an old privileged program alive on the machine (SEC-5).
fn add_entry(from: &Path, meta: &fs::Metadata, to: &Path) -> io::Result<()> {
    if fs::symlink_metadata(to).is_ok() {
        return Ok(()); // listed by two packages
    }
    if meta.file_type().is_symlink() {
        let target = context(fs::read_link(from), || format!("read {}", from.display()))?;
        return context(symlink(target, to), || format!("link {}", to.display()));
    }
    if !meta.is_file() {
        return Ok(()); // sockets and device nodes are not part of a closure
    }
    if meta.mode() & 0o6000 != 0 || has_file_capabilities(from)? {
        return plain_copy(from, to, meta.mode());
    }
    match fs::hard_link(from, to) {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EXDEV | libc::EMLINK | libc::EPERM)
            ) =>
        {
            plain_copy(from, to, meta.mode())
        }
        Err(e) => context(Err(e), || format!("link {}", from.display())),
    }
}

fn wanted_etc(path: &str) -> bool {
    ETC_FROM_PACKAGES.iter().any(|p| path.starts_with(p))
}

fn populate(db_files: &str, packages: &BTreeSet<String>, root: &Path) -> io::Result<()> {
    // Mirror the machine's /bin -> usr/bin style layout.
    for top in TOP_LEVEL {
        let host = Path::new("/").join(top);
        match fs::symlink_metadata(&host) {
            Ok(m) if m.file_type().is_symlink() => {
                symlink(fs::read_link(&host)?, root.join(top))?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return context(Err(e), || format!("read /{top}")),
        }
    }
    make_dirs(root, Path::new("usr"))?;
    make_dirs(root, Path::new("etc"))?;

    let mut real_parents: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    let mut python_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for line in db_files.lines() {
        if !line.starts_with('/') || line == "/." {
            continue; // blank lines and notes about diversions
        }
        if ["/usr/share/doc/", "/usr/share/man/", "/usr/share/info/"]
            .iter()
            .any(|p| line.starts_with(p))
        {
            continue;
        }
        let path = Path::new(line);
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        let real_parent = match real_parents.get(parent) {
            Some(p) => p.clone(),
            None => {
                let resolved = match fs::canonicalize(parent) {
                    Ok(p) => Some(p),
                    // Left out of a minimised installation.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return context(Err(e), || format!("resolve {line}")),
                };
                real_parents.insert(parent.to_path_buf(), resolved.clone());
                resolved
            }
        };
        let Some(real_parent) = real_parent else {
            continue;
        };
        let real = real_parent.join(name);
        let in_etc = real.starts_with("/etc");
        let in_tree = TOP_LEVEL
            .iter()
            .any(|t| real.starts_with(Path::new("/").join(t)));
        if !(in_tree || in_etc && wanted_etc(line)) {
            continue;
        }
        let meta = match fs::symlink_metadata(&real) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return context(Err(e), || format!("read {}", real.display())),
        };
        let relative = real.strip_prefix("/").map_err(io::Error::other)?;
        // A top-level link such as /bin is already in place.
        if relative.components().count() == 1 {
            continue;
        }
        if meta.is_dir() {
            make_dirs(root, relative)?;
        } else if !in_etc || meta.file_type().is_symlink() || meta.mode() & 0o004 != 0 {
            // Configuration that not every user may read stays outside.
            let parent = relative.parent().unwrap_or(Path::new(""));
            let dir = make_dirs(root, parent)?;
            add_entry(&real, &meta, &dir.join(name))?;
            if meta.is_file() && name.as_encoded_bytes().ends_with(b".py") {
                python_dirs.insert(real_parent.clone());
            }
        }
    }
    add_python_caches(root, &python_dirs)?;

    // /bin/sh may be made by an installation script rather than listed.
    let shell = root.join("usr/bin/sh");
    if fs::symlink_metadata(&shell).is_err() && root.join("usr/bin/dash").exists() {
        symlink("dash", &shell)?;
    }

    add_certificates(root, packages)?;
    add_alternatives(root)?;
    add_localtime(root)?;
    build_library_cache(root)
}

/// Compiled Python files are made by installation scripts, so no package
/// lists them. Without them Python compiles every module again at each start
/// and tries to write into read-only folders. Only regular, world-readable
/// `__pycache__/<name>.<tag>.pyc` files of a `<name>.py` already in the
/// closure are taken (SEC-1: nothing beyond the packages' own sources).
fn add_python_caches(root: &Path, dirs: &BTreeSet<PathBuf>) -> io::Result<()> {
    for dir in dirs {
        let cache = dir.join("__pycache__");
        match fs::symlink_metadata(&cache) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return context(Err(e), || format!("read {}", cache.display())),
        }
        let Ok(relative) = cache.strip_prefix("/") else {
            continue;
        };
        let mut target = None;
        for entry in context(fs::read_dir(&cache), || format!("list {}", cache.display()))? {
            let entry = entry?;
            let file = entry.file_name();
            let Some(text) = file.to_str() else {
                continue;
            };
            let Some(stem) = text.strip_suffix(".pyc").and_then(|t| t.split('.').next()) else {
                continue;
            };
            let source = root
                .join(dir.strip_prefix("/").unwrap_or(dir))
                .join(format!("{stem}.py"));
            let meta = fs::symlink_metadata(entry.path())?;
            if !meta.is_file() || meta.mode() & 0o004 == 0 || !source.is_file() {
                continue;
            }
            let into = match &target {
                Some(t) => t,
                None => target.insert(make_dirs(root, relative)?),
            };
            add_entry(&entry.path(), &meta, &into.join(&file))?;
        }
    }
    Ok(())
}

/// Public certificate authorities only: links into the ca-certificates
/// package, the bundle built from them, and Java's copy of the same set.
fn add_certificates(root: &Path, packages: &BTreeSet<String>) -> io::Result<()> {
    let host = Path::new("/etc/ssl/certs");
    if !host.try_exists()? {
        return Ok(());
    }
    let target = make_dirs(root, Path::new("etc/ssl/certs"))?;
    for entry in fs::read_dir(host)? {
        let entry = entry?;
        let from = entry.path();
        let meta = fs::symlink_metadata(&from)?;
        let public_link = meta.file_type().is_symlink() && {
            let link = fs::read_link(&from)?;
            // Either a certificate of the package or a hash name next to it.
            link.starts_with("/usr/share/ca-certificates") || link.components().count() == 1
        };
        if public_link || entry.file_name() == "ca-certificates.crt" {
            add_entry(&from, &meta, &target.join(entry.file_name()))?;
        }
    }
    let java = host.join("java/cacerts");
    if java.try_exists()? && packages.iter().any(|p| p.starts_with("openjdk-")) {
        let dir = make_dirs(root, Path::new("etc/ssl/certs/java"))?;
        let real = fs::canonicalize(&java)?;
        plain_copy(&real, &dir.join("cacerts"), 0o644)?;
    }
    Ok(())
}

/// Recreates the `/etc/alternatives` links whose target is in the closure.
fn add_alternatives(root: &Path) -> io::Result<()> {
    let host = Path::new("/etc/alternatives");
    if !host.try_exists()? {
        return Ok(());
    }
    let target_dir = make_dirs(root, Path::new("etc/alternatives"))?;
    for entry in fs::read_dir(host)? {
        let entry = entry?;
        let real = match fs::canonicalize(entry.path()) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue, // dangling
            Err(e) => return Err(e),
        };
        let Ok(relative) = real.strip_prefix("/") else {
            continue;
        };
        if fs::symlink_metadata(root.join(relative)).is_ok() {
            symlink(&real, target_dir.join(entry.file_name()))?;
        }
    }
    add_alternative_commands(root)
}

/// Links such as `/usr/bin/java -> /etc/alternatives/java` are made by an
/// installation script, so no package lists them.
fn add_alternative_commands(root: &Path) -> io::Result<()> {
    for folder in ["usr/bin", "usr/sbin"] {
        let host = Path::new("/").join(folder);
        if !root.join(folder).is_dir() {
            continue;
        }
        for entry in context(fs::read_dir(&host), || format!("list {}", host.display()))? {
            let entry = entry?;
            if !entry.file_type()?.is_symlink() {
                continue;
            }
            let target = fs::read_link(entry.path())?;
            let link = root.join(folder).join(entry.file_name());
            if target.starts_with("/etc/alternatives")
                && fs::symlink_metadata(root.join(target.strip_prefix("/").unwrap_or(&target)))
                    .is_ok()
                && fs::symlink_metadata(&link).is_err()
            {
                context(symlink(&target, &link), || {
                    format!("link {}", link.display())
                })?;
            }
        }
    }
    Ok(())
}

fn add_localtime(root: &Path) -> io::Result<()> {
    match fs::read_link("/etc/localtime") {
        Ok(target) => symlink(target, root.join("etc/localtime")),
        // Not a link: the box uses UTC.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
            ) =>
        {
            Ok(())
        }
        Err(e) => context(Err(e), || "read /etc/localtime".into()),
    }
}

fn build_library_cache(root: &Path) -> io::Result<()> {
    let conf = root.join("etc/ld.so.conf");
    if !conf.try_exists()? {
        fs::write(&conf, "include /etc/ld.so.conf.d/*.conf\n")?;
        fs::set_permissions(&conf, fs::Permissions::from_mode(0o644))?;
    }
    command_output(
        Command::new("ldconfig")
            .arg("-X")
            .arg("-r")
            .arg(root)
            .args(["-C", "/etc/ld.so.cache", "-f", "/etc/ld.so.conf"]),
    )?;
    fs::set_permissions(
        root.join("etc/ld.so.cache"),
        fs::Permissions::from_mode(0o644),
    )
}

/// Removes a half-built or unused closure.
fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            context(Err(e), || format!("remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Returns the directory holding the closure of `roots` (plus the base
/// packages), building it unless it exists already. The caller must not build
/// concurrently into the same `store`.
pub fn build(db: &PackageDb, store: &Path, roots: &[String]) -> io::Result<PathBuf> {
    let mut all: Vec<String> = roots.to_vec();
    all.extend(
        BASE_PACKAGES
            .iter()
            .filter(|p| db.installed(p))
            .map(|p| p.to_string()),
    );
    let set = db.resolve(&all)?;
    let key = db.key(&set)?;
    let done = store.join(&key);
    if done.try_exists()? {
        return Ok(done);
    }
    let temporary = store.join(format!(".building-{key}"));
    remove(&temporary)?;
    context(fs::create_dir(&temporary), || {
        format!("create {}", temporary.display())
    })?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))?;

    let built = command_output(Command::new("dpkg-query").arg("-L").args(&set))
        .and_then(|files| populate(&files, &set, &temporary))
        .and_then(|()| {
            context(fs::rename(&temporary, &done), || {
                format!("finish {}", done.display())
            })
        });
    if let Err(first) = built {
        return match remove(&temporary) {
            Ok(()) => Err(first),
            Err(cleanup) => Err(io::Error::new(
                first.kind(),
                format!("{first}; cleanup also failed: {cleanup}"),
            )),
        };
    }
    Ok(done)
}

/// Removes closures that no box refers to.
pub fn collect_garbage(store: &Path, keep: &[PathBuf]) -> io::Result<()> {
    for entry in context(fs::read_dir(store), || format!("list {}", store.display()))? {
        let path = entry?.path();
        if !keep.contains(&path) {
            remove(&path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> PackageDb {
        PackageDb::parse(concat!(
            "ii \tapp\t1\tlibpre (>= 2)\tliba:any, missing | libb [amd64], virt\t\n",
            "ii \tliba\t1\t\t\t\n",
            "ii \tlibb\t1\t\tliba\t\n",
            "ii \tlibpre\t2\t\t\t\n",
            "ii \treal\t3\t\t\tvirt (= 1), other\n",
            "ii \tunrelated\t1\t\t\t\n",
            "rc \tremoved\t1\t\t\t\n",
        ))
    }

    #[test]
    fn resolves_dependencies_alternatives_and_virtual_packages() {
        let set = db().resolve(&["app".to_string()]).unwrap();
        let names: Vec<&str> = set.iter().map(String::as_str).collect();
        assert_eq!(names, ["app", "liba", "libb", "libpre", "real"]);
    }

    #[test]
    fn a_package_that_is_not_installed_is_an_error() {
        assert!(db().resolve(&["removed".to_string()]).is_err());
        assert!(db().resolve(&["nothing".to_string()]).is_err());
    }

    #[test]
    fn only_listed_etc_files_are_taken() {
        assert!(wanted_etc("/etc/java-17-openjdk/security/java.security"));
        for secret in [
            "/etc/shadow",
            "/etc/passwd",
            "/etc/sudoers",
            "/etc/ssh/sshd_config",
        ] {
            assert!(!wanted_etc(secret), "{secret}");
        }
    }

    #[test]
    fn closure_directories_never_follow_links() {
        let base = std::env::temp_dir().join(format!("glassbox-closure-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        symlink("/tmp", base.join("link")).unwrap();
        assert!(make_dirs(&base, Path::new("link/x")).is_err());
        assert!(make_dirs(&base, Path::new("../x")).is_err());
        fs::remove_dir_all(&base).unwrap();
    }
}
