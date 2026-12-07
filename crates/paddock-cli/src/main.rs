//! The `glassbox` command line client (DESIGN §11.3). Runs with the calling
//! user's rights only and talks to the core over its Unix socket (SEC-6).
//! Uses only the five concepts of USE-2: box, project, grant, seal, tier.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use paddock_api::util::{human_bytes, printable, random_id, shorten, timestamp};
use paddock_api::{
    AccessLine, Answer, BoxInfo, BoxRef, BoxState, BuildBox, Client, ClientError, Event, Limits,
    LineState, Request, Response, RestartPolicy, Role, RunRecord, Stream, Warning, WhyReport,
    DEFAULT_SOCKET,
};
use paddock_check::detect::{detect, Detection, Options};
use paddock_check::{host, Line, Status};

const USAGE: &str = "glassbox: run apps in sealed, see-through boxes

  glassbox check [path]          Can this machine and this app run here?
  glassbox run [path]            Run a project folder or program in a box
      --name N  --project P      Names (default: the folder's name for both)
      -d, --detach               Do not watch the output
      --env NAME=value           Set a variable (repeatable)
      --memory 512M --cpus 1.5 --pids 200
      --restart never|on-failure
      --untrusted                You did not write this program
      -- command ...             Use this start command
  glassbox apply [folder]        Put the project's glassbox.yaml in force
  glassbox grant <box> egress <host>[:port][/udp]
                                 Add an outside line to glassbox.yaml here, then apply
  glassbox approve <box> egress <host>[:port][/udp]
                                 Open a line of glassbox.yaml that waits for you
  glassbox revoke <box> egress <host>[:port][/udp]
                                 Take an approval back; the line closes at once
  glassbox forget <project>      Free a project you no longer need (its boxes removed
                                 first): its folder, file and approvals are let go
  glassbox trust <project> [folder]   Open what this app's glassbox.yaml declares
  glassbox untrust <project>          without asking (or stop)
  glassbox setting [ask-me-first | allow-as-written]
  glassbox agent approve|revoke <user>   For root: an agent user's outside access
  glassbox ingress assign <host|port[/udp]> --user N
  glassbox ingress unassign <host|port[/udp]>   For root: who may use a public
  glassbox ingress list                         host name or machine port
  glassbox network               What is declared, open, listening and in use
  glassbox ps                    List your boxes
  glassbox logs <box>            Show output   [-f] [--tail N] [--search TEXT]
  glassbox why <box>             Explain what happened to a box
  glassbox stop <box>            Stop a box
  glassbox rm <box>              Delete a box
      -y, --yes                  Confirm deleting another user's box (named with --user)

Everywhere: --project P, --socket PATH (or GLASSBOX_SOCKET), --agent
For root: --user ID reaches that user's box; without it a name means your own box";

#[derive(Debug, Default)]
struct Args {
    command: String,
    positional: Vec<String>,
    name: Option<String>,
    project: Option<String>,
    /// The box's owner, for root reaching another user's box (RT3-1).
    user: Option<u32>,
    socket: Option<PathBuf>,
    agent: bool,
    /// `rm`: confirm deleting another user's box (for scripts).
    yes: bool,
    detach: bool,
    follow: bool,
    untrusted: bool,
    tail: Option<u32>,
    search: Option<String>,
    env: Vec<(String, String)>,
    memory: Option<u64>,
    cpus: Option<f64>,
    pids: Option<u32>,
    restart: Option<RestartPolicy>,
    trailing: Option<Vec<String>>,
}

/// "512M" or "2G" as bytes.
fn parse_size(text: &str) -> Option<u64> {
    let (digits, factor) = match text.char_indices().last()? {
        (i, 'k' | 'K') => (&text[..i], 1 << 10),
        (i, 'm' | 'M') => (&text[..i], 1 << 20),
        (i, 'g' | 'G') => (&text[..i], 1 << 30),
        _ => (text, 1),
    };
    digits.parse::<u64>().ok()?.checked_mul(factor)
}

fn parse(mut input: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut args = Args {
        command: input.next().unwrap_or_else(|| "help".into()),
        ..Args::default()
    };
    while let Some(word) = input.next() {
        let mut value = || input.next().ok_or_else(|| format!("{word} needs a value"));
        let number = |text: String| -> Result<u32, String> {
            text.parse()
                .map_err(|_| format!("\"{text}\" is not a whole number"))
        };
        match word.as_str() {
            "--" => {
                args.trailing = Some(input.collect());
                break;
            }
            "--name" => args.name = Some(value()?),
            "--project" => args.project = Some(value()?),
            "--user" => args.user = Some(number(value()?)?),
            "--socket" => args.socket = Some(value()?.into()),
            "--agent" => args.agent = true,
            "-y" | "--yes" => args.yes = true,
            "-d" | "--detach" => args.detach = true,
            "-f" | "--follow" => args.follow = true,
            "--untrusted" => args.untrusted = true,
            "--tail" => args.tail = Some(number(value()?)?),
            "--search" => args.search = Some(value()?),
            "--env" => {
                let text = value()?;
                let (k, v) = text
                    .split_once('=')
                    .ok_or_else(|| format!("--env needs NAME=value, not \"{text}\""))?;
                args.env.push((k.into(), v.into()));
            }
            "--memory" => {
                let text = value()?;
                args.memory = Some(
                    parse_size(&text)
                        .ok_or_else(|| format!("\"{text}\" is not a size such as 512M or 2G"))?,
                );
            }
            "--cpus" => {
                let text = value()?;
                args.cpus = Some(
                    text.parse()
                        .map_err(|_| format!("\"{text}\" is not a number"))?,
                );
            }
            "--pids" => args.pids = Some(number(value()?)?),
            "--restart" => {
                args.restart = Some(match value()?.as_str() {
                    "never" => RestartPolicy::Never,
                    "on-failure" => RestartPolicy::OnFailure,
                    other => return Err(format!("--restart is never or on-failure, not {other}")),
                })
            }
            w if w.starts_with('-') => return Err(format!("unknown option {w}")),
            _ => args.positional.push(word),
        }
    }
    Ok(args)
}

/// Why a command did not succeed, with a suggested action (USE-3).
struct Failure {
    message: String,
    fix: String,
    /// The command itself was wrong; the service is told (FAIL-1).
    usage: bool,
}

impl Failure {
    fn new(message: impl Into<String>, fix: impl Into<String>) -> Failure {
        Failure {
            message: message.into(),
            fix: fix.into(),
            usage: false,
        }
    }

    fn usage(message: impl Into<String>, fix: impl Into<String>) -> Failure {
        Failure {
            usage: true,
            ..Failure::new(message, fix)
        }
    }
}

impl From<ClientError> for Failure {
    fn from(e: ClientError) -> Self {
        let fix = match &e {
            ClientError::Refused { suggested_fix, .. } => suggested_fix.clone(),
            ClientError::Connect(c) if c.kind() == std::io::ErrorKind::PermissionDenied => {
                "Run with sudo, or ask an administrator to add you to the glassbox socket group"
                    .into()
            }
            ClientError::Connect(_) => {
                "Start the service: sudo systemctl start glassbox. Boxes that are already \
                 running keep running."
                    .into()
            }
            _ => "Try again; check the service log: journalctl -u glassbox".into(),
        };
        Failure::new(e.to_string(), fix)
    }
}

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Failure::new(e.to_string(), "Check the path and your permissions")
    }
}

type Outcome = Result<u8, Failure>;

/// Writes a line to the standard output; a closed pipe ends the command.
macro_rules! say {
    ($($arg:tt)*) => {
        writeln!(std::io::stdout(), $($arg)*)?
    };
}

fn connect(args: &Args) -> Result<Client, Failure> {
    let socket = args
        .socket
        .clone()
        .or_else(|| std::env::var_os("GLASSBOX_SOCKET").map(PathBuf::from))
        .unwrap_or_else(|| DEFAULT_SOCKET.into());
    let role = if args.agent { Role::Agent } else { Role::Human };
    Ok(Client::connect(&socket, role)?)
}

fn unexpected(response: Response) -> Failure {
    Failure::from(ClientError::Protocol(format!("{response:?}")))
}

fn target(args: &Args) -> Result<BoxRef, Failure> {
    match args.positional.as_slice() {
        [name] => Ok(BoxRef {
            name: name.clone(),
            project: args.project.clone(),
            owner: args.user,
        }),
        _ => Err(Failure::usage(
            format!("glassbox {} needs the name of one box", args.command),
            "See your boxes with glassbox ps",
        )),
    }
}

fn print_lines(lines: &[Line]) -> Result<(), Failure> {
    for line in lines {
        say!("{} {}", line.status.mark(), printable(&line.message));
        if !line.fix.is_empty() {
            say!("   Fix: {}", printable(&line.fix));
        }
    }
    Ok(())
}

fn check(args: &Args) -> Outcome {
    say!("This machine");
    let mut lines = host::check(Path::new("/var/lib/glassbox"));
    print_lines(&lines)?;
    let path = args.positional.first().map_or(".", String::as_str);
    // `check <path> -- <command>` checks what `run` would run.
    let options = Options {
        command: args.trailing.clone().filter(|c| !c.is_empty()),
        ..Options::default()
    };
    let detection = detect(Path::new(path), &options)?;
    say!("\nThis app ({})", printable(&detection.spec.source));
    print_lines(&detection.lines)?;
    if detection.runnable() {
        say!(
            "\nDetected: {}\nStart command: {}",
            printable(&detection.spec.detected),
            printable(&detection.spec.command.join(" "))
        );
    }
    lines.extend(detection.lines);
    Ok(u8::from(lines.iter().any(|l| l.status == Status::Fail)))
}

fn warnings(list: &[Warning]) {
    for w in list {
        eprintln!(
            "\u{26a0}\u{fe0f}  {}\n   Fix: {}",
            printable(&w.reason),
            printable(&w.suggested_fix)
        );
    }
}

fn event_line(e: &Event) -> String {
    let mark = if e.requires_human {
        "\u{26a0}\u{fe0f} "
    } else {
        "  "
    };
    format!(
        "{mark}{} [{}] {}",
        timestamp(e.time),
        e.kind.name(),
        printable(&e.reason)
    )
}

/// Whether there is something the user could do about an event.
fn has_action(e: &Event) -> bool {
    !e.suggested_fix.is_empty() && !e.suggested_fix.starts_with("Nothing to do")
}

/// Prints a log stream until its end. Returns the box as it was then.
fn watch(client: &mut Client, show_events: bool) -> Result<BoxInfo, Failure> {
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    loop {
        match client.receive()? {
            Response::Lines { lines } => {
                for line in lines {
                    let text = printable(&line.text);
                    match line.stream {
                        Stream::Stdout => writeln!(out, "{text}")?,
                        Stream::Stderr => writeln!(err, "{text}")?,
                    }
                }
            }
            Response::Event { event } => {
                if show_events {
                    writeln!(err, "glassbox: {}", event_line(&event))?;
                    if has_action(&event) {
                        writeln!(err, "   Fix: {}", printable(&event.suggested_fix))?;
                    }
                }
            }
            Response::Skipped { lines } => writeln!(
                err,
                "glassbox: this view fell behind and skipped {lines} lines. See them with \
                 glassbox logs."
            )?,
            Response::End {
                lines_lost,
                info,
                warnings: list,
            } => {
                if lines_lost > 0 {
                    writeln!(
                        err,
                        "glassbox: {lines_lost} log lines of this box were lost (FAIL-4); the app \
                         wrote faster than they could be stored."
                    )?;
                }
                warnings(&list);
                return Ok(*info);
            }
            other => return Err(unexpected(other)),
        }
    }
}

/// The exit status of `run`: that of the app.
fn app_status(info: &BoxInfo) -> u8 {
    match (info.state, &info.exit) {
        (BoxState::Failed, _) => 1,
        (_, Some(exit)) => match (exit.code, exit.signal) {
            (Some(code), _) => u8::try_from(code).unwrap_or(1),
            (None, Some(signal)) => u8::try_from(128 + signal).unwrap_or(1),
            (None, None) => 1,
        },
        _ => 0,
    }
}

fn run(args: &Args) -> Outcome {
    if args.positional.len() > 1 {
        return Err(Failure::usage(
            "glassbox run takes one folder or file",
            "Put the app's own arguments after --",
        ));
    }
    let path = args.positional.first().map_or(".", String::as_str);
    // Connect first, so that a failure below can be recorded by the core.
    let mut client = connect(args)?;
    let defaults = Limits::default();
    let options = Options {
        command: args.trailing.clone(),
        limits: Limits {
            memory_bytes: args.memory.unwrap_or(defaults.memory_bytes),
            cpus: args.cpus,
            pids: args.pids.unwrap_or(defaults.pids),
            tmp_bytes: defaults.tmp_bytes,
        },
    };
    let named = args.project.clone();
    let report = |client: &mut Client, name: &str, reason: String, fix: &str| {
        // Short enough for the core to take whole (code review 18).
        let request = Request::ReportFailure {
            project: shorten(named.as_deref().unwrap_or(name), 64),
            box_name: shorten(name, 64),
            reason: shorten(&reason, 4096),
            suggested_fix: shorten(fix, 1024),
        };
        if let Err(e) = client.call(&request) {
            eprintln!("glassbox: this failure could not be recorded: {e}");
        }
    };
    let detection: Detection = match detect(Path::new(path), &options) {
        Ok(d) => d,
        Err(e) => {
            let name = args.name.clone().unwrap_or_else(|| "app".into());
            let fix = "Check the path, and that you may read it";
            report(
                &mut client,
                &name,
                format!("The box did not start: {e}"),
                fix,
            );
            return Err(Failure::new(e.to_string(), fix));
        }
    };
    let runnable = detection.runnable();
    let mut spec = detection.spec;
    // Without --project the project is named after the folder (or file),
    // as the box is (owner decision on red-team F8, 2026-12-06).
    let project = args.project.clone().unwrap_or_else(|| spec.name.clone());
    // What may connect in this project (phase 2 design §4.3), read here as
    // the caller; the core never reads user folders for it.
    let folder = Path::new(path);
    let mut file_owner = 0;
    if folder.is_dir() {
        match project_file(folder) {
            Ok(found) => {
                if let Some((content, owner)) = found {
                    spec.project_file = Some(content);
                    file_owner = owner;
                }
            }
            Err(failure) => {
                let name = args.name.clone().unwrap_or_else(|| spec.name.clone());
                report(
                    &mut client,
                    &name,
                    format!("The box did not start: {}", failure.message),
                    &failure.fix,
                );
                return Err(failure);
            }
        }
    }
    if let Some(name) = &args.name {
        spec.name = name.clone();
    }
    spec.project = project.clone();
    if !runnable {
        print_lines(&detection.lines)?;
        let failed: Vec<&str> = detection
            .lines
            .iter()
            .filter(|l| l.status == Status::Fail)
            .map(|l| l.message.as_str())
            .collect();
        let fix = detection
            .lines
            .iter()
            .find(|l| l.status == Status::Fail)
            .map_or("Run glassbox check", |l| l.fix.as_str());
        let reason = format!("The box did not start. {}", failed.join(" "));
        report(&mut client, &spec.name, reason, fix);
        return Err(Failure::new("this app cannot be run yet", fix));
    }
    for (message, fix) in &spec.warnings {
        eprintln!(
            "\u{26a0}\u{fe0f}  {}\n   Fix: {}",
            printable(message),
            printable(fix)
        );
    }
    // The command line wins over what was detected.
    for (key, value) in &args.env {
        spec.env.retain(|(k, _)| k != key);
        spec.env.push((key.clone(), value.clone()));
    }
    spec.untrusted |= args.untrusted;
    if let Some(restart) = args.restart {
        spec.restart = restart;
    }
    // A folder without glassbox.yaml is asked "same app?" too (owner answer
    // 1); with nothing to ask it is not, so no extra request then.
    // C1: the build box's registry lines are shown, and asked, with them.
    let build = spec.build.as_ref().and_then(|b| {
        Some(BuildBox {
            box_name: paddock_api::build_box_name(&spec.name)?,
            ecosystem: b.ecosystem,
        })
    });
    if spec.project_file.is_some() || build.is_some() || (folder.is_dir() && interactive(args)) {
        let content = spec.project_file.clone().unwrap_or_default();
        let source = spec.source.clone();
        (spec.answers, spec.same_as) = ask_about_lines(
            &mut client,
            args,
            &project,
            &content,
            file_owner,
            &source,
            build.as_ref(),
        )?;
    }
    eprintln!(
        "glassbox: {} ({})",
        printable(&spec.name),
        printable(&spec.detected)
    );
    if let Some(b) = &build {
        eprintln!(
            "glassbox: first its dependencies are downloaded in box {} (from {}); this can take \
             a while. Its output: glassbox logs {}",
            b.box_name,
            b.ecosystem.registries().join(", "),
            b.box_name
        );
    }
    let name = spec.name.clone();
    let request = Request::Run {
        request_id: random_id(16)?,
        spec: Box::new(spec),
    };
    let (info, timings) = match client.call(&request)? {
        Response::Started { info, timings } => (info, timings),
        other => return Err(unexpected(other)),
    };
    eprintln!(
        "glassbox: box {} started in {} ms. Tier: {}.",
        info.name,
        timings.total_ms,
        info.tier.badge()
    );
    if info.project != project {
        eprintln!(
            "glassbox: this folder is project {}; project {} is another folder. See glassbox \
             events.",
            printable(&info.project),
            printable(&project)
        );
    }
    let project = info.project.clone();
    for reason in &info.tier.weaker_because {
        eprintln!(
            "\u{26a0}\u{fe0f}  {}\n   Fix: only run programs you trust this way",
            printable(reason)
        );
    }
    if let Some(port) = info.port {
        eprintln!(
            "\u{26a0}\u{fe0f}  Port {port} is not reachable from outside: boxes have no network \
             yet.\n   Fix: wait for the networking version"
        );
    }
    if args.detach {
        say!("{}", info.name);
        return Ok(0);
    }
    if std::io::stderr().is_terminal() {
        eprintln!("glassbox: press Ctrl-C to stop watching; the box keeps running.");
    }
    client.send(&Request::Logs {
        target: BoxRef {
            name: name.clone(),
            project: Some(project),
            owner: Some(info.owner_uid),
        },
        tail: None,
        follow: true,
        search: None,
        since_ms: info.started_ms,
    })?;
    // Starting again replaces a box; its older output is not part of this run.
    let end = watch(&mut client, true)?;
    if end.state != BoxState::Exited || app_status(&end) != 0 {
        eprintln!(
            "glassbox: {name} is {}. For the reason: glassbox why {name}",
            end.state.name()
        );
    }
    Ok(app_status(&end))
}

/// Shows what the core would decide about each line of a project file and,
/// on a terminal, asks the person about each line not yet approved (phase 2
/// design §4.4): lines new since the last approval apart from those open,
/// with the file's owner when it is not the caller. Without a terminal, or
/// in the agent role, nothing is asked: those lines stay closed and the
/// core says how to approve them. Before the lines, when the project name
/// belongs to another folder, it asks whether this folder is that app,
/// showing what would carry over (audit item 1, red-team F8); only "y"
/// counts. Returns the answers and the "yes" (`same_as`).
#[allow(clippy::too_many_arguments)]
fn ask_about_lines(
    client: &mut Client,
    args: &Args,
    project: &str,
    content: &str,
    file_owner: u32,
    folder: &str,
    build: Option<&BuildBox>,
) -> Result<(Vec<Answer>, Option<String>), Failure> {
    use std::os::unix::fs::MetadataExt;
    let interactive = interactive(args);
    let mut access = |same_as: Option<String>| -> Result<_, Failure> {
        match client.call(&Request::Access {
            project: project.to_string(),
            content: content.to_string(),
            folder: Some(folder.to_string()),
            same_as,
            build: build.cloned(),
        })? {
            Response::Access { lines, place } => Ok((lines, place)),
            other => Err(unexpected(other)),
        }
    };
    let (mut lines, place) = access(None)?;
    let mut same_as = None;
    let mut project = project.to_string();
    match place {
        // Already a numbered project: every hint names that one, never the
        // other folder's (review 2026-12-06, FAIL 1).
        // So is a numbered folder asked again, when nobody can answer.
        Some(place)
            if (place.state != "elsewhere" && place.state != "unbound")
                || (place.again && (!interactive || place.confirm.is_none())) =>
        {
            project = place.project;
        }
        Some(place) => ask_same_app(place, &mut project, &mut same_as, interactive, folder)?,
        None => {}
    }
    if same_as.is_some() {
        (lines, _) = access(same_as.clone())?;
    }
    let project = project.as_str();
    let shown = |l: &AccessLine| format!("{}: {}", printable(&l.box_name), printable(&l.line));
    let open: Vec<&AccessLine> = lines
        .iter()
        .filter(|l| l.outside && l.state == LineState::Open)
        .collect();
    let closed: Vec<&AccessLine> = lines
        .iter()
        .filter(|l| l.state != LineState::Open)
        .collect();
    if !open.is_empty() {
        eprintln!("glassbox: outside access open in project {project}:");
        for l in &open {
            eprintln!("   {}  ({})", shown(l), printable(&l.note));
        }
    }
    if closed.is_empty() {
        return Ok((Vec::new(), same_as));
    }
    let me = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
    eprintln!("glassbox: lines of glassbox.yaml not approved yet in project {project}:");
    if !content.is_empty() && me != Some(file_owner) {
        eprintln!(
            "   glassbox.yaml belongs to user {file_owner}, not to you. That says who owns the \
             file, not who wrote these lines."
        );
    }
    let mut answers = Vec::new();
    for l in closed {
        eprintln!("   {}  ({})", shown(l), printable(&l.note));
        let command = format!(
            "glassbox approve {} {} --project {project}",
            l.box_name, l.line
        );
        if !interactive || l.state != LineState::Ask {
            if l.note.starts_with("closed: ") {
                // A way in not assigned, or that cannot reach the box (I7,
                // §4.1): no approval opens it; the note says what will.
                eprintln!("   -> closed; no approval opens it until that is done");
            } else if l.once_only {
                eprintln!("   -> closed; run it on a terminal to be asked (every time)");
            } else {
                eprintln!("   -> closed until approved: {}", printable(&command));
            }
            continue;
        }
        if l.once_only {
            eprint!("   -> open it for this run? [y]es, [N]o: ");
        } else {
            eprint!("   -> open it? [a]lways, [o]nce (this run only), [N]o: ");
        }
        std::io::stderr().flush()?;
        let mut reply = String::new();
        std::io::stdin().read_line(&mut reply)?;
        let always = match (l.once_only, reply.trim().to_lowercase().as_str()) {
            (false, "a" | "always") => true,
            (false, "o" | "once") | (true, "y" | "yes") => false,
            _ => {
                eprintln!("   -> kept closed; later: {}", printable(&command));
                continue;
            }
        };
        answers.push(Answer {
            box_name: l.box_name.clone(),
            line: l.line.clone(),
            always,
        });
    }
    Ok((answers, same_as))
}

/// A person on a terminal who can be asked (never in the agent role).
fn interactive(args: &Args) -> bool {
    !args.agent && std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// "Is this folder the same app?" (audit item 1, red-team F8, F12): shown
/// with what would carry over; only "y" on a terminal counts. Sets
/// `same_as` on "yes", otherwise `project` to the name used without it.
fn ask_same_app(
    place: paddock_api::ProjectPlace,
    project: &mut String,
    same_as: &mut Option<String>,
    interactive: bool,
    folder: &str,
) -> Result<(), Failure> {
    let was = place.bound_folder.as_deref().map_or_else(
        || "was approved before glassbox recorded folders".to_string(),
        |f| format!("is the app in {}", printable(f)),
    );
    if place.again {
        eprintln!(
            "glassbox: this folder ({}) is project {}.",
            printable(folder),
            printable(&place.project)
        );
    }
    eprintln!(
        "glassbox: project {} {was}, not this folder ({}).",
        printable(project),
        printable(folder)
    );
    if place.carry.is_empty() {
        eprintln!("   Nothing is approved in it.");
    } else {
        eprintln!("   Approved there, and carried over if this is the same app:");
        for line in &place.carry {
            eprintln!("   - {}", printable(line));
        }
    }
    if place.shared {
        eprintln!("   \u{26a0}\u{fe0f}  Other users may write into this folder.");
    }
    let yes = match (&place.confirm, interactive) {
        (Some(_), true) => {
            eprint!("   -> is this folder the same app? [y]es, [N]o (a new project): ");
            std::io::stderr().flush()?;
            let mut reply = String::new();
            std::io::stdin().read_line(&mut reply)?;
            matches!(reply.trim().to_lowercase().as_str(), "y" | "yes")
        }
        _ => false,
    };
    if yes {
        *same_as = place.confirm;
    } else {
        *project = place.project.clone();
        eprintln!(
            "   -> this folder {} project {}, with nothing approved.",
            if place.again { "stays" } else { "becomes" },
            printable(project)
        );
    }
    Ok(())
}

/// The primary group of `uid` in the user list; a user missing there gets
/// the group of nobody (no group rights of anyone else).
fn primary_group(uid: u32) -> u32 {
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|list| {
            list.lines().find_map(|line| {
                let fields: Vec<&str> = line.split(':').collect();
                (fields.get(2)?.parse::<u32>().ok()? == uid).then(|| fields.get(3)?.parse().ok())?
            })
        })
        .unwrap_or(65534)
}

/// Runs `open` with the file rights of the folder's owner when root runs
/// another user's folder (phase 2 design I4, H3), with no supplementary
/// group; otherwise with the caller's own. Only file rights change (this
/// program has one thread); they are given back before returning, and a
/// change that does not take refuses.
fn as_folder_owner<T>(
    folder: &Path,
    open: impl FnOnce() -> std::io::Result<T>,
) -> Result<std::io::Result<T>, Failure> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: plain system calls without pointers.
    let euid = unsafe { libc::geteuid() };
    let owner = std::fs::metadata(folder)?.uid();
    if euid != 0 || owner == 0 {
        return Ok(open());
    }
    let refused = |what: &str| {
        Failure::new(
            format!("glassbox could not {what} to read the project file as user {owner}"),
            "Run it as that user instead",
        )
    };
    let gid = primary_group(owner);
    let mut saved = vec![0 as libc::gid_t; 256];
    // SAFETY: the buffer holds 256 entries.
    let n = unsafe { libc::getgroups(256, saved.as_mut_ptr()) };
    if n < 0 {
        return Err(refused("note your groups"));
    }
    saved.truncate(n as usize);
    // SAFETY: an empty list; then the file rights of one thread.
    let taken = unsafe {
        libc::setgroups(0, std::ptr::null()) == 0 && {
            libc::setfsgid(gid);
            libc::setfsuid(owner);
            // An id that is not valid changes nothing and returns the current.
            libc::setfsuid(u32::MAX) as u32 == owner && libc::setfsgid(u32::MAX) as u32 == gid
        }
    };
    let result = if taken {
        Ok(open())
    } else {
        Err(refused("take the file rights of the folder's owner"))
    };
    // SAFETY: as above, back to root's own; the saved list is valid.
    let back = unsafe {
        libc::setfsuid(0);
        libc::setfsgid(0);
        libc::setfsuid(u32::MAX) == 0
            && libc::setfsgid(u32::MAX) == 0
            && libc::setgroups(saved.len(), saved.as_ptr()) == 0
    };
    if !back {
        return Err(refused("give back root's file rights after trying"));
    }
    result
}

/// Reads `glassbox.yaml` of a project folder with the caller's rights
/// (phase 2 design §4.3): never through a link, only a plain file, bounded,
/// and never shown back. `None`: the folder has none. With the file's owner.
fn project_file(folder: &Path) -> Result<Option<(String, u32)>, Failure> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let path = folder.join(paddock_api::plugin::PROJECT_FILE);
    let shown = printable(&path.display().to_string());
    let fix = "Make glassbox.yaml a plain file of the project that you can read";
    // Root running another user's folder reads it as that user (I4, H3):
    // a second name of a file only root may read is refused, not read.
    let file = as_folder_owner(folder, || {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)
    })?;
    let mut file = match file {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(Failure::new(
                format!("The project file {shown} is a link; glassbox reads only a plain file"),
                fix,
            ))
        }
        Err(e) => {
            return Err(Failure::new(
                format!("The project file {shown} cannot be read: {e}"),
                fix,
            ))
        }
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Failure::new(
            format!("The project file {shown} is not a plain file"),
            fix,
        ));
    }
    let limit = paddock_api::MAX_PROJECT_FILE as u64;
    let mut bytes = Vec::new();
    Read::take(&mut file, limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Failure::new(
            format!(
                "The project file {shown} is larger than {} KiB",
                limit / 1024
            ),
            "A project file is a short list of boxes; check that this is the right file",
        ));
    }
    String::from_utf8(bytes)
        .map(|text| Some((text, meta.uid())))
        .map_err(|_| {
            Failure::new(
                format!("The project file {shown} is not text"),
                "Write it as plain UTF-8 text",
            )
        })
}

/// `glassbox apply [folder]`: puts the folder's project file in force
/// (phase 2 design §4.3).
fn apply(args: &Args) -> Outcome {
    if args.positional.len() > 1 {
        return Err(Failure::usage(
            "glassbox apply takes one project folder",
            "Run it in the project folder, or name the folder",
        ));
    }
    apply_folder(
        args,
        Path::new(args.positional.first().map_or(".", String::as_str)),
    )
}

fn apply_folder(args: &Args, folder: &Path) -> Outcome {
    let mut client = connect(args)?;
    let Some((content, file_owner)) = project_file(folder)? else {
        return Err(Failure::new(
            format!(
                "There is no {} in {}",
                paddock_api::plugin::PROJECT_FILE,
                printable(&folder.display().to_string())
            ),
            "Write one: see glassbox help",
        ));
    };
    let place = absolute(folder)?;
    let project = match &args.project {
        Some(p) => p.clone(),
        None => folder_project(&place),
    };
    let (answers, same_as) = ask_about_lines(
        &mut client,
        args,
        &project,
        &content,
        file_owner,
        &place,
        None,
    )?;
    let request = Request::ApplyProject {
        project,
        content,
        answers,
        folder: Some(place),
        same_as,
    };
    match client.call(&request)? {
        Response::Ok { message } => {
            say!("{}", printable(&message));
            Ok(0)
        }
        other => Err(unexpected(other)),
    }
}

/// `glassbox grant <box> egress <host>[:port][/udp]` (§4.3, N5): adds the
/// line to the current folder's glassbox.yaml, written as the caller (never
/// through a link: a new file under a temporary name, then renamed in the
/// folder held open), then applies it, which asks as `apply` does. Root
/// never writes another user's file (H3).
fn grant(args: &Args) -> Outcome {
    use std::os::unix::fs::MetadataExt;
    let [name, kind, what] = args.positional.as_slice() else {
        return Err(Failure::usage(
            "glassbox grant needs a box and a line, such as: glassbox grant web egress \
             api.example.com",
            "Run it in the project folder",
        ));
    };
    if kind != "egress" {
        return Err(Failure::usage(
            "glassbox grant adds egress lines; edit glassbox.yaml for anything else",
            "For example: glassbox grant web egress api.example.com:443",
        ));
    }
    let folder = Path::new(".");
    // SAFETY: a plain system call.
    let euid = unsafe { libc::geteuid() };
    let owner = std::fs::metadata(folder)?.uid();
    if euid == 0 && owner != 0 {
        return Err(Failure::new(
            format!(
                "This folder belongs to user {owner}; glassbox never writes another user's \
                 project file as root"
            ),
            "Run glassbox grant as that user",
        ));
    }
    let old = project_file(folder)?
        .map(|(text, _)| text)
        .unwrap_or_default();
    match paddock_spec::project::add_egress(&old, name, what) {
        Ok(Some(new)) => {
            write_project_file(folder, &new)?;
            eprintln!(
                "glassbox: added egress {} to box {} in glassbox.yaml",
                printable(what),
                printable(name)
            );
        }
        Ok(None) => eprintln!(
            "glassbox: box {} already has egress {} in glassbox.yaml",
            printable(name),
            printable(what)
        ),
        Err(e) => return Err(Failure::new(e.to_string(), e.fix)),
    }
    apply_folder(args, folder)
}

/// Replaces `glassbox.yaml` in `folder` as the caller: a new file with a
/// name of its own in the folder held open, written whole, then renamed
/// over the old one; never through a link (phase 2 design §4.3).
fn write_project_file(folder: &Path, text: &str) -> Result<(), Failure> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(folder)?;
    let temp = format!(".glassbox.yaml.{}", random_id(8)?);
    let c_temp = CString::new(temp.as_str()).map_err(std::io::Error::other)?;
    let c_name = CString::new(paddock_api::plugin::PROJECT_FILE).map_err(std::io::Error::other)?;
    // SAFETY: valid strings and descriptor; the result is a new descriptor.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_temp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: a new descriptor that nothing else owns.
    let mut file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let written = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all());
    // SAFETY: valid strings and descriptor.
    let moved = written.and_then(|()| {
        let r = unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                c_temp.as_ptr(),
                dir.as_raw_fd(),
                c_name.as_ptr(),
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    });
    if let Err(e) = moved {
        // SAFETY: valid strings and descriptor; the temporary file is ours.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), c_temp.as_ptr(), 0) } != 0 {
            eprintln!(
                "glassbox: the unfinished file {temp} could not be removed: {}",
                std::io::Error::last_os_error()
            );
        }
        return Err(Failure::new(
            format!("glassbox.yaml could not be written: {e}"),
            "Check that you may write the project folder",
        ));
    }
    Ok(())
}

/// The project of a folder without --project: its name, as `run` names
/// it (owner decision on red-team F8, 2026-12-06).
fn folder_project(absolute: &str) -> String {
    paddock_api::util::slug(
        &Path::new(absolute)
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
    )
}

/// The project named with --project, or the one the current folder is
/// (red-team R2, 2026-12-06): its numbered project when it is one, and never
/// another folder's project of the same name, which `approve` or `revoke`
/// would otherwise change.
fn named_project(client: &mut Client, args: &Args) -> Result<String, Failure> {
    if let Some(p) = &args.project {
        return Ok(p.clone());
    }
    let folder = absolute(Path::new("."))?;
    let name = folder_project(&folder);
    // Another user's project (root, --user) is not this folder's; an agent
    // is refused by the core whatever it names.
    if args.user.is_some() || args.agent {
        return Ok(name);
    }
    let place = match client.call(&Request::Access {
        project: name.clone(),
        content: String::new(),
        folder: Some(folder.clone()),
        same_as: None,
        build: None,
    })? {
        Response::Access { place, .. } => place,
        other => return Err(unexpected(other)),
    };
    match place {
        Some(p) if p.state == "renamed" || p.again => Ok(p.project),
        Some(p) if p.state == "elsewhere" || p.state == "unbound" => {
            let other = p.bound_folder.as_deref().map_or_else(
                || "it was approved before folders were recorded".to_string(),
                |b| format!("it is the app in {}", printable(b)),
            );
            Err(Failure::new(
                format!(
                    "This folder ({}) is not project {name}: {other}. Nothing was changed.",
                    printable(&folder)
                ),
                format!(
                    "Name the project: --project {name} changes that one; glassbox run here \
                     first to make this folder a project"
                ),
            ))
        }
        _ => Ok(name),
    }
}

/// A folder as an absolute path, for the core to find it again as the
/// caller (it resolves it itself; this only makes it independent of the
/// current folder).
fn absolute(folder: &Path) -> Result<String, Failure> {
    let path = std::path::absolute(folder)?;
    path.to_str().map(str::to_string).ok_or_else(|| {
        Failure::new(
            "The folder's name is not valid text",
            "Rename the folder, or run glassbox from inside it",
        )
    })
}

/// `glassbox trust <project> [folder]` / `glassbox untrust <project>`
/// (§4.7): only a person, for their own project in that folder.
fn trust(args: &Args) -> Outcome {
    let trusted = args.command == "trust";
    let (project, folder) = match (trusted, args.positional.as_slice()) {
        (true, [project]) => (project, "."),
        (true, [project, folder]) => (project, folder.as_str()),
        (false, [project]) => (project, "."),
        _ => {
            return Err(Failure::usage(
                format!(
                    "glassbox {} needs the project, such as: glassbox trust shop [folder]",
                    args.command
                ),
                "Run it in the project folder, or name the folder after the project",
            ))
        }
    };
    let request = Request::Trust {
        project: project.clone(),
        folder: absolute(Path::new(folder))?,
        trusted,
    };
    match connect(args)?.call(&request)? {
        Response::Ok { message } => {
            say!("{}", printable(&message));
            Ok(0)
        }
        other => Err(unexpected(other)),
    }
}

/// `glassbox agent approve|revoke <uid>` (§4.8): root, as a person, only.
fn agent(args: &Args) -> Outcome {
    let parsed = match args.positional.as_slice() {
        [verb, uid] if verb == "approve" || verb == "revoke" => {
            uid.parse::<u32>().ok().map(|uid| (verb == "approve", uid))
        }
        _ => None,
    };
    let Some((approved, uid)) = parsed else {
        return Err(Failure::usage(
            "glassbox agent takes approve or revoke and a user number",
            "For example: glassbox agent approve 1001",
        ));
    };
    match connect(args)?.call(&Request::Agent { uid, approved })? {
        Response::Ok { message } => {
            say!("{}", printable(&message));
            Ok(0)
        }
        other => Err(unexpected(other)),
    }
}

/// `glassbox ingress assign <host|port[/udp]> --user N`, `ingress unassign
/// <host|port[/udp]>`, `ingress list` (I7, OD-B): the administrator gives
/// public host names and machine ports to users.
fn ingress(args: &Args) -> Outcome {
    let request =
        match args.positional.as_slice() {
            [verb] if verb == "list" => Request::Ingresses,
            [verb, what] if verb == "assign" => match args.user {
                Some(uid) => Request::IngressAssign {
                    what: what.clone(),
                    uid: Some(uid),
                },
                None => {
                    return Err(Failure::usage(
                        "glassbox ingress assign needs the user it is for",
                        "For example: glassbox ingress assign shop.example.com --user 1001",
                    ))
                }
            },
            [verb, what] if verb == "unassign" => Request::IngressAssign {
                what: what.clone(),
                uid: None,
            },
            _ => return Err(Failure::usage(
                "glassbox ingress takes assign <host|port> --user N, unassign <host|port>, or list",
                "For example: glassbox ingress assign 2222 --user 1001",
            )),
        };
    match connect(args)?.call(&request)? {
        Response::Ok { message } => {
            say!("{}", printable(&message));
            Ok(0)
        }
        Response::Ingresses { assignments } => {
            say!("{:<40} {:<10} {:<10} WHEN", "NAME OR PORT", "USER", "BY");
            for a in &assignments {
                say!(
                    "{:<40} {:<10} {:<10} {}",
                    printable(&a.what),
                    a.uid,
                    a.by_uid,
                    paddock_api::util::timestamp(a.at_ms)
                );
            }
            Ok(0)
        }
        other => Err(unexpected(other)),
    }
}

/// `glassbox network`: per box of the project what is declared, open,
/// listening and in use (phase 2 design §7, C13, NET-8). Unknown values are
/// shown as such, never as 0 (A4).
fn network(args: &Args) -> Outcome {
    let mut client = connect(args)?;
    let project = named_project(&mut client, args)?;
    // The file here, to say whether it changed since applied (§4.3).
    let content = if args.user.is_none() && args.project.is_none() {
        project_file(Path::new("."))?.map(|(text, _)| text)
    } else {
        None
    };
    let request = Request::Network {
        project,
        owner: args.user,
        content,
    };
    let n = match client.call(&request)? {
        Response::Network { network } => network,
        other => return Err(unexpected(other)),
    };
    let unknown = |v: Option<u64>| v.map_or_else(|| "unknown".to_string(), |v| v.to_string());
    say!("Project {} of user {}", printable(&n.project), n.owner);
    if !n.applied {
        say!("  No glassbox.yaml is applied: boxes have no network of their own.");
    }
    if n.changed_since_applied == Some(true) {
        say!("  glassbox.yaml changed since applied: run glassbox apply to put it in force.");
    }
    match n.in_force {
        Some(true) => say!("  In force (the network module confirmed it)."),
        Some(false) => say!("  NOT in force: the network module refused it; see glassbox ps."),
        None => {}
    }
    for b in &n.boxes {
        say!(
            "\n{}  {}  address {}  network: {}",
            printable(&b.box_name),
            b.state.name(),
            b.address.as_deref().unwrap_or("none"),
            printable(&b.network)
        );
        for l in &b.lines {
            let state = match l.state {
                paddock_api::LineState::Open => "open",
                paddock_api::LineState::Ask | paddock_api::LineState::Waits => "closed",
            };
            say!(
                "  {:<6} {}  ({})",
                state,
                printable(&l.line),
                printable(&l.note)
            );
        }
        match &b.listening {
            None => say!("  listening: unknown"),
            Some(ports) if ports.is_empty() => say!("  listening: nothing"),
            Some(ports) => {
                let shown: Vec<String> = ports
                    .iter()
                    .map(|p| {
                        let only = if p.local_only {
                            " (inside the box only)"
                        } else {
                            ""
                        };
                        format!("{}/{}{only}", p.port, printable(&p.protocol))
                    })
                    .collect();
                say!("  listening: {}", shown.join(", "));
            }
        }
        say!(
            "  in use: sent {} packets ({} bytes), received {} packets ({} bytes), refused {}",
            unknown(b.sent_packets),
            unknown(b.sent_bytes),
            unknown(b.received_packets),
            unknown(b.received_bytes),
            unknown(b.refused)
        );
    }
    Ok(0)
}

/// `glassbox setting [ask-me-first | allow-as-written]` (§4.4).
fn setting(args: &Args) -> Outcome {
    let ask_first = match args.positional.as_slice() {
        [] => None,
        [w] if w == "ask-me-first" => Some(true),
        [w] if w == "allow-as-written" => Some(false),
        _ => {
            return Err(Failure::usage(
                "glassbox setting takes ask-me-first or allow-as-written",
                "Run glassbox setting to see yours",
            ))
        }
    };
    match connect(args)?.call(&Request::Setting { ask_first })? {
        Response::Ok { message } => {
            say!("{}", printable(&message));
            Ok(0)
        }
        other => Err(unexpected(other)),
    }
}

/// `glassbox approve <box> egress <domain>[:port][/udp]` (or `needs <box>`):
/// a person approves one line of the applied project file (§4.4, TRN-3).
fn approve(args: &Args) -> Outcome {
    let [name, kind, what] = args.positional.as_slice() else {
        return Err(Failure::usage(
            "glassbox approve needs a box and a line, such as: glassbox approve web egress \
             api.example.com",
            "See the lines waiting with glassbox events",
        ));
    };
    let mut client = connect(args)?;
    let request = Request::ApproveLine {
        project: named_project(&mut client, args)?,
        box_name: name.clone(),
        line: format!("{kind} {what}"),
        owner: args.user,
    };
    match client.call(&request)? {
        Response::Ok { message } => {
            say!("{}", printable(&message));
            Ok(0)
        }
        other => Err(unexpected(other)),
    }
}

/// `glassbox revoke <box> egress <domain>[:port][/udp]` (or `needs <box>`):
/// a person takes back the approval of one line; it closes at once (audit
/// item 2, TRN-3, O9).
fn revoke(args: &Args) -> Outcome {
    let [name, kind, what] = args.positional.as_slice() else {
        return Err(Failure::usage(
            "glassbox revoke needs a box and a line, such as: glassbox revoke web egress \
             api.example.com",
            "See the approved lines with glassbox why <box>",
        ));
    };
    let mut client = connect(args)?;
    let request = Request::Revoke {
        project: named_project(&mut client, args)?,
        box_name: name.clone(),
        line: format!("{kind} {what}"),
        owner: args.user,
    };
    match client.call(&request)? {
        Response::Ok { message } => {
            say!("{}", printable(&message));
            Ok(0)
        }
        other => Err(unexpected(other)),
    }
}

/// `glassbox forget <project>` (RT5-1): a person frees a project so that
/// it no longer counts toward the per-user limit of projects.
fn forget(args: &Args) -> Outcome {
    let [project] = args.positional.as_slice() else {
        return Err(Failure::usage(
            "glassbox forget needs the project, such as: glassbox forget shop-2",
            "The refusal that named the limit lists your projects",
        ));
    };
    let request = Request::Forget {
        project: project.clone(),
        owner: args.user,
    };
    match connect(args)?.call(&request)? {
        Response::Ok { message } => {
            say!("{}", printable(&message));
            Ok(0)
        }
        other => Err(unexpected(other)),
    }
}

fn ps(args: &Args) -> Outcome {
    let (boxes, list) = match connect(args)?.call(&Request::Ps)? {
        Response::Boxes { boxes, warnings } => (boxes, warnings),
        other => return Err(unexpected(other)),
    };
    warnings(&list);
    say!(
        "{:<20} {:<12} {:<11} {:<20} {:>8} {:>10}  {:<10} {}",
        "BOX",
        "PROJECT",
        "STATE",
        "TIER",
        "RESTARTS",
        "LOST LINES",
        "USER",
        "LAST END"
    );
    for b in &boxes {
        if args.project.as_ref().is_some_and(|p| *p != b.project)
            || args.user.is_some_and(|u| u != b.owner_uid)
        {
            continue;
        }
        let end = match (&b.problem, &b.exit) {
            (Some(p), _) => printable(p),
            (None, Some(e)) if e.oom => "out of memory".into(),
            (None, Some(e)) => match (e.code, e.signal) {
                (Some(c), _) => format!("exit code {c}"),
                (None, Some(s)) => format!("signal {s}"),
                (None, None) => "unknown".into(),
            },
            (None, None) => "-".into(),
        };
        let end: String = end.chars().take(60).collect();
        say!(
            "{:<20} {:<12} {:<11} {:<20} {:>8} {:>10}  {:<10} {}",
            b.name,
            b.project,
            b.state.name(),
            b.tier.badge(),
            b.restarts,
            b.lines_lost,
            b.owner_uid,
            end
        );
    }
    if boxes.is_empty() {
        say!("No boxes yet. Start one: glassbox run <folder>");
    }
    Ok(0)
}

fn logs(args: &Args) -> Outcome {
    let target = target(args)?;
    let mut client = connect(args)?;
    client.send(&Request::Logs {
        target,
        tail: args.tail,
        follow: args.follow,
        search: args.search.clone(),
        since_ms: None,
    })?;
    watch(&mut client, args.follow)?;
    Ok(0)
}

fn print_run(title: &str, run: &RunRecord) -> Result<(), Failure> {
    say!(
        "\n{title}: started {} UTC ({} ms to start)",
        timestamp(run.started_ms),
        run.timings.total_ms
    );
    if let Some(exit) = &run.exit {
        say!(
            "  ended {} UTC, exit code {}, signal {}, out of memory: {}, peak memory {}",
            timestamp(exit.at_ms),
            exit.code.map_or("-".into(), |c| c.to_string()),
            exit.signal.map_or("-".into(), |s| s.to_string()),
            if exit.oom { "yes" } else { "no" },
            if exit.memory_peak > 0 {
                human_bytes(exit.memory_peak)
            } else {
                "unknown".into()
            }
        );
        say!(
            "  lines written: {}, lost: {}",
            run.lines_total,
            run.lines_lost
        );
    }
    if !run.last_lines.is_empty() {
        say!("\nLast output:");
        for line in &run.last_lines {
            say!("  | {}", printable(&line.text));
        }
    }
    for crash in &run.crash_reports {
        say!("\nCrash report {}:", printable(&crash.file));
        for line in crash.content.lines().take(30) {
            say!("  | {}", printable(line));
        }
    }
    Ok(())
}

fn print_why(report: &WhyReport) -> Result<(), Failure> {
    let info = &report.info;
    say!("{}", printable(&report.summary));
    say!("What to do: {}", printable(&report.suggested_fix));
    say!(
        "\nBox {} in project {}: {}. Tier: {}. Restarts: {}. Lost log lines: {}.",
        info.name,
        info.project,
        info.state.name(),
        info.tier.badge(),
        info.restarts,
        info.lines_lost
    );
    for reason in &info.tier.weaker_because {
        say!("  Weaker protection: {}", printable(reason));
    }
    if let Some(run) = &report.run {
        print_run("Last run", run)?;
    }
    if let Some(run) = &report.earlier {
        print_run("The run before it", run)?;
    }
    if !report.access.is_empty() {
        say!("\nLines of glassbox.yaml for this box:");
        for l in &report.access {
            let state = if l.state == LineState::Open {
                "open  "
            } else {
                "closed"
            };
            say!("  {state} {}  ({})", printable(&l.line), printable(&l.note));
        }
    }
    say!("\nEvents:");
    for event in &report.events {
        say!("{}", event_line(event));
        if has_action(event) {
            say!("     Fix: {}", printable(&event.suggested_fix));
        }
    }
    Ok(())
}

fn why(args: &Args) -> Outcome {
    let target = target(args)?;
    let mut client = connect(args)?;
    let report = match client.call(&Request::Why { target })? {
        Response::Why { report } => report,
        other => return Err(unexpected(other)),
    };
    if let Response::Status { status } = client.call(&Request::Status)? {
        warnings(&status.warnings);
    }
    print_why(&report)?;
    Ok(0)
}

/// The box `rm` would delete, when it is another user's (only root sees
/// those): its owner. Chosen as the core chooses (own boxes first, RT3-1);
/// when that is not one box, no confirmation is sent and the core answers.
fn other_owner(client: &mut Client, target: &BoxRef) -> Result<Option<u32>, Failure> {
    use std::os::unix::fs::MetadataExt;
    // /proc/self belongs to the user this program runs as.
    let Ok(me) = std::fs::metadata("/proc/self").map(|m| m.uid()) else {
        return Ok(None); // the core still refuses without a confirmation
    };
    let boxes = match client.call(&Request::Ps)? {
        Response::Boxes { boxes, .. } => boxes,
        other => return Err(unexpected(other)),
    };
    let found: Vec<&BoxInfo> = boxes
        .iter()
        .filter(|b| {
            b.name == target.name
                && target.project.as_ref().is_none_or(|p| *p == b.project)
                && target.owner.is_none_or(|o| o == b.owner_uid)
        })
        .collect();
    Ok(other_users_box(me, &found))
}

/// The owner of the one box `found` names, when the caller has no box among
/// them and it is another user's.
fn other_users_box(me: u32, found: &[&BoxInfo]) -> Option<u32> {
    if found.iter().any(|b| b.owner_uid == me) {
        return None;
    }
    match found {
        [one] => Some(one.owner_uid),
        _ => None,
    }
}

/// Asks on the terminal; anything but yes is no.
fn confirmed(question: &str) -> bool {
    eprint!("{question} [y/N] ");
    if std::io::stderr().flush().is_err() {
        return false;
    }
    let mut answer = String::new();
    match std::io::stdin().read_line(&mut answer) {
        Ok(_) => matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"),
        Err(_) => false,
    }
}

fn stop_or_remove(args: &Args) -> Outcome {
    let target = target(args)?;
    let mut client = connect(args)?;
    let request = if args.command == "stop" {
        Request::Stop { target }
    } else {
        // Deleting another user's box needs a confirmation, which the core
        // enforces (owner decision 2026-11-30). Without one the request is
        // still sent, so that the core refuses it and records the refusal.
        // An agent is never asked: the core refuses it whatever it sends.
        // Only a box named by its owner (--user) is ever confirmed: a box
        // found by name alone is not asked about, and the core refuses it
        // with how to name the user (RT3-4: a repeated rm --yes after root's
        // own box is gone must not delete another user's box).
        let mut confirm_owner = None;
        if !args.agent {
            if let Some(owner) =
                other_owner(&mut client, &target)?.filter(|o| target.owner == Some(*o))
            {
                let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
                let yes = args.yes
                    || (interactive
                        && confirmed(&format!(
                            "The box {} belongs to user {owner}. Delete it with its files and \
                             logs?",
                            printable(&target.name)
                        )));
                if yes {
                    confirm_owner = Some(owner);
                }
            }
        }
        Request::Remove {
            target,
            confirm_owner,
        }
    };
    match client.call(&request)? {
        Response::Ok { message } => {
            say!("{}", printable(&message));
            Ok(0)
        }
        other => Err(unexpected(other)),
    }
}

/// Tells the service about a command that could not be understood. The command
/// line may not have parsed, so the socket is looked for by hand.
fn report_usage(words: &[String], failure: &Failure) {
    let args = Args {
        socket: words
            .windows(2)
            .take_while(|w| w[0] != "--")
            .find(|w| w[0] == "--socket")
            .map(|w| PathBuf::from(&w[1])),
        agent: words
            .iter()
            .take_while(|w| *w != "--")
            .any(|w| w == "--agent"),
        ..Args::default()
    };
    let request = Request::ReportUsageError {
        reason: shorten(
            &format!("A command was not understood: {}", failure.message),
            4096,
        ),
        suggested_fix: shorten(&failure.fix, 1024),
    };
    let sent = connect(&args).and_then(|mut c| Ok(c.call(&request).map(drop)?));
    if let Err(e) = sent {
        eprintln!(
            "glassbox: this failure could not be recorded: {}",
            printable(&e.message)
        );
    }
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let outcome = parse(words.iter().cloned())
        .map_err(|e| Failure::usage(e, "See glassbox help"))
        .and_then(|args| match args.command.as_str() {
            "check" => check(&args),
            "run" => run(&args),
            "apply" => apply(&args),
            "approve" => approve(&args),
            "revoke" => revoke(&args),
            "forget" => forget(&args),
            "trust" | "untrust" => trust(&args),
            "setting" => setting(&args),
            "agent" => agent(&args),
            "ingress" => ingress(&args),
            "network" => network(&args),
            "grant" => grant(&args),
            "ps" => ps(&args),
            "logs" => logs(&args),
            "why" => why(&args),
            "stop" | "rm" => stop_or_remove(&args),
            "help" | "--help" | "-h" => {
                say!("{USAGE}");
                Ok(0)
            }
            other => Err(Failure::usage(
                format!("there is no command \"{}\"", printable(other)),
                "See glassbox help",
            )),
        });
    match outcome {
        Ok(status) => ExitCode::from(status),
        Err(failure) => {
            if failure.usage {
                report_usage(&words, &failure);
            }
            eprintln!(
                "\u{274c} {}\n   Fix: {}",
                printable(&failure.message),
                printable(&failure.fix)
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(words: &[&str]) -> Result<Args, String> {
        parse(words.iter().map(|w| w.to_string()))
    }

    #[test]
    fn parses_the_command_line() {
        let a = parsed(&[
            "run", "./app", "--memory", "64M", "--env", "A=b=c", "-d", "--", "sh", "-c", "--x",
        ])
        .unwrap();
        assert_eq!(a.positional, ["./app"]);
        assert_eq!(a.memory, Some(64 << 20));
        assert_eq!(a.env, [("A".to_string(), "b=c".to_string())]);
        assert!(a.detach);
        assert_eq!(a.trailing.unwrap(), ["sh", "-c", "--x"]);
        assert!(parsed(&["rm", "web", "--yes"]).unwrap().yes);
        assert!(parsed(&["rm", "web", "-y"]).unwrap().yes);
        assert!(!parsed(&["rm", "web"]).unwrap().yes);
        assert_eq!(
            parsed(&["logs", "web", "--user", "1000"]).unwrap().user,
            Some(1000)
        );
        for bad in [
            &["logs", "web", "--user", "me"][..],
            &["run", "--memory", "lots"][..],
            &["run", "--nope"],
            &["run", "--env", "A"],
            &["logs", "x", "--tail"],
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rm_confirms_another_users_box_only_when_the_caller_has_none_of_that_name() {
        // RT3-1: the core finds the caller's own box first; the command line
        // must ask about the same box.
        let info = |owner_uid| BoxInfo {
            id: format!("id{owner_uid}"),
            name: "web".into(),
            project: "default".into(),
            state: BoxState::Running,
            tier: paddock_api::TierInfo {
                tier: paddock_api::Tier::Namespace,
                intended: paddock_api::Tier::Namespace,
                weaker_because: vec![],
            },
            restarts: 0,
            created_ms: 0,
            started_ms: None,
            exit: None,
            lines_lost: 0,
            port: None,
            owner_uid,
            problem: None,
            detected: String::new(),
            address: None,
            network: None,
        };
        let (root, user, other) = (info(0), info(1000), info(1001));
        assert_eq!(other_users_box(0, &[&user]), Some(1000));
        assert_eq!(other_users_box(0, &[&root, &user]), None);
        assert_eq!(other_users_box(0, &[&root]), None);
        assert_eq!(other_users_box(0, &[&user, &other]), None);
        assert_eq!(other_users_box(0, &[]), None);
    }

    #[test]
    fn usage_names_only_the_five_concepts() {
        let lower = USAGE.to_lowercase();
        for hidden in [
            "cgroup",
            "closure",
            "shim",
            "namespace",
            "container",
            "image",
        ] {
            assert!(!lower.contains(hidden), "{hidden}");
        }
    }
}
