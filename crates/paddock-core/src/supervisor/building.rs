//! The supervisor's part of downloads and builds (phase 2 design §4.6,
//! §4.8; C1, USE-1): an app that needs its dependencies first gets its build
//! box `<app>-build`, started, waited for and copied from here.

use paddock_api::{Answer, Build, Ecosystem};
use paddock_spec::project::{parse_project, ProjectFile};

use super::*;
use crate::access;
use crate::build;

impl Supervisor {
    /// Runs the build box of `app` to its end and returns its record, or
    /// why the app cannot start (FAIL-1: the build box has its own events,
    /// the caller adds the app's). Never replaces a box that is not this
    /// app's build box, and never a box a project file declares.
    pub(super) fn build_first(
        self: &Arc<Self>,
        caller: &Caller,
        request_id: &str,
        app: &RunSpec,
        wanted: &Build,
        answers: Vec<Answer>,
    ) -> Result<BoxRow, Problem> {
        let name = build_box_name(&app.name).ok_or_else(|| {
            Problem::new(
                "The box name is too long to have a build box.",
                "Choose a shorter name with --name",
            )
        })?;
        let taken = self.rows()?.into_iter().find(|r| {
            r.owner_uid == caller.uid
                && r.project == app.project
                && r.name == name
                && r.removed_ms.is_none()
        });
        if taken.is_some_and(|r| r.spec.builds_for.as_deref() != Some(app.name.as_str())) {
            return Err(Problem::new(
                format!(
                    "Box {name} exists already and is not the build box of {}; glassbox would \
                     replace it to download the dependencies. Nothing was started.",
                    app.name
                ),
                format!("Remove or rename box {name}, or run the app with another --name"),
            ));
        }
        if self
            .declared(caller.uid, &app.project)?
            .is_some_and(|f| f.boxes.contains_key(&name))
        {
            return Err(Problem::new(
                format!(
                    "glassbox.yaml of project {} declares a box {name}, the name of the build box \
                     that downloads the dependencies of {}. Nothing was started.",
                    app.project, app.name
                ),
                "Give the box in glassbox.yaml another name",
            ));
        }
        let mut spec = build::spec(
            app,
            wanted,
            name.clone(),
            self.settings.registry_ca.is_some(),
        );
        spec.answers = answers;
        let (info, _) = self.run_checked(caller, &format!("{request_id}.build"), spec)?;
        if !self.wait_until_final(&info.id, build::BUILD_LIMIT)? {
            let held = self.box_lock(&info.id);
            let _box = lock(&held);
            self.stop_locked(&info.id)?;
            return Err(Problem::new(
                format!(
                    "Downloading the dependencies of {} took longer than {} minutes and was \
                     stopped. Nothing of the app was started.",
                    app.name,
                    build::BUILD_LIMIT.as_secs() / 60
                ),
                format!("See what it did: glassbox logs {name}"),
            ));
        }
        let row = self.row(&info.id)?;
        let done = self.info(&row)?;
        if done.state != BoxState::Exited || !done.exit.as_ref().is_some_and(ExitInfo::success) {
            let how = match (&done.exit, &done.problem) {
                (_, Some(problem)) => problem.clone(),
                (Some(exit), None) => describe_exit(&name, exit, &[]).0,
                (None, None) => format!("it is {}", done.state.name()),
            };
            return Err(Problem::new(
                format!(
                    "The dependencies of {} could not be downloaded ({} {name}: {how}). Nothing of \
                     the app was started.",
                    app.name,
                    wanted.ecosystem.name()
                ),
                format!("See why: glassbox logs {name} and glassbox why {name}"),
            ));
        }
        Ok(row)
    }

    /// Decides the registry lines of a build box whose record exists, with
    /// the answers its app's run brought (§4.6: asked like any outside
    /// access; §4.8: open for an agent user). The applied project file
    /// stays as it is. Refused when they are not all open: a build without
    /// its registries would only fail later, less plainly.
    pub(super) fn decide_build(
        &self,
        caller: &Caller,
        row: &BoxRow,
        answers: &[Answer],
        source: &storage::Source,
    ) -> Result<(), Problem> {
        let Some(ecosystem) = netstate::build_of(row) else {
            return Ok(());
        };
        let content = self
            .state
            .declaration(row.owner_uid, &row.project)
            .map_err(|e| Problem::internal("read the project file applied earlier", e))?;
        let file = match &content {
            Some(c) => parse_project(c)
                .map_err(|e| Problem::internal("read the project file applied earlier", e))?,
            None => ProjectFile::default(),
        };
        let folder = super::asking::Folder::of(source)?;
        let (decided, _) =
            self.decide_project(caller, &row.project, &file, None, answers, Some(&folder))?;
        let closed: Vec<&access::Decision> = decided
            .iter()
            .filter(|d| d.line.box_name == row.name && d.line.registry && !d.open)
            .collect();
        let Some(first) = closed.first() else {
            return Ok(());
        };
        let hosts: Vec<String> = closed
            .iter()
            .map(|d| d.line.text.trim_start_matches("egress ").to_string())
            .collect();
        let user = if self.agent_uids.contains(&row.owner_uid) {
            format!(" --user {}", row.owner_uid)
        } else {
            String::new()
        };
        let commands: Vec<String> = closed
            .iter()
            .map(|d| {
                format!(
                    "glassbox approve {} {} --project {}{user}",
                    row.name, d.line.text, row.project
                )
            })
            .collect();
        Err(Problem::new(
            format!(
                "Downloading the dependencies of {} ({}) needs {}, which is not approved ({}).",
                row.spec.builds_for.as_deref().unwrap_or(""),
                ecosystem.name(),
                hosts.join(" and "),
                first.note
            ),
            format!(
                "Run it on a terminal to be asked, or approve: {}",
                commands.join(" ; ")
            ),
        ))
    }

    /// A build box's fresh copy keeps only what its build needs (§4.6, T42),
    /// plus the registry authority the administrator gave, if any.
    pub(super) fn prepare_build_copy(
        &self,
        dirs: &BoxDirs,
        ecosystem: Ecosystem,
        uid: u32,
        gid: u32,
    ) -> Result<(), Problem> {
        let fresh = dirs.fresh();
        build::keep_inputs(&fresh, ecosystem)
            .map_err(|e| Problem::internal("keep only the files the build needs", e))?;
        if let Some(ca) = &self.settings.registry_ca {
            let path = fresh.join(build::CA_FILE);
            fs::write(&path, ca)
                .and_then(|()| std::os::unix::fs::chown(&path, Some(uid), Some(gid)))
                .map_err(|e| Problem::internal("give the build box its registry authority", e))?;
        }
        Ok(())
    }

    /// The app box's fresh copy gets what its build box made (§4.6).
    pub(super) fn add_build_outputs(
        &self,
        dirs: &BoxDirs,
        built: &BoxRow,
        uid: u32,
        gid: u32,
    ) -> Result<(), Problem> {
        let Some(ecosystem) = netstate::build_of(built) else {
            return Err(Problem::internal(
                "take what the build made",
                "the box is not a build box",
            ));
        };
        let from = BoxDirs::new(&self.settings.boxes_dir(), &built.id).app;
        let fix = format!("See what it did: glassbox logs {}", built.name);
        for name in build::outputs(ecosystem) {
            let taken = dirs
                .add_output(
                    &self.settings.shim,
                    &from,
                    name,
                    box_user(built.slot),
                    uid,
                    gid,
                )
                .map_err(|e| {
                    Problem::new(
                        format!(
                            "What the build box {} made could not be taken: {e}",
                            built.name
                        ),
                        fix.clone(),
                    )
                })?;
            // A successful build always makes it; without it the app would
            // start without its dependencies (FAIL-2), e.g. when another run
            // started the build box again meanwhile.
            if !taken {
                return Err(Problem::new(
                    format!(
                        "The build box {} ended without making {name}; nothing of the app was \
                         started.",
                        built.name
                    ),
                    fix,
                ));
            }
        }
        Ok(())
    }
}
