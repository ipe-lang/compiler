//! `ipe check lint [<path>]` (+ `--fix`) — extensible static analysis over
//! `.ipe` source.
//!
//! The command runs over the project rooted at the current directory (or the
//! directory its argument names): it reads the project's own modules from the
//! one [`SourceSnapshot`] of that root — never the injected stdlib — the build's
//! `src/` modules, then the test program's `tests/` modules, each universe
//! linted on its own, reads an
//! optional `lint.ipe` from the root, runs every enabled rule over the parsed
//! source, and renders each finding compiler-style. A file argument names one
//! module of the project ([`ProjectRoot::target`](crate::project_root::ProjectRoot::target)): every module is still read
//! for context, but only that module's findings are reported, and `--fix`
//! rewrites only its file. With `--fix` every machine-applicable
//! (semantics-preserving) rewrite is applied and reported first. Either way the
//! run then reports what the project holds, and a finding at or above the
//! configured gate severity exits non-zero.
//!
//! `--json` emits one `ipe.cli.check-lint/1` envelope whose payload is
//! `{"findings":[…],"gate_tripped":…}`; its status is `error` when the gate
//! trips.
//! `--plain` prints one line per finding: `<severity>:<file>:<line>:<col>: <message>`.
//! Both forms are mutually exclusive with each other and fail closed against
//! `--fix` (a data form must not trigger mutations — the same rule every
//! `check` verb keeps).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ipe_db::Db as _;
use ipe_diagnostics::FrameRole;
use ipe_lint::{LINT_CONFIG_FILE as LINT_IPE, LintConfig, Resolution, ResolvedNames, SourceModule};

use crate::api_surface::ModulePath;
use crate::driver::{
    SnapshotRoot, StageOutput, analysis_root, analysis_target, module_missing, snapshot_root,
    working_dir,
};
use crate::io_bounded::SOURCE_CAP;
use crate::machine_output::{MachineOutput, MachineStatus};
use crate::output_dir::held::{BACKUP_SLOTS, BackedUp, HeldDir, Level, RelativeLeaf};
use crate::project_root::{AnalysisTarget, FileArg, ProjectRoot, SourceDir, WholeProject};
use crate::screen::{self, Screen, Stream, Tone};
use crate::source_snapshot::{Limits, SnapshotModule, SourceOrigin, SourceSnapshot};
use crate::verb::CheckVerb;
use crate::{CliError, cli_args, text};

/// Parsed `ipe check lint` arguments.
pub(crate) struct LintArgs {
    /// The path to lint: a module file of the project or a project directory.
    /// Defaults to the current directory's project.
    pub(crate) entry: Option<String>,
    /// Report, or apply every machine-applicable fix first.
    pub(crate) mode: cli_args::CheckMode,
}

/// Parse `ipe check lint` arguments: an optional positional path, `--fix`, and
/// the shared `--json`/`--plain` output-format flags.
///
/// `--fix` and a data form (`--json`/`--plain`) are mutually exclusive: a data
/// form is a read-only observation; `--fix` mutates sources.
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag, a second positional, or
/// `--fix` combined with `--json`/`--plain`.
pub(crate) fn parse_lint_args(rest: &[String]) -> Result<LintArgs, CliError> {
    let command = CheckVerb::Lint.name();
    let mut entry: Option<String> = None;
    let mut fix = false;
    let mut format: Option<cli_args::OutputFormat> = None;
    for arg in rest {
        if cli_args::consume_format_flag(&mut format, arg, command)? {
            continue;
        }
        match arg.as_str() {
            "--fix" => fix = true,
            flag if flag.starts_with('-') => {
                return Err(crate::cli_args::usage_unknown_flag(command, flag));
            }
            positional => {
                if entry.is_some() {
                    return Err(CliError::Usage(text::msg::lint_single_path()));
                }
                entry = Some(positional.to_owned());
            }
        }
    }
    let mode = cli_args::CheckMode::from_flags(fix, format, command)?;
    Ok(LintArgs { entry, mode })
}

/// `ipe check lint [<path>]` — run the linter, applying fixes first under
/// `--fix`, and print the findings.
///
/// # Errors
/// Every refusal of [`run_lint_in`] over the current directory.
pub(crate) fn run_lint(rest: &[String]) -> Result<(), CliError> {
    run_lint_in(&working_dir()?, rest)
}

/// [`run_lint`] with `cwd` as the current directory.
///
/// # Errors
/// [`CliError::Usage`] on misuse; [`CliError::ProjectRefused`] for a malformed
/// `lint.ipe`; every refusal of
/// [`analysis_root`] and [`ProjectRoot::target`](crate::project_root::ProjectRoot::target) ([`CliError::NoManifest`],
/// [`CliError::FileOutsideRoot`], …) and of [`SourceSnapshot::read`];
/// [`CliError::LintGateFailed`] when a surviving finding is at or above the
/// gate severity.
pub(crate) fn run_lint_in(cwd: &Path, rest: &[String]) -> Result<(), CliError> {
    let args = parse_lint_args(rest)?;
    let (root, file) = analysis_root(cwd, args.entry.as_deref().map(Path::new))?;
    let format = match args.mode {
        cli_args::CheckMode::Report(format) => format,
        cli_args::CheckMode::Fix => {
            lint_fix(&root, file.as_ref())?;
            cli_args::OutputFormat::Human
        }
    };
    // Read after any rewrite, so the verdict is the one the files now earn.
    let (config, scopes) = lint_inputs(&root, file.as_ref())?;
    report_findings(&scopes, &config, format)
}

/// The project's `lint.ipe` and the universes linted for what `file` names in `root`.
fn lint_inputs(
    root: &ProjectRoot,
    file: Option<&FileArg>,
) -> Result<(LintConfig, Vec<LintScope>), CliError> {
    let config = load_config(root.path())?;
    let target = analysis_target(root, file, WholeProject::ProgramsAndTests)?;
    Ok((config, LintScope::of(&target)?))
}

/// `check lint` without `--fix`, as one stage of `check all`: a screen gets the
/// findings printed, a machine reader only the outcome.
///
/// # Errors
/// [`CliError::LintGateFailed`] when a finding is at or above the gate
/// severity; every refusal of reading the project and its `lint.ipe`.
pub(crate) fn lint_gate(
    root: &ProjectRoot,
    file: Option<&FileArg>,
    output: StageOutput,
) -> Result<(), CliError> {
    let (config, scopes) = lint_inputs(root, file)?;
    match output {
        StageOutput::Screen => report_findings(&scopes, &config, cli_args::OutputFormat::Human),
        StageOutput::Machine => {
            if scopes.iter().any(|scope| scope.findings(&config).1) {
                return Err(CliError::LintGateFailed);
            }
            Ok(())
        }
    }
}

/// Apply every machine-applicable lint fix to what `file` names in `root`.
///
/// # Errors
/// Every refusal of reading the project and its `lint.ipe`, and of writing a
/// fixed module.
pub(crate) fn lint_fix(root: &ProjectRoot, file: Option<&FileArg>) -> Result<(), CliError> {
    let (config, scopes) = lint_inputs(root, file)?;
    apply_and_report(&scopes, &config, &SourceRoots::of(root))
}

/// The project modules one lint universe reads, and the ones whose findings it reports.
struct LintScope {
    /// Every project module the rules see, in module-path order.
    modules: Vec<SourceModule>,
    /// The file each module was read from, for rendering and rewriting.
    files: BTreeMap<ModulePath, ModuleFile>,
    /// The modules whose findings and rewrites this universe reports.
    reported: Reported,
}

/// The project resolver's answers for each of `held`'s own modules.
///
/// Every own module resolves through one compiler root over all of `held`,
/// exactly as the build reads it, on the compile thread whose stack the
/// resolver's recursion is sized for. The import graph is checked first: a
/// cycle anywhere leaves every module unresolved, since the resolver must
/// never be demanded on a cyclic graph. A module the resolver refuses is
/// unresolved too.
///
/// # Errors
/// [`CliError::ThreadRefused`] when the OS refused the compile thread.
fn resolve_own(
    held: &BTreeMap<ModulePath, SnapshotModule>,
) -> Result<BTreeMap<ModulePath, Resolution>, CliError> {
    crate::threads::run_compile(|| {
        let SnapshotRoot {
            db, source_root, ..
        } = snapshot_root(held);
        let files = source_root.files(&db);
        let own: Vec<(&ModulePath, ipe_db::SourceFile, &str)> = held
            .iter()
            .filter(|(_, m)| matches!(m.origin(), SourceOrigin::Own(_)))
            .filter_map(|(module, m)| files.get(module).map(|file| (module, *file, m.text())))
            .collect();
        let Some((_, entry, _)) = own.first() else {
            return BTreeMap::new();
        };
        if ipe_db::topo_order(&db, source_root, *entry).is_err() {
            return BTreeMap::new();
        }
        own.into_iter()
            .map(|(module, file, text)| {
                let resolution = ipe_db::canonicalize(&db, source_root, file)
                    .as_ref()
                    .map_or(Resolution::Unresolved, |canonical| {
                        Resolution::Resolved(ResolvedNames::project(
                            &canonical.names,
                            &db.interner().lock(),
                            text,
                        ))
                    });
                (module.clone(), resolution)
            })
            .collect()
    })
}

/// Refuse the first of `held`'s own modules that does not parse.
///
/// # Errors
/// [`CliError::Pipeline`] carrying that module's parse diagnostic.
fn refuse_unparsable(held: &BTreeMap<ModulePath, SnapshotModule>) -> Result<(), CliError> {
    for module in held.values() {
        if !matches!(module.origin(), SourceOrigin::Own(_)) {
            continue;
        }
        if let Err(diag) = ipe_parse::parse_module(module.text(), &mut crate::Interner::new()) {
            return Err(CliError::Pipeline {
                file: module.path().to_path_buf(),
                src: module.text().to_owned(),
                diag: Box::new(diag),
            });
        }
    }
    Ok(())
}

/// The modules of one lint universe whose findings and rewrites are reported.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reported {
    /// Every module the universe reads.
    Every,
    /// The one module a file argument named.
    Module(ModulePath),
    /// The modules read from this source directory: a test universe reports
    /// its `tests/` modules, the build universe already reporting each `src/` one.
    Dir(SourceDir),
}

impl LintScope {
    /// The universes `target` lints, all from one snapshot of its root.
    ///
    /// The whole project lints the build's own modules, then, under
    /// [`WholeProject::ProgramsAndTests`] and when the project has a test
    /// program, that program's universe, reporting only its `tests/` modules:
    /// a `src/` module is reported once, and a `tests/` module never shares a
    /// universe with the `src/` module of its path. One `src/` module reads the
    /// build's own modules; a `tests/` module reads its test program's
    /// universe. Injected stdlib and FFI interface text is never linted.
    ///
    /// # Errors
    /// Every refusal of [`SourceSnapshot::read`] and
    /// [`SourceSnapshot::test_view`]; [`CliError::Io`] (`NotFound`) for a
    /// `tests/` module the snapshot does not hold.
    fn of(target: &AnalysisTarget<'_>) -> Result<Vec<Self>, CliError> {
        let root = target.root();
        let snapshot = SourceSnapshot::read(root, Limits::DEFAULT)?;
        match target {
            AnalysisTarget::Project { whole, .. } => {
                let mut scopes = vec![Self::over(snapshot.modules(), Reported::Every)?];
                match whole {
                    WholeProject::Programs => {}
                    WholeProject::ProgramsAndTests => {
                        if let Some(entry) = snapshot.project_test_entry() {
                            let view = SourceSnapshot::test_view(entry)?;
                            scopes
                                .push(Self::over(view.modules(), Reported::Dir(SourceDir::Tests))?);
                        }
                    }
                }
                Ok(scopes)
            }
            AnalysisTarget::Module {
                dir: SourceDir::Src,
                module,
                ..
            } => Ok(vec![Self::over(
                snapshot.modules(),
                Reported::Module(module.clone()),
            )?]),
            AnalysisTarget::Module {
                dir: SourceDir::Tests,
                module,
                ..
            } => {
                let Some(entry) = snapshot.test_entry(module) else {
                    return Err(module_missing(root, SourceDir::Tests, module));
                };
                let view = SourceSnapshot::test_view(entry)?;
                Ok(vec![Self::over(
                    view.modules(),
                    Reported::Module(view.entry().clone()),
                )?])
            }
        }
    }

    /// The project's own modules of `held`, reporting the `reported` ones.
    ///
    /// Each module carries the project resolver's answers over `held`.
    ///
    /// The rules judge only parsed modules, so a module that does not parse
    /// refuses the whole lint rather than pass it with no findings.
    ///
    /// # Errors
    /// [`CliError::Pipeline`] with the parse diagnostic of the first module of
    /// `held`'s own that does not parse; [`CliError::ThreadRefused`] when the OS
    /// refused the compile thread.
    fn over(
        held: &BTreeMap<ModulePath, SnapshotModule>,
        reported: Reported,
    ) -> Result<Self, CliError> {
        refuse_unparsable(held)?;
        let mut resolutions = resolve_own(held)?;
        let mut modules = Vec::new();
        let mut files = BTreeMap::new();
        for (module, held) in held {
            let SourceOrigin::Own(dir) = held.origin() else {
                continue;
            };
            files.insert(
                module.clone(),
                ModuleFile {
                    dir,
                    path: held.path().to_path_buf(),
                },
            );
            modules.push(SourceModule {
                module: module.clone(),
                source: held.text().to_owned(),
                resolution: resolutions.remove(module).unwrap_or(Resolution::Unresolved),
            });
        }
        Ok(Self {
            modules,
            files,
            reported,
        })
    }

    /// Whether `module` is one whose findings and rewrites this lint reports.
    fn reports(&self, module: &[String]) -> bool {
        match &self.reported {
            Reported::Every => true,
            Reported::Module(focus) => focus == module,
            Reported::Dir(dir) => self.files.get(module).is_some_and(|file| file.dir == *dir),
        }
    }

    /// Whether this universe reports fewer modules than it reads.
    const fn narrowed(&self) -> bool {
        !matches!(self.reported, Reported::Every)
    }

    /// The universe's reported findings, each with the file and text it renders
    /// against, and whether one of them trips the gate.
    fn findings(&self, config: &LintConfig) -> (Vec<Shown<'_>>, bool) {
        let Ok(mut report) = ipe_lint::run(&self.modules, config, &ipe_lint::NeverCancel);
        report.findings.retain(|f| self.reports(&f.module));
        let tripped = report.gate_tripped(config);
        let source_of: BTreeMap<&[String], &str> = self
            .modules
            .iter()
            .map(|m| (m.module.as_slice(), m.source.as_str()))
            .collect();
        let shown = report
            .findings
            .into_iter()
            .map(|finding| Shown {
                file: self.files.get(&finding.module).map_or_else(
                    || finding.module.join("."),
                    |m| m.path.display().to_string(),
                ),
                source: source_of
                    .get(finding.module.as_slice())
                    .copied()
                    .unwrap_or(""),
                finding,
            })
            .collect();
        (shown, tripped)
    }
}

/// One reported finding, with the file it is shown at and the text its span indexes.
struct Shown<'s> {
    /// The finding.
    finding: ipe_lint::Finding,
    /// The file the finding is shown at.
    file: String,
    /// The text the finding's span indexes.
    source: &'s str,
}

/// A project file one lint read: the source directory it lies under and its path.
struct ModuleFile {
    /// The source directory the file lies under.
    dir: SourceDir,
    /// The file's path, below that directory.
    path: PathBuf,
}

/// Read `lint.ipe` from the project root `dir`, returning defaults when none exists.
///
/// The read goes through [`ipe_lint::load_lint_config`], the one bounded,
/// open-once reader the language server shares. `lint.ipe` is found by
/// convention, not named by the user, so a symlink, FIFO, device, or
/// directory at that name is [`CliError::SourceRefused`] and an oversized
/// one [`CliError::FileTooLarge`] — never followed, waited on, or ignored.
fn load_config(dir: &Path) -> Result<LintConfig, CliError> {
    use ipe_lint::{LintConfigLoadError, WorkspaceReadError};

    use crate::io_bounded::{SourceRefusal, access_error, source_refused};

    let path = dir.join(LINT_IPE);
    ipe_lint::load_lint_config(dir).map_err(|e| match e {
        LintConfigLoadError::Read(WorkspaceReadError::Unreadable(source)) => {
            access_error(crate::PathRole::Project, &path, source)
        }
        LintConfigLoadError::Read(WorkspaceReadError::NotAFile) => source_refused(
            crate::PathRole::Project,
            &path,
            SourceRefusal::NotRegularFile,
        ),
        LintConfigLoadError::Read(WorkspaceReadError::NotUtf8) => CliError::Io {
            role: crate::PathRole::Project,
            path: path.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "not valid UTF-8"),
        },
        LintConfigLoadError::Read(WorkspaceReadError::TooLarge { max }) => CliError::FileTooLarge {
            path: path.clone(),
            max,
        },
        LintConfigLoadError::Invalid(e) => {
            CliError::ProjectRefused(crate::text::Message::relay(&e))
        }
    })
}

/// Run the linter over `scope` and print each finding it reports; fail the gate
/// if any reported finding survives at or above the gate severity.
// The three output formats (JSON, plain, human) each need their own rendering
// path. Splitting into separate functions would obscure that they all read the
// same report and share the same gate-trip logic, so the body is intentionally
// kept together.
#[allow(clippy::too_many_lines)]
fn report_findings(
    scopes: &[LintScope],
    config: &LintConfig,
    format: cli_args::OutputFormat,
) -> Result<(), CliError> {
    use crate::cli_args::json;
    use cli_args::OutputFormat::{Human, Json, Plain};

    let mut shown: Vec<Shown<'_>> = Vec::new();
    let mut gate_tripped = false;
    for scope in scopes {
        let (found, tripped) = scope.findings(config);
        shown.extend(found);
        gate_tripped |= tripped;
    }

    match format {
        Json => {
            // Emit one envelope carrying the findings array.
            // Each finding is a JSON object with rule, severity, file, line, col,
            // message, help lines, and whether a fix is available.
            let finding_objs: Vec<String> = shown
                .iter()
                .map(
                    |Shown {
                         finding: f,
                         file,
                         source,
                     }| {
                        let severity = config.severity_of(f.rule);
                        // Resolve line/col from the byte offset in source.
                        let (line, col) = byte_to_line_col(source, f.span.lo);
                        let help_arr: Vec<String> =
                            f.help.iter().map(|h| json::string(h)).collect();
                        json::object(&[
                            ("rule", json::string(f.rule)),
                            ("severity", json::string(severity.word())),
                            ("file", json::string(file)),
                            ("line", line.to_string()),
                            ("col", col.to_string()),
                            ("message", json::string(&f.message)),
                            ("help", json::array(&help_arr)),
                            (
                                "fixable",
                                if f.fix.is_some() {
                                    "true".to_owned()
                                } else {
                                    "false".to_owned()
                                },
                            ),
                        ])
                    },
                )
                .collect();
            let payload = json::object(&[
                ("findings", json::array(&finding_objs)),
                (
                    "gate_tripped",
                    if gate_tripped {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
            ]);
            let record = MachineOutput::report(
                MachineStatus::of(!gate_tripped),
                "ipe.cli.check-lint/1",
                CheckVerb::Lint.name(),
                payload,
            );
            screen::emit_machine(Stream::Stdout, &record.render_json());
            if gate_tripped {
                // The record is the verdict; nothing more is written.
                return Err(CliError::DiagnosticJsonEmitted);
            }
        }
        Plain => {
            // One line per finding: `<severity>:<file>:<line>:<col>: <message>`.
            let mut lines = String::new();
            for Shown {
                finding: f,
                file,
                source,
            } in &shown
            {
                let severity = config.severity_of(f.rule);
                let (line, col) = byte_to_line_col(source, f.span.lo);
                let _ = writeln!(
                    lines,
                    "{}:{}:{}:{}: {}",
                    severity.word(),
                    file,
                    line,
                    col,
                    f.message
                );
            }
            screen::emit_machine(Stream::Stdout, &lines);
            if gate_tripped {
                return Err(CliError::LintGateFailed);
            }
        }
        Human => {
            let mut out = Screen::new(Stream::Stdout);
            if shown.is_empty() {
                out.line(Tone::Success, "check lint: no findings");
                out.emit();
                return Ok(());
            }

            for Shown {
                finding,
                file,
                source,
            } in &shown
            {
                let severity = config.severity_of(finding.rule);
                for (role, line) in ipe_lint::render_finding_lines(finding, file, source, severity)
                {
                    match role {
                        FrameRole::Blank => out.blank(),
                        other => out.line(finding_tone(other), &line),
                    };
                }
                out.blank();
            }

            let count = shown.len();
            out.line(
                if gate_tripped {
                    Tone::UserError
                } else {
                    Tone::Text
                },
                &format!(
                    "check lint: {count} finding{}",
                    if count == 1 { "" } else { "s" }
                ),
            );
            out.emit();

            if gate_tripped {
                return Err(CliError::LintGateFailed);
            }
        }
    }
    Ok(())
}

/// The tone a rendered finding line is painted in.
///
/// The title rule is the finding itself (a user-side issue), the message and
/// snippet are prose, and the teaching help is auxiliary.
const fn finding_tone(role: FrameRole) -> Tone {
    match role {
        FrameRole::Title => Tone::UserError,
        FrameRole::Prose | FrameRole::Snippet | FrameRole::Footer | FrameRole::Blank => Tone::Text,
        FrameRole::Help => Tone::Aux,
    }
}

/// Convert a byte offset into a 1-based `(line, col)` pair by scanning the
/// source. Clamps out-of-range offsets to the nearest valid position.
fn byte_to_line_col(source: &str, offset: u32) -> (usize, usize) {
    let byte = (offset as usize).min(source.len());
    // Walk back to char boundary.
    let mut b = byte;
    while b > 0 && !source.is_char_boundary(b) {
        b -= 1;
    }
    let before = &source[..b];
    let line = before.bytes().filter(|&c| c == b'\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let col = source[line_start..b].chars().count() + 1;
    (line, col)
}

/// Apply every machine-applicable fix, write the changed sources back to
/// disk, and report what changed.
///
/// Each universe is fixed on its own ([`universe_fixes`]) through
/// [`ipe_lint::apply_fixes`]: local, single-module, semantics-preserving
/// rewrites such as pipeline style. A module whose rewrite would no longer
/// parse keeps its file unchanged, and is reported.
fn apply_and_report(
    scopes: &[LintScope],
    config: &LintConfig,
    roots: &SourceRoots<'_>,
) -> Result<(), CliError> {
    let mut out = Screen::new(Stream::Stdout);
    let universes: Vec<UniverseFixes<'_>> = scopes
        .iter()
        .map(|scope| universe_fixes(scope, config))
        .collect();

    let focused = scopes
        .iter()
        .any(|scope| matches!(scope.reported, Reported::Module(_)));

    for fixed in &universes {
        for withheld in &fixed.local.withheld {
            let ipe_lint::WithheldReason::BreaksParse(code) = withheld.reason;
            out.line(
                Tone::UserError,
                crate::text::msg::lint_fix_withheld(&withheld.module.join("."), &code.as_str())
                    .as_str(),
            );
        }
    }

    let mut total = 0usize;
    let mut batches: Vec<(&LintScope, BTreeMap<ModulePath, String>)> = Vec::new();
    for fixed in universes {
        let UniverseFixes { scope, local } = fixed;
        total += match scope.reported {
            Reported::Every | Reported::Dir(_) => local.applied,
            Reported::Module(_) => local.rewritten.len(),
        };
        batches.push((scope, local.rewritten));
    }
    if total == 0 {
        out.line(Tone::Text, crate::text::lint_fix_none());
        out.emit();
        return Ok(());
    }

    // The count below is reached only once every rewritten file is written:
    // a refusal returns before it, so no fix of an unwritten file is counted.
    if let Err(stop) = write_fixes(roots, &batches, &mut out) {
        // Report the files already rewritten before the refusal.
        out.emit();
        return Err(stop.into());
    }

    if !focused {
        let applied = if total == 1 {
            crate::text::msg::lint_fix_applied_one()
        } else {
            crate::text::msg::lint_fix_applied(&total)
        };
        out.line(Tone::Success, applied.as_str());
    }

    out.emit();
    Ok(())
}

/// The fixes one lint universe proposes, before any file is written.
struct UniverseFixes<'s> {
    /// The universe.
    scope: &'s LintScope,
    /// Its local fixes, for the modules it reports.
    local: ipe_lint::FixOutcome,
}

/// The fixes `scope` proposes.
///
/// A test universe's local fixes read its reported `tests/` modules alone —
/// local fixes come from the per-module rules, which see one module — so its
/// count is exact and no `src/` module is fixed twice.
fn universe_fixes<'s>(scope: &'s LintScope, config: &LintConfig) -> UniverseFixes<'s> {
    let local = if matches!(scope.reported, Reported::Dir(_)) {
        let reported: Vec<SourceModule> = scope
            .modules
            .iter()
            .filter(|m| scope.reports(&m.module))
            .cloned()
            .collect();
        ipe_lint::apply_fixes(&reported, config)
    } else {
        let mut local = ipe_lint::apply_fixes(&scope.modules, config);
        if scope.narrowed() {
            local.rewritten.retain(|module, _| scope.reports(module));
            local
                .withheld
                .retain(|withheld| scope.reports(&withheld.module));
        }
        local
    };
    UniverseFixes { scope, local }
}

/// The held source directories `check lint --fix` writes through: the very handles the snapshot read.
struct SourceRoots<'r> {
    /// The held `src/` directory.
    src: &'r HeldDir,
    /// The held `tests/` directory, when the project has one.
    tests: Option<&'r HeldDir>,
}

impl<'r> SourceRoots<'r> {
    /// The source directories `root` holds.
    const fn of(root: &'r ProjectRoot) -> Self {
        Self {
            src: root.src(),
            tests: root.tests(),
        }
    }

    /// The held directory `dir` names, when the project has it.
    const fn held(&self, dir: SourceDir) -> Option<&'r HeldDir> {
        match dir {
            SourceDir::Src => Some(self.src),
            SourceDir::Tests => self.tests,
        }
    }
}

/// Why `check lint --fix` left a file as it is and wrote no file after it.
#[derive(Debug, PartialEq, Eq)]
enum FixRefusal {
    /// A rewritten module has no project file this run read.
    NoFile(ModulePath),
    /// The file no longer holds the text the rules judged.
    Changed(PathBuf),
    /// Every backup slot of the file, in the backup directory `dir`, is taken.
    BackupSlotsFull {
        /// The file left as it is.
        path: PathBuf,
        /// The backup directory whose slots are taken.
        dir: PathBuf,
    },
}

impl FixRefusal {
    /// The catalog message stating the refusal.
    fn message(&self) -> text::Message {
        match self {
            Self::NoFile(module) => text::msg::lint_fix_no_file(&module.join(".")),
            Self::Changed(path) => text::msg::lint_fix_changed(&path.display()),
            Self::BackupSlotsFull { path, dir } => {
                text::msg::lint_fix_backups_full(&path.display(), &dir.display(), &BACKUP_SLOTS)
            }
        }
    }
}

/// Why a `check lint --fix` batch stopped.
#[derive(Debug)]
enum FixStop {
    /// A file was refused; it and every file not yet written are left as they are.
    Refused(FixRefusal),
    /// A filesystem failure; every file not yet written is left as it is.
    Failed(CliError),
}

impl From<FixStop> for CliError {
    fn from(stop: FixStop) -> Self {
        match stop {
            FixStop::Refused(refusal) => Self::ProjectRefused(refusal.message()),
            FixStop::Failed(error) => error,
        }
    }
}

/// One file a fix batch rewrites: where it lies, the text the rules judged, and the text they produced.
struct PlannedFix<'a> {
    /// The held source directory the file lies under.
    held: &'a HeldDir,
    /// The file below `held`.
    leaf: RelativeLeaf,
    /// The file's path, for reports.
    path: &'a Path,
    /// The text the rules read and judged.
    judged: &'a str,
    /// The text the fixes produced.
    rewritten: &'a str,
}

impl PlannedFix<'_> {
    /// Hold the file's directory and prove the file still holds the judged text.
    ///
    /// Returns the held directory and the identity of the file read, for the
    /// writer's re-proof right before its rename.
    fn judge(&self) -> Result<(Level<'_>, ipe_fs_open::FileId), FixStop> {
        let level = self.held.descend(&self.leaf).map_err(FixStop::Failed)?;
        let (now, id) = level
            .read_file_capped_identified(self.leaf.leaf(), SOURCE_CAP)
            .map_err(FixStop::Failed)?;
        if now != self.judged {
            return Err(FixStop::Refused(FixRefusal::Changed(
                self.path.to_path_buf(),
            )));
        }
        Ok((level, id))
    }
}

/// Plan the rewrite of every module in `merged`; a module with no file the run read is refused.
fn plan_fixes<'a>(
    roots: &SourceRoots<'a>,
    scope: &'a LintScope,
    merged: &'a BTreeMap<ModulePath, String>,
    planned: &mut Vec<PlannedFix<'a>>,
) -> Result<(), FixStop> {
    let judged_of: BTreeMap<&[String], &str> = scope
        .modules
        .iter()
        .map(|m| (m.module.as_slice(), m.source.as_str()))
        .collect();
    planned.reserve(merged.len());
    for (module, rewritten) in merged {
        let no_file = || FixStop::Refused(FixRefusal::NoFile(module.clone()));
        let file = scope.files.get(module).ok_or_else(no_file)?;
        let judged = judged_of.get(module.as_slice()).ok_or_else(no_file)?;
        let held = roots.held(file.dir).ok_or_else(no_file)?;
        let leaf = RelativeLeaf::under(held.path(), &file.path).map_err(FixStop::Failed)?;
        planned.push(PlannedFix {
            held,
            leaf,
            path: &file.path,
            judged,
            rewritten,
        });
    }
    Ok(())
}

/// Write every rewritten module of each universe's batch through the held writer, keeping each original in a backup slot.
///
/// The batch is all-or-nothing up to the first write: every file of every
/// universe is planned
/// and judged before any is written, so a module with no file, a file edited
/// since the lint read it, or a level that cannot be held stops the batch with
/// nothing written. A write that is refused or fails stops the batch too,
/// leaving the files after it as they are, so a run stops at its first
/// refused file rather than writing past it.
fn write_fixes(
    roots: &SourceRoots<'_>,
    batches: &[(&LintScope, BTreeMap<ModulePath, String>)],
    out: &mut Screen,
) -> Result<(), FixStop> {
    let mut planned = Vec::new();
    for (scope, merged) in batches {
        plan_fixes(roots, scope, merged, &mut planned)?;
    }
    for fix in &planned {
        fix.judge()?;
    }
    for fix in &planned {
        let (level, id) = fix.judge()?;
        let fill = |file: &mut std::fs::File| file.write_all(fix.rewritten.as_bytes());
        let backups = level.path().join(crate::driver::BACKUP_DIR);
        match level
            .replace_backed_up(
                fix.leaf.leaf().as_os_str(),
                id,
                fix.judged,
                SOURCE_CAP,
                fill,
            )
            .map_err(FixStop::Failed)?
        {
            BackedUp::Done { backup, durability } => {
                durability.report(fix.path);
                out.line(
                    Tone::Text,
                    crate::text::msg::lint_fix_rewrote(&fix.path.display()).as_str(),
                );
                out.line(
                    Tone::Text,
                    crate::text::msg::lint_fix_kept(
                        &backups.join(backup.slot().as_os_str()).display(),
                    )
                    .as_str(),
                );
            }
            BackedUp::Changed => {
                return Err(FixStop::Refused(FixRefusal::Changed(
                    fix.path.to_path_buf(),
                )));
            }
            BackedUp::BackupSlotsFull => {
                return Err(FixStop::Refused(FixRefusal::BackupSlotsFull {
                    path: fix.path.to_path_buf(),
                    dir: backups,
                }));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::output_dir::held::{Synced, set_sync_hook};
    use crate::project_root::SourceTree;

    /// Every `check lint --fix` report is a catalog message: no literal report text is spelled outside these tests.
    #[test]
    fn lint_fix_reports_come_from_the_catalog() {
        let needle = ["\"check lint", " --fix:"].concat();
        let source = include_str!("lint.rs");
        let tests_at = ["#[cfg(test)]", "\nmod tests {"].concat();
        let production = source.split(tests_at.as_str()).next().unwrap_or(source);
        let spelled: Vec<&str> = production
            .lines()
            .filter(|line| line.contains(needle.as_str()))
            .collect();
        assert!(spelled.is_empty(), "{spelled:#?}");
        assert_eq!(
            crate::text::msg::lint_fix_applied(&2).as_str(),
            "check lint --fix: applied 2 fixes"
        );
        assert_eq!(
            crate::text::lint_fix_applied_one(),
            "check lint --fix: applied 1 fix"
        );
    }

    /// A fresh `src/` directory holding `Main.ipe` with `text`, and the directory's held handle.
    #[allow(clippy::expect_used)] // a fixture that cannot be built is a broken test host
    fn src_with_main(tag: &str, text: &str) -> (PathBuf, HeldDir) {
        let base =
            ipe_test_temp::temp_root().join(format!("ipe_lint_fix_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        std::fs::create_dir_all(&src).expect("make src");
        let src = std::fs::canonicalize(&src).expect("canonicalize src");
        std::fs::write(src.join("Main.ipe"), text).expect("write Main.ipe");
        let held = HeldDir::open(&src, crate::PathRole::Project)
            .expect("open src")
            .expect("src exists");
        (src, held)
    }

    /// A scope over `Main` (and `Other`, read with no file) judged at `judged`.
    fn scope_of(src: &Path, judged: &str) -> LintScope {
        let module = |name: &str| vec![name.to_owned()];
        LintScope {
            modules: vec![
                SourceModule {
                    module: module("Main"),
                    source: judged.to_owned(),
                    resolution: ipe_lint::Resolution::Unresolved,
                },
                SourceModule {
                    module: module("Other"),
                    source: "module Other exposing (..)\n".to_owned(),
                    resolution: ipe_lint::Resolution::Unresolved,
                },
            ],
            files: BTreeMap::from([(
                module("Main"),
                ModuleFile {
                    dir: SourceDir::Src,
                    path: src.join("Main.ipe"),
                },
            )]),
            reported: Reported::Every,
        }
    }

    fn read(path: &Path) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    /// A clean program entry `Main`.
    const MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\n\n\nmain =\n    Io.println \"clean\"\n";

    /// A module `module` whose `report` nests a call chain: one `prefer-pipeline` finding.
    fn nested_chain(module: &str) -> String {
        format!(
            "module {module} exposing (report)\n\n\nreport records =\n    String.concat (List.map fmt (List.filter live records))\n"
        )
    }

    /// Every finding the whole-project lint of `tree` reports, as `(file, rule)`.
    #[allow(clippy::expect_used)] // a fixture that cannot be built or read is a broken test host
    fn project_findings(tree: &SourceTree) -> Vec<(String, &'static str)> {
        let project = tree.resolve().expect("the fixture project resolves");
        let target = AnalysisTarget::Project {
            root: project.root(),
            whole: WholeProject::ProgramsAndTests,
        };
        let scopes = LintScope::of(&target).expect("the project reads");
        let config = LintConfig::default();
        scopes
            .iter()
            .flat_map(|scope| scope.findings(&config).0)
            .map(|shown| (shown.file, shown.finding.rule))
            .collect()
    }

    /// The whole-project lint reports a finding in a `tests/` module of the test program.
    #[test]
    fn lint_of_the_project_reports_a_tests_module_finding() {
        let found = project_findings(
            &SourceTree::main(MAIN)
                .test_module("Main", MAIN)
                .test_module("Report", &nested_chain("Report")),
        );
        let tests_report = Path::new("tests").join("Report.ipe");
        assert!(
            found.iter().any(|(file, rule)| *rule == "prefer-pipeline"
                && Path::new(file).ends_with(&tests_report)),
            "{found:?}"
        );
    }

    /// A module that does not parse refuses the lint instead of yielding no findings.
    #[allow(clippy::expect_used)] // a fixture that cannot be built is a broken test host
    #[test]
    fn a_module_that_does_not_parse_refuses_the_lint() {
        let tree = SourceTree::main(MAIN).module(
            "Report",
            "module Report exposing (report)\n\n\nreport =\n    (1 +\n",
        );
        let project = tree.resolve().expect("the fixture project resolves");
        let target = AnalysisTarget::Project {
            root: project.root(),
            whole: WholeProject::Programs,
        };
        assert!(matches!(
            LintScope::of(&target),
            Err(CliError::Pipeline { .. })
        ));
    }

    /// A `src/` module the test program's universe also reads is reported once, from the build universe.
    #[test]
    fn a_src_module_is_reported_once() {
        let found = project_findings(
            &SourceTree::main(MAIN)
                .module("Report", &nested_chain("Report"))
                .test_module("Main", MAIN),
        );
        let src_report = Path::new("src").join("Report.ipe");
        let reported = found
            .iter()
            .filter(|(file, _)| Path::new(file).ends_with(&src_report))
            .count();
        assert_eq!(reported, 1, "{found:?}");
    }

    /// An edit landing between the judgement and the rename survives, is refused, and leaves no backup slot.
    #[test]
    #[allow(clippy::expect_used)] // the hook's concurrent edit must land for the refusal to mean anything
    fn fix_changed_reported_not_overwritten() {
        let (src, held) = src_with_main("changed", "old\n");
        let main = src.join("Main.ipe");
        let roots = SourceRoots {
            src: &held,
            tests: None,
        };
        let scope = scope_of(&src, "old\n");
        let merged = BTreeMap::from([(vec!["Main".to_owned()], "new\n".to_owned())]);

        // Control: the same batch, with no edit in the window, writes and keeps the original.
        let mut out = Screen::new(Stream::Stdout);
        let written = write_fixes(&roots, &[(&scope, merged.clone())], &mut out);
        assert!(written.is_ok(), "{written:?}");
        assert_eq!(read(&main).as_deref(), Some("new\n"));
        let backups = src.join(crate::driver::BACKUP_DIR);
        assert_eq!(
            read(&backups.join("Main.ipe.bak")).as_deref(),
            Some("old\n")
        );
        std::fs::write(&main, "old\n").expect("reset Main.ipe");
        std::fs::remove_file(backups.join("Main.ipe.bak")).expect("clear the control's slot");

        let target = main.clone();
        set_sync_hook(Some(Box::new(move |what: Synced, _at: &Path| {
            if what == Synced::Staged {
                std::fs::write(&target, "edited\n").expect("concurrent edit");
            }
        })));
        let mut out = Screen::new(Stream::Stdout);
        let stopped = write_fixes(&roots, &[(&scope, merged)], &mut out);
        set_sync_hook(None);

        assert!(
            matches!(&stopped, Err(FixStop::Refused(FixRefusal::Changed(path))) if *path == main),
            "{stopped:?}"
        );
        assert_eq!(read(&main).as_deref(), Some("edited\n"));
        assert_eq!(read(&backups.join("Main.ipe.bak")), None);
        let _ = std::fs::remove_dir_all(src.parent().unwrap_or(&src));
    }

    /// A rewritten module with no file is refused before any file is written, so nothing is counted.
    #[test]
    fn fix_missing_path_refused_and_not_counted() {
        let (src, held) = src_with_main("no_path", "old\n");
        let main = src.join("Main.ipe");
        let roots = SourceRoots {
            src: &held,
            tests: None,
        };
        let scope = scope_of(&src, "old\n");
        // `Main` sorts before `Other`: a skipped `Other` would leave `Main` written.
        let merged = BTreeMap::from([
            (vec!["Main".to_owned()], "new\n".to_owned()),
            (vec!["Other".to_owned()], "module Other\n".to_owned()),
        ]);

        let mut out = Screen::new(Stream::Stdout);
        let stopped = write_fixes(&roots, &[(&scope, merged)], &mut out);

        assert!(
            matches!(
                &stopped,
                Err(FixStop::Refused(FixRefusal::NoFile(module))) if *module == ["Other"]
            ),
            "{stopped:?}"
        );
        assert_eq!(read(&main).as_deref(), Some("old\n"));
        assert!(!src.join(crate::driver::BACKUP_DIR).exists());

        // Control: with only `Main` the batch writes it.
        let merged = BTreeMap::from([(vec!["Main".to_owned()], "new\n".to_owned())]);
        let written = write_fixes(&roots, &[(&scope, merged)], &mut out);
        assert!(written.is_ok(), "{written:?}");
        assert_eq!(read(&main).as_deref(), Some("new\n"));
        let _ = std::fs::remove_dir_all(src.parent().unwrap_or(&src));
    }
}
