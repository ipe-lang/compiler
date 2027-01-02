use super::{
    BuildOptions, BundleFinish, BundleHost, CliError, EmittedCrate, FixVerdict, OutTarget,
    PackageFrontEnd, Packaged, RuntimeContext, RuntimeEmit, apply_fixes_cmd,
    attribute_canon_errors, attribute_post_link_error, bluegreen_enabled, build_held_into,
    build_root_into, bundle_delivery, compile_prepared, create_source_root, emit_machine_error,
    emit_permissions, frame_infer_error, gate_decoder_pipelines, home_to_source_map, run_check_all,
    run_check_capabilities, run_check_types, run_version,
};
use crate::runtime_embed::{RuntimeRemedy, RuntimeSource};
use std::num::NonZeroU8;

use ipe_diagnostics::suggest;

use crate::api_surface::ModulePath;
use crate::cargo_step::{
    BuildPosture, CargoBuild, CargoCrate, CargoOutput, CargoTarget, EmbeddedApp, TestRunKey,
    Verbosity, WasmArtifactRefusal,
};
use crate::consent_source::{Owner, ScannedModule};
use crate::delivery::HostIntent;
use crate::delivery_set::{ReleaseRoute, release_route};
use crate::machine_output::MachineOutput;
use crate::output_dir::{CopySource, EmitTarget, OutputArea, OutputRoot, OwnedDir, ProjectPaths};
use crate::project_root::{
    AnalysisTarget, EntrySet, FileArg, ProjectRoot, ResolvedEntry, RootArg, SourceDir, WholeProject,
};
use crate::remote_ingest::{IngestLimit, LocalRefusal, LocalSource};
use crate::source_snapshot::{Limits, SnapshotModule, SourceOrigin, SourceSnapshot, TestView};
use crate::style::TerminalSafe;
use crate::verb::{
    CheckVerb, CommandName, DevVerb, GroupId, GroupedVerb, ReleaseVerb, Umbrella, Verb,
};
use crate::{
    ALL_CODES, BTreeMap, Interner, Path, PathBuf, build_plan, cli_args, delivery, explain_page,
    ffi, fs, help, io_bounded, native_ffi_consent, package_manifest, project, run_sandbox,
    runtime_embed, screen, style, text, title, toolchain, unsafe_ack, wasi_run, watch, web_consent,
};

/// A request for help asks for output, not an error: it prints to stdout and
/// exits successfully. Returned by [`intercept_help`] so [`run_cli`] can honour
/// it before any command runs.
pub struct HelpRequest;

/// Recognise a help request in `args` and, when found, print the matching page
/// to stdout. Handles the top-level screen (no args, or a leading `--help` /
/// `-h` / `help`) and every per-command page (`<cmd> --help` or `help <cmd>`,
/// grouped verbs included). `help` naming nothing known says so above the
/// top-level screen.
///
/// When `--json` accompanies the help flag the output is one envelope rather
/// than the human screen: `ipe.cli.help/2` for the top-level grammar,
/// `ipe.cli.help-command/1` for `<cmd> --help --json`. Human output remains the
/// default; `--json` is explicit opt-in.
///
/// Returns `Some(HelpRequest)` when help was printed (the caller returns `Ok`),
/// or `None` when `args` is an ordinary command to dispatch.
pub fn intercept_help(args: &[String]) -> Option<HelpRequest> {
    let is_help_flag = |a: &str| a == "--help" || a == "-h" || a == "help";
    let has_json = |slice: &[String]| slice.iter().any(|a| a == "--json");

    // No arguments, or a leading bare help token: the top-level screen.
    match args.split_first() {
        None => {
            show_top_level_help(None);
            return Some(HelpRequest);
        }
        Some((first, rest)) if is_help_flag(first) => {
            let words: Vec<&str> = rest
                .iter()
                .map(String::as_str)
                .filter(|a| !a.starts_with('-') && *a != "help")
                .collect();
            answer_help_words(&words, has_json(rest));
            return Some(HelpRequest);
        }
        _ => {}
    }

    // `ipe <group> <verb> --help`: the grouped verb's own page, keyed by its
    // typed `GroupedVerb`. Checked BEFORE the group branch so a member verb's `--help`
    // resolves to the verb, not the group subpage.
    if let Some((group, tail)) = args.split_first()
        && let Some((sub, rest)) = tail.split_first()
        && let Some(verb) = help::group_member(group, sub)
        && rest.iter().any(|a| is_help_flag(a))
    {
        if has_json(rest) {
            if let Some(json) = help::command_json(verb.name()) {
                screen::emit_machine(screen::Stream::Stdout, &json);
                return Some(HelpRequest);
            }
        } else if let Some(page) = help::command(verb.name(), &std::io::stdout()) {
            show_help_page(&page);
            return Some(HelpRequest);
        }
    }

    // A help flag directly on a group (`ipe dev --help`): its subpage. A bare
    // group is not a help request here — `run_cli` answers it per
    // [`bare_group`].
    if let Some((first, rest)) = args.split_first()
        && help::is_group(first)
        && rest.first().is_some_and(|a| is_help_flag(a))
        && let Some(page) = help::group(first, &std::io::stdout())
    {
        show_help_page(&page);
        return Some(HelpRequest);
    }

    // `<cmd> --help [--json]`: a top-level command's own page. A legacy verb
    // name is no command, so a bare `build --help` falls through to its refusal.
    if let Some((cmd, rest)) = args.split_first()
        && help::is_command(cmd)
        && rest.iter().any(|a| is_help_flag(a))
    {
        if has_json(rest) {
            if let Some(json) = help::command_json(cmd) {
                screen::emit_machine(screen::Stream::Stdout, &json);
                return Some(HelpRequest);
            }
        } else if let Some(page) = help::command(cmd, &std::io::stdout()) {
            show_help_page(&page);
            return Some(HelpRequest);
        }
    }
    None
}

/// The help key `ipe help <first> <rest…>` names: `dev build` for a grouped
/// verb, else `first`. `None` for a group followed by a non-member.
fn help_key<'a>(first: &'a str, rest: &[&str]) -> Option<&'a str> {
    match rest.first() {
        Some(sub) if help::is_group(first) => help::group_member(first, sub).map(GroupedVerb::name),
        _ => Some(first),
    }
}

/// Answer `ipe help <words…>`: the named verb's, command's or group's page, the
/// top-level screen for no words, and that screen under an "unknown command"
/// line for words that name nothing.
fn answer_help_words(words: &[&str], json: bool) {
    let key = words
        .split_first()
        .and_then(|(first, rest)| help_key(first, rest));
    if json {
        let payload = key
            .and_then(help::command_json)
            .unwrap_or_else(help::help_json);
        screen::emit_machine(screen::Stream::Stdout, &payload);
        return;
    }
    let page = key.and_then(|k| {
        help::command(k, &std::io::stdout()).or_else(|| help::group(k, &std::io::stdout()))
    });
    match page {
        Some(page) => show_help_page(&page),
        None if words.is_empty() => show_top_level_help(None),
        None => show_top_level_help(Some(&words.join(" "))),
    }
}

/// Print a rendered help page (already guttered and styled for stdout) in the
/// screen frame on stdout.
fn show_help_page(page: &str) {
    let mut out = screen::Screen::new(screen::Stream::Stdout);
    out.guttered(page);
    out.emit();
}

/// Print the top-level overview in the screen frame on stdout, closed by the
/// bug footer. `unknown` is a name asked about that names nothing; it is
/// reported above the overview with its nearest command.
fn show_top_level_help(unknown: Option<&str>) {
    let mut out = screen::Screen::new(screen::Stream::Stdout);
    if let Some(name) = unknown {
        let attempted = TerminalSafe::sanitize(name);
        out.guttered(&text::cli_unknown_command_line(&attempted).to_string());
        if let Some(sugg) = nearest_command(attempted.as_str()) {
            out.guttered(&text::cli_unknown_command_suggestion(&sugg).to_string());
        }
        out.guttered("");
    }
    out.guttered(&help::top_level(&std::io::stdout()))
        .with_bug_footer();
    out.emit();
}

/// Parse `argv` (excluding the program name) and run the requested command.
///
/// The command runs on a [`crate::threads::ThreadRole::Compile`] thread, so
/// every front-end pass it reaches has the declared compile stack.
///
/// # Errors
/// Returns [`CliError`] on misuse, a compile failure, or a filesystem error, and
/// [`CliError::ThreadRefused`] when the OS refuses the command's thread.
pub fn run_cli(args: &[String]) -> Result<(), CliError> {
    crate::threads::run_compile(|| dispatch_argv(args))?
}

/// [`run_cli`] on the calling thread.
fn dispatch_argv(args: &[String]) -> Result<(), CliError> {
    if intercept_help(args).is_some() {
        return Ok(());
    }
    // `--version`/`-V` is an alias of the `version` command, symmetric with the
    // `--help`/`-h` interception above: the near-universal version probe that
    // editors, version managers, and CI use must not fall through to
    // unknown-command. Any trailing flags (e.g. `--json`) pass to the command.
    if let Some((first, rest)) = args.split_first()
        && (first == "--version" || first == "-V")
    {
        return with_help_on_misuse("version", run_version(rest));
    }
    let Some((cmd, rest)) = args.split_first() else {
        // A bare `ipe` (no command) carries an empty token and just shows help.
        return Err(CliError::UnknownCommand {
            attempted: TerminalSafe::sanitize(""),
        });
    };
    // `ipe explain` has been folded into `ipe doc`. Print a pointer and
    // forward to `run_explain` so existing scripts keep working with a
    // deprecation notice rather than a hard failure.
    if cmd == "explain" {
        return with_help_on_misuse("doc", run_explain(rest));
    }
    // `ipe pack` has been folded into the delivery grammar: app bundling is one
    // `ipe <verb> <shape> <host>` vocabulary, not a parallel flag language. Point
    // the old command at its delivery-grammar equivalent rather than failing with
    // a bare unknown-command.
    if cmd == "pack" {
        return Err(CliError::Usage(text::msg::pack_retired()));
    }
    // A legacy verb name has no handler: its one representation is this
    // refusal naming the grouped forms.
    if let Some(&(_, forms)) = GROUP_REQUIRED
        .iter()
        .find(|(name, _)| *name == cmd.as_str())
    {
        return Err(group_required(cmd, forms, rest));
    }
    // `ipe check <verb> …` resolves its member to a typed `CheckVerb`; a token
    // that names none is an unknown verb of the group.
    if cmd == CheckVerb::GROUP {
        let Some((sub, tail)) = rest.split_first() else {
            return answer_bare_group(GroupId::Check);
        };
        return match CheckVerb::member(sub) {
            Some(verb) => dispatch_check(verb, tail),
            None => Err(CliError::UnknownGroupSub {
                group: CheckVerb::GROUP,
                attempted: TerminalSafe::sanitize(sub),
            }),
        };
    }
    // An umbrella group (`ipe dev <verb> …`) resolves its member to a typed
    // `Verb`, and `dispatch` runs it with the umbrella's posture. A bare group
    // answers per [`bare_group`]; a `release` followed by a non-member token
    // (`release web`) refuses with the `release build` form carrying that tail;
    // a `dev` followed by a non-member token is an unknown verb of the group.
    if let Some(umbrella) = Umbrella::from_name(cmd) {
        let Some((sub, tail)) = rest.split_first() else {
            return answer_bare_group(GroupId::Build(umbrella));
        };
        return match (Verb::member(umbrella, sub), umbrella) {
            (Some(verb), _) => dispatch(verb, tail),
            (None, Umbrella::Release) => Err(group_required(cmd, &[Verb::RELEASE_BUILD], rest)),
            (None, Umbrella::Dev) => Err(CliError::UnknownGroupSub {
                group: umbrella.name(),
                attempted: TerminalSafe::sanitize(sub),
            }),
        };
    }
    // One registry drives both dispatch and help: a command runs exactly when it
    // is described, so the two cannot drift. The handler carries the canonical
    // static name its misuse `--help` page keys on. `--version`/`-V` is aliased
    // to the `version` command above the dispatch table.
    match help::handler(cmd.as_str()) {
        Some((name, run)) => with_help_on_misuse(name, run(rest)),
        // An unknown command is misuse: show the top-level help and fail. Unlike
        // an explicit `--help`, this is not a request, so it exits non-zero. The
        // typed token is kept so a near-miss can be suggested.
        None => Err(CliError::UnknownCommand {
            attempted: TerminalSafe::sanitize(cmd),
        }),
    }
}

/// Report the failure of the `ipe` invocation `args` on stderr.
///
/// An invocation that asked for one machine format gets that format's error
/// record, whichever stage refused it; every other gets the human error frame.
pub fn report_failure(args: &[String], err: &CliError) {
    match requested_machine_format(args) {
        // The sentinel return says the record is written; the caller already
        // exits non-zero.
        Some(format) => {
            let _ = emit_machine_error(format, command_of(args), err);
        }
        None => screen::report_error(err),
    }
}

/// The one machine format `args` asked of `ipe` itself.
///
/// Arguments after `--` belong to the program being run. Asking for both
/// formats is misuse, answered with the human page that says so.
fn requested_machine_format(args: &[String]) -> Option<cli_args::OutputFormat> {
    let own = args.split(|a| a == "--").next().unwrap_or_default();
    let asks = |flag: &str| own.iter().any(|a| a == flag);
    match (asks("--json"), asks("--plain")) {
        (true, false) => Some(cli_args::OutputFormat::Json),
        (false, true) => Some(cli_args::OutputFormat::Plain),
        (true, true) | (false, false) => None,
    }
}

/// The command a machine record names for the invocation `args`.
fn command_of(args: &[String]) -> &'static str {
    let Some((cmd, rest)) = args.split_first() else {
        return "ipe";
    };
    match cmd.as_str() {
        "--version" | "-V" => return "version",
        "explain" => return "doc",
        _ => {}
    }
    if let Some(umbrella) = Umbrella::from_name(cmd) {
        return rest
            .first()
            .and_then(|sub| Verb::member(umbrella, sub))
            .map_or_else(|| umbrella.name(), Verb::name);
    }
    if cmd == CheckVerb::GROUP {
        return rest
            .first()
            .and_then(|sub| CheckVerb::member(sub))
            .map_or(CheckVerb::GROUP, CheckVerb::name);
    }
    GROUP_REQUIRED
        .iter()
        .map(|&(name, _)| name)
        .find(|name| *name == cmd.as_str())
        .or_else(|| help::handler(cmd).map(|(name, _)| name))
        .unwrap_or("ipe")
}

/// The legacy verb names and the grouped forms each refusal names.
///
/// A name here has no handler and no help page: typing it yields
/// [`CliError::GroupRequired`] and nothing else.
pub const GROUP_REQUIRED: &[(&str, &[Verb])] = &[
    ("build", &[Verb::DEV_BUILD, Verb::RELEASE_BUILD]),
    ("run", &[Verb::DEV_RUN, Verb::RELEASE_RUN]),
    ("watch", &[Verb::DEV_WATCH]),
    ("exec", &[Verb::RELEASE_RUN]),
    ("eject", &[Verb::RELEASE_EJECT]),
];

/// How a bare group (`ipe dev`, no member verb) is answered.
enum BareGroup {
    /// The group's own help page, exit 0.
    Page,
    /// A [`CliError::GroupRequired`] refusal naming these grouped forms.
    Refuse(&'static [Verb]),
    /// A misuse of `ipe check`: the reason above the group's page, non-zero,
    /// so a script that meant to check something cannot pass by checking
    /// nothing.
    NeedsCheckVerb,
}

/// The answer to a bare `ipe <group>`.
const fn bare_group(group: GroupId) -> BareGroup {
    match group {
        GroupId::Build(Umbrella::Dev) => BareGroup::Page,
        GroupId::Build(Umbrella::Release) => {
            BareGroup::Refuse(&[Verb::RELEASE_BUILD, Verb::RELEASE_RUN, Verb::RELEASE_EJECT])
        }
        GroupId::Check => BareGroup::NeedsCheckVerb,
    }
}

/// Answer a group typed with no member verb, per [`bare_group`].
fn answer_bare_group(group: GroupId) -> Result<(), CliError> {
    match bare_group(group) {
        BareGroup::Page => show_group_page(group.name()),
        BareGroup::Refuse(forms) => Err(group_required(group.name(), forms, &[])),
        BareGroup::NeedsCheckVerb => Err(CliError::CommandUsage {
            command: CommandName::Command(group.name()),
            reason: TerminalSafe::sanitize(&text::msg::check_needs_subcommand()),
        }),
    }
}

/// Run the `check` verb `verb` on its argument tail.
///
/// The match is exhaustive over [`CheckVerb`], so a verb added to the type has
/// no representation until it is given a handler here. A usage error renders
/// the verb's own help page.
///
/// # Errors
///
/// Whatever the verb's handler returns, with usage errors mapped to
/// [`CliError::CommandUsage`].
fn dispatch_check(verb: CheckVerb, args: &[String]) -> Result<(), CliError> {
    let result = match verb {
        CheckVerb::Types => run_check_types(args),
        CheckVerb::Format => crate::fmt::run_fmt(args),
        CheckVerb::Lint => crate::lint::run_lint(args),
        CheckVerb::Docs => crate::doc::run_check_docs(args),
        CheckVerb::Health => crate::health::run_health(args),
        CheckVerb::Capabilities => run_check_capabilities(args),
        CheckVerb::All => run_check_all(args),
    };
    with_help_on_misuse(verb, result)
}

/// Print the help page of the group `name`, the page `ipe <name> --help` shows.
///
/// A name with no page refuses with an empty-forms [`CliError::GroupRequired`],
/// so a group that lost its page fails closed rather than printing nothing and
/// exiting 0.
fn show_group_page(name: &str) -> Result<(), CliError> {
    help::group(name, &std::io::stdout()).map_or_else(
        || Err(group_required(name, &[], &[])),
        |page| {
            show_help_page(&page);
            Ok(())
        },
    )
}

/// The [`CliError::GroupRequired`] refusal for `attempted` followed by `tail`.
///
/// Both echo user argv, so both are sanitized for the terminal.
fn group_required(attempted: &str, forms: &'static [Verb], tail: &[String]) -> CliError {
    CliError::GroupRequired {
        attempted: TerminalSafe::sanitize(attempted),
        forms,
        tail: TerminalSafe::sanitize(&tail.join(" ")),
    }
}

/// Run the grouped verb `verb` on its argument tail.
///
/// The match is exhaustive over [`Verb`], so a verb added to the type has no
/// representation until it is given a handler here. A usage error renders the
/// verb's own help page.
///
/// # Errors
///
/// Whatever the verb's handler returns, with usage errors mapped to
/// [`CliError::CommandUsage`].
fn dispatch(verb: Verb, args: &[String]) -> Result<(), CliError> {
    let result = match verb {
        Verb::Dev(DevVerb::Build) => run_build(args),
        Verb::Dev(DevVerb::Run) => run_run(args),
        Verb::Dev(DevVerb::Watch) => run_watch(args),
        Verb::Release(ReleaseVerb::Build) => run_release(args),
        Verb::Release(ReleaseVerb::Run) => run_release_run(args),
        Verb::Release(ReleaseVerb::Eject) => run_eject(args),
    };
    with_help_on_misuse(verb, result)
}

/// Map a known command's raw usage error into a [`CliError::CommandUsage`] so the
/// caller prints that command's full, indented `--help` page — the uniform
/// "misuse shows help" output. Any non-usage error (a compile failure, a
/// filesystem error) passes through untouched, since it is not a help-worthy
/// misuse. `command` is always a known command or grouped verb.
pub fn with_help_on_misuse(
    command: impl Into<CommandName>,
    result: Result<(), CliError>,
) -> Result<(), CliError> {
    match result {
        Err(CliError::Usage(reason)) => Err(CliError::CommandUsage {
            command: command.into(),
            reason: TerminalSafe::sanitize(&reason),
        }),
        other => other,
    }
}

/// A project build held from one read: its root, its modules and the shape its `main` pins.
///
/// Every `build`, `run`, `watch`, `release` and `eject` arm reads its project
/// once into this value ([`HeldBuild::read`]). The shape the delivery grammar is
/// checked against, the sources the consent gates scan, the FFI catalog the
/// gates consult and the modules the emit compiles are one read of one tree,
/// so a file swapped on disk after the read is seen by none of them.
pub struct HeldBuild {
    root: ProjectRoot,
    snapshot: SourceSnapshot,
    shape: delivery::Shape,
    manifest_path: PathBuf,
    program: super::ProgramEntry,
}

impl HeldBuild {
    /// Read the project `root` once, writing nothing.
    ///
    /// # Errors
    /// The refusals of [`SourceSnapshot::read`]; [`CliError::EntryMissing`]
    /// when the program the build selects is not among the root's entries or
    /// not a `src/` module of the read.
    pub fn read(root: ProjectRoot) -> Result<Self, CliError> {
        let snapshot = SourceSnapshot::read(&root, Limits::DEFAULT)?;
        let shape = built_shape(&root, &snapshot)?;
        let program = super::ProgramEntry::of(root.manifest())?;
        let manifest_path = root.path().join(package_manifest::PACKAGE_IPE);
        Ok(Self {
            root,
            snapshot,
            shape,
            manifest_path,
            program,
        })
    }

    /// The deliveries the held `package.ipe` declares, resolved against the
    /// shape `main` pins.
    ///
    /// # Errors
    /// Every [`crate::delivery_set::DeliverySet::resolve`] refusal.
    pub fn declared(&self) -> Result<crate::delivery_set::DeclaredDeliveries, CliError> {
        self.root.manifest().delivery.declared(self.shape)
    }

    /// Apply the project's machine fixes and read the rewritten project once more.
    ///
    /// Fixing consumes a held read, so the files are rewritten only for a
    /// project a caller has already read and judged; the returned read holds
    /// the rewritten bytes and is the one to judge again and build. The fix
    /// reports are status, so they go to stderr: a build's stdout carries only
    /// its record.
    ///
    /// # Errors
    /// The refusals of [`apply_fixes_cmd`] and [`HeldBuild::read`].
    pub fn fixed(self) -> Result<Self, CliError> {
        // What the fix leaves unfixed, the build that follows reports.
        apply_fixes_cmd(
            &self.root,
            None,
            true,
            crate::screen::Stream::Stderr,
            &mut crate::progress::Door::Stderr,
        )?;
        Self::read(self.root)
    }

    /// The resolved project root.
    #[must_use]
    pub const fn root(&self) -> &ProjectRoot {
        &self.root
    }

    /// The one read of the project's modules.
    #[must_use]
    pub const fn snapshot(&self) -> &SourceSnapshot {
        &self.snapshot
    }

    /// The shape the built program's `main` pins in the held text.
    #[must_use]
    pub const fn shape(&self) -> delivery::Shape {
        self.shape
    }

    /// The `package.ipe` path: the blame location and crate-identity seed.
    #[must_use]
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Whether the catalog the held read took links any foreign crate.
    #[must_use]
    pub fn ffi_presence(&self) -> ffi::FfiPresence {
        if self.snapshot.catalog().crates().is_empty() {
            ffi::FfiPresence::Absent
        } else {
            ffi::FfiPresence::Present
        }
    }

    /// The source set the held modules compile and infer as.
    #[must_use]
    pub fn sources(&self) -> super::PackageSourceSet {
        super::PackageSourceSet::from_build_snapshot(&self.snapshot, self.program.clone())
    }

    /// Emit the held program into `target` for `host`, returning the claimed crate directory.
    ///
    /// # Errors
    /// As [`build_root_into`].
    pub fn emit(
        &self,
        target: &EmitTarget,
        runtime: &RuntimeSource,
        options: &BuildOptions,
        host: HostIntent,
    ) -> Result<EmittedCrate, CliError> {
        build_root_into(self, OutTarget::Proven(target), runtime, options, host)
    }
}

/// The shape of the program the build of `root` selects, read from `snapshot`'s text.
///
/// A library has no `main` to pin a shape and is a [`delivery::Shape::Script`];
/// a program root classifies the program the build selects
/// ([`project::ProjectManifest::resolved_entry`]) on its held text
/// ([`EntryMain::of`]), the text the emit compiles.
///
/// # Errors
/// [`CliError::EntryMissing`] when the selected program is not among the
/// root's entries or not a `src/` module of `snapshot`.
fn built_shape(root: &ProjectRoot, snapshot: &SourceSnapshot) -> Result<delivery::Shape, CliError> {
    let EntrySet::Programs(programs) = root.entries() else {
        return Ok(delivery::Shape::from_main(
            ipe_canon::shape_source::MainShape::Script,
        ));
    };
    let built = root.manifest().resolved_entry()?;
    let missing = || CliError::EntryMissing {
        entry: ipe_diagnostics::ModuleFile::of(&built).as_str().to_owned(),
    };
    if !programs
        .iter()
        .any(|entry| entry.module() == built.as_slice())
    {
        return Err(missing());
    }
    let held = snapshot
        .module(&built)
        .filter(|held| held.origin() == SourceOrigin::Own(SourceDir::Src))
        .ok_or_else(missing)?;
    Ok(EntryMain::of(held.text()).delivery_shape())
}

/// Resolve the project a `build` / `run` / `watch` / `release` / `eject` of `arg` builds.
///
/// `arg` is the project directory, or the current directory when absent; a
/// file is refused ([`RootArg::dir_only`]).
///
/// # Errors
/// [`CliError::DirectoryExpected`] for a file argument; every refusal of
/// [`ProjectRoot::resolve`].
pub fn build_root(arg: Option<&str>, verb: Verb) -> Result<ProjectRoot, CliError> {
    ProjectRoot::resolve(RootArg::dir_only(
        &working_dir()?,
        arg.map(Path::new),
        verb,
    )?)
}

/// What the progress line says is being built: the path asked for, else the
/// project's own name.
pub fn build_label<'a>(
    entry: Option<&'a str>,
    name: &'a crate::package_name::PackageName,
) -> &'a str {
    entry.unwrap_or_else(|| name.as_str())
}

/// Print the version header and the `step` line for `label` to stderr.
///
/// A build, run or release calls it before its first slow step (dependency
/// fetch, source read, capability inference), so the terminal answers at once.
fn announce_step(step: &str, label: &str) {
    style::print_command_header();
    crate::screen::chatter(
        crate::screen::Stream::Stderr,
        crate::screen::Tone::Text,
        &format!(
            "{} {step} {label}",
            style::outcome_glyph(style::Outcome::Step)
        ),
    );
}

/// `ipe dev watch [<dir>]` — rebuild and re-run on every source change
/// (`crate::watch`). Never returns
/// `Err` for a build failure (INV-3: a red build is logged, not fatal);
/// only misuse / setup failures propagate.
pub fn run_watch(rest: &[String]) -> Result<(), CliError> {
    let args = cli_args::parse_watch(rest)?;
    let root = build_root(args.entry.as_deref(), Verb::DEV_WATCH)?;
    super::fetch_locked(&root, super::FetchingCommand::DevWatch)?;
    let held = HeldBuild::read(root)?;

    // Validate the delivery grammar against the shape `main` pins: the `[shape]`
    // cross-check and the `[runtime] [host]` tail. `ipe dev watch` is a dev
    // build-run-reload loop that serves the served runtime; it takes no `--static`.
    // A grammar refusal (e.g. `web client ios`, which cannot be watched — see the
    // spec's mobile-watch note) is caught here before the loop starts.
    // The watch loop serves; a `client` delivery, stated or declared, has no
    // server to restart and is refused before the loop starts.
    let delivery = resolve_delivery(
        &held.declared()?,
        &args.delivery,
        args.entry.as_deref(),
        false,
        Verb::DEV_WATCH.name(),
        admit_watch,
    )?;

    // A Tui app with no interactive terminal is refused right here — before
    // any compile or cargo work — same as `ipe dev run`.
    gate_terminal(Verb::DEV_WATCH.name(), delivery.shape())?;
    // Watch is a native dev build whose runtime emit follows
    // `IPE_RUNTIME_VENDORED`, as every other dev build's does; a `--runtime`
    // root is proved here, once, before the loop starts.
    let runtime_emit = RuntimeEmit::from_env()?;
    let runtime = RuntimeSource::resolve(
        runtime_embed::RuntimeOrigin::Developer,
        args.runtime.as_deref().map(Path::new),
        RuntimeRemedy::WithRuntimeFlag,
    )?;

    // Fail closed before the watch loop starts: `ipe dev watch` rebuilds with cargo
    // on every change, so a missing toolchain is reported once, up front, with
    // its root cause — not as a per-rebuild opaque spawn error.
    let cargo_bin = toolchain::require_cargo(toolchain::ToolIntent::Watch)?;

    let output = resolve_output_root(args.out.as_deref(), held.root().manifest())?;
    let rust_area = output.area(&[OutputArea::Rust]);
    let out_dir = rust_area.path()?;

    let mut opts = watch::WatchOptions::new(held.root().path().to_path_buf(), out_dir, runtime);
    opts.runtime_emit = runtime_emit;
    opts.out_target = Some(EmitTarget::Area(rust_area));
    opts.port = args.port;
    opts.cargo_path = cargo_bin.path().to_path_buf();
    opts.quiet = args.quiet;
    opts.bluegreen = bluegreen_enabled();
    opts.reset_state = args.reset_state;
    opts.debugger = args.debugger;
    // Version header: human mode only (not quiet, not piped).
    if !args.quiet && crate::progress::Door::Stderr.is_terminal() {
        style::print_command_header();
    }
    watch::run(&opts)
}

/// Resolve the output root for a build of the project `manifest` governs.
///
/// `--out <dir>` or `<project>/out`, proven claimable by ipe and disjoint from
/// the project's sources.
///
/// # Errors
/// [`CliError::OutputRefused`] when the location overlaps the project or holds
/// files ipe did not create.
pub fn resolve_output_root(
    out: Option<&str>,
    manifest: &project::ProjectManifest,
) -> Result<OutputRoot, CliError> {
    OutputRoot::resolve(out, &ProjectPaths::from_manifest(manifest))
}

/// What an entry source's `main` pins.
///
/// The one reading of an entry that the delivery shape ([`HeldBuild::shape`])
/// and the audit's control-model disclosure both project, so the two can never
/// judge the same source differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryMain {
    /// The source does not parse.
    Unparsed,
    /// The source parses and defines no `main`.
    Absent,
    /// The shape the compiler pins for the source's `main`.
    Pins(delivery::Shape),
}

impl EntryMain {
    /// Read `source`'s `main` through the compiler's own classifier.
    #[must_use]
    pub fn of(source: &str) -> Self {
        let mut interner = Interner::new();
        let Ok(module) = ipe_parse::parse_module(source, &mut interner) else {
            return Self::Unparsed;
        };
        let defines_main = interner
            .lookup("main")
            .is_some_and(|main| module.values.iter().any(|v| v.value.name.value == main));
        if !defines_main {
            return Self::Absent;
        }
        Self::Pins(delivery::Shape::from_main(
            ipe_canon::shape_source::classify_main_shape(&module, &interner),
        ))
    }

    /// The shape the delivery grammar is checked against.
    ///
    /// A source that does not parse, or defines no `main`, pins no shape and
    /// reads as [`delivery::Shape::Script`]: the cross-check then does not fire
    /// and the build pipeline reports the real refusal with a blamed span.
    #[must_use]
    pub const fn delivery_shape(self) -> delivery::Shape {
        match self {
            Self::Pins(shape) => shape,
            Self::Unparsed | Self::Absent => {
                delivery::Shape::from_main(ipe_canon::shape_source::MainShape::Script)
            }
        }
    }
}

/// Resolve the delivery for a `build` / `run` / `watch` invocation: cross-check
/// the optional `[shape]` positional against `pinned`, the shape `main` pins,
/// resolve the `[runtime] [host]` tail, and gate `--static`.
///
/// This is the one place the CLI turns the delivery grammar into a validated
/// [`delivery::Delivery`], from which [`delivery::Delivery::host_intent`]
/// drives the emit host and the packager routing. With no delivery words the
/// delivery is the one `package.ipe` declares; stated words resolve against
/// the shape `main` pins and may name a delivery outside `ships`. `admit` is
/// the command's own admission check; its refusal is argv misuse for a stated
/// delivery and a project refusal for a declared one.
///
/// # Errors
/// [`CliError::Usage`] carrying the delivery lesson on a shape mismatch, an
/// invalid runtime/host combination, a `--static` request the delivery cannot
/// honour, or a stated delivery `admit` refuses; [`CliError::ProjectRefused`]
/// when the package declares several deliveries or `admit` refuses the
/// declared one.
pub fn resolve_delivery(
    declared: &crate::delivery_set::DeclaredDeliveries,
    args: &cli_args::DeliveryArgs,
    dir: Option<&str>,
    wants_static: bool,
    command: &str,
    admit: Admit,
) -> Result<delivery::Delivery, CliError> {
    let usage =
        |e: &delivery::DeliveryError| CliError::Usage(text::msg::command_refusal(&command, e));
    match args {
        cli_args::DeliveryArgs::Unstated => {
            let delivery = declared.sole_dev_delivery(
                command,
                dir,
                |delivery| admit(delivery).is_ok(),
                Verb::DEV_BUILD.name(),
            )?;
            if wants_static && !delivery.allows_static() {
                return Err(usage(&delivery::DeliveryError::StaticNotAllowed {
                    delivery,
                }));
            }
            admit(delivery)
                .map_err(|e| CliError::ProjectRefused(text::msg::command_refusal(&command, &e)))?;
            Ok(delivery)
        }
        cli_args::DeliveryArgs::Stated {
            stated_shape,
            tokens,
        } => {
            let delivery = delivery::Delivery::resolve_checked(
                declared.pinned(),
                *stated_shape,
                tokens,
                wants_static,
            )
            .map_err(|e| usage(&e))?;
            admit(delivery).map_err(|e| usage(&e))?;
            Ok(delivery)
        }
    }
}

/// A command's own admission check on the delivery it resolved.
pub type Admit = fn(delivery::Delivery) -> Result<(), delivery::DeliveryError>;

/// The admission check of a command that builds every delivery it resolves.
pub const ADMIT_ANY: Admit = |_| Ok(());

/// The admission check of `ipe dev watch`: the loop restarts a served program.
///
/// # Errors
/// [`delivery::DeliveryError::WatchServesOnly`] for any `client` delivery.
pub const fn admit_watch(delivery: delivery::Delivery) -> Result<(), delivery::DeliveryError> {
    match delivery.runtime() {
        Some(delivery::Runtime::Client) => {
            Err(delivery::DeliveryError::WatchServesOnly { delivery })
        }
        Some(delivery::Runtime::Served) | None => Ok(()),
    }
}

/// The admission check of `ipe dev run`: a `client` app bundle has no dev run.
///
/// # Errors
/// [`delivery::DeliveryError::ClientHostHasNoDevRun`] for a `client`
/// `desktop`/`ios`/`android` delivery.
pub const fn admit_dev_run(delivery: delivery::Delivery) -> Result<(), delivery::DeliveryError> {
    use delivery::{Host, Runtime};
    match (delivery.runtime(), delivery.host()) {
        (Some(Runtime::Client), Host::Desktop | Host::Ios | Host::Android) => {
            Err(delivery::DeliveryError::ClientHostHasNoDevRun { delivery })
        }
        (Some(Runtime::Client), Host::Default) | (Some(Runtime::Served) | None, _) => Ok(()),
    }
}

/// Resolve the static request with full precedence — CLI flags > env
/// (`IPE_STATIC` / `IPE_TARGET` / `IPE_ALLOC`) > `package.ipe` `[rust]` > AUTO —
/// into a typed plan (or a typed refusal — no artifact), run the toolchain
/// preflight, and surface the mimalloc opt-in notice. Shared by `build` and
/// `run`; resolved ONCE before any compilation starts.
///
/// A wasm `IPE_TARGET` is a compile-target axis (derived by [`derive_target`])
/// and never a static-link triple: [`build_plan::env_layer`] keeps it out of
/// the musl-triple gate in [`build_plan::resolve`].
pub fn resolve_static_plan(
    cli_layer: build_plan::StaticRequestLayer,
    manifest: &project::ProjectManifest,
    output_format: cli_args::OutputFormat,
) -> Result<Option<ipe_backend_rust::static_build::StaticPlan>, CliError> {
    let toml_layer = manifest.static_request.clone();
    let env = build_plan::env_layer()?;
    let merged = cli_layer.or(env).or(toml_layer);
    let static_plan = build_plan::resolve(&merged)?;
    if let Some(plan) = &static_plan {
        build_plan::preflight(plan)?;
        if plan.allocator() == ipe_backend_rust::static_build::StaticAllocator::Mimalloc
            && output_format == cli_args::OutputFormat::Human
        {
            // The design's explicit opt-in notice: the C cost is acknowledged,
            // never silent. Human mode only — machine streams must stay
            // furniture-free (see #2590).
            crate::screen::chatter(
                crate::screen::Stream::Stderr,
                crate::screen::Tone::Text,
                "note: mimalloc adds a C toolchain and unsafe FFI, vendors C source, and \
                     freezes it into the artifact for CVE-rebuild purposes; chosen explicitly.",
            );
        }
    }
    Ok(static_plan)
}

/// The compilation target a `build`/`run`/`release` invocation resolves to —
/// the single typed successor to the old wasm-vs-native bit.
///
/// Three cells, one per emitted [`ipe_ir::Target`]: the native host binary, the
/// sandboxed browser client (`wasm32-unknown-unknown`), and the co-located
/// portable WASI module (`wasm32-wasip1`). Every downstream fork — the emit
/// target, the `(engine, triple)` matrix gate, and the post-emit build path —
/// reads this one value, so the three cases can never drift out of agreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompileTarget {
    /// The native host binary (server / CLI / TUI / desktop / script).
    Native,
    /// The sandboxed browser WASM client (`web client`).
    WasmClient,
    /// The co-located portable WASI module (`--target wasi`) — a
    /// `Direct`/`Script` program's native effect floor over `wasm32-wasip1`.
    WasmWasi,
}

impl CompileTarget {
    /// The backend [`ipe_ir::Target`] this compile target emits for.
    const fn ir_target(self) -> ipe_ir::Target {
        match self {
            Self::Native => ipe_ir::Target::Native,
            Self::WasmClient => ipe_ir::Target::WasmClient,
            Self::WasmWasi => ipe_ir::Target::WasmWasi,
        }
    }

    /// The `(engine, triple)` pair the delivery validity matrix
    /// ([`delivery::Delivery::admit_triple`]) gates on. This is the single point
    /// that maps the resolved target to the typed matrix axes, so the matrix —
    /// not a separate biconditional — is the live gate at every callsite. The
    /// WASI cell admits ONLY the sealed `Direct`/`Script` floor; every non-viable
    /// shape (TEA/Server/Web) is refused there fail-closed.
    const fn engine_triple(self) -> (delivery::Engine, Option<delivery::TargetTriple>) {
        match self {
            Self::Native => (delivery::Engine::Native, None),
            Self::WasmClient => (
                delivery::Engine::WasmClient,
                Some(delivery::TargetTriple::BrowserWasm),
            ),
            Self::WasmWasi => (
                delivery::Engine::WasmWasi,
                Some(delivery::TargetTriple::Wasm32Wasip1),
            ),
        }
    }

    /// Whether this target emits a WebAssembly module (either flavour) — the
    /// builds that shell out to a wasm cross-compile rather than the native
    /// toolchain resolution + exec path.
    const fn is_wasm(self) -> bool {
        matches!(self, Self::WasmClient | Self::WasmWasi)
    }
}

impl CompileTarget {
    /// The compile target a derived triple emits for (`None` is the host).
    #[must_use]
    pub const fn of_triple(triple: Option<delivery::TargetTriple>) -> Self {
        match triple {
            Some(delivery::TargetTriple::BrowserWasm) => Self::WasmClient,
            Some(delivery::TargetTriple::Wasm32Wasip1) => Self::WasmWasi,
            Some(delivery::TargetTriple::Native(_)) | None => Self::Native,
        }
    }
}

/// The verb a compile target is derived for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetVerb {
    /// `ipe dev build` / `ipe dev run`: a wasm target may be named, and must
    /// agree with the delivery.
    Dev,
    /// `ipe release build` / `ipe release run`: the browser bundle comes from
    /// the delivery alone, and no wasm target is accepted.
    Release,
}

/// Why a delivery and its target sources derive no compile target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRefusal {
    /// A delivery-grammar refusal naming the disagreeing axes.
    Delivery(delivery::DeliveryError),
    /// A release was asked for a WASI module, which has no release form.
    NoWasi,
}

impl TargetRefusal {
    /// The usage error `verb` prints for this refusal.
    #[must_use]
    pub fn into_cli(self, verb: Verb) -> CliError {
        match self {
            Self::Delivery(err) => CliError::Usage(text::msg::command_refusal(&verb, &err)),
            Self::NoWasi => CliError::Usage(text::msg::release_no_wasi()),
        }
    }
}

/// The triple a delivery and its target sources derive, `None` for the host.
///
/// The one table both verbs judge targets by. A `web client` delivery derives
/// the browser triple and admits only that triple as a request; any other
/// delivery has no wasm client form, so a browser request or a manifest
/// `wasm` block (which configures the client bundle) is refused. A release
/// refuses a wasm target from either source before the table: its browser
/// bundle comes from the delivery, and it builds no WASI module. Every source
/// is judged; none is ignored.
///
/// # Errors
///
/// [`TargetRefusal`] naming the source or the axes that disagree.
pub fn derive_target(
    verb: TargetVerb,
    delivery: delivery::Delivery,
    flag: Option<delivery::TargetTriple>,
    env: Option<delivery::TargetTriple>,
    wasm_block: bool,
) -> Result<Option<delivery::TargetTriple>, TargetRefusal> {
    use delivery::{DeliveryError, TargetSource, TargetTriple};
    if verb == TargetVerb::Release {
        for (source, target) in [(TargetSource::Flag, flag), (TargetSource::Env, env)] {
            match target {
                Some(TargetTriple::BrowserWasm) => {
                    return Err(TargetRefusal::Delivery(DeliveryError::ReleaseWasmTarget {
                        source,
                    }));
                }
                Some(TargetTriple::Wasm32Wasip1) => return Err(TargetRefusal::NoWasi),
                Some(TargetTriple::Native(_)) | None => {}
            }
        }
    }
    let requested = flag.or(env);
    if delivery.runtime() == Some(delivery::Runtime::Client) {
        return match requested {
            None | Some(TargetTriple::BrowserWasm) => Ok(Some(TargetTriple::BrowserWasm)),
            Some(TargetTriple::Wasm32Wasip1) => Err(TargetRefusal::Delivery(
                DeliveryError::ClientRefusesWasiTriple,
            )),
            Some(native @ TargetTriple::Native(_)) => Err(TargetRefusal::Delivery(
                DeliveryError::ClientRequiresBrowserTriple {
                    triple: Some(native),
                },
            )),
        };
    }
    if wasm_block || requested == Some(TargetTriple::BrowserWasm) {
        return Err(TargetRefusal::Delivery(
            DeliveryError::WasmTargetRequiresClient,
        ));
    }
    Ok(requested)
}

/// The compile target `ipe dev build` / `ipe dev run` derive for `delivery`.
///
/// # Errors
///
/// [`TargetRefusal`] from [`derive_target`].
pub fn dev_compile_target(
    delivery: delivery::Delivery,
    flag: Option<delivery::TargetTriple>,
    env: Option<delivery::TargetTriple>,
    wasm_block: bool,
) -> Result<CompileTarget, TargetRefusal> {
    derive_target(TargetVerb::Dev, delivery, flag, env, wasm_block).map(CompileTarget::of_triple)
}

/// The source of the target an app-bundle delivery was handed, if any.
const fn bundle_target_source(
    flag: Option<delivery::TargetTriple>,
    env: Option<delivery::TargetTriple>,
) -> Option<delivery::TargetSource> {
    match (flag, env) {
        (Some(_), _) => Some(delivery::TargetSource::Flag),
        (None, Some(_)) => Some(delivery::TargetSource::Env),
        (None, None) => None,
    }
}

/// Refuse a target handed to an app-bundle delivery, which picks its own.
///
/// # Errors
///
/// [`CliError::Usage`] carrying [`delivery::DeliveryError::BundleHostHasNoTarget`].
fn refuse_bundle_target(
    verb: Verb,
    delivery: delivery::Delivery,
    flag: Option<delivery::TargetTriple>,
    env: Option<delivery::TargetTriple>,
) -> Result<(), CliError> {
    bundle_target_source(flag, env).map_or(Ok(()), |source| {
        Err(CliError::Usage(text::msg::command_refusal(
            &verb,
            &delivery::DeliveryError::BundleHostHasNoTarget { delivery, source },
        )))
    })
}

/// Refuse a `client` app-bundle delivery under `ipe dev run`.
///
/// `ipe dev build` lays out a `desktop`/`ios`/`android` client bundle; a dev
/// run has no route that runs one, and running the bare browser client in
/// its place would substitute a delivery the user did not name.
///
/// # Errors
/// [`CliError::Usage`] carrying [`delivery::DeliveryError::ClientHostHasNoDevRun`].
fn refuse_client_host_run(delivery: delivery::Delivery) -> Result<(), CliError> {
    admit_dev_run(delivery)
        .map_err(|e| CliError::Usage(text::msg::command_refusal(&Verb::DEV_RUN, &e)))
}

/// Where an admitted `ipe dev build` goes: an app bundle or a compile.
enum DevRoute {
    /// A `desktop`/`ios`/`android` app bundle.
    Bundle(BundleHost),
    /// An emitted crate built for the compile target.
    Compile(CompileTarget),
}

/// What an `ipe dev build` of one held read is admitted to produce.
struct DevAdmission {
    delivery: delivery::Delivery,
    route: DevRoute,
}

/// Judge the delivery refusals of an `ipe dev build` of `held`.
///
/// The delivery grammar is resolved against the shape `main` pins (the
/// optional `[shape]` cross-check, the `[runtime] [host]` tail, the `--static`
/// gate). A `desktop`/`ios`/`android` host is an application bundle routed
/// through the delivery-grammar bundler and is admitted as that bundle host;
/// it picks its own target, so a `--target` or `IPE_TARGET` is refused.
/// Every other delivery derives its compile target through [`derive_target`]
/// (a `web client` delivery compiles to the browser engine), and the
/// `(engine, triple)` validity matrix then judges the pair as a second,
/// independent gate, so the wasm-keyed native-deny backstops stay reachable
/// for every sandboxed client.
///
/// # Errors
/// [`CliError::Usage`] carrying the refusal of [`resolve_delivery`],
/// [`release_route`], [`derive_target`] or the triple matrix;
/// [`CliError::StaticRefusal`] for an unparseable `IPE_TARGET`.
fn admit_dev_build(
    held: &HeldBuild,
    positionals: &cli_args::DeliveryArgs,
    dir: Option<&str>,
    wants_static: bool,
    flag: Option<delivery::TargetTriple>,
) -> Result<DevAdmission, CliError> {
    let delivery = resolve_delivery(
        &held.declared()?,
        positionals,
        dir,
        wants_static,
        Verb::DEV_BUILD.name(),
        ADMIT_ANY,
    )?;
    let env = build_plan::env_target()?;
    match release_route(delivery)
        .map_err(|e| CliError::Usage(text::msg::command_refusal(&Verb::DEV_BUILD, &e)))?
    {
        ReleaseRoute::Bundle(host) => {
            refuse_bundle_target(Verb::DEV_BUILD, delivery, flag, env)?;
            return Ok(DevAdmission {
                delivery,
                route: DevRoute::Bundle(host),
            });
        }
        ReleaseRoute::Native | ReleaseRoute::Browser => {}
    }
    let compile_target = dev_compile_target(
        delivery,
        flag,
        env,
        held.root().manifest().wasm.implies_wasm_target(),
    )
    .map_err(|refusal| refusal.into_cli(Verb::DEV_BUILD))?;
    let (engine, triple) = compile_target.engine_triple();
    delivery
        .admit_triple(engine, triple)
        .map_err(|e| CliError::Usage(text::msg::command_refusal(&Verb::DEV_BUILD, &e)))?;
    Ok(DevAdmission {
        delivery,
        route: DevRoute::Compile(compile_target),
    })
}

/// `ipe dev build [<dir>]` — compile a program to a native or WebAssembly artifact.
// A linear pipeline (parse → discover manifest → acknowledge unsafe → resolve
// target → emit → cargo build); the steps share enough locals that splitting
// reads worse than the whole.
/// The outcome of a successful `ipe dev build`, carrying what its machine
/// record reports.
pub enum BuildSuccess {
    /// A program was compiled, or packaged into a host bundle.
    Compiled {
        /// The entry source file that was compiled.
        entry: String,
        /// The output directory holding the emitted Rust project, or the root
        /// of the packaged bundle.
        out_dir: PathBuf,
        /// The OS a packaged bundle is for, `None` for any other build.
        bundle_os: Option<&'static str>,
    },
    /// `--emit-ir`: the pretty-printed lowered IR, the whole result.
    Ir(String),
}

impl BuildSuccess {
    /// The outcome of a build that packaged `entry` into a host bundle.
    #[must_use]
    pub fn bundled(entry: String, packaged: Packaged) -> Self {
        Self::Compiled {
            entry,
            out_dir: packaged.root,
            bundle_os: Some(packaged.os),
        }
    }

    /// The machine success record of this build, `None` when `format` reports
    /// none.
    ///
    /// `--json` is one envelope naming the entry and the output (or the IR).
    /// `--plain` is one flush-left line, `<bundle>\t<os>`, for a packaged
    /// bundle only.
    #[must_use]
    pub fn machine_record(&self, format: cli_args::OutputFormat) -> Option<String> {
        match format {
            cli_args::OutputFormat::Human => None,
            cli_args::OutputFormat::Plain => match self {
                Self::Compiled {
                    out_dir,
                    bundle_os: Some(os),
                    ..
                } => Some(format!("{}\t{os}\n", plain_field(out_dir))),
                Self::Compiled {
                    bundle_os: None, ..
                }
                | Self::Ir(_) => None,
            },
            cli_args::OutputFormat::Json => Some(build_record(self)),
        }
    }
}

/// `path` as one field of a `--plain` record: a control character becomes a
/// space, so the record stays one line of the fields it names.
fn plain_field(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[allow(clippy::too_many_lines)]
pub fn run_build(rest: &[String]) -> Result<(), CliError> {
    // Resolve the output format in a first, infallible pass — before the
    // fallible parse in the body — so a parse error still renders through the
    // machine surface the caller asked for rather than the human banner.
    let format = cli_args::peek_output_format(rest);
    let result = run_build_body(rest);
    match result {
        Err(e) => Err(if format == cli_args::OutputFormat::Human {
            e
        } else {
            emit_machine_error(format, Verb::DEV_BUILD.name(), &e)
        }),
        Ok(success) => {
            if let Some(record) = success.machine_record(format) {
                screen::emit_machine(screen::Stream::Stdout, &record);
            } else if let BuildSuccess::Ir(tree) = &success {
                screen::emit_machine(screen::Stream::Stdout, tree);
            }
            // Human progress line already printed inside run_build_body.
            Ok(())
        }
    }
}

/// The `--json` record of a successful `ipe dev build`.
fn build_record(success: &BuildSuccess) -> String {
    use cli_args::json;
    let (schema, payload) = match success {
        BuildSuccess::Compiled { entry, out_dir, .. } => (
            "ipe.cli.build/1",
            json::object(&[
                ("entry", json::string(entry)),
                ("out", json::string(&out_dir.to_string_lossy())),
            ]),
        ),
        BuildSuccess::Ir(tree) => (
            "ipe.cli.emit-ir/1",
            json::object(&[("ir", json::string(tree))]),
        ),
    };
    MachineOutput::ok(schema, Verb::DEV_BUILD.name(), payload).render_json()
}

/// Inner implementation of `run_build`, format-agnostic on the success path.
/// Returns a [`BuildSuccess`] describing the outcome; the caller renders it.
#[allow(clippy::too_many_lines)]
pub fn run_build_body(rest: &[String]) -> Result<BuildSuccess, CliError> {
    let args = cli_args::parse_build(rest)?;

    let wants_static = matches!(
        &args.mode,
        cli_args::BuildMode::Emit { static_layer, .. }
            if static_layer.static_build == Some(true)
    );

    // Parse guaranteed `--emit-ir` composes with no emit-affecting flag, so the
    // IR-dump path carries no options to drop.
    let (out, target_flag, cli_layer) = match args.mode {
        cli_args::BuildMode::EmitIr => {
            // The project is the current directory (or the directory named); a
            // file argument names one of its modules, never the default entry.
            let (root, file) =
                analysis_root(&working_dir()?, args.entry.as_deref().map(Path::new))?;
            super::fetch_locked(&root, super::FetchingCommand::DevBuild)?;
            return emit_ir_text(&root, file.as_ref()).map(BuildSuccess::Ir);
        }
        cli_args::BuildMode::Emit {
            out,
            target,
            static_layer,
        } => (out, target, static_layer),
    };
    let entry = args.entry.clone().unwrap_or_else(|| ".".to_owned());
    let root = build_root(args.entry.as_deref(), Verb::DEV_BUILD)?;

    // Static-flag contradictions (--cfree + C-requiring allocator,
    // --target without --static, talc-without-arena) are pure over the CLI +
    // env + manifest layers and touch no source. Resolving here — before any
    // module is read — ensures a refused build produces no artifact and
    // touches nothing.
    let static_plan = resolve_static_plan(cli_layer, root.manifest(), args.format)?;

    // Human-friendly progress: the fetch, inference and compile+emit below are
    // otherwise silent, so the banner and a start line come first and a done
    // line closes the build. Shown only on an interactive terminal so piped /
    // CI output stays clean; status goes to stderr (stdout carries data).
    // Suppressed in quiet mode (only warnings/errors) and in JSON mode (machine
    // output only — one JSON object to stdout at the end).
    let show_progress = !args.quiet
        && args.format != cli_args::OutputFormat::Json
        && crate::progress::Door::Stderr.is_terminal();
    if show_progress {
        announce_step(
            "building",
            build_label(args.entry.as_deref(), &root.manifest().name),
        );
    }

    // `--fix` carries durable authorization: machine-applicable fixes are
    // applied non-interactively. They are written only for a build the
    // delivery refusals admit on the unfixed read, so a refused project is left
    // untouched; the rewritten project is then read and judged once more, and
    // that read is the one built.
    super::fetch_locked(&root, super::FetchingCommand::DevBuild)?;
    let unfixed = HeldBuild::read(root)?;
    let admitted = admit_dev_build(
        &unfixed,
        &args.delivery,
        args.entry.as_deref(),
        wants_static,
        target_flag,
    )?;
    let (held, admitted) = if args.fix {
        let held = unfixed.fixed()?;
        let admitted = admit_dev_build(
            &held,
            &args.delivery,
            args.entry.as_deref(),
            wants_static,
            target_flag,
        )?;
        (held, admitted)
    } else {
        (unfixed, admitted)
    };
    let DevAdmission { delivery, route } = admitted;
    let manifest = held.root().manifest();

    let compile_target = match route {
        DevRoute::Bundle(host) => {
            // The bundle writes under the root `--out` names, as every dev build does.
            let output = resolve_output_root(out.as_deref(), manifest)?;
            let packaged = bundle_delivery(
                host,
                BundleFinish::Dev {
                    held: &held,
                    output,
                },
            )?;
            packaged.announce(args.format);
            return Ok(BuildSuccess::bundled(entry, packaged));
        }
        DevRoute::Compile(compile_target) => compile_target,
    };

    // The dependency model (native OR wasm) needs no vendored tree — the runtime
    // is a path dependency. Only a dep-model-OFF build vendors the source subtree.
    let runtime_emit = RuntimeEmit::from_env()?;
    let options = BuildOptions {
        static_plan,
        target: compile_target.ir_target(),
        // A `dev build` is a development artifact — Debug.* is permitted.
        intent: Verb::DEV_BUILD.intent(),
        runtime_emit,
        // `ipe dev build` never tree-shakes the vendored tree — a dep-model build
        // carries no vendored source, and a vendored (`IPE_RUNTIME_VENDORED`)
        // build keeps the full tree so rustc, not the driver, drops the unreached
        // files. Only `ipe release eject` sets this.
        tree_shake_vendored: false,
        debugger: args.debugger,
        // `ipe dev build` never emits appearance hot-swap scaffolding — that is a
        // `ipe dev watch`-only dev affordance. A release artifact stays clean.
        hot_appearance: false,
        // A developer build links the runtime its environment names.
        runtime_origin: runtime_embed::RuntimeOrigin::Developer,
    };
    let runtime = RuntimeSource::resolve(
        options.runtime_origin,
        args.runtime.as_deref().map(Path::new),
        RuntimeRemedy::WithRuntimeFlag,
    )?;

    // Fail closed before emitting: `ipe dev build` compiles the emitted project so a
    // reported success means the crate actually built. A missing toolchain is a
    // clear root-cause error now, not an opaque OS spawn error after the
    // (wasted) emit. The wasm branch delegates to `bundle_wasm`, which resolves
    // cargo itself, so only the native branch resolves here — the resolved path
    // is reused for its build.
    let native_cargo = if compile_target.is_wasm() {
        None
    } else {
        Some(toolchain::require_cargo(toolchain::ToolIntent::Build)?)
    };

    // Resolved only now, after every refusal above; nothing is created until the
    // emit writes its crate.
    let output = resolve_output_root(out.as_deref(), manifest)?;
    let rust_area = output.area(&[OutputArea::Rust]);
    let out_dir = rust_area.path()?;

    // A webview-native `web desktop` delivery links the system webview and
    // selects the webview executor; every other delivery is served.
    let crate_dir = held.emit(
        &EmitTarget::Area(rust_area),
        &runtime,
        &options,
        delivery.host_intent(),
    )?;

    let artifact = match compile_target {
        CompileTarget::WasmClient => Some(bundle_wasm(
            crate_dir.dir(),
            &crate::bundle_www::BundleHome::Dev(output),
            BuildPosture::Dev,
        )?),
        CompileTarget::WasmWasi => {
            bundle_wasi(crate_dir.dir(), BuildPosture::Dev)?;
            None
        }
        CompileTarget::Native => Some(compile_and_finalize_native_build(
            &output,
            &crate_dir,
            NativeBuild {
                cargo: native_cargo,
                static_plan,
                runtime_emit,
                quiet: args.quiet,
            },
            Some(manifest),
        )?),
    };

    if show_progress {
        // A native build reports the runnable binary's project-local path (the
        // `out/bin` copy) and a `web client` build its published `out/www/`; a
        // WASI module reports the emitted output directory.
        let destination = artifact.as_ref().map_or_else(
            || out_dir.display().to_string(),
            |p| p.display().to_string(),
        );
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::Success,
            &format!(
                "{} built → {}",
                style::outcome_glyph(style::Outcome::Success),
                destination
            ),
        );
    }
    Ok(BuildSuccess::Compiled {
        entry,
        out_dir,
        bundle_os: None,
    })
}

/// How [`compile_and_finalize_native_build`] runs `cargo build`.
pub struct NativeBuild {
    /// The resolved `cargo`; `None` re-resolves it.
    pub cargo: Option<toolchain::CargoBin>,
    /// The static-link target, when the build is static.
    pub static_plan: Option<ipe_backend_rust::static_build::StaticPlan>,
    /// The runtime source the emitted crate carries.
    pub runtime_emit: RuntimeEmit,
    /// Pass `-q` to cargo instead of its terminal UI.
    pub quiet: bool,
}

/// The posture a native crate is finished in.
///
/// A development build embeds only the constant development marker and writes
/// no profile, so every release reader refuses it. A release build lowers its
/// consented capabilities to the floor it embeds, so a release floor exists
/// only behind a [`ConsentedCapabilities`] witness.
pub enum NativeFinish<'a> {
    /// `ipe dev`: the development marker, no profile, a debug build.
    Dev,
    /// `ipe release`: the consented capabilities' profile and release floor are
    /// written before an optimised build.
    Release {
        /// The capabilities the release consent gates admitted.
        consented: &'a ConsentedCapabilities,
        /// The database driver the profile's socket allowances follow.
        driver: ipe_backend_rust::DbDriver,
    },
}

impl NativeFinish<'_> {
    /// The build posture: it picks the cargo profile the crate is built with.
    pub const fn build_posture(&self) -> BuildPosture {
        match self {
            Self::Dev => BuildPosture::Dev,
            Self::Release { .. } => BuildPosture::Release,
        }
    }

    /// The posture's name in an internal-bug diagnostic.
    const fn posture(&self) -> &'static str {
        match self {
            Self::Dev => "development",
            Self::Release { .. } => "release",
        }
    }
}

/// The cargo build of an emitted native crate in its [`NativeFinish`]
/// posture: the one path every dev and release native build takes.
pub struct FlooredBuild<'a> {
    /// The resolved `cargo`.
    pub(crate) cargo: &'a toolchain::CargoBin,
    /// The emitted crate, both floored and built; the floor line it was
    /// written with must be the one [`Self::finish`] builds.
    pub(crate) crate_dir: &'a EmittedCrate,
    /// The posture: it decides the floor and, through
    /// [`NativeFinish::build_posture`], the cargo profile, so a
    /// release floor is never built as a debug binary and a dev build carries
    /// only the development marker.
    pub(crate) finish: NativeFinish<'a>,
    /// The compile target.
    pub(crate) target: CargoTarget,
    /// The build directory cargo writes to and the artifact is read back from.
    pub(crate) target_dir: &'a crate::target_dir::LinkableTargetDir,
    /// Where cargo's output goes.
    pub(crate) output: CargoOutput,
    /// What is built, named in the failure diagnostic.
    pub(crate) what: &'static str,
    /// The runtime crate the build links against, when resolved.
    pub(crate) runtime: Option<RuntimeContext>,
}

impl FlooredBuild<'_> {
    /// The directory this build's artifacts land in, a function of its
    /// posture, target and build directory alone.
    #[must_use]
    pub(crate) fn artifact_dir(&self) -> PathBuf {
        self.finish
            .build_posture()
            .artifact_dir(self.target_dir.path(), self.target)
    }

    /// Run cargo in the build's posture. A release build first writes the
    /// `ipe.profile` mirror and the embedded floor, so the binary cargo
    /// produces carries exactly this build's floor — never none and never a
    /// stale one left by an earlier build. A dev build first embeds the
    /// constant development marker, with no capability inference.
    ///
    /// # Errors
    /// [`CliError::Pipeline`] (an internal bug) when the crate was emitted
    /// with a floor line other than the one the finish builds, before anything
    /// is written or cargo runs; the errors of [`run_sandbox::build_profile`],
    /// [`run_sandbox::write_build_artifacts`],
    /// [`run_sandbox::write_dev_floor_marker`] and [`CargoBuild::run`].
    pub(crate) fn run(self) -> Result<String, CliError> {
        self.run_for(None)
    }

    /// [`Self::run`] for the `ipe test` runner, built under `key`.
    ///
    /// The build hands `key`'s marker to the runner, which embeds it; cargo
    /// records the variable as the crate's environment dependency, so a run
    /// under a fresh key always recompiles the runner.
    ///
    /// # Errors
    /// The errors of [`Self::run`].
    pub(crate) fn run_test_runner(self, key: &TestRunKey) -> Result<String, CliError> {
        self.run_for(Some(key))
    }

    /// [`Self::run`], building the runner under `key` when one is given.
    fn run_for(self, key: Option<&TestRunKey>) -> Result<String, CliError> {
        let crate_dir = self.crate_dir.dir();
        let posture = self.finish.build_posture();
        match (self.crate_dir.floor(), self.finish) {
            (run_sandbox::EmitFloor::DevelopmentMarker, NativeFinish::Dev) => {
                run_sandbox::write_dev_floor_marker(crate_dir)?;
            }
            (
                run_sandbox::EmitFloor::ReleaseFloorAtBuild,
                NativeFinish::Release { consented, driver },
            ) => {
                let floor = run_sandbox::build_profile(consented.resolved(), driver)?;
                run_sandbox::write_build_artifacts(crate_dir, &floor)?;
            }
            (floor @ run_sandbox::EmitFloor::NoNativeBinary, finish)
            | (
                floor @ run_sandbox::EmitFloor::DevelopmentMarker,
                finish @ NativeFinish::Release { .. },
            )
            | (floor @ run_sandbox::EmitFloor::ReleaseFloorAtBuild, finish @ NativeFinish::Dev) => {
                return Err(super::build_pipeline::floor_mismatch_bug(
                    "ipe_cli::FlooredBuild::run",
                    format!(
                        "a {} native build was handed a crate emitted with {floor:?}",
                        finish.posture()
                    ),
                ));
            }
        }
        let krate = key.map_or(CargoCrate::Emitted(crate_dir), |key| {
            CargoCrate::TestRunner {
                dir: crate_dir,
                key,
            }
        });
        CargoBuild {
            cargo: self.cargo,
            krate,
            posture,
            target: self.target,
            target_dir: self.target_dir,
            output: self.output,
            what: self.what,
            runtime: self.runtime,
        }
        .run()
    }
}

/// Build the pure-native release binary of `crate_dir` for `triple`: an
/// optimised static build carrying the floor `consented` lowers to.
///
/// Returns the directory the binary landed in.
///
/// # Errors
/// The errors of [`FlooredBuild::run`].
fn build_pure_native_release(
    cargo: &toolchain::CargoBin,
    crate_dir: &EmittedCrate,
    consented: &ConsentedCapabilities,
    driver: ipe_backend_rust::DbDriver,
    triple: ipe_backend_rust::static_build::StaticTriple,
    target_dir: &crate::target_dir::LinkableTargetDir,
    verbosity: Verbosity,
) -> Result<PathBuf, CliError> {
    let build = FlooredBuild {
        cargo,
        crate_dir,
        finish: NativeFinish::Release { consented, driver },
        target: CargoTarget::Static(triple),
        target_dir,
        output: CargoOutput::Human(verbosity),
        what: "the release binary",
        runtime: None,
    };
    let artifacts = build.artifact_dir();
    build.run()?;
    Ok(artifacts)
}

/// Compile the just-emitted native dev crate. Split out of [`run_build`] so
/// each stays a readable unit.
///
/// The compile is the SEAL: a reported build success MUST mean the crate
/// actually built, so a non-zero cargo exit surfaces as a typed
/// [`CliError::EmittedBuildFailed`] rather than a silent exit-0 that would mask a
/// miscompile. It also produces the development binary that
/// `ipe release run` later runs. CWD = the emitted crate dir so the generated
/// `.cargo/config.toml` is discovered; a static plan additionally selects the
/// target triple explicitly.
///
/// A dev artifact carries only the development marker and no profile, so a
/// release run refuses it as a development build.
///
/// Returns the path the built binary was copied to under the project
/// (`<project>/out/bin/<name>`), so the artifact is findable regardless of a
/// shared `CARGO_TARGET_DIR`.
///
/// # Errors
/// - [`CliError::EmittedBuildFailed`] when the emitted crate fails to compile.
/// - [`CliError::Io`] when the artifact cannot be copied into the project.
/// - The toolchain errors of the steps it composes.
pub fn compile_and_finalize_native_build(
    output: &OutputRoot,
    crate_dir: &EmittedCrate,
    build: NativeBuild,
    manifest: Option<&project::ProjectManifest>,
) -> Result<PathBuf, CliError> {
    let NativeBuild {
        cargo: native_cargo,
        static_plan,
        runtime_emit,
        quiet,
    } = build;
    // `native_cargo` is `Some` on every native path (the caller's wasm branch
    // returns before here); the fallback re-resolves rather than unwrapping so
    // the toolchain error stays typed even if that invariant ever changes.
    let cargo_bin = match native_cargo {
        Some(bin) => bin,
        None => toolchain::require_cargo(toolchain::ToolIntent::Build)?,
    };
    let out_dir = crate_dir.path();
    let runtime_context = if matches!(runtime_emit, RuntimeEmit::Linked) {
        Some(runtime_context_for_message())
    } else {
        None
    };
    let finish = NativeFinish::Dev;
    let target_dir = crate::target_dir::LinkableTargetDir::for_crate(
        cargo_bin.path(),
        finish.build_posture(),
        out_dir,
        None,
    )?;
    let build = FlooredBuild {
        cargo: &cargo_bin,
        crate_dir,
        finish,
        target: static_plan
            .as_ref()
            .map_or(CargoTarget::Host, |plan| CargoTarget::Static(plan.triple)),
        target_dir: &target_dir,
        output: CargoOutput::Human(Verbosity::of_quiet(quiet)),
        what: crate::cargo_step::EMITTED_PROGRAM,
        runtime: runtime_context,
    };
    let artifacts = build.artifact_dir();
    if !quiet {
        announce_first_build(&artifacts, &target_dir, crate_dir);
    }
    build.run()?;

    // Copy the just-built binary into a stable per-project location. With the
    // Ipê-recommended shared `CARGO_TARGET_DIR`, the artifact lands in the
    // shared cache (`<shared-target>/<profile>/<name>`), not under the project,
    // where a user cannot readily find it. The copy runs immediately after this
    // invocation's `cargo build` returns, reading the artifact from the build
    // directory the build was handed; a binary missing at that path fails
    // closed (no stale copy). Copy (never hardlink): the shared target is often
    // a different mount.
    let artifact = copy_native_artifact(
        &artifacts,
        out_dir,
        &output.claim_area(&[OutputArea::Bin])?,
        manifest,
    )?;
    Ok(artifact)
}

/// Say a build is a slow first one, when no dependency is compiled in
/// `artifacts` yet.
fn announce_first_build(
    artifacts: &Path,
    target_dir: &crate::target_dir::LinkableTargetDir,
    crate_dir: &EmittedCrate,
) {
    let reuse = target_dir.is_dev_cache() && crate_dir.links_shared_runtime();
    if let Some(notice) = crate::cargo_step::first_build_notice(artifacts, reuse) {
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::Text,
            notice,
        );
    }
}

/// Copy the freshly built native debug binary out of the (possibly shared)
/// cargo target directory into `<project>/out/bin/<name>`, a stable path under
/// the project the user can find and run regardless of `CARGO_TARGET_DIR`.
///
/// The source path is under `artifacts`, the directory the build's own
/// posture, target and build directory name (never a guess at where cargo put
/// it), exactly as the `release` path resolves its own artifact. Returns the
/// destination path so
/// the caller can report it. Copy (not hardlink): the shared target is often on
/// a different mount.
fn copy_native_artifact(
    artifacts: &Path,
    out_dir: &Path,
    bin_dir: &OwnedDir,
    manifest: Option<&project::ProjectManifest>,
) -> Result<PathBuf, CliError> {
    // LOCATE the built binary by its emitted crate identity (the hashed
    // `<friendly>-<hash>` cargo actually produces); DELIVER it under the plain
    // friendly project name, so the user-facing artifact stays `out/bin/<name>`
    // regardless of the internal per-project identity hash.
    let bin_name = emitted_bin_filename(out_dir)?;
    let friendly = friendly_artifact_filename(manifest);
    let src = artifacts.join(&bin_name);
    let source = CopySource::open(&src)?
        .ok_or_else(|| CliError::Usage(text::msg::build_binary_missing(&src.display())))?;
    let dest = bin_dir.path_to(&friendly)?;
    dest.write_executable_from(source, io_bounded::RELEASE_APP_CAP)?;
    Ok(dest.path())
}

/// The file a build wrote at `path`, opened as a copy source.
///
/// # Errors
/// [`CliError::Io`] when absent; otherwise as [`CopySource::open`].
fn built_source(path: &Path) -> Result<CopySource, CliError> {
    CopySource::open(path)?.ok_or_else(|| {
        CliError::io(
            crate::PathRole::BuildOutput,
            path,
            std::io::ErrorKind::NotFound.into(),
        )
    })
}

/// `ipe release eject [<dir>] --out <dir>` — emit a self-contained Rust Cargo project a
/// user can build with no `ipe` toolchain installed.
///
/// The escape hatch from the dependency-crate model: where `ipe dev build` emits a
/// project that names the runtime as a path dependency (resolved by the
/// toolchain), eject VENDORS the runtime source into the output — and tree-shakes
/// it to only the modules the program reaches. The emitted `ipe_runtime/mod.rs`
/// already declares `pub mod X;` for exactly the reached top-level modules, so
/// [`build_emit_manifest`] copies only those source files. The result is a
/// small, auditable crate: pure, reviewable Rust with no external runtime path.
/// It ships the `Cargo.lock` of the pinned dependency set, so
/// `cargo build --release --locked` fetches only crates ipe tested. Eject needs
/// `cargo` to write that lock.
///
/// Eject is native-only and FFI-free by contract:
///   - A foreign-crate FFI binding would need external crates outside the
///     pinned set and the runtime source eject vendors — so an FFI-bearing
///     program is a hard [`CliError::EjectUnsupported`] refusal.
///   - a wasm target (the `web client` delivery, a `wasm` block, or a wasm
///     `IPE_TARGET`) is a distinct compilation axis with its own bundling
///     step; eject targets a plain-`cargo build` native crate.
///
/// # Errors
/// [`CliError::EjectUnsupported`] for an FFI-bearing program; a missing
/// `cargo`; [`CliError::LockDrift`] when the derived lock disagrees with the
/// pinned set; the same pipeline / filesystem / runtime-resolution errors as
/// [`build_project`].
pub fn run_eject(rest: &[String]) -> Result<(), CliError> {
    let args = cli_args::parse_eject(rest)?;
    let entry = args.entry.clone().unwrap_or_else(|| ".".to_owned());
    let held = HeldBuild::read(build_root(args.entry.as_deref(), Verb::RELEASE_EJECT)?)?;
    let manifest = held.root().manifest();

    // Fail closed on an FFI-bearing project BEFORE any emit: eject vendors only
    // the embedded runtime SOURCE, so a program binding a foreign Rust crate
    // cannot be made self-contained (its external crates would be a registry
    // fetch at the ejected project's `cargo build`). The catalog judged is the
    // one the held read took through the root's cache directory, the catalog
    // the emit binds; a non-empty catalog means at least one `Rust.` binding is
    // in scope.
    if held.ffi_presence() == ffi::FfiPresence::Present {
        return Err(CliError::EjectUnsupported {
            reason: TerminalSafe::sanitize(
                "this program binds a foreign Rust crate (FFI). Eject vendors only the \
                 embedded runtime source, so it cannot produce a self-contained project for \
                 a program that pulls external crates — build it with `ipe release build` instead",
            ),
        });
    }

    // Eject targets a plain native `cargo build`; a wasm target has its own
    // bundling step and a distinct closed vendoring template. Refuse a wasm
    // request from ANY source — a wasm `IPE_TARGET` OR a project's `wasm`
    // block — rather than silently emit a native tree for a wasm app.
    // (`parse_eject` has no `--target` flag.)
    if manifest.wasm.implies_wasm_target()
        || build_plan::env_target()?.is_some_and(delivery::TargetTriple::is_wasm)
    {
        return Err(CliError::EjectUnsupported {
            reason: TerminalSafe::sanitize(
                "eject produces a native Cargo project; a wasm target has a separate \
                 bundling step — use `ipe release build web client` (browser) or \
                 `ipe dev build --target wasi` (wasm32-wasip1)",
            ),
        });
    }

    let options = eject_options();
    let runtime = RuntimeSource::resolve(
        options.runtime_origin,
        args.runtime.as_deref().map(Path::new),
        RuntimeRemedy::WithRuntimeFlag,
    )?;

    // Resolved before anything is claimed, so a missing toolchain leaves no tree.
    let cargo = toolchain::require_cargo(toolchain::ToolIntent::Eject)?;

    // The ejected project is handed to the user, so it goes to a fresh
    // directory clear of the sources and of every tree ipe owns — never over
    // anything already there. It is claimed before the build, so the emit
    // adopts it and no ancestor is ever marked ipe-owned.
    let target = OutputRoot::fresh(&args.out, &ProjectPaths::from_manifest(manifest))?.claim()?;

    let show_progress = crate::progress::Door::Stderr.is_terminal();
    if show_progress {
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::Text,
            &format!(
                "{} ejecting {entry}",
                style::outcome_glyph(style::Outcome::Step)
            ),
        );
    }

    held.emit(
        // ipe never builds an ejected tree, so it carries no toolchain file.
        &EmitTarget::Claimed {
            dir: target.owned().clone(),
            project: None,
        },
        &runtime,
        &options,
        // An ejected tree is the served program.
        HostIntent::Served,
    )
    .map(drop)?;
    target
        .owned()
        .path_to(".gitignore")?
        .write(OWNER_GITIGNORE)?;
    // The lock is part of the product: a tree that cannot be locked to the
    // pinned set is never handed over.
    let verbosity = if show_progress {
        Verbosity::Progress
    } else {
        Verbosity::Quiet
    };
    crate::cargo_step::lock_handover(&cargo, target.owned(), verbosity)?;
    // From here on the tree is the user's: ipe drops its ownership marker so no
    // later ipe command treats the ejected project as disposable output.
    let out_dir = target.release_to_user()?;

    if show_progress {
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::Success,
            &format!(
                "{} ejected → {} (self-contained; `cd {} && cargo build --release --locked`)",
                style::outcome_glyph(style::Outcome::Success),
                out_dir.display(),
                out_dir.display()
            ),
        );
    }
    Ok(())
}

/// The `.gitignore` of an ejected project: cargo's build output stays out of its history.
const OWNER_GITIGNORE: &[u8] = b"/target\n";

/// The emit options `ipe release eject` builds with.
///
/// Eject hands over a shipped project, so it is a release build. It forces the
/// vendored, tree-shaken shape: a self-contained project names no runtime path
/// dependency ([`RuntimeEmit::Vendored`]) and carries only the reached runtime
/// source (`tree_shake_vendored = true`). Static/wasm options stay at their
/// defaults — eject is the plain native standalone shape. It vendors the
/// compiler's embedded runtime only ([`runtime_embed::RuntimeOrigin::Release`]).
/// The tree is named after the project and carries none of ipe's build cache.
pub(super) fn eject_options() -> BuildOptions {
    BuildOptions {
        intent: Verb::RELEASE_EJECT.intent(),
        runtime_emit: RuntimeEmit::Vendored,
        tree_shake_vendored: true,
        runtime_origin: runtime_embed::RuntimeOrigin::Release,
        ..BuildOptions::default()
    }
}

/// `ipe release build [<dir>] [<delivery>] [--out <dir>] [--target <triple>] [--embed]` —
/// build the production artifact for every app kind.
///
/// The artifact kind is determined by the app and its delivery:
///
/// - **Native-bearing** (app crosses into `Rust.` / FFI): the jailed bundle —
///   `ipe-wrapper` (jailed launcher), `ipe-app` (statically-linked app binary),
///   and `ipe.profile` (serialised capability profile). The `--embed` flag
///   (the default) fuses all three into a single self-jailing binary.
/// - **Pure native** (no native/FFI content): a plain optimised binary under
///   the release cargo profile. No jail wrapper is needed; the binary is
///   structurally bounded to its inferred capabilities.
/// - **Browser/wasm** (the `web client` delivery): the production browser
///   bundle (optimised `.wasm` + generated glue + assets) exactly as `ipe dev
///   build web client` produces, but with the production flag set so the
///   `Ipe.Debug` gate (IPE-L0140) fires. A wasm `--target` or `IPE_TARGET` is
///   refused: the delivery, not a triple, selects the browser bundle.
///
/// Every path states `BuildIntent::Release` so the `Ipe.Debug.*` gate fires
/// for all app kinds. `ipe dev build` and `ipe dev run` state `Development`
/// (`Debug.*` is permitted there).
///
/// ## Honest limit (native-bearing)
///
/// The inner `ipe-app` is a native ELF/Mach-O/PE binary — an operator can run
/// it directly without the wrapper, bypassing the jail. The wrapper makes the
/// sanctioned, jailed, profile-verified path the easy toolchain-free one; it
/// does not make unjailed execution impossible for a sufficiently privileged
/// local operator. This limit is documented, not a defect.
///
/// ## Security boundary
///
/// The jail enforcement is the SAME code path as `ipe release run` — both call into
/// `ipe_sandbox::run_jail::{scan_capfloor, satisfies_capfloor, exec_in_run_jail}`.
/// There is no second jail implementation; any future change to the jail
/// mechanism automatically applies to both paths.
///
/// # Errors
///
/// Build, toolchain, manifest-parse, filesystem, and capability-resolution
/// errors.
#[allow(clippy::too_many_lines)]
pub fn run_release(rest: &[String]) -> Result<(), CliError> {
    // Resolve the output format in a first, infallible pass so a refusal
    // renders through the machine surface the caller asked for.
    let format = cli_args::peek_output_format(rest);
    run_release_body(rest).map_err(|e| {
        if format == cli_args::OutputFormat::Human {
            e
        } else {
            emit_machine_error(format, Verb::RELEASE_BUILD.name(), &e)
        }
    })
}

/// The static triple a native release links for, judged from every target source.
///
/// Every target source is judged by [`derive_target`]; nothing is ignored.
/// `flag` is the parsed native `--target`, `env` the parsed `IPE_TARGET`, and
/// `wasm_block` whether the manifest sets `wasm = On {…}`. `None` is the
/// default static triple, or a browser bundle, which links no static triple.
///
/// # Errors
///
/// [`TargetRefusal`] from [`derive_target`] under [`TargetVerb::Release`], and
/// [`TargetRefusal::NoWasi`] for a WASI module, which no release produces.
pub fn release_static_triple(
    delivery: delivery::Delivery,
    flag: Option<ipe_backend_rust::static_build::StaticTriple>,
    env: Option<delivery::TargetTriple>,
    wasm_block: bool,
) -> Result<Option<ipe_backend_rust::static_build::StaticTriple>, TargetRefusal> {
    let flag = flag.map(delivery::TargetTriple::Native);
    match derive_target(TargetVerb::Release, delivery, flag, env, wasm_block)? {
        Some(delivery::TargetTriple::Native(triple)) => Ok(Some(triple)),
        Some(delivery::TargetTriple::BrowserWasm) | None => Ok(None),
        Some(delivery::TargetTriple::Wasm32Wasip1) => Err(TargetRefusal::NoWasi),
    }
}

/// The body of [`run_release`], format-agnostic.
pub fn run_release_body(rest: &[String]) -> Result<(), CliError> {
    let args = cli_args::parse_release_build(rest)?;

    // `--emit-permissions <platform>`: a read-only inspection — print the
    // OS-permission derivation and stop, before any compile.
    if let Some(platform) = args.emit_permissions.as_deref() {
        let root = build_root(args.entry.as_deref(), Verb::RELEASE_BUILD)?;
        super::fetch_locked(&root, super::FetchingCommand::ReleaseBuild)?;
        return emit_permissions(platform, &root, Verb::RELEASE_BUILD.name());
    }

    release_pipeline(&args, ReleasePurpose::Build)?;
    Ok(())
}

/// What a release pipeline run is for: the artifact alone, or the artifact
/// and then running it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleasePurpose {
    /// `ipe release build`.
    Build,
    /// `ipe release run`: a target with no run form refuses before any build.
    Run,
}

impl ReleasePurpose {
    /// The verb the pipeline reports and compiles under.
    #[must_use]
    pub const fn verb(self) -> Verb {
        match self {
            Self::Build => Verb::RELEASE_BUILD,
            Self::Run => Verb::RELEASE_RUN,
        }
    }

    /// The fetching command this purpose runs as.
    #[must_use]
    pub const fn fetching(self) -> super::FetchingCommand {
        match self {
            Self::Build => super::FetchingCommand::ReleaseBuild,
            Self::Run => super::FetchingCommand::ReleaseRun,
        }
    }
}

/// The artifact a release pipeline produced, located by the pipeline itself.
#[derive(Debug)]
pub enum ReleaseOutput {
    /// A browser bundle or a distributable host bundle: nothing to execute.
    Distributable,
    /// A pure-native static binary and the profile it runs jailed under.
    PureNative {
        /// The delivered binary.
        binary: PathBuf,
        /// The jail profile its consented capabilities lower to.
        profile: ipe_sandbox::run_jail::SandboxProfile,
    },
    /// The single self-jailing wrapper binary (embed mode).
    Embedded(PathBuf),
    /// The directory holding `ipe-wrapper`, `ipe-app` and `ipe.profile`.
    Bundle(PathBuf),
    /// Every delivery `package.ipe` declares, released by an `ipe release
    /// build` given no delivery words, in declared order.
    Declared(Vec<crate::delivery_set::Released<Self>>),
}

/// Produce the release artifact `args` selects, and return where it landed.
///
/// # Errors
///
/// Build, toolchain, manifest-parse, filesystem, capability-resolution and
/// wrapper-source errors; [`CliError::NoRunForm`] when `purpose` is
/// [`ReleasePurpose::Run`] and the resolved target has no run form.
#[allow(clippy::too_many_lines)]
pub fn release_pipeline(
    args: &cli_args::ReleaseArgs,
    purpose: ReleasePurpose,
) -> Result<ReleaseOutput, CliError> {
    let verb = purpose.verb();
    let entry = args.entry.clone().unwrap_or_else(|| ".".to_owned());
    let root = build_root(args.entry.as_deref(), verb)?;
    if args.format != cli_args::OutputFormat::Json && crate::progress::Door::Stderr.is_terminal() {
        announce_step(
            "checking capabilities of",
            build_label(args.entry.as_deref(), &root.manifest().name),
        );
    }
    super::fetch_locked(&root, purpose.fetching())?;
    let held = HeldBuild::read(root)?;
    let manifest = held.root().manifest();

    // The trust-boundary consent gates, applied BEFORE any emit, cargo build,
    // OR bundle — hoisted above the bundle
    // early-return so EVERY release target (served artifact AND a
    // desktop/ios/android distributable bundle) is gated. A distributable is the
    // most consequential output, so it must never ship a disclosed `.Unsafe`
    // escape hatch, `js-port:<axis>` web crossing, or `native-ffi` crossing that
    // the app's manifest did not grant. Release is non-interactive by design: it
    // carries no `--accept-risks` and never prompts, so an ungranted disclosure
    // fails closed here, and the durable manifest `[capabilities]` grant is the
    // only way through (a CI release must not block on a TTY prompt).
    let release = consent_to_capabilities(&held)?;

    // Every release member writes under its own `release/<slug>/` root, the
    // slug a function of the member's release identity, so two members never
    // share a place. A `desktop`/`ios`/`android` host is a production
    // distributable bundle routed through the delivery-grammar bundler; the
    // browser bundle and the static native binary are built here.
    let declared = held.declared()?;
    let env = build_plan::env_target()?;
    let env_native = match env {
        Some(delivery::TargetTriple::Native(triple)) => Some(triple),
        Some(delivery::TargetTriple::BrowserWasm | delivery::TargetTriple::Wasm32Wasip1) | None => {
            None
        }
    };
    // One member's release, from its planned delivery to its artifact. Every
    // route that succeeds names what it delivered, so none can end unreported.
    let build_one =
        |plan: crate::delivery_set::PlannedDelivery|
         -> Result<(ReleaseOutput, ReleasedArtifact), CliError> {
            let member_delivery = plan.delivery();
            if let (ReleasePurpose::Run, Some(target)) = (
                purpose,
                cli_args::NoRunTarget::from_host(member_delivery.host()),
            ) {
                return Err(CliError::NoRunForm { target });
            }
            // The flag the member is judged under: argv's `--target`, else the
            // triple the member was planned for.
            let flag = args.target.or_else(|| plan.release_triple());
            // The database driver a release profile's socket allowances follow: the
            // one the emit links, read from the same build shape.
            let driver = manifest.driver;
            let route = release_route(member_delivery)
                .map_err(|e| CliError::Usage(text::msg::command_refusal(&verb, &e)))?;
            let host = match route {
                ReleaseRoute::Bundle(host) => Some(host),
                ReleaseRoute::Native | ReleaseRoute::Browser => None,
            };
            if let Some(host) = host {
                refuse_bundle_target(
                    verb,
                    member_delivery,
                    flag.map(delivery::TargetTriple::Native),
                    env,
                )?;
                let member = resolve_output_root(args.out.as_deref(), manifest)?
                    .release_member(&plan.slug()?);
                let packaged = bundle_delivery(
                    host,
                    BundleFinish::Release {
                        judged: &release,
                        driver,
                        member,
                    },
                )?;
                packaged.announce(args.format);
                let artifact = ReleasedArtifact {
                    path: packaged.root,
                    target: packaged.os,
                };
                return Ok((ReleaseOutput::Distributable, artifact));
            }

            // Every target source is judged before the member is claimed.
            let judged = release_static_triple(
                member_delivery,
                flag,
                env,
                manifest.wasm.implies_wasm_target(),
            )
            .map_err(|refusal| refusal.into_cli(verb))?;
            let compile_target = match route {
                ReleaseRoute::Browser => CompileTarget::WasmClient,
                ReleaseRoute::Native | ReleaseRoute::Bundle(_) => CompileTarget::Native,
            };

            // Fail closed unless the delivery runtime and the compile target agree — the
            // `(engine, triple)` validity matrix is the single live gate — so a sandboxed
            // client is never released as a native binary with the wasm-keyed native-deny
            // backstops skipped.
            let (engine, engine_triple) = compile_target.engine_triple();
            member_delivery
                .admit_triple(engine, engine_triple)
                .map_err(|e| CliError::Usage(text::msg::command_refusal(&verb, &e)))?;

            if route == ReleaseRoute::Browser {
                if purpose == ReleasePurpose::Run {
                    // The parse refuses `web client` under `release run`; this arm
                    // keeps the refusal at the route as well, before any emit.
                    return Err(CliError::NoRunForm {
                        target: cli_args::NoRunTarget::Client,
                    });
                }
                // Browser/wasm production path.
                // The member is claimed when the crate is written, past every
                // emit gate, so a refused release leaves no member behind.
                let member = resolve_output_root(args.out.as_deref(), manifest)?
                    .release_member(&plan.slug()?);
                let rust = EmitTarget::Member(member.area(OutputArea::Rust));
                let runtime_emit = RuntimeEmit::from_env()?;
                // Emit the Rust wasm project as a release build so the Debug gate fires.
                let options = BuildOptions {
                    static_plan: None,
                    target: ipe_ir::Target::WasmClient,
                    intent: verb.intent(),
                    runtime_emit,
                    tree_shake_vendored: false,
                    // The debugger is never enabled on a release build.
                    debugger: false,
                    // A release build never carries appearance hot-swap scaffolding.
                    hot_appearance: false,
                    // A release build links the compiler's embedded runtime only.
                    runtime_origin: runtime_embed::RuntimeOrigin::Release,
                };
                let runtime = RuntimeSource::resolve(
                    options.runtime_origin,
                    args.runtime.as_deref().map(Path::new),
                    RuntimeRemedy::WithRuntimeFlag,
                )?;

                let show_progress = crate::progress::Door::Stderr.is_terminal();
                if show_progress {
                    crate::screen::chatter(
                        crate::screen::Stream::Stderr,
                        crate::screen::Tone::Text,
                        &format!(
                            "{} releasing {entry} (wasm)",
                            style::outcome_glyph(style::Outcome::Step)
                        ),
                    );
                }

                let crate_dir = release.emit(
                    OutTarget::Proven(&rust),
                    &runtime,
                    &options,
                    member_delivery.host_intent(),
                )?;
                let www = bundle_wasm(
                    crate_dir.dir(),
                    &crate::bundle_www::BundleHome::Release(member),
                    BuildPosture::Release,
                )?;
                let artifact = ReleasedArtifact {
                    path: www,
                    target: CargoTarget::WasmBrowser.triple().unwrap_or_default(),
                };
                return Ok((ReleaseOutput::Distributable, artifact));
            }

            // Native path: the triple the judgment derived, which is the triple the
            // member was planned (and named) for.
            let triple = judged.unwrap_or_default();
            if plan.release_triple().unwrap_or_default() != triple {
                return Err(CliError::Pipeline {
                    file: PathBuf::new(),
                    src: String::new(),
                    diag: Box::new(ipe_diagnostics::Diagnostic::CompilerBug {
                        where_: "release member triple",
                        detail: format!(
                            "`{member_delivery}` was planned for `{}` and judged for `{}`",
                            plan.release_triple().unwrap_or_default().as_str(),
                            triple.as_str()
                        ),
                    }),
                });
            }

            // The consented capabilities discriminate between native-bearing (needs jail
            // wrapper) and pure-native (plain optimised binary).
            let resolved = release.consented().resolved();

            // The pure-native and the jailed path emit the same statically linked app,
            // so one options value drives both emits and the runtime resolution.
            let options = BuildOptions {
                static_plan: Some(ipe_backend_rust::static_build::StaticPlan {
                    triple,
                    c_profile: ipe_backend_rust::static_build::CProfile::WithLibc {
                        allocator: ipe_backend_rust::static_build::StaticAllocator::Dlmalloc,
                    },
                }),
                target: ipe_ir::Target::Native,
                intent: verb.intent(),
                runtime_emit: RuntimeEmit::from_env()?,
                tree_shake_vendored: false,
                // A release build links the compiler's embedded runtime only.
                runtime_origin: runtime_embed::RuntimeOrigin::Release,
                ..BuildOptions::default()
            };
            let runtime = RuntimeSource::resolve(
                options.runtime_origin,
                args.runtime.as_deref().map(Path::new),
                RuntimeRemedy::WithRuntimeFlag,
            )?;

            let show_progress = crate::progress::Door::Stderr.is_terminal();

            if !run_sandbox::is_native_bearing(&resolved.union()) {
                // Pure-native path: emit and build a plain release binary.
                // The member is claimed when the crate is written, past every
                // emit gate, so a refused release leaves no member behind.
                let member = resolve_output_root(args.out.as_deref(), manifest)?
                    .release_member(&plan.slug()?);

                if show_progress {
                    crate::screen::chatter(
                        crate::screen::Stream::Stderr,
                        crate::screen::Tone::Text,
                        &format!(
                            "{} releasing {entry}",
                            style::outcome_glyph(style::Outcome::Step)
                        ),
                    );
                }

                let cargo_bin = toolchain::require_cargo(toolchain::ToolIntent::Build)?;

                // A desktop host returned through the bundler above, so this static
                // artifact is the served program.
                let crate_dir = release.emit(
                    OutTarget::Proven(&EmitTarget::Member(member.area(OutputArea::Rust))),
                    &runtime,
                    &options,
                    HostIntent::Served,
                )?;

                let app_target_dir = crate::target_dir::LinkableTargetDir::for_crate(
                    cargo_bin.path(),
                    BuildPosture::Release,
                    crate_dir.path(),
                    None,
                )?;
                let artifacts = build_pure_native_release(
                    &cargo_bin,
                    &crate_dir,
                    release.consented(),
                    driver,
                    triple,
                    &app_target_dir,
                    Verbosity::Progress,
                )?;

                // Cargo names the built binary after the emitted crate IDENTITY (the
                // path-uniquified `<friendly>-<hash>`), so the artifact is LOCATED by that
                // identity; it is delivered under the plain FRIENDLY name so the hash the
                // crate carries only to own a unique shared-target slot never leaks into a
                // distributed filename.
                let bin_name = emitted_bin_filename(crate_dir.path())?;
                let bin_path = artifacts.join(&bin_name);
                let source = CopySource::open(&bin_path)?.ok_or_else(|| {
                    CliError::Usage(text::msg::release_binary_missing(&bin_path.display()))
                })?;
                // Copy the binary from the cargo target dir into the member root so the
                // artifact lands at a predictable path regardless of CARGO_TARGET_DIR.
                let dest = member
                    .claim()?
                    .path_to(friendly_artifact_filename(Some(manifest)))?;
                dest.write_executable_from(source, io_bounded::RELEASE_APP_CAP)?;
                let dest = dest.path();
                let profile = run_sandbox::build_profile(resolved, driver)?;
                let artifact = ReleasedArtifact {
                    path: dest.clone(),
                    target: triple.as_str(),
                };
                let output = ReleaseOutput::PureNative {
                    binary: dest,
                    profile,
                };
                return Ok((output, artifact));
            }

            // Native-bearing path: jailed bundle. The wrapper builds only from the
            // verified compiler workspace this binary was compiled from, never from a
            // tree the current directory leads to; verified before anything is built.
            let wrapper_source = crate::wrapper_source::WrapperSource::resolve()
                .map_err(|r| CliError::WrapperSourceRefused(Box::new(r)))?;
            // The member is claimed when the app crate is written, past every
            // emit gate, so a refused release leaves no member behind.
            let member =
                resolve_output_root(args.out.as_deref(), manifest)?.release_member(&plan.slug()?);

            if show_progress {
                crate::screen::chatter(
                    crate::screen::Stream::Stderr,
                    crate::screen::Tone::Text,
                    &format!(
                        "{} releasing {entry}",
                        style::outcome_glyph(style::Outcome::Step)
                    ),
                );
            }

            let cargo_bin = toolchain::require_cargo(toolchain::ToolIntent::Build)?;

            // Step 1: emit + build the app binary (static, musl, production).
            // A desktop host returned through the bundler above, so this static
            // artifact is the served program.
            let app_dir = release.emit(
                OutTarget::Proven(&EmitTarget::Member(member.area(OutputArea::App))),
                &runtime,
                &options,
                HostIntent::Served,
            )?;

            // The build directory is resolved once, before cargo runs, and the app
            // binary is read back from that same value.
            let app_finish = NativeFinish::Release {
                consented: release.consented(),
                driver,
            };
            let app_target_dir = crate::target_dir::LinkableTargetDir::for_crate(
                cargo_bin.path(),
                app_finish.build_posture(),
                app_dir.path(),
                None,
            )?;
            let app_build = FlooredBuild {
                cargo: &cargo_bin,
                crate_dir: &app_dir,
                finish: app_finish,
                target: CargoTarget::Static(triple),
                target_dir: &app_target_dir,
                output: CargoOutput::Human(Verbosity::Progress),
                what: "the release app",
                runtime: None,
            };
            let app_artifacts = app_build.artifact_dir();
            app_build.run()?;

            let release_bin_name = emitted_bin_filename(app_dir.path())?;
            let app_binary = app_artifacts.join(&release_bin_name);
            if !app_binary.is_file() {
                return Err(CliError::ProjectRefused(
                    text::msg::release_app_binary_missing(&app_binary.display()),
                ));
            }
            let profile_src = app_dir.path().join(RELEASE_PROFILE);

            // Step 2: build the wrapper binary (static, musl).
            let wrapper_triple = triple;
            let wrapper_static_plan = ipe_backend_rust::static_build::StaticPlan {
                triple: wrapper_triple,
                c_profile: ipe_backend_rust::static_build::CProfile::WithLibc {
                    allocator: ipe_backend_rust::static_build::StaticAllocator::Dlmalloc,
                },
            };

            let embed = matches!(args.mode, cli_args::ReleaseMode::Embed).then_some(EmbeddedApp {
                binary: &app_binary,
                profile: &profile_src,
            });
            let wrapper_posture = BuildPosture::Release;
            let wrapper_target_dir = crate::target_dir::LinkableTargetDir::for_crate(
                cargo_bin.path(),
                wrapper_posture,
                wrapper_source.root(),
                None,
            )?;
            let wrapper_build = CargoBuild {
                cargo: &cargo_bin,
                krate: CargoCrate::ReleaseWrapper {
                    source: &wrapper_source,
                    embed,
                },
                posture: wrapper_posture,
                target: CargoTarget::Static(wrapper_static_plan.triple),
                target_dir: &wrapper_target_dir,
                output: CargoOutput::Human(Verbosity::Progress),
                what: "the release wrapper",
                runtime: None,
            };
            let wrapper_artifacts = wrapper_build.artifact_dir();
            wrapper_build.run()?;

            // Step 3: lay out the bundle.
            let bundle_dir = member.area(OutputArea::Bundle).claim()?;

            // The wrapper binary is read back from the directory its build wrote.
            let wrapper_src = wrapper_artifacts.join(RELEASE_WRAPPER);

            let artifact = match args.mode {
                cli_args::ReleaseMode::Embed => {
                    // Single-file embed: copy only the wrapper (app + profile baked in).
                    let dest = bundle_dir.path_to(RELEASE_WRAPPER)?;
                    dest.write_executable_from(
                        built_source(&wrapper_src)?,
                        io_bounded::RELEASE_APP_CAP,
                    )?;
                    dest.path()
                }
                cli_args::ReleaseMode::Bundle => {
                    // Bundle: wrapper + app + profile as siblings.
                    let wrapper_dest = bundle_dir.path_to(RELEASE_WRAPPER)?;
                    let app_dest = bundle_dir.path_to(RELEASE_APP)?;
                    bundle_dir.path_to(RELEASE_PROFILE)?.write_from(
                        built_source(&profile_src)?,
                        io_bounded::RELEASE_PROFILE_CAP,
                    )?;
                    wrapper_dest.write_executable_from(
                        built_source(&wrapper_src)?,
                        io_bounded::RELEASE_APP_CAP,
                    )?;
                    app_dest.write_executable_from(
                        built_source(&app_binary)?,
                        io_bounded::RELEASE_APP_CAP,
                    )?;
                    bundle_dir.path().to_path_buf()
                }
            };

            if show_progress {
                // Post-build report: how the binary is linked, where it landed, and the
                // capability model it will enforce.
                let cap_names: Vec<&'static str> =
                    resolved.union().iter().map(|c| c.as_str()).collect();
                screen::chatter_styled(
                    screen::Stream::Stderr,
                    &release_bundle_report(&artifact, &cap_names, args.mode),
                );
                let note = match args.mode {
                    cli_args::ReleaseMode::Embed => text::release_embedded(),
                    cli_args::ReleaseMode::Bundle => text::release_bundled(),
                };
                screen::chatter(screen::Stream::Stderr, screen::Tone::Text, note);
            }
            let released = ReleasedArtifact {
                path: artifact.clone(),
                target: triple.as_str(),
            };
            let output = match args.mode {
                cli_args::ReleaseMode::Embed => ReleaseOutput::Embedded(artifact),
                cli_args::ReleaseMode::Bundle => ReleaseOutput::Bundle(artifact),
            };
            Ok((output, released))
        };
    let release_one =
        |plan: crate::delivery_set::PlannedDelivery| -> Result<ReleaseOutput, CliError> {
            let (output, artifact) = build_one(plan)?;
            report_released(purpose, args.format, &artifact)?;
            Ok(output)
        };

    match (&args.delivery, purpose) {
        // No delivery words: `release build` builds every distinct declared
        // release once, each for the triple its ship names unless argv names one.
        (cli_args::DeliveryArgs::Unstated, ReleasePurpose::Build) => {
            match declared
                .for_release(verb.name(), args.target, env_native)?
                .release_each(|plan| release_one(*plan))
            {
                crate::delivery_set::ReleaseOutcome::AllReleased(built) => {
                    Ok(ReleaseOutput::Declared(built))
                }
                crate::delivery_set::ReleaseOutcome::Incomplete { built, mut failed } => {
                    let last = failed.pop();
                    for (_, refusal) in &failed {
                        if args.format == cli_args::OutputFormat::Human {
                            screen::report_error(refusal);
                        } else {
                            // Writes the record; the marker it returns has
                            // nothing left to render.
                            let _ = emit_machine_error(args.format, verb.name(), refusal);
                        }
                    }
                    last.map_or(Ok(ReleaseOutput::Declared(built)), |(_, refusal)| {
                        Err(refusal)
                    })
                }
            }
        }
        // `release run` runs one artifact: the one the package declares.
        (cli_args::DeliveryArgs::Unstated, ReleasePurpose::Run) => {
            let sole = declared.sole_release_member(
                verb.name(),
                args.entry.as_deref(),
                Verb::RELEASE_BUILD.name(),
            )?;
            release_one(planned_release(
                verb,
                sole.delivery(),
                args.target.or_else(|| sole.release_triple()).or(env_native),
            )?)
        }
        (cli_args::DeliveryArgs::Stated { .. }, _) => release_one(planned_release(
            verb,
            resolve_delivery(
                &declared,
                &args.delivery,
                args.entry.as_deref(),
                false,
                verb.name(),
                ADMIT_ANY,
            )?,
            args.target.or(env_native),
        )?),
    }
}

/// The release member of `delivery` for `triple`, or the usage refusal of a
/// delivery no route builds.
fn planned_release(
    verb: Verb,
    delivery: delivery::Delivery,
    triple: Option<ipe_backend_rust::static_build::StaticTriple>,
) -> Result<crate::delivery_set::PlannedDelivery, CliError> {
    crate::delivery_set::PlannedDelivery::release(delivery, triple)
        .map_err(|e| CliError::Usage(text::msg::command_refusal(&verb, &e)))
}

/// What one release member delivered, as its success report names it.
struct ReleasedArtifact {
    /// The delivered file, or the directory holding the delivery.
    path: PathBuf,
    /// The target triple, or the OS of a host bundle.
    target: &'static str,
}

/// The `--json` success schema of `ipe release build`.
const RELEASE_SCHEMA: &str = "ipe.cli.release-build/1";

/// Name a released artifact.
///
/// `release build` reports its path, size and target in the layout `format`
/// asks for; `release run` notes the path on a terminal before executing it.
fn report_released(
    purpose: ReleasePurpose,
    format: cli_args::OutputFormat,
    artifact: &ReleasedArtifact,
) -> Result<(), CliError> {
    let glyph = style::outcome_glyph(style::Outcome::Success);
    match purpose {
        ReleasePurpose::Run => {
            if crate::progress::Door::Stderr.is_terminal() {
                screen::chatter(
                    screen::Stream::Stderr,
                    screen::Tone::Success,
                    &format!("{glyph} released → {}", artifact.path.display()),
                );
            }
        }
        ReleasePurpose::Build => {
            let bytes = artifact_tree_bytes(&artifact.path, ARTIFACT_ENTRY_CEILING)?;
            let record = release_record(format, &artifact.path, bytes, artifact.target);
            if let Some(record) = record {
                screen::emit_machine(screen::Stream::Stdout, &record);
            } else {
                screen::chatter(
                    screen::Stream::Stderr,
                    screen::Tone::Success,
                    &format!(
                        "{glyph} released → {} ({}, {})",
                        artifact.path.display(),
                        format_artifact_size(bytes),
                        artifact.target
                    ),
                );
            }
        }
    }
    Ok(())
}

/// The machine success record of one released artifact, `None` for the human
/// layout.
///
/// `--plain` is one flush-left line, `<artifact>\t<bytes>\t<target>`; a
/// control character in the path becomes a space, so the line stays one record.
/// `--json` is one envelope per artifact.
#[must_use]
pub fn release_record(
    format: cli_args::OutputFormat,
    artifact: &Path,
    bytes: u64,
    target: &str,
) -> Option<String> {
    let path = artifact.to_string_lossy();
    match format {
        cli_args::OutputFormat::Human => None,
        cli_args::OutputFormat::Plain => {
            Some(format!("{}\t{bytes}\t{target}\n", plain_field(artifact)))
        }
        cli_args::OutputFormat::Json => {
            let payload = cli_args::json::object(&[
                ("artifact", cli_args::json::string(&path)),
                ("size", bytes.to_string()),
                ("target", cli_args::json::string(target)),
            ]);
            let name = Verb::RELEASE_BUILD.name();
            Some(MachineOutput::ok(RELEASE_SCHEMA, name, payload).render_json())
        }
    }
}

/// Entries [`artifact_tree_bytes`] visits below an artifact before it refuses.
const ARTIFACT_ENTRY_CEILING: u64 = 100_000;

/// The bytes of the regular files at or below `root`.
///
/// A symbolic link is neither followed nor counted.
///
/// # Errors
/// [`CliError::Io`] when an entry cannot be read;
/// [`CliError::LocalLimitExceeded`] past `ceiling` entries.
pub fn artifact_tree_bytes(root: &Path, ceiling: u64) -> Result<u64, CliError> {
    let mut pending = vec![root.to_path_buf()];
    let mut seen: u64 = 0;
    let mut total: u64 = 0;
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| CliError::io(crate::PathRole::BuildOutput, &path, e))?;
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            for entry in fs::read_dir(&path)
                .map_err(|e| CliError::io(crate::PathRole::BuildOutput, &path, e))?
            {
                seen = seen.saturating_add(1);
                if seen > ceiling {
                    return Err(CliError::LocalLimitExceeded(LocalRefusal {
                        source: LocalSource::ArtifactTree,
                        limit: IngestLimit::Entries(ceiling),
                        name: None,
                    }));
                }
                pending.push(
                    entry
                        .map_err(|e| CliError::io(crate::PathRole::BuildOutput, &path, e))?
                        .path(),
                );
            }
        }
    }
    Ok(total)
}

/// The human-readable post-build report for a native-bearing release bundle:
/// link kind, artifact path, and the enforced capability model.
pub fn release_bundle_report(
    artifact: &Path,
    capabilities: &[&str],
    mode: cli_args::ReleaseMode,
) -> String {
    use std::fmt::Write as _;

    let kind = match mode {
        cli_args::ReleaseMode::Embed => "single self-jailing binary",
        cli_args::ReleaseMode::Bundle => "multi-file bundle (wrapper + app + profile)",
    };
    let mut body = String::new();
    let _ = writeln!(body, "link: static (musl)");
    let _ = writeln!(body, "shape: {kind}");
    let _ = writeln!(body, "artifact: {}", artifact.display());
    if capabilities.is_empty() {
        let _ = writeln!(body, "capabilities: none");
    } else {
        let _ = writeln!(body, "capabilities: {}", capabilities.join(", "));
    }
    style::frame(&style::gutter(&body))
}

/// Bytes one [`read_progress_chunk`] call reads before it ends the chunk
/// without a terminator.
pub const RELAY_CHUNK_CAP: usize = 64 * 1024;

/// Consecutive interrupted reads [`read_progress_chunk`] retries before it refuses.
pub const RELAY_INTERRUPT_RETRIES: u32 = 64;

/// Read the next chunk of `cargo`'s stderr into `out`, stopping at either a
/// newline (a completed message line) or a carriage return (the boundary of
/// cargo's in-place progress bar, which carries no newline). Returns the number
/// of bytes read; `0` marks end of stream. Reading to *either* terminator keeps
/// the live progress bar flowing rather than buffering until the next `\n`.
///
/// Bytes are decoded lossily so a non-UTF-8 byte from a compiler message never
/// aborts the build's progress relay.
///
/// A chunk is at most [`RELAY_CHUNK_CAP`] bytes: a longer run with neither
/// terminator ends at the first ASCII byte past it (a character boundary), and
/// at twice the cap whatever the byte.
///
/// A read interrupted by a signal is retried, keeping the bytes already read,
/// up to [`RELAY_INTERRUPT_RETRIES`] times in a row.
///
/// # Errors
/// Propagates the underlying read error from the `cargo` stderr pipe, and an
/// [`std::io::ErrorKind::Interrupted`] read once it recurs past
/// [`RELAY_INTERRUPT_RETRIES`] consecutive retries.
pub fn read_progress_chunk<R: std::io::Read>(
    reader: &mut R,
    out: &mut String,
) -> std::io::Result<usize> {
    let mut bytes: Vec<u8> = Vec::new();
    let mut interrupted: u32 = 0;
    loop {
        let mut byte = [0u8; 1];
        let n = match reader.read(&mut byte) {
            Ok(n) => n,
            Err(e)
                if e.kind() == std::io::ErrorKind::Interrupted
                    && interrupted < RELAY_INTERRUPT_RETRIES =>
            {
                interrupted = interrupted.saturating_add(1);
                continue;
            }
            Err(e) => return Err(e),
        };
        interrupted = 0;
        if n == 0 {
            break;
        }
        let [byte] = byte;
        bytes.push(byte);
        let full = bytes.len() >= RELAY_CHUNK_CAP
            && (byte.is_ascii() || bytes.len() >= RELAY_CHUNK_CAP.saturating_mul(2));
        if byte == b'\n' || byte == b'\r' || full {
            break;
        }
    }
    let total = bytes.len();
    out.push_str(&String::from_utf8_lossy(&bytes));
    Ok(total)
}

/// The runtime crate a linked emit bundles, as a [`RuntimeContext`] for a
/// build-failure message.
///
/// A linked emit bundles the embedded runtime whatever its source, so the
/// context names the embedded copy at the compiler's version.
#[must_use]
pub fn runtime_context_for_message() -> RuntimeContext {
    RuntimeContext {
        root: TerminalSafe::sanitize(text::cli_runtime_embedded_copy()),
        version: TerminalSafe::sanitize(runtime_embed::COMPILER_VERSION),
    }
}

/// The on-disk size of a just-produced artifact, or a typed [`CliError::Io`]
/// naming the path when it cannot be stat'd. A size probe reads the real file:
/// an absent or unreadable artifact is a bug to SURFACE, never a silent `0`
/// (`metadata().map_or(0, …)` would paper over a missing module as a plausible
/// "0 KB", hiding the fault).
///
/// # Errors
/// [`CliError::Io`] when the artifact at `path` cannot be stat'd (missing or
/// unreadable) — the artifact should exist by the time this is called, so a
/// failure is a real defect the caller must not swallow.
pub fn artifact_size_bytes(path: &Path) -> Result<u64, CliError> {
    fs::metadata(path)
        .map(|m| m.len())
        .map_err(|e| CliError::io(crate::PathRole::BuildOutput, path, e))
}

/// Render a byte count as a human size that is ACCURATE for any nonzero file:
/// below 1 `KiB` it reports the exact byte count (so a small-but-real module
/// never truncates to a misleading `0 KB`), at or above 1 `KiB` it reports
/// `KiB` to one decimal (integer `bytes / 1024` alone would drop the fraction
/// and round a 1.9 `KiB` module down to `1 KiB`).
pub fn format_artifact_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} bytes")
    } else {
        // One decimal of KiB, computed in integer tenths so no float rounding
        // can nudge the reported value; `bytes >= 1024` here, so the whole part
        // is at least 1 and never reads as `0`.
        let tenths = bytes * 10 / 1024;
        format!("{}.{} KiB", tenths / 10, tenths % 10)
    }
}

/// The `wasm-bindgen-cli` version that matches the runtime's pinned `wasm-bindgen` crate.
///
/// `src/runtime/rust/Cargo.toml`'s `wasm-bindgen` dependency line is the
/// canonical spelling of this version; `ipe_backend_rust::project`'s
/// `wasm_bindgen_version_matches_the_runtime_pin` test fails the build the
/// instant this constant drifts from it.
pub const WASM_BINDGEN_VERSION: &str = "0.2.126";

/// Run the three post-emit bundle steps for the `web client` delivery:
/// 1. `cargo build --target wasm32-unknown-unknown` in `posture`'s profile
///    (THE SEAL cross-target)
/// 2. `wasm-bindgen` CLI — emits the JS glue + module under `www/pkg/`, named
///    [`ipe_backend_rust::BROWSER_BUNDLE_NAME`] whatever the crate's module name
/// 3. `wasm-opt -Oz` — a release bundle only; silently skipped when not on PATH
///
/// Both tools run under [`crate::remote_ingest::WASM_TOOL_LIMITS`].
/// The tools write `www/pkg/` into the crate's `www/`, an intermediate; the
/// last step publishes that `www/` as the artifact at `home`'s `www/`
/// (`out/www/`, or `release/<slug>/www/`) through
/// [`crate::bundle_www::publish_www`], and returns its path.
///
/// # Errors
/// [`CliError::ToolchainMissing`] when `cargo` or the `wasm-bindgen` CLI is
/// not on the `PATH`, checked before the build starts;
/// [`CliError::EmittedBuildFailed`] when the wasm `cargo build` fails;
/// [`CliError::Usage`] when cargo's record names no `.wasm` module;
/// [`CliError::ProjectRefused`] when `wasm-bindgen` fails;
/// [`CliError::LocalLimitExceeded`] when `wasm-bindgen` crosses its ceiling;
/// [`CliError::OutputRefused`] when `crate_dir` was replaced since its claim;
/// [`CliError::ProjectRefused`] when the crate's `www/` cannot be published.
pub fn bundle_wasm(
    crate_dir: &OwnedDir,
    home: &crate::bundle_www::BundleHome,
    posture: BuildPosture,
) -> Result<PathBuf, CliError> {
    bundle_wasm_with(crate_dir, home, posture, publish_copy).map(|(www, ())| www)
}

/// The publish of a built bundle: its `www/` copied into the claimed directory.
fn publish_copy(crate_dir: &OwnedDir, into: &OwnedDir) -> Result<(PathBuf, ()), CliError> {
    crate::bundle_www::publish_www(crate_dir, into).map(|www| (www, ()))
}

/// The publish of a bundle `ipe dev run` serves: its `www/` copied into the
/// claimed directory, and the very bytes copied held as the served snapshot.
fn publish_served(
    crate_dir: &OwnedDir,
    into: &OwnedDir,
) -> Result<(PathBuf, crate::loopback_http::BundleSnapshot), CliError> {
    crate::bundle_www::publish_www_snapshot(crate_dir, into)
}

/// [`bundle_wasm`], publishing the finished `www/` through `publish`, which
/// returns the published path and what it kept.
///
/// # Errors
/// As [`bundle_wasm`], and whatever `publish` returns.
fn bundle_wasm_with<T>(
    crate_dir: &OwnedDir,
    home: &crate::bundle_www::BundleHome,
    posture: BuildPosture,
    publish: impl FnOnce(&OwnedDir, &OwnedDir) -> Result<(PathBuf, T), CliError>,
) -> Result<(PathBuf, T), CliError> {
    let out_dir = crate_dir.path();
    // Fail closed before the cross-compile: a missing toolchain becomes a clear
    // root-cause message rather than an opaque OS spawn error.
    let cargo_bin = toolchain::require_cargo(toolchain::ToolIntent::BundleWasm)?;
    // The post-link CLI is resolved before the cross-compile too: a host without
    // it is refused by name, never after a full wasm build.
    let bindgen = toolchain::require_wasm_bindgen(WASM_BINDGEN_VERSION)?;

    // Step 1: compile to .wasm
    // The wasm build uses the SAME dependency-model runtime crate the native path
    // does (selected via the `wasm-client` floor). Attach the resolved runtime
    // context so a `cargo build` failure that names a missing runtime feature can
    // point at the exact crate; resolution failure degrades to `None` (message
    // enrichment only, never a gate — the missing-path-dependency error cargo
    // itself raises is already fail-closed).
    let target_dir =
        crate::target_dir::LinkableTargetDir::for_crate(cargo_bin.path(), posture, out_dir, None)?;
    // A crate's browser module is named after its per-project package name, so
    // no other project's build writes it; the directory is still held from
    // before cargo writes the module until wasm-bindgen has read it, so no
    // concurrent build of this same crate replaces the module in between.
    let held = target_dir.hold()?;
    let build = CargoBuild {
        cargo: &cargo_bin,
        krate: CargoCrate::Emitted(crate_dir),
        posture,
        target: CargoTarget::WasmBrowser,
        target_dir: held.dir(),
        output: CargoOutput::JsonStream(Verbosity::Progress),
        what: "the emitted wasm program",
        runtime: Some(runtime_context_for_message()),
    };
    let artifacts = build.artifact_dir();
    let messages = build.run()?;

    // Step 2: wasm-bindgen — the .wasm cargo's own record names.
    let wasm_path = wasm_artifact_path(&messages, &artifacts, CargoTarget::WasmBrowser, out_dir)?;

    let bundled = bundle_wasm_pkg_with(
        crate_dir,
        &wasm_path,
        &WasmTools::for_posture(posture, bindgen.path()),
        crate::remote_ingest::WASM_TOOL_LIMITS,
        || home.claim(),
        publish,
    );
    drop(held);
    bundled
}

/// The post-link wasm tools `bundle_wasm` runs, by program path.
struct WasmTools<'a> {
    /// The `wasm-bindgen` CLI.
    bindgen: &'a Path,
    /// The `wasm-opt` size pass, run on a release bundle only.
    opt: Option<&'a Path>,
}

impl<'a> WasmTools<'a> {
    /// The tools a `posture` bundle runs: the resolved `bindgen`, then, for a
    /// release bundle only, the `wasm-opt` size pass on the `PATH`.
    fn for_posture(posture: BuildPosture, bindgen: &'a Path) -> Self {
        Self {
            bindgen,
            opt: match posture {
                BuildPosture::Dev => None,
                BuildPosture::Release => Some(Path::new("wasm-opt")),
            },
        }
    }
}

/// The bundle `wasm-bindgen` writes into `www/pkg/`.
const WASM_BUNDLE_FILE: &str = ipe_backend_rust::BROWSER_BUNDLE_MODULE_FILE;

/// The sibling `wasm-opt` writes to; it replaces the bundle only once `wasm-opt` succeeds.
const WASM_OPT_STAGED_FILE: &str = ".bundle_bg.wasm.opt-tmp";

/// Why `wasm-opt` left the bundle unoptimised.
enum WasmOptSkip {
    /// The tool is not installed; optimisation is optional.
    Missing,
    /// The tool ran and exited unsuccessfully.
    Exit(std::process::ExitStatus),
    /// The tool exited successfully without writing its output.
    NoOutput,
    /// The tool could not be run to completion within its ceiling.
    Run(CliError),
}

/// Bundle the linked `wasm_path` into the owned crate's `www/pkg/` with `tools`.
///
/// Each tool runs under `ceiling`. `wasm-opt` writes a sibling of the bundle,
/// which replaces it only when `wasm-opt` succeeds, so a failed, killed, or
/// absent `wasm-opt` leaves the bundle exactly as `wasm-bindgen` wrote it.
///
/// # Errors
/// [`CliError::ProjectRefused`] when `wasm-bindgen` fails;
/// [`CliError::ToolchainMissing`] when `tools.bindgen` is gone when spawned;
/// [`CliError::LocalLimitExceeded`] when `wasm-bindgen` crosses `ceiling`;
/// [`CliError::OutputRefused`] when `crate_dir` was replaced before or while
/// either tool ran; [`CliError::Io`]
/// on a filesystem or spawn failure; as [`crate::bundle_www::publish_www`]
/// when the finished `www/` is published into the directory `into` claims.
#[cfg(test)]
fn bundle_wasm_pkg(
    crate_dir: &OwnedDir,
    wasm_path: &Path,
    tools: &WasmTools<'_>,
    ceiling: crate::remote_ingest::LocalCeiling,
    into: impl FnOnce() -> Result<OwnedDir, CliError>,
) -> Result<PathBuf, CliError> {
    bundle_wasm_pkg_with(crate_dir, wasm_path, tools, ceiling, into, publish_copy)
        .map(|(www, ())| www)
}

/// [`bundle_wasm_pkg`], publishing the finished `www/` through `publish`.
#[allow(clippy::too_many_lines)] // one linear bundle pipeline, each step consuming the last
fn bundle_wasm_pkg_with<T>(
    crate_dir: &OwnedDir,
    wasm_path: &Path,
    tools: &WasmTools<'_>,
    ceiling: crate::remote_ingest::LocalCeiling,
    into: impl FnOnce() -> Result<OwnedDir, CliError>,
    publish: impl FnOnce(&OwnedDir, &OwnedDir) -> Result<(PathBuf, T), CliError>,
) -> Result<(PathBuf, T), CliError> {
    use crate::remote_ingest::{RunError, run_local};
    // `wasm-bindgen` and `wasm-opt` write into `www/pkg/` by path, so it is
    // rebuilt empty under the owned crate: a symlink at any level is refused and
    // nothing planted inside it can redirect their writes. Each tool's writes
    // are proven to have landed in the owned crate once it exits.
    let pkg_rel = Path::new("www").join("pkg");
    let pkg = crate_dir.path_to(&pkg_rel)?;
    pkg.remove()?;
    pkg.ensure_dir()?;
    let pkg_dir = pkg.path();
    let prove_pkg = || -> Result<(), CliError> {
        crate_dir.verify()?;
        crate_dir.path_to(&pkg_rel).map(drop)
    };

    let mut bindgen = std::process::Command::new(tools.bindgen);
    bindgen
        .arg(wasm_path)
        .args(["--target", "web", "--no-typescript", "--out-dir"])
        .arg(&pkg_dir)
        .args(["--out-name", ipe_backend_rust::BROWSER_BUNDLE_NAME]);
    let bound = run_local(bindgen, ceiling, LocalSource::WasmTool).map_err(|e| match e {
        // Resolved, then gone by the spawn: still the missing tool by name,
        // never an I/O error that reads as a missing source file.
        RunError::Spawn(e) if e.kind() == std::io::ErrorKind::NotFound => {
            CliError::ToolchainMissing(toolchain::ToolchainMissing {
                tool: toolchain::Tool::WasmBindgen {
                    version: WASM_BINDGEN_VERSION,
                },
                intent: toolchain::ToolIntent::BundleWasm,
                disposition: toolchain::Disposition::NotInstalled,
            })
        }
        other => crate::cargo_step::local_run_error(tools.bindgen, other),
    })?;
    if !bound.status.success() {
        let stderr = bound.stderr.to_terminal();
        if !stderr.as_str().is_empty() {
            crate::screen::chatter(
                crate::screen::Stream::Stderr,
                crate::screen::Tone::Text,
                stderr.as_str(),
            );
        }
        let code = bound.status.code().unwrap_or(1);
        return Err(CliError::ProjectRefused(text::msg::wasm_bindgen_failed(
            &code,
            &WASM_BINDGEN_VERSION,
        )));
    }
    prove_pkg()?;

    // Step 3: wasm-opt -Oz — optional size pass of a release bundle; silently
    // skipped when absent (spawning a missing program through `Command::new`
    // reports `NotFound`).
    let bundle = crate_dir.path_to(pkg_rel.join(WASM_BUNDLE_FILE))?;
    let bg_wasm = bundle.path();
    if let Some(opt_tool) = tools.opt
        && bg_wasm.is_file()
    {
        let staged = crate_dir.path_to(pkg_rel.join(WASM_OPT_STAGED_FILE))?;
        staged.remove()?;
        let mut opt = std::process::Command::new(opt_tool);
        opt.arg(&bg_wasm).args(["-Oz", "-o"]).arg(staged.path());
        let skipped = match run_local(opt, ceiling, LocalSource::WasmTool) {
            Ok(captured) if captured.status.success() => {
                (!staged.path().is_file()).then_some(WasmOptSkip::NoOutput)
            }
            Ok(captured) => Some(WasmOptSkip::Exit(captured.status)),
            Err(RunError::Spawn(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Some(WasmOptSkip::Missing)
            }
            Err(e) => Some(WasmOptSkip::Run(crate::cargo_step::local_run_error(
                opt_tool, e,
            ))),
        };
        // The staged file is removed on every outcome, after the crate is
        // proven still owned: nothing `wasm-opt` wrote outlives this step.
        let kept = prove_pkg().and_then(|()| {
            if skipped.is_some() {
                return Ok(());
            }
            let source = staged.open_source()?.ok_or_else(|| {
                CliError::io(
                    crate::PathRole::BuildOutput,
                    &staged.path(),
                    std::io::ErrorKind::NotFound.into(),
                )
            })?;
            bundle.write_from(source, io_bounded::RELEASE_APP_CAP)
        });
        staged.remove()?;
        kept?;
        let reason = match skipped {
            None | Some(WasmOptSkip::Missing) => None,
            Some(WasmOptSkip::Exit(status)) => Some(status.to_string()),
            Some(WasmOptSkip::NoOutput) => Some("no output written".to_owned()),
            Some(WasmOptSkip::Run(err)) => Some(err.to_string()),
        };
        if let Some(reason) = reason {
            // wasm-opt found but failed — non-fatal; the bundle is the
            // untouched `wasm-bindgen` output.
            crate::screen::chatter(
                crate::screen::Stream::Stderr,
                crate::screen::Tone::Text,
                &format!("note: wasm-opt failed ({reason}); bundle is unoptimised but functional"),
            );
        }
    }

    prove_pkg()?;
    let bundle_size = format_artifact_size(artifact_size_bytes(&bg_wasm)?);
    // The published copy is the artifact: claimed only now, past every
    // fallible step above, so a refused bundle leaves no area behind.
    let (published, kept) = publish(crate_dir, &into()?)?;
    crate::screen::chatter(
        crate::screen::Stream::Stderr,
        crate::screen::Tone::Text,
        bundle_ready_message(&published, &bundle_size).as_str(),
    );
    Ok((published, kept))
}

/// Build the `web client` bundle in the owned `crate_dir`, publish it into
/// `output`'s `www/`, and serve the published bytes on loopback at `port`
/// until the process is stopped.
///
/// The server answers only from the snapshot the publish held; its
/// `Content-Security-Policy` header is the one policy the page's meta carries.
/// The served URL is printed, then opened through the one browser opener.
///
/// # Errors
/// As [`bundle_wasm`]; [`CliError::ProjectRefused`] when the page does not
/// carry exactly one policy the build renders; as
/// [`crate::loopback_http::bind_bundle`] when the port cannot be bound.
fn serve_client_bundle(
    crate_dir: &OwnedDir,
    output: OutputRoot,
    manifest: &project::ProjectManifest,
    port: crate::loopback_http::BundlePort,
) -> Result<(), CliError> {
    use crate::loopback_http::{BundleSite, IO_BUDGET, announce, bind_bundle, serve_site};
    let (published, snapshot) = bundle_wasm_with(
        crate_dir,
        &crate::bundle_www::BundleHome::Dev(output),
        BuildPosture::Dev,
        publish_served,
    )?;
    let page = snapshot
        .index_html()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or_default();
    let csp = served_bundle_policy(
        page,
        &manifest.delivery.servers,
        &manifest.delivery.frame_origins,
    )
    .ok_or_else(|| {
        CliError::ProjectRefused(text::Message::relay(
            &crate::bundle_www::BundleError::PolicyMismatch {
                path: published.join("index.html"),
            },
        ))
    })?;
    let listener = bind_bundle(port)?;
    let base = manifest.delivery.browser.base.clone();
    announce(
        &listener,
        &base.dir_url(),
        |url| text::msg::bundle_serving(&published.display(), &url.as_str()),
        Some(crate::browser::open_url),
    )?;
    serve_site(
        &listener,
        &BundleSite {
            base,
            snapshot,
            csp,
        },
        IO_BUDGET,
    );
    Ok(())
}

/// The `Content-Security-Policy` header of the one policy `page` carries.
///
/// The candidates are the bundle policies of `servers` and `frames`; a page
/// carrying none of them, or more than one, has no policy.
fn served_bundle_policy(
    page: &str,
    servers: &ipe_runtime_rust::encoding::ServerOrigins,
    frames: &ipe_runtime_rust::encoding::FrameOriginEntries,
) -> Option<String> {
    use ipe_runtime_rust::csp::{BundleWorker, ContentSecurityPolicy};
    let policies: Vec<(String, String)> = [BundleWorker::None, BundleWorker::Push]
        .into_iter()
        .map(|worker| {
            let policy = ContentSecurityPolicy::bundle(servers, frames, worker);
            (policy.header_value(), policy.meta_element())
        })
        .collect();
    crate::bundle_www::sole_policy(page, &policies, |(_, meta)| meta.as_str())
        .map(|(header, _)| header.clone())
}

/// The note naming the published bundle at `www` and its wasm's size.
fn bundle_ready_message(www: &Path, size: &str) -> text::Message {
    text::msg::wasm_bundle_ready(
        &www.display(),
        &size,
        &www.join("pkg").join(WASM_BUNDLE_FILE).display(),
    )
}

/// Cross-compile the emitted co-located WASI crate for `wasm32-wasip1`.
///
/// Unlike [`bundle_wasm`] (the browser client), a WASI module needs no
/// wasm-bindgen JS glue and no `www/pkg` SPA tree: the emitted crate IS the
/// module. The single post-emit step is the `wasm32-wasip1` cross-compile,
/// which is also THE SEAL — a reported success means the `ipe`-accepted program
/// actually `cargo build`s for the target. The emitter ships the crate's own
/// `.cargo/config.toml` (the wasip1 `rust-lld` linker override), so this build
/// clears any ambient `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS` a dev host or CI
/// runner exports (a global `RUSTFLAGS` outranks a `[target.<triple>]` config,
/// which would mask the emitted linker override) — the module an end user gets
/// is governed by exactly the config the emitter ships.
///
/// The module is built in `posture`'s cargo profile.
///
/// # Errors
/// [`CliError::EmittedBuildFailed`] when the wasip1 `cargo build` fails;
/// [`CliError::Usage`] when cargo's record names no `.wasm` module;
/// [`CliError::OutputRefused`] when `crate_dir` was replaced since its claim.
pub fn bundle_wasi(crate_dir: &OwnedDir, posture: BuildPosture) -> Result<PathBuf, CliError> {
    let out_dir = crate_dir.path();
    // Fail closed before the cross-compile: a missing toolchain becomes a clear
    // root-cause message rather than an opaque OS spawn error.
    let cargo_bin = toolchain::require_cargo(toolchain::ToolIntent::BundleWasm)?;

    // One JSON message per line on stdout, so the exact artifact path cargo
    // writes is read from the build itself, never reconstructed from a
    // target-dir guess that a toggled `CARGO_TARGET_DIR` or a relocated
    // `cargo metadata` can invalidate.
    let target_dir =
        crate::target_dir::LinkableTargetDir::for_crate(cargo_bin.path(), posture, out_dir, None)?;
    let build = CargoBuild {
        cargo: &cargo_bin,
        krate: CargoCrate::Emitted(crate_dir),
        posture,
        target: CargoTarget::Wasip1,
        target_dir: &target_dir,
        output: CargoOutput::JsonStream(Verbosity::Progress),
        what: "the emitted wasm32-wasip1 module",
        runtime: Some(runtime_context_for_message()),
    };
    let artifacts = build.artifact_dir();
    let messages = build.run()?;

    // The authoritative module path: the `.wasm` bin artifact cargo reported it
    // wrote. Same value the executor loads — build-output and load-path are one
    // by construction, immune to any target-dir divergence.
    let module = wasm_artifact_path(&messages, &artifacts, CargoTarget::Wasip1, out_dir)?;
    let module_size = format_artifact_size(artifact_size_bytes(&module)?);
    crate::screen::chatter(
        crate::screen::Stream::Stderr,
        crate::screen::Tone::Text,
        &format!(
            "wasm32-wasip1 module ready at {module}\n\
             module size: {module_size}\n\
             run with: wasmtime {module}",
            module = module.display(),
        ),
    );
    Ok(module)
}

/// The `.wasm` module a `target` build wrote into `artifacts`, its
/// [`CargoBuild::artifact_dir`], as cargo's `--message-format=json` record
/// names it ([`crate::cargo_step::wasm_artifact`]).
///
/// # Errors
/// [`CliError::Usage`] when no record names the module, or records name two
/// (a cargo/JSON-schema mismatch surfaces here as a precise root-cause
/// message rather than a downstream "could not load the module" from a
/// guessed path).
fn wasm_artifact_path(
    messages: &str,
    artifacts: &Path,
    target: CargoTarget,
    out_dir: &Path,
) -> Result<PathBuf, CliError> {
    let triple = target.triple().unwrap_or("host");
    crate::cargo_step::wasm_artifact(messages, artifacts).map_err(|refusal| {
        CliError::Usage(match refusal {
            WasmArtifactRefusal::Missing => {
                text::msg::wasm_artifact_missing(&triple, &out_dir.display())
            }
            WasmArtifactRefusal::Ambiguous => {
                text::msg::wasm_artifact_ambiguous(&triple, &out_dir.display())
            }
        })
    })
}

/// The session env a recording or replaying child gets.
///
/// Parsed once from [`cli_args::SessionMode`] and the output root, so the exec
/// sites never re-derive a path.
#[derive(Debug)]
pub enum SessionEnv {
    /// An ordinary run: no session variable.
    Live,
    /// `--record`: the runtime dumps the trace (and the typed log beside it) here.
    Record(PathBuf),
    /// `--replay`: the runtime re-folds the typed log here instead of running.
    Replay(PathBuf),
}

/// Inject the session variable into a child `Command`; a no-op for a live run.
///
/// The variable names are the runtime's own [`ipe_runtime_rust::RECORD_ENV`] /
/// [`ipe_runtime_rust::REPLAY_ENV`] constants — one source of truth for the wire
/// names across the two crates, never hand-duplicated literals.
fn set_session_env(cmd: &mut std::process::Command, session: &SessionEnv) {
    match session {
        SessionEnv::Live => {}
        SessionEnv::Record(path) => {
            cmd.env(ipe_runtime_rust::RECORD_ENV, path.as_os_str());
        }
        SessionEnv::Replay(path) => {
            cmd.env(ipe_runtime_rust::REPLAY_ENV, path.as_os_str());
        }
    }
}

/// The plain trace an `ipe dev run --record` session writes in the output root.
pub const RECORD_LOG_FILE: &str = "session.ipelog";

/// The typed log an `ipe dev run --record` session writes beside the trace — the
/// log `ipe dev run --replay` reads by default.
///
/// Derived from the runtime's [`ipe_runtime_rust::TYPED_LOG_EXTENSION`], the
/// same rule the recorder applies, so the two can never name different files.
#[must_use]
pub fn typed_log_file() -> PathBuf {
    Path::new(RECORD_LOG_FILE).with_extension(ipe_runtime_rust::TYPED_LOG_EXTENSION)
}

/// Refuse `ipe dev run --record` / `--replay` for a program whose shape or target
/// has no recordable session.
///
/// A record request never silently yields no log, and a replay request never
/// silently runs the app live.
///
/// The recorder lives in the cli (`Cli.tea`) and worker (`Worker.tea`) update
/// loops and dumps (or replays) its log from the directly executed native
/// binary; a script or TUI/web app has no such loop, and a `--target wasi` run
/// executes in wasmtime. Pure over the delivery shape and compile target, so it
/// runs before any build work.
///
/// # Errors
/// [`CliError::Usage`] naming why the session cannot be recorded or
/// replayed.
pub fn gate_session(
    flag: &str,
    shape: delivery::Shape,
    compile_target: CompileTarget,
) -> Result<(), CliError> {
    let shape_name = match shape {
        delivery::Shape::Cli | delivery::Shape::Worker => None,
        delivery::Shape::Script => Some("a script"),
        delivery::Shape::Tui => Some("a TUI app"),
        delivery::Shape::Web => Some("a web app"),
    };
    if let Some(name) = shape_name {
        return Err(CliError::Usage(text::msg::session_no_recordable(
            &flag, &name,
        )));
    }
    if compile_target.is_wasm() {
        return Err(CliError::Usage(text::msg::session_native_only(&flag)));
    }
    Ok(())
}

/// Refuse `ipe dev run --record` / `--replay` for a program that can link Rust
/// FFI: foreign code's effects are not proven to replay deterministically.
///
/// # Errors
/// [`CliError::Usage`] when `presence` is [`ffi::FfiPresence::Present`].
pub fn gate_session_ffi(flag: &str, presence: ffi::FfiPresence) -> Result<(), CliError> {
    match presence {
        ffi::FfiPresence::Absent => Ok(()),
        ffi::FfiPresence::Present => Err(CliError::Usage(text::msg::session_ffi_unproven(&flag))),
    }
}

/// Refuse a Tui app before any build work when no interactive terminal is
/// reachable. No-op for every other shape.
///
/// Shares its one typed decision — and its one refusal text — with the
/// runtime's own `TuiGuard` guard, via `ipe_runtime_rust::terminal_access`:
/// a piped `ipe dev run`/`ipe dev watch` is turned away the same way whether the
/// check runs here (before the build) or inside the built binary.
///
/// # Errors
/// [`CliError::Usage`] naming which terminal fact is missing.
pub fn gate_terminal(command: &'static str, shape: delivery::Shape) -> Result<(), CliError> {
    gate_terminal_decision(command, shape, ipe_runtime_rust::terminal_access::probe())
}

/// The pure decision behind [`gate_terminal`], parametrized over the terminal
/// access decision. Split out so the refusal wiring — shape gate, message,
/// command name — is table-tested against both [`TerminalAccess`] variants
/// without depending on whether the TEST process itself has a real tty,
/// which a test must never assume.
///
/// [`TerminalAccess`]: ipe_runtime_rust::terminal_access::TerminalAccess
pub fn gate_terminal_decision(
    command: &'static str,
    shape: delivery::Shape,
    access: ipe_runtime_rust::terminal_access::TerminalAccess,
) -> Result<(), CliError> {
    if shape != delivery::Shape::Tui {
        return Ok(());
    }
    if let ipe_runtime_rust::terminal_access::TerminalAccess::Refused(reason) = access {
        return Err(CliError::Usage(text::msg::command_refusal(
            &command,
            &reason.text(),
        )));
    }
    Ok(())
}

/// What a run does with its session, resolved once the output root is known.
#[derive(Debug)]
pub enum SessionPlan {
    /// Build the app and run it with this session env.
    Run(SessionEnv),
    /// Show this plain trace: nothing is built and nothing re-runs.
    ShowTrace(TraceFile),
}

/// A plain trace to show, typed by who named its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceFile {
    /// The trace the user named on `--replay`: a final link is followed.
    Named(PathBuf),
    /// The trace `--record` wrote in the claimed output directory: never followed.
    Recorded(PathBuf),
}

impl TraceFile {
    /// The trace's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Named(path) | Self::Recorded(path) => path,
        }
    }
}

/// Resolve what a run does with its session, once the output root is known.
///
/// `--replay` folds a typed log or shows a plain trace (`.ipelog`) — the only
/// reader of a trace-only session. With no path it takes the typed log
/// `--record` wrote, else the trace beside it. The log must exist as a regular
/// file before anything is built, so a missing log is refused up front; the
/// runtime reads a typed log through its own capped, fail-closed decoder, and
/// [`show_session_trace`] reads a trace through the capped reader.
///
/// # Errors
/// [`CliError::Usage`] when the replay log is missing or not a file; the
/// output-root errors of claiming the log path.
pub fn resolve_session_plan(
    session: &cli_args::SessionMode,
    output: &OutputRoot,
) -> Result<SessionPlan, CliError> {
    match session {
        cli_args::SessionMode::Live => Ok(SessionPlan::Run(SessionEnv::Live)),
        cli_args::SessionMode::Record => Ok(SessionPlan::Run(SessionEnv::Record(
            output.claim()?.path_to(RECORD_LOG_FILE)?.path(),
        ))),
        cli_args::SessionMode::Replay(Some(explicit)) => replay_plan(PathBuf::from(explicit)),
        cli_args::SessionMode::Replay(None) => {
            let owned = output.claim()?;
            let typed = owned.path_to(typed_log_file())?.path();
            if is_regular_file(&typed) {
                return Ok(SessionPlan::Run(SessionEnv::Replay(typed)));
            }
            let trace = owned.path_to(RECORD_LOG_FILE)?.path();
            if is_regular_file(&trace) {
                return Ok(SessionPlan::ShowTrace(TraceFile::Recorded(trace)));
            }
            Err(CliError::Usage(text::msg::replay_no_default_log(
                &typed.display(),
                &trace.display(),
            )))
        }
    }
}

/// The plan for the log a user named: a trace is shown, any other log folded.
///
/// # Errors
/// [`CliError::Usage`] naming the path and how to record a log, unless it
/// is a regular file.
pub fn replay_plan(path: PathBuf) -> Result<SessionPlan, CliError> {
    if !is_regular_file(&path) {
        return Err(CliError::Usage(text::msg::replay_log_missing(
            &path.display(),
        )));
    }
    if is_session_trace(&path) {
        Ok(SessionPlan::ShowTrace(TraceFile::Named(path)))
    } else {
        Ok(SessionPlan::Run(SessionEnv::Replay(path)))
    }
}

/// `true` when `path` names a regular file (following a symlink the user named).
fn is_regular_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

/// `true` when `path` has the plain trace's extension, the one `--record` writes.
#[must_use]
pub fn is_session_trace(path: &Path) -> bool {
    path.extension() == Path::new(RECORD_LOG_FILE).extension()
}

/// The line that labels a shown trace, so it is never mistaken for a replay.
const TRACE_LABEL: &str = "trace (not a replay — shown as recorded, nothing re-runs)";

/// One trace line made safe for any terminal, or `None` when nothing is left.
///
/// Delegates to [`style::TerminalLine`]: every escape sequence (CSI, OSC and
/// the rest) is dropped whole, then every remaining control character — C0,
/// `DEL` and C1 — and every denied format character, tab and newline
/// included, so the output carries none, whatever the stream is.
fn terminal_safe_line(body: &str) -> Option<String> {
    let plain = style::TerminalLine::sanitize(body);
    (!plain.is_empty()).then(|| format!("{plain}\n"))
}

/// Render a recorded trace read from `path`: the label, then one step per line.
///
/// Pure. The trace is untrusted — handed over, planted or hand-edited — so every
/// line, the label's path included, is stripped of control characters here,
/// independently of the strip the recorder applies when it writes.
#[must_use]
pub fn render_session_trace(path: &Path, text: &str) -> String {
    let mut out =
        terminal_safe_line(&format!("{TRACE_LABEL}: {}", path.display())).unwrap_or_default();
    for step in text.lines().filter_map(terminal_safe_line) {
        out.push_str(&step);
    }
    out
}

/// Read `trace` whole and render it sanitised.
///
/// # Errors
/// [`CliError::FileTooLarge`] past [`io_bounded::SESSION_TRACE_READ_CAP`];
/// [`CliError::SourceRefused`] for a recorded trace that is a link or for any
/// trace that is not a regular file; [`CliError::Io`] when the trace cannot be
/// read or is not UTF-8 (kind `InvalidData`).
pub fn load_session_trace(trace: &TraceFile) -> Result<String, CliError> {
    let text = match trace {
        TraceFile::Named(path) => io_bounded::read_user_named(
            crate::PathRole::NamedInput,
            path,
            io_bounded::SESSION_TRACE_CAP,
        )?,
        TraceFile::Recorded(path) => io_bounded::read_leaf_capped(
            crate::PathRole::BuildOutput,
            path,
            io_bounded::SESSION_TRACE_READ_CAP,
        )?,
    };
    Ok(render_session_trace(trace.path(), &text))
}

/// Print `trace` to stdout, sanitised.
///
/// The read is capped and whole: an oversized or non-UTF-8 trace is refused
/// before anything is printed.
///
/// # Errors
/// As [`load_session_trace`]; [`CliError::Io`] when stdout cannot be written.
pub fn show_session_trace(trace: &TraceFile) -> Result<(), CliError> {
    use std::io::Write as _;
    let rendered = load_session_trace(trace)?;
    let mut stdout = crate::progress::Door::Stdout;
    stdout
        .write_all(rendered.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|source| {
            CliError::io(
                crate::PathRole::Stream,
                std::path::Path::new("<stdout>"),
                source,
            )
        })
}

/// `ipe dev run [<dir>]` — compile a program and run the resulting binary.
///
/// One-shot build + run: compiles the entry to `out_dir` (same routing as
/// [`run_build`]), then invokes `cargo build` on the emitted project and
/// execs the resulting `ipe-app` binary, forwarding any arguments supplied
/// after `--` and propagating the binary's exit code.
///
/// Build failures (ipe compile step or cargo build step) surface as
/// [`CliError`] and print to stderr via the normal error path. The binary
/// exec step replaces the current process (Unix) or propagates the child's
/// exit code (all platforms) so the caller sees it as `ipe dev run`'s own exit.
pub fn run_run(rest: &[String]) -> Result<(), CliError> {
    // First, infallible format pass before the body's fallible parse, so a parse
    // error honours the requested machine surface (see [`run_build`]).
    let format = cli_args::peek_output_format(rest);
    run_run_body(rest).map_err(|e| {
        if format == cli_args::OutputFormat::Human {
            e
        } else {
            emit_machine_error(format, Verb::DEV_RUN.name(), &e)
        }
    })
}

/// Inner implementation of `run_run`, unaware of JSON formatting.
///
/// Parse the argument tail into a typed [`cli_args::RunArgs`], then run it.
pub fn run_run_body(rest: &[String]) -> Result<(), CliError> {
    let args = cli_args::parse_run(rest)?;
    run_run_with_args(args)
}

/// Execute a fully-parsed `ipe dev run`: compile → cargo build → exec, with no
/// capability check and no jail.
///
/// With `--record`, `IPE_DEBUGGER_RECORD` is injected into the executed child
/// so the runtime dumps the session's trace and typed log into the output root
/// on exit; with `--replay`, `IPE_DEBUGGER_REPLAY` names the typed log the child
/// re-folds instead of running live, and a plain trace is shown sanitised
/// without building anything.
// A linear pipeline (compile → cargo build → exec); the steps share enough
// locals that splitting reads worse than the whole.
#[allow(clippy::too_many_lines)]
pub fn run_run_with_args(args: cli_args::RunArgs) -> Result<(), CliError> {
    let output_format = args.format;
    // A recording or replaying run compiles the debugger in unconditionally:
    // the runtime recorder, its log dump and its replay are all
    // `#[cfg(feature = "debugger")]`, so without the feature a record would
    // silently produce no log and a replay would silently run the app live.
    let session = args.session;
    let debugger = args.debugger || !session.is_live();
    let bin_args = args.bin_args;
    let cli_layer = args.static_layer;
    // The parsed `--target` (`--target wasi` selects the co-located WASI
    // module the embedded wasmtime path runs; `--target wasm` was refused at
    // parse).
    let target_flag = args.target;

    // --- Step 1: ipe compile → emit the Rust project ---
    let root = build_root(args.entry.as_deref(), Verb::DEV_RUN)?;
    // Human-friendly progress: the fetch, inference and compile+emit below are
    // otherwise silent, so the banner and the running step come first. On a
    // terminal only (piped / CI output stays clean); to stderr, so stdout
    // carries only the program's own output. The cargo build that follows
    // streams its own progress; the exec that ends `ipe dev run` leaves no room
    // for a settled "done" line, so the run just starts producing the program's
    // output. Suppressed when `--quiet` is set.
    let show_progress = !args.quiet && crate::progress::Door::Stderr.is_terminal();
    if show_progress {
        announce_step(
            "building",
            build_label(args.entry.as_deref(), &root.manifest().name),
        );
    }
    super::fetch_locked(&root, super::FetchingCommand::DevRun)?;

    let wants_static = cli_layer.static_build == Some(true);

    // Static-flag contradictions (--cfree + C-requiring allocator,
    // --target without --static, talc-without-arena) are pure over the CLI +
    // env + manifest layers and touch no source. Resolving here — before any
    // module is read — ensures a refused run produces no artifact and touches
    // nothing.
    let static_plan = resolve_static_plan(cli_layer, root.manifest(), output_format)?;

    let held = HeldBuild::read(root)?;
    let manifest = held.root().manifest();

    // Resolve the delivery grammar (shape cross-check, runtime/host, `--static`
    // gate) against the shape `main` pins — same as `ipe dev build`. A webview-native
    // `web desktop` drives the emit host below.
    let delivery = resolve_delivery(
        &held.declared()?,
        &args.delivery,
        args.entry.as_deref(),
        wants_static,
        Verb::DEV_RUN.name(),
        admit_dev_run,
    )?;
    refuse_client_host_run(delivery)?;

    // A Tui app with no interactive terminal is refused right here — before
    // any compile or cargo work — rather than building fully and only then
    // failing on the raw-mode syscall inside the built binary.
    gate_terminal(Verb::DEV_RUN.name(), delivery.shape())?;

    // A `web client` delivery derives the browser target, and `ipe dev run`
    // then builds and bundles it (no native binary to exec). `--target wasi`
    // selects the co-located WASI module, which `ipe dev run` EXECUTES under
    // embedded wasmtime. Any other delivery stays native.
    let compile_target = dev_compile_target(
        delivery,
        target_flag,
        build_plan::env_target()?,
        manifest.wasm.implies_wasm_target(),
    )
    .map_err(|refusal| refusal.into_cli(Verb::DEV_RUN))?;
    let wasm_target = compile_target.is_wasm();

    // A served `web client` bundle reads its port once, here, before any build:
    // a malformed `IPE_WEB_PORT` refuses the run with no wasted work.
    let client_port = match compile_target {
        CompileTarget::WasmClient => Some(crate::loopback_http::bundle_listen_port(
            ipe_runtime_rust::env_registry::web::WEB_PORT.read(),
        )?),
        CompileTarget::Native | CompileTarget::WasmWasi => None,
    };

    // A session over a shape or target with no recordable update loop is
    // refused before any build work.
    if let Some(flag) = session.flag() {
        gate_session(flag, delivery.shape(), compile_target)?;
    }

    // Fail closed unless the delivery runtime and the compile target agree — the
    // `(engine, triple)` validity matrix is the single live gate — so the
    // wasm-keyed native-deny backstops are never skipped for a sandboxed client
    // that slipped through as a native run.
    let (engine, triple) = compile_target.engine_triple();
    delivery
        .admit_triple(engine, triple)
        .map_err(|e| CliError::Usage(text::msg::command_refusal(&Verb::DEV_RUN, &e)))?;

    // `ipe dev run --target wasi` EXECUTES the emitted module under embedded
    // wasmtime; fail closed BEFORE any emit or build when no engine is linked
    // (the `wasi_run` feature is off), so a `wasi_run`-less `ipe` returns a typed
    // refusal naming the feature with NO wasted work — never a panic, never a
    // silent native fallback. Ordered AFTER `admit_triple` so a non-viable shape
    // (Tea/Server/Web) is still refused at resolve first (the run path never
    // opens a looser door than build).
    if matches!(compile_target, CompileTarget::WasmWasi) {
        wasi_run::ensure_available()?;
    }

    if let Some(flag) = session.flag() {
        gate_session_ffi(flag, held.ffi_presence())?;
    }

    // Resolved after every program refusal above. The session log lands in the
    // ipe-owned output root, never beside sources; a shown trace ends the run
    // here, before any toolchain check or build — nothing re-runs.
    let output = resolve_output_root(args.out.as_deref(), manifest)?;
    let session_env = match resolve_session_plan(&session, &output)? {
        SessionPlan::Run(env) => env,
        SessionPlan::ShowTrace(trace) => return show_session_trace(&trace),
    };

    // The dependency model (native OR wasm) needs no vendored tree — the runtime
    // is a path dependency. Only a dep-model-OFF build vendors the source subtree.
    let runtime_emit = RuntimeEmit::from_env()?;
    // `ipe dev run` is a DEVELOPMENT execution, so `Debug.*` is allowed
    // (production = false).
    let options = BuildOptions {
        static_plan,
        target: compile_target.ir_target(),
        intent: Verb::DEV_RUN.intent(),
        runtime_emit,
        // `ipe dev run` builds and executes; it never tree-shakes the vendored tree
        // (only `ipe release eject` does).
        tree_shake_vendored: false,
        debugger,
        // `ipe dev run` never emits appearance hot-swap scaffolding — that is a
        // `ipe dev watch`-only dev affordance.
        hot_appearance: false,
        // A developer build links the runtime its environment names.
        runtime_origin: runtime_embed::RuntimeOrigin::Developer,
    };
    let runtime = RuntimeSource::resolve(
        options.runtime_origin,
        args.runtime.as_deref().map(Path::new),
        RuntimeRemedy::WithRuntimeFlag,
    )?;

    // Fail closed before emitting: `ipe dev run` shells out to cargo to build the
    // emitted project, so a missing toolchain is a clear root-cause error now,
    // not an opaque OS spawn error after the (wasted) compile. The wasm branch
    // delegates to `bundle_wasm`, which resolves cargo itself, so only the
    // native branch resolves here — the resolved path is reused for its build.
    let native_cargo = if wasm_target {
        None
    } else {
        Some(toolchain::require_cargo(toolchain::ToolIntent::Run)?)
    };

    let rust_area = output.area(&[OutputArea::Rust]);

    // Nothing is created in the Rust area until the emit writes its crate.
    let out_dir = rust_area.path()?;

    // A webview-native `web desktop` delivery links the system webview and
    // selects the webview executor; every other delivery is served.
    let crate_dir = held.emit(
        &EmitTarget::Area(rust_area),
        &runtime,
        &options,
        delivery.host_intent(),
    )?;

    // Post-emit routing per compile target:
    //   * WasmClient — produce the bundle (same step as `ipe dev build web
    //     client`) and serve it on loopback until stopped.
    //   * WasmWasi — build the `wasm32-wasip1` module (THE SEAL, via the SAME
    //     `bundle_wasi` build path `ipe dev build --target wasi` uses) and then
    //     EXECUTE it under embedded wasmtime with the dev ambient context.
    //   * Native — fall through to the cargo build + exec below.
    match compile_target {
        CompileTarget::WasmClient => {
            // `client_port` is `Some` on this branch: it was read before the
            // build. The fallback reads it again rather than unwrapping, so the
            // refusal stays typed even if the branch invariant ever changes.
            let port = match client_port {
                Some(port) => port,
                None => crate::loopback_http::bundle_listen_port(
                    ipe_runtime_rust::env_registry::web::WEB_PORT.read(),
                )?,
            };
            return serve_client_bundle(crate_dir.dir(), output, manifest, port);
        }
        CompileTarget::WasmWasi => {
            // The `wasi_run` feature gate already fired before emit (above), so
            // reaching here means the embedded engine is linked. Build the module
            // first — a green build is THE SEAL (ipe-accepts ⇒ cargo-builds for
            // the target) — then run it.
            let module = bundle_wasi(crate_dir.dir(), BuildPosture::Dev)?;
            let working_tree = std::env::current_dir().map_err(|e| CliError::Io {
                role: crate::PathRole::WorkingDir,
                path: PathBuf::from("."),
                source: e,
            })?;
            // `module` is the exact path cargo reported writing (captured from
            // the build's JSON artifact stream), so the executor loads precisely
            // the module the build produced regardless of a relocated
            // `CARGO_TARGET_DIR` or a divergent `cargo metadata`.
            let ctx = wasi_run::WasiCtx::dev_ambient();
            return wasi_run::run_wasi_module(&module, &ctx, &working_tree, &bin_args);
        }
        CompileTarget::Native => {}
    }

    // --- Step 2: cargo build the emitted project ---
    // CWD = the emitted crate dir, so the generated `.cargo/config.toml`
    // (`+crt-static` under a static plan) is discovered. The static plan
    // additionally selects the target triple explicitly — the config carries
    // only rustflags, never a `[build] target` pin.
    // `native_cargo` is `Some` on every path that reaches here: the wasm branch
    // returned above, and the native branch resolved cargo before emitting. The
    // fallback re-resolves rather than unwrapping so the toolchain error stays
    // typed even if the branch invariant ever changes.
    let cargo_bin = match native_cargo {
        Some(bin) => bin,
        None => toolchain::require_cargo(toolchain::ToolIntent::Run)?,
    };
    let runtime_context = if matches!(runtime_emit, RuntimeEmit::Linked) && !wasm_target {
        Some(runtime_context_for_message())
    } else {
        None
    };
    let finish = NativeFinish::Dev;
    let target_dir = crate::target_dir::LinkableTargetDir::for_crate(
        cargo_bin.path(),
        finish.build_posture(),
        crate_dir.path(),
        None,
    )?;
    let build = FlooredBuild {
        cargo: &cargo_bin,
        crate_dir: &crate_dir,
        finish,
        target: static_plan
            .as_ref()
            .map_or(CargoTarget::Host, |plan| CargoTarget::Static(plan.triple)),
        target_dir: &target_dir,
        output: CargoOutput::Human(Verbosity::of_quiet(args.quiet)),
        what: crate::cargo_step::EMITTED_PROGRAM,
        runtime: runtime_context,
    };
    let artifacts = build.artifact_dir();
    if !args.quiet {
        announce_first_build(&artifacts, &target_dir, &crate_dir);
    }
    build.run()?;

    // --- Step 3: exec the emitted binary, forwarding args and exit code ---
    // The binary name is read from the emitted crate's `Cargo.toml` — the
    // same file cargo just built from, so there is ONE source of truth and
    // no independent re-derivation can drift. A manifest that names no plain
    // package name refuses, never guessing a default another build may own.
    // The binary is read from the build directory the build was handed, so a
    // `CARGO_TARGET_DIR` env or a `[build] target-dir` pin never sends the run
    // to a missing or stale binary.
    let bin_name = emitted_bin_filename(&out_dir)?;
    let bin = artifacts.join(&bin_name);

    // The binary runs with the developer's own permissions: `ipe dev` checks
    // no capabilities and runs no jail.
    #[cfg(unix)]
    {
        let mut cmd = std::process::Command::new(&bin);
        cmd.args(&bin_args);
        set_session_env(&mut cmd, &session_env);
        let err = ipe_runtime_rust::system::exec_naming(
            cmd,
            ipe_runtime_rust::system::NamedFds::default(),
        );
        Err(CliError::Io {
            role: crate::PathRole::BuildOutput,
            path: bin,
            source: err,
        })
    }
    #[cfg(not(unix))]
    {
        let mut cmd = std::process::Command::new(&bin);
        cmd.args(&bin_args);
        set_session_env(&mut cmd, &session_env);
        let status = crate::remote_ingest::run_inherited(
            cmd,
            crate::remote_ingest::InheritedRole::UserProgram,
            crate::remote_ingest::InheritedInput::Terminal,
        )
        .map_err(|e| CliError::Io {
            role: crate::PathRole::BuildOutput,
            path: bin,
            source: e.into(),
        })?;
        // Propagate the child's exit code.  `CliError` only models failure, so
        // a non-zero exit is surfaced as a usage-owned message; the caller
        // (main.rs) prints it to stderr and exits 1.
        if !status.success() {
            let code = status.code().unwrap_or(1);
            return Err(CliError::Usage(text::msg::program_exited(&bin_name, &code)));
        }
        Ok(())
    }
}

/// `ipe release run [<dir>|<artifact-dir>] [--out] [--runtime] [--target] [-- <args>...]`
/// — produce the release artifact, then run exactly the artifact the pipeline
/// returned, jailed.
///
/// Every run is confined: the embed-mode wrapper jails itself by
/// construction, and a bundle or a pure-native binary runs through
/// [`run_sandbox::exec_jailed`], which has no unconfined fallback. An argument
/// naming a built artifact directory (one holding `ipe-wrapper`) runs that
/// artifact as built: a bundle's profile is strictly parsed and verified
/// against the floor embedded in its app before the jailed exec.
///
/// # Errors
///
/// [`CliError::NoRunForm`] for a target with no run form; every
/// [`release_pipeline`] error; an incomplete or unverifiable artifact
/// directory; a jail refusal.
pub fn run_release_run(rest: &[String]) -> Result<(), CliError> {
    let args = cli_args::parse_release_run(rest)?;
    let output = match prebuilt_artifact_dir(args.build.entry.as_deref()) {
        Some(dir) if args.build_flags => {
            return Err(CliError::Usage(text::msg::release_run_artifact_flags(
                &dir.display(),
            )));
        }
        Some(dir) => prebuilt_artifact(dir)?,
        None => release_pipeline(&args.build, ReleasePurpose::Run)?,
    };
    let app_args: Vec<std::ffi::OsString> =
        args.app_args.iter().map(std::ffi::OsString::from).collect();
    run_release_output(output, args.build.entry.as_deref(), &app_args)
}

/// The built artifact directory `entry` names: a directory holding the
/// `ipe-wrapper` a native-bearing release lays out. A directory carrying a
/// project manifest is a project, never an artifact, whatever else it holds.
fn prebuilt_artifact_dir(entry: Option<&str>) -> Option<&Path> {
    let dir = Path::new(entry?);
    let present = |name: &str| std::fs::symlink_metadata(dir.join(name)).is_ok();
    let project = present(package_manifest::PACKAGE_IPE) || present(project::IPE_TOML);
    (!project && present(RELEASE_WRAPPER)).then_some(dir)
}

/// The wrapper's file name inside a release artifact directory.
const RELEASE_WRAPPER: &str = "ipe-wrapper";
/// The app's file name inside a release bundle.
const RELEASE_APP: &str = "ipe-app";
/// The jail profile's file name inside a release bundle.
const RELEASE_PROFILE: &str = "ipe.profile";

/// Classify a built artifact directory: a bundle when it carries an app and
/// a profile. A lone wrapper (an embed-mode build) refuses: its app and
/// profile are inside the wrapper, so nothing outside it can be verified, and
/// a file named `ipe-wrapper` is never executed on trust.
fn prebuilt_artifact(dir: &Path) -> Result<ReleaseOutput, CliError> {
    let present = |name: &str| std::fs::symlink_metadata(dir.join(name)).is_ok();
    let (app, profile) = (present(RELEASE_APP), present(RELEASE_PROFILE));
    match (app, profile) {
        (false, false) => Err(CliError::Usage(
            text::msg::release_run_wrapper_unverifiable(&dir.display()),
        )),
        (true, true) => Ok(ReleaseOutput::Bundle(dir.to_path_buf())),
        (true, false) | (false, true) => {
            let missing = if app { RELEASE_PROFILE } else { RELEASE_APP };
            Err(CliError::Usage(text::msg::release_run_bundle_incomplete(
                &dir.display(),
                &missing,
            )))
        }
    }
}

/// Run a release artifact, confined, with `app_args`.
///
/// The embed-mode wrapper the pipeline just built is executed with the app
/// arguments behind its `--`: it verifies its embedded profile against its
/// embedded floor and jails itself, failing closed. A bundle's app is read
/// once, verified against its profile, and those verified bytes run jailed; a
/// pure-native binary is jailed under the profile its consented capabilities
/// lower to. `dir` is the project dir as the user typed it, carried into any
/// remedy line.
fn run_release_output(
    output: ReleaseOutput,
    dir: Option<&str>,
    app_args: &[std::ffi::OsString],
) -> Result<(), CliError> {
    let working_tree = || {
        std::env::current_dir().map_err(|e| CliError::Io {
            role: crate::PathRole::WorkingDir,
            path: PathBuf::from("."),
            source: e,
        })
    };
    match output {
        ReleaseOutput::Distributable => {
            // The pipeline refuses every no-run target under `Run`; a
            // distributable here has nothing to execute.
            Err(CliError::NoRunForm {
                target: cli_args::NoRunTarget::Client,
            })
        }
        ReleaseOutput::Declared(released) => {
            // `release run` selects one declared delivery before it builds;
            // a declared set has no single program to run.
            let choices = released
                .iter()
                .map(|one| {
                    format!(
                        "  {}",
                        crate::delivery_set::Remedy::command(
                            Verb::RELEASE_RUN.name(),
                            dir,
                            &one.delivery().to_string(),
                        )
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            Err(CliError::ProjectRefused(text::msg::ships_several(
                &Verb::RELEASE_RUN,
                &choices,
            )))
        }
        ReleaseOutput::Embedded(wrapper) => exec_program(&wrapper, &wrapper_argv(app_args)),
        ReleaseOutput::Bundle(dir) => {
            let verified = run_sandbox::load_and_verify_artifact(
                &dir.join(RELEASE_PROFILE),
                &dir.join(RELEASE_APP),
            )?;
            let tree = working_tree()?;
            let tmp = run_sandbox::make_scoped_tmp()?;
            hand_ending_to_jail();
            Err(run_sandbox::exec_verified_jailed(
                &verified, tmp, &tree, app_args,
            ))
        }
        ReleaseOutput::PureNative { binary, profile } => {
            let tree = working_tree()?;
            let tmp = run_sandbox::make_scoped_tmp()?;
            hand_ending_to_jail();
            Err(run_sandbox::exec_jailed(
                &profile, tmp, &tree, &binary, app_args,
            ))
        }
    }
}

/// Hand how the CLI ends to the run jail about to start: it outlives the
/// jailed app to remove the run's scratch, then ends as the app ended.
fn hand_ending_to_jail() {
    #[cfg(unix)]
    crate::terminate::hand_ending_to_child();
}

/// The embed-mode wrapper's argv for `app_args`: every app argument sits
/// behind the wrapper's `--`, so none is read as a wrapper flag.
fn wrapper_argv(app_args: &[std::ffi::OsString]) -> Vec<std::ffi::OsString> {
    std::iter::once(std::ffi::OsString::from("--"))
        .chain(app_args.iter().cloned())
        .collect()
}

/// Execute `program` with `args`: replace this process on Unix, or wait for
/// it and carry its exit status elsewhere.
fn exec_program(program: &Path, args: &[std::ffi::OsString]) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args);
        let err = ipe_runtime_rust::system::exec_naming(
            cmd,
            ipe_runtime_rust::system::NamedFds::default(),
        );
        Err(CliError::Io {
            role: crate::PathRole::BuildOutput,
            path: program.to_path_buf(),
            source: err,
        })
    }
    #[cfg(not(unix))]
    {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args);
        let status = crate::remote_ingest::run_inherited(
            cmd,
            crate::remote_ingest::InheritedRole::UserProgram,
            crate::remote_ingest::InheritedInput::Terminal,
        )
        .map_err(|e| CliError::Io {
            role: crate::PathRole::BuildOutput,
            path: program.to_path_buf(),
            source: e.into(),
        })?;
        if !status.success() {
            return Err(CliError::Usage(text::msg::program_exited(
                &program.display(),
                &status.code().unwrap_or(1),
            )));
        }
        Ok(())
    }
}

/// Read the emitted crate identity from an emitted project's `Cargo.toml`.
///
/// The `[package] name` lets `ipe dev run` / `ipe release run` / `ipe test` locate the correct
/// built binary — cargo names the binary artifact after the crate, so this is
/// the per-project path-uniquified identity (`<friendly>-<hash>`), NOT the
/// user-facing friendly name. The name must be a quoted kebab-case package
/// name ([`ipe_backend_rust::CargoPackageName::parse`]) under `[package]`, so
/// it joins onto a target directory as one path component and is exactly the
/// bin name cargo builds without a `non_kebab_case_bins` warning. For a
/// user-facing artifact filename or message use [`friendly_artifact_name`], which never carries the hash.
///
/// # Errors
///
/// The read error for a manifest that is absent or past
/// [`crate::io_bounded::MANIFEST_READ_CAP`]; [`CliError::Usage`] when it names
/// no plain package name. Never a default name: in a shared target directory
/// a default would locate another program's binary.
pub fn emitted_bin_name(crate_dir: &Path) -> Result<String, CliError> {
    let manifest = crate_dir.join("Cargo.toml");
    let source = crate::io_bounded::read_named_in(
        crate::PathRole::BuildOutput,
        crate_dir,
        &["Cargo.toml"],
        crate::io_bounded::MANIFEST_CAP,
    )?;
    emitted_package_name(&source)
        .map(str::to_owned)
        .ok_or_else(|| {
            CliError::Usage(text::msg::emitted_crate_name_unreadable(
                &manifest.display(),
            ))
        })
}

/// The `[package] name` of an emitted `Cargo.toml`, when it is one quoted
/// kebab-case package name.
fn emitted_package_name(manifest: &str) -> Option<&str> {
    let plain = |value: &str| ipe_backend_rust::CargoPackageName::parse(value).is_ok();
    let mut in_package = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some(value) = line
            .strip_prefix("name")
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix('='))
        else {
            continue;
        };
        return value
            .trim()
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .filter(|v| plain(v));
    }
    None
}

/// The on-disk filename cargo gives the emitted crate's executable.
///
/// Ready to join onto a target-profile directory. It is [`emitted_bin_name`] (the crate
/// identity) plus the host's executable extension: `.exe` on Windows, empty
/// elsewhere. Locating the built artifact by the bare identity misses the file
/// on Windows, where cargo appends `.exe`; every caller that resolves a built
/// binary path uses this so the locate is host-correct on all targets.
///
/// # Errors
///
/// As [`emitted_bin_name`].
pub fn emitted_bin_filename(crate_dir: &Path) -> Result<String, CliError> {
    Ok(format!(
        "{}{}",
        emitted_bin_name(crate_dir)?,
        std::env::consts::EXE_SUFFIX
    ))
}

/// The user-facing artifact name for a project — the plain (sanitized) friendly
/// name, NEVER carrying the crate-identity hash. Used for a distributed artifact
/// filename or a "built X" message, so the hash the emitted crate uses to own a
/// unique shared-target slot stays internal. Handed no manifest, it is the
/// default emitted name, `"ipe-app"`.
fn friendly_artifact_name(manifest: Option<&project::ProjectManifest>) -> String {
    manifest.map_or_else(
        || ipe_backend_rust::SINGLE_FILE_CRATE_NAME.to_owned(),
        |m| ipe_backend_rust::sanitize_cargo_name(m.name.as_str()),
    )
}

/// The delivered artifact FILE name: the friendly name plus the platform
/// executable suffix (`.exe` on Windows), so a copied `out/bin/<name>` or a
/// released binary is runnable on the host that built it. Mirrors
/// `emitted_bin_filename`'s suffix rule from the one `EXE_SUFFIX` source, so the
/// located source file and the delivered file agree by construction rather than
/// only on Unix — where the suffix is empty and the omission is invisible.
fn friendly_artifact_filename(manifest: Option<&project::ProjectManifest>) -> String {
    format!(
        "{}{}",
        friendly_artifact_name(manifest),
        std::env::consts::EXE_SUFFIX
    )
}

/// `ipe explain` has been folded into `ipe doc`.
///
/// Invoking `ipe explain` emits a pointer to `ipe doc` and returns a usage
/// error so the dispatcher shows the `ipe doc` help page. The command is no
/// longer advertised; the COMMANDS registry entry was removed.
pub const fn run_explain(_rest: &[String]) -> Result<(), CliError> {
    Err(CliError::Usage(text::msg::explain_moved()))
}

// ===========================================================================
// `explain` — code index, lookup, and did-you-mean
// ===========================================================================

/// The one-line-per-code index: `<CODE>  <title>\n`, in taxonomy order.
#[must_use]
pub fn code_index() -> String {
    let mut s = String::new();
    for &c in ALL_CODES {
        s.push_str(c.as_str());
        s.push_str("  ");
        s.push_str(title(c));
        s.push('\n');
    }
    s
}

/// Resolve a (case-insensitive) code string to its embedded explain page.
///
/// The input is trimmed and upper-cased before matching, so `ipe-t0001` and
/// `IPE-T0001` both resolve.
///
/// # Errors
/// Returns [`CliError::UnknownCode`] (carrying a deterministic did-you-mean
/// list) when the string is not a taxonomy code.
pub fn explain_lookup(input: &str) -> Result<&'static str, CliError> {
    let canonical = input.trim();
    for &c in ALL_CODES {
        if c.as_str().eq_ignore_ascii_case(canonical) {
            // `explain_page` is `Some` for every `ALL_CODES` member; the `None`
            // arm is surfaced as a typed error rather than a panic.
            return explain_page(c).map_or_else(
                || {
                    Err(CliError::UnknownCode {
                        input: input.trim().to_owned(),
                        suggestions: Vec::new(),
                    })
                },
                Ok,
            );
        }
    }
    Err(CliError::UnknownCode {
        input: input.trim().to_owned(),
        suggestions: did_you_mean_codes(canonical),
    })
}

/// The names in `universe` the shared ranker finds near `attempted`, best
/// first, at most `cap`.
///
/// An attempt the ranker refuses (blank, oversized, or carrying a control
/// character) gets no guess, and neither does a name past the threshold.
fn ranked_names(
    attempted: &str,
    universe: impl IntoIterator<Item = &'static str>,
    cap: NonZeroU8,
) -> Vec<&'static str> {
    ranked_targets(
        attempted,
        universe.into_iter().map(|name| (name, name)),
        cap,
    )
}

/// [`ranked_names`] over `(spelling, target)` pairs: the targets whose nearest
/// spelling the ranker finds near `attempted`.
fn ranked_targets(
    attempted: &str,
    universe: impl IntoIterator<Item = (&'static str, &'static str)>,
    cap: NonZeroU8,
) -> Vec<&'static str> {
    let Ok(query) = suggest::Query::parse(attempted, suggest::Shape::Flat) else {
        return Vec::new();
    };
    let spellings = universe
        .into_iter()
        .map(|(text, target)| suggest::Spelling { text, target });
    let policy = suggest::Policy {
        cap: suggest::Cap::new(cap),
        threshold: suggest::Threshold::Relative,
    };
    suggest::rank(&query, spellings, policy)
        .hits
        .into_iter()
        .map(suggest::Hit::into_target)
        .collect()
}

/// The invocation (the words after `ipe`) nearest `attempted` — the "maybe
/// ...?" hint for a mistyped command, grouped verbs included (`dev build`).
/// `None` when nothing is close enough, so a wildly different token gets only
/// the help screen, not a misleading guess. A former command name
/// ([`help::RETIRED_SPELLINGS`]) is answered with its replacement exactly.
pub fn nearest_command(attempted: &str) -> Option<&'static str> {
    help::RETIRED_SPELLINGS
        .iter()
        .find(|(old, _)| *old == attempted)
        .map(|&(_, new)| new)
        .or_else(|| {
            ranked_targets(attempted, help::command_spellings(), NonZeroU8::MIN)
                .into_iter()
                .next()
        })
}

/// The verb of `group` nearest `attempted` — the "maybe `ipe dev run`?" hint
/// after a mistyped group verb. `None` when nothing is close enough, or when
/// `group` is not a known group.
pub fn nearest_group_member(group: &str, attempted: &str) -> Option<&'static str> {
    let members = help::group_members(group)?;
    ranked_names(attempted, members, NonZeroU8::MIN)
        .into_iter()
        .next()
}

/// The known codes nearest `input`, best first, at most three. Deterministic.
pub fn did_you_mean_codes(input: &str) -> Vec<&'static str> {
    ranked_names(
        input,
        ALL_CODES.iter().map(|c| c.as_str()),
        NonZeroU8::MIN.saturating_add(2),
    )
}

// ===========================================================================
// `capabilities` — report / verify a program's inferred capability set
// ===========================================================================

/// The whole set of security capabilities a program discloses: the kernel-derived
/// set [`ipe_lower::program_capabilities`] infers from the lowered program, PLUS
/// [`ipe_ir::Capability::CustomElement`] whenever the program constructs any
/// `customElement` handle.
///
/// The custom-element axis is derived from the SAME walk emission serves from —
/// [`ipe_canon::custom_element_gate::collect_widget_files`] over the pre-DCE
/// `linked` module — so the served-asset set and the disclosed-capability set are
/// one set by construction. A handle that is constructed but never mounted (and
/// so lowers to a capability-free leaf that DCE may drop) still ships its browser
/// JS through the emitted `widget_assets::register`, and this derivation discloses
/// it regardless of the lowered program's reachability. `collect_widget_files`
/// walks the whole linked program, so a handle constructed in an imported module
/// is disclosed transitively.
///
/// This is the single inference point every capability consumer routes through —
/// the report, the declared-set verify, package inference, and index admission —
/// so none of them can disclose a different set than the emitter serves.
pub fn capabilities_including_served_widgets(
    db: &dyn ipe_db::Db,
    root: ipe_db::SourceRoot,
    entry_file: ipe_db::SourceFile,
    program: &ipe_ir::Program,
) -> std::collections::BTreeSet<ipe_ir::Capability> {
    // The guard drops at the end of the statement, before the widget walk
    // re-enters the database.
    let mut caps = ipe_lower::program_capabilities(program, &ipe_db::Db::interner(db).lock());
    if program_constructs_a_widget(db, root, entry_file) {
        caps.insert(ipe_ir::Capability::CustomElement);
    }
    caps
}

/// True when the linked program constructs at least one `customElement` handle —
/// i.e. the emitter serves at least one widget asset for it. Reuses the exact
/// [`ipe_canon::custom_element_gate::collect_widget_files`] walk emission uses, so
/// the serve decision and this disclose decision are the same decision.
///
/// A program whose linking fails has no served widget (nothing is emitted), so a
/// link failure conservatively contributes no widget disclosure here; the failing
/// pipeline surfaces its own diagnostic through the caller's own lowering.
pub fn program_constructs_a_widget(
    db: &dyn ipe_db::Db,
    root: ipe_db::SourceRoot,
    entry_file: ipe_db::SourceFile,
) -> bool {
    ipe_db::linked_program(db, root, entry_file)
        .as_ref()
        .is_ok_and(|linked| {
            !ipe_canon::custom_element_gate::collect_widget_files(&linked.module).is_empty()
        })
}

/// The salsa inputs one analysis needs: the owning database, the whole-program
/// source root, and the entry module's [`ipe_db::SourceFile`] handle — the
/// product of sibling discovery + compiled-source stdlib injection shared by
/// every single-entry analysis path.
pub struct SourceGraph {
    pub(crate) db: ipe_db::IpeDatabase,
    pub(crate) source_root: ipe_db::SourceRoot,
    pub(crate) entry_file: ipe_db::SourceFile,
    /// The whole module set (path → (file, src)) — every module a diagnostic
    /// span may index into, so a rejecting query can be framed against the
    /// source that OWNS the span rather than the entry file (the caret bug).
    sources: BTreeMap<Vec<String>, (PathBuf, String)>,
    /// The entry module's dotted path — its `(file, src)` is the fallback frame
    /// for a homeless / dummy-span diagnostic.
    entry_module_path: Vec<String>,
    /// The path the entry module's text was read from, taken from `sources`
    /// when the graph is built: a graph whose entry has no source is not built.
    entry_path: PathBuf,
    /// The directories the project's modules were read from, in search order.
    looked_in: ipe_diagnostics::LookedIn,
    /// What the entry is to the project's builds ([`ProjectRoot::entry_role`]).
    role: ipe_db::EntryRole,
}

impl SourceGraph {
    /// The path the entry module's text was read from, which its diagnostics blame.
    #[must_use]
    pub fn entry_path(&self) -> &Path {
        &self.entry_path
    }

    /// Run the per-module canonicalisation blame loop, then map a rejecting
    /// query's [`ipe_db::PipelineError`] to the source file that OWNS it — the SAME
    /// attribution the build path uses (`attribute_canon_errors` +
    /// `attribute_post_link_error`), so `ipe check types` and every other analysis
    /// surface frame a given diagnostic against the identical source as
    /// `ipe dev build`.
    ///
    /// A canon error (e.g. IPE-N0020) surfaces from the blame loop already
    /// framed against its own module; only a post-link error reaches the
    /// `run_query` closure, where a type-checker error's typed home (or, for a
    /// homeless link or lowering error, the byte-offset heuristic over the
    /// linked program) selects the owning source.
    ///
    /// # Errors
    /// [`CliError::Pipeline`] carrying the first compiler diagnostic; the query
    /// closure's own error otherwise.
    pub fn run_attributed<T>(
        &self,
        blame_path: &Path,
        run_query: impl FnOnce(
            &ipe_db::IpeDatabase,
            ipe_db::SourceRoot,
            ipe_db::SourceFile,
        ) -> Result<T, ipe_db::PipelineError>,
    ) -> Result<T, CliError> {
        attribute_canon_errors(
            &self.db,
            self.source_root,
            &self.sources,
            self.entry_file,
            blame_path,
            &self.looked_in,
        )?;
        run_query(&self.db, self.source_root, self.entry_file).map_err(|err| {
            // Canon succeeded, so the linked program exists; use it for the
            // byte-offset fallback when a link or lowering error's home is
            // empty. A link failure here (no linked program) frames against the
            // entry file.
            let entry = self
                .sources
                .get(&self.entry_module_path)
                .cloned()
                .unwrap_or_else(|| (blame_path.to_path_buf(), String::new()));
            let interner = ipe_db::Db::interner(&self.db).clone();
            let home_to_source = home_to_source_map(&interner, &self.sources);
            match (
                ipe_db::linked_program(&self.db, self.source_root, self.entry_file),
                err,
            ) {
                (Ok(linked), err) => {
                    attribute_post_link_error(&linked.module, &home_to_source, &entry, err)
                }
                (Err(_), ipe_db::PipelineError::Infer(infer)) => {
                    frame_infer_error(&home_to_source, &entry, infer)
                }
                (Err(link_diag), ipe_db::PipelineError::Lower(diag, home)) => {
                    // A link error has no linked program to scan; frame the
                    // ORIGINAL query diagnostic (not the link error) against the
                    // home module if known, else the entry file.
                    let (file, src) = if home.is_empty() {
                        entry
                    } else {
                        home_to_source.get(&home).cloned().unwrap_or(entry)
                    };
                    // `link_diag` is discarded: the query's own diagnostic is the
                    // one the user asked about; a link error would already have
                    // surfaced from the canon blame loop or a build.
                    let _ = link_diag;
                    CliError::Pipeline {
                        file,
                        src,
                        diag: Box::new(diag),
                    }
                }
            }
        })
    }
}

/// The program's resolved capability sets, admitted by every trust-boundary
/// consent gate.
///
/// The one constructor is [`consent_on`]: it resolves (infers) the
/// capability set exactly once and runs the `.Unsafe`, web, and native-crossing
/// gates over that single value. Every downstream consumer — the release
/// floor and profile, the release jail — takes this witness, so none of them
/// re-infers, and none is reachable without consent.
pub struct ConsentedCapabilities {
    resolved: run_sandbox::ResolvedCapabilities,
}

impl ConsentedCapabilities {
    /// A witness over `resolved` with no consent gate run, for a test that
    /// needs a release posture without a project to infer.
    #[cfg(test)]
    pub(crate) const fn admitted(resolved: run_sandbox::ResolvedCapabilities) -> Self {
        Self { resolved }
    }

    /// The inferred and declared sets the consent gates admitted.
    #[must_use]
    pub const fn resolved(&self) -> &run_sandbox::ResolvedCapabilities {
        &self.resolved
    }
}

/// A release every consent gate admitted, with the one front end it was judged on.
///
/// The one constructor is [`consent_on`]: the front end is opened over the
/// sources `held` read, the capabilities are inferred on it, and the gates
/// admit them. [`Self::emit`] compiles from that same database, so the
/// program a release consented to is, by construction, the program it emits;
/// no second front end is opened for it.
pub struct JudgedRelease<'h> {
    held: &'h HeldBuild,
    front: PackageFrontEnd,
    consented: ConsentedCapabilities,
}

impl<'h> JudgedRelease<'h> {
    /// The held build the consent gates judged.
    #[must_use]
    pub const fn held(&self) -> &'h HeldBuild {
        self.held
    }

    /// The capabilities the consent gates admitted.
    #[must_use]
    pub const fn consented(&self) -> &ConsentedCapabilities {
        &self.consented
    }

    /// Emit the judged program into `out` for `host`, from the front end consent judged.
    ///
    /// # Errors
    /// As [`build_root_into`].
    pub fn emit(
        &self,
        out: OutTarget<'_>,
        runtime: &RuntimeSource,
        options: &BuildOptions,
        host: HostIntent,
    ) -> Result<EmittedCrate, CliError> {
        build_held_into(self.held, &self.front, out, runtime, options, host)
    }
}

#[cfg(test)]
impl<'h> JudgedRelease<'h> {
    /// A release over `held` admitting `resolved` with no gate run, for a test.
    pub fn admitted(held: &'h HeldBuild, resolved: run_sandbox::ResolvedCapabilities) -> Self {
        Self {
            held,
            front: PackageFrontEnd::cold(held.sources()),
            consented: ConsentedCapabilities::admitted(resolved),
        }
    }
}

/// Judge the release of `held` on a fresh front end over the modules it read.
///
/// # Errors
/// As [`consent_on`].
pub fn consent_to_capabilities(held: &HeldBuild) -> Result<JudgedRelease<'_>, CliError> {
    consent_on(held, ipe_db::IpeDatabase::new)
}

/// Resolve the program's capabilities once and pass them through every
/// trust-boundary consent gate of `ipe release`.
///
/// The gates run in order: the `.Unsafe` acknowledgment, then the
/// app-boundary web consent, then the app-boundary native-crossing consent.
/// All three judge the SAME resolved value, and the value is released only
/// once all three admit it.
///
/// The front end is opened here, on the database `open_db` yields, over the
/// modules `held` read, the ones the emit compiles: a caller picks the
/// database, never the sources. Inference runs on it and every scan runs over
/// the same read.
///
/// # Errors
/// The first gate refusal (`IPE-S0001` / `IPE-S0002` / `IPE-S0003`); the
/// capability-resolution errors it composes.
pub fn consent_on(
    held: &HeldBuild,
    open_db: impl FnOnce() -> ipe_db::IpeDatabase,
) -> Result<JudgedRelease<'_>, CliError> {
    let manifest = held.root().manifest();
    let front = PackageFrontEnd::over(held.sources(), open_db());
    let resolved = run_sandbox::resolve_for_run(manifest, &front)?;
    acknowledge_unsafe_imports(&resolved, manifest, held)?;
    gate_web_consent(&resolved, manifest, held)?;
    gate_native_ffi_consent(&resolved, manifest, held)?;
    Ok(JudgedRelease {
        held,
        front,
        consented: ConsentedCapabilities { resolved },
    })
}

/// The acknowledgment gate for `Ipe.<M>.Unsafe` escape-hatch imports.
///
/// Judges the program's resolved capabilities, and — only when the disclosed
/// `unsafe` capability is present — surfaces the risk and requires consent
/// (the `accepts = [ Unsafe ]` manifest field, or an interactive
/// `y`). A non-interactive build without pre-acceptance fails closed
/// (`IPE-S0001`); it never blocks on a prompt. A program with no `.Unsafe` import is untouched.
///
/// # Errors
/// [`CliError::Usage`] (`IPE-S0001`) when consent is required but absent.
fn acknowledge_unsafe_imports(
    resolved: &run_sandbox::ResolvedCapabilities,
    manifest: &project::ProjectManifest,
    held: &HeldBuild,
) -> Result<(), CliError> {
    // Short-circuit before any scan when the disclosed capability is absent —
    // the safe path does no work at all.
    if !resolved.inferred.contains(&ipe_ir::Capability::Unsafe) {
        return Ok(());
    }
    let scanned = own_sources(held);
    let via =
        unsafe_ack::unsafe_modules_in_sources(scanned.iter().map(|(module, src)| (module, *src)));
    let manifest_accept = &manifest.capabilities_accept;
    let mut stdin = std::io::stdin().lock();
    let mut stderr = crate::progress::Door::Stderr;
    unsafe_ack::gate(
        &resolved.inferred,
        manifest_accept,
        &via,
        unsafe_ack::is_interactive(),
        &mut stdin,
        &mut stderr,
    )
}

/// The app-boundary web-capability consent gate, invoked right after the
/// `.Unsafe` acknowledgment.
///
/// Judges the program's resolved capabilities; if
/// any disclosed `js-port:<axis>` web capability is present, it demands that the
/// top-level app's `[capabilities] accept` set grant it. An ungranted (or
/// un-attributable) web axis is a fail-closed, typed refusal naming the disclosing
/// module — it never prompts and never composes a dependency's own grant. A
/// program that reaches no web capability is untouched.
///
/// # Errors
/// [`CliError::Pipeline`] (`IPE-S0002`) when a disclosed web axis is ungranted.
fn gate_web_consent(
    resolved: &run_sandbox::ResolvedCapabilities,
    manifest: &project::ProjectManifest,
    held: &HeldBuild,
) -> Result<(), CliError> {
    // Short-circuit before any source read when no web axis is disclosed.
    if !resolved
        .inferred
        .iter()
        .any(|c| matches!(c, ipe_ir::Capability::JsPort(_)))
    {
        return Ok(());
    }
    // Provenance over the project's held `src/` modules, keyed on the module
    // path so the refusal names the disclosing module. Total by construction:
    // an inferred axis that no source attributes is refused as
    // un-attributable, never dropped.
    let named_sources = own_sources(held);
    let provenance = web_consent::WebAxisProvenance::from_sources(
        named_sources.iter().map(|(module, src)| (module, *src)),
    );
    web_consent::gate(
        &resolved.inferred,
        &manifest.capabilities_accept,
        &provenance,
    )
}

/// The app-boundary native-crossing consent gate, invoked right after the
/// web-capability consent.
///
/// Judges the program's resolved capabilities; if
/// the disclosed `native-ffi` capability is present (any `Rust.` crossing), it
/// demands that the top-level app's `[capabilities] declared` set grant it. An
/// ungranted (or un-attributable) crossing is a fail-closed, typed refusal naming
/// the disclosing `Rust.<Crate>` module — it never prompts and never composes a
/// dependency's own grant. A program that crosses into no native code is
/// untouched.
///
/// The grant surface is `[capabilities] declared` (a package's *own* effects, the
/// same set `verify_capabilities` reconciles), not `accept` (a pre-acceptance of
/// a hazard the build would prompt about): a native crossing is a package's own
/// declared effect, so it belongs on the `declared` axis. The runtime jail
/// CONTAINS the crossing's opaque effects regardless; this gate is the consent
/// half — the crossing must be granted before the (costly) emit + cargo build.
///
/// # Errors
/// [`CliError::Pipeline`] (`IPE-S0003`) when the disclosed native crossing is
/// ungranted.
fn gate_native_ffi_consent(
    resolved: &run_sandbox::ResolvedCapabilities,
    manifest: &project::ProjectManifest,
    held: &HeldBuild,
) -> Result<(), CliError> {
    // Short-circuit before any source read when no native crossing is disclosed.
    if !resolved.inferred.contains(&ipe_ir::Capability::NativeFfi) {
        return Ok(());
    }
    // Provenance over the project's held `src/` modules, keyed on the crate so
    // the refusal names the disclosing `Rust.<Crate>` import. Total by
    // construction: an inferred crossing that no source attributes is refused
    // as un-attributable, never dropped.
    let named_sources = own_sources(held);
    let provenance = native_ffi_consent::NativeCrossingProvenance::from_sources(
        named_sources.iter().map(|(module, src)| (module, *src)),
    );
    native_ffi_consent::gate(&resolved.inferred, &manifest.capabilities, &provenance)
}

/// The `src/` and dependency modules `held` read, each named by its dotted module path and owning package, for a consent gate's provenance scan.
///
/// The scan judges the text the build compiles: the held read, never a second
/// read of the tree, so a module swapped after the read is neither scanned nor
/// built. A dependency module is scanned like the project's own, so a
/// capability a library reaches is attributed to the library module that
/// reaches it.
pub fn own_sources(held: &HeldBuild) -> Vec<(ScannedModule, &str)> {
    held.snapshot()
        .modules()
        .iter()
        .filter_map(|(path, module)| {
            let owner = match (module.dep_scope(), module.origin()) {
                (Some(scope), _) => Owner::Dependency(scope.package),
                (None, SourceOrigin::Own(SourceDir::Src)) => Owner::Project,
                (None, _) => return None,
            };
            let scanned = ScannedModule {
                module: path.join("."),
                owner,
            };
            Some((scanned, module.text()))
        })
        .collect()
}

/// The type-check stage of a source graph: link, HM type-check, then the
/// IPE-N0040 decoder-direction gate the build path runs.
///
/// Type-checking comes first so an ordinary type error surfaces ahead of the
/// decoder-direction gate; the gate runs over the linked module, so a
/// hand-nested decoder is refused here rather than deferred to the build.
///
/// # Errors
/// The first stage's [`ipe_db::PipelineError`].
pub fn typecheck_query(
    db: &ipe_db::IpeDatabase,
    root: ipe_db::SourceRoot,
    file: ipe_db::SourceFile,
) -> Result<(), ipe_db::PipelineError> {
    let linked = ipe_db::linked_program(db, root, file)
        .clone()
        .map_err(|d| ipe_db::PipelineError::Lower(d, Vec::new()))?;
    ipe_db::typecheck(db, root, file)
        .clone()
        .map_err(ipe_db::PipelineError::from)?;
    gate_decoder_pipelines(&linked.module)
}

/// The build front end short of emit, through the one lowering query.
///
/// [`ipe_db::lower_program`] admits in build order (link, type-check, the
/// IPE-N0040 decoder-direction gate, lowering), so its first refusal is the
/// first refusal `ipe dev build` reports for the same source graph.
///
/// # Errors
/// The first stage's [`ipe_db::PipelineError`].
pub fn lowering_check_query(
    db: &ipe_db::IpeDatabase,
    root: ipe_db::SourceRoot,
    file: ipe_db::SourceFile,
) -> Result<(), ipe_db::PipelineError> {
    ipe_db::lower_program(db, root, file).clone().map(|_| ())
}

/// Judge every entry of `root` through the whole build front end, short of cargo.
///
/// Each entry's source graph is the one [`analysis_graphs`] reads from the
/// project's snapshot. A program root runs through [`compile_prepared`], the
/// same canonicalise, link, target-gate, type-check, decoder-direction-gate,
/// lower and emit pipeline `ipe dev build` runs, under the manifest's settings
/// for a native development build of the served host. A library's exposed
/// module is no program and no build emits it: it runs through
/// [`ipe_db::admit_entry`], every stage short of the entry rule and emit, as
/// `ipe check types` judges it. A refusal from any stage surfaces as the first
/// diagnostic, so a caller comparing its code sees the stage that actually
/// refused the program. No project is written and cargo never runs.
///
/// # Errors
/// [`CliError::Pipeline`] carrying the first compiler diagnostic; every
/// refusal of [`analysis_graphs`].
pub fn front_check(root: &ProjectRoot) -> Result<(), CliError> {
    let base = BuildOptions::from_env()?;
    crate::threads::run_compile(|| {
        let programs = AnalysisTarget::Project {
            root,
            whole: WholeProject::Programs,
        };
        for graph in analysis_graphs(&programs)? {
            match graph.role {
                ipe_db::EntryRole::ProgramRoot => {}
                role @ ipe_db::EntryRole::Module => {
                    graph.run_attributed(graph.entry_path(), |db, root, file| {
                        ipe_db::admit_entry(db, root, file, role).map(|_| ())
                    })?;
                    continue;
                }
            }
            let config = ipe_db::BuildConfig::new(
                &graph.db,
                super::build_pipeline::served_dev_settings(root, &base),
            );
            compile_prepared(
                &graph.db,
                graph.source_root,
                &graph.sources,
                &graph.entry_module_path,
                graph.entry_path(),
                &graph.looked_in,
                config,
            )?;
        }
        Ok(())
    })?
}

/// The process's current directory: the root every analysis command resolves.
///
/// # Errors
/// [`CliError::Io`] when the current directory cannot be read.
pub fn working_dir() -> Result<PathBuf, CliError> {
    std::env::current_dir()
        .map_err(|e| CliError::io(crate::PathRole::WorkingDir, Path::new("."), e))
}

/// Resolve the project an analysis command runs over, and split off its file argument.
///
/// The root is `cwd`, or the directory `arg` names ([`RootArg::of`]); any
/// other `arg` is a file argument over `cwd`, judged by
/// [`ProjectRoot::target`]. No directory above is consulted.
///
/// # Errors
/// Every refusal of [`ProjectRoot::resolve`], [`CliError::NoManifest`] first.
pub fn analysis_root(
    cwd: &Path,
    arg: Option<&Path>,
) -> Result<(ProjectRoot, Option<FileArg>), CliError> {
    let (root_arg, file) = RootArg::of(cwd, arg);
    Ok((ProjectRoot::resolve(root_arg)?, file))
}

/// What `file` names in `root`: the whole project, as the set `whole` names, when there is none.
///
/// # Errors
/// Every refusal of [`ProjectRoot::target`].
pub fn analysis_target<'r>(
    root: &'r ProjectRoot,
    file: Option<&FileArg>,
    whole: WholeProject,
) -> Result<AnalysisTarget<'r>, CliError> {
    file.map_or(Ok(AnalysisTarget::Project { root, whole }), |file| {
        root.target(file, whole)
    })
}

/// The source graphs one analysis checks: one per entry it names, all over one snapshot.
///
/// The whole project is every member of its [`EntrySet`]: each program's
/// entry, or each exposed module of a library, in declared order; under
/// [`WholeProject::ProgramsAndTests`] the test program
/// ([`SourceSnapshot::project_test_entry`]) follows them. A `src/` module is
/// checked over the build's modules; a `tests/` module over its own
/// [`SourceSnapshot::test_view`], never merged into the build's.
///
/// # Errors
/// Every refusal of [`SourceSnapshot::read`] and [`SourceSnapshot::test_view`];
/// [`CliError::Io`] (`NotFound`) when the snapshot holds no module the target
/// names.
pub fn analysis_graphs(target: &AnalysisTarget<'_>) -> Result<Vec<SourceGraph>, CliError> {
    Ok(entry_graphs(target)?
        .into_iter()
        .map(|(_, graph)| graph)
        .collect())
}

/// The entry one analysed graph is rooted at: its source directory and module.
///
/// The directory is part of the key, so the test program's `tests/Main`
/// never equals a `src/Main` program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryKey {
    /// The source directory the entry module lies under.
    pub dir: SourceDir,
    /// The entry module.
    pub module: ModulePath,
}

impl EntryKey {
    /// Whether this is the `src/` program entered at `module`.
    #[must_use]
    pub fn is_program(&self, module: &[String]) -> bool {
        self.dir == SourceDir::Src && self.module == module
    }
}

/// [`analysis_graphs`], each graph paired with the entry it is rooted at.
///
/// # Errors
///
/// Every refusal of [`analysis_graphs`].
pub(super) fn entry_graphs(
    target: &AnalysisTarget<'_>,
) -> Result<Vec<(EntryKey, SourceGraph)>, CliError> {
    let keyed = |dir: SourceDir, module: &[String], graph: SourceGraph| {
        (
            EntryKey {
                dir,
                module: module.to_vec(),
            },
            graph,
        )
    };
    match target {
        AnalysisTarget::Project { root, whole } => {
            let snapshot = SourceSnapshot::read(root, Limits::DEFAULT)?;
            let mut graphs = entry_modules(root.entries())
                .into_iter()
                .map(|module| {
                    graph_over(root, snapshot.modules(), SourceDir::Src, module)
                        .map(|graph| keyed(SourceDir::Src, module, graph))
                })
                .collect::<Result<Vec<_>, CliError>>()?;
            match whole {
                WholeProject::Programs => {}
                WholeProject::ProgramsAndTests => {
                    if let Some(entry) = snapshot.project_test_entry() {
                        let view = SourceSnapshot::test_view(entry)?;
                        let graph = graph_over(root, view.modules(), TestView::DIR, view.entry())?;
                        graphs.push(keyed(TestView::DIR, view.entry(), graph));
                    }
                }
            }
            Ok(graphs)
        }
        AnalysisTarget::Module { root, dir, module } => {
            let snapshot = SourceSnapshot::read(root, Limits::DEFAULT)?;
            let Some(view) = snapshot.view(*dir, module)? else {
                return Err(module_missing(root, *dir, module));
            };
            let graph = graph_over(root, view.modules(), *dir, view.entry())?;
            Ok(vec![keyed(*dir, module, graph)])
        }
    }
}

/// Every entry module of `entries`, in declared order.
pub fn entry_modules(entries: &EntrySet) -> Vec<&[String]> {
    match entries {
        EntrySet::Programs(programs) => programs.iter().map(ResolvedEntry::module).collect(),
        EntrySet::Library(exposed) => exposed.iter().map(Vec::as_slice).collect(),
    }
}

/// The refusal for a module the snapshot does not hold, naming the file it would lie at.
pub fn module_missing(root: &ProjectRoot, dir: SourceDir, module: &[String]) -> CliError {
    CliError::Io {
        role: crate::PathRole::Project,
        path: root
            .path()
            .join(dir.name())
            .join(ipe_diagnostics::ModuleFile::of(module).as_str()),
        source: std::io::ErrorKind::NotFound.into(),
    }
}

/// A compiler database holding every module of one snapshot, each under its origin.
pub struct SnapshotRoot {
    /// The database the root lives in.
    pub db: ipe_db::IpeDatabase,
    /// The root naming every module of the snapshot.
    pub source_root: ipe_db::SourceRoot,
    /// Each module's path and text, as the root was built from.
    pub sources: BTreeMap<Vec<String>, (PathBuf, String)>,
}

/// The compiler root over `modules`, each keeping the origin the snapshot gave it.
///
/// A stdlib module is the embedded stdlib and an FFI interface module is an
/// FFI interface; every other module is the project's own, a dependency
/// module judged by the scope [`crate::source_snapshot::package_scopes`] gives it.
pub fn snapshot_root(modules: &BTreeMap<ModulePath, SnapshotModule>) -> SnapshotRoot {
    let mut sources = BTreeMap::new();
    let mut stdlib = std::collections::BTreeSet::new();
    let mut ffi_injected = std::collections::BTreeSet::new();
    for (module, held) in modules {
        match held.origin() {
            SourceOrigin::Own(_) | SourceOrigin::Dependency => {}
            SourceOrigin::Stdlib => {
                stdlib.insert(module.clone());
            }
            SourceOrigin::FfiInterface => {
                ffi_injected.insert(module.clone());
            }
        }
        sources.insert(
            module.clone(),
            (held.path().to_path_buf(), held.text().to_owned()),
        );
    }
    let mut db = ipe_db::IpeDatabase::new();
    db.set_package_scopes(crate::source_snapshot::package_scopes(modules));
    let source_root = create_source_root(&db, &sources, &stdlib, &ffi_injected);
    SnapshotRoot {
        db,
        source_root,
        sources,
    }
}

/// The source graph of `entry` over `modules`, each keeping the origin the snapshot gave it.
///
/// The entry must be a module of the project's own `dir`: a stdlib or FFI
/// module of its path, or one of the other directory, is never analysed in
/// its place.
///
/// # Errors
/// [`CliError::Io`] (`NotFound`) when `modules` holds no `dir` module `entry`.
pub fn graph_over(
    root: &ProjectRoot,
    modules: &BTreeMap<ModulePath, SnapshotModule>,
    dir: SourceDir,
    entry: &[String],
) -> Result<SourceGraph, CliError> {
    let Some(held_entry) = modules
        .get(entry)
        .filter(|held| held.origin() == SourceOrigin::Own(dir))
    else {
        return Err(module_missing(root, dir, entry));
    };
    let entry_path = held_entry.path().to_path_buf();
    let SnapshotRoot {
        db,
        source_root,
        sources,
    } = snapshot_root(modules);
    let Some(entry_file) = source_root.files(&db).get(entry).copied() else {
        return Err(module_missing(root, dir, entry));
    };
    Ok(SourceGraph {
        db,
        source_root,
        entry_file,
        sources,
        entry_module_path: entry.to_vec(),
        entry_path,
        looked_in: dir.looked_in(),
        role: root.entry_role(dir, entry),
    })
}

/// Run only the type-check stage over every entry `target` names.
///
/// A stage probe, not an admission judge: it stops after [`typecheck_query`],
/// so a program lowering refuses still passes. A caller deciding whether a
/// program is accepted runs [`lowering_check_target`].
///
/// # Errors
/// [`CliError::Pipeline`] carrying the first compiler diagnostic; every
/// refusal of [`analysis_graphs`].
pub fn typecheck_stage_target(target: &AnalysisTarget<'_>) -> Result<(), CliError> {
    run_each_graph(target, typecheck_query)
}

/// Judge every entry `target` names through the build front end short of emit.
///
/// A program root runs [`ipe_db::admit_built_program`]: every settings-free
/// stage `ipe dev build` runs (link, type-check, the decoder-direction gate,
/// lowering, the entry rule) and the refusals of the target it is judged for.
/// The program `ipe dev build` builds is judged for its [`configured_target`],
/// every other program and the test program natively. A library module runs
/// [`ipe_db::admit_entry`], short of the entry rule.
///
/// # Errors
/// [`CliError::Pipeline`] carrying the first compiler diagnostic; every
/// refusal of [`analysis_graphs`] and [`configured_target`].
pub fn lowering_check_target(target: &AnalysisTarget<'_>) -> Result<(), CliError> {
    let (AnalysisTarget::Project { root, .. } | AnalysisTarget::Module { root, .. }) = *target;
    let base = BuildOptions::from_env()?;
    crate::threads::run_compile(|| {
        let built = root.manifest().resolved_entry()?;
        for (key, graph) in entry_graphs(target)? {
            match graph.role {
                ipe_db::EntryRole::ProgramRoot => {}
                role @ ipe_db::EntryRole::Module => {
                    graph.run_attributed(graph.entry_path(), |db, root, file| {
                        ipe_db::admit_entry(db, root, file, role).map(|_| ())
                    })?;
                    continue;
                }
            }
            let mut settings = super::build_pipeline::served_dev_settings(root, &base);
            settings.target = match graph.sources.get(&graph.entry_module_path) {
                Some((_, main)) if key.is_program(&built) => configured_target(root, main)?,
                _ => ipe_ir::Target::Native,
            };
            let config = ipe_db::BuildConfig::new(&graph.db, settings);
            graph.run_attributed(graph.entry_path(), |db, root, file| {
                ipe_db::admit_built_program(db, root, file, config)
            })?;
        }
        Ok(())
    })?
}

/// The target the manifest and environment configure for the program whose
/// entry text is `main`.
///
/// A `wasm` block admits only the browser build, and so does a sole `client`
/// delivery. Otherwise `IPE_TARGET` names the target. A project declaring
/// several deliveries has no one configured delivery, so it is judged by
/// `IPE_TARGET` or natively; each `ipe dev build` judges the delivery it names.
///
/// # Errors
/// A delivery the manifest cannot declare for `main`'s shape, or an
/// `IPE_TARGET` that names no target.
fn configured_target(root: &ProjectRoot, main: &str) -> Result<ipe_ir::Target, CliError> {
    if root.manifest().wasm.implies_wasm_target() {
        return Ok(ipe_ir::Target::WasmClient);
    }
    let shape = EntryMain::of(main).delivery_shape();
    let declared = root.manifest().delivery.declared(shape)?;
    let verb = Verb::DEV_BUILD.name();
    let sole = declared.sole_dev_delivery(verb, None, |_| true, verb);
    if sole.is_ok_and(|delivery| delivery.runtime() == Some(delivery::Runtime::Client)) {
        return Ok(ipe_ir::Target::WasmClient);
    }
    Ok(CompileTarget::of_triple(build_plan::env_target()?).ir_target())
}

/// A whole-graph stage query: [`typecheck_query`].
type GraphQuery = fn(
    &ipe_db::IpeDatabase,
    ipe_db::SourceRoot,
    ipe_db::SourceFile,
) -> Result<(), ipe_db::PipelineError>;

/// Run `query` over every entry graph of `target`, stopping at the first refusal.
fn run_each_graph(target: &AnalysisTarget<'_>, query: GraphQuery) -> Result<(), CliError> {
    crate::threads::run_compile(|| {
        for graph in analysis_graphs(target)? {
            graph.run_attributed(graph.entry_path(), query)?;
        }
        Ok(())
    })?
}

/// Lower a program to IR and pretty-print it, stopping before codegen.
///
/// `file` names one module of `root` ([`ProjectRoot::target`]); with none,
/// every program the project builds is printed, one after another.
///
/// # Errors
/// [`CliError::Pipeline`] when the compiler rejects the program; every
/// refusal of [`ProjectRoot::target`] and [`analysis_graphs`].
pub fn emit_ir_text(root: &ProjectRoot, file: Option<&FileArg>) -> Result<String, CliError> {
    let target = analysis_target(root, file, WholeProject::Programs)?;
    crate::threads::run_compile(|| {
        let mut trees = Vec::new();
        for graph in analysis_graphs(&target)? {
            let program = graph.run_attributed(graph.entry_path(), |db, root, file| {
                ipe_db::lower_program(db, root, file).clone()
            })?;
            let interner = ipe_db::Db::interner(&graph.db).lock();
            trees.push(ipe_ir::pretty(&program, &interner));
        }
        Ok(trees.join("\n"))
    })?
}

#[cfg(test)]
mod artifact_name_tests {
    use super::{friendly_artifact_filename, friendly_artifact_name};

    // The delivered file name is the friendly name plus the host executable
    // suffix. This is the invariant that keeps `out/bin/<name>` and a released
    // binary runnable on Windows, where a suffix-less delivery is otherwise
    // invisible on Unix CI (empty `EXE_SUFFIX`).
    #[test]
    fn delivered_filename_carries_the_platform_exe_suffix() {
        let name = friendly_artifact_name(None);
        let file = friendly_artifact_filename(None);
        assert_eq!(file, format!("{name}{}", std::env::consts::EXE_SUFFIX));
        assert!(
            file.starts_with(&name),
            "the delivered file name extends the friendly name"
        );
    }
}

#[cfg(test)]
mod capability_resolution_once_tests {
    //! Whole-program capability inference is a trust-boundary fact of
    //! `release` alone: it resolves it exactly once and hands that one value to
    //! every consent gate and every enforcement artifact through the
    //! `ConsentedCapabilities` witness, while `ipe dev` resolves and consents to
    //! nothing. These tripwires pin that no second resolution site, and no dev
    //! consent, creeps back into this module.

    const SOURCE: &str = include_str!("commands.rs");
    // Spelled in pieces so the needles never match this module's own text.
    const RESOLVE_CALL: &str = concat!("resolve", "_for_run(");
    const INFER_CALL: &str = concat!("infer_package", "_capabilities(");
    const CONSENT_CALL: &str = concat!("consent_to", "_capabilities(");

    /// The text of the `pub fn` named `name`, up to the next top-level item.
    fn fn_body(name: &str) -> Option<&'static str> {
        let head = format!("\npub fn {name}(");
        let start = SOURCE.find(&head)?;
        let rest = SOURCE.get(start + head.len()..)?;
        let end = ["\npub ", "\nfn ", "\nimpl", "\nstruct ", "\nenum ", "\n#["]
            .iter()
            .filter_map(|item| rest.find(item))
            .min()
            .unwrap_or(rest.len());
        rest.get(..end)
    }

    #[test]
    fn capability_resolution_has_one_consent_site() {
        // `consent_on` (release) is the one resolution site;
        // `ipe check capabilities` is the inspection form.
        assert_eq!(SOURCE.matches(RESOLVE_CALL).count(), 1);
        assert_eq!(SOURCE.matches(INFER_CALL).count(), 0);
        let site = "consent_on";
        let body = fn_body(site);
        assert!(body.is_some(), "{site} is defined in this module");
        let Some(body) = body else { return };
        assert_eq!(body.matches(RESOLVE_CALL).count(), 1, "{site}");
    }

    #[test]
    fn only_release_consents_and_exactly_once() {
        for (entry_point, consents) in [
            ("run_build_body", 0),
            ("run_run_with_args", 0),
            ("release_pipeline", 1),
        ] {
            let body = fn_body(entry_point);
            assert!(body.is_some(), "{entry_point} is defined in this module");
            let Some(body) = body else { return };
            assert_eq!(
                body.matches(CONSENT_CALL).count(),
                consents,
                "{entry_point} consents to its capabilities {consents} time(s)"
            );
            assert_eq!(body.matches(RESOLVE_CALL).count(), 0, "{entry_point}");
        }
    }

    #[test]
    fn dev_runs_neither_floor_nor_session_capability_gate() {
        // The dev entry points lower no capability set to a profile and judge no
        // capability union: their only native posture is `NativeFinish::Dev`.
        let profile_call = concat!("build", "_profile(");
        let native_bearing = concat!("is_native", "_bearing(");
        for entry_point in [
            "run_build_body",
            "run_run_with_args",
            "compile_and_finalize_native_build",
        ] {
            let body = fn_body(entry_point);
            assert!(body.is_some(), "{entry_point} is defined in this module");
            let Some(body) = body else { return };
            assert_eq!(body.matches(profile_call).count(), 0, "{entry_point}");
            assert_eq!(body.matches(native_bearing).count(), 0, "{entry_point}");
            assert_eq!(
                body.matches(concat!("NativeFinish", "::Release")).count(),
                0,
                "{entry_point}"
            );
        }
    }

    #[test]
    fn wasi_dev_ctx_is_not_reachable_from_release() {
        // The ambient WASI context is the dev posture: every release entry point
        // is free of it, and `ipe dev run` names it exactly once.
        let ambient = concat!("dev", "_ambient(");
        for entry_point in ["release_pipeline", "run_release_run", "run_release_body"] {
            let body = fn_body(entry_point);
            assert!(body.is_some(), "{entry_point} is defined in this module");
            let Some(body) = body else { return };
            assert_eq!(body.matches(ambient).count(), 0, "{entry_point}");
        }
        let dev = fn_body("run_run_with_args");
        assert!(dev.is_some(), "run_run_with_args is defined in this module");
        let Some(dev) = dev else { return };
        assert_eq!(dev.matches(ambient).count(), 1);
        assert_eq!(SOURCE.matches(ambient).count(), 1);
    }
}

#[cfg(test)]
#[cfg(unix)]
mod held_crate_tests {
    //! A tool that writes into a claimed crate by path is proven, once it exits,
    //! to have written into that same crate: a crate directory swapped while
    //! `cargo`, `wasm-bindgen` or `wasm-opt` ran fails the build closed, and no
    //! output of the swapped run is handed back.

    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use super::{WasmTools, bundle_wasm_pkg};
    use crate::CliError;
    use crate::cargo_step::{
        BuildPosture, CargoBuild, CargoCrate, CargoOutput, CargoTarget, Verbosity,
    };
    use crate::output_dir::{OutputRefusal, OwnedDir};
    use crate::remote_ingest::{
        ByteBudget, IngestLimit, LocalCeiling, LocalRefusal, LocalSource, LocalWall,
        WASM_TOOL_LIMITS,
    };
    use crate::toolchain::CargoBin;

    /// A fresh scratch base for `tag`, holding a claimed `crate/`.
    fn scratch(tag: &str) -> (PathBuf, OwnedDir) {
        let base =
            ipe_test_temp::temp_root().join(format!("ipe-held-crate-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("scratch base");
        let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
        (base, crate_dir)
    }

    /// An executable `sh` stub `name` under `base` that runs `body`.
    fn stub(base: &Path, name: &str, body: &str) -> PathBuf {
        let path = base.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write stub");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("stub executable");
        path
    }

    /// The shell step that moves the crate aside and makes a fresh one at its path.
    fn swap(crate_dir: &OwnedDir) -> String {
        let p = crate_dir.path().display();
        format!("mv '{p}' '{p}.aside' && mkdir '{p}'")
    }

    /// Whether `result` is the replaced-crate refusal.
    const fn replaced<T>(result: &Result<T, CliError>) -> bool {
        matches!(
            result,
            Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
        )
    }

    /// A stub `cargo` that locks, builds, and prints one artifact line after `during`.
    fn cargo_stub(base: &Path, during: &str) -> PathBuf {
        stub(
            base,
            "cargo",
            &format!(
                "case \"$1\" in generate-lockfile|update) exit 0 ;; esac\n{during}\n\
                 echo '{{\"reason\":\"compiler-artifact\",\"executable\":\"/x\"}}'"
            ),
        )
    }

    /// A quiet host build of `crate_dir` through `cargo`, its artifact stream returned.
    fn build_with(cargo: &Path, crate_dir: &OwnedDir) -> Result<String, CliError> {
        CargoBuild {
            cargo: &CargoBin::stub(cargo.to_path_buf()),
            krate: CargoCrate::Emitted(crate_dir),
            posture: BuildPosture::Dev,
            target: CargoTarget::Host,
            target_dir: &crate::target_dir::LinkableTargetDir::assume(Path::new("/t")),
            output: CargoOutput::JsonStream(Verbosity::Quiet),
            what: "the emitted program",
            runtime: None,
        }
        .run()
    }

    /// A crate replaced while `cargo` built it is refused, its artifact stream dropped.
    #[test]
    fn a_crate_replaced_during_the_cargo_build_is_refused() {
        let (base, crate_dir) = scratch("cargo-swap");
        let cargo = cargo_stub(&base, &swap(&crate_dir));
        let built = build_with(&cargo, &crate_dir);
        assert!(
            replaced(&built),
            "a swapped crate must fail closed with no executable, got {built:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The same build over an untouched crate hands its artifact stream back.
    #[test]
    fn an_untouched_crate_build_returns_its_artifact_stream() {
        let (base, crate_dir) = scratch("cargo-ok");
        let cargo = cargo_stub(&base, "true");
        let built = build_with(&cargo, &crate_dir);
        assert!(
            built
                .as_ref()
                .is_ok_and(|out| out.contains("compiler-artifact")),
            "an untouched crate builds, got {built:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Run [`bundle_wasm_pkg`] over `crate_dir` with stub tools running the given bodies.
    fn bundle_with(
        base: &Path,
        crate_dir: &OwnedDir,
        bindgen: &str,
        opt: &str,
    ) -> Result<PathBuf, CliError> {
        let bindgen = stub(base, "wasm-bindgen", bindgen);
        let opt = stub(base, "wasm-opt", opt);
        bundle_within(crate_dir, base, &bindgen, &opt, WASM_TOOL_LIMITS)
    }

    /// Run [`bundle_wasm_pkg`] over `crate_dir` with the tools at `bindgen` and `opt` under `ceiling`.
    ///
    /// The crate's `www/` holds an `index.html`; the bundle is published under `<base>/out/`.
    fn bundle_within(
        crate_dir: &OwnedDir,
        base: &Path,
        bindgen: &Path,
        opt: &Path,
        ceiling: LocalCeiling,
    ) -> Result<PathBuf, CliError> {
        let www = crate_dir.path().join("www");
        std::fs::create_dir_all(&www).expect("crate www");
        std::fs::write(www.join("index.html"), b"<html>").expect("crate index.html");
        bundle_wasm_pkg(
            crate_dir,
            &base.join("ipe_app.wasm"),
            &WasmTools {
                bindgen,
                opt: Some(opt),
            },
            ceiling,
            || OwnedDir::claim(&base.join("out")),
        )
    }

    /// The `wasm-bindgen` stub body that writes the bundle into its `--out-dir`
    /// under its `--out-name`.
    const WRITE_BUNDLE: &str = "touch \"$6/$8_bg.wasm\"";

    /// The `wasm-bindgen` stub body that writes a bundle holding [`ORIGINAL`].
    const WRITE_ORIGINAL: &str = "printf original > \"$6/$8_bg.wasm\"";

    /// The `wasm-bindgen` stub body that names its output as the real tool
    /// does: after the `--out-name` it is given, else after its input module.
    const WRITE_NAMED_LIKE_WASM_BINDGEN: &str = "name=$(basename \"$1\" .wasm); prev=; \
        for a in \"$@\"; do \
        [ \"$prev\" = --out-name ] && name=$a; [ \"$prev\" = --out-dir ] && out=$a; prev=$a; \
        done; touch \"$out/${name}_bg.wasm\" \"$out/${name}.js\"";

    /// The bytes [`WRITE_ORIGINAL`] writes.
    const ORIGINAL: &[u8] = b"original";

    /// The bundle under `crate_dir`'s `www/pkg/`.
    fn bundle_path(crate_dir: &OwnedDir) -> PathBuf {
        crate_dir
            .path()
            .join("www")
            .join("pkg")
            .join(super::WASM_BUNDLE_FILE)
    }

    /// Whether the bundle holds exactly `contents` and no staged `wasm-opt` output remains.
    fn bundle_holds(crate_dir: &OwnedDir, contents: &[u8]) -> bool {
        let staged = crate_dir
            .path()
            .join("www")
            .join("pkg")
            .join(super::WASM_OPT_STAGED_FILE);
        std::fs::read(bundle_path(crate_dir)).is_ok_and(|bytes| bytes == contents)
            && std::fs::symlink_metadata(staged).is_err()
    }

    /// A `wasm-opt` that writes garbage to its output and fails leaves the bundle byte-identical.
    #[test]
    fn a_failed_wasm_opt_leaves_the_bundle_byte_identical() {
        let (base, crate_dir) = scratch("opt-fail");
        let bundled = bundle_with(
            &base,
            &crate_dir,
            WRITE_ORIGINAL,
            "printf garbage > \"$4\"; exit 1",
        );
        assert!(
            bundled.is_ok(),
            "a failed wasm-opt is non-fatal, got {bundled:?}"
        );
        assert!(
            bundle_holds(&crate_dir, ORIGINAL),
            "the bundle is the wasm-bindgen output and the staged file is gone"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A `wasm-opt` killed at its wall after writing garbage leaves the bundle byte-identical.
    #[test]
    fn a_wasm_opt_past_its_wall_leaves_the_bundle_byte_identical() {
        let (base, crate_dir) = scratch("opt-wall");
        let bindgen = stub(&base, "wasm-bindgen", WRITE_ORIGINAL);
        let opt = stub(&base, "wasm-opt", "printf garbage > \"$4\"; exec sleep 30");
        let started = std::time::Instant::now();
        let bundled = bundle_within(
            &crate_dir,
            &base,
            &bindgen,
            &opt,
            WASM_TOOL_LIMITS.with_wall(LocalWall::of_secs::<1>()),
        );
        assert!(
            bundled.is_ok(),
            "a killed wasm-opt is non-fatal, got {bundled:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        assert!(
            bundle_holds(&crate_dir, ORIGINAL),
            "the bundle is the wasm-bindgen output and the staged file is gone"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An absent `wasm-opt` skips optimisation and leaves the bundle as written.
    #[test]
    fn a_missing_wasm_opt_skips_optimisation() {
        let (base, crate_dir) = scratch("opt-missing");
        let bindgen = stub(&base, "wasm-bindgen", WRITE_ORIGINAL);
        let bundled = bundle_within(
            &crate_dir,
            &base,
            &bindgen,
            &base.join("no-such-wasm-opt"),
            WASM_TOOL_LIMITS,
        );
        assert!(
            bundled.is_ok(),
            "an absent wasm-opt is skipped, got {bundled:?}"
        );
        assert!(
            bundle_holds(&crate_dir, ORIGINAL),
            "the bundle is untouched"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A succeeding `wasm-opt` replaces the bundle with its output.
    #[test]
    fn a_succeeding_wasm_opt_replaces_the_bundle() {
        let (base, crate_dir) = scratch("opt-ok");
        let bundled = bundle_with(
            &base,
            &crate_dir,
            WRITE_ORIGINAL,
            "printf optimised > \"$4\"",
        );
        assert!(bundled.is_ok(), "got {bundled:?}");
        assert!(
            bundle_holds(&crate_dir, b"optimised"),
            "the bundle is the wasm-opt output and the staged file is gone"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A failing `wasm-bindgen` fails the bundle step.
    #[test]
    fn a_failed_wasm_bindgen_is_refused() {
        let (base, crate_dir) = scratch("bindgen-fail");
        let bundled = bundle_with(&base, &crate_dir, "echo boom >&2; exit 3", "exit 0");
        assert!(
            matches!(bundled, Err(CliError::ProjectRefused(_))),
            "a failed tool is no command misuse, so it gains no usage page: {bundled:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A `wasm-bindgen` gone by the time it is spawned is the missing tool by
    /// name, never an I/O error read as a missing source file.
    #[test]
    fn a_vanished_wasm_bindgen_is_the_missing_tool() {
        let (base, crate_dir) = scratch("bindgen-gone");
        let opt = stub(&base, "wasm-opt", "exit 0");
        let bundled = bundle_within(
            &crate_dir,
            &base,
            &base.join("no-such-wasm-bindgen"),
            &opt,
            WASM_TOOL_LIMITS,
        );
        assert!(
            matches!(
                &bundled,
                Err(CliError::ToolchainMissing(missing))
                    if matches!(missing.tool, crate::toolchain::Tool::WasmBindgen { .. })
            ),
            "got {bundled:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A `wasm-bindgen` writing past its stdout ceiling is killed before its wall.
    #[test]
    #[allow(clippy::expect_used)] // 16 is inside the byte budget's range; a refusal is a red test
    fn a_flooding_wasm_bindgen_is_refused() {
        let (base, crate_dir) = scratch("bindgen-flood");
        let cap = ByteBudget::for_test(16).expect("in-range byte budget");
        let bindgen = stub(
            &base,
            "wasm-bindgen",
            "head -c 4096 /dev/zero; exec sleep 30",
        );
        let opt = stub(&base, "wasm-opt", "exit 0");
        let started = std::time::Instant::now();
        let bundled = bundle_within(
            &crate_dir,
            &base,
            &bindgen,
            &opt,
            WASM_TOOL_LIMITS.with_stdout(cap),
        );
        assert!(
            matches!(
                bundled,
                Err(CliError::LocalLimitExceeded(LocalRefusal {
                    source: LocalSource::WasmTool,
                    limit: IngestLimit::Bytes(16),
                    ..
                }))
            ),
            "got {bundled:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A crate replaced while `wasm-bindgen` wrote the bundle is refused.
    #[test]
    fn a_crate_replaced_during_wasm_bindgen_is_refused() {
        let (base, crate_dir) = scratch("bindgen-swap");
        let bundled = bundle_with(&base, &crate_dir, &swap(&crate_dir), "exit 0");
        assert!(replaced(&bundled), "got {bundled:?}");
        assert!(
            !crate_dir.path().join("www").exists(),
            "nothing is written into the replacement"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A crate replaced while `wasm-opt` rewrote the bundle is refused.
    #[test]
    fn a_crate_replaced_during_wasm_opt_is_refused() {
        let (base, crate_dir) = scratch("opt-swap");
        let bundled = bundle_with(&base, &crate_dir, WRITE_BUNDLE, &swap(&crate_dir));
        assert!(replaced(&bundled), "got {bundled:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A module named after its crate's own package name is bundled under the
    /// one fixed name the boot script loads, never under the module's name.
    #[test]
    fn a_uniquely_named_module_bundles_under_the_fixed_bundle_name() {
        let (base, crate_dir) = scratch("wasm-out-name");
        let www = crate_dir.path().join("www");
        std::fs::create_dir_all(&www).expect("crate www");
        std::fs::write(www.join("index.html"), b"<html>").expect("crate index.html");
        let bindgen = stub(&base, "wasm-bindgen", WRITE_NAMED_LIKE_WASM_BINDGEN);
        let opt = stub(&base, "wasm-opt", "exit 0");
        let published = bundle_wasm_pkg(
            &crate_dir,
            &base.join("my_app_0123abcd.wasm"),
            &WasmTools {
                bindgen: &bindgen,
                opt: Some(&opt),
            },
            WASM_TOOL_LIMITS,
            || OwnedDir::claim(&base.join("out")),
        );
        let pkg = crate_dir.path().join("www").join("pkg");
        assert!(
            published.is_ok()
                && pkg
                    .join(ipe_backend_rust::BROWSER_BUNDLE_MODULE_FILE)
                    .is_file()
                && pkg
                    .join(ipe_backend_rust::BROWSER_BUNDLE_GLUE_FILE)
                    .is_file(),
            "the bundle carries the fixed name the boot script loads, got {published:?}"
        );
        assert!(
            !pkg.join("my_app_0123abcd_bg.wasm").exists(),
            "the bundle is never named after the crate's module"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Both tools over an untouched crate leave the bundle in its `www/pkg/`.
    #[test]
    fn an_untouched_crate_bundles_into_its_pkg() {
        let (base, crate_dir) = scratch("wasm-ok");
        let bundled = bundle_with(&base, &crate_dir, WRITE_BUNDLE, "exit 0");
        assert!(
            bundled.is_ok(),
            "an untouched crate bundles, got {bundled:?}"
        );
        let bundle = crate_dir
            .path()
            .join("www")
            .join("pkg")
            .join("ipe_app_bg.wasm");
        assert!(bundle.is_file(), "the bundle lands in the owned crate");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A dev `web client` bundle is published at `out/www/`, beside the
    /// emitted crate at `out/rust/`, never inside it, and the message names it.
    #[test]
    fn dev_build_web_client_writes_out_www_not_out_rust_www() {
        use crate::bundle_www::BundleHome;
        use crate::output_dir::{OutputArea, OutputRoot, ProjectPaths};

        let (base, _) = scratch("dev-www");
        let project = base.join("project");
        std::fs::create_dir_all(&project).expect("project dir");
        let paths = ProjectPaths::of_file(&project.join("Main.ipe"));
        let output = OutputRoot::at(&base.join("out"), &paths).expect("output root");
        let crate_dir = output
            .claim_area(&[OutputArea::Rust])
            .expect("claim out/rust");
        let www = crate_dir.path().join("www");
        std::fs::create_dir_all(&www).expect("crate www");
        std::fs::write(www.join("index.html"), b"<html>").expect("crate index.html");
        let bindgen = stub(&base, "wasm-bindgen", WRITE_ORIGINAL);
        let opt = stub(&base, "wasm-opt", "exit 0");
        let home = BundleHome::Dev(output);
        let published = bundle_wasm_pkg(
            &crate_dir,
            &base.join("ipe_app.wasm"),
            &WasmTools {
                bindgen: &bindgen,
                opt: Some(&opt),
            },
            WASM_TOOL_LIMITS,
            || home.claim(),
        );
        let out_www = base.join("out").join("www");
        assert!(
            published.as_ref().is_ok_and(|path| *path == out_www),
            "the bundle is published at out/www, got {published:?}"
        );
        assert_eq!(
            std::fs::read(out_www.join("pkg").join(super::WASM_BUNDLE_FILE))
                .expect("the published wasm"),
            ORIGINAL
        );
        assert!(out_www.join("index.html").is_file());
        assert!(
            !base.join("out").join("www").join("www").exists() && staging_free(&base.join("out")),
            "the bundle is published once, with no staging left"
        );
        let message = super::bundle_ready_message(&out_www, "8 B");
        assert!(
            message
                .as_str()
                .contains(&format!("wasm bundle ready at {}/", out_www.display())),
            "{}",
            message.as_str()
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The bundle note points at the published directory, never at an external server.
    #[test]
    fn bundle_message_names_no_external_serve_tool() {
        let message = super::bundle_ready_message(Path::new("/p/out/www"), "8 B");
        let text = message.as_str();
        assert!(text.contains("/p/out/www/"), "{text}");
        for tool in ["python3", "http.server", "serve with"] {
            assert!(!text.contains(tool), "{tool} in {text}");
        }
    }

    /// Whether `dir` holds no staging entry.
    fn staging_free(dir: &Path) -> bool {
        crate::output_dir::test_links::staging_leftovers(dir).is_empty()
    }

    /// A claimed crate holding a bare `src/main.rs`, staged as emitted with
    /// `floor`, and a stub `cargo` that records the `main.rs` and the
    /// arguments it was handed, then fails the build. Returns
    /// `(base, crate, cargo, seen main.rs, seen arguments)`.
    fn floor_recording_build(
        tag: &str,
        floor: crate::run_sandbox::EmitFloor,
    ) -> (PathBuf, super::EmittedCrate, PathBuf, PathBuf, PathBuf) {
        let (base, crate_dir) = scratch(tag);
        let src = crate_dir.path().join("src");
        std::fs::create_dir_all(&src).expect("src dir");
        std::fs::write(src.join("main.rs"), "fn main() {\n}\n").expect("main.rs");
        let seen = base.join("seen-main.rs");
        let seen_args = base.join("seen-args");
        let cargo = stub(
            &base,
            "cargo",
            &format!(
                "case \"$1\" in generate-lockfile|update) exit 0 ;;\n\
                 metadata) echo '{{\"target_directory\":\"{}\"}}'; exit 0 ;; esac\n\
                 cat '{}' > '{}'\necho \"$@\" > '{}'\nexit 1",
                crate_dir.path().join("target").display(),
                src.join("main.rs").display(),
                seen.display(),
                seen_args.display()
            ),
        );
        (
            base,
            super::EmittedCrate::assume_written(crate_dir, floor),
            cargo,
            seen,
            seen_args,
        )
    }

    /// The resolved capabilities of a native-bearing program.
    fn native_bearing() -> crate::run_sandbox::ResolvedCapabilities {
        let native = std::collections::BTreeSet::from([ipe_ir::Capability::NativeFfi]);
        crate::run_sandbox::ResolvedCapabilities {
            inferred: native.clone(),
            declared: native,
            served: ipe_ir::ServedListener::NotServed,
        }
    }

    /// A dev build embeds the constant development marker and no release floor,
    /// and writes no profile: cargo is handed a `main.rs` whose only floor line
    /// names development, so a release reader refuses the artifact as a
    /// development build even when the program's own data holds a
    /// release-shaped line.
    /// Runs in the Linux `test` CI job.
    #[test]
    fn the_dev_build_embeds_a_development_marker_and_no_release_floor() {
        use super::{NativeBuild, RuntimeEmit, compile_and_finalize_native_build};
        use crate::output_dir::{OutputRoot, ProjectPaths};
        use crate::run_sandbox;
        use ipe_sandbox::run_jail::{
            FloorIntent, FloorRefusal, SandboxProfile, scan_capfloor, verify_release_floor,
        };

        let (base, crate_dir, cargo, seen, seen_args) = floor_recording_build(
            "dev-marker",
            crate::run_sandbox::EmitFloor::DevelopmentMarker,
        );
        let project = base.join("project");
        std::fs::create_dir_all(&project).expect("project dir");
        let paths = ProjectPaths::of_file(&project.join("Main.ipe"));
        let output = OutputRoot::at(&base.join("out"), &paths).expect("output root");
        let built = compile_and_finalize_native_build(
            &output,
            &crate_dir,
            NativeBuild {
                cargo: Some(CargoBin::stub(cargo)),
                static_plan: None,
                runtime_emit: RuntimeEmit::Vendored,
                quiet: true,
            },
            None,
        );
        assert!(built.is_err(), "the stub fails the build: {built:?}");
        let handed = std::fs::read_to_string(&seen).expect("cargo ran over the crate");
        let isolated = SandboxProfile::maximally_isolated();
        let marker = run_sandbox::capfloor_static_source(&isolated, FloorIntent::Development);
        assert!(
            handed.contains(&marker)
                && handed.contains("std::hint::black_box(&IPE_CAPABILITY_FLOOR)"),
            "a dev build embeds the retained development marker:\n{handed}"
        );
        assert_eq!(
            handed.matches("IPE_CAPABILITY_FLOOR:").count(),
            1,
            "a dev build embeds exactly one floor static:\n{handed}"
        );
        assert!(
            !handed.contains(&run_sandbox::capfloor_static_source(
                &isolated,
                FloorIntent::Release
            )),
            "a dev build never carries a release floor:\n{handed}"
        );
        assert!(
            !crate_dir.path().join("ipe.profile").exists(),
            "a dev build writes no profile"
        );
        // The marker's bytes, beside a forged release line the program could
        // carry as a string literal, still read as a development build.
        let mut binary = isolated
            .to_capfloor_line(FloorIntent::Development)
            .into_bytes();
        binary.push(b'\n');
        binary.extend_from_slice(b"ipe-capfloor 1 net=true fs=rw sub=true env= intent=release\n");
        assert_eq!(
            scan_capfloor(&binary).map(|floor| floor.intent),
            Some(FloorIntent::Development)
        );
        assert_eq!(
            verify_release_floor(&isolated, &binary),
            Err(FloorRefusal::NotRelease)
        );
        let args = std::fs::read_to_string(&seen_args).expect("cargo arguments");
        assert!(
            !args.contains("--release"),
            "a dev build is a debug build: {args}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The release app build writes its floor before cargo runs: cargo is handed
    /// a `main.rs` already carrying the release floor, and builds it `--release`
    /// for the static target.
    /// Runs in the Linux `test` CI job.
    #[test]
    fn the_release_build_embeds_its_floor_before_cargo_runs() {
        use super::{ConsentedCapabilities, FlooredBuild, NativeFinish};
        use crate::run_sandbox;
        use ipe_backend_rust::static_build::StaticTriple;
        use ipe_sandbox::run_jail::FloorIntent;

        let (base, crate_dir, cargo, seen, seen_args) = floor_recording_build(
            "release-floor",
            crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild,
        );
        let consented = ConsentedCapabilities {
            resolved: native_bearing(),
        };
        let profile =
            run_sandbox::build_profile(consented.resolved(), ipe_backend_rust::DbDriver::Sqlite)
                .expect("profile");
        let triple = StaticTriple::X8664LinuxMusl;
        let built = FlooredBuild {
            cargo: &CargoBin::stub(cargo),
            crate_dir: &crate_dir,
            finish: NativeFinish::Release {
                consented: &consented,
                driver: ipe_backend_rust::DbDriver::Sqlite,
            },
            target: CargoTarget::Static(triple),
            target_dir: &crate::target_dir::LinkableTargetDir::assume(Path::new("/t")),
            output: CargoOutput::Human(Verbosity::Quiet),
            what: "the release app",
            runtime: None,
        }
        .run();
        assert!(built.is_err(), "the stub fails the build: {built:?}");
        let handed = std::fs::read_to_string(&seen).expect("cargo ran over the crate");
        assert!(
            handed.contains(&run_sandbox::capfloor_static_source(
                &profile,
                FloorIntent::Release
            )),
            "cargo must build a main.rs already carrying the release floor:\n{handed}"
        );
        assert!(
            !handed.contains(&run_sandbox::capfloor_static_source(
                &profile,
                FloorIntent::Development
            )),
            "a release build never carries the development floor:\n{handed}"
        );
        let args = std::fs::read_to_string(&seen_args).expect("cargo arguments");
        assert!(
            args.contains("--release") && args.contains(&format!("--target {}", triple.as_str())),
            "a release floor is built --release for its static target: {args}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The pure-native release binary carries the floor its consented
    /// capabilities lower to, written before cargo runs, and no development
    /// marker: `ipe release run` reads the floor the release consented to.
    /// Runs in the Linux `test` CI job.
    #[test]
    fn pure_native_release_embeds_its_floor() {
        use super::{ConsentedCapabilities, build_pure_native_release};
        use crate::run_sandbox;
        use ipe_backend_rust::static_build::StaticTriple;
        use ipe_sandbox::run_jail::FloorIntent;

        let (base, crate_dir, cargo, seen, seen_args) = floor_recording_build(
            "pure-native",
            crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild,
        );
        let consented = ConsentedCapabilities {
            resolved: crate::run_sandbox::ResolvedCapabilities {
                inferred: std::collections::BTreeSet::new(),
                declared: std::collections::BTreeSet::new(),
                served: ipe_ir::ServedListener::NotServed,
            },
        };
        assert!(!run_sandbox::is_native_bearing(
            &consented.resolved().union()
        ));
        let driver = ipe_backend_rust::DbDriver::Sqlite;
        let profile = run_sandbox::build_profile(consented.resolved(), driver).expect("profile");
        let triple = StaticTriple::X8664LinuxMusl;
        let built = build_pure_native_release(
            &CargoBin::stub(cargo),
            &crate_dir,
            &consented,
            driver,
            triple,
            &crate::target_dir::LinkableTargetDir::assume(&base.join("target")),
            Verbosity::Quiet,
        );
        assert!(built.is_err(), "the stub fails the build: {built:?}");
        let handed = std::fs::read_to_string(&seen).expect("cargo ran over the crate");
        assert!(
            handed.contains(&run_sandbox::capfloor_static_source(
                &profile,
                FloorIntent::Release
            )),
            "cargo must build a main.rs already carrying the release floor:\n{handed}"
        );
        assert!(
            !handed.contains(&run_sandbox::dev_floor_marker_source()),
            "a release build never carries the development marker:\n{handed}"
        );
        assert_eq!(
            handed.matches("IPE_CAPABILITY_FLOOR:").count(),
            1,
            "a release build embeds exactly one floor static:\n{handed}"
        );
        let args = std::fs::read_to_string(&seen_args).expect("cargo arguments");
        assert!(
            args.contains("--release") && args.contains(&format!("--target {}", triple.as_str())),
            "the pure-native release is built --release for its static target: {args}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Run a floored build of a crate emitted with `floor` in `finish`, and
    /// assert it is refused as an internal bug before anything is written or
    /// cargo runs.
    fn assert_mismatch_refused(
        tag: &str,
        floor: crate::run_sandbox::EmitFloor,
        finish: impl FnOnce(&super::ConsentedCapabilities) -> super::NativeFinish<'_>,
    ) {
        use super::{ConsentedCapabilities, FlooredBuild};

        let (base, crate_dir, cargo, seen, _) = floor_recording_build(tag, floor);
        let main_rs = crate_dir.path().join("src").join("main.rs");
        let before = std::fs::read_to_string(&main_rs).expect("main.rs");
        let consented = ConsentedCapabilities {
            resolved: native_bearing(),
        };
        let built = FlooredBuild {
            cargo: &CargoBin::stub(cargo),
            crate_dir: &crate_dir,
            finish: finish(&consented),
            target: CargoTarget::Host,
            target_dir: &crate::target_dir::LinkableTargetDir::assume(Path::new("/t")),
            output: CargoOutput::Human(Verbosity::Quiet),
            what: "the emitted program",
            runtime: None,
        }
        .run();
        assert!(
            matches!(
                &built,
                Err(CliError::Pipeline { diag, .. })
                    if matches!(**diag, ipe_diagnostics::Diagnostic::CompilerBug { .. })
            ),
            "a {floor:?} crate in the wrong finish is an internal bug: {built:?}"
        );
        assert!(!seen.exists(), "cargo never runs over a mismatched crate");
        assert_eq!(
            std::fs::read_to_string(&main_rs).expect("main.rs"),
            before,
            "a mismatched crate is left unwritten"
        );
        assert!(
            !crate_dir.path().join("ipe.profile").exists(),
            "a mismatched crate gets no profile"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A crate emitted with the development marker is never built in the
    /// release finish: its release floor would sit beside the marker.
    /// Runs in the Linux `test` CI job.
    #[test]
    fn a_dev_marked_crate_is_refused_by_the_release_finish() {
        assert_mismatch_refused(
            "mismatch-dev-in-release",
            crate::run_sandbox::EmitFloor::DevelopmentMarker,
            |consented| super::NativeFinish::Release {
                consented,
                driver: ipe_backend_rust::DbDriver::Sqlite,
            },
        );
    }

    /// A crate emitted for the release floor is never built in the dev finish:
    /// it would ship a debug binary from a release-intent emit.
    /// Runs in the Linux `test` CI job.
    #[test]
    fn a_release_emit_is_refused_by_the_dev_finish() {
        assert_mismatch_refused(
            "mismatch-release-in-dev",
            crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild,
            |_| super::NativeFinish::Dev,
        );
    }

    /// A wasm emit is never built as a native binary in either finish.
    /// Runs in the Linux `test` CI job.
    #[test]
    fn a_wasm_emit_is_refused_by_both_native_finishes() {
        assert_mismatch_refused(
            "mismatch-wasm-in-dev",
            crate::run_sandbox::EmitFloor::NoNativeBinary,
            |_| super::NativeFinish::Dev,
        );
        assert_mismatch_refused(
            "mismatch-wasm-in-release",
            crate::run_sandbox::EmitFloor::NoNativeBinary,
            |consented| super::NativeFinish::Release {
                consented,
                driver: ipe_backend_rust::DbDriver::Sqlite,
            },
        );
    }

    /// Only a crate emitted with the development marker yields a dev-marked
    /// witness for a development cargo step outside the floored build.
    /// Runs in the Linux `test` CI job.
    #[test]
    fn only_a_dev_marked_emit_yields_a_dev_marked_crate() {
        use crate::run_sandbox::EmitFloor;
        for (tag, floor, admitted) in [
            ("witness-dev", EmitFloor::DevelopmentMarker, true),
            ("witness-release", EmitFloor::ReleaseFloorAtBuild, false),
            ("witness-wasm", EmitFloor::NoNativeBinary, false),
        ] {
            let (base, crate_dir) = scratch(tag);
            let emitted = super::EmittedCrate::assume_written(crate_dir, floor);
            let marked = emitted.dev_marked();
            assert_eq!(
                marked.is_ok(),
                admitted,
                "{floor:?} yields a dev-marked crate only when it is the marker: {marked:?}"
            );
            if !admitted {
                assert!(
                    matches!(
                        &marked,
                        Err(CliError::Pipeline { diag, .. })
                            if matches!(**diag, ipe_diagnostics::Diagnostic::CompilerBug { .. })
                    ),
                    "{marked:?}"
                );
            }
            let _ = std::fs::remove_dir_all(&base);
        }
    }
}

#[cfg(test)]
mod wasm_locate_tests {
    use std::path::{Path, PathBuf};

    use super::{WasmTools, wasm_artifact_path};
    use crate::CliError;
    use crate::cargo_step::{BuildPosture, CargoTarget};

    /// The module `stream` names for a `target` build in `posture` under the
    /// build directory `target_dir`.
    fn locate(
        stream: &str,
        posture: BuildPosture,
        target: CargoTarget,
        target_dir: &str,
    ) -> Result<PathBuf, CliError> {
        let artifacts = posture.artifact_dir(Path::new(target_dir), target);
        wasm_artifact_path(stream, &artifacts, target, Path::new("/c"))
    }

    /// The module path is the one cargo's record names, in the build's posture.
    #[test]
    fn the_module_is_read_from_cargos_record_in_the_builds_posture() {
        let stream = concat!(
            r#"{"reason":"compiler-artifact","filenames":["/c/t/wasm32-unknown-unknown/debug/deps/libx.rlib"]}"#,
            "\n",
            r#"{"reason":"compiler-artifact","filenames":["/c/t/wasm32-unknown-unknown/debug/ipe_app.wasm"]}"#,
            "\n",
            r#"{"reason":"compiler-artifact","filenames":["/c/t/wasm32-unknown-unknown/debug/ipe_app.wasm"]}"#,
            "\n",
            r#"{"reason":"build-finished","success":true}"#,
        );
        let found = locate(stream, BuildPosture::Dev, CargoTarget::WasmBrowser, "/c/t");
        assert!(
            found
                .as_ref()
                .is_ok_and(|p| p == Path::new("/c/t/wasm32-unknown-unknown/debug/ipe_app.wasm")),
            "{found:?}"
        );
    }

    /// No record, a record of another posture, target or build directory, a
    /// non-artifact reason, a non-`.wasm` file, a module in a subdirectory and
    /// a malformed line each refuse, typed, never a guessed path.
    #[test]
    fn a_stream_naming_no_module_of_the_posture_refuses() {
        let refused = [
            "",
            r#"{"reason":"build-finished","success":true}"#,
            r#"{"reason":"compiler-artifact","filenames":["/t/wasm32-unknown-unknown/release/ipe_app.wasm"]}"#,
            r#"{"reason":"compiler-artifact","filenames":["/t/wasm32-wasip1/debug/ipe_app.wasm"]}"#,
            r#"{"reason":"compiler-artifact","filenames":["/elsewhere/wasm32-unknown-unknown/debug/ipe_app.wasm"]}"#,
            r#"{"reason":"compiler-artifact","filenames":["/t/wasm32-unknown-unknown/debug/deps/ipe_app.wasm"]}"#,
            r#"{"reason":"compiler-message","filenames":["/t/wasm32-unknown-unknown/debug/ipe_app.wasm"]}"#,
            r#"{"reason":"compiler-artifact","filenames":["/t/wasm32-unknown-unknown/debug/ipe_app.js"]}"#,
            r#"{"reason":"compiler-artifact","filenames":["/t/wasm32-unknown-unknown/debug/ipe_app.wasm""#,
            "/t/wasm32-unknown-unknown/debug/ipe_app.wasm",
        ];
        for stream in refused {
            let found = locate(stream, BuildPosture::Dev, CargoTarget::WasmBrowser, "/t");
            assert!(
                matches!(found, Err(CliError::Usage(_))),
                "{stream}: {found:?}"
            );
        }
    }

    /// Records naming two different modules in the artifact directory refuse:
    /// neither is taken.
    #[test]
    fn a_stream_naming_two_modules_refuses() {
        let stream = concat!(
            r#"{"reason":"compiler-artifact","filenames":["/t/wasm32-unknown-unknown/debug/ipe_app.wasm"]}"#,
            "\n",
            r#"{"reason":"compiler-artifact","filenames":["/t/wasm32-unknown-unknown/debug/other.wasm"]}"#,
        );
        let found = locate(stream, BuildPosture::Dev, CargoTarget::WasmBrowser, "/t");
        assert!(
            matches!(
                &found,
                Err(CliError::Usage(message)) if message.to_string().contains("more than one")
            ),
            "two modules must refuse: {found:?}"
        );
    }

    /// A wasip1 release module is read from its `executable` record.
    #[test]
    fn a_release_wasi_module_is_read_from_its_executable_record() {
        let stream = r#"{"reason":"compiler-artifact","executable":"/t/wasm32-wasip1/release/app.wasm","filenames":[]}"#;
        let found = locate(stream, BuildPosture::Release, CargoTarget::Wasip1, "/t");
        assert!(
            found
                .as_ref()
                .is_ok_and(|p| p == Path::new("/t/wasm32-wasip1/release/app.wasm")),
            "{found:?}"
        );
    }

    /// Only a release bundle runs the `wasm-opt -Oz` size pass.
    #[test]
    fn only_a_release_bundle_runs_wasm_opt() {
        let bindgen = Path::new("/bin/wasm-bindgen");
        assert!(
            WasmTools::for_posture(BuildPosture::Dev, bindgen)
                .opt
                .is_none()
        );
        assert_eq!(
            WasmTools::for_posture(BuildPosture::Release, bindgen).opt,
            Some(Path::new("wasm-opt"))
        );
    }
}

#[cfg(test)]
mod help_on_misuse_tests {
    use super::{RELEASE_WRAPPER, prebuilt_artifact_dir, with_help_on_misuse, wrapper_argv};
    use crate::CliError;
    use crate::ffi::FfiPrepError;
    use crate::verb::Verb;
    use crate::{package_manifest, project};

    /// An FFI prep refusal is not command misuse: it passes through without the help page.
    #[test]
    fn with_help_on_misuse_leaves_ffi_prep_untouched() {
        let refusal = || FfiPrepError::DefineOpaqueCollision {
            slug: "a".to_owned(),
            name: "T".to_owned(),
        };
        let got = with_help_on_misuse(Verb::DEV_BUILD, Err(CliError::FfiPrep(Box::new(refusal()))));
        assert!(
            matches!(&got, Err(CliError::FfiPrep(inner)) if **inner == refusal()),
            "{got:?}"
        );
    }

    /// A directory with a project manifest is a project, never an artifact:
    /// a planted wrapper beside `package.ipe` or `ipe.toml` is not what
    /// `release run` runs. The same directory without a manifest is one.
    /// The crate name joins onto a target dir as one plain component; a
    /// traversal, a separator, an unquoted or misplaced name, an oversized or
    /// an absent manifest is refused, never replaced by a default name that
    /// would locate another program's binary.
    #[test]
    fn emitted_bin_name_is_one_plain_component_or_refused() {
        let dir = crate::scratch::ScratchDir::new("emitted-bin-name").expect("scratch dir");
        let manifest = dir.path().join("Cargo.toml");
        let named = |text: &str| {
            std::fs::write(&manifest, text).expect("write Cargo.toml");
            super::emitted_bin_name(dir.path())
        };
        assert_eq!(
            named("[package]\nname = \"shop-ab12cd34\"\n").expect("plain name"),
            "shop-ab12cd34"
        );
        // A name cargo lints as `non_kebab_case_bins` is no emitted identity.
        for non_kebab in ["shop_ab12-cd", "Shop-ab12", "shop--ab12", "-shop", "1shop"] {
            let got = named(&format!("[package]\nname = \"{non_kebab}\"\n"));
            assert!(
                matches!(got, Err(CliError::Usage(_))),
                "{non_kebab:?} is not a kebab-case package name: {got:?}"
            );
        }
        assert_eq!(
            named("[dependencies]\nname = \"dep\"\n[package]\nname = \"app\"\n")
                .expect("package name"),
            "app",
            "only the `[package]` name is the crate's"
        );
        for hostile in ["../../escape", "a/b", "a\\\\b", "..", "x.exe", ""] {
            let got = named(&format!("[package]\nname = \"{hostile}\"\n"));
            assert!(
                matches!(got, Err(CliError::Usage(_))),
                "{hostile:?} is not one plain path component: {got:?}"
            );
        }
        for unnamed in [
            "[package]\nname = app\n",
            "[package]\nversion = \"1\"\n[bin]\nname = \"app\"\n",
            "name = \"app\"\n",
        ] {
            let got = named(unnamed);
            assert!(
                matches!(got, Err(CliError::Usage(_))),
                "{unnamed:?} names no quoted package name: {got:?}"
            );
        }
        let cap = usize::try_from(crate::io_bounded::MANIFEST_READ_CAP).expect("cap fits usize");
        let oversized = format!("[package]\nname = \"big\"\n{}", "#".repeat(cap));
        assert!(
            named(&oversized).is_err(),
            "a manifest past the cap is not read"
        );
        assert!(
            super::emitted_bin_name(&dir.path().join("absent")).is_err(),
            "an absent manifest is refused"
        );
    }

    #[test]
    fn a_project_dir_is_never_a_prebuilt_artifact() {
        let tmp = ipe_test_temp::temp_root()
            .join(format!("ipec-prebuilt-project-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("create dir");
        std::fs::write(tmp.join(RELEASE_WRAPPER), b"").expect("write wrapper");
        let dir = tmp.to_string_lossy().into_owned();
        let bare = prebuilt_artifact_dir(Some(dir.as_str())).is_some();
        std::fs::write(tmp.join(package_manifest::PACKAGE_IPE), b"").expect("write manifest");
        let with_package = prebuilt_artifact_dir(Some(dir.as_str())).is_some();
        std::fs::remove_file(tmp.join(package_manifest::PACKAGE_IPE)).expect("remove manifest");
        std::fs::write(tmp.join(project::IPE_TOML), b"").expect("write legacy manifest");
        let with_toml = prebuilt_artifact_dir(Some(dir.as_str())).is_some();
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            bare,
            "a wrapper-bearing dir with no manifest is an artifact dir"
        );
        assert!(!with_package, "a dir with package.ipe is a project");
        assert!(!with_toml, "a dir with ipe.toml is a project");
    }

    /// Every app argument reaches the embed-mode app, wrapper flags and a
    /// second `--` included.
    #[test]
    fn wrapper_argv_puts_every_app_argument_behind_the_separator() {
        let os = |words: &[&str]| -> Vec<std::ffi::OsString> {
            words.iter().map(std::ffi::OsString::from).collect()
        };
        let argv = wrapper_argv(&os(&["--show-profile", "a", "--", "b"]));
        let expected = os(&["--", "--show-profile", "a", "--", "b"]);
        assert_eq!(argv, expected);
        assert_eq!(wrapper_argv(&[]), vec![std::ffi::OsString::from("--")]);
    }
}

#[cfg(test)]
mod progress_chunk_tests {
    //! A read interrupted by a signal is retried without losing the bytes
    //! already read, and a reader interrupted without end is refused after a
    //! bounded number of retries.

    use super::{RELAY_INTERRUPT_RETRIES, read_progress_chunk};

    /// One read a [`Scripted`] reader serves.
    #[derive(Debug, Clone, Copy)]
    enum Step {
        /// One byte.
        Byte(u8),
        /// A read interrupted by a signal.
        Interrupted,
        /// The end of the stream.
        End,
    }

    /// A reader that serves `steps` in order, then `then` on every later read.
    struct Scripted {
        /// The remaining steps, front first.
        steps: std::collections::VecDeque<Step>,
        /// The step served once `steps` is exhausted.
        then: Step,
        /// Reads served, interrupted ones included.
        reads: u32,
    }

    impl Scripted {
        /// A reader serving `steps`, then `then` forever.
        fn new(steps: impl IntoIterator<Item = Step>, then: Step) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                then,
                reads: 0,
            }
        }
    }

    impl std::io::Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads = self.reads.saturating_add(1);
            match self.steps.pop_front().unwrap_or(self.then) {
                Step::Byte(byte) => buf.first_mut().map_or(Ok(0), |slot| {
                    *slot = byte;
                    Ok(1)
                }),
                Step::Interrupted => Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
                Step::End => Ok(0),
            }
        }
    }

    /// Interrupted reads between bytes are retried and the chunk keeps every byte.
    #[test]
    fn an_interrupted_read_is_retried_without_losing_bytes() {
        let mut reader = Scripted::new(
            [
                Step::Byte(b'a'),
                Step::Byte(b'b'),
                Step::Interrupted,
                Step::Interrupted,
                Step::Interrupted,
                Step::Byte(b'c'),
                Step::Byte(b'\n'),
            ],
            Step::End,
        );
        let mut out = String::new();
        let read = read_progress_chunk(&mut reader, &mut out);
        assert!(matches!(read, Ok(4)), "got {read:?}");
        assert_eq!(out, "abc\n");
    }

    /// A reader interrupted on every read is refused once the retry bound is spent.
    #[test]
    fn a_reader_interrupted_past_the_retry_bound_is_refused() {
        let mut reader = Scripted::new([Step::Byte(b'a')], Step::Interrupted);
        let mut out = String::new();
        let read = read_progress_chunk(&mut reader, &mut out);
        assert!(
            read.as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::Interrupted),
            "got {read:?}"
        );
        assert_eq!(
            reader.reads,
            RELAY_INTERRUPT_RETRIES.saturating_add(2),
            "one byte, the bounded retries, then the refused read"
        );
    }
}

#[cfg(test)]
mod parsed_manifest_tests {
    //! A build emits from the manifest its root resolved with, so the settings
    //! the caller judged (the release profile's driver, the compile target) are
    //! the ones the emitted crate links.

    use super::HeldBuild;
    use crate::delivery::HostIntent;
    use crate::output_dir::{EmitTarget, OwnedDir};
    use crate::project_root::{ProjectRoot, RootArg};
    use crate::{BuildOptions, RuntimeEmit};

    /// An edit to `package.ipe` after the root resolved never reaches the
    /// emitted crate: the crate links the resolved manifest's driver.
    #[test]
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn an_edit_after_the_parse_is_not_emitted() {
        let tree = crate::project_root::SourceTree::main(
            "module Main exposing (main)\n\nimport Ipe.Db\nimport Ipe.Db.Location as Location\n\
             import Ipe.Db.Unsafe\nimport Ipe.Task\n\nmain =\n    Task.andThen\n        \
             (\\conn -> Unsafe.unsafeExecRaw conn \"CREATE TABLE t (id INTEGER)\")\n        \
             (Db.open Location.memory)\n",
        )
        .field("build = { database = Sqlite }");
        let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
        let manifest_path = fixture.manifest_path();
        let held = HeldBuild::read(
            ProjectRoot::resolve(RootArg::at(fixture.path())).expect("the root resolves"),
        )
        .expect("the project reads");
        let text = std::fs::read_to_string(&manifest_path).expect("read package.ipe");
        let edited = text.replace("database = Sqlite", "database = Postgres");
        assert_ne!(edited, text, "the fixture declares `database = Sqlite`");
        std::fs::write(&manifest_path, edited).expect("edit package.ipe");

        let runtime = crate::runtime_embed::RuntimeSource::Embedded;
        let base =
            ipe_test_temp::temp_root().join(format!("ipe-parsed-manifest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("scratch base");
        let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
        let emitted = held
            .emit(
                &EmitTarget::Claimed {
                    dir: crate_dir,
                    project: None,
                },
                &runtime,
                &BuildOptions {
                    runtime_emit: RuntimeEmit::Linked,
                    ..BuildOptions::default()
                },
                HostIntent::Served,
            )
            .expect("the project emits");
        let cargo_toml =
            std::fs::read_to_string(emitted.path().join("Cargo.toml")).expect("emitted Cargo.toml");
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            cargo_toml.contains("\"db-sqlite\"") && !cargo_toml.contains("\"db-postgres\""),
            "the emit re-read the edited manifest:\n{cargo_toml}"
        );
    }

    /// R34: a manifest listing a frame origin emits a shell whose meta lists
    /// it, and the served-bundle policy is the one built from that list; the
    /// same page against a manifest with another list carries no policy that
    /// manifest renders.
    #[test]
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn served_bundle_policy_carries_the_declared_frames() {
        const APP: &str = "module Main exposing (main)\n\
             import Ipe.String as String\n\
             import Ipe.Tea.Web exposing (tea)\n\
             import Ipe.Tea.Web.Cmd as Cmd\n\
             import Ipe.Tea.Web.Sub as Sub\n\
             import Ipe.Ui as Ui\n\
             \n\
             type Page = CounterPage\n\
             type Msg = Increment\n\
             type alias Model = { count : Int }\n\
             \n\
             init : WebReq -> ( Model, Cmd Msg )\n\
             init _req = ( { count = 0 }, Cmd.none )\n\
             \n\
             update : Msg -> Model -> ( Model, Cmd Msg )\n\
             update msg model =\n\
             \x20   case msg of\n\
             \x20       Increment -> ( { model | count = model.count + 1 }, Cmd.none )\n\
             \n\
             subscriptions : Model -> Sub Msg\n\
             subscriptions _model = Sub.none\n\
             \n\
             view : Model -> Element Msg\n\
             view model =\n\
             \x20   Ui.button [] { onPress = Just Increment, label = Ui.text (String.fromInt model.count) }\n\
             \n\
             main =\n\
             \x20   tea\n\
             \x20       { init = init\n\
             \x20       , update = update\n\
             \x20       , view = view\n\
             \x20       , subscriptions = subscriptions\n\
             \x20       , routes = []\n\
             \x20       , notFound = CounterPage\n\
             \x20       }\n";
        let tree = crate::project_root::SourceTree::main(APP)
            .field("delivery = { frameOrigins = [ \"https://player.example\" ] }");
        let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
        let held = HeldBuild::read(
            ProjectRoot::resolve(RootArg::at(fixture.path())).expect("the root resolves"),
        )
        .expect("the project reads");
        let base =
            ipe_test_temp::temp_root().join(format!("ipe-served-frames-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("scratch base");
        let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
        let emitted = held
            .emit(
                &EmitTarget::Claimed {
                    dir: crate_dir,
                    project: None,
                },
                &crate::runtime_embed::RuntimeSource::Embedded,
                &BuildOptions {
                    target: ipe_ir::Target::WasmClient,
                    runtime_emit: RuntimeEmit::Linked,
                    ..BuildOptions::default()
                },
                HostIntent::Served,
            )
            .expect("the project emits");
        let page = std::fs::read_to_string(emitted.path().join("www").join("index.html"))
            .expect("the emitted shell");
        let _ = std::fs::remove_dir_all(&base);
        assert!(page.contains("https://player.example"), "{page}");

        let delivery = &fixture.root().manifest().delivery;
        assert!(
            super::served_bundle_policy(&page, &delivery.servers, &delivery.frame_origins)
                .is_some(),
            "the shell carries the policy of the declared frames:\n{page}"
        );
        let other =
            ipe_backend_rust::FrameOriginEntries::new([ipe_backend_rust::FrameOriginEntry::parse(
                "https://other.example",
            )
            .expect("a frame origin")])
            .expect("a frame list");
        assert_eq!(
            super::served_bundle_policy(&page, &delivery.servers, &other),
            None,
            "a page built for another list is a policy mismatch"
        );
    }

    /// A project at `base` with the wrapper crate `engine_wrap` installed from `wrappers/engine`.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn wrapper_project(base: &std::path::Path) -> std::path::PathBuf {
        let project = base.to_path_buf();
        std::fs::create_dir_all(project.join("src")).expect("project src/");
        std::fs::write(
            project.join("package.ipe"),
            "module Package exposing (package)\n\npackage =\n    { name = \"app\", wrapper = Wrapper { path = \"wrappers/engine\", expose = [ \"shift\" ] } }\n",
        )
        .expect("package.ipe");
        std::fs::write(
            project.join("src/Main.ipe"),
            "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Rust.Engine_wrap as Engine\n\n\nmain =\n    case Engine.shift 1 of\n        Ok _ -> Io.println \"app\"\n        Err _ -> Io.println \"err\"\n",
        )
        .expect("src/Main.ipe");
        write_wrapper(&project.join("wrappers/engine"));
        let cache = ipe_ffi::driver::FfiCache::at_project_root(&project);
        let inspection = r#"{"pkg":"engine_wrap","name":"engine_wrap","version":"0.1.0","wrapperPath":"wrappers/engine","functions":[{"name":"shift","params":[{"name":"n","type":"i64"}],"results":[{"name":"","type":"i64"}],"effect":"pure"}],"constants":[],"errors":[]}"#;
        let installed = ipe_ffi::driver::install_from_inspection(&cache, inspection);
        assert!(installed.is_ok(), "install the wrapper: {installed:?}");
        project
    }

    /// A wrapper crate directory named `engine_wrap` at `dir`.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn write_wrapper(dir: &std::path::Path) {
        std::fs::create_dir_all(dir.join("src")).expect("wrapper dir");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"engine_wrap\"\nversion = \"0.1.0\"\n",
        )
        .expect("wrapper manifest");
        std::fs::write(dir.join("src/lib.rs"), "").expect("wrapper lib");
    }

    /// Emit `held` into a claimed crate under `base`.
    #[cfg(unix)]
    fn emit_under(
        held: &HeldBuild,
        base: &std::path::Path,
    ) -> Result<super::EmittedCrate, crate::CliError> {
        let runtime = crate::runtime_embed::RuntimeSource::Embedded;
        std::fs::create_dir_all(base)
            .map_err(|e| crate::CliError::io(crate::PathRole::BuildOutput, base, e))?;
        let crate_dir = OwnedDir::claim(&base.join("crate"))?;
        held.emit(
            &EmitTarget::Claimed {
                dir: crate_dir,
                project: None,
            },
            &runtime,
            &BuildOptions {
                runtime_emit: RuntimeEmit::Linked,
                ..BuildOptions::default()
            },
            HostIntent::Served,
        )
    }

    /// A wrapper swapped for a link to an outside tree after the read is never bound.
    ///
    /// The catalog read proved `wrappers/engine` inside the root. A swap of
    /// that directory for a link to a crate outside the root, and a rename of
    /// the whole project replaced by a copy, both leave the emit refused
    /// before any `Cargo.toml` binds the path. The control emits the path.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn a_wrapper_swapped_after_the_read_is_never_bound() {
        let base = crate::scratch::ScratchDir::new("ipe-wrapper-swap").expect("scratch base");
        let held_at = |project: &std::path::Path| {
            HeldBuild::read(ProjectRoot::resolve(RootArg::at(project)).expect("the root resolves"))
                .expect("the project reads")
        };
        let moved = |err: &crate::CliError| {
            matches!(
                err,
                crate::CliError::TrustRefused(
                    crate::owner_trust::TrustRefusal::FfiWrapperMoved { package, .. }
                ) if package == "engine_wrap"
            )
        };

        let control = wrapper_project(&base.path().join("control"));
        let wrapper = std::fs::canonicalize(control.join("wrappers/engine")).expect("canonical");
        let emitted = emit_under(&held_at(&control), &base.path().join("control-out"))
            .expect("the unswapped project emits");
        let cargo_toml =
            std::fs::read_to_string(emitted.path().join("Cargo.toml")).expect("emitted Cargo.toml");
        assert!(
            cargo_toml.contains(&format!("path = \"{}\"", wrapper.display())),
            "the control binds the wrapper path:\n{cargo_toml}"
        );

        let linked = wrapper_project(&base.path().join("linked"));
        let held = held_at(&linked);
        let outside = base.path().join("outside-engine");
        write_wrapper(&outside);
        let engine = linked.join("wrappers/engine");
        std::fs::rename(&engine, base.path().join("linked-engine-away")).expect("move away");
        std::os::unix::fs::symlink(&outside, &engine).expect("plant the link");
        let out = base.path().join("linked-out");
        let err = emit_under(&held, &out).expect_err("a linked wrapper is refused");
        assert!(moved(&err), "{err:?}");
        assert!(
            !out.join("crate").join("Cargo.toml").exists(),
            "no Cargo.toml binds the linked path"
        );

        let renamed = wrapper_project(&base.path().join("renamed"));
        let held = held_at(&renamed);
        std::fs::rename(&renamed, base.path().join("renamed-away")).expect("rename away");
        let planted = wrapper_project(&base.path().join("renamed"));
        assert_eq!(planted, renamed, "the copy takes the old path");
        let out = base.path().join("renamed-out");
        let err = emit_under(&held, &out).expect_err("a replaced project's wrapper is refused");
        assert!(moved(&err), "{err:?}");
        assert!(
            !out.join("crate").join("Cargo.toml").exists(),
            "no Cargo.toml binds the replaced path"
        );
    }

    /// Eject judges the catalog the held read took, not the cache path as it stands later.
    ///
    /// The FFI cache of a project with one installed wrapper is moved away
    /// after the read: the held build still reports the foreign crate eject
    /// refuses, while a fresh read of the moved tree finds none.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn eject_judges_the_held_catalog_after_a_cache_swap() {
        let base = crate::scratch::ScratchDir::new("ipe-eject-cache-swap").expect("scratch base");
        let project = wrapper_project(&base.path().join("app"));
        let read = || {
            HeldBuild::read(ProjectRoot::resolve(RootArg::at(&project)).expect("the root resolves"))
                .expect("the project reads")
        };
        let held = read();
        let cache = ipe_ffi::driver::FfiCache::at_project_root(&project);
        std::fs::rename(cache.root(), base.path().join("cache-away")).expect("move the cache");

        assert_eq!(
            held.ffi_presence(),
            crate::ffi::FfiPresence::Present,
            "the held catalog keeps the crate the read saw"
        );
        assert_eq!(
            read().ffi_presence(),
            crate::ffi::FfiPresence::Absent,
            "a read after the move sees no crate, so a by-path judge would admit the eject"
        );
    }
}

#[cfg(test)]
mod declared_delivery_tests {
    use super::{
        ADMIT_ANY, CompileTarget, TargetVerb, admit_dev_run, admit_watch, derive_target,
        dev_compile_target, resolve_delivery, with_help_on_misuse,
    };
    use crate::CliError;
    use crate::cli_args::{self, DeliveryArgs};
    use crate::delivery::{Delivery, DeliveryError, Host, Runtime, Shape, TargetTriple};
    use crate::delivery_set::{
        BinaryTarget, BundleHost, DeclaredDeliveries, PlannedDelivery, ReleaseRoute, ShipEntry,
        release_route,
    };
    use crate::verb::Verb;
    use ipe_backend_rust::static_build::StaticTriple;

    /// The deliveries a `web` package declaring `ships` resolves to.
    #[allow(clippy::expect_used)]
    fn declared(ships: &[ShipEntry]) -> DeclaredDeliveries {
        DeclaredDeliveries::from_ships(Shape::Web, ships).expect("the declared ships resolve")
    }

    /// The delivery args `ipe dev build <words>` parses.
    #[allow(clippy::expect_used)]
    fn stated(words: &[&str]) -> DeliveryArgs {
        let rest: Vec<String> = std::iter::once("app")
            .chain(words.iter().copied())
            .map(str::to_owned)
            .collect();
        cli_args::parse_build(&rest)
            .expect("the delivery words parse")
            .delivery
    }

    #[allow(clippy::expect_used)]
    fn served() -> Delivery {
        Delivery::resolve(Shape::Web, None, Host::Default).expect("the served web delivery")
    }

    #[test]
    fn unstated_build_of_client_only_package_derives_browser_wasm() {
        let got = resolve_delivery(
            &declared(&[ShipEntry::Client]),
            &DeliveryArgs::Unstated,
            None,
            false,
            Verb::DEV_BUILD.name(),
            ADMIT_ANY,
        );
        assert_eq!(got.as_ref().ok(), Some(&Delivery::web_client()));
        let Ok(delivery) = got else { return };
        assert_eq!(
            derive_target(TargetVerb::Dev, delivery, None, None, false).ok(),
            Some(Some(TargetTriple::BrowserWasm))
        );
    }

    #[test]
    fn unstated_run_of_client_only_package_routes_to_bundle() {
        let got = resolve_delivery(
            &declared(&[ShipEntry::Client]),
            &DeliveryArgs::Unstated,
            None,
            false,
            Verb::DEV_RUN.name(),
            admit_dev_run,
        );
        let Ok(delivery) = got else {
            assert!(
                got.is_ok(),
                "a declared browser client is a dev-run delivery: {got:?}"
            );
            return;
        };
        assert!(matches!(
            dev_compile_target(delivery, None, None, false),
            Ok(CompileTarget::WasmClient)
        ));
    }

    #[test]
    fn absent_ships_keeps_served_default() {
        let got = resolve_delivery(
            &declared(&[]),
            &DeliveryArgs::Unstated,
            None,
            false,
            Verb::DEV_BUILD.name(),
            ADMIT_ANY,
        );
        assert_eq!(got.ok(), Some(served()));
    }

    #[test]
    fn several_declared_refuses_listing_commands() {
        for ships in [
            [ShipEntry::Binary(BinaryTarget::Host), ShipEntry::Client],
            [ShipEntry::Client, ShipEntry::Binary(BinaryTarget::Host)],
        ] {
            let got = resolve_delivery(
                &declared(&ships),
                &DeliveryArgs::Unstated,
                None,
                false,
                Verb::DEV_BUILD.name(),
                ADMIT_ANY,
            );
            let Err(CliError::ProjectRefused(message)) = &got else {
                assert!(
                    matches!(got, Err(CliError::ProjectRefused(_))),
                    "{ships:?}: several declared deliveries are a project refusal: {got:?}"
                );
                return;
            };
            let text = message.to_string();
            assert!(
                text.lines().any(|line| line.trim() == "ipe dev build web"),
                "{text}"
            );
            assert!(text.contains("ipe dev build web client"), "{text}");
        }
    }

    #[test]
    fn several_declared_refuses_release_run_listing_targets() {
        let several = declared(&[
            ShipEntry::Binary(BinaryTarget::Host),
            ShipEntry::Binary(BinaryTarget::Cross(StaticTriple::Aarch64LinuxMusl)),
        ]);
        let got =
            several.sole_release_member(Verb::RELEASE_RUN.name(), None, Verb::RELEASE_BUILD.name());
        let Err(CliError::ProjectRefused(message)) = &got else {
            assert!(matches!(got, Err(CliError::ProjectRefused(_))), "{got:?}");
            return;
        };
        let text = message.to_string();
        assert!(
            text.lines()
                .any(|line| line.trim() == "ipe release run web"),
            "{text}"
        );
        assert!(
            text.contains("ipe release run web --target aarch64-unknown-linux-musl"),
            "{text}"
        );
    }

    /// The choice lines a several-deliveries refusal lists.
    fn choices<T: std::fmt::Debug>(got: &Result<T, CliError>) -> Vec<String> {
        let Err(CliError::ProjectRefused(message)) = got else {
            return Vec::new();
        };
        message
            .to_string()
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("ipe "))
            .map(str::to_owned)
            .collect()
    }

    /// Every command a several-deliveries refusal lists is one its own verb
    /// admits: a member the refused command cannot run is listed with the build
    /// verb that produces it, never with a command that is refused in turn.
    #[test]
    fn several_declared_lists_only_commands_that_clear() {
        for (verb, admit, ships, expected) in [
            (
                Verb::DEV_WATCH,
                admit_watch as super::Admit,
                [ShipEntry::Binary(BinaryTarget::Host), ShipEntry::Client],
                ["ipe dev watch web", "ipe dev build web client"],
            ),
            (
                Verb::DEV_RUN,
                admit_dev_run,
                [ShipEntry::Binary(BinaryTarget::Host), ShipEntry::ClientIos],
                ["ipe dev run web", "ipe dev build web client ios"],
            ),
            (
                Verb::DEV_BUILD,
                ADMIT_ANY,
                [ShipEntry::Client, ShipEntry::ClientIos],
                ["ipe dev build web client", "ipe dev build web client ios"],
            ),
        ] {
            let got = resolve_delivery(
                &declared(&ships),
                &DeliveryArgs::Unstated,
                None,
                false,
                verb.name(),
                admit,
            );
            assert_eq!(choices(&got), expected, "{ships:?}: {got:?}");
            let own = format!("ipe {} ", verb.name());
            for line in choices(&got) {
                let words: Vec<&str> = line.split_whitespace().skip(3).collect();
                let admit = if line.starts_with(&own) {
                    admit
                } else {
                    ADMIT_ANY
                };
                let advised = resolve_delivery(
                    &declared(&ships),
                    &stated(&words),
                    None,
                    false,
                    verb.name(),
                    admit,
                );
                assert!(advised.is_ok(), "`{line}` clears: {advised:?}");
            }
        }
    }

    #[test]
    fn several_declared_release_run_lists_build_for_no_run_form() {
        let got = declared(&[ShipEntry::Binary(BinaryTarget::Host), ShipEntry::Client])
            .sole_release_member(Verb::RELEASE_RUN.name(), None, Verb::RELEASE_BUILD.name());
        assert_eq!(
            choices(&got),
            ["ipe release run web", "ipe release build web client"],
            "{got:?}"
        );
    }

    /// The member slugs `ipe release build` given no delivery words plans.
    fn release_slugs(ships: &[ShipEntry], target: Option<StaticTriple>) -> Vec<String> {
        declared(ships)
            .for_release(Verb::RELEASE_BUILD.name(), target, None)
            .map(|set| {
                set.planned()
                    .filter_map(|plan| plan.slug().ok())
                    .map(|slug| slug.as_str().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A host and a cross native member are two releases in one run, each
    /// under its own slug, so neither overwrites the other.
    #[test]
    fn release_build_releases_web_and_web_cross_target_in_one_run() {
        let cross = ShipEntry::Binary(BinaryTarget::Cross(StaticTriple::Aarch64LinuxMusl));
        assert_eq!(
            release_slugs(&[ShipEntry::Binary(BinaryTarget::Host), cross], None),
            ["web", "web-aarch64-unknown-linux-musl"]
        );
        let every = release_slugs(
            &[
                ShipEntry::Binary(BinaryTarget::Host),
                ShipEntry::Client,
                ShipEntry::ClientIos,
                ShipEntry::Desktop,
            ],
            None,
        );
        assert_eq!(
            every,
            ["web", "web-client", "web-client-ios", "web-desktop"]
        );
    }

    /// Members that are one release (host, static, default cross, or a cross
    /// member argv's `--target` folds onto the host's triple) are built once.
    #[test]
    fn release_build_dedupes_a_delivery_declared_twice() {
        let default_cross = ShipEntry::Binary(BinaryTarget::Cross(StaticTriple::default()));
        let cross = ShipEntry::Binary(BinaryTarget::Cross(StaticTriple::Aarch64LinuxMusl));
        for (ships, target, slugs) in [
            (
                vec![
                    ShipEntry::Binary(BinaryTarget::Host),
                    ShipEntry::Binary(BinaryTarget::Static),
                    default_cross,
                ],
                None,
                vec!["web"],
            ),
            (
                vec![ShipEntry::Binary(BinaryTarget::Host), cross],
                Some(StaticTriple::Aarch64LinuxMusl),
                vec!["web-aarch64-unknown-linux-musl"],
            ),
        ] {
            assert_eq!(release_slugs(&ships, target), slugs, "{ships:?}");
        }
    }

    /// A `web client desktop` release lands under its own slug, never the served desktop's.
    #[test]
    fn client_desktop_release_lands_under_its_slug() {
        let slugs = release_slugs(&[ShipEntry::Desktop, ShipEntry::ClientDesktop], None);
        assert_eq!(slugs, ["web-desktop", "web-client-desktop"], "{slugs:?}");
        assert_eq!(
            release_slugs(&[ShipEntry::ClientDesktop], None),
            ["web-client-desktop"]
        );
    }

    /// `ipe dev run` of a `web client desktop` is refused as a client bundle
    /// with no dev run: the admission names the delivery, and the run's
    /// refusal carries that same error, so a run never falls back to the bare
    /// browser client.
    #[test]
    fn dev_run_web_client_desktop_stays_refused() {
        let ships = [ShipEntry::ClientDesktop];
        let built = resolve_delivery(
            &declared(&ships),
            &DeliveryArgs::Unstated,
            None,
            false,
            Verb::DEV_BUILD.name(),
            ADMIT_ANY,
        );
        let Ok(delivery) = built else {
            assert!(built.is_ok(), "{built:?}");
            return;
        };
        assert_eq!(
            (delivery.runtime(), delivery.host()),
            (Some(Runtime::Client), Host::Desktop)
        );
        let refusal = DeliveryError::ClientHostHasNoDevRun { delivery };
        assert_eq!(admit_dev_run(delivery), Err(refusal.clone()));
        let run = super::refuse_client_host_run(delivery);
        let expected = crate::text::msg::command_refusal(&Verb::DEV_RUN, &refusal);
        assert!(
            matches!(&run, Err(CliError::Usage(message)) if *message == expected),
            "{run:?}"
        );
        let resolved = resolve_delivery(
            &declared(&ships),
            &DeliveryArgs::Unstated,
            None,
            false,
            Verb::DEV_RUN.name(),
            admit_dev_run,
        );
        let expected = crate::text::msg::command_refusal(&Verb::DEV_RUN.name(), &refusal);
        assert!(
            matches!(&resolved, Err(CliError::ProjectRefused(message)) if *message == expected),
            "the sole declared delivery has no dev run: {resolved:?}"
        );
    }

    /// A declared `web client desktop` routes to its own packer: the release
    /// plans it as its own member, and the dev build admits it as a bundle.
    #[test]
    fn release_route_routes_web_client_desktop_to_its_packer() {
        let ships = [ShipEntry::ClientDesktop];
        let run = declared(&ships).sole_release_member(
            Verb::RELEASE_RUN.name(),
            None,
            Verb::RELEASE_BUILD.name(),
        );
        let Ok(member) = run else {
            assert!(run.is_ok(), "{run:?}");
            return;
        };
        assert!(
            matches!(
                release_route(member.delivery()),
                Ok(ReleaseRoute::Bundle(BundleHost::ClientDesktop))
            ),
            "{member:?}"
        );
        let dev = resolve_delivery(
            &declared(&ships),
            &DeliveryArgs::Unstated,
            None,
            false,
            Verb::DEV_BUILD.name(),
            ADMIT_ANY,
        );
        assert!(
            matches!(
                dev.map(release_route),
                Ok(Ok(ReleaseRoute::Bundle(BundleHost::ClientDesktop)))
            ),
            "{ships:?}"
        );
    }

    /// A remedy line carries the project dir after its verb, so the printed
    /// command builds the same project it was printed for.
    #[test]
    fn remedy_lines_carry_the_typed_dir() {
        let got = declared(&[ShipEntry::Binary(BinaryTarget::Host), ShipEntry::Client])
            .sole_dev_delivery(
                Verb::DEV_RUN.name(),
                Some("../my app"),
                |_| true,
                Verb::DEV_BUILD.name(),
            );
        assert_eq!(
            choices(&got),
            [
                "ipe dev run '../my app' web",
                "ipe dev run '../my app' web client"
            ],
            "{got:?}"
        );
    }

    #[test]
    fn single_declared_with_static_axis_is_one_delivery() {
        let one = declared(&[
            ShipEntry::Binary(BinaryTarget::Host),
            ShipEntry::Binary(BinaryTarget::Static),
        ]);
        assert_eq!(
            one.sole_dev_delivery(
                Verb::DEV_BUILD.name(),
                None,
                |_| true,
                Verb::DEV_BUILD.name()
            )
            .ok(),
            Some(served())
        );
        assert_eq!(
            one.sole_release_member(Verb::RELEASE_RUN.name(), None, Verb::RELEASE_BUILD.name())
                .ok()
                .map(PlannedDelivery::delivery),
            Some(served())
        );
    }

    #[test]
    fn stated_delivery_outside_ships_is_honoured() {
        let got = resolve_delivery(
            &declared(&[]),
            &stated(&["web", "client"]),
            None,
            false,
            Verb::DEV_BUILD.name(),
            ADMIT_ANY,
        );
        assert_eq!(got.ok(), Some(Delivery::web_client()));
    }

    #[test]
    fn release_build_unstated_plans_every_declared() {
        let mut seen = Vec::new();
        let outcome = declared(&[ShipEntry::Binary(BinaryTarget::Host), ShipEntry::Client])
            .into_set()
            .release_each(|plan| {
                seen.push(plan.delivery());
                Ok(())
            });
        assert!(outcome.all_released());
        assert_eq!(seen, [served(), Delivery::web_client()]);
    }

    #[test]
    fn release_honours_binary_static_axis() {
        let cross = declared(&[ShipEntry::Binary(BinaryTarget::Cross(
            StaticTriple::Aarch64LinuxMusl,
        ))]);
        let member =
            cross.sole_release_member(Verb::RELEASE_BUILD.name(), None, Verb::RELEASE_BUILD.name());
        assert_eq!(
            member.ok().and_then(PlannedDelivery::release_triple),
            Some(StaticTriple::Aarch64LinuxMusl)
        );
    }

    #[test]
    fn dev_ignores_target_axis() {
        let cross = declared(&[ShipEntry::Binary(BinaryTarget::Cross(
            StaticTriple::Aarch64LinuxMusl,
        ))]);
        let Ok(delivery) = cross.sole_dev_delivery(
            Verb::DEV_BUILD.name(),
            None,
            |_| true,
            Verb::DEV_BUILD.name(),
        ) else {
            assert!(
                cross
                    .sole_dev_delivery(
                        Verb::DEV_BUILD.name(),
                        None,
                        |_| true,
                        Verb::DEV_BUILD.name()
                    )
                    .is_ok()
            );
            return;
        };
        assert_eq!(delivery, served());
        assert!(matches!(
            dev_compile_target(delivery, None, None, false),
            Ok(CompileTarget::Native)
        ));
    }

    #[test]
    fn watch_refuses_declared_client_as_project() {
        let got = resolve_delivery(
            &declared(&[ShipEntry::Client]),
            &DeliveryArgs::Unstated,
            None,
            false,
            Verb::DEV_WATCH.name(),
            admit_watch,
        );
        assert!(matches!(got, Err(CliError::ProjectRefused(_))), "{got:?}");
        let routed = with_help_on_misuse(Verb::DEV_WATCH, got.map(|_| ()));
        assert!(
            matches!(routed, Err(CliError::ProjectRefused(_))),
            "a project refusal never gains the usage page: {routed:?}"
        );
        let Err(err) = routed else { return };
        let screen = crate::screen::error_screen(&err, false)
            .map(|screen| screen.render(crate::screen::Header::Omitted));
        assert!(
            screen
                .as_deref()
                .is_some_and(|text| !text.contains("Usage:")),
            "{screen:?}"
        );
    }

    #[test]
    fn watch_refuses_stated_client_as_usage() {
        let got = resolve_delivery(
            &declared(&[]),
            &stated(&["web", "client"]),
            None,
            false,
            Verb::DEV_WATCH.name(),
            admit_watch,
        );
        assert!(matches!(got, Err(CliError::Usage(_))), "{got:?}");
    }

    #[test]
    fn watch_refusal_remedy_clears() {
        let client = declared(&[ShipEntry::Client]);
        let got = resolve_delivery(
            &client,
            &DeliveryArgs::Unstated,
            None,
            false,
            Verb::DEV_WATCH.name(),
            admit_watch,
        );
        let Err(err) = got else {
            assert!(got.is_err(), "a declared client is refused by watch");
            return;
        };
        let text = err.to_string();
        let remedy = "ipe dev build web client";
        assert!(text.contains(remedy), "{text}");
        let words: Vec<&str> = remedy
            .strip_prefix("ipe dev build ")
            .unwrap_or_default()
            .split_whitespace()
            .collect();
        let advised = resolve_delivery(
            &client,
            &stated(&words),
            None,
            false,
            Verb::DEV_BUILD.name(),
            ADMIT_ANY,
        );
        let Ok(advised) = advised else {
            assert!(advised.is_ok(), "the remedy resolves: {advised:?}");
            return;
        };
        assert_eq!(
            derive_target(TargetVerb::Dev, advised, None, None, false).ok(),
            Some(Some(TargetTriple::BrowserWasm))
        );
    }

    /// The source files under `src/`, relative to the crate's `src/`.
    fn sources(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<(String, String)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                sources(&path, root, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let rel = path
                    .strip_prefix(root)
                    .map_or_else(|_| path.display().to_string(), |p| p.display().to_string());
                out.push((rel, std::fs::read_to_string(&path).unwrap_or_default()));
            }
        }
    }

    /// The field access the scan counts, spelled so this file holds none.
    const FIELD: &str = concat!('.', "ships");

    /// The `ships` field reads in `source`, comments aside.
    fn ships_reads(source: &str) -> usize {
        source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(|line| {
                line.match_indices(FIELD)
                    .filter(|(at, _)| {
                        line.get(at.saturating_add(FIELD.len())..)
                            .and_then(|rest| rest.chars().next())
                            .is_none_or(|next| !(next.is_alphanumeric() || next == '_'))
                    })
                    .count()
            })
            .sum()
    }

    /// Every read of the private `ships` list, by file: the accessors in
    /// `project.rs` are the only ones, so a compiling command reaches the list
    /// only through `DeliveryConfig::declared`.
    #[test]
    fn ships_has_no_compiling_reader() {
        const ADMITTED: &[(&str, usize)] = &[("project.rs", 3)];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&root, &root, &mut files);
        assert!(files.len() > 10, "the scan reads the crate's sources");
        let found: Vec<(String, usize)> = files
            .iter()
            .map(|(rel, source)| (rel.clone(), ships_reads(source)))
            .filter(|(_, n)| *n > 0)
            .collect();
        let admitted: Vec<(String, usize)> = ADMITTED
            .iter()
            .map(|(rel, n)| ((*rel).to_owned(), *n))
            .collect();
        assert_eq!(
            found, admitted,
            "`ships` is read only through its accessors"
        );
    }

    #[test]
    fn ships_scan_sees_a_read() {
        assert_eq!(ships_reads(&format!("let s = cfg{FIELD};\n")), 1);
        assert_eq!(ships_reads(&format!("// cfg{FIELD}\n")), 0);
        assert_eq!(ships_reads(&format!("cfg{FIELD}_for_render()\n")), 0);
    }
}
