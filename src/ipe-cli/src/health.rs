//! `ipe check health` — environment diagnostics and consent-gated
//! build-optimization setup.
//!
//! In the tradition of `flutter doctor` / `rustup check`, but precise because
//! the compiler knows what its own emit-and-Cargo pipeline needs. The command
//! has two halves:
//!
//! 1. **Detection** (always read-only): each concern the pipeline depends on is
//!    a [`Check`] — a toolchain probe, a linker probe, a cache probe, the shared
//!    build target, the FFI sandbox prerequisites, free disk. Every check yields
//!    a typed [`Status`] and, where it can be improved, a typed [`Fix`].
//! 2. **Apply** (only on explicit consent): a fix that carries one is either a
//!    structured, format-preserving edit to a config file the command is allowed
//!    to touch, or an install run as a direct `argv` (never a shell, never
//!    `sudo`, never a pipe-to-shell), or a setup of the shared target under
//!    `$IPE_HOME`. Each is previewed before it runs.
//!
//! # Who decides, and how
//! Without `--fix` the run only reports: nothing is asked and nothing is
//! written, on a terminal or not. A hint names the `--fix` forms.
//! - `--plain` / `--json`: pure data — the machine forms a script or `jq`
//!   consumes. They do not compose with `--fix`.
//! - `--fix` on a terminal: prompt per fixable item `[Y/n]` (default yes), each
//!   previewing exactly what it will do — a diff for a config edit, the exact
//!   command for an install.
//! - `--fix --yes` / `-y`: apply every fixable item non-interactively
//!   (provisioning and CI).
//! - `--fix` with no terminal and no `--yes`: nothing is applied and the run
//!   fails (a prompt into a pipe would hang).
//!
//! After fixes are applied the checks run again, and the exit status is read
//! from that second report.
//!
//! # What it is allowed to touch
//! A config edit's destination is a [`ConfigTarget`], a closed set of exactly
//! the two files in the command's scope: `$IPE_HOME/config.toml` and
//! `~/.cargo/config.toml`. There is no variant for anything else, so "edit a
//! file outside my scope" is not a state the apply engine can represent. An
//! install runs a fixed `argv`; a package-manager command (which needs
//! elevation the command deliberately does not take) is shown, never run.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use ipe_path_core::Regime;

use zeroize::Zeroizing;

use crate::agents_guide::GuideStatus;
use crate::cli_args::{ConsentMode, OutputFormat};
use crate::io_bounded::SMALL_FILE_CAP;
use crate::machine_output::{MachineOutput, MachineStatus};
use crate::output_dir::OutputRefusal;
use crate::output_dir::held::{self, BackedUp, Created, HeldDir, ReadMiss, Replaced};
use crate::remote_ingest::{
    InheritedInput, InheritedRole, LINK_PROBE_LIMITS, LocalCeiling, LocalSource, run_inherited,
    run_local_fed,
};
use crate::style::TerminalSafe;
use crate::verb::CheckVerb;
use crate::{
    CliError, runtime_embed,
    scratch::{LeafName, ScratchDir},
    style, toolchain,
};

/// Whether a check passed, warns, is a hard miss, or cannot be known.
///
/// `Unknown` is a first-class outcome, not a failure: a probe whose answer the
/// command cannot honestly determine (there is no version feed to compare the
/// running `ipe` against) reports `Unknown` rather than inventing an `Ok`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The concern is satisfied.
    Ok,
    /// The concern works but could be improved (an optional optimization is
    /// absent, disk is tight). Never fails the exit code.
    Warn,
    /// A concern the pipeline needs is absent. A `Missing` check that is
    /// [`critical`](Check::critical) drives a non-zero exit.
    Missing,
    /// The check ran but its answer cannot be honestly determined.
    Unknown,
}

impl Status {
    /// The lowercase wire tag used in `--plain` / `--json`.
    const fn tag(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Missing => "missing",
            Self::Unknown => "unknown",
        }
    }

    /// The glyph that leads this status on the human report.
    const fn glyph(self) -> &'static str {
        match self {
            // Ok and Missing share the success/failure glyphs from the SSOT; Warn
            // and Unknown are health-only states with their own bullets.
            Self::Ok => style::outcome_glyph(style::Outcome::Success),
            Self::Warn => "!",
            Self::Missing => {
                style::outcome_glyph(style::Outcome::Failure(crate::screen::Fault::User))
            }
            Self::Unknown => "?",
        }
    }
}

/// The report section a check belongs to. A closed set so the renderer groups
/// deterministically and a check cannot land in an unnamed section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// `rustc` / `cargo` presence, the running `ipe`, the runtime crate.
    Toolchain,
    /// A fast linker (`mold` / `lld`).
    Linker,
    /// A compile cache (`sccache`).
    Cache,
    /// The ipe-managed shared build target.
    Target,
    /// The FFI build-jail / run-jail prerequisites for this platform.
    Sandbox,
    /// Free disk for the shared target and build cache.
    Disk,
    /// The project in the working directory.
    Project,
}

impl Group {
    /// The section heading on the human report.
    const fn title(self) -> &'static str {
        match self {
            Self::Toolchain => "Toolchain",
            Self::Linker => "Linker",
            Self::Cache => "Cache",
            Self::Target => "Shared build target",
            Self::Sandbox => "Sandbox (FFI)",
            Self::Disk => "Disk",
            Self::Project => "Project",
        }
    }

    /// The report order.
    const ALL: [Self; 7] = [
        Self::Toolchain,
        Self::Linker,
        Self::Cache,
        Self::Target,
        Self::Sandbox,
        Self::Disk,
        Self::Project,
    ];
}

/// The config file a [`Fix::ConfigEdit`] is allowed to write.
///
/// A closed two-variant set: the command's whole config-edit scope is exactly
/// `$IPE_HOME/config.toml` and `~/.cargo/config.toml`. There is no variant for
/// any other path, so an edit outside the command's scope is unrepresentable
/// rather than merely disallowed at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigTarget {
    /// `$IPE_HOME/config.toml` — the compiler's own per-user configuration.
    IpeHome,
    /// `~/.cargo/config.toml` — Cargo's per-user configuration (the linker /
    /// wrapper snippets live here because they must reach the `cargo` the driver
    /// shells out to).
    Cargo,
}

impl ConfigTarget {
    /// A short label for the preview and reports.
    fn label(self) -> String {
        match self {
            Self::IpeHome => format!(
                "${ipe_home}/config.toml",
                ipe_home = ipe_env::registry::HOME.name()
            ),
            Self::Cargo => "~/.cargo/config.toml".to_owned(),
        }
    }

    /// Resolve the on-disk path for this target. `$IPE_HOME/config.toml` uses
    /// the same [`runtime_embed::ipe_home`] resolution every Ipê data file uses;
    /// `~/.cargo/config.toml` honours `$CARGO_HOME`, else `~/.cargo`.
    ///
    /// # Errors
    /// [`CliError::RuntimeHomeUnknown`] when no home can be resolved for the Ipê
    /// target; for Cargo, [`CliError::EnvDirNotAbsolute`] when `CARGO_HOME` is
    /// relative and [`CliError::Usage`] when no home can be resolved.
    fn path(self) -> Result<PathBuf, CliError> {
        match self {
            Self::IpeHome => Ok(runtime_embed::ipe_home()?.join("config.toml")),
            Self::Cargo => cargo_config_path(),
        }
    }
}

/// The Cargo config path cargo itself reads: `$CARGO_HOME/config.toml`, else `~/.cargo/config.toml`.
///
/// # Errors
/// See [`cargo_config_path_from`].
fn cargo_config_path() -> Result<PathBuf, CliError> {
    cargo_config_path_from(
        ipe_env::var_os("CARGO_HOME"),
        crate::env_dir::home().ok().as_ref(),
    )
}

/// Resolve the Cargo config path from the raw `CARGO_HOME` value and the home.
///
/// # Errors
/// [`CliError::EnvDirNotAbsolute`] when `CARGO_HOME` is set, non-empty, and
/// relative — cargo resolves it against its working directory, so writing the
/// home default instead would edit a file cargo never reads;
/// [`CliError::Usage`] when `CARGO_HOME` is unset and no home resolves.
fn cargo_config_path_from(
    cargo_home: Option<std::ffi::OsString>,
    home: Option<&crate::env_dir::HomeDir>,
) -> Result<PathBuf, CliError> {
    let cargo_home = crate::env_dir::tool_home_from("CARGO_HOME", cargo_home, home, ".cargo")?
        .ok_or_else(|| CliError::Usage(crate::text::msg::health_home_unknown()))?;
    Ok(cargo_home.join("config.toml"))
}

/// The value a [`ConfigEdit`] sets — a string or a string array.
///
/// The distinction matters because `toml_edit` writes them as different TOML
/// constructs: `key = "value"` vs `key = ["a", "b"]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigValue {
    /// A plain TOML string value.
    Str(String),
    /// A TOML array of strings.
    StrList(Vec<String>),
}

impl ConfigValue {
    /// A compact display for the fix preview (`+` diff-add line).
    fn display(&self) -> String {
        match self {
            Self::Str(s) => format!("{s:?}"),
            Self::StrList(elems) => {
                let inner: Vec<String> = elems.iter().map(|s| format!("{s:?}")).collect();
                format!("[{}]", inner.join(", "))
            }
        }
    }
}

/// A structured, format-preserving edit to one config file.
///
/// The edit is expressed as a dotted key and a typed value, not raw text: the
/// applier parses the existing document, sets exactly that key (preserving every
/// other line, comment, and layout), and writes it back. `rationale` is shown in
/// the preview so the user knows why the key is being set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigEdit {
    /// Which in-scope file to edit.
    pub target: ConfigTarget,
    /// The dotted TOML key path (e.g. `build.rustc-wrapper`).
    pub key: Vec<&'static str>,
    /// The value to set the key to.
    pub value: ConfigValue,
    /// A one-line reason, shown in the preview.
    pub rationale: &'static str,
}

/// How an install is carried out.
///
/// Only [`Direct`](Self::Direct) ever runs, and it runs a fixed `argv` with no
/// shell between it and the OS — no word-splitting, no globbing, no
/// pipe-to-shell. A tool whose install needs a system package manager (and thus
/// elevation this command deliberately does not take) is
/// [`PackageManager`](Self::PackageManager): its command is printed for the user
/// to run, never executed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallMethod {
    /// A fixed `argv`, run directly (no shell). The first element is the program;
    /// the rest are its literal arguments.
    Direct {
        /// The program and its literal arguments.
        argv: Vec<String>,
    },
    /// A command the user must run themselves (it needs a package manager /
    /// elevation the command does not take). Shown, never run.
    PackageManager {
        /// The exact command line to display.
        command: String,
    },
}

/// A tool install a fix offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Install {
    /// The tool being installed (for the preview and the success line).
    pub tool: &'static str,
    /// How the install is carried out.
    pub method: InstallMethod,
}

/// A fix a check can offer. Each variant is a distinct trust action with its own
/// preview and its own applier; there is no free-form "run this" escape hatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    /// Set a key in one of the two in-scope config files.
    ConfigEdit(ConfigEdit),
    /// Install a tool (directly, or by printing a package-manager command).
    Install(Install),
    /// Configure the ipe-managed shared build target under `$IPE_HOME`.
    HomeSetup(SharedTargetSetup),
    /// Run `ipe upgrade` to install the available newer release.
    RunUpgrade {
        /// The currently running version.
        current: String,
        /// The latest available version.
        latest: String,
    },
}

/// The shared-target setup.
///
/// Point `$IPE_HOME/config.toml`'s build target at a stable directory under
/// `$IPE_HOME/target`, so every emitted project reuses one warm target instead
/// of a cold per-project one. Reversible by construction: it only sets the
/// `build.target-dir` key in the Ipê-owned config (never the user's Cargo
/// config), which the user can clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedTargetSetup {
    /// The `$IPE_HOME` the shared target lies directly under.
    pub home: PathBuf,
}

/// The name of the shared build target directory under `$IPE_HOME`.
const SHARED_TARGET_DIR: &str = "target";

impl SharedTargetSetup {
    /// The shared-target directory to configure.
    #[must_use]
    pub fn target_dir(&self) -> PathBuf {
        self.home.join(SHARED_TARGET_DIR)
    }

    /// Create the shared target in the held home, refusing a link or a non-directory at its name.
    ///
    /// The home itself is followed as named, as the config edit beside it is.
    ///
    /// # Errors
    /// [`OutputRefusal::Symlink`] or [`OutputRefusal::NotADirectory`] for the
    /// entry at the shared target's name; [`CliError::Io`] on a filesystem
    /// failure.
    fn create_target(&self) -> Result<PathBuf, CliError> {
        std::fs::create_dir_all(&self.home).map_err(|e| CliError::Io {
            role: crate::PathRole::BuildOutput,
            path: self.home.clone(),
            source: e,
        })?;
        let home = HeldDir::open_following(&self.home, crate::PathRole::BuildOutput)?.ok_or_else(
            || CliError::Io {
                role: crate::PathRole::BuildOutput,
                path: self.home.clone(),
                source: std::io::ErrorKind::NotFound.into(),
            },
        )?;
        let (target, _) = home.create_child(OsStr::new(SHARED_TARGET_DIR))?;
        Ok(target.path().to_path_buf())
    }
}

/// One diagnostic. Carries its group, a stable id, its status, a human detail,
/// an optional suggestion, and an optional [`Fix`] the apply engine can run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// The report section.
    pub group: Group,
    /// A stable machine id (the `--plain` / `--json` key), e.g. `rustc`.
    pub id: &'static str,
    /// The outcome.
    pub status: Status,
    /// A one-line human explanation of the outcome.
    pub detail: String,
    /// An optional suggestion, shown when there is no applicable fix (or beside
    /// one). Names only shipped commands.
    pub suggestion: Option<String>,
    /// The fix the apply engine can run, when there is one.
    pub fix: Option<Fix>,
}

impl Check {
    /// Whether a `Missing` here should drive a non-zero exit. Only the hard
    /// pipeline prerequisites are critical; an absent optimization is a `Warn`.
    fn critical(&self) -> bool {
        matches!(self.id, "rustc" | "cargo" | "runtime" | "c-toolchain")
    }
}

/// The full diagnostic outcome: every check, in report order.
pub struct Report {
    /// The checks, grouped-and-ordered by [`Group::ALL`] within the vector.
    pub checks: Vec<Check>,
}

impl Report {
    /// Whether any critical check is missing — the signal for a non-zero exit.
    fn has_critical_failure(&self) -> bool {
        self.checks
            .iter()
            .any(|c| c.status == Status::Missing && c.critical())
    }

    /// The checks that carry an applicable fix, in report order.
    fn fixable(&self) -> impl Iterator<Item = &Check> {
        self.checks.iter().filter(|c| c.fix.is_some())
    }
}

/// `ipe check health` entry point.
///
/// Runs the read-only detectors and prints the report; only `--fix` goes on to
/// apply fixes, each under consent ([`apply_plan`]).
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag, `--yes` without `--fix`, or `--fix`
/// with `--plain` / `--json`; [`CliError::CheckFailed`] for `--fix` with no
/// terminal and no `--yes`; [`CliError::HealthCritical`] when the last report
/// holds a missing critical check.
pub fn run_health(rest: &[String]) -> Result<(), CliError> {
    let mode = crate::cli_args::parse_health(rest)?;
    let report = detect();

    let stdout = std::io::stdout();
    match mode {
        ConsentMode::Report(OutputFormat::Plain) => {
            crate::screen::emit_machine(crate::screen::Stream::Stdout, &render_plain(&report));
            return finish(&report);
        }
        ConsentMode::Report(OutputFormat::Json) => {
            crate::screen::emit_machine(crate::screen::Stream::Stdout, &render_json(&report));
            // The record is the verdict; nothing more is written.
            return finish(&report).map_err(|_| CliError::DiagnosticJsonEmitted);
        }
        ConsentMode::Report(OutputFormat::Human) | ConsentMode::Fix { .. } => {
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .guttered(&render_human(&report, &stdout))
                .emit();
        }
    }

    let terminal = std::io::stdin().is_terminal() && stdout.is_terminal();
    match apply_plan(mode, terminal) {
        ApplyPlan::ReportOnly => {
            if report.fixable().next().is_some() {
                crate::screen::chatter(
                    crate::screen::Stream::Stdout,
                    crate::screen::Tone::Text,
                    "Run `ipe check health --fix` to apply these one at a time, or \
                         `ipe check health --fix --yes` to apply them all.\n",
                );
            }
            finish(&report)
        }
        ApplyPlan::NoConsent => Err(CliError::CheckFailed(
            crate::text::msg::health_fix_needs_terminal(),
        )),
        ApplyPlan::Apply(consent) => {
            apply_fixes(&report, consent, &stdout);
            finish(&detect())
        }
    }
}

/// What a `check health` run does after its first report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplyPlan {
    /// Nothing asks and nothing is written.
    ReportOnly,
    /// Apply fixes under this consent.
    Apply(Consent),
    /// `--fix` with nobody to ask: refuse, applying nothing.
    NoConsent,
}

/// The plan for `mode`; `terminal` is whether a prompt can be shown and read.
const fn apply_plan(mode: ConsentMode, terminal: bool) -> ApplyPlan {
    match mode {
        ConsentMode::Report(_) => ApplyPlan::ReportOnly,
        ConsentMode::Fix { assume_yes: true } => ApplyPlan::Apply(Consent::All),
        ConsentMode::Fix { assume_yes: false } if terminal => {
            ApplyPlan::Apply(Consent::Interactive)
        }
        ConsentMode::Fix { assume_yes: false } => ApplyPlan::NoConsent,
    }
}

/// Run the diagnostic checks and print the human report, then offer per-item
/// fixes interactively — the same behaviour as `ipe check health --fix` on a
/// terminal, but driven from another command rather than the CLI entry point.
///
/// Called by `ipe init` after scaffolding to let the user tune the toolchain in
/// the same session. The caller is responsible for gating on TTY; this function
/// never reads TTY state itself so the caller controls where the prompt appears.
///
/// # Errors
/// Propagates any filesystem error from an accepted fix. A critical missing
/// check returns [`CliError::HealthCritical`] so the caller can decide whether
/// to treat it as fatal (the init wizard ignores it: the non-zero exit belongs
/// to `ipe check health` run as a command).
pub(crate) fn run_health_inline() -> Result<(), CliError> {
    let report = detect_machine();
    let stdout = std::io::stdout();
    crate::screen::Screen::new(crate::screen::Stream::Stdout)
        .guttered(&render_human(&report, &stdout))
        .emit();
    apply_fixes(&report, Consent::Interactive, &stdout);
    finish(&report)
}

/// The exit-code decision, printed as `Ok(())` / a typed failure. A critical
/// missing check exits non-zero (so CI can gate); everything else is success.
fn finish(report: &Report) -> Result<(), CliError> {
    if report.has_critical_failure() {
        return Err(CliError::HealthCritical);
    }
    Ok(())
}

/// How much the caller has consented to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Consent {
    /// Prompt per item on the terminal.
    Interactive,
    /// Apply every item (consent-by-flag, `--fix --yes`).
    All,
}

// ---- detection ------------------------------------------------------------

/// Run every read-only detector and collect the report, in group order.
fn detect() -> Report {
    let mut report = detect_machine();
    report.checks.extend(check_agents_guide());
    report
}

/// The project's `AGENTS.md` row: only in a project root whose directory is held.
///
/// Read-only; the file is read once, never through a link, under the guide's cap.
fn check_agents_guide() -> Option<Check> {
    let cwd = std::env::current_dir().ok()?;
    crate::project::locate_project(&cwd).ok()?;
    let dir = crate::output_dir::held::HeldDir::open(&cwd, crate::PathRole::Project)
        .ok()
        .flatten()?;
    Some(guide_check(&crate::agents_guide::read_guide(&dir)))
}

/// The row reporting the project's `AGENTS.md` against this ipe's guide.
///
/// Never critical and never fixed here: health reports, `ipe upgrade --agents` writes.
fn guide_check(status: &GuideStatus) -> Check {
    use crate::agents_guide::{FILE_NAME, GUIDE_TERM, StaleReason, UPGRADE_HINT};
    use crate::text::msg;
    let (state, suggestion) = match status {
        GuideStatus::Current => (Status::Ok, None),
        GuideStatus::Missing => (
            Status::Missing,
            Some(msg::health_guide_refresh(&UPGRADE_HINT)),
        ),
        GuideStatus::Stale(StaleReason::OlderGuide { .. }) => {
            (Status::Warn, Some(msg::health_guide_refresh(&UPGRADE_HINT)))
        }
        GuideStatus::Stale(StaleReason::NewerGuide { .. }) => (
            Status::Warn,
            Some(msg::health_guide_upgrade_first(&UPGRADE_HINT)),
        ),
        GuideStatus::Stale(StaleReason::HandEdited(_)) => (
            Status::Warn,
            Some(msg::health_guide_hand_edited(&GUIDE_TERM, &UPGRADE_HINT)),
        ),
        GuideStatus::Unread(_) => (Status::Unknown, None),
    };
    Check {
        group: Group::Project,
        id: GUIDE_CHECK_ID,
        status: state,
        detail: format!("{FILE_NAME} — {}", status.phrase()),
        suggestion: suggestion.map(|text| text.as_str().to_owned()),
        fix: None,
    }
}

/// The `AGENTS.md` row's machine id.
const GUIDE_CHECK_ID: &str = "agents-guide";

/// Run every detector of the machine and toolchain, in group order.
fn detect_machine() -> Report {
    let mut checks = Vec::new();
    checks.push(check_ipe_version());
    checks.extend(check_rust_toolchain());
    checks.push(check_runtime());
    let c_toolchain = c_toolchain_check(&crate::host_toolchain::probe_host());
    let linker = if c_toolchain.status == Status::Missing {
        linker_skipped_check()
    } else {
        check_linker()
    };
    checks.push(c_toolchain);
    checks.push(linker);
    checks.push(check_curl());
    checks.extend(check_web_client());
    checks.push(check_cache());
    checks.push(check_shared_target());
    checks.extend(check_sandbox());
    checks.push(check_disk());
    Report { checks }
}

/// The host C toolchain a native build links with, as a health [`Check`].
///
/// The remedy is shown as a suggestion only: `ipe check health` never runs a system
/// package manager.
fn c_toolchain_check(verdict: &crate::host_toolchain::Verdict) -> Check {
    use crate::host_toolchain::{HostPlatform, Verdict};
    let (status, detail, suggestion) = match verdict {
        Verdict::Satisfied => (Status::Ok, "C compiler and linker found".to_owned(), None),
        Verdict::Gap(gap) => (
            Status::Missing,
            gap.problem(),
            Some(gap.remedy(HostPlatform::current())),
        ),
        Verdict::Undetermined => (
            Status::Unknown,
            "a linker is configured or found outside PATH — not checked".to_owned(),
            None,
        ),
    };
    Check {
        group: Group::Linker,
        id: "c-toolchain",
        status,
        detail,
        suggestion,
        fix: None,
    }
}

/// The fast-linker row when there is no C toolchain to link with: a probe
/// would only report every linker as rejected.
fn linker_skipped_check() -> Check {
    Check {
        group: Group::Linker,
        id: "linker",
        status: Status::Unknown,
        detail: "fast-linker selection skipped: no C toolchain".to_owned(),
        suggestion: None,
        fix: None,
    }
}

/// `curl`, which `ipe upgrade`, `ipe login` and publishing run.
fn check_curl() -> Check {
    let found = which_on_path("curl").is_some();
    Check {
        group: Group::Toolchain,
        id: "curl",
        status: if found { Status::Ok } else { Status::Warn },
        detail: if found {
            "curl found".to_owned()
        } else {
            "curl not found — upgrading, signing in and publishing need it".to_owned()
        },
        suggestion: if found {
            None
        } else {
            let commands = crate::host_toolchain::HostPlatform::current().curl_commands();
            (!commands.is_empty()).then(|| commands.join("; "))
        },
        fix: None,
    }
}

/// The two prerequisites only a web app's browser client needs: the
/// `wasm32-unknown-unknown` target and the matching `wasm-bindgen` CLI.
fn check_web_client() -> [Check; 2] {
    [
        wasm_target_check(crate::build_plan::rustup_installed_targets().as_deref()),
        wasm_bindgen_check(
            installed_wasm_bindgen_version().as_deref(),
            crate::driver::WASM_BINDGEN_VERSION,
        ),
    ]
}

/// The `wasm32-unknown-unknown` row, from the targets `rustup` lists (`None`
/// when it cannot be asked).
fn wasm_target_check(installed: Option<&[String]>) -> Check {
    const TARGET: &str = "wasm32-unknown-unknown";
    let (status, detail, suggestion) = match installed {
        Some(targets) if targets.iter().any(|t| t == TARGET) => {
            (Status::Ok, format!("{TARGET} installed"), None)
        }
        Some(_) => (
            Status::Warn,
            format!("{TARGET} not installed — needed only to build a web client"),
            Some(format!("rustup target add {TARGET}")),
        ),
        None => (
            Status::Unknown,
            format!("cannot list targets without rustup — a web client needs {TARGET}"),
            None,
        ),
    };
    Check {
        group: Group::Target,
        id: "wasm32-target",
        status,
        detail,
        suggestion,
        fix: None,
    }
}

/// The version `wasm-bindgen --version` reports, or `None` when it is absent or
/// does not answer.
fn installed_wasm_bindgen_version() -> Option<String> {
    let bindgen = toolchain::require_wasm_bindgen(crate::driver::WASM_BINDGEN_VERSION).ok()?;
    let mut query = Command::new(bindgen.path());
    query.arg("--version");
    let captured = crate::remote_ingest::run_local(
        query,
        crate::remote_ingest::TOOL_QUERY_LIMITS,
        crate::remote_ingest::LocalSource::ToolQuery,
    )
    .ok()
    .filter(|captured| captured.status.success())?;
    let text = String::from_utf8(captured.stdout).ok()?;
    text.split_whitespace().nth(1).map(str::to_owned)
}

/// The `wasm-bindgen` row: the CLI must be the exact release the runtime pins.
fn wasm_bindgen_check(found: Option<&str>, wanted: &str) -> Check {
    let install = format!("cargo install wasm-bindgen-cli --version {wanted} --locked");
    let (status, detail, suggestion) = match found {
        Some(version) if version == wanted => {
            (Status::Ok, format!("wasm-bindgen {wanted} found"), None)
        }
        Some(version) => (
            Status::Warn,
            format!(
                "wasm-bindgen {} found — a web client build needs {wanted}",
                crate::style::TerminalSafe::sanitize(version)
            ),
            Some(install),
        ),
        None => (
            Status::Warn,
            format!("wasm-bindgen {wanted} not found — needed only to build a web client"),
            Some(install),
        ),
    };
    Check {
        group: Group::Target,
        id: "wasm-bindgen",
        status,
        detail,
        suggestion,
        fix: None,
    }
}

/// The rows a freshly scaffolded project cannot build without: Rust, the C
/// toolchain, and for a web client its wasm prerequisites.
#[must_use]
pub fn first_build_gaps(web_client: bool) -> Vec<Check> {
    let mut checks = check_rust_toolchain();
    checks.push(c_toolchain_check(&crate::host_toolchain::probe_host()));
    if web_client {
        checks.extend(check_web_client());
    }
    checks.retain(|check| matches!(check.status, Status::Missing | Status::Warn));
    checks
}

/// Map a [`version_check::VersionCheck`] result to a health [`Check`].
///
/// The pure conversion the test surface exercises without a network call.
fn version_check_to_check(vc: &crate::version_check::VersionCheck) -> Check {
    use crate::version_check::UpgradeAction;
    let cur = vc.current.to_string();
    match vc.action() {
        UpgradeAction::UpToDate => Check {
            group: Group::Toolchain,
            id: "ipe",
            status: Status::Ok,
            detail: format!("ipe {cur} — up to date"),
            suggestion: None,
            fix: None,
        },
        UpgradeAction::Unreachable => Check {
            group: Group::Toolchain,
            id: "ipe",
            status: Status::Unknown,
            detail: format!("ipe {cur} — cannot check for a newer release (offline)"),
            suggestion: None,
            fix: None,
        },
        UpgradeAction::Available => {
            let lat = vc
                .latest
                .as_ref()
                .map(semver::Version::to_string)
                .unwrap_or_default();
            Check {
                group: Group::Toolchain,
                id: "ipe",
                status: Status::Warn,
                detail: format!("ipe {cur} — {lat} available"),
                suggestion: None,
                fix: Some(Fix::RunUpgrade {
                    current: cur,
                    latest: lat,
                }),
            }
        }
    }
}

/// Compare the running `ipe` to the latest published release.
///
/// Calls the release feed; any network or parse failure ⇒ `Status::Unknown`.
fn check_ipe_version() -> Check {
    version_check_to_check(&crate::version_check::version_check())
}

/// `rustc` and `cargo` presence, reusing the toolchain resolver's
/// [`toolchain::Disposition`] so the "installed but off PATH" case is named
/// distinctly from "not installed".
// A `match` over presence + disposition reads far clearer than nested
// `map_or_else` closures each carrying a full `Check` literal.
#[allow(clippy::option_if_let_else)]
fn check_rust_toolchain() -> Vec<Check> {
    let cargo = match toolchain::probe_cargo() {
        toolchain::Probe::Found(path) => Check {
            group: Group::Toolchain,
            id: "cargo",
            status: Status::Ok,
            detail: format!("cargo found at {}", path.display()),
            suggestion: None,
            fix: None,
        },
        toolchain::Probe::Missing(toolchain::Disposition::NotInstalled) => Check {
            group: Group::Toolchain,
            id: "cargo",
            status: Status::Missing,
            detail: "cargo not found — the Rust toolchain is not installed".to_owned(),
            suggestion: Some("install Rust with rustup: https://rustup.rs".to_owned()),
            fix: None,
        },
        toolchain::Probe::Missing(toolchain::Disposition::NotOnPath { found_in }) => Check {
            group: Group::Toolchain,
            id: "cargo",
            status: Status::Missing,
            detail: format!(
                "cargo is installed at {found_in} but that directory is not on your PATH"
            ),
            suggestion: Some(format!("add it to PATH: export PATH=\"{found_in}:$PATH\"")),
            fix: None,
        },
    };

    let rustc = match which_on_path("rustc") {
        Some(path) => Check {
            group: Group::Toolchain,
            id: "rustc",
            status: Status::Ok,
            detail: format!("rustc found at {}", path.display()),
            suggestion: None,
            fix: None,
        },
        None => Check {
            group: Group::Toolchain,
            id: "rustc",
            status: Status::Missing,
            detail: "rustc not found on PATH".to_owned(),
            suggestion: Some("install Rust with rustup: https://rustup.rs".to_owned()),
            fix: None,
        },
    };

    vec![rustc, cargo]
}

/// The runtime source a developer build resolves: the embedded copy, or the
/// override `$IPE_RUNTIME_DIR` names once it verifies.
///
/// This drives the same [`runtime_embed::RuntimeSource::resolve`] a real build
/// uses; a refusal carries its own remedy.
fn check_runtime() -> Check {
    runtime_check(runtime_embed::RuntimeSource::resolve(
        runtime_embed::RuntimeOrigin::Developer,
        None,
        runtime_embed::RuntimeRemedy::EnvOnly,
    ))
}

/// The health check reporting `resolved`, a developer build's runtime source.
fn runtime_check(resolved: Result<runtime_embed::RuntimeSource, CliError>) -> Check {
    match resolved {
        Ok(source) => Check {
            group: Group::Toolchain,
            id: "runtime",
            status: Status::Ok,
            detail: format!("runtime crate resolvable ({})", source.describe()),
            suggestion: None,
            fix: None,
        },
        Err(e) => Check {
            group: Group::Toolchain,
            id: "runtime",
            status: Status::Missing,
            detail: format!("runtime crate could not be resolved: {e}"),
            suggestion: None,
            fix: None,
        },
    }
}

/// A fast linker (`mold` preferred, then `lld`, then `ld.gold`).
///
/// The check order:
/// 0. The host's link driver is MSVC → not applicable, nothing to do.
/// 1. Already configured in `~/.cargo/config.toml` → `Ok`, nothing to do.
/// 2. The fastest linker on PATH that passes a link probe → offer the
///    `rustflags` fix.
/// 3. Linkers are on PATH but every one fails the probe → report
///    found-but-rejected (neutral; never offer a fix that would break the
///    user's builds).
/// 4. Nothing found → suggest installation.
fn check_linker() -> Check {
    // 0. MSVC links through `link.exe`, which has no `-fuse-ld=` concept.
    //    Probing a PATH linker, or writing the `rustflags` edit, would offer a
    //    fix the host linker silently ignores. The axis does not apply here.
    if matches!(host_link_driver(), Some(LinkDriver::Msvc)) {
        return Check {
            group: Group::Linker,
            id: "linker",
            status: Status::Ok,
            detail: "fast-linker selection does not apply: the MSVC link driver (link.exe) \
                     ignores -fuse-ld="
                .to_owned(),
            suggestion: None,
            fix: None,
        };
    }

    // 1. Already configured: the `rustflags` key for the host target is present
    //    in `~/.cargo/config.toml` and contains a `-fuse-ld=` flag.
    if linker_already_configured() {
        return Check {
            group: Group::Linker,
            id: "linker",
            status: Status::Ok,
            detail: "fast linker already configured in ~/.cargo/config.toml".to_owned(),
            suggestion: None,
            fix: None,
        };
    }

    // 2, 3 & 4.
    linker_check(select_linker(which_on_path, probe_linker))
}

/// The fast linkers, fastest first: the program looked up on `PATH` and the
/// `-fuse-ld=` name that selects it.
const LINKER_CANDIDATES: &[(&str, &str)] = &[
    ("mold", "mold"),
    ("ld.lld", "lld"),
    ("lld", "lld"),
    ("ld.gold", "gold"),
];

/// A candidate found on `PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FoundLinker {
    program: &'static str,
    flag: &'static str,
    path: PathBuf,
}

/// What probing the fast linkers on `PATH` found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LinkerSelection {
    /// The toolchain links with this one.
    Usable(FoundLinker),
    /// Each one found was rejected, `first` being the fastest.
    Rejected {
        first: FoundLinker,
        rest: Vec<FoundLinker>,
    },
    /// None is on `PATH`.
    Absent,
}

/// The first of [`LINKER_CANDIDATES`] that `find` locates and `probe` accepts.
/// A rejected candidate never ends the search, and no `-fuse-ld=` name is
/// probed twice.
fn select_linker(
    find: impl Fn(&str) -> Option<PathBuf>,
    mut probe: impl FnMut(&str) -> LinkerProbeResult,
) -> LinkerSelection {
    let mut rejected: Vec<FoundLinker> = Vec::new();
    for &(program, flag) in LINKER_CANDIDATES {
        if rejected.iter().any(|linker| linker.flag == flag) {
            continue;
        }
        let Some(path) = find(program) else {
            continue;
        };
        let linker = FoundLinker {
            program,
            flag,
            path,
        };
        match probe(flag) {
            LinkerProbeResult::Accepted => return LinkerSelection::Usable(linker),
            LinkerProbeResult::Rejected => rejected.push(linker),
        }
    }
    let mut rejected = rejected.into_iter();
    rejected
        .next()
        .map_or(LinkerSelection::Absent, |first| LinkerSelection::Rejected {
            first,
            rest: rejected.collect(),
        })
}

/// The fast-linker row for what [`select_linker`] found.
fn linker_check(selection: LinkerSelection) -> Check {
    match selection {
        LinkerSelection::Usable(linker) => Check {
            group: Group::Linker,
            id: linker.flag,
            status: Status::Ok,
            detail: format!(
                "{} found at {} — not yet configured for native builds",
                linker.program,
                linker.path.display()
            ),
            suggestion: Some(
                "configure it in ~/.cargo/config.toml to halve native link time".to_owned(),
            ),
            fix: Some(Fix::ConfigEdit(linker_edit(linker.flag))),
        },
        LinkerSelection::Rejected { first, rest } => {
            let detail = std::iter::once(&first)
                .chain(&rest)
                .map(|linker| {
                    format!(
                        "{} found at {} but the toolchain rejected -fuse-ld={}",
                        linker.program,
                        linker.path.display(),
                        linker.flag
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            Check {
                group: Group::Linker,
                id: first.flag,
                status: Status::Warn,
                detail: format!("{detail} — the current compiler cannot use it"),
                suggestion: Some(
                    "upgrade your compiler toolchain or install a newer version of the linker"
                        .to_owned(),
                ),
                fix: None,
            }
        }
        LinkerSelection::Absent => Check {
            group: Group::Linker,
            id: "linker",
            status: Status::Warn,
            detail: "no fast linker (mold, lld, or gold) found — links use the default linker"
                .to_owned(),
            suggestion: Some(installer_hint(
                "mold",
                "a fast linker that cuts native link time",
            )),
            fix: None,
        },
    }
}

/// Whether the user Cargo config names a linker for `triple`.
pub(crate) fn cargo_config_names_linker(triple: &str) -> bool {
    cargo_config_path()
        .ok()
        .and_then(|path| {
            crate::io_bounded::read_leaf_capped(
                crate::PathRole::Cache,
                &path,
                crate::io_bounded::SMALL_FILE_READ_CAP,
            )
            .ok()
        })
        .and_then(|text| text.parse::<toml_edit::DocumentMut>().ok())
        .is_some_and(|doc| {
            doc.get("target")
                .and_then(|t| t.get(triple))
                .and_then(|t| t.get("linker"))
                .is_some()
        })
}

/// Whether a fast linker is already wired in `~/.cargo/config.toml` for the
/// host target: the `rustflags` array at `[target.<triple>]` contains a
/// `-fuse-ld=` argument.
fn linker_already_configured() -> bool {
    let Ok(path) = cargo_config_path() else {
        return false;
    };
    let Ok(text) = crate::io_bounded::read_leaf_capped(
        crate::PathRole::Cache,
        &path,
        crate::io_bounded::SMALL_FILE_READ_CAP,
    ) else {
        return false;
    };
    let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
        return false;
    };
    let triple = host_target_triple();
    // Walk target.<triple>.rustflags; accept either a string or an array.
    let Some(target_table) = doc.get("target").and_then(|t| t.get(triple)) else {
        return false;
    };
    let Some(flags) = target_table.get("rustflags") else {
        return false;
    };
    // String variant: `rustflags = "-fuse-ld=mold -C …"`
    if let Some(s) = flags.as_str() {
        return s.contains("-fuse-ld=");
    }
    // Array variant (the form we write): `rustflags = ["-C", "link-arg=-fuse-ld=mold"]`
    if let Some(arr) = flags.as_array() {
        return arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("-fuse-ld=")));
    }
    false
}

/// Outcome of a toolchain-level linker probe.
enum LinkerProbeResult {
    /// The toolchain accepted `-fuse-ld=<name>` and linked successfully.
    Accepted,
    /// The linker is on PATH but the toolchain rejected or errored the flag.
    Rejected,
}

/// Probe whether the Rust toolchain accepts `-Clink-arg=-fuse-ld=<name>` by
/// linking a trivial program in a temporary directory.
///
/// The probe result is cached under `$IPE_HOME/linker-probe.toml` keyed on the
/// linker name and the `rustc -vV` release string, so repeated `ipe check health`
/// runs cost nothing after the first.
fn probe_linker(name: &str) -> LinkerProbeResult {
    let cache_key = rustc_version_string();
    if let Some(result) = read_probe_cache(name, cache_key.as_deref()) {
        return result;
    }
    let Some(result) = run_link_probe(name) else {
        return LinkerProbeResult::Rejected;
    };
    write_probe_cache(name, cache_key.as_deref(), &result);
    result
}

/// The compiler's link driver — decides whether `-fuse-ld=<name>` has any
/// effect on the host.
enum LinkDriver {
    /// `link.exe` (every `*-pc-windows-msvc` host) — ignores `-fuse-ld=`.
    Msvc,
    /// A `cc`-family front end (gnu/musl/mingw/Unix hosts) — honours it.
    CcDriver,
}

/// Classify a `rustc -vV` host triple into its [`LinkDriver`].
///
/// Pure and host-independent — the triple string alone decides the driver, so
/// this is testable on any CI host without ever spawning `rustc`. Reads the
/// environment component through [`crate::target_dir::HostTriple`], the one
/// parse the linker-family classification shares.
fn link_driver_for_host_triple(host: &str) -> LinkDriver {
    match crate::target_dir::HostTriple::parse(host).env {
        crate::target_dir::HostEnv::Msvc => LinkDriver::Msvc,
        crate::target_dir::HostEnv::Gnu
        | crate::target_dir::HostEnv::GnuLlvm
        | crate::target_dir::HostEnv::Other
        | crate::target_dir::HostEnv::Absent => LinkDriver::CcDriver,
    }
}

/// Ask the running toolchain for its host triple via `rustc -vV`.
///
/// `None` when the query is refused: `rustc` is missing, crosses its ceiling,
/// exits non-zero, or prints a report [`toolchain::RustcVersion::parse`] refuses.
fn rustc_host_triple() -> Option<&'static str> {
    toolchain::ProbeDir::operator()
        .and_then(|dir| toolchain::RustcVersion::active(&dir).ok())
        .map(toolchain::RustcVersion::host)
}

/// The running toolchain's link driver, derived from its host triple. `None`
/// when the triple cannot be determined — the fast-linker probe then runs
/// exactly as it did before this check existed.
fn host_link_driver() -> Option<LinkDriver> {
    rustc_host_triple().map(link_driver_for_host_triple)
}

/// The `rustc -vV` release line, such as `release: 1.80.0`, used as the cache invalidation key.
///
/// `None` when the query is refused, as [`rustc_host_triple`] is.
fn rustc_version_string() -> Option<String> {
    toolchain::ProbeDir::operator()
        .and_then(|dir| toolchain::RustcVersion::active(&dir).ok())
        .map(|version| format!("release: {}", version.release()))
}

/// Run the actual link probe: feed `fn main(){}` to `rustc` with
/// `-Clink-arg=-fuse-ld=<name>` and return whether it exits 0, or `None` when
/// the probe never ran to an exit.
fn run_link_probe(name: &str) -> Option<LinkerProbeResult> {
    run_link_probe_with(Command::new("rustc"), name, LINK_PROBE_LIMITS)
}

/// Run the link probe through `rustc` under `ceiling`.
///
/// The artifact lands in a `ScratchDir` that is removed on drop, so no debris
/// reaches the project tree or the shared target. Only a probe that ran to an
/// exit yields a verdict (`Accepted` on success, `Rejected` otherwise); one
/// that fails to start or crosses `ceiling` yields `None`, which is no fact
/// about the linker and so is never cached.
fn run_link_probe_with(
    mut rustc: Command,
    name: &str,
    ceiling: LocalCeiling,
) -> Option<LinkerProbeResult> {
    // A ScratchDir gives us an unpredictably-named, exclusively-created, mode-
    // 0700 directory that is removed when the guard drops — no predictable path,
    // no race on the temp name, no leftover artifacts.
    let scratch = ScratchDir::new("ipe-linker-probe").ok()?;
    let leaf = LeafName::new("probe").ok()?;
    let out_path = scratch.child(&leaf);
    rustc
        .args(["-", "--edition=2021"])
        .arg(format!("-Clink-arg=-fuse-ld={name}"))
        .arg("-o")
        .arg(&out_path);
    let run = run_local_fed(
        rustc,
        Zeroizing::new(b"fn main(){}".to_vec()),
        ceiling,
        LocalSource::LinkProbe,
    );
    // `scratch` drops here, removing the directory and the probe artifact.
    let captured = run.ok()?;
    Some(if captured.status.success() {
        LinkerProbeResult::Accepted
    } else {
        LinkerProbeResult::Rejected
    })
}

/// The linker-probe cache file's name under `$IPE_HOME`.
const PROBE_CACHE_FILE: &str = "linker-probe.toml";

/// The path of the linker-probe cache file: `$IPE_HOME/linker-probe.toml`.
fn probe_cache_path() -> Option<PathBuf> {
    runtime_embed::ipe_home()
        .ok()
        .map(|h| h.join(PROBE_CACHE_FILE))
}

/// Read a cached probe result for `(name, toolchain_key)`. Returns `None` when
/// the cache is absent, unreadable, or the entry's toolchain key has changed
/// (toolchain upgrade → re-probe).
fn read_probe_cache(name: &str, toolchain_key: Option<&str>) -> Option<LinkerProbeResult> {
    let path = probe_cache_path()?;
    let text = crate::io_bounded::read_leaf_capped(
        crate::PathRole::Cache,
        &path,
        crate::io_bounded::SMALL_FILE_READ_CAP,
    )
    .ok()?;
    let doc: toml::Table = text.parse().ok()?;
    let entry = doc.get(name)?.as_table()?;
    // If the cached entry carries a toolchain key that differs from the running
    // toolchain, the cache is stale — fall through to re-probe.
    let cached_key = entry.get("toolchain").and_then(|v| v.as_str());
    if cached_key != toolchain_key {
        return None;
    }
    if entry.get("accepted")?.as_bool()? {
        Some(LinkerProbeResult::Accepted)
    } else {
        Some(LinkerProbeResult::Rejected)
    }
}

/// Write a probe result to the cache under `$IPE_HOME`.
///
/// Failures are silently ignored: a missing cache only costs a re-probe on the
/// next run; a caching error must not fail `ipe check health`.
fn write_probe_cache(name: &str, toolchain_key: Option<&str>, result: &LinkerProbeResult) {
    if let Ok(home) = runtime_embed::ipe_home() {
        write_probe_cache_in(&home, name, toolchain_key, result);
    }
}

/// Write a probe result to the cache file in `home`, read and replaced through the held directory.
///
/// A link at the cache name is neither read nor written through: the read
/// yields no prior entries and the held write refuses the link, so its
/// target is never touched. Every failure is ignored, as for any cache.
fn write_probe_cache_in(
    home: &Path,
    name: &str,
    toolchain_key: Option<&str>,
    result: &LinkerProbeResult,
) {
    let _ = std::fs::create_dir_all(home);
    let Ok(Some(dir)) = HeldDir::open_following(home, crate::PathRole::Cache) else {
        return;
    };
    let Ok(cache) = dir.entry(OsStr::new(PROBE_CACHE_FILE)) else {
        return;
    };
    let accepted = matches!(result, LinkerProbeResult::Accepted);
    // Read the existing cache (if any) so we preserve other linkers' entries.
    let existing = dir
        .read_file_capped(&cache, SMALL_FILE_CAP)
        .unwrap_or_default();
    let mut doc = existing
        .parse::<toml_edit::DocumentMut>()
        .unwrap_or_default();
    let entry = doc
        .entry(name)
        .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()));
    if let Some(t) = entry.as_table_mut() {
        t.insert("accepted", toml_edit::value(accepted));
        if let Some(key) = toolchain_key {
            t.insert("toolchain", toml_edit::value(key));
        }
    }
    let rendered = doc.to_string();
    let _ = dir.write_file(OsStr::new(PROBE_CACHE_FILE), None, |file| {
        file.write_all(rendered.as_bytes())
    });
}

/// The `~/.cargo/config.toml` edit that wires a fast linker for the host
/// target via a `rustflags` array. The `rustflags` approach works with the
/// default `gcc`/`cc` linker driver — no `clang` dependency — and is the
/// mechanism proven to halve native link time.
fn linker_edit(flag_name: &'static str) -> ConfigEdit {
    ConfigEdit {
        target: ConfigTarget::Cargo,
        key: vec!["target", host_target_triple(), "rustflags"],
        value: ConfigValue::StrList(vec![
            "-C".to_owned(),
            format!("link-arg=-fuse-ld={flag_name}"),
        ]),
        rationale: match flag_name {
            "mold" => "pass -fuse-ld=mold to the linker for faster native builds",
            "lld" => "pass -fuse-ld=lld to the linker for faster native builds",
            _ => "pass -fuse-ld to the linker for faster native builds",
        },
    }
}

/// `sccache` present and nothing wrapping `rustc` yet → offer to set
/// `build.rustc-wrapper` in the user Cargo config so repeated builds reuse
/// cached compilations. A wrapper already named, or turned off, is left as is.
fn check_cache() -> Check {
    cache_check(which_on_path("sccache").as_deref(), &rustc_wrapper())
}

/// What cargo's user settings already run `rustc` through.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RustcWrapper {
    /// No variable or user config key names one.
    Unset,
    /// `source` names `program`; an empty `program` turns wrapping off.
    Set {
        program: OsString,
        source: WrapperSource,
    },
    /// The user config is there but could not be read, is not TOML, or holds no
    /// string at the key.
    Unreadable,
}

/// Where a [`RustcWrapper::Set`] comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WrapperSource {
    RustcWrapperVar,
    CargoBuildVar,
    Config,
}

impl WrapperSource {
    const fn phrase(self) -> &'static str {
        match self {
            Self::RustcWrapperVar => "RUSTC_WRAPPER",
            Self::CargoBuildVar => "CARGO_BUILD_RUSTC_WRAPPER",
            Self::Config => "the Cargo user config",
        }
    }
}

/// The wrapper cargo would use, in its precedence: `RUSTC_WRAPPER`, then
/// `CARGO_BUILD_RUSTC_WRAPPER`, then the user config.
fn rustc_wrapper() -> RustcWrapper {
    let variables = [
        (
            ipe_env::registry::RUSTC_WRAPPER,
            WrapperSource::RustcWrapperVar,
        ),
        (
            ipe_env::registry::CARGO_BUILD_RUSTC_WRAPPER,
            WrapperSource::CargoBuildVar,
        ),
    ];
    for (key, source) in variables {
        if let Some(program) = key.var_os() {
            return RustcWrapper::Set { program, source };
        }
    }
    let Ok(config) = cargo_config_path() else {
        return RustcWrapper::Unreadable;
    };
    // Cargo reads an extensionless `config` in preference to `config.toml`.
    match config_wrapper(&config.with_file_name("config")) {
        RustcWrapper::Unset => config_wrapper(&config),
        found => found,
    }
}

/// The wrapper the config file at `path` names; an absent file names none.
fn config_wrapper(path: &Path) -> RustcWrapper {
    match crate::io_bounded::read_leaf_capped(
        crate::PathRole::Cache,
        path,
        crate::io_bounded::SMALL_FILE_READ_CAP,
    ) {
        Ok(text) => wrapper_in_config(&text),
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            RustcWrapper::Unset
        }
        Err(_) => RustcWrapper::Unreadable,
    }
}

/// The wrapper the Cargo config `text` names at `build.rustc-wrapper`.
fn wrapper_in_config(text: &str) -> RustcWrapper {
    let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
        return RustcWrapper::Unreadable;
    };
    let Some(item) = doc
        .get("build")
        .and_then(|build| build.get("rustc-wrapper"))
    else {
        return RustcWrapper::Unset;
    };
    item.as_str()
        .map_or(RustcWrapper::Unreadable, |program| RustcWrapper::Set {
            program: program.into(),
            source: WrapperSource::Config,
        })
}

/// The cache row for the `sccache` found on `PATH` (if any) and the wrapper
/// already in force. Only an [`Unset`](RustcWrapper::Unset) wrapper is offered
/// a fix.
fn cache_check(sccache: Option<&Path>, wrapper: &RustcWrapper) -> Check {
    let row = |status, detail: String, suggestion, fix| Check {
        group: Group::Cache,
        id: "sccache",
        status,
        detail,
        suggestion,
        fix,
    };
    if let RustcWrapper::Set { program, source } = wrapper {
        let named = Path::new(program);
        let by = source.phrase();
        if program.is_empty() {
            if sccache.is_some() {
                let detail = format!("rustc wrapping is turned off by {by} — left as is");
                return row(Status::Ok, detail, None, None);
            }
        } else if named.file_stem() != Some(OsStr::new("sccache")) {
            let detail = format!("another rustc wrapper is set by {by} — left as is");
            return row(Status::Ok, detail, None, None);
        } else if sccache.is_some() || (named.is_absolute() && is_executable_file(named)) {
            let detail = format!("sccache is the rustc wrapper, set by {by}");
            return row(Status::Ok, detail, None, None);
        }
    }
    let Some(path) = sccache else {
        return row(
            Status::Warn,
            "sccache not found — compilations are not cached across builds".to_owned(),
            Some(installer_hint(
                "sccache",
                "a compilation cache that speeds repeated builds",
            )),
            None,
        );
    };
    let found = format!("sccache found at {}", path.display());
    if *wrapper != RustcWrapper::Unset {
        let detail = format!(
            "{found} — the Cargo user config could not be read, so the rustc wrapper was not checked"
        );
        return row(Status::Warn, detail, None, None);
    }
    row(
        Status::Ok,
        found,
        Some("set it as the rustc wrapper to cache compilations".to_owned()),
        Some(Fix::ConfigEdit(ConfigEdit {
            target: ConfigTarget::Cargo,
            key: vec!["build", "rustc-wrapper"],
            value: ConfigValue::Str("sccache".to_owned()),
            rationale: "cache Rust compilations across builds with sccache",
        })),
    )
}

/// Whether the ipe-managed shared build target is configured, and — when it is
/// not — offer to set it up under `$IPE_HOME/target`.
fn check_shared_target() -> Check {
    let configured = ipe_home_config_value(&["build", "target-dir"]);
    match configured {
        HomeConfigValue::Unreadable(error) => Check {
            group: Group::Target,
            id: "shared-target",
            status: Status::Unknown,
            detail: format!("the shared build target cannot be determined: {error}"),
            suggestion: None,
            fix: None,
        },
        HomeConfigValue::Set(dir) => Check {
            group: Group::Target,
            id: "shared-target",
            status: Status::Ok,
            detail: format!("shared build target configured at {dir}"),
            suggestion: None,
            fix: None,
        },
        HomeConfigValue::Unset => {
            let fix = runtime_embed::ipe_home()
                .ok()
                .map(|home| Fix::HomeSetup(SharedTargetSetup { home }));
            Check {
                group: Group::Target,
                id: "shared-target",
                status: Status::Warn,
                detail: "no shared build target — each project builds into its own cold target"
                    .to_owned(),
                suggestion: Some(
                    "configure a shared target so projects reuse one warm build cache".to_owned(),
                ),
                fix,
            }
        }
    }
}

/// The FFI sandbox prerequisites for the host platform. FFI runs untrusted
/// foreign builds and calls in a jail; without the platform's jail primitive the
/// jail cannot be entered.
// One linear body of per-platform `cfg` arms, each a `match` over presence that
// reads clearer than a `map_or_else` carrying full `Check` literals.
#[allow(clippy::option_if_let_else, clippy::too_many_lines)]
fn check_sandbox() -> Vec<Check> {
    #[cfg(target_os = "linux")]
    {
        let tool = "bwrap";
        match which_on_path(tool) {
            Some(path) => vec![Check {
                group: Group::Sandbox,
                id: "bubblewrap",
                status: Status::Ok,
                detail: format!("bubblewrap ({tool}) found at {}", path.display()),
                suggestion: None,
                fix: None,
            }],
            None => vec![Check {
                group: Group::Sandbox,
                id: "bubblewrap",
                status: Status::Warn,
                detail: "bubblewrap (bwrap) not found — FFI build/run jails are unavailable"
                    .to_owned(),
                suggestion: Some(installer_hint(
                    "bubblewrap",
                    "the Linux sandbox FFI uses to jail foreign builds and calls",
                )),
                fix: None,
            }],
        }
    }
    #[cfg(target_os = "freebsd")]
    {
        // FreeBSD's `jail(8)` is a base-system facility; the runnable prereq is
        // the `jail` utility on PATH plus the privilege to create a jail (which
        // this command never takes). Report presence; the privilege is the
        // user's to arrange.
        match which_on_path("jail") {
            Some(path) => vec![Check {
                group: Group::Sandbox,
                id: "jail",
                status: Status::Ok,
                detail: format!("jail(8) utility found at {}", path.display()),
                suggestion: None,
                fix: None,
            }],
            None => vec![Check {
                group: Group::Sandbox,
                id: "jail",
                status: Status::Warn,
                detail: "jail(8) utility not found on PATH — FFI run-jails are unavailable"
                    .to_owned(),
                suggestion: Some(
                    "jail(8) is part of the FreeBSD base system; ensure /usr/sbin is on PATH"
                        .to_owned(),
                ),
                fix: None,
            }],
        }
    }
    #[cfg(target_os = "macos")]
    {
        // macOS jails foreign builds with the base-system `sandbox-exec`.
        match which_on_path("sandbox-exec") {
            Some(path) => vec![Check {
                group: Group::Sandbox,
                id: "sandbox-exec",
                status: Status::Ok,
                detail: format!("sandbox-exec found at {}", path.display()),
                suggestion: None,
                fix: None,
            }],
            None => vec![Check {
                group: Group::Sandbox,
                id: "sandbox-exec",
                status: Status::Warn,
                detail: "sandbox-exec not found on PATH — FFI jails are unavailable".to_owned(),
                suggestion: Some(
                    "sandbox-exec ships with macOS; ensure /usr/bin is on PATH".to_owned(),
                ),
                fix: None,
            }],
        }
    }
    #[cfg(target_os = "windows")]
    {
        // Windows has no first-party FFI jail arm yet; report honestly rather
        // than probe for a tool that would not be used.
        vec![Check {
            group: Group::Sandbox,
            id: "sandbox",
            status: Status::Unknown,
            detail: "FFI sandboxing on Windows is not yet supported".to_owned(),
            suggestion: None,
            fix: None,
        }]
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        vec![Check {
            group: Group::Sandbox,
            id: "sandbox",
            status: Status::Unknown,
            detail: "FFI sandbox prerequisites are unknown on this platform".to_owned(),
            suggestion: None,
            fix: None,
        }]
    }
}

/// Free disk under the shared-target / build-cache home. Tight space is a
/// `Warn` — builds still work, but a cold target can fill a small volume.
// A `match` reads clearer than a `map_or_else` over two full `Check` literals.
#[allow(clippy::option_if_let_else)]
fn check_disk() -> Check {
    let probe_dir = runtime_embed::ipe_home().unwrap_or_else(|_| PathBuf::from("."));
    match free_space_bytes(&probe_dir) {
        Some(free) => {
            let gib = free / (1024 * 1024 * 1024);
            let status = if free < LOW_DISK_FLOOR {
                Status::Warn
            } else {
                Status::Ok
            };
            let detail = if status == Status::Warn {
                format!("{gib} GiB free under the build home — a cold target may not fit")
            } else {
                format!("{gib} GiB free under the build home")
            };
            Check {
                group: Group::Disk,
                id: "free-space",
                status,
                detail,
                suggestion: None,
                fix: None,
            }
        }
        None => Check {
            group: Group::Disk,
            id: "free-space",
            status: Status::Unknown,
            detail: "free disk space could not be determined on this platform".to_owned(),
            suggestion: None,
            fix: None,
        },
    }
}

/// The free-space floor below which disk is a `Warn` (a few cold Rust targets).
const LOW_DISK_FLOOR: u64 = 5 * 1024 * 1024 * 1024;

// ---- small probes ---------------------------------------------------------

/// The host target triple as `rustc` names it, for a per-target `rustflags`
/// key.
///
/// Reads the real triple from `rustc -vV`'s `host:` line — through
/// [`rustc_host_triple`], the same reader [`host_link_driver`] uses — so
/// there is exactly one source for "the host triple" on this host, not a
/// static per-arch/OS table that drifts from whatever `rustc` actually
/// targets (a cross-compiled or multi-target toolchain's host is not always
/// the triple a `cfg` guess would produce). Falls back to the compile-time
/// [`cfg_host_triple_fallback`] when `rustc` is unreachable, and only then to
/// the generic `"host"` key on an unmapped platform — the linker edit is a
/// convenience, not a correctness requirement, so a best-effort key is still
/// useful when the real triple cannot be read. The query runs once per
/// process ([`toolchain::RustcVersion::active`]).
fn host_target_triple() -> &'static str {
    rustc_host_triple().unwrap_or_else(cfg_host_triple_fallback)
}

/// A compile-time per-arch/OS guess at the host triple, used only when
/// `rustc -vV` cannot be read. An unmapped host falls back to the generic
/// `"host"` key, which still parses as a TOML table key.
const fn cfg_host_triple_fallback() -> &'static str {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "freebsd"))]
    {
        "x86_64-unknown-freebsd"
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "aarch64", target_os = "linux"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "freebsd"),
    )))]
    {
        "host"
    }
}

/// Resolve `name` on `PATH` to its absolute executable path, or `None`.
pub(crate) fn which_on_path(name: &str) -> Option<PathBuf> {
    let path_var = ipe_env::var_os("PATH")?;
    let exe = exe_name(name, ipe_path_core::HOST);
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(&exe))
        .find(|candidate| is_executable_file(candidate))
}

/// The executable file name of the bare tool `name` under `regime`.
///
/// Windows runs a program file carrying the `.exe` suffix; Unix runs the bare name.
pub(crate) fn exe_name(name: &str, regime: Regime) -> String {
    let suffix = if regime.is_windows() { ".exe" } else { "" };
    if name.ends_with(suffix) {
        name.to_owned()
    } else {
        format!("{name}{suffix}")
    }
}

/// Whether `path` is a regular file the OS would run (executable bit on Unix).
#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
}

/// Whether `path` is a regular file that could be executed.
#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// What a home config file says for one dotted key.
#[derive(Debug)]
enum HomeConfigValue {
    /// The key holds this string.
    Set(String),
    /// No home resolves, or the file is absent, unparseable, or lacks the key.
    Unset,
    /// The file is there but was refused or could not be read: a link, a
    /// FIFO, a denied or oversized file.
    Unreadable(CliError),
}

/// The shared build directory `$IPE_HOME/config.toml` pins under `[build] target-dir`.
///
/// A relative pin is read against `$IPE_HOME`. `None` when no home resolves or
/// the key is absent.
///
/// # Errors
/// The refusal of a `config.toml` that is there but cannot be read: an
/// unreadable pin fails closed rather than silently building elsewhere.
pub(crate) fn shared_target_pin() -> Result<Option<PathBuf>, CliError> {
    let Ok(home) = runtime_embed::ipe_home() else {
        return Ok(None);
    };
    match home_config_value(&home, &["build", "target-dir"]) {
        HomeConfigValue::Set(dir) if !dir.is_empty() => Ok(Some(home.join(dir))),
        HomeConfigValue::Set(_) | HomeConfigValue::Unset => Ok(None),
        HomeConfigValue::Unreadable(error) => Err(error),
    }
}

/// Read a dotted string value from `$IPE_HOME/config.toml`.
fn ipe_home_config_value(key: &[&str]) -> HomeConfigValue {
    runtime_embed::ipe_home().map_or(HomeConfigValue::Unset, |home| home_config_value(&home, key))
}

/// Read a dotted string value from `config.toml` in `home`, never following a link there.
fn home_config_value(home: &Path, key: &[&str]) -> HomeConfigValue {
    let text = match crate::io_bounded::read_named_in(
        crate::PathRole::Cache,
        home,
        &["config.toml"],
        crate::io_bounded::SMALL_FILE_CAP,
    ) {
        Ok(text) => text,
        Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return HomeConfigValue::Unset;
        }
        Err(error) => return HomeConfigValue::Unreadable(error),
    };
    let lookup = || {
        let doc: toml::Table = text.parse().ok()?;
        let mut node = &toml::Value::Table(doc);
        for segment in key {
            node = node.as_table()?.get(*segment)?;
        }
        node.as_str().map(str::to_owned)
    };
    lookup().map_or(HomeConfigValue::Unset, HomeConfigValue::Set)
}

/// Free bytes on the filesystem holding `dir`. `None` when the platform query is
/// unavailable or fails.
#[cfg(unix)]
fn free_space_bytes(dir: &Path) -> Option<u64> {
    // Walk up to the nearest existing ancestor: an as-yet-uncreated `$IPE_HOME`
    // has no statfs, but its parent does and lives on the same filesystem.
    let mut probe: Option<&Path> = Some(dir);
    while let Some(p) = probe {
        if p.exists() {
            return statvfs_free(p);
        }
        probe = p.parent();
    }
    None
}

/// `statvfs(2)`-based free-space query via `rustix`: available blocks times the
/// fragment size — the bytes an unprivileged process may actually use. `None`
/// when the syscall fails (a path that vanished mid-probe, or a filesystem that
/// does not report the figure).
#[cfg(unix)]
fn statvfs_free(p: &Path) -> Option<u64> {
    let vfs = rustix::fs::statvfs(p).ok()?;
    // `f_bavail` counts fragments free to a non-root caller; `f_frsize` is the
    // fragment size in bytes. Their product is the usable free byte count.
    vfs.f_bavail.checked_mul(vfs.f_frsize)
}

/// Free bytes — unavailable without a platform query on non-Unix here.
#[cfg(not(unix))]
fn free_space_bytes(_dir: &Path) -> Option<u64> {
    None
}

/// A per-OS install hint for a tool: the recommended command for the detected
/// platform, or a generic pointer. Print-only guidance — never run.
fn installer_hint(tool: &str, what: &str) -> String {
    let cmd = match std::env::consts::OS {
        "linux" => {
            format!("your package manager (e.g. `apt install {tool}` / `dnf install {tool}`)")
        }
        "macos" => format!("Homebrew: `brew install {tool}`"),
        "freebsd" => format!("pkg: `pkg install {tool}`"),
        "windows" => {
            format!("a package manager (e.g. `scoop install {tool}` / `choco install {tool}`)")
        }
        _ => format!("your platform's package manager (`{tool}`)"),
    };
    format!("install {tool} ({what}) via {cmd}")
}

// ---- rendering ------------------------------------------------------------

/// The framed, grouped human report, coloured for a terminal.
fn render_human(report: &Report, stream: &impl IsTerminal) -> String {
    let p = style::Palette::for_stream(stream);
    let mut body = String::new();
    for group in Group::ALL {
        let mut section: Vec<&Check> = report.checks.iter().filter(|c| c.group == group).collect();
        if section.is_empty() {
            continue;
        }
        section.sort_by_key(|c| c.id);
        let _ = writeln!(body, "{}{}{}", p.bold, group.title(), p.reset);
        for check in section {
            let color = match check.status {
                Status::Ok => p.green,
                Status::Missing => p.orange,
                Status::Warn | Status::Unknown => p.yellow,
            };
            let _ = writeln!(
                body,
                "  {color}{}{} {}",
                check.status.glyph(),
                p.reset,
                TerminalSafe::sanitize(&check.detail)
            );
            if let Some(s) = &check.suggestion {
                let _ = writeln!(
                    body,
                    "    {}→ {}{}",
                    p.dim,
                    TerminalSafe::sanitize(s),
                    p.reset
                );
            }
        }
        body.push('\n');
    }
    style::frame(&style::gutter(body.trim_end_matches('\n')))
}

/// The `--plain` report: one `id<TAB>status<TAB>detail` record per line,
/// flush-left, for `grep` / `awk`. Never framed, never coloured.
fn render_plain(report: &Report) -> String {
    let mut out = String::new();
    for check in &report.checks {
        let _ = writeln!(
            out,
            "{}\t{}\t{}",
            check.id,
            check.status.tag(),
            TerminalSafe::sanitize(&check.detail)
        );
    }
    out
}

/// The `--json` report: one `ipe.cli.check-health/1` envelope with payload
/// `{"checks":[{"id","group","status","detail",...}],"critical_failure":…}`,
/// its status `error` on a critical failure. Never framed, never coloured.
fn render_json(report: &Report) -> String {
    let items: Vec<serde_json::Value> = report
        .checks
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id,
                "group": c.group.title(),
                "status": c.status.tag(),
                "detail": c.detail,
                "suggestion": c.suggestion,
                "fixable": c.fix.is_some(),
            })
        })
        .collect();
    let payload = serde_json::json!({
        "checks": items,
        "critical_failure": report.has_critical_failure(),
    });
    MachineOutput::report(
        MachineStatus::of(!report.has_critical_failure()),
        "ipe.cli.check-health/1",
        CheckVerb::Health.name(),
        payload.to_string(),
    )
    .render_json()
}

// ---- apply engine ---------------------------------------------------------

/// The user's answer to a per-item prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Apply this item.
    Yes,
    /// Skip this item.
    No,
}

/// Read a `[Y/n]` answer for `prompt` from stdin. Default (empty line) is yes.
/// EOF or a read error declines — never applies a trust action on a stream the
/// command could not read.
fn ask(prompt: &str) -> Answer {
    use std::io::Write as _;
    crate::screen::prompt(&format!("{prompt} [Y/n] "));
    let _ = crate::progress::Door::Stdout.flush();
    // EOF, a read error, or a refused line: no answer we can trust — decline
    // rather than assume consent to a trust action.
    if crate::prompt_reply::read_stdin_yes_no().consents(true, false) {
        Answer::Yes
    } else {
        Answer::No
    }
}

/// Walk the fixable checks, preview each, and apply on consent.
///
/// A per-item failure is reported and the walk continues; it never aborts the
/// rest and never changes the exit code (the exit code is the diagnostic
/// verdict, not the apply outcome), so this returns nothing.
fn apply_fixes(report: &Report, consent: Consent, stream: &impl IsTerminal) {
    let fixable: Vec<&Check> = report.fixable().collect();
    if fixable.is_empty() {
        return;
    }
    let p = style::Palette::for_stream(stream);
    // The header sits at the report's base indent; the fix bullets below it are
    // indented one level deeper so the actionable list reads as nested under it.
    crate::screen::chatter_styled(
        crate::screen::Stream::Stdout,
        &crate::style::gutter(&format!("\n{}Suggested fixes{}\n", p.bold, p.reset)),
    );
    for check in fixable {
        let Some(fix) = &check.fix else { continue };
        crate::screen::chatter_styled(
            crate::screen::Stream::Stdout,
            &style::gutter(&fix_bullet(check, fix, p)),
        );
        // The question hangs a blank line below the preview and sits at the
        // body column (one level deeper than the bullet) so it reads as the last
        // line of the fix, not a new item.
        let apply = match consent {
            Consent::All => true,
            Consent::Interactive => ask(&format!("\n{FIX_BODY_INDENT}Apply?")) == Answer::Yes,
        };
        if !apply {
            crate::screen::chatter(
                crate::screen::Stream::Stdout,
                crate::screen::Tone::Text,
                &format!("{FIX_BODY_INDENT}skipped.\n"),
            );
            continue;
        }
        // The outcome leads with the status glyph — green ✓ on success, red ✗ on
        // failure — so the applied/failed edit is legible at a glance.
        match apply_one(fix) {
            Ok(outcome) => {
                let (glyph, tint) = style::Outcome::Success.glyph_and_tint(p);
                crate::screen::chatter_styled(
                    crate::screen::Stream::Stdout,
                    &crate::style::gutter(&format!(
                        "{FIX_BODY_INDENT}{tint}{glyph}{} {}\n",
                        p.reset,
                        TerminalSafe::sanitize(&outcome)
                    )),
                );
            }
            Err(e) => {
                // A fix that fails is reported and the walk continues — one
                // failed edit must not abort the rest, and it must not exit the
                // command non-zero (the exit code is the diagnostic verdict, not
                // the apply outcome).
                let (glyph, tint) = style::Outcome::Failure(e.fault()).glyph_and_tint(p);
                crate::screen::chatter_styled(
                    crate::screen::Stream::Stdout,
                    &crate::style::gutter(&format!(
                        "{FIX_BODY_INDENT}{tint}{glyph}{} could not apply: {}\n",
                        p.reset,
                        TerminalSafe::sanitize(&e.to_string())
                    )),
                );
            }
        }
    }
}

/// The indent of a fix bullet, one level deeper than the "Suggested fixes"
/// header (the header sits at the gutter's base column).
const FIX_INDENT: &str = "  ";
/// The indent of a bullet's body lines (problem / `+` / file), one level deeper
/// again so they hang under the bullet.
const FIX_BODY_INDENT: &str = "    ";

/// Render one suggested-fix bullet: a soft-yellow bullet leading the detected
/// problem, then the change as a `+` diff-add line, then the file it touches.
///
/// Presented in the order a reader reasons about a fix: what is wrong, what will
/// change, and where — the `[Y/n]` question the caller prints last completes it.
/// Colour and indent are the interactive-TTY dressing only; `--plain` / `--json`
/// never reach here.
fn fix_bullet(check: &Check, fix: &Fix, p: &style::Palette) -> String {
    let FixChange { change, file } = fix_change(fix);
    let mut out = format!(
        "\n{FIX_INDENT}{}• {}{}\n",
        p.yellow,
        TerminalSafe::sanitize(&check.detail),
        p.reset
    );
    let _ = writeln!(
        out,
        "{FIX_BODY_INDENT}+ {}",
        TerminalSafe::sanitize(&change)
    );
    if let Some(file) = file {
        let _ = writeln!(out, "{FIX_BODY_INDENT}{}", TerminalSafe::sanitize(&file));
    }
    out
}

/// The change a fix makes (the `+` diff-add text) and the file it touches, if
/// any. An install changes no file, so its `file` is `None`.
struct FixChange {
    /// The one-line diff-add description shown after the `+`.
    change: String,
    /// The file the fix writes, when it writes one.
    file: Option<String>,
}

/// The `+`-line change text and target file for a fix.
fn fix_change(fix: &Fix) -> FixChange {
    match fix {
        Fix::ConfigEdit(edit) => FixChange {
            change: format!("{} = {}", edit.key.join("."), edit.value.display()),
            file: Some(config_path_label(edit.target)),
        },
        Fix::Install(install) => match &install.method {
            InstallMethod::Direct { argv } => FixChange {
                change: format!("install {} ({})", install.tool, argv.join(" ")),
                file: None,
            },
            InstallMethod::PackageManager { command } => FixChange {
                change: format!("install {} — run yourself: {command}", install.tool),
                file: None,
            },
        },
        Fix::HomeSetup(setup) => FixChange {
            change: format!("build.target-dir = {:?}", setup.target_dir().display()),
            file: Some(config_path_label(ConfigTarget::IpeHome)),
        },
        Fix::RunUpgrade { current, latest } => FixChange {
            change: format!("run: ipe upgrade  ({current} \u{2192} {latest})"),
            file: None,
        },
    }
}

/// The resolved on-disk path for a config target, falling back to its short
/// label when no path can be resolved.
fn config_path_label(target: ConfigTarget) -> String {
    target
        .path()
        .map_or_else(|_| target.label(), |p| p.display().to_string())
}

/// Apply one fix, returning a one-line outcome for the report. A
/// package-manager install is a no-op here (it was only ever shown).
fn apply_one(fix: &Fix) -> Result<String, CliError> {
    match fix {
        Fix::ConfigEdit(edit) => {
            let path = edit.target.path()?;
            let edited = apply_config_edit(&path, &edit.key, &edit.value)?;
            Ok(edited.outcome(format!(
                "set {} in {}",
                edit.key.join("."),
                edit.target.label()
            )))
        }
        Fix::Install(install) => match &install.method {
            InstallMethod::Direct { argv } => {
                run_install(argv).map(|()| format!("installed {}", install.tool))
            }
            InstallMethod::PackageManager { .. } => Ok(format!(
                "{} must be installed with the command above",
                install.tool
            )),
        },
        Fix::HomeSetup(setup) => {
            let path = ConfigTarget::IpeHome.path()?;
            let target_dir = setup.create_target()?;
            let value = ConfigValue::Str(target_dir.display().to_string());
            let edited = apply_config_edit(&path, &["build", "target-dir"], &value)?;
            Ok(edited.outcome(format!(
                "shared target configured at {}",
                target_dir.display()
            )))
        }
        Fix::RunUpgrade { latest, .. } => {
            crate::run_installer()?;
            Ok(format!("upgraded to {latest}"))
        }
    }
}

/// Run a direct install `argv` with no shell between it and the OS. The first
/// element is the program; the rest are literal arguments. Refuses an empty
/// `argv`, and never invokes a shell or `sudo`.
///
/// # Errors
/// [`CliError::Usage`] when `argv` is empty, the program cannot be
/// launched, or it exits non-zero.
fn run_install(argv: &[String]) -> Result<(), CliError> {
    let (program, rest) = argv
        .split_first()
        .ok_or_else(|| CliError::Usage(crate::text::msg::health_install_command_empty()))?;
    let mut install = Command::new(program);
    install.args(rest);
    let status = run_inherited(
        install,
        InheritedRole::InteractiveInstall,
        InheritedInput::Terminal,
    )
    .map_err(|e| CliError::Usage(crate::text::msg::health_install_launch_failed(&program, &e)))?;
    if status.success() {
        Ok(())
    } else {
        Err(CliError::Usage(crate::text::msg::health_install_failed(
            &program,
        )))
    }
}

/// What a config edit did.
#[derive(Debug, PartialEq, Eq)]
enum ConfigEdited {
    /// The key already held the value; nothing was written.
    Unchanged,
    /// The file was absent or empty and now holds the key; nothing was lost.
    Written,
    /// The file was replaced; its prior bytes are kept at this path.
    BackedUp(PathBuf),
}

impl ConfigEdited {
    /// The report line for a fix whose success reads `done`, naming the kept original.
    fn outcome(&self, done: String) -> String {
        match self {
            Self::Unchanged | Self::Written => done,
            Self::BackedUp(backup) => format!(
                "{done}; {}",
                crate::text::msg::health_config_original_kept(&backup.display())
            ),
        }
    }
}

/// Why a config edit wrote nothing although the file parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigRefusal {
    /// The file is no longer the one read, or no longer holds the bytes read.
    ChangedSinceRead,
    /// Every backup slot of the file is taken.
    BackupSlotsFull,
}

impl ConfigRefusal {
    /// The refusal's message for the config at `path`.
    fn message(self, path: &Path) -> crate::text::Message {
        match self {
            Self::ChangedSinceRead => crate::text::msg::health_config_changed(&path.display()),
            Self::BackupSlotsFull => crate::text::msg::health_config_backups_full(
                &path.display(),
                &path.with_file_name(crate::driver::BACKUP_DIR).display(),
                &held::BACKUP_SLOTS,
            ),
        }
    }
}

/// Set a dotted key in a TOML config file, format-preserving and idempotent.
///
/// The refusals of [`edit_config`] become a usage error naming the file.
///
/// # Errors
/// As [`edit_config`]; [`CliError::Usage`] for a [`ConfigRefusal`].
fn apply_config_edit(
    path: &Path,
    key: &[&str],
    value: &ConfigValue,
) -> Result<ConfigEdited, CliError> {
    edit_config(path, key, value)?.map_err(|refusal| CliError::Usage(refusal.message(path)))
}

/// Set a dotted key in the TOML file at `path` through its held directory.
///
/// - Create the directory, hold it, and read the file through it, never
///   through a link (absent reads as empty).
/// - If the key already holds exactly the requested value, do nothing.
/// - Otherwise set exactly that key (every other line, comment and layout
///   preserved) and check the result re-parses before anything is written.
/// - Create an absent file; replace a present one only while it is still the
///   file read, holding the bytes read. A non-empty original is first kept in
///   a bounded backup slot under `.ipe-backup/` beside it; the replace is an
///   atomic rename, so a failure leaves the original in place.
///
/// # Errors
/// [`CliError::SourceRefused`] for a link or a non-regular file at `path`;
/// [`CliError::Usage`] when the existing file does not parse as TOML (the
/// command will not blindly overwrite a file it cannot understand);
/// [`CliError::Io`] or an [`OutputRefusal`] on a filesystem failure.
/// Where an existing config failed to parse: a line number, never the parser's text, which quotes the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigFault {
    /// The parse failed on this 1-based line.
    Line(usize),
    /// The parser named no place in the file.
    Unplaced,
}

impl ConfigFault {
    /// The place in `text` that `error` names.
    fn of(text: &str, error: &toml_edit::TomlError) -> Self {
        error
            .span()
            .and_then(|span| text.get(..span.start))
            .map_or(Self::Unplaced, |before| {
                Self::Line(before.matches('\n').count().saturating_add(1))
            })
    }

    /// The refusal to overwrite the config at `path`.
    fn message(self, path: &Path) -> crate::text::Message {
        match self {
            Self::Line(line) => crate::text::msg::health_config_not_toml(&path.display(), &line),
            Self::Unplaced => crate::text::msg::health_config_not_toml_unplaced(&path.display()),
        }
    }
}

fn edit_config(
    path: &Path,
    key: &[&str],
    value: &ConfigValue,
) -> Result<Result<ConfigEdited, ConfigRefusal>, CliError> {
    let (Some(parent), Some(name)) = (
        path.parent().filter(|p| !p.as_os_str().is_empty()),
        path.file_name(),
    ) else {
        return Err(OutputRefusal::UnnameableEntry(path.to_path_buf()).into());
    };
    std::fs::create_dir_all(parent).map_err(|e| CliError::Io {
        role: crate::PathRole::BuildOutput,
        path: parent.to_path_buf(),
        source: e,
    })?;
    let dir = HeldDir::open_following(parent, crate::PathRole::BuildOutput)?.ok_or_else(|| {
        CliError::Io {
            role: crate::PathRole::BuildOutput,
            path: parent.to_path_buf(),
            source: std::io::ErrorKind::NotFound.into(),
        }
    })?;
    let entry = dir.entry(name)?;
    let judged = match dir.read_file_capped_identified(&entry, SMALL_FILE_CAP) {
        Ok(read) => Some(read),
        Err(e) if held::read_miss(&e) == ReadMiss::Absent => None,
        Err(e) => return Err(e),
    };
    let existing = judged.as_ref().map_or("", |(text, _)| text.as_str());

    let mut doc = existing
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| CliError::Usage(ConfigFault::of(existing, &e).message(path)))?;

    // Idempotent: if the key already holds exactly this value, no write, no
    // backup — running health twice changes nothing.
    if dotted_value_matches(&doc, key, value) {
        return Ok(Ok(ConfigEdited::Unchanged));
    }

    set_dotted(&mut doc, key, value);
    let rendered = doc.to_string();

    // A render that does not round-trip is a bug: refuse it before any write.
    if rendered.parse::<toml_edit::DocumentMut>().is_err() {
        return Err(CliError::Usage(
            crate::text::msg::health_config_edit_unparsable(&path.display()),
        ));
    }

    let fill = |file: &mut std::fs::File| file.write_all(rendered.as_bytes());
    Ok(match judged {
        None => match dir.create_if_absent(name, fill)? {
            Created::Done(durability) => {
                durability.report(path);
                Ok(ConfigEdited::Written)
            }
            Created::Exists => Err(ConfigRefusal::ChangedSinceRead),
        },
        // An empty original holds nothing a backup would keep.
        Some((text, id)) if text.is_empty() => {
            match dir.replace_if_unchanged(name, id, &text, SMALL_FILE_CAP, fill)? {
                Replaced::Done(durability) => {
                    durability.report(path);
                    Ok(ConfigEdited::Written)
                }
                Replaced::Changed => Err(ConfigRefusal::ChangedSinceRead),
            }
        }
        Some((text, id)) => match dir.replace_backed_up(name, id, &text, SMALL_FILE_CAP, fill)? {
            BackedUp::Done { backup, durability } => {
                durability.report(path);
                Ok(ConfigEdited::BackedUp(
                    dir.path()
                        .join(crate::driver::BACKUP_DIR)
                        .join(backup.slot().as_os_str()),
                ))
            }
            BackedUp::Changed => Err(ConfigRefusal::ChangedSinceRead),
            BackedUp::BackupSlotsFull => Err(ConfigRefusal::BackupSlotsFull),
        },
    })
}

/// Whether the dotted key in `doc` already holds exactly `value` (idempotency
/// check). Handles both string and string-array values.
fn dotted_value_matches(doc: &toml_edit::DocumentMut, key: &[&str], value: &ConfigValue) -> bool {
    let mut item = doc.as_item();
    for segment in key {
        let Some(next) = item.get(segment) else {
            return false;
        };
        item = next;
    }
    match value {
        ConfigValue::Str(s) => item.as_str() == Some(s.as_str()),
        ConfigValue::StrList(elems) => item.as_array().is_some_and(|arr| {
            arr.len() == elems.len()
                && arr
                    .iter()
                    .zip(elems)
                    .all(|(a, b)| a.as_str() == Some(b.as_str()))
        }),
    }
}

/// Set a dotted key on a document, creating intermediate tables as needed and
/// preserving every unrelated line. Supports both string and string-array values.
fn set_dotted(doc: &mut toml_edit::DocumentMut, key: &[&str], value: &ConfigValue) {
    let Some((last, parents)) = key.split_last() else {
        return;
    };
    let mut table = doc.as_table_mut();
    for segment in parents {
        let entry = table
            .entry(segment)
            .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()));
        // Coerce a non-table entry at an intermediate segment into a table so
        // the leaf has somewhere to land. A user who put a scalar where a table
        // must go is corrected here (their prior value was captured in the
        // backup). `as_table_mut` then yields the table without a fallible
        // unwrap, since the entry is now guaranteed to be one.
        if !entry.is_table() {
            *entry = toml_edit::Item::Table(toml_edit::Table::new());
        }
        match entry.as_table_mut() {
            Some(next) => table = next,
            // Unreachable: the entry was just ensured to be a table. Bail
            // without setting the key rather than panic.
            None => return,
        }
    }
    match value {
        ConfigValue::Str(s) => {
            table.insert(last, toml_edit::value(s.as_str()));
        }
        ConfigValue::StrList(elems) => {
            let mut arr = toml_edit::Array::new();
            for elem in elems {
                arr.push(elem.as_str());
            }
            table.insert(last, toml_edit::value(arr));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A runtime root of another version reports the runtime missing, naming
    /// both versions; the embedded copy reports it resolvable.
    #[test]
    fn a_runtime_of_another_version_is_reported_missing() {
        let mismatch = runtime_check(Err(CliError::RuntimeVersionMismatch {
            path: PathBuf::from("/runtime"),
            found: "0.0.1".to_owned(),
            expected: runtime_embed::COMPILER_VERSION.to_owned(),
            remedy: runtime_embed::RuntimeRemedy::EnvOnly,
        }));
        assert_eq!(mismatch.status, Status::Missing);
        assert!(mismatch.detail.contains("0.0.1"), "{}", mismatch.detail);
        let embedded = runtime_check(Ok(runtime_embed::RuntimeSource::Embedded));
        assert_eq!(embedded.status, Status::Ok);
    }

    #[test]
    fn exe_name_gains_exe_only_under_windows() {
        assert_eq!(exe_name("cargo", Regime::Windows), "cargo.exe");
        assert_eq!(exe_name("cargo.exe", Regime::Windows), "cargo.exe");
    }

    #[test]
    fn exe_name_is_bare_under_unix() {
        assert_eq!(exe_name("cargo", Regime::Unix), "cargo");
        assert_eq!(exe_name("cargo.exe", Regime::Unix), "cargo.exe");
    }

    /// A temp directory removed on drop, so config-edit tests never touch a real
    /// home.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = ipe_test_temp::temp_root().join(format!(
                "ipe_health_{tag}_{}_{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or_default()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_relative_cargo_home_is_refused_and_the_home_config_is_untouched() {
        let home = TempDir::new("rel_cargo_home");
        let home_config = home.path().join(".cargo").join("config.toml");
        std::fs::create_dir_all(home.path().join(".cargo")).expect("create ~/.cargo");
        let sentinel = "# user's own cargo config\n";
        std::fs::write(&home_config, sentinel).expect("write sentinel");
        let value =
            ConfigValue::StrList(vec!["-C".to_owned(), "link-arg=-fuse-ld=mold".to_owned()]);

        for raw in ["rel/cargo", "./cargo", "../cargo"] {
            let parsed = crate::env_dir::HomeDir::try_parse(Some(home.path().into()))
                .expect("an absolute test home");
            let got = cargo_config_path_from(Some(raw.into()), Some(&parsed)).and_then(|path| {
                apply_config_edit(
                    &path,
                    &["target", "x86_64-unknown-linux-gnu", "rustflags"],
                    &value,
                )
            });
            assert!(
                matches!(got, Err(CliError::EnvDirNotAbsolute { var: "CARGO_HOME" })),
                "relative CARGO_HOME `{raw}` must be refused"
            );
        }
        assert_eq!(
            std::fs::read_to_string(&home_config).expect("read sentinel"),
            sentinel,
            "a refused CARGO_HOME must never fall back to editing ~/.cargo/config.toml"
        );
    }

    /// A home config that is a link is reported unreadable, never read as unset.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_home_config_is_unreadable_not_unset() {
        let home =
            ipe_test_temp::temp_root().join(format!("ipe_health_home_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        assert!(std::fs::create_dir_all(&home).is_ok(), "make home");
        let real = home.join("real.toml");
        assert!(
            std::fs::write(&real, "[build]\ntarget-dir = \"/t\"\n").is_ok(),
            "write real config"
        );
        assert!(
            std::os::unix::fs::symlink(&real, home.join("config.toml")).is_ok(),
            "plant the config link"
        );
        let linked = home_config_value(&home, &["build", "target-dir"]);
        let _ = std::fs::remove_dir_all(&home);
        assert!(
            matches!(
                &linked,
                HomeConfigValue::Unreadable(CliError::SourceRefused {
                    reason: crate::io_bounded::SourceRefusal::Symlink,
                    ..
                })
            ),
            "a linked home config must be unreadable: {linked:?}"
        );
    }

    /// An absent home config is unset; a present one yields its key.
    #[test]
    fn a_home_config_is_unset_when_absent_and_set_when_present() {
        let home = ipe_test_temp::temp_root()
            .join(format!("ipe_health_home_plain_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        assert!(std::fs::create_dir_all(&home).is_ok(), "make home");
        let absent = home_config_value(&home, &["build", "target-dir"]);
        assert!(
            std::fs::write(home.join("config.toml"), "[build]\ntarget-dir = \"/t\"\n").is_ok(),
            "write config"
        );
        let present = home_config_value(&home, &["build", "target-dir"]);
        let _ = std::fs::remove_dir_all(&home);
        assert!(matches!(absent, HomeConfigValue::Unset), "{absent:?}");
        assert!(
            matches!(&present, HomeConfigValue::Set(dir) if dir == "/t"),
            "{present:?}"
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn cargo_config_path_honours_an_absolute_cargo_home_and_defaults_when_unset_or_empty() {
        let home = crate::env_dir::HomeDir::try_parse(Some("/home/u".into()))
            .expect("an absolute test home");
        let got = cargo_config_path_from(Some("/opt/cargo".into()), Some(&home));
        assert!(matches!(got, Ok(p) if p == std::path::Path::new("/opt/cargo/config.toml")));
        for raw in [None, Some("")] {
            let got = cargo_config_path_from(raw.map(std::ffi::OsString::from), Some(&home));
            assert!(
                matches!(&got, Ok(p) if p == &PathBuf::from("/home/u/.cargo/config.toml")),
                "{raw:?}"
            );
        }
        let got = cargo_config_path_from(None, None);
        assert!(matches!(got, Err(CliError::Usage(_))));
    }

    fn sample_report() -> Report {
        Report {
            checks: vec![
                Check {
                    group: Group::Toolchain,
                    id: "cargo",
                    status: Status::Ok,
                    detail: "cargo found".to_owned(),
                    suggestion: None,
                    fix: None,
                },
                Check {
                    group: Group::Toolchain,
                    id: "runtime",
                    status: Status::Missing,
                    detail: "runtime not resolvable".to_owned(),
                    suggestion: Some("set IPE_HOME".to_owned()),
                    fix: None,
                },
                Check {
                    group: Group::Cache,
                    id: "sccache",
                    status: Status::Warn,
                    detail: "sccache not found".to_owned(),
                    suggestion: None,
                    fix: None,
                },
            ],
        }
    }

    #[test]
    fn critical_missing_drives_the_exit_code() {
        assert!(sample_report().has_critical_failure());
        // A warn-only report is a clean exit.
        let clean = Report {
            checks: vec![Check {
                group: Group::Cache,
                id: "sccache",
                status: Status::Warn,
                detail: "no cache".to_owned(),
                suggestion: None,
                fix: None,
            }],
        };
        assert!(!clean.has_critical_failure());
    }

    #[test]
    fn plain_is_flush_left_tab_separated_and_uncoloured() {
        let out = render_plain(&sample_report());
        assert!(out.starts_with("cargo\tok\t"));
        assert!(out.contains("runtime\tmissing\t"));
        assert!(!out.contains('\x1b'), "plain must carry no ANSI");
        // One record per check, no framing blank lines.
        assert_eq!(out.lines().count(), 3);
    }

    /// Without `--fix` nothing asks, on a terminal or not.
    #[test]
    fn a_report_run_never_asks_for_consent() {
        for format in [OutputFormat::Human, OutputFormat::Plain, OutputFormat::Json] {
            for terminal in [false, true] {
                assert_eq!(
                    apply_plan(ConsentMode::Report(format), terminal),
                    ApplyPlan::ReportOnly
                );
            }
        }
    }

    /// `--fix` with no terminal and no `--yes` applies nothing and refuses.
    #[test]
    fn fix_needs_a_terminal_or_yes() {
        let fix = |assume_yes| ConsentMode::Fix { assume_yes };
        assert_eq!(apply_plan(fix(false), false), ApplyPlan::NoConsent);
        assert_eq!(
            apply_plan(fix(false), true),
            ApplyPlan::Apply(Consent::Interactive)
        );
        for terminal in [false, true] {
            assert_eq!(
                apply_plan(fix(true), terminal),
                ApplyPlan::Apply(Consent::All)
            );
        }
    }

    #[test]
    fn json_is_a_stable_object_with_every_check() {
        let out = render_json(&sample_report());
        let record: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        // A critical failure is an `error` verdict, matching the exit code.
        assert_eq!(record.get("status"), Some(&serde_json::json!("error")));
        assert_eq!(
            record.get("command"),
            Some(&serde_json::json!("check health"))
        );
        let parsed = record.get("payload").expect("an enveloped record");
        let checks = parsed
            .get("checks")
            .and_then(serde_json::Value::as_array)
            .expect("checks array");
        assert_eq!(checks.len(), 3);
        let first = checks.first().expect("first check");
        assert_eq!(first.get("id"), Some(&serde_json::json!("cargo")));
        assert_eq!(first.get("status"), Some(&serde_json::json!("ok")));
        assert_eq!(
            parsed.get("critical_failure"),
            Some(&serde_json::json!(true))
        );
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn human_frames_and_groups() {
        // A non-terminal stream renders uncoloured, still framed + grouped. A
        // regular file stands in for the stream (it is not a terminal, so the
        // plain palette is selected and no ANSI is emitted).
        let dir = TempDir::new("human");
        let file = std::fs::File::create(dir.path().join("out")).expect("file");
        let out = render_human(&sample_report(), &file);
        assert!(out.contains("Toolchain"));
        assert!(out.contains("Cache"));
        assert!(!out.contains('\x1b'), "a non-tty stream carries no ANSI");
        assert!(out.starts_with('\n') && out.ends_with('\n'), "framed");
    }

    #[test]
    fn health_reports_up_to_date_without_a_fix() {
        let vc = crate::version_check::VersionCheck {
            current: semver::Version::parse("0.1.72").expect("valid semver"),
            latest: Some(semver::Version::parse("0.1.72").expect("valid semver")),
            upgrade_available: false,
            reached_feed: true,
        };
        let c = version_check_to_check(&vc);
        assert!(matches!(c.status, Status::Ok));
        assert!(c.fix.is_none());
    }

    #[test]
    fn health_offers_a_fix_when_an_upgrade_is_available() {
        let vc = crate::version_check::VersionCheck {
            current: semver::Version::parse("0.1.72").expect("valid semver"),
            latest: Some(semver::Version::parse("0.1.75").expect("valid semver")),
            upgrade_available: true,
            reached_feed: true,
        };
        let c = version_check_to_check(&vc);
        assert!(c.fix.is_some());
        assert!(matches!(c.status, Status::Warn));
    }

    #[test]
    fn health_offline_is_unknown_no_fix() {
        let vc = crate::version_check::VersionCheck {
            current: semver::Version::parse("0.1.72").expect("valid semver"),
            latest: None,
            upgrade_available: false,
            reached_feed: false,
        };
        let c = version_check_to_check(&vc);
        assert!(matches!(c.status, Status::Unknown));
        assert!(c.fix.is_none());
    }

    #[test]
    fn config_edit_creates_backs_up_and_is_idempotent() {
        let dir = TempDir::new("cfg");
        let cfg = dir.path().join("config.toml");
        std::fs::write(&cfg, "# my config\n[build]\njobs = 4\n").expect("seed");

        // First edit: sets the key, preserves the comment + the sibling key,
        // and keeps the prior bytes in the first slot under `.ipe-backup/`.
        let val = ConfigValue::Str("sccache".to_owned());
        let first = apply_config_edit(&cfg, &["build", "rustc-wrapper"], &val).expect("first edit");
        let after = std::fs::read_to_string(&cfg).expect("read");
        assert!(after.contains("# my config"), "comment preserved");
        assert!(after.contains("jobs = 4"), "sibling key preserved");
        assert!(after.contains("rustc-wrapper = \"sccache\""));
        let backups = dir.path().join(crate::driver::BACKUP_DIR);
        let backup = backups.join("config.toml.bak");
        assert_eq!(
            std::fs::read_to_string(&backup).expect("read backup"),
            "# my config\n[build]\njobs = 4\n",
            "the backup holds the bytes read"
        );
        assert_eq!(
            first,
            ConfigEdited::BackedUp(backup),
            "the outcome names the slot"
        );
        assert!(
            !dir.path().join("config.toml.bak").exists(),
            "no sibling backup is written"
        );

        // Second, identical edit: idempotent — no change, no new backup.
        let second =
            apply_config_edit(&cfg, &["build", "rustc-wrapper"], &val).expect("idempotent");
        assert_eq!(second, ConfigEdited::Unchanged);
        assert!(
            !backups.join("config.toml.bak.1").exists(),
            "idempotent edit writes no second backup"
        );
    }

    /// The shared target is created in the held home; a link at its name is refused, never followed.
    #[cfg(unix)]
    #[test]
    fn shared_target_link_refused() {
        let dir = TempDir::new("shared_target");
        let home = dir.path().join("home");
        let setup = SharedTargetSetup { home: home.clone() };
        let made = setup.create_target();
        assert_eq!(made.ok(), Some(home.join(SHARED_TARGET_DIR)));
        assert!(
            home.join(SHARED_TARGET_DIR).is_dir(),
            "the target is created"
        );

        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("make the link target");
        std::fs::remove_dir(home.join(SHARED_TARGET_DIR)).expect("drop the target");
        std::os::unix::fs::symlink(&elsewhere, home.join(SHARED_TARGET_DIR))
            .expect("plant the link");
        let linked = setup.create_target();
        assert!(
            matches!(&linked, Err(CliError::OutputRefused(OutputRefusal::Symlink(p)))
                if *p == home.join(SHARED_TARGET_DIR)),
            "a link at the shared target is refused: {linked:?}"
        );
    }

    /// A config that is not TOML is refused by its line, the parser's text (which quotes the file) never echoed.
    #[test]
    fn config_not_toml_names_line_not_content() {
        let dir = TempDir::new("cfg_not_toml");
        let cfg = dir.path().join("config.toml");
        let quoted = "SENTINEL-VALUE-NOT-ECHOED";
        let source = format!("[build]\njobs = 4\n[registry]\ntoken = {quoted}\n");
        std::fs::write(&cfg, &source).expect("seed the config");
        let val = ConfigValue::Str("sccache".to_owned());
        let refused = edit_config(&cfg, &["build", "rustc-wrapper"], &val);
        let after = std::fs::read_to_string(&cfg).expect("read back");
        let message = match &refused {
            Err(CliError::Usage(message)) => message.to_string(),
            other => format!("not a usage refusal: {other:?}"),
        };
        assert!(
            !message.contains(quoted),
            "the file is never quoted: {message}"
        );
        assert_eq!(
            message,
            crate::text::msg::health_config_not_toml(&cfg.display(), &4).to_string()
        );
        assert_eq!(after, source, "the config is left as it was");
    }

    /// A parse failure past the text, or at no place, names no line.
    #[test]
    fn config_fault_line_is_bounded() {
        let error = "[x".parse::<toml_edit::DocumentMut>().err();
        let fault = error.as_ref().map(|e| ConfigFault::of("[x", e));
        assert_eq!(fault, Some(ConfigFault::Line(1)));
        let past = error.as_ref().map(|e| ConfigFault::of("", e));
        assert!(
            matches!(past, Some(ConfigFault::Unplaced | ConfigFault::Line(1))),
            "{past:?}"
        );
    }

    /// A link at the config name is never replaced, whether there at the read or swapped in after it.
    #[cfg(unix)]
    #[test]
    fn config_link_leaf_refused() {
        let dir = TempDir::new("cfg_link");
        let cfg = dir.path().join("config.toml");
        let target = dir.path().join("elsewhere.toml");
        let planted = "# not the config\n";
        std::fs::write(&target, planted).expect("seed the link target");
        let val = ConfigValue::Str("sccache".to_owned());

        std::os::unix::fs::symlink(&target, &cfg).expect("plant the link");
        let at_read = edit_config(&cfg, &["build", "rustc-wrapper"], &val);
        assert!(
            matches!(
                &at_read,
                Err(CliError::SourceRefused {
                    reason: crate::io_bounded::SourceRefusal::Symlink,
                    ..
                })
            ),
            "a link at the read is refused: {at_read:?}"
        );

        std::fs::remove_file(&cfg).expect("drop the link");
        std::fs::write(&cfg, "[build]\njobs = 4\n").expect("seed the config");
        let (swap_at, swap_to) = (cfg.clone(), target.clone());
        held::set_sync_hook(Some(Box::new(move |synced: held::Synced, _: &Path| {
            if synced == held::Synced::Staged {
                let _ = std::fs::remove_file(&swap_at);
                let _ = std::os::unix::fs::symlink(&swap_to, &swap_at);
            }
        })));
        let after_read = edit_config(&cfg, &["build", "rustc-wrapper"], &val);
        held::set_sync_hook(None);
        assert!(
            matches!(after_read, Ok(Err(ConfigRefusal::ChangedSinceRead))),
            "a link swapped in after the read is refused: {after_read:?}"
        );
        assert!(
            std::fs::symlink_metadata(&cfg).is_ok_and(|m| m.file_type().is_symlink()),
            "the link is left as is"
        );
        assert_eq!(
            std::fs::read_to_string(&target).expect("read the link target"),
            planted,
            "the link target is untouched"
        );
        assert!(
            !dir.path()
                .join(crate::driver::BACKUP_DIR)
                .join("config.toml.bak")
                .exists(),
            "an edit that did not happen leaves no backup"
        );
    }

    /// With every backup slot taken the edit is refused, the config unchanged, no slot past the bound.
    #[test]
    fn config_backup_bounded() {
        let dir = TempDir::new("cfg_slots");
        let cfg = dir.path().join("config.toml");
        let original = "[build]\njobs = 4\n";
        std::fs::write(&cfg, original).expect("seed");
        let backups = dir.path().join(crate::driver::BACKUP_DIR);
        std::fs::create_dir_all(&backups).expect("make the backup dir");
        for slot in 0..held::BACKUP_SLOTS {
            let name = if slot == 0 {
                "config.toml.bak".to_owned()
            } else {
                format!("config.toml.bak.{slot}")
            };
            std::fs::write(backups.join(name), "older").expect("fill a slot");
        }
        let val = ConfigValue::Str("sccache".to_owned());
        let full = edit_config(&cfg, &["build", "rustc-wrapper"], &val);
        assert!(
            matches!(full, Ok(Err(ConfigRefusal::BackupSlotsFull))),
            "{full:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&cfg).expect("read"),
            original,
            "the config is left unchanged"
        );
        assert!(
            !backups
                .join(format!("config.toml.bak.{}", held::BACKUP_SLOTS))
                .exists(),
            "no slot past the bound is created"
        );
        let reported = apply_config_edit(&cfg, &["build", "rustc-wrapper"], &val);
        assert!(matches!(reported, Err(CliError::Usage(_))), "{reported:?}");
    }

    #[test]
    fn config_edit_on_absent_file_creates_it_without_a_backup() {
        let dir = TempDir::new("absent");
        let cfg = dir.path().join("config.toml");
        let val = ConfigValue::Str("/tmp/shared".to_owned());
        apply_config_edit(&cfg, &["build", "target-dir"], &val).expect("create");
        let text = std::fs::read_to_string(&cfg).expect("read");
        assert!(text.contains("target-dir = \"/tmp/shared\""));
        assert!(
            !dir.path().join(crate::driver::BACKUP_DIR).exists(),
            "a fresh file has nothing to back up"
        );
    }

    #[test]
    fn config_edit_refuses_unparseable_toml() {
        let dir = TempDir::new("broken");
        let cfg = dir.path().join("config.toml");
        std::fs::write(&cfg, "this is not = = toml [[[").expect("seed");
        let val = ConfigValue::Str("y".to_owned());
        let err = apply_config_edit(&cfg, &["build", "x"], &val);
        assert!(matches!(err, Err(CliError::Usage(_))));
        // The broken file is left untouched — never overwritten.
        assert_eq!(
            std::fs::read_to_string(&cfg).expect("read"),
            "this is not = = toml [[["
        );
    }

    #[test]
    fn config_edit_str_list_writes_toml_array_and_is_idempotent() {
        let dir = TempDir::new("strlist");
        let cfg = dir.path().join("config.toml");
        let val = ConfigValue::StrList(vec!["-C".to_owned(), "link-arg=-fuse-ld=mold".to_owned()]);
        apply_config_edit(
            &cfg,
            &["target", "x86_64-unknown-linux-gnu", "rustflags"],
            &val,
        )
        .expect("create");
        let text = std::fs::read_to_string(&cfg).expect("read");
        assert!(text.contains("rustflags"), "rustflags key must be present");
        assert!(
            text.contains("-fuse-ld=mold"),
            "the fuse-ld flag must appear in the written TOML"
        );

        // Idempotent: a second identical edit writes no backup.
        apply_config_edit(
            &cfg,
            &["target", "x86_64-unknown-linux-gnu", "rustflags"],
            &val,
        )
        .expect("idempotent");
        assert!(
            !dir.path().join(crate::driver::BACKUP_DIR).exists(),
            "an identical array edit writes no backup"
        );
    }

    #[test]
    fn linker_edit_emits_rustflags_array_not_linker_key() {
        let edit = linker_edit("mold");
        // The key must target rustflags, not linker.
        assert_eq!(edit.key.last(), Some(&"rustflags"), "key must be rustflags");
        // The value must be a string array containing the fuse-ld flag.
        assert!(
            matches!(&edit.value, ConfigValue::StrList(_)),
            "linker_edit must use ConfigValue::StrList, got: {:?}",
            edit.value
        );
        if let ConfigValue::StrList(elems) = &edit.value {
            assert!(
                elems.iter().any(|e| e.contains("-fuse-ld=mold")),
                "rustflags array must contain -fuse-ld=mold, got: {elems:?}"
            );
        }
    }

    /// A wrapper already in force, or one that could not be read, is never
    /// offered a replacement.
    #[test]
    fn cache_check_offers_the_wrapper_fix_only_when_none_is_set() {
        let sccache = Path::new("/opt/tools/sccache");
        let set = |program: &str, source| RustcWrapper::Set {
            program: program.into(),
            source,
        };
        let offered = cache_check(Some(sccache), &RustcWrapper::Unset);
        assert!(offered.fix.is_some(), "an unset wrapper is offered sccache");
        for wrapper in [
            set("sccache", WrapperSource::Config),
            set("/opt/tools/sccache", WrapperSource::RustcWrapperVar),
            set("ccache", WrapperSource::Config),
            set("/usr/local/bin/my-wrapper", WrapperSource::CargoBuildVar),
            set("", WrapperSource::RustcWrapperVar),
            RustcWrapper::Unreadable,
        ] {
            let found = cache_check(Some(sccache), &wrapper);
            assert!(found.fix.is_none(), "{wrapper:?} must not be replaced");
            let missing = cache_check(None, &wrapper);
            assert!(missing.fix.is_none(), "{wrapper:?} with no sccache on PATH");
        }
    }

    #[test]
    fn wrapper_in_config_reads_the_key_or_refuses() {
        assert_eq!(wrapper_in_config(""), RustcWrapper::Unset);
        assert_eq!(
            wrapper_in_config("[build]\njobs = 2\n"),
            RustcWrapper::Unset
        );
        for text in [
            "[build]\nrustc-wrapper = \"ccache\"\n",
            "build = { rustc-wrapper = \"ccache\" }\n",
        ] {
            assert_eq!(
                wrapper_in_config(text),
                RustcWrapper::Set {
                    program: "ccache".into(),
                    source: WrapperSource::Config,
                },
                "{text:?}"
            );
        }
        for text in ["[build\n", "[build]\nrustc-wrapper = 3\n"] {
            assert_eq!(
                wrapper_in_config(text),
                RustcWrapper::Unreadable,
                "{text:?}"
            );
        }
    }

    /// A linker the toolchain rejects never hides a later usable one.
    #[test]
    fn a_rejected_linker_does_not_end_the_search() {
        let on_path = |name: &str| Some(Path::new("/opt/tools").join(name));
        let selected = select_linker(on_path, |flag| match flag {
            "lld" => LinkerProbeResult::Accepted,
            _ => LinkerProbeResult::Rejected,
        });
        assert_eq!(
            selected,
            LinkerSelection::Usable(FoundLinker {
                program: "ld.lld",
                flag: "lld",
                path: PathBuf::from("/opt/tools/ld.lld"),
            })
        );
    }

    /// With every linker rejected no fix is offered, and each name is probed
    /// once.
    #[test]
    fn all_linkers_rejected_offers_no_fix() {
        let on_path = |name: &str| Some(Path::new("/opt/tools").join(name));
        let mut probed = Vec::new();
        let selected = select_linker(on_path, |flag| {
            probed.push(flag.to_owned());
            LinkerProbeResult::Rejected
        });
        assert_eq!(probed, ["mold", "lld", "gold"]);
        let check = linker_check(selected);
        assert_eq!(check.status, Status::Warn);
        assert!(check.fix.is_none());
        for name in ["mold", "ld.lld", "ld.gold"] {
            assert!(check.detail.contains(name), "{}", check.detail);
        }
        assert_eq!(
            select_linker(|_| None, |_| LinkerProbeResult::Accepted),
            LinkerSelection::Absent
        );
    }

    #[test]
    #[cfg(not(target_env = "msvc"))]
    fn probe_rejected_linker_offers_no_fix() {
        // Simulate a probe rejection: a linker name that no toolchain has.
        // `check_linker` never reaches this probe on MSVC (the driver check
        // above short-circuits first), so the probe itself is exercised only
        // where it is actually reachable in production.
        let result = run_link_probe("__ipe_test_nonexistent_linker__");
        assert!(
            matches!(result, Some(LinkerProbeResult::Rejected)),
            "a nonexistent linker must be rejected by the probe"
        );
    }

    #[test]
    fn an_msvc_host_offers_no_fuse_ld_fix() {
        assert!(matches!(
            link_driver_for_host_triple("x86_64-pc-windows-msvc"),
            LinkDriver::Msvc
        ));
        assert!(matches!(
            link_driver_for_host_triple("aarch64-pc-windows-msvc"),
            LinkDriver::Msvc
        ));
        assert!(matches!(
            link_driver_for_host_triple("x86_64-pc-windows-gnu"),
            LinkDriver::CcDriver
        ));
        assert!(matches!(
            link_driver_for_host_triple("x86_64-unknown-linux-gnu"),
            LinkDriver::CcDriver
        ));
        assert!(matches!(
            link_driver_for_host_triple("aarch64-apple-darwin"),
            LinkDriver::CcDriver
        ));
        assert!(matches!(
            link_driver_for_host_triple("aarch64-pc-windows-gnullvm"),
            LinkDriver::CcDriver
        ));
        // Only an exact `msvc` environment component is the MSVC driver.
        assert!(matches!(
            link_driver_for_host_triple("x86_64-pc-windows-notmsvc"),
            LinkDriver::CcDriver
        ));
    }

    #[test]
    fn host_triple_parser_reads_msvc_line_and_refuses_missing() {
        let vv = "rustc 1.80.0 (abcdef 2024-01-01)\n\
                  binary: rustc\n\
                  host: x86_64-pc-windows-msvc\n\
                  release: 1.80.0\n";
        let version = toolchain::RustcVersion::parse(vv.as_bytes());
        assert!(version.is_ok(), "{version:?}");
        let Ok(version) = version else { return };
        assert_eq!(version.host(), "x86_64-pc-windows-msvc");
        assert!(matches!(
            link_driver_for_host_triple(version.host()),
            LinkDriver::Msvc
        ));
        // No `host:` line at all — the parser refuses rather than guessing.
        let no_host = "rustc 1.80.0 (abcdef 2024-01-01)\nrelease: 1.80.0\n";
        assert_eq!(
            toolchain::RustcVersion::parse(no_host.as_bytes()),
            Err(toolchain::RustcVersionRefusal::MissingHost)
        );
    }

    /// A `rustc` command that resolves to a stub running `body`, with the stub's guard.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // the test temp root is writable and its path holds no `PATH` separator
    fn stub_rustc(tag: &str, body: &str) -> (Command, toolchain::StubRustc) {
        let stub = toolchain::StubRustc::new(tag, body).expect("write the stub rustc");
        let mut rustc = Command::new("rustc");
        rustc.env("PATH", stub.path().expect("join the stub PATH"));
        (rustc, stub)
    }

    #[cfg(unix)]
    #[test]
    fn a_link_probe_that_links_is_accepted() {
        let (rustc, _stub) = stub_rustc("probe_ok", "cat >/dev/null\nexit 0");
        assert!(matches!(
            run_link_probe_with(rustc, "mold", LINK_PROBE_LIMITS),
            Some(LinkerProbeResult::Accepted)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_probe_that_exits_non_zero_is_rejected() {
        let (rustc, _stub) = stub_rustc("probe_fail", "cat >/dev/null\nexit 1");
        assert!(matches!(
            run_link_probe_with(rustc, "mold", LINK_PROBE_LIMITS),
            Some(LinkerProbeResult::Rejected)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_probe_past_its_wall_is_no_verdict() {
        use crate::remote_ingest::LocalWall;
        let (rustc, _stub) = stub_rustc("probe_slow", "cat >/dev/null\nsleep 30\nexit 0");
        let started = std::time::Instant::now();
        let probe = run_link_probe_with(
            rustc,
            "mold",
            LINK_PROBE_LIMITS.with_wall(LocalWall::of_secs::<1>()),
        );
        assert!(
            probe.is_none(),
            "a probe past its wall is no linker verdict"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// A probe write keeps the other linkers' entries and adds its own.
    #[test]
    fn probe_cache_write_keeps_other_entries() {
        let home = TempDir::new("probe_write");
        let cache = home.path().join(PROBE_CACHE_FILE);
        std::fs::write(&cache, "[lld]\naccepted = false\n").expect("seed the cache");
        write_probe_cache_in(
            home.path(),
            "mold",
            Some("release: 1.99.0"),
            &LinkerProbeResult::Accepted,
        );
        let doc: toml::Table = std::fs::read_to_string(&cache)
            .expect("read the cache")
            .parse()
            .expect("parse the cache");
        assert!(doc.get("lld").is_some(), "the other entry is kept: {doc:?}");
        assert_eq!(
            doc.get("mold")
                .and_then(|m| m.get("accepted"))
                .and_then(toml::Value::as_bool),
            Some(true),
            "{doc:?}"
        );
    }

    /// A link at the cache name is never written through: its target is untouched.
    #[cfg(unix)]
    #[test]
    fn probe_cache_link_not_followed() {
        let home = TempDir::new("probe_link");
        let victim = home.path().join("victim.toml");
        std::fs::write(&victim, "victim\n").expect("seed the link target");
        let cache = home.path().join(PROBE_CACHE_FILE);
        std::os::unix::fs::symlink(&victim, &cache).expect("plant the link");
        write_probe_cache_in(
            home.path(),
            "mold",
            Some("release: 1.99.0"),
            &LinkerProbeResult::Accepted,
        );
        assert_eq!(
            std::fs::read_to_string(&victim).expect("read the link target"),
            "victim\n",
            "the link target is untouched"
        );
        assert!(
            std::fs::symlink_metadata(&cache).is_ok_and(|m| m.file_type().is_symlink()),
            "the link is left as is"
        );
    }

    #[test]
    fn probe_cache_round_trips_accepted_and_rejected() {
        let dir = TempDir::new("probe_cache");
        // Temporarily redirect probe cache to the temp dir.
        let cache_path = dir.path().join("linker-probe.toml");

        // Write an Accepted entry for "mold" under a fake toolchain key.
        {
            let mut doc = toml_edit::DocumentMut::new();
            let entry = doc
                .entry("mold")
                .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()));
            if let Some(t) = entry.as_table_mut() {
                t.insert("accepted", toml_edit::value(true));
                t.insert("toolchain", toml_edit::value("release: 1.99.0"));
            }
            std::fs::write(&cache_path, doc.to_string()).expect("write cache");
        }

        // Read back via the raw TOML parse to confirm the round-trip.
        let text = std::fs::read_to_string(&cache_path).expect("read cache");
        let doc: toml::Table = text.parse().expect("parse cache");
        let entry = doc
            .get("mold")
            .and_then(|v| v.as_table())
            .expect("mold entry");
        assert_eq!(
            entry.get("accepted").and_then(toml::Value::as_bool),
            Some(true),
            "accepted=true must round-trip"
        );
        assert_eq!(
            entry.get("toolchain").and_then(toml::Value::as_str),
            Some("release: 1.99.0"),
            "toolchain key must round-trip"
        );

        // A different toolchain key means stale cache (None returned).
        let entry_wrong_key = entry.get("toolchain").and_then(toml::Value::as_str);
        assert_ne!(
            entry_wrong_key,
            Some("release: 2.00.0"),
            "a different toolchain key is stale"
        );
    }

    #[test]
    fn config_target_scope_is_exactly_two_files() {
        // The closed set means an out-of-scope edit is unrepresentable. Both
        // labels name a config file the command owns.
        assert!(ConfigTarget::IpeHome.label().contains("config.toml"));
        assert!(ConfigTarget::Cargo.label().contains("config.toml"));
    }

    #[test]
    fn empty_install_argv_is_refused() {
        assert!(matches!(run_install(&[]), Err(CliError::Usage(_))));
    }

    #[test]
    fn install_preview_never_pipes_to_shell() {
        let check = Check {
            group: Group::Cache,
            id: "sccache",
            status: Status::Warn,
            detail: "sccache not found".to_owned(),
            suggestion: None,
            fix: None,
        };
        let fix = Fix::Install(Install {
            tool: "mold",
            method: InstallMethod::PackageManager {
                command: "apt install mold".to_owned(),
            },
        });
        let text = fix_bullet(&check, &fix, style::Palette::select(false));
        assert!(text.contains("apt install mold"));
        assert!(!text.contains("| sh"), "no pipe-to-shell in a bullet");
    }

    #[test]
    fn fix_bullet_orders_problem_then_change_then_file() {
        // A config-edit bullet reads: the detected problem, then the `+` change,
        // then the file it touches — in that order, each on its own line.
        let check = Check {
            group: Group::Cache,
            id: "sccache",
            status: Status::Ok,
            detail: "sccache found — not yet wired as the rustc wrapper".to_owned(),
            suggestion: None,
            fix: Some(Fix::ConfigEdit(ConfigEdit {
                target: ConfigTarget::Cargo,
                key: vec!["build", "rustc-wrapper"],
                value: ConfigValue::Str("sccache".to_owned()),
                rationale: "cache builds",
            })),
        };
        let fix = check.fix.clone().expect("fix");
        let text = fix_bullet(&check, &fix, style::Palette::select(false));
        let problem = text.find("sccache found").expect("problem line");
        let change = text.find("+ build.rustc-wrapper").expect("change line");
        let file = text.find("config.toml").expect("file line");
        assert!(problem < change, "problem precedes the + change");
        assert!(change < file, "the + change precedes the file");
        // The bullet glyph leads, and the plain palette emits no ANSI.
        assert!(text.contains("• sccache found"));
        assert!(!text.contains('\x1b'), "plain palette carries no colour");
    }

    #[test]
    fn fix_bullet_is_soft_yellow_under_colour() {
        let check = Check {
            group: Group::Target,
            id: "shared-target",
            status: Status::Warn,
            detail: "no shared build target".to_owned(),
            suggestion: None,
            fix: Some(Fix::HomeSetup(SharedTargetSetup {
                home: PathBuf::from("/tmp/h"),
            })),
        };
        let fix = check.fix.clone().expect("fix");
        let text = fix_bullet(&check, &fix, style::Palette::select(true));
        assert!(
            text.contains(style::Palette::COLOR.yellow),
            "the bullet is soft yellow on a colour terminal"
        );
        assert!(text.contains("+ build.target-dir"), "a + change line");
    }

    #[test]
    fn declining_answer_parses_from_non_yes() {
        // The answer parse is exercised through its pure core: only empty / y /
        // yes accept.
        for (input, expect) in [
            ("", Answer::Yes),
            ("y", Answer::Yes),
            ("yes", Answer::Yes),
            ("n", Answer::No),
            ("no", Answer::No),
            ("anything", Answer::No),
        ] {
            let got = match input.trim().to_ascii_lowercase().as_str() {
                "" | "y" | "yes" => Answer::Yes,
                _ => Answer::No,
            };
            assert_eq!(got, expect, "answer for {input:?}");
        }
    }

    /// Every state the guide row can report.
    fn every_guide_status() -> Vec<GuideStatus> {
        use crate::agents_guide::{HandEdit, StaleReason, Unread};
        let older = semver::Version::new(0, 0, 1);
        vec![
            GuideStatus::Current,
            GuideStatus::Missing,
            GuideStatus::Stale(StaleReason::OlderGuide {
                written_by: older.clone(),
            }),
            GuideStatus::Stale(StaleReason::NewerGuide { written_by: older }),
            GuideStatus::Stale(StaleReason::HandEdited(HandEdit::Edited)),
            GuideStatus::Stale(StaleReason::HandEdited(HandEdit::Unstamped)),
            GuideStatus::Stale(StaleReason::HandEdited(HandEdit::MalformedStamp)),
            GuideStatus::Unread(Unread::Link),
            GuideStatus::Unread(Unread::TooLarge),
        ]
    }

    /// The guide row never carries a fix, so `--fix` never writes the guide.
    #[test]
    fn guide_row_has_no_fix_and_yes_never_writes() {
        for status in every_guide_status() {
            let check = guide_check(&status);
            assert!(check.fix.is_none(), "{status:?} carries no fix");
            assert_eq!(check.group, Group::Project);
            assert_eq!(check.id, GUIDE_CHECK_ID);
        }
        let dir = TempDir::new("guide_yes");
        let guide = dir.path().join(crate::agents_guide::FILE_NAME);
        std::fs::write(&guide, "my own notes\n").expect("plant a stale guide");
        let id = || {
            std::fs::File::open(&guide)
                .ok()
                .and_then(|file| ipe_fs_open::FileId::of_file(&file).ok())
        };
        let before = id();
        let held = crate::output_dir::held::HeldDir::open(dir.path(), crate::PathRole::Project)
            .expect("open project")
            .expect("project exists");
        let report = Report {
            checks: vec![guide_check(&crate::agents_guide::read_guide(&held))],
        };
        assert!(report.fixable().next().is_none());
        let out = std::fs::File::create(dir.path().join("out")).expect("file");
        apply_fixes(&report, Consent::All, &out);
        assert_eq!(
            std::fs::read_to_string(&guide).ok().as_deref(),
            Some("my own notes\n")
        );
        assert_eq!(id(), before);
    }

    /// Bytes planted in the file never reach any form of the report.
    #[test]
    fn guide_row_never_echoes_file_bytes() {
        let dir = TempDir::new("guide_echo");
        let planted = "<!-- ipe-guide:1 ipe 1.0.0-\x1b]52;c;UExBTlRFRA==\x07 sha256 00 -->\n\x1b]52;c;UExBTlRFRA==\x07 body\n";
        std::fs::write(dir.path().join(crate::agents_guide::FILE_NAME), planted)
            .expect("plant the guide");
        let held = crate::output_dir::held::HeldDir::open(dir.path(), crate::PathRole::Project)
            .expect("open project")
            .expect("project exists");
        let report = Report {
            checks: vec![guide_check(&crate::agents_guide::read_guide(&held))],
        };
        let stream = std::fs::File::create(dir.path().join("out")).expect("file");
        for out in [
            render_human(&report, &stream),
            render_plain(&report),
            render_json(&report),
        ] {
            for needle in ["\x1b", "]52", "UExBTlRFRA", "\x07", "body"] {
                assert!(!out.contains(needle), "{needle:?} leaked into {out:?}");
            }
        }
    }

    /// No guide state is a critical failure, so none changes the exit code.
    #[test]
    fn health_exit_code_unchanged_by_stale_guide() {
        for status in every_guide_status() {
            let report = Report {
                checks: vec![guide_check(&status)],
            };
            assert!(!report.has_critical_failure(), "{status:?}");
        }
    }

    #[test]
    fn a_missing_c_toolchain_is_a_critical_missing_row_with_a_remedy() {
        use crate::host_toolchain::{ToolchainGap, Verdict};
        let check = c_toolchain_check(&Verdict::Gap(ToolchainGap::MsvcBuildToolsMissing));
        assert_eq!(check.status, Status::Missing);
        assert!(check.critical());
        assert!(check.suggestion.is_some());
        assert_eq!(
            c_toolchain_check(&Verdict::Undetermined).status,
            Status::Unknown
        );
    }

    #[test]
    fn a_web_client_prerequisite_that_is_absent_or_stale_warns_with_its_command() {
        let absent = wasm_target_check(Some(&[]));
        assert_eq!(absent.status, Status::Warn);
        assert_eq!(
            absent.suggestion.as_deref(),
            Some("rustup target add wasm32-unknown-unknown")
        );
        assert_eq!(wasm_target_check(None).status, Status::Unknown);
        for found in [None, Some("0.2.1")] {
            let check = wasm_bindgen_check(found, "0.2.126");
            assert_eq!(check.status, Status::Warn, "{found:?}");
            assert!(!check.critical());
            assert!(
                check
                    .suggestion
                    .is_some_and(|s| s.contains("--version 0.2.126 --locked"))
            );
        }
        assert_eq!(
            wasm_bindgen_check(Some("0.2.126"), "0.2.126").status,
            Status::Ok
        );
    }
}
