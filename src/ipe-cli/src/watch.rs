//! `ipe dev watch`.
//!
//! The salsa-aware orchestrator that wires [`ipe_watch`]'s salsa-agnostic
//! primitives (confined watcher, debounce, process supervisor) to THIS
//! crate's warm compile pipeline. This is the first real CONSUMER of
//! incremental compilation's speed benefit — a naive "re-run `ipe dev build`
//! from scratch on every save" watch mode would defeat the entire point of
//! the salsa port.
//!
//! Decision record: `docs/adr/0007-build-incrementality-and-release-infra.md`.
//!
//! ## Architecture
//!
//! Three threads plus the orchestrator (this module's `run`):
//!
//! 1. **notify watcher thread** (owned by the `notify::Watcher` handle) —
//!    pushes every IN-SCOPE raw path change onto an `mpsc` channel. The
//!    [`ipe_watch::WatchScope::is_relevant`] filter runs INSIDE the event
//!    callback, so an excluded-dir storm never reaches the channel at all.
//!    The callback ALSO rejects `EventKind::Access` (open/read)
//!    and `EventKind::Other` before that filter even runs — load-bearing,
//!    not an optimisation: `resolve_project_sources` opens every in-scope
//!    file on every rebuild, and without this exclusion that OPEN is
//!    itself an observable event that would queue another rebuild forever.
//!    One Access sub-variant, `Close(Write)`, is deliberately EXEMPTED from
//!    that rejection — it is the write-completion proof a debounce window
//!    alone cannot substitute for; see the callback's own doc comment for
//!    why.
//! 2. **coalesce thread** — [`ipe_watch::coalesce_loop`] turns that raw
//!    stream into settled batches (the debounce half).
//! 3. **compile worker thread** (spawned fresh per rebuild cycle) — holds a
//!    CLONED [`ipe_db::IpeDatabase`] handle and runs [`compile_prepared`]
//!    inside [`salsa::Cancelled::catch`]. The orchestrator thread never runs
//!    a salsa query itself; it only mutates inputs (which is what makes a
//!    superseding edit cancel the in-flight worker — see the cancellation
//!    section below).
//!
//! The orchestrator drains one unified `mpsc::Receiver<OrchestratorEvent>`
//! that both the coalesce thread and every worker/cargo-wait thread feed —
//! a single blocking `recv()` with **no busy-polling**, and no risk of two
//! event sources racing on separate wakeups.
//!
//! ## Cancellation, and why it needs no extra machinery
//!
//! Salsa's `#[salsa::input]` setters require `&mut IpeDatabase` (routed
//! through `zalsa_mut()`), which — per `salsa::Storage`'s own documented
//! contract (verified against the pinned `salsa=0.27.2` source,
//! `src/storage.rs`'s `cancel_others`) — sets a cancellation flag and BLOCKS
//! until every other `Storage` handle (a `.clone()` of the database, exactly
//! what a compile worker holds) has been dropped. A query running on a
//! cancelled snapshot unwinds via `panic::resume_unwind(Cancelled)` the next
//! time it checks (every tracked-function boundary — the `WillCheckCancellation`
//! event salsa's own test suite pins). So:
//!
//! - the orchestrator NEVER calls `LongLivedDb::sync` while ALSO holding a
//!   worker's clone alive on its own thread — it hands the clone to the
//!   worker THREAD and keeps only the owner `db_main` on the orchestrator
//!   thread;
//! - when a new settled batch arrives mid-build, `db_main.sync(…)` is called
//!   immediately — this call blocks (invisibly, from
//!   the orchestrator's point of view) until the worker thread's query
//!   unwinds and drops its cloned `Storage`, then returns; the worker thread
//!   observes `Cancelled` via `salsa::Cancelled::catch`, reports it, and
//!   exits;
//! - the orchestrator then spawns a FRESH worker against the just-synced
//!   (latest) state.
//!
//! This is exactly rust-analyzer's own cancellation pattern, and it needs
//! zero new synchronisation primitives beyond what salsa already provides.
//!
//! `cargo build` cancellation (never overlapping cargo builds) uses the
//! portable equivalent for a plain OS process: the
//! orchestrator holds the build's process-group handle directly and supersedes
//! it (records the kill, then kills the group) on a superseding batch, and a
//! rebuild still running at the cargo build wall is killed the same way and
//! reported red; a dedicated per-build
//! "waiter" thread polls for exit and reports completion (or, when the
//! orchestrator recorded the kill, "superseded, not a real failure") through the
//! SAME unified event channel, tagged with a generation counter so a stale
//! completion from an already-superseded cycle is silently ignored rather
//! than raced against the new one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::output_dir::{EmitTarget, OutputRefusal, OwnedDir, ProjectPaths};
use crate::package_manifest::PACKAGE_IPE;
use crate::project_root::{ProjectRoot, RootArg, SourceDir};
use crate::source_snapshot::{Limits, SourceOrigin, SourceSnapshot};
use crate::target_dir::LinkableTargetDir;
use crate::text;
use crate::threads::{self, ThreadRole};
use crate::{CliError, write_emitted_project};

mod surface;

use surface::{
    AppearanceRoute, ChildExit, ChildStdin, ChildSurface, StartOrder, TerminalHandOver,
    TerminalLease, TerminalRestore, TtyRestore, apply_order,
};

/// A lifecycle notification from a running watch session.
///
/// Delivered synchronously (before the orchestrator moves on) through
/// [`WatchOptions::on_event`]. This is the seam integration tests use to
/// observe internal state transitions (exactly-once coalescing, red-build
/// preservation, cancellation) without racing wall-clock timing or
/// capturing stderr — and, incidentally, a reusable hook for a future
/// structured/`--json` watch log. The CLI path leaves `on_event` unset
/// (`None`), so it costs nothing there.
#[derive(Debug, Clone)]
pub enum WatchEvent {
    /// A settled batch triggered a NEW rebuild cycle. Exactly one of these
    /// fires per coalesced batch, never per raw filesystem event.
    RebuildStarted { generation: u64 },
    /// `generation`'s compile finished with a compiler diagnostic — the
    /// running process (if any) is untouched (INV-3).
    CompileFailed { generation: u64 },
    /// `generation`'s compile was cancelled by a superseding edit
    /// — never reported to the end user, but observable here for tests.
    CompileCancelled { generation: u64 },
    /// `generation`'s `cargo build` failed — the running process (if any)
    /// is untouched (INV-3).
    CargoFailed { generation: u64 },
    /// `generation`'s `cargo build` was killed because a newer batch
    /// superseded it ("never overlapping cargo builds").
    CargoKilled { generation: u64 },
    /// `generation` reached [`ipe_watch::SupervisorState::apply_green`] and
    /// this was the outcome.
    Restarted {
        generation: u64,
        outcome: RestartOutcomeKind,
    },
    /// `generation`'s edit was classified appearance-only and hot-swapped into
    /// the running app via a `LiteralTable` patch — no cargo rebuild, no restart.
    /// `views` is the number of edited views patched. Only fires under
    /// [`WatchOptions::hot_appearance`].
    AppearanceHotSwapped { generation: u64, views: usize },
}

/// A test/observability-friendly mirror of [`ipe_watch::RestartOutcome`].
///
/// That type intentionally isn't `Clone` — it can carry a live [`Child`]
/// via [`ipe_watch::SupervisorState`] elsewhere in this module — so
/// [`WatchEvent`] carries this small `Clone`-able summary instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartOutcomeKind {
    Spawned,
    UnchangedBinary,
    Restarted,
    RespawnedLastGood,
    NothingRunning,
    /// The new binary ran to its own exit inside its alive-grace window.
    Exited,
}

/// Configuration for one `ipe dev watch` session. Every field has a sound
/// default via [`WatchOptions::new`]; the CLI layer (`run_watch` in
/// `lib.rs`) is the only place that overrides them from flags.
// The flags are independent dev toggles (quiet / blue-green / reset-state /
// debugger), not the axes of a state machine — a two-variant enum per flag would
// obscure, not clarify, so the bool-per-toggle shape is the honest one.
#[allow(clippy::struct_excessive_bools)]
pub struct WatchOptions {
    pub entry: PathBuf,
    pub out_dir: PathBuf,
    /// The runtime source every rebuild's emit carries, resolved once by the
    /// caller.
    pub runtime: crate::runtime_embed::RuntimeSource,
    /// Whether each rebuild links the runtime as a dependency or vendors its
    /// tree. [`WatchOptions::new`] defaults to linked; the CLI layer sets it
    /// from `IPE_RUNTIME_VENDORED` as every other dev build does.
    pub runtime_emit: crate::RuntimeEmit,
    /// The port the user reaches the app on: the spawned child's listen port in
    /// direct mode (injected through the listener relocation var
    /// [`ipe_runtime_rust::LISTEN_PORT_RELOCATION_ENV`]), the proxy's port in
    /// blue-green mode, and the port probed for `/_ipe/readyz` when the emitted
    /// project is a Ipe.Web app. Ignored by app shapes that never listen.
    pub port: u16,
    pub debounce: ipe_watch::DebounceConfig,
    pub restart_timeouts: ipe_watch::RestartTimeouts,
    /// The resolved `cargo` executable each rebuild spawns. The CLI layer
    /// resolves it once (fail-closed) before the loop starts and stores the
    /// path here; the default is the bare name `cargo`, deferring to `PATH`
    /// resolution for callers that do not pre-resolve.
    pub cargo_path: PathBuf,
    /// Optional lifecycle observer — see [`WatchEvent`]. `None` on the CLI
    /// path.
    pub on_event: Option<Arc<dyn Fn(WatchEvent) + Send + Sync>>,
    /// Suppress progress chatter — only warnings and errors are printed.
    /// Passes `-q` to cargo and skips the lifecycle status lines.
    pub quiet: bool,
    /// DEV-ONLY blue-green cutover. When set, `ipe dev watch` puts a persistent
    /// front proxy on `port` and runs each rebuilt binary behind it on a fresh
    /// internal loopback port, cutting traffic over once the new binary passes
    /// readiness — so a rebuild never drops the browser's connection. The CLI
    /// path sets this on by default (see [`crate::bluegreen_enabled`]; opt out
    /// with `IPE_WATCH_NO_BLUEGREEN`); the raw [`WatchOptions::new`] default is
    /// off (the direct-bind, kill-old-then-spawn-new path) for a library caller
    /// that has not chosen. Never compiled into a release binary or an emitted
    /// app.
    pub bluegreen: bool,
    /// DEV-ONLY state-reset escape hatch. When set, the next spawned child
    /// receives `IPE_WEB_RESET_STATE=1`, which makes the runtime skip the
    /// session-checkpoint hydration and force every returning session to a fresh
    /// `init` for the lifetime of that process. The flag is off by default (the
    /// additive-preserve algorithm runs normally). Exposed as `ipe dev watch
    /// --reset-state`. Never compiled into a release binary.
    pub reset_state: bool,
    /// DEV-ONLY debugger. When set, each rebuild emits with the `debugger`
    /// runtime feature so the served app carries the in-app time-travelling
    /// debugger overlay. Exposed as `ipe dev watch --debugger`; off by default (the
    /// recorder adds runtime weight). Never compiled into a release binary.
    pub debugger: bool,
    /// DEV-ONLY appearance hot-swap. When set, each rebuild emits with a
    /// `LiteralTable` overlay and an appearance-only edit is patched into the
    /// running app instead of rebuilt. [`WatchOptions::new`] reads the default
    /// once from the environment (see [`crate::hot_appearance_enabled`]).
    pub hot_appearance: bool,
    /// Optional cargo target directory the rebuild's `cargo build` is pinned to.
    /// `None` (the CLI default) lets the session resolve it as every build does
    /// (an inherited `CARGO_TARGET_DIR`, a pin, or the crate's own). An embedder
    /// sets it to pin the build to a specific — typically warm — target so a
    /// rebuild links against a pre-compiled dependency tree instead of
    /// cold-building it; the E2E watch suite uses it to forward the CI shard's
    /// warm shared target. Either way it is parsed for the host linker once per
    /// session, before the first rebuild.
    pub target_dir: Option<PathBuf>,
    /// The proven target `out_dir` names, when the caller holds one.
    ///
    /// Each rebuild claims it through its proof; `None` proves `out_dir`
    /// disjoint from the watched project before the session starts.
    pub out_target: Option<EmitTarget>,
}

impl WatchOptions {
    #[must_use]
    pub fn new(
        entry: PathBuf,
        out_dir: PathBuf,
        runtime: crate::runtime_embed::RuntimeSource,
    ) -> Self {
        Self {
            entry,
            out_dir,
            runtime,
            runtime_emit: crate::RuntimeEmit::Linked,
            port: 8000,
            debounce: ipe_watch::DebounceConfig::default(),
            restart_timeouts: ipe_watch::RestartTimeouts::for_dev_watch(),
            cargo_path: PathBuf::from("cargo"),
            on_event: None,
            quiet: false,
            bluegreen: false,
            reset_state: false,
            debugger: false,
            hot_appearance: crate::hot_appearance_enabled(),
            target_dir: None,
            out_target: None,
        }
    }
}

/// Whether the last thing the watch reported about the build was a failure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BuildHealth {
    red: bool,
}

impl BuildHealth {
    /// Record a failure that no [`WatchEvent`] carries.
    const fn mark_red(&mut self) {
        self.red = true;
    }

    /// Record `event`; `true` when it ends a failure, which the watch announces.
    const fn observe(&mut self, event: &WatchEvent) -> bool {
        match event {
            WatchEvent::CompileFailed { .. } | WatchEvent::CargoFailed { .. } => {
                self.mark_red();
                false
            }
            WatchEvent::AppearanceHotSwapped { .. } => std::mem::replace(&mut self.red, false),
            WatchEvent::Restarted { outcome, .. } => match outcome {
                RestartOutcomeKind::Spawned
                | RestartOutcomeKind::UnchangedBinary
                | RestartOutcomeKind::Restarted
                | RestartOutcomeKind::Exited => std::mem::replace(&mut self.red, false),
                RestartOutcomeKind::RespawnedLastGood | RestartOutcomeKind::NothingRunning => {
                    self.mark_red();
                    false
                }
            },
            WatchEvent::RebuildStarted { .. }
            | WatchEvent::CompileCancelled { .. }
            | WatchEvent::CargoKilled { .. } => false,
        }
    }
}

/// The line that follows a failure once the build is good again.
const BUILD_OK_LINE: &str = "[ipe dev watch] build ok";

/// Report `event`: announce a recovered build, then tell the observer.
fn emit(opts: &WatchOptions, health: &mut BuildHealth, event: WatchEvent) {
    if health.observe(&event) && !opts.quiet {
        emit_watch_line(
            &crate::style::TerminalSafe::sanitize(BUILD_OK_LINE),
            WatchRole::Success,
        );
    }
    if let Some(cb) = &opts.on_event {
        cb(event);
    }
}

/// Render a watch lifecycle line with a deterministic 4-space gutter (two
/// [`crate::style::GUTTER`] widths — one level deeper than the CLI's own
/// top-level banner/status indent, matching the runtime child's own
/// `[ipe.http.server]`/`[ipe.live]` startup-line indent) and optional colour.
/// `role` selects the semantic colour: `Info`, `Success`, or `Failure`.
#[derive(Clone, Copy)]
enum WatchRole {
    /// Informational status: building, watching, change detected.
    Info,
    /// A successful outcome: app started, app reloaded.
    Success,
    /// A failure outcome: build failed, readiness failed.
    Failure,
}

/// The single source of truth for the "first SIGTERM received" ack.
///
/// The shutdown subscriber emits this text once, through [`watch_line`] (so the
/// printed line wraps it in gutter/colour escapes — match it as a substring,
/// never for byte-equality), the moment the first SIGTERM reaches it and the
/// orderly teardown begins. Any supervisor or test that must observe the first
/// request waits for this line rather than a timing guess: a second SIGTERM
/// sent only after it appears is provably a later request, so it ends the
/// process by the signal (after ending every remote transfer) instead of
/// waiting on a teardown that may hang.
pub const SIGTERM_TEARDOWN_MARKER: &str = "[ipe dev watch] SIGTERM received; shutting down";

/// `text` is already-sanitised [`TerminalSafe`], mirroring [`crate::screen::error_screen`]:
/// the line's own gutter/colour escapes are the only control bytes the output may
/// carry. Callers construct it via [`crate::style::TerminalSafe::sanitize`] at the
/// message boundary, so an unsanitised watch message is unrepresentable here.
fn watch_line(text: &crate::style::TerminalSafe, role: WatchRole) -> String {
    let p = crate::style::Palette::for_stream(&stderr_stream());
    watch_line_in(text, role, p)
}

/// [`watch_line`] painted with the palette `p`.
fn watch_line_in(
    text: &crate::style::TerminalSafe,
    role: WatchRole,
    p: &crate::style::Palette,
) -> String {
    let (colour, glyph, reset) = match role {
        WatchRole::Info => (p.dim, "", p.reset),
        WatchRole::Success => (p.green, "", p.reset),
        // A failed rebuild never touches the running app (its line names the
        // fallback through `FallbackNote`), so it is a soft warning, not a hard
        // stop — the calm single soft yellow, never alarming orange or red.
        WatchRole::Failure => (
            // Failure glyph from the SSOT; the tint is the soft warning yellow,
            // not orange/light-red — a failed rebuild leaves the last-good
            // binary running. The source error is the developer's to fix.
            p.yellow,
            crate::style::outcome_glyph(crate::style::Outcome::Failure(crate::screen::Fault::User)),
            p.reset,
        ),
    };
    // The indent is literal GUTTER text placed BEFORE any colour escape, on
    // every role alike, so it is deterministic regardless of colour state and
    // so `screen::guttered_once`'s `starts_with(GUTTER)` check recognises it
    // and never adds a second gutter on top (the prior colour-first
    // construction on the `Info`/`Success` arms defeated that check, so those
    // two roles rendered at 4 spaces with colour on but only 2 with colour
    // off — this makes all three roles a fixed 4 spaces either way).
    let indent = format!("{}{}", crate::style::GUTTER, crate::style::GUTTER);
    if glyph.is_empty() {
        format!("{indent}{colour}{text}{reset}")
    } else {
        format!("{indent}{colour}{glyph}{reset} {text}")
    }
}

/// Write one [`watch_line`] to stderr as progress chatter, or hold it while a
/// dev child owns the terminal.
fn emit_watch_line(text: &crate::style::TerminalSafe, role: WatchRole) {
    if !surface::defer_output(|| format!("{}\n", watch_line(text, role))) {
        write_watch_line(text, role);
    }
}

/// Write one [`watch_line`] to stderr as progress chatter now.
fn write_watch_line(text: &crate::style::TerminalSafe, role: WatchRole) {
    crate::screen::chatter_styled(
        crate::screen::Stream::Stderr,
        &format!("{}\n", watch_line(text, role)),
    );
}

/// Write `screen` to stderr, or hold it while a dev child owns the terminal.
fn emit_watch_screen(screen: &crate::screen::Screen) {
    if !surface::defer_output(|| screen.render(crate::screen::Header::Omitted)) {
        screen.emit();
    }
}

/// Write `screen` to stderr as progress chatter, or hold it while a dev child
/// owns the terminal.
fn emit_watch_chatter(screen: &crate::screen::Screen) {
    if !surface::defer_output(|| screen.render_chatter(crate::screen::Header::Omitted)) {
        screen.emit_chatter();
    }
}

/// The watch's stderr, which its lines and palette probe target.
fn stderr_stream() -> std::io::Stderr {
    std::io::stderr()
}

/// Whether the watch's stderr is a terminal a dev child could draw over.
fn stderr_is_terminal() -> bool {
    std::io::IsTerminal::is_terminal(&stderr_stream())
}

/// Whether the watch's stdout is a terminal a dev child could leave in a mode.
fn stdout_is_terminal() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}

/// Per-phase wall-clock timing for ONE rebuild cycle, printed to stderr as a
/// guttered breakdown when `IPE_WATCH_TIMING=1` — a diagnostic for locating
/// where a rebuild's wall-clock goes.
///
/// Off by default: [`RebuildTimings::enabled`] reads the env gate ONCE at
/// cycle start; when unset, the `report` is a no-op and the per-phase
/// `Instant` reads it guards cost nothing, so the normal `ipe dev watch` path is
/// unaffected.
///
/// Each field is the wall-clock of a real phase boundary in the orchestrator
/// (measured with [`Instant`], never a fabricated split). Phases that run on a
/// helper thread (compile, cargo) measure their own span there and hand the
/// measured [`Duration`] back through the event channel, so the orchestrator
/// records a real elapsed time rather than inferring one from event arrival.
#[derive(Debug, Default, Clone, Copy)]
struct RebuildTimings {
    enabled: bool,
    /// When this cycle's `FsBatch` was received — the anchor the total is
    /// measured against.
    cycle_start: Option<Instant>,
    /// edit → settled batch (the coalescer's quiescence window). `None` for
    /// the initial kickoff cycle and resolve-retry cycles, which carry no
    /// first-event timestamp.
    settle: Option<Duration>,
    /// `resolve_project_sources` + FFI-catalog prep + `LongLivedDb::sync`
    /// (input mutation into the warm salsa db) — the orchestrator-thread work
    /// of the `FsBatch` arm before the compile worker is spawned.
    resolve: Option<Duration>,
    /// `compile_prepared`: canon + link + typecheck + lower + emit-IR, the
    /// salsa warm-compile. Measured on the worker thread.
    compile: Option<Duration>,
    /// `write_emitted_project`: serialise the in-memory emitted project to the
    /// out-dir (`src/*.rs`, `Cargo.toml`, prune).
    write: Option<Duration>,
    /// `cargo build`: compile + link the emitted crate. One number — the JSON
    /// stream does not separate rustc codegen from the final link step, so it
    /// is reported whole (see the report's own note).
    cargo: Option<Duration>,
    /// Kill the old child + spawn the new one + readiness probe
    /// (`SupervisorState::apply_green`).
    restart: Option<Duration>,
}

impl RebuildTimings {
    /// Start a cycle's timing. Reads the `IPE_WATCH_TIMING` gate once; a value
    /// of exactly `1` enables the breakdown, anything else (unset included)
    /// leaves it off.
    fn start(settle: Option<Duration>) -> Self {
        let enabled = ipe_env::registry::WATCH_TIMING.var().as_deref() == Ok("1");
        Self {
            enabled,
            cycle_start: enabled.then(Instant::now),
            settle,
            ..Self::default()
        }
    }

    /// The sum of every recorded phase — the accounted-for wall-clock. The
    /// residual against the observed total is everything the phase splits miss
    /// (channel hops between the orchestrator and its worker/waiter threads,
    /// scheduling latency).
    fn summed(&self) -> Duration {
        [
            self.settle,
            self.resolve,
            self.compile,
            self.write,
            self.cargo,
            self.restart,
        ]
        .into_iter()
        .flatten()
        .sum()
    }

    /// Render the breakdown to stderr, guttered, one phase per line in ms plus
    /// the observed total and the residual (total − Σ phases), so a reader can
    /// see how much wall-clock the phase splits fail to account for (channel
    /// hops, scheduling). A no-op when the gate is off.
    fn report(&self, generation: u64) {
        if !self.enabled {
            return;
        }
        let Some(start) = self.cycle_start else {
            return;
        };
        let total = start.elapsed();
        let ms = |d: Option<Duration>| {
            d.map_or_else(
                || "     —".to_owned(),
                |d| format!("{:6.1}", d.as_secs_f64() * 1000.0),
            )
        };
        let residual = total.saturating_sub(self.summed());
        let body = format!(
            "[ipe dev watch timing] generation {generation}\n\
             settle    {} ms   (edit -> settled batch)\n\
             resolve   {} ms   (read sources + ffi + salsa sync)\n\
             compile   {} ms   (canon+link+typecheck+lower+emit-IR)\n\
             write     {} ms   (emit Rust project to disk)\n\
             cargo     {} ms   (cargo build: compile + link)\n\
             restart   {} ms   (kill old + spawn new + readiness)\n\
             --------\n\
             total     {:6.1} ms   (observed, FsBatch -> restart done)\n\
             residual  {:6.1} ms   (total - sum of phases)",
            ms(self.settle),
            ms(self.resolve),
            ms(self.compile),
            ms(self.write),
            ms(self.cargo),
            ms(self.restart),
            total.as_secs_f64() * 1000.0,
            residual.as_secs_f64() * 1000.0,
        );
        emit_watch_screen(
            crate::screen::Screen::new(crate::screen::Stream::Stderr)
                .line(crate::screen::Tone::Aux, &body),
        );
    }
}

/// One resolved project snapshot — the ingredients [`compile_modules`]
/// (the one-shot driver) would consume, but returned to the CALLER instead
/// of immediately compiled, so `ipe dev watch` can re-resolve on every settled
/// batch and feed the result through a WARM, reused database via
/// `ipe_db::LongLivedDb` rather than constructing a fresh one per
/// build. Only the RESOLUTION step runs here (no compiler stage), over the
/// one project root a build of the same directory resolves.
pub(crate) struct ResolvedProject {
    /// The held project root every path below derives from.
    pub(crate) root: ProjectRoot,
    /// Every module the build sees, read once through `root`'s held handles:
    /// the `src/` modules, the stdlib closure and the FFI interfaces, each
    /// tagged with its origin, over the catalog read through `root.cache_dir()`.
    pub(crate) snapshot: SourceSnapshot,
    pub(crate) entry_path: Vec<String>,
    /// What the confined watcher observes for this snapshot.
    pub(crate) scope: ScopeSpec,
}

impl ResolvedProject {
    /// The file a cross-module diagnostic with no single owner is charged to: the manifest.
    fn blame_path(&self) -> PathBuf {
        self.root.path().join(PACKAGE_IPE)
    }
}

/// The inputs a [`ipe_watch::WatchScope`] is built from: the project directory, watched recursively, and each dependency library it compiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScopeSpec {
    /// The project directory.
    pub(crate) root: PathBuf,
    /// Every `src/` module file of the snapshot and every library module file.
    pub(crate) source_files: Vec<PathBuf>,
    /// The directory of each `depPath` library the snapshot read.
    pub(crate) libraries: Vec<PathBuf>,
}

impl ScopeSpec {
    /// Build the confined scope this spec describes.
    ///
    /// # Errors
    /// [`ipe_watch::ScopeError`] when the root or a library is missing or
    /// refused, or the scope is too large.
    fn build(&self) -> Result<ipe_watch::WatchScope, ipe_watch::ScopeError> {
        ipe_watch::WatchScope::package(&self.root, &self.root, &self.source_files, &self.libraries)
    }
}

/// The watch's fetch step: `ipe dev build`'s, run as `ipe dev watch`.
fn watch_fetch(root: &ProjectRoot) -> Result<(), CliError> {
    crate::driver::fetch_locked(root, crate::driver::FetchingCommand::DevWatch)
}

/// The step that fills the package cache of a held project root.
type FetchStep<'a> = &'a dyn Fn(&ProjectRoot) -> Result<(), CliError>;

/// Why a cycle has no [`ResolvedProject`].
#[derive(Debug)]
enum CycleRefusal {
    /// `fetch` refused: the next filesystem event tries again. A timed retry
    /// would repeat the network requests with nothing changed.
    Fetch(CliError),
    /// The project could not be read: a half-written save may read on a retry.
    Resolve(CliError),
}

impl CycleRefusal {
    /// The error the refusing step raised.
    fn into_error(self) -> CliError {
        match self {
            Self::Fetch(error) | Self::Resolve(error) => error,
        }
    }
}

/// Resolve the project at `entry` as one cycle compiles it: the locked trees
/// the cache lacks are filled through `fetch` first.
fn fetch_and_resolve(entry: &Path, fetch: FetchStep<'_>) -> Result<ResolvedProject, CycleRefusal> {
    let root = ProjectRoot::resolve(RootArg::at(entry)).map_err(CycleRefusal::Resolve)?;
    fetch(&root).map_err(CycleRefusal::Fetch)?;
    resolve_project_sources(root).map_err(CycleRefusal::Resolve)
}

/// Resolve the modules of the held project `root` into a fresh [`ResolvedProject`].
///
/// The modules are the [`SourceSnapshot`] `ipe dev build` reads for the same
/// root: every component is opened beneath the root's held handles, a link
/// anywhere in the tree is refused, and the FFI catalog is read through the
/// root's held cache directory. No directory above or below the root is
/// searched for a manifest, and no module is read again by path.
///
/// # Errors
/// Every refusal of [`SourceSnapshot::read`]; [`CliError::EntryMissing`] when
/// the manifest's program entry is not spelled relative to `src/`.
pub(crate) fn resolve_project_sources(root: ProjectRoot) -> Result<ResolvedProject, CliError> {
    let snapshot = SourceSnapshot::read(&root, Limits::DEFAULT)?;
    // The entry defaults to `["Main"]`; a `programs` manifest routes its
    // (default) program's declared entry file through instead. Named
    // multi-program selection is a reported residual — see
    // `misc/docs/package-programs-design.md`.
    let entry_path = root.manifest().resolved_entry()?;
    let source_files = snapshot
        .modules()
        .values()
        .filter(|held| {
            matches!(
                held.origin(),
                SourceOrigin::Own(SourceDir::Src) | SourceOrigin::Dependency
            )
        })
        .map(|held| held.path().to_path_buf())
        .collect();
    let scope = ScopeSpec {
        root: root.path().to_path_buf(),
        source_files,
        libraries: snapshot.library_dirs().to_vec(),
    };
    Ok(ResolvedProject {
        root,
        snapshot,
        entry_path,
        scope,
    })
}

/// The database origin of a snapshot module.
const fn db_origin(origin: SourceOrigin) -> ipe_db::ModuleOrigin {
    match origin {
        SourceOrigin::Own(SourceDir::Src | SourceDir::Tests) | SourceOrigin::Dependency => {
            ipe_db::ModuleOrigin::User
        }
        SourceOrigin::Stdlib => ipe_db::ModuleOrigin::EmbeddedStdlib,
        SourceOrigin::FfiInterface => ipe_db::ModuleOrigin::FfiInterface,
    }
}

/// The directories a scope hands the OS-level watcher.
fn watched_roots(scope: &ipe_watch::WatchScope) -> BTreeSet<PathBuf> {
    scope
        .roots_to_watch()
        .iter()
        .map(|watched| watched.as_path().to_path_buf())
        .collect()
}

/// Move the live watch onto the scope `next` describes, when it differs from `current`.
///
/// A cycle re-resolves the project, so a `depPath` added, removed or
/// repointed mid-session changes the libraries the watch must follow. The
/// new scope is built and every new root watched before it replaces the old
/// one; on any refusal the roots just added are dropped again and the old
/// scope and `current` stay, so the next cycle retries. Roots the new scope
/// no longer holds are unwatched once it is live.
///
/// # Errors
/// [`CliError::ProjectRefused`] when the new scope is refused or a new root
/// cannot be watched.
fn rescope<W: notify::Watcher>(
    watcher: &mut W,
    shared: &RwLock<ipe_watch::WatchScope>,
    current: &mut ScopeSpec,
    next: &ScopeSpec,
) -> Result<(), CliError> {
    if current == next {
        return Ok(());
    }
    let scope = next
        .build()
        .map_err(|e| CliError::ProjectRefused(crate::text::Message::relay(&e)))?;
    let recursive_mode = scope.recursive_mode();
    let old_roots = watched_roots(&shared.read().unwrap_or_else(PoisonError::into_inner));
    let new_roots = watched_roots(&scope);
    let mut added: Vec<PathBuf> = Vec::new();
    for dir in new_roots.difference(&old_roots) {
        if let Err(e) = watcher.watch(dir, recursive_mode) {
            for undo in &added {
                let _ = watcher.unwatch(undo);
            }
            return Err(CliError::ProjectRefused(text::msg::watch_path_failed(
                &dir.display(),
                &e,
            )));
        }
        added.push(dir.clone());
    }
    *shared.write().unwrap_or_else(PoisonError::into_inner) = scope;
    for dir in old_roots.difference(&new_roots) {
        // A root gone from disk has already left the OS watch.
        let _ = watcher.unwatch(dir);
    }
    current.clone_from(next);
    Ok(())
}

/// One event on the orchestrator's unified channel. Carries a `generation`
/// on every variant whose completion could race a superseding cycle, so a
/// STALE completion (from a cycle the orchestrator has already moved past)
/// is recognisable and silently dropped rather than raced against the
/// current one.
enum OrchestratorEvent {
    /// A settled batch of filesystem changes — the coalescer's output.
    /// Carries no paths: `ipe dev watch` re-resolves the WHOLE project on every
    /// cycle (cheap — a directory walk over a bounded file set) and lets
    /// `LongLivedDb::sync`'s own byte-equal no-op boundary do the real
    /// dirty-vs-clean filtering, so there is no need to thread individual
    /// changed paths through the recompute step. `settle` carries the
    /// coalescer's edit→settled latency for `IPE_WATCH_TIMING` (`None` for the
    /// initial kickoff and resolve-retry cycles, which have no batch).
    FsBatch { settle: Option<Duration> },
    /// The compile worker for `generation` finished (successfully, with a
    /// compiler diagnostic, or cancelled). `compile` is the worker-measured
    /// wall-clock of `compile_prepared` (only meaningful for a Green/Red
    /// outcome; a cancelled cycle's time is not reported).
    CompileDone {
        generation: u64,
        outcome: CompileOutcome,
        compile: Duration,
    },
    /// The `cargo build` for `generation` finished (successfully, with a
    /// build failure, or was killed because it was superseded). `cargo` is the
    /// waiter-measured wall-clock from spawn to exit.
    CargoDone {
        generation: u64,
        outcome: CargoOutcome,
        cargo: Duration,
    },
    /// An external caller requested a clean shutdown (see [`WatchHandle`]).
    /// Used by tests and any future embedder that needs to stop a watch
    /// session programmatically rather than only on Ctrl-C.
    Shutdown,
}

/// Upper bound on how long [`WatchHandle::stop`] (and, transitively,
/// [`WatchHandle`]'s `Drop` safety net) will block waiting for the
/// orchestrator thread to confirm it has actually finished tearing down
/// (child process killed/reaped, watcher + coalesce threads joined) —
/// never an unbounded wait (the "every long-running command is timeout-bounded"
/// rule: every long-running command is timeout-bounded). Generously above the realistic worst case: a
/// `graceful_stop` of [`ipe_watch::RestartTimeouts::default`]'s 3 s, plus
/// slack for the cargo-kill waiter's poll loop, the compile worker's salsa
/// unwind, and the coalesce thread's join — all of which are themselves
/// individually bounded and normally complete in well under a second once
/// shutdown starts (the dev-watch `graceful_stop`,
/// [`ipe_watch::RestartTimeouts::for_dev_watch`], is a fraction of a second).
const SHUTDOWN_WAIT_BUDGET: Duration = Duration::from_secs(20);

/// Delay before retrying a cycle whose `resolve_project_sources` call
/// failed. A transient resolve failure (mid-save partial write, a file
/// momentarily unreadable during an editor's atomic rename) has no
/// guarantee of a follow-up filesystem event to retry it, so the cycle
/// schedules its own retry rather than losing the save until the next
/// unrelated edit.
const RESOLVE_RETRY_DELAY: Duration = Duration::from_millis(250);

/// The target every watch rebuild emits for.
const REBUILD_TARGET: ipe_ir::Target = ipe_ir::Target::Native;

/// The intent every watch rebuild emits with: a development loop, so `Debug.*`
/// is allowed.
const REBUILD_INTENT: ipe_backend_rust::BuildIntent = crate::verb::Verb::DEV_WATCH.intent();

/// The build options every rebuild of a watch session emits under.
fn watch_build_options(
    debugger: bool,
    hot_appearance: bool,
    runtime_emit: crate::RuntimeEmit,
) -> crate::BuildOptions {
    crate::BuildOptions {
        target: REBUILD_TARGET,
        intent: REBUILD_INTENT,
        debugger,
        hot_appearance,
        runtime_emit,
        ..crate::BuildOptions::default()
    }
}

/// The emit settings a watch rebuild of `resolved` folds, before the FFI
/// bindings and the runtime dependency are filled in.
///
/// The settings come from the build shape a cold build of the same project
/// uses, so a manifest project's rebuilt crate carries the same identity name
/// and links the same database driver. `ipe dev watch` reloads the
/// served-live web app, so the host is always served: the webview-native
/// desktop delivery is not a watch target. `debugger` compiles the in-app
/// debugger overlay into the rebuilt runtime loop.
fn watch_emit_settings(
    resolved: &ResolvedProject,
    debugger: bool,
    hot_appearance: bool,
    runtime_emit: crate::RuntimeEmit,
) -> ipe_backend_rust::EmitSettings {
    let options = watch_build_options(debugger, hot_appearance, runtime_emit);
    let manifest_path = resolved.blame_path();
    crate::driver::emit_settings(
        &crate::driver::SettingsSource::Manifest {
            manifest: resolved.root.manifest(),
            manifest_path: &manifest_path,
            host: crate::delivery::HostIntent::Served,
        },
        &options,
        crate::runtime_embed::BundleRole::Out,
    )
}

/// The runtime dependency one rebuild of `opts` into a `role` target names,
/// derived as every other build derives it.
///
/// Called once per generation, so a shared runtime directory is proven again
/// before each rebuild links it, and alternating `ipe dev build` and
/// `ipe dev watch` names one runtime at one path.
///
/// # Errors
/// The debugger refusal every dev build shares, for the debugger on a vendored
/// emit; those of [`crate::driver::linked_runtime_dep`].
fn watch_runtime_dep(
    opts: &WatchOptions,
    role: crate::runtime_embed::BundleRole,
) -> Result<Option<ipe_backend_rust::RuntimeDep>, CliError> {
    watch_runtime_dep_under(opts, role, || crate::runtime_embed::ipe_home().ok())
}

/// [`watch_runtime_dep`] with the user's `IPE_HOME` read by `home`.
///
/// # Errors
/// As [`watch_runtime_dep`].
fn watch_runtime_dep_under(
    opts: &WatchOptions,
    role: crate::runtime_embed::BundleRole,
    home: impl FnOnce() -> Option<PathBuf>,
) -> Result<Option<ipe_backend_rust::RuntimeDep>, CliError> {
    crate::driver::refuse_debugger_without_runtime_dep(opts.debugger, opts.runtime_emit)?;
    crate::driver::linked_runtime_dep_under(
        &opts.runtime,
        role,
        REBUILD_INTENT,
        &watch_build_options(opts.debugger, opts.hot_appearance, opts.runtime_emit),
        home,
    )
}

/// The floor every watch rebuild's crate carries: the development marker.
const REBUILD_FLOOR: crate::run_sandbox::EmitFloor =
    crate::run_sandbox::EmitFloor::of(REBUILD_INTENT, REBUILD_TARGET);

/// Schedule one follow-up [`OrchestratorEvent::FsBatch`] after
/// [`RESOLVE_RETRY_DELAY`] — the recovery path for a `resolve_project_sources`
/// failure. Without this, a transient failure has no other route back into
/// the orchestrator's event loop: the triggering save is lost until an
/// unrelated future filesystem event happens to arrive.
///
/// When the OS refuses the retry's thread the session keeps running and says
/// the retry is skipped; the next filesystem event rebuilds as usual.
fn schedule_resolve_retry(evt_tx: &mpsc::Sender<OrchestratorEvent>) {
    let retry_tx = evt_tx.clone();
    let scheduled = threads::spawn_named(ThreadRole::WatchResolveRetry, move || {
        thread::sleep(RESOLVE_RETRY_DELAY);
        let _ = retry_tx.send(OrchestratorEvent::FsBatch { settle: None });
    });
    if let Err(refused) = scheduled {
        emit_watch_line(
            &crate::style::TerminalSafe::sanitize(&text::watch_thread_refused(&refused)),
            WatchRole::Info,
        );
    }
}

/// A handle to a running [`spawn`]ed watch session.
///
/// Lets the caller request a clean shutdown from another thread — the seam
/// integration tests use to stop `ipe dev watch` deterministically instead of
/// relying on a process signal.
///
/// `Drop` is a genuine safety net, not merely `stop()` called for you: an
/// embedder that lets a `WatchHandle` fall out of scope WITHOUT calling
/// `stop()` first — a bug in the embedder's own code, a panic unwinding
/// through a scope that holds one, an early `return`/`?` — must never leak
/// the supervised child process (a whole spawned `ipe-app` server binding a
/// real port) as an orphan. `stop()` and `Drop::drop` therefore share one
/// synchronous, bounded implementation: signal the orchestrator, then block
/// (up to [`SHUTDOWN_WAIT_BUDGET`]) until it confirms teardown is done —
/// not merely requested.
pub struct WatchHandle {
    stop_tx: mpsc::Sender<()>,
    /// Signalled by the orchestrator thread's own wrapper (see [`spawn`])
    /// once `run_inner` has returned — i.e. AFTER `SupervisorState::shutdown`
    /// has killed/reaped the supervised child and every helper thread has
    /// been joined. `Mutex<Option<..>>` rather than a bare `Receiver` so
    /// `stop()` can take `&self` (matching its pre-existing public
    /// signature) while still being able to drain the receiver exactly
    /// once; a second `stop()`/`Drop` call after the first successful wait
    /// finds `None` and is a harmless no-op, matching `stop()`'s existing
    /// idempotency contract.
    done_rx: Mutex<Option<mpsc::Receiver<()>>>,
}

impl WatchHandle {
    /// Request a clean shutdown and BLOCK (bounded by
    /// [`SHUTDOWN_WAIT_BUDGET`]) until the orchestrator thread confirms it
    /// has actually finished — not merely until the request was sent.
    /// Idempotent: a second call, or a call after `Drop` already waited
    /// (impossible through the public API, since `Drop` consumes `self`,
    /// but relevant to `Drop`'s own internal reuse of this method) is a
    /// harmless no-op.
    pub fn stop(&self) {
        let _ = self.stop_tx.send(());
        self.wait_for_shutdown();
    }

    /// Block until the orchestrator's done-signal arrives, or
    /// [`SHUTDOWN_WAIT_BUDGET`] elapses — whichever comes first. Draining
    /// (`Option::take`) the receiver makes this safe to call more than
    /// once: every call after the first successful wait (or a prior
    /// `Drop`) is a no-op.
    fn wait_for_shutdown(&self) {
        let mut guard = self
            .done_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rx) = guard.take() {
            let _ = rx.recv_timeout(SHUTDOWN_WAIT_BUDGET);
        }
    }
}

impl Drop for WatchHandle {
    /// The safety net described on the type itself: guarantees the
    /// supervised child process is torn down even when the embedder never
    /// called `stop()` — including when a panic unwinds through a scope
    /// holding a `WatchHandle`. Rust always runs `Drop` during ordinary
    /// unwinding (this is not the `abort` panic strategy), so this fires on
    /// both the "forgot to call `stop()`" and the "panicked while holding
    /// one" cases the review flagged. `stop_tx.send` and
    /// `recv_timeout` are both plain, synchronous, non-blocking-by-default
    /// calls (no `.await`, nothing that needs an async runtime), so this is
    /// sound to run directly from `drop`.
    fn drop(&mut self) {
        let _ = self.stop_tx.send(());
        self.wait_for_shutdown();
    }
}

/// Spawn `ipe dev watch` on its own thread, returning a join handle plus a
/// [`WatchHandle`] the caller can use to stop it.
///
/// Identical behaviour to [`run`], with one addition: an external `stop()`
/// call is delivered
/// through the SAME unified event channel `run`'s own loop already drains
/// (as an [`OrchestratorEvent::Shutdown`]), so shutdown ordering is
/// serialised with every other event exactly like a real Ctrl-C would be —
/// no separate code path to keep in sync.
///
/// # Errors
///
/// [`CliError::ThreadRefused`] when the OS refuses the session's thread.
pub fn spawn(
    opts: WatchOptions,
) -> Result<(thread::JoinHandle<Result<(), CliError>>, WatchHandle), CliError> {
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    // `done_tx` is moved into the spawned thread's own closure (never handed
    // to `run_inner` itself) and is unconditionally dropped the instant that
    // closure returns — on EVERY exit path (the clean `Ok(())` after full
    // shutdown, or an early setup-failure `Err`), not just the happy path.
    // `WatchHandle::wait_for_shutdown` therefore unblocks promptly even if
    // `run_inner` fails before ever reaching its main loop.
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let handle = threads::spawn_named(ThreadRole::WatchSession, move || {
        let result = run_inner(&opts, Some(stop_rx));
        let _ = done_tx.send(());
        result
    })?;
    Ok((
        handle,
        WatchHandle {
            stop_tx,
            done_rx: Mutex::new(Some(done_rx)),
        },
    ))
}

enum CompileOutcome {
    /// The emitted project, and the shape its entry's `main` pins.
    Green {
        emitted: Arc<ipe_backend::EmittedProject>,
        shape: crate::delivery::Shape,
    },
    Red(String),
    /// Cancelled via salsa (a newer generation superseded it) — never
    /// reported to the user; the newer cycle already took over.
    Cancelled,
}

/// The trusted-frames `reach` a compile `outcome` shows: a red or cancelled
/// compile built nothing that trusts a frame, so only a green one shows it.
fn reach_after(
    outcome: &CompileOutcome,
    reach: Option<crate::frame_reach::FrameReach>,
) -> Option<crate::frame_reach::FrameReach> {
    match outcome {
        CompileOutcome::Green { .. } => reach,
        CompileOutcome::Red(_) | CompileOutcome::Cancelled => None,
    }
}

enum CargoOutcome {
    Green(PathBuf),
    Red(CargoRed),
    Killed,
}

/// Why a watch rebuild is red.
enum CargoRed {
    /// `cargo` was stopped at its wall, its artifact stream was refused, or it
    /// exited non-zero: the same typed error a one-shot build reports.
    Refused(CliError),
    /// The child's exit could not be observed.
    ExitUnobserved,
    /// `cargo` succeeded but named no executable artifact.
    NoExecutable,
}

impl std::fmt::Display for CargoRed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(e) => write!(f, "{e}"),
            Self::ExitUnobserved => f.write_str("cargo build: could not observe exit status"),
            Self::NoExecutable => {
                f.write_str("cargo build succeeded but produced no executable artifact")
            }
        }
    }
}

/// An in-flight `cargo build` child plus whether the orchestrator killed it.
///
/// "Killed by us" is recorded at the kill site rather than inferred from the
/// exit status: an exit status cannot tell our kill apart from a crash, an
/// out-of-memory kill, or (off unix) an ordinary compile error, and treating
/// any of those as superseded would silently drop a real failure.
struct CargoChild {
    /// The cargo build, absent while the rebuild's lock is still being proven.
    child: Option<crate::remote_ingest::GroupedChild>,
    superseded: bool,
}

impl CargoChild {
    /// Record that the orchestrator is ending this build, then kill its whole
    /// group; a build not spawned yet never starts.
    fn supersede(&mut self) {
        self.superseded = true;
        if let Some(child) = self.child.as_mut() {
            child.kill();
        }
    }
}

/// Run `ipe dev watch` until the process receives a shutdown signal (Ctrl-C) or
/// every event source disconnects.
///
/// Never returns an `Err` for a build failure — INV-3 means a red build is
/// a LOGGED event, not a fatal one; this only returns `Err` for a genuine
/// setup failure (scope refused, watcher couldn't start).
///
/// # Errors
/// [`CliError`] if the confined scope cannot be built, or the filesystem
/// watcher cannot be started.
pub fn run(opts: &WatchOptions) -> Result<(), CliError> {
    run_inner(opts, None)
}

/// The full implementation behind both [`run`] (CLI-facing, no external stop
/// channel) and [`spawn`] (embedder/test-facing, stoppable via
/// [`WatchHandle`]).
///
/// # Errors
/// [`CliError`] if the confined scope cannot be built, or the filesystem
/// watcher cannot be started.
#[allow(clippy::too_many_lines)]
fn run_inner(
    opts: &WatchOptions,
    external_stop: Option<mpsc::Receiver<()>>,
) -> Result<(), CliError> {
    let initial = fetch_and_resolve(&opts.entry, &watch_fetch).map_err(CycleRefusal::into_error)?;
    let out_target = EmitTarget::for_path(
        &opts.out_dir,
        opts.out_target.clone(),
        &ProjectPaths::from_manifest(initial.root.manifest()),
    )?;

    let scope = initial
        .scope
        .build()
        .map_err(|e| CliError::Usage(crate::text::Message::relay(&e)))?;
    if !opts.quiet {
        emit_watch_line(
            &crate::style::TerminalSafe::sanitize(&format!(
                "[ipe dev watch] watching {} ({} source files)",
                scope.root().display(),
                scope.file_count()
            )),
            WatchRole::Info,
        );
    }

    let mut scope_spec = initial.scope.clone();
    let (raw_tx, raw_rx) = mpsc::channel::<PathBuf>();
    let recursive_mode = scope.recursive_mode();
    let initial_roots = watched_roots(&scope);
    let shared_scope = Arc::new(RwLock::new(scope));
    let mut watcher = {
        let scope = Arc::clone(&shared_scope);
        notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            let Ok(event) = res else { return };
            // Reject non-mutating ACCESS events (open/read/execute) and the
            // watch-internal `Other` kind — EXCEPT `Access(Close(Write))`,
            // which is deliberately let through (see below). This is
            // load-bearing, not an optimisation: the orchestrator's own
            // `resolve_project_sources` OPENS every in-scope `.ipe` file
            // (and reads the watched directory) on EVERY rebuild cycle.
            // Some backends (Linux inotify, by default) report that
            // open/read as an `Access(Open)`/`Access(Close(Read))` event —
            // without this filter, the watcher would observe its own read,
            // queue another rebuild, read again to service it, and so on
            // forever (a self-triggering rebuild storm this was caught by,
            // not merely guarded against speculatively). `resolve_project_
            // sources` only ever opens `.ipe` files for READING, so it can
            // never itself produce the one Access variant this filter
            // exempts (`Close(Write)` — see below); the exemption cannot
            // reopen the self-trigger hole.
            //
            // `Close(Write)` exemption (coalescing race):
            // `std::fs::write` — and most editors' "atomic-ish"
            // save path — is `open(O_TRUNC) → write() → close()`, which is
            // NOT one atomic filesystem operation. `open(O_TRUNC)` alone
            // can fire `Modify(Data)` (truncating IS a data change) the
            // instant the file is EMPTIED, strictly BEFORE the writer's own
            // `write()` call actually lands the new bytes. Under enough
            // scheduling pressure on the WRITING process/thread (verified:
            // 8-way CPU saturation + a concurrent real `cargo build`
            // reproduces this reliably; a quiet system does not), the gap
            // between that `open(O_TRUNC)` and the following `write()` can
            // exceed the debounce quiescence window — the coalescer, having
            // received only the truncate's `Modify(Data)` and nothing more
            // within its window, correctly (by ITS OWN local contract)
            // considers the batch settled and fires a rebuild that reads a
            // GENUINELY EMPTY file on disk (`IPE-P0020` "malformed module
            // header"), followed shortly by a second, correct rebuild once
            // the writer finally catches up and closes the file.
            // `Close(Write)` is the one signal that is only ever
            // emitted once a write-mode file handle is actually `close()`d
            // — which, by the writing process's own fd lifecycle, can only
            // happen AFTER its `write()` call returns. Letting that specific
            // event back through means the coalescer's quiescence timer
            // resets on it exactly like any other mutating event, so a
            // truncate-then-write sequence that spans MORE than the nominal
            // debounce window still gets folded into the SAME batch — closed
            // by construction (keyed off the syscall that is a
            // write-completion PROOF), not by widening a timing margin and
            // hoping it's wide enough. `Create`/`Modify`/`Remove`/`Any` (the
            // "imprecise backend" catch-all) all pass through
            // unconditionally, unaffected by this exemption.
            let is_write_close = matches!(
                event.kind,
                notify::EventKind::Access(notify::event::AccessKind::Close(
                    notify::event::AccessMode::Write
                ))
            );
            if !is_write_close
                && (event.kind.is_access() || matches!(event.kind, notify::EventKind::Other))
            {
                return;
            }
            let scope = scope.read().unwrap_or_else(PoisonError::into_inner);
            for path in event.paths {
                if scope.is_relevant(&path) {
                    let _ = raw_tx.send(path);
                }
            }
        })
        .map_err(|e| CliError::Usage(text::msg::watch_start_failed(&e)))?
    };
    for dir in &initial_roots {
        notify::Watcher::watch(&mut watcher, dir, recursive_mode)
            .map_err(|e| CliError::Usage(text::msg::watch_path_failed(&dir.display(), &e)))?;
    }

    warn_if_memory_store();

    let (batch_tx, batch_rx) = mpsc::channel::<ipe_watch::Batch>();
    let debounce_cfg = opts.debounce;
    let coalesce_handle = threads::spawn_named(ThreadRole::WatchCoalesce, move || {
        ipe_watch::coalesce_loop(&raw_rx, &batch_tx, debounce_cfg);
    })?;

    let (evt_tx, evt_rx) = mpsc::channel::<OrchestratorEvent>();
    {
        let evt_tx = evt_tx.clone();
        threads::spawn_named(ThreadRole::WatchFsRelay, move || {
            for batch in batch_rx {
                // The settle window is the batch's arrival now minus when its
                // first raw event opened the window — the true edit→settled
                // latency, measured only when timing is on (the field is unused
                // otherwise).
                let settle = batch.first_event_at.map(|t| t.elapsed());
                if evt_tx.send(OrchestratorEvent::FsBatch { settle }).is_err() {
                    return;
                }
            }
        })?;
    }
    // SIGTERM → orderly shutdown, for the CLI `run()` path ONLY (`external_stop`
    // is `None` exactly there). A supervisor's `kill -TERM <ipe-pid>` (systemd's
    // default, PID-only — not the foreground process group Ctrl-C signals) would
    // otherwise end this process before ANY teardown code runs, orphaning the
    // supervised child on its port. The subscriber is a third instance of the
    // existing "send into the unified event channel" pattern; the
    // `Shutdown => break` arm below then runs the full teardown. The process's
    // one SIGTERM owner (`crate::terminate`) ends every remote transfer on each
    // request, runs this subscriber on the first, and ends the process by the
    // signal on any later one, so a teardown that hangs is ended by a second
    // SIGTERM.
    //
    // NEVER subscribed for `spawn()` (`external_stop` is `Some`): `spawn()` runs
    // on a same-process background thread inside an EMBEDDING HOST, whose own
    // shutdown is the host's to decide. `spawn()` keeps relying exclusively on
    // `WatchHandle`'s stop channel + `Drop` safety net.
    if external_stop.is_none() {
        #[cfg(unix)]
        {
            let evt_tx = evt_tx.clone();
            // Errors are logged, never fatal — a platform where signal
            // registration fails degrades to no PID-only-SIGTERM handling,
            // never a hard failure of `ipe dev watch`.
            if let Err(e) = crate::terminate::on_shutdown(move || {
                // Announce, on the owner's thread, that the FIRST SIGTERM has
                // arrived and the orderly teardown is starting. This notice is
                // emitted BEFORE the `Shutdown` event is sent, so its
                // appearance is a happens-before proof that the first request
                // was answered: a supervisor (or the double-SIGTERM proof test)
                // can wait for this line as an explicit ack rather than
                // guessing a delay. Not `--quiet`-gated: a shutdown-on-signal
                // notice is a load-bearing operational fact, not chatter.
                // Written now even while a dev child holds the terminal: the
                // ack is load-bearing, and the teardown it announces is
                // about to restore the terminal anyway.
                write_watch_line(
                    &crate::style::TerminalSafe::sanitize(SIGTERM_TEARDOWN_MARKER),
                    WatchRole::Info,
                );
                let _ = evt_tx.send(OrchestratorEvent::Shutdown);
            }) {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize(&format!(
                        "[ipe dev watch] warning: could not install SIGTERM handler: {e}"
                    )),
                    WatchRole::Info,
                );
            }
        }
    }
    if let Some(stop_rx) = external_stop {
        let evt_tx = evt_tx.clone();
        threads::spawn_named(ThreadRole::WatchStopRelay, move || {
            if stop_rx.recv().is_ok() {
                let _ = evt_tx.send(OrchestratorEvent::Shutdown);
            }
        })?;
    }

    // Refused once, before the loop, rather than on every rebuild.
    crate::driver::refuse_debugger_without_runtime_dep(opts.debugger, opts.runtime_emit)?;

    // The DEV-ONLY blue-green front proxy. When engaged it binds the user's port
    // up front and holds it for the whole session; the app binaries run behind it
    // on internal loopback ports and are cut over on readiness so a rebuild never
    // drops the browser's connection.
    //
    // Engagement is DEFERRED past the first build: the proxy is an HTTP L7 proxy
    // and can only front a crate that binds a first-party HTTP listener
    // (`web_app` / `server_listen`, detected on the emitted `main.rs`). Whether a
    // crate binds one is not knowable before the first emit, so the proxy is
    // bound lazily at the first green build only when the surface overlaps
    // (`StartOrder::Overlap`) and `opts.bluegreen`. A CLI/TUI/worker or a
    // third-party/non-HTTP server never engages it — watch rebuilds and restarts
    // such a crate directly, binding no proxy on the user's port.
    let mut proxy: Option<ipe_watch::DevProxy> = None;

    // The one owner of the watch session's database, root and config: past
    // its growth ceiling it drops the generation and rebuilds cold.
    let mut db_main = ipe_db::LongLivedDb::new();
    let mut supervisor = ipe_watch::SupervisorState::fresh();
    let mut generation: u64 = 0;
    let mut compile_worker: Option<thread::JoinHandle<()>> = None;
    let mut cargo_child: Option<Arc<std::sync::Mutex<CargoChild>>> = None;
    // The crate the in-flight cargo build compiles, proven again once it exits.
    let mut building: Option<OwnedDir> = None;
    // The session's build directory, parsed for the host linker before the
    // first rebuild and handed unchanged to every later one.
    let mut session_target: Option<LinkableTargetDir> = None;
    // Set at `CompileDone` (Green), consumed at `CargoDone` (Green): what the
    // generation's child is — its stdin, readiness, start order, terminal
    // hand-over and appearance route — decided once per generation from the
    // shape its entry's `main` pins and whether it binds a first-party HTTP
    // listener. `None` until the first emit.
    let mut pending_surface: Option<ChildSurface> = None;
    // The surface of the child that runs now, which an appearance hot-swap
    // reaches: it follows the apply, never an emit whose cargo build has not
    // succeeded. `None` while no child the watch knows runs.
    let mut running_surface: Option<ChildSurface> = None;
    // The terminal as one owning child at a time holds it: restored after every
    // stop of an owner, never over a live one.
    let lease = TerminalLease::new(TtyRestore::default());
    // The prominent "open this URL" line is printed once, after the first web
    // app settles into a running state — so the address the user must open is
    // the last thing on screen, not a line that scrolled away above the cargo
    // build. A non-web app (CLI/TUI) has no URL and never sets this.
    let mut url_announced = false;
    // The emit of the currently-RUNNING binary, kept only under the appearance
    // hot-swap flag. The classifier diffs each new emit against this to decide
    // AppearanceOnly (push a table patch, skip cargo) vs Logic (recompile). It is
    // updated ONLY when a recompile is actually launched (Logic path / first
    // build) — never on an appearance push, because the running binary still
    // bakes THESE defaults (they key the runtime overlay), so chained style edits
    // each diff against the same running baseline. `None` until the first emit,
    // or whenever the flag is off.
    let mut running_emitted: Option<Arc<ipe_backend::EmittedProject>> = None;
    // Whether a failure is outstanding, so the next good build says so.
    let mut health = BuildHealth::default();
    // The per-session control token that authenticates a `/_ipe/hot-appearance`
    // POST and a `/_ipe/watch/status` build-status POST. Minted once here and
    // injected into every spawned child via `child_env` as `IPE_WATCH_HOT_TOKEN`,
    // so only this watch process can drive either dev endpoint of the app it
    // launched. Minted when EITHER the appearance hot-swap flag OR the browser
    // build-status banner is on — the failure banner must reach the child even
    // with appearance hot-swap off (the two endpoints gate independently on the
    // server; the shared token arms only whichever route is actually mounted).
    let hot_token: Option<String> = if opts.hot_appearance || crate::watch_banner_enabled() {
        // `None` here (OS CSPRNG unavailable) leaves the control endpoint
        // unarmed rather than falling back to a guessable token.
        mint_hot_token()
    } else {
        None
    };
    // The loopback control-socket port for the tui/cli/worker control channel,
    // allocated once per session like the token above and injected into every
    // spawned child via `child_env` as `IPE_CONTROL_PORT`. Allocated only when a
    // token was minted (the two arm the child's control surface together); if the
    // OS cannot lease an ephemeral loopback port, leave it unset — the child then
    // opens no control socket (fail-closed), never a degraded path.
    let control_port: Option<u16> = if hot_token.is_some() {
        free_loopback_port().ok()
    } else {
        None
    };
    // The appearance hot-swap classifier and its running-emit baseline are armed
    // ONLY by the appearance flag — never merely by the banner. The child's emit
    // carries a `LiteralTable` overlay only under `opts.hot_appearance`
    // (see the emit config), so a patch push against a banner-only build would
    // target a binary with no overlay to patch.
    let appearance_active = opts.hot_appearance;
    // The current live cycle's per-phase timing (`IPE_WATCH_TIMING`). Reset at
    // each `FsBatch`; the resolve/compile/write/cargo phases fill it as their
    // events land, and it is reported at the terminal event (restart done, or
    // a red build). A superseding batch simply overwrites it — the stale
    // cycle's partial timing is discarded exactly like its stale events.
    let mut timings = RebuildTimings::default();
    // The trusted-frames reach of the current cycle's settings, shown once
    // that cycle compiles green.
    let mut cycle_reach: Option<crate::frame_reach::FrameReach> = None;
    // The runtime dependency of the current cycle's settings; its writer
    // places the runtime exactly where that cycle's manifest names it.
    let mut cycle_dep: Option<ipe_backend_rust::RuntimeDep> = None;

    // Kick off the first build immediately — don't wait for a file event.
    if evt_tx
        .send(OrchestratorEvent::FsBatch { settle: None })
        .is_err()
    {
        return Ok(());
    }

    // How the watch loop ended. Every exit leaves through `break` so the
    // teardown below runs: the supervised child stops, the terminal it may
    // own is restored, and the proxy releases the user's port before the
    // outcome is returned.
    let mut ended: Result<(), CliError> = Ok(());
    loop {
        // While a dev child runs, whatever its surface, the loop wakes on a
        // bounded poll, and every wake first reaps a child that exited on its
        // own: an interrupted terminal owner ends the watch, any other exit
        // leaves nothing running and waits for the next save.
        let received = match next_event(&evt_rx, event_wait(&supervisor)) {
            Received::Event(event) => Some(event),
            Received::Wake => None,
            Received::Closed => break,
        };
        if let Some(exit) = after_child_exit(
            &lease,
            &mut supervisor,
            &mut running_surface,
            proxy.as_ref(),
        ) {
            if exit.hand_over == TerminalHandOver::Owns && exited_interrupted(exit.status) {
                break;
            }
            emit_watch_line(
                &crate::style::TerminalSafe::sanitize(&app_exited_line(exit.status)),
                WatchRole::Info,
            );
        }
        let Some(event) = received else {
            continue;
        };
        match event {
            OrchestratorEvent::FsBatch { settle } => {
                generation += 1;
                let this_gen = generation;
                timings = RebuildTimings::start(settle);
                // The orchestrator-thread phase (resolve + ffi + salsa sync)
                // starts here; its span closes just before the compile worker
                // is spawned below.
                let resolve_started = Instant::now();
                emit(
                    opts,
                    &mut health,
                    WatchEvent::RebuildStarted {
                        generation: this_gen,
                    },
                );

                // Single-flight: a superseding batch kills any in-flight
                // cargo build immediately ("never overlapping cargo
                // builds"). Only a signal is sent here (`kill`, never
                // a blocking `wait`) — the build's own waiter thread (see
                // `spawn_cargo_build`) observes the exit via its own poll
                // and reports `CargoOutcome::Killed`, so this arm never
                // blocks the orchestrator.
                if let Some(child) = cargo_child.take() {
                    // A poisoned lock still guards a live child to kill — the
                    // kill must not be skipped just because some other thread
                    // panicked while briefly holding the lock.
                    child
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .supersede();
                }

                let resolved = match fetch_and_resolve(&opts.entry, &watch_fetch) {
                    Ok(r) => r,
                    Err(refusal) => {
                        // This cycle's `generation` bump and cargo-kill
                        // already happened above, so without a scheduled
                        // retry a save that could not be read is lost until
                        // an unrelated future edit.
                        let retry = matches!(refusal, CycleRefusal::Resolve(_));
                        let e = refusal.into_error();
                        emit_watch_line(
                            &crate::style::TerminalSafe::sanitize(&format!("[ipe dev watch] {e}")),
                            WatchRole::Failure,
                        );
                        if retry {
                            schedule_resolve_retry(&evt_tx);
                        }
                        continue;
                    }
                };
                // The watch follows the libraries this cycle resolved; a
                // refused rescope keeps the old one and the build goes on.
                if let Err(e) = rescope(
                    &mut watcher,
                    &shared_scope,
                    &mut scope_spec,
                    &resolved.scope,
                ) {
                    emit_watch_line(
                        &crate::style::TerminalSafe::sanitize(&format!("[ipe dev watch] {e}")),
                        WatchRole::Failure,
                    );
                }
                let settings = watch_emit_settings(
                    &resolved,
                    opts.debugger,
                    opts.hot_appearance,
                    opts.runtime_emit,
                );
                // The notice is shown once, by the first green build of the
                // session. A refused list is a manifest the next save must
                // fix, so no retry is scheduled.
                match crate::driver::frame_step(&settings) {
                    Ok(reach) => cycle_reach = reach,
                    Err(e) => {
                        cycle_reach = None;
                        emit_watch_line(
                            &crate::style::TerminalSafe::sanitize(&format!("[ipe dev watch] {e}")),
                            WatchRole::Failure,
                        );
                        continue;
                    }
                }
                cycle_dep = match watch_runtime_dep(opts, out_target.bundle_role()) {
                    Ok(dep) => dep,
                    Err(e) => {
                        emit_watch_line(
                            &crate::style::TerminalSafe::sanitize(&format!("[ipe dev watch] {e}")),
                            WatchRole::Failure,
                        );
                        continue;
                    }
                };
                // Borrow each module's text from the snapshot:
                // `sync_source_root` clones only at the real mutation points
                // (a new input, or an actually-changed set), so the database
                // copies no unchanged module's source.
                let modules = resolved.snapshot.modules();
                let desired: BTreeMap<Vec<String>, (&str, ipe_db::ModuleOrigin)> = modules
                    .iter()
                    .map(|(module, held)| {
                        let input = (held.text(), db_origin(held.origin()));
                        (module.clone(), input)
                    })
                    .collect();

                // This call BLOCKS until any in-flight compile
                // worker's cancelled query unwinds and drops its database
                // clone — see the module doc's cancellation walkthrough.
                let root = db_main.sync(&desired).root;
                // Set after the sync, so a replaced generation holds the
                // scopes too: a dependency module never reads as the project's.
                db_main
                    .db_mut()
                    .set_package_scopes(crate::source_snapshot::package_scopes(modules));

                // Every field is reconciled on every pass, so a warm config
                // holds exactly what a cold rebuild would build.
                let cfg = db_main.sync_config(ipe_db::BuildConfigFields {
                    settings: ipe_backend_rust::EmitSettings {
                        // The backend writes FFI bindings (src/ffi.rs) into the
                        // emitted project — the same slot `run_build` fills.
                        ffi: resolved.snapshot.ffi().emit.clone(),
                        // The runtime dependency this cycle's emit model names.
                        runtime_dep: cycle_dep.clone(),
                        ..settings
                    },
                });

                // The prior worker (if any) has already unwound by the time
                // `LongLivedDb::sync` returned above; join to reclaim the
                // thread handle (fast — it already finished).
                if let Some(h) = compile_worker.take() {
                    let _ = h.join();
                }

                // Close the orchestrator-thread phase: everything from the
                // start of this arm (resolve + ffi + salsa input mutation) up
                // to handing off to the compile worker.
                timings.resolve = Some(resolve_started.elapsed());

                let db_worker = db_main.db().clone();
                // The worker owns its copy of the module texts the compile reads.
                let sources: BTreeMap<Vec<String>, (PathBuf, String)> = modules
                    .iter()
                    .map(|(module, held)| {
                        let read = (held.path().to_path_buf(), held.text().to_owned());
                        (module.clone(), read)
                    })
                    .collect();
                let entry_path = resolved.entry_path.clone();
                let blame_path = resolved.blame_path();
                let looked_in = SourceDir::Src.looked_in();
                let worker_tx = evt_tx.clone();
                let spawned = threads::spawn_named(ThreadRole::WatchCompile, move || {
                    // Measure the salsa warm-compile on the worker thread: the
                    // orchestrator only sees the event, so the span has to be
                    // taken here at the real call boundary.
                    let compile_started = Instant::now();
                    let outcome =
                        match salsa::Cancelled::catch(std::panic::AssertUnwindSafe(|| {
                            crate::compile_prepared(
                                &db_worker,
                                root,
                                &sources,
                                &entry_path,
                                &blame_path,
                                &looked_in,
                                cfg,
                            )
                        })) {
                            Ok(Ok(emitted)) => CompileOutcome::Green {
                                emitted: Arc::new(emitted),
                                shape: entry_shape(&sources, &entry_path),
                            },
                            Ok(Err(e)) => CompileOutcome::Red(e.to_string()),
                            Err(_cancelled) => CompileOutcome::Cancelled,
                        };
                    let _ = worker_tx.send(OrchestratorEvent::CompileDone {
                        generation: this_gen,
                        outcome,
                        compile: compile_started.elapsed(),
                    });
                });
                // A refused worker is this generation's red compile, so the
                // session reports it and waits for the next edit.
                match spawned {
                    Ok(worker) => compile_worker = Some(worker),
                    Err(refused) => {
                        let _ = evt_tx.send(OrchestratorEvent::CompileDone {
                            generation: this_gen,
                            outcome: CompileOutcome::Red(refused.to_string()),
                            compile: Duration::ZERO,
                        });
                    }
                }
            }

            OrchestratorEvent::CompileDone {
                generation: g,
                outcome,
                compile,
            } => {
                if g != generation {
                    continue; // stale — a newer cycle already superseded this one.
                }
                timings.compile = Some(compile);
                if let Some(notice) =
                    crate::driver::frame_reach_notice(reach_after(&outcome, cycle_reach.take()))
                {
                    emit_watch_chatter(&notice);
                }
                match outcome {
                    CompileOutcome::Cancelled => {
                        emit(
                            opts,
                            &mut health,
                            WatchEvent::CompileCancelled { generation: g },
                        );
                    }
                    CompileOutcome::Red(msg) => {
                        // Frame the diagnostic like `ipe dev run`: a blank line
                        // above, every line guttered two spaces (so the whole
                        // report sits inset, not just the header), a blank line
                        // below to set it off from the next watch line. Light
                        // yellow, not red — a failed compile leaves whatever
                        // the supervisor holds untouched, and the frame says
                        // which fallback that is.
                        let mut screen = crate::screen::Screen::new(crate::screen::Stream::Stderr);
                        let frame = compile_failed_frame(
                            &msg,
                            failure_fallback(&mut supervisor),
                            screen.palette(),
                        );
                        emit_watch_screen(screen.guttered(&frame));
                        emit(
                            opts,
                            &mut health,
                            WatchEvent::CompileFailed { generation: g },
                        );
                        if let (Some(tok), Some(app_port)) = (
                            hot_token.as_deref(),
                            app_status_port(running_surface, proxy.as_ref(), opts.port),
                        ) {
                            post_watch_status(app_port, tok, false, &first_error_line(&msg));
                        }
                        // A red compile is terminal for this cycle (no cargo,
                        // no restart) — report the partial breakdown here.
                        timings.report(g);
                    }
                    CompileOutcome::Green { emitted, shape } => {
                        // Appearance hot-swap: if the flag is on and we already
                        // have a running binary, classify this emit against it.
                        // An AppearanceOnly delta (only hoisted style-literal
                        // VALUES moved) is pushed as a `LiteralTable` patch to the
                        // running app and skips cargo entirely — the sub-second
                        // path. Anything else is Logic and recompiles below. The
                        // classifier is conservative by construction: a logic
                        // change perturbs the emitted Rust outside a defaults
                        // array, forcing Logic (see `hot_classify`).
                        if let (true, Some(tok), Some(running)) = (
                            appearance_active,
                            hot_token.as_deref(),
                            running_emitted.as_ref(),
                        ) {
                            match crate::hot_classify::classify(running, &emitted) {
                                // An EMPTY hot-swap means the two emits were
                                // byte-identical — a no-op re-emit (a duplicate
                                // filesystem event on an already-current source, or
                                // a whitespace-only edit). It applies nothing to the
                                // running app, so it must NOT short-circuit the
                                // rebuild: this cycle already killed any in-flight
                                // cargo build when its batch settled, and taking the
                                // fast path here would `continue` without restarting
                                // it — losing the pending rebuild. Fall through to
                                // the normal build path instead, which re-launches
                                // the (idempotent) rebuild.
                                crate::hot_classify::Classification::HotSwappable(hot)
                                    if !hot.is_empty() =>
                                {
                                    // The running shape decides where — or whether
                                    // — an appearance swap can be delivered out of
                                    // band. Each surface maps to exactly one route;
                                    // the match is exhaustive so a surface can never
                                    // silently skip the edit. Before any emit no
                                    // child runs, so the edit rebuilds.
                                    match running_surface.map_or(
                                        AppearanceRoute::Rebuild,
                                        ChildSurface::appearance_route,
                                    ) {
                                        // A Ipe.Tui child has no HTTP endpoint: its
                                        // appearance hot-swap rides the loopback
                                        // control socket, not the web POST path.
                                        // Only an APPEARANCE-only swap is hot for tui
                                        // (C3) — the logic legs (transitions/msg-sets/
                                        // subs/inits/wirings) each need a rebuilt
                                        // `update`, so a tui swap that carries any of
                                        // them falls through to a full rebuild. On a
                                        // clean delivery (every view Ack'd) skip cargo;
                                        // any miss (no port, bad token, socket error)
                                        // falls back to the rebuild below.
                                        AppearanceRoute::ControlSocket => {
                                            let appearance_only = hot.transitions.is_empty()
                                                && hot.msg_sets.is_empty()
                                                && hot.subs.is_empty()
                                                && hot.inits.is_empty()
                                                && hot.wirings.is_empty();
                                            if appearance_only
                                                && push_control_appearance(
                                                    control_port,
                                                    tok,
                                                    &hot.views,
                                                    opts.quiet,
                                                )
                                            {
                                                report_hot_swap(&hot, "tui ", opts.quiet);
                                                emit(
                                                    opts,
                                                    &mut health,
                                                    WatchEvent::AppearanceHotSwapped {
                                                        generation: g,
                                                        views: hot.views.len(),
                                                    },
                                                );
                                                timings.report(g);
                                                continue;
                                            }
                                            // Not appearance-only, or delivery missed:
                                            // fall through to the full rebuild below.
                                        }
                                        AppearanceRoute::WebPost => {
                                            // The running binary is unchanged, so
                                            // `running_emitted` stays the baseline. Push
                                            // each edited view's appearance patch AND each
                                            // edited arm's transition patch, then skip
                                            // cargo. Both must reach the app for the swap
                                            // to be complete; a failure of EITHER is a soft
                                            // miss that falls through to a normal recompile
                                            // so the edit still lands.
                                            let views_ok = push_appearance_patches(
                                                opts.port, tok, &hot.views, opts.quiet,
                                            );
                                            let transitions_ok = push_transition_patches(
                                                opts.port,
                                                tok,
                                                &hot.transitions,
                                                opts.quiet,
                                            );
                                            // The additive-`Msg`-set leg: the endpoint
                                            // re-proves the superset and refuses a
                                            // non-additive candidate, so a miss here (like
                                            // a view/transition miss) falls back to a full
                                            // recompile.
                                            let msg_sets_ok = push_msg_set_patches(
                                                opts.port,
                                                tok,
                                                &hot.msg_sets,
                                                opts.quiet,
                                            );
                                            let subs_ok = push_sub_patches(
                                                opts.port, tok, &hot.subs, opts.quiet,
                                            );
                                            let inits_ok = push_init_patches(
                                                opts.port, tok, &hot.inits, opts.quiet,
                                            );
                                            let wirings_ok = push_wiring_patches(
                                                opts.port,
                                                tok,
                                                &hot.wirings,
                                                opts.quiet,
                                            );
                                            if views_ok
                                                && transitions_ok
                                                && msg_sets_ok
                                                && subs_ok
                                                && inits_ok
                                                && wirings_ok
                                            {
                                                report_hot_swap(&hot, "", opts.quiet);
                                                emit(
                                                    opts,
                                                    &mut health,
                                                    WatchEvent::AppearanceHotSwapped {
                                                        generation: g,
                                                        views: hot.views.len()
                                                            + hot.transitions.len()
                                                            + hot.msg_sets.len()
                                                            + hot.subs.len()
                                                            + hot.inits.len()
                                                            + hot.wirings.len(),
                                                    },
                                                );
                                                if let Some(app_port) = app_status_port(
                                                    running_surface,
                                                    proxy.as_ref(),
                                                    opts.port,
                                                ) {
                                                    post_watch_status(app_port, tok, true, "");
                                                }
                                                timings.report(g);
                                                continue;
                                            }
                                        }
                                        AppearanceRoute::Rebuild => {
                                            // Every other shape — cli (`console_app`)
                                            // and worker (`worker_app`) — has NO out-of-
                                            // band appearance-apply path: a worker has no
                                            // view surface at all, and a cli renders its
                                            // `LinesView` synchronously on the next line/
                                            // msg fold (its committed transcript is
                                            // already written and its live region is
                                            // bounded), so an out-of-band repaint has no
                                            // meaning and off-TTY must never spray ANSI
                                            // into a pipe. Appearance hot-swap is N/A for
                                            // these shapes; a HotSwappable classification
                                            // here MUST fall to a full rebuild rather than
                                            // silently skip the edit (which would leave the
                                            // app running stale code — a correctness break
                                            // worse than a rebuild). Falling through does
                                            // exactly that.
                                        }
                                    } // end appearance-swap shape routing
                                }
                                // An empty hot-swap (byte-identical re-emit, guarded
                                // out of the fast path above) and a `Logic` edit both
                                // fall through to the normal rebuild below.
                                crate::hot_classify::Classification::HotSwappable(_)
                                | crate::hot_classify::Classification::Logic => {
                                    // Recompile below.
                                }
                            }
                        }
                        // Watch is always a dynamic dev build — no static plan,
                        // no tree-shaking (the full runtime tree keeps rebuilds
                        // incremental across a session's changing reach set).
                        let write_started = Instant::now();
                        let crate_dir = match write_emitted_project(
                            &emitted,
                            &out_target,
                            &opts.runtime,
                            None,
                            false,
                            REBUILD_FLOOR,
                            &crate::driver::written_placement(cycle_dep.as_ref()),
                        ) {
                            Ok(dir) => dir,
                            Err(e) => {
                                emit_watch_line(
                                    &crate::style::TerminalSafe::sanitize(&format!(
                                        "[ipe dev watch] failed to write emitted project: {e}"
                                    )),
                                    WatchRole::Failure,
                                );
                                health.mark_red();
                                continue;
                            }
                        };
                        // The watch cargo step compiles only a crate written
                        // with the development marker.
                        let marked = match crate_dir.dev_marked() {
                            Ok(marked) => marked,
                            Err(e) => {
                                emit_watch_line(
                                    &crate::style::TerminalSafe::sanitize(&format!(
                                        "[ipe dev watch] failed to write emitted project: {e}"
                                    )),
                                    WatchRole::Failure,
                                );
                                health.mark_red();
                                continue;
                            }
                        };
                        timings.write = Some(write_started.elapsed());
                        // This emit is about to be compiled into the new running
                        // binary, so it becomes the classifier's baseline for the
                        // next edit (only relevant under the appearance flag).
                        if appearance_active {
                            running_emitted = Some(emitted.clone());
                        }
                        pending_surface =
                            Some(ChildSurface::of(shape, emitted_binds_http(&emitted)));
                        // A cargo rebuild is a multi-second silent window — tell
                        // the running app to raise its "Recompiling app" banner so
                        // the browser is never left guessing. Only meaningful when
                        // an app is already up (a rebuild, not the first build).
                        if let (Some(tok), Some(app_port)) = (
                            hot_token.as_deref(),
                            app_status_port(running_surface, proxy.as_ref(), opts.port),
                        ) {
                            post_watch_recompiling(app_port, tok);
                        }
                        // The session's directory is resolved once and claimed
                        // before every build; one whose claim fails is resolved
                        // afresh on the next generation.
                        let claimed = session_target.take().map_or_else(
                            || {
                                LinkableTargetDir::for_crate(
                                    &opts.cargo_path,
                                    crate::cargo_step::BuildPosture::Dev,
                                    marked.path(),
                                    opts.target_dir.as_deref(),
                                )
                            },
                            |resolved| resolved.claim().map(|()| resolved),
                        );
                        match claimed {
                            Ok(resolved) => session_target = Some(resolved),
                            Err(e) => {
                                emit_watch_line(
                                    &crate::style::TerminalSafe::sanitize(&format!(
                                        "[ipe dev watch] cannot start cargo build:\n{e}"
                                    )),
                                    WatchRole::Failure,
                                );
                                emit(opts, &mut health, WatchEvent::CargoFailed { generation });
                                continue;
                            }
                        }
                        let Some(target_dir) = session_target.as_ref() else {
                            continue;
                        };
                        // A build with no compiled dependency takes minutes,
                        // and says so: "watch is slow" is then never read as
                        // the type check, which has already finished.
                        if !opts.quiet {
                            let notice = crate::cargo_step::first_build_notice(
                                &crate::cargo_step::WatchBuild::artifact_dir_in(target_dir.path()),
                                target_dir.is_dev_cache()
                                    && crate::driver::links_shared_runtime(cycle_dep.as_ref()),
                            );
                            let line = match notice {
                                Some(notice) => format!("[ipe dev watch] building ({notice})…"),
                                None if generation == 1 => "[ipe dev watch] building…".to_owned(),
                                None => "[ipe dev watch] change detected — rebuilding…".to_owned(),
                            };
                            emit_watch_line(
                                &crate::style::TerminalSafe::sanitize(&line),
                                WatchRole::Info,
                            );
                        }
                        match spawn_cargo_build(
                            &opts.cargo_path,
                            marked,
                            target_dir,
                            generation,
                            evt_tx.clone(),
                            opts.quiet,
                            crate::cargo_step::CARGO_BUILD_WALL,
                        ) {
                            Ok(child) => {
                                cargo_child = Some(child);
                                building = Some(crate_dir.into_dir());
                            }
                            Err(e) => {
                                emit_watch_line(
                                    &crate::style::TerminalSafe::sanitize(&format!(
                                        "[ipe dev watch] cannot start cargo build: {e}"
                                    )),
                                    WatchRole::Failure,
                                );
                                health.mark_red();
                            }
                        }
                    }
                }
            }

            OrchestratorEvent::CargoDone {
                generation: g,
                outcome,
                cargo,
            } => {
                if g != generation {
                    continue;
                }
                cargo_child = None;
                timings.cargo = Some(cargo);
                match outcome {
                    CargoOutcome::Killed => {
                        emit(opts, &mut health, WatchEvent::CargoKilled { generation: g });
                    }
                    CargoOutcome::Red(red) => {
                        let msg = red.to_string();
                        emit_watch_line(
                            &crate::style::TerminalSafe::sanitize(&format!(
                                "[ipe dev watch] cargo build failed ({}):\n{msg}",
                                failure_fallback(&mut supervisor).text()
                            )),
                            WatchRole::Failure,
                        );
                        emit(opts, &mut health, WatchEvent::CargoFailed { generation: g });
                        if let (Some(tok), Some(app_port)) = (
                            hot_token.as_deref(),
                            app_status_port(running_surface, proxy.as_ref(), opts.port),
                        ) {
                            post_watch_status(app_port, tok, false, &first_error_line(&msg));
                        }
                        // A red cargo build is terminal (no restart) — report
                        // the partial breakdown here.
                        timings.report(g);
                    }
                    CargoOutcome::Green(exe_path) => {
                        let built = match prove_green_crate(building.take(), &opts.out_dir) {
                            Ok(dir) => dir,
                            Err(reason) => {
                                emit_watch_line(
                                    &crate::style::TerminalSafe::sanitize(&format!(
                                        "[ipe dev watch] refusing the build: {reason}"
                                    )),
                                    WatchRole::Failure,
                                );
                                emit(opts, &mut health, WatchEvent::CargoFailed { generation: g });
                                timings.report(g);
                                continue;
                            }
                        };
                        // The default dev session store lives beside the proven
                        // crate; a caller's own `IPE_WEB_STORE` is left alone.
                        let store_path = if ipe_runtime_rust::env_registry::web::WEB_STORE
                            .entry()
                            .raw()
                            .is_err()
                        {
                            match watch_store_path(built.path()) {
                                Ok(path) => Some(path),
                                Err(reason) => {
                                    emit_watch_line(
                                        &crate::style::TerminalSafe::sanitize(&format!(
                                            "[ipe dev watch] refusing the build: {reason}"
                                        )),
                                        WatchRole::Failure,
                                    );
                                    emit(
                                        opts,
                                        &mut health,
                                        WatchEvent::CargoFailed { generation: g },
                                    );
                                    timings.report(g);
                                    continue;
                                }
                            }
                        } else {
                            None
                        };
                        let restart_started = Instant::now();
                        // Green cargo follows this generation's green emit, which
                        // decided its surface.
                        let Some(surface) = pending_surface else {
                            continue;
                        };
                        // Deferred blue-green engagement: bind the proxy on the
                        // user's port the first time a green build's surface
                        // overlaps (it binds a first-party HTTP listener). A bind
                        // failure here is fatal for the SAME reason a direct
                        // port-in-use is — the user asked for that port and it is
                        // unavailable.
                        if proxy.is_none()
                            && opts.bluegreen
                            && surface.start_order() == StartOrder::Overlap
                        {
                            let bound = match ipe_watch::DevProxy::bind(opts.port) {
                                Ok(bound) => bound,
                                Err(e) => {
                                    ended = Err(CliError::Usage(
                                        text::msg::watch_proxy_bind_failed(&opts.port, &e),
                                    ));
                                    break;
                                }
                            };
                            if !opts.quiet {
                                emit_watch_line(
                                    &crate::style::TerminalSafe::sanitize(&format!(
                                        "[ipe dev watch] blue-green proxy holding port {} \
                                             (rebuilds cut over with no dropped connection)",
                                        opts.port
                                    )),
                                    WatchRole::Info,
                                );
                            }
                            proxy = Some(bound);
                        }
                        // While the proxy holds the user's port, every child
                        // binds a FRESH internal loopback port behind it and is
                        // probed there; without one, the child binds the
                        // user's port itself.
                        let child_port = if let Some(proxy) = proxy.as_ref() {
                            match free_loopback_port() {
                                Ok(p) => p,
                                Err(e) => {
                                    emit_watch_line(
                                        &crate::style::TerminalSafe::sanitize(&format!(
                                            "[ipe dev watch] cannot allocate an internal port for \
                                                 the blue-green cutover: {e}"
                                        )),
                                        WatchRole::Failure,
                                    );
                                    // The green binary is already built, but the
                                    // cutover can't proceed without an internal
                                    // port. Mirror the resolve-failure recovery:
                                    // clear the browser "Recompiling" banner (it
                                    // would otherwise hang forever) and schedule a
                                    // retry so this build is re-driven rather than
                                    // silently abandoned until an unrelated edit.
                                    if let (Some(tok), Some(app_port)) = (
                                        hot_token.as_deref(),
                                        app_status_port(running_surface, Some(proxy), opts.port),
                                    ) {
                                        post_watch_status(
                                            app_port,
                                            tok,
                                            false,
                                            &format!("internal-port allocation failed: {e}"),
                                        );
                                    }
                                    schedule_resolve_retry(&evt_tx);
                                    continue;
                                }
                            }
                        } else {
                            opts.port
                        };
                        // A web app gets the precise `/_ipe/readyz` probe, a
                        // first-party HTTP listener "the port accepts a
                        // connection" (a bare alive-grace could cut the proxy
                        // over to an upstream that has not finished binding),
                        // and a surface with no port a short alive-grace.
                        let readiness = surface.readiness(child_port);
                        let stdin = surface.stdin();
                        let outcome = match (apply_order(surface, proxy.is_some()), proxy.as_ref())
                        {
                            // Blue-green: the new binary starts behind the proxy
                            // while the old one still serves; on ready, the proxy
                            // cuts over to it and the old binary is drained — the
                            // user-facing port (held by the proxy) never stops
                            // answering.
                            (StartOrder::Overlap, Some(proxy)) => {
                                let store = store_path.clone();
                                let tok = hot_token.clone();
                                let cp = control_port;
                                let reset_state = opts.reset_state;
                                supervisor.apply_green_behind_proxy(
                                    &exe_path,
                                    child_port,
                                    move |path, port| {
                                        spawn_command(
                                            path,
                                            &child_env(
                                                port,
                                                store.as_deref(),
                                                tok.as_deref(),
                                                cp,
                                                true,
                                                reset_state,
                                            ),
                                            stdin,
                                        )
                                    },
                                    readiness,
                                    opts.restart_timeouts,
                                    |ready_port| proxy.set_upstream(ready_port),
                                )
                            }
                            // Stop-first: the old child stops before the new one
                            // spawns, so the lease restores the terminal between
                            // them. A proxy an earlier generation engaged keeps
                            // the user's port; it is pointed at the new child only
                            // when that child listens.
                            (StartOrder::StopFirst, _) | (StartOrder::Overlap, None) => {
                                let env = child_env(
                                    child_port,
                                    store_path.as_deref(),
                                    hot_token.as_deref(),
                                    control_port,
                                    proxy.is_some(),
                                    opts.reset_state,
                                );
                                let hand_over = surface.terminal();
                                let lease = &lease;
                                let outcome = supervisor.apply_green(
                                    &exe_path,
                                    move |path| {
                                        lease.spawn_after_stop(hand_over, || {
                                            spawn_command(path, &env, stdin)
                                        })
                                    },
                                    readiness,
                                    opts.restart_timeouts,
                                );
                                if let Some(proxy) = proxy.as_ref() {
                                    match stop_first_upstream(&outcome, readiness) {
                                        UpstreamRoute::Keep => {}
                                        UpstreamRoute::To(port) => proxy.set_upstream(port),
                                        UpstreamRoute::Nothing => proxy.set_upstream(0),
                                    }
                                }
                                outcome
                            }
                        };
                        // An apply that leaves no live terminal owner (nothing
                        // running, or an old owner drained behind the proxy)
                        // hands the terminal back now.
                        lease.release_unless_live(&mut supervisor);
                        timings.restart = Some(restart_started.elapsed());
                        running_surface = surface_after(&outcome, running_surface, surface);
                        report_restart_outcome(&outcome, opts.quiet);
                        // Clear any "Recompiling app" banner with a soft-green
                        // "Updated!" the moment the rebuilt app is serving. Under
                        // blue-green the client also greets its reconnect with the
                        // swap toast; this covers the direct-bind path and closes
                        // the recompiling banner deterministically either way.
                        if outcome_is_running(&outcome)
                            && let (Some(tok), Some(app_port)) = (
                                hot_token.as_deref(),
                                app_status_port(running_surface, proxy.as_ref(), opts.port),
                            )
                        {
                            post_watch_status(app_port, tok, true, "");
                        }
                        // Surface the open-URL prominently once the first web
                        // app is up: the address is the one thing the user must
                        // act on, and it would otherwise be buried above the
                        // cargo output. Web shapes only; a running-app outcome
                        // only (a failed readiness keeps the last-good app, so
                        // its URL — already shown — still stands).
                        if !opts.quiet
                            && surface.serves_page()
                            && !url_announced
                            && outcome_is_running(&outcome)
                        {
                            emit_watch_screen(
                                crate::screen::Screen::new(crate::screen::Stream::Stderr)
                                    .guttered(&open_url_block(opts.port)),
                            );
                            url_announced = true;
                        }
                        emit(
                            opts,
                            &mut health,
                            WatchEvent::Restarted {
                                generation: g,
                                outcome: restart_outcome_kind(&outcome),
                            },
                        );
                        // The terminal event of a fully-green cycle — the whole
                        // breakdown is now populated.
                        timings.report(g);
                    }
                }
            }

            OrchestratorEvent::Shutdown => break,
        }
    }

    // Explicitly drop the notify watcher — and with it, its owned `raw_tx`
    // clone — BEFORE waiting on `coalesce_handle` below. `raw_tx` is moved
    // (never `.clone()`d — see `mpsc::channel` above) into `watcher`'s own
    // event callback, so `watcher` is the SOLE owner of a live sender.
    // `ipe_watch::coalesce_loop`'s blocking `raw_rx.recv()` only returns
    // once every `raw_tx` sender has been dropped; leaving `watcher` to die
    // via its ordinary end-of-function scope drop (i.e. AFTER
    // `coalesce_handle.join()` below) means that `join()` blocks FOREVER —
    // notify's own internal OS-watch thread stays parked (`epoll_wait`),
    // `raw_rx` never observes a disconnect, and the whole shutdown wedges.
    // Confirmed live via `/proc/<pid>/task/*/wchan` before this fix: the
    // notify thread parked in `ep_poll` while every sibling thread sat in
    // `futex_wait_queue_me`, and both `watch_rebuild_on_save_swaps_…` and
    // `watch_coalesces_a_rapid_double_save_…` hung past their nextest
    // SIGTERM ceiling as a direct result.
    drop(watcher);

    if let Some(child) = cargo_child.take() {
        // A poisoned lock still guards a live child to kill — the kill must
        // not be skipped just because some other thread panicked while
        // briefly holding the lock.
        child
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .supersede();
    }
    supervisor.shutdown(opts.restart_timeouts);
    // The supervised child is down, so the terminal it may have owned is
    // restored before the watch exits, on the SIGTERM path as on any other.
    lease.release();
    // Stop the front proxy AFTER the supervised child is down: it held the
    // user's port for the whole session, so releasing it last means the port
    // is answered until the very end of teardown rather than flapping.
    if let Some(mut proxy) = proxy.take() {
        proxy.shutdown();
    }
    if let Some(h) = compile_worker {
        let _ = h.join();
    }
    let _ = coalesce_handle.join();
    ended
}

/// Ask the OS for a free loopback TCP port by binding an ephemeral one and
/// immediately dropping the listener, returning the port it chose.
///
/// A tiny race exists between releasing the port here and the spawned child
/// binding it — acceptable for a DEV loop on loopback, and closed in practice
/// because the child binds it within milliseconds and the blue-green readiness
/// probe would catch (and INV-3-preserve against) a bind failure. Kept minimal
/// deliberately: a robust production port lease is out of scope for a dev-only
/// cutover.
///
/// # Errors
/// An I/O error if no ephemeral port can be bound at all.
fn free_loopback_port() -> std::io::Result<u16> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?.port())
}

/// How often the watch checks whether its running dev child exited on its own.
const CHILD_EXIT_POLL: Duration = Duration::from_millis(200);

/// How long the watch loop may wait for its next event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventWait {
    /// A dev child runs, whatever its surface: wake within the bound to reap it
    /// if it exited on its own.
    Bounded(Duration),
    /// No dev child runs: only an event can change anything.
    Unbounded,
}

/// The wait the supervisor's state allows: bounded exactly while any dev child runs.
const fn event_wait(supervisor: &ipe_watch::SupervisorState) -> EventWait {
    match supervisor {
        ipe_watch::SupervisorState::Running { .. } => EventWait::Bounded(CHILD_EXIT_POLL),
        ipe_watch::SupervisorState::NotRunning { .. } => EventWait::Unbounded,
    }
}

/// What one wait on the watch's event channel yielded.
enum Received {
    /// An event to handle.
    Event(OrchestratorEvent),
    /// A bounded wait elapsed with no event.
    Wake,
    /// Every sender is gone.
    Closed,
}

/// Wait on `evt_rx` for at most what `wait` allows.
fn next_event(evt_rx: &mpsc::Receiver<OrchestratorEvent>, wait: EventWait) -> Received {
    match wait {
        EventWait::Bounded(bound) => match evt_rx.recv_timeout(bound) {
            Ok(event) => Received::Event(event),
            Err(mpsc::RecvTimeoutError::Timeout) => Received::Wake,
            Err(mpsc::RecvTimeoutError::Disconnected) => Received::Closed,
        },
        EventWait::Unbounded => evt_rx.recv().map_or(Received::Closed, Received::Event),
    }
}

/// The notice for a dev child that exited on its own; the status follows it.
const APP_EXITED: &str = "[ipe dev watch] app exited";

/// The notice that a dev child exited with `status` and the next save restarts it.
fn app_exited_line(status: std::process::ExitStatus) -> String {
    status.code().map_or_else(
        || format!("{APP_EXITED} ({status}); save to restart"),
        |code| format!("{APP_EXITED} (status {code}); save to restart"),
    )
}

/// Whether a dev child's exit reports an interrupt (Ctrl-C): exit code 130,
/// or death by `SIGINT`.
fn exited_interrupted(status: std::process::ExitStatus) -> bool {
    #[cfg(unix)]
    let by_signal = std::os::unix::process::ExitStatusExt::signal(&status)
        == Some(rustix::process::Signal::INT.as_raw());
    #[cfg(not(unix))]
    let by_signal = false;
    status.code() == Some(130) || by_signal
}

/// The delivery shape the entry module's `main` pins, read from the module
/// texts the compile consumed.
///
/// An entry missing from `sources` pins no shape, exactly as an absent `main`.
fn entry_shape(
    sources: &BTreeMap<Vec<String>, (PathBuf, String)>,
    entry_path: &[String],
) -> crate::delivery::Shape {
    sources.get(entry_path).map_or_else(
        || crate::driver::EntryMain::Absent.delivery_shape(),
        |(_, text)| crate::driver::EntryMain::of(text).delivery_shape(),
    )
}

/// Does any emitted `.rs` file contain `needle` — a FULLY-QUALIFIED runtime
/// entry call (`ipe_runtime::web::web_app`, `…::server::server_listen`) the
/// backend emits ONLY at the app entry?
///
/// Scans the WHOLE emitted source, not just `src/main.rs`: the entry call lands
/// in `src/main.rs` for a single-file app but in a module file
/// (`src/ipe_mods/ipe_mod_main.rs`) for a multi-module project, where `src/main.rs`
/// is only a generic `ipe_main()` shim, so `src/main.rs` alone would miss every
/// multi-module listener. The emitted tree is compiler-controlled and the needle is a
/// fully-qualified path (never a bare token a user symbol could shadow — the
/// `unqualified_*` refusal tests pin this), so a substring check across it is
/// sound.
fn emitted_source_contains(emitted: &ipe_backend::EmittedProject, needle: &str) -> bool {
    emitted
        .files
        .iter()
        .filter(|(rel, _)| {
            std::path::Path::new(rel.as_str())
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        })
        .any(|(_, text)| text.contains(needle))
}

/// The emitted crate binds a FIRST-PARTY HTTP listener whose port `ipe`
/// controls via the injected `IPE_*_PORT` env — exactly the two entrypoints an
/// L7 proxy can front: `web_app` (Ipe.Web) or `server_listen` (Ipe.Http.Server).
/// With the entry's shape it decides the child's [`ChildSurface`]: a
/// `Shape::Script` `main = Server.listen …` emits `server_listen`, so it is an
/// [`ChildSurface::HttpListener`] and proxied; a third-party/non-HTTP server
/// (ftp/irc/raw socket) emits neither, so watch rebuilds and restarts it
/// directly rather than fronting a port it cannot discover or relocate.
fn emitted_binds_http(emitted: &ipe_backend::EmittedProject) -> bool {
    // Match the FULLY-QUALIFIED emitted call path, not a bare token: the kernel
    // emits `ipe_runtime::server::server_listen(` / `ipe_runtime::web::web_app(`.
    // A bare `server_listen` would also match a user function named
    // `serverListen` (emitted `server_listen`) or a string literal in user code
    // — a false positive that would engage the proxy for a program binding no
    // HTTP port, reviving the 502 (proxy holds the port, child never listens).
    emitted_source_contains(emitted, "ipe_runtime::web::web_app")
        || emitted_source_contains(emitted, "ipe_runtime::server::server_listen")
}

/// The crate a green build wrote, proven still the one its rebuild claimed.
///
/// `cargo` writes into the crate by path, so a crate replaced while it ran, or a
/// green build with no claim on record, is refused and its binary is never
/// started. `reported` names the output root in the refusal when no claim
/// exists.
fn prove_green_crate(building: Option<OwnedDir>, reported: &Path) -> Result<OwnedDir, CliError> {
    building.map_or_else(
        || {
            Err(CliError::from(OutputRefusal::Replaced(
                reported.to_path_buf(),
            )))
        },
        |dir| dir.verify().map(|()| dir),
    )
}

/// Why the watch cannot place its default session store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchStoreRefusal {
    /// The output directory's path is not valid Unicode, so the child could not read the store path.
    NonUnicodeDir,
}

impl std::fmt::Display for WatchStoreRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonUnicodeDir => write!(
                f,
                "the dev session store lives in the output directory, whose path is not valid \
                 Unicode; move the project to a Unicode path, or set {} yourself",
                ipe_runtime_rust::env_registry::web::WEB_STORE.name()
            ),
        }
    }
}

/// The default dev session store's path: `.ipe-watch-sessions.json` in the parent of `crate_dir`.
///
/// Confined to the emit tree's parent, so the emit-to-cargo bridge's
/// `src/`-only prune pass never touches it.
///
/// # Errors
/// [`WatchStoreRefusal::NonUnicodeDir`] when the path is not valid Unicode.
fn watch_store_path(crate_dir: &Path) -> Result<String, WatchStoreRefusal> {
    crate_dir
        .parent()
        .unwrap_or(crate_dir)
        .join(".ipe-watch-sessions.json")
        .into_os_string()
        .into_string()
        .map_err(|_| WatchStoreRefusal::NonUnicodeDir)
}

/// Build the child process's environment.
///
/// Places the child's HTTP listener (`Ipe.Web` or `Ipe.Http.Server`) on
/// `port` through the listener relocation var
/// [`ipe_runtime_rust::LISTEN_PORT_RELOCATION_ENV`], which outranks the
/// operator port vars (`IPE_WEB_PORT`, `IPE_SERVER_PORT`) and the source port.
/// The operator vars are never written: an inherited operator value stays as
/// the operator set it and loses by precedence. Ignored by app shapes that
/// never listen.
///
/// Also provides the watch-scoped half of session continuity: a
/// `store_path` (from [`watch_store_path`], given only when the caller's OWN
/// environment leaves `IPE_WEB_STORE` unset) defaults the dev session store
/// to `file` at that path. A caller's own choice is respected verbatim (and
/// warned about when it is exactly `memory` — see `warn_if_memory_store`,
/// called once at watch startup).
fn child_env(
    port: u16,
    store_path: Option<&str>,
    hot_token: Option<&str>,
    control_port: Option<u16>,
    bluegreen: bool,
    reset_state: bool,
) -> Vec<(String, String)> {
    let mut env = vec![(
        ipe_runtime_rust::LISTEN_PORT_RELOCATION_ENV.to_owned(),
        port.to_string(),
    )];
    // The loopback control-socket port for the shape-agnostic control channel
    // (tui/cli/worker hot-swap + time-travel debugger). Allocated by `ipe dev watch`
    // and injected like the relocation var above; the child opens its control listener
    // only when BOTH this and `IPE_WATCH_HOT_TOKEN` are present (fail-closed to no
    // control surface). A release build's runtime never reads it.
    if let Some(cp) = control_port {
        env.push((
            ipe_runtime_rust::env_registry::observe::CONTROL_PORT
                .name()
                .to_owned(),
            cp.to_string(),
        ));
    }
    // Blue-green cutover: tell the emitted server it runs behind the watch
    // proxy so its client greets a reconnect with the positive "updated ✓"
    // toast instead of the "Reconnecting…" banner. Only the blue-green path
    // sets this; the direct-bind path (and any release build) leaves it unset.
    if bluegreen {
        env.push((
            ipe_runtime_rust::env_registry::web_tuning::WEB_SWAP_TOAST
                .name()
                .to_owned(),
            "1".to_owned(),
        ));
    }
    // State-reset escape hatch: force every returning session to a fresh `init`
    // for the child's lifetime, bypassing additive-splice. Dev-only; a release
    // binary never receives this — `IPE_WEB_RESET_STATE` is a no-op unless
    // the emitted binary's runtime reads it via `reset_state_from_env`.
    if reset_state {
        env.push((
            ipe_runtime_rust::env_registry::web_tuning::WEB_RESET_STATE
                .name()
                .to_owned(),
            "1".to_owned(),
        ));
    }
    // Under appearance hot-swap, hand the running app the per-session control
    // token so its `/_ipe/hot-appearance` endpoint accepts patches from THIS
    // watch (and nothing else). Absent ⇒ the endpoint fails closed.
    if let Some(tok) = hot_token {
        env.push((
            ipe_runtime_rust::env_registry::observe::WATCH_HOT_TOKEN
                .name()
                .to_owned(),
            tok.to_owned(),
        ));
        // The emitted app's runtime reads `IPE_WATCH_HOT_APPEARANCE` to activate
        // its overlay (see the runtime's `literal_table`). A hot token present
        // means this watch built with the hot-swap emit, so tell the child to
        // turn its overlay on — explicitly, so default-on works without the user
        // setting anything.
        env.push((
            ipe_runtime_rust::env_registry::observe::WATCH_HOT_APPEARANCE
                .name()
                .to_owned(),
            "1".to_owned(),
        ));
    }
    if let Some(store_path) = store_path {
        // `file`, not `sqlite`: a plain `Web.tea` reaches no DB kernel, so the
        // emitted crate carries no `db` feature and the sqlite store compiles
        // out (it would silently degrade to an in-memory store that does NOT
        // survive a rebuild — no Model handoff). The `file` store rides the
        // `web` feature every web build already has, reusing the same
        // schema-tagged checkpoint codec, so the blue-green swap can rehydrate
        // the Model.
        env.push((
            ipe_runtime_rust::env_registry::web::WEB_STORE
                .name()
                .to_owned(),
            "file".to_owned(),
        ));
        env.push((
            ipe_runtime_rust::env_registry::web::WEB_STORE_PATH
                .name()
                .to_owned(),
            store_path.to_owned(),
        ));
    }
    // A dev rebuild is down for seconds (the cargo relink dominates), so widen
    // the browser's fast-reconnect window past its default to cover it: the page
    // reconnects a fast-retry tick after the new server binds instead of waiting
    // out an exponential-backoff interval. The caller's own value wins.
    if ipe_runtime_rust::env_registry::web_tuning::WEB_RETRY_FAST_WINDOW_MS
        .entry()
        .raw()
        .is_err()
    {
        env.push((
            ipe_runtime_rust::env_registry::web_tuning::WEB_RETRY_FAST_WINDOW_MS
                .name()
                .to_owned(),
            "8000".to_owned(),
        ));
    }
    env
}

/// Mint a per-session control token for the `/_ipe/hot-appearance` endpoint.
///
/// The token authenticates a live appearance patch: only this watch process
/// knows it (it is injected into the child's env and never printed), so even a
/// dev server bound to `0.0.0.0` cannot be driven by a LAN peer. The 256 bits
/// come from the OS CSPRNG on every target (`getrandom` wraps `getrandom(2)` /
/// `/dev/urandom` on Unix and `BCryptGenRandom` on Windows), rendered as
/// lowercase hex. There is no non-CSPRNG fallback: if the OS CSPRNG cannot be
/// read this returns `None` and the caller leaves the control endpoint unarmed
/// — a fail-closed downgrade to "no hot control", never a guessable token.
fn mint_hot_token() -> Option<String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).ok()?;
    Some(hex::encode(buf))
}

/// The one line that reports an applied hot swap, naming each leg that carried
/// a patch and no other; `None` for a swap with no patch at all.
///
/// The destructure names every leg, so a new [`HotSwap`] leg does not build
/// until this line names it.
///
/// [`HotSwap`]: crate::hot_classify::HotSwap
fn hot_swap_line(hot: &crate::hot_classify::HotSwap, surface: &str) -> Option<String> {
    let crate::hot_classify::HotSwap {
        views,
        transitions,
        msg_sets,
        subs,
        inits,
        wirings,
    } = hot;
    let legs: Vec<&str> = [
        (views.is_empty(), "appearance edit"),
        (transitions.is_empty(), "update-arm edit"),
        (msg_sets.is_empty(), "added Msg variant"),
        (subs.is_empty(), "subscriptions edit"),
        (inits.is_empty(), "init edit (new sessions only)"),
        (wirings.is_empty(), "update-arm Cmd wiring"),
    ]
    .into_iter()
    .filter_map(|(empty, name)| (!empty).then_some(name))
    .collect();
    (!legs.is_empty()).then(|| {
        format!(
            "[ipe dev watch] {surface}{} hot-swapped (no rebuild)",
            legs.join(", ")
        )
    })
}

/// Write [`hot_swap_line`] for an applied swap.
fn report_hot_swap(hot: &crate::hot_classify::HotSwap, surface: &str, quiet: bool) {
    if quiet {
        return;
    }
    if let Some(line) = hot_swap_line(hot, surface) {
        emit_watch_line(
            &crate::style::TerminalSafe::sanitize(&line),
            WatchRole::Info,
        );
    }
}

/// POST every edited view's appearance patch to the running app's
/// `/_ipe/hot-appearance` endpoint, authenticated with the session control
/// token. Returns `true` only if every patch was accepted (HTTP 200), so a
/// caller can fall back to a full recompile on any miss. An empty patch list is
/// a no-op success (a whitespace-only edit the emitter normalised away).
fn push_appearance_patches(
    port: u16,
    token: &str,
    patches: &[crate::hot_classify::ViewPatch],
    quiet: bool,
) -> bool {
    for vp in patches {
        let body = serde_json::json!({
            "defaults": vp.defaults,
            "patch": vp.patch,
        })
        .to_string();
        if !matches!(post_hot_appearance(port, token, &body), Ok(true)) {
            if !quiet {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize(
                        "[ipe dev watch] appearance hot-swap push failed — falling back to a \
                         full rebuild",
                    ),
                    WatchRole::Info,
                );
            }
            return false;
        }
    }
    true
}

/// Send one `POST /_ipe/hot-appearance` to loopback `port` over a raw HTTP/1.1
/// connection, returning `Ok(true)` on a `200 OK` status line. Loopback-only and
/// dev-only, so a minimal blocking request (no client crate, no keep-alive) is
/// sufficient; a short connect/read timeout keeps a dead app from stalling the
/// watch loop.
///
/// # Errors
/// An I/O error if the connection cannot be made or the exchange fails.
fn post_hot_appearance(port: u16, token: &str, body: &str) -> std::io::Result<bool> {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))?;
    stream.set_read_timeout(Some(Duration::from_millis(1500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(1500)))?;
    let req = format!(
        "POST /_ipe/hot-appearance HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         X-Ipe-Hot-Token: {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\r\n{body}",
        len = body.len(),
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut resp = Vec::new();
    // Read only the status line's worth; the body is empty (`OK`) either way.
    let mut chunk = [0u8; 256];
    if let Ok(n) = stream.read(&mut chunk)
        && let Some(head) = chunk.get(..n)
    {
        resp.extend_from_slice(head);
    }
    let head = String::from_utf8_lossy(&resp);
    Ok(head.starts_with("HTTP/1.1 200"))
}

/// Send one [`ControlFrame`] to the child's loopback control socket, presenting
/// the session token, and read back the child's reply frame.
///
/// The parent end of the tui/cli/worker control transport, mirroring
/// `post_hot_appearance`: a minimal blocking exchange over a raw std socket
/// (loopback-only, dev-only), with a short connect/read timeout so a dead app
/// cannot stall the watch loop. The wire is the runtime's ONE definition
/// (`ipe_runtime_rust::control`) — the token is presented as its own
/// length-delimited record ahead of the `encode_frame` body, exactly as the
/// child's accept-loop expects.
///
/// Returns the decoded reply on success — a caller reads its
/// [`ControlFrame::Ack`] to decide whether to proceed or fall back to a full
/// rebuild.
///
/// # Errors
/// An I/O error if the connection cannot be made, the exchange fails, or the
/// frame cannot be encoded/decoded (a too-large frame or a malformed reply).
fn send_control_frame(
    port: u16,
    token: &str,
    frame: &ipe_runtime_rust::control::ControlFrame,
) -> std::io::Result<ipe_runtime_rust::control::ControlFrame> {
    use ipe_runtime_rust::control::{decode_frame, encode_frame};
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpStream};
    let body = encode_frame(frame).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control frame exceeds the wire cap",
        )
    })?;
    let token_bytes = token.as_bytes();
    let token_len = u32::try_from(token_bytes.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "control token too long")
    })?;
    let addr = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))?;
    stream.set_read_timeout(Some(Duration::from_millis(1500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(1500)))?;
    // The token record precedes the frame record: a 4-byte big-endian length
    // prefix over the raw token bytes, matching the child's `read_record`.
    stream.write_all(&token_len.to_be_bytes())?;
    stream.write_all(token_bytes)?;
    stream.write_all(&body)?;
    stream.flush()?;
    // The reply is a single length-delimited frame; read the whole (small) record
    // to EOF — the child closes after one reply. The cap bounds what a compromised
    // child could make the parent buffer.
    let mut resp = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(head) = chunk.get(..n) {
                    resp.extend_from_slice(head);
                }
                if resp.len() > ipe_runtime_rust::control::MAX_FRAME_LEN + 4 {
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }
    let (reply, _consumed) = decode_frame(&resp)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(reply)
}

/// Deliver each edited view's appearance patch to a running Ipe.Tui child over
/// the loopback control socket as a [`ControlFrame::HotAppearance`], the tui
/// analogue of [`push_appearance_patches`] (which uses the web HTTP endpoint).
///
/// Returns `true` only when EVERY patch was delivered AND the child replied with
/// a positive [`ControlFrame::Ack`] — so any miss (no control port, a socket
/// error, a rejecting ack, or an unexpected reply variant) falls the caller back
/// to a full rebuild, never a silent partial apply. An empty patch list is a
/// no-op success. `control_port` absent ⇒ `false` (no channel ⇒ full rebuild).
fn push_control_appearance(
    control_port: Option<u16>,
    token: &str,
    patches: &[crate::hot_classify::ViewPatch],
    quiet: bool,
) -> bool {
    use ipe_runtime_rust::control::{AppearancePatch, ControlFrame};
    // An empty patch list is a no-op success: nothing to deliver means nothing
    // to rebuild for, independent of whether a control port was leased.
    if patches.is_empty() {
        return true;
    }
    let Some(port) = control_port else {
        return false;
    };
    for vp in patches {
        let frame = ControlFrame::HotAppearance(AppearancePatch {
            defaults: vp.defaults.clone(),
            patch: vp.patch.clone(),
        });
        // Fail closed on ANYTHING other than an explicit positive Ack: an I/O
        // error, a rejecting Ack, or a non-Ack reply all fall back to a rebuild.
        let applied = matches!(
            send_control_frame(port, token, &frame),
            Ok(ControlFrame::Ack { ok: true, .. })
        );
        if !applied {
            if !quiet {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize(
                        "[ipe dev watch] tui appearance hot-swap failed — falling back to a \
                             full rebuild",
                    ),
                    WatchRole::Info,
                );
            }
            return false;
        }
    }
    true
}

/// POST every edited `update` arm's transition patch to the running app's
/// `/_ipe/hot-transition` endpoint, authenticated with the same session control
/// token as the appearance channel. Returns `true` only if every patch was
/// accepted (HTTP 200), so a caller can fall back to a full recompile on any
/// miss. An empty patch list is a no-op success.
fn push_transition_patches(
    port: u16,
    token: &str,
    patches: &[crate::hot_classify::TransitionPatch],
    quiet: bool,
) -> bool {
    for tp in patches {
        let body = serde_json::json!({
            "old_json": tp.old_json,
            "new_json": tp.new_json,
        })
        .to_string();
        if !matches!(post_hot_transition(port, token, &body), Ok(true)) {
            if !quiet {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize(
                        "[ipe dev watch] transition hot-swap push failed — falling back to a \
                         full rebuild",
                    ),
                    WatchRole::Info,
                );
            }
            return false;
        }
    }
    true
}

/// Send one `POST /_ipe/hot-transition` to loopback `port`, returning `Ok(true)`
/// on a `200 OK` status line. Same minimal blocking-request shape and timeouts
/// as [`post_hot_appearance`] — loopback + dev-only, so no client crate needed.
///
/// # Errors
/// An I/O error if the connection cannot be made or the exchange fails.
fn post_hot_transition(port: u16, token: &str, body: &str) -> std::io::Result<bool> {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))?;
    stream.set_read_timeout(Some(Duration::from_millis(1500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(1500)))?;
    let req = format!(
        "POST /_ipe/hot-transition HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         X-Ipe-Hot-Token: {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\r\n{body}",
        len = body.len(),
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 256];
    if let Ok(n) = stream.read(&mut chunk)
        && let Some(head) = chunk.get(..n)
    {
        resp.extend_from_slice(head);
    }
    let head = String::from_utf8_lossy(&resp);
    Ok(head.starts_with("HTTP/1.1 200"))
}

fn push_msg_set_patches(
    port: u16,
    token: &str,
    patches: &[crate::hot_classify::MsgSetPatch],
    quiet: bool,
) -> bool {
    for mp in patches {
        let body = serde_json::json!({
            "live_json": mp.live_json,
            "candidate_json": mp.candidate_json,
        })
        .to_string();
        if !matches!(post_hot_msg(port, token, &body), Ok(true)) {
            if !quiet {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize(
                        "[ipe dev watch] Msg-set hot-swap push failed — falling back to a \
                         full rebuild",
                    ),
                    WatchRole::Info,
                );
            }
            return false;
        }
    }
    true
}

/// POST every edited `subscriptions` entry's sub-description patch to the running
/// app's `/_ipe/hot-subs` endpoint, authenticated with the same session control
/// token as the appearance/transition channels. Returns `true` only if every patch
/// was accepted (HTTP 200), so a caller can fall back to a full recompile on any
/// miss. An empty patch list is a no-op success.
fn push_sub_patches(
    port: u16,
    token: &str,
    patches: &[crate::hot_classify::SubPatch],
    quiet: bool,
) -> bool {
    for sp in patches {
        let body = serde_json::json!({
            "old_json": sp.old_json,
            "new_json": sp.new_json,
        })
        .to_string();
        if !matches!(post_hot_subs(port, token, &body), Ok(true)) {
            if !quiet {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize(
                        "[ipe dev watch] subscription hot-swap push failed — falling back to a \
                         full rebuild",
                    ),
                    WatchRole::Info,
                );
            }
            return false;
        }
    }
    true
}

/// Send one `POST /_ipe/hot-msg` to loopback `port`, returning `Ok(true)` on a
/// `200 OK` status line. Same minimal blocking-request shape and timeouts as
/// [`post_hot_transition`] — loopback + dev-only, so no client crate needed.
///
/// # Errors
/// An I/O error if the connection cannot be made or the exchange fails.
fn post_hot_msg(port: u16, token: &str, body: &str) -> std::io::Result<bool> {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))?;
    stream.set_read_timeout(Some(Duration::from_millis(1500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(1500)))?;
    let req = format!(
        "POST /_ipe/hot-msg HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         X-Ipe-Hot-Token: {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\r\n{body}",
        len = body.len(),
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 256];
    if let Ok(n) = stream.read(&mut chunk)
        && let Some(head) = chunk.get(..n)
    {
        resp.extend_from_slice(head);
    }
    let head = String::from_utf8_lossy(&resp);
    Ok(head.starts_with("HTTP/1.1 200"))
}

/// Send one `POST /_ipe/hot-subs` to loopback `port`, returning `Ok(true)` on a
/// `200 OK` status line. Same minimal blocking-request shape and timeouts as
/// [`post_hot_transition`] — loopback + dev-only, so no client crate needed.
///
/// # Errors
/// An I/O error if the connection cannot be made or the exchange fails.
fn post_hot_subs(port: u16, token: &str, body: &str) -> std::io::Result<bool> {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))?;
    stream.set_read_timeout(Some(Duration::from_millis(1500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(1500)))?;
    let req = format!(
        "POST /_ipe/hot-subs HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         X-Ipe-Hot-Token: {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\r\n{body}",
        len = body.len(),
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 256];
    if let Ok(n) = stream.read(&mut chunk)
        && let Some(head) = chunk.get(..n)
    {
        resp.extend_from_slice(head);
    }
    let head = String::from_utf8_lossy(&resp);
    Ok(head.starts_with("HTTP/1.1 200"))
}

fn push_init_patches(
    port: u16,
    token: &str,
    patches: &[crate::hot_classify::InitPatch],
    quiet: bool,
) -> bool {
    for ip in patches {
        let body = serde_json::json!({
            "old_json": ip.old_json,
            "new_json": ip.new_json,
        })
        .to_string();
        if !matches!(post_hot_init(port, token, &body), Ok(true)) {
            if !quiet {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize(
                        "[ipe dev watch] init hot-swap push failed — falling back to a \
                         full rebuild",
                    ),
                    WatchRole::Info,
                );
            }
            return false;
        }
    }
    true
}

/// Send one `POST /_ipe/hot-init` to loopback `port`, returning `Ok(true)` on a
/// `200 OK` status line. Same minimal blocking-request shape and timeouts as
/// [`post_hot_appearance`] — loopback + dev-only, so no client crate needed.
///
/// # Errors
/// An I/O error if the connection cannot be made or the exchange fails.
fn post_hot_init(port: u16, token: &str, body: &str) -> std::io::Result<bool> {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))?;
    stream.set_read_timeout(Some(Duration::from_millis(1500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(1500)))?;
    let req = format!(
        "POST /_ipe/hot-init HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         X-Ipe-Hot-Token: {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\r\n{body}",
        len = body.len(),
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 256];
    if let Ok(n) = stream.read(&mut chunk)
        && let Some(head) = chunk.get(..n)
    {
        resp.extend_from_slice(head);
    }
    let head = String::from_utf8_lossy(&resp);
    Ok(head.starts_with("HTTP/1.1 200"))
}

/// POST every edited `update` arm's Cmd-wiring patch to the running app's
/// `/_ipe/hot-wiring` endpoint, authenticated with the same session control
/// token. Returns `true` only if every patch was accepted (HTTP 200), so a caller
/// can fall back to a full recompile on any miss. An empty patch list is a no-op
/// success. A wiring edit swaps which already-compiled effect an arm fires; the
/// effect body is unchanged.
fn push_wiring_patches(
    port: u16,
    token: &str,
    patches: &[crate::hot_classify::WiringPatch],
    quiet: bool,
) -> bool {
    for wp in patches {
        let body = serde_json::json!({
            "old_json": wp.old_json,
            "new_json": wp.new_json,
        })
        .to_string();
        if !matches!(post_hot_wiring(port, token, &body), Ok(true)) {
            if !quiet {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize(
                        "[ipe dev watch] wiring hot-swap push failed — falling back to a \
                         full rebuild",
                    ),
                    WatchRole::Info,
                );
            }
            return false;
        }
    }
    true
}

/// Send one `POST /_ipe/hot-wiring` to loopback `port`, returning `Ok(true)` on a
/// `200 OK` status line. Same minimal blocking-request shape and timeouts as
/// [`post_hot_appearance`] — loopback + dev-only, so no client crate needed.
///
/// # Errors
/// An I/O error if the connection cannot be made or the exchange fails.
fn post_hot_wiring(port: u16, token: &str, body: &str) -> std::io::Result<bool> {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))?;
    stream.set_read_timeout(Some(Duration::from_millis(1500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(1500)))?;
    let req = format!(
        "POST /_ipe/hot-wiring HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         X-Ipe-Hot-Token: {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\r\n{body}",
        len = body.len(),
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 256];
    if let Ok(n) = stream.read(&mut chunk)
        && let Some(head) = chunk.get(..n)
    {
        resp.extend_from_slice(head);
    }
    let head = String::from_utf8_lossy(&resp);
    Ok(head.starts_with("HTTP/1.1 200"))
}

/// The dev child's launch `Command`: `exe_path` with `env` applied and `stdin` wired.
///
/// The child stays in the watch's own process group, the terminal's foreground
/// group: a child moved to a background group would be stopped on its first
/// terminal read, and a stopped child is alive, so it would pass an alive-grace
/// readiness probe falsely.
fn child_command(exe_path: &Path, env: &[(String, String)], stdin: ChildStdin) -> Command {
    let mut cmd = Command::new(exe_path);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.stdin(stdin.stdio());
    cmd
}

/// Spawn the dev child through the runtime's parent-death floor.
///
/// The supervisor reaps this child on every GRACEFUL path (shutdown /
/// termination request / Drop), but a SIGKILL/OOM/panic-abort of `ipe dev watch`
/// would otherwise orphan it holding the dev port. `spawn_hardened` forks it
/// from the runtime's process-lifetime spawner thread, so on Linux the kernel
/// SIGTERMs it when `ipe dev watch` dies by ANY means, and never earlier (the
/// signal is bound to the forking thread, which lives as long as the process),
/// and on every Unix the child inherits stdio and no other descriptor of
/// `ipe dev watch`. A refused hardened spawn surfaces as a spawn error; it never degrades to an
/// unhardened spawn.
fn spawn_command(
    exe_path: &Path,
    env: &[(String, String)],
    stdin: ChildStdin,
) -> std::io::Result<Child> {
    ipe_runtime_rust::system::spawn_hardened(child_command(exe_path, env, stdin))
        .map_err(std::io::Error::from)
}

/// What a failed rebuild falls back to: the supervisor's state, which the
/// failure leaves untouched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FallbackNote {
    /// The last good build is running and keeps running.
    LastGoodRunning,
    /// A last good build exists on disk but nothing is running.
    LastGoodStopped,
    /// No build has ever succeeded, so there is no app to fall back to.
    NoAppYet,
}

impl FallbackNote {
    /// The parenthetical the failure line carries.
    const fn text(self) -> &'static str {
        match self {
            Self::LastGoodRunning => "last-good binary stays up",
            Self::LastGoodStopped => "last-good binary kept, not running",
            Self::NoAppYet => "no app is running yet",
        }
    }
}

/// The fallback a failed rebuild leaves in place under `state`.
///
/// A `Running` state holds the child it last started, which may since have
/// exited (a crashed app): the child is probed, so the note claims a running
/// app only while one is. A probe that fails claims nothing is running.
fn failure_fallback(state: &mut ipe_watch::SupervisorState) -> FallbackNote {
    match state {
        ipe_watch::SupervisorState::Running { child, .. } => match child.try_wait() {
            Ok(None) => FallbackNote::LastGoodRunning,
            Ok(Some(_)) | Err(_) => FallbackNote::LastGoodStopped,
        },
        ipe_watch::SupervisorState::NotRunning { last_good: Some(_) } => {
            FallbackNote::LastGoodStopped
        }
        ipe_watch::SupervisorState::NotRunning { last_good: None } => FallbackNote::NoAppYet,
    }
}

/// Frame a compiler diagnostic for the watch stderr build-failed report: the
/// guttered, soft-yellow block `ipe dev watch` prints when a compile fails,
/// naming the `fallback` the failure leaves in place.
///
/// The diagnostic carries `.ipe` source-span snippets — untrusted text that
/// could smuggle raw control/ANSI bytes able to move the cursor, recolour, or
/// hide output on our stderr. It is sanitised through [`crate::style::TerminalSafe`]
/// FIRST; the palette escapes are our own, added only after the untrusted text is
/// neutralised, so the frame's sole control bytes are the ones we put there.
fn compile_failed_frame(msg: &str, fallback: FallbackNote, p: &crate::style::Palette) -> String {
    let safe_msg = crate::style::TerminalSafe::sanitize(msg.trim_end());
    // The failure glyph comes from the style SSOT; the tint is deliberately the
    // soft warning yellow, not the orange/light-red a hard failure wears — a
    // failed compile touches nothing the supervisor holds.
    let body = format!(
        "{}{} [ipe dev watch] build failed ({}):{}\n{}",
        p.yellow,
        crate::style::outcome_glyph(crate::style::Outcome::Failure(crate::screen::Fault::User)),
        fallback.text(),
        p.reset,
        safe_msg.as_str()
    );
    crate::style::gutter(&body)
}

/// Extract the first non-blank line from a compiler diagnostic, capped at
/// 120 characters, for inclusion in the build-failed banner.
fn first_error_line(msg: &str) -> String {
    let stripped = strip_ansi(msg);
    stripped
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .chars()
        .take(120)
        .collect()
}

/// Remove ANSI escape sequences from `s`. Cargo forces coloured, progress-bar
/// stderr when the watch's terminal is a TTY, so a build-failure excerpt arrives
/// laced with CSI sequences (`ESC [ … m`) and other escapes. Dropping them keeps
/// the browser build-status banner readable and free of terminal control codes.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        // An escape introduces a control sequence. A CSI (`ESC [`) runs until a
        // final byte in 0x40..=0x7e; any other escape consumes just its single
        // following byte. Either way the escape itself is dropped.
        if chars.next() == Some('[') {
            for seq in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&seq) {
                    break;
                }
            }
        }
    }
    out
}

/// POST `{ok, error}` to the child's dev-only `/_ipe/watch/status` endpoint.
///
/// Best-effort: silently ignores all errors. The child may not be running yet,
/// or the endpoint may not be mounted (non-web app, banner disabled, etc.) —
/// all of those are fine. A short connect+read timeout keeps a dead app from
/// stalling the watch loop.
/// The port the app that actually serves the browser is listening on — the
/// target for a build-status POST.
///
/// Under blue-green (default) the user-facing `port` is held by the front proxy
/// and the live app runs behind it on an internal loopback port, so a status
/// POST to `port` would hit the proxy (which 502s when no upstream is ready yet,
/// so the in-app banner never appears). Route to the proxy's current upstream
/// instead. `None` when no app is up (no upstream, or the internal port is not
/// yet known) — there is then no browser to notify. Direct-bind (no proxy) keeps
/// the app on `port` itself. Only a running child that serves a page mounts the
/// status endpoint, so for any other `running` surface (or none) the token is
/// posted nowhere: the port it would reach is one no watch child listens on.
fn app_status_port(
    running: Option<ChildSurface>,
    proxy: Option<&ipe_watch::DevProxy>,
    port: u16,
) -> Option<u16> {
    if !running.is_some_and(ChildSurface::serves_page) {
        return None;
    }
    proxy.map_or(Some(port), |p| match p.current_upstream() {
        0 => None,
        up => Some(up),
    })
}

fn post_watch_status(port: u16, token: &str, ok: bool, error: &str) {
    let _ = post_to_watch_status(port, token, &watch_status_body(ok, error));
}

/// Serialise the `{ok, error}` watch-status body. `serde_json` escapes every
/// control char below 0x20 as `\u00XX`, so a compiler excerpt carrying carriage
/// returns or ANSI escapes still yields RFC 8259-valid JSON the server can
/// parse — hand-rolled backslash/quote escaping alone left those unescaped and
/// the server rejected the body.
fn watch_status_body(ok: bool, error: &str) -> String {
    let value = if ok {
        serde_json::json!({ "ok": true })
    } else {
        serde_json::json!({ "ok": false, "error": error })
    };
    value.to_string()
}

/// Tell the running app a rebuild has started, so it shows a soft-yellow
/// "Recompiling app" banner during the otherwise-silent cargo build (the ok /
/// error result follows when the build settles). Best-effort, like every other
/// dev-endpoint POST.
fn post_watch_recompiling(port: u16, token: &str) {
    let _ = post_to_watch_status(port, token, r#"{"ok":false,"phase":"recompiling"}"#);
}

/// Send one raw HTTP/1.1 POST to `/_ipe/watch/status`. Returns `Ok(())` when
/// the server replied (any status); any I/O failure is silently discarded by
/// the caller. Mirrors the structure of `post_hot_appearance`.
fn post_to_watch_status(port: u16, token: &str, body: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::net::TcpStream;
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))?;
    stream.set_write_timeout(Some(Duration::from_millis(1500)))?;
    let req = format!(
        "POST /_ipe/watch/status HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         X-Ipe-Hot-Token: {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\r\n{body}",
        len = body.len(),
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    Ok(())
}

/// The `memory`-store warning: called once, at watch startup, so it is
/// printed exactly once per session rather than on every rebuild.
///
/// # Errors
/// Never — this only ever prints; it returns nothing failable, kept as a
/// plain function (not `Result`) so call sites don't need to thread an
/// unused error channel.
fn warn_if_memory_store() {
    if ipe_runtime_rust::env_registry::web::WEB_STORE
        .entry()
        .raw()
        .as_deref()
        == Ok("memory")
    {
        emit_watch_line(
            &crate::style::TerminalSafe::sanitize(&format!(
                "[ipe dev watch] warning: {store}=memory is set — session state will NOT \
                 survive a watch-triggered restart. Unset it (watch defaults to a file-backed \
                 store) or set {store}=file explicitly to keep your session across rebuilds.",
                store = ipe_runtime_rust::env_registry::web::WEB_STORE.name()
            )),
            WatchRole::Info,
        );
    }
}

/// The surface of the child running after an apply of `applied` left
/// `outcome`, given the surface `prior` that ran before it.
const fn surface_after(
    outcome: &ipe_watch::RestartOutcome,
    prior: Option<ChildSurface>,
    applied: ChildSurface,
) -> Option<ChildSurface> {
    match outcome {
        ipe_watch::RestartOutcome::Spawned
        | ipe_watch::RestartOutcome::Restarted
        | ipe_watch::RestartOutcome::UnchangedBinary => Some(applied),
        ipe_watch::RestartOutcome::RespawnedLastGood { .. } => prior,
        ipe_watch::RestartOutcome::NothingRunning { .. }
        | ipe_watch::RestartOutcome::Exited { .. } => None,
    }
}

/// Where an engaged proxy forwards after a stop-first apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpstreamRoute {
    /// The running child is unchanged; so is its upstream.
    Keep,
    /// The child now running listens here.
    To(u16),
    /// No child listens: the proxy answers 502 rather than forward to a port
    /// the stopped child released and any local process could bind.
    Nothing,
}

/// The upstream a stop-first apply leaves behind an engaged proxy. Every
/// outcome that stopped the old child either names the port the live child
/// passed readiness on or routes nothing; an unchanged binary keeps its port,
/// never the fresh one this generation allocated and nobody bound.
const fn stop_first_upstream(
    outcome: &ipe_watch::RestartOutcome,
    readiness: ipe_watch::ReadinessCheck,
) -> UpstreamRoute {
    match outcome {
        ipe_watch::RestartOutcome::UnchangedBinary => UpstreamRoute::Keep,
        ipe_watch::RestartOutcome::Spawned
        | ipe_watch::RestartOutcome::Restarted
        | ipe_watch::RestartOutcome::RespawnedLastGood { .. } => match readiness {
            ipe_watch::ReadinessCheck::HttpReadyz { port }
            | ipe_watch::ReadinessCheck::TcpConnect { port } => UpstreamRoute::To(port),
            ipe_watch::ReadinessCheck::AliveGrace { .. } => UpstreamRoute::Nothing,
        },
        ipe_watch::RestartOutcome::NothingRunning { .. }
        | ipe_watch::RestartOutcome::Exited { .. } => UpstreamRoute::Nothing,
    }
}

/// Reap the running dev child if it exited on its own, and decide every consequence of that exit.
///
/// Whatever the child's surface, its exit leaves the supervisor holding its
/// binary as the last good one, releases the terminal when the child owned it,
/// leaves no running surface for a status post or an appearance route to
/// reach, and routes an engaged proxy to nothing, so the port the child
/// released is never an upstream any local process could bind.
fn after_child_exit<R: TerminalRestore>(
    lease: &TerminalLease<R>,
    supervisor: &mut ipe_watch::SupervisorState,
    running_surface: &mut Option<ChildSurface>,
    proxy: Option<&ipe_watch::DevProxy>,
) -> Option<ChildExit> {
    let exit = lease.reap_exited_child(supervisor)?;
    *running_surface = None;
    if let Some(proxy) = proxy {
        proxy.set_upstream(0);
    }
    Some(exit)
}

/// Whether a restart outcome left an app actually serving — the two outcomes
/// that bring a binary up (a fresh spawn, a reload). The last-good-fallback and
/// nothing-running outcomes did NOT start the new binary, so they must not
/// trigger the first-run URL announcement.
const fn outcome_is_running(outcome: &ipe_watch::RestartOutcome) -> bool {
    matches!(
        outcome,
        ipe_watch::RestartOutcome::Spawned
            | ipe_watch::RestartOutcome::Restarted
            | ipe_watch::RestartOutcome::UnchangedBinary
    )
}

/// The prominent open-URL block shown once the first web app is up: a framed,
/// guttered, soft-green line naming the address to open. Coloured when stderr is
/// a colour terminal, plain otherwise.
fn open_url_block(port: u16) -> String {
    let p = crate::style::Palette::for_stream(&stderr_stream());
    let body = format!(
        "{g}➜  Open{r}   {g}http://localhost:{port}{r}",
        g = p.green,
        r = p.reset,
    );
    crate::style::frame(&crate::style::gutter(&body))
}

fn report_restart_outcome(outcome: &ipe_watch::RestartOutcome, quiet: bool) {
    match outcome {
        ipe_watch::RestartOutcome::Spawned => {
            if !quiet {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize("[ipe dev watch] app started"),
                    WatchRole::Success,
                );
            }
        }
        ipe_watch::RestartOutcome::UnchangedBinary => {}
        ipe_watch::RestartOutcome::Restarted => {
            if !quiet {
                emit_watch_line(
                    &crate::style::TerminalSafe::sanitize("[ipe dev watch] app reloaded"),
                    WatchRole::Success,
                );
            }
        }
        ipe_watch::RestartOutcome::RespawnedLastGood { broken } => emit_watch_line(
            &crate::style::TerminalSafe::sanitize(&format!(
                "[ipe dev watch] new binary failed its readiness probe ({}); kept the previous \
                     last-good binary running instead",
                broken.display()
            )),
            WatchRole::Failure,
        ),
        ipe_watch::RestartOutcome::NothingRunning {
            broken,
            last_good_error,
        } => {
            emit_watch_line(
                &crate::style::TerminalSafe::sanitize(&format!(
                    "[ipe dev watch] new binary failed its readiness probe ({}); no previous \
                         last-good binary could be brought up{}",
                    broken.display(),
                    last_good_error
                        .as_ref()
                        .map_or_else(String::new, |e| format!(" ({e})"))
                )),
                WatchRole::Failure,
            );
        }
        ipe_watch::RestartOutcome::Exited { status } => emit_watch_line(
            &crate::style::TerminalSafe::sanitize(&app_exited_line(*status)),
            WatchRole::Info,
        ),
    }
}

/// Project a [`ipe_watch::RestartOutcome`] down to the `Clone`-able
/// [`RestartOutcomeKind`] tests observe via [`WatchEvent::Restarted`].
const fn restart_outcome_kind(outcome: &ipe_watch::RestartOutcome) -> RestartOutcomeKind {
    match outcome {
        ipe_watch::RestartOutcome::Spawned => RestartOutcomeKind::Spawned,
        ipe_watch::RestartOutcome::UnchangedBinary => RestartOutcomeKind::UnchangedBinary,
        ipe_watch::RestartOutcome::Restarted => RestartOutcomeKind::Restarted,
        ipe_watch::RestartOutcome::RespawnedLastGood { .. } => {
            RestartOutcomeKind::RespawnedLastGood
        }
        ipe_watch::RestartOutcome::NothingRunning { .. } => RestartOutcomeKind::NothingRunning,
        ipe_watch::RestartOutcome::Exited { .. } => RestartOutcomeKind::Exited,
    }
}

/// The build-acceleration strategy for one watch-mode `cargo build`, chosen from
/// the target's warmth.
///
/// sccache and rustc-incremental are mutually exclusive (sccache refuses to cache
/// an incremental crate) and they accelerate opposite halves of the loop: sccache
/// caches whole *dependency* crates in a shared store — its win is the one-time
/// cold compile of the registry deps the emitted app links; incremental caches at
/// codegen-unit granularity within one warm target — its win is the per-edit
/// rebuild of the app crate (the vendored runtime module tree compiled inside it).
/// So the split that matters is *cold deps vs warm app*, not first-run vs later: a
/// target whose deps are not yet built compiles under sccache, and every warm
/// rebuild after that uses incremental. A machine-level
/// `build.rustc-wrapper = "sccache"` + `build.incremental = false` would otherwise
/// force every rebuild to re-codegen the whole app from scratch; the warm path
/// overrides it in THIS child only.
///
/// Behaviour-identical either way — incremental changes codegen partitioning, not
/// program semantics (enforced by the clean-vs-incremental parity gate) — and
/// scoped to the watch child: `ipe dev build` (release / clean / CI) never calls this.
pub(crate) enum BuildAccel {
    /// Explicit opt-out ([`ipe_env::registry::WATCH_NO_INCREMENTAL`]): leave the machine's build
    /// configuration untouched for the emitted-app rebuild.
    MachineDefault,
    /// Cold target — an `sccache` wrapper for a fast one-time dependency compile.
    /// Incremental is off (the two cannot coexist); the payoff is bounded to the
    /// first build on a fresh target.
    ColdSccache(PathBuf),
    /// Warm target — per-crate incremental codegen, sccache taken out of the
    /// picture for this child.
    WarmIncremental,
}

/// Whether a resolved target directory already holds a compiled dependency
/// library (a single `.rlib` under the watch build's `deps` — the registry crates the emitted
/// app links). Fail-safe: any I/O error reads as no-rlib, so the worst case is one
/// extra sccache-mode build, never a wrong-but-fast one. A target is *warm* once
/// it holds one; a fresh (or pruned) target holds none. Pure in its argument:
/// the directory is the session's resolved [`LinkableTargetDir`], the one the
/// build itself is handed.
fn dir_has_dep_rlib(target_dir: &Path) -> bool {
    crate::cargo_step::holds_compiled_deps(&crate::cargo_step::WatchBuild::artifact_dir_in(
        target_dir,
    ))
}

/// Locate an `sccache` executable on `PATH`, if the machine has one. sccache is
/// optional: absent, a cold build simply falls back to the warm/incremental path
/// — correct, only slower for the first compile.
fn find_sccache() -> Option<PathBuf> {
    let path = ipe_env::var_os("PATH")?;
    std::env::split_paths(&path)
        .flat_map(|dir| [dir.join("sccache"), dir.join("sccache.exe")])
        .find(|p| p.is_file())
}

/// Pick the acceleration strategy for the next watch build from the opt-out gate
/// and the target's warmth. A cold target with sccache available builds its deps
/// under sccache; a warm target (or no sccache) uses incremental. Re-evaluated
/// per build, so the cold sccache build's deps make the very next build warm and
/// incremental — the one-time cold→warm transition the design intends.
///
/// The decision is computed at the call site and passed to
/// [`apply_build_accel_env`], keeping the env-to-`Command` mapping a pure function.
fn choose_build_accel(target_dir: &Path, opt_out: bool) -> BuildAccel {
    if opt_out {
        return BuildAccel::MachineDefault;
    }
    match (dir_has_dep_rlib(target_dir), find_sccache()) {
        (false, Some(sccache)) => BuildAccel::ColdSccache(sccache),
        _ => BuildAccel::WarmIncremental,
    }
}

/// Map a [`BuildAccel`] onto a watch child's `cargo build` environment. Pure: the
/// only inputs are the chosen strategy and the command.
pub(crate) fn apply_build_accel_env(cmd: &mut Command, accel: &BuildAccel) {
    match accel {
        BuildAccel::MachineDefault => {}
        BuildAccel::ColdSccache(sccache) => {
            // sccache cannot cache an incremental crate, so incremental is off for
            // this cold build. Wire the wrapper explicitly rather than trust the
            // machine config, so the cold path works with or without a global
            // sccache setting.
            cmd.env("CARGO_INCREMENTAL", "0");
            cmd.env("RUSTC_WRAPPER", sccache);
            cmd.env("RUSTC_WORKSPACE_WRAPPER", "");
        }
        BuildAccel::WarmIncremental => {
            cmd.env("CARGO_INCREMENTAL", "1");
            // Clear BOTH wrapper hooks so a machine-level `rustc-wrapper = "sccache"`
            // (which forces non-incremental) does not defeat the incremental
            // request. Empty string, not `remove_env`: cargo reads the wrapper from
            // its resolved config, so an empty override in the child env is what
            // actually disables it — removing the var alone would let the config win.
            cmd.env("RUSTC_WRAPPER", "");
            cmd.env("RUSTC_WORKSPACE_WRAPPER", "");
        }
    }
}

/// Read a boolean opt-out/opt-in env gate: true when the variable is set to any
/// value other than empty or `0`.
fn env_flag_on(key: ipe_env::registry::EnvKey) -> bool {
    flag_on(key.var())
}

/// Whether a read flag value is on: set to anything other than empty or `0`.
fn flag_on(raw: Result<String, std::env::VarError>) -> bool {
    raw.is_ok_and(|v| !v.is_empty() && v != "0")
}

/// Start one watch rebuild on its own waiter thread, which proves the crate's
/// lock, spawns cargo under `--locked`, and reports completion (or "killed —
/// superseded") through `evt_tx`, tagged with `generation`. Returns a shared
/// handle the orchestrator can supersede from a DIFFERENT thread while the
/// waiter is proving the lock or polling the build — see the module doc's
/// cancellation section.
///
/// The lock proof ([`crate::cargo_step::WatchRequest::lock`]) may reach the
/// registry, so it runs on the waiter, never on the event loop. Proofs run one
/// at a time, so a superseded rebuild's proof ends before the next one touches
/// the same crate, and a rebuild superseded before its spawn never starts cargo.
///
/// The rebuild is held to `wall` from its spawn: still running there, its
/// whole process group is killed and the cycle is reported red with the
/// wall's refusal.
///
/// The returned handle is wrapped in `Arc<Mutex<..>>` rather than handed
/// out as a bare child because BOTH the orchestrator (kill-on-supersede)
/// and this function's own waiter thread (exit detection) need independent
/// access; the waiter deliberately polls for the exit in a short loop
/// rather than a blocking `wait()` so it never holds the lock across a
/// call that could block for the build's entire duration — holding the
/// lock there would make the orchestrator's `.kill()` block on the very
/// wait it's trying to interrupt (a real deadlock this design avoids by
/// construction, not by convention).
///
/// # Errors
/// An I/O error if the waiter thread cannot be started; no cargo has run.
fn spawn_cargo_build(
    cargo_path: &Path,
    krate: crate::DevMarkedCrate<'_>,
    target_dir: &LinkableTargetDir,
    generation: u64,
    evt_tx: mpsc::Sender<OrchestratorEvent>,
    quiet: bool,
    wall: crate::remote_ingest::LocalWall,
) -> std::io::Result<Arc<std::sync::Mutex<CargoChild>>> {
    /// Held across one rebuild's lock proof.
    static LOCK_PROOF: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let accel = choose_build_accel(
        target_dir.path(),
        env_flag_on(ipe_env::registry::WATCH_NO_INCREMENTAL),
    );
    let crate_path = krate.path().to_path_buf();
    let request = crate::cargo_step::WatchBuild {
        cargo: cargo_path,
        krate,
        target_dir,
        accel: &accel,
    }
    .request();
    // Anchor the cargo phase here, lock proof included — the waiter thread
    // reports the elapsed time back through `CargoDone` for `IPE_WATCH_TIMING`.
    let cargo_started = Instant::now();
    let shared = Arc::new(std::sync::Mutex::new(CargoChild {
        child: None,
        superseded: false,
    }));
    let shared_for_waiter = Arc::clone(&shared);

    let waiter = threads::spawn_os(ThreadRole::WatchCargoWaiter, move || {
        let report = |outcome: CargoOutcome| {
            let _ = evt_tx.send(OrchestratorEvent::CargoDone {
                generation,
                outcome,
                cargo: cargo_started.elapsed(),
            });
        };
        // A poisoned lock means the orchestrator thread panicked while holding
        // it; the guard still carries the supersede flag and the child.
        let lock_shared = || {
            shared_for_waiter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        let proven = {
            let _turn = LOCK_PROOF.lock().unwrap_or_else(PoisonError::into_inner);
            if lock_shared().superseded {
                report(CargoOutcome::Killed);
                return;
            }
            request.lock(crate::cargo_step::Verbosity::of_quiet(
                quiet || surface::output_is_held(),
            ))
        };
        let build = match proven {
            Ok(locked) => locked,
            Err(_) if lock_shared().superseded => {
                report(CargoOutcome::Killed);
                return;
            }
            Err(refused) => {
                report(CargoOutcome::Red(CargoRed::Refused(refused)));
                return;
            }
        };
        // The spawn happens under the shared lock, so a supersede either
        // finds the child to kill or keeps it from ever starting.
        let pipes = {
            let mut guard = lock_shared();
            if guard.superseded {
                drop(guard);
                report(CargoOutcome::Killed);
                return;
            }
            match build.spawn() {
                Ok((child, pipes)) => {
                    guard.child = Some(child);
                    pipes
                }
                Err(source) => {
                    drop(guard);
                    report(CargoOutcome::Red(CargoRed::Refused(CliError::Io {
                        role: crate::PathRole::BuildOutput,
                        path: crate_path.clone(),
                        source,
                    })));
                    return;
                }
            }
        };
        let build_started = Instant::now();
        // Both pipes drain on threads scoped to this waiter while it polls, so
        // the drains end with the build and are joined before the event goes out.
        let mut timed_out = false;
        // No stage while a dev child owns the terminal it would draw on.
        let show = !quiet && !surface::output_is_held();
        let wait = || await_rebuild(&shared_for_waiter, build_started, wall, &mut timed_out);
        let drained = pipes.drain_watched(show, wait, |waited| match waited {
            // A superseded build has no outcome to report.
            Some((_, true)) => None,
            Some((status, false)) if status.success() => Some(Ok(())),
            _ => Some(Err(crate::screen::Fault::User)),
        });
        let verdict = RebuildEnd {
            timed_out,
            wall,
            waited: drained.waited,
            stdout: drained.stdout,
            stderr: drained.stderr,
        };
        let outcome = verdict.outcome(&crate_path);
        report(outcome);
    });
    // The lock proof and the spawn belong to the waiter, so a refused waiter
    // has started no build to stop.
    waiter?;
    Ok(shared)
}

/// Poll the rebuild in `shared` until it exits, killing its process group once
/// it has run for `wall` and recording that in `timed_out`.
///
/// The exit status is paired with whether the build was superseded; `None`
/// means no exit was observed. The lock is released between polls, so a
/// supersede is never held off by the wait.
fn await_rebuild(
    shared: &std::sync::Mutex<CargoChild>,
    build_started: Instant,
    wall: crate::remote_ingest::LocalWall,
    timed_out: &mut bool,
) -> Option<(std::process::ExitStatus, bool)> {
    loop {
        let mut guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
        let superseded = guard.superseded;
        let child = guard.child.as_mut()?;
        match child.exited() {
            Ok(true) => return child.reap().ok().map(|status| (status, superseded)),
            Ok(false) => {}
            // A persistent read error can never resolve by retrying, so the
            // build is stopped rather than polled forever.
            Err(_) => {
                child.kill();
                let _ = child.finish();
                return None;
            }
        }
        if !*timed_out && !superseded && build_started.elapsed() >= wall.limit().get() {
            *timed_out = true;
            child.kill();
        }
        drop(guard);
        thread::sleep(crate::cargo_step::BUILD_POLL);
    }
}

/// Everything a finished rebuild left behind.
struct RebuildEnd {
    /// The build was stopped at its wall.
    timed_out: bool,
    wall: crate::remote_ingest::LocalWall,
    /// The exit status and whether the build was superseded, when observed.
    waited: Option<(std::process::ExitStatus, bool)>,
    stdout: crate::cargo_step::Drain,
    stderr: crate::cargo_step::Drain,
}

impl RebuildEnd {
    /// The cycle's outcome for the crate built at `crate_path`.
    fn outcome(self, crate_path: &Path) -> CargoOutcome {
        let out_buf = self.stdout.text;
        let err_buf = self.stderr.text;
        match (self.waited, self.stdout.error) {
            _ if self.timed_out => {
                CargoOutcome::Red(CargoRed::Refused(CliError::CargoBuildTimedOut {
                    wall: self.wall,
                }))
            }
            (None, _) => CargoOutcome::Red(CargoRed::ExitUnobserved),
            // A refused artifact stream (past its ceiling, not UTF-8, or a
            // read error) is never searched for an executable.
            (Some((status, _)), Some(source)) if status.success() => {
                CargoOutcome::Red(CargoRed::Refused(CliError::Io {
                    role: crate::PathRole::BuildOutput,
                    path: crate_path.to_path_buf(),
                    source,
                }))
            }
            (Some((status, _)), None) if status.success() => find_executable_path(&out_buf).map_or(
                CargoOutcome::Red(CargoRed::NoExecutable),
                CargoOutcome::Green,
            ),
            (Some((_, true)), _) => CargoOutcome::Killed,
            // Classified exactly as a one-shot build's failure is, so a link
            // input the host linker cannot open reaches the screen as the
            // environment fault it is.
            (Some((status, false)), _) => {
                CargoOutcome::Red(CargoRed::Refused(crate::cargo_step::emitted_build_failed(
                    "the watch rebuild",
                    status.code().unwrap_or(1),
                    &out_buf,
                    &err_buf,
                    None,
                )))
            }
        }
    }
}

/// Parse `cargo build --message-format=json`'s stdout for the produced
/// `executable` artifact path. Mirrors `oracle::build_rust_binary`'s own
/// parsing (that crate stays a dev-dependency only — see `Cargo.toml`'s own
/// note — so this is a small, independent re-implementation rather than a
/// production dependency on a test-utility crate).
fn find_executable_path(cargo_json_stdout: &str) -> Option<PathBuf> {
    for line in cargo_json_stdout.lines() {
        let value: serde_json::Value = serde_json::from_str(line).ok()?;
        if value.get("reason").and_then(serde_json::Value::as_str) == Some("compiler-artifact")
            && let Some(exe) = value.get("executable").and_then(serde_json::Value::as_str)
        {
            return Some(PathBuf::from(exe));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        AppearanceRoute, BuildAccel, ChildSurface, Command, Duration, FallbackNote,
        OrchestratorEvent, RESOLVE_RETRY_DELAY, RebuildTimings, UpstreamRoute, WatchRole,
        WatchStoreRefusal, app_status_port, apply_build_accel_env, child_env, choose_build_accel,
        compile_failed_frame, dir_has_dep_rlib, emitted_binds_http, entry_shape, first_error_line,
        flag_on, mint_hot_token, mpsc, prove_green_crate, push_control_appearance,
        resolve_project_sources, schedule_resolve_retry, send_control_frame, stop_first_upstream,
        strip_ansi, surface_after, watch_emit_settings, watch_line, watch_runtime_dep,
        watch_status_body, watch_store_path,
    };
    use super::{
        BuildHealth, RestartOutcomeKind, WatchEvent, hot_swap_line, outcome_is_running,
        restart_outcome_kind, watch_line_in,
    };
    #[cfg(unix)]
    use super::{
        EventWait, Received, after_child_exit, child_command, event_wait, failure_fallback,
        next_event, spawn_command, watch_runtime_dep_under,
    };
    use crate::delivery::Shape;
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    /// A watch session follows its runtime emit model.
    ///
    /// A vendored session names no runtime dependency and refuses the
    /// debugger; a linked one names the embedded runtime's content.
    #[test]
    fn a_watch_session_follows_its_runtime_emit_model() {
        let session = |runtime_emit, debugger| {
            let mut opts = super::WatchOptions::new(
                PathBuf::from("Main.ipe"),
                PathBuf::from("out"),
                crate::runtime_embed::RuntimeSource::Embedded,
            );
            opts.runtime_emit = runtime_emit;
            opts.debugger = debugger;
            watch_runtime_dep(&opts, crate::runtime_embed::BundleRole::Scratch)
        };
        assert!(matches!(
            session(crate::RuntimeEmit::Vendored, false),
            Ok(None)
        ));
        assert!(matches!(
            session(crate::RuntimeEmit::Vendored, true),
            Err(crate::CliError::Usage(_))
        ));
        assert!(matches!(
            session(crate::RuntimeEmit::Linked, false),
            Ok(Some(_))
        ));
    }

    /// A watch rebuild places the runtime exactly as `ipe dev build` does, and
    /// proves the shared directory again on every rebuild: one tampered between
    /// two rebuilds is replaced before the second links it.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // a failed scratch setup is the test failure
    fn a_watch_rebuild_places_the_runtime_as_a_one_shot_build_does() {
        let home = ipe_test_temp::temp_root()
            .join(format!("ipe_watch_runtime_dep_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).expect("create home");
        let mut opts = super::WatchOptions::new(
            PathBuf::from("Main.ipe"),
            PathBuf::from("out"),
            crate::runtime_embed::RuntimeSource::Embedded,
        );
        opts.runtime_emit = crate::RuntimeEmit::Linked;
        let watched = || {
            watch_runtime_dep_under(&opts, crate::runtime_embed::BundleRole::Out, || {
                Some(home.clone())
            })
            .expect("the watched placement")
            .expect("a linked emit names its runtime")
        };
        let one_shot = crate::driver::linked_runtime_dep_under(
            &crate::runtime_embed::RuntimeSource::Embedded,
            crate::runtime_embed::BundleRole::Out,
            ipe_backend_rust::BuildIntent::Development,
            &crate::BuildOptions {
                runtime_emit: crate::RuntimeEmit::Linked,
                ..crate::BuildOptions::default()
            },
            || Some(home.clone()),
        )
        .expect("the one-shot placement")
        .expect("a linked emit names its runtime");
        let first = watched();
        let shared = PathBuf::from(first.placement.manifest_path());
        let source = shared.join("src").join("mod.rs");
        let tampered = std::fs::write(&source, "// tampered\n");
        let second = watched();
        let reread = std::fs::read_to_string(&source);
        let _ = std::fs::remove_dir_all(&home);
        assert!(
            shared.starts_with(home.join("runtime")),
            "a watch rebuild links the shared runtime, got {first:?}"
        );
        assert_eq!(first, one_shot, "watch and build name different runtimes");
        tampered.expect("tamper with the shared source");
        assert_eq!(second, first, "the replaced directory keeps its path");
        assert_ne!(
            reread.expect("reread the shared source"),
            "// tampered\n",
            "a tampered shared runtime is linked unproven"
        );
    }

    /// A project whose `Main` imports `Lib` of the `depPath` library `s-lib` at `s-lib/`, beside a decoy outside its `src/`.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // test fixture: a failed fixture IS the failure
    fn path_dependency_fixture() -> (crate::RootFixture, PathBuf) {
        let manifest = "module Package exposing (package)\n\npackage =\n    \
                        { name = \"s-lib\", exposedModules = [ \"Lib\" ] }\n";
        let tree = crate::project_root::SourceTree::main(
            "module Main exposing (main)\n\nimport Lib\n\nmain =\n    Lib.x\n",
        )
        .file("s-lib/package.ipe", manifest.as_bytes())
        .file(
            "s-lib/src/Lib.ipe",
            b"module Lib exposing (x)\n\nx =\n    1\n",
        )
        .file("s-lib/notes.ipe", b"module Notes exposing (n)\n")
        .field("dependencies = [ depPath \"s-lib\" \"s-lib\" ]");
        let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
        let lib = std::fs::canonicalize(fixture.path().join("s-lib")).expect("canonical library");
        (fixture, lib)
    }

    /// The resolved project of `fixture`.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // test fixture: a failed resolve IS the failure
    fn resolved(fixture: &crate::RootFixture) -> super::ResolvedProject {
        let root = crate::project_root::ProjectRoot::resolve(crate::project_root::RootArg::at(
            fixture.path(),
        ))
        .expect("root");
        resolve_project_sources(root).expect("resolved")
    }

    /// A watch scope follows each `depPath` library the project compiles.
    ///
    /// An edit to a library module or manifest is relevant, a library file
    /// outside its `src/` is not, and the library's modules count toward the
    /// watch bound.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed scope IS the failure
    fn a_watch_scope_follows_a_path_dependency() {
        let (fixture, lib) = path_dependency_fixture();
        let resolved = resolved(&fixture);
        assert_eq!(resolved.scope.libraries.len(), 1);
        let scope = resolved.scope.build().expect("scope");
        assert!(scope.is_relevant(&lib.join("src").join("Lib.ipe")));
        assert!(scope.is_relevant(&lib.join("package.ipe")));
        assert!(!scope.is_relevant(&lib.join("notes.ipe")));
        assert_eq!(scope.file_count(), 2);
    }

    /// An OS watcher recording what it is asked to watch, refusing `refuse`.
    #[cfg(unix)]
    #[derive(Default)]
    struct RecordingWatcher {
        watched: Vec<PathBuf>,
        unwatched: Vec<PathBuf>,
        refuse: Option<PathBuf>,
    }

    #[cfg(unix)]
    impl notify::Watcher for RecordingWatcher {
        fn new<F: notify::EventHandler>(_: F, _: notify::Config) -> notify::Result<Self> {
            Ok(Self::default())
        }

        fn watch(&mut self, path: &Path, _: notify::RecursiveMode) -> notify::Result<()> {
            if self.refuse.as_deref() == Some(path) {
                return Err(notify::Error::path_not_found());
            }
            self.watched.push(path.to_path_buf());
            Ok(())
        }

        fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
            self.unwatched.push(path.to_path_buf());
            Ok(())
        }

        fn kind() -> notify::WatcherKind {
            notify::WatcherKind::NullWatcher
        }
    }

    /// A rescope onto a newly declared library watches its manifest and `src/` and swaps the live scope.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed scope IS the failure
    fn a_rescope_watches_a_newly_declared_library() {
        let (fixture, lib) = path_dependency_fixture();
        let next = resolved(&fixture).scope;
        let mut current = super::ScopeSpec {
            libraries: Vec::new(),
            ..next.clone()
        };
        let shared = std::sync::RwLock::new(current.build().expect("scope"));
        let notes = lib.join("notes.ipe");
        assert!(shared.read().expect("scope lock").is_relevant(&notes));
        let mut watcher = RecordingWatcher::default();
        super::rescope(&mut watcher, &shared, &mut current, &next).expect("rescope");
        assert_eq!(current, next);
        assert_eq!(
            watcher.watched,
            vec![lib.join("package.ipe"), lib.join("src")]
        );
        assert!(watcher.unwatched.is_empty());
        assert!(!shared.read().expect("scope lock").is_relevant(&notes));
        super::rescope(&mut watcher, &shared, &mut current, &next).expect("unchanged rescope");
        assert_eq!(
            watcher.watched.len(),
            2,
            "an unchanged spec watches nothing again"
        );
    }

    /// A refused rescope keeps the old scope and spec: a missing library, or a library root the OS refuses.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed scope IS the failure
    fn a_refused_rescope_keeps_the_old_scope() {
        let (fixture, lib) = path_dependency_fixture();
        let next = resolved(&fixture).scope;
        let old = super::ScopeSpec {
            libraries: Vec::new(),
            ..next.clone()
        };
        let notes = lib.join("notes.ipe");

        let mut current = old.clone();
        let shared = std::sync::RwLock::new(current.build().expect("scope"));
        let missing = super::ScopeSpec {
            libraries: vec![lib.with_file_name("absent-lib")],
            ..next.clone()
        };
        let mut watcher = RecordingWatcher::default();
        let refused = super::rescope(&mut watcher, &shared, &mut current, &missing);
        assert!(matches!(refused, Err(crate::CliError::ProjectRefused(_))));
        assert_eq!(current, old);
        assert!(watcher.watched.is_empty());
        assert!(shared.read().expect("scope lock").is_relevant(&notes));

        let mut watcher = RecordingWatcher {
            refuse: Some(lib.join("src")),
            ..RecordingWatcher::default()
        };
        let refused = super::rescope(&mut watcher, &shared, &mut current, &next);
        assert!(matches!(refused, Err(crate::CliError::ProjectRefused(_))));
        assert_eq!(current, old);
        assert_eq!(
            watcher.unwatched, watcher.watched,
            "a root added before the refusal is dropped"
        );
        assert!(shared.read().expect("scope lock").is_relevant(&notes));
    }

    /// A watch rebuild names its crate by the project's identity, exactly as a
    /// cold build of the same project does.
    #[test]
    fn watch_name_matches_build() {
        let fixture = crate::RootFixture::main("module Main exposing (main)\n\nmain =\n    1\n")
            .expect("fixture");
        let root = crate::project_root::ProjectRoot::resolve(crate::project_root::RootArg::at(
            fixture.path(),
        ))
        .expect("root");
        let resolved = resolve_project_sources(root).expect("resolved");
        let settings = watch_emit_settings(&resolved, false, false, crate::RuntimeEmit::Linked);
        let canonical = std::fs::canonicalize(fixture.path()).expect("canonical");
        let expected = ipe_backend_rust::crate_identity(
            &ipe_backend_rust::sanitize_cargo_name(fixture.root().manifest().name.as_str()),
            &canonical,
        );
        assert_eq!(settings.crate_name.as_str(), expected.as_str());
        assert_ne!(
            settings.crate_name.as_str(),
            ipe_backend_rust::sanitize_cargo_name(fixture.root().manifest().name.as_str()),
            "the friendly name alone would share a cargo slot across projects"
        );
        assert_eq!(
            settings.host,
            ipe_backend_rust::EmitHost::Served(ipe_backend_rust::ServedInstall::Off)
        );
    }

    /// T16: a watch cycle shows its trusted-frames notice only once its
    /// compile is green; a red compile (the refused frame list among them)
    /// or a cancelled one shows nothing.
    #[test]
    #[allow(clippy::panic)] // a malformed fixture origin is a test bug
    fn the_frame_notice_waits_for_a_green_compile() {
        use ipe_runtime_rust::encoding::{FrameOriginEntries, FrameOriginEntry};
        let Ok(entry) = FrameOriginEntry::parse("https://player.example") else {
            panic!("a frame origin");
        };
        let Ok(entries) = FrameOriginEntries::new([entry]) else {
            panic!("a frame list");
        };
        let reach = crate::frame_reach::FrameReach::of(&entries);
        assert!(reach.is_some());
        let green = super::CompileOutcome::Green {
            emitted: std::sync::Arc::new(emitted_with_main("")),
            shape: Shape::Script,
        };
        assert_eq!(super::reach_after(&green, reach.clone()), reach);
        let red = super::CompileOutcome::Red("refused".to_owned());
        assert_eq!(super::reach_after(&red, reach.clone()), None);
        assert_eq!(
            super::reach_after(&super::CompileOutcome::Cancelled, reach),
            None
        );
    }

    /// Build an `EmittedProject` whose `src/main.rs` carries `main_rs`, so the
    /// HTTP-detection predicates can be tested on their real scan surface without
    /// running the emitter.
    fn emitted_with_main(main_rs: &str) -> ipe_backend::EmittedProject {
        let mut files = std::collections::BTreeMap::new();
        let rel = ipe_backend::RelPath::new("src/main.rs").expect("valid rel path");
        files.insert(rel, main_rs.to_owned());
        ipe_backend::EmittedProject {
            files,
            cargo_toml: String::new(),
            uses_webview: false,
            links_web_runtime: false,
            assets: std::collections::BTreeMap::new(),
        }
    }

    /// Build a MULTI-MODULE `EmittedProject`: `src/main.rs` is only the generic
    /// `ipe_main()` shim (no runtime entry call) and the real entry call lives in
    /// a module file, exactly as the emitter lays out a multi-file project.
    fn emitted_with_module_entry(module_rs: &str) -> ipe_backend::EmittedProject {
        let mut files = std::collections::BTreeMap::new();
        files.insert(
            ipe_backend::RelPath::new("src/main.rs").expect("valid rel path"),
            "fn main() { run_blocking_entry(ipe_main); }".to_owned(),
        );
        files.insert(
            ipe_backend::RelPath::new("src/ipe_mods/ipe_mod_main.rs").expect("valid rel path"),
            module_rs.to_owned(),
        );
        ipe_backend::EmittedProject {
            files,
            cargo_toml: String::new(),
            uses_webview: false,
            links_web_runtime: false,
            assets: std::collections::BTreeMap::new(),
        }
    }

    /// A live web app emits `web_app`: it is an HTTP binder, and with the web
    /// shape it is a [`ChildSurface::WebApp`].
    #[test]
    fn web_app_emit_binds_http() {
        let p = emitted_with_main("fn main() { ipe_runtime::web::web_app(a, b, c, d, e); }");
        assert!(emitted_binds_http(&p), "web_app must be an HTTP binder");
        assert_eq!(
            ChildSurface::of(Shape::Web, emitted_binds_http(&p)),
            ChildSurface::WebApp
        );
    }

    /// A MULTI-MODULE web app emits its `web_app` entry into
    /// `src/ipe_mods/ipe_mod_main.rs`, not `src/main.rs` (a bare shim): the
    /// listener detector scans the whole emitted surface, so the blue-green proxy
    /// still engages and appearance edits still ride the hot POST.
    #[test]
    fn multi_module_web_entry_is_detected_outside_main_rs() {
        let p = emitted_with_module_entry(
            "pub fn ipe_main() -> _ { ipe_runtime::tea::WebApp(ipe_runtime::web::web_app(a,b,c,d,e)) }",
        );
        assert!(
            emitted_binds_http(&p),
            "a web_app entry in a module file must still engage the blue-green proxy"
        );
        assert_eq!(
            ChildSurface::of(Shape::Web, emitted_binds_http(&p)).appearance_route(),
            AppearanceRoute::WebPost,
            "a multi-module web app must route appearance edits to the hot POST, not a rebuild"
        );
    }

    /// The shape a watch generation runs is the one its entry's `main` pins,
    /// read from the compiled sources: a tui entry is a terminal surface, and an
    /// entry the sources lack pins none (a script).
    #[test]
    fn a_generation_takes_the_shape_its_entry_pins() {
        let entry = vec!["Main".to_owned()];
        let mut sources = std::collections::BTreeMap::new();
        sources.insert(
            entry.clone(),
            (
                PathBuf::from("Main.ipe"),
                "module Main exposing (main)\n\nimport Ipe.Tea.Tui as Tui\n\nmain =\n    Tui.tea { init = init, update = update, view = view, subscriptions = subscriptions }\n"
                    .to_owned(),
            ),
        );
        assert_eq!(entry_shape(&sources, &entry), Shape::Tui);
        assert_eq!(
            ChildSurface::of(entry_shape(&sources, &entry), false).appearance_route(),
            AppearanceRoute::ControlSocket,
            "a tui app routes appearance edits over the control socket"
        );
        assert_eq!(
            entry_shape(&sources, &["Other".to_owned()]),
            Shape::Script,
            "an entry missing from the sources pins no shape"
        );
    }

    /// An `Ipe.Http.Server` emits `server_listen`: an HTTP binder, so a script
    /// that listens is an [`ChildSurface::HttpListener`] — proxied, probed by
    /// `TcpConnect`, not readyz.
    #[test]
    fn server_listen_emit_binds_http_but_is_not_web() {
        let p = emitted_with_main("fn main() { ipe_runtime::server::server_listen(8000i64, rs); }");
        assert!(
            emitted_binds_http(&p),
            "server_listen must engage the HTTP proxy"
        );
        let surface = ChildSurface::of(Shape::Script, emitted_binds_http(&p));
        assert_eq!(surface, ChildSurface::HttpListener);
        assert!(matches!(
            surface.readiness(8000),
            ipe_watch::ReadinessCheck::TcpConnect { port: 8000 }
        ));
    }

    /// Prove the refusal: detection matches the FULLY-QUALIFIED emitted call, so
    /// a user-defined `serverListen` function (emitted `server_listen`) or the
    /// bare token in a string literal is NOT mistaken for a first-party HTTP
    /// bind — no spurious proxy engagement (which would revive the 502).
    #[test]
    fn unqualified_server_listen_token_does_not_engage_proxy() {
        let user_fn = emitted_with_main(
            "fn server_listen(x: i64) -> i64 { x } fn main() { let _ = server_listen(1i64); }",
        );
        assert!(
            !emitted_binds_http(&user_fn),
            "a user function named server_listen (no ipe_runtime::server:: path) must NOT engage \
             the proxy"
        );
        let string_literal =
            emitted_with_main("fn main() { let _ = \"server_listen is just text here\"; }");
        assert!(
            !emitted_binds_http(&string_literal),
            "the bare token in a string literal must NOT engage the proxy"
        );
    }

    /// A CLI/TUI/worker or a third-party/non-HTTP server emits neither
    /// entrypoint: no proxy engages and watch takes the direct-restart path.
    #[test]
    fn non_http_emit_binds_no_first_party_listener() {
        let p = emitted_with_main("fn main() { ipe_runtime::cli::run(update, view); }");
        assert!(
            !emitted_binds_http(&p),
            "a non-HTTP program must NOT engage the proxy — no spurious port bind"
        );
        let tui = emitted_with_main(
            "fn main() { ipe_runtime::tea::TuiApp(ipe_runtime::tui::tui_app_ui(a,b,c,d)); }",
        );
        assert!(
            !emitted_binds_http(&tui),
            "a tui app binds no HTTP listener"
        );
    }

    /// Every surface decides every contract, as the table pins it: stdin,
    /// readiness, start order, terminal hand-over and appearance route.
    ///
    /// Only a terminal surface takes the control socket and only the web app
    /// the hot POST; every other surface rebuilds, so no surface silently
    /// skips an appearance edit.
    #[test]
    fn every_surface_decides_every_contract() {
        use super::surface::{ALIVE_GRACE, ChildStdin, Listener, StartOrder, TerminalHandOver};
        use ipe_watch::ReadinessCheck;
        let grace = ReadinessCheck::AliveGrace { grace: ALIVE_GRACE };
        let tcp = ReadinessCheck::TcpConnect { port: 7 };
        let table = [
            (
                ChildSurface::WebApp,
                ChildStdin::Null,
                ReadinessCheck::HttpReadyz { port: 7 },
                StartOrder::Overlap,
                TerminalHandOver::None,
                AppearanceRoute::WebPost,
            ),
            (
                ChildSurface::HttpListener,
                ChildStdin::Null,
                tcp,
                StartOrder::Overlap,
                TerminalHandOver::None,
                AppearanceRoute::Rebuild,
            ),
            (
                ChildSurface::Terminal {
                    listener: Listener::None,
                },
                ChildStdin::Inherit,
                grace,
                StartOrder::StopFirst,
                TerminalHandOver::Owns,
                AppearanceRoute::ControlSocket,
            ),
            (
                ChildSurface::Terminal {
                    listener: Listener::Tcp,
                },
                ChildStdin::Inherit,
                tcp,
                StartOrder::StopFirst,
                TerminalHandOver::Owns,
                AppearanceRoute::ControlSocket,
            ),
            (
                ChildSurface::Line,
                ChildStdin::Inherit,
                grace,
                StartOrder::StopFirst,
                TerminalHandOver::Owns,
                AppearanceRoute::Rebuild,
            ),
            (
                ChildSurface::Worker,
                ChildStdin::Null,
                grace,
                StartOrder::StopFirst,
                TerminalHandOver::None,
                AppearanceRoute::Rebuild,
            ),
            (
                ChildSurface::Script,
                ChildStdin::Inherit,
                grace,
                StartOrder::StopFirst,
                TerminalHandOver::None,
                AppearanceRoute::Rebuild,
            ),
        ];
        for (surface, stdin, readiness, order, terminal, route) in table {
            assert_eq!(surface.stdin(), stdin, "{surface:?} stdin");
            // `ReadinessCheck` carries no equality; its debug form names every field.
            assert_eq!(
                format!("{:?}", surface.readiness(7)),
                format!("{readiness:?}"),
                "{surface:?} readiness"
            );
            assert_eq!(surface.start_order(), order, "{surface:?} start order");
            assert_eq!(surface.terminal(), terminal, "{surface:?} terminal");
            assert_eq!(surface.appearance_route(), route, "{surface:?} route");
        }
    }

    /// The entry's shape and its first-party HTTP listener decide the surface:
    /// a non-web, non-terminal shape that binds HTTP is probed as a listener.
    #[test]
    fn every_shape_takes_one_surface() {
        use super::surface::Listener;
        let shapes = [
            (Shape::Web, false, ChildSurface::WebApp),
            (Shape::Web, true, ChildSurface::WebApp),
            (
                Shape::Tui,
                false,
                ChildSurface::Terminal {
                    listener: Listener::None,
                },
            ),
            (
                Shape::Tui,
                true,
                ChildSurface::Terminal {
                    listener: Listener::Tcp,
                },
            ),
            (Shape::Cli, false, ChildSurface::Line),
            (Shape::Cli, true, ChildSurface::HttpListener),
            (Shape::Worker, false, ChildSurface::Worker),
            (Shape::Worker, true, ChildSurface::HttpListener),
            (Shape::Script, false, ChildSurface::Script),
            (Shape::Script, true, ChildSurface::HttpListener),
        ];
        for (shape, binds_http, surface) in shapes {
            assert_eq!(
                ChildSurface::of(shape, binds_http),
                surface,
                "{shape:?} binds_http={binds_http}"
            );
        }
    }

    /// Prove the refusal: a terminal-owning surface never overlaps its
    /// predecessor, even behind a proxy an earlier generation engaged, so two
    /// children never own the terminal at once; only an overlapping surface
    /// behind an engaged proxy overlaps.
    #[test]
    fn a_terminal_surface_never_overlaps_behind_an_engaged_proxy() {
        use super::surface::{Listener, StartOrder, TerminalHandOver, apply_order};
        let all = [
            ChildSurface::WebApp,
            ChildSurface::HttpListener,
            ChildSurface::Terminal {
                listener: Listener::None,
            },
            ChildSurface::Terminal {
                listener: Listener::Tcp,
            },
            ChildSurface::Line,
            ChildSurface::Worker,
            ChildSurface::Script,
        ];
        for surface in all {
            if surface.terminal() == TerminalHandOver::Owns {
                assert_eq!(
                    apply_order(surface, true),
                    StartOrder::StopFirst,
                    "{surface:?} behind an engaged proxy"
                );
            }
            assert_eq!(
                apply_order(surface, false),
                StartOrder::StopFirst,
                "{surface:?} with no proxy"
            );
        }
        assert_eq!(apply_order(ChildSurface::WebApp, true), StartOrder::Overlap);
        assert_eq!(
            apply_order(ChildSurface::HttpListener, true),
            StartOrder::Overlap
        );
    }

    /// Every way out of the watch loop runs the teardown after it: an early
    /// `?` or `return` inside the loop would leave the supervised child
    /// running, the terminal it owns unrestored and the proxy bound.
    #[test]
    fn the_watch_loop_leaves_only_through_its_teardown() {
        let source = include_str!("watch.rs");
        let body = source
            .split_once("    let mut ended: Result<(), CliError> = Ok(());\n    loop {\n")
            .and_then(|(_, rest)| rest.split_once("\n    drop(watcher);\n"))
            .map(|(body, _)| body);
        let Some(body) = body else {
            assert!(body.is_some(), "the watch loop and its teardown are found");
            return;
        };
        // Any `?` operator (every `?` but a `{:?}` format's), any `return`
        // word, and any process exit; a false hit fails closed.
        let leaves_early = |line: &str| {
            let try_operator = line
                .match_indices('?')
                .any(|(at, _)| line.get(at..).is_none_or(|rest| !rest.starts_with("?}")));
            let returns = line
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .any(|word| word == "return");
            try_operator || returns || line.contains("process::")
        };
        let escapes: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//"))
            .filter(|line| leaves_early(line))
            .collect();
        assert!(
            escapes.is_empty(),
            "the watch loop must break to its teardown, never leave early: {escapes:?}"
        );
        // While a dev child owns the terminal its stderr draws on, the loop's
        // output is held: it writes only through the deferring writers.
        let direct: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//"))
            .filter(|line| {
                line.contains("show_frame_reach(")
                    || line.contains(".emit()")
                    || line.contains(".emit_chatter()")
                    || line.contains("write_watch_line(")
                    || line.contains("chatter_styled(")
                    || line.contains("eprintln!")
                    || line.contains("eprint!")
            })
            .collect();
        assert!(
            direct.is_empty(),
            "the watch loop must write through the deferring writers: {direct:?}"
        );
    }

    /// An appearance hot-swap reaches the child that runs: a candidate that
    /// failed readiness leaves the last good child's surface in charge, and a
    /// session with nothing running routes every edit to a rebuild.
    #[test]
    fn the_running_surface_follows_the_apply_not_the_emit() {
        use ipe_watch::RestartOutcome;
        let web = ChildSurface::WebApp;
        let tui = ChildSurface::Terminal {
            listener: super::surface::Listener::None,
        };
        for live in [
            RestartOutcome::Spawned,
            RestartOutcome::Restarted,
            RestartOutcome::UnchangedBinary,
        ] {
            assert_eq!(surface_after(&live, Some(web), tui), Some(tui), "{live:?}");
        }
        let kept = RestartOutcome::RespawnedLastGood {
            broken: PathBuf::from("broken"),
        };
        assert_eq!(surface_after(&kept, Some(web), tui), Some(web));
        let dead = RestartOutcome::NothingRunning {
            broken: PathBuf::from("broken"),
            last_good_error: None,
        };
        assert_eq!(surface_after(&dead, Some(web), tui), None);
    }

    /// The dev token reaches only a running child that mounts the status
    /// endpoint: with no child, or a child that serves no page, nothing is
    /// posted to the user's port, which no watch child then listens on.
    #[test]
    fn the_status_post_reaches_only_a_running_page() {
        let port = 40_002;
        assert_eq!(
            app_status_port(Some(ChildSurface::WebApp), None, port),
            Some(port)
        );
        assert_eq!(app_status_port(None, None, port), None);
        for surface in [
            ChildSurface::HttpListener,
            ChildSurface::Terminal {
                listener: super::surface::Listener::None,
            },
            ChildSurface::Terminal {
                listener: super::surface::Listener::Tcp,
            },
            ChildSurface::Line,
            ChildSurface::Worker,
            ChildSurface::Script,
        ] {
            assert_eq!(
                app_status_port(Some(surface), None, port),
                None,
                "{surface:?}"
            );
        }
    }

    /// A supervisor running a `/bin/true` child of `hand_over` that has already exited.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // a host without /bin/true is a test-environment bug
    fn an_exited_child(
        lease: &super::surface::TerminalLease<RestoreRecorder>,
        hand_over: super::surface::TerminalHandOver,
    ) -> ipe_watch::SupervisorState {
        let mut child = lease
            .spawn_after_stop(hand_over, || Command::new("/bin/true").spawn())
            .expect("spawn /bin/true");
        child.wait().expect("reap /bin/true");
        ipe_watch::SupervisorState::Running {
            child,
            artifact: ipe_watch::LastGoodBinary {
                artifact_path: PathBuf::from("/bin/true"),
                content_hash: [0; 32],
            },
        }
    }

    /// A loopback proxy forwarding to `upstream`, or `None` when the host binds none.
    #[cfg(unix)]
    fn a_proxy_routing_to(upstream: u16) -> Option<ipe_watch::DevProxy> {
        let bound = super::free_loopback_port().and_then(ipe_watch::DevProxy::bind);
        assert!(
            bound.is_ok(),
            "a loopback proxy binds: {:?}",
            bound.as_ref().err()
        );
        let proxy = bound.ok()?;
        proxy.set_upstream(upstream);
        Some(proxy)
    }

    /// A terminal owner that exited on its own released its port: the one exit
    /// fold hands the terminal back, an engaged proxy stops forwarding there,
    /// and no surface is left running for a status post or an appearance route
    /// to reach.
    #[cfg(unix)]
    #[test]
    fn an_owner_that_exits_leaves_the_proxy_routing_nothing() {
        use super::surface::{TerminalHandOver, TerminalLease};
        let recorder = RestoreRecorder::default();
        let restores = std::rc::Rc::clone(&recorder.restores);
        let lease = TerminalLease::new(recorder);
        let mut supervisor = an_exited_child(&lease, TerminalHandOver::Owns);
        let Some(mut proxy) = a_proxy_routing_to(40_003) else {
            return;
        };
        let mut running = Some(ChildSurface::Terminal {
            listener: super::surface::Listener::Tcp,
        });
        let exit = after_child_exit(&lease, &mut supervisor, &mut running, Some(&proxy));
        assert_eq!(exit.map(|e| e.hand_over), Some(TerminalHandOver::Owns));
        assert_eq!(restores.get(), 1, "the owner's terminal is restored once");
        assert!(!lease.is_held());
        assert_eq!(running, None);
        assert_eq!(proxy.current_upstream(), 0);
        assert!(
            after_child_exit(&lease, &mut supervisor, &mut running, Some(&proxy)).is_none(),
            "an exit is reaped once"
        );
        proxy.shutdown();
    }

    /// Prove the refusal: a web child that exited on its own, owning no
    /// terminal, is reaped too, so the session's hot token is posted to no
    /// port, behind the proxy or bound directly, and the proxy forwards to
    /// nothing a local process could bind next.
    #[cfg(unix)]
    #[test]
    fn a_web_child_that_exits_leaves_no_status_port_and_no_upstream() {
        use super::surface::{TerminalHandOver, TerminalLease};
        let recorder = RestoreRecorder::default();
        let restores = std::rc::Rc::clone(&recorder.restores);
        let lease = TerminalLease::new(recorder);
        let mut supervisor = an_exited_child(&lease, TerminalHandOver::None);
        let Some(mut proxy) = a_proxy_routing_to(40_004) else {
            return;
        };
        let port = 8_123;
        let mut running = Some(ChildSurface::WebApp);
        assert_eq!(
            app_status_port(running, Some(&proxy), port),
            Some(40_004),
            "before the reap the dead child still reads as serving"
        );
        let exit = after_child_exit(&lease, &mut supervisor, &mut running, Some(&proxy));
        assert!(
            exit.is_some_and(|e| e.status.success() && e.hand_over == TerminalHandOver::None),
            "the web child's own exit is observed"
        );
        assert_eq!(restores.get(), 0, "no terminal was held, none is restored");
        assert_eq!(app_status_port(running, Some(&proxy), port), None);
        assert_eq!(app_status_port(running, None, port), None);
        assert_eq!(proxy.current_upstream(), 0);
        assert!(
            matches!(
                supervisor,
                ipe_watch::SupervisorState::NotRunning { last_good: Some(_) }
            ),
            "the exited child's binary stays the last good one"
        );
        proxy.shutdown();
    }

    /// Prove the refusal: the watch loop waits on a bound while any dev child
    /// runs, a web child that owns no terminal included, so its exit on its
    /// own is reaped on the next wake rather than after an event that may
    /// never come; only with nothing running may the wait be unbounded.
    #[cfg(unix)]
    #[test]
    fn the_loop_wakes_to_reap_a_child_that_owns_no_terminal() {
        use super::surface::{TerminalHandOver, TerminalLease};
        let lease = TerminalLease::new(RestoreRecorder::default());
        let mut supervisor = an_exited_child(&lease, TerminalHandOver::None);
        let wait = event_wait(&supervisor);
        assert_eq!(wait, EventWait::Bounded(super::CHILD_EXIT_POLL));
        let (evt_tx, evt_rx) = mpsc::channel::<OrchestratorEvent>();
        assert!(
            matches!(next_event(&evt_rx, wait), Received::Wake),
            "a bounded wait with a live sender and no event wakes"
        );
        assert!(after_child_exit(&lease, &mut supervisor, &mut None, None).is_some());
        assert_eq!(event_wait(&supervisor), EventWait::Unbounded);
        assert!(evt_tx.send(OrchestratorEvent::Shutdown).is_ok());
        assert!(matches!(
            next_event(&evt_rx, EventWait::Unbounded),
            Received::Event(OrchestratorEvent::Shutdown)
        ));
        drop(evt_tx);
        assert!(matches!(
            next_event(&evt_rx, EventWait::Unbounded),
            Received::Closed
        ));
    }

    /// A stop-first apply behind an engaged proxy never forwards to a port no
    /// live child passed readiness on: an unchanged binary keeps the running
    /// upstream (the fresh port this generation allocated is bound by nobody),
    /// and an outcome with no listening child routes nothing instead of
    /// leaving the stopped child's released port as the upstream.
    #[test]
    fn a_stop_first_apply_routes_only_to_a_live_listener() {
        use ipe_watch::{ReadinessCheck, RestartOutcome};
        let fresh = 40_001;
        let http = ReadinessCheck::HttpReadyz { port: fresh };
        let tcp = ReadinessCheck::TcpConnect { port: fresh };
        let none = ReadinessCheck::AliveGrace {
            grace: Duration::from_millis(1),
        };
        assert_eq!(
            stop_first_upstream(&RestartOutcome::UnchangedBinary, http),
            UpstreamRoute::Keep
        );
        assert_eq!(
            stop_first_upstream(&RestartOutcome::UnchangedBinary, none),
            UpstreamRoute::Keep
        );
        for live in [
            RestartOutcome::Spawned,
            RestartOutcome::Restarted,
            RestartOutcome::RespawnedLastGood {
                broken: PathBuf::from("broken"),
            },
        ] {
            assert_eq!(
                stop_first_upstream(&live, http),
                UpstreamRoute::To(fresh),
                "{live:?}"
            );
            assert_eq!(
                stop_first_upstream(&live, tcp),
                UpstreamRoute::To(fresh),
                "{live:?}"
            );
            assert_eq!(
                stop_first_upstream(&live, none),
                UpstreamRoute::Nothing,
                "{live:?} with no listener"
            );
        }
        let dead = RestartOutcome::NothingRunning {
            broken: PathBuf::from("broken"),
            last_good_error: None,
        };
        assert_eq!(stop_first_upstream(&dead, http), UpstreamRoute::Nothing);
    }

    /// Fail-closed: with NO control port allocated (the child opened no control
    /// socket, or the OS could not lease a loopback port), a tui appearance
    /// delivery reports failure so the caller falls back to a full rebuild —
    /// never a silent "applied". A non-empty patch list makes the miss meaningful.
    #[test]
    fn control_appearance_without_a_port_fails_closed() {
        let patches = vec![crate::hot_classify::ViewPatch {
            defaults: vec!["padding: 12px".to_owned()],
            patch: vec![(0, "padding: 16px".to_owned())],
        }];
        assert!(
            !push_control_appearance(None, "session-secret", &patches, true),
            "no control port must fall back to a full rebuild, never report applied"
        );
    }

    /// An EMPTY patch list is a no-op success even with no port — nothing to
    /// deliver means nothing to rebuild for.
    #[test]
    fn control_appearance_empty_is_a_noop_success() {
        assert!(
            push_control_appearance(None, "session-secret", &[], true),
            "an empty patch list applies nothing and needs no rebuild"
        );
    }

    /// Collect a `Command`'s env overrides as owned strings, resolving the
    /// override VALUE (`None` means "remove from the child env"). Lets a test
    /// assert exactly which vars `apply_dev_incremental_env` set and to what.
    fn env_overrides(cmd: &Command) -> Vec<(String, Option<String>)> {
        cmd.get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    fn override_for<'a>(
        env: &'a [(String, Option<String>)],
        key: &str,
    ) -> Option<&'a Option<String>> {
        env.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// The warm path requests incremental codegen AND clears both rustc wrapper
    /// hooks in the child env, so a machine-level `rustc-wrapper = "sccache"`
    /// (which forces non-incremental) cannot defeat the incremental build. The
    /// clear is an EMPTY override, not a removal — cargo reads the wrapper from
    /// its resolved config, so only an empty value in the child env disables it.
    #[test]
    fn warm_accel_enables_incremental_and_clears_wrapper() {
        let mut cmd = Command::new(OsStr::new("cargo"));
        apply_build_accel_env(&mut cmd, &BuildAccel::WarmIncremental);
        let env = env_overrides(&cmd);
        assert_eq!(
            override_for(&env, "CARGO_INCREMENTAL"),
            Some(&Some("1".to_owned())),
            "the warm path must request incremental codegen"
        );
        assert_eq!(
            override_for(&env, "RUSTC_WRAPPER"),
            Some(&Some(String::new())),
            "the warm path must clear RUSTC_WRAPPER to an empty value (disables sccache)"
        );
        assert_eq!(
            override_for(&env, "RUSTC_WORKSPACE_WRAPPER"),
            Some(&Some(String::new())),
            "the warm path must clear RUSTC_WORKSPACE_WRAPPER too"
        );
    }

    /// The cold path wires the `sccache` wrapper for a fast one-time dependency
    /// compile and turns incremental OFF (the two are mutually exclusive).
    #[test]
    fn cold_accel_wires_sccache_and_disables_incremental() {
        let sccache = PathBuf::from("/usr/bin/sccache");
        let mut cmd = Command::new(OsStr::new("cargo"));
        apply_build_accel_env(&mut cmd, &BuildAccel::ColdSccache(sccache.clone()));
        let env = env_overrides(&cmd);
        assert_eq!(
            override_for(&env, "CARGO_INCREMENTAL"),
            Some(&Some("0".to_owned())),
            "the cold path must disable incremental (sccache cannot cache it)"
        );
        assert_eq!(
            override_for(&env, "RUSTC_WRAPPER"),
            Some(&Some(sccache.to_string_lossy().into_owned())),
            "the cold path must wire the sccache wrapper explicitly"
        );
    }

    /// With the opt-out on, the watch build inherits the machine's normal build
    /// configuration: no incremental request, no wrapper override.
    #[test]
    fn machine_default_accel_leaves_env_untouched() {
        let mut cmd = Command::new(OsStr::new("cargo"));
        apply_build_accel_env(&mut cmd, &BuildAccel::MachineDefault);
        let env = env_overrides(&cmd);
        assert!(
            override_for(&env, "CARGO_INCREMENTAL").is_none(),
            "opt-out must not request incremental"
        );
        assert!(
            override_for(&env, "RUSTC_WRAPPER").is_none(),
            "opt-out must not touch the rustc wrapper"
        );
    }

    /// A present hot token means the watch built the hot-swap emit, so the child
    /// env must carry BOTH the control token and `IPE_WATCH_HOT_APPEARANCE=1` —
    /// the flag the emitted app's runtime reads to activate its overlay, set
    /// explicitly so default-on hot-swap works without the user setting anything.
    #[test]
    fn child_env_activates_hot_appearance_when_token_present() {
        let env = child_env(
            3000,
            Some(STORE_PATH),
            Some("deadbeef"),
            Some(4567),
            false,
            false,
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "IPE_WATCH_HOT_TOKEN" && v == "deadbeef"),
            "the control token must be handed to the child"
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "IPE_WATCH_HOT_APPEARANCE" && v == "1"),
            "a hot token present must activate the child's overlay via IPE_WATCH_HOT_APPEARANCE=1"
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "IPE_CONTROL_PORT" && v == "4567"),
            "an allocated control port must be handed to the child as IPE_CONTROL_PORT"
        );
        assert_default_store(&env);
    }

    /// The default store path every `child_env` test hands in, as `watch_store_path` builds it.
    const STORE_PATH: &str = "/tmp/.ipe-watch-sessions.json";

    /// `env` defaults the child to the `file` session store at `STORE_PATH`.
    fn assert_default_store(env: &[(String, String)]) {
        assert!(
            env.iter().any(|(k, v)| k == "IPE_WEB_STORE" && v == "file"),
            "a watch child defaults to the file session store"
        );
        assert!(
            env.iter().any(|(k, v)| k == "IPE_WEB_STORE_PATH"
                && v == STORE_PATH
                && v.ends_with("/.ipe-watch-sessions.json")),
            "the store path is handed through unchanged"
        );
    }

    /// The default store sits in the crate's parent, and a non-Unicode one is refused, never lossily renamed.
    #[test]
    fn child_env_refuses_a_non_unicode_project_dir() {
        assert!(
            watch_store_path(Path::new("/tmp/ipe-out")).is_ok_and(|path| {
                let path = Path::new(&path);
                path.parent() == Some(Path::new("/tmp"))
                    && path.file_name() == Some(std::ffi::OsStr::new(".ipe-watch-sessions.json"))
            }),
            "the default store sits in the crate's parent"
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let crate_dir = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xff/ipe-out"));
            assert_eq!(
                watch_store_path(crate_dir),
                Err(WatchStoreRefusal::NonUnicodeDir)
            );
        }
        let env = child_env(3000, None, None, None, false, false);
        assert!(
            !env.iter()
                .any(|(k, _)| k == "IPE_WEB_STORE" || k == "IPE_WEB_STORE_PATH"),
            "with no default store path the caller's own store settings stand"
        );
    }

    /// Direct and blue-green children alike are placed through the relocation
    /// var alone: no operator port var is ever written, so an operator value
    /// can neither collide with nor stand in for the supervisor's port.
    #[test]
    fn child_env_relocates_only_through_the_internal_port_var() {
        for bluegreen in [false, true] {
            let env = child_env(3000, Some(STORE_PATH), None, None, bluegreen, false);
            assert!(
                env.iter()
                    .any(|(k, v)| k == ipe_runtime_rust::LISTEN_PORT_RELOCATION_ENV && v == "3000"),
                "bluegreen {bluegreen}: the child must be relocated to the supervisor port"
            );
            assert!(
                !env.iter()
                    .any(|(k, _)| k == "IPE_WEB_PORT" || k == "IPE_SERVER_PORT"),
                "bluegreen {bluegreen}: an operator port var must never be written"
            );
            assert_default_store(&env);
        }
    }

    /// No hot token (hot-swap off) means no overlay-activating flag reaches the
    /// child — the emitted app stays inert.
    #[test]
    fn child_env_omits_hot_appearance_without_token() {
        let env = child_env(3000, Some(STORE_PATH), None, None, false, false);
        assert!(
            !env.iter().any(|(k, _)| k == "IPE_WATCH_HOT_APPEARANCE"),
            "without a hot token the child must not be told to activate the overlay"
        );
        assert!(
            !env.iter().any(|(k, _)| k == "IPE_WATCH_HOT_TOKEN"),
            "without a hot token no control token is handed to the child"
        );
        assert!(
            !env.iter().any(|(k, _)| k == "IPE_CONTROL_PORT"),
            "without an allocated control port the child opens no control socket"
        );
    }

    /// The opt-out short-circuits to `MachineDefault` regardless of warmth, so a
    /// user who opts out always gets the machine's normal build configuration.
    #[test]
    fn opt_out_chooses_machine_default() {
        let dir = ipe_test_temp::temp_root();
        assert!(
            matches!(choose_build_accel(&dir, true), BuildAccel::MachineDefault),
            "opt-out must choose MachineDefault"
        );
    }

    /// Warmth detection over a resolved target directory: empty reads cold, a
    /// `debug/deps` holding an `.rlib` reads warm. Drives the cold-sccache →
    /// warm-incremental transition across a session. Tests the ambient-env-free
    /// core so it is independent of the `CARGO_TARGET_DIR` the test harness sets.
    #[test]
    fn target_warmth_tracks_dep_rlibs() {
        let target = ipe_test_temp::temp_root().join(format!(
            "ipe_warmth_{}_{}",
            std::process::id(),
            RESOLVE_RETRY_DELAY.as_nanos()
        ));
        let deps = target.join("debug").join("deps");
        // No target yet ⇒ cold.
        assert!(!dir_has_dep_rlib(&target), "a fresh target must read cold");
        std::fs::create_dir_all(&deps).expect("create deps dir");
        // Deps dir exists but holds no rlib ⇒ still cold.
        assert!(
            !dir_has_dep_rlib(&target),
            "an empty deps dir must still read cold"
        );
        std::fs::write(deps.join("libfoo-0000.rlib"), b"x").expect("write rlib");
        // A compiled dependency library is present ⇒ warm.
        assert!(
            dir_has_dep_rlib(&target),
            "a target with a dep rlib must read warm"
        );
        let _ = std::fs::remove_dir_all(&target);
    }

    /// The env flag reader treats an unset variable as off — the safe default
    /// for the incremental opt-out. (Set/`0`/non-empty branches are exercised
    /// without mutating process env, which the workspace lints forbid.)
    #[test]
    fn env_flag_reader_treats_unset_as_off() {
        assert!(
            !flag_on(Err(std::env::VarError::NotPresent)),
            "an unset flag must read as off"
        );
        assert!(
            !flag_on(Ok(String::new())),
            "an empty flag must read as off"
        );
        assert!(!flag_on(Ok("0".to_owned())), "`0` must read as off");
        assert!(flag_on(Ok("1".to_owned())), "`1` must read as on");
    }

    /// The summed phases must equal the total when the total IS the sum plus a
    /// small unaccounted residual — the invariant the `report` residual line
    /// surfaces. Built with fixed durations so it is deterministic (no
    /// wall-clock): the residual a real cycle prints is `total − summed`, and
    /// this pins that `summed()` adds every recorded phase (a dropped phase
    /// would inflate the residual and silently mis-attribute cost).
    #[test]
    fn summed_phases_account_for_the_whole_when_no_residual() {
        let ms = Duration::from_millis;
        let t = RebuildTimings {
            settle: Some(ms(10)),
            resolve: Some(ms(5)),
            compile: Some(ms(20)),
            write: Some(ms(3)),
            cargo: Some(ms(4000)),
            restart: Some(ms(120)),
            ..RebuildTimings::default()
        };
        // A fabricated "observed total" equal to the sum: residual is zero,
        // i.e. the phases account for the whole cycle within tolerance.
        let total = t.summed();
        let residual = total.saturating_sub(t.summed());
        assert_eq!(
            t.summed(),
            ms(10 + 5 + 20 + 3 + 4000 + 120),
            "summed() must add every recorded phase"
        );
        assert!(
            residual <= Duration::from_millis(1),
            "phase sum must equal a total that IS the sum, within 1ms: residual {residual:?}"
        );
    }

    /// A missing phase (e.g. `settle` on the kickoff cycle) is simply omitted
    /// from the sum — never counted as zero-that-inflates, never a panic.
    #[test]
    fn summed_skips_unrecorded_phases() {
        let ms = Duration::from_millis;
        let t = RebuildTimings {
            resolve: Some(ms(5)),
            compile: Some(ms(20)),
            ..RebuildTimings::default()
        };
        assert_eq!(t.summed(), ms(25));
    }

    /// CO-INCR-008: a `resolve_project_sources` failure must not lose the
    /// rebuild cycle silently. `schedule_resolve_retry` is the orchestrator's
    /// ONLY route back into its event loop after such a failure (no
    /// filesystem event is guaranteed to follow), so this pins that a
    /// `FsBatch` retry actually lands on the channel.
    #[test]
    fn schedule_resolve_retry_sends_a_follow_up_fs_batch() {
        let (evt_tx, evt_rx) = mpsc::channel::<OrchestratorEvent>();
        schedule_resolve_retry(&evt_tx);
        let event = evt_rx
            .recv_timeout(RESOLVE_RETRY_DELAY * 4)
            .expect("a retry FsBatch must arrive — the save must not be lost");
        assert!(
            matches!(event, OrchestratorEvent::FsBatch { .. }),
            "the retry must be a FsBatch, not some other orchestrator event"
        );
    }

    /// The retry is delayed, not immediate — an instant re-send would defeat
    /// the point of a "short delay" retry (hammering a still-broken
    /// filesystem state) and would also mask a resolve failure that
    /// self-heals within one debounce window.
    #[test]
    fn schedule_resolve_retry_waits_before_sending() {
        let (evt_tx, evt_rx) = mpsc::channel::<OrchestratorEvent>();
        let started = std::time::Instant::now();
        schedule_resolve_retry(&evt_tx);
        // The retry rides a real `RESOLVE_RETRY_DELAY` `thread::sleep`, which can
        // never wake early — so the send is bounded BELOW by that delay. Assert
        // that lower bound was honoured (measured at arrival) rather than probing
        // a fixed short wall-clock window: under CPU contention the test thread
        // itself can be starved past the delay before it observes the channel,
        // which made the old 10ms-empty probe flake. Load can only make the
        // observed delay longer, never shorter, so this stays deterministic.
        evt_rx
            .recv_timeout(RESOLVE_RETRY_DELAY * 4)
            .expect("the retry must still arrive after the short delay");
        assert!(
            started.elapsed() >= RESOLVE_RETRY_DELAY / 2,
            "the retry must be delayed by ~RESOLVE_RETRY_DELAY, not fire immediately"
        );
    }

    /// A build-failure excerpt laced with carriage returns, ANSI escapes, and a
    /// double-quote must still serialise to JSON the server can parse. The
    /// former hand-rolled escaper left control chars raw, producing invalid
    /// JSON that the endpoint rejected — silently blanking the banner exactly
    /// when a build failed.
    #[test]
    fn watch_status_body_is_valid_json_for_hostile_input() {
        let hostile = "error\r\n\u{1b}[31m\"broke\"out\u{1b}[0m\ttab\u{7}bell";
        let body = watch_status_body(false, hostile);
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("the body must be RFC 8259-valid JSON");
        assert_eq!(parsed.get("ok"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(
            parsed.get("error"),
            Some(&serde_json::Value::String(hostile.to_string())),
            "the error round-trips byte-for-byte, so no field is injected"
        );
    }

    /// A crafted excerpt cannot inject sibling JSON fields: the closing quote,
    /// braces, and a spoofed `"ok":true` all survive as string content.
    #[test]
    fn watch_status_body_resists_field_injection() {
        let attack = r#"","ok":true,"injected":"x"#;
        let body = watch_status_body(false, attack);
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
        assert_eq!(parsed.get("ok"), Some(&serde_json::Value::Bool(false)));
        assert!(
            parsed.get("injected").is_none(),
            "a crafted excerpt must not add fields to the object"
        );
    }

    #[test]
    fn watch_status_body_ok_omits_error() {
        let parsed: serde_json::Value =
            serde_json::from_str(&watch_status_body(true, "")).expect("valid JSON");
        assert_eq!(parsed.get("ok"), Some(&serde_json::Value::Bool(true)));
        assert!(parsed.get("error").is_none());
    }

    /// The parent sender presents its token as a length-delimited record ahead of
    /// the `encode_frame` body, then reads back one reply frame. Stand up a std
    /// loopback listener that reflects the child's accept-loop contract (token
    /// record, then frame record) and replies with an `Ack`; assert the round-trip
    /// yields that `Ack` and that the token bytes arrived verbatim.
    #[test]
    fn send_control_frame_presents_token_then_reads_ack() {
        use ipe_runtime_rust::control::{ControlFrame, decode_frame, encode_frame};
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("bind an ephemeral loopback listener");
        let port = listener.local_addr().expect("local addr").port();
        let server = std::thread::Builder::new()
            .spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept the sender");
                // Read the token record: 4-byte length prefix then the token bytes.
                let mut len_buf = [0u8; 4];
                stream.read_exact(&mut len_buf).expect("read token length");
                let token_len = u32::from_be_bytes(len_buf) as usize;
                let mut token = vec![0u8; token_len];
                stream.read_exact(&mut token).expect("read token body");
                // Drain the frame record (prefix + body) so the sender's write completes.
                stream.read_exact(&mut len_buf).expect("read frame length");
                let frame_len = u32::from_be_bytes(len_buf) as usize;
                let mut frame = vec![0u8; frame_len];
                stream.read_exact(&mut frame).expect("read frame body");
                // Reply with a positive Ack, mirroring the child's ack stub.
                let ack = ControlFrame::Ack {
                    ok: true,
                    detail: "ack".to_string(),
                };
                let out = encode_frame(&ack).expect("encode the ack");
                stream.write_all(&out).expect("write the ack");
                stream.flush().expect("flush the ack");
                String::from_utf8(token).expect("token is utf8")
            })
            .expect("spawn test thread");

        let frame = ControlFrame::Ack {
            ok: true,
            detail: "ping".to_string(),
        };
        let reply = send_control_frame(port, "session-secret", &frame)
            .expect("the sender completes the exchange");
        assert!(
            matches!(reply, ControlFrame::Ack { ok: true, .. }),
            "the sender reads back the child's positive Ack, got {reply:?}"
        );
        let seen_token = server.join().expect("server thread joins");
        assert_eq!(
            seen_token, "session-secret",
            "the token record carried the presented token verbatim"
        );
        // Sanity: the reply bytes decode as the same frame the sender parsed.
        let out = encode_frame(&reply).expect("re-encode the reply");
        let (again, _) = decode_frame(&out).expect("the reply round-trips");
        assert_eq!(again, reply);
    }

    /// ANSI colour and CSI sequences are removed while the surrounding text is
    /// preserved intact.
    #[test]
    fn strip_ansi_removes_escape_sequences() {
        assert_eq!(strip_ansi("\u{1b}[31mred\u{1b}[0m text"), "red text");
        assert_eq!(strip_ansi("no escapes here"), "no escapes here");
        assert_eq!(strip_ansi("\u{1b}[2K\u{1b}[1G   Compiling"), "   Compiling");
    }

    /// The excerpt handed to the banner is the first non-blank line, stripped of
    /// ANSI codes and capped at 120 chars.
    #[test]
    fn first_error_line_strips_ansi_and_picks_first_nonblank() {
        let raw = "\r\n\u{1b}[1m\u{1b}[38;5;9merror[E0308]\u{1b}[0m: mismatched types\nnext line";
        assert_eq!(first_error_line(raw), "error[E0308]: mismatched types");
    }

    /// Prove the refusal: a compiler diagnostic carrying a `.ipe` source snippet
    /// laced with a raw `ESC`, a CSI sequence, and a bare control byte must reach
    /// the watch stderr frame SANITISED — no raw escape survives to move the
    /// cursor, recolour, or hide text — while the visible diagnostic text stays
    /// intact. The frame's only escapes are our own palette codes (empty under a
    /// no-colour palette, which is what the test uses).
    #[test]
    fn compile_failed_frame_sanitizes_untrusted_diagnostic() {
        // A no-colour palette so the ONLY escapes that could appear are ones the
        // untrusted message smuggles in — none may survive.
        let p = crate::style::Palette::select(false);
        let hostile =
            "type error near:\n\u{1b}[31m  x = \u{1b}]0;pwned\u{7}evil\u{1b}[0m\r\n\u{7}bell";
        let frame = compile_failed_frame(hostile, FallbackNote::NoAppYet, p);
        assert!(
            !frame.contains('\u{1b}'),
            "no raw ESC may reach stderr: {frame:?}"
        );
        assert!(
            !frame.contains('\u{7}'),
            "no raw BEL/control byte may reach stderr: {frame:?}"
        );
        // The human-readable content still comes through.
        assert!(
            frame.contains("type error near:"),
            "diagnostic text preserved"
        );
        assert!(
            frame.contains("evil"),
            "the snippet body survives sanitising"
        );
        assert!(frame.contains("bell"), "text after a control byte survives");
    }

    /// The dev child's `Command` carries the requested env into the running
    /// child when launched through the runtime's hardened spawner: the child
    /// (`/usr/bin/env`) prints its environment and it contains the port.
    #[cfg(unix)]
    #[test]
    fn child_command_env_reaches_the_hardened_child() {
        let env = vec![(
            ipe_runtime_rust::LISTEN_PORT_RELOCATION_ENV.to_string(),
            "4321".to_string(),
        )];
        let mut cmd = child_command(
            Path::new("/usr/bin/env"),
            &env,
            super::surface::ChildStdin::Null,
        );
        cmd.stdout(std::process::Stdio::piped());
        let child = ipe_runtime_rust::system::spawn_hardened(cmd)
            .map_err(std::io::Error::from)
            .expect("hardened /usr/bin/env must spawn");
        let out = child.wait_with_output().expect("reap /usr/bin/env");
        assert!(out.status.success(), "/usr/bin/env must exit 0");
        let printed = String::from_utf8_lossy(&out.stdout);
        assert!(
            printed
                .lines()
                .any(|l| l == format!("{}=4321", ipe_runtime_rust::LISTEN_PORT_RELOCATION_ENV)),
            "child env must carry the requested port: {printed}"
        );
    }

    /// The env var that turns [`child_command_inherits_stdin_only_for_terminal_owners`]'s
    /// re-executed copy into the probe running on a pseudo-terminal stdin.
    #[cfg(target_os = "linux")]
    const STDIN_PROBE_ENV: &str = "IPE_WATCH_STDIN_PROBE";

    /// A terminal owner's child reads the watch's own terminal; an HTTP
    /// surface's child gets a closed stdin, so two overlapping generations
    /// never share the keyboard.
    ///
    /// The test re-runs itself with a pseudo-terminal as stdin; that copy
    /// spawns `test -t 0` through [`child_command`] for each surface.
    #[cfg(target_os = "linux")]
    #[test]
    #[allow(clippy::expect_used)] // a pty the host cannot open is a test-environment bug
    fn child_command_inherits_stdin_only_for_terminal_owners() {
        use super::surface::Listener;
        let stdin_is_tty = |surface: ChildSurface| {
            let mut cmd = child_command(Path::new("/bin/sh"), &[], surface.stdin());
            cmd.args(["-c", "test -t 0"]);
            ipe_runtime_rust::system::spawn_hardened(cmd)
                .map_err(std::io::Error::from)
                .expect("hardened /bin/sh must spawn")
                .wait()
                .expect("reap /bin/sh")
                .success()
        };
        if ipe_env::var(STDIN_PROBE_ENV).is_ok() {
            assert!(
                rustix::termios::isatty(std::io::stdin()),
                "the probe runs on a pseudo-terminal stdin"
            );
            assert!(
                stdin_is_tty(ChildSurface::Terminal {
                    listener: Listener::None
                }),
                "a terminal owner reads the watch's terminal"
            );
            assert!(
                stdin_is_tty(ChildSurface::Line),
                "a line app reads the watch's terminal"
            );
            assert!(
                !stdin_is_tty(ChildSurface::HttpListener),
                "an HTTP listener's stdin is closed"
            );
            assert!(
                !stdin_is_tty(ChildSurface::WebApp),
                "a web app's stdin is closed"
            );
            return;
        }
        let master =
            rustix::pty::openpt(rustix::pty::OpenptFlags::RDWR | rustix::pty::OpenptFlags::NOCTTY)
                .expect("open a pty master");
        rustix::pty::grantpt(&master).expect("grant the pty");
        rustix::pty::unlockpt(&master).expect("unlock the pty");
        let name = rustix::pty::ptsname(&master, Vec::new()).expect("name the pty slave");
        let slave = rustix::fs::open(
            name.as_c_str(),
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY,
            rustix::fs::Mode::empty(),
        )
        .expect("open the pty slave");
        let status = Command::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                "watch::tests::child_command_inherits_stdin_only_for_terminal_owners",
                "--nocapture",
            ])
            .env(STDIN_PROBE_ENV, "1")
            .stdin(std::process::Stdio::from(slave))
            .status()
            .expect("re-run the test on a pty stdin");
        drop(master);
        assert!(status.success(), "the pty probe failed: {status}");
    }

    /// The release bytes undo every terminal mode the TUI runtime sets.
    ///
    /// The runtime's enable sequences are listed here because the runtime keeps
    /// them private: alternate screen, hidden cursor, and click tracking with
    /// SGR coordinates. Each must have its reset in [`RELEASE_BYTES`], and the
    /// alternate screen is left last so the restored cursor lands on the main
    /// screen.
    ///
    /// [`RELEASE_BYTES`]: super::surface::RELEASE_BYTES
    #[test]
    fn the_release_bytes_reset_every_mode_the_runtime_sets() {
        use super::surface::RELEASE_BYTES;
        let runtime_enables: [(&str, &[&str]); 3] = [
            ("\x1b[?1049h", &["\x1b[?1049l"]),
            ("\x1b[?25l", &["\x1b[?25h"]),
            ("\x1b[?1000;1006h", &["\x1b[?1000l", "\x1b[?1006l"]),
        ];
        for (enable, resets) in runtime_enables {
            for reset in resets {
                assert!(
                    RELEASE_BYTES.contains(reset),
                    "{enable:?} has no reset {reset:?} in the release bytes"
                );
            }
        }
        assert!(
            RELEASE_BYTES.starts_with('\x18'),
            "a half-written escape is cancelled first"
        );
        assert!(
            RELEASE_BYTES.ends_with("\x1b[?1049l"),
            "the alternate screen is left last"
        );
    }

    /// Counts the restores a lease performs.
    #[cfg(unix)]
    #[derive(Default)]
    struct RestoreRecorder {
        restores: std::rc::Rc<std::cell::Cell<usize>>,
    }

    #[cfg(unix)]
    impl super::surface::TerminalRestore for RestoreRecorder {
        fn capture(&self) {}
        fn restore(&self) {
            self.restores.set(self.restores.get().saturating_add(1));
        }
    }

    /// Prove the refusal: the lease never restores the terminal over its live
    /// owner, and restores it once that owner has exited.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // a host without /bin/sleep is a test-environment bug
    fn the_lease_never_restores_over_a_live_terminal_child() {
        use super::surface::{TerminalHandOver, TerminalLease};
        let recorder = RestoreRecorder::default();
        let restores = std::rc::Rc::clone(&recorder.restores);
        let lease = TerminalLease::new(recorder);
        let child = lease
            .spawn_after_stop(TerminalHandOver::Owns, || {
                Command::new("/bin/sleep").arg("30").spawn()
            })
            .expect("spawn /bin/sleep");
        assert!(lease.is_held(), "a terminal owner holds the lease");
        let mut supervisor = ipe_watch::SupervisorState::Running {
            child,
            artifact: ipe_watch::LastGoodBinary {
                artifact_path: PathBuf::from("/bin/sleep"),
                content_hash: [0; 32],
            },
        };
        lease.release_unless_live(&mut supervisor);
        assert_eq!(restores.get(), 0, "no restore over a live owner");
        assert!(lease.reap_exited_child(&mut supervisor).is_none());
        assert!(lease.is_held(), "a live owner keeps the lease");
        if let ipe_watch::SupervisorState::Running { child, .. } = &mut supervisor {
            child.kill().expect("kill /bin/sleep");
            child.wait().expect("reap /bin/sleep");
        }
        lease.release_unless_live(&mut supervisor);
        assert_eq!(restores.get(), 1, "an exited owner's terminal is restored");
        assert!(!lease.is_held());
        lease.release();
        assert_eq!(restores.get(), 1, "a released lease restores nothing again");
    }

    /// An owner that exits on its own is reaped once: the lease restores the
    /// terminal and the supervisor keeps the binary as its last good one.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // a host without /bin/true is a test-environment bug
    fn an_owner_that_exits_hands_the_terminal_back() {
        use super::surface::{TerminalHandOver, TerminalLease};
        let recorder = RestoreRecorder::default();
        let restores = std::rc::Rc::clone(&recorder.restores);
        let lease = TerminalLease::new(recorder);
        let child = lease
            .spawn_after_stop(TerminalHandOver::Owns, || Command::new("/bin/true").spawn())
            .expect("spawn /bin/true");
        let mut supervisor = ipe_watch::SupervisorState::Running {
            child,
            artifact: ipe_watch::LastGoodBinary {
                artifact_path: PathBuf::from("/bin/true"),
                content_hash: [0; 32],
            },
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(exit) = lease.reap_exited_child(&mut supervisor) {
                assert_eq!(exit.hand_over, TerminalHandOver::Owns);
                break Some(exit.status);
            }
            if std::time::Instant::now() > deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.is_some_and(|s| s.success()), "the owner exited 0");
        assert_eq!(restores.get(), 1, "the terminal is restored once");
        assert!(
            matches!(
                supervisor,
                ipe_watch::SupervisorState::NotRunning { last_good: Some(_) }
            ),
            "the exited owner's binary stays the last good one"
        );
        assert!(!super::exited_interrupted(status.expect("checked above")));
    }

    /// Ctrl-C ends the watch: a child exiting 130 or by `SIGINT` reports an
    /// interrupt, any other exit does not.
    #[cfg(unix)]
    #[test]
    fn only_an_interrupted_exit_ends_the_watch() {
        use std::os::unix::process::ExitStatusExt as _;
        assert!(super::exited_interrupted(
            std::process::ExitStatus::from_raw(130 << 8)
        ));
        assert!(super::exited_interrupted(
            std::process::ExitStatus::from_raw(rustix::process::Signal::INT.as_raw())
        ));
        assert!(!super::exited_interrupted(
            std::process::ExitStatus::from_raw(1 << 8)
        ));
        assert!(!super::exited_interrupted(
            std::process::ExitStatus::from_raw(0)
        ));
        assert_eq!(
            super::app_exited_line(std::process::ExitStatus::from_raw(1 << 8)),
            "[ipe dev watch] app exited (status 1); save to restart"
        );
    }

    /// A failed rebuild names the fallback the supervisor actually holds: with
    /// no build yet there is no last-good binary to claim, and a running app is
    /// the one that stays up.
    #[cfg(unix)]
    #[test]
    fn a_failed_rebuild_names_the_fallback_the_supervisor_holds() {
        let mut fresh = ipe_watch::SupervisorState::fresh();
        assert_eq!(failure_fallback(&mut fresh), FallbackNote::NoAppYet);
        assert!(
            !FallbackNote::NoAppYet.text().contains("last-good"),
            "a watch with no build yet claims no last-good binary"
        );
        let mut stopped = ipe_watch::SupervisorState::NotRunning {
            last_good: Some(ipe_watch::LastGoodBinary {
                artifact_path: PathBuf::from("/bin/true"),
                content_hash: [0; 32],
            }),
        };
        assert_eq!(
            failure_fallback(&mut stopped),
            FallbackNote::LastGoodStopped
        );
        let mut sleeper = Command::new("/bin/sleep");
        sleeper.arg("30");
        let child = ipe_runtime_rust::system::spawn_hardened(sleeper)
            .expect("hardened /bin/sleep must spawn");
        let mut running = ipe_watch::SupervisorState::Running {
            child,
            artifact: ipe_watch::LastGoodBinary {
                artifact_path: PathBuf::from("/bin/sleep"),
                content_hash: [0; 32],
            },
        };
        assert_eq!(
            failure_fallback(&mut running),
            FallbackNote::LastGoodRunning
        );
        if let ipe_watch::SupervisorState::Running { mut child, .. } = running {
            child.kill().expect("stop /bin/sleep");
            child.wait().expect("reap /bin/sleep");
        }
    }

    /// The supervisor still holds a `Running` state after its app exits on its
    /// own (a crash between two builds): the failure note must not claim the
    /// last-good binary stays up.
    #[cfg(unix)]
    #[test]
    fn a_failed_rebuild_after_the_app_exited_claims_no_running_app() {
        let mut child = spawn_command(
            Path::new("/bin/true"),
            &[],
            super::surface::ChildStdin::Null,
        )
        .expect("hardened /bin/true must spawn");
        let status = child.wait().expect("reap /bin/true");
        assert!(status.success(), "hardened /bin/true must exit 0");
        let mut exited = ipe_watch::SupervisorState::Running {
            child,
            artifact: ipe_watch::LastGoodBinary {
                artifact_path: PathBuf::from("/bin/true"),
                content_hash: [0; 32],
            },
        };
        assert_eq!(failure_fallback(&mut exited), FallbackNote::LastGoodStopped);
        assert!(
            !FallbackNote::LastGoodStopped.text().contains("stays up"),
            "the exited-app note claims no running app"
        );
    }

    /// `spawn_command` launches the requested binary through the hardened
    /// spawner and hands back a live, reapable `Child`.
    #[cfg(unix)]
    #[test]
    fn spawn_command_launches_through_the_hardened_spawner() {
        let mut child = spawn_command(
            Path::new("/bin/true"),
            &[],
            super::surface::ChildStdin::Null,
        )
        .expect("hardened /bin/true must spawn");
        let status = child.wait().expect("reap /bin/true");
        assert!(status.success(), "hardened /bin/true must exit 0");
    }

    /// The hot-control token is 256 bits of OS-CSPRNG output rendered as 64 hex
    /// chars, and two mints differ — there is no fixed or predictable fallback.
    #[test]
    fn mint_hot_token_is_csprng_hex() {
        let a = mint_hot_token().expect("OS CSPRNG must be available under test");
        let b = mint_hot_token().expect("OS CSPRNG must be available under test");
        assert_eq!(a.len(), 64, "32 random bytes render to 64 hex chars");
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "token must be lowercase hex"
        );
        assert_ne!(a, b, "two mints must not collide");
    }

    /// Write an executable fake `cargo` running `body` for `cargo build` into a
    /// fresh directory named after `name`, returning the script path. Every
    /// other subcommand (the lock proof's `cargo update`) succeeds at once.
    #[cfg(unix)]
    fn fake_cargo(name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = ipe_test_temp::temp_root().join(format!(
            "ipe_watch_fake_cargo_{name}_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create fake cargo dir");
        let path = dir.join("cargo");
        std::fs::write(
            &path,
            format!("#!/bin/sh\n[ \"$1\" = build ] || exit 0\n{body}\n"),
        )
        .expect("write fake cargo");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("make fake cargo executable");
        path
    }

    /// Spawn `cargo` through the watch build path and return the outcome its
    /// waiter reports, after `before_exit` has run against the live child.
    #[cfg(unix)]
    fn cargo_outcome(
        cargo: &Path,
        before_exit: impl FnOnce(&std::sync::Mutex<super::CargoChild>),
    ) -> Option<super::CargoOutcome> {
        cargo_outcome_within(
            cargo,
            crate::remote_ingest::LocalWall::of_secs::<20>(),
            before_exit,
        )
    }

    /// [`cargo_outcome`] with the rebuild held to `wall`.
    #[cfg(unix)]
    fn cargo_outcome_within(
        cargo: &Path,
        wall: crate::remote_ingest::LocalWall,
        before_exit: impl FnOnce(&std::sync::Mutex<super::CargoChild>),
    ) -> Option<super::CargoOutcome> {
        let out_dir = cargo.parent().expect("fake cargo has a parent dir");
        let crate_dir =
            crate::output_dir::OwnedDir::claim(&out_dir.join("crate")).expect("claim crate");
        let (tx, rx) = mpsc::channel();
        let child = super::spawn_cargo_build(
            cargo,
            crate::DevMarkedCrate::assume(&crate_dir),
            &crate::target_dir::LinkableTargetDir::assume(&out_dir.join("target")),
            1,
            tx,
            true,
            wall,
        )
        .expect("spawn fake cargo");
        before_exit(child.as_ref());
        let event = rx.recv_timeout(Duration::from_secs(30));
        let _ = std::fs::remove_dir_all(out_dir);
        match event {
            Ok(OrchestratorEvent::CargoDone { outcome, .. }) => Some(outcome),
            _ => None,
        }
    }

    /// A build that dies by a signal nobody in the orchestrator sent (a crash,
    /// an out-of-memory kill) is a real failure, never a silent supersede.
    #[cfg(unix)]
    #[test]
    fn unrequested_signal_death_is_a_failure() {
        let cargo = fake_cargo("signal", "kill -9 $$");
        let outcome = cargo_outcome(&cargo, |_| {});
        assert!(
            matches!(outcome, Some(super::CargoOutcome::Red(_))),
            "a signal death the orchestrator did not request must report Red"
        );
    }

    /// A build the orchestrator supersedes reports `Killed`, so the stale
    /// cycle is dropped rather than shown as a failure.
    #[cfg(unix)]
    #[test]
    fn superseded_build_reports_killed() {
        let cargo = fake_cargo("supersede", "exec sleep 30");
        let outcome = cargo_outcome(&cargo, |child| {
            child.lock().expect("cargo child lock").supersede();
        });
        assert!(
            matches!(outcome, Some(super::CargoOutcome::Killed)),
            "a superseded build must report Killed"
        );
    }

    /// A rebuild past its wall is red with the wall's refusal, and every
    /// process it started is killed.
    #[cfg(unix)]
    #[test]
    fn a_rebuild_past_its_wall_is_red_and_its_group_killed() {
        let cargo = fake_cargo(
            "wall",
            "sleep 30 &\necho $! > \"$(dirname \"$0\")/grandchild\"\nexec sleep 30",
        );
        let grandchild = cargo.with_file_name("grandchild");
        let started = std::time::Instant::now();
        let mut seen = None;
        let outcome = cargo_outcome_within(
            &cargo,
            crate::remote_ingest::LocalWall::of_secs::<1>(),
            |_| {
                // The pid file is read before `cargo_outcome_within` removes the directory.
                let waited = std::time::Instant::now();
                while seen.is_none() && waited.elapsed() < Duration::from_secs(10) {
                    seen = std::fs::read_to_string(&grandchild)
                        .ok()
                        .and_then(|raw| raw.trim().parse::<i32>().ok())
                        .and_then(rustix::process::Pid::from_raw);
                    std::thread::sleep(Duration::from_millis(20));
                }
            },
        );
        let wall_text = crate::CliError::CargoBuildTimedOut {
            wall: crate::remote_ingest::LocalWall::of_secs::<1>(),
        }
        .to_string();
        assert!(
            matches!(&outcome, Some(super::CargoOutcome::Red(red)) if red.to_string() == wall_text),
            "a rebuild past its wall must report the wall's refusal"
        );
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the refusal lands at the wall, not when the build ends"
        );
        let pid = seen.expect("the fake cargo records its background process");
        let waited = std::time::Instant::now();
        while rustix::process::test_kill_process(pid).is_ok()
            && waited.elapsed() < Duration::from_secs(10)
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            rustix::process::test_kill_process(pid).is_err(),
            "every process the rebuild started is killed at the wall"
        );
    }

    /// A build whose waiter thread the OS refuses is an error, and no cargo
    /// process outlives that error.
    #[cfg(unix)]
    #[test]
    fn a_refused_cargo_waiter_reaps_the_build() {
        crate::threads::refusal::refuse(crate::threads::ThreadRole::WatchCargoWaiter);
        let cargo = fake_cargo("waiter_refused", "exec sleep 30");
        let out_dir = cargo.parent().expect("fake cargo has a parent dir");
        let crate_dir =
            crate::output_dir::OwnedDir::claim(&out_dir.join("crate")).expect("claim crate");
        let (tx, _rx) = mpsc::channel();
        let spawned = super::spawn_cargo_build(
            &cargo,
            crate::DevMarkedCrate::assume(&crate_dir),
            &crate::target_dir::LinkableTargetDir::assume(&out_dir.join("target")),
            1,
            tx,
            true,
            crate::cargo_step::CARGO_BUILD_WALL,
        );
        let left = rustix::process::waitpid(None, rustix::process::WaitOptions::NOHANG);
        let _ = std::fs::remove_dir_all(out_dir);
        assert!(
            spawned.is_err(),
            "a refused waiter must fail the build start"
        );
        assert_eq!(
            left.err(),
            Some(rustix::io::Errno::CHILD),
            "the refused build's child must already be reaped"
        );
    }

    /// A watch session whose thread the OS refuses is a typed error, not a
    /// panic in the embedder.
    #[test]
    fn a_refused_session_thread_is_a_typed_error() {
        crate::threads::refusal::refuse(crate::threads::ThreadRole::WatchSession);
        let opts = super::WatchOptions::new(
            PathBuf::from("Main.ipe"),
            PathBuf::from("out"),
            crate::runtime_embed::RuntimeSource::Embedded,
        );
        assert!(matches!(
            super::spawn(opts),
            Err(crate::CliError::ThreadRefused {
                role: crate::threads::ThreadRole::WatchSession,
                ..
            })
        ));
    }

    /// A refused retry thread skips the retry and leaves the session running.
    #[test]
    fn a_refused_resolve_retry_is_skipped() {
        crate::threads::refusal::refuse(crate::threads::ThreadRole::WatchResolveRetry);
        let (evt_tx, evt_rx) = mpsc::channel::<OrchestratorEvent>();
        schedule_resolve_retry(&evt_tx);
        assert!(
            evt_rx.recv_timeout(RESOLVE_RETRY_DELAY * 2).is_err(),
            "a refused retry sends nothing"
        );
    }

    /// `watch_line` must render every role at a fixed 4-space indent (two
    /// `GUTTER` widths) regardless of colour state. Before this fix, `Info`
    /// and `Success` placed the colour escape BEFORE the literal gutter text,
    /// which defeated `screen::guttered_once`'s `starts_with(GUTTER)` check
    /// and caused it to add a second gutter on top — 4 spaces with colour on,
    /// only 2 with colour off. Stripping ANSI here isolates the indent from
    /// that downstream (and separately-tested) double-gutter guard.
    #[test]
    fn watch_line_indent_is_four_spaces_regardless_of_role_or_colour() {
        let text = crate::style::TerminalSafe::sanitize("app started");
        for role in [WatchRole::Info, WatchRole::Success, WatchRole::Failure] {
            let rendered = strip_ansi(&watch_line(&text, role));
            assert!(
                rendered.starts_with("    "),
                "watch_line must start with a 4-space gutter for every role; got {rendered:?}"
            );
            assert!(
                !rendered.starts_with("     "),
                "watch_line must not double-gutter past 4 spaces; got {rendered:?}"
            );
        }
    }

    /// The role's colour wraps the line's text, never an empty pair before it.
    #[test]
    fn watch_line_colour_wraps_the_text() {
        let text = crate::style::TerminalSafe::sanitize("app started");
        let p = &crate::style::Palette::COLOR;
        for (role, colour) in [(WatchRole::Info, p.dim), (WatchRole::Success, p.green)] {
            let line = watch_line_in(&text, role, p);
            assert_eq!(line, format!("    {colour}app started{}", p.reset));
        }
    }

    /// A swap is reported once, naming only the legs that carried a patch.
    #[test]
    fn a_hot_swap_line_names_only_the_legs_it_applied() {
        let mut hot = crate::hot_classify::HotSwap::default();
        assert_eq!(hot_swap_line(&hot, ""), None);
        hot.transitions
            .push(crate::hot_classify::TransitionPatch::default());
        assert_eq!(
            hot_swap_line(&hot, "").as_deref(),
            Some("[ipe dev watch] update-arm edit hot-swapped (no rebuild)")
        );
        hot.views.push(crate::hot_classify::ViewPatch::default());
        assert_eq!(
            hot_swap_line(&hot, "").as_deref(),
            Some("[ipe dev watch] appearance edit, update-arm edit hot-swapped (no rebuild)")
        );
    }

    /// "build ok" follows a failure once, and only when the build is good again.
    #[test]
    fn a_recovered_build_is_announced_once() {
        let restarted = |outcome| WatchEvent::Restarted {
            generation: 1,
            outcome,
        };
        let good = restarted(RestartOutcomeKind::Restarted);
        let mut health = BuildHealth::default();
        assert!(!health.observe(&good), "nothing had failed");
        assert!(!health.observe(&WatchEvent::CargoFailed { generation: 2 }));
        assert!(!health.observe(&WatchEvent::RebuildStarted { generation: 3 }));
        assert!(health.observe(&good));
        assert!(!health.observe(&good), "announced once");
        assert!(!health.observe(&WatchEvent::CompileFailed { generation: 4 }));
        assert!(!health.observe(&restarted(RestartOutcomeKind::NothingRunning)));
        assert!(health.observe(&WatchEvent::AppearanceHotSwapped {
            generation: 5,
            views: 1,
        }));
        health.mark_red();
        assert!(health.observe(&restarted(RestartOutcomeKind::UnchangedBinary)));
    }

    /// A program that ran to its own exit is a good build that finished: it
    /// ends a failure, leaves no running surface or upstream, and starts no
    /// status post or URL announcement.
    #[cfg(unix)]
    #[test]
    fn a_program_that_exits_is_a_finished_build_not_a_failed_probe() {
        use std::os::unix::process::ExitStatusExt as _;
        let exited = ipe_watch::RestartOutcome::Exited {
            status: std::process::ExitStatus::from_raw(0),
        };
        assert_eq!(restart_outcome_kind(&exited), RestartOutcomeKind::Exited);
        let mut health = BuildHealth::default();
        health.mark_red();
        assert!(health.observe(&WatchEvent::Restarted {
            generation: 1,
            outcome: RestartOutcomeKind::Exited,
        }));
        let line = ChildSurface::Line;
        assert_eq!(surface_after(&exited, Some(line), line), None);
        let none = ipe_watch::ReadinessCheck::AliveGrace {
            grace: Duration::from_millis(1),
        };
        assert_eq!(stop_first_upstream(&exited, none), UpstreamRoute::Nothing);
        assert!(!outcome_is_running(&exited));
    }

    /// Whether `refused` is a replaced-crate refusal.
    fn refused_as_replaced(refused: &Result<crate::output_dir::OwnedDir, crate::CliError>) -> bool {
        refused.as_ref().is_err_and(|r| {
            matches!(
                r,
                crate::CliError::OutputRefused(crate::output_dir::OutputRefusal::Replaced(_))
            )
        })
    }

    /// A green build with no claimed crate on record fails, its binary unstarted.
    #[test]
    fn a_green_build_without_a_claimed_crate_is_refused() {
        let refused = prove_green_crate(None, Path::new("/tmp/ipe-out"));
        assert!(refused_as_replaced(&refused), "got {refused:?}");
    }

    /// A crate swapped while cargo built it fails the build, its binary unstarted.
    #[test]
    fn a_green_build_whose_crate_was_replaced_is_refused() {
        let base =
            ipe_test_temp::temp_root().join(format!("ipe-watch-green-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("scratch base");
        let crate_path = base.join("crate");
        let claimed = crate::output_dir::OwnedDir::claim(&crate_path).expect("claim crate");
        std::fs::rename(&crate_path, base.join("aside")).expect("move crate aside");
        std::fs::create_dir(&crate_path).expect("replacement at the same path");
        let refused = prove_green_crate(Some(claimed), &crate_path);
        assert!(refused_as_replaced(&refused), "got {refused:?}");

        let fresh = base.join("fresh");
        let held = crate::output_dir::OwnedDir::claim(&fresh).expect("claim fresh crate");
        let proven = prove_green_crate(Some(held), &fresh);
        assert!(
            proven.as_ref().is_ok_and(|dir| dir.path() == fresh),
            "an untouched crate is handed back to run, got {proven:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A watch rebuild links its crate through `cargo` directly, so the crate
    /// carries the development marker from the moment it is written: a release
    /// reader refuses the binary as a development build.
    #[test]
    fn watch_rebuild_embeds_the_development_marker() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            super::REBUILD_FLOOR,
            crate::run_sandbox::EmitFloor::DevelopmentMarker
        );
        let base =
            ipe_test_temp::temp_root().join(format!("ipe-watch-floor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base)?;
        let claimed = crate::output_dir::OwnedDir::claim(&base.join("crate"))?;
        let written = super::write_emitted_project(
            &emitted_with_main("fn main() {\n    run();\n}\n"),
            &super::EmitTarget::Claimed {
                dir: claimed,
                project: None,
            },
            &crate::runtime_embed::RuntimeSource::Embedded,
            None,
            false,
            super::REBUILD_FLOOR,
            &ipe_backend_rust::RuntimeDepPlacement::Bundled,
        )?;
        assert!(
            written.dev_marked().is_ok(),
            "a watch rebuild's crate is dev-marked for its cargo step"
        );
        let main_rs = std::fs::read_to_string(written.path().join("src").join("main.rs"))?;
        assert!(
            main_rs.contains(&crate::run_sandbox::dev_floor_marker_source()),
            "the development marker is embedded, got {main_rs}"
        );
        assert!(
            main_rs.contains("fn main() {\n    // Retain the embedded capability floor"),
            "fn main retains the marker, got {main_rs}"
        );
        assert_eq!(main_rs.matches("static IPE_CAPABILITY_FLOOR").count(), 1);
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }
}

#[cfg(test)]
mod fetch_tests {
    use std::path::Path;

    use super::{CycleRefusal, fetch_and_resolve};
    use crate::CliError;
    use crate::dep_library::DepRefusalKind;
    use crate::index::{EntryVersion, IndexEntry};
    use crate::materialize::{FetchRefusal, materialize_through};
    use crate::output_dir::held::HeldDir;
    use crate::package_name::PackageName;
    use crate::project_root::{ProjectRoot, ScratchRoot, SourceTree};
    use crate::resolve::{FetchCause, FetchRefused, VerifiedPackage};

    const SOURCE: &str = "https://example.com/t-lib.git";
    const REV: &str = "0123456789abcdef0123456789abcdef01234567";

    /// Write into `dir` the `t-lib` 1.0.0 tree whose `Lib.value` is `value`.
    fn write_dep_tree(dir: &Path, value: u8) -> std::io::Result<()> {
        std::fs::create_dir_all(dir.join("src"))?;
        std::fs::write(
            dir.join("package.ipe"),
            "module Package exposing (package)\n\npackage =\n    \
             { name = \"t-lib\", version = \"1.0.0\", exposedModules = [ \"Lib\" ] }\n",
        )?;
        std::fs::write(
            dir.join("src").join("Lib.ipe"),
            format!("module Lib exposing (value)\n\nvalue =\n    {value}\n"),
        )
    }

    /// A consumer of `t-lib` with nothing cached, locked to the tree of value
    /// `1`; with it the locked sha256 and the `ipe.lock` bytes written.
    fn locked_consumer() -> (ScratchRoot, String, Vec<u8>) {
        let scratch = SourceTree::main(
            "module Main exposing (main)\n\nimport Lib\n\nmain =\n    Lib.value\n",
        )
        .field("dependencies = [ dep \"t-lib\" \"^1.0\" ]")
        .resolve()
        .expect("resolve the consumer");
        let published = crate::scratch::ScratchDir::new("watch-published").expect("scratch");
        write_dep_tree(published.path(), 1).expect("write the published tree");
        let sha = crate::resolve::hash_source_tree(published.path()).expect("hash");
        let sha = sha.as_str().to_owned();
        let lock = format!(
            "# ipe.lock\n\n[[package]]\nname = \"t-lib\"\nversion = \"1.0.0\"\n\
             source = \"{SOURCE}\"\nrev = \"{REV}\"\nsha256 = \"{sha}\"\nkind = \"index\"\n"
        );
        std::fs::write(scratch.root().path().join("ipe.lock"), &lock).expect("write ipe.lock");
        (scratch, sha, lock.into_bytes())
    }

    /// The materialiser over a registry publishing `t-lib` 1.0.0 at `sha`,
    /// whose source serves the tree of value `served` or refuses with a cause.
    fn fetch_from(
        root: &ProjectRoot,
        sha: &str,
        served: Result<u8, FetchCause>,
    ) -> Result<(), CliError> {
        let index = crate::scratch::ScratchDir::new("watch-index").expect("scratch");
        std::fs::create_dir_all(index.path().join("packages")).expect("packages dir");
        std::fs::write(
            index.path().join("packages").join("t-lib.toml"),
            format!(
                "name = \"t-lib\"\npublisher = \"tester\"\n\n[[version]]\nversion = \"1.0.0\"\n\
                 source = \"{SOURCE}\"\nrev = \"{REV}\"\nsha256 = \"{sha}\"\n\
                 capabilities = []\ndeps = []\n"
            ),
        )
        .expect("write the entry");
        let entry = |_: &PackageName| -> Result<Option<IndexEntry>, CliError> {
            crate::index::read_entry(index.path(), "t-lib").map(Some)
        };
        let fetch = |_: &PackageName,
                     _: &EntryVersion,
                     packages: &HeldDir,
                     staging: &str|
         -> Result<VerifiedPackage, FetchRefused> {
            let dest = &packages.path().join(staging);
            let io = |e| CliError::io(crate::PathRole::Cache, dest, e);
            let value = served.map_err(|cause| {
                FetchRefused::Failed(cause, io(std::io::Error::other("refused")))
            })?;
            write_dep_tree(dest, value).map_err(|e| FetchRefused::Local(io(e)))?;
            Ok(VerifiedPackage::staged_for_test(packages, staging))
        };
        materialize_through(root, &entry, &fetch).map(|_| ())
    }

    fn lock_bytes(root: &Path) -> Vec<u8> {
        std::fs::read(root.join("ipe.lock")).expect("read ipe.lock")
    }

    /// A cycle fetches the locked tree the cache lacks, reads it, and leaves
    /// `ipe.lock` as it was.
    #[test]
    fn a_cycle_fetches_a_locked_tree_the_cache_lacks() {
        let (scratch, sha, lock) = locked_consumer();
        let root = scratch.root().path();
        let resolved = fetch_and_resolve(root, &|held: &ProjectRoot| fetch_from(held, &sha, Ok(1)))
            .map_err(CycleRefusal::into_error)
            .expect("the locked tree is fetched and read");
        assert!(resolved.snapshot.module(&["Lib".to_owned()]).is_some());
        assert!(root.join(".ipe/packages/t-lib-1.0.0/src/Lib.ipe").is_file());
        assert_eq!(lock_bytes(root), lock);
    }

    /// A fetch whose tree does not hash to the lock refuses the cycle without
    /// a timed retry, caching nothing and leaving `ipe.lock` as it was.
    #[test]
    fn a_cycle_refuses_a_fetch_with_a_hash_mismatch() {
        let (scratch, sha, lock) = locked_consumer();
        let root = scratch.root().path();
        let result = fetch_and_resolve(root, &|held: &ProjectRoot| {
            fetch_from(held, &sha, Err(FetchCause::HashMismatch))
        });
        assert!(matches!(
            result,
            Err(CycleRefusal::Fetch(CliError::DependencyFetchRefused(ref refusal)))
                if matches!(
                    **refusal,
                    FetchRefusal::DependencyFetchFailed {
                        cause: FetchCause::HashMismatch,
                        ..
                    }
                )
        ));
        assert!(!root.join(".ipe/packages/t-lib-1.0.0").exists());
        assert_eq!(lock_bytes(root), lock);
    }

    /// A cached tree that does not hash to the lock is never compiled, however
    /// it reached the cache.
    #[test]
    fn a_cycle_refuses_a_cached_tree_that_is_not_the_locked_one() {
        let (scratch, sha, lock) = locked_consumer();
        let root = scratch.root().path();
        let result = fetch_and_resolve(root, &|held: &ProjectRoot| fetch_from(held, &sha, Ok(2)));
        assert!(matches!(
            result,
            Err(CycleRefusal::Resolve(CliError::DependencyRefused(ref refusal)))
                if matches!(refusal.kind(), DepRefusalKind::Tampered { .. })
        ));
        assert_eq!(lock_bytes(root), lock);
    }
}
