//! The one owner of every `cargo` child the CLI spawns to build a crate,
//! resolve its lock, or read its target directory.
//!
//! A cargo build is described as a typed value — the crate it builds, its
//! profile, its target and its output mode — and this module alone turns that
//! value into a `Command`: the `build` subcommand, the flags, the environment,
//! the lockfile policy, the pipe drains and the reap. No other module builds
//! a cargo `build` command (`tests/cargo_step_scan.rs` holds the inventory), so
//! every command path gets the same environment, the same drains and the same
//! lifetime for its cargo child.
//!
//! Both pipes of a child are drained on threads scoped to the call that spawned
//! it, so no drain outlives the build and the child is always reaped before the
//! call returns, on success and on every error. Every captured pipe has a
//! declared byte ceiling: a drain keeps reading to the end of the stream (so
//! cargo never stalls on a full pipe) but stops storing at the ceiling.
//!
//! Every cargo child starts through `spawn_cargo`, so a build script never
//! inherits a descriptor the CLI holds open and, on Linux, never outlives the
//! CLI. `spawn_cargo` takes only a `LockedCommand`, which only a `Locked`
//! proof makes, so no `cargo build` starts before its lock is proven to be the
//! pinned set, and every one replays it under `--locked`. A `cargo build` leads its own process group and is held to
//! [`CARGO_BUILD_WALL`] in every profile and in every watch rebuild: at the
//! wall the whole group (cargo, rustc, every build script) is killed and the
//! build is refused, naming the wall.
//!
//! Every byte cargo emits reaches the terminal only through this module, and
//! only sanitised and bounded: a build's progress is an `ipe` stage counting
//! the `compiler-artifact` records of cargo's JSON stream, a rendered
//! diagnostic and a relayed stderr chunk pass [`TerminalSafe`], and a crate
//! name passes the stage's single-line parse. cargo's own terminal UI is never
//! asked for.

use std::ffi::OsStr;
use std::io::{BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ipe_backend_rust::static_build::StaticTriple;

use crate::build_failure::BuildCause;
use crate::output_dir::held::{EntryKind, HeldDir};
use crate::output_dir::{OutputRefusal, OwnedDir};
use crate::pinned_deps::{Agrees, FfiPosture, LOCK_CAP, LockDrift, LockRefusal, PinnedSet};
use crate::progress::{Door, Mode, Stage};
use crate::remote_ingest::{
    Captured, GroupedChild, LOCK_FETCH_LIMITS, LOCK_RESOLVE_LIMITS, LocalCeiling, LocalRefusal,
    LocalSource, LocalWall, METADATA_LIMITS, RunError, SOURCE_UNPACK_LIMITS, run_local,
};
use crate::style::TerminalSafe;
use crate::target_dir::LinkableTargetDir;
use crate::toolchain::CargoBin;
use crate::watch::{BuildAccel, apply_build_accel_env};
use crate::{CliError, RuntimeContext, text};

/// The wall of every `cargo build`, in every profile and in every watch rebuild.
///
/// A build still running at the wall is stopped with every process it
/// started and refused as [`CliError::CargoBuildTimedOut`].
pub const CARGO_BUILD_WALL: LocalWall = LocalWall::of_secs::<CARGO_BUILD_WALL_SECS>();

/// The seconds of [`CARGO_BUILD_WALL`].
pub const CARGO_BUILD_WALL_SECS: u64 = 3600;

/// How often a build's waiter checks for its exit and its wall.
pub const BUILD_POLL: Duration = Duration::from_millis(30);

/// Bytes of a build's `--message-format=json` stdout kept; a longer stream
/// fails the build, since the stream is the record of the artifacts cargo wrote.
pub const ARTIFACT_STREAM_CAP: usize = 64 * 1024 * 1024;

/// Bytes of cargo's stderr kept for a failure diagnostic. The live relay of a
/// build forwards every byte; only the kept copy stops here, at a chunk
/// boundary, so the diagnostic shows the first errors cargo reported.
pub const STDERR_KEEP_CAP: usize = 1024 * 1024;

/// The longest stdout line of a build the live reader parses for progress,
/// the one relay ceiling a stderr chunk is cut at too.
///
/// A longer line is neither shown nor counted, though it stays in the kept
/// stream (whose own ceiling is [`ARTIFACT_STREAM_CAP`]) for the artifact and
/// failure readers. One line never needs more than the whole stream holds.
const LIVE_LINE_CAP: usize = crate::driver::RELAY_CHUNK_CAP;
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the live line cap leaves the kept stream's bound [ledger #boundary]
const _: () = assert!(LIVE_LINE_CAP > 0 && LIVE_LINE_CAP <= ARTIFACT_STREAM_CAP);

/// The crate-count relabels a plain-mode build stage prints at most: one at
/// each power of two crates built, until this many. A plain build log carries
/// at most this many, one line per [`PLAIN_HEARTBEAT`], and the opening and
/// closing lines.
const PLAIN_PROGRESS_LINES: u32 = 9;

/// The longest a running step stays silent in a plain log: its label is
/// printed again, with the elapsed time, this often.
const PLAIN_HEARTBEAT: Duration = Duration::from_secs(30);

/// How often a running step's clock wakes.
const CLOCK_TICK: Duration = Duration::from_millis(250);
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the clock would spin without waiting or the heartbeat would never advance [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(!CLOCK_TICK.is_zero() && !PLAIN_HEARTBEAT.is_zero());

/// The label of the dependency-resolve stage.
const RESOLVING: &str = "resolving the emitted crate's dependencies…";

/// The label of the dependency-download stage.
const FETCHING: &str = "fetching dependencies…";

/// How long a dependency download that fetches nothing runs before it is shown.
const FETCH_QUIET_FOR: Duration = Duration::from_secs(1);

/// The characters of a crate name a progress label shows.
const CRATE_NAME_SHOWN: usize = 64;

/// The cargo build profile. Private: a build names a [`BuildPosture`], and
/// the profile is [`BuildPosture::profile`] of it, never chosen at a build site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CargoProfile {
    /// cargo's default `dev` profile (a debug binary).
    Dev,
    /// `--release`.
    Release,
}

impl CargoProfile {
    /// The flag that selects this profile on `cargo build`, if any.
    const fn flag(self) -> Option<&'static str> {
        match self {
            Self::Dev => None,
            Self::Release => Some("--release"),
        }
    }

    /// The directory, under the build directory (and the target triple, when
    /// one is named), that cargo writes this profile's artifacts into.
    const fn dir_name(self) -> &'static str {
        match self {
            Self::Dev => "debug",
            Self::Release => "release",
        }
    }
}

/// The posture a command builds in: `ipe dev` builds for development,
/// `ipe release` for distribution.
///
/// A build's cargo profile and the directory its artifacts land in are total
/// functions of the posture, so no build step picks either one itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildPosture {
    /// `ipe dev`: cargo's `dev` profile.
    Dev,
    /// `ipe release`: cargo's `release` profile.
    Release,
}

impl BuildPosture {
    /// The cargo profile this posture builds with.
    const fn profile(self) -> CargoProfile {
        match self {
            Self::Dev => CargoProfile::Dev,
            Self::Release => CargoProfile::Release,
        }
    }

    /// The directory cargo writes this posture's artifacts for `target` into,
    /// under the build directory `target_dir`: `<target_dir>/[<triple>/]<profile>`,
    /// the layout `build_command`'s `--target` and `--release` flags select.
    #[must_use]
    pub fn artifact_dir(self, target_dir: &Path, target: CargoTarget) -> PathBuf {
        let mut dir = target_dir.to_path_buf();
        if let Some(triple) = target.triple() {
            dir.push(triple);
        }
        dir.push(self.profile().dir_name());
        dir
    }
}

/// Why cargo's JSON record named no single `.wasm` module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmArtifactRefusal {
    /// No `compiler-artifact` record names a `.wasm` directly inside the
    /// build's artifact directory.
    Missing,
    /// Records name more than one such `.wasm`: which one the build means is
    /// not known, so none is taken.
    Ambiguous,
}

/// The `.wasm` module a build wrote into `artifact_dir` (its
/// [`CargoBuild::artifact_dir`]), read from the `compiler-artifact` records of
/// cargo's `--message-format=json` stream.
///
/// A record names the module only when one of its files is a `.wasm` whose
/// parent is `artifact_dir` itself, so a record of another posture, another
/// target, another build directory or another kind of file is never taken. A
/// line that is not a whole JSON object names nothing. The path is never
/// reconstructed from the layout.
///
/// # Errors
/// [`WasmArtifactRefusal::Missing`] when no record names such a module;
/// [`WasmArtifactRefusal::Ambiguous`] when records name two different ones.
pub fn wasm_artifact(messages: &str, artifact_dir: &Path) -> Result<PathBuf, WasmArtifactRefusal> {
    let in_artifact_dir = |path: &Path| {
        path.extension().is_some_and(|ext| ext == "wasm")
            && path.parent().is_some_and(|parent| {
                parent == artifact_dir || same_existing_dir(parent, artifact_dir)
            })
    };
    let mut found: Option<PathBuf> = None;
    let records = messages
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line.trim()).ok())
        .filter(|msg| {
            msg.get("reason").and_then(serde_json::Value::as_str) == Some("compiler-artifact")
        });
    for msg in records {
        let executable = msg.get("executable").and_then(serde_json::Value::as_str);
        let filenames = msg
            .get("filenames")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str);
        for path in executable.into_iter().chain(filenames).map(PathBuf::from) {
            if !in_artifact_dir(&path) {
                continue;
            }
            match &found {
                None => found = Some(path),
                Some(seen) if *seen == path => {}
                Some(_) => return Err(WasmArtifactRefusal::Ambiguous),
            }
        }
    }
    found.ok_or(WasmArtifactRefusal::Missing)
}

/// Whether `a` and `b` name one existing directory through symlinks: cargo
/// may spell its artifact directory otherwise than the one it was handed. A
/// path that cannot be resolved names no directory.
fn same_existing_dir(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The target a cargo build compiles for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoTarget {
    /// The host triple: no `--target` flag.
    Host,
    /// A statically linked target triple (`--target <triple>`).
    Static(StaticTriple),
    /// The browser bundle, `wasm32-unknown-unknown`.
    WasmBrowser,
    /// A WASI module, `wasm32-wasip1`.
    Wasip1,
}

impl CargoTarget {
    /// The `--target` triple, or `None` for the host.
    pub(crate) const fn triple(self) -> Option<&'static str> {
        match self {
            Self::Host => None,
            Self::Static(triple) => Some(triple.as_str()),
            Self::WasmBrowser => Some("wasm32-unknown-unknown"),
            Self::Wasip1 => Some("wasm32-wasip1"),
        }
    }

    /// The cargo environment variable that sets this target's
    /// `[target.<triple>] rustflags`, or `None` for the host.
    ///
    /// A target triple's build is governed by the target-scoped rustflags its
    /// crate's own `.cargo/config.toml` carries (the wasm targets' shadow of a
    /// host `build.rustflags`, a static build's `+crt-static`). An ambient
    /// `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS` outranks that table and this
    /// variable replaces it, and a host's flags (a native linker's link-arg)
    /// break a cross link, so a target build clears all three from its child.
    pub(crate) const fn rustflags_env(self) -> Option<&'static str> {
        match self {
            Self::Host => None,
            Self::Static(StaticTriple::X8664LinuxMusl) => {
                Some("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS")
            }
            Self::Static(StaticTriple::Aarch64LinuxMusl) => {
                Some("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS")
            }
            Self::WasmBrowser => Some("CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS"),
            Self::Wasip1 => Some("CARGO_TARGET_WASM32_WASIP1_RUSTFLAGS"),
        }
    }
}

/// What a build of the emitted crate is named in its progress stage.
pub const EMITTED_PROGRAM: &str = "the emitted program";

/// How much of cargo's own progress a build shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verbosity {
    /// An `ipe` stage counting the crates cargo built, plus the
    /// dependency-resolve stage.
    Progress,
    /// No stage; cargo's diagnostics and stderr only.
    Quiet,
}

impl Verbosity {
    /// [`Self::Quiet`] when a command's `--quiet` is set, else [`Self::Progress`].
    #[must_use]
    pub const fn of_quiet(quiet: bool) -> Self {
        if quiet { Self::Quiet } else { Self::Progress }
    }
}

/// What a build's caller reads of its stdout.
///
/// Every [`CargoBuild`] runs cargo with `--message-format=json`, its stdout
/// captured (up to [`ARTIFACT_STREAM_CAP`]) and read live for progress and
/// diagnostics; the record [`CargoBuild::run`] hands back is the one
/// authoritative list of the artifacts cargo wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoOutput {
    /// The caller reads no artifact record.
    Human(Verbosity),
    /// The caller reads the artifact record [`CargoBuild::run`] returns.
    JsonStream(Verbosity),
}

impl CargoOutput {
    /// The verbosity of either mode.
    const fn verbosity(self) -> Verbosity {
        match self {
            Self::Human(verbosity) | Self::JsonStream(verbosity) => verbosity,
        }
    }
}

/// The app binary and profile a release wrapper embeds.
#[derive(Debug, Clone, Copy)]
pub struct EmbeddedApp<'a> {
    /// The built app binary.
    pub binary: &'a Path,
    /// The app's `ipe.profile`.
    pub profile: &'a Path,
}

/// The key one `ipe test` run builds its runner under.
///
/// Sixteen bytes from the operating system's random source, minted fresh per
/// run by [`TestRunKey::fresh`] and never derived from anything a previous run
/// or the project holds. The build hands [`TestRunKey::marker`] to the runner
/// through [`ipe_backend_rust::TEST_RUN_KEY_ENV`]; the runner embeds it, so a
/// binary that does not carry this run's marker was not built by this run.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TestRunKey([u8; 16]);

impl TestRunKey {
    /// The prefix of every rendered marker.
    const MARKER_PREFIX: &'static str = "ipe-test-run-key:";

    /// Mint a key no earlier run used.
    ///
    /// # Errors
    /// The random source's failure, as an I/O error.
    pub fn fresh() -> std::io::Result<Self> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(std::io::Error::from)?;
        Ok(Self(bytes))
    }

    /// The marker the runner embeds: the prefix and 32 lowercase hex digits.
    #[must_use]
    pub fn marker(&self) -> String {
        format!("{}{}", Self::MARKER_PREFIX, hex::encode(self.0))
    }
}

impl std::fmt::Debug for TestRunKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestRunKey(..)")
    }
}

/// The crate a blocking cargo build compiles.
#[derive(Debug, Clone, Copy)]
pub enum CargoCrate<'a> {
    /// A crate ipe emitted into a claimed directory, proven that directory
    /// before cargo starts and again after it succeeds: cargo reaches it by
    /// path, so a swap while it runs is detected, never trusted.
    Emitted(&'a OwnedDir),
    /// The emitted `ipe test` runner, held exactly as [`Self::Emitted`] and
    /// built with `key`'s marker in [`ipe_backend_rust::TEST_RUN_KEY_ENV`].
    TestRunner {
        /// The claimed directory holding the runner crate.
        dir: &'a OwnedDir,
        /// The key of the run this build serves.
        key: &'a TestRunKey,
    },
    /// The `ipe_wrapper` package of the verified compiler workspace `source`,
    /// a tree ipe does not own, so no output claim is proven.
    ReleaseWrapper {
        /// The verified workspace holding the `ipe_wrapper` package.
        source: &'a crate::wrapper_source::WrapperSource,
        /// The app the wrapper embeds, when the release is a single file.
        embed: Option<EmbeddedApp<'a>>,
    },
}

/// Which `Cargo.lock` a blocking build replays with `--locked`.
#[derive(Debug, Clone, Copy)]
enum LockPolicy<'a> {
    /// Replay the crate's own lock when the build's toolchain proves it
    /// current and it agrees with the pinned set, else derive it afresh from
    /// the pinned set: ipe owns the emitted crate and its lock.
    ReplayOrResolve(&'a OwnedDir),
    /// Replay the lock the tree already commits, only when its bytes are the
    /// pinned set's; never rewrite it, since ipe does not own that tree.
    Committed(&'a crate::wrapper_source::WrapperSource),
}

impl<'a> CargoCrate<'a> {
    /// The claimed directory ipe emitted this crate into, when it did.
    const fn owned(&self) -> Option<&'a OwnedDir> {
        match *self {
            Self::Emitted(dir) | Self::TestRunner { dir, .. } => Some(dir),
            Self::ReleaseWrapper { .. } => None,
        }
    }

    /// The lock this crate's build replays.
    const fn lock_policy(&self) -> LockPolicy<'a> {
        match *self {
            Self::Emitted(dir) | Self::TestRunner { dir, .. } => LockPolicy::ReplayOrResolve(dir),
            Self::ReleaseWrapper { source, .. } => LockPolicy::Committed(source),
        }
    }
}

/// Proof that a build's `Cargo.lock` is the pinned set and replays under `--locked`.
///
/// Only [`establish_lock`] (an emitted crate) and [`committed_lock_agrees`]
/// (the release wrapper) construct one.
#[derive(Debug)]
#[must_use]
struct Locked(LockOrigin);

impl Locked {
    /// The line that settles the dependency-resolve stage.
    const fn settled(&self) -> &'static str {
        match self.0 {
            LockOrigin::Replayed => "dependencies unchanged",
            LockOrigin::Seeded => "dependencies seeded from the tested set",
            LockOrigin::Committed => "dependencies pinned by the committed lock",
        }
    }

    /// `build`, made to replay the proven lock: `--locked` is passed.
    fn replay(self, mut build: Command) -> LockedCommand {
        // The proof is spent here: one lock proof admits one command.
        let Self(_) = self;
        build.arg("--locked");
        LockedCommand(build)
    }
}

/// A `cargo build` command whose lock is proven and replayed under `--locked`.
///
/// Only [`Locked::replay`] constructs one, and [`spawn_cargo`] accepts
/// nothing else, so no build can start on an unproven lock.
#[derive(Debug)]
struct LockedCommand(Command);

/// Where a [`Locked`] lock came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockOrigin {
    /// The lock on disk passed the offline `--locked` probe and agrees with
    /// the pinned set; nothing was rewritten.
    Replayed,
    /// The pinned set was written as the lock and narrowed to the crate by
    /// `cargo update --workspace`, then judged to agree with the set.
    Seeded,
    /// The tree's committed lock is the pinned set, byte for byte.
    Committed,
}

/// What the offline lock probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockProbe {
    /// The lock replays as is.
    Holds,
    /// No regular `Cargo.lock` exists, or cargo did not exit zero: resolve.
    Drifted,
}

/// One blocking `cargo build`: [`CargoBuild::run`] spawns it and returns once
/// cargo has exited and both pipes are drained.
#[derive(Debug, Clone)]
pub struct CargoBuild<'a> {
    /// The resolved `cargo`.
    pub cargo: &'a CargoBin,
    /// The crate to build; cargo runs with it as its working directory.
    pub krate: CargoCrate<'a>,
    /// The posture the build is for; it picks the cargo profile.
    pub posture: BuildPosture,
    /// The compile target.
    pub target: CargoTarget,
    /// The build directory, set as the child's `CARGO_TARGET_DIR`.
    pub target_dir: &'a LinkableTargetDir,
    /// Where stdout goes, and how much progress shows.
    pub output: CargoOutput,
    /// What is built, named in the failure diagnostic.
    pub what: &'static str,
    /// The runtime crate the build links against, when resolved.
    pub runtime: Option<RuntimeContext>,
}

impl CargoBuild<'_> {
    /// The directory this build's artifacts land in, a function of its
    /// posture, target and build directory alone.
    #[must_use]
    pub fn artifact_dir(&self) -> PathBuf {
        self.posture
            .artifact_dir(self.target_dir.path(), self.target)
    }

    /// The directory cargo runs in.
    fn dir(&self) -> &Path {
        match self.krate {
            CargoCrate::Emitted(dir) | CargoCrate::TestRunner { dir, .. } => dir.path(),
            CargoCrate::ReleaseWrapper { source, .. } => source.root(),
        }
    }

    /// The `cargo build` command, before the lockfile flag and the pipes.
    fn command(&self) -> Command {
        let mut cmd = build_command(
            self.cargo.path(),
            self.dir(),
            self.target_dir.path(),
            self.posture,
            self.target,
        );
        match self.krate {
            CargoCrate::Emitted(_) => {}
            CargoCrate::TestRunner { key, .. } => {
                cmd.env(ipe_backend_rust::TEST_RUN_KEY_ENV, key.marker());
            }
            CargoCrate::ReleaseWrapper { embed, .. } => {
                cmd.args(["--package", "ipe_wrapper"]);
                if let Some(app) = embed {
                    // The wrapper's `build.rs` copies these into `OUT_DIR` and
                    // enables its `embed_mode` cfg.
                    cmd.env(ipe_env::registry::EMBED_APP.name(), app.binary)
                        .env(ipe_env::registry::EMBED_PROFILE.name(), app.profile);
                }
            }
        }
        cmd
    }

    /// Build against a pinned dependency graph and return the captured stdout,
    /// cargo's JSON record.
    ///
    /// Every build passes `--locked`, so a transitive point release cannot
    /// change a build with no source change, and any lock-to-manifest drift
    /// fails at `ipe` time. An emitted crate keeps its own `Cargo.lock` across
    /// runs: the pin holds while an offline `--locked` probe by the build's
    /// toolchain proves it current, and is resolved afresh only once a resolve
    /// input drifts. The release wrapper replays the workspace's committed
    /// lock and never rewrites it. stderr is relayed live, sanitised and
    /// indented one shared column, and kept unindented (up to
    /// [`STDERR_KEEP_CAP`]) for the failure diagnostic. A
    /// [`Verbosity::Progress`] build shows a stage counting the crates cargo
    /// built; every build shows each rendered compiler diagnostic as it comes.
    ///
    /// # Errors
    /// - [`CliError::Io`] if cargo cannot be spawned, waited on, or read, or
    ///   its artifact stream passes [`ARTIFACT_STREAM_CAP`].
    /// - [`CliError::EmittedBuildFailed`] if the resolve or the build exits
    ///   non-zero.
    /// - [`CliError::CargoBuildTimedOut`] if the build runs past
    ///   [`CARGO_BUILD_WALL`]; every process it started is killed.
    /// - [`CliError::LocalLimitExceeded`] if the lock probe or the resolve
    ///   crosses a ceiling.
    /// - [`CliError::OutputRefused`] if an emitted crate's directory
    ///   was replaced before or while cargo ran, or its `Cargo.lock` is a
    ///   symlink or reparse point.
    /// - [`CliError::ToolchainBelowFloor`] if the compiler the build command
    ///   would run is older than the pin, or it or its version cannot be
    ///   resolved.
    pub fn run(&self) -> Result<String, CliError> {
        self.run_within(CARGO_BUILD_WALL)
    }

    /// [`Self::run`] with the build held to `wall`.
    fn run_within(&self, wall: LocalWall) -> Result<String, CliError> {
        if let Some(dir) = self.krate.owned() {
            dir.verify()?;
        }
        let cmd = self.command();
        crate::toolchain::require_floor(&crate::toolchain::resolve_build_rustc(&cmd)?)?;
        let locked = match self.krate.lock_policy() {
            LockPolicy::ReplayOrResolve(owned) => {
                establish_lock(&cmd, owned, self.output.verbosity())?
            }
            LockPolicy::Committed(source) => committed_lock_agrees(source)?,
        };
        if self.output.verbosity() == Verbosity::Progress {
            fetch_dependencies(&cmd, LOCK_FETCH_LIMITS);
        }
        let program = PathBuf::from(cmd.get_program());
        let cmd = locked.replay(cmd);
        let (stderr, mode) = stage_stream();
        let live = Mutex::new(Live::new(stderr, mode, self.output.verbosity(), self.what));
        let drained = run_to_exit(cmd, ARTIFACT_STREAM_CAP, wall, &live)
            .map_err(|source| CliError::io(crate::PathRole::Tool, &program, source))?;
        let verdict = self.verdict(drained);
        let outcome = verdict.as_ref().map(|_| ()).map_err(crate::CliError::fault);
        live.into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .finish(outcome);
        let stdout = verdict?;
        if let Some(dir) = self.krate.owned() {
            dir.verify()?;
        }
        Ok(stdout)
    }

    /// The build's captured stdout, or why the drained build failed.
    ///
    /// A build stopped at its wall outranks every other failure, since its
    /// exit and its streams were cut by the stop. A stderr that could not be
    /// read outranks a non-zero exit, so a partial stderr is never rendered as
    /// the build's diagnostic.
    fn verdict(&self, drained: Drained<BuildExit>) -> Result<String, CliError> {
        let io_err =
            |source: std::io::Error| CliError::io(crate::PathRole::BuildOutput, self.dir(), source);
        let status = match drained.waited {
            BuildExit::Exited(status) => status,
            BuildExit::TimedOut(wall) => return Err(CliError::CargoBuildTimedOut { wall }),
        };
        if let Some(e) = drained.stderr.error {
            return Err(io_err(e));
        }
        if !status.success() {
            return Err(emitted_build_failed(
                self.what,
                status.code(),
                self.krate.owned().map(OwnedDir::path),
                &drained.stdout.text,
                &drained.stderr.text,
                self.runtime.clone(),
            ));
        }
        if let Some(e) = drained.stdout.error {
            return Err(io_err(e));
        }
        Ok(drained.stdout.text)
    }
}

/// The directory a Cargo config makes cargo write `crate_dir`'s build output to,
/// read from `cargo metadata --no-deps` with `CARGO_TARGET_DIR` removed.
///
/// The environment variable is read separately, by
/// [`crate::target_dir::TargetDirSources::gather`], so this reports only what
/// the crate's Cargo config pins (its own `target` when nothing does). The
/// child runs under [`METADATA_LIMITS`] with stdin closed.
///
/// # Errors
/// - [`CliError::LocalLimitExceeded`] if cargo crosses a ceiling (its document
///   is refused whole, never parsed truncated); its process group is killed.
/// - [`CliError::Io`] if cargo cannot be spawned or waited on.
/// - [`CliError::ChildPipeHeld`] if a process cargo started holds a pipe open.
/// - [`CliError::Usage`] if it exits non-zero or its document is not JSON or
///   carries no target directory.
pub fn target_directory(cargo: &Path, crate_dir: &Path) -> Result<PathBuf, CliError> {
    target_directory_within(cargo, crate_dir, METADATA_LIMITS)
}

/// [`target_directory`] held to `ceiling`.
fn target_directory_within(
    cargo: &Path,
    crate_dir: &Path,
    ceiling: LocalCeiling,
) -> Result<PathBuf, CliError> {
    let mut cmd = Command::new(cargo);
    cmd.args(["metadata", "--format-version", "1", "--no-deps"])
        .env_remove("CARGO_TARGET_DIR")
        .current_dir(crate_dir);
    let captured = run_local(cmd, ceiling, LocalSource::CargoMetadata)
        .map_err(|e| local_run_error(cargo, e))?;
    if !captured.status.success() {
        return Err(CliError::Usage(text::msg::cargo_metadata_failed(
            &crate_dir.display(),
            &captured.stderr.to_terminal(),
        )));
    }
    let meta: serde_json::Value = serde_json::from_slice(&captured.stdout)
        .map_err(|e| CliError::Usage(text::msg::cargo_metadata_unparsable(&e)))?;
    meta.get("target_directory")
        .and_then(serde_json::Value::as_str)
        .map(PathBuf::from)
        .ok_or_else(|| CliError::Usage(text::msg::cargo_metadata_no_target_dir()))
}

/// One `ipe dev watch` rebuild, described on the watch loop's thread.
///
/// [`WatchBuild::request`] detaches it from these borrows,
/// [`WatchRequest::lock`] proves its lock off the loop (the resolve may go
/// online), and [`LockedWatchBuild::spawn`] starts cargo and returns at once,
/// so the loop can kill a superseded build. A rebuild replays its lock under
/// `--locked` exactly as a one-shot build does: the lock is proven against the
/// pinned set before every rebuild, so an import that changes the crate's
/// dependencies narrows the pinned set again, never letting cargo pick the
/// newest releases.
pub struct WatchBuild<'a> {
    /// The `cargo` to run ([`crate::watch::WatchOptions::cargo_path`]).
    pub cargo: &'a Path,
    /// The emitted crate, proven to carry the development marker; cargo runs
    /// with it as its working directory.
    pub krate: crate::DevMarkedCrate<'a>,
    /// The session's build directory, set as the child's `CARGO_TARGET_DIR`.
    pub target_dir: &'a LinkableTargetDir,
    /// The compiler acceleration for this rebuild.
    pub accel: &'a BuildAccel,
}

impl WatchBuild<'_> {
    /// The posture every watch rebuild builds in.
    const POSTURE: BuildPosture = BuildPosture::Dev;

    /// The target every watch rebuild compiles for.
    const TARGET: CargoTarget = CargoTarget::Host;

    /// The directory a watch rebuild's artifacts land in under the session's
    /// build directory `target_dir`.
    #[must_use]
    pub fn artifact_dir_in(target_dir: &Path) -> PathBuf {
        Self::POSTURE.artifact_dir(target_dir, Self::TARGET)
    }

    /// The rebuild's `cargo build --message-format=json` command, before the lockfile flag.
    fn command(&self) -> Command {
        let mut cmd = build_command(
            self.cargo,
            self.krate.path(),
            self.target_dir.path(),
            Self::POSTURE,
            Self::TARGET,
        );
        apply_build_accel_env(&mut cmd, self.accel);
        cmd
    }

    /// The rebuild as an owned request, for the thread that proves its lock and spawns it.
    #[must_use]
    pub fn request(&self) -> WatchRequest {
        WatchRequest {
            build: self.command(),
            krate: self.krate.dir().clone(),
        }
    }
}

/// A watch rebuild whose lock is not proven yet: it can be locked, never spawned.
#[derive(Debug)]
pub struct WatchRequest {
    /// The rebuild's command, before the lockfile flag.
    build: Command,
    /// The claimed directory of the dev-marked crate it builds.
    krate: OwnedDir,
}

impl WatchRequest {
    /// Prove the rebuild's lock exactly as a one-shot build does
    /// ([`establish_lock`]), once the crate directory and the toolchain floor
    /// hold; a [`Verbosity::Progress`] proof shows its stages and downloads the
    /// locked dependencies.
    ///
    /// It blocks, and may reach the registry once, so the watch runs it on the
    /// rebuild's waiter thread, never on its event loop.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] when the crate directory was replaced; the
    /// refusals of [`crate::toolchain::require_floor`] and [`establish_lock`].
    pub fn lock(self, verbosity: Verbosity) -> Result<LockedWatchBuild, CliError> {
        self.krate.verify()?;
        crate::toolchain::require_floor(&crate::toolchain::resolve_build_rustc(&self.build)?)?;
        let locked = establish_lock(&self.build, &self.krate, verbosity)?;
        if verbosity == Verbosity::Progress {
            fetch_dependencies(&self.build, LOCK_FETCH_LIMITS);
        }
        Ok(LockedWatchBuild {
            build: locked.replay(self.build),
        })
    }
}

/// A watch rebuild whose lock is proven, ready to spawn under `--locked`.
#[derive(Debug)]
pub struct LockedWatchBuild {
    build: LockedCommand,
}

impl LockedWatchBuild {
    /// Spawn the rebuild, its pipes taken for [`CargoPipes::drain_watched`].
    ///
    /// The caller holds the rebuild to [`CARGO_BUILD_WALL`].
    ///
    /// # Errors
    /// The spawn error when cargo cannot be started, or the refusal of
    /// `spawn_cargo`.
    pub fn spawn(self) -> std::io::Result<(GroupedChild, CargoPipes)> {
        let mut child = spawn_cargo(self.build)?;
        let pipes = CargoPipes::take(&mut child, ARTIFACT_STREAM_CAP);
        Ok((child, pipes))
    }
}

/// The `cargo build` every build kind shares: program, subcommand, working
/// directory, build directory, profile, target and the JSON message stream.
///
/// `target_dir` is always set as `CARGO_TARGET_DIR`, so the directory cargo
/// writes to is the one the caller resolved and reads artifacts back from,
/// never one an inherited variable or a Cargo config picks.
///
/// Every build passes `-q`: cargo's own status lines never reach the user, and
/// progress is `ipe`'s stage counting the JSON records.
fn build_command(
    cargo: &Path,
    dir: &Path,
    target_dir: &Path,
    posture: BuildPosture,
    target: CargoTarget,
) -> Command {
    let mut cmd = Command::new(cargo);
    // Outside the terminal's foreground group a terminal read would stop the
    // build, so stdin is the null device.
    cmd.arg("build")
        .current_dir(dir)
        .env("CARGO_TARGET_DIR", target_dir)
        .stdin(Stdio::null());
    if let Some(flag) = posture.profile().flag() {
        cmd.arg(flag);
    }
    if let Some(triple) = target.triple() {
        cmd.args(["--target", triple]);
    }
    if let Some(target_rustflags) = target.rustflags_env() {
        cmd.env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove(target_rustflags);
    }
    cmd.args(["--message-format=json", "-q"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Start a `cargo build` child as the leader of its own process group.
///
/// Only a [`LockedCommand`] starts, so every build replays a proven lock.
///
/// The child starts through the runtime's hardened spawner, so it inherits no
/// descriptor beyond its three standard streams and, on Linux, dies with the
/// CLI. The group lets the wall stop every process the build started.
///
/// # Errors
/// The spawn refusal, as an I/O error, when the spawner is unavailable, this
/// host does not list its open descriptors, a signal ended every detached
/// group, or cargo cannot be started.
fn spawn_cargo(cmd: LockedCommand) -> std::io::Result<GroupedChild> {
    GroupedChild::spawn(cmd.0)
}

/// How a waited `cargo build` ended.
#[derive(Debug)]
pub enum BuildExit {
    /// cargo exited on its own, with this status.
    Exited(ExitStatus),
    /// cargo was still running at this wall; every process of its group was killed.
    TimedOut(LocalWall),
}

/// Spawn `cmd`, drain its pipes while waiting on it under `wall`, showing
/// them through `live`, and return how it ended with both drains; the child is
/// reaped before this returns.
fn run_to_exit<W: Write + Send + 'static>(
    cmd: LockedCommand,
    stdout_cap: usize,
    wall: LocalWall,
    live: &Mutex<Live<W>>,
) -> std::io::Result<Drained<BuildExit>> {
    let mut child = spawn_cargo(cmd)?;
    let pipes = CargoPipes::take(&mut child, stdout_cap);
    let started = Instant::now();
    let Drained {
        waited,
        stdout,
        stderr,
    } = pipes.drain_into(live, || wait_within(&mut child, started, wall));
    Ok(Drained {
        waited: waited?,
        stdout,
        stderr,
    })
}

/// Wait for `child` to exit, killing its whole group once `wall` has passed since `started`.
///
/// The child is reaped before this returns, on every path, so the pipe drains
/// reach end-of-stream.
///
/// # Errors
/// The child's state could not be read or it could not be reaped, or a
/// signal ended every detached group.
fn wait_within(
    child: &mut GroupedChild,
    started: Instant,
    wall: LocalWall,
) -> std::io::Result<BuildExit> {
    loop {
        match child.exited() {
            Ok(true) => return child.reap().map(BuildExit::Exited),
            Ok(false) => {}
            Err(e) => {
                child.kill();
                // The read error is the outcome; the stop only reaps.
                let _ = child.finish();
                return Err(e);
            }
        }
        if started.elapsed() >= wall.limit().get() {
            child.kill();
            child.finish()?;
            return Ok(BuildExit::TimedOut(wall));
        }
        std::thread::sleep(BUILD_POLL);
    }
}

/// The refusal of a failed build of `what`, its cause read once.
///
/// `exit` is cargo's exit code (`None` when a signal stopped it) and `emitted`
/// the directory of the generated crate, when the build compiled one.
/// Under `--message-format=json` rustc's diagnostics reach stdout as
/// `compiler-message` records, never stderr, so their rendered text leads the
/// kept text, then cargo's own stderr.
/// `cargo_json_stdout` is empty for a build whose stdout was not captured.
#[must_use]
pub fn emitted_build_failed(
    what: &'static str,
    exit: Option<i32>,
    emitted: Option<&Path>,
    cargo_json_stdout: &str,
    stderr: &str,
    runtime: Option<RuntimeContext>,
) -> CliError {
    let stderr = TerminalSafe::sanitize(stderr);
    let cause = BuildCause::classify(exit, emitted, cargo_json_stdout, stderr.as_str());
    let mut text = rendered_diagnostics(cargo_json_stdout);
    text.push_str(stderr.as_str());
    CliError::EmittedBuildFailed {
        what,
        code: exit.unwrap_or(1),
        stderr: TerminalSafe::sanitize(&text),
        runtime,
        cause: Box::new(cause),
    }
}

/// The `message.rendered` text of every `compiler-message` record in a JSON build's stdout, in order.
///
/// Kept to [`STDERR_KEEP_CAP`] bytes, whole messages only, so the diagnostic
/// is bounded like a kept stderr.
fn rendered_diagnostics(cargo_json_stdout: &str) -> String {
    let mut rendered = String::new();
    for line in cargo_json_stdout.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value.get("reason").and_then(serde_json::Value::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(text) = value
            .get("message")
            .and_then(|message| message.get("rendered"))
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        if rendered.len().saturating_add(text.len()) > STDERR_KEEP_CAP {
            break;
        }
        rendered.push_str(text);
    }
    rendered
}

/// Prove the emitted crate's `Cargo.lock` replays and agrees with the pinned set, or derive it from the set.
///
/// The offline probe ([`probe_lock_within`]) runs first, under
/// [`LOCK_RESOLVE_LIMITS`], and a lock it holds is judged against the pinned
/// set ([`crate::pinned_deps::pinned_set`]). Every other lock (absent,
/// drifted, or disagreeing) is replaced by the set's own bytes and narrowed
/// to this crate by `cargo update --workspace`, offline first under
/// [`LOCK_RESOLVE_LIMITS`] and online once only if that fails, under
/// [`LOCK_FETCH_LIMITS`]; the result is judged again. Both steps are the one silent gap before cargo's own
/// progress starts, so a [`Verbosity::Progress`] build covers them with one
/// stage, settled before the relay starts.
///
/// # Errors
/// - [`CliError::OutputRefused`] if `Cargo.lock` is a symlink or reparse
///   point, or the crate directory was replaced.
/// - [`CliError::LockDrift`] if the derived lock disagrees with the pinned
///   set, or the set embedded in `ipe` cannot be read; the derived lock is
///   left in place and nothing is built.
/// - [`CliError::LocalLimitExceeded`] if the probe or an update crosses a ceiling.
/// - [`CliError::Io`] if either cannot be spawned or waited on.
/// - [`CliError::ChildPipeHeld`] if a process either started holds a pipe open.
/// - [`CliError::EmittedBuildFailed`] if the online update exits non-zero
///   (the registry unreachable, for one).
fn establish_lock(
    build: &Command,
    crate_dir: &OwnedDir,
    verbosity: Verbosity,
) -> Result<Locked, CliError> {
    if verbosity == Verbosity::Quiet {
        return derive_lock(build, crate_dir);
    }
    let (stderr, mode) = stage_stream();
    let mut stage = Stage::with_mode(stderr, mode, RESOLVING);
    let locked = timed(&mut stage, mode, RESOLVING, || {
        derive_lock(build, crate_dir)
    });
    match &locked {
        Ok(locked) => stage.success(locked.settled()),
        Err(_) => stage.failure(crate::screen::Fault::User, "dependency resolution failed"),
    }
    locked
}

/// Lock an emitted crate to the pinned set before its owner receives it.
///
/// No build runs: the crate's `Cargo.lock` is derived and judged exactly as a
/// build of it would ([`establish_lock`]), by the toolchain resolved in
/// `crate_dir`.
///
/// # Errors
/// The refusals of [`crate::toolchain::require_floor`] and [`establish_lock`].
pub fn lock_handover(
    cargo: &CargoBin,
    crate_dir: &OwnedDir,
    verbosity: Verbosity,
) -> Result<(), CliError> {
    let build = build_command(
        cargo.path(),
        crate_dir.path(),
        &crate_dir.path().join("target"),
        BuildPosture::Release,
        CargoTarget::Host,
    );
    crate::toolchain::require_floor(&crate::toolchain::resolve_build_rustc(&build)?)?;
    establish_lock(&build, crate_dir, verbosity).map(drop)
}

/// Download the crates the proven lock names before the build, under a stage of
/// their own, so a slow download does not read as a slow compile.
///
/// The stage shows only when the step downloads or runs past
/// [`FETCH_QUIET_FOR`], so a warm build or rebuild prints no line for it.
///
/// A failed download is not the build's outcome: cargo fetches what is still
/// missing while it builds, and reports its own failure.
fn fetch_dependencies(build: &Command, ceiling: LocalCeiling) {
    let Some(dir) = build.get_current_dir() else {
        return;
    };
    let mut fetch = Command::new(build.get_program());
    fetch
        .args(["fetch", "--locked", "--target"])
        .arg(build_target(build))
        .current_dir(dir);
    forward_build_env(build, &mut fetch);
    let (_, mode) = stage_stream();
    let (fetched, stage) = shown_when_notable(
        || Stage::with_mode(stage_stream().0, mode, FETCHING),
        mode,
        FETCHING,
        FETCH_QUIET_FOR,
        || run_local(fetch, ceiling, LocalSource::LockFetch),
        |fetched| {
            fetched
                .as_ref()
                .is_ok_and(|captured| reports_a_download(captured.stderr.bytes()))
        },
    );
    let Some(stage) = stage else {
        return;
    };
    if fetched.is_ok_and(|captured| captured.status.success()) {
        stage.success("dependencies ready");
    } else {
        stage.failure(
            crate::screen::Fault::User,
            "dependency download failed; the build retries it",
        );
    }
}

/// Whether cargo's status lines in `stderr` (`Downloading`, `Downloaded`)
/// report a download.
fn reports_a_download(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr);
    text.contains("Downloading") || text.contains("Downloaded")
}

/// The triple `build` names with `--target`, else cargo's name for the host.
fn build_target(build: &Command) -> &OsStr {
    let mut args = build.get_args();
    while let Some(arg) = args.next() {
        if arg == "--target"
            && let Some(triple) = args.next()
        {
            return triple;
        }
    }
    OsStr::new("host-tuple")
}

/// Run `work` under `stage`, printing `label` again with the elapsed time at
/// each [`Beat`].
fn timed<T>(
    stage: &mut Stage<std::io::Stderr>,
    mode: Mode,
    label: &str,
    work: impl FnOnce() -> T,
) -> T {
    let mut beat = Beat::new(mode);
    with_clock(
        move |elapsed| {
            if beat.due(elapsed) {
                stage.relabel(format!("{label} {}", elapsed_text(elapsed)));
            }
        },
        work,
    )
}

/// Run `work`, opening a stage with `open` only when there is something to
/// tell: `work` is still running after `delay`, or `notable` holds for what it
/// returned. An opened stage prints `label` again at each [`Beat`].
///
/// Returns what `work` returned and the stage still to be settled, if one opened.
fn shown_when_notable<W: Write + Send + 'static, T>(
    mut open: impl FnMut() -> Stage<W> + Send,
    mode: Mode,
    label: &str,
    delay: Duration,
    work: impl FnOnce() -> T,
    notable: impl FnOnce(&T) -> bool,
) -> (T, Option<Stage<W>>) {
    let mut stage = None;
    let mut beat = Beat::new(mode);
    let out = with_clock(
        |elapsed| {
            if elapsed < delay {
                return;
            }
            let stage = stage.get_or_insert_with(&mut open);
            if beat.due(elapsed) {
                stage.relabel(format!("{label} {}", elapsed_text(elapsed)));
            }
        },
        work,
    );
    let stage = stage.or_else(|| notable(&out).then(&mut open));
    (out, stage)
}

/// Run `work` on this thread while `tick` is called, every [`CLOCK_TICK`], with
/// the time since `work` started.
///
/// A clock thread the OS refuses leaves `work` running with no tick.
fn with_clock<T>(mut tick: impl FnMut(Duration) + Send, work: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let _clock = std::thread::Builder::new().spawn_scoped(scope, move || {
            while matches!(
                stopped.recv_timeout(CLOCK_TICK),
                Err(RecvTimeoutError::Timeout)
            ) {
                tick(started.elapsed());
            }
        });
        let out = work();
        drop(stop);
        out
    })
}

/// When a running step's label is printed again.
struct Beat {
    mode: Mode,
    /// The whole seconds a terminal label shows.
    shown_secs: u64,
    /// The elapsed time of the next plain line.
    next_plain: Duration,
}

impl Beat {
    /// The beat of a step drawn in `mode`, not yet printed again.
    const fn new(mode: Mode) -> Self {
        Self {
            mode,
            shown_secs: 0,
            next_plain: PLAIN_HEARTBEAT,
        }
    }

    /// Whether the label is printed again at `elapsed`: on a terminal at each
    /// new whole second, in a plain log once per [`PLAIN_HEARTBEAT`], and in
    /// neither past [`CARGO_BUILD_WALL`].
    fn due(&mut self, elapsed: Duration) -> bool {
        if elapsed > CARGO_BUILD_WALL.limit().get() {
            return false;
        }
        match self.mode {
            Mode::Terminal => {
                let secs = elapsed.as_secs();
                let new = secs != self.shown_secs;
                self.shown_secs = secs;
                new
            }
            Mode::Plain => {
                if elapsed < self.next_plain {
                    return false;
                }
                while self.next_plain <= elapsed {
                    self.next_plain = self.next_plain.saturating_add(PLAIN_HEARTBEAT);
                }
                true
            }
        }
    }
}

/// `elapsed` in whole seconds, as `45s` or `1m 05s`.
fn elapsed_text(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else {
        format!("{}m {:02}s", secs / 60, secs % 60)
    }
}

/// Whether `artifact_dir` holds a compiled dependency (`deps/*.rlib`).
#[must_use]
pub fn holds_compiled_deps(artifact_dir: &Path) -> bool {
    std::fs::read_dir(artifact_dir.join("deps")).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|entry| entry.path().extension().is_some_and(|ext| ext == "rlib"))
    })
}

/// What a build into `artifact_dir` says before it starts when no dependency is
/// compiled there yet; `None` once one is.
///
/// `later_builds_reuse` adds that later builds reuse them, so it is true only
/// when the build directory and the runtime are both shared between builds.
#[must_use]
pub fn first_build_notice(artifact_dir: &Path, later_builds_reuse: bool) -> Option<&'static str> {
    if holds_compiled_deps(artifact_dir) {
        return None;
    }
    Some(if later_builds_reuse {
        "first build here: compiling its dependencies, so this one is slow; later builds reuse them"
    } else {
        "first build here: compiling its dependencies, so this one is slow"
    })
}

/// The verdict of [`establish_lock`], without its stage.
fn derive_lock(build: &Command, crate_dir: &OwnedDir) -> Result<Locked, CliError> {
    let dir = crate_dir.path();
    let set = crate::pinned_deps::pinned_set()
        .map_err(|drift| lock_drift(dir, FfiPosture::FfiFree, drift))?;
    let held = held_crate(crate_dir)?;
    let posture = ffi_posture(&held)?;
    if probe_lock_within(build, crate_dir, LOCK_RESOLVE_LIMITS)? == LockProbe::Holds
        && judge_lock(&held, set, posture)?.is_ok()
    {
        return Ok(Locked(LockOrigin::Replayed));
    }
    seed_lock(&held, set)?;
    let env = LockEnv::Build(build);
    let offline = update_lock_offline_within(env, dir, LOCK_RESOLVE_LIMITS)?;
    let updated = if offline.status.success() {
        offline
    } else {
        update_lock_online_within(env, dir, LOCK_FETCH_LIMITS)?
    };
    if !updated.status.success() {
        return Err(emitted_build_failed(
            "the emitted crate's dependency lock",
            updated.status.code(),
            None,
            "",
            updated.stderr.to_terminal().as_str(),
            None,
        ));
    }
    judge_lock(&held, set, posture)?
        .map(|Agrees { .. }| Locked(LockOrigin::Seeded))
        .map_err(|drift| lock_drift(dir, posture, drift))
}

/// The file name of every lock ipe reads or writes.
const LOCK_NAME: &str = "Cargo.lock";

/// The refusal of the lock in `dir`, judged under `posture`.
fn lock_drift(dir: &Path, posture: FfiPosture, drift: LockDrift) -> CliError {
    CliError::LockDrift(Box::new(refusal_of(dir, posture, drift)))
}

/// The typed refusal of the lock in `dir`, judged under `posture`.
fn refusal_of(dir: &Path, posture: FfiPosture, drift: LockDrift) -> LockRefusal {
    LockRefusal {
        lock: dir.join(LOCK_NAME),
        posture,
        drift,
    }
}

/// The claimed crate directory, held and proven to be the one claimed.
///
/// # Errors
/// [`OutputRefusal::Replaced`] when the path is absent or names another
/// directory; as [`HeldDir::open`] otherwise.
fn held_crate(crate_dir: &OwnedDir) -> Result<HeldDir, CliError> {
    match HeldDir::open(crate_dir.path(), crate::PathRole::BuildOutput)? {
        Some(held) if held.id()? == crate_dir.id() => Ok(held),
        Some(_) | None => Err(OutputRefusal::Replaced(crate_dir.path().to_path_buf()).into()),
    }
}

/// The FFI posture of the crate held at `dir`: FFI-bearing exactly when it emits `src/ffi.rs`.
///
/// # Errors
/// [`CliError::OutputRefused`] when `src` is a link or not a directory;
/// [`CliError::Io`] on a filesystem failure.
fn ffi_posture(dir: &HeldDir) -> Result<FfiPosture, CliError> {
    let Some(src) = dir.child(OsStr::new("src"))? else {
        return Ok(FfiPosture::FfiFree);
    };
    Ok(match src.kind_of(&src.entry(OsStr::new("ffi.rs"))?)? {
        EntryKind::Other => FfiPosture::FfiBearing,
        EntryKind::Absent | EntryKind::Directory | EntryKind::Symlink => FfiPosture::FfiFree,
    })
}

/// Replace the lock of the crate held at `dir` with the pinned set's own bytes.
///
/// # Errors
/// [`OutputRefusal::Symlink`] for a link at the lock; [`CliError::Io`] on a
/// filesystem failure.
fn seed_lock(dir: &HeldDir, set: &PinnedSet) -> Result<(), CliError> {
    dir.write_file(OsStr::new(LOCK_NAME), None, |file| {
        file.write_all(set.seed_bytes())
    })
}

/// Judge the lock of the crate held at `dir` against `set` under `posture`.
///
/// # Errors
/// As [`HeldDir::read_file_capped`] under [`LOCK_CAP`]: the lock absent, a
/// link, not a regular file, past the cap, or not UTF-8.
fn judge_lock(
    dir: &HeldDir,
    set: &PinnedSet,
    posture: FfiPosture,
) -> Result<Result<Agrees, LockDrift>, CliError> {
    let text = dir.read_file_capped(&dir.entry(OsStr::new(LOCK_NAME))?, LOCK_CAP)?;
    Ok(set.judge_text(&text, posture))
}

/// Prove a release wrapper's committed lock is the pinned set, byte for byte.
///
/// The bytes judged are the ones [`crate::wrapper_source::WrapperSource`]
/// read through its held root, so no second read is trusted.
///
/// # Errors
/// [`CliError::LockDrift`] with [`LockDrift::WrapperDiffers`] when the bytes
/// differ, or [`LockDrift::SetUnreadable`] when the embedded set does not parse.
fn committed_lock_agrees(
    source: &crate::wrapper_source::WrapperSource,
) -> Result<Locked, CliError> {
    let root = source.root();
    let set = crate::pinned_deps::pinned_set()
        .map_err(|drift| lock_drift(root, FfiPosture::FfiFree, drift))?;
    if source.lock_bytes() == set.seed_bytes() {
        Ok(Locked(LockOrigin::Committed))
    } else {
        Err(lock_drift(
            root,
            FfiPosture::FfiFree,
            LockDrift::WrapperDiffers,
        ))
    }
}

/// Whether the toolchain of `build` replays `crate_dir`'s `Cargo.lock` unchanged, offline.
///
/// The lock is classified first without following a link: a symlink or
/// reparse point is refused, and an absent lock or a directory is drifted
/// without starting a process. Otherwise the offline update
/// `cargo update --workspace --locked --offline` runs with the build's
/// program, directory and environment:
/// `--locked` makes cargo exit non-zero on any change the lock would need (a
/// manifest, a path dependency, a `[patch]` or source-replacement config, a
/// lock format this cargo rewrites), `--workspace` keeps every non-member
/// pin, and `--offline` keeps the probe off the network. Its exit alone is the
/// verdict; its stderr is never parsed.
///
/// # Errors
/// - [`CliError::OutputRefused`] if `Cargo.lock` is a symlink or reparse point,
///   or a directory above it was replaced.
/// - [`CliError::LocalLimitExceeded`] if the probe crosses a ceiling; its
///   process group is killed.
/// - [`CliError::Io`] if cargo cannot be spawned or waited on.
/// - [`CliError::ChildPipeHeld`] if a process cargo started holds a pipe open.
fn probe_lock_within(
    build: &Command,
    crate_dir: &OwnedDir,
    ceiling: LocalCeiling,
) -> Result<LockProbe, CliError> {
    let lock_file = crate_dir.path_to("Cargo.lock")?;
    match lock_file.entry_kind()? {
        EntryKind::Absent | EntryKind::Directory => return Ok(LockProbe::Drifted),
        EntryKind::Symlink => {
            return Err(crate::output_dir::OutputRefusal::Symlink(lock_file.path()).into());
        }
        EntryKind::Other => {}
    }
    let dir = crate_dir.path();
    let mut probe = Command::new(build.get_program());
    probe
        .args(["update", "--workspace", "--locked", "--offline"])
        .current_dir(dir);
    forward_build_env(build, &mut probe);
    let captured = run_local(probe, ceiling, LocalSource::LockProbe)
        .map_err(|e| local_run_error(Path::new(build.get_program()), e))?;
    Ok(if captured.status.success() {
        LockProbe::Holds
    } else {
        LockProbe::Drifted
    })
}

/// Give `child` exactly the environment `build` sets and removes.
///
/// A lock step then runs under the toolchain and configuration that consume
/// its lock.
fn forward_build_env(build: &Command, child: &mut Command) {
    for (key, val) in build.get_envs() {
        match val {
            Some(v) => child.env(key, v),
            None => child.env_remove(key),
        };
    }
}

/// The program and environment a lock update runs with.
#[derive(Debug, Clone, Copy)]
enum LockEnv<'a> {
    /// The build command's program and environment, so the lock comes from
    /// the toolchain that consumes it.
    Build(&'a Command),
    /// A gate's `cargo`, confined to its scratch by [`confine_to_gate`].
    Gate {
        /// The `cargo` to run.
        cargo: &'a Path,
        /// The toolchain homes set over the gate environment.
        homes: ToolHomes<'a>,
        /// The proven-private working directory.
        scratch: &'a Path,
    },
}

/// The toolchain homes a host-side cargo child is given explicitly, as
/// `NAME`/directory pairs, so it reads and writes the very homes a later
/// step (the Tier-2 jail) binds. Empty leaves the homes the child resolves.
pub type ToolHomes<'a> = &'a [(&'static str, &'a Path)];

/// Set each toolchain home of `homes` on `child`.
fn apply_tool_homes(homes: ToolHomes<'_>, child: &mut Command) {
    for (name, dir) in homes {
        child.env(name, dir);
    }
}

/// The inherited variables, beside `PATH`, a gate's cargo-family children keep.
///
/// Everything else is dropped: no `CARGO_*` setting, rustc wrapper or target
/// runner beyond what is named here or set by [`confine_to_gate`].
const GATE_ENV_PASSTHROUGH: [ipe_env::registry::HostKey; 3] = [
    ipe_env::registry::RUSTUP_HOME,
    ipe_env::registry::RUSTUP_TOOLCHAIN,
    ipe_env::registry::CARGO_NET_OFFLINE,
];

/// Confine a gate's cargo-family child to `scratch`: its working directory,
/// its temp root and an allow-listed environment.
///
/// cargo configuration and toolchain files are read from the ancestors of the
/// working directory, so the child must name its crate by `--manifest-path`
/// and run in a `scratch` that [`crate::scratch::gate_scratch`] proved
/// private. `CARGO_HOME` is the user's own; `homes` override the defaults.
///
/// # Errors
/// [`CliError::EnvDirNotAbsolute`] when `CARGO_HOME` is set and relative.
pub fn confine_to_gate(
    command: &mut Command,
    homes: ToolHomes<'_>,
    scratch: &Path,
) -> Result<(), CliError> {
    command
        .env_clear()
        .current_dir(scratch)
        .env("TMPDIR", scratch);
    if let Some(path) = ipe_env::var_os("PATH") {
        command.env("PATH", path);
    }
    for key in GATE_ENV_PASSTHROUGH {
        if let Some(value) = key.var_os() {
            command.env(key.name(), value);
        }
    }
    let home = crate::env_dir::home().ok();
    if let Some(home) = &home {
        ipe_sandbox::home::set_child_home(command, home);
    }
    let cargo_home =
        crate::env_dir::tool_home(ipe_env::registry::CARGO_HOME, home.as_ref(), ".cargo")?;
    if let Some(cargo_home) = cargo_home {
        command.env("CARGO_HOME", cargo_home.as_path());
    }
    apply_tool_homes(homes, command);
    Ok(())
}

/// [`confine_to_gate`], keeping the host's proxy and TLS trust variables so
/// the child can fetch.
///
/// # Errors
/// What [`confine_to_gate`] refuses.
pub fn confine_to_gate_online(command: &mut Command, scratch: &Path) -> Result<(), CliError> {
    confine_to_gate(command, &[], scratch)?;
    command.envs(crate::remote_ingest::host_network_env());
    Ok(())
}

/// `cargo metadata` over the crate at `crate_dir`: the resolved package graph
/// on stdout when it exits zero.
///
/// Resolution writes the crate's `Cargo.lock` when it has none, so a later
/// scan of the same crate judges the graph printed here. cargo runs confined
/// to `scratch` ([`confine_to_gate_online`]), under
/// [`RESOLUTION_LIMITS`](crate::remote_ingest::RESOLUTION_LIMITS).
///
/// # Errors
/// - [`CliError::Io`] (naming `cargo`) when no absolute `PATH` entry holds a
///   `cargo`, or it cannot be spawned or waited on.
/// - [`CliError::LocalLimitExceeded`] when cargo crosses a ceiling; its
///   process group is killed.
/// - What [`confine_to_gate_online`] refuses.
pub fn gate_metadata(crate_dir: &Path, scratch: &Path) -> Result<Captured, CliError> {
    let found = ipe_sandbox::host_tool::resolve_from(
        ipe_env::var_os("PATH").as_deref(),
        ipe_sandbox::HostTool::Cargo,
        ipe_path_core::HOST,
    )
    .map_err(|refusal| {
        CliError::io(
            crate::PathRole::Tool,
            Path::new("cargo"),
            std::io::Error::new(std::io::ErrorKind::NotFound, refusal.to_string()),
        )
    })?;
    let program = found.as_path();
    let cargo = program.as_path();
    let mut metadata = Command::new(cargo);
    metadata
        .args(["metadata", "--format-version", "1", "--manifest-path"])
        .arg(crate_dir.join("Cargo.toml"))
        .env_remove("CARGO_TARGET_DIR");
    confine_to_gate_online(&mut metadata, scratch)?;
    run_local(
        metadata,
        crate::remote_ingest::RESOLUTION_LIMITS,
        LocalSource::SupplyChainScan,
    )
    .map_err(|e| local_run_error(cargo, e))
}

impl LockEnv<'_> {
    /// The `cargo` the update runs.
    fn program(&self) -> &OsStr {
        match self {
            Self::Build(build) => build.get_program(),
            Self::Gate { cargo, .. } => cargo.as_os_str(),
        }
    }

    /// Aim `update` at the crate in `dir`, under this environment.
    ///
    /// A build's update runs in the crate with the build's environment; a
    /// gate's runs in its scratch and names the crate by manifest.
    ///
    /// # Errors
    /// What [`confine_to_gate`] refuses.
    fn place(self, update: &mut Command, dir: &Path) -> Result<(), CliError> {
        match self {
            Self::Build(build) => {
                update.current_dir(dir);
                forward_build_env(build, update);
            }
            Self::Gate { homes, scratch, .. } => {
                update.arg("--manifest-path").arg(dir.join("Cargo.toml"));
                confine_to_gate(update, homes, scratch)?;
            }
        }
        Ok(())
    }
}

/// Narrow the lock in `dir` to its crate with `cargo update --workspace --offline`.
///
/// `--workspace` keeps every non-member pin of the seeded lock: cargo adds
/// the crate's own packages and prunes the ones it does not reach. Only the
/// local registry cache is read, so it is held to `ceiling`
/// ([`LOCK_RESOLVE_LIMITS`] in production), the probe's. Its stderr is kept
/// for the failure diagnostic, never relayed; its exit is the caller's to judge.
///
/// # Errors
/// - [`CliError::LocalLimitExceeded`] if the update crosses a ceiling.
/// - [`CliError::Io`] if it cannot be spawned or waited on.
/// - [`CliError::ChildPipeHeld`] if a process it started holds a pipe open.
fn update_lock_offline_within(
    env: LockEnv<'_>,
    dir: &Path,
    ceiling: LocalCeiling,
) -> Result<Captured, CliError> {
    let mut update = Command::new(env.program());
    update.args(["update", "--workspace", "--offline"]);
    env.place(&mut update, dir)?;
    run_local(update, ceiling, LocalSource::LockResolve)
        .map_err(|e| local_run_error(Path::new(env.program()), e))
}

/// Narrow the lock in `dir` to its crate with `cargo update --workspace`, fetching the index.
///
/// The online twin of [`update_lock_offline_within`], held to `ceiling`
/// ([`LOCK_FETCH_LIMITS`] in production): the index fetch is the one step
/// that may take the wall of a registry clone.
///
/// # Errors
/// - [`CliError::LocalLimitExceeded`] if the update crosses a ceiling.
/// - [`CliError::Io`] if it cannot be spawned or waited on.
/// - [`CliError::ChildPipeHeld`] if a process it started holds a pipe open.
fn update_lock_online_within(
    env: LockEnv<'_>,
    dir: &Path,
    ceiling: LocalCeiling,
) -> Result<Captured, CliError> {
    let mut update = Command::new(env.program());
    update.args(["update", "--workspace"]);
    env.place(&mut update, dir)?;
    run_local(update, ceiling, LocalSource::LockFetch)
        .map_err(|e| local_run_error(Path::new(env.program()), e))
}

/// How an offline lock derivation that ran within its ceilings ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockOutcome {
    /// The lock was seeded from the pinned set, narrowed, and agrees with it.
    Seeded,
    /// cargo exited non-zero, or was ended by a signal (`code` is `None`).
    Unresolved {
        /// cargo's exit code, when it exited.
        code: Option<i32>,
    },
    /// The narrowed lock disagrees with the pinned set, or the set cannot be read.
    Drift(LockRefusal),
}

/// Derive the `Cargo.lock` of the crate at `crate_dir` from the pinned set, offline.
///
/// The set's bytes are written as the lock through a held handle, narrowed
/// by an offline `cargo update --workspace` under [`LOCK_RESOLVE_LIMITS`] with
/// stdin closed, and judged FFI-bearing: user crates may add names, never
/// move a pin. A non-zero exit is a [`LockOutcome::Unresolved`] and a
/// disagreement a [`LockOutcome::Drift`], not errors: the caller decides
/// whether either is fatal. The update runs confined to a fresh gate scratch
/// ([`confine_to_gate`]), with `homes` set on it explicitly.
///
/// # Errors
/// - [`CliError::OutputRefused`] if `crate_dir` or its lock is a link.
/// - [`CliError::LocalLimitExceeded`] if cargo crosses a ceiling; its process
///   group is killed.
/// - [`CliError::Io`] (naming `crate_dir`) if cargo cannot be spawned or
///   waited on, or the lock cannot be written or read back.
/// - What [`crate::scratch::gate_scratch`] and [`confine_to_gate`] refuse.
/// - [`CliError::ChildPipeHeld`] if a process cargo started holds a pipe open.
pub fn lock_offline(
    cargo: &Path,
    crate_dir: &Path,
    homes: ToolHomes<'_>,
) -> Result<LockOutcome, CliError> {
    let posture = FfiPosture::FfiBearing;
    let set = match crate::pinned_deps::pinned_set() {
        Ok(set) => set,
        Err(drift) => return Ok(LockOutcome::Drift(refusal_of(crate_dir, posture, drift))),
    };
    let held = HeldDir::open(crate_dir, crate::PathRole::BuildOutput)?
        .ok_or_else(|| CliError::from(OutputRefusal::Replaced(crate_dir.to_path_buf())))?;
    seed_lock(&held, set)?;
    let scratch = crate::scratch::gate_scratch("lock")?;
    let env = LockEnv::Gate {
        cargo,
        homes,
        scratch: scratch.path(),
    };
    let updated = update_lock_offline_within(env, crate_dir, LOCK_RESOLVE_LIMITS)?;
    if !updated.status.success() {
        return Ok(LockOutcome::Unresolved {
            code: updated.status.code(),
        });
    }
    Ok(match judge_lock(&held, set, posture)? {
        Ok(Agrees { .. }) => LockOutcome::Seeded,
        Err(drift) => LockOutcome::Drift(refusal_of(crate_dir, posture, drift)),
    })
}

/// Proof that every source a host build of a crate reads sits unpacked in its
/// cargo home. Only [`unpack_locked_sources`] builds one.
#[derive(Debug)]
pub struct SourcesUnpacked(());

/// How an offline unpack of a crate's locked sources ended.
#[derive(Debug)]
pub enum SourcesOutcome {
    /// cargo unpacked every source a host build of the crate reads.
    Unpacked(SourcesUnpacked),
    /// cargo exited non-zero, or was ended by a signal (`code` is `None`): a
    /// package the build reads is absent from the registry cache, or the lock
    /// does not hold.
    Unavailable {
        /// cargo's exit code, when it exited.
        code: Option<i32>,
        /// cargo's stderr, bounded at capture and sanitised for the terminal.
        stderr: TerminalSafe,
    },
}

/// Unpack every source a host build of the crate at `crate_dir` reads into
/// its cargo home, offline: `cargo tree --offline --locked --target host-tuple
/// -e normal,build --depth 0`.
///
/// cargo unpacks a cached `.crate` archive into `registry/src` lazily, on the
/// first command that reads its manifest. A later step that reads the cargo
/// home read-only (the Tier-2 jail) cannot make that write, so this step makes
/// it first, from the registry cache alone, held to [`SOURCE_UNPACK_LIMITS`]
/// with stdin closed. The walk resolves exactly the package set a target-less
/// `cargo build` of the crate downloads: the host platform's normal and build
/// edges, the root's default features, no dev edges. A `cargo fetch` would
/// demand more than the build reads (every member's dev dependencies, every
/// optional allocator of the lock), so a registry cache a build filled would
/// be refused. `--depth 0` keeps the printed tree to its root. The child runs
/// confined to a fresh gate scratch ([`confine_to_gate`]), with `homes` set on
/// it explicitly. It runs no package code: `tree` runs no build script and
/// links nothing.
///
/// # Errors
/// - [`CliError::LocalLimitExceeded`] if cargo crosses a ceiling; its process
///   group is killed.
/// - [`CliError::Io`] (naming `cargo`) if cargo cannot be spawned or waited on.
/// - [`CliError::ChildPipeHeld`] if a process cargo started holds a pipe open.
/// - What [`crate::scratch::gate_scratch`] and [`confine_to_gate`] refuse.
pub fn unpack_locked_sources(
    cargo: &Path,
    crate_dir: &Path,
    homes: ToolHomes<'_>,
) -> Result<SourcesOutcome, CliError> {
    let mut walk = Command::new(cargo);
    walk.args([
        "tree",
        "--offline",
        "--locked",
        "--target",
        "host-tuple",
        "--edges",
        "normal,build",
        "--depth",
        "0",
    ])
    .arg("--manifest-path")
    .arg(crate_dir.join("Cargo.toml"));
    let scratch = crate::scratch::gate_scratch("unpack")?;
    confine_to_gate(&mut walk, homes, scratch.path())?;
    let walked = run_local(walk, SOURCE_UNPACK_LIMITS, LocalSource::SourceUnpack)
        .map_err(|e| local_run_error(cargo, e))?;
    Ok(if walked.status.success() {
        SourcesOutcome::Unpacked(SourcesUnpacked(()))
    } else {
        SourcesOutcome::Unavailable {
            code: walked.status.code(),
            stderr: walked.stderr.to_terminal(),
        }
    })
}

/// The CLI error of a bounded local child that produced no result.
///
/// A child that could not be started or waited on is named by its `program`,
/// as [`crate::PathRole::Tool`].
pub fn local_run_error(program: &Path, e: RunError<LocalRefusal>) -> CliError {
    match e {
        RunError::Exceeded(refusal) => CliError::LocalLimitExceeded(refusal),
        RunError::Spawn(source) | RunError::Wait(source) => {
            CliError::io(crate::PathRole::Tool, program, source)
        }
        RunError::Measure(path, source) => {
            CliError::io(crate::PathRole::BuildOutput, &path, source)
        }
        RunError::PipeDrainTimeout(stream) => CliError::ChildPipeHeld(stream),
        RunError::PipeRead(stream, kind) => CliError::ChildPipeUnread(stream, kind),
    }
}

/// The stdout and stderr pipes of a spawned cargo child; stderr is relayed live and a copy kept.
#[derive(Debug)]
pub struct CargoPipes {
    /// stdout, when piped.
    stdout: Option<ChildStdout>,
    /// The bytes of stdout kept before the stream is refused.
    stdout_cap: usize,
    /// stderr, when piped.
    stderr: Option<ChildStderr>,
}

/// The text a pipe drain kept, and the error that ended or refused it.
#[derive(Debug, Default)]
pub struct Drain {
    /// Everything kept before the end of the stream, the error, or the ceiling.
    pub text: String,
    /// The read error that stopped the drain, or the refusal of a stdout that
    /// passed its ceiling or was not UTF-8.
    pub error: Option<std::io::Error>,
}

/// What [`CargoPipes::drain_watched`] returns: the waiter's value and both drains.
#[derive(Debug)]
pub struct Drained<T> {
    /// What the waiter returned.
    pub waited: T,
    /// The captured stdout (empty when stdout was not piped).
    pub stdout: Drain,
    /// The captured stderr, unindented, cut at [`STDERR_KEEP_CAP`].
    pub stderr: Drain,
}

/// A pipe that passed its byte ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipeOverflow {
    /// The pipe's name.
    pub pipe: &'static str,
    /// The ceiling it passed, in bytes.
    pub cap: usize,
}

impl std::fmt::Display for PipeOverflow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cargo {} passed its {}-byte ceiling",
            self.pipe, self.cap
        )
    }
}

impl std::error::Error for PipeOverflow {}

impl CargoPipes {
    /// Take both pipes off `child`.
    fn take(child: &mut GroupedChild, stdout_cap: usize) -> Self {
        let (stdout, stderr) = child.take_pipes();
        Self {
            stdout,
            stdout_cap,
            stderr,
        }
    }

    /// Drain a watch rebuild's pipes while `wait` runs, relaying none of
    /// cargo's own text: the caller renders a failure from the kept streams.
    ///
    /// With `show` set, the crate-counting stage of a one-shot build runs for
    /// the rebuild. `verdict` reads how the build ended from `wait`'s value;
    /// `None` (a superseded build) settles the stage without an outcome.
    pub fn drain_watched<T>(
        self,
        show: bool,
        wait: impl FnOnce() -> T,
        verdict: impl FnOnce(&T) -> Option<Result<(), crate::screen::Fault>>,
    ) -> Drained<T> {
        let (stderr, mode) = stage_stream();
        let live = Mutex::new(Live::watch(stderr, mode, show, EMITTED_PROGRAM));
        let drained = self.drain_into(&live, wait);
        if let Some(outcome) = verdict(&drained.waited) {
            live.into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .finish(outcome);
        }
        drained
    }

    /// Drain both pipes on threads scoped to this call while `wait` runs on
    /// the calling thread, and return once all three are done, relaying stderr
    /// through `live`, and each JSON line of stdout too.
    ///
    /// Draining both pipes at once keeps a full, unread pipe buffer from
    /// stalling cargo. The drains end at end-of-stream, which cargo's exit
    /// (or its kill) brings, so none outlives the build.
    fn drain_into<T, W: Write + Send + 'static>(
        self,
        live: &Mutex<Live<W>>,
        wait: impl FnOnce() -> T,
    ) -> Drained<T> {
        let Self {
            stdout,
            stdout_cap,
            stderr,
        } = self;
        std::thread::scope(|scope| {
            let stdout = std::thread::Builder::new().spawn_scoped(scope, move || {
                stdout
                    .map(|pipe| {
                        let mut lines = LineCut::new(LIVE_LINE_CAP);
                        let kept = read_capped_with(pipe, stdout_cap, |bytes| {
                            lines.feed(bytes, |line| show_json_line(line, live));
                        });
                        stdout_drain(kept, stdout_cap)
                    })
                    .unwrap_or_default()
            });
            let stderr = std::thread::Builder::new().spawn_scoped(scope, move || {
                stderr
                    .map(|pipe| relay_stderr(pipe, STDERR_KEEP_CAP, live))
                    .unwrap_or_default()
            });
            let waited = with_clock(|elapsed| lock(live).tick(elapsed), wait);
            Drained {
                waited,
                stdout: joined(stdout, "stdout"),
                stderr: joined(stderr, "stderr"),
            }
        })
    }
}

/// Stderr as the writer of a progress stage, which registers it on the
/// terminal row, with the mode that stream admits.
fn stage_stream() -> (std::io::Stderr, Mode) {
    let stderr = std::io::stderr();
    let mode = Mode::for_stream(&stderr);
    (stderr, mode)
}

/// A drain thread's result: a thread that could not start, or that panicked,
/// is reported as a read error.
///
/// A drain that never started dropped its pipe with its closure, so cargo's
/// next write to it fails rather than stalling on a pipe nobody reads.
fn joined(spawned: std::io::Result<std::thread::ScopedJoinHandle<'_, Drain>>, pipe: &str) -> Drain {
    match spawned {
        Ok(handle) => handle.join().unwrap_or_else(|_| Drain {
            text: String::new(),
            error: Some(std::io::Error::other(format!(
                "cargo {pipe} drain panicked"
            ))),
        }),
        Err(error) => Drain {
            text: String::new(),
            error: Some(error),
        },
    }
}

/// The bytes a capped read kept.
#[derive(Debug, Default)]
struct Kept {
    /// At most the cap's worth of the stream's first bytes.
    bytes: Vec<u8>,
    /// Whether the stream held more than the cap.
    overflowed: bool,
    /// The read error that ended the stream early.
    error: Option<std::io::Error>,
}

/// Read `pipe` to its end, keeping at most `cap` bytes; the rest is read and
/// dropped so the writer never blocks. Each run of kept bytes is handed to
/// `on_kept` as it is read; a byte past `cap` is never handed on.
fn read_capped_with(mut pipe: impl Read, cap: usize, mut on_kept: impl FnMut(&[u8])) -> Kept {
    let mut kept = Kept::default();
    let mut buf = [0u8; 8 * 1024];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => return kept,
            Ok(n) => {
                let got = buf.get(..n).unwrap_or_default();
                let room = cap.saturating_sub(kept.bytes.len());
                let take = got.get(..room.min(got.len())).unwrap_or_default();
                kept.bytes.extend_from_slice(take);
                on_kept(take);
                if take.len() < got.len() {
                    kept.overflowed = true;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => {
                kept.error = Some(e);
                return kept;
            }
        }
    }
}

/// A stdout drain: the kept text, refused when the stream passed `cap` or is
/// not UTF-8.
fn stdout_drain(kept: Kept, cap: usize) -> Drain {
    if kept.overflowed {
        return Drain {
            text: String::new(),
            error: Some(std::io::Error::new(
                ErrorKind::FileTooLarge,
                PipeOverflow {
                    pipe: "stdout",
                    cap,
                },
            )),
        };
    }
    match String::from_utf8(kept.bytes) {
        Ok(text) => Drain {
            text,
            error: kept.error,
        },
        Err(e) => Drain {
            text: String::new(),
            error: Some(std::io::Error::new(ErrorKind::InvalidData, e)),
        },
    }
}

/// Relay `pipe` live through `live`, sanitised and one shared column off the
/// edge, and keep the unindented text up to `keep` bytes.
///
/// Chunks end at a newline, a carriage return, or [`LIVE_LINE_CAP`] bytes
/// ([`crate::read_progress_chunk`]), so a line is shown as soon as it ends.
/// The kept copy stops at the first chunk that would pass `keep`; the relay
/// goes on to the end of the stream.
fn relay_stderr<W: Write + Send + 'static>(
    pipe: impl Read,
    keep: usize,
    live: &Mutex<Live<W>>,
) -> Drain {
    let mut reader = BufReader::new(pipe);
    let mut drain = Drain::default();
    let mut keeping = true;
    let mut chunk = String::new();
    loop {
        chunk.clear();
        match crate::read_progress_chunk(&mut reader, &mut chunk) {
            Ok(0) => break,
            Ok(_) => {
                lock(live).block(&chunk);
                keeping = keeping && drain.text.len().saturating_add(chunk.len()) <= keep;
                if keeping {
                    drain.text.push_str(&chunk);
                }
            }
            Err(e) => {
                drain.error = Some(e);
                break;
            }
        }
    }
    drain
}

/// Cuts a byte stream into newline-ended lines of at most `cap` bytes.
///
/// A line longer than `cap` is dropped whole and an unterminated tail is never
/// handed on, so a line handed on is exactly one complete line; the buffer
/// never holds more than `cap` bytes.
struct LineCut {
    /// The current line's bytes so far.
    line: Vec<u8>,
    /// Whether the current line has passed `cap`.
    over: bool,
    /// The longest line handed on.
    cap: usize,
}

impl LineCut {
    const fn new(cap: usize) -> Self {
        Self {
            line: Vec::new(),
            over: false,
            cap,
        }
    }

    /// Feed `bytes`, handing each line they complete to `whole`, without its newline.
    fn feed(&mut self, bytes: &[u8], mut whole: impl FnMut(&[u8])) {
        for piece in bytes.split_inclusive(|&b| b == b'\n') {
            let (body, ended) = piece
                .strip_suffix(b"\n")
                .map_or((piece, false), |body| (body, true));
            if !self.over {
                if self.line.len().saturating_add(body.len()) > self.cap {
                    self.over = true;
                    self.line.clear();
                } else {
                    self.line.extend_from_slice(body);
                }
            }
            if ended {
                if !self.over {
                    whole(&self.line);
                }
                self.line.clear();
                self.over = false;
            }
        }
    }
}

/// Show `json`, one whole stdout line of a JSON build, through `live`: a
/// `compiler-artifact` record cargo did not mark `fresh` counts one crate
/// built, a `compiler-message` record shows its rendered diagnostic. Any other line, a line that is not
/// JSON included, shows nothing: progress is advisory, and the kept stream
/// stays the build's authoritative record.
fn show_json_line<W: Write + Send + 'static>(json: &[u8], live: &Mutex<Live<W>>) {
    let Ok(record) = serde_json::from_slice::<serde_json::Value>(json) else {
        return;
    };
    match record.get("reason").and_then(serde_json::Value::as_str) {
        Some("compiler-artifact")
            if record.get("fresh").and_then(serde_json::Value::as_bool) != Some(true) =>
        {
            if let Some(name) = record
                .get("target")
                .and_then(|target| target.get("name"))
                .and_then(serde_json::Value::as_str)
            {
                lock(live).artifact(name);
            }
        }
        Some("compiler-message") => {
            if let Some(rendered) = record
                .get("message")
                .and_then(|message| message.get("rendered"))
                .and_then(serde_json::Value::as_str)
            {
                lock(live).block(rendered);
            }
        }
        _ => {}
    }
}

/// The value behind `mutex`, also when a thread panicked holding it: the live
/// view is advisory and its state stays usable.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `raw`, cargo's text, as a sanitised block one shared column off the edge
/// and ended by a newline; `None` for a bare carriage return, which shows
/// nothing.
fn relay_block(raw: &str) -> Option<TerminalSafe> {
    if !raw.contains('\n') && raw.trim_end_matches('\r').is_empty() {
        return None;
    }
    let mut text = String::with_capacity(raw.len().saturating_add(2));
    for line in raw.split_inclusive('\n') {
        text.push_str(&crate::screen::indent_relay_chunk(line));
    }
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Some(TerminalSafe::sanitize(&text))
}

/// `n crates built`, singular for one.
fn crates_built(n: u32) -> String {
    if n == 1 {
        "1 crate built".to_owned()
    } else {
        format!("{n} crates built")
    }
}

/// Where a build's live cargo text is shown: a stage counting the crates
/// cargo built, or, for a quiet build, the relay alone.
///
/// Everything shown is cargo's, so a block passes [`relay_block`] and a stage
/// label the stage's single-line parse before it reaches the writer.
enum Live<W: Write + Send + 'static> {
    /// No stage: diagnostics and stderr only, through the terminal door.
    Quiet(Door),
    /// A stage counting `compiler-artifact` records.
    Progress(BuildStage<W>),
    /// A watch rebuild: at most a counting stage, and none of cargo's text.
    Watch(Option<BuildStage<W>>),
}

/// The stage of a [`Verbosity::Progress`] build.
struct BuildStage<W: Write + Send + 'static> {
    stage: Stage<W>,
    /// The stage's mode, which bounds how many relabels it prints.
    mode: Mode,
    /// What is built, named in the opening and closing labels.
    what: &'static str,
    /// The `compiler-artifact` records counted so far.
    built: u32,
    /// The crate-count relabels a plain stage has printed.
    plain_lines: u32,
    /// The last crate cargo finished, clipped to [`CRATE_NAME_SHOWN`].
    last: Option<String>,
    /// When the stage started.
    started: Instant,
    /// When the clock prints the label again.
    beat: Beat,
}

impl<W: Write + Send + 'static> BuildStage<W> {
    /// Start the stage of a build of `what` on `writer` in `mode`.
    fn start(writer: W, mode: Mode, what: &'static str) -> Self {
        Self {
            stage: Stage::with_mode(writer, mode, format!("compiling {what}…")),
            mode,
            what,
            built: 0,
            plain_lines: 0,
            last: None,
            started: Instant::now(),
            beat: Beat::new(mode),
        }
    }

    /// The running label at `elapsed`: what is built, how many crates cargo
    /// finished and the last of them, and the time spent.
    fn label(&self, elapsed: Duration) -> String {
        let what = self.what;
        let time = elapsed_text(elapsed);
        self.last.as_ref().map_or_else(
            || format!("compiling {what}… {time}"),
            |last| {
                format!(
                    "compiling {what} ({} built, last: {last}) {time}",
                    self.built
                )
            },
        )
    }
}

impl<W: Write + Send + 'static> Live<W> {
    /// The live view of a build of `what` at `verbosity`; a progress build's
    /// stage starts at once on `writer` in `mode`, a quiet one writes stderr
    /// through the door.
    fn new(writer: W, mode: Mode, verbosity: Verbosity, what: &'static str) -> Self {
        match verbosity {
            Verbosity::Quiet => Self::Quiet(Door::Stderr),
            Verbosity::Progress => Self::Progress(BuildStage::start(writer, mode, what)),
        }
    }

    /// The live view of a watch rebuild of `what`; `show` starts its stage.
    fn watch(writer: W, mode: Mode, show: bool, what: &'static str) -> Self {
        Self::Watch(show.then(|| BuildStage::start(writer, mode, what)))
    }

    /// Count one crate cargo finished building, named `crate_name`.
    ///
    /// A terminal stage redraws at every crate. A plain stage prints at each
    /// power of two only, at most [`PLAIN_PROGRESS_LINES`] times, so a log
    /// stays short however many crates the graph holds.
    fn artifact(&mut self, crate_name: &str) {
        let (Self::Progress(build) | Self::Watch(Some(build))) = self else {
            return;
        };
        build.built = build.built.saturating_add(1);
        build.last = Some(crate_name.chars().take(CRATE_NAME_SHOWN).collect());
        let shown = match build.mode {
            Mode::Terminal => true,
            Mode::Plain => {
                build.built.is_power_of_two() && build.plain_lines < PLAIN_PROGRESS_LINES
            }
        };
        if !shown {
            return;
        }
        if build.mode == Mode::Plain {
            build.plain_lines = build.plain_lines.saturating_add(1);
        }
        let label = build.label(build.started.elapsed());
        build.stage.relabel(label);
    }

    /// Print the stage's label again with `elapsed`, when its beat is due.
    fn tick(&mut self, elapsed: Duration) {
        let (Self::Progress(build) | Self::Watch(Some(build))) = self else {
            return;
        };
        if build.beat.due(elapsed) {
            let label = build.label(elapsed);
            build.stage.relabel(label);
        }
    }

    /// Show `raw`, a diagnostic or a stderr chunk of cargo's, as a sanitised block.
    fn block(&mut self, raw: &str) {
        let Some(block) = relay_block(raw) else {
            return;
        };
        match self {
            Self::Quiet(writer) => {
                let _ = writer.write_all(block.as_str().as_bytes());
                let _ = writer.flush();
            }
            Self::Progress(build) => build.stage.write_above(&block),
            Self::Watch(_) => {}
        }
    }

    /// Settle the stage with its duration: a success naming the crates built,
    /// or saying nothing needed building, or a failure tinted by `outcome`'s
    /// blame.
    fn finish(self, outcome: Result<(), crate::screen::Fault>) {
        if let Self::Progress(build) | Self::Watch(Some(build)) = self {
            let took = elapsed_text(build.started.elapsed());
            match outcome {
                Ok(()) if build.built == 0 => {
                    build
                        .stage
                        .success(format!("{} is up to date ({took})", build.what));
                }
                Ok(()) => build.stage.success(format!(
                    "compiled {} ({}) in {took}",
                    build.what,
                    crates_built(build.built)
                )),
                Err(fault) => build.stage.failure(
                    fault,
                    format!("compiling {} failed after {took}", build.what),
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::{
        BuildPosture, CargoBuild, CargoCrate, CargoOutput, CargoTarget, EmbeddedApp, Verbosity,
        WatchBuild,
    };
    use crate::progress::testing::{Capture, FROZEN, QUICK};
    use crate::progress::{Door, Mode, Stage};
    use crate::target_dir::LinkableTargetDir;
    use crate::toolchain::CargoBin;
    use crate::watch::BuildAccel;
    use crate::wrapper_source::WrapperSource;
    use ipe_backend_rust::static_build::StaticTriple;
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::LazyLock;

    /// A capped read with no live relay.
    fn read_capped(pipe: &[u8], cap: usize) -> super::Kept {
        super::read_capped_with(pipe, cap, |_| {})
    }

    /// A child that could not be started is reported as the tool it is, never
    /// as a file of the crate it was to build.
    #[test]
    fn a_spawn_not_found_names_the_tool_not_the_crate() {
        let cargo = Path::new("/nowhere/bin/cargo");
        let error = super::local_run_error(
            cargo,
            crate::remote_ingest::RunError::Spawn(std::io::ErrorKind::NotFound.into()),
        );
        assert!(
            matches!(
                &error,
                crate::CliError::Io { role: crate::PathRole::Tool, path, .. } if path == cargo
            ),
            "got {error:?}"
        );
        let text = error.to_string();
        assert!(
            text.contains("`cargo` could not be started"),
            "the message names the program: {text}"
        );
        assert!(!text.contains("source file"), "{text}");
    }

    /// A `cargo` the command-shape tests never spawn.
    static CARGO: LazyLock<CargoBin> = LazyLock::new(|| CargoBin::stub(PathBuf::from("cargo")));

    /// The build directory every test build is handed.
    static TARGET: LazyLock<LinkableTargetDir> =
        LazyLock::new(|| LinkableTargetDir::assume(Path::new("/t")));

    /// The arguments of `cmd`, as text.
    fn args(cmd: &Command) -> Vec<String> {
        cmd.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    /// What a `Command` does with one environment variable.
    #[derive(Debug, PartialEq, Eq)]
    enum Env<'c> {
        /// Inherited untouched.
        Inherited,
        /// Removed from the child.
        Removed,
        /// Set to a value.
        Set(&'c OsStr),
    }

    /// What `cmd` does with `key`.
    fn env<'c>(cmd: &'c Command, key: &str) -> Env<'c> {
        cmd.get_envs()
            .find(|(k, _)| *k == OsStr::new(key))
            .map_or(Env::Inherited, |(_, v)| v.map_or(Env::Removed, Env::Set))
    }

    /// A release wrapper build over `root`.
    fn wrapper<'a>(source: &'a WrapperSource, embed: Option<EmbeddedApp<'a>>) -> CargoBuild<'a> {
        CargoBuild {
            cargo: &CARGO,
            krate: CargoCrate::ReleaseWrapper { source, embed },
            posture: BuildPosture::Release,
            target: CargoTarget::Static(StaticTriple::X8664LinuxMusl),
            target_dir: &TARGET,
            output: CargoOutput::Human(Verbosity::Quiet),
            what: "the release wrapper",
            runtime: None,
        }
    }

    #[test]
    fn every_build_runs_the_build_subcommand_in_its_crate() {
        let root = Path::new("/ws");
        let source = WrapperSource::unverified_for_test(root);
        let cmd = wrapper(&source, None).command();
        assert_eq!(args(&cmd).first().map(String::as_str), Some("build"));
        assert_eq!(cmd.get_current_dir(), Some(root));
        let accel = BuildAccel::MachineDefault;
        let scratch = crate::scratch::ScratchDir::new("ipe-watch-subcommand").expect("scratch");
        let crate_dir =
            crate::output_dir::OwnedDir::claim(&scratch.path().join("crate")).expect("claim crate");
        let watch = WatchBuild {
            cargo: Path::new("cargo"),
            krate: crate::DevMarkedCrate::assume(&crate_dir),
            target_dir: &TARGET,
            accel: &accel,
        }
        .command();
        assert_eq!(args(&watch).first().map(String::as_str), Some("build"));
        assert_eq!(watch.get_current_dir(), Some(crate_dir.path()));
    }

    #[test]
    fn the_wrapper_build_names_its_package_profile_target_and_quiet_flag() {
        let source = WrapperSource::unverified_for_test(Path::new("/ws"));
        let a = args(&wrapper(&source, None).command());
        for want in [
            "--release",
            "--package",
            "ipe_wrapper",
            "--target",
            "x86_64-unknown-linux-musl",
            "-q",
        ] {
            assert!(a.iter().any(|x| x == want), "{want} missing from {a:?}");
        }
        assert!(a.iter().any(|x| x == "--message-format=json"), "{a:?}");
    }

    #[test]
    fn only_an_embedding_wrapper_carries_the_embed_env() {
        let source = WrapperSource::unverified_for_test(Path::new("/ws"));
        let plain = wrapper(&source, None).command();
        assert_eq!(env(&plain, "IPE_EMBED_APP"), Env::Inherited);
        let app = EmbeddedApp {
            binary: Path::new("/app"),
            profile: Path::new("/app.profile"),
        };
        let embedding = wrapper(&source, Some(app)).command();
        assert_eq!(
            env(&embedding, "IPE_EMBED_APP"),
            Env::Set(OsStr::new("/app"))
        );
        assert_eq!(
            env(&embedding, "IPE_EMBED_PROFILE"),
            Env::Set(OsStr::new("/app.profile"))
        );
    }

    /// Every target the build can name.
    const EVERY_TARGET: [CargoTarget; 5] = [
        CargoTarget::Host,
        CargoTarget::Static(StaticTriple::X8664LinuxMusl),
        CargoTarget::Static(StaticTriple::Aarch64LinuxMusl),
        CargoTarget::WasmBrowser,
        CargoTarget::Wasip1,
    ];

    #[test]
    fn every_target_build_clears_the_ambient_rustflags_and_the_host_keeps_them() {
        for target in EVERY_TARGET {
            let build = super::build_command(
                Path::new("cargo"),
                Path::new("/c"),
                Path::new("/t"),
                BuildPosture::Release,
                target,
            );
            assert_eq!(
                target.rustflags_env().is_some(),
                target.triple().is_some(),
                "{target:?}"
            );
            if let Some(scoped) = target.rustflags_env() {
                assert_eq!(env(&build, scoped), Env::Removed, "{target:?}");
            }
            let cleared = if target.triple().is_some() {
                Env::Removed
            } else {
                Env::Inherited
            };
            assert_eq!(env(&build, "RUSTFLAGS"), cleared, "{target:?}");
            assert_eq!(
                env(&build, "CARGO_ENCODED_RUSTFLAGS"),
                cleared,
                "{target:?}"
            );
            assert!(args(&build).iter().any(|a| a == "--message-format=json"));
        }
    }

    /// Each target's rustflags variable is cargo's spelling of its triple.
    #[test]
    fn every_target_rustflags_variable_names_its_own_triple() {
        for target in EVERY_TARGET {
            let derived = target.triple().map(|triple| {
                format!(
                    "CARGO_TARGET_{}_RUSTFLAGS",
                    triple.to_ascii_uppercase().replace(['-', '.'], "_")
                )
            });
            assert_eq!(
                target.rustflags_env().map(str::to_owned),
                derived,
                "{target:?}"
            );
        }
    }

    #[test]
    fn every_build_pins_its_resolved_build_directory() {
        let source = WrapperSource::unverified_for_test(Path::new("/ws"));
        let cmd = wrapper(&source, None).command();
        assert_eq!(env(&cmd, "CARGO_TARGET_DIR"), Env::Set(OsStr::new("/t")));
        for target in [
            CargoTarget::Host,
            CargoTarget::WasmBrowser,
            CargoTarget::Wasip1,
        ] {
            let built = super::build_command(
                Path::new("cargo"),
                Path::new("/c"),
                Path::new("/elsewhere"),
                BuildPosture::Dev,
                target,
            );
            assert_eq!(
                env(&built, "CARGO_TARGET_DIR"),
                Env::Set(OsStr::new("/elsewhere")),
                "{target:?}"
            );
        }
    }

    #[test]
    fn a_host_dev_build_carries_no_target_and_no_release_flag() {
        let cmd = super::build_command(
            Path::new("cargo"),
            Path::new("/c"),
            Path::new("/t"),
            BuildPosture::Dev,
            CargoTarget::Host,
        );
        assert_eq!(args(&cmd), ["build", "--message-format=json", "-q"]);
    }

    /// The profile is a total function of the posture: development builds the
    /// `dev` profile into `debug/`, release builds `--release` into `release/`.
    #[test]
    fn the_posture_alone_picks_the_profile_and_its_directory() {
        assert_eq!(BuildPosture::Dev.profile(), super::CargoProfile::Dev);
        assert_eq!(
            BuildPosture::Release.profile(),
            super::CargoProfile::Release
        );
        let table = [
            (BuildPosture::Dev, None, "debug"),
            (BuildPosture::Release, Some("--release"), "release"),
        ];
        for (posture, flag, dir) in table {
            assert_eq!(posture.profile().flag(), flag, "{posture:?}");
            assert_eq!(posture.profile().dir_name(), dir, "{posture:?}");
            let cmd = super::build_command(
                Path::new("cargo"),
                Path::new("/c"),
                Path::new("/t"),
                posture,
                CargoTarget::WasmBrowser,
            );
            assert_eq!(
                args(&cmd).iter().any(|a| a == "--release"),
                flag.is_some(),
                "{posture:?}"
            );
        }
    }

    /// The artifact directory follows the posture and names the triple exactly
    /// when the build passes `--target`.
    #[test]
    fn the_artifact_directory_follows_the_posture_and_the_target() {
        let t = Path::new("/t");
        assert_eq!(
            BuildPosture::Dev.artifact_dir(t, CargoTarget::Host),
            Path::new("/t/debug")
        );
        assert_eq!(
            BuildPosture::Release.artifact_dir(t, CargoTarget::Host),
            Path::new("/t/release")
        );
        assert_eq!(
            BuildPosture::Dev.artifact_dir(t, CargoTarget::WasmBrowser),
            Path::new("/t/wasm32-unknown-unknown/debug")
        );
        assert_eq!(
            BuildPosture::Release.artifact_dir(t, CargoTarget::Wasip1),
            Path::new("/t/wasm32-wasip1/release")
        );
    }

    /// A watch rebuild's artifacts land in the development host directory.
    #[test]
    fn a_watch_build_reads_its_artifacts_from_the_dev_host_directory() {
        assert_eq!(
            WatchBuild::artifact_dir_in(Path::new("/t")),
            BuildPosture::Dev.artifact_dir(Path::new("/t"), CargoTarget::Host)
        );
        assert_eq!(
            WatchBuild::artifact_dir_in(Path::new("/t")),
            Path::new("/t/debug")
        );
    }

    #[test]
    fn a_watch_build_pins_its_target_dir_and_acceleration() {
        let accel = BuildAccel::WarmIncremental;
        let scratch = crate::scratch::ScratchDir::new("ipe-watch-pins").expect("scratch");
        let crate_dir =
            crate::output_dir::OwnedDir::claim(&scratch.path().join("crate")).expect("claim crate");
        let cmd = WatchBuild {
            cargo: Path::new("cargo"),
            krate: crate::DevMarkedCrate::assume(&crate_dir),
            target_dir: &TARGET,
            accel: &accel,
        }
        .command();
        assert_eq!(env(&cmd, "CARGO_TARGET_DIR"), Env::Set(OsStr::new("/t")));
        assert_eq!(env(&cmd, "CARGO_INCREMENTAL"), Env::Set(OsStr::new("1")));
        assert_eq!(args(&cmd), ["build", "--message-format=json", "-q"]);
    }

    #[test]
    fn a_drain_thread_that_cannot_start_is_a_read_error_not_a_panic() {
        let drain = std::thread::scope(|_| {
            super::joined(
                Err(std::io::Error::from(std::io::ErrorKind::OutOfMemory)),
                "stdout",
            )
        });
        assert!(drain.text.is_empty());
        assert_eq!(
            drain.error.map(|e| e.kind()),
            Some(std::io::ErrorKind::OutOfMemory)
        );
    }

    #[test]
    fn a_drain_thread_that_panics_is_a_read_error() {
        let drain = std::thread::scope(|scope| {
            let handle = std::thread::Builder::new().spawn_scoped(scope, || -> super::Drain {
                std::panic::resume_unwind(Box::new("drain"))
            });
            super::joined(handle, "stderr")
        });
        assert!(
            drain
                .error
                .is_some_and(|e| e.to_string().contains("stderr drain panicked"))
        );
    }

    #[test]
    fn a_capped_read_keeps_exactly_its_ceiling() {
        let at = read_capped(&[b'a'; 10][..], 10);
        assert_eq!((at.bytes.len(), at.overflowed), (10, false));
        let past = read_capped(&[b'a'; 11][..], 10);
        assert_eq!((past.bytes.len(), past.overflowed), (10, true));
    }

    #[test]
    fn a_stdout_past_its_ceiling_is_refused_whole() {
        let drain = super::stdout_drain(read_capped(&[b'a'; 11][..], 10), 10);
        assert!(
            drain.text.is_empty(),
            "no prefix of a refused stream is kept"
        );
        let refusal = drain.error.expect("an overflowing stdout is refused");
        assert_eq!(refusal.kind(), std::io::ErrorKind::FileTooLarge);
        assert!(
            refusal
                .get_ref()
                .and_then(|e| e.downcast_ref::<super::PipeOverflow>())
                .is_some_and(|o| o.cap == 10),
            "the refusal names its ceiling, got {refusal:?}"
        );
    }

    #[test]
    fn a_stdout_that_is_not_utf8_is_refused() {
        let drain = super::stdout_drain(read_capped(&[0xff, 0xfe][..], 10), 10);
        assert_eq!(
            drain.error.map(|e| e.kind()),
            Some(std::io::ErrorKind::InvalidData)
        );
    }

    #[test]
    fn a_relayed_stderr_keeps_whole_chunks_up_to_its_ceiling() {
        let shown = Capture::default();
        let live = Mutex::new(super::Live::<Capture>::Quiet(Door::Test(
            shown.clone(),
            false,
        )));
        let drain = super::relay_stderr(&b"aaaa\nbbbb\ncccc\n"[..], 10, &live);
        assert_eq!(drain.text, "aaaa\nbbbb\n");
        assert!(drain.error.is_none());
        drop(live);
        let shown = shown.text();
        assert_eq!(shown.lines().count(), 3, "the relay goes on: {shown:?}");
    }

    /// A progress stage over `buf` in `mode`, building `the app`, its ticker at `timing`.
    fn timed_live(
        buf: &Capture,
        mode: Mode,
        timing: crate::progress::Timing,
    ) -> super::Live<Capture> {
        super::Live::Progress(super::BuildStage {
            stage: Stage::with_timing(buf.clone(), mode, "compiling the app…", timing),
            mode,
            what: "the app",
            built: 0,
            plain_lines: 0,
            last: None,
            started: std::time::Instant::now(),
            beat: super::Beat::new(mode),
        })
    }

    /// A progress stage over `buf` in `mode`, building `the app`, whose frames never move.
    fn progress_live(buf: &Capture, mode: Mode) -> Mutex<super::Live<Capture>> {
        Mutex::new(timed_live(buf, mode, FROZEN))
    }

    /// A build stage keeps turning while cargo reports nothing, and stops at its outcome.
    #[test]
    fn a_progress_build_stage_turns_while_cargo_is_silent() {
        let buf = Capture::default();
        let live = timed_live(&buf, Mode::Terminal, QUICK);
        let frames = || {
            crate::style::SPINNER_FRAMES
                .iter()
                .filter(|frame| buf.text().contains(*frame))
                .count()
        };
        let start = std::time::Instant::now();
        while frames() < 2 && start.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(frames() >= 2, "the stage turns: {:?}", buf.text());
        live.finish(Ok(()));
        assert_eq!(buf.handles(), 1, "the ticker joined and let go");
        let out = buf.text();
        let Some((_, after)) = out.split_once(crate::style::glyph::OK) else {
            assert!(out.contains(crate::style::glyph::OK), "{out:?}");
            return;
        };
        assert!(
            !crate::style::SPINNER_FRAMES
                .iter()
                .any(|frame| after.contains(frame)),
            "{out:?}"
        );
        assert!(!after.contains('\r'), "{out:?}");
    }

    /// A watch rebuild counts crates like `ipe dev run` and relays none of
    /// cargo's own text.
    #[test]
    fn a_watch_rebuild_summarises_cargo_and_relays_none_of_its_text() {
        let buf = Capture::default();
        let live = Mutex::new(super::Live::<Capture>::watch(
            buf.clone(),
            Mode::Plain,
            true,
            "the app",
        ));
        let stderr = b"    Updating crates.io index\n     Locking 519 packages\n";
        let drain = super::relay_stderr(&stderr[..], 4096, &live);
        assert_eq!(drain.text.as_bytes(), stderr, "kept for the failure report");
        super::show_json_line(
            br#"{"reason":"compiler-artifact","target":{"name":"serde"}}"#,
            &live,
        );
        assert_eq!(counted(&live), 1);
        super::lock(&live).block("warning: unused\n");
        live.into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .finish(Ok(()));
        let out = buf.text();
        assert!(out.contains("compiled the app (1 crate built)"), "{out:?}");
        for cargo in ["Updating", "Locking", "warning"] {
            assert!(!out.contains(cargo), "{cargo} relayed: {out:?}");
        }
    }

    /// The crates a progress stage has counted.
    fn counted(live: &Mutex<super::Live<Capture>>) -> u32 {
        match &*super::lock(live) {
            super::Live::Progress(build) | super::Live::Watch(Some(build)) => build.built,
            super::Live::Quiet(_) | super::Live::Watch(None) => 0,
        }
    }

    /// Feed `stdout` through the live JSON reader with a kept-stream ceiling of `cap`.
    fn feed_stdout(stdout: &[u8], cap: usize, live: &Mutex<super::Live<Capture>>) {
        let mut lines = super::LineCut::new(super::LIVE_LINE_CAP);
        super::read_capped_with(stdout, cap, |bytes| {
            lines.feed(bytes, |line| super::show_json_line(line, live));
        });
    }

    const HOSTILE: &str = concat!(
        r#"{"reason":"compiler-artifact","target":{"name":"evil\u001b[2J\u001b]0;x\u0007\nforged"}}"#,
        "\n",
        r#"{"reason":"compiler-message","message":{"rendered":"warning: \u001b[31mred\u001b]8;;http://x\u0007\n"}}"#,
        "\n",
    );

    /// A crate name and a rendered diagnostic are cargo's text: a control
    /// sequence in either reaches the writer inert, in both modes.
    #[test]
    fn cargo_text_in_a_build_stage_renders_inert() {
        for mode in [Mode::Plain, Mode::Terminal] {
            let buf = Capture::default();
            {
                let live = progress_live(&buf, mode);
                feed_stdout(HOSTILE.as_bytes(), super::ARTIFACT_STREAM_CAP, &live);
                assert_eq!(counted(&live), 1, "{mode:?}");
                super::lock(&live).tick(super::PLAIN_HEARTBEAT);
                live.into_inner().expect("unpoisoned").finish(Ok(()));
            }
            let out = buf.text();
            for forbidden in ["\x1b[2J", "\x1b]", "\x1b[31m", "\x07"] {
                assert!(!out.contains(forbidden), "{mode:?} {forbidden:?}: {out:?}");
            }
            if mode == Mode::Plain {
                assert!(!out.contains('\x1b'), "{out:?}");
            }
            assert!(out.contains("evil"), "{out:?}");
            assert!(out.contains("warning:"), "{out:?}");
        }
    }

    /// A quiet build shows no stage, and the relay it keeps is sanitised too.
    #[test]
    fn a_quiet_relay_renders_cargo_text_inert() {
        let buf = Capture::default();
        {
            let live = Mutex::new(super::Live::<Capture>::Quiet(Door::Test(
                buf.clone(),
                false,
            )));
            feed_stdout(HOSTILE.as_bytes(), super::ARTIFACT_STREAM_CAP, &live);
            let drain = super::relay_stderr(&b"error\x1b]0;t\x07: x\n"[..], 100, &live);
            assert!(drain.error.is_none());
        }
        let out = buf.text();
        assert!(!out.contains('\x1b'), "{out:?}");
        assert!(
            !out.contains("evil"),
            "a quiet build names no crate: {out:?}"
        );
        assert!(out.contains("warning:"), "{out:?}");
    }

    /// Progress parsing is advisory: a malformed line, an overlong line and an
    /// unterminated tail are not counted, and none of them panics.
    #[test]
    fn a_malformed_overlong_or_unterminated_line_is_not_counted() {
        let artifact = r#"{"reason":"compiler-artifact","target":{"name":"ok"}}"#;
        let mut long = String::from(r#"{"reason":"compiler-artifact","target":{"name":""#);
        long.push_str(&"a".repeat(super::LIVE_LINE_CAP));
        long.push_str(r#""}}"#);
        let stdout = format!("{artifact}\nnot json\n{{\"reason\":\n{long}\n{artifact}\n{artifact}");
        let buf = Capture::default();
        let live = progress_live(&buf, Mode::Plain);
        feed_stdout(stdout.as_bytes(), super::ARTIFACT_STREAM_CAP, &live);
        assert_eq!(counted(&live), 2);
    }

    /// A line cut keeps no more than its cap, also across a line split over
    /// many reads, and delivers the next line whole after an overlong one.
    #[test]
    fn a_line_cut_drops_an_overlong_line_and_resumes_at_the_next() {
        let mut cut = super::LineCut::new(4);
        let mut whole = Vec::new();
        for bytes in [&b"ab"[..], b"cd", b"e\nxy", b"z\n", b"tail"] {
            cut.feed(bytes, |line| whole.push(line.to_vec()));
            assert!(cut.line.len() <= 4);
        }
        assert_eq!(whole, [b"xyz".to_vec()]);
    }

    /// A plain log stays short however many crates the graph holds: one
    /// opening line, at most [`super::PLAIN_PROGRESS_LINES`] relabels, one
    /// closing line.
    #[test]
    fn a_plain_build_stage_prints_a_bounded_number_of_lines() {
        let buf = Capture::default();
        {
            let live = progress_live(&buf, Mode::Plain);
            let record = r#"{"reason":"compiler-artifact","target":{"name":"c"}}"#;
            let stdout = format!("{record}\n").repeat(5000);
            feed_stdout(stdout.as_bytes(), super::ARTIFACT_STREAM_CAP, &live);
            assert_eq!(counted(&live), 5000);
            live.into_inner().expect("unpoisoned").finish(Ok(()));
        }
        let out = buf.text();
        let budget = usize::try_from(super::PLAIN_PROGRESS_LINES).expect("small") + 2;
        assert!(out.lines().count() <= budget, "{out}");
        assert!(out.contains("5000 crates built"), "{out}");
    }

    /// Nothing past the kept stream's ceiling is shown or counted.
    #[test]
    fn an_artifact_past_the_kept_ceiling_is_not_counted() {
        let record = format!(
            "{}\n",
            r#"{"reason":"compiler-artifact","target":{"name":"c"}}"#
        );
        let stdout = record.repeat(10);
        let buf = Capture::default();
        let live = progress_live(&buf, Mode::Plain);
        feed_stdout(stdout.as_bytes(), record.len() * 3 + 5, &live);
        assert_eq!(counted(&live), 3);
    }

    /// A crate cargo reused is not reported as built: a cached rebuild claims
    /// no compilation.
    #[test]
    fn a_fresh_artifact_is_not_counted_as_built() {
        let fresh = r#"{"reason":"compiler-artifact","target":{"name":"c"},"fresh":true}"#;
        let buf = Capture::default();
        {
            let live = progress_live(&buf, Mode::Plain);
            let stdout = format!("{fresh}\n").repeat(3);
            feed_stdout(stdout.as_bytes(), super::ARTIFACT_STREAM_CAP, &live);
            assert_eq!(counted(&live), 0);
            live.into_inner().expect("unpoisoned").finish(Ok(()));
        }
        let out = buf.text();
        assert!(out.contains("the app is up to date"), "{out}");
        assert!(!out.contains("crate"), "{out}");
        assert!(!out.contains("compiled "), "{out}");
    }

    /// A crate name is clipped, so one record cannot flood a label.
    #[test]
    fn a_long_crate_name_is_clipped_in_its_label() {
        let buf = Capture::default();
        {
            let live = progress_live(&buf, Mode::Plain);
            let name = "n".repeat(super::CRATE_NAME_SHOWN * 4);
            let record = format!(
                "{{\"reason\":\"compiler-artifact\",\"target\":{{\"name\":\"{name}\"}}}}\n"
            );
            feed_stdout(record.as_bytes(), super::ARTIFACT_STREAM_CAP, &live);
            live.into_inner()
                .expect("unpoisoned")
                .finish(Err(crate::screen::Fault::User));
        }
        let out = buf.text();
        let shown = "n".repeat(super::CRATE_NAME_SHOWN);
        assert!(
            out.contains(&format!("compiling the app (1 built, last: {shown})")),
            "{out}"
        );
        assert!(!out.contains(&format!("{shown}n")), "{out}");
        assert!(out.contains("compiling the app failed"), "{out}");
    }

    /// A `compiler-artifact` record arrives after its crate finished, so no
    /// line says that crate is compiling.
    #[test]
    fn a_finished_crate_is_named_as_done_never_as_compiling() {
        let buf = Capture::default();
        {
            let live = progress_live(&buf, Mode::Plain);
            let record = concat!(
                r#"{"reason":"compiler-artifact","target":{"name":"serde"}}"#,
                "\n"
            );
            feed_stdout(record.as_bytes(), super::ARTIFACT_STREAM_CAP, &live);
            super::lock(&live).tick(super::PLAIN_HEARTBEAT);
            live.into_inner().expect("unpoisoned").finish(Ok(()));
        }
        let out = buf.text();
        assert!(!out.contains("compiling serde"), "{out}");
        assert!(out.contains("(1 built, last: serde)"), "{out}");
        assert!(out.contains("(1 built, last: serde) 30s"), "{out}");
    }

    /// A silent plain stage prints one line per heartbeat, and none once the
    /// build's wall has passed.
    #[test]
    fn a_plain_stage_prints_one_line_per_heartbeat_and_none_past_the_wall() {
        let buf = Capture::default();
        let mut live = timed_live(&buf, Mode::Plain, FROZEN);
        let opened = buf.text().lines().count();
        let beat = super::PLAIN_HEARTBEAT;
        let second = std::time::Duration::from_secs(1);
        live.tick(beat.saturating_sub(second));
        assert_eq!(buf.text().lines().count(), opened, "{}", buf.text());
        live.tick(beat);
        live.tick(beat + second);
        assert_eq!(buf.text().lines().count(), opened + 1, "{}", buf.text());
        live.tick(beat * 3);
        assert_eq!(buf.text().lines().count(), opened + 2, "{}", buf.text());
        live.tick(super::CARGO_BUILD_WALL.limit().get() + beat);
        assert_eq!(buf.text().lines().count(), opened + 2, "{}", buf.text());
        assert!(
            buf.text().contains("compiling the app… 1m 30s"),
            "{}",
            buf.text()
        );
    }

    /// A step over `buf` that lasts until `buf` shows a line when `lasting`,
    /// else returns at once; `downloaded` is what it reports afterwards.
    fn notable_step(
        buf: &Capture,
        delay: std::time::Duration,
        lasting: bool,
        downloaded: bool,
    ) -> Option<Stage<Capture>> {
        let ((), stage) = super::shown_when_notable(
            || Stage::with_timing(buf.clone(), Mode::Plain, super::FETCHING, FROZEN),
            Mode::Plain,
            super::FETCHING,
            delay,
            || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                while lasting && buf.text().is_empty() && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            },
            |()| downloaded,
        );
        stage
    }

    #[test]
    fn a_fast_step_that_downloads_nothing_prints_nothing() {
        let buf = Capture::default();
        let stage = notable_step(&buf, super::FETCH_QUIET_FOR, false, false);
        assert!(stage.is_none());
        assert_eq!(buf.text(), "");
    }

    #[test]
    fn a_step_still_running_past_its_delay_prints_its_stage() {
        let buf = Capture::default();
        let stage = notable_step(&buf, std::time::Duration::ZERO, true, false);
        assert!(stage.is_some());
        assert!(buf.text().contains(super::FETCHING), "{}", buf.text());
    }

    #[test]
    fn a_fast_step_that_downloaded_prints_its_stage() {
        let buf = Capture::default();
        let stage = notable_step(&buf, super::FETCH_QUIET_FOR, false, true);
        assert!(stage.is_some());
        assert_eq!(buf.text().lines().count(), 1, "{}", buf.text());
    }

    #[test]
    fn only_cargo_download_lines_report_a_download() {
        for said in [
            "  Downloading crates ...\n",
            "\u{1b}[1m\u{1b}[92m  Downloaded\u{1b}[0m a v1.0.0\n",
        ] {
            assert!(super::reports_a_download(said.as_bytes()), "{said:?}");
        }
        for said in ["", "error: failed to download `a v1.0.0`\n"] {
            assert!(!super::reports_a_download(said.as_bytes()), "{said:?}");
        }
    }

    #[test]
    fn an_elapsed_time_reads_in_seconds_then_minutes() {
        let text = |secs| super::elapsed_text(std::time::Duration::from_secs(secs));
        assert_eq!(text(0), "0s");
        assert_eq!(text(59), "59s");
        assert_eq!(text(65), "1m 05s");
        assert_eq!(text(600), "10m 00s");
    }

    /// The first-build line shows only while no dependency is compiled, and
    /// promises reuse only when asked to.
    #[test]
    fn a_first_build_says_so_until_a_dependency_is_compiled() {
        let scratch = crate::scratch::ScratchDir::new("ipe-first-build").expect("scratch");
        let dir = scratch.path().join("debug");
        let shared = super::first_build_notice(&dir, true).expect("a cold directory");
        let private = super::first_build_notice(&dir, false).expect("a cold directory");
        assert!(shared.contains("later builds reuse them"), "{shared}");
        assert!(!private.contains("later builds reuse"), "{private}");
        std::fs::create_dir_all(dir.join("deps")).expect("deps");
        std::fs::write(dir.join("deps").join("libx.d"), "").expect("dep-info");
        assert!(super::first_build_notice(&dir, true).is_some());
        std::fs::write(dir.join("deps").join("libx.rlib"), "").expect("rlib");
        assert_eq!(super::first_build_notice(&dir, true), None);
    }

    #[test]
    fn a_progress_chunk_with_no_terminator_ends_at_its_ceiling() {
        let line = vec![b'a'; crate::driver::RELAY_CHUNK_CAP * 3];
        let mut reader = &line[..];
        let mut chunk = String::new();
        let n = crate::read_progress_chunk(&mut reader, &mut chunk).expect("read");
        assert_eq!(n, crate::driver::RELAY_CHUNK_CAP);
        assert_eq!(chunk.len(), crate::driver::RELAY_CHUNK_CAP);
    }

    #[test]
    fn a_progress_chunk_never_splits_a_character_at_its_ceiling() {
        let mut line = vec![b'a'; crate::driver::RELAY_CHUNK_CAP - 1];
        line.extend_from_slice("éé".as_bytes());
        let mut reader = &line[..];
        let mut chunk = String::new();
        crate::read_progress_chunk(&mut reader, &mut chunk).expect("read");
        assert!(
            !chunk.contains('\u{fffd}'),
            "a chunk ends on a character boundary"
        );
    }

    /// The link failure a JSON-mode build reports on stdout, as cargo renders
    /// a `compiler-message` record for it.
    const JSON_LINK_FAILURE: &str = "error: linking with `x86_64-w64-mingw32-gcc` failed: exit code: 1
  |
  = note: C:\\msys64\\mingw64\\bin\\ld.exe: cannot find C:\\Users\\Jo\u{e3}o\\t\\app.o: No such file or directory
          collect2.exe: error: ld returned 1 exit status

";

    #[test]
    fn a_json_mode_link_failure_is_classified_as_the_users() {
        let record = serde_json::json!({
            "reason": "compiler-message",
            "message": { "rendered": JSON_LINK_FAILURE },
        });
        let stdout = format!("not json\n{record}\n");
        let refusal = super::emitted_build_failed(
            "the watch rebuild",
            Some(101),
            None,
            &stdout,
            "error: could not compile `app`\n",
            None,
        );
        assert!(matches!(refusal.fault(), crate::screen::Fault::User));
        let unclassified = super::emitted_build_failed(
            "the watch rebuild",
            Some(101),
            None,
            "",
            "error: could not compile `app`\n",
            None,
        );
        assert!(matches!(
            unclassified.fault(),
            crate::screen::Fault::Internal
        ));
    }

    #[test]
    fn rendered_diagnostics_stop_at_the_keep_cap() {
        let big = "e".repeat(super::STDERR_KEEP_CAP);
        let record = serde_json::json!({
            "reason": "compiler-message",
            "message": { "rendered": big },
        });
        let stdout = format!("{record}\n{record}\n");
        assert_eq!(
            super::rendered_diagnostics(&stdout).len(),
            super::STDERR_KEEP_CAP
        );
    }

    #[cfg(unix)]
    mod stubbed {
        //! Builds driven through a stub `cargo` that logs every invocation.

        use super::super::{
            BuildPosture, CargoBuild, CargoCrate, CargoOutput, CargoTarget, LockEnv, LockOutcome,
            LockProbe, Verbosity, WatchBuild, lock_offline, probe_lock_within, target_directory,
            target_directory_within, update_lock_offline_within, update_lock_online_within,
        };
        use super::TARGET;
        use crate::CliError;
        use crate::output_dir::{OutputRefusal, OwnedDir};
        use crate::remote_ingest::{
            IngestLimit, LOCK_FETCH_LIMITS, LOCK_RESOLVE_LIMITS, LocalRefusal, LocalSource,
            LocalWall, METADATA_LIMITS,
        };
        use crate::toolchain::CargoBin;
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::{Path, PathBuf};
        use std::time::Duration;

        /// A fresh scratch base for `tag`.
        fn scratch(tag: &str) -> PathBuf {
            let base = ipe_test_temp::temp_root()
                .join(format!("ipe-cargo-step-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&base).expect("scratch base");
            base
        }

        /// A stub `cargo` under `base` that logs its arguments to `base/log`, then runs `body`.
        fn stub(base: &Path, body: &str) -> CargoBin {
            let path = base.join("cargo");
            let log = base.join("log");
            std::fs::write(
                &path,
                format!("#!/bin/sh\necho \"$@\" >> '{}'\n{body}\n", log.display()),
            )
            .expect("write stub");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("stub executable");
            CargoBin::stub(path)
        }

        /// Every logged invocation, one per line.
        fn invocations(base: &Path) -> Vec<String> {
            std::fs::read_to_string(base.join("log"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        /// A quiet build of `krate` through `cargo`.
        fn build(cargo: &CargoBin, krate: CargoCrate<'_>) -> Result<String, CliError> {
            CargoBuild {
                cargo,
                krate,
                posture: BuildPosture::Dev,
                target: CargoTarget::Host,
                target_dir: &TARGET,
                output: CargoOutput::JsonStream(Verbosity::Quiet),
                what: "the stub build",
                runtime: None,
            }
            .run()
        }

        /// Whether the process whose pid is written to `file`, or any process of its group, still exists.
        fn alive(file: &Path) -> bool {
            let raw: i32 = std::fs::read_to_string(file)
                .expect("pid file")
                .trim()
                .parse()
                .expect("pid");
            let pid = rustix::process::Pid::from_raw(raw).expect("non-zero pid");
            let gone = Err(rustix::io::Errno::SRCH);
            rustix::process::test_kill_process(pid) != gone
                || rustix::process::test_kill_process_group(pid) != gone
        }

        /// Whether the process whose pid is written to `file` is gone within a few seconds.
        ///
        /// A killed process outside the caller's reach is reaped by its new
        /// parent, so its pid lingers briefly as a zombie.
        fn gone_soon(file: &Path) -> bool {
            let waited = std::time::Instant::now();
            while alive(file) {
                if waited.elapsed() > Duration::from_secs(10) {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            true
        }

        /// A stub cargo that starts a background `sleep` (its pid in `base/grandchild`),
        /// records its own pid in `base/pid`, then sleeps far past any test wall.
        fn sleeping_stub(base: &Path) -> CargoBin {
            stub(
                base,
                &format!(
                    "sleep 30 &\necho $! > '{}'\necho $$ > '{}'\nexec sleep 30",
                    base.join("grandchild").display(),
                    base.join("pid").display()
                ),
            )
        }

        #[test]
        fn an_offline_lock_past_its_wall_is_refused_and_killed() {
            let base = scratch("lock-wall");
            let cargo = sleeping_stub(&base);
            let started = std::time::Instant::now();
            let locked = update_lock_offline_within(
                LockEnv::Gate {
                    cargo: cargo.path(),
                    homes: &[],
                    scratch: &base,
                },
                &base,
                LOCK_RESOLVE_LIMITS.with_wall(LocalWall::of_secs::<1>()),
            );
            assert!(
                matches!(
                    &locked,
                    Err(CliError::LocalLimitExceeded(LocalRefusal {
                        source: LocalSource::LockResolve,
                        limit: IngestLimit::Time(_),
                        ..
                    }))
                ),
                "an offline update past its wall is a typed refusal, got {locked:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the refusal lands at the wall, not at the child's exit"
            );
            assert!(
                gone_soon(&base.join("pid")),
                "the refused cargo is killed and reaped"
            );
            assert!(
                gone_soon(&base.join("grandchild")),
                "a process the refused cargo started is killed with its group"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn an_offline_lock_flooding_stdout_is_refused() {
            let base = scratch("lock-stdout");
            let cargo = stub(&base, "head -c 1048576 /dev/zero");
            let locked = lock_offline(cargo.path(), &base, &[]);
            assert!(
                matches!(
                    &locked,
                    Err(CliError::LocalLimitExceeded(LocalRefusal {
                        source: LocalSource::LockResolve,
                        limit: IngestLimit::Bytes(_),
                        ..
                    }))
                ),
                "a resolve past its stdout ceiling is a typed refusal, got {locked:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn an_offline_lock_that_fails_is_unresolved_not_an_error() {
            let base = scratch("lock-fail");
            let cargo = stub(&base, "exit 101");
            let locked = lock_offline(cargo.path(), &base, &[]);
            assert_eq!(
                locked.ok(),
                Some(LockOutcome::Unresolved { code: Some(101) })
            );
            assert_eq!(
                invocations(&base),
                [format!(
                    "update --workspace --offline --manifest-path {}",
                    base.join("Cargo.toml").display()
                )],
                "the lock is narrowed offline, never resolved afresh"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn lock_offline_runs_under_the_gate_scratch_with_no_ambient_cargo_vars() {
            let base = scratch("lock-env");
            let cargo = stub(
                &base,
                &format!(
                    "pwd -P > '{}'\nenv > '{}'",
                    base.join("cwd").display(),
                    base.join("env").display()
                ),
            );
            let locked = lock_offline(cargo.path(), &base, &[]);
            assert_eq!(locked.ok(), Some(LockOutcome::Seeded));
            let cwd = PathBuf::from(
                std::fs::read_to_string(base.join("cwd"))
                    .expect("recorded cwd")
                    .trim_end(),
            );
            let cache = crate::resolve::default_cache_base().expect("cache base");
            let gate_base = std::fs::canonicalize(cache)
                .expect("cache base exists")
                .join("ipe")
                .join("gate");
            assert!(
                cwd.starts_with(&gate_base),
                "cargo must run in the gate scratch, got {}",
                cwd.display()
            );
            let env = std::fs::read_to_string(base.join("env")).expect("recorded env");
            let names: Vec<&str> = env
                .lines()
                .filter_map(|line| line.split_once('=').map(|(name, _)| name))
                .collect();
            let stray: Vec<&&str> = names
                .iter()
                .filter(|name| {
                    (name.starts_with("CARGO") || name.starts_with("RUSTC"))
                        && !matches!(**name, "CARGO_HOME" | "CARGO_NET_OFFLINE")
                })
                .collect();
            assert!(
                stray.is_empty(),
                "ambient cargo variables reached the gate: {stray:?}"
            );
            assert!(
                names.contains(&"CARGO_HOME"),
                "CARGO_HOME is set explicitly"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn an_offline_lock_that_succeeds_is_seeded_from_the_pinned_set() {
            let base = scratch("lock-ok");
            let cargo = stub(&base, "true");
            let locked = lock_offline(cargo.path(), &base, &[]);
            assert_eq!(locked.ok(), Some(LockOutcome::Seeded));
            assert_eq!(
                std::fs::read(base.join("Cargo.lock")).ok().as_deref(),
                Some(seed()),
                "the lock is the pinned set's own bytes"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn an_emitted_crate_lock_past_its_wall_is_refused_and_killed() {
            let base = scratch("fetch-wall");
            let cargo = sleeping_stub(&base);
            let build = std::process::Command::new(cargo.path());
            let started = std::time::Instant::now();
            let locked = update_lock_online_within(
                LockEnv::Build(&build),
                &base,
                LOCK_FETCH_LIMITS.with_wall(LocalWall::of_secs::<1>()),
            );
            assert!(
                matches!(
                    &locked,
                    Err(CliError::LocalLimitExceeded(LocalRefusal {
                        source: LocalSource::LockFetch,
                        limit: IngestLimit::Time(_),
                        ..
                    }))
                ),
                "a networked update past its wall is a typed refusal, got {locked:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the refusal lands at the wall, not at the child's exit"
            );
            assert!(
                gone_soon(&base.join("pid")),
                "the refused cargo is killed and reaped"
            );
            assert!(
                gone_soon(&base.join("grandchild")),
                "a process the refused cargo started is killed with its group"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn the_wrapper_build_replays_the_committed_lock_and_never_rewrites_it() {
            let base = scratch("wrapper");
            let cargo = stub(&base, "true");
            let source = crate::wrapper_source::WrapperSource::unverified_for_test(&base);
            let built = build(
                &cargo,
                CargoCrate::ReleaseWrapper {
                    source: &source,
                    embed: None,
                },
            );
            assert!(built.is_ok(), "{built:?}");
            let calls = invocations(&base);
            assert!(
                calls.iter().all(|c| !c.starts_with("update ")),
                "the wrapper's committed lock is never probed nor rewritten, got {calls:?}"
            );
            assert!(
                calls
                    .iter()
                    .any(|c| c.starts_with("build ") && c.contains("--locked")),
                "the wrapper build replays the lock, got {calls:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        /// A claimed emitted crate under `base`, holding a regular `Cargo.lock`
        /// when `with_lock` is set.
        fn emitted_crate(base: &Path, with_lock: bool) -> OwnedDir {
            let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
            if with_lock {
                std::fs::write(crate_dir.path().join("Cargo.lock"), "version = 4\n")
                    .expect("write lock");
            }
            crate_dir
        }

        /// The logged invocations' subcommands, in order.
        fn subcommands(base: &Path) -> Vec<String> {
            invocations(base)
                .iter()
                .map(|c| c.split(' ').next().unwrap_or_default().to_owned())
                .collect()
        }

        /// A failed download is not the build's outcome: the build still runs
        /// and reports its own failure.
        #[test]
        fn a_failed_dependency_download_still_runs_the_build() {
            let base = scratch("fetch-fails");
            let cargo = stub(
                &base,
                r#"case "$1" in fetch) exit 1 ;; build) exit 101 ;; esac"#,
            );
            let crate_dir = emitted_crate(&base, true);
            let built = CargoBuild {
                cargo: &cargo,
                krate: CargoCrate::Emitted(&crate_dir),
                posture: BuildPosture::Dev,
                target: CargoTarget::Host,
                target_dir: &TARGET,
                output: CargoOutput::JsonStream(Verbosity::Progress),
                what: "the stub build",
                runtime: None,
            }
            .run();
            let ran = subcommands(&base);
            let _ = std::fs::remove_dir_all(&base);
            assert!(built.is_err(), "the failed build is reported: {built:?}");
            assert!(
                ran.ends_with(&["fetch".to_owned(), "build".to_owned()]),
                "the download precedes the build, which runs anyway: {ran:?}"
            );
        }

        /// A quiet watch lock proof downloads nothing and draws no stage; a
        /// shown one downloads what its lock names.
        #[test]
        fn only_a_shown_watch_lock_proof_downloads_dependencies() {
            for (verbosity, downloads) in [(Verbosity::Quiet, false), (Verbosity::Progress, true)] {
                let base = scratch("watch-fetch");
                let cargo = stub(&base, "true");
                let crate_dir = emitted_crate(&base, true);
                let accel = crate::watch::BuildAccel::MachineDefault;
                let locked = WatchBuild {
                    cargo: cargo.path(),
                    krate: crate::DevMarkedCrate::assume(&crate_dir),
                    target_dir: &TARGET,
                    accel: &accel,
                }
                .request()
                .lock(verbosity);
                let ran = invocations(&base);
                let _ = std::fs::remove_dir_all(&base);
                assert!(locked.is_ok(), "{verbosity:?}: {:?}", locked.err());
                assert_eq!(
                    ran.iter()
                        .any(|call| call.starts_with("fetch --locked --target ")),
                    downloads,
                    "{verbosity:?}: {ran:?}"
                );
            }
        }

        /// The probe's exact command line, as the stub logs it.
        const PROBE: &str = "update --workspace --locked --offline";

        #[test]
        fn an_emitted_build_with_no_lock_is_seeded_then_replays() {
            let base = scratch("no-lock");
            let cargo = stub(&base, "true");
            let crate_dir = emitted_crate(&base, false);
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(built.is_ok(), "{built:?}");
            let calls = invocations(&base);
            assert_eq!(
                subcommands(&base),
                ["update", "build"],
                "an absent lock is seeded and narrowed without a probe, got {calls:?}"
            );
            assert_eq!(
                calls.first().map(String::as_str),
                Some("update --workspace --offline"),
                "the seeded lock is narrowed offline first, got {calls:?}"
            );
            assert!(
                calls.get(1).is_some_and(|c| c.contains("--locked")),
                "the build replays the derived lock, got {calls:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_lock_the_probe_accepts_is_replayed_without_resolving() {
            let base = scratch("probe-holds");
            let cargo = stub(&base, "exit 0");
            let crate_dir = emitted_crate(&base, true);
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(built.is_ok(), "{built:?}");
            let calls = invocations(&base);
            assert_eq!(
                calls.first().map(String::as_str),
                Some(PROBE),
                "the lock is probed offline under --locked, got {calls:?}"
            );
            assert_eq!(
                subcommands(&base),
                ["update", "build"],
                "a lock the probe accepts is never resolved again, got {calls:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_lock_the_probe_rejects_is_seeded_afresh() {
            let base = scratch("probe-drifted");
            let cargo = stub(
                &base,
                "case \"$*\" in update*--locked*) exit 101;; esac\nexit 0",
            );
            let crate_dir = emitted_crate(&base, true);
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(built.is_ok(), "{built:?}");
            assert_eq!(
                subcommands(&base),
                ["update", "update", "build"],
                "a drifted lock is seeded from the pinned set before the build"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_probe_ended_by_a_signal_is_seeded() {
            let base = scratch("probe-signal");
            let cargo = stub(
                &base,
                "case \"$*\" in update*--locked*) kill -9 $$;; esac\nexit 0",
            );
            let crate_dir = emitted_crate(&base, true);
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(built.is_ok(), "{built:?}");
            assert_eq!(
                subcommands(&base),
                ["update", "update", "build"],
                "a probe with no exit code never proves the lock, so it is seeded"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_probe_past_its_wall_is_refused_and_killed() {
            let base = scratch("probe-wall");
            let cargo = sleeping_stub(&base);
            let crate_dir = emitted_crate(&base, true);
            let build = std::process::Command::new(cargo.path());
            let started = std::time::Instant::now();
            let probed = probe_lock_within(
                &build,
                &crate_dir,
                LOCK_RESOLVE_LIMITS.with_wall(LocalWall::of_secs::<1>()),
            );
            assert!(
                matches!(
                    &probed,
                    Err(CliError::LocalLimitExceeded(LocalRefusal {
                        source: LocalSource::LockProbe,
                        limit: IngestLimit::Time(_),
                        ..
                    }))
                ),
                "a probe past its wall is a typed refusal, got {probed:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the refusal lands at the wall, not at the child's exit"
            );
            assert!(
                gone_soon(&base.join("pid")),
                "the refused probe is killed and reaped"
            );
            assert!(
                gone_soon(&base.join("grandchild")),
                "a process the refused probe started is killed with its group"
            );
            assert_eq!(
                subcommands(&base),
                ["update"],
                "a refused probe is never followed by an update"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_symlinked_lock_is_refused_before_cargo_runs() {
            let base = scratch("lock-link");
            let cargo = stub(&base, "exit 0");
            let crate_dir = emitted_crate(&base, false);
            let elsewhere = base.join("elsewhere.lock");
            std::fs::write(&elsewhere, "version = 4\n").expect("write the link target");
            std::os::unix::fs::symlink(&elsewhere, crate_dir.path().join("Cargo.lock"))
                .expect("plant the link");
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(
                matches!(
                    &built,
                    Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
                ),
                "a symlinked lock is refused, got {built:?}"
            );
            assert!(
                invocations(&base).is_empty(),
                "no cargo runs against a symlinked lock"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn every_build_passes_locked_whatever_the_lock_origin() {
            for with_lock in [false, true] {
                let base = scratch(&format!("locked-{with_lock}"));
                let cargo = stub(&base, "exit 0");
                let crate_dir = emitted_crate(&base, with_lock);
                let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
                assert!(built.is_ok(), "{built:?}");
                let calls = invocations(&base);
                assert!(
                    calls
                        .iter()
                        .filter(|c| c.starts_with("build "))
                        .all(|c| c.contains("--locked"))
                        && calls.iter().any(|c| c.starts_with("build ")),
                    "the build replays the lock under --locked (lock present: {with_lock}), got {calls:?}"
                );
                let _ = std::fs::remove_dir_all(&base);
            }
        }

        #[test]
        fn the_probe_forwards_the_build_environment() {
            let base = scratch("probe-env");
            let env_log = base.join("env");
            let cargo = stub(
                &base,
                &format!(
                    "echo \"$1 $CARGO_TARGET_DIR\" >> '{}'\nexit 0",
                    env_log.display()
                ),
            );
            let crate_dir = emitted_crate(&base, true);
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(built.is_ok(), "{built:?}");
            let seen = std::fs::read_to_string(&env_log).unwrap_or_default();
            assert!(
                seen.lines().any(|l| l == "update /t"),
                "the probe runs with the build's CARGO_TARGET_DIR, got {seen:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        /// The pinned set's seed bytes, empty when the embedded set does not parse.
        fn seed() -> &'static [u8] {
            crate::pinned_deps::pinned_set().map_or(&[][..], |set| set.seed_bytes())
        }

        /// The version `ipe` pins for `serde_json`, read from the seed.
        fn pinned_serde_json() -> Option<String> {
            let text = std::str::from_utf8(seed()).ok()?;
            let at = text.find("name = \"serde_json\"\nversion = \"")?;
            let rest = text.get(at..)?.split_once("version = \"")?.1;
            Some(rest.split_once('"')?.0.to_owned())
        }

        /// A version of `serde_json` compatible with the pin yet not it.
        fn moved_serde_json() -> &'static str {
            if pinned_serde_json().as_deref() == Some("1.0.0") {
                "1.0.1"
            } else {
                "1.0.0"
            }
        }

        /// A lock whose root `app` reaches `serde_json` at a moved version
        /// through the user crate `user_crate`.
        fn moved_lock() -> String {
            let registry = "source = \"registry+https://github.com/rust-lang/crates.io-index\"";
            let sum = "a".repeat(64);
            format!(
                "version = 4\n\n\
                 [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"user_crate\"]\n\n\
                 [[package]]\nname = \"serde_json\"\nversion = \"{moved}\"\n{registry}\nchecksum = \"{sum}\"\n\n\
                 [[package]]\nname = \"user_crate\"\nversion = \"3.1.0\"\n{registry}\nchecksum = \"{sum}\"\n\
                 dependencies = [\"serde_json\"]\n",
                moved = moved_serde_json(),
            )
        }

        #[test]
        fn a_planted_lock_moving_a_pin_is_reseeded_from_the_pinned_set() {
            let base = scratch("planted-moved");
            let cargo = stub(&base, "exit 0");
            let crate_dir = emitted_crate(&base, false);
            let lock = crate_dir.path().join("Cargo.lock");
            std::fs::write(&lock, moved_lock()).expect("plant the lock");
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(built.is_ok(), "{built:?}");
            assert_eq!(
                subcommands(&base),
                ["update", "update", "build"],
                "a lock the probe holds but the pinned set refuses is seeded again"
            );
            assert_eq!(
                std::fs::read(&lock).ok().as_deref(),
                Some(seed()),
                "the planted lock is replaced by the pinned set's own bytes"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn an_update_moving_a_pin_is_refused_naming_the_requester_and_the_fix() {
            let base = scratch("update-moved");
            let moved = base.join("moved.lock");
            std::fs::write(&moved, moved_lock()).expect("write the moved lock");
            let cargo = stub(
                &base,
                &format!(
                    "case \"$*\" in *--locked*) exit 0;; update*) cat '{}' > Cargo.lock;; esac\nexit 0",
                    moved.display()
                ),
            );
            let crate_dir = emitted_crate(&base, false);
            // FFI-bearing: a user crate beside ipe's graph is the user's to relax.
            std::fs::create_dir(crate_dir.path().join("src")).expect("create src");
            std::fs::write(crate_dir.path().join("src").join("ffi.rs"), "").expect("write ffi");
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(
                matches!(
                    &built,
                    Err(CliError::LockDrift(refusal))
                        if matches!(&refusal.drift, crate::pinned_deps::LockDrift::Moved { .. })
                            && refusal.posture == crate::pinned_deps::FfiPosture::FfiBearing
                ),
                "a lock the update moves off its pin is refused, got {built:?}"
            );
            assert_eq!(
                subcommands(&base),
                ["update"],
                "nothing is built against a refused lock"
            );
            let Err(refused) = built else { return };
            let shown = refused.to_string();
            let pinned = pinned_serde_json().unwrap_or_default();
            assert!(
                shown.contains(&format!("serde_json {pinned}")) && shown.contains("user_crate"),
                "names the pin and the requester: {shown}"
            );
            assert!(
                shown.contains("relax user_crate's `serde_json` requirement"),
                "names the fix: {shown}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_watch_rebuild_with_no_lock_builds_the_pinned_set_under_locked() {
            let base = scratch("watch-no-lock");
            let cargo = stub(&base, "true");
            let crate_dir = emitted_crate(&base, false);
            let accel = crate::watch::BuildAccel::MachineDefault;
            let locked = WatchBuild {
                cargo: cargo.path(),
                krate: crate::DevMarkedCrate::assume(&crate_dir),
                target_dir: &TARGET,
                accel: &accel,
            }
            .request()
            .lock(Verbosity::Quiet)
            .expect("prove the watch build's lock");
            let (mut child, pipes) = locked.spawn().expect("spawn the watch build");
            let drained = pipes.drain_watched(
                false,
                || {
                    super::super::wait_within(
                        &mut child,
                        std::time::Instant::now(),
                        LocalWall::of_secs::<30>(),
                    )
                },
                |_| None,
            );
            assert!(
                matches!(&drained.waited, Ok(super::super::BuildExit::Exited(status)) if status.success()),
                "{:?}",
                drained.waited
            );
            let calls = invocations(&base);
            assert_eq!(
                subcommands(&base),
                ["update", "build"],
                "an absent lock is seeded before the rebuild, got {calls:?}"
            );
            assert!(
                calls.get(1).is_some_and(|c| c.contains("--locked")),
                "the rebuild replays the derived lock, got {calls:?}"
            );
            assert_eq!(
                std::fs::read(crate_dir.path().join("Cargo.lock"))
                    .ok()
                    .as_deref(),
                Some(seed()),
                "the rebuild's lock is the pinned set"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_watch_rebuild_whose_lock_moves_off_its_pin_is_refused_before_cargo_builds() {
            let base = scratch("watch-moved");
            let moved = base.join("moved.lock");
            std::fs::write(&moved, moved_lock()).expect("write the moved lock");
            let cargo = stub(
                &base,
                &format!(
                    "case \"$*\" in *--locked*) exit 0;; update*) cat '{}' > Cargo.lock;; esac\nexit 0",
                    moved.display()
                ),
            );
            let crate_dir = emitted_crate(&base, false);
            std::fs::create_dir(crate_dir.path().join("src")).expect("create src");
            std::fs::write(crate_dir.path().join("src").join("ffi.rs"), "").expect("write ffi");
            let accel = crate::watch::BuildAccel::MachineDefault;
            let locked = WatchBuild {
                cargo: cargo.path(),
                krate: crate::DevMarkedCrate::assume(&crate_dir),
                target_dir: &TARGET,
                accel: &accel,
            }
            .request()
            .lock(Verbosity::Quiet);
            assert!(
                matches!(
                    &locked,
                    Err(CliError::LockDrift(refusal))
                        if matches!(&refusal.drift, crate::pinned_deps::LockDrift::Moved { .. })
                ),
                "a lock the update moves off its pin is refused, got {locked:?}"
            );
            assert_eq!(
                subcommands(&base),
                ["update"],
                "no watch rebuild runs against a refused lock"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_wrapper_whose_committed_lock_is_not_the_pinned_set_is_refused() {
            let base = scratch("wrapper-drift");
            let cargo = stub(&base, "exit 0");
            let source =
                crate::wrapper_source::WrapperSource::unverified_with_lock(&base, "version = 4\n");
            let built = build(
                &cargo,
                CargoCrate::ReleaseWrapper {
                    source: &source,
                    embed: None,
                },
            );
            assert!(
                matches!(
                    &built,
                    Err(CliError::LockDrift(refusal))
                        if matches!(refusal.drift, crate::pinned_deps::LockDrift::WrapperDiffers)
                ),
                "a committed lock other than the pinned set is refused, got {built:?}"
            );
            assert!(
                invocations(&base).is_empty(),
                "no cargo runs against a wrapper lock that differs"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        /// Write a library package `name` at `dir` whose `[dependencies]` are `deps`.
        fn package(dir: &Path, name: &str, deps: &str) {
            std::fs::create_dir_all(dir.join("src")).expect("package dir");
            std::fs::write(dir.join("src/lib.rs"), "").expect("lib.rs");
            std::fs::write(
                dir.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{deps}"
                ),
            )
            .expect("Cargo.toml");
        }

        #[test]
        fn a_real_cargo_probe_holds_for_a_current_lock_and_refuses_drift() {
            let base = scratch("real-probe");
            let crate_dir = emitted_crate(&base, false);
            let lock = crate_dir.path().join("Cargo.lock");
            package(crate_dir.path(), "app", "");
            package(&base.join("dep_a"), "dep_a", "");
            package(&base.join("dep_b"), "dep_b", "");
            let build = std::process::Command::new("cargo");
            let probe = || probe_lock_within(&build, &crate_dir, LOCK_RESOLVE_LIMITS).ok();

            assert_eq!(probe(), Some(LockProbe::Drifted), "no lock is drifted");
            assert!(!lock.exists(), "the probe never writes a lock");

            let resolved = std::process::Command::new("cargo")
                .args(["update", "--workspace", "--offline"])
                .current_dir(crate_dir.path())
                .status()
                .expect("run cargo update");
            assert!(resolved.success(), "the test lock resolves offline");
            let current = std::fs::read(&lock).expect("read the lock");
            assert_eq!(probe(), Some(LockProbe::Holds), "a current lock holds");
            assert_eq!(
                std::fs::read(&lock).expect("read the lock"),
                current,
                "a probe that holds leaves the lock byte-identical"
            );

            package(crate_dir.path(), "app", "dep_a = { path = \"../dep_a\" }\n");
            assert_eq!(
                probe(),
                Some(LockProbe::Drifted),
                "a new path dependency drifts the lock"
            );
            assert_eq!(
                std::fs::read(&lock).expect("read the lock"),
                current,
                "a drifted probe never rewrites the lock"
            );

            let resolved = std::process::Command::new("cargo")
                .args(["update", "--workspace", "--offline"])
                .current_dir(crate_dir.path())
                .status()
                .expect("run cargo update");
            assert!(resolved.success(), "the path dependency resolves offline");
            assert_eq!(probe(), Some(LockProbe::Holds), "the resolved lock holds");
            package(
                &base.join("dep_a"),
                "dep_a",
                "dep_b = { path = \"../dep_b\" }\n",
            );
            assert_eq!(
                probe(),
                Some(LockProbe::Drifted),
                "an edit inside a path dependency's own manifest drifts the lock"
            );
            std::fs::remove_file(&lock).expect("delete the lock");
            assert_eq!(
                probe(),
                Some(LockProbe::Drifted),
                "a deleted lock is drifted"
            );
            assert!(!lock.exists(), "the probe never writes a lock");
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_json_mode_verdict_classifies_the_rendered_link_failure_as_the_users() {
            use std::os::unix::process::ExitStatusExt as _;
            let base = scratch("json-verdict");
            let cargo = stub(&base, "exit 0");
            let crate_dir = emitted_crate(&base, false);
            let record = serde_json::json!({
                "reason": "compiler-message",
                "message": { "rendered": super::JSON_LINK_FAILURE },
            });
            let verdict_of = |stdout: String| {
                CargoBuild {
                    cargo: &cargo,
                    krate: CargoCrate::Emitted(&crate_dir),
                    posture: BuildPosture::Dev,
                    target: CargoTarget::Wasip1,
                    target_dir: &TARGET,
                    output: CargoOutput::JsonStream(Verbosity::Quiet),
                    what: "the stub build",
                    runtime: None,
                }
                .verdict(super::super::Drained {
                    waited: super::super::BuildExit::Exited(std::process::ExitStatus::from_raw(
                        101 << 8,
                    )),
                    stdout: super::super::Drain {
                        text: stdout,
                        error: None,
                    },
                    stderr: super::super::Drain {
                        text: "error: could not compile `app`\n".to_owned(),
                        error: None,
                    },
                })
            };
            let linked = verdict_of(format!("{record}\n"));
            assert!(
                linked
                    .as_ref()
                    .err()
                    .is_some_and(|e| matches!(e.fault(), crate::screen::Fault::User)),
                "a JSON build's rendered link failure is the user's, got {linked:?}"
            );
            let unrendered = verdict_of(String::new());
            assert!(
                unrendered
                    .as_ref()
                    .err()
                    .is_some_and(|e| matches!(e.fault(), crate::screen::Fault::Internal)),
                "with no rendered record the failure stays unclassified, got {unrendered:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        /// An inheritable descriptor open in the test process.
        fn inheritable_marker() -> rustix::fd::OwnedFd {
            let held = rustix::fs::open(
                "/dev/null",
                rustix::fs::OFlags::RDONLY,
                rustix::fs::Mode::empty(),
            )
            .expect("open /dev/null");
            assert!(
                rustix::io::fcntl_getfd(&held)
                    .is_ok_and(|flags| !flags.contains(rustix::io::FdFlags::CLOEXEC)),
                "the marker descriptor must be inheritable"
            );
            held
        }

        /// A stub whose `build` records under `base/seen` whether `marker` is open in it.
        fn descriptor_probe_stub(base: &Path, marker: &rustix::fd::OwnedFd) -> CargoBin {
            use std::os::fd::AsRawFd as _;
            let seen = base.join("seen");
            stub(
                base,
                &format!(
                    "[ \"$1\" = build ] || exit 0\nif [ -e /dev/fd/{fd} ]; then echo inherited > '{seen}'; else echo closed > '{seen}'; fi\nexit 0",
                    fd = marker.as_raw_fd(),
                    seen = seen.display()
                ),
            )
        }

        /// What the descriptor probe stub recorded under `base`.
        fn seen(base: &Path) -> String {
            std::fs::read_to_string(base.join("seen"))
                .unwrap_or_default()
                .trim()
                .to_owned()
        }

        #[test]
        fn a_build_child_inherits_no_marker_descriptor() {
            let base = scratch("build-fd");
            let marker = inheritable_marker();
            let cargo = descriptor_probe_stub(&base, &marker);
            let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(built.is_ok(), "{built:?}");
            assert_eq!(
                seen(&base),
                "closed",
                "a cargo build child must not inherit the CLI's descriptors"
            );
            drop(marker);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_watch_build_child_inherits_no_marker_descriptor() {
            let base = scratch("watch-fd");
            let marker = inheritable_marker();
            let cargo = descriptor_probe_stub(&base, &marker);
            let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
            let accel = crate::watch::BuildAccel::MachineDefault;
            let locked = WatchBuild {
                cargo: cargo.path(),
                krate: crate::DevMarkedCrate::assume(&crate_dir),
                target_dir: &TARGET,
                accel: &accel,
            }
            .request()
            .lock(Verbosity::Quiet)
            .expect("prove the watch build's lock");
            let (mut child, pipes) = locked.spawn().expect("spawn the watch build");
            let drained = pipes.drain_watched(
                false,
                || {
                    super::super::wait_within(
                        &mut child,
                        std::time::Instant::now(),
                        LocalWall::of_secs::<30>(),
                    )
                },
                |_| None,
            );
            assert!(
                matches!(&drained.waited, Ok(super::super::BuildExit::Exited(status)) if status.success()),
                "{:?}",
                drained.waited
            );
            assert_eq!(
                seen(&base),
                "closed",
                "a watch rebuild child must not inherit the CLI's descriptors"
            );
            drop(marker);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_failed_stderr_read_outranks_a_non_zero_exit() {
            use std::os::unix::process::ExitStatusExt as _;
            let base = scratch("stderr-read");
            let cargo = stub(&base, "exit 0");
            let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
            let drained = super::super::Drained {
                waited: super::super::BuildExit::Exited(std::process::ExitStatus::from_raw(7 << 8)),
                stdout: super::super::Drain::default(),
                stderr: super::super::Drain {
                    text: "partial".to_owned(),
                    error: Some(std::io::Error::other("stderr read failed")),
                },
            };
            let verdict = CargoBuild {
                cargo: &cargo,
                krate: CargoCrate::Emitted(&crate_dir),
                posture: BuildPosture::Dev,
                target: CargoTarget::Host,
                target_dir: &TARGET,
                output: CargoOutput::JsonStream(Verbosity::Quiet),
                what: "the stub build",
                runtime: None,
            }
            .verdict(drained);
            assert!(
                matches!(&verdict, Err(CliError::Io { .. })),
                "an unread stderr is an I/O failure, never a partial build diagnostic, got {verdict:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        /// A `rustc` reporting a release below the pin, made the build's
        /// compiler by `base/.cargo/config.toml`, the configuration every
        /// crate under `base` inherits.
        ///
        /// The process must not set `RUSTC` or `CARGO_BUILD_RUSTC`, which
        /// cargo would prefer to the configuration.
        fn configured_old_rustc(base: &Path) -> crate::toolchain::StubRustc {
            for var in ["RUSTC", "CARGO_BUILD_RUSTC"] {
                assert!(
                    ipe_env::var_os(var).is_none(),
                    "unset `{var}` to run this test: it overrides the stub compiler"
                );
            }
            let rustc = crate::toolchain::StubRustc::new(
                "floor-wiring",
                "printf 'rustc 1.0.0 (x)\\nhost: a-b-c\\nrelease: 1.0.0\\n'",
            )
            .expect("write the stub rustc");
            let config = base.join(".cargo");
            std::fs::create_dir_all(&config).expect("create .cargo");
            std::fs::write(
                config.join("config.toml"),
                format!(
                    "[build]\nrustc = {:?}\n",
                    rustc.program().display().to_string()
                ),
            )
            .expect("write config.toml");
            rustc
        }

        /// Whether `refusal` judged the configured stub, release 1.0.0.
        fn refused_configured(refusal: &crate::toolchain::ToolchainFloorRefusal) -> bool {
            use crate::toolchain::{FloorReading, RustcSource};
            matches!(
                &refusal.found,
                FloorReading::Below(found, RustcSource::Config { .. })
                    if found.to_string() == "1.0.0"
            )
        }

        #[test]
        fn a_build_whose_compiler_is_below_the_pin_is_refused_before_cargo_runs() {
            let base = scratch("floor-build");
            let _rustc = configured_old_rustc(&base);
            let cargo = stub(&base, "exit 0");
            let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
            let built = CargoBuild {
                cargo: &cargo,
                krate: CargoCrate::Emitted(&crate_dir),
                posture: BuildPosture::Dev,
                target: CargoTarget::Host,
                target_dir: &TARGET,
                output: CargoOutput::JsonStream(Verbosity::Quiet),
                what: "the stub build",
                runtime: None,
            }
            .run_within(LocalWall::of_secs::<30>());
            assert!(
                matches!(&built, Err(CliError::ToolchainBelowFloor(refusal)) if refused_configured(refusal)),
                "{built:?}"
            );
            assert!(
                invocations(&base).is_empty(),
                "cargo must not run: {:?}",
                invocations(&base)
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_watch_build_whose_compiler_is_below_the_pin_is_refused_before_cargo_runs() {
            let base = scratch("floor-watch");
            let _rustc = configured_old_rustc(&base);
            let cargo = stub(&base, "exit 0");
            let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
            let accel = crate::watch::BuildAccel::MachineDefault;
            let locked = WatchBuild {
                cargo: cargo.path(),
                krate: crate::DevMarkedCrate::assume(&crate_dir),
                target_dir: &TARGET,
                accel: &accel,
            }
            .request()
            .lock(Verbosity::Quiet);
            assert!(
                matches!(&locked, Err(CliError::ToolchainBelowFloor(refusal)) if refused_configured(refusal)),
                "{locked:?}"
            );
            assert!(
                invocations(&base).is_empty(),
                "cargo must not run: {:?}",
                invocations(&base)
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        /// A stub cargo that resolves its lock at once and, for `build`, starts
        /// a background `sleep` (its pid in `base/grandchild`), records its own
        /// pid in `base/pid`, then sleeps far past the test wall.
        fn hanging_build_stub(base: &Path) -> CargoBin {
            stub(
                base,
                &format!(
                    "[ \"$1\" = build ] || exit 0\nsleep 30 &\necho $! > '{}'\necho $$ > '{}'\nexec sleep 30",
                    base.join("grandchild").display(),
                    base.join("pid").display()
                ),
            )
        }

        /// Run a quiet build of `krate` held to a one-second wall, timing it.
        fn build_within_a_second(
            cargo: &CargoBin,
            krate: CargoCrate<'_>,
        ) -> (Result<String, CliError>, Duration) {
            let started = std::time::Instant::now();
            let built = CargoBuild {
                cargo,
                krate,
                posture: BuildPosture::Dev,
                target: CargoTarget::Host,
                target_dir: &TARGET,
                output: CargoOutput::JsonStream(Verbosity::Quiet),
                what: "the stub build",
                runtime: None,
            }
            .run_within(LocalWall::of_secs::<1>());
            (built, started.elapsed())
        }

        #[test]
        fn an_emitted_build_past_its_wall_is_refused_and_its_group_killed() {
            let base = scratch("build-wall");
            let cargo = hanging_build_stub(&base);
            let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
            let (built, took) = build_within_a_second(&cargo, CargoCrate::Emitted(&crate_dir));
            let wall = LocalWall::of_secs::<1>();
            assert!(
                matches!(&built, Err(CliError::CargoBuildTimedOut { wall: w }) if *w == wall),
                "a build past its wall is refused naming the wall, got {built:?}"
            );
            assert!(
                took < Duration::from_secs(20),
                "the refusal lands at the wall, not when the build ends: {took:?}"
            );
            assert!(gone_soon(&base.join("pid")), "the build leader is killed");
            assert!(
                gone_soon(&base.join("grandchild")),
                "every process the build started is killed"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_wrapper_build_past_its_wall_is_refused_and_its_group_killed() {
            let base = scratch("wrapper-wall");
            let cargo = hanging_build_stub(&base);
            let source = crate::wrapper_source::WrapperSource::unverified_for_test(&base);
            let (built, took) = build_within_a_second(
                &cargo,
                CargoCrate::ReleaseWrapper {
                    source: &source,
                    embed: None,
                },
            );
            assert!(
                matches!(&built, Err(CliError::CargoBuildTimedOut { .. })),
                "a wrapper build past its wall is refused, got {built:?}"
            );
            assert!(took < Duration::from_secs(20), "{took:?}");
            assert!(gone_soon(&base.join("pid")), "the build leader is killed");
            assert!(
                gone_soon(&base.join("grandchild")),
                "every process the build started is killed"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_build_within_its_wall_is_not_refused() {
            let base = scratch("build-in-wall");
            let cargo = stub(&base, "exit 0");
            let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
            let (built, _) = build_within_a_second(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(
                built.is_ok(),
                "a build that ends inside its wall passes, got {built:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn the_build_wall_refusal_names_the_wall_and_the_way_to_find_the_stuck_step() {
            let shown = CliError::CargoBuildTimedOut {
                wall: super::super::CARGO_BUILD_WALL,
            }
            .to_string();
            assert!(shown.contains("3600 seconds"), "{shown}");
            assert!(shown.contains("cargo build -vv"), "{shown}");
        }

        #[test]
        fn an_artifact_stream_past_its_ceiling_fails_the_build() {
            let base = scratch("artifact-cap");
            let cargo = stub(
                &base,
                &format!(
                    "[ \"$1\" = build ] && head -c {} /dev/zero; exit 0",
                    super::super::ARTIFACT_STREAM_CAP + 1
                ),
            );
            let crate_dir = OwnedDir::claim(&base.join("crate")).expect("claim crate");
            let built = build(&cargo, CargoCrate::Emitted(&crate_dir));
            assert!(
                matches!(&built, Err(CliError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::FileTooLarge),
                "an oversized artifact stream is refused, got {built:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn the_target_directory_is_read_from_cargo_metadata() {
            let base = scratch("metadata");
            let cargo = stub(&base, "echo '{\"target_directory\":\"/t\"}'");
            let dir = target_directory(cargo.path(), &base);
            assert_eq!(dir.ok(), Some(PathBuf::from("/t")));
            let calls = invocations(&base);
            assert_eq!(
                calls.first().map(String::as_str),
                Some("metadata --format-version 1 --no-deps")
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_failing_cargo_metadata_is_refused() {
            let base = scratch("metadata-fail");
            let cargo = stub(&base, "echo boom >&2; exit 3");
            let dir = target_directory(cargo.path(), &base);
            assert!(matches!(dir, Err(CliError::Usage(_))), "{dir:?}");
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_metadata_document_past_its_ceiling_is_refused() {
            let base = scratch("metadata-cap");
            let cargo = stub(&base, "head -c 16777217 /dev/zero");
            let dir = target_directory(cargo.path(), &base);
            assert!(
                matches!(
                    &dir,
                    Err(CliError::LocalLimitExceeded(LocalRefusal {
                        source: LocalSource::CargoMetadata,
                        limit: IngestLimit::Bytes(_),
                        ..
                    }))
                ),
                "an oversized metadata document is a typed refusal, got {dir:?}"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_metadata_query_past_its_wall_is_refused_and_killed() {
            let base = scratch("metadata-wall");
            let cargo = sleeping_stub(&base);
            let started = std::time::Instant::now();
            let dir = target_directory_within(
                cargo.path(),
                &base,
                METADATA_LIMITS.with_wall(LocalWall::of_secs::<1>()),
            );
            assert!(
                matches!(
                    &dir,
                    Err(CliError::LocalLimitExceeded(LocalRefusal {
                        source: LocalSource::CargoMetadata,
                        limit: IngestLimit::Time(_),
                        ..
                    }))
                ),
                "a metadata query past its wall is a typed refusal, got {dir:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the refusal lands at the wall, not at the child's exit"
            );
            assert!(
                gone_soon(&base.join("pid")),
                "the refused cargo is killed and reaped"
            );
            assert!(
                gone_soon(&base.join("grandchild")),
                "a process the refused cargo started is killed with its group"
            );
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn a_stdout_flood_is_refused_before_the_child_exits() {
            let base = scratch("lock-flood-early");
            let cargo = stub(
                &base,
                &format!(
                    "echo $$ > '{}'\nhead -c 1048576 /dev/zero\nexec sleep 30",
                    base.join("pid").display()
                ),
            );
            let started = std::time::Instant::now();
            let locked = lock_offline(cargo.path(), &base, &[]);
            assert!(
                matches!(
                    &locked,
                    Err(CliError::LocalLimitExceeded(LocalRefusal {
                        source: LocalSource::LockResolve,
                        limit: IngestLimit::Bytes(_),
                        ..
                    }))
                ),
                "an update past its stdout ceiling is a typed refusal, got {locked:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the refusal lands at the overflow, not at the child's exit or its wall"
            );
            assert!(
                gone_soon(&base.join("pid")),
                "the flooding cargo is killed and reaped"
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }
}
