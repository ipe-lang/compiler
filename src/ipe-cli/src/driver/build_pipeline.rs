use super::{CliError, diag_span};
use crate::env_dir::{HomeDir, HomeRefusal};
use crate::loose_file::LooseFileError;
#[cfg(not(unix))]
use crate::output_dir::OutputRefusal;
use crate::output_dir::{EmitTarget, OwnedDir, OwnedPath, ProjectPaths};
use crate::project_root::ProjectRoot;
pub use crate::runtime_embed::RuntimeEmit;
use crate::runtime_embed::{RuntimeModuleTree, RuntimeRemedy, RuntimeSource};
use crate::source_snapshot::TestView;
use crate::{
    BTreeMap, BTreeSet, Diagnostic, Interner, Path, PathBuf, build_plan, cache, contained_path, fs,
    project, render, runtime_embed, text,
};
use ipe_backend_rust::rust_str_lit;
use ipe_diagnostics::{
    CustomElementRefusal, WidgetFileRefusal, WidgetPathEscape, WidgetUnreadable,
};
use ipe_runtime_rust::encoding::MountBase;

/// Options modifying a build beyond plain source compilation — some (the
/// static plan) apply post-emit at write time; others (`target`, `intent`)
/// feed the compile/emit pipeline itself.
///
/// Every field is derived from the verb or the CLI. A value `package.ipe` owns
/// (the browser mount base, the `[wasm]` public-env allowlist and mode) has no
/// field here: [`emit_settings`] reads it from the manifest, or names the
/// no-manifest constants for a [`SettingsSource::Loose`] build.
///
/// The static plan is applied post-emit at write time — the compile pipeline
/// and its on-disk caches stay untouched (their keys deliberately exclude
/// the plan; the transform is a deterministic function of the plan applied
/// on cache-hit and cache-miss paths alike).
// The `bool` fields (`tree_shake_vendored`, `debugger`,
// `hot_appearance`) are genuinely independent, orthogonal build toggles —
// any combination is valid (a dep-model debugger build, a vendored tree-shaken
// build, …). They are not the states of one machine, so collapsing them into
// a two-variant enum or a state enum would obscure their independence rather than
// clarify it; the clippy heuristic's usual remedy does not apply here.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
pub struct BuildOptions {
    /// `Some` — staticize the emitted project (activate the planned
    /// allocator feature, add the generated `.cargo/config.toml`). `None` —
    /// normal dynamic build; also removes a stale generated static config.
    pub static_plan: Option<ipe_backend_rust::static_build::StaticPlan>,
    /// The compilation target (`Native` default; `WasmClient` for the
    /// `web client` delivery) — threaded into kernel resolution (the
    /// Layer-1 wasm gate), the emitted manifest, and both cache keys.
    pub target: ipe_ir::Target,
    /// The verb family this build serves, threaded into
    /// [`ipe_db::BuildConfig::intent`].
    ///
    /// `Release` (the default) rejects any development-only `Debug.*` escape
    /// hatch (IPE-L0140) and omits the runtime `dev-posture` feature, so the
    /// console stays closed until `IPE_CONSOLE_AUTH` is set. Only a dev verb
    /// (`ipe dev build` / `run` / `test` / `watch`) states `Development`.
    pub intent: ipe_backend_rust::BuildIntent,
    /// The runtime source the emit carries.
    ///
    /// [`RuntimeEmit::Linked`] (the environment's default) selects the
    /// dependency-model emit: the emitted project declares the runtime as a path
    /// dependency with a `runtime_features`-selected feature list and vendors no
    /// runtime source. Applies to BOTH targets — a native project selects the
    /// reached native features; a wasm project selects the `wasm-client` floor
    /// plus any browser-admissible surface it reaches, built for
    /// `wasm32-unknown-unknown`. [`RuntimeEmit::Vendored`] is the byte-identical
    /// vendored-source emit, selected by `IPE_RUNTIME_VENDORED=1` (or directly by
    /// a test).
    pub runtime_emit: RuntimeEmit,
    /// `true` tree-shakes the vendored runtime tree to only the modules the
    /// program reaches — the `ipe release eject` shape. The emitted `ipe_runtime/mod.rs`
    /// already declares `pub mod X;` for exactly the reached top-level modules,
    /// so [`build_emit_manifest`] vendors only those source files instead of the
    /// whole runtime tree. Ignored unless the emit is the vendored shape (it has
    /// no effect on a dependency-model emit, which carries no vendored source at
    /// all). Default `false`: a plain vendored build copies the whole tree
    /// (rustc drops the undeclared files itself, so the emitted binary is
    /// identical either way — trimming only changes what source lands on disk).
    pub tree_shake_vendored: bool,
    /// `true` when `ipe dev build --debugger` / `ipe dev run --debugger` was passed.
    /// Threaded through [`ipe_db::BuildConfig`] to
    /// [`ipe_backend_rust::RustBackend::with_debugger`], which adds the
    /// `debugger` feature to the emitted project's runtime dependency so the TEA
    /// driver instantiates the recorder. NEVER set for `ipe release` builds — the
    /// release command does not expose this flag, so no production artifact can
    /// carry recorder code.
    pub debugger: bool,
    /// `true` routes style-value literals through a per-view `LiteralTable` and
    /// emits the `/_ipe/hot-appearance` endpoint, so an appearance-only source
    /// edit hot-swaps in the running app instead of forcing a recompile. Set
    /// ONLY by the `ipe dev watch` entry (from [`hot_appearance_enabled`]); the
    /// `ipe dev build` / `ipe dev run` / `ipe release` entries leave it `false` so a
    /// release artifact never carries hot-swap scaffolding. Default `false`.
    pub hot_appearance: bool,
    /// Who chooses the runtime crate the emitted project links.
    ///
    /// [`runtime_embed::RuntimeOrigin::Gate`] links only the compiler's embedded
    /// copy and always selects the dependency model, whatever `runtime_emit`
    /// says: a vendored tree would be read from a caller's `runtime_dir`, so a
    /// gate build has no vendored shape. Default
    /// [`runtime_embed::RuntimeOrigin::Developer`].
    pub runtime_origin: runtime_embed::RuntimeOrigin,
}

/// Where a build writes its emitted crate.
///
/// A bare path is proven disjoint from the build's own project before the
/// build writes anything; a proven target carries its proof already.
#[derive(Debug, Clone, Copy)]
pub enum OutTarget<'a> {
    /// A target proven by the caller (a CLI output area, a claimed directory).
    Proven(&'a EmitTarget),
    /// A bare path, proven against the project being built.
    Path(&'a Path),
    /// A private scratch directory: its runtime bundle is stamped with the
    /// scratch role and written under the pinned mtime, and its crate is the
    /// fixed test crate.
    Scratch(&'a crate::scratch::ScratchDir),
    /// A bare path for an admission gate's build of a package, proven against
    /// it like [`Self::Path`]; the crate never carries the package's
    /// toolchain file ([`EmitTarget::for_gate`]).
    Gate(&'a Path),
}

impl OutTarget<'_> {
    /// The proven target, proving a bare path or a scratch root against `project`.
    fn prove(self, project: &ProjectPaths) -> Result<EmitTarget, CliError> {
        match self {
            Self::Proven(target) => Ok(target.clone()),
            Self::Path(out_dir) => EmitTarget::at(out_dir, project),
            Self::Scratch(scratch) => EmitTarget::in_scratch(scratch, project),
            Self::Gate(out_dir) => EmitTarget::for_gate(out_dir, project),
        }
    }
}

/// The emitted-crate name of a no-manifest (single-file) build: the name
/// `IPE_EMIT_PACKAGE_NAME` pins when set, the fixed `ipe-app` otherwise.
///
/// A single-file build carries no `package.ipe`, so its emitted crate is
/// otherwise always named `ipe-app`. When many single-file builds share ONE
/// cargo target dir that constant name makes their app-crate cargo
/// fingerprints collide: cargo could reuse a prior build's compiled `ipe-app`
/// and mask a genuinely broken emit. Setting a UNIQUE name per build gives
/// each app crate its own fingerprint, so a broken emit still fails to build
/// even against a warm target. This is the one read of the variable.
fn single_file_crate_name() -> ipe_backend_rust::CrateName {
    ipe_env::registry::EMIT_PACKAGE_NAME.var().ok().map_or(
        ipe_backend_rust::CrateName::SingleFile,
        |name| {
            ipe_backend_rust::CrateName::Pinned(ipe_backend_rust::CargoPackageName::sanitize(&name))
        },
    )
}

/// Where a build's emit settings come from, decided once where the manifest is
/// found.
///
/// A loose shape carries no driver: a build without a manifest links
/// [`project::UNDECLARED_DB_DRIVER`], so a loose build with any other driver has
/// no representation.
#[derive(Debug, Clone, Copy)]
pub enum SettingsSource<'a> {
    /// A project governed by `package.ipe`, built for the host `host` asks for.
    Manifest {
        /// The parsed manifest.
        manifest: &'a project::ProjectManifest,
        /// The path the manifest was read from, the seed of the crate identity.
        manifest_path: &'a Path,
        /// The host the build serves.
        host: crate::delivery::HostIntent,
    },
    /// A build with no manifest: a single file, a loose file, a front check.
    Loose,
}

impl<'a> SettingsSource<'a> {
    /// The shape of a discovered manifest, or [`Self::Loose`] when none was found.
    #[must_use]
    pub const fn discovered(
        found: Option<(&'a project::ProjectManifest, &'a Path)>,
        host: crate::delivery::HostIntent,
    ) -> Self {
        match found {
            Some((manifest, manifest_path)) => Self::Manifest {
                manifest,
                manifest_path,
                host,
            },
            None => Self::Loose,
        }
    }

    /// The manifest governing the build, `None` for a build with no manifest.
    #[must_use]
    pub const fn package(&self) -> Option<&'a project::ProjectManifest> {
        match *self {
            Self::Manifest { manifest, .. } => Some(manifest),
            Self::Loose => None,
        }
    }

    /// The database driver this build links, the one reader of the fact.
    #[must_use]
    pub const fn db_driver(&self) -> ipe_backend_rust::DbDriver {
        match self {
            Self::Manifest { manifest, .. } => manifest.driver,
            Self::Loose => project::UNDECLARED_DB_DRIVER,
        }
    }
}

/// The emit settings of a build from `source`, for the bundle role `role`.
///
/// This is the one entry to both settings constructors, so a build that holds
/// a manifest always builds with the manifest's settings. `ffi` and
/// `runtime_dep` stay `None`: the compile core fills both once it has resolved
/// them.
#[must_use]
pub fn emit_settings(
    source: &SettingsSource<'_>,
    options: &BuildOptions,
    role: runtime_embed::BundleRole,
) -> ipe_backend_rust::EmitSettings {
    match *source {
        SettingsSource::Manifest {
            manifest,
            manifest_path,
            host,
        } => manifest_emit_settings(manifest, manifest_path, options, host, role),
        SettingsSource::Loose => loose_emit_settings(options, role),
    }
}

/// The emit settings of a no-manifest build (a single file, a loose file).
///
/// There is no manifest window, so the host is always served, and a loose file
/// declares no browser delivery: the mount base is [`MountBase::root`], the
/// public-env allowlist is empty and hydrate mode is off. A scratch emission is
/// the test runner, named by the fixed [`ipe_backend_rust::CrateName::Test`],
/// never by the environment.
fn loose_emit_settings(
    options: &BuildOptions,
    role: runtime_embed::BundleRole,
) -> ipe_backend_rust::EmitSettings {
    let BuildOptions {
        target,
        intent,
        debugger,
        hot_appearance,
        // Consumed by the compile core and the write step, not by emit settings.
        static_plan: _,
        runtime_emit: _,
        tree_shake_vendored: _,
        runtime_origin: _,
    } = options;
    let crate_name = match role {
        runtime_embed::BundleRole::Out => single_file_crate_name(),
        runtime_embed::BundleRole::Scratch => ipe_backend_rust::CrateName::Test,
    };
    ipe_backend_rust::EmitSettings {
        db_driver: SettingsSource::Loose.db_driver(),
        ffi: None,
        target: *target,
        wasm_public_env: Vec::new(),
        mount_base: MountBase::root(),
        server_origins: ipe_backend_rust::ServerOrigins::none(),
        frame_origins: ipe_backend_rust::FrameOriginEntries::none(),
        wasm_hydrate_mode: false,
        runtime_dep: None,
        debugger: *debugger,
        crate_name,
        hot_appearance: *hot_appearance,
        host: ipe_backend_rust::EmitHost::Served(ipe_backend_rust::ServedInstall::Off),
        intent: *intent,
    }
}

/// The emit settings of a manifest build, for the host `host` asks for.
///
/// The manifest supplies the driver, `[wasm]` settings, mount base and crate
/// identity, and, for a webview request, the `delivery.desktop` window. This
/// is the one constructor of [`ipe_backend_rust::EmitHost::WebView`], and it
/// is reached only with a [`crate::delivery::WebViewProof`]. A scratch
/// emission is the test runner, named by the fixed
/// [`ipe_backend_rust::CrateName::Test`]; a tree handed to its owner is named
/// after the project ([`handed_over_crate_name`]); every other emission is named
/// by the project's identity.
fn manifest_emit_settings(
    manifest: &project::ProjectManifest,
    manifest_path: &Path,
    options: &BuildOptions,
    host: crate::delivery::HostIntent,
    role: runtime_embed::BundleRole,
) -> ipe_backend_rust::EmitSettings {
    let BuildOptions {
        target,
        intent,
        debugger,
        hot_appearance,
        // Consumed by the compile core and the write step, not by emit settings.
        static_plan: _,
        runtime_emit: _,
        // Set only for a tree handed to its owner (`ipe release eject`).
        tree_shake_vendored,
        runtime_origin: _,
    } = options;
    // The emitted crate identity is uniquified per project so two projects
    // that share a friendly name but live at different paths own SEPARATE
    // slots in a shared CARGO_TARGET_DIR. The seed is the CANONICAL project
    // directory, so the identity is stable across runs yet distinct per real
    // project location; a symlink/`..` alias resolves to the same slot.
    let crate_name = match role {
        runtime_embed::BundleRole::Out if *tree_shake_vendored => {
            handed_over_crate_name(manifest.name.as_str())
        }
        runtime_embed::BundleRole::Out => {
            ipe_backend_rust::CrateName::Identity(ipe_backend_rust::crate_identity(
                &ipe_backend_rust::sanitize_cargo_name(manifest.name.as_str()),
                &canonical_project_dir(manifest_path),
            ))
        }
        runtime_embed::BundleRole::Scratch => ipe_backend_rust::CrateName::Test,
    };
    let host = match host {
        crate::delivery::HostIntent::Served => {
            // The test runner serves nothing, so it never offers install.
            let install = match (role, &manifest.delivery.browser.install) {
                (runtime_embed::BundleRole::Out, project::Install::On(icon)) => {
                    ipe_backend_rust::ServedInstall::On {
                        name: manifest.name.to_string(),
                        icon: icon.clone(),
                    }
                }
                (runtime_embed::BundleRole::Scratch, project::Install::On(_))
                | (_, project::Install::Off) => ipe_backend_rust::ServedInstall::Off,
            };
            ipe_backend_rust::EmitHost::Served(install)
        }
        crate::delivery::HostIntent::WebView(_) => {
            let desktop = &manifest.delivery.desktop;
            ipe_backend_rust::EmitHost::WebView(ipe_backend_rust::WebViewWindow {
                title: desktop.title.clone(),
                width: i64::from(desktop.width),
                height: i64::from(desktop.height),
            })
        }
    };
    ipe_backend_rust::EmitSettings {
        db_driver: manifest.driver,
        ffi: None,
        target: *target,
        wasm_public_env: match &manifest.wasm {
            project::WasmConfig::Off => Vec::new(),
            project::WasmConfig::On(bundle) => bundle.public_env.to_names(),
        },
        mount_base: manifest.delivery.browser.base.clone(),
        server_origins: manifest.delivery.servers.clone(),
        // The test runner serves no page, so it trusts no frame origin.
        frame_origins: match role {
            runtime_embed::BundleRole::Out => manifest.delivery.frame_origins.clone(),
            runtime_embed::BundleRole::Scratch => ipe_backend_rust::FrameOriginEntries::none(),
        },
        wasm_hydrate_mode: matches!(
            &manifest.wasm,
            project::WasmConfig::On(bundle) if bundle.mode == project::WasmMode::Hydrate
        ),
        runtime_dep: None,
        debugger: *debugger,
        crate_name,
        hot_appearance: *hot_appearance,
        host,
        intent: *intent,
    }
}

/// The one comment of a manifest handed to its owner.
const OWNER_HEADER: &str = "# Generated by `ipe release eject`. This crate is yours to edit.\n";

/// The manifest of a tree handed to its owner: [`OWNER_HEADER`], then
/// `cargo_toml` without its comment lines, which explain the compiler's build.
///
/// The emitted manifest holds no multi-line string, so a line opening with `#`
/// is always a comment.
fn owner_manifest(cargo_toml: &str) -> String {
    let mut owned = String::from(OWNER_HEADER);
    let mut gap = true;
    for line in cargo_toml
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
    {
        if line.trim().is_empty() {
            gap = true;
            continue;
        }
        if gap {
            owned.push('\n');
            gap = false;
        }
        owned.push_str(line);
        owned.push('\n');
    }
    owned
}

/// The package and binary name of a tree handed to its owner: the project's own.
///
/// The name takes an `-app` suffix when a crate of the pinned dependency set
/// holds it, so the package never shares a name with a crate it can depend on.
/// An unreadable set takes the suffix too.
fn handed_over_crate_name(project: &str) -> ipe_backend_rust::CrateName {
    let name = ipe_backend_rust::CargoPackageName::sanitize(project);
    let taken = crate::pinned_deps::pinned_set().map_or_else(
        |_| true,
        |set| set.holds(name.as_str()) || set.holds(&name.as_str().replace('-', "_")),
    );
    ipe_backend_rust::CrateName::Pinned(if taken {
        ipe_backend_rust::CargoPackageName::sanitize(&format!("{}-app", name.as_str()))
    } else {
        name
    })
}

/// The trusted-frames reach a build of `settings` reports.
///
/// Every intent and target reports a listed origin; a release build and a
/// development browser client refuse a loopback origin first, since only a
/// served `ipe dev` trusts one.
///
/// # Errors
///
/// [`CliError::ProjectRefused`] naming the loopback origin, under the verb of
/// the command that refused it.
pub fn frame_step(
    settings: &ipe_backend_rust::EmitSettings,
) -> Result<Option<crate::frame_reach::FrameReach>, CliError> {
    ipe_backend_rust::frame_origins_for(&settings.frame_origins, settings.intent, settings.target)
        .map(crate::frame_reach::FrameReach::of)
        .map_err(|refusal| frame_refusal(&refusal))
}

/// Refuse a frame list `program` built under `settings` would drop.
///
/// # Errors
///
/// [`CliError::ProjectRefused`] naming the first listed origin when the
/// program serves no `Web.tea`/`Web.embed` page and builds no browser client.
fn frame_site_step(
    program: &ipe_ir::Program,
    settings: &ipe_backend_rust::EmitSettings,
) -> Result<(), CliError> {
    ipe_backend_rust::frame_origins_of(program, settings)
        .map(|_| ())
        .map_err(|refusal| frame_refusal(&refusal))
}

/// Refuse a frame list the served native development build of `program`, an
/// entry of `root`, would drop: the judge `ipe dev build` applies, for a
/// command that reports the list without building.
///
/// # Errors
///
/// [`CliError::ProjectRefused`] naming the first listed origin when the
/// program registers no frame list.
pub(super) fn served_frame_site_step(
    root: &ProjectRoot,
    program: &ipe_ir::Program,
) -> Result<(), CliError> {
    frame_site_step(
        program,
        &served_dev_settings(root, &BuildOptions::default()),
    )
}

/// The settings of the native development build of `root`'s served host,
/// the build `ipe dev build` runs, with every other option from `base`.
///
/// A command that judges that build without writing an artifact or opening a
/// window (the front check, the capability report's frame judge) reads these,
/// so it judges the program the served build compiles.
pub(super) fn served_dev_settings(
    root: &ProjectRoot,
    base: &BuildOptions,
) -> ipe_backend_rust::EmitSettings {
    let manifest_path = root.path().join(crate::package_manifest::PACKAGE_IPE);
    let options = BuildOptions {
        target: ipe_ir::Target::Native,
        intent: ipe_backend_rust::BuildIntent::Development,
        ..base.clone()
    };
    emit_settings(
        &SettingsSource::Manifest {
            manifest: root.manifest(),
            manifest_path: &manifest_path,
            host: crate::delivery::HostIntent::Served,
        },
        &options,
        runtime_embed::BundleRole::Out,
    )
}

/// The refusal of a frame list, `entry` its first origin, on a project no
/// build compiles a program of: no page would trust the list.
pub(super) fn no_web_leaf_refusal(
    entry: &ipe_runtime_rust::encoding::FrameOriginEntry,
) -> CliError {
    frame_refusal(&ipe_backend_rust::FrameListRefused::NoWebLeaf {
        entry: entry.clone(),
    })
}

/// The CLI error of a frame-list refusal.
///
/// A loopback refusal names the command whose intent refused it; a list with
/// no web leaf is refused by every command alike.
fn frame_refusal(refusal: &ipe_backend_rust::FrameListRefused) -> CliError {
    let command = match refusal {
        ipe_backend_rust::FrameListRefused::LoopbackAtRelease { .. } => "release",
        ipe_backend_rust::FrameListRefused::LoopbackInBrowserClient { .. } => "dev",
        ipe_backend_rust::FrameListRefused::NoWebLeaf { .. } => {
            return CliError::ProjectRefused(text::Message::relay(refusal));
        }
    };
    CliError::ProjectRefused(text::msg::command_refusal(&command, refusal))
}

/// Set once the trusted-frames notice is shown, so an invocation shows it
/// once, however many builds it runs.
static FRAME_NOTICE_SHOWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The reach whose notice is due: `reach` the first time `shown` is claimed.
fn claim_frame_notice(
    reach: Option<crate::frame_reach::FrameReach>,
    shown: &std::sync::atomic::AtomicBool,
) -> Option<crate::frame_reach::FrameReach> {
    let reach = reach?;
    (!shown.swap(true, std::sync::atomic::Ordering::Relaxed)).then_some(reach)
}

/// The notice of `reach`, written on `screen` in the prose tone.
fn frame_notice_screen(
    mut screen: crate::screen::Screen,
    reach: &crate::frame_reach::FrameReach,
) -> crate::screen::Screen {
    screen.line(crate::screen::Tone::Text, &reach.notice());
    screen
}

/// Write the trusted-frames notice of `reach` to stderr, once per invocation.
///
/// It is a notice, never a refusal, so a build's exit status is unchanged.
pub fn show_frame_reach(reach: Option<crate::frame_reach::FrameReach>) {
    if let Some(notice) = frame_reach_notice(reach) {
        notice.emit_chatter();
    }
}

/// The trusted-frames notice [`show_frame_reach`] writes, claimed for a
/// caller that decides when it reaches stderr; `None` when there is nothing
/// to show or the session already showed it.
#[must_use]
pub fn frame_reach_notice(
    reach: Option<crate::frame_reach::FrameReach>,
) -> Option<crate::screen::Screen> {
    claim_frame_notice(reach, &FRAME_NOTICE_SHOWN).map(|reach| {
        frame_notice_screen(
            crate::screen::Screen::new(crate::screen::Stream::Stderr),
            &reach,
        )
    })
}

/// The canonical directory that owns a project's manifest — the seed for the
/// per-project crate identity ([`ipe_backend_rust::crate_identity`]).
///
/// Canonicalising resolves symlinks and `..` so two spellings of the same
/// directory hash to the SAME crate identity (one cache slot, no needless
/// rebuild); different real directories stay distinct (the anti-thrash key).
/// Every fallback is total — a manifest with no parent, or an un-canonicalisable
/// path (e.g. a not-yet-created dir), degrades to the plain parent then the
/// manifest path itself, so this never panics and always yields a deterministic
/// seed for a fixed input.
fn canonical_project_dir(manifest_path: &Path) -> PathBuf {
    let dir = manifest_path.parent().unwrap_or(manifest_path);
    std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
}

/// Whether the dev-only appearance hot-swap emit is enabled for `ipe dev watch`.
///
/// Default ON: `ipe dev watch` hot-swaps appearance-only edits (e.g. `Ui.spacing`)
/// without a recompile out of the box. Opt out with `IPE_WATCH_NO_HOT_APPEARANCE`
/// (set to any non-empty value other than `0`), which forces the plain
/// direct-literal emit. `IPE_WATCH_HOT_APPEARANCE`, when set, is honoured
/// explicitly (`0` or empty = off, anything else = on) and overrides the
/// default; the opt-out takes precedence over it.
///
/// This lever exists ONLY in `ipe dev watch`. `ipe dev build` / `ipe dev run` / `ipe release`
/// thread [`BuildOptions::hot_appearance`] `= false`, so a release artifact never
/// carries hot-swap scaffolding regardless of these variables.
#[must_use]
pub fn hot_appearance_enabled() -> bool {
    hot_appearance_from_env(
        ipe_env::registry::WATCH_NO_HOT_APPEARANCE
            .var()
            .ok()
            .as_deref(),
        ipe_runtime_rust::env_registry::observe::WATCH_HOT_APPEARANCE
            .entry()
            .raw()
            .ok()
            .as_deref(),
    )
}

/// Pure decision for [`hot_appearance_enabled`], over the two raw variable
/// values (`None` = unset). Opt-out (`no_var`) wins; then an explicit
/// `hot_var`; otherwise the default is on.
#[must_use]
pub fn hot_appearance_from_env(no_var: Option<&str>, hot_var: Option<&str>) -> bool {
    let set = |v: Option<&str>| v.is_some_and(|s| !s.is_empty() && s != "0");
    if set(no_var) {
        return false;
    }
    hot_var.is_none_or(|v| !v.is_empty() && v != "0")
}

/// Whether the dev-only browser build-status banner is enabled for `ipe dev watch`.
///
/// Enabled unless `IPE_WEB_BANNER` is explicitly `off`/`0`/`false`. Mirrors the
/// runtime's `watch_banner_active` disable semantics so the CLI-side poster and
/// the server-side endpoint agree on when the banner is live. Distinct from
/// [`hot_appearance_enabled`]: the failure banner must surface a red compile
/// error whenever the banner is on, even with appearance hot-swap off.
#[must_use]
pub fn watch_banner_enabled() -> bool {
    ipe_runtime_rust::env_registry::web_tuning::WEB_BANNER
        .entry()
        .raw()
        .map_or(true, |v| {
            let v = v.trim().to_ascii_lowercase();
            !(v == "off" || v == "0" || v == "false")
        })
}

/// Whether the DEV-ONLY blue-green front proxy is enabled for `ipe dev watch`.
///
/// Default ON: `ipe dev watch` puts a persistent proxy on the user's port and cuts
/// each rebuilt binary over behind it once it passes readiness, so a rebuild
/// never drops the browser's connection (no "Reconnecting…" flash — the client
/// gets a brief "updated ✓" toast instead). Opt out with `IPE_WATCH_NO_BLUEGREEN`
/// (set to any non-empty value other than `0`) to fall back to the direct-bind,
/// kill-old-then-spawn-new path. The legacy `IPE_WATCH_BLUEGREEN` still forces a
/// choice when set (`0`/empty ⇒ off, anything else ⇒ on) and takes precedence
/// over the default but yields to the opt-out. This lever exists ONLY in
/// `ipe dev watch`; it is never compiled into a release binary or an emitted app.
#[must_use]
pub fn bluegreen_enabled() -> bool {
    bluegreen_from_env_values(
        ipe_env::registry::WATCH_NO_BLUEGREEN.var().ok().as_deref(),
        ipe_env::registry::WATCH_BLUEGREEN.var().ok().as_deref(),
    )
}

/// The pure default-resolution behind [`bluegreen_enabled`], separated from the
/// process-env read so it is unit-testable without mutating global state.
///
/// `no_bluegreen` / `bluegreen` are the respective env values (`None` = unset).
/// Precedence: opt-out wins, then an explicit legacy choice, else default on.
#[must_use]
pub fn bluegreen_from_env_values(no_bluegreen: Option<&str>, bluegreen: Option<&str>) -> bool {
    // Opt-out wins: a hard "never proxy" for a user who needs the direct bind.
    if no_bluegreen.is_some_and(|v| !v.is_empty() && v != "0") {
        return false;
    }
    // Then an explicit legacy choice, if any: `0`/empty off, else on.
    if let Some(v) = bluegreen {
        return !v.is_empty() && v != "0";
    }
    // Default on.
    true
}

impl Default for BuildOptions {
    /// The vendored, native, release-intent options of a single-file build.
    fn default() -> Self {
        Self {
            static_plan: None,
            target: ipe_ir::Target::default(),
            intent: ipe_backend_rust::BuildIntent::default(),
            runtime_emit: RuntimeEmit::Vendored,
            tree_shake_vendored: false,
            debugger: false,
            hot_appearance: false,
            runtime_origin: runtime_embed::RuntimeOrigin::Developer,
        }
    }
}

impl BuildOptions {
    /// The options of a gate's build: the release, native, served emit linking
    /// only the compiler's embedded runtime.
    ///
    /// Nothing here is read from the environment or the working directory, and
    /// a gate build never uses the build cache.
    #[must_use]
    pub fn gate() -> Self {
        Self {
            runtime_emit: RuntimeEmit::Linked,
            runtime_origin: runtime_embed::RuntimeOrigin::Gate,
            ..Self::default()
        }
    }

    /// The build-cache site of a build writing to `out_dir`, `None` when the
    /// build runs uncached.
    ///
    /// A gate build never reads `IPE_BUILD_CACHE*`: its verdict comes from the
    /// judged sources alone, never from a cached emit or an environment-named
    /// directory.
    ///
    /// # Errors
    /// [`CliError::EnvSwitchNotRecognised`] or [`CliError::EnvDirNotAbsolute`]
    /// when a developer or release build's cache variables are malformed.
    fn cache_site(&self, out_dir: &Path) -> Result<Option<cache::CacheSite>, CliError> {
        self.cache_site_from(out_dir, cache::env_cache_dir)
    }

    /// [`Self::cache_site`] with `from_env` as the reader of the environment.
    fn cache_site_from(
        &self,
        out_dir: &Path,
        from_env: impl FnOnce(&Path) -> Result<Option<cache::CacheSite>, CliError>,
    ) -> Result<Option<cache::CacheSite>, CliError> {
        match self.runtime_origin {
            runtime_embed::RuntimeOrigin::Gate => Ok(None),
            runtime_embed::RuntimeOrigin::Developer | runtime_embed::RuntimeOrigin::Release => {
                from_env(out_dir)
            }
        }
    }

    /// Whether the emitted project names the runtime as a path dependency.
    #[must_use]
    pub const fn links_runtime_dependency(&self) -> bool {
        matches!(self.runtime_emit, RuntimeEmit::Linked)
            || matches!(self.runtime_origin, runtime_embed::RuntimeOrigin::Gate)
    }

    /// The default build options with the emit model resolved from the
    /// environment (dependency-model by default; vendored under
    /// `IPE_RUNTIME_VENDORED=1`). The zero-configuration entrypoints
    /// ([`build`], [`build_loose_file`], [`build_project`]) seed
    /// this so a library caller gets the same default emit model a `ipe dev build`
    /// invocation does, rather than the raw `Default` (which is vendored — the
    /// fallback shape).
    ///
    /// # Errors
    /// [`CliError::EnvSwitchNotRecognised`] when `IPE_RUNTIME_VENDORED` holds a
    /// value outside its closed grammar (see [`RuntimeEmit::from_env`]).
    pub fn from_env() -> Result<Self, CliError> {
        Ok(Self {
            runtime_emit: RuntimeEmit::from_env()?,
            ..Self::default()
        })
    }
}

/// Build `entry` into a Rust Cargo project under `out_dir`.
///
/// `runtime_dir` names the runtime crate root explicitly, the slot `--runtime`
/// fills; [`RuntimeSource::resolve`] proves it once, and a gate's options take
/// the embedded runtime instead.
///
/// # Errors
/// Returns [`CliError::Pipeline`] when the compiler rejects the program,
/// [`CliError::Io`] on any filesystem failure, and the refusals of
/// [`RuntimeSource::resolve`] when `runtime_dir` is not a runtime crate root of
/// this compiler's version.
pub fn build(entry: &Path, out_dir: &Path, runtime_dir: &Path) -> Result<(), CliError> {
    build_with_options(entry, out_dir, runtime_dir, BuildOptions::from_env()?)
}

/// [`build`] with explicit [`BuildOptions`] (the static-plan-aware variant).
///
/// # Errors
/// As [`build`], plus [`CliError::StaticRefusal`] when the emitted app shape
/// cannot be static (a `web desktop` app under a static plan).
pub fn build_with_options(
    entry: &Path,
    out_dir: &Path,
    runtime_dir: &Path,
    options: BuildOptions,
) -> Result<(), CliError> {
    build_with_options_into(entry, OutTarget::Path(out_dir), runtime_dir, options).map(drop)
}

/// [`build_with_options`] into `out`, returning the claimed crate directory.
///
/// # Errors
/// As [`build_with_options`], plus [`CliError::OutputRefused`] when `out`
/// overlaps the entry's directory.
pub fn build_with_options_into(
    entry: &Path,
    out: OutTarget<'_>,
    runtime_dir: &Path,
    options: BuildOptions,
) -> Result<EmittedCrate, CliError> {
    let target = out.prove(&ProjectPaths::of_file(entry))?;
    let runtime = RuntimeSource::resolve(
        options.runtime_origin,
        Some(runtime_dir),
        RuntimeRemedy::EnvOnly,
    )?;
    let source = crate::io_bounded::read_user_named(
        crate::PathRole::Entry,
        entry,
        crate::io_bounded::SOURCE_CAP,
    )?;

    // Parse ONCE with a throwaway interner to learn the entry's declared module
    // path. Using the declared name as the entry's `module_path` means the shared
    // graph core's N0023 (path mismatch) can never fire for a single-file build
    // (expected == declared by construction), while still routing a single-file
    // program through the SAME injection-aware pipeline as a project — so a
    // single file importing `Ipe.Palette` injects the compiled source instead of
    // 404-ing (design §2.6). For a program with no compiled-source import the
    // core is emit-byte-identical to a plain single-module path (link over one
    // module is the identity — regression-covered by the golden suite).
    let mut name_interner = Interner::new();
    let pipeline_err = |diag: Diagnostic| CliError::Pipeline {
        file: entry.to_path_buf(),
        src: source.clone(),
        diag: Box::new(diag),
    };
    let parsed = ipe_parse::parse_module(&source, &mut name_interner).map_err(&pipeline_err)?;
    let entry_path: Vec<String> = parsed
        .name
        .value
        .iter()
        .map(|s| name_interner.resolve(*s).unwrap_or_default().to_owned())
        .collect();

    let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    sources.insert(entry_path.clone(), (entry.to_path_buf(), source.clone()));
    let discovered = vec![project::DiscoveredModule::user(
        entry.to_path_buf(),
        entry_path.clone(),
    )];

    compile_modules(
        sources,
        discovered,
        project::CompiledDeps::none(),
        &entry_path,
        &target,
        &runtime,
        entry,
        &SettingsSource::Loose,
        options,
    )
}

/// Build a loose `.ipe` entry file plus the sibling modules it imports.
///
/// When no manifest is present, an import `A.B` resolves to `A/B.ipe` under
/// the entry file's directory, so a multi-file program builds from its entry
/// file alone.
///
/// The module set is the entry plus the sibling modules its imports reach,
/// resolved by [`crate::loose_file::resolve_loose_file`] (see
/// [`collect_entry_and_siblings`]); the entry's directory is never listed.
///
/// When the entry imports no sibling this function is byte-identical to
/// `build` (single-module pipeline is the identity over `link`).
///
/// # Errors
/// [`CliError::Pipeline`] when the compiler rejects the program.
/// [`CliError::Io`] on any filesystem failure.
/// [`CliError::DiscoveryLimitReached`] when the import closure exceeds
/// [`crate::loose_file::LooseFileLimits::DEFAULT`].
pub fn build_loose_file(entry: &Path, out_dir: &Path, runtime_dir: &Path) -> Result<(), CliError> {
    build_loose_file_with_options(entry, out_dir, runtime_dir, BuildOptions::from_env()?)
}

/// [`build_loose_file`] with explicit [`BuildOptions`] (the
/// static-plan-aware variant).
///
/// # Errors
/// As [`build_loose_file`], plus [`CliError::StaticRefusal`]
/// when the emitted app shape cannot be static.
pub fn build_loose_file_with_options(
    entry: &Path,
    out_dir: &Path,
    runtime_dir: &Path,
    options: BuildOptions,
) -> Result<(), CliError> {
    build_loose_file_into(entry, OutTarget::Path(out_dir), runtime_dir, options).map(drop)
}

/// [`build_loose_file_with_options`] into `out`, returning the
/// claimed crate directory.
///
/// # Errors
/// As [`build_loose_file`], plus [`CliError::OutputRefused`] when
/// `out` overlaps the entry's directory.
pub fn build_loose_file_into(
    entry: &Path,
    out: OutTarget<'_>,
    runtime_dir: &Path,
    options: BuildOptions,
) -> Result<EmittedCrate, CliError> {
    let target = out.prove(&ProjectPaths::of_file(entry))?;
    let runtime = RuntimeSource::resolve(
        options.runtime_origin,
        Some(runtime_dir),
        RuntimeRemedy::EnvOnly,
    )?;
    let collected = collect_entry_and_siblings(entry)?;

    compile_modules(
        collected.sources,
        collected.discovered,
        project::CompiledDeps::none(),
        &collected.entry_module_path,
        &target,
        &runtime,
        entry,
        &SettingsSource::Loose,
        options,
    )
    .map_err(|error| searched_in_entry_dir(error, entry))
}

/// `error`, its module-not-found naming the file it looked for in `entry`'s directory.
///
/// A loose file's imports resolve under the entry's directory alone, so that
/// directory is the whole search.
fn searched_in_entry_dir(error: CliError, entry: &Path) -> CliError {
    let CliError::Pipeline { file, src, diag } = error else {
        return error;
    };
    let dir = entry
        .parent()
        .map_or_else(String::new, |dir| dir.display().to_string());
    let looked_in = ipe_diagnostics::LookedIn::Dirs([Box::<str>::from(dir)].into());
    CliError::Pipeline {
        file,
        src,
        diag: Box::new((*diag).with_looked_in(&looked_in)),
    }
}

/// Build the test program `view` of the project `root`, for the host `host` asks for.
///
/// The program is compiled exactly as `view` holds it: its modules, the stdlib
/// closure and the FFI preparation were all read once, from the handles `root`
/// holds, so nothing is discovered or read again here. The settings are the
/// manifest's, the ones the project build uses, its database driver included,
/// but for the test crate's name. The runtime is resolved by
/// [`RuntimeSource::resolve`] with no explicit root: `IPE_RUNTIME_DIR` when it
/// is set, else the embedded runtime.
///
/// Returns the claimed crate directory.
///
/// # Errors
/// [`CliError::Pipeline`] when the compiler rejects the program; [`CliError::Io`]
/// on any filesystem failure; [`CliError::StaticRefusal`] when the emitted app
/// shape cannot be static; [`CliError::OutputRefused`] when `out` overlaps the
/// project's `src/` or `tests/` tree; the refusals of
/// [`RuntimeSource::resolve`].
pub fn build_test_into(
    root: &ProjectRoot,
    view: &TestView,
    host: crate::delivery::HostIntent,
    out: OutTarget<'_>,
) -> Result<EmittedCrate, CliError> {
    let manifest_path = root.path().join(crate::package_manifest::PACKAGE_IPE);
    let test_sources = root.test_sources_path();
    let target =
        out.prove(&ProjectPaths::from_manifest(root.manifest()).with_sources(&test_sources))?;
    let options = test_build_options()?;
    let runtime = RuntimeSource::resolve(options.runtime_origin, None, RuntimeRemedy::EnvOnly)?;
    let settings = emit_settings(
        &SettingsSource::Manifest {
            manifest: root.manifest(),
            manifest_path: &manifest_path,
            host,
        },
        &options,
        target.bundle_role(),
    );
    // A diagnostic with no single owner (an import cycle) is blamed on the
    // test entry, the file the run names.
    let blame_path = view
        .module(view.entry())
        .map_or_else(|| manifest_path.clone(), |held| held.path().to_path_buf());
    let cache_site = options.cache_site(&target.path()?)?;
    compile_source_set_observed(
        &PackageFrontEnd::cold(super::PackageSourceSet::from_test_view(view)),
        view.entry(),
        &target,
        &runtime,
        &blame_path,
        settings,
        cache_site.as_ref(),
        &options,
    )
    .0
}

/// The options a test program builds with: the environment's emit model at
/// the development intent.
///
/// # Errors
/// The refusal of [`BuildOptions::from_env`].
pub fn test_build_options() -> Result<BuildOptions, CliError> {
    Ok(BuildOptions {
        intent: ipe_backend_rust::BuildIntent::Development,
        ..BuildOptions::from_env()?
    })
}

/// A loose entry plus the sibling modules its imports reach, ready to feed the shared compile core.
pub struct CollectedSources {
    pub(crate) sources: BTreeMap<Vec<String>, (PathBuf, String)>,
    pub(crate) discovered: Vec<project::DiscoveredModule>,
    pub(crate) entry_module_path: Vec<String>,
}

/// Collect a loose entry plus the transitive closure of sibling modules it imports.
///
/// This is the file-path shorthand's source-collection step, shared by the
/// build path ([`build_loose_file_with_options`]). It
/// delegates to
/// [`crate::loose_file::resolve_loose_file`] — the one loose-file resolver
/// `ipe dev watch` and `ipe lsp` also use — so every surface compiles the same
/// bounded closure: one probed path per import, regular files contained in
/// the entry's directory only, within
/// [`crate::loose_file::LooseFileLimits::DEFAULT`], and no directory
/// listing. The compiled-source stdlib closure is injected downstream (in
/// [`compile_modules_observed`]), not here, so
/// the injection routine stays single-sourced.
///
/// # Errors
/// [`LooseFileError::EntryParse`] when the entry does not parse; otherwise
/// [`LooseFileError::Refused`] carrying [`CliError::Io`] when the entry or an
/// imported sibling cannot be read, or [`CliError::DiscoveryLimitReached`]
/// when the import closure is too large.
pub fn collect_entry_and_siblings(entry: &Path) -> Result<CollectedSources, LooseFileError> {
    let loaded = crate::loose_file::resolve_loose_file(
        entry,
        None,
        crate::loose_file::LooseFileLimits::DEFAULT,
    )?;
    Ok(CollectedSources {
        sources: loaded.sources,
        discovered: loaded.discovered,
        entry_module_path: loaded.entry_module,
    })
}

/// The most directories [`find_manifest_for_ipe_file`] examines on its way up.
pub const MAX_MANIFEST_WALK_DEPTH: usize = 64;

/// The identity of a directory, independent of the path spelling that reached it.
///
/// On Unix the device and inode pair; elsewhere the canonical path. Two
/// spellings of one directory (a symlinked home, an aliased mount) compare
/// equal, and two directories never do.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DirIdentity(DirIdentityKey);

#[cfg(unix)]
type DirIdentityKey = (u64, u64);
#[cfg(not(unix))]
type DirIdentityKey = PathBuf;

impl DirIdentity {
    /// The identity of the directory `dir` resolves to.
    ///
    /// # Errors
    ///
    /// The I/O error that kept `dir` from being inspected.
    pub fn read(dir: &Path) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(dir).map(|meta| Self((meta.dev(), meta.ino())))
        }
        #[cfg(not(unix))]
        {
            std::fs::canonicalize(dir).map(Self)
        }
    }
}

/// Whether `err` shows that no directory exists at the inspected path.
fn names_no_directory(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// How the user's home bounds a manifest walk.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HomeCeiling {
    /// The home variable is unset, or no directory exists at the home it names.
    ///
    /// A directory that does not exist is no ancestor of any file, so only
    /// version-control roots and the depth cap bound the walk.
    Absent,
    /// The walk stops at the directory with this identity.
    At(DirIdentity),
    /// A home exists but its identity cannot be read, or the home variable is
    /// set to a value the parser refuses.
    ///
    /// No directory above the start can be shown to lie below the home, so
    /// the walk examines the start directory alone.
    Unreadable,
}

impl HomeCeiling {
    /// The ceiling the parsed `home` sets, read once.
    ///
    /// Only an unset home widens the walk to [`Self::Absent`]: a home that is
    /// set but refused may still name the user's tree, so it fails closed to
    /// [`Self::Unreadable`] rather than letting the walk climb past it.
    #[must_use]
    pub fn of(home: Result<&HomeDir, HomeRefusal>) -> Self {
        match home {
            Ok(dir) => match DirIdentity::read(dir.as_path()) {
                Ok(identity) => Self::At(identity),
                Err(err) if names_no_directory(&err) => Self::Absent,
                Err(_) => Self::Unreadable,
            },
            Err(HomeRefusal::Unset) => Self::Absent,
            Err(
                HomeRefusal::NotUtf8
                | HomeRefusal::ContainsNul
                | HomeRefusal::NotAbsolute
                | HomeRefusal::ParentComponent
                | HomeRefusal::WindowsDeviceOrVerbatim
                | HomeRefusal::WindowsUnc,
            ) => Self::Unreadable,
        }
    }

    /// Whether the walk ends at `here` once its manifest has been looked for.
    ///
    /// A directory that exists but whose identity cannot be read may be the
    /// home, so it ends the walk.
    fn stops_at(&self, here: &Path) -> bool {
        match self {
            Self::Absent => false,
            Self::Unreadable => true,
            Self::At(home) => match DirIdentity::read(here) {
                Ok(identity) => identity == *home,
                Err(err) => !names_no_directory(&err),
            },
        }
    }
}

/// Walk up from a `.ipe` file's parent to the nearest `package.ipe`.
///
/// When given a file entry, the driver locates the project root (where
/// `package.ipe` lives) before building, so the full module graph is compiled
/// instead of just the single entry file. The user never named the manifest
/// this finds, so it is obeyed only once it passes the owner rule
/// ([`crate::owner_trust::admit_discovered_manifest`]).
///
/// The walk stops at a ceiling: the first version-control root or the user's
/// home directory. A manifest in the ceiling directory itself is still found;
/// one above it lies outside the user's tree and is never consulted, so
/// `None` (a loose file) is returned instead. See [`find_manifest_bounded`].
///
/// # Errors
///
/// As [`find_manifest_bounded`].
pub fn find_manifest_for_ipe_file(ipe_file: &Path) -> Result<Option<PathBuf>, CliError> {
    let home = HomeCeiling::of(crate::env_dir::home().as_ref().map_err(|refusal| *refusal));
    find_manifest_bounded(ipe_file, &home, MAX_MANIFEST_WALK_DEPTH)
}

/// Walk up from `ipe_file`'s parent to the nearest `package.ipe`, below a ceiling.
///
/// At each directory a manifest is looked for first; the walk then ends with
/// `None` when that directory holds the metadata entry of any
/// [`ipe_sandbox::VcsKind`] (a version-control root), is
/// `home`, or is the filesystem root. At most `max_depth` directories are
/// examined.
///
/// The walk steps up the path as given, so a found manifest keeps the
/// spelling the caller used. The `home` ceiling is matched by the
/// [`DirIdentity`] of each directory stepped through, never by its
/// spelling, so a home reached through any alias still stops the walk.
///
/// # Errors
///
/// [`CliError::TrustRefused`] when the nearest manifest is a link, or another
/// user owns it or could write or replace it; [`CliError::Io`] when it cannot
/// be inspected; [`CliError::DiscoveryLimitReached`] when `max_depth`
/// directories pass with neither a manifest nor a ceiling.
pub fn find_manifest_bounded(
    ipe_file: &Path,
    home: &HomeCeiling,
    max_depth: usize,
) -> Result<Option<PathBuf>, CliError> {
    let mut dir = ipe_file.parent();
    for _ in 0..max_depth {
        let Some(here) = dir else {
            return Ok(None);
        };
        if let Some(manifest) = project::manifest_in_dir(here) {
            crate::owner_trust::admit_discovered_manifest(&manifest)?;
            return Ok(Some(manifest));
        }
        let at_ceiling = home.stops_at(here)
            || ipe_sandbox::VcsKind::ALL
                .into_iter()
                .any(|kind| here.join(kind.entry_name()).symlink_metadata().is_ok());
        if at_ceiling {
            return Ok(None);
        }
        dir = here.parent();
    }
    if dir.is_none() {
        return Ok(None);
    }
    Err(CliError::DiscoveryLimitReached {
        detail: format!(
            "the search for `package.ipe` above `{}` passed the {max_depth}-directory ceiling",
            ipe_file.display()
        ),
    })
}

/// Whether [`compile_modules_observed`] served an on-disk build-cache
/// hit or ran the full compile pipeline. Exists for tests and future CLI
/// verbosity — [`compile_modules`] (used by every stable entry point) does
/// not need it and discards it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CacheOutcome {
    /// A matching, same-epoch [`ipe_backend::EmittedProject`] entry was
    /// found on disk; the whole compile pipeline (parse through emit) was
    /// skipped.
    Hit,
    /// No `EmittedProject`-tier entry existed, but a matching, same-epoch
    /// lowered-[`ipe_ir::Program`] entry was — parse through
    /// lower were skipped; only `RustBackend::emit` ran over the relocated
    /// IR (see `crate::cache`'s lowered-IR module doc section).
    IrHit,
    /// No usable entry existed at either tier (cache disabled, epoch
    /// undeterminable, key miss, or corrupt entry) — the full pipeline ran.
    Miss,
}

/// The shared multi-module compile core: inject the compiled-source stdlib
/// closure, topologically order the graph, canonicalise each module dep-first
/// (with its unforgeable [`ipe_canon::ModuleOrigin`]), link, then infer → lower →
/// emit → write. Both [`build`] and [`build_project`] route through this so the
/// injection seam is identical on the single-file and project paths.
///
/// `blame_path` is the file a cross-file diagnostic with no single owner (an
/// import cycle) is rendered against; `deps` proves the dependencies of the
/// manifest the sources were read under were honored or refused.
///
/// # Errors
/// [`CliError::Pipeline`] carrying the first compiler diagnostic; [`CliError::Io`]
/// on any filesystem failure.
#[allow(clippy::too_many_arguments)]
pub fn compile_modules(
    sources: BTreeMap<Vec<String>, (PathBuf, String)>,
    discovered: Vec<project::DiscoveredModule>,
    deps: project::CompiledDeps,
    entry_path: &[String],
    target: &EmitTarget,
    runtime: &RuntimeSource,
    blame_path: &Path,
    source: &SettingsSource<'_>,
    options: BuildOptions,
) -> Result<EmittedCrate, CliError> {
    let cache_site = options.cache_site(&target.path()?)?;
    compile_modules_observed(
        sources,
        discovered,
        deps,
        entry_path,
        target,
        runtime,
        blame_path,
        source,
        cache_site.as_ref(),
        options,
    )
    .0
}

/// [`compile_modules`]'s full implementation, with the on-disk build
/// cache's root made an EXPLICIT parameter (`None` disables the cache
/// entirely) rather than read from the environment internally — the
/// dependency-injection seam this module's tests use instead of
/// `std::env::set_var` (which is `unsafe` as of the standard library's
/// current signature, and this crate is `#![forbid(unsafe_code)]`; a
/// same-process env mutation would also be a cross-test race under a
/// shared-process runner, though `cargo nextest` avoids that specific
/// hazard by isolating tests into their own processes — the explicit
/// parameter avoids both concerns at once).
///
/// Cache flow (see `crate::cache`'s module doc for the full design): the
/// content-address key and version-epoch are computed
/// BEFORE any salsa database exists (driver-boundary only — INV-1: no
/// `std::fs` on a tracked path). On a hit, the ENTIRE compile pipeline
/// (parse through emit) is skipped; only [`write_emitted_project`] runs,
/// materialising the cached [`ipe_backend::EmittedProject`] verbatim. On a
/// miss, the full pipeline runs, and a successful
/// result is best-effort stored for the next invocation.
// `options` is taken by value, like every sibling `BuildOptions` entry in this
// file, so a caller hands over the options it built for this one compile.
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub fn compile_modules_observed(
    sources: BTreeMap<Vec<String>, (PathBuf, String)>,
    discovered: Vec<project::DiscoveredModule>,
    deps: project::CompiledDeps,
    entry_path: &[String],
    target: &EmitTarget,
    runtime: &RuntimeSource,
    blame_path: &Path,
    source: &SettingsSource<'_>,
    cache_site: Option<&cache::CacheSite>,
    options: BuildOptions,
) -> (Result<EmittedCrate, CliError>, CacheOutcome) {
    if let Err(refusal) =
        refuse_debugger_without_runtime_dep(options.debugger, options.runtime_emit)
    {
        return (Err(refusal), CacheOutcome::Miss);
    }
    // The same stdlib-closure and FFI injection capability inference sees.
    let source_set =
        match super::PackageSourceSet::assemble(sources, discovered, source.package(), deps) {
            Ok(set) => set,
            Err(e) => return (Err(e), CacheOutcome::Miss),
        };
    let settings = emit_settings(source, &options, target.bundle_role());
    compile_source_set_observed(
        &PackageFrontEnd::cold(source_set),
        entry_path,
        target,
        runtime,
        blame_path,
        settings,
        cache_site,
        &options,
    )
}

/// Refuse a `--debugger` build without the dependency model.
///
/// The vendored runtime tree carries no debugger, so such a build is refused
/// before any work, never at cargo time.
///
/// # Errors
/// [`CliError::Usage`] for a debugger build under the vendored runtime.
pub const fn refuse_debugger_without_runtime_dep(
    debugger: bool,
    runtime_emit: RuntimeEmit,
) -> Result<(), CliError> {
    if debugger && matches!(runtime_emit, RuntimeEmit::Vendored) {
        return Err(CliError::Usage(text::msg::debugger_needs_runtime_dep()));
    }
    Ok(())
}

/// [`compile_modules_observed`] over the front end of an already-assembled [`super::PackageSourceSet`].
///
/// The set is compiled as given: no source is read and nothing is injected
/// here, so what is emitted is exactly the set a caller judged, demanded on
/// the database that judged it.
///
/// `settings` is the one value every emit chain, the cache key and the salsa
/// config read; this core fills its `ffi` and `runtime_dep` once resolved.
/// `options` contributes only the write-time knobs (static plan, tree shaking)
/// and the dependency-model selector.
///
/// The compile runs on a [`crate::threads::ThreadRole::Compile`] thread, so
/// the program admitted is bounded by the declared compile stack on every OS.
#[allow(clippy::too_many_arguments)]
fn compile_source_set_observed(
    front: &PackageFrontEnd,
    entry_path: &[String],
    target: &EmitTarget,
    runtime: &RuntimeSource,
    blame_path: &Path,
    settings: ipe_backend_rust::EmitSettings,
    cache_site: Option<&cache::CacheSite>,
    options: &BuildOptions,
) -> (Result<EmittedCrate, CliError>, CacheOutcome) {
    let reach = match frame_step(&settings) {
        Ok(reach) => reach,
        Err(refusal) => return (Err(refusal), CacheOutcome::Miss),
    };
    let front = front.on_compile_thread();
    let compiled = crate::threads::run_compile(move || {
        compile_source_set_here(
            &front, entry_path, target, runtime, blame_path, settings, cache_site, options,
        )
    })
    .unwrap_or_else(|refused| (Err(refused), CacheOutcome::Miss));
    // The notice follows the compile, which refuses a list the program
    // registers nowhere, so a refused list is never reported as trusted.
    if compiled.0.is_ok() {
        show_frame_reach(reach);
    }
    compiled
}

/// Whether the on-disk build caches may serve a build.
///
/// Their keys hold each module's path, text and injected flag only. A build
/// that uses FFI bindings or the dependency-model runtime emits differently
/// for the same sources, and a build holding dependency modules is judged by
/// their scopes, which a library's manifest changes without changing a module
/// text: a hit would skip the front end and accept an import its package
/// boundary now refuses. None of these is served from the caches.
fn source_keyed_caches_apply(
    ffi_emit: bool,
    runtime_dep: bool,
    scopes: &ipe_db::PackageScopes,
) -> bool {
    !ffi_emit && !runtime_dep && scopes.is_empty()
}

/// [`compile_source_set_observed`] on the calling thread.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn compile_source_set_here(
    front: &CompileThreadFront<'_>,
    entry_path: &[String],
    target: &EmitTarget,
    runtime: &RuntimeSource,
    blame_path: &Path,
    settings: ipe_backend_rust::EmitSettings,
    cache_site: Option<&cache::CacheSite>,
    options: &BuildOptions,
) -> (Result<EmittedCrate, CliError>, CacheOutcome) {
    let runtime = options.runtime_origin.admitted_runtime(runtime);
    if let Err(refusal) =
        refuse_debugger_without_runtime_dep(options.debugger, options.runtime_emit)
    {
        return (Err(refusal), CacheOutcome::Miss);
    }
    let super::SourceSetParts {
        sources,
        injected,
        ffi_emit,
        ..
    } = front.set.parts();

    // The dependency-model runtime is named by its content, fail-closed: a
    // runtime whose bytes cannot be bundled refuses the build here. Native and
    // wasm share the ONE dependency model (the wasm emit selects the crate's
    // `wasm-client` floor + reached surface, built for `wasm32-unknown-unknown`).
    // Where the crate lives is decided here, before the emit, since the
    // manifest names it ([`linked_runtime_dep`]).
    let runtime_dep =
        match linked_runtime_dep(runtime, target.bundle_role(), settings.intent, options) {
            Ok(dep) => dep,
            Err(e) => return (Err(e), CacheOutcome::Miss),
        };

    // The on-disk build caches key only the Ipê sources — the FFI bindings
    // text and opaque map live OUTSIDE that key, so a cache hit could serve a
    // stale emitted project after `ipe add`/`ipe remove`. Disable both cache
    // tiers for FFI-using builds (correctness over warm-start speed).
    // The dependency-model flag also changes emit shape without changing the
    // Ipê sources, so a cache keyed only on sources must not serve a
    // cross-model artifact: disable the caches when the dep model is active.
    // A tree handed to its owner carries no build cache either: the default one
    // sits inside the output directory.
    let cache_site = if !options.tree_shake_vendored
        && source_keyed_caches_apply(
            ffi_emit.is_some(),
            runtime_dep.is_some(),
            front.set.compiled_deps().scopes(),
        ) {
        cache_site
    } else {
        None
    };
    let placement = written_placement(runtime_dep.as_ref());
    let settings = ipe_backend_rust::EmitSettings {
        ffi: ffi_emit.cloned(),
        runtime_dep,
        ..settings
    };
    let floor = crate::run_sandbox::EmitFloor::of(settings.intent, settings.target);

    // The on-disk build cache. `epoch` folds in BOTH the running
    // `ipe` binary's own content hash and the active `rustc`'s fingerprint
    // (see `cache::derive_epoch`'s doc for why this makes
    // "refuse, don't guess" structural rather than a runtime check).
    let cache_key = cache::compute_project_key(sources, injected, entry_path, &settings);
    let epoch = cache_site.and_then(|_| cache::derive_epoch());
    if let (Some(site), Some(epoch)) = (cache_site, epoch.as_deref())
        && let Some(emitted) = cache::try_load(site, epoch, &cache_key)
    {
        return (
            write_emitted_project(
                &emitted,
                target,
                runtime,
                options.static_plan.as_ref(),
                options.tree_shake_vendored,
                floor,
                &placement,
            ),
            CacheOutcome::Hit,
        );
    }

    // The lowered-IR cache tier (see `crate::cache`'s module doc
    // section for the full design). A hit here skips parse -> canon -> link
    // -> infer -> lower ENTIRELY — no query is demanded on the front end —
    // running only `RustBackend::emit` over the relocated `Program` before
    // falling through to the SAME disk-write + tier-1-warming path a full
    // pipeline run uses. The `ir_key` deliberately excludes `db_driver`
    // (`compute_ir_key`'s own doc explains why), so this tier can still hit
    // when the `EmittedProject` tier just missed on a `db_driver`-only edit.
    if let (Some(site), Some(epoch)) = (cache_site, epoch.as_deref()) {
        let ir_key = cache::compute_ir_key(sources, injected, entry_path, settings.target);
        let fresh_interner: std::sync::Arc<std::sync::Mutex<ipe_intern::Interner>> =
            std::sync::Arc::new(std::sync::Mutex::new(ipe_intern::Interner::new()));
        if let Some(program) = cache::try_load_ir(site, epoch, &ir_key, &fresh_interner) {
            use ipe_backend::Backend as _;
            // The `ir_key` excludes the build intent, so a development build's
            // IR can be hit by a release build. `EmitCtx::build` refuses a
            // `Debug.*` module in a Release emit, and that refusal falls
            // through to the full pipeline below, whose front end refuses the
            // program with its homed `IPE-L0140`.
            let emit_result = {
                let guard = fresh_interner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                ipe_backend_rust::RustBackend::configured(&guard, &settings).emit(&program)
            };
            if let Ok(emitted) = emit_result {
                let written = write_emitted_project(
                    &emitted,
                    target,
                    runtime,
                    options.static_plan.as_ref(),
                    options.tree_shake_vendored,
                    floor,
                    &placement,
                );
                // Warm the (cheaper-to-hit) EmittedProject tier for the
                // next build too — advisory, best-effort, and rooted in the
                // claim the write returned.
                if let Ok(claimed) = &written
                    && let Some(root) = site.root(claimed.dir())
                {
                    cache::store(&root, epoch, &cache_key, &emitted);
                }
                return (written, CacheOutcome::IrHit);
            }
            // A relocated Program that fails to emit is never a build
            // failure from this fast path — fall through to the full
            // pipeline exactly as a tier-2 miss would. This should not
            // happen for a genuinely-cached (not tampered, not epoch-
            // mismatched) entry, but the advisory contract holds
            // regardless of why.
        }
    }

    // The front end's salsa database (see
    // docs/architecture/salsa-incremental-compilation-2026-07-11.md): its typed
    // inputs (`SourceFile` per module + the `SourceRoot` file set) were minted
    // once when the front end was opened, and the front-end stages are demanded
    // as memoized queries inside `compile_prepared`. A release's consent warmed
    // these memos; the emitted bytes are the cold ones either way
    // (`clean_vs_incremental_parity.rs` pins it).
    let db = &front.db;
    let source_root = front.root;
    // One `BuildConfig` per emit: each emit's settings key its own
    // `emit_project` memo.
    let ir_target = settings.target;
    let config = ipe_db::BuildConfig::new(db, settings);

    let looked_in = front.set.looked_in();
    let emitted = match compile_prepared(
        db,
        source_root,
        sources,
        entry_path,
        blame_path,
        looked_in,
        config,
    ) {
        Ok(emitted) => emitted,
        Err(e) => return (Err(e), CacheOutcome::Miss),
    };

    let written = write_emitted_project(
        &emitted,
        target,
        runtime,
        options.static_plan.as_ref(),
        options.tree_shake_vendored,
        floor,
        &placement,
    );

    // A writable cache root comes only from the claim the write above
    // returned, so the default in-output cache is never written before
    // the target is proven ipe's.
    if let Ok(claimed) = &written
        && let (Some(site), Some(epoch)) = (cache_site, epoch.as_deref())
        && let Some(root) = site.root(claimed.dir())
    {
        cache::store(&root, epoch, &cache_key, &emitted);
        // Also store the lowered `Program` at the IR tier.
        // `ipe_db::lower_program` is a PURE MEMO HIT here — it already ran
        // (transitively, via `compile_prepared`'s `emit_project` demand
        // chain) inside the salsa database above, so this costs nothing
        // beyond the lookup + relocation-pass serialize. Best-effort: an
        // entry-file lookup failure or a serialize failure never turns a
        // successful build into a reported failure (same advisory contract
        // as the `EmittedProject` tier's own store).
        if let Some(entry_file) = source_root.files(db).get(entry_path).copied()
            && let Ok(program) = ipe_db::lower_program(db, source_root, entry_file)
        {
            let ir_key = cache::compute_ir_key(sources, injected, entry_path, ir_target);
            cache::store_ir(
                &root,
                epoch,
                &ir_key,
                program,
                ipe_db::Db::interner(db).as_arc(),
            );
        }
    }

    (written, CacheOutcome::Miss)
}

/// One package's front end: its source set, the salsa inputs minted for it once, and every memo demanded over them.
///
/// A release opens one and both judges its capabilities and emits every
/// member from it, so the program consented to is the program emitted. Every
/// query runs on the declared compile thread ([`crate::threads::run_compile`])
/// over a handle sharing this database's storage; none runs on the caller's.
/// The inputs never change after [`Self::cold`], so the memos it holds grow
/// only with the emits one command asks for.
pub struct PackageFrontEnd {
    set: super::PackageSourceSet,
    db: ipe_db::IpeDatabase,
    root: ipe_db::SourceRoot,
}

/// A [`PackageFrontEnd`] handle a compile thread owns: a database handle over the same storage.
struct CompileThreadFront<'a> {
    set: &'a super::PackageSourceSet,
    db: ipe_db::IpeDatabase,
    root: ipe_db::SourceRoot,
}

impl PackageFrontEnd {
    /// Open the front end of `set` on a fresh database, minting its inputs and demanding no query.
    #[must_use]
    pub fn cold(set: super::PackageSourceSet) -> Self {
        Self::over(set, ipe_db::IpeDatabase::new())
    }

    /// A fresh database that hands `on_query` the debug key of every query it executes.
    #[cfg(test)]
    pub fn observed_database(
        on_query: impl Fn(String) + Send + Sync + 'static,
    ) -> ipe_db::IpeDatabase {
        const EXECUTES: &str = "WillExecute { database_key: ";
        ipe_db::IpeDatabase::with_event_callback(Box::new(move |event| {
            if let Some(key) = format!("{:?}", event.kind).strip_prefix(EXECUTES) {
                on_query(key.to_owned());
            }
        }))
    }

    /// Open the front end of `set` on `db`, minting its inputs and setting its dependency scopes, demanding no query.
    pub(super) fn over(set: super::PackageSourceSet, mut db: ipe_db::IpeDatabase) -> Self {
        db.set_package_scopes(set.compiled_deps().scopes().clone());
        let parts = set.parts();
        let root = create_source_root(&db, parts.sources, parts.injected, parts.ffi_injected);
        Self { set, db, root }
    }

    /// The source set this front end compiles.
    #[must_use]
    pub const fn sources(&self) -> &super::PackageSourceSet {
        &self.set
    }

    /// The database, for the warm-vs-cold parity harness.
    #[doc(hidden)]
    #[must_use]
    pub const fn db(&self) -> &ipe_db::IpeDatabase {
        &self.db
    }

    /// The source root, for the warm-vs-cold parity harness.
    #[doc(hidden)]
    #[must_use]
    pub const fn root(&self) -> ipe_db::SourceRoot {
        self.root
    }

    /// The package's capabilities, inferred on a compile thread over this front end's database.
    ///
    /// # Errors
    /// [`CliError::ThreadRefused`] when the OS refused the compile thread;
    /// every refusal of [`super::infer_package_capabilities_in`].
    pub fn infer_capabilities(
        &self,
    ) -> Result<std::collections::BTreeSet<ipe_ir::Capability>, CliError> {
        let front = self.on_compile_thread();
        crate::threads::run_compile(move || super::infer_on(&front.db, front.root, front.set))?
    }

    /// The listener the built program entry `entry` serves, read on a compile
    /// thread from the lowered program the emit compiles.
    ///
    /// # Errors
    /// [`CliError::ThreadRefused`] when the OS refused the compile thread;
    /// every refusal of [`super::served_on`].
    pub fn infer_served(&self, entry: &[String]) -> Result<ipe_ir::ServedListener, CliError> {
        let front = self.on_compile_thread();
        crate::threads::run_compile(move || {
            super::served_on(&front.db, front.root, front.set, entry)
        })?
    }

    /// A handle to this front end that a compile thread can own.
    fn on_compile_thread(&self) -> CompileThreadFront<'_> {
        CompileThreadFront {
            set: &self.set,
            db: self.db.clone(),
            root: self.root,
        }
    }
}

/// Create the salsa inputs for one build: a [`ipe_db::SourceFile`] per module
/// plus the [`ipe_db::SourceRoot`] file set.
///
/// The trust tag: `EmbeddedStdlib` IFF the module path is in `injected` (the
/// driver's unforgeable record from [`project::inject_compiled_std_closure`]).
/// A user file squatting on `Ipe.Foo` is NOT in `injected` (injection skipped
/// it on the pre-existing-key guard), so it is `User` and stays
/// IPE-N0025-rejected.
#[must_use]
pub fn create_source_root(
    db: &ipe_db::IpeDatabase,
    sources: &BTreeMap<Vec<String>, (PathBuf, String)>,
    injected: &std::collections::BTreeSet<Vec<String>>,
    ffi_injected: &std::collections::BTreeSet<Vec<String>>,
) -> ipe_db::SourceRoot {
    let file_handles: BTreeMap<Vec<String>, ipe_db::SourceFile> = sources
        .iter()
        .map(|(mod_path, (_, src))| {
            let origin = if injected.contains(mod_path) {
                ipe_canon::ModuleOrigin::EmbeddedStdlib
            } else if ffi_injected.contains(mod_path) {
                ipe_canon::ModuleOrigin::FfiInterface
            } else {
                ipe_canon::ModuleOrigin::User
            };
            (
                mod_path.clone(),
                ipe_db::SourceFile::new(db, mod_path.clone(), src.clone(), origin),
            )
        })
        .collect();
    ipe_db::SourceRoot::new(db, file_handles)
}

/// Intern each module path in `sources` to build the module-home →
/// `(file, src)` blame map every span-attribution step reads. The lookups run
/// against symbols `canonicalize` already interned, so this cannot append a new
/// symbol and cannot perturb interning order (the golden byte-identity SEAL).
pub fn home_to_source_map(
    interner: &ipe_db::SharedInterner,
    sources: &BTreeMap<Vec<String>, (PathBuf, String)>,
) -> BTreeMap<Vec<ipe_intern::Symbol>, (PathBuf, String)> {
    let mut guard = interner.lock();
    let mut map = BTreeMap::new();
    for (str_path, (file, src)) in sources {
        let sym_path: Result<Vec<_>, _> = str_path.iter().map(|s| guard.intern(s)).collect();
        if let Ok(sym_path) = sym_path {
            map.insert(sym_path, (file.clone(), src.clone()));
        }
    }
    map
}

/// Map a diagnostic span (byte offsets into its *home* module's source) to the
/// `(file, src)` pair that source is rendered against.
///
/// Every span in a def's body is a byte offset into that def's home module —
/// preserved across `link`. Among all defs whose `body_span` contains the
/// target span, prefer the one whose `body_span.lo` is *closest* to `span.lo`
/// (the def starting nearest the failing expression); width is the secondary
/// tiebreaker (narrower body wins on a tie). Union constructor spans live in
/// the union's home byte-namespace, outside any def body, so they are scanned
/// too — without this a `lower_enum` error (IPE-L0102 / IPE-L0114) would fall
/// back to the entry file at a coincidental byte offset.
///
/// The closest-lo criterion is what keeps this from picking a numerically
/// narrower def in a *different* module (a different byte namespace): same-module
/// defs share a byte namespace, so the intended def almost always has the
/// smaller distance from its own `lo`. Falls back to `entry` when no def or
/// constructor encloses the span (e.g. a `CompilerBug` with `Span::DUMMY`).
///
/// Determinism: both loops walk ORDERED structures (`linked.defs` and
/// `linked.unions` are `Vec`s in dependency-first link order), and the winner is
/// chosen by a total order — `(lo_dist, width, home)` — whose final `home` key
/// breaks a `(lo_dist, width)` tie so two enclosers in different modules always
/// resolve to the same file, byte-stably across runs. Without the `home`
/// tie-break the first-seen encloser would win, making attribution depend on
/// `defs` order for a genuinely homeless (`home.is_empty()`) diagnostic.
pub fn source_for_span_in_linked(
    linked: &ipe_canon::ast::Module,
    home_to_source: &BTreeMap<Vec<ipe_intern::Symbol>, (PathBuf, String)>,
    entry: &(PathBuf, String),
    span: ipe_diagnostics::Span,
) -> (PathBuf, String) {
    if span == ipe_diagnostics::Span::DUMMY {
        return entry.clone();
    }
    // (lo_dist, width, home)
    let mut best: Option<(u32, u32, &[ipe_intern::Symbol])> = None;
    for def in &linked.defs {
        let body_span = match def {
            ipe_canon::ast::Def::Untyped { body, .. } | ipe_canon::ast::Def::Typed { body, .. } => {
                body.span
            }
        };
        if body_span.lo <= span.lo && span.hi <= body_span.hi {
            let lo_dist = span.lo.saturating_sub(body_span.lo);
            let width = body_span.hi.saturating_sub(body_span.lo);
            let home = def.home();
            if best.is_none_or(|(prev_dist, prev_w, prev_home)| {
                (lo_dist, width, home) < (prev_dist, prev_w, prev_home)
            }) {
                best = Some((lo_dist, width, home));
            }
        }
    }
    for union in &linked.unions {
        for ctor in &union.ctors {
            if ctor.span.lo <= span.lo && span.hi <= ctor.span.hi {
                let lo_dist = span.lo.saturating_sub(ctor.span.lo);
                let width = ctor.span.hi.saturating_sub(ctor.span.lo);
                let home = union.home.as_slice();
                if best.is_none_or(|(prev_dist, prev_w, prev_home)| {
                    (lo_dist, width, home) < (prev_dist, prev_w, prev_home)
                }) {
                    best = Some((lo_dist, width, home));
                }
            }
        }
    }
    best.and_then(|(_, _, home)| home_to_source.get(home))
        .cloned()
        .unwrap_or_else(|| entry.clone())
}

/// The source of the module a backend refusal's definition lives in.
///
/// `None` for every diagnostic that names no definition, and for one whose
/// module has no source in `sources`.
fn emit_site_source<'s>(
    diag: &Diagnostic,
    sources: &'s BTreeMap<Vec<String>, (PathBuf, String)>,
) -> Option<&'s (PathBuf, String)> {
    let Diagnostic::Lower {
        msg:
            ipe_diagnostics::LowerError::BackendNestingTooDeep {
                func: Some(site), ..
            }
            | ipe_diagnostics::LowerError::BackendTypeTooDeep {
                func: Some(site), ..
            }
            | ipe_diagnostics::LowerError::InDefinition { site, .. },
        ..
    } = diag
    else {
        return None;
    };
    let home: Vec<String> = site
        .home
        .iter()
        .map(|segment| String::from(&**segment))
        .collect();
    sources.get(&home)
}

/// Point a refusal naming its definition at that definition's name, so it
/// renders with a snippet of the module it is framed against.
///
/// Every other diagnostic, and a definition the linked program does not hold,
/// is returned unchanged.
fn frame_definition(
    diag: Diagnostic,
    linked: &ipe_canon::ast::Module,
    interner: &ipe_db::SharedInterner,
) -> Diagnostic {
    let Diagnostic::Lower {
        msg: ipe_diagnostics::LowerError::InDefinition { ref site, .. },
        ..
    } = diag
    else {
        return diag;
    };
    let span = {
        let interner = interner.lock();
        let text = |sym: ipe_intern::Symbol| interner.resolve(sym);
        linked
            .defs
            .iter()
            .find(|def| {
                text(def.name().value) == Some(&*site.name)
                    && def
                        .home()
                        .iter()
                        .map(|segment| text(*segment))
                        .eq(site.home.iter().map(|segment| Some(&**segment)))
            })
            .map(|def| def.name().span)
    };
    match (diag, span) {
        (Diagnostic::Lower { msg, .. }, Some(span)) => Diagnostic::Lower { span, msg },
        (diag, _) => diag,
    }
}

/// Attribute a post-link pipeline error to the source file that OWNS it.
///
/// A type-checker error is framed by [`frame_infer_error`]: its typed home
/// names the file exactly, and no byte offset is consulted. A link or lowering
/// error with a non-empty `home` resolves DIRECTLY via `home_to_source`; only
/// one with an empty home falls back to the byte-offset heuristic over the
/// linked program. This is the single attribution rule every post-link
/// pipeline error shares, so `ipe dev build` and `ipe type-check` frame the
/// identical diagnostic against the identical source.
pub fn attribute_post_link_error(
    linked: &ipe_canon::ast::Module,
    home_to_source: &BTreeMap<Vec<ipe_intern::Symbol>, (PathBuf, String)>,
    entry: &(PathBuf, String),
    err: ipe_db::PipelineError,
) -> CliError {
    match err {
        ipe_db::PipelineError::Infer(infer) => frame_infer_error(home_to_source, entry, infer),
        ipe_db::PipelineError::Lower(diag, home) => {
            let (file, src) = if home.is_empty() {
                source_for_span_in_linked(linked, home_to_source, entry, diag_span(&diag))
            } else {
                home_to_source.get(&home).cloned().unwrap_or_else(|| {
                    source_for_span_in_linked(linked, home_to_source, entry, diag_span(&diag))
                })
            };
            CliError::Pipeline {
                file,
                src,
                diag: Box::new(diag),
            }
        }
    }
}

/// Frame a type-checker error against the file its typed home names.
///
/// A sited error resolves exactly through `home_to_source`. A home naming no
/// module there is refused as [`Diagnostic::CompilerBug`] blamed on `entry`,
/// never handed to a byte-offset guess. A whole-program error is framed against
/// the entry with no snippet, since it belongs to no single source.
pub fn frame_infer_error(
    home_to_source: &BTreeMap<Vec<ipe_intern::Symbol>, (PathBuf, String)>,
    entry: &(PathBuf, String),
    err: ipe_types::InferError,
) -> CliError {
    match err {
        ipe_types::InferError::Sited { diag, home } => home_to_source.get(home.path()).map_or_else(
            || CliError::Pipeline {
                file: entry.0.clone(),
                src: entry.1.clone(),
                diag: Box::new(Diagnostic::CompilerBug {
                    where_: "driver.frame_infer_error",
                    detail: "a type-checker error names a module with no source file".to_owned(),
                }),
            },
            |(file, src)| CliError::Pipeline {
                file: file.clone(),
                src: src.clone(),
                diag: Box::new(diag),
            },
        ),
        ipe_types::InferError::Program(program) => CliError::Pipeline {
            file: entry.0.clone(),
            src: String::new(),
            diag: Box::new(program.into_diagnostic()),
        },
    }
}

/// Render each type-checker warning against the source file of its home module.
///
/// A [`ipe_types::HomedWarning`] always names its owning module, so the file is
/// looked up exactly in `home_to_source`; no span-based guess is involved.
///
/// # Errors
/// [`CliError::Pipeline`] carrying [`Diagnostic::CompilerBug`] (blamed on
/// `entry`) when a warning's home names no module in `home_to_source`: the
/// warning cannot be framed against its own file, so the build fails closed.
pub fn render_homed_warnings(
    home_to_source: &BTreeMap<Vec<ipe_intern::Symbol>, (PathBuf, String)>,
    entry: &(PathBuf, String),
    warnings: &[ipe_types::HomedWarning],
) -> Result<Vec<String>, CliError> {
    warnings
        .iter()
        .map(|warning| {
            let (file, src) =
                home_to_source
                    .get(warning.home())
                    .ok_or_else(|| CliError::Pipeline {
                        file: entry.0.clone(),
                        src: entry.1.clone(),
                        diag: Box::new(Diagnostic::CompilerBug {
                            where_: "driver.render_homed_warnings",
                            detail: "a type-checker warning names a module with no source file"
                                .to_owned(),
                        }),
                    })?;
            Ok(render(warning.diagnostic(), &file.to_string_lossy(), src))
        })
        .collect()
}

/// Run the canon decoder-pipeline direction gate (IPE-N0040) over the linked
/// program, returning the rejection in the post-link [`ipe_db::PipelineError`]
/// shape both the build and the type-check surfaces attribute through.
///
/// The gate rejects the reverse-associated hand-nested spelling of the
/// `required` / `optional` / `requiredAt` / `custom` decoder combinators, which
/// silently swaps two same-typed fields with no type error. It runs on the
/// LINKED module so a decoder split across modules is still seen whole. Both
/// [`compile_prepared`] (the build/lower/emit path) and the `ipe type-check`
/// flow call THIS one helper, so the two surfaces cannot drift on whether the
/// footgun is caught. The returned `home` is empty: the diagnostic's own span
/// carries the offending source location, resolved by the byte-offset heuristic
/// the other homeless post-link errors already use.
pub fn gate_decoder_pipelines(
    linked: &ipe_canon::ast::Module,
) -> Result<(), ipe_db::PipelineError> {
    ipe_canon::decoder_pipeline_gate::check_decoder_pipelines(linked)
        .map_err(|diag| ipe_db::PipelineError::Lower(diag, Vec::new()))
}

/// Demand `canonicalize` for every module in dep-first order, attributing a
/// canon error (e.g. IPE-N0020 module-not-found) to the source file of the
/// module that produced it. A canon error fires *before* `link`, so there is no
/// linked program to run the byte-offset heuristic against; the module whose
/// `canonicalize` fails IS the owner, so blaming that module's `(path, src)` is
/// exact.
///
/// On the build path these demands are the memoized inputs `linked_program`
/// re-uses; running the loop here first (also on the `check`/analysis paths)
/// makes a canon-error diagnostic frame against its own file on every surface.
///
/// `looked_in` is the directories the caller read `sources` from, in search
/// order; a module-not-found names the file it looked for in each.
///
/// # Errors
/// [`CliError::Pipeline`] carrying the first module's canon error;
/// [`CliError::Usage`] if a topo-ordered module is absent from the source map.
pub fn attribute_canon_errors(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    sources: &BTreeMap<Vec<String>, (PathBuf, String)>,
    entry_file: ipe_db::SourceFile,
    blame_path: &Path,
    looked_in: &ipe_diagnostics::LookedIn,
) -> Result<(), CliError> {
    let topo = ipe_db::topo_order(db, source_root, entry_file)
        .clone()
        .map_err(|diag| CliError::Pipeline {
            file: blame_path.to_path_buf(),
            src: String::new(),
            diag: Box::new(diag.with_looked_in(looked_in)),
        })?;
    for mod_path in topo.iter() {
        let Some((path, src)) = sources.get(mod_path) else {
            return Err(CliError::Usage(
                text::msg::internal_module_not_in_source_map(),
            ));
        };
        let Some(file_handle) = source_root.files(db).get(mod_path).copied() else {
            return Err(CliError::Usage(
                text::msg::internal_module_not_in_source_map(),
            ));
        };
        ipe_db::canonicalize(db, source_root, file_handle)
            .clone()
            .map_err(|diag| CliError::Pipeline {
                file: path.clone(),
                src: src.clone(),
                diag: Box::new(diag.with_looked_in(looked_in)),
            })?;
    }
    Ok(())
}

/// The project root a `customElement "<js-path>"` literal resolves against: the
/// directory holding the entry file, the same root sibling module discovery uses.
///
/// Canon refuses a `..`-escaping literal (IPE-P0063) and an absolute/rooted one
/// (IPE-N0044), so the joined path is lexically inside this root. That is
/// necessary but NOT sufficient: a symlink UNDER the root can still point outside
/// it, so the caller additionally canonicalises the join and asserts containment
/// (`starts_with` the canonical root) before trusting it — the lexical seals and
/// the resolved-path containment check are independent layers.
pub fn widget_file_root(entry_src_path: &Path) -> &Path {
    entry_src_path
        .parent()
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| Path::new("."))
}

/// The dependency whose module `module_path` is, or `None` for a module of the
/// project, the one package a widget-hook path resolves in.
///
/// # Errors
/// [`Diagnostic::CompilerBug`] when the module has no source file in the build,
/// or is a stdlib or FFI interface module, none of which names a widget file.
fn widget_dependency_owner(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    module_path: &[String],
) -> Result<Option<ipe_db::DepPackage>, Diagnostic> {
    let bug = |detail: &str| Diagnostic::CompilerBug {
        where_: "driver.widget_dependency_owner",
        detail: detail.to_owned(),
    };
    let file = source_root
        .files(db)
        .get(module_path)
        .copied()
        .ok_or_else(|| bug("a widget constructor names a module with no source file"))?;
    match ipe_db::package_scope(db, file)? {
        ipe_db::PackageScope::Project => Ok(None),
        ipe_db::PackageScope::Dependency(scope) => Ok(Some(scope.package)),
        ipe_db::PackageScope::Stdlib | ipe_db::PackageScope::Foreign => Err(bug(
            "a widget constructor sits in a stdlib or FFI interface module",
        )),
    }
}

/// The program's widget manifest: each custom-element tag with the file that minted it and its content.
///
/// The only mutator, [`WidgetManifest::insert`], mints the tag from the
/// cleaned path through [`ipe_lower::custom_element_tag`] (the same tag the
/// view node renders) and owns the collision rule, so no entry can hold
/// content without its origin or under a tag its path did not mint.
#[derive(Debug, Default)]
pub struct WidgetManifest(BTreeMap<String, WidgetEntry>);

/// One manifest entry: the cleaned path that minted its tag, and that file's content.
#[derive(Debug)]
struct WidgetEntry {
    origin: String,
    content: String,
}

impl WidgetManifest {
    /// Admit the widget-hook file at `cleaned_path` under the tag its path mints.
    ///
    /// The same path again (two view nodes of one widget) is accepted and keeps
    /// the first content.
    ///
    /// # Errors
    ///
    /// [`WidgetFileRefusal::TagCollision`] when a distinct path already holds
    /// the tag; the manifest is left unchanged.
    pub fn insert(&mut self, cleaned_path: &str, content: String) -> Result<(), WidgetFileRefusal> {
        self.insert_minted(
            ipe_lower::custom_element_tag(cleaned_path),
            cleaned_path,
            content,
        )
    }

    /// The collision rule over an already-minted `tag`.
    ///
    /// The tag is a 64-bit FNV-1a digest, which is not collision-free: a
    /// distinct path on an occupied tag fails closed rather than serve one
    /// widget's code under another's element name.
    fn insert_minted(
        &mut self,
        tag: String,
        cleaned_path: &str,
        content: String,
    ) -> Result<(), WidgetFileRefusal> {
        match self.0.entry(tag) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(WidgetEntry {
                    origin: cleaned_path.to_owned(),
                    content,
                });
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(slot) => {
                if slot.get().origin == cleaned_path {
                    Ok(())
                } else {
                    Err(WidgetFileRefusal::TagCollision {
                        other_path: slot.get().origin.as_str().into(),
                        tag: slot.key().as_str().into(),
                    })
                }
            }
        }
    }

    /// Whether no widget-hook file was admitted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each `(tag, content)`, in tag order, so the emit is byte-stable across builds.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .map(|(tag, entry)| (tag.as_str(), entry.content.as_str()))
    }
}

/// Contain, read and admit the widget-hook file at `cleaned_path` into `manifest`.
///
/// The path must resolve strictly inside `widget_root` (a link under the root
/// pointing outside it is refused), the file is read through held directory
/// levels that are never followed, non-blocking and proven regular, and the
/// manifest's one insert mints its tag and refuses a collision.
///
/// # Errors
///
/// The typed [`WidgetFileRefusal`]: the path escapes, the file is missing or
/// unreadable, or its tag is held by another file.
fn admit_widget_file(
    widget_root: &Path,
    cleaned_path: &str,
    manifest: &mut WidgetManifest,
) -> Result<(), WidgetFileRefusal> {
    let contained = contained_path::ContainedRelPath::parse(widget_root, cleaned_path)
        .map_err(|escape| widget_containment_refusal(&escape))?;
    let content = crate::io_bounded::read_beneath(
        widget_root,
        contained.resolved(),
        crate::io_bounded::SMALL_FILE_CAP,
    )
    .map_err(widget_read_refusal)?;
    manifest.insert(cleaned_path, content)
}

/// The diagnostic's mirror of a containment refusal, keeping its cause.
const fn widget_containment_refusal(escape: &contained_path::PathEscape) -> WidgetFileRefusal {
    use contained_path::PathEscape;
    match escape {
        PathEscape::ParentTraversal => {
            WidgetFileRefusal::Escapes(WidgetPathEscape::ParentTraversal)
        }
        PathEscape::Absolute => WidgetFileRefusal::Escapes(WidgetPathEscape::Absolute),
        PathEscape::NotUnderRoot => WidgetFileRefusal::Escapes(WidgetPathEscape::OutsideRoot),
        PathEscape::DanglingLink => WidgetFileRefusal::Unreadable(WidgetUnreadable::Link),
        PathEscape::RootUnresolvable(kind) | PathEscape::Unresolvable(kind) => {
            if matches!(kind, std::io::ErrorKind::PermissionDenied) {
                WidgetFileRefusal::Unreadable(WidgetUnreadable::Denied)
            } else {
                WidgetFileRefusal::Unreadable(WidgetUnreadable::Io(*kind))
            }
        }
    }
}

/// The diagnostic's mirror of a held-open refusal, carrying no host path or OS text.
fn widget_read_refusal(refusal: ipe_fs_open::OpenRefusal) -> WidgetFileRefusal {
    use ipe_fs_open::OpenRefusal;
    match refusal {
        OpenRefusal::Absent => WidgetFileRefusal::Missing,
        OpenRefusal::Link => WidgetFileRefusal::Unreadable(WidgetUnreadable::Link),
        OpenRefusal::NotRegular(_) => {
            WidgetFileRefusal::Unreadable(WidgetUnreadable::NotRegularFile)
        }
        OpenRefusal::Denied => WidgetFileRefusal::Unreadable(WidgetUnreadable::Denied),
        OpenRefusal::InUse => WidgetFileRefusal::Unreadable(WidgetUnreadable::InUse),
        OpenRefusal::TooLarge(cap) => WidgetFileRefusal::Unreadable(WidgetUnreadable::TooLarge {
            cap_bytes: cap.get(),
        }),
        OpenRefusal::TooManyEntries(cap) => {
            WidgetFileRefusal::Unreadable(WidgetUnreadable::TooManyEntries {
                cap: u64::from(cap.get()),
            })
        }
        OpenRefusal::BadName => WidgetFileRefusal::Unreadable(WidgetUnreadable::NotPlainName),
        OpenRefusal::NotUtf8 => WidgetFileRefusal::Unreadable(WidgetUnreadable::NotUtf8),
        OpenRefusal::Io(kind) => WidgetFileRefusal::Unreadable(WidgetUnreadable::Io(kind)),
    }
}

/// The entry module's path and text, which an entry-blamed diagnostic renders against.
///
/// The text comes from the source map the build already read under its
/// bounds, never from a second disk read. An entry absent from `sources`
/// yields `blame_path` with empty text.
fn entry_blame_source(
    sources: &BTreeMap<Vec<String>, (PathBuf, String)>,
    entry_path: &[String],
    blame_path: &Path,
) -> (PathBuf, String) {
    sources.get(entry_path).map_or_else(
        || (blame_path.to_path_buf(), String::new()),
        |(path, text)| (path.clone(), text.clone()),
    )
}

/// The in-memory compile core over an already-populated database.
///
/// topo order → per-module canonicalisation (memoized, blame-attributed) →
/// [`ipe_db::linked_program`] (the coarse whole-program spine) → infer → lower →
/// emit. Returns the emitted project without touching the filesystem.
///
/// This is THE production pipeline — [`compile_modules`] wraps it with input
/// creation and disk writes, and the clean-vs-incremental parity gate
/// drives it against both cold and warm databases, so the gate can
/// never test a divergent copy of the pipeline.
///
/// `sources` is consulted for diagnostic blame only (module path → file/src).
///
/// `config` is the [`ipe_db::BuildConfig`] handle — callers that
/// re-demand `compile_prepared` across a warm sequence (the parity
/// gate) MUST hold one stable `BuildConfig` across the sequence rather than
/// constructing a fresh one per call, or `emit_project`'s memo key never
/// matches between calls and the seam's memoization is silently defeated.
///
/// # Errors
/// [`CliError::Pipeline`] carrying the first compiler diagnostic.
#[allow(clippy::too_many_lines)]
pub fn compile_prepared(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    sources: &BTreeMap<Vec<String>, (PathBuf, String)>,
    entry_path: &[String],
    blame_path: &Path,
    looked_in: &ipe_diagnostics::LookedIn,
    config: ipe_db::BuildConfig,
) -> Result<ipe_backend::EmittedProject, CliError> {
    // The build-wide interner is owned by the database (Option 3a) so the
    // parse query and the non-salsa passes share one symbol table. NEVER hold
    // a lock guard across a salsa query demand (the mutex is not reentrant).
    let shared_interner = ipe_db::Db::interner(db).clone();

    let Some(entry_file) = source_root.files(db).get(entry_path).copied() else {
        return Err(CliError::Usage(
            text::msg::internal_entry_not_in_source_map(),
        ));
    };

    // Canonicalise each module in dep-first order, attributing a canon error
    // (e.g. IPE-N0020) to its own module's file — the SAME blame loop the
    // `check`/analysis surfaces reuse (`attribute_canon_errors`), so a
    // canon-error diagnostic frames against its own file on every surface.
    // `linked_program` below re-demands these memos.
    attribute_canon_errors(db, source_root, sources, entry_file, blame_path, looked_in)?;

    // Link → infer → lower → emit on the merged module. Blame link/lower/emit
    // errors on the entry file; infer errors and warnings are attributed to the
    // dep module that owns the failing span.
    let (entry_src_path, entry_src) = entry_blame_source(sources, entry_path, blame_path);
    let pipeline_err = |diag: ipe_diagnostics::Diagnostic| CliError::Pipeline {
        file: entry_src_path.clone(),
        src: entry_src.clone(),
        diag: Box::new(diag),
    };

    // The coarse whole-program spine: every per-module canonical result
    // assembled + linked inside salsa. All
    // `canonicalize` demands above are memo hits here. The link step gates
    // cross-module type-identity duplicates `(home, name)`, blamed on
    // the entry file like every other post-link diagnostic.
    let linked_program = ipe_db::linked_program(db, source_root, entry_file)
        .clone()
        .map_err(&pipeline_err)?;
    let linked = &linked_program.module;

    // The fresh-name collision universe for this build: the identifier words
    // of the CURRENT program — a pure function of the source inputs, so the
    // lowering pools (`eta_*`, `cap_*`, …) mint the SAME names on a warm
    // (reused) database as on a cold one. Interner-membership minting would
    // skip the previous build's pool names and drift the emitted bytes — the
    // exact divergence the clean-vs-incremental parity gate guards against.
    let mut fresh_avoid: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for file in source_root.files(db).values() {
        fresh_avoid.extend(ipe_db::identifier_words(db, *file).iter().cloned());
    }

    // Set the fresh-name avoid-set (must happen before `lower_program` may
    // execute below). Short lock scope: the guard is dropped before any further
    // salsa query is demanded — the interner mutex is not reentrant, and
    // `typecheck`/`lower_program` each take their own lock internally.
    {
        let mut interner = shared_interner.lock();
        interner.set_fresh_avoid(fresh_avoid);
    }

    // The module-home → (file, src) blame map, and the span-attribution helper
    // built on it — the SAME resolution the `check`/analysis surfaces reuse (via
    // `attribute_post_link_error`), so every surface frames a given diagnostic
    // against the identical source.
    let home_to_source = home_to_source_map(&shared_interner, sources);
    let entry = (entry_src_path.clone(), entry_src.clone());
    let source_for_span = |span: ipe_diagnostics::Span| -> (PathBuf, String) {
        source_for_span_in_linked(linked, &home_to_source, &entry, span)
    };

    // Attribute lower / backend diagnostics to the source file that OWNS the
    // failing span, not blindly to the entry file. After link, every module's
    // defs keep their original `home` byte-namespace, so a bare `pipeline_err`
    // (which always blames the entry file) mis-renders a dep-module diagnostic
    // against the entry file at a coincidental byte offset — e.g. a State.ipe
    // IPE-L0115 shown at an unrelated Main.ipe line. `source_for_span` maps the
    // span back to its owning def's file, the same heuristic already used for
    // homeless constraint-gen type errors.
    // Lowering (and emit) errors carry the owning def's `home`,
    // exactly like `typecheck` below. When `home` is non-empty we resolve the
    // source file DIRECTLY via `home_to_source` (O(log N), exact) — this is what
    // makes a Server.ipe IPE-L0126 render against Server.ipe, not against a
    // Main.ipe def whose byte range coincidentally overlaps the failing span.
    // An empty `home` (homeless backend diagnostic, or a pre-def lowering
    // error) falls back to the byte-offset heuristic `source_for_span`.
    let span_attributed_err = |err: ipe_db::PipelineError| {
        attribute_post_link_error(linked, &home_to_source, &entry, err)
    };
    // A backend refusal raised while emitting a body names its definition, so
    // it frames against that module's file even though the emit query hands it
    // over without a home.
    let homed_err = |(diag, home): (Diagnostic, Vec<ipe_intern::Symbol>)| match emit_site_source(
        &diag, sources,
    ) {
        Some((file, src)) if home.is_empty() => CliError::Pipeline {
            file: file.clone(),
            src: src.clone(),
            diag: Box::new(frame_definition(diag, linked, &shared_interner)),
        },
        _ => span_attributed_err(ipe_db::PipelineError::Lower(diag, home)),
    };

    // Delivery-target admission (IPE-N0030, IPE-N0029): `ipe_db::target_admission`
    // judges the linked program for the build's target before type-checking,
    // and every emit query below re-demands it through `admitted_program`, so
    // no route can emit for a target this refuses. A refusal names the module
    // of the def that holds the refused reference.
    ipe_db::target_admission(db, source_root, entry_file, config)
        .clone()
        .map_err(homed_err)?;

    // Every type-checker error names its owning module by construction, so it
    // is framed by an exact `home_to_source` lookup; a span's byte offsets are
    // shared by every linked module and never select its file.
    //
    // `ipe_db::typecheck` is the memoized
    // SEAM over `ipe_types::infer_attributed`: same whole-program computation,
    // skippable on a warm no-op rebuild. No interner guard is held across
    // this demand — the query takes its own lock internally.
    let types = ipe_db::typecheck(db, source_root, entry_file)
        .clone()
        .map_err(|err| attribute_post_link_error(linked, &home_to_source, &entry, err.into()))?;
    // Print non-fatal warnings (e.g. IPE-T0011 RedundantCaseBranch) to stderr,
    // each framed against its home module's file. These are Severity::Warning:
    // the build continues and exit code stays 0.
    for rendered in render_homed_warnings(&home_to_source, &entry, &types.warnings)? {
        crate::screen::chatter_styled(crate::screen::Stream::Stderr, &rendered);
    }
    // Decoder-pipeline direction gate (IPE-N0040): reject the hand-nested
    // `required`/`optional`/`requiredAt`/`custom` spelling that silently
    // reverses field→constructor binding. Runs on the linked module, framed
    // against the owning source like every other post-link diagnostic. The
    // IDENTICAL gate runs on the `ipe type-check` path (both call
    // `gate_decoder_pipelines`), so the footgun is caught on every pre-ship
    // surface, not just the build.
    gate_decoder_pipelines(linked).map_err(span_attributed_err)?;

    // `ipe_db::program_metadata` — the whole-program DCE-reachability seam
    // over `lower_program`. Its dependency on `lower_program` executes the
    // lowering pass here; the widget-file gate below demands the SAME memoized
    // query again for its own ordering, which re-reads the memo.
    // Demanded here, on the production path, purely as a FORWARD SEAM:
    // nothing downstream consumes its value yet (see the query's own doc for
    // the honestly-recorded scope), matching the `kernel_types` precedent
    // (materialized and proven memoized before it has a real consumer). The
    // demand costs nothing observable in emitted bytes — the point is to put
    // the query on the same path the clean-vs-incremental parity gate drives,
    // so a future divergence in this analysis cannot go undetected.
    ipe_db::program_metadata(db, source_root, entry_file)
        .clone()
        .map_err(homed_err)?;

    // Widget-file gate (IPE-N0044, Security #1). The `CustomElement.fromFile`
    // constructor's shape + lexical path seals (traversal IPE-P0063,
    // absolute/rooted IPE-N0044) already ran in canon; here — the one stage that
    // owns the project root — each named file is admitted through
    // `admit_widget_file`, defence-in-depth against the lexical seals:
    //   1. Containment: `ContainedRelPath::parse` canonicalises the join and
    //      asserts it is a descendant of the canonical root, so a symlink UNDER
    //      the root that points OUTSIDE it (which the lexical seals cannot see)
    //      is refused.
    //   2. Read: the file is opened through held directory levels, never
    //      followed, non-blocking and proven regular, and read whole under a cap;
    //      the typed refusal (missing, unreadable) is carried, never re-derived.
    //   3. Uniqueness: `WidgetManifest::insert` mints the tag from the path and
    //      refuses a distinct path on an occupied tag.
    // Each refusal fails closed with IPE-N0044 carrying its typed cause; the
    // widget seam never reaches emission on an out-of-project, absent,
    // unreadable or colliding file.
    //
    // The gate runs only on a program lowering admitted. Lowering's admission
    // holds the IPE-L0147 placement gate, so a constructor the program may not
    // ship is refused at its span before this gate could advise creating a file
    // the placement gate would then refuse. The demand is memoized: it reuses
    // the lowering `program_metadata` executed above.
    ipe_db::lower_program(db, source_root, entry_file)
        .clone()
        .map_err(|err| match err {
            ipe_db::PipelineError::Lower(diag, home) => homed_err((diag, home)),
            infer @ ipe_db::PipelineError::Infer(_) => span_attributed_err(infer),
        })?;
    let widget_root = widget_file_root(&entry_src_path);
    // The program's widget manifest: one entry per DISTINCT reached
    // `CustomElement.fromFile "<path>"`, keyed by the tag its path mints (the
    // tag the view node renders) and carrying the author hook file's verbatim
    // content, which the emit serves content-addressed + SRI. Two views of one
    // widget register once. Empty for a program that uses no widget.
    let mut widget_manifest = WidgetManifest::default();
    for widget in ipe_canon::custom_element_gate::collect_widget_files(linked) {
        // The path is relative to the root of the package whose module names it,
        // and only the project has one: a dependency's constructor is refused
        // before any file is touched.
        let module_path: Vec<String> = {
            let interner = shared_interner.lock();
            widget
                .home
                .iter()
                .map(|sym| interner.resolve(*sym).unwrap_or_default().to_owned())
                .collect()
        };
        let owner =
            widget_dependency_owner(db, source_root, &module_path).map_err(&pipeline_err)?;
        let admitted = match owner {
            Some(package) => Err(CustomElementRefusal::FromDependency {
                package: package.name().into(),
            }),
            None => admit_widget_file(widget_root, &widget.cleaned_path, &mut widget_manifest)
                .map_err(|refusal| CustomElementRefusal::File {
                    path: widget.cleaned_path.as_str().into(),
                    refusal,
                }),
        };
        if let Err(cause) = admitted {
            let (file, src) = home_to_source
                .get(&widget.home)
                .cloned()
                .unwrap_or_else(|| source_for_span(widget.span));
            return Err(CliError::Pipeline {
                file,
                src,
                diag: Box::new(ipe_diagnostics::Diagnostic::Name {
                    span: widget.span,
                    msg: ipe_diagnostics::NameError::CustomElementCtorMalformed { cause },
                }),
            });
        }
    }

    // The admitted program (`ipe_db::admitted_program`): the post-lowering
    // re-judge of every function the emitted crate contains against the
    // target's allowlist, and the production `Debug.*` gate (IPE-L0140). It is
    // the one read `emit_manifest` makes of the program, so the demand here
    // only fixes the order of these refusals ahead of the frame gate.
    ipe_db::admitted_program(db, source_root, entry_file, config)
        .clone()
        .map_err(homed_err)?;

    // Frame-list shape gate: a listed origin on a program that registers no
    // frame list (no served `Web.tea`/`Web.embed` leaf, no browser client) is
    // refused before emission, never dropped. The emitter re-judges the same
    // fact as its own boundary.
    let folded = ipe_db::folded_program(db, source_root, entry_file)
        .clone()
        .map_err(span_attributed_err)?;
    frame_site_step(&folded, config.settings(db))?;

    // `ipe_db::emit_manifest` (design doc §4.4) — the top-level
    // emit demand, assembled from the per-`RustFileId` query graph:
    // `program_rust_file_ids` + `emit_spine_file` + one `emit_rust_file` per
    // home. For a single-module program it routes straight to `emit_project`
    // (byte-identical Spine-collapse); for a genuine 2+-home program it
    // assembles the split from those per-file memos, so a body edit to an
    // UNRELATED module early-cuts that module's `emit_rust_file` (byte-identical
    // value → salsa backdate → the on-disk write skips, §4.3). The
    // `EmitResult` SHAPE matches a plain `emit_project` demand, so
    // `build_emit_manifest`/`reconcile_emitted_project`/`prune_orphaned_files`
    // need zero changes (§4.4). The no-op-rebuild + `db_driver`-only
    // memoization properties `phase6_build_config.rs` proves hold — the
    // config field flows through unchanged.
    let emitted = ipe_db::emit_manifest(db, source_root, entry_file, config)
        .clone()
        .map_err(homed_err)?;
    let mut emitted = (*emitted).clone();

    // Thread the widget manifest into the emitted program. The emit query is a
    // pure function of the source text and cannot read the widget files off disk
    // (INV-1: no salsa query touches the filesystem); this stage owns the project
    // root and already read each file above, so it wires the transport here.
    //
    // Two transports, one manifest:
    //  * Native (server-driven Web) — inject the one-time `widget_assets::register`
    //    into `main`, so the runtime serves each asset content-addressed + SRI and
    //    generates the attribute/POST glue at process start.
    //  * WasmClient (browser client) — there is no server to serve routes, so the
    //    static bundle carries the assets: write each author file + the generated
    //    property/CustomEvent glue into `www/`, SRI-pinned, and reference them from
    //    the static `index.html`. The in-process wasm sink delivers down-state as a
    //    decoded property and folds up-`CustomEvent`s into `update`.
    //
    // A widget-free program injects nothing under either target (byte-identical
    // emit).
    if !widget_manifest.is_empty() {
        match &config.settings(db).target {
            // Co-located WASI carries no widget surface (a `Direct` script has no
            // `Web`/DOM shape), so it shares the native (no browser bundle) arm.
            ipe_ir::Target::Native | ipe_ir::Target::WasmWasi => {
                inject_widget_registration(&mut emitted, &widget_manifest)?;
            }
            ipe_ir::Target::WasmClient => {
                inject_wasm_widget_bundle(
                    &mut emitted,
                    &widget_manifest,
                    &config.settings(db).mount_base,
                )?;
            }
        }
    }
    Ok(emitted)
}

/// Inject the process-start `CustomElement.node` asset registration into the emitted
/// `main.rs`, so the served app registers its widget assets before the web
/// server binds.
///
/// The registration is a single `ipe_runtime::web::widget_assets::register(&[…])`
/// call spliced in right after `install_panic_classifier();` in the generated
/// `main()` — the first line of the entry point, before any task runs. Each
/// `(tag, content)` is rendered as a Rust string-literal pair through the
/// backend's one literal owner, `rust_str_lit`, which escapes every scalar the
/// literal grammar cannot carry raw (`"`, `\`, a lone CR, a bidi override), so
/// arbitrary JS is a valid literal rustc accepts and no author byte can break
/// out of the string into code (the content is DATA in the emitted program,
/// exactly as it is data in the browser).
///
/// # Errors
/// [`CliError`] carrying a [`Diagnostic::CompilerBug`] if the manifest is
/// non-empty but the project does not link the runtime's web surface
/// ([`ipe_backend::EmittedProject::links_web_runtime`]) — the call would name a
/// module the build lacks, so `main.rs` is left untouched; or if `src/main.rs`
/// is absent from the emitted file set or the `install_panic_classifier();`
/// anchor the splice keys on is missing — a drifted emit template, surfaced
/// loudly rather than silently emitting a program that never registers its
/// widgets.
pub fn inject_widget_registration(
    emitted: &mut ipe_backend::EmittedProject,
    manifest: &WidgetManifest,
) -> Result<(), CliError> {
    // The splice point: the first line of the generated `main()`, before any task
    // runs, so the registry is populated before the web server binds.
    const ANCHOR: &str = "install_panic_classifier();";
    let bug = |detail: &str| CliError::Pipeline {
        file: PathBuf::from("src/main.rs"),
        src: String::new(),
        diag: Box::new(ipe_diagnostics::Diagnostic::CompilerBug {
            where_: "ipe_cli::inject_widget_registration",
            detail: detail.to_owned(),
        }),
    };
    // The registration call names `ipe_runtime::web::widget_assets`; a project
    // that does not link the web surface has no such module, so splicing it
    // would hand cargo a program it cannot build.
    if !manifest.is_empty() && !emitted.links_web_runtime {
        return Err(bug(
            "widget registration reached a project that does not link the runtime's web \
             surface — the widget-placement gate admitted a program it must refuse",
        ));
    }
    let main = emitted
        .files
        .get_mut("src/main.rs")
        .ok_or_else(|| bug("no src/main.rs in the emitted file set for widget registration"))?;

    // Build the `register(&[(tag, content), …])` argument list. Deterministic
    // order (tag order) keeps the emit byte-stable across builds.
    let mut entries = String::new();
    for (tag, content) in manifest.entries() {
        entries.push_str("        (");
        entries.push_str(&rust_str_lit(tag));
        entries.push_str(", ");
        entries.push_str(&rust_str_lit(content));
        entries.push_str("),\n");
    }
    let call = format!("\n    ipe_runtime::web::widget_assets::register(&[\n{entries}    ]);\n");

    let Some(pos) = main.find(ANCHOR) else {
        return Err(bug(
            "the emitted main() is missing the `install_panic_classifier();` anchor the widget \
             registration splices after — the emit template drifted",
        ));
    };
    let insert_at = pos + ANCHOR.len();
    main.insert_str(insert_at, &call);
    Ok(())
}

/// Assemble the browser-client widget bundle into the emitted static SPA.
///
/// The `WasmClient` target has no server to mount asset routes, so the assets
/// ride the static `www/` tree. This writes, for the widget manifest:
///
///  * each author hook file at `www/_ipe/widget.<hex16>.js` (content-addressed,
///    so a page pinning its SRI can never be served different bytes);
///  * the generated registration glue at `www/_ipe/widget-glue.<hex16>.js`
///    (the `WasmClient` transport: down as a decoded property, up as a typed
///    `CustomEvent`) — produced by the SAME `ipe_runtime::widget_assets` generator
///    the server path serves, so there is one glue, not a drift-prone twin;
///  * SRI-pinned `<link rel="modulepreload">` + glue `<script type="module">`
///    references spliced into `www/index.html` before `</head>`.
///
/// The hash the page pins is `sha256` over the served bytes (§ `widget_assets`),
/// so page integrity == served bytes for the static target exactly as for the
/// server. Every URL the page and the glue carry is `base.url_of` of the
/// asset's bundle path, and the file sits at that bundle path under `www/`, so
/// the URL and the file cannot name different assets.
///
/// # Errors
/// [`CliError`] carrying a [`Diagnostic::CompilerBug`] if `www/index.html` is
/// absent from the emitted file set or lacks the `</head>` anchor — a drifted
/// wasm emit template, surfaced loudly.
pub fn inject_wasm_widget_bundle(
    emitted: &mut ipe_backend::EmittedProject,
    manifest: &WidgetManifest,
    base: &MountBase,
) -> Result<(), CliError> {
    use ipe_runtime_rust::encoding::BundlePath;
    use ipe_runtime_rust::widget_assets::{
        WidgetAsset, WidgetTransport, glue_js_for, glue_path_for, page_scripts_for,
        widget_asset_path,
    };

    const TRANSPORT: WidgetTransport = WidgetTransport::WasmClient;
    const HEAD_CLOSE: &str = "</head>";

    let bug = |detail: String| CliError::Pipeline {
        file: PathBuf::from("www/index.html"),
        src: String::new(),
        diag: Box::new(ipe_diagnostics::Diagnostic::CompilerBug {
            where_: "ipe_cli::inject_wasm_widget_bundle",
            detail,
        }),
    };
    // The `www/` file of a bundle path: its segments joined under `www`.
    let www_file = |path: &BundlePath| -> Result<ipe_backend::RelPath, CliError> {
        let mut file = String::from("www");
        for segment in path.file_segments() {
            file.push('/');
            file.push_str(segment);
        }
        ipe_backend::RelPath::new(file).map_err(|_| {
            bug(format!(
                "the widget bundle path `{}` is not a valid in-project relative path",
                path.rel()
            ))
        })
    };

    // Rebuild the explicit asset slice (deterministic tag order → byte-stable
    // emit) the registry-free generator consumes.
    let assets: Vec<WidgetAsset> = manifest
        .entries()
        .map(|(tag, content)| WidgetAsset {
            tag: tag.to_owned(),
            content: content.to_owned(),
        })
        .collect();

    // Write each author hook file content-addressed under `www/`, at the
    // bundle path its URL is built from.
    for asset in &assets {
        let path = widget_asset_path(&asset.content);
        emitted
            .files
            .insert(www_file(&path)?, asset.content.clone());
    }

    // Write the generated glue (WasmClient transport) content-addressed under `www/`.
    let glue_path = glue_path_for(&assets, base, TRANSPORT);
    let glue_body = glue_js_for(&assets, base, TRANSPORT);
    emitted.files.insert(www_file(&glue_path)?, glue_body);

    // Splice the SRI-pinned preload + glue script references into `index.html`
    // before `</head>` (external + SRI + crossorigin — no inline script, so the
    // static shell's CSP `script-src 'self' 'wasm-unsafe-eval'` is unchanged).
    let scripts = page_scripts_for(&assets, base, TRANSPORT);
    let index = emitted
        .files
        .get_mut("www/index.html")
        .ok_or_else(|| bug("no www/index.html in the emitted wasm file set".to_owned()))?;
    let Some(pos) = index.find(HEAD_CLOSE) else {
        return Err(bug(
            "the emitted www/index.html is missing the `</head>` anchor the widget bundle \
             splices before — the wasm emit template drifted"
                .to_owned(),
        ));
    };
    index.insert_str(pos, &scripts);
    Ok(())
}

/// Write an emitted project to `target`, vendoring the module tree of `runtime`
/// when the emit is vendored.
///
/// The emit→cargo bridge (design doc H7/H8):
/// assembles the COMPLETE intended project (`build_emit_manifest`) — the
/// vendored runtime tree, `Cargo.toml`, and every backend-emitted file — then
/// [`reconcile_emitted_project`] writes only what changed (content-gated,
/// atomic tmp-then-rename) and deletes anything under the target's `src` the
/// manifest no longer names (manifest-driven prune). On an unchanged rebuild
/// this writes NOTHING; `cargo` therefore sees no mtime churn and does not
/// invalidate its own build cache. This is a pure driver-boundary filesystem
/// operation — no salsa query touches disk (INV-1).
///
/// Under a static plan (see `docs/architecture/static-compilation.md`) the
/// intended project additionally gets the planned allocator feature spliced
/// into `Cargo.toml` and a generated `.cargo/config.toml` — and an
/// non-`Web` shape is refused BEFORE any file is written (a webview app
/// links the system webview; a "static" artifact would be a lie). A
/// non-static build removes a stale generated config so `+crt-static` can
/// never leak from an earlier static build into later ones.
///
/// Returns the claimed target, the only source of a writable in-output
/// build-cache root. An area target is claimed with its root's disjointness
/// from the project proven again; a claimed target is proven still the
/// directory it claimed.
///
/// A native development emit's `src/main.rs` carries the development marker
/// as it is written ([`crate::run_sandbox::EmitFloor`]), so every binary a
/// dev-intent path links names its posture, whichever cargo step builds it.
///
/// `placement` is where the manifest names the runtime crate: a
/// [`RuntimeDepPlacement::Shared`] runtime is not bundled beside the crate. It
/// must be the one the emit's settings carried ([`written_placement`]), so the
/// manifest and the files written agree.
///
/// [`RuntimeDepPlacement::Shared`]: ipe_backend_rust::RuntimeDepPlacement::Shared
///
/// The crate resolves its project's Rust toolchain wherever it is written
/// ([`pin_crate_toolchain`]), so every cargo and `rustc` step run in it uses
/// the compiler an in-project build uses.
///
/// # Errors
/// [`CliError::Io`] on any filesystem failure; [`CliError::StaticRefusal`]
/// for a webview shape under a static plan; [`CliError::Pipeline`] on a
/// backend-invariant breach (manifest anchor drift);
/// [`CliError::OutputRefused`] when the target cannot be claimed or was
/// replaced since it was claimed; [`CliError::Usage`] when a native
/// development emit has no `src/main.rs` or no `fn main` anchor;
/// [`CliError::ToolchainBelowFloor`] when the project's toolchain cannot be
/// carried to the crate.
pub fn write_emitted_project(
    emitted: &ipe_backend::EmittedProject,
    target: &EmitTarget,
    runtime: &RuntimeSource,
    static_plan: Option<&ipe_backend_rust::static_build::StaticPlan>,
    tree_shake_vendored: bool,
    floor: crate::run_sandbox::EmitFloor,
    placement: &ipe_backend_rust::RuntimeDepPlacement,
) -> Result<EmittedCrate, CliError> {
    use ipe_backend_rust::static_build;

    let role = target.bundle_role();
    let mut manifest = build_emit_manifest(emitted, runtime, tree_shake_vendored, role, placement)?;
    match floor {
        crate::run_sandbox::EmitFloor::DevelopmentMarker => {
            let main_rs = manifest
                .get_mut(Path::new("src/main.rs"))
                .ok_or_else(|| CliError::Usage(crate::text::msg::run_main_anchor_absent()))?;
            *main_rs = crate::run_sandbox::embed_floor_text(
                main_rs,
                &crate::run_sandbox::dev_floor_marker_source(),
            )?;
        }
        crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild
        | crate::run_sandbox::EmitFloor::NoNativeBinary => {}
    }
    if let Some(plan) = static_plan {
        // The webview-under-static refusal reads the backend's typed
        // `uses_webview` signal (set from the resolved runtime/host), never a
        // re-parse of the emitted `cargo_toml` default-feature list.
        if emitted.uses_webview {
            return Err(CliError::StaticRefusal(build_plan::Refusal::WebviewStatic));
        }
        let cargo_toml = static_build::staticize_manifest(&emitted.cargo_toml, plan.allocator())
            .map_err(backend_invariant_err)?;
        manifest.insert(PathBuf::from("Cargo.toml"), cargo_toml);
        manifest.insert(
            PathBuf::from(".cargo/config.toml"),
            static_build::cargo_config(plan),
        );
    }
    let assets = asset_manifest(emitted, &manifest)?;
    // The reconcile below prunes and overwrites, so it runs only in a directory
    // proven ipe-owned and disjoint from the project.
    let crate_dir = target.claim()?;
    pin_crate_toolchain(target, &crate_dir, &mut manifest)?;
    reconcile_emitted_project(&manifest, &assets, &crate_dir, role)?;
    if static_plan.is_none() {
        remove_stale_static_config(&crate_dir)?;
    }
    Ok(EmittedCrate {
        dir: crate_dir,
        floor,
        shared_runtime: matches!(placement, ipe_backend_rust::RuntimeDepPlacement::Shared(_)),
    })
}

/// An emitted crate together with the floor line [`write_emitted_project`]
/// wrote into it.
///
/// Only [`write_emitted_project`] builds one, so the floor a cargo step reads
/// here is the floor the crate's `src/main.rs` carries — never a claim a
/// caller restates.
#[derive(Debug)]
pub struct EmittedCrate {
    dir: OwnedDir,
    floor: crate::run_sandbox::EmitFloor,
    shared_runtime: bool,
}

impl EmittedCrate {
    /// The claimed directory the crate was written into.
    #[must_use]
    pub const fn dir(&self) -> &OwnedDir {
        &self.dir
    }

    /// The crate directory's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The floor line written into the crate.
    #[must_use]
    pub const fn floor(&self) -> crate::run_sandbox::EmitFloor {
        self.floor
    }

    /// Whether the crate links a runtime crate other builds share.
    #[must_use]
    pub const fn links_shared_runtime(&self) -> bool {
        self.shared_runtime
    }

    /// Give up the floor witness, keeping only the claimed directory.
    #[must_use]
    pub fn into_dir(self) -> OwnedDir {
        self.dir
    }

    /// The crate as one carrying the development marker.
    ///
    /// # Errors
    /// [`CliError::Pipeline`] (an internal bug) when the crate was written
    /// with any other floor line.
    pub fn dev_marked(&self) -> Result<DevMarkedCrate<'_>, CliError> {
        match self.floor {
            crate::run_sandbox::EmitFloor::DevelopmentMarker => {
                Ok(DevMarkedCrate { dir: &self.dir })
            }
            floor @ (crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild
            | crate::run_sandbox::EmitFloor::NoNativeBinary) => Err(floor_mismatch_bug(
                "ipe_cli::EmittedCrate::dev_marked",
                format!("a development cargo step was handed a crate emitted with {floor:?}"),
            )),
        }
    }

    /// A witness over an already-written directory, for unit tests that
    /// stage a crate by hand.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn assume_written(
        dir: OwnedDir,
        floor: crate::run_sandbox::EmitFloor,
    ) -> Self {
        Self {
            dir,
            floor,
            shared_runtime: false,
        }
    }
}

/// A crate directory proven to carry the development marker: the only crate
/// a development cargo step outside the floored build may compile.
#[derive(Clone, Copy, Debug)]
pub struct DevMarkedCrate<'a> {
    dir: &'a OwnedDir,
}

impl<'a> DevMarkedCrate<'a> {
    /// The crate directory's path.
    #[must_use]
    pub fn path(self) -> &'a Path {
        self.dir.path()
    }

    /// The claimed directory the crate was written into.
    #[must_use]
    pub const fn dir(self) -> &'a OwnedDir {
        self.dir
    }

    /// A witness over a hand-staged claimed directory, for unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn assume(dir: &'a OwnedDir) -> Self {
        Self { dir }
    }
}

/// The internal-bug error for a cargo step handed a crate whose written floor
/// is not the one the step's build needs.
pub fn floor_mismatch_bug(where_: &'static str, detail: String) -> CliError {
    CliError::Pipeline {
        file: PathBuf::from("src/main.rs"),
        src: String::new(),
        diag: Box::new(Diagnostic::CompilerBug { where_, detail }),
    }
}

/// Map a backend-invariant [`Diagnostic`] (a `CompilerBug` from manifest
/// surgery — no owning source file) onto the pipeline error channel, blamed
/// on the emitted manifest.
pub fn backend_invariant_err(diag: Diagnostic) -> CliError {
    CliError::Pipeline {
        file: PathBuf::from("Cargo.toml"),
        src: String::new(),
        diag: Box::new(diag),
    }
}

/// Make the crate in `crate_dir` resolve its project's Rust toolchain.
///
/// `rustup` picks the compiler from the directory a cargo step runs in, so a
/// crate written outside its project (a scratch crate in the temp directory,
/// an `--out` elsewhere) would build with another directory's toolchain, or
/// the default. [`crate::toolchain::CrateToolchain::decide`] is the one
/// decision: when the crate needs the project's toolchain file, its rewritten
/// copy joins `manifest`; otherwise any copy an earlier build left is
/// removed. A legacy `rust-toolchain` in the crate is always removed, since
/// `rustup` would read it before the written file.
///
/// A gate's crate carries no toolchain file and is refused under a foreign
/// one ([`crate::toolchain::CrateToolchain::require_operator`]); a tree ipe
/// hands over unbuilt is left untouched.
///
/// # Errors
/// [`CliError::ToolchainBelowFloor`] when the decision refuses (an unreadable
/// or malformed project toolchain file, a foreign one above the crate);
/// [`CliError::OutputRefused`] for a symlink where a stale file is removed;
/// [`CliError::Io`] on a filesystem failure.
fn pin_crate_toolchain(
    target: &EmitTarget,
    crate_dir: &OwnedDir,
    manifest: &mut BTreeMap<PathBuf, String>,
) -> Result<(), CliError> {
    use crate::output_dir::ToolchainOwner;
    use crate::toolchain::{
        CRATE_TOOLCHAIN_FILE, CrateToolchain, FloorReading, LEGACY_TOOLCHAIN_FILE, PINNED_RELEASE,
        RustcUnresolved, ToolchainFloorRefusal,
    };

    let refused = |why: RustcUnresolved| ToolchainFloorRefusal {
        required: PINNED_RELEASE,
        found: FloorReading::Unresolved(why),
    };
    let decided = match target.toolchain_owner() {
        ToolchainOwner::Unbuilt => return Ok(()),
        ToolchainOwner::Operator => {
            CrateToolchain::require_operator(crate_dir.path()).map_err(refused)?;
            CrateToolchain::Inherit
        }
        ToolchainOwner::Project(project) => {
            CrateToolchain::decide(project.toolchain_anchor(), crate_dir.path()).map_err(refused)?
        }
    };
    crate_dir
        .path_to(Path::new(LEGACY_TOOLCHAIN_FILE))?
        .remove()?;
    match decided {
        CrateToolchain::Pinned(pin) => {
            manifest.insert(PathBuf::from(CRATE_TOOLCHAIN_FILE), pin.into_text());
        }
        CrateToolchain::Inherit => {
            manifest.remove(Path::new(CRATE_TOOLCHAIN_FILE));
            crate_dir
                .path_to(Path::new(CRATE_TOOLCHAIN_FILE))?
                .remove()?;
        }
    }
    Ok(())
}

/// Remove a stale generated `.cargo/config.toml` from the emitted crate.
///
/// Only a generated one goes: the file is deleted solely when it starts with
/// [`ipe_backend_rust::static_build::CARGO_CONFIG_MARKER`]. Needed because the
/// reconciler's prune pass is scoped to `src/` and cannot own root-level files.
///
/// # Errors
/// [`CliError::OutputRefused`] for a symlink on the way; [`CliError::Io`] on a
/// filesystem failure.
pub fn remove_stale_static_config(crate_dir: &OwnedDir) -> Result<(), CliError> {
    let config = crate_dir.path_to(Path::new(".cargo").join("config.toml"))?;
    let path = config.path();
    match fs::read_to_string(&path) {
        Ok(text) if text.starts_with(ipe_backend_rust::static_build::CARGO_CONFIG_MARKER) => {
            config.remove()
        }
        _ => Ok(()),
    }
}

/// Assemble the complete intended on-disk project, relative to `out_dir`.
///
/// Every path this build produces, mapped to its exact text.
///
/// Every file this driver ever writes is UTF-8 Rust/TOML source, so `String`
/// (not raw bytes) is the honest content type (see
/// [`reconcile_emitted_project`]).
///
/// Three sources, in the same precedence `write_emitted_project` has always
/// used ("vendor first, emit second" — the backend's trimmed
/// `ipe_runtime/mod.rs` / `config.rs` must win over the fuller copies from
/// the source tree):
///   1. The vendored runtime module tree ([`RuntimeSource::module_tree`],
///      under `src/ipe_runtime/`) — captured at the driver boundary, never
///      inside a salsa-tracked query. For the dependency model this step is
///      replaced by bundling the resolved runtime crate
///      ([`RuntimeSource::bundled`]) under `ipe_runtime_dep/` so the relative
///      path dep in the emitted `Cargo.toml` is always satisfied.
///   2. `Cargo.toml` at the project root.
///   3. Every backend-emitted file (`emitted.files`; each key is already a
///      validated [`ipe_backend::RelPath`] — relative and `..`-free — so no
///      entry here can escape `out_dir`).
///
/// # Errors
/// The refusals of [`RuntimeSource::module_tree`] and, for an eject, of
/// [`collect_reachable_runtime_text`] for a vendored emit, and of
/// [`RuntimeSource::bundled`] for a linked one bundled beside the crate.
pub fn build_emit_manifest(
    emitted: &ipe_backend::EmittedProject,
    runtime: &RuntimeSource,
    tree_shake_vendored: bool,
    role: runtime_embed::BundleRole,
    placement: &ipe_backend_rust::RuntimeDepPlacement,
) -> Result<BTreeMap<PathBuf, String>, CliError> {
    let mut manifest = BTreeMap::new();
    // The emit shape is self-describing: a vendored emit always writes
    // `src/ipe_runtime/mod.rs`; the dep-model emit never does. Use this to
    // branch between the two materialization strategies.
    let vendored = emitted
        .files
        .iter()
        .any(|(rel, _)| rel.as_str() == "src/ipe_runtime/mod.rs");
    if vendored {
        // Vendored model: copy the runtime source tree into `src/ipe_runtime/`.
        let tree = runtime.module_tree()?;
        let prefix = Path::new("src/ipe_runtime");
        if tree_shake_vendored {
            // Eject shape: vendor only the runtime source the program reaches.
            // A source file no reached `mod` declaration names is one rustc
            // never reads, so omitting it is behaviour-preserving and shrinks
            // the shippable, auditable artifact.
            let overlay: BTreeMap<PathBuf, &str> = emitted
                .files
                .iter()
                .filter_map(|(rel, text)| {
                    Path::new(rel.as_str())
                        .strip_prefix(prefix)
                        .ok()
                        .map(|under| (under.to_path_buf(), text.as_str()))
                })
                .collect();
            collect_reachable_runtime_text(&tree, prefix, &overlay, &mut manifest)?;
        } else {
            for (rel, text) in tree.files() {
                manifest.insert(prefix.join(rel), text.clone());
            }
        }
    } else {
        // Dependency model: the emitted `Cargo.toml` declares the runtime via
        // a relative path dep (`path = "ipe_runtime_dep"`). Bundle the resolved
        // runtime crate — the embedded copy, or an override's captured tree —
        // under that directory so the dep resolves in any environment without
        // a host-absolute path. Its manifest version carries `role` and the
        // bundle's content digest, so cargo never shares a compiled unit
        // between two bundles that differ. A shared runtime is proven in its
        // own directory ([`placement_under`]) and bundles nothing here.
        match placement {
            ipe_backend_rust::RuntimeDepPlacement::Bundled => {
                let bundled = runtime.bundled(role)?;
                for (rel, text) in bundled.files() {
                    manifest.insert(Path::new(RUNTIME_DEP_DIR).join(rel), text.clone());
                }
            }
            ipe_backend_rust::RuntimeDepPlacement::Shared(_) => {}
        }
    }
    // The tree-shaken shape is the one handed to an owner.
    let cargo_toml = if tree_shake_vendored {
        owner_manifest(&emitted.cargo_toml)
    } else {
        emitted.cargo_toml.clone()
    };
    manifest.insert(PathBuf::from("Cargo.toml"), cargo_toml);
    for (rel, contents) in &emitted.files {
        manifest.insert(PathBuf::from(rel.as_str()), contents.clone());
    }
    refuse_unlexable_rust(&manifest)?;
    Ok(manifest)
}

/// The runtime dependency an emit of `options` into a `role` target names.
///
/// It names the runtime's content and where its crate lives, or `None` for an
/// emit that carries the runtime tree itself. Every build, one-shot or
/// watched, derives it here, so they name one runtime at one path.
///
/// # Errors
/// The runtime's bundling errors and the refusals of [`placement_under`].
pub fn linked_runtime_dep(
    runtime: &RuntimeSource,
    role: runtime_embed::BundleRole,
    intent: ipe_backend_rust::BuildIntent,
    options: &BuildOptions,
) -> Result<Option<ipe_backend_rust::RuntimeDep>, CliError> {
    linked_runtime_dep_under(runtime, role, intent, options, || {
        runtime_embed::ipe_home().ok()
    })
}

/// [`linked_runtime_dep`] with the user's `IPE_HOME` read by `home`.
///
/// # Errors
/// As [`linked_runtime_dep`].
pub fn linked_runtime_dep_under(
    runtime: &RuntimeSource,
    role: runtime_embed::BundleRole,
    intent: ipe_backend_rust::BuildIntent,
    options: &BuildOptions,
    home: impl FnOnce() -> Option<PathBuf>,
) -> Result<Option<ipe_backend_rust::RuntimeDep>, CliError> {
    if !options.links_runtime_dependency() {
        return Ok(None);
    }
    let runtime = options.runtime_origin.admitted_runtime(runtime);
    let content = runtime.content_id()?;
    let placement = placement_under(runtime, role, intent, options, home)?;
    Ok(Some(ipe_backend_rust::RuntimeDep { content, placement }))
}

/// The placement the writer is handed for the emit whose settings carried
/// `dep`: a vendored emit names no runtime crate, so nothing is shared.
pub fn written_placement(
    dep: Option<&ipe_backend_rust::RuntimeDep>,
) -> ipe_backend_rust::RuntimeDepPlacement {
    dep.map_or(ipe_backend_rust::RuntimeDepPlacement::Bundled, |dep| {
        dep.placement.clone()
    })
}

/// Whether the emit whose settings carried `dep` links a runtime crate other
/// builds share.
pub const fn links_shared_runtime(dep: Option<&ipe_backend_rust::RuntimeDep>) -> bool {
    matches!(
        dep,
        Some(ipe_backend_rust::RuntimeDep {
            placement: ipe_backend_rust::RuntimeDepPlacement::Shared(_),
            ..
        })
    )
}

/// Where the runtime crate of a linked emit lives, the user's `IPE_HOME` read
/// by `home` only once the shared bundle is proven lexable.
///
/// A development build of the developer's own output directory links the
/// user's shared runtime directory ([`runtime_embed::shared::admits`]), so
/// cargo compiles one runtime per runtime content rather than one per
/// project. Every other emit, and a development build whose shared directory
/// cannot be proven private and exact or whose `IPE_HOME` cannot be named,
/// bundles the runtime beside the crate, which links the same bytes.
///
/// # Errors
/// The refusals of [`RuntimeSource::shared_bundle`], and the lexability
/// refusal of [`refuse_unlexable_rust`] for a shared runtime whose Rust text
/// the lexer refuses, judged before anything is written.
fn placement_under(
    runtime: &RuntimeSource,
    role: runtime_embed::BundleRole,
    intent: ipe_backend_rust::BuildIntent,
    options: &BuildOptions,
    home: impl FnOnce() -> Option<PathBuf>,
) -> Result<ipe_backend_rust::RuntimeDepPlacement, CliError> {
    use ipe_backend_rust::RuntimeDepPlacement;
    if !runtime_embed::shared::admits(options.runtime_origin, intent, role, options.runtime_emit) {
        return Ok(RuntimeDepPlacement::Bundled);
    }
    let bundle = runtime.shared_bundle()?;
    refuse_unlexable_rust(bundle.files())?;
    let Some(home) = home() else {
        return Ok(RuntimeDepPlacement::Bundled);
    };
    Ok(
        runtime_embed::shared::SharedRuntimeDir::prove_or_build(bundle, &home)
            .map_or(RuntimeDepPlacement::Bundled, |dir| {
                RuntimeDepPlacement::Shared(dir.path().clone())
            }),
    )
}

/// Refuse a manifest whose `.rs` text holds a character the Rust lexer refuses raw.
///
/// The scan covers the FINAL manifest — vendored runtime, backend emit, post-emit
/// injections and a cache-deserialized project alike — so no text reaches
/// `cargo` that would make it fail a program `ipe` accepted. The detail names the
/// file, byte offset and code point through the hazard's own rendering, never the
/// raw character.
///
/// # Errors
/// [`CliError::Pipeline`] carrying [`Diagnostic::CompilerBug`] on the first hit.
fn refuse_unlexable_rust(manifest: &BTreeMap<PathBuf, String>) -> Result<(), CliError> {
    let hit = manifest
        .iter()
        .filter(|(path, _)| {
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        })
        .find_map(|(path, text)| ipe_intern::find_lexer_hazard(text).map(|hazard| (path, hazard)));
    hit.map_or(Ok(()), |(path, hazard)| {
        let shown = path.to_string_lossy();
        Err(CliError::Pipeline {
            file: path.clone(),
            src: String::new(),
            diag: Box::new(Diagnostic::CompilerBug {
                where_: ipe_intern::EMIT_LEXABLE,
                detail: format!(
                    "emitted {shown:?} holds {hazard}, which the Rust lexer refuses raw"
                ),
            }),
        })
    })
}

/// Vendor exactly the runtime source files the emitted `mod.rs` reaches.
///
/// The reached set is the fixpoint of "a reached file reaches every file a
/// `mod` declaration in it resolves to", resolved with rustc's rules: a plain
/// `mod y;` names `y.rs` or `y/mod.rs` under the declaring file's module
/// directory (its own directory for a `mod.rs` or a `#[path]`-loaded file,
/// `<dir>/<stem>/` for any other file), nested under each enclosing inline
/// `mod x { … }`; a `#[path = "p"]` declaration names `p` relative to the
/// declaring file's directory (or to the module directory inside an inline
/// block). Every reached file's text comes from `overlay` (the emitted files
/// under `dst_prefix`, keyed relative to it) when the emit writes it, else from
/// `tree`, and is scanned in turn.
///
/// Every `include!`-family literal a reached file names outside test-only code
/// (see [`scan_module`]) is vendored too, resolved against the including file's
/// directory as rustc does: an asset a module embeds (`client.js`) is a file
/// the compiled crate reads, wherever in the tree it sits. Beside these, the
/// whole module directory of every reached file other than the root is copied:
/// it can only add a file.
///
/// `mod.rs` is the root and is read from `overlay`; the caller's
/// `emitted.files` pass writes it, so it is never copied from `tree`.
///
/// # Errors
/// [`CliError::Pipeline`] carrying [`Diagnostic::CompilerBug`] when `overlay`
/// holds no `mod.rs`, a reached file is not one [`scan_module`] reads, a
/// declaration or a production include resolves to no file in `tree` or
/// `overlay`, a `#[path]` literal is absolute or leaves its base directory, or
/// an include literal leaves the tree: the ejected crate would not build, so
/// the eject is refused rather than shipped.
pub fn collect_reachable_runtime_text(
    tree: &RuntimeModuleTree,
    dst_prefix: &Path,
    overlay: &BTreeMap<PathBuf, &str>,
    manifest: &mut BTreeMap<PathBuf, String>,
) -> Result<(), CliError> {
    let refuse = |rel: &Path, detail: String| CliError::Pipeline {
        file: dst_prefix.join(rel),
        src: String::new(),
        diag: Box::new(Diagnostic::CompilerBug {
            where_: "ipe::driver::build_pipeline::collect_reachable_runtime_text",
            detail,
        }),
    };
    let root = ReachedModule {
        rel: PathBuf::from("mod.rs"),
        owns_parent_dir: true,
        test_only: false,
    };
    let exists = |p: &Path| tree.files().contains_key(p) || overlay.contains_key(p);
    let mut seen = BTreeSet::from([root.clone()]);
    let mut work = vec![root];
    let mut included = BTreeSet::new();
    while let Some(module) = work.pop() {
        let text = overlay
            .get(&module.rel)
            .copied()
            .or_else(|| tree.files().get(&module.rel).map(String::as_str))
            .ok_or_else(|| refuse(&module.rel, "the reached module has no source".to_owned()))?;
        let scan = scan_module(text).map_err(|why| refuse(&module.rel, why.to_string()))?;
        if !module.test_only {
            for literal in &scan.includes {
                let target = include_target(&module.parent_dir(), literal)
                    .map_err(|why| refuse(&module.rel, why.to_string()))?;
                if !exists(&target) {
                    let why = ModScanRefusal::NoSourceFile {
                        decl: format!("include!({literal:?})"),
                        looked_for: vec![target],
                    };
                    return Err(refuse(&module.rel, why.to_string()));
                }
                included.insert(target);
            }
        }
        for decl in &scan.decls {
            let targets = module
                .resolve(decl, &exists)
                .map_err(|why| refuse(&module.rel, why.to_string()))?;
            for target in targets {
                if seen.insert(target.clone()) {
                    work.push(target);
                }
            }
        }
    }
    for module in &seen {
        let owned_dir = module.child_dir();
        for (rel, text) in tree.files() {
            let in_owned_dir =
                owned_dir.components().next().is_some() && rel.starts_with(&owned_dir);
            if (rel == &module.rel && rel != Path::new("mod.rs")) || in_owned_dir {
                manifest.insert(dst_prefix.join(rel), text.clone());
            }
        }
    }
    for rel in &included {
        if let Some(text) = tree.files().get(rel) {
            manifest.insert(dst_prefix.join(rel), text.clone());
        }
    }
    Ok(())
}

/// A runtime source file the vendored closure reached, and how rustc reads it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ReachedModule {
    /// The file, relative to the runtime module root.
    rel: PathBuf,
    /// Whether the file's child modules live in its own directory.
    ///
    /// True for a `mod.rs`, the root, or a `#[path]`-loaded file; any other
    /// `x.rs` owns `x/`.
    owns_parent_dir: bool,
    /// Whether rustc compiles the file only under `cfg(test)`, so no build
    /// reads its includes.
    test_only: bool,
}

impl ReachedModule {
    /// The file's directory.
    fn parent_dir(&self) -> PathBuf {
        self.rel
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf)
    }

    /// The directory the file's plain child `mod` declarations resolve under.
    fn child_dir(&self) -> PathBuf {
        let parent = self.parent_dir();
        match self.rel.file_stem() {
            Some(stem)
                if !self.owns_parent_dir
                    && self.rel.file_name() != Some(std::ffi::OsStr::new("mod.rs")) =>
            {
                parent.join(stem)
            }
            _ => parent,
        }
    }

    /// The files `decl`, declared in this file, resolves to under rustc's rules.
    ///
    /// # Errors
    /// [`ModScanRefusal::PathNotRelative`] for a `#[path]` literal that is not a
    /// plain relative path; [`ModScanRefusal::NoSourceFile`] when the
    /// declaration names no file `exists` admits.
    fn resolve(
        &self,
        decl: &ModDecl,
        exists: &impl Fn(&Path) -> bool,
    ) -> Result<Vec<Self>, ModScanRefusal> {
        let test_only = self.test_only || decl.test_only;
        let mut inline_dir = self.child_dir();
        for name in &decl.inline {
            inline_dir.push(name);
        }
        let Some(literal) = &decl.path_attr else {
            let candidates = [
                Self {
                    rel: inline_dir.join(format!("{}.rs", decl.name)),
                    owns_parent_dir: false,
                    test_only,
                },
                Self {
                    rel: inline_dir.join(&decl.name).join("mod.rs"),
                    owns_parent_dir: true,
                    test_only,
                },
            ];
            let found: Vec<Self> = candidates
                .iter()
                .filter(|m| exists(&m.rel))
                .cloned()
                .collect();
            return if found.is_empty() {
                Err(ModScanRefusal::NoSourceFile {
                    decl: format!("mod {};", decl.name),
                    looked_for: candidates.into_iter().map(|m| m.rel).collect(),
                })
            } else {
                Ok(found)
            };
        };
        let base = if decl.inline.is_empty() {
            self.parent_dir()
        } else {
            inline_dir
        };
        let rel = base.join(relative_path_literal(literal)?);
        if exists(&rel) {
            Ok(vec![Self {
                rel,
                owns_parent_dir: true,
                test_only,
            }])
        } else {
            Err(ModScanRefusal::NoSourceFile {
                decl: format!("#[path = {literal:?}] mod {};", decl.name),
                looked_for: vec![rel],
            })
        }
    }
}

/// The plain relative path a `#[path]` literal spells, segment by segment.
///
/// # Errors
/// [`ModScanRefusal::PathNotRelative`] for an empty literal, an absolute one, a
/// Windows drive or separator, or any empty, `.` or `..` segment: the target
/// must stay inside the vendored tree, spelled one way on every host.
fn relative_path_literal(literal: &str) -> Result<PathBuf, ModScanRefusal> {
    let mut path = PathBuf::new();
    for segment in literal.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains(['\\', ':'])
        {
            return Err(ModScanRefusal::PathNotRelative(literal.to_owned()));
        }
        path.push(segment);
    }
    Ok(path)
}

/// The tree-relative file an include literal names from the directory `dir`.
///
/// rustc resolves the literal against the including file's directory: a `..`
/// segment climbs one directory, a `.` segment stays.
///
/// # Errors
/// [`ModScanRefusal::IncludeLeavesTree`] for an empty or absolute literal, a
/// Windows drive or separator, an empty segment, or a `..` above the tree's
/// root: the target must be a tree file, spelled one way on every host.
fn include_target(dir: &Path, literal: &str) -> Result<PathBuf, ModScanRefusal> {
    let leaves = || ModScanRefusal::IncludeLeavesTree(literal.to_owned());
    let mut segments: Vec<&str> = dir
        .iter()
        .map(|part| part.to_str().ok_or_else(leaves))
        .collect::<Result<_, _>>()?;
    for segment in literal.split('/') {
        match segment {
            "" => return Err(leaves()),
            "." => {}
            ".." => {
                segments.pop().ok_or_else(leaves)?;
            }
            _ if segment.contains(['\\', ':']) => return Err(leaves()),
            _ => segments.push(segment),
        }
    }
    if segments.is_empty() {
        return Err(leaves());
    }
    Ok(segments.iter().collect())
}

/// One out-of-line `mod NAME;` declaration of a Rust source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDecl {
    /// The module's name, a raw identifier's `r#` dropped.
    pub name: String,
    /// The enclosing inline `mod x { … }` blocks, outermost first.
    pub inline: Vec<String>,
    /// The literal of the declaration's `#[path = "…"]` attribute.
    pub path_attr: Option<String>,
    /// Whether the declaration sits under a `cfg` that holds only in tests.
    pub test_only: bool,
}

/// What a Rust source file reaches beyond itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleScan {
    /// Every out-of-line `mod` declaration, in source order.
    pub decls: Vec<ModDecl>,
    /// The literal of every `include_str!` and `include_bytes!` outside
    /// test-only code, in source order.
    pub includes: Vec<String>,
}

/// Why the vendored module closure refused a runtime source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModScanRefusal {
    /// A string, character or comment the file never closes.
    Unterminated(&'static str),
    /// A `}` with no open `{`, or a `{` never closed.
    UnbalancedBraces,
    /// A `mod` keyword not followed by `NAME;` or `NAME {`.
    UnreadableMod,
    /// A `path` attribute other than `#[path = "<literal>"]`.
    UnreadablePathAttr,
    /// A `#[path]` attribute on an inline module block.
    PathOnInlineModule(String),
    /// An out-of-line `mod NAME;` inside a block that is not a module.
    ModOutsideModuleScope(String),
    /// A `#[path]` literal that is not a plain relative path inside the tree.
    PathNotRelative(String),
    /// An `include!`-family call outside test-only code that is not
    /// `include_str!` or `include_bytes!` of one plain string literal.
    UnreadableInclude(String),
    /// An include literal that names no file inside the tree.
    IncludeLeavesTree(String),
    /// A declaration whose every candidate file is absent from the tree.
    NoSourceFile {
        /// The declaration, as written.
        decl: String,
        /// Every file rustc would read for it.
        looked_for: Vec<PathBuf>,
    },
}

impl std::fmt::Display for ModScanRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unterminated(what) => write!(f, "an unterminated {what}"),
            Self::UnbalancedBraces => f.write_str("unbalanced braces"),
            Self::UnreadableMod => f.write_str("a `mod` that is not `mod NAME;` or `mod NAME {`"),
            Self::UnreadablePathAttr => {
                f.write_str("a `path` attribute that is not `#[path = \"<literal>\"]`")
            }
            Self::PathOnInlineModule(name) => {
                write!(f, "a `#[path]` attribute on the inline module `{name}`")
            }
            Self::ModOutsideModuleScope(name) => {
                write!(f, "`mod {name};` inside a block that is not a module")
            }
            Self::PathNotRelative(literal) => write!(
                f,
                "`#[path = {literal:?}]` is not a plain relative path inside the runtime tree"
            ),
            Self::UnreadableInclude(name) => write!(
                f,
                "a `{name}!` outside test-only code that is not `include_str!` or \
                 `include_bytes!` of one plain string literal"
            ),
            Self::IncludeLeavesTree(literal) => write!(
                f,
                "the include literal {literal:?} names no file inside the runtime tree"
            ),
            Self::NoSourceFile { decl, looked_for } => write!(
                f,
                "`{decl}` names {looked_for:?}, none of which is in the runtime tree"
            ),
        }
    }
}

/// One Rust token, as far as module declarations need.
///
/// Comments, whitespace, lifetimes, numbers and character literals are dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ModTok {
    /// An identifier or keyword; a raw identifier keeps its `r#`.
    Ident(String),
    /// A string literal: its value when it holds no escape, else `None`.
    Str(Option<String>),
    /// Any other single character.
    Punct(char),
}

/// Every out-of-line `mod` declaration and production include of a Rust file.
///
/// The file is read by Rust's own lexical grammar: comments, string literals
/// (raw and byte forms included) and character literals never hide or forge a
/// declaration. A declaration nested in inline `mod x { … }` blocks records
/// them; `#[cfg]`-gated declarations are all kept, so the reached set is the
/// union over every feature set.
///
/// Code is test-only when an outer `#[cfg(test)]` or `#[cfg(all(…, test, …))]`
/// gates its item or an enclosing block. That gate is read only in those two
/// spellings and is dropped at the next `;`, `,`, `{` or `}`, so a misread
/// can only count test code as production, never the reverse. An include in
/// test-only code is never read by a build and is not recorded.
///
/// # Errors
/// [`ModScanRefusal`] for a file this reader cannot resolve exactly: an
/// unterminated literal or comment, unbalanced braces, a `mod` of another
/// shape, a `path` attribute other than `#[path = "<literal>"]`, a `#[path]`
/// on an inline module, an out-of-line `mod` inside a non-module block, or a
/// production `include!`-family call other than `include_str!`/`include_bytes!`
/// of one plain string literal.
pub fn scan_module(text: &str) -> Result<ModuleScan, ModScanRefusal> {
    let toks = mod_tokens(text)?;
    let mut scan = ModuleScan::default();
    let mut blocks: Vec<Block> = Vec::new();
    let mut pending_path: Option<String> = None;
    let mut pending_test = false;
    let mut at = 0;
    while let Some(tok) = toks.get(at) {
        at += 1;
        let in_test = pending_test || blocks.iter().any(|block| block.test_only);
        match tok {
            ModTok::Punct('#') => match read_attribute(&toks, &mut at)? {
                Attr::Path(literal) => pending_path = Some(literal),
                Attr::TestOnly => pending_test = true,
                Attr::Other => {}
            },
            ModTok::Ident(word) if word == "mod" => {
                let Some(ModTok::Ident(name)) = toks.get(at) else {
                    return Err(ModScanRefusal::UnreadableMod);
                };
                let name = name.strip_prefix("r#").unwrap_or(name).to_owned();
                match toks.get(at + 1) {
                    Some(ModTok::Punct(';')) => {
                        if blocks.iter().any(|block| block.module.is_none()) {
                            return Err(ModScanRefusal::ModOutsideModuleScope(name));
                        }
                        scan.decls.push(ModDecl {
                            name,
                            inline: blocks.iter().filter_map(|b| b.module.clone()).collect(),
                            path_attr: pending_path.take(),
                            test_only: in_test,
                        });
                    }
                    Some(ModTok::Punct('{')) => {
                        if pending_path.is_some() {
                            return Err(ModScanRefusal::PathOnInlineModule(name));
                        }
                        blocks.push(Block {
                            module: Some(name),
                            test_only: in_test,
                        });
                    }
                    _ => return Err(ModScanRefusal::UnreadableMod),
                }
                pending_test = false;
                at += 2;
            }
            ModTok::Ident(word)
                if matches!(word.as_str(), "include" | "include_str" | "include_bytes")
                    && toks.get(at) == Some(&ModTok::Punct('!')) =>
            {
                if !in_test {
                    let literal = match (word.as_str(), toks.get(at + 1..at + 4)) {
                        (
                            "include_str" | "include_bytes",
                            Some(
                                [
                                    ModTok::Punct(open),
                                    ModTok::Str(Some(literal)),
                                    ModTok::Punct(close),
                                ],
                            ),
                        ) if matches!((open, close), ('(', ')') | ('[', ']') | ('{', '}')) => {
                            literal.clone()
                        }
                        _ => return Err(ModScanRefusal::UnreadableInclude(word.clone())),
                    };
                    scan.includes.push(literal);
                }
            }
            ModTok::Punct('{') => {
                blocks.push(Block {
                    module: None,
                    test_only: in_test,
                });
                pending_path = None;
                pending_test = false;
            }
            ModTok::Punct('}') => {
                blocks.pop().ok_or(ModScanRefusal::UnbalancedBraces)?;
                pending_path = None;
                pending_test = false;
            }
            ModTok::Punct(';') => {
                pending_path = None;
                pending_test = false;
            }
            ModTok::Punct(',') => pending_test = false,
            _ => {}
        }
    }
    if blocks.is_empty() {
        Ok(scan)
    } else {
        Err(ModScanRefusal::UnbalancedBraces)
    }
}

/// One open `{` of a Rust source file.
struct Block {
    /// The module name of an inline `mod NAME {`, `None` for any other block.
    module: Option<String>,
    /// Whether the block is test-only code.
    test_only: bool,
}

/// What an attribute tells the module scan.
enum Attr {
    /// `#[path = "<literal>"]`.
    Path(String),
    /// `#[cfg(test)]` or `#[cfg(all(…, test, …))]`.
    TestOnly,
    /// Any other attribute, or a bare `#`.
    Other,
}

/// Read the attribute whose `#` sits just before `at`.
///
/// On an attribute, `at` advances past its closing `]`.
///
/// # Errors
/// [`ModScanRefusal::UnreadablePathAttr`] for any other attribute holding
/// `path =` (an inner `#![path]`, a `cfg_attr(…, path = …)`, an escaped
/// literal); [`ModScanRefusal::Unterminated`] for an attribute never closed.
fn read_attribute(toks: &[ModTok], at: &mut usize) -> Result<Attr, ModScanRefusal> {
    let inner = toks.get(*at) == Some(&ModTok::Punct('!'));
    let open = *at + usize::from(inner);
    if toks.get(open) != Some(&ModTok::Punct('[')) {
        return Ok(Attr::Other);
    }
    let mut depth = 0_usize;
    let mut end = open;
    loop {
        match toks.get(end) {
            Some(ModTok::Punct('[')) => depth += 1,
            Some(ModTok::Punct(']')) => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            Some(_) => {}
            None => return Err(ModScanRefusal::Unterminated("attribute")),
        }
        end += 1;
    }
    let body = toks.get(open + 1..end).unwrap_or_default();
    *at = end + 1;
    let names_path = body
        .windows(2)
        .any(|pair| matches!(pair, [ModTok::Ident(word), ModTok::Punct('=')] if word == "path"));
    if !names_path {
        return Ok(if !inner && cfg_holds_only_in_tests(body) {
            Attr::TestOnly
        } else {
            Attr::Other
        });
    }
    match body {
        [
            ModTok::Ident(word),
            ModTok::Punct('='),
            ModTok::Str(Some(literal)),
        ] if word == "path" && !inner => Ok(Attr::Path(literal.clone())),
        _ => Err(ModScanRefusal::UnreadablePathAttr),
    }
}

/// Whether the attribute body is `cfg(test)` or `cfg(all(…, test, …))`.
///
/// Any other spelling answers `false`, the conservative reading.
fn cfg_holds_only_in_tests(body: &[ModTok]) -> bool {
    let is_test = |pred: &[ModTok]| matches!(pred, [ModTok::Ident(word)] if word == "test");
    let [
        ModTok::Ident(cfg),
        ModTok::Punct('('),
        pred @ ..,
        ModTok::Punct(')'),
    ] = body
    else {
        return false;
    };
    if cfg != "cfg" {
        return false;
    }
    if is_test(pred) {
        return true;
    }
    let [
        ModTok::Ident(all),
        ModTok::Punct('('),
        args @ ..,
        ModTok::Punct(')'),
    ] = pred
    else {
        return false;
    };
    if all != "all" {
        return false;
    }
    let mut depth = 0_usize;
    let mut arg_start = 0_usize;
    for (index, tok) in args.iter().enumerate() {
        match tok {
            ModTok::Punct('(') => depth += 1,
            ModTok::Punct(')') => match depth.checked_sub(1) {
                Some(shallower) => depth = shallower,
                None => return false,
            },
            ModTok::Punct(',') if depth == 0 => {
                if args.get(arg_start..index).is_some_and(is_test) {
                    return true;
                }
                arg_start = index + 1;
            }
            _ => {}
        }
    }
    depth == 0 && args.get(arg_start..).is_some_and(is_test)
}

/// The [`ModTok`] stream of a Rust source file.
///
/// # Errors
/// [`ModScanRefusal::Unterminated`] for a string, character or block comment
/// the file never closes.
pub(super) fn mod_tokens(text: &str) -> Result<Vec<ModTok>, ModScanRefusal> {
    let chars: Vec<char> = text.chars().collect();
    let mut toks = Vec::new();
    let mut at = 0;
    while let Some(&c) = chars.get(at) {
        let next = chars.get(at + 1).copied();
        if c.is_whitespace() {
            at += 1;
        } else if c == '/' && next == Some('/') {
            while chars.get(at).is_some_and(|&c| c != '\n') {
                at += 1;
            }
        } else if c == '/' && next == Some('*') {
            at = skip_block_comment(&chars, at)?;
        } else if c == '"' {
            let (tok, end) = cooked_string(&chars, at + 1)?;
            toks.push(tok);
            at = end;
        } else if c == '\'' {
            at = skip_char_or_lifetime(&chars, at)?;
        } else if c == '_' || c.is_alphabetic() {
            at = ident_or_prefixed_literal(&chars, at, &mut toks)?;
        } else if c.is_ascii_digit() {
            at = skip_number(&chars, at);
        } else {
            toks.push(ModTok::Punct(c));
            at += 1;
        }
    }
    Ok(toks)
}

/// The index just past the number literal starting at `at`.
///
/// A decimal literal takes its fraction (`.` then a digit) and its signed
/// exponent (`1e-3`) as rustc does; `1..2`, `1.max(2)` and `1usize-3` stay a
/// number, then punctuation.
fn skip_number(chars: &[char], at: usize) -> usize {
    let word_end = |from: usize| {
        let mut end = from;
        while chars
            .get(end)
            .is_some_and(|&c| c == '_' || c.is_alphanumeric())
        {
            end += 1;
        }
        end
    };
    let radix = chars.get(at) == Some(&'0') && matches!(chars.get(at + 1), Some('x' | 'o' | 'b'));
    let mut end = word_end(at);
    if radix {
        return end;
    }
    if chars.get(end) == Some(&'.') && chars.get(end + 1).is_some_and(char::is_ascii_digit) {
        end = word_end(end + 1);
    }
    let mantissa_then_e = end.checked_sub(1).is_some_and(|last| {
        chars.get(last).is_some_and(|&c| matches!(c, 'e' | 'E'))
            && chars.get(at..last).is_some_and(|digits| {
                digits
                    .iter()
                    .all(|&c| c.is_ascii_digit() || matches!(c, '_' | '.'))
            })
    });
    if mantissa_then_e
        && matches!(chars.get(end), Some('+' | '-'))
        && chars.get(end + 1).is_some_and(char::is_ascii_digit)
    {
        end = word_end(end + 1);
    }
    end
}

/// The index just past the (nestable) block comment opening at `at`.
fn skip_block_comment(chars: &[char], at: usize) -> Result<usize, ModScanRefusal> {
    let mut depth = 0_usize;
    let mut i = at;
    loop {
        match (chars.get(i), chars.get(i + 1)) {
            (Some('/'), Some('*')) => {
                depth += 1;
                i += 2;
            }
            (Some('*'), Some('/')) => {
                depth = depth.saturating_sub(1);
                i += 2;
                if depth == 0 {
                    return Ok(i);
                }
            }
            (Some(_), _) => i += 1,
            (None, _) => return Err(ModScanRefusal::Unterminated("block comment")),
        }
    }
}

/// The cooked string whose body starts at `at`, and the index past its quote.
fn cooked_string(chars: &[char], at: usize) -> Result<(ModTok, usize), ModScanRefusal> {
    let mut value = String::new();
    let mut escaped = false;
    let mut i = at;
    loop {
        match chars.get(i) {
            Some('"') => {
                let tok = ModTok::Str((!escaped).then_some(value));
                return Ok((tok, i + 1));
            }
            Some('\\') => {
                escaped = true;
                i += 2;
            }
            Some(&c) => {
                value.push(c);
                i += 1;
            }
            None => return Err(ModScanRefusal::Unterminated("string literal")),
        }
    }
}

/// The body end and the index past the raw string whose body starts at `at`.
///
/// `hashes` is the count of `#`s its opening quote follows.
fn raw_string_end(
    chars: &[char],
    at: usize,
    hashes: usize,
) -> Result<(usize, usize), ModScanRefusal> {
    let mut i = at;
    loop {
        match chars.get(i) {
            Some('"') if (1..=hashes).all(|k| chars.get(i + k) == Some(&'#')) => {
                return Ok((i, i + 1 + hashes));
            }
            Some(_) => i += 1,
            None => return Err(ModScanRefusal::Unterminated("raw string literal")),
        }
    }
}

/// The index just past the character literal or lifetime at `at` (a `'`).
fn skip_char_or_lifetime(chars: &[char], at: usize) -> Result<usize, ModScanRefusal> {
    match (chars.get(at + 1), chars.get(at + 2)) {
        (Some('\\'), _) => {
            let mut i = at + 3;
            loop {
                match chars.get(i) {
                    Some('\'') => return Ok(i + 1),
                    Some(_) => i += 1,
                    None => return Err(ModScanRefusal::Unterminated("character literal")),
                }
            }
        }
        (Some(_), Some('\'')) => Ok(at + 3),
        _ => {
            let mut i = at + 1;
            while chars
                .get(i)
                .is_some_and(|&c| c == '_' || c.is_alphanumeric())
            {
                i += 1;
            }
            Ok(i)
        }
    }
}

/// Lex the identifier at `at`, returning the index just past it.
///
/// An `r`/`b`/`br`/`c`/`cr` prefix that opens a string, raw string, raw
/// identifier or byte character lexes that token instead.
fn ident_or_prefixed_literal(
    chars: &[char],
    at: usize,
    toks: &mut Vec<ModTok>,
) -> Result<usize, ModScanRefusal> {
    let mut end = at;
    while chars
        .get(end)
        .is_some_and(|&c| c == '_' || c.is_alphanumeric())
    {
        end += 1;
    }
    let word: String = chars.get(at..end).unwrap_or_default().iter().collect();
    let next = chars.get(end).copied();
    let raw_prefix = matches!(word.as_str(), "r" | "br" | "cr");
    if raw_prefix && matches!(next, Some('"' | '#')) {
        let hashes = chars
            .get(end..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&c| c == '#')
            .count();
        match chars.get(end + hashes) {
            Some('"') => {
                let start = end + hashes + 1;
                let (body_end, close) = raw_string_end(chars, start, hashes)?;
                let body: String = chars
                    .get(start..body_end)
                    .unwrap_or_default()
                    .iter()
                    .collect();
                toks.push(ModTok::Str(Some(body)));
                return Ok(close);
            }
            Some(_) if word == "r" && hashes == 1 => {
                let mut ident_end = end + 1;
                while chars
                    .get(ident_end)
                    .is_some_and(|&c| c == '_' || c.is_alphanumeric())
                {
                    ident_end += 1;
                }
                let ident: String = chars
                    .get(at..ident_end)
                    .unwrap_or_default()
                    .iter()
                    .collect();
                toks.push(ModTok::Ident(ident));
                return Ok(ident_end);
            }
            _ => {}
        }
    }
    if matches!(word.as_str(), "b" | "c") && next == Some('"') {
        let (tok, close) = cooked_string(chars, end + 1)?;
        toks.push(tok);
        return Ok(close);
    }
    if word == "b" && next == Some('\'') {
        return skip_char_or_lifetime(chars, end);
    }
    toks.push(ModTok::Ident(word));
    Ok(end)
}

/// The emitted project's binary files keyed by crate-relative path, beside the
/// text `manifest`.
///
/// # Errors
/// [`CliError::Pipeline`] when an asset's path is also a text file's: the
/// backend never emits both, so one is a backend-invariant breach.
fn asset_manifest<'a>(
    emitted: &'a ipe_backend::EmittedProject,
    manifest: &BTreeMap<PathBuf, String>,
) -> Result<BTreeMap<PathBuf, &'a [u8]>, CliError> {
    let mut assets = BTreeMap::new();
    for (rel, asset) in &emitted.assets {
        let path = PathBuf::from(rel.as_str());
        if manifest.contains_key(&path) {
            return Err(backend_invariant_err(Diagnostic::CompilerBug {
                where_: "ipe::driver::build_pipeline::asset_manifest",
                detail: format!("the emitted asset {} is also a text file", rel.as_str()),
            }));
        }
        assets.insert(path, asset.bytes());
    }
    Ok(assets)
}

/// Reconcile the owned crate directory against the text `manifest` and the
/// binary `assets`.
///
/// Only files whose content differs from what is on disk are written
/// (content-gated, so an unchanged rebuild bumps no mtime and `cargo` keeps its
/// cache), each through [`OwnedPath::write`]'s temp-then-rename. Then every
/// file under `src/` that is NOT a key of either map is deleted
/// (manifest-driven prune: a stale `.rs` from a deleted module cannot survive,
/// and a kept icon is never deleted and rewritten).
///
/// Scope discipline: the prune walk is confined to `src/` and never touches the
/// crate root — `Cargo.lock`, a `target/` build-cache directory, or any other
/// file `cargo` itself manages there. Every path is an [`OwnedPath`], so a
/// symlink planted anywhere in the owned tree is refused, never followed.
///
/// # Errors
/// [`CliError::OutputRefused`] for a symlink on the way; [`CliError::Io`] on
/// any filesystem failure.
pub fn reconcile_emitted_project(
    manifest: &BTreeMap<PathBuf, String>,
    assets: &BTreeMap<PathBuf, &[u8]>,
    crate_dir: &OwnedDir,
    role: runtime_embed::BundleRole,
) -> Result<(), CliError> {
    for (rel, contents) in manifest {
        let target = crate_dir.path_to(rel)?;
        let pinned = match role {
            runtime_embed::BundleRole::Out => false,
            runtime_embed::BundleRole::Scratch => rel.starts_with(RUNTIME_DEP_DIR),
        };
        if pinned {
            target.write_pinned(contents.as_bytes(), crate::output_dir::BUNDLE_MTIME)?;
        } else {
            write_if_changed(&target, contents)?;
        }
    }
    for (rel, bytes) in assets {
        let target = crate_dir.path_to(rel)?;
        if !target.holds(bytes)? {
            target.write(bytes)?;
        }
    }
    prune_orphaned_files(crate_dir, &|rel| {
        manifest.contains_key(rel) || assets.contains_key(rel)
    })
}

/// The directory of an emitted crate the bundled runtime is written under.
const RUNTIME_DEP_DIR: &str = ipe_backend_rust::BUNDLED_RUNTIME_DIR;

/// Write `contents` to `target` only when the existing content differs.
///
/// A differing byte length proves a difference without reading; an equal length
/// falls through to the exact compare, which keeps an identical rewrite a no-op.
///
/// # Errors
/// As [`OwnedPath::write`].
pub fn write_if_changed(target: &OwnedPath, contents: &str) -> Result<(), CliError> {
    if target.holds(contents.as_bytes())? {
        return Ok(());
    }
    target.write(contents.as_bytes())
}

/// Delete every file under the crate's `src/` whose crate-relative path `keep`
/// refuses.
///
/// The walk starts at an [`OwnedPath`] (a symlinked `src/` is refused) and
/// classifies entries without following links, so a symlink inside the tree is
/// removed as the link it is, never traversed. On Unix each level is listed and
/// unlinked through its held handle ([`OwnedPath::prune_files`]), so a level
/// swapped for a link mid-walk is refused, never followed. Directories are kept (empty ones are harmless to `cargo`), which
/// keeps the pass's blast radius minimal.
///
/// # Errors
/// [`CliError::OutputRefused`] when `src/` is a symlink, or with
/// [`OutputRefusal::TooDeep`] when the tree nests deeper than
/// [`MAX_PRUNE_DEPTH`]; [`CliError::Io`] on a filesystem failure.
pub fn prune_orphaned_files(
    crate_dir: &OwnedDir,
    keep: &dyn Fn(&Path) -> bool,
) -> Result<(), CliError> {
    let src = crate_dir.path_to("src")?;
    prune_src(&src, keep, crate_dir)
}

/// Prune `src` through held directory handles.
#[cfg(unix)]
fn prune_src(
    src: &OwnedPath,
    keep: &dyn Fn(&Path) -> bool,
    _crate_dir: &OwnedDir,
) -> Result<(), CliError> {
    src.prune_files(keep, MAX_PRUNE_DEPTH)
}

/// Prune `src` level by level.
#[cfg(not(unix))]
fn prune_src(
    src: &OwnedPath,
    keep: &dyn Fn(&Path) -> bool,
    crate_dir: &OwnedDir,
) -> Result<(), CliError> {
    prune_dir(&src.path(), keep, crate_dir, 0)
}

/// Deepest directory nesting under the crate's `src/` that
/// [`prune_orphaned_files`] descends.
pub const MAX_PRUNE_DEPTH: usize = 128;

/// One level of [`prune_orphaned_files`], at nesting `depth` below `src/`;
/// `dir` was reached without following a link.
#[cfg(not(unix))]
fn prune_dir(
    dir: &Path,
    keep: &dyn Fn(&Path) -> bool,
    crate_dir: &OwnedDir,
    depth: usize,
) -> Result<(), CliError> {
    if depth > MAX_PRUNE_DEPTH {
        return Err(OutputRefusal::TooDeep {
            path: dir.to_path_buf(),
            limit: MAX_PRUNE_DEPTH,
        }
        .into());
    }
    // A directory that is absent, or vanishes before this read (a concurrent
    // external cleanup), trivially has nothing left to prune.
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CliError::io(crate::PathRole::BuildOutput, dir, e)),
    };
    for entry in entries {
        // Likewise: a file this same walk is iterating over can disappear
        // mid-loop (a sibling process finished its OWN rebuild and deleted
        // its temp state). Skip rather than fail — there is nothing left to
        // prune at a path that no longer exists.
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(CliError::io(crate::PathRole::BuildOutput, dir, e)),
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(CliError::io(crate::PathRole::BuildOutput, &path, e)),
        };
        if file_type.is_dir() {
            prune_dir(&path, keep, crate_dir, depth.saturating_add(1))?;
        } else {
            // `path` was built from `dir`, itself a child of the crate
            // directory by construction, so `strip_prefix` fails only when that
            // path is relative and the working directory changed mid-walk.
            let Ok(rel) = path.strip_prefix(crate_dir.path()) else {
                continue;
            };
            // An orphan a concurrent deleter already removed counts as pruned.
            if !keep(rel) {
                crate_dir.unlink(rel)?;
            }
        }
    }
    Ok(())
}

/// Build a multi-module Ipe project rooted at `manifest_path` (`package.ipe`)
/// into a Rust Cargo project under `out_dir`.
///
/// `runtime_dir` names the runtime crate root explicitly, as for [`build`].
///
/// The build pipeline:
/// 1. Parse `package.ipe` to locate the source root.
/// 2. Discover every `*.ipe` file under `src/`.
/// 3. Scan each file for `import` declarations (token-level lexer scan) to
///    build the import graph.
/// 4. Topological sort — fail closed on a cycle (IPE-N0021).
/// 5. Canonicalise each module in dep-first order (IPE-N0020 / N0022 / N0023 /
///    N0024 / N0025 gate).
/// 6. Link (merge) all canonical modules into one.
/// 7. Infer → lower → emit as a single-module program (byte-identical to the
///    single-file pipeline on the entry module).
///
/// # Errors
/// [`CliError::Io`] on any filesystem failure.
/// [`CliError::Pipeline`] carrying the first compiler diagnostic.
/// The refusals of [`RuntimeSource::resolve`] for `runtime_dir`.
pub fn build_project(
    manifest_path: &Path,
    out_dir: &Path,
    runtime_dir: &Path,
) -> Result<(), CliError> {
    build_project_with_options(
        manifest_path,
        out_dir,
        runtime_dir,
        &BuildOptions::from_env()?,
    )
}

/// [`build_project`] with explicit [`BuildOptions`] (the static-plan-aware
/// variant).
///
/// # Errors
/// As [`build_project`], plus [`CliError::StaticRefusal`] when the emitted
/// app shape cannot be static.
pub fn build_project_with_options(
    manifest_path: &Path,
    out_dir: &Path,
    runtime_dir: &Path,
    options: &BuildOptions,
) -> Result<(), CliError> {
    build_project_into(
        manifest_path,
        OutTarget::Path(out_dir),
        runtime_dir,
        options,
        crate::delivery::HostIntent::Served,
    )
    .map(drop)
}

/// [`build_project_with_options`] for the host `host` asks for, into `out`,
/// returning the claimed crate directory.
///
/// # Errors
/// As [`build_project`], plus [`CliError::OutputRefused`] when `out` overlaps
/// the project or its sources, and [`CliError::Usage`] when `host` asks for
/// the webview host but the entry's `main` is not a web program.
pub fn build_project_into(
    manifest_path: &Path,
    out: OutTarget<'_>,
    runtime_dir: &Path,
    options: &BuildOptions,
    host: crate::delivery::HostIntent,
) -> Result<EmittedCrate, CliError> {
    let runtime = RuntimeSource::resolve(
        options.runtime_origin,
        Some(runtime_dir),
        RuntimeRemedy::EnvOnly,
    )?;
    let manifest = project::parse_manifest(manifest_path)?;
    build_parsed_project_into(&manifest, manifest_path, out, &runtime, options, host)
}

/// [`build_project_into`] for a manifest the caller already parsed from
/// `manifest_path`.
///
/// The manifest is not read again, so every setting the caller judged from
/// `manifest` (its consent, its driver, its compile target) is the setting the
/// emit links, even when `package.ipe` changes during the build.
///
/// # Errors
/// As [`build_project_into`].
pub fn build_parsed_project_into(
    manifest: &project::ProjectManifest,
    manifest_path: &Path,
    out: OutTarget<'_>,
    runtime: &RuntimeSource,
    options: &BuildOptions,
    host: crate::delivery::HostIntent,
) -> Result<EmittedCrate, CliError> {
    let (sources, discovered, deps) = super::read_package_modules(manifest)?;
    refuse_debugger_without_runtime_dep(options.debugger, options.runtime_emit)?;
    refuse_webview_off_web(host, manifest, &sources)?;
    let source_set = super::PackageSourceSet::assemble(sources, discovered, Some(manifest), deps)?
        .searched_in(super::manifest_looked_in(manifest));
    build_from_sources_for(
        manifest,
        manifest_path,
        &PackageFrontEnd::cold(source_set),
        out,
        runtime,
        options,
        host,
    )
}

/// Build the project `held` holds into `out`, for the host `host` asks for.
///
/// The program is compiled exactly as `held` read it: its modules, the stdlib
/// closure and the FFI preparation came from one read of the tree its root
/// holds, and its shape is the one that read pinned, so nothing is discovered
/// or read again here and a file swapped after the read is never compiled.
///
/// # Errors
/// [`CliError::Usage`] for a debugger request with no runtime dependency, or
/// for a webview request whose held shape is not a web program;
/// [`CliError::TrustRefused`] for a wrapper crate the held catalog binds by
/// path that is no longer below the held root
/// ([`crate::ffi::hold_wrapper_deps`]); otherwise as [`build_from_sources`].
pub fn build_root_into(
    held: &super::HeldBuild,
    out: OutTarget<'_>,
    runtime: &RuntimeSource,
    options: &BuildOptions,
    host: crate::delivery::HostIntent,
) -> Result<EmittedCrate, CliError> {
    build_held_into(
        held,
        &PackageFrontEnd::cold(held.sources()),
        out,
        runtime,
        options,
        host,
    )
}

/// [`build_root_into`] on `front`, the front end opened over `held`'s sources.
///
/// # Errors
/// As [`build_root_into`].
pub fn build_held_into(
    held: &super::HeldBuild,
    front: &PackageFrontEnd,
    out: OutTarget<'_>,
    runtime: &RuntimeSource,
    options: &BuildOptions,
    host: crate::delivery::HostIntent,
) -> Result<EmittedCrate, CliError> {
    refuse_debugger_without_runtime_dep(options.debugger, options.runtime_emit)?;
    if let crate::delivery::HostIntent::WebView(_) = host {
        crate::pack::desktop::require_webview(super::desktop_app_shape(held.shape()))
            .map_err(|refusal| CliError::Usage(text::Message::relay(&refusal)))?;
    }
    crate::ffi::hold_wrapper_deps(held.root(), &held.snapshot().ffi().catalog)?;
    build_from_sources_for(
        held.root().manifest(),
        held.manifest_path(),
        front,
        out,
        runtime,
        options,
        host,
    )
}

/// Refuse a webview request whose entry `main` is not a web program.
///
/// The CLI's delivery resolution already pins the shape; this re-checks it
/// against the sources the build compiles. A parse failure is left to the
/// compile pipeline, which reports it with a blamed span and emits nothing.
///
/// # Errors
/// [`CliError::Usage`] carrying the desktop packager's own refusal when the
/// entry's shape is not `Web`; the entry-resolution errors of the manifest.
fn refuse_webview_off_web(
    host: crate::delivery::HostIntent,
    manifest: &project::ProjectManifest,
    sources: &BTreeMap<Vec<String>, (PathBuf, String)>,
) -> Result<(), CliError> {
    let crate::delivery::HostIntent::WebView(_) = host else {
        return Ok(());
    };
    let entry_path = manifest.resolved_entry()?;
    let shape = match sources.get(&entry_path) {
        None => crate::delivery::Shape::Script,
        Some((_, source)) => {
            let mut interner = Interner::new();
            let Ok(module) = ipe_parse::parse_module(source, &mut interner) else {
                return Ok(());
            };
            crate::delivery::Shape::from_main(ipe_canon::shape_source::classify_main_shape(
                &module, &interner,
            ))
        }
    };
    crate::pack::desktop::require_webview(super::desktop_app_shape(shape))
        .map_err(|refusal| CliError::Usage(text::Message::relay(&refusal)))
}

/// Emit the package `source_set` of `manifest` into `out_dir`, returning the claimed crate directory.
///
/// No package file is read: the emitted crate is a function of `source_set`
/// and `manifest` alone, so a caller that judged `source_set` (a capability
/// verdict, an audit) judged the bytes that are emitted. `manifest_path` is the
/// blame location of a diagnostic no single module owns and the seed of the
/// crate identity.
///
/// This is the gate's emit: its options are [`BuildOptions::gate`], so the
/// crate links the compiler's embedded runtime and no caller can hand it a
/// runtime directory or options another resolver would fill from the
/// environment or the working directory. Its target is a gate target
/// ([`OutTarget::Gate`]), so the crate never carries a toolchain file the
/// judged package wrote.
///
/// # Errors
/// As [`build_project_into`].
pub fn build_from_sources(
    manifest: &project::ProjectManifest,
    manifest_path: &Path,
    source_set: super::PackageSourceSet,
    out_dir: &Path,
) -> Result<EmittedCrate, CliError> {
    // An audit emits the served program it judges, against the embedded
    // runtime a gate links, under the gate's own toolchain choice.
    build_from_sources_for(
        manifest,
        manifest_path,
        &PackageFrontEnd::cold(source_set),
        OutTarget::Gate(out_dir),
        &RuntimeSource::Embedded,
        &BuildOptions::gate(),
        crate::delivery::HostIntent::Served,
    )
}

/// [`build_from_sources`] for the host `host` asks for.
///
/// # Errors
/// As [`build_from_sources`].
fn build_from_sources_for(
    manifest: &project::ProjectManifest,
    manifest_path: &Path,
    front: &PackageFrontEnd,
    out: OutTarget<'_>,
    runtime: &RuntimeSource,
    options: &BuildOptions,
    host: crate::delivery::HostIntent,
) -> Result<EmittedCrate, CliError> {
    // A library package (declares `exposedModules`, has no runnable entry —
    // neither a `programs` stage nor a `src/Main.ipe`) has nothing to emit. Refuse
    // with a clean, honest message directing the author to `ipe type-check`
    // (which analyses the public surface) rather than the internal
    // missing-entry error a bogus `["Main"]` entry would raise downstream.
    let entry_path = manifest.resolved_entry()?;
    if manifest.default_program().is_none()
        && !manifest.exposed_modules.is_empty()
        && !front.sources().has_module(&entry_path)
    {
        return Err(CliError::ProjectRefused(
            text::msg::library_package_no_entry(),
        ));
    }
    // The emit epilogue's fixed `fn main` calls `ipe_main`, which the backend
    // names only for a `main` in module `Main`. A `programs`-declared entry in a
    // non-`Main` module type-checks (analysis honours the declared entry) but the
    // emit's main-symbol naming does not yet thread through a per-program entry,
    // so emitting a non-`Main` program entry would miscompile. Refuse cleanly and
    // point at the working analysis path rather than emit a broken crate.
    if entry_path != ["Main".to_owned()] {
        return Err(CliError::ProjectRefused(text::msg::build_entry_not_main(
            &entry_path.join("."),
        )));
    }

    // The manifest is the blame location for an import cycle (no single file
    // owns it); post-link errors are blamed on the entry file inside the core.
    let target = out.prove(&ProjectPaths::from_manifest(manifest))?;
    let settings = emit_settings(
        &SettingsSource::Manifest {
            manifest,
            manifest_path,
            host,
        },
        options,
        target.bundle_role(),
    );
    let cache_site = options.cache_site(&target.path()?)?;
    compile_source_set_observed(
        front,
        &entry_path,
        &target,
        runtime,
        manifest_path,
        settings,
        cache_site.as_ref(),
        options,
    )
    .0
}

impl BuildOptions {
    /// The runtime source the emit these options drive carries, a gate's
    /// always linked.
    #[must_use]
    pub const fn runtime_emit(&self) -> RuntimeEmit {
        if self.links_runtime_dependency() {
            RuntimeEmit::Linked
        } else {
            RuntimeEmit::Vendored
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::output_dir::OutputRefusal;

    /// A build holding a dependency module is never served from the source-keyed caches.
    #[test]
    fn a_build_with_dependency_modules_skips_the_caches() {
        let scopes = ipe_db::PackageScopes::new(std::collections::BTreeMap::from([(
            vec!["Lib".to_owned()],
            ipe_db::DepScope {
                package: ipe_db::DepPackage::new("s-lib"),
                exposure: ipe_db::Exposure::Exposed,
                reach: ipe_db::Reach::Direct,
                imports: ipe_db::DepImports::none(),
            },
        )]));
        assert!(!source_keyed_caches_apply(false, false, &scopes));
        assert!(source_keyed_caches_apply(
            false,
            false,
            &ipe_db::PackageScopes::none()
        ));
        assert!(!source_keyed_caches_apply(
            true,
            false,
            &ipe_db::PackageScopes::none()
        ));
        assert!(!source_keyed_caches_apply(
            false,
            true,
            &ipe_db::PackageScopes::none()
        ));
    }

    /// A bare served emit under `intent` trusting `frame_origins` to frame.
    fn frame_settings(
        frame_origins: ipe_backend_rust::FrameOriginEntries,
        intent: ipe_backend_rust::BuildIntent,
    ) -> ipe_backend_rust::EmitSettings {
        frame_settings_for(frame_origins, intent, ipe_ir::Target::Native)
    }

    /// A bare emit for `target` under `intent` trusting `frame_origins` to frame.
    fn frame_settings_for(
        frame_origins: ipe_backend_rust::FrameOriginEntries,
        intent: ipe_backend_rust::BuildIntent,
        target: ipe_ir::Target,
    ) -> ipe_backend_rust::EmitSettings {
        ipe_backend_rust::EmitSettings {
            db_driver: ipe_backend_rust::DbDriver::Sqlite,
            ffi: None,
            target,
            wasm_public_env: Vec::new(),
            mount_base: MountBase::root(),
            server_origins: ipe_backend_rust::ServerOrigins::none(),
            frame_origins,
            wasm_hydrate_mode: false,
            runtime_dep: None,
            debugger: false,
            crate_name: ipe_backend_rust::CrateName::SingleFile,
            hot_appearance: false,
            host: ipe_backend_rust::EmitHost::Served(ipe_backend_rust::ServedInstall::Off),
            intent,
        }
    }

    /// The build step of a release refuses a loopback frame origin and names
    /// it; a development build of the same list reports its reach.
    #[test]
    #[allow(clippy::expect_used)] // the planted origin is well-formed
    fn release_step_refuses_a_loopback_frame_origin() {
        let entry = ipe_backend_rust::FrameOriginEntry::parse("http://localhost:3000")
            .expect("a frame origin");
        let frames = ipe_backend_rust::FrameOriginEntries::new([entry]).expect("a frame list");
        let at = |intent| frame_settings(frames.clone(), intent);
        let refused = frame_step(&at(ipe_backend_rust::BuildIntent::Release));
        assert!(
            matches!(&refused, Err(CliError::ProjectRefused(text))
                if text.starts_with("ipe release:")
                    && text.contains("`http://localhost:3000`")
                    && text.contains("served `ipe dev` only")),
            "{refused:?}"
        );
        assert!(matches!(
            frame_step(&at(ipe_backend_rust::BuildIntent::Development)),
            Ok(Some(_))
        ));
    }

    /// R38, the CLI half: a development browser client refuses a loopback
    /// frame origin under `ipe dev`, never `ipe release`, and names it; a
    /// development WASI build admits it.
    #[test]
    #[allow(clippy::expect_used)] // the planted origin is well-formed
    fn wasm_client_refuses_a_loopback_frame_origin() {
        let entry = ipe_backend_rust::FrameOriginEntry::parse("http://localhost:3000")
            .expect("a frame origin");
        let frames = ipe_backend_rust::FrameOriginEntries::new([entry]).expect("a frame list");
        let development = ipe_backend_rust::BuildIntent::Development;
        let refused = frame_step(&frame_settings_for(
            frames.clone(),
            development,
            ipe_ir::Target::WasmClient,
        ));
        assert!(
            matches!(&refused, Err(CliError::ProjectRefused(text))
                if text.starts_with("ipe dev:")
                    && !text.contains("ipe release")
                    && text.contains("`http://localhost:3000`")
                    && text.contains("a browser-built client")),
            "{refused:?}"
        );
        assert!(matches!(
            frame_step(&frame_settings_for(
                frames,
                development,
                ipe_ir::Target::WasmWasi
            )),
            Ok(Some(_))
        ));
    }

    /// R33: the manifest step reports a listed origin under every intent and
    /// nothing for an empty list; the notice renders through `ipe::screen`
    /// once per invocation.
    #[test]
    #[allow(clippy::expect_used)] // the planted origin is well-formed
    fn build_output_shows_frame_reach_once() {
        let entry = ipe_backend_rust::FrameOriginEntry::parse("https://player.example")
            .expect("a frame origin");
        let frames = ipe_backend_rust::FrameOriginEntries::new([entry]).expect("a frame list");
        for intent in [
            ipe_backend_rust::BuildIntent::Development,
            ipe_backend_rust::BuildIntent::Release,
        ] {
            let listed = frame_settings(frames.clone(), intent);
            let reach = frame_step(&listed);
            assert!(
                matches!(&reach, Ok(Some(reach)) if reach.origins() == ["https://player.example"]),
                "{reach:?}"
            );
            let empty = frame_settings(ipe_backend_rust::FrameOriginEntries::none(), intent);
            assert!(matches!(frame_step(&empty), Ok(None)));
        }

        let shown = std::sync::atomic::AtomicBool::new(false);
        let reach = crate::frame_reach::FrameReach::of(&frames);
        assert_eq!(
            claim_frame_notice(None, &shown),
            None,
            "an empty list shows nothing"
        );
        let Some(first) = claim_frame_notice(reach.clone(), &shown) else {
            assert!(reach.is_none(), "the first listed build shows the notice");
            return;
        };
        assert_eq!(
            claim_frame_notice(reach, &shown),
            None,
            "a second build stays quiet"
        );
        let rendered = frame_notice_screen(
            crate::screen::Screen::with_color(crate::screen::Stream::Stderr, false),
            &first,
        )
        .render_chatter(crate::screen::Header::Omitted);
        assert!(rendered.contains("`https://player.example`"), "{rendered}");
        assert_eq!(rendered.lines().count(), 1, "{rendered}");
    }

    /// A widget's JS reaches the emitted `main.rs` with every bidi override and
    /// lone CR escaped, since rustc refuses either raw inside any string literal.
    #[test]
    fn widget_registration_escapes_bidi_and_lone_cr_in_content() {
        let mut files = BTreeMap::new();
        let rel = ipe_backend::RelPath::new("src/main.rs").expect("valid rel path");
        files.insert(
            rel,
            "fn main() {\n    install_panic_classifier();\n}\n".to_owned(),
        );
        let mut emitted = ipe_backend::EmittedProject {
            files,
            cargo_toml: String::new(),
            uses_webview: false,
            links_web_runtime: true,
            assets: std::collections::BTreeMap::new(),
        };
        let mut manifest = WidgetManifest::default();
        assert!(
            manifest
                .insert_minted(
                    "x-w\u{202E}".to_owned(),
                    "js/w.js",
                    "/* \u{202E}evil\u{2066} */ a\rb \"#\"## c\\d".to_owned(),
                )
                .is_ok(),
            "a vacant tag is admitted"
        );
        assert!(inject_widget_registration(&mut emitted, &manifest).is_ok());
        let main = emitted.files.get("src/main.rs").map_or("", String::as_str);
        assert!(
            !main.contains(['\u{202E}', '\u{2066}', '\r']),
            "a raw bidi override or lone CR reached the emitted literal: {main}"
        );
        assert!(
            main.contains(
                r###"("x-w\u{202e}", "/* \u{202e}evil\u{2066} */ a\rb \"#\"## c\\d"),"###
            ),
            "the widget pair is not the Debug-escaped literal pair: {main}"
        );
    }

    /// A widget manifest reaching a project that does not link the web runtime
    /// is a compiler bug, and `main.rs` is left byte-identical.
    #[test]
    #[allow(clippy::expect_used)] // a literal path; a refusal is a test-setup bug
    fn widget_registration_refuses_a_project_without_the_web_runtime() {
        let original = "fn main() {\n    install_panic_classifier();\n}\n";
        let rel = ipe_backend::RelPath::new("src/main.rs").expect("valid rel path");
        let mut emitted = ipe_backend::EmittedProject {
            files: BTreeMap::from([(rel, original.to_owned())]),
            cargo_toml: String::new(),
            uses_webview: false,
            links_web_runtime: false,
            assets: std::collections::BTreeMap::new(),
        };
        let mut manifest = WidgetManifest::default();
        assert!(
            manifest
                .insert_minted("x-w".to_owned(), "js/w.js", "export {}".to_owned())
                .is_ok(),
            "a vacant tag is admitted"
        );
        let result = inject_widget_registration(&mut emitted, &manifest);
        assert!(
            matches!(
                &result,
                Err(CliError::Pipeline { diag, .. })
                    if matches!(
                        diag.as_ref(),
                        ipe_diagnostics::Diagnostic::CompilerBug {
                            where_: "ipe_cli::inject_widget_registration",
                            ..
                        }
                    )
            ),
            "a manifest without the web runtime must be a compiler bug: {result:?}"
        );
        assert_eq!(
            emitted.files.get("src/main.rs").map(String::as_str),
            Some(original),
            "a refused splice must leave main.rs byte-identical"
        );
    }

    /// An emitted project for the manifest: a vendored `mod.rs` that declares
    /// no runtime module, so the scan sees only `files` and reads no disk.
    fn vendored_project(files: &[(&str, &str)]) -> ipe_backend::EmittedProject {
        let mut map = BTreeMap::new();
        for (path, body) in files.iter().chain(&[("src/ipe_runtime/mod.rs", "")]) {
            let rel = ipe_backend::RelPath::new(*path).expect("valid rel path");
            map.insert(rel, (*body).to_owned());
        }
        ipe_backend::EmittedProject {
            files: map,
            cargo_toml: String::new(),
            uses_webview: false,
            links_web_runtime: false,
            assets: std::collections::BTreeMap::new(),
        }
    }

    /// The manifest carries the bytes the override capture took, never a
    /// reread of the root: a source file rewritten after resolution reaches
    /// neither the vendored tree nor the linked bundle.
    #[test]
    #[allow(clippy::expect_used)] // a failed scratch setup is the test failure
    fn the_manifest_carries_the_captured_runtime_never_a_reread() {
        let root = crate::scratch::ScratchDir::new("ipe-runtime-captured-manifest")
            .expect("scratch dir")
            .into_path();
        fs::create_dir_all(root.join("src")).expect("create runtime src/");
        fs::write(
            root.join("Cargo.toml"),
            format!(
                "[package]\nname = \"{}\"\nversion = \"{}\"\n",
                runtime_embed::RUNTIME_PACKAGE,
                runtime_embed::COMPILER_VERSION
            ),
        )
        .expect("write the runtime manifest");
        fs::write(root.join("src/lib.rs"), "// captured\n").expect("write the source");
        let runtime = RuntimeSource::resolve(
            runtime_embed::RuntimeOrigin::Developer,
            Some(&root),
            RuntimeRemedy::EnvOnly,
        );
        fs::write(root.join("src/lib.rs"), "// reread\n").expect("rewrite the source");
        let _ = fs::remove_dir_all(&root);
        let runtime = runtime.expect("the scratch runtime proves");
        let vendored = build_emit_manifest(
            &vendored_project(&[]),
            &runtime,
            false,
            runtime_embed::BundleRole::Out,
            &ipe_backend_rust::RuntimeDepPlacement::Bundled,
        )
        .expect("the vendored manifest builds");
        let linked = build_emit_manifest(
            &ipe_backend::EmittedProject {
                files: BTreeMap::new(),
                cargo_toml: String::new(),
                uses_webview: false,
                links_web_runtime: false,
                assets: BTreeMap::new(),
            },
            &runtime,
            false,
            runtime_embed::BundleRole::Out,
            &ipe_backend_rust::RuntimeDepPlacement::Bundled,
        )
        .expect("the linked manifest builds");
        assert_eq!(
            vendored
                .get(Path::new("src/ipe_runtime/lib.rs"))
                .map(String::as_str),
            Some("// captured\n")
        );
        assert_eq!(
            linked
                .get(&Path::new(RUNTIME_DEP_DIR).join("src/lib.rs"))
                .map(String::as_str),
            Some("// captured\n")
        );
    }

    /// A linked manifest whose runtime is shared bundles no runtime beside
    /// the crate; the same manifest bundled carries it under `ipe_runtime_dep/`.
    #[test]
    #[allow(clippy::expect_used)] // a refused manifest is the test failure
    fn a_shared_runtime_is_never_bundled_beside_the_crate() {
        let placed = |placement: ipe_backend_rust::RuntimeDepPlacement| {
            build_emit_manifest(
                &ipe_backend::EmittedProject {
                    files: BTreeMap::new(),
                    cargo_toml: String::new(),
                    uses_webview: false,
                    links_web_runtime: false,
                    assets: BTreeMap::new(),
                },
                &RuntimeSource::Embedded,
                false,
                runtime_embed::BundleRole::Out,
                &placement,
            )
            .expect("the linked manifest builds")
        };
        let elsewhere = ipe_backend_rust::TomlPath::absolute(&ipe_test_temp::temp_root())
            .expect("the scratch root is an absolute UTF-8 path");
        let shared = placed(ipe_backend_rust::RuntimeDepPlacement::Shared(elsewhere));
        let bundled = placed(ipe_backend_rust::RuntimeDepPlacement::Bundled);
        let beside = |manifest: &BTreeMap<PathBuf, String>| {
            manifest
                .keys()
                .filter(|path| path.starts_with(RUNTIME_DEP_DIR))
                .count()
        };
        assert_eq!(
            beside(&shared),
            0,
            "a shared runtime is bundled beside the crate"
        );
        assert!(
            bundled.contains_key(&Path::new(RUNTIME_DEP_DIR).join("Cargo.toml")),
            "a bundled runtime is missing beside the crate"
        );
    }

    /// A shared runtime whose Rust text the lexer refuses is refused before
    /// `IPE_HOME` is even read, so no shared directory is written; the same
    /// override without the hazard is linked from a directory under that home.
    #[test]
    #[allow(clippy::expect_used)] // a failed scratch setup is the test failure
    fn an_unlexable_shared_runtime_is_refused_before_its_directory_is_written() {
        let root = crate::scratch::ScratchDir::new("ipe-shared-runtime-unlexable")
            .expect("scratch dir")
            .into_path();
        let override_with = |name: &str, source: &str| {
            let runtime_root = root.join(name);
            fs::create_dir_all(runtime_root.join("src")).expect("create runtime src/");
            fs::write(
                runtime_root.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{}\"\nversion = \"{}\"\n",
                    runtime_embed::RUNTIME_PACKAGE,
                    runtime_embed::COMPILER_VERSION
                ),
            )
            .expect("write the runtime manifest");
            fs::write(runtime_root.join("src/lib.rs"), source).expect("write the source");
            RuntimeSource::resolve(
                runtime_embed::RuntimeOrigin::Developer,
                Some(&runtime_root),
                RuntimeRemedy::EnvOnly,
            )
            .expect("the scratch runtime proves")
        };
        let unlexable = override_with("unlexable", "// a\u{202E}b\n");
        let clean = override_with("clean", "// clean\n");
        let home = root.join("home");
        let options = BuildOptions {
            runtime_emit: RuntimeEmit::Linked,
            ..BuildOptions::default()
        };
        let read = std::cell::Cell::new(false);
        let place = |runtime: &RuntimeSource| {
            placement_under(
                runtime,
                runtime_embed::BundleRole::Out,
                ipe_backend_rust::BuildIntent::Development,
                &options,
                || {
                    read.set(true);
                    Some(home.clone())
                },
            )
        };
        let refused = place(&unlexable);
        let home_read = read.get();
        let written = home.join("runtime").exists();
        let linked = place(&clean);
        let _ = fs::remove_dir_all(&root);
        assert!(
            matches!(&refused, Err(CliError::Pipeline { .. })),
            "an unlexable shared runtime is placed: {refused:?}"
        );
        assert!(!home_read, "IPE_HOME is read before the lexability refusal");
        assert!(!written, "a shared directory is written before the refusal");
        if cfg!(unix) {
            let linked = linked.expect("a clean override is placed");
            assert!(
                matches!(
                    &linked,
                    ipe_backend_rust::RuntimeDepPlacement::Shared(path)
                        if Path::new(path.as_str()).starts_with(home.join("runtime"))
                ),
                "a clean override is linked from under the home: {linked:?}"
            );
        }
    }

    /// A gate's compile core emits the embedded runtime when handed an override.
    ///
    /// The override's bytes and digest never reach the emit: the core binds
    /// only the runtime the gate origin admits.
    #[test]
    #[allow(clippy::expect_used)] // a failed scratch setup or compile is the test failure
    fn a_gate_compile_never_emits_an_override_runtime() {
        const MARKER: &str = "// override marker: never in a gate's emit\n";
        let root = crate::scratch::ScratchDir::new("ipe-gate-override-admission")
            .expect("scratch dir")
            .into_path();
        let runtime_root = root.join("runtime");
        fs::create_dir_all(runtime_root.join("src")).expect("create runtime src/");
        fs::write(
            runtime_root.join("Cargo.toml"),
            format!(
                "[package]\nname = \"{}\"\nversion = \"{}\"\n",
                runtime_embed::RUNTIME_PACKAGE,
                runtime_embed::COMPILER_VERSION
            ),
        )
        .expect("write the runtime manifest");
        fs::write(runtime_root.join("src/lib.rs"), MARKER).expect("write the marked source");
        let runtime = RuntimeSource::resolve(
            runtime_embed::RuntimeOrigin::Developer,
            Some(&runtime_root),
            RuntimeRemedy::EnvOnly,
        )
        .expect("the scratch runtime proves");
        assert!(
            matches!(runtime, RuntimeSource::Override(_)),
            "the fixture must hand the core an override"
        );

        let project = root.join("project");
        fs::create_dir_all(&project).expect("project dir");
        let entry_file = project.join("Main.ipe");
        let target = EmitTarget::at(&root.join("out"), &ProjectPaths::of_file(&entry_file))
            .expect("prove out");
        let role = target.bundle_role();
        let entry_path = vec!["Main".to_owned()];
        let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
        sources.insert(
            entry_path.clone(),
            (
                entry_file.clone(),
                "module Main exposing (main)\n\nimport Ipe.Io as Io\n\nmain : Task Error ()\nmain =\n    Io.println \"hi\"\n".to_owned(),
            ),
        );
        let discovered = vec![project::DiscoveredModule::user(
            entry_file,
            entry_path.clone(),
        )];
        let (emitted, _) = compile_modules_observed(
            sources,
            discovered,
            project::CompiledDeps::none(),
            &entry_path,
            &target,
            &runtime,
            &project,
            &SettingsSource::Loose,
            None,
            BuildOptions::gate(),
        );
        let emitted = emitted.expect("the gate compile emits");
        let dep = emitted.path().join(RUNTIME_DEP_DIR);
        let embedded_bundle = RuntimeSource::Embedded
            .bundled(role)
            .expect("the embedded runtime bundles");
        let embedded = embedded_bundle.digest();
        let overridden = runtime
            .bundled(role)
            .expect("the override bundles")
            .digest();
        let differing = embedded_bundle
            .files()
            .iter()
            .filter(|(rel, text)| fs::read_to_string(dep.join(rel)).ok().as_ref() != Some(*text))
            .map(|(rel, _)| rel.clone())
            .collect::<Vec<_>>();
        let override_lib = fs::read_to_string(dep.join("src/lib.rs")).ok();
        let manifest =
            fs::read_to_string(dep.join("Cargo.toml")).expect("the bundled runtime's manifest");
        let _ = fs::remove_dir_all(&root);
        assert!(
            differing.is_empty(),
            "a gate's emit differs from the embedded bundle at {differing:?}"
        );
        assert!(
            !override_lib.is_some_and(|lib| lib.contains(MARKER)),
            "the override's source reached a gate's emit"
        );
        assert!(
            manifest.contains(&runtime_embed::stamped_version(role, embedded)),
            "a gate's emit carries the embedded runtime's digest:\n{manifest}"
        );
        assert!(
            !manifest.contains(&overridden.hex()),
            "the override's digest reached a gate's emit:\n{manifest}"
        );
    }

    /// The manifest refuses `.rs` text holding a raw bidi control or a bare CR,
    /// past every renderer, and names the hazard without echoing it.
    #[test]
    fn manifest_refuses_a_raw_lexer_hazard() {
        let embedded = RuntimeSource::Embedded;
        for (path, body) in [
            ("src/main.rs", "fn main() { let _ = \"a\u{202E}b\"; }\n"),
            ("src/ipe_runtime/x.rs", "// a\rb\n"),
            ("src/ipe_mods/upper.RS", "// a\u{2066}b\n"),
        ] {
            let refused = build_emit_manifest(
                &vendored_project(&[(path, body)]),
                &embedded,
                true,
                runtime_embed::BundleRole::Out,
                &ipe_backend_rust::RuntimeDepPlacement::Bundled,
            );
            assert!(
                matches!(&refused, Err(CliError::Pipeline { .. })),
                "a raw hazard in {path} passed the manifest"
            );
            let Err(CliError::Pipeline { file, diag, .. }) = refused else {
                return;
            };
            assert_eq!(file, PathBuf::from(path));
            assert!(
                matches!(
                    &*diag,
                    Diagnostic::CompilerBug {
                        where_: ipe_intern::EMIT_LEXABLE,
                        ..
                    }
                ),
                "not the lexability refusal: {diag:?}"
            );
            let Diagnostic::CompilerBug { detail, .. } = *diag else {
                return;
            };
            assert!(
                !detail.contains(['\u{202E}', '\r']),
                "the refusal echoed the raw hazard: {detail:?}"
            );
        }
        for (path, body) in [
            ("src/main.rs", "fn main() {}\r\n// \u{200E}\u{FEFF} é 𝄞\r\n"),
            ("www/index.html", "<p>\u{202E}\r</p>"),
        ] {
            assert!(
                build_emit_manifest(
                    &vendored_project(&[(path, body)]),
                    &embedded,
                    true,
                    runtime_embed::BundleRole::Out,
                    &ipe_backend_rust::RuntimeDepPlacement::Bundled,
                )
                .is_ok(),
                "lexable or non-Rust text in {path} was refused"
            );
        }
    }

    /// A build whose caller states no intent is a release build.
    #[test]
    fn unstated_build_intent_is_release() {
        assert_eq!(
            BuildOptions::default().intent,
            ipe_backend_rust::BuildIntent::Release
        );
        assert_eq!(
            BuildOptions::from_env()
                .expect("BuildOptions from env")
                .intent,
            ipe_backend_rust::BuildIntent::Release
        );
    }

    /// A `src/` tree nested past [`MAX_PRUNE_DEPTH`] is refused with a typed
    /// refusal, while one exactly at the ceiling is pruned.
    #[test]
    fn prune_refuses_a_tree_deeper_than_the_ceiling() {
        let dir =
            ipe_test_temp::temp_root().join(format!("ipe_prune_depth_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let owned = OwnedDir::claim(&dir).expect("claim temp dir");
        let manifest: BTreeMap<PathBuf, String> = BTreeMap::new();
        let keep = |rel: &Path| manifest.contains_key(rel);

        let mut at_ceiling = dir.join("src");
        for _ in 0..MAX_PRUNE_DEPTH {
            at_ceiling.push("d");
        }
        fs::create_dir_all(&at_ceiling).expect("make tree at the ceiling");
        fs::write(at_ceiling.join("orphan.rs"), "").expect("write orphan");
        let pruned = prune_orphaned_files(&owned, &keep);
        assert!(
            pruned.is_ok(),
            "a tree at the ceiling is pruned, got {pruned:?}"
        );
        assert!(
            !at_ceiling.join("orphan.rs").exists(),
            "the orphan at the ceiling is removed"
        );

        let past = at_ceiling.join("d");
        fs::create_dir_all(&past).expect("make tree past the ceiling");
        fs::write(past.join("orphan.rs"), "").expect("write orphan");
        let refused = prune_orphaned_files(&owned, &keep);
        assert!(
            matches!(
                refused,
                Err(CliError::OutputRefused(OutputRefusal::TooDeep {
                    limit: MAX_PRUNE_DEPTH,
                    ..
                }))
            ),
            "a tree past the ceiling is refused, got {refused:?}"
        );
        assert!(
            past.join("orphan.rs").is_file(),
            "nothing past the ceiling is touched"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A same-length, same-content file is left untouched (no rewrite, mtime
    /// preserved) while a differing-length file is rewritten — the two branches
    /// of the length pre-check in [`write_if_changed`].
    #[test]
    fn write_if_changed_length_precheck() {
        let dir = ipe_test_temp::temp_root().join(format!(
            "ipe_write_if_changed_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let owned = OwnedDir::claim(&dir).expect("claim temp dir");

        // Same content: the write is skipped, so mtime does not advance.
        let same = owned.path_to("same.txt").expect("owned path");
        write_if_changed(&same, "hello").expect("initial write");
        let mtime_before = fs::metadata(same.path())
            .and_then(|m| m.modified())
            .expect("mtime");
        write_if_changed(&same, "hello").expect("no-op write");
        let mtime_after = fs::metadata(same.path())
            .and_then(|m| m.modified())
            .expect("mtime");
        assert_eq!(
            mtime_before, mtime_after,
            "identical content must not rewrite the file"
        );

        // Differing length: content is overwritten.
        let changed = owned.path_to("changed.txt").expect("owned path");
        write_if_changed(&changed, "abc").expect("initial write");
        write_if_changed(&changed, "abcdef").expect("length-changed write");
        assert_eq!(
            fs::read_to_string(changed.path()).expect("read back"),
            "abcdef",
            "a differing-length write must land"
        );

        // Same length, different bytes: still rewritten (falls through to the
        // exact compare, which reports a difference).
        let flip = owned.path_to("flip.txt").expect("owned path");
        write_if_changed(&flip, "aaa").expect("initial write");
        write_if_changed(&flip, "bbb").expect("same-length differing write");
        assert_eq!(
            fs::read_to_string(flip.path()).expect("read back"),
            "bbb",
            "a same-length differing-byte write must land"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A fresh scratch directory unique to this test run.
    fn loose_scratch(tag: &str) -> PathBuf {
        let dir = ipe_test_temp::temp_root().join(format!(
            "ipe_loose_build_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn collected_modules(collected: &CollectedSources) -> Vec<Vec<String>> {
        collected.sources.keys().cloned().collect()
    }

    /// A loose build compiles the import closure only, beside an unreadable directory.
    ///
    /// An unimported sibling and a `chmod 000` directory next to the entry are
    /// never touched.
    #[cfg(unix)]
    #[test]
    fn loose_build_loads_the_import_closure_beside_an_unreadable_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = loose_scratch("closure");
        let entry = dir.join("Main.ipe");
        fs::write(
            &entry,
            "module Main exposing (main)\n\nimport Helper\n\nmain = Helper.h\n",
        )
        .expect("write entry");
        fs::write(
            dir.join("Helper.ipe"),
            "module Helper exposing (h)\n\nh = 1\n",
        )
        .expect("write helper");
        fs::write(
            dir.join("Stray.ipe"),
            "module Stray exposing (s)\n\ns = ???\n",
        )
        .expect("write stray");
        let locked = dir.join("locked");
        fs::create_dir_all(&locked).expect("create locked dir");
        fs::write(
            locked.join("Hidden.ipe"),
            "module Hidden exposing (x)\n\nx = 1\n",
        )
        .expect("write hidden");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod 000");

        let collected = collect_entry_and_siblings(&entry);
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&dir);
        let collected = collected.expect("closure loads beside an unreadable dir");
        assert_eq!(
            collected_modules(&collected),
            vec![vec!["Helper".to_owned()], vec!["Main".to_owned()]],
            "only Main and the Helper it imports are compiled"
        );
        assert_eq!(collected.entry_module_path, vec!["Main".to_owned()]);
    }

    /// A loose build whose import closure passes the module ceiling is refused.
    #[test]
    fn loose_build_past_the_module_limit_is_refused() {
        let dir = loose_scratch("limit");
        let count = crate::loose_file::MAX_LOOSE_FILE_MODULES;
        let imports = (0..count).fold(String::new(), |mut acc, i| {
            let _ = writeln!(acc, "import M{i}");
            acc
        });
        let entry = dir.join("Main.ipe");
        fs::write(
            &entry,
            format!("module Main exposing (main)\n\n{imports}\nmain = 1\n"),
        )
        .expect("write entry");
        for i in 0..count {
            fs::write(
                dir.join(format!("M{i}.ipe")),
                format!("module M{i} exposing (v)\n\nv = 1\n"),
            )
            .expect("write sibling");
        }

        let collected = collect_entry_and_siblings(&entry);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(
                collected,
                Err(LooseFileError::Refused(
                    CliError::DiscoveryLimitReached { .. }
                ))
            ),
            "the entry plus {count} imported siblings exceeds the ceiling"
        );
    }

    /// A loose build refuses an imported sibling that is a symlink out of the entry's directory.
    #[cfg(unix)]
    #[test]
    fn loose_build_does_not_follow_an_escaping_symlink() {
        let outside = loose_scratch("escape-outside");
        fs::write(
            outside.join("Out.ipe"),
            "module Out exposing (o)\n\no = 1\n",
        )
        .expect("write outside module");
        let dir = loose_scratch("escape");
        let entry = dir.join("Main.ipe");
        fs::write(
            &entry,
            "module Main exposing (main)\n\nimport Out\n\nmain = Out.o\n",
        )
        .expect("write entry");
        std::os::unix::fs::symlink(outside.join("Out.ipe"), dir.join("Out.ipe"))
            .expect("plant symlink");

        let collected = collect_entry_and_siblings(&entry);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        assert!(
            matches!(
                collected,
                Err(LooseFileError::Refused(CliError::SourceRefused {
                    reason: crate::io_bounded::SourceRefusal::Symlink,
                    ..
                }))
            ),
            "an imported symlink sibling is refused, never followed"
        );
    }

    /// A fresh scratch directory for a widget-hook test.
    fn widget_scratch(tag: &str) -> PathBuf {
        let dir =
            ipe_test_temp::temp_root().join(format!("ipe_widget_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok(), "make scratch dir");
        dir
    }

    /// A distinct path on an occupied tag is refused and leaves the manifest unchanged.
    #[test]
    fn widget_manifest_refuses_distinct_path_on_occupied_tag() {
        let mut manifest = WidgetManifest::default();
        assert_eq!(
            manifest.insert_minted("ipe-ce-dead".to_owned(), "A.js", "a".to_owned()),
            Ok(())
        );
        // The SAME path (a second view node of one widget) is the legitimate dedup.
        assert_eq!(
            manifest.insert_minted("ipe-ce-dead".to_owned(), "A.js", "a2".to_owned()),
            Ok(())
        );
        assert_eq!(
            manifest.insert_minted("ipe-ce-dead".to_owned(), "B.js", "b".to_owned()),
            Err(WidgetFileRefusal::TagCollision {
                other_path: "A.js".into(),
                tag: "ipe-ce-dead".into(),
            })
        );
        assert_eq!(
            manifest.entries().collect::<Vec<_>>(),
            vec![("ipe-ce-dead", "a")],
            "the first path's first content stays; the colliding file never enters"
        );
    }

    /// The manifest keys an admitted file by the tag the lowered view node renders.
    #[test]
    fn widget_manifest_mints_the_lowerer_tag() {
        let mut manifest = WidgetManifest::default();
        assert_eq!(manifest.insert("js/a.js", "c".to_owned()), Ok(()));
        let tag = ipe_lower::custom_element_tag("js/a.js");
        assert_eq!(
            manifest.entries().collect::<Vec<_>>(),
            vec![(tag.as_str(), "c")]
        );
    }

    /// A widget project root inside a fresh scratch directory, with a planted file beside it.
    fn widget_root_beside_planted(tag: &str) -> (PathBuf, PathBuf) {
        let dir = widget_scratch(tag);
        let root = dir.join("root");
        assert!(fs::create_dir_all(&root).is_ok(), "make project root");
        assert!(
            fs::write(dir.join("x.js"), "export {}").is_ok(),
            "plant the outside file"
        );
        (dir, root)
    }

    /// A `..` climb to a planted file above the root is refused as an escape, never read.
    #[test]
    fn admit_widget_file_refuses_parent_traversal() {
        let (dir, root) = widget_root_beside_planted("traversal");
        let mut manifest = WidgetManifest::default();
        let result = admit_widget_file(&root, "../x.js", &mut manifest);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            result,
            Err(WidgetFileRefusal::Escapes(
                WidgetPathEscape::ParentTraversal
            ))
        );
        assert!(
            manifest.is_empty(),
            "a refused file never enters the manifest"
        );
    }

    /// The absolute path of a planted outside file is refused as an escape, never read.
    #[test]
    fn admit_widget_file_refuses_absolute_path() {
        let (dir, root) = widget_root_beside_planted("absolute");
        let outside = dir.join("x.js");
        let mut manifest = WidgetManifest::default();
        let result = admit_widget_file(&root, &outside.to_string_lossy(), &mut manifest);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            result,
            Err(WidgetFileRefusal::Escapes(WidgetPathEscape::Absolute))
        );
        assert!(
            manifest.is_empty(),
            "a refused file never enters the manifest"
        );
    }

    /// A directory link under the root pointing outside it is refused as an escape.
    #[cfg(unix)]
    #[test]
    fn admit_widget_file_refuses_link_out_of_root() {
        let dir = widget_scratch("link_out");
        let root = dir.join("root");
        let outside = dir.join("outside");
        assert!(fs::create_dir_all(&root).is_ok(), "make project root");
        assert!(fs::create_dir_all(&outside).is_ok(), "make outside dir");
        assert!(
            fs::write(outside.join("x.js"), "export {}").is_ok(),
            "plant the outside file"
        );
        assert!(
            std::os::unix::fs::symlink(&outside, root.join("js")).is_ok(),
            "link js out of the root"
        );
        let mut manifest = WidgetManifest::default();
        let result = admit_widget_file(&root, "js/x.js", &mut manifest);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            result,
            Err(WidgetFileRefusal::Escapes(WidgetPathEscape::OutsideRoot))
        );
        assert!(
            manifest.is_empty(),
            "a refused file never enters the manifest"
        );
    }

    /// An absent widget-hook file is reported missing, from the typed refusal.
    #[test]
    fn admit_widget_file_reports_missing() {
        let dir = widget_scratch("missing");
        let mut manifest = WidgetManifest::default();
        let result = admit_widget_file(&dir, "js/none.js", &mut manifest);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(result, Err(WidgetFileRefusal::Missing));
        assert!(
            manifest.is_empty(),
            "a refused file never enters the manifest"
        );
    }

    /// A widget hook that is a FIFO is refused at once, never waited on for a writer.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // a failed thread spawn is a test-setup failure
    fn admit_widget_file_refuses_fifo_without_blocking() {
        let dir = widget_scratch("fifo");
        let hook = dir.join("hook.js");
        let made = std::process::Command::new("mkfifo").arg(&hook).status();
        assert!(
            made.is_ok_and(|status| status.success()),
            "mkfifo creates the fixture"
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let root = dir.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let mut manifest = WidgetManifest::default();
                let _ = sender.send(admit_widget_file(&root, "hook.js", &mut manifest));
            })
            .expect("spawn the bounded reader thread");
        let result = receiver.recv_timeout(std::time::Duration::from_secs(5));
        if result.is_err() {
            // A writer releases a reader stuck on the FIFO, so the process can exit.
            let _ = fs::OpenOptions::new().write(true).open(&hook);
        }
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            result,
            Ok(Err(WidgetFileRefusal::Unreadable(
                WidgetUnreadable::NotRegularFile
            ))),
            "a FIFO widget hook must be refused without blocking"
        );
    }

    /// A widget hook one byte past the read cap is refused, naming the cap.
    #[test]
    #[allow(clippy::expect_used)] // the cap fits a host `usize`; a failure is a test-setup bug
    fn admit_widget_file_refuses_oversized() {
        let dir = widget_scratch("oversized");
        let len = usize::try_from(crate::io_bounded::SMALL_FILE_READ_CAP + 1)
            .expect("the cap fits usize");
        assert!(
            fs::write(dir.join("hook.js"), vec![b'a'; len]).is_ok(),
            "write the oversized hook"
        );
        let mut manifest = WidgetManifest::default();
        let result = admit_widget_file(&dir, "hook.js", &mut manifest);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            result,
            Err(WidgetFileRefusal::Unreadable(WidgetUnreadable::TooLarge {
                cap_bytes: crate::io_bounded::SMALL_FILE_READ_CAP,
            }))
        );
        assert!(
            manifest.is_empty(),
            "a refused file never enters the manifest"
        );
    }

    /// A widget hook that is not UTF-8 is refused by the typed UTF-8 proof.
    #[test]
    fn admit_widget_file_refuses_non_utf8() {
        let dir = widget_scratch("non_utf8");
        assert!(
            fs::write(dir.join("hook.js"), [0xff_u8]).is_ok(),
            "write the non-UTF-8 hook"
        );
        let mut manifest = WidgetManifest::default();
        let result = admit_widget_file(&dir, "hook.js", &mut manifest);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            result,
            Err(WidgetFileRefusal::Unreadable(WidgetUnreadable::NotUtf8))
        );
        assert!(
            manifest.is_empty(),
            "a refused file never enters the manifest"
        );
    }

    /// A path naming the project directory itself (`""` and `"."` both clean to `.`)
    /// is refused as not a regular file, never as a malformed entry name.
    #[test]
    fn admit_widget_file_refuses_the_root_directory() {
        let dir = widget_scratch("root_dir");
        for raw in [".", ""] {
            let mut manifest = WidgetManifest::default();
            let result = admit_widget_file(&dir, raw, &mut manifest);
            assert_eq!(
                result,
                Err(WidgetFileRefusal::Unreadable(
                    WidgetUnreadable::NotRegularFile
                )),
                "{raw:?} names the project directory, not a file"
            );
            assert!(
                manifest.is_empty(),
                "a refused file never enters the manifest"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// The control: a present in-project hook is admitted under its minted tag.
    #[test]
    fn admit_widget_file_admits_present_file() {
        let dir = widget_scratch("present");
        assert!(fs::create_dir_all(dir.join("js")).is_ok(), "make js dir");
        assert!(
            fs::write(dir.join("js").join("a.js"), "customElements;").is_ok(),
            "write the hook"
        );
        let mut manifest = WidgetManifest::default();
        let result = admit_widget_file(&dir, "js/a.js", &mut manifest);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(result, Ok(()));
        let tag = ipe_lower::custom_element_tag("js/a.js");
        assert_eq!(
            manifest.entries().collect::<Vec<_>>(),
            vec![(tag.as_str(), "customElements;")]
        );
    }

    /// A widget hook swapped for a link after its containment check is refused, never followed.
    #[cfg(unix)]
    #[test]
    fn a_widget_hook_swapped_for_a_link_after_containment_is_refused() {
        let dir = widget_scratch("swapped");
        let outside = widget_scratch("swapped_outside");
        let hook = dir.join("hook.js");
        let planted = outside.join("secret.txt");
        assert!(fs::write(&hook, "customElements;").is_ok(), "write hook");
        assert!(fs::write(&planted, "secret").is_ok(), "write planted file");
        let contained = contained_path::ContainedRelPath::parse(&dir, "hook.js");
        assert!(contained.is_ok(), "the hook lies inside the project");
        let Ok(contained) = contained else {
            return;
        };
        let cap = crate::io_bounded::SMALL_FILE_CAP;
        let before = crate::io_bounded::read_beneath(&dir, contained.resolved(), cap);
        assert_eq!(
            before.as_deref(),
            Ok("customElements;"),
            "a regular in-project hook is read"
        );
        assert!(fs::remove_file(&hook).is_ok(), "remove hook");
        assert!(
            std::os::unix::fs::symlink(&planted, &hook).is_ok(),
            "swap in a link"
        );
        let after = crate::io_bounded::read_beneath(&dir, contained.resolved(), cap);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        assert_eq!(
            after,
            Err(ipe_fs_open::OpenRefusal::Link),
            "a hook swapped for a link must be refused"
        );
    }

    /// A webview request for a project whose `main` is not a web program is
    /// refused with the desktop packager's own refusal, and nothing is emitted.
    #[test]
    fn webview_intent_on_non_web_entry_refused() {
        const CLI_APP: &str = r#"module Main exposing (main)

import Ipe.Tea.Cli as Cli
import Ipe.Tea.Cli.Cmd
import Ipe.Tea.Cli.Sub
import Ipe.Ui.Cli as Ui
import Ipe.Ui.Cli exposing (Lines)

type Msg = Line String

type alias Model = { lines : List String }

init : () -> ( Model, Cmd Msg )
init _unit =
    ( { lines = [] }, Cmd.none )

update : Msg -> Model -> ( Model, Cmd Msg )
update _msg model =
    ( model, Cmd.none )

view : Model -> Lines Msg
view _model =
    Ui.text "ok"

subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.onLine Line

main =
    Cli.tea
        { init = init, update = update, view = view
        , subscriptions = subscriptions
        }
"#;
        let fixture = crate::RootFixture::main(CLI_APP).expect("fixture");
        let out =
            ipe_test_temp::temp_root().join(format!("ipe-webview-off-web-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let refused = build_project_into(
            &fixture.manifest_path(),
            OutTarget::Path(&out),
            &e2e_support::require_runtime().into_path_buf(),
            &BuildOptions::default(),
            crate::delivery::Delivery::web_desktop().host_intent(),
        );
        let refusal =
            crate::pack::desktop::require_webview(crate::pack::desktop::AppShape::Terminal)
                .expect_err("a terminal app has no webview window");
        let expected = CliError::Usage(text::Message::relay(&refusal));
        assert!(
            matches!(&refused, Err(CliError::Usage(_))),
            "not a usage refusal: {refused:?}"
        );
        let Err(err) = refused else {
            return;
        };
        assert_eq!(err.to_string(), expected.to_string());
        assert!(!out.exists(), "a refused build emitted output");
    }

    /// The served manifest shape of `manifest`, read from `manifest_path`.
    const fn served_manifest<'a>(
        manifest: &'a project::ProjectManifest,
        manifest_path: &'a Path,
    ) -> SettingsSource<'a> {
        SettingsSource::Manifest {
            manifest,
            manifest_path,
            host: crate::delivery::HostIntent::Served,
        }
    }

    /// Options with every verb-derived field set off its default.
    fn verb_options() -> BuildOptions {
        BuildOptions {
            target: ipe_ir::Target::WasmClient,
            intent: ipe_backend_rust::BuildIntent::Development,
            debugger: true,
            hot_appearance: true,
            ..BuildOptions::default()
        }
    }

    /// A manifest build reads the mount base, the public-env allowlist and the
    /// hydrate mode from `package.ipe`, and the verb-derived fields from the options.
    #[test]
    fn a_manifest_build_takes_its_browser_settings_from_the_manifest() {
        let tree =
            crate::project_root::SourceTree::main("module Main exposing (main)\n\nmain = 1\n")
                .field(r#"delivery = { browser = { basePath = "/app" } }"#)
                .field(r#"wasm = On { mode = Hydrate, publicEnv = [ "API_BASE_URL" ] }"#);
        let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
        let manifest_path = fixture.manifest_path();
        let manifest = project::parse_manifest(&manifest_path).expect("manifest parses");
        let options = verb_options();
        let settings = emit_settings(
            &served_manifest(&manifest, &manifest_path),
            &options,
            runtime_embed::BundleRole::Out,
        );
        assert_eq!(settings.mount_base.prefix(), "/app");
        assert!(settings.wasm_hydrate_mode, "`mode = Hydrate` is lost");
        assert_eq!(settings.wasm_public_env, vec!["API_BASE_URL".to_owned()]);
        assert_eq!(settings.target, options.target);
        assert_eq!(settings.intent, options.intent);
        assert_eq!(settings.debugger, options.debugger);
        assert_eq!(settings.hot_appearance, options.hot_appearance);
    }

    /// A manifest that declares no browser settings builds at the root with no
    /// public env and no hydrate mode, whatever the options carry.
    #[test]
    fn a_manifest_without_browser_settings_builds_at_the_root() {
        let tree =
            crate::project_root::SourceTree::main("module Main exposing (main)\n\nmain = 1\n");
        let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
        let manifest_path = fixture.manifest_path();
        let manifest = project::parse_manifest(&manifest_path).expect("manifest parses");
        let settings = emit_settings(
            &served_manifest(&manifest, &manifest_path),
            &verb_options(),
            runtime_embed::BundleRole::Out,
        );
        assert_eq!(settings.mount_base, MountBase::root());
        assert!(!settings.wasm_hydrate_mode);
        assert!(settings.wasm_public_env.is_empty());
    }

    /// A loose build declares no browser delivery: the root mount base, no
    /// public env and no hydrate mode, with the verb-derived fields carried over.
    #[test]
    fn a_loose_build_declares_no_browser_delivery() {
        let options = verb_options();
        let settings = emit_settings(
            &SettingsSource::Loose,
            &options,
            runtime_embed::BundleRole::Out,
        );
        assert_eq!(settings.mount_base, MountBase::root());
        assert!(!settings.wasm_hydrate_mode);
        assert!(settings.wasm_public_env.is_empty());
        assert_eq!(settings.target, options.target);
        assert_eq!(settings.intent, options.intent);
        assert!(settings.debugger);
        assert!(settings.hot_appearance);
    }

    /// The options the test runner builds with.
    fn test_runner_options() -> BuildOptions {
        BuildOptions {
            intent: ipe_backend_rust::BuildIntent::Development,
            ..BuildOptions::from_env().expect("BuildOptions from env")
        }
    }

    /// A test build of a manifest project folds the same settings as the
    /// project build but for its crate name: the test crate, not the identity.
    #[test]
    fn a_test_build_matches_the_project_build_but_for_its_crate_name() {
        let tree =
            crate::project_root::SourceTree::main("module Main exposing (main)\n\nmain = 1\n")
                .field("build = { database = Postgres }")
                .field(r#"delivery = { browser = { basePath = "/app" } }"#)
                .field(r#"wasm = On { mode = Hydrate, publicEnv = [ "API_BASE_URL" ] }"#);
        let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
        let manifest_path = fixture.manifest_path();
        let manifest = project::parse_manifest(&manifest_path).expect("manifest parses");
        let source = served_manifest(&manifest, &manifest_path);
        let options = test_runner_options();
        let test = emit_settings(&source, &options, runtime_embed::BundleRole::Scratch);
        let project = emit_settings(&source, &options, runtime_embed::BundleRole::Out);
        assert_eq!(test.db_driver, ipe_backend_rust::DbDriver::Postgres);
        assert_eq!(test.crate_name, ipe_backend_rust::CrateName::Test);
        let identity = ipe_backend_rust::crate_identity(
            &ipe_backend_rust::sanitize_cargo_name(manifest.name.as_str()),
            &canonical_project_dir(&manifest_path),
        );
        assert_eq!(
            project.crate_name,
            ipe_backend_rust::CrateName::Identity(identity)
        );
        let renamed = ipe_backend_rust::EmitSettings {
            crate_name: project.crate_name.clone(),
            ..test
        };
        // The derived equality reads every field, as the cache key fold does.
        assert_eq!(
            renamed, project,
            "a manifest setting is dropped on the test path"
        );
    }

    /// T16: the test runner serves no page, so a test build of a project
    /// listing frame origins trusts none and its entry is admitted, while the
    /// project build keeps the list.
    #[test]
    fn a_test_build_trusts_no_frame_origin() {
        let tree =
            crate::project_root::SourceTree::main("module Main exposing (main)\n\nmain = 1\n")
                .field(r#"delivery = { frameOrigins = [ "https://player.example" ] }"#);
        let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
        let manifest_path = fixture.manifest_path();
        let manifest = project::parse_manifest(&manifest_path).expect("manifest parses");
        let source = served_manifest(&manifest, &manifest_path);
        let options = test_runner_options();
        let test = emit_settings(&source, &options, runtime_embed::BundleRole::Scratch);
        let project = emit_settings(&source, &options, runtime_embed::BundleRole::Out);
        assert!(test.frame_origins.is_empty());
        assert_eq!(project.frame_origins, manifest.delivery.frame_origins);
        assert!(!project.frame_origins.is_empty());
        let runner = ipe_ir::Program {
            modules: Vec::new(),
            imports_unsafe_submodule: false,
            imported_web_capabilities: std::collections::BTreeSet::new(),
            effect_demands: Vec::new(),
        };
        assert!(matches!(frame_site_step(&runner, &test), Ok(())));
        assert!(matches!(
            frame_site_step(&runner, &project),
            Err(CliError::ProjectRefused(_))
        ));
    }

    /// A build without a manifest links the undeclared driver, and its test
    /// crate is the fixed test crate.
    #[test]
    fn a_project_without_a_manifest_tests_with_the_undeclared_driver() {
        let source = SettingsSource::Loose;
        assert_eq!(source.db_driver(), project::UNDECLARED_DB_DRIVER);
        let settings = emit_settings(
            &source,
            &test_runner_options(),
            runtime_embed::BundleRole::Scratch,
        );
        assert_eq!(settings.db_driver, project::UNDECLARED_DB_DRIVER);
        assert_eq!(settings.crate_name, ipe_backend_rust::CrateName::Test);
    }

    /// A gate build resolves no cache site, whatever the environment asks; a
    /// developer build takes what the environment names.
    #[test]
    fn gate_options_ignore_ipe_build_cache_env() {
        let out = Path::new("out");
        let env_asks = |_: &Path| Ok(Some(cache::CacheSite::Explicit(PathBuf::from("/cache"))));
        assert!(matches!(
            BuildOptions::gate().cache_site_from(out, env_asks),
            Ok(None)
        ));
        assert!(matches!(
            BuildOptions::default().cache_site_from(out, env_asks),
            Ok(Some(_))
        ));
    }

    /// A gate build links the embedded runtime as a dependency, whatever its
    /// `runtime_emit` says; a developer build follows `runtime_emit`.
    #[test]
    fn a_gate_build_always_links_the_embedded_runtime_dependency() {
        let gate = BuildOptions::gate();
        assert_eq!(gate.runtime_origin, runtime_embed::RuntimeOrigin::Gate);
        assert!(gate.links_runtime_dependency());
        let vendored_gate = BuildOptions {
            runtime_emit: RuntimeEmit::Vendored,
            ..BuildOptions::gate()
        };
        assert!(
            vendored_gate.links_runtime_dependency(),
            "a gate build has no vendored shape"
        );
        let developer = BuildOptions::default();
        assert_eq!(
            developer.runtime_origin,
            runtime_embed::RuntimeOrigin::Developer
        );
        assert!(!developer.links_runtime_dependency());
        assert!(
            BuildOptions {
                runtime_emit: RuntimeEmit::Linked,
                ..BuildOptions::default()
            }
            .links_runtime_dependency()
        );
    }

    fn project_with_asset(rel: &str, bytes: &[u8]) -> ipe_backend::EmittedProject {
        let mut files = BTreeMap::new();
        files.insert(
            ipe_backend::RelPath::new("src/main.rs").expect("valid rel path"),
            "fn main() {}\n".to_owned(),
        );
        let mut assets = BTreeMap::new();
        assets.insert(
            ipe_backend::RelPath::new(rel).expect("valid rel path"),
            ipe_backend::Asset::new(bytes.to_vec()),
        );
        ipe_backend::EmittedProject {
            files,
            cargo_toml: String::new(),
            uses_webview: false,
            links_web_runtime: false,
            assets,
        }
    }

    fn text_manifest(emitted: &ipe_backend::EmittedProject) -> BTreeMap<PathBuf, String> {
        emitted
            .files
            .iter()
            .map(|(rel, text)| (PathBuf::from(rel.as_str()), text.clone()))
            .collect()
    }

    /// An asset is written under `src/`, survives the prune that follows, is
    /// left untouched by a rebuild that carries the same bytes, and is pruned
    /// once the project stops carrying it.
    #[test]
    fn an_asset_is_written_kept_and_not_rewritten_when_unchanged() {
        let dir = ipe_test_temp::temp_root().join(format!(
            "ipe_reconcile_asset_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let owned = OwnedDir::claim(&dir).expect("claim temp dir");
        let emitted = project_with_asset("src/icon.png", b"\x89PNG-bytes");
        let manifest = text_manifest(&emitted);
        let assets = asset_manifest(&emitted, &manifest).expect("disjoint asset");
        let out = runtime_embed::BundleRole::Out;
        reconcile_emitted_project(&manifest, &assets, &owned, out).expect("first reconcile");
        let icon = dir.join("src").join("icon.png");
        assert_eq!(
            fs::read(&icon).expect("asset written"),
            b"\x89PNG-bytes".to_vec(),
            "the asset lands byte-exact"
        );
        let mtime_before = fs::metadata(&icon)
            .and_then(|m| m.modified())
            .expect("mtime");
        reconcile_emitted_project(&manifest, &assets, &owned, out).expect("second reconcile");
        assert!(icon.is_file(), "the prune keeps an asset");
        let mtime_after = fs::metadata(&icon)
            .and_then(|m| m.modified())
            .expect("mtime");
        assert_eq!(
            mtime_before, mtime_after,
            "an unchanged asset is not rewritten"
        );

        let without: BTreeMap<PathBuf, &[u8]> = BTreeMap::new();
        reconcile_emitted_project(&manifest, &without, &owned, out)
            .expect("reconcile without the asset");
        assert!(!icon.exists(), "a dropped asset is pruned");
        let _ = fs::remove_dir_all(&dir);
    }

    /// An asset whose path is also a text file's is a backend-invariant breach,
    /// refused before anything is written.
    #[test]
    fn an_asset_that_collides_with_a_text_file_is_refused() {
        let emitted = project_with_asset("src/main.rs", b"bytes");
        let manifest = text_manifest(&emitted);
        let refused = asset_manifest(&emitted, &manifest);
        assert!(
            refused.is_err(),
            "a colliding asset is refused, got {refused:?}"
        );
    }
}
