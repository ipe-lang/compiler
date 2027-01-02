use super::{
    BuildOptions, CliError, EmittedCrate, FlooredBuild, HeldBuild, NativeFinish, OutTarget,
    SourceGraph, analysis_graphs, analysis_root, analysis_target, attribute_canon_errors,
    attribute_post_link_error, backend_invariant_err, build_root_into, build_test_into,
    capabilities_including_served_widgets, create_source_root, emit_machine_error,
    emitted_bin_filename, entry_graphs, entry_modules, frame_infer_error, graph_over,
    home_to_source_map, lowering_check_query, lowering_check_target, module_missing,
    program_constructs_a_widget, run_build, runtime_context_for_message, working_dir,
    write_emitted_project,
};
use crate::api_surface::ModulePath;
use crate::cargo_step::{CargoOutput, CargoTarget, TestRunKey, Verbosity};
use crate::machine_output::{MachineOutput, MachineStatus};
use crate::output_dir::held::{BACKUP_SLOTS, BackedUp, HeldDir, RelativeLeaf};
use crate::output_dir::{
    EmitTarget, OutputArea, OutputRoot, OwnedDir, ProjectPaths, ReleaseMember,
};
use crate::project_root::{
    AnalysisTarget, EntrySet, FileArg, ProjectRoot, RootArg, SourceDir, WholeProject,
};
use crate::publisher::{AttestedActor, BlessedPublisher};
use crate::remote_ingest::{InheritedError, InheritedInput, InheritedRole, run_inherited};
use crate::screen::{Screen, Stream, Tone};
use crate::source_snapshot::{
    BuildRole, ClosureModules, Limits, SnapshotModule, SourceOrigin, SourceSnapshot, TestView,
    is_test_entry_module,
};
use crate::style::{GUTTER, TerminalSafe};
use crate::verb::{CheckVerb, Verb};
use crate::{
    Applicability, BTreeMap, Diagnostic, HelpLine, Interner, Path, PathBuf, Suggestion, Write,
    audit, cli_args, delivery, ffi, fmt, fs, index, pack, progress, project, publish, resolve,
    scratch, style, text, toolchain, version_check,
};
use zeroize::Zeroizing;

/// Whether a delivery-routed bundle is a fast development build or a production
/// distributable. `build web <host>` yields [`BundleProfile::Dev`]; `release web
/// <host>` yields [`BundleProfile::Release`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleProfile {
    /// A fast, unoptimised bundle for the inner loop — a debug binary and the
    /// per-OS layout for local inspection. The `build` verb's bundle.
    Dev,
    /// The production distributable — an optimised binary and the per-OS runner
    /// notes a distributor follows to sign and finish the artifact. The `release`
    /// verb's bundle.
    Release,
}

impl BundleProfile {
    /// The build intent the bundle's crate is emitted with.
    ///
    /// The `release` bundle is a shipped artifact, so it is a release build;
    /// the `build` bundle is a development build, like every `build` verb.
    pub const fn build_intent(self) -> ipe_backend_rust::BuildIntent {
        match self {
            Self::Dev => ipe_backend_rust::BuildIntent::Development,
            Self::Release => ipe_backend_rust::BuildIntent::Release,
        }
    }
}

pub use crate::delivery_set::BundleHost;

/// The posture a bundle is finished in, and where it is written.
///
/// A dev bundle writes `rust/` and `dist/` under the output root the build
/// resolved (`--out`, else the default). A release bundle writes them under
/// its own release member root (`release/<slug>/`), carried with the consent
/// witness, so a release bundle without a member place has no representation.
/// Neither place is created until a product is written. The posture also
/// carries the one held build the bundle is made from, so a release cannot be
/// packaged from a build other than the judged one.
pub enum BundleFinish<'a> {
    /// `ipe dev build`: a debug bundle under `output`.
    Dev {
        /// The held build being bundled.
        held: &'a HeldBuild,
        /// The output root the build resolved.
        output: OutputRoot,
    },
    /// `ipe release build`: an optimised bundle under `member`.
    Release {
        /// The release consent judged, holding the front end every emit reads.
        judged: &'a super::JudgedRelease<'a>,
        /// The database driver the profile's socket allowances follow.
        driver: ipe_backend_rust::DbDriver,
        /// The release member root this bundle writes under.
        member: ReleaseMember,
    },
}

impl<'a> BundleFinish<'a> {
    /// The held build this bundle is made from.
    const fn held(&self) -> &'a HeldBuild {
        match self {
            Self::Dev { held, .. } => held,
            Self::Release { judged, .. } => judged.held(),
        }
    }

    /// The native build posture this bundle's binary is finished in.
    const fn native(&self) -> NativeFinish<'a> {
        match self {
            Self::Dev { .. } => NativeFinish::Dev,
            Self::Release { judged, driver, .. } => NativeFinish::Release {
                consented: judged.consented(),
                driver: *driver,
            },
        }
    }

    /// The bundle profile this posture packages.
    const fn profile(&self) -> BundleProfile {
        match self {
            Self::Dev { .. } => BundleProfile::Dev,
            Self::Release { .. } => BundleProfile::Release,
        }
    }

    /// The emitted crate's place, `rust/` under the root or the member,
    /// claimed when the crate is written.
    fn crate_target(&self) -> EmitTarget {
        match self {
            Self::Dev { output, .. } => EmitTarget::Area(output.area(&[OutputArea::Rust])),
            Self::Release { member, .. } => EmitTarget::Member(member.area(OutputArea::Rust)),
        }
    }

    /// The client desktop shell crate's place, `client-shell/` under the root
    /// or the member, claimed when the crate is written.
    fn shell_target(&self) -> EmitTarget {
        match self {
            Self::Dev { output, .. } => EmitTarget::Area(output.area(&[OutputArea::ClientShell])),
            Self::Release { member, .. } => {
                EmitTarget::Member(member.area(OutputArea::ClientShell))
            }
        }
    }

    /// Claim the directory the packaged bundles go in: `dist/` under the
    /// root or the member.
    fn dist_dir(&self) -> Result<OwnedDir, CliError> {
        match self {
            Self::Dev { output, .. } => output.claim_area(&[OutputArea::Dist]),
            Self::Release { member, .. } => member.area(OutputArea::Dist).claim(),
        }
    }

    /// The output root the mobile shell's `web client` bundle build is handed:
    /// the root, or the member root.
    ///
    /// The levels above a member root are claimed first, so the build, which
    /// claims its own root only when it writes, never creates them unowned.
    ///
    /// # Errors
    /// As [`ReleaseMember::claim_parent`] and [`ReleaseMember::path`].
    fn wasm_root(&self) -> Result<PathBuf, CliError> {
        match self {
            Self::Dev { output, .. } => Ok(output.path().to_path_buf()),
            Self::Release { member, .. } => {
                member.claim_parent()?;
                member.path()
            }
        }
    }

    /// The claimed emitted crate holding the `www/` tree the mobile shell's
    /// `web client` bundle build produced under [`Self::wasm_root`].
    ///
    /// A dev build writes it in `rust/www/`; a release build in its own member
    /// `release/<web client slug>/rust/www/` under the root it was handed.
    fn wasm_crate(&self, project: &ProjectPaths) -> Result<OwnedDir, CliError> {
        match self {
            Self::Dev { output, .. } => output.claim_area(&[OutputArea::Rust]),
            Self::Release { member, .. } => {
                let slug =
                    crate::delivery_set::PlannedDelivery::release(MOBILE_BUNDLE_DELIVERY, None)
                        .map_err(|e| CliError::Pipeline {
                            file: PathBuf::new(),
                            src: String::new(),
                            diag: Box::new(ipe_diagnostics::Diagnostic::CompilerBug {
                                where_: "mobile bundle delivery",
                                detail: format!(
                                    "`{MOBILE_BUNDLE_DELIVERY}` has no release route: {e}"
                                ),
                            }),
                        })?
                        .slug()?;
                OutputRoot::at(member.claim()?.path(), project)?
                    .release_member(&slug)
                    .area(OutputArea::Rust)
                    .claim()
            }
        }
    }
}

/// Produce the delivery-routed application bundle for a resolved `web <host>`
/// delivery — the single entry point `build`/`release` call once they know the
/// bundle host and profile.
///
/// `web desktop` lays out a webview-native desktop bundle; `web client desktop`
/// builds the client-wasm SPA and packs it into a fixed native desktop shell;
/// `web client ios|android` builds the client-wasm SPA and lays out a native
/// mobile system-webview shell.
/// The permission-manifest derivation ([`pack::permissions`]) remains the single
/// source of truth for what each bundle may do — this routing never authors a
/// permission, only chooses which packager runs.
///
/// # Errors
/// A [`pack::desktop::DesktopRefusal`] / [`pack::mobile::MobileRefusal`] wrapped
/// as [`CliError::Usage`] when the app's shape/target does not fit the host;
/// the underlying build's errors; [`CliError::Io`] on any filesystem failure.
pub fn bundle_delivery(host: BundleHost, finish: BundleFinish<'_>) -> Result<Packaged, CliError> {
    match host {
        BundleHost::Desktop => pack_desktop(finish),
        BundleHost::ClientDesktop => pack_client_desktop(finish),
        BundleHost::Mobile(os) => pack_mobile(os, finish),
    }
}

// ── Pure gate layer ──────────────────────────────────────────────────────────
//
// These functions carry the fail-closed security gates (shape + permission
// validation) that must fire BEFORE any cargo build or I/O. They accept only
// typed values already parsed from the manifest, so they are exercisable in
// unit tests without a real project on disk.

/// The desktop app shape a classified `main` shape packages as.
pub const fn desktop_app_shape(shape: delivery::Shape) -> pack::desktop::AppShape {
    match shape {
        delivery::Shape::Web => pack::desktop::AppShape::WebView,
        delivery::Shape::Tui | delivery::Shape::Cli => pack::desktop::AppShape::Terminal,
        // A `script` renders nothing and a `worker` runs a view-less loop (a
        // server is a `script` running `Server.listen`, rendering http rather
        // than a desktop window); all classify as a plain program so the
        // webview gate refuses them by name.
        delivery::Shape::Script | delivery::Shape::Worker => pack::desktop::AppShape::Program,
    }
}

/// Gate the desktop bundle's app shape: refuse any shape that is not a `Web`
/// app.
///
/// This is the principle-1 fail-closed gate that fires BEFORE any cargo build.
/// It delegates to [`pack::desktop::require_webview`], which is the single
/// source of truth for the webview requirement.
///
/// # Errors
/// [`CliError::Usage`] wrapping [`pack::desktop::DesktopRefusal`] when the
/// shape is not webview-capable.
pub fn validate_desktop_shape(built: delivery::Shape) -> Result<(), CliError> {
    pack::desktop::require_webview(desktop_app_shape(built))
        .map_err(|r| CliError::Usage(crate::text::Message::relay(&r)))
}

/// Build the [`pack::mobile::WebSpaCapability`] from `built`, the shape the
/// built program's `main` pins.
#[must_use]
pub fn classify_mobile_spa_cap(built: delivery::Shape) -> pack::mobile::WebSpaCapability {
    pack::mobile::WebSpaCapability {
        shape_is_web: built == delivery::Shape::Web,
    }
}

/// Gate the mobile bundle's web-SPA capability: refuse any shape that is not a
/// `Web` app.
///
/// This is the principle-1 fail-closed gate that fires BEFORE any wasm build.
/// It delegates to [`pack::mobile::require_web_spa`], the single source of
/// truth for the web-SPA requirement. The manifest's `wasm` field is not read:
/// the `web client` delivery derives the wasm target by itself
/// ([`super::derive_target`]), so a `Web` app with no `wasm` field builds the
/// bundle the shell hosts.
///
/// # Errors
/// [`CliError::Usage`] wrapping [`pack::mobile::MobileRefusal`] when the
/// shape is not a `Web` app.
pub fn validate_mobile_shape(built: delivery::Shape) -> Result<(), CliError> {
    let cap = classify_mobile_spa_cap(built);
    pack::mobile::require_web_spa(cap).map_err(|r| CliError::Usage(crate::text::Message::relay(&r)))
}

/// Every refusal [`BundleAssembler::gate_mobile`] runs before it mints a
/// [`GatedMobile`]: the shape gate ([`validate_mobile_shape`]), then the push
/// configuration a mobile shell needs to register when the project accepts
/// push.
///
/// # Errors
/// [`CliError::Usage`] wrapping a [`pack::mobile::MobileRefusal`] when the
/// shape is not a `Web` app, or when the project accepts push but
/// names no `delivery.mobile.push`.
pub fn validate_mobile_pack(
    manifest: &project::ProjectManifest,
    built: delivery::Shape,
) -> Result<(), CliError> {
    validate_mobile_shape(built)?;
    manifest
        .mobile_push()
        .map_err(|project::PushUnconfigured| {
            CliError::Usage(crate::text::Message::relay(
                &pack::mobile::MobileRefusal::PushUnconfigured,
            ))
        })?;
    Ok(())
}

/// Why a `web client desktop` bundle is refused before any build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientDesktopRefusal {
    /// The project accepts push or names push identifiers: a custom scheme is
    /// not a secure context for a push service worker on every desktop
    /// webview, so a push worker has no desktop representation.
    Push,
    /// The bundle id cannot name the app's private storage directory.
    StorageKey {
        /// The refused bundle id.
        id: String,
        /// Why it is not a storage key.
        reason: ipe_runtime_rust::app_data::StorageKeyRefusal,
    },
    /// `delivery.servers` names an origin the shell's local origin would be
    /// one with.
    LocalOrigin {
        /// The refused origin, in its `https` form.
        origin: String,
    },
}

impl std::fmt::Display for ClientDesktopRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Push => f.write_str(text::client_desktop_push()),
            Self::StorageKey { id, reason } => {
                f.write_str(&text::client_desktop_storage_key(id, reason))
            }
            Self::LocalOrigin { origin } => f.write_str(&text::client_desktop_local_origin(origin)),
        }
    }
}

impl ClientDesktopRefusal {
    /// The refusal as the project refusal the command reports.
    fn into_cli(self) -> CliError {
        CliError::ProjectRefused(text::Message::relay(&self))
    }
}

/// Every refusal [`BundleAssembler::gate_client_desktop`] runs before it
/// mints a [`GatedClientDesktop`]: the client bundle shape gate
/// ([`validate_mobile_shape`], the one check every client-bundle packer runs),
/// then push, then the storage key the bundle id must parse as.
///
/// Returns the parsed storage key, the only form the shell is handed.
///
/// # Errors
/// [`CliError::Usage`] wrapping a [`pack::mobile::MobileRefusal`] when the
/// shape is not a `Web` app; [`CliError::ProjectRefused`] carrying
/// [`ClientDesktopRefusal::Push`] when the project accepts push or
/// names push identifiers, and [`ClientDesktopRefusal::StorageKey`]
/// when the bundle id is not a storage key.
pub fn validate_client_desktop_pack(
    manifest: &project::ProjectManifest,
    built: delivery::Shape,
) -> Result<ipe_runtime_rust::app_data::StorageKey, CliError> {
    validate_mobile_shape(built)?;
    // Read through the pin the pack later builds from, so the refusal and the
    // pack judge one reading of the manifest.
    let pin = pack::mobile::ManifestPin::of(manifest);
    let accepts_push = pin
        .accepts()
        .contains(&ipe_ir::Capability::JsPort(ipe_ir::WebCapability::Push));
    if accepts_push || pin.push().is_some() {
        return Err(ClientDesktopRefusal::Push.into_cli());
    }
    let id = client_desktop_bundle_id(manifest);
    ipe_runtime_rust::app_data::StorageKey::parse(id.as_str()).map_err(|reason| {
        ClientDesktopRefusal::StorageKey {
            id: id.as_str().to_owned(),
            reason,
        }
        .into_cli()
    })
}

/// The bundle id of a `web client desktop` app: the declared
/// `delivery.mobile.bundleId`, else the one derived from the name, as every
/// app bundle resolves it.
fn client_desktop_bundle_id(manifest: &project::ProjectManifest) -> project::BundleId {
    manifest
        .delivery
        .mobile
        .bundle_id
        .clone()
        .unwrap_or_else(|| project::BundleId::derived(manifest.name.as_str()))
}

/// The manifest's `icon`, read beneath the project `root` before any of it is packed.
///
/// # Errors
/// As [`crate::pwa_icon::PackIcon::read`].
fn read_pack_icon(
    root: &Path,
    icon: Option<&Path>,
) -> Result<Option<crate::pwa_icon::PackIcon>, CliError> {
    icon.map(|path| crate::pwa_icon::PackIcon::read(root, path))
        .transpose()
}

/// The summary a packed desktop bundle prints: what was packed, where, the
/// webview runtime note and, off Linux, the runner note.
fn desktop_summary(name: &str, os: pack::desktop::DesktopOs, root: &Path) -> String {
    use std::fmt::Write as _;

    let mut body = format!(
        "packaged `{name}` for {} → {}\n  {}\n",
        os.as_str(),
        root.display(),
        os.webview_runtime_note()
    );
    if os != pack::desktop::DesktopOs::Linux {
        let _ = writeln!(
            body,
            "  note: the {} bundle layout is written here, but a signed, runnable {} \
             artifact must be produced on a {} runner (unsigned; cross-tooling out of scope).",
            os.as_str(),
            os.as_str(),
            os.as_str()
        );
    }
    body
}

/// A materialised host bundle and the summary a person reads about it.
///
/// Assembly prints nothing: the caller decides whether the summary is shown, so
/// a machine-format command never carries a human screen.
#[derive(Debug)]
pub struct Packaged {
    /// The bundle's root on disk.
    pub root: PathBuf,
    /// The OS the bundle is packed for.
    pub os: &'static str,
    /// What was packed, where, and what is left to finish it.
    pub summary: String,
}

impl Packaged {
    /// The summary shown in `format`, `None` in a machine layout, which
    /// reports the bundle as a record instead.
    #[must_use]
    pub fn human_summary(&self, format: crate::cli_args::OutputFormat) -> Option<&str> {
        match format {
            crate::cli_args::OutputFormat::Human => Some(&self.summary),
            crate::cli_args::OutputFormat::Plain | crate::cli_args::OutputFormat::Json => None,
        }
    }

    /// Show the summary, in the human layout only.
    pub fn announce(&self, format: crate::cli_args::OutputFormat) {
        if let Some(summary) = self.human_summary(format) {
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .line(crate::screen::Tone::Text, summary)
                .emit();
        }
    }
}

// ── Assembly seam ─────────────────────────────────────────────────────────────
//
// `BundleAssembler` owns the cargo-spawn and filesystem I/O that must happen
// after the pure gates pass. `pack_desktop` and `pack_mobile` are thin wrappers
// that run the gates over the held build, then delegate here.

/// Owns the cargo-build and filesystem materialisation steps for a bundle.
///
/// The I/O half of the seam, never the validation half. It is unreachable
/// except through a gate witness ([`GatedDesktop`] / [`GatedMobile`]): its
/// constructor and assembly methods are private, so no in-crate caller can
/// obtain a runnable assembler without first passing the fail-closed shape gate
/// that mints the witness. "Assemble an ungated shape" has no representation.
struct BundleAssembler<'a> {
    held: &'a HeldBuild,
    profile: BundleProfile,
    finish: BundleFinish<'a>,
}

/// A desktop-shape gate witness: proof that [`validate_desktop_shape`] passed
/// for the wrapped assembler. The ONLY way to obtain one is
/// [`BundleAssembler::gate_desktop`], which runs the gate first; its
/// [`assemble`](GatedDesktop::assemble) is the sole entry to desktop assembly.
/// It carries the webview proof the gate minted, so the packaged app is always
/// emitted for the webview host.
pub struct GatedDesktop<'a> {
    assembler: BundleAssembler<'a>,
    webview: delivery::WebViewProof,
}

/// A mobile-shape gate witness: proof that [`validate_mobile_shape`] passed for
/// the wrapped assembler. The ONLY way to obtain one is
/// [`BundleAssembler::gate_mobile`], which runs the gate first; its
/// [`assemble`](GatedMobile::assemble) is the sole entry to mobile assembly.
pub struct GatedMobile<'a>(BundleAssembler<'a>);

/// A client-desktop gate witness: proof that [`validate_client_desktop_pack`]
/// passed for the wrapped assembler, carrying the storage key it parsed. The
/// ONLY way to obtain one is [`BundleAssembler::gate_client_desktop`]; its
/// [`assemble`](GatedClientDesktop::assemble) is the sole entry to
/// client-desktop assembly.
pub struct GatedClientDesktop<'a> {
    assembler: BundleAssembler<'a>,
    storage_key: ipe_runtime_rust::app_data::StorageKey,
}

impl GatedClientDesktop<'_> {
    /// Build the wasm SPA and pack it into the desktop shell. Reachable only
    /// by holding this witness, so the gate is already proven passed.
    ///
    /// # Errors
    /// As [`BundleAssembler::assemble_client_desktop`].
    pub fn assemble(self, os: pack::desktop::DesktopOs) -> Result<Packaged, CliError> {
        self.assembler
            .assemble_client_desktop(os, &self.storage_key)
    }
}

impl GatedDesktop<'_> {
    /// Emit + compile the app and materialise the desktop bundle. Reachable
    /// only by holding this witness, so the shape gate is already proven passed.
    ///
    /// # Errors
    /// Build/emit errors from the underlying compile; [`CliError::Io`] on any
    /// filesystem failure while materialising the bundle.
    pub fn assemble(self, os: pack::desktop::DesktopOs) -> Result<Packaged, CliError> {
        self.assembler.assemble_desktop(os, self.webview)
    }

    /// Emit the packaged app's crate into `out` without running cargo.
    ///
    /// # Errors
    /// Build/emit errors from the underlying compile.
    #[cfg(test)]
    pub fn emit(&self, out: OutTarget<'_>) -> Result<EmittedCrate, CliError> {
        self.assembler.emit_desktop(out, self.webview)
    }
}

impl GatedMobile<'_> {
    /// Build the wasm SPA and materialise the mobile shell. Reachable only by
    /// holding this witness, so the shape gate is already proven passed.
    ///
    /// # Errors
    /// The wasm build's own errors; [`CliError::Io`] on any filesystem failure
    /// while collecting the bundle or materialising the shell.
    pub fn assemble(self, os: pack::mobile::MobileOs) -> Result<Packaged, CliError> {
        self.0.assemble_mobile(os)
    }
}

impl<'a> BundleAssembler<'a> {
    /// Construct an assembler for the build `finish` holds.
    /// Private: a runnable assembler is reachable only through a gate witness.
    const fn new(finish: BundleFinish<'a>) -> Self {
        Self {
            held: finish.held(),
            profile: finish.profile(),
            finish,
        }
    }

    /// The manifest of the held build.
    const fn manifest(&self) -> &'a project::ProjectManifest {
        self.held.root().manifest()
    }

    /// Run the desktop shape gate ([`validate_desktop_shape`]) and, only when it
    /// passes, mint a [`GatedDesktop`] witness wrapping the assembler. This is
    /// the sole constructor of a runnable desktop assembler, so ungated desktop
    /// assembly is unrepresentable.
    ///
    /// # Errors
    /// [`CliError::Usage`] wrapping a [`pack::desktop::DesktopRefusal`] when
    /// the shape is not webview-capable.
    pub fn gate_desktop(finish: BundleFinish<'a>) -> Result<GatedDesktop<'a>, CliError> {
        let held = finish.held();
        validate_desktop_shape(held.shape())?;
        // The desktop packager ships the `web desktop` delivery, so the gate
        // that admitted the shape mints its webview proof.
        let delivery::HostIntent::WebView(webview) =
            delivery::Delivery::web_desktop().host_intent()
        else {
            // `web desktop` always resolves to the webview host; were it not
            // to, the packager refuses rather than bundle a served program.
            return Err(CliError::Usage(crate::text::Message::relay(
                &pack::desktop::DesktopRefusal::NotWebView {
                    shape: pack::desktop::AppShape::Program.as_str(),
                },
            )));
        };
        Ok(GatedDesktop {
            assembler: Self::new(finish),
            webview,
        })
    }

    /// Run the mobile shape gate ([`validate_mobile_shape`]) and, only when it
    /// passes, mint a [`GatedMobile`] witness wrapping the assembler. This is the
    /// sole constructor of a runnable mobile assembler, so ungated mobile
    /// assembly is unrepresentable.
    ///
    /// # Errors
    /// [`CliError::Usage`] wrapping a [`pack::mobile::MobileRefusal`] when
    /// the shape is not a wasm-enabled `Web` app, or when the project accepts
    /// push but names no `delivery.mobile.push`.
    pub fn gate_mobile(finish: BundleFinish<'a>) -> Result<GatedMobile<'a>, CliError> {
        let held = finish.held();
        validate_mobile_pack(held.root().manifest(), held.shape())?;
        Ok(GatedMobile(Self::new(finish)))
    }

    /// Run the client-desktop gate ([`validate_client_desktop_pack`]) and,
    /// only when it passes, mint a [`GatedClientDesktop`] witness. The sole
    /// constructor of a runnable client-desktop assembler.
    ///
    /// # Errors
    /// As [`validate_client_desktop_pack`].
    pub fn gate_client_desktop(
        finish: BundleFinish<'a>,
    ) -> Result<GatedClientDesktop<'a>, CliError> {
        let held = finish.held();
        let storage_key = validate_client_desktop_pack(held.root().manifest(), held.shape())?;
        Ok(GatedClientDesktop {
            assembler: Self::new(finish),
            storage_key,
        })
    }

    /// Emit the desktop app's crate into `out` for the webview host `webview`
    /// proves.
    ///
    /// # Errors
    /// Build/emit errors from the underlying compile.
    fn emit_desktop(
        &self,
        out: OutTarget<'_>,
        webview: delivery::WebViewProof,
    ) -> Result<EmittedCrate, CliError> {
        // A release bundle links the compiler's embedded runtime only.
        let runtime_origin = match self.finish {
            BundleFinish::Dev { .. } => crate::runtime_embed::RuntimeOrigin::Developer,
            BundleFinish::Release { .. } => crate::runtime_embed::RuntimeOrigin::Release,
        };
        let options = BuildOptions {
            intent: self.profile.build_intent(),
            runtime_origin,
            ..BuildOptions::from_env()?
        };
        let runtime = crate::runtime_embed::RuntimeSource::resolve(
            options.runtime_origin,
            None,
            crate::runtime_embed::RuntimeRemedy::EnvOnly,
        )?;
        let host = delivery::HostIntent::WebView(webview);
        match &self.finish {
            BundleFinish::Dev { .. } => build_root_into(self.held, out, &runtime, &options, host),
            BundleFinish::Release { judged, .. } => judged.emit(out, &runtime, &options, host),
        }
    }

    /// Emit + compile the app to a binary, generate the desktop bundle layout,
    /// and materialise (Linux) or describe (macOS/Windows) the bundle on disk.
    /// Private: reached only through a [`GatedDesktop`] witness, so the shape
    /// gate is already proven passed.
    ///
    /// # Errors
    /// Build/emit errors from the underlying compile; [`CliError::Io`] on any
    /// filesystem failure while materialising the bundle.
    fn assemble_desktop(
        &self,
        os: pack::desktop::DesktopOs,
        webview: delivery::WebViewProof,
    ) -> Result<Packaged, CliError> {
        let manifest = self.manifest();
        let identity = pack::desktop::BundleIdentity::new(
            manifest.name.as_str(),
            manifest
                .version
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            crate::project::BundleId::derived(manifest.name.as_str()),
        );
        let accepts = &manifest.capabilities_accept;
        let icon = manifest.icon.as_deref();

        let layout = pack::desktop::layout(os, &identity, accepts, icon)?;
        let icon = read_pack_icon(&manifest.root, icon)?;

        // Emit + compile the project to a binary. A webview app carries the
        // system webview as a dynamic dependency, so this is a plain
        // (non-static) native build.
        let rust_target = self.finish.crate_target();
        let crate_dir = self.emit_desktop(OutTarget::Proven(&rust_target), webview)?;

        let cargo_bin = toolchain::require_cargo(toolchain::ToolIntent::Build)?;
        // A `release web desktop` bundle carries an optimised binary and its
        // consented floor; the `build` dev bundle carries a plain debug one and
        // the development marker.
        let finish = self.finish.native();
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
            target: CargoTarget::Host,
            target_dir: &target_dir,
            output: CargoOutput::Human(Verbosity::Progress),
            what: "the desktop app",
            runtime: None,
        };
        let artifacts = build.artifact_dir();
        build.run()?;

        // Read the compiled binary back from the directory the build's own
        // posture names, then materialise (Linux) or describe (macOS/Windows).
        let bin_name = emitted_bin_filename(crate_dir.path())?;
        let binary = artifacts.join(&bin_name);

        let dist = self.finish.dist_dir()?.child(os.as_str())?;
        let bundle_root = pack::desktop::materialise(&layout, &binary, icon.as_ref(), &dist)?;

        let summary = desktop_summary(manifest.name.as_str(), os, &bundle_root);
        Ok(Packaged {
            root: bundle_root,
            os: os.as_str(),
            summary,
        })
    }

    /// Build the wasm SPA, collect its `www/` tree, generate the mobile shell
    /// layout, and materialise the shell on disk. Private: reached only through
    /// a [`GatedMobile`] witness, so the shape gate is already proven passed.
    ///
    /// The shell is laid out from the manifest's [`pack::mobile::ManifestPin`],
    /// the fields the wasm build also reads into the bundle; a pinned field that
    /// changes while the build runs is refused before any shell is written.
    ///
    /// # Errors
    /// The wasm build's own errors; [`CliError::Usage`] wrapping
    /// [`pack::mobile::MobileRefusal::ManifestChanged`] when a pinned manifest
    /// field changed during the build; [`CliError::Io`] on any filesystem failure
    /// while collecting the bundle or materialising the shell.
    fn assemble_mobile(&self, os: pack::mobile::MobileOs) -> Result<Packaged, CliError> {
        let manifest = self.manifest();
        let pin = pack::mobile::ManifestPin::of(manifest);
        let shell = pack::mobile::ShellIdentity::of(manifest);
        let icon = manifest.icon.as_deref();

        // Build the `web client` bundle into the project's output root, then
        // collect its `www/` tree from the profile's crate. The wasm bundle
        // pipeline (emit + cargo + wasm-bindgen) is the single source of the
        // hostable bundle; invoking it through this binary keeps that pipeline
        // authoritative rather than re-implemented here.
        let project = ProjectPaths::from_manifest(manifest);
        let wasm_root = self.finish.wasm_root()?;
        let manifest_path = self.held.manifest_path();
        build_under_pinned_manifest(manifest_path, &pin, || {
            build_wasm_for_mobile(manifest_path, &wasm_root, self.profile)
        })?;
        // The SPA is read through the owned crate, proven the directory that
        // was claimed; a symlinked `www/` is refused so the shell can never
        // pick up files from outside the build output.
        let wasm_crate = self.finish.wasm_crate(&project)?;
        let bundle = crate::bundle_www::SpaBundle::from_crate(&wasm_crate)
            .map_err(|e| CliError::Usage(crate::text::Message::relay(&e)))?;

        let layout = pack::mobile::layout(os, self.profile, &shell, &pin, &bundle, icon)?;
        let icon = read_pack_icon(&manifest.root, icon)?;

        let dist = self.finish.dist_dir()?.child(os.as_str())?;
        let shell_root = pack::mobile::materialise(&layout, icon.as_ref(), &dist)?;

        let note = mobile_release_note(os);
        let summary = format!(
            "packaged `{}` for {} → {}\n  {note}",
            manifest.name,
            os.as_str(),
            shell_root.display()
        );
        Ok(Packaged {
            root: shell_root,
            os: os.as_str(),
            summary,
        })
    }

    /// The runtime the desktop shell crate links and the floor its `main`
    /// carries, both of this build's profile.
    ///
    /// # Errors
    /// The runtime resolver's refusal.
    fn shell_runtime(
        &self,
    ) -> Result<
        (
            crate::runtime_embed::RuntimeSource,
            crate::run_sandbox::EmitFloor,
        ),
        CliError,
    > {
        let runtime_origin = match self.finish {
            BundleFinish::Dev { .. } => crate::runtime_embed::RuntimeOrigin::Developer,
            BundleFinish::Release { .. } => crate::runtime_embed::RuntimeOrigin::Release,
        };
        let runtime = crate::runtime_embed::RuntimeSource::resolve(
            runtime_origin,
            None,
            crate::runtime_embed::RuntimeRemedy::EnvOnly,
        )?;
        let floor =
            crate::run_sandbox::EmitFloor::of(self.profile.build_intent(), ipe_ir::Target::Native);
        Ok((runtime, floor))
    }

    /// Build the wasm SPA, pack it into the fixed desktop shell crate, build
    /// the shell, and lay the desktop bundle out around its binary. Private:
    /// reached only through a [`GatedClientDesktop`] witness.
    ///
    /// The bundle's page policy and the shell's `Content-Security-Policy`
    /// header are one rendered value: the page's served meta is swapped for
    /// it, and the shell table carries it as the header.
    ///
    /// # Errors
    /// [`CliError::ProjectRefused`] carrying
    /// [`ClientDesktopRefusal::LocalOrigin`] for a pinned loopback
    /// server; the wasm build's own errors; [`CliError::Usage`] wrapping
    /// [`pack::mobile::MobileRefusal::ManifestChanged`] when a pinned manifest
    /// field changed during the build; [`CliError::ProjectRefused`] carrying
    /// the [`crate::bundle_www::BundleError`] the policed publish refuses; the
    /// shell build's errors; [`CliError::Io`] on any filesystem failure.
    fn assemble_client_desktop(
        &self,
        os: pack::desktop::DesktopOs,
        storage_key: &ipe_runtime_rust::app_data::StorageKey,
    ) -> Result<Packaged, CliError> {
        let manifest = self.manifest();
        let pin = pack::mobile::ManifestPin::of(manifest);
        let (swaps, header) = client_desktop_policy(&pin, os)?;

        let project = ProjectPaths::from_manifest(manifest);
        let wasm_root = self.finish.wasm_root()?;
        let manifest_path = self.held.manifest_path();
        build_under_pinned_manifest(manifest_path, &pin, || {
            build_wasm_for_mobile(manifest_path, &wasm_root, self.profile)
        })?;
        let wasm_crate = self.finish.wasm_crate(&project)?;

        // The shell crate is written first, then its `www/` from one held
        // read of the bundle; the table names exactly the paths that read
        // published, so the embedded files and the table cannot disagree.
        let (runtime, floor) = self.shell_runtime()?;
        let shell_target = self.finish.shell_target();
        let shell_dir = shell_target.claim()?;
        let (_, paths) = crate::bundle_www::publish_policed_www(&wasm_crate, &shell_dir, &swaps)?;
        let site = client_shell_site(manifest.name.as_str(), storage_key, &pin, &header, paths)?;
        let emitted = ipe_backend_rust::client_shell::emit_client_shell(&site)
            .map_err(backend_invariant_err)?;
        let crate_dir = write_emitted_project(
            &emitted,
            &crate::output_dir::EmitTarget::Claimed {
                dir: shell_dir,
                project: Some(project),
            },
            &runtime,
            None,
            false,
            floor,
            &ipe_backend_rust::RuntimeDepPlacement::Bundled,
        )?;

        let identity = pack::desktop::BundleIdentity::new(
            manifest.name.as_str(),
            manifest
                .version
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            client_desktop_bundle_id(manifest),
        );
        let icon = manifest.icon.as_deref();
        let layout = pack::desktop::layout(os, &identity, pin.accepts(), icon)?;
        let icon = read_pack_icon(&manifest.root, icon)?;

        let cargo_bin = toolchain::require_cargo(toolchain::ToolIntent::Build)?;
        let finish = self.finish.native();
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
            target: CargoTarget::Host,
            target_dir: &target_dir,
            output: CargoOutput::Human(Verbosity::Progress),
            what: "the desktop shell",
            runtime: None,
        };
        let artifacts = build.artifact_dir();
        build.run()?;
        let binary = artifacts.join(emitted_bin_filename(crate_dir.path())?);

        let dist = self.finish.dist_dir()?.child(os.as_str())?;
        let bundle_root = pack::desktop::materialise(&layout, &binary, icon.as_ref(), &dist)?;
        let summary = desktop_summary(manifest.name.as_str(), os, &bundle_root);
        Ok(Packaged {
            root: bundle_root,
            os: os.as_str(),
            summary,
        })
    }
}

/// The client desktop page's policy swaps and its shell's header, rendered from one reach.
///
/// The header is the worker-free bundle policy. The gate refuses push, so the
/// one served meta the page can hold is the worker-free one, and its swap
/// renders the same value the header carries.
///
/// # Errors
/// [`CliError::ProjectRefused`] carrying [`ClientDesktopRefusal::LocalOrigin`]
/// for a pinned loopback server, or relaying the reach's other refusal.
fn client_desktop_policy(
    pin: &pack::mobile::ManifestPin,
    os: pack::desktop::DesktopOs,
) -> Result<(Vec<crate::bundle_www::PolicySwap>, String), CliError> {
    use ipe_runtime_rust::csp;

    let reach = pin
        .reach(csp::BundleHost::DesktopScheme(os.scheme_spelling()))
        .map_err(|refusal| match refusal {
            pack::mobile::MobileRefusal::AssetOriginListed { origin } => {
                ClientDesktopRefusal::LocalOrigin {
                    origin: origin.https(),
                }
                .into_cli()
            }
            other => CliError::ProjectRefused(text::Message::relay(&other)),
        })?;
    let header =
        csp::ContentSecurityPolicy::for_bundle(&reach, csp::BundleWorker::None).header_value();
    Ok((pin.policy_swaps(&reach), header))
}

/// The shell table for the bundle published at `paths`, keyed by `storage_key`.
///
/// # Errors
/// A compiler bug when the published bundle is not a shell table: a
/// published `www/` always holds `index.html` and no path twice.
fn client_shell_site(
    name: &str,
    storage_key: &ipe_runtime_rust::app_data::StorageKey,
    pin: &pack::mobile::ManifestPin,
    header: &str,
    paths: Vec<ipe_runtime_rust::encoding::BundlePath>,
) -> Result<ipe_backend_rust::client_shell::ShellSite, CliError> {
    ipe_backend_rust::client_shell::ShellSite::new(
        name,
        storage_key,
        pin.base().clone(),
        header,
        paths,
    )
    .map_err(|refusal| {
        backend_invariant_err(ipe_diagnostics::Diagnostic::CompilerBug {
            where_: "client desktop shell table",
            detail: format!("the published bundle is not a shell table: {refusal}"),
        })
    })
}

/// The note shown under a materialised mobile shell: the platform note, and —
/// for Android, whose toolchain runs on this host — the build steps indented
/// under it.
///
/// One renderer over [`pack::mobile::android_build_steps`] composes the
/// layout, so the CLI note and the README (`pack::mobile::android_readme`)
/// both carry the same catalog steps rather than each assembling its own copy.
fn mobile_release_note(os: pack::mobile::MobileOs) -> String {
    if !os.build_runs_on_linux() {
        return crate::text::mobile_ios_note().to_owned();
    }
    let mut note = crate::text::mobile_android_note().to_owned();
    for line in pack::mobile::android_build_steps().lines() {
        note.push_str("\n    ");
        note.push_str(line);
    }
    note
}

/// `build|release web desktop [<path>]` — build the app and lay out a
/// self-contained desktop bundle for the host OS.
///
/// A webview app is required: an app whose `programs` shape is declared
/// non-`WebView` is a typed refusal ([`pack::desktop::DesktopRefusal::NotWebView`])
/// naming its shape. The macOS `Info.plist` permission keys come only from the
/// permission derivation ([`pack::permissions`]).
///
/// The Linux bundle is produced end-to-end on this host (the binary is built and
/// the tarball layout materialised). A macOS/Windows host does not run its OS
/// toolchain here; it reports the bundle layout + manifest it *would* produce so
/// the author can inspect it, and directs the actual build to that OS's runner.
///
/// # Errors
/// [`CliError::Usage`] wrapping a [`pack::desktop::DesktopRefusal`];
/// build/emit errors from the underlying compile; [`CliError::Io`] on any
/// filesystem failure while materialising the bundle.
pub fn pack_desktop(finish: BundleFinish<'_>) -> Result<Packaged, CliError> {
    // The desktop bundle is the host OS's webview-native app; the delivery
    // grammar carries no per-OS override (a cross-OS artifact is finished on that
    // OS's own runner), so the packager always targets this host's OS.
    let os = pack::desktop::resolve_os(None)
        .map_err(|r| CliError::Usage(crate::text::Message::relay(&r)))?;

    // Gate the app shape BEFORE any build. The desktop packager is the
    // webview-native host of the DOM `web` shape (`web desktop`): the shape is
    // pinned by `main` (the delivery SSOT), so it is the one the held build
    // classified from the entry text it compiles. An author's declared `programs` shape, when present, is honoured
    // as an explicit override for the rare app that declares one; otherwise the
    // main-classified shape decides. A non-web `main` is refused up front,
    // naming its shape. The witness constructor runs the gate and is the only
    // way to obtain a runnable assembler — assembling an ungated shape has no
    // representation.
    BundleAssembler::gate_desktop(finish)?.assemble(os)
}

/// `build|release web client <os> [<path>]` — build the client-wasm SPA and lay out
/// a native mobile system-webview shell for `os` (`ios` / `android`) that hosts
/// the SPA offline from app assets.
///
/// A wasm-enabled `Web` app is required: a non-`Web` shape or a project with the
/// `[wasm]` mode off is a typed refusal ([`pack::mobile::MobileRefusal`]) BEFORE
/// any build. The `Info.plist` / `AndroidManifest.xml` permission entries come
/// only from the permission derivation ([`pack::permissions`]).
///
/// The wasm bundle is produced end-to-end on this host (the SPA is built and its
/// `www/` tree collected into the shell). The Android build MAY run where the SDK
/// is present; the iOS build needs macOS + Xcode + signing and is authored-but-unrun
/// here — the layout + derived-permission manifest are written for inspection, and
/// the actual build is directed to that OS's runner.
///
/// # Errors
/// [`CliError::Usage`] wrapping a [`pack::mobile::MobileRefusal`]; the wasm
/// build's own errors; [`CliError::Io`] on any filesystem failure while
/// collecting the bundle or materialising the shell.
pub fn pack_mobile(
    os: pack::mobile::MobileOs,
    finish: BundleFinish<'_>,
) -> Result<Packaged, CliError> {
    // Gate the app's web-delivery capability BEFORE any build: it must be a
    // wasm-enabled `Web` SPA. A declared non-`Web` shape, or a `Web` app with the
    // `[wasm]` mode off, is refused up front (naming exactly what is missing). An
    // app that declares no shape at all is trusted to infer `Web`.
    // The mobile packager hosts the `web client <ios|android>` SPA: the shape is
    // pinned by `main`. Honour an explicit declared shape when present, else
    // classify `main` — a non-web `main` fails the `require_web_spa` gate by
    // name rather than silently packaging a terminal or script app as an SPA.
    // The witness constructor runs the gate and is the only way to obtain a
    // runnable assembler — assembling an ungated shape has no representation.
    BundleAssembler::gate_mobile(finish)?.assemble(os)
}

/// `build|release web client desktop [<path>]` — build the client-wasm SPA
/// and pack it into a fixed native desktop shell for the host OS.
///
/// The shell serves the bundle from memory on one local origin; it holds no
/// path, opens no file and registers no IPC. A non-`Web` shape, a push
/// configuration, and a bundle id that cannot key the app's storage are
/// refused before any build.
///
/// # Errors
/// [`CliError::ProjectRefused`] wrapping a [`pack::desktop::DesktopRefusal`] on
/// a host that is not a desktop; the refusals of [`validate_client_desktop_pack`]
/// and [`BundleAssembler::assemble_client_desktop`].
pub fn pack_client_desktop(finish: BundleFinish<'_>) -> Result<Packaged, CliError> {
    let os = pack::desktop::resolve_os(None)
        .map_err(|r| CliError::ProjectRefused(crate::text::Message::relay(&r)))?;
    BundleAssembler::gate_client_desktop(finish)?.assemble(os)
}

/// The delivery the mobile bundle build is re-invoked with: the browser
/// `web client` bundle the shell loads. Its argv is [`delivery::Delivery::words`].
pub const MOBILE_BUNDLE_DELIVERY: delivery::Delivery = delivery::Delivery::web_client();

/// Build the hostable SPA bundle under `output_root` through this binary.
///
/// `ipe dev build web client` for a dev bundle (`<root>/rust/www/`), `ipe
/// release build web client` for a production one
/// (`<root>/release/web-client/rust/www/`).
///
/// Invoking the same binary keeps the wasm bundle pipeline (emit + cargo +
/// wasm-bindgen) authoritative — the mobile shell hosts exactly the bundle a
/// plain wasm build/release produces, never a re-implemented variant. The profile
/// carries through so a `release web client <os>` shell hosts the production SPA.
///
/// # Errors
/// [`CliError::ProjectRefused`] when this binary's path cannot be resolved or
/// the wasm build exits non-zero (the child already rendered its own refusal);
/// [`CliError::Io`] when the build cannot be spawned or waited on.
pub fn build_wasm_for_mobile(
    manifest_path: &Path,
    output_root: &Path,
    profile: BundleProfile,
) -> Result<(), CliError> {
    let exe = std::env::current_exe()
        .map_err(|e| CliError::ProjectRefused(text::msg::wasm_ipe_binary_unknown(&e)))?;
    let project_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut build = std::process::Command::new(&exe);
    build
        .args(wasm_build_verb(profile).argv())
        .arg(project_dir)
        .args(MOBILE_BUNDLE_DELIVERY.words())
        .arg("--out")
        .arg(output_root);
    let status =
        run_inherited(build, InheritedRole::SelfBuild, InheritedInput::Terminal).map_err(|e| {
            CliError::Io {
                role: crate::PathRole::Tool,
                path: exe,
                source: e.into(),
            }
        })?;
    if !status.success() {
        return Err(CliError::ProjectRefused(
            text::msg::mobile_wasm_build_failed(&status.code().unwrap_or(1)),
        ));
    }
    Ok(())
}

/// Run `build`, then re-read the manifest at `manifest_path` and refuse when its
/// pin is no longer `planned`: the bundle the build produced and the shell laid
/// out for `planned` must be built from one manifest.
///
/// # Errors
/// `build`'s own error; the manifest re-read's error; [`CliError::Usage`]
/// wrapping [`pack::mobile::MobileRefusal::ManifestChanged`], naming each
/// pinned field that differs.
fn build_under_pinned_manifest(
    manifest_path: &Path,
    planned: &pack::mobile::ManifestPin,
    build: impl FnOnce() -> Result<(), CliError>,
) -> Result<(), CliError> {
    build()?;
    let after = pack::mobile::ManifestPin::of(&project::parse_manifest(manifest_path)?);
    planned.moved_to(&after).map_or(Ok(()), |moved| {
        Err(CliError::Usage(text::Message::relay(
            &pack::mobile::MobileRefusal::ManifestChanged { moved },
        )))
    })
}

/// The verb a mobile shell's wasm bundle is built with.
///
/// A dev shell hosts a `dev build web client` bundle; a release shell hosts a
/// production `release build web client` bundle (Debug.* gated, optimised).
#[must_use]
pub const fn wasm_build_verb(profile: BundleProfile) -> Verb {
    match profile {
        BundleProfile::Dev => Verb::DEV_BUILD,
        BundleProfile::Release => Verb::RELEASE_BUILD,
    }
}

/// `release build --emit-permissions <ios|macos|android> [<path>]` — the
/// read-only inspection face of the packager's permission derivation
/// ([`pack::permissions::derive_permissions`]), the single source of truth for
/// what a bundled app may do. Resolves the project manifest, reads its accepted
/// web capabilities, and prints the derived plist keys / Android manifest entries
/// for `raw_platform`, without building or writing anything.
///
/// `verb` names the calling delivery verb (`build` / `release`) so a bad platform
/// word errors in that command's voice.
///
/// # Errors
/// [`CliError::Usage`] on a platform word outside the closed
/// `ios|macos|android` set; [`CliError::Usage`] when no `package.ipe` governs the
/// path; the manifest's own parse errors when it is malformed.
pub fn emit_permissions(
    raw_platform: &str,
    root: &ProjectRoot,
    verb: &str,
) -> Result<(), CliError> {
    use std::fmt::Write as _;

    let platform = raw_platform
        .parse::<pack::permissions::Platform>()
        .map_err(|e| CliError::Usage(text::msg::emit_permissions_failed(&verb, &e)))?;

    let manifest = root.manifest();
    let accepts = &manifest.capabilities_accept;
    let derived = pack::permissions::derive_permissions(accepts, platform)?;

    // Writing into an owned buffer never fails; the `let _` discards the always-Ok
    // `fmt::Result` so a print is one syscall over the whole report.
    let mut out = String::new();
    let _ = writeln!(
        out,
        "OS permissions for `{}` on {}",
        manifest.name,
        platform.as_str()
    );
    let breakdown = pack::permissions::per_axis_breakdown(accepts, platform);
    if breakdown.is_empty() {
        let _ = writeln!(
            out,
            "  (no web capabilities accepted — no OS permissions required)"
        );
    } else {
        for (axis, entries) in &breakdown {
            if entries.is_empty() {
                let _ = writeln!(
                    out,
                    "  js-port:{axis} → (no OS permission on this platform)"
                );
            } else {
                let _ = writeln!(out, "  js-port:{axis} → {}", entries.join(", "));
            }
        }
    }
    match platform {
        pack::permissions::Platform::Ios | pack::permissions::Platform::MacOs => {
            let _ = writeln!(out, "\nInfo.plist entries:");
            let plist = derived.to_info_plist_entries();
            if plist.is_empty() {
                let _ = writeln!(out, "  (none)");
            } else {
                for (key, purpose) in plist {
                    let _ = writeln!(out, "  {key} = {purpose:?}");
                }
            }
        }
        pack::permissions::Platform::Android => {
            let _ = writeln!(out, "\nAndroidManifest.xml fragment:");
            let fragment = derived.to_android_manifest_entries();
            if fragment.is_empty() {
                let _ = writeln!(out, "  (none)");
            } else {
                for line in fragment.lines() {
                    let _ = writeln!(out, "  {line}");
                }
            }
        }
    }
    crate::screen::Screen::new(crate::screen::Stream::Stdout)
        .line(crate::screen::Tone::Text, &out)
        .emit();
    Ok(())
}

/// `ipe check capabilities <entry.ipe>` — print the program's inferred security
/// capabilities, one per line in sorted order, or `none` when the program is
/// pure. Read-only analysis: nothing is emitted or written.
/// `ipe package <subcommand>` — package-authoring commands: `audit` (the SP4
/// Tier-1 package gate), `publish` (run the gate, compute the index entry, and
/// open the index PR), `validate-entry` (schema-check an entry file), and
/// `audit-entry` (the index CI's authoritative receiving gate).
///
/// # Errors
/// [`CliError::Usage`] on a missing or unknown subcommand; the subcommand's
/// own errors (a build failure, a [`CliError::PackageAudit`] reject, or a
/// [`CliError::Publish`] refusal) otherwise.
pub fn run_package(rest: &[String]) -> Result<(), CliError> {
    match rest.split_first() {
        Some((sub, tail)) if sub == "audit" => audit::run_audit(tail),
        Some((sub, tail)) if sub == "publish" => publish::run_publish(tail),
        Some((sub, tail)) if sub == "validate-entry" => run_validate_entry(tail),
        Some((sub, tail)) if sub == "audit-entry" => run_audit_entry(tail),
        Some((sub, _)) => Err(cli_args::usage_unknown_subcommand(
            "package",
            sub,
            "`audit`, `audit-entry`, `publish`, or `validate-entry`",
        )),
        None => Err(CliError::Usage(text::msg::package_usage())),
    }
}

/// `ipe package validate-entry <packages/<name>.toml>` — validate one curated
/// index entry file against the entry schema, fail-closed.
///
/// The index repository's admission CI runs this on a submitted entry as its
/// cheap structural gate before the source-pin and `ipe package audit` steps: it
/// reuses the resolver's own parser ([`index::validate_entry_file`]), so a file
/// that validates here is exactly a file the resolver will later read. On success
/// it prints the package name and every version it parsed; on any malformed field
/// it exits non-zero with the parser's diagnostic.
///
/// # Errors
/// [`CliError::Usage`] when no entry file is given; [`CliError::Usage`] on a
/// bad path or an extra argument; the parser's [`CliError::Resolve`] /
/// [`CliError::Io`] when the entry is malformed or unreadable.
pub fn run_validate_entry(rest: &[String]) -> Result<(), CliError> {
    let path = match rest {
        [one] => PathBuf::from(one),
        [] => {
            return Err(CliError::Usage(text::msg::package_validate_entry_usage()));
        }
        _ => {
            return Err(CliError::Usage(
                text::msg::package_validate_entry_single_path(),
            ));
        }
    };
    let entry = index::validate_entry_file(&path)?;
    let versions: Vec<String> = entry
        .versions
        .iter()
        .map(|v| v.version.to_string())
        .collect();
    let body = format!(
        "entry ok: {} (publisher {}) — {} version(s): {}",
        entry.name,
        entry.publisher,
        versions.len(),
        versions.join(", ")
    );
    crate::screen::Screen::new(crate::screen::Stream::Stdout)
        .line(crate::screen::Tone::Text, &body)
        .emit();
    Ok(())
}

/// `ipe package audit-entry <packages/<name>.toml> [--index <root>]
/// [--attested-actor <login>]` — the index CI's authoritative receiving gate for
/// a submitted entry.
///
/// `--attested-actor` is the authenticated PR author the admission workflow reads
/// from GitHub's event context. It is the only identity the reserved-namespace
/// exemption and the reserved smoke reset accept: absent it, or when it does not
/// equal the entry's claimed `publisher`, or is not the blessed first-party
/// identity, both privileges are refused (fail-closed). Every other check is
/// identical with or without it.
///
/// Composes the existing pieces in a fixed, fail-closed order so the CI cannot
/// diverge from `ipe package audit`:
///
/// 1. **Schema** — validate the entry via [`index::validate_entry_file`] (the same
///    parser `validate-entry` uses); reject on any malformation.
/// 2. **New version** — compare against the baseline entry at
///    `<index-root>/packages/<name>.toml` (if it exists). The submission adds
///    exactly one `[[version]]`, above every published one; with no baseline it
///    holds exactly one.
/// 3. **Fetch + verify** — `git`-fetch the new version's source at the pinned
///    revision and verify the fetched tree's `sha256` equals the entry's pin via
///    [`resolve::fetch_and_verify_index_version`] (verify-before-trust; a
///    mismatch is [`CliError::HashMismatch`], never a warning).
/// 4. **Audit** — run the full [`audit::run_audit`] gate (Tier-1 provenance,
///    capability consistency, enforced semver, supply-chain; Tier-2 for
///    native-bearing packages) on the verified source tree. Reject on the first
///    failing check.
///
/// Exits 0 with a passing summary only when ALL steps pass. Any failure is a
/// typed [`CliError`] + non-zero exit; no step is warn-and-pass.
///
/// # Errors
/// [`CliError::Usage`] when no entry file is given; [`CliError::Usage`] on
/// argument misuse; [`CliError::ProjectRefused`] when the entry does not add
/// exactly one version; [`CliError::Resolve`] / [`CliError::Io`] on a schema or
/// read failure; [`CliError::HashMismatch`] on an integrity mismatch; and
/// [`CliError::PackageAudit`] when a Tier-1 check rejects a version.
pub fn run_audit_entry(rest: &[String]) -> Result<(), CliError> {
    let AuditEntryArgs {
        entry_path,
        index_root: index_root_opt,
        attested_actor,
    } = parse_audit_entry_args(rest)?;

    // Step 1 — schema: parse + validate the submitted entry file.
    let submitted = index::validate_entry_file(&entry_path)?;

    // The blessed privileges rest on the attested PR author, bound to the entry's
    // claimed publisher — never on the self-declared `publisher` alone.
    let blessing = BlessedPublisher::from_attested(attested_actor.as_ref(), &submitted.publisher);

    // Step 2 — baseline: read the previously-published entry (if any).
    // Fail closed: a present-but-unreadable baseline propagates as an error
    // so the structural prechecks below never run against an empty baseline and
    // silently classify every submitted version as "new".
    let index_root = index_root_opt
        .clone()
        .map_or_else(resolve::index_root, Ok)?;
    let baseline: Option<index::IndexEntry> =
        index::read_entry_lookup(&index_root, submitted.name.as_str()).require_present()?;

    // Structural prechecks (no fetch): version-count ceiling, per-version
    // immutability against the baseline, source continuity (anti-squat), and
    // exactly one new version. This is the authoritative wall (ADR 0007) — it
    // enforces these even for an entry hand-edited around the author-side
    // `ipe publish`, which an attacker opening the index PR directly would bypass.
    let new_version =
        index::admission_precheck(&submitted, baseline.as_ref(), attested_actor.as_ref())?;

    // Steps 3 and 4, in a private scratch directory under the standard per-user
    // cache root (the write-boundary from PRINCIPLES.md).
    let certified = certify_version(
        &resolve::default_cache_base()?,
        &submitted.name,
        new_version,
        &crate::remote_ingest::PACKAGE_SOURCE,
        |checkout, version| {
            // Step 4 — audit: run the full Tier-1 (+ Tier-2 where applicable) gate on
            // the verified source tree. Pass --index so the enforced-semver check reads
            // the right baseline. Reject on the first failing check.
            audit_version(
                checkout,
                version,
                &submitted,
                index_root_opt.as_deref(),
                blessing.as_ref(),
            )
        },
    )?;

    // The new version passed — print the certified summary.
    let body = format!(
        "audit-entry: {} — 1 new version(s) certified: {certified}",
        submitted.name
    );
    crate::screen::Screen::new(crate::screen::Stream::Stdout)
        .line(crate::screen::Tone::Text, &body)
        .emit();
    Ok(())
}

/// Fetch, hash-verify and `audit` `version` of `name`, held to `budget`, in a
/// private scratch directory under `cache_base`; returns the certified version.
///
/// The directory is unpredictably named, created exclusively with owner-only
/// access, and removed on every return — a fetch refusal, a hash mismatch or an
/// audit rejection leaves nothing under `cache_base`.
///
/// # Errors
/// [`CliError::Io`] when the scratch directory cannot be created; the first
/// fetch, verify or `audit` error otherwise.
pub fn certify_version(
    cache_base: &Path,
    name: &crate::package_name::PackageName,
    version: &index::EntryVersion,
    budget: &crate::remote_ingest::FetchBudget,
    audit: impl FnOnce(&Path, &index::EntryVersion) -> Result<(), CliError>,
) -> Result<String, CliError> {
    let parent = cache_base.join("ipe");
    let scratch =
        scratch::ScratchDir::new_under(&parent, "audit-entry").map_err(|source| CliError::Io {
            role: crate::PathRole::BuildOutput,
            path: parent,
            source,
        })?;
    // Step 3 — fetch + verify: git-fetch the source at the pinned revision and
    // assert the fetched tree's sha256 equals the index pin. A mismatch is a
    // CliError::HashMismatch — the fetched bytes are not the source the publisher
    // registered, so nothing derived from them is trusted.
    let checkout =
        resolve::fetch_and_verify_index_version_within(scratch.path(), name, version, budget)?;
    audit(&checkout, version)?;
    Ok(version.version.to_string())
}

/// Run the full package audit on the verified `checkout` of `version` of the
/// `submitted` entry.
///
/// # Errors
/// The typed [`CliError`] of the first failing check.
fn audit_version(
    checkout: &Path,
    version: &index::EntryVersion,
    submitted: &index::IndexEntry,
    index_root: Option<&Path>,
    blessing: Result<&BlessedPublisher, &crate::publisher::BlessingRefusal>,
) -> Result<(), CliError> {
    // Audit the checkout path itself, never an argv round-trip of it: a lossy
    // string of a non-UTF-8 path names another directory. The submitted entry's
    // claimed publisher is named in a reject, and the attestation-backed
    // blessing exempts only a proven blessed publisher from the
    // reserved-namespace ownership check — the admission-time squat-proofing of
    // the trusted namespace.
    let options = audit::AuditOptions::for_admission(
        submitted.publisher.clone(),
        index_root.map(Path::to_path_buf),
    );
    // Typed errors propagate directly: the audit's `CliError` names the failing
    // check, and the chatter below names the version.
    audit::capture_package(checkout)
        .and_then(|snapshot| audit::run_audit_over(snapshot, &options, blessing))
        .and_then(|audited| admit_against_audit(version, submitted.name.as_str(), &audited))
        .inspect_err(|_| {
            crate::screen::chatter(
                crate::screen::Stream::Stderr,
                crate::screen::Tone::UserError,
                &format!(
                    "audit-entry: `{}` version {} rejected",
                    submitted.name, version.version
                ),
            );
        })
}

/// Admit a submitted entry `version` only when it records what the audit of its source certified.
///
/// The entry's `sha256` must be the digest of the tree the audit judged, and
/// its `capabilities` the set the audit inferred: the index records the
/// audit's own output, never a submitted claim beside it.
///
/// # Errors
/// [`CliError::HashMismatch`] when the recorded digest is not the audited one;
/// [`CliError::PackageAudit`] when the recorded capabilities are not the audited set.
pub fn admit_against_audit(
    version: &index::EntryVersion,
    package: &str,
    audited: &audit::AuditedPackage,
) -> Result<(), CliError> {
    if version.sha256 != *audited.digest() {
        return Err(CliError::HashMismatch {
            package: package.to_owned(),
            expected: version.sha256.as_str().to_owned(),
            actual: audited.digest().as_str().to_owned(),
        });
    }
    audited.refuse_other_capabilities(&version.capabilities)?;
    audited.refuse_other_deps(&version.deps)
}

/// The parsed `ipe package audit-entry` invocation.
#[derive(Debug)]
pub struct AuditEntryArgs {
    /// The submitted `packages/<name>.toml` entry file.
    pub entry_path: PathBuf,
    /// The baseline index checkout (`--index`); the resolver's index root when absent.
    pub index_root: Option<PathBuf>,
    /// The admission workflow's authenticated PR author (`--attested-actor`).
    pub attested_actor: Option<AttestedActor>,
}

/// Parse `ipe package audit-entry`'s tail: a required positional entry-file path,
/// an optional `--index <dir>`, and an optional `--attested-actor <login>`.
///
/// # Errors
/// [`CliError::Usage`] when the entry file is missing; [`CliError::Usage`] on
/// an unknown flag, a missing flag value, a duplicate flag/positional, or an
/// `--attested-actor` that is not a GitHub login.
pub fn parse_audit_entry_args(rest: &[String]) -> Result<AuditEntryArgs, CliError> {
    let mut entry_path: Option<PathBuf> = None;
    let mut index_root: Option<PathBuf> = None;
    let mut attested_actor: Option<AttestedActor> = None;
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--attested-actor" => {
                let value = it.next().ok_or_else(|| {
                    CliError::Usage(text::msg::flag_needs_value(
                        &"package audit-entry",
                        &"--attested-actor",
                    ))
                })?;
                if attested_actor.is_some() {
                    return Err(CliError::Usage(text::msg::flag_repeated(
                        &"package audit-entry",
                        &"--attested-actor",
                    )));
                }
                attested_actor = Some(AttestedActor::parse(value)?);
            }
            "--index" => {
                let value = it.next().ok_or_else(|| {
                    CliError::Usage(text::msg::flag_needs_value(
                        &"package audit-entry",
                        &"--index",
                    ))
                })?;
                if index_root.is_some() {
                    return Err(CliError::Usage(text::msg::flag_repeated(
                        &"package audit-entry",
                        &"--index",
                    )));
                }
                index_root = Some(PathBuf::from(value));
            }
            flag if flag.starts_with('-') => {
                return Err(cli_args::usage_unknown_flag("package audit-entry", flag));
            }
            positional => {
                if entry_path.is_some() {
                    return Err(CliError::Usage(text::msg::package_audit_entry_single_path()));
                }
                entry_path = Some(PathBuf::from(positional));
            }
        }
    }
    let entry_path = entry_path.ok_or(CliError::Usage(text::msg::package_audit_entry_usage()))?;
    Ok(AuditEntryArgs {
        entry_path,
        index_root,
        attested_actor,
    })
}

/// `ipe check types [<path>] [--fix [--yes]]` — check a program and stop short
/// of emitting it.
///
/// Runs the same injection-aware source graph `ipe dev build` uses through
/// type inference, the decoder-direction gate and IR lowering: no Rust
/// emission. Exits 0 with a friendly framed success line when the program
/// passes, or non-zero carrying the first rendered diagnostic when it does
/// not. Only `--fix` writes: it applies the compiler's machine-applicable
/// edits ([`apply_fixes_cmd`]) and then runs the same check.
///
/// With `--json`, each diagnostic is a JSON object on stderr, and success is the
/// shared machine envelope (`ipe.cli.check-types/1`, `status:ok`, empty payload)
/// on stdout — both machine-parseable.
///
/// # Errors
/// Every refusal of [`run_check_types_in`].
pub fn run_check_types(rest: &[String]) -> Result<(), CliError> {
    // First, infallible format pass before the body's fallible parse, so a parse
    // error (an unknown flag, a second positional) still renders through the
    // requested machine surface rather than the human banner (see `run_build`).
    let format = cli_args::peek_output_format(rest);
    working_dir()
        .and_then(|cwd| run_check_types_in(&cwd, rest))
        .map_err(|e| {
            if format == cli_args::OutputFormat::Human {
                e
            } else {
                emit_machine_error(format, CheckVerb::Types.name(), &e)
            }
        })
}

/// [`run_check_types`] with `cwd` as the current directory, unaware of how a
/// failure is rendered.
///
/// # Errors
/// [`CliError::Usage`] on misuse; every refusal of [`fix_types`] under `--fix`,
/// and of [`judge_types`].
pub fn run_check_types_in(cwd: &Path, rest: &[String]) -> Result<(), CliError> {
    let args = cli_args::parse_check_types(rest)?;
    let format = match args.mode {
        cli_args::ConsentMode::Report(format) => format,
        cli_args::ConsentMode::Fix { assume_yes } => {
            fix_types(cwd, args.entry.as_deref(), assume_yes)?;
            cli_args::OutputFormat::Human
        }
    };
    // Propagate any diagnostic raw; `run_check_types` routes it through the
    // resolved output format (the single machine-error boundary).
    judge_types(cwd, args.entry.as_deref())?;
    match format {
        cli_args::OutputFormat::Json => {
            // The shared machine envelope; a clean check carries an empty
            // payload (the outcome is the `status`, there is no result data).
            let payload = cli_args::json::object(&[]);
            crate::screen::emit_machine(
                crate::screen::Stream::Stdout,
                &crate::machine_output::MachineOutput::ok(
                    "ipe.cli.check-types/1",
                    CheckVerb::Types.name(),
                    payload,
                )
                .render_json(),
            );
        }
        cli_args::OutputFormat::Plain => {
            crate::screen::emit_machine(crate::screen::Stream::Stdout, "ok\n");
        }
        cli_args::OutputFormat::Human => {
            let p = style::Palette::for_stream(&std::io::stdout());
            let (glyph, tint) = style::Outcome::Success.glyph_and_tint(p);
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .styled(&format!(
                    "{tint}{glyph} {}{}",
                    text::type_check_ok(),
                    p.reset,
                ))
                .emit();
        }
    }
    Ok(())
}

/// The read-only type check `check types` and `check all` share: the locked
/// dependencies fetched, then [`typecheck_in`].
///
/// # Errors
/// Every refusal of the fetch and of [`typecheck_in`].
fn judge_types(cwd: &Path, arg: Option<&str>) -> Result<(), CliError> {
    super::fetch_locked_at(cwd, arg, super::FetchingCommand::CheckTypes)?;
    typecheck_in(cwd, arg)
}

/// Apply the compiler's fixes to what `arg` names in the project at `cwd`,
/// each under consent unless `assume_yes`. The verdict is left to the check
/// that follows.
///
/// # Errors
/// Every refusal of the fetch, of [`analysis_root`] and of [`apply_fixes_cmd`].
fn fix_types(cwd: &Path, arg: Option<&str>, assume_yes: bool) -> Result<(), CliError> {
    super::fetch_locked_at(cwd, arg, super::FetchingCommand::CheckTypes)?;
    let (root, file) = analysis_root(cwd, arg.map(Path::new))?;
    apply_fixes_cmd(
        &root,
        file.as_ref(),
        assume_yes,
        Stream::Stdout,
        &mut progress::Door::Stdout,
    )
    .map(|_| ())
}

/// One `ipe check all` stage over an already resolved project.
pub type CheckStage = fn(&CheckTarget<'_>) -> Result<StageVerdict, CliError>;

/// What every stage of one `ipe check all` run judges.
pub struct CheckTarget<'a> {
    /// The current directory.
    cwd: &'a Path,
    /// The path argument as given.
    arg: Option<&'a str>,
    /// The project, resolved once.
    root: &'a ProjectRoot,
    /// The file the argument names, when it is not a directory.
    file: Option<&'a FileArg>,
    /// What formatting covers: the named module's file, else the project.
    format_path: PathBuf,
    /// Where the run's report goes.
    output: StageOutput,
}

/// Who reads a `check all` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageOutput {
    /// A person: stages may print their findings.
    Screen,
    /// A program: stdout carries the one verdict record and nothing else.
    Machine,
}

/// How one `ipe check all` stage ended without failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageVerdict {
    /// The stage ran its check and the check held.
    Passed,
    /// The stage has nothing to check in this project.
    Skipped(SkipReason),
}

/// Why `ipe check all` skipped a stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The project is a library ([`EntrySet::Library`]), so there is no program
    /// to build. The types stage still checks and lowers its modules.
    LibraryBuildsNoProgram,
    /// The project is an application, which publishes no API to document.
    ApplicationPublishesNoApi,
}

impl SkipReason {
    /// The reason as the user reads it.
    #[must_use]
    pub const fn explain(self) -> &'static str {
        match self {
            Self::LibraryBuildsNoProgram => "a library builds no program",
            Self::ApplicationPublishesNoApi => "documentation coverage is a library's gate",
        }
    }
}

/// The ordered stages of `ipe check all`, each running the code its own
/// command runs. Cheapest and most local first: formatting reads source only;
/// types parses and infers but emits nothing; lint reads source; docs covers a
/// library's exposed API; build compiles an application to an artifact; test
/// runs the project's `tests/Main.ipe` entry, when one exists.
pub const CHECK_STAGES: &[(&str, CheckStage)] = &[
    ("format", stage_format),
    ("types", stage_types),
    ("lint", stage_lint),
    ("docs", stage_docs),
    ("build", stage_build),
    ("test", stage_test),
];

/// `check format` without `--fix`.
fn stage_format(target: &CheckTarget<'_>) -> Result<StageVerdict, CliError> {
    fmt::check_paths(std::slice::from_ref(&target.format_path))?;
    Ok(StageVerdict::Passed)
}

/// `check types` without `--fix`.
fn stage_types(target: &CheckTarget<'_>) -> Result<StageVerdict, CliError> {
    judge_types(target.cwd, target.arg)?;
    Ok(StageVerdict::Passed)
}

/// `check lint` without `--fix`.
fn stage_lint(target: &CheckTarget<'_>) -> Result<StageVerdict, CliError> {
    crate::lint::lint_gate(target.root, target.file, target.output)?;
    Ok(StageVerdict::Passed)
}

/// `check docs`, for a library.
fn stage_docs(target: &CheckTarget<'_>) -> Result<StageVerdict, CliError> {
    match target.root.entries() {
        EntrySet::Library(_) => {
            crate::doc::coverage(target.root.path())?;
            Ok(StageVerdict::Passed)
        }
        EntrySet::Programs(_) => Ok(StageVerdict::Skipped(SkipReason::ApplicationPublishesNoApi)),
    }
}

/// The compilation `ipe dev build` runs, for an application. Only the
/// project's resolved [`EntrySet`] decides: a project with a program always
/// builds.
fn stage_build(target: &CheckTarget<'_>) -> Result<StageVerdict, CliError> {
    match target.root.entries() {
        EntrySet::Library(_) => Ok(StageVerdict::Skipped(SkipReason::LibraryBuildsNoProgram)),
        EntrySet::Programs(_) => {
            run_build(
                &target
                    .arg
                    .map(str::to_owned)
                    .into_iter()
                    .collect::<Vec<_>>(),
            )?;
            Ok(StageVerdict::Passed)
        }
    }
}

/// `ipe test`. A project with no test entry passes.
fn stage_test(target: &CheckTarget<'_>) -> Result<StageVerdict, CliError> {
    let stdio = match target.output {
        StageOutput::Screen => TestStdio::Inherit,
        StageOutput::Machine => TestStdio::Quiet,
    };
    run_project_tests_with(target.cwd, target.arg, stdio).map(|_| StageVerdict::Passed)
}

/// The outcome of running a project's `tests/Main.ipe` entry.
///
/// A parsed result rather than a bare `Result<(), _>`: "the project defines no
/// test entry" is a distinct, legitimate state from "the tests ran and all
/// passed", and the two render differently (`no tests to run` vs `all passed`).
/// A failing test run is NOT this type — it is a hard [`CliError::TestFailed`],
/// because the test binary has already printed its own summary and the CLI's
/// only job is to fail non-zero. This makes the exit-code contract structural:
/// a `TestOutcome` value can never represent a failure, so no caller can
/// accidentally return success over failing tests.
#[derive(Debug, PartialEq, Eq)]
pub enum TestOutcome {
    /// The project has no `tests/Main.ipe` — there is nothing to run, which is
    /// not an error.
    NoTestEntry,
    /// The test entry was built, run, and every case passed (the binary exited
    /// zero).
    AllPassed,
}

/// Where the test binary's own `N passed, M failed` summary goes.
///
/// The default human path inherits stdout so the summary appears inline between
/// the progress lines; the `--json` path routes it to stderr so stdout carries
/// exactly the one JSON verdict line a consumer parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestStdio {
    /// Inherit stdout — the child's summary prints where the user sees it.
    Inherit,
    /// Redirect the child's stdout to stderr — keep our stdout machine-clean.
    Quiet,
}

/// Build and run a project's `tests/Main.ipe`, the single test runner shared by
/// `ipe test` and `ipe check all`'s final stage.
///
/// The test entry is the module `tests/Main.ipe` of the project `path` names:
/// a project directory, its `package.ipe`, or a module under its `src/` or
/// `tests/`; with no `path`, the current directory. The project is resolved
/// exactly as `ipe dev build` resolves it ([`ProjectRoot::resolve`]): the
/// directory must hold `package.ipe` itself, and no parent directory is ever
/// searched. The test program is the snapshot's own test universe
/// ([`SourceSnapshot::test_view`]) — the entry, the project's `src/` tree, its
/// other `tests/` modules, and the stdlib closure and FFI preparation over the
/// one catalog the snapshot read — built with the manifest's settings, so the
/// program under test is the program the project build ships. When the test
/// entry is absent the runner returns [`TestOutcome::NoTestEntry`] — a project
/// with no test entry is not an error. When it exists, the test runner is
/// compiled to a temporary output directory, the emitted Rust project is built
/// with `cargo build`, and the resulting `ipe-app` binary is executed. The
/// binary itself prints the per-test failures and the `N passed, M failed`
/// summary (from `Ipe.Test.runMain`) to stdout; this function only classifies
/// its exit code.
///
/// # Errors
/// [`CliError::TestFailed`] when the test binary exits non-zero (one or more
/// cases failed) — the binary's own output is the report. Otherwise every
/// refusal of [`ProjectRoot::resolve`], [`ProjectRoot::target`],
/// [`SourceSnapshot::read`] and [`SourceSnapshot::test_view`], or any build or
/// toolchain error encountered while compiling the runner.
pub fn run_project_tests(path: Option<&str>) -> Result<TestOutcome, CliError> {
    run_project_tests_with(&working_dir()?, path, TestStdio::Inherit)
}

/// The shared test runner over the project `path` names from `cwd`,
/// parameterised by where the test binary's own summary goes ([`TestStdio`]).
///
/// See [`run_project_tests`] for the resolution rules.
///
/// # Errors
/// As [`run_project_tests`].
pub fn run_project_tests_with(
    cwd: &Path,
    path: Option<&str>,
    stdio: TestStdio,
) -> Result<TestOutcome, CliError> {
    let (root, file) = analysis_root(cwd, path.map(Path::new))?;
    // A named file selects its project and nothing more; it must still lie
    // under the project's `src/` or `tests/`.
    analysis_target(&root, file.as_ref(), WholeProject::Programs)?;
    let snapshot = SourceSnapshot::read(&root, Limits::DEFAULT)?;
    let Some(entry) = snapshot.project_test_entry() else {
        return Ok(TestOutcome::NoTestEntry);
    };
    // The test universe is judged, its FFI calls included, before any
    // toolchain is asked for.
    let view = SourceSnapshot::test_view(entry)?;

    // Fail closed before emitting: the test stage shells out to cargo to build
    // the test runner, so a missing toolchain is reported with its root cause
    // rather than an opaque OS spawn error.
    let cargo_bin = toolchain::require_cargo(toolchain::ToolIntent::Test)?;

    // Emit into an exclusively-created, unpredictably-named temp directory so
    // concurrent verify runs cannot collide and an attacker cannot pre-seed the
    // path.
    let out_scratch = scratch::ScratchDir::new("ipe-verify-test").map_err(|e| CliError::Io {
        role: crate::PathRole::BuildOutput,
        path: PathBuf::from("ipe-verify-test"),
        source: e,
    })?;

    let outcome = build_and_run_test_entry(
        &TestProgram {
            root: &root,
            view: &view,
            host: crate::delivery::HostIntent::Served,
        },
        &out_scratch,
        &cargo_bin,
        stdio,
    );

    // `out_scratch` drops here, removing the temp directory on every exit path
    // (compile failure, cargo error, spawn error, or normal completion).
    drop(out_scratch);
    outcome
}

/// One test program: the project it belongs to, its universe, and the host it is built for.
#[derive(Clone, Copy)]
pub struct TestProgram<'a> {
    /// The resolved project, the source of the build's settings.
    pub root: &'a ProjectRoot,
    /// The program's modules and FFI preparation.
    pub view: &'a TestView,
    /// The host the program is built for.
    pub host: crate::delivery::HostIntent,
}

/// Compile the test entry into `out_scratch`, build the emitted Rust project, and
/// run the resulting test binary, classifying its exit code.
///
/// Split from [`run_project_tests`] so the caller's temp-directory cleanup runs
/// on every exit of this fallible sequence, not only the success path.
///
/// The build directory is held locked from before the build until the built
/// binary is copied out ([`crate::target_dir::LinkableTargetDir::for_scratch`]),
/// pinned or shared alike. Under that lock the crate's `Cargo.lock` is seeded
/// from the directory's lock slot, the crate is built under a [`TestRunKey`]
/// minted for this run, its lock is stored back to the slot, and the binary is
/// copied into a private directory. The runner embeds the key and cargo tracks
/// it as the crate's environment dependency, so this run's build always
/// recompiles the runner; the copy is run only once it is found to carry this
/// run's key, so the verdict never comes from another build's runner. The run
/// starts after the lock is released, and no later build can replace the copy
/// this run judges.
///
/// # Errors
/// The compile/build error on a compile or cargo failure; the refusals of
/// [`crate::target_dir::LinkableTargetDir::for_scratch`];
/// [`CliError::TestRunKeyUnavailable`] when the run's key cannot be minted;
/// [`CliError::Io`] when the lock slot, the binary copy, or the spawn fails;
/// the refusals of [`verify_test_runner_key`];
/// [`CliError::TestFailed`] when the binary exits non-zero (a failing case, or
/// a crash/signal with no exit code).
pub fn build_and_run_test_entry(
    program: &TestProgram<'_>,
    out_scratch: &scratch::ScratchDir,
    cargo_bin: &crate::toolchain::CargoBin,
    stdio: TestStdio,
) -> Result<TestOutcome, CliError> {
    let crate_dir = build_test_into(
        program.root,
        program.view,
        program.host,
        OutTarget::Scratch(out_scratch),
    )?;

    let key = TestRunKey::fresh().map_err(|source| CliError::TestRunKeyUnavailable { source })?;
    let target = crate::target_dir::LinkableTargetDir::for_scratch(cargo_bin.path(), out_scratch)?;
    seed_test_lock(target.dir().path(), crate_dir.dir())?;
    let build = FlooredBuild {
        cargo: cargo_bin,
        crate_dir: &crate_dir,
        finish: NativeFinish::Dev,
        target: CargoTarget::Host,
        target_dir: target.dir(),
        output: CargoOutput::Human(Verbosity::Progress),
        what: "the emitted test runner",
        runtime: Some(runtime_context_for_message()),
    };
    let artifacts = build.artifact_dir();
    build.run_test_runner(&key)?;
    store_test_lock(target.dir().path(), crate_dir.dir())?;

    // Read the compiled binary back from the directory the build's own
    // posture names under the build directory it was handed, so a
    // `CARGO_TARGET_DIR` or `[build] target-dir` pin is the one the build used.
    let test_bin_name = emitted_bin_filename(crate_dir.path())?;
    let compiled = artifacts.join(&test_bin_name);
    let run_dir = scratch::ScratchDir::new_under(target.dir().path(), "ipe-test-run")
        .or_else(|_| scratch::ScratchDir::new("ipe-test-run"))
        .map_err(|source| CliError::ScratchUnavailable { source })?;
    let bin = run_dir.path().join(&test_bin_name);
    fs::copy(&compiled, &bin)
        .map_err(|e| CliError::io(crate::PathRole::BuildOutput, &compiled, e))?;
    verify_test_runner_key(&bin, &key, TEST_BINARY_SCAN_CEILING)?;
    drop(target.release());

    // Run the test binary. `Ipe.Test.runMain` exits 0 on all-pass, 1 on any
    // failure — propagate that as a stage error.
    let run_status = run_test_binary(bin, stdio, std::io::stderr);
    drop(run_dir);
    let run_status = run_status?;

    if run_status.success() {
        Ok(TestOutcome::AllPassed)
    } else {
        // A zero exit is the ONLY success signal. Any other exit — a failing
        // case (1 from `Ipe.Test.runMain`) or a crash/signal (no code) — is a
        // failure; classify the absent code as a failure, never a pass.
        let code = run_status.code().unwrap_or(1);
        Err(CliError::TestFailed { code })
    }
}

/// The most bytes [`verify_test_runner_key`] reads of a test runner binary.
pub const TEST_BINARY_SCAN_CEILING: u64 = 2 * 1024 * 1024 * 1024;

/// The bytes one read of a test runner scan fills.
const TEST_BINARY_SCAN_CHUNK: usize = 64 * 1024;

/// Refuse the test runner at `binary` unless it carries `key`'s marker.
///
/// The file is read once, in fixed chunks, up to its length when opened and
/// never past `ceiling`; a marker spanning two chunks is found.
///
/// # Errors
/// [`CliError::FileTooLarge`] when the file is longer than `ceiling`;
/// [`CliError::Io`] when it cannot be opened or read;
/// [`CliError::TestRunnerStale`] when it does not carry the marker.
pub fn verify_test_runner_key(
    binary: &Path,
    key: &TestRunKey,
    ceiling: u64,
) -> Result<(), CliError> {
    let file = fs::File::open(binary)
        .map_err(|e| CliError::io(crate::PathRole::BuildOutput, binary, e))?;
    let len = file
        .metadata()
        .map_err(|e| CliError::io(crate::PathRole::BuildOutput, binary, e))?
        .len();
    if len > ceiling {
        return Err(CliError::FileTooLarge {
            path: binary.to_path_buf(),
            max: ceiling,
        });
    }
    let marker = key.marker();
    let found = std::io::Read::take(file, len);
    if contains_marker(found, marker.as_bytes())
        .map_err(|e| CliError::io(crate::PathRole::BuildOutput, binary, e))?
    {
        Ok(())
    } else {
        Err(CliError::TestRunnerStale {
            binary: style::TerminalSafe::sanitize(&binary.to_string_lossy()),
        })
    }
}

/// Whether `reader` yields `marker` anywhere in its bytes.
///
/// The read buffer holds one chunk after the last `marker.len() - 1` bytes of
/// the previous one, so a marker split across two reads is still seen whole.
fn contains_marker(mut reader: impl std::io::Read, marker: &[u8]) -> std::io::Result<bool> {
    let Some(carried) = marker.len().checked_sub(1) else {
        return Ok(true);
    };
    let mut window = vec![0u8; carried.saturating_add(TEST_BINARY_SCAN_CHUNK)];
    let mut held = 0usize;
    loop {
        let Some(free) = window.get_mut(held..) else {
            return Err(std::io::Error::other("scan window overrun"));
        };
        let read = match reader.read(free) {
            Ok(0) => return Ok(false),
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let filled = held.saturating_add(read);
        let Some(seen) = window.get(..filled) else {
            return Err(std::io::Error::other("scan window overrun"));
        };
        if seen
            .windows(marker.len())
            .any(|candidate| candidate == marker)
        {
            return Ok(true);
        }
        let keep_from = filled.saturating_sub(carried);
        window.copy_within(keep_from..filled, 0);
        held = filled.saturating_sub(keep_from);
    }
}

/// The lock slot of a build directory: the test runner's last built `Cargo.lock`.
pub const TEST_LOCK_SLOT: &str = "ipe-test.Cargo.lock";

/// The most bytes a `Cargo.lock` carried through [`TEST_LOCK_SLOT`] may hold.
const TEST_LOCK_CAP: u64 = 16 * 1024 * 1024;

/// Seed `crate_dir`'s `Cargo.lock` from `target`'s [`TEST_LOCK_SLOT`], when that is a regular file.
///
/// The seeded lock is only a candidate: the build's offline `--locked` probe
/// still judges it, and a drifted one is resolved afresh.
///
/// # Errors
/// [`CliError::Io`] when the slot cannot be read or is larger than
/// [`TEST_LOCK_CAP`]; the refusals of writing the crate's lock.
fn seed_test_lock(target: &Path, crate_dir: &OwnedDir) -> Result<(), CliError> {
    match read_regular_entry(target, TEST_LOCK_SLOT)? {
        Some(lock) => crate_dir.path_to("Cargo.lock")?.write(&lock),
        None => Ok(()),
    }
}

/// Store `crate_dir`'s `Cargo.lock` as `target`'s [`TEST_LOCK_SLOT`].
///
/// The slot is replaced through an exclusively created temp file and a
/// rename, so it is never written through a link and never seen half written.
///
/// # Errors
/// [`CliError::Io`] when the crate's lock cannot be read or the slot cannot be written.
fn store_test_lock(target: &Path, crate_dir: &OwnedDir) -> Result<(), CliError> {
    let Some(lock) = read_regular_entry(crate_dir.path(), "Cargo.lock")? else {
        return Ok(());
    };
    let slot = target.join(TEST_LOCK_SLOT);
    let temp = target.join(format!(".{TEST_LOCK_SLOT}.{}.tmp", std::process::id()));
    match fs::remove_file(&temp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CliError::io(crate::PathRole::BuildOutput, &temp, e)),
    }
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut file| file.write_all(&lock))
        .and_then(|()| fs::rename(&temp, &slot));
    written.map_err(|e| {
        let _ = fs::remove_file(&temp);
        CliError::io(crate::PathRole::BuildOutput, &slot, e)
    })
}

/// The bytes of the regular file `name` in `dir`, read without following a link.
///
/// `None` when the entry is absent, a link, or not a regular file.
///
/// # Errors
/// [`CliError::Io`] when `dir` cannot be opened or the file cannot be read or
/// is larger than [`TEST_LOCK_CAP`].
fn read_regular_entry(dir: &Path, name: &str) -> Result<Option<Vec<u8>>, CliError> {
    let path = dir.join(name);
    let entry = ipe_fs_open::EntryName::new(std::ffi::OsStr::new(name)).ok_or_else(|| {
        CliError::io(
            crate::PathRole::BuildOutput,
            &path,
            std::io::ErrorKind::InvalidInput.into(),
        )
    })?;
    let cap = ipe_fs_open::ByteCap::new(TEST_LOCK_CAP).ok_or_else(|| {
        CliError::io(
            crate::PathRole::BuildOutput,
            &path,
            std::io::ErrorKind::InvalidInput.into(),
        )
    })?;
    let opened = ipe_fs_open::HeldDir::open_root(dir).and_then(|held| held.open_regular(&entry));
    match opened {
        Ok(file) => file.read_bytes(cap).map(Some).map_err(|refusal| {
            CliError::io(crate::PathRole::BuildOutput, &path, refusal.into_io())
        }),
        Err(
            ipe_fs_open::OpenRefusal::Absent
            | ipe_fs_open::OpenRefusal::Link
            | ipe_fs_open::OpenRefusal::NotRegular(_),
        ) => Ok(None),
        Err(refusal) => Err(CliError::io(
            crate::PathRole::BuildOutput,
            &path,
            refusal.into_io(),
        )),
    }
}

/// Run the compiled test binary `bin` to its exit, its output placed as `stdio` says.
///
/// [`TestStdio::Inherit`] leaves the terminal's stdout and stderr in place.
/// [`TestStdio::Quiet`] points both of the binary's streams at `cli_stderr`
/// (the CLI's own stderr in production), so the CLI's stdout carries only its
/// machine verdict while the binary's summary and its own stderr still reach
/// the user. Nothing the binary writes passes through the CLI's memory.
///
/// # Errors
/// [`CliError::Io`] naming `bin` when the binary cannot be started or waited on.
fn run_test_binary<S: Into<std::process::Stdio>>(
    bin: PathBuf,
    stdio: TestStdio,
    cli_stderr: impl Fn() -> S,
) -> Result<std::process::ExitStatus, CliError> {
    let command = match stdio {
        TestStdio::Inherit => std::process::Command::new(&bin),
        TestStdio::Quiet => {
            let mut command = std::process::Command::new(&bin);
            command.stdout(cli_stderr()).stderr(cli_stderr());
            command
        }
    };
    let ran = run_inherited(
        command,
        InheritedRole::UserProgram,
        test_binary_stdin(stdio),
    );
    ran.map_err(|e| CliError::Io {
        role: crate::PathRole::BuildOutput,
        path: bin,
        source: e.into(),
    })
}

/// What the compiled test binary reads on its stdin when its output is placed as `stdio` says.
///
/// An inherited run is the user's, at the terminal. A quiet run serves a
/// machine consumer of the CLI's stdout, so the binary reads the null device
/// rather than the stdin that consumer may still be writing to or holding open.
const fn test_binary_stdin(stdio: TestStdio) -> InheritedInput {
    match stdio {
        TestStdio::Inherit => InheritedInput::Terminal,
        TestStdio::Quiet => InheritedInput::Null,
    }
}

/// `ipe test [<path>]` — build and run the project's tests, with human-friendly
/// output and a machine-readable exit code.
///
/// Compiles `tests/Main.ipe` against the project's `src/` tree and runs it. The
/// test binary prints the per-case failures and the `N passed, M failed`
/// summary itself (from `Ipe.Test.runMain`); this command wraps that in a
/// single progress stage — a light-yellow running line that settles to a green
/// check (`all tests passed` / `no tests to run`) or, on a failing case, a red
/// cross and a non-zero exit. A project with no `tests/Main.ipe` is not an
/// error: the command reports there is nothing to run and exits zero.
///
/// # Errors
/// [`CliError::Usage`] on an unexpected option or extra argument.
/// [`CliError::TestFailed`] when a test case fails (the non-zero exit contract).
/// Otherwise any build or toolchain error from compiling the runner.
pub fn run_test(rest: &[String]) -> Result<(), CliError> {
    let (path, format) = cli_args::single_positional_with_format(rest, "test")?;
    super::fetch_locked_at(&working_dir()?, path, super::FetchingCommand::Test)?;

    if format == cli_args::OutputFormat::Json {
        return run_test_json(path);
    }

    // Wrap the runner in a progress stage so `ipe test` follows the same
    // running → ✓/✗ shape every other multi-step command uses. The stage writes
    // to stdout; the test binary the runner spawns inherits stdout too, so its
    // own summary appears between the running line and the settled outcome.
    let stage = progress::Stage::start(std::io::stdout(), "Running tests");
    match run_project_tests(path) {
        Ok(TestOutcome::AllPassed) => {
            stage.success("all tests passed");
            Ok(())
        }
        Ok(TestOutcome::NoTestEntry) => {
            stage.success("no tests to run (no tests/Main.ipe)");
            Ok(())
        }
        Err(err) => {
            // The stage settles by blame before the error propagates to the
            // exit-code contract, naming what happened: a failing case, or a
            // run that never reached the tests.
            stage.failure(err.fault(), test_stage_failure(&err));
            Err(err)
        }
    }
}

/// The settled line of a test stage that ended in `err`.
///
/// Only [`CliError::TestFailed`] (the runner ran and a case failed) reads as
/// failed tests; every other error stopped the run before any test ran.
#[must_use]
pub const fn test_stage_failure(err: &CliError) -> &'static str {
    if matches!(err, CliError::TestFailed { .. }) {
        "tests failed"
    } else {
        "tests did not run"
    }
}

/// `ipe test --json`: run the tests and emit one `ipe.cli.test/1` envelope to
/// stdout.
///
/// The test binary's own human `N passed, M failed` summary is routed to stderr
/// (via [`TestStdio::Quiet`]) so stdout carries exactly one JSON line a consumer
/// can parse. A failing case still exits non-zero: the record is written with
/// status `error`, then the already-emitted sentinel drives the exit without a
/// second message.
pub fn run_test_json(path: Option<&str>) -> Result<(), CliError> {
    use cli_args::json;

    let record = |status: MachineStatus, payload: &[(&str, String)]| {
        emit_record(status, "ipe.cli.test/1", "test", json::object(payload));
    };
    let passed = |result: &str| record(MachineStatus::Ok, &[("result", json::string(result))]);
    match run_project_tests_with(&working_dir()?, path, TestStdio::Quiet) {
        Ok(TestOutcome::AllPassed) => {
            passed("passed");
            Ok(())
        }
        Ok(TestOutcome::NoTestEntry) => {
            passed("no-tests");
            Ok(())
        }
        Err(CliError::TestFailed { code }) => {
            record(
                MachineStatus::Error,
                &[
                    ("result", json::string("failed")),
                    ("exitCode", code.to_string()),
                ],
            );
            Err(CliError::DiagnosticJsonEmitted)
        }
        // A build/toolchain error is not a test verdict — surface it as itself.
        Err(other) => Err(other),
    }
}

/// `ipe check all [<path>] [--fix]` — the one-command project gate.
///
/// Runs [`CHECK_STAGES`] in order, stopping at the first failure. A stage with
/// nothing to check in this project is reported as skipped, with its reason
/// ([`SkipReason`]). `--fix` first applies every automatic fix ([`fix_all`]),
/// then runs the same read-only gate. `<path>` defaults to the current project.
///
/// # Errors
/// [`CliError::Usage`] on misuse; every refusal of [`analysis_root`] and
/// [`analysis_target`] and of the fix phase. Otherwise
/// [`CliError::VerifyFailed`] carrying the first failing stage's report, or,
/// under `--json`, the already-emitted sentinel; a clean run exits 0.
pub fn run_check_all(rest: &[String]) -> Result<(), CliError> {
    let args = cli_args::parse_check_all(rest)?;
    let cwd = working_dir()?;
    let arg = args.path.as_deref();
    // The project and the file argument are judged before any stage narrates,
    // so a missing `package.ipe` is not reported as a stage's failure.
    let (root, file) = analysis_root(&cwd, arg.map(Path::new))?;
    let format_path = match (
        analysis_target(&root, file.as_ref(), WholeProject::ProgramsAndTests)?,
        file.as_ref(),
    ) {
        (AnalysisTarget::Module { .. }, Some(file)) => file.path().to_path_buf(),
        (AnalysisTarget::Module { .. }, None) | (AnalysisTarget::Project { .. }, _) => {
            root.path().to_path_buf()
        }
    };
    let output = match args.mode {
        cli_args::CheckMode::Report(cli_args::OutputFormat::Json) => StageOutput::Machine,
        cli_args::CheckMode::Report(_) | cli_args::CheckMode::Fix => StageOutput::Screen,
    };
    let target = CheckTarget {
        cwd: &cwd,
        arg,
        root: &root,
        file: file.as_ref(),
        format_path,
        output,
    };
    if args.mode == cli_args::CheckMode::Fix {
        fix_all(&target)?;
    }
    match output {
        StageOutput::Screen => narrate_stages(&target),
        StageOutput::Machine => record_stages(&target),
    }
}

/// The fix half of `check all --fix`: type fixes, lint fixes, then formatting,
/// last so the edits of both end formatted.
///
/// A finding no fix answers is left for the stages to report; every other
/// refusal stops the run.
///
/// # Errors
/// The first refusal that is not a source diagnostic.
fn fix_all(target: &CheckTarget<'_>) -> Result<(), CliError> {
    left_to_the_stages(fix_types(target.cwd, target.arg, false))?;
    left_to_the_stages(crate::lint::lint_fix(target.root, target.file))?;
    left_to_the_stages(fmt::rewrite_paths(std::slice::from_ref(
        &target.format_path,
    )))
}

/// A source diagnostic is the stages' to report; anything else stops the fix phase.
fn left_to_the_stages(fixed: Result<(), CliError>) -> Result<(), CliError> {
    match fixed {
        Err(CliError::Pipeline { .. }) => Ok(()),
        other => other,
    }
}

/// Run the stages, one progress line each, then a summary line.
///
/// # Errors
/// [`CliError::VerifyFailed`] for the first failing stage.
fn narrate_stages(target: &CheckTarget<'_>) -> Result<(), CliError> {
    let total = CHECK_STAGES.len();
    let mut skipped: Vec<&str> = Vec::new();

    for (index, (name, stage)) in CHECK_STAGES.iter().enumerate() {
        let step = index + 1;
        // Each stage is one progress line: a soft-yellow running line that
        // settles to a green ✓ or an orange/light-red ✗ (by blame) — the
        // shared stage shape every multi-step command uses, not a hand-rolled
        // colour print.
        let line =
            progress::Stage::start(std::io::stdout(), format!("stage {step}/{total}: {name}"));
        match stage(target) {
            Ok(StageVerdict::Passed) => {
                line.success(format!("stage {step}/{total}: {name} passed"));
            }
            Ok(StageVerdict::Skipped(reason)) => {
                skipped.push(name);
                line.success(format!(
                    "stage {step}/{total}: {name} skipped ({})",
                    reason.explain()
                ));
            }
            Err(err) => {
                line.failure(err.fault(), format!("stage {step}/{total}: {name} failed"));
                // The stage ran correctly and reported a real failure — a gate
                // result, not a misuse of `check all`. Rewrap it as
                // [`VerifyFailed`] so the stage's own rendered report is shown
                // alone, never the `--help` page a raw usage error would
                // trigger.
                return Err(CliError::VerifyFailed {
                    stage: name,
                    report: crate::style::TerminalSafe::sanitize(&err.to_string()),
                });
            }
        }
    }

    let summary = progress::Stage::start(std::io::stdout(), "gate");
    if skipped.is_empty() {
        summary.success(format!("all {total} stages passed"));
    } else {
        summary.success(format!(
            "{} of {total} stages passed, {} skipped",
            total.saturating_sub(skipped.len()),
            skipped.join(", ")
        ));
    }
    Ok(())
}

/// Run the stages and emit one `ipe.cli.check-all/1` envelope to stdout. Its
/// payload is `{"result":"passed","stages":N}` on a clean run (`N` the stages
/// that passed, plus `"skipped":[{"stage":…,"reason":…}]` when any was), or
/// `{"result":"failed","stage":"<name>"}` under status `error` at the first
/// failing stage (then a non-zero exit via the already-emitted sentinel).
///
/// # Errors
/// [`CliError::DiagnosticJsonEmitted`] once a failing verdict is written.
fn record_stages(target: &CheckTarget<'_>) -> Result<(), CliError> {
    use cli_args::json;

    let record = |status: MachineStatus, payload: &[(&str, String)]| {
        emit_record(
            status,
            "ipe.cli.check-all/1",
            CheckVerb::All.name(),
            json::object(payload),
        );
    };
    let mut passed = 0_usize;
    let mut skipped: Vec<String> = Vec::new();
    for (name, stage) in CHECK_STAGES {
        match stage(target) {
            Ok(StageVerdict::Passed) => passed = passed.saturating_add(1),
            Ok(StageVerdict::Skipped(reason)) => skipped.push(json::object(&[
                ("stage", json::string(name)),
                ("reason", json::string(reason.explain())),
            ])),
            Err(_) => {
                record(
                    MachineStatus::Error,
                    &[
                        ("result", json::string("failed")),
                        ("stage", json::string(name)),
                    ],
                );
                return Err(CliError::DiagnosticJsonEmitted);
            }
        }
    }
    let mut verdict = vec![
        ("result", json::string("passed")),
        ("stages", passed.to_string()),
    ];
    if !skipped.is_empty() {
        verdict.push(("skipped", json::array(&skipped)));
    }
    record(MachineStatus::Ok, &verdict);
    Ok(())
}

/// Write one machine record to stdout as its own line.
fn emit_record(status: MachineStatus, schema: &str, command: &str, payload: String) {
    let record = MachineOutput::report(status, schema, command, payload);
    crate::screen::emit_machine(crate::screen::Stream::Stdout, &record.render_json());
}

/// Judge what `arg` names in the project at `cwd`: when there is none, every
/// program the project builds, then its test program over the test view.
///
/// The judge is [`lowering_check_target`]: the stages `ipe dev build` runs
/// before emit, so a program the build's front end refuses is refused here too,
/// under the same diagnostic code.
///
/// # Errors
/// Every refusal of [`analysis_root`], [`analysis_target`] and
/// [`lowering_check_target`].
pub fn typecheck_in(cwd: &Path, arg: Option<&str>) -> Result<(), CliError> {
    let (root, file) = analysis_root(cwd, arg.map(Path::new))?;
    lowering_check_target(&analysis_target(
        &root,
        file.as_ref(),
        WholeProject::ProgramsAndTests,
    )?)
}

/// `ipe check capabilities [<path>]` — report the capabilities a program
/// exercises. Read-only: granting them is the author's edit to `package.ipe`.
///
/// # Errors
/// [`CliError::Usage`] on misuse; every refusal of [`capabilities_in`].
pub fn run_check_capabilities(rest: &[String]) -> Result<(), CliError> {
    let args = cli_args::parse_capabilities(rest)?;
    let format = args.format;
    let (caps, served, frames) = capabilities_in(&working_dir()?, args.entry.as_deref())?;
    let names: Vec<&'static str> = caps.iter().map(|c| c.as_str()).collect();
    crate::screen::emit_report(
        format,
        &render_capabilities(&names, &served, frames.as_ref(), format, &std::io::stdout()),
    );
    Ok(())
}

/// The capabilities what `arg` names in the project at `cwd` exercises, with
/// the listener the built program serves and what its trusted frame origins
/// mean for the analysed programs.
///
/// The served listener is the built program's
/// ([`project::ProjectManifest::resolved_entry`]), read from its lowered
/// program when it is among the analysed entries, and `NotServed` otherwise.
///
/// No argument (or a directory, or `package.ipe`) is every entry of the
/// project, their sets unioned. A file argument must name one of the
/// project's entries: a capability set is a program's, and any other module
/// is not one. The frame report is `None` when `delivery.frameOrigins` is
/// empty. Otherwise the list applies to the one program a build compiles
/// ([`project::ProjectManifest::resolved_entry`]), and only that program is
/// judged with the served build's settings: a listed origin it would drop is
/// refused, as its build refuses it, so no trust is claimed for it. It is
/// judged whatever `arg` names, since the list is the project's. Every other
/// analysed entry is analysed without the judge and reported not applicable.
///
/// # Errors
/// Every refusal of [`analysis_root`] and [`analysis_target`];
/// [`CliError::Usage`] for a file naming no entry; [`CliError::Pipeline`] when
/// an entry does not lower; [`CliError::EntryMissing`] when the built program
/// is not among the entries; [`CliError::ProjectRefused`] when the built
/// program serves no page that registers the listed frame origins, or the
/// project builds no program at all.
pub fn capabilities_in(
    cwd: &Path,
    arg: Option<&str>,
) -> Result<
    (
        std::collections::BTreeSet<ipe_ir::Capability>,
        ipe_ir::ServedListener,
        Option<crate::frame_reach::FrameReport>,
    ),
    CliError,
> {
    use crate::frame_reach::{FrameProgram, FrameReach, FrameReport};
    let (root, file) = analysis_root(cwd, arg.map(Path::new))?;
    let target = analysis_target(&root, file.as_ref(), WholeProject::Programs)?;
    if let (Some(file), AnalysisTarget::Module { dir, module, .. }) = (file.as_ref(), &target) {
        let entries = entry_modules(root.entries());
        if *dir != SourceDir::Src || !entries.contains(&module.as_slice()) {
            let named: Vec<String> = entries
                .iter()
                .map(|entry| format!("src/{}.ipe", entry.join("/")))
                .collect();
            return Err(CliError::Usage(text::msg::capabilities_not_an_entry(
                &file.path().display(),
                &named.join(", "),
            )));
        }
    }
    let built_module = root.manifest().resolved_entry()?;
    let frame_origins = &root.manifest().delivery.frame_origins;
    let (Some(first), Some(reach)) = (
        frame_origins.entries().next(),
        FrameReach::of(frame_origins),
    ) else {
        let (caps, served) =
            target_inference(&target, FrameJudge::Unlisted, Some(built_module.as_slice()))?;
        return Ok((caps, served, None));
    };
    let EntrySet::Programs(programs) = root.entries() else {
        return Err(super::build_pipeline::no_web_leaf_refusal(first));
    };
    let built = programs
        .iter()
        .find(|entry| entry.module() == built_module.as_slice())
        .ok_or_else(|| CliError::EntryMissing {
            entry: format!("{}.ipe", built_module.join("/")),
        })?;
    let analysed: Vec<FrameProgram> = programs
        .iter()
        .filter(|entry| match &target {
            AnalysisTarget::Project { .. } => true,
            AnalysisTarget::Module { module, .. } => entry.module() == module.as_slice(),
        })
        .map(|entry| FrameProgram::new(entry.name(), entry.module()))
        .collect();
    let built_program = FrameProgram::new(built.name(), built.module());
    if !analysed.contains(&built_program) {
        // The list is the project's: a file argument naming another entry
        // still answers whether the build accepts it.
        judge_built_frame_list(&root, built.module())?;
    }
    let (caps, served) = target_inference(
        &target,
        FrameJudge::Served {
            root: &root,
            built: built.module(),
        },
        Some(built.module()),
    )?;
    Ok((
        caps,
        served,
        FrameReport::of(reach, built_program, analysed),
    ))
}

/// Refuse the frame list of `root` when `built`, the entry module its build
/// compiles, would drop it under the served build.
///
/// # Errors
/// Every refusal of [`analysis_graphs`]; [`CliError::Pipeline`] when the
/// entry does not lower; [`CliError::ProjectRefused`] when the program
/// registers no frame list.
fn judge_built_frame_list(root: &ProjectRoot, built: &[String]) -> Result<(), CliError> {
    let target = AnalysisTarget::Module {
        root,
        dir: SourceDir::Src,
        module: built.to_vec(),
    };
    crate::threads::run_compile(|| {
        for graph in analysis_graphs(&target)? {
            judge_frame_list(root, &graph)?;
        }
        Ok(())
    })?
}

/// Refuse the frame list of `root` when the served build of `graph`'s entry
/// would drop it.
///
/// # Errors
/// [`CliError::Pipeline`] when the entry does not lower;
/// [`CliError::ProjectRefused`] when the program registers no frame list.
fn judge_frame_list(root: &ProjectRoot, graph: &SourceGraph) -> Result<(), CliError> {
    let folded = graph.run_attributed(graph.entry_path(), |db, source_root, file| {
        ipe_db::folded_program(db, source_root, file).clone()
    })?;
    super::build_pipeline::served_frame_site_step(root, &folded)
}

/// Whether a capability analysis judges the built program's frame list.
#[derive(Clone, Copy)]
enum FrameJudge<'a> {
    /// No frame origin is listed, or the caller reports none.
    Unlisted,
    /// Refuse the list when `built`, the entry module a build of `root`
    /// compiles, would drop it under the served build; every other entry is
    /// not judged, since no build compiles it.
    Served {
        /// The project whose served build is the judge.
        root: &'a ProjectRoot,
        /// The entry module a build of `root` compiles.
        built: &'a [String],
    },
}

/// The union of the capabilities every entry `target` names exercises.
///
/// # Errors
/// [`CliError::Pipeline`] when an entry does not lower; every refusal of
/// [`analysis_graphs`]; [`CliError::ProjectRefused`] when the judged built
/// program would drop the listed frame origins.
fn target_capabilities(
    target: &AnalysisTarget<'_>,
    judge: FrameJudge<'_>,
) -> Result<std::collections::BTreeSet<ipe_ir::Capability>, CliError> {
    target_inference(target, judge, None).map(|(caps, _)| caps)
}

/// [`target_capabilities`], with the listener the entry module `built` serves
/// when it is among the analysed entries, and `NotServed` otherwise.
///
/// # Errors
/// As [`target_capabilities`].
fn target_inference(
    target: &AnalysisTarget<'_>,
    judge: FrameJudge<'_>,
    built: Option<&[String]>,
) -> Result<
    (
        std::collections::BTreeSet<ipe_ir::Capability>,
        ipe_ir::ServedListener,
    ),
    CliError,
> {
    crate::threads::run_compile(|| {
        let mut caps = std::collections::BTreeSet::new();
        let mut served = ipe_ir::ServedListener::NotServed;
        for (key, graph) in entry_graphs(target)? {
            let program = graph.run_attributed(graph.entry_path(), |db, root, file| {
                ipe_db::lower_program(db, root, file).clone()
            })?;
            if built.is_some_and(|built| key.is_program(built)) {
                served = ipe_lower::program_served_listener(&program);
            }
            match judge {
                FrameJudge::Served {
                    root: project,
                    built,
                } if key.is_program(built) => {
                    judge_frame_list(project, &graph)?;
                }
                FrameJudge::Served { .. } | FrameJudge::Unlisted => {}
            }
            caps.extend(capabilities_including_served_widgets(
                &graph.db,
                graph.source_root,
                graph.entry_file,
                &program,
            ));
        }
        Ok((caps, served))
    })?
}

/// Render a program's inferred capability set in the requested [`OutputFormat`].
///
/// A `frames` report names the program a build compiles, the one the frame
/// list applies to, and every analysed program it does not apply to; only a
/// report that [`applies`](crate::frame_reach::FrameReport::Applies) carries
/// the reach.
///
/// - Human (default): a guttered, labelled report — a heading and one bullet per
///   capability, or a line saying the program is pure; with a `frames`
///   report, a second block names the programs, led by the frame notice when
///   the list applies, and then the program is never called pure.
/// - `--plain`: the bare capability names, one per line, flush-left (or nothing
///   at all for a pure program — the scriptable form pipelines already
///   consume), then one `frame:<origin>` line per trusted frame origin when
///   the list applies, one `frame-program:<file>` line for the built program
///   and one `frame-not-applicable:<file>` line per other analysed program;
///   a served program adds one `serves:<web|server>:<port|dynamic>` line
///   (`serves:several` when it reaches two listener hosts).
/// - `--json`: the shared `{schema, status, command, payload}` machine envelope
///   (`ipe.cli.check-capabilities/1`), with the sorted capability name array under
///   `payload.capabilities` (empty for a pure program) and the served
///   listener's `<web|server>:<port|dynamic>` token under `payload.serves`
///   (`null` when the program serves nothing); with a `frames`
///   report, `payload.frameProgram` and `payload.frameNotApplicable`, and
///   `payload.frameOrigins` and `payload.undisclosedThroughFrames` when the
///   list applies.
pub fn render_capabilities(
    names: &[&str],
    served: &ipe_ir::ServedListener,
    frames: Option<&crate::frame_reach::FrameReport>,
    format: cli_args::OutputFormat,
    stream: &impl std::io::IsTerminal,
) -> String {
    use std::fmt::Write as _;

    use cli_args::OutputFormat::{Human, Json, Plain};
    let reach = frames.and_then(crate::frame_reach::FrameReport::reach);
    match format {
        Plain => render_capabilities_plain(names, served, frames),
        Json => {
            // The shared machine envelope: a command may never hand-roll a bare
            // success object. The capability list rides under `payload`.
            let program = |program: &crate::frame_reach::FrameProgram| {
                cli_args::json::object(&[
                    ("name", cli_args::json::string(program.name())),
                    ("file", cli_args::json::string(program.file())),
                ])
            };
            let serves_json = served_token(served)
                .map_or_else(|| "null".to_owned(), |t| cli_args::json::string(&t));
            let mut fields = vec![
                ("capabilities", cli_args::json::string_array(names)),
                ("serves", serves_json),
            ];
            if let Some(reach) = reach {
                let origins: Vec<&str> = reach.origins().iter().map(String::as_str).collect();
                let undisclosed: Vec<&str> = crate::frame_reach::FrameReach::undisclosed()
                    .map(|row| row.name)
                    .collect();
                fields.push(("frameOrigins", cli_args::json::string_array(&origins)));
                fields.push((
                    "undisclosedThroughFrames",
                    cli_args::json::string_array(&undisclosed),
                ));
            }
            if let Some(report) = frames {
                let others: Vec<String> =
                    report.not_applicable().into_iter().map(program).collect();
                fields.push(("frameProgram", program(report.built())));
                fields.push(("frameNotApplicable", cli_args::json::array(&others)));
            }
            let payload = cli_args::json::object(&fields);
            crate::machine_output::MachineOutput::ok(
                "ipe.cli.check-capabilities/1",
                CheckVerb::Capabilities.name(),
                payload,
            )
            .render_json()
        }
        Human => {
            let p = style::Palette::for_stream(stream);
            let mut body = String::new();
            if names.is_empty() && reach.is_some() {
                body.push_str("This program exercises no security capabilities of its own.\n");
            } else if names.is_empty() {
                body.push_str("This program is pure — it exercises no security capabilities.\n");
            } else {
                let noun = if names.len() == 1 {
                    "capability"
                } else {
                    "capabilities"
                };
                let _ = writeln!(
                    body,
                    "This program exercises {} security {noun}:",
                    names.len(),
                );
                for name in names {
                    let _ = writeln!(
                        body,
                        "  {}{}{} {}{name}{}",
                        p.yellow,
                        // The step bullet from the SSOT; the tint is the soft
                        // yellow this capability list wears, not running amber.
                        style::outcome_glyph(style::Outcome::Step),
                        p.reset,
                        p.yellow,
                        p.reset,
                    );
                }
            }
            body.push_str(&served_line(served).map_or_else(String::new, |line| line + "\n"));
            let mut out = style::frame(&style::gutter(&body));
            if let Some(report) = frames {
                out.push_str(&style::frame(&style::gutter(&frame_report_block(report))));
            }
            out
        }
    }
}

/// The `--plain` form of [`render_capabilities`].
fn render_capabilities_plain(
    names: &[&str],
    served: &ipe_ir::ServedListener,
    frames: Option<&crate::frame_reach::FrameReport>,
) -> String {
    use std::fmt::Write as _;

    // The historical scriptable form: bare names, one per line. A pure
    // program prints nothing, so `| wc -l` counts the capabilities.
    let mut out = String::new();
    for name in names {
        out.push_str(name);
        out.push('\n');
    }
    let reach = frames.and_then(crate::frame_reach::FrameReport::reach);
    for origin in reach.map_or(&[][..], |reach| reach.origins()) {
        let _ = writeln!(out, "frame:{origin}");
    }
    if let Some(report) = frames {
        let _ = writeln!(out, "frame-program:{}", report.built().file());
        for program in report.not_applicable() {
            let _ = writeln!(out, "frame-not-applicable:{}", program.file());
        }
    }
    if let Some(token) = served_token(served) {
        let _ = writeln!(out, "serves:{token}");
    }
    out
}

/// The machine token of the listener a program serves, `None` when it serves nothing.
///
/// `web:<port>`, `server:<port>` or `server:dynamic`, the forms the capability
/// floor's `listen=` field spells; `several` for a program reaching two hosts.
fn served_token(served: &ipe_ir::ServedListener) -> Option<String> {
    use ipe_ir::{ServedListener, ServedPort};
    let ServedListener::Serves(port) = served else {
        return None;
    };
    Some(match port {
        ServedPort::WebDefault => format!(
            "web:{}",
            ipe_runtime_rust::env_registry::web::WEB_DEFAULT_PORT
        ),
        ServedPort::ServerLiteral(literal) => format!("server:{}", literal.get()),
        ServedPort::ServerDynamic => "server:dynamic".to_owned(),
        ServedPort::Several => "several".to_owned(),
    })
}

/// The human line naming the listener a program serves, `None` when it serves nothing.
fn served_line(served: &ipe_ir::ServedListener) -> Option<String> {
    use ipe_ir::{ServedListener, ServedPort};
    use ipe_sandbox::run_jail::ListenKey;
    let ServedListener::Serves(port) = served else {
        return None;
    };
    let web_variable = ListenKey::Web.operator_key().entry().name();
    let server_variable = ListenKey::Server.operator_key().entry().name();
    Some(match port {
        ServedPort::WebDefault => format!(
            "It serves inbound connections on one port: {} unless `{web_variable}` names another.",
            ipe_runtime_rust::env_registry::web::WEB_DEFAULT_PORT
        ),
        ServedPort::ServerLiteral(literal) => format!(
            "It serves inbound connections on one port: {} unless `{server_variable}` names another.",
            literal.get()
        ),
        ServedPort::ServerDynamic => format!(
            "It serves inbound connections on one port, the one it computes unless `{server_variable}` \
             names another."
        ),
        ServedPort::Several => "It reaches both a `Web` host and `Server.listen`, two \
                                listeners; a release refuses it."
            .to_owned(),
    })
}

/// The human block of a frame report: the frame notice when the list
/// applies, then the program it applies to and each analysed program it
/// does not apply to, one line each.
fn frame_report_block(report: &crate::frame_reach::FrameReport) -> String {
    use std::fmt::Write as _;

    let mut block = String::new();
    if let Some(reach) = report.reach() {
        let _ = writeln!(block, "{}", reach.notice());
    }
    let built = report.built();
    let _ = writeln!(
        block,
        "{}",
        text::msg::capabilities_frame_program(&built.name(), &built.file())
    );
    for program in report.not_applicable() {
        let _ = writeln!(
            block,
            "{}",
            text::msg::capabilities_frame_not_applicable(&program.name(), &program.file())
        );
    }
    block
}

/// `ipe version` — print the ipe version in the requested format.
pub fn run_version(rest: &[String]) -> Result<(), CliError> {
    let (format, positional) = cli_args::split_format(rest, "version")?;
    if let Some(extra) = positional.first() {
        return Err(cli_args::usage_unexpected_argument("version", extra));
    }
    let text = render_version(format, &std::io::stdout());
    match format {
        cli_args::OutputFormat::Human => {
            crate::screen::emit_banner(crate::screen::Stream::Stdout, &text);
        }
        cli_args::OutputFormat::Plain | cli_args::OutputFormat::Json => {
            crate::screen::emit_machine(crate::screen::Stream::Stdout, &text);
        }
    }
    Ok(())
}

/// The one-liner installer URL.
///
/// The same script the docs' `curl … | sh` install uses; `ipe upgrade` re-runs it
/// to fetch the latest release binary and install it over the current one. `pub`
/// so the install-drift test can assert the README `curl` one-liner and this
/// self-updater URL stay in agreement.
pub const INSTALL_SH_URL: &str =
    "https://raw.githubusercontent.com/ipe-lang/compiler/main/install.sh";

/// The env var marking an `install.sh` run launched by this wrapper.
///
/// A direct `curl | sh` never sets it. `pub` so the install-drift test can
/// assert `install.sh` reads the same name — see [`run_installer`].
pub const UPGRADE_WRAPPED_ENV: &str = ipe_env::registry::UPGRADE_WRAPPED.name();

/// The env var naming the private file a wrapped `install.sh` writes its
/// resolved release tag into when no prebuilt binary exists.
///
/// `pub` so the install-drift test can assert `install.sh` reads the same
/// name — see [`run_installer`].
pub const UPGRADE_TAG_FILE_ENV: &str = ipe_env::registry::UPGRADE_TAG_FILE.name();

/// Byte ceiling on the tag file `install.sh` hands back; a longer file is
/// refused, never parsed.
const UPGRADE_TAG_MAX_BYTES: usize = 128;

/// Parse the tag file's bytes into a normalised `vMAJOR.MINOR.PATCH[-pre][+build]`.
///
/// Accepts exactly one line (one trailing `\n` allowed) holding a `v`-prefixed
/// semver tag, optionally `ipe-`-prefixed — the shape of a release tag. Empty,
/// oversize, non-UTF-8, multi-line, whitespace-padded or non-semver input is
/// `None`, so no installer-written byte reaches the terminal unparsed.
fn parse_installer_tag(raw: &[u8]) -> Option<String> {
    if raw.len() > UPGRADE_TAG_MAX_BYTES {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let line = text.strip_suffix('\n').unwrap_or(text);
    let tag = line.strip_prefix("ipe-").unwrap_or(line);
    let version = semver::Version::parse(tag.strip_prefix('v')?).ok()?;
    Some(format!("v{version}"))
}

/// Read the tag `install.sh` wrote into `tag_file` back through the retained
/// handle (same inode, capped one byte past the ceiling so an oversize file is
/// detected rather than truncated into a plausible tag), then parse it.
fn read_installer_tag(tag_file: Option<&mut crate::scratch::ScratchFile>) -> Option<String> {
    use std::io::Read as _;
    let tag_file = tag_file?;
    tag_file.rewind().ok()?;
    let cap = u64::try_from(UPGRADE_TAG_MAX_BYTES.saturating_add(1)).ok()?;
    let mut raw = Vec::new();
    (&mut tag_file.file).take(cap).read_to_end(&mut raw).ok()?;
    parse_installer_tag(&raw)
}

/// `ipe upgrade` — self-update by re-running the release installer.
///
/// Checks the latest published release, then installs it when a newer one is
/// available (and confirmed). `--dry-run` shows what would run without touching
/// anything; `--check` reports only and never installs; `--yes`/`-y` skips the
/// prompt, and without it a non-TTY stdout refuses rather than installs;
/// `--plain`/`--json` emit machine output and never prompt or install. `--check --exit-code` signals 10 (available), 0 (up-to-date),
/// or 2 (feed unreachable) via the process exit code.
///
/// The installer (`install.sh`) exits with code 2 when it finds no prebuilt
/// binary; that distinct code surfaces as [`CliError::UpgradeNoPrebuilt`].
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag or a non-POSIX host.
/// [`CliError::UpgradeNoPrebuilt`] when the installer exits 2.
/// [`CliError::UpgradeFeedUnreachable`] when the release feed is offline and
/// `--check`/`--exit-code` are not in use.
/// [`CliError::UpgradeCheckExit`] for `--check --exit-code` numeric signals.
pub fn run_upgrade(rest: &[String]) -> Result<(), CliError> {
    match parse_upgrade(rest)? {
        UpgradeRequest::Agents { format } => run_upgrade_agents(format),
        UpgradeRequest::Binary {
            dry_run,
            yes,
            check,
            format,
        } => run_upgrade_binary(dry_run, yes, check, format),
    }
}

/// What `ipe upgrade` was asked to do, parsed once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeRequest {
    /// Upgrade the ipe binary.
    Binary {
        /// Show the installer command and stop.
        dry_run: bool,
        /// Install without asking.
        yes: bool,
        /// Whether to install or only report.
        check: CheckMode,
        /// The output format.
        format: cli_args::OutputFormat,
    },
    /// Upgrade this project's `AGENTS.md` to this ipe's guide; never the binary.
    Agents {
        /// The output format.
        format: cli_args::OutputFormat,
    },
}

/// Whether a binary upgrade installs or only reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckMode {
    /// Install a newer release (`--exit-code` without `--check` changes nothing).
    Install,
    /// `--check`: report only.
    Report,
    /// `--check --exit-code`: report only, and signal the result in the exit code.
    ReportExitCode,
}

/// Parse `ipe upgrade`'s arguments into one closed request.
///
/// # Errors
/// [`CliError::Usage`] on an unknown flag or argument, `--plain` with
/// `--json`, or `--agents` with a flag of the binary upgrade (the first one
/// given is named).
fn parse_upgrade(rest: &[String]) -> Result<UpgradeRequest, CliError> {
    let mut dry_run = false;
    let mut yes = false;
    let mut check = false;
    let mut exit_code_flag = false;
    let mut agents = false;
    let mut binary_flag: Option<&str> = None;
    let mut format: Option<cli_args::OutputFormat> = None;

    for arg in rest {
        let flag = arg.as_str();
        match flag {
            "--dry-run" => dry_run = true,
            "--yes" | "-y" => yes = true,
            "--check" => check = true,
            "--exit-code" => exit_code_flag = true,
            "--agents" => agents = true,
            "--plain" => {
                if format.is_some() {
                    return Err(CliError::Usage(text::msg::plain_json_exclusive(&"upgrade")));
                }
                format = Some(cli_args::OutputFormat::Plain);
            }
            "--json" => {
                if format.is_some() {
                    return Err(CliError::Usage(text::msg::plain_json_exclusive(&"upgrade")));
                }
                format = Some(cli_args::OutputFormat::Json);
            }
            other if other.starts_with('-') => {
                return Err(cli_args::usage_unknown_flag("upgrade", other));
            }
            other => {
                return Err(cli_args::usage_unexpected_argument("upgrade", other));
            }
        }
        if matches!(
            flag,
            "--dry-run" | "--yes" | "-y" | "--check" | "--exit-code"
        ) {
            binary_flag = binary_flag.or(Some(flag));
        }
    }

    let format = format.unwrap_or_default();
    if agents {
        return binary_flag.map_or(Ok(UpgradeRequest::Agents { format }), |flag| {
            Err(CliError::Usage(text::msg::upgrade_agents_alone(&flag)))
        });
    }
    let check = match (check, exit_code_flag) {
        (false, true | false) => CheckMode::Install,
        (true, false) => CheckMode::Report,
        (true, true) => CheckMode::ReportExitCode,
    };
    Ok(UpgradeRequest::Binary {
        dry_run,
        yes,
        check,
        format,
    })
}

/// `ipe upgrade` without `--agents`: install a newer ipe, or report.
#[allow(clippy::too_many_lines)]
fn run_upgrade_binary(
    dry_run: bool,
    yes: bool,
    check_mode: CheckMode,
    fmt: cli_args::OutputFormat,
) -> Result<(), CliError> {
    use std::io::IsTerminal as _;

    let check = check_mode != CheckMode::Install;
    let exit_code_flag = check_mode == CheckMode::ReportExitCode;

    // --dry-run: show the installer command and stop — no version check needed.
    if dry_run {
        render_upgrade_dry_run(fmt);
        return Ok(());
    }

    let vc = version_check::version_check();
    let action = vc.action();

    // --plain / --json: emit machine output and never prompt or install.
    if fmt != cli_args::OutputFormat::Human {
        crate::screen::emit_machine(
            crate::screen::Stream::Stdout,
            &render_upgrade(&vc, &action, false, fmt),
        );
        return match action {
            version_check::UpgradeAction::Unreachable => Err(CliError::UpgradeFeedUnreachable),
            _ => Ok(()),
        };
    }

    // Human output: print the status line.
    let stdout = std::io::stdout();
    let p = style::Palette::for_stream(&stdout);
    match action {
        version_check::UpgradeAction::UpToDate => {
            let v = vc.current.to_string();
            let (glyph, tint) = style::Outcome::Success.glyph_and_tint(p);
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .styled(&format!(
                    "{tint}{glyph}{} {}",
                    p.reset,
                    text::upgrade_up_to_date(&v)
                ))
                .emit();
            if check && exit_code_flag {
                return Err(CliError::UpgradeCheckExit {
                    code: check_exit_code(&version_check::UpgradeAction::UpToDate),
                });
            }
            if !check {
                suggest_guide_refresh();
            }
            return Ok(());
        }
        version_check::UpgradeAction::Unreachable => {
            let (glyph, tint) =
                style::Outcome::Failure(crate::screen::Fault::User).glyph_and_tint(p);
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .styled(&format!(
                    "{tint}{glyph}{}  {}",
                    p.reset,
                    text::upgrade_feed_unreachable()
                ))
                .emit();
            if check && exit_code_flag {
                return Err(CliError::UpgradeCheckExit {
                    code: check_exit_code(&version_check::UpgradeAction::Unreachable),
                });
            }
            return Err(CliError::UpgradeFeedUnreachable);
        }
        version_check::UpgradeAction::Available => {
            let cur = vc.current.to_string();
            let lat = vc
                .latest
                .as_ref()
                .map(semver::Version::to_string)
                .unwrap_or_default();
            let (glyph, tint) = style::Outcome::Step.glyph_and_tint(p);
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .styled(&format!(
                    "{tint}{glyph}{} {}",
                    p.reset,
                    text::upgrade_available(&cur, &lat)
                ))
                .emit();
            if check {
                if exit_code_flag {
                    return Err(CliError::UpgradeCheckExit {
                        code: check_exit_code(&version_check::UpgradeAction::Available),
                    });
                }
                return Ok(());
            }
        }
    }

    // Available + not --check: confirm then install.
    let confirmed = match upgrade_consent(yes, stdout.is_terminal()) {
        UpgradeConsent::Given => true,
        UpgradeConsent::Ask => {
            use std::io::Write as _;
            crate::screen::prompt(&format!("{}{} ", style::GUTTER, text::upgrade_confirm()));
            let _ = crate::progress::Door::Stdout.flush();
            crate::prompt_reply::read_stdin_yes_no().consents(true, false)
        }
        UpgradeConsent::Refused => {
            return Err(CliError::Usage(text::msg::upgrade_needs_yes()));
        }
    };

    if !confirmed {
        return Ok(());
    }

    run_installer()?;
    crate::screen::Screen::new(crate::screen::Stream::Stdout)
        .line(
            crate::screen::Tone::Aux,
            &text::upgrade_agents_each_project(
                &crate::agents_guide::UPGRADE_HINT,
                &crate::agents_guide::FILE_NAME,
            ),
        )
        .emit();
    Ok(())
}

/// How `ipe upgrade` gets consent to run the remote installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeConsent {
    /// `--yes` was given.
    Given,
    /// A person is at the terminal: ask.
    Ask,
    /// No `--yes` and no terminal to ask on: refuse, never assume consent.
    Refused,
}

/// The consent rule: only `--yes` or a terminal answer installs.
const fn upgrade_consent(yes: bool, stdout_is_tty: bool) -> UpgradeConsent {
    match (yes, stdout_is_tty) {
        (true, _) => UpgradeConsent::Given,
        (false, true) => UpgradeConsent::Ask,
        (false, false) => UpgradeConsent::Refused,
    }
}

/// After an up-to-date `ipe upgrade` in a project, one line when its `AGENTS.md` is not this ipe's guide.
///
/// Read-only and silent outside a held project root, for a current guide, and
/// for an unread one (`ipe check health` reports that).
fn suggest_guide_refresh() {
    let Ok(cwd) = std::env::current_dir() else {
        return;
    };
    if crate::project::locate_project(&cwd).is_err() {
        return;
    }
    let Ok(Some(dir)) = crate::output_dir::held::HeldDir::open(&cwd, crate::PathRole::Project)
    else {
        return;
    };
    let Some(line) = guide_suggestion(&crate::agents_guide::read_guide(&dir)) else {
        return;
    };
    crate::screen::Screen::new(crate::screen::Stream::Stdout)
        .line(crate::screen::Tone::Aux, &line)
        .emit();
}

/// The line an up-to-date `ipe upgrade` adds for a guide in `status`, or none.
fn guide_suggestion(status: &crate::agents_guide::GuideStatus) -> Option<text::Message> {
    use crate::agents_guide::{FILE_NAME, GuideStatus, StaleReason, UPGRADE_HINT};
    match status {
        GuideStatus::Missing | GuideStatus::Stale(StaleReason::OlderGuide { .. }) => Some(
            text::upgrade_guide_refresh(&FILE_NAME, &status.phrase(), &UPGRADE_HINT),
        ),
        GuideStatus::Stale(StaleReason::NewerGuide { .. } | StaleReason::HandEdited(_)) => {
            Some(text::upgrade_guide_see_health(&FILE_NAME, &status.phrase()))
        }
        GuideStatus::Current | GuideStatus::Unread(_) => None,
    }
}

/// `ipe upgrade --agents`: bring this project's `AGENTS.md` to this ipe's guide.
///
/// Never touches the release feed or another ipe. A hand-edited file is
/// replaced only on a terminal, after a yes, and only after its bytes are
/// kept in `.ipe-backup/`.
///
/// # Errors
/// [`CliError::AgentsGuideRefused`] when nothing was written;
/// [`CliError::Io`] on a filesystem failure, the file left intact.
fn run_upgrade_agents(format: cli_args::OutputFormat) -> Result<(), CliError> {
    use crate::agents_guide::{self as guide, Answer, GuideRefusal, Planned};
    let cwd = std::env::current_dir()
        .map_err(|e| CliError::io(crate::PathRole::WorkingDir, Path::new("."), e))?;
    crate::project::locate_project(&cwd)
        .map_err(|no| CliError::AgentsGuideRefused(GuideRefusal::OutsideProject(no)))?;
    let dir = crate::output_dir::held::HeldDir::open(&cwd, crate::PathRole::Project)?
        .ok_or(CliError::AgentsGuideRefused(GuideRefusal::ProjectUnheld))?;
    let outcome = match guide::plan(&dir).map_err(CliError::AgentsGuideRefused)? {
        Planned::Ready(plan) => guide::apply(&dir, plan)?,
        Planned::NeedsConsent(hand_edited) => {
            let answer = match (format, crate::screen::Interactive::detect()) {
                (cli_args::OutputFormat::Plain | cli_args::OutputFormat::Json, _) => {
                    Answer::MachineOutput
                }
                (cli_args::OutputFormat::Human, None) => Answer::NoTerminal,
                (cli_args::OutputFormat::Human, Some(tty)) => {
                    if tty.ask_yes_no(&text::upgrade_agents_ask(&guide::FILE_NAME), false) {
                        Answer::Yes
                    } else {
                        Answer::No
                    }
                }
            };
            match guide::consent(answer) {
                Some(consent) => guide::apply_consented(&dir, hand_edited, consent)?,
                None => return Err(CliError::AgentsGuideRefused(hand_edited.refuse())),
            }
        }
    };
    render_upgrade_agents(&outcome, format);
    Ok(())
}

/// Print an `ipe upgrade --agents` outcome in `format`.
fn render_upgrade_agents(
    outcome: &crate::agents_guide::UpgradeOutcome,
    format: cli_args::OutputFormat,
) {
    use crate::screen::{Screen, Stream, Tone, emit_machine};
    match format {
        cli_args::OutputFormat::Human => {
            Screen::new(Stream::Stdout)
                .line(Tone::Success, &upgrade_agents_human(outcome))
                .emit();
        }
        cli_args::OutputFormat::Plain => {
            emit_machine(Stream::Stdout, &upgrade_agents_plain(outcome));
        }
        cli_args::OutputFormat::Json => {
            emit_machine(Stream::Stdout, &upgrade_agents_json(outcome));
        }
    }
}

/// Write what `ipe upgrade --dry-run` would run, in the asked format.
fn render_upgrade_dry_run(format: cli_args::OutputFormat) {
    use crate::screen::{Screen, Stream, Tone, emit_machine};
    let command = installer_command();
    match format {
        cli_args::OutputFormat::Human => {
            Screen::new(Stream::Stdout)
                .line(Tone::Text, &format!("would run: {command}"))
                .emit();
        }
        cli_args::OutputFormat::Plain => {
            emit_machine(Stream::Stdout, &format!("{command}\n"));
        }
        cli_args::OutputFormat::Json => {
            let payload = cli_args::json::object(&[("wouldRun", cli_args::json::string(&command))]);
            let record = MachineOutput::ok("ipe.cli.upgrade-dry-run/1", "upgrade", payload);
            emit_machine(Stream::Stdout, &record.render_json());
        }
    }
}

/// The human line of an `ipe upgrade --agents` outcome.
fn upgrade_agents_human(outcome: &crate::agents_guide::UpgradeOutcome) -> text::Message {
    use crate::agents_guide::{FILE_NAME, UpgradeOutcome};
    let running = version_check::current_version();
    match outcome {
        UpgradeOutcome::Current => text::upgrade_agents_current(&FILE_NAME, &running),
        UpgradeOutcome::Rewritten { from } => {
            text::upgrade_agents_rewritten(&FILE_NAME, from, &running)
        }
        UpgradeOutcome::Created => text::upgrade_agents_created(&FILE_NAME, &running),
        UpgradeOutcome::Replaced { backup } => {
            text::upgrade_agents_replaced(&FILE_NAME, backup, &running)
        }
    }
}

/// The `--plain` line of an `ipe upgrade --agents` outcome.
fn upgrade_agents_plain(outcome: &crate::agents_guide::UpgradeOutcome) -> String {
    use crate::agents_guide::UpgradeOutcome;
    match outcome {
        UpgradeOutcome::Current => "current\n".to_owned(),
        UpgradeOutcome::Rewritten { from } => format!("rewritten {from}\n"),
        UpgradeOutcome::Created => "created\n".to_owned(),
        UpgradeOutcome::Replaced { backup } => format!("replaced {backup}\n"),
    }
}

/// The `--json` record of an `ipe upgrade --agents` outcome.
fn upgrade_agents_json(outcome: &crate::agents_guide::UpgradeOutcome) -> String {
    use crate::agents_guide::{FILE_NAME, UpgradeOutcome};
    let (tag, from, backup) = match outcome {
        UpgradeOutcome::Current => ("current", None, None),
        UpgradeOutcome::Rewritten { from } => ("rewritten", Some(from.to_string()), None),
        UpgradeOutcome::Created => ("created", None, None),
        UpgradeOutcome::Replaced { backup } => ("replaced", None, Some(backup.to_string())),
    };
    let object = serde_json::json!({
        "file": FILE_NAME,
        "outcome": tag,
        "from": from,
        "backup": backup,
        "ipe": version_check::current_version().to_string(),
    });
    MachineOutput::ok("ipe.cli.upgrade-agents/1", "upgrade", object.to_string()).render_json()
}

/// The installer hand-off `ipe upgrade` performs, as a shell command a user can run by hand.
fn installer_command() -> String {
    format!("curl -fsSL {INSTALL_SH_URL} | sh")
}

/// Download the installer script into a private file under [`remote_ingest::INSTALLER`].
///
/// The script is complete and within its ceilings before anything runs it, so
/// a stalled or oversized response is refused rather than half-executed.
///
/// # Errors
/// [`CliError::RemoteIngestExceeded`] past a ceiling; [`CliError::Usage`] when
/// curl cannot run or the download fails.
fn download_installer() -> Result<crate::scratch::ScratchFile, CliError> {
    use crate::remote_ingest::{self, Curl, RunError, Transfer};
    let budget = &remote_ingest::INSTALLER;
    let script =
        crate::scratch::ScratchFile::create("ipe-upgrade-installer").map_err(|e| CliError::Io {
            role: crate::PathRole::BuildOutput,
            path: std::path::PathBuf::from("ipe-upgrade-installer"),
            source: e,
        })?;
    let output = Curl::https()
        .args(["--silent", "--show-error", "--fail", "--location"])
        .args(remote_ingest::curl_limit_args(
            remote_ingest::INSTALLER_MAX_BYTES,
            budget,
        ))
        .arg("-o")
        .arg(script.path())
        .arg(INSTALL_SH_URL)
        .run(None, Some(script.path()), &Transfer::begin(*budget))
        .map_err(|e| match e {
            RunError::Spawn(e) => CliError::Usage(text::msg::upgrade_installer_launch_failed(&e)),
            RunError::Wait(e) => CliError::Usage(text::msg::upgrade_installer_wait_failed(&e)),
            RunError::Measure(path, source) => CliError::Io {
                role: crate::PathRole::BuildOutput,
                path,
                source,
            },
            RunError::Exceeded(refusal) => CliError::RemoteIngestExceeded(refusal),
            RunError::PipeDrainTimeout(stream) => CliError::ChildPipeHeld(stream),
            RunError::PipeRead(stream, kind) => CliError::ChildPipeUnread(stream, kind),
        })?;
    if let Some(refusal) =
        remote_ingest::curl_refusal(output.status, remote_ingest::INSTALLER_MAX_BYTES, budget)
    {
        return Err(CliError::RemoteIngestExceeded(refusal));
    }
    if !output.status.success() {
        return Err(CliError::Usage(
            text::msg::upgrade_installer_download_failed(&output.stderr.to_terminal()),
        ));
    }
    Ok(script)
}

/// Read the downloaded installer `script` back, held to the download's byte ceiling.
///
/// The download measured the file against `INSTALLER_MAX_BYTES`; reading it
/// back under the same ceiling bounds the bytes held in memory at the read
/// itself, whatever the file holds by then.
///
/// # Errors
/// [`CliError::Io`] when the file cannot be rewound or read;
/// [`CliError::RemoteIngestExceeded`] when it holds more than the ceiling.
fn read_installer_script(
    mut script: crate::scratch::ScratchFile,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    use crate::remote_ingest::{self, CappedReadError};
    script.rewind().map_err(|source| CliError::Io {
        role: crate::PathRole::BuildOutput,
        path: script.path().to_path_buf(),
        source,
    })?;
    remote_ingest::read_capped(
        &script.file,
        remote_ingest::INSTALLER_MAX_BYTES,
        remote_ingest::INSTALLER.source(),
    )
    .map(Zeroizing::new)
    .map_err(|e| match e {
        CappedReadError::Io(source) => CliError::Io {
            role: crate::PathRole::BuildOutput,
            path: script.path().to_path_buf(),
            source,
        },
        CappedReadError::Exceeded(refusal) => CliError::RemoteIngestExceeded(refusal),
    })
}

/// Whether a host can run the release installer, a POSIX `sh` script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallerSupport {
    /// The host runs `sh` scripts.
    Supported,
    /// The host is not POSIX, so the installer is refused before any download.
    Unsupported,
}

/// This host's installer support: the installer runs on Unix alone.
const HOST_INSTALLER: InstallerSupport = if cfg!(unix) {
    InstallerSupport::Supported
} else {
    InstallerSupport::Unsupported
};

/// Refuse the installer where `support` says it cannot run.
///
/// # Errors
/// [`CliError::Usage`] naming the manual install command when `support` is
/// [`InstallerSupport::Unsupported`].
fn installer_gate(support: InstallerSupport) -> Result<(), CliError> {
    match support {
        InstallerSupport::Supported => Ok(()),
        InstallerSupport::Unsupported => Err(CliError::Usage(
            text::msg::upgrade_unsupported_platform(&installer_command()),
        )),
    }
}

/// Download the installer script, then run it and wait for it to finish.
///
/// The script is read back through the retained handle of the file it was
/// downloaded into, held to the download's own byte ceiling, and reaches `sh`
/// on its standard input exactly as a `curl | sh` pipe would, so the bytes run
/// are the bytes that were downloaded and measured. The installer
/// exits 2 when no prebuilt binary exists for the current platform; any other
/// non-zero exit is a generic failure.
///
/// # Errors
/// [`CliError::Usage`] when the host is not POSIX, the installer cannot be
/// downloaded or launched, or it exits with a non-zero code that is not 2;
/// [`CliError::RemoteIngestExceeded`] when the download crosses its ceilings;
/// [`CliError::UpgradeNoPrebuilt`] when the installer exits 2.
pub fn run_installer() -> Result<(), CliError> {
    installer_gate(HOST_INSTALLER)?;

    let download = progress::Stage::start(std::io::stderr(), "Downloading the release installer…");
    let script = match download_installer().and_then(read_installer_script) {
        Ok(script) => {
            download.success("Installer downloaded.");
            script
        }
        Err(e) => {
            download.failure(e.fault(), "Could not download the installer.");
            return Err(e);
        }
    };

    // Render the hand-off to the installer as a stage on stderr, settled BEFORE
    // the child inherits the terminal, so the installer's own staged output
    // begins on a fresh, uncorrupted line. A launch that fails after the
    // hand-off is reported as the command's error.
    let stage = progress::Stage::start(std::io::stderr(), "Launching the release installer…");
    // IPE_UPGRADE_WRAPPED tells install.sh it is running under us: on its
    // "no prebuilt binary" failure it skips its own stderr banner (we render
    // the one failure message ourselves, below) and writes the tag it actually
    // resolved and probed into the private (0600, unpredictably named) file
    // named by IPE_UPGRADE_TAG_FILE, so we report the real target version
    // instead of guessing. The script arrives on stdin; stdout and stderr stay
    // inherited, untouched. Without a tag file install.sh keeps its own banner.
    let mut tag_file = crate::scratch::ScratchFile::create("ipe-upgrade-tag").ok();
    let mut installer = std::process::Command::new("sh");
    installer.arg("-s").env(UPGRADE_WRAPPED_ENV, "1");
    match &tag_file {
        Some(file) => installer.env(UPGRADE_TAG_FILE_ENV, file.path()),
        None => installer.env_remove(UPGRADE_TAG_FILE_ENV),
    };
    stage.success("Handing off to the installer — following its progress below.");
    let status = run_inherited(
        installer,
        InheritedRole::InteractiveInstall,
        InheritedInput::Bytes(script),
    )
    .map_err(|e| match e {
        InheritedError::Spawn(refusal) => {
            CliError::Usage(text::msg::upgrade_installer_launch_failed(&refusal))
        }
        InheritedError::Feed(kind) => {
            CliError::Usage(text::msg::upgrade_installer_short_feed(&kind))
        }
        InheritedError::Wait(e) => CliError::Usage(text::msg::upgrade_installer_wait_failed(&e)),
    })?;
    if status.success() {
        return Ok(());
    }
    // Exit code 2: the installer found no prebuilt binary for the requested
    // version and platform. Report it as a typed, operational failure — NOT
    // misuse — so the caller skips the `--help` page.
    if status.code() == Some(2) {
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        let platform = format!(
            "{}-{}",
            match os {
                "linux" => "linux",
                "macos" => "darwin",
                "freebsd" => "freebsd",
                "windows" => "windows",
                other => other,
            },
            match arch {
                "x86_64" => "x64",
                "aarch64" => "arm64",
                other => other,
            }
        );
        // install.sh hands back the tag it actually resolved and probed (see
        // IPE_UPGRADE_TAG_FILE above); fall back to the running binary's
        // version only when that channel is absent or fails the strict parse.
        let version = read_installer_tag(tag_file.as_mut())
            .unwrap_or_else(|| format!("v{}", env!("CARGO_PKG_VERSION")));
        return Err(CliError::UpgradeNoPrebuilt {
            version: crate::style::TerminalSafe::sanitize(&version),
            platform: crate::style::TerminalSafe::sanitize(&platform),
        });
    }
    Err(CliError::Usage(text::msg::upgrade_installer_failed()))
}

/// The process exit code for `ipe upgrade --check --exit-code`, mirroring
/// git's `--exit-code` convention.
pub const fn check_exit_code(action: &version_check::UpgradeAction) -> i32 {
    match action {
        version_check::UpgradeAction::Available => 10,
        version_check::UpgradeAction::UpToDate => 0,
        version_check::UpgradeAction::Unreachable => 2,
    }
}

/// Render the upgrade status in `--plain` or `--json` format.
///
/// `upgraded` is `true` when the installer was actually run this session,
/// yielding `"action":"upgraded"` in JSON rather than `"checked"`. JSON is one
/// `ipe.cli.upgrade/1` envelope, its status `error` when the feed is
/// unreachable. Neither format ever prompts.
pub fn render_upgrade(
    check: &version_check::VersionCheck,
    action: &version_check::UpgradeAction,
    upgraded: bool,
    format: cli_args::OutputFormat,
) -> String {
    use cli_args::OutputFormat::{Json, Plain};
    let cur = check.current.to_string();
    let lat = check.latest.as_ref().map(semver::Version::to_string);
    match format {
        Json => {
            let action_str = if upgraded {
                "upgraded"
            } else {
                match action {
                    version_check::UpgradeAction::UpToDate => "up-to-date",
                    version_check::UpgradeAction::Available => "checked",
                    version_check::UpgradeAction::Unreachable => "unreachable",
                }
            };
            let lat_json = lat
                .as_deref()
                .map_or_else(|| "null".to_owned(), cli_args::json::string);
            let obj = cli_args::json::object(&[
                ("current", cli_args::json::string(&cur)),
                ("latest", lat_json),
                (
                    "upgradeAvailable",
                    if check.upgrade_available {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
                (
                    "reachedFeed",
                    if check.reached_feed {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
                ("action", cli_args::json::string(action_str)),
            ]);
            let reached = !matches!(action, version_check::UpgradeAction::Unreachable);
            MachineOutput::report(
                MachineStatus::of(reached),
                "ipe.cli.upgrade/1",
                "upgrade",
                obj,
            )
            .render_json()
        }
        Plain => match action {
            version_check::UpgradeAction::UpToDate => format!("ipe {cur} up-to-date\n"),
            version_check::UpgradeAction::Available => {
                if upgraded {
                    format!("ipe upgraded to {}\n", lat.unwrap_or_default())
                } else {
                    format!("ipe {cur} -> {} available\n", lat.unwrap_or_default())
                }
            }
            version_check::UpgradeAction::Unreachable => "feed unreachable\n".to_owned(),
        },
        // Human format is handled directly in `run_upgrade`.
        cli_args::OutputFormat::Human => String::new(),
    }
}

/// Render the ipe version in the requested [`OutputFormat`].
///
/// - Human (default): the product header alone, a blank line before and after;
///   the version rides in the header.
/// - `--plain`: the bare version string, flush-left, nothing else.
/// - `--json`: the shared `{schema, status, command, payload}` machine envelope,
///   with the version under `payload.version` (`ipe.cli.version/1`).
pub fn render_version(format: cli_args::OutputFormat, stream: &impl std::io::IsTerminal) -> String {
    use cli_args::OutputFormat::{Human, Json, Plain};
    let version = env!("CARGO_PKG_VERSION");
    match format {
        Plain => format!("{version}\n"),
        // Route through the shared machine envelope so `version --json` carries the
        // same `{schema, status, command, payload}` invariants as every other
        // command — a command may never hand-roll a bare success object.
        Json => {
            let payload = cli_args::json::object(&[("version", cli_args::json::string(version))]);
            crate::machine_output::MachineOutput::ok("ipe.cli.version/1", "version", payload)
                .render_json()
        }
        Human => style::command_header(style::use_color(stream)),
    }
}

/// Verify a declared capability set equals the set inferred from every entry of `root`.
///
/// Returns `Ok(())` iff `declared` is exactly the inferred set. Otherwise a
/// [`CliError::CapabilityMismatch`] naming the capabilities used but not
/// declared and those declared but not used. This is the primitive SP2 (manifest
/// generation) and SP4 (sandbox configuration) consume to reject a drifted or
/// under-declared manifest.
///
/// # Errors
/// [`CliError::Pipeline`] / [`CliError::Io`] when an entry cannot be lowered, or
/// [`CliError::CapabilityMismatch`] on a set mismatch.
pub fn verify_capabilities(
    root: &ProjectRoot,
    declared: &std::collections::BTreeSet<ipe_ir::Capability>,
) -> Result<(), CliError> {
    let inferred = target_capabilities(
        &AnalysisTarget::Project {
            root,
            whole: WholeProject::Programs,
        },
        FrameJudge::Unlisted,
    )?;
    if *declared == inferred {
        return Ok(());
    }
    let missing: Vec<&'static str> = inferred.difference(declared).map(|c| c.as_str()).collect();
    let extra: Vec<&'static str> = declared.difference(&inferred).map(|c| c.as_str()).collect();
    Err(CliError::CapabilityMismatch { missing, extra })
}

/// The security capabilities a whole PACKAGE exercises — the union over every
/// module the package ships, not just the entry's reachability closure.
///
/// A single-entry program's capability set is its entry's reachable kernels
/// ([`verify_capabilities`]). A publishable package is different: a downstream
/// consumer can `import` ANY exposed module, so a sibling module that makes a
/// network call is a real capability of the package even when the package's own
/// `Main` never reaches it. The declared `[capabilities]` set the index records
/// is the consumer's consent surface, so it must cover the whole shipped surface
/// — the same whole-tree posture the enforced-semver check already takes over the
/// package's public API.
///
/// What is disclosed is what the package's OWN code reaches. Every package
/// module (and every FFI interface module) is a root: its functions are the
/// consumer-callable surface, called locally or not. An injected compiled-source
/// stdlib module is not: it contributes only the functions a root reaches over
/// the call graph, so an imported stdlib module whose effectful exports the
/// package never calls discloses nothing. Import-derived capabilities (`unsafe`,
/// `js-port:<axis>`) are attributed to the importing module and disclosed when
/// that module is a package module or a reached stdlib module (see
/// [`package_reached_capabilities`]).
///
/// Each discovered module is lowered as its own entry (with every sibling source
/// present, so cross-module imports resolve) and their inferred capabilities are
/// unioned. Inference fails closed: when ANY entry fails to lower, the package
/// is refused and nothing is disclosed, because a union over only the entries
/// that lowered would silently drop the failing entry's capabilities from the
/// consumer's consent surface. Every entry links the WHOLE package source tree,
/// exactly as `ipe dev build` does, so a module that does not compile at all (a
/// name or type error, imported or not) fails every entry and is refused the
/// same way.
///
/// # Errors
/// [`CliError::Pipeline`] / [`CliError::Io`] when the package cannot be read or
/// any entry fails to lower; the diagnostic is framed against the module that
/// owns it; [`CliError::DependencyNotCompiled`] when the manifest declares a
/// dependency.
pub fn infer_package_capabilities(
    manifest_path: &Path,
) -> Result<std::collections::BTreeSet<ipe_ir::Capability>, CliError> {
    let package = PackageSourceSet::read(manifest_path)?;
    infer_package_capabilities_of(&package)
}

/// [`infer_package_capabilities_in`] over a fresh database, on a compile thread.
///
/// # Errors
/// [`CliError::ThreadRefused`] when the OS refused the compile thread; every
/// refusal of [`infer_package_capabilities_in`].
pub fn infer_package_capabilities_of(
    package: &PackageSourceSet,
) -> Result<std::collections::BTreeSet<ipe_ir::Capability>, CliError> {
    crate::threads::run_compile(|| {
        let mut db = ipe_db::IpeDatabase::new();
        db.set_package_scopes(package.deps.scopes().clone());
        infer_package_capabilities_in(&db, package)
    })?
}

/// A value of a package's public API, by dotted module path and name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApiValue {
    /// The exposed module's dotted path.
    pub module: String,
    /// The value's name.
    pub name: String,
}

impl std::fmt::Display for ApiValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.module, self.name)
    }
}

/// The values the `exposed` modules of `package` export that reach a foreign call.
///
/// Each exposed module is linked as its own root: a link holds only the modules
/// its root imports, so one root would miss an exposed module it does not import.
///
/// # Errors
/// [`CliError::ThreadRefused`] when the OS refused the compile thread;
/// [`CliError::Pipeline`] when a module does not canonicalise or link;
/// [`CliError::Usage`] when an exposed module is not one of the set's sources.
pub fn native_api(
    package: &PackageSourceSet,
    exposed: &[String],
) -> Result<std::collections::BTreeSet<ApiValue>, CliError> {
    with_sources(package, |db, root| {
        let mut api = std::collections::BTreeSet::new();
        for module in exposed {
            let path: Vec<String> = module.split('.').map(str::to_owned).collect();
            let linked = link_from(db, root, package, &path)?;
            let Some(file) = root.files(db).get(&path).copied() else {
                return Err(CliError::Usage(
                    text::msg::internal_module_not_in_source_map(),
                ));
            };
            let interface = ipe_db::module_interface(db, root, file)
                .clone()
                .map_err(|diag| CliError::Pipeline {
                    file: PathBuf::from(module),
                    src: String::new(),
                    diag: Box::new(diag),
                })?;
            let reaching = ipe_canon::reach::foreign_reaching(&linked.module);
            let interner = ipe_db::Db::interner(db).lock();
            for (def, reaches) in linked.module.defs.iter().zip(reaching) {
                let name = def.name().value;
                if reaches
                    && interface.path.as_slice() == def.home()
                    && interface.values.contains(&name)
                {
                    api.insert(ApiValue {
                        module: module.clone(),
                        name: interner.resolve(name).unwrap_or("?").to_owned(),
                    });
                }
            }
        }
        Ok(api)
    })
}

/// The values of `api` outside the entry closure of the test program `harness`.
///
/// `None` when the test entry module defines no `main`.
///
/// # Errors
/// [`CliError::ThreadRefused`] when the OS refused the compile thread;
/// [`CliError::Pipeline`] when a module does not canonicalise or link.
pub fn unreached_api(
    harness: &PackageSourceSet,
    api: &std::collections::BTreeSet<ApiValue>,
) -> Result<Option<std::collections::BTreeSet<ApiValue>>, CliError> {
    with_sources(harness, |db, root| {
        let program = link_from(db, root, harness, &["Main".to_owned()])?;
        let linked = &program.module;
        let interner = ipe_db::Db::interner(db).lock();
        let roots = ipe_canon::reach::Roots::Entry;
        // With no entry the closure would hold every def, covering everything.
        if roots.entry_def(linked, &interner).is_none() {
            return Ok(None);
        }
        let closure = ipe_canon::reach::EntryClosure::of(linked, &interner, roots);
        let reached: std::collections::BTreeSet<ApiValue> = closure
            .defs(linked)
            .map(|def| ApiValue {
                module: def
                    .home()
                    .iter()
                    .map(|&segment| interner.resolve(segment).unwrap_or("?"))
                    .collect::<Vec<_>>()
                    .join("."),
                name: interner.resolve(def.name().value).unwrap_or("?").to_owned(),
            })
            .collect();
        drop(interner);
        Ok(Some(api.difference(&reached).cloned().collect()))
    })
}

/// Hand a database holding `package`'s sources to `read`, on a compile thread.
fn with_sources<T: Send>(
    package: &PackageSourceSet,
    read: impl FnOnce(&ipe_db::IpeDatabase, ipe_db::SourceRoot) -> Result<T, CliError> + Send,
) -> Result<T, CliError> {
    crate::threads::run_compile(|| {
        let mut db = ipe_db::IpeDatabase::new();
        db.set_package_scopes(package.deps.scopes().clone());
        let root = create_source_root(
            &db,
            &package.sources,
            &package.injected,
            &package.ffi_injected,
        );
        read(&db, root)
    })?
}

/// Link `package`'s program from the module `entry`.
fn link_from(
    db: &ipe_db::IpeDatabase,
    root: ipe_db::SourceRoot,
    package: &PackageSourceSet,
    entry: &[String],
) -> Result<std::sync::Arc<ipe_db::LinkedProgram>, CliError> {
    let (Some((path, src)), Some(file)) = (
        package.sources.get(entry),
        root.files(db).get(entry).copied(),
    ) else {
        return Err(CliError::Usage(
            text::msg::internal_entry_not_in_source_map(),
        ));
    };
    attribute_canon_errors(db, root, &package.sources, file, path, &package.looked_in)?;
    ipe_db::linked_program(db, root, file)
        .clone()
        .map_err(|diag| CliError::Pipeline {
            file: path.clone(),
            src: src.clone(),
            diag: Box::new(diag),
        })
}

/// Every source a package's build and capability inference see, plus its entry modules.
///
/// Sources are the package's own modules plus the compiled-source stdlib closure
/// and FFI interface modules the build injects; the FFI emission inputs (the
/// `src/ffi.rs` bindings text among them) are computed in the same step. The
/// build ([`super::build_from_sources`]) and capability inference
/// ([`infer_package_capabilities_in`]) consume one value of this type, so the
/// bytes a capability verdict judges are the bytes that are emitted.
#[derive(Clone, Debug)]
pub struct PackageSourceSet {
    sources: BTreeMap<Vec<String>, (PathBuf, String)>,
    entries: Vec<project::DiscoveredModule>,
    injected: std::collections::BTreeSet<Vec<String>>,
    ffi_injected: std::collections::BTreeSet<Vec<String>>,
    ffi_emit: Option<ipe_backend_rust::FfiEmit>,
    deps: project::CompiledDeps,
    looked_in: ipe_diagnostics::LookedIn,
    program: Option<ProgramEntry>,
}

/// The module a build of the package emits `fn main` for.
///
/// Its identity comes from the manifest (or a test view's entry), never from a
/// module's name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramEntry {
    module_path: Vec<String>,
    exposed: bool,
}

impl ProgramEntry {
    /// The program entry `manifest` names.
    ///
    /// # Errors
    /// As [`project::ProjectManifest::resolved_entry`].
    pub fn of(manifest: &project::ProjectManifest) -> Result<Self, CliError> {
        let module_path = manifest.resolved_entry()?;
        let exposed = manifest.exposed_modules.contains(&module_path.join("."));
        Ok(Self {
            module_path,
            exposed,
        })
    }

    /// Whether `module_path` is this program entry.
    fn is(&self, module_path: &[String]) -> bool {
        self.module_path == module_path
    }

    /// Whether `module_path` is lowered as the program a build compiles.
    ///
    /// An entry the package also exposes is public API, lowered whole.
    fn lowers_as_program(&self, module_path: &[String]) -> bool {
        !self.exposed && self.is(module_path)
    }
}

/// The parts of a [`PackageSourceSet`] the compile core reads.
pub struct SourceSetParts<'a> {
    /// Every module source, injected ones included.
    pub sources: &'a BTreeMap<Vec<String>, (PathBuf, String)>,
    /// The compiled-source stdlib module paths the driver injected.
    pub injected: &'a std::collections::BTreeSet<Vec<String>>,
    /// The FFI interface module paths the driver injected.
    pub ffi_injected: &'a std::collections::BTreeSet<Vec<String>>,
    /// The FFI emission inputs, when any crate is installed.
    pub ffi_emit: Option<&'a ipe_backend_rust::FfiEmit>,
}

/// A module-source map with the modules discovered for it, and the proof its manifest's dependencies were honored or refused.
pub type ReadModules = (
    BTreeMap<Vec<String>, (PathBuf, String)>,
    Vec<project::DiscoveredModule>,
    project::CompiledDeps,
);

impl PackageSourceSet {
    /// Read the package rooted at `manifest_path` from disk, one bounded read per module.
    ///
    /// The working-tree reader for a single-shot command; a gate judges a
    /// [`project::PackageSnapshot`] through [`PackageSourceSet::from_snapshot`].
    ///
    /// # Errors
    /// [`CliError::Io`] / manifest errors when the package cannot be read;
    /// [`CliError::DependencyNotCompiled`] when the manifest declares a
    /// dependency.
    pub fn read(manifest_path: &Path) -> Result<Self, CliError> {
        let manifest = project::parse_manifest(manifest_path)?;
        let (sources, entries, deps) = read_package_modules(&manifest)?;
        Ok(Self::assemble(sources, entries, Some(&manifest), deps)?
            .searched_in(manifest_looked_in(&manifest)))
    }

    /// The source set of a captured package: its modules as the snapshot holds them, never re-read.
    ///
    /// The FFI bindings are prepared over `catalog`, the caller's: no FFI cache
    /// or sidecar file is read here.
    ///
    /// # Errors
    /// The FFI preparation errors of [`ffi::prepare`].
    pub(crate) fn from_snapshot(
        snapshot: &project::PackageSnapshot,
        closure: &ClosureModules,
        catalog: &ffi::Catalog,
    ) -> Result<Self, CliError> {
        let mut sources = snapshot.sources().clone();
        let mut entries = snapshot.modules().to_vec();
        let deps = closure.join(&mut sources, &mut entries);
        let program = Some(ProgramEntry::of(snapshot.manifest())?);
        Ok(
            Self::assemble_over(sources, entries, program, deps, |sources| {
                ffi::prepare(sources, catalog)
            })?
            .searched_in(manifest_looked_in(snapshot.manifest())),
        )
    }

    /// The source set of a captured package's own test program, `tests/Main.ipe`.
    ///
    /// `None` when the snapshot holds no `tests/Main.ipe`. The universe is the
    /// one the test program is analysed over: `tests/Main.ipe` is `Main` (a
    /// `src/Main.ipe` is left out), and every `src/` module and every other
    /// `tests/` module joins it.
    ///
    /// # Errors
    /// [`CliError::TestsModuleShadowed`] for a `tests/` helper whose module path
    /// a `src/` module holds; the refusals of
    /// [`project::PackageSnapshot::test_modules`] and of
    /// [`PackageSourceSet::from_snapshot`].
    pub(crate) fn harness_from_snapshot(
        snapshot: &project::PackageSnapshot,
        closure: &ClosureModules,
        catalog: &ffi::Catalog,
    ) -> Result<Option<Self>, CliError> {
        let (test_modules, mut test_sources) = snapshot.test_modules()?;
        if !test_modules
            .iter()
            .any(|m| is_test_entry_module(m.module_path()))
        {
            return Ok(None);
        }
        let mut sources = snapshot.sources().clone();
        let mut entries: Vec<project::DiscoveredModule> = snapshot
            .modules()
            .iter()
            .filter(|m| !is_test_entry_module(m.module_path()))
            .cloned()
            .collect();
        for module in test_modules {
            let path = module.module_path().to_vec();
            let Some((test_file, text)) = test_sources.remove(&path) else {
                continue;
            };
            if !is_test_entry_module(&path)
                && let Some((src_file, _)) = sources.get(&path)
            {
                return Err(CliError::TestsModuleShadowed {
                    test_file,
                    src_file: src_file.clone(),
                });
            }
            sources.insert(path, (test_file, text));
            entries.push(module);
        }
        let deps = closure.join(&mut sources, &mut entries);
        // The test program's entry is its own `Main`, as in a test view.
        let program = Some(ProgramEntry {
            module_path: vec!["Main".to_owned()],
            exposed: false,
        });
        Ok(Some(
            Self::assemble_over(sources, entries, program, deps, |sources| {
                ffi::prepare(sources, catalog)
            })?
            .searched_in(TestView::DIR.looked_in()),
        ))
    }

    /// The source set of the test program `view`: its universe as the snapshot holds it, never re-read.
    ///
    /// Nothing is injected or prepared again: the stdlib closure and the FFI
    /// preparation are the ones the view was minted with, so the test build
    /// binds the one catalog the snapshot read.
    #[must_use]
    pub fn from_test_view(view: &TestView) -> Self {
        let mut sources = BTreeMap::new();
        let mut injected = std::collections::BTreeSet::new();
        let mut entries = Vec::new();
        for (module, held) in view.modules() {
            if held.origin() == SourceOrigin::Stdlib {
                injected.insert(module.clone());
            }
            if module == view.entry() {
                entries.push(project::DiscoveredModule::user(
                    held.path().to_path_buf(),
                    module.clone(),
                ));
            }
            sources.insert(
                module.clone(),
                (held.path().to_path_buf(), held.text().to_owned()),
            );
        }
        Self {
            sources,
            entries,
            injected,
            ffi_injected: view.ffi().injected.clone(),
            ffi_emit: view.ffi().emit.clone(),
            deps: view.compiled_deps().clone(),
            looked_in: TestView::DIR.looked_in(),
            program: Some(ProgramEntry {
                module_path: view.entry().clone(),
                exposed: false,
            }),
        }
    }

    /// The source set of the project build `snapshot` holds: its modules as read, never re-read.
    ///
    /// Every `src/` module is an inference entry, then every dependency
    /// module, then every injected stdlib module, the order
    /// [`PackageSourceSet::assemble`] gives a read package. A dependency
    /// module is lowered as a whole API, so every capability the library can
    /// reach is disclosed, the ones the package never calls included.
    /// Nothing is injected or prepared again: the stdlib closure and the FFI
    /// preparation are the ones the snapshot was read with, so the build and
    /// capability inference bind the one catalog the snapshot read.
    #[must_use]
    pub fn from_build_snapshot(snapshot: &SourceSnapshot, program: ProgramEntry) -> Self {
        let mut sources = BTreeMap::new();
        let mut injected = std::collections::BTreeSet::new();
        let mut entries = Vec::new();
        let mut dependencies = Vec::new();
        let mut stdlib = Vec::new();
        for (module, held) in snapshot.modules() {
            match held.origin().build_role() {
                BuildRole::Entry => entries.push(project::DiscoveredModule::user(
                    held.path().to_path_buf(),
                    module.clone(),
                )),
                BuildRole::Dependency => dependencies.push(project::DiscoveredModule::dependency(
                    held.path().to_path_buf(),
                    module.clone(),
                )),
                BuildRole::Stdlib => {
                    injected.insert(module.clone());
                    stdlib.push(project::DiscoveredModule::embedded_stdlib(
                        held.path().to_path_buf(),
                        module.clone(),
                    ));
                }
                BuildRole::Unbuilt => {}
            }
            sources.insert(
                module.clone(),
                (held.path().to_path_buf(), held.text().to_owned()),
            );
        }
        entries.extend(dependencies);
        entries.extend(stdlib);
        Self {
            sources,
            entries,
            injected,
            ffi_injected: snapshot.ffi().injected.clone(),
            ffi_emit: snapshot.ffi().emit.clone(),
            deps: snapshot.compiled_deps().clone(),
            looked_in: SourceDir::Src.looked_in(),
            program: Some(program),
        }
    }

    /// Inject the compiled-source stdlib closure and the FFI interface modules into `sources`.
    ///
    /// `package` is the parsed manifest whose directory is the build's whole
    /// FFI scope, `None` for a build with no manifest; `deps` proves the
    /// dependencies were honored or refused. The directories `sources` were read from stay unrecorded
    /// until [`PackageSourceSet::searched_in`] names them.
    ///
    /// # Errors
    /// The FFI catalog errors of [`ffi::prepare_ffi`].
    pub fn assemble(
        sources: BTreeMap<Vec<String>, (PathBuf, String)>,
        entries: Vec<project::DiscoveredModule>,
        package: Option<&project::ProjectManifest>,
        deps: project::CompiledDeps,
    ) -> Result<Self, CliError> {
        let program = package.map(ProgramEntry::of).transpose()?;
        Self::assemble_over(sources, entries, program, deps, |sources| {
            ffi::prepare_ffi(sources, package)
        })
    }

    /// The one assembly of a source set: the stdlib closure, then the FFI seam `prepare_ffi_seam` injects.
    fn assemble_over(
        mut sources: BTreeMap<Vec<String>, (PathBuf, String)>,
        mut entries: Vec<project::DiscoveredModule>,
        program: Option<ProgramEntry>,
        deps: project::CompiledDeps,
        prepare_ffi_seam: impl FnOnce(
            &mut BTreeMap<Vec<String>, (PathBuf, String)>,
        ) -> Result<ffi::FfiPrep, CliError>,
    ) -> Result<Self, CliError> {
        // `injected` is the driver's unforgeable record of which module paths
        // are trusted stdlib source, the only inputs that earn
        // `ModuleOrigin::EmbeddedStdlib`.
        let injected = project::inject_compiled_std_closure(&mut sources, &mut entries);
        // The nominal-unification, interface-inject and emit-assemble sequence
        // `watch` and `lsp` share.
        let ffi = prepare_ffi_seam(&mut sources)?;
        Ok(Self {
            sources,
            entries,
            injected,
            ffi_injected: ffi.injected,
            ffi_emit: ffi.emit,
            deps,
            looked_in: ipe_diagnostics::LookedIn::Unrecorded,
            program,
        })
    }

    /// The same source set, its modules read from `looked_in`, in search order.
    #[must_use]
    pub fn searched_in(self, looked_in: ipe_diagnostics::LookedIn) -> Self {
        Self { looked_in, ..self }
    }

    /// The directories the modules were read from, in search order.
    #[must_use]
    pub const fn looked_in(&self) -> &ipe_diagnostics::LookedIn {
        &self.looked_in
    }

    /// The `src/ffi.rs` text the build writes, when the package binds any crate.
    #[must_use]
    pub fn bindings_source(&self) -> Option<&str> {
        self.ffi_emit
            .as_ref()
            .map(|emit| emit.bindings_source.as_str())
    }

    /// Whether `module_path` is one of the module sources.
    #[must_use]
    pub fn has_module(&self, module_path: &[String]) -> bool {
        self.sources.contains_key(module_path)
    }

    /// The proof the set's dependencies were honored, with the scope of every dependency module.
    pub const fn compiled_deps(&self) -> &project::CompiledDeps {
        &self.deps
    }

    /// The parts the compile core reads.
    #[must_use]
    pub const fn parts(&self) -> SourceSetParts<'_> {
        SourceSetParts {
            sources: &self.sources,
            injected: &self.injected,
            ffi_injected: &self.ffi_injected,
            ffi_emit: self.ffi_emit.as_ref(),
        }
    }

    /// The module path of every module lowered as an inference entry.
    pub fn entry_module_paths(&self) -> impl Iterator<Item = &[String]> {
        self.entries
            .iter()
            .map(crate::project::DiscoveredModule::module_path)
    }

    /// Number of modules in the source graph (entries plus injected modules).
    #[must_use]
    pub fn module_count(&self) -> usize {
        self.sources.len()
    }

    /// The same source graph with `module_path` as its only entry — the
    /// single-entry view whose capability sets [`infer_package_capabilities_in`]
    /// unions over every entry.
    #[must_use]
    pub fn restricted_to_entry(&self, module_path: &[String]) -> Self {
        Self {
            sources: self.sources.clone(),
            entries: self
                .entries
                .iter()
                .filter(|m| m.module_path() == module_path)
                .cloned()
                .collect(),
            injected: self.injected.clone(),
            ffi_injected: self.ffi_injected.clone(),
            ffi_emit: self.ffi_emit.clone(),
            deps: self.deps.clone(),
            looked_in: self.looked_in.clone(),
            program: self.program.clone(),
        }
    }
}

/// The source directory of `manifest`, the one directory its modules are read from.
///
/// Named relative to the project root with `/` separators; the root itself
/// is the empty name. A source root outside the project root is left
/// unrecorded rather than named by a guess.
#[must_use]
pub fn manifest_looked_in(manifest: &project::ProjectManifest) -> ipe_diagnostics::LookedIn {
    manifest.src_root.strip_prefix(&manifest.root).map_or(
        ipe_diagnostics::LookedIn::Unrecorded,
        |rel| {
            let relative = rel
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            ipe_diagnostics::LookedIn::Dirs([Box::<str>::from(relative)].into())
        },
    )
}

/// The `package.ipe` path of a captured package, the FFI catalog search's start.
#[must_use]
pub fn snapshot_manifest_path(snapshot: &project::PackageSnapshot) -> PathBuf {
    snapshot
        .manifest()
        .root
        .join(crate::package_manifest::PACKAGE_IPE)
}

/// Read every module under `manifest`'s source root, one bounded read each.
///
/// # Errors
/// [`CliError::DependencyNotCompiled`], before any read, when the manifest
/// declares a dependency; [`CliError::Io`] when the source root cannot be
/// walked or a module read.
pub fn read_package_modules(manifest: &project::ProjectManifest) -> Result<ReadModules, CliError> {
    let deps = manifest.compiled_dependencies()?;
    let entries = project::discover_modules(&manifest.src_root)?;
    let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    for m in &entries {
        let src = crate::io_bounded::read_walked_source(m.path())?;
        sources.insert(m.module_path().to_vec(), (m.path().to_path_buf(), src));
    }
    Ok((sources, entries, deps))
}

/// [`infer_package_capabilities`] over one caller-supplied database.
///
/// Every entry is lowered against ONE shared [`ipe_db::SourceRoot`], so each
/// module's per-file queries (parse, canonicalize, interface) run once for the
/// whole package rather than once per entry.
///
/// Determinism: an entry's capability set is a function of its
/// `(root, entry)` query key alone. Symbol numbering on the shared interner
/// varies with demand order, but no capability depends on a symbol's number,
/// and the fresh-name avoid-set is the build's own (the identifier words of the
/// whole root), so each entry lowers exactly as a cold build over the same root
/// would. Entries are visited in the fixed [`PackageSourceSet`] order, and the
/// union is order-independent.
///
/// # Errors
/// [`CliError::Pipeline`] when any entry fails to lower (the entry `Main`'s
/// diagnostic when it fails, else the first failure), framed against the
/// module that owns it; [`CliError::Usage`] when the package has no module at
/// all.
pub fn infer_package_capabilities_in(
    db: &ipe_db::IpeDatabase,
    package: &PackageSourceSet,
) -> Result<std::collections::BTreeSet<ipe_ir::Capability>, CliError> {
    let source_root = create_source_root(
        db,
        &package.sources,
        &package.injected,
        &package.ffi_injected,
    );
    infer_on(db, source_root, package)
}

/// [`infer_package_capabilities_in`] over `source_root`, the inputs already minted for `package` on `db`.
///
/// # Errors
/// As [`infer_package_capabilities_in`].
pub fn infer_on(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    package: &PackageSourceSet,
) -> Result<std::collections::BTreeSet<ipe_ir::Capability>, CliError> {
    // A database whose scopes are not the set's would judge a dependency
    // module as the project's own: refused before any query reads them.
    if db.package_scopes() != Some(package.deps.scopes()) {
        let module = package.entries.first();
        return Err(CliError::Pipeline {
            file: module.map(|m| m.path().to_path_buf()).unwrap_or_default(),
            src: String::new(),
            diag: Box::new(Diagnostic::CompilerBug {
                where_: "ipe.infer_package_capabilities",
                detail: "the database does not hold the package's dependency scopes".to_owned(),
            }),
        });
    }
    // The fresh-name collision universe the build path sets: the identifier
    // words of every module in the root — a pure function of the source inputs,
    // so the lowering pools mint the same names whatever entries ran before on
    // this shared interner. Set before the first `lower_program` executes; the
    // guard is released at the end of the statement, before any further query.
    let mut fresh_avoid: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for file in source_root.files(db).values() {
        fresh_avoid.extend(ipe_db::identifier_words(db, *file).iter().cloned());
    }
    ipe_db::Db::interner(db).lock().set_fresh_avoid(fresh_avoid);

    // The fold consumes every selected entry (never short-circuits), so each is
    // lowered exactly once and the surfaced refusal is the most actionable one.
    aggregate_entry_inferences(
        entries_to_lower(db, source_root, package)
            .into_iter()
            .map(|(rank, m)| (rank, infer_entry(db, source_root, package, m))),
    )
}

/// The entries inference must lower, each with its rank, in entry order.
///
/// A whole-API lowering links every module of the root, so the entries that
/// declare no `main` all lower the same program: the best-ranked one stands for
/// them. The program entry, a package or dependency module declaring `main`
/// (its `main` pins another shape), an unparsable module and a module with no
/// source file are each lowered on their own. A stdlib `main` is a library
/// export (`Ipe.Html.main` is an element), never a program's.
fn entries_to_lower<'a>(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    package: &'a PackageSourceSet,
) -> Vec<(EntryRank, &'a project::DiscoveredModule)> {
    let program = package.program.as_ref();
    let files = source_root.files(db);
    let lowers_alone = |module: &project::DiscoveredModule| {
        if program.is_some_and(|p| p.lowers_as_program(module.module_path())) {
            return true;
        }
        let Some(file) = files.get(module.module_path()).copied() else {
            return true;
        };
        let Ok(ast) = ipe_db::parse(db, file).clone() else {
            return true;
        };
        if module.provenance() == project::ModuleProvenance::EmbeddedStdlib {
            return false;
        }
        let main = ipe_db::Db::interner(db).lock().lookup("main");
        main.is_some_and(|main| ast.values.iter().any(|v| v.value.name.value == main))
    };
    let ranked: Vec<(EntryRank, bool, &project::DiscoveredModule)> = package
        .entries
        .iter()
        .map(|m| (EntryRank::of(m, program), lowers_alone(m), m))
        .collect();
    let representative = ranked
        .iter()
        .enumerate()
        .filter(|(_, (_, alone, _))| !alone)
        .min_by_key(|(_, (rank, _, _))| *rank)
        .map(|(index, _)| index);
    ranked
        .into_iter()
        .enumerate()
        .filter(|(index, (_, alone, _))| *alone || Some(*index) == representative)
        .map(|(_, (rank, _, module))| (rank, module))
        .collect()
}

/// The listener the built program entry `entry` serves, read from its lowered program.
///
/// The fact is the built entry's own: a sibling entry or a library module that
/// serves never grants this program a listener. A package whose `entry` is not
/// its program entry (a library) serves nothing.
///
/// # Errors
/// A lowering refusal framed against the entry module; a program entry with no
/// source file in the root is a refusal, never a skip.
pub fn served_on(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    package: &PackageSourceSet,
    entry: &[String],
) -> Result<ipe_ir::ServedListener, CliError> {
    let is_program = package.program.as_ref().is_some_and(|p| p.is(entry));
    let Some(module) = package.entries.iter().find(|m| {
        is_program && m.module_path() == entry && m.provenance() == project::ModuleProvenance::User
    }) else {
        return Ok(ipe_ir::ServedListener::NotServed);
    };
    let Some(entry_file) = source_root.files(db).get(module.module_path()).copied() else {
        return Err(CliError::Pipeline {
            file: module.path().to_path_buf(),
            src: String::new(),
            diag: Box::new(Diagnostic::CompilerBug {
                where_: "ipe.served_listener",
                detail: format!(
                    "entry module {} has no source file in the package root",
                    module.module_path().join(".")
                ),
            }),
        });
    };
    match ipe_db::lower_program(db, source_root, entry_file) {
        Ok(program) => Ok(ipe_lower::program_served_listener(program)),
        Err(err) => Err(attribute_entry_lowering_error(
            db,
            source_root,
            package,
            module,
            entry_file,
            err.clone(),
        )),
    }
}

/// One entry's capability-inference outcome: its capability set, or the
/// refusal that blocks the whole package.
type EntryInference = Result<std::collections::BTreeSet<ipe_ir::Capability>, CliError>;

/// How early an entry's refusal is surfaced when several entries fail.
///
/// The program entry first, then other user modules, then a dependency module,
/// then an injected stdlib module. A stdlib module failing to lower on its own
/// is a compiler defect the author cannot act on, so a user diagnostic outranks
/// it; it still refuses the package, because the stdlib is trusted to lower,
/// not exempt from disclosure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EntryRank {
    ProgramEntry,
    UserModule,
    Dependency,
    Stdlib,
}

impl EntryRank {
    fn of(module: &project::DiscoveredModule, program: Option<&ProgramEntry>) -> Self {
        match module.provenance() {
            project::ModuleProvenance::User
                if program.is_some_and(|p| p.is(module.module_path())) =>
            {
                Self::ProgramEntry
            }
            project::ModuleProvenance::User => Self::UserModule,
            project::ModuleProvenance::Dependency => Self::Dependency,
            project::ModuleProvenance::EmbeddedStdlib => Self::Stdlib,
        }
    }
}

/// Lower one package module and infer its capabilities.
///
/// The program entry ([`ProgramEntry`]) is lowered as the program a build
/// compiles ([`ipe_db::lower_program`], the memo the build's emit reads); every
/// other module is lowered as a whole API ([`ipe_db::lower_package_api`]), so an
/// exposed function its own `main`, if any, never calls still discloses its
/// capabilities. A lowering failure is a refusal framed against the module that owns it; an
/// entry with no source file in the root is a refusal too, never a skip.
fn infer_entry(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    package: &PackageSourceSet,
    module: &project::DiscoveredModule,
) -> EntryInference {
    let Some(entry_file) = source_root.files(db).get(module.module_path()).copied() else {
        return Err(CliError::Pipeline {
            file: module.path().to_path_buf(),
            src: package
                .sources
                .get(module.module_path())
                .map(|(_, s)| s.clone())
                .unwrap_or_default(),
            diag: Box::new(Diagnostic::CompilerBug {
                where_: "ipe.infer_package_capabilities",
                detail: format!(
                    "entry module {} has no source file in the package root",
                    module.module_path().join(".")
                ),
            }),
        });
    };
    let as_program = package
        .program
        .as_ref()
        .is_some_and(|p| p.lowers_as_program(module.module_path()));
    let lowered = if as_program {
        ipe_db::lower_program(db, source_root, entry_file)
    } else {
        ipe_db::lower_package_api(db, source_root, entry_file)
    };
    match lowered {
        Ok(program) => Ok(package_reached_capabilities(
            db,
            source_root,
            entry_file,
            package,
            program,
        )),
        Err(err) => Err(attribute_entry_lowering_error(
            db,
            source_root,
            package,
            module,
            entry_file,
            err.clone(),
        )),
    }
}

/// The capabilities one lowered entry discloses for the package: what the
/// package's own modules reach, never an unreached injected stdlib module's.
///
/// Kernel-derived capabilities come from [`ipe_lower::capabilities_reached_from`]
/// seeded at every function whose home is not an injected stdlib module. An
/// import-derived capability belongs to the module whose source imports it and
/// is disclosed when that module is a package module or a stdlib module the
/// roots reach; a module whose canonical form cannot be read falls back to the
/// whole-program import facts (fail closed). A constructed `customElement`
/// handle anywhere in the linked program still discloses `custom-element`,
/// exactly as [`capabilities_including_served_widgets`] does, since its asset
/// is served regardless of reachability.
fn package_reached_capabilities(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    entry_file: ipe_db::SourceFile,
    package: &PackageSourceSet,
    program: &ipe_ir::Program,
) -> std::collections::BTreeSet<ipe_ir::Capability> {
    let (mut caps, reached_homes) = {
        let interner = ipe_db::Db::interner(db).lock();
        // An injected path with a never-interned segment is the home of no
        // function, so dropping it cannot turn a stdlib function into a root.
        let stdlib_homes: std::collections::BTreeSet<ipe_ir::ModPath> = package
            .injected
            .iter()
            .filter_map(|path| {
                path.iter()
                    .map(|segment| interner.lookup(segment))
                    .collect::<Option<Vec<_>>>()
                    .map(ipe_ir::ModPath)
            })
            .collect();
        let reached = ipe_lower::capabilities_reached_from(program, &interner, |home| {
            !stdlib_homes.contains(home)
        });
        let reached_homes: std::collections::BTreeSet<Vec<String>> = reached
            .reached_homes
            .iter()
            .filter_map(|home| {
                home.0
                    .iter()
                    .map(|segment| interner.resolve(*segment).map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
            })
            .collect();
        drop(interner);
        (reached.capabilities, reached_homes)
    };

    for (path, file) in source_root.files(db) {
        if package.injected.contains(path) && !reached_homes.contains(path) {
            continue;
        }
        let canonical = ipe_db::canonicalize(db, source_root, *file).clone();
        let (imports_unsafe, web) = canonical.as_ref().map_or_else(
            |_| {
                (
                    program.imports_unsafe_submodule,
                    &program.imported_web_capabilities,
                )
            },
            |c| {
                (
                    c.module.imports_unsafe_submodule,
                    &c.module.imported_web_capabilities,
                )
            },
        );
        if imports_unsafe {
            caps.insert(ipe_ir::Capability::Unsafe);
        }
        caps.extend(web.iter().map(|w| ipe_ir::Capability::JsPort(*w)));
    }

    if program_constructs_a_widget(db, source_root, entry_file) {
        caps.insert(ipe_ir::Capability::CustomElement);
    }
    caps
}

/// Fold every entry's outcome into the package's disclosed capability set.
///
/// Fails closed: any refused entry refuses the whole package, since a union
/// over only the entries that lowered would under-disclose the consumer's
/// consent surface. An injected stdlib entry is folded under the same rule as
/// a user entry; its [`EntryRank`] only sets the precedence of its refusal,
/// ties going to the first in entry order.
///
/// # Errors
/// The selected entry refusal; [`CliError::Usage`] when there is no entry.
fn aggregate_entry_inferences(
    outcomes: impl IntoIterator<Item = (EntryRank, EntryInference)>,
) -> Result<std::collections::BTreeSet<ipe_ir::Capability>, CliError> {
    let mut union: std::collections::BTreeSet<ipe_ir::Capability> =
        std::collections::BTreeSet::new();
    let mut refusal: Option<(EntryRank, CliError)> = None;
    let mut any_entry = false;
    for (rank, outcome) in outcomes {
        any_entry = true;
        match outcome {
            Ok(capabilities) => union.extend(capabilities),
            Err(err) => {
                if refusal.as_ref().is_none_or(|(held, _)| rank < *held) {
                    refusal = Some((rank, err));
                }
            }
        }
    }
    match (refusal, any_entry) {
        (Some((_, err)), _) => Err(err),
        (None, true) => Ok(union),
        (None, false) => Err(CliError::Usage(
            text::msg::package_capability_inference_no_module(),
        )),
    }
}

/// Frame one entry's lowering failure against the module that OWNS it.
///
/// The build's own attribution: a canon error is blamed on its own module's
/// file via [`attribute_canon_errors`] (the root holds every package module, so
/// an unimported sibling that fails to canonicalize fails every entry, exactly
/// as `ipe dev build` refuses it); a post-link error goes through
/// [`attribute_post_link_error`]. Demanded after `lower_program`, so every
/// query here is a memo hit.
fn attribute_entry_lowering_error(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    package: &PackageSourceSet,
    entry: &project::DiscoveredModule,
    entry_file: ipe_db::SourceFile,
    err: ipe_db::PipelineError,
) -> CliError {
    if let Err(canon_err) = attribute_canon_errors(
        db,
        source_root,
        &package.sources,
        entry_file,
        entry.path(),
        &package.looked_in,
    ) {
        return canon_err;
    }
    let entry_source = (
        entry.path().to_path_buf(),
        package
            .sources
            .get(entry.module_path())
            .map(|(_, s)| s.clone())
            .unwrap_or_default(),
    );
    let home_to_source = home_to_source_map(ipe_db::Db::interner(db), &package.sources);
    match (ipe_db::linked_program(db, source_root, entry_file), err) {
        (Ok(linked), err) => {
            attribute_post_link_error(&linked.module, &home_to_source, &entry_source, err)
        }
        (Err(_), ipe_db::PipelineError::Infer(infer)) => {
            frame_infer_error(&home_to_source, &entry_source, infer)
        }
        (Err(_), ipe_db::PipelineError::Lower(diag, home)) => {
            // A link failure has no linked program to scan: frame the lowering
            // diagnostic against its home module when known, else the entry.
            let (file, src) = home_to_source.get(&home).cloned().unwrap_or(entry_source);
            CliError::Pipeline {
                file,
                src,
                diag: Box::new(diag),
            }
        }
    }
}

// ===========================================================================
// `--fix` — apply machine-applicable suggestions
// ===========================================================================

/// What one build-identical check of the fix target raised.
#[derive(Debug)]
pub enum FixCheck {
    /// The program compiles cleanly.
    Clean,
    /// The first diagnostic is owned by the fix target itself.
    InEntry {
        /// The source the diagnostic was framed against.
        src: String,
        /// The diagnostic.
        diag: Box<Diagnostic>,
    },
    /// The first diagnostic is owned by another module of the build.
    Elsewhere {
        /// The file that owns the diagnostic.
        file: PathBuf,
        /// The diagnostic.
        diag: Box<Diagnostic>,
    },
}

/// Run [`lowering_check_query`] over `graph` and say which file owns its first diagnostic.
///
/// `entry_real` is the canonical path of the fix target; a diagnostic is the
/// target's own only when its attributed file canonicalises to it.
///
/// # Errors
/// Any refusal that is not a compiler diagnostic, unchanged.
fn run_fix_check(
    graph: &SourceGraph,
    blame_path: &Path,
    entry_real: &Path,
) -> Result<FixCheck, CliError> {
    match graph.run_attributed(blame_path, lowering_check_query) {
        Ok(()) => Ok(FixCheck::Clean),
        Err(CliError::Pipeline { file, src, diag }) => {
            let owned_by_entry = fs::canonicalize(&file).is_ok_and(|real| real == entry_real);
            Ok(if owned_by_entry {
                FixCheck::InEntry { src, diag }
            } else {
                FixCheck::Elsewhere { file, diag }
            })
        }
        Err(other) => Err(other),
    }
}

/// Whether a patched program may replace the file it was diagnosed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchVerdict {
    /// The answered diagnostic is gone and nothing new precedes the edit.
    Accept,
    /// The patched program still raises the answered diagnostic.
    StillRaised,
    /// The patched program no longer parses.
    NoLongerParses,
    /// The patched program raises a name-resolution error at or before the edit.
    NewResolutionError,
}

/// Judge the re-check of a patched program against the diagnostic the patch answered.
///
/// `edited_end` is the end, in patched coordinates, of the last edit. A
/// diagnostic is the answered one when its code and span origin match. A
/// resolution error owned by another module is never provably unrelated to
/// the edit, so it refuses wherever it sits.
#[must_use]
pub fn judge_patch(answered: &Diagnostic, edited_end: u32, after: &FixCheck) -> PatchVerdict {
    let (diag, in_entry) = match after {
        FixCheck::Clean => return PatchVerdict::Accept,
        FixCheck::InEntry { diag, .. } => (diag, true),
        FixCheck::Elsewhere { diag, .. } => (diag, false),
    };
    let family = diag.code().family();
    if matches!(family, ipe_diagnostics::Family::Parse) {
        return PatchVerdict::NoLongerParses;
    }
    if in_entry
        && diag.code() == answered.code()
        && diag.primary_span().lo == answered.primary_span().lo
    {
        return PatchVerdict::StillRaised;
    }
    let at_or_before_edit = !in_entry || diag.primary_span().lo <= edited_end;
    if matches!(family, ipe_diagnostics::Family::Name) && at_or_before_edit {
        return PatchVerdict::NewResolutionError;
    }
    PatchVerdict::Accept
}

/// The end, in the patched text, of the right-most of the non-overlapping `edits`.
///
/// An offset past `u32::MAX` saturates, so a judgement against it errs toward refusal.
#[must_use]
pub fn patched_edit_end(edits: &[Suggestion]) -> u32 {
    let mut ascending: Vec<&Suggestion> = edits.iter().collect();
    ascending.sort_by_key(|s| s.span.lo);
    let mut shift: i64 = 0;
    let mut end: i64 = 0;
    for s in ascending {
        let replaced = i64::from(s.span.hi).saturating_sub(i64::from(s.span.lo));
        let inserted = i64::try_from(s.replacement.len()).unwrap_or(i64::MAX);
        end = i64::from(s.span.lo)
            .saturating_add(shift)
            .saturating_add(inserted);
        shift = shift.saturating_add(inserted.saturating_sub(replaced));
    }
    u32::try_from(end).unwrap_or(u32::MAX)
}

/// Collect every [`Applicability::MachineApplicable`] suggestion a diagnostic
/// carries — the only kind eligible for auto-patch.
pub fn machine_applicable_suggestions(diag: &Diagnostic) -> Vec<Suggestion> {
    diag.help()
        .into_iter()
        .filter_map(|line| match line {
            HelpLine::Suggest(s) if s.applicability == Applicability::MachineApplicable => Some(s),
            _ => None,
        })
        .collect()
}

/// Validate spans against `src_len` and keep a non-overlapping subset, ordered
/// back-to-front (largest `lo` first) so applying them never shifts a
/// not-yet-applied span.
#[must_use]
pub fn select_non_overlapping(mut suggestions: Vec<Suggestion>, src_len: usize) -> Vec<Suggestion> {
    let limit = u32::try_from(src_len).unwrap_or(u32::MAX);
    suggestions.retain(|s| s.span.lo <= s.span.hi && s.span.hi <= limit);
    suggestions.sort_by(|a, b| {
        b.span
            .lo
            .cmp(&a.span.lo)
            .then_with(|| b.span.hi.cmp(&a.span.hi))
    });
    let mut kept: Vec<Suggestion> = Vec::new();
    // Lowest `lo` retained so far; the next (further-left) span must end at or
    // before it to avoid overlapping a span we already chose.
    let mut floor = u32::MAX;
    for s in suggestions {
        if s.span.hi <= floor {
            floor = s.span.lo;
            kept.push(s);
        }
    }
    kept
}

/// Apply `fixes` to `src`, returning the patched text.
///
/// `fixes` are assumed non-overlapping and ordered back-to-front. Returns `None`
/// if any span is out of bounds, not on a UTF-8 char boundary, or holds text
/// other than the suggestion's `replaces`. Never indexes raw bytes.
#[must_use]
pub fn apply_fixes(src: &str, fixes: &[Suggestion]) -> Option<String> {
    let mut out = src.to_owned();
    for s in fixes {
        let lo = usize::try_from(s.span.lo).ok()?;
        let hi = usize::try_from(s.span.hi).ok()?;
        if out.get(lo..hi) != Some(&*s.replaces) {
            return None;
        }
        let before = out.get(..lo)?;
        let after = out.get(hi..)?;
        let mut next = String::with_capacity(before.len() + s.replacement.len() + after.len());
        next.push_str(before);
        next.push_str(&s.replacement);
        next.push_str(after);
        out = next;
    }
    Some(out)
}

/// 1-based `(line, column)` of a byte `offset` into `src`, counting columns in
/// characters. Clamps gracefully — never panics.
pub fn line_col(src: &str, offset: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut col = 1usize;
    for (i, ch) in src.char_indices() {
        if i >= offset {
            break;
        }
        if ch == '\n' {
            line = line.saturating_add(1);
            col = 1;
        } else {
            col = col.saturating_add(1);
        }
    }
    (line, col)
}

/// Whether the files `--fix` was pointed at still hold an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixVerdict {
    /// Every one passes the check.
    Clean,
    /// At least one still has an error; its reason was reported.
    Unfixed,
}

/// Report one `--fix` line about `entry` to `w`, framed for `stream`.
fn fix_line<W: Write>(
    w: &mut W,
    stream: Stream,
    tone: Tone,
    entry: &Path,
    text: &str,
) -> Result<(), CliError> {
    Screen::new(stream)
        .line(tone, text)
        .emit_chatter_into(w)
        .map_err(|e| CliError::io(crate::PathRole::Entry, entry, e))
}

/// The fix flow behind `ipe check types --fix` and `dev build --fix`: diagnose
/// what `file` names in `root` with the build's own resolution and apply the
/// machine-applicable suggestions of its first diagnostic.
///
/// Every module is analysed as `ipe check types` analyses it, over a
/// [`SourceSnapshot`](crate::source_snapshot::SourceSnapshot) of `root` read
/// for that module alone — never by a reduced single-module resolution, so a
/// name the build binds through an import is never "corrected", and no module
/// is diagnosed from bytes an earlier fix rewrote.
///
/// A module file names that one module; a diagnostic another module owns is
/// reported, with the command that fixes that module when it is the project's
/// own. No file (or `package.ipe`) names the whole project: a worklist of every
/// program entry and the test entry, to which the project module under `src/`
/// or `tests/` owning a first diagnostic is added. A dependency, stdlib or FFI
/// interface module is never added. Each module is listed at most once, so the
/// run is bounded by the project's module count. An item's refusal never stops
/// the next, and the refusals are returned once every item was tried.
///
/// `auto` (set by `--yes` / `--fix`) is durable authorization to apply every
/// edit without prompting; otherwise each edit is confirmed interactively on
/// stdin. The patch is never silent: every applied or skipped edit is reported
/// on `w`, framed for `stream`. The patched text is re-checked by the same resolution before it
/// replaces the file ([`judge_patch`]), and the file is replaced only while it
/// still holds the bytes that were diagnosed.
///
/// Writes go through a temp file + atomic rename. Every diagnosis and re-check
/// parses author source, so the whole flow runs on the compile door.
///
/// # Errors
/// The refusal of a project context that cannot be built (an unreadable or
/// malformed manifest, a module that cannot be read); [`CliError::Io`] on a
/// filesystem failure; [`CliError::ThreadRefused`] when the OS refuses the
/// compile thread; past the items, the one item's refusal, or
/// [`CliError::ProjectRefused`] when several were left unfixed.
pub fn apply_fixes_cmd<W: Write + Send>(
    root: &ProjectRoot,
    file: Option<&FileArg>,
    auto: bool,
    stream: Stream,
    w: &mut W,
) -> Result<FixVerdict, CliError> {
    let target = analysis_target(root, file, WholeProject::ProgramsAndTests)?;
    crate::threads::run_compile(|| match target {
        AnalysisTarget::Module { dir, module, .. } => {
            let fixed = fix_module(root, dir, &module, auto, stream, w)?;
            if let Some((owner_dir, owner)) = fixed.owner {
                let shown = PathBuf::from(owner_dir.name())
                    .join(ipe_diagnostics::ModuleFile::of(&owner).as_str());
                let hint = format!(
                    "fix: run `ipe check types {} --fix` to fix that file",
                    shown.display()
                );
                fix_line(w, stream, Tone::Aux, &shown, &hint)?;
            }
            Ok(fixed.verdict)
        }
        AnalysisTarget::Project { .. } => fix_worklist(root, auto, stream, w),
    })?
}

/// How fixing one module ended.
struct FixedModule {
    /// Whether the module passes the check after the fix.
    verdict: FixVerdict,
    /// The project module owning the first diagnostic, when it is another one.
    owner: Option<(SourceDir, ModulePath)>,
}

/// Fix the `dir` module `module` over a snapshot of `root` read now.
fn fix_module<W: Write>(
    root: &ProjectRoot,
    dir: SourceDir,
    module: &[String],
    auto: bool,
    stream: Stream,
    w: &mut W,
) -> Result<FixedModule, CliError> {
    let snapshot = SourceSnapshot::read(root, Limits::DEFAULT)?;
    let Some(view) = snapshot.view(dir, module)? else {
        return Err(module_missing(root, dir, module));
    };
    let graph = graph_over(root, view.modules(), dir, view.entry())?;
    let (verdict, elsewhere) = fix_entry(graph, auto, stream, w)?;
    let owner = elsewhere.and_then(|file| project_module_of(view.modules(), &file));
    Ok(FixedModule { verdict, owner })
}

/// The project's own module read from `file`, when one is: never a dependency,
/// stdlib or FFI interface module.
fn project_module_of(
    modules: &BTreeMap<ModulePath, SnapshotModule>,
    file: &Path,
) -> Option<(SourceDir, ModulePath)> {
    let real = fs::canonicalize(file).ok()?;
    modules
        .iter()
        .find_map(|(module, held)| match held.origin() {
            SourceOrigin::Own(dir) => fs::canonicalize(held.path())
                .is_ok_and(|path| path == real)
                .then(|| (dir, module.clone())),
            SourceOrigin::Dependency | SourceOrigin::Stdlib | SourceOrigin::FfiInterface => None,
        })
}

/// Fix the whole project: every program entry and the test entry, plus each
/// project module found owning a first diagnostic, each at most once.
fn fix_worklist<W: Write>(
    root: &ProjectRoot,
    auto: bool,
    stream: Stream,
    w: &mut W,
) -> Result<FixVerdict, CliError> {
    let mut queued: Vec<(SourceDir, ModulePath)> = Vec::new();
    for module in entry_modules(root.entries()) {
        let item = (SourceDir::Src, module.to_vec());
        if !queued.contains(&item) {
            queued.push(item);
        }
    }
    let snapshot = SourceSnapshot::read(root, Limits::DEFAULT)?;
    if let Some(entry) = snapshot.project_test_entry() {
        queued.push((TestView::DIR, entry.module().clone()));
    }
    drop(snapshot);

    let mut verdict = FixVerdict::Clean;
    let mut failed: Vec<CliError> = Vec::new();
    let mut next = 0_usize;
    while let Some((dir, module)) = queued.get(next).cloned() {
        next = next.saturating_add(1);
        match fix_module(root, dir, &module, auto, stream, w) {
            Ok(fixed) => {
                if fixed.verdict == FixVerdict::Unfixed {
                    verdict = FixVerdict::Unfixed;
                }
                if let Some(owner) = fixed.owner
                    && !queued.contains(&owner)
                {
                    queued.push(owner);
                }
            }
            Err(error) => failed.push(error),
        }
    }
    entries_outcome(failed, stream, w).map(|()| verdict)
}

/// The outcome of fixing every entry, each tried whatever another's fate: the one refusal as it is, several reported on `w` and refused together.
///
/// # Errors
/// The lone entry's own refusal; [`CliError::ProjectRefused`] naming how many
/// entries were left unfixed when more than one was.
pub(super) fn entries_outcome<W: Write>(
    mut failed: Vec<CliError>,
    stream: Stream,
    w: &mut W,
) -> Result<(), CliError> {
    match failed.len() {
        0 => Ok(()),
        1 => failed.pop().map_or(Ok(()), Err),
        count => {
            for error in failed {
                // The refusal renders itself, so it is guttered, not re-toned.
                Screen::new(stream)
                    .guttered(&text::msg::fix_entry_failed(&error).to_string())
                    .emit_chatter_into(w)
                    .map_err(|e| CliError::Io {
                        role: crate::PathRole::Stream,
                        path: PathBuf::from("<stdout>"),
                        source: e,
                    })?;
            }
            Err(CliError::ProjectRefused(text::msg::fix_entries_failed(
                &count,
            )))
        }
    }
}

/// Fix the entry of one source graph; every report names the entry's file.
///
/// The second value is the file owning the first diagnostic left, when it is
/// not the entry's.
fn fix_entry<W: Write>(
    mut graph: SourceGraph,
    auto: bool,
    stream: Stream,
    w: &mut W,
) -> Result<(FixVerdict, Option<PathBuf>), CliError> {
    let blame_path = graph.entry_path().to_path_buf();
    let entry = blame_path.as_path();
    let entry_real = fs::canonicalize(&blame_path)
        .map_err(|e| CliError::io(crate::PathRole::Entry, &blame_path, e))?;
    let source = graph.entry_file.text(&graph.db).clone();
    let first = run_fix_check(&graph, &blame_path, &entry_real)?;
    let diag = match answerable_diagnostic(first, &source, entry, stream, w)? {
        Ok(diag) => diag,
        Err(answered) => return Ok(answered),
    };

    let candidates = machine_applicable_suggestions(&diag);
    let selected = select_non_overlapping(candidates, source.len());
    if selected.is_empty() {
        let text = format!(
            "fix: no machine-applicable suggestions for {} [{}]",
            entry.display(),
            diag.code().as_str()
        );
        fix_line(w, stream, Tone::UserError, entry, &text)?;
        return Ok((FixVerdict::Unfixed, None));
    }
    let chosen = choose_edits(&source, &selected, entry, auto, stream, w)?;
    if chosen.is_empty() {
        fix_line(w, stream, Tone::UserError, entry, "fix: no edits applied")?;
        return Ok((FixVerdict::Unfixed, None));
    }

    let Some(patched) = apply_fixes(&source, &chosen) else {
        let text = "fix: internal span mismatch — file left unchanged (please report)";
        fix_line(w, stream, Tone::InternalError, entry, text)?;
        return Ok((FixVerdict::Unfixed, None));
    };

    // Re-parse guard: refuse to keep a patch whose result no longer parses.
    let mut guard_interner = Interner::new();
    if ipe_parse::parse_module(&patched, &mut guard_interner).is_err() {
        fix_line(w, stream, Tone::UserError, entry, PATCH_NO_LONGER_PARSES)?;
        return Ok((FixVerdict::Unfixed, None));
    }

    // Second gate: the patched text, re-checked in memory by the same
    // resolution over the same universe, must have answered its diagnostic.
    ipe_db::set_text_if_changed(&mut graph.db, graph.entry_file, &patched);
    let after = run_fix_check(&graph, &blame_path, &entry_real)?;
    if let Some(refusal) = patch_refusal(&diag, &chosen, &after) {
        fix_line(w, stream, Tone::UserError, entry, &refusal)?;
        return Ok((FixVerdict::Unfixed, None));
    }

    let FixWrite::Applied(backup) = write_fix(entry, &entry_real, &source, &patched)? else {
        let text = format!(
            "fix: {} changed while it was being fixed — file left unchanged",
            entry.display()
        );
        fix_line(w, stream, Tone::UserError, entry, &text)?;
        return Ok((FixVerdict::Unfixed, None));
    };
    let applied = format!(
        "fix: applied {} edit(s) to {}",
        chosen.len(),
        entry.display()
    );
    fix_line(w, stream, Tone::Success, entry, &applied)?;
    let kept = format!("fix: original kept at {}", backup.display());
    fix_line(w, stream, Tone::Aux, entry, &kept)?;
    Ok(match after {
        FixCheck::Clean => (FixVerdict::Clean, None),
        FixCheck::InEntry { .. } => (FixVerdict::Unfixed, None),
        FixCheck::Elsewhere { file, .. } => (FixVerdict::Unfixed, Some(file)),
    })
}

/// What writing one fix did.
#[derive(Debug, PartialEq, Eq)]
enum FixWrite {
    /// The patch is in place; the diagnosed source is kept at this backup.
    Applied(PathBuf),
    /// The file no longer is the file holding the diagnosed source; nothing was written.
    Changed,
}

/// Replace the fixed file at `real` with `patched`, only while it still is a file holding the diagnosed `source`.
///
/// The file is judged at write time, through its held parent: its bytes are
/// compared with `source` and its identity handed to the writer, which keeps
/// the judged bytes (never the file as it is by then) in a backup slot and
/// replaces the file only while it still is the one judged. `shown` is the
/// path the user named, for the refusal.
///
/// # Errors
/// [`CliError::ProjectRefused`] when every backup slot is taken;
/// [`crate::output_dir::OutputRefusal::Symlink`] for a linked backup
/// directory; otherwise the read's or the writer's own refusal.
fn write_fix(shown: &Path, real: &Path, source: &str, patched: &str) -> Result<FixWrite, CliError> {
    let parent_path = real.parent().unwrap_or(real);
    let leaf = RelativeLeaf::under(parent_path, real)?;
    let parent =
        HeldDir::open_following(parent_path, crate::PathRole::Project)?.ok_or_else(|| {
            CliError::io(
                crate::PathRole::Project,
                parent_path,
                std::io::ErrorKind::NotFound.into(),
            )
        })?;
    let name = leaf.leaf();
    let (now, id) = parent.read_file_capped_identified(name, crate::io_bounded::SOURCE_CAP)?;
    if now != source {
        return Ok(FixWrite::Changed);
    }
    let backups = parent.path().join(BACKUP_DIR);
    match parent.replace_backed_up(
        name.as_os_str(),
        id,
        source,
        crate::io_bounded::SOURCE_CAP,
        |staged| staged.write_all(patched.as_bytes()),
    )? {
        BackedUp::Done { backup, durability } => {
            durability.report(shown);
            Ok(FixWrite::Applied(backups.join(backup.slot().as_os_str())))
        }
        BackedUp::Changed => Ok(FixWrite::Changed),
        BackedUp::BackupSlotsFull => Err(CliError::ProjectRefused(text::msg::fix_backups_full(
            &shown.display(),
            &backups.display(),
            &BACKUP_SLOTS,
        ))),
    }
}

/// The diagnostic `--fix` may answer from `check`, or the verdict once it has said why there is none.
///
/// Only a diagnostic the fix target owns, framed against exactly the `source`
/// that was diagnosed, is answerable.
fn answerable_diagnostic<W: Write>(
    check: FixCheck,
    source: &str,
    entry: &Path,
    stream: Stream,
    w: &mut W,
) -> Result<Result<Box<Diagnostic>, (FixVerdict, Option<PathBuf>)>, CliError> {
    let mut owner = None;
    let (verdict, tone, text) = match check {
        FixCheck::InEntry { src, diag } if src == source => return Ok(Ok(diag)),
        FixCheck::Clean => (
            FixVerdict::Clean,
            Tone::Success,
            format!("fix: nothing to do — {} compiles cleanly", entry.display()),
        ),
        FixCheck::InEntry { .. } => (
            FixVerdict::Unfixed,
            Tone::InternalError,
            format!(
                "fix: the diagnosed source is not {} — file left unchanged (please report)",
                entry.display()
            ),
        ),
        FixCheck::Elsewhere { file, diag } => {
            let text = format!(
                "fix: the first diagnostic [{}] is in {}, not {} — no edits applied",
                diag.code().as_str(),
                file.display(),
                entry.display()
            );
            owner = Some(file);
            (FixVerdict::Unfixed, Tone::UserError, text)
        }
    };
    fix_line(w, stream, tone, entry, &text)?;
    Ok(Err((verdict, owner)))
}

/// The `selected` edits to apply: all of them under `auto`, else each one the user confirms.
fn choose_edits<W: Write>(
    source: &str,
    selected: &[Suggestion],
    entry: &Path,
    auto: bool,
    stream: Stream,
    w: &mut W,
) -> Result<Vec<Suggestion>, CliError> {
    let mut chosen: Vec<Suggestion> = Vec::new();
    for s in selected {
        let lo = usize::try_from(s.span.lo).unwrap_or(usize::MAX);
        let hi = usize::try_from(s.span.hi).unwrap_or(usize::MAX);
        let original = source.get(lo..hi).unwrap_or("");
        let (line, col) = line_col(source, lo);
        if auto {
            let text = format!(
                "fix: replacing `{original}` with `{}` at {}:{line}:{col}",
                s.replacement,
                entry.display()
            );
            fix_line(w, stream, Tone::Text, entry, &text)?;
            chosen.push(s.clone());
        } else {
            let question = format!(
                "Replace `{original}` with `{}` at {}:{line}:{col}?",
                s.replacement,
                entry.display()
            );
            write!(
                w,
                "{GUTTER}{} [y/N] ",
                TerminalSafe::sanitize(&question).as_str()
            )
            .map_err(|e| CliError::io(crate::PathRole::Entry, entry, e))?;
            w.flush()
                .map_err(|e| CliError::io(crate::PathRole::Entry, entry, e))?;
            if read_yes_no() {
                chosen.push(s.clone());
            }
        }
    }
    Ok(chosen)
}

/// Why the re-check `after` of a patch made of `chosen` refuses it, or `None` when it may land.
fn patch_refusal(answered: &Diagnostic, chosen: &[Suggestion], after: &FixCheck) -> Option<String> {
    match judge_patch(answered, patched_edit_end(chosen), after) {
        PatchVerdict::Accept => None,
        PatchVerdict::NoLongerParses => Some(PATCH_NO_LONGER_PARSES.to_owned()),
        PatchVerdict::StillRaised => Some(format!(
            "fix: the edit leaves [{}] unresolved — file left unchanged",
            answered.code().as_str()
        )),
        PatchVerdict::NewResolutionError => Some(format!(
            "fix: the edit raises a new resolution error [{}] — file left unchanged",
            first_code(after)
        )),
    }
}

/// The refusal reported for a patch whose result no longer parses.
const PATCH_NO_LONGER_PARSES: &str =
    "fix: patched source no longer parses — rolled back, file left unchanged";

/// The wire code of a check's first diagnostic, or the empty string when it raised none.
fn first_code(check: &FixCheck) -> &'static str {
    match check {
        FixCheck::Clean => "",
        FixCheck::InEntry { diag, .. } | FixCheck::Elsewhere { diag, .. } => diag.code().as_str(),
    }
}

/// Read a line from stdin and interpret it as a yes/no answer. EOF or any read
/// error is treated as "no" (the safe default for a mutating action).
pub fn read_yes_no() -> bool {
    read_yes_no_default(false)
}

/// Read a line from stdin and interpret it as a yes/no answer, taking `default`
/// when the answer is empty (a bare Enter). An explicit `y`/`yes` or `n`/`no`
/// overrides the default; EOF or any read error takes the default, so the caller
/// controls the fail-safe direction (default `false` for a mutating action). A
/// line over the answer cap or not UTF-8 is never consent.
pub fn read_yes_no_default(default: bool) -> bool {
    crate::prompt_reply::read_stdin_yes_no().consents(default, default)
}

/// The directory, beside a rewritten file, that holds ipe's backup copies.
pub const BACKUP_DIR: &str = ".ipe-backup";

/// Extract the source span from a diagnostic, returning [`ipe_diagnostics::Span::DUMMY`]
/// for the span-less [`Diagnostic::CompilerBug`] variant.
///
/// Used by the cross-module error-attribution path of the compile pipeline to
/// locate the source file that owns a diagnostic.
pub const fn diag_span(d: &Diagnostic) -> ipe_diagnostics::Span {
    match d {
        Diagnostic::Parse { span, .. }
        | Diagnostic::Name { span, .. }
        | Diagnostic::Type { span, .. }
        | Diagnostic::Lower { span, .. } => *span,
        Diagnostic::CompilerBug { .. }
        | Diagnostic::Ffi { .. }
        | Diagnostic::Sandbox { .. }
        | Diagnostic::Consent { .. }
        | Diagnostic::RegistryUnreachable { .. }
        | Diagnostic::TargetDirUnlinkable { .. }
        | Diagnostic::HostLinkerCannotOpenInput { .. }
        | Diagnostic::HostToolchainMissing { .. }
        | Diagnostic::HostToolchainUnsupported { .. } => ipe_diagnostics::Span::DUMMY,
    }
}

// ── Refusal gate unit tests ───────────────────────────────────────────────────
//
// These tests drive the fail-closed shape/permission gates WITHOUT a real
// project on disk: they pass `Some(declared)`, which outranks the built
// program's shape. Any rejected path that no test drives is one
// edit away from silently passing — pin them here.

#[cfg(test)]
mod installer_tag_tests {
    use super::*;

    #[test]
    fn installer_refused_where_unsupported() {
        assert!(matches!(
            installer_gate(InstallerSupport::Unsupported),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn installer_admitted_where_supported() {
        assert!(installer_gate(InstallerSupport::Supported).is_ok());
    }

    #[test]
    fn accepts_a_release_tag_and_normalises_it() {
        assert_eq!(parse_installer_tag(b"v0.2.5\n").as_deref(), Some("v0.2.5"));
        assert_eq!(
            parse_installer_tag(b"ipe-v0.2.5").as_deref(),
            Some("v0.2.5")
        );
        assert_eq!(
            parse_installer_tag(b"v1.0.0-rc.1+build.7\n").as_deref(),
            Some("v1.0.0-rc.1+build.7")
        );
    }

    #[test]
    fn refuses_oversize_input() {
        let mut raw = b"v1.0.0-".to_vec();
        raw.resize(UPGRADE_TAG_MAX_BYTES + 1, b'a');
        assert_eq!(parse_installer_tag(&raw), None);
    }

    #[test]
    fn refuses_garbage() {
        for raw in [
            &b""[..],
            b"\n",
            b"0.2.5",
            b"latest",
            b"v0.2",
            b" v0.2.5",
            b"v0.2.5 \n",
            b"v0.2.5\n\n",
            b"v0.2.5\nv9.9.9",
            b"v0.2.5\r\n",
            b"v0.2.5\x1b[2J",
            b"v\xff.2.5",
            b"ipe-ipe-v0.2.5",
        ] {
            assert_eq!(parse_installer_tag(raw), None, "accepted {raw:?}");
        }
    }
}

#[cfg(test)]
mod self_reinvocation_tests {
    use super::*;

    /// The mobile shell's wasm build re-invokes `ipe` with the argv of the
    /// verb its profile names, so the spelling comes from [`Verb`] alone.
    #[test]
    fn self_reinvocation_argv_from_verb() {
        assert_eq!(wasm_build_verb(BundleProfile::Dev).argv(), ["dev", "build"]);
        assert_eq!(
            wasm_build_verb(BundleProfile::Release).argv(),
            ["release", "build"]
        );
        for profile in [BundleProfile::Dev, BundleProfile::Release] {
            let verb = wasm_build_verb(profile);
            assert_eq!(verb.intent(), profile.build_intent(), "{verb}");
        }
    }
}

#[cfg(test)]
mod mobile_base_tests {
    use super::*;
    use ipe_runtime_rust::encoding::MountBase;

    /// Write a project whose `delivery.browser.basePath` is `base_path` and
    /// return its `package.ipe`. `base_path` is printable ASCII without `"` or
    /// `\`, so its Rust `{:?}` form is also its Ipê string literal.
    fn write_project(test_name: &str, base_path: &str) -> PathBuf {
        let root = ipe_test_temp::temp_root().join(format!("ipe_mobile_base_{test_name}"));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("src");
        std::fs::create_dir_all(&src).expect("create src/");
        std::fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 0\n",
        )
        .expect("write Main.ipe");
        let manifest = root.join(crate::package_manifest::PACKAGE_IPE);
        write_base_path(&manifest, base_path);
        manifest
    }

    fn write_base_path(manifest: &Path, base_path: &str) {
        std::fs::write(
            manifest,
            format!(
                "module Package exposing (package)\n\npackage =\n    {{ name = \"x\", \
                 delivery = {{ browser = {{ basePath = {base_path:?} }} }} }}\n"
            ),
        )
        .expect("write package.ipe");
    }

    fn base(raw: &str) -> MountBase {
        MountBase::parse(raw).expect("a legal mount base")
    }

    /// A project's `capabilities.accepts` list and `delivery` record.
    type Planned<'a> = (&'a str, &'a str);

    /// The accepts list of a project that accepts push and nothing else.
    const PUSH_ONLY: &str = "[ JsPort Push ]";

    /// Write a project whose `capabilities.accepts` and `delivery` are
    /// `(accepts, delivery)`.
    fn write_delivery(manifest: &Path, (accepts, delivery): Planned<'_>) {
        std::fs::write(
            manifest,
            format!(
                "module Package exposing (package)\n\npackage =\n    {{ name = \"x\"\n    \
                 , capabilities = {{ accepts = {accepts} }}\n    \
                 , delivery = {delivery}\n    }}\n"
            ),
        )
        .expect("write package.ipe");
    }

    /// A `delivery` record with `basePath` `base_path`, the `servers` list
    /// `servers` and the APNs environment `apns`.
    fn delivery_record(base_path: &str, servers: &str, apns: &str) -> String {
        format!(
            "{{ browser = {{ basePath = {base_path:?} }}, servers = [ {servers} ], mobile = {{ \
             bundleId = \"io.acme.app\", push = {{ apns = {apns}, fcm = {{ \
             projectId = \"example-app\", applicationId = \"1:123:android:abc\", \
             apiKey = \"AIza-key_1\", senderId = \"123\" }} }} }} }}"
        )
    }

    /// The pin of the manifest at `manifest`, as the pack captures it.
    fn pin_of(manifest: &Path) -> pack::mobile::ManifestPin {
        pack::mobile::ManifestPin::of(&project::parse_manifest(manifest).expect("manifest"))
    }

    /// Plan the pack for `planned`, let the stub build rewrite the manifest
    /// to `rebuilt`, and return the pack's verdict.
    fn pack_across_edit(
        test_name: &str,
        planned: Planned<'_>,
        rebuilt: Planned<'_>,
    ) -> Result<(), CliError> {
        let manifest = write_project(test_name, "/");
        write_delivery(&manifest, planned);
        let pin = pin_of(&manifest);
        let result = build_under_pinned_manifest(&manifest, &pin, || {
            write_delivery(&manifest, rebuilt);
            Ok(())
        });
        let _ = std::fs::remove_dir_all(manifest.parent().expect("project root"));
        result
    }

    /// Whether `result` is the manifest-changed refusal naming exactly `fields`.
    fn refused_naming(result: &Result<(), CliError>, fields: &[pack::mobile::PinnedField]) -> bool {
        let shown_keys = fields
            .iter()
            .map(|field| format!("`{}`", field.manifest_key()))
            .collect::<Vec<_>>()
            .join(", ");
        matches!(result, Err(CliError::Usage(shown))
            if shown.contains(&format!("error: {shown_keys} changed in package.ipe")))
    }

    /// The stub build rewrites the manifest's base; the pack refuses, naming
    /// the base, before any shell is laid out.
    #[test]
    fn mobile_pack_refuses_manifest_changed_during_build() {
        let manifest = write_project("changed", "/app");
        let planned = pin_of(&manifest);
        assert_eq!(planned.base(), &base("/app"));

        let result = build_under_pinned_manifest(&manifest, &planned, || {
            write_base_path(&manifest, "/v2");
            Ok(())
        });
        let _ = std::fs::remove_dir_all(manifest.parent().expect("project root"));

        assert!(
            refused_naming(&result, &[pack::mobile::PinnedField::BasePath]),
            "a base changed during the build must be refused, got {result:?}"
        );
    }

    /// A pinned field the stub build rewrites is refused by name, and only
    /// that field is named.
    #[test]
    fn mobile_pack_refuses_each_pinned_field_changed_during_build() {
        use pack::mobile::PinnedField;
        let planned = delivery_record("/app", "\"https://api.example\"", "Production");
        let cases = [
            (
                "pin_base",
                PUSH_ONLY,
                delivery_record("/v2", "\"https://api.example\"", "Production"),
                PinnedField::BasePath,
            ),
            (
                "pin_servers",
                PUSH_ONLY,
                delivery_record("/app", "\"https://other.example\"", "Production"),
                PinnedField::Servers,
            ),
            (
                "pin_push",
                PUSH_ONLY,
                delivery_record("/app", "\"https://api.example\"", "Development"),
                PinnedField::Push,
            ),
            (
                "pin_accepts",
                "[ JsPort Push, JsPort Geolocation ]",
                planned.clone(),
                PinnedField::Accepts,
            ),
        ];
        for (test_name, accepts, rebuilt, field) in cases {
            let result = pack_across_edit(
                test_name,
                (PUSH_ONLY, planned.as_str()),
                (accepts, rebuilt.as_str()),
            );
            assert!(
                refused_naming(&result, &[field]),
                "{field:?} changed during the build must be refused by name, got {result:?}"
            );
        }
    }

    /// A manifest rewritten with the same pinned fields passes.
    #[test]
    fn mobile_pack_accepts_a_rewrite_that_moves_no_pinned_field() {
        let planned = delivery_record("/app", "\"https://api.example\"", "Production");
        let result = pack_across_edit(
            "pin_unmoved",
            (PUSH_ONLY, planned.as_str()),
            (PUSH_ONLY, planned.as_str()),
        );
        assert!(result.is_ok(), "{result:?}");
    }

    /// Read a wasm-client project accepting push whose `delivery.mobile` is the
    /// record `mobile`, through the manifest reader the pack reads.
    fn push_project(test_name: &str, mobile: &str) -> project::ProjectManifest {
        let manifest = write_project(test_name, "/");
        std::fs::write(
            &manifest,
            format!(
                "module Package exposing (package)\n\npackage =\n    {{ name = \"x\"\n    \
                 , wasm = On {{ mode = Render }}\n    \
                 , capabilities = {{ accepts = [ JsPort Push ] }}\n    \
                 , delivery = {{ mobile = {mobile} }}\n    }}\n"
            ),
        )
        .expect("write package.ipe");
        let parsed = project::parse_manifest(&manifest);
        let _ = std::fs::remove_dir_all(manifest.parent().expect("project root"));
        parsed.expect("a push-accepting manifest reads")
    }

    /// The Android and iOS shells laid out from a project named `name` whose
    /// `delivery` is the record `delivery`, through the manifest reader
    /// and [`pack::mobile::ShellIdentity::of`] the pack reads.
    fn mobile_shells(
        test_name: &str,
        name: &str,
        delivery: &str,
    ) -> (pack::mobile::ShellLayout, pack::mobile::ShellLayout) {
        let manifest = write_project(test_name, "/");
        let root = manifest.parent().expect("project root").to_path_buf();
        std::fs::write(
            &manifest,
            format!(
                "module Package exposing (package)\n\npackage =\n    {{ name = {name:?}\n    \
                 , delivery = {delivery}\n    }}\n"
            ),
        )
        .expect("write package.ipe");
        let www = root.join("www");
        std::fs::create_dir_all(&www).expect("create www/");
        std::fs::write(www.join("index.html"), b"<html>").expect("write index.html");
        let parsed = project::parse_manifest(&manifest).expect("the manifest reads");
        let bundle = crate::bundle_www::SpaBundle::from_www_dir(&www).expect("collect the bundle");
        let pin = pack::mobile::ManifestPin::of(&parsed);
        let shell = pack::mobile::ShellIdentity::of(&parsed);
        let lay = |os| {
            pack::mobile::layout(os, BundleProfile::Dev, &shell, &pin, &bundle, None)
                .expect("layout")
        };
        let shells = (
            lay(pack::mobile::MobileOs::Android),
            lay(pack::mobile::MobileOs::Ios),
        );
        let _ = std::fs::remove_dir_all(&root);
        shells
    }

    /// A declared `bundleId` and `orientation` reach both shells verbatim.
    #[test]
    fn declared_bundle_id_and_orientation_reach_both_shells() {
        let (android, ios) = mobile_shells(
            "declared_identity",
            "shop",
            "{ mobile = { bundleId = \"io.acme.Shop\", orientation = Landscape } }",
        );
        let gradle = android.generated("app/build.gradle").unwrap_or_default();
        assert!(gradle.contains("applicationId 'io.acme.Shop'"), "{gradle}");
        let manifest = android
            .generated("app/src/main/AndroidManifest.xml")
            .unwrap_or_default();
        assert!(
            manifest.contains("android:screenOrientation=\"sensorLandscape\""),
            "{manifest}"
        );
        let plist = ios.generated("App/Info.plist").unwrap_or_default();
        assert!(plist.contains("<string>io.acme.Shop</string>"), "{plist}");
        assert!(
            plist.contains("<string>UIInterfaceOrientationLandscapeLeft</string>")
                && !plist.contains("<string>UIInterfaceOrientationPortrait</string>"),
            "{plist}"
        );
        assert!(plist.contains("<key>UIRequiresFullScreen</key>"), "{plist}");
    }

    /// An absent `bundleId` is the name's derived id, and an absent
    /// `orientation` is free rotation, in both shells.
    #[test]
    fn absent_bundle_id_and_orientation_derive_in_both_shells() {
        let (android, ios) = mobile_shells(
            "absent_identity",
            "my-shop",
            "{ browser = { basePath = \"/\" } }",
        );
        let derived = project::BundleId::derived("my-shop");
        assert_eq!(derived.as_str(), "com.ipe.myshop");
        let gradle = android.generated("app/build.gradle").unwrap_or_default();
        assert!(
            gradle.contains("applicationId 'com.ipe.myshop'"),
            "{gradle}"
        );
        let manifest = android
            .generated("app/src/main/AndroidManifest.xml")
            .unwrap_or_default();
        assert!(
            manifest.contains("android:screenOrientation=\"unspecified\""),
            "{manifest}"
        );
        let plist = ios.generated("App/Info.plist").unwrap_or_default();
        assert!(plist.contains("<string>com.ipe.myshop</string>"), "{plist}");
        assert!(
            plist.contains("<string>UIInterfaceOrientationPortraitUpsideDown</string>"),
            "{plist}"
        );
        assert!(
            !plist.contains("<key>UIRequiresFullScreen</key>"),
            "{plist}"
        );
    }

    /// A `Web` app passes the mobile gate whatever its `wasm` field says: the
    /// `web client` delivery derives the wasm target, so a project with no
    /// `wasm` field (what `ipe init <dir> web client` scaffolds) packages.
    #[test]
    fn mobile_gate_accepts_web_shape_whatever_the_wasm_field() {
        let fields = [
            ("absent", ""),
            ("off", ", wasm = Off"),
            ("render", ", wasm = On { mode = Render }"),
            ("hydrate", ", wasm = On { mode = Hydrate }"),
        ];
        for (label, field) in fields {
            let manifest = write_project(&format!("wasm_field_{label}"), "/");
            std::fs::write(
                &manifest,
                format!("module Package exposing (package)\n\npackage =\n    {{ name = \"x\"{field} }}\n"),
            )
            .expect("write package.ipe");
            let parsed = project::parse_manifest(&manifest);
            let _ = std::fs::remove_dir_all(manifest.parent().expect("project root"));
            let parsed = parsed.expect("the manifest reads");
            let gated = validate_mobile_pack(&parsed, delivery::Shape::Web);
            assert!(
                gated.is_ok(),
                "a `Web` app with wasm {label} packages: {gated:?}"
            );
        }
    }

    /// A mobile pack of a project that accepts push but names no
    /// `delivery.mobile.push` is refused by the gate itself; the same project
    /// with identifiers passes.
    #[test]
    fn mobile_gate_refuses_accepted_push_without_identifiers() {
        let unconfigured = push_project("push_unconfigured", "{ bundleId = \"io.acme.app\" }");
        let result = validate_mobile_pack(&unconfigured, delivery::Shape::Web);
        let refusal = text::Message::relay(&pack::mobile::MobileRefusal::PushUnconfigured);
        assert!(
            matches!(&result, Err(CliError::Usage(shown)) if *shown == refusal),
            "accepted push without identifiers must be refused, got {result:?}"
        );

        let configured = push_project(
            "push_configured",
            "{ bundleId = \"io.acme.app\", push = { apns = Development, fcm = { \
             projectId = \"example-app\", applicationId = \"1:123:android:abc\", \
             apiKey = \"AIza-key_1\", senderId = \"123\" } } }",
        );
        let result = validate_mobile_pack(&configured, delivery::Shape::Web);
        assert!(result.is_ok(), "{result:?}");
    }

    /// A `web client desktop` pack of a project that accepts push, or names
    /// push identifiers, is refused by the gate itself, before any build.
    #[test]
    fn client_desktop_refuses_a_push_configuration_before_any_build() {
        let refusal = text::Message::relay(&ClientDesktopRefusal::Push);
        let configured = push_project(
            "client_desktop_push_configured",
            "{ bundleId = \"io.acme.app\", push = { apns = Development, fcm = { \
             projectId = \"example-app\", applicationId = \"1:123:android:abc\", \
             apiKey = \"AIza-key_1\", senderId = \"123\" } } }",
        );
        let unconfigured = push_project(
            "client_desktop_push_unconfigured",
            "{ bundleId = \"io.acme.app\" }",
        );
        for manifest in [configured, unconfigured] {
            let result = validate_client_desktop_pack(&manifest, delivery::Shape::Web);
            assert!(
                matches!(&result, Err(CliError::ProjectRefused(shown)) if *shown == refusal),
                "{result:?}"
            );
        }
    }

    /// The manifest of a `Web` project named `x` whose `delivery.mobile` is
    /// the record `mobile`.
    fn client_desktop_project(test_name: &str, mobile: &str) -> project::ProjectManifest {
        let manifest = write_project(test_name, "/");
        std::fs::write(
            &manifest,
            format!(
                "module Package exposing (package)\n\npackage =\n    {{ name = \"x\"\n    \
                 , delivery = {{ mobile = {mobile} }}\n    }}\n"
            ),
        )
        .expect("write package.ipe");
        let parsed = project::parse_manifest(&manifest);
        let _ = std::fs::remove_dir_all(manifest.parent().expect("project root"));
        parsed.expect("a client desktop manifest reads")
    }

    /// The storage key is the bundle id, case-folded; a bundle id the bundle
    /// grammar admits but no OS can name a directory by is refused before any
    /// build.
    #[test]
    fn client_desktop_storage_key_is_the_bundle_id_or_a_refusal() {
        let declared =
            client_desktop_project("client_desktop_key", "{ bundleId = \"io.Acme.App\" }");
        let key = validate_client_desktop_pack(&declared, delivery::Shape::Web);
        assert!(
            matches!(&key, Ok(key) if &**key == "io.acme.app"),
            "{key:?}"
        );

        let device = client_desktop_project("client_desktop_device", "{ bundleId = \"con.acme\" }");
        assert!(project::BundleId::parse("con.acme").is_ok());
        let result = validate_client_desktop_pack(&device, delivery::Shape::Web);
        let Err(reason) = ipe_runtime_rust::app_data::StorageKey::parse("con.acme") else {
            assert!(ipe_runtime_rust::app_data::StorageKey::parse("con.acme").is_err());
            return;
        };
        let refusal = text::Message::relay(&ClientDesktopRefusal::StorageKey {
            id: "con.acme".to_owned(),
            reason,
        });
        assert!(
            matches!(&result, Err(CliError::ProjectRefused(shown)) if *shown == refusal),
            "{result:?}"
        );
    }

    /// Every derived bundle id is a storage key, so a project that declares no
    /// bundle id is never refused for its storage directory.
    #[test]
    fn derived_bundle_ids_are_storage_keys() {
        for name in [
            "x",
            "My Shop",
            "con",
            "aux",
            "1st",
            "class",
            "n".repeat(400).as_str(),
        ] {
            let id = project::BundleId::derived(name);
            let key = ipe_runtime_rust::app_data::StorageKey::parse(id.as_str());
            assert!(key.is_ok(), "{name}: {id:?} -> {key:?}");
        }
    }

    /// The bundle a shell crate embeds is published in the directory its table
    /// names.
    #[test]
    fn client_shell_www_is_the_published_www() {
        assert_eq!(
            OutputArea::Www.dir_name(),
            ipe_backend_rust::client_shell::SHELL_WWW_DIR
        );
    }

    /// An unchanged base passes once the build has run.
    #[test]
    fn mobile_pack_accepts_an_unchanged_base_after_the_build() {
        let manifest = write_project("unchanged", "/app");
        let built = std::cell::Cell::new(false);
        let result = build_under_pinned_manifest(&manifest, &pin_of(&manifest), || {
            built.set(true);
            Ok(())
        });
        let _ = std::fs::remove_dir_all(manifest.parent().expect("project root"));
        assert!(result.is_ok(), "{result:?}");
        assert!(built.get(), "the build step runs before the re-read");
    }

    /// The bundle id grammar implies the storage key grammar, refused only as a device name.
    ///
    /// Over a generated corpus (every one- to three-label join of labels that
    /// cover each refusal class, ids at the length ceiling, foreign bytes, and
    /// a seeded sweep over the bundle id alphabet), an id `BundleId` accepts is
    /// a `StorageKey` or is refused only as a DOS device name; and an id
    /// `BundleId` refuses for a reason the two grammars share is refused by
    /// `StorageKey` for that same reason.
    #[test]
    fn bundle_id_grammar_implies_storage_key() {
        use ipe_runtime_rust::app_data::{MAX_BUNDLE_ID_LEN, StorageKey, StorageKeyRefusal};
        use ipe_runtime_rust::path_core::ElementRefusal;
        use project::BundleIdRefusal;

        const LABELS: &[&str] = &[
            "", "a", "acme", "Acme", "1st", "a1", "con", "CON", "Con", "nul", "aux", "prn", "com1",
            "COM9", "lpt1", "com0", "conx", "class", "java", "x", "Z9",
        ];
        const ALPHABET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789....";
        let mut corpus: Vec<String> = Vec::new();
        for a in LABELS {
            corpus.push((*a).to_owned());
            for b in LABELS {
                corpus.push(format!("{a}.{b}"));
                for c in LABELS {
                    corpus.push(format!("{a}.{b}.{c}"));
                }
            }
        }
        for len in [MAX_BUNDLE_ID_LEN, MAX_BUNDLE_ID_LEN + 1] {
            corpus.push(format!("a.{}", "b".repeat(len - 2)));
            corpus.push(format!("con.{}", "b".repeat(len - 4)));
        }
        for foreign in [
            "a-b.c",
            "a_b.c",
            "a b.c",
            "a/b.c",
            "a\\b.c",
            "caf\u{e9}.a",
            "a:b.c",
        ] {
            corpus.push(foreign.to_owned());
        }
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(state >> 33).unwrap_or_default()
        };
        for _ in 0..20_000 {
            let len = next() % 24 + 1;
            let id: String = (0..len)
                .filter_map(|_| {
                    ALPHABET
                        .get(next() % ALPHABET.len())
                        .copied()
                        .map(char::from)
                })
                .collect();
            corpus.push(id);
        }

        let (mut accepted, mut devices) = (0_usize, 0_usize);
        for id in &corpus {
            let key = StorageKey::parse(id);
            match project::BundleId::parse(id) {
                Ok(_) => {
                    accepted += 1;
                    if key == Err(StorageKeyRefusal::Element(ElementRefusal::DosDevice)) {
                        devices += 1;
                    } else {
                        assert!(key.is_ok(), "{id:?} is a bundle id: {key:?}");
                    }
                }
                Err(refusal) => {
                    let shared = match refusal {
                        BundleIdRefusal::Empty => Some(StorageKeyRefusal::Empty),
                        BundleIdRefusal::TooLong { .. } => Some(StorageKeyRefusal::TooLong),
                        BundleIdRefusal::Byte { .. } => Some(StorageKeyRefusal::Byte),
                        BundleIdRefusal::EmptyLabel => Some(StorageKeyRefusal::EmptyLabel),
                        BundleIdRefusal::OneLabel => Some(StorageKeyRefusal::OneLabel),
                        BundleIdRefusal::LabelStartsWithDigit
                        | BundleIdRefusal::ReservedWord { .. }
                        | BundleIdRefusal::JavaPlatformPackage
                        | BundleIdRefusal::StoreReserved { .. } => None,
                    };
                    if let Some(expected) = shared {
                        assert_eq!(key, Err(expected), "{id:?} is refused as {refusal:?}");
                    }
                }
            }
        }
        assert!(
            devices > 0,
            "the corpus reaches a device name the bundle grammar admits"
        );
        assert!(
            accepted > devices,
            "the corpus reaches an admitted storage key"
        );
    }

    /// A claimed wasm crate whose `www/` holds `index.html` as `page` plus `extra`, and a claimed shell crate.
    fn client_bundle(
        tag: &str,
        page: &str,
        extra: &[&str],
    ) -> (
        PathBuf,
        crate::output_dir::OwnedDir,
        crate::output_dir::OwnedDir,
    ) {
        let root = ipe_test_temp::temp_root()
            .join(format!("ipe_client_desktop_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create the scratch root");
        let wasm_crate =
            crate::output_dir::OwnedDir::claim(&root.join("rust")).expect("claim the wasm crate");
        let www = wasm_crate.path().join("www");
        std::fs::create_dir_all(&www).expect("create www/");
        std::fs::write(www.join("index.html"), page).expect("write index.html");
        for name in extra {
            std::fs::write(www.join(name), b"x").expect("write the asset");
        }
        let shell =
            crate::output_dir::OwnedDir::claim(&root.join("shell")).expect("claim the shell");
        (root, wasm_crate, shell)
    }

    /// The page a client desktop's wasm build renders: its served bundle policy meta, worker-free.
    fn served_page(pin: &pack::mobile::ManifestPin) -> Option<String> {
        use ipe_runtime_rust::csp;
        let reach = pin.reach(csp::BundleHost::Served).ok()?;
        let meta =
            csp::ContentSecurityPolicy::for_bundle(&reach, csp::BundleWorker::None).meta_element();
        Some(format!("<html><head>{meta}</head><body></body></html>"))
    }

    /// The value of the one `<meta http-equiv="Content-Security-Policy">` in `page`.
    fn meta_policy(page: &str) -> Option<&str> {
        let (_, after) = page.split_once("http-equiv=\"Content-Security-Policy\" content=\"")?;
        after.split_once('"').map(|(value, _)| value)
    }

    /// The packed page's policy meta and the shell's header carry one value, on every desktop OS.
    ///
    /// The page holds the meta the wasm build renders; the client desktop's
    /// own publish swaps it under the swaps [`client_desktop_policy`] returns,
    /// and the swapped meta's value is the header it returns beside them.
    #[test]
    fn client_desktop_page_and_header_carry_one_policy() {
        let manifest = client_desktop_project(
            "client_desktop_one_policy",
            "{ bundleId = \"io.acme.app\" }",
        );
        let gated = validate_client_desktop_pack(&manifest, delivery::Shape::Web);
        assert!(gated.is_ok(), "{gated:?}");
        let pin = pack::mobile::ManifestPin::of(&manifest);
        let Some(page) = served_page(&pin) else {
            assert!(served_page(&pin).is_some());
            return;
        };
        for os in [
            pack::desktop::DesktopOs::Linux,
            pack::desktop::DesktopOs::MacOs,
            pack::desktop::DesktopOs::Windows,
        ] {
            let policy = client_desktop_policy(&pin, os);
            let Ok((swaps, header)) = policy else {
                assert!(policy.is_ok(), "{os:?}: {policy:?}");
                return;
            };
            let (root, wasm_crate, shell) =
                client_bundle(&format!("one_policy_{}", os.as_str()), &page, &[]);
            let published = crate::bundle_www::publish_policed_www(&wasm_crate, &shell, &swaps);
            let packed = published
                .as_ref()
                .ok()
                .and_then(|(www, _)| std::fs::read_to_string(www.join("index.html")).ok());
            let _ = std::fs::remove_dir_all(&root);
            let Some(packed) = packed else {
                assert!(published.is_ok(), "{os:?}: {published:?}");
                return;
            };
            let shown = ipe_runtime_rust::escape::html_attr(&header);
            assert_eq!(
                meta_policy(&packed),
                Some(shown.as_str()),
                "{os:?}: {packed}"
            );
            assert_eq!(
                packed
                    .matches("http-equiv=\"Content-Security-Policy\"")
                    .count(),
                1,
                "{packed}"
            );
        }
    }

    /// R36: a manifest listing frame origins, driven through the desktop
    /// bundle site and through the mobile pin, is refused by the reach on each
    /// shell host, naming the host; the served reach keeps the list.
    #[test]
    fn shell_hosts_refuse_declared_frames_on_the_real_path() {
        use ipe_runtime_rust::csp;
        use ipe_runtime_rust::encoding::{FrameOriginEntries, FrameOriginEntry};
        let mut manifest = client_desktop_project(
            "client_desktop_refuses_frames",
            "{ bundleId = \"io.acme.app\" }",
        );
        let entry = FrameOriginEntry::parse("https://player.example");
        assert!(entry.is_ok(), "{entry:?}");
        let Ok(entry) = entry else { return };
        let frames = FrameOriginEntries::new([entry]);
        assert!(frames.is_ok(), "{frames:?}");
        let Ok(frames) = frames else { return };
        manifest.delivery.frame_origins = frames;
        let pin = pack::mobile::ManifestPin::of(&manifest);
        for os in [
            pack::desktop::DesktopOs::Linux,
            pack::desktop::DesktopOs::MacOs,
            pack::desktop::DesktopOs::Windows,
        ] {
            let policy = client_desktop_policy(&pin, os);
            assert!(
                matches!(&policy, Err(CliError::ProjectRefused(shown))
                    if shown.as_str().contains("delivery.frameOrigins")
                        && shown.as_str().contains("desktop shell")),
                "{os:?}: {policy:?}"
            );
        }
        for host in [csp::BundleHost::AndroidAssets, csp::BundleHost::IosScheme] {
            let reach = pin.reach(host);
            assert!(
                matches!(&reach, Err(pack::mobile::MobileRefusal::FramesOnShell { host: refused })
                    if *refused == host),
                "{host:?}: {reach:?}"
            );
            let shown = reach
                .err()
                .map(|refusal| refusal.to_string())
                .unwrap_or_default();
            assert!(shown.contains(host.shell_name()), "{shown}");
        }
        let served = pin.reach(csp::BundleHost::Served);
        assert!(
            served
                .as_ref()
                .is_ok_and(|reach| csp::ContentSecurityPolicy::for_bundle(
                    reach,
                    csp::BundleWorker::None
                )
                .header_value()
                .contains("frame-src https://player.example")),
            "the served reach frames the listed origin"
        );
    }

    /// The frame report of `analysed` programs when a build compiles `web`
    /// (`src/Main.ipe`), over two listed origins.
    fn web_frame_report(analysed: &[(&str, &str)]) -> Option<crate::frame_reach::FrameReport> {
        use crate::frame_reach::{FrameProgram, FrameReach, FrameReport};
        use ipe_runtime_rust::encoding::{FrameOriginEntries, FrameOriginEntry};
        let entries = FrameOriginEntries::new(
            ["https://b.example", "https://a.example"]
                .into_iter()
                .filter_map(|text| FrameOriginEntry::parse(text).ok()),
        );
        let reach = entries.as_ref().ok().and_then(FrameReach::of)?;
        let program = |name: &str, module: &str| {
            FrameProgram::new(
                &crate::program_name::ProgramName::parse(name).expect("a program name"),
                &[module.to_owned()],
            )
        };
        FrameReport::of(
            reach,
            program("web", "Main"),
            analysed
                .iter()
                .map(|(name, module)| program(name, module))
                .collect(),
        )
    }

    /// R30: the capability report with a frame list that applies carries the
    /// notice in human form and never calls the program pure, names the
    /// origins and the undisclosed features in JSON, and ends with one
    /// `frame:` line per origin in plain form; every form names the built
    /// program and each analysed program the list does not apply to (DP-12);
    /// without a report every form is unchanged.
    #[test]
    fn capabilities_report_names_frame_reach() {
        use crate::cli_args::OutputFormat;
        use crate::frame_reach::FrameReach;
        let report = web_frame_report(&[("web", "Main"), ("cli", "Cli")]);
        let Some(reach) = report.as_ref().and_then(|report| report.reach()) else {
            assert!(report.is_some(), "the built program is analysed");
            return;
        };
        let stream = std::io::stdout();
        for names in [&[][..], &["network"][..]] {
            let human = render_capabilities(
                names,
                &NOT_SERVED,
                report.as_ref(),
                OutputFormat::Human,
                &stream,
            );
            assert!(human.contains(&reach.notice()), "{human}");
            assert!(!human.contains("pure"), "{human}");
            assert!(
                human.contains("apply to program `web` (src/Main.ipe), the one a build compiles"),
                "{human}"
            );
            assert!(
                human.contains("do not apply to program `cli` (src/Cli.ipe)"),
                "{human}"
            );
            if names.is_empty() {
                assert!(
                    human.contains("This program exercises no security capabilities of its own."),
                    "{human}"
                );
            }
            let plain = render_capabilities(
                names,
                &NOT_SERVED,
                report.as_ref(),
                OutputFormat::Plain,
                &stream,
            );
            let lines: Vec<&str> = plain.lines().collect();
            let mut want: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
            want.extend(
                reach
                    .origins()
                    .iter()
                    .map(|origin| format!("frame:{origin}")),
            );
            want.push("frame-program:src/Main.ipe".to_owned());
            want.push("frame-not-applicable:src/Cli.ipe".to_owned());
            assert_eq!(lines, want, "{plain}");
            let json = render_capabilities(
                names,
                &NOT_SERVED,
                report.as_ref(),
                OutputFormat::Json,
                &stream,
            );
            assert!(json.contains("\"frameOrigins\""), "{json}");
            for origin in reach.origins() {
                assert!(json.contains(&format!("\"{origin}\"")), "{json}");
            }
            for row in FrameReach::undisclosed() {
                assert!(json.contains(&format!("\"{}\"", row.name)), "{json}");
            }
            assert!(json.contains("\"undisclosedThroughFrames\""), "{json}");
            assert!(json.contains("\"frameProgram\""), "{json}");
            assert!(json.contains("\"src/Main.ipe\""), "{json}");
            assert!(json.contains("\"frameNotApplicable\""), "{json}");
            assert!(json.contains("\"src/Cli.ipe\""), "{json}");
        }
        let pure_human = render_capabilities(&[], &NOT_SERVED, None, OutputFormat::Human, &stream);
        assert!(pure_human.contains("This program is pure"), "{pure_human}");
        assert!(!pure_human.contains("frame"), "{pure_human}");
        assert_eq!(
            render_capabilities(
                &["network"],
                &NOT_SERVED,
                None,
                OutputFormat::Plain,
                &stream
            ),
            "network\n"
        );
        let json =
            render_capabilities(&["network"], &NOT_SERVED, None, OutputFormat::Json, &stream);
        assert!(
            !json.contains("frameOrigins")
                && !json.contains("undisclosedThroughFrames")
                && !json.contains("frameProgram"),
            "{json}"
        );
    }

    /// The listener of a program that serves nothing.
    const NOT_SERVED: ipe_ir::ServedListener = ipe_ir::ServedListener::NotServed;

    /// A served program's listener shows in every form: one human line naming
    /// the port and its operator variable, one `serves:` plain line, and the
    /// `payload.serves` token; a program serving nothing shows none of them.
    #[test]
    fn capabilities_report_discloses_the_served_listener() {
        use crate::cli_args::OutputFormat;
        use ipe_ir::{ServedListener, ServedPort, SourcePortLiteral};
        let stream = std::io::stdout();
        let cases = [
            (ServedPort::WebDefault, "web:8000", "IPE_WEB_PORT"),
            (
                ServedPort::ServerLiteral(SourcePortLiteral::new(9000)),
                "server:9000",
                "IPE_SERVER_PORT",
            ),
            (
                ServedPort::ServerDynamic,
                "server:dynamic",
                "IPE_SERVER_PORT",
            ),
        ];
        for (port, token, variable) in cases {
            let served = ServedListener::NotServed.with(port);
            let human = render_capabilities(&[], &served, None, OutputFormat::Human, &stream);
            assert!(
                human.contains("serves inbound connections on one port"),
                "{human}"
            );
            assert!(human.contains(variable), "{human}");
            assert_eq!(
                render_capabilities(&["network"], &served, None, OutputFormat::Plain, &stream),
                format!("network\nserves:{token}\n")
            );
            let json = render_capabilities(&[], &served, None, OutputFormat::Json, &stream);
            assert!(json.contains(&format!("\"serves\":\"{token}\"")), "{json}");
        }
        let human = render_capabilities(&[], &NOT_SERVED, None, OutputFormat::Human, &stream);
        assert!(!human.contains("serves"), "{human}");
        assert_eq!(
            render_capabilities(&[], &NOT_SERVED, None, OutputFormat::Plain, &stream),
            ""
        );
        let json = render_capabilities(&[], &NOT_SERVED, None, OutputFormat::Json, &stream);
        assert!(json.contains("\"serves\":null"), "{json}");
    }

    /// DP-12: a report on programs a build does not compile names no origin
    /// and no notice in any form, names the built program and marks each
    /// analysed one not applicable; a pure analysed program is called pure,
    /// since the list gives its pages nothing.
    #[test]
    fn capabilities_report_marks_an_unbuilt_program_not_applicable() {
        use crate::cli_args::OutputFormat;
        let report = web_frame_report(&[("cli", "Cli")]);
        assert!(
            report
                .as_ref()
                .is_some_and(|report| report.reach().is_none()),
            "{report:?}"
        );
        let stream = std::io::stdout();
        let human = render_capabilities(
            &[],
            &NOT_SERVED,
            report.as_ref(),
            OutputFormat::Human,
            &stream,
        );
        assert!(human.contains("This program is pure"), "{human}");
        assert!(!human.contains("trusted frame origins ("), "{human}");
        assert!(
            human.contains("do not apply to program `cli` (src/Cli.ipe)"),
            "{human}"
        );
        assert!(human.contains("program `web` (src/Main.ipe)"), "{human}");
        assert_eq!(
            render_capabilities(
                &["network"],
                &NOT_SERVED,
                report.as_ref(),
                OutputFormat::Plain,
                &stream
            ),
            "network\nframe-program:src/Main.ipe\nframe-not-applicable:src/Cli.ipe\n"
        );
        let json = render_capabilities(
            &[],
            &NOT_SERVED,
            report.as_ref(),
            OutputFormat::Json,
            &stream,
        );
        assert!(
            !json.contains("frameOrigins") && !json.contains("undisclosedThroughFrames"),
            "{json}"
        );
        assert!(json.contains("\"frameNotApplicable\""), "{json}");
    }

    /// The client desktop's publish refuses an asset whose name the bundle path grammar cannot carry.
    ///
    /// The refusal is the exact `NotABundlePath` for that name, and no `www/`
    /// is published into the shell crate.
    #[test]
    fn client_desktop_refuses_an_asset_outside_the_bundle_path_grammar() {
        use ipe_runtime_rust::encoding::BundlePathRefusal;
        let manifest =
            client_desktop_project("client_desktop_bad_asset", "{ bundleId = \"io.acme.app\" }");
        let pin = pack::mobile::ManifestPin::of(&manifest);
        let policy = client_desktop_policy(&pin, pack::desktop::DesktopOs::Linux);
        let (Some(page), Ok((swaps, _))) = (served_page(&pin), &policy) else {
            assert!(policy.is_ok(), "{policy:?}");
            assert!(served_page(&pin).is_some());
            return;
        };
        for (tag, name, byte) in [
            ("space", "a b.js", b' '),
            ("non_ascii", "caf\u{e9}.js", 0xC3),
        ] {
            let (root, wasm_crate, shell) =
                client_bundle(&format!("bad_asset_{tag}"), &page, &[name]);
            let published = crate::bundle_www::publish_policed_www(&wasm_crate, &shell, swaps);
            let www_published = shell.path().join("www").exists();
            let _ = std::fs::remove_dir_all(&root);
            let refusal = text::Message::relay(&crate::bundle_www::BundleError::NotABundlePath {
                path: name.to_owned(),
                reason: BundlePathRefusal::Reserved { byte },
            });
            assert!(
                matches!(&published, Err(CliError::ProjectRefused(shown)) if shown.as_str() == refusal.as_str()),
                "{name}: {published:?}"
            );
            assert!(!www_published, "{name}: nothing is published");
        }
    }

    /// The shell table carries the folded storage key the gate proved, never the bundle id as written.
    #[test]
    fn client_desktop_site_carries_the_storage_key() {
        let manifest =
            client_desktop_project("client_desktop_site_key", "{ bundleId = \"io.Acme.App\" }");
        let key = validate_client_desktop_pack(&manifest, delivery::Shape::Web);
        let Ok(key) = key else {
            assert!(key.is_ok(), "{key:?}");
            return;
        };
        let pin = pack::mobile::ManifestPin::of(&manifest);
        let index = ipe_runtime_rust::encoding::BundlePath::parse("index.html");
        let Ok(index) = index else {
            assert!(index.is_ok(), "{index:?}");
            return;
        };
        let site = client_shell_site(
            manifest.name.as_str(),
            &key,
            &pin,
            "default-src 'none'",
            vec![index],
        );
        let emitted = site
            .as_ref()
            .ok()
            .and_then(|site| ipe_backend_rust::client_shell::emit_client_shell(site).ok());
        let Some(emitted) = emitted else {
            assert!(site.is_ok(), "{site:?}");
            return;
        };
        let site_rs = emitted
            .files
            .iter()
            .find(|(path, _)| path.as_str() == "src/site.rs")
            .map(|(_, text)| text.as_str())
            .unwrap_or_default();
        let line = format!(
            "    storage_key: {},",
            ipe_intern::rust_str_lit("io.acme.app")
        );
        assert_eq!(
            site_rs.lines().filter(|l| *l == line).count(),
            1,
            "{site_rs}"
        );
        assert!(!site_rs.contains("io.Acme.App"), "{site_rs}");
    }
}

#[cfg(test)]
mod pack_gate_tests {
    use super::*;

    // ── Mobile bundle build argv ──────────────────────────────────────────────

    /// The delivery a re-invoked bundle build resolves from `words`, under the
    /// verb `profile` selects, parsed by that verb's own argument parser.
    fn bundle_build_delivery(
        profile: BundleProfile,
        words: &[&str],
    ) -> Result<delivery::Delivery, CliError> {
        let verb = wasm_build_verb(profile);
        let rest: Vec<String> = std::iter::once("app")
            .chain(words.iter().copied())
            .chain(["--out", "out"])
            .map(str::to_owned)
            .collect();
        let positionals = match profile {
            BundleProfile::Dev => cli_args::parse_build(&rest)?.delivery,
            BundleProfile::Release => cli_args::parse_release_build(&rest)?.delivery,
        };
        #[allow(clippy::expect_used)]
        let declared = crate::project::DeliveryConfig::default()
            .declared(delivery::Shape::Web)
            .expect("the implicit delivery set of a web package resolves");
        super::super::commands::resolve_delivery(
            &declared,
            &positionals,
            None,
            false,
            verb.name(),
            super::super::commands::ADMIT_ANY,
        )
    }

    const fn target_verb(profile: BundleProfile) -> super::super::commands::TargetVerb {
        match profile {
            BundleProfile::Dev => super::super::commands::TargetVerb::Dev,
            BundleProfile::Release => super::super::commands::TargetVerb::Release,
        }
    }

    /// The mobile bundle build re-invokes `ipe` with the `web client` delivery,
    /// which derives the browser triple and is admitted by the wasm-client
    /// engine under both verbs; the argv with the runtime word dropped is the
    /// served default, which never derives the browser triple and which the
    /// wasm-client engine refuses.
    #[test]
    fn mobile_bundle_argv_is_the_wasm_client_delivery() {
        use super::super::commands::derive_target;
        use delivery::{DeliveryError, Engine, TargetTriple};
        let words: Vec<&str> = MOBILE_BUNDLE_DELIVERY.words().collect();
        assert_eq!(
            words,
            [
                delivery::Shape::Web.word(),
                delivery::Runtime::Client
                    .word()
                    .unwrap_or("<no client word>"),
            ],
            "the mobile bundle argv spells `web client`"
        );
        let served_words: Vec<&str> = words
            .iter()
            .copied()
            .filter(|w| Some(*w) != delivery::Runtime::Client.word())
            .collect();
        for profile in [BundleProfile::Dev, BundleProfile::Release] {
            let verb = target_verb(profile);
            let client = bundle_build_delivery(profile, &words);
            assert_eq!(
                client.as_ref().ok().copied(),
                Some(MOBILE_BUNDLE_DELIVERY),
                "{profile:?}: the argv resolves to the mobile bundle delivery: {client:?}"
            );
            let Ok(client) = client else { continue };
            assert_eq!(
                client.runtime(),
                Some(delivery::Runtime::Client),
                "{profile:?}: the mobile bundle is a client delivery"
            );
            for wasm_block in [false, true] {
                assert_eq!(
                    derive_target(verb, client, None, None, wasm_block),
                    Ok(Some(TargetTriple::BrowserWasm)),
                    "{profile:?}: `web client` derives the browser triple (wasm block {wasm_block})"
                );
            }
            assert_eq!(
                client.admit_triple(Engine::WasmClient, Some(TargetTriple::BrowserWasm)),
                Ok(()),
                "{profile:?}: the wasm-client engine admits the mobile bundle"
            );

            let served = bundle_build_delivery(profile, &served_words);
            let Ok(served) = served else {
                assert!(served.is_ok(), "{profile:?}: `web` resolves: {served:?}");
                continue;
            };
            assert_eq!(served.runtime(), Some(delivery::Runtime::Served));
            for wasm_block in [false, true] {
                assert_ne!(
                    derive_target(verb, served, None, None, wasm_block),
                    Ok(Some(TargetTriple::BrowserWasm)),
                    "{profile:?}: the served default never derives the browser triple"
                );
            }
            assert_eq!(
                served.admit_triple(Engine::WasmClient, Some(TargetTriple::BrowserWasm)),
                Err(DeliveryError::WasmTargetRequiresClient),
                "{profile:?}: the wasm-client engine refuses the served default"
            );
        }
    }

    // ── Desktop gate ──────────────────────────────────────────────────────────

    /// Every built shape; [`is_web`]'s wildcard-free match forces a verdict on a
    /// new one.
    const BUILT_SHAPES: [delivery::Shape; 5] = [
        delivery::Shape::Script,
        delivery::Shape::Tui,
        delivery::Shape::Cli,
        delivery::Shape::Worker,
        delivery::Shape::Web,
    ];

    /// Whether a bundle shell may pack `shape`.
    const fn is_web(shape: delivery::Shape) -> bool {
        match shape {
            delivery::Shape::Web => true,
            delivery::Shape::Script
            | delivery::Shape::Tui
            | delivery::Shape::Cli
            | delivery::Shape::Worker => false,
        }
    }

    /// A built `Web.tea` `main` packages as a desktop app.
    #[test]
    fn desktop_gate_admits_a_built_web_main() {
        let verdict = validate_desktop_shape(delivery::Shape::Web);
        assert!(
            verdict.is_ok(),
            "a `Web` main passes the desktop gate: {verdict:?}"
        );
    }

    /// Every other built shape has no window to wrap.
    #[test]
    fn desktop_gate_refuses_every_non_web_built_shape() {
        for shape in BUILT_SHAPES.into_iter().filter(|s| !is_web(*s)) {
            let verdict = validate_desktop_shape(shape);
            let named = desktop_app_shape(shape).as_str();
            assert!(
                matches!(&verdict, Err(CliError::Usage(msg)) if msg.contains(named)),
                "{shape:?} is refused naming its shape: {verdict:?}"
            );
        }
    }

    // ── Mobile gate ───────────────────────────────────────────────────────────

    /// A client bundle hosts a browser SPA, which only a `Web` `main` has.
    #[test]
    fn mobile_gate_refuses_every_non_web_built_shape() {
        for shape in BUILT_SHAPES {
            let verdict = validate_mobile_shape(shape);
            if is_web(shape) {
                assert!(verdict.is_ok(), "{shape:?} passes: {verdict:?}");
            } else {
                assert!(
                    matches!(&verdict, Err(CliError::Usage(msg)) if msg.contains("IPE-P0022")),
                    "{shape:?} is refused: {verdict:?}"
                );
            }
        }
    }

    // ── Mobile release note ─────────────────────────────────────────────────────

    /// The Android release note carries the wrapper-bootstrap step before the
    /// debug-build step: a reader who stops at the first command still gets a
    /// working one, instead of `assembleDebug` failing on a missing `./gradlew`.
    #[test]
    fn android_release_note_carries_build_steps_wrapper_first() {
        let note = mobile_release_note(pack::mobile::MobileOs::Android);
        let wrapper = note.find("gradle wrapper").expect("wrapper step present");
        let debug = note.find("assembleDebug").expect("debug step present");
        assert!(
            wrapper < debug,
            "wrapper step must precede assembleDebug: {note}"
        );
    }

    /// The iOS release note is unchanged: no Android build steps leak into it.
    #[test]
    fn ios_release_note_carries_no_android_build_steps() {
        let note = mobile_release_note(pack::mobile::MobileOs::Ios);
        assert!(!note.contains("gradlew"), "{note}");
        assert!(!note.contains("gradle wrapper"), "{note}");
    }
}

// ── Capability-inference fold refusals ───────────────────────────────────────
//
// The fold over per-entry outcomes is the package's disclosure verdict: a
// failed entry must refuse the package, never shrink the disclosed set.

#[cfg(test)]
mod capability_fold_tests {
    use super::*;
    use ipe_ir::Capability;
    use std::collections::BTreeSet;

    const MAIN: EntryRank = EntryRank::ProgramEntry;
    const SIBLING: EntryRank = EntryRank::UserModule;
    const STDLIB: EntryRank = EntryRank::Stdlib;
    const DEPENDENCY: EntryRank = EntryRank::Dependency;

    fn set(capabilities: &[Capability]) -> BTreeSet<Capability> {
        capabilities.iter().copied().collect()
    }

    /// A catalog refusal that names `entry`, so each fixture refusal is distinct.
    fn reason(entry: &str) -> crate::text::Message {
        crate::text::msg::publish_no_version(&entry)
    }

    fn refused(entry: &str) -> EntryInference {
        Err(CliError::Usage(reason(entry)))
    }

    /// One entry lowers with network access while its sibling fails to lower.
    ///
    /// The package is refused, and the lowered entry's set is not disclosed.
    #[test]
    fn a_failed_sibling_refuses_the_package_instead_of_under_disclosing() {
        let verdict = aggregate_entry_inferences([
            (MAIN, Ok(set(&[Capability::Network]))),
            (SIBLING, refused("sibling failed to lower")),
        ]);
        assert!(
            matches!(&verdict, Err(CliError::Usage(got)) if *got == reason("sibling failed to lower")),
            "expected the sibling's refusal, got {verdict:?}"
        );
    }

    /// A failed entry refuses the package whatever its position in entry order.
    #[test]
    fn a_failed_entry_refuses_regardless_of_order() {
        let verdict = aggregate_entry_inferences([
            (SIBLING, refused("first entry failed")),
            (MAIN, Ok(set(&[Capability::Network]))),
            (SIBLING, Ok(set(&[Capability::Unsafe]))),
        ]);
        assert!(
            matches!(&verdict, Err(CliError::Usage(got)) if *got == reason("first entry failed")),
            "expected the failed entry's refusal, got {verdict:?}"
        );
    }

    /// When several entries fail, the program entry's refusal is surfaced.
    #[test]
    fn the_main_entry_refusal_is_preferred() {
        let verdict = aggregate_entry_inferences([
            (SIBLING, refused("sibling failed")),
            (MAIN, refused("main failed")),
            (SIBLING, refused("later sibling failed")),
        ]);
        assert!(
            matches!(&verdict, Err(CliError::Usage(got)) if *got == reason("main failed")),
            "expected the Main entry's refusal, got {verdict:?}"
        );
    }

    /// A failed injected stdlib entry refuses the package even when every user
    /// entry lowers: trusted stdlib is never exempt from the fail-closed fold.
    #[test]
    fn a_failed_stdlib_entry_refuses_the_package() {
        let verdict = aggregate_entry_inferences([
            (MAIN, Ok(set(&[Capability::Network]))),
            (STDLIB, refused("stdlib entry failed")),
            (SIBLING, Ok(set(&[]))),
        ]);
        assert!(
            matches!(&verdict, Err(CliError::Usage(got)) if *got == reason("stdlib entry failed")),
            "expected the stdlib entry's refusal, got {verdict:?}"
        );
    }

    /// A user entry's refusal outranks a stdlib entry's, whatever the order.
    #[test]
    fn a_user_refusal_is_preferred_over_a_stdlib_refusal() {
        let verdict = aggregate_entry_inferences([
            (STDLIB, refused("stdlib entry failed")),
            (SIBLING, refused("sibling failed")),
        ]);
        assert!(
            matches!(&verdict, Err(CliError::Usage(got)) if *got == reason("sibling failed")),
            "expected the user entry's refusal, got {verdict:?}"
        );
    }

    /// A failed dependency entry refuses the package even when every user entry lowers.
    #[test]
    fn a_failed_dependency_entry_refuses_the_package() {
        let verdict = aggregate_entry_inferences([
            (MAIN, Ok(set(&[Capability::Network]))),
            (DEPENDENCY, refused("dependency entry failed")),
        ]);
        assert!(
            matches!(&verdict, Err(CliError::Usage(got)) if *got == reason("dependency entry failed")),
            "expected the dependency entry's refusal, got {verdict:?}"
        );
    }

    /// A user refusal outranks a dependency's, and a dependency's outranks the stdlib's.
    #[test]
    fn a_dependency_refusal_ranks_between_user_and_stdlib() {
        let verdict = aggregate_entry_inferences([
            (STDLIB, refused("stdlib entry failed")),
            (DEPENDENCY, refused("dependency entry failed")),
        ]);
        assert!(
            matches!(&verdict, Err(CliError::Usage(got)) if *got == reason("dependency entry failed")),
            "expected the dependency entry's refusal, got {verdict:?}"
        );
        let verdict = aggregate_entry_inferences([
            (DEPENDENCY, refused("dependency entry failed")),
            (SIBLING, refused("sibling failed")),
        ]);
        assert!(
            matches!(&verdict, Err(CliError::Usage(got)) if *got == reason("sibling failed")),
            "expected the user entry's refusal, got {verdict:?}"
        );
    }

    /// A package with no entry is refused, never disclosed as capability-free.
    #[test]
    fn a_package_without_entries_is_refused() {
        let verdict = aggregate_entry_inferences(std::iter::empty());
        assert!(
            matches!(verdict, Err(CliError::Usage(_))),
            "expected a refusal, got {verdict:?}"
        );
    }

    /// When every entry lowers, the disclosed set is the union of all entries.
    #[test]
    fn every_entry_lowered_discloses_the_union() {
        let verdict = aggregate_entry_inferences([
            (MAIN, Ok(set(&[Capability::Network]))),
            (SIBLING, Ok(set(&[Capability::Unsafe]))),
            (SIBLING, Ok(set(&[]))),
        ]);
        let expected: BTreeSet<Capability> = [Capability::Network, Capability::Unsafe]
            .into_iter()
            .collect();
        assert!(
            matches!(&verdict, Ok(set) if *set == expected),
            "expected the union {expected:?}, got {verdict:?}"
        );
    }
}

// A quiet test binary writes its summary and its own stderr to the CLI's
// stderr: neither stream is dropped, and nothing is held in the CLI's memory.

#[cfg(all(test, unix))]
mod test_binary_tests {
    use super::*;
    use crate::scratch::{ScratchDir, ScratchFile};

    /// A compiled test runner stood in for by the `sh` script `body`, inside `dir`.
    #[allow(clippy::expect_used)] // a fixture that cannot be written fails the test
    fn stub_binary(dir: &ScratchDir, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let bin = dir.path().join("runner");
        std::fs::write(&bin, format!("#!/bin/sh\n{body}\n")).expect("write the stub binary");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))
            .expect("mark the stub binary executable");
        bin
    }

    /// Run `bin` quiet with a scratch file as the CLI's stderr; the outcome and what reached that file.
    #[allow(clippy::expect_used)] // a fixture that cannot be read fails the test
    fn run_quiet(bin: PathBuf) -> (Result<std::process::ExitStatus, CliError>, String) {
        let mut sink = ScratchFile::create("ipe-test-binary-stderr").expect("scratch sink");
        let ran = run_test_binary(bin, TestStdio::Quiet, || {
            sink.file.try_clone().expect("clone the sink handle")
        });
        let written = sink.read_all().expect("read the sink");
        (ran, String::from_utf8_lossy(&written).into_owned())
    }

    /// A quiet run keeps the binary off the stdin a machine consumer of the CLI holds.
    #[test]
    fn a_quiet_test_binary_reads_the_null_device() {
        assert!(matches!(
            test_binary_stdin(TestStdio::Quiet),
            InheritedInput::Null
        ));
        assert!(matches!(
            test_binary_stdin(TestStdio::Inherit),
            InheritedInput::Terminal
        ));
    }

    #[test]
    #[allow(clippy::expect_used)] // a fixture that cannot be created fails the test
    fn a_quiet_test_binary_stdout_reaches_the_cli_stderr() {
        let dir = ScratchDir::new("ipe-test-binary").expect("scratch dir");
        let (ran, written) = run_quiet(stub_binary(&dir, "printf 'summary-on-stdout'"));
        assert!(
            matches!(&ran, Ok(status) if status.success()),
            "the stub exits 0: {ran:?}"
        );
        assert!(
            written.contains("summary-on-stdout"),
            "the binary's stdout must reach the CLI's stderr, got {written:?}"
        );
    }

    #[test]
    #[allow(clippy::expect_used)] // a fixture that cannot be created fails the test
    fn a_quiet_test_binary_keeps_its_stderr() {
        let dir = ScratchDir::new("ipe-test-binary").expect("scratch dir");
        let (ran, written) = run_quiet(stub_binary(&dir, "printf 'failure-on-stderr' >&2\nexit 3"));
        assert!(
            matches!(&ran, Ok(status) if status.code() == Some(3)),
            "the stub's own exit code is the outcome: {ran:?}"
        );
        assert!(
            written.contains("failure-on-stderr"),
            "the binary's stderr must reach the CLI's stderr, got {written:?}"
        );
    }

    #[test]
    #[allow(clippy::expect_used)] // a fixture that cannot be created fails the test
    fn a_test_binary_that_cannot_start_is_an_io_error_naming_it() {
        let dir = ScratchDir::new("ipe-test-binary").expect("scratch dir");
        let absent = dir.path().join("absent-runner");
        let (ran, _) = run_quiet(absent.clone());
        let Err(CliError::Io { path, .. }) = ran else {
            assert!(matches!(ran, Err(CliError::Io { .. })), "got {ran:?}");
            return;
        };
        assert_eq!(path, absent);
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use ipe_ir::Capability;
    use std::collections::BTreeSet;

    /// A digest literal of `fill` hex digits.
    #[allow(clippy::expect_used)] // test fixture: the literal is a valid digest
    fn digest(fill: &str) -> index::Sha256Hex {
        let package = crate::package_name::PackageName::parse("p").expect("valid name");
        index::Sha256Hex::parse(&package, &fill.repeat(64)).expect("valid digest")
    }

    /// An entry version recording `sha256` and `capabilities`.
    #[allow(clippy::expect_used)] // test fixture: every literal is valid
    fn entry(sha256: index::Sha256Hex, capabilities: BTreeSet<Capability>) -> index::EntryVersion {
        let package = crate::package_name::PackageName::parse("p").expect("valid name");
        index::EntryVersion {
            version: crate::published_version::PublishedVersion::parse("0.1.0")
                .expect("valid version"),
            source: index::SourceUrl::parse(&package, "https://github.com/example/p")
                .expect("valid source url"),
            rev: index::PinnedRev::from_full_sha(
                &package,
                "9f2c7b1e0a4d5c6f8b2a1e3d4c5b6a7f8e9d0c1b",
                crate::index::RevSite::IndexEntry,
            )
            .expect("valid pinned rev"),
            sha256,
            capabilities,
            deps: index::IndexDeps::none(),
            signature: None,
        }
    }

    /// An entry whose recorded `deps` are not the audited manifest's is refused.
    #[test]
    fn admission_refuses_deps_other_than_the_audited_manifest() {
        let declared = index::IndexDeps::for_test(&[("json-core", "^1.0")]).expect("deps parse");
        let audited = audit::AuditedPackage::for_test_with_deps(
            digest("a"),
            BTreeSet::new(),
            declared.clone(),
        );
        let mut honest = entry(digest("a"), BTreeSet::new());
        honest.deps = declared;
        assert!(
            admit_against_audit(&honest, "p", &audited).is_ok(),
            "control: the declared deps are admitted"
        );
        assert!(
            matches!(
                admit_against_audit(&entry(digest("a"), BTreeSet::new()), "p", &audited),
                Err(CliError::PackageAudit(_))
            ),
            "an entry omitting a declared dependency is refused"
        );
    }

    /// An entry whose recorded digest is not the audited tree's is refused.
    #[test]
    fn admission_refuses_a_digest_other_than_the_audited_one() {
        let audited = audit::AuditedPackage::for_test(digest("a"), BTreeSet::new());
        assert!(
            admit_against_audit(&entry(digest("a"), BTreeSet::new()), "p", &audited).is_ok(),
            "control: the audited digest and set are admitted"
        );
        assert!(
            matches!(
                admit_against_audit(&entry(digest("b"), BTreeSet::new()), "p", &audited),
                Err(CliError::HashMismatch { .. })
            ),
            "a recorded digest other than the audited one is refused"
        );
    }

    /// An entry whose recorded capabilities are not the audited set is refused.
    #[test]
    fn admission_refuses_capabilities_other_than_the_audited_set() {
        let audited =
            audit::AuditedPackage::for_test(digest("a"), BTreeSet::from([Capability::Network]));
        assert!(
            admit_against_audit(
                &entry(digest("a"), BTreeSet::from([Capability::Network])),
                "p",
                &audited
            )
            .is_ok(),
            "control: the audited set is admitted"
        );
        assert!(
            matches!(
                admit_against_audit(&entry(digest("a"), BTreeSet::new()), "p", &audited),
                Err(CliError::PackageAudit(_))
            ),
            "an entry hiding an audited capability is refused"
        );
    }

    /// The desktop packager emits the webview app, titled by the manifest's
    /// `delivery.desktop` window, and never the served web app.
    #[test]
    fn desktop_packager_emits_webview() {
        const WEB_APP: &str = r#"module Main exposing (main)

import Ipe.Tea.Web as Web
import Ipe.Ui as Ui
import Ipe.Tea.Web.Cmd as Cmd
import Ipe.Tea.Web.Sub as Sub

type Msg
    = Increment

type alias Model =
    { count : Int }

init : WebReq -> ( Model, Cmd Msg )
init _req =
    ( { count = 0 }, Cmd.none )

update : Msg -> Model -> ( Model, Cmd Msg )
update _msg model =
    ( { model | count = model.count + 1 }, Cmd.none )

view : Model -> Element Msg
view _model =
    Ui.el [ Ui.onClick Increment ] (Ui.text "+")

subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.none

main =
    Web.tea
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        , routes = []
        , notFound = Increment
        }
"#;
        let tree = crate::project_root::SourceTree::main(WEB_APP)
            .field("delivery = { desktop = { title = \"Packaged\", width = 640, height = 480 } }");
        let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
        let root = ProjectRoot::resolve(crate::project_root::RootArg::at(fixture.path()))
            .expect("the fixture resolves");
        let held = HeldBuild::read(root).expect("the fixture is read");
        let output =
            OutputRoot::resolve(None, &ProjectPaths::from_manifest(held.root().manifest()))
                .expect("the default output root resolves");
        let gated = BundleAssembler::gate_desktop(BundleFinish::Dev {
            held: &held,
            output,
        })
        .expect("a web app passes the desktop gate");
        let out = ipe_test_temp::temp_root()
            .join(format!("ipe-desktop-packager-emit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        gated
            .emit(OutTarget::Path(&out))
            .expect("the packaged app emits");
        // `ipe_main` sits in the entry's module file when the program has
        // more than one home, so the whole emitted program is read.
        let mut program = std::fs::read_to_string(out.join("src/main.rs")).expect("main.rs");
        if let Ok(mods) = std::fs::read_dir(out.join("src/ipe_mods")) {
            for entry in mods.flatten() {
                program.push_str(&std::fs::read_to_string(entry.path()).expect("module file"));
            }
        }
        let _ = std::fs::remove_dir_all(&out);
        assert!(
            program.contains("fn ipe_main() -> ipe_runtime::tea::WebViewApp"),
            "not the webview executor"
        );
        assert!(
            program.contains("title: \"Packaged\".to_string(), size: (640, 480)"),
            "not the manifest window"
        );
        assert!(
            !program.contains("ipe_runtime::tea::WebApp("),
            "the served web app was emitted"
        );
    }
}

#[cfg(test)]
mod test_runner_key_tests {
    use super::*;

    /// A private file holding `bytes`, removed with the returned directory.
    #[allow(clippy::expect_used)] // test fixture: the scratch directory and write must succeed
    fn runner_file(label: &str, bytes: &[u8]) -> (scratch::ScratchDir, PathBuf) {
        let dir = scratch::ScratchDir::new(label).expect("scratch dir");
        let path = dir.path().join("ipe-test");
        fs::write(&path, bytes).expect("write runner");
        (dir, path)
    }

    #[allow(clippy::expect_used)] // test fixture: the OS random source is available
    fn key() -> TestRunKey {
        TestRunKey::fresh().expect("random source")
    }

    /// A binary carrying this run's marker passes.
    #[test]
    fn a_runner_carrying_the_key_passes() {
        let key = key();
        let mut bytes = vec![0u8; 1000];
        bytes.extend_from_slice(key.marker().as_bytes());
        bytes.extend_from_slice(&[7u8; 1000]);
        let (_dir, path) = runner_file("ipe-test-key-present", &bytes);
        let verdict = verify_test_runner_key(&path, &key, TEST_BINARY_SCAN_CEILING);
        assert!(verdict.is_ok(), "the marker is present: {verdict:?}");
    }

    /// A binary without this run's marker is refused, whatever other key it carries.
    #[test]
    fn a_runner_without_the_key_is_stale() {
        let key = key();
        let other = self::key();
        assert!(other != key, "two minted keys differ");
        let mut bytes = vec![0u8; 3 * TEST_BINARY_SCAN_CHUNK];
        bytes.extend_from_slice(other.marker().as_bytes());
        let (_dir, path) = runner_file("ipe-test-key-absent", &bytes);
        let verdict = verify_test_runner_key(&path, &key, TEST_BINARY_SCAN_CEILING);
        assert!(
            matches!(verdict, Err(CliError::TestRunnerStale { .. })),
            "a runner of another build must be refused: {verdict:?}"
        );
        let Err(stale) = verdict else { return };
        assert!(
            !stale.to_string().contains(&key.marker()),
            "the refusal never echoes the key"
        );
    }

    /// A marker split across two reads is found, at every split point.
    #[test]
    fn a_marker_straddling_a_chunk_boundary_is_found() {
        let key = key();
        let marker = key.marker();
        for split in 1..marker.len() {
            let mut bytes = vec![0u8; TEST_BINARY_SCAN_CHUNK - split];
            bytes.extend_from_slice(marker.as_bytes());
            bytes.extend_from_slice(&[0u8; 64]);
            let (_dir, path) = runner_file("ipe-test-key-straddle", &bytes);
            let verdict = verify_test_runner_key(&path, &key, TEST_BINARY_SCAN_CEILING);
            assert!(verdict.is_ok(), "split at {split}: {verdict:?}");
        }
    }

    /// A marker past the third chunk boundary, after carried windows, is found.
    #[test]
    fn a_marker_after_several_chunks_is_found() {
        let key = key();
        let mut bytes = vec![0u8; 3 * TEST_BINARY_SCAN_CHUNK - 5];
        bytes.extend_from_slice(key.marker().as_bytes());
        let (_dir, path) = runner_file("ipe-test-key-late", &bytes);
        let verdict = verify_test_runner_key(&path, &key, TEST_BINARY_SCAN_CEILING);
        assert!(verdict.is_ok(), "the marker is present: {verdict:?}");
    }

    /// A runner longer than the ceiling is refused with the typed limit, never read.
    #[test]
    fn a_runner_past_the_ceiling_is_refused() {
        let key = key();
        let mut bytes = key.marker().into_bytes();
        bytes.extend_from_slice(&[0u8; 16]);
        let (_dir, path) = runner_file("ipe-test-key-ceiling", &bytes);
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let over = verify_test_runner_key(&path, &key, len - 1);
        assert!(
            matches!(over, Err(CliError::FileTooLarge { max, .. }) if max == len - 1),
            "one byte past the ceiling must be refused: {over:?}"
        );
        let at = verify_test_runner_key(&path, &key, len);
        assert!(
            at.is_ok(),
            "a runner exactly at the ceiling is scanned: {at:?}"
        );
    }

    /// The marker is the fixed prefix and 32 lowercase hex digits.
    #[test]
    fn the_marker_is_prefix_and_lowercase_hex() {
        let marker = key().marker();
        let hex = marker.strip_prefix("ipe-test-run-key:");
        assert!(
            hex.is_some_and(|hex| hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
            "malformed marker: {marker}"
        );
    }
}

#[cfg(test)]
mod upgrade_agents_tests {
    use super::*;
    use crate::agents_guide::{
        self as guide, Answer, FILE_NAME, GuideStatus, HandEdit, Planned, StaleReason,
        UPGRADE_HINT, Unread, UpgradeOutcome,
    };

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    /// `--agents` with any flag of the binary upgrade is a usage error naming that flag.
    #[test]
    fn agents_flag_conflicts_refused() {
        for flag in ["--check", "--exit-code", "--dry-run", "--yes", "-y"] {
            for order in [["--agents", flag], [flag, "--agents"]] {
                let parsed = parse_upgrade(&args(&order));
                assert!(
                    matches!(&parsed, Err(CliError::Usage(message)) if message.as_str().contains(flag)),
                    "{order:?} must be refused naming {flag}, got {parsed:?}"
                );
            }
        }
        for (given, want) in [
            (vec!["--agents"], cli_args::OutputFormat::Human),
            (vec!["--agents", "--plain"], cli_args::OutputFormat::Plain),
            (vec!["--json", "--agents"], cli_args::OutputFormat::Json),
        ] {
            let parsed = parse_upgrade(&args(&given));
            assert!(
                matches!(&parsed, Ok(UpgradeRequest::Agents { format }) if *format == want),
                "{given:?} is an agents upgrade, got {parsed:?}"
            );
        }
    }

    /// Only `--yes` or a terminal answer installs: no terminal and no `--yes`
    /// refuses instead of assuming consent.
    #[test]
    fn upgrade_without_yes_or_terminal_is_refused() {
        assert_eq!(upgrade_consent(false, false), UpgradeConsent::Refused);
        assert_eq!(upgrade_consent(false, true), UpgradeConsent::Ask);
        assert_eq!(upgrade_consent(true, false), UpgradeConsent::Given);
        assert_eq!(upgrade_consent(true, true), UpgradeConsent::Given);
        assert!(text::upgrade_needs_yes().contains("--yes"));
    }

    /// Without `--agents` the flags keep their binary-upgrade meaning.
    #[test]
    fn binary_flags_parse_without_agents() {
        let parsed = parse_upgrade(&args(&["--check", "--exit-code"]));
        assert!(
            matches!(
                parsed,
                Ok(UpgradeRequest::Binary {
                    check: CheckMode::ReportExitCode,
                    dry_run: false,
                    yes: false,
                    ..
                })
            ),
            "{parsed:?}"
        );
        let parsed = parse_upgrade(&args(&["--exit-code"]));
        assert!(
            matches!(
                parsed,
                Ok(UpgradeRequest::Binary {
                    check: CheckMode::Install,
                    ..
                })
            ),
            "{parsed:?}"
        );
    }

    /// No answer but yes gives consent.
    #[test]
    fn agents_declined_is_hand_edited() {
        assert!(guide::consent(Answer::Yes).is_some());
        for answer in [Answer::No, Answer::NoTerminal, Answer::MachineOutput] {
            assert!(
                guide::consent(answer).is_none(),
                "{answer:?} gives no consent"
            );
        }
    }

    /// The `replaced` outcome renders its backup in both machine forms.
    #[test]
    fn replaced_renders_its_backup_in_plain_and_json() {
        let base = ipe_test_temp::temp_root()
            .join(format!("ipe_upgrade_agents_render_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("make scratch");
        std::fs::write(base.join(FILE_NAME), "my own notes\n").expect("plant the file");
        let dir = crate::output_dir::held::HeldDir::open(&base, crate::PathRole::BuildOutput)
            .expect("open scratch")
            .expect("scratch exists");
        let planned = guide::plan(&dir);
        assert!(
            matches!(planned, Ok(Planned::NeedsConsent(_))),
            "{planned:?}"
        );
        let Ok(Planned::NeedsConsent(hand_edited)) = planned else {
            return;
        };
        let consent = guide::consent(Answer::Yes).expect("yes consents");
        let outcome = guide::apply_consented(&dir, hand_edited, consent).expect("replaced");
        assert!(
            matches!(outcome, UpgradeOutcome::Replaced { .. }),
            "{outcome:?}"
        );
        assert_eq!(
            upgrade_agents_plain(&outcome),
            "replaced .ipe-backup/AGENTS.md.bak\n"
        );
        let record: serde_json::Value =
            serde_json::from_str(&upgrade_agents_json(&outcome)).expect("one JSON object");
        assert_eq!(
            record.get("schema"),
            Some(&serde_json::Value::from("ipe.cli.upgrade-agents/1"))
        );
        let json = record.get("payload").expect("an enveloped record");
        assert_eq!(
            json.get("outcome"),
            Some(&serde_json::Value::from("replaced"))
        );
        assert_eq!(
            json.get("backup"),
            Some(&serde_json::Value::from(".ipe-backup/AGENTS.md.bak"))
        );
        assert_eq!(json.get("file"), Some(&serde_json::Value::from(FILE_NAME)));
        assert_eq!(json.get("from"), Some(&serde_json::Value::Null));
        assert_eq!(
            json.get("ipe"),
            Some(&serde_json::Value::from(
                version_check::current_version().to_string()
            ))
        );
        assert_eq!(json.as_object().map(serde_json::Map::len), Some(5));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The other outcomes' plain forms.
    #[test]
    fn outcomes_render_in_plain() {
        let from = semver::Version::new(0, 0, 1);
        assert_eq!(upgrade_agents_plain(&UpgradeOutcome::Current), "current\n");
        assert_eq!(upgrade_agents_plain(&UpgradeOutcome::Created), "created\n");
        assert_eq!(
            upgrade_agents_plain(&UpgradeOutcome::Rewritten { from }),
            "rewritten 0.0.1\n"
        );
    }

    /// An up-to-date upgrade points a missing or older guide at the hint, a newer or edited one at health, and says nothing otherwise.
    #[test]
    fn up_to_date_suggestion_by_guide_state() {
        let from = semver::Version::new(0, 0, 1);
        for status in [
            GuideStatus::Missing,
            GuideStatus::Stale(StaleReason::OlderGuide {
                written_by: from.clone(),
            }),
        ] {
            let line = guide_suggestion(&status);
            assert!(
                line.as_ref()
                    .is_some_and(|line| line.as_str().contains(UPGRADE_HINT)),
                "{status:?} suggests {UPGRADE_HINT}, got {line:?}"
            );
        }
        for status in [
            GuideStatus::Stale(StaleReason::NewerGuide { written_by: from }),
            GuideStatus::Stale(StaleReason::HandEdited(HandEdit::Edited)),
        ] {
            let line = guide_suggestion(&status);
            assert!(
                line.as_ref()
                    .is_some_and(|line| line.as_str().contains("ipe check health")),
                "{status:?} points at health, got {line:?}"
            );
        }
        for status in [GuideStatus::Current, GuideStatus::Unread(Unread::Link)] {
            assert!(guide_suggestion(&status).is_none(), "{status:?} is silent");
        }
    }
}

#[cfg(test)]
mod fix_tests {
    use super::*;
    use crate::output_dir::OutputRefusal;
    use crate::output_dir::held::{Synced, set_sync_hook};

    const DIAGNOSED: &str = "diagnosed\n";
    const PATCHED: &str = "patched\n";

    /// A fresh scratch directory holding `Main.ipe` with the diagnosed source, and that file.
    fn project(name: &str) -> (PathBuf, PathBuf) {
        let dir = ipe_test_temp::temp_root().join(format!("ipe-fix-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok(), "{}", dir.display());
        let file = dir.join("Main.ipe");
        assert!(fs::write(&file, DIAGNOSED).is_ok());
        (dir, file)
    }

    /// How many entries `dir` lists.
    fn entries(dir: &Path) -> usize {
        fs::read_dir(dir).map_or(0, Iterator::count)
    }

    /// A fix of an unchanged file is written, the diagnosed source kept in a backup slot.
    #[test]
    fn fix_written_with_backup() {
        let (dir, file) = project("written");
        let res = write_fix(&file, &file, DIAGNOSED, PATCHED);
        let backup = dir.join(BACKUP_DIR).join("Main.ipe.bak");
        assert_eq!(res.ok(), Some(FixWrite::Applied(backup.clone())));
        assert_eq!(fs::read_to_string(&file).unwrap_or_default(), PATCHED);
        assert_eq!(fs::read_to_string(&backup).unwrap_or_default(), DIAGNOSED);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file edited since it was diagnosed is left as it is, and no backup is made.
    #[test]
    fn fix_changed_left_alone() {
        let (dir, file) = project("changed");
        assert!(fs::write(&file, "edited\n").is_ok());
        let res = write_fix(&file, &file, DIAGNOSED, PATCHED);
        assert_eq!(res.ok(), Some(FixWrite::Changed));
        assert_eq!(fs::read_to_string(&file).unwrap_or_default(), "edited\n");
        assert_eq!(entries(&dir.join(BACKUP_DIR)), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The backup holds the bytes the fix was judged against, not the file as it was while the backup was made.
    ///
    /// The file is edited in place once the patch is staged and restored once
    /// the backup slot is synced: a backup copied from the file would hold the
    /// edit, the judged bytes never do.
    #[test]
    fn backup_from_judged_bytes() {
        let (dir, file) = project("judged");
        let edited = file.clone();
        let mut restored = false;
        set_sync_hook(Some(Box::new(move |synced, _| match synced {
            Synced::Staged => {
                let _ = fs::write(&edited, "edited\n");
            }
            Synced::Directory if !restored => {
                restored = true;
                let _ = fs::write(&edited, DIAGNOSED);
            }
            Synced::Directory => {}
        })));
        let res = write_fix(&file, &file, DIAGNOSED, PATCHED);
        set_sync_hook(None);
        let backup = dir.join(BACKUP_DIR).join("Main.ipe.bak");
        assert_eq!(res.ok(), Some(FixWrite::Applied(backup.clone())));
        assert_eq!(fs::read_to_string(&backup).unwrap_or_default(), DIAGNOSED);
        assert_eq!(fs::read_to_string(&file).unwrap_or_default(), PATCHED);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file named through a link is fixed at its real location, the link left a link.
    ///
    /// The backup sits beside the real file, never beside the link.
    #[cfg(unix)]
    #[test]
    fn named_link_fix_writes_the_real_file() {
        let (dir, real) = project("named-link");
        let named = dir.join("named");
        assert!(fs::create_dir_all(&named).is_ok());
        let link = named.join("Link.ipe");
        assert!(std::os::unix::fs::symlink(&real, &link).is_ok());
        let resolved = fs::canonicalize(&link).unwrap_or_default();
        let real_dir = resolved.parent().map(Path::to_path_buf).unwrap_or_default();
        let res = write_fix(&link, &resolved, DIAGNOSED, PATCHED);
        let backup = real_dir.join(BACKUP_DIR).join("Main.ipe.bak");
        assert_eq!(res.ok(), Some(FixWrite::Applied(backup.clone())));
        assert_eq!(fs::read_to_string(&real).unwrap_or_default(), PATCHED);
        assert_eq!(fs::read_to_string(&backup).unwrap_or_default(), DIAGNOSED);
        assert!(fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()));
        assert_eq!(entries(&named), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A backup directory that is a link is refused, the file and the link's target untouched.
    #[cfg(unix)]
    #[test]
    fn backup_dir_link_refused() {
        let (dir, file) = project("backup-link");
        let elsewhere = dir.join("elsewhere");
        assert!(fs::create_dir_all(&elsewhere).is_ok());
        assert!(std::os::unix::fs::symlink(&elsewhere, dir.join(BACKUP_DIR)).is_ok());
        let res = write_fix(&file, &file, DIAGNOSED, PATCHED);
        assert!(
            matches!(res, Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))),
            "{res:?}"
        );
        assert_eq!(fs::read_to_string(&file).unwrap_or_default(), DIAGNOSED);
        assert_eq!(entries(&elsewhere), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Every backup slot taken refuses the fix, the file untouched and no slot added.
    #[test]
    fn slots_full_refused() {
        let (dir, file) = project("slots-full");
        let backups = dir.join(BACKUP_DIR);
        assert!(fs::create_dir_all(&backups).is_ok());
        assert!(fs::write(backups.join("Main.ipe.bak"), "old\n").is_ok());
        for n in 1..BACKUP_SLOTS {
            assert!(fs::write(backups.join(format!("Main.ipe.bak.{n}")), "old\n").is_ok());
        }
        let res = write_fix(&file, &file, DIAGNOSED, PATCHED);
        assert!(
            matches!(&res, Err(CliError::ProjectRefused(m)) if m.contains(BACKUP_DIR) && m.contains("Main.ipe")),
            "{res:?}"
        );
        assert_eq!(fs::read_to_string(&file).unwrap_or_default(), DIAGNOSED);
        assert_eq!(entries(&backups), usize::from(BACKUP_SLOTS));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod native_api_tests {
    use super::*;

    const INTERFACE: &str = "module Rust.Demo exposing (ping)\n\n\nping : Int -> Int\nping arg0 =\n    Ffi.binding \"demo_ping\" arg0\n";
    const LIB: &str = "module Lib exposing (pinged, twice, double)\n\nimport Rust.Demo as Demo\n\n\npinged : Int -> Int\npinged n =\n    Demo.ping n\n\n\ntwice : Int -> Int\ntwice n =\n    pinged (pinged n)\n\n\ndouble : Int -> Int\ndouble n =\n    n + n\n";

    /// A source set of `Lib` over a binding interface, with `main` as `Main`.
    fn set(main: &str) -> PackageSourceSet {
        let mut sources = BTreeMap::new();
        for (module, text) in [("Lib", LIB), ("Main", main)] {
            sources.insert(
                vec![module.to_owned()],
                (PathBuf::from(format!("{module}.ipe")), text.to_owned()),
            );
        }
        let mut set =
            PackageSourceSet::assemble(sources, Vec::new(), None, project::CompiledDeps::none())
                .expect("assemble the fixture");
        let demo = vec!["Rust".to_owned(), "Demo".to_owned()];
        set.sources.insert(
            demo.clone(),
            (PathBuf::from("Rust/Demo.ipe"), INTERFACE.to_owned()),
        );
        set.ffi_injected.insert(demo);
        set
    }

    fn test_program(used: &str) -> String {
        format!(
            "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String\nimport Lib\n\n\nmain =\n    Io.println (String.fromInt (Lib.{used} 1))\n"
        )
    }

    fn lib_api(set: &PackageSourceSet) -> std::collections::BTreeSet<ApiValue> {
        native_api(set, &["Lib".to_owned()]).expect("read the exposed API")
    }

    /// Only the exposed values that reach a binding, through any chain, count.
    #[test]
    fn native_api_is_the_exposed_values_reaching_a_binding() {
        let names: Vec<String> = lib_api(&set(&test_program("double")))
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(names, ["Lib.pinged", "Lib.twice"]);
    }

    /// An exposed module the first one does not import is still judged.
    #[test]
    fn native_api_covers_an_exposed_module_no_other_one_imports() {
        let mut set = set(&test_program("double"));
        set.sources.insert(
            vec!["Alone".to_owned()],
            (
                PathBuf::from("Alone.ipe"),
                "module Alone exposing (one)\n\n\none : Int\none =\n    1\n".to_owned(),
            ),
        );
        let api = native_api(&set, &["Alone".to_owned(), "Lib".to_owned()])
            .expect("read the exposed API");
        let names: Vec<String> = api.iter().map(ToString::to_string).collect();
        assert_eq!(names, ["Lib.pinged", "Lib.twice"]);
    }

    /// A test program missing a native value is refused, naming it and the fix.
    #[test]
    fn a_test_program_missing_a_native_value_is_refused_by_name() {
        let harness = set(&test_program("pinged"));
        let verdict = crate::audit::require_coverage(&lib_api(&harness), &harness);
        assert!(
            matches!(
                &verdict,
                Err(CliError::PackageAudit(r))
                    if r.message.contains("`Lib.twice`")
                        && !r.message.contains("`Lib.pinged`")
                        && r.message.contains("tests/Main.ipe")
            ),
            "{verdict:?}"
        );
    }

    /// Reaching a value reaches every native value it calls.
    #[test]
    fn a_test_program_reaching_every_native_value_is_accepted() {
        let harness = set(&test_program("twice"));
        let verdict = crate::audit::require_coverage(&lib_api(&harness), &harness);
        assert!(verdict.is_ok(), "{verdict:?}");
    }
}
