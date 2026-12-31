//! `package.ipe` — the project manifest written in Ipê as an inert typed record.
//!
//! The bootstrap constraint is decisive: the toolchain must learn a project's
//! dependencies before it can compile anything, so it cannot evaluate Ipê — that
//! would require the very dependencies it is trying to discover — to read them.
//! The resolution is to read, never run: the manifest binds one top-level
//! `package : Package` value to a record literal, and this reader extracts each
//! field by walking the AST of that record, refusing anything that is not a
//! literal, a closed-set constructor, or a nested record/list of those.
//!
//! # What this reader does
//!
//! It reuses the compiler's own front end — [`ipe_parse::parse_module`] — and
//! nothing past it: no canonicalisation, no name resolution, no type-checking,
//! no lowering, no emit, and above all no evaluation. The parser is total and
//! effect-free by construction, so reading an untrusted `package.ipe` runs none
//! of its code. The reader then operates purely on the resulting AST, producing
//! a [`ProjectManifest`].
//!
//! # The record schema
//!
//! The manifest is a `{ name = "…", version = "…", …, build = { … } }` record
//! typed by the `Ipe.Package` stdlib schema. Every finite choice — the database
//! driver, a program's shape, the allocator, the wasm mode, a capability — is a
//! closed-union constructor (`Sqlite`, `Web`, `Dlmalloc`, `Render`, `Network`), so
//! a typo is a name that does not exist rather than a live-with-it string. Open
//! text (`version`, an `entry` file, a `Cross` triple) is a `String`, parsed at
//! this read boundary. No field can hold a function or an effect — the record is
//! inert by shape.
//!
//! # The shared record machinery
//!
//! The primitive readers here ([`Reader::expect_record`],
//! [`Reader::expect_string`], [`Reader::expect_ctor`],
//! [`Reader::expect_ctor_app`], [`Reader::expect_list`]) read a typed inert
//! record of closed-set constructors and literals from a parsed AST. They are
//! written to be reused by the FFI `foreign`-record reader, which faces the same
//! shape (a typed inert record read syntactically, never evaluated).
//!
//! # Preserved validations
//!
//! Every parse-time check the manifest must carry runs here against the
//! extracted literal, via the *same* shared functions the rest of the CLI uses —
//! the `publicEnv` name parse (`PublicEnvName`), semver parsing, capability validation,
//! the allocator vocabulary, and the wrapper path jail.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use ipe_diagnostics::{Located, Span};
use ipe_fs_open::FileId;
use ipe_intern::Interner;
use ipe_syntax::{Expr, Expr_, Module};

use ipe_backend_rust::static_build::StaticTriple;
use ipe_kernels::WebCapability;
use ipe_runtime_rust::encoding::{
    FrameOriginEntries, FrameOriginEntry, FrameOriginRefusal, MAX_FRAME_ORIGINS,
    MAX_MOUNT_BASE_LEN, MAX_SERVER_ORIGINS, MountBase, MountBaseRefusal, ServerOrigin,
    ServerOriginRefusal, ServerOrigins,
};

use crate::CliError;
use crate::delivery_set::{BinaryTarget, ShipEntry};
use crate::output_dir::held::{HeldDir, Replaced};
use crate::package_name::{NameRefusal, PackageName};
use crate::program_name::ProgramName;
use crate::project::{
    ApnsEnvironment, BUNDLE_ID_EXAMPLE, BrowserDelivery, BundleId, BundleIdRefusal, Capability,
    DeliveryConfig, DesktopDelivery, EntryShape, FcmApiKey, FcmApplicationId, FcmIdentifierRefusal,
    FcmIdentifiers, FcmProjectId, FcmSenderId, Install, IpeDep, JAVA_PLATFORM_LABEL,
    MAX_BUNDLE_ID_LEN, MobileDelivery, Program, ProjectManifest, PublicEnvAllowlist, PublicEnvName,
    PushDelivery, ReservedBy, RustDepSpec, RustFfi, ScreenOrientation, WasmBundle, WasmConfig,
    WasmMode,
};
use crate::pwa_icon::{self, PwaIconRefusal};
use crate::text;

/// The manifest filename read by this reader.
pub const PACKAGE_IPE: &str = "package.ipe";

/// The one import a `package.ipe` may carry: the schema its constructors come
/// from. It is permitted and IGNORED — the reader recognises every constructor
/// by name, never by resolving the import — so the manifest type-checks in an
/// editor while the reader stays evaluation-free. No other import is allowed.
const SCHEMA_MODULE: &str = "Ipe.Package";

/// Read and validate a `package.ipe` manifest at `manifest_path`.
///
/// Totality: every input either yields a typed [`ProjectManifest`] or a typed
/// [`CliError`]; there is no code path that evaluates a `package.ipe`
/// expression, and no input can panic the reader.
///
/// # Errors
/// [`CliError::Io`] if the file cannot be read; [`CliError::Pipeline`] if the
/// source does not parse (rendered with a caret snippet); [`CliError::ProjectRefused`]
/// naming the offending `package.ipe:LINE:COL` for any non-literal, non-blessed
/// shape or a failed field validation; [`CliError::ProjectRefused`] if the source root
/// directory does not exist.
pub fn parse_package_manifest(manifest_path: &Path) -> Result<ProjectManifest, CliError> {
    let text = crate::io_bounded::read_leaf_capped(
        crate::PathRole::Project,
        manifest_path,
        crate::io_bounded::MANIFEST_READ_CAP,
    )?;
    parse_package_manifest_source(&text, manifest_path).map(|(manifest, _)| manifest)
}

/// The source root of a manifest that names none.
const DEFAULT_SOURCE_ROOT: &str = "src";

/// Parse the text of the `package.ipe` at `manifest_path`, already read, beside
/// the source root exactly as the manifest spells it.
///
/// The project root is the parent of `manifest_path`. This is
/// [`parse_package_manifest`] minus the file read, so a caller that holds the
/// manifest's bytes judges them rather than a second read of the path. The
/// spelling is the root-relative path before any filesystem lookup: a caller
/// holding a captured tree locates the source root in that tree by it, never
/// by a live resolution of the path.
///
/// # Errors
/// As [`parse_package_manifest`], minus the file-read error.
pub fn parse_package_manifest_source(
    text: &str,
    manifest_path: &Path,
) -> Result<(ProjectManifest, String), CliError> {
    // A bare `package.ipe` has an EMPTY parent (`Some("")`), not `None`; both an
    // empty and an absent parent mean the current directory. An empty root never
    // canonicalises, so normalise it to `.` before path containment.
    let root = match manifest_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let fields = read_manifest_fields(text, manifest_path)?;
    let spelled = fields
        .src_rel
        .as_deref()
        .unwrap_or(DEFAULT_SOURCE_ROOT)
        .to_owned();
    Ok((fields.into_manifest(&root, text, manifest_path)?, spelled))
}

/// The total core: `&str -> Result<ProjectManifest, CliError>`, given the
/// project `root` (for path fields) and the manifest path (for diagnostics).
///
/// This is the security boundary. It parses `src` and walks the record of the
/// sole `package` binding; it never evaluates any expression.
///
/// # Errors
/// As [`parse_package_manifest`], minus the file-read error.
pub fn read_package_manifest(
    src: &str,
    root: &Path,
    manifest_path: &Path,
) -> Result<ProjectManifest, CliError> {
    read_manifest_fields(src, manifest_path)?.into_manifest(root, src, manifest_path)
}

/// Parse `src` and read the record of its sole `package` binding into fields.
///
/// # Errors
/// As [`read_package_manifest`], minus the whole-manifest validations.
fn read_manifest_fields(src: &str, manifest_path: &Path) -> Result<ManifestFields, CliError> {
    let mut interner = Interner::new();
    let module =
        ipe_parse::parse_module(src, &mut interner).map_err(|diag| CliError::Pipeline {
            file: manifest_path.to_path_buf(),
            src: src.to_owned(),
            diag: Box::new(diag),
        })?;

    let reader = Reader {
        interner: &interner,
        src,
        manifest_path,
    };
    reader.read_module(&module)
}

/// The manifest refusal for a `delivery.browser.basePath` that
/// [`MountBase::parse`] turned away, one catalog message per refusal.
///
/// The base is author text, so it renders through `{:?}` (escaped); a too-long
/// base is not echoed at all.
fn base_path_refusal(raw: &str, refusal: &MountBaseRefusal) -> text::Message {
    let base = format!("{raw:?}");
    match refusal {
        MountBaseRefusal::TooLong { len } => {
            text::msg::manifest_base_path_too_long(len, &MAX_MOUNT_BASE_LEN)
        }
        MountBaseRefusal::NoLeadingSlash => text::msg::manifest_base_path_no_leading_slash(&base),
        MountBaseRefusal::TrailingSlash => text::msg::manifest_base_path_trailing_slash(&base),
        MountBaseRefusal::EmptySegment => text::msg::manifest_base_path_empty_segment(&base),
        MountBaseRefusal::DotSegment => text::msg::manifest_base_path_dot_segment(&base),
        MountBaseRefusal::Reserved { byte } => {
            text::msg::manifest_base_path_reserved_byte(&base, &format!("0x{byte:02X}"))
        }
    }
}

/// The manifest refusal for a `delivery.mobile.bundleId` that
/// [`BundleId::parse`] turned away, one catalog message per refusal.
///
/// The one composer of every bundle-id refusal: each reason is static data
/// (a table word, a table prefix, a byte value), never the declared text, and
/// every text ends with the grammar and its proven example.
pub(crate) fn bundle_id_refusal(refusal: &BundleIdRefusal) -> text::Message {
    let reason = match refusal {
        BundleIdRefusal::Empty => text::msg::manifest_bundle_id_empty(),
        BundleIdRefusal::TooLong { len } => {
            text::msg::manifest_bundle_id_too_long(len, &MAX_BUNDLE_ID_LEN)
        }
        BundleIdRefusal::Byte { byte } => {
            text::msg::manifest_bundle_id_byte(&format!("0x{byte:02X}"))
        }
        BundleIdRefusal::EmptyLabel => text::msg::manifest_bundle_id_empty_label(),
        BundleIdRefusal::LabelStartsWithDigit => {
            text::msg::manifest_bundle_id_label_starts_with_digit()
        }
        BundleIdRefusal::OneLabel => text::msg::manifest_bundle_id_one_label(),
        BundleIdRefusal::ReservedWord { word } => text::msg::manifest_bundle_id_reserved_word(word),
        BundleIdRefusal::JavaPlatformPackage => {
            text::msg::manifest_bundle_id_java_platform(&JAVA_PLATFORM_LABEL)
        }
        BundleIdRefusal::StoreReserved { prefix } => match prefix.owner() {
            ReservedBy::AppStore => text::msg::manifest_bundle_id_reserved_app_store(
                &prefix.spelled(),
                &BUNDLE_ID_EXAMPLE,
            ),
            ReservedBy::GooglePlay => text::msg::manifest_bundle_id_reserved_google_play(
                &prefix.spelled(),
                &BUNDLE_ID_EXAMPLE,
            ),
        },
    };
    let grammar = text::msg::manifest_bundle_id_grammar(&BUNDLE_ID_EXAMPLE, &MAX_BUNDLE_ID_LEN);
    text::msg::manifest_bundle_id_refused(&reason, &grammar)
}

/// The manifest refusal for an `icon` that [`pwa_icon::parse`] turned away, one catalog message per refusal.
///
/// The icon path is author text, so it renders through `{:?}` (escaped).
fn icon_refusal(raw: &str, refusal: &PwaIconRefusal) -> text::Message {
    let icon = format!("{raw:?}");
    match refusal {
        PwaIconRefusal::Unreadable(error) => {
            text::msg::manifest_icon_unreadable(&icon, &error.to_string())
        }
        PwaIconRefusal::TooLarge => {
            text::msg::manifest_icon_too_large(&icon, &pwa_icon::ICON_READ_CAP)
        }
        PwaIconRefusal::NotPng => text::msg::manifest_icon_not_png(&icon),
        PwaIconRefusal::TruncatedHeader => text::msg::manifest_icon_truncated_header(&icon),
        PwaIconRefusal::ZeroSide => text::msg::manifest_icon_zero_side(&icon),
        PwaIconRefusal::NotSquare { width, height } => {
            text::msg::manifest_icon_not_square(&icon, width, height)
        }
        PwaIconRefusal::TooSmall { side } => {
            text::msg::manifest_icon_too_small(&icon, side, &pwa_icon::MIN_ICON_SIDE)
        }
    }
}

/// One field of the `delivery` record.
#[derive(Clone, Copy)]
enum DeliveryField {
    /// `ships`: the deliveries `ipe release` produces.
    Ships,
    /// `desktop`: the desktop host section.
    Desktop,
    /// `mobile`: the mobile host section.
    Mobile,
    /// `browser`: the browser host section.
    Browser,
    /// `servers`: the origins a client bundle may reach.
    Servers,
    /// `frameOrigins`: the origins a served page may frame.
    FrameOrigins,
}

/// The `delivery` fields [`Reader::read_delivery`] accepts, by name.
///
/// The reader dispatches only through this table, so its accepted names are
/// exactly these; a unit test pins them to the `Delivery` schema.
const DELIVERY_FIELDS: [(&str, DeliveryField); 6] = [
    ("ships", DeliveryField::Ships),
    ("desktop", DeliveryField::Desktop),
    ("mobile", DeliveryField::Mobile),
    ("browser", DeliveryField::Browser),
    ("servers", DeliveryField::Servers),
    ("frameOrigins", DeliveryField::FrameOrigins),
];

/// One field of the `capabilities` record.
#[derive(Clone, Copy)]
enum CapabilitiesField {
    /// `declares`: the capabilities the package says it uses.
    Declares,
    /// `accepts`: the grants made ahead of `ipe release`.
    Accepts,
    /// `acceptsControl`: the control models a program may run under.
    AcceptsControl,
}

/// The `capabilities` fields [`Reader::read_capabilities_record`] accepts, by name.
///
/// The reader dispatches only through this table, so its accepted names are
/// exactly these; a unit test pins them to the `Capabilities` schema.
const CAPABILITIES_FIELDS: [(&str, CapabilitiesField); 3] = [
    ("declares", CapabilitiesField::Declares),
    ("accepts", CapabilitiesField::Accepts),
    ("acceptsControl", CapabilitiesField::AcceptsControl),
];

/// The control-model constructors `acceptsControl` accepts, by name; a unit test
/// pins them to the `ControlModel` schema.
const CONTROL_MODEL_CTORS: [(&str, crate::delivery::ControlModel); 2] = [
    ("Tea", crate::delivery::ControlModel::Tea),
    ("Direct", crate::delivery::ControlModel::Direct),
];

/// The accepted `delivery` field names, quoted, as one English list.
fn delivery_field_names() -> String {
    quoted_list(DELIVERY_FIELDS.iter().map(|(known, _)| *known))
}

/// `names`, each quoted, as one English list.
fn quoted_list(names: impl Iterator<Item = &'static str>) -> String {
    let quoted: Vec<String> = names.map(|known| format!("`{known}`")).collect();
    match quoted.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{}, or {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// One field of the `delivery.browser` record.
#[derive(Clone, Copy)]
enum BrowserField {
    /// `basePath`: the URL path a `web client` bundle is served at.
    BasePath,
    /// `installable`: whether a `web served` app offers browser install.
    Installable,
}

/// The `delivery.browser` fields [`Reader::read_browser`] accepts, by name.
///
/// The reader dispatches only through this table, so its accepted names are
/// exactly these; a unit test pins them to the `BrowserConfig` schema.
const BROWSER_FIELDS: [(&str, BrowserField); 2] = [
    ("basePath", BrowserField::BasePath),
    ("installable", BrowserField::Installable),
];

/// `installable = True` as the manifest wrote it, at the field's span.
#[derive(Clone, Copy)]
struct InstallRequest {
    span: Span,
}

/// The top-level `icon` path as the manifest wrote it, at its value's span.
struct IconField {
    raw: String,
    span: Span,
}

/// A `package.ipe:LINE:COL: <reason>` [`CliError::ProjectRefused`] for `span` in `src`.
///
/// Line and column are 1-based; an out-of-range offset degrades to `1:1`.
fn located_refusal(src: &str, manifest_path: &Path, span: Span, reason: &str) -> CliError {
    let (line, col) = line_col(src, span.lo);
    CliError::ProjectRefused(text::msg::located_refusal(
        &manifest_path.display(),
        &line,
        &col,
        &reason,
    ))
}

/// The reason a manifest name `field` refuses `raw` for `why`.
///
/// The value is shown as one inert token: control characters and line breaks
/// escaped as in [`str::escape_debug`], a backtick escaped so the value cannot
/// close the code span it is shown in, and the result terminal-sanitised. A
/// too-long value is not shown at all.
fn name_refusal(field: &str, raw: &str, why: NameRefusal, reason: &text::Message) -> String {
    match why {
        NameRefusal::TooLong => text::msg::manifest_name_refused_unshown(&field, reason),
        NameRefusal::Empty
        | NameRefusal::BadStart
        | NameRefusal::BadChar
        | NameRefusal::DoubledDash
        | NameRefusal::TrailingDash => {
            let shown = raw.escape_debug().to_string().replace('`', "\\`");
            text::msg::manifest_name_refused(
                &field,
                &crate::style::TerminalSafe::sanitize(&shown),
                reason,
            )
        }
    }
    .to_string()
}

/// The located text of a refused `delivery.servers` entry.
///
/// The entry is shown through its `Debug` escape, which renders every control
/// and non-ASCII byte visibly; a too-long entry is not shown at all.
fn server_origin_refusal(raw: &str, refusal: ServerOriginRefusal) -> String {
    match refusal {
        ServerOriginRefusal::TooLong { .. } => {
            format!("a `delivery.servers` entry is refused: {refusal}")
        }
        _ => format!("`delivery.servers` entry {raw:?} is refused: {refusal}"),
    }
}

/// The refusal of `delivery.frameOrigins` entry `raw`; a too-long entry is
/// not echoed.
fn frame_origin_refusal(raw: &str, refusal: FrameOriginRefusal) -> String {
    match refusal {
        FrameOriginRefusal::TooLong { .. }
        | FrameOriginRefusal::Https(ServerOriginRefusal::TooLong { .. }) => {
            format!("a `delivery.frameOrigins` entry is refused: {refusal}")
        }
        _ => format!("`delivery.frameOrigins` entry {raw:?} is refused: {refusal}"),
    }
}

/// The shell a declared delivery runs in, or `None` for one a web server
/// serves or a binary.
const fn shell_of(entry: ShipEntry) -> Option<&'static str> {
    match entry {
        ShipEntry::Desktop | ShipEntry::ClientDesktop => Some("desktop"),
        ShipEntry::ClientAndroid => Some("Android"),
        ShipEntry::ClientIos => Some("iOS"),
        ShipEntry::Binary(_) | ShipEntry::Client => None,
    }
}

/// Borrowed context every walk step shares: the interner to resolve [`Symbol`]s
/// to their text, the source (for `line:col` rendering), and the manifest path
/// (for diagnostic prefixes).
struct Reader<'a> {
    interner: &'a Interner,
    src: &'a str,
    manifest_path: &'a Path,
}

/// The fields accumulated while reading the record, before assembly into a
/// [`ProjectManifest`]. Every field defaults to the same absent-section default
/// the manifest schema documents, so a minimal `{ name = "x" }` yields the same
/// struct a fully-specified record with defaulted sections would.
#[derive(Default)]
struct ManifestFields {
    name: Option<PackageName>,
    version: Option<semver::Version>,
    src_rel: Option<String>,
    icon: Option<IconField>,
    install_request: Option<InstallRequest>,
    driver: Option<ipe_backend_rust::DbDriver>,
    static_build: Option<bool>,
    target: Option<String>,
    allocator: Option<crate::build_plan::AllocatorChoice>,
    c_free: Option<bool>,
    dependencies: crate::project::DeclaredDeps,
    rust_dependencies: BTreeMap<ipe_ffi::driver::CrateName, RustDepSpec>,
    capabilities: BTreeSet<Capability>,
    capabilities_accept: BTreeSet<Capability>,
    control_models_accept: BTreeSet<crate::delivery::ControlModel>,
    wasm: WasmConfig,
    rust_wrapper: Option<ipe_ffi::wrapper::WrapperManifest>,
    programs: Vec<crate::project::Program>,
    exposed_modules: Vec<String>,
    delivery: DeliveryConfig,
}

impl ManifestFields {
    /// Assemble the accumulated fields into a [`ProjectManifest`], applying the
    /// remaining whole-manifest validations: `name` is required, a `sourceRoot`
    /// other than `src` is refused before any path is looked at, the
    /// source-root directory must exist, and an install request carries an
    /// icon proven fit for install.
    ///
    /// `src` and `manifest_path` locate a refusal of the install request.
    fn into_manifest(
        mut self,
        root: &Path,
        src: &str,
        manifest_path: &Path,
    ) -> Result<ProjectManifest, CliError> {
        let name = self.name.ok_or(CliError::ProjectRefused(
            text::msg::package_manifest_name_required(),
        ))?;
        if self
            .src_rel
            .as_deref()
            .is_some_and(|spelled| spelled != DEFAULT_SOURCE_ROOT)
        {
            return Err(CliError::ProjectRefused(
                text::msg::package_manifest_source_root_removed(),
            ));
        }
        let src_rel_raw = self.src_rel.as_deref().unwrap_or(DEFAULT_SOURCE_ROOT);
        let src_root_contained = crate::contained_path::ContainedRelPath::parse(root, src_rel_raw)
            .map_err(|reason| CliError::PathEscape {
                raw: src_rel_raw.to_owned(),
                reason,
            })?;
        let src_root = src_root_contained.resolved().to_path_buf();
        if !src_root.is_dir() {
            return Err(CliError::ProjectRefused(
                text::msg::package_manifest_src_root_missing(),
            ));
        }
        // The icon is an optional project-relative path resolved (and contained)
        // at parse time, so a packager consumes a validated path and can never be
        // handed one that escapes the project root.
        let icon = self
            .icon
            .map(
                |field| match crate::contained_path::ContainedRelPath::parse(root, &field.raw) {
                    Ok(contained) => Ok((contained.resolved().to_path_buf(), field)),
                    Err(reason) => Err(CliError::PathEscape {
                        raw: field.raw,
                        reason,
                    }),
                },
            )
            .transpose()?;
        // The install offer is decided here, where the icon is resolved, so
        // `installable` never travels past the manifest as a bare flag.
        self.delivery.browser.install = match (self.install_request, &icon) {
            (None, _) => Install::Off,
            (Some(request), None) => {
                return Err(located_refusal(
                    src,
                    manifest_path,
                    request.span,
                    &text::msg::manifest_installable_without_icon(),
                ));
            }
            (Some(_), Some((path, field))) => {
                Install::On(pwa_icon::parse(root, path).map_err(|refusal| {
                    located_refusal(
                        src,
                        manifest_path,
                        field.span,
                        &icon_refusal(&field.raw, &refusal),
                    )
                })?)
            }
        };
        let icon = icon.map(|(path, _)| path);
        Ok(ProjectManifest {
            name,
            version: self.version,
            root: root.to_path_buf(),
            src_root,
            icon,
            driver: self.driver.unwrap_or(crate::project::UNDECLARED_DB_DRIVER),
            static_request: crate::build_plan::StaticRequestLayer {
                static_build: self.static_build,
                target: self.target,
                allocator: self.allocator,
                c_free: self.c_free,
            },
            wasm: self.wasm,
            dependencies: self.dependencies,
            rust_ffi: RustFfi {
                dependencies: self.rust_dependencies,
                wrapper: self.rust_wrapper,
            },
            capabilities: self.capabilities,
            capabilities_accept: self.capabilities_accept,
            control_models_accept: self.control_models_accept,
            programs: self.programs,
            exposed_modules: self.exposed_modules,
            delivery: self.delivery,
        })
    }
}

impl Reader<'_> {
    /// Resolve a [`Symbol`] to its interned text, or `""` when it is somehow
    /// unresolvable (never expected for a symbol the parser produced; the empty
    /// string simply fails every blessed-name match, so an unresolvable name is
    /// rejected rather than matched).
    fn text(&self, sym: ipe_intern::Symbol) -> &str {
        self.interner.resolve(sym).unwrap_or("")
    }

    /// Render a `package.ipe:LINE:COL: <reason>` [`CliError::ProjectRefused`] for the
    /// offending `span`. Line/column are 1-based, computed from the byte offset
    /// against the source; an out-of-range offset degrades to `1:1` rather than
    /// panicking (totality).
    fn reject(&self, span: Span, reason: &str) -> CliError {
        located_refusal(self.src, self.manifest_path, span, reason)
    }

    /// Walk a whole parsed module into the accumulated [`ManifestFields`],
    /// enforcing the module-shape rules: only the schema import (ignored),
    /// exactly one top-level `package` value binding with no parameters, and no
    /// other declarations.
    fn read_module(&self, module: &Module) -> Result<ManifestFields, CliError> {
        for import in &module.imports {
            let name = self.import_module_name(import);
            if name != SCHEMA_MODULE {
                return Err(self.reject(
                    import.name.span,
                    &format!(
                        "a package.ipe may import only `{SCHEMA_MODULE}` (the manifest schema) — \
                         the manifest is read before dependencies are resolved, so no other module \
                         can be imported"
                    ),
                ));
            }
        }
        if let Some(union) = module.unions.first() {
            return Err(self.reject(
                union.value.name.span,
                "a package.ipe declares only the `package` value — a `type` declaration is not \
                 allowed",
            ));
        }
        if let Some(alias) = module.aliases.first() {
            return Err(self.reject(
                alias.value.name.span,
                "a package.ipe declares only the `package` value — a `type alias` declaration is \
                 not allowed",
            ));
        }

        let mut package_value: Option<&Located<ipe_syntax::Value>> = None;
        for value in &module.values {
            let vname = self.text(value.value.name.value);
            if vname == "package" {
                if package_value.is_some() {
                    return Err(self.reject(
                        value.value.name.span,
                        "a package.ipe declares the `package` value exactly once",
                    ));
                }
                package_value = Some(value);
            } else {
                return Err(self.reject(
                    value.value.name.span,
                    "a package.ipe declares only the `package` value — an extra top-level binding \
                     is not allowed",
                ));
            }
        }

        let package = package_value.ok_or(CliError::ProjectRefused(
            text::msg::package_manifest_no_package_binding(),
        ))?;
        if !package.value.patterns.is_empty() {
            return Err(self.reject(
                package.value.name.span,
                "`package` must be a value binding, not a function — it takes no parameters",
            ));
        }

        self.read_package_record(&package.value.body)
    }

    /// The dotted module name of an import (`Ipe.Package` → `"Ipe.Package"`),
    /// joining its segments.
    fn import_module_name(&self, import: &ipe_syntax::Import) -> String {
        import
            .name
            .value
            .iter()
            .map(|seg| self.text(*seg))
            .collect::<Vec<_>>()
            .join(".")
    }

    /// Read the top-level `package = { … }` record into the accumulated fields,
    /// dispatching each field by name. An unknown field is a named rejection.
    fn read_package_record(&self, body: &Expr) -> Result<ManifestFields, CliError> {
        let record = self.expect_record(body)?;
        let mut fields = ManifestFields::default();
        let mut delivery_span = None;
        for (fname, value) in record {
            match self.text(fname.value) {
                "name" => fields.name = Some(self.read_package_name(value)?),
                "version" => {
                    let raw = self.expect_string(value)?;
                    let version = semver::Version::parse(&raw).map_err(|e| {
                        self.reject(
                            value.span,
                            &format!("`version` {raw:?} is not valid semver: {e}"),
                        )
                    })?;
                    fields.version = Some(version);
                }
                "sourceRoot" => fields.src_rel = Some(self.expect_string(value)?),
                "icon" => {
                    fields.icon = Some(IconField {
                        raw: self.expect_string(value)?,
                        span: value.span,
                    });
                }
                "dependencies" => fields.dependencies = self.read_dependencies(value)?,
                "rustDependencies" => {
                    fields.rust_dependencies = self.read_rust_dependencies(value)?;
                }
                "capabilities" => self.read_capabilities_record(value, &mut fields)?,
                "exposedModules" => fields.exposed_modules = self.read_exposed_modules(value)?,
                "programs" => fields.programs = self.read_programs(value)?,
                "wasm" => fields.wasm = self.read_wasm(value)?,
                "wrapper" => fields.rust_wrapper = self.read_wrapper(value)?,
                "build" => self.read_build_record(value, &mut fields)?,
                "delivery" => {
                    (fields.delivery, fields.install_request) = self.read_delivery(value)?;
                    delivery_span = Some(value.span);
                }
                other => {
                    return Err(self.reject(
                        fname.span,
                        &format!(
                            "`{other}` is not a package field — expected one of name, version, \
                             sourceRoot, icon, dependencies, rustDependencies, capabilities, \
                             exposedModules, programs, wasm, wrapper, build, delivery"
                        ),
                    ));
                }
            }
        }
        let accepts_push = fields
            .capabilities_accept
            .contains(&Capability::JsPort(WebCapability::Push));
        if let (Some(span), Some(_), false) = (
            delivery_span,
            fields.delivery.mobile.push.as_ref(),
            accepts_push,
        ) {
            return Err(self.reject(
                span,
                "`delivery.mobile.push` is set, but `capabilities.accepts` lists no `JsPort Push` — \
                 push identifiers configure a capability the project accepts. Add \
                 `JsPort Push` to `accepts`, or remove `delivery.mobile.push`.",
            ));
        }
        Ok(fields)
    }

    /// Read the `capabilities = { declares = [ … ], accepts = [ … ] }` record.
    fn read_capabilities_record(
        &self,
        expr: &Expr,
        fields: &mut ManifestFields,
    ) -> Result<(), CliError> {
        for (fname, value) in self.expect_record(expr)? {
            let name = self.text(fname.value);
            let Some((_, field)) = CAPABILITIES_FIELDS.iter().find(|(known, _)| *known == name)
            else {
                let expected = quoted_list(CAPABILITIES_FIELDS.iter().map(|(known, _)| *known));
                return Err(self.reject(
                    fname.span,
                    &format!("`{name}` is not a capabilities field — expected {expected}"),
                ));
            };
            match field {
                CapabilitiesField::Declares => {
                    fields.capabilities = self.read_capability_set(value)?;
                }
                CapabilitiesField::Accepts => {
                    fields.capabilities_accept = self.read_capability_set(value)?;
                }
                CapabilitiesField::AcceptsControl => {
                    fields.control_models_accept = self.read_control_model_set(value)?;
                }
            }
        }
        Ok(())
    }

    /// Read the `build = { database = …, static = …, … }` record into the
    /// static-request / driver fields.
    fn read_build_record(&self, expr: &Expr, fields: &mut ManifestFields) -> Result<(), CliError> {
        for (fname, value) in self.expect_record(expr)? {
            match self.text(fname.value) {
                "database" => fields.driver = Some(self.read_database(value)?),
                "static" => fields.static_build = Some(self.expect_bool(value)?),
                "target" => fields.target = self.read_target(value)?,
                "allocator" => fields.allocator = Some(self.read_allocator(value)?),
                "cFree" => fields.c_free = Some(self.expect_bool(value)?),
                other => {
                    return Err(self.reject(
                        fname.span,
                        &format!(
                            "`{other}` is not a build field — expected one of database, static, \
                             target, allocator, cFree"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    // ── shared record primitives (reused by the FFI foreign-record reader) ────

    /// Require `expr` to be a record literal `{ … }`, returning its
    /// `(field-name, value)` pairs, each name once. Any other shape is rejected
    /// — a manifest section is data, never a computed value — and so is a
    /// repeated field, which would otherwise let the last spelling silently
    /// win.
    fn expect_record<'e>(
        &self,
        expr: &'e Expr,
    ) -> Result<&'e [(Located<ipe_intern::Symbol>, Expr)], CliError> {
        match &expr.value {
            Expr_::Record(fields) => {
                let mut seen = BTreeSet::new();
                for (fname, _) in fields {
                    if !seen.insert(fname.value) {
                        return Err(self.reject(
                            fname.span,
                            &format!(
                                "`{}` is set twice in one record — a field is written once. \
                                 Remove the repeat.",
                                self.text(fname.value)
                            ),
                        ));
                    }
                }
                Ok(fields.as_slice())
            }
            _ => Err(self.reject(
                expr.span,
                "expected a record literal `{ … }` — a package.ipe section is written as a record \
                 of literals, never computed",
            )),
        }
    }

    /// Read a string-literal argument; reject anything computed.
    fn expect_string(&self, expr: &Expr) -> Result<String, CliError> {
        match &expr.value {
            Expr_::Str(s) => Ok(s.clone()),
            _ => Err(self.reject(
                expr.span,
                "expected a string literal — a package.ipe field may only be written as a \
                 literal, never computed",
            )),
        }
    }

    /// Read a boolean-literal field written as the constructor `True` / `False`.
    /// The parser surfaces `True`/`False` as a bare `VarLocal`; anything else is
    /// rejected.
    fn expect_bool(&self, expr: &Expr) -> Result<bool, CliError> {
        match self.ctor_name(expr) {
            Some("True") => Ok(true),
            Some("False") => Ok(false),
            _ => Err(self.reject(
                expr.span,
                "expected `True` or `False` — a package.ipe boolean setting is a literal",
            )),
        }
    }

    /// Read a list-literal argument, returning its element expressions; reject a
    /// non-list.
    fn expect_list<'e>(&self, expr: &'e Expr) -> Result<&'e [Expr], CliError> {
        match &expr.value {
            Expr_::List(items) => Ok(items.as_slice()),
            _ => Err(self.reject(expr.span, "expected a list literal `[ … ]`")),
        }
    }

    /// Read a `[ "a", "b", … ]` list of string literals.
    fn expect_string_list(&self, expr: &Expr) -> Result<Vec<String>, CliError> {
        self.expect_list(expr)?
            .iter()
            .map(|item| self.expect_string(item))
            .collect()
    }

    /// The unqualified constructor name a bare atom names, if it is one.
    ///
    /// A constructor written unqualified (`Sqlite`, `Web`, `Network` — brought
    /// in by `import Ipe.Package exposing (..)`) is a [`Expr_::VarLocal`]; one
    /// written qualified (`Package.Sqlite`) is a [`Expr_::VarQual`] whose name
    /// segment is returned. Anything else (a call, a literal, a lambda) is `None`.
    fn ctor_name<'e>(&'e self, expr: &Expr) -> Option<&'e str> {
        match &expr.value {
            Expr_::VarLocal(n) | Expr_::VarQual(_, n) => Some(self.text(*n)),
            _ => None,
        }
    }

    /// Require `expr` to be a bare nullary constructor, returning its name.
    /// `what` names the expected kind in the error.
    fn expect_ctor<'e>(&'e self, expr: &Expr, what: &str) -> Result<&'e str, CliError> {
        self.ctor_name(expr).ok_or_else(|| {
            self.reject(
                expr.span,
                &format!(
                    "expected {what} as a constructor, never a computed value or a local binding"
                ),
            )
        })
    }

    /// Require `expr` to be a constructor APPLIED to arguments (`Cross "…"`,
    /// `On { … }`, `Wrapper { … }`), returning `(ctor-name, args)`. A bare
    /// nullary constructor yields an empty argument slice.
    fn expect_ctor_app<'e>(
        &'e self,
        expr: &'e Expr,
        what: &str,
    ) -> Result<(&'e str, &'e [Expr]), CliError> {
        match &expr.value {
            Expr_::Call(callee, args) => {
                let name = self.ctor_name(callee).ok_or_else(|| {
                    self.reject(
                        callee.span,
                        &format!(
                            "expected {what} as a constructor applied to its argument, never a \
                             computed function"
                        ),
                    )
                })?;
                Ok((name, args.as_slice()))
            }
            Expr_::VarLocal(n) | Expr_::VarQual(_, n) => Ok((self.text(*n), &[])),
            _ => Err(self.reject(expr.span, &format!("expected {what} as a constructor"))),
        }
    }

    /// The `idx`-th argument of a constructor application, rejecting too few.
    fn nth_arg<'e>(
        &self,
        span: Span,
        ctor: &str,
        args: &'e [Expr],
        idx: usize,
    ) -> Result<&'e Expr, CliError> {
        args.get(idx)
            .ok_or_else(|| self.reject(span, &format!("`{ctor}` is missing argument #{}", idx + 1)))
    }

    // ── field readers ─────────────────────────────────────────────────────────

    /// Read the `build.database` field: `Sqlite` / `Postgres`.
    fn read_database(&self, expr: &Expr) -> Result<ipe_backend_rust::DbDriver, CliError> {
        match self.expect_ctor(expr, "a database driver")? {
            "Sqlite" => Ok(ipe_backend_rust::DbDriver::Sqlite),
            "Postgres" => Ok(ipe_backend_rust::DbDriver::Postgres),
            other => Err(self.reject(
                expr.span,
                &format!("`{other}` is not a database driver — use `Sqlite` or `Postgres`"),
            )),
        }
    }

    /// Read the `build.target` field: `HostTarget` (unset) or `Cross "<triple>"`
    /// (an explicit cross-compile triple, parsed at resolution into the closed
    /// target set).
    fn read_target(&self, expr: &Expr) -> Result<Option<String>, CliError> {
        let (ctor, args) = self.expect_ctor_app(expr, "a build target")?;
        match ctor {
            "HostTarget" => Ok(None),
            "Cross" => {
                let triple = self.expect_string(self.nth_arg(expr.span, ctor, args, 0)?)?;
                Ok(Some(triple))
            }
            other => Err(self.reject(
                expr.span,
                &format!(
                    "`{other}` is not a build target — use `HostTarget` or `Cross \"<triple>\"`"
                ),
            )),
        }
    }

    /// Read the `build.allocator` field, mapped to its
    /// [`crate::build_plan::AllocatorChoice`] wire name so the closed set stays
    /// the single source of truth.
    fn read_allocator(&self, expr: &Expr) -> Result<crate::build_plan::AllocatorChoice, CliError> {
        let wire = match self.expect_ctor(expr, "an allocator")? {
            "AutoAlloc" => "auto",
            "System" => "system",
            "Dlmalloc" => "dlmalloc",
            "Talc" => "talc",
            "Mimalloc" => "mimalloc",
            other => {
                return Err(self.reject(
                    expr.span,
                    &format!(
                        "`{other}` is not an allocator — use `System`, `Dlmalloc`, `Talc`, \
                         `Mimalloc`, or `AutoAlloc`"
                    ),
                ));
            }
        };
        crate::build_plan::AllocatorChoice::parse(wire)
            .map_err(|e| self.reject(expr.span, &format!("{e}")))
    }

    /// Read the `dependencies = [ … ]` list into the typed [`IpeDep`] map. Each
    /// element is a `dep` / `depGit` / `depGitRev` / `depPath` builder call — the
    /// four-builder shape mirrors the `IpeDep` sum, so a dependency is exactly one
    /// of index / git / path, never a bag of optional keys. A name declared twice
    /// is refused, never silently resolved to one of the entries.
    fn read_dependencies(&self, expr: &Expr) -> Result<crate::project::DeclaredDeps, CliError> {
        let mut deps = crate::project::DeclaredDeps::default();
        for item in self.expect_list(expr)? {
            let (name, dep) = self.read_one_dep(item)?;
            deps.declare(name, dep).map_err(|name| {
                self.reject(item.span, &text::msg::duplicate_dependency(&name.as_str()))
            })?;
        }
        Ok(deps)
    }

    /// Read a dependency builder's name argument into a [`PackageName`].
    ///
    /// [`PackageName`]: crate::package_name::PackageName
    fn read_dep_name(
        &self,
        expr: &Expr,
        builder: &str,
        args: &[Expr],
    ) -> Result<crate::package_name::PackageName, CliError> {
        let arg = self.nth_arg(expr.span, builder, args, 0)?;
        let raw = self.expect_string(arg)?;
        crate::package_name::PackageName::parse(&raw)
            .map_err(|refusal| self.reject(arg.span, &format!("{refusal}")))
    }

    /// Read the package `name` field into a [`PackageName`], refused at the
    /// value when it is outside the name grammar.
    fn read_package_name(&self, value: &Expr) -> Result<PackageName, CliError> {
        let raw = self.expect_string(value)?;
        PackageName::judged(&raw).map_err(|why| {
            self.reject(
                value.span,
                &name_refusal("name", &raw, why, &why.package_reason()),
            )
        })
    }

    /// Read a program's `name` field into a [`ProgramName`], refused at the
    /// value when it is outside the name grammar.
    fn read_program_name(&self, value: &Expr) -> Result<ProgramName, CliError> {
        let raw = self.expect_string(value)?;
        ProgramName::parse(&raw).map_err(|why| {
            self.reject(
                value.span,
                &name_refusal(
                    "programs[].name",
                    &raw,
                    why,
                    &ProgramName::refusal_reason(why),
                ),
            )
        })
    }

    /// Read one dependency builder call into its `(name, IpeDep)`.
    fn read_one_dep(
        &self,
        expr: &Expr,
    ) -> Result<(crate::package_name::PackageName, IpeDep), CliError> {
        let (builder, args) = self.expect_ctor_app(expr, "a dependency builder")?;
        match builder {
            "dep" => {
                let name = self.read_dep_name(expr, builder, args)?;
                let raw = self.expect_string(self.nth_arg(expr.span, builder, args, 1)?)?;
                let req = raw.parse::<semver::VersionReq>().map_err(|e| {
                    self.reject(
                        expr.span,
                        &format!(
                            "dependency `{}` version requirement {raw:?} is not valid: {e}",
                            name.as_str()
                        ),
                    )
                })?;
                Ok((name, IpeDep::Index(req)))
            }
            "depGit" => {
                let name = self.read_dep_name(expr, builder, args)?;
                let url = self.expect_string(self.nth_arg(expr.span, builder, args, 1)?)?;
                Ok((name, IpeDep::Git { url, rev: None }))
            }
            "depGitRev" => {
                let name = self.read_dep_name(expr, builder, args)?;
                let url = self.expect_string(self.nth_arg(expr.span, builder, args, 1)?)?;
                let rev = self.expect_string(self.nth_arg(expr.span, builder, args, 2)?)?;
                Ok((
                    name,
                    IpeDep::Git {
                        url,
                        rev: Some(rev),
                    },
                ))
            }
            "depPath" => {
                let name = self.read_dep_name(expr, builder, args)?;
                let arg = self.nth_arg(expr.span, builder, args, 1)?;
                let raw = self.expect_string(arg)?;
                let path = crate::dep_path::DepPath::parse(&name, &raw)
                    .map_err(|refusal| self.reject(arg.span, &refusal.message(&name, &raw)))?;
                Ok((name, IpeDep::Path(path)))
            }
            other => Err(self.reject(
                expr.span,
                &format!(
                    "`{other}` is not a dependency builder — use `dep`, `depGit`, `depGitRev`, or \
                     `depPath`"
                ),
            )),
        }
    }

    /// Read the `rustDependencies = [ … ]` list into the typed crate map.
    ///
    /// Each element is a `rustDep name version` or `rustDepWith name version
    /// [ features ]` builder call; a crate listed twice is refused, under any
    /// spelling crates.io resolves to the same crate.
    fn read_rust_dependencies(
        &self,
        expr: &Expr,
    ) -> Result<BTreeMap<ipe_ffi::driver::CrateName, RustDepSpec>, CliError> {
        let mut deps = BTreeMap::new();
        let mut registry_names = BTreeSet::new();
        for item in self.expect_list(expr)? {
            let (name, dep) = self.read_one_rust_dep(item)?;
            if !registry_names.insert(crate_registry_identity(&name)) {
                return Err(
                    self.reject(item.span, &text::msg::duplicate_dependency(&name.as_str()))
                );
            }
            deps.insert(name, dep);
        }
        Ok(deps)
    }

    /// Read one rust dependency: `rustDep name version` (no features) or
    /// `rustDepWith name version [ features ]`.
    ///
    /// The crate name, the version pin and every feature pass their inspector
    /// gates here, so a malformed spelling is a manifest refusal.
    fn read_one_rust_dep(
        &self,
        expr: &Expr,
    ) -> Result<(ipe_ffi::driver::CrateName, RustDepSpec), CliError> {
        let (builder, args) = self.expect_ctor_app(expr, "a rust-dependency builder")?;
        let with_features = match builder {
            "rustDep" => false,
            "rustDepWith" => true,
            other => {
                return Err(self.reject(
                    expr.span,
                    &format!(
                        "`{other}` is not a rust-dependency builder — use `rustDep` or `rustDepWith`"
                    ),
                ));
            }
        };
        let name_arg = self.nth_arg(expr.span, builder, args, 0)?;
        let name = ipe_ffi::driver::CrateName::parse(&self.expect_string(name_arg)?)
            .map_err(|diag| self.reject(name_arg.span, &format!("{diag}")))?;
        let pin_arg = self.nth_arg(expr.span, builder, args, 1)?;
        let raw_pin = self.expect_string(pin_arg)?;
        let pin = match raw_pin.trim() {
            "" | "*" => None,
            pinned => Some(
                ipe_ffi::driver::VersionPin::parse(pinned)
                    .map_err(|diag| self.reject(pin_arg.span, &format!("{diag}")))?,
            ),
        };
        let features = if with_features {
            let list = self.nth_arg(expr.span, builder, args, 2)?;
            self.expect_list(list)?
                .iter()
                .map(|item| {
                    ipe_ffi::pkginfo::FeatureName::parse(&self.expect_string(item)?)
                        .map_err(|defect| self.reject(item.span, &format!("{defect}")))
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        Ok((name, RustDepSpec { pin, features }))
    }

    /// Read the `wrapper` field: `NoWrapper` (none) or `Wrapper { path, expose,
    /// capabilities }`.
    ///
    /// A present wrapper is validated through the SAME
    /// [`ipe_ffi::wrapper::WrapperManifest::parse`] gate the rest of the CLI
    /// uses: the wrapper path is package-jailed and every declared capability is
    /// checked against the closed vocabulary. The parsed manifest is kept.
    fn read_wrapper(
        &self,
        expr: &Expr,
    ) -> Result<Option<ipe_ffi::wrapper::WrapperManifest>, CliError> {
        let (ctor, args) = self.expect_ctor_app(expr, "a wrapper spec")?;
        match ctor {
            "NoWrapper" => Ok(None),
            "Wrapper" => {
                let options = self.nth_arg(expr.span, ctor, args, 0)?;
                let (path, expose, capabilities) = self.read_wrapper_options(options)?;
                ipe_ffi::wrapper::WrapperManifest::parse(&path, &expose, &capabilities)
                    .map(Some)
                    .map_err(|diag| self.reject(options.span, &format!("wrapper rejected: {diag}")))
            }
            other => Err(self.reject(
                expr.span,
                &format!("`{other}` is not a wrapper spec — use `NoWrapper` or `Wrapper {{ … }}`"),
            )),
        }
    }

    /// Read a `Wrapper { path, expose, capabilities }` options record into its
    /// `(path, expose-names, capability-wire-names)`. `path` is required; the two
    /// lists default to empty.
    fn read_wrapper_options(
        &self,
        expr: &Expr,
    ) -> Result<(String, Vec<String>, Vec<String>), CliError> {
        let mut path: Option<String> = None;
        let mut expose: Vec<String> = Vec::new();
        let mut capabilities: Vec<String> = Vec::new();
        for (fname, value) in self.expect_record(expr)? {
            match self.text(fname.value) {
                "path" => path = Some(self.expect_string(value)?),
                "expose" => expose = self.expect_string_list(value)?,
                "capabilities" => capabilities = self.read_capability_wire_names(value)?,
                other => {
                    return Err(self.reject(
                        fname.span,
                        &format!(
                            "`{other}` is not a wrapper field — expected `path`, `expose`, or \
                             `capabilities`"
                        ),
                    ));
                }
            }
        }
        let path = path.ok_or_else(|| {
            self.reject(expr.span, "a wrapper must set `path = \"<local path>\"`")
        })?;
        Ok((path, expose, capabilities))
    }

    /// Read the `delivery = { desktop = { … }, mobile = { … }, browser = { … } }`
    /// record. All three sub-sections default to their [`Default`] values when
    /// omitted; the toolchain reads only the section matching the resolved target.
    fn read_delivery(
        &self,
        expr: &Expr,
    ) -> Result<(DeliveryConfig, Option<InstallRequest>), CliError> {
        let mut config = DeliveryConfig::default();
        let mut install_request = None;
        let mut frames_span = None;
        for (fname, value) in self.expect_record(expr)? {
            let name = self.text(fname.value);
            let Some((_, field)) = DELIVERY_FIELDS.iter().find(|(known, _)| *known == name) else {
                return Err(self.reject(
                    fname.span,
                    &format!(
                        "`{name}` is not a delivery field — expected {}",
                        delivery_field_names()
                    ),
                ));
            };
            match field {
                DeliveryField::Ships => config.set_ships(self.read_ships(value)?),
                DeliveryField::Desktop => config.desktop = self.read_desktop(value)?,
                DeliveryField::Mobile => config.mobile = self.read_mobile(value)?,
                DeliveryField::Browser => {
                    (config.browser, install_request) = self.read_browser(value)?;
                }
                DeliveryField::Servers => config.servers = self.read_servers(value)?,
                DeliveryField::FrameOrigins => {
                    config.frame_origins = self.read_frame_origins(value)?;
                    frames_span = Some(value.span);
                }
            }
        }
        if let Some(span) = frames_span
            && !config.frame_origins.is_empty()
            && let Some(shell) = config.ships_for_render().iter().copied().find_map(shell_of)
        {
            return Err(self.reject(
                span,
                &format!(
                    "`delivery.frameOrigins` is for served web pages only, but `ships` names a \
                     {shell} shell — remove the shell from `ships` or the `frameOrigins` field"
                ),
            ));
        }
        Ok((config, install_request))
    }

    /// Read the `delivery.ships = [ … ]` list into the typed [`ShipEntry`]
    /// vector: which deliveries the project releases. Each element is one of the
    /// closed ship builder vocabulary; an unknown or retired builder, a
    /// duplicate, or an empty list is a read-time rejection, so the resolved set is non-empty and
    /// duplicate-free by parse.
    fn read_ships(&self, expr: &Expr) -> Result<Vec<ShipEntry>, CliError> {
        let items = self.expect_list(expr)?;
        if items.is_empty() {
            return Err(self.reject(
                expr.span,
                "`ships` is empty — a project that ships nothing has no release. Omit the \
                 `ships` field entirely for the default single delivery, or list at least one \
                 entry.",
            ));
        }
        let mut ships: Vec<ShipEntry> = Vec::with_capacity(items.len());
        for item in items {
            let entry = self.read_one_ship(item)?;
            if ships.contains(&entry) {
                return Err(self.reject(
                    item.span,
                    "duplicate `ships` entry — a delivery is shipped once. Remove the repeat.",
                ));
            }
            ships.push(entry);
        }
        Ok(ships)
    }

    /// Read one `ships` builder into its [`ShipEntry`]. `crossBinary` carries a
    /// target triple parsed against the build-plan layer's supported set (one
    /// source), so an unsupported triple is a `package.ipe:LINE:COL` rejection.
    fn read_one_ship(&self, expr: &Expr) -> Result<ShipEntry, CliError> {
        let (builder, args) = self.expect_ctor_app(expr, "a ship builder")?;
        match builder {
            "crossBinary" => {
                let raw = self.expect_string(self.nth_arg(expr.span, builder, args, 0)?)?;
                let triple = StaticTriple::parse(&raw).ok_or_else(|| {
                    self.reject(
                        expr.span,
                        &format!(
                            "`crossBinary` target {raw:?} is not a supported triple — use one of \
                             {}",
                            StaticTriple::SUPPORTED.join(", ")
                        ),
                    )
                })?;
                Ok(ShipEntry::Binary(BinaryTarget::Cross(triple)))
            }
            other => {
                if let Some(entry) = ShipEntry::BUILDERS
                    .into_iter()
                    .find(|entry| entry.builder_word() == other)
                {
                    return Ok(entry);
                }
                if let Some(now) = ShipEntry::retired_builder(other) {
                    let retired = RetiredShipBuilder {
                        got: other.to_owned(),
                        now,
                    };
                    return Err(self.reject(expr.span, &retired.to_string()));
                }
                let known = ShipEntry::BUILDERS
                    .into_iter()
                    .map(|entry| format!("`{}`", entry.builder_word()))
                    .chain(std::iter::once("`crossBinary \"<triple>\"`".to_owned()))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(self.reject(
                    expr.span,
                    &format!("`{other}` is not a ship builder — use one of {known}"),
                ))
            }
        }
    }

    /// Read `delivery.servers = [ "https://…", … ]`: each entry parses once into
    /// a [`ServerOrigin`], and the list into [`ServerOrigins`].
    ///
    /// A refused entry, a repeated one, or a list past [`MAX_SERVER_ORIGINS`] is
    /// a located rejection; an empty list is an offline bundle.
    fn read_servers(&self, expr: &Expr) -> Result<ServerOrigins, CliError> {
        let items = self.expect_list(expr)?;
        if items.len() > MAX_SERVER_ORIGINS {
            return Err(self.reject(
                expr.span,
                &format!(
                    "`delivery.servers` lists {} origins — a bundle names at most \
                     {MAX_SERVER_ORIGINS}",
                    items.len()
                ),
            ));
        }
        let mut origins: Vec<ServerOrigin> = Vec::with_capacity(items.len());
        for item in items {
            let raw = self.expect_string(item)?;
            let origin = ServerOrigin::parse(&raw)
                .map_err(|refusal| self.reject(item.span, &server_origin_refusal(&raw, refusal)))?;
            if origins.contains(&origin) {
                return Err(self.reject(
                    item.span,
                    &format!(
                        "`delivery.servers` lists {raw:?} twice — an origin is listed once. \
                         Remove the repeat."
                    ),
                ));
            }
            origins.push(origin);
        }
        ServerOrigins::new(origins).map_err(|refusal| self.reject(expr.span, &refusal.to_string()))
    }

    /// Read `delivery.frameOrigins = [ "https://…", … ]`: each entry parses
    /// once into a [`FrameOriginEntry`], and the list into
    /// [`FrameOriginEntries`].
    ///
    /// A refused entry, a repeated one, a list past [`MAX_FRAME_ORIGINS`] or
    /// one past the served header budget is a located rejection; an empty
    /// list trusts no frame.
    fn read_frame_origins(&self, expr: &Expr) -> Result<FrameOriginEntries, CliError> {
        let items = self.expect_list(expr)?;
        if items.len() > MAX_FRAME_ORIGINS {
            return Err(self.reject(
                expr.span,
                &format!(
                    "`delivery.frameOrigins` lists {} origins — a page trusts at most \
                     {MAX_FRAME_ORIGINS}",
                    items.len()
                ),
            ));
        }
        let mut entries: Vec<FrameOriginEntry> = Vec::with_capacity(items.len());
        for item in items {
            let raw = self.expect_string(item)?;
            let entry = FrameOriginEntry::parse(&raw)
                .map_err(|refusal| self.reject(item.span, &frame_origin_refusal(&raw, refusal)))?;
            if entries.contains(&entry) {
                return Err(self.reject(
                    item.span,
                    &format!(
                        "`delivery.frameOrigins` lists {raw:?} twice — an origin is listed once. \
                         Remove the repeat."
                    ),
                ));
            }
            entries.push(entry);
        }
        FrameOriginEntries::new(entries).map_err(|refusal| {
            self.reject(
                expr.span,
                &format!("`delivery.frameOrigins` is refused: {refusal}"),
            )
        })
    }

    /// Read `delivery.desktop = { title, width, height }`.
    fn read_desktop(&self, expr: &Expr) -> Result<DesktopDelivery, CliError> {
        let mut d = DesktopDelivery::default();
        for (fname, value) in self.expect_record(expr)? {
            match self.text(fname.value) {
                "title" => d.title = self.expect_string(value)?,
                "width" => d.width = self.expect_positive_int(value, "width")?,
                "height" => d.height = self.expect_positive_int(value, "height")?,
                other => {
                    return Err(self.reject(
                        fname.span,
                        &format!(
                            "`{other}` is not a desktop field — expected `title`, `width`, or \
                             `height`"
                        ),
                    ));
                }
            }
        }
        Ok(d)
    }

    /// Read `delivery.mobile = { bundleId, orientation, push }`.
    fn read_mobile(&self, expr: &Expr) -> Result<MobileDelivery, CliError> {
        let mut m = MobileDelivery::default();
        for (fname, value) in self.expect_record(expr)? {
            match self.text(fname.value) {
                "bundleId" => m.bundle_id = Some(self.bundle_id_field(value)?),
                "orientation" => m.orientation = self.read_orientation(value)?,
                "push" => m.push = Some(self.read_push(value)?),
                other => {
                    return Err(self.reject(
                        fname.span,
                        &format!(
                            "`{other}` is not a mobile field — expected `bundleId`, \
                             `orientation`, or `push`"
                        ),
                    ));
                }
            }
        }
        Ok(m)
    }

    /// Read `delivery.mobile.push = { apns, fcm }`; both fields are required.
    fn read_push(&self, expr: &Expr) -> Result<PushDelivery, CliError> {
        let mut apns = None;
        let mut fcm = None;
        for (fname, value) in self.expect_record(expr)? {
            match self.text(fname.value) {
                "apns" => apns = Some(self.read_apns(value)?),
                "fcm" => fcm = Some(self.read_fcm(value)?),
                other => {
                    return Err(self.reject(
                        fname.span,
                        &format!("`{other}` is not a push field — expected `apns` or `fcm`"),
                    ));
                }
            }
        }
        match (apns, fcm) {
            (Some(apns), Some(fcm)) => Ok(PushDelivery { apns, fcm }),
            (None, _) => Err(self.reject(
                expr.span,
                "`delivery.mobile.push` needs `apns = Development` or `apns = Production`",
            )),
            (Some(_), None) => Err(self.reject(
                expr.span,
                "`delivery.mobile.push` needs `fcm = { projectId, applicationId, apiKey, \
                 senderId }`",
            )),
        }
    }

    /// Read `delivery.mobile.push.apns`: `Development` / `Production`.
    fn read_apns(&self, expr: &Expr) -> Result<ApnsEnvironment, CliError> {
        match self.expect_ctor(expr, "an APNs environment")? {
            "Development" => Ok(ApnsEnvironment::Development),
            "Production" => Ok(ApnsEnvironment::Production),
            other => Err(self.reject(
                expr.span,
                &format!(
                    "`{other}` is not an APNs environment — use `Development` or `Production`"
                ),
            )),
        }
    }

    /// Read `delivery.mobile.push.fcm = { projectId, applicationId, apiKey,
    /// senderId }`; every field is required and parsed once.
    fn read_fcm(&self, expr: &Expr) -> Result<FcmIdentifiers, CliError> {
        let mut project_id = None;
        let mut application_id = None;
        let mut api_key = None;
        let mut sender_id = None;
        for (fname, value) in self.expect_record(expr)? {
            let key = self.text(fname.value);
            match key {
                "projectId" => {
                    project_id = Some(self.fcm_field(value, key, FcmProjectId::parse)?);
                }
                "applicationId" => {
                    application_id = Some(self.fcm_field(value, key, FcmApplicationId::parse)?);
                }
                "apiKey" => api_key = Some(self.fcm_field(value, key, FcmApiKey::parse)?),
                "senderId" => sender_id = Some(self.fcm_field(value, key, FcmSenderId::parse)?),
                other => {
                    return Err(self.reject(
                        fname.span,
                        &format!(
                            "`{other}` is not an fcm field — expected `projectId`, \
                             `applicationId`, `apiKey`, or `senderId`"
                        ),
                    ));
                }
            }
        }
        match (project_id, application_id, api_key, sender_id) {
            (Some(project_id), Some(application_id), Some(api_key), Some(sender_id)) => {
                Ok(FcmIdentifiers {
                    project_id,
                    application_id,
                    api_key,
                    sender_id,
                })
            }
            _ => Err(self.reject(
                expr.span,
                "`delivery.mobile.push.fcm` needs all of `projectId`, `applicationId`, \
                 `apiKey`, and `senderId`",
            )),
        }
    }

    /// Read one `delivery.mobile.push.fcm` string through its role's `parse`.
    fn fcm_field<T>(
        &self,
        value: &Expr,
        key: &str,
        parse: fn(&str) -> Result<T, FcmIdentifierRefusal>,
    ) -> Result<T, CliError> {
        let raw = self.expect_string(value)?;
        parse(&raw).map_err(|refusal| {
            self.reject(
                value.span,
                &format!("`delivery.mobile.push.fcm.{key}` is refused: {refusal}"),
            )
        })
    }

    /// Read `delivery.mobile.bundleId` through [`BundleId::parse`].
    ///
    /// The refusal names the grammar and never echoes the declared text.
    fn bundle_id_field(&self, value: &Expr) -> Result<BundleId, CliError> {
        let raw = self.expect_string(value)?;
        BundleId::parse(&raw)
            .map_err(|refusal| self.reject(value.span, &bundle_id_refusal(&refusal)))
    }

    /// Read `delivery.mobile.orientation`: `Portrait` / `Landscape` / `Any`.
    fn read_orientation(&self, expr: &Expr) -> Result<ScreenOrientation, CliError> {
        match self.expect_ctor(expr, "an orientation")? {
            "Portrait" => Ok(ScreenOrientation::Portrait),
            "Landscape" => Ok(ScreenOrientation::Landscape),
            "Any" => Ok(ScreenOrientation::Any),
            other => Err(self.reject(
                expr.span,
                &format!("`{other}` is not an orientation — use `Portrait`, `Landscape`, or `Any`"),
            )),
        }
    }

    /// Read `delivery.browser = { basePath, installable }`; `basePath` parses
    /// into a [`MountBase`], and an absent one is [`MountBase::root`].
    ///
    /// `installable = True` is returned as an [`InstallRequest`] at its span,
    /// for the finish step to pair with the resolved `icon`; `False` and an
    /// absent field are no request.
    fn read_browser(
        &self,
        expr: &Expr,
    ) -> Result<(BrowserDelivery, Option<InstallRequest>), CliError> {
        let mut b = BrowserDelivery::default();
        let mut install_request = None;
        for (fname, value) in self.expect_record(expr)? {
            let name = self.text(fname.value);
            let Some((_, field)) = BROWSER_FIELDS.iter().find(|(known, _)| *known == name) else {
                let expected = BROWSER_FIELDS
                    .iter()
                    .map(|(known, _)| format!("`{known}`"))
                    .collect::<Vec<_>>()
                    .join(" or ");
                return Err(self.reject(
                    fname.span,
                    &format!("`{name}` is not a browser field — expected {expected}"),
                ));
            };
            match field {
                BrowserField::BasePath => {
                    let raw = self.expect_string(value)?;
                    b.base = MountBase::parse(&raw).map_err(|refusal| {
                        self.reject(value.span, &base_path_refusal(&raw, &refusal))
                    })?;
                }
                BrowserField::Installable => {
                    install_request = self
                        .expect_bool(value)?
                        .then_some(InstallRequest { span: fname.span });
                }
            }
        }
        Ok((b, install_request))
    }

    /// Read a non-negative integer literal, used for pixel dimensions. Negative
    /// values (or non-integers) are a named parse error; `u32` is the type so
    /// zero is allowed (a zero-size window is unusual but not an initialisation
    /// failure — the OS will clamp it).
    fn expect_positive_int(&self, expr: &Expr, field: &str) -> Result<u32, CliError> {
        match &expr.value {
            ipe_syntax::Expr_::Int(n) => u32::try_from(n.value()).map_err(|_| {
                self.reject(
                    expr.span,
                    &format!(
                        "`{field}` must be a non-negative integer in 0..=4294967295, got {}",
                        n.value()
                    ),
                )
            }),
            _ => Err(self.reject(
                expr.span,
                &format!("`{field}` must be a non-negative integer literal"),
            )),
        }
    }

    /// Read the `wasm` field: `Off` (no bundle) or `On { mode, entry, mount,
    /// publicEnv, optLevel }`. The `publicEnv` list parses into a
    /// [`PublicEnvAllowlist`]. Fields other than `mode` default to absent.
    fn read_wasm(&self, expr: &Expr) -> Result<WasmConfig, CliError> {
        let (ctor, args) = self.expect_ctor_app(expr, "a wasm setting")?;
        match ctor {
            "Off" => Ok(WasmConfig::Off),
            "On" => {
                let options = self.nth_arg(expr.span, ctor, args, 0)?;
                self.read_wasm_options(options)
            }
            other => Err(self.reject(
                expr.span,
                &format!("`{other}` is not a wasm setting — use `Off` or `On {{ … }}`"),
            )),
        }
    }

    /// Read an `On { mode, entry, mount, publicEnv, optLevel }` options record.
    /// `mode` is required (an active bundle must name its rendering strategy).
    fn read_wasm_options(&self, expr: &Expr) -> Result<WasmConfig, CliError> {
        let mut mode = None;
        let mut entry = None;
        let mut mount = None;
        let mut public_env = PublicEnvAllowlist::default();
        let mut opt_level = None;
        for (fname, value) in self.expect_record(expr)? {
            match self.text(fname.value) {
                "mode" => mode = Some(self.read_wasm_mode(value)?),
                "entry" => entry = Some(self.expect_string(value)?),
                "mount" => mount = Some(self.expect_string(value)?),
                "publicEnv" => public_env = self.read_public_env(value)?,
                "optLevel" => opt_level = Some(self.expect_string(value)?),
                other => {
                    return Err(self.reject(
                        fname.span,
                        &format!(
                            "`{other}` is not a wasm field — expected mode, entry, mount, \
                             publicEnv, or optLevel"
                        ),
                    ));
                }
            }
        }
        let Some(mode) = mode else {
            return Err(self.reject(
                expr.span,
                "an `On { … }` wasm bundle must set `mode = Render` or `mode = Hydrate`",
            ));
        };
        Ok(WasmConfig::On(WasmBundle {
            mode,
            entry,
            mount,
            public_env,
            opt_level,
        }))
    }

    /// Read a `wasm` `mode` field: `Render` / `Hydrate`.
    ///
    /// The retired `Solo` is refused with its replacement named; there is no
    /// alias.
    fn read_wasm_mode(&self, expr: &Expr) -> Result<WasmMode, CliError> {
        match self.expect_ctor(expr, "a wasm mode")? {
            "Render" => Ok(WasmMode::Render),
            "Hydrate" => Ok(WasmMode::Hydrate),
            WasmMode::RETIRED_RENDER => Err(self.reject(
                expr.span,
                &format!(
                    "`{}` was renamed `Render`: the client renders everything. Write \
                     `mode = Render`. There is no alias.",
                    WasmMode::RETIRED_RENDER
                ),
            )),
            other => Err(self.reject(
                expr.span,
                &format!("`{other}` is not a wasm mode — use `Render` or `Hydrate`"),
            )),
        }
    }

    /// Read the `programs = [ … ]` list into the typed [`Program`] vector. Each
    /// element is a `{ name = "…", entry = "…", shape = … }` record. `entry`
    /// defaults to `Main.ipe`; `shape` is absent unless the record sets one.
    fn read_programs(&self, expr: &Expr) -> Result<Vec<Program>, CliError> {
        let mut programs = Vec::new();
        let mut seen_names: BTreeSet<ProgramName> = BTreeSet::new();
        for item in self.expect_list(expr)? {
            let program = self.read_one_program(item)?;
            if !seen_names.insert(program.name.clone()) {
                return Err(self.reject(
                    item.span,
                    &format!(
                        "duplicate program name {:?} — each program's `name` must be unique",
                        program.name.as_str()
                    ),
                ));
            }
            programs.push(program);
        }
        Ok(programs)
    }

    /// Read one `{ name, entry, shape }` program record into a [`Program`].
    fn read_one_program(&self, expr: &Expr) -> Result<Program, CliError> {
        let mut name: Option<ProgramName> = None;
        let mut entry: Option<String> = None;
        let mut shape: Option<EntryShape> = None;
        for (fname, value) in self.expect_record(expr)? {
            match self.text(fname.value) {
                "name" => name = Some(self.read_program_name(value)?),
                "entry" => entry = Some(self.expect_string(value)?),
                "shape" => shape = Some(self.read_shape(value)?),
                other => {
                    return Err(self.reject(
                        fname.span,
                        &format!(
                            "`{other}` is not a program field — expected `name`, `entry`, or \
                             `shape`"
                        ),
                    ));
                }
            }
        }
        let name =
            name.ok_or_else(|| self.reject(expr.span, "a program must set `name = \"<name>\"`"))?;
        Ok(Program {
            name,
            entry: entry.unwrap_or_else(|| "Main.ipe".to_owned()),
            shape,
        })
    }

    /// Read a program `shape` field: `Web` / `WebView` / `Terminal` / `Program`,
    /// mapped to its [`EntryShape`].
    fn read_shape(&self, expr: &Expr) -> Result<EntryShape, CliError> {
        match self.expect_ctor(expr, "a program shape")? {
            "Web" => Ok(EntryShape::Web),
            "WebView" => Ok(EntryShape::WebView),
            "Terminal" => Ok(EntryShape::Terminal),
            "Program" => Ok(EntryShape::Program),
            other => Err(self.reject(
                expr.span,
                &format!(
                    "`{other}` is not a shape — use `Web`, `WebView`, `Terminal`, or `Program`"
                ),
            )),
        }
    }

    /// Read the `exposedModules = [ "A", "B.C" ]` list of module-name string
    /// literals. Each name is validated as a dotted sequence of module segments
    /// (`[A-Z][A-Za-z0-9_]*`), so a lowercase or malformed name is a read-time
    /// error rather than an unresolvable export.
    fn read_exposed_modules(&self, expr: &Expr) -> Result<Vec<String>, CliError> {
        let mut modules = Vec::new();
        for item in self.expect_list(expr)? {
            let name = self.expect_string(item)?;
            if !is_module_name(&name) {
                return Err(self.reject(
                    item.span,
                    &format!(
                        "`exposedModules` entry {name:?} is not a valid module name (dotted \
                         segments each matching [A-Z][A-Za-z0-9_]*)"
                    ),
                ));
            }
            modules.push(name);
        }
        Ok(modules)
    }

    /// Parse the `publicEnv` list into the typed allowlist.
    ///
    /// Each entry goes through [`PublicEnvName::parse`] (the name grammar, the
    /// secret-name denylist, the temp-root and home names) and
    /// [`PublicEnvAllowlist::insert`] (no repeat); a refusal is a read-time
    /// build error at that entry's span.
    fn read_public_env(&self, expr: &Expr) -> Result<PublicEnvAllowlist, CliError> {
        let mut allowlist = PublicEnvAllowlist::default();
        for item in self.expect_list(expr)? {
            let raw = self.expect_string(item)?;
            PublicEnvName::parse(&raw)
                .and_then(|name| allowlist.insert(name))
                .map_err(|refusal| self.reject(item.span, &refusal.reason()))?;
        }
        Ok(allowlist)
    }

    /// Read a `[ Network, Clock, … ]` list into the typed capability set. An
    /// unknown capability is a named hard error — the typo-drops-a-capability
    /// footgun stays closed.
    fn read_capability_set(&self, expr: &Expr) -> Result<BTreeSet<Capability>, CliError> {
        let names = self.read_capability_wire_names(expr)?;
        let mut set = BTreeSet::new();
        for name in names {
            let cap = name
                .parse::<Capability>()
                .map_err(|e| self.reject(expr.span, &format!("unknown capability: {e}")))?;
            set.insert(cap);
        }
        Ok(set)
    }

    /// Read a `[ Direct, Tea, … ]` list into the closed set of control models a
    /// consumer accepts. Each element is a nullary control-model constructor
    /// (`Tea`/`Direct`); any token outside that closed set is rejected — never
    /// read as a permissive default. An empty list is the strict default
    /// admitting only the managed model.
    fn read_control_model_set(
        &self,
        expr: &Expr,
    ) -> Result<BTreeSet<crate::delivery::ControlModel>, CliError> {
        let mut set = BTreeSet::new();
        for item in self.expect_list(expr)? {
            let ctor = self.expect_ctor(item, "a control model")?;
            let Some((_, model)) = CONTROL_MODEL_CTORS.iter().find(|(known, _)| *known == ctor)
            else {
                let expected = CONTROL_MODEL_CTORS.map(|(known, _)| known).join(" or ");
                return Err(self.reject(
                    item.span,
                    &format!("`{ctor}` is not a control model — use one of {expected}"),
                ));
            };
            set.insert(*model);
        }
        Ok(set)
    }

    /// Read a `[ Network, Clock, … ]` list into capability *wire names* the
    /// shared validators consume. Each element must be a capability constructor;
    /// its name is mapped to the wire spelling (e.g. `NativeFfi` → `native-ffi`).
    fn read_capability_wire_names(&self, expr: &Expr) -> Result<Vec<String>, CliError> {
        let mut names = Vec::new();
        for item in self.expect_list(expr)? {
            // A web port is the applied ctor `JsPort <WebAxis>`, spelled to the
            // dotted `js-port:<axis>` wire name; every other capability is a bare
            // nullary ctor. `expect_ctor_app` yields both, with an empty arg slice
            // for the nullary case.
            let (ctor, args) = self.expect_ctor_app(item, "a capability")?;
            if ctor == "JsPort" {
                names.push(self.read_js_port_wire_name(item.span, args)?);
                continue;
            }
            if !args.is_empty() {
                return Err(self.reject(
                    item.span,
                    &format!("`{ctor}` is a nullary capability and takes no argument"),
                ));
            }
            let wire = capability_wire_name(ctor).ok_or_else(|| {
                self.reject(
                    item.span,
                    &format!(
                        "`{ctor}` is not a capability — use one of Network, Filesystem, Database, \
                         Env, Subprocess, Clock, Random, NativeFfi, FfiRaw, Unsafe, CustomElement, \
                         or `JsPort <WebAxis>`"
                    ),
                )
            })?;
            names.push(wire.to_owned());
        }
        Ok(names)
    }

    /// Read the single `WebCapability` argument of a `JsPort <WebAxis>` capability
    /// into its `js-port:<axis>` wire name. A bare `JsPort` (no argument) is
    /// rejected — the coarse grant-everything token is unspellable, so there is no
    /// web port without a named axis.
    fn read_js_port_wire_name(&self, span: Span, args: &[Expr]) -> Result<String, CliError> {
        let axis_expr = self.nth_arg(span, "JsPort", args, 0).map_err(|_| {
            self.reject(
                span,
                "`JsPort` needs a web-capability axis — write `JsPort Clipboard`, `JsPort Raw`, … \
                 (a bare `JsPort` cannot grant the whole browser surface)",
            )
        })?;
        let axis = self.expect_ctor(axis_expr, "a web capability")?;
        let suffix = web_capability_wire_suffix(axis).ok_or_else(|| {
            let valid = WebCapability::ALL
                .iter()
                .map(|c| c.ctor_name())
                .collect::<Vec<_>>()
                .join(", ");
            self.reject(
                axis_expr.span,
                &format!("`{axis}` is not a web capability — use one of {valid}"),
            )
        })?;
        Ok(format!("js-port:{suffix}"))
    }
}

/// The wire suffix (the half after `js-port:`) of a `WebCapability` constructor,
/// or `None` for a name outside the closed web-axis vocabulary.
fn web_capability_wire_suffix(ctor: &str) -> Option<&'static str> {
    WebCapability::from_ctor(ctor).map(WebCapability::as_str)
}

/// The wire name of a capability constructor, or `None` for a name outside the
/// closed capability vocabulary. The mapping is the inverse of the constructor
/// spelling in `Ipe.Package`'s `Capability` union, targeting the wire spelling
/// the shared [`Capability`] `FromStr` consumes.
fn capability_wire_name(ctor: &str) -> Option<&'static str> {
    match ctor {
        "Network" => Some("network"),
        "Filesystem" => Some("filesystem"),
        "Database" => Some("database"),
        "Env" => Some("env"),
        "Subprocess" => Some("subprocess"),
        "Clock" => Some("clock"),
        "Random" => Some("random"),
        "NativeFfi" => Some("native-ffi"),
        "FfiRaw" => Some("ffi-raw"),
        "Unsafe" => Some("unsafe"),
        "CustomElement" => Some("custom-element"),
        // `JsPort` is not a nullary capability — it carries a `WebCapability` axis
        // and is read via the applied-ctor path, never here.
        _ => None,
    }
}

/// Whether `name` is a valid dotted Ipê module name: one or more `.`-separated
/// segments, each starting with an ASCII uppercase letter and continuing with
/// ASCII alphanumerics or `_`. An empty name or any malformed segment is invalid.
fn is_module_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.split('.').all(|segment| {
        let mut chars = segment.chars();
        match chars.next() {
            Some(c) if c.is_ascii_uppercase() => {
                chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
            }
            _ => false,
        }
    })
}

/// The 1-based `(line, column)` of byte offset `off` in `src`. An out-of-range
/// offset degrades to `(1, 1)` — the reader stays total, never panicking on a
/// span that (unexpectedly) falls outside the source.
fn line_col(src: &str, off: u32) -> (usize, usize) {
    let off = off as usize;
    let mut line = 1usize;
    let mut col = 1usize;
    for (i, ch) in src.char_indices() {
        if i >= off {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

/// Serialise a [`ProjectManifest`] into `package.ipe` record source.
///
/// The inverse of [`read_package_manifest`] over the fields the manifest carries:
/// the emitted record re-reads to an equivalent manifest. Only non-default
/// sections are written, so a minimal manifest serialises to a minimal record.
/// Available to any caller that must emit a manifest; the round-trip tests below
/// pin it to the reader.
#[must_use]
pub fn render_manifest_record(manifest: &ProjectManifest) -> String {
    let mut fields: Vec<String> = Vec::new();
    fields.push(format!("name = {}", quote(manifest.name.as_str())));
    if let Some(version) = &manifest.version {
        fields.push(format!("version = {}", quote(&version.to_string())));
    }
    if let Some(src_rel) = manifest_src_rel(manifest)
        && src_rel != DEFAULT_SOURCE_ROOT
    {
        fields.push(format!("sourceRoot = {}", quote(&src_rel)));
    }
    if !manifest.declared().is_empty() {
        fields.push(render_dependencies(manifest.declared()));
    }
    if !manifest.rust_ffi.dependencies.is_empty() {
        fields.push(render_rust_dependencies(&manifest.rust_ffi.dependencies));
    }
    if !manifest.capabilities.is_empty()
        || !manifest.capabilities_accept.is_empty()
        || !manifest.control_models_accept.is_empty()
    {
        fields.push(render_capabilities(
            &manifest.capabilities,
            &manifest.capabilities_accept,
            &manifest.control_models_accept,
        ));
    }
    if !manifest.exposed_modules.is_empty() {
        let items = manifest
            .exposed_modules
            .iter()
            .map(|m| quote(m))
            .collect::<Vec<_>>()
            .join(", ");
        fields.push(format!("exposedModules = [ {items} ]"));
    }
    if !manifest.programs.is_empty() {
        fields.push(render_programs(&manifest.programs));
    }
    if let Some(wasm) = render_wasm(&manifest.wasm) {
        fields.push(wasm);
    }
    if let Some(build) = render_build(manifest) {
        fields.push(build);
    }
    if let Some(delivery) = render_delivery(&manifest.delivery) {
        fields.push(delivery);
    }

    let mut out = String::new();
    out.push_str("module Package exposing (package)\n\n");
    out.push_str("import Ipe.Package exposing (..)\n\n\n");
    out.push_str("package : Package\npackage =\n");
    for (i, field) in fields.iter().enumerate() {
        let opener = if i == 0 { "    { " } else { "    , " };
        out.push_str(opener);
        out.push_str(field);
        out.push('\n');
    }
    out.push_str("    }\n");
    out
}

/// The manifest's source-root relative to its root, when it can be expressed as
/// a relative path (it always can — `src_root` is `root`-contained by parse).
fn manifest_src_rel(manifest: &ProjectManifest) -> Option<String> {
    manifest
        .src_root
        .strip_prefix(&manifest.root)
        .ok()
        .map(|rel| rel.to_string_lossy().into_owned())
}

/// Quote a string as an Ipê string literal, escaping the two characters a
/// literal must escape (`\` and `"`). Manifest strings (names, versions, paths,
/// urls) do not carry control characters; a `\` or `"` in a path or url is
/// escaped so the emitted literal round-trips.
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Render the `dependencies = [ … ]` field from the typed map.
fn render_dependencies(deps: &crate::project::DeclaredDeps) -> String {
    let items: Vec<String> = deps
        .iter()
        .map(|(name, dep)| (name.as_str(), dep))
        .map(|(name, dep)| match dep {
            IpeDep::Index(req) => format!("dep {} {}", quote(name), quote(&req.to_string())),
            IpeDep::Git { url, rev: None } => format!("depGit {} {}", quote(name), quote(url)),
            IpeDep::Git {
                url,
                rev: Some(rev),
            } => {
                format!("depGitRev {} {} {}", quote(name), quote(url), quote(rev))
            }
            IpeDep::Path(path) => format!("depPath {} {}", quote(name), quote(path.as_str())),
        })
        .collect();
    format!("dependencies =\n        [ {} ]", items.join("\n        , "))
}

/// The identity crates.io gives a crate name: ASCII case and `-`/`_` do not
/// distinguish two crates, so `Foo-bar` and `foo_bar` name one crate.
fn crate_registry_identity(name: &ipe_ffi::driver::CrateName) -> String {
    registry_fold(name.as_str())
}

/// The crates.io identity of the crate spelled `name`: ASCII case folded, `-` read as `_`.
fn registry_fold(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

/// Render the `rustDependencies = [ … ]` field from the typed map.
///
/// An absent pin renders as `"*"`, the spelling that reads back as `None`.
fn render_rust_dependencies(deps: &BTreeMap<ipe_ffi::driver::CrateName, RustDepSpec>) -> String {
    let items: Vec<String> = deps
        .iter()
        .map(|(name, dep)| render_rust_dependency(name, dep))
        .collect();
    format!(
        "rustDependencies =\n        [ {} ]",
        items.join("\n        , ")
    )
}

/// Render one `rustDep name pin` or `rustDepWith name pin [ features ]` entry.
///
/// An absent pin renders as `"*"`, the spelling that reads back as `None`.
fn render_rust_dependency(name: &ipe_ffi::driver::CrateName, dep: &RustDepSpec) -> String {
    let pin = dep
        .pin
        .as_ref()
        .map_or("*", ipe_ffi::driver::VersionPin::as_str);
    if dep.features.is_empty() {
        format!("rustDep {} {}", quote(name.as_str()), quote(pin))
    } else {
        let features = dep
            .features
            .iter()
            .map(|f| quote(f.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "rustDepWith {} {} [ {features} ]",
            quote(name.as_str()),
            quote(pin)
        )
    }
}

/// Render the `capabilities = { declares = …, accepts = …[, acceptsControl = …] }`
/// field. The constructor spelling is the inverse of [`capability_wire_name`].
///
/// `acceptsControl` is rendered only when non-empty, so an existing manifest with
/// no control-model acceptance round-trips unchanged (the empty strict default).
fn render_capabilities(
    declares: &BTreeSet<Capability>,
    accepts: &BTreeSet<Capability>,
    accepts_control: &BTreeSet<crate::delivery::ControlModel>,
) -> String {
    let render_set = |set: &BTreeSet<Capability>| {
        if set.is_empty() {
            return "[]".to_owned();
        }
        let items = set
            .iter()
            .map(|c| capability_ctor_expr(c.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        format!("[ {items} ]")
    };
    let mut out = format!(
        "capabilities =\n        {{ declares = {}\n        , accepts = {}",
        render_set(declares),
        render_set(accepts)
    );
    if !accepts_control.is_empty() {
        let items = accepts_control
            .iter()
            .map(|m| control_model_ctor_name(*m))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(out, "\n        , acceptsControl = [ {items} ]");
    }
    out.push_str("\n        }");
    out
}

/// The `Ipe.Package` control-model constructor spelling — the inverse of
/// [`ManifestReader::read_control_model_set`].
pub(crate) const fn control_model_ctor_name(model: crate::delivery::ControlModel) -> &'static str {
    use crate::delivery::ControlModel;
    match model {
        ControlModel::Tea => "Tea",
        ControlModel::Direct => "Direct",
    }
}

/// The `Ipe.Package` `Capability` constructor expression for a wire name — the
/// inverse of the manifest reader. A `js-port:<axis>` wire renders as the applied
/// ctor `JsPort <WebAxis>`; every other wire name is a bare nullary ctor. An
/// unknown wire name (never expected from a typed [`Capability`]) passes through
/// verbatim.
fn capability_ctor_expr(wire: &str) -> String {
    if let Some(suffix) = wire.strip_prefix("js-port:") {
        return format!("JsPort {}", web_capability_ctor_name(suffix));
    }
    match wire {
        "network" => "Network",
        "filesystem" => "Filesystem",
        "database" => "Database",
        "env" => "Env",
        "subprocess" => "Subprocess",
        "clock" => "Clock",
        "random" => "Random",
        "native-ffi" => "NativeFfi",
        "ffi-raw" => "FfiRaw",
        "unsafe" => "Unsafe",
        "custom-element" => "CustomElement",
        other => other,
    }
    .to_owned()
}

/// The `WebCapability` constructor spelling for a wire suffix — the inverse of
/// [`web_capability_wire_suffix`]. An unknown suffix passes through verbatim.
fn web_capability_ctor_name(suffix: &str) -> &str {
    WebCapability::ALL
        .iter()
        .find(|c| c.as_str() == suffix)
        .map_or(suffix, |c| c.ctor_name())
}

/// Render the `programs = [ … ]` field from the typed vector.
fn render_programs(programs: &[Program]) -> String {
    let items: Vec<String> = programs
        .iter()
        .map(|p| {
            let mut parts = vec![
                format!("name = {}", quote(p.name.as_str())),
                format!("entry = {}", quote(&p.entry)),
            ];
            if let Some(shape) = p.shape {
                parts.push(format!("shape = {}", shape_ctor_name(shape)));
            }
            format!("{{ {} }}", parts.join(", "))
        })
        .collect();
    format!("programs =\n        [ {} ]", items.join("\n        , "))
}

/// The `Ipe.Package` `Shape` constructor spelling for an [`EntryShape`].
const fn shape_ctor_name(shape: EntryShape) -> &'static str {
    match shape {
        EntryShape::Web => "Web",
        EntryShape::WebView => "WebView",
        EntryShape::Terminal => "Terminal",
        EntryShape::Program => "Program",
    }
}

/// Render the `wasm = …` field, or `None` when the config is the default (no
/// active bundle) — an absent field reads back as `Off`.
fn render_wasm(wasm: &WasmConfig) -> Option<String> {
    let WasmConfig::On(bundle) = wasm else {
        return None;
    };
    let mode = match bundle.mode {
        WasmMode::Render => "Render",
        WasmMode::Hydrate => "Hydrate",
    };
    let mut parts = vec![format!("mode = {mode}")];
    if let Some(entry) = &bundle.entry {
        parts.push(format!("entry = {}", quote(entry)));
    }
    if let Some(mount) = &bundle.mount {
        parts.push(format!("mount = {}", quote(mount)));
    }
    if !bundle.public_env.is_empty() {
        let names = bundle
            .public_env
            .iter()
            .map(|n| quote(n.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("publicEnv = [ {names} ]"));
    }
    if let Some(opt) = &bundle.opt_level {
        parts.push(format!("optLevel = {}", quote(opt)));
    }
    Some(format!("wasm =\n        On {{ {} }}", parts.join(", ")))
}

/// Render the `delivery = { ships = [ … ] }` field, or `None` when the delivery
/// set is the implicit default (no `ships`) — so a minimal manifest stays
/// minimal and round-trips unchanged. Only the `ships` declaration is emitted;
/// the host config sections keep their absent-section defaults.
fn render_delivery(delivery: &DeliveryConfig) -> Option<String> {
    let ships = delivery.ships_for_render();
    if ships.is_empty() {
        return None;
    }
    let items = ships
        .iter()
        .map(|s| ship_builder_expr(*s))
        .collect::<Vec<_>>()
        .join("\n            , ");
    Some(format!(
        "delivery =\n        {{ ships =\n            [ {items} ]\n        }}"
    ))
}

/// The `Ipe.Package` ship builder expression for a [`ShipEntry`] — the inverse
/// of the manifest reader, spelled through the same builder table.
fn ship_builder_expr(entry: ShipEntry) -> String {
    match entry {
        ShipEntry::Binary(BinaryTarget::Cross(triple)) => {
            format!("{} {}", entry.builder_word(), quote(triple.as_str()))
        }
        _ => entry.builder_word(),
    }
}

/// A retired ship builder written in `ships`, with the entry whose builder
/// replaces it.
///
/// `got` is the manifest's own spelling, printed in code style.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredShipBuilder {
    /// The retired builder as written.
    pub got: String,
    /// The entry whose builder replaces it.
    pub now: ShipEntry,
}

impl std::fmt::Display for RetiredShipBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&text::ship_retired_builder(
            &self.got,
            &self.now.builder_word(),
        ))
    }
}

/// Render the `build = { … }` field, or `None` when every build setting is at
/// its default (an absent field reads back as all-defaults).
fn render_build(manifest: &ProjectManifest) -> Option<String> {
    let driver_default = manifest.driver == crate::project::UNDECLARED_DB_DRIVER;
    let static_layer = &manifest.static_request;
    if driver_default && *static_layer == crate::build_plan::StaticRequestLayer::default() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    let database = match manifest.driver {
        ipe_backend_rust::DbDriver::Sqlite => "Sqlite",
        ipe_backend_rust::DbDriver::Postgres => "Postgres",
    };
    parts.push(format!("database = {database}"));
    if let Some(b) = static_layer.static_build {
        parts.push(format!("static = {}", bool_ctor(b)));
    }
    if let Some(target) = &static_layer.target {
        parts.push(format!("target = Cross {}", quote(target)));
    }
    if let Some(alloc) = static_layer.allocator {
        parts.push(format!("allocator = {}", allocator_ctor_name(alloc)));
    }
    if let Some(b) = static_layer.c_free {
        parts.push(format!("cFree = {}", bool_ctor(b)));
    }
    Some(format!(
        "build =\n        {{ {} }}",
        parts.join("\n        , ")
    ))
}

/// The `True` / `False` constructor for a bool.
const fn bool_ctor(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// The `Ipe.Package` `Allocator` constructor spelling for an
/// [`crate::build_plan::AllocatorChoice`].
const fn allocator_ctor_name(alloc: crate::build_plan::AllocatorChoice) -> &'static str {
    use crate::build_plan::AllocatorChoice as A;
    match alloc {
        A::Auto => "AutoAlloc",
        A::System => "System",
        A::Dlmalloc => "Dlmalloc",
        A::Talc => "Talc",
        A::Mimalloc => "Mimalloc",
    }
}

// ── manifest writer: `ipe add` records an index dependency in package.ipe ─────
//
// `ipe add <name>@<ver>` must record the requirement in `package.ipe`, not only
// in `ipe.lock`, or a fresh clone + resolve loses the dependency. The rewrite
// upholds the reader's INERT-RECORD invariant: it edits the `dependencies = [ …
// ]` list literal in place, never emitting code that would need evaluation. It
// is a *located* textual splice, not a whole-file re-render: the manifest is
// parsed once (the reader's own evaluation-free `parse_module`) to locate the
// exact byte span of the `dependencies` list and its `dep "…" "…"` entries, then
// the minimal edit is applied to those bytes so a hand-authored manifest keeps
// its formatting, comments, and sibling entries. A full re-render is avoided
// deliberately — it would reflow the entire file.

/// A `package.ipe` dependency edit planned against the bytes read, written only while they are still there.
///
/// Planned by [`upsert_index_dependency`] or [`remove_manifest_dependency`]
/// from one read through the held project directory; [`ManifestEdit::apply`]
/// replaces the file through the held writer, re-proving the judged file
/// right before the rename.
#[derive(Debug)]
#[must_use = "a planned manifest edit writes nothing until it is applied"]
pub struct ManifestEdit {
    /// The identity of the handle the manifest was read through.
    id: FileId,
    /// The exact text read.
    judged: String,
    /// The text after the edit.
    updated: String,
}

impl ManifestEdit {
    /// The manifest the edit would leave, parsed as a read of `manifest_path` parses it.
    ///
    /// # Errors
    /// As [`parse_package_manifest_source`].
    pub(crate) fn planned(&self, manifest_path: &Path) -> Result<ProjectManifest, CliError> {
        parse_package_manifest_source(&self.updated, manifest_path).map(|(manifest, _)| manifest)
    }

    /// Write the edit, only while `package.ipe` still is the judged file holding the judged text.
    ///
    /// An edit that changes nothing writes nothing.
    ///
    /// # Errors
    /// [`CliError::ProjectRefused`] when the manifest changed since it was
    /// read, nothing written; [`CliError::Io`] on a filesystem failure, the
    /// manifest untouched.
    pub(crate) fn apply(self, project: &HeldDir) -> Result<(), CliError> {
        if self.updated == self.judged {
            return Ok(());
        }
        let updated = self.updated;
        let fill = |file: &mut std::fs::File| std::io::Write::write_all(file, updated.as_bytes());
        match project.replace_if_unchanged(
            OsStr::new(PACKAGE_IPE),
            self.id,
            &self.judged,
            crate::io_bounded::MANIFEST_CAP,
            fill,
        )? {
            Replaced::Done(durability) => {
                durability.report(&project.path().join(PACKAGE_IPE));
                Ok(())
            }
            Replaced::Changed => Err(refused(text::msg::package_manifest_changed())),
        }
    }
}

/// Read the `package.ipe` of the held project directory `project`, never through a link, with the identity of the handle read.
fn read_judged_manifest(project: &HeldDir) -> Result<(String, FileId), CliError> {
    let name = project.entry(OsStr::new(PACKAGE_IPE))?;
    project.read_file_capped_identified(&name, crate::io_bounded::MANIFEST_CAP)
}

/// Plan an INDEX dependency `dep "<name>" "<req>"` upserted into a `package.ipe`'s
/// `dependencies` list, preserving the author's formatting.
///
/// Idempotent by construction: an absent `dependencies` field gains one holding
/// the entry; an existing list gains the entry appended; a re-add of the same
/// package updates its version requirement in place with no duplicate. A
/// `depGit` / `depGitRev` / `depPath` escape already bearing the same name is
/// NEVER overwritten or converted — the escape is author-owned and lockfile-only
/// by design, so `ipe add` for an index dep that collides with an escape is a
/// typed refusal rather than a silent corruption. The emitted entry re-parses
/// through [`read_package_manifest`] (the round-trip SEAL). The manifest is
/// read once through `project`, never through a link; nothing is written
/// until the returned edit is applied.
///
/// # Errors
/// [`CliError::Io`] if the manifest cannot be read;
/// [`CliError::SourceRefused`] if it is a link or not a regular file;
/// [`CliError::Pipeline`] if the manifest does not parse; [`CliError::ProjectRefused`]
/// if the manifest shape is unexpected (no `package` record, a non-list
/// `dependencies`) or the name collides with an author-written escape entry.
pub(crate) fn upsert_index_dependency(
    project: &HeldDir,
    name: &str,
    req: &semver::VersionReq,
) -> Result<ManifestEdit, CliError> {
    let (judged, id) = read_judged_manifest(project)?;
    let entry = format!("dep {} {}", quote(name), quote(&req.to_string()));
    let manifest_path = project.path().join(PACKAGE_IPE);
    let updated =
        edit_dependencies_list(&judged, &manifest_path, DepList::Index, name, Some(&entry))?;
    Ok(ManifestEdit {
        id,
        judged,
        updated,
    })
}

/// Plan an index (or escape) dependency entry named `name` removed from a
/// `package.ipe`'s `dependencies` list, preserving the rest of the file.
///
/// A name that is not present is a no-op (the edit writes nothing), so an
/// add→remove cycle leaves the manifest as it began.
///
/// # Errors
/// As [`upsert_index_dependency`], minus the escape-collision refusal (a remove
/// legitimately drops any matching entry, escape or index).
pub(crate) fn remove_manifest_dependency(
    project: &HeldDir,
    name: &str,
) -> Result<ManifestEdit, CliError> {
    let (judged, id) = read_judged_manifest(project)?;
    let manifest_path = project.path().join(PACKAGE_IPE);
    let updated = edit_dependencies_list(&judged, &manifest_path, DepList::Index, name, None)?;
    Ok(ManifestEdit {
        id,
        judged,
        updated,
    })
}

/// Plan the crate `name` recorded in a `package.ipe`'s `rustDependencies` list as `dep`, preserving the author's formatting.
///
/// An absent `rustDependencies` field gains one holding the entry; a crate
/// already listed under any spelling crates.io resolves to the same crate is
/// rewritten in place, never duplicated. An absent pin renders as `"*"`, the
/// spelling that reads back as no pin. The manifest is read once through
/// `project`, never through a link; nothing is written until the returned
/// edit is applied.
///
/// # Errors
/// As [`upsert_index_dependency`]; the author-owned refusal names a
/// `rustDependencies` entry that is not a `rustDep`/`rustDepWith` call.
pub(crate) fn upsert_rust_dependency(
    project: &HeldDir,
    name: &ipe_ffi::driver::CrateName,
    dep: &RustDepSpec,
) -> Result<ManifestEdit, CliError> {
    let (judged, id) = read_judged_manifest(project)?;
    let entry = render_rust_dependency(name, dep);
    let manifest_path = project.path().join(PACKAGE_IPE);
    let updated = edit_dependencies_list(
        &judged,
        &manifest_path,
        DepList::Rust,
        name.as_str(),
        Some(&entry),
    )?;
    Ok(ManifestEdit {
        id,
        judged,
        updated,
    })
}

/// Plan the crate `name` dropped from a `package.ipe`'s `rustDependencies` list, matched under its crates.io identity.
///
/// A crate that is not listed is a no-op (the edit writes nothing).
///
/// # Errors
/// As [`remove_manifest_dependency`].
pub(crate) fn remove_rust_dependency(
    project: &HeldDir,
    name: &str,
) -> Result<ManifestEdit, CliError> {
    let (judged, id) = read_judged_manifest(project)?;
    let manifest_path = project.path().join(PACKAGE_IPE);
    let updated = edit_dependencies_list(&judged, &manifest_path, DepList::Rust, name, None)?;
    Ok(ManifestEdit {
        id,
        judged,
        updated,
    })
}

/// The `package` record list a located manifest edit targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DepList {
    /// The `dependencies` list of Ipê package requirements.
    Index,
    /// The `rustDependencies` list of Rust FFI crates.
    Rust,
}

impl DepList {
    /// The record field holding the list.
    const fn field(self) -> &'static str {
        match self {
            Self::Index => "dependencies",
            Self::Rust => "rustDependencies",
        }
    }

    /// The command whose edit a refusal names.
    const fn verb(self) -> &'static str {
        match self {
            Self::Index => "ipe add",
            Self::Rust => "ipe rust add",
        }
    }

    /// Whether `builder` builds an entry the writer never rewrites.
    fn is_author_owned(self, builder: &str) -> bool {
        match self {
            Self::Index => builder != "dep",
            Self::Rust => !matches!(builder, "rustDep" | "rustDepWith"),
        }
    }

    /// Whether the entry spelled `entry_name` names the dependency `name`.
    fn names(self, entry_name: &str, name: &str) -> bool {
        match self {
            Self::Index => entry_name == name,
            Self::Rust => registry_fold(entry_name) == registry_fold(name),
        }
    }
}

/// The located byte span of a dependency entry inside the `dependencies` list,
/// alongside whether it is an author-written escape (`depGit`/`depGitRev`/
/// `depPath`) — the reader's own dependency-builder vocabulary, mirrored here so
/// the writer never invents a shape the reader would reject.
struct LocatedDep {
    /// The whole `dep "…" "…"` entry expression span (used by remove/replace).
    entry: Span,
    /// Whether this entry is an author-written escape (`depGit`/`depGitRev`/
    /// `depPath`) rather than an index `dep` — an escape is never index-rewritten.
    is_escape: bool,
}

impl LocatedDep {
    /// Whether this located entry is an author-written git/path escape.
    const fn is_escape(&self) -> bool {
        self.is_escape
    }
}

/// Apply the located edit to a `package.ipe`'s `dependencies` list.
///
/// `Some(entry)` upserts the index `entry` text (`dep "…" "…"`); `None` removes
/// any entry named `name`. The manifest is parsed once (evaluation-free) to
/// locate the record, the list, and any same-named entry; the returned string is
/// the original bytes with the one minimal splice applied.
fn edit_dependencies_list(
    text: &str,
    manifest_path: &Path,
    list: DepList,
    name: &str,
    entry: Option<&str>,
) -> Result<String, CliError> {
    let mut interner = Interner::new();
    let module =
        ipe_parse::parse_module(text, &mut interner).map_err(|diag| CliError::Pipeline {
            file: manifest_path.to_path_buf(),
            src: text.to_owned(),
            diag: Box::new(diag),
        })?;

    let record = locate_package_record(&module, &interner, manifest_path)?;
    let deps_field = record.iter().find(|(fname, _)| {
        interner
            .resolve(fname.value)
            .is_some_and(|n| n == list.field())
    });

    // No `dependencies` field yet: a remove is a no-op; an add inserts a new
    // field before the top-level record's closing brace.
    let Some((_, deps_expr)) = deps_field else {
        return entry.map_or_else(
            || Ok(text.to_owned()),
            |entry| insert_new_dependencies_field(text, record, list, entry),
        );
    };

    let Expr_::List(items) = &deps_expr.value else {
        return Err(refused(text::msg::package_manifest_deps_not_list(
            &list.field(),
            &list.verb(),
        )));
    };

    let existing = locate_dep_entry(items, &interner, list, name);
    match (entry, existing) {
        // Update in place: an index entry is rewritten to the canonical
        // `dep "…" "…"`; an escape is author-owned and never overwritten.
        (Some(entry), Some(found)) => {
            if found.is_escape() {
                return Err(refused(match list {
                    DepList::Index => text::msg::pkg_add_escape_dependency(&name),
                    DepList::Rust => text::msg::rust_add_author_owned_dependency(&name),
                }));
            }
            Ok(splice(text, found.entry, entry))
        }
        // Append a new entry before the list's closing `]`.
        (Some(entry), None) => Ok(append_into_list(text, deps_expr.span, items, entry)),
        // Remove the matched entry (escape or index).
        (None, Some(found)) => Ok(remove_from_list(text, items, &found)),
        // Remove of an absent entry is a no-op.
        (None, None) => Ok(text.to_owned()),
    }
}

/// Locate the top-level `package = { … }` record's field list, reusing the
/// reader's module-shape expectations (a single `package` value bound to a
/// record literal). Any other shape is a typed refusal.
fn locate_package_record<'m>(
    module: &'m Module,
    interner: &Interner,
    _manifest_path: &Path,
) -> Result<&'m [(Located<ipe_intern::Symbol>, Expr)], CliError> {
    let package = module
        .values
        .iter()
        .find(|v| interner.resolve(v.value.name.value) == Some("package"))
        .ok_or_else(|| refused(text::msg::package_manifest_no_package_binding_edit()))?;
    match &package.value.body.value {
        Expr_::Record(fields) => Ok(fields.as_slice()),
        _ => Err(refused(text::msg::package_manifest_package_not_record())),
    }
}

/// Find the dependency entry named `name` in the `dependencies` list items,
/// classifying it as an index `dep` or an author-written escape. A malformed
/// entry is skipped — the reader validates entries at read time; the writer only
/// needs to find the same-named one to edit.
fn locate_dep_entry(
    items: &[Expr],
    interner: &Interner,
    list: DepList,
    name: &str,
) -> Option<LocatedDep> {
    for item in items {
        let Expr_::Call(callee, args) = &item.value else {
            continue;
        };
        let builder = match &callee.value {
            Expr_::VarLocal(n) | Expr_::VarQual(_, n) => interner.resolve(*n),
            _ => None,
        };
        let Some(builder) = builder else { continue };
        // The dependency name is the first string-literal argument of every
        // builder (`dep`/`depGit`/`depGitRev`/`depPath`).
        let entry_name = match args.first().map(|a| &a.value) {
            Some(Expr_::Str(s)) => s.as_str(),
            _ => continue,
        };
        if !list.names(entry_name, name) {
            continue;
        }
        // The index `dep` builder carries a version requirement; the escapes
        // (`depGit`/`depGitRev`/`depPath`) carry a url/path/rev and are never
        // index-rewritten. Any non-`dep` builder is treated as an escape.
        return Some(LocatedDep {
            entry: item.span,
            is_escape: list.is_author_owned(builder),
        });
    }
    None
}

/// Splice `replacement` in for the byte range `[span.lo, span.hi)` of `text`.
/// A span whose bounds fall outside the source degrades to returning `text`
/// unchanged (totality — the parser produced the span from this same source, so
/// out-of-range is not expected, but the writer never panics on a splice).
fn splice(text: &str, span: Span, replacement: &str) -> String {
    let lo = span.lo as usize;
    let hi = span.hi as usize;
    let (Some(before), Some(after)) = (text.get(..lo), text.get(hi..)) else {
        return text.to_owned();
    };
    format!("{before}{replacement}{after}")
}

/// Append `entry` as a new element before the closing `]` of the `dependencies`
/// list, matching the surrounding entry indentation so the edit blends in. An
/// empty list becomes `[ entry ]`; a populated list gains a new `, entry` line
/// aligned to the last entry's column.
fn append_into_list(text: &str, list_span: Span, items: &[Expr], entry: &str) -> String {
    let hi = list_span.hi as usize;
    // Insert just before the list's closing bracket. `list_span.hi` is the
    // exclusive end (past `]`), so step back to the `]` byte.
    let Some(close_idx) = text.get(..hi).and_then(|s| s.rfind(']')) else {
        return text.to_owned();
    };
    let (Some(before), Some(after)) = (text.get(..close_idx), text.get(close_idx..)) else {
        return text.to_owned();
    };
    if items.is_empty() {
        // `[]` / `[  ]` → `[ dep "…" "…" ]`, collapsing any interior whitespace.
        let head = before.trim_end_matches(|c: char| c.is_whitespace());
        let head = head.strip_suffix('[').unwrap_or(head);
        return format!("{head}[ {entry} ]{}", after.trim_start_matches(']'));
    }
    // Reuse the leading whitespace of the last entry's line as the new entry's
    // indentation, so the appended `, entry` aligns with its siblings.
    let last_lo = items
        .last()
        .map_or(close_idx, |last| last.span.lo as usize)
        .min(before.len());
    let indent = entry_line_indent(text, last_lo);
    format!(
        "{}, {entry}\n{indent}{after}",
        ensure_trailing_newline(before, &indent)
    )
}

/// The leading whitespace of the source line containing byte offset `at` — the
/// indentation to reuse for a newly appended list entry.
fn entry_line_indent(text: &str, at: usize) -> String {
    let line_start = text
        .get(..at)
        .map_or(0, |s| s.rfind('\n').map_or(0, |i| i + 1));
    text.get(line_start..at)
        .unwrap_or("")
        .chars()
        .take_while(|c| c.is_whitespace() && *c != '\n')
        .collect()
}

/// Ensure `before` ends with a newline + `indent` so the appended `, entry`
/// begins on its own aligned line. When `before` already ends at a line's
/// indentation (the common multi-line list case) it is returned unchanged.
fn ensure_trailing_newline(before: &str, indent: &str) -> String {
    if before.ends_with('\n') {
        format!("{before}{indent}")
    } else if before.ends_with(|c: char| c.is_whitespace()) {
        before.to_owned()
    } else {
        format!("{before}\n{indent}")
    }
}

/// Remove the located entry from the `dependencies` list, also dropping the
/// separator (`,`) and surrounding blank so no dangling comma remains. The
/// removal spans from the end of the previous sibling (or the opening `[`) to the
/// end of this entry when it is not the last, else back to the previous sibling.
fn remove_from_list(text: &str, items: &[Expr], found: &LocatedDep) -> String {
    let lo = found.entry.lo as usize;
    let hi = found.entry.hi as usize;
    // Find this entry's position and its neighbours to absorb one separator.
    let idx = items.iter().position(|i| i.span.lo == found.entry.lo);
    let Some(idx) = idx else {
        return splice(text, found.entry, "");
    };
    // Prefer to consume the separator + whitespace BEFORE this entry (back to the
    // previous sibling's end); for the first entry, consume the separator AFTER
    // it instead so the list opener stays clean.
    let (cut_lo, cut_hi) = if idx > 0 {
        let prev_hi = items.get(idx - 1).map_or(lo, |p| p.span.hi as usize);
        (prev_hi, hi)
    } else if let Some(next) = items.get(idx + 1) {
        (lo, next.span.lo as usize)
    } else {
        sole_entry_cut(text, lo, hi)
    };
    let (Some(before), Some(after)) = (text.get(..cut_lo), text.get(cut_hi..)) else {
        return splice(text, found.entry, "");
    };
    format!("{before}{after}")
}

/// The byte range to cut when the entry at `[lo, hi)` is a list's only one:
/// the whole interior between `[` and `]` when only blanks surround the entry,
/// so the list reads back as `[]` — the shape an add into an empty list starts
/// from. Anything else around it (a comment) is the author's and stays; only
/// the entry goes.
fn sole_entry_cut(text: &str, lo: usize, hi: usize) -> (usize, usize) {
    let blank = |s: &str| s.chars().all(char::is_whitespace);
    let open = text.get(..lo).and_then(|s| s.rfind('['));
    let close = text.get(hi..).and_then(|s| s.find(']')).map(|i| hi + i);
    match (open, close) {
        (Some(open), Some(close))
            if text.get(open + 1..lo).is_some_and(blank)
                && text.get(hi..close).is_some_and(blank) =>
        {
            (open + 1, close)
        }
        _ => (lo, hi),
    }
}

/// Insert a brand-new `dependencies = [ dep "…" "…" ]` field before the closing
/// `}` of the top-level `package` record, when no `dependencies` field exists.
/// The field is added as a new `, dependencies = [ … ]` line aligned to the
/// record's field indentation, so a `{ name = "x" }` gains the block without any
/// existing field being touched.
fn insert_new_dependencies_field(
    text: &str,
    record: &[(Located<ipe_intern::Symbol>, Expr)],
    list: DepList,
    entry: &str,
) -> Result<String, CliError> {
    // The record's own closing brace: the last field's value ends before it, so
    // find the first `}` at or after the last field's end.
    let after_last = record
        .last()
        .map_or(0, |(_, v)| v.span.hi as usize)
        .min(text.len());
    let Some(rel_close) = text.get(after_last..).and_then(|s| s.find('}')) else {
        return Err(refused(text::msg::package_manifest_deps_brace_not_found()));
    };
    let close_idx = after_last + rel_close;
    let (Some(before), Some(after)) = (text.get(..close_idx), text.get(close_idx..)) else {
        return Err(refused(
            text::msg::package_manifest_deps_brace_out_of_range(),
        ));
    };
    // Align the new field to the last field's indentation. Elm-style manifests
    // indent record fields and the closing brace to a common column; reuse the
    // brace's own indentation for the `,` opener.
    let field = format!("{} =\n        [ {entry} ]", list.field());
    let indent = entry_line_indent(text, close_idx);
    let opener = ensure_trailing_newline(before, &indent);
    Ok(format!("{opener}, {field}\n{indent}{after}"))
}

/// A manifest-write project-state refusal.
const fn refused(message: text::Message) -> CliError {
    CliError::ProjectRefused(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::ReservedPrefix;

    /// Create a fresh temp project directory with a minimal `src/Main.ipe`, so
    /// the reader's source-root existence check passes. Returns the project root.
    fn fresh_project(test_name: &str) -> PathBuf {
        let root = ipe_test_temp::temp_root().join(format!("ipe_pkg_manifest_{test_name}"));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("src");
        std::fs::create_dir_all(&src).expect("create src/");
        std::fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 0\n",
        )
        .expect("write Main.ipe");
        root
    }

    /// Read a `package.ipe` body against a fresh project root, returning the
    /// manifest or the error. The `package.ipe` is written into the project root.
    fn read(test_name: &str, source: &str) -> Result<ProjectManifest, CliError> {
        let root = fresh_project(test_name);
        let path = root.join(PACKAGE_IPE);
        std::fs::write(&path, source).expect("write package.ipe");
        let result = parse_package_manifest(&path);
        let _ = std::fs::remove_dir_all(&root);
        result
    }

    const HEADER: &str = "module Package exposing (package)\n\n";

    /// A project's `package.ipe` that is a link is refused, never followed to its target.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_package_ipe_is_refused() {
        let root = fresh_project("symlinked_package_ipe");
        let real = root.join("real-package.ipe");
        std::fs::write(
            &real,
            format!("{HEADER}package =\n    {{ name = \"linked\" }}\n"),
        )
        .expect("write the link target");
        let path = root.join(PACKAGE_IPE);
        std::os::unix::fs::symlink(&real, &path).expect("plant the package.ipe link");
        let result = parse_package_manifest(&path);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(
                result,
                Err(CliError::SourceRefused {
                    reason: crate::io_bounded::SourceRefusal::Symlink,
                    ..
                })
            ),
            "a linked package.ipe must be refused: {:?}",
            result.map(|m| m.name)
        );
    }

    /// A bare `package.ipe` filename (as a caller passes it from inside the
    /// project dir) has an EMPTY parent, not an absolute one. The
    /// path-containment root must resolve to the current directory, so a
    /// legitimate in-tree `src/` is accepted rather than refused as an escape.
    #[test]
    fn bare_filename_resolves_root_to_current_dir() {
        // A shared static mutex serialises the process-wide cwd change so parallel
        // tests never observe a transient cwd.
        static CWD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let root = fresh_project("bare_filename");
        std::fs::write(
            root.join(PACKAGE_IPE),
            format!("{HEADER}package =\n    {{ name = \"bare\" }}\n"),
        )
        .expect("write package.ipe");
        // The caller runs with cwd == project root and a bare path.
        let _guard = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = std::env::current_dir().expect("read cwd");
        std::env::set_current_dir(&root).expect("enter project dir");
        let result = parse_package_manifest(Path::new(PACKAGE_IPE));
        std::env::set_current_dir(&prev).expect("restore cwd");
        let _ = std::fs::remove_dir_all(&root);
        let m = result.expect("a bare package.ipe filename must parse from its own dir");
        assert_eq!(m.name, "bare");
    }

    #[test]
    fn minimal_manifest_names_the_package_and_defaults_everything() {
        let m = read(
            "minimal",
            &format!("{HEADER}package =\n    {{ name = \"my-app\" }}\n"),
        )
        .expect("minimal manifest must parse");
        assert_eq!(m.name, "my-app");
        assert_eq!(m.version, None);
        assert_eq!(m.driver, ipe_backend_rust::DbDriver::Sqlite);
        assert!(m.declared().is_empty());
        assert!(m.rust_ffi.dependencies.is_empty());
        assert!(m.capabilities.is_empty());
        assert!(m.capabilities_accept.is_empty());
        assert_eq!(m.wasm, WasmConfig::default());
        assert!(m.rust_ffi.wrapper.is_none());
        assert_eq!(
            m.static_request,
            crate::build_plan::StaticRequestLayer::default()
        );
    }

    #[test]
    fn every_field_round_trips() {
        let source = format!(
            "{HEADER}package =\n\
             \x20   {{ name = \"my-app\"\n\
             \x20   , version = \"0.3.0\"\n\
             \x20   , sourceRoot = \"src\"\n\
             \x20   , dependencies =\n\
             \x20       [ dep \"ipe-http\" \"^1.2\"\n\
             \x20       , depGitRev \"ipe-widgets\" \"https://example.test/w.git\" \"a1b2c3\"\n\
             \x20       , depGit \"ipe-plain\" \"https://example.test/p.git\"\n\
             \x20       , depPath \"ipe-local\" \"../local\"\n\
             \x20       ]\n\
             \x20   , rustDependencies =\n\
             \x20       [ rustDep \"uuid\" \"1.10\"\n\
             \x20       , rustDepWith \"image\" \"0.25\" [ \"png\", \"jpeg\" ]\n\
             \x20       ]\n\
             \x20   , capabilities =\n\
             \x20       {{ declares = [ Network, Clock ]\n\
             \x20       , accepts = [ Unsafe ]\n\
             \x20       }}\n\
             \x20   , wasm =\n\
             \x20       On\n\
             \x20           {{ mode = Render\n\
             \x20           , entry = \"src/Client.ipe\"\n\
             \x20           , mount = \"#app\"\n\
             \x20           , publicEnv = [ \"API_BASE_URL\", \"APP_VERSION\" ]\n\
             \x20           , optLevel = \"z\"\n\
             \x20           }}\n\
             \x20   , build =\n\
             \x20       {{ database = Postgres\n\
             \x20       , static = True\n\
             \x20       , target = Cross \"x86_64-unknown-linux-musl\"\n\
             \x20       , allocator = Dlmalloc\n\
             \x20       , cFree = True\n\
             \x20       }}\n\
             \x20   }}\n"
        );
        let m = read("full", &source).expect("full manifest must parse");
        assert_eq!(m.name, "my-app");
        assert_eq!(
            m.version,
            Some(semver::Version::parse("0.3.0").expect("semver"))
        );
        assert_eq!(m.driver, ipe_backend_rust::DbDriver::Postgres);

        assert_eq!(m.declared().len(), 4);
        assert!(matches!(
            m.declared().get("ipe-http"),
            Some(IpeDep::Index(_))
        ));
        assert!(matches!(
            m.declared().get("ipe-widgets"),
            Some(IpeDep::Git { rev: Some(r), .. }) if r == "a1b2c3"
        ));
        assert!(matches!(
            m.declared().get("ipe-plain"),
            Some(IpeDep::Git { rev: None, .. })
        ));
        assert!(matches!(
            m.declared().get("ipe-local"),
            Some(IpeDep::Path(_))
        ));

        assert_eq!(m.rust_ffi.dependencies.len(), 2);
        let image = ipe_ffi::driver::CrateName::parse("image").expect("crate name");
        assert_eq!(
            m.rust_ffi
                .dependencies
                .get(&image)
                .map(RustDepSpec::feature_names),
            Some(vec!["png".to_owned(), "jpeg".to_owned()])
        );

        assert_eq!(m.static_request.static_build, Some(true));
        assert_eq!(
            m.static_request.target.as_deref(),
            Some("x86_64-unknown-linux-musl")
        );
        assert_eq!(
            m.static_request.allocator,
            Some(crate::build_plan::AllocatorChoice::Dlmalloc)
        );
        assert_eq!(m.static_request.c_free, Some(true));

        let cap_names: Vec<&str> = m.capabilities.iter().map(|c| c.as_str()).collect();
        assert_eq!(cap_names, vec!["network", "clock"]);
        let accept_names: Vec<&str> = m.capabilities_accept.iter().map(|c| c.as_str()).collect();
        assert_eq!(accept_names, vec!["unsafe"]);

        let bundle = bundle_of(&m);
        assert_eq!(bundle.mode, WasmMode::Render);
        assert_eq!(bundle.entry.as_deref(), Some("src/Client.ipe"));
        assert_eq!(bundle.mount.as_deref(), Some("#app"));
        assert_eq!(
            bundle.public_env.to_names(),
            vec!["API_BASE_URL", "APP_VERSION"]
        );
        assert_eq!(bundle.opt_level.as_deref(), Some("z"));
    }

    #[test]
    fn accepts_the_schema_import() {
        let m = read(
            "schema_import",
            &format!(
                "{HEADER}import Ipe.Package exposing (..)\n\n\npackage =\n    {{ name = \"x\" }}\n"
            ),
        )
        .expect("the schema import is permitted");
        assert_eq!(m.name, "x");
    }

    // ── Rejections: totality (a clean diagnostic, never a panic) ──────────────

    /// Every rejection asserts a `ProjectRefused` (the reader's named-error channel)
    /// or a `ProjectRefused`/`Pipeline` — never a panic and never an `Ok`.
    fn assert_rejected(result: &Result<ProjectManifest, CliError>) {
        assert!(
            matches!(
                result,
                Err(CliError::ProjectRefused(_) | CliError::Pipeline { .. })
            ),
            "expected a clean rejection, got {result:?}"
        );
    }

    #[test]
    fn reject_non_schema_import() {
        let r = read(
            "reject_import",
            &format!("{HEADER}import Ipe.String\n\npackage =\n    {{ name = \"x\" }}\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_computed_field() {
        // A field written as a computed `if` expression, not a literal.
        let r = read(
            "reject_computed",
            &format!("{HEADER}package =\n    {{ name = if True then \"a\" else \"b\" }}\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_reference_to_another_binding() {
        // A second top-level binding referenced from the package value — the
        // reader forbids any binding other than `package`.
        let r = read(
            "reject_ref",
            &format!("{HEADER}n =\n    \"x\"\n\npackage =\n    {{ name = n }}\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_unknown_field() {
        let r = read(
            "reject_field",
            &format!("{HEADER}package =\n    {{ name = \"x\", nickname = \"y\" }}\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_non_record_body() {
        let r = read(
            "reject_non_record",
            &format!("{HEADER}package =\n    \"x\"\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_denylisted_public_env() {
        let r = read(
            "reject_secret_env",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", wasm = On {{ mode = Render, publicEnv = [ \"DATABASE_URL\" ] }} }}\n"
            ),
        );
        assert_rejected(&r);
        if let Err(CliError::ProjectRefused(msg)) = &r {
            assert!(
                msg.contains("DATABASE_URL"),
                "error names the secret: {msg}"
            );
        }
    }

    /// Read `source` against a fresh project root holding `icon` at `assets/icon.png`.
    fn read_with_icon(
        test_name: &str,
        source: &str,
        icon: &[u8],
    ) -> Result<ProjectManifest, CliError> {
        let root = fresh_project(test_name);
        std::fs::create_dir_all(root.join("assets")).expect("create assets/");
        std::fs::write(root.join("assets").join("icon.png"), icon).expect("write icon");
        let path = root.join(PACKAGE_IPE);
        std::fs::write(&path, source).expect("write package.ipe");
        let result = parse_package_manifest(&path);
        let _ = std::fs::remove_dir_all(&root);
        result
    }

    /// A manifest with `icon` (when given) and `delivery.browser` set to `browser`.
    fn install_manifest(icon: Option<&str>, browser: &str) -> String {
        let icon = icon.map_or_else(String::new, |icon| format!(", icon = {icon:?}"));
        format!(
            "{HEADER}package =\n    {{ name = \"x\"{icon}, delivery = {{ browser = {browser} }} }}\n"
        )
    }

    /// The `:LINE:COL:` a located refusal at the first `needle` in `source` carries.
    fn located_at(source: &str, needle: &str) -> String {
        let off = source.find(needle).expect("needle in source");
        let (line, col) = line_col(source, u32::try_from(off).expect("offset fits u32"));
        format!(":{line}:{col}:")
    }

    #[test]
    fn installable_without_icon_is_refused_at_installable() {
        let source = install_manifest(None, "{ installable = True }");
        let result = read("installable_without_icon", &source);
        let expected = text::msg::manifest_installable_without_icon().to_string();
        let at = located_at(&source, "installable");
        assert!(
            matches!(&result, Err(CliError::ProjectRefused(msg))
                if msg.contains(&expected) && msg.contains(&at)),
            "`installable = True` with no `icon` is refused at `installable` ({at}): {:?}",
            result.map(|m| m.name)
        );
    }

    #[test]
    fn installable_must_be_a_bool_literal() {
        let source = install_manifest(Some("assets/icon.png"), "{ installable = \"yes\" }");
        let result = read_with_icon(
            "installable_not_bool",
            &source,
            &pwa_icon::test_png(512, 512),
        );
        assert!(
            matches!(&result, Err(CliError::ProjectRefused(msg))
                if msg.contains("expected `True` or `False`")),
            "`installable = \"yes\"` is the bool type refusal: {:?}",
            result.map(|m| m.name)
        );
    }

    #[test]
    fn installable_absent_or_false_is_off() {
        let icon = pwa_icon::test_png(512, 512);
        for (tag, browser) in [
            ("absent", "{ basePath = \"/\" }"),
            ("false", "{ installable = False }"),
        ] {
            let source = install_manifest(Some("assets/icon.png"), browser);
            let manifest = read_with_icon(&format!("installable_off_{tag}"), &source, &icon)
                .expect("an install-off manifest reads");
            assert_eq!(manifest.delivery.browser.install, Install::Off, "{tag}");
        }
        let manifest = read(
            "installable_no_browser",
            &format!("{HEADER}package = {{ name = \"x\" }}\n"),
        )
        .expect("a manifest without delivery reads");
        assert_eq!(manifest.delivery.browser.install, Install::Off);
    }

    #[test]
    fn installable_with_a_fit_icon_is_on() {
        let source = install_manifest(Some("assets/icon.png"), "{ installable = True }");
        let manifest = read_with_icon("installable_on", &source, &pwa_icon::test_png(512, 512))
            .expect("an installable manifest with a fit icon reads");
        assert!(
            matches!(&manifest.delivery.browser.install, Install::On(icon) if icon.side().get() == 512),
            "{:?}",
            manifest.delivery.browser.install
        );
    }

    #[test]
    fn installable_with_an_unfit_icon_is_refused_at_icon() {
        let source = install_manifest(Some("assets/icon.png"), "{ installable = True }");
        let at = located_at(&source, "\"assets/icon.png\"");
        let cases: [(&str, Vec<u8>, String); 3] = [
            (
                "not_png",
                b"GIF89a\x00\x02\x00\x02".to_vec(),
                text::msg::manifest_icon_not_png(&"\"assets/icon.png\"").to_string(),
            ),
            (
                "not_square",
                pwa_icon::test_png(512, 256),
                text::msg::manifest_icon_not_square(&"\"assets/icon.png\"", &512, &256).to_string(),
            ),
            (
                "too_small",
                pwa_icon::test_png(191, 191),
                text::msg::manifest_icon_too_small(&"\"assets/icon.png\"", &191, &192).to_string(),
            ),
        ];
        for (tag, icon, expected) in cases {
            let result = read_with_icon(&format!("installable_unfit_{tag}"), &source, &icon);
            assert!(
                matches!(&result, Err(CliError::ProjectRefused(msg))
                    if msg.contains(&expected) && msg.contains(&at)),
                "{tag}: refused at the icon ({at}) with {expected:?}: {:?}",
                result.map(|m| m.name)
            );
        }
    }

    #[test]
    fn installable_with_an_icon_outside_the_root_is_refused() {
        let source = install_manifest(Some("../outside.png"), "{ installable = True }");
        let result = read_with_icon(
            "installable_icon_escape",
            &source,
            &pwa_icon::test_png(512, 512),
        );
        assert!(
            matches!(result, Err(CliError::PathEscape { .. })),
            "an icon outside the project root is refused: {:?}",
            result.map(|m| m.name)
        );
    }

    #[test]
    fn an_unknown_browser_field_names_every_field() {
        let source = install_manifest(None, "{ themeColor = \"#000\" }");
        let result = read("unknown_browser_field", &source);
        assert!(
            matches!(&result, Err(CliError::ProjectRefused(msg))
                if msg.contains("`themeColor` is not a browser field")
                    && msg.contains("`basePath`")
                    && msg.contains("`installable`")),
            "{:?}",
            result.map(|m| m.name)
        );
    }

    /// The field names of `BrowserConfig` in the `Ipe.Package` schema are the fields the reader accepts.
    #[test]
    fn browser_fields_match_the_package_schema() {
        let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../stdlib/Ipe/Package.ipe");
        let schema = std::fs::read_to_string(&schema_path).expect("read Ipe.Package schema");
        let (_, alias) = schema
            .split_once("type alias BrowserConfig =")
            .expect("BrowserConfig alias in the schema");
        let (record, _) = alias.split_once('}').expect("BrowserConfig record closes");
        let schema_fields: Vec<&str> = record
            .split(['{', ','])
            .filter_map(|field| field.split_once(':'))
            .map(|(name, _)| name.trim())
            .collect();
        let reader_fields: Vec<&str> = BROWSER_FIELDS.iter().map(|(name, _)| *name).collect();
        assert_eq!(schema_fields, reader_fields);
    }

    /// The field names of `Delivery` in the `Ipe.Package` schema are the fields the reader accepts.
    #[test]
    fn delivery_fields_match_the_package_schema() {
        let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../stdlib/Ipe/Package.ipe");
        let schema = std::fs::read_to_string(&schema_path).expect("read Ipe.Package schema");
        let (_, alias) = schema
            .split_once("type alias Delivery =")
            .expect("Delivery alias in the schema");
        let (record, _) = alias.split_once('}').expect("Delivery record closes");
        let schema_fields: Vec<&str> = record
            .split(['{', ','])
            .filter_map(|field| field.split_once(':'))
            .map(|(name, _)| name.trim())
            .collect();
        let reader_fields: Vec<&str> = DELIVERY_FIELDS.iter().map(|(name, _)| *name).collect();
        assert_eq!(schema_fields, reader_fields);
    }

    /// The `Capabilities` alias of the `Ipe.Package` schema declares exactly the
    /// fields the reader accepts, and `ControlModel` exactly its constructors.
    #[test]
    fn capabilities_fields_match_the_package_schema() {
        let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../stdlib/Ipe/Package.ipe");
        let schema = std::fs::read_to_string(&schema_path).expect("read Ipe.Package schema");
        let (_, alias) = schema
            .split_once("type alias Capabilities =")
            .expect("Capabilities alias in the schema");
        let (record, _) = alias.split_once('}').expect("Capabilities record closes");
        let schema_fields: Vec<&str> = record
            .split(['{', ','])
            .filter_map(|field| field.split_once(':'))
            .map(|(name, _)| name.trim())
            .collect();
        let reader_fields: Vec<&str> = CAPABILITIES_FIELDS.iter().map(|(name, _)| *name).collect();
        assert_eq!(schema_fields, reader_fields);

        let (_, union) = schema
            .split_once("type ControlModel\n")
            .expect("ControlModel union in the schema");
        let (union, _) = union.split_once("\n\n").expect("ControlModel union ends");
        let schema_ctors: Vec<&str> = union
            .lines()
            .filter_map(|line| line.trim().strip_prefix(['=', '|']))
            .map(str::trim)
            .collect();
        let reader_ctors: Vec<&str> = CONTROL_MODEL_CTORS.iter().map(|(name, _)| *name).collect();
        assert_eq!(schema_ctors, reader_ctors);
        for (name, model) in CONTROL_MODEL_CTORS {
            assert_eq!(control_model_ctor_name(model), name);
        }
    }

    /// An unknown `capabilities` field is refused naming every accepted field.
    #[test]
    fn an_unknown_capabilities_field_names_every_field() {
        let source = format!(
            "{HEADER}package =\n    {{ name = \"x\", capabilities = {{ refuses = [] }} }}\n"
        );
        let result = read("unknown_capabilities_field", &source);
        assert!(
            matches!(&result, Err(CliError::ProjectRefused(msg))
                if msg.contains("`refuses` is not a capabilities field")
                    && msg.contains("`declares`, `accepts`, or `acceptsControl`")),
            "{:?}",
            result.map(|m| m.name)
        );
    }

    /// Read a manifest whose `delivery.browser.basePath` is the string `raw`.
    ///
    /// `raw` is printable ASCII without `"` or `\`, so its Rust `{:?}` form is
    /// also its Ipê string literal.
    fn read_base_path(test_name: &str, raw: &str) -> Result<ProjectManifest, CliError> {
        read(
            test_name,
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", delivery = {{ browser = {{ basePath = {raw:?} }} }} }}\n"
            ),
        )
    }

    /// The refusal text a `basePath` read returned, or `None` when it was
    /// accepted or refused through another channel.
    fn base_path_refusal_text(test_name: &str, raw: &str) -> Option<String> {
        match read_base_path(test_name, raw) {
            Err(CliError::ProjectRefused(msg)) => Some(msg.to_string()),
            _ => None,
        }
    }

    #[test]
    fn manifest_base_path_refused_with_key() {
        let refusal = base_path_refusal_text("base_path_refused_with_key", "app/");
        let expected = text::msg::manifest_base_path_no_leading_slash(&"\"app/\"").to_string();
        assert!(
            refusal
                .as_deref()
                .is_some_and(|msg| msg.contains("delivery.browser.basePath")
                    && msg.contains(&expected)
                    && msg.contains("package.ipe:")),
            "`basePath = \"app/\"` is a located manifest refusal naming the key and \
             the missing leading slash: {refusal:?}"
        );
    }

    #[test]
    fn manifest_base_path_absent_is_root() {
        let manifest = read(
            "base_path_absent_is_root",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", delivery = {{ desktop = {{ title = \"t\" }} }} }}\n"
            ),
        )
        .expect("a manifest without `browser` parses");
        assert_eq!(manifest.delivery.browser.base, MountBase::root());
        let bare = read(
            "base_path_absent_no_delivery",
            &format!("{HEADER}package =\n    {{ name = \"x\" }}\n"),
        )
        .expect("a manifest without `delivery` parses");
        assert_eq!(bare.delivery.browser.base, MountBase::root());
    }

    /// Which refusal a row exercises; the exhaustive `match` makes a new
    /// [`MountBaseRefusal`] variant a build error here until it has a row.
    const fn refusal_slot(refusal: &MountBaseRefusal) -> usize {
        match refusal {
            MountBaseRefusal::TooLong { .. } => 0,
            MountBaseRefusal::NoLeadingSlash => 1,
            MountBaseRefusal::TrailingSlash => 2,
            MountBaseRefusal::EmptySegment => 3,
            MountBaseRefusal::DotSegment => 4,
            MountBaseRefusal::Reserved { .. } => 5,
        }
    }

    #[test]
    fn manifest_base_path_refuses_each_variant() {
        let too_long = format!("/{}", "a".repeat(MAX_MOUNT_BASE_LEN));
        let quoted = |raw: &str| format!("{raw:?}");
        let rows: [(&str, &str, MountBaseRefusal, text::Message); 9] = [
            (
                "base_path_too_long",
                too_long.as_str(),
                MountBaseRefusal::TooLong {
                    len: MAX_MOUNT_BASE_LEN.saturating_add(1),
                },
                text::msg::manifest_base_path_too_long(
                    &(MAX_MOUNT_BASE_LEN.saturating_add(1)),
                    &MAX_MOUNT_BASE_LEN,
                ),
            ),
            (
                "base_path_no_leading_slash",
                "app",
                MountBaseRefusal::NoLeadingSlash,
                text::msg::manifest_base_path_no_leading_slash(&quoted("app")),
            ),
            (
                "base_path_trailing_slash",
                "/app/",
                MountBaseRefusal::TrailingSlash,
                text::msg::manifest_base_path_trailing_slash(&quoted("/app/")),
            ),
            (
                "base_path_double_slash",
                "//",
                MountBaseRefusal::TrailingSlash,
                text::msg::manifest_base_path_trailing_slash(&quoted("//")),
            ),
            (
                "base_path_empty_segment",
                "/a//b",
                MountBaseRefusal::EmptySegment,
                text::msg::manifest_base_path_empty_segment(&quoted("/a//b")),
            ),
            (
                "base_path_dot_dot_segment",
                "/..",
                MountBaseRefusal::DotSegment,
                text::msg::manifest_base_path_dot_segment(&quoted("/..")),
            ),
            (
                "base_path_dot_segment",
                "/a/./b",
                MountBaseRefusal::DotSegment,
                text::msg::manifest_base_path_dot_segment(&quoted("/a/./b")),
            ),
            (
                "base_path_percent",
                "/a%2Fb",
                MountBaseRefusal::Reserved { byte: b'%' },
                text::msg::manifest_base_path_reserved_byte(&quoted("/a%2Fb"), &"0x25"),
            ),
            (
                "base_path_query",
                "/a?b",
                MountBaseRefusal::Reserved { byte: b'?' },
                text::msg::manifest_base_path_reserved_byte(&quoted("/a?b"), &"0x3F"),
            ),
        ];
        let mut covered = [false; 6];
        for (test_name, raw, refusal, expected) in &rows {
            assert_eq!(
                MountBase::parse(raw).as_ref().err(),
                Some(refusal),
                "row {test_name} exercises the refusal it names"
            );
            if let Some(slot) = covered.get_mut(refusal_slot(refusal)) {
                *slot = true;
            }
            let got = base_path_refusal_text(test_name, raw);
            assert!(
                got.as_deref()
                    .is_some_and(|msg| msg.contains("delivery.browser.basePath")
                        && msg.contains(expected.as_str())),
                "{test_name}: expected {expected:?}, got {got:?}"
            );
        }
        assert!(
            covered.iter().all(|seen| *seen),
            "every refusal variant reaches the manifest: {covered:?}"
        );
        assert!(
            base_path_refusal_text("base_path_too_long_quiet", &too_long)
                .is_some_and(|msg| !msg.contains(&too_long)),
            "a too-long base is not echoed back"
        );
    }

    #[test]
    fn manifest_base_path_admits_the_grammar() {
        let at_limit = format!("/{}", "a".repeat(MAX_MOUNT_BASE_LEN.saturating_sub(1)));
        let rows: [(&str, &str, &str); 5] = [
            ("base_path_root_slash", "/", ""),
            ("base_path_root_empty", "", ""),
            ("base_path_one_segment", "/app", "/app"),
            ("base_path_unreserved", "/a-b.c_d~e/f9", "/a-b.c_d~e/f9"),
            ("base_path_at_limit", at_limit.as_str(), at_limit.as_str()),
        ];
        for (test_name, raw, prefix) in rows {
            let manifest = read_base_path(test_name, raw);
            assert!(
                manifest
                    .as_ref()
                    .is_ok_and(|m| m.delivery.browser.base.prefix() == prefix),
                "{test_name}: `basePath = {raw:?}` is admitted with prefix {prefix:?}: {:?}",
                manifest.as_ref().err()
            );
        }
    }

    /// Read a manifest whose `wasm` field allowlists `entries` (each already a
    /// quoted Ipê string literal).
    fn read_public_env_list(
        test_name: &str,
        entries: &[&str],
    ) -> Result<ProjectManifest, CliError> {
        let list = entries.join(", ");
        read(
            test_name,
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", wasm = On {{ mode = Render, publicEnv = [ {list} ] }} }}\n"
            ),
        )
    }

    /// The refusal reason a `publicEnv` read returned, or `None` when it was
    /// accepted or refused through another channel.
    fn public_env_refusal(test_name: &str, entries: &[&str]) -> Option<String> {
        match read_public_env_list(test_name, entries) {
            Err(CliError::ProjectRefused(msg)) => Some(msg.to_string()),
            _ => None,
        }
    }

    #[test]
    fn reject_temp_root_public_env_in_any_case() {
        for (i, name) in ["TMPDIR", "TMP", "TEMP", "tmpdir", "Temp"]
            .iter()
            .enumerate()
        {
            let msg = public_env_refusal(&format!("reject_temp_env_{i}"), &[&format!("{name:?}")]);
            assert!(
                msg.as_deref()
                    .is_some_and(|m| m.contains(*name) && m.contains("temp root")),
                "{name} must be refused as the temp root, naming it: {msg:?}"
            );
        }
    }

    #[test]
    fn reject_home_public_env() {
        for (i, name) in ["HOME", "USERPROFILE", "HomePath"].iter().enumerate() {
            let msg = public_env_refusal(&format!("reject_home_env_{i}"), &[&format!("{name:?}")]);
            assert!(
                msg.as_deref()
                    .is_some_and(|m| m.contains(*name) && m.contains("home directory")),
                "{name} must be refused as a home variable, naming it: {msg:?}"
            );
        }
    }

    #[test]
    fn reject_ill_formed_public_env_name() {
        for (i, name) in ["", "1ST", "A-B", "A B", "A=B", "\u{c9}TAT"]
            .iter()
            .enumerate()
        {
            let msg = public_env_refusal(&format!("reject_bad_env_{i}"), &[&format!("\"{name}\"")]);
            assert!(
                msg.as_deref()
                    .is_some_and(|m| m.contains("not an environment variable name")),
                "{name:?} must be refused as ill-formed: {msg:?}"
            );
        }
    }

    #[test]
    fn reject_duplicate_public_env_ignoring_case() {
        for (i, pair) in [
            ["\"APP_VERSION\"", "\"APP_VERSION\""],
            ["\"APP_VERSION\"", "\"app_version\""],
        ]
        .iter()
        .enumerate()
        {
            let msg = public_env_refusal(&format!("reject_dup_env_{i}"), pair);
            assert!(
                msg.as_deref()
                    .is_some_and(|m| m.contains("repeats") && m.contains("APP_VERSION")),
                "a repeated entry must be refused, naming the first: {msg:?}"
            );
        }
    }

    #[test]
    fn secret_public_env_refusals_are_unchanged() {
        for (i, name) in [
            "DATABASE_URL",
            "STRIPE_SECRET_KEY",
            "IPE_ANYTHING",
            "api_key",
        ]
        .iter()
        .enumerate()
        {
            let msg =
                public_env_refusal(&format!("reject_secret_env_{i}"), &[&format!("{name:?}")]);
            assert!(
                msg.as_deref()
                    .is_some_and(|m| m.contains(*name) && m.contains("secret-name denylist")),
                "{name} must be refused by the secret-name denylist: {msg:?}"
            );
        }
    }

    #[test]
    fn neighbouring_public_env_names_stay_allowed() {
        let m = read_public_env_list(
            "ok_env_neighbours",
            &[
                "\"TMPDIR_HINT\"",
                "\"TEMPLATE_ID\"",
                "\"HOME_URL\"",
                "\"_X1\"",
            ],
        )
        .expect("names that only embed a refused name are accepted");
        assert_eq!(
            bundle_of(&m).public_env.to_names(),
            vec!["TMPDIR_HINT", "TEMPLATE_ID", "HOME_URL", "_X1"]
        );
    }

    /// A `package.ipe` whose `delivery` record is `delivery` and whose
    /// `capabilities.accepts` list is `accepts`.
    fn delivery_manifest(delivery: &str, accepts: &str) -> String {
        format!(
            "{HEADER}package =\n    {{ name = \"x\"\n    , capabilities = {{ accepts = [ {accepts} ] }}\n    , delivery = {delivery}\n    }}\n"
        )
    }

    /// The refusal text a read returned, or `None` when it was accepted.
    fn refusal_text(test_name: &str, source: &str) -> Option<String> {
        match read(test_name, source) {
            Err(CliError::ProjectRefused(msg)) => Some(msg.to_string()),
            _ => None,
        }
    }

    /// The `delivery` record listing `servers` (each already a quoted string).
    fn servers_delivery(servers: &[String]) -> String {
        format!("{{ servers = [ {} ] }}", servers.join(", "))
    }

    #[test]
    fn manifest_servers_parse_once_into_origins() {
        let manifest = read(
            "servers_parse_once",
            &delivery_manifest(
                &servers_delivery(&[
                    "\"https://media.example:8443\"".to_owned(),
                    "\"https://api.example\"".to_owned(),
                ]),
                "",
            ),
        )
        .expect("two legal origins parse");
        let authorities: Vec<&str> = manifest
            .delivery
            .servers
            .origins()
            .map(ServerOrigin::authority)
            .collect();
        assert_eq!(authorities, ["api.example", "media.example:8443"]);
        let bare = read(
            "servers_absent_is_offline",
            &format!("{HEADER}package =\n    {{ name = \"x\" }}\n"),
        )
        .expect("a manifest without `delivery` parses");
        assert!(bare.delivery.servers.is_empty(), "no `servers` is offline");
    }

    #[test]
    fn manifest_servers_refusal_names_the_key_and_the_entry() {
        let refusal = refusal_text(
            "servers_refusal_names_entry",
            &delivery_manifest(
                &servers_delivery(&["\"http://api.example\"".to_owned()]),
                "",
            ),
        );
        assert!(
            refusal
                .as_deref()
                .is_some_and(|msg| msg.contains("delivery.servers")
                    && msg.contains("\"http://api.example\"")
                    && msg.contains(&ServerOriginRefusal::NotHttps.to_string())
                    && msg.contains("package.ipe:")),
            "a refused origin is a located refusal naming the key, the entry and the \
             reason: {refusal:?}"
        );
        let too_long = format!("https://{}.example", "a".repeat(300));
        let hidden = refusal_text(
            "servers_refusal_hides_long_entry",
            &delivery_manifest(&servers_delivery(&[format!("{too_long:?}")]), ""),
        );
        assert!(
            hidden
                .as_deref()
                .is_some_and(|msg| msg.contains("delivery.servers") && !msg.contains(&too_long)),
            "a too-long entry is refused without being echoed: {hidden:?}"
        );
    }

    #[test]
    fn manifest_servers_refuse_a_seventeenth_entry() {
        let origins = |count: usize| -> Vec<String> {
            (0..count)
                .map(|n| format!("\"https://s{n}.example\""))
                .collect()
        };
        assert!(
            read(
                "servers_sixteen_accepted",
                &delivery_manifest(&servers_delivery(&origins(MAX_SERVER_ORIGINS)), ""),
            )
            .is_ok_and(|m| m.delivery.servers.len() == MAX_SERVER_ORIGINS),
            "{MAX_SERVER_ORIGINS} origins are a list"
        );
        let refusal = refusal_text(
            "servers_seventeen_refused",
            &delivery_manifest(&servers_delivery(&origins(MAX_SERVER_ORIGINS + 1)), ""),
        );
        assert!(
            refusal
                .as_deref()
                .is_some_and(|msg| msg.contains("delivery.servers") && msg.contains("at most")),
            "one origin past the bound is refused: {refusal:?}"
        );
    }

    #[test]
    fn manifest_servers_refuse_a_repeat() {
        let refusal = refusal_text(
            "servers_repeat_refused",
            &delivery_manifest(
                &servers_delivery(&[
                    "\"https://api.example\"".to_owned(),
                    "\"https://api.example\"".to_owned(),
                ]),
                "",
            ),
        );
        assert!(
            refusal.as_deref().is_some_and(|msg| msg.contains("twice")),
            "a repeated origin is refused: {refusal:?}"
        );
    }

    /// The `delivery` record listing `frames` (each already written as a
    /// manifest expression).
    fn frames_delivery(frames: &[String]) -> String {
        format!("{{ frameOrigins = [ {} ] }}", frames.join(", "))
    }

    /// R5: every refused `frameOrigins` shape is a located refusal naming the
    /// key; a non-list, a non-string entry, a repeat, one entry past the cap
    /// and a too-long entry are each refused, and the long one is not echoed.
    #[test]
    fn manifest_frame_origins_refusals_are_located() {
        let located = |test_name: &str, delivery: &str, also: &str| {
            let refusal = refusal_text(test_name, &delivery_manifest(delivery, ""));
            assert!(
                refusal
                    .as_deref()
                    .is_some_and(|msg| msg.contains("package.ipe:") && msg.contains(also)),
                "{test_name}: {refusal:?}"
            );
            refusal.unwrap_or_default()
        };
        let accepted = read(
            "frames_parse_once",
            &delivery_manifest(
                &frames_delivery(&[
                    "\"https://player.example\"".to_owned(),
                    "\"https://a.example:8443\"".to_owned(),
                ]),
                "",
            ),
        );
        assert!(
            accepted.is_ok_and(|m| m.delivery.frame_origins.len() == 2),
            "two legal origins parse"
        );
        let bare = read(
            "frames_absent_is_none",
            &format!("{HEADER}package =\n    {{ name = \"x\" }}\n"),
        );
        assert!(
            bare.is_ok_and(|m| m.delivery.frame_origins.is_empty()),
            "no `frameOrigins` trusts no frame"
        );
        located(
            "frames_not_a_list",
            "{ frameOrigins = \"https://a.example\" }",
            "list",
        );
        located(
            "frames_not_a_string",
            &frames_delivery(&["Production".to_owned()]),
            "string",
        );
        let shown = located(
            "frames_bad_entry",
            &frames_delivery(&["\"http://a.example\"".to_owned()]),
            "delivery.frameOrigins",
        );
        assert!(shown.contains("\"http://a.example\""), "{shown}");
        located(
            "frames_repeat",
            &frames_delivery(&[
                "\"https://a.example\"".to_owned(),
                "\"https://a.example\"".to_owned(),
            ]),
            "twice",
        );
        let over: Vec<String> = (0..=MAX_FRAME_ORIGINS)
            .map(|n| format!("\"https://f{n}.example\""))
            .collect();
        located("frames_over_cap", &frames_delivery(&over), "at most");
        let too_long = format!("https://{}.example", "a".repeat(300));
        let hidden = located(
            "frames_too_long",
            &frames_delivery(&[format!("{too_long:?}")]),
            "delivery.frameOrigins",
        );
        assert!(!hidden.contains(&too_long), "{hidden}");
        located(
            "frames_unknown_field",
            "{ frameOrigin = [] }",
            "`frameOrigins`",
        );
    }

    /// R6: a non-empty `frameOrigins` beside a `ships` entry that runs in a
    /// desktop, Android or iOS shell is refused at the list, naming the
    /// shell; a served entry or an empty list is accepted.
    #[test]
    fn manifest_refuses_frame_origins_with_a_shell() {
        let manifest = |ships: ShipEntry, frames: &str| {
            format!(
                "{HEADER}package =\n    {{ name = \"x\", delivery = {{ ships = [ {} ], frameOrigins = [ {frames} ] }} }}\n",
                ships.builder_word()
            )
        };
        let listed = "\"https://player.example\"";
        for (entry, shell) in [
            (ShipEntry::Desktop, "desktop"),
            (ShipEntry::ClientDesktop, "desktop"),
            (ShipEntry::ClientAndroid, "Android"),
            (ShipEntry::ClientIos, "iOS"),
        ] {
            let refusal = refusal_text("frames_on_shell", &manifest(entry, listed));
            assert!(
                refusal
                    .as_deref()
                    .is_some_and(|msg| msg.contains("package.ipe:")
                        && msg.contains("delivery.frameOrigins")
                        && msg.contains(&format!("a {shell} shell"))),
                "{entry:?}: {refusal:?}"
            );
            assert!(
                read("frames_empty_on_shell", &manifest(entry, "")).is_ok(),
                "{entry:?}: an empty list trusts no frame and is accepted"
            );
        }
        assert!(
            read("frames_on_served", &manifest(ShipEntry::Client, listed)).is_ok_and(|m| m
                .delivery
                .frame_origins
                .len()
                == 1),
            "a served client may frame"
        );
    }

    /// A `delivery.mobile` record carrying push identifiers, with `api_key` as
    /// the Firebase API key.
    fn push_delivery(api_key: &str) -> String {
        format!(
            "{{ mobile = {{ bundleId = \"io.acme.app\", push = {{ apns = Production, fcm = {{ projectId = \"example-app\", applicationId = \"1:123:android:abc\", apiKey = {api_key:?}, senderId = \"123\" }} }} }} }}"
        )
    }

    #[test]
    fn manifest_repeated_record_field_is_refused() {
        let twice_key = refusal_text(
            "push_api_key_twice_refused",
            &delivery_manifest(
                "{ mobile = { bundleId = \"io.acme.app\", push = { apns = Production, fcm = { projectId = \"example-app\", applicationId = \"1:123:android:abc\", apiKey = \"AIza-first\", apiKey = \"AIza-second\", senderId = \"123\" } } } }",
                "JsPort Push",
            ),
        );
        assert!(
            twice_key
                .as_deref()
                .is_some_and(|msg| msg.contains("`apiKey` is set twice")),
            "a repeated fcm field is refused, never last-wins: {twice_key:?}"
        );
        let twice_servers = refusal_text(
            "servers_key_twice_refused",
            &delivery_manifest(
                "{ servers = [ \"https://a.example\" ], servers = [ \"https://b.example\" ] }",
                "",
            ),
        );
        assert!(
            twice_servers
                .as_deref()
                .is_some_and(|msg| msg.contains("`servers` is set twice")),
            "a repeated delivery field is refused: {twice_servers:?}"
        );
        assert!(
            read(
                "servers_key_once_accepted",
                &delivery_manifest("{ servers = [ \"https://a.example\" ] }", ""),
            )
            .is_ok(),
            "the same record with the field once reads"
        );
    }

    #[test]
    fn manifest_push_is_refused_without_the_accept() {
        let refusal = refusal_text(
            "push_without_accept_refused",
            &delivery_manifest(&push_delivery("AIza-key_1"), ""),
        );
        assert!(
            refusal.as_deref().is_some_and(
                |msg| msg.contains("delivery.mobile.push") && msg.contains("JsPort Push")
            ),
            "push identifiers without the accepted capability are refused: {refusal:?}"
        );
        let manifest = read(
            "push_with_accept_accepted",
            &delivery_manifest(&push_delivery("AIza-key_1"), "JsPort Push"),
        )
        .expect("push identifiers with the accepted capability parse");
        let push = manifest
            .mobile_push()
            .ok()
            .flatten()
            .expect("an accepted, configured push is returned");
        assert_eq!(push.apns, ApnsEnvironment::Production);
        assert_eq!(push.fcm.api_key.as_str(), "AIza-key_1");
    }

    #[test]
    fn manifest_bundle_id_outside_the_grammar_is_refused_without_echo() {
        let refusal = refusal_text(
            "bundle_id_hyphen_refused",
            &delivery_manifest("{ mobile = { bundleId = \"com.my-app\" } }", ""),
        );
        assert!(
            refusal.as_deref().is_some_and(|msg| {
                msg.contains("`delivery.mobile.bundleId` is refused")
                    && msg.contains("two or more `.`-separated labels")
                    && !msg.contains("my-app")
            }),
            "a hyphenated bundleId is refused with the grammar and no echo: {refusal:?}"
        );
        let one_label = refusal_text(
            "bundle_id_one_label_refused",
            &delivery_manifest("{ mobile = { bundleId = \"myapp\" } }", ""),
        );
        assert!(
            one_label.as_deref().is_some_and(
                |msg| msg.contains(bundle_id_refusal(&BundleIdRefusal::OneLabel).as_str())
            ),
            "a one-label bundleId is refused with the one-label text: {one_label:?}"
        );
    }

    #[test]
    fn manifest_bundle_id_refusal_text_covers_every_refusal() {
        for refusal in [
            BundleIdRefusal::Empty,
            BundleIdRefusal::TooLong { len: 200 },
            BundleIdRefusal::Byte { byte: b'-' },
            BundleIdRefusal::EmptyLabel,
            BundleIdRefusal::LabelStartsWithDigit,
            BundleIdRefusal::OneLabel,
            BundleIdRefusal::ReservedWord { word: "class" },
            BundleIdRefusal::JavaPlatformPackage,
            BundleIdRefusal::StoreReserved {
                prefix: ReservedPrefix::ComApple,
            },
            BundleIdRefusal::StoreReserved {
                prefix: ReservedPrefix::ComExample,
            },
        ] {
            let names = match refusal {
                BundleIdRefusal::Empty
                | BundleIdRefusal::EmptyLabel
                | BundleIdRefusal::LabelStartsWithDigit
                | BundleIdRefusal::OneLabel => None,
                BundleIdRefusal::TooLong { .. } => Some("200".to_owned()),
                BundleIdRefusal::Byte { .. } => Some("0x2D".to_owned()),
                BundleIdRefusal::ReservedWord { word } => Some(format!("`{word}`")),
                BundleIdRefusal::JavaPlatformPackage => Some("`java`".to_owned()),
                BundleIdRefusal::StoreReserved { prefix } => {
                    Some(format!("`{}`", prefix.spelled()))
                }
            };
            let shown = bundle_id_refusal(&refusal);
            assert!(
                shown.contains("`delivery.mobile.bundleId` is refused")
                    && shown.contains(BUNDLE_ID_EXAMPLE)
                    && names.as_deref().is_none_or(|name| shown.contains(name)),
                "{refusal:?}: {shown}"
            );
        }
    }

    #[test]
    fn manifest_bundle_id_under_a_store_prefix_is_refused_without_echo() {
        let source = delivery_manifest("{ mobile = { bundleId = \"Com.Apple.Shop\" } }", "");
        let refusal = refusal_text("bundle_id_store_reserved_refused", &source);
        let at = located_at(&source, "\"Com.Apple.Shop\"");
        let expected = bundle_id_refusal(&BundleIdRefusal::StoreReserved {
            prefix: ReservedPrefix::ComApple,
        });
        assert!(
            refusal.as_deref().is_some_and(|msg| {
                msg.contains(expected.as_str())
                    && msg.contains(&at)
                    && msg.contains("`com.apple`")
                    && !msg.contains("Com.Apple")
                    && !msg.contains("Shop")
            }),
            "a store-reserved bundleId is refused at the field ({at}) by the table spelling, never echoed: {refusal:?}"
        );
    }

    #[test]
    fn manifest_bundle_id_refusal_remedy_parses() {
        let manifest = read(
            "bundle_id_remedy_accepted",
            &delivery_manifest(
                &format!("{{ mobile = {{ bundleId = {BUNDLE_ID_EXAMPLE:?} }} }}"),
                "",
            ),
        )
        .expect("the bundleId the refusal text advises parses");
        assert_eq!(
            manifest
                .delivery
                .mobile
                .bundle_id
                .as_ref()
                .map(BundleId::as_str),
            Some(BUNDLE_ID_EXAMPLE)
        );
        let absent = read(
            "bundle_id_absent",
            &delivery_manifest("{ mobile = { orientation = Landscape } }", ""),
        )
        .expect("a mobile record without bundleId parses");
        assert_eq!(absent.delivery.mobile.bundle_id, None);
        assert_eq!(
            absent.delivery.mobile.orientation,
            ScreenOrientation::Landscape
        );
    }

    #[test]
    fn manifest_push_accept_without_identifiers_is_unconfigured() {
        let manifest = read(
            "push_accept_without_identifiers",
            &delivery_manifest("{ mobile = { bundleId = \"io.acme.app\" } }", "JsPort Push"),
        )
        .expect("the manifest reads; a web-only bundle needs no identifiers");
        assert!(
            manifest.mobile_push().is_err(),
            "a mobile pack accepting push without identifiers is refused"
        );
        let offline = read(
            "push_neither_accept_nor_identifiers",
            &delivery_manifest("{ mobile = { bundleId = \"io.acme.app\" } }", ""),
        )
        .expect("a manifest without push parses");
        assert!(
            matches!(offline.mobile_push(), Ok(None)),
            "no accepted push needs no identifiers"
        );
    }

    #[test]
    fn manifest_push_identifier_grammar_is_refused() {
        let refusal = refusal_text(
            "push_identifier_grammar_refused",
            &delivery_manifest(&push_delivery("AIza key"), "JsPort Push"),
        );
        assert!(
            refusal
                .as_deref()
                .is_some_and(|msg| msg.contains("delivery.mobile.push.fcm.apiKey")
                    && msg.contains(&FcmIdentifierRefusal::Byte { byte: b' ' }.to_string())),
            "an identifier byte outside the grammar is refused: {refusal:?}"
        );
        let empty = refusal_text(
            "push_identifier_empty_refused",
            &delivery_manifest(&push_delivery(""), "JsPort Push"),
        );
        assert!(
            empty.as_deref().is_some_and(|msg| msg.contains("apiKey")
                && msg.contains(&FcmIdentifierRefusal::Empty.to_string())),
            "an empty identifier is refused: {empty:?}"
        );
    }

    #[test]
    fn reject_unknown_database_constructor() {
        let r = read(
            "reject_driver",
            &format!("{HEADER}package =\n    {{ name = \"x\", build = {{ database = MySql }} }}\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_unknown_capability() {
        let r = read(
            "reject_capability",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", capabilities = {{ declares = [ Telepathy ] }} }}\n"
            ),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_unknown_control_model() {
        // A token outside { Tea, Direct } in `acceptsControl` is rejected
        // fail-closed — never read as a permissive accept.
        let r = read(
            "reject_control_model",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", capabilities = {{ acceptsControl = [ Telepathy ] }} }}\n"
            ),
        );
        assert_rejected(&r);
        // The retired `Server` control model is now among the rejected tokens —
        // a server is a `Direct` program, so its acceptance is spelled `Direct`.
        let r = read(
            "reject_server_control_model",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", capabilities = {{ acceptsControl = [ Server ] }} }}\n"
            ),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reads_accepts_control_into_the_typed_set() {
        let m = read(
            "reads_accepts_control",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", capabilities = {{ acceptsControl = [ Direct ] }} }}\n"
            ),
        )
        .expect("an acceptsControl set parses");
        assert_eq!(
            m.control_models_accept,
            std::iter::once(crate::delivery::ControlModel::Direct).collect()
        );
    }

    #[test]
    fn accepts_control_round_trips_and_empty_is_omitted() {
        // Non-empty acceptsControl renders and re-parses to the same set.
        let with = read(
            "accepts_control_rt",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", capabilities = {{ acceptsControl = [ Direct ] }} }}\n"
            ),
        )
        .expect("parses");
        let rendered = render_manifest_record(&with);
        assert!(
            rendered.contains("acceptsControl = [ Direct ]"),
            "renders the accept: {rendered}"
        );

        // An empty acceptsControl (the strict default) is omitted, so a manifest
        // with no control acceptance round-trips unchanged.
        let without = read(
            "no_accepts_control",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", capabilities = {{ declares = [ Network ] }} }}\n"
            ),
        )
        .expect("parses");
        assert!(
            without.control_models_accept.is_empty(),
            "absent acceptsControl is the empty strict default"
        );
        assert!(
            !render_manifest_record(&without).contains("acceptsControl"),
            "an empty acceptsControl is not rendered"
        );
    }

    #[test]
    fn reject_malformed_version() {
        let r = read(
            "reject_version",
            &format!("{HEADER}package =\n    {{ name = \"x\", version = \"not-a-version\" }}\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_missing_name() {
        let r = read(
            "reject_no_name",
            &format!("{HEADER}package =\n    {{ version = \"1.0.0\" }}\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_package_as_function() {
        let r = read(
            "reject_function",
            &format!("{HEADER}package x =\n    {{ name = x }}\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_extra_binding() {
        let r = read(
            "reject_extra",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\" }}\n\nother =\n    {{ name = \"y\" }}\n"
            ),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_bad_wrapper_path_escapes_jail() {
        let r = read(
            "reject_wrapper",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", wrapper = Wrapper {{ path = \"/etc/passwd\", expose = [ \"f\" ] }} }}\n"
            ),
        );
        assert_rejected(&r);
    }

    #[test]
    fn accepts_a_valid_wrapper() {
        let r = read(
            "ok_wrapper",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", wrapper = Wrapper {{ path = \"./vendor/mycrate\", expose = [ \"encode\" ] }} }}\n"
            ),
        );
        let m = r.expect("valid wrapper must parse");
        assert!(m.rust_ffi.wrapper.is_some());
    }

    #[test]
    fn no_wrapper_declares_none() {
        let m = read(
            "no_wrapper",
            &format!("{HEADER}package =\n    {{ name = \"x\", wrapper = NoWrapper }}\n"),
        )
        .expect("NoWrapper must parse");
        assert!(m.rust_ffi.wrapper.is_none());
    }

    /// The `wrapper` field keeps the parsed manifest: its jailed path, exposed
    /// symbols and declared capabilities reach every consumer as read.
    #[test]
    fn wrapper_field_keeps_the_parsed_wrapper_manifest() {
        let m = read(
            "wrapper_kept",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", wrapper = Wrapper {{ path = \"./vendor/mycrate\", expose = [ \"encode\", \"Codec\" ], capabilities = [ Network ] }} }}\n"
            ),
        )
        .expect("a valid wrapper parses");
        let Some(wrapper) = m.rust_ffi.wrapper.as_ref() else {
            assert!(m.rust_ffi.wrapper.is_some(), "the wrapper is kept");
            return;
        };
        assert_eq!(wrapper.path().as_str(), "./vendor/mycrate");
        assert_eq!(wrapper.expose_names(), vec!["encode", "Codec"]);
        assert!(
            wrapper
                .capabilities()
                .contains(&ipe_ffi::capability_scan::Capability::Network)
        );
    }

    /// A malformed crate name, version pin or feature in `rustDependencies` is
    /// a manifest refusal at read time, never a spelling a consumer re-checks.
    #[test]
    fn rust_dep_with_bad_crate_name_is_a_manifest_refusal() {
        for (tag, dep) in [
            ("bad_crate_name", "rustDep \"bad name!\" \"1\""),
            ("bad_pin", "rustDep \"uuid\" \"1;rm\""),
            ("bad_feature", "rustDepWith \"uuid\" \"1\" [ \"v4 x\" ]"),
            (
                "duplicate_crate",
                "rustDep \"uuid\" \"1\", rustDep \"uuid\" \"2\"",
            ),
            (
                "duplicate_crate_registry_spelling",
                "rustDep \"serde-json\" \"1\", rustDep \"Serde_Json\" \"1\"",
            ),
        ] {
            let r = read(
                tag,
                &format!(
                    "{HEADER}package =\n    {{ name = \"x\", rustDependencies = [ {dep} ] }}\n"
                ),
            );
            assert!(
                matches!(r, Err(CliError::ProjectRefused(_))),
                "{tag}: expected a manifest refusal, got {r:?}"
            );
        }
    }

    /// The accepted spellings: `"*"` and `""` mean no pin and render back as
    /// `"*"`; a real pin and features survive the read.
    #[test]
    fn rust_dep_star_pin_is_none_and_a_pin_is_kept() {
        let m = read(
            "rust_dep_pins",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", rustDependencies = [ rustDep \"any\" \"*\", rustDep \"blank\" \"\", rustDepWith \"uuid\" \"=1.10.0\" [ \"v4\" ] ] }}\n"
            ),
        )
        .expect("valid rust dependencies parse");
        let dep = |raw: &str| {
            ipe_ffi::driver::CrateName::parse(raw)
                .ok()
                .and_then(|name| m.rust_ffi.dependencies.get(&name).cloned())
        };
        assert_eq!(dep("any").map(|d| d.pin), Some(None));
        assert_eq!(dep("blank").map(|d| d.pin), Some(None));
        let uuid = dep("uuid");
        assert_eq!(
            uuid.as_ref()
                .and_then(|d| d.pin.as_ref())
                .map(ipe_ffi::driver::VersionPin::as_str),
            Some("=1.10.0")
        );
        assert_eq!(uuid.map(|d| d.feature_names()), Some(vec!["v4".to_owned()]));
    }

    #[test]
    fn allowed_public_env_passes() {
        let r = read(
            "ok_env",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", wasm = On {{ mode = Render, publicEnv = [ \"API_BASE_URL\" ] }} }}\n"
            ),
        );
        let m = r.expect("allowed env must parse");
        assert_eq!(bundle_of(&m).public_env.to_names(), vec!["API_BASE_URL"]);
    }

    #[test]
    fn wasm_off_is_the_default_config() {
        let m = read(
            "wasm_off",
            &format!("{HEADER}package =\n    {{ name = \"x\", wasm = Off }}\n"),
        )
        .expect("Off must parse");
        assert_eq!(m.wasm, WasmConfig::Off);
    }

    /// The bundle of a manifest that declares `wasm = On { … }`.
    fn bundle_of(m: &ProjectManifest) -> &WasmBundle {
        let bundle = match &m.wasm {
            WasmConfig::On(bundle) => Some(bundle),
            WasmConfig::Off => None,
        };
        bundle.expect("the manifest declares an `On` wasm bundle")
    }

    #[test]
    fn reject_wasm_on_without_mode() {
        let r = read(
            "reject_wasm_no_mode",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", wasm = On {{ mount = \"#app\" }} }}\n"
            ),
        );
        assert!(
            matches!(
                &r,
                Err(CliError::ProjectRefused(message))
                    if message.contains("must set `mode = Render` or `mode = Hydrate`")
            ),
            "a bundle without a mode keeps its refusal: {r:?}"
        );
    }

    #[test]
    fn reject_retired_wasm_mode_solo_naming_render() {
        let r = read(
            "reject_wasm_solo_mode",
            &format!("{HEADER}package =\n    {{ name = \"x\", wasm = On {{ mode = Solo }} }}\n"),
        );
        assert!(
            matches!(
                &r,
                Err(CliError::ProjectRefused(message))
                    if message.contains("`Solo` was renamed `Render`")
                        && message.contains("`mode = Render`")
            ),
            "the retired mode is refused naming its replacement: {r:?}"
        );
    }

    #[test]
    fn reject_wasm_unknown_mode() {
        for mode in ["Off", "Spa"] {
            let r = read(
                "reject_wasm_unknown_mode",
                &format!(
                    "{HEADER}package =\n    {{ name = \"x\", wasm = On {{ mode = {mode} }} }}\n"
                ),
            );
            assert!(
                matches!(
                    &r,
                    Err(CliError::ProjectRefused(message))
                        if message.contains(&format!(
                            "`{mode}` is not a wasm mode — use `Render` or `Hydrate`"
                        ))
                ),
                "mode `{mode}` is refused with the mode diagnostic: {r:?}"
            );
        }
    }

    #[test]
    fn wasm_render_round_trips_both_modes() {
        for (name, mode) in [("Render", WasmMode::Render), ("Hydrate", WasmMode::Hydrate)] {
            let m = read(
                "wasm_render_in",
                &format!(
                    "{HEADER}package =\n    {{ name = \"x\", wasm = On {{ mode = {name}, \
                     entry = \"src/Client.ipe\", mount = \"#app\", \
                     publicEnv = [ \"API_BASE_URL\" ], optLevel = \"z\" }} }}\n"
                ),
            )
            .expect("an `On` bundle parses");
            assert_eq!(bundle_of(&m).mode, mode);
            let rendered = render_manifest_record(&m);
            assert!(
                rendered.contains(&format!("mode = {name}")),
                "the render names the mode: {rendered}"
            );
            let reparsed = read("wasm_render_out", &rendered).expect("rendered manifest re-parses");
            assert_eq!(reparsed.wasm, m.wasm, "the {name} bundle round-trips");
        }
    }

    #[test]
    fn wasm_off_renders_no_field() {
        assert_eq!(render_wasm(&WasmConfig::Off), None);
    }

    // ── programs / exposedModules ─────────────────────────────────────────────

    #[test]
    fn programs_and_exposed_modules_parse_into_the_typed_manifest() {
        let source = format!(
            "{HEADER}package =\n\
             \x20   {{ name = \"my-app\"\n\
             \x20   , programs =\n\
             \x20       [ {{ name = \"server\", entry = \"Main.ipe\", shape = Web }}\n\
             \x20       , {{ name = \"cli\", entry = \"Cli/Main.ipe\", shape = Terminal }}\n\
             \x20       ]\n\
             \x20   , exposedModules = [ \"Core\", \"Core.Utils\" ]\n\
             \x20   }}\n"
        );
        let m = read("programs_and_exposed", &source).expect("manifest must parse");

        assert_eq!(
            m.programs,
            vec![
                Program {
                    name: ProgramName::parse("server").expect("a program name"),
                    entry: "Main.ipe".to_owned(),
                    shape: Some(EntryShape::Web),
                },
                Program {
                    name: ProgramName::parse("cli").expect("a program name"),
                    entry: "Cli/Main.ipe".to_owned(),
                    shape: Some(EntryShape::Terminal),
                },
            ]
        );

        assert_eq!(m.exposed_modules, vec!["Core", "Core.Utils"]);
        assert_eq!(m.resolved_entry().expect("entry"), vec!["Main".to_owned()]);
    }

    #[test]
    fn program_entry_defaults_to_main_when_omitted() {
        let source = format!(
            "{HEADER}package =\n\
             \x20   {{ name = \"x\", programs = [ {{ name = \"app\" }} ] }}\n"
        );
        let m = read("program_default_entry", &source).expect("manifest must parse");
        assert_eq!(
            m.programs,
            vec![Program {
                name: ProgramName::parse("app").expect("a program name"),
                entry: "Main.ipe".to_owned(),
                shape: None,
            }]
        );
        assert_eq!(m.resolved_entry().expect("entry"), vec!["Main".to_owned()]);
    }

    #[test]
    fn program_entry_routes_a_nested_module_path() {
        let source = format!(
            "{HEADER}package =\n\
             \x20   {{ name = \"x\", programs = [ {{ name = \"app\", entry = \"Client/App.ipe\" }} ] }}\n"
        );
        let m = read("program_nested_entry", &source).expect("manifest must parse");
        assert_eq!(
            m.resolved_entry().expect("entry"),
            vec!["Client".to_owned(), "App".to_owned()]
        );
    }

    #[test]
    fn no_programs_resolves_entry_to_main() {
        let m = read(
            "no_programs",
            &format!("{HEADER}package =\n    {{ name = \"x\" }}\n"),
        )
        .expect("manifest must parse");
        assert!(m.programs.is_empty());
        assert!(m.exposed_modules.is_empty());
        assert_eq!(m.resolved_entry().expect("entry"), vec!["Main".to_owned()]);
    }

    #[test]
    fn reject_unknown_shape_constructor() {
        let r = read(
            "reject_shape",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", programs = [ {{ name = \"a\", shape = Hologram }} ] }}\n"
            ),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_duplicate_program_name() {
        let r = read(
            "reject_dup_program",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", programs = [ {{ name = \"a\" }}, {{ name = \"a\" }} ] }}\n"
            ),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_program_missing_name() {
        let r = read(
            "reject_program_no_name",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", programs = [ {{ entry = \"Main.ipe\" }} ] }}\n"
            ),
        );
        assert_rejected(&r);
    }

    /// The refusal message of `result`, or the empty string for an accepted
    /// manifest or another refusal.
    fn project_refusal(result: &Result<ProjectManifest, CliError>) -> String {
        let Err(CliError::ProjectRefused(msg)) = result else {
            return String::new();
        };
        msg.to_string()
    }

    #[test]
    fn a_program_name_outside_the_grammar_is_refused_at_its_field() {
        let r = read(
            "reject_program_name_grammar",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", programs = [ {{ name = \"Admin_Tool\" }} ] }}\n"
            ),
        );
        let msg = project_refusal(&r);
        assert!(
            msg.contains(":4:41:") && msg.contains("`programs[].name` value `Admin_Tool`"),
            "the refusal names the field at its line and column: {r:?}"
        );
    }

    #[test]
    fn a_package_name_outside_the_grammar_is_refused_at_its_field() {
        let r = read(
            "reject_package_name_grammar",
            &format!("{HEADER}package =\n    {{ name = \"Bad_Pkg\" }}\n"),
        );
        let msg = project_refusal(&r);
        assert!(
            msg.contains(":4:14:") && msg.contains("`name` value `Bad_Pkg`"),
            "the refusal names the field at its line and column: {r:?}"
        );
    }

    #[test]
    fn a_hostile_program_name_is_refused_not_echoed_raw() {
        let r = read(
            "reject_program_name_hostile",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", programs = [ {{ name = \"sync\\n`forged`\" }} ] }}\n"
            ),
        );
        let msg = project_refusal(&r);
        assert!(
            msg.contains(r"`programs[].name` value `sync\n\`forged\``"),
            "the value is shown escaped as one token: {r:?}"
        );
        assert!(
            !msg.contains('\n') && !msg.contains("`forged`"),
            "no raw line break or unescaped backtick reaches the message: {msg:?}"
        );
    }

    #[test]
    fn an_overlong_program_name_is_not_echoed() {
        let long = "a".repeat(64 * 1024);
        let r = read(
            "reject_program_name_overlong",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", programs = [ {{ name = \"{long}\" }} ] }}\n"
            ),
        );
        let msg = project_refusal(&r);
        assert!(
            msg.contains("`programs[].name` value is refused") && msg.len() < 512,
            "the overlong value is named by its field, not echoed: {} bytes",
            msg.len()
        );
    }

    #[test]
    fn the_longest_program_name_is_accepted() {
        let longest = "a".repeat(NameRefusal::MAX_LEN);
        let m = read(
            "accept_program_name_longest",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", programs = [ {{ name = \"{longest}\" }} ] }}\n"
            ),
        )
        .expect("a name at the length bound is accepted");
        assert_eq!(
            m.programs.first().map(|p| p.name.as_str()),
            Some(longest.as_str())
        );
    }

    #[test]
    fn reject_lowercase_exposed_module() {
        let r = read(
            "reject_exposed_lower",
            &format!("{HEADER}package =\n    {{ name = \"x\", exposedModules = [ \"core\" ] }}\n"),
        );
        assert_rejected(&r);
    }

    /// A build field outside the closed set is refused, never ignored.
    #[test]
    fn reject_unknown_build_field() {
        let r = read(
            "reject_build_field",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", build = {{ allowSlowAllocator = True }} }}\n"
            ),
        );
        assert_rejected(&r);
    }

    #[test]
    fn reject_program_entry_with_lowercase_segment() {
        let m = read(
            "reject_entry_lower",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", programs = [ {{ name = \"a\", entry = \"lower/App.ipe\" }} ] }}\n"
            ),
        )
        .expect("manifest itself parses");
        assert!(
            m.resolved_entry().is_err(),
            "a lowercase entry segment must be rejected at entry resolution"
        );
    }

    #[test]
    fn is_module_name_rules() {
        assert!(is_module_name("Core"));
        assert!(is_module_name("Core.Utils"));
        assert!(is_module_name("A.B.C2"));
        assert!(is_module_name("My_Module"));
        assert!(!is_module_name("core"));
        assert!(!is_module_name(""));
        assert!(!is_module_name("Core."));
        assert!(!is_module_name("Core..Utils"));
        assert!(!is_module_name("1Core"));
    }

    #[test]
    fn capability_wire_names_cover_the_vocabulary() {
        assert_eq!(capability_wire_name("Network"), Some("network"));
        assert_eq!(capability_wire_name("NativeFfi"), Some("native-ffi"));
        assert_eq!(
            capability_wire_name("CustomElement"),
            Some("custom-element")
        );
        // `JsPort` is not a nullary capability — it carries a web axis and is read
        // via the applied-ctor path, so it is absent from the nullary map.
        assert_eq!(capability_wire_name("JsPort"), None);
        assert_eq!(capability_wire_name("Nope"), None);
        // Every wire name a nullary constructor maps to must round-trip through the
        // shared Capability FromStr — no drift between the two sets.
        for ctor in [
            "Network",
            "Filesystem",
            "Database",
            "Env",
            "Subprocess",
            "Clock",
            "Random",
            "NativeFfi",
            "FfiRaw",
            "Unsafe",
            "CustomElement",
        ] {
            let wire = capability_wire_name(ctor).expect("mapped");
            assert!(
                wire.parse::<Capability>().is_ok(),
                "wire {wire:?} for {ctor:?} must parse as a Capability"
            );
        }
    }

    #[test]
    fn js_port_web_axis_wire_names_round_trip_through_capability_from_str() {
        // Every `JsPort <WebAxis>` renders to a `js-port:<axis>` wire name that the
        // shared Capability FromStr accepts, and a bare `js-port` never parses.
        // Derived from `WebCapability::ALL` so adding a new axis is automatically covered.
        for &web_cap in WebCapability::ALL {
            let axis = web_cap.ctor_name();
            let maybe_suffix = web_capability_wire_suffix(axis);
            assert!(
                maybe_suffix.is_some(),
                "WebCapability::ALL member {axis:?} must map through web_capability_wire_suffix"
            );
            let suffix = maybe_suffix.unwrap();
            let wire = format!("js-port:{suffix}");
            assert!(
                wire.parse::<Capability>().is_ok(),
                "wire {wire:?} for JsPort {axis} must parse as a Capability"
            );
            // The ctor renderer is the inverse: `js-port:<axis>` → `JsPort <Axis>`.
            assert_eq!(capability_ctor_expr(&wire), format!("JsPort {axis}"));
        }
        // A name genuinely outside the web-axis vocabulary must return None.
        assert!(web_capability_wire_suffix("NotARealAxis").is_none());
        assert!("js-port".parse::<Capability>().is_err());
    }

    #[test]
    fn line_col_is_one_based_and_total() {
        assert_eq!(line_col("abc", 0), (1, 1));
        assert_eq!(line_col("abc", 2), (1, 3));
        assert_eq!(line_col("a\nbc", 2), (2, 1));
        assert_eq!(line_col("a", 999), (1, 2));
    }

    // ── delivery `ships` ──────────────────────────────────────────────────────

    #[test]
    fn ships_parses_every_builder() {
        let m = read(
            "ships_all",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", delivery = {{ ships =\n        [ binary\n        , staticBinary\n        , crossBinary \"aarch64-unknown-linux-musl\"\n        , desktop\n        , client\n        , clientDesktop\n        , clientIos\n        , clientAndroid\n        ] }} }}\n"
            ),
        )
        .expect("every ship builder must parse");
        assert_eq!(
            m.delivery.ships_for_render(),
            vec![
                ShipEntry::Binary(BinaryTarget::Host),
                ShipEntry::Binary(BinaryTarget::Static),
                ShipEntry::Binary(BinaryTarget::Cross(StaticTriple::Aarch64LinuxMusl)),
                ShipEntry::Desktop,
                ShipEntry::Client,
                ShipEntry::ClientDesktop,
                ShipEntry::ClientIos,
                ShipEntry::ClientAndroid,
            ]
        );
    }

    /// The `ships` refusal text for a one-entry list, or `None` when accepted.
    fn ships_refusal(test_name: &str, entry: &str) -> Option<String> {
        match read(
            test_name,
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", delivery = {{ ships = [ {entry} ] }} }}\n"
            ),
        ) {
            Err(CliError::ProjectRefused(message)) => Some(message.to_string()),
            _ => None,
        }
    }

    #[test]
    fn ships_refuses_retired_solo_builders() {
        for (got, now) in [
            ("soloIos", ShipEntry::ClientIos),
            ("solo", ShipEntry::Client),
        ] {
            let message = ships_refusal("ships_retired_builder", got);
            let expected = RetiredShipBuilder {
                got: got.to_owned(),
                now,
            }
            .to_string();
            assert_eq!(
                message.as_deref().map(|m| m.contains(&expected)),
                Some(true),
                "{got}: {message:?}"
            );
            assert!(
                expected.contains(&format!("`{}`", now.builder_word())),
                "{expected}"
            );
        }
    }

    #[test]
    fn ships_refuses_retired_ship_constructor() {
        for (got, now) in [("ShipSolo", "client"), ("ShipSoloAndroid", "clientAndroid")] {
            let message = ships_refusal("ships_retired_ctor", got);
            assert_eq!(
                message
                    .as_deref()
                    .map(|m| m.contains(&format!("`{got}` was renamed `{now}`"))),
                Some(true),
                "{got}: {message:?}"
            );
        }
    }

    #[test]
    fn ships_builder_round_trip_over_table() {
        let entries: Vec<ShipEntry> = ShipEntry::BUILDERS
            .into_iter()
            .chain(std::iter::once(ShipEntry::Binary(BinaryTarget::Cross(
                StaticTriple::Aarch64LinuxMusl,
            ))))
            .collect();
        let items: Vec<String> = entries.iter().map(|e| ship_builder_expr(*e)).collect();
        let m = read(
            "ships_table_round_trip",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", delivery = {{ ships = [ {} ] }} }}\n",
                items.join(", ")
            ),
        )
        .expect("every builder the writer spells must parse");
        assert_eq!(m.delivery.ships_for_render(), entries);
    }

    /// The `Ipe.Package` schema's exposed ship builders and `Ship` constructors
    /// are the builder table's, so the schema cannot drift from the reader.
    #[test]
    fn package_ipe_ships_match_the_builder_table() {
        let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../stdlib/Ipe/Package.ipe");
        let schema = std::fs::read_to_string(&schema_path).expect("read Ipe.Package schema");
        let mut builders: Vec<String> = ShipEntry::BUILDERS
            .into_iter()
            .map(ShipEntry::builder_word)
            .collect();
        builders.push(
            ShipEntry::Binary(BinaryTarget::Cross(StaticTriple::Aarch64LinuxMusl)).builder_word(),
        );
        let mut constructors: Vec<String> = ShipEntry::BUILDERS
            .into_iter()
            .map(|entry| crate::delivery_set::ship_constructor(&entry.builder_word()))
            .collect();
        constructors.push("ShipCross".to_owned());
        let (exposing, _) = schema.split_once("    , DesktopConfig").unwrap_or_default();
        let (_, exposed) = exposing.split_once("    , Ship\n").unwrap_or_default();
        let mut exposed: Vec<String> = exposed
            .lines()
            .map(|line| line.trim_start_matches([' ', ',']).trim().to_owned())
            .filter(|word| !word.is_empty())
            .collect();
        let (_, ship_type) = schema.split_once("type Ship\n").unwrap_or_default();
        let (ship_type, _) = ship_type.split_once("\n\n").unwrap_or_default();
        let mut declared: Vec<String> = ship_type
            .lines()
            .filter_map(|line| line.trim().strip_prefix(['=', '|']))
            .filter_map(|ctor| ctor.split_whitespace().next())
            .map(str::to_owned)
            .collect();
        for list in [
            &mut builders,
            &mut constructors,
            &mut exposed,
            &mut declared,
        ] {
            list.sort();
        }
        assert_eq!(exposed, builders, "the exposed builders are the table's");
        assert_eq!(
            declared, constructors,
            "the `Ship` constructors are the table's"
        );
    }

    #[test]
    fn absent_ships_is_the_empty_default() {
        let m = read(
            "ships_absent",
            &format!("{HEADER}package =\n    {{ name = \"x\" }}\n"),
        )
        .expect("absent ships parses");
        assert!(m.delivery.ships_for_render().is_empty());
    }

    #[test]
    fn ships_rejects_unknown_builder() {
        let r = read(
            "ships_unknown",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", delivery = {{ ships = [ wasmThing ] }} }}\n"
            ),
        );
        assert_rejected(&r);
    }

    #[test]
    fn ships_rejects_unsupported_cross_triple() {
        let r = read(
            "ships_bad_triple",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", delivery = {{ ships = [ crossBinary \"sparc-nope\" ] }} }}\n"
            ),
        );
        assert_rejected(&r);
    }

    /// A `sourceRoot` other than `src` is the removed-field refusal, whether or
    /// not the named directory exists: the reader refuses the field before it
    /// looks at any path.
    #[test]
    #[allow(clippy::expect_used)] // test fixture: an unwritable temp dir IS the failure
    fn a_moved_source_root_is_the_removed_field_refusal() {
        let removed =
            CliError::ProjectRefused(text::msg::package_manifest_source_root_removed()).to_string();
        for (tag, spelled, make_dir) in [
            ("source_root_absent", "app", false),
            ("source_root_present", "app", true),
            ("source_root_hidden", ".src", true),
            ("source_root_escape", "../..", false),
            ("source_root_dotted", "./src", false),
        ] {
            let root = fresh_project(tag);
            if make_dir {
                std::fs::create_dir_all(root.join(spelled)).expect("create the moved root");
            }
            let path = root.join(PACKAGE_IPE);
            std::fs::write(
                &path,
                format!("{HEADER}package =\n    {{ name = \"x\", sourceRoot = \"{spelled}\" }}\n"),
            )
            .expect("write package.ipe");
            let result = parse_package_manifest(&path);
            let _ = std::fs::remove_dir_all(&root);
            assert!(
                matches!(&result, Err(CliError::ProjectRefused(_))),
                "{tag}: a moved source root is project state: {result:?}"
            );
            let Err(err) = result else {
                return;
            };
            assert_eq!(err.to_string(), removed, "{tag}");
        }
    }

    /// The control: `sourceRoot = "src"` names the one source root and reads.
    #[test]
    fn a_source_root_spelled_src_reads() {
        let r = read(
            "source_root_src",
            &format!("{HEADER}package =\n    {{ name = \"x\", sourceRoot = \"src\" }}\n"),
        );
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn ships_rejects_duplicate_entry() {
        let r = read(
            "ships_dup",
            &format!(
                "{HEADER}package =\n    {{ name = \"x\", delivery = {{ ships = [ client, client ] }} }}\n"
            ),
        );
        assert_rejected(&r);
    }

    #[test]
    fn ships_rejects_empty_list() {
        let r = read(
            "ships_empty",
            &format!("{HEADER}package =\n    {{ name = \"x\", delivery = {{ ships = [] }} }}\n"),
        );
        assert_rejected(&r);
    }

    #[test]
    fn ships_render_round_trips() {
        let source = format!(
            "{HEADER}package =\n    {{ name = \"x\", delivery = {{ ships = [ binary, clientIos ] }} }}\n"
        );
        let m = read("ships_render_in", &source).expect("parse");
        let rendered = render_manifest_record(&m);
        assert!(
            rendered.contains("ships"),
            "the render emits the declared ships: {rendered}"
        );
        let reparsed = read("ships_render_out", &rendered).expect("rendered manifest re-parses");
        assert_eq!(
            reparsed.delivery.ships_for_render(),
            m.delivery.ships_for_render()
        );
    }

    // ── manifest writer: `ipe add` records a dependency in package.ipe ────────

    /// Write `source` into a fresh project's `package.ipe`, run `edit`, and
    /// return the rewritten source text. The project root carries a `src/` so
    /// [`parse_package_manifest`] (used by callers) would find its source root.
    fn write_and_read_manifest(
        test_name: &str,
        source: &str,
        edit: impl FnOnce(&HeldDir) -> Result<ManifestEdit, CliError>,
    ) -> (String, Result<ProjectManifest, CliError>) {
        let root = fresh_project(test_name);
        let path = root.join(PACKAGE_IPE);
        std::fs::write(&path, source).expect("write package.ipe");
        let project = held_project(&root);
        let edit_result = edit(&project).and_then(|planned| planned.apply(&project));
        let text = std::fs::read_to_string(&path).expect("read back");
        // Re-parse the rewritten manifest through the reader — the round-trip SEAL.
        let reparsed = parse_package_manifest(&path);
        let _ = std::fs::remove_dir_all(&root);
        edit_result.expect("the edit itself must succeed for these fixtures");
        (text, reparsed)
    }

    /// Hold the project directory `root`.
    fn held_project(root: &Path) -> HeldDir {
        HeldDir::open_following(root, crate::PathRole::Project)
            .expect("open the project directory")
            .expect("the project directory exists")
    }

    fn req(s: &str) -> semver::VersionReq {
        s.parse().expect("valid version requirement")
    }

    const MANIFEST_HEADER: &str =
        "module Package exposing (package)\n\nimport Ipe.Package exposing (..)\n\n\n";

    #[test]
    fn add_creates_a_dependencies_block_when_absent() {
        let source =
            format!("{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\" }}\n");
        let (text, reparsed) = write_and_read_manifest("writer_create", &source, |p| {
            upsert_index_dependency(p, "http-extras", &req("^1"))
        });
        assert!(
            text.contains("dep \"http-extras\""),
            "a dependencies block with the entry is created: {text}"
        );
        let m = reparsed.expect("the created block re-parses");
        assert!(m.declared().contains("http-extras"));
        assert_eq!(m.name, "app", "the existing name field is preserved");
    }

    #[test]
    fn add_appends_without_disturbing_siblings() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies =\n\
             \x20       [ dep \"alpha\" \"^1\"\n\
             \x20       , dep \"beta\" \"^2\"\n\
             \x20       ]\n    }}\n"
        );
        let (text, reparsed) = write_and_read_manifest("writer_append", &source, |p| {
            upsert_index_dependency(p, "gamma", &req("^3"))
        });
        assert!(text.contains("dep \"alpha\" \"^1\""), "alpha kept: {text}");
        assert!(text.contains("dep \"beta\" \"^2\""), "beta kept: {text}");
        assert!(text.contains("dep \"gamma\""), "gamma appended: {text}");
        let m = reparsed.expect("re-parses");
        assert_eq!(m.declared().len(), 3);
    }

    #[test]
    fn re_add_updates_the_requirement_in_place() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies =\n\
             \x20       [ dep \"http-extras\" \"^1\"\n\
             \x20       ]\n    }}\n"
        );
        let (text, reparsed) = write_and_read_manifest("writer_update", &source, |p| {
            upsert_index_dependency(p, "http-extras", &req("^1.5"))
        });
        assert_eq!(
            text.matches("dep \"http-extras\"").count(),
            1,
            "no duplicate entry after re-add: {text}"
        );
        let m = reparsed.expect("re-parses");
        assert_eq!(m.declared().len(), 1, "still a single dependency");
        assert!(
            matches!(
                m.declared().get("http-extras"),
                Some(IpeDep::Index(got)) if *got == req("^1.5")
            ),
            "http-extras must remain an index dependency with the updated requirement: {:?}",
            m.declared().get("http-extras")
        );
    }

    #[test]
    fn add_over_an_escape_is_refused_and_leaves_it_untouched() {
        // The prove-the-refusal: an index add whose name collides with an
        // author-written escape must be refused, never overwriting the escape.
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies =\n\
             \x20       [ depPath \"locallib\" \"../locallib\"\n\
             \x20       ]\n    }}\n"
        );
        let root = fresh_project("writer_escape_refuse");
        let path = root.join(PACKAGE_IPE);
        std::fs::write(&path, &source).expect("write");
        let err = upsert_index_dependency(&held_project(&root), "locallib", &req("^1"))
            .expect_err("an index add over an escape name must be refused");
        let after = std::fs::read_to_string(&path).expect("read back");
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(err, CliError::ProjectRefused(_)),
            "the refusal is a project-state refusal: {err:?}"
        );
        assert_eq!(
            after, source,
            "a refused add must leave the manifest byte-identical"
        );
    }

    #[test]
    fn remove_drops_only_the_named_entry_and_re_parses() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies =\n\
             \x20       [ dep \"keep\" \"^1\"\n\
             \x20       , dep \"drop\" \"^2\"\n\
             \x20       ]\n    }}\n"
        );
        let (text, reparsed) = write_and_read_manifest("writer_remove", &source, |p| {
            remove_manifest_dependency(p, "drop")
        });
        assert!(text.contains("dep \"keep\" \"^1\""), "sibling kept: {text}");
        assert!(!text.contains("\"drop\""), "the entry is gone: {text}");
        let m = reparsed.expect("re-parses after remove");
        assert_eq!(m.declared().len(), 1);
        assert!(m.declared().contains("keep"));
    }

    #[test]
    fn remove_of_an_absent_dep_is_a_no_op() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies =\n\
             \x20       [ dep \"present\" \"^1\"\n\
             \x20       ]\n    }}\n"
        );
        let (text, reparsed) = write_and_read_manifest("writer_remove_absent", &source, |p| {
            remove_manifest_dependency(p, "missing")
        });
        assert_eq!(text, source, "removing an absent dep changes nothing");
        let m = reparsed.expect("re-parses");
        assert_eq!(m.declared().len(), 1);
    }

    #[test]
    fn removing_the_only_dep_leaves_an_empty_list() {
        // `ipe add` into `[]` writes `[ dep … ]`; removing it gives `[]` back,
        // never a list holding only blanks.
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies =\n\
             \x20       [ dep \"only\" \"*\" ]\n    }}\n"
        );
        let (text, reparsed) = write_and_read_manifest("writer_remove_only", &source, |p| {
            remove_manifest_dependency(p, "only")
        });
        assert!(
            text.contains("    , dependencies =\n        []\n"),
            "the list is empty: {text}"
        );
        let m = reparsed.expect("re-parses after remove");
        assert_eq!(m.declared().len(), 0);
    }

    #[test]
    fn removing_the_only_dep_keeps_an_author_comment() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies =\n\
             \x20       [ -- pinned for the demo\n\
             \x20         dep \"only\" \"*\"\n\
             \x20       ]\n    }}\n"
        );
        let (text, reparsed) =
            write_and_read_manifest("writer_remove_only_comment", &source, |p| {
                remove_manifest_dependency(p, "only")
            });
        assert!(
            text.contains("-- pinned for the demo"),
            "comment kept: {text}"
        );
        assert!(!text.contains("\"only\""), "the entry is gone: {text}");
        assert_eq!(reparsed.expect("re-parses").declared().len(), 0);
    }

    /// The `rustDependencies` spec pinned at `pin` with `features`.
    fn rust_dep(pin: &str, features: &[&str]) -> RustDepSpec {
        RustDepSpec {
            pin: Some(ipe_ffi::driver::VersionPin::parse(pin).expect("valid pin")),
            features: features
                .iter()
                .map(|f| ipe_ffi::pkginfo::FeatureName::parse(f).expect("valid feature"))
                .collect(),
        }
    }

    /// The crate name `name`.
    fn crate_name(name: &str) -> ipe_ffi::driver::CrateName {
        ipe_ffi::driver::CrateName::parse(name).expect("valid crate name")
    }

    /// A recorded crate lands in a new `rustDependencies` field with its pin and features, and re-reads as the same typed entry.
    #[test]
    fn rust_upsert_records_the_crate_with_its_pin_and_features() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies = [ dep \"keep\" \"^1\" ]\n    }}\n"
        );
        let dep = rust_dep("=1.0.0", &["std", "derive"]);
        let (text, reparsed) = write_and_read_manifest("writer_rust_create", &source, |p| {
            upsert_rust_dependency(p, &crate_name("serde"), &dep)
        });
        assert!(
            text.contains("rustDepWith \"serde\" \"=1.0.0\" [ \"std\", \"derive\" ]"),
            "the entry carries the pin and features: {text}"
        );
        let m = reparsed.expect("the recorded crate re-parses");
        assert_eq!(
            m.rust_ffi.dependencies.get(&crate_name("serde")),
            Some(&dep),
            "the re-read entry is the recorded one"
        );
        assert!(m.declared().contains("keep"), "index deps are untouched");
    }

    /// Re-recording a crate under another crates.io spelling rewrites its entry in place, never adding a duplicate the reader would refuse.
    #[test]
    fn rust_upsert_rewrites_the_same_crate_under_another_spelling() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , rustDependencies =\n\
             \x20       [ rustDep \"serde-json\" \"1\"\n\
             \x20       , rustDep \"libc\" \"0.2\"\n\
             \x20       ]\n    }}\n"
        );
        let dep = rust_dep("=1.0.140", &[]);
        let (text, reparsed) = write_and_read_manifest("writer_rust_respell", &source, |p| {
            upsert_rust_dependency(p, &crate_name("serde_json"), &dep)
        });
        assert!(
            !text.contains("serde-json"),
            "the old entry is rewritten: {text}"
        );
        let m = reparsed.expect("one entry per crate re-parses");
        assert_eq!(m.rust_ffi.dependencies.len(), 2, "no duplicate: {text}");
        assert_eq!(
            m.rust_ffi.dependencies.get(&crate_name("serde_json")),
            Some(&dep)
        );
        assert!(m.rust_ffi.dependencies.contains_key(&crate_name("libc")));
    }

    /// Recording a crate already listed by an entry the writer never rewrites is refused in `ipe rust add`'s own words, the manifest untouched.
    #[test]
    fn rust_upsert_over_an_author_owned_entry_is_refused_in_its_own_words() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , rustDependencies =\n\
             \x20       [ vendoredRustDep \"postgres\" \"../postgres\"\n\
             \x20       ]\n    }}\n"
        );
        let root = fresh_project("writer_rust_author_owned");
        let path = root.join(PACKAGE_IPE);
        std::fs::write(&path, &source).expect("write");
        let planned = upsert_rust_dependency(
            &held_project(&root),
            &crate_name("postgres"),
            &rust_dep("=0.19.0", &[]),
        );
        let after = std::fs::read_to_string(&path).expect("read back");
        let _ = std::fs::remove_dir_all(&root);
        let wording = match &planned {
            Err(CliError::ProjectRefused(msg)) => Some(msg.to_string()),
            _ => None,
        };
        assert_eq!(
            wording,
            Some(text::msg::rust_add_author_owned_dependency(&"postgres").to_string()),
            "the refusal names `ipe rust add` and its own entry shapes: {planned:?}"
        );
        assert_eq!(
            after, source,
            "a refused add leaves the manifest byte-identical"
        );
    }

    /// Dropping a crate removes only its `rustDependencies` entry, matched under its crates.io identity.
    #[test]
    fn rust_remove_drops_only_the_named_crate() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies = [ dep \"serde\" \"^1\" ]\n\
             \x20   , rustDependencies =\n\
             \x20       [ rustDep \"serde\" \"1\"\n\
             \x20       , rustDep \"Serde_Json\" \"1\"\n\
             \x20       ]\n    }}\n"
        );
        let (text, reparsed) = write_and_read_manifest("writer_rust_remove", &source, |p| {
            remove_rust_dependency(p, "serde-json")
        });
        assert!(!text.contains("Serde_Json"), "the entry is gone: {text}");
        let m = reparsed.expect("re-parses after remove");
        assert_eq!(m.rust_ffi.dependencies.len(), 1);
        assert!(m.rust_ffi.dependencies.contains_key(&crate_name("serde")));
        assert!(
            m.declared().contains("serde"),
            "the same-named index dependency is not a Rust crate and stays"
        );
    }

    /// Dropping a crate the manifest does not list writes nothing.
    #[test]
    fn rust_remove_of_an_unlisted_crate_is_a_no_op() {
        let source =
            format!("{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\" }}\n");
        let (text, _) = write_and_read_manifest("writer_rust_remove_absent", &source, |p| {
            remove_rust_dependency(p, "serde")
        });
        assert_eq!(text, source, "removing an unlisted crate changes nothing");
    }

    #[test]
    fn add_into_an_empty_list_round_trips() {
        let source = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\"\n\
             \x20   , dependencies = []\n    }}\n"
        );
        let (text, reparsed) = write_and_read_manifest("writer_empty_list", &source, |p| {
            upsert_index_dependency(p, "client-dep", &req("^1"))
        });
        assert!(
            text.contains("dep \"client-dep\""),
            "entry added into empty list: {text}"
        );
        let m = reparsed.expect("re-parses");
        assert_eq!(m.declared().len(), 1);
    }

    /// A manifest edited after `ipe add` read it is left as edited, nothing written over it.
    #[test]
    fn concurrent_edit_refused() {
        let source =
            format!("{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app\" }}\n");
        let edited = format!(
            "{MANIFEST_HEADER}package : Package\npackage =\n    {{ name = \"app-renamed\" }}\n"
        );
        let root = fresh_project("writer_concurrent_edit");
        let path = root.join(PACKAGE_IPE);
        std::fs::write(&path, &source).expect("write package.ipe");
        let project = held_project(&root);
        let planned = upsert_index_dependency(&project, "http-extras", &req("^1"))
            .expect("the add is planned against the bytes read");
        std::fs::write(&path, &edited).expect("edit package.ipe meanwhile");
        let applied = planned.apply(&project);
        let after = std::fs::read_to_string(&path).expect("read back");
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(&applied, Err(CliError::ProjectRefused(msg))
                if *msg == text::package_manifest_changed()),
            "a manifest changed since it was read is refused: {applied:?}"
        );
        assert_eq!(after, edited, "the concurrent edit survives");
    }

    /// A dependency name declared twice is refused at the entry, never resolved
    /// to one of the two.
    #[test]
    fn a_dependency_declared_twice_is_refused() {
        let source = format!(
            "{HEADER}package =\n\
             \x20   {{ name = \"app\"\n\
             \x20   , dependencies =\n\
             \x20       [ depPath \"s-lib\" \"../a\"\n\
             \x20       , dep \"s-lib\" \"^1\"\n\
             \x20       ]\n\
             \x20   }}\n"
        );
        let result = read("dup_dependency", &source).map(|m| m.declared().len());
        assert!(
            matches!(&result, Err(CliError::ProjectRefused(msg))
                if msg.to_string().contains("`s-lib` is declared twice")),
            "a repeated dependency name must be refused: {result:?}"
        );
    }

    /// A dependency name `PackageName` refuses is refused at the manifest, in
    /// every builder, before any path or version is read.
    #[test]
    fn a_dependency_name_that_is_not_a_package_name_is_refused() {
        let builders = ["depPath {} \"../a\"", "dep {} \"^1\"", "depGit {} \"u\""];
        for (index, name) in ["s_lib", "-a", "A", "../x"].into_iter().enumerate() {
            for builder in builders {
                let call = builder.replacen("{}", &format!("{name:?}"), 1);
                let source = format!(
                    "{HEADER}package =\n\
                     \x20   {{ name = \"app\"\n\
                     \x20   , dependencies = [ {call} ]\n\
                     \x20   }}\n"
                );
                let result =
                    read(&format!("bad_dep_name_{index}"), &source).map(|m| m.declared().len());
                assert!(
                    matches!(&result, Err(CliError::ProjectRefused(msg))
                        if msg.to_string().contains("package name")),
                    "dependency name {name:?} in `{call}` must be refused: {result:?}"
                );
            }
        }
    }
}
