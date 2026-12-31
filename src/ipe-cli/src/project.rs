//! Multi-module project manifest parsing, module discovery, import graph, and topological sort.
//!
//! `package.ipe` is the sole project manifest the toolchain discovers and
//! builds. A legacy `ipe.toml` is not accepted as a project manifest;
//! [`has_only_legacy_toml`] detects that case so callers can surface
//! [`text::legacy_toml_hint`] instead of a silent fallback.
//!
//! # Discovery
//!
//! Given a project directory (containing `package.ipe`), the driver:
//!
//! 1. Reads `package.ipe` to obtain the project name and confirm the source root
//!    exists (`src/` by default).
//! 2. Walks `src/` recursively, collecting every `*.ipe` file.
//! 3. Maps each file path to a module name by:
//!    - Stripping the `src/` prefix and `.ipe` suffix.
//!    - Splitting on the OS path separator to obtain segment strings.
//!    - Rejecting any segment that is not a valid Ipê module segment
//!      (`[A-Z][A-Za-z0-9_]*`).
//! 4. The entry module is always `Main` (`src/Main.ipe`).
//!
//! # Topological sort
//!
//! A three-colour DFS (White / Gray / Black) produces a stable dep-first
//! ordering of all discovered modules. A Gray → Gray back-edge is an import
//! cycle ([`CycleError`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map};
use std::fs;
use std::path::{Path, PathBuf};

use crate::CliError;
use crate::text;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// The SQL driver of a build that declares none: a manifest without
/// `build.database`, and every build without a manifest.
///
/// It is the documented default of `AGENTS.md`'s `package.ipe` schema table.
pub const UNDECLARED_DB_DRIVER: ipe_backend_rust::DbDriver = ipe_backend_rust::DbDriver::Sqlite;

/// The parsed, validated content of a `package.ipe` manifest.
#[derive(Clone, Debug)]
pub struct ProjectManifest {
    /// The project name (from the manifest's `name` field).
    pub name: crate::package_name::PackageName,
    /// The package version (from the manifest's `version` field), parsed into a
    /// typed [`semver::Version`]. `None` when the manifest declares no version — the
    /// package gate's enforced-semver check needs one, so `ipe package audit`
    /// rejects a versionless manifest rather than inventing a version.
    pub version: Option<semver::Version>,
    /// Absolute path to the project root directory (where `package.ipe` lives).
    pub root: PathBuf,
    /// Absolute path to the source root (`<root>/src` by default).
    pub src_root: PathBuf,
    /// The optional source icon (the manifest's `icon` field), an absolute path
    /// resolved and contained against the project root at parse time. The
    /// desktop packager derives the per-OS icon formats from this single source;
    /// `None` when the manifest declares no icon (the packager then omits the
    /// bundle icon rather than inventing one).
    pub icon: Option<PathBuf>,
    /// The SQL driver the emitted project targets (from `build.database`), or
    /// [`UNDECLARED_DB_DRIVER`] when the field is absent.
    pub driver: ipe_backend_rust::DbDriver,
    /// The `[rust]` static-build request layer (`static` / `target` /
    /// `allocator` / `cFree`) — the lowest-precedence layer
    /// (CLI > env > `package.ipe`) of `crate::build_plan::resolve`'s input.
    /// Every field defaults to unset when the section (or key) is absent.
    /// Malformed values (a bad bool, an unknown allocator) are refused at
    /// parse time, never silently ignored.
    pub static_request: crate::build_plan::StaticRequestLayer,
    /// The `wasm` field (`mode`/`entry`/`mount`/`publicEnv`/`optLevel`) —
    /// [`WasmConfig::Off`] when the field is absent.
    pub wasm: WasmConfig,
    /// The `dependencies` list: Ipê packages by name. Private, so a compiling
    /// reader reaches it only through [`Self::compiled_dependencies`]; a
    /// non-compiling reader (formatting, coverage) reads [`Self::declared`].
    pub(crate) dependencies: DeclaredDeps,
    /// The `rustDependencies` and `wrapper` fields: the Rust foreign-function
    /// vocabulary, parsed once. Every FFI consumer (install, the audit's binding
    /// regeneration and disclosure, `ipe rust add`) reads this value.
    pub rust_ffi: RustFfi,
    /// The `[capabilities] declared = […]` set: the security capabilities the
    /// author declares the program exercises. Empty when the section is absent.
    /// Verifying this against the compiler's inferred set is SP4.
    pub capabilities: BTreeSet<Capability>,
    /// The `[capabilities] accept = […]` set: durable, reviewable pre-acceptance
    /// of a disclosed risk. Distinct from `declared` (a package's *own* effects):
    /// `accept` records that the author has taken responsibility for a hazard the
    /// build would otherwise ask about. Only `unsafe` is meaningful today — its
    /// presence pre-accepts the `.Unsafe`-import acknowledgment so a repeatedly
    /// built project never re-prompts and CI needs no flag. Empty when absent.
    pub capabilities_accept: BTreeSet<Capability>,
    /// The `[capabilities] acceptsControl = […]` set: the elevated control models
    /// (see [`crate::delivery::ControlModel`]) the consumer has reviewed and
    /// accepted. The managed models (`tea`/`server`) run under the runtime's loop
    /// and need no accept; only the self-driving `direct` model must appear here,
    /// or the control-model consent gate refuses the build fail-closed. Empty when
    /// the section is absent — the strict default that admits only managed models.
    pub control_models_accept: BTreeSet<crate::delivery::ControlModel>,
    /// The `programs` list: named build targets, each with its entry module file
    /// and an optional declared shape. Empty when the manifest declares no
    /// `programs` field — the entry then defaults to `Main` and the shape
    /// is entirely compiler-inferred (`resolved_entry` returns `["Main"]`).
    ///
    /// A declared shape is VALIDATED against the compiler's inferred shape, never
    /// used to override it (see `misc/docs/package-programs-design.md`).
    pub programs: Vec<Program>,
    /// The `exposedModules` list: a library package's public surface — the
    /// modules a downstream consumer may import. Empty for an application
    /// package (one that declares no `exposedModules` field).
    pub exposed_modules: Vec<String>,
    /// The `delivery` section: per-host build configuration.
    ///
    /// All three sub-sections are always present; the active one is chosen at
    /// build time from the resolved shape+runtime+host. Defaults to
    /// [`DeliveryConfig::default()`] when the manifest omits the field.
    pub delivery: DeliveryConfig,
}

/// Per-host delivery configuration, parsed from the `delivery = { … }` field.
///
/// All three sections are present and live: every project's manifest carries
/// defaults for all hosts, and `ipe dev build` reads only the one matching the
/// resolved target. There is no `active` selector — that is the CLI.
#[derive(Clone, Debug)]
pub struct DeliveryConfig {
    /// The declared delivery set — which deliveries the compiling commands build.
    ///
    /// Empty when the manifest omits the `ships` field, meaning the implicit
    /// `[ binary ]` singleton. Private: a compiling command reads it only
    /// through [`Self::declared`], the one resolved token, so no command can
    /// pick a delivery the manifest never consulted. The `ships` list declares
    /// *what* ships; the sections below configure *how* each looks.
    ships: Vec<crate::delivery_set::ShipEntry>,
    /// Window title, width, and height for the `web desktop`
    /// (webview-native) host.
    pub desktop: DesktopDelivery,
    /// Bundle identifier and orientation for `web client ios` / `web client android`.
    pub mobile: MobileDelivery,
    /// The `web client` base path and the `web served` install offer.
    pub browser: BrowserDelivery,
    /// The `https` origins the browser bundle may reach besides its own;
    /// empty for an offline bundle.
    pub servers: ipe_runtime_rust::encoding::ServerOrigins,
    /// The origins a served page may frame with the trust of a declared
    /// embed; empty when the page trusts no frame.
    pub frame_origins: ipe_runtime_rust::encoding::FrameOriginEntries,
}

impl DeliveryConfig {
    /// The declared deliveries resolved against the shape `main` pins.
    ///
    /// The only path from `ships` to a buildable delivery: every compiling
    /// command selects through the returned token.
    ///
    /// # Errors
    /// [`CliError::ProjectRefused`] for a duplicate or shape-incompatible entry,
    /// or the [`crate::delivery::DeliveryError`] of an invalid combination.
    pub fn declared(
        &self,
        pinned: crate::delivery::Shape,
    ) -> Result<crate::delivery_set::DeclaredDeliveries, CliError> {
        crate::delivery_set::DeclaredDeliveries::from_ships(pinned, &self.ships)
    }

    /// The declared entries as written, for the manifest renderer only.
    #[must_use]
    pub fn ships_for_render(&self) -> &[crate::delivery_set::ShipEntry] {
        &self.ships
    }

    /// Record the `ships` list the manifest reader parsed.
    pub fn set_ships(&mut self, ships: Vec<crate::delivery_set::ShipEntry>) {
        self.ships = ships;
    }
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            ships: Vec::new(),
            desktop: DesktopDelivery::default(),
            mobile: MobileDelivery::default(),
            browser: BrowserDelivery::default(),
            servers: ipe_runtime_rust::encoding::ServerOrigins::none(),
            frame_origins: ipe_runtime_rust::encoding::FrameOriginEntries::none(),
        }
    }
}

/// `delivery.desktop` — webview-native window settings.
#[derive(Clone, Debug)]
pub struct DesktopDelivery {
    /// The native window title shown in the OS title bar.
    pub title: String,
    /// Initial inner width in logical pixels.
    pub width: u32,
    /// Initial inner height in logical pixels.
    pub height: u32,
}

impl Default for DesktopDelivery {
    fn default() -> Self {
        Self {
            title: String::new(),
            width: 1024,
            height: 768,
        }
    }
}

/// `delivery.mobile` — mobile-host shell settings.
#[derive(Clone, Debug, Default)]
pub struct MobileDelivery {
    /// The declared `bundleId`; `None` when the field is absent, resolved to
    /// [`BundleId::derived`] by the mobile shell's identity.
    pub bundle_id: Option<BundleId>,
    /// The launch orientation the shell enforces.
    pub orientation: ScreenOrientation,
    /// The push registration identifiers; `None` when the field is absent.
    pub push: Option<PushDelivery>,
}

/// `delivery.mobile.push`: the identifiers a mobile shell registers for push
/// messages with.
///
/// Every field is parsed once at the manifest boundary. The FCM values are
/// public client identifiers, never credentials; a server credential has no
/// field here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushDelivery {
    /// The APNs environment the iOS entitlement names.
    pub apns: ApnsEnvironment,
    /// The Firebase client identifiers the Android shell initializes with.
    pub fcm: FcmIdentifiers,
}

/// The APNs environment an iOS shell registers in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApnsEnvironment {
    /// The sandbox environment a development-signed build reaches.
    Development,
    /// The environment a distribution-signed build reaches.
    Production,
}

/// The four Firebase client identifiers of `delivery.mobile.push.fcm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FcmIdentifiers {
    /// `projectId`.
    pub project_id: FcmProjectId,
    /// `applicationId`.
    pub application_id: FcmApplicationId,
    /// `apiKey`: a public client key, not a secret.
    pub api_key: FcmApiKey,
    /// `senderId`.
    pub sender_id: FcmSenderId,
}

/// The longest FCM identifier [`parse_fcm_identifier`] admits, in bytes.
pub const MAX_FCM_IDENTIFIER_LEN: usize = 128;

/// Why a text is not an FCM identifier. No variant carries the refused text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FcmIdentifierRefusal {
    /// The empty string.
    Empty,
    /// Longer than [`MAX_FCM_IDENTIFIER_LEN`].
    TooLong {
        /// The refused length, in bytes.
        len: usize,
    },
    /// A byte outside `[A-Za-z0-9:_.-]`.
    Byte {
        /// The first refused byte.
        byte: u8,
    },
}

impl std::fmt::Display for FcmIdentifierRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "an FCM identifier is not empty"),
            Self::TooLong { len } => write!(
                f,
                "an FCM identifier is at most {MAX_FCM_IDENTIFIER_LEN} bytes (this one is {len})"
            ),
            Self::Byte { byte } => write!(
                f,
                "an FCM identifier holds only A-Z a-z 0-9 `:` `_` `.` and `-` (found byte \
                 0x{byte:02X})"
            ),
        }
    }
}

/// Judge `text` against the FCM identifier grammar: 1 to
/// [`MAX_FCM_IDENTIFIER_LEN`] bytes of `[A-Za-z0-9:_.-]`.
fn parse_fcm_identifier(text: &str) -> Result<String, FcmIdentifierRefusal> {
    if text.is_empty() {
        return Err(FcmIdentifierRefusal::Empty);
    }
    if text.len() > MAX_FCM_IDENTIFIER_LEN {
        return Err(FcmIdentifierRefusal::TooLong { len: text.len() });
    }
    text.bytes()
        .find(|b| !(b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'-')))
        .map_or_else(
            || Ok(text.to_owned()),
            |byte| Err(FcmIdentifierRefusal::Byte { byte }),
        )
}

/// Declares one role-typed FCM identifier, so no identifier is passable for
/// another. `Debug` names the role and never the text, so a debug dump of a
/// manifest cannot carry an identifier into a log or a diagnostic.
macro_rules! fcm_identifier {
    ($($(#[doc = $doc:expr])* $name:ident,)+) => {
        $(
            $(#[doc = $doc])*
            #[derive(Clone, PartialEq, Eq)]
            pub struct $name(String);

            impl std::fmt::Debug for $name {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str(concat!(stringify!($name), "(..)"))
                }
            }

            impl $name {
                /// Parse `text` against the FCM identifier grammar.
                ///
                /// # Errors
                ///
                /// `Empty`, then `TooLong`, then the first refused `Byte`.
                pub fn parse(text: &str) -> Result<Self, FcmIdentifierRefusal> {
                    parse_fcm_identifier(text).map(Self)
                }

                /// The identifier's text.
                #[must_use]
                pub fn as_str(&self) -> &str {
                    &self.0
                }
            }
        )+
    };
}

fcm_identifier! {
    /// The Firebase project identifier.
    FcmProjectId,
    /// The Firebase application identifier.
    FcmApplicationId,
    /// The Firebase public client key.
    FcmApiKey,
    /// The FCM sender identifier.
    FcmSenderId,
}

/// The longest bundle identifier [`BundleId::parse`] admits, in bytes: the
/// runtime's storage-key ceiling, so every bundle id fits the key's length.
pub use ipe_runtime_rust::app_data::MAX_BUNDLE_ID_LEN;

/// The prefix of every [`BundleId::derived`] identifier.
const DERIVED_PREFIX: &str = "com.ipe.";

/// The bytes a [`BundleId::derived`] label may fill after [`DERIVED_PREFIX`].
const DERIVED_LABEL_ROOM: usize = MAX_BUNDLE_ID_LEN - DERIVED_PREFIX.len();

/// The fallback label `app` plus one name byte fits: the subtraction
/// underflows, failing the build, if the prefix ever leaves less room.
const _: usize = DERIVED_LABEL_ROOM - 4;

/// The Java reserved keywords and literals, which no bundle-id label may be.
///
/// The Android `namespace` is the package of the generated `R` class, so each
/// label must be a legal Java package segment. The comparison is case-sensitive.
const JAVA_RESERVED_WORDS: &[&str] = &[
    "abstract",
    "assert",
    "boolean",
    "break",
    "byte",
    "case",
    "catch",
    "char",
    "class",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extends",
    "final",
    "finally",
    "float",
    "for",
    "goto",
    "if",
    "implements",
    "import",
    "instanceof",
    "int",
    "interface",
    "long",
    "native",
    "new",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "short",
    "static",
    "strictfp",
    "super",
    "switch",
    "synchronized",
    "this",
    "throw",
    "throws",
    "transient",
    "try",
    "void",
    "volatile",
    "while",
    "_",
    "true",
    "false",
    "null",
];

/// The first label no bundle id may start with.
///
/// `java` names the Java platform's own packages, in which the Android dexer
/// and class loaders refuse an app's classes (the `R` class of the `namespace`
/// among them).
pub const JAVA_PLATFORM_LABEL: &str = "java";

/// The example id every bundle-id refusal advises; a test proves it parses.
pub const BUNDLE_ID_EXAMPLE: &str = "io.acme.myapp";

/// A bundle-id prefix a store or platform reserves for its own apps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservedPrefix {
    /// `com.apple`: Apple refuses registering an App ID under it.
    ComApple,
    /// `com.android`: the Android platform's own package namespace.
    ComAndroid,
    /// `android`: the Android framework's namespace, where the `R` class collides.
    Android,
    /// `com.example`: Google Play refuses a package under it.
    ComExample,
}

impl ReservedPrefix {
    /// Every reserved prefix, in judging order.
    pub const ALL: [Self; 4] = [
        Self::ComApple,
        Self::ComAndroid,
        Self::Android,
        Self::ComExample,
    ];

    /// The prefix as `.`-separated lowercase labels: its one spelling.
    #[must_use]
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::ComApple => "com.apple",
            Self::ComAndroid => "com.android",
            Self::Android => "android",
            Self::ComExample => "com.example",
        }
    }

    /// The store that refuses an id under this prefix.
    #[must_use]
    pub const fn owner(self) -> ReservedBy {
        match self {
            Self::ComApple => ReservedBy::AppStore,
            Self::ComAndroid | Self::Android | Self::ComExample => ReservedBy::GooglePlay,
        }
    }
}

/// The store whose rule reserves a [`ReservedPrefix`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservedBy {
    /// Apple's App Store and developer portal.
    AppStore,
    /// Google Play and the Android platform.
    GooglePlay,
}

/// The [`ReservedPrefix`] whose labels lead `text`, compared label by label
/// without regard to ASCII case.
///
/// The caller has proven every byte of `text` is in `[A-Za-z0-9.]`, so ASCII
/// case folding is the whole fold: no other spelling of a reserved label can
/// reach this comparison. The labels are read as written, never rewritten.
fn reserved_prefix(text: &str) -> Option<ReservedPrefix> {
    ReservedPrefix::ALL.into_iter().find(|row| {
        let mut labels = text.split('.');
        row.spelled().split('.').all(|want| {
            labels
                .next()
                .is_some_and(|got| got.eq_ignore_ascii_case(want))
        })
    })
}

/// The [`JAVA_RESERVED_WORDS`] entry `label` equals, if any.
fn java_reserved_word(label: &str) -> Option<&'static str> {
    JAVA_RESERVED_WORDS
        .iter()
        .copied()
        .find(|word| *word == label)
}

/// A bundle identifier every mobile shell reads verbatim.
///
/// The grammar is the intersection of the Android `applicationId` and the Apple
/// `CFBundleIdentifier` grammars: two or more `.`-separated labels, each an
/// ASCII letter followed by ASCII letters or digits, at most
/// [`MAX_BUNDLE_ID_LEN`] bytes, and no label a Java reserved word; it is never
/// under a [`ReservedPrefix`], so the stores admit it. The field is private, so
/// every value went through [`BundleId::parse`] or [`BundleId::derived`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleId(String);

impl BundleId {
    /// Parse `text` against the bundle-id grammar.
    ///
    /// # Errors
    ///
    /// In judging order: `Empty`, `TooLong`, the first refused `Byte`,
    /// `EmptyLabel`, `LabelStartsWithDigit`, `OneLabel`, `ReservedWord`,
    /// `JavaPlatformPackage`, then `StoreReserved`. The byte proof precedes the
    /// store check, so its ASCII case fold is complete.
    pub fn parse(text: &str) -> Result<Self, BundleIdRefusal> {
        if text.is_empty() {
            return Err(BundleIdRefusal::Empty);
        }
        if text.len() > MAX_BUNDLE_ID_LEN {
            return Err(BundleIdRefusal::TooLong { len: text.len() });
        }
        if let Some(byte) = text
            .bytes()
            .find(|b| !(b.is_ascii_alphanumeric() || *b == b'.'))
        {
            return Err(BundleIdRefusal::Byte { byte });
        }
        let labels = || text.split('.');
        if labels().any(str::is_empty) {
            return Err(BundleIdRefusal::EmptyLabel);
        }
        if labels().any(|label| label.as_bytes().first().is_some_and(u8::is_ascii_digit)) {
            return Err(BundleIdRefusal::LabelStartsWithDigit);
        }
        if labels().nth(1).is_none() {
            return Err(BundleIdRefusal::OneLabel);
        }
        if let Some(word) = labels().find_map(java_reserved_word) {
            return Err(BundleIdRefusal::ReservedWord { word });
        }
        if labels().next() == Some(JAVA_PLATFORM_LABEL) {
            return Err(BundleIdRefusal::JavaPlatformPackage);
        }
        if let Some(prefix) = reserved_prefix(text) {
            return Err(BundleIdRefusal::StoreReserved { prefix });
        }
        Ok(Self(text.to_owned()))
    }

    /// The identifier of a project that declares none.
    ///
    /// The result is [`DERIVED_PREFIX`] plus the lowercased ASCII letters and
    /// digits of `name`, cut to fit [`MAX_BUNDLE_ID_LEN`]; a label that is
    /// empty, starts with a digit, or is a Java reserved word gets the prefix
    /// `app`. Total: every output re-parses through [`BundleId::parse`].
    #[must_use]
    pub fn derived(name: &str) -> Self {
        let letters = || {
            name.chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
        };
        let bare: String = letters().take(DERIVED_LABEL_ROOM).collect();
        let needs_app = bare.as_bytes().first().is_none_or(u8::is_ascii_digit)
            || java_reserved_word(&bare).is_some();
        let label: String = if needs_app {
            "app"
                .chars()
                .chain(letters())
                .take(DERIVED_LABEL_ROOM)
                .collect()
        } else {
            bare
        };
        Self(format!("{DERIVED_PREFIX}{label}"))
    }

    /// The identifier's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a text is not a [`BundleId`]. No variant carries the refused text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleIdRefusal {
    /// The empty string.
    Empty,
    /// Longer than [`MAX_BUNDLE_ID_LEN`].
    TooLong {
        /// The refused length, in bytes.
        len: usize,
    },
    /// A byte outside `[A-Za-z0-9.]`.
    Byte {
        /// The first refused byte.
        byte: u8,
    },
    /// An empty label: a leading or trailing `.`, or `..`.
    EmptyLabel,
    /// A label whose first byte is a digit.
    LabelStartsWithDigit,
    /// A single label, with no `.`.
    OneLabel,
    /// A label that is a Java reserved word.
    ReservedWord {
        /// The reserved word, from the static table.
        word: &'static str,
    },
    /// A first label `java`: the Java platform's own package namespace.
    JavaPlatformPackage,
    /// Leading labels a store reserves, in any ASCII case.
    StoreReserved {
        /// The reserved prefix, from the static table.
        prefix: ReservedPrefix,
    },
}

/// A mobile pack of a program that accepts push, with no
/// `delivery.mobile.push` to register it with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushUnconfigured;

/// The allowed screen orientations for a mobile host launch.
///
/// An absent `orientation` is [`ScreenOrientation::Any`]: free rotation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScreenOrientation {
    /// Portrait-only; the shell refuses landscape rotation.
    Portrait,
    /// Landscape-only; the shell refuses portrait rotation.
    Landscape,
    /// Unrestricted: the shell follows the device sensor.
    #[default]
    Any,
}

/// `delivery.browser` — browser-SPA host settings.
#[derive(Clone, Debug)]
pub struct BrowserDelivery {
    /// The URL path every shell serves the bundle at, parsed from `basePath`.
    pub base: ipe_runtime_rust::encoding::MountBase,
    /// Whether a `web served` app offers browser install, from `installable`.
    pub install: Install,
}

impl Default for BrowserDelivery {
    fn default() -> Self {
        Self {
            base: ipe_runtime_rust::encoding::MountBase::root(),
            install: Install::Off,
        }
    }
}

/// Whether a `web served` app offers browser install (a web app manifest and a home-screen icon).
///
/// Built once at the manifest finish step from `delivery.browser.installable`
/// and the resolved top-level `icon`, so an installable app always carries an
/// icon proven fit for install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Install {
    /// No install offer: `installable` is absent or `False`.
    Off,
    /// `installable = True`, with the project icon.
    On(crate::pwa_icon::PwaIcon),
}

impl ProjectManifest {
    /// The declared dependencies, for a reader that compiles nothing.
    #[must_use]
    pub const fn declared(&self) -> &DeclaredDeps {
        &self.dependencies
    }

    /// The dependencies a reader that holds no source snapshot builds against: none.
    ///
    /// Only [`crate::source_snapshot::SourceSnapshot::read`] compiles a
    /// dependency (a `depPath` library, read through held handles); every
    /// other compiling reader (the audit, a captured package, a manifest-path
    /// read) refuses a manifest that declares any, before a source is read,
    /// rather than building as if the dependency were absent.
    ///
    /// # Errors
    /// [`CliError::DependencyNotCompiled`] naming the first declared dependency.
    pub fn compiled_dependencies(&self) -> Result<CompiledDeps, CliError> {
        match self.dependencies.iter().next() {
            None => Ok(CompiledDeps::none()),
            Some((name, dep)) => Err(CliError::DependencyNotCompiled {
                name: name.clone(),
                kind: dep.kind(),
            }),
        }
    }

    /// Refuse a dependency a published package cannot carry: only an index
    /// dependency is the same tree for every reader of the package.
    ///
    /// # Errors
    /// [`CliError::DependencyNotCompiled`] naming the first `depPath` or
    /// `depGit` dependency.
    pub fn refuse_unpublishable_dependencies(&self) -> Result<(), CliError> {
        let unpublishable = self
            .dependencies
            .iter()
            .find(|(_, dep)| !matches!(dep, IpeDep::Index(_)));
        match unpublishable {
            None => Ok(()),
            Some((name, dep)) => Err(CliError::DependencyNotCompiled {
                name: name.clone(),
                kind: dep.kind(),
            }),
        }
    }

    /// The entry module path the build should compile, derived from `programs`.
    ///
    /// A manifest with no `programs` (or one whose sole/default program does not
    /// override the entry) uses `["Main"]`. A single-program manifest routes that
    /// program's declared entry-file through to a module path. A multi-program
    /// manifest builds its first program's entry; named selection of the others is
    /// not yet wired, so [`Self::multi_program_notice`] surfaces which one was
    /// chosen and how many were declared. Every program's entry goes through
    /// [`parse_entry`], so a malformed entry on any program refuses the manifest,
    /// not only on the one built.
    ///
    /// # Errors
    /// [`CliError::Usage`] when any program's entry file is refused by
    /// [`parse_entry`].
    pub fn resolved_entry(&self) -> Result<Vec<String>, CliError> {
        let mut entries = self.programs.iter().map(|program| {
            parse_entry(&program.entry)
                .map_err(|refusal| CliError::manifest_entry_refused(&program.entry, &refusal))
        });
        let Some(built) = entries.next() else {
            return Ok(vec!["Main".to_owned()]);
        };
        let built = built?;
        for other in entries {
            other?;
        }
        Ok(built)
    }

    /// The default program: the sole program of a single-program manifest, or the
    /// first of a multi-program one. `None` when `programs` is empty.
    #[must_use]
    pub fn default_program(&self) -> Option<&Program> {
        self.programs.first()
    }

    /// The push identifiers a mobile shell registers with.
    ///
    /// `None` when the project does not accept push. The manifest read already
    /// refused `delivery.mobile.push` without the accept, so the two agree.
    ///
    /// # Errors
    ///
    /// [`PushUnconfigured`] when the project accepts push but names no
    /// `delivery.mobile.push`: a mobile shell cannot register without it.
    pub fn mobile_push(&self) -> Result<Option<&PushDelivery>, PushUnconfigured> {
        let accepts_push = self
            .capabilities_accept
            .contains(&Capability::JsPort(ipe_kernels::WebCapability::Push));
        match (accepts_push, self.delivery.mobile.push.as_ref()) {
            (true, None) => Err(PushUnconfigured),
            (true, Some(push)) => Ok(Some(push)),
            (false, _) => Ok(None),
        }
    }

    /// A one-line notice naming which program a multi-program build compiled and
    /// how many were declared, so the silently-unreachable programs 2..N are not
    /// an unsurfaced surprise.
    ///
    /// `None` for a zero- or one-program manifest (nothing to disambiguate); a
    /// framed sentence otherwise, naming the built program and its position in the
    /// declared list. The caller prints it once at build start.
    #[must_use]
    pub fn multi_program_notice(&self) -> Option<String> {
        let total = self.programs.len();
        if total <= 1 {
            return None;
        }
        let built = self.default_program()?;
        Some(format!(
            "building program `{}` (1 of {total} — named selection of the other \
             {} is not yet supported)",
            built.name.as_str(),
            total - 1,
        ))
    }
}

/// One `programs` entry: a named build target with its entry module file and an
/// optional declared shape.
///
/// Modelled so an invalid combination is unrepresentable at the type level: the
/// `shape` is a closed [`EntryShape`] enum (never a free string), and the entry
/// is always present (defaulting to `Main.ipe` at read time when the record
/// omits it), so a program can never name a shape outside the vocabulary nor lack
/// an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// The program's target name (the program record's `name` field).
    pub name: crate::program_name::ProgramName,
    /// The entry module's source file, relative to the source root
    /// (the program record's `entry` field; defaults to `Main.ipe`).
    pub entry: String,
    /// The declared shape, when the author asserts one (the program record's
    /// `shape` field). `None` means "trust the compiler's inference". A declared
    /// shape is validated against inference, never used to override it.
    pub shape: Option<EntryShape>,
}

/// The closed set of program shapes an author may declare in a `package.ipe`
/// program record's `shape` field.
///
/// The four-shape model: a `Web` server, a `WebView` desktop app, a `Terminal`
/// app, or a plain `Program`.
///
/// Declared syntactically as a closed-union constructor (`Web` / `WebView` /
/// `Terminal` / `Program`), so a typo is not a writable manifest at all rather
/// than a runtime rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryShape {
    /// A `Web` server app (`Web.tea` / `Web.appWith`).
    Web,
    /// A `WebView` desktop app.
    WebView,
    /// A `Terminal` app (`Tui.tea` / `Console.app`).
    Terminal,
    /// A plain `Program` (a non-shape `main`).
    Program,
}

impl EntryShape {
    /// The stable lowercase wire spelling of this shape (used to compare a
    /// declared shape against the compiler's inferred shape).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::WebView => "webView",
            Self::Terminal => "terminal",
            Self::Program => "program",
        }
    }
}

/// Why a raw entry-file string is not an entry module path.
///
/// One variant per refused spelling, so every refusal is a distinct, testable
/// case and no spelling is silently normalised into a different module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryRefusal {
    /// The entry string is empty.
    Empty,
    /// A leading, trailing, or doubled `/` leaves an empty segment.
    EmptySegment,
    /// A `.` or `..` segment.
    DotSegment,
    /// A `\` byte: the separator is `/` on every platform.
    Backslash,
    /// A drive prefix (`C:`): an entry is relative to the source root.
    DrivePrefix,
    /// The final segment does not end in exactly `.ipe`.
    Extension,
    /// A segment that is not an Ipê module segment (`[A-Z][A-Za-z0-9_]*`, no
    /// Windows device name).
    NotModuleSegment {
        /// The refused segment, with any `.ipe` suffix already stripped.
        segment: String,
    },
}

/// Parse an entry-file string relative to the source root into its module path.
///
/// `Main.ipe` maps to `["Main"]` and `Client/App.ipe` to `["Client", "App"]`.
/// The raw string is split on `/` bytes and never passed through
/// [`Path::components`], which would silently drop a `.` segment, a doubled
/// or trailing `/`, and accept any extension; each of those is refused here, so
/// the module path is the one reading of the string every consumer shares.
///
/// # Errors
/// The [`EntryRefusal`] naming the first refused spelling.
pub fn parse_entry(raw: &str) -> Result<crate::api_surface::ModulePath, EntryRefusal> {
    if raw.is_empty() {
        return Err(EntryRefusal::Empty);
    }
    if raw.contains('\\') {
        return Err(EntryRefusal::Backslash);
    }
    if has_drive_prefix(raw) {
        return Err(EntryRefusal::DrivePrefix);
    }
    let segments: Vec<&str> = raw.split('/').collect();
    for segment in &segments {
        match *segment {
            "" => return Err(EntryRefusal::EmptySegment),
            "." | ".." => return Err(EntryRefusal::DotSegment),
            _ => {}
        }
    }
    let Some((last, dirs)) = segments.split_last() else {
        return Err(EntryRefusal::Empty);
    };
    let stem = last.strip_suffix(".ipe").ok_or(EntryRefusal::Extension)?;
    dirs.iter()
        .copied()
        .chain(std::iter::once(stem))
        .map(|segment| {
            if is_module_segment(segment) {
                Ok(segment.to_owned())
            } else {
                Err(EntryRefusal::NotModuleSegment {
                    segment: segment.to_owned(),
                })
            }
        })
        .collect()
}

/// Whether `raw` opens with a drive prefix (an ASCII letter then `:`).
fn has_drive_prefix(raw: &str) -> bool {
    let mut bytes = raw.bytes();
    matches!(
        (bytes.next(), bytes.next()),
        (Some(letter), Some(b':')) if letter.is_ascii_alphabetic()
    )
}

/// The `wasm` setting of a `package.ipe` manifest (spec: `docs/adr/0005-delivery-shapes-runtimes-hosts-targets.md` Q6
/// "Opt-in mechanism"): `Off` (the default when the field is absent) or an
/// `On` bundle.
///
/// ```text
/// wasm = On { mode = Render, entry = "src/Client.ipe", mount = "#app",
///             publicEnv = [ "API_BASE_URL" ], optLevel = "z" }
/// ```
///
/// `web client` builds the browser bundle with `Off`; the setting is metadata
/// for the SSR+hydration/SPA-shell split, not a gate on the client build
/// itself. A bundle always names its [`WasmMode`], so a wasm configuration
/// without a mode has no representation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum WasmConfig {
    /// No wasm bundle declared.
    #[default]
    Off,
    /// A wasm bundle with its rendering mode and options.
    On(WasmBundle),
}

/// The options of an active wasm bundle (`wasm = On { … }`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmBundle {
    /// How the bundle renders.
    pub mode: WasmMode,
    /// The client entry module's file, relative to the project root
    /// (defaults to the build's own entry file when absent — see M6).
    pub entry: Option<String>,
    /// The SPA mount selector (e.g. `"#app"`).
    pub mount: Option<String>,
    /// The `Ipe.Env.public` default-deny allowlist: environment variable
    /// names the wasm bundle may read at build time. Parsed at manifest read
    /// time into [`PublicEnvName`]s — a refused name is a build error, never
    /// a runtime refusal.
    pub public_env: PublicEnvAllowlist,
    /// `wasm-opt` optimisation level (`"z"`/`"s"`/`"0"`..`"3"`).
    pub opt_level: Option<String>,
}

impl WasmBundle {
    /// A bundle in `mode` with no entry, mount, public env or optimisation
    /// level.
    #[must_use]
    pub fn new(mode: WasmMode) -> Self {
        Self {
            mode,
            entry: None,
            mount: None,
            public_env: PublicEnvAllowlist::default(),
            opt_level: None,
        }
    }
}

/// How a wasm bundle renders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WasmMode {
    /// The client renders everything.
    Render,
    /// The server renders first and the client hydrates the markup.
    Hydrate,
}

impl WasmMode {
    /// The retired constructor [`WasmMode::Render`] replaced, refused by name.
    pub const RETIRED_RENDER: &'static str = "Solo";
}

impl WasmConfig {
    /// Whether this config implies the `WasmClient` compilation target: any
    /// active bundle does, `Off` does not.
    #[must_use]
    pub const fn implies_wasm_target(&self) -> bool {
        matches!(self, Self::On(_))
    }
}

/// The `[wasm].publicEnv` secret-name denylist (spec Q5 "Config: default-deny
/// allowlist (+ layered secret denylist)").
///
/// Denies `DATABASE_URL`, the internal `IPE_*` namespace, and any name whose
/// underscore-delimited components — or whose bare (single-component) name —
/// carry a secret word: `SECRET`, `TOKEN`, `KEY`, `PASSWORD`, `PASSWD`,
/// `CREDENTIAL`, `AUTH`, or `APIKEY`. An allowlisted name matching this is a
/// BUILD error (parse time), forcing the author to confirm — never a silent
/// drop, never a runtime-only refusal.
///
/// The gate matches on word boundaries (each `_`-delimited component), not raw
/// substring: `SECRET`, `APIKEY`, and `STRIPE_SECRET_KEY` all reject, while a
/// name that merely embeds a secret word inside a larger word — `AUTHOR`,
/// `KEYBOARD`, `TOKENIZER` — stays allowed. This fails closed on the secret
/// word regardless of separator (bare `SECRET` and `_SECRET` alike) while not
/// over-blocking a legitimate public name.
///
/// Case-insensitive (manifest authors may write either case; the runtime
/// env-var namespace itself is case-sensitive POSIX convention, but a
/// same-name-different-case entry is exactly the kind of "did they mean the
/// secret" ambiguity this gate exists to catch).
#[must_use]
pub fn is_denylisted_public_env_name(name: &str) -> bool {
    /// The secret words whose presence as a whole `_`-delimited component (or
    /// as the bare name) marks a name as secret-bearing.
    const SECRET_WORDS: [&str; 8] = [
        "SECRET",
        "TOKEN",
        "KEY",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "APIKEY",
    ];
    let upper = name.to_ascii_uppercase();
    upper == crate::run_sandbox::OPERATOR_DB_ENV
        || upper.starts_with("IPE_")
        || upper
            .split('_')
            .any(|component| SECRET_WORDS.contains(&component))
}

/// Whether `name` is a portable environment variable name.
///
/// The portable grammar is ASCII letters, digits and `_`, not starting with a
/// digit (POSIX `name`): every such name survives the emitted `option_env!`
/// literal and the native `std::env::var` lookup unchanged.
fn is_portable_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// One `[wasm] publicEnv` entry, parsed once at the manifest boundary.
///
/// A held value is a portable environment variable name that is neither
/// secret-bearing ([`is_denylisted_public_env_name`]) nor a name the
/// compiler's audited environment reader refuses ([`ipe_env::is_refused_key`]:
/// a temp-root or home variable). [`PublicEnvName::parse`] is the only mint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicEnvName(String);

impl PublicEnvName {
    /// Parse one allowlist entry.
    ///
    /// # Errors
    ///
    /// A [`PublicEnvRefusal`] naming `raw` and the rule it breaks.
    pub fn parse(raw: &str) -> Result<Self, PublicEnvRefusal> {
        let held = || raw.to_owned();
        if !is_portable_env_name(raw) {
            return Err(PublicEnvRefusal::IllFormed(held()));
        }
        if is_denylisted_public_env_name(raw) {
            return Err(PublicEnvRefusal::Secret(held()));
        }
        let key = std::ffi::OsStr::new(raw);
        if ipe_env::is_temp_root_key(key) {
            return Err(PublicEnvRefusal::TempRoot(held()));
        }
        if ipe_env::is_refused_key(key) {
            return Err(PublicEnvRefusal::Home(held()));
        }
        Ok(Self(held()))
    }

    /// The variable name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a `[wasm] publicEnv` entry was refused; each arm carries the entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicEnvRefusal {
    /// Not a portable environment variable name (empty, a leading digit, or a
    /// character outside ASCII letters, digits and `_`).
    IllFormed(String),
    /// Matches the secret-name denylist ([`is_denylisted_public_env_name`]).
    Secret(String),
    /// Names the process temp root ([`ipe_env::TEMP_ROOT_NAMES`]).
    TempRoot(String),
    /// Names the user's home directory ([`ipe_env::HOME_NAMES`]).
    Home(String),
    /// Repeats an earlier entry, compared ignoring ASCII case.
    Duplicate {
        /// The repeated entry.
        name: String,
        /// The earlier entry it repeats.
        first: String,
    },
}

impl PublicEnvRefusal {
    /// The author-facing reason: the offending entry, the rule, and the fix.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::IllFormed(name) => format!(
                "`publicEnv` lists {name:?}, which is not an environment variable name \
                 — a name is ASCII letters, digits and `_`, and does not start with a digit"
            ),
            Self::Secret(name) => format!(
                "`publicEnv` lists {name:?}, which matches the secret-name denylist \
                 (a SECRET / TOKEN / KEY / PASSWORD / PASSWD / CREDENTIAL / AUTH / APIKEY \
                 word, DATABASE_URL, or the internal IPE_* namespace) — a secret \
                 environment variable can never be allowlisted into the public wasm bundle"
            ),
            Self::TempRoot(name) => format!(
                "`publicEnv` lists {name:?}, which names the process temp root ({}, any case) \
                 — it steers where the runtime creates scratch directories, so it can never \
                 be allowlisted into the public wasm bundle; remove it from `publicEnv`",
                ipe_env::TEMP_ROOT_NAMES.join(" / ")
            ),
            Self::Home(name) => format!(
                "`publicEnv` lists {name:?}, which names the user's home directory ({}, any \
                 case) — it steers where caches live and would publish a build-machine path, \
                 so it can never be allowlisted into the public wasm bundle; remove it from \
                 `publicEnv`",
                ipe_env::HOME_NAMES.join(" / ")
            ),
            Self::Duplicate { name, first } => format!(
                "`publicEnv` lists {name:?}, which repeats {first:?} (names are compared \
                 ignoring ASCII case) — list each variable once"
            ),
        }
    }
}

/// The `[wasm] publicEnv` allowlist: distinct [`PublicEnvName`]s in manifest
/// order.
///
/// No two entries are equal ignoring ASCII case: [`Self::insert`] refuses the
/// repeat, so the emitted lookup never carries a second arm for one name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublicEnvAllowlist {
    names: Vec<PublicEnvName>,
    folded: BTreeMap<String, usize>,
}

impl PublicEnvAllowlist {
    /// Append `name`.
    ///
    /// # Errors
    ///
    /// [`PublicEnvRefusal::Duplicate`] when an entry equal to `name` ignoring
    /// ASCII case is already held; the allowlist is then unchanged.
    pub fn insert(&mut self, name: PublicEnvName) -> Result<(), PublicEnvRefusal> {
        let folded = name.as_str().to_ascii_uppercase();
        if let Some(first) = self.folded.get(&folded) {
            let first = self
                .names
                .get(*first)
                .map_or_else(String::new, |held| held.0.clone());
            return Err(PublicEnvRefusal::Duplicate {
                name: name.0,
                first,
            });
        }
        self.folded.insert(folded, self.names.len());
        self.names.push(name);
        Ok(())
    }

    /// Whether no name is allowlisted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The entries in manifest order.
    pub fn iter(&self) -> impl Iterator<Item = &PublicEnvName> {
        self.names.iter()
    }

    /// The names as plain text, for the compile pipeline outside this crate.
    #[must_use]
    pub fn to_names(&self) -> Vec<String> {
        self.names.iter().map(|n| n.0.clone()).collect()
    }
}

/// A discovered Ipê source file with its resolved module path.
///
/// Fields are private: [`DiscoveredModule::user`] and the stdlib injection are
/// the only mints, so a module's [`ModuleProvenance`] always matches how it
/// entered the graph.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DiscoveredModule {
    path: PathBuf,
    module_path: Vec<String>,
    provenance: ModuleProvenance,
}

impl DiscoveredModule {
    /// A user-authored module; its [`EntryRole`] derives from `module_path`.
    #[must_use]
    pub fn user(path: PathBuf, module_path: Vec<String>) -> Self {
        let role = EntryRole::of_module_path(&module_path);
        Self {
            path,
            module_path,
            provenance: ModuleProvenance::User(role),
        }
    }

    /// A compiled-source stdlib module taken from the embed table.
    ///
    /// Crate-private: a module minted here is trusted to declare into the
    /// reserved `Ipe.*` namespace (see [`embedded_stdlib_modules`]).
    #[must_use]
    pub(crate) const fn embedded_stdlib(path: PathBuf, module_path: Vec<String>) -> Self {
        Self {
            path,
            module_path,
            provenance: ModuleProvenance::EmbeddedStdlib,
        }
    }

    /// A module of a declared `depPath` library, read under that library's `src/`.
    ///
    /// Crate-private: only a source set built from a held snapshot, whose
    /// dependency modules each carry their library's scope, mints one.
    #[must_use]
    pub(crate) const fn dependency(path: PathBuf, module_path: Vec<String>) -> Self {
        Self {
            path,
            module_path,
            provenance: ModuleProvenance::Dependency,
        }
    }

    /// Path to the `.ipe` source file (synthetic for an embedded stdlib module).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Module path segments, e.g. `Lib/Utils.ipe` → `["Lib", "Utils"]`.
    #[must_use]
    pub fn module_path(&self) -> &[String] {
        &self.module_path
    }

    /// Where the module's source comes from, fixed when it entered the graph.
    #[must_use]
    pub const fn provenance(&self) -> ModuleProvenance {
        self.provenance
    }

    /// The source file path and module path, consuming the record.
    #[must_use]
    pub fn into_paths(self) -> (PathBuf, Vec<String>) {
        (self.path, self.module_path)
    }
}

/// The provenance of a [`DiscoveredModule`] in the source graph.
///
/// Only a user module carries an [`EntryRole`]: an injected stdlib module is
/// never a package's `Main`, so that combination has no representation. The
/// canonicaliser's trust tag (`ipe_db::ModuleOrigin`) for a stdlib module is
/// derived from this record by [`embedded_stdlib_modules`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModuleProvenance {
    /// A module the package author wrote, discovered under the source root.
    User(EntryRole),
    /// A compiled-source stdlib module taken from `ipe`'s embed table.
    ///
    /// Only [`inject_compiled_std_closure`] (and API extraction of a stdlib
    /// module) mints this provenance, and injection only for a module it
    /// actually inserted, so a user file squatting on a stdlib path stays
    /// [`ModuleProvenance::User`].
    EmbeddedStdlib,
    /// A module of a declared `depPath` library: never an entry role of the
    /// package, and never trusted into the stdlib's reserved namespace.
    Dependency,
}

/// The role a user module plays when lowered as its own entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryRole {
    /// The root module `Main` — the program entry, whose `main` the emitted
    /// `fn main` runs. A nested `App.Main` is an ordinary module.
    Main,
    /// Any other user module.
    Library,
}

impl EntryRole {
    /// The role implied by a module path.
    #[must_use]
    pub fn of_module_path(module_path: &[String]) -> Self {
        if let [only] = module_path
            && only == "Main"
        {
            Self::Main
        } else {
            Self::Library
        }
    }
}

/// An import edge: the importing module's path and the imported module's path.
#[derive(Clone, Debug)]
pub struct ImportEdge {
    pub from: Vec<String>,
    pub to: Vec<String>,
}

/// An import cycle detected during topological sort. The single definition
/// lives in [`ipe_db`] (beside the shared topo algorithm); re-exported here
/// for the driver and existing callers.
pub use ipe_db::CycleError;

/// The capability vocabulary, re-exported from the kernel registry so the
/// manifest's `[capabilities]` set and the compiler's inferred set are the same
/// type.
pub use ipe_ir::Capability;

/// One `package.ipe` dependency entry: an Ipê package pulled from the index by
/// version, or one of the two escapes (a git repo, a local path).
///
/// Modelled as a sum, not three optional fields, so an entry can never be both a
/// git and a path dependency at once (make-invalid-states-unrepresentable). The
/// index case carries a parsed [`semver::VersionReq`], so a malformed version is
/// a manifest-parse error, never a resolution-time surprise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpeDep {
    /// Resolved from the package index by a semver requirement (`http = "^1.2"`).
    Index(semver::VersionReq),
    /// A git repository escape (`{ git = "…", rev = "…" }`); `rev` is optional.
    Git {
        /// The repository URL.
        url: String,
        /// A pinned revision (commit / tag / branch), when given.
        rev: Option<String>,
    },
    /// A local library directory, relative to the manifest.
    Path(crate::dep_path::DepPath),
}

impl IpeDep {
    /// Which kind of dependency this is.
    #[must_use]
    pub const fn kind(&self) -> DepKind {
        match self {
            Self::Index(_) => DepKind::Index,
            Self::Git { .. } => DepKind::Git,
            Self::Path(_) => DepKind::Path,
        }
    }
}

/// The kind of a declared dependency, as a refusal names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepKind {
    /// A package-index requirement (`dep`).
    Index,
    /// A git repository (`depGit`, `depGitRev`).
    Git,
    /// A local directory (`depPath`).
    Path,
}

impl std::fmt::Display for DepKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Index => "index",
            Self::Git => "git",
            Self::Path => "path",
        })
    }
}

/// The dependencies a `package.ipe` declares, each name declared once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclaredDeps(BTreeMap<crate::package_name::PackageName, IpeDep>);

impl DeclaredDeps {
    /// Declare `dep` as `name`, refusing a name already declared.
    ///
    /// # Errors
    /// The repeated name, with the set left as it was.
    pub fn declare(
        &mut self,
        name: crate::package_name::PackageName,
        dep: IpeDep,
    ) -> Result<(), crate::package_name::PackageName> {
        match self.0.entry(name) {
            btree_map::Entry::Occupied(taken) => Err(taken.key().clone()),
            btree_map::Entry::Vacant(free) => {
                free.insert(dep);
                Ok(())
            }
        }
    }

    /// The dependency declared as `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&IpeDep> {
        self.0
            .iter()
            .find_map(|(declared, dep)| (declared.as_str() == name).then_some(dep))
    }

    /// Whether `name` is declared.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// How many dependencies are declared.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether none is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Every declared dependency, by name.
    pub fn iter(&self) -> btree_map::Iter<'_, crate::package_name::PackageName, IpeDep> {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a DeclaredDeps {
    type Item = (&'a crate::package_name::PackageName, &'a IpeDep);
    type IntoIter = btree_map::Iter<'a, crate::package_name::PackageName, IpeDep>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// Proof that a source set's dependencies were honored or refused.
///
/// Every constructor of a compiled source set takes one, and the only ways to
/// mint it are [`ProjectManifest::compiled_dependencies`],
/// [`CompiledDeps::none`] and [`CompiledDeps::of`], so a reader that skips the
/// dependency check does not compile. It carries the scope of every
/// dependency module of the set, which the front end sets on its database.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub struct CompiledDeps {
    scopes: ipe_db::PackageScopes,
}

impl CompiledDeps {
    /// The proof for a build with no manifest (a loose file, a scratch build),
    /// which declares no dependency.
    pub(crate) const fn none() -> Self {
        Self {
            scopes: ipe_db::PackageScopes::none(),
        }
    }

    /// The proof for a held snapshot whose dependency modules carry `scopes`.
    pub(crate) const fn of(scopes: ipe_db::PackageScopes) -> Self {
        Self { scopes }
    }

    /// The scope of every dependency module of the source set.
    #[must_use]
    pub const fn scopes(&self) -> &ipe_db::PackageScopes {
        &self.scopes
    }
}

/// The Rust foreign-function vocabulary of a `package.ipe`, parsed once.
///
/// The single reader of this fact: every crate name, version pin and feature
/// passed its gate when the manifest was read, so no consumer sees an
/// unvalidated spelling, and no second manifest format can supply it.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RustFfi {
    /// The `rustDependencies` list: crates.io crates bound as foreign-function
    /// dependencies, by crate name. Empty when the field is absent.
    pub dependencies: BTreeMap<ipe_ffi::driver::CrateName, RustDepSpec>,
    /// The `wrapper` field: the validated local wrapper crate, `None` for
    /// `NoWrapper` or an absent field.
    pub wrapper: Option<ipe_ffi::wrapper::WrapperManifest>,
}

impl RustFfi {
    /// Whether the manifest declares no Rust crate and no wrapper.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.dependencies.is_empty() && self.wrapper.is_none()
    }
}

/// One `rustDependencies` entry's version pin and requested features.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RustDepSpec {
    /// The version requirement; `None` resolves the latest stable release
    /// (written `"*"` or `""` in the manifest).
    pub pin: Option<ipe_ffi::driver::VersionPin>,
    /// The requested crate features (empty when unspecified).
    pub features: Vec<ipe_ffi::pkginfo::FeatureName>,
}

impl RustDepSpec {
    /// The feature names as the inspector job takes them.
    #[must_use]
    pub fn feature_names(&self) -> Vec<String> {
        self.features
            .iter()
            .map(|f| f.as_str().to_owned())
            .collect()
    }
}

/// The filename of the legacy TOML manifest (`ipe.toml`).
pub const IPE_TOML: &str = "ipe.toml";

/// Locate a project's `package.ipe` manifest inside `dir`.
///
/// `package.ipe` is the sole project manifest the toolchain discovers. A bare
/// `ipe.toml` is not a manifest — [`has_only_legacy_toml`] detects that case so a
/// caller can surface [`text::legacy_toml_hint`] instead of a silent fallback.
///
/// Returns the `package.ipe` path when the directory carries one, else `None`.
#[must_use]
pub fn manifest_in_dir(dir: &Path) -> Option<PathBuf> {
    let package_ipe = dir.join(crate::package_manifest::PACKAGE_IPE);
    if package_ipe.is_file() {
        return Some(package_ipe);
    }
    None
}

/// Whether `dir` carries a legacy `ipe.toml` but no `package.ipe`.
///
/// The case where a caller should report [`text::legacy_toml_hint`] rather than
/// treat the directory as manifest-free.
#[must_use]
pub fn has_only_legacy_toml(dir: &Path) -> bool {
    !dir.join(crate::package_manifest::PACKAGE_IPE).is_file() && dir.join(IPE_TOML).is_file()
}

/// Why a directory is not a project root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoProject {
    /// No `package.ipe` and no legacy `ipe.toml`.
    NoManifest,
    /// A legacy `ipe.toml` but no `package.ipe`.
    LegacyToml,
}

/// Whether `cwd` is a project root: it carries a `package.ipe`.
///
/// # Errors
/// The [`NoProject`] naming what `cwd` carries instead.
pub fn locate_project(cwd: &Path) -> Result<(), NoProject> {
    if manifest_in_dir(cwd).is_some() {
        Ok(())
    } else if has_only_legacy_toml(cwd) {
        Err(NoProject::LegacyToml)
    } else {
        Err(NoProject::NoManifest)
    }
}

/// Parse a project `package.ipe` manifest into a [`ProjectManifest`].
///
/// `package.ipe` is read syntactically (never evaluated) by the Ipê-native
/// reader. A path to a legacy `ipe.toml` is rejected with [`text::legacy_toml_hint`].
///
/// # Errors
/// [`CliError::Io`] if the file cannot be read;
/// [`CliError::ProjectRefused`] for a malformed or invalid manifest (an unsupported
/// driver, a bad version or dependency, an unknown capability, a denylisted
/// `publicEnv` name, a missing source root); [`CliError::Pipeline`] when the
/// source does not parse; and [`CliError::ProjectRefused`] when the path is
/// not a `package.ipe`.
pub fn parse_manifest(manifest_path: &Path) -> Result<ProjectManifest, CliError> {
    if manifest_path.file_name().and_then(|n| n.to_str())
        == Some(crate::package_manifest::PACKAGE_IPE)
    {
        return crate::package_manifest::parse_package_manifest(manifest_path);
    }
    Err(CliError::ProjectRefused(
        text::msg::manifest_not_package_ipe(&manifest_path.display(), &text::legacy_toml_hint()),
    ))
}

// ---------------------------------------------------------------------------
// Module discovery
// ---------------------------------------------------------------------------

/// The maximum directory depth the module-discovery walk will descend.
///
/// Past it the walk returns a typed [`CliError::DiscoveryLimitReached`]. A legitimate
/// Ipê source tree is never this deep; an adversarial or accidentally unbounded
/// tree is refused rather than spinning indefinitely.
pub const MAX_DISCOVERY_DEPTH: usize = 64;

/// The most `.ipe` modules the module-discovery walk collects.
///
/// The same bound `ipe dev watch` holds its watched source files to, so the one
/// walk that feeds both a build and a watch session refuses a pathological
/// tree once, with one limit.
pub const MAX_DISCOVERED_MODULES: usize = ipe_watch::MAX_WATCHED_FILES;

/// The most directory entries the module-discovery walk examines.
///
/// Bounds a walk through a huge tree that holds few modules (a vendored
/// dependency directory under the source root).
pub const MAX_DISCOVERY_ENTRIES: usize = 1_000_000;

/// Walk `src_root` recursively, collecting every `*.ipe` file as a
/// [`DiscoveredModule`].
///
/// Files whose path contains a non-module-segment (e.g. lowercase first char
/// or characters outside `[A-Za-z0-9_]`) are silently skipped — they may be
/// build artefacts or editor swap files. A well-formed segment that is a
/// Windows reserved device name (`Aux.ipe`) is refused instead: the parser
/// accepts `module Aux`, so skipping it would silently drop a real module.
/// Symlinks are never followed: a
/// symlinked file or directory is skipped, and each module found is read
/// later by [`crate::io_bounded::read_walked_source`], which refuses a final
/// symlink swapped in since.
///
/// The walk carries a canonicalised visited-set to detect symlink cycles, a
/// depth ceiling to bound pathologically deep trees, and ceilings on the
/// modules collected and the entries examined. Each produces a typed
/// [`CliError::DiscoveryLimitReached`] rather than an unbounded walk.
///
/// # Errors
/// [`CliError::SourceRefused`] with [`SourceRefusal::AccessDenied`] when a
/// directory under `src_root` may not be listed, or with
/// [`SourceRefusal::NotRegularFile`] when a module path names a FIFO,
/// device or socket.
/// [`CliError::Io`] if a directory cannot otherwise be read.
/// [`CliError::DiscoveryLimitReached`] on a symlink cycle, a tree deeper
/// than [`MAX_DISCOVERY_DEPTH`], more than [`MAX_DISCOVERED_MODULES`]
/// modules or more than [`MAX_DISCOVERY_ENTRIES`] entries.
/// [`CliError::DeviceNamedModule`] when a module path uses a device name.
///
/// [`SourceRefusal::AccessDenied`]: crate::io_bounded::SourceRefusal::AccessDenied
/// [`SourceRefusal::NotRegularFile`]: crate::io_bounded::SourceRefusal::NotRegularFile
pub fn discover_modules(src_root: &Path) -> Result<Vec<DiscoveredModule>, CliError> {
    use std::collections::HashSet;

    let mut result: Vec<DiscoveredModule> = Vec::new();
    // Stack entries carry the directory path and its depth from src_root.
    let mut stack: VecDeque<(PathBuf, usize)> = VecDeque::new();
    // Visited set of canonicalised paths breaks symlink cycles.
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut examined = 0usize;

    stack.push_back((src_root.to_path_buf(), 0));

    while let Some((dir, depth)) = stack.pop_front() {
        if depth > MAX_DISCOVERY_DEPTH {
            return Err(CliError::DiscoveryLimitReached {
                detail: format!(
                    "directory tree exceeded the {MAX_DISCOVERY_DEPTH}-level depth ceiling \
                     at `{}`",
                    dir.display()
                ),
            });
        }

        // Canonicalise to detect symlink cycles: two different dir-paths that
        // resolve to the same inode are a cycle and the second visit is skipped.
        let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited.insert(canon.clone()) {
            // Already visited this real directory — symlink cycle detected.
            return Err(CliError::DiscoveryLimitReached {
                detail: format!(
                    "symlink cycle detected: `{}` resolves to an already-visited \
                     directory `{}`",
                    dir.display(),
                    canon.display()
                ),
            });
        }

        let entries = fs::read_dir(&dir)
            .map_err(|e| crate::io_bounded::access_error(crate::PathRole::Project, &dir, e))?;
        for entry in entries {
            let entry = entry
                .map_err(|e| crate::io_bounded::access_error(crate::PathRole::Project, &dir, e))?;
            examined = examined.saturating_add(1);
            if examined > MAX_DISCOVERY_ENTRIES {
                return Err(CliError::DiscoveryLimitReached {
                    detail: format!(
                        "source tree holds more than {MAX_DISCOVERY_ENTRIES} entries at `{}`",
                        dir.display()
                    ),
                });
            }
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|e| crate::io_bounded::access_error(crate::PathRole::Project, &path, e))?;
            if file_type.is_dir() {
                stack.push_back((path, depth + 1));
                continue;
            }
            if file_type.is_symlink() || path.extension().and_then(|e| e.to_str()) != Some("ipe") {
                continue;
            }
            let Some(m) = file_to_module(src_root, &path)? else {
                continue;
            };
            if !file_type.is_file() {
                return Err(crate::io_bounded::source_refused(
                    crate::PathRole::Module,
                    &path,
                    crate::io_bounded::SourceRefusal::NotRegularFile,
                ));
            }
            if result.len() >= MAX_DISCOVERED_MODULES {
                return Err(CliError::DiscoveryLimitReached {
                    detail: format!(
                        "source tree holds more than {MAX_DISCOVERED_MODULES} modules at `{}`",
                        dir.display()
                    ),
                });
            }
            result.push(m);
        }
    }

    result.sort();
    Ok(result)
}

/// Map a `.ipe` file path to a [`DiscoveredModule`].
///
/// `Ok(None)` when the path is no module path at all (an artefact the walk
/// skips), per [`module_path_shape`].
///
/// # Errors
/// [`CliError::DeviceNamedModule`] when the path is well formed but a
/// segment is a Windows reserved device name.
fn file_to_module(src_root: &Path, path: &Path) -> Result<Option<DiscoveredModule>, CliError> {
    let Ok(rel) = path.strip_prefix(src_root) else {
        return Ok(None);
    };
    let without_ext = rel.with_extension("");
    let Some(segments) = without_ext
        .components()
        .map(|component| component.as_os_str().to_str())
        .collect::<Option<Vec<&str>>>()
    else {
        return Ok(None);
    };
    match module_path_shape(&segments) {
        ModulePathShape::NotModule => Ok(None),
        ModulePathShape::DeviceNamed(segment) => Err(CliError::DeviceNamedModule {
            path: path.to_path_buf(),
            segment: segment.to_owned(),
        }),
        ModulePathShape::Module => Ok(Some(DiscoveredModule::user(
            path.to_path_buf(),
            segments.iter().copied().map(str::to_owned).collect(),
        ))),
    }
}

/// The `module path -> (source file, source text)` map a package's modules read into.
pub type ModuleSources = BTreeMap<Vec<String>, (PathBuf, String)>;

/// One bounded read of a package directory: what a verdict judges and the digest that pins it.
///
/// The manifest, the lockfile, every module's source and the tree digest all come
/// from a single walk, so a verdict over a snapshot and the digest the package
/// ships under describe the same bytes, never two reads of one path. The walk is
/// held to the package-source ceilings; a symlink, a special file or a name that
/// is not UTF-8 refuses it. Fields are private: a snapshot is minted only by
/// [`PackageSnapshot::capture`].
pub struct PackageSnapshot {
    manifest: ProjectManifest,
    lock: crate::lockfile::Lockfile,
    modules: Vec<DiscoveredModule>,
    sources: ModuleSources,
    /// The kept `tests/` files of the same walk, decoded only by [`Self::test_modules`].
    test_files: BTreeMap<String, crate::cache::KeptFile>,
    tree: crate::cache::TreeDigest,
}

impl PackageSnapshot {
    /// Capture the package directory `root` in one walk under the package-source ceilings.
    ///
    /// # Errors
    /// [`CliError::Io`] when the tree cannot be walked, `package.ipe` is absent, a
    /// kept file is not UTF-8, or the source root lies in a hidden directory the
    /// tree digest does not cover; [`CliError::LocalLimitExceeded`] past a tree
    /// ceiling or on a refused entry; [`CliError::FileTooLarge`] for a manifest,
    /// lockfile or module past its read cap; [`CliError::SourceRefused`] when
    /// `package.ipe` or `ipe.lock` is a directory; [`CliError::DeviceNamedModule`]
    /// for a module path with a device-named segment; and every refusal of the
    /// manifest and lockfile readers for malformed text.
    pub fn capture(root: &Path) -> Result<Self, CliError> {
        Self::capture_within(root, crate::remote_ingest::PACKAGE_SOURCE.tree())
    }

    /// [`PackageSnapshot::capture`] under an explicit tree ceiling.
    ///
    /// # Errors
    /// As [`PackageSnapshot::capture`].
    pub fn capture_within(
        root: &Path,
        ceiling: &crate::remote_ingest::TreeCeiling,
    ) -> Result<Self, CliError> {
        let held = ipe_fs_open::HeldDir::open_root(root).map_err(|refusal| CliError::Io {
            role: crate::PathRole::Project,
            path: root.to_path_buf(),
            source: refusal.into_io(),
        })?;
        Self::capture_from(&held, root, ceiling, crate::cache::HiddenPolicy::Snapshot)
    }

    /// [`PackageSnapshot::capture_within`] from the already-held package root
    /// `held`, shown as `root` in an error, walked under `policy`.
    ///
    /// The walk reaches every kept byte from the handle, so a caller that opened
    /// the package one component at a time captures exactly the directory it
    /// holds. The source-root check and the manifest's own path judgements still
    /// read `root` as a location.
    ///
    /// # Errors
    /// As [`PackageSnapshot::capture`].
    pub fn capture_from(
        held: &ipe_fs_open::HeldDir,
        root: &Path,
        ceiling: &crate::remote_ingest::TreeCeiling,
        policy: crate::cache::HiddenPolicy,
    ) -> Result<Self, CliError> {
        use crate::io_bounded::{MANIFEST_READ_CAP, SMALL_FILE_READ_CAP};
        use crate::lockfile::LOCKFILE_NAME;
        use crate::package_manifest::PACKAGE_IPE;

        let manifest_path = root.join(PACKAGE_IPE);
        let lock_path = root.join(LOCKFILE_NAME);
        let mut capture =
            crate::cache::capture_tree_from(held, root, ceiling, policy, snapshot_keep_cap)?;
        // The walk lists files, so a directory in a file's place would read as absent.
        for name in [PACKAGE_IPE, LOCKFILE_NAME] {
            if capture.has_dir(name) {
                return Err(crate::io_bounded::source_refused(
                    crate::PathRole::Project,
                    &root.join(name),
                    crate::io_bounded::SourceRefusal::NotRegularFile,
                ));
            }
        }

        let manifest_text = capture
            .take(PACKAGE_IPE)
            .map(|file| {
                kept_text(
                    crate::PathRole::Project,
                    file,
                    &manifest_path,
                    MANIFEST_READ_CAP,
                )
            })
            .transpose()?
            .ok_or_else(|| CliError::Io {
                role: crate::PathRole::Project,
                path: manifest_path.clone(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            })?;
        let (manifest, spelled_src_root) =
            crate::package_manifest::parse_package_manifest_source(&manifest_text, &manifest_path)?;
        let lock = capture
            .take(LOCKFILE_NAME)
            .map(|file| {
                kept_text(
                    crate::PathRole::Project,
                    file,
                    &lock_path,
                    SMALL_FILE_READ_CAP,
                )
            })
            .transpose()?
            .map_or_else(
                || Ok(crate::lockfile::Lockfile::default()),
                |text| crate::lockfile::Lockfile::from_text(&text),
            )?;

        let prefix = src_root_prefix(root, &spelled_src_root, &manifest.src_root, &capture)?;
        let (tree, kept) = capture.into_parts();
        let test_files = kept
            .iter()
            .filter(|(rel, _)| {
                strip_src_prefix(rel, &[crate::project_root::TESTS_DIR.to_owned()]).is_some()
            })
            .map(|(rel, file)| (rel.clone(), file.clone()))
            .collect();
        let (modules, sources) = snapshot_modules(&manifest.src_root, &prefix, kept)?;
        Ok(Self {
            manifest,
            lock,
            modules,
            sources,
            test_files,
            tree,
        })
    }

    /// The parsed `package.ipe`.
    ///
    /// Its fields are parsed from the captured bytes, but its paths (`root`,
    /// `src_root`, `icon`) are locations: a file read through one is a fresh
    /// read, not the captured value. Module text comes from
    /// [`PackageSnapshot::sources`]; `icon` names a file no digest pins.
    #[must_use]
    pub const fn manifest(&self) -> &ProjectManifest {
        &self.manifest
    }

    /// The parsed `ipe.lock`; empty when the package has none.
    #[must_use]
    pub const fn lock(&self) -> &crate::lockfile::Lockfile {
        &self.lock
    }

    /// The modules the walk found under the source root, sorted.
    #[must_use]
    pub const fn modules(&self) -> &[DiscoveredModule] {
        self.modules.as_slice()
    }

    /// Every module's source text, keyed by module path.
    #[must_use]
    pub const fn sources(&self) -> &ModuleSources {
        &self.sources
    }

    /// The modules under `tests/`, sorted, with their source text, from the same walk.
    ///
    /// # Errors
    /// The refusals [`PackageSnapshot::capture`] gives a source module, applied
    /// to the `tests/` files.
    pub fn test_modules(&self) -> Result<(Vec<DiscoveredModule>, ModuleSources), CliError> {
        let dir = crate::project_root::TESTS_DIR;
        snapshot_modules(
            &self.manifest.root.join(dir),
            &[dir.to_owned()],
            self.test_files.clone(),
        )
    }

    /// The digest of the walked tree: the one the kept bytes were hashed under.
    #[must_use]
    pub const fn tree(&self) -> &crate::cache::TreeDigest {
        &self.tree
    }
}

/// The byte cap the walk keeps the file at tree-relative `rel` under, or `None` for a file it only hashes.
///
/// The manifest, the lockfile and every `.ipe` file whose name is a module
/// segment are kept; the source root is known only once the manifest is parsed,
/// so which of those files are modules is decided afterwards.
fn snapshot_keep_cap(rel: &str) -> Option<u64> {
    use crate::io_bounded::{MANIFEST_READ_CAP, SMALL_FILE_READ_CAP, SOURCE_READ_CAP};
    if rel == crate::package_manifest::PACKAGE_IPE {
        Some(MANIFEST_READ_CAP)
    } else if rel == crate::lockfile::LOCKFILE_NAME {
        Some(SMALL_FILE_READ_CAP)
    } else {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        name.strip_suffix(".ipe")
            .is_some_and(is_well_formed_segment)
            .then_some(SOURCE_READ_CAP)
    }
}

/// The UTF-8 text of a kept file, refused past its read cap.
fn kept_text(
    role: crate::PathRole,
    file: crate::cache::KeptFile,
    path: &Path,
    cap: u64,
) -> Result<String, CliError> {
    let too_large = |max| CliError::FileTooLarge {
        path: path.to_path_buf(),
        max,
    };
    match file {
        crate::cache::KeptFile::Oversize { cap: kept_cap } => Err(too_large(kept_cap)),
        crate::cache::KeptFile::Bytes(bytes) => {
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > cap {
                return Err(too_large(cap));
            }
            String::from_utf8(bytes).map_err(|e| {
                CliError::io(
                    role,
                    path,
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e),
                )
            })
        }
    }
}

/// An `InvalidInput` I/O refusal at `path`.
fn snapshot_invalid(path: &Path, reason: &'static str) -> CliError {
    CliError::Io {
        role: crate::PathRole::Project,
        path: path.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, reason),
    }
}

/// The directory segments of the source root the manifest `spelled`, located in the captured tree.
///
/// The segments come from the manifest's spelling, never from a live lookup,
/// and the walk must have met them as one visible directory: the walk refuses a
/// link, so every level it met is a real directory and the modules read from the
/// capture are those of the spelled one. A source root in a hidden directory is
/// refused: the walk collects nothing under a hidden directory, so modules there
/// would be read by no walk and pinned by no hash. The live `src_root` the manifest
/// parse resolved must name the same directory, or the tree changed while it was
/// read.
fn src_root_prefix(
    root: &Path,
    spelled: &str,
    src_root: &Path,
    capture: &crate::cache::TreeCapture,
) -> Result<Vec<String>, CliError> {
    use crate::contained_path::PathEscape;
    let escape = |reason| CliError::PathEscape {
        raw: spelled.to_owned(),
        reason,
    };
    let mut prefix = Vec::new();
    for component in Path::new(spelled).components() {
        let name = match component {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(name) => name,
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(escape(PathEscape::Absolute));
            }
            std::path::Component::ParentDir => return Err(escape(PathEscape::ParentTraversal)),
        };
        let Some(name) = name.to_str() else {
            return Err(snapshot_invalid(
                src_root,
                "the source root's path is not valid UTF-8",
            ));
        };
        if name.starts_with('.') {
            return Err(snapshot_invalid(
                src_root,
                "the source root lies in a hidden directory the tree digest does not cover",
            ));
        }
        prefix.push(name.to_owned());
    }
    if !prefix.is_empty() && !capture.has_dir(&prefix.join("/")) {
        return Err(snapshot_invalid(
            src_root,
            "the source root is not a directory the package walk met",
        ));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|source| CliError::io(crate::PathRole::Project, root, source))?;
    let walked = prefix
        .iter()
        .fold(canon_root, |path, segment| path.join(segment));
    if walked != src_root {
        return Err(snapshot_invalid(
            src_root,
            "the source root changed while the package was read",
        ));
    }
    Ok(prefix)
}

/// `rel` with the leading `prefix` segments removed, or `None` when it is not under them.
fn strip_src_prefix<'r>(rel: &'r str, prefix: &[String]) -> Option<&'r str> {
    let mut rest = rel;
    for segment in prefix {
        rest = rest.strip_prefix(segment.as_str())?.strip_prefix('/')?;
    }
    Some(rest)
}

/// The modules among the walk's kept `.ipe` files, under the same path rule [`discover_modules`] applies.
fn snapshot_modules(
    src_root: &Path,
    prefix: &[String],
    kept: BTreeMap<String, crate::cache::KeptFile>,
) -> Result<(Vec<DiscoveredModule>, ModuleSources), CliError> {
    let mut modules = Vec::new();
    let mut sources = ModuleSources::new();
    for (rel, file) in kept {
        let Some(in_src) = strip_src_prefix(&rel, prefix) else {
            continue;
        };
        let Some(stem) = in_src.strip_suffix(".ipe") else {
            continue;
        };
        let segments: Vec<&str> = stem.split('/').collect();
        // One join per segment, so the path carries the platform's separator as discovery's does.
        let path = in_src
            .split('/')
            .fold(src_root.to_path_buf(), |path, segment| path.join(segment));
        match module_path_shape(&segments) {
            ModulePathShape::NotModule => continue,
            ModulePathShape::DeviceNamed(segment) => {
                return Err(CliError::DeviceNamedModule {
                    path,
                    segment: segment.to_owned(),
                });
            }
            ModulePathShape::Module => {}
        }
        let text = kept_text(
            crate::PathRole::Module,
            file,
            &path,
            crate::io_bounded::SOURCE_READ_CAP,
        )?;
        let module_path: Vec<String> = segments.iter().copied().map(str::to_owned).collect();
        sources.insert(module_path.clone(), (path.clone(), text));
        modules.push(DiscoveredModule::user(path, module_path));
    }
    modules.sort();
    Ok((modules, sources))
}

/// What a candidate module path is, the one rule package discovery and loose-file imports share.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ModulePathShape<'s> {
    /// Non-empty, and every segment is a module segment.
    Module,
    /// Empty, or some segment is not well formed: no user module at all.
    NotModule,
    /// Every segment is well formed, but this one is a Windows reserved device name.
    DeviceNamed(&'s str),
}

/// Classify `segments` as a module path.
///
/// Well-formedness is decided over every segment before any device name,
/// so a path that is no module at all (`Aux/notes`) is never refused for a
/// device-named segment.
pub(crate) fn module_path_shape<S: AsRef<str>>(segments: &[S]) -> ModulePathShape<'_> {
    if segments.is_empty()
        || !segments
            .iter()
            .all(|segment| is_well_formed_segment(segment.as_ref()))
    {
        return ModulePathShape::NotModule;
    }
    segments
        .iter()
        .map(AsRef::<str>::as_ref)
        .find(|segment| is_windows_device_name(segment))
        .map_or(ModulePathShape::Module, ModulePathShape::DeviceNamed)
}

/// Whether `s` is a legal Ipê module path segment.
///
/// It must be well formed ([`is_well_formed_segment`]) and not a Windows
/// reserved device name: a segment names a file or directory, and the same
/// source tree must map to the same module set on every platform.
pub(crate) fn is_module_segment(s: &str) -> bool {
    is_well_formed_segment(s) && !is_windows_device_name(s)
}

/// Whether `s` starts with an ASCII uppercase letter and holds only ASCII alphanumerics and `_`.
fn is_well_formed_segment(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_uppercase() => chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
        _ => false,
    }
}

/// Whether `name` is a Windows reserved device name, with or without extension.
///
/// Windows resolves `CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9` and
/// `LPT0`–`LPT9` to devices case-insensitively and regardless of any
/// extension, so `con.ipe` opens the console rather than a file.
fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split_once('.').map_or(name, |(stem, _)| stem);
    let upper = stem.to_ascii_uppercase();
    match upper.as_bytes() {
        b"CON" | b"PRN" | b"AUX" | b"NUL" => true,
        [b'C', b'O', b'M', digit] | [b'L', b'P', b'T', digit] => digit.is_ascii_digit(),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Import graph + topological sort
// ---------------------------------------------------------------------------

/// Build a dependency-first topological order of `modules`, given a function
/// `imports_of(module_path) -> Vec<Vec<String>>` that returns the modules each
/// source module imports.
///
/// Only modules whose path appears in the module set are followed; stdlib /
/// kernel imports (e.g. `List`, `String`) are silently ignored.
///
/// Returns the modules in dep-first order (i.e. a module's deps come before
/// it in the returned slice). The entry module (`["Main"]`) is always last.
///
/// Delegates to [`ipe_db::topological_order_paths`] — the single topo-sort
/// algorithm, shared with the memoized `ipe_db::topo_order` query so the
/// two orders can never drift.
///
/// # Errors
/// Returns [`CycleError`] when an import cycle is detected.
pub fn topological_order<F>(
    modules: &[DiscoveredModule],
    entry_path: &[String],
    imports_of: F,
) -> Result<Vec<DiscoveredModule>, CycleError>
where
    F: Fn(&[String]) -> Vec<Vec<String>>,
{
    let paths: Vec<Vec<String>> = modules.iter().map(|m| m.module_path.clone()).collect();
    let order = ipe_db::topological_order_paths(&paths, entry_path, imports_of)?;

    // Map each ordered path back to its DiscoveredModule (last claimant wins
    // on a duplicate module path, matching the pre-delegation collect()).
    let mut module_map: BTreeMap<&[String], &DiscoveredModule> = BTreeMap::new();
    for m in modules {
        module_map.insert(m.module_path.as_slice(), m);
    }
    Ok(order
        .iter()
        .filter_map(|p| module_map.get(p.as_slice()).map(|&m| m.clone()))
        .collect())
}

// ---------------------------------------------------------------------------
// Compiled-source stdlib injection
// ---------------------------------------------------------------------------

/// Transitively inject every compiled-source stdlib module the graph imports.
///
/// For each compiled-source module (`Ipe.Palette`, later `Ipe.Css` /
/// `Ipe.Error`) reachable from the current `sources`, seed a synthetic
/// source entry + [`DiscoveredModule`] so the EXISTING topo → dep-first
/// canonicalise → link path handles it unchanged.
///
/// Returns [`embedded_stdlib_modules`] of the resulting `discovered` — the
/// driver's record of which modules are trusted `EmbeddedStdlib` source,
/// derived from the provenance records rather than kept beside them. A record
/// is minted ONLY when a NEW synthetic entry is inserted; if `sources` already
/// holds the key (a user file squatting on `Ipe.Palette`, or an earlier
/// injection), injection is skipped and the path is NOT tagged trusted. So a
/// hostile `src/Std/Palette.ipe` is canonicalised as `ModuleOrigin::User` and
/// stays IPE-N0025-rejected.
///
/// Efficiency (design §7): the worklist is seeded only from imports that match a
/// compiled-source module, so a build that imports none does zero work.
pub fn inject_compiled_std_closure(
    sources: &mut BTreeMap<Vec<String>, (PathBuf, String)>,
    discovered: &mut Vec<DiscoveredModule>,
) -> BTreeSet<Vec<String>> {
    // One shared closure + squat-guard lives in `ipe_stdlib` (the SSOT both the
    // native and wasm frontends call); the native driver records a
    // `DiscoveredModule` per injected node via the callback and derives the
    // trusted set from those records.
    ipe_stdlib::inject_compiled_std_closure(
        sources,
        extract_imports_from_source,
        |module_path, synth_path| {
            discovered.push(DiscoveredModule::embedded_stdlib(
                synth_path.to_path_buf(),
                module_path.to_vec(),
            ));
        },
    );
    embedded_stdlib_modules(discovered)
}

/// The module paths trusted as embedded stdlib source.
///
/// A path is trusted only when some record for it has
/// [`ModuleProvenance::EmbeddedStdlib`] AND no record claims it as
/// [`ModuleProvenance::User`] or [`ModuleProvenance::Dependency`]: such a
/// claimant on the same path fails closed to untrusted, so a squat never
/// inherits the stdlib's reserved-namespace exemption.
#[must_use]
pub fn embedded_stdlib_modules(discovered: &[DiscoveredModule]) -> BTreeSet<Vec<String>> {
    let user_claimed: BTreeSet<&[String]> = discovered
        .iter()
        .filter(|m| match m.provenance {
            ModuleProvenance::User(_) | ModuleProvenance::Dependency => true,
            ModuleProvenance::EmbeddedStdlib => false,
        })
        .map(DiscoveredModule::module_path)
        .collect();
    discovered
        .iter()
        .filter(|m| m.provenance == ModuleProvenance::EmbeddedStdlib)
        .filter(|m| !user_claimed.contains(m.module_path()))
        .map(|m| m.module_path.clone())
        .collect()
}

// ---------------------------------------------------------------------------
// Import extraction from source text (pre-parse)
// ---------------------------------------------------------------------------

/// Extract the module paths named by `import` declarations from raw Ipê source
/// text, without a full parse.
///
/// This is a token-level scan (real lexer — its edge set is a
/// superset-or-equal of the AST's import edges, so the IPE-N0021 cycle gate
/// cannot be bypassed by lexer-legal-but-unusual spelling such as
/// `import\tB`) used by the topo-sort driver to build the import graph
/// before any canonicalisation runs. It recognises:
///
/// ```ipe
/// import Lib.Utils
/// import Lib.Utils as U
/// import Lib.Utils exposing (..)
/// import Lib.Utils exposing (foo, Bar)
/// ```
///
/// Kernel / stdlib imports (`import String`, `import List.Extra`) whose first
/// segment is lowercase or does not correspond to a discovered local module are
/// harmlessly included in the returned set — the topo-sort driver filters them
/// against the `module_set`.
///
/// The single implementation lives in [`ipe_db`] (it also backs the memoized
/// `ipe_db::imports` query the topo sort consumes) — re-exported here so the
/// scan used for stdlib-closure injection and the scan used for topo ordering
/// can never drift apart.
pub use ipe_db::extract_imports_from_source;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_id_refuses_empty_and_one_label() {
        assert_eq!(BundleId::parse(""), Err(BundleIdRefusal::Empty));
        assert_eq!(BundleId::parse("myapp"), Err(BundleIdRefusal::OneLabel));
    }

    #[test]
    fn bundle_id_refuses_quote_and_newline_bytes() {
        assert_eq!(
            BundleId::parse("com.ex\"ample.app"),
            Err(BundleIdRefusal::Byte { byte: b'"' })
        );
        for text in ["com.example.app\n", "com.exa\nmple.app"] {
            assert_eq!(
                BundleId::parse(text),
                Err(BundleIdRefusal::Byte { byte: b'\n' }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn bundle_id_refuses_empty_labels_and_leading_digits() {
        for text in ["com..example", ".com.example", "com.example."] {
            assert_eq!(
                BundleId::parse(text),
                Err(BundleIdRefusal::EmptyLabel),
                "{text:?}"
            );
        }
        for text in ["com.1example.app", "1com.example"] {
            assert_eq!(
                BundleId::parse(text),
                Err(BundleIdRefusal::LabelStartsWithDigit),
                "{text:?}"
            );
        }
    }

    /// A grammar-valid id of exactly `len` bytes (`len >= 3`).
    fn bundle_id_of_len(len: usize) -> String {
        format!("a.{}", "b".repeat(len.saturating_sub(2)))
    }

    #[test]
    fn bundle_id_length_ceiling_is_exact() {
        let at_ceiling = bundle_id_of_len(MAX_BUNDLE_ID_LEN);
        assert_eq!(at_ceiling.len(), MAX_BUNDLE_ID_LEN);
        assert_eq!(
            BundleId::parse(&at_ceiling).map(|id| id.as_str().len()),
            Ok(MAX_BUNDLE_ID_LEN),
            "the last legal length is accepted"
        );
        let past = bundle_id_of_len(MAX_BUNDLE_ID_LEN + 1);
        assert_eq!(
            BundleId::parse(&past),
            Err(BundleIdRefusal::TooLong {
                len: MAX_BUNDLE_ID_LEN + 1
            })
        );
    }

    #[test]
    fn bundle_id_refuses_non_ascii_by_its_first_byte() {
        assert_eq!(
            BundleId::parse("com.ex\u{e4}mple.app"),
            Err(BundleIdRefusal::Byte { byte: 0xC3 })
        );
        assert_eq!(
            BundleId::parse("com\u{ff0e}example"),
            Err(BundleIdRefusal::Byte { byte: 0xEF })
        );
    }

    /// Inputs each refused for one byte, paired with the label around it.
    const HOSTILE_BYTE_IDS: &[(&str, u8, &str)] = &[
        ("com.my-app.x", b'-', "my-app"),
        ("com.my_app.x", b'_', "my_app"),
        ("com.e$x.app", b'$', "e$x"),
        ("com.e\\x.app", b'\\', "e\\x"),
        ("com.e x.app", b' ', "e x"),
        ("com.e\0x.app", b'\0', "e\0x"),
        ("com.e<x.app", b'<', "e<x"),
    ];

    #[test]
    fn bundle_id_refuses_hostile_bytes() {
        for (text, byte, _) in HOSTILE_BYTE_IDS {
            assert_eq!(
                BundleId::parse(text),
                Err(BundleIdRefusal::Byte { byte: *byte }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn bundle_id_refusal_text_never_echoes_the_input() {
        for (text, byte, label) in HOSTILE_BYTE_IDS {
            let shown =
                crate::package_manifest::bundle_id_refusal(&BundleIdRefusal::Byte { byte: *byte });
            assert!(
                !shown.contains(text) && !shown.contains(label),
                "the refusal for {text:?} echoes it: {shown}"
            );
        }
    }

    #[test]
    fn bundle_id_refuses_java_reserved_labels() {
        for (text, word) in [
            ("com.example.class", "class"),
            ("com.true.app", "true"),
            ("int.example", "int"),
        ] {
            assert_eq!(
                BundleId::parse(text),
                Err(BundleIdRefusal::ReservedWord { word }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn bundle_id_refuses_the_java_platform_first_label() {
        for text in ["java.example", "java.example.app"] {
            assert_eq!(
                BundleId::parse(text),
                Err(BundleIdRefusal::JavaPlatformPackage),
                "{text:?}"
            );
        }
        for text in [
            "Java.example",
            "com.java.app",
            "javax.example",
            "io.acme.java",
        ] {
            assert_eq!(
                BundleId::parse(text).map(|id| id.as_str().to_owned()),
                Ok(text.to_owned()),
                "only a first label `java` is the platform namespace: {text:?}"
            );
        }
    }

    #[test]
    fn derived_bundle_id_re_parses_over_every_reserved_word_and_byte() {
        let long_digits = "9".repeat(300);
        let long_letters = "a".repeat(300);
        let mut names: Vec<String> = Vec::new();
        for word in JAVA_RESERVED_WORDS {
            names.push((*word).to_owned());
            names.push(word.to_ascii_uppercase());
            names.push(format!("9{word}"));
        }
        names.push(JAVA_PLATFORM_LABEL.to_owned());
        names.extend((0u8..=0x7F).map(|byte| char::from(byte).to_string()));
        names.extend(['\u{e4}', '\u{130}', '\u{ff0e}', '\u{212a}'].map(String::from));
        for len in 0..=long_digits.len() {
            names.extend(
                [long_digits.get(..len), long_letters.get(..len)]
                    .into_iter()
                    .flatten()
                    .map(str::to_owned),
            );
        }
        for name in &names {
            let derived = BundleId::derived(name);
            assert_eq!(
                BundleId::parse(derived.as_str()),
                Ok(derived.clone()),
                "the derived id of {name:?} re-parses"
            );
        }
    }

    #[test]
    fn bundle_id_accepts_uppercase_interior_digits_and_cased_reserved_words() {
        for text in ["Io.Acme.MyApp2", "io.acme.Class", BUNDLE_ID_EXAMPLE] {
            assert_eq!(
                BundleId::parse(text).map(|id| id.as_str().to_owned()),
                Ok(text.to_owned()),
                "{text:?}"
            );
        }
    }

    #[test]
    fn bundle_id_refuses_store_reserved_prefixes() {
        for (text, prefix) in [
            ("com.apple.x", ReservedPrefix::ComApple),
            ("com.apple", ReservedPrefix::ComApple),
            ("com.android.foo", ReservedPrefix::ComAndroid),
            ("android.foo", ReservedPrefix::Android),
            ("com.example.app", ReservedPrefix::ComExample),
        ] {
            assert_eq!(
                BundleId::parse(text),
                Err(BundleIdRefusal::StoreReserved { prefix }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn bundle_id_refuses_store_reserved_prefixes_in_any_case() {
        for (text, prefix) in [
            ("COM.APPLE.x", ReservedPrefix::ComApple),
            ("Com.Apple.App", ReservedPrefix::ComApple),
            ("com.ApPle.x", ReservedPrefix::ComApple),
            ("Android.foo", ReservedPrefix::Android),
            ("Com.Example.app", ReservedPrefix::ComExample),
        ] {
            assert_eq!(
                BundleId::parse(text),
                Err(BundleIdRefusal::StoreReserved { prefix }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn bundle_id_store_prefix_matches_whole_labels_only() {
        for text in [
            "com.applesauce.x",
            "com.examples.app",
            "androidx.foo",
            "org.android.x",
            "io.apple.x",
            "com.acme.android",
        ] {
            assert_eq!(
                BundleId::parse(text).map(|id| id.as_str().to_owned()),
                Ok(text.to_owned()),
                "a reserved label elsewhere or as a longer label is not the prefix: {text:?}"
            );
        }
    }

    #[test]
    fn bundle_id_earlier_refusals_precede_the_store_prefix() {
        assert_eq!(
            BundleId::parse("com.\u{e4}pple.x"),
            Err(BundleIdRefusal::Byte { byte: 0xC3 })
        );
        assert_eq!(
            BundleId::parse("com.app\u{17f}e.x"),
            Err(BundleIdRefusal::Byte { byte: 0xC5 })
        );
        assert_eq!(
            BundleId::parse("com.apple.class"),
            Err(BundleIdRefusal::ReservedWord { word: "class" })
        );
        assert_eq!(
            BundleId::parse("java.apple"),
            Err(BundleIdRefusal::JavaPlatformPackage)
        );
    }

    #[test]
    fn bundle_id_refuses_every_reserved_prefix_row() {
        for row in ReservedPrefix::ALL {
            let witness = match row {
                ReservedPrefix::ComApple
                | ReservedPrefix::ComAndroid
                | ReservedPrefix::Android
                | ReservedPrefix::ComExample => row.spelled(),
            };
            let shouted = format!("{}.x", witness.to_ascii_uppercase());
            for text in [witness, shouted.as_str()] {
                let expected = if text.contains('.') {
                    Err(BundleIdRefusal::StoreReserved { prefix: row })
                } else {
                    Err(BundleIdRefusal::OneLabel)
                };
                assert_eq!(BundleId::parse(text), expected, "{text:?}");
            }
        }
    }

    #[test]
    fn bundle_id_example_parses() {
        assert_eq!(
            BundleId::parse(BUNDLE_ID_EXAMPLE).map(|id| id.as_str().to_owned()),
            Ok(BUNDLE_ID_EXAMPLE.to_owned())
        );
    }

    #[test]
    fn derived_bundle_ids_sit_under_no_reserved_prefix() {
        assert_eq!(reserved_prefix(DERIVED_PREFIX), None);
        for name in [
            "",
            "My Cool App!",
            "9lives",
            "class",
            "apple",
            "android",
            "example",
        ] {
            let derived = BundleId::derived(name);
            assert_eq!(reserved_prefix(derived.as_str()), None, "{name:?}");
        }
    }

    #[test]
    fn derived_bundle_id_always_re_parses() {
        let long = "x".repeat(300);
        for name in [
            "",
            "My Cool App!",
            "9lives",
            "class",
            "app",
            "\u{c4}\u{d6}\u{dc}",
            "a-b_c",
            long.as_str(),
            "\"<x>${}",
            "../..",
            "IF",
        ] {
            let derived = BundleId::derived(name);
            assert_eq!(
                BundleId::parse(derived.as_str()),
                Ok(derived.clone()),
                "the derived id of {name:?} re-parses"
            );
        }
    }

    #[test]
    fn derived_bundle_id_shapes() {
        for (name, expected) in [
            ("My Cool App!", "com.ipe.mycoolapp"),
            ("", "com.ipe.app"),
            ("9lives", "com.ipe.app9lives"),
            ("class", "com.ipe.appclass"),
            ("IF", "com.ipe.appif"),
        ] {
            assert_eq!(BundleId::derived(name).as_str(), expected, "{name:?}");
        }
        assert_eq!(
            BundleId::derived(&"x".repeat(300)).as_str().len(),
            MAX_BUNDLE_ID_LEN
        );
    }

    #[test]
    fn absent_orientation_is_free_rotation() {
        assert_eq!(ScreenOrientation::default(), ScreenOrientation::Any);
        assert_eq!(MobileDelivery::default().bundle_id, None);
    }

    #[test]
    fn fcm_identifier_debug_never_prints_the_text() {
        let key = "AIzaSyKeyMaterial_1";
        let ids = FcmIdentifiers {
            project_id: FcmProjectId::parse("proj-one").expect("a valid project id"),
            application_id: FcmApplicationId::parse("1:23:android:ab")
                .expect("a valid application id"),
            api_key: FcmApiKey::parse(key).expect("a valid api key"),
            sender_id: FcmSenderId::parse("12345").expect("a valid sender id"),
        };
        let dump = format!("{ids:?}");
        for text in [key, "proj-one", "1:23:android:ab", "12345"] {
            assert!(!dump.contains(text), "`{text}` leaked into `{dump}`");
        }
        assert!(dump.contains("FcmApiKey(..)"), "{dump}");
        assert_eq!(ids.api_key.as_str(), key);
    }

    #[test]
    fn is_module_segment_rules() {
        assert!(is_module_segment("Main"));
        assert!(is_module_segment("Lib"));
        assert!(is_module_segment("Utils2"));
        assert!(is_module_segment("My_Module"));
        assert!(!is_module_segment("main"));
        assert!(!is_module_segment("123"));
        assert!(!is_module_segment(""));
        assert!(!is_module_segment("_Foo"));
    }

    fn module(segments: &[&str]) -> Vec<String> {
        segments.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_entry_accepts_a_root_and_a_nested_module_file() {
        assert_eq!(parse_entry("Main.ipe"), Ok(module(&["Main"])));
        assert_eq!(parse_entry("Cli/Main.ipe"), Ok(module(&["Cli", "Main"])));
    }

    #[test]
    fn parse_entry_refuses_an_empty_string() {
        assert_eq!(parse_entry(""), Err(EntryRefusal::Empty));
    }

    #[test]
    fn parse_entry_refuses_every_empty_segment() {
        for raw in [
            "/Main.ipe",
            "Cli//Main.ipe",
            "Cli/Main.ipe/",
            "//host/Main.ipe",
        ] {
            assert_eq!(parse_entry(raw), Err(EntryRefusal::EmptySegment), "{raw}");
        }
    }

    #[test]
    fn parse_entry_refuses_a_dot_segment() {
        for raw in [
            "Cli/./Main.ipe",
            "./Main.ipe",
            "../Main.ipe",
            "Cli/../Main.ipe",
        ] {
            assert_eq!(parse_entry(raw), Err(EntryRefusal::DotSegment), "{raw}");
        }
    }

    #[test]
    fn parse_entry_refuses_a_backslash() {
        for raw in ["Cli\\Main.ipe", "\\\\host\\share\\Main.ipe"] {
            assert_eq!(parse_entry(raw), Err(EntryRefusal::Backslash), "{raw}");
        }
    }

    #[test]
    fn parse_entry_refuses_a_drive_prefix() {
        for raw in ["C:Main.ipe", "c:/Main.ipe"] {
            assert_eq!(parse_entry(raw), Err(EntryRefusal::DrivePrefix), "{raw}");
        }
    }

    #[test]
    fn parse_entry_refuses_any_extension_but_ipe() {
        for raw in [
            "Main.rs",
            "Main.txt",
            "Main",
            "Main.IPE",
            "Cli/Main.ipe.bak",
        ] {
            assert_eq!(parse_entry(raw), Err(EntryRefusal::Extension), "{raw}");
        }
    }

    #[test]
    fn parse_entry_refuses_a_non_module_segment() {
        for (raw, segment) in [
            ("lower/App.ipe", "lower"),
            ("Cli/main.ipe", "main"),
            (".ipe", ""),
            ("Main.ipe.ipe", "Main.ipe"),
            ("Con.ipe", "Con"),
            ("Cli/My Mod.ipe", "My Mod"),
        ] {
            assert_eq!(
                parse_entry(raw),
                Err(EntryRefusal::NotModuleSegment {
                    segment: segment.to_owned()
                }),
                "{raw}"
            );
        }
    }

    #[test]
    fn a_refused_entry_names_the_entry_escaped() {
        let err = CliError::manifest_entry_refused("Cli/\u{1b}[31m.ipe", &EntryRefusal::Extension);
        let rendered = err.to_string();
        assert!(
            rendered.contains("\"Cli/\\u{1b}[31m.ipe\"") && !rendered.contains('\u{1b}'),
            "the entry renders escaped, never raw: {rendered}"
        );
    }

    #[test]
    fn each_entry_refusal_renders_its_own_teaching_message() {
        let cases = [
            (EntryRefusal::Empty, "names no module"),
            (EntryRefusal::EmptySegment, "empty path segment"),
            (EntryRefusal::DotSegment, "`..` path segment"),
            (EntryRefusal::Backslash, "contains a backslash"),
            (EntryRefusal::DrivePrefix, "drive prefix"),
            (EntryRefusal::Extension, "does not end in `.ipe`"),
            (
                EntryRefusal::NotModuleSegment {
                    segment: "lower".to_owned(),
                },
                "segment \"lower\" that is not a valid module name",
            ),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (refusal, phrase) in cases {
            let rendered = CliError::manifest_entry_refused("X", &refusal).to_string();
            assert!(
                rendered.contains(phrase),
                "{refusal:?} must say {phrase:?}: {rendered}"
            );
            assert!(
                seen.insert(rendered),
                "{refusal:?} shares another refusal's message"
            );
        }
    }

    #[test]
    fn windows_device_names_are_not_module_segments() {
        for name in ["CON", "Con", "PRN", "Prn", "AUX", "Aux", "NUL", "Nul"] {
            assert!(!is_module_segment(name), "{name} names a device");
        }
        for n in 0..=9 {
            for prefix in ["COM", "Com", "LPT", "Lpt"] {
                let name = format!("{prefix}{n}");
                assert!(!is_module_segment(&name), "{name} names a device");
            }
        }
    }

    #[test]
    fn windows_device_names_match_any_case_and_extension() {
        for name in [
            "con",
            "CON.ipe",
            "nul.txt",
            "Aux.tar.gz",
            "prn",
            "com1.ipe",
            "LPT9.x",
            "lpt5",
            "com0",
            "LPT0.ipe",
        ] {
            assert!(is_windows_device_name(name), "{name} names a device");
        }
    }

    #[test]
    fn device_name_near_misses_are_module_segments() {
        for name in [
            "CONSOLE",
            "Console",
            "Conn",
            "Nulls",
            "Auxiliary",
            "Printer",
            "COM",
            "COM10",
            "LPT",
            "LPT10",
            "Com1x",
        ] {
            assert!(is_module_segment(name), "{name} is an ordinary segment");
        }
    }

    /// An empty source root unique to this test process.
    #[allow(clippy::expect_used)] // test fixture: an unwritable temp dir IS the failure
    fn device_walk_root(name: &str) -> PathBuf {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe_device_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create source root");
        root
    }

    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
    fn a_device_named_module_file_is_refused_not_skipped() {
        let root = device_walk_root("file");
        fs::write(root.join("Main.ipe"), "module Main exposing (..)\n").expect("write Main");
        fs::write(root.join("Aux.ipe"), "module Aux exposing (..)\n").expect("write Aux");
        let found = discover_modules(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(
            matches!(
                &found,
                Err(CliError::DeviceNamedModule { path, segment })
                    if segment == "Aux" && *path == root.join("Aux.ipe")
            ),
            "a device-named module must be refused: {found:?}"
        );
    }

    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
    fn a_device_named_module_directory_is_refused_not_skipped() {
        let root = device_walk_root("dir");
        fs::create_dir_all(root.join("Com0")).expect("mk device dir");
        fs::write(
            root.join("Com0").join("Port.ipe"),
            "module Com0.Port exposing (..)\n",
        )
        .expect("write Port");
        let found = discover_modules(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(
            matches!(
                &found,
                Err(CliError::DeviceNamedModule { segment, .. }) if segment == "Com0"
            ),
            "a device-named directory segment must be refused: {found:?}"
        );
    }

    /// The module paths `discover_modules` finds under `root`, `None` on a refusal.
    fn discovered_paths(root: &Path) -> Option<Vec<Vec<String>>> {
        discover_modules(root)
            .ok()
            .map(|found| found.into_iter().map(|m| m.module_path).collect())
    }

    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
    fn a_non_module_file_is_still_skipped() {
        let root = device_walk_root("skip");
        fs::write(root.join("Main.ipe"), "module Main exposing (..)\n").expect("write Main");
        fs::write(root.join("scratch.ipe"), "junk").expect("write artefact");
        let paths = discovered_paths(&root);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(paths, Some(vec![vec!["Main".to_owned()]]));
    }

    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
    fn a_non_module_file_under_a_device_named_directory_is_skipped() {
        let root = device_walk_root("device-dir-artefact");
        fs::write(root.join("Main.ipe"), "module Main exposing (..)\n").expect("write Main");
        fs::create_dir_all(root.join("Aux")).expect("mk device dir");
        fs::write(root.join("Aux").join("notes.ipe"), "junk").expect("write artefact");
        let paths = discovered_paths(&root);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(paths, Some(vec![vec!["Main".to_owned()]]));
    }

    #[test]
    fn well_formedness_is_decided_before_device_names() {
        assert_eq!(module_path_shape(&["Main"]), ModulePathShape::Module);
        assert_eq!(module_path_shape(&["Lib", "Util"]), ModulePathShape::Module);
        assert_eq!(module_path_shape::<&str>(&[]), ModulePathShape::NotModule);
        assert_eq!(
            module_path_shape(&["Aux", "notes"]),
            ModulePathShape::NotModule
        );
        assert_eq!(
            module_path_shape(&["notes", "Aux"]),
            ModulePathShape::NotModule
        );
        assert_eq!(
            module_path_shape(&["Lib", ".."]),
            ModulePathShape::NotModule
        );
        assert_eq!(
            module_path_shape(&["Aux"]),
            ModulePathShape::DeviceNamed("Aux")
        );
        assert_eq!(
            module_path_shape(&["Lib", "Com0", "Nul"]),
            ModulePathShape::DeviceNamed("Com0")
        );
    }

    #[test]
    fn extract_imports_parses_all_forms() {
        let src = "
module Main exposing (main)
import Lib.Utils
import Lib.Other as O
import Lib.Fmt exposing (..)
import Lib.Str exposing (fmt)
import String
";
        let imports = extract_imports_from_source(src);
        assert!(imports.contains(&vec!["Lib".to_owned(), "Utils".to_owned()]));
        assert!(imports.contains(&vec!["Lib".to_owned(), "Other".to_owned()]));
        assert!(imports.contains(&vec!["Lib".to_owned(), "Fmt".to_owned()]));
        assert!(imports.contains(&vec!["Lib".to_owned(), "Str".to_owned()]));
        assert!(imports.contains(&vec!["String".to_owned()]));
        assert!(!imports.contains(&vec!["main".to_owned()]));
    }

    #[test]
    fn topological_order_two_modules() {
        let modules = vec![
            DiscoveredModule::user(PathBuf::from("src/Main.ipe"), vec!["Main".to_owned()]),
            DiscoveredModule::user(
                PathBuf::from("src/Lib/Utils.ipe"),
                vec!["Lib".to_owned(), "Utils".to_owned()],
            ),
        ];
        let order = topological_order(&modules, &["Main".to_owned()], |path| {
            if path == ["Main".to_owned()] {
                vec![vec!["Lib".to_owned(), "Utils".to_owned()]]
            } else {
                vec![]
            }
        });
        assert!(order.is_ok(), "no cycle expected");
        let order = order.expect("checked above");
        // Lib.Utils must come before Main.
        let lib_pos = order
            .iter()
            .position(|m| m.module_path == vec!["Lib".to_owned(), "Utils".to_owned()]);
        let main_pos = order
            .iter()
            .position(|m| m.module_path == vec!["Main".to_owned()]);
        assert!(
            lib_pos < main_pos,
            "Lib.Utils must precede Main in topo order"
        );
    }

    #[test]
    fn inject_closure_seeds_compiled_source_module() {
        // A Main importing Ipe.Palette gets the embedded source injected + a
        // DiscoveredModule pushed, and the path is recorded as trusted.
        let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
        sources.insert(
            vec!["Main".to_owned()],
            (
                PathBuf::from("src/Main.ipe"),
                "module Main exposing (main)\nimport Ipe.Palette exposing (..)\nmain = 0\n"
                    .to_owned(),
            ),
        );
        let mut discovered = vec![DiscoveredModule::user(
            PathBuf::from("src/Main.ipe"),
            vec!["Main".to_owned()],
        )];

        let injected = super::inject_compiled_std_closure(&mut sources, &mut discovered);

        let palette = vec!["Ipe".to_owned(), "Palette".to_owned()];
        assert!(injected.contains(&palette), "Ipe.Palette must be injected");
        assert!(sources.contains_key(&palette), "source seeded");
        assert!(
            discovered.iter().any(|m| m.module_path == palette),
            "DiscoveredModule pushed"
        );
    }

    #[test]
    fn inject_closure_short_circuits_when_no_compiled_import() {
        // Efficiency: a build importing no compiled-source module does zero work.
        let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
        sources.insert(
            vec!["Main".to_owned()],
            (
                PathBuf::from("src/Main.ipe"),
                "module Main exposing (main)\nmain = 0\n".to_owned(),
            ),
        );
        let mut discovered = vec![DiscoveredModule::user(
            PathBuf::from("src/Main.ipe"),
            vec!["Main".to_owned()],
        )];

        let injected = super::inject_compiled_std_closure(&mut sources, &mut discovered);
        assert!(
            injected.is_empty(),
            "no compiled-source import → nothing injected"
        );
        assert_eq!(sources.len(), 1, "sources untouched");
    }

    #[test]
    fn inject_closure_does_not_tag_user_squat_as_trusted() {
        // SECURITY: a user file already occupying the Ipe.Palette key is NOT
        // overwritten and NOT tagged trusted — it will canonicalise as User and
        // hit IPE-N0025.
        let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
        sources.insert(
            vec!["Main".to_owned()],
            (
                PathBuf::from("src/Main.ipe"),
                "module Main exposing (main)\nimport Ipe.Palette exposing (..)\nmain = 0\n"
                    .to_owned(),
            ),
        );
        let palette = vec!["Ipe".to_owned(), "Palette".to_owned()];
        sources.insert(
            palette.clone(),
            (
                PathBuf::from("src/Std/Palette.ipe"),
                "module Ipe.Palette exposing (..)\ntoHex = 0\n".to_owned(),
            ),
        );
        let mut discovered = vec![
            DiscoveredModule::user(PathBuf::from("src/Main.ipe"), vec!["Main".to_owned()]),
            DiscoveredModule::user(PathBuf::from("src/Std/Palette.ipe"), palette.clone()),
        ];

        let injected = super::inject_compiled_std_closure(&mut sources, &mut discovered);
        assert!(
            !injected.contains(&palette),
            "a user file squatting on Ipe.Palette must NOT be tagged trusted"
        );
        // The user's source is preserved (not clobbered by the embed).
        let (_, src) = sources.get(&palette).expect("user source kept");
        assert!(
            src.contains("toHex = 0"),
            "user file preserved (injection skipped it)"
        );
    }

    #[test]
    fn injected_trust_set_is_derived_from_provenance_records() {
        // SSOT: the returned trusted set is exactly the embedded-stdlib records
        // pushed into `discovered`, never a second hand-kept record.
        let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
        sources.insert(
            vec!["Main".to_owned()],
            (
                PathBuf::from("src/Main.ipe"),
                "module Main exposing (main)\nimport Ipe.Palette exposing (..)\nmain = 0\n"
                    .to_owned(),
            ),
        );
        let mut discovered = vec![DiscoveredModule::user(
            PathBuf::from("src/Main.ipe"),
            vec!["Main".to_owned()],
        )];

        let injected = super::inject_compiled_std_closure(&mut sources, &mut discovered);

        let from_records: BTreeSet<Vec<String>> = discovered
            .iter()
            .filter(|m| m.provenance() == ModuleProvenance::EmbeddedStdlib)
            .map(|m| m.module_path().to_vec())
            .collect();
        assert!(!injected.is_empty(), "Ipe.Palette closure injected");
        assert_eq!(injected, from_records);
        assert_eq!(injected, embedded_stdlib_modules(&discovered));
    }

    #[test]
    fn user_squat_record_keeps_user_provenance() {
        // A user file on a stdlib path gets no embedded record at all, so its
        // provenance stays User and it ranks as a user entry.
        let palette = vec!["Ipe".to_owned(), "Palette".to_owned()];
        let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
        sources.insert(
            vec!["Main".to_owned()],
            (
                PathBuf::from("src/Main.ipe"),
                "module Main exposing (main)\nimport Ipe.Palette exposing (..)\nmain = 0\n"
                    .to_owned(),
            ),
        );
        sources.insert(
            palette.clone(),
            (
                PathBuf::from("src/Std/Palette.ipe"),
                "module Ipe.Palette exposing (..)\ntoHex = 0\n".to_owned(),
            ),
        );
        let mut discovered = vec![
            DiscoveredModule::user(PathBuf::from("src/Main.ipe"), vec!["Main".to_owned()]),
            DiscoveredModule::user(PathBuf::from("src/Std/Palette.ipe"), palette.clone()),
        ];

        super::inject_compiled_std_closure(&mut sources, &mut discovered);

        let claims: Vec<ModuleProvenance> = discovered
            .iter()
            .filter(|m| m.module_path() == palette.as_slice())
            .map(DiscoveredModule::provenance)
            .collect();
        assert_eq!(
            claims,
            vec![ModuleProvenance::User(EntryRole::Library)],
            "the squat keeps its single User record"
        );
    }

    #[test]
    fn user_claimant_revokes_embedded_stdlib_trust() {
        // SECURITY (fail closed): an embedded record does not confer trust on
        // a path a user record also claims, whatever the record order.
        let palette = vec!["Ipe".to_owned(), "Palette".to_owned()];
        let embedded =
            DiscoveredModule::embedded_stdlib(PathBuf::from("<embedded-stdlib>"), palette.clone());
        let squat = DiscoveredModule::user(PathBuf::from("src/Std/Palette.ipe"), palette.clone());

        for records in [
            vec![embedded.clone(), squat.clone()],
            vec![squat, embedded.clone()],
        ] {
            assert!(
                !embedded_stdlib_modules(&records).contains(&palette),
                "a user-claimed path must not be trusted"
            );
        }
        assert!(
            embedded_stdlib_modules(std::slice::from_ref(&embedded)).contains(&palette),
            "an unclaimed embedded record is trusted"
        );
    }

    #[test]
    fn user_module_role_derives_from_its_path() {
        let main = DiscoveredModule::user(PathBuf::from("src/Main.ipe"), vec!["Main".to_owned()]);
        let lib = DiscoveredModule::user(
            PathBuf::from("src/Lib/Main2.ipe"),
            vec!["Lib".to_owned(), "Main2".to_owned()],
        );
        assert_eq!(main.provenance(), ModuleProvenance::User(EntryRole::Main));
        assert_eq!(lib.provenance(), ModuleProvenance::User(EntryRole::Library));
        let nested = DiscoveredModule::user(
            PathBuf::from("src/App/Main.ipe"),
            vec!["App".to_owned(), "Main".to_owned()],
        );
        assert_eq!(
            nested.provenance(),
            ModuleProvenance::User(EntryRole::Library),
            "only the root `Main` is the program entry"
        );
    }

    #[test]
    fn topological_order_detects_cycle() {
        let modules = vec![
            DiscoveredModule::user(PathBuf::from("src/A.ipe"), vec!["A".to_owned()]),
            DiscoveredModule::user(PathBuf::from("src/B.ipe"), vec!["B".to_owned()]),
        ];
        let result = topological_order(&modules, &["A".to_owned()], |path| {
            if path == ["A".to_owned()] {
                vec![vec!["B".to_owned()]]
            } else if path == ["B".to_owned()] {
                vec![vec!["A".to_owned()]]
            } else {
                vec![]
            }
        });
        assert!(result.is_err(), "A ↔ B cycle must be detected");
    }

    /// T19: the operator database variable has one name: the CLI constant the
    /// jail passes through is the runtime resolver's, and `publicEnv` refuses it.
    #[test]
    fn operator_db_env_name_is_one_const() {
        use crate::run_sandbox::OPERATOR_DB_ENV;
        let db_rs =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../runtime/rust/src/db.rs");
        let runtime = std::fs::read_to_string(&db_rs).expect("read the runtime's db.rs");
        let declared = format!("const OPERATOR_DB_ENV: &str = \"{OPERATOR_DB_ENV}\";");
        assert_eq!(runtime.matches(declared.as_str()).count(), 1, "{declared}");
        let read = format!("read_env_var(\"{OPERATOR_DB_ENV}\")");
        assert_eq!(runtime.matches(read.as_str()).count(), 1, "{read}");
        assert!(is_denylisted_public_env_name(OPERATOR_DB_ENV));
        assert!(is_denylisted_public_env_name(
            &OPERATOR_DB_ENV.to_ascii_lowercase()
        ));
    }

    #[test]
    fn public_env_rejects_every_denylisted_pattern() {
        for denied in [
            "DATABASE_URL",
            "STRIPE_SECRET_KEY",
            "SESSION_TOKEN",
            "API_KEY",
            "ADMIN_PASSWORD",
            "IPE_ANYTHING",
            // Bare / no-underscore secret words: the separator-less forms the
            // old `ends_with("_…")` gate let slip through.
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "PASSWD",
            "APIKEY",
            "AUTH",
            "CREDENTIAL",
        ] {
            assert!(
                is_denylisted_public_env_name(denied),
                "{denied} must match the secret-name denylist"
            );
        }
    }

    #[test]
    fn public_env_allows_ordinary_config_names() {
        for allowed in [
            "API_BASE_URL",
            "APP_VERSION",
            "FEATURE_FLAG_X",
            "PUBLIC_API_BASE_URL",
            "APP_REGION",
            // Words that merely embed a secret word as a substring stay
            // allowed — the gate matches whole `_`-delimited components.
            "AUTHOR",
            "KEYBOARD",
            "TOKENIZER",
        ] {
            assert!(
                !is_denylisted_public_env_name(allowed),
                "{allowed} must NOT match the secret-name denylist"
            );
        }
    }

    #[test]
    fn public_env_name_parse_classifies_each_refusal() {
        /// Whether a refusal is the expected arm for its entry.
        type RefusalCheck = fn(&PublicEnvRefusal) -> bool;
        let cases: [(&str, RefusalCheck); 6] = [
            (
                "TMPDIR",
                |r| matches!(r, PublicEnvRefusal::TempRoot(n) if n == "TMPDIR"),
            ),
            (
                "tmp",
                |r| matches!(r, PublicEnvRefusal::TempRoot(n) if n == "tmp"),
            ),
            (
                "TEMP",
                |r| matches!(r, PublicEnvRefusal::TempRoot(n) if n == "TEMP"),
            ),
            (
                "HOME",
                |r| matches!(r, PublicEnvRefusal::Home(n) if n == "HOME"),
            ),
            (
                "API_TOKEN",
                |r| matches!(r, PublicEnvRefusal::Secret(n) if n == "API_TOKEN"),
            ),
            (
                "",
                |r| matches!(r, PublicEnvRefusal::IllFormed(n) if n.is_empty()),
            ),
        ];
        for (raw, expected) in cases {
            let refusal = PublicEnvName::parse(raw).err();
            assert!(
                refusal.as_ref().is_some_and(expected),
                "{raw:?} refused as {refusal:?}"
            );
        }
        assert_eq!(
            PublicEnvName::parse("API_BASE_URL").map(|n| n.as_str().to_owned()),
            Ok("API_BASE_URL".to_owned())
        );
    }

    #[test]
    fn public_env_allowlist_refuses_a_repeat_and_stays_unchanged() {
        let mut allowlist = PublicEnvAllowlist::default();
        let first = PublicEnvName::parse("APP_VERSION").expect("benign name parses");
        assert_eq!(allowlist.insert(first), Ok(()));
        let repeat = PublicEnvName::parse("App_Version").expect("benign name parses");
        assert_eq!(
            allowlist.insert(repeat),
            Err(PublicEnvRefusal::Duplicate {
                name: "App_Version".to_owned(),
                first: "APP_VERSION".to_owned(),
            })
        );
        assert_eq!(allowlist.to_names(), vec!["APP_VERSION"]);
    }

    // ── WasmConfig::implies_wasm_target ──────────────────────────────────────

    #[test]
    fn implies_wasm_target_render_and_hydrate_are_on() {
        for mode in [WasmMode::Render, WasmMode::Hydrate] {
            assert!(
                WasmConfig::On(WasmBundle::new(mode)).implies_wasm_target(),
                "{mode:?} must imply wasm target"
            );
        }
    }

    #[test]
    fn implies_wasm_target_off_is_native() {
        assert!(
            !WasmConfig::Off.implies_wasm_target(),
            "Off must not imply wasm target"
        );
        assert!(
            !WasmConfig::default().implies_wasm_target(),
            "the default config must not imply wasm target"
        );
    }

    // ── Discovery (package.ipe is the sole project manifest) ──────────────────

    /// A temp project dir seeded with a `src/Main.ipe` (so any manifest reader's
    /// source-root check passes) plus whichever manifest files the caller writes.
    fn discovery_dir(
        test_name: &str,
        package_ipe: Option<&str>,
        ipe_toml: Option<&str>,
    ) -> PathBuf {
        let root = ipe_test_temp::temp_root().join(format!("ipe_discovery_{test_name}"));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        fs::create_dir_all(&src).expect("create src/");
        fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 0\n",
        )
        .expect("write Main.ipe");
        if let Some(body) = package_ipe {
            fs::write(root.join("package.ipe"), body).expect("write package.ipe");
        }
        if let Some(body) = ipe_toml {
            fs::write(root.join("ipe.toml"), body).expect("write ipe.toml");
        }
        root
    }

    #[test]
    fn discovery_finds_package_ipe_ignoring_any_ipe_toml() {
        let root = discovery_dir(
            "finds_package",
            Some(
                "module Package exposing (package)\n\npackage =\n    { name = \"from-package\" }\n",
            ),
            Some("[project]\nname = \"from-toml\"\n"),
        );
        let manifest = manifest_in_dir(&root).expect("a manifest is found");
        assert_eq!(
            manifest.file_name().and_then(|n| n.to_str()),
            Some("package.ipe"),
            "package.ipe is the discovered manifest; a co-located ipe.toml is ignored"
        );
        assert!(
            !has_only_legacy_toml(&root),
            "a package.ipe present means the legacy-toml hint does not apply"
        );
        let m = parse_manifest(&manifest).expect("package.ipe reads");
        assert_eq!(m.name, "from-package");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ipe_toml_only_is_not_discovered_and_gets_the_legacy_hint() {
        let root = discovery_dir("toml_only", None, Some("[project]\nname = \"from-toml\"\n"));
        assert!(
            manifest_in_dir(&root).is_none(),
            "a bare ipe.toml is not a project manifest"
        );
        assert!(
            has_only_legacy_toml(&root),
            "an ipe.toml with no package.ipe gets the legacy-toml hint"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discovery_returns_none_without_a_manifest() {
        let root = discovery_dir("no_manifest", None, None);
        assert!(
            manifest_in_dir(&root).is_none(),
            "an empty project has no manifest"
        );
        assert!(
            !has_only_legacy_toml(&root),
            "an empty project gets no legacy-toml hint"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_program_manifest_surfaces_which_program_is_built() {
        let root = discovery_dir(
            "multi_program_notice",
            Some(
                "module Package exposing (package)\n\n\
                 package =\n    \
                 { name = \"multi\"\n    \
                 , programs =\n        \
                 [ { name = \"server\", entry = \"Main.ipe\", shape = Web }\n        \
                 , { name = \"cli\", entry = \"Cli/Main.ipe\", shape = Terminal }\n        \
                 ]\n    \
                 }\n",
            ),
            None,
        );
        let manifest = parse_manifest(&root.join("package.ipe")).expect("manifest must parse");
        let notice = manifest
            .multi_program_notice()
            .expect("a multi-program manifest surfaces its selection");
        assert!(
            notice.contains("server") && notice.contains("1 of 2"),
            "the notice names the built program and the count: {notice}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn single_program_manifest_has_no_selection_notice() {
        let root = discovery_dir(
            "single_program_notice",
            Some(
                "module Package exposing (package)\n\n\
                 package =\n    \
                 { name = \"single\"\n    \
                 , programs = [ { name = \"app\", entry = \"Main.ipe\" } ]\n    \
                 }\n",
            ),
            None,
        );
        let manifest = parse_manifest(&root.join("package.ipe")).expect("manifest must parse");
        assert!(
            manifest.multi_program_notice().is_none(),
            "a single-program manifest has nothing to disambiguate"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_malformed_entry_on_a_program_not_built_still_refuses_the_manifest() {
        let manifest_with_second_entry = |name: &str, second: &str| {
            let root = discovery_dir(
                name,
                Some(&format!(
                    "module Package exposing (package)\n\n\
                     package =\n    \
                     {{ name = \"multi\"\n    \
                     , programs =\n        \
                     [ {{ name = \"server\", entry = \"Main.ipe\" }}\n        \
                     , {{ name = \"cli\", entry = \"{second}\" }}\n        \
                     ]\n    \
                     }}\n"
                )),
                None,
            );
            let manifest = parse_manifest(&root.join("package.ipe")).expect("manifest must parse");
            let _ = fs::remove_dir_all(&root);
            manifest
        };
        let legal = manifest_with_second_entry("second_entry_legal", "Cli/Main.ipe");
        assert_eq!(legal.resolved_entry().ok(), Some(module(&["Main"])));
        let refused = manifest_with_second_entry("second_entry_refused", "Cli/./Main.ipe");
        let expected =
            CliError::manifest_entry_refused("Cli/./Main.ipe", &EntryRefusal::DotSegment)
                .to_string();
        assert_eq!(
            refused.resolved_entry().map_err(|err| err.to_string()),
            Err(expected),
            "the second program's `./` entry refuses the manifest as a dot segment"
        );
    }

    #[test]
    fn a_built_entry_that_escapes_the_source_root_refuses_the_manifest() {
        let manifest_with_entry = |name: &str, entry: &str| {
            let root = discovery_dir(
                name,
                Some(&format!(
                    "module Package exposing (package)\n\n\
                     package =\n    \
                     {{ name = \"single\"\n    \
                     , programs = [ {{ name = \"app\", entry = \"{entry}\" }} ]\n    \
                     }}\n"
                )),
                None,
            );
            let manifest = parse_manifest(&root.join("package.ipe")).expect("manifest must parse");
            let _ = fs::remove_dir_all(&root);
            manifest
        };
        let legal = manifest_with_entry("built_entry_legal", "Cli/Main.ipe");
        assert_eq!(legal.resolved_entry().ok(), Some(module(&["Cli", "Main"])));
        let refusals = [
            (
                "built_entry_absolute",
                "/Main.ipe",
                EntryRefusal::EmptySegment,
            ),
            (
                "built_entry_parent",
                "../Main.ipe",
                EntryRefusal::DotSegment,
            ),
            (
                "built_entry_inner_parent",
                "Cli/../Main.ipe",
                EntryRefusal::DotSegment,
            ),
            (
                "built_entry_current",
                "./Main.ipe",
                EntryRefusal::DotSegment,
            ),
            (
                "built_entry_lowercase",
                "lower/App.ipe",
                EntryRefusal::NotModuleSegment {
                    segment: "lower".to_owned(),
                },
            ),
            ("built_entry_empty", "", EntryRefusal::Empty),
        ];
        for (name, entry, refusal) in refusals {
            let expected = CliError::manifest_entry_refused(entry, &refusal).to_string();
            assert_eq!(
                manifest_with_entry(name, entry)
                    .resolved_entry()
                    .map_err(|err| err.to_string()),
                Err(expected),
                "the built entry {entry:?} refuses the manifest with its own refusal"
            );
        }
    }

    #[test]
    fn parse_manifest_rejects_a_legacy_ipe_toml_path() {
        let root = discovery_dir(
            "reject_toml",
            None,
            Some(
                "[project]\nname = \"legacy\"\nversion = \"2.1.0\"\n[database]\ndriver = \"postgres\"\n",
            ),
        );
        let err = parse_manifest(&root.join("ipe.toml"))
            .expect_err("an ipe.toml path is not a package.ipe manifest");
        assert!(
            err.to_string().contains("legacy ipe.toml"),
            "the refusal must mention legacy ipe.toml: {err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // ── Module discovery refusals ─────────────────────────────────────────────

    /// An empty source root unique to this test process.
    #[allow(clippy::expect_used)] // test fixture: an unwritable temp dir IS the failure
    fn walk_root(name: &str) -> PathBuf {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe_walk_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create source root");
        root
    }

    /// Whether `result` is the typed refusal for `reason`.
    fn is_refused<T>(
        result: &Result<T, CliError>,
        reason: crate::io_bounded::SourceRefusal,
    ) -> bool {
        matches!(result, Err(CliError::SourceRefused { reason: got, .. }) if *got == reason)
    }

    /// A FIFO named as a module is refused by the walk, and by the walked read, without blocking.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed write or `mkfifo` IS the failure
    fn fifo_module_is_refused_without_blocking() {
        let root = walk_root("fifo");
        fs::write(root.join("Main.ipe"), "module Main exposing (..)\n").expect("write Main");
        let fifo = root.join("Pipe.ipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo creates the fixture");
        let walked = discover_modules(&root);
        let read = crate::io_bounded::read_walked_source(&fifo);
        let _ = fs::remove_dir_all(&root);
        for refused in [
            is_refused(&walked, crate::io_bounded::SourceRefusal::NotRegularFile),
            is_refused(&read, crate::io_bounded::SourceRefusal::NotRegularFile),
        ] {
            assert!(
                refused,
                "a FIFO module is not a regular file: {walked:?} / {read:?}"
            );
        }
    }

    /// A FIFO whose name is no module path is skipped, like any other non-module file.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed write or `mkfifo` IS the failure
    fn fifo_outside_the_module_namespace_is_skipped() {
        let root = walk_root("fifo_skip");
        fs::write(root.join("Main.ipe"), "module Main exposing (..)\n").expect("write Main");
        let made = std::process::Command::new("mkfifo")
            .arg(root.join("scratch.ipe"))
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo creates the fixture");
        let walked = discover_modules(&root);
        let _ = fs::remove_dir_all(&root);
        let modules: Option<Vec<Vec<String>>> = walked
            .ok()
            .map(|found| found.into_iter().map(|m| m.module_path).collect());
        assert_eq!(modules, Some(vec![vec!["Main".to_owned()]]));
    }

    /// A directory under the source root the process may not list is refused as access denied.
    ///
    /// Skipped when the process can list it anyway (running as root).
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // test fixture: an unwritable scratch dir IS the failure
    fn unreadable_module_directory_is_refused_as_access_denied() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = walk_root("noread");
        let locked = root.join("Locked");
        fs::create_dir_all(&locked).expect("create Locked/");
        fs::write(
            locked.join("Hidden.ipe"),
            "module Locked.Hidden exposing (..)\n",
        )
        .expect("write Hidden");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))
            .expect("drop the directory's permissions");
        let privileged = fs::read_dir(&locked).is_ok();
        let walked = discover_modules(&root);
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&root);
        if privileged {
            return;
        }
        assert!(
            is_refused(&walked, crate::io_bounded::SourceRefusal::AccessDenied),
            "an unlistable module directory must be refused as access denied, got: {walked:?}"
        );
    }

    /// A module file without the read bit is refused by the walked read as access denied.
    ///
    /// Skipped when the process can read it anyway (running as root).
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // test fixture: an unwritable scratch dir IS the failure
    fn unreadable_module_file_is_refused_as_access_denied() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = walk_root("noread_file");
        let module = root.join("Main.ipe");
        fs::write(&module, "module Main exposing (..)\n").expect("write Main");
        fs::set_permissions(&module, fs::Permissions::from_mode(0o000)).expect("drop the read bit");
        let privileged = fs::File::open(&module).is_ok();
        let walked = discover_modules(&root);
        let read = crate::io_bounded::read_walked_source(&module);
        let _ = fs::remove_dir_all(&root);
        if privileged {
            return;
        }
        assert!(walked.is_ok(), "the walk lists the file: {walked:?}");
        assert!(
            is_refused(&read, crate::io_bounded::SourceRefusal::AccessDenied),
            "an unreadable module must be refused as access denied, got: {read:?}"
        );
    }

    // ── Symlink non-descent ─────────────────────────────────────────────────

    /// `discover_modules` classifies each entry with
    /// [`std::fs::DirEntry::file_type`], which reports the entry's own type
    /// without following a symlink (`lstat`, not `stat`). A symlinked
    /// directory is therefore neither `is_dir()` nor `is_file()` to the walk
    /// and is never pushed onto the descent stack, so a link cycle through it
    /// is unrepresentable: its modules go undiscovered rather than being
    /// walked into.
    #[cfg(unix)]
    #[test]
    fn discover_modules_does_not_descend_a_symlinked_directory() {
        let root = ipe_test_temp::temp_root()
            .join(format!("ipe_discover_symlink_skip_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        fs::create_dir_all(&src).expect("create src/");
        fs::write(
            src.join("Local.ipe"),
            "module Local exposing (x)\n\nx = 0\n",
        )
        .expect("write Local.ipe");

        // `External` sits outside src/ and holds a module that would only be
        // found if the walk followed the symlink into it.
        let external = root.join("External");
        fs::create_dir_all(&external).expect("create External/");
        fs::write(
            external.join("Util.ipe"),
            "module Util exposing (x)\n\nx = 0\n",
        )
        .expect("write External/Util.ipe");
        std::os::unix::fs::symlink(&external, src.join("Link")).expect("plant Link -> External");

        let discovered =
            discover_modules(&src).expect("a symlinked directory is skipped, not a cycle");
        assert!(
            discovered
                .iter()
                .all(|m| m.module_path.last().map(String::as_str) != Some("Util")),
            "the module behind the symlink must not be discovered: {discovered:?}"
        );
        assert!(
            discovered
                .iter()
                .any(|m| m.module_path.last().map(String::as_str) == Some("Local")),
            "the ordinary top-level module must still be discovered: {discovered:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    // ── Package snapshot ──────────────────────────────────────────────────────

    const SNAPSHOT_MANIFEST: &str =
        "module Package exposing (package)\n\npackage =\n    { name = \"snap\" }\n";

    /// A package directory unique to this test: a manifest and `src/Main.ipe`.
    #[allow(clippy::expect_used)] // test fixture: an unwritable temp dir IS the failure
    fn snapshot_dir(name: &str) -> PathBuf {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe_snapshot_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).expect("create src/");
        fs::write(root.join("package.ipe"), SNAPSHOT_MANIFEST).expect("write package.ipe");
        fs::write(
            root.join("src").join("Main.ipe"),
            "module Main exposing (main)\nmain = 0\n",
        )
        .expect("write Main.ipe");
        root
    }

    /// Whether `result` is the typed refusal of a file past `max` bytes.
    fn is_too_large<T>(result: &Result<T, CliError>, max: u64) -> bool {
        matches!(result, Err(CliError::FileTooLarge { max: got, .. }) if *got == max)
    }

    /// A snapshot lists the modules discovery lists and carries the digest `hash_tree` computes.
    #[test]
    fn snapshot_digest_equals_hash_tree() {
        let root = snapshot_dir("agrees");
        fs::create_dir_all(root.join("src").join("Lib")).expect("create Lib");
        fs::write(
            root.join("src").join("Lib").join("Utils.ipe"),
            "module Lib.Utils exposing (x)\n\nx = 0\n",
        )
        .expect("write Utils");
        fs::write(root.join("src").join("lower.ipe"), "not a module\n").expect("write lower");
        fs::write(root.join("src").join("notes.txt"), "notes\n").expect("write notes");

        let snapshot = PackageSnapshot::capture(&root);
        let manifest = parse_manifest(&root.join("package.ipe")).expect("manifest");
        let discovered = discover_modules(&manifest.src_root).expect("discover");
        let hash = crate::cache::hash_tree(&root).expect("hash");
        let main_text = crate::io_bounded::read_walked_source(&root.join("src").join("Main.ipe"))
            .expect("read");
        let _ = fs::remove_dir_all(&root);

        let snapshot = snapshot.expect("capture");
        assert_eq!(snapshot.modules(), discovered.as_slice());
        assert_eq!(snapshot.tree().to_hex(), hash);
        assert_eq!(snapshot.manifest().name, "snap");
        assert_eq!(snapshot.sources().len(), 2, "only modules are sources");
        assert_eq!(
            snapshot
                .sources()
                .get(&module(&["Main"]))
                .map(|(_, text)| text.as_str()),
            Some(main_text.as_str())
        );
        assert!(snapshot.lock().packages().is_empty());
    }

    /// The digest covers exactly the bytes the snapshot holds: rebuilding the
    /// tree from the held manifest and sources hashes to the same value.
    #[test]
    fn the_digest_covers_exactly_the_bytes_the_snapshot_holds() {
        let root = snapshot_dir("digest_bytes");
        fs::create_dir_all(root.join("src").join("Lib")).expect("create Lib");
        fs::write(
            root.join("src").join("Lib").join("Utils.ipe"),
            "module Lib.Utils exposing (x)\n\nx = 0\n",
        )
        .expect("write Utils");
        let snapshot = PackageSnapshot::capture(&root).expect("capture");
        let _ = fs::remove_dir_all(&root);

        let rebuilt =
            ipe_test_temp::temp_root().join(format!("ipe_snapshot_rebuilt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&rebuilt);
        fs::create_dir_all(&rebuilt).expect("create rebuilt");
        fs::write(rebuilt.join("package.ipe"), SNAPSHOT_MANIFEST).expect("write manifest");
        for (path, text) in snapshot.sources().values() {
            let rel = path
                .strip_prefix(&snapshot.manifest().src_root)
                .expect("a source lies under the source root");
            let dest = rebuilt.join("src").join(rel);
            fs::create_dir_all(dest.parent().expect("a source has a parent")).expect("mkdir");
            fs::write(&dest, text).expect("write source");
        }
        let rebuilt_hash = crate::cache::hash_tree(&rebuilt).expect("hash rebuilt");
        let _ = fs::remove_dir_all(&rebuilt);
        assert_eq!(snapshot.tree().to_hex(), rebuilt_hash);
    }

    /// Only the `.ipe` files under `src/` are modules; one elsewhere in the
    /// package is not.
    #[test]
    fn a_snapshot_reads_modules_only_under_src() {
        let root = snapshot_dir("src_prefix");
        fs::create_dir_all(root.join("app")).expect("create app");
        fs::write(
            root.join("app").join("Entry.ipe"),
            "module Entry exposing (e)\n\ne = 0\n",
        )
        .expect("write Entry");
        let snapshot = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        let snapshot = snapshot.expect("capture");
        let paths: Vec<&[String]> = snapshot
            .modules()
            .iter()
            .map(DiscoveredModule::module_path)
            .collect();
        assert_eq!(
            paths,
            vec![module(&["Main"]).as_slice()],
            "`app/Entry.ipe` lies outside the source root"
        );
    }

    /// A source root spelled in a hidden directory is refused: the digest would
    /// not cover it.
    #[test]
    fn a_source_root_in_a_hidden_directory_is_refused() {
        let root = snapshot_dir("hidden_src");
        fs::create_dir_all(root.join(".src")).expect("create .src");
        let capture = crate::cache::capture_tree_within(
            &root,
            crate::remote_ingest::PACKAGE_SOURCE.tree(),
            snapshot_keep_cap,
        )
        .expect("capture");
        let live = fs::canonicalize(root.join(".src")).expect("canonical .src");
        let result = src_root_prefix(&root, ".src", &live, &capture);
        let _ = fs::remove_dir_all(&root);
        assert!(invalid_because(&result, "hidden directory"));
    }

    /// Whether `result` is the `InvalidInput` refusal whose reason names `needle`.
    fn invalid_because<T>(result: &Result<T, CliError>, needle: &str) -> bool {
        matches!(
            result,
            Err(CliError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::InvalidInput
                    && source.to_string().contains(needle)
        )
    }

    /// A source root spelled through a hidden directory is refused even where a
    /// link there resolves to a visible directory: the walk never lists the link.
    #[cfg(unix)]
    #[test]
    fn a_source_root_spelled_through_a_hidden_link_is_refused() {
        let root = snapshot_dir("hidden_link_src");
        fs::create_dir_all(root.join("app")).expect("create app");
        fs::create_dir_all(root.join(".h")).expect("create .h");
        std::os::unix::fs::symlink("../app", root.join(".h").join("link"))
            .expect("plant .h/link -> app");
        let capture = crate::cache::capture_tree_within(
            &root,
            crate::remote_ingest::PACKAGE_SOURCE.tree(),
            snapshot_keep_cap,
        )
        .expect("capture");
        let live_app = fs::canonicalize(root.join("app")).expect("canonical app");
        let result = src_root_prefix(&root, ".h/link", &live_app, &capture);
        let _ = fs::remove_dir_all(&root);
        assert!(invalid_because(&result, "hidden directory"));
    }

    /// A manifest naming a source root other than `src` is refused before the
    /// snapshot reads a module.
    #[test]
    fn a_snapshot_of_a_moved_source_root_is_refused() {
        let root = snapshot_dir("moved_src");
        fs::write(
            root.join("package.ipe"),
            "module Package exposing (package)\n\npackage =\n    \
             { name = \"snap\", sourceRoot = \"app\" }\n",
        )
        .expect("write manifest");
        fs::create_dir_all(root.join("app")).expect("create app");
        let result = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(
            matches!(result, Err(CliError::ProjectRefused(_))),
            "a moved source root is project state: {:?}",
            result.err()
        );
    }

    /// The source root is located in the captured walk by the manifest's
    /// spelling: one the walk never met, or a live resolution naming another
    /// directory than the spelled one, is refused.
    #[test]
    fn the_source_root_is_located_in_the_walk_never_by_a_live_lookup() {
        let root = snapshot_dir("src_in_walk");
        let capture = crate::cache::capture_tree_within(
            &root,
            crate::remote_ingest::PACKAGE_SOURCE.tree(),
            snapshot_keep_cap,
        )
        .expect("capture");
        // A directory made after the walk exists live but was never walked.
        fs::create_dir_all(root.join("app")).expect("create app");
        let live_app = fs::canonicalize(root.join("app")).expect("canonical app");
        let live_src = fs::canonicalize(root.join("src")).expect("canonical src");
        let unwalked = src_root_prefix(&root, "app", &live_app, &capture);
        let moved = src_root_prefix(&root, "src", &live_app, &capture);
        let spelled = src_root_prefix(&root, "./src", &live_src, &capture);
        let _ = fs::remove_dir_all(&root);
        assert!(invalid_because(&unwalked, "the package walk met"));
        assert!(invalid_because(
            &moved,
            "changed while the package was read"
        ));
        assert_eq!(
            spelled.expect("the walked source root"),
            vec!["src".to_owned()]
        );
    }

    /// A manifest past its read cap is refused, never parsed from a truncated read.
    #[test]
    fn a_manifest_past_its_read_cap_is_refused() {
        let root = snapshot_dir("big_manifest");
        let cap = crate::io_bounded::MANIFEST_READ_CAP;
        let past = usize::try_from(cap).expect("cap fits usize") + 1;
        fs::write(root.join("package.ipe"), vec![b' '; past]).expect("write manifest");
        let result = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(is_too_large(&result, cap));
    }

    /// A module past its read cap is refused; a non-module `.ipe` file past it is only hashed.
    #[test]
    fn a_module_past_its_read_cap_is_refused_but_a_non_module_is_not() {
        let cap = crate::io_bounded::SOURCE_READ_CAP;
        let past = usize::try_from(cap).expect("cap fits usize") + 1;

        let root = snapshot_dir("big_module");
        fs::write(root.join("src").join("Big.ipe"), vec![b' '; past]).expect("write Big");
        let module_result = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(is_too_large(&module_result, cap));

        let root = snapshot_dir("big_non_module");
        fs::write(root.join("src").join("big.ipe"), vec![b' '; past]).expect("write big");
        let non_module_result = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(non_module_result.is_ok());
    }

    /// An absent manifest is a not-found error.
    #[test]
    fn a_missing_manifest_is_not_found() {
        let root = snapshot_dir("no_manifest");
        fs::remove_file(root.join("package.ipe")).expect("remove manifest");
        let result = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(matches!(
            result,
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound
        ));
    }

    /// A directory standing where the manifest or the lockfile belongs is refused, never read as absent.
    #[test]
    fn a_directory_in_place_of_the_manifest_or_lockfile_is_refused() {
        let root = snapshot_dir("dir_lock");
        fs::create_dir_all(root.join("ipe.lock")).expect("create ipe.lock dir");
        let lock_dir = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(is_refused(
            &lock_dir,
            crate::io_bounded::SourceRefusal::NotRegularFile
        ));

        let root = snapshot_dir("dir_manifest");
        fs::remove_file(root.join("package.ipe")).expect("remove manifest");
        fs::create_dir_all(root.join("package.ipe")).expect("create package.ipe dir");
        let manifest_dir = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(is_refused(
            &manifest_dir,
            crate::io_bounded::SourceRefusal::NotRegularFile
        ));
    }

    /// A malformed lockfile refuses the snapshot.
    #[test]
    fn a_malformed_lockfile_is_refused() {
        let root = snapshot_dir("bad_lock");
        fs::write(root.join("ipe.lock"), "[[package]]\nname = \"mylib\"\n").expect("write lock");
        let result = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(matches!(result, Err(CliError::LockRefused(_))));
    }

    /// A module whose path has a device-named segment is refused, as discovery refuses it.
    #[test]
    fn a_device_named_module_is_refused() {
        let root = snapshot_dir("device");
        fs::write(
            root.join("src").join("Aux.ipe"),
            "module Aux exposing (a)\n\na = 0\n",
        )
        .expect("write Aux");
        let result = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(matches!(
            result,
            Err(CliError::DeviceNamedModule { segment, .. }) if segment == "Aux"
        ));
    }

    /// A module that is not UTF-8 is refused, never lossily decoded.
    #[test]
    fn a_non_utf8_module_is_refused() {
        let root = snapshot_dir("non_utf8");
        fs::write(root.join("src").join("Bad.ipe"), [0xff_u8, 0xfe, 0xfd]).expect("write Bad");
        let result = PackageSnapshot::capture(&root);
        let _ = fs::remove_dir_all(&root);
        assert!(matches!(
            result,
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
        ));
    }

    /// The package-source ceilings bind the snapshot's one walk.
    #[test]
    fn a_tree_past_the_entry_ceiling_is_refused() {
        let root = snapshot_dir("entries");
        let ceiling = crate::remote_ingest::TreeCeiling::for_test(1 << 20, 1, 1 << 20, 8)
            .expect("paired tree ceiling");
        let result = PackageSnapshot::capture_within(&root, &ceiling);
        let _ = fs::remove_dir_all(&root);
        assert!(matches!(
            result,
            Err(CliError::LocalLimitExceeded(refusal))
                if refusal.limit == crate::remote_ingest::IngestLimit::Entries(1)
        ));
    }

    /// The tree refusal `result` carries, from a snapshot or from `hash_tree`.
    fn snapshot_limit<T>(
        result: &Result<T, CliError>,
    ) -> Option<crate::remote_ingest::IngestLimit> {
        match result {
            Err(CliError::LocalLimitExceeded(refusal)) => Some(refusal.limit),
            _ => None,
        }
    }

    /// The tree refusal a `hash_tree` result carries.
    fn hash_limit<T>(
        result: &Result<T, crate::cache::TreeHashError>,
    ) -> Option<crate::remote_ingest::IngestLimit> {
        match result {
            Err(crate::cache::TreeHashError::Exceeded(refusal)) => Some(refusal.limit),
            _ => None,
        }
    }

    /// A snapshot is refused exactly where `hash_tree` is: a symlinked module,
    /// a FIFO, and a file past the per-file ceiling each refuse both with the
    /// same limit, so a kept file is never a followed link nor an unbounded read.
    #[cfg(unix)]
    #[test]
    fn snapshot_refuses_symlink_and_oversize_like_hash_tree() {
        use crate::remote_ingest::IngestLimit;

        let root = snapshot_dir("symlink");
        std::os::unix::fs::symlink(
            root.join("src").join("Main.ipe"),
            root.join("src").join("Alias.ipe"),
        )
        .expect("plant Alias -> Main");
        let link_snapshot = PackageSnapshot::capture(&root);
        let link_hash = crate::cache::hash_tree(&root);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(snapshot_limit(&link_snapshot), Some(IngestLimit::Symlink));
        assert_eq!(hash_limit(&link_hash), Some(IngestLimit::Symlink));

        let root = snapshot_dir("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(root.join("src").join("Pipe.ipe"))
            .status();
        assert!(matches!(made, Ok(status) if status.success()), "mkfifo");
        let fifo_snapshot = PackageSnapshot::capture(&root);
        let fifo_hash = crate::cache::hash_tree(&root);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(
            snapshot_limit(&fifo_snapshot),
            Some(IngestLimit::SpecialFile)
        );
        assert_eq!(hash_limit(&fifo_hash), Some(IngestLimit::SpecialFile));

        let root = snapshot_dir("oversize");
        let ceiling = crate::remote_ingest::TreeCeiling::for_test(1 << 20, 64, 8, 8)
            .expect("paired tree ceiling");
        let big_snapshot = PackageSnapshot::capture_within(&root, &ceiling);
        let big_hash = crate::cache::hash_tree_within(&root, &ceiling);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(snapshot_limit(&big_snapshot), Some(IngestLimit::Bytes(8)));
        assert_eq!(hash_limit(&big_hash), Some(IngestLimit::Bytes(8)));
    }
}
