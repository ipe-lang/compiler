//! Kernel-function registry — the single closed enum covering every Ipê
//! stdlib kernel.
//!
//! # DAG constraint
//!
//! `ipe_kernels` is a **leaf crate**.  Its only permitted dependencies are
//! `ipe_intern` and `ipe_diagnostics`.  No edge to `ipe_ir`, `ipe_types`, or
//! `ipe_backend_rust` is ever allowed; those crates import `ipe_kernels` and a
//! reverse edge would create a DAG cycle.
//!
//! `ipe_ir` re-exports `type KernelFn = ipe_kernels::StdlibKernel` so
//! call-sites reach the enum through either crate.

#![allow(clippy::module_name_repetitions)] // KernelId / KernelClass / FfiKernelId all contain "Kernel"
#![forbid(unsafe_code)]

mod builtin_type;
pub use builtin_type::{
    BUILTIN_TYPES, BuiltinRole, BuiltinRow, BuiltinType, HeadEq, KernelHome, SealClass, TypeParams,
};

mod capability;
pub use capability::{BridgeCap, Capability, ElementCapability, UnknownCapability, WebCapability};

mod derived;
pub use derived::{CODEC_AUTO, DERIVED_MEMBERS, DerivedMember};

mod served;
pub use served::{ServedListener, ServedListenerKind, ServedPort, SourcePortLiteral};

mod rows;

mod schemes;
pub use schemes::SchemeStatus;

pub mod css_value_safety;
pub use css_value_safety::css_value_is_safe;

pub mod reserved_namespace;
pub use reserved_namespace::{
    BLESSED_PUBLISHER, RESERVED_MODULE_PREFIXES, RESERVED_PACKAGE_PREFIXES,
    is_reserved_module_path, reserved_package_prefix_of, reserved_prefix_of,
};

/// Classification of a kernel variant by which compiler / runtime subsystem
/// owns its emission.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum KernelClass {
    /// String, Char, Math, List, Maybe, Result, Dict, Set, Bytes, Encoding,
    /// Json*, Crypto, Uuid, Jwt, Task combinators, Io, Time (non-TEA),
    /// System, Random, File, Http — everything that does not belong to a
    /// specialised subsystem.
    Pure,
    /// `Ipe.Db` / `Db.Decode` kernels.
    Db,
    /// `Ipe.Http.Server` / Middleware / `RateLimit` kernels.
    Server,
    /// `Cmd` / `Sub` / `Time.every` TEA wiring kernels, including reserved
    /// pub/sub variants.
    Tea,
    /// `Ipe.Ui` / `Ipe.Html` element and attribute builders.
    Ui,
    /// `Ipe.Web` app-entry kernels.
    Web,
    /// Terminal rendering family — the `Tui.tea` / `Cli.tea` app-entry kernels
    /// and their `onKey` / `onLine` companions.
    Terminal,
    /// Reserved for the FFI kernel tier.
    Ffi,
}

/// A conditionally-vendored runtime feature-module that a kernel's emitted
/// symbol lives in but whose emit-`class` does NOT already pull in.
///
/// The backend trims the emitted `ipe_runtime/mod.rs` to a base set and appends
/// feature-modules per `uses_*` flag. A kernel's emit [`KernelClass`] drives its
/// codegen dispatch, but is NOT the same fact as "which vendored module defines
/// the symbol I emit": `Cmd.publish` is `class = Tea` yet its `cmd_publish`
/// symbol lives in `web::pubsub`; `HttpStream.chunks` is `class = Pure` yet its
/// `sub_subscribe_stream` symbol lives in `http_stream`. When those two facts
/// diverge, the module the symbol needs must be declared independently of the
/// class — otherwise `ipe` accepts the program (exit 0) but the emitted crate
/// fails `cargo build` (E0425/E0412), the module-set SEAL breach class.
///
/// This is the SINGLE source of truth for that divergence: [`KernelFn::required_runtime_module`]
/// returns it, and the lowerer's per-program kernel scan sets the matching
/// `uses_*` flag from it. A kernel whose symbol lives in the module its class
/// already pulls in returns `None` — no second table to keep in sync.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RuntimeModule {
    /// The `web` feature-module (`ipe_runtime::web::*`, incl. `pubsub`).
    /// Declared by the `uses_web` `mod.rs` append.
    Web,
    /// The `server` feature-module set (`ipe_runtime::server` +
    /// `server_stream` + `http_stream`). Declared by the `uses_server` append.
    Server,
    /// The `cache` feature-module (`ipe_runtime::cache`, whose `cache_*`
    /// functions, `CacheCfg` / `CacheStats` structs, and `IpeCacheHandle` enum
    /// the emitted code references). Declared by the `uses_cache` append.
    Cache,
    /// The `random` feature-module (`ipe_runtime::random`, whose `random_*`
    /// draw functions the emitted code references). Declared by the `uses_random`
    /// append.
    Random,
}

/// The event-payload shape of a `Ipe.Html.Events` builder.
///
/// Drives both the constrain scheme (the argument type) and the backend emit
/// arm (which `html::Event` variant to construct). Making the shape an ADT —
/// rather than re-deriving it from the kernel name at each site — keeps the
/// scheme and the emit in lockstep and makes an unhandled shape a
/// non-exhaustive-match error.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum HtmlEventShape {
    /// Zero wire args — the `Msg` dispatches as-is. `msg -> Attribute msg`.
    /// Constructs `Event::OnMsg(name, msg)`.
    Msg,
    /// Value-carrying — the handler receives the input string.
    /// `(String -> msg) -> Attribute msg`. Constructs `Event::OnString`.
    String,
    /// Checkbox state — the handler receives the checked bool.
    /// `(Bool -> msg) -> Attribute msg`. Constructs `Event::OnBool`.
    Bool,
    /// Heterogeneous payload whose handler type is DECOUPLED from `msg`
    /// (`onSubmit`: `a -> Attribute msg`). `msg`/the payload type stay free at
    /// the Ipê/HM level only; the codegen-side runtime constructor
    /// (`html_on_raw_`) now builds `Event::OnForm` with the concrete payload
    /// type recovered via Rust generic inference — never `Arc<dyn Any>` at
    /// runtime.
    Raw,
}

/// Per-variant metadata returned by [`StdlibKernel::decl`].
///
/// All fields are `'static` — the struct is `Copy` and can be embedded in
/// `const` contexts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StdlibDecl {
    /// The canonical qualifier used in the canon `QUALIFIERS` table
    /// (e.g. `"String"`, `"Math"`).
    ///
    /// Qualifiers starting with `'_'` are internal or not-yet-registered and
    /// are excluded from the canon-equality tripwire test.
    pub qualifier: &'static str,
    /// The canonical function name (e.g. `"fromInt"`, `"pi"`).
    pub name: &'static str,
    /// Ipê-level arity: number of arguments before the result.
    pub arity: u8,
    /// Which subsystem owns emission of this kernel.
    pub class: KernelClass,
    /// Name of the Rust runtime symbol that implements this kernel.
    ///
    /// This field is the single source of truth for the emitted symbol.
    /// It is copied verbatim into [`KernelDef::runtime_fn`] at construction.
    /// `ipe_backend_rust::naming::kernel_name` is then a zero-cost projection
    /// that reads `k.def().runtime_fn` — pinned equal to this field for every
    /// kernel by the `kernel_name_delegates_to_def_runtime_fn` test in that
    /// crate. (`ipe_kernels` is a leaf crate and may not depend on the backend,
    /// so the delegation flows from kernel → backend, never the reverse.)
    pub emit: &'static str,
    /// Whether [`Self::emit`] takes the first two arguments in Ipê order or swapped.
    pub arg_order: ArgOrder,
}

/// The order in which a kernel's runtime function takes its Ipê arguments.
///
/// Declared on every registry row beside the runtime symbol, with no default, so
/// a kernel whose runtime signature diverges from its Ipê signature cannot be
/// added without saying so. The build asserts every [`Self::ContainerFirst`] row
/// is an arity-2 kernel whose Ipê scheme takes a function first
/// ([`container_first_kernels_take_a_function_first`]); the runtime crate's
/// symbol-resolution test checks each declaration against the runtime
/// function's parameter list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArgOrder {
    /// The runtime function takes the arguments in the Ipê call order.
    IpeOrder,
    /// The runtime function takes the container first and the function second.
    ///
    /// Ipê's `Maybe.map f m` is `ipe_maybe_map(m, f)` in the runtime: the backend
    /// reverses the rendered arguments, and every lowering analysis that orders
    /// uses (the last-use clone rewrite, the fn-value move walk) visits the
    /// arguments in that same reversed order, so the container's reads come
    /// before the function's captures in both.
    ContainerFirst,
}

/// The app surface a program's entry `main` pins.
///
/// Each TEA surface runs its own loop and owns its own `Cmd` / `Sub` import path
/// (`Ipe.Tea.<Surface>.{Cmd,Sub}`). The shared `Ipe.Tea.Terminal.{Cmd,Sub}`
/// re-export names no surface; it serves both terminal surfaces. `Script` is a
/// `main` that heads on no app entry.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum AppSurface {
    /// `Web.tea` / `Web.appWith` / `Web.embed`.
    Web,
    /// A `Web` app delivered to a desktop webview host.
    WebView,
    /// `Tui.tea` — the full-screen terminal loop.
    Tui,
    /// `Cli.tea` — the line-oriented terminal loop.
    Cli,
    /// `Worker.tea` — the view-less loop.
    Worker,
    /// A plain `main : Task Error ()`.
    Script,
}

impl AppSurface {
    /// The surface's segment in its `Ipe.Tea.<Surface>` import path.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Web => "Web",
            Self::WebView => "WebView",
            Self::Tui => "Tui",
            Self::Cli => "Cli",
            Self::Worker => "Worker",
            Self::Script => "Script",
        }
    }

    /// The app surface an `Ipe.Tea.<segment>` path segment names.
    ///
    /// `Terminal` is the shared terminal re-export, not a surface, so it (and any
    /// unrecognised segment) yields `None`.
    #[must_use]
    pub fn from_segment(segment: &str) -> Option<Self> {
        match segment {
            "Web" => Some(Self::Web),
            "WebView" => Some(Self::WebView),
            "Tui" => Some(Self::Tui),
            "Cli" => Some(Self::Cli),
            "Worker" => Some(Self::Worker),
            _ => None,
        }
    }

    /// Whether an app on this surface may import `Ipe.Tea.<segment>.{Cmd,Sub}`.
    ///
    /// Only its own surface's modules qualify, plus the shared
    /// `Ipe.Tea.Terminal.{Cmd,Sub}` for either terminal surface.
    #[must_use]
    pub fn admits_cmd_sub_of(self, segment: &str) -> bool {
        Self::from_segment(segment).map_or_else(
            || segment == "Terminal" && matches!(self, Self::Tui | Self::Cli),
            |imported| imported == self,
        )
    }
}

/// A reference to the HM type scheme of a kernel, without carrying the scheme
/// itself.
///
/// The scheme cannot be a `'static` value: it is built from interned `Symbol`s
/// that exist only after the `Interner` runs, and some schemes are
/// row-polymorphic (fresh unification vars). So a [`KernelDef`] identifies its
/// scheme by KEY — the kernel variant itself — and the scheme builder
/// (`ipe_types::constrain`, where the `Interner`/`Builtins`/`UnionFind` live)
/// resolves the key to a concrete `Ty`. Keeping the key as the variant means the
/// row binds the scheme without `ipe_kernels` gaining a `types` dependency.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SchemeKey(pub StdlibKernel);

/// A built-in type constructor named structurally, by tag rather than by an
/// interned `Symbol`.
///
/// A [`TyShape`] cannot reference `ipe_types::Ty`'s interned `Symbol`s — those
/// exist only after the `Interner` runs, and `ipe_kernels` is a leaf crate that
/// must not depend on `ipe_types`. So a shape names each built-in constructor by
/// this `'static` tag, and the single interpreter in `ipe_types` resolves the
/// tag against its `Builtins` symbol cache.
///
/// Only the tags a structural kernel scheme references are listed; a scheme that
/// needs another built-in adds its tag here and an arm in the `ipe_types`
/// interpreter that resolves it.
///
/// Both nullary primitives (`Int`, `Bool`, …, an empty argument slice) and the
/// parametric built-in constructors a polymorphic scheme applies to type
/// arguments (`List a`, `Maybe a`) are named here; the arity is carried by the
/// argument slice of the [`TyShape::Con`] that references the tag, not by the
/// tag itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug, strum::EnumCount)]
pub enum BuiltinTag {
    /// `Int` — the signed-integer primitive.
    Int,
    /// `Float` — the double-precision primitive.
    Float,
    /// `Bool` — the boolean primitive.
    Bool,
    /// `String` — the UTF-8 string primitive.
    String,
    /// `Char` — the Unicode-scalar primitive.
    Char,
    /// `Bytes` — the opaque byte-buffer primitive.
    Bytes,
    /// `List` — the built-in sequence constructor, applied to one element type.
    List,
    /// `Maybe` — the built-in optional constructor, applied to one payload type.
    Maybe,
    /// `Result` — the built-in fallible constructor, applied to its error and
    /// success payload types (`Result e a`).
    Result,
    /// `Set` — the built-in ordered-set constructor, applied to one element type.
    Set,
    /// `Dict` — the built-in ordered-map constructor, applied to its key and
    /// value types (`Dict k v`).
    Dict,
    /// `Order` — the nullary three-way-comparison result constructor
    /// (`LT` / `EQ` / `GT`).
    Order,
    /// `Error` — the nullary runtime `IpeError` value type (the implicit error
    /// channel of every `Task` and the payload of the `Result Error _` schemes).
    Error,
    /// `ErrorKind` — the nullary classified-error-kind union.
    ErrorKind,
    /// `ErrorDetails` — the nullary structured-error-detail union.
    ErrorDetails,
    /// `BackoffStrategy` — the four-constructor retry-strategy ADT
    /// (`Linear | LinearWithJitter | Exponential | ExponentialWithJitter`).
    BackoffStrategy,
    /// `Step` — `Ipe.Task`'s two-constructor loop step `Continue s | Done a`,
    /// applied to its state and result types.
    TaskStep,
    /// `Decimal` — the nullary fixed-point decimal value type.
    Decimal,
    /// `Task` — the effect constructor `Task a` (its error channel is the
    /// implicit `Error`), applied to its result payload type.
    Task,
    /// `Cmd` — the TEA outbound-command constructor `Cmd msg`, applied to the
    /// message type.
    Cmd,
    /// `Sub` — the TEA subscription constructor `Sub msg`, applied to the
    /// message type.
    Sub,
    /// `Topic` — the phantom publish/subscribe topic-handle constructor
    /// `Topic a`, applied to the shared payload type.
    Topic,
    /// `Decoder` — the opaque row/JSON/config decoder constructor `Decoder a`,
    /// applied to the decoded result type.
    Decoder,
    /// `Db` — the nullary opaque database-connection handle.
    Db,
    /// `SqlValue` — the nullary opaque typed SQL bind-value.
    SqlValue,
    /// `SqlField` — the nullary opaque typed SQL column-assignment value.
    SqlField,
    /// `SqlFragment` — the nullary opaque validated SQL WHERE-fragment.
    SqlFragment,
    /// `ProjectionTerm` — the typed projection-descriptor ADT for `selectNamed`.
    /// Defined in `ipe_runtime::db`; aliased into the Spine by the backend.
    ProjectionTerm,
    /// `ProjectionOperand` — companion to `ProjectionTerm` for `CoalesceTerm` operands.
    /// Defined in `ipe_runtime::db`; aliased into the Spine by the backend.
    ProjectionOperand,
    /// `Secret` — the nullary opaque sealed secret-string.
    Secret,
    /// `Path` — the nullary opaque validated filesystem path.
    Path,
    /// `Regex` — the nullary opaque compiled regular-expression handle.
    Regex,
    /// `Url` — the nullary opaque validated URL.
    Url,
    /// `Relative` — the nullary opaque validated same-origin relative reference
    /// (`Ipe.Url`'s path + optional query + optional fragment projection),
    /// distinct from the always-absolute `Url`.
    UrlRelative,
    /// `Dsn` — the nullary opaque validated database-connection descriptor.
    Dsn,
    /// `DbLocation` — the nullary opaque typed database location `Db.open`
    /// takes.
    DbLocation,
    /// `Connection` — the external-database connection handle constructor
    /// `Connection mode`, applied to its phantom access-mode tag
    /// ([`Self::ConnReadOnly`] / [`Self::ConnReadWrite`]). Distinct from the app's
    /// `Db`; the access mode is erased at emit (one concrete pool per position).
    Connection,
    /// `ReadOnly` — the nullary phantom access-mode marker for a read-only
    /// external connection. Appears only as `Connection`'s parameter; never a
    /// standalone runtime value (phantom, erased at emit).
    ConnReadOnly,
    /// `ReadWrite` — the nullary phantom access-mode marker for a mutable external
    /// connection. Appears only as `Connection`'s parameter; never a standalone
    /// runtime value (phantom, erased at emit).
    ConnReadWrite,
    /// `Setting` — the runtime-config carrier constructor `Setting shape`, applied
    /// to its phantom shape marker ([`Self::ShapeWeb`] / [`Self::ShapeWebView`] /
    /// [`Self::ShapeTerminal`], or a free type variable for a cross-cutting
    /// `Setting any`). The `shape` distinguishes a `Web`-only setting from a
    /// `Terminal`-only one at inference and is erased at emit (one concrete
    /// `ipe_runtime::app_config::Setting` per position).
    Setting,
    /// `Web` — the nullary phantom shape marker for the web shape. Appears only as
    /// [`Self::Setting`]'s argument; never a standalone runtime value (phantom,
    /// erased at emit).
    ShapeWeb,
    /// `WebView` — the nullary phantom shape marker for the webview shape. Appears
    /// only as [`Self::Setting`]'s argument; never a standalone runtime value.
    ShapeWebView,
    /// `Terminal` — the nullary phantom shape marker for the terminal shape.
    /// Appears only as [`Self::Setting`]'s argument; never a standalone value.
    ShapeTerminal,
    /// `Program` — the shape-carrier constructor `Program shape msg`, the uniform
    /// result type of every TEA entry (`Web.tea` → `Program Web msg`, `Tui.tea` →
    /// `Program Tui msg`, `Cli.tea` → `Program Cli msg`). Arity 2: the phantom
    /// `shape` tag ([`Self::ProgramShapeWeb`] / [`Self::ProgramShapeTui`] /
    /// [`Self::ProgramShapeCli`]) is compile-time only and erased at lower to the
    /// existing per-shape app leaf ([`Self::WebApp`] / [`Self::TuiApp`] /
    /// [`Self::CliApp`]); the `msg` argument is likewise erased (like `Setting
    /// shape`), so a `Program` carries no emitted runtime state of its own.
    Program,
    /// `Web` — the nullary phantom program-shape tag for the web shape. Appears
    /// only as [`Self::Program`]'s first argument; never a standalone value
    /// (phantom, erased at lower). Distinct from [`Self::ShapeWeb`], the `Setting`
    /// shape marker, though both interpret to the interned name `Web`.
    ProgramShapeWeb,
    /// `Tui` — the nullary phantom program-shape tag for the terminal-cells shape.
    /// Appears only as [`Self::Program`]'s first argument; never a standalone
    /// value (phantom, erased at lower).
    ProgramShapeTui,
    /// `Cli` — the nullary phantom program-shape tag for the terminal-lines shape.
    /// Appears only as [`Self::Program`]'s first argument; never a standalone
    /// value (phantom, erased at lower).
    ProgramShapeCli,
    /// `Worker` — the nullary phantom program-shape tag for the view-less
    /// co-located worker shape (`Ipe.Tea.Worker.tea` → `Program Worker msg`). Appears
    /// only as [`Self::Program`]'s first argument; never a standalone value
    /// (phantom, erased at lower to the opaque worker leaf). A worker renders no
    /// view and can never reach the sandboxed Spa/wasm bundle.
    ProgramShapeWorker,
    /// `HostMode` — the nullary closed host-bind ADT (`loopback` /
    /// `allInterfaces` / `envDriven`). The sole argument type of `Host.bind`; a
    /// value only ever comes from its three constructor kernels, each of which
    /// projects to the raw `Int` tag `resolve_host_bind` consumes. Making it a
    /// closed type means an out-of-range host-bind tag is a type error rather
    /// than a value the runtime must fall closed on.
    HostMode,
    /// `LogLevel` — the nullary closed log-severity ADT (`debug` / `info` /
    /// `warn` / `error`). The sole argument type of `Log.level`; each
    /// constructor projects to its raw `Int` severity tag.
    LogLevel,
    /// `CsrfMode` — the nullary closed CSRF-policy ADT (`strict` / an inherit
    /// default). The sole argument type of `Web.csrf`. It carries no disabling
    /// variant, so a setting cannot express turning CSRF off — the runtime's
    /// stricter-only monotonicity becomes an unrepresentable-at-the-type-level
    /// property.
    CsrfMode,
    /// `RevocationMode` — the nullary closed revocation-gate ADT (`Off` / `Store`).
    /// The sole argument type of `Web.withRevocation` and `Server.withRevocation`.
    /// Stricter-only monotonic: once `Store`, `Off` is a no-op; erases to `Int`.
    RevocationMode,
    /// `Locale` — the nullary opaque BCP-47 locale handle.
    Locale,
    /// `HttpMethod` — the nullary closed HTTP-method ADT.
    HttpMethod,
    /// `RedirectPolicy` — the redirect-behaviour ADT (`NoRedirects | FollowRedirects Int`).
    RedirectPolicy,
    /// `DbFailure` — the closed database-failure-cause ADT carried by `ErrorDetails.Database`.
    DbFailure,
    /// `AuthError` — the closed, payload-free refusal of `Auth.verifyToken`,
    /// carried by `ErrorDetails.Authentication`:
    /// `Malformed | BadSignature | Expired | NotYetValid | MissingClaim |
    /// Revoked | RevocationUnavailable | TooManyCredentials | SecretTooShort`,
    /// each `Auth.`-qualified.
    AuthError,
    /// `Duration` — the `Ipe.Duration.Duration` opaque non-negative time span
    /// (`Duration Int`, compiled-source), consumed by the `Http.withTimeout`
    /// kernel's typed timeout argument. Homed at `["Ipe", "Duration"]` (see
    /// `builtin_con_module`), mirroring `EmailProvider`.
    Duration,
    /// `CryptoKey` — the nullary opaque role-typed crypto key.
    CryptoKey,
    /// `CryptoMac` — the nullary opaque role-typed MAC output.
    CryptoMac,
    /// `CryptoDigest` — the nullary opaque algorithm-tagged digest output.
    CryptoDigest,
    /// `CryptoAad` — the nullary opaque AEAD associated data (`Crypto.Aad`).
    CryptoAad,
    /// `CryptoCiphertext` — the nullary opaque sealed AEAD value
    /// (`Crypto.Ciphertext`).
    CryptoCiphertext,
    /// `CryptoPublicKey` — the nullary opaque parsed verification key
    /// (`Crypto.PublicKey`).
    CryptoPublicKey,
    /// `CryptoSignature` — the nullary opaque unverified signature bytes
    /// (`Crypto.Signature`).
    CryptoSignature,
    /// `EmailAddress` — the nullary opaque validated email address.
    EmailAddress,
    /// `Principal` — the nullary opaque authenticated subject. No Ipê
    /// constructor: a value only ever comes from the server auth middleware's
    /// mint, so it is never buildable by an Ipê term.
    Principal,
    /// `Claims` — the nullary opaque JWT claims accumulator.
    Claims,
    /// `Algorithm` — the nullary opaque JWT signing-algorithm descriptor.
    Algorithm,
    /// `Value` — the nullary opaque JSON node (`Value = any`) the
    /// `JsonEnc.*` encoders produce and consume.
    JsonValue,
    /// `StreamId` — the nullary opaque HTTP-stream registry handle.
    StreamId,
    /// `StreamWriter` — the nullary opaque server-side streaming-response
    /// writer handle.
    StreamWriter,
    /// `WsServer` — the nullary opaque per-peer WebSocket-server handle.
    WsServer,
    /// `WsServerCfg` — the nullary opaque WebSocket-server configuration.
    WsServerCfg,
    /// `ServerRequest` — the nullary opaque inbound HTTP-server request.
    ServerRequest,
    /// `ServerCookie` — the nullary opaque HTTP-server cookie.
    ServerCookie,
    /// `ServerRoute` — the nullary opaque HTTP-server route.
    ServerRoute,
    /// `AuthConfig` — the nullary opaque authed-route configuration. Built only
    /// through `Server.authConfig`; never buildable by an Ipê term directly.
    AuthConfig,
    /// `TokenSource` — the nullary opaque authed-route token-source descriptor.
    /// Built only through the `Server` token-source kernels.
    TokenSource,
    /// `Attribute` — the `Ipe.Ui` attribute constructor `Attribute msg`, applied
    /// to the message type. Empty-module (unqualified), distinct from
    /// [`Self::HtmlAttribute`], which shares the same interned `Attribute` name
    /// but carries a module path so the lowerer selects the `Html` variant.
    UiAttribute,
    /// `Attribute` — the `Ipe.Html` attribute constructor `Attribute msg`. Shares
    /// the interned `Attribute` name with [`Self::UiAttribute`] but is
    /// MODULE-QUALIFIED with the `Html` constructor symbol, so `ir_type_from_ty`
    /// disambiguation resolves it to the `Html` attribute variant that every
    /// `Ipe.Html` node kernel takes. Its interpreted `Con` carries a non-empty
    /// module path (see `builtin_con_module`).
    HtmlAttribute,
    /// `View` — the engine-tagged view carrier `View engine msg`. Arity 2: the
    /// first argument is an engine tag drawn from the CLOSED `{Web, Tui, Cli}`
    /// set (the same phantom shape tags [`Self::ProgramShapeWeb`] /
    /// [`Self::ProgramShapeTui`] / [`Self::ProgramShapeCli`] `Program` carries),
    /// the second is the message type. It is the SSOT surface for every
    /// engine's view: `View Web msg` IS the DOM view (`Element msg`), `View Tui
    /// msg` the terminal-cells view (`Screen msg`), `View Cli msg` the
    /// line-oriented view (`Lines msg`). The engine tag is phantom and erases at
    /// lower — a `View <tag> msg` lowers to the tag's existing `IrType::Ui`
    /// ctor ([`ipe_ir::UiCtor::Element`] / `Cells` / `CliLines`) — so its IR is
    /// byte-identical to the per-engine name. A cross-engine view (`View Tui
    /// msg` where `View Web msg` is expected) fails unification on the distinct
    /// engine tag; an unconstrained engine leaves the tag variable unsolved and
    /// is rejected, never defaulted.
    View,
    /// `Element` — the `Ipe.Ui` element constructor `Element msg`, applied to the
    /// message type. Retained as the canon alias `View Web msg`.
    UiElement,
    /// `Cells` — the Tui-only view type constructor `Screen msg` (exposed name).
    /// Distinct from `Element msg`; produced exclusively by `Ipe.Ui.Tui.*`
    /// builders and consumed only by `Tui.tea`'s view field. The internal tag
    /// keeps the `Cells` spelling (the rendering model); the user-facing type is
    /// `Screen`.
    Cells,
    /// `TuiAttr` — the cell-native attribute type constructor
    /// `Ipe.Ui.Tui.Attribute msg`. Distinct from the DOM `UiAttribute`:
    /// only terminal-honorable attributes inhabit it, so a DOM attribute is
    /// unnameable in a `Screen` view (a type error, never a silent drop).
    TuiAttr,
    /// `Lines` — the Cli-only line-oriented view type constructor `Lines msg`
    /// (exposed name `Lines`). Distinct from both `Element msg` and `Screen msg`;
    /// produced exclusively by `Ipe.Ui.Cli.*` builders. Line-scoped: it has
    /// no 2D geometry, so a cell-grid or DOM builder is unnameable in it.
    CliLines,
    /// `CliAttr` — the line-native attribute type constructor
    /// `Ipe.Ui.Cli.Attribute msg`. Only line-scoped styles inhabit it
    /// (bold/underline/dim/reverse/colour), so a 2D cell attribute or a DOM
    /// attribute is unnameable in a `Lines` view (a type error, never a drop).
    CliAttr,
    /// `Color` — the unified opaque colour value type, `ipe_runtime::color::Color`.
    /// The single carrier shared by every surface (`Ui`/`Html`/`Css`/`Tui`/`Cli`);
    /// produced by the `Ipe.Color` constructor/manipulation kernels.
    Color,
    /// `ColorError` — the typed parse-error channel of the string-input colour
    /// constructors (`fromHex` / `fromName`), `ipe_runtime::color::ColorError`.
    ColorError,
    /// `TermProfile` — the terminal capability profile `Color.toAnsi` targets,
    /// `ipe_runtime::color::TermProfile`. Nullary.
    TermProfile,
    /// `AnsiColor` — the terminal colour type, `ipe_runtime::color::AnsiColor`.
    /// Built by the `Ipe.Color` palette constructors (`black`…`brightWhite`,
    /// `default`, `rgb`) and yielded by `Color.toAnsi`; the argument type of the
    /// Tui and Cli `color` / `bg` builders. Nullary.
    AnsiColor,
    /// `WcagLevel` — the WCAG conformance level `Color.meetsWcag` checks against
    /// (`aa` / `aaa`), `ipe_runtime::color::WcagLevel`. Nullary.
    WcagLevel,
    /// `TextSize` — the text-size band a WCAG threshold applies to
    /// (`normalText` / `largeText`), `ipe_runtime::color::TextSize`. Nullary.
    TextSize,
    /// `Deficiency` — the colour-vision deficiency `Color.simulate` previews,
    /// `ipe_runtime::color::Deficiency`. Nullary.
    Deficiency,
    /// `CustomElement` — the JS-widget boundary constructor `CustomElement down up`,
    /// applied to its sealed down-state and up-event types. Empty-module
    /// (unqualified); an opaque handle produced only by the reserved `CustomElement.fromFile`
    /// constructor and consumed only by `CustomElement.node`. Never serialisable, never
    /// storable in a `Model` (it fails the plain-value gate like a function).
    CustomElement,
    /// `Html` — the `Html msg` constructor shared by `Ipe.Html` and the `Ipe.Ui`
    /// render entry points, applied to the message type.
    Html,
    /// `Length` — the nullary `Ipe.Ui` length value type.
    UiLength,
    /// `Color` — the nullary `Ipe.Ui` colour value type.
    UiColor,
    /// `Description` — the nullary `Ipe.Ui` semantic-description value type.
    UiDescription,
    /// `PseudoClass` — the nullary `Ipe.Ui` pseudo-class-selector value type.
    UiPseudoClass,
    /// `Label` — the `Ipe.Ui.Input` label constructor `Label msg`, applied to the
    /// message type.
    InputLabel,
    /// `Placeholder` — the `Ipe.Ui.Input` placeholder constructor `Placeholder
    /// msg`, applied to the message type.
    InputPlaceholder,
    /// `RadioOption` — the `Ipe.Ui.Input` radio-option constructor `RadioOption
    /// msg`, applied to the message type.
    InputRadioOption,
    /// `WebReq` — the opaque request handle threaded through `Web.tea`'s `init`
    /// field. Nullary.
    WebReq,
    /// `SessionHandle` — the opaque handle addressing one bounded `Ipe.Ffi.Js`
    /// session stream. Nullary. Obtained ONLY from `Js.openSession`; no Ipê
    /// constructor, so cross-handle addressing is unrepresentable. Backed by the
    /// runtime session id (`i64`).
    SessionHandle,
    /// `WebRoute` — the route descriptor `WebRoute page`, applied to the page
    /// type. Carried by the `routes` field of the `Web.tea` cfg record.
    WebRoute,
    /// `EmailProvider` — the provider handle `Email.send` takes before the
    /// `EmailMessage`. Nullary, and module-qualified with its `Ipe.Email` home
    /// (see `builtin_con_module`) so a point-free `send` reference lowers to the
    /// runtime-backed enum instead of an unhomed unknown-builtin `Con`.
    EmailProvider,
    // ── Shape opaque app-leaf type constructors ──────────────────────────────
    /// `WebApp` — opaque app handle returned by `Web.tea` / `Web.appWith`. Nullary; backed by `ipe_runtime::tea::WebApp` (served) or
    /// `ipe_runtime::tea::WebViewApp` (webview-native `web desktop` host).
    WebApp,
    /// `TuiApp` — opaque app handle returned by `Tui.tea`. Nullary;
    /// backed by `ipe_runtime::tea::TuiApp`.
    TuiApp,
    /// `CliApp` — opaque app handle returned by `Cli.tea`. Nullary;
    /// backed by `ipe_runtime::tea::CliApp`.
    CliApp,
    // ── Ipe.Db.Store query-algebra ADTs ──────────────────────────────────────
    // Each is homed at `["Ipe", "Db", "Store"]` (see `builtin_con_module`) so a
    // point-free reference lowers to the emitted enum, exactly as the accessor
    // query / schema / policy leaves require.
    /// `Store` — the classified queryable table `Store row`, applied to its row
    /// type. Homed at `Ipe.Db.Store`.
    DbStore,
    /// `Draft` — the unclassified table `Draft row`, applied to its row type.
    /// Homed at `Ipe.Db.Store`.
    DbDraft,
    /// `Joined` — the two-store inner-join `Joined a b`, applied to both sides'
    /// row types. Homed at `Ipe.Db.Store`.
    DbJoined,
    /// `Select` — the column-projection `Select row`, applied to the projected
    /// shape. Homed at `Ipe.Db.Store`.
    DbSelect,
    /// `Policy` — the row-security policy algebra `Policy row`, applied to its
    /// phantom row type. Homed at `Ipe.Db.Store`.
    DbPolicy,
    /// `Cond` — the typed `WHERE`-predicate `Cond row`, applied to the store's
    /// row type. Homed at `Ipe.Db.Store`.
    DbCond,
    /// `Pred` — the row-security predicate algebra `Pred row`, applied to its
    /// phantom row type. The result of the `StoreCorrelate` scheme and the
    /// lambda result the `StoreExistsIn` scheme expects. Homed at `Ipe.Db.Store`.
    DbPred,
    /// `Secured` — the classified, policy-attached table `Secured row`, applied
    /// to its row type. The first argument of the `StoreExistsIn` scheme (the
    /// referenced share store whose own read policy composes into the subquery).
    /// Homed at `Ipe.Db.Store`.
    DbSecured,
    /// `Order` — the `Ipe.Db.Store.Order` nullary sort-direction ADT
    /// (`Asc | Desc`), the second argument of `orderByLeft` / `orderByRight`.
    /// Homed at `Ipe.Db.Store`, which keeps it a distinct head from
    /// [`Self::Order`] (the empty-module three-way comparison result) though
    /// both interpret to the interned name `Order`.
    DbOrder,
    /// `Codec` — the `Ipe.Codec.Codec inner` codec ADT, the first parameter of
    /// the `*By` accessor query leaves. Homed at `Ipe.Codec`.
    Codec,
    /// `Remote` — the `Ipe.Remote.Remote req resp` server endpoint, opaque.
    /// Homed at `Ipe.Remote`.
    Remote,
    /// `RemoteAuth` — the `Ipe.Remote.RemoteAuth` session signing key,
    /// opaque. Homed at `Ipe.Remote`.
    RemoteAuth,
}

impl BuiltinTag {
    /// Whether the constructor is an opaque boxed wrapper (`Task`, `Cmd`, `Sub`, `Decoder`).
    ///
    /// A kernel yielding one of these carriers boxes its callback and applies
    /// it later, still at the exact arity of its runtime slot, so its callback
    /// results carry the obligation all the same.
    #[must_use]
    pub const fn is_opaque_boxed_wrapper(self) -> bool {
        matches!(self, Self::Task | Self::Cmd | Self::Sub | Self::Decoder)
    }
}

/// A `'static`, `const`-embeddable representation of a kernel's HM type scheme.
///
/// A [`KernelDef`] carries this beside the row so a kernel's scheme lives with
/// its other facts rather than in a distant `match` in `ipe_types`. `ipe_types`
/// owns the single interpreter that turns a `TyShape` back into a concrete `Ty`,
/// resolving each [`BuiltinTag`] against its interned-symbol cache.
///
/// The vocabulary encodes an arrow spine over built-in constructor applications,
/// anonymous tuples, and records (closed or open-row), with **rank-1
/// scheme-local type variables** ([`Self::Var`]).
/// A scheme var is a `'static` positional index, NOT a solver union-find var:
/// the `ipe_types` interpreter maps each index to a placeholder `Ty::Var`, and
/// generalization / instantiation with fresh solver vars happens LATER at the
/// use site (`instantiate_in`). So the interpreter touches no union-find state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TyShape {
    /// A function arrow `arg -> result`. Nested on the right to build a spine.
    Fun(&'static Self, &'static Self),
    /// A built-in type-constructor application, named by [`BuiltinTag`] with its
    /// (possibly empty) type arguments. A nullary constructor (`Int`, `Bool`, …)
    /// carries an empty argument slice; a parametric one (`List`, `Maybe`)
    /// carries its argument shapes.
    Con(BuiltinTag, &'static [Self]),
    /// An anonymous tuple over an ordered element list, `(e0, e1, …)`. Element
    /// order is significant and preserved: the interpreter materialises the
    /// same-ordered `Ty::Tuple` a hand-built scheme's `Ty::Tuple(vec![…])`
    /// produces. A two-element slice encodes the common pair `(a, b)`.
    Tuple(&'static [Self]),
    /// A record over named fields, closed or open-row. Each field pairs a
    /// [`FieldTag`] (naming the interned field [`ipe_intern::Symbol`] the
    /// interpreter resolves against its `Builtins` cache) with the field's shape.
    /// The interpreter materialises a `Ty::Record` whose `BTreeMap` keys are the
    /// resolved field symbols — insertion into the `BTreeMap` re-sorts by symbol,
    /// so the map's key order is byte-identical to a hand-built one regardless of
    /// the declared slice order. Declared fields are kept in ascending
    /// resolved-symbol order so the byte-identity oracle can also assert order.
    Record {
        /// The named fields, each a `(FieldTag, field-shape)` pair.
        fields: &'static [(FieldTag, &'static Self)],
        /// Closed (exact field set) or open (a row variable absorbs extras).
        tail: RowTailShape,
    },
    /// The empty-tuple unit type `()`. Materialises the interpreter's `Ty::Unit`
    /// — the argument of every `() -> …` kernel and the result payload of a
    /// `Task ()` (`Task Error ()`). A leaf with no children, distinct from a
    /// zero-argument `Con` (it names no interned constructor symbol).
    Unit,
    /// A rank-1 scheme-local type variable, named by a positional index
    /// (`0` → the scheme's first variable `a`, `1` → `b`, …). Repeating the
    /// same index within one scheme denotes the SAME variable — the interpreter
    /// resolves each index to the identical placeholder `Ty::Var`, so both `a`s
    /// in `List a -> List b`'s shape share one variable. The index is the raw the
    /// interpreter puts on the placeholder `Ty::Var`.
    Var(u8),
}

/// The tail of a record [`TyShape`] — closed (exact fields) or open (a row
/// variable absorbs additional fields).
///
/// Mirrors `ipe_types::RowTail`, kept in the leaf `ipe_kernels` crate so a
/// record shape is `const`-embeddable without an `ipe_types` dependency. The
/// interpreter maps [`Self::Closed`] to `RowTail::Closed` and [`Self::Open`] to
/// `RowTail::Open(raw)` over the same scheme-local variable index space as
/// [`TyShape::Var`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowTailShape {
    /// Exact field set — no extension variable.
    Closed,
    /// Extra fields flow into the scheme-local row variable named by this
    /// positional index (the same index space as [`TyShape::Var`]).
    Open(u8),
}

/// `Ipe.Http`'s `HttpResponse { body, headers, status }`.
///
/// One value is both the exported alias body and the result the `Http` request
/// kernels return.
pub const HTTP_RESPONSE: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::HttpBody, &TyShape::Con(BuiltinTag::String, &[])),
        (
            FieldTag::HttpHeaders,
            &TyShape::Con(
                BuiltinTag::Dict,
                &[
                    TyShape::Con(BuiltinTag::String, &[]),
                    TyShape::Con(BuiltinTag::String, &[]),
                ],
            ),
        ),
        (FieldTag::HttpStatus, &TyShape::Con(BuiltinTag::Int, &[])),
    ],
    tail: RowTailShape::Closed,
};

/// `Ipe.Http`'s `HttpBytesResponse { body, headers, status }`, `body : Bytes`.
pub const HTTP_BYTES_RESPONSE: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::HttpBody, &TyShape::Con(BuiltinTag::Bytes, &[])),
        (
            FieldTag::HttpHeaders,
            &TyShape::Con(
                BuiltinTag::Dict,
                &[
                    TyShape::Con(BuiltinTag::String, &[]),
                    TyShape::Con(BuiltinTag::String, &[]),
                ],
            ),
        ),
        (FieldTag::HttpStatus, &TyShape::Con(BuiltinTag::Int, &[])),
    ],
    tail: RowTailShape::Closed,
};

/// A type alias a stdlib kernel module exports.
///
/// `module` is the canonical qualifier of the exporting module (`"Http"`);
/// the body is closed and parameterless.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KernelTypeAlias {
    /// The canonical qualifier of the exporting kernel module.
    pub module: &'static str,
    /// The alias name.
    pub name: &'static str,
    /// The alias body.
    pub body: &'static TyShape,
}

/// Every type alias a stdlib kernel module exports.
pub const KERNEL_TYPE_ALIASES: &[KernelTypeAlias] = &[
    KernelTypeAlias {
        module: "Http",
        name: "HttpResponse",
        body: &HTTP_RESPONSE,
    },
    KernelTypeAlias {
        module: "Http",
        name: "HttpBytesResponse",
        body: &HTTP_BYTES_RESPONSE,
    },
];

/// Byte equality of two strings, usable in a `const` context.
const fn alias_str_eq(a: &str, b: &str) -> bool {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        match (a.split_first(), b.split_first()) {
            (Some((x, a_rest)), Some((y, b_rest))) => {
                if *x != *y {
                    return false;
                }
                a = a_rest;
                b = b_rest;
            }
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// Whether no two aliases share a `(module, name)` pair.
const fn alias_pairs_unique(aliases: &[KernelTypeAlias]) -> bool {
    let mut rest = aliases;
    while let Some((first, more)) = rest.split_first() {
        let mut others = more;
        while let Some((other, tail)) = others.split_first() {
            if alias_str_eq(first.module, other.module) && alias_str_eq(first.name, other.name) {
                return false;
            }
            others = tail;
        }
        rest = more;
    }
    true
}

/// Whether `shape` is a closed tree of empty-home builtin constructors.
///
/// A `Con` must name a tag whose scheme home is [`KernelHome::Builtin`]; a
/// `Var`, a `Fun` and a record are refused.
const fn alias_tree_closed(shape: &TyShape) -> bool {
    match shape {
        TyShape::Con(tag, args) => {
            if !matches!(tag.scheme_home(), KernelHome::Builtin) {
                return false;
            }
            alias_trees_closed(args)
        }
        TyShape::Tuple(items) => alias_trees_closed(items),
        TyShape::Unit => true,
        TyShape::Fun(..) | TyShape::Record { .. } | TyShape::Var(_) => false,
    }
}

/// Whether every shape in `shapes` is a closed builtin tree.
const fn alias_trees_closed(shapes: &[TyShape]) -> bool {
    let mut rest = shapes;
    while let Some((first, more)) = rest.split_first() {
        if !alias_tree_closed(first) {
            return false;
        }
        rest = more;
    }
    true
}

/// Whether every alias body is a closed record of trees, or a tree.
const fn alias_bodies_closed(aliases: &[KernelTypeAlias]) -> bool {
    let mut rest = aliases;
    while let Some((alias, more)) = rest.split_first() {
        let closed = match alias.body {
            TyShape::Record {
                fields,
                tail: RowTailShape::Closed,
            } => {
                let mut fs: &[(FieldTag, &TyShape)] = fields;
                let mut ok = true;
                while let Some(((_, field), tail)) = fs.split_first() {
                    if !alias_tree_closed(field) {
                        ok = false;
                    }
                    fs = tail;
                }
                ok
            }
            TyShape::Record { .. } => false,
            other => alias_tree_closed(other),
        };
        if !closed {
            return false;
        }
        rest = more;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if two kernel aliases share a `(module, name)` pair [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    alias_pairs_unique(KERNEL_TYPE_ALIASES),
    "two KERNEL_TYPE_ALIASES rows share a (module, name) pair",
);

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel alias body holds a variable, an arrow, an open row or a module-homed constructor [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    alias_bodies_closed(KERNEL_TYPE_ALIASES),
    "a KERNEL_TYPE_ALIASES body is not a closed tree of empty-home builtins",
);

/// Whether scheme variable `var` occurs in `shape` at a position a reader holding the interner aligns.
///
/// Every position [`shape_aligns_var`] counts, plus a record field: the
/// lowerer resolves a field's [`FieldTag::text`] against the solved record's
/// field names, so a variable a record argument alone carries (a TEA app
/// config's model) is still read at a reference.
#[must_use]
pub const fn shape_reaches_var(shape: &TyShape, var: u8) -> bool {
    match shape {
        TyShape::Var(v) => *v == var,
        TyShape::Fun(arg, res) => shape_reaches_var(arg, var) || shape_reaches_var(res, var),
        TyShape::Con(_, items) | TyShape::Tuple(items) => {
            let mut rest: &[TyShape] = items;
            while let Some((item, tail)) = rest.split_first() {
                if shape_reaches_var(item, var) {
                    return true;
                }
                rest = tail;
            }
            false
        }
        TyShape::Record { fields, .. } => {
            let mut rest = *fields;
            while let Some(((_, field), tail)) = rest.split_first() {
                if shape_reaches_var(field, var) {
                    return true;
                }
                rest = tail;
            }
            false
        }
        TyShape::Unit => false,
    }
}

/// Whether scheme variable `var` occurs in `shape` at a position that aligns positionally with a solved type.
///
/// An arrow side, a constructor argument, and a tuple element align by
/// position; a record field is keyed by an interned symbol this leaf crate
/// cannot name, so an occurrence only under a record does not count.
#[must_use]
pub const fn shape_aligns_var(shape: &TyShape, var: u8) -> bool {
    match shape {
        TyShape::Var(v) => *v == var,
        TyShape::Fun(arg, res) => shape_aligns_var(arg, var) || shape_aligns_var(res, var),
        TyShape::Con(_, items) | TyShape::Tuple(items) => {
            let mut rest: &[TyShape] = items;
            while let Some((item, tail)) = rest.split_first() {
                if shape_aligns_var(item, var) {
                    return true;
                }
                rest = tail;
            }
            false
        }
        TyShape::Record { .. } | TyShape::Unit => false,
    }
}

/// Whether `shape` is exactly the scheme variable `var`.
const fn is_var(shape: &TyShape, var: u8) -> bool {
    matches!(shape, TyShape::Var(v) if *v == var)
}

/// Whether some shape of `items` is exactly the scheme variable `var`.
const fn items_hold_var(items: &[TyShape], var: u8) -> bool {
    let mut rest = items;
    while let Some((item, tail)) = rest.split_first() {
        if is_var(item, var) {
            return true;
        }
        rest = tail;
    }
    false
}

/// Whether some shape of `items` stores `var` ([`shape_stores_var`]).
const fn items_store_var(items: &[TyShape], var: u8) -> bool {
    let mut rest = items;
    while let Some((item, tail)) = rest.split_first() {
        if shape_stores_var(item, var) {
            return true;
        }
        rest = tail;
    }
    false
}

/// Whether argument `slot` of the builtin constructor `tag` is a STORAGE slot.
///
/// A storage slot carries a function on the `Arc` storage carrier: a `List` or
/// `Set` element and a `Dict` value. The lowerer's collection flips
/// (`normalize_record_fun_carriers`) consult this predicate, so the scheme-side
/// binding derivation and the emitted carrier read one fact. A `Dict` key, a
/// `Maybe`/`Result` payload, and every other constructor argument keep the
/// direct carrier.
#[must_use]
pub const fn storage_slot(tag: BuiltinTag, slot: usize) -> bool {
    matches!(
        (tag, slot),
        (BuiltinTag::List | BuiltinTag::Set, 0) | (BuiltinTag::Dict, 1)
    )
}

/// Whether storage slot `slot` of `tag` can hold a function at all.
///
/// A `Set` element is `Ord`-bound, which the `Arc<dyn Fn>` carrier is not, so
/// no function ever reaches a mapper through it; every other storage slot
/// ([`storage_slot`]) admits one.
#[must_use]
pub const fn slot_admits_function(tag: BuiltinTag, slot: usize) -> bool {
    storage_slot(tag, slot) && !matches!(tag, BuiltinTag::Set)
}

/// Whether scheme variable `var` sits directly in a function-admitting storage slot of `shape`, at any depth outside an arrow.
///
/// A function-admitting storage slot is a constructor slot
/// [`slot_admits_function`] names, a tuple component, or a record field: the
/// positions the lowerer carries a function on the `Arc` storage carrier and
/// that a function can actually occupy. Any other constructor argument keeps
/// the direct carrier (a `Set` element never holds a function), and an arrow's
/// sides are direct positions, so neither counts — though a storage slot
/// nested under them does.
#[must_use]
pub const fn shape_stores_var(shape: &TyShape, var: u8) -> bool {
    match shape {
        TyShape::Con(tag, items) => {
            let mut rest: &[TyShape] = items;
            let mut slot = 0;
            while let Some((item, tail)) = rest.split_first() {
                if (is_var(item, var) && slot_admits_function(*tag, slot))
                    || shape_stores_var(item, var)
                {
                    return true;
                }
                rest = tail;
                slot += 1;
            }
            false
        }
        TyShape::Tuple(items) => items_hold_var(items, var) || items_store_var(items, var),
        TyShape::Record { fields, .. } => {
            let mut rest = *fields;
            while let Some(((_, field), tail)) = rest.split_first() {
                if is_var(field, var) || shape_stores_var(field, var) {
                    return true;
                }
                rest = tail;
            }
            false
        }
        TyShape::Fun(..) | TyShape::Var(_) | TyShape::Unit => false,
    }
}

/// The `index`-th argument of the curried arrow `shape`, or `None` past its spine.
#[must_use]
pub const fn spine_arg(shape: &TyShape, index: usize) -> Option<&TyShape> {
    let mut cur = shape;
    let mut left = index;
    while let TyShape::Fun(arg, rest) = cur {
        if left == 0 {
            return Some(arg);
        }
        left -= 1;
        cur = rest;
    }
    None
}

/// Whether an argument of a kernel with scheme `shape` other than `arg`, among its first `arity`, stores `var` ([`shape_stores_var`]).
const fn var_stored_elsewhere(shape: &TyShape, arity: usize, arg: usize, var: u8) -> bool {
    let mut other = 0;
    while other < arity {
        if other != arg
            && let Some(collection) = spine_arg(shape, other)
            && shape_stores_var(collection, var)
        {
            return true;
        }
        other += 1;
    }
    false
}

/// Whether parameter `param` of the function argument `arg` of a kernel with scheme `shape` and `arity` binds a stored element.
///
/// Holds when that parameter is a bare scheme variable which another of the
/// kernel's `arity` arguments stores in a function-admitting slot
/// ([`shape_stores_var`]): the kernel
/// feeds the parameter an element read out of that argument, so the
/// parameter's carrier is the element's storage carrier. `List.map`'s `a`,
/// each list of `List.map2`, and the value of `Dict.map` qualify; the
/// `Maybe v` parameter of `Dict.update` is not bare, and a `Dict` key or `Set`
/// element never holds a function, so none of them does. The derivation reads
/// only the scheme, so every schemed higher-order kernel is covered without a
/// list to keep in sync.
#[must_use]
pub const fn mapper_param_binds_stored_element(
    shape: &TyShape,
    arity: u8,
    arg: usize,
    param: usize,
) -> bool {
    let arity = arity as usize;
    if arg >= arity {
        return false;
    }
    let Some(mapper) = spine_arg(shape, arg) else {
        return false;
    };
    if !matches!(mapper, TyShape::Fun(..)) {
        return false;
    }
    let Some(TyShape::Var(var)) = spine_arg(mapper, param) else {
        return false;
    };
    var_stored_elsewhere(shape, arity, arg, *var)
}

/// Whether some scheme variable of the mapper parameter `param` is stored, in a function-admitting slot, by an argument of the kernel other than `arg`.
///
/// Walks every variable of `param` — under an arrow, a constructor, a tuple,
/// or a record (row variable included) — against every storage slot that can
/// hold a function ([`shape_stores_var`]). A variable stored only
/// in a slot that admits no function (a `Set` element) never carries a
/// function into the mapper, so it opens no frontier.
const fn param_reads_stored(param: &TyShape, shape: &TyShape, arity: usize, arg: usize) -> bool {
    match param {
        TyShape::Var(var) => var_stored_elsewhere(shape, arity, arg, *var),
        TyShape::Fun(from, to) => {
            param_reads_stored(from, shape, arity, arg) || param_reads_stored(to, shape, arity, arg)
        }
        TyShape::Con(_, items) | TyShape::Tuple(items) => {
            let mut rest: &[TyShape] = items;
            while let Some((item, tail)) = rest.split_first() {
                if param_reads_stored(item, shape, arity, arg) {
                    return true;
                }
                rest = tail;
            }
            false
        }
        TyShape::Record { fields, tail } => {
            if let RowTailShape::Open(var) = tail
                && var_stored_elsewhere(shape, arity, arg, *var)
            {
                return true;
            }
            let mut rest = *fields;
            while let Some(((_, field), more)) = rest.split_first() {
                if param_reads_stored(field, shape, arity, arg) {
                    return true;
                }
                rest = more;
            }
            false
        }
        TyShape::Unit => false,
    }
}

/// Whether a kernel with scheme `shape` and `arity` feeds a stored element into a mapper parameter the lowerer cannot re-carrier.
///
/// The lowerer's `retype_collection_element_param` aligns exactly the
/// parameters [`mapper_param_binds_stored_element`] names. Any other mapper
/// parameter reading a function-admitting stored variable — a wrapped one
/// (`Dict.update`'s `Maybe v`) — leaves the frontier open, so the kernel must
/// refuse a function element ([`ElementCapability::MapperFrontierOpen`]). Derived from the scheme
/// and the same binding predicate the lowerer consults, so graduation to
/// `CloneOk` needs no hand-maintained list.
#[must_use]
pub const fn mapper_frontier_open(shape: &TyShape, arity: u8) -> bool {
    let wide = arity as usize;
    let mut arg = 0;
    while arg < wide {
        if let Some(mapper @ TyShape::Fun(..)) = spine_arg(shape, arg) {
            let mut param = 0;
            while let Some(read) = spine_arg(mapper, param) {
                if param_reads_stored(read, shape, wide, arg)
                    && !mapper_param_binds_stored_element(shape, arity, arg, param)
                {
                    return true;
                }
                param += 1;
            }
        }
        arg += 1;
    }
    false
}

/// A set of scheme variables that callbacks of a kernel return.
///
/// Holds variable indices below [`Self::CAPACITY`]; adding a larger one marks
/// the set overflowed, which the build rejects for every kernel
/// ([`hof_result_vars_fit`]), so no callback result is silently dropped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CallbackResults {
    mask: u64,
    overflowed: bool,
}

impl CallbackResults {
    /// The exclusive upper bound on a representable variable index.
    pub const CAPACITY: u8 = 64;

    /// The empty set.
    pub const EMPTY: Self = Self {
        mask: 0,
        overflowed: false,
    };

    /// The set with scheme variable `var` added.
    #[must_use]
    pub const fn with(self, var: u8) -> Self {
        match 1_u64.checked_shl(var as u32) {
            Some(bit) if var < Self::CAPACITY => Self {
                mask: self.mask | bit,
                overflowed: self.overflowed,
            },
            _ => Self {
                mask: self.mask,
                overflowed: true,
            },
        }
    }

    /// Whether scheme variable `var` is in the set.
    #[must_use]
    pub const fn contains(self, var: u8) -> bool {
        match 1_u64.checked_shl(var as u32) {
            Some(bit) if var < Self::CAPACITY => self.mask & bit != 0,
            _ => false,
        }
    }

    /// Whether the set holds no variable.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.mask == 0
    }

    /// Whether a variable at or past [`Self::CAPACITY`] was added and lost.
    #[must_use]
    pub const fn overflowed(self) -> bool {
        self.overflowed
    }

    /// The variables of the set, in ascending order.
    pub fn vars(self) -> impl Iterator<Item = u8> {
        (0..Self::CAPACITY).filter(move |var| self.contains(*var))
    }
}

/// The final result of `shape` past every arrow.
const fn final_result(shape: &TyShape) -> &TyShape {
    let mut cur = shape;
    while let TyShape::Fun(_, rest) = cur {
        cur = rest;
    }
    cur
}

/// `found` extended with the variable final result of every callback in `shape`.
///
/// A function is a callback: its final result, when a bare variable, is
/// recorded, and neither its parameters nor a structured result are entered.
/// A constructor argument, a tuple element, and a record field are searched
/// for callbacks they carry (`andMap`'s `Maybe (a -> b)`). An opaque boxed
/// wrapper's argument is its payload, never a callback the kernel applies
/// (`required`'s `Decoder (a -> b)` is the pipeline chain), so it is not
/// entered.
const fn collect_callback_results(shape: &TyShape, found: CallbackResults) -> CallbackResults {
    match shape {
        TyShape::Fun(..) => match final_result(shape) {
            TyShape::Var(var) => found.with(*var),
            TyShape::Fun(..)
            | TyShape::Con(..)
            | TyShape::Tuple(_)
            | TyShape::Record { .. }
            | TyShape::Unit => found,
        },
        TyShape::Con(tag, _) if tag.is_opaque_boxed_wrapper() => found,
        TyShape::Con(_, items) | TyShape::Tuple(items) => {
            let mut acc = found;
            let mut rest: &[TyShape] = items;
            while let Some((item, tail)) = rest.split_first() {
                acc = collect_callback_results(item, acc);
                rest = tail;
            }
            acc
        }
        TyShape::Record { fields, .. } => {
            let mut acc = found;
            let mut rest = *fields;
            while let Some(((_, field), tail)) = rest.split_first() {
                acc = collect_callback_results(field, acc);
                rest = tail;
            }
            acc
        }
        TyShape::Var(_) | TyShape::Unit => found,
    }
}

/// The scheme variables returned by the callbacks among the first `arity` arguments of scheme `shape`.
///
/// Each variable is the final result of a callback the kernel receives, at
/// any depth inside an argument's transparent constructors, tuples, and
/// records; an opaque boxed wrapper's payload is not a callback. A
/// callback whose final result is structured (`a -> Maybe b`) contributes
/// nothing: a curried callback there is already a plain type mismatch.
#[must_use]
pub const fn callback_result_vars(shape: &TyShape, arity: u8) -> CallbackResults {
    let wide = arity as usize;
    let mut found = CallbackResults::EMPTY;
    let mut arg = 0;
    while arg < wide {
        if let Some(param) = spine_arg(shape, arg) {
            found = collect_callback_results(param, found);
        }
        arg += 1;
    }
    found
}

/// The result of scheme `shape` once `arity` arguments are applied, or `None` past its spine.
#[must_use]
pub const fn applied_result(shape: &TyShape, arity: u8) -> Option<&TyShape> {
    let mut cur = shape;
    let mut left = arity;
    while left > 0 {
        let TyShape::Fun(_, rest) = cur else {
            return None;
        };
        cur = rest;
        left -= 1;
    }
    Some(cur)
}

/// Whether every kernel of `kernels` keeps each callback result representable and aligned.
///
/// No callback result may lie past [`CallbackResults::CAPACITY`], and every
/// [`StdlibKernel::hof_result_vars`] entry must occur where
/// [`shape_aligns_var`] finds it, so the lowering backstop can always read the
/// variable's instantiation from a reference's solved type.
#[must_use]
pub const fn hof_result_vars_fit(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        if let Some(shape) = kernel.scheme_shape() {
            let results = kernel.hof_result_vars();
            if results.overflowed() {
                return false;
            }
            let mut var = 0;
            while var < CallbackResults::CAPACITY {
                if results.contains(var) && !shape_aligns_var(shape, var) {
                    return false;
                }
                var += 1;
            }
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel callback returns a scheme variable the callback-result set cannot hold or the lowering backstop cannot align, which would drop that callback's callback-result duty [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    hof_result_vars_fit(StdlibKernel::ALL),
    "a kernel callback returns a scheme variable past CallbackResults::CAPACITY or at no aligned position",
);

/// Whether every [`StdlibKernel::runtime_bounds`] row of `kernels` names a variable aligned in its scheme.
///
/// A kernel with a row must carry a [`StdlibKernel::scheme_shape`] in which
/// [`shape_reaches_var`] finds the row's variable, and each row must declare at
/// least one bound; otherwise the lowerer cannot read the variable's instance
/// at a call site, or the row states nothing.
#[must_use]
pub const fn runtime_bound_vars_are_aligned(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        let mut rows = kernel.runtime_bounds();
        if !rows.is_empty() {
            let Some(shape) = kernel.scheme_shape() else {
                return false;
            };
            while let Some(((var, bounds), more)) = rows.split_first() {
                if bounds.is_empty() || !shape_reaches_var(shape, *var) {
                    return false;
                }
                rows = more;
            }
        }
        rest = tail;
    }
    true
}

/// Whether no kernel of `kernels` lists one scheme variable in two [`StdlibKernel::runtime_bounds`] rows.
///
/// One row per variable keeps the demand a single fact: a reader taking the
/// first row of a variable sees every bound the runtime puts on it.
#[must_use]
pub const fn runtime_bound_vars_are_distinct(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        let mut rows = kernel.runtime_bounds();
        while let Some(((var, _), more)) = rows.split_first() {
            let mut later = more;
            while let Some(((other, _), after)) = later.split_first() {
                if *other == *var {
                    return false;
                }
                later = after;
            }
            rows = more;
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a `runtime_bounds` row names no bound or a variable with no aligned occurrence in its kernel's scheme, so its instance could not be checked [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    runtime_bound_vars_are_aligned(StdlibKernel::ALL),
    "a kernel's runtime_bounds row is empty or names a variable its scheme_shape does not carry at an aligned position",
);

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel lists one scheme variable in two `runtime_bounds` rows, which would split one demand fact [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    runtime_bound_vars_are_distinct(StdlibKernel::ALL),
    "a kernel's runtime_bounds lists one scheme variable twice",
);

/// The Rust trait bounds a kernel's runtime function puts on the instance of one scheme variable.
///
/// Only the bounds a concrete Ipê type can fail are listed: `Clone`,
/// `PartialEq` and `Sync`. Every emitted carrier is `Send + 'static`, so
/// those bounds are not rows. A bound the type checker already proves
/// (`Ord`, `Hash`, `Display`) is not a row either.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeBounds(u8);

impl RuntimeBounds {
    /// No bound.
    pub const NONE: Self = Self(0);
    /// The runtime copies the value (`T: Clone`).
    pub const CLONE: Self = Self(1);
    /// The runtime compares the value (`T: PartialEq`).
    pub const PARTIAL_EQ: Self = Self(1 << 1);
    /// The runtime shares the value across threads (`T: Sync`).
    pub const SYNC: Self = Self(1 << 2);
    /// `Clone` and `PartialEq`.
    pub const CLONE_EQ: Self = Self::CLONE.with(Self::PARTIAL_EQ);
    /// `Clone` and `Sync`.
    pub const CLONE_SYNC: Self = Self::CLONE.with(Self::SYNC);
    /// Every bound a row can carry, in order.
    pub const ALL: [Self; 3] = [Self::CLONE, Self::PARTIAL_EQ, Self::SYNC];

    /// The union of `self` and `other`.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every bound of `other` is in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether the set holds no bound.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// How a function-typed kernel argument slot receives a function value.
///
/// A stored function (a record field, a constructor payload, a tuple component,
/// a collection element) is carried as `Arc<dyn Fn>`, which implements no `Fn`
/// trait. Every function-typed slot of a kernel scheme is [`Self::Direct`]
/// unless the backend re-wraps that argument on the `Arc` carrier itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnSlotCarrier {
    /// The runtime parameter takes a direct `Fn` value, so a stored read is eta-converted first.
    ///
    /// The parameter is an `impl Fn`, a generic `F: Fn`, or a `Box<dyn Fn>`.
    Direct,
    /// The backend rebuilds the argument as an `Arc` callback, so a stored read passes unchanged.
    AcceptsShared,
}

/// A kernel argument position the backend adapts into a callback closure of its own.
///
/// The backend emits the closure the lowered slot holds as the callback, so
/// lowering puts every adapted slot in handler normal form (leading `let`s
/// around one closure literal) and the capture analysis sees the closure the
/// program actually runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdaptedSlot {
    /// The function-typed argument at this index.
    Arg(u8),
    /// Every function-typed field of the record-literal argument at `arg`.
    ///
    /// The scheme's record shape names the fields, so the slot carries no field name.
    Field {
        /// The index of the record argument.
        arg: u8,
    },
    /// The form-submit handler at this index, adapted only when its solved type is an arrow.
    FormHandler(u8),
    /// The `Task` argument at this index, which the backend re-runs as a zero-argument thunk.
    Thunk(u8),
}

impl AdaptedSlot {
    /// The index of the kernel argument this slot sits in.
    #[must_use]
    pub const fn arg(self) -> u8 {
        match self {
            Self::Arg(arg) | Self::Field { arg } | Self::FormHandler(arg) | Self::Thunk(arg) => arg,
        }
    }

    /// Whether `self` and `other` name the same slot (a `const` equality).
    #[must_use]
    pub const fn same(self, other: Self) -> bool {
        match (self, other) {
            (Self::Arg(a), Self::Arg(b))
            | (Self::Field { arg: a }, Self::Field { arg: b })
            | (Self::FormHandler(a), Self::FormHandler(b))
            | (Self::Thunk(a), Self::Thunk(b)) => a == b,
            _ => false,
        }
    }
}

/// The number of arrows on the curried spine of `shape`.
const fn arrow_arity(shape: &TyShape) -> usize {
    let mut cur = shape;
    let mut arity = 0;
    while let TyShape::Fun(_, rest) = cur {
        arity += 1;
        cur = rest;
    }
    arity
}

/// The common arrow arity of the function fields of the record `shape`, or `None` without one.
///
/// `None` when `shape` is not a record, has no function field, or has function
/// fields of differing arities.
const fn record_fn_field_arity(shape: &TyShape) -> Option<usize> {
    let TyShape::Record { fields, .. } = shape else {
        return None;
    };
    let mut rest = *fields;
    let mut common: Option<usize> = None;
    while let Some(((_, field), tail)) = rest.split_first() {
        if matches!(field, TyShape::Fun(..)) {
            let arity = arrow_arity(field);
            match common {
                Some(seen) if seen != arity => return None,
                _ => common = Some(arity),
            }
        }
        rest = tail;
    }
    common
}

/// Whether every [`StdlibKernel::adapted_slots`] entry of `kernels` fits its kernel's scheme.
///
/// Each adapted slot must have an [`StdlibKernel::adapted_slot_arity`], so the
/// table cannot name a non-function argument, a record with no function field,
/// a non-`Task` thunk, or a form slot on another kernel.
#[must_use]
pub const fn adapted_slots_fit_schemes(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        let mut slots = kernel.adapted_slots();
        while let Some((slot, more)) = slots.split_first() {
            if kernel.adapted_slot_arity(*slot).is_none() {
                return false;
            }
            slots = more;
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if an adapted callback slot does not fit its kernel's scheme, which would let lowering normalize, and the backend adapt, an argument that is not a callback [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    adapted_slots_fit_schemes(StdlibKernel::ALL),
    "a kernel's adapted_slots entry does not fit its scheme",
);

/// The kind of server endpoint an `Ipe.Remote` constructor builds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EndpointKind {
    /// `Remote.public` — reachable by any caller.
    Public,
    /// `Remote.authed` — reachable only with a valid session.
    Authed,
    /// `Remote.signIn` — opens a session from the handler's `Grant`.
    SignIn,
    /// `Remote.signOut` — closes the caller's session.
    SignOut,
}

/// The role an `Ipe.Remote` kernel plays in a split program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RemoteRole {
    /// `Remote.auth` — builds the session signing key; reaches nothing.
    Key,
    /// An endpoint constructor; describes a server endpoint, reaches nothing.
    Endpoint(EndpointKind),
    /// `Remote.call` — the client's outbound call of a server endpoint.
    Call,
}

impl RemoteRole {
    /// Whether a kernel of this role compiles for the browser client: the key,
    /// every endpoint constructor, and the call of the client's own backend.
    #[must_use]
    pub const fn on_client(self) -> bool {
        match self {
            Self::Key | Self::Endpoint(_) | Self::Call => true,
        }
    }

    /// Whether a kernel of this role compiles for WASI: the key and every
    /// endpoint constructor reach nothing; a call has no backend to reach.
    #[must_use]
    pub const fn on_wasi(self) -> bool {
        match self {
            Self::Key | Self::Endpoint(_) => true,
            Self::Call => false,
        }
    }
}

/// Whether `roles` names exactly `intercepted`, in order, every one qualified
/// `Remote`, and every kernel of `kernels` qualified `Remote` has exactly one
/// row.
///
/// The build-time tripwire behind [`StdlibKernel::REMOTE_ROLES`]: a new
/// `Remote` kernel without a role fails the build instead of falling through to
/// a default.
#[must_use]
pub const fn remote_roles_cover_remote_kernels(
    roles: &[(StdlibKernel, RemoteRole)],
    intercepted: &[StdlibKernel],
    kernels: &[StdlibKernel],
) -> bool {
    if roles.len() != intercepted.len() {
        return false;
    }
    let (mut r, mut i) = (roles, intercepted);
    while let (Some(((role_kernel, _), r_tail)), Some((kernel, i_tail))) =
        (r.split_first(), i.split_first())
    {
        if *role_kernel as usize != *kernel as usize
            || !StdlibKernel::str_eq(kernel.decl().qualifier, "Remote")
        {
            return false;
        }
        r = r_tail;
        i = i_tail;
    }
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        if StdlibKernel::str_eq(kernel.decl().qualifier, "Remote") {
            let mut hits = 0_usize;
            let mut scan = roles;
            while let Some(((row, _), more)) = scan.split_first() {
                if *row as usize == *kernel as usize {
                    hits = hits.saturating_add(1);
                }
                scan = more;
            }
            if hits != 1 {
                return false;
            }
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a `Remote` kernel has no role row or the role table drifts from `REMOTE_INTERCEPTED`, so no `Remote` kernel reaches a default role [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    remote_roles_cover_remote_kernels(
        &StdlibKernel::REMOTE_ROLES,
        &StdlibKernel::REMOTE_INTERCEPTED,
        StdlibKernel::ALL,
    ),
    "a Remote kernel lacks a role row, or REMOTE_ROLES drifted from REMOTE_INTERCEPTED",
);

/// Whether the [`SchemeStatus::Unbacked`] rows of `kernels` are exactly the
/// members of `intercepted`.
///
/// The build-time tie between [`StdlibKernel::REMOTE_INTERCEPTED`] (the SSOT of
/// `Remote` membership) and the scheme column: every member's row is
/// `Unbacked`, and every `Unbacked` row of `kernels` is a member. A duplicated
/// member is refused. One pass marks the members in a bitmask, one pass checks
/// each row against it.
///
/// The exact table holds:
///
/// ```
/// use ipe_kernels::{StdlibKernel, unbacked_rows_are_intercepted};
/// const _: () = assert!(unbacked_rows_are_intercepted(
///     StdlibKernel::ALL,
///     &StdlibKernel::REMOTE_INTERCEPTED,
/// ));
/// ```
///
/// An `Unbacked` row left out of the exemption fails the build:
///
/// ```compile_fail,E0080
/// use ipe_kernels::{StdlibKernel, unbacked_rows_are_intercepted};
/// const _: () = assert!(unbacked_rows_are_intercepted(
///     StdlibKernel::ALL,
///     &[StdlibKernel::RemoteAuth],
/// ));
/// ```
#[must_use]
pub const fn unbacked_rows_are_intercepted(
    kernels: &[StdlibKernel],
    intercepted: &[StdlibKernel],
) -> bool {
    use strum::EnumCount as _;
    const WORDS: usize = StdlibKernel::COUNT.div_ceil(COVER_WORD_BITS);
    let mut members = [0_u128; WORDS];
    let mut rest = intercepted;
    while let [kernel, tail @ ..] = rest {
        let bit = *kernel as usize;
        let Some((_, [word, ..])) = members.split_at_mut_checked(bit / COVER_WORD_BITS) else {
            return false;
        };
        let mask = 1_u128 << (bit % COVER_WORD_BITS);
        if *word & mask != 0 || !matches!(kernel.row().scheme, SchemeStatus::Unbacked) {
            return false;
        }
        *word |= mask;
        rest = tail;
    }
    let mut rest = kernels;
    while let [kernel, tail @ ..] = rest {
        let bit = *kernel as usize;
        let Some((_, [word, ..])) = members.split_at_checked(bit / COVER_WORD_BITS) else {
            return false;
        };
        let member = *word & (1_u128 << (bit % COVER_WORD_BITS)) != 0;
        if member != matches!(kernel.row().scheme, SchemeStatus::Unbacked) {
            return false;
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if an `Unbacked` scheme row falls outside `REMOTE_INTERCEPTED` or a member's row is not `Unbacked`, so the exemption stays keyed on the row's state [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    unbacked_rows_are_intercepted(StdlibKernel::ALL, &StdlibKernel::REMOTE_INTERCEPTED)
        && unbacked_rows_are_intercepted(StdlibKernel::UNWIRED, &StdlibKernel::REMOTE_INTERCEPTED,),
    "an Unbacked scheme row and REMOTE_INTERCEPTED disagree",
);

/// What a `Setting` kernel means on a split program's server.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SplitSetting {
    /// The setting configures the split server as it configures `Web.appWith`.
    Applies,
    /// The setting has no meaning on a split server; a program passing it is
    /// refused.
    Meaningless,
}

/// Whether `shape`'s final result, past every arrow, is a `Setting` carrier.
#[must_use]
pub const fn shape_yields_setting(shape: &TyShape) -> bool {
    match shape {
        TyShape::Fun(_, res) => shape_yields_setting(res),
        TyShape::Con(tag, _) => matches!(tag, BuiltinTag::Setting),
        TyShape::Var(_) | TyShape::Tuple(_) | TyShape::Record { .. } | TyShape::Unit => false,
    }
}

/// Whether [`StdlibKernel::SPLIT_SERVER_SETTINGS`] lists exactly the schemed
/// kernels of `kernels` whose scheme yields a `Setting`, each once.
///
/// One pass over `kernels` folds each setting kernel's row index into a
/// bitmask; the mask is then compared once against every row's bit.
#[must_use]
pub const fn split_settings_cover_setting_kernels(kernels: &[StdlibKernel]) -> bool {
    let rows = StdlibKernel::SPLIT_SERVER_SETTINGS.as_slice();
    let mut seen: u32 = 0;
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        if let Some(shape) = kernel.scheme_shape()
            && shape_yields_setting(shape)
        {
            let mut found = false;
            let mut bit: u32 = 1;
            let mut scan = rows;
            while let Some(((row, _), more)) = scan.split_first() {
                if *row as usize == *kernel as usize {
                    if seen & bit != 0 {
                        return false;
                    }
                    seen |= bit;
                    found = true;
                }
                bit <<= 1;
                scan = more;
            }
            if !found {
                return false;
            }
        }
        rest = tail;
    }
    let full: u32 = (1 << StdlibKernel::SPLIT_SERVER_SETTINGS.len()) - 1;
    seen == full
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel building a `Setting` has no split-server row, or a row names a kernel building none, so no setting reaches a split server undecided [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    split_settings_cover_setting_kernels(StdlibKernel::ALL),
    "a Setting kernel lacks a split-server row, or a row names a non-Setting kernel",
);

/// Whether `shape`'s final result, past every arrow, is an app carrier (a `Program` or the opaque `WebApp` leaf).
#[must_use]
pub const fn shape_yields_app(shape: &TyShape) -> bool {
    match shape {
        TyShape::Fun(_, res) => shape_yields_app(res),
        TyShape::Con(tag, _) => matches!(tag, BuiltinTag::Program | BuiltinTag::WebApp),
        TyShape::Var(_) | TyShape::Tuple(_) | TyShape::Record { .. } | TyShape::Unit => false,
    }
}

/// Whether [`StdlibKernel::is_app_entry`] holds for exactly the schemed kernels of `kernels` that yield an app carrier.
///
/// A new kernel whose scheme builds a program is thereby an app entry, so it
/// reaches the lowerer's concrete-`Model` / `Msg` gate; a kernel listed as an
/// app entry whose scheme builds no program is stale. An unschemed kernel has
/// no result to compare and is not constrained.
#[must_use]
pub const fn app_entries_match_their_schemes(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        if let Some(shape) = kernel.scheme_shape()
            && shape_yields_app(shape) != kernel.is_app_entry()
        {
            return false;
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel building a program is not registered as an app entry (so it would skip the concrete Model/Msg gate), the app-entry SEAL invariant [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    app_entries_match_their_schemes(StdlibKernel::ALL),
    "a kernel whose scheme yields a Program / WebApp carrier must be StdlibKernel::is_app_entry, and only those",
);

/// Whether `shape`'s final result, past every arrow, runs later: a `Task` or a `Sub`.
#[must_use]
pub const fn shape_yields_effect(shape: &TyShape) -> bool {
    match shape {
        TyShape::Fun(_, res) => shape_yields_effect(res),
        TyShape::Con(tag, _) => matches!(tag, BuiltinTag::Task | BuiltinTag::Sub),
        TyShape::Var(_) | TyShape::Tuple(_) | TyShape::Record { .. } | TyShape::Unit => false,
    }
}

/// Whether a kernel's declared capability and its result type agree on determinism.
///
/// A kernel declaring [`Capability::Random`], [`Capability::Clock`] or
/// [`Capability::Env`] answers through a `Task` or a `Sub`, so the same
/// arguments never give a pure expression two values; an unschemed one is
/// refused.
#[must_use]
pub const fn capability_result_agrees(
    capability: Option<Capability>,
    shape: Option<&TyShape>,
) -> bool {
    let nondeterministic = matches!(
        capability,
        Some(Capability::Random | Capability::Clock | Capability::Env)
    );
    let deferred = match shape {
        Some(shape) => shape_yields_effect(shape),
        None => false,
    };
    !nondeterministic || deferred
}

/// Whether every kernel of `kernels` satisfies [`capability_result_agrees`].
///
/// [`StdlibKernel::is_deployment_config_source`] admits an environment read with
/// a plain result, and nothing else.
#[must_use]
pub const fn nondeterministic_kernels_are_deferred(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        let capability = kernel.row().capability;
        let config_read =
            matches!(capability, Some(Capability::Env)) && kernel.is_deployment_config_source();
        if !config_read && !capability_result_agrees(capability, kernel.scheme_shape()) {
            return false;
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel declaring entropy, clock or environment use has a scheme that is not a `Task` or `Sub`, so a pure expression never observes them, deployment configuration sources aside [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    nondeterministic_kernels_are_deferred(StdlibKernel::ALL),
    "a kernel declaring Random, Clock or Env must yield a Task or Sub",
);

/// Whether a kernel's result type agrees with its reach into process-global state.
///
/// A kernel whose [`StdlibKernel::reaches_process_state`] holds answers through
/// a `Task` or a `Sub`, so no pure expression reads or writes a value that
/// outlives the call, or ends the process; an unschemed one is refused.
#[must_use]
pub const fn process_state_result_agrees(reaches: bool, shape: Option<&TyShape>) -> bool {
    let deferred = match shape {
        Some(shape) => shape_yields_effect(shape),
        None => false,
    };
    !reaches || deferred
}

/// Whether every kernel of `kernels` satisfies [`process_state_result_agrees`].
#[must_use]
pub const fn process_state_kernels_are_deferred(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        if !process_state_result_agrees(kernel.reaches_process_state(), kernel.scheme_shape()) {
            return false;
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel reaching process-global mutable state has a scheme that is not a `Task` or `Sub`, so a pure expression never reads or writes it [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    process_state_kernels_are_deferred(StdlibKernel::ALL),
    "a kernel named by StdlibKernel::reaches_process_state must yield a Task or Sub",
);

/// The widest constructor a decoder `succeed` takes (`Json.Decode`, `Config`, `Db.Decode`).
///
/// The runtime curries a `succeed` constructor through one helper per
/// parameter count, named in [`DECODE_SUCCEED_CURRY_FNS`]; a wider constructor
/// has no helper and is refused at lowering (IPE-L0121).
pub const DECODE_SUCCEED_MAX_ARITY: usize = 32;

/// The runtime `ipe_runtime::json` helper currying an N-parameter `succeed` constructor, at index N - 1.
pub const DECODE_SUCCEED_CURRY_FNS: [&str; DECODE_SUCCEED_MAX_ARITY] = [
    "curry1", "curry2", "curry3", "curry4", "curry5", "curry6", "curry7", "curry8", "curry9",
    "curry10", "curry11", "curry12", "curry13", "curry14", "curry15", "curry16", "curry17",
    "curry18", "curry19", "curry20", "curry21", "curry22", "curry23", "curry24", "curry25",
    "curry26", "curry27", "curry28", "curry29", "curry30", "curry31", "curry32",
];

/// The runtime helper currying a `succeed` constructor of `arity` parameters, if one exists.
#[must_use]
pub fn decode_succeed_curry_fn(arity: usize) -> Option<&'static str> {
    DECODE_SUCCEED_CURRY_FNS.get(arity.checked_sub(1)?).copied()
}

/// The ASCII decimal digit spelling `digit` (`0..=9`).
const fn decimal_digit(digit: usize) -> u8 {
    match digit {
        0 => b'0',
        1 => b'1',
        2 => b'2',
        3 => b'3',
        4 => b'4',
        5 => b'5',
        6 => b'6',
        7 => b'7',
        8 => b'8',
        _ => b'9',
    }
}

/// Whether `digits` spell `value` in decimal, with no leading zero.
const fn decimal_spells(digits: &[u8], value: usize) -> bool {
    let mut rest = digits;
    let mut left = value;
    while let [head @ .., last] = rest {
        if *last != decimal_digit(left % 10) {
            return false;
        }
        rest = head;
        left /= 10;
        if left == 0 {
            return rest.is_empty();
        }
    }
    false
}

/// Whether `names` is `curry1`, `curry2`, ... in order, one per parameter count.
#[must_use]
pub const fn curry_fns_are_ordinal(names: &[&str]) -> bool {
    let mut rest = names;
    let mut arity = 1;
    while let [name, tail @ ..] = rest {
        let spelled = match name.as_bytes() {
            [b'c', b'u', b'r', b'r', b'y', digits @ ..] => decimal_spells(digits, arity),
            _ => false,
        };
        if !spelled {
            return false;
        }
        rest = tail;
        arity += 1;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the `succeed` curry table drifts from `curry1`..`curryN` at `DECODE_SUCCEED_MAX_ARITY`, the decode-succeed arity SSOT [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    curry_fns_are_ordinal(&DECODE_SUCCEED_CURRY_FNS),
    "DECODE_SUCCEED_CURRY_FNS must name curry1..curryN for N = DECODE_SUCCEED_MAX_ARITY, in order",
);

/// The scheme variable an app entry binds to its app's `Model`.
pub const APP_MODEL_VAR: u8 = 0;

/// The scheme variable an app entry binds to its app's `Msg`.
pub const APP_MSG_VAR: u8 = 1;

/// Whether every schemed app entry of `kernels` reaches both [`APP_MODEL_VAR`] and [`APP_MSG_VAR`].
///
/// An unschemed entry has no reference that lowers (IPE-L0108), so it has no
/// role to read.
#[must_use]
pub const fn app_entries_reach_their_roles(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        if kernel.is_app_entry()
            && let Some(shape) = kernel.scheme_shape()
            && !(shape_reaches_var(shape, APP_MODEL_VAR) && shape_reaches_var(shape, APP_MSG_VAR))
        {
            return false;
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if an app entry's scheme does not carry its Model and Msg at the role variables the lowerer's app-role gate reads [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    app_entries_reach_their_roles(StdlibKernel::ALL),
    "every app entry's scheme must reach APP_MODEL_VAR and APP_MSG_VAR",
);

/// Whether every [`ArgOrder::ContainerFirst`] kernel of `kernels` has arity 2 and a scheme taking a function then a non-function.
///
/// The backend swaps exactly the first two rendered arguments of such a kernel
/// and the lowering analyses visit them in that swapped order; the swap is only
/// the function/container exchange it claims to be when the Ipê scheme puts a
/// function first and a non-function container second.
#[must_use]
pub const fn container_first_kernels_take_a_function_first(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        if matches!(kernel.arg_order(), ArgOrder::ContainerFirst) {
            let takes_fn_then_container = matches!(
                kernel.scheme_shape(),
                Some(TyShape::Fun(TyShape::Fun(..), TyShape::Fun(container, _)))
                    if !matches!(container, TyShape::Fun(..))
            );
            if kernel.decl().arity != 2 || !takes_fn_then_container {
                return false;
            }
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a ContainerFirst kernel is not an arity-2 function-then-container scheme, so the emitted argument swap stays the exchange the lowering analyses mirror [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    container_first_kernels_take_a_function_first(StdlibKernel::ALL),
    "an ArgOrder::ContainerFirst kernel must have arity 2 and an Ipê scheme `(a -> b) -> container -> r`",
);

/// Whether `name` carries an `_` followed by an ASCII letter or digit, and does not start with `__u_`.
///
/// The backend emits a user local with no `_` verbatim (a keyword gaining only
/// trailing `_`s), and every other user local behind the `__u_` escape (see
/// `naming::local_ident` in `ipe_backend_rust`). A name of this shape is outside
/// both images, so no user binder can shadow it in the Rust value namespace.
#[must_use]
pub const fn outside_user_local_namespace(name: &str) -> bool {
    if let [b'_', b'_', b'u', b'_', ..] = name.as_bytes() {
        return false;
    }
    let mut rest = name.as_bytes();
    while let Some((byte, tail)) = rest.split_first() {
        if *byte == b'_'
            && let Some(next) = tail.first()
            && next.is_ascii_alphanumeric()
        {
            return true;
        }
        rest = tail;
    }
    false
}

/// Whether every kernel runtime name in `kernels` is [`outside_user_local_namespace`].
///
/// A kernel call is emitted as its bare runtime name, so a user local spelled
/// the same would shadow it: an `E0618` at cargo time, or a silent wrong call
/// when the local has the kernel's own type.
#[must_use]
pub const fn runtime_names_outside_user_locals(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        if !outside_user_local_namespace(kernel.decl().emit) {
            return false;
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel runtime name could be spelled by an emitted user local, which would shadow the bare kernel call [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    runtime_names_outside_user_locals(StdlibKernel::ALL),
    "a kernel runtime name must carry an `_` followed by a letter or digit and must not start with `__u_`",
);

/// Whether every `CloneOk` / `MapperFrontierOpen` tag in `kernels` agrees with [`mapper_frontier_open`].
///
/// A `CloneOk` kernel must carry a scheme whose every stored-element-reading
/// mapper parameter the lowerer re-carriers, and a `MapperFrontierOpen` kernel
/// must have no scheme or an open frontier — so neither tag can be
/// hand-assigned against the derivation.
#[must_use]
pub const fn mapper_capabilities_match_their_schemes(kernels: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let Some((kernel, tail)) = rest.split_first() {
        let open = match kernel.scheme_shape() {
            Some(shape) => mapper_frontier_open(shape, kernel.row().arity),
            None => true,
        };
        match kernel.element_capability() {
            Some(ElementCapability::CloneOk) if open => return false,
            Some(ElementCapability::MapperFrontierOpen) if !open => return false,
            Some(_) | None => {}
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a collection kernel is tagged CloneOk while its scheme feeds a stored element to a mapper parameter the lowerer cannot re-carrier (or MapperFrontierOpen while it can), the stored-function SEAL invariant [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    mapper_capabilities_match_their_schemes(StdlibKernel::ALL),
    "a collection kernel's CloneOk/MapperFrontierOpen tag disagrees with mapper_frontier_open over its scheme",
);

/// A record field name, named structurally by tag rather than by an interned
/// [`ipe_intern::Symbol`].
///
/// A [`TyShape::Record`] cannot reference the interned field symbols the
/// interpreted `Ty::Record` keys use — those exist only after the
/// `Interner` runs, and `ipe_kernels` is a leaf crate. So a record shape names
/// each field by this `'static` tag, and the single interpreter in `ipe_types`
/// resolves the tag against its `Builtins` field-symbol cache, reproducing the
/// exact `BTreeMap` key the hand-built record used.
///
/// One variant per distinct field name a migrated record family uses; a field
/// symbol shared across families (e.g. `label` between the `Input` config
/// records) resolves to one tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug, strum::EnumIter)]
pub enum FieldTag {
    // ── Ipe.Db.Migration ──
    /// `"name"`.
    MigrationName,
    /// `"sql"`.
    MigrationSql,
    // ── Http request / response / server response ──
    /// `"body"`.
    HttpBody,
    /// `"headers"`.
    HttpHeaders,
    /// `"status"`.
    HttpStatus,
    /// `"method"`.
    HttpMethod,
    /// `"url"`.
    HttpUrl,
    /// `"timeout"`.
    HttpTimeout,
    /// `"redirects"`.
    HttpRedirects,
    /// `"contentType"` — `Ipe.Http.Server.Response`.
    ServerContentType,
    // ── Csv ──
    /// `"header"`.
    CsvHeader,
    /// `"rows"`.
    CsvRows,
    // ── CacheCfg / CacheStats ──
    /// `"maxEntries"`.
    CacheMaxEntries,
    /// `"ttlMs"`.
    CacheTtlMs,
    /// `"maxBytes"`.
    CacheMaxBytes,
    /// `"hits"`.
    CacheHits,
    /// `"misses"`.
    CacheMisses,
    /// `"evictions"`.
    CacheEvictions,
    // ── WebSocketCfg (client) ──
    /// `"url"` — `WebSocketCfg`.
    WsUrl,
    /// `"headers"` — `WebSocketCfg`.
    WsHeaders,
    /// `"timeout"` — `WebSocketCfg`.
    WsTimeout,
    /// `"pingInterval"` — `WebSocketCfg`.
    WsPingInterval,
    // ── EmailMessage + nested Attachment ──
    /// `"from"`.
    EmailFrom,
    /// `"to"`.
    EmailTo,
    /// `"cc"`.
    EmailCc,
    /// `"bcc"`.
    EmailBcc,
    /// `"subject"`.
    EmailSubject,
    /// `"textBody"`.
    EmailTextBody,
    /// `"htmlBody"`.
    EmailHtmlBody,
    /// `"attachments"`.
    EmailAttachments,
    /// `"replyTo"`.
    EmailReplyTo,
    /// `"filename"` — `EmailAttachment`.
    EmailFilename,
    /// `"mimeType"` — `EmailAttachment`.
    EmailMimeType,
    /// `"content"` — `EmailAttachment`.
    EmailContent,
    // ── RetryPolicy ──
    /// `"baseMs"`.
    RetryBaseMs,
    /// `"maxAttempts"`.
    RetryMaxAttempts,
    /// `"shouldRetry"`.
    RetryShouldRetry,
    /// `"strategy"` — the `BackoffStrategy` ADT field.
    RetryStrategy,
    // ── Ui.layoutWith ──
    /// `"wrapperAttrs"`.
    LayoutWrapperAttrs,
    /// `"rootAttrs"`.
    LayoutRootAttrs,
    // ── Ui.button / shared `label` field ──
    /// `"onPress"`.
    ButtonOnPress,
    /// `"label"` — shared by `Ui.button`, `Ui.link`, and every `Input` config
    /// record.
    Label,
    // ── App-entry cfg (Web / Terminal) shared TEA fields ──
    /// `"init"`.
    AppInit,
    /// `"update"`.
    AppUpdate,
    /// `"view"`.
    AppView,
    /// `"subscriptions"`.
    AppSubscriptions,
    /// `"routes"` — `Web.tea` only.
    AppRoutes,
    /// `"notFound"` — `Web.tea` only.
    AppNotFound,
    /// `"kind"` — the `KeyEvent` record field (`Tui.Sub.onKey`).
    TerminalKeyKind,
    /// `"value"` — the `KeyEvent` record field (`Tui.Sub.onKey`).
    TerminalKeyValue,
    // ── Edge record (Ui.paddingEach / Border.widthEach) ──
    /// `"top"`.
    EdgeTop,
    /// `"right"`.
    EdgeRight,
    /// `"bottom"`.
    EdgeBottom,
    /// `"left"`.
    EdgeLeft,
    // ── Input config records ──
    /// `"onChange"`.
    InputOnChange,
    /// `"text"`.
    InputText,
    /// `"placeholder"`.
    InputPlaceholder,
    /// `"icon"`.
    InputIcon,
    /// `"checked"`.
    InputChecked,
    /// `"spellcheck"`.
    InputSpellcheck,
    /// `"value"`.
    InputValue,
    /// `"min"`.
    InputMin,
    /// `"max"`.
    InputMax,
    /// `"step"`.
    InputStep,
    /// `"options"`.
    InputOptions,
    /// `"selected"`.
    InputSelected,
    // ── Border.shadow / innerShadow ──
    /// `"offsetX"`.
    ShadowOffsetX,
    /// `"offsetY"`.
    ShadowOffsetY,
    /// `"blur"`.
    ShadowBlur,
    /// `"spread"`.
    ShadowSpread,
    /// `"color"`.
    ShadowColor,
    // ── Ui.image ──
    /// `"src"`.
    ImageSrc,
    /// `"description"`.
    ImageDescription,
    // ── Process.runWith input / output records ──
    /// `"command"` — `Process.runWith` input: the executable name/path.
    ProcessCommand,
    /// `"args"` — `Process.runWith` input: the argument vector.
    ProcessArgs,
    /// `"cwd"` — `Process.runWith` input: optional per-child working directory.
    ProcessCwd,
    /// `"env"` — `Process.runWith` input: per-child env overrides.
    ProcessEnv,
    /// `"exitCode"` — `Process.runWith` output: the child's exit status code.
    ProcessExitCode,
    /// `"stdout"` — `Process.runWith` output: the child's captured standard output.
    ProcessStdout,
    /// `"stderr"` — `Process.runWith` output: the child's captured standard error.
    ProcessStderr,
    /// `"cols"` — `Process.runInPty` input: the pty window width in columns.
    ProcessCols,
    /// `"rows"` — `Process.runInPty` input: the pty window height in rows.
    ProcessRows,
    /// `"output"` — `Process.runInPty` output: the combined stream read from the
    /// pty master until the child exits.
    ProcessOutput,
    // ── Web.pageLink ──
    /// `"to"` — the page a `Web.pageLink` names.
    PageTo,
    /// `"current"` — the page on screen, which marks the link `aria-current`.
    PageCurrent,
}

impl FieldTag {
    /// The field's source spelling.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::MigrationName => "name",
            Self::MigrationSql => "sql",
            Self::HttpBody => "body",
            Self::HttpHeaders | Self::WsHeaders => "headers",
            Self::HttpStatus => "status",
            Self::HttpMethod => "method",
            Self::HttpUrl | Self::WsUrl => "url",
            Self::HttpTimeout | Self::WsTimeout => "timeout",
            Self::HttpRedirects => "redirects",
            Self::ServerContentType => "contentType",
            Self::CsvHeader => "header",
            Self::CsvRows | Self::ProcessRows => "rows",
            Self::CacheMaxEntries => "maxEntries",
            Self::CacheTtlMs => "ttlMs",
            Self::CacheMaxBytes => "maxBytes",
            Self::CacheHits => "hits",
            Self::CacheMisses => "misses",
            Self::CacheEvictions => "evictions",
            Self::WsPingInterval => "pingInterval",
            Self::EmailFrom => "from",
            Self::EmailTo | Self::PageTo => "to",
            Self::EmailCc => "cc",
            Self::EmailBcc => "bcc",
            Self::EmailSubject => "subject",
            Self::EmailTextBody => "textBody",
            Self::EmailHtmlBody => "htmlBody",
            Self::EmailAttachments => "attachments",
            Self::EmailReplyTo => "replyTo",
            Self::EmailFilename => "filename",
            Self::EmailMimeType => "mimeType",
            Self::EmailContent => "content",
            Self::RetryBaseMs => "baseMs",
            Self::RetryMaxAttempts => "maxAttempts",
            Self::RetryShouldRetry => "shouldRetry",
            Self::RetryStrategy => "strategy",
            Self::LayoutWrapperAttrs => "wrapperAttrs",
            Self::LayoutRootAttrs => "rootAttrs",
            Self::ButtonOnPress => "onPress",
            Self::Label => "label",
            Self::AppInit => "init",
            Self::AppUpdate => "update",
            Self::AppView => "view",
            Self::AppSubscriptions => "subscriptions",
            Self::AppRoutes => "routes",
            Self::AppNotFound => "notFound",
            Self::TerminalKeyKind => "kind",
            Self::TerminalKeyValue | Self::InputValue => "value",
            Self::EdgeTop => "top",
            Self::EdgeRight => "right",
            Self::EdgeBottom => "bottom",
            Self::EdgeLeft => "left",
            Self::InputOnChange => "onChange",
            Self::InputText => "text",
            Self::InputPlaceholder => "placeholder",
            Self::InputIcon => "icon",
            Self::InputChecked => "checked",
            Self::InputSpellcheck => "spellcheck",
            Self::InputMin => "min",
            Self::InputMax => "max",
            Self::InputStep => "step",
            Self::InputOptions => "options",
            Self::InputSelected => "selected",
            Self::ShadowOffsetX => "offsetX",
            Self::ShadowOffsetY => "offsetY",
            Self::ShadowBlur => "blur",
            Self::ShadowSpread => "spread",
            Self::ShadowColor => "color",
            Self::ImageSrc => "src",
            Self::ImageDescription => "description",
            Self::ProcessCommand => "command",
            Self::ProcessArgs => "args",
            Self::ProcessCwd => "cwd",
            Self::ProcessEnv => "env",
            Self::ProcessExitCode => "exitCode",
            Self::ProcessStdout => "stdout",
            Self::ProcessStderr => "stderr",
            Self::ProcessCols => "cols",
            Self::ProcessOutput => "output",
            Self::PageCurrent => "current",
        }
    }

    /// Every field tag.
    pub fn all() -> impl Iterator<Item = Self> {
        <Self as strum::IntoEnumIterator>::iter()
    }
}

/// The whole kernel "row" as one descriptor.
///
/// It co-locates the facts about a single kernel that were otherwise smeared
/// across [`StdlibKernel::decl`], [`StdlibKernel::capability`], and
/// [`StdlibKernel::required_runtime_module`].
///
/// Binding the fragments to one row makes an incoherent row (a capability with
/// no scheme, an emit symbol whose runtime module is never appended) a testable
/// unit rather than a silent hole. [`StdlibKernel::def`] is the authoritative
/// source: the identity + emit fields come from the single
/// [`StdlibKernel::identity`] match, while the security and runtime-residency
/// axes are aggregated from [`StdlibKernel::capability`] and
/// [`StdlibKernel::required_runtime_module`] — each the grouped
/// single-source-of-truth for its axis. [`StdlibKernel::decl`] is a projection
/// of this row, not an independent table, so no fact has two homes and the row
/// changes no emitted output.
///
/// All non-scheme fields are `'static`/`Copy`; the scheme is carried as a
/// [`SchemeKey`] reference (see its doc).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KernelDef {
    /// The canonical qualifier (e.g. `"Random"`), from [`StdlibDecl::qualifier`].
    pub qualifier: &'static str,
    /// The canonical source name (e.g. `"shuffle"`), from [`StdlibDecl::name`].
    pub name: &'static str,
    /// Ipê-level arity — argument count before the result, from
    /// [`StdlibDecl::arity`].
    pub arity: u8,
    /// Which subsystem owns emission, from [`StdlibDecl::class`].
    pub class: KernelClass,
    /// The Rust runtime symbol this kernel emits, from [`StdlibDecl::emit`].
    pub runtime_fn: &'static str,
    /// The order `runtime_fn` takes the arguments in, from [`StdlibDecl::arg_order`].
    pub arg_order: ArgOrder,
    /// The security capability this kernel exercises, from
    /// [`StdlibKernel::capability`]. `None` when pure.
    pub capability: Option<Capability>,
    /// The inbound listener this kernel opens, from
    /// [`StdlibKernel::serves_classification`]. `None` when it serves nothing.
    pub serves: Option<ServedListenerKind>,
    /// The conditionally-vendored runtime module `runtime_fn` lives in when it
    /// diverges from the module `class` already pulls in, from
    /// [`StdlibKernel::required_runtime_module`]. `None` when the symbol is in
    /// the class's own module.
    pub runtime_module: Option<RuntimeModule>,
    /// The kernel argument positions the backend adapts into callback closures,
    /// from [`StdlibKernel::adapted_slots`]. Empty when none are adapted.
    pub adapted_slots: &'static [AdaptedSlot],
    /// A reference to this kernel's HM type scheme (see [`SchemeKey`]).
    pub scheme: SchemeKey,
    /// The structural encoding of this kernel's HM type scheme — the single
    /// source `ipe_types` interprets into the concrete `Ty` (via [`Self::scheme`]
    /// / `resolve_scheme`). The projection of the row's [`SchemeStatus`]: `Some`
    /// for a [`SchemeStatus::Schemed`] row; `None` for an `Unbacked` row, whose
    /// caller fails closed rather than type-checks. See
    /// [`StdlibKernel::scheme_shape`].
    pub shape: Option<&'static TyShape>,
}

/// Every kernel that opens an inbound listener.
///
/// A const assertion binds this list to [`KernelDef::serves`]: a kernel's row
/// carries a listener kind if and only if it is listed here, so the backend's
/// serve-entry check, which walks this list, cannot miss a serving kernel.
pub const SERVING_KERNELS: [StdlibKernel; 3] = [
    StdlibKernel::ServerListen,
    StdlibKernel::WebApp,
    StdlibKernel::WebAppWith,
];

/// Whether `kernel` is a member of `list`.
const fn kernel_listed(kernel: StdlibKernel, list: &[StdlibKernel]) -> bool {
    let mut rest = list;
    while let [listed, tail @ ..] = rest {
        if *listed as usize == kernel as usize {
            return true;
        }
        rest = tail;
    }
    false
}

/// Whether, over `kernels`, a row carries a listener kind exactly when `serving` lists it.
///
/// Every member of `serving` must also be one of `kernels`, so the list names
/// no kernel the registry lacks.
#[must_use]
pub const fn serving_kernels_agree(kernels: &[StdlibKernel], serving: &[StdlibKernel]) -> bool {
    let mut rest = kernels;
    while let [kernel, tail @ ..] = rest {
        if kernel.row().serves.is_some() != kernel_listed(*kernel, serving) {
            return false;
        }
        rest = tail;
    }
    let mut listed = serving;
    while let [kernel, tail @ ..] = listed {
        if !kernel_listed(*kernel, kernels) {
            return false;
        }
        listed = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel's `serves` column and `SERVING_KERNELS` disagree, so a serving kernel could escape the backend's serve-entry check [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(serving_kernels_agree(StdlibKernel::ALL, &SERVING_KERNELS));

/// Whether every [`StdlibKernel`] variant discriminant is covered exactly once
/// by `wired` plus `unwired`, with no gap and no double-count. The build-time
/// assertion below applies it to [`StdlibKernel::ALL`] and
/// [`StdlibKernel::UNWIRED`]; taking the slices as arguments lets a test drive
/// the refusals (a missing, duplicated or double-listed kernel) through the
/// same predicate.
///
/// A fixed small number of passes (one per [`COVER_WORD_BITS`]-bit word of the
/// discriminant space), each folding both slices into one scalar bitmask — never a scan
/// nested inside a scan over the variants themselves: with over a thousand
/// variants, a per-row scan there would trip `long_running_const_eval`. A
/// `const fn` cannot index a slice (panics on out-of-bounds) and slice
/// `get_mut` is not yet callable in `const`, so the running bitmask is a
/// single word, not an indexed array.
#[must_use]
const fn covers_every_variant_exactly_once(
    wired: &[StdlibKernel],
    unwired: &[StdlibKernel],
) -> bool {
    use strum::EnumCount as _;
    const WORDS: usize = StdlibKernel::COUNT.div_ceil(COVER_WORD_BITS);
    let mut total: usize = 0;
    let mut word = 0_usize;
    while word < WORDS {
        let Some((seen_in_word, counted)) = mark_word(wired, word, 0, 0) else {
            return false;
        };
        let Some((_, counted)) = mark_word(unwired, word, seen_in_word, counted) else {
            return false;
        };
        total += counted;
        word += 1;
    }
    total == StdlibKernel::COUNT
}

/// Width of one bitmask word in [`covers_every_variant_exactly_once`]; the
/// widest scalar, so the pass count over the discriminant space is smallest.
const COVER_WORD_BITS: usize = u128::BITS as usize;

/// Folds the kernels of `kernels` whose discriminant falls in `word`
/// into the running `seen` mask, adding one to `counted` per kernel; `None` the
/// moment a kernel's bit is already set (a double-count).
const fn mark_word(
    kernels: &[StdlibKernel],
    word: usize,
    mut seen: u128,
    mut counted: usize,
) -> Option<(u128, usize)> {
    let mut rest = kernels;
    while let [kernel, tail @ ..] = rest {
        let bit = *kernel as usize;
        if bit / COVER_WORD_BITS == word {
            let mask = 1_u128 << (bit % COVER_WORD_BITS);
            if seen & mask != 0 {
                return None;
            }
            seen |= mask;
            counted += 1;
        }
        rest = tail;
    }
    Some((seen, counted))
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a kernel variant is missing from both `ALL` and `UNWIRED`, or double-listed, so a newly added kernel could silently fall outside every `ALL`-driven table [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(covers_every_variant_exactly_once(
    StdlibKernel::ALL,
    StdlibKernel::UNWIRED
));

/// Every stdlib kernel function known to the Ipê compiler.
///
/// # Registry invariant
///
/// [`StdlibKernel::ALL`] is the canonical wired-variant slice.  Every variant
/// in `ALL` has a matching entry in the canon `QUALIFIERS` table (verified by
/// the `canon_equals_registry` tripwire test in `ipe_canon`).  Variants
/// intentionally absent from `ALL` have their qualifier noted in the `decl()`
/// doc section below.
#[derive(
    Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize, strum::EnumCount,
)]
pub enum StdlibKernel {
    // ── Log ─────────────────────────────────────────────────────────────────
    LogInfo,
    LogDebug,
    LogWarn,
    LogError,
    LogInfoWith,
    LogDebugWith,
    LogWarnWith,
    LogErrorWith,
    // ── String ──────────────────────────────────────────────────────────────
    StringFromInt,
    StringFromFloat,
    StringLength,
    StringIsEmpty,
    StringReverse,
    StringToUpper,
    StringToLower,
    StringCasefold,
    StringTrim,
    StringTrimStart,
    StringTrimEnd,
    StringToInt,
    StringToFloat,
    StringFromChar,
    StringFromBool,
    StringFromList,
    StringConcat,
    StringWords,
    StringLines,
    StringToList,
    StringIsEmail,
    StringIsUrl,
    StringAppend,
    StringContains,
    StringStartsWith,
    StringEndsWith,
    StringEqualFold,
    StringJoin,
    StringSplit,
    StringRepeat,
    StringDropLeft,
    StringDropRight,
    StringReplace,
    StringSlice,
    StringPadLeft,
    StringPadRight,
    // Haystack-first companions (`containsIn`/`startsWithIn`/`endsWithIn`).
    StringContainsIn,
    StringStartsWithIn,
    StringEndsWithIn,
    // Char-level navigation + fold family.
    StringLeft,
    StringRight,
    StringCons,
    StringUncons,
    StringPad,
    StringIndexes,
    StringMap,
    StringFilter,
    StringFoldl,
    StringFoldr,
    StringAny,
    StringAll,
    // ── Char ────────────────────────────────────────────────────────────────
    CharIsAlpha,
    CharIsDigit,
    CharIsLower,
    CharIsUpper,
    CharToLower,
    CharToUpper,
    CharToCode,
    CharFromCode,
    CharIsAlphaNum,
    CharIsHexDigit,
    CharIsOctDigit,
    CharIsUnicodeDigit,
    // ── List ────────────────────────────────────────────────────────────────
    ListMap,
    ListFilter,
    ListFoldl,
    ListFoldr,
    ListLength,
    ListHead,
    ListTail,
    ListMember,
    ListRange,
    ListReverse,
    ListAppend,
    ListConcat,
    ListTake,
    ListDrop,
    ListZip,
    ListCons,
    ListIsEmpty,
    ListConcatMap,
    ListIndexedMap,
    ListAny,
    ListAll,
    ListFind,
    // ── List batch ───────────────────────────────────────────────────
    ListFilterMap,
    ListSortBy,
    ListSort,
    ListSortWith,
    ListSingleton,
    ListRepeat,
    ListSum,
    ListProduct,
    ListMaximum,
    ListMinimum,
    ListUnique,
    ListIntersperse,
    ListPartition,
    ListUnzip,
    ListMap2,
    ListMap3,
    ListMap4,
    ListMap5,
    // ── Basics (core Prelude) ────────────────────────────────────────────────
    BasicsNot,
    BasicsIdentity,
    BasicsAlways,
    BasicsFst,
    BasicsSnd,
    BasicsModBy,
    /// `clamp : comparable -> comparable -> comparable -> comparable`. Carries
    /// the `Comparable a` (Ord) obligation via `constrain_var_kernel`, exactly
    /// like `Math.min` / `Math.max`.
    BasicsClamp,
    // ── Basics numerics ──────────────────────────────────────────────
    /// `negate : number -> number` — unary negation on Int or Float.
    /// Also the runtime target for the `-x` desugar (`negate x`).
    BasicsNegate,
    /// `abs : number -> number` — absolute value on Int or Float.
    BasicsAbs,
    /// `sqrt : Float -> Float` — square root (Float-only, matches Elm).
    BasicsSqrt,
    /// `toFloat : Int -> Float` — the nearest `Float` to an `Int`.
    BasicsToFloat,
    /// `min : comparable -> comparable -> comparable` — Basics.min.
    BasicsMin,
    /// `max : comparable -> comparable -> comparable` — Basics.max.
    BasicsMax,
    /// `compare : comparable -> comparable -> Order` — three-way comparison.
    ///
    /// Returns `LT` / `EQ` / `GT` (a typed Rust enum on the Rust backend;
    /// `-1 / 0 / 1` int — sanctioned divergence).
    /// The `comparable` (`Ord`) constraint is enforced via `constrain_var_kernel`.
    BasicsCompare,
    // ── end Basics numerics ──────────────────────────────────────────
    // ── Error (Ipe.Error — minimal `Error = String` slice) ─────────
    // Message-carrying constructors: `String -> Error`. Each classifies its own
    // `ErrorKind` through its own runtime symbol (`ipe_error_<kind>`).
    ErrorUnexpected,
    ErrorInvalidInput,
    ErrorIo,
    ErrorNetwork,
    ErrorFfi,
    ErrorDecode,
    ErrorConflict,
    ErrorUnavailable,
    /// `limitExceeded : String -> Error` — a declared-ceiling refusal
    /// (`ErrorKind.LimitExceeded`).
    ErrorLimitExceeded,
    // Nullary constructors: `Error` (a canonical message string).
    ErrorTimeout,
    ErrorNotFound,
    ErrorPermissionDenied,
    // Render: `Error -> String`.
    ErrorToString,
    // Modifier: `String -> Error -> Error` (replace the message).
    ErrorWithMessage,
    // Classification: `Error -> Bool` (kind ∈ {Timeout, Network, Unavailable}).
    ErrorIsRetryable,
    // Modifier: `ErrorDetails -> Error -> Error`
    // (attaches the `ErrorDetails` union to `ErrorInfo.details`).
    ErrorWithDetails,
    // Inspectors: extract the kind (`Error -> ErrorKind`), the bare message
    // (`Error -> String`), and a kind's stable label (`ErrorKind -> String`).
    ErrorKind,
    ErrorMessage,
    ErrorKindName,
    // ── CssSafety (Ipe.CssSafety — Ipe.Css leaf security kernels) ───
    // The FOUR primitive leaf shims over the audited `css_safety` policy that the
    // compiled-source `Ipe.Css` funnels every free-string entry through (PARSE,
    // DON'T VALIDATE). `safeValue`/`safePropName`/`safeSelector` are the
    // `String -> Maybe String` parsers (`None` => the Ipê side drops the
    // declaration/rule); `stripStyleClose` is the `String -> String` breakout
    // floor for a raw `<style>` body.
    CssSafetySafeValue,
    CssSafetySafePropName,
    CssSafetySafeSelector,
    CssSafetyStripStyleClose,
    // `sanitizeRawBody : String -> Maybe String` — the authoritative gate for a
    // raw `<style>`-body fragment (`Css.raw` / `Css.keyframes`). Runs the audited
    // `css_safety` raw-body policy (`css_unescape` normalization + whitespace
    // strip), so a CSS-escaped `@import`/script-sink payload a substring check
    // misses is dropped. `Nothing` => the Ipê side drops the rule.
    CssSafetySanitizeRawBody,
    // ── Maybe ───────────────────────────────────────────────────────────────
    MaybeWithDefault,
    MaybeMap,
    MaybeAndThen,
    /// `Maybe.map2` .. `Maybe.map5` — apply an N-ary function across N `Maybe`s;
    /// the first `Nothing` short-circuits.
    MaybeMap2,
    MaybeMap3,
    MaybeMap4,
    MaybeMap5,
    /// `Maybe.andMap : Maybe a -> Maybe (a -> b) -> Maybe b`.
    MaybeAndMap,
    /// `Maybe.combine : List (Maybe a) -> Maybe (List a)`.
    MaybeCombine,
    /// `Maybe.isJust : Maybe a -> Bool`.
    MaybeIsJust,
    /// `Maybe.isNothing : Maybe a -> Bool`.
    MaybeIsNothing,
    // ── Result ──────────────────────────────────────────────────────────────
    ResultWithDefault,
    ResultMap,
    ResultAndThen,
    ResultMapError,
    /// `Result.map2` .. `Result.map5` — apply an N-ary function across N
    /// `Result`s over a shared error channel; the first `Err` short-circuits.
    ResultMap2,
    ResultMap3,
    ResultMap4,
    ResultMap5,
    /// `Result.andMap : Result e a -> Result e (a -> b) -> Result e b`.
    ResultAndMap,
    /// `Result.combine : List (Result e a) -> Result e (List a)`.
    ResultCombine,
    /// `Result.traverse : (a -> Result e b) -> List a -> Result e (List b)`
    /// — one-pass map+collect; first `Err` short-circuits.
    ResultTraverse,
    /// `Result.toMaybe : Result e a -> Maybe a` — `Ok`→`Just`, `Err`→`Nothing`.
    ResultToMaybe,
    /// `Result.fromMaybe : e -> Maybe a -> Result e a` — `Just`→`Ok`,
    /// `Nothing`→`Err err`.
    ResultFromMaybe,
    /// Internal: `Result.withDefault`-style defaulting used during lowering.
    /// Qualifier `"_internal_"` — not registered in the canon `QUALIFIERS`
    /// table and excluded from the tripwire test.
    ResultOkDefault,
    /// Internal: the `{{expr}}` string-interpolation renderer.
    ///
    /// Qualifier `"_internal_"` — no surface binding; canon inserts it around
    /// every interpolated chunk, and its argument carries the interpolable
    /// obligation (exactly `String` / `Int` / `Float` / `Bool` / `Char`).
    Interpolate,
    // ── Math ────────────────────────────────────────────────────────────────
    MathMin,
    MathMax,
    MathPi,
    MathE,
    MathPhi,
    MathSqrt2,
    MathInf,
    MathNan,
    MathIsNaN,
    MathAbs,
    MathSqrt,
    MathCbrt,
    MathExp,
    MathExp2,
    MathLog,
    MathLog2,
    MathLog10,
    MathSin,
    MathCos,
    MathTan,
    MathAsin,
    MathAcos,
    MathAtan,
    MathSinh,
    MathCosh,
    MathTanh,
    MathAsinh,
    MathAcosh,
    MathAtanh,
    MathFloor,
    MathCeil,
    MathRound,
    MathTrunc,
    MathPow,
    MathHypot,
    MathAtan2,
    MathMod,
    MathRemainder,
    // ── Bitwise ───────────────────────────────────────────────────────────────
    BitwiseAnd,
    BitwiseOr,
    BitwiseXor,
    BitwiseComplement,
    BitwiseShiftLeftBy,
    BitwiseShiftRightBy,
    BitwiseShiftRightZfBy,
    // ── Random seeded (deterministic Generator primitives) ────────────────────
    /// `Random.seededIntRaw : Int -> Int -> Int -> (Int, Int)` — pure seeded
    /// draw, `(value, nextSeed)`. Backs the `Ipe.Random.Generator` `int` primitive.
    RandomSeededInt,
    /// `Random.seededFloatRaw : Int -> (Float, Int)` — pure seeded unit draw in
    /// `[0, 1)`, `(value, nextSeed)`. Backs the Generator `float` primitive.
    RandomSeededFloat,
    /// `Random.seededChoiceRaw : Int -> List a -> (Maybe a, Int)` — pure seeded
    /// element pick, `(choice, nextSeed)`; `Nothing` only for an empty list.
    /// Backs the `Ipe.Random` `seededChoice` wrapper.
    RandomSeededChoice,
    // ── Test (the property runner's private primitives) ──────────────────────
    /// `Test.nameSeed : String -> Int` — the FNV-1a 64 hash of the name's UTF-8
    /// bytes with the sign bit cleared: a property's base seed. Reached only
    /// through `Ipe.Test.Fuzz`'s private alias.
    TestNameSeed,
    /// `Test.catchTrip : (() -> a) -> Result Error a` — runs the thunk and
    /// returns a runtime trip it raises as its typed error. Reached only
    /// through `Ipe.Test.Fuzz`'s private alias, so one property example that
    /// trips becomes a reported failure.
    TestCatchTrip,
    // ── Dict ────────────────────────────────────────────────────────────────
    DictEmpty,
    DictIsEmpty,
    DictSize,
    DictKeys,
    DictValues,
    DictToList,
    DictFromList,
    DictGet,
    DictMember,
    DictRemove,
    DictUnion,
    DictMap,
    DictInsert,
    DictFoldl,
    DictSingleton,
    DictFoldr,
    DictFilter,
    DictPartition,
    DictIntersect,
    DictDiff,
    DictUpdate,
    // ── Set ─────────────────────────────────────────────────────────────────
    SetEmpty,
    SetSize,
    SetToList,
    SetFromList,
    SetMember,
    SetInsert,
    SetRemove,
    SetUnion,
    SetIntersect,
    SetDiff,
    SetIsEmpty,
    SetSingleton,
    SetFoldl,
    SetFoldr,
    SetMap,
    SetFilter,
    SetPartition,
    // ── Bytes ───────────────────────────────────────────────────────────────
    BytesEmpty,
    BytesLength,
    BytesIsEmpty,
    BytesFromString,
    BytesToString,
    BytesFromHex,
    BytesToHex,
    BytesFromBase64,
    BytesToBase64,
    BytesFromBase32,
    BytesToBase32,
    BytesFromBase64Url,
    BytesToBase64Url,
    BytesAppend,
    BytesFromList,
    BytesToList,
    BytesGet,
    BytesConcat,
    BytesSlice,
    // ── Encoding ────────────────────────────────────────────────────────────
    EncodingBase64Encode,
    EncodingBase64Decode,
    EncodingUrlEncode,
    EncodingUrlDecode,
    EncodingPercentDecode,
    EncodingHexEncode,
    EncodingHexDecode,
    // ── Json.Encode ─────────────────────────────────────────────────────────
    JsonEncString,
    JsonEncInt,
    JsonEncFloat,
    JsonEncBool,
    JsonEncNull,
    JsonEncList,
    JsonEncObject,
    JsonEncEncode,
    /// `Json.Encode.canonical : Value -> Result Error String` — RFC 8785 text.
    JsonEncCanonical,
    // ── Json.Decode ─────────────────────────────────────────────────────────
    JsonDecString,
    JsonDecInt,
    JsonDecFloat,
    JsonDecBool,
    JsonDecValue,
    JsonDecDecodeString,
    JsonDecDecodeValue,
    JsonDecField,
    JsonDecAt,
    JsonDecIndex,
    JsonDecList,
    JsonDecNullable,
    JsonDecMap,
    JsonDecAndThen,
    JsonDecSucceed,
    JsonDecFail,
    JsonDecOneOf,
    JsonDecMap2,
    JsonDecMap3,
    JsonDecMap4,
    JsonDecMap5,
    JsonDecMap6,
    JsonDecMap7,
    JsonDecMap8,
    /// `Json.Decode.keyValuePairs : Decoder a -> Decoder (List (String, a))`.
    JsonDecKeyValuePairs,
    /// `Json.Decode.maybe : Decoder a -> Decoder (Maybe a)` — `Nothing` on any failure.
    JsonDecMaybe,
    /// `Json.Decode.dict : Decoder a -> Decoder (Dict String a)`.
    JsonDecDict,
    // ── Json.Decode.Pipeline ────────────────────────────────────────────────
    JsonDecPRequired,
    JsonDecPOptional,
    JsonDecPCustom,
    JsonDecPRequiredAt,
    // ── Crypto ──────────────────────────────────────────────────────────────
    CryptoSha256,
    CryptoSha512,
    CryptoSha1,
    CryptoMd5,
    CryptoRsaSha256Sign,
    /// `Crypto.publicKeyFromPem : String -> Result Error PublicKey`.
    CryptoPublicKeyFromPem,
    /// `Crypto.publicKeyFromDer : Bytes -> Result Error PublicKey`.
    CryptoPublicKeyFromDer,
    /// `Crypto.publicKeyFromCertificate : Bytes -> Result Error PublicKey` —
    /// the certificate's subject key; no trust decision.
    CryptoPublicKeyFromCertificate,
    /// `Crypto.signatureFromBytes : Bytes -> Signature`.
    CryptoSignatureFromBytes,
    /// `Crypto.verifyRsaSha256 : PublicKey -> Bytes -> Signature -> Bool`.
    CryptoVerifyRsaSha256,
    /// `Crypto.verifyRsaPkcs1Digest : PublicKey -> Digest -> Signature -> Bool`.
    CryptoVerifyRsaPkcs1Digest,
    CryptoConstantTimeEqual,
    CryptoAesGcmEncrypt,
    CryptoAesGcmDecrypt,
    CryptoChacha20Encrypt,
    CryptoChacha20Decrypt,
    CryptoAesKeyFromPassword,
    CryptoChachaKeyFromPassword,
    CryptoRandomBytes,
    CryptoRandomToken,
    // ── Uuid ────────────────────────────────────────────────────────────────
    UuidV4,
    UuidV7,
    UuidParse,
    // ── Jwt ─────────────────────────────────────────────────────────────────
    JwtEncodeHs256,
    JwtDecodeHs256,
    JwtEncodeRs256,
    JwtDecodeRs256,
    // ── Jwt builder API ─────────────────────────────────────────
    /// `Jwt.claims` — arity 0; returns an empty `Claims` accumulator.
    JwtClaims,
    /// `Jwt.hs256 : String -> Algorithm` — builds an HS256 algorithm descriptor.
    JwtHs256,
    /// `Jwt.rs256 : String -> Algorithm` — builds an RS256 algorithm descriptor.
    JwtRs256,
    /// `Jwt.subject : String -> Claims -> Claims` — sets the `sub` claim.
    JwtSubject,
    /// `Jwt.issuer : String -> Claims -> Claims` — sets the `iss` claim.
    JwtIssuer,
    /// `Jwt.audience : String -> Claims -> Claims` — sets the `aud` claim.
    JwtAudience,
    /// `Jwt.expiresAt : Int -> Claims -> Claims` — sets the `exp` claim (Unix ms).
    JwtExpiresAt,
    /// `Jwt.notBefore : Int -> Claims -> Claims` — sets the `nbf` claim (Unix ms).
    JwtNotBefore,
    /// `Jwt.issuedAt : Int -> Claims -> Claims` — sets the `iat` claim (Unix ms).
    JwtIssuedAt,
    /// `Jwt.jwtId : String -> Claims -> Claims` — sets the `jti` claim.
    JwtJwtId,
    /// `Jwt.withClaim : String -> JsonEnc.Value -> Claims -> Claims` — adds an arbitrary claim.
    JwtWithClaim,
    /// `Jwt.encode : Algorithm -> Claims -> Result Error String` — signs the claims.
    JwtEncode,
    /// `Jwt.decode : Algorithm -> String -> Result Error Claims` — verifies and decodes.
    JwtDecode,
    // ── Task combinators ────────────────────────────────────────────────────
    TaskSucceed,
    TaskFail,
    TaskMap,
    /// `Task.map2`..`Task.map5` — combine 2..5 independent tasks with an N-ary
    /// function; effects run in argument order, first `Err` short-circuits.
    TaskMap2,
    TaskMap3,
    TaskMap4,
    TaskMap5,
    /// `Task.attempt : (Result Error a -> msg) -> Task Error a -> Cmd msg` —
    /// bridge a `Task` into a `Cmd`, mapping the settled `Result` to a message.
    /// Emits the runtime `cmd_perform` (arg order swapped from `Cmd.perform`).
    TaskAttempt,
    TaskAndThen,
    TaskMapError,
    TaskOnError,
    TaskFromResult,
    TaskAndThenResult,
    TaskSequence,
    TaskParallel,
    TaskRun,
    /// `Task.perform` — 1-arg legacy alias of `Task.run`; both map to
    /// `task_run` at the runtime boundary.
    TaskPerform,
    /// `Task.lazy : (() -> Task e a) -> Task e a` — deferred task creation.
    TaskLazy,
    /// `Task.loop : Int -> s -> (s -> Task Error (Step s a)) -> Task Error a`.
    ///
    /// Runs a step from an initial state until it returns `Done`, at most the
    /// ceiling's number of times, at constant stack depth (runtime `task_loop`).
    TaskLoop,
    // ── Task retry surface (retryWith) ──────────────────────────────────────
    /// `Task.retryWith : RetryPolicy Error -> Task Error a -> Task Error a`
    /// Runs the task retrying per policy on failure.
    TaskRetryWith,
    /// `Task.linearBackoff : Int -> Int -> RetryPolicy e`
    /// Constant-delay policy; strategy=Linear.
    TaskLinearBackoff,
    /// `Task.exponentialBackoff : Int -> Int -> RetryPolicy e`
    /// Exponential back-off policy; strategy=Exponential.
    TaskExponentialBackoff,
    /// `Task.withJitter : RetryPolicy e -> RetryPolicy e`
    /// Upgrades the policy's strategy to its `*WithJitter` variant.
    TaskWithJitter,
    /// `Task.retryOn : (e -> Bool) -> RetryPolicy e -> RetryPolicy e`
    /// Sets the shouldRetry predicate.
    TaskRetryOn,
    /// `Task.withRetryOn : (e -> Bool) -> RetryPolicy e -> RetryPolicy e`
    /// Alias for retryOn.
    TaskWithRetryOn,
    /// `Task.defaultRetryPolicy : RetryPolicy e`
    /// 3 attempts, 500 ms exponential with jitter, retry-all.
    TaskDefaultRetryPolicy,
    /// `Task.withMaxAttempts : Int -> RetryPolicy e -> RetryPolicy e`
    TaskWithMaxAttempts,
    /// `Task.withBaseMs : Int -> RetryPolicy e -> RetryPolicy e`
    TaskWithBaseMs,
    // ── Io ──────────────────────────────────────────────────────────────────
    IoReadLine,
    /// `Io.readSecret : String -> Task Error Secret` — write a prompt, then read
    /// one line from stdin with terminal echo suppressed (a password read). The
    /// prior terminal mode is always restored, even on error. On a non-tty stdin
    /// this degrades to a plain line read (no echo state to toggle). The line is
    /// returned as an opaque sealed `Secret`, not a bare `String`: the plaintext
    /// is reachable only through the scoped `Secret.use` / `Secret.reveal` API, so
    /// a freshly-read secret cannot flow into a log/error/serialization by default.
    IoReadSecret,
    IoWriteStdout,
    IoWriteStderr,
    /// `Io.println : String -> Task Error ()` — write message + newline to stdout.
    IoPrintln,
    /// `Io.eprintln : String -> Task Error ()` — write message + newline to stderr.
    IoEprintln,
    // ── Debug (development-only) ──────────────────────────────────────────────
    /// `Debug.log : String -> a -> a` — print `"label: value"` to stderr, return
    /// the value unchanged. The one deliberate impure escape hatch; a production
    /// build (`ipe release`) rejects any use (IPE-L0140).
    DebugLog,
    /// `Debug.todo : String -> a` — typed unfinished-code marker. Compiles in
    /// development so the finished branches can run; reaching it at runtime aborts
    /// via the Error path (`TODO at <location>: <note>`) with a non-zero exit.
    /// Never returns a value of `a` — the `!` return makes it diverging. A
    /// production build (`ipe release`) rejects any use (IPE-L0140).
    DebugTodo,
    /// `Debug.explain : Attribute msg` — draw visible outlines on an element and
    /// all its descendants (box bounds vs padding, distinct colours). Never
    /// changes layout. Applies to the `Web` shape only; a production build
    /// (`ipe release`) rejects any use (IPE-L0140).
    DebugExplain,
    // ── Time (non-TEA) ──────────────────────────────────────────────────────
    TimeNow,
    TimeSleep,
    TimeUnixMillis,
    TimeTimeString,
    // `Ipe.Time` pure calendar helpers (no I/O). Reference:
    // `Ffi.callPure "Time_isLeapYear"` / `"Time_daysInMonth"`.
    TimeIsLeapYear,
    TimeDaysInMonth,
    // ── Time formatting + arithmetic (backed by time.rs) ──────────────────
    TimeFormat,
    TimeFormatHTTP,
    TimeFormatISO8601,
    TimeFormatRFC3339,
    TimeAddMillis,
    TimeDiffMillis,
    // ── System ──────────────────────────────────────────────────────────────
    SystemArgs,
    SystemGetenv,
    SystemGetenvOr,
    SystemGetArg,
    SystemGetenvInt,
    SystemGetenvBool,
    SystemSetenv,
    SystemUnsetenv,
    SystemCwd,
    SystemLoadEnv,
    SystemExit,
    // ── Random ──────────────────────────────────────────────────────────────
    RandomInt,
    RandomFloat,
    RandomChoice,
    /// `Random.choice : List a -> Task Error (Maybe a)` — entropy-backed uniform
    /// pick over any element type; total (`Nothing` only for an empty list).
    RandomChoiceMaybe,
    /// `Random.shuffle : List a -> Task Error (List a)` — entropy-backed
    /// Fisher-Yates; returns a new list, input unchanged.
    RandomShuffle,
    /// `Random.weighted : List (Float, a) -> Task Error (Maybe a)` —
    /// entropy-backed pick proportional to non-negative weights; total.
    RandomWeighted,
    // ── File ────────────────────────────────────────────────────────────────
    FileReadFile,
    FileWriteFile,
    FileExists,
    FileRemove,
    FileMkdirAll,
    FileReadFileLimit,
    FileReadBytes,
    FileReadBytesBeneath,
    FileWriteBytes,
    FileAppendBytes,
    FileAppend,
    FileReadDir,
    FileIsDir,
    FileTempFile,
    FileTempDir,
    FileCopy,
    FileRename,
    FileDelete,
    /// `File.walk : Path -> Task Error (List Path)` — recursive walk,
    /// files only, lexicographic order, symlink-cycle-safe.
    FileWalk,
    /// `File.walkMatching : Path -> (Path -> Bool) -> Task Error (List Path)`
    /// — like `walk` but filtered by a synchronous predicate.
    FileWalkMatching,
    // ── Process ───────────────────────────────────────────────────────────────
    ProcessRun,
    ProcessRunWith,
    ProcessRunInPty,
    // ── Http ────────────────────────────────────────────────────────────────
    HttpGet,
    HttpPost,
    HttpRequest,
    /// `Http.requestBytes : HttpRequest -> Task Error HttpBytesResponse`.
    HttpRequestBytes,
    HttpParseQuery,
    /// `Http.defaultRequest : Url -> Result Error HttpRequest` — primary
    /// request constructor over a typed `Url`; narrows the scheme to
    /// http/https at the API layer (fail-closed).
    HttpDefaultRequest,
    /// `Http.defaultRequestFromString : String -> Result Error HttpRequest` —
    /// the MARKED parse-at-the-boundary helper: one `Url.fromString` parse of a
    /// raw string, then the same fail-closed scheme narrowing.
    HttpDefaultRequestFromString,
    HttpWithMethod,
    HttpWithTimeout,
    HttpWithBody,
    /// `Http.withBodyBytes : Bytes -> HttpRequest -> HttpRequest`.
    HttpWithBodyBytes,
    HttpWithHeader,
    /// `Http.withUrl : Url -> HttpRequest -> Result Error HttpRequest` —
    /// retarget to a typed `Url`, re-narrowing the scheme (fail-closed).
    HttpWithUrl,
    /// `Http.withRedirects : RedirectPolicy -> HttpRequest -> HttpRequest` —
    /// pure builder that sets the redirect policy.
    HttpWithRedirects,
    /// `Http.methodFromString : String -> Maybe HttpMethod` — typed parse
    /// boundary; `Nothing` for unrecognised verbs.
    HttpMethodFromString,
    /// `Http.methodToString : HttpMethod -> String` — canonical uppercase string.
    HttpMethodToString,
    // ── Db ──────────────────────────────────────────────────────────────────
    DbConnect,
    /// `Db.open : DbLocation -> Task Error Db` — open the app pool at a typed
    /// location; the engine is the one `package.ipe` fixed.
    DbOpen,
    DbClose,
    // ── Ipe.Db.Location — the typed database location `Db.open` takes ──
    /// `Ipe.Db.Location.file`, lowered to `Int(modeTag) -> Path -> Result Error
    /// DbLocation`; the `Mode` ADT is marshalled to a tag by the wrapper.
    DbLocationFile,
    /// `Ipe.Db.Location.memory : DbLocation` — a private in-memory database.
    DbLocationMemory,
    /// `Ipe.Db.Location.dsn : Dsn -> DbLocation` — the database a parsed `Dsn`
    /// names.
    DbLocationDsn,
    // ── Ipe.Db.Dsn — the typed, opaque connection descriptor (parse surface) ──
    // Each returns/consumes primitives (`Int`/`String`/`Secret`) plus the opaque
    // `Dsn`; the `Driver`/`TlsMode` ADTs are marshalled to/from small-integer tags
    // by the compiled-source `Ipe.Db.Dsn` wrapper, so no ADT crosses the kernel
    // boundary directly.
    /// `Ipe.Db.Dsn.parse : String -> Result Error Dsn` — parse a full DSN URL
    /// string into the opaque descriptor, fail-closed on every invalid shape.
    DsnParse,
    /// The typed-parts constructor `Ipe.Db.Dsn.build`, lowered to primitive args:
    /// `Int(driverTag) -> String(host) -> Int(port) -> String(db) -> String(user)
    /// -> Secret(password) -> Int(tlsTag) -> Result Error Dsn`.
    DsnBuild,
    /// `dsn_driver : Dsn -> Int` — the driver discriminant, re-tagged to the
    /// `Driver` ADT in the wrapper.
    DsnDriverTag,
    /// `dsn_host : Dsn -> String`.
    DsnHost,
    /// `dsn_port : Dsn -> Int`.
    DsnPort,
    /// `dsn_database : Dsn -> String`.
    DsnDatabase,
    /// `dsn_user : Dsn -> String`.
    DsnUser,
    /// `dsn_tls : Dsn -> Int` — the TLS-mode discriminant, re-tagged to the
    /// `TlsMode` ADT in the wrapper.
    DsnTlsTag,
    /// `Ipe.Db.Dsn.redacted : Dsn -> String` — the credential-free render.
    DsnRedacted,
    // ── Ipe.Db external Connection — connecting a parsed `Dsn` to a live,
    // read-only-by-type foreign database (distinct from the app's `Db`). ──
    /// `Ipe.Db.Dsn.open : Dsn -> Task Error (Connection ReadOnly)` — the SAFE
    /// connector. Opens an independent pool of the driver the `Dsn` names;
    /// discloses `network`. Read-only by phantom type — a write against the
    /// returned connection is a compile-time type error.
    DbConnOpen,
    /// `Ipe.Db.Dsn.close : Connection mode -> Task Error ()` — return the pool.
    /// Total and idempotent over either access mode.
    DbConnClose,
    /// `Ipe.Db.Unsafe.unsafeExecRawOn : Connection ReadWrite -> String -> Task
    /// Error Int` — verbatim SQL against an external connection. Requires
    /// `Connection ReadWrite`, so a `Connection ReadOnly` cannot type-check into
    /// it (the read-only guarantee is a compile error, not a runtime check).
    DbConnUnsafeExecRawOn,
    /// `Db.findWhereOn : Connection a -> String -> SqlFragment -> Task Error
    /// (List (Dict String (Maybe String)))` — read the rows matching a `Sql.*`-built
    /// fragment from an EXTERNAL connection. Mode-polymorphic in `a`: a read is
    /// available on `Connection ReadOnly` and `ReadWrite` alike. Same validated
    /// identifiers + bound params as the app-`Db` `findWhere`.
    DbConnFindWhere,
    /// `Db.queryDecodeOn : Connection a -> String -> List b -> Decoder c -> Task
    /// Error (List c)` — typed query with a per-row decoder against an EXTERNAL
    /// connection, so a foreign source of a different dialect reads through one
    /// codec. Bound-parameter-only (the safe path); mode-polymorphic in `a`.
    DbConnQueryDecode,
    /// `Db.getByIdOn : Connection a -> String -> String -> Task Error (Maybe
    /// (Dict String (Maybe String)))` — read a single row by id from an EXTERNAL
    /// connection; the id binds as a parameter. Mode-polymorphic in `a`.
    DbConnGetById,
    DbExecRaw,
    DbExec,
    DbQuery,
    DbQueryDecode,
    DbGetString,
    DbGetInt,
    DbGetBool,
    DbGetField,
    DbInsertRow,
    DbGetById,
    DbUpdateById,
    DbDeleteById,
    DbFindOneByField,
    DbFindManyByField,
    DbFindByConditions,
    DbInsertFields,
    DbUpdateFields,
    DbInsertFieldsReturning,
    DbWithTransaction,
    DbMigrate,
    /// `Db.defaultMigration : String -> Migration` — a Migration named with an
    /// empty SQL body.
    DbDefaultMigration,
    // ── Db.Store (accessor-typed query column) ────────────────────────────────
    /// `Store.eq : (row -> t) -> t -> Cond` — the accessor-typed equality leaf.
    /// The scheme presents its first parameter as the getter arrow `row -> t`, so
    /// an accessor literal `.field` unifies against it by ordinary inference and
    /// the comparison value's type `t` is pinned to the field's type. At lowering
    /// the accessor argument is recognised and replaced by the validated column
    /// identifier; the call becomes the `Compare OpEq name (sqlValue)` `Cond`
    /// constructor, so the audited `Cond`→`SqlFragment` path is reused unchanged.
    StoreEqCol,
    /// `Store.join : Store a -> (a -> k) -> Store b -> (b -> k) -> Joined a b` —
    /// an inner join of two stores on key equality. The two accessor arguments
    /// (`.authorId`, `.id`) name the join columns the same way `Store.eq` names a
    /// column; their result type `k` must match, so a mistyped join key is a type
    /// error. At lowering each accessor is recognised and replaced by its
    /// validated column identifier, and the call becomes the `joinNamed` stdlib
    /// helper carrying both stores and both key columns.
    StoreJoin,
    /// `Store.select : (( Cols a, Cols b ) -> row) -> Joined a b -> Select row`
    /// — project specific columns of a join. The lambda receives the two sides'
    /// column records; a field accessor on a `Cols` record is a validated column
    /// reference (a `Proj`), so the projection cannot name a column absent from
    /// the codec or carry a raw value into SQL text. At lowering the lambda is
    /// read into the ordered `(alias, column)` projection list and a per-column
    /// decoder, and the call becomes the `selectNamed` stdlib helper.
    StoreSelect,
    /// `Store.literal : t -> t` — a projection element that binds its argument
    /// as a SQL parameter (`? AS pN`) rather than naming a column. Valid only
    /// inside a `Store.select` projection lambda; recognized structurally at
    /// lowering (the argument is bound as a `SqlValue` in the SELECT, never
    /// interpolated into SQL text). An accessor-intercept placeholder: a
    /// point-free or partially-applied `literal` is a fail-closed IPE-L0146.
    StoreLiteral,
    /// `Store.upper : String -> String` — a projection-body operator that wraps
    /// a column reference in SQL `UPPER(…)`. Valid only as a direct element of a
    /// `Store.select` projection body applied to a `side.field` column reference.
    /// Recognized structurally at lowering; the column is re-validated by the
    /// runtime (defence in depth). Point-free or partial use is a fail-closed
    /// IPE-L0146.
    StoreUpper,
    /// `Store.lower : String -> String` — a projection-body operator that wraps
    /// a column reference in SQL `LOWER(…)`. Symmetric counterpart to
    /// `StoreUpper`; the same structural restrictions apply.
    StoreLower,
    /// `Store.coalesce : Projection a -> Projection a -> Projection a` — emits
    /// `COALESCE(a, b) AS pN` in the SELECT list. Both operands must be either a
    /// bare column reference (`side.field`) or a `Store.literal` value; the two
    /// arguments must share the same `Projection` type variable. Lowered inline
    /// to a `COALESCE` sentinel triple in the projection descriptor; the
    /// runtime-fn name is a never-called placeholder.
    StoreCoalesce,
    /// `Store.add : number a => a -> a -> a` — emits `(a + b) AS pN` in a
    /// projection SELECT list.  Both operands are a bare column reference
    /// (`side.field`) or a `Store.literal` value, sharing one numeric type.
    /// Lowered inline to an arithmetic term in the projection descriptor; the
    /// runtime-fn name is a never-called placeholder.
    StoreAdd,
    /// `Store.sub : number a => a -> a -> a` — emits `(a - b) AS pN`.  Same
    /// operand and numeric-type restrictions as `StoreAdd`.
    StoreSub,
    /// `Store.mul : number a => a -> a -> a` — emits `(a * b) AS pN`.  Same
    /// operand and numeric-type restrictions as `StoreAdd`.
    StoreMul,
    /// `Store.eqBy : Codec t -> (row -> t) -> t -> Cond` — the accessor-typed
    /// equality leaf for an ENUM or newtype column whose wire form is not
    /// type-derivable. The `Codec t` argument projects the comparison value to a
    /// bound `SqlValue`; the getter-arrow scheme (as `StoreEqCol`) pins the
    /// column and value types. At lowering the accessor becomes the validated
    /// column identifier and the value is bound through the codec, so the same
    /// audited `Cond`→`SqlFragment` path applies.
    StoreEqBy,
    /// `Store.neq : (row -> t) -> t -> Cond` — accessor-typed not-equal leaf.
    /// Mirrors `StoreEqCol` but emits `OpNeq` in the `Compare` constructor.
    StoreNeqCol,
    /// `Store.neqBy : Codec t -> (row -> t) -> t -> Cond` — codec twin of
    /// `StoreNeqCol`. Mirrors `StoreEqBy` with `OpNeq`.
    StoreNeqBy,
    /// `Store.gt : (row -> t) -> t -> Cond` — accessor-typed greater-than leaf.
    StoreGtCol,
    /// `Store.gtBy : Codec t -> (row -> t) -> t -> Cond` — codec twin.
    StoreGtBy,
    /// `Store.gte : (row -> t) -> t -> Cond` — accessor-typed ≥ leaf.
    StoreGteCol,
    /// `Store.gteBy : Codec t -> (row -> t) -> t -> Cond` — codec twin.
    StoreGteBy,
    /// `Store.lt : (row -> t) -> t -> Cond` — accessor-typed < leaf.
    StoreLtCol,
    /// `Store.ltBy : Codec t -> (row -> t) -> t -> Cond` — codec twin.
    StoreLtBy,
    /// `Store.lte : (row -> t) -> t -> Cond` — accessor-typed ≤ leaf.
    StoreLteCol,
    /// `Store.lteBy : Codec t -> (row -> t) -> t -> Cond` — codec twin.
    StoreLteBy,
    /// `Store.like : (row -> String) -> String -> Cond` — accessor-typed LIKE
    /// leaf. The accessor must name a `String` field; the pattern is a bound
    /// parameter (wildcards are data, never SQL text).
    StoreLike,
    /// `Store.startsWith : (row -> String) -> String -> Cond` — accessor-typed
    /// literal-prefix leaf.
    ///
    /// The accessor must name a `String` field. The prefix is literal: `%`,
    /// `_` and `\` in it match themselves, and the match is case-sensitive on
    /// every engine under a deterministic collation; a Postgres column
    /// declared with a nondeterministic collation (a case-insensitive ICU one)
    /// compares by that collation instead. It renders through `Sql.startsWith`,
    /// so an empty prefix, one holding a NUL character, or one longer than
    /// 16384 bytes is refused as a typed error before any SQL is sent.
    StoreStartsWith,
    /// `Store.isNull : (row -> t) -> Cond` — accessor-typed IS NULL leaf.
    /// Arity 1: only the accessor (column name), no value.
    StoreIsNull,
    /// `Store.notNull : (row -> t) -> Cond` — accessor-typed IS NOT NULL leaf.
    StoreNotNull,
    /// `Store.inList : (row -> t) -> List t -> Cond` — accessor-typed IN-list
    /// leaf for scalar fields. Each element binds as a parameter; an empty
    /// list lowers to the always-false `Cond` (`OrList []`).
    StoreInListCol,
    /// `Store.inListBy : Codec t -> (row -> t) -> List t -> Cond` — codec
    /// twin. Each element is projected through the codec; dropped on failure.
    StoreInListBy,
    // ── Db.Store column-spec builders (accessor-typed) ───────────────────────
    /// `Store.primaryKey : (row -> t) -> Store row -> Store row` — marks the
    /// accessor-named column the primary key. The intercept extracts the column
    /// name and delegates to the `primaryKeyNamed` stdlib helper.
    StorePrimaryKey,
    /// `Store.compositePrimaryKey2 : (row -> a) -> (row -> b) -> Draft row ->
    /// Draft row` — makes the two accessor-named columns one table-level
    /// primary key. The intercept extracts both column names and delegates to
    /// the `compositePrimaryKeyNamed` stdlib helper with them as a list.
    StoreCompositePrimaryKey2,
    /// `Store.compositePrimaryKey3 : (row -> a) -> (row -> b) -> (row -> c) ->
    /// Draft row -> Draft row` — the three-column form of
    /// `compositePrimaryKey2`.
    StoreCompositePrimaryKey3,
    /// `Store.serial : (row -> t) -> Store row -> Store row` — marks the
    /// accessor-named column DB-assigned (serial).
    StoreSerial,
    /// `Store.unique : (row -> t) -> Store row -> Store row` — marks the
    /// accessor-named column unique.
    StoreUnique,
    /// `Store.defaultNow : (row -> t) -> Store row -> Store row` — marks the
    /// accessor-named column DB-stamped with the current time on insert.
    StoreDefaultNow,
    /// `Store.touchOnUpdate : (row -> t) -> Store row -> Store row` — marks
    /// the accessor-named column a DB-stamped updated-at column.
    StoreTouchOnUpdate,
    /// `Store.defaultText : (row -> String) -> String -> Store row -> Store row`
    /// — gives the accessor-named column a DB-level `DEFAULT` of the text value.
    StoreDefaultText,
    /// `Store.defaultInt : (row -> Int) -> Int -> Store row -> Store row` —
    /// gives the accessor-named column a DB-level `DEFAULT` of the integer value.
    StoreDefaultInt,
    /// `Store.ownerColumn : (row -> t) -> Policy row` — a row-security policy of
    /// one owner-column rule over the accessor-named column. The intercept
    /// extracts the column name and delegates to the `ownerColumnNamed` stdlib
    /// helper.
    StoreOwnerColumn,
    /// `Store.immutable : (row -> t) -> Policy row` — a row-security policy of
    /// one immutable-column rule over the accessor-named column. The intercept
    /// extracts the column name and delegates to the `immutableNamed` helper.
    StoreImmutable,
    /// `Store.mask : (row -> t) -> Pred row -> Policy row -> Policy row` — a
    /// column-masking policy refinement: the accessor-named column is projected
    /// as `CASE WHEN (<pred>) THEN col ELSE NULL END` in every secured read, so an
    /// unauthorized row yields `Nothing` for that column. The intercept extracts
    /// the validated, snake-cased column name and delegates to the `maskNamed`
    /// stdlib helper (`maskNamed col pred policy`). An accessor-intercept
    /// placeholder; a non-nullable masked column fails closed at `secured`.
    StoreMask,
    /// `Store.correlate : (share -> t) -> (row -> t) -> Pred share` — the
    /// column=column correlation leaf of a `Store.existsIn` predicate: it equates
    /// a `share`-side column with an OUTER-`row`-side column (`shares.doc =
    /// docs.id`), the one comparison `Cond`/`matchWhere` cannot express (their RHS
    /// is always a bound value). Both accessors name validated columns pinned to
    /// their own record types by the shared `t`. Valid ONLY as the body (or an
    /// `allOf` element) of an `existsIn` lambda; the intercept reads both
    /// accessors structurally. A point-free or standalone use is a fail-closed
    /// IPE-L0149. An accessor-intercept placeholder.
    StoreCorrelate,
    /// `Store.existsIn : Secured share -> (share -> row -> Pred share) -> Pred row`
    /// — a correlated-subquery row-security predicate: the outer row is admitted
    /// when a row of the referenced `share` store satisfies both the lambda's
    /// correlation (via `Store.correlate`) AND the share store's OWN read policy
    /// (composed in, defence in depth). Lowered by a two-binder walker that reads
    /// the `\share row -> …` lambda into a `PExists` data leaf carrying the share
    /// table, the two correlation columns, and the share read policy. The share's
    /// columns and the outer row's columns are both re-validated by `secured`. An
    /// accessor-intercept placeholder.
    StoreExistsIn,
    /// `Store.orderByLeft : (a -> k) -> Order -> Joined a b -> Joined a b` —
    /// sort a join result by a column on the LEFT side (`a0`), ascending or
    /// descending. The accessor names the column (validated at lowering, the same
    /// snake-case derivation every other accessor-typed leaf uses); `Order` is
    /// `Asc | Desc`. At lowering the accessor becomes the validated column
    /// identifier and the call becomes `orderByLeftNamed`, which adds the
    /// `ORDER BY a0.col ASC|DESC` clause to the join/projection statement.
    StoreOrderByLeft,
    /// `Store.orderByRight : (b -> k) -> Order -> Joined a b -> Joined a b` —
    /// the right-side (`a1`) counterpart to `StoreOrderByLeft`. The accessor
    /// names a column on the right store; `Order` is `Asc | Desc`.
    StoreOrderByRight,
    // ── Db.Decode ───────────────────────────────────────────────────────────
    DbDecString,
    DbDecInt,
    DbDecFloat,
    DbDecBool,
    DbDecNullable,
    DbDecMap,
    DbDecAndThen,
    DbDecSucceed,
    DbDecFail,
    DbDecMap2,
    DbDecMap3,
    DbDecMap4,
    DbDecRequired,
    DbDecOptional,
    DbDecMoney,
    /// `Db.Decode.decimal : String -> Decoder Decimal` — reads a TEXT column
    /// as an exact-decimal value. Symmetric counterpart to `DbDecMoney`
    /// (which returns `Decoder (Decimal, String)`).
    DbDecDecimal,
    /// `Db.Decode.bytes : String -> Decoder (List Int)` — hex-decodes a
    /// BYTEA/BLOB column written by `SqlBytes` back to raw bytes.
    DbDecBytes,
    // ── TEA: Cmd / Sub / Time.every ─────────────────────────────────────────
    CmdNone,
    CmdBatch,
    CmdPerform,
    /// `Cmd.map` — `(a -> msg) -> Cmd a -> Cmd msg`; retags a sub-component's
    /// commands into the parent's message type.
    CmdMap,
    SubNone,
    SubBatch,
    SubEvery,
    TimeEvery,
    /// `Sub.map` — `(a -> msg) -> Sub a -> Sub msg`; the `Sub` twin of
    /// [`Self::CmdMap`].
    SubMap,
    /// `Tui.Sub.onKey` — `(KeyEvent -> msg) -> Sub msg`, key input as a subscription.
    ///
    /// Reachable only through `Ipe.Tea.Tui.Sub`, so only a `Tui.tea` app can
    /// name it.
    TuiSubOnKey,
    /// `Cli.Sub.onLine` — `(String -> msg) -> Sub msg`, line input as a subscription.
    ///
    /// Reachable only through `Ipe.Tea.Cli.Sub`, so only a `Cli.tea` app can
    /// name it.
    CliSubOnLine,
    // ── TEA: pub/sub ────────────────────────────────────────────────────────
    /// `Cmd.publish` — `"publish"` registered in canon `QUALIFIERS`.
    CmdPublish,
    /// `Cmd.publishNoEcho` — alongside `CmdPublish`.
    CmdPublishNoEcho,
    /// `Sub.subscribeTopic`.
    SubSubscribeTopic,
    /// `PubSub.publish` — reserved; absent from [`Self::ALL`] until the
    /// `"PubSub"` qualifier is added to the canon `QUALIFIERS` table.
    PubSubPublish,
    /// `PubSub.publishNoEcho` — reserved; absent from [`Self::ALL`].
    PubSubPublishNoEcho,
    /// `PubSub.topic : String -> Topic a` — constructs a typed topic handle.
    /// Emits as the identity function: `Topic a` erases to `String` at runtime.
    /// Resolved exclusively through `Kernel.kernel "PubSub_topic"` in `Ipe.PubSub`.
    PubSubTopic,
    // ── Ipe.Http.Server / Middleware / RateLimit ─────────────────────────────
    ServerGet,
    ServerPost,
    ServerPut,
    ServerDelete,
    ServerAny,
    ServerApi,
    ServerStatic,
    /// `Server.mountApp : String -> WebApp -> Route` — mount a `Web.embed`
    /// handle at a path prefix into the shared server Router. The nominal
    /// `WebApp` argument is the §9 type gate (a non-`WebApp` shape leaf is a
    /// compile error). Contributes one served route-group; the app runs on the
    /// same port as the sibling `Server.get`/`post` handlers (one listener).
    ServerMountApp,
    ServerListen,
    ServerText,
    ServerJson,
    ServerHtml,
    ServerWithStatus,
    ServerWithHeader,
    ServerRedirect,
    ServerParam,
    ServerQueryParam,
    ServerHeader,
    ServerGetCookie,
    ServerBody,
    ServerBodyBytes,
    ServerPath,
    ServerMethod,
    ServerCookieNew,
    ServerWithCookie,
    // Authed-route surface — the sole compiler path to the fail-closed
    // Principal-minting runtime middleware.
    ServerAuthConfig,
    ServerTokenBearer,
    ServerCookieToken,
    /// `Server.withRevocation : RevocationMode -> AuthConfig -> AuthConfig` — arms
    /// the per-request revocation gate on an `AuthConfig`.
    ServerWithRevocation,
    ServerGetAuthed,
    ServerPostAuthed,
    ServerPutAuthed,
    ServerDeleteAuthed,
    MiddlewareWithCors,
    MiddlewareWithLogging,
    MiddlewareWithBasicAuth,
    MiddlewareWithRateLimit,
    MiddlewareWithCsrf,
    RateLimitAllow,
    // ── Ipe.Ui / Ipe.Html render kernels ─────────────────────────────────
    UiLayout,
    UiLayoutWith,
    HtmlRender,
    HtmlEscapeText,
    HtmlEscapeAttr,
    HtmlAttrToString,
    // ── Ipe.Ui element builders ──────────────────────────────────────────
    UiNone,
    UiText,
    UiHtml,
    /// `Ui.cells : List (List Char) -> Element msg` — a raw terminal cell grid
    /// embedded as an island inside an `Ipe.Ui` view under `Tui.tea`.
    UiCells,
    /// `UiCells.none : Screen msg` — empty cell, matching `Ui.none` but returns
    /// `Screen msg`.
    UiCellsNone,
    /// `UiCells.text : String -> Screen msg` — a text leaf returning `Screen msg`.
    UiCellsText,
    /// `UiCells.el : List (Attribute msg) -> Screen msg -> Screen msg` — a single
    /// child wrapper returning `Screen msg`.
    UiCellsEl,
    /// `UiCells.row : List (Attribute msg) -> List (Screen msg) -> Screen msg` — a
    /// horizontal layout row returning `Screen msg`.
    UiCellsRow,
    /// `UiCells.column : List (Attribute msg) -> List (Screen msg) -> Screen msg` —
    /// a vertical layout column returning `Screen msg`.
    UiCellsColumn,
    /// `UiCells.cells : List (List Char) -> Screen msg` — a raw character-grid
    /// island inside a `Screen`-typed Tui view.
    UiCellsCells,
    // ── Ipe.Ui.Tui cell-native attribute builders ─────────────────────────
    /// `TuiUi.spacing : Int -> Attribute msg` — gap between children, in cells.
    TuiUiSpacing,
    /// `TuiUi.padding : Int -> Attribute msg` — inner padding, in cells.
    TuiUiPadding,
    /// `TuiUi.alignLeft : Attribute msg`
    TuiUiAlignLeft,
    /// `TuiUi.alignRight : Attribute msg`
    TuiUiAlignRight,
    /// `TuiUi.center : Attribute msg` — centre content horizontally.
    TuiUiCenter,
    /// `TuiUi.bold : Attribute msg`
    TuiUiBold,
    /// `TuiUi.underline : Attribute msg`
    TuiUiUnderline,
    /// `TuiUi.dim : Attribute msg` — faint text.
    TuiUiDim,
    /// `TuiUi.reverse : Attribute msg` — reverse video.
    TuiUiReverse,
    /// `TuiUi.color : Color -> Attribute msg` — foreground text colour.
    TuiUiColor,
    /// `TuiUi.bg : Color -> Attribute msg` — background colour.
    TuiUiBg,
    // ── Ipe.Ui.Cli line-oriented view + attribute builders ─────────────────
    /// `CliUi.none : Lines msg` — the empty line view.
    CliUiNone,
    /// `CliUi.text : String -> Lines msg` — one unstyled line.
    CliUiText,
    /// `CliUi.line : List (Attribute msg) -> String -> Lines msg` — one styled line.
    CliUiLine,
    /// `CliUi.lines : List (Lines msg) -> Lines msg` — stack lines vertically.
    CliUiLines,
    /// `CliUi.bold : Attribute msg`
    CliUiBold,
    /// `CliUi.underline : Attribute msg`
    CliUiUnderline,
    /// `CliUi.dim : Attribute msg` — faint text.
    CliUiDim,
    /// `CliUi.reverse : Attribute msg` — reverse video.
    CliUiReverse,
    /// `CliUi.color : Color -> Attribute msg` — foreground text colour.
    CliUiColor,
    /// `CliUi.bg : Color -> Attribute msg` — background colour.
    CliUiBg,
    // ── Ipe.Color terminal palette constructors (the `AnsiColor` type) ─────────
    // Internal kernel home stays `TermColor` (the reachability key
    // `TermColor_*`); the user surface is `Ipe.Color`, the return type
    // `AnsiColor`.
    /// `TermColor.black : AnsiColor`
    TermColorBlack,
    /// `TermColor.red : AnsiColor`
    TermColorRed,
    /// `TermColor.green : AnsiColor`
    TermColorGreen,
    /// `TermColor.yellow : AnsiColor`
    TermColorYellow,
    /// `TermColor.blue : AnsiColor`
    TermColorBlue,
    /// `TermColor.magenta : AnsiColor`
    TermColorMagenta,
    /// `TermColor.cyan : AnsiColor`
    TermColorCyan,
    /// `TermColor.white : AnsiColor`
    TermColorWhite,
    /// `TermColor.brightBlack : AnsiColor`
    TermColorBrightBlack,
    /// `TermColor.brightRed : AnsiColor`
    TermColorBrightRed,
    /// `TermColor.brightGreen : AnsiColor`
    TermColorBrightGreen,
    /// `TermColor.brightYellow : AnsiColor`
    TermColorBrightYellow,
    /// `TermColor.brightBlue : AnsiColor`
    TermColorBrightBlue,
    /// `TermColor.brightMagenta : AnsiColor`
    TermColorBrightMagenta,
    /// `TermColor.brightCyan : AnsiColor`
    TermColorBrightCyan,
    /// `TermColor.brightWhite : AnsiColor`
    TermColorBrightWhite,
    /// `TermColor.default : AnsiColor` — the terminal's own default colour.
    TermColorDefault,
    /// `TermColor.rgb : Int -> Int -> Int -> AnsiColor` — a 24-bit truecolour.
    TermColorRgb,
    /// `TermColor.rgba : Int -> Int -> Int -> Float -> AnsiColor` — truecolour + alpha.
    TermColorRgba,
    /// `CustomElement.node : CustomElement down up -> down -> (up -> msg) -> Element msg` —
    /// the one view node that places a typed JS custom-element widget. The
    /// `CustomElement` handle is opaque; it lowers to the shipped widget handle
    /// type and is placed in the view tree by the widget transport.
    UiWidget,
    /// `Ui.node : Description -> List (Attribute msg) -> List (Element msg) -> Element msg`
    /// — the irreducible container-element constructor. The layout builders
    /// (`el`/`row`/`column`/`wrappedRow`/`grid`) are pure Ipê over this in
    /// `Ipe/Ui.ipe`.
    UiNode,
    /// `Ui.taggedNode : String -> Description -> List (Attribute msg) -> List (Element msg) -> Element msg`
    /// — the irreducible tagged-element constructor. The flow builders
    /// (`paragraph`/`textColumn`/`form`/`input`) are pure Ipê over this.
    UiTaggedNode,
    UiButton, // (List Attr, { onPress : Maybe msg, label : Element msg }) → Element msg
    UiLink,   // (List Attr, { url : String, label : Element msg }) → Element msg
    /// `Ui.image : List Attr -> { src : String, description : String } -> Element msg`
    /// — renders `<img src=… alt=…>` (a void `TaggedNode`, no children).
    UiImage,
    // ── Ipe.Ui nearby attribute builders (absolute-positioned overlays) ──
    /// `Ui.above : Element msg -> Attribute msg`
    UiAbove,
    /// `Ui.below : Element msg -> Attribute msg`
    UiBelow,
    /// `Ui.onLeft : Element msg -> Attribute msg`
    UiOnLeft,
    /// `Ui.onRight : Element msg -> Attribute msg`
    UiOnRight,
    /// `Ui.inFront : Element msg -> Attribute msg`
    UiInFront,
    /// `Ui.behind : Element msg -> Attribute msg`
    UiBehind,
    // ── Ipe.Ui attribute builders ────────────────────────────────────────
    UiSpacing,
    UiPadding,
    UiPaddingXY,
    /// `Ui.paddingEach : { top : Int, right : Int, bottom : Int, left : Int } -> Attribute msg`
    UiPaddingEach,
    UiWidth,
    UiHeight,
    UiCenterX,
    UiCenterY,
    UiAlignLeft,
    UiAlignRight,
    UiAlignTop,
    UiAlignBottom,
    UiPointer,
    UiClip,
    /// `Ui.clipX : Attribute msg` — `AttrOverflow "clip" "visible"` (single-axis
    /// clip; Y stays truly visible, no `auto`-scrollbar promotion).
    UiClipX,
    /// `Ui.clipY : Attribute msg` — `AttrOverflow "visible" "clip"`.
    UiClipY,
    UiScrollbars,
    /// `Ui.scrollbarX : Attribute msg` — `AttrOverflow "auto" "hidden"`.
    UiScrollbarX,
    /// `Ui.scrollbarY : Attribute msg` — `AttrOverflow "hidden" "auto"`.
    UiScrollbarY,
    UiGridColumns,
    // ── Ipe.Ui Length builders ───────────────────────────────────────────
    UiPx,
    UiFill,
    UiContent,
    UiShrink,
    UiFillPortion,
    UiVh,
    UiVw,
    UiMinimum,
    UiMaximum,
    // ── Ipe.Ui Color builders ────────────────────────────────────────────
    UiRgb,
    UiRgba,
    UiWhite,
    UiBlack,
    UiTransparent,
    /// `Ui.colorCss color` — convert a `Color` to its CSS string representation.
    UiColorCss,
    // ── Background / Border / Font sub-modules ───────────────────────────
    BackgroundColor,
    BackgroundImage,
    /// `Background.linearGradient : Float -> List (Float, Color) -> Attribute msg`
    /// — renders `background-image: linear-gradient(<angle>deg, <c1> <p1>%, …);`
    /// via the existing `AttrBgGradient` runtime variant.
    BackgroundLinearGradient,
    BorderWidth,
    BorderRounded,
    BorderColor,
    BorderWidthEach, // { top : Int, right : Int, bottom : Int, left : Int } → Attribute msg
    BorderShadow, // { offsetX : Int, offsetY : Int, blur : Int, spread : Int, color : Color } → Attribute msg
    BorderGlow,   // Int → Color → Attribute msg (box-shadow, 0,0 offset + 0 spread; blur + colour)
    BorderInnerShadow, // same record as BorderShadow but INSET → Attribute msg
    FontSize,
    FontColor,
    FontFamily,
    FontBold,
    FontItalic,
    // ── Html element builders ────────────────────────────────────────────
    HtmlTextNode,
    HtmlRawNode,
    HtmlNode,
    /// `Html.voidNode : String -> List Attr -> Html msg` — a void element of an
    /// arbitrary (runtime) tag; the generic counterpart of the fixed-tag void
    /// builders below. Routes through the same `html_node_(tag, attrs, [])`
    /// sink as `Html.node`, just with an empty children vec baked at emit.
    HtmlVoidNode,
    /// `Html.doctype : List Html -> Html msg` — wraps children in the
    /// `!doctype-wrapper` pseudo-tag; `html::render_into_ctx` already
    /// special-cases that tag to emit a literal `<!DOCTYPE html>` prefix then
    /// the children directly (renderer support pre-existed this kernel wiring).
    HtmlDoctype,
    /// `Html.titleNode : String -> Html msg` — wraps a raw string directly in
    /// `<title>` (`HElement "title" [] [HText s]`).
    HtmlTitleNode,
    /// `Html.toString : Html msg -> String` — alias of `Html.render` (same
    /// runtime kernel `html_render_`), kept for API familiarity.
    HtmlToString,
    /// `Html.styleNode : List Attr -> String -> Html msg` — arity-2, distinct
    /// from the arity-3 `HtmlNode`. Its dedicated runtime kernel
    /// `html_style_node_` close-tag-neutralises the CSS body at construction
    /// (F7).
    HtmlStyleNode,
    /// `Html.Unsafe.unsafeScript : String -> Html msg` — an inline `<script>`
    /// with a verbatim JavaScript body. An escape hatch homed in
    /// `Ipe.Html.Unsafe` (its import discloses the `unsafe` capability), named
    /// `unsafe*`, never on the safe `Ipe.Html` surface: a script body is
    /// trusted-code injection. Its kernel `html_script_node_` neutralises a
    /// `</script` breakout at construction, mirroring `styleNode`.
    HtmlScriptNode,
    // ── Ipe.Html.Attributes retained primitives ─────────────────────────
    // The three irreducible `Attribute`-value constructors. The fixed-key
    // builders (`class`/`checked`/…) are pure Ipê in `Ipe/Html/Attributes.ipe`
    // over these, reached via `Kernel.kernel "Attr_attribute"` etc.
    HtmlAttribute,     // `attribute : String -> String -> Attribute msg`
    HtmlBoolAttribute, // `boolAttribute : String -> Bool -> Attribute msg`
    HtmlNoAttr,        // `noAttr : Attribute msg`
    // ── Ipe.Web app-entry kernels ───────────────────────────────────────
    WebApp,
    /// `Web.embed : { … } -> WebApp` — produce a mountable web-app handle from
    /// the same six-field cfg as `Web.tea`. The result is the opaque `WebApp`
    /// leaf; unlike `Web.tea` (a top-level entry that binds its own listener),
    /// an `embed`'d `WebApp` is meant to be `Server.mountApp`'d into a shared
    /// server router on one port. Shares `Web.tea`'s emit path.
    WebEmbed,
    WebRoute,
    /// `Web.pageLink : List (WebRoute page) -> List (Attribute msg) -> { to : page, current : page, label : Element msg } -> Element msg`
    /// — an `<a ipe-nav>` whose `href` the route table's own renderer mints.
    WebPageLink,
    WebRenderStatic,
    // ── Ipe.Terminal app-entry kernels ───────────────────────────────────
    /// `Tui.tea` — full-screen TEA entry, `view : Model -> Element
    /// Msg`, driven by `onKey`.
    TerminalAppScreen,
    // ── Ipe.Web app-entry with runtime settings ──────────────────────────
    /// `Web.appWith : List (Setting Web) -> { … } -> app` — the additive
    /// settings-carrying web entry. Same cfg record as `Web.tea`, preceded by a
    /// shape-checked `List (Setting Web)` (a `Terminal`-only or cross-shape
    /// setting is a type error in this slot).
    WebAppWith,
    // ── Ipe.App runtime-config front door ────────────────────────────────
    /// `App.fromEnv : String -> Secret` — the ONLY way to obtain a config
    /// `Secret` from an environment variable. A hard-coded credential is a
    /// plain `String`, so it does not type-check where a `Secret` is required.
    AppFromEnv,
    /// `App.fromEnvRequired : String -> Secret` — the fail-CLOSED required
    /// variant of [`Self::AppFromEnv`]. Same seal, but a missing/empty env var
    /// is a typed load-time `ConfigError` naming the var (the server never
    /// binds) rather than the fail-safe empty secret `App.fromEnv` yields.
    AppFromEnvRequired,
    /// `Host.bind : Int -> Setting a` — cross-cutting host-bind setting (raw
    /// host-mode tag; out-of-range resolves fail-closed to loopback).
    HostBind,
    /// `Log.level : Int -> Setting a` — cross-cutting log-level setting (raw
    /// severity tag).
    LogLevelSetting,
    /// `Db.url : Secret -> Setting a` — cross-cutting database-URL setting; the
    /// URL is a `Secret`, so it can only come from `App.fromEnv`.
    DbUrlSetting,
    /// `Console.adminToken : Secret -> Setting a` — the admin/metrics-console
    /// auth token as a `Secret`-typed setting (was a bare `IPE_ADMIN_TOKEN` env
    /// read with no typed carrier). Sourced via `App.fromEnvRequired`.
    ConsoleAdminToken,
    /// `Console.ingestToken : Secret -> Setting a` — the federation ingest token
    /// as a `Secret`-typed setting (was a bare `IPE_INGEST_TOKEN` env read).
    ConsoleIngestToken,
    /// `Console.metricsToken : Secret -> Setting a` — the metrics-scrape token as
    /// a `Secret`-typed setting (was a bare `IPE_METRICS_TOKEN` env read).
    ConsoleMetricsToken,
    /// `Web.csrf : Int -> Setting Web` — web-only CSRF-policy setting (raw
    /// policy tag; a stricter-only apply means it can never weaken CSRF).
    WebCsrf,
    /// `Web.sessionTtl : Int -> Setting Web` — web-only session-TTL setting (seconds).
    WebSessionTtl,
    /// `Web.authMaxLifetime : Int -> Setting Web` — absolute session-lifetime cap (seconds).
    WebAuthMaxLifetime,
    /// `Web.authSlideWindow : Int -> Setting Web` — rolling re-issue window (seconds).
    WebAuthSlideWindow,
    /// `Web.withRevocation : RevocationMode -> Setting Web` — arms the revocation gate;
    /// web-pinned. The `RevocationMode` argument (built by `Web.revocationOff` /
    /// `Web.revocationStore`) erases to a raw `Int` tag that `ipe_setting_web_auth_revocation_mode`
    /// consumes. Stricter-only monotonic: `Store` wins over `Off` at fold time.
    WebAuthRevocationMode,
    // ── Config-tag ADT constructors (nullary; project to a raw Int tag) ──────
    /// `Host.loopback : HostMode` — bind `127.0.0.1` only. Projects to tag `0`.
    HostLoopback,
    /// `Host.allInterfaces : HostMode` — bind every interface. Projects to tag `1`.
    HostAllInterfaces,
    /// `Host.envDriven : HostMode` — `IPE_HTTP_BIND` if set, else `127.0.0.1`.
    /// Projects to tag `2`.
    HostEnvDriven,
    /// `Level.debug : LogLevel` — the debug severity. Projects to tag `0`.
    LevelDebug,
    /// `Level.info : LogLevel` — the info severity. Projects to tag `1`.
    LevelInfo,
    /// `Level.warn : LogLevel` — the warn severity. Projects to tag `2`.
    LevelWarn,
    /// `Level.error : LogLevel` — the error severity. Projects to tag `3`.
    LevelError,
    /// `Web.strict : CsrfMode` — enforce CSRF. Projects to tag `0`.
    WebCsrfStrict,
    /// `Web.inheritCsrf : CsrfMode` — inherit the framework CSRF default. Projects
    /// to tag `1`. There is deliberately no disabling variant.
    WebCsrfInherit,
    // ── RevocationMode ADT constructors ──────────────────────────────────
    /// `Web.revocationOff : RevocationMode` — no revocation check. Projects to
    /// tag `0`. The zero-overhead default path.
    WebRevocationOff,
    /// `Web.revocationStore : RevocationMode` — arm the runtime store check.
    /// Projects to tag `1`. The fail-closed, every-request path.
    WebRevocationStore,
    // ── event-attribute builders ─────────────────────────────────────────
    UiOnClick,
    UiOnFocus,
    UiOnBlur,
    UiOnMouseOver,
    UiOnMouseOut,
    UiOnInput,
    UiOnChange,
    UiOnKeyDown,
    UiOnKeyUp,
    UiOnBool,
    UiOnSubmit, // (a -> msg) -> Attribute msg  — form submit
    /// `Ui.onFile : (String -> msg) -> Attribute msg` — wire event name
    /// `"ipe-file"`; the browser-side driver reads the chosen file, base64
    /// data-URL-encodes it, and dispatches the URL string to the handler.
    UiOnFile,
    // ── Ipe.Html.Events builders — produce `Ipe.Html.Attribute msg`
    // (`html_attr`), so they unify with `Ipe.Html.Attributes` builders and the
    // element builders' `List (Ipe.Html.Attribute msg)` slot. Distinct from the
    // `UiOn*` kernels above, which produce the `Ipe.Ui.Attribute` variant for
    // the Ipe.Ui element family. Emit constructs `html::Attribute::EventAttr`.
    HtmlOnClick,
    HtmlOnFocus,
    HtmlOnBlur,
    HtmlOnMouseOver,
    HtmlOnMouseOut,
    HtmlOnSubmit,
    HtmlOnInput,
    HtmlOnChange,
    HtmlOnKeyDown,
    HtmlOnKeyUp,
    HtmlOnBool,
    // ── Ipe.Ui extended attribute builders ───────────────────────
    // Ui namespace — aspect-ratio + htmlAttribute + name/style/cinemascope
    UiSquare,        // nullary Attr: "1 / 1"
    UiWidescreen,    // nullary Attr: "16 / 9"
    UiCinemascope,   // nullary Attr: "2.35 / 1"
    UiAspectRatio,   // Float → Attr
    UiAspectRatioWH, // Int → Int → Attr
    UiHtmlAttribute, // String → String → Attr (AttrAttribute escape-hatch)
    UiName,          // String → Attr (HTML name= attribute)
    UiStyle,         // String → String → Attr (raw CSS property + value)
    UiTransitionRaw, // String → Bool → Attr (CSS transition shorthand + respect-reduced-motion flag)
    UiGridTracksRaw, // String → String → Attr (grid-template-columns + grid-template-rows)
    UiAnimateRaw, // String → String → String → Bool → Attr (name + shorthand-tail + @keyframes body + respect flag)
    // ── Breakpoint opaque constants + Ui.breakpoint wrapper ────────────
    /// `Ui.breakpoint : Breakpoint -> List (Attribute msg) -> Element msg -> Element msg`
    ///
    /// Delegates to `Ui.mediaQuery` at runtime (`ui_breakpoint_` →
    /// `ui_media_query_`), mirroring upstream's `breakpoint bp attrs child =
    /// mediaQuery (breakpointToQuery bp) attrs child` — `breakpointToQuery`
    /// is the identity here because `Breakpoint` is typed as `String` in the
    /// Rust port.
    UiBreakpoint,
    /// `Ui.mediaQuery : String -> List (Attribute msg) -> Element msg -> Element msg`
    ///
    /// Raw-CSS-media-query escape hatch (the typed `Breakpoint` constants
    /// cover the common cases via `Ui.breakpoint`). Wraps `child` in a
    /// marker-carrying `<div>` (`data-ipe-mq-q` = the query, gated through
    /// `SafeCssMediaQuery`; `data-ipe-mq-rules` = the attrs folded through
    /// the shared `build_style_string` collector). The Web / Webview render
    /// pipelines consume the markers via
    /// `web::style_inject::apply_style_injections` (`build_mq`) into a
    /// ipe-id-scoped `<style data-ipe-mq="<sid>">@media <q> {
    /// [ipe-id="<sid>"] { <rules> } }</style>` block. See
    /// `docs/adr/0003-security-render-and-data-access-invariants.md`.
    UiMediaQuery,
    UiMobile,        // Breakpoint constant: "(max-width: 767px)"
    UiTablet,        // Breakpoint constant: "(min-width: 768px) and (max-width: 1023px)"
    UiDesktop,       // Breakpoint constant: "(min-width: 1024px)"
    UiDarkMode,      // Breakpoint constant: "(prefers-color-scheme: dark)"
    UiLightMode,     // Breakpoint constant: "(prefers-color-scheme: light)"
    UiReducedMotion, // Breakpoint constant: "(prefers-reduced-motion: reduce)"
    // ── PseudoClass opaque constants + Ui.onPseudo generic escape hatch ──
    // `PseudoClass` is a genuine 5-constructor opaque runtime type (mirrors
    // `ipe_runtime::ui::element::PseudoClass` byte-for-byte — the SAME enum
    // `Background.hoverColor` / `Border.hoverColor` / `Font.hoverColor` already
    // construct internally via `AttrPseudoRule`). Unlike `Breakpoint` (typed as
    // a bare CSS-query `String`), `PseudoClass` carries no CSS text itself — it
    // is a closed 5-value tag consumed by `onPseudo`/the pseudo-class-colour
    // helpers — so it is registered as a real opaque nullary-constant type
    // rather than a String divergence.
    /// `Ui.onPseudo : PseudoClass -> List (Attribute msg) -> Attribute msg`
    /// — generic escape hatch: folds `attrs` into one CSS rules-string (the
    /// same style-collection logic as `Ui.layout`'s `style=""` attr) and
    /// attaches it as `AttrPseudoRule(pc, css)`. Sub-module helpers
    /// (`Background.hoverColor` etc.) already build on this exact primitive on
    /// the `../ipe` reference; the Rust port backs them the same way.
    UiOnPseudo,
    /// `Ui.hover : PseudoClass` — `PseudoClass::Hover`.
    UiHover,
    /// `Ui.focus : PseudoClass` — `PseudoClass::Focus`.
    UiFocus,
    /// `Ui.focusVisible : PseudoClass` — `PseudoClass::FocusVisible`.
    UiFocusVisible,
    /// `Ui.active : PseudoClass` — `PseudoClass::Active`.
    UiActive,
    /// `Ui.disabled : PseudoClass` — `PseudoClass::Disabled`. Distinct from the
    /// unrelated `Attr.disabled : Bool -> Attribute msg` (HTML boolean attr).
    UiDisabled,
    // Background namespace — pseudo-class colour tints
    BackgroundHoverColor,
    BackgroundFocusColor,
    BackgroundActiveColor,
    BackgroundDisabledColor,
    // Border namespace — style keywords (nullary)
    BorderSolid,
    BorderDashed,
    BorderDotted,
    // Border namespace — pseudo-class
    BorderHoverColor,
    BorderFocusColor,
    BorderActiveColor,
    BorderHoverWidth,   // Int → Attr
    BorderHoverRounded, // Int → Attr
    // Font namespace — weight variants (nullary)
    FontWeight,    // Int → Attr
    FontSemiBold,  // nullary (600)
    FontRegular,   // nullary (400)
    FontLight,     // nullary (300)
    FontExtraBold, // nullary (800)
    FontBlack,     // nullary (900)
    // Font namespace — decoration
    FontUnderline,    // nullary (AttrFontUnderline)
    FontNoDecoration, // nullary (AttrFontDecoration("none"))
    FontLineThrough,  // nullary (AttrFontDecoration("line-through"))
    // Font namespace — spacing (Float → Attr)
    FontLetterSpacing, // Float → Attr (AttrFontLetterSpacing)
    FontWordSpacing,   // Float → Attr (AttrFontWordSpacing)
    // Font namespace — text alignment (nullary)
    FontAlignLeft,   // nullary (AttrFontAlign("left"))
    FontAlignRight,  // nullary (AttrFontAlign("right"))
    FontAlignCenter, // nullary (AttrFontAlign("center")) — distinct from FontCenter
    FontCenter,      // nullary (AttrFontAlign("center"))
    FontJustify,     // nullary (AttrFontAlign("justify"))
    // Font namespace — string constants (nullary → String, NOT Attribute)
    FontSansSerif, // String constant "sans-serif"
    FontSerif,     // String constant "serif"
    FontMonospace, // String constant "monospace"
    // Font namespace — pseudo-class
    FontHoverColor,
    FontFocusColor,
    FontActiveColor,
    FontDisabledColor,
    FontHoverSize, // Int → Attr pseudo
    // ── Effect stdlib modules ────────────────────────────────────────
    // `Cli.tea` — line-oriented TEA app-entry, `view : Model ->
    // String`, driven by `onLine`.
    TerminalAppLines,
    // `Ipe.Tea.Worker.tea` — view-less co-located TEA app-entry:
    // `{ init, update, subscriptions } -> Program Worker msg`. No `view`; output
    // is `Cmd msg` (effects) and input is `Sub msg`. Co-located and
    // capability-gated; never reaches the sandbox.
    TeaWorker,
    // Ipe.Auth / Ipe.Auth — authentication helpers (fail-closed: no lower arm
    // yet → IPE-L0108 at lower time; qualified registration removes N0004).
    AuthHashPassword,
    AuthHashPasswordBcrypt,
    AuthVerifyPassword,
    AuthCheckPassword,
    AuthSignToken,
    AuthVerifyToken,
    AuthRegister,
    AuthLogin,
    AuthSetRole,
    /// `Ipe.Auth.subject : Principal -> String` — the verified subject claim.
    AuthSubject,
    /// `Ipe.Auth.claim : String -> Principal -> Maybe String` — the verified
    /// value of one claim, `Nothing` when the token carried no such claim
    /// (fail-closed: an absent claim never fabricates a value).
    AuthClaim,
    /// `Ipe.Auth.hasRole : String -> Principal -> Bool` — whether the principal
    /// holds a role, read from the conventional space-separated `roles` claim.
    /// Fail-closed: an absent `roles` claim reads as `False`.
    AuthHasRole,
    /// `Ipe.Auth.memberOf : String -> Principal -> Bool` — whether the principal
    /// belongs to a group, read from the conventional space-separated `groups`
    /// claim. Fail-closed: an absent `groups` claim reads as `False`.
    AuthMemberOf,
    // ── Ipe.Auth.Revocation — runtime revocation store (fail-closed) ──────
    /// `Auth.Revocation.revokeUser : Principal -> String -> Task Error ()` — mark
    /// every session of `subject` revoked. Requires an authenticated `Principal`.
    AuthRevocationRevokeUser,
    /// `Auth.Revocation.revokeSession : Principal -> String -> Task Error ()` — mark
    /// one session (`jti`) revoked. Requires an authenticated `Principal`.
    AuthRevocationRevokeSession,
    /// `Auth.Revocation.restoreUser : Principal -> String -> Task Error ()` — clear
    /// the subject-level revocation. Requires an authenticated `Principal`.
    AuthRevocationRestoreUser,
    /// `Auth.Revocation.isRevoked : String -> Task Error Bool` — query whether
    /// the subject is in the subject-revocation set.
    AuthRevocationIsRevoked,
    // Ipe.Http.Server.Stream — server-side streaming HTTP (fail-closed).
    StreamStream,
    StreamEmit,
    StreamFinish,
    StreamWithContentType,
    // Ipe.Http.Stream — client-side HTTP streaming (fail-closed).
    HttpStreamOpen,
    HttpStreamForEachChunk,
    HttpStreamClose,
    /// `Http.Stream.chunks sid toMsg` — subscribes to stream chunks; returns `Sub msg`.
    /// Classified as TEA (not server) because it returns `IpeSub<M>`.
    HttpStreamChunks,
    // ── Ipe.Http.Server.WebSocket (12 kernels) ─────────────────────
    WsDefaultCfg,          // WebSocketServerCfg (arity 0)
    WsWithOnConnect, // (WebSocketServer -> Task Error ()) -> WebSocketServerCfg -> WebSocketServerCfg (arity 2)
    WsWithOnMessage, // (WebSocketServer -> String -> Task Error ()) -> WebSocketServerCfg -> WebSocketServerCfg (arity 2)
    WsWithOnClose, // (WebSocketServer -> Task Error ()) -> WebSocketServerCfg -> WebSocketServerCfg (arity 2)
    WsWithOnError, // (WebSocketServer -> Error -> Task Error ()) -> WebSocketServerCfg -> WebSocketServerCfg (arity 2)
    WsWithMaxMessageBytes, // Int -> WebSocketServerCfg -> WebSocketServerCfg (arity 2)
    WsWithOriginPatterns, // List String -> WebSocketServerCfg -> WebSocketServerCfg (arity 2)
    WsUpgrade,     // Request -> WebSocketServerCfg -> Task Error Response (arity 2)
    WsSendToClient, // WebSocketServer -> String -> Task Error () (arity 2)
    WsSendBinaryToClient, // WebSocketServer -> Bytes -> Task Error () (arity 2)
    WsBroadcast,   // List WebSocketServer -> String -> Task Error () (arity 2)
    WsCloseClient, // WebSocketServer -> Task Error () (arity 1)
    // ── Ipe.WebSocket — outbound WebSocket client (7 kernels) ──
    // The 6 Task-tier kernels take/return a raw `Int` socket id (the stdlib
    // wraps it in the `WebSocket` ADT). `Sub_subscribeWebSocket` is the single
    // `any`-typed Sub-tier kernel the stdlib routes onOpen/onMessage/onClose/
    // onError through; the backend peephole splits it on the compile-time literal
    // `kind` string into the four typed runtime fns (sub_subscribe_ws_*).
    WebSocketConnect,       // String -> Task Error Int (arity 1)
    WebSocketConnectWith,   // WebSocketCfg -> Task Error Int (arity 1)
    WebSocketSend,          // Int -> String -> Task Error () (arity 2)
    WebSocketSendBinary,    // Int -> Bytes -> Task Error () (arity 2)
    WebSocketClose,         // Int -> Task Error () (arity 1)
    WebSocketCloseWithCode, // Int -> String -> Int -> Task Error () (arity 3)
    SubSubscribeWebSocket,  // Int -> String -> (any -> msg) -> Sub msg (arity 3)
    // ── Ipe.Ffi.Js — the raw typed transport across the Ipê↔JS seam (ports) ──
    // `Js.send : a -> Cmd msg` (outbound) and
    // `Js.subscribe : Decoder a -> (a -> msg) -> Sub msg` (inbound). The crossing
    // value `a` must be a plain, closed, concrete SEAL type: the CONCRETE inferred
    // argument type is checked fail-closed at lowering (`reject_illegal_js_port_seal`,
    // the same seal `CustomElement down up` enforces, extended transitively through
    // ADT payloads), so a `Secret`/reserved-sink payload and a `Decoder Value`
    // subscription are both rejected (IPE-L0148) — a secret can never cross to JS and
    // the untyped channel cannot be spelled. On passing the seal the port lowers to
    // the live per-target transport: a server-driven crossing rides the event-class
    // wire behind the fail-closed seal decoder, a client-wasm crossing delivers
    // in-process through the seal codec. Both disclose the `js-port` capability.
    JsSend,      // a -> Cmd msg (arity 1)
    JsSubscribe, // Decoder a -> (a -> msg) -> Sub msg (arity 2)
    JsRequest,   // a -> Decoder b -> Task b (arity 2) — correlated one-shot request/reply
    // ── Ipe.Ffi.Js session-stream primitive ──────────────────────────────────
    // The correlated, bounded, session-scoped stream: open → N frames → close →
    // terminal. Generalises `JsRequest`'s one-shot correlation to a bounded
    // multi-frame lifecycle over the SAME private-id routing + seal gate. All run
    // on the wasm client, like the other ports; the frame/cmd/terminal types are
    // seal-legal (IPE-N0039). `SessionHandle` is the opaque address (no user ctor).
    JsOpenSession,   // openCmd -> Decoder frame -> Task SessionHandle (arity 2)
    JsSessionFrames, // SessionHandle -> (frame -> msg) -> Sub msg (arity 2)
    JsSendToSession, // SessionHandle -> sessionCmd -> Cmd msg (arity 2)
    JsCloseSession,  // SessionHandle -> closeCmd -> Decoder terminal -> Task terminal (arity 3)
    // ── Ipe.Env — build-time-embedded public config (wasm M5 residual) ──
    // `Env.public "KEY"` resolves ONLY for names in the project's `[wasm]
    // publicEnv` allowlist (`package.ipe`, validated against the secret-name
    // denylist at PARSE time — `ipe_cli::project::is_denylisted_public_env_name`).
    // Any other key returns `Nothing`, by construction (the generated match
    // has no arm for it) — never a live lookup against the raw process/host
    // environment, on EITHER target.
    EnvPublic, // String -> Maybe String (arity 1)
    // ── Ipe.Ui.Region ──────────────────────────────────────────────
    RegionMainContent,      // Attribute msg (arity 0)
    RegionNavigation,       // Attribute msg (arity 0)
    RegionFooter,           // Attribute msg (arity 0)
    RegionAside,            // Attribute msg (arity 0)
    RegionHeading,          // Int → Attribute msg (arity 1)
    RegionLabel,            // String → Attribute msg (arity 1)
    RegionAnnounce,         // Attribute msg (arity 0)
    RegionAnnounceUrgently, // Attribute msg (arity 0)
    // ── Ui.describe + desc* constructors ──────────────────────────────────
    UiDescribe,          // Description -> Attribute msg (arity 1)
    UiDescNone,          // Description (arity 0) — the `NoDescription` role
    UiDescParagraph,     // Description (arity 0) — the `DescParagraph` role
    UiDescMain,          // Description (arity 0)
    UiDescNavigation,    // Description (arity 0)
    UiDescContentInfo,   // Description (arity 0)
    UiDescComplementary, // Description (arity 0)
    UiDescLivePolite,    // Description (arity 0)
    UiDescLiveAssertive, // Description (arity 0)
    UiDescHeading,       // Int -> Description (arity 1)
    UiDescLabel,         // String -> Description (arity 1)
    // ── Ipe.Ui.Input ──────────────────────────────────────────────────
    /// `Input.labelAbove : List (Attribute msg) -> Element msg -> Label msg`
    InputLabelAbove,
    /// `Input.labelBelow : List (Attribute msg) -> Element msg -> Label msg`
    InputLabelBelow,
    /// `Input.labelLeft : List (Attribute msg) -> Element msg -> Label msg`
    InputLabelLeft,
    /// `Input.labelRight : List (Attribute msg) -> Element msg -> Label msg`
    InputLabelRight,
    /// `Input.labelHidden : String -> Label msg`
    InputLabelHidden,
    /// `Input.placeholder : List (Attribute msg) -> Element msg -> Placeholder msg`
    InputPlaceholder,
    /// `Input.text : List (Attribute msg) -> { onChange, text, placeholder, label } -> Element msg`
    InputText,
    /// `Input.multiline : List (Attribute msg) -> { onChange, text, placeholder, label, spellcheck } -> Element msg`
    InputMultiline,
    /// `Input.email : List (Attribute msg) -> { onChange, text, placeholder, label } -> Element msg`
    InputEmail,
    /// `Input.username : List (Attribute msg) -> { onChange, text, placeholder, label } -> Element msg`
    InputUsername,
    /// `Input.search : List (Attribute msg) -> { onChange, text, placeholder, label } -> Element msg`
    InputSearch,
    /// `Input.currentPassword : List (Attribute msg) -> { onChange, text, placeholder, label } -> Element msg`
    InputCurrentPassword,
    /// `Input.newPassword : List (Attribute msg) -> { onChange, text, placeholder, label } -> Element msg`
    InputNewPassword,
    /// `Input.checkbox : List (Attribute msg) -> { onChange, icon, checked, label } -> Element msg`
    InputCheckbox,
    /// `Input.slider : List (Attribute msg) -> { onChange, value, min, max, step, label } -> Element msg`
    InputSlider,
    /// `Input.option : String -> Element msg -> RadioOption msg`
    InputOption,
    /// `Input.radio : List (Attribute msg) -> { onChange, options, selected, label } -> Element msg`
    InputRadio,
    /// `Input.radioRow : List (Attribute msg) -> { onChange, options, selected, label } -> Element msg`
    InputRadioRow,
    // ── Ipe.Ui.Lazy ────────────────────────────────────────────────────
    /// `Lazy.lazy : (a -> Element msg) -> a -> Element msg`
    ///
    /// **Eager in v1.** Ipê's the runtime memoises the subtree; Ipê evaluates
    /// immediately (no keyed LRU available before the TEA diff layer).  The
    /// Sanctioned divergence §B-Lazy.
    LazyLazy,
    /// `Lazy.lazy2 : (a -> b -> Element msg) -> a -> b -> Element msg` (eager)
    LazyLazy2,
    /// `Lazy.lazy3 : (a -> b -> c -> Element msg) -> a -> b -> c -> Element msg` (eager)
    LazyLazy3,
    /// `Lazy.lazy4 : (a -> b -> c -> d -> Element msg) -> a -> b -> c -> d -> Element msg` (eager)
    LazyLazy4,
    /// `Lazy.lazy5 : (a -> b -> c -> d -> e -> Element msg) -> a -> b -> c -> d -> e -> Element msg` (eager)
    LazyLazy5,
    // ── Ipe.Ui.Keyed — ipe-key for diff identity ─────────────────────────
    /// `Keyed.column : List (Attribute msg) -> List (String, Element msg) -> Element msg`
    KeyedColumn,
    /// `Keyed.row : List (Attribute msg) -> List (String, Element msg) -> Element msg`
    KeyedRow,

    // ── Ipe.Decimal — exact decimal arithmetic ──────────────
    /// `Decimal.zero : Decimal`
    DecZero,
    /// `Decimal.one : Decimal`
    DecOne,
    /// `Decimal.oneHundred : Decimal`
    DecOneHundred,
    /// `Decimal.fromString : String -> Result Error Decimal`
    DecFromString,
    /// `Decimal.fromInt : Int -> Decimal`
    DecFromInt,
    /// `Decimal.fromFloat : Float -> Decimal`
    DecFromFloat,
    /// `Decimal.fromMinor : Int -> Int -> Decimal`
    DecFromMinor,
    /// `Decimal.toString : Decimal -> String`
    DecToString,
    /// `Decimal.toStringFixed : Int -> Decimal -> String`
    DecToStringFixed,
    /// `Decimal.toFloat : Decimal -> Float`
    DecToFloat,
    /// `Decimal.toInt : Decimal -> Int`
    DecToInt,
    /// `Decimal.toMinor : Int -> Decimal -> Int`
    DecToMinor,
    /// `Decimal.add : Decimal -> Decimal -> Decimal`
    DecAdd,
    /// `Decimal.sub : Decimal -> Decimal -> Decimal`
    DecSub,
    /// `Decimal.mul : Decimal -> Decimal -> Decimal`
    DecMul,
    /// `Decimal.div : Decimal -> Decimal -> Result Error Decimal`
    DecDiv,
    /// `Decimal.mod : Decimal -> Decimal -> Result Error Decimal`
    DecMod,
    /// `Decimal.neg : Decimal -> Decimal`
    DecNeg,
    /// `Decimal.abs : Decimal -> Decimal`
    DecAbs,
    /// `Decimal.floor : Decimal -> Decimal`
    DecFloor,
    /// `Decimal.ceil : Decimal -> Decimal`
    DecCeil,
    /// `Decimal.round : Int -> Decimal -> Decimal`
    DecRound,
    /// `Decimal.roundHalfUp : Int -> Decimal -> Decimal`
    DecRoundHalfUp,
    /// `Decimal.truncate : Int -> Decimal -> Decimal`
    DecTruncate,
    /// `Decimal.compare : Decimal -> Decimal -> Int`
    DecCompare,
    /// `Decimal.eq : Decimal -> Decimal -> Bool`
    DecEq,
    /// `Decimal.neq : Decimal -> Decimal -> Bool`
    DecNeq,
    /// `Decimal.lt : Decimal -> Decimal -> Bool`
    DecLt,
    /// `Decimal.lte : Decimal -> Decimal -> Bool`
    DecLte,
    /// `Decimal.gt : Decimal -> Decimal -> Bool`
    DecGt,
    /// `Decimal.gte : Decimal -> Decimal -> Bool`
    DecGte,
    /// `Decimal.min : Decimal -> Decimal -> Decimal`
    DecMin,
    /// `Decimal.max : Decimal -> Decimal -> Decimal`
    DecMax,
    /// `Decimal.isZero : Decimal -> Bool`
    DecIsZero,
    /// `Decimal.isPositive : Decimal -> Bool`
    DecIsPositive,
    /// `Decimal.isNegative : Decimal -> Bool`
    DecIsNegative,
    /// `Decimal.percentOf : Decimal -> Decimal -> Decimal`
    DecPercentOf,
    /// `Decimal.addPercent : Decimal -> Decimal -> Decimal`
    DecAddPercent,
    /// `Decimal.subPercent : Decimal -> Decimal -> Decimal`
    DecSubPercent,
    /// `Decimal.formatWith : String -> String -> Int -> Decimal -> String`
    DecFormatWith,
    // ── Ipe.Money — currency table + FX registry + fair-split allocate ────
    // The Ipê-side `Money` ADT carries a typed `Currency` enum; the
    // compiled-source `Ipe.Money` wrappers convert `Currency` to its ISO 4217
    // code (a `String`) before invoking these kernels, so every property /
    // format / rate kernel takes the code as a plain `String`. Runtime bodies:
    // `ipe_runtime::money::*`.
    /// `Money.minorUnits : String -> Int` — decimal places for a currency's
    /// minor unit (JPY=0, USD=2, BHD=3, BTC=8; unknown → 2).
    MoneyMinorUnits,
    /// `Money.symbol : String -> String` — currency symbol ("$", "€", "₿").
    MoneySymbol,
    /// `Money.currencyName : String -> String` — human-readable name.
    MoneyCurrencyName,
    /// `Money.isKnownCurrency : String -> Bool` — is the code a recognised
    /// ISO 4217 / crypto ticker?
    MoneyIsKnownCurrency,
    /// `Money.format : String -> Decimal -> String` — symbol-prefixed, rounded
    /// half-away-from-zero to the currency's minor units ("$2.55").
    MoneyFormat,
    /// `Money.formatWithCode : String -> Decimal -> String` — ISO-code suffix
    /// form ("2.55 USD").
    MoneyFormatWithCode,
    /// `Money.allocate : Int -> Int -> Decimal -> List Decimal` — fair split of
    /// an amount across N parts (minor-unit places, parts, amount); residue
    /// distributed toward zero. Caps `parts` at 100k (memory-amplification
    /// guard) and returns `[]` on overflow / non-positive parts.
    MoneyAllocate,
    /// `Money.setRate : String -> String -> Decimal -> Task Error ()` —
    /// register an FX rate (positive-only; auto-inverse; bounded registry).
    MoneySetRate,
    /// `Money.getRate : String -> String -> Task Error Decimal` — look up a
    /// registered rate (identity for from==to; missing → Err).
    MoneyGetRate,
    /// `Money.hasRate : String -> String -> Task Error Bool`.
    MoneyHasRate,
    /// `Money.clearRates : () -> Task Error ()` — drop every registered rate.
    MoneyClearRates,
    // ── Ipe.Db.Sql — SqlFragment builder ───────────────────────
    // Typed, parameterized WHERE-fragment combinators. Replace the removed
    // `Db.unsafeFindWhere` raw-string escape hatch: a `SqlFragment` can only be
    // constructed through these kernels, so SQL injection via a hand-built
    // WHERE clause becomes a type error (String where SqlFragment is expected)
    // rather than a runtime risk.
    /// `Sql.column : String -> SqlFragment` — validated column/table reference
    /// (dot-accepting, so `users.id` is legal).
    SqlColumn,
    /// `Ipe.Db.Unsafe.unsafeFragment : String -> SqlFragment` — the un-validated
    /// anti-`Sql.column`: mints a `SqlFragment` from a verbatim string WITHOUT
    /// the `valid_sql_ident` gate. Reachable only through the disclosed
    /// `Ipe.Db.Unsafe` submodule; the caller asserts the identifier is safe.
    SqlUnsafeFragment,
    /// `Sql.param : SqlValue -> SqlFragment` — binds a single `?` placeholder.
    SqlParam,
    /// `Sql.int : Int -> SqlFragment` — sugar over `Sql.param`; shares the
    /// `sql_param` runtime symbol (`i64: Into<SqlParam>` already exists).
    SqlInt,
    /// `Sql.string : String -> SqlFragment` — sugar over `Sql.param`.
    SqlString,
    /// `Sql.float : Float -> SqlFragment` — sugar over `Sql.param`.
    SqlFloat,
    /// `Sql.bool : Bool -> SqlFragment` — sugar over `Sql.param`.
    SqlBool,
    /// `Sql.eq : SqlFragment -> SqlFragment -> SqlFragment`
    SqlEq,
    /// `Sql.ne : SqlFragment -> SqlFragment -> SqlFragment`
    SqlNe,
    /// `Sql.gt : SqlFragment -> SqlFragment -> SqlFragment`
    SqlGt,
    /// `Sql.lt : SqlFragment -> SqlFragment -> SqlFragment`
    SqlLt,
    /// `Sql.gte : SqlFragment -> SqlFragment -> SqlFragment`
    SqlGte,
    /// `Sql.lte : SqlFragment -> SqlFragment -> SqlFragment`
    SqlLte,
    /// `Sql.and : SqlFragment -> SqlFragment -> SqlFragment`
    SqlAnd,
    /// `Sql.or : SqlFragment -> SqlFragment -> SqlFragment`
    SqlOr,
    /// `Sql.not : SqlFragment -> SqlFragment`
    SqlNot,
    /// `Sql.isNull : SqlFragment -> SqlFragment`
    SqlIsNull,
    /// `Sql.isNotNull : SqlFragment -> SqlFragment`
    SqlIsNotNull,
    /// `Sql.inList : SqlFragment -> List SqlValue -> SqlFragment` — `[]` emits
    /// `(1 = 0)` rather than the SQL syntax error `IN ()`.
    SqlInList,
    /// `Sql.like : SqlFragment -> String -> SqlFragment` — the pattern is
    /// always a bound param, never interpolated.
    ///
    /// It renders `LIKE ? ESCAPE '\'`: `%` and `_` in the pattern, including
    /// any from user text, are wildcards, and `\%`, `\_`, `\\` match them
    /// literally on every engine. A pattern ending in an unpaired `\` is
    /// refused as a typed error. A literal prefix is `Sql.startsWith`.
    SqlLike,
    /// `Sql.startsWith : SqlFragment -> String -> SqlFragment` — the rows whose
    /// text begins with exactly the given prefix.
    ///
    /// The prefix is literal: `%`, `_` and `\` in it match themselves, and
    /// the match is case-sensitive on every engine under a deterministic
    /// collation; a Postgres column declared with a nondeterministic
    /// collation (a case-insensitive ICU one) compares by that collation
    /// instead. A `NULL` value never matches. An empty prefix, one holding a NUL character, or one longer
    /// than 16384 bytes is refused as a typed error before any SQL is sent.
    /// The predicate renders an escaped `LIKE ? ESCAPE '\'` beside an exact
    /// `substr` comparison, so an index can serve the scan on Postgres (and
    /// on SQLite only under `case_sensitive_like`; otherwise SQLite scans).
    /// Under Postgres with `standard_conforming_strings = off`, `'\'` is a
    /// syntax error, so such a server refuses the query.
    SqlStartsWith,
    /// `Sql.exists : String -> SqlFragment -> SqlFragment` — a correlated-
    /// subquery existence test `EXISTS (SELECT 1 FROM <table> WHERE <inner>)`.
    /// The table is validated through the same bare-identifier gate as
    /// `Db.findWhere`'s table (never `unsafeFragment`); `inner` was built only
    /// through the audited `Sql.*` combinators, so the subquery adds no injection
    /// surface. The single site that embeds a table name and a nested `SELECT`.
    SqlExists,
    /// `Sql.maskedColumn : SqlFragment -> String -> SqlFragment` — a column-masking
    /// projection term `CASE WHEN (<pred>) THEN col ELSE NULL END AS col`. `pred`
    /// was built only through the audited `Sql.*` combinators; `col` is validated
    /// through the same dotted-identifier gate as `Sql.column` (never
    /// `unsafeFragment`), so the term adds no injection surface. The unauthorized
    /// (predicate-false) row projects SQL `NULL`, decoded to `Nothing` by the
    /// NULL-preserving masked read.
    SqlMaskedColumn,
    /// `Db.findWhere : Db -> String -> SqlFragment -> Task Error (List Row)` —
    /// the `SqlFragment`-typed replacement for the removed `unsafeFindWhere`.
    DbFindWhere,
    /// `Db.findWhereMasked : Db -> String -> List SqlFragment -> SqlFragment
    ///                        -> Decoder a -> Task Error (List a)` — the
    /// NULL-preserving projected read the secured column-masking path routes
    /// through. Unlike `Db.findWhere` (which emits `SELECT *` and returns every
    /// column as a raw `Maybe String` cell), it emits an EXPLICIT projection from the
    /// caller's validated `SqlFragment` terms (each an `Sql.column col AS col` or a
    /// masked `Sql.maskedColumn`) and decodes each row through the threaded
    /// `Decoder` over the NULL-preserving row→JSON bridge, so a masked cell arrives
    /// as `Nothing`, never `Just ""`. Every identifier is combinator-validated and
    /// every value is a bound parameter; a poisoned fragment fails the read closed.
    DbFindWhereMasked,
    /// `Db.findJoin : Db -> String -> String -> List String -> String -> String
    ///                -> List String -> SqlFragment
    ///                -> Task Error (List (Row, Row))` — read an inner join of
    /// two tables as one parameterized statement. The two `(table, alias,
    /// columns)` triples name the join sides; every identifier reaches SQL only
    /// after the runtime re-validates it, and `frag` (the join-key equality plus
    /// any filter) is a combinator-built `SqlFragment`, so no value or identifier
    /// is interpolated. Each result row is the pair of the two sides' plain-keyed
    /// cell maps, so a caller decodes each side through its own store codec.
    DbFindJoin,
    /// `Db.findProjection : Db -> String -> String -> String -> String
    ///                      -> SqlFragment -> List (String, String)
    ///                      -> Task Error (List Row)` — read a typed projection
    /// over a two-table join as one parameterized statement. The two
    /// `(table, alias)` pairs name the join sides, `frag` is the join-key
    /// equality plus any filter, and the `List (String, String)` is the ordered
    /// `(alias, column)` references to project. Every identifier reaches SQL only
    /// after the runtime re-validates it, and no value is interpolated. Each
    /// result row is one cell map keyed by the projection output names
    /// (`p0`, `p1`, …), so a caller decodes each projected column by position.
    DbFindProjection,
    /// `Db.findJoinOrdered : Db -> String -> String -> List String -> String
    ///                       -> String -> List String -> SqlFragment
    ///                       -> String -> String -> Bool
    ///                       -> Task Error (List (Row, Row))` — ordered variant of
    /// `Db.findJoin` that appends `ORDER BY <orderAlias>.<orderCol> ASC|DESC` to
    /// the join statement. The three trailing args are the order-column alias,
    /// column name, and ascending flag. Every identifier is re-validated at the
    /// runtime boundary; no value is interpolated.
    DbFindJoinOrdered,
    /// `Db.findProjectionOrdered : Db -> String -> String -> String -> String
    ///                             -> SqlFragment -> List (String, String)
    ///                             -> String -> String -> Bool
    ///                             -> Task Error (List Row)` — ordered variant of
    /// `Db.findProjection` that appends `ORDER BY <orderAlias>.<orderCol> ASC|DESC`.
    /// The three trailing args are the order-column alias, column name, and
    /// ascending flag. Every identifier is re-validated at the runtime boundary.
    DbFindProjectionOrdered,
    /// `Db.deleteWhere : Db -> String -> SqlFragment -> Task Error Int`
    DbDeleteWhere,
    /// `Db.updateWhere : Db -> String -> List (String, SqlField) -> SqlFragment -> Task Error Int`
    DbUpdateWhere,
    /// `Db.upsertFields : Db -> String -> List String -> List (String, SqlField) -> Task Error Int`
    /// — `INSERT … ON CONFLICT (<target>) DO UPDATE SET c = excluded.c, …`
    /// (update-in-place on both backends); the `List String` is the conflict
    /// target.
    DbUpsertFields,
    /// `Db_insertFieldsChecked : Db -> String -> List (String, SqlField)
    /// -> SqlFragment -> Task Error Int` — `Store.insertAs`'s insert: kept only
    /// when the policy check holds over the row as stored (`0` otherwise).
    /// Store-private: bound by a non-exported `Kernel.kernel` alias.
    DbInsertFieldsChecked,
    /// `Db_updateWhereChecked : Db -> String -> List (String, SqlField)
    /// -> SqlFragment -> SqlFragment -> Task Error Int` — `Store.updateAs`'s
    /// update (fields, scoping `WHERE`, check): kept only when every updated row
    /// satisfies the check as stored. Store-private like `DbInsertFieldsChecked`.
    DbUpdateWhereChecked,
    // ── Ipe.Secret — opaque secret-string wrapper ─────────
    // The ONLY public constructor: every `Secret` value traces back to one of
    // these calls. Never derivable from a bare `String` implicitly.
    /// `Secret.fromString : String -> Secret` — the seal; construction boundary.
    SecretFromString,
    /// `Secret.reveal : Secret -> String` — the single greppable un-parse.
    SecretReveal,
    /// `Secret.use : Secret -> (String -> a) -> a` — the scoped consume. Applies
    /// the caller's function to the revealed plaintext and returns its result;
    /// a thin wrapper over `reveal` that keeps the common case off the `unsafe`
    /// axis. Capability-neutral (like every `Secret.*` kernel): disclosure is
    /// import-derived, and `use` is reached off a plain `import Ipe.Secret`.
    SecretUse,
    /// `Secret.redacted : Secret -> String` — explicit `"<redacted>"` (also
    /// what `{{…}}` interpolation gives automatically — see
    /// `ipe_runtime::secret`'s hand-written `IpeStringify` impl).
    SecretRedacted,

    // ── Ipe.Regex — RE2 helpers ──────────────────────────────────
    // Pure, total kernels routed via the compiled-source `Ipe.Regex`
    // Layer-3 surface + `Kernel.kernel "Regex_*"` aliases. Runtime fns
    // (`ipe_runtime::regex_kernel::*`) are re-exported ungated — no feature gate
    // and no `project.rs` thread needed (the emitted `mod.rs` declares
    // `regex_kernel` unconditionally, deps always present).
    /// `Regex.compile : String -> Result Error Regex` — parse a pattern ONCE
    /// into the opaque `Regex` handle; an invalid pattern is a typed `Err`,
    /// never a silent no-match.
    RegexCompile,
    /// `Regex.match : Regex -> String -> Bool` — does the pattern match anywhere?
    RegexMatch,
    /// `Regex.find : Regex -> String -> Maybe String` — first match, if any.
    RegexFind,
    /// `Regex.findAll : Regex -> String -> List String` — every match, in order.
    RegexFindAll,
    /// `Regex.replace : Regex -> String -> String -> String` — replace every match.
    RegexReplace,
    /// `Regex.split : Regex -> String -> List String` — split on every match.
    RegexSplit,

    // ── Ipe.Path — typed, validated filesystem paths ───────────────────
    // Pure, total kernels routed via the compiled-source `Ipe.Path`
    // Layer-3 surface + `Kernel.kernel "Path_*"` aliases. Runtime fns
    // (`ipe_runtime::path::*`) are re-exported ungated (same posture as Regex).
    // `Path` is an opaque, validated type: the ONLY constructor is
    // `PathFromString` (the parse-don't-validate seal that rejects NUL bytes
    // and `..` traversal escapes); the helpers take a `Path`, never a raw
    // `String`.
    /// `Path.fromString : String -> Result Error Path` — THE seal; the only
    /// constructor. Normalises the path and rejects NUL / traversal escapes.
    PathFromString,
    /// `Path.toString : Path -> String` — THE un-parse; recover the cleaned
    /// path string.
    PathToString,
    /// `Path.base : Path -> String` — final path component.
    PathBase,
    /// `Path.dir : Path -> String` — everything but the final component.
    PathDir,
    /// `Path.ext : Path -> String` — file extension (with the dot), or empty.
    PathExt,
    /// `Path.isAbsolute : Path -> Bool` — does the path start from the root?
    PathIsAbsolute,
    /// `Path.under : Path -> Path -> Result Error Path` — join a relative child
    /// beneath a root; refuses an empty, absolute, `..`-bearing, or NUL child.
    PathUnder,
    /// `Path.absolute : Path -> Task Error Path` — resolve a relative path
    /// against the working directory (reads the cwd: `Filesystem`).
    PathAbsolute,

    // ── Ipe.Trace — opt-in tracing spans ──────────────────────────────
    // Task-effectful; runtime fns `ipe_runtime::trace::*` are re-exported
    // (emitted `mod.rs` declares `trace` unconditionally). Class `Pure` (the
    // effect lives in the `Task` scheme, same as File/Io/Http).
    /// `Trace.span : String -> Task e a -> Task e a` — wrap a Task in a named span.
    TraceSpan,
    /// `Trace.event : String -> Task Error ()` — record an instantaneous event.
    TraceEvent,
    /// `Trace.attr : String -> String -> Task Error ()` — annotate the span.
    TraceAttr,

    // ── Ipe.Compression — gzip + zstd ─────────────────────────────────
    // Task-effectful; runtime `ipe_runtime::compression::*`. Operates on `Bytes`
    // (`Vec<u8>`) to match the runtime `compression_*(Vec<u8>) -> Vec<u8>` shape.
    /// `Compression.gzip : Bytes -> Task Error Bytes`.
    CompressionGzip,
    /// `Compression.gunzip : Bytes -> Task Error Bytes`.
    CompressionGunzip,
    /// `Compression.zstdCompress : Bytes -> Task Error Bytes`.
    CompressionZstdCompress,
    /// `Compression.zstdDecompress : Bytes -> Task Error Bytes`.
    CompressionZstdDecompress,

    // ── Ipe.Csv — RFC 4180 encode/decode ──────────────────────────────
    // Runtime `ipe_runtime::csv::*`. `Csv` is the record
    // `{ header : List String, rows : List (List String) }`.
    /// `Csv.parse : String -> Result Error Csv`.
    CsvParse,
    /// `Csv.parseWithDelimiter : String -> String -> Result Error Csv`.
    CsvParseWithDelimiter,
    /// `Csv.encode : Csv -> String`.
    CsvEncode,
    /// `Csv.encodeWithDelimiter : String -> Csv -> String`.
    CsvEncodeWithDelimiter,
    /// `Csv.encodeRaw : Csv -> String`.
    CsvEncodeRaw,
    /// `Csv.encodeRawWithDelimiter : String -> Csv -> String`.
    CsvEncodeRawWithDelimiter,
    /// `Csv.parseStreamFromFile : String -> Task Error (List (List String))`.
    CsvParseStreamFromFile,

    // ── Ipe.Cache — in-memory LRU + TTL cache ─────────────────────────
    // Task-effectful; runtime `ipe_runtime::cache::*` (the emitted `mod.rs`
    // declares `cache` unconditionally — same ungated-vendoring posture as
    // Csv/Compression). Routed via the compiled-source `Ipe.Cache` Layer-3
    // surface + `Kernel.kernel "Cache_*"` aliases. Class `Pure` (the effect lives
    // in the `Task` scheme, same as File/Io/Http). All kernels take the raw
    // `Int` handle; the surface `Cache k v` ADT is unwrapped in Ipê source.
    /// `Cache.newRaw : CacheCfg -> Task Error Int` — allocate, return the handle.
    CacheNewRaw,
    /// `Cache.getRaw : Int -> k -> Task Error (Maybe v)` — look up a key.
    CacheGet,
    /// `Cache.putRaw : Int -> k -> v -> Task Error ()` — insert / update.
    CachePut,
    /// `Cache.removeRaw : Int -> k -> Task Error ()` — delete a key (idempotent).
    CacheRemove,
    /// `Cache.clearRaw : Int -> Task Error ()` — purge every entry.
    CacheClear,
    /// `Cache.sizeRaw : Int -> Task Error Int` — current entry count.
    CacheSize,
    /// `Cache.statsRaw : Int -> Task Error { hits, misses, evictions }`.
    CacheStats,
    /// `Cache.destroyRaw : Int -> Task Error ()` — reclaim a cache handle.
    CacheDestroyRaw,

    // ── Ipe.Config — typed TOML/YAML/JSON decoders ────────────────────
    // Only the format front-ends (`decodeToml`/`decodeYaml`/`decodeJson`) and
    // `loadFromFile` are Config kernels (`ipe_runtime::config_decode::*`); the
    // combinators `Ipe.Config` exposes are the `JsonDec` kernels, which it
    // names with `Kernel.kernel "JsonDec_*"`. Class `Pure` (the Task effect
    // lives in the scheme, as for File/Io/Http).
    /// `Config.decodeToml : String -> Decoder a -> Result Error a`.
    ConfigDecodeToml,
    /// `Config.decodeYaml : String -> Decoder a -> Result Error a`.
    ConfigDecodeYaml,
    /// `Config.decodeJson : String -> Decoder a -> Result Error a`.
    ConfigDecodeJson,
    /// `Config.loadFromFile : String -> Decoder a -> Task Error a`.
    ConfigLoadFromFile,
    // ── Ipe.Email — provider-abstract email send ──────────────────────
    // Task-effectful; runtime `ipe_runtime::email::email_send`. Routed via the
    // compiled-source `Ipe.Email` Layer-3 surface + `Kernel.kernel "Email_send"`.
    // Class `Pure` (the effect lives in the `Task` scheme, same as File/Http).
    // Takes the runtime `EmailProvider` enum + `EmailMessage` struct (the Ipê
    // ADT / record aliases fold to those nominal runtime types).
    /// `Email.send : EmailProvider -> EmailMessage -> Task Error String`.
    EmailSend,

    // ── Ipe.Crypto typed-key newtypes ─────────────────────────────────
    // Opaque role-typed newtypes carrying `Key`/`Mac` runtime types from
    // `ipe_runtime::crypto`.  All are Pure (no side-effect).  The AEAD and
    // key-derivation kernels themselves require/return `Key` (see the raw
    // `CryptoAesGcmEncrypt` etc. entries above) — there is no bare-`String`-key
    // spelling for encrypt/decrypt/derive.
    /// `Key.fromString : String -> Key` — the ONLY constructor; parse boundary.
    CryptoKeyFromString,
    /// `Key.fromBytes : String -> Key` — construction boundary for byte-string callers.
    CryptoKeyFromBytes,
    /// `Mac.toHex : Mac -> String` — a stored or displayed MAC tag.
    CryptoMacToHex,
    /// `Mac.toBytes : Mac -> Bytes` — the raw tag bytes, for HOTP truncation.
    CryptoMacToBytes,
    /// `Crypto.digestToBytes : Digest -> Bytes` — the raw hash output.
    CryptoDigestToBytes,
    /// `Crypto.digestToHex : Digest -> String` — the hash output as lowercase hex.
    CryptoDigestToHex,
    /// `Mac.fromHex : String -> Maybe Mac` — the single parse boundary for a stored tag.
    CryptoMacFromHex,
    /// `Crypto.aadFromBytes : Bytes -> Aad` — the associated data of an AEAD seal.
    CryptoAadFromBytes,
    /// `Crypto.ciphertextFromBytes : Bytes -> Maybe Ciphertext` — the single
    /// parse boundary for a stored sealed value.
    CryptoCiphertextFromBytes,
    /// `Crypto.ciphertextToBytes : Ciphertext -> Bytes` — the stored form.
    CryptoCiphertextToBytes,
    /// `Crypto.hmacSha256WithKey : Key -> Bytes -> Mac` — typed HMAC-SHA256.
    CryptoHmacSha256WithKey,
    /// `Crypto.hmacSha512WithKey : Key -> Bytes -> Mac` — typed HMAC-SHA512.
    CryptoHmacSha512WithKey,
    /// `Crypto.hmacSha1 : Key -> Bytes -> Mac` — typed HMAC-SHA1
    /// (HOTP/TOTP and legacy interop).
    CryptoHmacSha1,
    /// `Crypto.verifyHmacSha256 : Key -> Bytes -> Mac -> Bool` — recompute, then
    /// compare in constant time.
    CryptoVerifyHmacSha256,

    // ── Ipe.Email.EmailAddress — typed parse-don't-validate boundary ───
    // Additive API: `EmailAddress.parse` is the only constructor; downstream
    // code never sees the raw `String`.  `EmailAddress.toString` is the single
    // extraction boundary.  Both are Pure.
    /// `EmailAddress.parse : String -> Maybe EmailAddress` — parse boundary.
    EmailAddressParse,
    /// `EmailAddress.toString : EmailAddress -> String` — single extraction boundary.
    EmailAddressToString,

    // ── Ipe.Url — typed, validated URLs (parse-don't-validate) ─────────────
    // Pure, total kernels routed via the compiled-source `Ipe.Url` Layer-3
    // surface + `Kernel.kernel "Url_*"` aliases. `Url` is an opaque, validated
    // type: the ONLY constructor is `UrlFromString` (the parse seal that rejects
    // a scheme-less / unparseable string); the accessors take a `Url`, never a
    // raw `String`. Runtime fns live in `ipe_runtime::url::*`.
    /// `Url.fromString : String -> Result Error Url` — THE seal; the only
    /// constructor. An unparseable / relative URL is a typed `Err`.
    UrlFromString,
    /// `Url.toString : Url -> String` — THE un-parse; recover the URL string.
    UrlToString,
    /// `Url.scheme : Url -> String` — the URL's scheme (always present).
    UrlScheme,
    /// `Url.host : Url -> Maybe String` — the host, or `Nothing` (hostless scheme).
    UrlHost,
    /// `Url.port : Url -> Maybe Int` — port (scheme default applied), or `Nothing`.
    UrlPort,
    /// `Url.path : Url -> String` — the path component.
    UrlPath,
    /// `Url.query : Url -> Maybe String` — the raw query (no `?`), or `Nothing`.
    UrlQuery,
    /// `Url.fragment : Url -> Maybe String` — the fragment (no `#`), or `Nothing`.
    UrlFragment,
    /// `Url.schemeShown : Url -> String` — the scheme as an error message may
    /// show it: a well-known scheme quoted, any other withheld (a user name
    /// can parse as the scheme). Private to `Ipe.Url`; backs `checkScheme`.
    UrlSchemeShown,
    /// `Url.buildQuery : List (String, String) -> String` — the injection-safe
    /// query-string builder; every key/value is percent-encoded.
    UrlBuildQuery,
    /// `Url.relative : String -> Result Error Relative` — THE seal for a
    /// same-origin relative reference. Resolves `raw` against a fixed same-origin
    /// base with the `url` crate and REJECTS any scheme/authority (the
    /// browser-href SSRF boundary). The ONLY `Relative` constructor.
    UrlRelativeParse,
    /// `Url.Relative.path : Relative -> String` — the path projection (always
    /// present: `/`, `/a/b`, `./x`).
    UrlRelativePath,
    /// `Url.Relative.query : Relative -> Maybe String` — the query (no `?`).
    UrlRelativeQuery,
    /// `Url.Relative.fragment : Relative -> Maybe String` — the fragment (no `#`).
    UrlRelativeFragment,
    /// `Url.Relative.toString : Relative -> String` — recover the reference.
    UrlRelativeToString,
    // ── Ipe.Locale — opaque BCP-47 locale handle ─────────────────────────
    // Parse-don't-validate: `Locale.fromTag` is the only constructor; an invalid
    // BCP-47 tag is `Nothing`, never a silent default.  `Locale.toTag` is the
    // single extraction boundary.  `String.toUpperIn`/`toLowerIn` are the
    // locale-aware case-mapping kernels.  All four are Pure.
    /// `Locale.fromTag : String -> Maybe Locale` — BCP-47 parse boundary.
    LocaleFromTag,
    /// `Locale.toTag : Locale -> String` — recover the BCP-47 tag.
    LocaleToTag,
    /// `String.toUpperIn : Locale -> String -> String` — locale-correct upper-case.
    StringToUpperIn,
    /// `String.toLowerIn : Locale -> String -> String` — locale-correct lower-case.
    StringToLowerIn,
    // ── Ipe.Color constructor kernels (produce the unified `color::Color`) ──
    /// `Color.rgb : Int -> Int -> Int -> Color` — opaque sRGB colour, alpha = 1.
    ColorRgb,
    /// `Color.rgba : Int -> Int -> Int -> Float -> Color` — sRGB colour with alpha.
    ColorRgba,
    /// `Color.hsl : Float -> Float -> Float -> Color` — HSL colour, alpha = 1.
    ColorHsl,
    /// `Color.hsla : Float -> Float -> Float -> Float -> Color` — HSL colour with alpha.
    ColorHsla,
    /// `Color.white : Color`
    ColorWhite,
    /// `Color.black : Color`
    ColorBlack,
    /// `Color.red : Color`
    ColorRed,
    /// `Color.green : Color`
    ColorGreen,
    /// `Color.blue : Color`
    ColorBlue,
    /// `Color.transparent : Color` — fully transparent.
    ColorTransparent,
    // ── Ipe.Color accessor + manipulation kernels ──
    /// `Color.toCss : Color -> String` — CSS `rgb()/rgba()` spelling.
    ColorToCss,
    /// `Color.toCssRgba : Color -> String` — always the four-channel `rgba()` form.
    ColorToCssRgba,
    /// `Color.toHex : Color -> String` — `#rrggbb`/`#rrggbbaa` hex spelling.
    ColorToHex,
    /// `Color.luminance : Color -> Float` — WCAG relative luminance.
    ColorLuminance,
    /// `Color.withAlpha : Float -> Color -> Color` — replace the alpha channel.
    ColorWithAlpha,
    /// `Color.mix : Float -> Color -> Color -> Color` — perceptual blend at `t`.
    ColorMix,
    /// `Color.blend : Color -> Color -> Color` — source-over alpha compositing.
    ColorBlend,
    /// `Color.lighten : Float -> Color -> Color` — raise HSL lightness.
    ColorLighten,
    /// `Color.darken : Float -> Color -> Color` — lower HSL lightness.
    ColorDarken,
    /// `Color.saturate : Float -> Color -> Color` — raise HSL saturation.
    ColorSaturate,
    /// `Color.desaturate : Float -> Color -> Color` — lower HSL saturation.
    ColorDesaturate,
    /// `Color.rotateHue : Float -> Color -> Color` — rotate the hue by degrees.
    ColorRotateHue,
    /// `Color.complementary : Color -> Color` — the 180°-rotated hue.
    ColorComplementary,
    /// `Color.grayscale : Color -> Color` — desaturate fully to grey.
    ColorGrayscale,
    // ── Ipe.Color parse boundary (typed `Result ColorError Color`) ──
    /// `Color.fromHex : String -> Result ColorError Color` — parse a hex string.
    ColorFromHex,
    /// `Color.fromName : String -> Result ColorError Color` — parse a named colour.
    ColorFromName,
    // ── Ipe.Color terminal-profile constructors (nullary `TermProfile`) ──
    /// `Color.trueColorProfile : TermProfile` — 24-bit truecolour target.
    ColorTrueColorProfile,
    /// `Color.ansi256Profile : TermProfile` — 256-colour xterm target.
    ColorAnsi256Profile,
    /// `Color.ansi16Profile : TermProfile` — 16 SGR-palette target.
    ColorAnsi16Profile,
    /// `Color.noColorProfile : TermProfile` — degrade everything to default.
    ColorNoColorProfile,
    /// `Color.toAnsi : TermProfile -> Color -> AnsiColor` — down-sample a colour.
    ColorToAnsi,
    // ── Ipe.Color WCAG / contrast (a11y) ──
    /// `Color.wcagAa : WcagLevel` — the WCAG AA conformance level.
    ColorWcagAa,
    /// `Color.wcagAaa : WcagLevel` — the WCAG AAA conformance level.
    ColorWcagAaa,
    /// `Color.normalText : TextSize` — the normal-size text band.
    ColorNormalText,
    /// `Color.largeText : TextSize` — the large-text band.
    ColorLargeText,
    /// `Color.contrastRatio : Color -> Color -> Float` — WCAG contrast ratio.
    ColorContrastRatio,
    /// `Color.readableTextOn : Color -> Color` — black or white for legibility.
    ColorReadableTextOn,
    /// `Color.meetsWcag : WcagLevel -> TextSize -> Color -> Color -> Bool`.
    ColorMeetsWcag,
    /// `Color.maximumContrast : Color -> List Color -> Color` — best candidate.
    ColorMaximumContrast,
    // ── Ipe.Color colour-vision-deficiency simulation ──
    /// `Color.protanopia : Deficiency` — red-blind.
    ColorProtanopia,
    /// `Color.deuteranopia : Deficiency` — green-blind.
    ColorDeuteranopia,
    /// `Color.tritanopia : Deficiency` — blue-blind.
    ColorTritanopia,
    /// `Color.simulate : Deficiency -> Color -> Color` — CVD preview.
    ColorSimulate,
    // ── Ipe.Remote client/server split endpoints (unschemed: every use is refused) ──
    /// `Remote.auth : Secret -> RemoteAuth` — the session signing key the
    /// authed endpoints share.
    RemoteAuth,
    /// `Remote.public : (req -> Task Error resp) -> Remote req resp` — an
    /// endpoint any caller may reach.
    RemotePublic,
    /// `Remote.authed : RemoteAuth -> (Principal -> req -> Task Error resp) -> Remote req resp`
    /// — an endpoint reached only by an authenticated caller.
    RemoteAuthed,
    /// `Remote.signIn : RemoteAuth -> (req -> Task Error Grant) -> Remote req ()`
    /// — the endpoint that opens a session from the returned `Grant`.
    RemoteSignIn,
    /// `Remote.signOut : RemoteAuth -> Remote () ()` — the endpoint that closes
    /// the caller's session.
    RemoteSignOut,
    /// `Remote.call : Remote req resp -> req -> Task Error resp` — the client's
    /// call of a server endpoint.
    RemoteCall,
}

impl StdlibKernel {
    /// All **wired** stdlib kernel variants.
    ///
    /// This slice is the single source of truth used by the canon-equality
    /// tripwire test (`canon_equals_registry` in `ipe_canon`) to verify that
    /// every registry entry has a matching entry in the canon `QUALIFIERS`
    /// table.
    ///
    /// # Exclusions
    ///
    /// `PubSubPublish` / `PubSubPublishNoEcho` / `PubSubTopic` are in `ALL` but
    /// their `"PubSub"` qualifier is not a kernel-`QUALIFIERS` entry — `Ipe.PubSub`
    /// is a compiled-source module, so they are resolved through `Kernel.kernel
    /// "PubSub_*"` aliases, not a canon qualifier. The tripwire skips a qualifier
    /// absent from `qual_vars`, so this is an automatic skip, not a hand-maintained
    /// exclusion. `CmdPublish` / `CmdPublishNoEcho` carry their own `"Cmd"`
    /// `QUALIFIERS` entries.
    pub const ALL: &'static [Self] = &[
        // Log
        Self::LogInfo,
        Self::LogDebug,
        Self::LogWarn,
        Self::LogError,
        Self::LogInfoWith,
        Self::LogDebugWith,
        Self::LogWarnWith,
        Self::LogErrorWith,
        // String
        Self::StringFromInt,
        Self::StringFromFloat,
        Self::StringLength,
        Self::StringIsEmpty,
        Self::StringReverse,
        Self::StringToUpper,
        Self::StringToLower,
        Self::StringCasefold,
        Self::StringTrim,
        Self::StringTrimStart,
        Self::StringTrimEnd,
        Self::StringToInt,
        Self::StringToFloat,
        Self::StringFromChar,
        Self::StringFromBool,
        Self::StringFromList,
        Self::StringConcat,
        Self::StringWords,
        Self::StringLines,
        Self::StringToList,
        Self::StringIsEmail,
        Self::StringIsUrl,
        Self::StringAppend,
        Self::StringContains,
        Self::StringStartsWith,
        Self::StringEndsWith,
        Self::StringEqualFold,
        Self::StringJoin,
        Self::StringSplit,
        Self::StringRepeat,
        Self::StringDropLeft,
        Self::StringDropRight,
        Self::StringReplace,
        Self::StringSlice,
        Self::StringPadLeft,
        Self::StringPadRight,
        Self::StringContainsIn,
        Self::StringStartsWithIn,
        Self::StringEndsWithIn,
        Self::StringLeft,
        Self::StringRight,
        Self::StringCons,
        Self::StringUncons,
        Self::StringPad,
        Self::StringIndexes,
        Self::StringMap,
        Self::StringFilter,
        Self::StringFoldl,
        Self::StringFoldr,
        Self::StringAny,
        Self::StringAll,
        // Char
        Self::CharIsAlpha,
        Self::CharIsDigit,
        Self::CharIsLower,
        Self::CharIsUpper,
        Self::CharToLower,
        Self::CharToUpper,
        Self::CharToCode,
        Self::CharFromCode,
        Self::CharIsAlphaNum,
        Self::CharIsHexDigit,
        Self::CharIsOctDigit,
        Self::CharIsUnicodeDigit,
        // List
        Self::ListMap,
        Self::ListFilter,
        Self::ListFoldl,
        Self::ListFoldr,
        Self::ListLength,
        Self::ListHead,
        Self::ListTail,
        Self::ListMember,
        Self::ListRange,
        Self::ListReverse,
        Self::ListAppend,
        Self::ListConcat,
        Self::ListTake,
        Self::ListDrop,
        Self::ListZip,
        Self::ListCons,
        Self::ListIsEmpty,
        Self::ListConcatMap,
        Self::ListIndexedMap,
        Self::ListAny,
        Self::ListAll,
        Self::ListFind,
        // ── List batch ────────────────────────────────────────────────
        Self::ListFilterMap,
        Self::ListSortBy,
        Self::ListSort,
        Self::ListSortWith,
        Self::ListSingleton,
        Self::ListRepeat,
        Self::ListSum,
        Self::ListProduct,
        Self::ListMaximum,
        Self::ListMinimum,
        Self::ListUnique,
        Self::ListIntersperse,
        Self::ListPartition,
        Self::ListUnzip,
        Self::ListMap2,
        Self::ListMap3,
        Self::ListMap4,
        Self::ListMap5,
        // Basics
        Self::BasicsNot,
        Self::BasicsIdentity,
        Self::BasicsAlways,
        Self::BasicsFst,
        Self::BasicsSnd,
        Self::BasicsModBy,
        Self::BasicsClamp,
        // ── Basics numerics ──────────────────────────────────────────
        Self::BasicsNegate,
        Self::BasicsAbs,
        Self::BasicsSqrt,
        Self::BasicsToFloat,
        Self::BasicsMin,
        Self::BasicsMax,
        Self::BasicsCompare,
        // ── end Basics numerics ──────────────────────────────────────
        // Error (Ipe.Error — minimal `Error = String` slice)
        Self::ErrorUnexpected,
        Self::ErrorInvalidInput,
        Self::ErrorIo,
        Self::ErrorNetwork,
        Self::ErrorFfi,
        Self::ErrorDecode,
        Self::ErrorConflict,
        Self::ErrorUnavailable,
        Self::ErrorLimitExceeded,
        Self::ErrorTimeout,
        Self::ErrorNotFound,
        Self::ErrorPermissionDenied,
        Self::ErrorToString,
        Self::ErrorWithMessage,
        Self::ErrorIsRetryable,
        Self::ErrorWithDetails,
        Self::ErrorKind,
        Self::ErrorMessage,
        Self::ErrorKindName,
        // CssSafety (Ipe.CssSafety — Ipe.Css leaf security kernels)
        Self::CssSafetySafeValue,
        Self::CssSafetySafePropName,
        Self::CssSafetySafeSelector,
        Self::CssSafetyStripStyleClose,
        Self::CssSafetySanitizeRawBody,
        // Maybe
        Self::MaybeWithDefault,
        Self::MaybeMap,
        Self::MaybeAndThen,
        Self::MaybeMap2,
        Self::MaybeMap3,
        Self::MaybeMap4,
        Self::MaybeMap5,
        Self::MaybeAndMap,
        Self::MaybeCombine,
        Self::MaybeIsJust,
        Self::MaybeIsNothing,
        // Result
        Self::ResultWithDefault,
        Self::ResultMap,
        Self::ResultAndThen,
        Self::ResultMapError,
        Self::ResultMap2,
        Self::ResultMap3,
        Self::ResultMap4,
        Self::ResultMap5,
        Self::ResultAndMap,
        Self::ResultCombine,
        Self::ResultTraverse,
        Self::ResultToMaybe,
        Self::ResultFromMaybe,
        Self::ResultOkDefault, // qualifier "_internal_" → tripwire skips
        Self::Interpolate,     // qualifier "_internal_" → tripwire skips
        // Math
        Self::MathMin,
        Self::MathMax,
        Self::MathPi,
        Self::MathE,
        Self::MathPhi,
        Self::MathSqrt2,
        Self::MathInf,
        Self::MathNan,
        Self::MathIsNaN,
        Self::MathAbs,
        Self::MathSqrt,
        Self::MathCbrt,
        Self::MathExp,
        Self::MathExp2,
        Self::MathLog,
        Self::MathLog2,
        Self::MathLog10,
        Self::MathSin,
        Self::MathCos,
        Self::MathTan,
        Self::MathAsin,
        Self::MathAcos,
        Self::MathAtan,
        Self::MathSinh,
        Self::MathCosh,
        Self::MathTanh,
        Self::MathAsinh,
        Self::MathAcosh,
        Self::MathAtanh,
        Self::MathFloor,
        Self::MathCeil,
        Self::MathRound,
        Self::MathTrunc,
        Self::MathPow,
        Self::MathHypot,
        Self::MathAtan2,
        Self::MathMod,
        Self::MathRemainder,
        // Bitwise
        Self::BitwiseAnd,
        Self::BitwiseOr,
        Self::BitwiseXor,
        Self::BitwiseComplement,
        Self::BitwiseShiftLeftBy,
        Self::BitwiseShiftRightBy,
        Self::BitwiseShiftRightZfBy,
        // Dict
        Self::DictEmpty,
        Self::DictIsEmpty,
        Self::DictSize,
        Self::DictKeys,
        Self::DictValues,
        Self::DictToList,
        Self::DictFromList,
        Self::DictGet,
        Self::DictMember,
        Self::DictRemove,
        Self::DictUnion,
        Self::DictMap,
        Self::DictInsert,
        Self::DictFoldl,
        Self::DictSingleton,
        Self::DictFoldr,
        Self::DictFilter,
        Self::DictPartition,
        Self::DictIntersect,
        Self::DictDiff,
        Self::DictUpdate,
        // Set
        Self::SetEmpty,
        Self::SetSize,
        Self::SetToList,
        Self::SetFromList,
        Self::SetMember,
        Self::SetInsert,
        Self::SetRemove,
        Self::SetUnion,
        Self::SetIntersect,
        Self::SetDiff,
        Self::SetIsEmpty,
        Self::SetSingleton,
        Self::SetFoldl,
        Self::SetFoldr,
        Self::SetMap,
        Self::SetFilter,
        Self::SetPartition,
        // Bytes
        Self::BytesEmpty,
        Self::BytesLength,
        Self::BytesIsEmpty,
        Self::BytesFromString,
        Self::BytesToString,
        Self::BytesFromHex,
        Self::BytesToHex,
        Self::BytesFromBase64,
        Self::BytesToBase64,
        Self::BytesFromBase32,
        Self::BytesToBase32,
        Self::BytesFromBase64Url,
        Self::BytesToBase64Url,
        Self::BytesAppend,
        Self::BytesFromList,
        Self::BytesToList,
        Self::BytesGet,
        Self::BytesConcat,
        Self::BytesSlice,
        // Encoding
        Self::EncodingBase64Encode,
        Self::EncodingBase64Decode,
        Self::EncodingUrlEncode,
        Self::EncodingUrlDecode,
        Self::EncodingPercentDecode,
        Self::EncodingHexEncode,
        Self::EncodingHexDecode,
        // Json.Encode
        Self::JsonEncString,
        Self::JsonEncInt,
        Self::JsonEncFloat,
        Self::JsonEncBool,
        Self::JsonEncNull,
        Self::JsonEncList,
        Self::JsonEncObject,
        Self::JsonEncEncode,
        Self::JsonEncCanonical,
        // Json.Decode
        Self::JsonDecString,
        Self::JsonDecInt,
        Self::JsonDecFloat,
        Self::JsonDecBool,
        Self::JsonDecValue,
        Self::JsonDecDecodeString,
        Self::JsonDecDecodeValue,
        Self::JsonDecField,
        Self::JsonDecAt,
        Self::JsonDecIndex,
        Self::JsonDecList,
        Self::JsonDecNullable,
        Self::JsonDecMap,
        Self::JsonDecAndThen,
        Self::JsonDecSucceed,
        Self::JsonDecFail,
        Self::JsonDecOneOf,
        Self::JsonDecMap2,
        Self::JsonDecMap3,
        Self::JsonDecMap4,
        Self::JsonDecMap5,
        Self::JsonDecMap6,
        Self::JsonDecMap7,
        Self::JsonDecMap8,
        Self::JsonDecKeyValuePairs,
        Self::JsonDecMaybe,
        Self::JsonDecDict,
        // Json.Decode.Pipeline
        Self::JsonDecPRequired,
        Self::JsonDecPOptional,
        Self::JsonDecPCustom,
        Self::JsonDecPRequiredAt,
        // Crypto
        Self::CryptoSha256,
        Self::CryptoSha512,
        Self::CryptoSha1,
        Self::CryptoMd5,
        Self::CryptoRsaSha256Sign,
        Self::CryptoPublicKeyFromPem,
        Self::CryptoPublicKeyFromDer,
        Self::CryptoPublicKeyFromCertificate,
        Self::CryptoSignatureFromBytes,
        Self::CryptoVerifyRsaSha256,
        Self::CryptoVerifyRsaPkcs1Digest,
        Self::CryptoConstantTimeEqual,
        Self::CryptoAesGcmEncrypt,
        Self::CryptoAesGcmDecrypt,
        Self::CryptoChacha20Encrypt,
        Self::CryptoChacha20Decrypt,
        Self::CryptoAesKeyFromPassword,
        Self::CryptoChachaKeyFromPassword,
        Self::CryptoRandomBytes,
        Self::CryptoRandomToken,
        // Uuid
        Self::UuidV4,
        Self::UuidV7,
        Self::UuidParse,
        // Jwt
        Self::JwtEncodeHs256,
        Self::JwtDecodeHs256,
        Self::JwtEncodeRs256,
        Self::JwtDecodeRs256,
        // Jwt builder API (D-00)
        Self::JwtClaims,
        Self::JwtHs256,
        Self::JwtRs256,
        Self::JwtSubject,
        Self::JwtIssuer,
        Self::JwtAudience,
        Self::JwtExpiresAt,
        Self::JwtNotBefore,
        Self::JwtIssuedAt,
        Self::JwtJwtId,
        Self::JwtWithClaim,
        Self::JwtEncode,
        Self::JwtDecode,
        // Task
        Self::TaskSucceed,
        Self::TaskFail,
        Self::TaskMap,
        Self::TaskMap2,
        Self::TaskMap3,
        Self::TaskMap4,
        Self::TaskMap5,
        Self::TaskAttempt,
        Self::TaskAndThen,
        Self::TaskMapError,
        Self::TaskOnError,
        Self::TaskFromResult,
        Self::TaskAndThenResult,
        Self::TaskSequence,
        Self::TaskParallel,
        Self::TaskLazy,
        Self::TaskLoop,
        Self::TaskRetryWith,
        Self::TaskLinearBackoff,
        Self::TaskExponentialBackoff,
        Self::TaskWithJitter,
        Self::TaskRetryOn,
        Self::TaskWithRetryOn,
        Self::TaskDefaultRetryPolicy,
        Self::TaskWithMaxAttempts,
        Self::TaskWithBaseMs,
        // Io
        Self::IoReadLine,
        Self::IoReadSecret,
        Self::IoWriteStdout,
        Self::IoWriteStderr,
        Self::IoPrintln,
        Self::IoEprintln,
        // Debug (development-only)
        Self::DebugLog,
        Self::DebugTodo,
        Self::DebugExplain,
        // Time (non-TEA)
        Self::TimeNow,
        Self::TimeSleep,
        Self::TimeUnixMillis,
        Self::TimeTimeString,
        Self::TimeIsLeapYear,
        Self::TimeDaysInMonth,
        Self::TimeFormat,
        Self::TimeFormatHTTP,
        Self::TimeFormatISO8601,
        Self::TimeFormatRFC3339,
        Self::TimeAddMillis,
        Self::TimeDiffMillis,
        // System
        Self::SystemArgs,
        Self::SystemGetenv,
        Self::SystemGetenvOr,
        Self::SystemGetArg,
        Self::SystemGetenvInt,
        Self::SystemGetenvBool,
        Self::SystemSetenv,
        Self::SystemUnsetenv,
        Self::SystemCwd,
        Self::SystemLoadEnv,
        Self::SystemExit,
        // Random
        Self::RandomInt,
        Self::RandomFloat,
        Self::RandomChoice,
        Self::RandomChoiceMaybe,
        Self::RandomShuffle,
        Self::RandomWeighted,
        Self::RandomSeededInt,
        Self::RandomSeededFloat,
        Self::RandomSeededChoice,
        // Test
        Self::TestNameSeed,
        Self::TestCatchTrip,
        // File
        Self::FileReadFile,
        Self::FileWriteFile,
        Self::FileExists,
        Self::FileRemove,
        Self::FileMkdirAll,
        Self::FileReadFileLimit,
        Self::FileReadBytes,
        Self::FileReadBytesBeneath,
        Self::FileWriteBytes,
        Self::FileAppendBytes,
        Self::FileAppend,
        Self::FileReadDir,
        Self::FileIsDir,
        Self::FileTempFile,
        Self::FileTempDir,
        Self::FileCopy,
        Self::FileRename,
        Self::FileDelete,
        Self::FileWalk,
        Self::FileWalkMatching,
        // Process
        Self::ProcessRun,
        Self::ProcessRunWith,
        Self::ProcessRunInPty,
        // Http
        Self::HttpGet,
        Self::HttpPost,
        Self::HttpRequest,
        Self::HttpRequestBytes,
        Self::HttpParseQuery,
        Self::HttpDefaultRequest,
        Self::HttpDefaultRequestFromString,
        Self::HttpWithMethod,
        Self::HttpWithTimeout,
        Self::HttpWithBody,
        Self::HttpWithBodyBytes,
        Self::HttpWithHeader,
        Self::HttpWithUrl,
        Self::HttpWithRedirects,
        Self::HttpMethodFromString,
        Self::HttpMethodToString,
        // Db
        Self::DbConnect,
        Self::DbOpen,
        Self::DbClose,
        Self::DbLocationFile,
        Self::DbLocationMemory,
        Self::DbLocationDsn,
        Self::DsnParse,
        Self::DsnBuild,
        Self::DsnDriverTag,
        Self::DsnHost,
        Self::DsnPort,
        Self::DsnDatabase,
        Self::DsnUser,
        Self::DsnTlsTag,
        Self::DsnRedacted,
        Self::DbConnOpen,
        Self::DbConnClose,
        Self::DbConnUnsafeExecRawOn,
        Self::DbConnFindWhere,
        Self::DbConnQueryDecode,
        Self::DbConnGetById,
        Self::DbExecRaw,
        Self::DbExec,
        Self::DbQuery,
        Self::DbQueryDecode,
        Self::DbGetString,
        Self::DbGetInt,
        Self::DbGetBool,
        Self::DbGetField,
        Self::DbInsertRow,
        Self::DbGetById,
        Self::DbUpdateById,
        Self::DbDeleteById,
        Self::DbFindOneByField,
        Self::DbFindManyByField,
        Self::DbFindByConditions,
        Self::DbInsertFields,
        Self::DbUpdateFields,
        Self::DbInsertFieldsReturning,
        Self::DbWithTransaction,
        Self::DbMigrate,
        Self::DbDefaultMigration,
        Self::StoreJoin,
        Self::StoreSelect,
        Self::StoreLiteral,
        Self::StoreUpper,
        Self::StoreLower,
        Self::StoreCoalesce,
        Self::StoreAdd,
        Self::StoreSub,
        Self::StoreMul,
        Self::StoreEqCol,
        Self::StoreEqBy,
        Self::StoreNeqCol,
        Self::StoreNeqBy,
        Self::StoreGtCol,
        Self::StoreGtBy,
        Self::StoreGteCol,
        Self::StoreGteBy,
        Self::StoreLtCol,
        Self::StoreLtBy,
        Self::StoreLteCol,
        Self::StoreLteBy,
        Self::StoreLike,
        Self::StoreStartsWith,
        Self::StoreIsNull,
        Self::StoreNotNull,
        Self::StoreInListCol,
        Self::StoreInListBy,
        // Accessor-typed column-spec builders.
        Self::StorePrimaryKey,
        Self::StoreSerial,
        Self::StoreUnique,
        Self::StoreDefaultNow,
        Self::StoreTouchOnUpdate,
        Self::StoreDefaultText,
        Self::StoreDefaultInt,
        Self::StoreCompositePrimaryKey2,
        Self::StoreCompositePrimaryKey3,
        // Row-security policy builders (accessor-typed).
        Self::StoreOwnerColumn,
        Self::StoreImmutable,
        Self::StoreMask,
        Self::StoreCorrelate,
        Self::StoreExistsIn,
        // orderBy modifiers (accessor-typed).
        Self::StoreOrderByLeft,
        Self::StoreOrderByRight,
        // Db.Decode
        Self::DbDecString,
        Self::DbDecInt,
        Self::DbDecFloat,
        Self::DbDecBool,
        Self::DbDecNullable,
        Self::DbDecMap,
        Self::DbDecAndThen,
        Self::DbDecSucceed,
        Self::DbDecFail,
        Self::DbDecMap2,
        Self::DbDecMap3,
        Self::DbDecMap4,
        Self::DbDecRequired,
        Self::DbDecOptional,
        Self::DbDecMoney,
        Self::DbDecDecimal,
        Self::DbDecBytes,
        // TEA: Cmd / Sub / Time.every
        Self::CmdNone,
        Self::CmdBatch,
        Self::CmdPerform,
        Self::CmdMap,
        Self::CmdPublish,
        Self::CmdPublishNoEcho,
        Self::SubNone,
        Self::SubBatch,
        Self::SubEvery,
        Self::SubMap,
        Self::SubSubscribeTopic,
        Self::TuiSubOnKey,
        Self::CliSubOnLine,
        Self::TimeEvery,
        // Ipe.PubSub — Task-shaped top-level publish (qualifier "PubSub" in
        // canon QUALIFIERS; class = Web, not TEA-loop machinery)
        Self::PubSubPublish,
        Self::PubSubPublishNoEcho,
        // `PubSub.topic` — phantom topic handle constructor (Pure, arity 1).
        Self::PubSubTopic,
        // Ipe.Http.Server / Middleware / RateLimit
        Self::ServerGet,
        Self::ServerPost,
        Self::ServerPut,
        Self::ServerDelete,
        Self::ServerAny,
        Self::ServerApi,
        Self::ServerStatic,
        Self::ServerMountApp,
        Self::ServerListen,
        Self::ServerText,
        Self::ServerJson,
        Self::ServerHtml,
        Self::ServerWithStatus,
        Self::ServerWithHeader,
        Self::ServerRedirect,
        Self::ServerParam,
        Self::ServerQueryParam,
        Self::ServerHeader,
        Self::ServerGetCookie,
        Self::ServerBody,
        Self::ServerBodyBytes,
        Self::ServerPath,
        Self::ServerMethod,
        Self::ServerCookieNew,
        Self::ServerWithCookie,
        Self::ServerAuthConfig,
        Self::ServerTokenBearer,
        Self::ServerCookieToken,
        Self::ServerWithRevocation,
        Self::ServerGetAuthed,
        Self::ServerPostAuthed,
        Self::ServerPutAuthed,
        Self::ServerDeleteAuthed,
        Self::MiddlewareWithCors,
        Self::MiddlewareWithLogging,
        Self::MiddlewareWithBasicAuth,
        Self::MiddlewareWithRateLimit,
        Self::MiddlewareWithCsrf,
        Self::RateLimitAllow,
        // Ui / Html render kernels
        Self::UiLayout,
        Self::UiLayoutWith,
        Self::HtmlRender,
        Self::HtmlEscapeText,
        Self::HtmlEscapeAttr,
        Self::HtmlAttrToString,
        // Ui element builders
        Self::UiNone,
        Self::UiText,
        Self::UiHtml,
        Self::UiCells,
        // Ipe.Ui.Cells Cells-typed builders
        Self::UiCellsNone,
        Self::UiCellsText,
        Self::UiCellsEl,
        Self::UiCellsRow,
        Self::UiCellsColumn,
        Self::UiCellsCells,
        // Ipe.Ui.Tui cell-native attribute builders
        Self::TuiUiSpacing,
        Self::TuiUiPadding,
        Self::TuiUiAlignLeft,
        Self::TuiUiAlignRight,
        Self::TuiUiCenter,
        Self::TuiUiBold,
        Self::TuiUiUnderline,
        Self::TuiUiDim,
        Self::TuiUiReverse,
        Self::TuiUiColor,
        Self::TuiUiBg,
        // Ipe.Ui.Cli line-oriented view + attribute builders
        Self::CliUiNone,
        Self::CliUiText,
        Self::CliUiLine,
        Self::CliUiLines,
        Self::CliUiBold,
        Self::CliUiUnderline,
        Self::CliUiDim,
        Self::CliUiReverse,
        Self::CliUiColor,
        Self::CliUiBg,
        // Ipe.Color terminal palette constructors (the `AnsiColor` type)
        Self::TermColorBlack,
        Self::TermColorRed,
        Self::TermColorGreen,
        Self::TermColorYellow,
        Self::TermColorBlue,
        Self::TermColorMagenta,
        Self::TermColorCyan,
        Self::TermColorWhite,
        Self::TermColorBrightBlack,
        Self::TermColorBrightRed,
        Self::TermColorBrightGreen,
        Self::TermColorBrightYellow,
        Self::TermColorBrightBlue,
        Self::TermColorBrightMagenta,
        Self::TermColorBrightCyan,
        Self::TermColorBrightWhite,
        Self::TermColorDefault,
        Self::TermColorRgb,
        Self::TermColorRgba,
        // ── Ipe.Color constructors ──
        Self::ColorRgb,
        Self::ColorRgba,
        Self::ColorHsl,
        Self::ColorHsla,
        Self::ColorWhite,
        Self::ColorBlack,
        Self::ColorRed,
        Self::ColorGreen,
        Self::ColorBlue,
        Self::ColorTransparent,
        // ── Ipe.Color accessors + manipulation ──
        Self::ColorToCss,
        Self::ColorToCssRgba,
        Self::ColorToHex,
        Self::ColorLuminance,
        Self::ColorWithAlpha,
        Self::ColorMix,
        Self::ColorBlend,
        Self::ColorLighten,
        Self::ColorDarken,
        Self::ColorSaturate,
        Self::ColorDesaturate,
        Self::ColorRotateHue,
        Self::ColorComplementary,
        Self::ColorGrayscale,
        // ── Ipe.Color parse boundary ──
        Self::ColorFromHex,
        Self::ColorFromName,
        // ── Ipe.Color profile / toAnsi ──
        Self::ColorTrueColorProfile,
        Self::ColorAnsi256Profile,
        Self::ColorAnsi16Profile,
        Self::ColorNoColorProfile,
        Self::ColorToAnsi,
        // ── Ipe.Color WCAG / contrast (a11y) ──
        Self::ColorWcagAa,
        Self::ColorWcagAaa,
        Self::ColorNormalText,
        Self::ColorLargeText,
        Self::ColorContrastRatio,
        Self::ColorReadableTextOn,
        Self::ColorMeetsWcag,
        Self::ColorMaximumContrast,
        // ── Ipe.Color colour-vision-deficiency simulation ──
        Self::ColorProtanopia,
        Self::ColorDeuteranopia,
        Self::ColorTritanopia,
        Self::ColorSimulate,
        Self::UiWidget,
        Self::UiNode,
        Self::UiTaggedNode,
        Self::UiButton,
        Self::UiLink,
        Self::UiImage,
        // Ui nearby attribute builders
        Self::UiAbove,
        Self::UiBelow,
        Self::UiOnLeft,
        Self::UiOnRight,
        Self::UiInFront,
        Self::UiBehind,
        // Ui attribute builders
        Self::UiSpacing,
        Self::UiPadding,
        Self::UiPaddingXY,
        Self::UiPaddingEach,
        Self::UiWidth,
        Self::UiHeight,
        Self::UiCenterX,
        Self::UiCenterY,
        Self::UiAlignLeft,
        Self::UiAlignRight,
        Self::UiAlignTop,
        Self::UiAlignBottom,
        Self::UiPointer,
        Self::UiClip,
        Self::UiClipX,
        Self::UiClipY,
        Self::UiScrollbars,
        Self::UiScrollbarX,
        Self::UiScrollbarY,
        Self::UiGridColumns,
        // Ui Length builders
        Self::UiPx,
        Self::UiFill,
        Self::UiContent,
        Self::UiShrink,
        Self::UiFillPortion,
        Self::UiVh,
        Self::UiVw,
        Self::UiMinimum,
        Self::UiMaximum,
        // Ui Color builders
        Self::UiRgb,
        Self::UiRgba,
        Self::UiWhite,
        Self::UiBlack,
        Self::UiTransparent,
        Self::UiColorCss,
        // Background / Border / Font
        Self::BackgroundColor,
        Self::BackgroundImage,
        Self::BackgroundLinearGradient,
        Self::BorderWidth,
        Self::BorderRounded,
        Self::BorderColor,
        Self::BorderWidthEach,
        Self::BorderShadow,
        Self::BorderGlow,
        Self::BorderInnerShadow,
        Self::FontSize,
        Self::FontColor,
        Self::FontFamily,
        Self::FontBold,
        Self::FontItalic,
        // Html element builders
        Self::HtmlTextNode,
        Self::HtmlRawNode,
        Self::HtmlNode,
        Self::HtmlVoidNode,
        Self::HtmlDoctype,
        Self::HtmlTitleNode,
        Self::HtmlToString,
        // Ipe.Html.Attributes retained primitives (reached from the
        // compiled-source module via `Kernel.kernel "Attr_*"`).
        Self::HtmlAttribute,
        Self::HtmlBoolAttribute,
        Self::HtmlNoAttr,
        // `Html.styleNode` (F7) — a canon `Html` qualifier member (env.rs).
        // Registering it here gives it id=Some so its scheme resolves; without
        // this it would fail closed. A canon qualifier member absent from ALL is
        // minted with id=None and fails closed at the caller.
        Self::HtmlStyleNode,
        // `Html.Unsafe.unsafeScript` — same registration rationale as
        // `HtmlStyleNode` above (id=Some so its scheme resolves).
        Self::HtmlScriptNode,
        // Web
        Self::WebApp,
        Self::WebEmbed,
        Self::WebRoute,
        Self::WebPageLink,
        Self::WebRenderStatic,
        // Terminal
        Self::TerminalAppScreen,
        // Ipe.Web settings-carrying app entry + runtime-config front door
        Self::WebAppWith,
        Self::AppFromEnv,
        Self::AppFromEnvRequired,
        Self::HostBind,
        Self::LogLevelSetting,
        Self::DbUrlSetting,
        Self::ConsoleAdminToken,
        Self::ConsoleIngestToken,
        Self::ConsoleMetricsToken,
        Self::WebCsrf,
        Self::WebSessionTtl,
        Self::WebAuthMaxLifetime,
        Self::WebAuthSlideWindow,
        Self::WebAuthRevocationMode,
        // Config-tag ADT constructors
        Self::HostLoopback,
        Self::HostAllInterfaces,
        Self::HostEnvDriven,
        Self::LevelDebug,
        Self::LevelInfo,
        Self::LevelWarn,
        Self::LevelError,
        Self::WebCsrfStrict,
        Self::WebCsrfInherit,
        // RevocationMode ADT constructors
        Self::WebRevocationOff,
        Self::WebRevocationStore,
        // event-attribute builders
        Self::UiOnClick,
        Self::UiOnFocus,
        Self::UiOnBlur,
        Self::UiOnMouseOver,
        Self::UiOnMouseOut,
        Self::UiOnInput,
        Self::UiOnChange,
        Self::UiOnKeyDown,
        Self::UiOnKeyUp,
        Self::UiOnBool,
        Self::UiOnSubmit,
        Self::UiOnFile,
        // Ipe.Html.Events builders (produce html_attr)
        Self::HtmlOnClick,
        Self::HtmlOnFocus,
        Self::HtmlOnBlur,
        Self::HtmlOnMouseOver,
        Self::HtmlOnMouseOut,
        Self::HtmlOnSubmit,
        Self::HtmlOnInput,
        Self::HtmlOnChange,
        Self::HtmlOnKeyDown,
        Self::HtmlOnKeyUp,
        Self::HtmlOnBool,
        Self::UiSquare,
        Self::UiWidescreen,
        Self::UiCinemascope,
        Self::UiAspectRatio,
        Self::UiAspectRatioWH,
        Self::UiHtmlAttribute,
        Self::UiName,
        Self::UiStyle,
        Self::UiTransitionRaw,
        Self::UiGridTracksRaw,
        Self::UiAnimateRaw,
        Self::UiBreakpoint,
        Self::UiMediaQuery,
        Self::UiMobile,
        Self::UiTablet,
        Self::UiDesktop,
        Self::UiDarkMode,
        Self::UiLightMode,
        Self::UiReducedMotion,
        Self::UiOnPseudo,
        Self::UiHover,
        Self::UiFocus,
        Self::UiFocusVisible,
        Self::UiActive,
        Self::UiDisabled,
        Self::BackgroundHoverColor,
        Self::BackgroundFocusColor,
        Self::BackgroundActiveColor,
        Self::BackgroundDisabledColor,
        Self::BorderSolid,
        Self::BorderDashed,
        Self::BorderDotted,
        Self::BorderHoverColor,
        Self::BorderFocusColor,
        Self::BorderActiveColor,
        Self::BorderHoverWidth,
        Self::BorderHoverRounded,
        Self::FontWeight,
        Self::FontSemiBold,
        Self::FontRegular,
        Self::FontLight,
        Self::FontExtraBold,
        Self::FontBlack,
        Self::FontUnderline,
        Self::FontNoDecoration,
        Self::FontLineThrough,
        Self::FontLetterSpacing,
        Self::FontWordSpacing,
        Self::FontAlignLeft,
        Self::FontAlignRight,
        Self::FontAlignCenter,
        Self::FontCenter,
        Self::FontJustify,
        Self::FontSansSerif,
        Self::FontSerif,
        Self::FontMonospace,
        Self::FontHoverColor,
        Self::FontFocusColor,
        Self::FontActiveColor,
        Self::FontDisabledColor,
        Self::FontHoverSize,
        // ── Effect stdlib modules ────────────────────────────────────────
        Self::TerminalAppLines,
        Self::TeaWorker,
        Self::AuthHashPassword,
        Self::AuthHashPasswordBcrypt,
        Self::AuthVerifyPassword,
        Self::AuthCheckPassword,
        Self::AuthSignToken,
        Self::AuthVerifyToken,
        Self::AuthRegister,
        Self::AuthLogin,
        Self::AuthSetRole,
        Self::AuthSubject,
        Self::AuthClaim,
        Self::AuthHasRole,
        Self::AuthMemberOf,
        // Ipe.Auth.Revocation — runtime revocation store
        Self::AuthRevocationRevokeUser,
        Self::AuthRevocationRevokeSession,
        Self::AuthRevocationRestoreUser,
        Self::AuthRevocationIsRevoked,
        Self::StreamStream,
        Self::StreamEmit,
        Self::StreamFinish,
        Self::StreamWithContentType,
        Self::HttpStreamOpen,
        Self::HttpStreamForEachChunk,
        Self::HttpStreamClose,
        Self::HttpStreamChunks,
        // ── Ipe.Http.Server.WebSocket (12 kernels) ─────────────────────
        Self::WsDefaultCfg,
        Self::WsWithOnConnect,
        Self::WsWithOnMessage,
        Self::WsWithOnClose,
        Self::WsWithOnError,
        Self::WsWithMaxMessageBytes,
        Self::WsWithOriginPatterns,
        Self::WsUpgrade,
        Self::WsSendToClient,
        Self::WsSendBinaryToClient,
        Self::WsBroadcast,
        Self::WsCloseClient,
        // ── Ipe.WebSocket — outbound WebSocket client (7 kernels) ──
        Self::WebSocketConnect,
        Self::WebSocketConnectWith,
        Self::WebSocketSend,
        Self::WebSocketSendBinary,
        Self::WebSocketClose,
        Self::WebSocketCloseWithCode,
        Self::SubSubscribeWebSocket,
        // ── Ipe.Ffi.Js — the raw typed transport across the Ipê↔JS seam ──────
        Self::JsSend,
        Self::JsSubscribe,
        Self::JsRequest,
        Self::JsOpenSession,
        Self::JsSessionFrames,
        Self::JsSendToSession,
        Self::JsCloseSession,
        // ── Ipe.Env — build-time-embedded public config ──────────────
        Self::EnvPublic,
        // ── Ipe.Ui.Region ──────────────────────────────────────────────
        Self::RegionMainContent,
        Self::RegionNavigation,
        Self::RegionFooter,
        Self::RegionAside,
        Self::RegionHeading,
        Self::RegionLabel,
        Self::RegionAnnounce,
        Self::RegionAnnounceUrgently,
        // ── Ui.input + Ui.describe + desc* constructors ───────────────────
        Self::UiDescribe,
        Self::UiDescNone,
        Self::UiDescParagraph,
        Self::UiDescMain,
        Self::UiDescNavigation,
        Self::UiDescContentInfo,
        Self::UiDescComplementary,
        Self::UiDescLivePolite,
        Self::UiDescLiveAssertive,
        Self::UiDescHeading,
        Self::UiDescLabel,
        // ── Ipe.Ui.Input ───────────────────────────────────────────────
        Self::InputLabelAbove,
        Self::InputLabelBelow,
        Self::InputLabelLeft,
        Self::InputLabelRight,
        Self::InputLabelHidden,
        Self::InputPlaceholder,
        Self::InputText,
        Self::InputMultiline,
        Self::InputEmail,
        Self::InputUsername,
        Self::InputSearch,
        Self::InputCurrentPassword,
        Self::InputNewPassword,
        Self::InputCheckbox,
        Self::InputSlider,
        Self::InputOption,
        Self::InputRadio,
        Self::InputRadioRow,
        // ── Ipe.Ui.Lazy ────────────────────────────────────────────────
        Self::LazyLazy,
        Self::LazyLazy2,
        Self::LazyLazy3,
        Self::LazyLazy4,
        Self::LazyLazy5,
        // ── Ipe.Ui.Keyed ──────────────────────────────────────────────────────
        Self::KeyedColumn,
        Self::KeyedRow,
        // ── Ipe.Decimal ───────────────────────────────────────────────────────
        Self::DecZero,
        Self::DecOne,
        Self::DecOneHundred,
        Self::DecFromString,
        Self::DecFromInt,
        Self::DecFromFloat,
        Self::DecFromMinor,
        Self::DecToString,
        Self::DecToStringFixed,
        Self::DecToFloat,
        Self::DecToInt,
        Self::DecToMinor,
        Self::DecAdd,
        Self::DecSub,
        Self::DecMul,
        Self::DecDiv,
        Self::DecMod,
        Self::DecNeg,
        Self::DecAbs,
        Self::DecFloor,
        Self::DecCeil,
        Self::DecRound,
        Self::DecRoundHalfUp,
        Self::DecTruncate,
        Self::DecCompare,
        Self::DecEq,
        Self::DecNeq,
        Self::DecLt,
        Self::DecLte,
        Self::DecGt,
        Self::DecGte,
        Self::DecMin,
        Self::DecMax,
        Self::DecIsZero,
        Self::DecIsPositive,
        Self::DecIsNegative,
        Self::DecPercentOf,
        Self::DecAddPercent,
        Self::DecSubPercent,
        Self::DecFormatWith,
        Self::MoneyMinorUnits,
        Self::MoneySymbol,
        Self::MoneyCurrencyName,
        Self::MoneyIsKnownCurrency,
        Self::MoneyFormat,
        Self::MoneyFormatWithCode,
        Self::MoneyAllocate,
        Self::MoneySetRate,
        Self::MoneyGetRate,
        Self::MoneyHasRate,
        Self::MoneyClearRates,
        Self::SqlColumn,
        Self::SqlUnsafeFragment,
        Self::SqlParam,
        Self::SqlInt,
        Self::SqlString,
        Self::SqlFloat,
        Self::SqlBool,
        Self::SqlEq,
        Self::SqlNe,
        Self::SqlGt,
        Self::SqlLt,
        Self::SqlGte,
        Self::SqlLte,
        Self::SqlAnd,
        Self::SqlOr,
        Self::SqlNot,
        Self::SqlIsNull,
        Self::SqlIsNotNull,
        Self::SqlInList,
        Self::SqlLike,
        Self::SqlStartsWith,
        Self::SqlExists,
        Self::SqlMaskedColumn,
        Self::DbFindWhere,
        Self::DbFindWhereMasked,
        Self::DbFindJoin,
        Self::DbFindProjection,
        Self::DbFindJoinOrdered,
        Self::DbFindProjectionOrdered,
        Self::DbDeleteWhere,
        Self::DbUpdateWhere,
        Self::DbUpsertFields,
        Self::DbInsertFieldsChecked,
        Self::DbUpdateWhereChecked,
        Self::SecretFromString,
        Self::SecretReveal,
        Self::SecretUse,
        Self::SecretRedacted,
        // ── Ipe.Regex ────────────────────────────────────────────
        Self::RegexCompile,
        Self::RegexMatch,
        Self::RegexFind,
        Self::RegexFindAll,
        Self::RegexReplace,
        Self::RegexSplit,
        // ── Ipe.Path ─────────────────────────────────────────────
        Self::PathFromString,
        Self::PathToString,
        Self::PathBase,
        Self::PathDir,
        Self::PathExt,
        Self::PathIsAbsolute,
        Self::PathUnder,
        Self::PathAbsolute,
        // ── Ipe.Trace ─────────────────────────────────────────────────
        Self::TraceSpan,
        Self::TraceEvent,
        Self::TraceAttr,
        // ── Ipe.Compression ───────────────────────────────────────────
        Self::CompressionGzip,
        Self::CompressionGunzip,
        Self::CompressionZstdCompress,
        Self::CompressionZstdDecompress,
        // ── Ipe.Csv ───────────────────────────────────────────────────
        Self::CsvParse,
        Self::CsvParseWithDelimiter,
        Self::CsvEncode,
        Self::CsvEncodeWithDelimiter,
        Self::CsvEncodeRaw,
        Self::CsvEncodeRawWithDelimiter,
        Self::CsvParseStreamFromFile,
        // ── Ipe.Cache ─────────────────────────────────────────────────
        Self::CacheNewRaw,
        Self::CacheGet,
        Self::CachePut,
        Self::CacheRemove,
        Self::CacheClear,
        Self::CacheSize,
        Self::CacheStats,
        Self::CacheDestroyRaw,
        Self::ConfigDecodeToml,
        Self::ConfigDecodeYaml,
        Self::ConfigDecodeJson,
        Self::ConfigLoadFromFile,
        // ── Ipe.Email ─────────────────────────────────────────────────
        Self::EmailSend,
        // ── Ipe.Crypto typed-key newtypes ─────────────────────────────
        Self::CryptoKeyFromString,
        Self::CryptoKeyFromBytes,
        Self::CryptoMacToHex,
        Self::CryptoMacToBytes,
        Self::CryptoDigestToBytes,
        Self::CryptoDigestToHex,
        Self::CryptoMacFromHex,
        Self::CryptoAadFromBytes,
        Self::CryptoCiphertextFromBytes,
        Self::CryptoCiphertextToBytes,
        Self::CryptoHmacSha256WithKey,
        Self::CryptoHmacSha512WithKey,
        Self::CryptoHmacSha1,
        Self::CryptoVerifyHmacSha256,
        // ── Ipe.Email.EmailAddress ─────────────────────────────────────
        Self::EmailAddressParse,
        Self::EmailAddressToString,
        // ── Ipe.Url ────────────────────────────────────────────────────
        Self::UrlFromString,
        Self::UrlToString,
        Self::UrlScheme,
        Self::UrlHost,
        Self::UrlPort,
        Self::UrlPath,
        Self::UrlQuery,
        Self::UrlFragment,
        Self::UrlSchemeShown,
        Self::UrlBuildQuery,
        Self::UrlRelativeParse,
        Self::UrlRelativePath,
        Self::UrlRelativeQuery,
        Self::UrlRelativeFragment,
        Self::UrlRelativeToString,
        // ── Ipe.Locale ─────────────────────────────────────────────────
        Self::LocaleFromTag,
        Self::LocaleToTag,
        Self::StringToUpperIn,
        Self::StringToLowerIn,
        // ── Ipe.Remote ─────────────────────────────────────────────────
        Self::RemoteAuth,
        Self::RemotePublic,
        Self::RemoteAuthed,
        Self::RemoteSignIn,
        Self::RemoteSignOut,
        Self::RemoteCall,
    ];

    /// The kernel variants deliberately absent from [`Self::ALL`], each with
    /// the reason it is not a wired row.
    ///
    /// `ALL` is the canonical *wired* slice — the variants that carry a kernel
    /// id and whose scheme arm is consulted. Two `Task` aliases are intentionally
    /// not wired:
    ///
    /// - [`Self::TaskRun`] and [`Self::TaskPerform`] are the auto-run entry
    ///   aliases (both emit `task_run`, arity 1, class `Pure`, no capability, no
    ///   runtime module). They are lowered and emitted through a dedicated
    ///   whole-function-body path, not through `ALL`-driven kernel-id dispatch,
    ///   so wiring them into `ALL` would assign them ids and pull them into
    ///   every `ALL`-iterating consumer for no benefit. They are excluded here
    ///   explicitly rather than silently missing.
    ///
    /// [`covers_every_variant_exactly_once`] fails the build if
    /// the count of wired + excluded variants ever disagrees with the
    /// compiler-maintained [`Self::COUNT`] — so a newly added variant forgotten
    /// in both `ALL` and this list cannot slip through.
    const UNWIRED: &[Self] = &[Self::TaskRun, Self::TaskPerform];

    // ── Classification predicates (moved from ipe_ir::KernelFn) ─────────────
    // These are the single authoritative classification lists.  `ipe_ir`
    // re-exports them through the `type KernelFn = StdlibKernel` alias.

    /// `true` when this variant's kernel `class` is [`KernelClass::Db`] — the
    /// `Db` / `Db.Decode` / `Db.Sql` subsystem.
    ///
    /// Derived from the [`Self::decl`] class column (const, so this predicate
    /// stays const) rather than hand-mirroring the variant set. This predicate
    /// is the SOLE selector for the `db` runtime module/feature (`ipe_lower`
    /// sets `uses_db` from it), so a Db-class kernel a hand list forgot would
    /// emit an `ipe`-accepted crate that fails at `cargo` time (E0425/E0433).
    /// Reading the class makes that drift unrepresentable, not merely
    /// test-detectable.
    #[must_use]
    pub const fn is_db(self) -> bool {
        matches!(self.decl().class, KernelClass::Db)
    }

    /// The whole kernel row as one [`KernelDef`] descriptor — the authoritative
    /// source for the co-located per-kernel facts.
    ///
    /// The identity, capability, serves, runtime-module, and adapted-slots
    /// facts come from the single [`Self::row`] match; the scheme is carried
    /// as a [`SchemeKey`] pointing back at this variant. [`Self::decl`]
    /// projects this row back down to the identity subset, so the row and
    /// its projection can never disagree — that binding is what the
    /// coherence and emit-symbol-defined invariant tests gate.
    #[must_use]
    pub const fn def(self) -> KernelDef {
        let row = self.row();
        KernelDef {
            qualifier: row.qualifier,
            name: row.name,
            arity: row.arity,
            class: row.class,
            runtime_fn: row.runtime_fn,
            arg_order: row.arg_order,
            capability: row.capability,
            serves: row.serves,
            runtime_module: row.runtime_module,
            adapted_slots: row.adapted_slots,
            scheme: SchemeKey(self),
            shape: row.scheme.shape(),
        }
    }

    /// The user-facing qualified source name for this kernel, suitable for
    /// diagnostics and IR pretty-printing.
    ///
    /// For almost every kernel this is `"{qualifier}.{name}"` derived from
    /// [`Self::def`]. The handful of exceptions are kernels whose display path
    /// differs from the canon-resolution qualifier — principally internal
    /// kernels and those relocated into an `Unsafe` sub-module after their
    /// canon entry was registered.
    #[must_use]
    pub fn source_display_name(self) -> String {
        let d = self.def();
        match self {
            // Internal helper — surfaces as `Result.Ok` in diagnostics.
            Self::ResultOkDefault => "Result.Ok".to_owned(),
            // Internal helper — surfaces as the interpolation syntax itself.
            Self::Interpolate => "{{…}} interpolation".to_owned(),
            // Kernels relocated into `Ipe.Db.Unsafe` after the canon qualifier
            // `"Db"` was registered; the display path includes the sub-module.
            Self::DbExecRaw => "Db.Unsafe.unsafeExecRaw".to_owned(),
            Self::DbQuery => "Db.Unsafe.unsafeQuery".to_owned(),
            Self::DbGetString => "Db.Unsafe.unsafeGetString".to_owned(),
            Self::DbGetInt => "Db.Unsafe.unsafeGetInt".to_owned(),
            Self::DbGetBool => "Db.Unsafe.unsafeGetBool".to_owned(),
            Self::DbGetField => "Db.Unsafe.unsafeGetField".to_owned(),
            // `Sql.unsafeFragment` surfaces under `Ipe.Db.Unsafe`.
            Self::SqlUnsafeFragment => "Db.Unsafe.unsafeFragment".to_owned(),
            // Relocated into `Ipe.Html.Unsafe` after canon registration.
            Self::HtmlScriptNode => "Html.Unsafe.unsafeScript".to_owned(),
            // The `Cache.*` kernels are bound to the `*Raw` source functions
            // (`Kernel.kernel "cache_get"` in `Cache.getRaw`); `def().name` is the
            // pure Ipê wrapper (`get`), so the display name is spelled out to
            // name the kernel node, not its wrapper.
            Self::CacheGet => "Cache.getRaw".to_owned(),
            Self::CachePut => "Cache.putRaw".to_owned(),
            Self::CacheRemove => "Cache.removeRaw".to_owned(),
            Self::CacheClear => "Cache.clearRaw".to_owned(),
            Self::CacheSize => "Cache.sizeRaw".to_owned(),
            Self::CacheStats => "Cache.statsRaw".to_owned(),
            Self::CacheDestroyRaw => "Cache.destroyRaw".to_owned(),
            // Default: derive from the canonical qualifier + name.
            _ => format!("{}.{}", d.qualifier, d.name),
        }
    }

    /// This kernel's scheme status, read from its row.
    #[must_use]
    pub const fn scheme_status(self) -> SchemeStatus {
        self.row().scheme
    }

    /// The structural [`TyShape`] encoding of this kernel's HM type scheme.
    ///
    /// A projection of the row's scheme column, which `ipe_types` interprets
    /// into the concrete `Ty`. `Some` for a [`SchemeStatus::Schemed`] row; `None`
    /// for an [`SchemeStatus::Unbacked`] row,
    /// whose caller fails closed rather than type-checks. A shape may be **monomorphic** (an arrow spine over the
    /// primitive built-ins) or **rank-1 polymorphic** (over [`TyShape::Var`]
    /// applied to the `List` / `Maybe` / `Dict` / `Set` and every opaque
    /// [`BuiltinTag`] constructor, tuples, records, and open rows). [`TyShape`]'s
    /// vocabulary carries a [`TyShape::Tuple`] node, a [`TyShape::Record`] node,
    /// and a [`RowTailShape::Open`] open-tail marker, so tuple-, record-, and
    /// open-row-shaped schemes are all expressible.
    ///
    /// A `comparable` / `number`-obligated member (`sort`/`sortBy`, `sum`,
    /// `product`, `maximum`, `minimum`, `min`/`max`, `clamp`, the `Store`
    /// arithmetic operators) carries its BASE (unbounded) shape here; the bound
    /// is minted in `constrain_var_kernel`, which takes the base scheme by
    /// direct-build or by tying the base's var to a bounded super-var.
    #[must_use]
    pub const fn scheme_shape(self) -> Option<&'static TyShape> {
        self.row().scheme.shape()
    }

    /// Canonical identity + emit metadata for this kernel variant — a projection
    /// of [`Self::row`] onto the qualifier / name / arity / class / emit subset.
    ///
    /// The returned [`StdlibDecl`] is `'static` and `Copy` — safe to embed in
    /// `const` contexts. [`Self::def`] reads the same row, so the two can never
    /// disagree; reading the row directly keeps the scheme axis out of every
    /// identity lookup.
    #[must_use]
    pub const fn decl(self) -> StdlibDecl {
        let row = self.row();
        StdlibDecl {
            qualifier: row.qualifier,
            name: row.name,
            arity: row.arity,
            class: row.class,
            emit: row.runtime_fn,
            arg_order: row.arg_order,
        }
    }

    /// The complete set of accessor-typed `Store.*` query leaves and column-spec
    /// builders whose emit symbols (`store_eq_col`, `store_serial`, …) are
    /// never-defined PLACEHOLDERS — the real work is done by the lowering
    /// accessor-intercept, which rewrites the SATURATED call inline (the `.field`
    /// accessor becomes the validated column) before the backend ever names the
    /// symbol.
    ///
    /// This is the single authoritative source (SSOT) for this set. Every site
    /// that needs to enumerate or test membership derives from this constant:
    ///
    /// * [`Self::is_accessor_intercept_placeholder`] — the membership predicate
    ///   (used by the point-free SEAL gate, IPE-L0146).
    /// * `ipe_lower`'s dispatch arms — enumerate by kernel family; each arm must
    ///   cover exactly the variants listed here (enforced by the
    ///   `accessor_intercept_dispatch_covers_ssot` test in `ipe_lower`).
    /// * `ipe-runtime-rust`'s `every_kernel_name_resolves` test — derives the
    ///   `store_*` dead-symbol allowlist from this constant at test time instead
    ///   of maintaining a parallel string list.
    pub const ACCESSOR_INTERCEPT_PLACEHOLDERS: &[Self] = &[
        // ── Join constructor — arity-4 (storeA, accA, storeB, accB) ──────────
        Self::StoreJoin,
        // ── Projection constructor — arity-2 (select lambda + joined) ────────
        Self::StoreSelect,
        // ── Literal projection element — arity-1 (value) ─────────────────────
        Self::StoreLiteral,
        // ── Unary text projection operators — arity-1 (inner column expr) ─────
        Self::StoreUpper,
        Self::StoreLower,
        // ── Binary coalesce projection operator — arity-2 (left + right) ─────
        Self::StoreCoalesce,
        // ── Binary arithmetic projection operators — arity-2 (left + right) ──
        Self::StoreAdd,
        Self::StoreSub,
        Self::StoreMul,
        // ── Query leaves — arity-2 (accessor + store) ────────────────────────
        Self::StoreEqCol,
        Self::StoreEqBy,
        Self::StoreNeqCol,
        Self::StoreNeqBy,
        Self::StoreGtCol,
        Self::StoreGtBy,
        Self::StoreGteCol,
        Self::StoreGteBy,
        Self::StoreLtCol,
        Self::StoreLtBy,
        Self::StoreLteCol,
        Self::StoreLteBy,
        Self::StoreLike,
        Self::StoreStartsWith,
        Self::StoreIsNull,
        Self::StoreNotNull,
        Self::StoreInListCol,
        Self::StoreInListBy,
        // ── Column-spec builders — arity-2 (accessor + store) ────────────────
        Self::StorePrimaryKey,
        Self::StoreSerial,
        Self::StoreUnique,
        Self::StoreDefaultNow,
        Self::StoreTouchOnUpdate,
        // ── Column-spec builders — arity-3 (accessor + value + store) ────────
        Self::StoreDefaultText,
        Self::StoreDefaultInt,
        // ── Composite primary keys — one accessor per key column + store ─────
        Self::StoreCompositePrimaryKey2,
        Self::StoreCompositePrimaryKey3,
        // ── Row-security policy builders — arity-1 (accessor only) ───────────
        Self::StoreOwnerColumn,
        Self::StoreImmutable,
        // ── Column-masking policy refinement — arity-3 (accessor + Pred + Policy) ─
        Self::StoreMask,
        // ── Correlated-subquery row-security — arity-2 ───────────────────────
        // `correlate` (two accessors) and `existsIn` (Secured + a two-binder
        // lambda) are both walked structurally at lowering, never emitted as a
        // runtime call.
        Self::StoreCorrelate,
        Self::StoreExistsIn,
        // ── orderBy modifiers — arity-3 (accessor + Order + Joined) ──────────
        Self::StoreOrderByLeft,
        Self::StoreOrderByRight,
    ];

    /// Returns `true` when this kernel is an accessor-intercept placeholder —
    /// one of the `Store.*` query leaves or column-spec builders listed in
    /// [`Self::ACCESSOR_INTERCEPT_PLACEHOLDERS`].
    ///
    /// These kernels have no runtime function. They are sound ONLY under direct
    /// full application, where the intercept fires. A point-free / partial
    /// application routes through eta-expansion, which would emit the raw
    /// placeholder call — accepted by the frontend but a `cargo` E0425. The
    /// lowerer uses this predicate to fail such a program closed with a typed
    /// diagnostic instead of emitting broken Rust.
    #[must_use]
    pub fn is_accessor_intercept_placeholder(self) -> bool {
        Self::ACCESSOR_INTERCEPT_PLACEHOLDERS.contains(&self)
    }

    /// The `Ipe.Remote` kernels: the client/server split's endpoint
    /// constructors and the client's call.
    ///
    /// The single source of truth for this set. None of them has a runtime fn:
    /// each is unschemed, so every reference is refused at `ipe` time
    /// (IPE-L0108) and no emitted program names its symbol. The runtime's
    /// `every_kernel_name_resolves` test derives its dead-symbol allowlist from
    /// this constant.
    pub const REMOTE_INTERCEPTED: [Self; 6] = [
        Self::RemoteAuth,
        Self::RemotePublic,
        Self::RemoteAuthed,
        Self::RemoteSignIn,
        Self::RemoteSignOut,
        Self::RemoteCall,
    ];

    /// Every `Ipe.Remote` kernel paired with its role, in
    /// [`Self::REMOTE_INTERCEPTED`] order.
    ///
    /// The single source of truth for what each `Remote` kernel is. The
    /// build-time tripwire [`remote_roles_cover_remote_kernels`] fails the build
    /// when a kernel qualified `Remote` has no row, so a new one never falls
    /// through to a default role.
    pub const REMOTE_ROLES: [(Self, RemoteRole); 6] = [
        (Self::RemoteAuth, RemoteRole::Key),
        (
            Self::RemotePublic,
            RemoteRole::Endpoint(EndpointKind::Public),
        ),
        (
            Self::RemoteAuthed,
            RemoteRole::Endpoint(EndpointKind::Authed),
        ),
        (
            Self::RemoteSignIn,
            RemoteRole::Endpoint(EndpointKind::SignIn),
        ),
        (
            Self::RemoteSignOut,
            RemoteRole::Endpoint(EndpointKind::SignOut),
        ),
        (Self::RemoteCall, RemoteRole::Call),
    ];

    /// The role of an `Ipe.Remote` kernel, or `None` for every kernel outside
    /// `Ipe.Remote`. Read from [`Self::REMOTE_ROLES`].
    #[must_use]
    pub const fn remote_role(self) -> Option<RemoteRole> {
        let mut rest = Self::REMOTE_ROLES.as_slice();
        while let Some(((kernel, role), tail)) = rest.split_first() {
            if *kernel as usize == self as usize {
                return Some(*role);
            }
            rest = tail;
        }
        None
    }

    /// The endpoint kind an `Ipe.Remote` endpoint constructor builds, or `None`
    /// for every other kernel (`Remote.auth` builds a signing key and
    /// `Remote.call` calls an endpoint; neither builds one).
    #[must_use]
    pub const fn endpoint_kind(self) -> Option<EndpointKind> {
        match self.remote_role() {
            Some(RemoteRole::Endpoint(kind)) => Some(kind),
            Some(RemoteRole::Key | RemoteRole::Call) | None => None,
        }
    }

    /// Every `Setting` kernel, paired with what it means on a split program's
    /// server.
    ///
    /// The split server reuses `Web.appWith`'s settings; a setting with no
    /// meaning there is refused. Every setting kernel listed today configures
    /// the server process (its bind, log, database, console tokens, or the web
    /// session and CSRF policy), so each applies. The build-time tripwire
    /// [`split_settings_cover_setting_kernels`] fails the build when a kernel
    /// whose scheme yields a `Setting` has no row here, or a row names a kernel
    /// that yields none.
    pub const SPLIT_SERVER_SETTINGS: [(Self, SplitSetting); 11] = [
        (Self::HostBind, SplitSetting::Applies),
        (Self::LogLevelSetting, SplitSetting::Applies),
        (Self::DbUrlSetting, SplitSetting::Applies),
        (Self::ConsoleAdminToken, SplitSetting::Applies),
        (Self::ConsoleIngestToken, SplitSetting::Applies),
        (Self::ConsoleMetricsToken, SplitSetting::Applies),
        (Self::WebCsrf, SplitSetting::Applies),
        (Self::WebSessionTtl, SplitSetting::Applies),
        (Self::WebAuthMaxLifetime, SplitSetting::Applies),
        (Self::WebAuthSlideWindow, SplitSetting::Applies),
        (Self::WebAuthRevocationMode, SplitSetting::Applies),
    ];

    /// What this `Setting` kernel means on a split program's server, or `None`
    /// when the kernel builds no `Setting`.
    ///
    /// Read from [`Self::SPLIT_SERVER_SETTINGS`], whose coverage of every
    /// setting kernel is a build-time assertion, so no setting kernel falls
    /// through to a default.
    #[must_use]
    pub const fn split_server_setting(self) -> Option<SplitSetting> {
        let mut rest = Self::SPLIT_SERVER_SETTINGS.as_slice();
        while let Some(((kernel, setting), tail)) = rest.split_first() {
            if *kernel as usize == self as usize {
                return Some(*setting);
            }
            rest = tail;
        }
        None
    }

    /// The argument positions whose value this kernel moves into a `Send + Sync` box.
    ///
    /// The single source of truth for the capture-`Sync` obligation: the
    /// kernel's emitted Rust moves each listed argument into a thread-shared
    /// carrier (`Box<dyn Fn() -> A + Send + Sync>` / an `Arc<dyn Fn + Send +
    /// Sync>` handler), so every type variable that reaches the argument's
    /// instantiated type bare must itself be `Send + Sync`. The lowerer reads the
    /// argument type off the call site's solved kernel instantiation, so the
    /// obligation holds wherever the kernel is referenced — tail or not, bound to
    /// a parameter or to any local.
    ///
    /// * `succeed` (`Json.Decode` / `Config` / `Db.Decode`) — arg 0, the value
    ///   `decode_succeed`'s factory captures.
    /// * the optional-field decoders (`JsonDecP.optional` /
    ///   `Db.Decode.optional`) — arg 2, the captured default.
    /// * `onSubmit` (`Ui` / `Event`) — arg 0, a fixed message value dispatched
    ///   from a thread-shared handler (a function-typed handler never reaches a
    ///   type variable bare, so the decoder form obliges nothing).
    #[must_use]
    pub const fn sync_captured_args(self) -> &'static [usize] {
        match self {
            Self::JsonDecSucceed | Self::DbDecSucceed | Self::UiOnSubmit | Self::HtmlOnSubmit => {
                &[0]
            }
            Self::JsonDecPOptional | Self::DbDecOptional => &[2],
            _ => &[],
        }
    }

    /// Whether a wasm-visible runtime function of this kernel bounds a value generic `Send`.
    ///
    /// The lowerer then records an `EffectDemand` for every scheme variable's
    /// instance that holds an effect carrier, which a wasm32 build refuses.
    /// `tests/kernel_row/runtime_bounds.rs` fails while this disagrees with
    /// the runtime's signatures.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one flat pattern list, one line per kernel
    pub const fn sends_instances(self) -> bool {
        matches!(
            self,
            Self::TaskSucceed
                | Self::AuthSignToken
                | Self::AuthVerifyToken
                | Self::AuthHashPassword
                | Self::AuthHashPasswordBcrypt
                | Self::RateLimitAllow
                | Self::MoneySetRate
                | Self::MoneyGetRate
                | Self::MoneyHasRate
                | Self::MoneyClearRates
                | Self::LogInfo
                | Self::LogDebug
                | Self::LogWarn
                | Self::LogError
                | Self::LogInfoWith
                | Self::LogDebugWith
                | Self::LogWarnWith
                | Self::LogErrorWith
                | Self::JsonDecField
                | Self::JsonDecAt
                | Self::JsonDecIndex
                | Self::JsonDecList
                | Self::JsonDecNullable
                | Self::JsonDecMap
                | Self::JsonDecAndThen
                | Self::JsonDecSucceed
                | Self::JsonDecFail
                | Self::JsonDecOneOf
                | Self::JsonDecMap2
                | Self::JsonDecMap3
                | Self::JsonDecMap4
                | Self::JsonDecMap5
                | Self::JsonDecMap6
                | Self::JsonDecMap7
                | Self::JsonDecMap8
                | Self::JsonDecKeyValuePairs
                | Self::JsonDecMaybe
                | Self::JsonDecDict
                | Self::JsonDecPOptional
                | Self::UuidV4
                | Self::UuidV7
                | Self::TaskFail
                | Self::TaskMap
                | Self::TaskMap2
                | Self::TaskMap3
                | Self::TaskMap4
                | Self::TaskMap5
                | Self::TaskAndThen
                | Self::TaskMapError
                | Self::TaskOnError
                | Self::TaskFromResult
                | Self::TaskAndThenResult
                | Self::TaskSequence
                | Self::TaskParallel
                | Self::TaskLazy
                | Self::TaskLoop
                | Self::IoReadLine
                | Self::IoReadSecret
                | Self::IoWriteStdout
                | Self::IoWriteStderr
                | Self::IoPrintln
                | Self::IoEprintln
                | Self::TimeNow
                | Self::TimeSleep
                | Self::TimeUnixMillis
                | Self::SystemArgs
                | Self::SystemGetenv
                | Self::SystemGetenvOr
                | Self::SystemGetArg
                | Self::SystemGetenvInt
                | Self::SystemGetenvBool
                | Self::SystemSetenv
                | Self::SystemUnsetenv
                | Self::SystemCwd
                | Self::SystemLoadEnv
                | Self::RandomInt
                | Self::RandomFloat
                | Self::RandomChoice
                | Self::RandomChoiceMaybe
                | Self::RandomShuffle
                | Self::RandomWeighted
                | Self::FileReadFile
                | Self::FileWriteFile
                | Self::FileExists
                | Self::FileRemove
                | Self::FileMkdirAll
                | Self::FileReadFileLimit
                | Self::FileReadBytes
                | Self::FileReadBytesBeneath
                | Self::FileWriteBytes
                | Self::FileAppendBytes
                | Self::FileAppend
                | Self::FileReadDir
                | Self::FileIsDir
                | Self::FileTempFile
                | Self::FileTempDir
                | Self::FileCopy
                | Self::FileRename
                | Self::FileDelete
                | Self::FileWalk
                | Self::FileWalkMatching
                | Self::ProcessRun
                | Self::ProcessRunWith
                | Self::ProcessRunInPty
                | Self::DbConnect
                | Self::DbOpen
                | Self::DbClose
                | Self::DbConnOpen
                | Self::DbConnClose
                | Self::DbConnUnsafeExecRawOn
                | Self::DbConnFindWhere
                | Self::DbConnQueryDecode
                | Self::DbConnGetById
                | Self::DbExecRaw
                | Self::DbExec
                | Self::DbQuery
                | Self::DbQueryDecode
                | Self::DbInsertRow
                | Self::DbGetById
                | Self::DbUpdateById
                | Self::DbDeleteById
                | Self::DbFindOneByField
                | Self::DbFindManyByField
                | Self::DbFindByConditions
                | Self::DbInsertFields
                | Self::DbUpdateFields
                | Self::DbInsertFieldsReturning
                | Self::DbWithTransaction
                | Self::DbMigrate
                | Self::DbDecNullable
                | Self::DbDecMap
                | Self::DbDecAndThen
                | Self::DbDecSucceed
                | Self::DbDecFail
                | Self::DbDecMap2
                | Self::DbDecMap3
                | Self::DbDecMap4
                | Self::DbDecRequired
                | Self::DbDecOptional
                | Self::CmdPublish
                | Self::CmdPublishNoEcho
                | Self::SubSubscribeTopic
                | Self::PubSubPublish
                | Self::PubSubPublishNoEcho
                | Self::ServerListen
                | Self::MiddlewareWithCors
                | Self::MiddlewareWithLogging
                | Self::MiddlewareWithBasicAuth
                | Self::MiddlewareWithRateLimit
                | Self::MiddlewareWithCsrf
                | Self::WebApp
                | Self::WebEmbed
                | Self::WebRenderStatic
                | Self::TerminalAppScreen
                | Self::AuthRegister
                | Self::AuthLogin
                | Self::AuthSetRole
                | Self::AuthRevocationRevokeUser
                | Self::AuthRevocationRevokeSession
                | Self::AuthRevocationRestoreUser
                | Self::AuthRevocationIsRevoked
                | Self::StreamStream
                | Self::StreamEmit
                | Self::StreamFinish
                | Self::StreamWithContentType
                | Self::HttpStreamOpen
                | Self::HttpStreamForEachChunk
                | Self::HttpStreamClose
                | Self::HttpStreamChunks
                | Self::WsDefaultCfg
                | Self::WsWithOnConnect
                | Self::WsWithOnMessage
                | Self::WsWithOnClose
                | Self::WsWithOnError
                | Self::WsWithMaxMessageBytes
                | Self::WsWithOriginPatterns
                | Self::WsUpgrade
                | Self::WsSendToClient
                | Self::WsSendBinaryToClient
                | Self::WsBroadcast
                | Self::WsCloseClient
                | Self::JsSend
                | Self::JsSendToSession
                | Self::InputCheckbox
                | Self::InputRadio
                | Self::InputRadioRow
                | Self::DbFindWhere
                | Self::DbFindWhereMasked
                | Self::DbFindJoin
                | Self::DbFindProjection
                | Self::DbFindJoinOrdered
                | Self::DbFindProjectionOrdered
                | Self::DbDeleteWhere
                | Self::DbUpdateWhere
                | Self::DbUpsertFields
                | Self::DbInsertFieldsChecked
                | Self::DbUpdateWhereChecked
                | Self::PathAbsolute
                | Self::TraceSpan
                | Self::TraceEvent
                | Self::TraceAttr
                | Self::CompressionGzip
                | Self::CompressionGunzip
                | Self::CompressionZstdCompress
                | Self::CompressionZstdDecompress
                | Self::CsvParseStreamFromFile
                | Self::CacheNewRaw
                | Self::CacheGet
                | Self::CachePut
                | Self::CacheRemove
                | Self::CacheClear
                | Self::CacheSize
                | Self::CacheStats
                | Self::CacheDestroyRaw
                | Self::ConfigLoadFromFile
                | Self::EmailSend
        )
    }

    /// The bounds this kernel's runtime function puts on each scheme variable ([`TyShape::Var`] index).
    ///
    /// The demand side of the callee-bound check: at every reference the
    /// lowerer reads each listed variable's instance off the solved kernel
    /// type and proves the bounds of its row there, and a generic reaching a
    /// `SYNC` instance bare becomes `Send + Sync`. A variable the runtime
    /// bounds by none of [`RuntimeBounds::ALL`] has no row. A `Sync` bound on
    /// a value an argument exposes bare (the optional decoders' default) is
    /// recorded once, by [`Self::sync_captured_args`], not here.
    ///
    /// The table mirrors the runtime's signatures: `tests/kernel_row/runtime_bounds.rs`
    /// parses every runtime `pub fn` and fails while a bound is missing here
    /// or listed here without a runtime generic carrying it. Every row names a
    /// variable [`Self::scheme_shape`] reaches and appears once; the build
    /// asserts both ([`runtime_bound_vars_are_aligned`],
    /// [`runtime_bound_vars_are_distinct`]).
    #[must_use]
    pub const fn runtime_bounds(self) -> &'static [(u8, RuntimeBounds)] {
        const C: RuntimeBounds = RuntimeBounds::CLONE;
        const EQ: RuntimeBounds = RuntimeBounds::PARTIAL_EQ;
        const CLONE_EQ_SYNC: RuntimeBounds = RuntimeBounds::CLONE_EQ.with(RuntimeBounds::SYNC);
        match self {
            Self::ListFilter
            | Self::ListFind
            | Self::ListPartition
            | Self::ListIntersperse
            | Self::ListRepeat
            | Self::ListSortBy
            | Self::ListSortWith
            | Self::SetFilter
            | Self::SetPartition
            | Self::RandomChoiceMaybe
            | Self::RandomSeededChoice
            | Self::RandomShuffle
            | Self::RandomWeighted
            | Self::PubSubPublish
            | Self::PubSubPublishNoEcho
            | Self::CliUiLine
            | Self::CliUiLines
            | Self::KeyedColumn
            | Self::KeyedRow
            | Self::InputCurrentPassword
            | Self::InputEmail
            | Self::InputMultiline
            | Self::InputNewPassword
            | Self::InputSearch
            | Self::InputSlider
            | Self::InputText
            | Self::InputUsername
            | Self::UiAbove
            | Self::UiBehind
            | Self::UiBelow
            | Self::UiBreakpoint
            | Self::UiButton
            | Self::UiHtml
            | Self::UiImage
            | Self::UiInFront
            | Self::UiLayout
            | Self::UiLink
            | Self::WebPageLink
            | Self::UiMediaQuery
            | Self::UiOnLeft
            | Self::UiOnPseudo
            | Self::UiOnRight
            | Self::UiCellsColumn
            | Self::UiCellsEl
            | Self::UiCellsRow
            | Self::JsonDecPOptional
            | Self::DbDecOptional => &[(0, C)],
            Self::ListMember | Self::CachePut | Self::CacheRemove => &[(0, EQ)],
            Self::ListUnique => &[(0, RuntimeBounds::CLONE_EQ)],
            Self::CacheGet => &[(0, EQ), (1, C)],
            Self::DictFilter
            | Self::DictMap
            | Self::DictPartition
            | Self::DictUnion
            | Self::TerminalAppScreen => &[(0, C), (1, C)],
            Self::DictGet
            | Self::DictToList
            | Self::DictValues
            | Self::CmdPublish
            | Self::CmdPublishNoEcho
            | Self::SubSubscribeTopic => &[(1, C)],
            Self::InputCheckbox | Self::InputRadio | Self::InputRadioRow => {
                &[(0, RuntimeBounds::CLONE_SYNC)]
            }
            Self::WebApp | Self::WebEmbed => &[(0, CLONE_EQ_SYNC), (1, RuntimeBounds::CLONE_SYNC)],
            // Every other kernel's runtime function puts no row bound on a
            // scheme variable, or the kernel has no runtime function; the scan
            // in `tests/kernel_row/runtime_bounds.rs` pins every kernel, so a new
            // bound cannot fall through this arm unseen.
            _ => &[],
        }
    }

    /// The scheme variables returned by callbacks this kernel applies at a fixed arity.
    ///
    /// Each carries the higher-order-kernel callback-result obligation: every
    /// runtime kernel takes an exact-arity closure while the IR flattens a
    /// curried Ipê function into one multi-parameter function, so a callback
    /// whose final result is itself an arrow has no sound lowering. Derived
    /// from the scheme by [`callback_result_vars`] for every schemed kernel,
    /// whatever its class or result, so no kernel is covered by a list to keep
    /// in sync. Empty only for an unschemed kernel, which has no shape to
    /// classify. The duty is judged on the solved result: a function fails,
    /// a variable still generic passes.
    #[must_use]
    pub const fn hof_result_vars(self) -> CallbackResults {
        let Some(shape) = self.scheme_shape() else {
            return CallbackResults::EMPTY;
        };
        callback_result_vars(shape, self.decl().arity)
    }

    /// The argument position whose callback returns the scheme variable `var`.
    ///
    /// The first of this kernel's arguments [`Self::hof_result_vars`] finds
    /// `var` in; `None` when no callback argument returns it.
    #[must_use]
    pub const fn callback_arg_of(self, var: u8) -> Option<u8> {
        let Some(shape) = self.scheme_shape() else {
            return None;
        };
        let mut arg = 0;
        while arg < self.decl().arity {
            if callback_result_vars(shape, arg + 1).contains(var) {
                return Some(arg);
            }
            arg += 1;
        }
        None
    }

    /// The conditionally-vendored runtime module this kernel's emitted symbol
    /// needs, when that module is NOT already pulled in by the kernel's emit
    /// [`KernelClass`]. `None` for the common case (symbol lives in the module
    /// the class declares, or in the always-present base set).
    ///
    /// A projection of [`Self::row`] onto its `runtime_module` column,
    /// mirroring [`Self::capability`]'s projection. This closes the module-set
    /// SEAL breach class: a kernel whose `rust_name` resolves to a
    /// feature-module the class does not declare MUST report that module here
    /// so the lowerer sets the matching `uses_*` flag. Keep this in lockstep
    /// with the emit table (`decl().emit`) — the `runtime_module_closure`
    /// backend test asserts every emitted crate is module-closed for every
    /// reachable flag combination, so a missing entry fails at `ipe` build time,
    /// never as a downstream `cargo` E0425/E0412.
    #[must_use]
    pub const fn required_runtime_module(self) -> Option<RuntimeModule> {
        self.row().runtime_module
    }

    /// This kernel's declared security capability, or `None` when it is pure —
    /// the fact capability inference reads to decide what a program using the
    /// kernel discloses.
    ///
    /// A projection of [`Self::row`] onto its `capability` column, mirroring
    /// [`Self::decl`]'s projection onto the identity subset.
    #[must_use]
    pub const fn capability(self) -> Option<Capability> {
        self.row().capability
    }

    /// The ELEMENT trait bound this kernel imposes, when it is a
    /// `List`/`Dict`/`Set` kernel; `None` for every non-collection kernel.
    ///
    /// This is the soundness axis for storing a value in a collection: the
    /// carrier for a stored function is `Arc<dyn Fn>` (`Clone` but not
    /// `PartialEq`/`Ord`), so a kernel that only moves/clones its element
    /// ([`ElementCapability::CloneOk`]) is sound over a function element, while a
    /// kernel that compares ([`ElementCapability::RequiresPartialEq`]) or orders
    /// ([`ElementCapability::RequiresOrd`]) it is not, and the lowerer rejects a
    /// function-embedding element for the latter with the equality/ordering
    /// diagnostic (fail-closed at `ipe` time).
    ///
    /// The equality and ordering families are enumerated explicitly. Every
    /// other `List`/`Dict`/`Set` kernel is derived from its scheme: it is
    /// [`ElementCapability::MapperFrontierOpen`] exactly when
    /// [`mapper_frontier_open`] holds (or it has no scheme to derive from —
    /// fail-closed), and `CloneOk` otherwise, so the gate and the lowerer's
    /// mapper re-carrier read one binding predicate. A `Dict` KEY /`Set`
    /// element function is separately rejected by the region gate
    /// (`embeds_nonderivable_function`) before a kernel is even resolved, since
    /// those positions are non-storable; this tag governs the storable-element
    /// kernels (the `List` element and `Dict` value the carrier flip admits). A
    /// collection kernel matching none of the explicit arms falls to the tail
    /// wildcard and returns `None`; the
    /// `every_collection_kernel_carries_an_element_capability_tag` test — not the
    /// match — is what forces every `List`/`Dict`/`Set` kernel to return `Some`.
    #[must_use]
    pub const fn element_capability(self) -> Option<ElementCapability> {
        match self {
            // `PartialEq` on the element (`list.contains`, dedup): the emitted
            // Rust compares the element, unsound over an `Arc<dyn Fn>` carrier.
            Self::ListMember | Self::ListUnique => {
                return Some(ElementCapability::RequiresPartialEq);
            }
            // `PartialOrd`/`Ord` on the element (sort / extremum).
            Self::ListSort | Self::ListMaximum | Self::ListMinimum => {
                return Some(ElementCapability::RequiresOrd);
            }
            // Collection kernels that move/clone the element, or feed it to a
            // mapper: `CloneOk` unless the scheme leaves a mapper parameter the
            // lowerer's `retype_collection_element_param` cannot align to the
            // stored `Arc<dyn Fn>` carrier. A newly added List/Dict/Set kernel
            // listed in none of the arms falls to the `_ => {}` tail and returns
            // `None`; the `collection_kernel_capability_is_never_implicitly_permissive`
            // test catches that omission.
            Self::ListMap
            | Self::ListFilter
            | Self::ListFoldl
            | Self::ListFoldr
            | Self::ListLength
            | Self::ListHead
            | Self::ListTail
            | Self::ListRange
            | Self::ListReverse
            | Self::ListAppend
            | Self::ListConcat
            | Self::ListTake
            | Self::ListDrop
            | Self::ListZip
            | Self::ListCons
            | Self::ListIsEmpty
            | Self::ListConcatMap
            | Self::ListIndexedMap
            | Self::ListAny
            | Self::ListAll
            | Self::ListFind
            | Self::ListFilterMap
            | Self::ListSingleton
            | Self::ListRepeat
            | Self::ListSum
            | Self::ListProduct
            | Self::ListIntersperse
            | Self::ListUnzip
            | Self::DictEmpty
            | Self::DictIsEmpty
            | Self::DictSize
            | Self::DictKeys
            | Self::DictValues
            | Self::DictToList
            | Self::DictFromList
            | Self::DictGet
            | Self::DictMember
            | Self::DictRemove
            | Self::DictUnion
            | Self::DictInsert
            | Self::DictSingleton
            | Self::DictIntersect
            | Self::DictDiff
            | Self::SetEmpty
            | Self::SetSize
            | Self::SetToList
            | Self::SetFromList
            | Self::SetMember
            | Self::SetInsert
            | Self::SetRemove
            | Self::SetUnion
            | Self::SetIntersect
            | Self::SetDiff
            | Self::SetIsEmpty
            | Self::SetSingleton
            | Self::ListPartition
            | Self::ListMap2
            | Self::ListMap3
            | Self::ListMap4
            | Self::ListMap5
            | Self::ListSortBy
            | Self::ListSortWith
            | Self::DictMap
            | Self::DictFoldl
            | Self::DictFoldr
            | Self::DictFilter
            | Self::DictPartition
            | Self::DictUpdate
            | Self::SetMap
            | Self::SetFilter
            | Self::SetFoldl
            | Self::SetFoldr
            | Self::SetPartition => {
                return Some(match self.scheme_shape() {
                    Some(shape) if !mapper_frontier_open(shape, self.row().arity) => {
                        ElementCapability::CloneOk
                    }
                    _ => ElementCapability::MapperFrontierOpen,
                });
            }
            _ => {}
        }
        // Non-collection kernels carry no element capability.
        None
    }

    /// A development-only escape hatch (the `Ipe.Debug` family). Rejected in a
    /// PRODUCTION build (`ipe release`, IPE-L0140) rather than
    /// silently stripped or shipped. The single SSOT for "which kernels are
    /// dev-only" — the lowerer's usage scan and every gate consult this.
    #[must_use]
    pub const fn is_dev_only(self) -> bool {
        matches!(self, Self::DebugLog | Self::DebugTodo | Self::DebugExplain)
    }

    /// `true` when this variant is emitted through the TEA (`Cmd` / `Sub` /
    /// `Time.every`) dispatch arm — every `class = Tea` wiring kernel EXCEPT the
    /// view-less `Ipe.Tea.Worker.tea` app-entry (which routes through the UI
    /// delegate chain, see [`Self::is_worker`]), PLUS the `class = Pure`
    /// `HttpStream.chunks` `Sub` builder (a stream subscription emitted as a
    /// `Sub`, whose `sub_subscribe_stream` symbol lives in `http_stream`).
    ///
    /// Derived from the [`Self::decl`] class column with those two named
    /// carve-outs rather than a hand-mirrored variant set — like [`Self::is_db`]
    /// / [`Self::is_web`]. The `TeaWorker` exclusion is exactly the boundary the
    /// UI emitter domain owns; `tea_predicate_tracks_tea_class` pins both
    /// carve-outs so any class/predicate drift fails the build.
    #[must_use]
    pub const fn is_tea(self) -> bool {
        // `HttpStream.chunks` is a `Sub`-shaped client stream — `class = Pure`
        // (it must not force a TEA-only feature) but emitted through the TEA arm.
        if matches!(self, Self::HttpStreamChunks) {
            return true;
        }
        // Every other TEA kernel is `class = Tea`, save the view-less worker
        // app-entry, which the UI delegate chain owns (`is_worker`).
        matches!(self.decl().class, KernelClass::Tea) && !self.is_worker()
    }

    /// `true` when this variant is emitted through the `Ipe.Http.Server` /
    /// Middleware / `RateLimit` dispatch arm — every `class = Server` kernel,
    /// PLUS the three `class = Pure` `Ipe.Http.Stream` client-relay builders
    /// (`open` / `forEachChunk` / `close`) whose `http_stream` symbols the server
    /// module append declares.
    ///
    /// Derived from the [`Self::decl`] class column with that one named
    /// `HttpStream*` carve-out rather than a hand-mirrored variant set — like
    /// [`Self::is_db`] / [`Self::is_web`]. `server_predicate_tracks_server_module_residency`
    /// pins the carve-out, so a `class = Server` kernel a hand list forgot — or a
    /// drift in the carve-out — fails the build rather than emitting `server::*`
    /// with no module declaration (E0425/E0412).
    #[must_use]
    pub const fn is_server(self) -> bool {
        if matches!(self.decl().class, KernelClass::Server) {
            return true;
        }
        // The `Ipe.Http.Stream` client-relay builders are `class = Pure` (they
        // must not force the server feature) but their `http_stream` symbols live
        // in the module set the server append declares, so they route through the
        // server emit arm. `HttpStream.chunks` is deliberately NOT here — it is a
        // `Sub`-shaped stream handled via the TEA arm (see [`Self::is_tea`]).
        matches!(
            self,
            Self::HttpStreamOpen | Self::HttpStreamForEachChunk | Self::HttpStreamClose
        )
    }

    /// `true` when this variant is an outbound `Ipe.WebSocket` CLIENT
    /// kernel (the 6 Task-tier connect/send/close kernels plus the Sub-tier
    /// `Sub.subscribeWebSocket`).
    ///
    /// Used by `ipe_lower` to detect `uses_websocket` and by the backend to add
    /// the `websocket_client` Cargo feature + `ws_client` runtime module (whose
    /// fns are gated behind that feature — unlike `Http.get`, they are NOT part
    /// of the always-present base module set).
    #[must_use]
    pub const fn is_websocket_client(self) -> bool {
        matches!(
            self,
            Self::WebSocketConnect
                | Self::WebSocketConnectWith
                | Self::WebSocketSend
                | Self::WebSocketSendBinary
                | Self::WebSocketClose
                | Self::WebSocketCloseWithCode
                | Self::SubSubscribeWebSocket
        )
    }

    /// `true` when this variant belongs to the outbound `Ipe.Http` client
    /// family — the `Http.get` / `Http.post` / `Http.request` senders plus the
    /// pure request builders (`Http.defaultRequest`, `Http.with*`), the
    /// `Http.parseQuery` query splitter, and the `Ipe.Http.Stream` relay kernels.
    ///
    /// `Http.methodFromString` / `methodToString` are not here: they live in the
    /// ungated `http_method` runtime module beside `HttpMethod` itself, so a
    /// program that only names a method links no reqwest.
    ///
    /// Every variant here emits a symbol that lives in the `http_client` or
    /// `http_stream` runtime module, both of which require reqwest. Used by
    /// `ipe_lower` to detect `uses_http` and by the backend to declare
    /// `http_client` + `http_stream` in the emitted `ipe_runtime/mod.rs` and
    /// add `reqwest` to the emitted manifest — unlike `Ipe.Url` (whose
    /// `url`-crate surface stays unconditional), the reqwest HTTP stack is
    /// pulled in only on demand.
    ///
    /// The `Ipe.Http.Stream` relay kernels (`HttpStream*`) are included here
    /// because `http_stream.rs` calls `http_client::ssrf_apply` and
    /// `http_client::method_to_reqwest` — both modules require reqwest. A
    /// program using `HttpStream.*` makes outbound HTTP connections and must
    /// pull reqwest; `uses_http = true` causes the backend to declare both
    /// `http_client` and `http_stream` together.
    #[must_use]
    pub const fn is_http_client(self) -> bool {
        matches!(
            self,
            Self::HttpGet
                | Self::HttpPost
                | Self::HttpRequest
                | Self::HttpRequestBytes
                | Self::HttpParseQuery
                | Self::HttpDefaultRequest
                | Self::HttpDefaultRequestFromString
                | Self::HttpWithMethod
                | Self::HttpWithTimeout
                | Self::HttpWithBody
                | Self::HttpWithBodyBytes
                | Self::HttpWithHeader
                | Self::HttpWithUrl
                | Self::HttpWithRedirects
                // Outbound HTTP streaming: open/stream/close a reqwest response
                // body incrementally. These call http_client::ssrf_apply +
                // method_to_reqwest, so they require reqwest just like Http.get.
                | Self::HttpStreamOpen
                | Self::HttpStreamForEachChunk
                | Self::HttpStreamClose
                | Self::HttpStreamChunks
        )
    }

    /// `true` when this variant emits a symbol that lives in the `config_decode`
    /// runtime module — the format front-ends (`Config.decodeToml` /
    /// `decodeYaml` / `decodeJson` / `loadFromFile`) and the three
    /// `config_decode`-own combinators (`Config.nullable` / `maybe` / `dict`).
    ///
    /// `config_decode` is the sole consumer of the `toml` and `serde_yaml`
    /// crates (`decodeToml` / `decodeYaml`, and `loadFromFile` which dispatches
    /// to both by file extension). Used by `ipe_lower` to detect `uses_config`
    /// and by the backend to declare `config_decode` in the emitted
    /// `ipe_runtime/mod.rs` and add `toml` + `serde_yaml` to the emitted
    /// manifest.
    ///
    /// The `Ipe.Config` combinators are the `JsonDec` kernels and live in the
    /// `json` module, so a program using only them pulls neither `config_decode`
    /// nor the `toml` / `serde_yaml` crates.
    #[must_use]
    pub const fn is_config(self) -> bool {
        matches!(
            self,
            Self::ConfigDecodeToml
                | Self::ConfigDecodeYaml
                | Self::ConfigDecodeJson
                | Self::ConfigLoadFromFile
        )
    }

    /// `true` when this variant produces or consumes a `Value` (`JsonVal`) or a
    /// `Decoder<T>` in the emitted body — the two types the fixed prelude aliases
    /// as `type Value = JsonVal;` and `pub type Decoder<T> =
    /// ipe_runtime::json::Decoder<IpeError, T>`.
    ///
    /// Both aliases hard-reference the `json` runtime module (`serde_json`), so a
    /// program that emits either type must select the `json` feature. Used by
    /// `ipe_lower` (unioned with a `Json`/`Decoder` type-mention scan over the
    /// program's signatures, records, and enum payloads) to set `uses_json` — the
    /// selector the backend reads (`reaches_json`) to keep the two prelude aliases
    /// and the `json` feature. A program that calls no such kernel AND names
    /// neither type drops the aliases, `serde_json`, and the whole serde stack.
    ///
    /// The family: every `JsonEnc.*` encoder (builds a `Value`), every `JsonDec.*`
    /// / `JsonDecP.*` decoder combinator (builds a `Decoder<T>`), the whole
    /// `Ipe.Config` decoder surface (its combinators share the `json` module's
    /// `Decoder<E, T>` carrier and `decode_*` runtime fns), the `Db.Decode.*`
    /// column decoders and `Db.queryDecode` (same `Decoder<E, T>` carrier), and
    /// `Server.json` (takes a `Value`). FAIL-CLOSED: a kernel whose result flows
    /// into a `let`-bound `Value`/`Decoder` local — spelling the alias with no
    /// signature to catch it — is kept by this call-site predicate.
    #[must_use]
    pub const fn is_json(self) -> bool {
        matches!(
            self,
            Self::JsonEncString
                | Self::JsonEncInt
                | Self::JsonEncFloat
                | Self::JsonEncBool
                | Self::JsonEncNull
                | Self::JsonEncList
                | Self::JsonEncObject
                | Self::JsonEncEncode
                | Self::JsonEncCanonical
                | Self::JsonDecString
                | Self::JsonDecInt
                | Self::JsonDecFloat
                | Self::JsonDecBool
                | Self::JsonDecValue
                | Self::JsonDecDecodeString
                | Self::JsonDecDecodeValue
                | Self::JsonDecField
                | Self::JsonDecAt
                | Self::JsonDecIndex
                | Self::JsonDecList
                | Self::JsonDecNullable
                | Self::JsonDecMap
                | Self::JsonDecAndThen
                | Self::JsonDecSucceed
                | Self::JsonDecFail
                | Self::JsonDecOneOf
                | Self::JsonDecMap2
                | Self::JsonDecMap3
                | Self::JsonDecMap4
                | Self::JsonDecMap5
                | Self::JsonDecMap6
                | Self::JsonDecMap7
                | Self::JsonDecMap8
                | Self::JsonDecKeyValuePairs
                | Self::JsonDecMaybe
                | Self::JsonDecDict
                | Self::JsonDecPRequired
                | Self::JsonDecPOptional
                | Self::JsonDecPCustom
                | Self::JsonDecPRequiredAt
                | Self::ConfigDecodeToml
                | Self::ConfigDecodeYaml
                | Self::ConfigDecodeJson
                | Self::ConfigLoadFromFile
                | Self::DbQueryDecode
                | Self::DbDecString
                | Self::DbDecInt
                | Self::DbDecFloat
                | Self::DbDecBool
                | Self::DbDecNullable
                | Self::DbDecMap
                | Self::DbDecAndThen
                | Self::DbDecSucceed
                | Self::DbDecFail
                | Self::DbDecMap2
                | Self::DbDecMap3
                | Self::DbDecMap4
                | Self::DbDecRequired
                | Self::DbDecOptional
                | Self::DbDecMoney
                | Self::DbDecDecimal
                | Self::DbDecBytes
                | Self::ServerJson
                | Self::JwtWithClaim
        )
    }

    /// `true` when this variant belongs to the `Ipe.Compression` kernel family
    /// (`Compression.gzip` / `gunzip` / `zstdCompress` / `zstdDecompress`).
    ///
    /// The `compression` runtime module is the sole consumer of the `flate2` and
    /// `zstd` crates (`gzip` / `gunzip` go through `flate2`, `zstdCompress` /
    /// `zstdDecompress` through `zstd`). Used by `ipe_lower` to detect
    /// `uses_compression` and by the backend to declare `compression` in the
    /// emitted `ipe_runtime/mod.rs` and add `flate2` + `zstd` to the emitted
    /// manifest. It is a leaf module — no other runtime surface calls into it —
    /// so the flag alone gates it, never forced on transitively.
    #[must_use]
    pub const fn is_compression(self) -> bool {
        matches!(
            self,
            Self::CompressionGzip
                | Self::CompressionGunzip
                | Self::CompressionZstdCompress
                | Self::CompressionZstdDecompress
        )
    }

    /// `true` when this variant belongs to the `Ipe.Csv` kernel family
    /// (`Csv.parse` / `parseWithDelimiter` / `encode` / `encodeWithDelimiter` /
    /// `encodeRaw` / `encodeRawWithDelimiter` / `parseStreamFromFile`).
    ///
    /// The `csv` runtime module is the sole consumer of the `csv` crate. Used by
    /// `ipe_lower` to detect `uses_csv` and by the backend to declare `csv` in
    /// the emitted `ipe_runtime/mod.rs` and add the `csv` dependency to the
    /// emitted manifest. It is a leaf module — no other runtime surface calls
    /// into it — so the flag (unioned with a `CsvDoc` type-mention guard: a bare
    /// `{ header, rows }` record shape folds to `IrType::CsvDoc`, which emits a
    /// bare `CsvDoc` reference resolved through the module's `pub use csv::*`
    /// glob) gates it, never forced on transitively.
    #[must_use]
    pub const fn is_csv(self) -> bool {
        matches!(
            self,
            Self::CsvParse
                | Self::CsvParseWithDelimiter
                | Self::CsvEncode
                | Self::CsvEncodeWithDelimiter
                | Self::CsvEncodeRaw
                | Self::CsvEncodeRawWithDelimiter
                | Self::CsvParseStreamFromFile
        )
    }

    /// `true` when this variant reaches the `encoding.rs` / `bytes.rs` runtime
    /// modules — the `Ipe.Encoding` codecs (base64 / url-percent / hex) and the
    /// `Ipe.Bytes` buffer kernels.
    ///
    /// The whole `bytes.rs` module (including its std-only `empty`/`length`/… half)
    /// moves behind the `encoding` feature, so ANY `Bytes.*` kernel selects it —
    /// module-granular over-inclusion, accepted so the SEAL's module-level
    /// cfg-satisfaction proof covers it. Used by `ipe_lower` to detect
    /// `uses_encoding` and by the backend to declare `encoding` and add the
    /// `base64` + `hex` + `percent-encoding` deps to the emitted manifest; a
    /// program that reaches none of these — and no crypto/db/server/email/jwt/web
    /// surface implying `encoding` — drops all three crates. `Crypto.randomToken`
    /// is NOT here: its `crypto_random_token` floor body uses an inline base64url
    /// encoder (no `base64` crate), so it stays available at
    /// `--no-default-features` for the always-emitted prelude wrapper.
    #[must_use]
    pub const fn is_encoding(self) -> bool {
        matches!(
            self,
            Self::BytesEmpty
                | Self::BytesLength
                | Self::BytesIsEmpty
                | Self::BytesFromString
                | Self::BytesToString
                | Self::BytesFromHex
                | Self::BytesToHex
                | Self::BytesFromBase64
                | Self::BytesToBase64
                | Self::BytesFromBase32
                | Self::BytesToBase32
                | Self::BytesFromBase64Url
                | Self::BytesToBase64Url
                | Self::BytesAppend
                | Self::BytesFromList
                | Self::BytesToList
                | Self::BytesGet
                | Self::BytesConcat
                | Self::BytesSlice
                | Self::EncodingBase64Encode
                | Self::EncodingBase64Decode
                | Self::EncodingUrlEncode
                | Self::EncodingUrlDecode
                | Self::EncodingPercentDecode
                | Self::EncodingHexEncode
                | Self::EncodingHexDecode
        )
    }

    /// `true` when this variant reaches the `regex_kernel.rs` runtime module —
    /// the `Ipe.Regex` compile/match/find/replace/split kernels PLUS
    /// `String.isUrl`, whose validator body lives in `regex_kernel.rs` (the one
    /// non-`Ipe.Regex` consumer of the `regex` crate). The whole
    /// module — hence the `regex` crate and its `aho-corasick` / `regex-automata`
    /// / `regex-syntax` subtree — is behind the `regex` feature: a program that
    /// reaches neither an `Ipe.Regex` kernel nor `String.isUrl` drops all four
    /// crates. Used by `ipe_lower` to detect `uses_regex` and by the backend to
    /// declare `regex_kernel` and add the `regex` dependency. `String.isUrl` is
    /// deliberately here (not a `Regex`-qualifier kernel) — the exhaustiveness
    /// test below asserts exactly `qualifier == "Regex" || StringIsUrl`.
    #[must_use]
    pub const fn is_regex(self) -> bool {
        matches!(
            self,
            Self::RegexCompile
                | Self::RegexMatch
                | Self::RegexFind
                | Self::RegexFindAll
                | Self::RegexReplace
                | Self::RegexSplit
                | Self::StringIsUrl
        )
    }

    /// `true` when this variant reaches the `uuid_kernel.rs` runtime module — the
    /// `Ipe.Uuid` v4 / v7 / parse kernels, the sole consumers of the `uuid` crate
    /// as a runtime module. Behind the `uuid` feature: a program that reaches no
    /// `Ipe.Uuid` kernel — and no `server` / `web` surface, whose runtime modules
    /// draw session/CSRF ids from `uuid::new_v4` directly — drops the crate. Used
    /// by `ipe_lower` to detect `uses_uuid` and by the backend to declare
    /// `uuid_kernel` and add the `uuid` dependency; the `server` / `web`
    /// implications are folded in by the backend's `reaches_uuid`.
    #[must_use]
    pub const fn is_uuid(self) -> bool {
        matches!(self, Self::UuidV4 | Self::UuidV7 | Self::UuidParse)
    }

    /// `true` when this variant reaches the `random.rs` runtime module — the
    /// `Ipe.Random` non-cryptographic PRNG surface (`int` / `float` / `choice`
    /// and the seeded `Random.Generator` primitives `seededIntRaw` /
    /// `seededFloatRaw`). Behind the `random` feature, which gates the `random.rs`
    /// module declaration. A program that reaches no `Ipe.Random` kernel drops the
    /// module. Used by `ipe_lower` to detect `uses_random` and by the backend to
    /// declare `random`.
    ///
    /// NOTE the `random` feature gates the `random.rs` module only. `getrandom`
    /// (the entropy source) is always present: the runtime's scratch primitive
    /// and the `crypto_core` module draw from it too.
    #[must_use]
    pub const fn is_random(self) -> bool {
        matches!(
            self,
            Self::RandomInt
                | Self::RandomFloat
                | Self::RandomChoice
                | Self::RandomChoiceMaybe
                | Self::RandomShuffle
                | Self::RandomWeighted
                | Self::RandomSeededInt
                | Self::RandomSeededFloat
                | Self::RandomSeededChoice
        )
    }

    /// `true` when this variant belongs to the `Ipe.Cache` kernel family — the
    /// handle-based LRU cache operations backed by `cache.rs`. Selecting the flag
    /// declares the `cache` runtime module (whose `cache_new_raw` / `cache_get` /
    /// `cache_put` / … functions, the `CacheCfg` / `CacheStats` structs, and the
    /// `IpeCacheHandle` enum the emitted code references) and enables the
    /// `cache_kernel` runtime-crate feature. A standalone leaf — no other surface
    /// reaches it — so the flag alone gates the module. The `CacheCfg` /
    /// `CacheStats` config/stats types are folded from record shapes and can be
    /// named without a call site, so the lowerer unions this flag with a
    /// type-mention guard (mirrors `CsvDoc`).
    #[must_use]
    pub const fn is_cache(self) -> bool {
        matches!(
            self,
            Self::CacheNewRaw
                | Self::CacheGet
                | Self::CachePut
                | Self::CacheRemove
                | Self::CacheClear
                | Self::CacheSize
                | Self::CacheStats
                | Self::CacheDestroyRaw
        )
    }

    /// `true` when this variant belongs to the non-TEA `Ipe.Time` kernel family
    /// (`Time.now` / `unixMillis` / `sleep` / `timeString` / `isLeapYear` /
    /// `daysInMonth`). Excludes `Time.every`, which is TEA (`is_tea()`).
    ///
    /// The whole `time.rs` runtime module (the UTC calendar surface) is behind
    /// the `time-core` Cargo feature (base `chrono`). Used by `ipe_lower` to
    /// detect `uses_time` and by the backend to select `time-core`; a program
    /// that reaches no `Ipe.Time` kernel — and no Log/Db/Web surface or
    /// webview-native `web desktop` host, which also reach `time-core` — drops
    /// the module and `chrono`.
    #[must_use]
    pub const fn is_time(self) -> bool {
        matches!(
            self,
            Self::TimeNow
                | Self::TimeSleep
                | Self::TimeUnixMillis
                | Self::TimeTimeString
                | Self::TimeIsLeapYear
                | Self::TimeDaysInMonth
                | Self::TimeFormat
                | Self::TimeFormatHTTP
                | Self::TimeFormatISO8601
                | Self::TimeFormatRFC3339
                | Self::TimeAddMillis
                | Self::TimeDiffMillis
        )
    }

    /// `true` when this variant reaches the `log.rs` runtime module — the
    /// `Ipe.Log.*` observability kernels (`info` / `debug` / `warn` / `error` and
    /// their `*With` structured-attribute companions). `log.rs` is the sole
    /// always-emittable consumer of `chrono` for its RFC3339-nano timestamp, so
    /// the module — and, via `time-core`, the base `chrono` crate — is behind the
    /// `log` feature. Used by `ipe_lower` to detect `uses_log` and by the backend
    /// to declare `log` and add `chrono`. A program that reaches no `Log.*` kernel
    /// (and no Time/Db/Web surface or webview-native `web desktop` host) drops
    /// `chrono`.
    ///
    /// `Debug.log` is deliberately NOT here: `debug.rs` is a pure `IpeStringify`
    /// passthrough (no `chrono`, no `log.rs`), always compiled, so it never
    /// selects the `log` feature.
    #[must_use]
    pub const fn is_log(self) -> bool {
        matches!(
            self,
            Self::LogInfo
                | Self::LogDebug
                | Self::LogWarn
                | Self::LogError
                | Self::LogInfoWith
                | Self::LogDebugWith
                | Self::LogWarnWith
                | Self::LogErrorWith
        )
    }

    /// `true` when this variant reaches the `decimal.rs` / `money.rs` runtime
    /// modules — the `Ipe.Decimal` exact-decimal surface and the `Ipe.Money`
    /// surface built on it. They are the sole consumers of the `rust_decimal`
    /// crate (and its `arrayvec` subtree), so both modules — and the crate — are
    /// behind the `decimal` feature. `money.rs` builds on `decimal.rs`'s `Decimal`
    /// newtype, so the two gate together. Used by `ipe_lower` to detect
    /// `uses_decimal` and by the backend to declare the modules and add
    /// `rust_decimal`. The `Db` surface decodes numeric SQL columns (and
    /// `Db.Decode.money`) through `rust_decimal` too, so the backend keeps
    /// `decimal` under `uses_decimal || uses_db`; a program that reaches neither a
    /// `Decimal.*`/`Money.*` kernel nor a `Db` surface drops the crate.
    #[must_use]
    pub const fn is_decimal(self) -> bool {
        matches!(
            self,
            Self::DecZero
                | Self::DecOne
                | Self::DecOneHundred
                | Self::DecFromString
                | Self::DecFromInt
                | Self::DecFromFloat
                | Self::DecFromMinor
                | Self::DecToString
                | Self::DecToStringFixed
                | Self::DecToFloat
                | Self::DecToInt
                | Self::DecToMinor
                | Self::DecAdd
                | Self::DecSub
                | Self::DecMul
                | Self::DecDiv
                | Self::DecMod
                | Self::DecNeg
                | Self::DecAbs
                | Self::DecFloor
                | Self::DecCeil
                | Self::DecRound
                | Self::DecRoundHalfUp
                | Self::DecTruncate
                | Self::DecCompare
                | Self::DecEq
                | Self::DecNeq
                | Self::DecLt
                | Self::DecLte
                | Self::DecGt
                | Self::DecGte
                | Self::DecMin
                | Self::DecMax
                | Self::DecIsZero
                | Self::DecIsPositive
                | Self::DecIsNegative
                | Self::DecPercentOf
                | Self::DecAddPercent
                | Self::DecSubPercent
                | Self::DecFormatWith
                | Self::MoneyMinorUnits
                | Self::MoneySymbol
                | Self::MoneyCurrencyName
                | Self::MoneyIsKnownCurrency
                | Self::MoneyFormat
                | Self::MoneyFormatWithCode
                | Self::MoneyAllocate
                | Self::MoneySetRate
                | Self::MoneyGetRate
                | Self::MoneyHasRate
                | Self::MoneyClearRates
        )
    }

    /// `true` when this variant reaches the `char_category.rs` runtime module —
    /// the `Ipe.Char` predicates keyed off the Unicode `General_Category`
    /// (`isAlpha` / `isUnicodeDigit` / `isLower` / `isUpper` / `isAlphaNum`).
    /// That module is the sole consumer of the `unicode-general-category` table,
    /// so it — and the crate — is behind the `char-category` feature. Used by `ipe_lower` to
    /// detect `uses_char_category` and by the backend to declare the module and
    /// add the crate. A standalone leaf: no surface implies it.
    ///
    /// The std-only `Ipe.Char` kernels (`isDigit` / `isHexDigit` / `isOctDigit` /
    /// `toLower` / `toUpper` / `toCode` / `fromCode`) are deliberately NOT here:
    /// their `char_kernel.rs` bodies resolve through Rust std alone (ASCII ranges +
    /// `char::to_lowercase`/`to_uppercase`/`from_u32`), so that module is always
    /// compiled and a program using only them drops `unicode-general-category`.
    #[must_use]
    pub const fn is_char_category(self) -> bool {
        matches!(
            self,
            Self::CharIsAlpha
                | Self::CharIsUnicodeDigit
                | Self::CharIsLower
                | Self::CharIsUpper
                | Self::CharIsAlphaNum
        )
    }

    /// `true` when this kernel's runtime touches state of the whole process.
    ///
    /// The `RateLimit` buckets, the `Money` rate table and the `Cache` instances
    /// outlive the call, so one call observes another; `System.exit` ends the
    /// process. A new kernel of either sort is listed here; a build-time check
    /// then refuses a pure scheme.
    #[must_use]
    pub const fn reaches_process_state(self) -> bool {
        matches!(
            self,
            Self::SystemExit
                | Self::RateLimitAllow
                | Self::MoneySetRate
                | Self::MoneyGetRate
                | Self::MoneyHasRate
                | Self::MoneyClearRates
                | Self::CacheNewRaw
                | Self::CacheGet
                | Self::CachePut
                | Self::CacheRemove
                | Self::CacheClear
                | Self::CacheSize
                | Self::CacheStats
                | Self::CacheDestroyRaw
        )
    }

    /// `true` when this variant belongs to the `Ipe.Auth` kernel family
    /// (`Ipe.Auth.hashPassword` / `verifyPassword` / `signToken` / `verifyToken` /
    /// `register` / `login` / `setRole` and companions).
    ///
    /// Used by `ipe_lower` to detect `uses_auth` and emit the `auth` module into
    /// the generated `ipe_runtime/mod.rs`.
    #[must_use]
    pub const fn is_auth(self) -> bool {
        matches!(
            self,
            Self::AuthHashPassword
                | Self::AuthHashPasswordBcrypt
                | Self::AuthVerifyPassword
                | Self::AuthCheckPassword
                | Self::AuthSignToken
                | Self::AuthVerifyToken
                | Self::AuthRegister
                | Self::AuthLogin
                | Self::AuthSetRole
        )
    }

    /// `true` when this variant belongs to the HEAVY `Ipe.Crypto` kernel family
    /// — the ones whose emitted symbol lives in the gated `crypto` runtime module
    /// (legacy SHA-1/MD5 checksums, AES-256-GCM + ChaCha20-Poly1305 AEAD, PBKDF2
    /// password-key derivation, and the typed-key AEAD variants).
    ///
    /// The `crypto` module is the sole consumer of `sha1`, `md-5`, `aes-gcm`,
    /// `chacha20poly1305`, and `pbkdf2`. Used by `ipe_lower` to detect
    /// `uses_crypto` and by the backend to declare `crypto` in the emitted
    /// `ipe_runtime/mod.rs` and add those five crates to the emitted manifest.
    ///
    /// The `crypto_core` floor (SHA-2 hash/HMAC, RSA sign/verify,
    /// constant-time compare, the entropy pair, the `Key`/`Mac` newtypes) is
    /// EXCLUDED here — those kernels emit into `crypto_core`, which stays in the
    /// base module set, so their presence never forces the heavy `crypto` module
    /// or its crates.
    #[must_use]
    pub const fn is_crypto(self) -> bool {
        matches!(
            self,
            Self::CryptoSha1
                | Self::CryptoMd5
                | Self::CryptoHmacSha1
                // The RSA signer emits into `crypto_core.rs` but its body is
                // `#[cfg(feature = "crypto")]` (the `rsa` subtree), so it needs the
                // heavy feature. `crypto` implies `crypto-core`, so the floor is
                // still present for its `crypto_core`-resident symbol.
                | Self::CryptoRsaSha256Sign
                // Public-key parsers and RSA verifiers live in `crypto.rs`.
                | Self::CryptoPublicKeyFromPem
                | Self::CryptoPublicKeyFromDer
                | Self::CryptoPublicKeyFromCertificate
                | Self::CryptoVerifyRsaSha256
                | Self::CryptoVerifyRsaPkcs1Digest
                | Self::CryptoAesGcmEncrypt
                | Self::CryptoAesGcmDecrypt
                | Self::CryptoChacha20Encrypt
                | Self::CryptoChacha20Decrypt
                | Self::CryptoAesKeyFromPassword
                | Self::CryptoChachaKeyFromPassword
        )
    }

    /// `true` when this variant's emitted symbol lives in `crypto_core.rs` AND is
    /// available with only the `crypto-core` feature — the cryptographic floor:
    /// SHA-2 hash (`sha256`/`sha512`), the HMAC family (`hmacSha256`/`hmacSha512`
    /// and their `Key`-typed `WithKey` forms), the constant-time compare, the
    /// entropy pair (`randomBytes`/`randomToken`), and the typed `Key`/`Mac`
    /// newtype kernels (`Key.fromString` / `Key.fromBytes` / `Mac.toHex` /
    /// `Mac.toBytes` / `Mac.fromHex`), the typed tag check
    /// `Crypto.verifyHmacSha256`, the AEAD value constructors and extractor
    /// (`Crypto.aadFromBytes` / `ciphertextFromBytes` / `ciphertextToBytes`),
    /// `Crypto.signatureFromBytes`, and the
    /// `Digest` extractors (`Crypto.digestToBytes` / `Crypto.digestToHex`).
    ///
    /// EXCLUDES the RSA signer: although its emit symbol resides in
    /// `crypto_core.rs`, its body is `#[cfg(feature = "crypto")]` (it pulls
    /// the ~34-crate `rsa` subtree), so it needs the heavy `crypto` feature — it
    /// is classified by [`Self::is_crypto`], which implies `crypto-core`. Gating
    /// an RSA-only program on `crypto-core` alone would drop the `#[cfg]`-off RSA
    /// arm and ship an E0433. The public-key parsers and RSA verifiers live in
    /// `crypto.rs`, so they are [`Self::is_crypto`] too.
    ///
    /// Used by `ipe_lower` to detect `uses_crypto_core` and by the backend to
    /// select the `crypto-core` Cargo feature (which pulls `sha2` / `hmac` /
    /// `subtle`). A program that reaches no crypto-floor kernel —
    /// and no `crypto` / `jwt` / `db` / `web` / `webview` / `email` / `server`
    /// surface that reaches the floor transitively (folded in by the backend's
    /// `reaches_crypto_core`) — drops the module and its crates. Disjoint from
    /// [`Self::is_crypto`]: the heavy legacy-checksum / AEAD / PBKDF2 kernels live
    /// in `crypto.rs` (the `crypto` feature), which itself implies `crypto-core`.
    #[must_use]
    pub const fn is_crypto_core(self) -> bool {
        matches!(
            self,
            Self::CryptoSha256
                | Self::CryptoSha512
                | Self::CryptoHmacSha256WithKey
                | Self::CryptoHmacSha512WithKey
                | Self::CryptoConstantTimeEqual
                | Self::CryptoRandomBytes
                | Self::CryptoRandomToken
                | Self::CryptoKeyFromString
                | Self::CryptoKeyFromBytes
                | Self::CryptoMacToHex
                | Self::CryptoMacToBytes
                | Self::CryptoDigestToBytes
                | Self::CryptoDigestToHex
                | Self::CryptoMacFromHex
                | Self::CryptoAadFromBytes
                | Self::CryptoCiphertextFromBytes
                | Self::CryptoCiphertextToBytes
                | Self::CryptoVerifyHmacSha256
                | Self::CryptoSignatureFromBytes
        )
    }

    /// `true` when this variant belongs to the `Ipe.Secret` opaque
    /// secret-string family (`Secret.fromString` / `reveal` / `use` / `redacted`).
    ///
    /// The `secret.rs` runtime module (a `zeroize`-on-`Drop` newtype with a
    /// `subtle` constant-time compare) is its sole consumer. Used by `ipe_lower`
    /// to detect `uses_secret` and by the backend to select the `secret` Cargo
    /// feature (which pulls `zeroize` + `subtle`, and implies `crypto-core` for
    /// the shared `subtle`). A program that reaches no `Secret.*` kernel and holds
    /// no `Secret`-typed value drops the module and `zeroize`.
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(
            self,
            Self::SecretFromString | Self::SecretReveal | Self::SecretUse | Self::SecretRedacted
        )
    }

    /// `true` when this kernel is a configuration value the deployment supplies.
    ///
    /// `App.fromEnv` and `App.fromEnvRequired` build the secret a `Setting`
    /// carries and `Env.public` reads the public allowlist: each reads the
    /// environment with a plain result.
    #[must_use]
    pub const fn is_deployment_config_source(self) -> bool {
        matches!(
            self,
            Self::AppFromEnv | Self::AppFromEnvRequired | Self::EnvPublic
        )
    }

    /// `true` when this kernel's use requires the `secret` Cargo feature even
    /// though it is NOT a `Ipe.Secret`-module kernel: `App.fromEnv` mints a
    /// `Secret`, and `Db.url` carries one into a `Setting` (the
    /// `app_config::Setting::DbUrl` variant is `secret`-gated). Distinct from
    /// [`Self::is_secret`], which tracks `secret.rs`-module residency.
    #[must_use]
    pub const fn needs_secret_feature(self) -> bool {
        self.is_secret()
            || matches!(
                self,
                Self::AppFromEnv
                    | Self::AppFromEnvRequired
                    | Self::DbUrlSetting
                    | Self::ConsoleAdminToken
                    | Self::ConsoleIngestToken
                    | Self::ConsoleMetricsToken
            )
    }

    /// `true` when this variant belongs to the `Ipe.Jwt` kernel family
    /// (`Jwt.encodeHs256` / `decodeHs256` / `encodeRs256` / `decodeRs256` and the
    /// builder API — `claims` / `hs256` / `rs256` / `subject` / `issuer` /
    /// `audience` / `expiresAt` / `notBefore` / `issuedAt` / `jwtId` /
    /// `withClaim` / `encode` / `decode`).
    ///
    /// The `jwt` runtime module is the sole direct consumer of the
    /// `jsonwebtoken` crate. Used by `ipe_lower` to detect `uses_jwt` and by the
    /// backend to declare `jwt` in the emitted `ipe_runtime/mod.rs` and add
    /// `jsonwebtoken` to the emitted manifest. `auth.rs` also reaches `jwt`, so
    /// the backend force-declares `jwt` under `uses_jwt || uses_auth`.
    #[must_use]
    pub const fn is_jwt(self) -> bool {
        matches!(
            self,
            Self::JwtEncodeHs256
                | Self::JwtDecodeHs256
                | Self::JwtEncodeRs256
                | Self::JwtDecodeRs256
                | Self::JwtClaims
                | Self::JwtHs256
                | Self::JwtRs256
                | Self::JwtSubject
                | Self::JwtIssuer
                | Self::JwtAudience
                | Self::JwtExpiresAt
                | Self::JwtNotBefore
                | Self::JwtIssuedAt
                | Self::JwtJwtId
                | Self::JwtWithClaim
                | Self::JwtEncode
                | Self::JwtDecode
        )
    }

    /// `true` when this kernel is part of the authed-route surface — the
    /// `Server` kernels whose runtime denotations token-verify through the `jwt`
    /// module (`server_get_authed` and companions, `server_auth_config`, the
    /// token-source constructors). Their runtime functions are `cfg(feature =
    /// "jwt")`, and the `server` feature does NOT imply `jwt`, so the backend
    /// selects `jwt` for a program that reaches any of them
    /// ([`crate::EmitCtx::reaches_jwt`]). Distinct from [`Self::is_jwt`], which is
    /// the `Jwt`-qualifier module-residency predicate a byte-parity tripwire pins.
    #[must_use]
    pub const fn is_authed_route(self) -> bool {
        matches!(
            self,
            Self::ServerGetAuthed
                | Self::ServerPostAuthed
                | Self::ServerPutAuthed
                | Self::ServerDeleteAuthed
                | Self::ServerAuthConfig
                | Self::ServerTokenBearer
                | Self::ServerCookieToken
                | Self::ServerWithRevocation
        )
    }

    /// `true` when this variant belongs to the `Ipe.Url` kernel family
    /// (`Url.fromString` / `toString` / `scheme` / `host` / `port` / `path` /
    /// `query` / `fragment` / `buildQuery`).
    ///
    /// The `url` runtime module (backing the opaque, validated `Url` type) is a
    /// direct consumer of the `url` crate, whose transitive `idna` → ICU4X
    /// subtree is the single largest gateable dependency root. Used by
    /// `ipe_lower` to detect `uses_url` and by the backend to declare `url` in
    /// the emitted `ipe_runtime/mod.rs` and add the `url` crate to the emitted
    /// manifest. The `http_client` and `ws_client` modules (and the shared
    /// `ssrf` validators) also parse with the `url` crate, so the backend
    /// force-declares `url` under `uses_url || reaches_http_client || websocket`.
    #[must_use]
    pub const fn is_url(self) -> bool {
        matches!(
            self,
            Self::UrlFromString
                | Self::UrlToString
                | Self::UrlScheme
                | Self::UrlHost
                | Self::UrlPort
                | Self::UrlPath
                | Self::UrlQuery
                | Self::UrlFragment
                | Self::UrlSchemeShown
                | Self::UrlBuildQuery
                | Self::UrlRelativeParse
                | Self::UrlRelativePath
                | Self::UrlRelativeQuery
                | Self::UrlRelativeFragment
                | Self::UrlRelativeToString
        )
    }

    /// `true` when this kernel's runtime implementation drives the future to
    /// completion only through the tokio reactor — a spawned task, a timer, a
    /// socket, an async filesystem offload, or a `.await` on any such primitive.
    /// A program that reaches such a kernel MUST link tokio and enter through
    /// its runtime; a program that reaches none of them runs on the std-only
    /// executor with a plain synchronous `fn main`, shedding the whole tokio
    /// subtree.
    ///
    /// FAIL-CLOSED. The default arm is `true`: a kernel counts as
    /// reactor-requiring UNLESS it is on the proven-pure whitelist below. A
    /// kernel added later, or one whose implementation is uncertain, is
    /// reactor-requiring by construction — so the worst a misjudgement can do is
    /// keep tokio for a program that did not need it (a lost optimisation),
    /// never emit a synchronous entry for a program whose future parks on a
    /// reactor op that will never fire (a hang). Every whitelisted family below
    /// is one whose runtime module drives its futures to `Ready` on the first
    /// poll — no `.await` on a reactor primitive, no `tokio::spawn`, no timer —
    /// verified against the runtime source.
    ///
    /// The whitelist is keyed on the kernel's canonical qualifier for the
    /// families that are pure in WHOLE. The mixed families (`Time`, `System`)
    /// carry both pure and reactor-driven members, so admitting them by
    /// qualifier would let any future reactor-driven member added under that
    /// qualifier default to pure — a silent hang. Those two families are held
    /// OFF the qualifier whitelist; their proven-pure members are admitted one
    /// by one by NAME ([`Self::is_reactor_free_time_or_system`]), so a new
    /// member of either defaults to reactor-requiring until it is audited and
    /// listed. `Task` is likewise mixed and never gets a qualifier entry.
    ///
    /// Not `const`: the whole-family arms compare the kernel's canonical
    /// qualifier (`&str`), which stable Rust cannot match in a `const fn`.
    #[must_use]
    pub fn requires_async_runtime(self) -> bool {
        // Every `Task` member — `Task.run` / `Task.perform` block on an inner
        // task of unknown purity, `Task.parallel` spawns, `Task.retryWith`
        // sleeps, `Task.attempt` bridges into the TEA loop — has no qualifier
        // entry and falls to the reactor-requiring default below.
        // The proven-pure members of the mixed `Time` / `System` families are
        // admitted one by one by NAME, so a new member of either family
        // defaults to reactor-requiring below.
        if self.is_reactor_free_time_or_system() {
            return false;
        }
        // The one `Io` member that needs the reactor: a hidden terminal read
        // restores echo through the stop-signal relay, which runs on it.
        if matches!(self, Self::IoReadSecret) {
            return true;
        }
        // Whole-family pure qualifiers: every kernel under these qualifiers
        // resolves without the reactor (synchronous computation, or a
        // synchronous `std` effect wrapped in an already-`Ready` future).
        // Verified reactor-free in the runtime module for each. The mixed
        // `Time` / `System` / `Task` families are deliberately absent — their
        // pure members were admitted by name above. A qualifier not listed here
        // is reactor-requiring.
        !matches!(
            self.decl().qualifier,
            "Log"
                | "String"
                | "Char"
                | "List"
                | "Basics"
                | "Maybe"
                | "Result"
                | "Math"
                | "Bitwise"
                | "Dict"
                | "Set"
                | "Bytes"
                | "Encoding"
                | "JsonEnc"
                | "JsonDec"
                | "JsonDecP"
                | "Uuid"
                | "Decimal"
                | "Money"
                | "Secret"
                | "Regex"
                | "Path"
                | "Locale"
                | "Error"
                | "CssSafety"
                | "Random"
                | "Io"
                | "Sql"
        )
    }

    /// `true` for the individually-audited, reactor-free members of the mixed
    /// `Time` and `System` families. These families each carry a reactor-driven
    /// member (`Time.sleep` / `Time.every` drive a tokio timer; `System.loadEnv`
    /// is a `spawn_blocking` offload), so neither can be admitted whole by
    /// qualifier without letting a future reactor-driven member default to pure.
    /// Membership here is an allow-list of the proven-pure members by name: a
    /// kernel added later under `Time` or `System` is absent, so
    /// [`Self::requires_async_runtime`] classifies it reactor-requiring until it
    /// is audited and added here.
    #[must_use]
    const fn is_reactor_free_time_or_system(self) -> bool {
        matches!(
            self,
            Self::TimeNow
                | Self::TimeUnixMillis
                | Self::TimeTimeString
                | Self::TimeIsLeapYear
                | Self::TimeDaysInMonth
                | Self::TimeFormat
                | Self::TimeFormatHTTP
                | Self::TimeFormatISO8601
                | Self::TimeFormatRFC3339
                | Self::TimeAddMillis
                | Self::TimeDiffMillis
                | Self::SystemArgs
                | Self::SystemGetenv
                | Self::SystemGetenvOr
                | Self::SystemGetArg
                | Self::SystemGetenvInt
                | Self::SystemGetenvBool
                | Self::SystemSetenv
                | Self::SystemUnsetenv
                | Self::SystemCwd
                | Self::SystemExit
        )
    }

    /// `true` when this variant belongs to the `Ipe.Ui` / `Ipe.Html` subsystem
    /// — every `class = Ui` element/attribute builder, plus the `Ipe.Color.Ansi`
    /// palette constructors (`qualifier = "TermColor"`), which are `class = Pure`
    /// (they must not force a UI runtime feature) yet the UI emitter hoists their
    /// appearance literals.
    ///
    /// Derived from the [`Self::decl`] class column plus that one named
    /// `qualifier` carve-out rather than a hand-mirrored variant set — like
    /// [`Self::is_db`] / [`Self::is_web`]. The `TermColor` carve-out is the sole
    /// off-class member of the UI *emitter domain*; `ui_predicate_tracks_ui_class_plus_termcolor`
    /// pins this predicate to its class/qualifier oracle, and the backend's
    /// `ui_call_shape_domain_is_reached_by_the_dispatcher` pins the whole domain
    /// (Ui/Web/Terminal + `TeaWorker` + `TermColor*`) to the class-routed
    /// dispatcher so no emitter can be gated on a set that silently spans classes
    /// the dispatcher separates.
    #[must_use]
    pub const fn is_ui(self) -> bool {
        if matches!(self.decl().class, KernelClass::Ui) {
            return true;
        }
        // The `Ipe.Color.Ansi` palette constructors are `class = Pure` but belong
        // to the UI emitter domain (their appearance literals hoist). Keyed on the
        // `TermColor` qualifier so a new palette constructor joins by construction.
        Self::str_eq(self.decl().qualifier, "TermColor")
    }

    /// Const-context `&str` equality — `==`/`matches!` on `str` is not `const`.
    /// Lockstep slice-pattern walk, no indexing.
    const fn str_eq(a: &str, b: &str) -> bool {
        let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
        if a.len() != b.len() {
            return false;
        }
        while let ([x, xa @ ..], [y, yb @ ..]) = (a, b) {
            if *x != *y {
                return false;
            }
            a = xa;
            b = yb;
        }
        true
    }

    /// The fixed wire event name for a `Ipe.Html.Events` builder (`onClick` →
    /// `"click"`). `None` for any non-Html-event variant. The name is a
    /// compile-time constant (never attacker data) that the emit arm passes to
    /// the `html_on_*_` runtime constructor.
    #[must_use]
    pub const fn html_event_wire_name(self) -> Option<&'static str> {
        Some(match self {
            Self::HtmlOnClick => "click",
            Self::HtmlOnFocus => "focus",
            Self::HtmlOnBlur => "blur",
            Self::HtmlOnMouseOver => "mouseover",
            Self::HtmlOnMouseOut => "mouseout",
            Self::HtmlOnSubmit => "submit",
            Self::HtmlOnInput => "input",
            Self::HtmlOnKeyDown => "keydown",
            Self::HtmlOnKeyUp => "keyup",
            // `onBool` mirrors `Ipe.Html.Events.onCheck` — the checkbox check
            // state arrives on the `change` DOM event, same wire name as
            // `onChange`.
            Self::HtmlOnChange | Self::HtmlOnBool => "change",
            _ => return None,
        })
    }

    /// The event payload shape of a `Ipe.Html.Events` builder, driving both the
    /// constrain scheme and the emit arm. `None` for any non-Html-event variant.
    #[must_use]
    pub const fn html_event_shape(self) -> Option<HtmlEventShape> {
        Some(match self {
            Self::HtmlOnClick
            | Self::HtmlOnFocus
            | Self::HtmlOnBlur
            | Self::HtmlOnMouseOver
            | Self::HtmlOnMouseOut => HtmlEventShape::Msg,
            Self::HtmlOnInput | Self::HtmlOnChange | Self::HtmlOnKeyDown | Self::HtmlOnKeyUp => {
                HtmlEventShape::String
            }
            Self::HtmlOnBool => HtmlEventShape::Bool,
            Self::HtmlOnSubmit => HtmlEventShape::Raw,
            _ => return None,
        })
    }

    /// `true` for a kernel whose Rust runtime consumer requires its
    /// function-valued argument to be `Send + Sync` — either an
    /// `Arc<dyn Fn(..) -> .. + Send + Sync + 'static>` runtime slot
    /// (`ui_on_input_`/`ui_on_change_`/…, `html_on_string_`/`html_on_bool_`/
    /// `html_on_raw_`) or a generic `F: .. + Send + Sync + 'static` bound
    /// (`ui_on_submit_`, `server_stream_stream`) — NOT merely `Send`
    /// (`Box<dyn Fn(..) -> .. + Send + 'static>`, which is how a generic
    /// `IrType::Fun` renders in `emit_types.rs`).
    ///
    /// The emit-site "re-wrap the payload in a freshly-declared closure"
    /// technique (`ipe_backend_rust::emit_expr`'s `KernelFn::UiOnSubmit` /
    /// `HtmlEventShape::Raw` / `StreamStream` arms) only launders a
    /// MISSING `+Sync` bound when the payload is constructed INLINE at the call
    /// site (a literal `Lambda`/`FuncValue` — the box is rebuilt fresh, as
    /// source, inside the wrapper's body on every call, so it never enters the
    /// wrapper's own captured environment). A `Var`/`CloneVar` referencing an
    /// ALREADY-BUILT `let`-bound closure is a different shape: the wrapper
    /// closure captures that already-existing value BY MOVE, and Rust's
    /// auto-trait inference is structural over every captured field — a
    /// captured `Box<dyn Fn + Send>` (never `+Sync`) makes the wrapper itself
    /// non-`Sync`, no matter how the wrapper's body is written. Re-wrapping
    /// cannot launder a missing trait bound on a value that already exists.
    ///
    /// This predicate is consulted by
    /// `ipe_lower::flows_into_sync_kernel_call` (from `lower_let_pvar`,
    /// alongside the `needs_shared_capture` nested/sibling check) to decide
    /// whether a `let`-bound function-typed local must be
    /// promoted to `Expr::SharedLambda` — emitted as
    /// `Arc<dyn Fn(..) -> .. + Send + Sync + 'static>` — even for a single,
    /// non-nested use. Unlike `needs_shared_capture`'s trigger (2+ competing
    /// closure captures), a SINGLE occurrence here is already sufficient: the
    /// runtime callback slot's `+Sync` bound applies however many times the
    /// value is referenced.
    ///
    /// Deliberately excludes the WebSocket server-config callbacks and the
    /// `Ipe.Http.Server` request-handler shape: both are ALREADY immune by a
    /// different, structural mechanism —
    /// `ipe_backend_rust::emit_expr::wants_arc_ctor` recognises their FIXED
    /// closure shape at the closure's OWN construction site and boxes with
    /// `Arc::new` there, regardless of inline-vs-`let`-bound. `Ui.on*` /
    /// `Ipe.Html.Events.on*` / `Stream.stream` have no such fixed structural
    /// shape (their callback's argument/return type is the app's own
    /// polymorphic `msg`), so they need this USAGE-SITE detection instead.
    #[must_use]
    pub const fn requires_sync_capture(self) -> bool {
        matches!(
            self,
            Self::UiOnInput
                | Self::UiOnChange
                | Self::UiOnKeyDown
                | Self::UiOnKeyUp
                | Self::UiOnFile
                | Self::UiOnBool
                | Self::UiOnSubmit
                | Self::HtmlOnInput
                | Self::HtmlOnChange
                | Self::HtmlOnKeyDown
                | Self::HtmlOnKeyUp
                | Self::HtmlOnBool
                | Self::HtmlOnSubmit
                | Self::StreamStream
        )
    }

    /// Whether the backend emits this kernel's call by naming the synthesised `RetryPolicy` struct.
    ///
    /// The emitted code of each listed kernel builds, updates, or reads the
    /// `RetryPolicy` record struct by its field set, so the struct must be
    /// emitted whenever a surviving function calls one of them, even when no
    /// IR type slot of the program names the record.
    #[must_use]
    pub const fn names_retry_policy_struct(self) -> bool {
        matches!(
            self,
            Self::TaskRetryWith
                | Self::TaskLinearBackoff
                | Self::TaskExponentialBackoff
                | Self::TaskWithJitter
                | Self::TaskRetryOn
                | Self::TaskWithRetryOn
                | Self::TaskDefaultRetryPolicy
                | Self::TaskWithMaxAttempts
                | Self::TaskWithBaseMs
        )
    }

    /// The argument slots the backend adapts into a callback closure of its own.
    ///
    /// Each listed slot holds, after lowering, the handler normal form: leading
    /// `let`s around one closure literal, which the backend emits as the
    /// callback itself. Lowering normalizes every listed slot
    /// (`normalize_adapted_handler_args`) and the backend refuses any other
    /// shape, so no emitted callback re-runs an argument's code inside a closure
    /// the capture analysis never saw.
    ///
    /// A projection of [`Self::row`] onto its `adapted_slots` column,
    /// mirroring [`Self::capability`]'s projection.
    #[must_use]
    pub const fn adapted_slots(self) -> &'static [AdaptedSlot] {
        self.row().adapted_slots
    }

    /// Whether `slot` is one of [`Self::adapted_slots`].
    #[must_use]
    pub const fn adapted_callback_slot(self, slot: AdaptedSlot) -> bool {
        let mut rest = self.adapted_slots();
        while let Some((listed, tail)) = rest.split_first() {
            if listed.same(slot) {
                return true;
            }
            rest = tail;
        }
        false
    }

    /// Whether the backend adapts any argument of this kernel into a callback closure.
    #[must_use]
    pub const fn has_adapted_slot(self) -> bool {
        !self.adapted_slots().is_empty()
    }

    /// Whether this kernel is a form-submit builder whose handler is a decoder or a fixed message.
    #[must_use]
    pub const fn is_form_handler(self) -> bool {
        matches!(self, Self::UiOnSubmit | Self::HtmlOnSubmit)
    }

    /// The parameter count of the closure an adapted `slot` holds, derived from the scheme.
    ///
    /// `None` when `slot` does not fit the scheme: an [`AdaptedSlot::Arg`] that
    /// is not a function slot, an [`AdaptedSlot::Field`] whose argument is not
    /// a record with function fields of one common arity, an
    /// [`AdaptedSlot::Thunk`] that is not a `Task` argument, or an
    /// [`AdaptedSlot::FormHandler`] on a kernel that is not a form builder.
    #[must_use]
    pub const fn adapted_slot_arity(self, slot: AdaptedSlot) -> Option<usize> {
        let arg = slot.arg() as usize;
        if arg >= self.decl().arity as usize {
            return None;
        }
        let Some(shape) = self.scheme_shape() else {
            return None;
        };
        let Some(arg_shape) = spine_arg(shape, arg) else {
            return None;
        };
        match slot {
            AdaptedSlot::Arg(_) => match arg_shape {
                TyShape::Fun(..) if self.fn_slot_carrier(arg).is_some() => {
                    Some(arrow_arity(arg_shape))
                }
                _ => None,
            },
            AdaptedSlot::Field { .. } => record_fn_field_arity(arg_shape),
            AdaptedSlot::FormHandler(_) if self.is_form_handler() => Some(1),
            AdaptedSlot::FormHandler(_) => None,
            AdaptedSlot::Thunk(_) => match arg_shape {
                TyShape::Con(BuiltinTag::Task, _) => Some(0),
                _ => None,
            },
        }
    }

    /// The carrier of this kernel's argument `arg`, or `None` when `arg` is not a function slot.
    ///
    /// Derived from the kernel scheme alone: an argument below the arity whose
    /// scheme position is an arrow is a function slot. It is
    /// [`FnSlotCarrier::AcceptsShared`] when the backend re-wraps the kernel's
    /// callback as an `Arc` ([`Self::requires_sync_capture`]), and
    /// [`FnSlotCarrier::Direct`] otherwise. A scheme-variable position (`a`
    /// instantiated at a function) is not a function slot.
    #[must_use]
    pub const fn fn_slot_carrier(self, arg: usize) -> Option<FnSlotCarrier> {
        if arg >= self.decl().arity as usize {
            return None;
        }
        let Some(shape) = self.scheme_shape() else {
            return None;
        };
        match spine_arg(shape, arg) {
            Some(TyShape::Fun(..)) if self.requires_sync_capture() => {
                Some(FnSlotCarrier::AcceptsShared)
            }
            Some(TyShape::Fun(..)) => Some(FnSlotCarrier::Direct),
            _ => None,
        }
    }

    /// The scheme variable whose solved instance must hold no function type.
    ///
    /// `task_loop` carries its state between steps as plain data, so the
    /// lowerer refuses a call whose state variable is solved to a type
    /// containing a function, and refuses fail-closed when no solved type is
    /// recorded for the reference.
    #[must_use]
    pub const fn plain_data_scheme_var(self) -> Option<u8> {
        match self {
            Self::TaskLoop => Some(0),
            _ => None,
        }
    }

    /// `true` when this variant belongs to the `Ipe.Web` subsystem — the
    /// `Ipe.Web` app-entry kernels plus the Task-shaped `PubSub.publish` /
    /// `publishNoEcho`, all of which are `class = Web` and whose symbols live in
    /// `ipe_runtime::web` (gated by the `web` Cargo feature).
    ///
    /// Derived from the [`Self::decl`] class column (const, so this predicate
    /// stays const) rather than hand-mirroring the variant set — exactly like
    /// [`Self::is_db`]. `is_web` is the SOLE selector that fires the `live`
    /// feature-module append; a `class = Web` kernel a hand list forgot would
    /// leave `web::*` out of scope in the emitted crate (E0425). Reading the
    /// class makes that drift unrepresentable, not merely test-detectable.
    #[must_use]
    pub const fn is_web(self) -> bool {
        matches!(self.decl().class, KernelClass::Web)
    }

    /// `true` when this variant is the `Ipe.Terminal` full-screen app-entry.
    #[must_use]
    pub const fn is_tui(self) -> bool {
        matches!(self, Self::TerminalAppScreen)
    }

    /// `true` when this variant is the `Ipe.Terminal` line-oriented app-entry.
    #[must_use]
    pub const fn is_console(self) -> bool {
        matches!(self, Self::TerminalAppLines)
    }

    /// `true` when this variant is the view-less `Ipe.Tea.Worker.tea` app-entry.
    #[must_use]
    pub const fn is_worker(self) -> bool {
        matches!(self, Self::TeaWorker)
    }

    /// The order this kernel's runtime function takes its arguments in.
    #[must_use]
    pub const fn arg_order(self) -> ArgOrder {
        self.decl().arg_order
    }

    /// `true` when this variant is an app entry: it takes an app cfg record and builds a program.
    ///
    /// Every app entry's runtime function bounds the cfg's `Model` / `Msg` with
    /// traits a generic type parameter does not carry (`IpeStringify`,
    /// `Serialize`, `Sync`, …), so the lowerer refuses an entry reference whose
    /// solved type still mentions a generic of the enclosing definition. The
    /// build asserts this set equals the schemed kernels yielding an app carrier
    /// ([`app_entries_match_their_schemes`]).
    #[must_use]
    pub const fn is_app_entry(self) -> bool {
        matches!(
            self,
            Self::WebApp
                | Self::WebEmbed
                | Self::WebAppWith
                | Self::TerminalAppScreen
                | Self::TerminalAppLines
                | Self::TeaWorker
        )
    }

    /// `true` when this kernel mounts a web app on a server route.
    ///
    /// The mounted app's pages are served only once a port listener is also
    /// reached.
    #[must_use]
    pub const fn mounts_web_app(self) -> bool {
        matches!(self, Self::ServerMountApp)
    }

    /// The app surface this app-entry kernel pins, when it is one.
    #[must_use]
    pub const fn app_entry_surface(self) -> Option<AppSurface> {
        match self {
            Self::WebApp | Self::WebAppWith | Self::WebEmbed => Some(AppSurface::Web),
            Self::TerminalAppScreen => Some(AppSurface::Tui),
            Self::TerminalAppLines => Some(AppSurface::Cli),
            Self::TeaWorker => Some(AppSurface::Worker),
            _ => None,
        }
    }

    /// The one app surface whose loop reads this shape-owned input subscription.
    ///
    /// `Tui.Sub.onKey` is driven only by the `Tui` loop and `Cli.Sub.onLine` only
    /// by the `Cli` loop; anywhere else the subscription would be silently dead.
    #[must_use]
    pub const fn input_surface(self) -> Option<AppSurface> {
        match self {
            Self::TuiSubOnKey => Some(AppSurface::Tui),
            Self::CliSubOnLine => Some(AppSurface::Cli),
            _ => None,
        }
    }

    /// `true` when this variant belongs to the `Ipe.CssSafety` leaf
    /// security-kernel family (the `Ipe.Css` backing): `safe_value` /
    /// `safe_prop_name` / `safe_selector` / `strip_style_close_kernel`.
    ///
    /// These kernels live in `ipe_runtime::css` (which glob-re-exports their
    /// bare names) and depend only on `ipe_runtime::css_safety`. A program that
    /// uses `Ipe.Css` WITHOUT any `Ipe.Ui` / `Ipe.Html` kernel does NOT set
    /// `uses_ui`, so the backend consults this predicate to decide whether the
    /// emitted `ipe_runtime/mod.rs` must declare `css_safety` / `css` (and
    /// `pub use css::*`) on its own — otherwise the bare `safe_value` … names
    /// `naming::kernel_name` emits are out of scope (E0425).
    #[must_use]
    pub const fn is_css(self) -> bool {
        matches!(
            self,
            Self::CssSafetySafeValue
                | Self::CssSafetySafePropName
                | Self::CssSafetySafeSelector
                | Self::CssSafetySanitizeRawBody
                | Self::CssSafetyStripStyleClose
        )
    }
}

// ── Two-tier kernel identity ─────────────────────────────────────────────────

/// Opaque identifier for a user-provided FFI binding.
///
/// Reserved. The landed FFI consumer wiring realises the open registry
/// WITHOUT a kernel-tier id: each bound crate becomes a driver-generated,
/// fully-annotated `Rust.<Crate>` interface module
/// (`ipe_canon::resolve::ModuleOrigin::FfiInterface`) whose forwarder bodies
/// lower to `ipe_ir::Callee::Ffi { ident }` — FFI signatures ride the ONE
/// existing annotation → `Ty` path, so there is no second scheme table for
/// this id to index. The variant stays reserved for a future need to
/// register an FFI binding at the KERNEL tier (e.g. a stdlib-visible alias
/// onto a bound crate); constructors are deliberately unexposed until that
/// consumer exists.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FfiKernelId(u32);

/// A fully-resolved kernel function.
///
/// Either a known stdlib kernel (resolved at canonicalisation time) or a
/// user-provided FFI binding (reserved — see [`FfiKernelId`] for why the
/// landed FFI wiring does not mint these).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KernelId {
    /// A known stdlib kernel.
    Stdlib(StdlibKernel),
    /// A user-provided FFI binding (reserved).
    Ffi(FfiKernelId),
}

// ── Compilation target — kernel availability ──────────────────────────────────

/// The compilation target a build resolves kernels against.
///
/// `WasmClient` is a public browser bundle: every kernel is DENIED there
/// unless [`StdlibKernel::available_on`] explicitly allows it (default-deny —
/// a newly added kernel is unrepresentable client-side until audited and
/// allowed, so the forgotten state is the safe state; see
/// `docs/adr/0005-delivery-shapes-runtimes-hosts-targets.md` Q5 Layer 1).
///
/// `WasmWasi` is the co-located portable WASI target (`wasm32-wasip1`): a
/// native-ish target whose effects run through WASI (stdio, the WASI clock, the
/// preopened-dir filesystem, `random_get` entropy) rather than the browser
/// sandbox's Web-API substitutes. It is DISTINCT from `WasmClient`: the browser
/// client denies native effects and reaches the world only through Web APIs,
/// whereas WASI runs a `Direct`/`Script` program's native effect floor. Its
/// availability set is ALSO default-deny — a kernel appears only if its runtime
/// module actually compiles on `wasm32-wasip1` — because the non-viable
/// families (`Http`/`WebSocket` → reqwest/tokio-tungstenite → `tokio/net`→`mio`;
/// `compression`/`csv`/`config` → `tokio::spawn_blocking`; the whole
/// tokio/axum/db/TEA/browser surface) do not build on wasip1, and admitting one
/// would break THE SEAL (`ipe`-accept then `cargo build --target wasm32-wasip1`
/// fail).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
pub enum Target {
    /// The native host binary (server / CLI / TUI / desktop).
    #[default]
    Native,
    /// A browser WASM bundle (`ipe dev build --target wasm`) — fully public,
    /// `wasm2wat`-inspectable; no server effect or secret may compile in.
    WasmClient,
    /// A co-located portable WASI bundle (`wasm32-wasip1`) — a `Direct`/`Script`
    /// program running its native effect floor over WASI. Default-deny to the
    /// WASI-viable sealed floor; every non-viable family is refused at `ipe`
    /// time so it never reaches the wasip1 `cargo build`.
    WasmWasi,
}

impl StdlibKernel {
    /// Whether this kernel has a denotation on `target`.
    ///
    /// Everything is available natively. The `WasmClient` arm is the
    /// default-deny allowlist over the capability matrix
    /// (`docs/adr/0005-delivery-shapes-runtimes-hosts-targets.md` Q3): the pure/fallible-pure
    /// families plus the whole `Ipe.Ui`/`Ipe.Html`/`Ipe.Css` render surface
    /// compile wholesale; effect kernels appear here ONLY once their browser
    /// substitute exists in the runtime `wasm` module (tagging earlier would
    /// break THE SEAL — the name would resolve with no symbol to link).
    #[must_use]
    pub fn available_on(self, target: Target) -> bool {
        match target {
            Target::Native => true,
            Target::WasmClient => self.wasm_client_available(),
            Target::WasmWasi => self.wasi_available(),
        }
    }

    /// The `WasmClient` allowlist. The catch-all `false` arm IS the
    /// default-deny invariant — never widen it to a family without a probe
    /// build proving the family's runtime module compiles to wasm32.
    #[allow(clippy::too_many_lines)]
    fn wasm_client_available(self) -> bool {
        let decl = self.decl();
        match decl.class {
            // The whole render surface (Ui/Html/Attr/Event/Font/Border/
            // Background/Input/Region/Lazy/Keyed) — probe-verified to
            // compile to wasm32 as part of the runtime floor.
            KernelClass::Ui => true,
            // `Web.tea` gains a browser denotation via the runtime `wasm`
            // sink (`wasm_app` / `wasm_app_routed`). `Web.route` constructs a
            // `Route<Page>` via `ipe_runtime::web::route::Route::new` — the
            // `web::route` module is pure (no tokio/axum) and is vendored into
            // the wasm project's `pub mod web { pub mod route; }` submodule.
            // `PubSub.publish` / `publishNoEcho` are `class = Web` (Task-shaped,
            // not TEA-loop) and route through the in-tab broker (`wasm::pubsub`),
            // the same M4 Cmd/Sub browser-effects bridge the TEA-side pub/sub uses.
            KernelClass::Web => matches!(
                self,
                Self::WebApp
                    | Self::WebRoute
                    | Self::WebPageLink
                    | Self::PubSubPublish
                    | Self::PubSubPublishNoEcho
            ),
            // TEA wiring the wasm scheduler drives today. `Cmd.perform` runs
            // on the browser microtask queue; `Sub.every`/`Time.every` run on
            // `gloo-timers` (`wasm::subs::SubManager`); `Cmd.publish` /
            // `Cmd.publishNoEcho` / `Sub.subscribeTopic` route through the in-tab
            // broker (`wasm::pubsub`) — the M4 Cmd/Sub browser-effects bridge.
            // (The Task-shaped `PubSub.publish` / `publishNoEcho` are `class = Web`
            // and handled in the `KernelClass::Web` arm above.)
            // `SubSubscribeWebSocket` (the WebSocket client's onOpen/
            // onMessage/onClose/onError receive surface) routes through
            // `ws_client.rs`'s wasm32 arm — `web_sys::WebSocket`'s
            // `onopen`/`onmessage`/`onclose`/`onerror` handler slots.
            // `JsSend`/`JsSubscribe` (the typed `Ipe.Ffi.Js` port) route through
            // `js_port.rs`'s wasm32 arm: outbound `Js.send` posts the sealed
            // frame to `window.ipeOnReceive`, inbound `Js.subscribe` drains the
            // in-tab queue the page's `window.ipe.send` feeds — the SAME bounded,
            // fail-closed seal decoder the native port uses. The concrete-ADT
            // seal (IPE-N0039) that governs every value crossing the port is
            // unchanged; this only gives the existing typed port a client sink.
            KernelClass::Tea => matches!(
                self,
                Self::CmdNone
                    | Self::CmdBatch
                    | Self::CmdPerform
                    | Self::CmdMap
                    | Self::TaskAttempt
                    | Self::SubNone
                    | Self::SubBatch
                    | Self::SubEvery
                    | Self::SubMap
                    | Self::TimeEvery
                    | Self::CmdPublish
                    | Self::CmdPublishNoEcho
                    | Self::SubSubscribeTopic
                    | Self::SubSubscribeWebSocket
                    | Self::JsSend
                    | Self::JsSubscribe
                    | Self::JsRequest
                    | Self::JsOpenSession
                    | Self::JsSessionFrames
                    | Self::JsSendToSession
                    | Self::JsCloseSession
            ),
            KernelClass::Pure => {
                // `StringToUpperIn` / `StringToLowerIn` require ICU4X
                // `icu_casemap` which has no wasm32 build in the current feature
                // graph.  Their qualifier is `"String"` which appears in the
                // wasm-allowed qualifier set below, so they must be explicitly
                // excluded first before the qualifier-wide allow fires.
                // `LocaleFromTag` / `LocaleToTag` carry qualifier `"Locale"` which
                // is NOT in the set — they are already denied by the catch-all.
                if matches!(self, Self::StringToUpperIn | Self::StringToLowerIn) {
                    return false;
                }
                // `Path.absolute` reads the process working directory — a
                // `Filesystem` read a browser tab has no denotation for — so it
                // is denied before the `Path` qualifier-wide allow fires.
                if matches!(self, Self::PathAbsolute) {
                    return false;
                }
                // Pure families whose runtime modules are in the proven wasm
                // floor (no host I/O, no tokio, no un-shimmed entropy) OR
                // whose M4 browser substitute has landed:
                //   - `Log` → `console.{debug,info,warn,error}` (log.rs).
                //   - `Random` → `crypto.getRandomValues` via getrandom(js)
                //     (random.rs's `lcg_init` wasm arm) — all 3 registered
                //     kernels (int/float/choice) share the one entropy fix.
                //   - `Http` → `fetch` (http_client.rs); this qualifier ALSO
                //     covers the header/UninitialisedRequest builder kernels
                //     (`defaultRequest`/`withMethod`/…), which have no
                //     runtime symbol at all (inline `HttpRequest{..}` struct
                //     literals in `emit_expr.rs`) and so carry no wasm risk.
                //   - `Url` → the `url` crate's pure parser (url.rs), which has
                //     a genuine wasm32 build (no host I/O, no tokio). Required
                //     because `Http.get`/`post` take a typed `Url`, whose only
                //     constructor (`Url.fromString`) must be callable on the
                //     client for a browser fetch to build a request at all.
                matches!(
                    decl.qualifier,
                    "String"
                        | "Char"
                        | "List"
                        | "Basics"
                        | "Math"
                        | "Dict"
                        | "Set"
                        | "Maybe"
                        | "Result"
                        | "Error"
                        | "Bytes"
                        | "Encoding"
                        | "JsonEnc"
                        | "JsonDec"
                        | "JsonDecP"
                        | "Decimal"
                        | "Regex"
                        | "Path"
                        | "Secret"
                        | "CssSafety"
                        | "Uuid"
                        | "Log"
                        | "Random"
                        | "Http"
                        | "Url"
                ) ||
                // `Ipe.Remote`, by role and never qualifier-wide: the roles
                // `RemoteRole::on_client` admits (`Remote.auth`, the endpoint
                // constructors, and `Remote.call`, the browser's call of its own
                // backend). A `Remote` kernel gains a role only through
                // `REMOTE_ROLES`.
                self.remote_role().is_some_and(RemoteRole::on_client) ||
                // Pure calendar helpers (chrono, no clock read) PLUS the M4
                // `Date.now()`/`setTimeout` clock+sleep substitutes.
                matches!(
                    self,
                    Self::TimeTimeString
                        | Self::TimeIsLeapYear
                        | Self::TimeDaysInMonth
                        | Self::TimeFormat
                        | Self::TimeFormatHTTP
                        | Self::TimeFormatISO8601
                        | Self::TimeFormatRFC3339
                        | Self::TimeAddMillis
                        | Self::TimeDiffMillis
                        | Self::TimeNow
                        | Self::TimeSleep
                        | Self::TimeUnixMillis
                ) ||
                // `Crypto.randomBytes`/`randomToken` — `crypto.getRandomValues`
                // via getrandom(js) (crypto.rs's wasm32 arm). Every OTHER
                // `Crypto` kernel (hashing, AEAD, RSA, PBKDF2) stays denied —
                // deliberately NOT a qualifier-wide allow.
                matches!(self, Self::CryptoRandomBytes | Self::CryptoRandomToken) ||
                // `Ipe.WebSocket` client Task-tier — `web_sys::WebSocket`
                // (ws_client.rs's wasm32 arm). The Sub-tier receive kernel
                // (`SubSubscribeWebSocket`) is `Tea`-classed, not `Pure` —
                // see the `KernelClass::Tea` arm above.
                matches!(
                    self,
                    Self::WebSocketConnect
                        | Self::WebSocketConnectWith
                        | Self::WebSocketSend
                        | Self::WebSocketSendBinary
                        | Self::WebSocketClose
                        | Self::WebSocketCloseWithCode
                ) ||
                // `Task.*` pure future combinators (`task.rs`'s ungated half —
                // no tokio dependency, just `Box::pin(async move { .. })` over
                // an already-`IpeTask`). Required for the M4 bridge to be
                // usable at all: `Ipe.WebSocket.connect`/`Http.get`'s own
                // stdlib wrappers (`Task.map`, …) call these, so every
                // Cmd.perform pipeline routes through at least `Task.map`.
                // `Task.run`/`Task.parallel`/`Task.retryWith`/`Task.perform`
                // stay denied — their runtime bodies are tokio-bound
                // (`block_on`/`tokio::spawn`/`tokio::time::sleep`) and have no
                // wasm arm.
                matches!(
                    self,
                    Self::TaskSucceed
                        | Self::TaskFail
                        | Self::TaskMap
                        | Self::TaskMap2
                        | Self::TaskMap3
                        | Self::TaskMap4
                        | Self::TaskMap5
                        | Self::TaskAndThen
                        | Self::TaskMapError
                        | Self::TaskOnError
                        | Self::TaskFromResult
                        | Self::TaskAndThenResult
                        | Self::TaskSequence
                        | Self::TaskLoop
                ) ||
                // `Env.public` — build-time-embedded `[wasm] publicEnv`
                // allowlist (`option_env!` on wasm32; the SAME allowlist via
                // `std::env::var` natively — `env_public.rs`, backend-
                // generated per project, never vendored from the source tree).
                matches!(self, Self::EnvPublic) ||
                // `PubSub.topic` — identity over a String; no runtime I/O.
                // Emits as pass-through in the wasm backend (same as native).
                matches!(self, Self::PubSubTopic)
            }
            // Server-only surfaces: no browser denotation, ever (Db/Server)
            // or until a dedicated backend exists (Terminal/Ffi).
            KernelClass::Db | KernelClass::Server | KernelClass::Terminal | KernelClass::Ffi => {
                false
            }
        }
    }

    /// The co-located WASI (`wasm32-wasip1`) allowlist — the SEALED FLOOR.
    ///
    /// Default-deny like [`Self::wasm_client_available`], but keyed to a
    /// DIFFERENT viable set: WASI runs a `Direct`/`Script` program's NATIVE
    /// effect floor through WASI (stdio, the WASI clock, the preopened-dir
    /// filesystem, `random_get` entropy), so it admits the always-on effect
    /// floor (`Io`/`File`/`System` + the `Task` reactor spine) and the pure
    /// computational families — the exact surface the runtime
    /// `_WASI_EFFECT_FLOOR_SEAL` binds and a wasip1 runtime build proves resolves.
    ///
    /// It is NOT the browser allowlist: the browser-only effect kernels denote
    /// through Web-API substitutes (`Http` → `fetch`, `WebSocket` →
    /// `web_sys::WebSocket`, the `Ipe.Ffi.Js` ports, the TEA loop, the render
    /// surface) that have NO wasip1 arm, and their native crates
    /// (reqwest/tokio-tungstenite → `tokio/net`→`mio`) do not build on wasip1.
    /// Every such family is DENIED here — admitting one would break THE SEAL.
    /// The catch-all `false` is the default-deny invariant: a newly added kernel
    /// is unrepresentable on WASI until its runtime module is proven to compile
    /// on `wasm32-wasip1`.
    #[allow(clippy::too_many_lines)]
    fn wasi_available(self) -> bool {
        let decl = self.decl();
        match decl.class {
            // No co-located WASI denotation: the render surface / TEA wiring /
            // `Web`-app entries are browser/native-loop surfaces (a WASI program
            // is `Direct`/`Script`, never a TEA loop), and Db/Server/Terminal/Ffi
            // ride tokio/axum/sqlx reactor spines that do not build on wasip1.
            KernelClass::Ui
            | KernelClass::Web
            | KernelClass::Tea
            | KernelClass::Db
            | KernelClass::Server
            | KernelClass::Terminal
            | KernelClass::Ffi => false,
            // Everything the runtime calls "pure" — which INCLUDES the effect
            // floor (`Io`/`File`/`System`/`Task`/`Time`) as well as the genuine
            // pure families — distinguished by qualifier + kernel.
            KernelClass::Pure => {
                // ICU4X case-mapping has no wasip1 build (same as the browser
                // arm) — deny before the qualifier-wide allow fires.
                if matches!(self, Self::StringToUpperIn | Self::StringToLowerIn) {
                    return false;
                }
                // The always-on native effect floor a `Direct`/`Script` program
                // reaches over WASI: stdio (`Io`), the preopened-dir filesystem
                // (`File`), the process environment/args + exit (`System`). Each
                // compiles on wasip1 (the always-compiled runtime modules the
                // baseline wasip1 build resolves); an operation with no WASI
                // mapping (subprocess spawn) returns a typed `Err`, never a panic
                // — fail-closed through the `Result` channel. This is the exact
                // surface the runtime `_WASI_EFFECT_FLOOR_SEAL` binds.
                matches!(decl.qualifier, "Io" | "File" | "System")
                // The full `Ipe.Time` calendar + clock surface. WASI HAS a real
                // clock, so `Time.now`/`unixMillis`/`sleep` resolve against the
                // native `SystemTime`/`chrono` arm (the `_WASI_TIME_FLOOR_SEAL`),
                // NOT the browser `Date.now()` substitute — so the WHOLE family
                // is viable, unlike on the browser (which admits only a subset).
                || matches!(decl.qualifier, "Time")
                // The pure computational families whose runtime modules build on
                // wasip1 — the SAME proven-wasm modules the browser floor uses
                // (no host I/O, no tokio, no un-shimmed entropy). `Http`/`Url`
                // are DELIBERATELY absent: `Http` has no wasip1 arm (fetch is
                // browser-only, reqwest does not build there), and `Url` is only
                // pulled in by the HTTP client, so it carries no WASI denotation
                // on the sealed floor.
                || matches!(
                    decl.qualifier,
                    "String"
                        | "Char"
                        | "List"
                        | "Basics"
                        | "Math"
                        | "Dict"
                        | "Set"
                        | "Maybe"
                        | "Result"
                        | "Error"
                        | "Bytes"
                        | "Encoding"
                        | "JsonEnc"
                        | "JsonDec"
                        | "JsonDecP"
                        | "Decimal"
                        | "Regex"
                        | "Path"
                        | "Secret"
                        | "CssSafety"
                        | "Uuid"
                        | "Log"
                        | "Random"
                )
                // `Crypto.randomBytes`/`randomToken` — `random_get` entropy via
                // getrandom. Every OTHER `Crypto` kernel (hashing, AEAD, RSA,
                // PBKDF2) stays denied: the heavy crypto surface is out of the
                // sealed floor.
                || matches!(self, Self::CryptoRandomBytes | Self::CryptoRandomToken)
                // `Ipe.Remote`, by role and never qualifier-wide: the roles
                // `RemoteRole::on_wasi` admits (`Remote.auth` and the endpoint
                // constructors, which reach nothing). `Remote.call` stays
                // denied: a WASI program has no browser backend to call.
                || self.remote_role().is_some_and(RemoteRole::on_wasi)
                // `Task.*` pure future combinators — the std-only reactor spine
                // (`block_on`/`task_run`/`task_parallel`, the LIVE wasip1 arm; no
                // tokio) drives a `Direct` program's `main`. The tokio-bound
                // `Task.run`/`parallel`/`retryWith`/`perform` stay denied (their
                // runtime bodies are `block_on`/`tokio::spawn`/`tokio::time`).
                || matches!(
                    self,
                    Self::TaskSucceed
                        | Self::TaskFail
                        | Self::TaskMap
                        | Self::TaskMap2
                        | Self::TaskMap3
                        | Self::TaskMap4
                        | Self::TaskMap5
                        | Self::TaskAndThen
                        | Self::TaskMapError
                        | Self::TaskOnError
                        | Self::TaskFromResult
                        | Self::TaskAndThenResult
                        | Self::TaskSequence
                        | Self::TaskLoop
                )
                // `Env.public` — build-time-embedded allowlist (`option_env!` on
                // wasm32, the same as the browser arm).
                || matches!(self, Self::EnvPublic)
            }
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #[test]
    fn remote_intercepted_is_exactly_the_remote_qualifier() {
        let by_qualifier: Vec<StdlibKernel> = StdlibKernel::ALL
            .iter()
            .copied()
            .filter(|k| k.def().qualifier == "Remote")
            .collect();
        assert_eq!(by_qualifier, StdlibKernel::REMOTE_INTERCEPTED.to_vec());
    }

    #[test]
    fn remote_kernels_are_unschemed() {
        for kernel in StdlibKernel::REMOTE_INTERCEPTED {
            assert!(
                kernel.scheme_shape().is_none(),
                "{kernel:?} must stay unschemed"
            );
        }
    }

    #[test]
    fn endpoint_kind_names_each_endpoint_constructor_once() {
        let kinds: Vec<(StdlibKernel, EndpointKind)> = StdlibKernel::ALL
            .iter()
            .filter_map(|k| k.endpoint_kind().map(|e| (*k, e)))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (StdlibKernel::RemotePublic, EndpointKind::Public),
                (StdlibKernel::RemoteAuthed, EndpointKind::Authed),
                (StdlibKernel::RemoteSignIn, EndpointKind::SignIn),
                (StdlibKernel::RemoteSignOut, EndpointKind::SignOut),
            ]
        );
    }

    #[test]
    fn split_server_setting_is_some_exactly_for_setting_kernels() {
        for kernel in StdlibKernel::ALL {
            let yields_setting = kernel.scheme_shape().is_some_and(shape_yields_setting);
            assert_eq!(
                kernel.split_server_setting().is_some(),
                yields_setting,
                "{kernel:?}"
            );
        }
    }

    #[test]
    fn remote_roles_tripwire_refuses_a_missing_stray_or_drifted_row() {
        let roles = StdlibKernel::REMOTE_ROLES;
        let intercepted = StdlibKernel::REMOTE_INTERCEPTED;
        assert!(remote_roles_cover_remote_kernels(
            &roles,
            &intercepted,
            StdlibKernel::ALL
        ));
        // A `Remote` kernel with no role row (the table drops `Remote.call`).
        let (dropped, _) = roles.split_at(5);
        let (kept, _) = intercepted.split_at(5);
        assert!(!remote_roles_cover_remote_kernels(
            dropped,
            kept,
            StdlibKernel::ALL
        ));
        // A row naming a kernel outside `Ipe.Remote`.
        let mut stray = roles;
        let mut stray_set = intercepted;
        if let (Some(last), Some(last_k)) = (stray.last_mut(), stray_set.last_mut()) {
            *last = (StdlibKernel::HostBind, RemoteRole::Call);
            *last_k = StdlibKernel::HostBind;
        }
        assert!(!remote_roles_cover_remote_kernels(
            &stray,
            &stray_set,
            StdlibKernel::ALL
        ));
        // The role table out of `REMOTE_INTERCEPTED` order.
        let mut swapped = roles;
        swapped.swap(0, 5);
        assert!(!remote_roles_cover_remote_kernels(
            &swapped,
            &intercepted,
            StdlibKernel::ALL
        ));
    }

    #[test]
    fn remote_kernel_availability_follows_its_role() {
        use crate::Target;
        for kernel in StdlibKernel::ALL {
            let role = kernel.remote_role();
            if kernel.def().qualifier == "Remote" {
                assert!(role.is_some(), "{kernel:?} has no role");
            }
            let Some(role) = role else { continue };
            assert_eq!(
                kernel.available_on(Target::WasmClient),
                role.on_client(),
                "{kernel:?}"
            );
            assert_eq!(
                kernel.available_on(Target::WasmWasi),
                role.on_wasi(),
                "{kernel:?}"
            );
        }
    }

    #[test]
    fn remote_role_admission_per_target() {
        let endpoints = [
            EndpointKind::Public,
            EndpointKind::Authed,
            EndpointKind::SignIn,
            EndpointKind::SignOut,
        ];
        assert!(RemoteRole::Key.on_client());
        assert!(RemoteRole::Key.on_wasi());
        for kind in endpoints {
            assert!(RemoteRole::Endpoint(kind).on_client(), "{kind:?}");
            assert!(RemoteRole::Endpoint(kind).on_wasi(), "{kind:?}");
        }
        assert!(RemoteRole::Call.on_client());
        assert!(!RemoteRole::Call.on_wasi());
        assert!(!StdlibKernel::RemoteCall.available_on(crate::Target::WasmWasi));
    }

    /// The body of the `StdlibKernel` method declared by `signature`, up to its
    /// closing brace at method indentation; empty when absent.
    fn method_body<'a>(source: &'a str, signature: &str) -> &'a str {
        let start = source
            .find(signature)
            .and_then(|at| source.get(at..))
            .unwrap_or_default();
        start
            .find("\n    }\n")
            .and_then(|end| start.get(..end))
            .unwrap_or_default()
    }

    /// Both target allowlists admit `Ipe.Remote` through the role methods only.
    /// A qualifier-wide `"Remote"` arm or a kernel list would admit every
    /// present and future `Remote` kernel regardless of its role.
    #[test]
    fn remote_admission_reads_the_role_methods_only() {
        let source = include_str!("lib.rs");
        for (signature, method) in [
            (
                "fn wasm_client_available(self) -> bool {",
                "RemoteRole::on_client",
            ),
            ("fn wasi_available(self) -> bool {", "RemoteRole::on_wasi"),
        ] {
            let body = method_body(source, signature);
            assert!(!body.is_empty(), "{signature} not found");
            assert!(
                body.contains(&format!("is_some_and({method})")),
                "{signature}"
            );
            assert!(!body.contains("\"Remote\""), "{signature}");
            assert!(!body.contains("Self::Remote"), "{signature}");
        }
    }

    #[test]
    fn split_settings_tripwire_refuses_a_missing_or_stray_row() {
        // A kernel set holding a setting kernel twice cannot fill the mask
        // exactly once per row.
        assert!(!split_settings_cover_setting_kernels(&[
            StdlibKernel::HostBind,
            StdlibKernel::HostBind,
        ]));
        // A kernel set missing a setting kernel leaves its row unseen.
        assert!(!split_settings_cover_setting_kernels(&[
            StdlibKernel::HostBind
        ]));
        assert!(split_settings_cover_setting_kernels(StdlibKernel::ALL));
    }

    use std::collections::HashMap;

    use strum::EnumCount as _;

    use super::StdlibKernel;
    use super::{
        Capability, EndpointKind, RemoteRole, TyShape, capability_result_agrees,
        process_state_result_agrees, remote_roles_cover_remote_kernels, shape_yields_setting,
        split_settings_cover_setting_kernels,
    };

    /// A kernel drawing entropy, reading the clock or reading the environment is
    /// refused a plain result.
    #[test]
    fn a_nondeterministic_kernel_with_a_plain_result_is_refused() {
        const PLAIN: &TyShape = &super::schemes::STRING_TO_STRING_TO_RESULT_ERR_STRING;
        const DEFERRED: &TyShape = &super::schemes::AUTH_SIGN_TOKEN;
        for capability in [Capability::Random, Capability::Clock, Capability::Env] {
            let capability = Some(capability);
            assert!(!capability_result_agrees(capability, Some(PLAIN)));
            assert!(!capability_result_agrees(capability, None));
            assert!(capability_result_agrees(capability, Some(DEFERRED)));
        }
        assert!(capability_result_agrees(None, Some(PLAIN)));
    }

    /// The only plain results the tripwire admits for these capabilities are the
    /// deployment configuration sources.
    #[test]
    fn only_deployment_configuration_reads_the_environment_purely() {
        let plain: Vec<StdlibKernel> = StdlibKernel::ALL
            .iter()
            .copied()
            .filter(|k| !capability_result_agrees(k.capability(), k.scheme_shape()))
            .collect();
        assert_eq!(
            plain,
            [
                StdlibKernel::AppFromEnv,
                StdlibKernel::AppFromEnvRequired,
                StdlibKernel::EnvPublic,
            ]
        );
        assert!(
            plain.iter().all(|k| k.is_deployment_config_source()),
            "a plain environment read outside the configuration sources: {plain:?}"
        );
    }

    /// A kernel reaching process-global state is refused a plain or missing scheme.
    #[test]
    fn a_process_state_kernel_with_a_plain_result_is_refused() {
        const PLAIN: &TyShape = &super::schemes::STRING_TO_STRING_TO_BOOL;
        const DEFERRED: &TyShape = &super::schemes::MONEY_HAS_RATE;
        assert!(!process_state_result_agrees(true, Some(PLAIN)));
        assert!(!process_state_result_agrees(true, None));
        assert!(process_state_result_agrees(true, Some(DEFERRED)));
        assert!(process_state_result_agrees(false, Some(PLAIN)));
        for kernel in [
            StdlibKernel::RateLimitAllow,
            StdlibKernel::MoneySetRate,
            StdlibKernel::MoneyGetRate,
            StdlibKernel::MoneyHasRate,
            StdlibKernel::MoneyClearRates,
        ] {
            assert!(kernel.reaches_process_state(), "{kernel:?}");
        }
    }

    /// Whether `kernel`'s mapper argument `arg` binds a stored element at parameter `param`.
    fn binds(kernel: StdlibKernel, arg: usize, param: usize) -> bool {
        kernel.scheme_shape().is_some_and(|shape| {
            super::mapper_param_binds_stored_element(shape, kernel.def().arity, arg, param)
        })
    }

    /// Every element-feeding higher-order kernel binds its element parameters,
    /// derived from the scheme alone: the `List` family (each list of
    /// `map2`..`map5` binding its own parameter) and the value of the `Dict`
    /// family.
    #[test]
    fn mapper_params_bind_stored_elements() {
        use StdlibKernel as K;
        let bound: &[(K, usize, usize)] = &[
            (K::ListMap, 0, 0),
            (K::ListFilter, 0, 0),
            (K::ListFilterMap, 0, 0),
            (K::ListConcatMap, 0, 0),
            (K::ListAny, 0, 0),
            (K::ListAll, 0, 0),
            (K::ListFind, 0, 0),
            (K::ListFoldl, 0, 0),
            (K::ListFoldr, 0, 0),
            (K::ListIndexedMap, 0, 1),
            (K::ListPartition, 0, 0),
            (K::ListSortBy, 0, 0),
            (K::ListSortWith, 0, 0),
            (K::ListSortWith, 0, 1),
            (K::ListMap2, 0, 0),
            (K::ListMap2, 0, 1),
            (K::ListMap3, 0, 2),
            (K::ListMap4, 0, 3),
            (K::ListMap5, 0, 0),
            (K::ListMap5, 0, 4),
            (K::DictMap, 0, 1),
            (K::DictFilter, 0, 1),
            (K::DictPartition, 0, 1),
            (K::DictFoldl, 0, 1),
            (K::DictFoldr, 0, 1),
        ];
        for &(kernel, arg, param) in bound {
            assert!(
                binds(kernel, arg, param),
                "{kernel:?} arg {arg} param {param}"
            );
        }
    }

    /// A parameter that is not a bare function-admitting stored element binds
    /// nothing: an index, an accumulator, a `Maybe`-wrapped value, a `Dict` key
    /// and a `Set` element (neither ever holds a function), a non-function
    /// argument, and a position past the mapper's own parameters.
    #[test]
    fn non_element_mapper_params_do_not_bind() {
        use StdlibKernel as K;
        let unbound: &[(K, usize, usize)] = &[
            (K::ListIndexedMap, 0, 0),
            (K::ListFoldl, 0, 1),
            (K::DictFoldl, 0, 2),
            (K::DictUpdate, 1, 0),
            (K::DictMap, 0, 0),
            (K::DictFilter, 0, 0),
            (K::DictFoldl, 0, 0),
            (K::DictFoldr, 0, 0),
            (K::SetMap, 0, 0),
            (K::SetFilter, 0, 0),
            (K::SetFoldl, 0, 0),
            (K::ListMap, 1, 0),
            (K::ListMap, 0, 1),
            (K::ListMap, 2, 0),
            (K::ListMap2, 0, 2),
        ];
        for &(kernel, arg, param) in unbound {
            assert!(
                !binds(kernel, arg, param),
                "{kernel:?} arg {arg} param {param}"
            );
        }
    }

    /// `App.fromEnv` / `App.fromEnvRequired` READ a caller-named process
    /// environment variable at startup (`read_env_var` → `std::env::var`), the
    /// same enforceable env axis `System.getenv` / `Env.public` disclose. They
    /// MUST classify as [`Capability::Env`], not `None`: under-reporting an env
    /// read is the dangerous direction (it hides the dependency from the audit
    /// surface and breaks silently under a scrubbed OS jail). Pins the refusal so
    /// a regression to `None` fails here.
    #[test]
    fn app_from_env_kernels_disclose_env_capability() {
        use super::Capability;
        assert_eq!(
            StdlibKernel::AppFromEnv.capability(),
            Some(Capability::Env),
            "App.fromEnv reads the process environment and must disclose Env"
        );
        assert_eq!(
            StdlibKernel::AppFromEnvRequired.capability(),
            Some(Capability::Env),
            "App.fromEnvRequired reads the process environment and must disclose Env"
        );
    }

    /// The build-time coverage predicate refuses every way `ALL` + `UNWIRED`
    /// can fail to cover the enum: a dropped kernel, a dropped exclusion, a
    /// duplicate that keeps the count equal, and a kernel both wired and
    /// excluded. Driven through the same `const fn` the build asserts on, so a
    /// weakened predicate (a bare count, or `true`) goes red here.
    #[test]
    fn coverage_predicate_refuses_a_gap_or_a_double_count() {
        use super::covers_every_variant_exactly_once as covers;
        assert!(covers(StdlibKernel::ALL, StdlibKernel::UNWIRED));
        let wired_but_last = StdlibKernel::ALL
            .split_last()
            .map_or(StdlibKernel::UNWIRED, |(_, init)| init);
        assert!(!covers(wired_but_last, StdlibKernel::UNWIRED), "a gap");
        assert!(
            !covers(
                StdlibKernel::ALL,
                StdlibKernel::UNWIRED.get(..1).unwrap_or_default()
            ),
            "an unlisted exclusion"
        );
        let mut swapped = StdlibKernel::ALL.to_vec();
        if let Some(first) = swapped.first_mut() {
            *first = StdlibKernel::LogDebug;
        }
        assert_ne!(StdlibKernel::ALL.first(), Some(&StdlibKernel::LogDebug));
        assert!(
            !covers(&swapped, StdlibKernel::UNWIRED),
            "a duplicate that keeps the count"
        );
        let mut both = StdlibKernel::ALL.to_vec();
        both.push(StdlibKernel::TaskRun);
        assert!(
            !covers(&both, StdlibKernel::UNWIRED),
            "a kernel wired and excluded"
        );
    }

    /// The build-time `Unbacked` tie refuses every way the scheme column and
    /// `REMOTE_INTERCEPTED` can disagree, and accepts the exact table.
    #[test]
    fn unbacked_tie_refuses_every_disagreement() {
        use super::unbacked_rows_are_intercepted as tie;
        let intercepted = StdlibKernel::REMOTE_INTERCEPTED;
        assert!(tie(StdlibKernel::ALL, &intercepted));
        let short = intercepted.get(1..).unwrap_or_default();
        assert!(!tie(StdlibKernel::ALL, short), "an Unbacked row left out");
        let mut schemed_member = intercepted.to_vec();
        schemed_member.push(StdlibKernel::LogInfo);
        assert!(
            !tie(StdlibKernel::ALL, &schemed_member),
            "a member whose row is Schemed"
        );
        let mut doubled = intercepted.to_vec();
        doubled.extend(intercepted.first());
        assert!(!tie(StdlibKernel::ALL, &doubled), "a duplicated member");
    }

    /// `ALL` must cover every `StdlibKernel` variant except the documented
    /// [`UNWIRED`]. Both Kernel Row invariant suites iterate `ALL`, so
    /// their whole safety rests on `ALL` being exhaustive; this guard is that
    /// safety net.
    ///
    /// The count comes from `strum::EnumCount`, which the compiler regenerates
    /// on every enum edit — a variant added but forgotten in `ALL` (and not
    /// listed as an explicit exclusion) makes `ALL.len() + UNWIRED == COUNT`
    /// false and fails here, before any downstream `ALL`-driven test can pass on
    /// an incomplete registry. It also asserts `ALL` has no duplicate entries and
    /// no exclusion is wrongly also present in `ALL`.
    #[test]
    fn all_covers_every_variant_except_documented_exclusions() {
        for (i, &a) in StdlibKernel::ALL.iter().enumerate() {
            let rest = StdlibKernel::ALL.get(i + 1..).unwrap_or(&[]);
            assert!(
                !rest.contains(&a),
                "{a:?} appears more than once in StdlibKernel::ALL"
            );
        }
        for &excluded in StdlibKernel::UNWIRED {
            assert!(
                !StdlibKernel::ALL.contains(&excluded),
                "{excluded:?} is listed as UNWIRED but is also present in ALL"
            );
        }
        assert_eq!(
            StdlibKernel::ALL.len() + StdlibKernel::UNWIRED.len(),
            StdlibKernel::COUNT,
            "ALL ({}) + UNWIRED ({}) != StdlibKernel::COUNT ({}) — a variant was \
             added to the enum but forgotten in ALL and not listed as an explicit \
             exclusion; every kernel must be either wired in ALL or documented in \
             UNWIRED",
            StdlibKernel::ALL.len(),
            StdlibKernel::UNWIRED.len(),
            StdlibKernel::COUNT,
        );
    }

    /// The unwired aliases are emitted bare too, so their runtime names keep
    /// clear of the user-local images exactly as the wired rows do.
    #[test]
    fn unwired_runtime_names_are_outside_user_locals() {
        for &excluded in StdlibKernel::UNWIRED {
            assert!(
                super::outside_user_local_namespace(excluded.decl().emit),
                "{excluded:?} has a runtime name a user local can spell"
            );
        }
        assert!(super::runtime_names_outside_user_locals(StdlibKernel::ALL));
    }

    /// Each user-local image shape is refused, one step past each accepted
    /// kernel spelling.
    #[test]
    fn user_local_images_are_refused_as_runtime_names() {
        for name in [
            "string_from_int",
            "io_println",
            "a_b",
            "x_1",
            "__ipe_bind_0",
        ] {
            assert!(super::outside_user_local_namespace(name), "{name}");
        }
        for name in [
            "",
            "_",
            "curry2",
            "count",
            "type_",
            "match__",
            "x_",
            "x__",
            "__u_x",
            "__u__x",
            "__u_string_from_int",
        ] {
            assert!(!super::outside_user_local_namespace(name), "{name}");
        }
    }

    /// Every excluded variant carries no runtime-module requirement, closing the
    /// blind spot where a real wired kernel relocated from `ALL` to
    /// `UNWIRED` keeps the count equal and passes the count guard while
    /// silently escaping the scheme/coherence suites.
    #[test]
    fn unwired_variants_carry_no_runtime_module() {
        for &k in StdlibKernel::UNWIRED {
            assert!(
                k.required_runtime_module().is_none(),
                "{k:?} is listed as unwired but declares a runtime module — \
                 it looks like a wired kernel; either add it to ALL or document \
                 the exception explicitly in UNWIRED",
            );
        }
    }

    /// Every wired kernel has a capability decision on its row (the exhaustive
    /// classifying match is total over the whole registry — no panic, no gap).
    /// The compile error on a missing arm is the real drift guarantee; this
    /// asserts the fact is live over `ALL`.
    #[test]
    fn every_wired_kernel_has_a_capability_decision() {
        for k in StdlibKernel::ALL {
            let _ = k.def().capability;
        }
    }

    /// Coherence tripwire: EVERY wired `List`/`Dict`/`Set` kernel carries an
    /// element-capability tag, and no non-collection kernel does. A collection
    /// kernel added without a tag (or a non-collection kernel that accidentally
    /// returns one) is a CI error, mirroring the scheme/arity coherence oracles —
    /// so the storable-element soundness fact can never silently drift as the
    /// stdlib grows.
    #[test]
    fn every_collection_kernel_carries_an_element_capability_tag() {
        for k in StdlibKernel::ALL {
            let is_collection = matches!(k.def().qualifier, "List" | "Dict" | "Set");
            let tag = k.element_capability();
            assert_eq!(
                tag.is_some(),
                is_collection,
                "{k:?} (qualifier {:?}): a List/Dict/Set kernel MUST carry an \
                 element-capability tag and no other kernel may — got tag {tag:?}",
                k.def().qualifier,
            );
        }
    }

    /// The element-equality / element-ordering `List` kernels forbid a function
    /// element; the FRONTIER-CLOSED map/fold/filter family admits it. Pins the
    /// soundness classification so a future retag that would silently let
    /// `Arc<dyn Fn>` reach a `==`/`sort` element bound (a cargo-fail) fails this
    /// test instead.
    #[test]
    fn equality_and_ordering_kernels_forbid_a_function_element() {
        use super::ElementCapability;
        assert_eq!(
            StdlibKernel::ListMember.element_capability(),
            Some(ElementCapability::RequiresPartialEq)
        );
        assert_eq!(
            StdlibKernel::ListUnique.element_capability(),
            Some(ElementCapability::RequiresPartialEq)
        );
        assert_eq!(
            StdlibKernel::ListSort.element_capability(),
            Some(ElementCapability::RequiresOrd)
        );
        assert_eq!(
            StdlibKernel::ListMaximum.element_capability(),
            Some(ElementCapability::RequiresOrd)
        );
        // The frontier-closed map/fold/filter family is sound over a function
        // element (`retype_collection_element_param` aligns the mapper carrier).
        assert_eq!(
            StdlibKernel::ListMap.element_capability(),
            Some(ElementCapability::CloneOk)
        );
        assert_eq!(
            StdlibKernel::ListFoldl.element_capability(),
            Some(ElementCapability::CloneOk)
        );
        assert!(
            ElementCapability::RequiresPartialEq.forbids_function_element()
                && ElementCapability::RequiresOrd.forbids_function_element()
                && !ElementCapability::CloneOk.forbids_function_element()
        );
    }

    /// A kernel comparing its element declares `PARTIAL_EQ` on the element variable.
    ///
    /// The element-capability gate and the runtime-bound table state one fact
    /// twice (defence in depth); this pins them together, both ways, over the
    /// `List` element (var 0). A `Cache` key also carries `PARTIAL_EQ` on var 0
    /// but is not a collection element, so the reverse direction is `List`-only.
    #[test]
    fn requires_partial_eq_declares_partial_eq() {
        use super::{ElementCapability, RuntimeBounds};
        for kernel in StdlibKernel::ALL.iter().copied() {
            let compares =
                kernel.element_capability() == Some(ElementCapability::RequiresPartialEq);
            let element_eq = kernel
                .runtime_bounds()
                .iter()
                .any(|(var, bounds)| *var == 0 && bounds.contains(RuntimeBounds::PARTIAL_EQ));
            assert!(
                !compares || element_eq,
                "{kernel:?}: `RequiresPartialEq` needs a `PARTIAL_EQ` row on its element"
            );
            assert!(
                !element_eq || kernel.def().qualifier != "List" || compares,
                "{kernel:?}: a `PARTIAL_EQ` element row needs `RequiresPartialEq`"
            );
        }
    }

    /// The mapper frontier is derived from each scheme: over every wired kernel,
    /// exactly the kernels feeding a stored element into a parameter the
    /// lowerer cannot re-carrier stay `MapperFrontierOpen` (fail-closed
    /// IPE-L0134) — only `Dict.update`'s `Maybe v` — and every graduated
    /// mapper kernel is `CloneOk`, the `Set` higher-order family included: its
    /// `Ord`-bound element admits no function, so it feeds none to a mapper.
    #[test]
    fn open_frontier_mapper_kernels_forbid_a_function_element() {
        use super::ElementCapability;
        use StdlibKernel as K;
        let mut got_open: Vec<K> = K::ALL
            .iter()
            .copied()
            .filter(|k| k.element_capability() == Some(ElementCapability::MapperFrontierOpen))
            .collect();
        let mut expected_open = [K::DictUpdate];
        expected_open.sort_by_key(|k| format!("{k:?}"));
        got_open.sort_by_key(|k| format!("{k:?}"));
        assert_eq!(
            got_open,
            expected_open.to_vec(),
            "open-frontier set drifted"
        );
        for k in [
            K::ListPartition,
            K::ListMap2,
            K::ListMap3,
            K::ListMap4,
            K::ListMap5,
            K::ListSortBy,
            K::ListSortWith,
            K::DictMap,
            K::DictFoldl,
            K::DictFoldr,
            K::DictFilter,
            K::DictPartition,
            K::SetMap,
            K::SetFilter,
            K::SetFoldl,
            K::SetFoldr,
            K::SetPartition,
        ] {
            assert_eq!(
                k.element_capability(),
                Some(ElementCapability::CloneOk),
                "{k:?} feeds only re-carriered mapper parameters and must be CloneOk"
            );
        }
        assert!(ElementCapability::MapperFrontierOpen.forbids_function_element());
        assert!(super::mapper_capabilities_match_their_schemes(K::ALL));
    }

    /// The storage slots are exactly the positions the lowerer flips to the
    /// `Arc` carrier: a `List`/`Set` element and a `Dict` value, never a `Dict`
    /// key or a `Maybe`/`Result` payload; a `Set` element admits no function.
    #[test]
    fn storage_slots_match_the_lowerer_flips() {
        use super::{BuiltinTag as T, slot_admits_function, storage_slot};
        assert!(storage_slot(T::List, 0) && storage_slot(T::Set, 0) && storage_slot(T::Dict, 1));
        assert!(
            !storage_slot(T::Dict, 0) && !storage_slot(T::Maybe, 0) && !storage_slot(T::List, 1)
        );
        assert!(!storage_slot(T::Result, 0) && !storage_slot(T::Result, 1));
        assert!(slot_admits_function(T::List, 0) && slot_admits_function(T::Dict, 1));
        assert!(!slot_admits_function(T::Set, 0) && !slot_admits_function(T::Dict, 0));
    }

    /// Only `Server.mountApp` mounts a web app: an embed builds a handle and serves nothing.
    #[test]
    fn mounting_kernels_are_exactly_server_mount_app() {
        let mounting: Vec<StdlibKernel> = StdlibKernel::ALL
            .iter()
            .copied()
            .filter(|k| k.mounts_web_app())
            .collect();
        assert_eq!(mounting, vec![StdlibKernel::ServerMountApp]);
    }

    /// The listener column marks exactly the four serving kernels, each with its port source.
    #[test]
    fn serving_kernels_are_exactly_the_four() {
        use super::{SERVING_KERNELS, ServedListenerKind, serving_kernels_agree};
        let serving: Vec<StdlibKernel> = StdlibKernel::ALL
            .iter()
            .copied()
            .filter(|k| k.def().serves.is_some())
            .collect();
        assert_eq!(serving, SERVING_KERNELS.to_vec());
        assert_eq!(
            StdlibKernel::ServerListen.def().serves,
            Some(ServedListenerKind::ServerPortArg)
        );
        for web in [StdlibKernel::WebApp, StdlibKernel::WebAppWith] {
            assert_eq!(web.def().serves, Some(ServedListenerKind::WebHost));
        }
        // A static render and an embed bind nothing.
        assert_eq!(StdlibKernel::WebEmbed.def().serves, None);
        assert_eq!(StdlibKernel::WebRenderStatic.def().serves, None);
        // The agreement check refuses a list that drops or adds a kernel.
        assert!(serving_kernels_agree(StdlibKernel::ALL, &SERVING_KERNELS));
        assert!(!serving_kernels_agree(
            StdlibKernel::ALL,
            &[StdlibKernel::ServerListen, StdlibKernel::WebApp]
        ));
        assert!(!serving_kernels_agree(
            StdlibKernel::ALL,
            &[
                StdlibKernel::ServerListen,
                StdlibKernel::WebApp,
                StdlibKernel::WebAppWith,
                StdlibKernel::WebEmbed
            ]
        ));
        assert!(!serving_kernels_agree(
            &[StdlibKernel::ServerListen],
            &SERVING_KERNELS
        ));
    }

    /// One representative kernel per effect family maps to the right capability,
    /// and a pure kernel maps to `None`.
    #[test]
    fn effect_kernels_map_to_their_capability() {
        use super::{Capability, WebCapability};
        let js_raw = Some(Capability::JsPort(WebCapability::Raw));
        // A representative kernel per family paired with the capability its `def()`
        // row must project. Notes on the non-obvious rows:
        //   - `Env.public` reads the live process environment on native, so it
        //     discloses the env axis like `System.getenv` (wasm32 over-reports).
        //   - `CustomElement.node` ships browser JS → the `custom-element` axis.
        //   - the `Js.*` / session-stream ops exchange typed data with page JS →
        //     the `js-port:raw` uncharacterised-floor axis (the kernel cannot see
        //     the hand-written JS's target Web API).
        //   - Auth kernels over a live `Db` handle disclose `database`;
        //     `Auth.signToken` mints a random `jti`, `Auth.verifyToken` reads the
        //     clock for `exp`/`nbf`.
        //   - the password hash kernels draw a salt; the flat `Jwt` decoders
        //     read the clock for `exp`/`nbf`; `Time.timeString` formats the
        //     instant its caller passes in.
        let cases: &[(StdlibKernel, Option<Capability>)] = &[
            (StdlibKernel::HttpGet, Some(Capability::Network)),
            (StdlibKernel::ServerListen, Some(Capability::Network)),
            (StdlibKernel::EmailSend, Some(Capability::Network)),
            (StdlibKernel::FileReadFile, Some(Capability::Filesystem)),
            (StdlibKernel::PathAbsolute, Some(Capability::Filesystem)),
            (StdlibKernel::PathUnder, None),
            (StdlibKernel::DbQuery, Some(Capability::Database)),
            (StdlibKernel::DbDecString, Some(Capability::Database)),
            (StdlibKernel::SystemGetenv, Some(Capability::Env)),
            (StdlibKernel::TimeNow, Some(Capability::Clock)),
            (StdlibKernel::RandomInt, Some(Capability::Random)),
            (StdlibKernel::UuidV4, Some(Capability::Random)),
            (StdlibKernel::StringToUpper, None),
            (StdlibKernel::LogInfo, None),
            (StdlibKernel::IoPrintln, None),
            (StdlibKernel::DebugLog, None),
            (StdlibKernel::EnvPublic, Some(Capability::Env)),
            (StdlibKernel::UiWidget, Some(Capability::CustomElement)),
            (StdlibKernel::JsSend, js_raw),
            (StdlibKernel::JsSubscribe, js_raw),
            (StdlibKernel::JsRequest, js_raw),
            (StdlibKernel::JsOpenSession, js_raw),
            (StdlibKernel::JsSessionFrames, js_raw),
            (StdlibKernel::JsSendToSession, js_raw),
            (StdlibKernel::JsCloseSession, js_raw),
            (StdlibKernel::AuthRegister, Some(Capability::Database)),
            (StdlibKernel::AuthLogin, Some(Capability::Database)),
            (StdlibKernel::AuthSetRole, Some(Capability::Database)),
            (StdlibKernel::AuthSignToken, Some(Capability::Random)),
            (StdlibKernel::AuthVerifyToken, Some(Capability::Clock)),
            (StdlibKernel::AuthHashPassword, Some(Capability::Random)),
            (
                StdlibKernel::AuthHashPasswordBcrypt,
                Some(Capability::Random),
            ),
            (StdlibKernel::JwtDecodeHs256, Some(Capability::Clock)),
            (StdlibKernel::JwtDecodeRs256, Some(Capability::Clock)),
            (StdlibKernel::TimeTimeString, None),
            // An AEAD seal draws its nonce; an open draws nothing.
            (StdlibKernel::CryptoAesGcmEncrypt, Some(Capability::Random)),
            (
                StdlibKernel::CryptoChacha20Encrypt,
                Some(Capability::Random),
            ),
            (StdlibKernel::CryptoAesGcmDecrypt, None),
            (StdlibKernel::CryptoChacha20Decrypt, None),
        ];

        for (kernel, expected) in cases {
            assert_eq!(kernel.def().capability, *expected, "{kernel:?}");
        }
    }

    /// Every `Ipe.File` kernel (qualifier `"File"`) touches the disk, so each
    /// discloses the `filesystem` axis: a new read or write kernel classified
    /// under any other arm would run under a manifest that never granted it.
    #[test]
    fn every_file_kernel_discloses_the_filesystem_capability() {
        use super::Capability;
        let file_kernels: Vec<&StdlibKernel> = StdlibKernel::ALL
            .iter()
            .filter(|k| k.decl().qualifier == "File")
            .collect();
        assert!(
            !file_kernels.is_empty(),
            "no `File` kernel found: the qualifier moved"
        );
        for k in file_kernels {
            assert_eq!(
                k.def().capability,
                Some(Capability::Filesystem),
                "{k:?} must disclose `filesystem`"
            );
        }
    }

    /// Every `Ipe.Http` kernel (qualifier `"Http"`) outside the ungated
    /// `http_method` module is reported by `is_http_client()`.
    ///
    /// That predicate is what gates declaring `http_client` and linking
    /// `reqwest` in the emitted crate. A new `Http.*` kernel that forgets the
    /// predicate would emit a `http_client` symbol into a crate that declares
    /// neither the module nor the dependency (E0433 at `cargo build`); this test
    /// fails the instant that happens. The two method converters live in the
    /// ungated `http_method` module, so they must NOT pull the client. The
    /// `Ipe.Http.Stream` relay kernels use the distinct `"HttpStream"` qualifier
    /// and are intentionally NOT covered (they ride the server surface).
    #[test]
    fn every_http_kernel_is_reported_as_http_client() {
        let in_http_method = [
            StdlibKernel::HttpMethodFromString,
            StdlibKernel::HttpMethodToString,
        ];
        for k in in_http_method {
            assert!(
                !k.is_http_client(),
                "{k:?} lives in the ungated `http_method` module and must not pull `http_client`"
            );
        }
        for k in StdlibKernel::ALL {
            if k.decl().qualifier == "Http" && !in_http_method.contains(k) {
                assert!(
                    k.is_http_client(),
                    "{k:?} is an `Ipe.Http` kernel (emits `{}` in http_client) but \
                     is_http_client() is false — the emitted crate would fail to link reqwest",
                    k.decl().emit
                );
            }
        }
    }

    /// Every `Ipe.Url` kernel emits a symbol into the `url` runtime module (a
    /// consumer of the `url` crate and its large `idna` → ICU4X subtree), so
    /// `qualifier == "Url"` MUST imply `is_url()`, and no other qualifier may
    /// report `is_url()`. The lookalike `String.isUrl` (qualifier `"String"`,
    /// structural parse, no `url` crate) and `Encoding.urlEncode` / `urlDecode` /
    /// `percentDecode` (qualifier `"Encoding"`) are deliberately excluded.
    /// Both directions are asserted, so a new `Url.*` kernel the predicate
    /// forgets — or an unrelated kernel wrongly claimed — fails the instant the
    /// two disagree.
    #[test]
    fn url_predicate_tracks_url_qualifier() {
        for k in StdlibKernel::ALL {
            let is_url_qualifier = k.decl().qualifier == "Url";
            assert_eq!(
                k.is_url(),
                is_url_qualifier,
                "{k:?}: is_url()={} but qualifier==\"Url\" is {} — the emitted crate \
                 would either fail to declare the url module (E0433) or pull the url \
                 crate into a program that never parses a URL",
                k.is_url(),
                is_url_qualifier,
            );
        }
    }

    /// The async-runtime classification is FAIL-CLOSED: a kernel counts as
    /// reactor-requiring unless its whole qualifier is on the proven-pure
    /// whitelist (or it is a pure member of a mixed family). This test pins the
    /// classification against a hand-audited ground truth for every wired
    /// kernel, so a new kernel — or a rename that moves one across the boundary
    /// — cannot silently flip a program onto the wrong executor. The invariant
    /// the whole increment rests on: a kernel that `requires_async_runtime()`
    /// reports `false` for MUST resolve its future without the tokio reactor
    /// (else a synchronous `fn main` would park forever on an op that never
    /// fires).
    #[test]
    fn async_runtime_classification_is_fail_closed() {
        // Ground truth is an INDEPENDENT hand-audited enumeration of the
        // reactor-FREE kernels — not a copy of the production qualifier formula.
        // A kernel is reactor-free iff its runtime denotation drives its future
        // to `Ready` without a tokio timer, socket, spawn, or `spawn_blocking`
        // offload. Every kernel NOT listed here must classify reactor-requiring;
        // in particular the mixed-family reactor members (`Time.sleep`,
        // `Time.every`, `System.loadEnv`, the reactor `Task` combinators) are
        // absent, so this table catches the exact drift — a new reactor member
        // under a mixed qualifier wrongly admitted as pure — that the invariant
        // guards. The listed pure members of `Time` / `System` were each audited
        // against their runtime source.
        let reactor_free = |k: StdlibKernel| -> bool {
            let pure_time_system = matches!(
                k,
                StdlibKernel::TimeNow
                    | StdlibKernel::TimeUnixMillis
                    | StdlibKernel::TimeTimeString
                    | StdlibKernel::TimeIsLeapYear
                    | StdlibKernel::TimeDaysInMonth
                    | StdlibKernel::TimeFormat
                    | StdlibKernel::TimeFormatHTTP
                    | StdlibKernel::TimeFormatISO8601
                    | StdlibKernel::TimeFormatRFC3339
                    | StdlibKernel::TimeAddMillis
                    | StdlibKernel::TimeDiffMillis
                    | StdlibKernel::SystemArgs
                    | StdlibKernel::SystemGetenv
                    | StdlibKernel::SystemGetenvOr
                    | StdlibKernel::SystemGetArg
                    | StdlibKernel::SystemGetenvInt
                    | StdlibKernel::SystemGetenvBool
                    | StdlibKernel::SystemSetenv
                    | StdlibKernel::SystemUnsetenv
                    | StdlibKernel::SystemCwd
                    | StdlibKernel::SystemExit
            );
            // The families that are pure in whole: every member resolves without
            // the reactor. Distinct from the qualifier list in production only
            // in that this test re-derives it from the audited-purity judgement
            // rather than reading the production constant.
            let pure_whole_family = matches!(
                k.decl().qualifier,
                "Log"
                    | "String"
                    | "Char"
                    | "List"
                    | "Basics"
                    | "Maybe"
                    | "Result"
                    | "Math"
                    | "Bitwise"
                    | "Dict"
                    | "Set"
                    | "Bytes"
                    | "Encoding"
                    | "JsonEnc"
                    | "JsonDec"
                    | "JsonDecP"
                    | "Uuid"
                    | "Decimal"
                    | "Money"
                    | "Secret"
                    | "Regex"
                    | "Path"
                    | "Locale"
                    | "Error"
                    | "CssSafety"
                    | "Random"
                    | "Io"
                    | "Sql"
            );
            // A hidden terminal read restores echo through the stop-signal
            // relay, which runs on the reactor.
            (pure_time_system || pure_whole_family) && !matches!(k, StdlibKernel::IoReadSecret)
        };
        for k in StdlibKernel::ALL {
            let q = k.decl().qualifier;
            let expected_async = !reactor_free(*k);
            assert_eq!(
                k.requires_async_runtime(),
                expected_async,
                "{k:?} (qualifier {q:?}): requires_async_runtime()={} but the audited \
                 ground truth is {expected_async}. A pure kernel wrongly marked async only \
                 keeps tokio (safe); a reactor kernel wrongly marked pure would emit a \
                 synchronous `fn main` that HANGS on a reactor op — re-audit the runtime impl \
                 before changing the whitelist.",
                k.requires_async_runtime(),
            );
        }
    }

    /// The mixed-family drift the fail-closed invariant exists to catch: the
    /// reactor-driven members of `Time` / `System` must classify
    /// reactor-requiring, and admitting their family by qualifier would silently
    /// demote them. This pins each reactor member directly (independent of the
    /// whitelist formula) and asserts a representative pure member of the same
    /// family stays admitted, so a regression that re-adds `Time` / `System` to
    /// the whole-family qualifier list fails here.
    #[test]
    fn mixed_family_reactor_members_are_not_admitted_by_qualifier() {
        for reactor in [
            StdlibKernel::TimeSleep,
            StdlibKernel::TimeEvery,
            StdlibKernel::SystemLoadEnv,
        ] {
            assert!(
                reactor.requires_async_runtime(),
                "{reactor:?} drives the tokio reactor but was classified pure — a mixed \
                 family admitted by qualifier would emit a synchronous `fn main` that HANGS"
            );
        }
        for pure in [StdlibKernel::TimeNow, StdlibKernel::SystemGetenv] {
            assert!(
                !pure.requires_async_runtime(),
                "{pure:?} is a proven-pure member of a mixed family and must stay admitted"
            );
        }
    }

    /// The fail-closed default itself: a synthetic qualifier that is not on the
    /// whitelist must classify as reactor-requiring. Guards against a future
    /// refactor that inverts the default arm.
    #[test]
    fn unknown_qualifier_defaults_to_async() {
        for k in StdlibKernel::ALL {
            let q = k.decl().qualifier;
            // Every Db/Http/Server/Web kernel is a known reactor surface; assert
            // the default arm keeps them async (they are never on the pure list).
            if matches!(q, "Db" | "Http" | "Server" | "Web" | "File" | "Cmd" | "Sub") {
                assert!(
                    k.requires_async_runtime(),
                    "{k:?} (qualifier {q:?}) is a reactor surface but was classified pure — \
                     the fail-closed default arm has regressed"
                );
            }
        }
    }

    /// Every `Ipe.Config` kernel whose emitted symbol lives in the
    /// `config_decode` runtime module MUST be reported by `is_config()`, which
    /// gates declaring `config_decode` and linking `toml` + `serde_yaml`. A
    /// `config_decode` symbol is exactly one whose emit name starts with
    /// `config_`. Both directions are asserted, so a `Config` kernel whose emit
    /// symbol and predicate disagree fails this test.
    #[test]
    fn config_predicate_tracks_config_decode_residency() {
        for k in StdlibKernel::ALL {
            let decl = k.decl();
            if decl.qualifier != "Config" {
                continue;
            }
            let lives_in_config_decode = decl.emit.starts_with("config_");
            assert_eq!(
                k.is_config(),
                lives_in_config_decode,
                "{k:?} emits `{}`: is_config()={} but config_decode residency={} — \
                 the emitted crate would either fail to declare config_decode (E0433) \
                 or pull toml/serde_yaml into a JSON-only program",
                decl.emit,
                k.is_config(),
                lives_in_config_decode,
            );
        }
    }

    /// A format-independent decoder combinator has one registry row, under `JsonDec`: `Config` owns only the format front-ends.
    #[test]
    fn faces_share_one_decoder_row() {
        for k in StdlibKernel::ALL {
            if k.decl().qualifier == "Config" {
                assert!(
                    matches!(
                        k,
                        StdlibKernel::ConfigDecodeToml
                            | StdlibKernel::ConfigDecodeYaml
                            | StdlibKernel::ConfigDecodeJson
                            | StdlibKernel::ConfigLoadFromFile
                    ),
                    "{k:?} is a decoder combinator: give it a `JsonDec` row and alias it from `Ipe.Config`"
                );
            }
        }
    }

    /// Every `Ipe.Compression` kernel emits a symbol into the `compression`
    /// runtime module (the sole consumer of `flate2` + `zstd`), so `qualifier ==
    /// "Compression"` MUST imply `is_compression()`, and no other qualifier may
    /// report `is_compression()`. Both directions are asserted, so a new
    /// `Compression.*` kernel that the predicate forgets — or an unrelated kernel
    /// wrongly claimed — fails this test the instant the two disagree.
    #[test]
    fn compression_predicate_tracks_compression_qualifier() {
        for k in StdlibKernel::ALL {
            let is_compression_qualifier = k.decl().qualifier == "Compression";
            assert_eq!(
                k.is_compression(),
                is_compression_qualifier,
                "{k:?}: is_compression()={} but qualifier==\"Compression\" is {} — \
                 the emitted crate would either fail to declare the compression module \
                 (E0433) or pull flate2/zstd into a program that never compresses",
                k.is_compression(),
                is_compression_qualifier,
            );
        }
    }

    /// Every `Ipe.Csv` kernel emits a symbol into the `csv` runtime module (the
    /// sole consumer of the `csv` crate), so `qualifier == "Csv"` MUST imply
    /// `is_csv()`, and no other qualifier may report `is_csv()`. Both directions
    /// are asserted, so a new `Csv.*` kernel that the predicate forgets — or an
    /// unrelated kernel wrongly claimed — fails this test the instant the two
    /// disagree.
    #[test]
    fn csv_predicate_tracks_csv_qualifier() {
        for k in StdlibKernel::ALL {
            let is_csv_qualifier = k.decl().qualifier == "Csv";
            assert_eq!(
                k.is_csv(),
                is_csv_qualifier,
                "{k:?}: is_csv()={} but qualifier==\"Csv\" is {} — \
                 the emitted crate would either fail to declare the csv module \
                 (E0433) or pull the csv crate into a program that never parses CSV",
                k.is_csv(),
                is_csv_qualifier,
            );
        }
    }

    /// Every non-TEA `Ipe.Time` kernel keys the `uses_time` gate that selects
    /// the `time-core` Cargo feature (and the `chrono` dependency). So `qualifier
    /// == "Time" && !is_tea()` MUST imply `is_time()`, and no other kernel may
    /// report `is_time()`. `Time.every` is TEA, excluded on both sides. Both
    /// directions are asserted, so a new `Time.*` kernel the predicate forgets —
    /// or an unrelated kernel wrongly claimed — fails the instant the two
    /// disagree.
    #[test]
    fn time_predicate_tracks_non_tea_time_qualifier() {
        for k in StdlibKernel::ALL {
            let is_time_qualifier = k.decl().qualifier == "Time" && !k.is_tea();
            assert_eq!(
                k.is_time(),
                is_time_qualifier,
                "{k:?}: is_time()={} but (qualifier==\"Time\" && !is_tea()) is {} — \
                 a Time-using program would either drop chrono it needs or a \
                 non-Time program would pull it",
                k.is_time(),
                is_time_qualifier,
            );
        }
    }

    /// Every `Ipe.Log` kernel reaches the `log.rs` runtime module — the sole
    /// always-emittable consumer of `chrono` (its RFC3339-nano timestamp), gated
    /// behind the `log` feature. So `is_log()` MUST report exactly
    /// `qualifier == "Log"`, and no other qualifier may — in particular NOT
    /// `Debug.log` (qualifier "Debug"), whose `debug.rs` body is a pure
    /// `IpeStringify` passthrough with no `chrono`. Both directions asserted, so a
    /// new `Log.*` kernel the predicate forgets — or an unrelated kernel wrongly
    /// claimed — drops `chrono`/`log.rs` a program needs (E0433) or pulls it into
    /// a program that does not.
    #[test]
    fn log_predicate_tracks_log_qualifier() {
        for k in StdlibKernel::ALL {
            // `Log.level` shares the `Log` qualifier but emits its symbol into
            // `app_config` (a runtime-config setting builder), NOT `log.rs`, so
            // it does not pull `chrono`/`log.rs` — the sole carve-out, mirroring
            // the `web_predicate` PubSub carve-out.
            let is_log_module_kernel =
                k.decl().qualifier == "Log" && !matches!(k, StdlibKernel::LogLevelSetting);
            assert_eq!(
                k.is_log(),
                is_log_module_kernel,
                "{k:?}: is_log()={} but log-module residency is {} — \
                 a Log-using program would drop the `log`/`chrono` surface it needs \
                 or a non-Log program (e.g. one calling Debug.log) would pull it",
                k.is_log(),
                is_log_module_kernel,
            );
        }
    }

    /// Every `Ipe.Decimal` and `Ipe.Money` kernel reaches the `decimal.rs` /
    /// `money.rs` runtime modules — the sole consumers of the `rust_decimal` crate,
    /// gated behind the `decimal` feature. So `is_decimal()` MUST report exactly
    /// `qualifier ∈ {"Decimal", "Money"}`, and no other qualifier may. Both
    /// directions asserted, so a new `Decimal.*`/`Money.*` kernel the predicate
    /// forgets drops `rust_decimal` a program needs (E0433), or an unrelated kernel
    /// wrongly claimed pulls it into a program that does not.
    #[test]
    fn decimal_predicate_tracks_decimal_money_qualifiers() {
        for k in StdlibKernel::ALL {
            let is_decimal_qualifier =
                k.decl().qualifier == "Decimal" || k.decl().qualifier == "Money";
            assert_eq!(
                k.is_decimal(),
                is_decimal_qualifier,
                "{k:?}: is_decimal()={} but qualifier∈{{Decimal,Money}} is {} — \
                 a Decimal/Money-using program would drop the `rust_decimal` surface \
                 it needs or a non-Decimal program would pull it",
                k.is_decimal(),
                is_decimal_qualifier,
            );
        }
    }

    /// Exactly the five `Ipe.Char` `General_Category` predicates
    /// (`isAlpha`/`isUnicodeDigit`/`isLower`/`isUpper`/`isAlphaNum`) reach the
    /// `char_category.rs` runtime module — the sole consumer of the
    /// `unicode-general-category` table, gated behind the `char-category` feature.
    /// So `is_char_category()` MUST report exactly those five and NO other kernel —
    /// in particular NOT the std-only `Char` kernels (`isDigit`/`isHexDigit`/
    /// `isOctDigit`/`toLower`/`toUpper`/`toCode`/`fromCode`), whose `char_kernel.rs` bodies use
    /// Rust std alone. Both directions asserted, so a category predicate the
    /// method forgets drops `unicode-general-category` a program needs (E0433), or
    /// a std-only `Char` kernel wrongly claimed pulls the crate into a program that
    /// (correctly) reaches only `char_kernel.rs`.
    #[test]
    fn char_category_predicate_tracks_category_kernels() {
        for k in StdlibKernel::ALL {
            let is_category = matches!(
                k,
                StdlibKernel::CharIsAlpha
                    | StdlibKernel::CharIsUnicodeDigit
                    | StdlibKernel::CharIsLower
                    | StdlibKernel::CharIsUpper
                    | StdlibKernel::CharIsAlphaNum
            );
            assert_eq!(
                k.is_char_category(),
                is_category,
                "{k:?}: is_char_category()={} but the category-kernel set membership \
                 is {} — a General_Category-using program would drop the \
                 `unicode-general-category` surface it needs or a std-only Char \
                 program would pull it",
                k.is_char_category(),
                is_category,
            );
        }
    }

    /// Every `Ipe.Regex` kernel — plus `String.isUrl`, whose validator body lives
    /// in `regex_kernel.rs` — reaches the gated `regex_kernel` runtime module (the
    /// sole consumer of the `regex` crate). So `is_regex()` MUST report exactly
    /// `qualifier == "Regex" || StringIsUrl`, and nothing else. Both directions
    /// are asserted: a new `Regex.*` kernel the predicate forgets — or an
    /// unrelated kernel wrongly claimed — drops `regex` a program needs or pulls
    /// it into a program that does not.
    #[test]
    fn regex_predicate_tracks_regex_module_residency() {
        for k in StdlibKernel::ALL {
            let lives_in_regex_module =
                k.decl().qualifier == "Regex" || matches!(k, StdlibKernel::StringIsUrl);
            assert_eq!(
                k.is_regex(),
                lives_in_regex_module,
                "{k:?}: is_regex()={} but (qualifier==\"Regex\" || StringIsUrl) is {} — \
                 the emitted crate would either drop the `regex` crate it needs \
                 (E0433) or pull it into a program that reaches neither Regex nor \
                 String.isUrl",
                k.is_regex(),
                lives_in_regex_module,
            );
        }
    }

    /// Every `Ipe.Uuid` kernel reaches the gated `uuid_kernel` runtime module (the
    /// sole consumer of the `uuid` crate as a runtime module). So `is_uuid()` MUST
    /// report exactly `qualifier == "Uuid"`, and no other qualifier may. Both
    /// directions asserted.
    #[test]
    fn uuid_predicate_tracks_uuid_qualifier() {
        for k in StdlibKernel::ALL {
            let is_uuid_qualifier = k.decl().qualifier == "Uuid";
            assert_eq!(
                k.is_uuid(),
                is_uuid_qualifier,
                "{k:?}: is_uuid()={} but qualifier==\"Uuid\" is {} — \
                 a Uuid-using program would drop the `uuid` crate it needs or a \
                 non-Uuid program would pull it",
                k.is_uuid(),
                is_uuid_qualifier,
            );
        }
    }

    /// Every `Ipe.Random` kernel reaches the gated `random.rs` runtime module. So
    /// `is_random()` MUST report exactly `qualifier == "Random"`, and no other
    /// qualifier may. Both directions asserted, so a new `Random.*` kernel the
    /// predicate forgets — or an unrelated kernel wrongly claimed — fails the
    /// instant the two disagree (the module would be dropped for a program that
    /// needs it, E0433).
    #[test]
    fn random_predicate_tracks_random_qualifier() {
        for k in StdlibKernel::ALL {
            let is_random_qualifier = k.decl().qualifier == "Random";
            assert_eq!(
                k.is_random(),
                is_random_qualifier,
                "{k:?}: is_random()={} but qualifier==\"Random\" is {} — \
                 a Random-using program would drop the `random` module it needs or \
                 a non-Random program would pull it",
                k.is_random(),
                is_random_qualifier,
            );
        }
    }

    /// Every HEAVY `Ipe.Crypto` kernel emits a symbol into the gated `crypto`
    /// runtime module (the sole consumer of `sha1` / `md-5` / `aes-gcm` /
    /// `chacha20poly1305` / `pbkdf2`), so `is_crypto()` MUST report exactly those
    /// kernels — and NONE of the `crypto_core` floor kernels (SHA-2
    /// hash/HMAC, RSA sign/verify, constant-time compare, the entropy pair, the
    /// `Key`/`Mac` newtypes). The residency is content-addressed off the emit
    /// symbol: a `crypto` (heavy) symbol is exactly one that names a legacy
    /// checksum (`crypto_sha1` / `crypto_md5`), an AEAD op (`aes_gcm` /
    /// `chacha20` in the name), or a PBKDF2 key derivation
    /// (`_key_from_password`). Both directions are asserted, so a new `Crypto.*`
    /// kernel added on either side of the split fails the instant its emit symbol
    /// and predicate disagree — mis-gating a floor kernel (E0433 for a program
    /// using only `Crypto.sha256`) or pulling the heavy AEAD crates into a
    /// hash-only program.
    #[test]
    fn crypto_predicate_tracks_heavy_module_residency() {
        for k in StdlibKernel::ALL {
            let emit = k.decl().emit;
            let lives_in_heavy_crypto = emit == "crypto_sha1"
                || emit == "crypto_md5"
                || emit.contains("hmac_sha1")
                || emit.contains("rsa")
                || emit.contains("public_key")
                || emit.contains("aes_gcm")
                || emit.contains("chacha20")
                || emit.contains("_key_from_password");
            assert_eq!(
                k.is_crypto(),
                lives_in_heavy_crypto,
                "{k:?} emits `{emit}`: is_crypto()={} but heavy-crypto residency={} — \
                 the emitted crate would either fail to declare the crypto module (E0433) \
                 or pull sha1/md-5/aes-gcm/chacha20poly1305/pbkdf2 into a program that \
                 uses only the always-on crypto_core floor",
                k.is_crypto(),
                lives_in_heavy_crypto,
            );
        }
    }

    /// Every crypto-floor kernel emits a symbol into `crypto_core.rs` (the sole
    /// consumer of `sha2` / `hmac` / the `subtle` compare once `crypto-core`
    /// gates them), so `is_crypto_core()` MUST
    /// report exactly the kernels whose emit symbol resides there — and NONE of
    /// the heavy `crypto.rs` kernels. Residency is content-addressed off the emit
    /// symbol, the SAME discipline `crypto_predicate_tracks_heavy_module_residency`
    /// uses for the heavy side: a floor symbol is one under the
    /// `Crypto` / `Key` / `Mac` qualifiers that is NOT a heavy residency
    /// (`crypto_sha1` / `crypto_md5`, an AEAD op — `aes_gcm` / `chacha20` in the
    /// name — or a PBKDF2 derivation, `_key_from_password`). Both directions are
    /// asserted, so mis-gating a floor kernel (E0433 for a program using only
    /// `Crypto.sha256`) or wrongly claiming a heavy kernel fails the instant the
    /// emit symbol and the predicate disagree.
    #[test]
    fn crypto_core_predicate_tracks_floor_module_residency() {
        for k in StdlibKernel::ALL {
            let decl = k.decl();
            let emit = decl.emit;
            let qual = decl.qualifier;
            let heavy = emit == "crypto_sha1"
                || emit == "crypto_md5"
                || emit.contains("hmac_sha1")
                || emit.contains("rsa")
                || emit.contains("public_key")
                || emit.contains("aes_gcm")
                || emit.contains("chacha20")
                || emit.contains("_key_from_password");
            let lives_in_floor = (qual == "Crypto" || qual == "Key" || qual == "Mac") && !heavy;
            assert_eq!(
                k.is_crypto_core(),
                lives_in_floor,
                "{k:?} emits `{emit}` (qualifier `{qual}`): is_crypto_core()={} but \
                 crypto_core residency={} — the emitted crate would either fail to \
                 select the `crypto-core` feature (E0433 for a floor kernel) or pull \
                 sha2/hmac/subtle into a program that reaches no crypto floor",
                k.is_crypto_core(),
                lives_in_floor,
            );
        }
    }

    /// Every `Ipe.Secret` kernel emits a symbol into the `secret.rs` runtime
    /// module (the sole consumer of `zeroize`), so `is_secret()` MUST report
    /// exactly `qualifier == "Secret"`, and no other qualifier may. Both
    /// directions asserted, so a new `Secret.*` kernel the predicate forgets — or
    /// an unrelated kernel wrongly claimed — fails the instant the two disagree
    /// (the module would be dropped for a program that needs it, E0433).
    #[test]
    fn secret_predicate_tracks_secret_qualifier() {
        for k in StdlibKernel::ALL {
            let is_secret_qualifier = k.decl().qualifier == "Secret";
            assert_eq!(
                k.is_secret(),
                is_secret_qualifier,
                "{k:?}: is_secret()={} but qualifier==\"Secret\" is {} — \
                 a Secret-using program would drop the `secret` module it needs or \
                 a non-Secret program would pull `zeroize`",
                k.is_secret(),
                is_secret_qualifier,
            );
        }
    }

    /// Every `Ipe.Jwt` kernel emits a symbol into the `jwt` runtime module (the
    /// sole direct consumer of `jsonwebtoken`), so `qualifier == "Jwt"` MUST
    /// imply `is_jwt()`, and no other qualifier may report `is_jwt()`. Both
    /// directions are asserted, so a new `Jwt.*` kernel the predicate forgets — or
    /// an unrelated kernel wrongly claimed — fails the instant the two disagree.
    #[test]
    fn jwt_predicate_tracks_jwt_qualifier() {
        for k in StdlibKernel::ALL {
            let is_jwt_qualifier = k.decl().qualifier == "Jwt";
            assert_eq!(
                k.is_jwt(),
                is_jwt_qualifier,
                "{k:?}: is_jwt()={} but qualifier==\"Jwt\" is {} — \
                 the emitted crate would either fail to declare the jwt module \
                 (E0433) or pull jsonwebtoken into a program that never uses JWT",
                k.is_jwt(),
                is_jwt_qualifier,
            );
        }
    }

    /// `is_json()` covers every kernel whose runtime denotation carries or
    /// decodes a JSON `Value` / `Decoder<E, T>` — spanning five qualifier
    /// families (`JsonEnc`, `JsonDec`, `JsonDecP`, `Config`, `Db.Decode`) and
    /// three cross-family outliers (`Db.queryDecode`, `Server.json`,
    /// `Jwt.withClaim`). Both directions are asserted: a new Json/Config/Db
    /// decoder the predicate forgets drops the `json`/`config` runtime surface
    /// the emitted crate needs (E0433), and a wrongly claimed kernel pulls it
    /// into a program that never touches JSON.
    #[test]
    fn json_predicate_tracks_json_family_kernels() {
        for k in StdlibKernel::ALL {
            let qual = k.decl().qualifier;
            // Five qualifier families whose every member belongs to the JSON
            // value / decoder surface, plus the three cross-family outliers
            // that carry a `Value` or `Decoder` argument.
            let is_json_family = matches!(
                qual,
                "JsonEnc" | "JsonDec" | "JsonDecP" | "Config" | "Db.Decode"
            ) || matches!(
                k,
                StdlibKernel::DbQueryDecode | StdlibKernel::ServerJson | StdlibKernel::JwtWithClaim
            );
            assert_eq!(
                k.is_json(),
                is_json_family,
                "{k:?} (qualifier {qual:?}): is_json()={} but json-family membership={} — \
                 a JSON-using program would drop the decoder surface it needs or a \
                 non-JSON program would pull it",
                k.is_json(),
                is_json_family,
            );
        }
    }

    /// The `WasmClient` allowlist is default-deny: every server-effect family
    /// is denied.
    #[test]
    fn wasm_client_allowlist_is_default_deny() {
        use super::Target;
        // Crown-jewel denials (secret consumers / server surfaces / effects
        // whose browser substitute has not landed).
        for denied in [
            StdlibKernel::AuthSignToken,
            StdlibKernel::AuthVerifyToken,
            StdlibKernel::DbQuery,
            StdlibKernel::DbConnect,
            StdlibKernel::FileReadFile,
            StdlibKernel::ProcessRun,
            StdlibKernel::ProcessRunWith,
            StdlibKernel::ProcessRunInPty,
            StdlibKernel::SystemGetenv,
            StdlibKernel::SystemExit,
            StdlibKernel::ServerListen,
            StdlibKernel::EmailSend,
            StdlibKernel::IoReadLine,
            StdlibKernel::TaskPerform,
            StdlibKernel::WebRenderStatic,
            // The view-less worker app-entry is co-located, never sandbox-capable
            // (guard 5): it is absent from the `KernelClass::Tea` wasm allowlist,
            // so a worker can never link into a Spa/wasm bundle even by mistake.
            StdlibKernel::TeaWorker,
            // The other co-located app-entries stay denied for the same reason —
            // only `Web.tea` gains a browser denotation.
            StdlibKernel::TerminalAppLines,
            StdlibKernel::TerminalAppScreen,
            // Terminal input subscriptions are driven only by the terminal
            // loops, which never run in a browser.
            StdlibKernel::TuiSubOnKey,
            StdlibKernel::CliSubOnLine,
            // Crypto: only the entropy pair (`randomBytes`/`randomToken`) has
            // a wasm substitute; hashing/AEAD/RSA stay denied (M4 scope cut,
            // NOT a qualifier-wide allow — see `wasm_client_available`).
            StdlibKernel::CryptoSha256,
            StdlibKernel::CryptoAesGcmEncrypt,
            StdlibKernel::CryptoAesGcmDecrypt,
            StdlibKernel::CryptoChacha20Encrypt,
            StdlibKernel::CryptoChacha20Decrypt,
            StdlibKernel::CryptoAadFromBytes,
            StdlibKernel::CryptoCiphertextFromBytes,
            StdlibKernel::CryptoCiphertextToBytes,
            StdlibKernel::CryptoPublicKeyFromPem,
            StdlibKernel::CryptoPublicKeyFromDer,
            StdlibKernel::CryptoPublicKeyFromCertificate,
            StdlibKernel::CryptoSignatureFromBytes,
            StdlibKernel::CryptoVerifyRsaSha256,
            StdlibKernel::CryptoVerifyRsaPkcs1Digest,
            StdlibKernel::CryptoAesKeyFromPassword,
            // `Path.absolute` reads the process working directory, which a
            // browser tab has no denotation for, despite the `Path` family allow.
            StdlibKernel::PathAbsolute,
        ] {
            assert!(
                !denied.available_on(Target::WasmClient),
                "{denied:?} must have no wasm-client denotation"
            );
        }
    }

    /// The `WasmClient` allowlist admits the pure floor and the render surface.
    #[test]
    fn wasm_client_allowlist_admits_the_pure_floor() {
        use super::Target;
        // The floor + the headline render surface + the M4 Cmd/Sub browser
        // effects bridge (Log/Random/Http/WebSocket substitutes, timers,
        // in-tab pub/sub) + client-side router.
        for allowed in [
            StdlibKernel::StringFromInt,
            StdlibKernel::ListMap,
            StdlibKernel::DictInsert,
            StdlibKernel::JsonDecDecodeString,
            StdlibKernel::DecAdd,
            StdlibKernel::UiLayout,
            StdlibKernel::UiButton,
            StdlibKernel::HtmlNode,
            StdlibKernel::CssSafetySafeValue,
            StdlibKernel::WebApp,
            StdlibKernel::WebRoute,
            StdlibKernel::WebPageLink,
            StdlibKernel::CmdNone,
            StdlibKernel::CmdPerform,
            StdlibKernel::SubNone,
            StdlibKernel::LogInfo,
            StdlibKernel::LogErrorWith,
            StdlibKernel::RandomInt,
            StdlibKernel::RandomFloat,
            StdlibKernel::RandomChoice,
            StdlibKernel::CryptoRandomBytes,
            StdlibKernel::CryptoRandomToken,
            StdlibKernel::HttpGet,
            StdlibKernel::HttpPost,
            StdlibKernel::HttpRequest,
            StdlibKernel::HttpRequestBytes,
            StdlibKernel::HttpParseQuery,
            // `Http.get`/`post` take a typed `Url`; the `url` crate parser has a
            // wasm build, so the constructor + accessors are client-available.
            StdlibKernel::UrlFromString,
            StdlibKernel::UrlToString,
            StdlibKernel::UrlScheme,
            // `Url.checkScheme` names a refused scheme through this, client-side too.
            StdlibKernel::UrlSchemeShown,
            // `Attributes.linkTarget` / `href` parse a relative reference client-side
            // (the same `url` crate wasm build) to render a Web-shape `href`.
            StdlibKernel::UrlRelativeParse,
            StdlibKernel::UrlRelativePath,
            StdlibKernel::UrlRelativeQuery,
            StdlibKernel::UrlRelativeFragment,
            StdlibKernel::UrlRelativeToString,
            StdlibKernel::TimeNow,
            StdlibKernel::TimeSleep,
            StdlibKernel::TimeUnixMillis,
            StdlibKernel::SubEvery,
            StdlibKernel::TimeEvery,
            StdlibKernel::CmdPublish,
            StdlibKernel::CmdPublishNoEcho,
            StdlibKernel::SubSubscribeTopic,
            StdlibKernel::PubSubPublish,
            StdlibKernel::PubSubPublishNoEcho,
            StdlibKernel::PubSubTopic,
            StdlibKernel::WebSocketConnect,
            StdlibKernel::WebSocketSend,
            StdlibKernel::WebSocketClose,
            // The WebSocket client's Sub-tier receive surface —
            // `ws_client.rs`'s wasm32 arm now wires `onOpen`/`onMessage`/
            // `onClose`/`onError` via `web_sys::WebSocket`'s `onopen`/
            // `onmessage`/`onclose`/`onerror` handler slots.
            StdlibKernel::SubSubscribeWebSocket,
            // `Env.public` — build-time-embedded `[wasm] publicEnv` allowlist.
            StdlibKernel::EnvPublic,
            // The lexical `Path` surface is pure; only `absolute` is denied.
            StdlibKernel::PathFromString,
            StdlibKernel::PathUnder,
        ] {
            assert!(
                allowed.available_on(Target::WasmClient),
                "{allowed:?} must be wasm-client-representable"
            );
        }
        // Everything is available natively.
        for &sk in StdlibKernel::ALL {
            assert!(sk.available_on(Target::Native));
        }
    }

    /// The `WasmWasi` (co-located `wasm32-wasip1`) allowlist is default-deny to
    /// the SEALED FLOOR: the always-on native effect floor
    /// (`Io`/`File`/`System`) + the WASI clock (`Time`) + the pure computational
    /// families + the pure `Task` combinator spine, and NOTHING that pulls a
    /// stack not building on wasip1. A kernel wrongly admitted here breaks THE
    /// SEAL (`ipe`-accept then `cargo build --target wasm32-wasip1` fail); a
    /// kernel wrongly denied turns away a buildable program.
    #[test]
    fn wasi_allowlist_is_default_deny() {
        use super::Target;
        // Admitted: the sealed floor a `Direct`/`Script` program reaches.
        for allowed in [
            // The always-on native effect floor over WASI.
            StdlibKernel::IoPrintln,
            StdlibKernel::IoWriteStdout,
            StdlibKernel::IoReadLine,
            StdlibKernel::FileReadFile,
            StdlibKernel::FileWriteFile,
            StdlibKernel::SystemArgs,
            StdlibKernel::SystemGetenv,
            StdlibKernel::SystemExit,
            // The WASI clock — the WHOLE Time family (unlike the browser subset).
            StdlibKernel::TimeNow,
            StdlibKernel::TimeSleep,
            StdlibKernel::TimeUnixMillis,
            // Pure computational families.
            StdlibKernel::StringFromInt,
            StdlibKernel::ListMap,
            StdlibKernel::DictInsert,
            StdlibKernel::JsonDecDecodeString,
            StdlibKernel::DecAdd,
            StdlibKernel::LogInfo,
            StdlibKernel::RandomInt,
            // The pure `Task` combinator spine (std-only reactor; no tokio).
            StdlibKernel::TaskSucceed,
            StdlibKernel::TaskMap,
            StdlibKernel::TaskAndThen,
            StdlibKernel::TaskSequence,
            StdlibKernel::TaskLoop,
            // Entropy pair (`random_get`) + `Env.public`.
            StdlibKernel::CryptoRandomBytes,
            StdlibKernel::CryptoRandomToken,
            StdlibKernel::EnvPublic,
        ] {
            assert!(
                allowed.available_on(Target::WasmWasi),
                "{allowed:?} must be WASI-representable (sealed floor)"
            );
        }
        // DENIED: every family whose wasip1 build does not exist — the SEAL rests
        // on these staying refused so they never reach the wasip1 cargo build.
        for denied in [
            // Http / WebSocket: reqwest / tokio-tungstenite → tokio/net → mio.
            StdlibKernel::HttpGet,
            StdlibKernel::HttpPost,
            StdlibKernel::WebSocketConnect,
            StdlibKernel::WebSocketSend,
            StdlibKernel::SubSubscribeWebSocket,
            // `Url` carries no WASI denotation of its own (only the HTTP client
            // pulled it in, and that is denied).
            StdlibKernel::UrlFromString,
            // Db / Server / Email: tokio/axum/sqlx spines.
            StdlibKernel::DbQuery,
            StdlibKernel::DbConnect,
            StdlibKernel::ServerListen,
            StdlibKernel::EmailSend,
            // TEA loop + render surface + Web app entries + terminal apps: a WASI
            // program is `Direct`, never a TEA loop.
            StdlibKernel::CmdPerform,
            StdlibKernel::SubEvery,
            StdlibKernel::UiButton,
            StdlibKernel::HtmlNode,
            StdlibKernel::WebApp,
            StdlibKernel::TeaWorker,
            StdlibKernel::TerminalAppLines,
            StdlibKernel::TerminalAppScreen,
            // Tokio-bound Task entries (block_on/spawn/time), and the auto-run
            // aliases — their runtime bodies do not build on the std-only spine.
            StdlibKernel::TaskRun,
            StdlibKernel::TaskParallel,
            StdlibKernel::TaskPerform,
            // Heavy crypto (only the entropy pair is on the floor).
            StdlibKernel::CryptoSha256,
            StdlibKernel::CryptoAesGcmEncrypt,
            StdlibKernel::CryptoAesGcmDecrypt,
            StdlibKernel::CryptoChacha20Encrypt,
            StdlibKernel::CryptoChacha20Decrypt,
            StdlibKernel::CryptoAadFromBytes,
            StdlibKernel::CryptoCiphertextFromBytes,
            StdlibKernel::CryptoCiphertextToBytes,
            StdlibKernel::CryptoPublicKeyFromPem,
            StdlibKernel::CryptoPublicKeyFromDer,
            StdlibKernel::CryptoPublicKeyFromCertificate,
            StdlibKernel::CryptoSignatureFromBytes,
            StdlibKernel::CryptoVerifyRsaSha256,
            StdlibKernel::CryptoVerifyRsaPkcs1Digest,
            // Auth (jsonwebtoken + secret consumers) + subprocess spawn (no WASI
            // spawn mapping — but these are `Ffi`/`Server`-shaped, denied).
            StdlibKernel::AuthSignToken,
        ] {
            assert!(
                !denied.available_on(Target::WasmWasi),
                "{denied:?} must have NO WASI denotation (breaks THE SEAL otherwise)"
            );
        }
    }

    /// `Task.loop`'s runtime driver is a pure `async` loop beside
    /// `task_sequence`, so it builds on both wasm targets; it keeps the
    /// fail-closed reactor-requiring default like every non-`Backoff*` `Task`
    /// member.
    #[test]
    fn task_loop_is_wasm_representable_and_keeps_the_reactor_default() {
        use super::Target;
        assert!(StdlibKernel::TaskLoop.available_on(Target::WasmWasi));
        assert!(StdlibKernel::TaskLoop.available_on(Target::WasmClient));
        assert!(StdlibKernel::TaskLoop.requires_async_runtime());
        // Its step is a direct function slot a stored `Arc<dyn Fn>` read is
        // converted at.
        assert_eq!(
            StdlibKernel::TaskLoop.fn_slot_carrier(2),
            Some(super::FnSlotCarrier::Direct)
        );
    }

    /// Function slots and their carriers come from the kernel scheme, not a per-kernel list.
    #[test]
    fn fn_slot_carrier_is_derived_from_the_scheme() {
        use super::FnSlotCarrier::{AcceptsShared, Direct};
        assert_eq!(StdlibKernel::ListFilter.fn_slot_carrier(0), Some(Direct));
        assert_eq!(StdlibKernel::JsonEncList.fn_slot_carrier(0), Some(Direct));
        // The list argument is data, and an index past the arity is no slot.
        assert_eq!(StdlibKernel::ListFilter.fn_slot_carrier(1), None);
        assert_eq!(StdlibKernel::ListFilter.fn_slot_carrier(2), None);
        // A scheme-variable payload is not a function slot.
        assert_eq!(StdlibKernel::MaybeWithDefault.fn_slot_carrier(0), None);
        // The backend re-wraps these callbacks as `Arc` itself.
        assert_eq!(
            StdlibKernel::UiOnInput.fn_slot_carrier(0),
            Some(AcceptsShared)
        );
        assert_eq!(
            StdlibKernel::StreamStream.fn_slot_carrier(1),
            Some(AcceptsShared)
        );
        assert_eq!(StdlibKernel::StreamStream.fn_slot_carrier(0), None);
    }

    /// Verifies that no two non-internal variants in [`StdlibKernel::ALL`] share
    /// the same `(qualifier, name)` pair.
    ///
    /// A collision in `decl()` would let `stdlib_index`'s silent last-wins insert
    /// silently alias one variant onto another, making `id = Some(k)` ambiguous:
    /// the variant stored in the index would not necessarily be the one `decl()`
    /// names, and the `stdlib_index` fast path would fire with the wrong
    /// variant.
    ///
    /// MECHANICAL: built from `ALL` + `decl()` only — no read of `stdlib_index`
    /// or any runtime state.  Fails deterministically on any transposition in
    /// `decl()` that creates a duplicate `(qualifier, name)` pair, regardless of
    /// whether the compiler is ever invoked.
    #[test]
    fn no_colliding_qualifier_name_pairs() {
        let mut seen: HashMap<(&'static str, &'static str), StdlibKernel> = HashMap::new();
        let mut non_internal_count: usize = 0;

        for &sk in StdlibKernel::ALL {
            let decl = sk.decl();
            // Skip internal-only entries (qualifier starts with '_', e.g.
            // ResultOkDefault whose qualifier is "_internal_").  These are never
            // inserted into stdlib_index and need not be injective with respect
            // to the public namespace.
            if decl.qualifier.starts_with('_') {
                continue;
            }
            non_internal_count += 1;
            let prior = seen.insert((decl.qualifier, decl.name), sk);
            assert!(
                prior.is_none(),
                "COLLISION in StdlibKernel::decl(): \
                 StdlibKernel::{sk:?} and StdlibKernel::{prior:?} \
                 both declare (qualifier={:?}, name={:?}). \
                 decl() must be injective over non-internal ALL variants; \
                 stdlib_index's last-wins insert would silently drop one.",
                decl.qualifier,
                decl.name,
            );
        }

        // Sanity: the HashMap length must equal the non-internal variant count.
        assert_eq!(
            seen.len(),
            non_internal_count,
            "HashMap len ({}) != non-internal variant count ({}); loop accounting broken",
            seen.len(),
            non_internal_count,
        );
    }

    /// `PubSub.publish` / `publishNoEcho` have `class = Tea` and their emitted
    /// symbols (`pubsub_publish`, `pubsub_publish_no_echo`) live in
    /// `ipe_runtime::web::pubsub` — the `web` feature-module.  This test is
    /// the SSOT invariant: `required_runtime_module` MUST return
    /// `Some(RuntimeModule::Web)` for both so that any future code path relying
    /// solely on this function (rather than `is_web`) cannot silently omit the
    /// `live` append and produce an E0425 at `cargo build` time.
    #[test]
    fn pubsub_kernels_require_web_module() {
        use super::RuntimeModule;

        assert_eq!(
            StdlibKernel::PubSubPublish.required_runtime_module(),
            Some(RuntimeModule::Web),
            "PubSubPublish must map to RuntimeModule::Web — \
             pubsub_publish is defined in ipe_runtime::web::pubsub"
        );
        assert_eq!(
            StdlibKernel::PubSubPublishNoEcho.required_runtime_module(),
            Some(RuntimeModule::Web),
            "PubSubPublishNoEcho must map to RuntimeModule::Web — \
             pubsub_publish_no_echo is defined in ipe_runtime::web::pubsub"
        );
    }

    /// Fail-closed classification invariant (kernels-1): the `CloneOk` arm in
    /// `element_capability` is now an EXPLICIT exhaustive list, not a
    /// qualifier-wildcard default.  This test pins the soundness classification
    /// of every wired `List`/`Dict`/`Set` kernel so a newly added collection
    /// kernel that is NOT added to any explicit arm causes a compile error in
    /// `element_capability` rather than silently defaulting to `CloneOk`
    /// (which could let an unsound fn-element kernel emit `Arc<dyn Fn>`-
    /// incompatible Rust).
    ///
    /// The test asserts that:
    /// * Every `List`/`Dict`/`Set` kernel returns `Some(_)` (the existing
    ///   coherence test already asserts this for all kernels; this pins it
    ///   for the `CloneOk` family specifically).
    /// * No non-collection kernel returns `Some(_)`.
    /// * The kernels known to require ordering/equality/open-frontier do NOT
    ///   return `CloneOk` (they are in the other explicit arms; `CloneOk` is
    ///   for pure structural move/clone access only).
    #[test]
    fn collection_kernel_capability_is_never_implicitly_permissive() {
        use super::ElementCapability;

        // Kernels that must NOT be CloneOk — they require eq/ord or have an
        // open mapper frontier.  Any other capability is fine for them.
        let non_clone_ok = [
            StdlibKernel::ListMember,
            StdlibKernel::ListUnique,
            StdlibKernel::ListSort,
            StdlibKernel::ListMaximum,
            StdlibKernel::ListMinimum,
            StdlibKernel::DictUpdate,
        ];

        for k in StdlibKernel::ALL {
            let is_collection = matches!(k.def().qualifier, "List" | "Dict" | "Set");
            let cap = k.element_capability();

            // Every collection kernel must return Some. This test is the guarantee:
            // `element_capability`'s match ends in a swallowing `_ => {}`, so an
            // unlisted collection kernel returns `None` at compile time and only
            // this check catches the omission.
            assert_eq!(
                cap.is_some(),
                is_collection,
                "{k:?}: collection kernel must have Some capability, \
                 non-collection must have None"
            );

            // A kernel in the non-CloneOk set must NOT be CloneOk.
            if non_clone_ok.contains(k) {
                assert_ne!(
                    cap,
                    Some(ElementCapability::CloneOk),
                    "{k:?} is in the non-CloneOk set but returned CloneOk — \
                     it requires ordering/equality or has an open mapper frontier"
                );
            }
        }
    }

    /// `is_server()` MUST be true for exactly the kernels whose emitted symbols
    /// live in the `server` runtime module set. The oracle is:
    /// `class == Server` (which already implies server-module residency) OR
    /// `required_runtime_module() == Some(RuntimeModule::Server)` (the cross-class
    /// carve-outs — `HttpStreamOpen`/`ForEachChunk`/`Close` are `class = Pure`
    /// but their symbols live in `http_stream`, which the server append declares).
    /// `HttpStreamChunks` has `required_runtime_module() == Some(Server)` and is
    /// intentionally NOT `is_server` — it is covered via the `required_runtime_module`
    /// path in the lowerer directly. Both directions are asserted, so a new
    /// `class = Server` kernel the predicate forgets → emitted crate references
    /// `server::*` with no module (E0425/E0412).
    #[test]
    fn server_predicate_tracks_server_module_residency() {
        use super::{KernelClass, RuntimeModule};
        for k in StdlibKernel::ALL {
            let decl = k.decl();
            // Primary oracle: class=Server (all server-dispatch kernels) or
            // required_runtime_module=Some(Server) (cross-class kernels whose
            // symbols live in the server module set).
            let server_resident = decl.class == KernelClass::Server
                || k.required_runtime_module() == Some(RuntimeModule::Server);
            // Carve-outs that require an explicit `matches!` in the predicate:
            //
            // `HttpStreamOpen`/`ForEachChunk`/`Close` are `class=Pure` and
            // `required_runtime_module()=None` yet `is_server=true` — their
            // symbols live in `http_stream`, which the server append declares,
            // but they predate `required_runtime_module` and the divergence is
            // not yet reflected there. They are the legitimate cross-class
            // entries that keep the predicate a hand list.
            let extra_server = matches!(
                k,
                StdlibKernel::HttpStreamOpen
                    | StdlibKernel::HttpStreamForEachChunk
                    | StdlibKernel::HttpStreamClose
            );
            // `HttpStreamChunks` returns `Some(Server)` from
            // `required_runtime_module` but is explicitly NOT `is_server` —
            // it is handled by the lowerer's `required_runtime_module` scan
            // directly, not via the `is_server` predicate path.
            let expected =
                (server_resident || extra_server) && !matches!(k, StdlibKernel::HttpStreamChunks);
            assert_eq!(
                k.is_server(),
                expected,
                "{k:?} (class={:?}, required_runtime_module={:?}): is_server()={} \
                 but server-module residency oracle={} — a forgotten class=Server \
                 kernel causes the emitted crate to reference server::* with no \
                 module declaration (E0425/E0412)",
                decl.class,
                k.required_runtime_module(),
                k.is_server(),
                expected,
            );
        }
    }

    /// `is_web()` is derived from `class == Web` (like `is_db`). This pins that
    /// derivation to an INDEPENDENT residency oracle: the `web` runtime module
    /// hosts exactly the `Ipe.Web` app-entry family and the Task-shaped
    /// `PubSub.publish` / `publishNoEcho` — all `class = Web`, all carrying
    /// `required_runtime_module() == Some(Web)`. `CmdPublish` / `CmdPublishNoEcho`
    /// / `SubSubscribeTopic` also carry `required_runtime_module=Some(Web)` but
    /// are `class = Tea` and NOT `is_web` — the lowerer sets `uses_web` for them
    /// through the `required_runtime_module` scan, not via `is_web`. Both
    /// directions are asserted: a forgotten `class = Web` kernel → the `live`
    /// feature-module append never fires → `web::*` out of scope (E0425).
    #[test]
    fn web_predicate_tracks_web_module_residency() {
        use super::KernelClass;
        for k in StdlibKernel::ALL {
            let decl = k.decl();
            // Independent residency oracle: the kernels whose symbols the `web`
            // append declares are exactly the `Ipe.Web` app-entry family and the
            // two `PubSub.publish*` builders. Named by variant, not by reading the
            // class column, so it is a genuine second statement of the fact.
            let web_resident = matches!(
                k,
                StdlibKernel::WebApp
                    | StdlibKernel::WebEmbed
                    | StdlibKernel::WebAppWith
                    | StdlibKernel::WebRoute
                    | StdlibKernel::WebPageLink
                    | StdlibKernel::WebRenderStatic
                    | StdlibKernel::PubSubPublish
                    | StdlibKernel::PubSubPublishNoEcho
            );
            assert_eq!(
                k.is_web(),
                web_resident,
                "{k:?} (class={:?}): is_web()={} but web-module residency oracle={} \
                 — a forgotten class=Web kernel causes the emitted crate to reference \
                 web::* with no module declaration (E0425)",
                decl.class,
                k.is_web(),
                web_resident,
            );
            assert_eq!(
                k.is_web(),
                decl.class == KernelClass::Web,
                "{k:?}: is_web()={} disagrees with class==Web ({}) — is_web is \
                 derived from the class column and must equal it exactly",
                k.is_web(),
                decl.class == KernelClass::Web,
            );
        }
    }

    /// `is_css()` MUST be true for exactly the kernels under the `"CssSafety"`
    /// qualifier. Those kernels emit bare names (`safe_value` / `safe_prop_name` /
    /// …) into `ipe_runtime::css` — declared only when `uses_css` is set. A
    /// program that uses `Ipe.Css` without any `Ipe.Ui`/`Ipe.Html` kernel does
    /// not trigger `uses_ui`, so only `is_css()` gates the `css`/`css_safety`
    /// append. A forgotten `CssSafety` kernel → bare name out of scope (E0425).
    /// Both directions are asserted.
    #[test]
    fn css_predicate_tracks_css_safety_qualifier() {
        for k in StdlibKernel::ALL {
            let expected = k.decl().qualifier == "CssSafety";
            assert_eq!(
                k.is_css(),
                expected,
                "{k:?} (qualifier={:?}): is_css()={} but qualifier==\"CssSafety\" \
                 is {} — a forgotten CssSafety kernel causes the emitted crate to \
                 reference safe_value/safe_prop_name/… with no css module (E0425)",
                k.decl().qualifier,
                k.is_css(),
                expected,
            );
        }
    }

    /// `is_db()` MUST be true for exactly the `class = Db` kernels — it is the
    /// SOLE selector for the `db` runtime module/feature (`ipe_lower` sets
    /// `uses_db` from it), so a forgotten Db-class kernel would emit an
    /// `ipe`-accepted crate that references `ipe_runtime::db::*` with no `db`
    /// feature enabled (E0425/E0433).
    ///
    /// The oracle is an INDEPENDENT restatement, not a copy of the predicate:
    /// the Db-class kernels live under the qualifiers `Db` / `Db.Decode` /
    /// `Db.Dsn` / `Db.Location` / `Sql`, with the `class = Pure` exceptions `Db.url`
    /// (`DbUrlSetting`, a setting reader emitting `ipe_setting_db_url`) and
    /// `Db.defaultMigration` (`DbDefaultMigration`, a record builder emitted
    /// inline as a `Migration` struct literal) — neither emits a db-runtime
    /// symbol, so neither must set `uses_db`. Those exceptions are exactly why
    /// `is_db` reads the `class` column and not the qualifier. Both directions
    /// are asserted, so a Db-class kernel outside these qualifiers, a non-Db
    /// kernel inside them, or a drift in either Pure exception all fail.
    #[test]
    fn db_predicate_tracks_db_class() {
        use super::KernelClass;
        for k in StdlibKernel::ALL {
            let qualifier = k.decl().qualifier;
            let expected = matches!(
                qualifier,
                "Db" | "Db.Decode" | "Db.Dsn" | "Db.Location" | "Sql"
            ) && !matches!(
                k,
                StdlibKernel::DbUrlSetting | StdlibKernel::DbDefaultMigration
            );
            assert_eq!(
                k.is_db(),
                expected,
                "{k:?} (qualifier={qualifier:?}, class={:?}): is_db()={} but the \
                 Db-residency oracle={expected} — a forgotten Db-class kernel omits \
                 the db feature/module, leaving ipe_runtime::db::* out of scope \
                 (E0425/E0433)",
                k.decl().class,
                k.is_db(),
            );
            assert_eq!(
                k.is_db(),
                k.decl().class == KernelClass::Db,
                "{k:?}: is_db()={} disagrees with class==Db ({}) — is_db is derived \
                 from the class column and must equal it exactly",
                k.is_db(),
                k.decl().class == KernelClass::Db,
            );
        }
    }

    /// `is_websocket_client()` MUST be true for exactly the kernels that gate the
    /// `websocket_client` Cargo feature and `ws_client` runtime module. The oracle
    /// is: `qualifier == "WebSocket"` (the six Task-tier connect/send/close
    /// kernels) OR the variant is `SubSubscribeWebSocket` (the Sub-tier entry,
    /// qualifier `"Sub"`). A forgotten member → the `ws_client` module is not
    /// declared and/or the `websocket_client` feature not enabled → runtime
    /// symbols out of scope (E0425). Both directions are asserted.
    #[test]
    fn websocket_client_predicate_tracks_ws_client_residency() {
        for k in StdlibKernel::ALL {
            let expected = k.decl().qualifier == "WebSocket"
                || matches!(k, StdlibKernel::SubSubscribeWebSocket);
            assert_eq!(
                k.is_websocket_client(),
                expected,
                "{k:?} (qualifier={:?}): is_websocket_client()={} but ws-client \
                 residency oracle={} — a forgotten WebSocket kernel causes the \
                 emitted crate to omit the websocket_client feature/module, leaving \
                 ws_client::* out of scope (E0425)",
                k.decl().qualifier,
                k.is_websocket_client(),
                expected,
            );
        }
    }

    /// Every `class = Terminal` kernel must be reported by EXACTLY ONE of
    /// `is_tui()` or `is_console()` — never both, never neither.
    /// Every non-Terminal kernel must report false for both.
    ///
    /// `TerminalAppScreen` → `is_tui`; `TerminalAppLines` → `is_console`.
    /// The XOR condition ensures: (a) a new Terminal app-entry forgotten in BOTH
    /// predicates → RED (neither true); (b) a kernel wrongly added to BOTH →
    /// RED (XOR fails); (c) a non-Terminal kernel accidentally claimed → RED.
    /// Failure message cites the SEAL consequence (missing tui/console runtime
    /// symbols).
    #[test]
    fn terminal_predicates_partition_terminal_class() {
        use super::KernelClass;
        for k in StdlibKernel::ALL {
            let is_terminal = k.decl().class == KernelClass::Terminal;
            let tui = k.is_tui();
            let console = k.is_console();

            if is_terminal {
                assert!(
                    tui ^ console,
                    "{k:?} has class=Terminal but is_tui()={tui} and is_console()={console} \
                     — every Terminal kernel must be assigned to exactly one of tui or console \
                     (XOR); a kernel in neither means tui/console runtime symbols are never \
                     declared for it (E0425); a kernel in both would double-declare"
                );
            } else {
                assert!(
                    !tui,
                    "{k:?} (class={:?}): is_tui()=true but class != Terminal — \
                     would incorrectly set uses_tui for a non-Terminal kernel",
                    k.decl().class
                );
                assert!(
                    !console,
                    "{k:?} (class={:?}): is_console()=true but class != Terminal — \
                     would incorrectly set uses_console for a non-Terminal kernel",
                    k.decl().class
                );
            }
        }
    }

    /// `is_worker()` MUST be true for exactly the view-less `Ipe.Tea.Worker.tea`
    /// app-entry — a `class = Tea` kernel that the UI delegate chain owns rather
    /// than the TEA dispatch arm. It is load-bearing in [`super::StdlibKernel::is_tea`]
    /// (which excludes it) and gates the `worker` runtime module. The oracle names
    /// the qualifier/name pair independently of the predicate; both directions are
    /// asserted, so a second worker entry, or a drift in the single one, fails.
    #[test]
    fn worker_predicate_tracks_tea_worker() {
        for k in StdlibKernel::ALL {
            let decl = k.decl();
            let expected = decl.qualifier == "Worker" && decl.name == "tea";
            assert_eq!(
                k.is_worker(),
                expected,
                "{k:?} (qualifier={:?}, name={:?}): is_worker()={} but the \
                 `Worker.tea` oracle={} — is_worker selects the view-less TEA \
                 app-entry the UI delegate chain owns; a drift here silently moves \
                 the is_tea/UI-domain boundary (IPE-I0001 ICE class)",
                decl.qualifier,
                decl.name,
                k.is_worker(),
                expected,
            );
        }
    }

    /// `is_tea()` is derived from `class == Tea`, minus the worker app-entry the
    /// UI delegate chain owns, plus the `class = Pure` `HttpStream.chunks` `Sub`.
    /// This pins that derivation to an INDEPENDENT oracle stated over the class
    /// column and named carve-outs. Both directions are asserted, so any drift —
    /// a new `class = Tea` kernel, a reclassified worker, or a moved `chunks` —
    /// fails the build rather than dispatching a TEA kernel through the wrong arm.
    #[test]
    fn tea_predicate_tracks_tea_class() {
        use super::KernelClass;
        for k in StdlibKernel::ALL {
            let decl = k.decl();
            // Independent oracle: every Tea-class kernel except the worker
            // app-entry, plus the one Pure `HttpStream.chunks` Sub builder.
            let tea_dispatched = (decl.class == KernelClass::Tea && !k.is_worker())
                || matches!(k, StdlibKernel::HttpStreamChunks);
            assert_eq!(
                k.is_tea(),
                tea_dispatched,
                "{k:?} (class={:?}): is_tea()={} but the TEA-dispatch oracle={} — \
                 a drift routes a TEA kernel through the wrong emit arm (or misses \
                 its arm), the IPE-I0001 ICE class the class↔predicate split caused",
                decl.class,
                k.is_tea(),
                tea_dispatched,
            );
        }
    }

    /// `is_ui()` is derived from `class == Ui`, plus the `Ipe.Color.Ansi` palette
    /// constructors (`qualifier == "TermColor"`, which are `class = Pure`). This
    /// pins that derivation to an INDEPENDENT oracle over the class column and the
    /// named `TermColor` qualifier carve-out. Both directions are asserted, so a
    /// new `class = Ui` kernel, or a palette constructor whose qualifier drifts,
    /// fails the build rather than missing the UI emitter (lost appearance-literal
    /// hoisting — the divergence class #2733 patched).
    #[test]
    fn ui_predicate_tracks_ui_class_plus_termcolor() {
        use super::KernelClass;
        for k in StdlibKernel::ALL {
            let decl = k.decl();
            let ui_domain = decl.class == KernelClass::Ui || decl.qualifier == "TermColor";
            assert_eq!(
                k.is_ui(),
                ui_domain,
                "{k:?} (class={:?}, qualifier={:?}): is_ui()={} but the UI-domain \
                 oracle={} — a drift drops a UI kernel from its emitter (lost \
                 appearance-literal hoisting / IPE-I0001 ICE class)",
                decl.class,
                decl.qualifier,
                k.is_ui(),
                ui_domain,
            );
        }
    }

    /// `requires_sync_capture()` MUST be true for exactly the kernels whose
    /// runtime callback slot demands `+ Send + Sync` — where an already-built
    /// `let`-bound closure must be promoted to `Arc<dyn Fn + Send + Sync>`.
    ///
    /// The oracle is derived from production data, not a copy of the predicate:
    /// - `Ipe.Ui` on-event builders whose emit name is one of the sync-slot set
    ///   (input / change / key-down / key-up / file / bool / submit — NOT the
    ///   zero-arg Msg-slot ones: click / focus / blur / mouse-over / mouse-out /
    ///   left / right / pseudo).
    /// - `Ipe.Html.Events` builders whose `html_event_shape()` returns `Some`
    ///   with a payload that is NOT `Msg` (i.e. `String` / `Bool` / `Raw`) —
    ///   these runtime constructors (`html_on_string_`, `html_on_bool_`,
    ///   `html_on_raw_`) take a callback stored in an `Arc<dyn Fn + Sync>` slot.
    ///   The Msg-shape constructors (`html_on_msg_`) take the message VALUE
    ///   directly, no callback slot, so they are excluded.
    /// - `StreamStream` (emit `server_stream_stream`) whose runtime generic bound
    ///   is `F: Fn + Send + Sync + 'static`.
    ///
    /// A forgotten sync-callback kernel → a `let`-bound closure is lowered as
    /// `Box<dyn Fn + Send>`, which the runtime's `+ Sync` slot rejects (E0277).
    /// Both directions are asserted.
    #[test]
    fn sync_capture_predicate_tracks_sync_bound_slots() {
        use super::HtmlEventShape;
        // Emit names of Ipe.Ui on-event builders whose runtime slot is +Sync.
        const UI_SYNC_EMITS: &[&str] = &[
            "ui_on_input_",
            "ui_on_change_",
            "ui_on_key_down_",
            "ui_on_key_up_",
            "ui_on_file_",
            "ui_on_bool_",
            "ui_on_submit_",
        ];
        for k in StdlibKernel::ALL {
            let emit = k.decl().emit;
            let ui_sync = UI_SYNC_EMITS.contains(&emit);
            // Html.Events: non-Msg shapes use a +Sync callback slot.
            let html_sync = matches!(
                k.html_event_shape(),
                Some(HtmlEventShape::String | HtmlEventShape::Bool | HtmlEventShape::Raw)
            );
            // Stream.stream generic bound is F: Fn + Send + Sync + 'static.
            let stream_sync = emit == "server_stream_stream";
            let expected = ui_sync || html_sync || stream_sync;
            assert_eq!(
                k.requires_sync_capture(),
                expected,
                "{k:?} (emit={emit:?}): requires_sync_capture()={} but sync-slot \
                 oracle={} — a forgotten +Sync callback kernel causes an already-built \
                 let-bound closure to be lowered as Box<dyn Fn+Send>, which the \
                 runtime's +Sync slot rejects (E0277)",
                k.requires_sync_capture(),
                expected,
            );
        }
    }

    /// Every adapted callback slot fits its kernel's scheme, and every `+Sync` callback kernel is adapted.
    ///
    /// A slot naming a non-function argument has no arity, which the build-time
    /// assertion also refuses; a sync callback kernel missing from the table
    /// would leave its handler outside the handler normal form.
    #[test]
    fn adapted_slots_are_fn_slots() {
        use super::AdaptedSlot;
        for k in StdlibKernel::ALL {
            for slot in k.adapted_slots() {
                assert!(
                    k.adapted_slot_arity(*slot).is_some(),
                    "{k:?}: adapted slot {slot:?} does not fit the scheme",
                );
                assert!(k.adapted_callback_slot(*slot), "{k:?}: {slot:?} not found");
            }
            if k.requires_sync_capture() {
                assert!(
                    k.has_adapted_slot(),
                    "{k:?} is a +Sync callback kernel with no adapted slot"
                );
            }
        }
        assert_eq!(
            StdlibKernel::UiOnKeyDown.adapted_slot_arity(AdaptedSlot::Arg(0)),
            Some(1)
        );
        assert_eq!(
            StdlibKernel::TaskRetryWith.adapted_slot_arity(AdaptedSlot::Thunk(1)),
            Some(0)
        );
        assert_eq!(
            StdlibKernel::InputCheckbox.adapted_slot_arity(AdaptedSlot::Field { arg: 1 }),
            Some(1),
        );
        assert_eq!(
            StdlibKernel::UiOnSubmit.adapted_slot_arity(AdaptedSlot::FormHandler(0)),
            Some(1)
        );
        // The refusals: a value argument, a non-`Task` thunk, a non-record field
        // slot and a form slot on another kernel have no arity.
        assert_eq!(
            StdlibKernel::UiOnClick.adapted_slot_arity(AdaptedSlot::Arg(0)),
            None
        );
        assert_eq!(
            StdlibKernel::TaskRetryWith.adapted_slot_arity(AdaptedSlot::Thunk(0)),
            None
        );
        assert_eq!(
            StdlibKernel::InputText.adapted_slot_arity(AdaptedSlot::Field { arg: 0 }),
            None
        );
        assert_eq!(
            StdlibKernel::UiOnKeyDown.adapted_slot_arity(AdaptedSlot::FormHandler(0)),
            None
        );
        assert_eq!(
            StdlibKernel::UiOnKeyDown.adapted_slot_arity(AdaptedSlot::Arg(1)),
            None
        );
        assert!(!StdlibKernel::UiOnClick.has_adapted_slot());
    }

    /// The HOF classifier obliges exactly the variable final result of each callback.
    ///
    /// Map, fold, a two-argument mapper, a callback carried inside a
    /// constructor, a boxed-wrapper mapper, and a handler are obliged; a
    /// structured callback result is not.
    #[test]
    fn hof_result_vars_classify_callback_final_results() {
        let only = |var: u8| super::CallbackResults::EMPTY.with(var);
        assert_eq!(StdlibKernel::ListMap.hof_result_vars(), only(1));
        assert_eq!(StdlibKernel::ListFoldl.hof_result_vars(), only(1));
        assert_eq!(StdlibKernel::MaybeMap2.hof_result_vars(), only(2));
        assert_eq!(StdlibKernel::MaybeAndMap.hof_result_vars(), only(1));
        assert!(!StdlibKernel::TaskMap.hof_result_vars().is_empty());
        assert!(!StdlibKernel::JsonDecMap.hof_result_vars().is_empty());
        assert!(!StdlibKernel::JsonDecMap3.hof_result_vars().is_empty());
        assert!(!StdlibKernel::UiOnInput.hof_result_vars().is_empty());
        assert!(StdlibKernel::MaybeAndThen.hof_result_vars().is_empty());
        for k in StdlibKernel::ALL {
            assert!(!k.hof_result_vars().overflowed(), "{k:?}");
        }
    }

    /// Every higher-order kernel owes the callback duty, whatever its class or result.
    ///
    /// A pure kernel over a plain result and one boxing its callback into a
    /// carrier, or of a non-pure class, alike name their callback results.
    #[test]
    fn every_higher_order_kernel_owes_the_callback_duty() {
        for k in [
            StdlibKernel::ListMap,
            StdlibKernel::MaybeMap2,
            StdlibKernel::TaskMap,
            StdlibKernel::JsonDecMap3,
            StdlibKernel::JsonDecMap2,
            StdlibKernel::DbDecMap3,
            StdlibKernel::CmdMap,
            StdlibKernel::UiOnInput,
        ] {
            assert!(!k.hof_result_vars().is_empty(), "{k:?}");
        }
    }

    /// Each callback result names the argument position of the callback returning it.
    #[test]
    fn callback_arg_of_names_the_callback_position() {
        for k in [
            StdlibKernel::ListMap,
            StdlibKernel::DictMap,
            StdlibKernel::ListFoldl,
        ] {
            for var in k.hof_result_vars().vars() {
                assert_eq!(k.callback_arg_of(var), Some(0), "{k:?} var {var}");
            }
        }
        for var in StdlibKernel::MaybeAndMap.hof_result_vars().vars() {
            assert_eq!(StdlibKernel::MaybeAndMap.callback_arg_of(var), Some(1));
        }
        assert_eq!(StdlibKernel::ListMap.callback_arg_of(63), None);
    }

    /// A callback's own function-typed parameter is not searched for results.
    #[test]
    fn callback_result_vars_skip_callback_parameters() {
        use super::{TyShape, callback_result_vars};
        const A: TyShape = TyShape::Var(0);
        const B: TyShape = TyShape::Var(1);
        const C: TyShape = TyShape::Var(2);
        const A_TO_B: TyShape = TyShape::Fun(&A, &B);
        const HIGHER: TyShape = TyShape::Fun(&A_TO_B, &C);
        const SHAPE: TyShape = TyShape::Fun(&HIGHER, &A);
        let found = callback_result_vars(&SHAPE, 1);
        assert!(found.contains(2));
        assert!(!found.contains(1));
        assert!(callback_result_vars(&SHAPE, 0).is_empty());
    }

    /// A variable past the capacity is flagged, never silently dropped.
    #[test]
    fn callback_results_flag_overflow() {
        use super::CallbackResults;
        let last = CallbackResults::CAPACITY - 1;
        let set = CallbackResults::EMPTY.with(0).with(last);
        assert!(set.contains(0));
        assert!(set.contains(last));
        assert!(!set.overflowed());
        assert_eq!(set.vars().collect::<Vec<_>>(), vec![0, last]);
        let over = set.with(CallbackResults::CAPACITY);
        assert!(over.overflowed());
        assert!(!over.contains(CallbackResults::CAPACITY));
        assert_eq!(over.vars().count(), 2);
    }

    mod kernel_type_aliases {
        use super::super::{
            BuiltinTag, FieldTag, HTTP_RESPONSE, KERNEL_TYPE_ALIASES, KernelTypeAlias,
            RowTailShape, TyShape, alias_bodies_closed, alias_pairs_unique,
        };

        const fn alias(
            module: &'static str,
            name: &'static str,
            body: &'static TyShape,
        ) -> KernelTypeAlias {
            KernelTypeAlias { module, name, body }
        }

        #[test]
        fn kernel_type_alias_table_refuses_a_duplicate_a_var_and_a_homed_tag() {
            assert!(alias_pairs_unique(KERNEL_TYPE_ALIASES));
            assert!(alias_bodies_closed(KERNEL_TYPE_ALIASES));
            assert!(
                !alias_pairs_unique(&[
                    alias("Http", "HttpResponse", &HTTP_RESPONSE),
                    alias("Http", "HttpResponse", &TyShape::Unit),
                ]),
                "a repeated (module, name) pair"
            );
            assert!(
                alias_pairs_unique(&[
                    alias("Http", "HttpResponse", &HTTP_RESPONSE),
                    alias("Db", "HttpResponse", &HTTP_RESPONSE),
                ]),
                "one name under two modules"
            );
            let refused: [(&'static TyShape, &str); 5] = [
                (&TyShape::Var(0), "a variable body"),
                (
                    &TyShape::Con(BuiltinTag::List, &[TyShape::Var(0)]),
                    "a variable argument",
                ),
                (
                    &TyShape::Fun(&TyShape::Unit, &TyShape::Unit),
                    "an arrow body",
                ),
                (
                    &TyShape::Record {
                        fields: &[(FieldTag::HttpBody, &TyShape::Unit)],
                        tail: RowTailShape::Open(0),
                    },
                    "an open record",
                ),
                (
                    &TyShape::Con(BuiltinTag::Duration, &[]),
                    "a module-homed constructor",
                ),
            ];
            for (body, why) in refused {
                assert!(!alias_bodies_closed(&[alias("Http", "Bad", body)]), "{why}");
            }
            assert!(alias_bodies_closed(&[alias(
                "Http",
                "Pair",
                &TyShape::Tuple(&[TyShape::Unit, TyShape::Con(BuiltinTag::Int, &[])]),
            )]));
        }

        #[test]
        fn field_tag_text_is_total_and_well_formed() {
            let mut count = 0_usize;
            for tag in FieldTag::all() {
                let text = tag.text();
                count += 1;
                let mut chars = text.chars();
                assert!(
                    chars.next().is_some_and(|c| c.is_ascii_lowercase()),
                    "{tag:?} spells {text:?}"
                );
                assert!(
                    chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
                    "{tag:?} spells {text:?}"
                );
            }
            assert!(count > 0);
        }
    }
}
