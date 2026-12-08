//! The registry of operator environment variables the runtime reads.
//!
//! Each variable is declared once, as a typed key in its subsystem's file. The
//! key's constructor fixes the variable's [`Grammar`], so the parser a consumer
//! reads through and the form the docs and refusals state cannot disagree.
//! [`startup_check`] judges every compiled-in entry before the program's first
//! line and returns every refusal at once.

pub mod data;
pub mod email;
pub mod io;
pub mod limits;
pub mod listen;
pub mod log;
pub mod observe;
pub mod security;
pub mod telemetry;
pub mod web;
pub mod web_tuning;

use crate::env_grammar::{Class, EnvFlag, EnvRefusal, Grammar, HttpUrl, ListenPort, judge};

/// Which runtime feature reads a variable; an entry whose feature is not
/// compiled in is not judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feature {
    /// Read in every build.
    Always,
    /// Read by the `log` module.
    Log,
    /// Read by the `Server.listen` HTTP listener.
    Server,
    /// Read by the served `Ipe.Web` listener.
    Web,
    /// Read by CSV serialisation.
    Csv,
    /// Read by `Email.send`.
    Email,
    /// Read by the deny-private gate every outbound network dial passes.
    Dial,
    /// Read by a database driver's pools.
    Db,
    /// Read by `Config` file and YAML decoding.
    Config,
    /// Read by `Compression` decoding.
    Compression,
    /// Read by the outbound `Http.*` client.
    HttpClient,
    /// Read by `Regex` matching.
    Regex,
    /// Read by the native outbound `WebSocket` client.
    WsClient,
    /// Read by signed session tokens (`Ipe.Auth`).
    Jwt,
}

impl Feature {
    /// Whether this build compiles the reader in.
    #[must_use]
    pub const fn is_compiled(self) -> bool {
        match self {
            Self::Always => true,
            Self::Log => cfg!(feature = "log"),
            Self::Server => cfg!(feature = "server"),
            Self::Web => cfg!(feature = "web"),
            Self::Csv => cfg!(feature = "csv"),
            Self::Email => cfg!(feature = "email"),
            Self::Dial => cfg!(any(
                feature = "http_client",
                feature = "websocket_client",
                feature = "db",
                feature = "db-sqlite",
                feature = "db-postgres",
            )),
            Self::Db => cfg!(any(
                feature = "db",
                feature = "db-sqlite",
                feature = "db-postgres",
            )),
            Self::Config => cfg!(feature = "config"),
            Self::Compression => cfg!(feature = "compression"),
            Self::HttpClient => cfg!(any(
                feature = "http_client",
                all(target_arch = "wasm32", feature = "wasm-client")
            )),
            Self::Regex => cfg!(feature = "regex"),
            Self::WsClient => cfg!(all(
                feature = "websocket_client",
                not(target_arch = "wasm32")
            )),
            Self::Jwt => cfg!(feature = "jwt"),
        }
    }
}

/// When a variable's value takes effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    /// Fixed once at startup; a later `System.setenv` does not move it.
    Startup,
    /// Read again where it is used, so a value a program sets before that use applies.
    AtUse,
}

/// The runtime subsystem that reads a variable, as the reference groups it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subsystem {
    /// The build and the dev loop: a value the build bakes in or `ipe dev`
    /// hands the program it runs.
    Build,
    /// The developer console and its proxy.
    Console,
    /// CSV serialisation.
    Csv,
    /// Database connection pools.
    Db,
    /// Email sending.
    Email,
    /// File I/O limits.
    File,
    /// The HTTP client and the `Server.listen` listener.
    Http,
    /// Logging, tracing and telemetry export.
    Observability,
    /// Regex matching.
    Regex,
    /// Compression.
    Compression,
    /// Config-file loading.
    Config,
    /// The runtime itself.
    Runtime,
    /// The `Ipe.Web` server.
    Web,
    /// WebSocket client and server.
    Ws,
    /// UI layout render.
    Ui,
}

/// The value applied while a variable is unset, as the reference states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultValue {
    /// A phrase, e.g. "unset (info)".
    Text(&'static str),
    /// A number.
    Count(u64),
    /// A TCP port.
    Port(u16),
    /// A boolean switch's position.
    Flag(EnvFlag),
    /// A boolean switch whose unset position the process's posture picks,
    /// stated as a phrase.
    Scoped(&'static str),
}

impl std::fmt::Display for DefaultValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(text) | Self::Scoped(text) => f.write_str(text),
            Self::Count(n) => write!(f, "{n}"),
            Self::Port(port) => write!(f, "{port}"),
            Self::Flag(EnvFlag::On) => f.write_str("on"),
            Self::Flag(EnvFlag::Off) => f.write_str("off"),
        }
    }
}

/// What the reference says about a variable, besides its name and form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Doc {
    /// How the value may be shown.
    pub class: Class,
    /// Which feature reads it.
    pub feature: Feature,
    /// When it takes effect.
    pub lifetime: Lifetime,
    /// Where the reference groups it.
    pub subsystem: Subsystem,
    /// One paragraph on what it controls.
    pub purpose: &'static str,
}

/// What the reference says about a credential variable: a [`Doc`] whose class
/// is [`Class::Secret`] by construction, so a credential key cannot be declared
/// under a class that shows its value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SecretDoc {
    /// Which feature reads it.
    pub feature: Feature,
    /// When it takes effect.
    pub lifetime: Lifetime,
    /// Where the reference groups it.
    pub subsystem: Subsystem,
    /// One paragraph on what it controls.
    pub purpose: &'static str,
}

impl SecretDoc {
    const fn doc(self) -> Doc {
        Doc {
            class: Class::Secret,
            feature: self.feature,
            lifetime: self.lifetime,
            subsystem: self.subsystem,
            purpose: self.purpose,
        }
    }
}

/// One registered variable: its name, its one accepted form, and its docs.
///
/// Built only by a typed key's constructor, which fixes the grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvEntry {
    name: &'static str,
    grammar: Grammar,
    default: DefaultValue,
    doc: Doc,
}

impl EnvEntry {
    /// The variable's name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The one form it accepts.
    #[must_use]
    pub const fn grammar(&self) -> Grammar {
        self.grammar
    }

    /// The value applied while it is unset.
    #[must_use]
    pub const fn default(&self) -> DefaultValue {
        self.default
    }

    /// How its value may be shown.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.doc.class
    }

    /// Which feature reads it.
    #[must_use]
    pub const fn feature(&self) -> Feature {
        self.doc.feature
    }

    /// When it takes effect.
    #[must_use]
    pub const fn lifetime(&self) -> Lifetime {
        self.doc.lifetime
    }

    /// Where the reference groups it.
    #[must_use]
    pub const fn subsystem(&self) -> Subsystem {
        self.doc.subsystem
    }

    /// What it controls.
    #[must_use]
    pub const fn purpose(&self) -> &'static str {
        self.doc.purpose
    }

    /// Whether the default's kind is the grammar's.
    ///
    /// A flag defaults to a switch position or a posture-scoped phrase, and
    /// only a flag does.
    #[must_use]
    pub const fn default_fits_grammar(&self) -> bool {
        matches!(self.grammar, Grammar::Flag)
            == matches!(
                self.default,
                DefaultValue::Flag(_) | DefaultValue::Scoped(_)
            )
    }

    /// The live value (overlay first), uninterpreted, for a reader that judges
    /// the form itself.
    ///
    /// # Errors
    ///
    /// [`std::env::VarError`] when the variable is unset or not Unicode.
    pub fn raw(&self) -> Result<String, std::env::VarError> {
        self.read()
    }

    /// The one read of this entry's live value (overlay first).
    fn read(&self) -> Result<String, std::env::VarError> {
        crate::system::read_env_var(self.name)
    }

    /// Judges the live value (overlay first) against this entry's grammar.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when its value is present but refused.
    pub fn check(&self) -> Result<(), EnvRefusal> {
        self.grammar.check(
            self.name,
            self.doc.class,
            crate::system::read_env_var(self.name),
        )
    }
}

/// A variable whose form its one reader judges where it reads it, so startup
/// never refuses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextKey(EnvEntry);

impl TextKey {
    /// A variable named `name`, documented with `default` while unset.
    #[must_use]
    pub const fn new(name: &'static str, default: &'static str, doc: Doc) -> Self {
        Self(EnvEntry {
            name,
            grammar: Grammar::Reader,
            default: DefaultValue::Text(default),
            doc,
        })
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.0
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0.name
    }

    /// The live value (overlay first), uninterpreted.
    ///
    /// # Errors
    ///
    /// [`std::env::VarError`] when the variable is unset or not Unicode.
    pub fn raw(self) -> Result<String, std::env::VarError> {
        self.0.raw()
    }

    /// The live value (overlay first), not required to be Unicode.
    #[cfg(feature = "debugger")]
    #[must_use]
    pub fn raw_os(self) -> Option<std::ffi::OsString> {
        crate::system::read_env_var_os(self.0.name)
    }
}

/// A variable the build bakes into the binary, read at compile time only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BakedKey {
    key: TextKey,
    default: &'static str,
    value: Option<&'static str>,
}

impl BakedKey {
    /// The variable `name`, documented and served as `default` when the build
    /// baked no `value`. Declared through [`baked`], which spells the name once
    /// for the entry and `option_env!`.
    #[must_use]
    pub const fn new(
        name: &'static str,
        default: &'static str,
        doc: Doc,
        value: Option<&'static str>,
    ) -> Self {
        Self {
            key: TextKey::new(name, default, doc),
            default,
            value,
        }
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.key.entry()
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.key.name()
    }

    /// The value the build baked in, else the default its entry documents.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self.value {
            Some(value) => value,
            None => self.default,
        }
    }
}

/// Declares a [`BakedKey`] whose name the registry entry and `option_env!`
/// share, so the two can never name different variables.
macro_rules! baked {
    ($name:literal, $default:literal, $doc:expr $(,)?) => {
        $crate::env_registry::BakedKey::new($name, $default, $doc, option_env!($name))
    };
}
pub(crate) use baked;

/// A variable holding a TCP port a listener binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortKey(EnvEntry);

impl PortKey {
    /// A port variable named `name`.
    #[must_use]
    pub const fn new(name: &'static str, default: DefaultValue, doc: Doc) -> Self {
        Self(EnvEntry {
            name,
            grammar: Grammar::Port,
            default,
            doc,
        })
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.0
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0.name
    }

    /// Parses a raw lookup of this variable.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when the value is set but not a port.
    pub fn parse(
        self,
        raw: Result<String, std::env::VarError>,
    ) -> Result<Option<ListenPort>, EnvRefusal> {
        judge(
            self.0.name,
            Grammar::Port,
            self.0.doc.class,
            raw,
            ListenPort::parse,
        )
    }

    /// Reads and parses the live value (overlay first); `Ok(None)` when unset.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when the value is set but not a port.
    pub fn read(self) -> Result<Option<ListenPort>, EnvRefusal> {
        self.parse(crate::system::read_env_var(self.0.name))
    }
}

/// A variable naming one member of a closed, lowercase set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChoiceKey {
    entry: EnvEntry,
    names: &'static [&'static str],
}

impl ChoiceKey {
    /// A choice variable named `name` over `names`.
    #[must_use]
    pub const fn new(
        name: &'static str,
        names: &'static [&'static str],
        default: DefaultValue,
        doc: Doc,
    ) -> Self {
        Self {
            entry: EnvEntry {
                name,
                grammar: Grammar::Choice(names),
                default,
                doc,
            },
            names,
        }
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.entry
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.entry.name
    }

    /// The accepted names.
    #[must_use]
    pub const fn names(self) -> &'static [&'static str] {
        self.names
    }

    /// Parses a raw lookup of this variable into the accepted name it spells.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when the value is set but names no member.
    pub fn parse(
        self,
        raw: Result<String, std::env::VarError>,
    ) -> Result<Option<&'static str>, EnvRefusal> {
        let names = self.names;
        judge(
            self.entry.name,
            self.entry.grammar,
            self.entry.doc.class,
            raw,
            |value| crate::env_grammar::choose(names, value),
        )
    }

    /// Reads and parses the live value (overlay first); `Ok(None)` when unset.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when the value is set but names no member.
    pub fn read(self) -> Result<Option<&'static str>, EnvRefusal> {
        self.parse(crate::system::read_env_var(self.entry.name))
    }
}

/// A boolean switch variable, parsed by [`EnvFlag::parse`] with a declared default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlagKey {
    entry: EnvEntry,
    default: EnvFlag,
}

impl FlagKey {
    /// A switch variable named `name`, at `default` while unset.
    #[must_use]
    pub const fn new(name: &'static str, default: EnvFlag, doc: Doc) -> Self {
        Self {
            entry: EnvEntry {
                name,
                grammar: Grammar::Flag,
                default: DefaultValue::Flag(default),
                doc,
            },
            default,
        }
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.entry
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.entry.name
    }

    /// The position applied while the variable is unset.
    #[must_use]
    pub const fn default_flag(self) -> EnvFlag {
        self.default
    }

    /// Parses a raw lookup of this variable; the default when unset.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when the value is set but spells no switch.
    pub fn parse(self, raw: Result<String, std::env::VarError>) -> Result<EnvFlag, EnvRefusal> {
        judge(
            self.entry.name,
            Grammar::Flag,
            self.entry.doc.class,
            raw,
            EnvFlag::parse,
        )
        .map(|flag| flag.unwrap_or(self.default))
    }

    /// Reads and parses the live value (overlay first); the default when unset.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when the value is set but spells no switch.
    pub fn read(self) -> Result<EnvFlag, EnvRefusal> {
        self.parse(crate::system::read_env_var(self.entry.name))
    }
}

/// A boolean switch variable whose unset position the process's posture picks.
///
/// It has no fixed default, so neither a reader nor the reference can state one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopedFlagKey(EnvEntry);

impl ScopedFlagKey {
    /// A switch variable named `name`; `unset` states what the posture picks.
    #[must_use]
    pub const fn new(name: &'static str, unset: &'static str, doc: Doc) -> Self {
        Self(EnvEntry {
            name,
            grammar: Grammar::Flag,
            default: DefaultValue::Scoped(unset),
            doc,
        })
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.0
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0.name
    }

    /// Parses a raw lookup of this variable; `None` when unset.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when the value is set but spells no switch.
    pub fn parse(
        self,
        raw: Result<String, std::env::VarError>,
    ) -> Result<Option<EnvFlag>, EnvRefusal> {
        judge(
            self.0.name,
            Grammar::Flag,
            self.0.doc.class,
            raw,
            EnvFlag::parse,
        )
    }
}

/// A credential an operator sets; its text never reaches a message or a log line.
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorSecret(String);

impl OperatorSecret {
    /// The credential's text, for the one constant-time comparison that uses it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for OperatorSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OperatorSecret(<redacted>)")
    }
}

/// A credential variable's reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretSetting {
    /// The variable is unset.
    Unset,
    /// The variable holds a non-empty Unicode value.
    Set(OperatorSecret),
    /// The variable is set but refused (empty or not Unicode): no credential of
    /// its role is accepted.
    Refused,
}

/// A credential variable: any non-empty Unicode value, never shown.
///
/// The key holds the variable's name, never its value; `Debug` shows the name
/// only. Its class is always [`Class::Secret`]: the constructors take a
/// [`SecretDoc`], so a [`Doc`] naming another class does not type-check.
///
/// ```compile_fail,E0308
/// use ipe_runtime_rust::env_grammar::Class;
/// use ipe_runtime_rust::env_registry::{Doc, Feature, Lifetime, SecretKey, Subsystem};
/// const SHOWN: SecretKey = SecretKey::new(
///     "EXAMPLE_TOKEN",
///     Doc {
///         class: Class::Tunable,
///         feature: Feature::Always,
///         lifetime: Lifetime::Startup,
///         subsystem: Subsystem::Runtime,
///         purpose: "",
///     },
/// );
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SecretKey(EnvEntry);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SecretKey").field(&self.0.name).finish()
    }
}

impl SecretKey {
    /// A credential variable named `name`; unset, its role has no credential.
    #[must_use]
    pub const fn new(name: &'static str, doc: SecretDoc) -> Self {
        Self(EnvEntry {
            name,
            grammar: Grammar::Secret,
            default: DefaultValue::Text("unset"),
            doc: doc.doc(),
        })
    }

    /// A credential variable named `name` read only together with its partner `by`.
    ///
    /// The registry never refuses it alone: `rule` is the accepted form the
    /// parser reading both variables enforces.
    #[must_use]
    pub const fn paired(
        name: &'static str,
        by: ChoiceKey,
        rule: &'static str,
        doc: SecretDoc,
    ) -> Self {
        Self(EnvEntry {
            name,
            grammar: Grammar::Paired {
                by: by.name(),
                rule,
            },
            default: DefaultValue::Text("unset"),
            doc: doc.doc(),
        })
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.0
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0.name
    }

    /// Reads a raw lookup of this variable; a refused value reads [`SecretSetting::Refused`].
    #[must_use]
    pub fn parse(self, raw: Result<String, std::env::VarError>) -> SecretSetting {
        let judged = judge(
            self.0.name,
            Grammar::Secret,
            self.0.doc.class,
            raw,
            |value| Some(OperatorSecret(value.to_owned())),
        );
        match judged {
            Ok(None) => SecretSetting::Unset,
            Ok(Some(secret)) => SecretSetting::Set(secret),
            Err(_) => SecretSetting::Refused,
        }
    }
}

/// A variable holding an absolute `http` or `https` URL a request is posted to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UrlKey(EnvEntry);

impl UrlKey {
    /// A URL variable named `name`; `unset` states the URL used while it is unset.
    #[must_use]
    pub const fn new(name: &'static str, unset: &'static str, doc: Doc) -> Self {
        Self(EnvEntry {
            name,
            grammar: Grammar::HttpUrl,
            default: DefaultValue::Text(unset),
            doc,
        })
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.0
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0.name
    }

    /// Parses a raw lookup of this variable; `Ok(None)` when unset.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when the value is set but not a URL of
    /// the form [`HttpUrl::parse`] admits.
    pub fn parse(
        self,
        raw: Result<String, std::env::VarError>,
    ) -> Result<Option<HttpUrl>, EnvRefusal> {
        judge(
            self.0.name,
            Grammar::HttpUrl,
            self.0.doc.class,
            raw,
            HttpUrl::parse,
        )
    }

    /// Reads and parses the live value (overlay first); `Ok(None)` when unset.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable when the value is set but not a URL of
    /// the form [`HttpUrl::parse`] admits.
    pub fn read(self) -> Result<Option<HttpUrl>, EnvRefusal> {
        self.parse(crate::system::read_env_var(self.0.name))
    }
}

/// A variable holding a decimal ceiling; its name and default are the ceiling's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CeilingKey {
    entry: EnvEntry,
    ceiling: crate::system::EnvCeiling,
}

impl CeilingKey {
    /// The variable `ceiling` reads.
    #[must_use]
    pub const fn new(ceiling: crate::system::EnvCeiling, doc: Doc) -> Self {
        Self {
            entry: EnvEntry {
                name: ceiling.name(),
                grammar: Grammar::Ceiling(ceiling),
                default: DefaultValue::Count(ceiling.default_value()),
                doc,
            },
            ceiling,
        }
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.entry
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.entry.name
    }

    /// The ceiling that parses this variable.
    #[must_use]
    pub const fn ceiling(self) -> crate::system::EnvCeiling {
        self.ceiling
    }
}

/// A variable holding the DNS names an app listener admits besides IP literals
/// and loopback names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostNamesKey(EnvEntry);

impl HostNamesKey {
    /// A host list variable named `name`; while it is unset no DNS name is declared.
    #[must_use]
    pub const fn new(name: &'static str, doc: Doc) -> Self {
        Self(EnvEntry {
            name,
            grammar: Grammar::HostNames,
            default: DefaultValue::Text("unset (IP literals and loopback names only)"),
            doc,
        })
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.0
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0.name
    }

    /// Parses a raw lookup of this variable; the empty set when unset.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable, never the value, when the value is set
    /// but is not a host list.
    pub fn parse(
        self,
        raw: Result<String, std::env::VarError>,
    ) -> Result<crate::inbound_authority::DeclaredNames, EnvRefusal> {
        crate::env_grammar::host_names(self.0.name, raw)
    }

    /// Reads and parses the live value (overlay first); the empty set when unset.
    ///
    /// # Errors
    ///
    /// The refusal naming the variable, never the value, when the value is set
    /// but is not a host list.
    pub fn read(self) -> Result<crate::inbound_authority::DeclaredNames, EnvRefusal> {
        self.parse(crate::system::read_env_var(self.0.name))
    }
}

/// A name no longer read: setting it is refused, naming its replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetiredKey(EnvEntry);

impl RetiredKey {
    /// The retired variable `name`, replaced by `use_instead` when given.
    #[must_use]
    pub const fn new(name: &'static str, use_instead: Option<&'static str>, doc: Doc) -> Self {
        Self(EnvEntry {
            name,
            grammar: Grammar::Retired { use_instead },
            default: DefaultValue::Text("unset"),
            doc,
        })
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.0
    }
}

/// A variable a jail launcher sets to the directories it proved trusted on the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JailRootsKey(EnvEntry);

impl JailRootsKey {
    /// The attestation variable `name`; while it is unset no root is attested.
    #[must_use]
    pub const fn new(name: &'static str, doc: Doc) -> Self {
        Self(EnvEntry {
            name,
            grammar: Grammar::JailRoots,
            default: DefaultValue::Text("unset (no root is attested)"),
            doc,
        })
    }

    /// The registry entry.
    #[must_use]
    pub const fn entry(self) -> EnvEntry {
        self.0
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0.name
    }

    /// Parses a raw lookup of this variable.
    ///
    /// An unset, non-Unicode, or malformed value attests nothing.
    #[must_use]
    pub fn parse(
        self,
        raw: Result<String, std::env::VarError>,
    ) -> crate::scratch_core::JailAttestation {
        raw.map_or_else(
            |_| crate::scratch_core::JailAttestation::none(),
            |value| crate::scratch_core::JailAttestation::parse(&value),
        )
    }

    /// Reads and parses the live value (overlay first).
    #[must_use]
    pub fn read(self) -> crate::scratch_core::JailAttestation {
        self.parse(crate::system::read_env_var(self.0.name))
    }
}

/// Every subsystem's entries, in reference order.
const SUBSYSTEMS: [&[EnvEntry]; 11] = [
    listen::ENTRIES,
    web::ENTRIES,
    security::ENTRIES,
    log::ENTRIES,
    telemetry::ENTRIES,
    data::ENTRIES,
    email::ENTRIES,
    io::ENTRIES,
    limits::ENTRIES,
    observe::ENTRIES,
    web_tuning::ENTRIES,
];

/// Whether `a` and `b` are the same name, for a `const` check.
const fn same_name(a: &str, b: &str) -> bool {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    while let ([x, a_rest @ ..], [y, b_rest @ ..]) = (a, b) {
        if *x != *y {
            return false;
        }
        a = a_rest;
        b = b_rest;
    }
    a.is_empty() && b.is_empty()
}

/// Whether `name` is `IPE_` followed by at least one of `A-Z`, `0-9`, `_`.
const fn is_ipe_name(name: &str) -> bool {
    let [b'I', b'P', b'E', b'_', suffix @ ..] = name.as_bytes() else {
        return false;
    };
    let mut rest: &[u8] = suffix;
    if rest.is_empty() {
        return false;
    }
    while let [b, more @ ..] = rest {
        if !(b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_') {
            return false;
        }
        rest = more;
    }
    true
}

/// Whether `name` is declared by any entry of `subsystems`.
const fn declared_in(name: &str, mut subsystems: &[&[EnvEntry]]) -> bool {
    while let [entries, rest @ ..] = subsystems {
        let mut entries: &[EnvEntry] = entries;
        while let [entry, more @ ..] = entries {
            if same_name(name, entry.name) {
                return true;
            }
            entries = more;
        }
        subsystems = rest;
    }
    false
}

/// Whether every entry's name is an `IPE_` name no later entry declares again.
const fn names_unique_and_prefixed(mut subsystems: &[&[EnvEntry]]) -> bool {
    while let [entries, rest @ ..] = subsystems {
        let mut entries: &[EnvEntry] = entries;
        while let [entry, more @ ..] = entries {
            if !is_ipe_name(entry.name)
                || declared_in(entry.name, &[more])
                || declared_in(entry.name, rest)
            {
                return false;
            }
            entries = more;
        }
        subsystems = rest;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if two entries declare one name or a name is not `IPE_[A-Z0-9_]+`, so each variable has exactly one declaration [ledger #boundary]
const _: () = assert!(names_unique_and_prefixed(&SUBSYSTEMS));

/// Whether every entry of every subsystem has a default of its grammar's kind.
const fn defaults_fit_grammars(mut subsystems: &[&[EnvEntry]]) -> bool {
    while let [entries, rest @ ..] = subsystems {
        let mut entries: &[EnvEntry] = entries;
        while let [entry, more @ ..] = entries {
            if !entry.default_fits_grammar() {
                return false;
            }
            entries = more;
        }
        subsystems = rest;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a registered entry's default is not of its grammar's kind, so a switch always documents a switch position [ledger #boundary]
const _: () = assert!(defaults_fit_grammars(&SUBSYSTEMS));

/// Every registered variable, for the reference generator.
#[doc(hidden)]
pub fn registry() -> impl Iterator<Item = &'static EnvEntry> {
    SUBSYSTEMS.into_iter().flatten()
}

/// Judges every entry whose feature is compiled in, in order, collecting every
/// refusal rather than stopping at the first.
pub fn check_entries<'a>(entries: impl IntoIterator<Item = &'a EnvEntry>) -> Vec<EnvRefusal> {
    entries
        .into_iter()
        .filter(|entry| entry.feature().is_compiled())
        .filter_map(|entry| entry.check().err())
        .collect()
}

/// Judges every compiled-in registered variable before the program's first
/// line, then fixes the values read once per process.
///
/// # Errors
///
/// Every refusal, in registry order, so an operator fixes a deployment in one
/// round trip.
pub fn startup_check() -> Result<(), Vec<EnvRefusal>> {
    let mut refusals = check_entries(registry());
    if refusals.is_empty() {
        if let Err(refusal) = crate::core::recursion_startup_check() {
            refusals.push(EnvRefusal::Ceiling(refusal));
        }
        #[cfg(feature = "log")]
        if let Err(refusal) = crate::log::startup_check() {
            refusals.push(refusal);
        }
        security::fix_posture();
        data::fix_jail_attestation();
        crate::telemetry::fix_deployment_posture();
        crate::telemetry::fix_frame_ancestors();
        #[cfg(feature = "web")]
        crate::web::fix_launch_env();
        #[cfg(any(feature = "web", feature = "debugger", feature = "control-wire"))]
        crate::control::transport::fix_control_token();
        #[cfg(feature = "server")]
        crate::server::fix_declared_names();
    }
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(refusals)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    const DOC: Doc = Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::Startup,
        subsystem: Subsystem::Runtime,
        purpose: "a registry test probe",
    };

    #[test]
    fn names_are_unique_and_prefixed() {
        let mut seen = std::collections::BTreeSet::new();
        for entry in registry() {
            assert!(entry.name().starts_with("IPE_"), "{}", entry.name());
            assert!(
                entry
                    .name()
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
                "{}",
                entry.name()
            );
            assert!(
                seen.insert(entry.name()),
                "{} is registered twice",
                entry.name()
            );
            assert!(!entry.purpose().is_empty(), "{}", entry.name());
        }
        assert!(!seen.is_empty());
    }

    /// A ceiling entry reads the variable its ceiling parses.
    #[test]
    fn ceiling_entries_name_their_ceilings_variable() {
        for entry in registry() {
            if let Grammar::Ceiling(ceiling) = entry.grammar() {
                assert_eq!(ceiling.name(), entry.name());
                assert_eq!(
                    entry.default(),
                    DefaultValue::Count(ceiling.default_value())
                );
            }
        }
    }

    /// A choice's names are lowercase, so the case-folded match is exact.
    #[test]
    fn choice_names_are_lowercase_and_distinct() {
        for entry in registry() {
            if let Grammar::Choice(names) = entry.grammar() {
                assert!(!names.is_empty(), "{}", entry.name());
                for name in names {
                    assert!(
                        !name.is_empty() && name.bytes().all(|b| !b.is_ascii_uppercase()),
                        "{}: {name}",
                        entry.name()
                    );
                }
                let distinct: std::collections::BTreeSet<_> = names.iter().collect();
                assert_eq!(distinct.len(), names.len(), "{}", entry.name());
            }
        }
    }

    /// A paired variable's partner is a registered choice, so the parser
    /// reading both has a closed set to select by.
    #[test]
    fn every_paired_variable_names_a_registered_choice() {
        let mut paired = 0_usize;
        for entry in registry() {
            if let Grammar::Paired { by, rule } = entry.grammar() {
                paired += 1;
                assert!(!rule.is_empty(), "{}", entry.name());
                assert!(
                    registry().any(|partner| partner.name() == by
                        && matches!(partner.grammar(), Grammar::Choice(_))),
                    "{} is paired with {by}, which is no registered choice",
                    entry.name()
                );
            }
        }
        assert!(paired > 0, "the store path is a paired variable");
    }

    /// Three malformed variables yield three refusals, in entry order.
    #[test]
    fn check_collects_every_refusal_in_order() {
        const A: PortKey = PortKey::new("IPE_REGISTRY_TEST_PORT_A", DefaultValue::Port(1), DOC);
        const B: ChoiceKey = ChoiceKey::new(
            "IPE_REGISTRY_TEST_CHOICE_B",
            &["one", "two"],
            DefaultValue::Text("one"),
            DOC,
        );
        const C: PortKey = PortKey::new("IPE_REGISTRY_TEST_PORT_C", DefaultValue::Port(1), DOC);
        const GOOD: PortKey =
            PortKey::new("IPE_REGISTRY_TEST_PORT_GOOD", DefaultValue::Port(1), DOC);
        const UNSET: PortKey =
            PortKey::new("IPE_REGISTRY_TEST_PORT_UNSET", DefaultValue::Port(1), DOC);
        let set = [(A.name(), "99999"), (B.name(), "three"), (C.name(), "")];
        for (name, value) in set {
            crate::system::locked_set_var(name, value);
        }
        crate::system::locked_set_var(GOOD.name(), "8080");
        crate::system::locked_remove_var(UNSET.name());
        let entries = [A.entry(), GOOD.entry(), B.entry(), UNSET.entry(), C.entry()];
        let refusals = check_entries(&entries);
        for (name, _) in set {
            crate::system::locked_remove_var(name);
        }
        crate::system::locked_remove_var(GOOD.name());
        let names: Vec<_> = refusals.iter().map(EnvRefusal::name).collect();
        assert_eq!(names, [A.name(), B.name(), C.name()], "{refusals:?}");
        let text: Vec<String> = refusals.iter().map(ToString::to_string).collect();
        assert!(text[0].contains("1..=65535"), "{}", text[0]);
        assert!(text[1].contains("one of one, two"), "{}", text[1]);
        assert!(text[2].contains("empty value"), "{}", text[2]);
    }

    /// A retired name refuses only while set, naming its replacement.
    #[test]
    fn retired_entry_refuses_when_set() {
        const OLD: RetiredKey = RetiredKey::new(
            "IPE_REGISTRY_TEST_RETIRED",
            Some("IPE_REGISTRY_TEST_NEW"),
            DOC,
        );
        crate::system::locked_remove_var(OLD.entry().name());
        assert!(check_entries(&[OLD.entry()]).is_empty());
        crate::system::locked_set_var(OLD.entry().name(), "1");
        let refusals = check_entries(&[OLD.entry()]);
        crate::system::locked_remove_var(OLD.entry().name());
        assert_eq!(
            refusals,
            [EnvRefusal::Retired {
                name: "IPE_REGISTRY_TEST_RETIRED",
                use_instead: Some("IPE_REGISTRY_TEST_NEW"),
            }]
        );
    }

    /// An entry whose reader is not compiled in is not judged.
    #[test]
    fn entry_of_an_absent_feature_is_skipped() {
        const SERVED: PortKey = PortKey::new(
            "IPE_REGISTRY_TEST_PORT_SERVED",
            DefaultValue::Port(1),
            Doc {
                feature: Feature::Server,
                ..DOC
            },
        );
        crate::system::locked_set_var(SERVED.name(), "abc");
        let refusals = check_entries(&[SERVED.entry()]);
        crate::system::locked_remove_var(SERVED.name());
        assert_eq!(refusals.len(), usize::from(cfg!(feature = "server")));
    }

    /// The registry is reachable from the crate root only by its module path:
    /// neither crate root re-exports it into an emitted program's namespace,
    /// and the vendored root declares both modules.
    #[test]
    fn crate_roots_declare_but_never_glob_export_the_registry() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let roots = [
            manifest.join("src/mod.rs"),
            manifest.join("../../compiler/backend/rust/templates/ipe_runtime/mod.rs"),
        ];
        for root in roots {
            #[allow(clippy::expect_used)] // a missing crate root is the failure under test
            let text = std::fs::read_to_string(&root).expect("read a runtime crate root");
            for module in ["env_grammar", "env_registry"] {
                assert!(
                    text.lines()
                        .any(|l| l.trim() == format!("pub mod {module};")),
                    "{} must declare `pub mod {module};`",
                    root.display()
                );
                assert!(
                    !text.contains(&format!("pub use {module}")),
                    "{} must not re-export {module}",
                    root.display()
                );
            }
        }
    }

    /// A malformed `IPE_HTTP_ALLOWED_HOSTS` refuses startup naming the variable
    /// and never the value; a well-formed list admits.
    #[test]
    fn malformed_allowed_hosts_refuses_startup() {
        use crate::inbound_authority::HostListRefusal;
        let key = listen::ALLOWED_HOSTS;
        let host_refusals = |value: &str| {
            crate::system::locked_set_var(key.name(), value);
            let refusals = check_entries(&[key.entry()]);
            crate::system::locked_remove_var(key.name());
            refusals
        };
        let compiled = key.entry().feature().is_compiled();
        let refused = host_refusals("a.com:80");
        if compiled {
            assert_eq!(
                refused,
                vec![EnvRefusal::HostNames {
                    name: "IPE_HTTP_ALLOWED_HOSTS",
                    refusal: HostListRefusal::Malformed { index: 0 },
                }]
            );
            let text = refused.iter().map(ToString::to_string).collect::<String>();
            assert!(text.contains("IPE_HTTP_ALLOWED_HOSTS"), "{text}");
            assert!(!text.contains("a.com"), "{text}");
            crate::system::locked_set_var(key.name(), "a.com:80");
            let startup = startup_check();
            crate::system::locked_remove_var(key.name());
            assert!(
                startup.is_err_and(|all| all.iter().any(|r| matches!(
                    r,
                    EnvRefusal::HostNames {
                        name: "IPE_HTTP_ALLOWED_HOSTS",
                        ..
                    }
                ))),
                "startup must refuse a malformed host list"
            );
        } else {
            assert!(refused.is_empty(), "{refused:?}");
        }
        assert!(host_refusals("review.example.com").is_empty());
    }

    /// The registered names `text` reads by literal name, outside the registry.
    fn literal_reads(text: &str) -> Vec<&'static str> {
        registry()
            .map(EnvEntry::name)
            .filter(|name| {
                [
                    concat!("read_env_var", "(\""),
                    concat!("read_env_var_os", "(\""),
                ]
                .iter()
                .any(|read| text.contains(&format!("{read}{name}\")")))
            })
            .collect()
    }

    /// Every runtime source file outside the registry, as `(path under src/, text)`.
    #[allow(clippy::expect_used)] // a test reading its own crate's source tree
    fn runtime_sources() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut pending = vec![root.clone()];
        let mut out = Vec::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).expect("the runtime source tree is readable") {
                let path = entry.expect("a readable directory entry").path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let rel = path
                        .strip_prefix(&root)
                        .expect("under src/")
                        .to_string_lossy()
                        .replace('\\', "/");
                    if !rel.starts_with("env_registry/") {
                        let text = std::fs::read_to_string(&path).expect("a UTF-8 source file");
                        out.push((rel, text));
                    }
                }
            }
        }
        out
    }

    /// The body of the `fn {name}` item in `text`, up to its closing brace at
    /// column 0, or `None` when `text` declares no such item.
    fn item_body<'t>(text: &'t str, name: &str) -> Option<&'t str> {
        let start = text.find(&format!("fn {name}"))?;
        let rest = text.get(start..)?;
        let end = rest.find("\n}\n")?;
        rest.get(..end)
    }

    /// The browser entry judges the environment before the program's first
    /// line, as a native `main` does, and a program whose environment was
    /// refused or never judged does not start.
    ///
    /// Both entry hooks reach the one judge, which sets the one latch from the
    /// frame-admission fold; the trusting hook registers its frames before the
    /// judge runs; the exiting `frames::register` has no wasm32 form.
    #[test]
    fn the_browser_entry_runs_the_startup_check_before_the_program() {
        let sources = runtime_sources();
        let source_of = |name: &str| {
            sources
                .iter()
                .find(|(file, _)| file == name)
                .map(|(_, text)| text.as_str())
        };
        let wasm = source_of("wasm/mod.rs");
        let judge = wasm.and_then(|text| item_body(text, "judge_startup("));
        let check = judge.and_then(|body| body.find("crate::env_registry::startup_check()"));
        let fold = judge.and_then(|body| body.find("startup_accepted("));
        let set = judge.and_then(|body| body.find("STARTUP_ACCEPTED.set("));
        assert!(
            matches!((check, fold, set), (Some(c), Some(f), Some(s)) if c < f && f < s)
                && judge.is_some_and(|body| body.matches("STARTUP_ACCEPTED.set(").count() == 1),
            "the startup judge must check the environment, fold, then set the latch once: {judge:?}"
        );
        assert_eq!(
            wasm.map(|text| text.matches("STARTUP_ACCEPTED.set(").count()),
            Some(1),
            "only the startup judge sets the latch"
        );
        let hook = wasm.and_then(|text| item_body(text, "install_panic_hook()"));
        assert!(
            hook.is_some_and(|body| body.contains("judge_startup(FrameAdmission::NoList)")),
            "the browser entry hook must reach the startup judge: {hook:?}"
        );
        let trusting = wasm.and_then(|text| item_body(text, "install_panic_hook_trusting_frames("));
        let register = trusting.and_then(|body| body.find("crate::frames::try_register("));
        let judged = trusting.and_then(|body| body.find("judge_startup("));
        assert!(
            matches!((register, judged), (Some(r), Some(j)) if r < j),
            "the trusting hook must register its frames before the judge: {trusting:?}"
        );
        let frames = source_of("frames.rs").unwrap_or_default();
        let declared: Vec<&str> = frames
            .lines()
            .collect::<Vec<_>>()
            .windows(2)
            .filter(|pair| {
                pair.get(1)
                    .is_some_and(|line| line.starts_with("pub fn register("))
            })
            .filter_map(|pair| pair.first().copied())
            .collect();
        assert!(
            declared.len() == 1
                && declared.iter().all(|attr| attr.starts_with("#[cfg(")
                    && attr.contains("not(target_arch = \"wasm32\")")),
            "`frames::register` must be declared once, never on wasm32: {declared:?}"
        );
        let start = wasm.and_then(|text| item_body(text, "run_start<"));
        let gate = start.and_then(|body| body.find("STARTUP_ACCEPTED.get() != Some(&true)"));
        let spawn = start.and_then(|body| body.find("spawn_local("));
        assert!(
            matches!((gate, spawn), (Some(g), Some(s)) if g < s),
            "the browser entry must not start an unjudged program: {start:?}"
        );
    }

    /// A registered variable is read only through its key: no runtime source
    /// reads one by its literal name, so a lazy read a running program's
    /// `System.setenv` could steer has no spelling to hide behind.
    #[test]
    fn registered_variables_are_read_only_through_their_keys() {
        let sources = runtime_sources();
        assert!(sources.len() > 50, "the scan sees the runtime sources");
        let stray: Vec<String> = sources
            .iter()
            .flat_map(|(file, text)| {
                literal_reads(text)
                    .into_iter()
                    .map(move |name| format!("{file}: {name}"))
            })
            .collect();
        assert!(
            stray.is_empty(),
            "read these through their registered key: {stray:#?}"
        );
    }

    /// The scan names a literal read of a registered security switch.
    #[test]
    fn the_literal_read_scan_catches_a_posture_read() {
        let text = concat!(
            "let on = crate::system::",
            "read_env_var",
            "(\"IPE_CSRF\");"
        );
        assert_eq!(literal_reads(text), vec!["IPE_CSRF"]);
        let os = concat!(
            "crate::system::",
            "read_env_var_os",
            "(\"IPE_TRUSTED_PROXY\")"
        );
        assert_eq!(literal_reads(os), vec!["IPE_TRUSTED_PROXY"]);
        assert!(literal_reads(concat!("read_env_var", "(\"IPE_CSRF_X\")")).is_empty());
    }
}
