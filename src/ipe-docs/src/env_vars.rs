//! The `IPE_*` environment-variable reference, projected from the registries
//! that declare each variable.

use std::borrow::Cow;
use std::sync::LazyLock;

/// A documented `IPE_*` environment variable: one registry declaration as the
/// reference shows it.
///
/// Only a projection of a declaration builds one, so a row the registries do
/// not declare cannot exist:
///
/// ```compile_fail
/// use ipe_docs::env_vars::{Class, EnvVar, Subsystem};
/// let _row = EnvVar {
///     name: "IPE_UNDECLARED",
///     default: "unset".into(),
///     purpose: "A variable no registry declares.",
///     subsystem: Subsystem::Build,
///     class: Class::Tunable,
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvVar {
    name: &'static str,
    default: Cow<'static, str>,
    purpose: &'static str,
    subsystem: Subsystem,
    class: Class,
}

impl EnvVar {
    /// The environment variable name, e.g. `IPE_LOG_LEVEL`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Default value as a human-readable string, e.g. `"info"` or `"unset"`.
    #[must_use]
    pub fn default_text(&self) -> &str {
        &self.default
    }

    /// One-line description of what the variable controls.
    #[must_use]
    pub const fn purpose(&self) -> &'static str {
        self.purpose
    }

    /// The subsystem that reads this variable.
    #[must_use]
    pub const fn subsystem(&self) -> Subsystem {
        self.subsystem
    }

    /// Operational classification.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.class
    }
}

/// Operational classification of an environment variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// A runtime knob that changes behaviour or performance. Safe to expose in
    /// documentation; the default is always the conservative choice.
    Tunable,
    /// A secret credential — token, key, or password. Provide via a secret
    /// manager; never commit or log the value.
    Secret,
    /// A security-boundary switch. Loosening widens the trust boundary;
    /// document the trade-off before changing from the default.
    SecurityTunable,
}

impl Class {
    /// Short label used in the generated reference table.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Tunable => "Tunable",
            Self::Secret => "Secret",
            Self::SecurityTunable => "SecurityTunable",
        }
    }
}

/// The subsystem that reads the variable — used for grouping in the reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subsystem {
    /// `ipe dev build` / static-build pipeline.
    Build,
    /// Type solver and compiler internals.
    Compiler,
    /// Console / developer-console proxy and auth.
    Console,
    /// CSV serialisation.
    Csv,
    /// Database connection pools.
    Db,
    /// Email sending.
    Email,
    /// File I/O limits.
    File,
    /// FFI / Rust-crate binding sandbox.
    Ffi,
    /// Outbound HTTP client.
    Http,
    /// Observability: logging, tracing, telemetry export.
    Observability,
    /// Regex matching input ceiling.
    Regex,
    /// Compression (gzip / zstd decompression).
    Compression,
    /// Config-file loading.
    Config,
    /// Runtime embedding and home directory.
    Runtime,
    /// Web server — session, CSRF, routing, static assets.
    Web,
    /// WebSocket (client and server).
    Ws,
    /// `ipe doc` / documentation server.
    Doc,
    /// UI layout render — developer overlays and diagnostics.
    Ui,
}

impl Subsystem {
    /// Human-readable display name for the generated reference.
    #[must_use]
    pub const fn display(self) -> &'static str {
        match self {
            Self::Build => "Build",
            Self::Compiler => "Compiler",
            Self::Console => "Console",
            Self::Csv => "CSV",
            Self::Db => "Database",
            Self::Doc => "Doc",
            Self::Email => "Email",
            Self::Ffi => "FFI",
            Self::File => "File",
            Self::Http => "HTTP client",
            Self::Observability => "Observability",
            Self::Regex => "Regex",
            Self::Compression => "Compression",
            Self::Config => "Config",
            Self::Runtime => "Runtime",
            Self::Ui => "UI render",
            Self::Web => "Web server",
            Self::Ws => "WebSocket",
        }
    }
}

/// Every documented `IPE_*` variable, ordered by subsystem, then alphabetically.
///
/// A projection of the two registries that declare a variable: the runtime's
/// (`ipe_runtime_rust::env_registry`), which an emitted program links, and the
/// toolchain's (`ipe_env::registry`), which only the `ipe` CLI, the compiler
/// and the test harnesses link. A row exists only as a projection of a
/// declaration: [`EnvVar`]'s fields are private, so no table outside the
/// registries can add one. A variable set only by an Ipê process on its child,
/// or read only by a test harness, is declared but not documented. The
/// generator renders this table into `docs/reference/env.md`.
pub static ENV_VARS: LazyLock<Vec<EnvVar>> = LazyLock::new(|| {
    let mut vars: Vec<EnvVar> = ipe_runtime_rust::env_registry::registry()
        .filter_map(project_runtime)
        .chain(
            ipe_env::registry::ENTRIES
                .iter()
                .filter_map(project_toolchain),
        )
        .collect();
    vars.sort_by_key(|v| (subsystem_rank(v.subsystem), v.name));
    vars
});

/// Every declared `IPE_*` variable, documented or not, in either registry.
pub fn declared_names() -> impl Iterator<Item = &'static str> {
    ipe_runtime_rust::env_registry::registry()
        .map(ipe_runtime_rust::env_registry::EnvEntry::name)
        .chain(ipe_env::registry::ENTRIES.iter().map(|key| key.name()))
}

/// Every declared variable whose class the reference documents, read off the
/// declarations themselves rather than [`ENV_VARS`], so the generator can
/// prove its output covers them.
pub fn documented_declared_names() -> impl Iterator<Item = &'static str> {
    ipe_runtime_rust::env_registry::registry()
        .filter(|entry| entry.class() != ipe_runtime_rust::env_grammar::Class::Internal)
        .map(ipe_runtime_rust::env_registry::EnvEntry::name)
        .chain(
            ipe_env::registry::ENTRIES
                .iter()
                .filter(|key| key.doc().class.is_documented())
                .map(|key| key.name()),
        )
}

/// A runtime registry entry as a documented row; an internal variable, set
/// only by the dev supervisor, is not documented.
fn project_runtime(entry: &ipe_runtime_rust::env_registry::EnvEntry) -> Option<EnvVar> {
    use ipe_runtime_rust::env_grammar::Class as RuntimeClass;
    let class = match entry.class() {
        RuntimeClass::Tunable => Class::Tunable,
        RuntimeClass::Secret => Class::Secret,
        RuntimeClass::SecurityTunable => Class::SecurityTunable,
        RuntimeClass::Internal => return None,
    };
    Some(EnvVar {
        name: entry.name(),
        default: Cow::Owned(entry.default().to_string()),
        purpose: entry.purpose(),
        subsystem: runtime_subsystem(entry.subsystem()),
        class,
    })
}

/// A toolchain registry key as a documented row; an internal or harness
/// variable is not documented.
const fn project_toolchain(key: &ipe_env::registry::EnvKey) -> Option<EnvVar> {
    use ipe_env::registry::Class as ToolchainClass;
    let doc = key.doc();
    let class = match doc.class {
        ToolchainClass::Tunable => Class::Tunable,
        ToolchainClass::Secret => Class::Secret,
        ToolchainClass::SecurityTunable => Class::SecurityTunable,
        ToolchainClass::Internal | ToolchainClass::Harness => return None,
    };
    Some(EnvVar {
        name: key.name(),
        default: Cow::Borrowed(doc.default),
        purpose: doc.purpose,
        subsystem: toolchain_subsystem(doc.subsystem),
        class,
    })
}

/// The reference section a runtime subsystem is grouped under.
const fn runtime_subsystem(subsystem: ipe_runtime_rust::env_registry::Subsystem) -> Subsystem {
    use ipe_runtime_rust::env_registry::Subsystem as Runtime;
    match subsystem {
        Runtime::Build => Subsystem::Build,
        Runtime::Console => Subsystem::Console,
        Runtime::Csv => Subsystem::Csv,
        Runtime::Db => Subsystem::Db,
        Runtime::Email => Subsystem::Email,
        Runtime::File => Subsystem::File,
        Runtime::Http => Subsystem::Http,
        Runtime::Observability => Subsystem::Observability,
        Runtime::Regex => Subsystem::Regex,
        Runtime::Compression => Subsystem::Compression,
        Runtime::Config => Subsystem::Config,
        Runtime::Runtime => Subsystem::Runtime,
        Runtime::Web => Subsystem::Web,
        Runtime::Ws => Subsystem::Ws,
        Runtime::Ui => Subsystem::Ui,
    }
}

/// The reference section a toolchain subsystem is grouped under.
const fn toolchain_subsystem(subsystem: ipe_env::registry::Subsystem) -> Subsystem {
    use ipe_env::registry::Subsystem as Toolchain;
    match subsystem {
        Toolchain::Build => Subsystem::Build,
        Toolchain::Compiler => Subsystem::Compiler,
        Toolchain::Doc => Subsystem::Doc,
        Toolchain::Ffi => Subsystem::Ffi,
        Toolchain::Runtime => Subsystem::Runtime,
    }
}

/// The position of `subsystem`'s section in the reference.
const fn subsystem_rank(subsystem: Subsystem) -> usize {
    match subsystem {
        Subsystem::Build => 0,
        Subsystem::Console => 1,
        Subsystem::Compiler => 2,
        Subsystem::Compression => 3,
        Subsystem::Config => 4,
        Subsystem::Csv => 5,
        Subsystem::Regex => 6,
        Subsystem::Db => 7,
        Subsystem::Doc => 8,
        Subsystem::Email => 9,
        Subsystem::Ffi => 10,
        Subsystem::File => 11,
        Subsystem::Http => 12,
        Subsystem::Observability => 13,
        Subsystem::Runtime => 14,
        Subsystem::Web => 15,
        Subsystem::Ws => 16,
        Subsystem::Ui => 17,
    }
}

/// `IPE_*` tokens in shipped source that name no environment variable, each
/// with why. Every other `IPE_*` token in shipped source is a declared
/// variable, read through its registry key.
pub static EXCLUDED_NAMES: &[&str] = &[
    // The linker-retained static an emitted release binary carries its
    // capability floor in; `ipe release run` reads it out of the file.
    "IPE_CAPABILITY_FLOOR",
    // The compile-time channel from the `ipe-index` build script to its crate
    // (`cargo:rustc-env` read by `env!`); no process environment holds it.
    "IPE_INDEX_EXTRACTOR",
    // The emitted web entry's model-schema tag constant.
    "IPE_WEB_MODEL_SCHEMA_TAG",
    // The emitted web entry's `Msg`-set descriptor constant, which the dev
    // loop's hot classifier locates by name.
    "IPE_WEB_MSG_SET",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// The documented `IPE_FILE_READ_MAX` default is the enforced runtime const.
    #[test]
    fn file_read_max_default_matches_runtime() {
        let entry = ENV_VARS.iter().find(|v| v.name() == "IPE_FILE_READ_MAX");
        let expected = format!("{} ", ipe_runtime_rust::file::READ_FILE_DEFAULT_CEILING);
        assert!(
            entry.is_some_and(|v| v.default_text().starts_with(&expected)),
            "IPE_FILE_READ_MAX default must start with {expected:?}: {entry:?}"
        );
    }

    /// The documented `Server.listen` body-ceiling default is the enforced runtime const.
    #[test]
    fn server_max_body_default_matches_runtime() {
        let ceiling = ipe_runtime_rust::server::MAX_BODY_CEILING;
        let entry = ENV_VARS.iter().find(|v| v.name() == ceiling.name());
        let expected = format!("{} ", ceiling.default_value());
        assert!(
            entry.is_some_and(|v| v.default_text().starts_with(&expected)
                && v.default_text().contains(" for `Server.listen`;")),
            "{} default must start with {expected:?} for `Server.listen`: {entry:?}",
            ceiling.name()
        );
    }

    /// The documented `/_ipe/event` body-ceiling default is the enforced runtime const.
    #[test]
    fn web_max_body_default_matches_runtime() {
        let ceiling = ipe_runtime_rust::web::WEB_MAX_BODY_CEILING;
        let entry = ENV_VARS.iter().find(|v| v.name() == ceiling.name());
        let expected = format!("; {} ", ceiling.default_value());
        assert!(
            entry.is_some_and(|v| v.default_text().contains(&expected)
                && v.default_text().ends_with(" for `/_ipe/event`")),
            "{} default must hold {expected:?} for `/_ipe/event`: {entry:?}",
            ceiling.name()
        );
    }

    /// The documented `IPE_DB_MAX_POOLS` default is the enforced runtime const.
    #[test]
    fn db_pools_default_matches_runtime() {
        let ceiling = ipe_runtime_rust::system::DB_POOLS_CEILING;
        let entry = ENV_VARS.iter().find(|v| v.name() == ceiling.name());
        let expected = ceiling.default_value().to_string();
        assert!(
            entry.is_some_and(|v| v.default_text() == expected),
            "{} default must be {expected:?}: {entry:?}",
            ceiling.name()
        );
    }

    /// The documented `IPE_DB_MAX_CONNECTIONS` default is the enforced runtime const.
    #[test]
    fn db_connections_default_matches_runtime() {
        let ceiling = ipe_runtime_rust::system::DB_CONNECTIONS_CEILING;
        let entry = ENV_VARS.iter().find(|v| v.name() == ceiling.name());
        let expected = ceiling.default_value().to_string();
        assert!(
            entry.is_some_and(|v| v.default_text() == expected),
            "{} default must be {expected:?}: {entry:?}",
            ceiling.name()
        );
    }

    /// The documented `IPE_PROCESS_TIMEOUT` default is the enforced runtime const.
    #[test]
    fn process_timeout_default_matches_runtime() {
        let ceiling = ipe_runtime_rust::system::PROCESS_WALL_CEILING;
        let entry = ENV_VARS.iter().find(|v| v.name() == ceiling.name());
        let expected = format!("{} ", ceiling.default_value());
        assert!(
            entry.is_some_and(|v| v.default_text().starts_with(&expected)),
            "{} default must start with {expected:?}: {entry:?}",
            ceiling.name()
        );
    }

    /// The documented `IPE_WEB_FRAME_ANCESTORS` default is the policy the
    /// runtime serves when the variable is unset: same-origin framing only.
    #[test]
    fn frame_ancestors_default_matches_runtime() {
        use ipe_runtime_rust::csp::{ContentSecurityPolicy, Guarded};
        let served = ContentSecurityPolicy::for_guard(&Guarded::Response, None).header_value();
        assert!(
            served.ends_with("frame-ancestors 'self'"),
            "an unset framing policy must serve same-origin framing: {served}"
        );
        let entry = ENV_VARS
            .iter()
            .find(|v| v.name() == ipe_runtime_rust::telemetry::FRAME_ANCESTORS_ENV);
        assert!(
            entry.is_some_and(|v| v.default_text().contains("same-origin")
                && v.purpose().contains("frame-ancestors 'self'")
                && v.purpose().contains("X-Frame-Options: SAMEORIGIN")),
            "IPE_WEB_FRAME_ANCESTORS must document the same-origin default: {entry:?}"
        );
    }

    #[test]
    fn env_var_names_unique() {
        let mut seen = std::collections::HashSet::new();
        for v in ENV_VARS.iter() {
            assert!(
                seen.insert(v.name()),
                "ENV_VARS: duplicate name '{}'",
                v.name()
            );
        }
    }

    /// The operator listen-port vars are documented; the supervisor's
    /// relocation var is declared but internal, so never documented.
    #[test]
    fn operator_port_vars_registered_relocation_var_internal() {
        for name in ["IPE_SERVER_PORT", "IPE_WEB_PORT"] {
            assert!(
                ENV_VARS.iter().any(|v| v.name() == name),
                "{name} is an operator var and must be documented"
            );
        }
        let relocation = ipe_runtime_rust::env_registry::listen::LISTEN_PORT_RELOCATION.name();
        assert!(declared_names().any(|name| name == relocation));
        assert!(
            ENV_VARS.iter().all(|v| v.name() != relocation),
            "the relocation var is internal and must never be documented"
        );
    }

    /// The merged table keeps each section together and alphabetical.
    #[test]
    fn merged_table_is_grouped_and_sorted() {
        let keys: Vec<(usize, &str)> = ENV_VARS
            .iter()
            .map(|v| (subsystem_rank(v.subsystem()), v.name()))
            .collect();
        assert!(keys.is_sorted(), "{keys:?}");
    }

    /// No variable is declared in both registries.
    #[test]
    fn the_registries_declare_disjoint_names() {
        for entry in ipe_runtime_rust::env_registry::registry() {
            assert!(
                ipe_env::registry::ENTRIES
                    .iter()
                    .all(|key| key.name() != entry.name()),
                "{} is declared by both the runtime and the toolchain registry",
                entry.name()
            );
        }
    }

    /// Every row projects a declaration, and every documented declaration has
    /// exactly one row; an internal or harness declaration has none.
    #[test]
    fn rows_and_documented_declarations_match_one_to_one() {
        let documented: std::collections::BTreeSet<&str> = documented_declared_names().collect();
        let declared: std::collections::BTreeSet<&str> = declared_names().collect();
        let rows: std::collections::BTreeSet<&str> = ENV_VARS.iter().map(EnvVar::name).collect();
        assert_eq!(rows, documented);
        assert_eq!(rows.len(), ENV_VARS.len());
        assert!(rows.is_subset(&declared));
        let harness = ipe_env::registry::BLESS.name();
        assert!(declared.contains(harness) && !rows.contains(harness));
    }

    /// A registry row carries the registry's own default and purpose.
    #[test]
    fn registry_rows_carry_the_registry_text() {
        let entry = ipe_runtime_rust::env_registry::web::WEB_PORT.entry();
        let row = ENV_VARS.iter().find(|v| v.name() == entry.name());
        assert!(
            row.is_some_and(|v| v.default_text() == "8000"
                && v.purpose() == entry.purpose()
                && v.subsystem() == Subsystem::Web),
            "{row:?}"
        );
    }

    /// A toolchain row carries the toolchain key's own default and purpose.
    #[test]
    fn toolchain_rows_carry_the_key_text() {
        let key = ipe_env::registry::RUNTIME_DIR;
        let row = ENV_VARS.iter().find(|v| v.name() == key.name());
        assert!(
            row.is_some_and(|v| v.default_text() == key.doc().default
                && v.purpose() == key.doc().purpose
                && v.subsystem() == Subsystem::Runtime),
            "{row:?}"
        );
    }

    /// An excluded name is never a declared variable, and none is listed twice.
    #[test]
    fn exclusions_are_undeclared_and_distinct() {
        let declared: std::collections::BTreeSet<&str> = declared_names().collect();
        let mut seen = std::collections::BTreeSet::new();
        for name in EXCLUDED_NAMES {
            assert!(
                !declared.contains(name),
                "'{name}' is declared in a registry — drop it from the exclusions",
            );
            assert!(seen.insert(*name), "'{name}' is listed twice");
        }
    }
}
