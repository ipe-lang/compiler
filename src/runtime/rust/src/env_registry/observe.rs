//! The console, observability and dev-loop variables the runtime reads.

use super::{BakedKey, Class, Doc, EnvEntry, Feature, Lifetime, Subsystem, TextKey, baked};

/// The `IPE_BUILD_AT` setting.
pub const BUILD_AT: BakedKey = baked!(
    "IPE_BUILD_AT",
    "unknown",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Build,
        purpose: "Build timestamp baked in by CI (`option_env!`). Surfaced at \
                  `GET /_ipe/buildinfo`. Not read at runtime via `env::var`.",
    },
);

/// The `IPE_BUILD_COMMIT` setting.
pub const BUILD_COMMIT: BakedKey = baked!(
    "IPE_BUILD_COMMIT",
    "dev",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Build,
        purpose: "Git commit SHA baked in by CI (`option_env!`). Surfaced at \
                  `GET /_ipe/buildinfo`. Not read at runtime via `env::var`.",
    },
);

/// The `IPE_CONSOLE_BATCH_INTERVAL_MS` setting.
pub const CONSOLE_BATCH_INTERVAL_MS: TextKey = TextKey::new(
    "IPE_CONSOLE_BATCH_INTERVAL_MS",
    "2000",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Console,
        purpose: "Flush cadence (ms) for telemetry batches shipped to the Hub. Reduce \
                  for lower latency at the cost of more HTTP round-trips.",
    },
);

/// The `IPE_CONSOLE_BIN` setting.
pub const CONSOLE_BIN: TextKey = TextKey::new(
    "IPE_CONSOLE_BIN",
    "unset (~/.cache/ipe/rust-console/<version>/ipe-console)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Console,
        purpose: "Explicit path to the `ipe-console` binary. Overrides the default \
                  cache location resolved from `IPE_VERSION`.",
    },
);

/// The `IPE_CONSOLE_DB_PATH` setting.
pub const CONSOLE_DB_PATH: TextKey = TextKey::new(
    "IPE_CONSOLE_DB_PATH",
    "unset (per-process temp file)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Console,
        purpose: "Path to the SQLite database the console uses to store telemetry \
                  (logs, spans). Set automatically when embedding the console; \
                  operator override selects a persistent path.",
    },
);

/// The `IPE_CONSOLE_EMBED` setting.
pub const CONSOLE_EMBED: TextKey = TextKey::new(
    "IPE_CONSOLE_EMBED",
    "unset (on in development)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Console,
        purpose: "Set to `off`, `0`, or `false` to disable the automatic embedded \
                  developer console. The console is never embedded in a sub-app \
                  (sub-app detection is automatic).",
    },
);

/// The `IPE_CONSOLE_HUB` setting.
pub const CONSOLE_HUB: TextKey = TextKey::new(
    "IPE_CONSOLE_HUB",
    "unset",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Console,
        purpose: "Base URL of a remote Ipê Hub OTLP collector. When set, the console \
                  ships telemetry there. Leave unset unless you operate a Hub.",
    },
);

/// The `IPE_CONSOLE_HUB_DB` setting.
pub const CONSOLE_HUB_DB: TextKey = TextKey::new(
    "IPE_CONSOLE_HUB_DB",
    "unset",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Console,
        purpose: "SQLite path the console child reads as its Hub data source. Set \
                  automatically by the console proxy when wiring the child; not for \
                  operator use.",
    },
);

/// The `IPE_CONSOLE_HUB_TOKEN` setting.
pub const CONSOLE_HUB_TOKEN: TextKey = TextKey::new(
    "IPE_CONSOLE_HUB_TOKEN",
    "unset",
    Doc {
        class: Class::Secret,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Console,
        purpose: "Bearer token sent to the Hub OTLP collector. Must be at least 32 \
                  bytes; shorter tokens are refused. Provide via your secret manager.",
    },
);

/// The `IPE_CONSOLE_URL` setting.
pub const CONSOLE_URL: TextKey = TextKey::new(
    "IPE_CONSOLE_URL",
    "unset (auto-detected sub-path)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Console,
        purpose: "Explicit URL at which the developer console is reachable. Overrides \
                  the auto-detected `/_ipe/console` path for proxied deployments.",
    },
);

/// The `IPE_DEV_BANNER` setting.
pub const DEV_BANNER: TextKey = TextKey::new(
    "IPE_DEV_BANNER",
    "unset (on in development)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Console,
        purpose: "Set to `off` or `0` to suppress the development-mode banner injected \
                  into HTML responses. The banner is never shown in production.",
    },
);

/// The `IPE_ENV` setting.
pub const DEPLOYMENT_ENV: TextKey = TextKey::new(
    "IPE_ENV",
    "unset (development in a dev build, production in a release build)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Observability,
        purpose: "Deployment environment marker. Any non-empty value other than `dev`, \
                  `development`, or `local` activates production mode: SSRF guard on, \
                  console requires a token, Secure cookies, no dev banner. Unset, the \
                  build decides: `ipe dev build`, `ipe dev run`, `ipe test` and `ipe dev watch` \
                  binaries read as development, `ipe release` artifacts as production. \
                  An `ipe release` artifact is production whatever this says: a dev \
                  marker there opens no dev-only surface and logs one notice. Also \
                  accepted as bare `ENV`. Read once at process start.",
    },
);

/// The `IPE_LOG_FORMAT` setting.
pub const LOG_FORMAT: TextKey = TextKey::new(
    "IPE_LOG_FORMAT",
    "unset (human-readable)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Observability,
        purpose: "Set to `json` to emit structured JSON log lines instead of the \
                  default human-readable format. Recommended for log aggregation \
                  pipelines (Datadog, Loki, etc.).",
    },
);

/// The `IPE_OBSERVABILITY_BUFFER` setting.
pub const OBSERVABILITY_BUFFER: TextKey = TextKey::new(
    "IPE_OBSERVABILITY_BUFFER",
    "1024",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Observability,
        purpose: "Bounded queue depth for the parent-push telemetry exporter. Overflow \
                  drops and warns rather than blocking the application.",
    },
);

/// The `IPE_OBSERVABILITY_PUSH_INTERVAL_MS` setting.
pub const OBSERVABILITY_PUSH_INTERVAL_MS: TextKey = TextKey::new(
    "IPE_OBSERVABILITY_PUSH_INTERVAL_MS",
    "2000",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Observability,
        purpose: "Flush cadence (ms) for telemetry shipped from a sub-app to its \
                  parent's `/_ipe/ingest` endpoint.",
    },
);

/// The `IPE_PARENT_URL` setting.
pub const PARENT_URL: TextKey = TextKey::new(
    "IPE_PARENT_URL",
    "unset",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Observability,
        purpose: "Base URL of the parent app to which this sub-app pushes telemetry. \
                  Presence of this variable activates the push exporter.",
    },
);

/// The `IPE_SERVICE_NAME` setting.
pub const SERVICE_NAME: TextKey = TextKey::new(
    "IPE_SERVICE_NAME",
    "unset (binary name)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Observability,
        purpose: "Service name attached as the `service.name` resource attribute on \
                  telemetry records shipped to the Hub or the telemetry SQLite spill.",
    },
);

/// The `IPE_TRACE` setting.
pub const TRACE: TextKey = TextKey::new(
    "IPE_TRACE",
    "unset (false)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Observability,
        purpose: "Set to any non-empty truthy value (`1`, `true`, etc.) to emit \
                  `Trace.span` timings to stderr. Off by default — no noise in \
                  production.",
    },
);

/// The `IPE_VERSION` setting.
pub const VERSION: BakedKey = baked!(
    "IPE_VERSION",
    "dev",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Build,
        purpose: "Compiler version baked in by CI (`option_env!`). Surfaced at \
                  `GET /_ipe/buildinfo` and used to locate the cached console binary. \
                  Not read at runtime via `env::var`.",
    },
);

/// The `IPE_WATCH_HOT_APPEARANCE` setting.
pub const WATCH_HOT_APPEARANCE: TextKey = TextKey::new(
    "IPE_WATCH_HOT_APPEARANCE",
    "unset (on for `ipe dev watch`)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Build,
        purpose: "Explicit control over dev-loop appearance hot-swap, which is ON \
                  by default for `ipe dev watch`: an edit to a style literal is pushed \
                  to the browser without a rebuild. Set to `0` or empty to force it \
                  off; any other value forces it on. `IPE_WATCH_NO_HOT_APPEARANCE` \
                  takes precedence. Dev-only; no effect on a release build.",
    },
);

/// The `IPE_WATCH_HOT_TOKEN` setting.
pub const WATCH_HOT_TOKEN: TextKey = TextKey::new(
    "IPE_WATCH_HOT_TOKEN",
    "unset",
    Doc {
        class: Class::Secret,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Build,
        purpose: "Per-process control token for the dev-only appearance-hot-swap \
                  endpoint. `ipe dev watch` sets it and sends it as `X-Ipe-Hot-Token`; a \
                  request whose token does not constant-time-match is refused. \
                  Dev-only; the endpoint is never mounted in a release build. Read once \
                  at process start.",
    },
);

/// The `IPE_CONTROL_PORT` dev-loop channel.
pub const CONTROL_PORT: TextKey = TextKey::new(
    "IPE_CONTROL_PORT",
    "unset",
    Doc {
        class: Class::Internal,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Build,
        purpose: "The control-channel port `ipe dev watch` allocates and hands the program it spawns; never operator-set.",
    },
);

/// The `IPE_DEBUGGER_RECORD` dev-loop channel.
pub const DEBUGGER_RECORD: TextKey = TextKey::new(
    "IPE_DEBUGGER_RECORD",
    "unset",
    Doc {
        class: Class::Internal,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Build,
        purpose: "The record-log destination `ipe dev run --record` hands the program it runs, always under the ipe-owned output root; never operator-set.",
    },
);

/// The `IPE_DEBUGGER_REPLAY` dev-loop channel.
pub const DEBUGGER_REPLAY: TextKey = TextKey::new(
    "IPE_DEBUGGER_REPLAY",
    "unset",
    Doc {
        class: Class::Internal,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Build,
        purpose: "The typed log `ipe dev run --replay` hands the program it runs to replay instead of running; never operator-set.",
    },
);

/// The host `ENV` dev marker, read beside [`ENV`] as one deployment reading.
///
/// `ENV` is the host-wide convention no Ipê registry owns, so it carries no
/// entry; it is named here, beside the variable it pairs with, and nowhere
/// else.
///
/// # Errors
///
/// [`std::env::VarError`] when the variable is unset or not Unicode.
pub fn host_env_marker() -> Result<String, std::env::VarError> {
    crate::system::read_env_var("ENV")
}

/// The entries of this subsystem.
pub const ENTRIES: &[EnvEntry] = &[
    BUILD_AT.entry(),
    BUILD_COMMIT.entry(),
    CONSOLE_BATCH_INTERVAL_MS.entry(),
    CONSOLE_BIN.entry(),
    CONSOLE_DB_PATH.entry(),
    CONSOLE_EMBED.entry(),
    CONSOLE_HUB.entry(),
    CONSOLE_HUB_DB.entry(),
    CONSOLE_HUB_TOKEN.entry(),
    CONSOLE_URL.entry(),
    DEV_BANNER.entry(),
    DEPLOYMENT_ENV.entry(),
    LOG_FORMAT.entry(),
    OBSERVABILITY_BUFFER.entry(),
    OBSERVABILITY_PUSH_INTERVAL_MS.entry(),
    PARENT_URL.entry(),
    SERVICE_NAME.entry(),
    TRACE.entry(),
    VERSION.entry(),
    WATCH_HOT_APPEARANCE.entry(),
    WATCH_HOT_TOKEN.entry(),
    CONTROL_PORT.entry(),
    DEBUGGER_RECORD.entry(),
    DEBUGGER_REPLAY.entry(),
];
