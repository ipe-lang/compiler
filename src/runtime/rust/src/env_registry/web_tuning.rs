//! The `Ipe.Web` session, client and serving variables the runtime reads.

use super::{CeilingKey, Class, Doc, EnvEntry, Feature, Lifetime, Subsystem, TextKey};
use crate::system::{EnvCeiling, ZeroCeiling};

/// The longest an auth lifetime or window may be set to, in seconds (one year).
pub const AUTH_SECONDS_BOUND: u64 = 365 * 24 * 60 * 60;

/// The `IPE_AUTH_MAX_LIFETIME` setting.
pub const AUTH_MAX_LIFETIME: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_AUTH_MAX_LIFETIME",
        8 * 60 * 60,
        ZeroCeiling::Refused,
        "decimal second count",
    )
    .at_most(AUTH_SECONDS_BOUND),
    Doc {
        class: Class::Tunable,
        feature: Feature::Jwt,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Absolute lifetime cap (seconds) for a signed session token. A stolen \
                  but unrevoked token is worthless after this deadline. Takes \
                  precedence over `Web.authMaxLifetime`.",
    },
);

/// The `IPE_AUTH_REVOCATION` setting.
pub const AUTH_REVOCATION: TextKey = TextKey::new(
    "IPE_AUTH_REVOCATION",
    "unset (Off)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Arms the session revocation check in every program: the authed \
                  `Server` routes, every `Web` session, and `Auth.verifyToken`. `store` or \
                  `1` checks each request, event and session restore against the \
                  in-process list of revoked token IDs and denies on any store error; \
                  `off` or `0` or unset leaves the mode `Server.withRevocation` or \
                  `Web.withRevocation` chose. It only ever arms the check, never disarms \
                  an in-code `Store`. Armed, `Auth.verifyToken` checks the token \
                  against the same store and refuses with `Auth.Revoked`, \
                  `Auth.RevocationUnavailable`, `Auth.MissingClaim` or \
                  `Auth.TooManyCredentials`. Any other value also arms it, and refuses \
                  `Server.listen` and `Web` startup. Armed, a `Web` session, or a \
                  `Server` request and the WebSocket or stream it opens, is bound to \
                  every token `Auth.verifyToken` admitted inside it, and ends once one \
                  is revoked or past its deadline. A `Web` app compiled without \
                  `Ipe.Auth` refuses startup when armed, since nothing could bind.",
    },
);

/// The `IPE_AUTH_SLIDE_WINDOW` setting.
pub const AUTH_SLIDE_WINDOW: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_AUTH_SLIDE_WINDOW",
        30 * 60,
        ZeroCeiling::Refused,
        "decimal second count",
    )
    .at_most(AUTH_SECONDS_BOUND),
    Doc {
        class: Class::Tunable,
        feature: Feature::Jwt,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Rolling re-issue window (seconds) for a signed session token. A \
                  request within this window of expiry re-issues a fresh token, \
                  keeping an active session alive without a full login. It must be \
                  below the max lifetime, else startup refuses. Takes precedence \
                  over `Web.authSlideWindow`.",
    },
);

/// The `IPE_AUTH_TOKEN_SECRET` setting.
pub const AUTH_TOKEN_SECRET: TextKey = TextKey::new(
    "IPE_AUTH_TOKEN_SECRET",
    "unset",
    Doc {
        class: Class::Secret,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Not read by the runtime. A session token is signed with the secret \
                  the program passes to `Auth.signToken` and `Auth.verifyToken`, which \
                  refuse one under 32 bytes; a program that sources it from this \
                  variable reads it with `App.fromEnvRequired`. Provide it via your \
                  secret manager; never commit.",
    },
);

/// The `IPE_REVOCATION_CAPACITY` setting.
pub const REVOCATION_CAPACITY: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_REVOCATION_CAPACITY",
        crate::app_config::REVOCATION_STORE_CAPACITY as u64,
        ZeroCeiling::Refused,
        "decimal entry count",
    )
    .at_most(1 << 24),
    Doc {
        class: Class::Tunable,
        feature: Feature::Jwt,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Maximum number of entries in the per-process token revocation store. \
                  Each entry is roughly 64 bytes; the default cap holds ~64 MB. Raise \
                  for very high user volumes with token revocation enabled.",
    },
);

/// The `IPE_WEB_BANNER` setting.
pub const WEB_BANNER: TextKey = TextKey::new(
    "IPE_WEB_BANNER",
    "unset (on in dev)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Set to `off`, `0`, or `false` to disable the reconnection-status \
                  banner in the browser client.",
    },
);

/// The `IPE_WEB_BASE_PATH` setting.
pub const WEB_BASE_PATH: TextKey = TextKey::new(
    "IPE_WEB_BASE_PATH",
    "unset (root-mounted)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Mount prefix of a standalone app served behind a parent's \
                  proxy, e.g. `/billing` (the console child is started with \
                  `/_ipe/console`). Its session-cookie, CSRF-cookie, and asset \
                  paths are scoped to this prefix. Read once at startup; unset, \
                  empty, or `/` is the root. The value is taken as given, never \
                  repaired: one that is not one or more `/segment` parts made \
                  only of `A-Z a-z 0-9 - . _ ~` (no empty, `.`, or `..` segment, \
                  no trailing `/`, no `%` escape, at most 1024 bytes) refuses \
                  the app, which does not start. An app mounted with \
                  `Server.mountApp` takes its prefix from the mount, never from \
                  this variable.",
    },
);

/// The `IPE_WEB_FRAME_ANCESTORS` setting.
pub const WEB_FRAME_ANCESTORS: TextKey = TextKey::new(
    "IPE_WEB_FRAME_ANCESTORS",
    "unset (same-origin embedding only)",
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Space-separated `frame-ancestors` sources of the default \
                  `Content-Security-Policy` sent on HTML responses, e.g. \
                  `https://app.example.com`. Unset, only the app's own origin \
                  may frame it (`frame-ancestors 'self'` and \
                  `X-Frame-Options: SAMEORIGIN`). Set, it enables embedding \
                  this app in a third-party iframe; also sets `SameSite=None; Secure` on session \
                  cookies. A value holding a control or non-ASCII byte, a `;` or `,`, \
                  or only whitespace refuses to start the server. Read once \
                  at startup.",
    },
);

/// The `IPE_WEB_HEARTBEAT_TTL_MS` setting.
pub const WEB_HEARTBEAT_TTL_MS: TextKey = TextKey::new(
    "IPE_WEB_HEARTBEAT_TTL_MS",
    "35000",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "SSE heartbeat interval (ms) the browser uses to detect a stale \
                  connection.",
    },
);

/// The `IPE_WEB_HELLO_TIMEOUT_MS` setting.
pub const WEB_HELLO_TIMEOUT_MS: TextKey = TextKey::new(
    "IPE_WEB_HELLO_TIMEOUT_MS",
    "8000",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Timeout (ms) for the initial SSE hello handshake. The browser \
                  closes and retries if this deadline passes.",
    },
);

/// The `IPE_WEB_MAX_BODY_BYTES` setting.
pub const WEB_MAX_BODY_BYTES: TextKey = TextKey::new(
    "IPE_WEB_MAX_BODY_BYTES",
    "33554432 (32 MiB) for `Server.listen`; 5242880 (5 MiB) for `/_ipe/event`",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Maximum inbound request-body size (bytes), a positive decimal count. \
                  One variable sets two ceilings: `Server.listen` request bodies and \
                  `Ipe.Web`'s `/_ipe/event`. Set, it applies the same value to both; \
                  unset, each keeps its own default, so raising it for large \
                  `Server.listen` uploads also raises the `/_ipe/event` floor. Lower it \
                  to tighten the DoS floor; `0` is refused.",
    },
);

/// The `IPE_WEB_QUEUE_MAX` setting.
pub const WEB_QUEUE_MAX: TextKey = TextKey::new(
    "IPE_WEB_QUEUE_MAX",
    "50",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Maximum queued events per session before back-pressure is applied.",
    },
);

/// The `IPE_WEB_RESET_STATE` setting.
pub const WEB_RESET_STATE: TextKey = TextKey::new(
    "IPE_WEB_RESET_STATE",
    "unset (off)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Set to `1`, `true`, `yes`, or `on` to force every returning session \
                  to a fresh `init`, bypassing the additive-superset checkpoint splice. \
                  Injected by `ipe dev watch --reset-state`; never set in production. \
                  Fail-closed: an absent or unrecognised value leaves the normal \
                  additive-preserve algorithm in place.",
    },
);

/// The `IPE_WEB_RETRY_BASE_MS` setting.
pub const WEB_RETRY_BASE_MS: TextKey = TextKey::new(
    "IPE_WEB_RETRY_BASE_MS",
    "500",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Initial retry interval (ms) for client reconnection after a \
                  disconnect.",
    },
);

/// The `IPE_WEB_RETRY_FAST_MS` setting.
pub const WEB_RETRY_FAST_MS: TextKey = TextKey::new(
    "IPE_WEB_RETRY_FAST_MS",
    "200",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Fast-retry interval (ms) used during the fast-retry window after a \
                  hot-reload disconnect.",
    },
);

/// The `IPE_WEB_RETRY_FAST_WINDOW_MS` setting.
pub const WEB_RETRY_FAST_WINDOW_MS: TextKey = TextKey::new(
    "IPE_WEB_RETRY_FAST_WINDOW_MS",
    "3000",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Duration (ms) of the fast-retry window after a disconnect. Set to \
                  `8000` automatically by `ipe dev watch` to accommodate server restart \
                  time.",
    },
);

/// The `IPE_WEB_RETRY_MAX_ATTEMPTS` setting.
pub const WEB_RETRY_MAX_ATTEMPTS: TextKey = TextKey::new(
    "IPE_WEB_RETRY_MAX_ATTEMPTS",
    "10",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Maximum reconnection attempts before the client stops retrying.",
    },
);

/// The `IPE_WEB_RETRY_MAX_MS` setting.
pub const WEB_RETRY_MAX_MS: TextKey = TextKey::new(
    "IPE_WEB_RETRY_MAX_MS",
    "16000",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Maximum retry interval (ms) — the exponential back-off ceiling.",
    },
);

/// The `IPE_WEB_SHUTDOWN_GRACE_MS` setting.
pub const WEB_SHUTDOWN_GRACE_MS: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_WEB_SHUTDOWN_GRACE_MS",
        1500,
        ZeroCeiling::Accepted,
        "decimal millisecond count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Server,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Grace period (ms) a served app (`Http.Server` or `Ipe.Web`) gives \
                  in-flight requests and live streams after the first SIGTERM or \
                  SIGINT, before it closes its connections and database pools. Set \
                  to `0` for immediate shutdown.",
    },
);

/// The `IPE_WEB_SSE_BUFFER` setting.
pub const WEB_SSE_BUFFER: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_WEB_SSE_BUFFER",
        16,
        ZeroCeiling::Refused,
        "decimal patch count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Web,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "SSE channel buffer capacity per session (clamped 1–1024). A full \
                  buffer applies TCP backpressure rather than dropping events.",
    },
);

/// The `IPE_WEB_STATIC_DIR` setting.
pub const WEB_STATIC_DIR: TextKey = TextKey::new(
    "IPE_WEB_STATIC_DIR",
    "unset",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Directory served at `/static/*`, set by whoever runs the app. \
                  Read once at startup. Path traversal is blocked by construction.",
    },
);

/// The `IPE_WEB_SWAP_TOAST` setting.
pub const WEB_SWAP_TOAST: TextKey = TextKey::new(
    "IPE_WEB_SWAP_TOAST",
    "unset (off)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Set by the `ipe dev watch` blue-green proxy on the app it supervises. \
                  Tells the web client a reconnect is an expected rebuild cutover, so it \
                  greets it with a brief positive \"updated ✓\" toast instead of the \
                  \"Reconnecting…\" banner. Dev-only; a release build never sets it.",
    },
);

/// The `IPE_WEB_TTL` setting.
pub const WEB_TTL: TextKey = TextKey::new(
    "IPE_WEB_TTL",
    "1800 (30 min)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "Session idle TTL. Accepts seconds (`1800`) or duration strings \
                  (`30m`, `1h`). Takes precedence over `Web.sessionTtl`.",
    },
);

/// The entries of this subsystem.
pub const ENTRIES: &[EnvEntry] = &[
    AUTH_MAX_LIFETIME.entry(),
    AUTH_REVOCATION.entry(),
    AUTH_SLIDE_WINDOW.entry(),
    AUTH_TOKEN_SECRET.entry(),
    REVOCATION_CAPACITY.entry(),
    WEB_BANNER.entry(),
    WEB_BASE_PATH.entry(),
    WEB_FRAME_ANCESTORS.entry(),
    WEB_HEARTBEAT_TTL_MS.entry(),
    WEB_HELLO_TIMEOUT_MS.entry(),
    WEB_MAX_BODY_BYTES.entry(),
    WEB_QUEUE_MAX.entry(),
    WEB_RESET_STATE.entry(),
    WEB_RETRY_BASE_MS.entry(),
    WEB_RETRY_FAST_MS.entry(),
    WEB_RETRY_FAST_WINDOW_MS.entry(),
    WEB_RETRY_MAX_ATTEMPTS.entry(),
    WEB_RETRY_MAX_MS.entry(),
    WEB_SHUTDOWN_GRACE_MS.entry(),
    WEB_SSE_BUFFER.entry(),
    WEB_STATIC_DIR.entry(),
    WEB_SWAP_TOAST.entry(),
    WEB_TTL.entry(),
];
