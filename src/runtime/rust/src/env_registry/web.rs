//! The `Ipe.Web` listener's port, session-count and session-store variables.

use super::{
    CeilingKey, ChoiceKey, DefaultValue, Doc, EnvEntry, Feature, Lifetime, PortKey, SecretKey,
    Subsystem,
};
use crate::env_grammar::Class;
use crate::system::{EnvCeiling, ZeroCeiling};

/// The port an `Ipe.Web` app binds while [`WEB_PORT`] is unset.
pub const WEB_DEFAULT_PORT: u16 = 8000;

/// The operator's port for an `Ipe.Web` app.
pub const WEB_PORT: PortKey = PortKey::new(
    "IPE_WEB_PORT",
    DefaultValue::Port(WEB_DEFAULT_PORT),
    Doc {
        class: Class::Tunable,
        feature: Feature::Web,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Web,
        purpose: "TCP port an `Ipe.Web` app listens on, in `1..=65535`. Any other \
                  value (empty, non-numeric, signed, `0`, or too large) refuses \
                  startup, naming the variable. Under `ipe dev watch` the supervisor \
                  chooses the port and a valid value has no effect, but a malformed one \
                  still refuses. `ipe dev run` of a `web client` delivery serves its \
                  bundle on this port, loopback only; unset, it picks a free port.",
    },
);

/// The most session drivers an `Ipe.Web` app keeps live at once.
pub const MAX_SESSIONS: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_WEB_MAX_SESSIONS",
        50_000,
        ZeroCeiling::Refused,
        "decimal session count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Web,
        lifetime: Lifetime::Startup,
        subsystem: Subsystem::Web,
        purpose: "Maximum concurrent web sessions; a new or returning session past it \
                  answers 503. Independently, the measured state of all sessions together \
                  (model, rendered view, render history, queued browser events) is \
                  capped at 512 MiB, and of one session at 16 MiB. One session runs at \
                  most 64 commands at once; the next is refused with a `LimitExceeded` \
                  error delivered to the program, and the session stays live. Read once, at \
                  process start; a value that is not a positive decimal integer (`0` \
                  included) refuses the program before its first line, naming the \
                  variable.",
    },
);

/// Every `IPE_WEB_STORE` value [`crate::web::store`] accepts, as the one set
/// both it and [`WEB_STORE`] forward — never a second, hand-synced copy.
pub const STORE_KINDS: &[&str] = &["memory", "file", "sqlite", "postgres", "redis"];

/// The operator's session-store backend for an `Ipe.Web` app.
pub const WEB_STORE: ChoiceKey = ChoiceKey::new(
    "IPE_WEB_STORE",
    STORE_KINDS,
    DefaultValue::Text("memory"),
    Doc {
        class: Class::Tunable,
        feature: Feature::Web,
        lifetime: Lifetime::Startup,
        subsystem: Subsystem::Web,
        purpose: "Session-store backend for the web server: `memory` (per-process, lost \
                  on restart), `file` (persisted to `IPE_WEB_STORE_PATH`, no database \
                  dependency), or `sqlite`/`postgres`/`redis` (persisted, require the \
                  `db` or `redis_store` feature). `ipe dev watch` selects `file` so a \
                  rebuild preserves live sessions even for a plain web app. A persisted \
                  session survives a restart or a rolling restart even across a \
                  purely-additive `Model` change (a new field added, none removed or \
                  retyped): old state is kept and each new field takes its `init` \
                  value; any non-additive change resets the session to a fresh `init`. \
                  Requesting a backend the build lacks the feature for is a fail-closed \
                  startup error, not a silent downgrade — build with the feature or set \
                  `IPE_WEB_STORE=file|memory`; any other value, empty included, refuses \
                  startup too. A page request that cannot persist its new session is \
                  refused with 503; an existing session whose checkpoint fails stays \
                  live and is not evicted until a checkpoint lands.",
    },
);

/// The accepted form of [`WEB_STORE_PATH`], which the session store's parse
/// enforces and every refusal of it cites.
pub const STORE_PATH_RULE: &str = "the file path or connection URL of the IPE_WEB_STORE \
                                   backend, non-empty and without leading or trailing \
                                   whitespace";

/// The path or URL [`WEB_STORE`]'s `file`, `sqlite`, `postgres` or `redis`
/// backend opens.
///
/// A [`SecretKey`]: a `postgres` or `redis` URL may carry a password, so no
/// refusal ever shows the value. Paired with [`WEB_STORE`]: only the session
/// store, which reads both, can tell whether a Unicode value is acceptable, so
/// the registry refuses it alone only when it is not Unicode.
pub const WEB_STORE_PATH: SecretKey = SecretKey::paired(
    "IPE_WEB_STORE_PATH",
    WEB_STORE,
    STORE_PATH_RULE,
    Doc {
        class: Class::Secret,
        feature: Feature::Web,
        lifetime: Lifetime::Startup,
        subsystem: Subsystem::Web,
        purpose: "Filesystem path or connection URL the `file`, `sqlite`, `postgres` or \
                  `redis` session store `IPE_WEB_STORE` selects opens; ignored when \
                  `IPE_WEB_STORE` is `memory`; every other backend refuses startup when \
                  it is unset, empty, or has leading or trailing whitespace, or when it \
                  does not parse for that backend. A value that is not valid Unicode \
                  refuses startup whatever the backend. A refusal never shows the value.",
    },
);

/// This subsystem's entries.
pub const ENTRIES: &[EnvEntry] = &[
    WEB_PORT.entry(),
    MAX_SESSIONS.entry(),
    WEB_STORE.entry(),
    WEB_STORE_PATH.entry(),
];

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::env_grammar::EnvRefusal;
    use crate::env_registry::check_entries;

    /// The refusals the registry judges for `value`, unset when `None`.
    fn judged(value: Option<&str>) -> Vec<EnvRefusal> {
        let name = MAX_SESSIONS.entry().name();
        match value {
            Some(value) => crate::system::locked_set_var(name, value),
            None => crate::system::locked_remove_var(name),
        }
        let refusals = check_entries(&[MAX_SESSIONS.entry()]);
        crate::system::locked_remove_var(name);
        refusals
    }

    /// `0` and a malformed count refuse startup naming the variable; `1` and unset admit.
    #[test]
    fn max_sessions_zero_refuses_startup() {
        let compiled = MAX_SESSIONS.entry().feature().is_compiled();
        for refused in ["0", "lots", "", "-1", "1.5", "18446744073709551616"] {
            let refusals = judged(Some(refused));
            if compiled {
                assert_eq!(refusals.len(), 1, "{refused:?} must refuse: {refusals:?}");
                assert!(
                    refusals.iter().all(|r| r.name() == "IPE_WEB_MAX_SESSIONS"
                        && r.to_string().contains("IPE_WEB_MAX_SESSIONS")),
                    "{refusals:?}"
                );
            } else {
                assert!(refusals.is_empty(), "{refusals:?}");
            }
        }
        for admitted in [Some("1"), Some("50000"), None] {
            assert!(judged(admitted).is_empty(), "{admitted:?} must admit");
        }
    }

    /// The purpose text states the figures the web budgets enforce.
    #[cfg(feature = "web")]
    #[test]
    fn max_sessions_purpose_states_the_budget_figures() {
        use crate::web::budget::{SESSION_BUDGET, SESSION_CEILING, SESSION_CMD_CEILING};
        let mib = |bytes: crate::retained::Bytes| format!("{} MiB", bytes.get() / (1024 * 1024));
        let purpose = MAX_SESSIONS.entry().purpose();
        for figure in [
            mib(SESSION_BUDGET),
            mib(SESSION_CEILING),
            format!("at most {} commands at once", SESSION_CMD_CEILING.get()),
        ] {
            assert!(
                purpose.contains(&figure),
                "{figure:?} missing from {purpose:?}"
            );
        }
    }

    /// The registry never refuses a Unicode store path alone: whether it is
    /// acceptable depends on `IPE_WEB_STORE`, which only the session store's
    /// parse reads beside it. An empty value included. A non-Unicode one is
    /// refused, redacted: the program's reader would see it as unset.
    #[test]
    fn registry_never_refuses_a_unicode_paired_store_path() {
        use std::env::VarError;
        let entry = WEB_STORE_PATH.entry();
        assert_eq!(entry.class(), Class::Secret);
        assert!(
            matches!(entry.grammar(), crate::env_grammar::Grammar::Paired { by, .. } if by == WEB_STORE.name())
        );
        let name = entry.name();
        crate::system::locked_set_var(name, "");
        let refusals = check_entries(&[entry]);
        crate::system::locked_remove_var(name);
        assert!(refusals.is_empty(), "{refusals:?}");
        for raw in [
            Ok(String::new()),
            Ok(" padded ".to_owned()),
            Ok("postgres://app:hunter2@db.internal/app".to_owned()),
            Err(VarError::NotPresent),
        ] {
            assert!(
                entry.grammar().check(name, entry.class(), raw).is_ok(),
                "a Unicode paired value is judged by the store, never the registry"
            );
        }
        let refused = entry.grammar().check(
            name,
            entry.class(),
            Err(VarError::NotUnicode(std::ffi::OsString::from(
                "postgres://app:hunter2@db",
            ))),
        );
        let shown = refused.map_or_else(|refusal| refusal.to_string(), |()| String::new());
        assert!(!shown.is_empty(), "a non-Unicode store path is refused");
        assert!(shown.contains(name), "{shown}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    /// The ceiling keeps the shared refusal contract.
    #[test]
    fn max_sessions_keeps_the_ceiling_contract() {
        crate::system::assert_env_ceiling_contract(MAX_SESSIONS.ceiling());
    }
}
