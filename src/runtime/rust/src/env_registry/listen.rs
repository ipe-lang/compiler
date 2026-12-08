//! The HTTP app listener's variables.

use super::{
    CeilingKey, DefaultValue, Doc, EnvEntry, Feature, HostNamesKey, Lifetime, PortKey, Subsystem,
};
use crate::env_grammar::Class;
use crate::system::{EnvCeiling, ZeroCeiling};

/// The most permits a tokio semaphore holds, stated without tokio so every
/// build declares the in-flight bound.
pub(super) const SEMAPHORE_MAX_PERMITS: u64 = (usize::MAX >> 3) as u64;

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the stated permit limit drifts from tokio's, so the in-flight bound the registry declares is the one the semaphore applies [ledger #boundary]
#[cfg(feature = "server")]
const _: () = assert!(SEMAPHORE_MAX_PERMITS == tokio::sync::Semaphore::MAX_PERMITS as u64);

/// The operator's port for an `Ipe.Http.Server` app.
pub const SERVER_PORT: PortKey = PortKey::new(
    "IPE_SERVER_PORT",
    DefaultValue::Text("the port passed to `Server.listen`"),
    Doc {
        class: Class::Tunable,
        feature: Feature::Server,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Http,
        purpose: "TCP port an `Ipe.Http.Server` app listens on, in `1..=65535`. Any \
                  other value (empty, non-numeric, signed, `0`, or too large) refuses \
                  startup, naming the variable. Under `ipe dev watch` the supervisor \
                  chooses the port and a valid value has no effect, but a malformed one \
                  still refuses.",
    },
);

/// The port the dev supervisor relocates a served app's listener to.
pub const LISTEN_PORT_RELOCATION: PortKey = PortKey::new(
    "IPE_INTERNAL_LISTEN_PORT",
    DefaultValue::Text("unset"),
    Doc {
        class: Class::Internal,
        feature: Feature::Server,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Runtime,
        purpose: "Set by the dev supervisor to the port it proxies to; outranks every \
                  operator and program port.",
    },
);

/// The DNS names an app listener admits besides IP literals and loopback names.
pub const ALLOWED_HOSTS: HostNamesKey = HostNamesKey::new(
    "IPE_HTTP_ALLOWED_HOSTS",
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Server,
        lifetime: Lifetime::Startup,
        subsystem: Subsystem::Http,
        purpose: "Comma-separated DNS names an `Ipe.Http.Server` or `Ipe.Web` app \
                  serves besides IP literals and loopback names (`localhost` and \
                  `*.localhost`), each trimmed of spaces: `name` admits exactly that \
                  name, `.name` every name below it (not the name itself). A request \
                  whose `Host` is any other DNS name answers `421`, in every build, \
                  so a DNS name pointed at the app cannot reach it unless declared. \
                  Set it to the public name a reverse proxy forwards as `Host`. An \
                  empty value, an empty item, a port, `*`, an IP literal, a loopback \
                  name, or more than 64 items refuses startup, naming the variable \
                  and the item's position, never the value.",
    },
);

/// The deadline one `Server.listen` request has to arrive whole.
pub const HTTP_REQUEST_TIMEOUT: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_HTTP_REQUEST_TIMEOUT",
        30,
        ZeroCeiling::Refused,
        "decimal second count",
    ),
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Server,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Http,
        purpose: "Per-request deadline (seconds) at the `Server.listen` front door, a \
                  positive decimal count. A request, headers or body, that does not \
                  complete within the window is dropped with 408, closing the slowloris \
                  hold-open vector. Read again at each `Server.listen`; a value that is \
                  not a positive decimal integer (`0` included) refuses the program \
                  before its first line, and a later `Server.listen` under such a value \
                  is refused, naming the variable.",
    },
);

/// The most requests `Server.listen` serves at once.
pub const HTTP_MAX_INFLIGHT: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_HTTP_MAX_INFLIGHT",
        1024,
        ZeroCeiling::Refused,
        "decimal request count",
    )
    .at_most(SEMAPHORE_MAX_PERMITS),
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Server,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Http,
        purpose: "Global cap on simultaneously in-flight HTTP requests at the \
                  `Server.listen` front door, a positive decimal count. Bounds \
                  task/worker fan-out; requests beyond the cap are backpressured and, \
                  with the request timeout outermost, shed as a timeout rather than \
                  queued unboundedly. Read again at each `Server.listen`; a value that \
                  is not a positive decimal integer (`0` included), or one above the \
                  runtime's semaphore permit limit, refuses the program before its \
                  first line, and a later `Server.listen` under such a value is \
                  refused, naming the variable.",
    },
);

/// This subsystem's entries.
pub const ENTRIES: &[EnvEntry] = &[
    SERVER_PORT.entry(),
    LISTEN_PORT_RELOCATION.entry(),
    ALLOWED_HOSTS.entry(),
    HTTP_REQUEST_TIMEOUT.entry(),
    HTTP_MAX_INFLIGHT.entry(),
];

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::env::VarError;

    /// Each `Server.listen` ceiling is a registry entry, so the startup check
    /// refuses a malformed value naming the variable, `0` included.
    #[test]
    fn a_malformed_listen_ceiling_refuses_startup() {
        for key in [HTTP_REQUEST_TIMEOUT, HTTP_MAX_INFLIGHT] {
            crate::system::assert_env_ceiling_contract(key.ceiling());
            let entry = key.entry();
            assert!(
                super::super::registry().any(|listed| listed.name() == entry.name()),
                "{} is registered",
                entry.name()
            );
            let judge = |raw: Result<String, VarError>| {
                entry.grammar().check(entry.name(), entry.class(), raw)
            };
            for refused in ["0", "", "-1", "x", "4 ", "+4"] {
                let shown = judge(Ok(refused.to_owned()))
                    .map_or_else(|refusal| refusal.to_string(), |()| String::new());
                assert!(
                    shown.contains(entry.name()),
                    "{}={refused:?} is refused naming the variable: {shown:?}",
                    entry.name()
                );
            }
            assert!(judge(Ok("4".to_owned())).is_ok());
            assert!(judge(Err(VarError::NotPresent)).is_ok());
        }
    }

    /// The in-flight cap's bound is the semaphore's permit limit: the limit is
    /// accepted and one past it refuses startup.
    #[test]
    fn the_inflight_cap_past_the_permit_limit_refuses_startup() {
        let entry = HTTP_MAX_INFLIGHT.entry();
        let judge = |n: u64| {
            entry
                .grammar()
                .check(entry.name(), entry.class(), Ok(n.to_string()))
        };
        assert_eq!(
            HTTP_MAX_INFLIGHT.ceiling().max_value(),
            SEMAPHORE_MAX_PERMITS
        );
        assert!(judge(SEMAPHORE_MAX_PERMITS).is_ok());
        assert!(judge(SEMAPHORE_MAX_PERMITS.saturating_add(1)).is_err());
    }
}
