//! Data-store and serialisation limits.

use super::{CeilingKey, Doc, EnvEntry, Feature, JailRootsKey, Lifetime, Subsystem};
use crate::env_grammar::Class;
use crate::scratch_core::JailAttestation;
use crate::system::{EnvCeiling, ZeroCeiling};

/// The directories the run jail's launcher proved trusted with real ids.
pub const JAIL_TRUSTED_ROOTS: JailRootsKey = JailRootsKey::new(
    "IPE_JAIL_TRUSTED_ROOTS",
    Doc {
        class: Class::Internal,
        feature: Feature::Always,
        lifetime: Lifetime::Startup,
        subsystem: Subsystem::Db,
        purpose: "Set by the `ipe release run` jail launcher to the `dev:ino` of each bind \
                  root whose directory chain it proved trusted on the host. A SQLite \
                  database path's ancestor walk stops at such a root once the root passes \
                  its own verdict inside the jail. A malformed value attests nothing.",
    },
);

/// The most connections one database pool holds.
pub const DB_MAX_CONNECTIONS: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_DB_MAX_CONNECTIONS",
        16,
        ZeroCeiling::Refused,
        "decimal connection count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Db,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Db,
        purpose: "Maximum connections per database pool, a positive decimal count. \
                  Raise for high-concurrency workloads; lower to reduce database load. \
                  Read again at each connect; a value that is not a positive decimal \
                  integer (`0` included) refuses the program before its first line, \
                  and a later connect under such a value is refused.",
    },
);

/// The most open pools of one kind the process holds.
pub const DB_MAX_POOLS: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_DB_MAX_POOLS",
        32,
        ZeroCeiling::Refused,
        "decimal pool count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Db,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Db,
        purpose: "Maximum open database pools of one kind, a positive decimal count: \
                  it bounds the cached `Db` pools (one per connection target) and, \
                  separately, the live `Ipe.Db.Connection` pools. A connect that \
                  would open one more is refused with a `LimitExceeded` error. Read \
                  again at each connect; a value that is not a positive decimal \
                  integer (`0` included) refuses the program before its first line, \
                  and a later connect under such a value is refused.",
    },
);

/// This subsystem's entries.
pub const ENTRIES: &[EnvEntry] = &[
    JAIL_TRUSTED_ROOTS.entry(),
    DB_MAX_CONNECTIONS.entry(),
    DB_MAX_POOLS.entry(),
];

/// The process's jail attestation.
///
/// Fixed by [`super::startup_check`] before the program's first line, so a
/// value the program writes later is never read.
pub fn jail_attestation() -> &'static JailAttestation {
    static ATTESTATION: std::sync::OnceLock<JailAttestation> = std::sync::OnceLock::new();
    ATTESTATION.get_or_init(|| JAIL_TRUSTED_ROOTS.read())
}

/// Fixes [`jail_attestation`] for the process.
pub fn fix_jail_attestation() {
    jail_attestation();
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::env::VarError;

    /// Each database ceiling is a registry entry, so the startup check refuses
    /// a malformed value; the pools read the registry key's own ceiling.
    #[test]
    fn a_malformed_database_ceiling_refuses_startup() {
        for (key, read) in [
            (DB_MAX_CONNECTIONS, crate::system::DB_CONNECTIONS_CEILING),
            (DB_MAX_POOLS, crate::system::DB_POOLS_CEILING),
        ] {
            assert_eq!(key.ceiling(), read, "{}", read.name());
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
                assert!(
                    judge(Ok(refused.to_owned())).is_err(),
                    "{}={refused:?} is refused",
                    entry.name()
                );
            }
            assert!(
                judge(Err(VarError::NotUnicode(std::ffi::OsString::from("4")))).is_err(),
                "a non-Unicode {} is refused",
                entry.name()
            );
            assert!(judge(Ok("4".to_owned())).is_ok());
            assert!(judge(Err(VarError::NotPresent)).is_ok());
        }
    }

    /// Every lookup the launcher did not write as a well-formed list attests nothing.
    #[test]
    fn a_malformed_or_absent_attestation_value_attests_nothing() {
        let id = crate::scratch_core::DirId { dev: 7, ino: 9 };
        assert!(JAIL_TRUSTED_ROOTS.parse(Ok("7:9".to_owned())).covers(id));
        for raw in [
            Err(VarError::NotPresent),
            Err(VarError::NotUnicode(std::ffi::OsString::from("7:9"))),
            Ok(String::new()),
            Ok("7:9,".to_owned()),
            Ok("1:1,2:2,3:3,4:4,7:9".to_owned()),
        ] {
            assert_eq!(
                JAIL_TRUSTED_ROOTS.parse(raw.clone()),
                JailAttestation::none(),
                "{raw:?}"
            );
        }
        let entry = JAIL_TRUSTED_ROOTS.entry();
        assert!(
            entry
                .grammar()
                .check(entry.name(), entry.class(), Ok("not-a-pair".to_owned()))
                .is_ok(),
            "a malformed launcher value narrows trust and never refuses startup"
        );
    }
}
