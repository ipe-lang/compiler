//! `Ipe.Db.Connection` — a live connection to a database the application was NOT
//! built against (a user-configured external Postgres/SQLite source).
//!
//! # Why this is distinct from `Db`
//!
//! The app's own connection (`Db`) is a pool of the ONE dialect the build fixed
//! from `package.ipe`. An external source can be a DIFFERENT dialect, so its pool
//! cannot reuse the monomorphised `Db` type — it is an independent pool of the
//! driver named by the parsed [`Dsn`]. Both sqlx drivers link under the `db`
//! feature, so either dialect is buildable here.
//!
//! # The read-only-by-type guarantee
//!
//! An external source is untrusted foreign data; a monitoring/ETL reader must not
//! silently mutate it. That posture is a TYPE, not a runtime flag: the emitted
//! Ipê `Connection` carries a phantom access-mode parameter (`ReadOnly` /
//! `ReadWrite`), and every mutating kernel requires `Connection ReadWrite` in its
//! signature. A `Connection ReadOnly` from `open` therefore CANNOT type-check into
//! a write — the violation is an `ipe`-time compile error, never a runtime check.
//! The phantom is erased at emit: both modes are this one concrete
//! [`ExternalConnection`], so there is no `dyn`, one concrete pool per position.
//!
//! # Fail-closed lifecycle
//!
//! Each `open` yields its OWN pool (bounded, never a process-wide URL-keyed cache
//! that could alias two callers' credentials). An unreachable / mis-authed host is
//! a typed `Err` that leaks no credential — the connect error is built
//! structurally, never echoing the URL or the `Secret` password. Each pool is a
//! [`HeldPool`]: the shutdown reaches it weakly and closes it while it lives, and
//! an `open` past `IPE_DB_MAX_POOLS` live connections is refused. `close` is total
//! and idempotent; a dropped `Connection` drops its pool via sqlx's own `Drop`.

use super::IpeResult;
use crate::core::{IpeTask, ok_res};
use crate::db::{
    DbConnectError, DbEngine, HeldPool, VettedPool, connect_refusal, driver_error, dsn_db_url,
    process_pools, refuse_unowned,
};
use crate::dsn::{Dsn, DsnDriver};

/// A live external database connection: an independent pool of the dialect the
/// [`Dsn`] named, distinct from the app's monomorphised `Db`.
///
/// The variant is the runtime dialect; the Ipê-level read/write ACCESS mode is a
/// phantom type erased before it reaches this type, so a single `ExternalConnection`
/// serves both `Connection ReadOnly` and `Connection ReadWrite` positions.
#[derive(Clone)]
pub enum ExternalConnection {
    /// A Postgres pool dialed from a networked `Dsn`.
    Postgres(HeldPool<sqlx::Postgres>),
    /// A Sqlite pool opened from a file-backed `Dsn`.
    Sqlite(HeldPool<sqlx::Sqlite>),
}

crate::stringify::show_row!("Connection", Internals, [] ExternalConnection, |_| "<Ipe.Db.Connection>".to_owned());

impl std::fmt::Debug for ExternalConnection {
    /// Redact to the dialect only — a pool's own `Debug` can surface the
    /// connection options (host, user), so the struct-level impl stays
    /// conservative and prints only the driver family.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let dialect = match self {
            Self::Postgres(_) => "Postgres",
            Self::Sqlite(_) => "Sqlite",
        };
        f.debug_struct("ExternalConnection")
            .field("dialect", &dialect)
            .finish()
    }
}

/// Upper bound on connections a single external pool holds — the same
/// small-pool discipline the app connection uses, so arbitrary external
/// `open` calls cannot exhaust a foreign server's connection limit.
const EXTERNAL_POOL_MAX_CONNECTIONS: u32 = 8;

/// The Ipê `Error` for a refused external connect to `engine`.
///
/// A [`DbConnectError`] holds no driver payload, so this never carries the URL
/// or a credential; a driver failure keeps its classification.
fn connect_err<E: From<String> + crate::FromIpeError>(
    engine: DbEngine,
    refused: &DbConnectError,
) -> E {
    connect_refusal("external connect: ", engine, refused)
}

/// The engine a parsed `Dsn` driver dials.
const fn dsn_engine(driver: DsnDriver) -> DbEngine {
    match driver {
        DsnDriver::Postgres => DbEngine::Postgres,
        DsnDriver::Sqlite => DbEngine::Sqlite,
    }
}

/// Open an external connection from a parsed, validated [`Dsn`]. The `Dsn` is a
/// proof the descriptor passed every fail-closed check (known driver, present
/// host for a network driver, secure TLS posture, no control-character
/// components); this step performs the network/file act of dialing it.
///
/// Fail-closed: the dial goes through [`VettedPool::connect`], so an SSRF-denied
/// host, an unreachable host, a refused connection, a bad password, a TLS
/// failure, or an engine below its version floor all surface as a typed `Err`
/// that carries no credential. The pool is independent (never a shared
/// URL-keyed cache) and bounded, and owned by the shutdown before it is
/// returned: one past `IPE_DB_MAX_POOLS` live connections is closed and refused.
async fn open_external<E: Send + From<String> + crate::FromIpeError + 'static>(
    dsn: Dsn,
) -> IpeResult<E, ExternalConnection> {
    let engine = dsn_engine(dsn.driver());
    let ceiling: usize = match crate::system::DB_POOLS_CEILING.read() {
        Ok(ceiling) => ceiling,
        Err(refused) => {
            return IpeResult::Err(E::from_ipe_error(crate::IpeError::invalid_input(
                refused.to_string(),
            )));
        }
    };
    let url = match dsn_db_url(&dsn).await {
        Ok(url) => url,
        Err(refused) => return IpeResult::Err(connect_err(engine, &refused)),
    };
    match dsn.driver() {
        DsnDriver::Postgres => {
            let pool =
                match VettedPool::<sqlx::Postgres>::connect(&url, EXTERNAL_POOL_MAX_CONNECTIONS)
                    .await
                {
                    Ok(vetted) => vetted.into_pool(),
                    Err(refused) => return IpeResult::Err(connect_err(engine, &refused)),
                };
            match HeldPool::own_in(
                crate::db::PoolRole::External,
                pool,
                process_pools(),
                ceiling,
            ) {
                Ok(held) => ok_res(ExternalConnection::Postgres(held)),
                Err((refused, pool)) => {
                    IpeResult::Err(connect_err(engine, &refuse_unowned(pool, refused).await))
                }
            }
        }
        DsnDriver::Sqlite => {
            let pool = match VettedPool::<sqlx::Sqlite>::connect(
                &url,
                EXTERNAL_POOL_MAX_CONNECTIONS,
            )
            .await
            {
                Ok(vetted) => vetted.into_pool(),
                Err(refused) => return IpeResult::Err(connect_err(engine, &refused)),
            };
            match HeldPool::own_in(
                crate::db::PoolRole::External,
                pool,
                process_pools(),
                ceiling,
            ) {
                Ok(held) => ok_res(ExternalConnection::Sqlite(held)),
                Err((refused, pool)) => {
                    IpeResult::Err(connect_err(engine, &refuse_unowned(pool, refused).await))
                }
            }
        }
    }
}

/// `Ipe.Db.Dsn.open : Dsn -> Task Error (Connection ReadOnly)` — the SAFE connector.
/// The `Dsn` arrived through a validating parse, so no unchecked string reaches
/// the connector. Discloses `network` (the enforceable egress axis).
#[must_use]
pub fn db_conn_open<E: Send + From<String> + crate::FromIpeError + 'static>(
    dsn: Dsn,
) -> IpeTask<E, ExternalConnection> {
    Box::pin(open_external(dsn))
}

/// `Ipe.Db.close : Connection mode -> Task Error ()` — return the pool. Total and
/// idempotent: closing releases the sqlx pool; a value dropped without `close`
/// still drops its pool via sqlx's `Drop`. Never panics.
#[must_use]
pub fn db_conn_close<E: Send + From<String> + 'static>(conn: ExternalConnection) -> IpeTask<E, ()> {
    Box::pin(async move {
        match conn {
            ExternalConnection::Postgres(held) => held.close().await,
            ExternalConnection::Sqlite(held) => held.close().await,
        }
        ok_res(())
    })
}

/// `Ipe.Db.Unsafe.unsafeExecRawOn : Connection ReadWrite -> String -> Task Error Int`
/// — run verbatim, caller-authored SQL against an external connection. Requires a
/// `Connection ReadWrite` at the type level, so a read-only connection from `open`
/// cannot reach it (that is a compile error, not a runtime check). Discloses
/// `unsafe` (raw SQL) by its `Ipe.Db.Unsafe` home; returns the rows-affected
/// count.
#[must_use]
pub fn db_conn_unsafe_exec_raw_on<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: ExternalConnection,
    sql: String,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        // Each dialect's `execute` yields a distinct `QueryResult`; reduce each to
        // the shared `u64` rows-affected in-arm so the match unifies on one type.
        let affected: Result<u64, (DbEngine, sqlx::Error)> = match &conn {
            ExternalConnection::Postgres(held) => async {
                let mut conn = held.checkout().await?;
                sqlx::query(super::sql_text::program_authored(sql))
                    .execute(&mut *conn)
                    .await
            }
            .await
            .map(|d| d.rows_affected())
            .map_err(|e| (DbEngine::Postgres, e)),
            ExternalConnection::Sqlite(held) => async {
                let mut conn = held.checkout().await?;
                sqlx::query(super::sql_text::program_authored(sql))
                    .execute(&mut *conn)
                    .await
            }
            .await
            .map(|d| d.rows_affected())
            .map_err(|e| (DbEngine::Sqlite, e)),
        };
        match affected {
            // A real affected-row count never exceeds `i64::MAX`; an out-of-range
            // value clamps rather than wrapping.
            Ok(rows) => ok_res(i64::try_from(rows).unwrap_or(i64::MAX)),
            Err((engine, e)) => IpeResult::Err(driver_error("external exec: db: ", engine, &e)),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{OwnedPoolRefusal, OwnedPools, PoolRole};
    use crate::dsn::dsn_parse;
    use crate::ssrf::VettedDial;
    use crate::{IpeDbFailure, IpeError, IpeErrorDetails, IpeErrorKind, IpeMaybe};

    /// A one-connection in-memory SQLite pool.
    async fn memory_pool() -> Option<sqlx::sqlite::SqlitePool> {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await;
        assert!(pool.is_ok(), "{:?}", pool.as_ref().err());
        pool.ok()
    }

    /// A held external SQLite pool is closed by `close_all` and its WAL checkpointed away.
    #[tokio::test]
    async fn a_held_external_sqlite_pool_closes_at_close_all_without_a_wal_sidecar() {
        let mut path = crate::scratch_core::test_private_root();
        path.push(format!("ipe_external_held_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        let wal = std::path::PathBuf::from(wal);
        let options = format!("sqlite://{}?mode=rwc", path.display())
            .parse::<sqlx::sqlite::SqliteConnectOptions>()
            .map(|options| options.journal_mode(sqlx::sqlite::SqliteJournalMode::Wal));
        assert!(options.is_ok(), "{:?}", options.as_ref().err());
        let Ok(options) = options else {
            return;
        };
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await;
        assert!(pool.is_ok(), "{:?}", pool.as_ref().err());
        let Ok(pool) = pool else {
            return;
        };
        let registry = OwnedPools::new();
        let owned = HeldPool::own_in(crate::db::PoolRole::External, pool, &registry, 1);
        assert!(owned.is_ok(), "an empty registry holds the pool");
        let Ok(held) = owned else {
            return;
        };
        for sql in [
            "CREATE TABLE t (k TEXT)",
            "INSERT INTO t (k) VALUES ('kept')",
        ] {
            let wrote = async {
                let mut conn = held.checkout().await?;
                sqlx::query(sql).execute(&mut *conn).await
            }
            .await;
            assert!(wrote.is_ok(), "{wrote:?}");
        }
        assert!(wal.exists(), "a WAL write leaves its sidecar open");
        registry.close_all(std::time::Duration::from_secs(10)).await;
        assert!(held.is_closed(), "close_all closes the held pool");
        assert!(!wal.exists(), "the held pool's close checkpointed the WAL");
        drop(held);
        let _ = std::fs::remove_file(&path);
    }

    /// A dropped connection's pool leaves the registry and frees its slot.
    #[tokio::test]
    async fn a_dropped_external_connection_leaves_the_registry() {
        let registry = OwnedPools::new();
        let Some(pool) = memory_pool().await else {
            return;
        };
        let owned = HeldPool::own_in(crate::db::PoolRole::External, pool, &registry, 1);
        assert!(owned.is_ok(), "an empty registry holds the pool");
        let Ok(held) = owned else {
            return;
        };
        let conn = ExternalConnection::Sqlite(held);
        let copy = conn.clone();
        assert_eq!(registry.open_in(PoolRole::External), 1);
        drop(conn);
        assert_eq!(
            registry.open_in(PoolRole::External),
            1,
            "a clone still holds it"
        );
        drop(copy);
        assert_eq!(registry.open_in(PoolRole::External), 0);
        let Some(next) = memory_pool().await else {
            return;
        };
        assert!(
            HeldPool::own_in(crate::db::PoolRole::External, next, &registry, 1).is_ok(),
            "the dropped pool's slot is free"
        );
    }

    /// An external pool past the ceiling is refused and closed.
    #[tokio::test]
    async fn an_external_pool_past_the_ceiling_is_refused() {
        let registry = OwnedPools::new();
        let (Some(first), Some(second)) = (memory_pool().await, memory_pool().await) else {
            return;
        };
        let held = HeldPool::own_in(crate::db::PoolRole::External, first, &registry, 1);
        assert!(held.is_ok(), "an empty registry holds the pool");
        let refused = HeldPool::own_in(crate::db::PoolRole::External, second, &registry, 1);
        assert!(
            matches!(
                &refused,
                Err((
                    OwnedPoolRefusal::Full {
                        role: PoolRole::External,
                        ceiling: 1
                    },
                    _
                ))
            ),
            "the second pool is refused"
        );
        let Err((refused, pool)) = refused else {
            return;
        };
        let unowned = refuse_unowned(pool.clone(), refused).await;
        assert!(pool.is_closed(), "the refused pool is closed");
        let shown: IpeError = connect_err(DbEngine::Sqlite, &unowned);
        assert!(
            matches!(&shown, IpeError::Error(IpeErrorKind::LimitExceeded, info)
                if info.message.contains("IPE_DB_MAX_POOLS")),
            "{shown:?}"
        );
    }

    /// A failed raw statement on an external connection is classified like any
    /// other driver failure; a statement that succeeds is the control.
    #[tokio::test]
    async fn unsafe_exec_raw_on_classifies_the_driver_failure() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await;
        assert!(pool.is_ok(), "{:?}", pool.as_ref().err());
        let Ok(pool) = pool else {
            return;
        };
        let owned = HeldPool::own_in(crate::db::PoolRole::External, pool, &OwnedPools::new(), 1);
        assert!(owned.is_ok(), "an empty registry holds the pool");
        let Ok(held) = owned else {
            return;
        };
        let conn = ExternalConnection::Sqlite(held);
        let run = |sql: &str| db_conn_unsafe_exec_raw_on::<IpeError>(conn.clone(), sql.to_owned());
        assert_eq!(
            run("CREATE TABLE t (k TEXT UNIQUE)").await,
            IpeResult::Ok(0)
        );
        assert_eq!(
            run("INSERT INTO t (k) VALUES ('a')").await,
            IpeResult::Ok(1)
        );
        let duplicate = run("INSERT INTO t (k) VALUES ('a')").await;
        assert!(
            matches!(&duplicate, IpeResult::Err(IpeError::Error(IpeErrorKind::Conflict, info))
                if info.details == IpeMaybe::Just(IpeErrorDetails::Database(IpeDbFailure::UniqueViolation))
                    && info.message.starts_with("external exec: db: unique constraint violated")),
            "{duplicate:?}"
        );
        let malformed = run("NOT A STATEMENT").await;
        assert!(
            matches!(&malformed, IpeResult::Err(IpeError::Error(IpeErrorKind::Unexpected, info))
                if info.details == IpeMaybe::Just(IpeErrorDetails::Database(IpeDbFailure::InvalidStatement))),
            "{malformed:?}"
        );
    }

    /// Parse a Postgres DSN and check the SSRF gate that `open_external` would
    /// apply — without attempting any real network dial.  Mirrors the guard
    /// logic inserted before `PgPoolOptions::connect`.
    async fn pg_ssrf_blocked(dsn_str: &str) -> bool {
        match dsn_parse::<String>(dsn_str.to_string()) {
            IpeResult::Ok(dsn) if dsn.driver() == DsnDriver::Postgres => {
                VettedDial::for_configured_host(dsn.host().configured(), dsn.port())
                    .await
                    .is_err()
            }
            _ => false,
        }
    }

    #[tokio::test]
    async fn open_external_ssrf_blocks_loopback_postgres_when_deny_private_on() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "1");
        assert!(
            pg_ssrf_blocked("postgres://127.0.0.1:5432/db").await,
            "loopback Postgres DSN must be blocked by the SSRF gate"
        );
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
    }

    #[tokio::test]
    async fn open_external_ssrf_blocks_link_local_postgres_when_deny_private_on() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "1");
        assert!(
            pg_ssrf_blocked("postgres://169.254.169.254:5432/db").await,
            "link-local Postgres DSN must be blocked by the SSRF gate"
        );
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
    }

    #[tokio::test]
    async fn open_external_ssrf_error_is_not_a_connect_or_timeout_error_for_loopback() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "1");
        let dsn = match dsn_parse::<String>("postgres://127.0.0.1:5432/db".to_string()) {
            IpeResult::Ok(d) => d,
            IpeResult::Err(e) => panic!("DSN parse failed: {e}"),
        };
        let err = VettedDial::for_configured_host(dsn.host().configured(), dsn.port())
            .await
            .expect_err("loopback must be blocked");
        assert!(
            matches!(err, crate::ssrf::SsrfRefusal::Blocked { .. }),
            "SSRF block must identify as 'blocked', not a connect/TLS error: {err}"
        );
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
    }

    /// A clean DSN's refusal names its proven host and no credential.
    #[tokio::test]
    async fn a_clean_dsn_refusal_names_its_host_and_no_credential() {
        use crate::ssrf::DialPolicy;
        use crate::ssrf::test_resolvers::NoDns;
        let parsed =
            dsn_parse::<String>("postgres://admin:s3cr3t-pw@127.0.0.1:5432/app".to_owned());
        assert!(matches!(parsed, IpeResult::Ok(_)), "a clean DSN must parse");
        let IpeResult::Ok(dsn) = parsed else {
            return;
        };
        let refused = VettedDial::for_configured_host_with(
            DialPolicy::DenyPrivate,
            &NoDns,
            dsn.host().configured(),
            dsn.port(),
        )
        .await;
        assert!(refused.is_err(), "loopback must be refused");
        let shown = refused.map_or_else(|e| format!("{e} {e:?}"), |_| String::new());
        assert!(shown.contains("127.0.0.1"), "{shown}");
        for secret in ["admin", "s3cr3t"] {
            assert!(!shown.contains(secret), "leaked {secret:?}: {shown}");
        }
    }

    #[test]
    fn open_external_sqlite_dsn_bypasses_ssrf_gate() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "1");
        // A SQLite DSN has no host — the gate is not applied in `open_external`.
        // Verify the driver discriminant correctly skips the gate path.
        let dsn = match dsn_parse::<String>("sqlite://data/app.db".to_string()) {
            IpeResult::Ok(d) => d,
            IpeResult::Err(e) => panic!("SQLite DSN parse failed: {e}"),
        };
        assert_eq!(dsn.driver(), DsnDriver::Sqlite);
        // SQLite host is empty; VettedDial is only called for Postgres — gate not applied.
        assert!(
            dsn.host().as_str().is_empty(),
            "sqlite DSN must have empty host"
        );
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
    }

    #[tokio::test]
    async fn open_external_ssrf_passes_private_when_deny_private_off() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "0");
        assert!(
            !pg_ssrf_blocked("postgres://127.0.0.1:5432/db").await,
            "guard off must not block private host (dev workflow)"
        );
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
    }
}
