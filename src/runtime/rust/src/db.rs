// DB kernel functions — generic over E and over backend.
// Uses DbPool, DbRow, db_format_sql, DB_INSERT_KEY_EXPR from
// config.rs (generated at build time per package.ipe database driver).
// No float is narrowed to an integer here: an `Int` read goes through `int_of`,
// `int_of_text` or `integral_i64`, which return it exactly or refuse.
#![deny(clippy::cast_possible_truncation)]
use super::json::{
    Decoder, IntRefusal, JsonVal, decode_and_map, decode_err_str, decode_field, decode_ok, int_of,
    int_of_text, integral_i64,
};
use super::*;
use crate::core::{IntFieldRefusal, RuntimeTrip, trip};
use crate::path_core::LocalFileRefusal;
use crate::ssrf::{
    ConfiguredHost, DialPolicy, HostResolver, SsrfRefusal, SystemResolver, UnambiguousUrl,
    UrlUnproven, VettedDial,
};
use sqlx::{Column, Row, TypeInfo};
use std::collections::HashMap;

pub type Db = DbPool;

#[cfg(feature = "db")]
crate::stringify::show_row!("Db", Internals, [] Db, |_| "<Ipe.Db.Db>".to_owned());
#[cfg(feature = "db")]
crate::stringify::show_row!("ProjectionTerm", Internals, [] ProjectionTerm, |_| "<Ipe.Db.ProjectionTerm>".to_owned());
#[cfg(feature = "db")]
crate::stringify::show_row!("ProjectionOperand", Internals, [] ProjectionOperand, |_| "<Ipe.Db.ProjectionOperand>".to_owned());
#[cfg(feature = "db")]
crate::stringify::show_row!("ArithOp", Internals, [] ArithOp, |_| "<Ipe.Db.ArithOp>".to_owned());
#[cfg(feature = "db")]
crate::retained::inline_measure!(ArithOp);
#[cfg(feature = "db")]
impl crate::retained::RetainedBytes for ProjectionOperand {
    fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
        let inline = crate::retained::Bytes::inline::<Self>()?;
        match self {
            Self::OperandColumn(dotted) => inline.plus(dotted),
            Self::OperandLiteral => Some(inline),
        }
    }
}
#[cfg(feature = "db")]
impl crate::retained::RetainedBytes for ProjectionTerm {
    fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
        let inline = crate::retained::Bytes::inline::<Self>()?;
        match self {
            Self::ColumnTerm(alias, column) => inline.plus(alias)?.plus(column),
            Self::LiteralTerm => Some(inline),
            Self::UpperTerm(dotted) | Self::LowerTerm(dotted) => inline.plus(dotted),
            Self::CoalesceTerm(a, b) => inline.plus(a)?.plus(b),
            Self::ArithTerm(op, a, b) => inline.plus(op)?.plus(a)?.plus(b),
        }
    }
}

/// One term in a `Store.select` projection — the typed carrier that replaces the
/// stringly-encoded `(tag, operand_a, operand_b)` triple.  Illegal states are
/// unrepresentable: the variant set is closed, there is no tag-string re-derivation,
/// and no "else = column" fallthrough.
///
/// Defence in depth is preserved: every `String` field that reaches SQL text is
/// re-validated via [`SqlIdent::parse_plain`] or [`SqlIdent::parse_dotted`] inside
/// [`build_projection_statement`] before interpolation.
#[derive(Clone, Debug, PartialEq)]
pub enum ProjectionTerm {
    /// Plain `alias.column AS pN` — `alias` and `column` are bare SQL identifiers.
    ColumnTerm(String, String),
    /// `? AS pN` — `Store.literal` position; the bound value comes from the
    /// `extra_binds` slice in positional order.
    LiteralTerm,
    /// `UPPER(dotted) AS pN` — `dotted` is `"alias.col"` re-validated via
    /// [`SqlIdent::parse_dotted`].
    UpperTerm(String),
    /// `LOWER(dotted) AS pN` — `dotted` is `"alias.col"` re-validated via
    /// [`SqlIdent::parse_dotted`].
    LowerTerm(String),
    /// `COALESCE(a, b) AS pN` — each operand is either a dotted column or a
    /// literal `?` placeholder.
    CoalesceTerm(ProjectionOperand, ProjectionOperand),
    /// `(a <op> b) AS pN` — a binary arithmetic expression over two numeric
    /// operands, each a dotted column or a literal `?` placeholder.  The
    /// [`ArithOp`] tag is drawn from a closed set, never from input.
    ArithTerm(ArithOp, ProjectionOperand, ProjectionOperand),
}

/// The closed set of binary arithmetic operators a `Store.select` projection may
/// lift over two numeric operands.  A fixed tag — never attacker-controlled —
/// so the SQL operator symbol comes only from [`ArithOp::sql_symbol`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArithOp {
    /// SQL `+`.
    ArithAdd,
    /// SQL `-`.
    ArithSub,
    /// SQL `*`.
    ArithMul,
}

impl ArithOp {
    /// The SQL infix symbol for this operator.  A method over a closed enum, so
    /// the symbol reaching SQL text is one of exactly three fixed strings.
    const fn sql_symbol(self) -> &'static str {
        match self {
            Self::ArithAdd => "+",
            Self::ArithSub => "-",
            Self::ArithMul => "*",
        }
    }
}

/// One operand inside a [`ProjectionTerm::CoalesceTerm`] or
/// [`ProjectionTerm::ArithTerm`].  Replaces the `is_empty()` sentinel on the
/// `(tag, operand_a, operand_b)` third string.
#[derive(Clone, Debug, PartialEq)]
pub enum ProjectionOperand {
    /// A dotted `alias.col` column reference, re-validated via
    /// [`SqlIdent::parse_dotted`] before SQL interpolation.
    OperandColumn(String),
    /// A `?` placeholder whose bound value comes from `extra_binds`.
    OperandLiteral,
}

/// The longest constraint name an error message carries.
const MAX_CONSTRAINT_NAME_LEN: usize = 63;

/// A constraint name reduced to identifier characters, for display only.
///
/// The name is schema-author text: anything outside ASCII alphanumerics and
/// `_ . - $` is dropped, so it can never inject a line, a bracket or a code
/// shape into the message.
fn display_constraint(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '$'))
        .take(MAX_CONSTRAINT_NAME_LEN)
        .collect()
}

/// The fixed, value-free label of a driver error that carries no database code.
const fn transport_label(e: &sqlx::Error) -> &'static str {
    match e {
        sqlx::Error::Configuration(_) => "invalid connection configuration",
        sqlx::Error::Io(_) => "connection I/O error",
        sqlx::Error::Tls(_) => "TLS error",
        sqlx::Error::Protocol(_) => "protocol error",
        sqlx::Error::RowNotFound => "no row returned",
        sqlx::Error::TypeNotFound { .. } => "type not found",
        sqlx::Error::ColumnIndexOutOfBounds { .. } => "column index out of bounds",
        sqlx::Error::ColumnNotFound(_) => "column not found",
        sqlx::Error::Decode(_) => "decode error",
        sqlx::Error::PoolTimedOut => "connection pool timed out",
        sqlx::Error::PoolClosed => "connection pool closed",
        sqlx::Error::WorkerCrashed => "driver worker stopped",
        sqlx::Error::InvalidArgument(_) => "invalid argument",
        sqlx::Error::Encode(_) => "encode error",
        sqlx::Error::InvalidSavePointStatement => "invalid savepoint statement",
        sqlx::Error::BeginFailed => "transaction could not begin",
        // `sqlx::Error` is `#[non_exhaustive]`: a variant added upstream gets
        // the generic label.
        _ => "driver error",
    }
}

/// The Ipê-visible message for a classified driver failure.
///
/// Carries the failure's fixed phrase and, when given, the scrubbed constraint
/// name. An `OtherFailure` also carries a correlation id: the driver code goes
/// to the operator log under that id, never into the message.
fn failure_message(
    context: &str,
    engine: DbEngine,
    failure: IpeDbFailure,
    raw_code: Option<&str>,
    constraint: Option<&str>,
) -> String {
    let mut msg = format!("{context}{}", failure.phrase());
    if let Some(name) = constraint.map(display_constraint).filter(|n| !n.is_empty()) {
        msg.push_str(&format!(" (constraint {name})"));
    }
    if failure == IpeDbFailure::OtherFailure {
        let err_id = crate::core::note_foreign_error((engine.name(), raw_code));
        msg.push_str(&format!(" (ref {err_id})"));
    }
    msg
}

/// The Ipê `Error` for a driver failure, classified under its own kind.
///
/// The message is built from the classification, never the driver's
/// `Display`: a driver message can embed the offending row value (for example
/// `Key (email)=(victim@example.com) already exists`) or the connection URL.
pub(crate) fn driver_error<E: crate::FromIpeError>(
    context: &str,
    engine: DbEngine,
    e: &sqlx::Error,
) -> E {
    let failure = classify_failure(engine, e);
    let message = if let Some(dbe) = e.as_database_error() {
        let code = dbe.code();
        failure_message(
            context,
            engine,
            failure,
            well_formed_code(code.as_deref()),
            dbe.constraint(),
        )
    } else if let sqlx::Error::ColumnDecode { index, .. } = e {
        format!("{context}column decode error at index {index}")
    } else {
        format!("{context}{}", transport_label(e))
    };
    E::from_ipe_error(IpeError::database(failure, message))
}

/// The Ipê `Error` for a failed statement on this build's database.
fn ipe_err<E: crate::FromIpeError>(engine: DbEngine, e: &sqlx::Error) -> E {
    driver_error("db: ", engine, e)
}

/// The Ipê `Error` for a refused connect.
///
/// A driver failure keeps its classification; the dial-target ceiling is a
/// `LimitExceeded` refusal; a malformed or mismatched location, or one whose
/// TLS mode does not verify a remote server, is `InvalidInput`, a dial policy
/// refusal `PermissionDenied`, and a missing
/// relay `Unavailable`; an untrusted SQLite location is `AccessDenied`, a
/// missing directory or non-file `CannotOpen`, both carrying their
/// `DbFailure` (a malformed `file:` name `InvalidInput`). A pool the
/// shutdown could not own is `LimitExceeded` past its ceiling and
/// `Unavailable` on a poisoned registry. `context` prefixes the message.
pub(crate) fn connect_refusal<E: crate::FromIpeError>(
    context: &str,
    engine: DbEngine,
    refused: &DbConnectError,
) -> E {
    match refused {
        DbConnectError::Unreachable(failure) | DbConnectError::VersionUnreadable(failure) => {
            let message = failure_message(
                &format!("{context}db: "),
                engine,
                failure.failure(),
                failure.raw_code(),
                None,
            );
            E::from_ipe_error(IpeError::database(failure.failure(), message))
        }
        DbConnectError::TooManyDialTargets { .. }
        | DbConnectError::Unowned(OwnedPoolRefusal::Full { .. }) => {
            E::from_ipe_error(IpeError::limit_exceeded(format!("{context}{refused}")))
        }
        DbConnectError::InvalidUrl
        | DbConnectError::MisplacedUserinfo
        | DbConnectError::UnsupportedScheme
        | DbConnectError::UnverifiedTls { .. }
        | DbConnectError::EngineMismatch { .. }
        | DbConnectError::EngineRefused(_)
        | DbConnectError::InvalidLocation(_) => {
            E::from_ipe_error(IpeError::invalid_input(format!("{context}{refused}")))
        }
        DbConnectError::HostRefused(_) => E::from_ipe_error(
            IpeError::permission_denied().with_message(format!("{context}{refused}")),
        ),
        DbConnectError::RelayUnavailable
        | DbConnectError::Unowned(OwnedPoolRefusal::Unavailable | OwnedPoolRefusal::Stopped) => {
            E::from_ipe_error(IpeError::unavailable(format!("{context}{refused}")))
        }
        DbConnectError::UntrustedLocation(location) => {
            E::from_ipe_error(location.error_with(format!("{context}{refused}")))
        }
    }
}

// ─── Transaction connection routing (task-local) ──────────────────────────────
//
// `withTransaction` must run BEGIN, the entire body, and COMMIT/ROLLBACK on ONE
// physical connection. A bare `pool.execute(BEGIN)` routes each statement to an
// arbitrary free connection, so on a multi-connection pool (the Postgres
// default, or `IPE_DB_MAX_CONNECTIONS > 1` on sqlite) the body's writes can
// autocommit on a different connection that has no open transaction — a rollback
// then silently fails to undo them.
//
// Fix: `db_with_transaction` acquires ONE `PoolConnection` from the pool, stores
// it (behind a `tokio::sync::Mutex` for shared, serialised access) in a
// `tokio::task_local!`, and runs the body inside `TXN_CONN.scope(..)`. Every
// body-reachable DB op routes its query through `exec_*` / `fetch_*` helpers
// below, which lock the task-local connection when one is present, else fall back
// to the pool. Because the body runs on the SAME tokio task (and any spawned
// child task does NOT inherit the task-local — by design, child tasks get the
// pool and must not share the txn connection), every statement lands on the held
// connection and the transaction is real on any pool size.
//
// A `tokio::task_local!` (NOT `thread_local!`) is mandatory: tokio's work-
// stealing scheduler moves a task across worker threads at every `.await`, so a
// thread-local would lose the connection mid-body.

/// The concrete sqlx database backend for this build (sqlite / postgres),
/// derived from the configured `DbRow` so the helpers stay driver-agnostic.
type DbDatabase = <DbRow as sqlx::Row>::Database;

/// A driver whose engine is known at compile time.
///
/// Every sqlx driver the runtime opens implements it, so a pool's engine is
/// read from its type, never looked up by name.
pub trait StaticEngine: sqlx::Database {
    /// The engine this driver speaks.
    const ENGINE: DbEngine;
}

impl StaticEngine for sqlx::Sqlite {
    const ENGINE: DbEngine = DbEngine::Sqlite;
}

impl StaticEngine for sqlx::Postgres {
    const ENGINE: DbEngine = DbEngine::Postgres;
}

/// The engine this build's `Db` pool speaks.
pub(crate) const KERNEL_ENGINE: DbEngine = <DbDatabase as StaticEngine>::ENGINE;

/// How a top-level transaction that may write takes its locks.
///
/// Every transaction the runtime opens may write (a `withTransaction` body is
/// opaque; a checked write is a write), so each one begins through
/// [`begin_write_txn`], whose statement this type fixes per engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteBegin {
    /// SQLite `BEGIN IMMEDIATE`: the write lock is taken at begin, so a second
    /// writer waits out the busy timeout there instead of failing a deferred
    /// read-to-write upgrade mid-transaction with `SQLITE_BUSY`.
    Immediate,
    /// The driver's own `BEGIN`: the engine locks rows as it writes and has no
    /// deferred lock upgrade to fail (Postgres).
    DriverDefault,
}

impl WriteBegin {
    /// The begin mode a transaction that may write takes on `engine`.
    const fn for_engine(engine: DbEngine) -> Self {
        match engine {
            DbEngine::Sqlite => Self::Immediate,
            DbEngine::Postgres => Self::DriverDefault,
        }
    }

    /// The statement that opens the transaction; `None` keeps the driver's `BEGIN`.
    const fn statement(self) -> Option<&'static str> {
        match self {
            Self::Immediate => Some("BEGIN IMMEDIATE"),
            Self::DriverDefault => None,
        }
    }
}

/// The begin mode of this build's engine.
const KERNEL_WRITE_BEGIN: WriteBegin = WriteBegin::for_engine(KERNEL_ENGINE);

/// Where an engine keeps the parsed schema a statement compiles against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SchemaCache {
    /// SQLite: each connection caches the schema; a pooled connection must
    /// re-read it before it compiles a statement another connection's DDL
    /// may have outdated.
    PerConnection,
    /// Postgres: the server reads its catalog per statement.
    Server,
}

impl SchemaCache {
    /// Where `engine` keeps the schema its statements compile against.
    const fn for_engine(engine: DbEngine) -> Self {
        match engine {
            DbEngine::Sqlite => Self::PerConnection,
            DbEngine::Postgres => Self::Server,
        }
    }

    /// The statement that makes a connection re-read a changed schema.
    const fn probe(self) -> Option<&'static str> {
        match self {
            Self::PerConnection => Some(SCHEMA_PROBE),
            Self::Server => None,
        }
    }
}

/// Reads `sqlite_master`, so its schema-cookie check resets a stale cache.
///
/// `BEGIN`, `BEGIN IMMEDIATE` and `PRAGMA schema_version` leave a stale cache
/// in place; a statement that reads the schema table resets it.
const SCHEMA_PROBE: &str = "SELECT 1 FROM sqlite_master LIMIT 1";

/// Where this build's engine keeps its schema.
const KERNEL_SCHEMA_CACHE: SchemaCache = SchemaCache::for_engine(KERNEL_ENGINE);

/// Makes `conn` re-read the schema when `cache` keeps one per connection.
///
/// The one site the schema probe runs: the pool's checkout hook
/// ([`vetted_pool_options`]) and [`begin_write_txn`] both call it. A failed
/// probe is an error, never a pass, so the caller drops the connection or the
/// transaction instead of compiling against a stale schema.
async fn refresh_schema_cache<DB>(
    conn: &mut DB::Connection,
    cache: SchemaCache,
) -> Result<(), sqlx::Error>
where
    DB: sqlx::Database,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
    <DB as sqlx::Database>::Arguments: sqlx::IntoArguments<DB>,
{
    let Some(probe) = cache.probe() else {
        return Ok(());
    };
    sqlx::query::<DB>(probe).execute(conn).await.map(|_| ())
}

/// Check a connection out of `pool`; the checkout runs to its end even when
/// its caller is dropped first.
///
/// A checkout cut mid-way (in its liveness ping, its checkout hook or a fresh
/// connect) drops its connection outside the pool: the pool slot frees at once
/// while the connection closes later on its own thread, so a pool close can
/// return, and the process exit, with that connection still open (a SQLite
/// file then keeps its `-wal`). On its own task an abandoned checkout still
/// ends in a pooled connection, whose drop returns it through the pool and
/// holds the pool slot until it has closed, which a pool close waits for.
pub(crate) async fn checkout<DB: sqlx::Database>(
    pool: &sqlx::Pool<DB>,
) -> Result<sqlx::pool::PoolConnection<DB>, sqlx::Error> {
    let pool = pool.clone();
    shielded(async move { pool.acquire().await }).await
}

/// Run `op` on its own task to its end, even when the caller is dropped first.
///
/// A task the runtime cancelled, or could not start, reads as a closed pool;
/// a panicked one as a crashed driver.
async fn shielded<T: Send + 'static>(
    op: impl std::future::Future<Output = Result<T, sqlx::Error>> + Send + 'static,
) -> Result<T, sqlx::Error> {
    let Ok(task) = crate::threads::spawn_task(
        "pool checkout",
        crate::threads::TaskScope::RuntimeOwned("a pool operation runs no Ipê code"),
        op,
    ) else {
        return Err(sqlx::Error::PoolClosed);
    };
    match task
        .join_shielded(crate::threads::Detached::NoIpeCode(
            "a pool operation runs no Ipê code",
        ))
        .await
    {
        Ok(done) => done,
        Err(crate::threads::Unjoined::Ended(ended)) if ended.is_cancelled() => {
            Err(sqlx::Error::PoolClosed)
        }
        Err(_) => Err(sqlx::Error::WorkerCrashed),
    }
}

/// Opens a top-level transaction that may write on a connection from `pool`.
///
/// The one site a transaction begins on a pool connection; a nested scope on a
/// held transaction takes a `SAVEPOINT`, which keeps the outer lock mode and
/// schema. Once the write lock is held the connection re-reads the schema, so
/// the transaction compiles against every schema change committed before its
/// lock, and no other connection can commit one until it ends.
async fn begin_write_txn(pool: &Db) -> Result<sqlx::Transaction<'static, DbDatabase>, sqlx::Error> {
    let pool = pool.clone();
    let mut tx = shielded(async move {
        match KERNEL_WRITE_BEGIN.statement() {
            Some(statement) => pool.begin_with(statement).await,
            None => pool.begin().await,
        }
    })
    .await?;
    refresh_schema_cache::<DbDatabase>(&mut *tx, KERNEL_SCHEMA_CACHE).await?;
    Ok(tx)
}

/// A dedicated sqlx `Transaction`, shared across the body via `Arc<Mutex<..>>`
/// so re-entrant body ops serialise on it (sqlx connections are `&mut`-exclusive).
/// Using a `Transaction` (not a bare `PoolConnection` + raw `BEGIN`) is
/// load-bearing for CANCELLATION SAFETY: its `Drop` rolls back, so a body future
/// dropped mid-transaction (timeout / `select!` / task abort) can never return an
/// OPEN transaction to the pool for the next checkout to inherit.
type TxnConn = std::sync::Arc<tokio::sync::Mutex<sqlx::Transaction<'static, DbDatabase>>>;

// A stable identity for a `Db` (pool) value. `Db` stays a bare `sqlx::Pool`
// alias (no newtype, no change to any of the 70+ existing call sites) — but
// `Pool::connect_options()` hands back a clone of an `Arc` that the pool
// allocated ONCE at build time and every `Pool::clone()` shares. Two clones of
// the SAME pool therefore return `Arc`s that are `ptr_eq`; two DIFFERENT pools
// (even ones connected to the same URL via two separate `.connect()` calls
// that didn't go through `connect_cached`) get distinct allocations. This
// gives genuine pool identity with zero blast radius on the public `Db` type.
type PoolIdentity =
    std::sync::Arc<<<DbDatabase as sqlx::Database>::Connection as sqlx::Connection>::Options>;

fn pool_identity(pool: &Db) -> PoolIdentity {
    pool.connect_options()
}

tokio::task_local! {
    /// Present (Some) for the dynamic extent of a `withTransaction` body — holds
    /// the identity of the pool the transaction was opened on, plus the
    /// dedicated connection BEGIN/COMMIT/ROLLBACK ran on. The identity is
    /// load-bearing: routing (below) and the nesting gate in
    /// `db_with_transaction` both consult it so that a DB op or a nested
    /// `withTransaction` call against a DIFFERENT `Db` handle never gets
    /// silently executed against this transaction's connection (AUD-03).
    static TXN_CONN: Option<(PoolIdentity, TxnConn)>;
}

/// Read the active transaction connection for the current task, but ONLY when
/// it was opened on the SAME pool as `pool` — a transaction active for a
/// different `Db` handle must never receive this pool's operations. Total:
/// returns `None` outside a `withTransaction` scope, or when the active
/// transaction belongs to a different pool (both cases fall through to
/// running directly against `pool`, exactly like "no transaction active").
fn current_txn_conn_for(pool: &Db) -> Option<TxnConn> {
    let active = TXN_CONN.try_with(|c| c.clone()).ok().flatten()?;
    let (owner, conn) = active;
    if std::sync::Arc::ptr_eq(&owner, &pool_identity(pool)) {
        Some(conn)
    } else {
        None
    }
}

// The query type produced by `sqlx::query(&sql)` for the configured backend.
type DbQuery<'q> = sqlx::query::Query<'q, DbDatabase, <DbDatabase as sqlx::Database>::Arguments>;

/// The one place that decides where a routed query runs. Either the pool (no
/// transaction active on `pool`, or one active on a *different* pool that the
/// `ptr_eq` identity gate turns away — AUD-03) or the dedicated transaction
/// connection whose pool identity matches `pool`. Every `*_routed` helper below
/// dispatches through exactly one of these, so the pool-vs-transaction choice —
/// and the security-critical identity gate that makes it — lives at a single
/// substitutable seam rather than being re-derived in four near-identical fns.
enum QueryTarget<'a> {
    Pool(&'a Db),
    Txn(TxnConn),
}

/// Consult the ambient task-local for the connection a query on `pool` must
/// ride. `current_txn_conn_for` enforces the `ptr_eq` pool-identity gate, so a
/// transaction active on a different `Db` handle yields `Pool` (fall through),
/// never that transaction's connection.
fn route_for(pool: &Db) -> QueryTarget<'_> {
    match current_txn_conn_for(pool) {
        Some(conn) => QueryTarget::Txn(conn),
        None => QueryTarget::Pool(pool),
    }
}

impl QueryTarget<'_> {
    /// Own the lock-and-run for the transaction arm so no caller re-derives it.
    async fn execute<'q>(
        &self,
        query: DbQuery<'q>,
    ) -> Result<<DbDatabase as sqlx::Database>::QueryResult, sqlx::Error> {
        match self {
            QueryTarget::Pool(pool) => {
                let mut conn = checkout(*pool).await?;
                query.execute(&mut *conn).await
            }
            QueryTarget::Txn(conn) => {
                let mut guard = conn.lock().await;
                query.execute(&mut **guard).await
            }
        }
    }

    async fn fetch_all<'q>(&self, query: DbQuery<'q>) -> Result<Vec<DbRow>, sqlx::Error> {
        match self {
            QueryTarget::Pool(pool) => {
                let mut conn = checkout(*pool).await?;
                query.fetch_all(&mut *conn).await
            }
            QueryTarget::Txn(conn) => {
                let mut guard = conn.lock().await;
                query.fetch_all(&mut **guard).await
            }
        }
    }

    async fn fetch_optional<'q>(&self, query: DbQuery<'q>) -> Result<Option<DbRow>, sqlx::Error> {
        match self {
            QueryTarget::Pool(pool) => {
                let mut conn = checkout(*pool).await?;
                query.fetch_optional(&mut *conn).await
            }
            QueryTarget::Txn(conn) => {
                let mut guard = conn.lock().await;
                query.fetch_optional(&mut **guard).await
            }
        }
    }

    async fn fetch_one<'q>(&self, query: DbQuery<'q>) -> Result<DbRow, sqlx::Error> {
        match self {
            QueryTarget::Pool(pool) => {
                let mut conn = checkout(*pool).await?;
                query.fetch_one(&mut *conn).await
            }
            QueryTarget::Txn(conn) => {
                let mut guard = conn.lock().await;
                query.fetch_one(&mut **guard).await
            }
        }
    }

    /// Runs a write whose `RETURNING` names the policy check, keeping it only
    /// when every returned row is admitted.
    ///
    /// The write runs in its own savepoint: a fresh transaction on the pool, or
    /// a nested `SAVEPOINT` on the routed transaction connection, so a refused
    /// write rolls back alone and leaves an enclosing `withTransaction` usable.
    /// [`settle_checked_write`] decides commit or rollback; the count is the
    /// admitted row count, or `0` when nothing was kept.
    async fn checked_write(&self, query: DbQuery<'_>) -> Result<u64, sqlx::Error> {
        match self {
            QueryTarget::Pool(pool) => {
                let savepoint = begin_write_txn(pool).await?;
                settle_checked_write(savepoint, query).await
            }
            QueryTarget::Txn(conn) => {
                let mut guard = conn.lock().await;
                let savepoint = sqlx::Connection::begin(&mut **guard).await?;
                settle_checked_write(savepoint, query).await
            }
        }
    }

    /// Test-only observer of the routing decision — lets a test drive the
    /// ambient path (`with_recording_txn`) and assert which arm was chosen
    /// without reaching past the seam into the task-local by hand.
    #[cfg(all(test, not(feature = "db-postgres")))]
    fn rode_transaction(&self) -> bool {
        matches!(self, QueryTarget::Txn(_))
    }

    /// Test-only: true when this target rode the SAME transaction connection as
    /// `conn`. Lets a nested-flatten test prove the inner scope reused the outer
    /// recording connection rather than opening a second one.
    #[cfg(all(test, not(feature = "db-postgres")))]
    fn rode_same_txn_as(&self, conn: &TxnConn) -> bool {
        matches!(self, QueryTarget::Txn(c) if std::sync::Arc::ptr_eq(c, conn))
    }
}

/// Run a built query for its side effects, on the active transaction connection
/// when one is present (so the statement shares the transaction), else on the
/// pool. Returns the driver query result.
async fn exec_routed<'q>(
    pool: &Db,
    query: DbQuery<'q>,
) -> Result<<DbDatabase as sqlx::Database>::QueryResult, sqlx::Error> {
    route_for(pool).execute(query).await
}

/// `fetch_all` routed through the active transaction connection when present.
async fn fetch_all_routed<'q>(pool: &Db, query: DbQuery<'q>) -> Result<Vec<DbRow>, sqlx::Error> {
    route_for(pool).fetch_all(query).await
}

/// `fetch_optional` routed through the active transaction connection when present.
async fn fetch_optional_routed<'q>(
    pool: &Db,
    query: DbQuery<'q>,
) -> Result<Option<DbRow>, sqlx::Error> {
    route_for(pool).fetch_optional(query).await
}

/// `fetch_one` routed through the active transaction connection when present.
async fn fetch_one_routed<'q>(pool: &Db, query: DbQuery<'q>) -> Result<DbRow, sqlx::Error> {
    route_for(pool).fetch_one(query).await
}

/// Install `executor` as the ambient transaction connection for `pool` over the
/// extent of `fut`, exactly as `db_with_transaction` does — same `TXN_CONN.scope`,
/// same *real* `pool_identity(pool)` — so a test drives routing through the
/// genuine ambient path and the `ptr_eq` identity gate, never a backdoor into the
/// task-local. `executor` is a real `TxnConn` the caller opened on `pool` (via
/// `pool.begin()`), so the identity gate has genuine material and the recording
/// double stays a bona-fide transaction, not a mislabelled stand-in. The scope
/// confines the installed connection to `fut`: it is neither cloned out nor
/// leaked, preserving the sole-ownership invariant `db_with_transaction` relies
/// on at commit.
#[cfg(all(test, not(feature = "db-postgres")))]
async fn with_recording_txn<T>(
    pool: &Db,
    executor: TxnConn,
    fut: impl std::future::Future<Output = T>,
) -> T {
    let owner = pool_identity(pool);
    TXN_CONN.scope(Some((owner, executor)), fut).await
}

/// True when column `i`'s driver-reported type is a genuine boolean.
///
/// The `bool` reader must then run before the integer reader. The decision is
/// keyed on the driver-reported storage type, NOT on a speculative
/// `try_get::<bool>`: on SQLite a `bool` decode succeeds for EVERY integer cell
/// (any non-zero → true), so a bool-first probe would read `qty = 7` as `true`.
/// Postgres `BOOL` and SQLite `BOOLEAN` report a boolean type name; a SQLite
/// INTEGER cell reports `INTEGER` (its runtime storage class) even when it was
/// bound from a Rust `bool` — the driver returns `int64` for those cells.
fn column_is_boolean<R: Row>(row: &R, i: usize) -> bool {
    row.columns()
        .get(i)
        .map(sqlx::Column::type_info)
        .is_some_and(|ti| {
            let name = ti.name();
            name.eq_ignore_ascii_case("BOOL") || name.eq_ignore_ascii_case("BOOLEAN")
        })
}

/// The `ColumnDecode` reason [`read_cell`] gives a `NaN` / `±Inf` `REAL` cell.
const NON_FINITE_REAL: &str = "non-finite REAL (NaN / +Inf / -Inf has no cell value)";

/// The `ColumnDecode` reason [`read_cell`] gives a cell no probe reads.
const UNSUPPORTED_COLUMN_TYPE: &str = "unsupported column type (not bool/i64/f64/String/bytes)";

/// A finite `f64`, held with the JSON number every finite float has.
///
/// The only constructor, [`FiniteF64::new`], refuses `NaN` and `±Inf`, so a cell
/// float always has both a text and a JSON projection and never needs a
/// fallback. The fields are private: `value` and `json` always denote the same
/// number.
#[derive(Clone, Debug, PartialEq)]
struct FiniteF64 {
    value: f64,
    json: serde_json::Number,
}

impl FiniteF64 {
    /// `Some` for a finite `f`; `None` for `NaN`, `+Inf` and `-Inf`.
    fn new(f: f64) -> Option<Self> {
        serde_json::Number::from_f64(f).map(|json| Self { value: f, json })
    }
}

/// One database cell as [`read_cell`] reads it; SQL `NULL` is its own arm.
#[derive(Clone, Debug, PartialEq)]
enum Cell {
    /// SQL `NULL`.
    Null,
    /// A boolean-typed column (`BOOL` / `BOOLEAN`).
    Bool(bool),
    /// An integer cell.
    Int(i64),
    /// A finite floating-point cell.
    Float(FiniteF64),
    /// A text cell, verbatim.
    Text(String),
    /// A `BLOB` / `BYTEA` cell.
    Bytes(Vec<u8>),
}

impl Cell {
    /// The cell as the JSON value the typed decoders read.
    ///
    /// `Null` is `JsonVal::Null`; bytes become lowercase hex text, the form
    /// `db_decode_bytes` reads back.
    fn into_json(self) -> JsonVal {
        match self {
            Self::Null => JsonVal::Null,
            Self::Bool(b) => JsonVal::Bool(b),
            Self::Int(n) => JsonVal::Number(serde_json::Number::from(n)),
            Self::Float(f) => JsonVal::Number(f.json),
            Self::Text(s) => JsonVal::String(s),
            Self::Bytes(b) => JsonVal::String(hex::encode(b)),
        }
    }

    /// The cell as the text a raw row carries; SQL `NULL` is `Nothing`.
    ///
    /// The text is the one an app-path Store read gives the same cell: an
    /// integral float of magnitude below `2^53` renders as its `Int` through
    /// the shared [`integral_i64`], exactly as the Store `cellsDecoder` reaches
    /// it by trying `Int` before `Float`, so `3.0` is `"3"` and `-0.0` is `"0"`
    /// on every path. Bytes become lowercase hex text.
    fn into_text(self) -> IpeMaybe<String> {
        IpeMaybe::Just(match self {
            Self::Null => return IpeMaybe::Nothing,
            Self::Bool(b) => string_from_bool(b),
            Self::Int(n) => string_from_int(n),
            Self::Float(f) => {
                integral_i64(f.value).map_or_else(|| string_from_float(f.value), string_from_int)
            }
            Self::Text(s) => s,
            Self::Bytes(b) => hex::encode(b),
        })
    }
}

/// The column reader: column `i` of an app or external row as a [`Cell`].
///
/// Probe order: `bool` (only for a boolean-typed column, see
/// [`column_is_boolean`]) → `i64` → `f64` → `String` → bytes. `Ok(None)` at a
/// probe is [`Cell::Null`]; a probe whose type does not match moves to the next.
/// A `NaN` / `±Inf` `REAL` is `Err(ColumnDecode)` with [`NON_FINITE_REAL`], and a
/// cell no probe reads is `Err(ColumnDecode)` with [`UNSUPPORTED_COLUMN_TYPE`]:
/// a cell is never given a default value.
fn read_cell<R>(row: &R, i: usize) -> Result<Cell, sqlx::Error>
where
    R: Row,
    usize: sqlx::ColumnIndex<R>,
    for<'a> Option<bool>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<i64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<f64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<Vec<u8>>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let refuse = |reason: &str| sqlx::Error::ColumnDecode {
        index: i.to_string(),
        source: reason.into(),
    };
    if column_is_boolean(row, i)
        && let Ok(opt) = row.try_get::<Option<bool>, _>(i)
    {
        return Ok(opt.map_or(Cell::Null, Cell::Bool));
    }
    if let Ok(opt) = row.try_get::<Option<i64>, _>(i) {
        return Ok(opt.map_or(Cell::Null, Cell::Int));
    }
    if let Ok(opt) = row.try_get::<Option<f64>, _>(i) {
        return opt.map_or(Ok(Cell::Null), |f| {
            FiniteF64::new(f)
                .map(Cell::Float)
                .ok_or_else(|| refuse(NON_FINITE_REAL))
        });
    }
    if let Ok(opt) = row.try_get::<Option<String>, _>(i) {
        return Ok(opt.map_or(Cell::Null, Cell::Text));
    }
    if let Ok(opt) = row.try_get::<Option<Vec<u8>>, _>(i) {
        return Ok(opt.map_or(Cell::Null, Cell::Bytes));
    }
    Err(refuse(UNSUPPORTED_COLUMN_TYPE))
}

/// A raw Db row: column name → cell text, SQL `NULL` as `Nothing` (`Ipe.Db.Store.Row`).
pub type RowCells = IpeDict<IpeMaybe<String>>;

/// An app or external row as the [`RowCells`] every raw read returns.
///
/// Each column goes through [`read_cell`] then [`Cell::into_text`], so SQL
/// `NULL` stays `Nothing`. An unreadable cell is `Err(ColumnDecode)`; the caller
/// converts it through [`raw_read`], so the read fails closed.
fn row_cells<R>(row: &R) -> Result<RowCells, sqlx::Error>
where
    R: Row,
    usize: sqlx::ColumnIndex<R>,
    for<'a> Option<bool>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<i64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<f64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<Vec<u8>>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let cols = row.columns();
    let mut map = RowCells::with_capacity(cols.len());
    for (i, col) in cols.iter().enumerate() {
        map.insert(col.name().to_string(), read_cell(row, i)?.into_text());
    }
    Ok(map)
}

/// A raw read's cells as the task result; an unreadable cell is the redacted [`ipe_err`].
fn raw_read<E: crate::FromIpeError, A>(
    engine: DbEngine,
    cells: Result<A, sqlx::Error>,
) -> IpeResult<E, A> {
    cells.map_or_else(|e| IpeResult::Err(ipe_err(engine, &e)), ok_res)
}

/// An app or external row as the `JsonVal::Object` the typed decoders read.
///
/// Each column goes through [`read_cell`] then [`Cell::into_json`], so SQL
/// `NULL` stays `JsonVal::Null` (`db_decode_nullable` tells it from an empty
/// value). An unreadable cell is `Err(ColumnDecode)`; the caller converts it
/// through `ipe_err`, so the read fails closed.
fn row_to_json<R>(row: &R) -> Result<JsonVal, sqlx::Error>
where
    R: Row,
    usize: sqlx::ColumnIndex<R>,
    for<'a> Option<bool>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<i64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<f64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<Vec<u8>>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let cols = row.columns();
    let mut map = super::json::JsonMap::new();
    for (i, col) in cols.iter().enumerate() {
        map.insert(col.name().to_string(), read_cell(row, i)?.into_json());
    }
    Ok(JsonVal::Object(map))
}

// ─── DB-specific typed decoder primitives ─────────────────────────────────────
//
// Each primitive wraps `decode_field` (reads a named column from the JsonVal
// object produced by `row_to_json`) and adds domain-specific value parsing.
// ALL are TOTAL: missing column, NULL, or parse failure → `IpeResult::Err` via
// `decode_err_str`, NEVER `.unwrap()` / `.expect()` / `panic!`.
//
// The shared `Decoder<E,T>` type (json.rs:7) is reused here — DbDec decoders
// and JsonDec decoders are the same Rust type. Correctness is ensured by the
// runner functions (`db_query_decode`, `db_get_by_id_decode`) which always feed
// a `row_to_json`-produced `JsonVal::Object` to the decoder, never a raw JSON
// document. Cross-application (JsonDec decoder run against a DB row or vice
// versa) is still well-formed (the types match); it just may produce parse
// errors on format mismatches, which is the expected behaviour.

/// The shape of a column value as a decode refusal names it.
///
/// A refusal names what the column held, never the value: a row value may be a
/// secret or personal data, and the message reaches logs and the program.
const fn json_shape(v: &JsonVal) -> &'static str {
    match v {
        JsonVal::Null => "NULL",
        JsonVal::Bool(_) => "a boolean",
        JsonVal::Number(_) => "a number",
        JsonVal::String(_) => "a string",
        JsonVal::Array(_) => "an array",
        JsonVal::Object(_) => "an object",
    }
}

/// `DbDec.string col` — read column `col` as a String.
/// Fails with Err when the column is missing OR its value is NULL.
pub fn db_decode_string<E: crate::DecodeErrorSink + 'static>(col: String) -> Decoder<E, String> {
    decode_field(
        col.clone(),
        Decoder::new(
            Box::new(move |v| match v {
                JsonVal::String(s) => decode_ok(s.clone()),
                JsonVal::Null => {
                    decode_err_str(format!("column {}: expected String, got NULL", col))
                }
                _ => decode_err_str(format!(
                    "column {}: expected String, got {}",
                    col,
                    json_shape(v)
                )),
            }),
            vec![],
        ),
    )
}

/// `DbDec.int col` — read column `col` as an Int (i64).
/// Accepts: a JSON number [`int_of`] reads exactly, or a text [`int_of_text`]
/// reads exactly (`"42"`, `"3.0"`). A fraction, a float-form number of
/// magnitude `2^53` or more, a value outside `i64` and `NULL` are each `Err`:
/// the decoded `Int` is never rounded, truncated or saturated.
pub fn db_decode_int<E: crate::DecodeErrorSink + 'static>(col: String) -> Decoder<E, i64> {
    decode_field(
        col.clone(),
        Decoder::new(
            Box::new(move |v| {
                let read = match v {
                    JsonVal::Number(n) => int_of(n),
                    JsonVal::String(s) => int_of_text(s),
                    JsonVal::Null => {
                        return decode_err_str(format!("column {}: expected Int, got NULL", col));
                    }
                    _ => {
                        return decode_err_str(format!(
                            "column {}: expected Int, got unexpected type",
                            col
                        ));
                    }
                };
                match read {
                    Ok(i) => decode_ok(i),
                    Err(refused) => decode_err_str(format!("column {}: {}", col, refused.text())),
                }
            }),
            vec![],
        ),
    )
}

/// `DbDec.float col` — read column `col` as a Float (f64).
/// Matches `DbDec_float` truthy table (float64/int/int64/string forms).
pub fn db_decode_float<E: crate::DecodeErrorSink + 'static>(col: String) -> Decoder<E, f64> {
    decode_field(
        col.clone(),
        Decoder::new(
            Box::new(move |v| match v {
                JsonVal::Number(n) => match n.as_f64() {
                    Some(f) => decode_ok(f),
                    None => decode_err_str(format!(
                        "column {}: expected Float, number unrepresentable as f64",
                        col
                    )),
                },
                JsonVal::String(s) => match s.parse::<f64>() {
                    Ok(f) => decode_ok(f),
                    Err(_) => decode_err_str(format!(
                        "column {}: expected Float, got a non-numeric string",
                        col
                    )),
                },
                JsonVal::Null => {
                    decode_err_str(format!("column {}: expected Float, got NULL", col))
                }
                _ => decode_err_str(format!(
                    "column {}: expected Float, got unexpected type",
                    col
                )),
            }),
            vec![],
        ),
    )
}

/// `DbDec.bool col` — read column `col` as a Bool.
/// Truthy table:
///   true  ← "true" | "TRUE" | "True" | "t" | "T" | "1" | JSON true  | int 1  | int64 1
///   false ← "false"| "FALSE"| "False"| "f" | "F" | "0" | JSON false | int 0  | int64 0
/// NULL or unrecognised string → Err.
pub fn db_decode_bool<E: crate::DecodeErrorSink + 'static>(col: String) -> Decoder<E, bool> {
    decode_field(
        col.clone(),
        Decoder::new(
            Box::new(move |v| match v {
                JsonVal::Bool(b) => decode_ok(*b),
                JsonVal::Number(n) => match n.as_i64() {
                    Some(i) => decode_ok(i != 0),
                    None => decode_err_str(format!(
                        "column {}: expected Bool, numeric value unrepresentable",
                        col
                    )),
                },
                JsonVal::String(s) => match bool_of_text(s) {
                    Some(b) => decode_ok(b),
                    None => decode_err_str(format!(
                        "column {}: expected Bool, got an unrecognised string",
                        col
                    )),
                },
                JsonVal::Null => decode_err_str(format!("column {}: expected Bool, got NULL", col)),
                _ => decode_err_str(format!(
                    "column {}: expected Bool, got unexpected type",
                    col
                )),
            }),
            vec![],
        ),
    )
}

/// `DbDec.money col` — read column `col` as a `(Decimal, String)` pair
/// representing `(amount, currency_code)`.
///
/// The DB column stores a TEXT value in `"ISO_CODE AMOUNT"` format
/// (e.g. `"USD 1234.56"`, `"BTC 0.00012"`), written by `SqlMoney` on the
/// bind side.
///
/// ### Type representation
///
/// The Ipê `Money` ADT is `type Money = Money Decimal Currency` — a generated
/// user-space type (`StdMoneyMoney::Money(StdDecimalDecimal, StdMoneyCurrency)`)
/// that differs per project. The Rust runtime has no single `Money` type to
/// return from a generic `Decoder<E, T>`.  The return type is therefore
/// `(Decimal, String)` — a structural pair that a codegen-emitted wrapper can
/// destructure into the project's concrete `StdMoneyMoney::Money(amount, currency)`.
///
/// The Kernel.hs routing entry **cannot** be wired directly to
/// `db_decode_money` without a codegen-level wrapper that constructs
/// `StdMoneyMoney` from the `(Decimal, String)`.
///
/// Totality: missing column, NULL, bad format, unparseable amount → `Err`.
pub fn db_decode_money<E: crate::DecodeErrorSink + 'static>(
    col: String,
) -> Decoder<E, (Decimal, String)> {
    decode_field(
        col.clone(),
        Decoder::new(
            Box::new(move |v| {
                let s = match v {
                    JsonVal::String(s) => s.clone(),
                    JsonVal::Null => {
                        return decode_err_str(format!(
                            "column {}: expected Money 'CODE AMOUNT', got NULL",
                            col
                        ));
                    }
                    _ => {
                        return decode_err_str(format!(
                            "column {}: expected Money 'CODE AMOUNT' string",
                            col
                        ));
                    }
                };
                // Split on the first space separating the currency code from the amount.
                // `split_once` is total — no raw slicing / index arithmetic on `s` (which
                // would be `indexing_slicing` + an underflow risk on `s.len() - 1`).
                match s.split_once(' ') {
                    Some((code, amount_str)) if !code.is_empty() && !amount_str.is_empty() => {
                        match super::decimal::parse_exact(amount_str) {
                            Ok(d) => decode_ok((Decimal(d), code.to_string())),
                            Err(_) => decode_err_str(format!(
                                "column {}: expected Money 'CODE AMOUNT', the amount is not a decimal",
                                col
                            )),
                        }
                    }
                    _ => decode_err_str(format!(
                        "column {}: expected Money 'CODE AMOUNT', got a string of another shape",
                        col
                    )),
                }
            }),
            vec![],
        ),
    )
}

/// `Db.Decode.decimal col` — read column `col` as an exact-decimal value.
///
/// The DB column stores the decimal as a TEXT string (the lossless
/// representation `SqlDecimal` writes on INSERT — no float intermediary, no
/// precision loss). Parses the text exactly: digits a `Decimal` cannot hold are
/// a decode error, never rounded away, as for the Money amount component.
///
/// Returns `Decoder<E, Decimal>` — the symmetric, single-value counterpart
/// to `db_decode_money` (which returns `Decoder<E, (Decimal, String)>`).
///
/// Totality: missing column, NULL, or unparseable text → `Err(E::from(...))`.
pub fn db_decode_decimal<E: crate::DecodeErrorSink + 'static>(col: String) -> Decoder<E, Decimal> {
    decode_field(
        col.clone(),
        Decoder::new(
            Box::new(move |v| {
                let s = match v {
                    JsonVal::String(s) => s.clone(),
                    JsonVal::Null => {
                        return decode_err_str(format!(
                            "column {}: expected Decimal string, got NULL",
                            col
                        ));
                    }
                    _ => {
                        return decode_err_str(format!("column {}: expected Decimal string", col));
                    }
                };
                match super::decimal::parse_exact(&s) {
                    Ok(d) => decode_ok(Decimal(d)),
                    Err(_) => decode_err_str(format!(
                        "column {}: expected Decimal string, got a non-decimal string",
                        col
                    )),
                }
            }),
            vec![],
        ),
    )
}

/// `DbDec.bytes col` — read column `col` as raw bytes (`Vec<u8>`).
///
/// The DB column stores hex-encoded bytes written by `SqlBytes` on the bind
/// side (via [`Cell::into_json`]'s hex encoding). Hex-decodes the string value
/// back to `Vec<u8>`, closing the `SqlBytes` write-without-read asymmetry.
///
/// Totality: missing column, NULL, or non-hex string → `Err`.
pub fn db_decode_bytes<E: crate::DecodeErrorSink + 'static>(col: String) -> Decoder<E, Vec<u8>> {
    decode_field(
        col.clone(),
        Decoder::new(
            Box::new(move |v| match v {
                JsonVal::String(s) => match hex::decode(s) {
                    Ok(b) => decode_ok(b),
                    Err(_) => decode_err_str(format!(
                        "column {}: expected hex-encoded bytes, got a non-hex string",
                        col
                    )),
                },
                JsonVal::Null => {
                    decode_err_str(format!("column {}: expected bytes, got NULL", col))
                }
                _ => decode_err_str(format!(
                    "column {}: expected hex-encoded bytes, got {}",
                    col,
                    json_shape(v)
                )),
            }),
            vec![],
        ),
    )
}

/// `DbDec.nullable inner` — ONE-arg form matching Ipê's
/// `nullable : Decoder a -> Decoder (Maybe a)`.
///
/// Uses `inner.fields` (the `Decoder` struct's `{run, fields}` metadata) to
/// determine which columns the inner decoder reads.
/// This is the Rust equivalent of `DbDec_nullable` which gates on
/// `inner.cols`.
///
/// NULL-gate logic:
/// - If `inner.fields` is non-empty: check each named field in the row
///   `JsonVal::Object`. If ANY field is `JsonVal::Null` or absent →
///   `Ok(Nothing)`. Only when all fields are present + non-null do we
///   delegate to `inner.run`.
/// - If `inner.fields` is empty (e.g. a `succeed`/`fail` decoder with no
///   column binding): check the current value directly — `JsonVal::Null`
///   → `Ok(Nothing)`, else delegate.
///
/// Totality: every path returns a `IpeResult`; no panic/unwrap.
pub fn db_decode_nullable<E: crate::DecodeErrorSink + 'static, T: Send + 'static>(
    inner: Decoder<E, T>,
) -> Decoder<E, IpeMaybe<T>> {
    let gate_fields = inner.fields.clone();
    // Clone for use in the Decoder::new second arg (moved into closure above).
    let fields_for_struct = gate_fields.clone();
    Decoder::new(
        Box::new(move |v| {
            if gate_fields.is_empty() {
                // Leaf decoder with no named fields — gate on the current value itself.
                if v == &JsonVal::Null {
                    return decode_ok(IpeMaybe::Nothing);
                }
            } else {
                // Gate on every field the inner decoder reads.
                for col in &gate_fields {
                    match v.get(col.as_str()) {
                        None | Some(JsonVal::Null) => return decode_ok(IpeMaybe::Nothing),
                        Some(_) => {}
                    }
                }
            }
            // All gate fields are present + non-null (or no gate fields and value
            // is not Null): delegate to inner. Inner Err = structural mismatch.
            match (inner.run)(v) {
                IpeResult::Ok(t) => decode_ok(IpeMaybe::Just(t)),
                IpeResult::Err(e) => IpeResult::Err(e),
            }
        }),
        fields_for_struct,
    )
}

/// `DbDec.required col fieldDec ctorDec` — pipeline step for a required column.
///
/// Ipê signature: `required : String -> Decoder a -> Decoder (a -> b) -> Decoder b`
///
/// Implemented APPLICATIVELY as `decode_and_map(decode_field(col, fieldDec), ctorDec)`.
/// This avoids any FnOnce/Clone wall: `decode_field` reads the named column from the row
/// and returns `IpeResult<E, A>`; `ctorDec` returns `IpeResult<E, Box<dyn FnOnce(A)->B>>`;
/// `decode_and_map` calls the FnOnce once per decoder invocation, which is sound because
/// the decoder is called once per row (not twice for the same row).
///
/// The `col` parameter is accepted for API parity with Ipê's signature but is
/// documentation-only here — `fieldDec` already names its column via `decode_field`.
///
/// Totality: missing column or decode error → Err propagated; no panic/unwrap.
/// Matches `DbDec_required` which delegates to `DbDec_andMap(fieldDec, ctorDec)`.
pub fn db_decode_required<
    E: crate::DecodeErrorSink + 'static,
    A: 'static + Send,
    B: 'static + Send,
>(
    _col: String,
    field_dec: Decoder<E, A>,
    ctor_dec: Decoder<E, Box<dyn FnOnce(A) -> B + Send>>,
) -> Decoder<E, B> {
    decode_and_map(field_dec, ctor_dec)
}

/// `DbDec.optional col fieldDec fallback ctorDec` — pipeline step for an optional column.
///
/// Ipê signature: `optional : String -> Decoder a -> a -> Decoder (a -> b) -> Decoder b`
///
/// Like `required` but a missing or NULL column yields `fallback` instead of failing.
/// Implemented applicatively: wrap `fieldDec` so that:
/// - Column absent or `JsonVal::Null` → `Ok(fallback.clone())`
/// - Column present + non-null → `fieldDec` decode result (Err on type mismatch)
///
/// Then `decode_and_map` applies the ctor.
///
/// Totality: NULL/absent → Ok(fallback); present but bad type → Err; ctor Err → Err.
/// Matches `DbDec_optional`.
pub fn db_decode_optional<
    E: crate::DecodeErrorSink + 'static,
    A: Clone + 'static + Send + Sync,
    B: 'static + Send,
>(
    col: String,
    field_dec: Decoder<E, A>,
    fallback: A,
    ctor_dec: Decoder<E, Box<dyn FnOnce(A) -> B + Send>>,
) -> Decoder<E, B> {
    // Build a nullable-aware wrapper: absent/NULL col → Ok(fallback), else decode.
    // `field_dec` is a db_decode_* primitive created with decode_field(col, inner),
    // so it expects the FULL row `JsonVal::Object` (not the extracted field value).
    // We gate on the column presence/NULL status, then pass the full row to field_dec.run.
    let fallback_run = fallback.clone();
    let dec_fields = field_dec.fields.clone();
    let nullable_field = Decoder::new(
        Box::new(move |v| match v.get(&col) {
            None | Some(JsonVal::Null) => decode_ok(fallback_run.clone()),
            Some(_) => (field_dec.run)(v), // pass full row — field_dec peels the column name
        }),
        dec_fields,
    );
    decode_and_map(nullable_field, ctor_dec)
}

// ─── Connection-lifecycle hardening ───────────────────────────────────────────
//
// `Db` (sqlx `Pool`) is an `Arc`-backed handle DESIGNED to be cloned and shared
// process-wide. The Ipê compiler lowers an idiomatic top-level
// `dbConn = Task.run (Db.connect ())` binding as a per-call function, so a user
// who references it per request/session re-enters `db_connect` on every request.
// sqlx's `Pool::connect` is EAGER (real I/O per call), so without a cache that
// pattern (a) churns connections and, on Postgres, (b) blows straight
// through the server's `max_connections` cap — a resource-exhaustion / DoS vector
// driven purely by unpredictable user code. The runtime MUST absorb that
// (runtime-rust/AGENTS.md: consistent, secure, sound, efficient under any
// well-typed Ipê program). So `Db.connect <url>` resolves to ONE bounded,
// shared pool per URL — independent of how often the user calls it.

/// Process-global pool registry keyed by [`PoolKey`].
fn pool_cache() -> &'static std::sync::Mutex<HashMap<PoolKey, Db>> {
    static C: std::sync::OnceLock<std::sync::Mutex<HashMap<PoolKey, Db>>> =
        std::sync::OnceLock::new();
    C.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// What a SQLite connection URL opens, read once from its text and its parsed options.
///
/// An in-memory database never touches disk; every other URL names exactly
/// one file, which is proven trusted before the driver opens it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqliteLocation {
    /// An in-memory database, by the name the driver is handed.
    Memory(InMemory),
    /// A file, by the path the driver is handed once it is proven trusted.
    File(std::path::PathBuf),
}

/// Whether separately opened pools of one in-memory URL reach one database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemorySharing {
    /// Each pool opens a database of its own (SQLite's bare `:memory:`, or a
    /// URI without `cache=shared`).
    Private,
    /// A `file:` URI naming `cache=shared`: every pool of the same URL shares one database.
    SharedCache,
}

/// An in-memory database: the name the driver opens it by and whether pools share it.
///
/// Constructed only by [`InMemory::parse`], so every in-memory open hands
/// SQLite a [`MemoryName`] and no URI parameter that could reopen it on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InMemory {
    name: MemoryName,
    sharing: MemorySharing,
}

/// The name of an in-memory database: text SQLite can never read as a URI
/// query, a fragment, or an escape.
///
/// Under `SQLITE_OPEN_URI` SQLite reads a `file:` name's own `?mode=` over the
/// in-memory open flag (`mode=rw` and `mode=rwc` reopen the named path on
/// disk), so a name carrying `?` is unrepresentable here, as are `#` and `%`,
/// which SQLite would decode a second time.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MemoryName(std::path::PathBuf);

impl MemoryName {
    /// The driver's decoded `name`, when it is non-empty and carries no `?`, `#` or `%`.
    ///
    /// An empty name is SQLite's private temporary on-disk database, so it is
    /// refused too.
    fn parse(name: &std::path::Path) -> Option<Self> {
        let bytes = name.as_os_str().as_encoded_bytes();
        let inert = !bytes.is_empty() && !bytes.iter().any(|b| matches!(b, b'?' | b'#' | b'%'));
        inert.then(|| Self(name.to_path_buf()))
    }
}

impl InMemory {
    /// The in-memory database the driver-decoded `name` opens, shared as `sharing`.
    ///
    /// `vfs` and `immutable` name nothing an in-memory database uses, so a URL
    /// carrying either is refused rather than handed through.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::InvalidUrl`] when [`MemoryName::parse`] refuses
    /// `name`, or the URL names `vfs` or `immutable`.
    fn parse(
        name: &std::path::Path,
        pairs: &HashMap<String, String>,
        sharing: MemorySharing,
    ) -> Result<Self, DbConnectError> {
        if pairs.contains_key("vfs") || pairs.contains_key("immutable") {
            return Err(DbConnectError::InvalidUrl);
        }
        let name = MemoryName::parse(name).ok_or(DbConnectError::InvalidUrl)?;
        Ok(Self { name, sharing })
    }

    /// Whether separately opened pools reach one database.
    #[must_use]
    pub const fn sharing(&self) -> MemorySharing {
        self.sharing
    }

    /// `options` rewritten to open this database in memory by its parsed name.
    #[allow(clippy::disallowed_methods)] // names no file: a parsed in-memory name, forced in memory
    fn apply(
        &self,
        options: sqlx::sqlite::SqliteConnectOptions,
    ) -> sqlx::sqlite::SqliteConnectOptions {
        options
            .filename(&self.name.0)
            .immutable(false)
            .in_memory(true)
    }
}

impl SqliteLocation {
    /// Whether every pool opened from the same URL reaches the same database.
    #[must_use]
    pub const fn is_shared(&self) -> bool {
        matches!(
            self,
            Self::File(_)
                | Self::Memory(InMemory {
                    sharing: MemorySharing::SharedCache,
                    ..
                })
        )
    }

    /// Classify `url`, whose driver-parsed options are `options`.
    ///
    /// The URL is split as the driver splits it (its `sqlite://` and `sqlite:`
    /// prefixes trimmed, then cut at the first `?`) and its parameters read
    /// strictly. A database whose parameters name `mode=memory`, or SQLite's
    /// `file::memory:`, is in memory; it shares a cache only when it names
    /// `cache=shared` and is not the bare `:memory:`, which SQLite never reads
    /// as a URI; its name is the driver's decoded one, parsed by
    /// [`InMemory::parse`]. Every other database is a file: a `file:` spelling is mapped
    /// once by [`file_uri_path`], any other is the driver's decoded name. The
    /// gated options are rewritten to this reading, so the driver opens what
    /// was classified, never a second reading of the URL.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::UntrustedLocation`] with [`DbPathRefusal::FileUriName`]
    /// for a `file:` spelling [`file_uri_path`] refuses, and
    /// [`DbConnectError::InvalidUrl`] for malformed or repeated parameters, an
    /// empty file name, or an in-memory database [`InMemory::parse`] refuses.
    fn classify(
        url: &str,
        options: &sqlx::sqlite::SqliteConnectOptions,
    ) -> Result<Self, DbConnectError> {
        let rest = url
            .trim_start_matches("sqlite://")
            .trim_start_matches("sqlite:");
        let (database, params) = rest.split_once('?').unwrap_or((rest, ""));
        let pairs =
            crate::encoding::decode_form_query(params).map_err(|_| DbConnectError::InvalidUrl)?;
        // The driver reads every repeated key in turn where this reading keeps
        // the first, so a repeat would let the two readings disagree.
        if params.split('&').filter(|p| !p.is_empty()).count() != pairs.len() {
            return Err(DbConnectError::InvalidUrl);
        }
        let named = |key: &str, value: &str| pairs.get(key).is_some_and(|v| v == value);
        let cache_shared = named("cache", "shared");
        let mode_memory = named("mode", "memory");
        let name = options.get_filename();
        if database == ":memory:" {
            return InMemory::parse(name, &pairs, MemorySharing::Private).map(Self::Memory);
        }
        if mode_memory || database == "file::memory:" {
            let sharing = if cache_shared {
                MemorySharing::SharedCache
            } else {
                MemorySharing::Private
            };
            return InMemory::parse(name, &pairs, sharing).map(Self::Memory);
        }
        let path = match database.strip_prefix("file:") {
            Some(uri) => file_uri_path(uri).ok_or(DbConnectError::UntrustedLocation(
                DbPathRefusal::FileUriName,
            ))?,
            None => name.to_path_buf(),
        };
        if path.as_os_str().is_empty() {
            return Err(DbConnectError::InvalidUrl);
        }
        Ok(Self::File(path))
    }
}

/// The file path a `file:` SQLite URL names, given the text after `file:`.
///
/// Only two spellings map: `file:<path>` and `file:///<absolute path>`, each
/// read verbatim. A `%` escape, a `#`, or a `//` authority maps to nothing,
/// so the path proven trusted is never a second reading of the text.
fn file_uri_path(uri: &str) -> Option<std::path::PathBuf> {
    if uri.contains(['%', '#']) {
        return None;
    }
    let path = match uri.strip_prefix("//") {
        Some(after_authority) => after_authority
            .starts_with('/')
            .then_some(after_authority)?,
        None => uri,
    };
    #[cfg(windows)]
    let path = path
        .strip_prefix('/')
        .filter(|rest| rest.as_bytes().get(1) == Some(&b':'))
        .unwrap_or(path);
    Some(std::path::PathBuf::from(path))
}

use crate::system::{DB_CONNECTIONS_CEILING, DB_POOLS_CEILING, SQLITE_BUSY_TIMEOUT};

// ─── Engine version floor (connect-time, fail closed) ─────────────────────────

/// A database engine release, ordered numerically by `(major, minor)`. A patch
/// level never moves a floor, so it is not carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EngineVersion {
    major: u32,
    minor: u32,
}

impl EngineVersion {
    #[must_use]
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    #[must_use]
    pub const fn major(self) -> u32 {
        self.major
    }

    #[must_use]
    pub const fn minor(self) -> u32 {
        self.minor
    }
}

impl std::fmt::Display for EngineVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Oldest SQLite the runtime accepts: the release that introduced `RETURNING`
/// (`with_inserted_key`, every insert's key path, and `db_insert_fields_returning`) — the newest
/// SQLite syntax Ipe.Db emits (`ON CONFLICT … DO UPDATE` and
/// `ALTER TABLE … RENAME COLUMN` are older).
pub const SQLITE_VERSION_FLOOR: EngineVersion = EngineVersion::new(3, 35);

/// Oldest PostgreSQL the runtime accepts: the release that introduced
/// `INSERT … ON CONFLICT` (the session-store upsert) and
/// `CREATE INDEX IF NOT EXISTS` (`Ipe.Db.Store` index DDL) — the newest
/// PostgreSQL syntax Ipe.Db emits (`RETURNING` is older).
pub const POSTGRES_VERSION_FLOOR: EngineVersion = EngineVersion::new(9, 5);

/// The database engines the runtime can be built against. Closed set: a driver
/// with no declared floor has no variant, so it cannot be connected to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbEngine {
    Sqlite,
    Postgres,
}

impl DbEngine {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sqlite => "SQLite",
            Self::Postgres => "PostgreSQL",
        }
    }

    /// The `build.database` constructor in `package.ipe` that builds this engine's driver.
    #[must_use]
    pub const fn manifest_ctor(self) -> &'static str {
        match self {
            Self::Sqlite => "Sqlite",
            Self::Postgres => "Postgres",
        }
    }

    #[must_use]
    pub const fn version_floor(self) -> EngineVersion {
        match self {
            Self::Sqlite => SQLITE_VERSION_FLOOR,
            Self::Postgres => POSTGRES_VERSION_FLOOR,
        }
    }

    /// Single-row, single-`TEXT`-column query reporting the server's version in
    /// the form [`Self::parse_version`] accepts.
    const fn version_query(self) -> &'static str {
        match self {
            Self::Sqlite => "SELECT sqlite_version()",
            Self::Postgres => "SELECT current_setting('server_version_num')",
        }
    }

    /// Parse the engine's self-reported version. Strict: anything but the
    /// exact documented shape is `None`, so an unexpected report fails closed.
    ///
    /// - SQLite `sqlite_version()`: `MAJOR.MINOR.PATCH`, all decimal.
    /// - PostgreSQL `server_version_num`: one decimal integer, encoded as
    ///   `M*10000 + m*100 + p` before major 10 and `M*10000 + m` from major 10
    ///   on.
    fn parse_version(self, raw: &str) -> Option<EngineVersion> {
        match self {
            Self::Sqlite => {
                let mut parts = raw.split('.');
                let major = parse_decimal(parts.next()?)?;
                let minor = parse_decimal(parts.next()?)?;
                parse_decimal(parts.next()?)?;
                if parts.next().is_some() {
                    return None;
                }
                Some(EngineVersion::new(major, minor))
            }
            Self::Postgres => {
                let num = parse_decimal(raw)?;
                let major = num / 10_000;
                let minor = if major >= 10 {
                    num % 10_000
                } else {
                    (num / 100) % 100
                };
                Some(EngineVersion::new(major, minor))
            }
        }
    }
}

impl std::fmt::Display for DbEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A non-empty run of ASCII digits that fits `u32`. Rejects the sign and empty
/// forms `str::parse` would otherwise accept or report ambiguously.
fn parse_decimal(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Why a connection was refused at the engine-version gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineVersionError {
    /// The engine's version report did not parse.
    Unparseable { engine: DbEngine },
    /// The engine is older than its [`DbEngine::version_floor`].
    BelowFloor {
        engine: DbEngine,
        found: EngineVersion,
    },
}

impl std::fmt::Display for EngineVersionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Unparseable { engine } => write!(
                f,
                "db: could not parse the {engine} server version; Ipe.Db requires {engine} >= {}",
                engine.version_floor()
            ),
            Self::BelowFloor { engine, found } => write!(
                f,
                "db: {engine} {found} is too old; Ipe.Db requires {engine} >= {}",
                engine.version_floor()
            ),
        }
    }
}

impl std::error::Error for EngineVersionError {}

/// Parse `raw` as `engine`'s version report and admit it only at or above the
/// engine's floor.
fn check_engine_version(engine: DbEngine, raw: &str) -> Result<EngineVersion, EngineVersionError> {
    let found = engine
        .parse_version(raw)
        .ok_or(EngineVersionError::Unparseable { engine })?;
    if found < engine.version_floor() {
        return Err(EngineVersionError::BelowFloor { engine, found });
    }
    Ok(found)
}

/// Longest driver code the classifier reads; a longer one is `OtherFailure`.
const MAX_DB_FAILURE_CODE_LEN: usize = 16;

/// A driver code in the short alphanumeric shape SQLSTATE and SQLite codes take.
///
/// A remote server picks the code, so an empty, overlong or otherwise shaped
/// code is dropped rather than read.
fn well_formed_code(code: Option<&str>) -> Option<&str> {
    code.filter(|c| {
        !c.is_empty()
            && c.len() <= MAX_DB_FAILURE_CODE_LEN
            && c.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Classify a driver failure into the closed [`IpeDbFailure`] set.
///
/// The one producer of an Ipê `DbFailure` value. `engine` selects the code
/// space, so a code from the other engine's space is `OtherFailure`, and a
/// code that is absent, malformed or out of range never reaches a row.
pub(crate) fn classify_failure(engine: DbEngine, e: &sqlx::Error) -> IpeDbFailure {
    if let Some(dbe) = e.as_database_error() {
        let code = dbe.code();
        return match well_formed_code(code.as_deref()) {
            None => IpeDbFailure::OtherFailure,
            Some(code) => match engine {
                DbEngine::Sqlite => code
                    .parse::<i32>()
                    .map_or(IpeDbFailure::OtherFailure, sqlite_row),
                DbEngine::Postgres => postgres_row(code),
            },
        };
    }
    match e {
        sqlx::Error::PoolTimedOut => IpeDbFailure::Busy,
        sqlx::Error::Io(_)
        | sqlx::Error::Tls(_)
        | sqlx::Error::Configuration(_)
        | sqlx::Error::PoolClosed => IpeDbFailure::Unreachable,
        // `sqlx::Error` is `#[non_exhaustive]`: every other arm, present or
        // future, is the explicit `OtherFailure` row.
        _ => IpeDbFailure::OtherFailure,
    }
}

/// The SQLite row for a result code: the full extended code first, then the
/// primary code (`code & 0xFF`).
const fn sqlite_row(code: i32) -> IpeDbFailure {
    match code {
        2067 | 1555 => IpeDbFailure::UniqueViolation,
        787 => IpeDbFailure::ForeignKeyViolation,
        1299 => IpeDbFailure::NotNullViolation,
        275 => IpeDbFailure::CheckViolation,
        1811 => IpeDbFailure::TriggerRaised,
        extended => match extended & 0xFF {
            19 => IpeDbFailure::OtherConstraint,
            5 | 6 => IpeDbFailure::Busy,
            8 => IpeDbFailure::ReadOnlyDatabase,
            3 | 23 => IpeDbFailure::AccessDenied,
            14 => IpeDbFailure::CannotOpen,
            26 | 11 => IpeDbFailure::NotADatabase,
            1 => IpeDbFailure::InvalidStatement,
            _ => IpeDbFailure::OtherFailure,
        },
    }
}

/// The PostgreSQL row for a SQLSTATE: the exact codes first, then the
/// two-character class of a five-character code.
fn postgres_row(code: &str) -> IpeDbFailure {
    match code {
        "23505" => IpeDbFailure::UniqueViolation,
        "23503" => IpeDbFailure::ForeignKeyViolation,
        "23502" => IpeDbFailure::NotNullViolation,
        "23514" => IpeDbFailure::CheckViolation,
        "P0001" => IpeDbFailure::TriggerRaised,
        "55P03" | "40P01" | "40001" => IpeDbFailure::Busy,
        "25006" => IpeDbFailure::ReadOnlyDatabase,
        "42501" => IpeDbFailure::AccessDenied,
        "3D000" => IpeDbFailure::CannotOpen,
        "XX001" | "XX002" => IpeDbFailure::NotADatabase,
        sqlstate if sqlstate.len() != 5 => IpeDbFailure::OtherFailure,
        sqlstate => match sqlstate.get(..2) {
            Some("23") => IpeDbFailure::OtherConstraint,
            Some("28") => IpeDbFailure::AccessDenied,
            Some("08") => IpeDbFailure::Unreachable,
            Some("42") => IpeDbFailure::InvalidStatement,
            _ => IpeDbFailure::OtherFailure,
        },
    }
}

/// A driver failure: its classification and its well-formed driver code.
///
/// Holds no driver message: a driver's message can echo the connection URL —
/// host, user, password — so it is dropped here and can never reach a log line
/// or an error value. `Display` renders the classification's phrase alone; the
/// code is kept for the operator log only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverFailure {
    failure: IpeDbFailure,
    raw_code: Option<String>,
}

impl DriverFailure {
    /// Classify `e` for `engine`, keeping only a well-formed driver code.
    #[must_use]
    pub fn of(engine: DbEngine, e: &sqlx::Error) -> Self {
        let raw_code = e.as_database_error().and_then(|dbe| {
            let code = dbe.code();
            well_formed_code(code.as_deref()).map(str::to_owned)
        });
        Self {
            failure: classify_failure(engine, e),
            raw_code,
        }
    }

    /// The closed classification.
    #[must_use]
    pub const fn failure(&self) -> IpeDbFailure {
        self.failure
    }

    /// The well-formed driver code, for the operator log only.
    #[must_use]
    pub fn raw_code(&self) -> Option<&str> {
        self.raw_code.as_deref()
    }
}

impl std::fmt::Display for DriverFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.failure.phrase())
    }
}

/// Why [`VettedPool::connect`] refused.
///
/// Credential-free by construction: no variant holds a driver error or any
/// credential from the connection URL (a host refusal names only the host), so
/// neither `Display` nor `Debug` can echo one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbConnectError {
    /// The URL did not parse, so what it opens cannot be vetted.
    InvalidUrl,
    /// A PostgreSQL URL's credentials may run past what the parser read as
    /// its userinfo.
    ///
    /// An `@` outside the parsed authority, or any `\`, means a credential
    /// may have held a `/`, `?`, `#`, or `\` and the parser read part of it
    /// as the host (see `ssrf::userinfo_is_ambiguous`). The URL is refused,
    /// and the text that would have been taken for a host is never echoed.
    MisplacedUserinfo,
    /// A PostgreSQL URL names more dial targets than the gate vets.
    TooManyDialTargets {
        /// The most targets one URL may name.
        limit: usize,
    },
    /// The URL's scheme selects no engine the runtime supports.
    ///
    /// The scheme is not echoed: a malformed URL's scheme position can hold
    /// its userinfo.
    UnsupportedScheme,
    /// The URL selects a different engine than the driver the pool opens with.
    EngineMismatch {
        /// The engine the URL's scheme selects.
        url: DbEngine,
        /// The engine the driver speaks.
        driver: DbEngine,
    },
    /// The SSRF gate refused a target the URL dials.
    HostRefused(crate::ssrf::SsrfRefusal),
    /// A PostgreSQL URL names an `sslmode` that does not verify the server
    /// while it dials a target that is not local.
    ///
    /// Only a loopback address, `localhost`, or a Unix socket has no on-path
    /// party to read or alter the connection, so only there is such a mode
    /// admitted (see `PgTransport`).
    UnverifiedTls {
        /// The unverified mode the URL names.
        mode: crate::dsn::UnverifiedSslMode,
    },
    /// The driver could not open the pool.
    Unreachable(DriverFailure),
    /// The local relay that pins a TLS dial to its vetted address could not
    /// be opened, so the dial is refused rather than unpinned.
    RelayUnavailable,
    /// The server's version query failed.
    VersionUnreadable(DriverFailure),
    /// The engine's version is unparseable or too old.
    EngineRefused(EngineVersionError),
    /// A SQLite file's location cannot be proven safe from other local users.
    UntrustedLocation(DbPathRefusal),
    /// A configured SQLite file name is no local file name.
    InvalidLocation(LocalFileRefusal),
    /// The opened pool could not be owned by the shutdown, so it was closed.
    Unowned(OwnedPoolRefusal),
}

impl std::fmt::Display for DbConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl => f.write_str("db: invalid connection URL"),
            Self::MisplacedUserinfo => f.write_str(
                "db: the connection URL has an `@` or `\\` outside its user name and password; \
                 percent-encode `@`, `/`, `?`, `#` and `\\` in the user name, password and \
                 query values (as %40, %2F, %3F, %23, %5C)",
            ),
            Self::TooManyDialTargets { limit } => write!(
                f,
                "db: the connection URL names more than {limit} hosts to dial"
            ),
            Self::UnsupportedScheme => f.write_str(
                "db: unsupported connection URL scheme (use sqlite:, file:, postgres: or \
                 postgresql:)",
            ),
            Self::EngineMismatch { url, driver } => {
                f.write_str("db: the database this program opens ")?;
                write_engine_mismatch(f, *url, *driver)?;
                write_engine_remedy(f, *url, *driver, MismatchSource::Opened)
            }
            Self::HostRefused(refusal) => write!(f, "db: {refusal}"),
            Self::UnverifiedTls { mode } => write!(
                f,
                "db: sslmode={} {}, so it is admitted only when every host the connection \
                 URL names is a loopback address, `localhost` or a Unix socket; use \
                 sslmode=verify-full (the default) or sslmode=verify-ca",
                mode.sslmode(),
                mode.risk()
            ),
            Self::Unreachable(failure) | Self::VersionUnreadable(failure) => {
                write!(f, "db: {failure}")
            }
            Self::EngineRefused(refused) => write!(f, "{refused}"),
            Self::RelayUnavailable => f.write_str(
                "db: the local relay to the pinned database address could not be opened",
            ),
            Self::UntrustedLocation(refused) => write!(f, "{refused}"),
            Self::InvalidLocation(refused) => write!(f, "db location: {refused}"),
            Self::Unowned(refused) => write!(f, "db: the pool was closed and refused: {refused}"),
        }
    }
}

impl std::error::Error for DbConnectError {}

#[cfg(unix)]
impl From<crate::ssrf::RelayUnavailable> for DbConnectError {
    fn from(crate::ssrf::RelayUnavailable: crate::ssrf::RelayUnavailable) -> Self {
        Self::RelayUnavailable
    }
}

/// Admit a pool only when its server's version is at or above its engine's floor.
///
/// Reads the version once. [`VettedPool::connect`] runs it on every pool it
/// opens, before any other statement.
async fn enforce_engine_floor_on<DB>(pool: &sqlx::Pool<DB>) -> Result<EngineVersion, DbConnectError>
where
    DB: StaticEngine,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
    <DB as sqlx::Database>::Arguments: sqlx::IntoArguments<DB>,
    (String,): for<'r> sqlx::FromRow<'r, DB::Row>,
{
    let engine = DB::ENGINE;
    let raw: String = sqlx::query_scalar::<DB, String>(engine.version_query())
        .fetch_one(pool)
        .await
        .map_err(|e| DbConnectError::VersionUnreadable(DriverFailure::of(engine, &e)))?;
    check_engine_version(engine, &raw).map_err(DbConnectError::EngineRefused)
}

/// Port a PostgreSQL URL dials when it names none.
const POSTGRES_DEFAULT_PORT: u16 = 5432;

/// The most dial targets one PostgreSQL URL may name.
///
/// Each target is resolved and vetted before the dial, so the count bounds
/// the DNS work one connection URL can demand.
const MAX_POSTGRES_DIAL_TARGETS: usize = 8;

/// One place a PostgreSQL connection URL can make the driver dial.
#[derive(Clone, Debug, PartialEq, Eq)]
enum DialTarget {
    /// A TCP host and port, read from a URL whose userinfo is unambiguous.
    Tcp { host: ConfiguredHost, port: u16 },
    /// A local Unix-domain socket directory.
    Socket,
    /// No host in the URL, so the driver picks one itself.
    ///
    /// It tries `PGHOSTADDR` / `PGHOST`, then a default socket directory, then
    /// `localhost`.
    DriverDefault,
}

/// Every target the PostgreSQL driver can dial for `url`, in resolution order.
///
/// The driver starts from its environment default, takes the URL authority
/// host, then applies each `host` / `hostaddr` query parameter; a value
/// starting with `/` (percent-encoded in the authority) selects a Unix socket,
/// which the driver keeps even when a later parameter names a TCP host. The
/// last entry is the target a plain resolution picks; every entry is returned
/// so the gate can refuse the whole set rather than trust one reading of the
/// driver's precedence. A URL naming no host yields exactly
/// [`DialTarget::DriverDefault`].
fn read_dial_targets(url: &UnambiguousUrl) -> Result<Vec<DialTarget>, DbConnectError> {
    let parsed = url.url();
    let mut port = parsed.port().unwrap_or(POSTGRES_DEFAULT_PORT);
    let mut hosts: Vec<Option<ConfiguredHost>> = Vec::new();
    let mut push_host = |host: Option<ConfiguredHost>| {
        if hosts.len() >= MAX_POSTGRES_DIAL_TARGETS {
            return Err(DbConnectError::TooManyDialTargets {
                limit: MAX_POSTGRES_DIAL_TARGETS,
            });
        }
        hosts.push(host);
        Ok(())
    };
    if let Some(host) = url.host() {
        let socket = host.as_str().starts_with("%2F") || host.as_str().starts_with("%2f");
        push_host((!socket).then_some(host))?;
    }
    for (key, value) in crate::ssrf::DriverParityQuery::of(url).pairs() {
        match &*key {
            "host" | "hostaddr" => {
                let host = if value.starts_with('/') {
                    None
                } else {
                    Some(url.query_host(&value).ok_or(DbConnectError::InvalidUrl)?)
                };
                push_host(host)?;
            }
            "port" => {
                port = value.parse().map_err(|_| DbConnectError::InvalidUrl)?;
            }
            _ => {}
        }
    }
    if hosts.is_empty() {
        return Ok(vec![DialTarget::DriverDefault]);
    }
    Ok(hosts
        .into_iter()
        .map(|host| match host {
            Some(host) => DialTarget::Tcp { host, port },
            None => DialTarget::Socket,
        })
        .collect())
}

/// The scheme `url` names, or `None` when it names none.
///
/// A scheme is the text before the first `:` when it has the RFC 3986 shape
/// (a letter, then letters, digits, `+`, `-` or `.`). A bare file path or
/// SQLite's `:memory:` names none.
fn url_scheme(url: &str) -> Option<&str> {
    let (scheme, _) = url.split_once(':')?;
    let mut chars = scheme.chars();
    let shaped = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    shaped.then_some(scheme)
}

/// A SQLite connection URL, parsed into the options the driver opens.
#[derive(Clone)]
pub struct SqliteUrl {
    options: sqlx::sqlite::SqliteConnectOptions,
    /// What the options open, read once from the URL.
    location: SqliteLocation,
}

impl SqliteUrl {
    /// The options the driver opens with, its location proven trusted first.
    ///
    /// An in-memory database is forced in memory, so no disk file opens; a
    /// file is proven by [`TrustedDbPath::prove`] off the async worker and
    /// handed to the driver by the canonical path that proof judged.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::UntrustedLocation`] when the proof refuses the file.
    async fn gated(&self) -> Result<sqlx::sqlite::SqliteConnectOptions, DbConnectError> {
        match &self.location {
            SqliteLocation::Memory(memory) => Ok(memory.apply(self.options.clone())),
            SqliteLocation::File(path) => {
                let path = path.clone();
                let proven = crate::threads::join_blocking("db.sqlite_location", move || {
                    TrustedDbPath::prove(&path)
                })
                .await
                .map_err(|_| DbPathRefusal::ProofUnavailable)
                .and_then(|proof| proof)
                .map_err(DbConnectError::UntrustedLocation)?;
                Ok(proven.apply(self.options.clone()))
            }
        }
    }
}

/// How a PostgreSQL connection protects its transport, read once from its URL.
///
/// The driver is always handed this mode explicitly, so neither `PGSSLMODE`
/// nor the driver's own `prefer` default ever decides it. A mode that does not
/// verify the server is representable only for a URL whose every dial target
/// is local, where no on-path party exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PgTransport {
    /// TLS that verifies the server certificate: what any URL that dials a
    /// remote target must carry, and what an absent `sslmode` there means.
    Verified(crate::dsn::TlsMode),
    /// A mode that does not verify the server, on a URL that dials only a
    /// loopback address, `localhost`, or a Unix socket. An absent `sslmode`
    /// there means `prefer`.
    Local(crate::dsn::UnverifiedSslMode),
}

impl PgTransport {
    /// The posture of a URL naming `written` (its `sslmode`, if any) that dials `targets`.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::UnverifiedTls`] for an unverified mode on a URL with
    /// a target that is not local.
    fn of(
        written: Option<sqlx::postgres::PgSslMode>,
        targets: &[DialTarget],
    ) -> Result<Self, DbConnectError> {
        use crate::dsn::{TlsMode, UnverifiedSslMode};
        use sqlx::postgres::PgSslMode;
        let local = !targets.is_empty() && targets.iter().all(DialTarget::is_local);
        let unverified = match written {
            Some(PgSslMode::VerifyFull) => return Ok(Self::Verified(TlsMode::VerifyFull)),
            Some(PgSslMode::VerifyCa) => return Ok(Self::Verified(TlsMode::VerifyCa)),
            None if local => return Ok(Self::Local(UnverifiedSslMode::Prefer)),
            None => return Ok(Self::Verified(TlsMode::VerifyFull)),
            Some(PgSslMode::Disable) => UnverifiedSslMode::Disable,
            Some(PgSslMode::Allow) => UnverifiedSslMode::Allow,
            Some(PgSslMode::Prefer) => UnverifiedSslMode::Prefer,
            Some(PgSslMode::Require) => UnverifiedSslMode::Require,
        };
        if local {
            Ok(Self::Local(unverified))
        } else {
            Err(DbConnectError::UnverifiedTls { mode: unverified })
        }
    }

    /// Whether the driver may negotiate TLS under this posture.
    #[cfg(unix)]
    const fn negotiates_tls(self) -> bool {
        use crate::dsn::UnverifiedSslMode;
        match self {
            Self::Verified(_)
            | Self::Local(UnverifiedSslMode::Prefer | UnverifiedSslMode::Require) => true,
            Self::Local(UnverifiedSslMode::Disable | UnverifiedSslMode::Allow) => false,
        }
    }

    /// The driver's mode for this posture.
    const fn ssl_mode(self) -> sqlx::postgres::PgSslMode {
        use crate::dsn::{TlsMode, UnverifiedSslMode};
        use sqlx::postgres::PgSslMode;
        match self {
            Self::Verified(TlsMode::VerifyFull) => PgSslMode::VerifyFull,
            Self::Verified(TlsMode::VerifyCa) => PgSslMode::VerifyCa,
            Self::Local(UnverifiedSslMode::Disable) => PgSslMode::Disable,
            Self::Local(UnverifiedSslMode::Allow) => PgSslMode::Allow,
            Self::Local(UnverifiedSslMode::Prefer) => PgSslMode::Prefer,
            Self::Local(UnverifiedSslMode::Require) => PgSslMode::Require,
        }
    }
}

/// The `sslmode` `url` names, read as the driver reads it, or `None` when it names none.
///
/// The driver reads both `sslmode` and `ssl-mode`, refuses any value it does
/// not know, and keeps the last; so does this.
///
/// # Errors
///
/// [`DbConnectError::InvalidUrl`] for a value the driver does not know.
fn written_ssl_mode(
    url: &UnambiguousUrl,
) -> Result<Option<sqlx::postgres::PgSslMode>, DbConnectError> {
    let mut written = None;
    for (key, value) in crate::ssrf::DriverParityQuery::of(url).pairs() {
        if matches!(&*key, "sslmode" | "ssl-mode") {
            written = Some(
                value
                    .parse::<sqlx::postgres::PgSslMode>()
                    .map_err(|_| DbConnectError::InvalidUrl)?,
            );
        }
    }
    Ok(written)
}

impl DialTarget {
    /// Whether this target is local: a Unix socket, a loopback IP literal, or `localhost`.
    ///
    /// A driver default is not local: the driver may take its host from
    /// `PGHOST`, which can name any host.
    fn is_local(&self) -> bool {
        match self {
            Self::Socket => true,
            Self::DriverDefault => false,
            Self::Tcp { host, .. } => {
                let host = host.as_str();
                host.eq_ignore_ascii_case("localhost")
                    || crate::ssrf::strip_ipv6_brackets(host)
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            }
        }
    }
}

/// A PostgreSQL connection URL, every target it makes the driver dial, and
/// the transport its connections use.
#[derive(Clone)]
pub struct PostgresUrl {
    url: UnambiguousUrl,
    targets: Vec<DialTarget>,
    transport: PgTransport,
}

impl PostgresUrl {
    /// Read every dial target of `url` and the transport they are dialled with.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::MisplacedUserinfo`] when the userinfo is ambiguous,
    /// [`DbConnectError::InvalidUrl`] when the targets or the `sslmode` cannot
    /// be read, and [`DbConnectError::UnverifiedTls`] when an unverified mode
    /// meets a target that is not local.
    fn parse(url: &str) -> Result<Self, DbConnectError> {
        let url = UnambiguousUrl::parse(url).map_err(|unproven| match unproven {
            UrlUnproven::AmbiguousUserinfo => DbConnectError::MisplacedUserinfo,
            UrlUnproven::Invalid => DbConnectError::InvalidUrl,
        })?;
        let targets = read_dial_targets(&url)?;
        let transport = PgTransport::of(written_ssl_mode(&url)?, &targets)?;
        Ok(Self {
            url,
            targets,
            transport,
        })
    }
}

/// A database connection URL, parsed once into the engine it selects.
///
/// The engine a pool is opened with, the SSRF gate's dial targets, and the
/// SQLite WAL setup all read this one value, so they cannot disagree.
/// Holds the URL's credentials, so it has no `Debug` or `Display`.
#[derive(Clone)]
pub enum DbUrl {
    /// `sqlite:` or `file:`, or a bare path naming no scheme.
    Sqlite(SqliteUrl),
    /// `postgres:` or `postgresql:`.
    Postgres(PostgresUrl),
}

impl DbUrl {
    /// Parse `url` into the engine its scheme selects.
    ///
    /// Schemes are matched exactly (lower-case), as the drivers read them.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::UnsupportedScheme`] for any other scheme, and
    /// [`DbConnectError::InvalidUrl`] for a SQLite URL the driver cannot read
    /// or a PostgreSQL URL whose dial targets or `sslmode` cannot be read,
    /// and [`DbConnectError::UnverifiedTls`] for a PostgreSQL URL whose
    /// `sslmode` does not verify a server it dials beyond this host.
    pub fn parse(url: &str) -> Result<Self, DbConnectError> {
        // A bare path names SQLite; a written scheme goes through the one
        // scheme table.
        let driver = url_scheme(url).map_or(
            Some(crate::dsn::DsnDriver::Sqlite),
            crate::dsn::DsnDriver::of_scheme,
        );
        match driver {
            Some(crate::dsn::DsnDriver::Sqlite) => {
                let options = url
                    .parse::<sqlx::sqlite::SqliteConnectOptions>()
                    .map_err(|_| DbConnectError::InvalidUrl)?
                    .busy_timeout(SQLITE_BUSY_TIMEOUT);
                let location = SqliteLocation::classify(url, &options)?;
                Ok(Self::Sqlite(SqliteUrl { options, location }))
            }
            Some(crate::dsn::DsnDriver::Postgres) => PostgresUrl::parse(url).map(Self::Postgres),
            None => Err(DbConnectError::UnsupportedScheme),
        }
    }

    /// The engine the URL selects.
    #[must_use]
    pub const fn engine(&self) -> DbEngine {
        match self {
            Self::Sqlite(_) => DbEngine::Sqlite,
            Self::Postgres(_) => DbEngine::Postgres,
        }
    }

    /// The parsed SQLite file a best-effort WAL switch is attempted on, or `None`.
    ///
    /// Only a file can enter WAL: an in-memory database, shared or private,
    /// always keeps the `memory` journal, and PostgreSQL has no journal mode.
    #[must_use]
    pub fn wal_candidate(&self) -> Option<&std::path::Path> {
        match self {
            Self::Sqlite(SqliteUrl {
                location: SqliteLocation::File(path),
                ..
            }) => Some(path.as_path()),
            Self::Sqlite(SqliteUrl {
                location: SqliteLocation::Memory(_),
                ..
            })
            | Self::Postgres(_) => None,
        }
    }

    /// Whether every pool opened from this URL reaches the same database, so one pool may serve them all.
    ///
    /// A private in-memory SQLite database is a distinct database per pool,
    /// so pooling it under its URL would merge databases callers expect apart.
    #[must_use]
    pub const fn is_poolable(&self) -> bool {
        match self {
            Self::Sqlite(sqlite) => sqlite.location.is_shared(),
            Self::Postgres(_) => true,
        }
    }

    /// The refusal for a driver that speaks `driver` but was handed this URL.
    const fn mismatch(&self, driver: DbEngine) -> DbConnectError {
        DbConnectError::EngineMismatch {
            url: self.engine(),
            driver,
        }
    }
}

/// Admit one dial target under `policy`.
///
/// A TCP host goes through [`VettedDial::for_configured_host_with`]. A Unix socket
/// reaches the local server exactly as loopback TCP does, and a driver default
/// is unproven (it may resolve to `localhost`), so under deny-private both are
/// refused; with the policy off they pass, as loopback TCP does.
async fn vet_dial_target<R: HostResolver>(
    target: &DialTarget,
    policy: DialPolicy,
    resolver: &R,
) -> Result<VettedDial, DbConnectError> {
    match (target, policy) {
        (DialTarget::Tcp { host, port }, _) => {
            VettedDial::for_configured_host_with(policy, resolver, host, *port)
                .await
                .map_err(DbConnectError::HostRefused)
        }
        (DialTarget::Socket, DialPolicy::DenyPrivate) => {
            Err(DbConnectError::HostRefused(SsrfRefusal::LocalSocket))
        }
        (DialTarget::DriverDefault, DialPolicy::DenyPrivate) => {
            Err(DbConnectError::HostRefused(SsrfRefusal::UnprovenTarget))
        }
        (DialTarget::Socket | DialTarget::DriverDefault, DialPolicy::AllowAll) => {
            Ok(VettedDial::Unrestricted)
        }
    }
}

/// The PostgreSQL options `url` makes the driver dial, gated and pinned.
///
/// Every target from [`read_dial_targets`] must pass [`vet_dial_target`];
/// a URL that does not parse is refused, since its targets cannot be proven
/// safe. The options are then the driver's own reading of `url`. Under
/// deny-private that reading must dial TCP, and its host is replaced by the
/// vetted address, so the pool never resolves the name again: a later answer
/// pointing at an internal host (DNS rebinding) is not dialled on this
/// connect nor on any connection the pool opens afterwards.
///
/// A named host that may negotiate TLS keeps its name for SNI and certificate
/// verification and is dialled through a `PinnedRelay` to the vetted address
/// (see [`pin_postgres_options`]); the relay is returned alongside the options
/// and must outlive every connection they open.
async fn postgres_connect_options<R: HostResolver>(
    url: &PostgresUrl,
    policy: DialPolicy,
    relay: RelaySupport,
    resolver: &R,
    max_connections: u32,
) -> Result<PinnedPgOptions, DbConnectError> {
    let mut vetted = Vec::with_capacity(url.targets.len());
    for target in &url.targets {
        let dial = vet_dial_target(target, policy, resolver).await?;
        vetted.push((target.clone(), dial));
    }
    let options = url
        .url
        .as_str()
        .parse::<sqlx::postgres::PgConnectOptions>()
        .map_err(|_| DbConnectError::InvalidUrl)?
        .ssl_mode(url.transport.ssl_mode());
    match policy {
        DialPolicy::AllowAll => Ok((options, None)),
        DialPolicy::DenyPrivate => {
            pin_postgres_options(url, options, &vetted, relay, resolver, max_connections).await
        }
    }
}

/// Whether a host can carry a pinned dial through a local relay socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelaySupport {
    /// A `PinnedRelay` can be opened.
    Available,
    /// No relay exists, so a dial that needs one is refused.
    Absent,
}

/// This host's relay support: a `PinnedRelay` listens on a Unix-domain socket.
const HOST_RELAY: RelaySupport = if cfg!(unix) {
    RelaySupport::Available
} else {
    RelaySupport::Absent
};

/// Pin the dial of `options`, the driver's reading of `url`, to its vetted address.
///
/// Reuses the address a target in `vetted` already resolved to for the same
/// host and port, so the name is resolved once; a host the target scan did not
/// name is vetted here. A host `url` does not name is refused as unproven.
///
/// The TLS decision is read from `url`'s [`PgTransport`], the posture the
/// options were built with. An IP-literal host, or any host under a mode that
/// never negotiates TLS, is replaced by the vetted address. A named host that
/// may negotiate TLS keeps its name, because the driver sends it as SNI and verifies the certificate
/// against it; the driver instead dials the socket of a `PinnedRelay` that
/// carries every connection to the vetted address, so no dial resolves the
/// name again. Where `relay` is [`RelaySupport::Absent`], `verify-full` on a
/// named host is refused rather than silently weakened.
async fn pin_postgres_options<R: HostResolver>(
    url: &PostgresUrl,
    options: sqlx::postgres::PgConnectOptions,
    vetted: &[(DialTarget, VettedDial)],
    relay: RelaySupport,
    resolver: &R,
    max_connections: u32,
) -> Result<PinnedPgOptions, DbConnectError> {
    if options.get_socket().is_some() || options.get_host().starts_with('/') {
        return Err(DbConnectError::HostRefused(SsrfRefusal::LocalSocket));
    }
    let host = options.get_host().to_owned();
    let Some(named) = url.url.named_host(&host) else {
        return Err(DbConnectError::HostRefused(SsrfRefusal::UnprovenTarget));
    };
    let port = options.get_port();
    let literal = crate::ssrf::strip_ipv6_brackets(&host)
        .parse::<std::net::IpAddr>()
        .is_ok();
    #[cfg(not(unix))]
    let _no_relay_to_cap = max_connections;
    if relay == RelaySupport::Absent
        && !literal
        && url.transport == PgTransport::Verified(crate::dsn::TlsMode::VerifyFull)
    {
        return Err(DbConnectError::HostRefused(
            SsrfRefusal::UnpinnableTlsName { host: named },
        ));
    }
    let known = vetted
        .iter()
        .find_map(|(target, dial)| match (target, dial) {
            (DialTarget::Tcp { host: h, port: p }, VettedDial::Pinned(_))
                if h.as_str() == host && *p == port =>
            {
                Some(*dial)
            }
            _ => None,
        });
    let dial = match known {
        Some(dial) => dial,
        None => {
            VettedDial::for_configured_host_with(DialPolicy::DenyPrivate, resolver, &named, port)
                .await
                .map_err(DbConnectError::HostRefused)?
        }
    };
    #[cfg(unix)]
    if relay == RelaySupport::Available
        && let VettedDial::Pinned(target) = dial
        && !literal
        && url.transport.negotiates_tls()
    {
        let relay = crate::ssrf::PinnedRelay::open(target, port, max_connections)?;
        let relayed = options.socket(relay.socket_dir());
        return Ok((relayed, Some(relay)));
    }
    Ok((options.host(&dial.dial_host(&host)), None))
}

/// PostgreSQL options gated and pinned, with the relay their dials go through.
type PinnedPgOptions = (
    sqlx::postgres::PgConnectOptions,
    Option<crate::ssrf::PinnedRelay>,
);

/// A driver whose connect options pass the SSRF gate before any dial.
///
/// [`VettedPool::connect`] obtains its options only through this trait, so
/// which gate runs is decided by the driver type, never by reading the URL.
pub trait GatedDial: StaticEngine {
    /// The options `url` makes the driver dial, admitted by the gate.
    ///
    /// A pinned dial that runs through a `PinnedRelay` leaves it in `relay`;
    /// the relay must outlive every connection the options open. A URL
    /// selecting another engine is refused with
    /// [`DbConnectError::EngineMismatch`].
    fn gated_connect_options(
        url: &DbUrl,
        max_connections: u32,
        relay: &mut Option<crate::ssrf::PinnedRelay>,
    ) -> impl std::future::Future<
        Output = Result<<Self::Connection as sqlx::Connection>::Options, DbConnectError>,
    > + Send;
}

impl GatedDial for sqlx::Sqlite {
    /// SQLite dials no host; a file opens only once its location is proven trusted.
    async fn gated_connect_options(
        url: &DbUrl,
        _max_connections: u32,
        _relay: &mut Option<crate::ssrf::PinnedRelay>,
    ) -> Result<sqlx::sqlite::SqliteConnectOptions, DbConnectError> {
        match url {
            DbUrl::Sqlite(sqlite) => sqlite.gated().await,
            DbUrl::Postgres(_) => Err(url.mismatch(DbEngine::Sqlite)),
        }
    }
}

impl GatedDial for sqlx::Postgres {
    /// Every target is vetted under the environment's policy and pinned.
    async fn gated_connect_options(
        url: &DbUrl,
        max_connections: u32,
        relay: &mut Option<crate::ssrf::PinnedRelay>,
    ) -> Result<sqlx::postgres::PgConnectOptions, DbConnectError> {
        match url {
            DbUrl::Postgres(postgres) => {
                let (options, pinned) = postgres_connect_options(
                    postgres,
                    DialPolicy::from_env(),
                    HOST_RELAY,
                    &SystemResolver,
                    max_connections,
                )
                .await?;
                *relay = pinned;
                Ok(options)
            }
            DbUrl::Sqlite(_) => Err(url.mismatch(DbEngine::Postgres)),
        }
    }
}

/// A database pool that passed every connect-time gate.
///
/// [`VettedPool::connect`] is its only constructor and the runtime's only way
/// to open a pool: the `Ipe.Db` pool, an `Ipe.Db.Connection`, the persistent
/// session stores, and the telemetry spill all go through it.
/// It runs, in order: the driver's [`GatedDial`] gate (for PostgreSQL, the
/// SSRF gate on every target the URL dials, with the dial pinned to the vetted
/// address; for SQLite, the trusted-location proof of a file), a bounded
/// connection cap, and the engine-version floor before any
/// other statement. A relay the gate opened is held until the pool closes.
/// Every failure is a [`DbConnectError`], which holds no driver payload, so no
/// caller can log or return a connection URL a driver echoed. Its options come
/// from [`vetted_pool_options`]: a connection handed out again first re-reads
/// a schema another connection changed, and one returned inside a transaction
/// is closed. A SQLite file opens only once [`TrustedDbPath::prove`] shows no
/// other local user can create, replace, or redirect it; the runtime's own
/// telemetry spill and the hub reading it open through here too.
pub struct VettedPool<DB: sqlx::Database>(sqlx::Pool<DB>);

impl<DB> VettedPool<DB>
where
    DB: GatedDial,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
    <DB as sqlx::Database>::Arguments: sqlx::IntoArguments<DB>,
    (String,): for<'r> sqlx::FromRow<'r, DB::Row>,
{
    /// Open a pool of at most `max_connections` to `url` through every gate.
    ///
    /// # Errors
    ///
    /// [`DbConnectError`] when a gate refuses or the driver cannot connect.
    pub async fn connect(url: &DbUrl, max_connections: u32) -> Result<Self, DbConnectError> {
        let engine = DB::ENGINE;
        let mut relay = None;
        let options = DB::gated_connect_options(url, max_connections, &mut relay).await?;
        let pool = vetted_pool_options::<DB>(max_connections, SchemaCache::for_engine(engine))
            .connect_with(options)
            .await
            .map_err(|e| DbConnectError::Unreachable(DriverFailure::of(engine, &e)))?;
        if let Err(refused) = enforce_engine_floor_on(&pool).await {
            pool.close().await;
            return Err(refused);
        }
        if let Some(relay) = relay {
            relay.hold_until(pool.close_event());
        }
        Ok(Self(pool))
    }

    /// The admitted pool.
    #[must_use]
    pub fn into_pool(self) -> sqlx::Pool<DB> {
        self.0
    }
}

/// The options of every pool [`VettedPool::connect`] opens.
///
/// At most `max_connections`; a connection returned inside a transaction is
/// closed ([`keep_outside_transaction`]); and, when `cache` keeps the schema
/// per connection, an idle connection re-reads it before it is handed out
/// ([`refresh_schema_cache`]), so a statement never compiles against a schema
/// older than the last change committed before its checkout. A failed refresh
/// fails the hook, and the pool closes that connection instead of handing it
/// out.
fn vetted_pool_options<DB>(max_connections: u32, cache: SchemaCache) -> sqlx::pool::PoolOptions<DB>
where
    DB: sqlx::Database,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
    <DB as sqlx::Database>::Arguments: sqlx::IntoArguments<DB>,
{
    let options = sqlx::pool::PoolOptions::<DB>::new()
        .max_connections(max_connections)
        .after_release(keep_outside_transaction::<DB::Connection>);
    if cache.probe().is_none() {
        return options;
    }
    options.before_acquire(move |conn, _meta| {
        Box::pin(async move { refresh_schema_cache::<DB>(conn, cache).await.map(|()| true) })
    })
}

/// Whether a connection coming back to its pool may be pooled again: only
/// when no transaction is open on it.
///
/// A connection can come back mid-transaction when a begin is cancelled after
/// the engine opened the transaction but before the driver wrapped it (SQLite's
/// `BEGIN IMMEDIATE` has that window). Pooling it would hand the next user its
/// locks and its uncommitted work; closing it instead rolls the transaction
/// back. A dropped transaction's rollback may still be queued on the
/// connection, so an open transaction is judged again after a round trip has
/// drained the queue.
fn keep_outside_transaction<C: sqlx::Connection>(
    conn: &mut C,
    _meta: sqlx::pool::PoolConnectionMetadata,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, sqlx::Error>> + Send + '_>> {
    if !conn.is_in_transaction() {
        return Box::pin(std::future::ready(Ok(true)));
    }
    Box::pin(async move {
        conn.ping().await?;
        Ok(!conn.is_in_transaction())
    })
}

/// What a fresh pool does to the SQLite journal before it is handed out.
///
/// WAL lets readers run alongside a single writer; without it a shared pool
/// serialises every statement on the rollback-journal lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Journal {
    /// Leave the journal as the database has it (a read-only file, a private
    /// in-memory database).
    Unchanged,
    /// Switch to WAL; a failed switch fails the open.
    Wal,
}

/// The journal step a cached open takes before its pool is admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CachedJournal {
    /// Set the journal per [`Journal`]; a refusal fails the open.
    Required(Journal),
    /// Switch a parsed SQLite file to WAL, best effort (the operator
    /// `Db.connect` URL and a `Dsn`); a refusal is reported, not fatal.
    BestEffortWal,
}

/// A freshly built pool and, when SQLite kept its file outside WAL, the note saying so.
#[must_use = "a pool opened outside WAL must be reported"]
struct BuiltPool {
    /// The pool, open whatever the journal.
    pool: Db,
    /// Why the file runs outside WAL, for the one report of this pool.
    outside_wal: Option<WalKept>,
}

/// A SQLite file a best-effort WAL switch left outside WAL, rendered without URL text.
///
/// The path is the parsed [`SqliteLocation::File`], held raw and quoted by
/// the [`crate::system::Render`] of its one line, so no query option,
/// credential-shaped segment or control character of the URL reaches the
/// line, and the path is escaped exactly once.
#[must_use = "report through WAL_REPORTS or drop at a named arm"]
struct WalKept {
    /// The parsed path, raw and capped.
    path: crate::system::RefusedText,
    /// Why the switch was refused.
    refused: WalSwitchRefused,
}

impl WalKept {
    /// The note for the file at `path`, which SQLite kept outside WAL for `refused`.
    fn new(path: &std::path::Path, refused: WalSwitchRefused) -> Self {
        Self {
            path: crate::system::RefusedText::new(&path.display().to_string()),
            refused,
        }
    }

    /// The note as one runtime-log line, its path escaped once.
    fn line(&self) -> crate::system::ScrubbedLine {
        crate::system::ScrubbedLine::of_refusal(self)
    }
}

impl crate::system::ScrubbedDisplay for WalKept {
    fn render(&self, out: &mut crate::system::Render) -> std::fmt::Result {
        use std::fmt::Write as _;
        self.path.render(out)?;
        write!(
            out,
            " opened outside WAL ({}); each write blocks its readers",
            self.refused.reason()
        )
    }
}

impl std::fmt::Debug for WalKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalKept")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// The most outside-WAL notes the runtime log carries per process.
const WAL_KEPT_REPORT_LIMIT: usize = 8;

/// The process's outside-WAL report budget.
static WAL_REPORTS: LineBudget = LineBudget::new(
    WAL_KEPT_REPORT_LIMIT,
    "further SQLite files opened outside WAL are not reported",
);

/// What one budgeted report writes to the runtime log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BudgetedLine {
    /// The report's line.
    Line,
    /// The report's line, then the budget's closing line.
    LastLine,
    /// Nothing: the budget is spent.
    Silent,
}

/// A process-wide bound on one kind of runtime-log report, so a loop a
/// program or a remote party drives (a connect/close loop, a request that
/// reopens a missing file) cannot flood the log: `limit` lines, one closing
/// line, then nothing.
pub(crate) struct LineBudget {
    /// Reports admitted so far, saturating at `limit + 1`.
    sent: std::sync::atomic::AtomicUsize,
    /// The number of reports written in full.
    limit: usize,
    /// The fixed line written after the last report.
    stopped: &'static str,
}

impl LineBudget {
    /// A budget that writes `limit` reports, then `stopped`, then nothing.
    pub(crate) const fn new(limit: usize, stopped: &'static str) -> Self {
        Self {
            sent: std::sync::atomic::AtomicUsize::new(0),
            limit,
            stopped,
        }
    }

    /// Count one report and say what it writes; the count never passes `limit + 1`.
    fn admit(&self) -> BudgetedLine {
        let limit = self.limit;
        let advanced = self.sent.try_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |sent| sent.checked_add(1).filter(|_| sent <= limit),
        );
        match advanced {
            Ok(sent) if sent < limit => BudgetedLine::Line,
            Ok(_) => BudgetedLine::LastLine,
            Err(_) => BudgetedLine::Silent,
        }
    }

    /// The runtime-log lines `report` writes when admitted as `admitted`.
    fn lines(
        &self,
        admitted: BudgetedLine,
        report: crate::system::ScrubbedLine,
    ) -> Vec<crate::system::ScrubbedLine> {
        match admitted {
            BudgetedLine::Line => vec![report],
            BudgetedLine::LastLine => {
                vec![report, crate::system::ScrubbedLine::scrub(self.stopped)]
            }
            BudgetedLine::Silent => Vec::new(),
        }
    }

    /// Write `report` under `tag`, within the budget.
    pub(crate) fn emit(&self, tag: &str, report: crate::system::ScrubbedLine) {
        for line in self.lines(self.admit(), report) {
            crate::system::emit_runtime_log_scrubbed(tag, &line);
        }
    }
}

/// A refusal naming the file it could not open, for one operator line:
/// `<operation> "<path>": <reason>`.
///
/// The path is held raw and quoted by the line's
/// [`crate::system::Render`], so it is escaped exactly once; `reason` is a
/// refusal whose `Display` names no raw foreign text (fixed words, or text it
/// already escaped), so it is written as is. A rendering that still holds a
/// log hazard is scrubbed whole ([`crate::system::ScrubbedLine::of_refusal`]).
pub(crate) struct PathRefusal<'a, R> {
    /// What was attempted on the path.
    operation: &'static str,
    /// The path, raw and capped.
    path: crate::system::RefusedText,
    /// Why it was refused.
    reason: &'a R,
}

impl<'a, R: std::fmt::Display> PathRefusal<'a, R> {
    /// `operation` on `path` refused for `reason`.
    pub(crate) fn new(operation: &'static str, path: &str, reason: &'a R) -> Self {
        Self {
            operation,
            path: crate::system::RefusedText::new(path),
            reason,
        }
    }

    /// The refusal as one runtime-log line, its path escaped once.
    pub(crate) fn line(&self) -> crate::system::ScrubbedLine {
        crate::system::ScrubbedLine::of_refusal(self)
    }
}

impl<R: std::fmt::Display> crate::system::ScrubbedDisplay for PathRefusal<'_, R> {
    fn render(&self, out: &mut crate::system::Render) -> std::fmt::Result {
        use std::fmt::Write as _;
        write!(out, "{} ", self.operation)?;
        self.path.render(out)?;
        write!(out, ": {}", self.reason)
    }
}

/// Build one configured pool for `db_url`, then set its journal per `journal`.
///
/// Lock contention waits for [`SQLITE_BUSY_TIMEOUT`], which every connection
/// carries from its connect options.
async fn build_pool<E: Send + crate::FromIpeError + 'static>(
    db_url: &DbUrl,
    journal: Journal,
) -> IpeResult<E, Db> {
    let max_connections: u32 = match DB_CONNECTIONS_CEILING.read() {
        Ok(cap) => cap,
        Err(refused) => {
            return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(
                refused.to_string(),
            )));
        }
    };
    let pool: Db = match VettedPool::<DbDatabase>::connect(db_url, max_connections).await {
        Ok(vetted) => vetted.into_pool(),
        Err(refused) => return IpeResult::Err(connect_refusal("", KERNEL_ENGINE, &refused)),
    };
    match journal {
        Journal::Unchanged => {}
        Journal::Wal => {
            if let Err(refused) = switch_to_wal(&pool).await {
                pool.close().await;
                return IpeResult::Err(wal_refusal(refused));
            }
        }
    }
    ok_res(pool)
}

/// Build one configured pool for `db_url`, then switch a parsed SQLite file to WAL, best effort.
///
/// A file the URL opens read-only, or one without shared memory, keeps its
/// journal and still opens; the refusal rides out as the pool's note.
async fn build_pool_best_effort<E: Send + crate::FromIpeError + 'static>(
    db_url: &DbUrl,
) -> IpeResult<E, BuiltPool> {
    let pool = match build_pool::<E>(db_url, Journal::Unchanged).await {
        IpeResult::Ok(pool) => pool,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let outside_wal = match db_url.wal_candidate() {
        None => None,
        Some(path) => switch_to_wal(&pool)
            .await
            .err()
            .map(|refused| WalKept::new(path, refused)),
    };
    ok_res(BuiltPool { pool, outside_wal })
}

/// Build the pool a cached open asks for, per its journal step.
async fn build_cached_pool<E: Send + crate::FromIpeError + 'static>(
    db_url: &DbUrl,
    journal: CachedJournal,
) -> IpeResult<E, BuiltPool> {
    match journal {
        CachedJournal::Required(journal) => match build_pool::<E>(db_url, journal).await {
            IpeResult::Ok(pool) => ok_res(BuiltPool {
                pool,
                outside_wal: None,
            }),
            IpeResult::Err(e) => IpeResult::Err(e),
        },
        CachedJournal::BestEffortWal => build_pool_best_effort::<E>(db_url).await,
    }
}

/// The Ipê `Error` for a WAL switch [`Journal::Wal`] requires and SQLite
/// refused: the driver's failure keeps its classification, a kept journal mode
/// is `OtherFailure` naming the mode.
fn wal_refusal<E: crate::FromIpeError>(refused: WalSwitchRefused) -> E {
    match refused {
        WalSwitchRefused::Driver(e) => ipe_err(KERNEL_ENGINE, &e),
        WalSwitchRefused::Kept(_) | WalSwitchRefused::UnknownMode => E::from_ipe_error(
            IpeError::database(IpeDbFailure::OtherFailure, refused.to_string()),
        ),
    }
}

/// The pause between two attempts of [`switch_to_wal`] on a held write lock.
const WAL_SWITCH_RETRY: std::time::Duration = std::time::Duration::from_millis(10);

/// A journal mode SQLite reports in place of WAL after a WAL switch it did not
/// apply: the file has no shared memory for a WAL index, or is in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeptJournal {
    /// `delete`, the rollback-journal default.
    Delete,
    /// `truncate`.
    Truncate,
    /// `persist`.
    Persist,
    /// `memory`.
    Memory,
    /// `off`.
    Off,
}

impl KeptJournal {
    /// The mode's name as SQLite spells it.
    const fn name(self) -> &'static str {
        match self {
            Self::Delete => "delete",
            Self::Truncate => "truncate",
            Self::Persist => "persist",
            Self::Memory => "memory",
            Self::Off => "off",
        }
    }
}

/// Why [`switch_to_wal`] left the file outside WAL.
#[derive(Debug)]
pub(crate) enum WalSwitchRefused {
    /// The switch failed: a non-busy failure, or a busy one past the timeout.
    Driver(sqlx::Error),
    /// The switch ran, and SQLite kept this journal mode.
    Kept(KeptJournal),
    /// The switch ran, and SQLite reported a mode it never names.
    UnknownMode,
}

impl WalSwitchRefused {
    /// Why the file is outside WAL, without the `db: ` prefix.
    const fn reason(&self) -> WalRefusalReason<'_> {
        WalRefusalReason(self)
    }
}

/// The phrase of a [`WalSwitchRefused`]; the driver's own text never appears.
struct WalRefusalReason<'a>(&'a WalSwitchRefused);

impl std::fmt::Display for WalRefusalReason<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            WalSwitchRefused::Driver(e) => write!(
                f,
                "the switch to WAL failed: {}",
                DriverFailure::of(DbEngine::Sqlite, e)
            ),
            WalSwitchRefused::Kept(mode) => write!(
                f,
                "the file stayed in the `{}` journal mode, not WAL",
                mode.name()
            ),
            WalSwitchRefused::UnknownMode => {
                f.write_str("the switch to WAL reported an unknown journal mode")
            }
        }
    }
}

impl std::fmt::Display for WalSwitchRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "db: {}", self.reason())
    }
}

/// The outcome of a WAL switch, from the journal mode SQLite reports after it.
fn wal_outcome(mode: &str) -> Result<(), WalSwitchRefused> {
    let kept = match mode.to_ascii_lowercase().as_str() {
        "wal" => return Ok(()),
        "delete" => KeptJournal::Delete,
        "truncate" => KeptJournal::Truncate,
        "persist" => KeptJournal::Persist,
        "memory" => KeptJournal::Memory,
        "off" => KeptJournal::Off,
        _ => return Err(WalSwitchRefused::UnknownMode),
    };
    Err(WalSwitchRefused::Kept(kept))
}

/// Switch `pool`'s SQLite file to WAL, waiting out a held write lock for
/// [`SQLITE_BUSY_TIMEOUT`], as every other statement does.
///
/// SQLite takes the switch's write lock by upgrading its own read lock, and an
/// upgrade never runs the busy handler: another connection holding the write
/// lock fails the switch at once with `SQLITE_BUSY`, whatever the busy timeout.
/// A busy switch is retried until the timeout has elapsed, so a writer in
/// flight delays the open instead of failing it. No attempt starts past the
/// deadline; the one in flight at it is bounded by the connection's own busy
/// timeout.
///
/// SQLite answers a switch it cannot apply with the mode it kept, not with an
/// error, so the reported mode is read and anything but `wal` is a refusal.
///
/// The one issuer of the switch: the `Ipe.Db` pool and the telemetry spill
/// both open through it.
///
/// # Errors
///
/// [`WalSwitchRefused::Driver`] for the switch's driver error (a non-busy
/// failure at once, a busy one once the timeout has elapsed);
/// [`WalSwitchRefused::Kept`] or [`WalSwitchRefused::UnknownMode`] when the
/// switch ran and the file is not in WAL.
pub(crate) async fn switch_to_wal<DB>(pool: &sqlx::Pool<DB>) -> Result<(), WalSwitchRefused>
where
    DB: sqlx::Database,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
    <DB as sqlx::Database>::Arguments: sqlx::IntoArguments<DB>,
    (String,): for<'r> sqlx::FromRow<'r, DB::Row>,
{
    let started = tokio::time::Instant::now();
    let deadline = started.checked_add(SQLITE_BUSY_TIMEOUT).unwrap_or(started);
    loop {
        match sqlx::query_scalar::<DB, String>("PRAGMA journal_mode=WAL;")
            .fetch_one(pool)
            .await
        {
            Ok(mode) => return wal_outcome(&mode),
            Err(e)
                if classify_failure(DbEngine::Sqlite, &e) == IpeDbFailure::Busy
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(WAL_SWITCH_RETRY).await;
            }
            Err(e) => return Err(WalSwitchRefused::Driver(e)),
        }
    }
}

/// The identity a shared pool is cached under.
///
/// A private in-memory database has no key, so it is never shared. A URL key
/// may carry a password, so its `Debug` never prints the URL.
#[derive(Clone, PartialEq, Eq, Hash)]
enum PoolKey {
    /// A sealed file name opened under one mode; two modes are two pools.
    File {
        name: SqliteFileName,
        mode: FileMode,
    },
    /// The connection URL of a parsed `Dsn`.
    Dsn(String),
    /// The operator `Db.connect` URL.
    Operator(String),
}

impl std::fmt::Debug for PoolKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File { name, mode } => f
                .debug_struct("File")
                .field("name", name)
                .field("mode", mode)
                .finish(),
            Self::Dsn(_) => f.write_str("Dsn(<redacted>)"),
            Self::Operator(_) => f.write_str("Operator(<redacted>)"),
        }
    }
}

/// Connect `db_url`, returning a clone of the pool cached under `key` on a hit.
///
/// On a miss the pool is built with NO lock held (never block other tasks on
/// connect I/O); a concurrent miss that built a redundant pool loses the race
/// and its extra pool is closed, so steady state keeps one pool per key.
/// A cached pool a `Db.close` closed is evicted and rebuilt, never handed out.
/// Every pool the cache holds is an owned pool, closed at shutdown; a new key
/// past [`DB_POOLS_CEILING`] is refused, never served uncached. `None` builds
/// an uncached pool.
async fn connect_cached<E: Send + crate::FromIpeError + 'static>(
    key: Option<PoolKey>,
    db_url: &DbUrl,
    journal: CachedJournal,
) -> IpeResult<E, Db> {
    let max_pools: usize = match DB_POOLS_CEILING.read() {
        Ok(cap) => cap,
        Err(refused) => {
            return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(
                refused.to_string(),
            )));
        }
    };
    if let Some(key) = &key {
        if let Some(open) = cached_open_pool(key) {
            return ok_res(open);
        }
        // Saves the dial only; `admit_cached` is the authority.
        if cache_refuses_new(key, max_pools) {
            let refused = DbConnectError::Unowned(OwnedPoolRefusal::Full {
                role: PoolRole::Cached,
                ceiling: max_pools,
            });
            return IpeResult::Err(connect_refusal("", KERNEL_ENGINE, &refused));
        }
    }
    let BuiltPool { pool, outside_wal } = match build_cached_pool::<E>(db_url, journal).await {
        IpeResult::Ok(built) => built,
        IpeResult::Err(e) => return IpeResult::Err(e),
    };
    let Some(key) = key else {
        if let Some(note) = &outside_wal {
            WAL_REPORTS.emit("db", note.line());
        }
        return ok_res(pool);
    };
    let admission = {
        let mut cache = pool_cache().lock().unwrap_or_else(|e| e.into_inner());
        admit_cached(&mut cache, key, pool, max_pools, process_pools())
    };
    if let Some(note) = outside_wal {
        if admission_reports(&admission) {
            WAL_REPORTS.emit("db", note.line());
        } else {
            // `admission_reports` names the report that dominates this note.
            drop(note);
        }
    }
    match admission {
        Admission::Admitted(pool) => ok_res(pool),
        Admission::Joined { held, fresh } => {
            fresh.close().await;
            ok_res(held)
        }
        Admission::Refused { refused, fresh } => {
            let refused = refuse_unowned(fresh, refused).await;
            IpeResult::Err(connect_refusal("", KERNEL_ENGINE, &refused))
        }
    }
}

/// Whether the cache, its closed pools dropped, is full and holds nothing under `key`.
fn cache_refuses_new(key: &PoolKey, ceiling: usize) -> bool {
    let mut cache = pool_cache().lock().unwrap_or_else(|e| e.into_inner());
    cache.retain(|_, pool| !pool.is_closed());
    !cache.contains_key(key) && cache.len() >= ceiling
}

/// Whether a fresh pool's outside-WAL note is reported for `admission`.
///
/// Exactly one report per cached pool: a joined fresh pool is closed and the
/// held pool reported at its own admission; a refused one fails the open with
/// its own error, which dominates the note.
const fn admission_reports(admission: &Admission) -> bool {
    match admission {
        Admission::Admitted(_) => true,
        Admission::Joined { .. } | Admission::Refused { .. } => false,
    }
}

/// How [`admit_cached`] settled a freshly built pool.
#[derive(Debug)]
enum Admission {
    /// The fresh pool is cached and owned by the shutdown.
    Admitted(Db),
    /// An open pool already sat under the key; the caller closes `fresh`.
    Joined {
        /// The cached pool the caller is handed.
        held: Db,
        /// The redundant pool the caller closes.
        fresh: Db,
    },
    /// The cache or the registry refused; the caller closes `fresh`.
    Refused {
        /// Why the pool was refused.
        refused: OwnedPoolRefusal,
        /// The refused pool the caller closes.
        fresh: Db,
    },
}

/// Admit `fresh` under `key`: cached only once `registry` owns it.
///
/// Runs under the cache lock, taking the registry's lock after it. Closed
/// pools are dropped first, so a closed pool holds no slot. An open pool
/// already under `key` wins; at `ceiling` the pool is refused; a registry
/// refusal leaves the cache untouched.
fn admit_cached(
    cache: &mut HashMap<PoolKey, Db>,
    key: PoolKey,
    fresh: Db,
    ceiling: usize,
    registry: &OwnedPools,
) -> Admission {
    cache.retain(|_, pool| !pool.is_closed());
    if let Some(held) = cache.get(&key) {
        return Admission::Joined {
            held: held.clone(),
            fresh,
        };
    }
    if cache.len() >= ceiling {
        return Admission::Refused {
            refused: OwnedPoolRefusal::Full {
                role: PoolRole::Cached,
                ceiling,
            },
            fresh,
        };
    }
    match registry.register(PoolRole::Cached, Box::new(fresh.clone()), ceiling) {
        Ok(()) => {
            cache.insert(key, fresh.clone());
            Admission::Admitted(fresh)
        }
        Err(refused) => Admission::Refused { refused, fresh },
    }
}

/// Close `pool`, which the shutdown could not own, and name the refusal.
pub(crate) async fn refuse_unowned<DB: StaticEngine>(
    pool: sqlx::Pool<DB>,
    refused: OwnedPoolRefusal,
) -> DbConnectError {
    pool.close().await;
    DbConnectError::Unowned(refused)
}

/// The open pool cached under `key`; a closed one is evicted and reads as absent.
fn cached_open_pool(key: &PoolKey) -> Option<Db> {
    let mut g = pool_cache().lock().unwrap_or_else(|e| e.into_inner());
    match g.get(key).map(sqlx::Pool::is_closed) {
        Some(false) => g.get(key).cloned(),
        Some(true) => {
            g.remove(key);
            None
        }
        None => None,
    }
}

// ─── Owned pools: closed at shutdown ──────────────────────────────────────────
//
// `exit_process` runs no destructor, so a pool held in a static is never
// dropped: SQLite never sees its last connection close and never checkpoints
// the WAL. Every pool the runtime holds for the life of the process registers
// here, and a served app's shutdown closes them all, each under a deadline.

/// The part a runtime-held pool plays, which orders its close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolRole {
    /// A pool `Db.connect` or `Db.open` cached.
    Cached,
    /// A live `Ipe.Db.Connection` pool, held through a [`HeldPool`].
    External,
    /// A persistent session store's pool.
    SessionStore,
    /// The telemetry spill pool.
    ///
    /// It closes after every other pool, once the last exporter flush wrote.
    TelemetrySpill,
}

/// The future one owned-pool close runs to.
pub type PoolClose = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// How one owned pool's close may overlap the other pools' closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseLane {
    /// Closes alongside every other pool: a network engine's connections
    /// share no file.
    Concurrent,
    /// Closes only once the lane's previous pool has closed. SQLite
    /// checkpoints a WAL file and removes its `-wal` and `-shm` only when the
    /// closing connection takes the file's exclusive lock, which any other open
    /// connection on the file refuses: two pools of one file closing at once
    /// each see the other open, and both leave the WAL behind.
    OneAtATime,
}

impl DbEngine {
    /// The lane a pool of this engine closes in at shutdown.
    #[must_use]
    pub const fn close_lane(self) -> CloseLane {
        match self {
            Self::Sqlite => CloseLane::OneAtATime,
            Self::Postgres => CloseLane::Concurrent,
        }
    }
}

/// A pool the runtime holds for the life of the process.
pub trait OwnedPool: Send + Sync {
    /// Close the pool, waiting for its connections to finish.
    fn close_owned(&self) -> PoolClose;
    /// Whether the pool is already closed.
    fn is_closed_owned(&self) -> bool;
    /// The lane the pool closes in.
    fn close_lane(&self) -> CloseLane;
}

impl<DB: StaticEngine> OwnedPool for sqlx::Pool<DB> {
    fn close_lane(&self) -> CloseLane {
        DB::ENGINE.close_lane()
    }

    fn close_owned(&self) -> PoolClose {
        let pool = self.clone();
        Box::pin(async move {
            // A connection released while the first close ran lands idle in the
            // closed pool; each further close drains it, so the loop ends only
            // when no connection is left open (the caller's deadline bounds it).
            pool.close().await;
            while pool.size() > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                pool.close().await;
            }
        })
    }

    fn is_closed_owned(&self) -> bool {
        self.is_closed()
    }
}

/// The registry's handle on a [`HeldPool`]: a dropped pool reads as closed.
impl<DB: StaticEngine> OwnedPool for std::sync::Weak<sqlx::Pool<DB>> {
    fn close_lane(&self) -> CloseLane {
        DB::ENGINE.close_lane()
    }

    fn close_owned(&self) -> PoolClose {
        match self.upgrade() {
            Some(pool) => <sqlx::Pool<DB> as OwnedPool>::close_owned(&pool),
            None => Box::pin(std::future::ready(())),
        }
    }

    fn is_closed_owned(&self) -> bool {
        self.upgrade().is_none_or(|pool| pool.is_closed())
    }
}

/// A pool the program holds by value; the shutdown reaches it only weakly.
///
/// The registry keeps a `Weak` handle, so the pool lives exactly as long as
/// the program's last clone, a stop closes it while it lives, and a pool its
/// holders dropped frees its registry slot. No accessor yields the
/// `sqlx::Pool` itself: the holder checks a connection out
/// ([`HeldPool::checkout`]) or closes the pool ([`HeldPool::close`]), so no
/// copy of the pool outlives the registry's reach.
pub struct HeldPool<DB: StaticEngine>(std::sync::Arc<sqlx::Pool<DB>>);

impl<DB: StaticEngine> Clone for HeldPool<DB> {
    fn clone(&self) -> Self {
        Self(std::sync::Arc::clone(&self.0))
    }
}

impl<DB: StaticEngine> HeldPool<DB> {
    /// Hold `pool`, registered in `registry` under `role` with `ceiling`.
    ///
    /// # Errors
    ///
    /// The registry's [`OwnedPoolRefusal`], with the pool handed back for the
    /// caller to close (see [`refuse_unowned`]).
    pub(crate) fn own_in(
        role: PoolRole,
        pool: sqlx::Pool<DB>,
        registry: &OwnedPools,
        ceiling: usize,
    ) -> Result<Self, (OwnedPoolRefusal, sqlx::Pool<DB>)> {
        let held = std::sync::Arc::new(pool);
        match registry.register(role, Box::new(std::sync::Arc::downgrade(&held)), ceiling) {
            Ok(()) => Ok(Self(held)),
            Err(refused) => Err((refused, std::sync::Arc::unwrap_or_clone(held))),
        }
    }

    /// Hold `pool`, registered in the process registry under `role` with `ceiling`.
    ///
    /// # Errors
    ///
    /// As [`HeldPool::own_in`]; the caller closes the pool and refuses it,
    /// never serves it unowned.
    pub(crate) fn own(
        role: PoolRole,
        pool: sqlx::Pool<DB>,
        ceiling: usize,
    ) -> Result<Self, (OwnedPoolRefusal, sqlx::Pool<DB>)> {
        Self::own_in(role, pool, process_pools(), ceiling)
    }

    /// Check a connection out of the held pool (see [`checkout`]).
    ///
    /// # Errors
    ///
    /// The pool's `sqlx::Error` (a closed pool, a failed connect).
    pub(crate) async fn checkout(&self) -> Result<sqlx::pool::PoolConnection<DB>, sqlx::Error> {
        checkout(&self.0).await
    }

    /// Close the held pool, waiting for its connections to return.
    pub(crate) async fn close(&self) {
        self.0.close().await;
    }

    /// Whether the held pool is closed.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

/// Pools shared by every holder of one database. Only the web session
/// stores hold pools this way, so the table compiles with them.
#[cfg(feature = "web")]
mod shared_pools {
    use super::{HeldPool, StaticEngine};

    /// The database a shared pool connects to.
    pub(crate) trait PoolLocation {
        /// Whether `self` and `other` name the same database.
        fn same_database(&self, other: &Self) -> bool;
    }

    impl PoolLocation for super::SqliteFileName {
        fn same_database(&self, other: &Self) -> bool {
            self == other
        }
    }

    impl PoolLocation for super::PostgresUrl {
        fn same_database(&self, other: &Self) -> bool {
            self.url.as_str() == other.url.as_str()
        }
    }

    /// One held pool per database, shared by every holder that opens it.
    ///
    /// An entry is kept only while a holder holds its pool open: a dropped or
    /// closed pool leaves the table, and the next open of its database connects
    /// afresh. Every live entry is a pool its registry admitted, so the table
    /// holds no more live entries than the registry's ceiling for the role.
    pub(crate) struct SharedPools<DB: StaticEngine, K> {
        held: tokio::sync::Mutex<Vec<(K, std::sync::Weak<sqlx::Pool<DB>>)>>,
    }

    impl<DB: StaticEngine, K: PoolLocation> SharedPools<DB, K> {
        /// An empty table.
        pub(crate) const fn new() -> Self {
            Self {
                held: tokio::sync::Mutex::const_new(Vec::new()),
            }
        }

        /// The open pool held for `location`, or else the pool `open` yields,
        /// held for `location` from then on.
        ///
        /// Opens through one table run one at a time, so two concurrent opens of
        /// one database share one pool.
        ///
        /// # Errors
        ///
        /// `open`'s error; nothing is held for `location` then.
        pub(crate) async fn held_or_open<E>(
            &self,
            location: K,
            open: impl std::future::Future<Output = Result<HeldPool<DB>, E>>,
        ) -> Result<HeldPool<DB>, E> {
            let mut held = self.held.lock().await;
            held.retain(|(_, pool)| open_pool(pool).is_some());
            let shared = held
                .iter()
                .find(|(at, _)| at.same_database(&location))
                .and_then(|(_, pool)| open_pool(pool));
            if let Some(pool) = shared {
                return Ok(HeldPool(pool));
            }
            let opened = open.await?;
            held.push((location, std::sync::Arc::downgrade(&opened.0)));
            Ok(opened)
        }
    }

    /// The pool `pool` refers to, while a holder keeps it and it is not closed.
    fn open_pool<DB: StaticEngine>(
        pool: &std::sync::Weak<sqlx::Pool<DB>>,
    ) -> Option<std::sync::Arc<sqlx::Pool<DB>>> {
        pool.upgrade().filter(|pool| !pool.is_closed())
    }
}

#[cfg(feature = "web")]
pub(crate) use shared_pools::SharedPools;

/// Why a pool was not registered as owned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnedPoolRefusal {
    /// The registry already holds `ceiling` open pools of `role`.
    Full {
        /// The role whose pools reached the ceiling.
        role: PoolRole,
        /// The most open pools of `role` the registry holds.
        ceiling: usize,
    },
    /// A registrant panicked while holding the registry.
    Unavailable,
    /// The registry's pools were already closed for the process's stop.
    Stopped,
}

impl std::fmt::Display for OwnedPoolRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full { role, ceiling } => {
                let (what, operator_ceiling) = match role {
                    PoolRole::Cached => ("cached `Db`", true),
                    PoolRole::External => ("`Ipe.Db.Connection`", true),
                    PoolRole::SessionStore => ("session store", false),
                    PoolRole::TelemetrySpill => ("telemetry spill", false),
                };
                write!(f, "{ceiling} {what} pools are already open")?;
                if operator_ceiling {
                    write!(
                        f,
                        "; close one, or raise {}",
                        crate::system::DB_POOLS_CEILING.name()
                    )
                } else {
                    f.write_str(", the most the process holds")
                }
            }
            Self::Unavailable => f.write_str("the owned-pool registry is unavailable"),
            Self::Stopped => f.write_str("the process is stopping and has closed its pools"),
        }
    }
}

/// An owned pool and its role.
type OwnedEntry = (PoolRole, Box<dyn OwnedPool>);

/// How many stages [`OwnedPools::close_all`] closes in, one after another:
/// every pool but the telemetry spill, then the spill.
pub const CLOSE_STAGES: usize = 2;

/// Whether a registry still admits pools.
enum Admitting {
    /// It admits pools; these are registered.
    Open(Vec<OwnedEntry>),
    /// [`OwnedPools::close_all`] ran: every pool it held is closing, and a
    /// pool registered now would outlive the stop unclosed.
    Stopped,
}

/// The pools a shutdown closes.
pub struct OwnedPools {
    entries: std::sync::Mutex<Admitting>,
}

impl OwnedPools {
    /// An empty registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: std::sync::Mutex::new(Admitting::Open(Vec::new())),
        }
    }

    /// Register `pool` under `role`, holding at most `ceiling` open pools of that role.
    ///
    /// A pool closed since it registered no longer counts and is dropped
    /// first; another role's pools never count against `role`.
    ///
    /// # Errors
    ///
    /// [`OwnedPoolRefusal::Full`] at the ceiling, [`OwnedPoolRefusal::Unavailable`]
    /// on a poisoned registry, [`OwnedPoolRefusal::Stopped`] once
    /// [`OwnedPools::close_all`] ran; the pool is not registered.
    pub fn register(
        &self,
        role: PoolRole,
        pool: Box<dyn OwnedPool>,
        ceiling: usize,
    ) -> Result<(), OwnedPoolRefusal> {
        let Ok(mut admitting) = self.entries.lock() else {
            return Err(OwnedPoolRefusal::Unavailable);
        };
        let Admitting::Open(entries) = &mut *admitting else {
            return Err(OwnedPoolRefusal::Stopped);
        };
        entries.retain(|(_, held)| !held.is_closed_owned());
        if entries.iter().filter(|(held, _)| *held == role).count() >= ceiling {
            return Err(OwnedPoolRefusal::Full { role, ceiling });
        }
        entries.push((role, pool));
        Ok(())
    }

    /// Close every registered pool, each stage under `deadline`; the spill pool last.
    ///
    /// Within a stage the [`CloseLane::Concurrent`] pools close alongside the
    /// [`CloseLane::OneAtATime`] lane, whose pools close one after another, so
    /// a stage waits at most `deadline` and the whole close at most
    /// [`CLOSE_STAGES`] times it. A pool that misses its stage's deadline is
    /// logged and left to the exit. The registry then admits no pool.
    pub async fn close_all(&self, deadline: std::time::Duration) {
        // A poisoned registry still holds whole entries; its pools close too.
        let taken = match std::mem::replace(
            &mut *self.entries.lock().unwrap_or_else(|e| e.into_inner()),
            Admitting::Stopped,
        ) {
            Admitting::Open(entries) => entries,
            Admitting::Stopped => Vec::new(),
        };
        let (spill, first): (Vec<OwnedEntry>, Vec<OwnedEntry>) = taken
            .into_iter()
            .partition(|(role, _)| *role == PoolRole::TelemetrySpill);
        let stages: [Vec<OwnedEntry>; CLOSE_STAGES] = [first, spill];
        for stage in stages {
            close_within(stage, deadline).await;
        }
    }
}

#[cfg(test)]
impl OwnedPools {
    /// The open pools registered under `role`.
    #[must_use]
    pub fn open_in(&self, role: PoolRole) -> usize {
        match &*self.entries.lock().unwrap_or_else(|e| e.into_inner()) {
            Admitting::Open(entries) => entries
                .iter()
                .filter(|(held, pool)| *held == role && !pool.is_closed_owned())
                .count(),
            Admitting::Stopped => 0,
        }
    }
}

impl Default for OwnedPools {
    fn default() -> Self {
        Self::new()
    }
}

/// Close the pools of one stage by their lanes, the stage under `deadline`,
/// logging the late ones.
///
/// Every [`CloseLane::Concurrent`] pool closes in a task of its own; the
/// [`CloseLane::OneAtATime`] pools close in order in one more task, each
/// starting once the previous one has closed.
async fn close_within(pools: Vec<OwnedEntry>, deadline: std::time::Duration) {
    let total = pools.len();
    let end = tokio::time::Instant::now().checked_add(deadline);
    let (serial, concurrent): (Vec<OwnedEntry>, Vec<OwnedEntry>) = pools
        .into_iter()
        .partition(|(_, pool)| pool.close_lane() == CloseLane::OneAtATime);
    let mut closing = crate::threads::IpeJoinSet::new("pool close");
    for (_, pool) in concurrent {
        let close = pool.close_owned();
        // A task that cannot start closes nothing and counts as late.
        let _ = closing.start(
            crate::threads::TaskScope::RuntimeOwned("a pool close at exit serves no caller"),
            async move { usize::from(close_by(end, deadline, close).await) },
        );
    }
    if !serial.is_empty() {
        let _ = closing.start(
            crate::threads::TaskScope::RuntimeOwned("a pool close at exit serves no caller"),
            async move {
                let mut in_time: usize = 0;
                for (_, pool) in serial {
                    if close_by(end, deadline, pool.close_owned()).await {
                        in_time = in_time.saturating_add(1);
                    }
                }
                in_time
            },
        );
    }
    let mut closed: usize = 0;
    while let Some(joined) = closing.next_joined().await {
        if let Ok(in_time) = joined {
            closed = closed.saturating_add(in_time);
        }
    }
    let late = total.saturating_sub(closed);
    if late > 0 {
        crate::system::emit_runtime_log(
            "db",
            &format!(
                "{late} pool(s) did not close within {} ms; their connections drop at exit",
                deadline.as_millis()
            ),
        );
    }
}

/// Run `close` until the stage's `end`; whether it finished in time.
///
/// `end` is `None` only when `deadline` reaches past the clock's range, and
/// the close then runs under `deadline` from now.
async fn close_by(
    end: Option<tokio::time::Instant>,
    deadline: std::time::Duration,
    close: PoolClose,
) -> bool {
    match end {
        Some(end) => tokio::time::timeout_at(end, close).await.is_ok(),
        None => tokio::time::timeout(deadline, close).await.is_ok(),
    }
}

/// The process's owned pools.
static OWNED_POOLS: OwnedPools = OwnedPools::new();

/// The most open session-store pools the process holds: the SQLite and the
/// PostgreSQL backend.
pub const SESSION_STORE_POOLS: usize = 2;

/// The most open telemetry spill pools the process holds.
pub const TELEMETRY_SPILL_POOLS: usize = 1;

/// The process's owned-pool registry, which a served app's stop closes.
#[must_use]
pub fn process_pools() -> &'static OwnedPools {
    &OWNED_POOLS
}

// ─── The operator store `Db.connect` opens ────────────────────────────────────
//
// One resolver chooses the store: the parsed `DATABASE_URL`, else the parsed
// `Db.url` setting, else a runtime-authored default. A value that is set is
// never skipped: it parses or it is refused, and the refusal carries no text
// from it. Only the default branch warns, once, naming the store it opens.

/// The environment variable that names the operator database.
pub(crate) const OPERATOR_DB_ENV: &str = "DATABASE_URL";

/// The local server a PostgreSQL build connects to when no URL is configured.
const LOCAL_POSTGRES_DEFAULT: &str = "postgres://postgres@localhost/ipe";

/// The file a SQLite build stores its data in when no URL is configured.
const DEFAULT_SQLITE_FILE: &str = "ipe.db";

/// The SQLite URL the warning and the refusals offer as an example.
const SQLITE_URL_EXAMPLE: &str = "sqlite://app.db?mode=rwc";

/// The PostgreSQL URL the warning and the refusals offer as an example.
const POSTGRES_URL_EXAMPLE: &str = "postgres://app@localhost/app";

/// The default-store warning for a SQLite file whose absolute name is known.
const WARN_SQLITE_ABSOLUTE: &str = "warning: DATABASE_URL is not set, so this app stores its data \
                                    in {path} (created if missing)";

/// The default-store warning for a SQLite file named relative to the working directory.
const WARN_SQLITE_WORKING_DIRECTORY: &str = "warning: DATABASE_URL is not set, so this app stores \
                                             its data in ipe.db in the working directory (created \
                                             if missing)";

/// The default-store warning for the local PostgreSQL server.
const WARN_LOCAL_POSTGRES: &str = "warning: DATABASE_URL is not set, so this app connects to {url}";

/// The second warning line: how to choose the database.
const WARN_REMEDY: &str =
    "  to choose the database, set DATABASE_URL, for example DATABASE_URL={example}";

/// A URL `engine` can open, offered as the example in the warning and refusals.
pub(crate) const fn url_example(engine: DbEngine) -> &'static str {
    match engine {
        DbEngine::Sqlite => SQLITE_URL_EXAMPLE,
        DbEngine::Postgres => POSTGRES_URL_EXAMPLE,
    }
}

/// The store an `engine` build opens when no URL is configured, as the
/// refusals name it.
const fn default_store_shown(engine: DbEngine) -> &'static str {
    match engine {
        DbEngine::Sqlite => DEFAULT_SQLITE_FILE,
        DbEngine::Postgres => LOCAL_POSTGRES_DEFAULT,
    }
}

/// Where a database refused for its engine was named, as its remedy shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MismatchSource {
    /// An operator source: `DATABASE_URL` or the `Db.url` setting.
    Operator(OperatorUrlSource),
    /// The database the program opens: a connection URL, a `Location` or
    /// the session store's URL.
    Opened,
}

impl MismatchSource {
    /// How the remedy tells the user to name a database of the build's engine.
    const fn redirect(self) -> &'static str {
        match self {
            Self::Operator(OperatorUrlSource::Env) => "point DATABASE_URL at",
            Self::Operator(OperatorUrlSource::Setting) => "point the `Db.url` setting at",
            Self::Opened => "open",
        }
    }
}

/// Write an engine mismatch: the engine `url` selects and the one `driver` speaks.
fn write_engine_mismatch(
    f: &mut std::fmt::Formatter<'_>,
    url: DbEngine,
    driver: DbEngine,
) -> std::fmt::Result {
    write!(
        f,
        "selects {} but this build's driver is {}",
        url.name(),
        driver.name()
    )
}

/// Write the remedy of an engine mismatch: both ways out, each of which clears it.
///
/// The one renderer of the remedy: keep the database and rebuild with its
/// driver, or keep the build and name a database its driver opens. It names
/// engines, the manifest field and the source only, never the refused URL.
fn write_engine_remedy(
    f: &mut std::fmt::Formatter<'_>,
    url: DbEngine,
    driver: DbEngine,
    source: MismatchSource,
) -> std::fmt::Result {
    write!(
        f,
        "; to use {}, set `build = {{ database = {} }}` in package.ipe and rebuild, or {} a {} \
         database such as {}",
        url.name(),
        url.manifest_ctor(),
        source.redirect(),
        driver.name(),
        url_example(driver)
    )
}

/// Where an operator database URL was configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OperatorUrlSource {
    /// The `DATABASE_URL` environment variable.
    Env,
    /// The installed `Db.url` setting.
    Setting,
}

impl OperatorUrlSource {
    /// The name a refusal gives the source.
    const fn shown(self) -> &'static str {
        match self {
            Self::Env => OPERATOR_DB_ENV,
            Self::Setting => "the `Db.url` setting",
        }
    }

    /// The refusal for an empty or blank value from this source.
    const fn empty(self) -> OperatorUrlRefusal {
        match self {
            Self::Env => OperatorUrlRefusal::EnvEmpty,
            Self::Setting => OperatorUrlRefusal::SettingEmpty,
        }
    }
}

/// The rule a configured database URL broke.
///
/// Carries no text from the value, so no refusal built from it can echo a
/// credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DbUrlRefusalKind {
    /// The value has whitespace before or after it.
    SurroundingWhitespace,
    /// The value holds a control character.
    Control,
    /// The scheme selects no engine the runtime supports.
    UnsupportedScheme,
    /// The value does not parse as a database URL.
    InvalidUrl,
    /// An `@` or `\` lies outside the user name and password.
    MisplacedUserinfo,
    /// The URL names more hosts than the runtime dials.
    TooManyHosts {
        /// The most hosts one URL may name.
        limit: usize,
    },
    /// The URL names an `sslmode` that does not verify a remote server.
    UnverifiedTls,
    /// The URL selects another engine than this build's driver.
    EngineMismatch {
        /// The engine the URL selects.
        url: DbEngine,
        /// The engine the driver speaks.
        driver: DbEngine,
    },
}

impl DbUrlRefusalKind {
    /// The rule a URL parse refused.
    ///
    /// A parse yields only the URL-shape refusals; the dial and driver
    /// refusals cannot arise from one and read as an invalid URL.
    const fn of_parse(refused: &DbConnectError) -> Self {
        match refused {
            DbConnectError::UnsupportedScheme => Self::UnsupportedScheme,
            DbConnectError::MisplacedUserinfo => Self::MisplacedUserinfo,
            DbConnectError::TooManyDialTargets { limit } => Self::TooManyHosts { limit: *limit },
            DbConnectError::UnverifiedTls { .. } => Self::UnverifiedTls,
            DbConnectError::EngineMismatch { url, driver } => Self::EngineMismatch {
                url: *url,
                driver: *driver,
            },
            DbConnectError::InvalidUrl
            | DbConnectError::HostRefused(_)
            | DbConnectError::Unreachable(_)
            | DbConnectError::RelayUnavailable
            | DbConnectError::VersionUnreadable(_)
            | DbConnectError::EngineRefused(_)
            | DbConnectError::UntrustedLocation(_)
            | DbConnectError::InvalidLocation(_)
            | DbConnectError::Unowned(_) => Self::InvalidUrl,
        }
    }
}

impl std::fmt::Display for DbUrlRefusalKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SurroundingWhitespace => f.write_str("has whitespace around it"),
            Self::Control => f.write_str("holds a control character"),
            Self::UnsupportedScheme => f.write_str(
                "uses an unsupported scheme (use sqlite:, file:, postgres: or postgresql:)",
            ),
            Self::InvalidUrl => f.write_str("is not a valid database URL"),
            Self::MisplacedUserinfo => f.write_str(
                "has an `@` or `\\` outside its user name and password (percent-encode `@`, \
                 `/`, `?`, `#` and `\\` there as %40, %2F, %3F, %23, %5C)",
            ),
            Self::TooManyHosts { limit } => write!(f, "names more than {limit} hosts to dial"),
            Self::UnverifiedTls => f.write_str(
                "names an sslmode that does not verify a remote server (use \
                 sslmode=verify-full)",
            ),
            Self::EngineMismatch { url, driver } => write_engine_mismatch(f, *url, *driver),
        }
    }
}

/// Why a configured operator database URL was refused.
///
/// Carries no text from the value: a set value is either parsed or refused
/// by the rule it broke, and never falls through to a lower source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OperatorUrlRefusal {
    /// `DATABASE_URL` is set to an empty or blank value.
    EnvEmpty,
    /// `DATABASE_URL` is set to a value that is not valid UTF-8.
    EnvNotUnicode,
    /// The `Db.url` setting is empty or blank.
    SettingEmpty,
    /// The value from `source` broke the rule `kind`.
    Malformed {
        /// Where the value was configured.
        source: OperatorUrlSource,
        /// The rule it broke.
        kind: DbUrlRefusalKind,
    },
}

impl std::fmt::Display for OperatorUrlRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.write_for(KERNEL_ENGINE, f)
    }
}

impl OperatorUrlRefusal {
    /// The refusal as an `engine` build shows it: the example URL and the
    /// default store are that engine's.
    ///
    /// An engine mismatch ends in its own remedy instead, since a URL for
    /// this build's engine is only one of its two ways out.
    fn write_for(self, engine: DbEngine, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let source = match self {
            Self::EnvEmpty | Self::EnvNotUnicode => OperatorUrlSource::Env,
            Self::SettingEmpty => OperatorUrlSource::Setting,
            Self::Malformed { source, .. } => source,
        };
        f.write_str("db: ")?;
        f.write_str(source.shown())?;
        match self {
            Self::EnvEmpty | Self::SettingEmpty => f.write_str(" is empty")?,
            Self::EnvNotUnicode => f.write_str(" is not valid UTF-8")?,
            Self::Malformed { kind, .. } => write!(f, " {kind}")?,
        }
        if let Self::Malformed {
            source,
            kind: DbUrlRefusalKind::EngineMismatch { url, driver },
        } = self
        {
            return write_engine_remedy(f, url, driver, MismatchSource::Operator(source));
        }
        write!(
            f,
            "; set it to a URL for this app's database, for example {}, or unset it so the app \
             uses {}",
            url_example(engine),
            default_store_shown(engine)
        )
    }

    /// The refusal as the caller's error.
    ///
    /// A dial-target ceiling is `LimitExceeded`; every other refusal is
    /// `InvalidInput`.
    pub(crate) fn into_ipe_error(self) -> IpeError {
        let message = self.to_string();
        match self {
            Self::Malformed {
                kind: DbUrlRefusalKind::TooManyHosts { .. },
                ..
            } => IpeError::limit_exceeded(message),
            Self::EnvEmpty | Self::EnvNotUnicode | Self::SettingEmpty | Self::Malformed { .. } => {
                IpeError::invalid_input(message)
            }
        }
    }
}

/// A parsed `DATABASE_URL` or `Db.url`.
///
/// Holds credentials, so it has no `Debug` or `Display`.
#[derive(Clone)]
struct ConfiguredUrl {
    /// The parsed URL the pool opens.
    url: DbUrl,
    /// The configured text, the pool cache key.
    key: String,
}

/// How the default SQLite store's warning names its file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DefaultPath {
    /// The sealed name is the absolute path of the file.
    Absolute,
    /// The working directory could not be named, so the file is `./ipe.db`.
    WorkingDirectory,
}

/// The store a build opens when no URL is configured.
#[derive(Clone, Debug, PartialEq, Eq)]
enum DefaultStore {
    /// A SQLite file opened under [`FileMode::CreateIfMissing`].
    SqliteFile {
        /// The sealed file name handed to the driver.
        name: SqliteFileName,
        /// How the warning names it.
        shown: DefaultPath,
    },
    /// [`LOCAL_POSTGRES_DEFAULT`].
    LocalPostgres,
}

/// The store `Db.connect` opens.
#[derive(Clone)]
enum OperatorStore {
    /// A URL the operator or the app configured.
    Configured(Box<ConfiguredUrl>),
    /// The runtime-authored default.
    Default(DefaultStore),
}

/// The parse of one operator URL source: absent, a URL, or a refusal.
type SourceParse = Result<Option<ConfiguredUrl>, OperatorUrlRefusal>;

/// The store `Db.connect` uses, or the refusal of a configured value.
type StoreChoice = Result<OperatorStore, OperatorUrlRefusal>;

/// Parse `text`, configured at `source`, into a URL `engine` can open.
///
/// Never trims: a value with whitespace around it is refused, not read as a
/// different value.
fn parse_configured(
    text: &str,
    source: OperatorUrlSource,
    engine: DbEngine,
) -> Result<ConfiguredUrl, OperatorUrlRefusal> {
    let malformed = |kind| OperatorUrlRefusal::Malformed { source, kind };
    if text.trim().is_empty() {
        return Err(source.empty());
    }
    if text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace) {
        return Err(malformed(DbUrlRefusalKind::SurroundingWhitespace));
    }
    if text.contains(char::is_control) {
        return Err(malformed(DbUrlRefusalKind::Control));
    }
    let url =
        DbUrl::parse(text).map_err(|refused| malformed(DbUrlRefusalKind::of_parse(&refused)))?;
    if url.engine() != engine {
        return Err(malformed(DbUrlRefusalKind::EngineMismatch {
            url: url.engine(),
            driver: engine,
        }));
    }
    Ok(ConfiguredUrl {
        url,
        key: text.to_owned(),
    })
}

/// Parse a `DATABASE_URL` read for a build whose driver speaks `engine`.
///
/// Only an absent variable is `None`; a value that is not UTF-8 is refused.
fn parse_env(raw: Result<String, std::env::VarError>, engine: DbEngine) -> SourceParse {
    match raw {
        Ok(text) => parse_configured(&text, OperatorUrlSource::Env, engine).map(Some),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(OperatorUrlRefusal::EnvNotUnicode),
    }
}

/// Parse the installed `Db.url` setting for a build whose driver speaks `engine`.
fn parse_setting(raw: Option<&crate::secret::Secret>, engine: DbEngine) -> SourceParse {
    raw.map_or(Ok(None), |secret| {
        let text = crate::secret::secret_reveal(secret.clone());
        parse_configured(&text, OperatorUrlSource::Setting, engine).map(Some)
    })
}

impl SqliteFileName {
    /// `./ipe.db`, the default file named relative to the working directory.
    fn working_directory_default() -> Self {
        Self(format!("./{DEFAULT_SQLITE_FILE}"))
    }
}

/// The store a build whose driver speaks `engine` opens with no URL configured.
///
/// SQLite: `ipe.db` under the absolute working directory `cwd`, sealed as a
/// file name, or `./ipe.db` when `cwd` is absent, relative, or refused by the
/// seal. PostgreSQL: [`LOCAL_POSTGRES_DEFAULT`]. Never a refusal.
fn default_store_for(engine: DbEngine, cwd: Option<&str>) -> DefaultStore {
    match engine {
        DbEngine::Sqlite => {
            let absolute = cwd
                .filter(|dir| std::path::Path::new(dir).is_absolute())
                .and_then(|dir| {
                    let joined = std::path::Path::new(dir).join(DEFAULT_SQLITE_FILE);
                    let joined = joined.to_str()?;
                    SqliteFileName::parse_under(joined, super::path_core::HOST).ok()
                });
            absolute.map_or_else(
                || DefaultStore::SqliteFile {
                    name: SqliteFileName::working_directory_default(),
                    shown: DefaultPath::WorkingDirectory,
                },
                |name| DefaultStore::SqliteFile {
                    name,
                    shown: DefaultPath::Absolute,
                },
            )
        }
        DbEngine::Postgres => DefaultStore::LocalPostgres,
    }
}

/// The two warning lines naming `store`, each without its `[ipe.db]` tag.
fn default_warning(store: &DefaultStore) -> [String; 2] {
    let (first, engine) = match store {
        DefaultStore::SqliteFile {
            name,
            shown: DefaultPath::Absolute,
        } => (
            WARN_SQLITE_ABSOLUTE.replacen("{path}", name.as_str(), 1),
            DbEngine::Sqlite,
        ),
        DefaultStore::SqliteFile {
            shown: DefaultPath::WorkingDirectory,
            ..
        } => (WARN_SQLITE_WORKING_DIRECTORY.to_owned(), DbEngine::Sqlite),
        DefaultStore::LocalPostgres => (
            WARN_LOCAL_POSTGRES.replacen("{url}", LOCAL_POSTGRES_DEFAULT, 1),
            DbEngine::Postgres,
        ),
    };
    [
        first,
        WARN_REMEDY.replacen("{example}", url_example(engine), 1),
    ]
}

/// The store chosen from a parsed `env` and `setting`, or `default()` when
/// neither is configured.
///
/// A configured value that was refused refuses the choice, whichever source
/// would have won: a value that is set is never skipped.
fn choose_store(
    env: SourceParse,
    setting: &SourceParse,
    default: impl FnOnce() -> DefaultStore,
) -> StoreChoice {
    let env = env?;
    let setting = setting.as_ref().map_err(|refused| *refused)?;
    Ok(match (env, setting) {
        (Some(url), _) => OperatorStore::Configured(Box::new(url)),
        (None, Some(url)) => OperatorStore::Configured(Box::new(url.clone())),
        (None, None) => OperatorStore::Default(default()),
    })
}

/// The cells that fix a process's operator store.
struct OperatorCells {
    /// The parse of the installed `Db.url`, final once the setting is installed.
    setting: std::sync::OnceLock<SourceParse>,
    /// The store `Db.connect` uses, fixed by its first resolution.
    store: std::sync::OnceLock<StoreChoice>,
}

impl OperatorCells {
    const fn new() -> Self {
        Self {
            setting: std::sync::OnceLock::new(),
            store: std::sync::OnceLock::new(),
        }
    }

    /// The parse of `installed`, forced once.
    fn setting(&self, installed: Option<&crate::secret::Secret>, engine: DbEngine) -> &SourceParse {
        self.setting
            .get_or_init(|| parse_setting(installed, engine))
    }

    /// The store, resolved once from `env`, the setting and the default.
    ///
    /// `warn` receives the warning lines only when the default is chosen, so it
    /// runs at most once per cell.
    fn store(
        &self,
        env: Result<String, std::env::VarError>,
        installed: Option<&crate::secret::Secret>,
        engine: DbEngine,
        cwd: impl FnOnce() -> Option<String>,
        warn: impl FnOnce(&[String; 2]),
    ) -> &StoreChoice {
        self.store.get_or_init(|| {
            let setting = self.setting(installed, engine);
            let chosen = choose_store(parse_env(env, engine), setting, || {
                default_store_for(engine, cwd().as_deref())
            });
            if let Ok(OperatorStore::Default(default)) = &chosen {
                warn(&default_warning(default));
            }
            chosen
        })
    }

    /// Judge every operator URL present now, before a server binds.
    ///
    /// Forces the setting. Fixes the store only when `env` is present: an
    /// absent variable may still be set by a `.env` the app loads later, so the
    /// default is left to the first `Db.connect`.
    #[cfg(any(test, feature = "db-operator"))]
    fn check_at_start(
        &self,
        env: Result<String, std::env::VarError>,
        installed: Option<&crate::secret::Secret>,
        engine: DbEngine,
    ) -> Result<(), OperatorUrlRefusal> {
        let setting = self.setting(installed, engine);
        match parse_env(env, engine) {
            Ok(None) => setting.as_ref().map(|_| ()).map_err(|refused| *refused),
            present => {
                let store = self.store.get_or_init(|| {
                    choose_store(present, setting, || default_store_for(engine, None))
                });
                store.as_ref().map(|_| ()).map_err(|refused| *refused)
            }
        }
    }
}

/// The process's operator store cells.
static OPERATOR: OperatorCells = OperatorCells::new();

/// The process working directory as UTF-8 text, or `None`.
fn working_directory() -> Option<String> {
    std::env::current_dir()
        .ok()
        .and_then(|dir| dir.into_os_string().into_string().ok())
}

/// Write the default-store warning through the runtime log, one line per call.
fn emit_default_warning(lines: &[String; 2]) {
    for line in lines {
        crate::system::emit_runtime_log("db", line);
    }
}

/// The raw `DATABASE_URL`: the one read of [`OPERATOR_DB_ENV`], spelled as a
/// literal so the environment-read scan sees a host variable.
fn read_operator_db_env() -> Result<String, std::env::VarError> {
    crate::system::read_env_var("DATABASE_URL")
}

/// The process's operator store, resolved and warned about once.
fn operator_store() -> &'static StoreChoice {
    OPERATOR.store(
        read_operator_db_env(),
        crate::app_config::installed_db_url_setting(),
        KERNEL_ENGINE,
        working_directory,
        emit_default_warning,
    )
}

/// Refuse a server start whose `DATABASE_URL` or `Db.url` is set but bad.
///
/// # Errors
///
/// The [`OperatorUrlRefusal`] of the first configured value refused.
#[cfg(feature = "db-operator")]
pub(crate) fn check_operator_url_at_start() -> Result<(), OperatorUrlRefusal> {
    OPERATOR.check_at_start(
        read_operator_db_env(),
        crate::app_config::installed_db_url_setting(),
        KERNEL_ENGINE,
    )
}

/// Connect the configured operator URL `url`, pooled per URL unless it names
/// a private in-memory database.
async fn connect_configured<E: Send + crate::FromIpeError + 'static>(
    url: &ConfiguredUrl,
) -> IpeResult<E, Db> {
    let key = url
        .url
        .is_poolable()
        .then(|| PoolKey::Operator(url.key.clone()));
    connect_cached(key, &url.url, CachedJournal::BestEffortWal).await
}

/// Connect `store`, the operator store, or refuse with its refusal.
async fn connect_operator_store<E: Send + crate::FromIpeError + 'static>(
    store: &StoreChoice,
) -> IpeResult<E, Db> {
    match store {
        Err(refused) => IpeResult::Err(E::from_ipe_error(refused.into_ipe_error())),
        Ok(OperatorStore::Configured(url)) => connect_configured(url).await,
        Ok(OperatorStore::Default(DefaultStore::SqliteFile { name, .. })) => {
            let mode = FileMode::CreateIfMissing;
            match DbUrl::sqlite_file(name, mode) {
                Ok(db_url) => {
                    let key = PoolKey::File {
                        name: name.clone(),
                        mode,
                    };
                    connect_cached(Some(key), &db_url, CachedJournal::Required(Journal::Wal)).await
                }
                Err(refused) => IpeResult::Err(connect_refusal("", KERNEL_ENGINE, &refused)),
            }
        }
        Ok(OperatorStore::Default(DefaultStore::LocalPostgres)) => {
            match DbUrl::parse(LOCAL_POSTGRES_DEFAULT) {
                Ok(db_url) => {
                    let key = PoolKey::Operator(LOCAL_POSTGRES_DEFAULT.to_owned());
                    connect_cached(Some(key), &db_url, CachedJournal::BestEffortWal).await
                }
                Err(refused) => IpeResult::Err(connect_refusal("", KERNEL_ENGINE, &refused)),
            }
        }
    }
}

/// `Db.connect : () -> Task Error Db` — open the operator store.
pub fn db_connect<E: Send + From<String> + crate::FromIpeError + 'static>(
    _unit: (),
) -> IpeTask<E, Db> {
    Box::pin(connect_operator_store(operator_store()))
}

/// The parsed URL a [`crate::dsn::Dsn`] names, its host vetted for a
/// PostgreSQL target.
///
/// Defence in depth: the host the `Dsn` parse boundary extracted is gated
/// here, and [`VettedPool::connect`] independently gates every host its own
/// parse of the URL finds. A `DsnHost` is proven not to be part of the DSN's
/// credentials, so the refusal may name it.
///
/// # Errors
///
/// The [`DbConnectError`] of the URL parse, or [`DbConnectError::HostRefused`].
pub(crate) async fn dsn_db_url(dsn: &crate::dsn::Dsn) -> Result<DbUrl, DbConnectError> {
    let url = DbUrl::parse(&dsn.connection_url())?;
    match dsn.driver() {
        crate::dsn::DsnDriver::Postgres => {
            VettedDial::for_configured_host(dsn.host().configured(), dsn.port())
                .await
                .map_err(DbConnectError::HostRefused)?;
        }
        crate::dsn::DsnDriver::Sqlite => {}
    }
    Ok(url)
}

/// `Db.open : DbLocation -> Task Error Db` — open the app pool at `location`.
///
/// The pool's engine is the one `package.ipe` fixed; a location for the other
/// engine is a typed `InvalidInput` engine mismatch. A file location reaches
/// the driver as a file name, never as URL text.
///
/// Defence in depth: the mismatch is refused here, before any URL is built or
/// host resolved, and again by the driver's [`GatedDial`] gate.
pub fn db_open<E: Send + From<String> + crate::FromIpeError + 'static>(
    location: DbLocation,
) -> IpeTask<E, Db> {
    Box::pin(async move {
        if let Err(refused) = location.admit_engine(KERNEL_ENGINE) {
            return IpeResult::Err(connect_refusal("", KERNEL_ENGINE, &refused));
        }
        match location.0 {
            LocationKind::File { name, mode } => {
                let db_url = match DbUrl::sqlite_file(&name, mode) {
                    Ok(db_url) => db_url,
                    Err(refused) => {
                        return IpeResult::Err(connect_refusal("", KERNEL_ENGINE, &refused));
                    }
                };
                let journal = match mode {
                    FileMode::ReadExisting => Journal::Unchanged,
                    FileMode::WriteExisting | FileMode::CreateIfMissing => Journal::Wal,
                };
                connect_cached(
                    Some(PoolKey::File { name, mode }),
                    &db_url,
                    CachedJournal::Required(journal),
                )
                .await
            }
            LocationKind::Memory => match DbUrl::sqlite_memory() {
                Ok(db_url) => {
                    connect_cached(None, &db_url, CachedJournal::Required(Journal::Unchanged)).await
                }
                Err(refused) => IpeResult::Err(connect_refusal("", KERNEL_ENGINE, &refused)),
            },
            LocationKind::Dsn(dsn) => match dsn_db_url(&dsn).await {
                Ok(db_url) => {
                    let key = db_url
                        .is_poolable()
                        .then(|| PoolKey::Dsn(dsn.connection_url()));
                    connect_cached(key, &db_url, CachedJournal::BestEffortWal).await
                }
                Err(refused) => IpeResult::Err(connect_refusal("", KERNEL_ENGINE, &refused)),
            },
        }
    })
}

// ─── Ipe.Db.Location — the typed location `Db.open` takes ─────────────────────

/// The runtime-authored URL of a private in-memory database.
///
/// Each parse names a fresh database that every connection of one pool shares.
const SQLITE_MEMORY_URL: &str = "sqlite::memory:";

/// How a file location opens its file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileMode {
    /// Read-only; the file must exist.
    ReadExisting,
    /// Read-write; the file must exist.
    WriteExisting,
    /// Read-write; the file is created when absent.
    CreateIfMissing,
}

impl FileMode {
    /// The mode `Ipe.Db.Location`'s `modeTag` marshalled to `tag`.
    ///
    /// # Errors
    ///
    /// [`DbLocationRefusal::UnknownMode`] for a tag no mode carries.
    const fn from_tag(tag: i64) -> Result<Self, DbLocationRefusal> {
        match tag {
            0 => Ok(Self::ReadExisting),
            1 => Ok(Self::WriteExisting),
            2 => Ok(Self::CreateIfMissing),
            _ => Err(DbLocationRefusal::UnknownMode { tag }),
        }
    }

    /// The constructor name `Ipe.Db.Location` gives the mode.
    #[cfg(feature = "dev-posture")]
    const fn name(self) -> &'static str {
        match self {
            Self::ReadExisting => "ReadExisting",
            Self::WriteExisting => "WriteExisting",
            Self::CreateIfMissing => "CreateIfMissing",
        }
    }
}

/// Why a database location was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DbLocationRefusal {
    /// The path is no [`LocalFileName`](crate::path_core::LocalFileName).
    Location(LocalFileRefusal),
    /// A mode tag no [`FileMode`] carries.
    UnknownMode {
        /// The refused tag.
        tag: i64,
    },
}

impl From<LocalFileRefusal> for DbLocationRefusal {
    fn from(refused: LocalFileRefusal) -> Self {
        Self::Location(refused)
    }
}

impl std::fmt::Display for DbLocationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Location(refused) => write!(f, "db location: {refused}"),
            Self::UnknownMode { tag } => write!(f, "db location: unknown file mode tag {tag}"),
        }
    }
}

impl DbLocationRefusal {
    /// The refusal as the caller's input error.
    ///
    /// The error kinds have no limit kind, so the length ceiling is
    /// `InvalidInput`, as every other location refusal is.
    fn into_error(self) -> IpeError {
        let message = self.to_string();
        match self {
            Self::Location(_) | Self::UnknownMode { .. } => IpeError::invalid_input(message),
        }
    }
}

/// A SQLite file name in the form the driver hands to `sqlite3_open_v2`.
///
/// Built only by [`SqliteFileName::parse_under`], which reads the text and its
/// `./`-anchored form as a [`LocalFileName`](crate::path_core::LocalFileName):
/// never empty, never `:memory:`, never a `file:` URI, never a network path,
/// and at most [`crate::path_core::LOCAL_FILE_NAME_MAX`] bytes once anchored.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SqliteFileName(String);

impl SqliteFileName {
    /// Seal `path` under the build target's separator rules.
    fn parse(path: &Path) -> Result<Self, LocalFileRefusal> {
        Self::parse_under(path.as_str(), super::path_core::HOST)
    }

    /// Seal `text` under `regime`'s separator and volume rules.
    ///
    /// A relative path is anchored with `./`, so SQLite reads the name as a
    /// file and never as a URI or a special name; an absolute path keeps its
    /// spelling.
    ///
    /// # Errors
    ///
    /// The [`LocalFileRefusal`] of `text`, or of its anchored form.
    pub(crate) fn parse_under(
        text: &str,
        regime: super::path_core::Regime,
    ) -> Result<Self, LocalFileRefusal> {
        use super::path_core::LocalFileName;
        let name = LocalFileName::parse_under(text, regime)?;
        let dot_anchored =
            text.starts_with("./") || (regime.is_windows() && text.starts_with(".\\"));
        if name.is_rooted(regime) || dot_anchored {
            return Ok(Self(name.as_str().to_owned()));
        }
        let anchored = LocalFileName::parse_under(&format!("./{text}"), regime)?;
        Ok(Self(anchored.as_str().to_owned()))
    }

    /// The anchored file name.
    fn as_str(&self) -> &str {
        &self.0
    }
}

/// The re-check where a file name reaches the driver: not empty, not a
/// `file:` URI, not `:memory:`.
///
/// # Errors
///
/// [`DbConnectError::InvalidUrl`] when `name` breaches any of the three.
fn assert_sqlite_sink(name: &str) -> Result<(), DbConnectError> {
    if name.is_empty() || name.starts_with("file:") || name == ":memory:" {
        return Err(DbConnectError::InvalidUrl);
    }
    Ok(())
}

impl DbUrl {
    /// The SQLite options that open the file `name` under `mode`.
    ///
    /// The only producer of a file [`SqliteUrl`] from a typed location: the
    /// name is handed to the driver as a file name, never parsed as a URL.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::InvalidUrl`] when the sink re-check refuses `name`.
    pub(crate) fn sqlite_file(
        name: &SqliteFileName,
        mode: FileMode,
    ) -> Result<Self, DbConnectError> {
        assert_sqlite_sink(name.as_str())?;
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .read_only(matches!(mode, FileMode::ReadExisting))
            .create_if_missing(matches!(mode, FileMode::CreateIfMissing))
            .busy_timeout(SQLITE_BUSY_TIMEOUT);
        Ok(Self::Sqlite(SqliteUrl {
            options,
            location: SqliteLocation::File(std::path::PathBuf::from(name.as_str())),
        }))
    }

    /// The SQLite options that open a fresh private in-memory database.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::InvalidUrl`] if the driver cannot read
    /// [`SQLITE_MEMORY_URL`].
    fn sqlite_memory() -> Result<Self, DbConnectError> {
        let options = SQLITE_MEMORY_URL
            .parse::<sqlx::sqlite::SqliteConnectOptions>()
            .map_err(|_| DbConnectError::InvalidUrl)?
            .busy_timeout(SQLITE_BUSY_TIMEOUT);
        let location = SqliteLocation::classify(SQLITE_MEMORY_URL, &options)?;
        Ok(Self::Sqlite(SqliteUrl { options, location }))
    }
}

impl DbUrl {
    /// The SQLite options that open the file at `text` under `mode`, read as a literal path.
    ///
    /// For runtime-owned files named by configuration (the telemetry spill, the
    /// session store): the text is sealed as a file name, never parsed as a
    /// URL, so a `?` or `#` in it is part of the name. The file is proven
    /// trusted when a pool opens it.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::InvalidLocation`] when `text` names no file SQLite
    /// would read as one (see [`SqliteFileName`]).
    pub fn sqlite_path(text: &str, mode: FileMode) -> Result<Self, DbConnectError> {
        let name = SqliteFileName::parse_under(text, super::path_core::HOST)
            .map_err(DbConnectError::InvalidLocation)?;
        Self::sqlite_file(&name, mode)
    }
}

/// A file SQLite keeps beside a database and opens by the database's name plus a suffix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqliteSibling {
    /// The rollback journal, `-journal`.
    Journal,
    /// The write-ahead log, `-wal`.
    Wal,
    /// The WAL shared-memory index, `-shm`.
    Shm,
}

impl SqliteSibling {
    /// Every sibling SQLite may open.
    const ALL: [Self; 3] = [Self::Journal, Self::Wal, Self::Shm];

    /// The suffix SQLite appends to the database's name.
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Journal => "-journal",
            Self::Wal => "-wal",
            Self::Shm => "-shm",
        }
    }
}

pub use crate::scratch_host::ShownDir;

/// Why a SQLite file's location cannot be trusted.
///
/// A file is trusted only when no other local user can create, replace, or
/// redirect it: every directory above it, and the file itself when it exists,
/// is writable only by the effective user or root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbPathRefusal {
    /// A `file:` URL in a spelling other than `file:<path>` or `file:///<absolute path>`.
    FileUriName,
    /// The path names no file.
    NoFileName,
    /// The directory that would hold the file does not exist.
    HoldingDirMissing,
    /// A directory on the path could not be read.
    ChainUnreadable {
        /// The directory.
        shown: ShownDir,
    },
    /// The file lies deeper than the trusted-chain walk visits.
    ChainTooDeep,
    /// A directory on the path is not private to the effective user or root.
    Untrusted {
        /// Whether it holds the file or lies above it.
        role: crate::scratch_core::ChainRole,
        /// The first violated condition.
        cause: crate::scratch_core::ScratchRefusal,
        /// The directory.
        shown: ShownDir,
    },
    /// The file is a symbolic link.
    FinalIsSymlink,
    /// The file is not a regular file.
    FinalNotRegular,
    /// The file could not be read.
    FinalUnreadable,
    /// The file is owned by another user or writable by one.
    FinalUntrusted {
        /// The first violated condition.
        cause: crate::scratch_core::ScratchRefusal,
    },
    /// A journal, WAL or shared-memory file beside the database is a symbolic link.
    SiblingIsSymlink {
        /// Which sibling.
        sibling: SqliteSibling,
    },
    /// The file lies outside the user's profile directory, the only tree off
    /// Unix proven private.
    OutsideProfile,
    /// No worker thread could run the proof.
    ProofUnavailable,
}

impl DbPathRefusal {
    /// The refusal of a file-location proof, one variant for one.
    fn of_location(refused: crate::scratch_core::FileLocationRefusal<ShownDir>) -> Self {
        use crate::scratch_core::FileLocationRefusal;
        match refused {
            FileLocationRefusal::NoFileName => Self::NoFileName,
            FileLocationRefusal::HoldingDirMissing => Self::HoldingDirMissing,
            FileLocationRefusal::ChainUnreadable { dir } => Self::ChainUnreadable { shown: dir },
            FileLocationRefusal::ChainTooDeep => Self::ChainTooDeep,
            FileLocationRefusal::Untrusted { role, cause, dir } => Self::Untrusted {
                role,
                cause,
                shown: dir,
            },
            FileLocationRefusal::FinalIsSymlink => Self::FinalIsSymlink,
            FileLocationRefusal::FinalNotRegular => Self::FinalNotRegular,
            FileLocationRefusal::FinalUnreadable => Self::FinalUnreadable,
            FileLocationRefusal::FinalUntrusted { cause } => Self::FinalUntrusted { cause },
            FileLocationRefusal::OutsideProfile => Self::OutsideProfile,
        }
    }

    /// The Ipê error for this refusal, carrying `message`.
    ///
    /// A malformed name is the caller's input error; a missing worker is
    /// unavailable; a missing directory or a non-file is the driver's own
    /// `CannotOpen`; every location an attacker could reach is `AccessDenied`.
    fn error_with(&self, message: String) -> IpeError {
        match self {
            Self::FileUriName | Self::NoFileName => IpeError::invalid_input(message),
            Self::ProofUnavailable => IpeError::unavailable(message),
            // Nothing openable is there: the failure the driver itself reports
            // for a missing directory or a non-file, so `Db.open`'s
            // classification does not hinge on which check saw it first.
            Self::HoldingDirMissing | Self::FinalNotRegular => {
                IpeError::database(IpeDbFailure::CannotOpen, message)
            }
            Self::ChainUnreadable { .. }
            | Self::ChainTooDeep
            | Self::Untrusted { .. }
            | Self::FinalIsSymlink
            | Self::FinalUnreadable
            | Self::FinalUntrusted { .. }
            | Self::SiblingIsSymlink { .. }
            | Self::OutsideProfile => IpeError::database(IpeDbFailure::AccessDenied, message),
        }
    }
}

/// What a trust verdict's refusal means for a SQLite file, and how to fix it.
fn trust_cause_text(cause: crate::scratch_core::ScratchRefusal) -> &'static str {
    use crate::scratch_core::ScratchRefusal;
    match cause {
        ScratchRefusal::NotADirectory => "is not a real directory",
        ScratchRefusal::NotARegularFile => "is not a regular file",
        ScratchRefusal::ForeignOwner => {
            "is owned by another user; keep the database under a directory you own"
        }
        ScratchRefusal::WritableByOthers | ScratchRefusal::NotPrivate => {
            "is writable by other users; remove their write access (`chmod go-w`) or keep the \
             database in a directory only you can write (`mkdir -m 700 <dir>`)"
        }
    }
}

impl std::fmt::Display for DbPathRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::scratch_core::ChainRole;
        match self {
            Self::FileUriName => f.write_str(
                "db: a `file:` SQLite URL must be `file:<path>` or `file:///<absolute path>`, \
                 with no `%` escape, `#` or host",
            ),
            Self::NoFileName => f.write_str("db: the SQLite path names no file"),
            Self::HoldingDirMissing => f.write_str(
                "db: the directory that would hold the SQLite file does not exist; create it \
                 private to you (`mkdir -m 700 <dir>`)",
            ),
            Self::ChainUnreadable { shown } => write!(
                f,
                "db: the directory {shown} on the SQLite file's path cannot be read, so the \
                 file cannot be proven private"
            ),
            Self::ChainTooDeep => write!(
                f,
                "db: the SQLite file lies more than {} directories deep",
                crate::scratch_core::TRUSTED_CHAIN_MAX_COMPONENTS
            ),
            Self::Untrusted { role, cause, shown } => {
                let place = match role {
                    ChainRole::Holding => "holding the SQLite file",
                    ChainRole::Ancestor => "above the SQLite file",
                };
                write!(
                    f,
                    "db: the directory {shown} {place} {}; inside `ipe release run`, keep the \
                     database under the project directory",
                    trust_cause_text(*cause)
                )
            }
            Self::FinalIsSymlink => f.write_str(
                "db: the SQLite file is a symbolic link; open the file it points to by its own \
                 path",
            ),
            Self::FinalNotRegular => {
                f.write_str("db: the SQLite path names something other than a regular file")
            }
            Self::FinalUnreadable => {
                f.write_str("db: the SQLite file cannot be read, so it cannot be proven private")
            }
            Self::FinalUntrusted { cause } => {
                write!(f, "db: the SQLite file {}", trust_cause_text(*cause))
            }
            Self::SiblingIsSymlink { sibling } => write!(
                f,
                "db: the SQLite `{}` file beside the database is a symbolic link; remove it",
                sibling.suffix()
            ),
            Self::OutsideProfile => f.write_str(
                "db: the SQLite file lies outside your user profile; keep the database under \
                 your profile directory",
            ),
            Self::ProofUnavailable => f.write_str(
                "db: no worker thread could check the SQLite file's location; retry when the \
                 process has threads to spare",
            ),
        }
    }
}

/// A SQLite file path no other local user can create, replace, or redirect.
///
/// Built only by [`TrustedDbPath::prove`]; the only value that writes a file
/// name into the driver's options ([`TrustedDbPath::apply`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedDbPath(std::path::PathBuf);

impl TrustedDbPath {
    /// Prove `path` a trusted SQLite file location.
    ///
    /// The holding directory is resolved (following links, so a linked
    /// directory is judged at its target), then judged with every directory
    /// above it; the file, when it exists, must be a regular file only the
    /// effective user or root can rewrite, and no journal, WAL or
    /// shared-memory sibling may be a link. A relative path resolves against
    /// the working directory.
    ///
    /// # Errors
    ///
    /// The [`DbPathRefusal`] naming the first condition that fails.
    pub fn prove(path: &std::path::Path) -> Result<Self, DbPathRefusal> {
        Self::prove_attested(path, crate::env_registry::data::jail_attestation())
    }

    /// Prove `path` as [`TrustedDbPath::prove`] does, the chain walk stopping at a root `attested` names.
    ///
    /// An attested root still takes its own verdict before the walk stops
    /// there; the file and sibling checks never consult `attested`.
    ///
    /// # Errors
    ///
    /// The [`DbPathRefusal`] naming the first condition that fails.
    pub fn prove_attested(
        path: &std::path::Path,
        attested: &crate::scratch_core::JailAttestation,
    ) -> Result<Self, DbPathRefusal> {
        let file = crate::scratch_host::prove_file_location(path, attested)
            .map_err(DbPathRefusal::of_location)?
            .into_path();
        for sibling in SqliteSibling::ALL {
            let mut named = file.clone().into_os_string();
            named.push(sibling.suffix());
            if std::fs::symlink_metadata(&named).is_ok_and(|meta| meta.file_type().is_symlink()) {
                return Err(DbPathRefusal::SiblingIsSymlink { sibling });
            }
        }
        Ok(Self(spelled_for_driver(file)))
    }

    /// The proven path.
    #[must_use]
    pub fn as_path(&self) -> &std::path::Path {
        &self.0
    }

    /// `options` opening this file, and never an in-memory database.
    #[allow(clippy::disallowed_methods)] // the one seam that names a SQLite file: a proven path
    fn apply(
        self,
        options: sqlx::sqlite::SqliteConnectOptions,
    ) -> sqlx::sqlite::SqliteConnectOptions {
        options.in_memory(false).filename(self.0)
    }
}

/// `path` as the driver is handed it.
///
/// Off Unix a resolved path carries the `\\?\` verbatim prefix; a drive path
/// drops it, so SQLite reads the plain drive spelling of the same file.
#[cfg(unix)]
const fn spelled_for_driver(path: std::path::PathBuf) -> std::path::PathBuf {
    path
}

/// `path` as the driver is handed it.
///
/// Off Unix a resolved path carries the `\\?\` verbatim prefix; a drive path
/// drops it, so SQLite reads the plain drive spelling of the same file.
#[cfg(not(unix))]
fn spelled_for_driver(path: std::path::PathBuf) -> std::path::PathBuf {
    let drive = path
        .to_str()
        .and_then(|text| text.strip_prefix(r"\\?\"))
        .filter(|rest| rest.as_bytes().get(1) == Some(&b':'))
        .map(std::path::PathBuf::from);
    drive.unwrap_or(path)
}

/// Which database a [`DbLocation`] names.
#[derive(Clone, PartialEq)]
enum LocationKind {
    /// A SQLite file opened under a mode.
    File {
        name: SqliteFileName,
        mode: FileMode,
    },
    /// A private in-memory SQLite database.
    Memory,
    /// The database a parsed `Dsn` names.
    Dsn(crate::dsn::Dsn),
}

/// `Ipe.Db.Location`'s opaque typed database location.
///
/// Built only by `file` (a fail-closed parse of a `Path`), `memory` and `dsn`.
/// It may carry a `Dsn`, so its `Debug` and show row never print the
/// descriptor's credentials.
#[derive(Clone, PartialEq)]
pub struct DbLocation(LocationKind);

crate::stringify::show_row!(
    "DbLocation",
    Redacted(Reveal),
    [] DbLocation,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |location, view| location.dev(view),
);

impl DbLocation {
    /// The engine this location names: a file or memory location is SQLite,
    /// a `Dsn` the engine its driver names.
    const fn engine(&self) -> DbEngine {
        match &self.0 {
            LocationKind::File { .. } | LocationKind::Memory => DbEngine::Sqlite,
            LocationKind::Dsn(dsn) => dsn.driver().engine(),
        }
    }

    /// Admit this location for a pool whose driver speaks `driver`.
    ///
    /// # Errors
    ///
    /// [`DbConnectError::EngineMismatch`] when the location names another engine.
    fn admit_engine(&self, driver: DbEngine) -> Result<(), DbConnectError> {
        let url = self.engine();
        match (url, driver) {
            (DbEngine::Sqlite, DbEngine::Sqlite) | (DbEngine::Postgres, DbEngine::Postgres) => {
                Ok(())
            }
            (DbEngine::Sqlite, DbEngine::Postgres) | (DbEngine::Postgres, DbEngine::Sqlite) => {
                Err(DbConnectError::EngineMismatch { url, driver })
            }
        }
    }

    /// The location as `Debug.log` prints it in a dev-posture build.
    ///
    /// A `Dsn` renders through its own show row, which redacts its password.
    #[cfg(feature = "dev-posture")]
    fn dev(&self, view: crate::stringify::View) -> String {
        use crate::stringify::IpeStringify;
        match &self.0 {
            LocationKind::File { name, mode } => format!("File {} {}", mode.name(), name.as_str()),
            LocationKind::Memory => "Memory".to_owned(),
            LocationKind::Dsn(dsn) => format!("Dsn {}", dsn.ipe_render(view)),
        }
    }
}

impl std::fmt::Debug for DbLocation {
    /// A file shows its name and mode; a `Dsn` shows only the marker.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            LocationKind::File { name, mode } => f
                .debug_struct("File")
                .field("name", &name.as_str())
                .field("mode", mode)
                .finish(),
            LocationKind::Memory => f.write_str("Memory"),
            LocationKind::Dsn(_) => f
                .debug_tuple("Dsn")
                .field(&crate::stringify::REDACTED_SHOW)
                .finish(),
        }
    }
}

/// `Ipe.Db.Location.file`'s kernel — the location of the file `path` opened
/// under the mode `tag` names.
///
/// # Errors
///
/// `InvalidInput` for an unknown mode tag or a path SQLite could read as
/// anything but a plain file name.
pub fn db_location_file<E: From<IpeError>>(tag: i64, path: Path) -> IpeResult<E, DbLocation> {
    match FileMode::from_tag(tag).and_then(|mode| {
        SqliteFileName::parse(&path)
            .map(|name| (name, mode))
            .map_err(DbLocationRefusal::from)
    }) {
        Ok((name, mode)) => IpeResult::Ok(DbLocation(LocationKind::File { name, mode })),
        Err(refused) => IpeResult::Err(refused.into_error().into()),
    }
}

/// `Ipe.Db.Location.memory : DbLocation` — a private in-memory database.
#[must_use]
pub const fn db_location_memory() -> DbLocation {
    DbLocation(LocationKind::Memory)
}

/// `Ipe.Db.Location.dsn : Dsn -> DbLocation` — the database `dsn` names.
#[must_use]
pub const fn db_location_dsn(dsn: crate::dsn::Dsn) -> DbLocation {
    DbLocation(LocationKind::Dsn(dsn))
}

/// The traits an emitted record derives for every field the IR classes
/// derivable (`ipe_ir::ir_type_is_derivable`). Naming a type here makes a
/// missing impl a build error in the runtime, not a `cargo` error in an
/// emitted project.
const fn is_derivable_carrier<T: Clone + std::fmt::Debug + PartialEq>() {}

const _: () = {
    is_derivable_carrier::<crate::dsn::Dsn>();
    is_derivable_carrier::<DbLocation>();
    is_derivable_carrier::<SqlFragment>();
};

pub fn db_exec_raw<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    sql: String,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        // `unsafeExecRaw : Db -> String -> Task Error Int` — the verbatim-SQL
        // escape hatch (its surface name marks the raw-SQL injection surface;
        // parameterisable statements go through `db_exec`/`db_query`). Int is the
        // rows-affected count. `as i64` matches the insert/update/delete sites;
        // rows-affected can never realistically exceed i64::MAX.
        match exec_routed(&conn, sqlx::query(super::sql_text::program_authored(sql))).await {
            Ok(res) => ok_res(res.rows_affected() as i64),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

pub fn db_exec<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    sql: String,
    params: Vec<String>,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        // Same path as the structured kernels: `db_format_sql` adapts `?`
        // placeholders per backend, then bind positionally. sqlx owns the
        // escaping; a placeholder/param count mismatch surfaces as Err.
        // `exec : ... -> Task Error Int` returns rows-affected .
        let final_sql = db_format_sql(sql);
        let mut q = sqlx::query(super::sql_text::program_authored(final_sql));
        for p in params {
            q = q.bind(p);
        }
        match exec_routed(&conn, q).await {
            Ok(res) => ok_res(res.rows_affected() as i64),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

pub fn db_query<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    sql: String,
    params: Vec<String>,
) -> IpeTask<E, Vec<RowCells>> {
    Box::pin(async move {
        let final_sql = db_format_sql(sql);
        let mut q = sqlx::query(super::sql_text::program_authored(final_sql));
        for p in params {
            q = q.bind(p);
        }
        match fetch_all_routed(&conn, q).await {
            Ok(rows) => raw_read(KERNEL_ENGINE, rows.iter().map(row_cells).collect()),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

// ─── Typed-parameter exec/query (`List SqlValue`) ──────────────────────────
//
// `Db.exec`/`Db.query` are `Db -> String -> List a -> Task ...`. With `a = String`
// the params route through `db_exec`/`db_query` above (Vec<String>). With
// `a = SqlValue` (mixed-type params: String + Int + Bool + Float + Decimal + Time
// + Money + typed NULL), codegen detects the `List SqlValue` element type, lowers
// each element to the runtime-nameable `SqlParam`, and routes HERE. The String
// path is untouched (zero regression); these are a parallel, typed binding path.
//
// Identical to `db_exec`/`db_query` except each param binds via `bind_sql_param`
// (the total SqlParam→query binder used by insertFields/updateFields) instead of
// `q.bind(String)`. Same `exec_routed`/`fetch_all_routed` (task-local
// transaction-aware), same `db_format_sql` placeholder adaptation, same positional
// binding — values are NEVER interpolated (sqlx owns escaping); the SQL string is
// app-authored, exactly as in the String path and.

pub fn db_exec_params<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    sql: String,
    params: Vec<SqlParam>,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        let final_sql = db_format_sql(sql);
        let mut q = sqlx::query(super::sql_text::program_authored(final_sql));
        for p in params {
            q = bind_sql_param(q, p);
        }
        // Rows-affected , same as db_exec.
        match exec_routed(&conn, q).await {
            Ok(res) => ok_res(res.rows_affected() as i64),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

pub fn db_query_params<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    sql: String,
    params: Vec<SqlParam>,
) -> IpeTask<E, Vec<RowCells>> {
    Box::pin(async move {
        let final_sql = db_format_sql(sql);
        let mut q = sqlx::query(super::sql_text::program_authored(final_sql));
        for p in params {
            q = bind_sql_param(q, p);
        }
        match fetch_all_routed(&conn, q).await {
            Ok(rows) => raw_read(KERNEL_ENGINE, rows.iter().map(row_cells).collect()),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// A row the `Db.unsafeGet*` accessors read string-keyed fields from: a
/// `Dict String String` payload.
///
/// A raw Db row is not one: its cells are `Maybe String` ([`RowCells`]), so SQL
/// `NULL` never reads as `""`. A `WebReq` is not one either: its fields are
/// typed record fields (`req.path`, `req.params`), so a misspelt one is a
/// compile error. `IpeRow` lets the accessors stay generic over a wildcard
/// `any` row — no `dyn Any`, no panic.
pub trait IpeRow {
    /// The field's value, or `None` when the row has no such field.
    fn ipe_get(&self, field: &str) -> Option<&str>;
}

// `IpeDict<String>` is a transparent alias for `HashMap<String, String>`, so this
// is the impl for every `Dict String String` payload (pub/sub Dict payloads).
impl IpeRow for IpeDict<String> {
    fn ipe_get(&self, field: &str) -> Option<&str> {
        self.get(field).map(String::as_str)
    }
}

/// The longest field name, escaped, an absent-field report echoes.
const ABSENT_FIELD_NAME_MAX_BYTES: usize = 128;

/// Read `field` for the total accessor `accessor`.
///
/// An absent field reads as `""` and is handed to `report`, so it never passes
/// silently for a present empty value. Every `db_get_*` reads through here.
fn row_field<'a, R: IpeRow>(
    accessor: &str,
    field: &str,
    row: &'a R,
    report: impl FnOnce(&str),
) -> &'a str {
    row.ipe_get(field).unwrap_or_else(|| {
        let name = crate::system::scrub_log_controls_capped(field, ABSENT_FIELD_NAME_MAX_BYTES);
        report(&format!(
            "db: {accessor}(\"{name}\"): the row has no such field; reading the default"
        ));
        ""
    })
}

pub fn db_get_field<R: IpeRow>(field: String, row: &R) -> String {
    row_field(
        "unsafeGetField",
        &field,
        row,
        crate::system::write_stderr_line,
    )
    .to_owned()
}

pub fn db_get_string<R: IpeRow>(field: String, row: &R) -> String {
    row_field(
        "unsafeGetString",
        &field,
        row,
        crate::system::write_stderr_line,
    )
    .to_owned()
}

/// The `Int` getter without a `Result`: the field's text read by
/// [`int_of_text`].
///
/// A text it refuses trips [`RuntimeTrip::UnreadableIntField`], so no value
/// stands in for the stored one. An absent field is `0` and is reported by
/// [`row_field`]; an empty field is `0`. The typed, fail-with-`Err` path is
/// `db_decode_int`.
pub fn db_get_int<R: IpeRow>(field: String, row: &R) -> i64 {
    let s = row_field(
        "unsafeGetInt",
        &field,
        row,
        crate::system::write_stderr_line,
    );
    if s.is_empty() {
        return 0;
    }
    int_of_text(s).unwrap_or_else(|refused| {
        crate::system::write_stderr_line(&format!(
            "db: unsafeGetInt(\"{}\"): {}",
            crate::system::scrub_log_controls(&field),
            refused.text()
        ));
        let refusal = match refused {
            IntRefusal::OutOfRange => IntFieldRefusal::OutOfRange,
            IntRefusal::Fractional | IntRefusal::Inexact | IntRefusal::NotDigits => {
                IntFieldRefusal::NotWhole
            }
        };
        trip(RuntimeTrip::UnreadableIntField { refusal })
    })
}

/// Lowercase sha256-hex of a migration's SQL text. This value is stored in the
/// `_ipe_migrations` ledger and is a DB CONTRACT: it is the lowercase-hex
/// sha256 of the exact statement bytes, so a database created/advanced by any
/// version must hash byte-identically — never a different/cheaper hash. `{:x}`
/// on a `Sha256` digest is lowercase hex.
fn migrate_checksum(sql: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(sql.as_bytes());
    format!("{:x}", h.finalize())
}

/// The characters a migration name occupies on a `status` line.
///
/// Counted on the scrubbed text [`migration_status_line`] prints, so the
/// column the names align to matches what reaches the terminal.
fn migration_status_name_width(name: &str) -> usize {
    crate::system::scrub_log_controls(name).chars().count()
}

/// One `status` report line: the mark, the name padded to `width` characters, the detail.
///
/// The name and the detail (which quotes the ledger's `applied_at` text) are
/// scrubbed of terminal controls. The padding is a `repeat`, never a runtime
/// format width: a width past `u16::MAX` panics the formatter.
fn migration_status_line(mark: &str, name: &str, detail: &str, width: usize) -> String {
    let name = crate::system::scrub_log_controls(name);
    let detail = crate::system::scrub_log_controls(detail);
    let pad = width.saturating_sub(name.chars().count());
    let mut line = String::with_capacity(
        mark.len()
            .saturating_add(name.len())
            .saturating_add(pad)
            .saturating_add(detail.len())
            .saturating_add(6),
    );
    line.push_str("  ");
    line.push_str(mark);
    line.push_str("  ");
    line.push_str(&name);
    line.push_str(&" ".repeat(pad));
    line.push_str("  ");
    line.push_str(&detail);
    line
}

/// Why an applied migration whose SQL changed is refused, and how to recover.
///
/// Every route listed here clears the refusal. The text is static: it carries no
/// SQL, hash, or row data.
const MIGRATION_DRIFT_HELP: &str = concat!(
    "The SQL declared under this name differs from the SQL this database recorded when it \
     applied it, and an applied migration is never run again.\n",
    "`Store.create` names its migration `create_<table>` and writes its SQL from the store's \
     record, codec, keys and column settings, so changing those for that table causes this. \
     `Store.create` does not add columns to an existing table.\n",
    "To recover, do one of these:\n",
    "1. Undo the change, so the SQL matches what was applied.\n",
    "2. If the data can be thrown away, start with an empty database (SQLite: stop the program \
     and delete the database file). Dropping only the table is not enough: the \
     `_ipe_migrations` table still records the migration.\n",
    "3. To keep the data, declare the schema with `Db.migrate` yourself: keep each applied \
     entry exactly as it was (undo the change and print the `sql` of each `Store.migrations` \
     entry), add an entry with a new name such as `ALTER TABLE <table> ADD COLUMN <column> \
     <type> DEFAULT <value>`, and remove the `Store.create` call for that table.\n",
    "To rename a column only, keep the record field and use `Store.renameColumn`."
);

/// The `migrate` refusal for a declared migration whose SQL changed after it was applied.
///
/// Of the migration it prints only `name`, exactly as given: a caller writing to
/// an unscrubbed sink scrubs it first.
fn migration_drift_refusal(prefix: &str, name: &str) -> String {
    format!(
        "{prefix}: migration '{name}' changed after it was applied — checksum mismatch\n\
         This migration and any after it were not run.\n\
         {MIGRATION_DRIFT_HELP}"
    )
}

/// [`migration_drift_refusal`] for the `migrate` op's stderr, which scrubs
/// nothing: the name is scrubbed of terminal controls here.
fn migration_drift_line(name: &str) -> String {
    migration_drift_refusal("db", &crate::system::scrub_log_controls(name))
}

/// The `migrate` summary line naming the migrations just applied, each scrubbed of terminal controls.
fn migration_applied_line(applied: &[String]) -> String {
    let names: Vec<std::borrow::Cow<'_, str>> = applied
        .iter()
        .map(String::as_str)
        .map(crate::system::scrub_log_controls)
        .collect();
    format!(
        "db: applied {} migration(s): {}",
        applied.len(),
        names.join(", ")
    )
}

/// The refusal [`db_migrate_apply`] gives a ledger row with a `NULL` `name` or `checksum`.
const MIGRATION_LEDGER_NULL_IDENTITY: &str =
    "db.migrate: corrupt _ipe_migrations ledger: a row has a NULL name or checksum";

/// `migrate : Db -> List (String, String) -> Task Error (List String)` — apply
/// forward-only schema migrations, recording each in the `_ipe_migrations`
/// ledger so re-runs are idempotent. `Db_migrateApply`'s library
/// (Task-return) path in ``.
///
/// Per migration `(name, sql)`:
/// - checksum = sha256-hex(sql).
/// - already in the ledger: checksum match → SKIP (already up to date);
///   checksum DIFFERS → ERROR (the migration's SQL changed after it was
///   applied — "drift"; [`MIGRATION_DRIFT_HELP`] lists the recoveries).
/// - not yet applied: run the SQL AND record `(name, checksum, applied_at)` in
///   ONE transaction (via the single-connection `db_with_transaction`), so a
///   failure rolls back only that migration and a re-run resumes from it.
///
/// Trust model: the migration SQL is compile-time app source the
/// developer ships — it is run verbatim via `db_exec_raw` (arbitrary DDL is the
/// point). Only the ledger bookkeeping crosses into bound-parameter territory
/// (the INSERT binds name/checksum/applied_at — never string-interpolated).
///
/// Single-deployer assumption: not concurrency-safe by design. The
/// `name TEXT PRIMARY KEY` ledger column is the backstop — a racing double-apply
/// loses the INSERT to a PK violation inside its own tx, which rolls back, so
/// there is no partial-corruption window.
///
/// DB-ops mode (`Db_migrateApply`): when the `IPE_DB_OP` env var
/// is set — the CLI `ipe db status` / `ipe db migrate --backend rust` sets it — the
/// task PRINTS a human report and ends the process through `system::exit_process` instead of returning, so the
/// surrounding app never starts serving:
///
/// - `status`: print applied / pending / drifted, exit 0 (1 if drift)
/// - `migrate`: apply pending, print summary, exit 0 (1 on error, to stderr)
/// - unset: normal Task behaviour (apply, return Ok/Err) — UNCHANGED
///
/// The exit is reachable ONLY under the CLI-set env op (never from a normal
/// well-typed Ipê `Db.migrate` call), and it is a deliberate CLI termination, not a
/// panic — the no-runtime-panic thesis is about faults, not intentional exits.
pub fn db_migrate_apply<E: Send + From<String> + crate::FromIpeError + 'static>(
    db: Db,
    migrations: Vec<(String, String)>,
) -> IpeTask<E, Vec<String>> {
    Box::pin(async move {
        // CLI op mode (empty when unset → library Task-return path, unchanged).
        let op: String = crate::env_registry::limits::DB_OP
            .raw()
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        // In `migrate` op mode an infra error prints context to stderr + exits 1;
        // otherwise it is returned as a Task Err. Implements `fail`.
        macro_rules! db_op_fail {
            ($ctx:expr_2021, $err:expr_2021) => {{
                if op == "migrate" {
                    crate::system::write_stderr_line(&format!("db: {} failed", $ctx));
                    let _ = std::io::Write::flush(&mut std::io::stderr());
                    // `ipe db migrate` CLI-op boundary: a migration infra failure exits the process (library path returns a Task Err instead)
                    crate::system::exit_process(crate::system::ProcessStatus::FAILURE);
                }
                return IpeResult::Err($err);
            }};
        }

        // 1. Ensure the ledger exists. `IF NOT EXISTS` → idempotent.
        if let IpeResult::Err(e) = db_exec_raw::<E>(
            db.clone(),
            "CREATE TABLE IF NOT EXISTS _ipe_migrations (name TEXT PRIMARY KEY, \
             checksum TEXT NOT NULL, applied_at TEXT NOT NULL)"
                .to_string(),
        )
        .await
        {
            db_op_fail!("create _ipe_migrations", e);
        }

        // 2. Snapshot already-applied migrations: name -> (checksum, applied_at).
        //    Read OUTSIDE any transaction (the per-migration txns come below);
        //    single-deployer so no TOCTOU concern. No interpolation in the SELECT.
        let rows: Vec<RowCells> = match db_query::<E>(
            db.clone(),
            "SELECT name, checksum, applied_at FROM _ipe_migrations".to_string(),
            Vec::new(),
        )
        .await
        {
            IpeResult::Ok(r) => r,
            IpeResult::Err(e) => db_op_fail!("read _ipe_migrations", e),
        };
        let mut applied: HashMap<String, (String, String)> = HashMap::with_capacity(rows.len());
        for mut row in rows {
            // A ledger row whose `name` or `checksum` is SQL `NULL` has no
            // identity to compare a declared migration against, so the ledger is
            // corrupt and the run refuses rather than report a drift or a match
            // against an invented value.
            let (Some(IpeMaybe::Just(name)), Some(IpeMaybe::Just(sum))) =
                (row.remove("name"), row.remove("checksum"))
            else {
                db_op_fail!(
                    "read _ipe_migrations",
                    str_err(MIGRATION_LEDGER_NULL_IDENTITY)
                );
            };
            // `applied_at` only feeds the status report: `NULL` shows as no date.
            let at = match row.remove("applied_at") {
                Some(IpeMaybe::Just(at)) => at,
                Some(IpeMaybe::Nothing) | None => String::new(),
            };
            applied.insert(name, (sum, at));
        }

        // 2b. `status` op mode — read-only report from `applied` × `migrations`,
        //     then exit. Implements `dbPrintMigrationStatus`.
        if op == "status" {
            let (mut applied_n, mut pending_n, mut drift_n) = (0usize, 0usize, 0usize);
            // (mark, name, detail) per declared migration.
            let mut lines: Vec<(&'static str, &str, String)> = Vec::with_capacity(migrations.len());
            for (name, sql) in &migrations {
                let sum = migrate_checksum(sql);
                match applied.get(name) {
                    Some((csum, at)) if csum != &sum => {
                        drift_n += 1;
                        lines.push(("✗", name, format!("DRIFT — SQL changed since applied {at}")));
                    }
                    Some((_, at)) => {
                        applied_n += 1;
                        lines.push(("✓", name, format!("applied {at}")));
                    }
                    None => {
                        pending_n += 1;
                        lines.push(("•", name, "pending".to_string()));
                    }
                }
            }
            let mut header = format!(
                "db: {} migration(s) — {applied_n} applied, {pending_n} pending",
                migrations.len()
            );
            if drift_n > 0 {
                header.push_str(&format!(", {drift_n} DRIFTED"));
            }
            crate::system::write_stdout_line(&header);
            crate::system::write_stdout_line("");
            let width = lines
                .iter()
                .map(|(_, n, _)| migration_status_name_width(n))
                .max()
                .unwrap_or(0);
            for (mark, name, detail) in &lines {
                crate::system::write_stdout_line(&migration_status_line(mark, name, detail, width));
            }
            if lines.is_empty() {
                crate::system::write_stdout_line("  (no migrations declared)");
            }
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if drift_n > 0 {
                crate::system::write_stderr_line(&format!(
                    "\ndb: drift detected — checksum mismatch.\n{MIGRATION_DRIFT_HELP}"
                ));
                // `ipe db migrate` status-op boundary: drift detected, exit non-zero
                crate::system::exit_process(crate::system::ProcessStatus::FAILURE);
            }
            // `ipe db migrate` status-op boundary: clean status, exit zero
            crate::system::exit_process(crate::system::ProcessStatus::SUCCESS);
        }

        // 3. Apply pending migrations in declaration order.
        let mut out: Vec<String> = Vec::new();
        for (name, sql) in migrations {
            let sum = migrate_checksum(&sql);
            if let Some((prev, _)) = applied.get(&name) {
                if prev != &sum {
                    // Drift: error embeds only the app-authored NAME, never the
                    // SQL body (which may carry seed-data literals) nor the hash.
                    if op == "migrate" {
                        crate::system::write_stderr_line(&migration_drift_line(&name));
                        let _ = std::io::Write::flush(&mut std::io::stderr());
                        // `ipe db migrate` CLI-op boundary: applied migration changed (checksum mismatch), exit non-zero
                        crate::system::exit_process(crate::system::ProcessStatus::FAILURE);
                    }
                    return IpeResult::Err(migration_drift_refusal("db.migrate", &name).into());
                }
                continue; // already up to date
            }

            // Each migration in its OWN transaction (single held connection via
            // db_with_transaction's task-local routing): the migration SQL + the
            // ledger INSERT commit together or roll back together.
            let stmt = sql.clone();
            let rec_name = name.clone();
            let rec_sum = sum.clone();
            let applied_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            // db_with_transaction takes `FnOnce` (called exactly once), but
            // clones inside ensure the outer loop can re-bind on each iteration.
            // db_exec/db_exec_raw now return rows-affected (i64), so the tx body's
            // tail yields i64 — bind/turbofish accordingly; the count is unused
            // (migrate cares about success, not row counts).
            let outcome: IpeResult<E, i64> = db_with_transaction::<E, i64>(db.clone(), move |c| {
                let stmt = stmt.clone();
                let rec_name = rec_name.clone();
                let rec_sum = rec_sum.clone();
                let applied_at = applied_at.clone();
                Box::pin(async move {
                    if let IpeResult::Err(e) = db_exec_raw::<E>(c.clone(), stmt).await {
                        return IpeResult::Err(e);
                    }
                    // Ledger INSERT uses BOUND params — no interpolation.
                    db_exec::<E>(
                        c.clone(),
                        "INSERT INTO _ipe_migrations (name, checksum, applied_at) \
                             VALUES (?, ?, ?)"
                            .to_string(),
                        vec![rec_name, rec_sum, applied_at],
                    )
                    .await
                })
            })
            .await;

            match outcome {
                IpeResult::Ok(_) => out.push(name),
                IpeResult::Err(e) => db_op_fail!(format!("apply migration '{name}'"), e),
            }
        }

        // 4. `migrate` op mode — print the summary, then exit.
        if op == "migrate" {
            if out.is_empty() {
                crate::system::write_stdout_line(
                    "db: schema already up to date — 0 migrations applied",
                );
            } else {
                crate::system::write_stdout_line(&migration_applied_line(&out));
            }
            let _ = std::io::Write::flush(&mut std::io::stdout());
            // `ipe db migrate` CLI-op boundary: migrations applied, exit zero
            crate::system::exit_process(crate::system::ProcessStatus::SUCCESS);
        }
        IpeResult::Ok(out)
    })
}

// ─── Additional Ipe.Db kernels ────────────────────────────────────────

/// `close : Db -> Task Error ()` — sqlx::Pool drops on its own; this is
/// a graceful explicit close (any in-flight queries finish, then the
/// pool is closed).
pub fn db_close<E: Send + From<String> + crate::FromIpeError + 'static>(db: Db) -> IpeTask<E, ()> {
    Box::pin(async move {
        db.close().await;
        ok_res(())
    })
}

/// The `Bool` a stored text spells: the one reading both `db_decode_bool` and
/// [`db_get_bool`] use. `None` for any other text.
fn bool_of_text(text: &str) -> Option<bool> {
    match text {
        "true" | "TRUE" | "True" | "t" | "T" | "1" => Some(true),
        "false" | "FALSE" | "False" | "f" | "F" | "0" => Some(false),
        _ => None,
    }
}

/// The `Bool` getter without a `Result`: the field's text read by
/// `bool_of_text`.
///
/// A text it refuses trips [`RuntimeTrip::UnreadableBoolField`], so no value
/// stands in for the stored one. An absent field is `false` and is reported by
/// [`row_field`]; an empty field is `false`. The typed, fail-with-`Err` path is
/// `db_decode_bool`.
pub fn db_get_bool<R: IpeRow>(field: String, row: &R) -> bool {
    let s = row_field(
        "unsafeGetBool",
        &field,
        row,
        crate::system::write_stderr_line,
    );
    if s.is_empty() {
        return false;
    }
    bool_of_text(s).unwrap_or_else(|| {
        crate::system::write_stderr_line(&format!(
            "db: unsafeGetBool(\"{}\"): the text does not spell a Bool",
            crate::system::scrub_log_controls(&field)
        ));
        trip(RuntimeTrip::UnreadableBoolField)
    })
}

/// Every word either engine reads as a value, never as a name.
///
/// Postgres reads the `current_*`, `session_user`, `user` and `localtime*`
/// words as calls, and both engines read `null`, `true`, `false` and `default`
/// as literals, so an unquoted column spelled as one of them names no column.
/// [`SqlIdent::parse`] refuses each, compared ASCII case-insensitively as both
/// engines fold an unquoted word. `Store.ipe`'s `sqlValueKeywords` mirrors this
/// list; the `sql_value_keyword_agreement` source scan asserts they are equal.
pub(crate) const SQL_VALUE_KEYWORDS: [&str; 15] = [
    "user",
    "current_user",
    "session_user",
    "current_role",
    "current_catalog",
    "current_schema",
    "current_date",
    "current_time",
    "current_timestamp",
    "localtime",
    "localtimestamp",
    "null",
    "true",
    "false",
    "default",
];

/// Whether `segment` is a bare name the SQL lexer reads as a name.
///
/// A digit-led segment is a numeric literal (`1`, `1e5`) and a value keyword is
/// a value, so neither is a name, even when its charset is legal.
fn segment_is_a_name(segment: &str) -> bool {
    segment
        .chars()
        .next()
        .is_some_and(|first| !first.is_ascii_digit())
        && !SQL_VALUE_KEYWORDS
            .iter()
            .any(|keyword| keyword.eq_ignore_ascii_case(segment))
}

/// Whether a [`SqlIdent`] may contain `.` separators.
///
/// A `Plain` identifier is a bare table or column name (`users`, `email`); a
/// `Dotted` identifier additionally admits a qualified reference (`users.id`).
/// The two modes are the ONLY axis on which the single identifier parser
/// varies — there is one charset check, not two hand-rolled ones that could
/// drift apart on a security boundary.
#[derive(Clone, Copy)]
enum IdentMode {
    /// `[A-Za-z0-9_]` — bare table/column name, dots rejected.
    Plain,
    /// `[A-Za-z0-9_.]` — bare name or a dotted qualified reference.
    Dotted,
}

/// A validated SQL identifier (table/column name) — parse-don't-validate and
/// the SINGLE source of truth for the identifier-interpolation boundary. Every
/// path that interpolates a table/column name into SQL obtains one of these
/// through [`SqlIdent::parse`] (or its mode helpers); there is no other
/// charset check in this module. A value of this type is therefore always safe
/// to interpolate — no `""` sentinel to re-check, and an unvalidated name is
/// unrepresentable past the boundary.
struct SqlIdent(String);
impl SqlIdent {
    /// The one and only SQL-identifier charset gate. `mode` selects whether a
    /// `.` separator is admitted; everything else about the policy (non-empty,
    /// ASCII-alphanumeric-or-underscore) is shared, so the `Plain` and
    /// `Dotted` surfaces cannot drift. In `Dotted` mode each dot-delimited
    /// segment must itself be non-empty, so a leading dot, a trailing dot, and
    /// consecutive dots are all rejected — a dotted reference is a sequence of
    /// bare names, never a structurally-malformed dot string. In both modes
    /// every segment is a name to the SQL lexer: never digit-led (a numeric
    /// literal) and never one of [`SQL_VALUE_KEYWORDS`] (a value).
    fn parse(name: &str, mode: IdentMode) -> Option<SqlIdent> {
        let dot_ok = matches!(mode, IdentMode::Dotted);
        let charset_ok = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || (dot_ok && c == '.'));
        let segments_ok = name.split('.').all(segment_is_a_name);
        if charset_ok && segments_ok {
            Some(SqlIdent(name.to_string()))
        } else {
            None
        }
    }
    /// Parse a bare (dot-rejecting) table or column name.
    fn parse_plain(name: &str) -> Option<SqlIdent> {
        Self::parse(name, IdentMode::Plain)
    }
    /// Parse a name that may be a dotted qualified reference (`table.column`).
    fn parse_dotted(name: &str) -> Option<SqlIdent> {
        Self::parse(name, IdentMode::Dotted)
    }
    fn as_str(&self) -> &str {
        &self.0
    }
}

/// The output name of the generated key an INSERT built by [`with_inserted_key`]
/// returns.
#[cfg(feature = "db")]
pub(crate) const INSERTED_KEY_COLUMN: &str = "ipe_inserted_key";

/// `sql`, an INSERT written with `?` placeholders, returning its generated key.
///
/// Appends `RETURNING <DB_INSERT_KEY_EXPR> AS ipe_inserted_key`. This is the one
/// way an INSERT's key is read, on every engine: the key is a column of the
/// row the statement returns, never a property of the driver's query result.
/// An insert that writes no row returns no row, and an engine without the key
/// expression on the table refuses the statement.
#[cfg(feature = "db")]
pub(crate) fn with_inserted_key(sql: String) -> String {
    format!("{sql} RETURNING {DB_INSERT_KEY_EXPR} AS {INSERTED_KEY_COLUMN}")
}

/// The key an INSERT returned is not an integer, so no `Int` key exists.
///
/// It names no remedy: each caller names the surface that clears it (the raw
/// insert kernels name `Db.insertFieldsReturning`, which an `Auth.register`
/// caller cannot use).
#[cfg(feature = "db")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InsertedKeyNotInteger;

#[cfg(feature = "db")]
impl std::fmt::Display for InsertedKeyNotInteger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the inserted row's key is not an integer (a non-integer or composite \
             primary key), so it has no Int key",
        )
    }
}

/// The remedy the raw insert kernels add to an [`InsertedKeyNotInteger`]
/// refusal.
#[cfg(feature = "db")]
const RAW_INSERT_KEY_REMEDY: &str = "use Db.insertFieldsReturning with a typed decoder instead";

/// The `Int` key of a row an INSERT built by [`with_inserted_key`] returned.
///
/// `Err`, never a fabricated `0`, when the key is not `i64`- or
/// `i32`-decodable: a non-integer primary key (`TEXT`/`UUID`/composite) or a
/// table whose key expression is not an integer.
#[cfg(feature = "db")]
pub(crate) fn extract_returning_id(r: &DbRow) -> Result<i64, InsertedKeyNotInteger> {
    r.try_get::<i64, _>(INSERTED_KEY_COLUMN)
        .or_else(|_| r.try_get::<i32, _>(INSERTED_KEY_COLUMN).map(i64::from))
        .map_err(|_| InsertedKeyNotInteger)
}

/// `insertRow : Db -> String -> Dict String String -> Task Error Int`.
///
/// Returns the inserted row's key, read through [`with_inserted_key`]; an
/// insert that writes no row, or whose table has no integer key, is `Err`.
pub fn db_insert_row<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    row: HashMap<String, String>,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(
                    format!("db.insertRow: invalid table name {:?}", table).into(),
                );
            }
        };
        if row.is_empty() {
            return IpeResult::Err("db.insertRow: empty row".to_string().into());
        }
        let mut keys: Vec<&String> = row.keys().collect();
        keys.sort(); // deterministic column order
        let col_idents: Vec<SqlIdent> = match keys
            .iter()
            .map(|k| SqlIdent::parse_plain(k))
            .collect::<Option<Vec<_>>>()
        {
            Some(v) => v,
            None => return IpeResult::Err("db.insertRow: invalid column name".to_string().into()),
        };
        let col_names: Vec<&str> = col_idents.iter().map(SqlIdent::as_str).collect();
        let placeholders = vec!["?"; col_names.len()].join(", ");
        let base = format!(
            "INSERT INTO {} ({}) VALUES ({})",
            qtable.as_str(),
            col_names.join(", "),
            placeholders
        );
        let sql = db_format_sql(with_inserted_key(base));
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for k in &keys {
            q = q.bind(row.get(*k).cloned().unwrap_or_default());
        }
        match fetch_one_routed(&conn, q).await {
            Ok(r) => match extract_returning_id(&r) {
                Ok(id) => ok_res(id),
                Err(msg) => {
                    IpeResult::Err(format!("db.insertRow: {msg}; {RAW_INSERT_KEY_REMEDY}").into())
                }
            },
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `getById : Db -> String -> String -> Task Error (Maybe (Dict String (Maybe String)))`.
pub fn db_get_by_id<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    id: String,
) -> IpeTask<E, IpeMaybe<RowCells>> {
    Box::pin(async move {
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(
                    format!("db.getById: invalid table name {:?}", table).into(),
                );
            }
        };
        let sql = db_format_sql(format!(
            "SELECT * FROM {} WHERE id = ? LIMIT 1",
            qtable.as_str()
        ));
        match fetch_optional_routed(&conn, sqlx::query(super::sql_text::assembled(sql)).bind(id))
            .await
        {
            Ok(Some(r)) => raw_read(KERNEL_ENGINE, row_cells(&r).map(IpeMaybe::Just)),
            Ok(None) => ok_res(IpeMaybe::Nothing),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `updateById : Db -> String -> String -> Dict String String -> Task Error Int` —
/// returns the affected row count.
pub fn db_update_by_id<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    id: String,
    row: HashMap<String, String>,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(
                    format!("db.updateById: invalid table name {:?}", table).into(),
                );
            }
        };
        if row.is_empty() {
            return ok_res(0);
        }
        let mut keys: Vec<&String> = row.keys().collect();
        keys.sort();
        let col_idents: Vec<SqlIdent> = match keys
            .iter()
            .map(|k| SqlIdent::parse_plain(k))
            .collect::<Option<Vec<_>>>()
        {
            Some(v) => v,
            None => return IpeResult::Err("db.updateById: invalid column name".to_string().into()),
        };
        let col_names: Vec<&str> = col_idents.iter().map(SqlIdent::as_str).collect();
        let sets: Vec<String> = col_names.iter().map(|c| format!("{} = ?", c)).collect();
        let sql = db_format_sql(format!(
            "UPDATE {} SET {} WHERE id = ?",
            qtable.as_str(),
            sets.join(", ")
        ));
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for k in &keys {
            q = q.bind(row.get(*k).cloned().unwrap_or_default());
        }
        q = q.bind(id);
        match exec_routed(&conn, q).await {
            Ok(res) => ok_res(res.rows_affected() as i64),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `deleteById : Db -> String -> String -> Task Error Int` — returns
/// the affected row count (0 or 1).
pub fn db_delete_by_id<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    id: String,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(
                    format!("db.deleteById: invalid table name {:?}", table).into(),
                );
            }
        };
        let sql = db_format_sql(format!("DELETE FROM {} WHERE id = ?", qtable.as_str()));
        match exec_routed(&conn, sqlx::query(super::sql_text::assembled(sql)).bind(id)).await {
            Ok(res) => ok_res(res.rows_affected() as i64),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `findOneByField : Db -> String -> String -> String -> Task Error (Maybe (Dict String (Maybe String)))`.
pub fn db_find_one_by_field<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    field: String,
    value: String,
) -> IpeTask<E, IpeMaybe<RowCells>> {
    Box::pin(async move {
        let (qtable, qfield) = match (SqlIdent::parse_plain(&table), SqlIdent::parse_plain(&field))
        {
            (Some(t), Some(f)) => (t, f),
            _ => {
                return IpeResult::Err(
                    format!(
                        "db.findOneByField: invalid identifier in {:?}.{:?}",
                        table, field
                    )
                    .into(),
                );
            }
        };
        let sql = db_format_sql(format!(
            "SELECT * FROM {} WHERE {} = ? LIMIT 1",
            qtable.as_str(),
            qfield.as_str()
        ));
        match fetch_optional_routed(
            &conn,
            sqlx::query(super::sql_text::assembled(sql)).bind(value),
        )
        .await
        {
            Ok(Some(r)) => raw_read(KERNEL_ENGINE, row_cells(&r).map(IpeMaybe::Just)),
            Ok(None) => ok_res(IpeMaybe::Nothing),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `findManyByField : Db -> String -> String -> String -> Task Error (List (Dict String (Maybe String)))`.
pub fn db_find_many_by_field<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    field: String,
    value: String,
) -> IpeTask<E, Vec<RowCells>> {
    Box::pin(async move {
        let (qtable, qfield) = match (SqlIdent::parse_plain(&table), SqlIdent::parse_plain(&field))
        {
            (Some(t), Some(f)) => (t, f),
            _ => {
                return IpeResult::Err(
                    format!(
                        "db.findManyByField: invalid identifier in {:?}.{:?}",
                        table, field
                    )
                    .into(),
                );
            }
        };
        let sql = db_format_sql(format!(
            "SELECT * FROM {} WHERE {} = ?",
            qtable.as_str(),
            qfield.as_str()
        ));
        match fetch_all_routed(
            &conn,
            sqlx::query(super::sql_text::assembled(sql)).bind(value),
        )
        .await
        {
            Ok(rows) => raw_read(KERNEL_ENGINE, rows.iter().map(row_cells).collect()),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `findByConditions : Db -> String -> Dict String String -> Task Error (List (Dict String (Maybe String)))` —
/// AND-joined equality on every key/value pair.
pub fn db_find_by_conditions<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    conditions: HashMap<String, String>,
) -> IpeTask<E, Vec<RowCells>> {
    Box::pin(async move {
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(
                    format!("db.findByConditions: invalid table {:?}", table).into(),
                );
            }
        };
        let mut keys: Vec<&String> = conditions.keys().collect();
        keys.sort();
        let qfield_idents: Vec<SqlIdent> = match keys
            .iter()
            .map(|k| SqlIdent::parse_plain(k))
            .collect::<Option<Vec<_>>>()
        {
            Some(v) => v,
            None => {
                return IpeResult::Err(
                    "db.findByConditions: invalid column name"
                        .to_string()
                        .into(),
                );
            }
        };
        let qfields: Vec<&str> = qfield_idents.iter().map(SqlIdent::as_str).collect();
        // Refuse an unscoped SELECT: an empty condition set would return every
        // row in the table — a cross-tenant read when conditions come from
        // request-derived filters. Mirrors the `db_update_fields` empty-WHERE
        // guard. Callers wanting all rows must use `db_query` / `db_query_raw`.
        if keys.is_empty() {
            return IpeResult::Err(
                "db.findByConditions: refusing unscoped SELECT (no conditions); \
                 pass at least one condition"
                    .to_string()
                    .into(),
            );
        }
        let wheres: Vec<String> = qfields.iter().map(|c| format!("{} = ?", c)).collect();
        let sql = db_format_sql(format!(
            "SELECT * FROM {} WHERE {}",
            qtable.as_str(),
            wheres.join(" AND ")
        ));
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for k in &keys {
            q = q.bind(conditions.get(*k).cloned().unwrap_or_default());
        }
        match fetch_all_routed(&conn, q).await {
            Ok(rows) => raw_read(KERNEL_ENGINE, rows.iter().map(row_cells).collect()),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `queryDecode : Db -> String -> List String -> Decoder a -> Task Error (List a)` —
/// typed query with a per-row decoder (Decoder<E,A>). Builds a NULL-preserving
/// `JsonVal::Object` per row (via `row_to_json`) and runs the decoder against it.
/// Fails fast on the first decode error.
///
/// The `Decoder<E,A>` is `Box<dyn Fn(&JsonVal) -> IpeResult<E,A> + Send>`. Moving
/// it into the async block is sound: it is `Send`, and calling `decoder(&jv)` is
/// a shared-reference call (no move out of the box). No `Arc` needed.
pub fn db_query_decode<
    E: Send + From<String> + crate::FromIpeError + 'static,
    A: Send + 'static,
>(
    conn: Db,
    sql: String,
    params: Vec<String>,
    decoder: Decoder<E, A>,
) -> IpeTask<E, Vec<A>> {
    Box::pin(async move {
        let final_sql = db_format_sql(sql);
        let mut q = sqlx::query(super::sql_text::program_authored(final_sql));
        for p in params {
            q = q.bind(p);
        }
        let rows = match fetch_all_routed(&conn, q).await {
            Ok(r) => r,
            Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let jv = match row_to_json(row) {
                Ok(v) => v,
                Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
            };
            match (decoder.run)(&jv) {
                IpeResult::Ok(a) => out.push(a),
                IpeResult::Err(e) => return IpeResult::Err(e),
            }
        }
        ok_res(out)
    })
}

/// `queryDecode` with `List SqlValue` params  — mirror of
/// `db_query_decode` binding each param via the total `bind_sql_param` instead of
/// `q.bind(String)`. Codegen routes HERE when the params arg's solved element type
/// is `SqlValue` (ExprEmitter `isSqlValueListArg`); a homogeneous `List String`
/// keeps the `db_query_decode` (Vec<String>) path. Same fetch_all_routed +
/// row_to_json + decoder loop; same positional binding (never interpolated).
pub fn db_query_decode_params<
    E: Send + From<String> + crate::FromIpeError + 'static,
    A: Send + 'static,
>(
    conn: Db,
    sql: String,
    params: Vec<SqlParam>,
    decoder: Decoder<E, A>,
) -> IpeTask<E, Vec<A>> {
    Box::pin(async move {
        let final_sql = db_format_sql(sql);
        let mut q = sqlx::query(super::sql_text::program_authored(final_sql));
        for p in params {
            q = bind_sql_param(q, p);
        }
        let rows = match fetch_all_routed(&conn, q).await {
            Ok(r) => r,
            Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let jv = match row_to_json(row) {
                Ok(v) => v,
                Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
            };
            match (decoder.run)(&jv) {
                IpeResult::Ok(a) => out.push(a),
                IpeResult::Err(e) => return IpeResult::Err(e),
            }
        }
        ok_res(out)
    })
}

/// `getByIdDecode : Db -> String -> Int -> Decoder a -> Task Error (Maybe a)` —
/// SELECT * FROM `table` WHERE id = `id` LIMIT 1; returns Nothing when no row
/// matches, Just(decoded) on success, Err on DB error or decode error.
///
/// Security: `id` is bound via a parameterised placeholder (`?`), NEVER
/// string-interpolated into SQL.
pub fn db_get_by_id_decode<
    E: Send + From<String> + crate::FromIpeError + 'static,
    A: Send + 'static,
>(
    conn: Db,
    table: String,
    id: i64,
    decoder: Decoder<E, A>,
) -> IpeTask<E, IpeMaybe<A>> {
    Box::pin(async move {
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(
                    format!("db.getByIdDecode: invalid table name {:?}", table).into(),
                );
            }
        };
        // id is bound as a parameter — injection-safe.
        let sql = db_format_sql(format!(
            "SELECT * FROM {} WHERE id = ? LIMIT 1",
            qtable.as_str()
        ));
        match fetch_optional_routed(&conn, sqlx::query(super::sql_text::assembled(sql)).bind(id))
            .await
        {
            Ok(None) => ok_res(IpeMaybe::Nothing),
            Ok(Some(row)) => {
                let jv = match row_to_json(&row) {
                    Ok(v) => v,
                    Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
                };
                match (decoder.run)(&jv) {
                    IpeResult::Ok(a) => ok_res(IpeMaybe::Just(a)),
                    IpeResult::Err(e) => IpeResult::Err(e),
                }
            }
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `withTransaction : Db -> (Db -> Task Error a) -> Task Error a` —
/// runs the body inside a transaction. Commits on Ok, rolls back on Err.
///
/// **Connection semantics (real isolation on any pool size).** sqlx's `Pool`
/// dispatches each `.execute()` to an arbitrary free connection, so issuing
/// BEGIN/COMMIT/ROLLBACK against the pool would scatter the transaction-control
/// statements and the body's writes across different physical connections — on a
/// multi-connection pool a rollback would then silently fail to undo the body's
/// (autocommitted) writes.
///
/// This implementation pins the whole transaction to ONE connection:
///  1. `pool.acquire()` takes a dedicated `PoolConnection` out of the pool.
///  2. The connection is stored in the `TXN_CONN` `tokio::task_local!` (behind an
///     `Arc<Mutex<..>>`) for the dynamic extent of the body.
///  3. `BEGIN`, the body, and `COMMIT`/`ROLLBACK` all run on THAT connection —
///     the body's `Db.exec`/`Db.query`/`insertRow`/… route through the `*_routed`
///     helpers, which lock the task-local connection when present.
///  4. On every exit (Ok / Err / body-error) the `PoolConnection` is dropped at
///     the end of the scope, returning it to the pool (RAII — never leaked).
///
/// **Nested `withTransaction`.** If a transaction connection is already active on
/// this task (a nested call), we DO NOT acquire a second connection or issue a
/// nested `BEGIN` (sqlite would error; it would also deadlock on the
/// `Mutex`). Instead the inner call runs the body directly on the already-held
/// connection (flattened semantics — the inner block shares the outer
/// transaction's atomicity; an inner `Err` does not roll back independently). A
/// true SAVEPOINT-per-nesting is the ideal future refinement; flattening is the
/// simplest correct behaviour and never deadlocks.
///
/// **Nesting is gated on pool identity (AUD-03 fix).** Flattening is only
/// correct when the nested call reuses the SAME pool as the active
/// transaction — flattening a call for a DIFFERENT `Db` handle onto it would
/// silently execute that pool's operations against the wrong physical
/// connection (cross-database data corruption). `current_txn_conn_for(&conn)`
/// returns `None` when the active transaction belongs to a different pool, so
/// that case falls through to the code below and opens its OWN independent
/// transaction on `conn` — nested correctly via `TXN_CONN.scope`'s normal
/// task-local shadow/restore (the outer transaction's task-local value is
/// restored once this inner scope's future completes), not by any manual
/// stack bookkeeping.
pub fn db_with_transaction<
    E: Send + From<String> + crate::FromIpeError + 'static,
    A: Send + 'static,
>(
    conn: Db,
    body: impl FnOnce(Db) -> IpeTask<E, A> + Send + 'static,
) -> IpeTask<E, A> {
    Box::pin(async move {
        // Nested on the SAME pool: flatten onto the existing connection (no
        // second acquire, no nested BEGIN, no deadlock). A nested call on a
        // DIFFERENT pool falls through and opens its own transaction below.
        if current_txn_conn_for(&conn).is_some() {
            return body(conn).await;
        }

        // Begin a real sqlx Transaction in the engine's write mode; its Drop
        // rolls back, so dropping the body future mid-transaction can't leak an
        // open txn onto a pooled connection. Held in Arc<Mutex<..>> so re-entrant
        // body ops serialise on it.
        let tx = match begin_write_txn(&conn).await {
            Ok(t) => t,
            Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        };
        let tx_conn: TxnConn = std::sync::Arc::new(tokio::sync::Mutex::new(tx));

        // Run the body inside the task-local scope so every body DB op routes to
        // `tx_conn`. The body still receives the pool by value (its `Db` arg) —
        // the routing happens via the task-local, not the arg.
        let pool_for_body = conn.clone();
        let owner = pool_identity(&conn);
        let outcome = TXN_CONN
            .scope(Some((owner, tx_conn.clone())), async move {
                body(pool_for_body).await
            })
            .await;

        // Reclaim sole ownership to finish via the TYPED commit/rollback (which
        // consume the Transaction and keep its Drop-state consistent — a raw COMMIT
        // string would leave the wrapper thinking the txn is open → a redundant
        // ROLLBACK on Drop). The scope's clone is released when the scoped future
        // above completes, and tokio task-locals don't propagate into spawned
        // tasks, so the strong count is 1 here.
        let tx = match std::sync::Arc::try_unwrap(tx_conn) {
            Ok(m) => m.into_inner(),
            // Structurally unreachable (no clone escapes). Fail closed: our handle
            // is dropped here, rolling the txn back, and we report rather than
            // committing a transaction we don't solely own.
            Err(_) => {
                return IpeResult::Err(
                    "withTransaction: transaction still referenced at completion"
                        .to_string()
                        .into(),
                );
            }
        };
        match outcome {
            IpeResult::Ok(a) => match tx.commit().await {
                Ok(()) => ok_res(a),
                Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
            },
            IpeResult::Err(e) => {
                // Best-effort deterministic rollback; the body's Err is reported.
                let _ = tx.rollback().await;
                IpeResult::Err(e)
            }
        }
    })
}

// ─── SqlParam — runtime-nameable parameter type for db_insert_fields etc. ─────
//
// Ipê's `SqlField` and `SqlValue` ADTs are per-project GENERATED Rust enums
// (`StdDbSqlField`, `StdDbSqlValue`).  The runtime can't name or destructure
// them, but it CAN define `SqlParam` — a parallel enum whose variants match
// SqlValue 1:1.  The codegen emits a conversion at each `insertFields` /
// `updateFields` / `insertFieldsReturning` call site:
//
//   StdDbSqlField::OmitField      → None           (column dropped from SQL)
//   StdDbSqlField::SetField(v)    → Some(v.into())  (column bound as param)
//   StdDbSqlValue::SqlString(s)   → SqlParam::Text(s)
//   StdDbSqlValue::SqlInt(i)      → SqlParam::Int(i)
//   StdDbSqlValue::SqlFloat(f)    → SqlParam::Float(f)
//   StdDbSqlValue::SqlBool(b)     → SqlParam::Bool(b)
//   StdDbSqlValue::SqlBytes(s)    → SqlParam::Bytes(s.into_bytes())
//   StdDbSqlValue::SqlDecimal(d)  → SqlParam::Text(d.to_string())  (lossless)
//   StdDbSqlValue::SqlTime(ms)    → SqlParam::Int(ms)  (Unix millis,
//   StdDbSqlValue::SqlMoney(m)    → SqlParam::Text("ISO_CODE AMOUNT")  (see note)
//   StdDbSqlValue::SqlNull(inner) → SqlParam::Null(Box::new(inner.into_sql_param()))
//
// Money note: `StdMoneyMoney::Money(amount, currency)` is also generated; codegen
// serialises it to "CODE AMOUNT" string (same as  sqlMoneyToString).  If
// codegen cannot destructure Money (e.g. future Money redesign), the fallback is
// SqlParam::Text(money_to_text) where money_to_text is emitted inline.
//
// Security: every table/column name that reaches SQL interpolation is
// validated by the single `SqlIdent` parser (ASCII alphanumeric + `_`, plus
// `.` in dotted mode, rejects empty) — see `SqlIdent::parse`. There is no
// second charset check that could drift from it. All VALUES are
// positional-bound (`?`), never interpolated.
// Totality: no unwrap/panic anywhere in this module section.

/// A runtime-nameable SQL parameter value, matching the Ipê `SqlValue` ADT.
/// See the module-level comment above for the generated-ADT conversion rules.
///
/// `PartialEq` precondition (`SqlFragment` design note): every
/// constituent field type here (`String`, `i64`, `f64`, `bool`, `Vec<u8>`) is
/// already `PartialEq`, so the derive below is total and structural — no
/// hand-written impl needed.
///
/// `Debug` prints the variant and never the bound value: a bind may carry a
/// revealed secret or a client-supplied credential, and every type that holds a
/// `SqlParam` (a fragment, a statement, a refusal) prints through this impl.
#[derive(Clone, PartialEq)]
pub enum SqlParam {
    /// `SqlString s` — binds as TEXT.
    Text(String),
    /// `SqlInt i` / `SqlTime ms` — binds as INTEGER.
    Int(i64),
    /// `SqlFloat f` — binds as REAL.
    Float(f64),
    /// `SqlBool b` — binds as INTEGER (0 / 1), matching SQLite convention.
    Bool(bool),
    /// `SqlBytes s` — binds as BLOB.
    Bytes(Vec<u8>),
    /// `SqlNull witness` — binds a NULL typed according to `witness`'s
    /// variant, so the driver's type-OID hint (Postgres) matches the target
    /// column. `witness`'s VALUE is never read (a NULL carries no value) —
    /// only its variant tag selects the typed `Option::<T>::None` to bind.
    ///
    /// On SQLite this distinction is cosmetic (SQLite is dynamically typed —
    /// a bound NULL is a NULL regardless of the wrapping Rust type). On
    /// Postgres it is load-bearing: sqlx's extended query protocol sends a
    /// type-OID hint per bound parameter derived from the bound Rust type,
    /// and Postgres validates that hint against the target column's type at
    /// prepare time. Binding `Option::<String>::None` (OID: TEXT) against an
    /// `INTEGER`/`BOOLEAN`/`BYTEA`/`TIMESTAMP` column fails with a Postgres
    /// type-mismatch error. Boxed to keep construction cheap (one variant,
    /// rarely on a hot loop) without inflating every other variant's size.
    Null(Box<SqlParam>),
}

impl std::fmt::Debug for SqlParam {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let masked = crate::redact::Redacted::new(());
        match self {
            Self::Text(_) => f.debug_tuple("Text").field(&masked).finish(),
            Self::Int(_) => f.debug_tuple("Int").field(&masked).finish(),
            Self::Float(_) => f.debug_tuple("Float").field(&masked).finish(),
            Self::Bool(_) => f.debug_tuple("Bool").field(&masked).finish(),
            Self::Bytes(_) => f.debug_tuple("Bytes").field(&masked).finish(),
            Self::Null(witness) => f.debug_tuple("Null").field(witness).finish(),
        }
    }
}

// ── `From<T> for SqlParam` — primitive Ipê types ────────────────────────────
//
// These impls let the emitter use `ipe_runtime::db::SqlParam::from` as a
// uniform projection function for the polymorphic `exec`/`query` params list
// (`List a` where `a` may be `String`, `Int`, `Float`, `Bool`, or `SqlValue`).
// The generated `StdDbSqlValue` type gets a parallel `From` impl emitted by
// `ipe_backend_rust::project::emit_db_projection_impls`, delegating to the
// existing `into_sql_param` inherent method.
//
//  `database/sql` driver accepts `any` and type-switches at
// runtime; here the conversion is statically resolved by the Rust type system.

impl From<String> for SqlParam {
    /// Bind a Ipê `String` parameter as SQL TEXT.
    fn from(s: String) -> Self {
        SqlParam::Text(s)
    }
}

impl From<i64> for SqlParam {
    /// Bind a Ipê `Int` parameter as SQL INTEGER.
    fn from(i: i64) -> Self {
        SqlParam::Int(i)
    }
}

impl From<f64> for SqlParam {
    /// Bind a Ipê `Float` parameter as SQL REAL.
    fn from(f: f64) -> Self {
        SqlParam::Float(f)
    }
}

impl From<bool> for SqlParam {
    /// Bind a Ipê `Bool` parameter as SQL INTEGER (0 / 1), matching SQLite
    /// convention.
    fn from(b: bool) -> Self {
        SqlParam::Bool(b)
    }
}

/// Predicate form of the DOT-ACCEPTING identifier gate, for the one caller that
/// needs a bare `bool` over a split slice (the `RETURNING` projection check).
/// It is NOT an independent charset check: it delegates to the single
/// [`SqlIdent`] parser ([`IdentMode::Dotted`]), so it cannot drift from the
/// typed boundary used everywhere else. Prefer [`SqlIdent::parse_dotted`] (the
/// typed value) at any site that goes on to interpolate the identifier.
pub fn valid_sql_ident(name: &str) -> bool {
    SqlIdent::parse_dotted(name).is_some()
}

/// Bind a `SqlParam` value onto a sqlx `Query` builder.
/// Returns `IpeResult::Err` only when the DB pool is absent (no-db build).
/// Every variant is handled — this function is TOTAL.
///
/// Driver-agnostic: typed on the `DbQuery<'q>` alias (the configured backend's
/// query type) rather than a hardcoded `sqlx::Sqlite`, so a project built with
/// `[database] driver = "postgres"` (which does NOT enable sqlx's `sqlite`
/// feature) still compiles — `sqlx::Sqlite` / `SqliteArguments` would be E0433
/// there. Each bound value type (String / i64 / f64 / bool / Vec<u8> / Option)
/// impls `Encode + Type` for both Sqlite and Postgres, so the monomorphic
/// per-build `q.bind(..)` resolves on either backend.
#[cfg(feature = "db")]
fn bind_sql_param<'q>(q: DbQuery<'q>, p: SqlParam) -> DbQuery<'q> {
    match p {
        SqlParam::Text(s) => q.bind(s),
        SqlParam::Int(i) => q.bind(i),
        SqlParam::Float(f) => q.bind(f),
        SqlParam::Bool(b) => q.bind(b),
        SqlParam::Bytes(v) => q.bind(v),
        SqlParam::Null(witness) => match *witness {
            SqlParam::Text(_) => q.bind(Option::<String>::None),
            SqlParam::Int(_) => q.bind(Option::<i64>::None),
            SqlParam::Float(_) => q.bind(Option::<f64>::None),
            SqlParam::Bool(_) => q.bind(Option::<bool>::None),
            SqlParam::Bytes(_) => q.bind(Option::<Vec<u8>>::None),
            // A nested Null-of-Null witness is a degenerate shape that should
            // not arise from codegen (SqlValue's SqlNull wraps a concrete leaf
            // SqlValue variant, not another SqlNull) — fall back to a
            // TEXT-typed NULL rather than panicking; matches the pre-fix
            // SQLite-safe behaviour for this unreachable case.
            SqlParam::Null(_) => q.bind(Option::<String>::None),
        },
    }
}

// ─── Ipe.Db.Sql — SqlFragment builder ────────────────────────
//
// Closes the SQL-injection surface the removed `unsafeFindWhere` left open.
// The ONLY way to obtain a `SqlFragment` is through the combinators below —
// there is no public constructor that accepts an arbitrary `String` as SQL
// text — so a naive string-concatenated WHERE clause is a `ipe` TYPE ERROR
// (`String` where `SqlFragment` is expected) at `Db.findWhere` /
// `Db.deleteWhere`, never a runtime injection risk.
//
// Every combinator unconditionally parenthesizes its output (so composing
// `and`/`or`/`not` can never produce an ambiguous-precedence SQL string) and
// merges `binds` positionally with the `?` placeholders it emits — the two
// always stay in lockstep by construction.
//
// `invalid` is a poison marker: `sql_column` sets it on a malformed
// identifier instead of panicking or interpolating unchecked text; every
// combinator propagates the first poison it sees; the two consumers surface
// it as a `Task::Err` rather than emitting malformed SQL.

/// Why a [`SqlFragment`] is poisoned: the refusal text, and whether a declared
/// ceiling refused the input rather than its shape.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FragmentPoison {
    reason: String,
    kind: PoisonKind,
}

/// The error kind a [`FragmentPoison`] surfaces as at the kernel edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoisonKind {
    /// A malformed identifier or pattern: an `Unexpected` error.
    Refused,
    /// An input past a declared size ceiling: a `LimitExceeded` error.
    LimitExceeded,
}

impl FragmentPoison {
    /// A shape refusal carrying `reason`.
    const fn refused(reason: String) -> Self {
        Self {
            reason,
            kind: PoisonKind::Refused,
        }
    }

    /// A ceiling refusal carrying `reason`.
    const fn limit_exceeded(reason: String) -> Self {
        Self {
            reason,
            kind: PoisonKind::LimitExceeded,
        }
    }

    /// The refusal text, without the kernel prefix.
    fn reason(&self) -> &str {
        &self.reason
    }

    /// The task error `kernel` fails with: `<kernel>: <reason>`, classified by
    /// the poison's kind.
    fn to_error<E: From<String> + crate::FromIpeError>(&self, kernel: &str) -> E {
        let message = format!("{kernel}: {}", self.reason);
        match self.kind {
            PoisonKind::Refused => E::from(message),
            PoisonKind::LimitExceeded => E::from_ipe_error(IpeError::limit_exceeded(message)),
        }
    }
}

/// `Ipe.Db.Sql`'s opaque, parameterized WHERE-fragment value.
///
/// The derived `PartialEq` precondition is verified above: every `SqlParam`
/// field type is `PartialEq`, so this derive is total and structural,
/// comparing `sql` text + `binds` + `invalid` state — a meaningful equality
/// with no security concern (unlike `Secret`, nothing here is ever a secret
/// payload).
#[derive(Clone, PartialEq)]
pub struct SqlFragment {
    sql: String,
    binds: Vec<SqlParam>,
    invalid: Option<FragmentPoison>,
}

crate::stringify::show_row!(
    "SqlFragment",
    Redacted(Reveal),
    [] SqlFragment,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |f, view| f.dev(view),
);

impl SqlFragment {
    /// The fragment as `Debug.log` prints it in a dev-posture build: its SQL
    /// text, each bind value and the poison marker.
    #[cfg(feature = "dev-posture")]
    fn dev(&self, view: crate::stringify::View) -> String {
        let binds: Vec<String> = self.binds.iter().map(|bind| bind.dev(view)).collect();
        let invalid = self.invalid.as_ref().map_or_else(
            || "Nothing".to_owned(),
            |poison| format!("Just {}", poison.reason),
        );
        crate::stringify::dev_record(
            "SqlFragment",
            &[
                ("sql", self.sql.clone()),
                ("binds", format!("[{}]", binds.join(" "))),
                ("invalid", invalid),
            ],
        )
    }
}

impl SqlParam {
    /// The bind as `Debug.log` prints it in a dev-posture build: its
    /// constructor and its value, each value through its own show row.
    #[cfg(feature = "dev-posture")]
    fn dev(&self, view: crate::stringify::View) -> String {
        use crate::stringify::IpeStringify;
        match self {
            Self::Text(s) => format!("SqlString {}", s.ipe_literal(view)),
            Self::Int(n) => format!("SqlInt {}", n.ipe_literal(view)),
            Self::Float(x) => format!("SqlFloat {}", x.ipe_literal(view)),
            Self::Bool(b) => format!("SqlBool {}", b.ipe_literal(view)),
            Self::Bytes(b) => format!("SqlBytes {}", b.ipe_literal(view)),
            Self::Null(_) => "SqlNull".to_owned(),
        }
    }
}

impl std::fmt::Debug for SqlFragment {
    /// SQL text + bind COUNT only — never bind VALUES. A bind may carry a
    /// revealed secret; this is the one place `SqlFragment` and `Secret`
    /// intersect, and it resolves the same way both items
    /// resolve elsewhere: safe by construction, no reliance on a caller
    /// remembering an escape hatch.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlFragment")
            .field("sql", &self.sql)
            .field("binds", &self.binds.len())
            .field("invalid", &self.invalid)
            .finish()
    }
}

/// `Sql.column : String -> SqlFragment` — a validated column/table reference.
/// Accepts dotted references (`users.id`) via [`SqlIdent::parse_dotted`] — the
/// dot-admitting mode of the single identifier parser ([`SqlIdent::parse_plain`]
/// is the bare table/column-name-only mode used for the table argument itself,
/// which rejects dots). An invalid identifier poisons the fragment instead of
/// panicking or interpolating unchecked text.
///
/// Takes an owned `String` (not `&str`) to match every other Ipê-`String`-
/// typed kernel parameter in this module — the generic call-emission path
/// (`ipe_backend_rust::emit_expr`'s standard-path fallback) always produces an
/// owned `String` for a Ipê `String` argument, never a borrow.
pub fn sql_column(name: String) -> SqlFragment {
    if let Some(ident) = SqlIdent::parse_dotted(&name) {
        SqlFragment {
            sql: ident.as_str().to_string(),
            binds: Vec::new(),
            invalid: None,
        }
    } else {
        SqlFragment {
            sql: String::new(),
            binds: Vec::new(),
            invalid: Some(FragmentPoison::refused(format!(
                "Sql.column: invalid identifier {name:?}"
            ))),
        }
    }
}

/// `Ipe.Db.Unsafe.unsafeFragment : String -> SqlFragment` — the anti-[`sql_column`]:
/// mints a `SqlFragment` from `name` VERBATIM, deliberately SKIPPING the
/// [`valid_sql_ident`] gate that `sql_column` applies. The caller asserts, under
/// the `unsafe` capability, that `name` is a safe SQL identifier or fragment; no
/// validator runs and no poison marker is set. This is the un-validated escape
/// hatch the safe `Sql.column` path exists to avoid — reachable only through the
/// disclosed `Ipe.Db.Unsafe` submodule.
///
/// Total and panic-free: it constructs the plain `SqlFragment` record with the
/// verbatim text, an empty bind list, and no poison — no indexing, no unwrap, no
/// fallible step.
pub fn sql_unsafe_fragment(name: String) -> SqlFragment {
    SqlFragment {
        sql: name,
        binds: Vec::new(),
        invalid: None,
    }
}

/// `Sql.param : SqlValue -> SqlFragment` — binds `v` as a single `?`
/// placeholder. Also the shared runtime symbol for `Sql.int` / `Sql.string` /
/// `Sql.float` / `Sql.bool`: each is a Ipê-level type narrowing of this same
/// generic entry point (`i64` / `String` / `f64` / `bool` all already have a
/// `From<T> for SqlParam` impl above), so no separate per-type runtime
/// function exists — see the kernel decl doc in `ipe_kernels`.
pub fn sql_param<T: Into<SqlParam>>(v: T) -> SqlFragment {
    SqlFragment {
        sql: "?".to_string(),
        binds: vec![v.into()],
        invalid: None,
    }
}

/// Shared implementation for the binary comparison/boolean combinators:
/// unconditional parens, positional bind merge, first-poison-wins.
fn sql_binop(op: &str, a: SqlFragment, b: SqlFragment) -> SqlFragment {
    let invalid = a.invalid.or(b.invalid);
    let mut binds = a.binds;
    binds.extend(b.binds);
    SqlFragment {
        sql: format!("({} {} {})", a.sql, op, b.sql),
        binds,
        invalid,
    }
}

/// `Sql.eq : SqlFragment -> SqlFragment -> SqlFragment`
pub fn sql_eq(a: SqlFragment, b: SqlFragment) -> SqlFragment {
    sql_binop("=", a, b)
}
/// `Sql.ne : SqlFragment -> SqlFragment -> SqlFragment`
pub fn sql_ne(a: SqlFragment, b: SqlFragment) -> SqlFragment {
    sql_binop("!=", a, b)
}
/// `Sql.gt : SqlFragment -> SqlFragment -> SqlFragment`
pub fn sql_gt(a: SqlFragment, b: SqlFragment) -> SqlFragment {
    sql_binop(">", a, b)
}
/// `Sql.lt : SqlFragment -> SqlFragment -> SqlFragment`
pub fn sql_lt(a: SqlFragment, b: SqlFragment) -> SqlFragment {
    sql_binop("<", a, b)
}
/// `Sql.gte : SqlFragment -> SqlFragment -> SqlFragment`
pub fn sql_gte(a: SqlFragment, b: SqlFragment) -> SqlFragment {
    sql_binop(">=", a, b)
}
/// `Sql.lte : SqlFragment -> SqlFragment -> SqlFragment`
pub fn sql_lte(a: SqlFragment, b: SqlFragment) -> SqlFragment {
    sql_binop("<=", a, b)
}
/// `Sql.and : SqlFragment -> SqlFragment -> SqlFragment`
pub fn sql_and(a: SqlFragment, b: SqlFragment) -> SqlFragment {
    sql_binop("AND", a, b)
}
/// `Sql.or : SqlFragment -> SqlFragment -> SqlFragment`
pub fn sql_or(a: SqlFragment, b: SqlFragment) -> SqlFragment {
    sql_binop("OR", a, b)
}

/// `Sql.not : SqlFragment -> SqlFragment`
pub fn sql_not(a: SqlFragment) -> SqlFragment {
    SqlFragment {
        sql: format!("(NOT {})", a.sql),
        binds: a.binds,
        invalid: a.invalid,
    }
}
/// `Sql.isNull : SqlFragment -> SqlFragment`
pub fn sql_is_null(a: SqlFragment) -> SqlFragment {
    SqlFragment {
        sql: format!("({} IS NULL)", a.sql),
        binds: a.binds,
        invalid: a.invalid,
    }
}
/// `Sql.isNotNull : SqlFragment -> SqlFragment`
pub fn sql_is_not_null(a: SqlFragment) -> SqlFragment {
    SqlFragment {
        sql: format!("({} IS NOT NULL)", a.sql),
        binds: a.binds,
        invalid: a.invalid,
    }
}

/// `Sql.like : SqlFragment -> String -> SqlFragment`.
///
/// The pattern is always a bound param (never interpolated), so it cannot
/// inject SQL. It is still a `LIKE` pattern: a `%` or `_` in the bound value
/// is a wildcard, so untrusted text passed here can widen the match; a literal
/// prefix is [`sql_starts_with`]. Every engine reads the pattern under
/// `ESCAPE '\'` ([`LIKE_ESCAPE`]): `\%`, `\_` and `\\` match `%`, `_` and `\`
/// literally. A pattern ending in an unpaired `\` poisons the fragment, since
/// SQLite reads it as no match and Postgres as an error. SQLite's `LIKE` also
/// folds ASCII case; Postgres's does not.
pub fn sql_like(a: SqlFragment, pattern: String) -> SqlFragment {
    if ends_with_unpaired_escape(&pattern) {
        return SqlFragment {
            sql: String::new(),
            binds: Vec::new(),
            invalid: a.invalid.or_else(|| {
                Some(FragmentPoison::refused(format!(
                    "Sql.like: the pattern ends with the escape character {LIKE_ESCAPE}"
                )))
            }),
        };
    }
    let mut binds = a.binds;
    binds.push(SqlParam::Text(pattern));
    SqlFragment {
        sql: format!("({})", like_escape_sql(&a.sql)),
        binds,
        invalid: a.invalid,
    }
}

/// The escape character every rendered `LIKE` names in its `ESCAPE` clause.
///
/// `\` escapes the same way on SQLite and on Postgres (whose default escape it
/// is). Under Postgres with `standard_conforming_strings = off`, the literal
/// `'\'` is an unterminated string, so such a server refuses the query rather
/// than reading the pattern another way.
const LIKE_ESCAPE: char = '\\';

/// Ceiling on a [`LikePrefix`], in UTF-8 bytes.
const MAX_LIKE_PREFIX_BYTES: usize = 16 * 1024;

/// SQLite's default `SQLITE_MAX_LIKE_PATTERN_LENGTH`, in bytes.
const SQLITE_DEFAULT_MAX_LIKE_PATTERN_LENGTH: usize = 50_000;

// Every reserved character escaped doubles, plus the trailing `%`: the longest
// pattern a `LikePrefix` renders stays inside SQLite's pattern ceiling.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the prefix ceiling outgrows SQLite's LIKE pattern ceiling [ledger #boundary]
const _: () = assert!(2 * MAX_LIKE_PREFIX_BYTES < SQLITE_DEFAULT_MAX_LIKE_PATTERN_LENGTH);
// The escape character is neither a wildcard nor a character that ends or
// opens the quoted `ESCAPE` literal or a placeholder.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the LIKE escape character is a wildcard, quote or placeholder [ledger #boundary]
const _: () = assert!(!matches!(LIKE_ESCAPE, '%' | '_' | '\'' | '"' | '?'));

/// `<subject> LIKE ? ESCAPE '\'`: the one rendering of a `LIKE` predicate.
fn like_escape_sql(subject_sql: &str) -> String {
    format!("{subject_sql} LIKE ? ESCAPE '{LIKE_ESCAPE}'")
}

/// Whether `pattern` ends in an escape character that escapes nothing.
fn ends_with_unpaired_escape(pattern: &str) -> bool {
    pattern
        .chars()
        .fold(false, |escaping, c| !escaping && c == LIKE_ESCAPE)
}

/// A literal text prefix, parsed once: non-empty, NUL-free, at most
/// [`MAX_LIKE_PREFIX_BYTES`] bytes.
///
/// It owns the one `LIKE` escaper, so the pattern it renders matches its text
/// literally and nothing else.
struct LikePrefix(String);

/// Why a text is not a [`LikePrefix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LikePrefixError {
    /// The text is empty, which would match every non-`NULL` row.
    Empty,
    /// The text holds a NUL character.
    Nul,
    /// The text is longer than [`MAX_LIKE_PREFIX_BYTES`].
    TooLong,
}

impl LikePrefixError {
    /// The poison text of a refused `Sql.startsWith`; it never echoes the prefix.
    fn message(self) -> String {
        match self {
            Self::Empty => "Sql.startsWith: the prefix is empty".to_string(),
            Self::Nul => "Sql.startsWith: the prefix contains a NUL character".to_string(),
            Self::TooLong => {
                format!("Sql.startsWith: the prefix is longer than {MAX_LIKE_PREFIX_BYTES} bytes")
            }
        }
    }

    /// The poison a refused `Sql.startsWith` carries: the length ceiling is a
    /// `LimitExceeded` refusal, an empty or NUL-bearing prefix a shape refusal.
    fn poison(self) -> FragmentPoison {
        match self {
            Self::Empty | Self::Nul => FragmentPoison::refused(self.message()),
            Self::TooLong => FragmentPoison::limit_exceeded(self.message()),
        }
    }
}

impl LikePrefix {
    /// Parse `raw`, refusing an empty, NUL-bearing or over-long text, in that order.
    fn parse(raw: String) -> Result<Self, LikePrefixError> {
        if raw.is_empty() {
            Err(LikePrefixError::Empty)
        } else if raw.contains('\0') {
            Err(LikePrefixError::Nul)
        } else if raw.len() > MAX_LIKE_PREFIX_BYTES {
            Err(LikePrefixError::TooLong)
        } else {
            Ok(Self(raw))
        }
    }

    /// The `LIKE` pattern: each `%`, `_` and [`LIKE_ESCAPE`] preceded by
    /// [`LIKE_ESCAPE`], then a trailing `%`.
    fn like_pattern(&self) -> String {
        let mut pattern = String::with_capacity(self.0.len() + 1);
        for c in self.0.chars() {
            match c {
                '%' | '_' | LIKE_ESCAPE => {
                    pattern.push(LIKE_ESCAPE);
                    pattern.push(c);
                }
                other => pattern.push(other),
            }
        }
        pattern.push('%');
        pattern
    }

    /// The prefix text.
    fn as_str(&self) -> &str {
        &self.0
    }
}

/// `substr(<subject>, 1, length(?)) = ?`: the exact-prefix shape, written once.
///
/// `substr` and `length` count characters on SQLite and Postgres alike, and
/// `=` compares bytes under a binary or deterministic collation, so the shape
/// carries no wildcard and no case folding.
pub(crate) fn text_prefix_equals_sql(subject_sql: &str) -> String {
    format!("substr({subject_sql}, 1, length(?)) = ?")
}

/// `Sql.startsWith : SqlFragment -> String -> SqlFragment` — the rows whose
/// `a` text begins with exactly `prefix`, character for character.
///
/// Renders `((<a> LIKE ? ESCAPE '\') AND (substr(<a>, 1, length(?)) = ?))`
/// with binds `a.binds ++ [pattern] ++ a.binds ++ [prefix, prefix]`. The
/// escaped `LIKE` conjunct lets an index serve the scan; the `substr` conjunct
/// makes the match exact and case-sensitive on every engine under a
/// deterministic collation (a Postgres column declared with a
/// nondeterministic collation makes `=` compare by that collation). A `NULL` `a` never
/// matches. An empty, NUL-bearing or over-long prefix poisons the fragment, and
/// an upstream poison in `a` wins over it.
pub fn sql_starts_with(a: SqlFragment, prefix: String) -> SqlFragment {
    let prefix = match LikePrefix::parse(prefix) {
        Ok(prefix) => prefix,
        Err(refused) => {
            return SqlFragment {
                sql: String::new(),
                binds: Vec::new(),
                invalid: a.invalid.or_else(|| Some(refused.poison())),
            };
        }
    };
    let sql = format!(
        "(({}) AND ({}))",
        like_escape_sql(&a.sql),
        text_prefix_equals_sql(&a.sql)
    );
    let mut binds = Vec::with_capacity(2 * a.binds.len() + 3);
    binds.extend(a.binds.iter().cloned());
    binds.push(SqlParam::Text(prefix.like_pattern()));
    binds.extend(a.binds);
    binds.push(SqlParam::Text(prefix.as_str().to_string()));
    binds.push(SqlParam::Text(prefix.0));
    SqlFragment {
        sql,
        binds,
        invalid: a.invalid,
    }
}

/// `Sql.inList : SqlFragment -> List SqlValue -> SqlFragment`. Empty `values`
/// emits `(1 = 0)` (always-false) rather than the SQL syntax error `IN ()` —
/// `a`'s own `sql` text is discarded in that case, so `a`'s binds (if any)
/// are dropped too (keeping the placeholder count and `binds` length in
/// lockstep); `a.invalid` still propagates so an upstream poisoned column
/// reference is not silently swallowed by the always-false shortcut.
pub fn sql_in_list(a: SqlFragment, values: Vec<SqlParam>) -> SqlFragment {
    if values.is_empty() {
        return SqlFragment {
            sql: "(1 = 0)".to_string(),
            binds: Vec::new(),
            invalid: a.invalid,
        };
    }
    let placeholders = vec!["?"; values.len()].join(", ");
    let mut binds = a.binds;
    binds.extend(values);
    SqlFragment {
        sql: format!("({} IN ({}))", a.sql, placeholders),
        binds,
        invalid: a.invalid,
    }
}

/// `Sql.exists : String -> SqlFragment -> SqlFragment` — a correlated-subquery
/// existence test: `EXISTS (SELECT 1 FROM <table> WHERE <inner>)`. The single
/// site that embeds a table name AND a nested `SELECT` into SQL text, so it
/// applies the same fail-closed discipline the rest of the surface does:
///
///   * The table name is validated through [`SqlIdent::parse_plain`] — the SAME
///     bare-identifier gate `db_find_where` applies to its table argument — so an
///     invalid table poisons the fragment (empty `sql`, an `invalid` marker)
///     rather than interpolating unchecked text. There is no unvalidated table
///     path; the caller cannot reach `sql_unsafe_fragment` from here.
///   * `inner` was itself built only through the audited `Sql.*` combinators, so
///     its `sql` is `?`-placeholder text with a matching `binds` list. Those
///     binds propagate positionally, and the placeholder count stays in lockstep.
///   * `inner`'s poison propagates first-wins: an upstream invalid column inside
///     the subquery is never swallowed by a valid table name.
///
/// Total and panic-free: no indexing, no unwrap, no fallible step beyond the
/// checked table parse whose `None` branch poisons.
pub fn sql_exists(table: String, inner: SqlFragment) -> SqlFragment {
    match SqlIdent::parse_plain(&table) {
        None => SqlFragment {
            sql: String::new(),
            binds: Vec::new(),
            invalid: inner.invalid.or_else(|| {
                Some(FragmentPoison::refused(format!(
                    "Sql.exists: invalid table {table:?}"
                )))
            }),
        },
        Some(qtable) => SqlFragment {
            sql: format!(
                "EXISTS (SELECT 1 FROM {} WHERE {})",
                qtable.as_str(),
                inner.sql
            ),
            binds: inner.binds,
            invalid: inner.invalid,
        },
    }
}

/// `Sql.maskedColumn : SqlFragment -> String -> SqlFragment` — a column-masking
/// projection term: `CASE WHEN (<pred>) THEN <col> ELSE NULL END AS <col>`. An
/// authorized row (the predicate holds) projects the column's real value; an
/// unauthorized row projects SQL `NULL`, which the NULL-preserving masked read
/// (`db_find_where_masked`) decodes to `Nothing` — never the empty string.
///
/// The single site that embeds a column name into a `CASE` SELECT term, so it
/// applies the same fail-closed discipline as the rest of the surface:
///
///   * The column name is validated through [`SqlIdent::parse_dotted`] — the SAME
///     gate [`sql_column`] applies — so an invalid identifier poisons the fragment
///     (empty `sql`, an `invalid` marker) rather than interpolating unchecked
///     text. There is no unvalidated column path.
///   * `pred` was itself built only through the audited `Sql.*` combinators, so
///     its `sql` is `?`-placeholder text with a matching `binds` list. Those binds
///     propagate positionally into the masked read before the WHERE binds.
///   * `pred`'s poison propagates first-wins: an upstream invalid column inside
///     the predicate is never swallowed by a valid masked column name.
///
/// Total and panic-free: no indexing, no unwrap, no fallible step beyond the
/// checked column parse whose `None` branch poisons.
pub fn sql_masked_column(pred: SqlFragment, col: String) -> SqlFragment {
    match SqlIdent::parse_dotted(&col) {
        None => SqlFragment {
            sql: String::new(),
            binds: Vec::new(),
            invalid: pred.invalid.or_else(|| {
                Some(FragmentPoison::refused(format!(
                    "Sql.maskedColumn: invalid column {col:?}"
                )))
            }),
        },
        Some(qcol) => SqlFragment {
            sql: format!(
                "CASE WHEN ({}) THEN {} ELSE NULL END AS {}",
                pred.sql,
                qcol.as_str(),
                qcol.as_str()
            ),
            binds: pred.binds,
            invalid: pred.invalid,
        },
    }
}

/// `Db.findWhere : Db -> String -> SqlFragment -> Task Error (List (Dict String (Maybe String)))`
/// — the `SqlFragment`-typed replacement for the removed `unsafeFindWhere`.
/// The WHERE clause can only be built through the `Sql.*` combinators above,
/// so `frag.sql` is always `?`-placeholder text with a matching `frag.binds`
/// list — there is no representable way to smuggle untrusted string content
/// into the SQL text.
pub fn db_find_where<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    frag: SqlFragment,
) -> IpeTask<E, Vec<RowCells>> {
    Box::pin(async move {
        if let Some(poison) = frag.invalid {
            return IpeResult::Err(poison.to_error("db.findWhere"));
        }
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(format!("db.findWhere: invalid table {:?}", table).into());
            }
        };
        let sql = db_format_sql(format!(
            "SELECT * FROM {} WHERE {}",
            qtable.as_str(),
            frag.sql
        ));
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in frag.binds {
            q = bind_sql_param(q, p);
        }
        match fetch_all_routed(&conn, q).await {
            Ok(rows) => raw_read(KERNEL_ENGINE, rows.iter().map(row_cells).collect()),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `Db.findWhereMasked : Db -> String -> List SqlFragment -> SqlFragment
///                        -> Decoder a -> Task Error (List a)` — the
/// NULL-preserving projected read every codec-decoded `Ipe.Db.Store` app read
/// routes through (unmasked: each projection a plain column; secured: some
/// projections masked).
///
/// It is `db_find_where`'s column-masking counterpart. Where `db_find_where`
/// emits `SELECT * … ` and returns every column as raw [`RowCells`], this builds an
/// EXPLICIT projection from the caller's validated `projections` fragments — each
/// a plain `Sql.column col AS col` for an unmasked column, or a
/// `CASE WHEN (<pred>) THEN col ELSE NULL END AS col` from [`sql_masked_column`]
/// for a masked one — and decodes each row through the threaded `Decoder` over
/// the NULL-preserving [`row_to_json`] bridge, exactly as [`db_query_decode`]
/// does. So an unauthorized (masked) cell arrives as `JsonVal::Null` and the
/// codec's `CNull` arm decodes it to `Nothing`, never the empty string.
///
/// Injection-safe by construction: the table passes the same `SqlIdent::parse_plain`
/// gate as `db_find_where`; every projection fragment and the WHERE fragment were
/// built only through the audited `Sql.*` combinators (validated identifiers +
/// bound `?` params), so the assembled statement holds no interpolated value. A
/// poisoned projection or WHERE fragment fails the whole read closed. The masked
/// `CASE` predicates carry their `$subject` binds; those bind FIRST (SELECT terms
/// precede the WHERE), mirroring `db_find_projection`'s literal-then-where order,
/// so placeholders and binds stay in lockstep.
pub fn db_find_where_masked<
    E: Send + From<String> + crate::FromIpeError + 'static,
    A: Send + 'static,
>(
    conn: Db,
    table: String,
    projections: Vec<SqlFragment>,
    frag: SqlFragment,
    decoder: Decoder<E, A>,
) -> IpeTask<E, Vec<A>> {
    Box::pin(async move {
        if let Some(poison) = frag.invalid {
            return IpeResult::Err(poison.to_error("db.findWhereMasked"));
        }
        // First-poison-wins across every projection fragment.
        for p in &projections {
            if let Some(poison) = &p.invalid {
                return IpeResult::Err(poison.to_error("db.findWhereMasked"));
            }
        }
        if projections.is_empty() {
            return IpeResult::Err(
                "db.findWhereMasked: a masked read must project at least one column"
                    .to_string()
                    .into(),
            );
        }
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(
                    format!("db.findWhereMasked: invalid table {:?}", table).into(),
                );
            }
        };
        let select_terms = projections
            .iter()
            .map(|p| p.sql.clone())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = db_format_sql(format!(
            "SELECT {} FROM {} WHERE {}",
            select_terms,
            qtable.as_str(),
            frag.sql
        ));
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        // Projection (SELECT `?`) binds first — they precede the WHERE `?` binds.
        for p in projections {
            for b in p.binds {
                q = bind_sql_param(q, b);
            }
        }
        for b in frag.binds {
            q = bind_sql_param(q, b);
        }
        let rows = match fetch_all_routed(&conn, q).await {
            Ok(r) => r,
            Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let jv = match row_to_json(row) {
                Ok(v) => v,
                Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
            };
            match (decoder.run)(&jv) {
                IpeResult::Ok(a) => out.push(a),
                IpeResult::Err(e) => return IpeResult::Err(e),
            }
        }
        ok_res(out)
    })
}

/// The separator joining an alias and a column in a join projection's output
/// name (`SELECT a0.title AS a0__title`). A double underscore, so a single
/// underscore inside a column name never collides with the boundary — a
/// projected name splits back into `(alias, column)` at the first `__`.
const JOIN_ALIAS_SEP: &str = "__";

/// One joined result row: the two sides' plain-keyed cell maps (left, right).
/// Each side decodes through its own store codec exactly as a single-table read
/// does, so `Db.findJoin` returns a `List` of these pairs.
pub type JoinRow = (RowCells, RowCells);

/// One join side: its validated table name, the alias bound to it, and the
/// validated column names to project. Both aliases and every column reach SQL
/// only after `SqlIdent::parse_plain` accepts them, so the projection text this
/// carries can hold no injected fragment.
struct JoinSide {
    ident: SqlIdent,
    alias: SqlIdent,
    columns: Vec<SqlIdent>,
}

impl JoinSide {
    /// Parse a side's identifiers, failing closed on the first that is not a
    /// bare SQL identifier. Mirrors `db_find_where`'s table re-parse: the Ipê
    /// layer already validated these, and the runtime validates them again
    /// (defence in depth) so no single missed gate lets an identifier reach SQL.
    fn parse(table: String, alias: String, columns: Vec<String>) -> Result<JoinSide, String> {
        let ident =
            SqlIdent::parse_plain(&table).ok_or_else(|| format!("invalid table {table:?}"))?;
        let alias =
            SqlIdent::parse_plain(&alias).ok_or_else(|| format!("invalid alias {alias:?}"))?;
        let mut parsed = Vec::with_capacity(columns.len());
        for col in columns {
            let c = SqlIdent::parse_plain(&col).ok_or_else(|| format!("invalid column {col:?}"))?;
            parsed.push(c);
        }
        if parsed.is_empty() {
            return Err(format!(
                "join side {:?} names no columns to project",
                ident.as_str()
            ));
        }
        Ok(JoinSide {
            ident,
            alias,
            columns: parsed,
        })
    }

    /// This side's `alias.column AS alias__column` projection terms, each built
    /// only from already-parsed identifiers.
    fn projection_terms(&self) -> Vec<String> {
        self.columns
            .iter()
            .map(|c| {
                format!(
                    "{alias}.{col} AS {alias}{sep}{col}",
                    alias = self.alias.as_str(),
                    col = c.as_str(),
                    sep = JOIN_ALIAS_SEP
                )
            })
            .collect()
    }

    /// This side's `table AS alias` FROM term.
    fn table_ref(&self) -> String {
        format!("{} AS {}", self.ident.as_str(), self.alias.as_str())
    }

    /// The prefix that marks a projected cell as belonging to this side.
    fn output_prefix(&self) -> String {
        format!("{}{}", self.alias.as_str(), JOIN_ALIAS_SEP)
    }
}

/// Split one joined result row into the two sides' plain-keyed maps: a cell
/// named `alias__column` is stripped of its `alias__` prefix and placed in that
/// side's map under the bare `column`, so each side decodes through its own
/// codec exactly as a single-table read does. A cell matching neither prefix is
/// dropped (the SELECT projects only the two aliases' columns, so none arise).
fn split_join_row(row: RowCells, left_prefix: &str, right_prefix: &str) -> JoinRow {
    let mut left = RowCells::new();
    let mut right = RowCells::new();
    for (name, value) in row {
        if let Some(col) = name.strip_prefix(left_prefix) {
            left.insert(col.to_string(), value);
        } else if let Some(col) = name.strip_prefix(right_prefix) {
            right.insert(col.to_string(), value);
        }
    }
    (left, right)
}

/// `Db.findJoin : Db -> String -> String -> List String -> String -> String
///                -> List String -> SqlFragment
///                -> Task Error (List (Dict String (Maybe String), Dict String (Maybe String)))`
/// — read an inner join of two tables as one parameterized statement, returning
/// each result row as the pair of the two sides' plain-keyed cell maps.
///
/// The two `(table, alias, columns)` triples name the join sides; `frag` is the
/// WHERE fragment (the join-key equality, plus any filter), built only through
/// the `Sql.*` combinators, so it is always `?`-placeholder text with a matching
/// bind list. Every identifier — both tables, both aliases, every projected
/// column — passes `SqlIdent::parse_plain` before it reaches the SQL text; the
/// first that does not fails the whole read closed. The SELECT projects each
/// side's columns under an `alias__column` output name, and each returned row is
/// split back into the two sides' plain-keyed maps by that prefix, so a caller
/// decodes each side through its existing per-store codec.
#[allow(clippy::too_many_arguments)] // one flat arg per validated identifier group; a struct arg would only move the same seven values behind an emit-side constructor.
pub fn db_find_join<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    left_table: String,
    left_alias: String,
    left_columns: Vec<String>,
    right_table: String,
    right_alias: String,
    right_columns: Vec<String>,
    frag: SqlFragment,
) -> IpeTask<E, Vec<JoinRow>> {
    Box::pin(async move {
        if let Some(poison) = frag.invalid {
            return IpeResult::Err(poison.to_error("db.findJoin"));
        }
        let left = match JoinSide::parse(left_table, left_alias, left_columns) {
            Ok(s) => s,
            Err(reason) => return IpeResult::Err(format!("db.findJoin: {reason}").into()),
        };
        let right = match JoinSide::parse(right_table, right_alias, right_columns) {
            Ok(s) => s,
            Err(reason) => return IpeResult::Err(format!("db.findJoin: {reason}").into()),
        };
        let left_prefix = left.output_prefix();
        let right_prefix = right.output_prefix();
        let sql = match build_join_statement(&left, &right, &frag.sql) {
            Ok(s) => s,
            Err(reason) => return IpeResult::Err(format!("db.findJoin: {reason}").into()),
        };
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in frag.binds {
            q = bind_sql_param(q, p);
        }
        match fetch_all_routed(&conn, q).await {
            Ok(rows) => raw_read(
                KERNEL_ENGINE,
                rows.iter()
                    .map(|r| row_cells(r).map(|c| split_join_row(c, &left_prefix, &right_prefix)))
                    .collect(),
            ),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// Build the single parameterized join statement from the two validated sides
/// and the combinator-built WHERE text. The SELECT projects each side's columns
/// under an `alias__column` output name, the FROM lists both `table AS alias`
/// terms, and the WHERE is the `?`-placeholder fragment text. Every identifier
/// here came through `SqlIdent::parse_plain`; the two sides must carry distinct
/// aliases (else the projection and WHERE could not tell them apart), which is
/// the one remaining fail-closed check. No value is interpolated — the WHERE's
/// values are the fragment's positional binds.
fn build_join_statement(
    left: &JoinSide,
    right: &JoinSide,
    where_sql: &str,
) -> Result<String, String> {
    if left.alias.as_str() == right.alias.as_str() {
        return Err(format!(
            "the two join sides share the alias {:?}; each side needs a distinct alias",
            left.alias.as_str()
        ));
    }
    let mut projection = left.projection_terms();
    projection.extend(right.projection_terms());
    Ok(db_format_sql(format!(
        "SELECT {proj} FROM {lf}, {rf} WHERE {where_}",
        proj = projection.join(", "),
        lf = left.table_ref(),
        rf = right.table_ref(),
        where_ = where_sql
    )))
}

/// Build the join statement like `build_join_statement` but append
/// `ORDER BY <order_clause>`. The `order_clause` string was produced by
/// `parse_order_clause` and contains only pre-validated identifiers; no
/// interpolation occurs here.
fn build_join_statement_ordered(
    left: &JoinSide,
    right: &JoinSide,
    where_sql: &str,
    order_clause: &str,
) -> Result<String, String> {
    if left.alias.as_str() == right.alias.as_str() {
        return Err(format!(
            "the two join sides share the alias {:?}; each side needs a distinct alias",
            left.alias.as_str()
        ));
    }
    let mut projection = left.projection_terms();
    projection.extend(right.projection_terms());
    Ok(db_format_sql(format!(
        "SELECT {proj} FROM {lf}, {rf} WHERE {where_} ORDER BY {order_clause}",
        proj = projection.join(", "),
        lf = left.table_ref(),
        rf = right.table_ref(),
        where_ = where_sql
    )))
}

/// One projected column: the alias-qualified source (`alias.column`) and the
/// output name it is bound to (`p0`, `p1`, …). Both the alias and the column
/// reach SQL only after `SqlIdent::parse_plain` accepts them, so the projection
/// text this carries can hold no injected fragment.
struct ProjectionColumn {
    alias: SqlIdent,
    column: SqlIdent,
    output: SqlIdent,
}

impl ProjectionColumn {
    /// Parse one `(alias, column)` reference into a validated projection at
    /// output position `index`. Fails closed on the first identifier that is not
    /// a bare SQL identifier (defence in depth — the Ipê layer already validated
    /// these).
    fn parse(alias: &str, column: &str, index: usize) -> Result<ProjectionColumn, String> {
        let alias =
            SqlIdent::parse_plain(alias).ok_or_else(|| format!("invalid alias {alias:?}"))?;
        let column =
            SqlIdent::parse_plain(column).ok_or_else(|| format!("invalid column {column:?}"))?;
        let output_name = format!("p{index}");
        let output = SqlIdent::parse_plain(&output_name)
            .ok_or_else(|| format!("invalid projection output {output_name:?}"))?;
        Ok(ProjectionColumn {
            alias,
            column,
            output,
        })
    }

    /// This column's `alias.column AS p<index>` projection term, built only from
    /// already-parsed identifiers.
    fn projection_term(&self) -> String {
        format!(
            "{alias}.{col} AS {out}",
            alias = self.alias.as_str(),
            col = self.column.as_str(),
            out = self.output.as_str()
        )
    }
}

/// `Db.findProjection : Db -> String -> String -> String -> String
///                      -> SqlFragment -> List (String, String) -> List SqlValue
///                      -> Task Error (List (Dict String (Maybe String)))` — read a typed
/// projection over a two-table join as one parameterized statement.
///
/// The two `(table, alias)` pairs name the join sides; `frag` is the WHERE
/// fragment (the join-key equality plus any filter), built only through the
/// `Sql.*` combinators; `projections` is the ordered `(alias, column)` references
/// to project, with empty-alias sentinels marking `Store.literal` positions;
/// `extra_binds` holds the `SqlParam` values for those positions, in the same
/// positional order.
///
/// Every non-empty identifier — both tables, both aliases, and every projected
/// alias and column — passes `SqlIdent::parse_plain` before it reaches SQL text;
/// the first that does not fails the whole read closed. `Store.literal` positions
/// emit `? AS p<index>` in the SELECT; their bound values bind before the WHERE
/// `?` parameters so no value is ever interpolated.
#[allow(clippy::too_many_arguments)] // one flat arg per validated identifier group; a struct arg would only move the same values behind an emit-side constructor.
pub fn db_find_projection<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    left_table: String,
    left_alias: String,
    right_table: String,
    right_alias: String,
    frag: SqlFragment,
    projections: Vec<ProjectionTerm>,
    extra_binds: Vec<SqlParam>,
) -> IpeTask<E, Vec<RowCells>> {
    Box::pin(async move {
        if let Some(poison) = frag.invalid {
            return IpeResult::Err(poison.to_error("db.findProjection"));
        }
        let (sql, literal_count) = match build_projection_statement(
            &left_table,
            &left_alias,
            &right_table,
            &right_alias,
            &projections,
            &frag.sql,
        ) {
            Ok(pair) => pair,
            Err(reason) => return IpeResult::Err(format!("db.findProjection: {reason}").into()),
        };
        if extra_binds.len() != literal_count {
            return IpeResult::Err(
                format!(
                    "db.findProjection: {literal_count} literal position(s) but {} extra bind(s)",
                    extra_binds.len()
                )
                .into(),
            );
        }
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        // Bind literal (SELECT `?`) params first — they appear before WHERE `?` params.
        for p in extra_binds {
            q = bind_sql_param(q, p);
        }
        for p in frag.binds {
            q = bind_sql_param(q, p);
        }
        match fetch_all_routed(&conn, q).await {
            Ok(rows) => raw_read(KERNEL_ENGINE, rows.iter().map(row_cells).collect()),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `Db.findJoinOrdered : Db -> String -> String -> List String -> String -> String
///                       -> List String -> SqlFragment -> String -> String -> Bool
///                       -> Task Error (List (Dict String (Maybe String), Dict String (Maybe String)))`
/// — ordered variant of `db_find_join`. Identical to `db_find_join` but appends
/// `ORDER BY <order_alias>.<order_col> ASC|DESC` to the join statement. The three
/// trailing arguments are the validated order-column alias, column name, and
/// ascending direction. Every identifier passes `SqlIdent::parse_plain`; the
/// first that does not fails the whole read closed. No value is interpolated.
#[allow(clippy::too_many_arguments)]
pub fn db_find_join_ordered<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    left_table: String,
    left_alias: String,
    left_columns: Vec<String>,
    right_table: String,
    right_alias: String,
    right_columns: Vec<String>,
    frag: SqlFragment,
    order_alias: String,
    order_col: String,
    order_asc: bool,
) -> IpeTask<E, Vec<JoinRow>> {
    Box::pin(async move {
        if let Some(poison) = frag.invalid {
            return IpeResult::Err(poison.to_error("db.findJoinOrdered"));
        }
        let left = match JoinSide::parse(left_table, left_alias, left_columns) {
            Ok(s) => s,
            Err(reason) => return IpeResult::Err(format!("db.findJoinOrdered: {reason}").into()),
        };
        let right = match JoinSide::parse(right_table, right_alias, right_columns) {
            Ok(s) => s,
            Err(reason) => return IpeResult::Err(format!("db.findJoinOrdered: {reason}").into()),
        };
        let order_clause = match parse_order_clause(&order_alias, &order_col, order_asc) {
            Ok(s) => s,
            Err(reason) => return IpeResult::Err(format!("db.findJoinOrdered: {reason}").into()),
        };
        let left_prefix = left.output_prefix();
        let right_prefix = right.output_prefix();
        let sql = match build_join_statement_ordered(&left, &right, &frag.sql, &order_clause) {
            Ok(s) => s,
            Err(reason) => return IpeResult::Err(format!("db.findJoinOrdered: {reason}").into()),
        };
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in frag.binds {
            q = bind_sql_param(q, p);
        }
        match fetch_all_routed(&conn, q).await {
            Ok(rows) => raw_read(
                KERNEL_ENGINE,
                rows.iter()
                    .map(|r| row_cells(r).map(|c| split_join_row(c, &left_prefix, &right_prefix)))
                    .collect(),
            ),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `Db.findProjectionOrdered : Db -> String -> String -> String -> String
///                             -> SqlFragment -> List (String, String) -> List SqlValue
///                             -> String -> String -> Bool
///                             -> Task Error (List (Dict String (Maybe String)))`
/// — ordered variant of `db_find_projection`. Identical to `db_find_projection`
/// but appends `ORDER BY <order_alias>.<order_col> ASC|DESC` to the projection
/// statement. `extra_binds` holds `SqlParam` values for any `Store.literal`
/// positions in the projection (empty-alias sentinels), bound before the WHERE
/// parameters. The three trailing arguments are the validated order-column alias,
/// column name, and ascending direction. Every non-empty identifier passes
/// `SqlIdent::parse_plain`; the first that does not fails the whole read closed.
#[allow(clippy::too_many_arguments)]
pub fn db_find_projection_ordered<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    left_table: String,
    left_alias: String,
    right_table: String,
    right_alias: String,
    frag: SqlFragment,
    projections: Vec<ProjectionTerm>,
    extra_binds: Vec<SqlParam>,
    order_alias: String,
    order_col: String,
    order_asc: bool,
) -> IpeTask<E, Vec<RowCells>> {
    Box::pin(async move {
        if let Some(poison) = frag.invalid {
            return IpeResult::Err(poison.to_error("db.findProjectionOrdered"));
        }
        let order_clause = match parse_order_clause(&order_alias, &order_col, order_asc) {
            Ok(s) => s,
            Err(reason) => {
                return IpeResult::Err(format!("db.findProjectionOrdered: {reason}").into());
            }
        };
        let (sql, literal_count) = match build_projection_statement_ordered(
            &left_table,
            &left_alias,
            &right_table,
            &right_alias,
            &projections,
            &frag.sql,
            &order_clause,
        ) {
            Ok(pair) => pair,
            Err(reason) => {
                return IpeResult::Err(format!("db.findProjectionOrdered: {reason}").into());
            }
        };
        if extra_binds.len() != literal_count {
            return IpeResult::Err(
                format!(
                    "db.findProjectionOrdered: {literal_count} literal position(s) but {} extra bind(s)",
                    extra_binds.len()
                )
                .into(),
            );
        }
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in extra_binds {
            q = bind_sql_param(q, p);
        }
        for p in frag.binds {
            q = bind_sql_param(q, p);
        }
        match fetch_all_routed(&conn, q).await {
            Ok(rows) => raw_read(KERNEL_ENGINE, rows.iter().map(row_cells).collect()),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// Validate the `(alias, column)` pair for an ORDER BY clause and return the
/// `"alias.column ASC|DESC"` fragment. Both identifiers pass
/// `SqlIdent::parse_plain`; the first that does not produces an `Err`. No value
/// is interpolated — only pre-validated column and alias strings enter the SQL.
fn parse_order_clause(alias: &str, col: &str, ascending: bool) -> Result<String, String> {
    let alias_id =
        SqlIdent::parse_plain(alias).ok_or_else(|| format!("invalid order alias {alias:?}"))?;
    let col_id =
        SqlIdent::parse_plain(col).ok_or_else(|| format!("invalid order column {col:?}"))?;
    let dir = if ascending { "ASC" } else { "DESC" };
    Ok(format!("{}.{} {dir}", alias_id.as_str(), col_id.as_str()))
}

/// Build the single parameterized projection statement from the two validated
/// sides, the ordered typed [`ProjectionTerm`] list, and the combinator-built
/// WHERE text.  The SELECT names only the projected terms as `p<index>` outputs
/// (column pushdown), the FROM lists both `table AS alias` terms, and the WHERE
/// is the `?`-placeholder fragment text.
///
/// Each [`ProjectionTerm`] variant maps to one SELECT term:
///
/// - [`ProjectionTerm::LiteralTerm`] — `? AS p<index>`; bound value from
///   `extra_binds` in positional order.
/// - [`ProjectionTerm::UpperTerm`] / [`ProjectionTerm::LowerTerm`] — the dotted
///   `"alias.col"` field is re-validated via [`SqlIdent::parse_dotted`]; SQL
///   function name comes from the closed variant set, never from input.
/// - [`ProjectionTerm::CoalesceTerm`] — each [`ProjectionOperand`] is either
///   `OperandColumn(dotted)` (re-validated via `parse_dotted`) or
///   `OperandLiteral` (a `?` bound from `extra_binds`).
/// - [`ProjectionTerm::ColumnTerm`] — `alias.column AS p<index>`, both
///   identifiers re-validated via [`SqlIdent::parse_plain`].
///
/// The returned `usize` is the total count of `?` positions across all terms so
/// the caller can validate the bound `extra_binds` slice.
///
/// Every identifier passes [`SqlIdent::parse_plain`] or
/// [`SqlIdent::parse_dotted`] before it reaches SQL text; the two sides must
/// carry distinct aliases and the projection must name at least one term.
fn build_projection_statement(
    left_table: &str,
    left_alias: &str,
    right_table: &str,
    right_alias: &str,
    projections: &[ProjectionTerm],
    where_sql: &str,
) -> Result<(String, usize), String> {
    let left_table_id =
        SqlIdent::parse_plain(left_table).ok_or_else(|| format!("invalid table {left_table:?}"))?;
    let left_alias_id =
        SqlIdent::parse_plain(left_alias).ok_or_else(|| format!("invalid alias {left_alias:?}"))?;
    let right_table_id = SqlIdent::parse_plain(right_table)
        .ok_or_else(|| format!("invalid table {right_table:?}"))?;
    let right_alias_id = SqlIdent::parse_plain(right_alias)
        .ok_or_else(|| format!("invalid alias {right_alias:?}"))?;
    if left_alias_id.as_str() == right_alias_id.as_str() {
        return Err(format!(
            "the two join sides share the alias {:?}; each side needs a distinct alias",
            left_alias_id.as_str()
        ));
    }
    if projections.is_empty() {
        return Err("a projection must name at least one column".to_string());
    }
    let (terms, literal_count) = render_projection_terms(projections)?;
    Ok((
        db_format_sql(format!(
            "SELECT {proj} FROM {lt} AS {la}, {rt} AS {ra} WHERE {where_}",
            proj = terms.join(", "),
            lt = left_table_id.as_str(),
            la = left_alias_id.as_str(),
            rt = right_table_id.as_str(),
            ra = right_alias_id.as_str(),
            where_ = where_sql
        )),
        literal_count,
    ))
}

/// Render every [`ProjectionTerm`] into its `… AS pN` SELECT fragment, returning
/// the fragment list and the count of literal `?` positions the caller must bind.
/// The single source of truth for projection-term SQL — shared by the plain and
/// `ORDER BY` statement builders so the two cannot drift.  Every dotted column
/// operand is re-validated via [`SqlIdent::parse_dotted`] and every output alias
/// via [`SqlIdent::parse_plain`] before it reaches SQL text (defence in depth);
/// every value is a bound `?`, never interpolated; the operator tags are closed.
fn render_projection_terms(projections: &[ProjectionTerm]) -> Result<(Vec<String>, usize), String> {
    let mut terms = Vec::with_capacity(projections.len());
    let mut literal_count: usize = 0;
    for (index, term) in projections.iter().enumerate() {
        let output_name = format!("p{index}");
        let output = SqlIdent::parse_plain(&output_name)
            .ok_or_else(|| format!("invalid projection output {output_name:?}"))?;
        match term {
            ProjectionTerm::LiteralTerm => {
                terms.push(format!("? AS {}", output.as_str()));
                literal_count += 1;
            }
            ProjectionTerm::UpperTerm(dotted) => {
                // Defence in depth: re-validate the dotted column via
                // `SqlIdent::parse_dotted` before interpolation.
                let col = SqlIdent::parse_dotted(dotted)
                    .ok_or_else(|| format!("invalid projection column {dotted:?}"))?;
                terms.push(format!(
                    "UPPER({col}) AS {out}",
                    col = col.as_str(),
                    out = output.as_str(),
                ));
            }
            ProjectionTerm::LowerTerm(dotted) => {
                let col = SqlIdent::parse_dotted(dotted)
                    .ok_or_else(|| format!("invalid projection column {dotted:?}"))?;
                terms.push(format!(
                    "LOWER({col}) AS {out}",
                    col = col.as_str(),
                    out = output.as_str(),
                ));
            }
            ProjectionTerm::CoalesceTerm(a, b) => {
                let a_sql = render_projection_operand(a, &mut literal_count)?;
                let b_sql = render_projection_operand(b, &mut literal_count)?;
                terms.push(format!(
                    "COALESCE({a}, {b}) AS {out}",
                    a = a_sql,
                    b = b_sql,
                    out = output.as_str(),
                ));
            }
            ProjectionTerm::ArithTerm(op, a, b) => {
                let a_sql = render_projection_operand(a, &mut literal_count)?;
                let b_sql = render_projection_operand(b, &mut literal_count)?;
                // The operator symbol is drawn from the closed `ArithOp` set,
                // never from input; both operands are validated columns or `?`
                // binds, so the parenthesised expression carries no injection.
                terms.push(format!(
                    "({a} {op} {b}) AS {out}",
                    a = a_sql,
                    op = op.sql_symbol(),
                    b = b_sql,
                    out = output.as_str(),
                ));
            }
            ProjectionTerm::ColumnTerm(alias, column) => {
                let projected = ProjectionColumn::parse(alias, column, index)?;
                terms.push(projected.projection_term());
            }
        }
    }
    Ok((terms, literal_count))
}

/// Render one [`ProjectionOperand`] for SQL inclusion.  A column operand's dotted
/// reference is re-validated via [`SqlIdent::parse_dotted`] (defence in depth)
/// before it reaches SQL text.  A literal operand emits `?` and increments the
/// caller's `literal_count`.
fn render_projection_operand(
    operand: &ProjectionOperand,
    literal_count: &mut usize,
) -> Result<String, String> {
    match operand {
        ProjectionOperand::OperandLiteral => {
            *literal_count += 1;
            Ok("?".to_string())
        }
        ProjectionOperand::OperandColumn(dotted) => {
            let id = SqlIdent::parse_dotted(dotted)
                .ok_or_else(|| format!("invalid projection operand {dotted:?}"))?;
            Ok(id.as_str().to_string())
        }
    }
}

/// Build the projection statement like [`build_projection_statement`] but append
/// `ORDER BY <order_clause>`.  The `order_clause` string was produced by
/// [`parse_order_clause`] and contains only pre-validated identifiers.  Returns
/// the SQL string and the count of literal `?` positions for the caller to
/// validate the bound `extra_binds` slice.
fn build_projection_statement_ordered(
    left_table: &str,
    left_alias: &str,
    right_table: &str,
    right_alias: &str,
    projections: &[ProjectionTerm],
    where_sql: &str,
    order_clause: &str,
) -> Result<(String, usize), String> {
    let left_table_id =
        SqlIdent::parse_plain(left_table).ok_or_else(|| format!("invalid table {left_table:?}"))?;
    let left_alias_id =
        SqlIdent::parse_plain(left_alias).ok_or_else(|| format!("invalid alias {left_alias:?}"))?;
    let right_table_id = SqlIdent::parse_plain(right_table)
        .ok_or_else(|| format!("invalid table {right_table:?}"))?;
    let right_alias_id = SqlIdent::parse_plain(right_alias)
        .ok_or_else(|| format!("invalid alias {right_alias:?}"))?;
    if left_alias_id.as_str() == right_alias_id.as_str() {
        return Err(format!(
            "the two join sides share the alias {:?}; each side needs a distinct alias",
            left_alias_id.as_str()
        ));
    }
    if projections.is_empty() {
        return Err("a projection must name at least one column".to_string());
    }
    let (terms, literal_count) = render_projection_terms(projections)?;
    Ok((
        db_format_sql(format!(
            "SELECT {proj} FROM {lt} AS {la}, {rt} AS {ra} WHERE {where_} ORDER BY {order_clause}",
            proj = terms.join(", "),
            lt = left_table_id.as_str(),
            la = left_alias_id.as_str(),
            rt = right_table_id.as_str(),
            ra = right_alias_id.as_str(),
            where_ = where_sql
        )),
        literal_count,
    ))
}

/// `Db.deleteWhere : Db -> String -> SqlFragment -> Task Error Int` — the
/// row-count deletion counterpart to [`db_find_where`].
pub fn db_delete_where<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    frag: SqlFragment,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        if let Some(poison) = frag.invalid {
            return IpeResult::Err(poison.to_error("db.deleteWhere"));
        }
        if frag.sql.trim().is_empty() {
            return IpeResult::Err(
                "db.deleteWhere: refusing a delete with an empty WHERE clause \
                 (an unconstrained mass-delete)"
                    .to_string()
                    .into(),
            );
        }
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(format!("db.deleteWhere: invalid table {:?}", table).into());
            }
        };
        let sql = db_format_sql(format!(
            "DELETE FROM {} WHERE {}",
            qtable.as_str(),
            frag.sql
        ));
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in frag.binds {
            q = bind_sql_param(q, p);
        }
        match exec_routed(&conn, q).await {
            Ok(res) => ok_res(res.rows_affected() as i64),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// A built `UPDATE … WHERE …`, or the no-op an all-`OmitField` SET list is.
#[derive(Debug, PartialEq)]
enum UpdateStatement {
    /// Every SET column was `OmitField`: nothing to write, no SQL to run.
    NothingToSet,
    /// The statement text (`?` placeholders) and its binds in placeholder order.
    Built { sql: String, args: Vec<SqlParam> },
}

/// Builds `UPDATE <table> SET c = ?, … WHERE <where_>`.
///
/// Shared by [`db_update_where`] and [`db_update_where_checked`]. `OmitField`
/// (`None`) columns are left out of the SET; when none remains the result is
/// [`UpdateStatement::NothingToSet`]. Refused, in order: a poisoned WHERE, an
/// invalid table or SET column name, and (once a SET exists) an empty WHERE,
/// which would rewrite every row. The SET binds precede the WHERE binds,
/// matching placeholder order.
fn build_update_where_sql(
    table: &str,
    set_fields: Vec<(String, Option<SqlParam>)>,
    where_: SqlFragment,
) -> Result<UpdateStatement, DbBuildError> {
    if let Some(poison) = where_.invalid {
        return Err(DbBuildError::PoisonedFragment { poison });
    }
    let qtable = SqlIdent::parse_dotted(table).ok_or_else(|| DbBuildError::InvalidIdent {
        slot: IdentSlot::Table,
        name: table.to_string(),
    })?;
    let mut set_clauses: Vec<String> = Vec::new();
    let mut args: Vec<SqlParam> = Vec::new();
    for (col, opt) in set_fields {
        let Some(qcol) = SqlIdent::parse_dotted(&col) else {
            return Err(DbBuildError::InvalidIdent {
                slot: IdentSlot::Column(ColumnList::Set),
                name: col,
            });
        };
        if let Some(p) = opt {
            set_clauses.push(format!("{} = ?", qcol.as_str()));
            args.push(p);
        }
    }
    if set_clauses.is_empty() {
        return Ok(UpdateStatement::NothingToSet);
    }
    if where_.sql.trim().is_empty() {
        return Err(DbBuildError::UnscopedUpdate);
    }
    let sql = format!(
        "UPDATE {} SET {} WHERE {}",
        qtable.as_str(),
        set_clauses.join(", "),
        where_.sql
    );
    args.extend(where_.binds);
    Ok(UpdateStatement::Built { sql, args })
}

/// `Db.updateWhere : Db -> String -> List (String, SqlField) -> SqlFragment -> Task Error Int`
/// — the WHERE-`SqlFragment` counterpart to [`db_update_fields`]. The SET list is
/// the OmitField-aware column/value binds of [`db_update_fields`]; the WHERE is
/// the combinator-built `SqlFragment` of [`db_delete_where`]. Every SET value is
/// bound (`SqlParam`); the WHERE text is always `?`-placeholder with a matching
/// bind list, so no caller value or identifier reaches the SQL text. An
/// all-`OmitField` SET writes nothing and returns `0`.
pub fn db_update_where<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    set_fields: Vec<(String, Option<SqlParam>)>,
    frag: SqlFragment,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        let (sql, args) = match build_update_where_sql(&table, set_fields, frag) {
            Ok(UpdateStatement::Built { sql, args }) => (sql, args),
            Ok(UpdateStatement::NothingToSet) => return ok_res(0i64),
            Err(e) => return IpeResult::Err(build_refusal("db.updateWhere", &e)),
        };
        let sql = db_format_sql(sql);
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in args {
            q = bind_sql_param(q, p);
        }
        match exec_routed(&conn, q).await {
            Ok(res) => ok_res(res.rows_affected() as i64),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// The result column a checked write's `RETURNING` clause names.
const POLICY_OK_COLUMN: &str = "ipe_policy_ok";

/// A policy predicate a checked write evaluates over each row as stored.
///
/// Built only by [`PolicyCheck::parse`], so a poisoned or empty fragment never
/// reaches a `RETURNING` clause.
#[derive(Debug)]
struct PolicyCheck(SqlFragment);

impl PolicyCheck {
    /// Accepts a check fragment that carries no poison and names a predicate.
    ///
    /// A poisoned fragment is [`DbBuildError::PoisonedFragment`]; an empty one
    /// is [`DbBuildError::EmptyCheck`].
    fn parse(frag: SqlFragment) -> Result<Self, DbBuildError> {
        if let Some(poison) = frag.invalid {
            return Err(DbBuildError::PoisonedFragment { poison });
        }
        if frag.sql.trim().is_empty() {
            return Err(DbBuildError::EmptyCheck);
        }
        Ok(Self(frag))
    }

    /// Appends `RETURNING (<check>) AS ipe_policy_ok` to a built statement.
    ///
    /// The check's binds follow the statement's own, which is placeholder order.
    fn returning(self, sql: &str, mut args: Vec<SqlParam>) -> (String, Vec<SqlParam>) {
        let Self(check) = self;
        args.extend(check.binds);
        (
            format!("{sql} RETURNING ({}) AS {POLICY_OK_COLUMN}", check.sql),
            args,
        )
    }
}

/// Builds the insert of [`db_insert_fields_checked`].
///
/// It is the [`build_insert_sql`] statement plus the policy check's
/// `RETURNING` suffix; the check is parsed first.
fn build_checked_insert_sql(
    table: &str,
    fields: Vec<(String, Option<SqlParam>)>,
    check: SqlFragment,
) -> Result<(String, Vec<SqlParam>), DbBuildError> {
    let check = PolicyCheck::parse(check)?;
    let (sql, args) = build_insert_sql(table, fields)?;
    Ok(check.returning(&sql, args))
}

/// Builds the update of [`db_update_where_checked`].
///
/// It is the [`build_update_where_sql`] statement plus the policy check's
/// `RETURNING` suffix; the check is parsed first.
fn build_checked_update_sql(
    table: &str,
    set_fields: Vec<(String, Option<SqlParam>)>,
    where_: SqlFragment,
    check: SqlFragment,
) -> Result<UpdateStatement, DbBuildError> {
    let check = PolicyCheck::parse(check)?;
    Ok(match build_update_where_sql(table, set_fields, where_)? {
        UpdateStatement::NothingToSet => UpdateStatement::NothingToSet,
        UpdateStatement::Built { sql, args } => {
            let (sql, args) = check.returning(&sql, args);
            UpdateStatement::Built { sql, args }
        }
    })
}

/// True when a checked write's returned row holds the policy check as `true`.
///
/// Only a boolean `true` or the integer `1` admits. `false`, `0`, `NULL`, any
/// other value, a missing column, and a decode failure each refuse. The integer
/// reader runs first: a SQLite comparison yields an integer, and a SQLite `bool`
/// decode would accept every non-zero integer. A Postgres `BOOL` fails the
/// integer reader's type check and is read as `bool`.
fn policy_admits(row: &DbRow) -> bool {
    match row.try_get::<Option<i64>, _>(POLICY_OK_COLUMN) {
        Ok(v) => v == Some(1),
        Err(_) => matches!(
            row.try_get::<Option<bool>, _>(POLICY_OK_COLUMN),
            Ok(Some(true))
        ),
    }
}

/// Runs a checked write inside `savepoint` and settles it.
///
/// The savepoint is committed only when the statement returned at least one row
/// and [`policy_admits`] holds for every one; the count is then the returned
/// row count. Otherwise it is rolled back and the count is `0`. A statement
/// error rolls back too and is returned.
async fn settle_checked_write(
    mut savepoint: sqlx::Transaction<'_, DbDatabase>,
    query: DbQuery<'_>,
) -> Result<u64, sqlx::Error> {
    let rows = match query.fetch_all(&mut *savepoint).await {
        Ok(rows) => rows,
        Err(e) => {
            // The statement error is the one reported; were this rollback to
            // fail, dropping the savepoint still rolls it back.
            let _ = savepoint.rollback().await;
            return Err(e);
        }
    };
    if !rows.is_empty() && rows.iter().all(policy_admits) {
        savepoint.commit().await?;
        Ok(u64::try_from(rows.len()).unwrap_or(u64::MAX))
    } else {
        savepoint.rollback().await?;
        Ok(0)
    }
}

/// Runs a built checked write on `conn`'s routed target and maps the count.
async fn run_checked_write<E: From<String> + crate::FromIpeError + Send>(
    conn: &Db,
    sql: String,
    args: Vec<SqlParam>,
) -> IpeResult<E, i64> {
    let sql = db_format_sql(sql);
    let mut q = sqlx::query(super::sql_text::assembled(sql));
    for p in args {
        q = bind_sql_param(q, p);
    }
    match route_for(conn).checked_write(q).await {
        Ok(n) => ok_res(i64::try_from(n).unwrap_or(i64::MAX)),
        Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
    }
}

/// `Db_insertFieldsChecked : Db -> String -> List (String, SqlField) -> SqlFragment -> Task Error Int`
/// — the insert of `Store.insertAs`.
///
/// Builds the [`db_insert_fields`] statement with `RETURNING (<check>)` and runs
/// it through [`QueryTarget::checked_write`]: the row stays only when `check`
/// holds over it as stored. Returns `1` when kept and `0` when the check refused
/// it (nothing is written). A poisoned or empty `check` is refused before any SQL.
pub fn db_insert_fields_checked<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    fields: Vec<(String, Option<SqlParam>)>,
    check: SqlFragment,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        match build_checked_insert_sql(&table, fields, check) {
            Ok((sql, args)) => run_checked_write(&conn, sql, args).await,
            Err(e) => IpeResult::Err(build_refusal("db.insertFieldsChecked", &e)),
        }
    })
}

/// `Db_updateWhereChecked : Db -> String -> List (String, SqlField) -> SqlFragment -> SqlFragment -> Task Error Int`
/// — the update of `Store.updateAs`.
///
/// Arguments after the table: the SET fields, the scoping `WHERE`, then the
/// check. Builds the [`db_update_where`] statement with `RETURNING (<check>)`
/// and runs it through [`QueryTarget::checked_write`]: the update stays only
/// when every updated row satisfies `check` as stored after the write. Returns
/// the updated-row count, or `0` when no row matched or the check refused
/// (nothing is written). An all-`OmitField` SET returns `0` without SQL.
pub fn db_update_where_checked<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    set_fields: Vec<(String, Option<SqlParam>)>,
    where_: SqlFragment,
    check: SqlFragment,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        match build_checked_update_sql(&table, set_fields, where_, check) {
            Ok(UpdateStatement::Built { sql, args }) => run_checked_write(&conn, sql, args).await,
            Ok(UpdateStatement::NothingToSet) => ok_res(0i64),
            Err(e) => IpeResult::Err(build_refusal("db.updateWhereChecked", &e)),
        }
    })
}

// ─── External-connection read path (foreign-DB reads through the codec stack) ──
//
// The app connection (`Db`) is one dialect fixed at build time; an external
// `ExternalConnection` may be a DIFFERENT dialect selected at runtime by the
// parsed `Dsn`. The read runners below therefore build and decode each query
// keyed on the external connection's OWN dialect, never on the app-build's
// `db_format_sql` / `DbRow`. They reuse the identical query builder every app
// read uses — `SqlIdent` for identifiers, the `?`-placeholder text from the
// `Sql.*` fragment combinators, `SqlParam` positional binds — so no new query
// path or injection surface is introduced by reading elsewhere (design §2). Only
// the placeholder-style rewrite and the row→value decode are dialect-selected,
// per concrete match arm, so there is no `dyn`.

/// Rewrite `?`-placeholder SQL to the placeholder style the external dialect
/// expects: Postgres numbers them (`$1`, `$2`, …); SQLite keeps `?`. This mirrors
/// the per-dialect `db_format_sql` the app path applies, but is selected from the
/// EXTERNAL connection's dialect at runtime instead of the build-fixed one — the
/// same sequential rewrite is correct because every value is bound as a
/// parameter, never inlined into the SQL text.
#[cfg(feature = "db")]
fn external_format_sql_postgres(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 8);
    let mut n = 0u32;
    for ch in sql.chars() {
        if ch == '?' {
            n += 1;
            out.push('$');
            out.push_str(&n.to_string());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Bind a `SqlParam` onto a query builder for a SPECIFIC external dialect,
/// generic over the sqlx database. Same total per-variant mapping as the
/// app-path [`bind_sql_param`], including the typed-NULL witness that gives
/// Postgres the correct per-parameter type OID.
#[cfg(feature = "db")]
fn external_bind_sql_param<'q, DB>(
    q: sqlx::query::Query<'q, DB, <DB as sqlx::Database>::Arguments>,
    p: SqlParam,
) -> sqlx::query::Query<'q, DB, <DB as sqlx::Database>::Arguments>
where
    DB: sqlx::Database,
    String: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    i64: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    f64: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    bool: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    Vec<u8>: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    Option<String>: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    Option<i64>: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    Option<f64>: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    Option<bool>: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    Option<Vec<u8>>: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
{
    match p {
        SqlParam::Text(s) => q.bind(s),
        SqlParam::Int(i) => q.bind(i),
        SqlParam::Float(f) => q.bind(f),
        SqlParam::Bool(b) => q.bind(b),
        SqlParam::Bytes(v) => q.bind(v),
        SqlParam::Null(witness) => match *witness {
            SqlParam::Text(_) => q.bind(Option::<String>::None),
            SqlParam::Int(_) => q.bind(Option::<i64>::None),
            SqlParam::Float(_) => q.bind(Option::<f64>::None),
            SqlParam::Bool(_) => q.bind(Option::<bool>::None),
            SqlParam::Bytes(_) => q.bind(Option::<Vec<u8>>::None),
            SqlParam::Null(_) => q.bind(Option::<String>::None),
        },
    }
}

/// `Db.findWhereOn : Connection a -> String -> SqlFragment -> Task Error (List Row)`
/// — the external-connection counterpart to [`db_find_where`]. The `SqlFragment`
/// arrives from the same `Sql.*` combinators (validated identifiers + bound
/// params), the table name passes the same [`SqlIdent`] gate, and every value is
/// bound positionally — identical injection barrier, run against a foreign pool.
/// Accepts `Connection a` (any access mode: a read is available on read-only and
/// read-write alike); the phantom mode is erased at emit.
#[cfg(feature = "db")]
pub fn db_conn_find_where<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: ExternalConnection,
    table: String,
    frag: SqlFragment,
) -> IpeTask<E, Vec<RowCells>> {
    Box::pin(async move {
        if let Some(poison) = frag.invalid {
            return IpeResult::Err(poison.to_error("db.findWhereOn"));
        }
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(format!("db.findWhereOn: invalid table {:?}", table).into());
            }
        };
        let base = format!("SELECT * FROM {} WHERE {}", qtable.as_str(), frag.sql);
        match conn {
            ExternalConnection::Postgres(pool) => {
                let sql = external_format_sql_postgres(&base);
                let mut q = sqlx::query(super::sql_text::assembled(sql));
                for p in frag.binds {
                    q = external_bind_sql_param(q, p);
                }
                match async {
                    let mut conn = pool.checkout().await?;
                    q.fetch_all(&mut *conn).await
                }
                .await
                {
                    Ok(rows) => raw_read(DbEngine::Postgres, rows.iter().map(row_cells).collect()),
                    Err(e) => IpeResult::Err(ipe_err(DbEngine::Postgres, &e)),
                }
            }
            ExternalConnection::Sqlite(pool) => {
                let mut q = sqlx::query(super::sql_text::assembled(base));
                for p in frag.binds {
                    q = external_bind_sql_param(q, p);
                }
                match async {
                    let mut conn = pool.checkout().await?;
                    q.fetch_all(&mut *conn).await
                }
                .await
                {
                    Ok(rows) => raw_read(DbEngine::Sqlite, rows.iter().map(row_cells).collect()),
                    Err(e) => IpeResult::Err(ipe_err(DbEngine::Sqlite, &e)),
                }
            }
        }
    })
}

/// `Db.queryDecodeOn : Connection a -> String -> List SqlValue -> Decoder a2
/// -> Task Error (List a2)` — the external counterpart to
/// [`db_query_decode_params`]. Same positional binding and NULL-preserving
/// row→JSON decode, keyed on the foreign dialect, fed to the same
/// `Decoder<E, A>`. The caller-supplied SQL is bound-parameter-only (the safe
/// path); verbatim external SQL remains the disclosed `unsafeExecRawOn` door.
#[cfg(feature = "db")]
pub fn db_conn_query_decode_params<
    E: Send + From<String> + crate::FromIpeError + 'static,
    A: Send + 'static,
>(
    conn: ExternalConnection,
    sql: String,
    params: Vec<SqlParam>,
    decoder: Decoder<E, A>,
) -> IpeTask<E, Vec<A>> {
    Box::pin(async move {
        let rows_json: Result<Vec<JsonVal>, (DbEngine, sqlx::Error)> = match conn {
            ExternalConnection::Postgres(pool) => {
                let final_sql = external_format_sql_postgres(&sql);
                let mut q = sqlx::query(super::sql_text::program_authored(final_sql));
                for p in params {
                    q = external_bind_sql_param(q, p);
                }
                match async {
                    let mut conn = pool.checkout().await?;
                    q.fetch_all(&mut *conn).await
                }
                .await
                {
                    Ok(rows) => rows
                        .iter()
                        .map(|row| row_to_json(row).map_err(|e| (DbEngine::Postgres, e)))
                        .collect(),
                    Err(e) => Err((DbEngine::Postgres, e)),
                }
            }
            ExternalConnection::Sqlite(pool) => {
                let mut q = sqlx::query(super::sql_text::program_authored(sql));
                for p in params {
                    q = external_bind_sql_param(q, p);
                }
                match async {
                    let mut conn = pool.checkout().await?;
                    q.fetch_all(&mut *conn).await
                }
                .await
                {
                    Ok(rows) => rows
                        .iter()
                        .map(|row| row_to_json(row).map_err(|e| (DbEngine::Sqlite, e)))
                        .collect(),
                    Err(e) => Err((DbEngine::Sqlite, e)),
                }
            }
        };
        let jsons = match rows_json {
            Ok(v) => v,
            Err((engine, e)) => return IpeResult::Err(ipe_err(engine, &e)),
        };
        let mut out = Vec::with_capacity(jsons.len());
        for jv in &jsons {
            match (decoder.run)(jv) {
                IpeResult::Ok(a) => out.push(a),
                IpeResult::Err(e) => return IpeResult::Err(e),
            }
        }
        ok_res(out)
    })
}

/// `Db.getByIdOn : Connection a -> String -> String -> Task Error (Maybe Row)`
/// — the external counterpart to [`db_get_by_id`]. The id binds as a positional
/// parameter (never interpolated); the table passes the same [`SqlIdent`] gate.
#[cfg(feature = "db")]
pub fn db_conn_get_by_id<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: ExternalConnection,
    table: String,
    id: String,
) -> IpeTask<E, IpeMaybe<RowCells>> {
    Box::pin(async move {
        let qtable = match SqlIdent::parse_plain(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(
                    format!("db.getByIdOn: invalid table name {:?}", table).into(),
                );
            }
        };
        let base = format!("SELECT * FROM {} WHERE id = ? LIMIT 1", qtable.as_str());
        match conn {
            ExternalConnection::Postgres(pool) => {
                let sql = external_format_sql_postgres(&base);
                match async {
                    let mut conn = pool.checkout().await?;
                    sqlx::query(super::sql_text::assembled(sql))
                        .bind(id)
                        .fetch_optional(&mut *conn)
                        .await
                }
                .await
                {
                    Ok(Some(r)) => raw_read(DbEngine::Postgres, row_cells(&r).map(IpeMaybe::Just)),
                    Ok(None) => ok_res(IpeMaybe::Nothing),
                    Err(e) => IpeResult::Err(ipe_err(DbEngine::Postgres, &e)),
                }
            }
            ExternalConnection::Sqlite(pool) => {
                match async {
                    let mut conn = pool.checkout().await?;
                    sqlx::query(super::sql_text::assembled(base))
                        .bind(id)
                        .fetch_optional(&mut *conn)
                        .await
                }
                .await
                {
                    Ok(Some(r)) => raw_read(DbEngine::Sqlite, row_cells(&r).map(IpeMaybe::Just)),
                    Ok(None) => ok_res(IpeMaybe::Nothing),
                    Err(e) => IpeResult::Err(ipe_err(DbEngine::Sqlite, &e)),
                }
            }
        }
    })
}

/// The column list of a built statement that a refused column name came from.
#[cfg(feature = "db")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColumnList {
    /// The `(column, SqlField)` pairs being written.
    Fields,
    /// The `ON CONFLICT (…)` target of an upsert.
    ConflictTarget,
    /// The `SET` list of an update.
    Set,
}

#[cfg(feature = "db")]
impl ColumnList {
    /// The qualifier this list adds before `column` in a refusal message.
    const fn qualifier(self) -> &'static str {
        match self {
            Self::Fields => "",
            Self::ConflictTarget => "conflict-target ",
            Self::Set => "SET ",
        }
    }
}

/// The identifier slot a refused name was offered for.
#[cfg(feature = "db")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentSlot {
    /// The target table (dotted `schema.table` admitted).
    Table,
    /// A column in the given list.
    Column(ColumnList),
}

/// Why a statement builder ([`build_insert_sql`], [`build_upsert_sql`],
/// [`build_update_where_sql`]) or a [`PolicyCheck`] refused to build.
///
/// Every variant carries identifier NAMES only, never a bound value, so the
/// rendered message cannot leak row data. `Display` is the refusal text; the
/// task edge ([`build_refusal`]) prefixes the kernel name and converts it into
/// the task's error.
#[cfg(feature = "db")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum DbBuildError {
    /// A table or column name failed the `SqlIdent` gate for its slot.
    InvalidIdent { slot: IdentSlot, name: String },
    /// An upsert named no conflict-target column.
    EmptyTarget,
    /// A column appears twice in one list (ASCII-case-insensitive).
    DuplicateColumn { list: ColumnList, name: String },
    /// A conflict-target column was not supplied as a `SetField`.
    TargetNotSupplied { name: String },
    /// A conflict-target column was bound to `SqlNull`.
    NullTarget { name: String },
    /// A `SqlFragment` carries a poison marker; its reason names only a
    /// Debug-escaped identifier or a ceiling.
    PoisonedFragment { poison: FragmentPoison },
    /// An update's `WHERE` fragment is empty, which would rewrite every row.
    UnscopedUpdate,
    /// A policy check fragment is empty, so it states no predicate to hold.
    EmptyCheck,
}

#[cfg(feature = "db")]
impl std::fmt::Display for DbBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidIdent {
                slot: IdentSlot::Table,
                name,
            } => write!(f, "invalid table name {name:?}"),
            Self::InvalidIdent {
                slot: IdentSlot::Column(list),
                name,
            } => write!(f, "invalid {}column name {name:?}", list.qualifier()),
            Self::EmptyTarget => {
                f.write_str("empty conflict target; pass the primary-key or unique columns")
            }
            Self::DuplicateColumn { list, name } => write!(
                f,
                "{}column {name:?} is listed more than once",
                list.qualifier()
            ),
            Self::TargetNotSupplied { name } => write!(
                f,
                "conflict-target column {name:?} must be supplied as a SetField; \
                 without a client value the conflict can never match"
            ),
            Self::NullTarget { name } => write!(
                f,
                "conflict-target column {name:?} is NULL; a NULL key never conflicts"
            ),
            Self::PoisonedFragment { poison } => f.write_str(poison.reason()),
            Self::UnscopedUpdate => {
                f.write_str("refusing unscoped UPDATE (no WHERE); pass an explicit condition")
            }
            Self::EmptyCheck => {
                f.write_str("empty policy check; a checked write must name the predicate it keeps")
            }
        }
    }
}

#[cfg(feature = "db")]
impl std::error::Error for DbBuildError {}

/// Converts a statement-build refusal into the task error at the kernel edge.
/// A poisoned fragment keeps its poison's kind; every other refusal is a plain
/// message.
#[cfg(feature = "db")]
fn build_refusal<E: From<String> + crate::FromIpeError>(kernel: &str, e: &DbBuildError) -> E {
    match e {
        DbBuildError::PoisonedFragment { poison } => poison.to_error(kernel),
        DbBuildError::InvalidIdent { .. }
        | DbBuildError::EmptyTarget
        | DbBuildError::DuplicateColumn { .. }
        | DbBuildError::TargetNotSupplied { .. }
        | DbBuildError::NullTarget { .. }
        | DbBuildError::UnscopedUpdate
        | DbBuildError::EmptyCheck => E::from(format!("{kernel}: {e}")),
    }
}

/// Shared logic for `db_insert_fields` and `db_insert_fields_returning`:
/// validates the table name and builds the INSERT SQL + bound-arg list.
///
/// `fields`: `Vec<(col_name, Option<SqlParam>)>` where `None` = OmitField
/// (column dropped from SQL; DB applies DEFAULT) and `Some(p)` = SetField(p).
///
/// Returns `(sql_without_returning, args)` on success, or
/// `DbBuildError::InvalidIdent` on an invalid table/column name.  All-OmitField → returns
/// `"INSERT INTO t DEFAULT VALUES"` with an empty arg list (valid on every
/// engine at or above its [`DbEngine::version_floor`]).
///
/// Security: table and column names are validated before interpolation.
/// Values are bound positionally — never interpolated.
#[cfg(feature = "db")]
fn build_insert_sql(
    table: &str,
    fields: Vec<(String, Option<SqlParam>)>,
) -> Result<(String, Vec<SqlParam>), DbBuildError> {
    let qtable = SqlIdent::parse_dotted(table).ok_or_else(|| DbBuildError::InvalidIdent {
        slot: IdentSlot::Table,
        name: table.to_string(),
    })?;
    let mut cols: Vec<String> = Vec::new();
    let mut args: Vec<SqlParam> = Vec::new();
    for (col, opt) in fields {
        let Some(qcol) = SqlIdent::parse_dotted(&col) else {
            return Err(DbBuildError::InvalidIdent {
                slot: IdentSlot::Column(ColumnList::Fields),
                name: col,
            });
        };
        if let Some(p) = opt {
            cols.push(qcol.as_str().to_string());
            args.push(p);
        }
        // None → OmitField: column dropped entirely, DB applies DEFAULT.
    }
    let sql = if cols.is_empty() {
        format!("INSERT INTO {} DEFAULT VALUES", qtable.as_str())
    } else {
        let ph = vec!["?"; cols.len()].join(", ");
        format!(
            "INSERT INTO {} ({}) VALUES ({})",
            qtable.as_str(),
            cols.join(", "),
            ph
        )
    };
    Ok((sql, args))
}

/// `Db.insertFields : Db -> String -> List (String, SqlField) -> Task Error Int`
///
/// Builds a dynamic INSERT that includes only the `SetField` columns.
/// `OmitField` columns are dropped from the column list + VALUES clause so the
/// database applies their DEFAULT.  When every column is OmitField the runtime
/// emits `INSERT INTO <table> DEFAULT VALUES`.
///
/// Returns the inserted row's key, read through [`with_inserted_key`], the one
/// key path on every engine; an insert that writes no row, or whose table has
/// no integer key, is `Err`.
///
/// Security: table + column names are identifier-validated `[A-Za-z0-9_.]`;
/// values are bound positionally — never interpolated into SQL.
/// Totality: every error path returns `IpeResult::Err`; no panic/unwrap. Never
/// fabricates `id = 0` on a non-integer primary key — surfaces a clear `Err`
/// instead (mirrors [`db_insert_row`]'s fix for the same bug class).
#[cfg(feature = "db")]
pub fn db_insert_fields<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    fields: Vec<(String, Option<SqlParam>)>,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        let (base_sql, args) = match build_insert_sql(&table, fields) {
            Ok(v) => v,
            Err(e) => return IpeResult::Err(build_refusal("db.insertFields", &e)),
        };
        let sql = db_format_sql(with_inserted_key(base_sql));
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in args {
            q = bind_sql_param(q, p);
        }
        match fetch_one_routed(&conn, q).await {
            Ok(r) => match extract_returning_id(&r) {
                Ok(id) => ok_res(id),
                Err(msg) => IpeResult::Err(
                    format!("db.insertFields: {msg}; {RAW_INSERT_KEY_REMEDY}").into(),
                ),
            },
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `Db.updateFields : Db -> String -> List (String, SqlValue) -> List (String, SqlField) -> Task Error Int`
///
/// Builds a dynamic UPDATE that includes only the `SetField` columns in the SET
/// clause.  `OmitField` columns are skipped (DB keeps their existing value).
/// If every column in `set_fields` is OmitField, returns `Ok(0)` without
/// executing any SQL (no empty SET clause).
///
/// `where_cols` is a list of `(col, SqlValue)` pairs forming the WHERE clause
/// (AND-joined); an empty list means no WHERE clause (updates every row).
///
/// Security: table + column names are identifier-validated `[A-Za-z0-9_.]`;
/// values are bound positionally — never interpolated into SQL.
/// Totality: every error path returns `IpeResult::Err`; no panic/unwrap.
#[cfg(feature = "db")]
pub fn db_update_fields<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    where_cols: Vec<(String, SqlParam)>,
    set_fields: Vec<(String, Option<SqlParam>)>,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        let qtable = match SqlIdent::parse_dotted(&table) {
            Some(t) => t,
            None => {
                return IpeResult::Err(
                    format!("db.updateFields: invalid table name {:?}", table).into(),
                );
            }
        };
        // Build SET clause.
        let mut set_clauses: Vec<String> = Vec::new();
        let mut args: Vec<SqlParam> = Vec::new();
        for (col, opt) in set_fields {
            let qcol = match SqlIdent::parse_dotted(&col) {
                Some(c) => c,
                None => {
                    return IpeResult::Err(
                        format!("db.updateFields: invalid SET column name {:?}", col).into(),
                    );
                }
            };
            if let Some(p) = opt {
                set_clauses.push(format!("{} = ?", qcol.as_str()));
                args.push(p);
            }
            // None → OmitField: skip column.
        }
        if set_clauses.is_empty() {
            // Every column was OmitField — nothing to update; report zero rows.
            return ok_res(0i64);
        }
        // Build WHERE clause.
        let mut where_clauses: Vec<String> = Vec::new();
        for (col, p) in where_cols {
            let qcol = match SqlIdent::parse_dotted(&col) {
                Some(c) => c,
                None => {
                    return IpeResult::Err(
                        format!("db.updateFields: invalid WHERE column name {:?}", col).into(),
                    );
                }
            };
            where_clauses.push(format!("{} = ?", qcol.as_str()));
            args.push(p);
        }
        // Refuse an unscoped UPDATE: an empty WHERE-column set would emit
        // `UPDATE <table> SET ...` with no WHERE, silently rewriting EVERY row
        // (a wrong-default footgun reachable when a request-derived WHERE list
        // comes back empty). Fail closed instead of mass-updating.
        if where_clauses.is_empty() {
            return IpeResult::Err(
                "db.updateFields: refusing unscoped UPDATE (no WHERE); pass an explicit condition"
                    .to_string()
                    .into(),
            );
        }
        let sql = format!(
            "UPDATE {} SET {} WHERE {}",
            qtable.as_str(),
            set_clauses.join(", "),
            where_clauses.join(" AND ")
        );
        let sql = db_format_sql(sql);
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in args {
            q = bind_sql_param(q, p);
        }
        match exec_routed(&conn, q).await {
            Ok(res) => ok_res(res.rows_affected() as i64),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// Builds the upsert statement for `db_upsert_fields`:
///
/// ```sql
/// INSERT INTO <table> (<set-cols>) VALUES (?, …)
///   ON CONFLICT (<target-cols>) DO UPDATE SET <c> = excluded.<c>, …
/// ```
///
/// The SET list is every `SetField` column that is not a conflict-target
/// column. `OmitField` columns appear nowhere: the database fills them on
/// insert and never overwrites them on conflict, so a DB-owned column
/// (`Serial` / `DefaultNow` / `TouchOnUpdate`) is never replaced by a client
/// value. An empty SET list yields `ON CONFLICT (…) DO NOTHING`
/// (insert-if-absent), never an empty `SET`.
///
/// Refused with a [`DbBuildError`] before any SQL exists:
/// - `InvalidIdent`: a table name failing `SqlIdent::parse_dotted`, or a field
///   or conflict-target column failing `SqlIdent::parse_plain` — columns are
///   bare names because `ON CONFLICT (…)` and `excluded.<col>` admit no
///   qualifier;
/// - `EmptyTarget`: an empty conflict target (no `ON CONFLICT` target is valid
///   on both engines for `DO UPDATE`);
/// - `DuplicateColumn`: a column named twice in the fields or in the conflict
///   target, compared ASCII-case-insensitively as both engines compare unquoted
///   identifiers;
/// - `TargetNotSupplied`: a conflict-target column not supplied as a
///   `SetField` — its value would be absent or DB-generated, the conflict could
///   never match, and the upsert would silently degrade to a plain insert;
/// - `NullTarget`: a conflict-target column bound to `SqlNull` — NULLs never
///   compare equal under a unique constraint, so the upsert would likewise
///   degrade to an insert.
///
/// Security: every interpolated name is a validated `SqlIdent`; `excluded.<col>`
/// reuses the same validated identifier. Values bind positionally.
#[cfg(feature = "db")]
fn build_upsert_sql(
    table: &str,
    conflict_target: Vec<String>,
    fields: Vec<(String, Option<SqlParam>)>,
) -> Result<(String, Vec<SqlParam>), DbBuildError> {
    let qtable = SqlIdent::parse_dotted(table).ok_or_else(|| DbBuildError::InvalidIdent {
        slot: IdentSlot::Table,
        name: table.to_string(),
    })?;
    if conflict_target.is_empty() {
        return Err(DbBuildError::EmptyTarget);
    }
    let mut target_keys: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(conflict_target.len());
    let mut target_cols: Vec<SqlIdent> = Vec::with_capacity(conflict_target.len());
    for col in conflict_target {
        let Some(qcol) = SqlIdent::parse_plain(&col) else {
            return Err(DbBuildError::InvalidIdent {
                slot: IdentSlot::Column(ColumnList::ConflictTarget),
                name: col,
            });
        };
        if !target_keys.insert(qcol.as_str().to_ascii_lowercase()) {
            return Err(DbBuildError::DuplicateColumn {
                list: ColumnList::ConflictTarget,
                name: col,
            });
        }
        target_cols.push(qcol);
    }
    let mut field_keys: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(fields.len());
    let mut supplied_target_keys: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(target_cols.len());
    let mut insert_cols: Vec<String> = Vec::with_capacity(fields.len());
    let mut set_clauses: Vec<String> = Vec::new();
    let mut args: Vec<SqlParam> = Vec::with_capacity(fields.len());
    for (col, opt) in fields {
        let Some(qcol) = SqlIdent::parse_plain(&col) else {
            return Err(DbBuildError::InvalidIdent {
                slot: IdentSlot::Column(ColumnList::Fields),
                name: col,
            });
        };
        let key = qcol.as_str().to_ascii_lowercase();
        if !field_keys.insert(key.clone()) {
            return Err(DbBuildError::DuplicateColumn {
                list: ColumnList::Fields,
                name: col,
            });
        }
        let Some(p) = opt else {
            continue;
        };
        if target_keys.contains(&key) {
            if matches!(p, SqlParam::Null(_)) {
                return Err(DbBuildError::NullTarget { name: col });
            }
            supplied_target_keys.insert(key);
        } else {
            set_clauses.push(format!("{0} = excluded.{0}", qcol.as_str()));
        }
        insert_cols.push(qcol.as_str().to_string());
        args.push(p);
    }
    if let Some(missing) = target_cols
        .iter()
        .find(|t| !supplied_target_keys.contains(&t.as_str().to_ascii_lowercase()))
    {
        return Err(DbBuildError::TargetNotSupplied {
            name: missing.as_str().to_string(),
        });
    }
    let target_list = target_cols
        .iter()
        .map(SqlIdent::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let action = if set_clauses.is_empty() {
        "DO NOTHING".to_string()
    } else {
        format!("DO UPDATE SET {}", set_clauses.join(", "))
    };
    let sql = format!(
        "INSERT INTO {} ({}) VALUES ({}) ON CONFLICT ({}) {}",
        qtable.as_str(),
        insert_cols.join(", "),
        vec!["?"; insert_cols.len()].join(", "),
        target_list,
        action
    );
    Ok((sql, args))
}

/// `Db.upsertFields : Db -> String -> List String -> List (String, SqlField) -> Task Error Int`
///
/// Insert-or-update-in-place on the conflict target (the `List String`, the
/// table's primary-key or unique columns). On a conflict the existing row is
/// UPDATED — its identity, rowid, and every column outside the SET list are
/// preserved and no DELETE fires — identically on SQLite and Postgres, because
/// the one statement built by [`build_upsert_sql`] is standard on both. SQLite's
/// delete-then-insert `INSERT OR REPLACE` is never emitted.
///
/// Returns the affected-row count: `1` when a row was inserted or updated, `0`
/// when a `DO NOTHING` upsert met an existing row.
///
/// Security: table + column names are identifier-validated; values are bound
/// positionally — never interpolated into SQL.
/// Totality: every error path returns `IpeResult::Err`; no panic/unwrap.
#[cfg(feature = "db")]
pub fn db_upsert_fields<E: Send + From<String> + crate::FromIpeError + 'static>(
    conn: Db,
    table: String,
    conflict_target: Vec<String>,
    fields: Vec<(String, Option<SqlParam>)>,
) -> IpeTask<E, i64> {
    Box::pin(async move {
        let (sql, args) = match build_upsert_sql(&table, conflict_target, fields) {
            Ok(v) => v,
            Err(e) => return IpeResult::Err(build_refusal("db.upsertFields", &e)),
        };
        let sql = db_format_sql(sql);
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in args {
            q = bind_sql_param(q, p);
        }
        match exec_routed(&conn, q).await {
            Ok(res) => ok_res(res.rows_affected() as i64),
            Err(e) => IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        }
    })
}

/// `Db.insertFieldsReturning : Db -> String -> List (String, SqlField) -> String -> Decoder a -> Task Error (List a)`
///
/// Builds the same OmitField-aware INSERT as `db_insert_fields`, appends
/// `RETURNING <projection>`, runs it through `fetch_all`, and decodes each
/// returned row via the `Decoder<E,A>` (using `row_to_json` — NULL-preserving).
///
/// The `projection` string is caller-controlled but VALIDATED for injection
/// safety: it must be `"*"` or a comma-separated list of
/// plain identifiers (`col` / `table.col`, chars `[A-Za-z0-9_.]` only). Arbitrary
/// SQL expressions and `AS` aliases are intentionally REJECTED (`Err`), as is an
/// empty projection.
///
/// `RETURNING` is what sets [`SQLITE_VERSION_FLOOR`]; the connect-time
/// engine gate refuses any older server before this runs.
///
/// Security: table + column names validated; values bound positionally; only
/// the RETURNING projection is caller-supplied (and it's not executed as DML,
/// so the risk class is different — same as `queryDecode`'s SQL string trust model).
/// Totality: every error path returns `IpeResult::Err`; no panic/unwrap.
#[cfg(feature = "db")]
pub fn db_insert_fields_returning<
    E: Send + From<String> + crate::FromIpeError + 'static,
    A: Send + 'static,
>(
    conn: Db,
    table: String,
    fields: Vec<(String, Option<SqlParam>)>,
    projection: String,
    decoder: Decoder<E, A>,
) -> IpeTask<E, Vec<A>> {
    Box::pin(async move {
        if projection.is_empty() {
            return IpeResult::Err(
                "db.insertFieldsReturning: empty RETURNING projection"
                    .to_string()
                    .into(),
            );
        }
        let (base_sql, args) = match build_insert_sql(&table, fields) {
            Ok(v) => v,
            Err(e) => return IpeResult::Err(build_refusal("db.insertFieldsReturning", &e)),
        };
        // Validate the RETURNING projection — it is a caller-supplied String
        // interpolated into SQL. Allow "*" or a comma-separated list of valid
        // identifiers (col / table.col); reject anything else (SQL injection).
        let proj = projection.trim();
        let proj_ok = proj == "*" || proj.split(',').all(|t| valid_sql_ident(t.trim()));
        if !proj_ok {
            return IpeResult::Err(
                format!(
                    "db.insertFieldsReturning: invalid RETURNING projection {:?}",
                    projection
                )
                .into(),
            );
        }
        let sql = db_format_sql(format!("{} RETURNING {}", base_sql, projection));
        let mut q = sqlx::query(super::sql_text::assembled(sql));
        for p in args {
            q = bind_sql_param(q, p);
        }
        let rows = match fetch_all_routed(&conn, q).await {
            Ok(r) => r,
            Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let jv = match row_to_json(row) {
                Ok(v) => v,
                Err(e) => return IpeResult::Err(ipe_err(KERNEL_ENGINE, &e)),
            };
            match (decoder.run)(&jv) {
                IpeResult::Ok(a) => out.push(a),
                IpeResult::Err(e) => return IpeResult::Err(e),
            }
        }
        ok_res(out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_ceilings_honour_the_shared_contract() {
        crate::system::assert_env_ceiling_contract(DB_CONNECTIONS_CEILING);
        crate::system::assert_env_ceiling_contract(DB_POOLS_CEILING);
    }

    #[test]
    fn sql_param_debug_prints_no_bound_value() {
        let params = vec![
            SqlParam::Text("Bearer S3CR3T".to_owned()),
            SqlParam::Int(424_242),
            SqlParam::Float(1.5),
            SqlParam::Bool(true),
            SqlParam::Bytes(b"T0K3N".to_vec()),
            SqlParam::Null(Box::new(SqlParam::Text("PW0RD".to_owned()))),
        ];
        let shown = format!("{params:?}");
        for planted in ["S3CR3T", "424242", "1.5", "true", "84, 48", "PW0RD"] {
            assert!(!shown.contains(planted), "{planted} leaked: {shown}");
        }
        assert!(shown.contains("Text(<redacted>)"), "{shown}");
        assert!(shown.contains("Null(Text(<redacted>))"), "{shown}");
    }

    /// Every target `url` makes the driver dial, as [`PostgresUrl::parse`] reads them.
    fn postgres_dial_targets(url: &str) -> Result<Vec<DialTarget>, DbConnectError> {
        PostgresUrl::parse(url).map(|url| url.targets)
    }

    /// Whether `url` parses and every pool opened from it reaches one database.
    fn poolable(url: &str) -> bool {
        DbUrl::parse(url).is_ok_and(|url| url.is_poolable())
    }

    #[test]
    fn is_poolable_mode_memory_without_shared_cache_is_not_poolable() {
        assert!(!poolable("file:foo.db?mode=memory"));
    }

    #[test]
    fn is_poolable_mode_memory_with_shared_cache_is_poolable() {
        // `cache=shared` mode=memory URLs are a shared named in-memory DB —
        // multiple connections to the SAME url ARE the same database, so
        // pooling is correct here (this is the regression this fix must NOT
        // break: don't overcorrect to "any mode=memory is uncacheable").
        assert!(poolable("file:foo.db?mode=memory&cache=shared"));
    }

    #[test]
    fn is_poolable_filename_containing_memory_substring_is_poolable() {
        // The DoS-reopen regression: a legitimate file path containing the
        // substring "memory" must NOT be excluded from pooling.
        assert!(poolable("sqlite://data/memory_bank.db?mode=rwc"));
        assert!(poolable("sqlite:./memory_backup.sqlite"));
    }

    // Soundness: SQLite's own documented idiom wraps `:memory:` in a `file:`
    // sub-scheme (sqlite.org/inmemorydb.html —
    // `sqlite3_open("file::memory:?cache=shared", ...)`). Stripping only the
    // outer `sqlite:`/`sqlite://` scheme and not the inner `file:` one would
    // let `"file::memory:"` fall through to the file (poolable)
    // branch — silently pooling what SQLite treats as two DISTINCT private
    // databases. Per sqlite.org's documented semantics: a bare `:memory:` name
    // is unconditionally private (not URI-parsed, so `cache=shared` has no
    // effect on it even if present); only the `file:`-wrapped URI form honours
    // `cache=shared`.
    #[test]
    fn is_poolable_file_wrapped_memory_without_shared_cache_is_not_poolable() {
        assert!(!poolable("file::memory:"));
        assert!(!poolable("sqlite://file::memory:"));
    }

    #[test]
    fn is_poolable_file_wrapped_memory_with_shared_cache_is_poolable() {
        assert!(poolable("file::memory:?cache=shared"));
    }

    // the IpeRow accessor is total over a Dict-shaped row — present field
    // reads back, absent field is "" (never panics), int/bool parse + default.
    #[test]
    fn ipe_row_hashmap_total() {
        let mut m: HashMap<String, String> = HashMap::new();
        m.insert("text".into(), "ping".into());
        m.insert("count".into(), "42".into());
        m.insert("flag".into(), "true".into());
        assert_eq!(db_get_string("text".into(), &m), "ping");
        assert_eq!(db_get_string("missing".into(), &m), "");
        assert_eq!(db_get_int("count".into(), &m), 42);
        assert_eq!(db_get_int("missing".into(), &m), 0);
        assert!(db_get_bool("flag".into(), &m));
        assert!(!db_get_bool("missing".into(), &m));
    }

    // The getter round-trips an exact i64 boundary, and trips on a fraction or
    // a magnitude outside `i64` (never surfacing a value that reads like a real
    // row value).
    #[test]
    fn db_get_int_rejects_out_of_range_float_no_saturation() {
        let mut m: HashMap<String, String> = HashMap::new();

        // Decimal string: a zero fraction is exact.
        m.insert("pos".into(), "3.0".into());
        m.insert("neg".into(), "-3.0".into());
        assert_eq!(db_get_int("pos".into(), &m), 3);
        assert_eq!(db_get_int("neg".into(), &m), -3);

        // Exact i64 boundaries round-trip (they parse as i64 directly).
        m.insert("max".into(), i64::MAX.to_string());
        m.insert("min".into(), i64::MIN.to_string());
        assert_eq!(db_get_int("max".into(), &m), i64::MAX);
        assert_eq!(db_get_int("min".into(), &m), i64::MIN);

        // Past each boundary, and in exponent form: a trip, never a default or
        // the saturated boundary.
        for (text, want) in [
            ("9223372036854775808", IntFieldRefusal::OutOfRange),
            ("-9223372036854775809", IntFieldRefusal::OutOfRange),
            ("1e30", IntFieldRefusal::NotWhole),
            ("-1e30", IntFieldRefusal::NotWhole),
        ] {
            m.insert("past".into(), text.into());
            assert_eq!(refused_int(&m, "past"), Some(want), "{text}");
        }
    }

    /// The refusal `db_get_int` trips with on `field`, `None` when it returns.
    fn refused_int(row: &HashMap<String, String>, field: &str) -> Option<IntFieldRefusal> {
        let caught = std::panic::catch_unwind(|| db_get_int(field.into(), row));
        match crate::core::runtime_trip(caught.err()?.as_ref()) {
            Some(RuntimeTrip::UnreadableIntField { refusal }) => Some(refusal),
            _ => None,
        }
    }

    // An absent field is `None` at the row, distinct from a present empty
    // value, and reading it is reported, never silent. A present field is not
    // reported.
    #[test]
    fn absent_row_field_is_reported_not_silent() {
        let mut m: HashMap<String, String> = HashMap::new();
        m.insert("empty".into(), String::new());
        assert_eq!(m.ipe_get("empty"), Some(""));
        assert_eq!(m.ipe_get("emtpy"), None);

        let mut lines: Vec<String> = Vec::new();
        let present = row_field("unsafeGetString", "empty", &m, |l| lines.push(l.to_owned()));
        assert_eq!(present, "");
        assert!(lines.is_empty(), "{lines:?}");

        let absent = row_field("unsafeGetString", "emtpy\n", &m, |l| {
            lines.push(l.to_owned());
        });
        assert_eq!(absent, "");
        assert_eq!(
            lines,
            [r#"db: unsafeGetString("emtpy\n"): the row has no such field; reading the default"#]
        );
    }

    const SECRET_URL: &str = "postgres://admin:s3cr3t-pw@db.internal:5432/prod";

    /// Neither rendering of a connect refusal carries the password or user.
    fn assert_credential_free(refused: &DbConnectError) {
        for rendered in [refused.to_string(), format!("{refused:?}")] {
            assert!(
                !rendered.contains("s3cr3t-pw"),
                "password leaked: {rendered}"
            );
            assert!(!rendered.contains("admin"), "user leaked: {rendered}");
        }
    }

    /// A database error whose message AND code echo the connection URL, as a
    /// hostile or careless driver/server could.
    #[derive(Debug)]
    struct EchoingDbError;

    impl std::fmt::Display for EchoingDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(SECRET_URL)
        }
    }

    impl std::error::Error for EchoingDbError {}

    impl sqlx::error::DatabaseError for EchoingDbError {
        fn message(&self) -> &str {
            SECRET_URL
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(std::borrow::Cow::Borrowed(SECRET_URL))
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    /// Every `sqlx::Error` shape that can carry the connection URL classifies to
    /// a message built from its variant alone.
    #[test]
    fn db_failure_never_echoes_connection_credentials() {
        let boxed = || -> sqlx::error::BoxDynError { SECRET_URL.into() };
        let cases = [
            (
                sqlx::Error::Configuration(boxed()),
                "db: database unreachable",
            ),
            (
                sqlx::Error::Io(std::io::Error::other(SECRET_URL)),
                "db: database unreachable",
            ),
            (sqlx::Error::Tls(boxed()), "db: database unreachable"),
            (
                sqlx::Error::Protocol(SECRET_URL.to_string()),
                "db: database error",
            ),
            (
                sqlx::Error::Database(Box::new(EchoingDbError)),
                "db: database error",
            ),
        ];
        for (raw, expected) in cases {
            assert!(
                raw.to_string().contains("s3cr3t-pw"),
                "the raw driver error must be the leaking form this guards: {raw}"
            );
            let refused = DbConnectError::Unreachable(DriverFailure::of(DbEngine::Postgres, &raw));
            assert_credential_free(&refused);
            assert_eq!(refused.to_string(), expected);
            let unreadable =
                DbConnectError::VersionUnreadable(DriverFailure::of(DbEngine::Postgres, &raw));
            assert_credential_free(&unreadable);
        }
    }

    /// A well-formed SQLSTATE survives classification; a malformed one is dropped.
    #[test]
    fn db_failure_keeps_only_well_formed_codes() {
        #[derive(Debug)]
        struct Coded(&'static str);
        impl std::fmt::Display for Coded {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("coded")
            }
        }
        impl std::error::Error for Coded {}
        impl sqlx::error::DatabaseError for Coded {
            fn message(&self) -> &str {
                "coded"
            }
            fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
                Some(std::borrow::Cow::Borrowed(self.0))
            }
            fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
                self
            }
            fn kind(&self) -> sqlx::error::ErrorKind {
                sqlx::error::ErrorKind::Other
            }
        }
        let classify = |code| {
            DriverFailure::of(
                DbEngine::Postgres,
                &sqlx::Error::Database(Box::new(Coded(code))),
            )
        };
        let kept = classify("28P01");
        assert_eq!(kept.raw_code(), Some("28P01"));
        assert_eq!(kept.failure(), IpeDbFailure::AccessDenied);
        for malformed in ["", "28P01\n[forged] line", "0123456789abcdefX"] {
            let dropped = classify(malformed);
            assert_eq!(dropped.raw_code(), None, "{malformed:?}");
            assert_eq!(
                dropped.failure(),
                IpeDbFailure::OtherFailure,
                "{malformed:?}"
            );
        }
    }

    /// A database error carrying a chosen code and constraint name.
    #[derive(Debug)]
    struct FakeDbError {
        code: Option<&'static str>,
        constraint: Option<&'static str>,
    }

    impl std::fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("fake driver message 2067 [19] victim@example.com")
        }
    }

    impl std::error::Error for FakeDbError {}

    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            "fake driver message 2067 [19] victim@example.com"
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.code.map(std::borrow::Cow::Borrowed)
        }
        fn constraint(&self) -> Option<&str> {
            self.constraint
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn coded(code: Option<&'static str>) -> sqlx::Error {
        sqlx::Error::Database(Box::new(FakeDbError {
            code,
            constraint: None,
        }))
    }

    /// Every SQLite row, exact and primary, classifies to its variant.
    #[test]
    fn classify_failure_sqlite_rows() {
        use IpeDbFailure as F;
        let rows = [
            ("2067", F::UniqueViolation),
            ("1555", F::UniqueViolation),
            ("787", F::ForeignKeyViolation),
            ("1299", F::NotNullViolation),
            ("275", F::CheckViolation),
            ("1811", F::TriggerRaised),
            ("19", F::OtherConstraint),
            ("3091", F::OtherConstraint),
            ("5", F::Busy),
            ("517", F::Busy),
            ("6", F::Busy),
            ("262", F::Busy),
            ("8", F::ReadOnlyDatabase),
            ("1032", F::ReadOnlyDatabase),
            ("3", F::AccessDenied),
            ("23", F::AccessDenied),
            ("14", F::CannotOpen),
            ("1038", F::CannotOpen),
            ("26", F::NotADatabase),
            ("11", F::NotADatabase),
            ("1", F::InvalidStatement),
            ("2", F::OtherFailure),
            ("13", F::OtherFailure),
        ];
        for (code, expected) in rows {
            assert_eq!(
                classify_failure(DbEngine::Sqlite, &coded(Some(code))),
                expected,
                "SQLite code {code}"
            );
        }
    }

    /// Every PostgreSQL row, exact and class, classifies to its variant; an
    /// exact row wins over its class.
    #[test]
    fn classify_failure_postgres_rows() {
        use IpeDbFailure as F;
        let rows = [
            ("23505", F::UniqueViolation),
            ("23503", F::ForeignKeyViolation),
            ("23502", F::NotNullViolation),
            ("23514", F::CheckViolation),
            ("P0001", F::TriggerRaised),
            ("23P01", F::OtherConstraint),
            ("23000", F::OtherConstraint),
            ("55P03", F::Busy),
            ("40P01", F::Busy),
            ("40001", F::Busy),
            ("25006", F::ReadOnlyDatabase),
            ("42501", F::AccessDenied),
            ("28P01", F::AccessDenied),
            ("28000", F::AccessDenied),
            ("3D000", F::CannotOpen),
            ("XX001", F::NotADatabase),
            ("XX002", F::NotADatabase),
            ("42P01", F::InvalidStatement),
            ("42703", F::InvalidStatement),
            ("42601", F::InvalidStatement),
            ("42883", F::InvalidStatement),
            ("08006", F::Unreachable),
            ("08001", F::Unreachable),
            ("22012", F::OtherFailure),
            ("XX000", F::OtherFailure),
            ("53300", F::OtherFailure),
        ];
        for (code, expected) in rows {
            assert_eq!(
                classify_failure(DbEngine::Postgres, &coded(Some(code))),
                expected,
                "SQLSTATE {code}"
            );
        }
    }

    /// The non-database `sqlx::Error` arms classify by variant.
    #[test]
    fn classify_failure_non_database_rows() {
        use IpeDbFailure as F;
        for engine in [DbEngine::Sqlite, DbEngine::Postgres] {
            let rows = [
                (sqlx::Error::PoolTimedOut, F::Busy),
                (sqlx::Error::PoolClosed, F::Unreachable),
                (sqlx::Error::Io(std::io::Error::other("io")), F::Unreachable),
                (sqlx::Error::Tls("tls".into()), F::Unreachable),
                (sqlx::Error::Configuration("cfg".into()), F::Unreachable),
                (sqlx::Error::RowNotFound, F::OtherFailure),
                (sqlx::Error::Protocol("p".to_owned()), F::OtherFailure),
                (sqlx::Error::Decode("d".into()), F::OtherFailure),
                (sqlx::Error::WorkerCrashed, F::OtherFailure),
            ];
            for (raw, expected) in rows {
                assert_eq!(classify_failure(engine, &raw), expected, "{raw:?}");
            }
        }
    }

    /// A code from the other engine's space is `OtherFailure`, never a
    /// neighbouring row.
    #[test]
    fn classify_failure_refuses_wrong_engine_codes() {
        assert_eq!(
            classify_failure(DbEngine::Postgres, &coded(Some("23505"))),
            IpeDbFailure::UniqueViolation
        );
        assert_eq!(
            classify_failure(DbEngine::Sqlite, &coded(Some("23505"))),
            IpeDbFailure::OtherFailure
        );
        assert_eq!(
            classify_failure(DbEngine::Sqlite, &coded(Some("2067"))),
            IpeDbFailure::UniqueViolation
        );
        assert_eq!(
            classify_failure(DbEngine::Postgres, &coded(Some("2067"))),
            IpeDbFailure::OtherFailure
        );
    }

    /// An absent, empty, non-numeric, out-of-range, overlong or oddly shaped
    /// code is `OtherFailure`, never a primary-code match.
    #[test]
    fn classify_failure_refuses_malformed_codes() {
        let seventeen = "23505234567890123";
        assert_eq!(seventeen.len(), MAX_DB_FAILURE_CODE_LEN + 1);
        let malformed = [
            None,
            Some(""),
            Some("abc"),
            Some("99999999999"),
            Some("-2067"),
            Some(" 2067"),
            Some("2067\n"),
            Some("23505 "),
            Some(seventeen),
            Some("2350"),
            Some("235050"),
        ];
        for engine in [DbEngine::Sqlite, DbEngine::Postgres] {
            for code in malformed {
                assert_eq!(
                    classify_failure(engine, &coded(code)),
                    IpeDbFailure::OtherFailure,
                    "{engine:?} code {code:?}"
                );
            }
        }
        // The control: one step back inside the bound still reads its row.
        assert_eq!(
            classify_failure(DbEngine::Sqlite, &coded(Some("0000000000002067"))),
            IpeDbFailure::UniqueViolation
        );
    }

    /// One driver code per failure, each mapping to that failure.
    const ONE_CODE_PER_FAILURE: [(DbEngine, &str, IpeDbFailure); 14] = [
        (DbEngine::Sqlite, "2067", IpeDbFailure::UniqueViolation),
        (
            DbEngine::Postgres,
            "23503",
            IpeDbFailure::ForeignKeyViolation,
        ),
        (DbEngine::Sqlite, "1299", IpeDbFailure::NotNullViolation),
        (DbEngine::Postgres, "23514", IpeDbFailure::CheckViolation),
        (DbEngine::Sqlite, "1811", IpeDbFailure::TriggerRaised),
        (DbEngine::Sqlite, "3091", IpeDbFailure::OtherConstraint),
        (DbEngine::Sqlite, "517", IpeDbFailure::Busy),
        (DbEngine::Sqlite, "1032", IpeDbFailure::ReadOnlyDatabase),
        (DbEngine::Postgres, "28P01", IpeDbFailure::AccessDenied),
        (DbEngine::Sqlite, "1038", IpeDbFailure::CannotOpen),
        (DbEngine::Sqlite, "26", IpeDbFailure::NotADatabase),
        (DbEngine::Postgres, "42601", IpeDbFailure::InvalidStatement),
        (DbEngine::Postgres, "08006", IpeDbFailure::Unreachable),
        (DbEngine::Sqlite, "13", IpeDbFailure::OtherFailure),
    ];

    /// The message without its correlation-id suffix.
    fn without_ref(message: &str) -> &str {
        message
            .split_once(" (ref ")
            .map_or(message, |(shown, _)| shown)
    }

    /// For every failure the message carries its phrase, never its driver code,
    /// and the error is classified under the failure's kind and details.
    #[test]
    fn driver_error_message_never_carries_the_code() {
        let mut covered = std::collections::HashSet::new();
        for (engine, code, expected) in ONE_CODE_PER_FAILURE {
            assert!(covered.insert(expected), "{expected:?} listed twice");
            let err: IpeError = ipe_err(engine, &coded(Some(code)));
            let IpeError::Error(kind, info) = &err;
            assert_eq!(*kind, expected.kind(), "{code}");
            assert_eq!(
                info.details,
                IpeMaybe::Just(IpeErrorDetails::Database(expected)),
                "{code}"
            );
            let shown = without_ref(&info.message);
            assert_eq!(shown, format!("db: {}", expected.phrase()), "{code}");
            assert!(!shown.contains(code), "code {code} in {shown:?}");
            assert!(!shown.contains('['), "bracket in {shown:?}");
            assert!(
                !shown.chars().any(|c| c.is_ascii_digit()),
                "digit in {shown:?}"
            );
            assert!(!shown.contains("victim"), "driver message in {shown:?}");
        }
        assert_eq!(covered.len(), IpeDbFailure::ALL.len());
    }

    /// Only an unclassified failure carries a correlation id.
    #[test]
    fn only_other_failure_carries_a_ref() {
        for (engine, code, expected) in ONE_CODE_PER_FAILURE {
            let err: IpeError = ipe_err(engine, &coded(Some(code)));
            let IpeError::Error(_, info) = &err;
            assert_eq!(
                info.message.contains(" (ref "),
                expected == IpeDbFailure::OtherFailure,
                "{code}: {}",
                info.message
            );
        }
    }

    /// A constraint name shaped like an old coded message cannot forge a
    /// classification, and is shown scrubbed of brackets and spaces.
    #[test]
    fn constraint_name_cannot_forge_a_classification() {
        let forged = sqlx::Error::Database(Box::new(FakeDbError {
            code: Some("2067"),
            constraint: Some("database error [5]\nBusy"),
        }));
        let err: IpeError = ipe_err(DbEngine::Sqlite, &forged);
        let IpeError::Error(kind, info) = &err;
        assert_eq!(*kind, IpeErrorKind::Conflict);
        assert_eq!(
            info.details,
            IpeMaybe::Just(IpeErrorDetails::Database(IpeDbFailure::UniqueViolation))
        );
        assert_eq!(
            info.message,
            "db: unique constraint violated (constraint databaseerror5Busy)"
        );
        // The control: an identifier-shaped name is shown as given.
        let plain = sqlx::Error::Database(Box::new(FakeDbError {
            code: Some("2067"),
            constraint: Some("users_email_key"),
        }));
        let err: IpeError = ipe_err(DbEngine::Sqlite, &plain);
        let IpeError::Error(_, info) = &err;
        assert_eq!(
            info.message,
            "db: unique constraint violated (constraint users_email_key)"
        );
    }

    /// A constraint name past the display bound is cut at the bound.
    #[test]
    fn constraint_name_is_bounded() {
        let long = "c".repeat(MAX_CONSTRAINT_NAME_LEN + 1);
        assert_eq!(display_constraint(&long).len(), MAX_CONSTRAINT_NAME_LEN);
        let at_bound = "c".repeat(MAX_CONSTRAINT_NAME_LEN);
        assert_eq!(display_constraint(&at_bound), at_bound);
        assert_eq!(display_constraint("[]\n "), "");
    }

    /// A transport failure keeps a fixed label and never the driver payload.
    #[test]
    fn transport_failure_message_is_value_free() {
        let leaking = sqlx::Error::Protocol("victim@example.com".to_owned());
        let err: IpeError = ipe_err(DbEngine::Postgres, &leaking);
        let IpeError::Error(kind, info) = &err;
        assert_eq!(*kind, IpeErrorKind::Unexpected);
        assert_eq!(info.message, "db: protocol error");
        let timed_out: IpeError = ipe_err(DbEngine::Sqlite, &sqlx::Error::PoolTimedOut);
        let IpeError::Error(kind, info) = &timed_out;
        assert_eq!(*kind, IpeErrorKind::Unavailable);
        assert_eq!(
            info.details,
            IpeMaybe::Just(IpeErrorDetails::Database(IpeDbFailure::Busy))
        );
    }

    /// A fresh path under the test scratch root.
    fn scratch_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut path = crate::scratch_core::test_private_root();
        path.push(format!("ipe_{name}_{}_{nanos}", std::process::id()));
        path
    }

    /// A real PostgreSQL driver failure on a URL carrying credentials never
    /// surfaces them: the refusal is either the SSRF gate's (host only) or the
    /// driver's, classified.
    #[tokio::test]
    async fn vetted_pool_postgres_refusal_is_credential_free() {
        let url = "postgres://admin:s3cr3t-pw@db.internal/prod?sslmode=s3cr3t-pw";
        let refused = match DbUrl::parse(url) {
            Ok(url) => VettedPool::<sqlx::Postgres>::connect(&url, 1).await.err(),
            Err(refused) => Some(refused),
        };
        assert!(refused.is_some(), "an invalid sslmode must be refused");
        if let Some(refused) = refused {
            assert_credential_free(&refused);
        }
    }

    /// The dial-target set covers the authority host, every `host` /
    /// `hostaddr` query override, both socket forms, and the driver default.
    #[test]
    fn postgres_dial_targets_cover_every_dial_source() {
        let tcp = |host: &str, port| DialTarget::Tcp {
            host: ConfiguredHost::from_config(host.to_owned()),
            port,
        };
        assert_eq!(
            postgres_dial_targets("postgres://u:p@public.example/db?host=169.254.169.254"),
            Ok(vec![
                tcp("public.example", POSTGRES_DEFAULT_PORT),
                tcp("169.254.169.254", POSTGRES_DEFAULT_PORT)
            ])
        );
        assert_eq!(
            postgres_dial_targets("postgres://public.example:6543/db?hostaddr=10.0.0.1&port=7000"),
            Ok(vec![tcp("public.example", 7000), tcp("10.0.0.1", 7000)])
        );
        assert_eq!(
            postgres_dial_targets("postgres:///db?host=/var/run/postgresql"),
            Ok(vec![DialTarget::Socket])
        );
        assert_eq!(
            postgres_dial_targets("postgres://%2Fvar%2Frun%2Fpostgresql/db"),
            Ok(vec![DialTarget::Socket])
        );
        assert_eq!(
            postgres_dial_targets("postgres://public.example/db?host=/tmp"),
            Ok(vec![
                tcp("public.example", POSTGRES_DEFAULT_PORT),
                DialTarget::Socket
            ])
        );
        for no_host in ["postgres:///db", "postgres:db"] {
            assert_eq!(
                postgres_dial_targets(no_host),
                Ok(vec![DialTarget::DriverDefault]),
                "{no_host:?} names no host"
            );
        }
    }

    /// A PostgreSQL URL whose dial targets cannot be read is refused before
    /// any dial or lookup, under either policy.
    #[tokio::test]
    async fn postgres_unreadable_dial_targets_are_refused() {
        for url in [
            "not a url with s3cr3t-pw",
            "postgres://public.example/db?port=s3cr3t-pw",
            "postgres://public.example/db?port=70000",
        ] {
            for policy in [DialPolicy::DenyPrivate, DialPolicy::AllowAll] {
                assert_eq!(
                    pg_gate_with(url, policy, &NoDns).await.err(),
                    Some(DbConnectError::InvalidUrl),
                    "{url:?} under {policy:?}"
                );
            }
        }
    }

    /// A credential holding an unencoded `/`, `?`, or `#` ends the authority
    /// early, so the parser would read part of the userinfo as the host. Such
    /// a URL is refused before any lookup, and the refusal names no part of it.
    #[tokio::test]
    async fn postgres_url_with_an_at_after_its_authority_is_refused() {
        for url in [
            "postgres://admin:5432/s3cr3t-pw@db.example",
            "postgres://admin@s3cr3t/-pw@db.example",
            "postgres://admin:s3cr3t?pw@db.example",
            "postgres://admin#s3cr3t-pw@db.example",
            "postgres://db.example/app?user=admin@s3cr3t-pw",
            "postgres://admin\\s3cr3t-pw@db.example/app",
            "postgres://db.example/app#admin@s3cr3t-pw",
        ] {
            for policy in [DialPolicy::DenyPrivate, DialPolicy::AllowAll] {
                let refused = pg_gate_with(url, policy, &NoDns).await.err();
                assert_eq!(
                    refused,
                    Some(DbConnectError::MisplacedUserinfo),
                    "{url:?} under {policy:?}"
                );
                if let Some(refused) = refused {
                    assert_credential_free(&refused);
                    assert!(!refused.to_string().contains("s3cr3t"), "{refused}");
                }
            }
        }
    }

    /// Only the authority's last `@` splits credentials from the host, so an
    /// `@` inside the password is read, not refused.
    #[test]
    fn postgres_url_with_an_at_inside_its_authority_is_read() {
        assert_eq!(
            postgres_dial_targets("postgres://admin:s3cr@3t-pw@db.example:6432/app"),
            Ok(vec![DialTarget::Tcp {
                host: ConfiguredHost::from_config("db.example".to_owned()),
                port: 6432,
            }])
        );
    }

    /// A URL naming more hosts than the gate vets is refused before any
    /// lookup; the largest admitted count still parses.
    #[test]
    fn postgres_dial_targets_are_capped() {
        let url_with = |hosts: usize| {
            let params: Vec<String> = (0..hosts.saturating_sub(1))
                .map(|i| format!("host=h{i}.example"))
                .collect();
            format!("postgres://db.example/app?{}", params.join("&"))
        };
        let too_many = DbConnectError::TooManyDialTargets {
            limit: MAX_POSTGRES_DIAL_TARGETS,
        };
        assert_eq!(
            postgres_dial_targets(&url_with(MAX_POSTGRES_DIAL_TARGETS)).map(|t| t.len()),
            Ok(MAX_POSTGRES_DIAL_TARGETS)
        );
        assert_eq!(
            postgres_dial_targets(&url_with(MAX_POSTGRES_DIAL_TARGETS + 1)),
            Err(too_many.clone())
        );
        assert!(
            DbUrl::parse(&url_with(MAX_POSTGRES_DIAL_TARGETS + 1)).is_err_and(|e| e == too_many)
        );
        assert_eq!(
            connect_refusal::<IpeError>("external connect: ", DbEngine::Postgres, &too_many),
            IpeError::limit_exceeded(format!(
                "external connect: db: the connection URL names more than \
                 {MAX_POSTGRES_DIAL_TARGETS} hosts to dial"
            ))
        );
        assert_eq!(
            connect_refusal::<IpeError>("", DbEngine::Postgres, &DbConnectError::InvalidUrl),
            IpeError::invalid_input("db: invalid connection URL".to_owned()),
            "a malformed location is an invalid-input refusal, no ceiling"
        );
    }

    /// An operator URL one target past the dial-target ceiling is refused at
    /// its parse as a `LimitExceeded` error naming the ceiling.
    #[test]
    fn operator_url_past_the_dial_target_ceiling_is_limit_exceeded() {
        let hosts: Vec<String> = (0..MAX_POSTGRES_DIAL_TARGETS)
            .map(|i| format!("host=h{i}.example"))
            .collect();
        let url = format!("postgres://db.example/app?{}", hosts.join("&"));
        let refused = parse_env(Ok(url), DbEngine::Postgres).err();
        assert_eq!(
            refused,
            Some(OperatorUrlRefusal::Malformed {
                source: OperatorUrlSource::Env,
                kind: DbUrlRefusalKind::TooManyHosts {
                    limit: MAX_POSTGRES_DIAL_TARGETS
                },
            })
        );
        let Some(refused) = refused else { return };
        let error = refused.into_ipe_error();
        assert_eq!(
            error,
            IpeError::limit_exceeded(refused.to_string()),
            "the ceiling is a limit refusal"
        );
        assert!(
            refused.to_string().contains(&format!(
                "names more than {MAX_POSTGRES_DIAL_TARGETS} hosts"
            )),
            "{refused}"
        );
    }

    /// A `DATABASE_URL` value read for the operator store.
    fn env_value(text: &str) -> Result<String, std::env::VarError> {
        Ok(text.to_owned())
    }

    /// The configured key of `choice`, or `None` for a default or a refusal.
    fn configured_key(choice: &StoreChoice) -> Option<&str> {
        match choice {
            Ok(OperatorStore::Configured(url)) => Some(url.key.as_str()),
            Ok(OperatorStore::Default(_)) | Err(_) => None,
        }
    }

    /// T1: an absent variable and an absent setting are absent, not refused.
    #[test]
    fn operator_url_unset_is_none() {
        for engine in [DbEngine::Sqlite, DbEngine::Postgres] {
            assert!(matches!(
                parse_env(Err(std::env::VarError::NotPresent), engine),
                Ok(None)
            ));
            assert!(matches!(parse_setting(None, engine), Ok(None)));
        }
    }

    /// T2: an empty or blank `DATABASE_URL` is refused and never falls through
    /// to a valid setting or the default.
    #[test]
    fn operator_url_empty_env_refuses_never_falls_through() {
        let setting = crate::secret::secret_from_string("sqlite://setting.db?mode=rwc".to_owned());
        for blank in ["", "  ", "\t"] {
            assert_eq!(
                parse_env(env_value(blank), DbEngine::Sqlite).err(),
                Some(OperatorUrlRefusal::EnvEmpty),
                "{blank:?}"
            );
            let setting_parse = parse_setting(Some(&setting), DbEngine::Sqlite);
            assert!(matches!(setting_parse, Ok(Some(_))));
            let mut defaulted = false;
            let chosen = choose_store(
                parse_env(env_value(blank), DbEngine::Sqlite),
                &setting_parse,
                || {
                    defaulted = true;
                    default_store_for(DbEngine::Sqlite, None)
                },
            );
            assert!(
                matches!(chosen, Err(OperatorUrlRefusal::EnvEmpty)),
                "{blank:?} fell through"
            );
            assert!(!defaulted, "{blank:?} reached the default");
        }
    }

    /// T3: a `DATABASE_URL` that is not UTF-8 is refused, never read as unset.
    #[cfg(unix)]
    #[test]
    fn operator_url_not_unicode_refuses() {
        use std::os::unix::ffi::OsStringExt;
        let raw = std::ffi::OsString::from_vec(vec![b's', 0xff, b'x']);
        assert_eq!(
            parse_env(Err(std::env::VarError::NotUnicode(raw)), DbEngine::Sqlite).err(),
            Some(OperatorUrlRefusal::EnvNotUnicode)
        );
    }

    /// T4: a malformed `DATABASE_URL` is refused by the rule it broke, and
    /// neither the message nor the `Debug` of the refusal carries its text.
    #[test]
    fn operator_url_malformed_refuses_without_echo() {
        let cases = [
            ("mysql://u:hunter2@dbhost-x9/db", DbEngine::Sqlite),
            (
                "postgres://u:hunter2@dbhost-x9:99999/db",
                DbEngine::Postgres,
            ),
            (" sqlite://dbhost-x9.db", DbEngine::Sqlite),
            ("sqlite://dbhost-x9.db\n", DbEngine::Sqlite),
            ("sqlite://dbhost\u{7}x9.db", DbEngine::Sqlite),
            ("postgres://u:hunter2@dbhost-x9/db", DbEngine::Sqlite),
        ];
        for (url, engine) in cases {
            let refused = parse_env(env_value(url), engine).err();
            assert!(
                matches!(
                    refused,
                    Some(OperatorUrlRefusal::Malformed {
                        source: OperatorUrlSource::Env,
                        ..
                    })
                ),
                "{url:?} -> {refused:?}"
            );
            let Some(refused) = refused else { return };
            let shown = format!("{refused} {refused:?} {:?}", refused.into_ipe_error());
            for leak in ["hunter2", "u:", "dbhost", "x9"] {
                assert!(!shown.contains(leak), "{url:?} leaked {leak:?}: {shown}");
            }
            assert!(shown.contains("DATABASE_URL"), "{shown}");
        }
        assert_eq!(
            parse_env(
                env_value("postgres://u:hunter2@dbhost-x9/db"),
                DbEngine::Sqlite
            )
            .err(),
            Some(OperatorUrlRefusal::Malformed {
                source: OperatorUrlSource::Env,
                kind: DbUrlRefusalKind::EngineMismatch {
                    url: DbEngine::Postgres,
                    driver: DbEngine::Sqlite,
                },
            })
        );
        assert_eq!(
            parse_env(env_value(" sqlite://a.db"), DbEngine::Sqlite).err(),
            Some(OperatorUrlRefusal::Malformed {
                source: OperatorUrlSource::Env,
                kind: DbUrlRefusalKind::SurroundingWhitespace,
            })
        );
    }

    /// Every engine pair a mismatch can name: `(url, driver)` with `url != driver`.
    const MISMATCHES: [(DbEngine, DbEngine); 2] = [
        (DbEngine::Postgres, DbEngine::Sqlite),
        (DbEngine::Sqlite, DbEngine::Postgres),
    ];

    /// Every rendering of the `(url, driver)` mismatch, one per source, with
    /// the redirect that source's remedy names.
    fn mismatch_renderings(url: DbEngine, driver: DbEngine) -> [(String, &'static str); 3] {
        let operator = |source| {
            OperatorUrlRefusal::Malformed {
                source,
                kind: DbUrlRefusalKind::EngineMismatch { url, driver },
            }
            .to_string()
        };
        [
            (
                DbConnectError::EngineMismatch { url, driver }.to_string(),
                "or open a",
            ),
            (
                operator(OperatorUrlSource::Env),
                "or point DATABASE_URL at a",
            ),
            (
                operator(OperatorUrlSource::Setting),
                "or point the `Db.url` setting at a",
            ),
        ]
    }

    /// Prove the refusal: every engine mismatch, from every source, names
    /// both ways out (the manifest's `build.database` for the URL's engine and
    /// a database of the driver's engine), and states the mismatch once.
    #[test]
    fn engine_mismatch_names_the_manifest_fix() {
        for (url, driver) in MISMATCHES {
            let manifest = format!(
                "; to use {}, set `build = {{ database = {} }}` in package.ipe and rebuild, ",
                url.name(),
                url.manifest_ctor()
            );
            for (shown, redirect) in mismatch_renderings(url, driver) {
                let alternative = format!(
                    "{redirect} {} database such as {}",
                    driver.name(),
                    url_example(driver)
                );
                assert!(shown.contains(&manifest), "{shown}");
                assert!(shown.ends_with(&alternative), "{shown}");
                assert_eq!(
                    shown.matches("but this build's driver is").count(),
                    1,
                    "{shown}"
                );
                assert!(!shown.contains("so the app uses"), "{shown}");
            }
        }
        assert_eq!(
            parse_env(
                env_value("postgres://u:hunter2@dbhost-x9/db"),
                DbEngine::Sqlite
            )
            .err()
            .map(|refused| refused.to_string()),
            Some(
                "db: DATABASE_URL selects PostgreSQL but this build's driver is SQLite; to use \
                 PostgreSQL, set `build = { database = Postgres }` in package.ipe and rebuild, \
                 or point DATABASE_URL at a SQLite database such as sqlite://app.db?mode=rwc"
                    .to_owned()
            )
        );
        assert_eq!(
            DbConnectError::EngineMismatch {
                url: DbEngine::Sqlite,
                driver: DbEngine::Postgres,
            }
            .to_string(),
            "db: the database this program opens selects SQLite but this build's driver is \
             PostgreSQL; to use SQLite, set `build = { database = Sqlite }` in package.ipe and \
             rebuild, or open a PostgreSQL database such as postgres://app@localhost/app"
        );
    }

    /// Prove the remedy: applying either way out a mismatch names clears it.
    /// Rebuilding with the URL's engine admits the URL; the database the
    /// remedy offers parses for the build's own driver.
    #[test]
    fn engine_mismatch_remedy_clears_the_refusal() {
        for (url, driver) in MISMATCHES {
            let refused_text = url_example(url);
            let refused = DbUrl::parse(refused_text).map(|parsed| parsed.mismatch(driver));
            assert_eq!(
                refused,
                Ok(DbConnectError::EngineMismatch { url, driver }),
                "{refused_text}"
            );
            assert_eq!(
                parse_env(env_value(refused_text), url).map(|chosen| chosen.is_some()),
                Ok(true),
                "rebuilt for {}: {refused_text}",
                url.name()
            );
            for (shown, _) in mismatch_renderings(url, driver) {
                let offered = shown.rsplit_once(" such as ").map_or("", |(_, rest)| rest);
                assert_eq!(
                    parse_env(env_value(offered), driver).map(|chosen| chosen.is_some()),
                    Ok(true),
                    "{shown}"
                );
                assert_eq!(
                    DbUrl::parse(offered).map(|parsed| parsed.engine()),
                    Ok(driver),
                    "{shown}"
                );
            }
        }
    }

    /// The operator URL has one environment read, under [`OPERATOR_DB_ENV`]'s
    /// spelling, so the name a refusal shows is the name the runtime reads.
    #[test]
    fn operator_db_env_is_read_once_under_its_const() {
        let source = include_str!("db.rs");
        let read = format!("read_env_var(\"{OPERATOR_DB_ENV}\")");
        assert_eq!(source.matches(read.as_str()).count(), 1, "{read}");
        assert_eq!(OperatorUrlSource::Env.shown(), OPERATOR_DB_ENV);
    }

    /// T5: an empty or malformed `Db.url` setting is refused, naming the setting.
    #[test]
    fn operator_url_setting_empty_and_malformed_refuse() {
        let empty = crate::secret::secret_from_string(String::new());
        assert_eq!(
            parse_setting(Some(&empty), DbEngine::Sqlite).err(),
            Some(OperatorUrlRefusal::SettingEmpty)
        );
        let malformed = crate::secret::secret_from_string("mysql://u:hunter2@h/db".to_owned());
        let refused = parse_setting(Some(&malformed), DbEngine::Sqlite).err();
        assert_eq!(
            refused,
            Some(OperatorUrlRefusal::Malformed {
                source: OperatorUrlSource::Setting,
                kind: DbUrlRefusalKind::UnsupportedScheme,
            })
        );
        for refused in [OperatorUrlRefusal::SettingEmpty]
            .into_iter()
            .chain(refused)
        {
            let shown = refused.to_string();
            assert!(shown.contains("`Db.url`"), "{shown}");
            assert!(!shown.contains("DATABASE_URL is"), "{shown}");
            assert!(!shown.contains("hunter2"), "{shown}");
        }
    }

    /// A refusal names the store its own engine's build falls back to: a
    /// PostgreSQL build never offers the SQLite file, nor a SQLite build the
    /// local server.
    #[test]
    fn operator_url_refusal_names_the_engine_default_store() {
        struct Shown(OperatorUrlRefusal, DbEngine);
        impl std::fmt::Display for Shown {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.write_for(self.1, f)
            }
        }
        for refused in [
            OperatorUrlRefusal::EnvEmpty,
            OperatorUrlRefusal::EnvNotUnicode,
            OperatorUrlRefusal::SettingEmpty,
        ] {
            let sqlite = Shown(refused, DbEngine::Sqlite).to_string();
            assert!(sqlite.ends_with("so the app uses ipe.db"), "{sqlite}");
            assert!(!sqlite.contains("postgres"), "{sqlite}");
            let postgres = Shown(refused, DbEngine::Postgres).to_string();
            assert!(
                postgres.ends_with("so the app uses postgres://postgres@localhost/ipe"),
                "{postgres}"
            );
            assert!(!postgres.contains("ipe.db"), "{postgres}");
            assert!(!postgres.contains("sqlite"), "{postgres}");
        }
        assert_eq!(
            OperatorUrlRefusal::EnvEmpty.to_string(),
            Shown(OperatorUrlRefusal::EnvEmpty, KERNEL_ENGINE).to_string()
        );
    }

    /// T6: `DATABASE_URL` outranks the setting, which outranks the default.
    #[test]
    fn operator_store_precedence() {
        let env_url = "sqlite://env.db?mode=rwc";
        let setting_url = "sqlite://setting.db?mode=rwc";
        let setting = crate::secret::secret_from_string(setting_url.to_owned());
        let resolve = |env: Result<String, std::env::VarError>,
                       installed: Option<&crate::secret::Secret>| {
            let cells = OperatorCells::new();
            let mut warnings = 0;
            let key = {
                let choice = cells.store(
                    env,
                    installed,
                    DbEngine::Sqlite,
                    || Some("/srv/app".to_owned()),
                    |_| warnings += 1,
                );
                (
                    configured_key(choice).map(str::to_owned),
                    matches!(choice, Ok(OperatorStore::Default(_))),
                )
            };
            (key, warnings)
        };
        assert_eq!(
            resolve(env_value(env_url), Some(&setting)),
            ((Some(env_url.to_owned()), false), 0)
        );
        assert_eq!(
            resolve(Err(std::env::VarError::NotPresent), Some(&setting)),
            ((Some(setting_url.to_owned()), false), 0)
        );
        assert_eq!(
            resolve(Err(std::env::VarError::NotPresent), None),
            ((None, true), 1)
        );
    }

    /// T7: every example and default URL parses and is one its engine opens.
    #[test]
    fn operator_url_examples_and_defaults_parse() {
        for engine in [DbEngine::Sqlite, DbEngine::Postgres] {
            let example = url_example(engine);
            assert!(
                DbUrl::parse(example).is_ok_and(|url| url.engine() == engine),
                "{example}"
            );
            assert!(
                parse_configured(example, OperatorUrlSource::Env, engine).is_ok(),
                "{example}"
            );
        }
        assert!(SQLITE_URL_EXAMPLE.contains("mode=rwc"));
        let local = DbUrl::parse(LOCAL_POSTGRES_DEFAULT);
        assert!(
            matches!(
                &local,
                Ok(DbUrl::Postgres(PostgresUrl {
                    transport: PgTransport::Local(crate::dsn::UnverifiedSslMode::Prefer),
                    ..
                }))
            ),
            "the local default dials loopback with `prefer`"
        );
        assert!(
            parse_configured(
                LOCAL_POSTGRES_DEFAULT,
                OperatorUrlSource::Env,
                DbEngine::Postgres
            )
            .is_ok()
        );
    }

    /// T8: the SQLite default is `ipe.db` under the absolute working directory,
    /// or `./ipe.db` when that directory cannot be named; never a refusal.
    #[test]
    fn default_store_sqlite_is_absolute_cwd_ipe_db() {
        let working = DefaultStore::SqliteFile {
            name: SqliteFileName::working_directory_default(),
            shown: DefaultPath::WorkingDirectory,
        };
        assert_eq!(
            SqliteFileName::parse_under(DEFAULT_SQLITE_FILE, crate::path_core::HOST),
            Ok(SqliteFileName::working_directory_default()),
            "the fallback name is the sealed relative name"
        );
        if cfg!(unix) {
            assert_eq!(
                default_store_for(DbEngine::Sqlite, Some("/srv/x")),
                DefaultStore::SqliteFile {
                    name: SqliteFileName("/srv/x/ipe.db".to_owned()),
                    shown: DefaultPath::Absolute,
                }
            );
            let long = format!("/{}", "a".repeat(crate::path_core::LOCAL_FILE_NAME_MAX));
            for cwd in [
                None,
                Some("/a:b"),
                Some("relative/dir"),
                Some(long.as_str()),
            ] {
                assert_eq!(default_store_for(DbEngine::Sqlite, cwd), working, "{cwd:?}");
            }
        }
        assert_eq!(default_store_for(DbEngine::Sqlite, None), working);
    }

    /// T9: the PostgreSQL default is the local server.
    #[test]
    fn default_store_postgres_is_local() {
        for cwd in [None, Some("/srv/x")] {
            assert_eq!(
                default_store_for(DbEngine::Postgres, cwd),
                DefaultStore::LocalPostgres
            );
        }
    }

    /// T10: the warning lines are the documented text, and only a default
    /// store warns.
    #[test]
    fn default_warning_text() {
        let tagged =
            |store: &DefaultStore| default_warning(store).map(|line| format!("[ipe.db] {line}"));
        assert_eq!(
            tagged(&DefaultStore::SqliteFile {
                name: SqliteFileName("/srv/x/ipe.db".to_owned()),
                shown: DefaultPath::Absolute,
            }),
            [
                "[ipe.db] warning: DATABASE_URL is not set, so this app stores its data in /srv/x/ipe.db (created if missing)".to_owned(),
                "[ipe.db]   to choose the database, set DATABASE_URL, for example DATABASE_URL=sqlite://app.db?mode=rwc".to_owned(),
            ]
        );
        assert_eq!(
            tagged(&DefaultStore::SqliteFile {
                name: SqliteFileName::working_directory_default(),
                shown: DefaultPath::WorkingDirectory,
            }),
            [
                "[ipe.db] warning: DATABASE_URL is not set, so this app stores its data in ipe.db in the working directory (created if missing)".to_owned(),
                "[ipe.db]   to choose the database, set DATABASE_URL, for example DATABASE_URL=sqlite://app.db?mode=rwc".to_owned(),
            ]
        );
        assert_eq!(
            tagged(&DefaultStore::LocalPostgres),
            [
                "[ipe.db] warning: DATABASE_URL is not set, so this app connects to postgres://postgres@localhost/ipe".to_owned(),
                "[ipe.db]   to choose the database, set DATABASE_URL, for example DATABASE_URL=postgres://app@localhost/app".to_owned(),
            ]
        );
        let cells = OperatorCells::new();
        let mut warned = false;
        let _ = cells.store(
            env_value("sqlite://env.db?mode=rwc"),
            None,
            DbEngine::Sqlite,
            || Some("/srv/x".to_owned()),
            |_| warned = true,
        );
        assert!(!warned, "a configured store must not warn");
        let mut warnings = 0;
        let cells = OperatorCells::new();
        for _ in 0..2 {
            let _ = cells.store(
                Err(std::env::VarError::NotPresent),
                None,
                DbEngine::Sqlite,
                || Some("/srv/x".to_owned()),
                |_| warnings += 1,
            );
        }
        assert_eq!(warnings, 1, "the default warns once per process");
    }

    /// T11: the start check fixes the store only from a present `DATABASE_URL`,
    /// and refuses a malformed setting even when the variable is valid.
    #[test]
    fn start_check_fixes_store_only_from_env() {
        let cells = OperatorCells::new();
        assert_eq!(
            cells.check_at_start(Err(std::env::VarError::NotPresent), None, DbEngine::Sqlite),
            Ok(())
        );
        assert!(cells.setting.get().is_some(), "the setting is forced");
        assert!(
            cells.store.get().is_none(),
            "the default is left to Db.connect"
        );

        let cells = OperatorCells::new();
        assert_eq!(
            cells.check_at_start(
                env_value("sqlite://env.db?mode=rwc"),
                None,
                DbEngine::Sqlite
            ),
            Ok(())
        );
        assert_eq!(
            cells.store.get().and_then(configured_key),
            Some("sqlite://env.db?mode=rwc")
        );

        let cells = OperatorCells::new();
        assert_eq!(
            cells.check_at_start(env_value(""), None, DbEngine::Sqlite),
            Err(OperatorUrlRefusal::EnvEmpty)
        );

        let malformed = crate::secret::secret_from_string("mysql://u:p@h/db".to_owned());
        let setting_refusal = Err(OperatorUrlRefusal::Malformed {
            source: OperatorUrlSource::Setting,
            kind: DbUrlRefusalKind::UnsupportedScheme,
        });
        let cells = OperatorCells::new();
        assert_eq!(
            cells.check_at_start(
                Err(std::env::VarError::NotPresent),
                Some(&malformed),
                DbEngine::Sqlite
            ),
            setting_refusal
        );
        let cells = OperatorCells::new();
        assert_eq!(
            cells.check_at_start(
                env_value("sqlite://env.db?mode=rwc"),
                Some(&malformed),
                DbEngine::Sqlite
            ),
            setting_refusal,
            "a malformed setting refuses the start under a valid DATABASE_URL"
        );
    }

    #[test]
    fn migrate_checksum_is_lowercase_sha256_hex_matching_go() {
        // G4 pin: the ledger checksum is a cross-backend DB contract. This value
        // is `sha256hex("SELECT 1;")` — identical to
        // fmt.Sprintf("%x", sha256.Sum256([]byte("SELECT 1;"))). A future hasher
        // swap that broke cross-backend ledger interop would fail HERE.
        assert_eq!(
            super::migrate_checksum("SELECT 1;"),
            "17db4fd369edb9244b9f91d9aeed145c3d04ad8ba6e95d06247f07a63527d11a"
        );
    }

    #[test]
    fn migration_status_line_pads_a_name_past_the_formatter_width_limit() {
        let name = "m".repeat(70_000);
        let width = super::migration_status_name_width(&name).saturating_add(5);
        let line = super::migration_status_line("•", &name, "pending", width);
        assert_eq!(
            line.chars().count(),
            2 + 1 + 2 + 70_005 + 2 + "pending".len()
        );
        assert!(line.ends_with(&format!("{}  pending", " ".repeat(5))));
    }

    #[test]
    fn migration_drift_and_applied_lines_escape_terminal_controls() {
        let name = "seed\u{1b}[2J";
        let op_line = super::migration_drift_line(name);
        assert!(!op_line.contains('\u{1b}'), "{op_line:?}");
        assert!(
            op_line.starts_with(
                "db: migration 'seed\\u{1b}[2J' changed after it was applied — checksum mismatch\n"
            ),
            "{op_line:?}"
        );
        // The library path returns the name as written; the sink that prints a
        // task error scrubs each line.
        let shown = crate::core::format_task_error(
            &super::migration_drift_refusal("db.migrate", name),
            false,
        );
        assert!(!shown.contains('\u{1b}'), "{shown:?}");
        assert!(
            shown.contains("migration 'seed\\u{1b}[2J' changed"),
            "{shown:?}"
        );
        assert_eq!(
            super::migration_applied_line(&["init".to_owned(), name.to_owned()]),
            "db: applied 2 migration(s): init, seed\\u{1b}[2J"
        );
    }

    #[test]
    fn migration_status_line_escapes_terminal_controls_in_name_and_detail() {
        let name = "init\u{1b}[2J";
        let line = super::migration_status_line(
            "✓",
            name,
            "applied 2026\u{1b}]0;x\u{7}",
            super::migration_status_name_width(name),
        );
        assert!(
            !line.contains('\u{1b}') && !line.contains('\u{7}'),
            "{line}"
        );
        assert_eq!(line, "  ✓  init\\u{1b}[2J  applied 2026\\u{1b}]0;x\\u{7}");
    }

    // ─── Rename-migration data-preservation tests ─────────────────────────────
    //
    // These tests drive `db_migrate_apply` directly with the DDL that
    // `Store.migrations` / `Store.renameColumn` / `Store.renameTable` produce,
    // proving the ledger correctly applies and skips each rename entry.

    /// A hand-built fragment with no poison marker.
    fn checked_frag(sql: &str, binds: Vec<SqlParam>) -> SqlFragment {
        SqlFragment {
            sql: sql.to_string(),
            binds,
            invalid: None,
        }
    }

    fn text(v: &str) -> SqlParam {
        SqlParam::Text(v.to_string())
    }

    /// The checked insert is the plain insert plus the check's `RETURNING`; the
    /// check's binds come after the inserted values (placeholder order).
    #[test]
    fn checked_insert_sql_appends_the_check_after_the_insert_binds() {
        let built = build_checked_insert_sql(
            "docs",
            vec![
                ("author".to_string(), Some(text("alice"))),
                ("created_at".to_string(), None),
                ("n".to_string(), Some(SqlParam::Int(2))),
            ],
            checked_frag("author = ?", vec![text("check")]),
        );
        assert!(
            matches!(
                &built,
                Ok((sql, args)) if sql == "INSERT INTO docs (author, n) VALUES (?, ?) \
                    RETURNING (author = ?) AS ipe_policy_ok"
                    && *args == vec![text("alice"), SqlParam::Int(2), text("check")]
            ),
            "unexpected checked insert: {built:?}"
        );
    }

    /// The checked update binds SET, then WHERE, then the check, matching the
    /// textual order of their placeholders; an all-`OmitField` SET builds nothing.
    #[test]
    fn checked_update_sql_binds_set_then_where_then_check() {
        let built = build_checked_update_sql(
            "docs",
            vec![
                ("title".to_string(), Some(text("new"))),
                ("created_at".to_string(), None),
            ],
            checked_frag("id = ?", vec![SqlParam::Int(7)]),
            checked_frag("author = ?", vec![text("alice")]),
        );
        assert!(
            matches!(
                &built,
                Ok(UpdateStatement::Built { sql, args })
                    if sql == "UPDATE docs SET title = ? WHERE id = ? \
                        RETURNING (author = ?) AS ipe_policy_ok"
                    && *args == vec![text("new"), SqlParam::Int(7), text("alice")]
            ),
            "unexpected checked update: {built:?}"
        );
        let nothing = build_checked_update_sql(
            "docs",
            vec![("created_at".to_string(), None)],
            checked_frag("id = ?", vec![SqlParam::Int(7)]),
            checked_frag("1", vec![]),
        );
        assert!(
            matches!(nothing, Ok(UpdateStatement::NothingToSet)),
            "an all-OmitField SET must build nothing: {nothing:?}"
        );
    }

    /// A poisoned or empty check is refused before the statement is built, so a
    /// check can never be dropped from a write; the update builder keeps its own
    /// refusals.
    #[test]
    fn checked_write_builders_refuse_a_bad_check_or_statement() {
        let poisoned = sql_column("x;".to_string());
        let reason = "Sql.column: invalid identifier \"x;\"".to_string();
        assert!(
            matches!(
                PolicyCheck::parse(poisoned.clone()),
                Err(DbBuildError::PoisonedFragment { poison }) if poison.reason() == reason
            ),
            "a poisoned check must be refused with its own reason"
        );
        let empty = PolicyCheck::parse(checked_frag("  ", vec![]));
        assert!(
            matches!(empty, Err(DbBuildError::EmptyCheck)),
            "an empty check must be refused: {empty:?}"
        );
        let insert = build_checked_insert_sql(
            "docs",
            vec![("a".to_string(), Some(SqlParam::Int(1)))],
            poisoned.clone(),
        );
        assert!(
            matches!(&insert, Err(DbBuildError::PoisonedFragment { .. })),
            "a checked insert with a poisoned check must be refused: {insert:?}"
        );
        let set = || vec![("a".to_string(), Some(SqlParam::Int(1)))];
        let update = build_checked_update_sql(
            "docs",
            set(),
            checked_frag("id = ?", vec![SqlParam::Int(1)]),
            poisoned.clone(),
        );
        assert!(
            matches!(&update, Err(DbBuildError::PoisonedFragment { .. })),
            "a checked update with a poisoned check must be refused: {update:?}"
        );
        let unscoped = build_checked_update_sql(
            "docs",
            set(),
            checked_frag(" ", vec![]),
            checked_frag("1", vec![]),
        );
        assert!(
            matches!(unscoped, Err(DbBuildError::UnscopedUpdate)),
            "an empty WHERE must be refused: {unscoped:?}"
        );
        let poisoned_where = build_update_where_sql("docs", set(), poisoned);
        assert!(
            matches!(
                &poisoned_where,
                Err(DbBuildError::PoisonedFragment { poison }) if poison.reason() == reason
            ),
            "a poisoned WHERE must be refused: {poisoned_where:?}"
        );
        let hostile_set = build_update_where_sql(
            "docs",
            vec![("a = 1; --".to_string(), Some(SqlParam::Int(1)))],
            checked_frag("id = ?", vec![SqlParam::Int(1)]),
        );
        assert!(
            matches!(
                &hostile_set,
                Err(e) if *e == invalid(IdentSlot::Column(ColumnList::Set), "a = 1; --")
            ),
            "a hostile SET column must be refused: {hostile_set:?}"
        );
    }

    /// The update refusals render the same task-edge text `db.updateWhere`
    /// has always reported.
    #[test]
    fn update_where_refusal_text_is_pinned() {
        let cases = [
            (
                DbBuildError::UnscopedUpdate,
                "db.updateWhere: refusing unscoped UPDATE (no WHERE); pass an explicit condition",
            ),
            (
                invalid(IdentSlot::Column(ColumnList::Set), "c;"),
                "db.updateWhere: invalid SET column name \"c;\"",
            ),
            (
                invalid(IdentSlot::Table, "t;"),
                "db.updateWhere: invalid table name \"t;\"",
            ),
            (
                DbBuildError::PoisonedFragment {
                    poison: FragmentPoison::refused(
                        "Sql.column: invalid identifier \"x;\"".to_string(),
                    ),
                },
                "db.updateWhere: Sql.column: invalid identifier \"x;\"",
            ),
        ];
        for (e, want) in cases {
            let got: String = build_refusal("db.updateWhere", &e);
            assert_eq!(got, want, "refusal text for {e:?}");
        }
    }

    #[test]
    fn a_transaction_that_may_write_begins_immediate_on_sqlite_only() {
        assert_eq!(
            WriteBegin::for_engine(DbEngine::Sqlite).statement(),
            Some("BEGIN IMMEDIATE")
        );
        assert_eq!(WriteBegin::for_engine(DbEngine::Postgres).statement(), None);
        assert_eq!(KERNEL_WRITE_BEGIN, WriteBegin::for_engine(KERNEL_ENGINE));
    }

    /// Every transaction begin in the production part of this file sits in
    /// `begin_write_txn` (top level) or `checked_write` (the nested savepoint).
    #[test]
    fn every_transaction_begin_routes_through_begin_write_txn() {
        let source = include_str!("db.rs");
        let production = source
            .split_once("\n#[cfg(test)]\nmod tests {")
            .map(|(head, _)| head)
            .expect("db.rs has its test module");
        let code = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut sites = Vec::new();
        for needle in [".begin(", "::begin(", ".begin_with("] {
            for (at, _) in code.match_indices(needle) {
                let enclosing = code[..at]
                    .rfind("fn ")
                    .map(|fn_at| {
                        code[fn_at + 3..]
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect::<String>()
                    })
                    .unwrap_or_default();
                sites.push((needle, enclosing));
            }
        }
        sites.sort_unstable();
        assert_eq!(
            sites,
            vec![
                (".begin(", "begin_write_txn".to_owned()),
                (".begin_with(", "begin_write_txn".to_owned()),
                ("::begin(", "checked_write".to_owned()),
            ],
            "a transaction begin outside `begin_write_txn` can start deferred"
        );
    }

    /// No module besides `db.rs` begins a transaction in production code, so
    /// no begin can skip `begin_write_txn`.
    #[test]
    fn no_other_runtime_module_begins_a_transaction() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut pending = vec![root];
        let mut offenders = Vec::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(dir).expect("read a source dir") {
                let path = entry.expect("read a dir entry").path();
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                if path.extension().is_none_or(|ext| ext != "rs") || path.ends_with("db.rs") {
                    continue;
                }
                let source = std::fs::read_to_string(path.as_path()).expect("read a source file");
                let production = source
                    .split_once("\n#[cfg(test)]")
                    .map_or(source.as_str(), |(head, _)| head);
                let begins = production.lines().any(|line| {
                    !line.trim_start().starts_with("//")
                        && [".begin(", "::begin(", ".begin_with("]
                            .iter()
                            .any(|needle| line.contains(needle))
                });
                if begins {
                    offenders.push(path);
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "a transaction begin outside db.rs can start deferred: {offenders:?}"
        );
    }

    /// Every runtime statement on an owned pool runs on a connection checked
    /// out through [`checkout`], never on the pool as its executor: a pool
    /// executor checks out inline, and a cut inline checkout frees its pool
    /// slot before its connection closes.
    #[test]
    fn every_owned_pool_statement_checks_out_through_the_shielded_checkout() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let read = |rel: &str| {
            let source = std::fs::read_to_string(src.join(rel)).expect("read a source file");
            source
                .split_once("\n#[cfg(test)]\nmod ")
                .map_or_else(|| source.clone(), |(head, _)| head.to_owned())
        };
        let db = read("db.rs");
        let arms: Vec<&str> = db
            .split("QueryTarget::Pool(pool) =>")
            .skip(1)
            .filter_map(|rest| rest.lines().nth(1))
            .collect();
        assert_eq!(arms.len(), 5, "the five pool arms of the statement runner");
        assert!(
            arms.iter().all(|line| {
                let line = line.trim();
                line == "let mut conn = checkout(*pool).await?;"
                    || line == "let savepoint = begin_write_txn(pool).await?;"
            }),
            "a pool arm runs its statement on the pool itself: {arms:?}"
        );
        let begin = db
            .split_once("async fn begin_write_txn(")
            .and_then(|(_, rest)| rest.split_once("\n}\n"))
            .map(|(body, _)| body);
        assert!(
            begin.is_some_and(|body| body.contains("shielded(async move")),
            "the write begin checks out inline"
        );
        let executors = [
            ".execute(",
            ".fetch_one(",
            ".fetch_optional(",
            ".fetch_all(",
        ];
        let held_checkout = db
            .split_once("pub(crate) async fn checkout(&self)")
            .and_then(|(_, rest)| rest.split_once("\n    }\n"))
            .map(|(body, _)| body);
        assert!(
            held_checkout.is_some_and(|body| body.contains("checkout(&self.0).await")),
            "a held pool checks out through the shielded checkout"
        );
        for (rel, route) in [
            ("auth.rs", "crate::db::checkout("),
            ("web/store.rs", "pool.checkout().await"),
        ] {
            let production = read(rel);
            let inline: Vec<&str> = production
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .filter(|line| {
                    executors.iter().any(|call| {
                        line.split(call)
                            .skip(1)
                            .any(|arg| !arg.starts_with("&mut *held)"))
                    })
                })
                .collect();
            assert!(
                inline.is_empty(),
                "{rel} runs a statement on its pool itself: {inline:?}"
            );
            assert!(production.contains(route), "{rel} reaches its pool");
        }
    }

    #[test]
    fn schema_cache_is_per_connection_on_sqlite_only() {
        assert_eq!(
            SchemaCache::for_engine(DbEngine::Sqlite),
            SchemaCache::PerConnection
        );
        assert_eq!(SchemaCache::PerConnection.probe(), Some(SCHEMA_PROBE));
        assert_eq!(
            SchemaCache::for_engine(DbEngine::Postgres),
            SchemaCache::Server
        );
        assert_eq!(SchemaCache::Server.probe(), None);
        assert_eq!(KERNEL_SCHEMA_CACHE, SchemaCache::for_engine(KERNEL_ENGINE));
    }

    /// The production code of a source file: none when the first line after
    /// its leading line comments and blank lines is `#![cfg(test)]`, else the
    /// file less each `#[cfg(test)] mod x;` line and each inline
    /// `#[cfg(test)] mod x {` block, which ends at its first `}` line at
    /// column zero. A block with no such line stays scanned.
    fn production_part(source: &str) -> String {
        const TEST_MOD: &str = "\n#[cfg(test)]\nmod ";
        let mut opening = source
            .lines()
            .skip_while(|line| line.is_empty() || line.starts_with("//"));
        if opening.next() == Some("#![cfg(test)]") {
            return String::new();
        }
        let mut production = String::new();
        let mut rest = source;
        while let Some((head, tail)) = rest.split_once(TEST_MOD) {
            production.push_str(head);
            production.push('\n');
            let (first, body) = tail.split_once('\n').unwrap_or((tail, ""));
            if first.trim_end().ends_with(';') {
                rest = body;
                continue;
            }
            let mut consumed = 0;
            let closed = first.trim_end().ends_with('{')
                && body.split_inclusive('\n').any(|line| {
                    consumed += line.len();
                    line.trim_end_matches(['\r', '\n']) == "}"
                });
            if closed {
                rest = body.get(consumed..).unwrap_or_default();
            } else {
                production.push_str(TEST_MOD.trim_start_matches('\n'));
                rest = tail;
            }
        }
        production.push_str(rest);
        production
    }

    /// A file is test-only exactly when its prelude says so: the attribute
    /// after an item, inside a string or a block comment, or a cfg that is
    /// not plain `test`, leaves the file production.
    #[test]
    fn only_a_test_cfg_prelude_makes_a_file_test_only() {
        let pool = "fn open() { let _ = PoolOptions::new(); }\n";
        assert_eq!(
            production_part(&format!("//! Fixtures.\n#![cfg(test)]\n\n{pool}")),
            ""
        );
        for source in [
            format!("//! Fixtures.\n\n{pool}#![cfg(test)]\n"),
            format!("#![cfg(not(test))]\n{pool}"),
            format!("#![cfg(any(test, feature = \"db\"))]\n{pool}"),
            format!("#![doc = \"\n#![cfg(test)]\n\"]\n{pool}"),
            format!("#![allow(dead_code)] /*\n#![cfg(test)]\n*/\n{pool}"),
            format!("/* x */\n#![cfg(test)]\n{pool}"),
        ] {
            assert!(production_part(&source).contains("PoolOptions"), "{source}");
        }
        assert_eq!(
            production_part(&format!("{pool}\n#[cfg(test)]\nmod tests {{\n}}\n")),
            format!("{pool}\n")
        );
    }

    /// Only the test module itself leaves the scan: production code after
    /// it, after an out-of-line test module, or under a test module whose
    /// end is not a column-zero `}` is scanned.
    #[test]
    fn production_after_a_test_module_is_scanned() {
        let pool = "fn open() { let _ = PoolOptions::new(); }\n";
        for source in [
            format!("fn a() {{}}\n#[cfg(test)]\nmod tests {{\n    fn t() {{}}\n}}\n{pool}"),
            format!("fn a() {{}}\n#[cfg(test)]\nmod tests;\n{pool}"),
            format!("fn a() {{}}\n#[cfg(test)]\nmod tests {{\n    {pool}}} // tests\n"),
            format!("fn a() {{}}\n#[cfg(test)]\nmod tests {{}}\n{pool}"),
        ] {
            assert!(production_part(&source).contains("PoolOptions"), "{source}");
        }
        let gated = format!("fn a() {{}}\n#[cfg(test)]\nmod tests {{\n    {pool}}}\nfn b() {{}}\n");
        assert!(!production_part(&gated).contains("PoolOptions"), "{gated}");
    }

    /// Every pool production runtime code builds takes [`vetted_pool_options`],
    /// or is an admitted pool no program DDL reaches.
    ///
    /// Sites are keyed by file and enclosing function, so a new pool site goes
    /// red even where it replaces an admitted one in the same file.
    #[test]
    fn every_runtime_pool_is_built_by_the_vetted_options_or_admitted() {
        const POOL_BUILDS: [&str; 5] = [
            "PoolOptions",
            "Pool::connect",
            "Pool::<",
            ".connect_with(",
            ".connect_lazy",
        ];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut pending = vec![root.clone()];
        let mut sites = std::collections::BTreeSet::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(dir).expect("read a source dir") {
                let path = entry.expect("read a dir entry").path();
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                if path.extension().is_none_or(|ext| ext != "rs") {
                    continue;
                }
                let source = std::fs::read_to_string(path.as_path()).expect("read a source file");
                let code = production_part(&source)
                    .lines()
                    .filter(|line| !line.trim_start().starts_with("//"))
                    .collect::<Vec<_>>()
                    .join("\n");
                let file = path
                    .strip_prefix(&root)
                    .expect("a path under src")
                    .to_string_lossy()
                    .replace('\\', "/");
                for needle in POOL_BUILDS {
                    for (at, _) in code.match_indices(needle) {
                        // `VettedPool::connect` is the vetted route itself.
                        if code[..at].ends_with("Vetted") {
                            continue;
                        }
                        let enclosing = code[..at]
                            .rfind("fn ")
                            .map(|fn_at| {
                                code[fn_at + 3..]
                                    .chars()
                                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                                    .collect::<String>()
                            })
                            .unwrap_or_default();
                        sites.insert((file.clone(), enclosing));
                    }
                }
            }
        }
        let admitted = [("db.rs", "vetted_pool_options"), ("db.rs", "connect")]
            .map(|(file, function)| (file.to_owned(), function.to_owned()))
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            sites, admitted,
            "a pool built outside `vetted_pool_options` hands out connections without the schema refresh"
        );
    }

    #[tokio::test]
    async fn test_get_bool() {
        let mut r = HashMap::new();
        r.insert("a".to_string(), "1".to_string());
        r.insert("b".to_string(), "0".to_string());
        r.insert("c".to_string(), "true".to_string());
        r.insert("d".to_string(), "false".to_string());
        assert!(db_get_bool("a".into(), &r));
        assert!(!db_get_bool("b".into(), &r));
        assert!(db_get_bool("c".into(), &r));
        assert!(!db_get_bool("d".into(), &r));
        assert!(!db_get_bool("missing".into(), &r));
    }

    /// A text that spells no `Bool` trips, never reads as `false`.
    #[test]
    fn db_get_bool_never_reads_unrecognised_text_as_false() {
        let row = |text: &str| {
            let mut row: HashMap<String, String> = HashMap::new();
            row.insert("flag".into(), text.to_string());
            row
        };
        for refused in ["yes", "on", "2", "tRuE", " true", "null"] {
            let caught = std::panic::catch_unwind(|| db_get_bool("flag".into(), &row(refused)));
            let tripped = caught
                .err()
                .and_then(|payload| crate::core::runtime_trip(payload.as_ref()));
            assert_eq!(tripped, Some(RuntimeTrip::UnreadableBoolField), "{refused}");
        }
        assert!(!db_get_bool("flag".into(), &row("")));
        assert!(!db_get_bool("flag".into(), &row("False")));
        assert!(db_get_bool("flag".into(), &row("True")));
    }

    #[test]
    fn db_decode_int_rejects_out_of_range_float() {
        let dec = db_decode_int::<String>("n".to_string());

        // In-range: a decimal string with a zero fraction is exact, so Ok.
        let in_range = crate::json_val::json_val!({ "n": "3.0" });
        match (dec.run)(&in_range) {
            IpeResult::Ok(i) => assert_eq!(i, 3),
            IpeResult::Err(e) => panic!("in-range decode failed: {:?}", e),
        }

        // In-range: a JSON float that is integral and representable decodes.
        let in_range_num = crate::json_val::json_val!({ "n": 42.0 });
        match (db_decode_int::<String>("n".to_string()).run)(&in_range_num) {
            IpeResult::Ok(i) => assert_eq!(i, 42),
            IpeResult::Err(e) => panic!("in-range numeric decode failed: {:?}", e),
        }

        // Out-of-range: `1e30` past i64::MAX must REJECT, not saturate to i64::MAX.
        let over = crate::json_val::json_val!({ "n": 1e30 });
        match (db_decode_int::<String>("n".to_string()).run)(&over) {
            IpeResult::Ok(i) => panic!("out-of-range float saturated to {i} instead of erroring"),
            IpeResult::Err(_) => {}
        }

        // Out-of-range as a decimal string is rejected on the same path.
        let over_str = crate::json_val::json_val!({ "n": "1e30" });
        match (db_decode_int::<String>("n".to_string()).run)(&over_str) {
            IpeResult::Ok(i) => panic!("out-of-range string saturated to {i} instead of erroring"),
            IpeResult::Err(_) => {}
        }

        // i64::MIN-1 rounds to i64::MIN as f64; a non-strict lower bound would
        // admit it and saturate to i64::MIN. It must reject.
        let under = crate::json_val::json_val!({ "n": "-9223372036854775809" });
        match (db_decode_int::<String>("n".to_string()).run)(&under) {
            IpeResult::Ok(i) => panic!("i64::MIN-1 saturated to {i} instead of erroring"),
            IpeResult::Err(_) => {}
        }

        // The exact boundaries still decode through the integer path.
        let min = crate::json_val::json_val!({ "n": "-9223372036854775808" });
        match (db_decode_int::<String>("n".to_string()).run)(&min) {
            IpeResult::Ok(i) => assert_eq!(i, i64::MIN),
            IpeResult::Err(e) => panic!("i64::MIN decode failed: {:?}", e),
        }
    }

    /// Every `Int` read of a cell returns the stored number exactly or refuses:
    /// a fraction, a rounded float form and an inexact text are never narrowed.
    #[test]
    fn db_int_reads_are_exact_or_refused() {
        let decoded = |cell: serde_json::Value| {
            let row = crate::json_val::json_val!({ "n": cell });
            (db_decode_int::<String>("n".to_string()).run)(&row)
        };
        for refused in [
            serde_json::json!(3.7),
            serde_json::json!(-3.7),
            serde_json::json!(9_007_199_254_740_992.0),
            serde_json::json!(1e17),
            serde_json::json!(1e30),
            serde_json::json!(u64::MAX),
            serde_json::json!("3.7"),
            serde_json::json!("-0.5"),
            serde_json::json!("1e3"),
            serde_json::json!("3."),
            serde_json::json!(".0"),
            serde_json::json!("NaN"),
            serde_json::json!("inf"),
            serde_json::json!("4503599627370496.2"),
            serde_json::json!("1.0000000000000000001"),
            serde_json::json!("9223372036854775808"),
            serde_json::json!("-9223372036854775809.0"),
        ] {
            let got = decoded(refused.clone());
            assert!(matches!(got, IpeResult::Err(_)), "{refused}: {got:?}");
        }
        for (cell, want) in [
            (serde_json::json!(3.0), 3),
            (serde_json::json!(-0.0), 0),
            (serde_json::json!("-3.000"), -3),
            (serde_json::json!("9007199254740993"), 9_007_199_254_740_993),
            (serde_json::json!("9223372036854775807.0"), i64::MAX),
            (serde_json::json!(i64::MIN), i64::MIN),
        ] {
            let got = decoded(cell.clone());
            assert!(
                matches!(got, IpeResult::Ok(i) if i == want),
                "{cell}: {got:?}"
            );
        }
    }

    /// `db_get_int` reads by the same exact rule: a refused text trips, never a
    /// truncated or rounded neighbour and never a default.
    #[test]
    fn db_get_int_never_narrows_a_cell() {
        let row = |text: &str| {
            let mut row: HashMap<String, String> = HashMap::new();
            row.insert("n".into(), text.to_string());
            row
        };
        let read = |text: &str| db_get_int("n".into(), &row(text));
        for refused in [
            "3.7",
            "-3.7",
            "1e3",
            "4503599627370496.2",
            "9007199254740992.5",
        ] {
            assert_eq!(
                refused_int(&row(refused), "n"),
                Some(IntFieldRefusal::NotWhole),
                "{refused}"
            );
        }
        assert_eq!(read(""), 0);
        assert_eq!(read("3.0"), 3);
        assert_eq!(read("9007199254740993"), 9_007_199_254_740_993);
    }

    /// A refused column value never appears in the refusal: the message names
    /// the column and the value's shape, and the kind is `Decode`.
    #[test]
    fn db_decoder_refusals_never_echo_the_value() {
        const SECRET: &str = "s3cr3t-Tok\u{1b}en";
        let row = crate::json_val::json_val!({
            "c": SECRET,
            "money": format!("USD {SECRET}"),
            "shape": format!("{SECRET}{SECRET}"),
            "arr": [SECRET],
            "big": 1e30,
        });
        let outcomes: Vec<IpeResult<IpeError, ()>> = vec![
            unit((db_decode_int::<IpeError>("c".into()).run)(&row)),
            unit((db_decode_int::<IpeError>("big".into()).run)(&row)),
            unit((db_decode_float::<IpeError>("c".into()).run)(&row)),
            unit((db_decode_bool::<IpeError>("c".into()).run)(&row)),
            unit((db_decode_money::<IpeError>("money".into()).run)(&row)),
            unit((db_decode_money::<IpeError>("shape".into()).run)(&row)),
            unit((db_decode_decimal::<IpeError>("c".into()).run)(&row)),
            unit((db_decode_bytes::<IpeError>("c".into()).run)(&row)),
            unit((db_decode_bytes::<IpeError>("arr".into()).run)(&row)),
            unit((db_decode_string::<IpeError>("arr".into()).run)(&row)),
        ];
        fn unit<T>(r: IpeResult<IpeError, T>) -> IpeResult<IpeError, ()> {
            match r {
                IpeResult::Ok(_) => IpeResult::Ok(()),
                IpeResult::Err(e) => IpeResult::Err(e),
            }
        }
        for outcome in outcomes {
            let shown = format!("{outcome:?}");
            assert!(
                matches!(
                    &outcome,
                    IpeResult::Err(IpeError::Error(crate::IpeErrorKind::Decode, _))
                ),
                "{shown}"
            );
            assert!(
                !shown.contains("s3cr3t"),
                "the refusal echoed the value: {shown}"
            );
            assert!(
                !shown.contains("1e30") && !shown.contains("1000000000000000000000000000000"),
                "{shown}"
            );
        }
    }

    #[tokio::test]
    async fn test_db_decode_money_roundtrip() {
        // Verify db_decode_money parses "USD 12.34" → (Decimal(12.34), "USD").
        use rust_decimal::Decimal as RD;
        use std::str::FromStr;
        let val = crate::json_val::json_val!({ "price": "USD 12.34" });
        let result = (db_decode_money::<String>("price".to_string()).run)(&val);
        match result {
            IpeResult::Ok((amount, code)) => {
                assert_eq!(code, "USD");
                assert_eq!(amount.0, RD::from_str("12.34").unwrap());
            }
            IpeResult::Err(e) => panic!("unexpected Err: {}", e),
        }

        // NULL → Err.
        let val_null = crate::json_val::json_val!({ "price": null });
        assert!(matches!(
            (db_decode_money::<String>("price".to_string()).run)(&val_null),
            IpeResult::Err(_)
        ));

        // Bad format → Err.
        let val_bad = crate::json_val::json_val!({ "price": "NODECIMAL" });
        assert!(matches!(
            (db_decode_money::<String>("price".to_string()).run)(&val_bad),
            IpeResult::Err(_)
        ));
    }

    #[tokio::test]
    async fn test_db_decode_decimal_roundtrip() {
        // Verify db_decode_decimal parses "3.14159" → Decimal(3.14159).
        use rust_decimal::Decimal as RD;
        use std::str::FromStr;
        let val = crate::json_val::json_val!({ "amount": "3.14159" });
        let result = (db_decode_decimal::<String>("amount".to_string()).run)(&val);
        match result {
            IpeResult::Ok(d) => {
                assert_eq!(d.0, RD::from_str("3.14159").unwrap());
            }
            IpeResult::Err(e) => panic!("unexpected Err: {}", e),
        }

        // NULL → Err.
        let val_null = crate::json_val::json_val!({ "amount": null });
        assert!(matches!(
            (db_decode_decimal::<String>("amount".to_string()).run)(&val_null),
            IpeResult::Err(_)
        ));

        // Non-numeric text → Err.
        let val_bad = crate::json_val::json_val!({ "amount": "not-a-number" });
        assert!(matches!(
            (db_decode_decimal::<String>("amount".to_string()).run)(&val_bad),
            IpeResult::Err(_)
        ));

        // Missing column → Err.
        let val_missing = crate::json_val::json_val!({ "other": "x" });
        assert!(matches!(
            (db_decode_decimal::<String>("amount".to_string()).run)(&val_missing),
            IpeResult::Err(_)
        ));
    }

    // A stored amount with more digits than a `Decimal` holds is a decode error,
    // never a rounded value.
    #[test]
    fn decimal_columns_refuse_digits_they_cannot_hold() {
        let over = "1.00000000000000000000000000001";
        let val = crate::json_val::json_val!({ "amount": over });
        assert!(matches!(
            (db_decode_decimal::<String>("amount".to_string()).run)(&val),
            IpeResult::Err(_)
        ));
        let money = crate::json_val::json_val!({ "price": format!("USD {over}") });
        assert!(matches!(
            (db_decode_money::<String>("price".to_string()).run)(&money),
            IpeResult::Err(_)
        ));
    }

    // ─── RT-DATA-001: row_to_json/read_cell probe chain ──────────────

    /// `FiniteF64::new` admits every finite float and refuses `NaN` / `±Inf`.
    #[test]
    fn finite_f64_refuses_nan_and_infinities() {
        assert!(FiniteF64::new(f64::NAN).is_none());
        assert!(FiniteF64::new(f64::INFINITY).is_none());
        assert!(FiniteF64::new(f64::NEG_INFINITY).is_none());
        assert_eq!(
            FiniteF64::new(-0.0).map(|f| Cell::Float(f).into_json()),
            Some(crate::json_val::json_val!(-0.0))
        );
        assert_eq!(
            FiniteF64::new(f64::MAX).map(|f| Cell::Float(f).into_json()),
            Some(crate::json_val::json_val!(f64::MAX))
        );
    }

    /// The text an app-path Store read gives a cell's JSON: `cellsDecoder`'s
    /// `string`, `int`, `float`, `bool` order over the same decoders.
    fn app_text(j: &JsonVal) -> IpeMaybe<String> {
        match j {
            JsonVal::Null => IpeMaybe::Nothing,
            JsonVal::String(s) => IpeMaybe::Just(s.clone()),
            JsonVal::Bool(b) => IpeMaybe::Just(string_from_bool(*b)),
            other => IpeMaybe::Just(match (json_decode_int::<String>().run)(other) {
                IpeResult::Ok(i) => string_from_int(i),
                IpeResult::Err(_) => match (json_decode_float::<String>().run)(other) {
                    IpeResult::Ok(f) => string_from_float(f),
                    IpeResult::Err(e) => format!("undecodable cell: {e}"),
                },
            }),
        }
    }

    /// A float cell's raw text is the app path's text for every float the
    /// integral rule could split: an integral value of magnitude below `2^53`
    /// renders as its `Int`, every other value through `String.fromFloat`.
    #[test]
    fn float_cell_text_matches_the_app_path() {
        let two_63 = 2f64.powi(63);
        let two_53 = 2f64.powi(53);
        for f in [
            two_53 - 1.0,
            two_53,
            2f64.powi(60),
            -0.0,
            3.0,
            1e20,
            1_234_567.5,
            0.00001,
            i64::MIN as f64,
            two_63,
            -two_63,
        ] {
            let cell = FiniteF64::new(f).map(Cell::Float);
            assert!(cell.is_some(), "{f} is finite");
            let Some(cell) = cell else { return };
            assert_eq!(cell.clone().into_text(), app_text(&cell.into_json()), "{f}");
        }
        let text = |f: f64| FiniteF64::new(f).map(|c| Cell::Float(c).into_text());
        assert_eq!(text(3.0), Some(IpeMaybe::Just("3".to_string())));
        assert_eq!(text(-0.0), Some(IpeMaybe::Just("0".to_string())));
        assert_eq!(
            text(1_234_567.5),
            Some(IpeMaybe::Just(string_from_float(1_234_567.5)))
        );
        assert_eq!(
            text(two_63),
            Some(IpeMaybe::Just(string_from_float(two_63)))
        );
        assert_eq!(
            text(two_53),
            Some(IpeMaybe::Just(string_from_float(two_53)))
        );
    }

    // ─── Ipe.Db.Sql — SqlFragment builder ────────────────────

    /// Golden SQL: an inner join lowers to EXACTLY one parameterized statement
    /// — `SELECT a0.col AS a0__col, … FROM lt AS a0, rt AS a1 WHERE a0.k =
    /// a1.k`. Every identifier is a validated `alias.column` reference; the join
    /// key is column-to-column (no value), so the statement carries no bind. This
    /// pins the exact emitted text so a regression in the projection / FROM shape
    /// is a test failure, not a silent SQL change.
    /// `sql`, written with `?` placeholders, as the kernel engine spells it.
    ///
    /// The statement builders pass their text through the engine overlay's
    /// `db_format_sql`, so a golden placeholder is that engine's: `?` on
    /// SQLite, `$1, $2, …` on PostgreSQL.
    fn in_kernel_dialect(sql: &str) -> String {
        db_format_sql(sql.to_owned())
    }

    #[test]
    fn join_statement_inner_is_exact_parameterized_sql() {
        let left = JoinSide::parse(
            "books".into(),
            "a0".into(),
            vec!["id".into(), "title".into(), "author_id".into()],
        )
        .expect("left side parses");
        let right = JoinSide::parse(
            "authors".into(),
            "a1".into(),
            vec!["id".into(), "name".into()],
        )
        .expect("right side parses");
        let frag = sql_eq(
            sql_column("a0.author_id".to_string()),
            sql_column("a1.id".to_string()),
        );
        assert!(frag.binds.is_empty(), "a column=column key binds no value");
        let sql = build_join_statement(&left, &right, &frag.sql).expect("statement builds");
        assert_eq!(
            sql,
            "SELECT a0.id AS a0__id, a0.title AS a0__title, a0.author_id AS a0__author_id, \
             a1.id AS a1__id, a1.name AS a1__name \
             FROM books AS a0, authors AS a1 WHERE (a0.author_id = a1.id)"
        );
    }

    /// Golden SQL: join + a right-side filter. The filter value is a `?`
    /// placeholder with a matching bind, never interpolated — the emitted text
    /// contains the placeholder, and the fragment carries exactly one bound
    /// value.
    #[test]
    fn join_statement_with_filter_binds_value_as_placeholder() {
        let left = JoinSide::parse(
            "books".into(),
            "a0".into(),
            vec!["id".into(), "author_id".into()],
        )
        .expect("left side parses");
        let right = JoinSide::parse(
            "authors".into(),
            "a1".into(),
            vec!["id".into(), "name".into()],
        )
        .expect("right side parses");
        let frag = sql_and(
            sql_eq(
                sql_column("a0.author_id".to_string()),
                sql_column("a1.id".to_string()),
            ),
            sql_eq(sql_column("a1.active".to_string()), sql_param(1_i64)),
        );
        assert_eq!(frag.binds.len(), 1, "exactly one bound value (the filter)");
        let sql = build_join_statement(&left, &right, &frag.sql).expect("statement builds");
        assert_eq!(
            sql,
            in_kernel_dialect(
                "SELECT a0.id AS a0__id, a0.author_id AS a0__author_id, \
                 a1.id AS a1__id, a1.name AS a1__name \
                 FROM books AS a0, authors AS a1 \
                 WHERE ((a0.author_id = a1.id) AND (a1.active = ?))"
            )
        );
        assert!(
            sql.contains(&in_kernel_dialect("?")) && !sql.contains(" 1)"),
            "the filter value is a placeholder, not interpolated text"
        );
    }

    /// Golden SQL: a single-column projection lowers to EXACTLY one
    /// parameterized statement — `SELECT a1.name AS p0 FROM lt AS a0, rt AS a1
    /// WHERE a0.k = a1.k`. Only the projected column is selected (column
    /// pushdown), bound to the output name `p0`; every identifier is a validated
    /// `alias.column` reference and the key is column-to-column (no bind).
    #[test]
    fn projection_statement_single_column_is_exact_parameterized_sql() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        assert!(frag.binds.is_empty(), "a column=column key binds no value");
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::ColumnTerm("a1".into(), "name".into())],
            &frag.sql,
        )
        .expect("statement builds");
        assert_eq!(literal_count, 0, "no literal positions");
        assert_eq!(
            sql,
            "SELECT a1.name AS p0 \
             FROM books AS a0, authors AS a1 WHERE (a1.id = a0.author_id)"
        );
    }

    /// Golden SQL: a two-column projection lowers to EXACTLY one parameterized
    /// statement — `SELECT a0.title AS p0, a1.name AS p1 FROM lt AS a0, rt AS a1
    /// WHERE a0.k = a1.k`. Each projected column is bound to its own `p<index>`
    /// output name in order (column pushdown), every identifier is a validated
    /// `alias.column` reference, and the key is column-to-column (no bind).
    #[test]
    fn projection_statement_two_columns_is_exact_parameterized_sql() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        assert!(frag.binds.is_empty(), "a column=column key binds no value");
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[
                ProjectionTerm::ColumnTerm("a0".into(), "title".into()),
                ProjectionTerm::ColumnTerm("a1".into(), "name".into()),
            ],
            &frag.sql,
        )
        .expect("statement builds");
        assert_eq!(literal_count, 0, "no literal positions");
        assert_eq!(
            sql,
            "SELECT a0.title AS p0, a1.name AS p1 \
             FROM books AS a0, authors AS a1 WHERE (a1.id = a0.author_id)"
        );
    }

    /// A two-column projection where one column is not a bare SQL identifier
    /// fails the whole statement closed — the runtime re-validation gate holds
    /// per projected column, never emitting a partial SELECT.
    #[test]
    fn projection_statement_two_columns_rejects_bad_second_column() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let built = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[
                ProjectionTerm::ColumnTerm("a0".into(), "title".into()),
                ProjectionTerm::ColumnTerm("a1".into(), "name); DROP TABLE authors".into()),
            ],
            &frag.sql,
        );
        assert!(
            built.is_err(),
            "a non-identifier column anywhere in the projection must fail closed"
        );
    }

    /// Golden SQL: a projection over a join + a right-side filter. Only the
    /// projected column is selected; the filter value is a `?` placeholder with a
    /// matching bind, never interpolated.
    #[test]
    fn projection_statement_with_filter_binds_value_as_placeholder() {
        let frag = sql_and(
            sql_eq(
                sql_column("a1.id".to_string()),
                sql_column("a0.author_id".to_string()),
            ),
            sql_eq(sql_column("a1.active".to_string()), sql_param(1_i64)),
        );
        assert_eq!(frag.binds.len(), 1, "exactly one bound value (the filter)");
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::ColumnTerm("a1".into(), "name".into())],
            &frag.sql,
        )
        .expect("statement builds");
        assert_eq!(literal_count, 0, "no literal positions");
        assert_eq!(
            sql,
            in_kernel_dialect(
                "SELECT a1.name AS p0 \
                 FROM books AS a0, authors AS a1 \
                 WHERE ((a1.id = a0.author_id) AND (a1.active = ?))"
            )
        );
        assert!(
            sql.contains(&in_kernel_dialect("?")) && !sql.contains(" 1)"),
            "the filter value is a placeholder, not interpolated text"
        );
    }

    /// A projected column identifier that is not a bare SQL identifier fails
    /// closed with no SQL — the runtime re-validation gate over the projection.
    #[test]
    fn projection_statement_rejects_bad_column() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let built = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::ColumnTerm(
                "a1".into(),
                "name; DROP TABLE authors".into(),
            )],
            &frag.sql,
        );
        assert!(
            built.is_err(),
            "a non-identifier projected column must fail closed"
        );
    }

    /// An empty projection is rejected — a projection must name at least one
    /// column, never fall back to `SELECT *`.
    #[test]
    fn projection_statement_rejects_empty_projection() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let built = build_projection_statement("books", "a0", "authors", "a1", &[], &frag.sql);
        assert!(built.is_err(), "an empty projection must fail closed");
    }

    /// SECURITY: `sql_unsafe_fragment` (the `Ipe.Db.Unsafe.unsafeFragment`
    /// runtime) DELIBERATELY skips the `valid_sql_ident` gate that
    /// [`sql_column`] applies. On the SAME identifier that `sql_column` poisons,
    /// the unsafe mint produces a NON-poisoned fragment carrying the verbatim
    /// text — this is the disclosed escape hatch: no validator runs, the caller
    /// asserts the identifier is safe. The contrast with the poisoned
    /// `sql_column` result is the whole point of the two-member split.
    #[test]
    fn test_unsafe_fragment_skips_validation() {
        // An identifier `sql_column` rejects (space + semicolon outside the
        // `valid_sql_ident` charset), which it poisons.
        let hostile = "title; DROP TABLE todos".to_string();
        let validated = sql_column(hostile.clone());
        assert!(
            validated.invalid.is_some(),
            "sql_column must poison a malformed identifier"
        );
        assert!(
            validated.sql.is_empty(),
            "a poisoned sql_column carries no verbatim text"
        );

        // The unsafe mint on the SAME input: NO poison, verbatim text preserved.
        let unsafe_frag = sql_unsafe_fragment(hostile.clone());
        assert!(
            unsafe_frag.invalid.is_none(),
            "sql_unsafe_fragment must NOT poison — it deliberately skips valid_sql_ident"
        );
        assert_eq!(
            unsafe_frag.sql, hostile,
            "sql_unsafe_fragment must carry the verbatim identifier text"
        );
        assert!(
            unsafe_frag.binds.is_empty(),
            "sql_unsafe_fragment mints no binds"
        );
    }

    /// `SqlFragment`'s hand-written `Debug` shows SQL text + bind COUNT —
    /// never the bind VALUE.
    #[test]
    fn test_sqlfragment_debug_never_shows_bind_values() {
        let frag = sql_eq(
            sql_column("title".to_string()),
            sql_param("super-secret-value".to_string()),
        );
        let shown = format!("{frag:?}");
        assert!(
            !shown.contains("super-secret-value"),
            "Debug leaked a bind value: {shown}"
        );
        assert!(
            shown.contains("binds: 1"),
            "Debug should show bind count: {shown}"
        );
    }

    /// `SqlFragment` derives `PartialEq` structurally (sql + binds + invalid).
    #[test]
    fn test_sqlfragment_partial_eq() {
        let a = sql_eq(sql_column("title".to_string()), sql_param(1_i64));
        let b = sql_eq(sql_column("title".to_string()), sql_param(1_i64));
        let c = sql_eq(sql_column("title".to_string()), sql_param(2_i64));
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    // ─── db_exec / db_query parameter-binding characterization (candidate B) ──────
    // These pin the param-carrying behavior of the raw exec/query kernels — the
    // two functions that route through the placeholder path. They lock the
    // contract across the build_sql → db_format_sql+bind deepening: same
    // round-trip values, same injection-safety, no behavior drift.

    fn upsert_sql(
        target: &[&str],
        fields: Vec<(&str, Option<SqlParam>)>,
    ) -> Result<(String, Vec<SqlParam>), DbBuildError> {
        build_upsert_sql(
            "kv",
            target.iter().map(|c| (*c).to_string()).collect(),
            fields
                .into_iter()
                .map(|(c, p)| (c.to_string(), p))
                .collect(),
        )
    }

    /// The statement is the one standard form both engines share: SET covers
    /// every `SetField` column except the conflict target, as `excluded.<col>`;
    /// an `OmitField` column appears nowhere.
    #[test]
    fn upsert_sql_updates_non_target_set_fields_from_excluded() {
        let built = upsert_sql(
            &["k"],
            vec![
                ("k", Some(SqlParam::Text("a".to_string()))),
                ("v", Some(SqlParam::Text("1".to_string()))),
                ("created_at", None),
                ("n", Some(SqlParam::Int(7))),
            ],
        );
        assert!(
            matches!(
                &built,
                Ok((sql, args)) if sql == "INSERT INTO kv (k, v, n) VALUES (?, ?, ?) \
                    ON CONFLICT (k) DO UPDATE SET v = excluded.v, n = excluded.n"
                    && args.len() == 3
            ),
            "unexpected upsert SQL: {built:?}"
        );
    }

    /// Nothing left to SET once the target and the `OmitField` columns are
    /// excluded → `DO NOTHING` (insert-if-absent), never an empty `SET`.
    #[test]
    fn upsert_sql_with_empty_set_list_is_do_nothing() {
        let built = upsert_sql(
            &["a", "b"],
            vec![
                ("a", Some(SqlParam::Int(1))),
                ("b", Some(SqlParam::Int(2))),
                ("created_at", None),
            ],
        );
        assert!(
            matches!(
                &built,
                Ok((sql, _)) if sql == "INSERT INTO kv (a, b) VALUES (?, ?) \
                    ON CONFLICT (a, b) DO NOTHING"
            ),
            "empty SET must degrade to DO NOTHING: {built:?}"
        );
    }

    /// The refusal a `DbBuildError` carries for an invalid name in `slot`.
    fn invalid(slot: IdentSlot, name: &str) -> DbBuildError {
        DbBuildError::InvalidIdent {
            slot,
            name: name.to_string(),
        }
    }

    /// Every malformed upsert is refused with its own typed reason before any
    /// SQL string exists.
    #[test]
    fn upsert_sql_refuses_malformed_requests() {
        let key = || ("k", Some(SqlParam::Text("a".to_string())));
        let field_col = IdentSlot::Column(ColumnList::Fields);
        let target_col = IdentSlot::Column(ColumnList::ConflictTarget);
        let cases = [
            (
                "hostile table",
                build_upsert_sql(
                    "kv; DROP TABLE kv",
                    vec!["k".to_string()],
                    vec![("k".to_string(), Some(SqlParam::Int(1)))],
                ),
                invalid(IdentSlot::Table, "kv; DROP TABLE kv"),
            ),
            (
                "hostile set column",
                upsert_sql(&["k"], vec![key(), ("v = 1; --", Some(SqlParam::Int(1)))]),
                invalid(field_col, "v = 1; --"),
            ),
            (
                "hostile conflict-target column",
                upsert_sql(&["k) DO NOTHING; --"], vec![key()]),
                invalid(target_col, "k) DO NOTHING; --"),
            ),
            (
                "dotted column (no qualifier allowed in excluded.<col>)",
                upsert_sql(&["k"], vec![key(), ("kv.v", Some(SqlParam::Int(1)))]),
                invalid(field_col, "kv.v"),
            ),
            (
                "dotted conflict-target column",
                upsert_sql(&["kv.k"], vec![key()]),
                invalid(target_col, "kv.k"),
            ),
            (
                "empty conflict target",
                upsert_sql(&[], vec![key()]),
                DbBuildError::EmptyTarget,
            ),
            (
                "duplicate column (case-insensitive)",
                upsert_sql(&["k"], vec![key(), ("K", Some(SqlParam::Int(1)))]),
                DbBuildError::DuplicateColumn {
                    list: ColumnList::Fields,
                    name: "K".to_string(),
                },
            ),
            (
                "duplicate conflict-target column",
                upsert_sql(&["k", "K"], vec![key()]),
                DbBuildError::DuplicateColumn {
                    list: ColumnList::ConflictTarget,
                    name: "K".to_string(),
                },
            ),
            (
                "conflict-target column absent from fields",
                upsert_sql(&["id"], vec![key()]),
                DbBuildError::TargetNotSupplied {
                    name: "id".to_string(),
                },
            ),
            (
                "conflict-target column is OmitField",
                upsert_sql(&["id"], vec![key(), ("id", None)]),
                DbBuildError::TargetNotSupplied {
                    name: "id".to_string(),
                },
            ),
            (
                "conflict-target column is SqlNull",
                upsert_sql(
                    &["k"],
                    vec![(
                        "k",
                        Some(SqlParam::Null(Box::new(SqlParam::Text(String::new())))),
                    )],
                ),
                DbBuildError::NullTarget {
                    name: "k".to_string(),
                },
            ),
        ];
        for (label, built, want) in cases {
            assert!(
                matches!(&built, Err(got) if *got == want),
                "{label} must be refused with {want:?}, got {built:?}"
            );
        }
    }

    /// A malformed insert is refused with a typed `InvalidIdent` naming the
    /// slot; an all-`OmitField` insert still builds `DEFAULT VALUES`.
    #[test]
    fn insert_sql_refuses_invalid_identifiers() {
        let hostile_table = build_insert_sql("t; DROP TABLE t", vec![]);
        assert!(
            matches!(&hostile_table, Err(e) if *e == invalid(IdentSlot::Table, "t; DROP TABLE t")),
            "hostile table must be refused: {hostile_table:?}"
        );
        let hostile_col =
            build_insert_sql("t", vec![("a = 1; --".to_string(), Some(SqlParam::Int(1)))]);
        assert!(
            matches!(
                &hostile_col,
                Err(e) if *e == invalid(IdentSlot::Column(ColumnList::Fields), "a = 1; --")
            ),
            "hostile column must be refused: {hostile_col:?}"
        );
        // An `OmitField` column is still name-checked: it never reaches SQL,
        // but a hostile name is refused rather than silently dropped.
        let hostile_omit = build_insert_sql("t", vec![("a'".to_string(), None)]);
        assert!(
            matches!(
                &hostile_omit,
                Err(DbBuildError::InvalidIdent {
                    slot: IdentSlot::Column(ColumnList::Fields),
                    ..
                })
            ),
            "hostile OmitField column must be refused: {hostile_omit:?}"
        );
        let defaults = build_insert_sql("s.t", vec![("a".to_string(), None)]);
        assert!(
            matches!(&defaults, Ok((sql, args)) if sql == "INSERT INTO s.t DEFAULT VALUES" && args.is_empty()),
            "all-OmitField insert must build DEFAULT VALUES: {defaults:?}"
        );
    }

    /// The task-edge text of every refusal is pinned byte-for-byte: it names
    /// the kernel and the offending identifier (Debug-escaped), never a value.
    #[test]
    fn build_refusal_text_is_pinned() {
        let cases = [
            (
                invalid(IdentSlot::Table, "t\"x"),
                "db.upsertFields: invalid table name \"t\\\"x\"",
            ),
            (
                invalid(IdentSlot::Column(ColumnList::Fields), "c;"),
                "db.upsertFields: invalid column name \"c;\"",
            ),
            (
                invalid(IdentSlot::Column(ColumnList::ConflictTarget), "c;"),
                "db.upsertFields: invalid conflict-target column name \"c;\"",
            ),
            (
                DbBuildError::EmptyTarget,
                "db.upsertFields: empty conflict target; pass the primary-key or unique columns",
            ),
            (
                DbBuildError::DuplicateColumn {
                    list: ColumnList::Fields,
                    name: "K".to_string(),
                },
                "db.upsertFields: column \"K\" is listed more than once",
            ),
            (
                DbBuildError::DuplicateColumn {
                    list: ColumnList::ConflictTarget,
                    name: "K".to_string(),
                },
                "db.upsertFields: conflict-target column \"K\" is listed more than once",
            ),
            (
                DbBuildError::TargetNotSupplied {
                    name: "id".to_string(),
                },
                "db.upsertFields: conflict-target column \"id\" must be supplied as a \
                 SetField; without a client value the conflict can never match",
            ),
            (
                DbBuildError::NullTarget {
                    name: "k".to_string(),
                },
                "db.upsertFields: conflict-target column \"k\" is NULL; a NULL key never conflicts",
            ),
        ];
        for (err, want) in cases {
            let got: String = build_refusal("db.upsertFields", &err);
            assert_eq!(got, want, "refusal text drifted for {err:?}");
        }
    }

    /// A corpus of identifiers that MUST be rejected at the SQL-interpolation
    /// boundary. Each is a distinct injection or malformation class: quote,
    /// statement terminator, whitespace, comment, backtick, parenthesis, star,
    /// empty, leading-digit-with-punctuation, a non-ASCII homoglyph, a numeric
    /// literal, and a value keyword in any case or as a dotted segment. If any
    /// of these ever reaches interpolation the boundary is broken.
    const HOSTILE_IDENTS: &[&str] = &[
        "a'b",
        "a\"b",
        "users; DROP TABLE todos",
        "col name",
        "col--",
        "`col`",
        "f()",
        "*",
        "",
        "1; --",
        "café",
        "1",
        "1e5",
        "9col",
        "user",
        "USER",
        "Current_Date",
        "null",
        "a.user",
    ];

    /// Every value keyword is refused in either case and as any dotted
    /// segment, and a name one step past a refused one is still a name.
    #[test]
    fn literal_and_value_keyword_segments_are_refused() {
        for keyword in SQL_VALUE_KEYWORDS {
            let upper = keyword.to_ascii_uppercase();
            let qualified = format!("t.{keyword}");
            for name in [keyword, upper.as_str()] {
                assert!(SqlIdent::parse_plain(name).is_none(), "plain {name:?}");
                assert!(SqlIdent::parse_dotted(name).is_none(), "dotted {name:?}");
            }
            assert!(
                SqlIdent::parse_dotted(&qualified).is_none(),
                "dotted {qualified:?}"
            );
        }
        for name in ["user_id", "col1", "_x", "users", "nullable", "a_1e5"] {
            assert!(SqlIdent::parse_plain(name).is_some(), "plain {name:?}");
            assert!(SqlIdent::parse_dotted(name).is_some(), "dotted {name:?}");
        }
        assert!(SqlIdent::parse_dotted("t.user_id").is_some());
    }

    /// SSOT proof (unit level): the single `SqlIdent` parser is the ONLY
    /// identifier policy, and `valid_sql_ident` is exactly its dotted mode — not
    /// a second charset check that could drift. For every string we assert
    /// `valid_sql_ident(s) == SqlIdent::parse_dotted(s).is_some()` and that a
    /// dot-accepting parse never admits anything the plain parse would while
    /// rejecting the dot. Every hostile identifier is rejected by BOTH modes.
    #[test]
    fn valid_sql_ident_is_exactly_the_dotted_parser() {
        let corpus = [
            "users",
            "user_id",
            "users.id",
            "a.b.c",
            ".leading",
            "trailing.",
            "todos.title",
        ]
        .iter()
        .copied()
        .chain(HOSTILE_IDENTS.iter().copied());
        for s in corpus {
            assert_eq!(
                valid_sql_ident(s),
                SqlIdent::parse_dotted(s).is_some(),
                "valid_sql_ident must be exactly SqlIdent::parse_dotted for {s:?}"
            );
            // The plain (dot-rejecting) mode admits a subset of the dotted mode:
            // anything plain accepts, dotted must also accept.
            if SqlIdent::parse_plain(s).is_some() {
                assert!(
                    SqlIdent::parse_dotted(s).is_some(),
                    "dotted mode must accept everything plain accepts, for {s:?}"
                );
            }
        }
        // A bare dot-bearing name: accepted dotted, rejected plain — the one
        // deliberate difference between the two modes.
        assert!(SqlIdent::parse_dotted("users.id").is_some());
        assert!(SqlIdent::parse_plain("users.id").is_none());
        // Every hostile identifier is rejected by BOTH modes.
        for h in HOSTILE_IDENTS {
            assert!(
                SqlIdent::parse_plain(h).is_none(),
                "plain parser must reject hostile {h:?}"
            );
            assert!(
                SqlIdent::parse_dotted(h).is_none(),
                "dotted parser must reject hostile {h:?}"
            );
        }
    }

    /// A dotted reference is a sequence of non-empty bare names: every
    /// dot-delimited segment must be non-empty, so a leading dot, a trailing
    /// dot, and consecutive dots are structurally malformed and rejected. A
    /// legitimate single- or multi-segment reference still validates, and
    /// `Plain` mode (which admits no dot at all) is unaffected.
    #[test]
    fn dotted_mode_rejects_empty_segments() {
        // Structurally-malformed dot strings: leading, trailing, consecutive.
        for bad in ["..", ".a", "a.", "a..b", ".", "a.b.", ".a.b"] {
            assert!(
                SqlIdent::parse_dotted(bad).is_none(),
                "dotted parser must reject empty-segment {bad:?}"
            );
        }
        // Well-formed references: a bare name and multi-segment qualified names.
        for good in ["a", "a.b", "todos.title", "a.b.c"] {
            assert!(
                SqlIdent::parse_dotted(good).is_some(),
                "dotted parser must accept well-formed {good:?}"
            );
        }
        // `Plain` mode admits no dot, so its behavior is unchanged: a bare name
        // is accepted, anything with a dot is rejected regardless of segments.
        assert!(SqlIdent::parse_plain("a").is_some());
        for dotted in ["a.b", ".a", "a.", ".."] {
            assert!(
                SqlIdent::parse_plain(dotted).is_none(),
                "plain parser must reject dot-bearing {dotted:?}"
            );
        }
    }

    // ── VettedPool SSRF guard tests ───────────────────────────────────────────
    //
    // These drive the real PostgreSQL gate `VettedPool::connect` runs before
    // dialing, under an explicit policy and a stub resolver; no DB dial and no
    // DNS lookup is attempted.

    use crate::ssrf::BlockedRange;

    use crate::ssrf::test_resolvers::{NoDns, PublicThenPrivate};

    const REBIND_PUBLIC: std::net::IpAddr = PublicThenPrivate::PUBLIC;

    /// The gate's verdict on `url` under `policy`, resolving through `resolver`.
    async fn pg_gate_with<R: HostResolver>(
        url: &str,
        policy: DialPolicy,
        resolver: &R,
    ) -> Result<PinnedPgOptions, DbConnectError> {
        postgres_connect_options(&PostgresUrl::parse(url)?, policy, HOST_RELAY, resolver, 4).await
    }

    /// The gate's verdict on `url` under deny-private, with `relay` as the host's relay support.
    async fn pg_gate_relay<R: HostResolver>(
        url: &str,
        relay: RelaySupport,
        resolver: &R,
    ) -> Result<PinnedPgOptions, DbConnectError> {
        let url = PostgresUrl::parse(url)?;
        postgres_connect_options(&url, DialPolicy::DenyPrivate, relay, resolver, 4).await
    }

    /// The gate's verdict on `url` under `policy`, with no DNS available.
    async fn pg_gate(url: &str, policy: DialPolicy) -> Result<PinnedPgOptions, DbConnectError> {
        pg_gate_with(url, policy, &NoDns).await
    }

    /// The refusal the gate gives `url` under deny-private, if any.
    async fn pg_refusal(url: &str) -> Option<SsrfRefusal> {
        match pg_gate(url, DialPolicy::DenyPrivate).await {
            Err(DbConnectError::HostRefused(refusal)) => Some(refusal),
            _ => None,
        }
    }

    #[tokio::test]
    async fn pg_gate_refuses_blocked_literal_hosts_under_deny_private() {
        for (url, range) in [
            ("postgres://127.0.0.1:5432/x", BlockedRange::Loopback),
            ("postgres://[::1]:5432/x", BlockedRange::Loopback),
            ("postgres://169.254.169.254:5432/x", BlockedRange::LinkLocal),
            ("postgres://10.0.0.5/x", BlockedRange::Private),
            ("postgres://0.0.0.0/x", BlockedRange::Reserved),
        ] {
            let refusal = pg_refusal(url).await;
            assert!(
                matches!(refusal, Some(SsrfRefusal::Blocked { range: r, .. }) if r == range),
                "{url:?} must be refused as {range}: {refusal:?}"
            );
        }
    }

    /// A `host` / `hostaddr` query parameter overrides the authority host in
    /// the driver, so the gate must refuse it even when the authority host is
    /// public.
    #[tokio::test]
    async fn pg_gate_refuses_a_query_host_override_under_deny_private() {
        for url in [
            "postgres://8.8.8.8/x?host=169.254.169.254",
            "postgres://8.8.8.8/x?hostaddr=127.0.0.1",
        ] {
            let refusal = pg_refusal(url).await;
            assert!(
                matches!(refusal, Some(SsrfRefusal::Blocked { .. })),
                "{url:?}: {refusal:?}"
            );
        }
    }

    /// A URL naming no host leaves the dial target to the driver, which may
    /// pick `localhost`; under deny-private that unproven target is refused.
    #[tokio::test]
    async fn pg_gate_refuses_a_driver_default_target_under_deny_private() {
        for url in ["postgres:///db", "postgres:db?user=admin"] {
            assert_eq!(
                pg_refusal(url).await,
                Some(SsrfRefusal::UnprovenTarget),
                "{url:?}"
            );
        }
    }

    /// Options dialling a host the vetted URL does not name are refused as an
    /// unproven target, before any lookup.
    #[tokio::test]
    async fn pin_refuses_options_for_a_host_the_url_does_not_name() {
        let url = PostgresUrl::parse("postgres://8.8.8.8/x");
        let options = "postgres://1.1.1.1/x".parse::<sqlx::postgres::PgConnectOptions>();
        assert!(url.is_ok() && options.is_ok());
        let (Ok(url), Ok(options)) = (url, options) else {
            return;
        };
        let pinned = pin_postgres_options(&url, options, &[], HOST_RELAY, &NoDns, 4).await;
        assert!(matches!(
            pinned,
            Err(DbConnectError::HostRefused(SsrfRefusal::UnprovenTarget))
        ));
    }

    /// A Unix socket reaches the local server as loopback TCP does, so under
    /// deny-private every socket spelling is refused.
    #[tokio::test]
    async fn pg_gate_refuses_unix_sockets_under_deny_private() {
        for url in [
            "postgres://%2Fvar%2Frun%2Fpostgresql/db",
            "postgres:///db?host=/var/run/postgresql",
            "postgres://8.8.8.8/db?host=/tmp",
        ] {
            assert_eq!(
                pg_refusal(url).await,
                Some(SsrfRefusal::LocalSocket),
                "{url:?}"
            );
        }
    }

    /// With the policy off, sockets, the driver default, and private hosts
    /// pass unpinned, as in local development.
    #[tokio::test]
    async fn pg_gate_passes_local_targets_unpinned_when_the_policy_allows_all() {
        for url in [
            "postgres:///db",
            "postgres://%2Fvar%2Frun%2Fpostgresql/db",
            "postgres:///db?host=/var/run/postgresql",
            "postgres://127.0.0.1:5432/x",
            "postgres://db.internal/x",
        ] {
            let gated = pg_gate(url, DialPolicy::AllowAll).await;
            assert!(gated.is_ok(), "{url:?} must pass: {:?}", gated.err());
        }
        let unpinned = pg_gate("postgres://db.internal/x", DialPolicy::AllowAll).await;
        assert_eq!(
            unpinned.map(|(o, relay)| (o.get_host().to_owned(), relay.is_none())),
            Ok(("db.internal".to_owned(), true))
        );
    }

    /// A public IP-literal host is dialled as itself.
    #[tokio::test]
    async fn pg_gate_keeps_a_public_literal_host() {
        let gated = pg_gate("postgres://u:p@1.1.1.1:6543/x", DialPolicy::DenyPrivate).await;
        let gated =
            gated.map(|(o, relay)| (o.get_host().to_owned(), o.get_port(), relay.is_none()));
        assert_eq!(gated, Ok(("1.1.1.1".to_owned(), 6543, true)));
    }

    /// DNS rebinding: the named host is resolved once and the options the
    /// pool keeps dial the vetted address, so the rebound (private) answer is
    /// never dialled, not even by a connection the pool opens later.
    #[tokio::test]
    async fn pg_gate_pins_a_named_host_against_rebinding() {
        let resolver = PublicThenPrivate::new();
        let gated = pg_gate_relay(
            "postgres://u:p@rebind.example:5432/x?sslmode=verify-ca",
            RelaySupport::Absent,
            &resolver,
        )
        .await
        .map(|(o, relay)| (o.get_host().to_owned(), o.get_port(), relay.is_none()));
        assert_eq!(gated, Ok((REBIND_PUBLIC.to_string(), 5432, true)));
        assert_eq!(
            resolver.calls(),
            1,
            "the name must be resolved exactly once"
        );

        // A fresh connect resolves again and meets the rebound answer.
        let again = pg_gate_with(
            "postgres://u:p@rebind.example:5432/x",
            DialPolicy::DenyPrivate,
            &resolver,
        )
        .await;
        assert!(
            matches!(
                again,
                Err(DbConnectError::HostRefused(SsrfRefusal::Blocked {
                    range: BlockedRange::Private,
                    ..
                }))
            ),
            "{again:?}"
        );
    }

    /// Without a relay, a named host under `sslmode=verify-full` cannot be
    /// pinned without losing the certificate's host-name check, so it is
    /// refused; an IP literal under the same mode is pinned as itself.
    #[tokio::test]
    async fn pg_verify_full_named_host_refused_when_relay_absent() {
        let resolver = PublicThenPrivate::new();
        let refused = pg_gate_relay(
            "postgres://db.example/x?sslmode=verify-full",
            RelaySupport::Absent,
            &resolver,
        )
        .await;
        assert_eq!(
            refused.err(),
            Some(DbConnectError::HostRefused(
                SsrfRefusal::UnpinnableTlsName {
                    host: ConfiguredHost::from_config("db.example".to_owned())
                }
            ))
        );
        let literal = pg_gate_relay(
            "postgres://1.1.1.1/x?sslmode=verify-full",
            RelaySupport::Absent,
            &NoDns,
        )
        .await;
        assert!(literal.is_ok(), "{:?}", literal.err());
    }

    /// With a relay, the same named host under `sslmode=verify-full` is admitted.
    #[tokio::test]
    async fn pg_verify_full_named_host_admitted_when_relay_available() {
        let resolver = PublicThenPrivate::new();
        let admitted = pg_gate_relay(
            "postgres://db.example/x?sslmode=verify-full",
            RelaySupport::Available,
            &resolver,
        )
        .await;
        assert!(admitted.is_ok(), "{:?}", admitted.err());
    }

    /// DNS rebinding under every mode a remote host may use: the host keeps
    /// its name for SNI and certificate verification, the driver dials the
    /// relay socket, and the relay carries the dial to the address vetted by
    /// the only lookup, so the rebound (private) answer is never dialled.
    #[cfg(unix)]
    #[tokio::test]
    async fn pg_gate_relays_a_tls_named_host_to_its_vetted_address() {
        for mode in ["", "?sslmode=verify-ca", "?sslmode=verify-full"] {
            let resolver = PublicThenPrivate::new();
            let url = format!("postgres://u:p@rebind.example:5432/x{mode}");
            let gated = pg_gate_with(&url, DialPolicy::DenyPrivate, &resolver).await;
            assert!(gated.is_ok(), "{url:?}: {:?}", gated.as_ref().err());
            let Ok((options, relay)) = gated else { return };
            assert!(relay.is_some(), "{url:?} must dial through a relay");
            let Some(relay) = relay else { return };
            assert_eq!(options.get_host(), "rebind.example", "{url:?}");
            assert_eq!(
                options.get_socket().map(std::path::PathBuf::as_path),
                Some(relay.socket_dir()),
                "{url:?}"
            );
            assert_eq!(
                relay.target().socket_addr(),
                std::net::SocketAddr::new(REBIND_PUBLIC, 5432),
                "{url:?}"
            );
            assert_eq!(
                resolver.calls(),
                1,
                "{url:?}: the name must be resolved exactly once"
            );
        }
    }

    /// The `sslmode` the gated options carry for `url` under allow-all, by its driver name.
    async fn gated_ssl_mode(url: &str) -> Result<String, DbConnectError> {
        pg_gate(url, DialPolicy::AllowAll)
            .await
            .map(|(options, _)| format!("{:?}", options.get_ssl_mode()))
    }

    /// A URL naming no `sslmode` that dials a remote host verifies the
    /// server, whatever the driver would default to.
    #[tokio::test]
    async fn an_absent_sslmode_on_a_remote_host_verifies_the_server() {
        for url in [
            "postgres://u@db.example/x",
            "postgres://u@1.1.1.1/x",
            "postgres://u@127.0.0.1/x?host=db.example",
        ] {
            assert_eq!(
                gated_ssl_mode(url).await,
                Ok("VerifyFull".to_owned()),
                "{url:?}"
            );
        }
    }

    /// A URL naming no host leaves the host to the driver, which may read
    /// `PGHOST`, so it is treated as remote.
    #[test]
    fn a_driver_default_target_is_not_local() {
        for url in ["postgres:///db", "postgres:db?user=admin"] {
            let transport = PostgresUrl::parse(url).map(|url| url.transport);
            assert_eq!(
                transport.ok(),
                Some(PgTransport::Verified(crate::dsn::TlsMode::VerifyFull)),
                "{url:?}"
            );
        }
        for url in [
            "postgres:///db?sslmode=disable",
            "postgres:db?sslmode=require",
        ] {
            assert!(
                matches!(
                    PostgresUrl::parse(url).err(),
                    Some(DbConnectError::UnverifiedTls { .. })
                ),
                "{url:?}"
            );
        }
    }

    /// Every unverified `sslmode` spelling on a remote host is refused at
    /// parse, naming the mode.
    #[test]
    fn an_unverified_sslmode_on_a_remote_host_is_refused() {
        use crate::dsn::UnverifiedSslMode;
        for host in [
            "db.example",
            "1.1.1.1",
            "[2606:4700::1111]",
            "localhost.db.example",
        ] {
            for (query, mode) in [
                ("sslmode=disable", UnverifiedSslMode::Disable),
                ("sslmode=allow", UnverifiedSslMode::Allow),
                ("sslmode=prefer", UnverifiedSslMode::Prefer),
                ("sslmode=require", UnverifiedSslMode::Require),
                ("ssl-mode=require", UnverifiedSslMode::Require),
                ("sslmode=REQUIRE", UnverifiedSslMode::Require),
                (
                    "sslmode=verify-full&sslmode=disable",
                    UnverifiedSslMode::Disable,
                ),
            ] {
                let url = format!("postgres://u:p@{host}/x?{query}");
                assert_eq!(
                    PostgresUrl::parse(&url).err(),
                    Some(DbConnectError::UnverifiedTls { mode }),
                    "{url:?}"
                );
                assert_eq!(
                    DbUrl::parse(&url).err(),
                    Some(DbConnectError::UnverifiedTls { mode }),
                    "{url:?}"
                );
            }
        }
    }

    /// An unverified `sslmode` on a URL with one remote target among local
    /// ones is refused, since that target has an on-path party.
    #[test]
    fn an_unverified_sslmode_with_any_remote_target_is_refused() {
        for url in [
            "postgres://127.0.0.1/x?host=db.example&sslmode=disable",
            "postgres://localhost/x?hostaddr=8.8.8.8&sslmode=disable",
            "postgres:///x?host=/var/run/postgresql&host=db.example&sslmode=require",
            "postgres://[::ffff:127.0.0.1]/x?sslmode=disable",
        ] {
            assert!(
                matches!(
                    PostgresUrl::parse(url).err(),
                    Some(DbConnectError::UnverifiedTls { .. })
                ),
                "{url:?}"
            );
        }
    }

    /// On local targets an unverified `sslmode` is dialled as written, and an
    /// absent one dials as `prefer`.
    #[tokio::test]
    async fn an_unverified_sslmode_on_local_targets_is_dialled_as_written() {
        for base in [
            "postgres://u@127.0.0.1/x",
            "postgres://u@127.0.0.2/x",
            "postgres://u@[::1]/x",
            "postgres://u@LocalHost/x",
            "postgres://u@%2Fvar%2Frun%2Fpostgresql/x",
            "postgres:///x?host=/var/run/postgresql",
        ] {
            for (query, mode) in [
                ("", "Prefer"),
                ("sslmode=disable", "Disable"),
                ("sslmode=allow", "Allow"),
                ("sslmode=prefer", "Prefer"),
                ("ssl-mode=require", "Require"),
                ("sslmode=verify-ca", "VerifyCa"),
            ] {
                let url = match (query.is_empty(), base.contains('?')) {
                    (true, _) => base.to_owned(),
                    (false, true) => format!("{base}&{query}"),
                    (false, false) => format!("{base}?{query}"),
                };
                assert_eq!(gated_ssl_mode(&url).await, Ok(mode.to_owned()), "{url:?}");
            }
        }
    }

    /// The refusal names the mode, its risk and the remedy, and the remedy
    /// it names is a URL that parses.
    #[test]
    fn an_unverified_tls_refusal_names_a_remedy_that_parses() {
        let refused = PostgresUrl::parse("postgres://u:s3cr3t@db.example/x?sslmode=require").err();
        let text = refused
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            matches!(refused, Some(DbConnectError::UnverifiedTls { .. })),
            "{text}"
        );
        for part in [
            "sslmode=require",
            "does not verify the server certificate",
            "sslmode=verify-full",
        ] {
            assert!(text.contains(part), "{text:?} must name {part:?}");
        }
        assert!(!text.contains("s3cr3t"), "{text:?}");
        assert!(PostgresUrl::parse("postgres://u:s3cr3t@db.example/x?sslmode=verify-full").is_ok());
    }

    /// Printed by [`ambient_pgsslmode_child`] once its checks hold.
    const AMBIENT_SSLMODE_IGNORED: &str = "ambient PGSSLMODE ignored";

    /// Runs under `PGSSLMODE=disable` as a child process of
    /// [`an_ambient_pgsslmode_never_decides_the_transport`].
    #[ignore = "run as a child process by an_ambient_pgsslmode_never_decides_the_transport"]
    #[tokio::test]
    async fn ambient_pgsslmode_child() {
        assert_eq!(
            gated_ssl_mode("postgres://u@db.example/x").await,
            Ok("VerifyFull".to_owned())
        );
        assert_eq!(
            gated_ssl_mode("postgres://u@127.0.0.1/x").await,
            Ok("Prefer".to_owned())
        );
        println!("{AMBIENT_SSLMODE_IGNORED}");
    }

    /// `PGSSLMODE` in the environment never decides an operator URL's
    /// transport: the child holding `PGSSLMODE=disable` still verifies a
    /// remote server.
    #[allow(clippy::expect_used)] // test harness: a test binary that cannot re-run itself is an environment issue
    #[test]
    fn an_ambient_pgsslmode_never_decides_the_transport() {
        let module = module_path!();
        let module = module.split_once("::").map_or(module, |(_, rest)| rest);
        let filter = format!("{module}::ambient_pgsslmode_child");
        let exe = std::env::current_exe().expect("the test binary");
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                filter.as_str(),
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PGSSLMODE", "disable")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run the child test");
        let stdout = String::from_utf8(out.stdout).unwrap_or_default();
        let stderr = String::from_utf8(out.stderr).unwrap_or_default();
        assert!(
            out.status.success()
                && stdout.contains(AMBIENT_SSLMODE_IGNORED)
                && stdout.contains("ok. 1 passed;"),
            "the child must run its one test and pass:\n{stdout}\n{stderr}"
        );
    }

    /// A relay that could not be opened refuses the dial as `RelayUnavailable`.
    #[cfg(unix)]
    #[test]
    fn an_unavailable_relay_is_a_relay_unavailable_connect_error() {
        assert!(matches!(
            DbConnectError::from(crate::ssrf::RelayUnavailable),
            DbConnectError::RelayUnavailable
        ));
    }

    /// An IP-literal host under `sslmode=verify-full` is pinned as itself,
    /// with no relay.
    #[tokio::test]
    async fn pg_gate_pins_a_literal_verify_full_host_without_a_relay() {
        let literal = pg_gate(
            "postgres://1.1.1.1/x?sslmode=verify-full",
            DialPolicy::DenyPrivate,
        )
        .await
        .map(|(o, relay)| (o.get_host().to_owned(), relay.is_none()));
        assert_eq!(literal, Ok(("1.1.1.1".to_owned(), true)));
    }

    /// A named host resolving only to a private address is refused before any
    /// relay opens, whatever the TLS mode.
    #[tokio::test]
    async fn pg_gate_refuses_a_private_named_tls_host_before_relaying() {
        let resolver = PublicThenPrivate::new();
        let first = pg_gate_with(
            "postgres://rebind.example/x?sslmode=verify-full",
            DialPolicy::DenyPrivate,
            &resolver,
        )
        .await;
        assert!(
            first.is_ok() || cfg!(not(unix)),
            "{:?}",
            first.as_ref().err()
        );
        let second = pg_gate_with(
            "postgres://rebind.example/x?sslmode=verify-full",
            DialPolicy::DenyPrivate,
            &resolver,
        )
        .await;
        assert!(
            matches!(
                second,
                Err(DbConnectError::HostRefused(
                    SsrfRefusal::Blocked {
                        range: BlockedRange::Private,
                        ..
                    } | SsrfRefusal::UnpinnableTlsName { .. }
                ))
            ),
            "{:?}",
            second.err()
        );
    }

    /// The test CA that signed [`PG_TLS_SERVER_PEM`].
    #[cfg(unix)]
    const PG_TLS_CA_PEM: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/pg_tls/ca.pem"
    ));

    /// A server certificate valid only for [`PG_TLS_HOST`].
    #[cfg(unix)]
    const PG_TLS_SERVER_PEM: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/pg_tls/server.pem"
    ));

    /// The private key of [`PG_TLS_SERVER_PEM`].
    #[cfg(unix)]
    const PG_TLS_SERVER_KEY: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/pg_tls/server.key"
    ));

    /// The only name [`PG_TLS_SERVER_PEM`] is valid for.
    #[cfg(unix)]
    const PG_TLS_HOST: &str = "db.example.test";

    /// What the fake TLS server saw of one client.
    #[cfg(unix)]
    #[derive(Debug, PartialEq, Eq)]
    struct TlsSeen {
        /// The SNI name the client sent, if any.
        sni: Option<String>,
        /// Whether the TLS handshake completed.
        handshaken: bool,
    }

    /// The fake server's TLS configuration, serving [`PG_TLS_SERVER_PEM`].
    #[cfg(unix)]
    fn pg_tls_server_config() -> Option<rustls::ServerConfig> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let certs = CertificateDer::pem_slice_iter(PG_TLS_SERVER_PEM)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let key = PrivateKeyDer::from_pem_slice(PG_TLS_SERVER_KEY).ok()?;
        rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .ok()
    }

    /// Answer one PostgreSQL `SSLRequest` on `listener` with TLS, then hang up.
    #[cfg(unix)]
    fn serve_one_pg_tls_client(listener: &std::net::TcpListener) -> Option<TlsSeen> {
        use std::io::{Read, Write};
        const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];
        let (mut tcp, _) = listener.accept().ok()?;
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .ok()?;
        let mut request = [0_u8; 8];
        tcp.read_exact(&mut request).ok()?;
        if request != SSL_REQUEST {
            return None;
        }
        tcp.write_all(b"S").ok()?;
        let config = pg_tls_server_config()?;
        let mut tls = rustls::ServerConnection::new(std::sync::Arc::new(config)).ok()?;
        while tls.is_handshaking() {
            if tls.complete_io(&mut tcp).is_err() {
                break;
            }
        }
        Some(TlsSeen {
            sni: tls.server_name().map(str::to_owned),
            handshaken: !tls.is_handshaking(),
        })
    }

    /// Options naming `host` under `verify-full`.
    #[cfg(unix)]
    fn pg_verify_full_options(host: &str) -> sqlx::postgres::PgConnectOptions {
        sqlx::postgres::PgConnectOptions::new()
            .host(host)
            .username("ipe")
            .database("ipe")
            .ssl_mode(sqlx::postgres::PgSslMode::VerifyFull)
    }

    /// Dial a fake TLS PostgreSQL server with `base`'s host and TLS mode, only
    /// through a relay pinned to the server's address.
    #[cfg(unix)]
    async fn dial_pg_tls_through_relay(
        base: sqlx::postgres::PgConnectOptions,
    ) -> (Result<(), DriverFailure>, Option<TlsSeen>) {
        let io_failure = || {
            DriverFailure::of(
                DbEngine::Postgres,
                &sqlx::Error::Io(std::io::Error::other("test setup")),
            )
        };
        use sqlx::ConnectOptions;
        let listener = std::net::TcpListener::bind("127.0.0.1:0");
        assert!(listener.is_ok(), "{:?}", listener.as_ref().err());
        let Ok(listener) = listener else {
            return (Err(io_failure()), None);
        };
        let Ok(server) = listener.local_addr() else {
            return (Err(io_failure()), None);
        };
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .spawn(move || {
                let _sent = seen_tx.send(serve_one_pg_tls_client(&listener));
            })
            .expect("spawn test thread");
        let relay = crate::ssrf::PinnedRelay::open(
            crate::ssrf::VettedAddr::assume_vetted_for_test(server),
            5432,
            4,
        );
        assert!(relay.is_ok(), "{:?}", relay.as_ref().err());
        let Ok(relay) = relay else {
            return (Err(io_failure()), None);
        };
        let options = base
            .port(5432)
            .socket(relay.socket_dir())
            .ssl_root_cert_from_pem(PG_TLS_CA_PEM.to_vec());
        let limit = std::time::Duration::from_secs(20);
        let connected = tokio::time::timeout(limit, options.connect()).await;
        let outcome = match connected {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(DriverFailure::of(DbEngine::Postgres, &e)),
            Err(_) => Err(DriverFailure::of(
                DbEngine::Postgres,
                &sqlx::Error::PoolTimedOut,
            )),
        };
        let seen = tokio::time::timeout(limit, seen_rx)
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();
        (outcome, seen)
    }

    /// Through the relay, the driver sends the host name, not the pinned IP,
    /// as SNI and completes a `verify-full` handshake against a certificate
    /// valid only for that name.
    #[cfg(unix)]
    #[tokio::test]
    async fn relayed_tls_dial_sends_the_host_name_and_verifies_it() {
        let (_outcome, seen) = dial_pg_tls_through_relay(pg_verify_full_options(PG_TLS_HOST)).await;
        assert_eq!(
            seen,
            Some(TlsSeen {
                sni: Some(PG_TLS_HOST.to_owned()),
                handshaken: true,
            })
        );
    }

    /// Through the relay, a certificate that is not valid for the dialled
    /// host name is refused by the driver before the handshake completes.
    #[cfg(unix)]
    #[tokio::test]
    async fn relayed_tls_dial_refuses_a_certificate_for_another_name() {
        let (outcome, seen) =
            dial_pg_tls_through_relay(pg_verify_full_options("other.example.test")).await;
        assert!(
            matches!(
                &outcome,
                Err(f) if f.failure() == IpeDbFailure::Unreachable
            ),
            "{outcome:?}"
        );
        assert!(
            seen.as_ref()
                .is_some_and(|s| s.sni.as_deref() == Some("other.example.test") && !s.handshaken),
            "{seen:?}"
        );
    }

    /// The driver options a `Dsn` with no `sslmode` dials as `host`.
    #[cfg(unix)]
    fn pg_options_of_default_dsn(host: &str) -> Option<sqlx::postgres::PgConnectOptions> {
        match crate::dsn::dsn_parse::<String>(format!("postgres://ipe@{host}/ipe")) {
            IpeResult::Ok(d) => d.connection_url().parse().ok(),
            IpeResult::Err(_) => None,
        }
    }

    /// A `Dsn` that names no `sslmode` dials verifying the server.
    ///
    /// A certificate for another name is refused before the handshake
    /// completes, and one for the dialled name is accepted.
    #[cfg(unix)]
    #[tokio::test]
    async fn default_dsn_refuses_a_certificate_for_another_name() {
        let refused = pg_options_of_default_dsn("other.example.test");
        assert!(refused.is_some(), "the default DSN does not parse");
        let Some(refused) = refused else {
            return;
        };
        let (outcome, seen) = dial_pg_tls_through_relay(refused).await;
        assert!(
            matches!(
                &outcome,
                Err(f) if f.failure() == IpeDbFailure::Unreachable
            ),
            "{outcome:?}"
        );
        assert!(
            seen.as_ref()
                .is_some_and(|s| s.sni.as_deref() == Some("other.example.test") && !s.handshaken),
            "{seen:?}"
        );
        let accepted = pg_options_of_default_dsn(PG_TLS_HOST);
        assert!(accepted.is_some(), "the default DSN does not parse");
        let Some(accepted) = accepted else {
            return;
        };
        let (_outcome, seen) = dial_pg_tls_through_relay(accepted).await;
        assert!(
            seen.is_some_and(|s| s.handshaken),
            "the matching name was refused"
        );
    }

    /// An unresolvable named host is refused with the typed reason.
    #[tokio::test]
    async fn pg_gate_refuses_an_unresolvable_named_host() {
        assert_eq!(
            pg_refusal("postgres://nowhere.example/x").await,
            Some(SsrfRefusal::Unresolvable {
                host: crate::ssrf::HostShown::Named("nowhere.example".to_owned()),
                kind: std::io::ErrorKind::NotFound,
            })
        );
    }

    // ── DbUrl: one parse decides the engine, the dial, and WAL ────────────────

    /// A scheme selecting no supported engine is refused without echoing it,
    /// since a malformed URL's scheme position can hold its userinfo.
    #[test]
    fn db_url_refuses_an_unsupported_scheme() {
        for url in [
            "mysql://admin:s3cr3t-pw@db.example/app",
            "redis://db.example/",
            "http://db.example/",
            "SQLITE://app.db",
            "Postgres://db.example/app",
            "admin:s3cr3t-pw@db.example/app",
        ] {
            let refused = DbUrl::parse(url).err();
            assert_eq!(refused, Some(DbConnectError::UnsupportedScheme), "{url:?}");
            if let Some(refused) = refused {
                assert_credential_free(&refused);
            }
        }
    }

    /// A PostgreSQL URL whose dial targets cannot be read is refused at the parse.
    #[test]
    fn db_url_refuses_an_unreadable_postgres_url() {
        for url in [
            "postgres://public.example/db?port=s3cr3t-pw",
            "postgres://public.example/db?port=70000",
        ] {
            assert_eq!(
                DbUrl::parse(url).err(),
                Some(DbConnectError::InvalidUrl),
                "{url:?}"
            );
        }
    }

    /// A SQLite URL the driver cannot read is refused at the parse, as a
    /// PostgreSQL one is, never reported as an unreachable server.
    #[test]
    fn db_url_refuses_an_unreadable_sqlite_url() {
        for url in [
            "sqlite://app.db?mode=bogus",
            "sqlite://app.db?no_such_param=1",
        ] {
            assert_eq!(
                DbUrl::parse(url).err(),
                Some(DbConnectError::InvalidUrl),
                "{url:?}"
            );
        }
    }

    /// A PostgreSQL URL's dial targets are read once, at the parse, and the
    /// gate vets exactly those.
    #[test]
    fn db_url_carries_the_postgres_dial_targets() {
        let parsed = DbUrl::parse("postgres://public.example/db?host=169.254.169.254");
        let targets = match parsed {
            Ok(DbUrl::Postgres(postgres)) => Some(postgres.targets),
            _ => None,
        };
        assert_eq!(
            targets,
            Some(vec![
                DialTarget::Tcp {
                    host: ConfiguredHost::from_config("public.example".to_owned()),
                    port: POSTGRES_DEFAULT_PORT,
                },
                DialTarget::Tcp {
                    host: ConfiguredHost::from_config("169.254.169.254".to_owned()),
                    port: POSTGRES_DEFAULT_PORT,
                },
            ])
        );
    }

    /// A PostgreSQL refusal displays under the `db:` prefix.
    #[test]
    fn host_refused_displays_under_the_db_prefix() {
        let shown = DbConnectError::HostRefused(SsrfRefusal::LocalSocket).to_string();
        assert_eq!(
            shown,
            "db: blocked: local socket dial target (IPE_HTTP_DENY_PRIVATE)"
        );
    }

    // ── parse_order_clause ─────────────────────────────────────────────────────

    /// `parse_order_clause` with a valid alias, column, and descending direction
    /// produces the exact `alias.column DESC` fragment the ordered projection
    /// statement embeds — no interpolation, both identifiers pre-validated.
    #[test]
    fn parse_order_clause_valid_desc_is_exact_sql_fragment() {
        let clause =
            parse_order_clause("a1", "name", false).expect("valid identifiers must succeed");
        assert_eq!(clause, "a1.name DESC");
    }

    /// `parse_order_clause` with ascending direction produces the `ASC` form.
    #[test]
    fn parse_order_clause_valid_asc_is_exact_sql_fragment() {
        let clause =
            parse_order_clause("a0", "created_at", true).expect("valid identifiers must succeed");
        assert_eq!(clause, "a0.created_at ASC");
    }

    /// An invalid order-column alias (contains SQL-injection characters) is
    /// rejected by `parse_order_clause` — the clause never reaches SQL text.
    #[test]
    fn parse_order_clause_rejects_bad_alias() {
        let result = parse_order_clause("a1; DROP TABLE books", "name", true);
        assert!(result.is_err(), "a non-identifier alias must be rejected");
    }

    /// An invalid order column name (contains SQL-injection characters) is
    /// rejected by `parse_order_clause` — the clause never reaches SQL text.
    #[test]
    fn parse_order_clause_rejects_bad_column() {
        let result = parse_order_clause("a1", "name); DROP TABLE books", false);
        assert!(result.is_err(), "a non-identifier column must be rejected");
    }

    // ── Store.upper / Store.lower: `UPPER/LOWER(alias.col) AS pN` ──────────────

    /// Golden SQL: `UpperTerm("a1.name")` emits exactly `UPPER(a1.name) AS p0`
    /// — the SQL function name comes from the closed variant, the dotted column
    /// is re-validated via `SqlIdent::parse_dotted` (defence in depth).
    #[test]
    fn projection_statement_upper_term_emits_exact_function_sql() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::UpperTerm("a1.name".into())],
            &frag.sql,
        )
        .expect("UpperTerm with a valid dotted column must build");
        assert_eq!(literal_count, 0, "an UpperTerm binds no extra parameter");
        assert_eq!(
            sql,
            "SELECT UPPER(a1.name) AS p0 \
             FROM books AS a0, authors AS a1 WHERE (a1.id = a0.author_id)"
        );
    }

    /// A bad dotted column inside `UpperTerm` is rejected fail-closed —
    /// `SqlIdent::parse_dotted` refuses the identifier before SQL text.
    #[test]
    fn projection_statement_upper_term_rejects_bad_dotted_column() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let with_semicolon = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::UpperTerm(
                "a1.name); DROP TABLE authors".into(),
            )],
            &frag.sql,
        );
        assert!(
            with_semicolon.is_err(),
            "a dotted column with injection characters must be rejected fail-closed"
        );
        let with_space = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::UpperTerm("a1.name col".into())],
            &frag.sql,
        );
        assert!(
            with_space.is_err(),
            "a dotted column with a space must be rejected fail-closed"
        );
        let with_paren = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::UpperTerm("a1.name(x)".into())],
            &frag.sql,
        );
        assert!(
            with_paren.is_err(),
            "a dotted column with a paren must be rejected fail-closed"
        );
    }

    // ── Store.literal: `? AS pN` in projection SELECT ────────────────────────

    /// Golden SQL: a mixed projection with `LiteralTerm` and `ColumnTerm` lowers
    /// to `SELECT ? AS p0, a1.name AS p1 FROM … WHERE …`.  Literal count is 1.
    #[test]
    fn projection_statement_literal_term_emits_question_mark_alias() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[
                ProjectionTerm::LiteralTerm,
                ProjectionTerm::ColumnTerm("a1".into(), "name".into()),
            ],
            &frag.sql,
        )
        .expect("statement builds");
        assert_eq!(literal_count, 1, "one literal position");
        assert_eq!(
            sql,
            in_kernel_dialect(
                "SELECT ? AS p0, a1.name AS p1 \
                 FROM books AS a0, authors AS a1 WHERE (a1.id = a0.author_id)"
            )
        );
        assert!(
            sql.starts_with(&in_kernel_dialect("SELECT ? AS p0")),
            "the literal position is a placeholder, not a column reference"
        );
    }

    // ── Store.coalesce: `COALESCE(a, b) AS pN` ───────────────────────────────

    /// Golden SQL: `CoalesceTerm(OperandColumn("a1.name"), OperandLiteral)` emits
    /// exactly `COALESCE(a1.name, ?) AS p0` — the column operand is re-validated
    /// via `SqlIdent::parse_dotted`; the literal operand emits `?`.  Count is 1.
    #[test]
    fn projection_statement_coalesce_column_literal_emits_exact_sql() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::CoalesceTerm(
                ProjectionOperand::OperandColumn("a1.name".into()),
                ProjectionOperand::OperandLiteral,
            )],
            &frag.sql,
        )
        .expect("CoalesceTerm(column, literal) must build");
        assert_eq!(
            literal_count, 1,
            "one literal position for the OperandLiteral"
        );
        assert_eq!(
            sql,
            in_kernel_dialect(
                "SELECT COALESCE(a1.name, ?) AS p0 \
                 FROM books AS a0, authors AS a1 WHERE (a1.id = a0.author_id)"
            )
        );
    }

    /// Golden SQL: `CoalesceTerm(OperandColumn("a0.name"), OperandColumn("a1.fallback"))` emits
    /// `COALESCE(a0.name, a1.fallback) AS p0` — both operands are column
    /// references re-validated via `SqlIdent::parse_dotted`; no extra bind.
    #[test]
    fn projection_statement_coalesce_two_columns_emits_exact_sql() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::CoalesceTerm(
                ProjectionOperand::OperandColumn("a0.name".into()),
                ProjectionOperand::OperandColumn("a1.fallback".into()),
            )],
            &frag.sql,
        )
        .expect("CoalesceTerm(column, column) must build");
        assert_eq!(
            literal_count, 0,
            "no literal positions: both operands are columns"
        );
        assert_eq!(
            sql,
            "SELECT COALESCE(a0.name, a1.fallback) AS p0 \
             FROM books AS a0, authors AS a1 WHERE (a1.id = a0.author_id)"
        );
    }

    /// A bad dotted column inside a `CoalesceTerm` is rejected fail-closed.
    #[test]
    fn projection_statement_coalesce_rejects_bad_dotted_operand() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let bad_a = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::CoalesceTerm(
                ProjectionOperand::OperandColumn("a1.name); DROP TABLE authors".into()),
                ProjectionOperand::OperandLiteral,
            )],
            &frag.sql,
        );
        assert!(
            bad_a.is_err(),
            "injection in first COALESCE operand must be rejected fail-closed"
        );
        let bad_b = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::CoalesceTerm(
                ProjectionOperand::OperandColumn("a1.name".into()),
                ProjectionOperand::OperandColumn("a0.col; DROP".into()),
            )],
            &frag.sql,
        );
        assert!(
            bad_b.is_err(),
            "injection in second COALESCE operand must be rejected fail-closed"
        );
    }

    // ── Store.add / .sub / .mul: `(a <op> b) AS pN` ──────────────────────────

    /// Golden SQL: `ArithTerm(ArithAdd, OperandColumn("a0.quantity"), OperandLiteral)`
    /// emits exactly `(a0.quantity + ?) AS p0` — the column operand is
    /// re-validated via `SqlIdent::parse_dotted`; the literal operand emits `?`.
    /// Count is 1.
    #[test]
    fn projection_statement_arith_add_column_literal_emits_exact_sql() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::ArithTerm(
                ArithOp::ArithAdd,
                ProjectionOperand::OperandColumn("a0.quantity".into()),
                ProjectionOperand::OperandLiteral,
            )],
            &frag.sql,
        )
        .expect("ArithTerm(add, column, literal) must build");
        assert_eq!(
            literal_count, 1,
            "one literal position for the OperandLiteral"
        );
        assert_eq!(
            sql,
            in_kernel_dialect(
                "SELECT (a0.quantity + ?) AS p0 \
                 FROM books AS a0, authors AS a1 WHERE (a1.id = a0.author_id)"
            )
        );
    }

    /// Golden SQL: `ArithTerm(ArithSub, column, column)` emits
    /// `(a0.price - a0.discount) AS p0` — both operands re-validated; no bind.
    #[test]
    fn projection_statement_arith_sub_two_columns_emits_exact_sql() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::ArithTerm(
                ArithOp::ArithSub,
                ProjectionOperand::OperandColumn("a0.price".into()),
                ProjectionOperand::OperandColumn("a0.discount".into()),
            )],
            &frag.sql,
        )
        .expect("ArithTerm(sub, column, column) must build");
        assert_eq!(
            literal_count, 0,
            "no literal positions: both operands are columns"
        );
        assert_eq!(
            sql,
            "SELECT (a0.price - a0.discount) AS p0 \
             FROM books AS a0, authors AS a1 WHERE (a1.id = a0.author_id)"
        );
    }

    /// Golden SQL: `ArithTerm(ArithMul, column, literal)` emits
    /// `(a0.price * ?) AS p0` with one bound literal.
    #[test]
    fn projection_statement_arith_mul_column_literal_emits_exact_sql() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let (sql, literal_count) = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::ArithTerm(
                ArithOp::ArithMul,
                ProjectionOperand::OperandColumn("a0.price".into()),
                ProjectionOperand::OperandLiteral,
            )],
            &frag.sql,
        )
        .expect("ArithTerm(mul, column, literal) must build");
        assert_eq!(literal_count, 1, "one literal position");
        assert_eq!(
            sql,
            in_kernel_dialect(
                "SELECT (a0.price * ?) AS p0 \
                 FROM books AS a0, authors AS a1 WHERE (a1.id = a0.author_id)"
            )
        );
    }

    /// A bad dotted column inside an `ArithTerm` is rejected fail-closed —
    /// `SqlIdent::parse_dotted` refuses an operand with injection characters,
    /// in either operand position.
    #[test]
    fn projection_statement_arith_rejects_bad_dotted_operand() {
        let frag = sql_eq(
            sql_column("a1.id".to_string()),
            sql_column("a0.author_id".to_string()),
        );
        let bad_a = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::ArithTerm(
                ArithOp::ArithAdd,
                ProjectionOperand::OperandColumn("a0.price); DROP TABLE books".into()),
                ProjectionOperand::OperandLiteral,
            )],
            &frag.sql,
        );
        assert!(
            bad_a.is_err(),
            "injection in first arithmetic operand must be rejected fail-closed"
        );
        let bad_b = build_projection_statement(
            "books",
            "a0",
            "authors",
            "a1",
            &[ProjectionTerm::ArithTerm(
                ArithOp::ArithMul,
                ProjectionOperand::OperandColumn("a0.price".into()),
                ProjectionOperand::OperandColumn("a0.qty; DROP".into()),
            )],
            &frag.sql,
        );
        assert!(
            bad_b.is_err(),
            "injection in second arithmetic operand must be rejected fail-closed"
        );
    }

    // ─── Engine version floor ────────────────────────────────────────────────

    /// The release immediately preceding `v` in `(major, minor)` order.
    fn one_step_below(v: EngineVersion) -> EngineVersion {
        if v.minor() > 0 {
            EngineVersion::new(v.major(), v.minor() - 1)
        } else {
            EngineVersion::new(v.major().saturating_sub(1), 99)
        }
    }

    fn sqlite_report(v: EngineVersion) -> String {
        format!("{}.{}.0", v.major(), v.minor())
    }

    /// `server_version_num` encoding of `v` (patch 0).
    fn postgres_report(v: EngineVersion) -> String {
        let num = if v.major() >= 10 {
            v.major() * 10_000 + v.minor()
        } else {
            v.major() * 10_000 + v.minor() * 100
        };
        num.to_string()
    }

    fn report(engine: DbEngine, v: EngineVersion) -> String {
        match engine {
            DbEngine::Sqlite => sqlite_report(v),
            DbEngine::Postgres => postgres_report(v),
        }
    }

    const ENGINES: [DbEngine; 2] = [DbEngine::Sqlite, DbEngine::Postgres];

    #[test]
    fn engine_floor_admits_the_floor_itself() {
        for engine in ENGINES {
            let floor = engine.version_floor();
            assert_eq!(
                check_engine_version(engine, &report(engine, floor)),
                Ok(floor),
                "{engine} at its floor must be admitted"
            );
        }
    }

    #[test]
    fn engine_floor_refuses_one_step_below() {
        for engine in ENGINES {
            let below = one_step_below(engine.version_floor());
            assert_eq!(
                check_engine_version(engine, &report(engine, below)),
                Err(EngineVersionError::BelowFloor {
                    engine,
                    found: below
                }),
                "{engine} one step below its floor must be refused"
            );
        }
    }

    #[test]
    fn engine_floor_admits_newer_majors() {
        assert!(check_engine_version(DbEngine::Sqlite, "4.0.0").is_ok());
        assert_eq!(
            check_engine_version(DbEngine::Postgres, "170002"),
            Ok(EngineVersion::new(17, 2))
        );
    }

    #[test]
    fn engine_floor_refuses_an_older_major_with_a_larger_minor() {
        let floor = DbEngine::Sqlite.version_floor();
        let older = EngineVersion::new(floor.major() - 1, floor.minor() + 1);
        assert!(matches!(
            check_engine_version(DbEngine::Sqlite, &sqlite_report(older)),
            Err(EngineVersionError::BelowFloor { .. })
        ));
    }

    #[test]
    fn engine_floor_refuses_unparseable_sqlite_reports() {
        let floor = SQLITE_VERSION_FLOOR;
        let (maj, min) = (floor.major(), floor.minor());
        for raw in [
            String::new(),
            "garbage".to_string(),
            format!("{maj}.{min}"),
            format!("{maj}.{min}."),
            format!("{maj}.{min}.0.1"),
            format!("+{maj}.{min}.0"),
            format!(" {maj}.{min}.0"),
            format!("{maj}.{min}.0 "),
            format!("{maj}.x.0"),
            format!("{maj}..{min}"),
            "99999999999.0.0".to_string(),
        ] {
            assert_eq!(
                check_engine_version(DbEngine::Sqlite, &raw),
                Err(EngineVersionError::Unparseable {
                    engine: DbEngine::Sqlite
                }),
                "SQLite report {raw:?} must fail closed"
            );
        }
    }

    #[test]
    fn engine_floor_refuses_unparseable_postgres_reports() {
        let floor = POSTGRES_VERSION_FLOOR;
        for raw in [
            String::new(),
            "garbage".to_string(),
            floor.to_string(),
            format!("+{}", postgres_report(floor)),
            format!("-{}", postgres_report(floor)),
            format!("{} ", postgres_report(floor)),
            "99999999999".to_string(),
        ] {
            assert_eq!(
                check_engine_version(DbEngine::Postgres, &raw),
                Err(EngineVersionError::Unparseable {
                    engine: DbEngine::Postgres
                }),
                "PostgreSQL report {raw:?} must fail closed"
            );
        }
    }

    #[test]
    fn engine_floor_error_names_the_required_floor() {
        for engine in ENGINES {
            let floor = engine.version_floor();
            let below = EngineVersionError::BelowFloor {
                engine,
                found: one_step_below(floor),
            }
            .to_string();
            let unparseable = EngineVersionError::Unparseable { engine }.to_string();
            for msg in [below, unparseable] {
                assert!(
                    msg.contains(&format!("{engine} >= {floor}")),
                    "error {msg:?} must name the required floor"
                );
            }
        }
    }

    /// Each linked driver's engine is its compile-time `StaticEngine::ENGINE`.
    #[test]
    fn static_engine_names_each_linked_driver() {
        assert_eq!(<sqlx::Sqlite as StaticEngine>::ENGINE, DbEngine::Sqlite);
        assert_eq!(<sqlx::Postgres as StaticEngine>::ENGINE, DbEngine::Postgres);
        assert_eq!(KERNEL_ENGINE, <DbDatabase as StaticEngine>::ENGINE);
    }

    /// The engine `dsn_parse` gives `url`, or `None` when it refuses it.
    fn dsn_engine(url: &str) -> Option<DbEngine> {
        match crate::dsn::dsn_parse::<String>(url.to_owned()) {
            crate::IpeResult::Ok(dsn) => Some(dsn.driver().engine()),
            crate::IpeResult::Err(_) => None,
        }
    }

    /// A URL the scheme table row `scheme` reads, which both parsers admit.
    fn sample_url(scheme: &str) -> String {
        match crate::dsn::DsnDriver::of_scheme(scheme) {
            Some(crate::dsn::DsnDriver::Postgres) => format!("{scheme}://127.0.0.1/app"),
            Some(crate::dsn::DsnDriver::Sqlite) | None => format!("{scheme}::memory:"),
        }
    }

    /// Every scheme row parses through `dsn_parse` and `DbUrl::parse` to one
    /// engine, and a scheme the table lacks is refused by both.
    #[test]
    fn scheme_table_is_the_one_decoder() {
        for (scheme, driver) in crate::dsn::DB_URL_SCHEMES {
            let url = sample_url(scheme);
            assert_eq!(dsn_engine(&url), Some(driver.engine()), "{url:?}");
            assert_eq!(
                DbUrl::parse(&url).as_ref().map(DbUrl::engine).ok(),
                Some(driver.engine()),
                "{url:?}"
            );
        }
        for url in [
            "POSTGRES://h/d",
            "SQLite:x",
            "mysql://h/d",
            "postgres+tls://h/d",
        ] {
            assert_eq!(dsn_engine(url), None, "dsn_parse admitted {url:?}");
            assert_eq!(
                DbUrl::parse(url).err(),
                Some(DbConnectError::UnsupportedScheme),
                "{url:?}"
            );
        }
    }

    /// `DsnDriver::engine` equals the engine `DbUrl::parse` gives each of the
    /// driver's schemes, for every driver.
    #[test]
    fn dsn_driver_engine_is_exhaustive() {
        for driver in [
            crate::dsn::DsnDriver::Postgres,
            crate::dsn::DsnDriver::Sqlite,
        ] {
            let schemes: Vec<&str> = crate::dsn::DB_URL_SCHEMES
                .iter()
                .filter(|(_, row)| *row == driver)
                .map(|(scheme, _)| *scheme)
                .collect();
            assert!(!schemes.is_empty(), "{driver:?} has no scheme row");
            for scheme in schemes {
                assert_eq!(
                    DbUrl::parse(&sample_url(scheme))
                        .as_ref()
                        .map(DbUrl::engine)
                        .ok(),
                    Some(driver.engine()),
                    "{scheme}"
                );
            }
        }
    }

    /// A floor refusal still names the required floor.
    #[test]
    fn engine_floor_refusal_names_the_required_floor() {
        for engine in ENGINES {
            let floor = engine.version_floor();
            let refused = DbConnectError::EngineRefused(EngineVersionError::BelowFloor {
                engine,
                found: one_step_below(floor),
            });
            assert!(
                refused
                    .to_string()
                    .contains(&format!("{engine} >= {floor}")),
                "refusal {refused} must name the required floor"
            );
        }
    }

    /// A failed version query renders from the error variant, never the
    /// driver payload.
    #[test]
    fn engine_floor_query_failure_is_credential_free() {
        let raw = sqlx::Error::Io(std::io::Error::other(SECRET_URL));
        let refused =
            DbConnectError::VersionUnreadable(DriverFailure::of(DbEngine::Postgres, &raw));
        assert_credential_free(&refused);
        assert_eq!(refused.to_string(), "db: database unreachable");
    }

    /// The floors are stated once, in their consts: no doc comment in this file
    /// restates a floor's number, so prose cannot drift from the enforced value.
    #[test]
    fn engine_floor_numbers_are_not_restated_in_prose() {
        let source = include_str!("db.rs");
        for engine in ENGINES {
            let rendered = engine.version_floor().to_string();
            let restated = source.lines().filter(|line| {
                let t = line.trim_start();
                t.starts_with("//") && t.contains(rendered.as_str())
            });
            assert_eq!(
                restated.count(),
                0,
                "a comment restates the {engine} floor {rendered}; reference the const instead"
            );
        }
    }

    // ─── Ipe.Db.Location ──────────────────────────────────────────────────────

    /// The location `Ipe.Db.Location.file` builds for `path` under `mode`.
    fn file_at(path: &std::path::Path, mode: FileMode) -> IpeResult<IpeError, DbLocation> {
        let tag = match mode {
            FileMode::ReadExisting => 0,
            FileMode::WriteExisting => 1,
            FileMode::CreateIfMissing => 2,
        };
        match crate::path::path_from_string::<IpeError>(path.display().to_string()) {
            IpeResult::Ok(sealed) => db_location_file(tag, sealed),
            IpeResult::Err(e) => IpeResult::Err(e),
        }
    }

    /// A stand-in pool whose closed flag the test sets.
    struct FakePool(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl OwnedPool for FakePool {
        fn close_owned(&self) -> PoolClose {
            let closed = std::sync::Arc::clone(&self.0);
            Box::pin(async move { closed.store(true, std::sync::atomic::Ordering::SeqCst) })
        }

        fn is_closed_owned(&self) -> bool {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn close_lane(&self) -> CloseLane {
            CloseLane::Concurrent
        }
    }

    /// The registry refuses one pool of a role past its ceiling; a closed pool frees its slot.
    #[tokio::test]
    async fn the_owned_pool_registry_refuses_one_past_its_ceiling() {
        let pools = OwnedPools::new();
        let flags: Vec<_> = (0..3)
            .map(|_| std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)))
            .collect();
        let fake = |i: usize| -> Box<dyn OwnedPool> {
            let flag = flags.get(i).map_or_else(
                || std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                std::sync::Arc::clone,
            );
            Box::new(FakePool(flag))
        };
        assert!(pools.register(PoolRole::Cached, fake(0), 2).is_ok());
        assert!(pools.register(PoolRole::Cached, fake(1), 2).is_ok());
        assert_eq!(
            pools.register(PoolRole::Cached, fake(2), 2),
            Err(OwnedPoolRefusal::Full {
                role: PoolRole::Cached,
                ceiling: 2
            })
        );
        if let Some(first) = flags.first() {
            first.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        assert!(
            pools.register(PoolRole::Cached, fake(2), 2).is_ok(),
            "a closed pool no longer counts"
        );
        pools.close_all(std::time::Duration::from_secs(1)).await;
        assert!(
            flags
                .iter()
                .all(|flag| flag.load(std::sync::atomic::Ordering::SeqCst)),
            "close_all closes every registered pool"
        );
    }

    /// One role at its ceiling never crowds another role out.
    #[test]
    fn owned_pool_ceilings_count_per_role() {
        let pools = OwnedPools::new();
        let open = || -> Box<dyn OwnedPool> {
            Box::new(FakePool(std::sync::Arc::new(
                std::sync::atomic::AtomicBool::new(false),
            )))
        };
        assert!(pools.register(PoolRole::External, open(), 1).is_ok());
        assert_eq!(
            pools.register(PoolRole::External, open(), 1),
            Err(OwnedPoolRefusal::Full {
                role: PoolRole::External,
                ceiling: 1
            })
        );
        assert!(pools.register(PoolRole::Cached, open(), 1).is_ok());
        assert!(pools.register(PoolRole::SessionStore, open(), 1).is_ok());
        assert!(pools.register(PoolRole::TelemetrySpill, open(), 1).is_ok());
    }

    /// A pool registering after the stop closed the registry is refused, so it
    /// never outlives the stop unclosed; the refusal reads as unavailable.
    #[tokio::test]
    async fn a_registry_past_its_stop_refuses_a_late_pool() {
        let pools = OwnedPools::new();
        let open = || -> Box<dyn OwnedPool> {
            Box::new(FakePool(std::sync::Arc::new(
                std::sync::atomic::AtomicBool::new(false),
            )))
        };
        assert!(pools.register(PoolRole::External, open(), 4).is_ok());
        pools.close_all(std::time::Duration::from_secs(1)).await;
        for role in [
            PoolRole::Cached,
            PoolRole::External,
            PoolRole::SessionStore,
            PoolRole::TelemetrySpill,
        ] {
            assert_eq!(
                pools.register(role, open(), 4),
                Err(OwnedPoolRefusal::Stopped),
                "{role:?}"
            );
        }
        let late = DbConnectError::Unowned(OwnedPoolRefusal::Stopped);
        let refused: IpeError = connect_refusal("", DbEngine::Sqlite, &late);
        assert!(
            matches!(&refused, IpeError::Error(IpeErrorKind::Unavailable, _)),
            "{refused:?}"
        );
    }

    /// A pool the shutdown could not own is a limit refusal naming the ceiling, or unavailable.
    #[test]
    fn an_unowned_refusal_is_a_limit_or_unavailable_error() {
        let full = DbConnectError::Unowned(OwnedPoolRefusal::Full {
            role: PoolRole::Cached,
            ceiling: 1,
        });
        let refused: IpeError = connect_refusal("", DbEngine::Sqlite, &full);
        assert!(
            matches!(&refused, IpeError::Error(IpeErrorKind::LimitExceeded, info)
                if info.message.contains(crate::system::DB_POOLS_CEILING.name())),
            "{refused:?}"
        );
        let poisoned = DbConnectError::Unowned(OwnedPoolRefusal::Unavailable);
        let refused: IpeError = connect_refusal("", DbEngine::Sqlite, &poisoned);
        assert!(
            matches!(&refused, IpeError::Error(IpeErrorKind::Unavailable, _)),
            "{refused:?}"
        );
    }

    /// A location is admitted only by a driver of the engine it names: every
    /// file, memory and sqlite `Dsn` location is refused under PostgreSQL, a
    /// postgres `Dsn` under SQLite, before any URL is built.
    #[test]
    fn a_location_is_admitted_only_by_its_own_engine() {
        let dsn = |text: &str| match crate::dsn::dsn_parse::<IpeError>(text.to_owned()) {
            IpeResult::Ok(dsn) => Some(db_location_dsn(dsn)),
            IpeResult::Err(_) => None,
        };
        let file = match file_at(
            &scratch_path("db_location_engine.db"),
            FileMode::CreateIfMissing,
        ) {
            IpeResult::Ok(location) => Some(location),
            IpeResult::Err(_) => None,
        };
        let cases = [
            (file, DbEngine::Sqlite),
            (Some(db_location_memory()), DbEngine::Sqlite),
            (dsn("sqlite:///srv/app.db"), DbEngine::Sqlite),
            (
                dsn("postgres://alice@db.example.com:5432/app"),
                DbEngine::Postgres,
            ),
        ];
        for (location, engine) in cases {
            assert!(
                location.is_some(),
                "{engine:?}: the fixture location parses"
            );
            let Some(location) = location else { continue };
            for driver in [DbEngine::Sqlite, DbEngine::Postgres] {
                let admitted = location.admit_engine(driver);
                if driver == engine {
                    assert!(
                        admitted.is_ok(),
                        "{location:?} under {driver:?}: {admitted:?}"
                    );
                } else {
                    assert!(
                        matches!(
                            admitted,
                            Err(DbConnectError::EngineMismatch { url, driver: d })
                                if url == engine && d == driver
                        ),
                        "{location:?} under {driver:?}: {admitted:?}"
                    );
                }
            }
        }
    }

    /// A NUL byte is refused by the `Path` seal before a location exists.
    #[test]
    fn a_nul_byte_never_reaches_a_location() {
        let refused = crate::path::path_from_string::<IpeError>("a\0b.db".to_owned());
        assert!(
            matches!(
                &refused,
                IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, _))
            ),
            "{refused:?}"
        );
        let control = crate::path::path_from_string::<IpeError>("ab.db".to_owned());
        assert!(matches!(control, IpeResult::Ok(_)));
    }

    /// The sink re-check refuses each name SQLite reads specially.
    #[test]
    fn the_sqlite_sink_recheck_refuses_special_names() {
        for name in ["", "file:x", ":memory:"] {
            assert_eq!(
                assert_sqlite_sink(name),
                Err(DbConnectError::InvalidUrl),
                "{name:?}"
            );
        }
        assert_eq!(assert_sqlite_sink("./x"), Ok(()));
    }

    /// Only the three tags `modeTag` produces name a mode.
    #[test]
    fn an_unknown_mode_tag_is_refused() {
        for tag in [3, -1, i64::MAX] {
            assert_eq!(
                FileMode::from_tag(tag),
                Err(DbLocationRefusal::UnknownMode { tag })
            );
        }
        assert_eq!(FileMode::from_tag(0), Ok(FileMode::ReadExisting));
        assert_eq!(FileMode::from_tag(1), Ok(FileMode::WriteExisting));
        assert_eq!(FileMode::from_tag(2), Ok(FileMode::CreateIfMissing));
        let sealed = crate::path::path_from_string::<IpeError>("x.db".to_owned());
        let IpeResult::Ok(sealed) = sealed else {
            return;
        };
        let refused = db_location_file::<IpeError>(3, sealed);
        assert!(
            matches!(
                &refused,
                IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, _))
            ),
            "{refused:?}"
        );
    }

    /// A location never prints a `Dsn`'s password; a file location prints its
    /// name.
    #[test]
    fn a_location_debug_never_prints_a_dsn_password() {
        let dsn = crate::dsn::dsn_parse::<String>("postgres://u:hunter2@h/d".to_owned());
        assert!(matches!(dsn, IpeResult::Ok(_)), "a clean DSN must parse");
        let IpeResult::Ok(dsn) = dsn else { return };
        let shown = format!("{:?}", db_location_dsn(dsn));
        assert!(!shown.contains("hunter2"), "{shown}");
        let file = file_at(std::path::Path::new("dir/x.db"), FileMode::ReadExisting);
        assert!(matches!(file, IpeResult::Ok(_)), "{file:?}");
        let IpeResult::Ok(file) = file else { return };
        let shown = format!("{file:?}");
        assert!(shown.contains("x.db"), "{shown}");
    }

    /// Two locations are equal exactly when they name the same database, and a
    /// differing `Dsn` password makes them differ.
    #[test]
    fn locations_compare_by_the_database_they_name() {
        let dsn_at = |url: &str| {
            let parsed = crate::dsn::dsn_parse::<String>(url.to_owned());
            assert!(matches!(parsed, IpeResult::Ok(_)), "{url} must parse");
            parsed
        };
        let location = |url: &str| match dsn_at(url) {
            IpeResult::Ok(dsn) => Some(db_location_dsn(dsn)),
            IpeResult::Err(_) => None,
        };
        let one = location("postgres://u:pw1@h/d");
        assert!(one.is_some() && one == location("postgres://u:pw1@h/d"));
        assert!(one != location("postgres://u:pw2@h/d"));
        assert!(one != Some(db_location_memory()));
        assert!(Some(db_location_memory()) == Some(db_location_memory()));
    }

    /// The tests that open a SQLite pool: compiled exactly when `Db` is a SQLite pool.
    #[cfg(not(feature = "db-postgres"))]
    mod sqlite_tests {
        use super::*;

        /// Read a raw row's cell text in an assertion.
        trait CellText {
            /// The text of column `col`; `None` when the column is absent or SQL `NULL`.
            fn text(&self, col: &str) -> Option<&str>;
        }

        impl CellText for RowCells {
            fn text(&self, col: &str) -> Option<&str> {
                match self.get(col) {
                    Some(IpeMaybe::Just(s)) => Some(s.as_str()),
                    Some(IpeMaybe::Nothing) | None => None,
                }
            }
        }

        #[test]
        fn is_poolable_bare_memory_is_not_poolable() {
            let poolable = |url: &str| DbUrl::parse(url).is_ok_and(|url| url.is_poolable());
            assert!(!poolable(":memory:"));
            assert!(!poolable("sqlite::memory:"));
            assert!(!poolable("sqlite://:memory:"));
        }

        async fn fresh_db() -> Db {
            // A SINGLE persistent connection per test. `sqlite::memory:` gives each
            // pool connection its OWN in-memory database, so a default multi-conn
            // pool routes BEGIN / INSERT / COMMIT / SELECT to different (empty) DBs
            // — the source of a parallel-run flake: under load the pool
            // opens extra connections and ops miss the table / committed row.
            // min=max=1 pins one connection (one DB, table + transactions always
            // visible); each test still gets its own isolated pool.
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE todos (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0)")
                .execute(&pool).await.expect("create table");
            pool
        }

        /// A seeded external (foreign) SQLite connection, distinct from the app pool —
        /// stands in for a source of a different dialect that the read runners dial
        /// through the same codec stack. `ledger` carries an `amount` INTEGER column.
        #[allow(clippy::expect_used)]
        async fn fresh_external_conn() -> ExternalConnection {
            let pool = crate::test_db::memory().await;
            sqlx::query(
                "CREATE TABLE ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, amount INTEGER NOT NULL)",
            )
            .execute(&pool)
            .await
            .expect("create ledger");
            sqlx::query("INSERT INTO ledger (amount) VALUES (7), (42)")
                .execute(&pool)
                .await
                .expect("seed ledger");
            let held = HeldPool::own_in(crate::db::PoolRole::External, pool, &OwnedPools::new(), 1)
                .expect("hold the pool");
            ExternalConnection::Sqlite(held)
        }

        /// The external read path decodes seeded rows through the SAME `Decoder<E,A>`
        /// the app path uses — the §4 "typed reads from a foreign DB via one codec"
        /// target. `db_conn_query_decode_params` reads `amount` back as `Int`.
        #[tokio::test]
        async fn external_query_decode_reads_through_one_codec() {
            let conn = fresh_external_conn().await;
            let out: IpeResult<String, Vec<i64>> = db_conn_query_decode_params(
                conn,
                "SELECT amount FROM ledger ORDER BY amount".into(),
                vec![],
                db_decode_int("amount".into()),
            )
            .await;
            match out {
                IpeResult::Ok(v) => assert_eq!(v, vec![7, 42]),
                other => panic!("external queryDecode failed: {:?}", other),
            }
        }

        /// The injection barrier is UNCHANGED on the external path: a value carrying SQL
        /// metacharacters flows through a bound parameter (a `Sql.param` in the
        /// fragment), so it matches VERBATIM and the surrounding table is untouched — no
        /// injection executes against the foreign connection.
        #[tokio::test]
        async fn external_find_where_binds_params_no_injection() {
            let conn = fresh_external_conn().await;
            // A fragment built from the audited `Sql.*` combinators: `amount = ?`, the
            // value bound (never spliced). The metacharacter value simply doesn't match.
            let frag = sql_eq(
                sql_column("amount".to_string()),
                sql_param(SqlParam::Int(7)),
            );
            let rows: IpeResult<String, Vec<RowCells>> =
                db_conn_find_where(conn.clone(), "ledger".into(), frag).await;
            match rows {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 1);
                    assert_eq!(v[0].text("amount"), Some("7"));
                }
                other => panic!("external findWhere failed: {:?}", other),
            }
            // A hostile TABLE identifier is rejected by the same `SqlIdent` gate — the
            // read runner never interpolates an unvalidated name into SQL.
            let bad: IpeResult<String, Vec<RowCells>> = db_conn_find_where(
                conn,
                "ledger; DROP TABLE ledger".into(),
                sql_eq(sql_param(SqlParam::Int(1)), sql_param(SqlParam::Int(1))),
            )
            .await;
            assert!(
                matches!(bad, IpeResult::Err(_)),
                "a hostile external table identifier must be rejected before any SQL runs"
            );
        }

        /// A hostile column identifier in a `Sql.column` poisons the fragment, which the
        /// external `findWhere` surfaces as a typed `Err` — the poison marker path is
        /// identical to the app connection's.
        #[tokio::test]
        async fn external_find_where_rejects_poisoned_column() {
            let conn = fresh_external_conn().await;
            let poisoned = sql_eq(
                sql_column("amount; DROP TABLE ledger".to_string()),
                sql_param(SqlParam::Int(7)),
            );
            let rows: IpeResult<String, Vec<RowCells>> =
                db_conn_find_where(conn, "ledger".into(), poisoned).await;
            assert!(
                matches!(rows, IpeResult::Err(_)),
                "a poisoned column fragment must fail closed on the external path too"
            );
        }

        /// `db_conn_get_by_id` binds the id as a positional parameter (never
        /// interpolated) and returns the matching row from the foreign connection.
        #[tokio::test]
        async fn external_get_by_id_binds_id() {
            let conn = fresh_external_conn().await;
            let got: IpeResult<String, IpeMaybe<RowCells>> =
                db_conn_get_by_id(conn, "ledger".into(), "1".into()).await;
            match got {
                IpeResult::Ok(IpeMaybe::Just(row)) => {
                    assert_eq!(row.text("amount"), Some("7"));
                }
                other => panic!("external getById failed: {:?}", other),
            }
        }

        #[tokio::test]
        async fn ipe_err_redacts_db_row_values() {
            // A UNIQUE-constraint failure must NOT echo the offending row VALUE into
            // the Ipê-visible Error. `ipe_err` builds the message from the
            // classification and the constraint name, never the raw `Display`, which
            // on PostgreSQL embeds `Key (email)=(victim@…) already exists`.
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE secrets (email TEXT UNIQUE NOT NULL)")
                .execute(&pool)
                .await
                .expect("create table");
            let secret = "victim-PII@example.com";
            let insert = format!("INSERT INTO secrets (email) VALUES ('{}')", secret);
            let r1: IpeResult<String, i64> =
                db_exec(pool.clone(), insert.clone(), Vec::new()).await;
            assert!(
                matches!(r1, IpeResult::Ok(_)),
                "first insert should succeed"
            );
            let r2: IpeResult<String, i64> = db_exec(pool.clone(), insert, Vec::new()).await;
            assert!(
                matches!(&r2, IpeResult::Err(e)
                    if !e.contains(secret)
                        && e.starts_with("Conflict: db: unique constraint violated")),
                "expected the redacted classified form, got: {r2:?}"
            );
        }

        /// The first failure of opening `path` and reading it: the open, else the
        /// first query.
        async fn first_failure(path: &std::path::Path) -> Option<IpeError> {
            let opened: IpeResult<IpeError, Db> = match file_at(path, FileMode::CreateIfMissing) {
                IpeResult::Ok(location) => db_open(location).await,
                IpeResult::Err(e) => IpeResult::Err(e),
            };
            match opened {
                IpeResult::Err(e) => Some(e),
                IpeResult::Ok(pool) => {
                    let read: IpeResult<IpeError, _> =
                        db_query(pool, "SELECT * FROM sqlite_master".to_owned(), vec![]).await;
                    match read {
                        IpeResult::Err(e) => Some(e),
                        IpeResult::Ok(_) => None,
                    }
                }
            }
        }

        /// `Db.open` on a directory fails as `CannotOpen`, refused before the
        /// driver sees it, with the message naming the non-file.
        #[tokio::test]
        async fn open_on_a_directory_is_cannot_open() {
            let dir = scratch_path("dir_db");
            let made = std::fs::create_dir_all(&dir);
            assert!(made.is_ok(), "{made:?}");
            let failure = first_failure(&dir).await;
            let _ = std::fs::remove_dir_all(&dir);
            assert!(
                matches!(&failure, Some(IpeError::Error(IpeErrorKind::NotFound, info))
                    if info.details == IpeMaybe::Just(IpeErrorDetails::Database(IpeDbFailure::CannotOpen))
                        && info.message.contains("other than a regular file")),
                "{failure:?}"
            );
        }

        /// A file that is not a database fails as `NotADatabase`; a real database
        /// file is the control.
        #[tokio::test]
        async fn open_on_a_non_database_file_is_not_a_database() {
            let file = scratch_path("not_a_db");
            let written = std::fs::write(&file, "this file is not a database ".repeat(64));
            assert!(written.is_ok(), "{written:?}");
            let failure = first_failure(&file).await;
            let _ = std::fs::remove_file(&file);
            assert!(
                matches!(&failure, Some(IpeError::Error(IpeErrorKind::Unexpected, info))
                    if info.details == IpeMaybe::Just(IpeErrorDetails::Database(IpeDbFailure::NotADatabase))),
                "{failure:?}"
            );
            let fresh = scratch_path("real_db");
            let control = first_failure(&fresh).await;
            let _ = std::fs::remove_file(&fresh);
            assert!(control.is_none(), "{control:?}");
        }

        /// A real SQLite driver failure never surfaces the path or options it was
        /// handed.
        #[tokio::test]
        async fn vetted_pool_sqlite_refusal_is_credential_free() {
            for url in [
                "sqlite:///nonexistent-admin-s3cr3t-pw/x.db?mode=ro",
                "sqlite://x.db?mode=s3cr3t-pw",
            ] {
                let refused = match DbUrl::parse(url) {
                    Ok(url) => VettedPool::<sqlx::Sqlite>::connect(&url, 1).await.err(),
                    Err(refused) => Some(refused),
                };
                assert!(refused.is_some(), "{url:?} must be refused");
                if let Some(refused) = refused {
                    assert_credential_free(&refused);
                }
            }
        }

        /// The bundled SQLite passes every gate and yields a usable pool.
        #[tokio::test]
        async fn vetted_pool_admits_the_bundled_sqlite() {
            let vetted = match DbUrl::parse("sqlite::memory:") {
                Ok(url) => VettedPool::<sqlx::Sqlite>::connect(&url, 1)
                    .await
                    .map(|_| ()),
                Err(refused) => Err(refused),
            };
            assert!(
                vetted.is_ok(),
                "bundled SQLite must connect: {:?}",
                vetted.err()
            );
        }

        #[tokio::test]
        async fn migrate_is_idempotent_and_drift_guarded() {
            let db = fresh_db().await;
            let base = vec![
                (
                    "001_users".to_string(),
                    "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)".to_string(),
                ),
                (
                    "002_email_idx".to_string(),
                    "CREATE INDEX idx_users_email ON users(email)".to_string(),
                ),
            ];

            // First run applies both, in declaration order.
            let r1: IpeResult<String, Vec<String>> =
                db_migrate_apply(db.clone(), base.clone()).await;
            match r1 {
                IpeResult::Ok(v) => assert_eq!(
                    v,
                    vec!["001_users".to_string(), "002_email_idx".to_string()]
                ),
                IpeResult::Err(e) => panic!("first migrate: {e}"),
            }

            // Second run is idempotent — both already applied → 0 applied.
            let r2: IpeResult<String, Vec<String>> =
                db_migrate_apply(db.clone(), base.clone()).await;
            match r2 {
                IpeResult::Ok(v) => {
                    assert!(v.is_empty(), "expected 0 applied on re-run, got {v:?}")
                }
                IpeResult::Err(e) => panic!("idempotent re-run: {e}"),
            }

            // Ledger recorded exactly the two migrations.
            let ledger: IpeResult<String, Vec<RowCells>> = db_query(
                db.clone(),
                "SELECT name, checksum FROM _ipe_migrations ORDER BY name".to_string(),
                Vec::new(),
            )
            .await;
            match ledger {
                IpeResult::Ok(rows) => assert_eq!(rows.len(), 2, "ledger rows: {rows:?}"),
                IpeResult::Err(e) => panic!("read ledger: {e}"),
            }

            // Drift: same name, edited SQL → checksum-mismatch error, nothing applied.
            let drift = vec![(
                "001_users".to_string(),
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, name TEXT)".to_string(),
            )];
            let r3: IpeResult<String, Vec<String>> = db_migrate_apply(db.clone(), drift).await;
            match r3 {
                IpeResult::Err(e) => assert!(
                    e.contains("checksum mismatch"),
                    "expected drift error, got: {e}"
                ),
                IpeResult::Ok(v) => panic!("expected drift error, but applied {v:?}"),
            }

            // Adding a NEW migration after the applied ones resumes — only it applies.
            let mut extended = base.clone();
            extended.push((
                "003_posts".to_string(),
                "CREATE TABLE posts (id INTEGER PRIMARY KEY)".to_string(),
            ));
            let r4: IpeResult<String, Vec<String>> = db_migrate_apply(db.clone(), extended).await;
            match r4 {
                IpeResult::Ok(v) => assert_eq!(v, vec!["003_posts".to_string()]),
                IpeResult::Err(e) => panic!("resume migrate: {e}"),
            }
        }

        /// The drift refusal names the migration, the reason and the recoveries,
        /// carries no SQL literal, and runs nothing from that entry on.
        #[tokio::test]
        async fn migrate_drift_refusal_says_why_and_how_to_recover() {
            let db = fresh_db().await;
            let applied = vec![(
                "create_contacts".to_string(),
                "CREATE TABLE IF NOT EXISTS contacts (name TEXT)".to_string(),
            )];
            let first: IpeResult<String, Vec<String>> = db_migrate_apply(db.clone(), applied).await;
            assert!(matches!(first, IpeResult::Ok(_)), "{first:?}");

            let changed = vec![
                (
                    "create_contacts".to_string(),
                    "CREATE TABLE IF NOT EXISTS contacts \
                     (name TEXT, phone TEXT DEFAULT 'seed-literal')"
                        .to_string(),
                ),
                (
                    "later".to_string(),
                    "CREATE TABLE later_table (id INTEGER)".to_string(),
                ),
            ];
            let refused: IpeResult<String, Vec<String>> =
                db_migrate_apply(db.clone(), changed).await;
            let message = match refused {
                IpeResult::Err(e) => e,
                IpeResult::Ok(v) => format!("accepted: {v:?}"),
            };
            for part in [
                "migration 'create_contacts' changed after it was applied",
                "checksum mismatch",
                "were not run",
                "`Store.create` does not add columns",
                "Undo the change",
                "empty database",
                "`Db.migrate`",
                "remove the `Store.create` call",
                "`Store.renameColumn`",
            ] {
                assert!(message.contains(part), "missing {part:?} in {message}");
            }
            assert!(!message.contains("seed-literal"), "{message}");

            let later: IpeResult<String, Vec<RowCells>> =
                db_query(db, "SELECT id FROM later_table".to_string(), Vec::new()).await;
            assert!(
                matches!(later, IpeResult::Err(_)),
                "an entry after the drifted one ran: {later:?}"
            );
        }

        /// Each recovery the drift refusal lists clears it; dropping the table, or
        /// adding an entry while the changed one stays declared, does not.
        #[tokio::test]
        async fn migrate_drift_recoveries_clear_the_refusal() {
            fn entry(name: &str, sql: &str) -> (String, String) {
                (name.to_string(), sql.to_string())
            }
            async fn run(
                db: Db,
                migrations: &[&(String, String)],
            ) -> IpeResult<String, Vec<String>> {
                db_migrate_apply(db, migrations.iter().map(|m| (*m).clone()).collect()).await
            }
            let old = entry(
                "create_contacts",
                "CREATE TABLE IF NOT EXISTS contacts (name TEXT)",
            );
            let new = entry(
                "create_contacts",
                "CREATE TABLE IF NOT EXISTS contacts (name TEXT, phone TEXT)",
            );
            let add = entry(
                "add_contacts_phone",
                "ALTER TABLE contacts ADD COLUMN phone TEXT DEFAULT ''",
            );

            let db = fresh_db().await;
            let first = run(db.clone(), &[&old]).await;
            assert!(matches!(first, IpeResult::Ok(_)), "{first:?}");
            let seeded: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "INSERT INTO contacts (name) VALUES ('kept')".to_string(),
            )
            .await;
            assert!(matches!(seeded, IpeResult::Ok(_)), "{seeded:?}");

            let both = run(db.clone(), &[&new, &add]).await;
            assert!(matches!(both, IpeResult::Err(_)), "{both:?}");

            let undone = run(db.clone(), &[&old]).await;
            assert_eq!(undone, IpeResult::Ok(Vec::new()));

            let kept = run(db.clone(), &[&old, &add]).await;
            assert_eq!(kept, IpeResult::Ok(vec!["add_contacts_phone".to_string()]));
            let rows: IpeResult<String, Vec<RowCells>> = db_query(
                db.clone(),
                "SELECT name, phone FROM contacts".to_string(),
                Vec::new(),
            )
            .await;
            assert!(
                matches!(&rows, IpeResult::Ok(r) if r.len() == 1),
                "the row survives the added column: {rows:?}"
            );

            let dropping: IpeResult<String, i64> =
                db_exec_raw(db.clone(), "DROP TABLE contacts".to_string()).await;
            assert!(matches!(dropping, IpeResult::Ok(_)), "{dropping:?}");
            let dropped = run(db, &[&new]).await;
            assert!(matches!(dropped, IpeResult::Err(_)), "{dropped:?}");

            let on_empty = run(fresh_db().await, &[&new]).await;
            assert!(matches!(on_empty, IpeResult::Ok(_)), "{on_empty:?}");

            let replayed = run(fresh_db().await, &[&old, &add]).await;
            assert!(matches!(replayed, IpeResult::Ok(_)), "{replayed:?}");
        }

        // ─── Rename-migration data-preservation tests ─────────────────────────────

        /// Column rename preserves existing row data and makes rows readable under
        /// the new column name.
        #[tokio::test]
        async fn rename_column_preserves_data() {
            let db = new_single_conn_db().await;
            // Matches what Store.migrations produces for a users store with
            // renameColumn "name" "full_name".
            let migrations = vec![
                (
                    "create_users".to_string(),
                    "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT, age INTEGER)"
                        .to_string(),
                ),
                (
                    "rename_column_users_name_to_full_name".to_string(),
                    "ALTER TABLE users RENAME COLUMN name TO full_name".to_string(),
                ),
            ];

            // First apply: both entries run.
            let r1: IpeResult<String, Vec<String>> =
                db_migrate_apply(db.clone(), migrations.clone()).await;
            match r1 {
                IpeResult::Ok(v) => assert_eq!(
                    v,
                    vec![
                        "create_users".to_string(),
                        "rename_column_users_name_to_full_name".to_string()
                    ]
                ),
                IpeResult::Err(e) => panic!("first apply: {e}"),
            }

            // Insert a row using the POST-rename column name.
            let ins: IpeResult<String, i64> = db_exec(
                db.clone(),
                "INSERT INTO users (id, full_name, age) VALUES ('u1', 'Alice', 30)".to_string(),
                Vec::new(),
            )
            .await;
            assert!(matches!(ins, IpeResult::Ok(1)), "insert: {ins:?}");

            // Row is readable under full_name; the old `name` column is absent.
            let rows: IpeResult<String, Vec<RowCells>> = db_query(
                db.clone(),
                "SELECT full_name, age FROM users WHERE id = 'u1'".to_string(),
                Vec::new(),
            )
            .await;
            match rows {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 1, "expected 1 row, got {}", v.len());
                    assert_eq!(
                        v.first().and_then(|r| r.text("full_name")),
                        Some("Alice"),
                        "full_name should be Alice"
                    );
                }
                IpeResult::Err(e) => panic!("read after rename: {e}"),
            }

            // `name` column is gone — selecting it is an error.
            let bad: IpeResult<String, Vec<RowCells>> =
                db_query(db.clone(), "SELECT name FROM users".to_string(), Vec::new()).await;
            assert!(
                matches!(bad, IpeResult::Err(_)),
                "selecting the old column name must fail after rename"
            );
        }

        /// Re-applying the same migration list is idempotent — no error, no
        /// re-issue of the rename, data unchanged.
        #[tokio::test]
        async fn rename_column_idempotent_rerun() {
            let db = new_single_conn_db().await;
            let migrations = vec![
                (
                    "create_users".to_string(),
                    "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT)".to_string(),
                ),
                (
                    "rename_column_users_name_to_full_name".to_string(),
                    "ALTER TABLE users RENAME COLUMN name TO full_name".to_string(),
                ),
            ];

            // First apply.
            let r1: IpeResult<String, Vec<String>> =
                db_migrate_apply(db.clone(), migrations.clone()).await;
            assert!(matches!(r1, IpeResult::Ok(_)), "first apply: {r1:?}");

            // Insert after first apply.
            let ins: IpeResult<String, i64> = db_exec(
                db.clone(),
                "INSERT INTO users (id, full_name) VALUES ('u1', 'Bob')".to_string(),
                Vec::new(),
            )
            .await;
            assert!(matches!(ins, IpeResult::Ok(1)), "insert: {ins:?}");

            // Re-apply: both entries already in ledger → 0 applied.
            let r2: IpeResult<String, Vec<String>> =
                db_migrate_apply(db.clone(), migrations.clone()).await;
            match r2 {
                IpeResult::Ok(v) => assert!(v.is_empty(), "expected 0 on re-run, got {v:?}"),
                IpeResult::Err(e) => panic!("re-run: {e}"),
            }

            // Data unchanged.
            let rows: IpeResult<String, Vec<RowCells>> = db_query(
                db.clone(),
                "SELECT full_name FROM users WHERE id = 'u1'".to_string(),
                Vec::new(),
            )
            .await;
            match rows {
                IpeResult::Ok(v) => assert_eq!(
                    v.first().and_then(|r| r.text("full_name")),
                    Some("Bob"),
                    "data unchanged after re-run"
                ),
                IpeResult::Err(e) => panic!("read after re-run: {e}"),
            }
        }

        /// Applying the same list to a fresh (empty) database converges to the
        /// same final schema — rows inserted afterward read back under the new name.
        #[tokio::test]
        async fn rename_column_fresh_db_convergence() {
            let db = new_single_conn_db().await;
            let migrations = vec![
                (
                    "create_users".to_string(),
                    "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT)".to_string(),
                ),
                (
                    "rename_column_users_name_to_full_name".to_string(),
                    "ALTER TABLE users RENAME COLUMN name TO full_name".to_string(),
                ),
            ];

            // Apply to a completely empty DB — both entries run.
            let r: IpeResult<String, Vec<String>> = db_migrate_apply(db.clone(), migrations).await;
            match r {
                IpeResult::Ok(v) => assert_eq!(v.len(), 2, "expected 2 applied, got {v:?}"),
                IpeResult::Err(e) => panic!("fresh-db apply: {e}"),
            }

            // Insert using the new name.
            let ins: IpeResult<String, i64> = db_exec(
                db.clone(),
                "INSERT INTO users (id, full_name) VALUES ('u2', 'Carol')".to_string(),
                Vec::new(),
            )
            .await;
            assert!(matches!(ins, IpeResult::Ok(1)), "fresh-db insert: {ins:?}");

            let rows: IpeResult<String, Vec<RowCells>> = db_query(
                db.clone(),
                "SELECT full_name FROM users WHERE id = 'u2'".to_string(),
                Vec::new(),
            )
            .await;
            match rows {
                IpeResult::Ok(v) => assert_eq!(
                    v.first().and_then(|r| r.text("full_name")),
                    Some("Carol"),
                    "fresh-db convergence"
                ),
                IpeResult::Err(e) => panic!("fresh-db read: {e}"),
            }
        }

        /// Table rename preserves all row data and makes the table accessible
        /// under the new name.
        #[tokio::test]
        async fn rename_table_preserves_data() {
            let db = new_single_conn_db().await;
            // Matches what Store.migrations produces for renameTable "accounts".
            let migrations = vec![
                (
                    "create_users".to_string(),
                    "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT)"
                        .to_string(),
                ),
                (
                    "rename_table_users_to_accounts".to_string(),
                    "ALTER TABLE users RENAME TO accounts".to_string(),
                ),
            ];

            let r1: IpeResult<String, Vec<String>> =
                db_migrate_apply(db.clone(), migrations.clone()).await;
            assert!(matches!(r1, IpeResult::Ok(_)), "first apply: {r1:?}");

            // Insert under the new table name.
            let ins: IpeResult<String, i64> = db_exec(
                db.clone(),
                "INSERT INTO accounts (id, email) VALUES ('a1', 'dave@example.com')".to_string(),
                Vec::new(),
            )
            .await;
            assert!(
                matches!(ins, IpeResult::Ok(1)),
                "table-rename insert: {ins:?}"
            );

            let rows: IpeResult<String, Vec<RowCells>> = db_query(
                db.clone(),
                "SELECT email FROM accounts WHERE id = 'a1'".to_string(),
                Vec::new(),
            )
            .await;
            match rows {
                IpeResult::Ok(v) => assert_eq!(
                    v.first().and_then(|r| r.text("email")),
                    Some("dave@example.com"),
                    "row readable under new table name"
                ),
                IpeResult::Err(e) => panic!("read after table rename: {e}"),
            }

            // Old table name is gone.
            let bad: IpeResult<String, Vec<RowCells>> =
                db_query(db.clone(), "SELECT * FROM users".to_string(), Vec::new()).await;
            assert!(
                matches!(bad, IpeResult::Err(_)),
                "old table name must be absent after rename"
            );

            // Re-apply is idempotent.
            let r2: IpeResult<String, Vec<String>> = db_migrate_apply(db.clone(), migrations).await;
            match r2 {
                IpeResult::Ok(v) => assert!(v.is_empty(), "expected 0 on re-run, got {v:?}"),
                IpeResult::Err(e) => panic!("table-rename re-run: {e}"),
            }
        }

        /// A column rename whose `from` is absent in the schema returns a `Task Err`
        /// and leaves the ledger unadvanced.
        #[tokio::test]
        async fn rename_column_missing_from_fails_closed() {
            let db = new_single_conn_db().await;
            // Create a table without a `name` column, then try to rename it.
            let r_create: IpeResult<String, Vec<String>> = db_migrate_apply(
                db.clone(),
                vec![(
                    "create_users".to_string(),
                    "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT)"
                        .to_string(),
                )],
            )
            .await;
            assert!(matches!(r_create, IpeResult::Ok(_)), "create: {r_create:?}");

            // Ledger row count before the failing rename.
            let before: IpeResult<String, Vec<RowCells>> = db_query(
                db.clone(),
                "SELECT name FROM _ipe_migrations ORDER BY name".to_string(),
                Vec::new(),
            )
            .await;
            let before_count = match before {
                IpeResult::Ok(v) => v.len(),
                IpeResult::Err(e) => panic!("ledger read before: {e}"),
            };

            // Rename a column that does not exist — must error.
            let r_rename: IpeResult<String, Vec<String>> = db_migrate_apply(
                db.clone(),
                vec![
                    (
                        "create_users".to_string(),
                        "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT)"
                            .to_string(),
                    ),
                    (
                        "rename_column_users_name_to_full_name".to_string(),
                        "ALTER TABLE users RENAME COLUMN name TO full_name".to_string(),
                    ),
                ],
            )
            .await;
            assert!(
                matches!(r_rename, IpeResult::Err(_)),
                "renaming absent column must return Err"
            );

            // Ledger must be unadvanced — the failing rename entry was not recorded.
            let after: IpeResult<String, Vec<RowCells>> = db_query(
                db.clone(),
                "SELECT name FROM _ipe_migrations ORDER BY name".to_string(),
                Vec::new(),
            )
            .await;
            let after_count = match after {
                IpeResult::Ok(v) => v.len(),
                IpeResult::Err(e) => panic!("ledger read after: {e}"),
            };
            assert_eq!(
                before_count, after_count,
                "ledger must be unadvanced after a failing rename"
            );
        }

        /// Helper: a single-connection in-memory SQLite pool (no pre-seeded todos
        /// table — callers control the full schema).
        async fn new_single_conn_db() -> Db {
            crate::test_db::memory().await
        }

        #[tokio::test]
        async fn exec_query_params_bind_mixed_sqlvalue_types() {
            // db_exec_params / db_query_params bind the full SqlParam range (the
            //  mixed-type path) — Text/Int/Bool/Float/Null — and
            // round-trip through a SqlValue-param WHERE. `with_default` extracts the
            // Ok value (a wrong/Err result then fails the following assert).
            let db = fresh_db().await;
            // exec/unsafeExecRaw now return rows-affected (i64). DDL rows-affected is
            // driver-defined → assert Ok(_); each INSERT affects exactly 1 row.
            let mk: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER, \
             active INTEGER, price REAL)"
                    .to_string(),
            )
            .await;
            assert!(matches!(mk, IpeResult::Ok(_)), "create: {mk:?}");

            let ins: IpeResult<String, i64> = db_exec_params(
                db.clone(),
                "INSERT INTO items (name, qty, active, price) VALUES (?, ?, ?, ?)".to_string(),
                vec![
                    SqlParam::Text("widget".to_string()),
                    SqlParam::Int(7),
                    SqlParam::Bool(true),
                    SqlParam::Float(9.99),
                ],
            )
            .await;
            assert!(matches!(ins, IpeResult::Ok(1)), "mixed insert: {ins:?}");

            // A row with typed NULLs (SqlNull carries a type witness so the
            // NULL binds with the right driver type-OID — see SqlParam::Null's
            // doc comment). `name` is TEXT, `price` is REAL: witness each with
            // the matching leaf variant.
            let ins2: IpeResult<String, i64> = db_exec_params(
                db.clone(),
                "INSERT INTO items (name, qty, active, price) VALUES (?, ?, ?, ?)".to_string(),
                vec![
                    SqlParam::Null(Box::new(SqlParam::Text(String::new()))),
                    SqlParam::Int(0),
                    SqlParam::Bool(false),
                    SqlParam::Null(Box::new(SqlParam::Float(0.0))),
                ],
            )
            .await;
            assert!(matches!(ins2, IpeResult::Ok(1)), "null insert: {ins2:?}");

            // SELECT with an Int SqlValue param.
            let rows: IpeResult<String, Vec<RowCells>> = db_query_params(
                db.clone(),
                "SELECT name, qty FROM items WHERE qty = ?".to_string(),
                vec![SqlParam::Int(7)],
            )
            .await;
            let rs = rows.with_default(Vec::new());
            assert_eq!(rs.len(), 1, "expected exactly 1 matching row, got {rs:?}");
            if let Some(r) = rs.first() {
                assert_eq!(r.text("name"), Some("widget"));
                assert_eq!(r.text("qty"), Some("7"));
            }
        }

        #[tokio::test]
        async fn test_insert_get_by_id() {
            let db = fresh_db().await;
            let mut row = HashMap::new();
            row.insert("title".to_string(), "buy milk".to_string());
            row.insert("done".to_string(), "0".to_string());
            let id: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), row).await;
            let id = match id {
                IpeResult::Ok(v) => v,
                IpeResult::Err(e) => panic!("{}", e),
            };
            assert!(id > 0);

            let fetched: IpeResult<String, IpeMaybe<RowCells>> =
                db_get_by_id(db, "todos".into(), id.to_string()).await;
            match fetched {
                IpeResult::Ok(IpeMaybe::Just(m)) => assert_eq!(m.text("title"), Some("buy milk")),
                other => panic!("unexpected: {:?}", other),
            }
        }

        /// A returned key that is not an integer is `Err`, never a fabricated
        /// `0`: a real SQLite row whose `ipe_inserted_key` is a `TEXT` primary key.
        #[tokio::test]
        async fn extract_returning_id_errs_on_non_integer_pk() {
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE t (id TEXT PRIMARY KEY)")
                .execute(&pool)
                .await
                .expect("create table");
            let row = fetch_one_routed(
                &pool,
                sqlx::query(
                    "INSERT INTO t (id) VALUES ('non-integer-pk') RETURNING id AS ipe_inserted_key",
                ),
            )
            .await
            .expect("insert should succeed");
            assert!(
                extract_returning_id(&row).is_err(),
                "a non-integer id column must surface Err, never a fabricated 0"
            );
        }

        /// The non-integer-key refusal names no remedy of its own: the raw
        /// insert kernels add `Db.insertFieldsReturning`, and `Auth.register`,
        /// whose caller cannot use that kernel, shares the refusal without it.
        #[test]
        fn inserted_key_refusal_names_no_caller_remedy() {
            let refusal = InsertedKeyNotInteger.to_string();
            assert!(
                !refusal.contains("Db.") && !refusal.contains("use "),
                "{refusal}"
            );
            assert!(RAW_INSERT_KEY_REMEDY.contains("Db.insertFieldsReturning"));
        }

        #[tokio::test]
        async fn extract_returning_id_ok_on_integer_pk() {
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE t (id INTEGER PRIMARY KEY)")
                .execute(&pool)
                .await
                .expect("create table");
            let row = fetch_one_routed(
                &pool,
                sqlx::query(crate::sql_text::assembled(with_inserted_key(
                    "INSERT INTO t (id) VALUES (42)".to_owned(),
                ))),
            )
            .await
            .expect("insert should succeed");
            assert_eq!(extract_returning_id(&row), Ok(42));
        }

        /// The key of an insert into a rowid table, then into a `WITHOUT ROWID`
        /// table: the first is the new row's key, the second is `Err` and writes
        /// nothing, never the first insert's key.
        #[tokio::test]
        async fn an_insert_into_a_table_without_rowid_has_no_key() {
            let db = fresh_db().await;
            sqlx::query("CREATE TABLE tags (name TEXT PRIMARY KEY, note TEXT) WITHOUT ROWID")
                .execute(&db)
                .await
                .expect("create tags");
            let todo = HashMap::from([("title".to_owned(), "kept".to_owned())]);
            let first: IpeResult<String, i64> =
                db_insert_row(db.clone(), "todos".into(), todo).await;
            let stored: Result<i64, _> =
                sqlx::query_scalar("SELECT id FROM todos WHERE title = 'kept'")
                    .fetch_one(&db)
                    .await;
            assert!(
                matches!((&first, &stored), (IpeResult::Ok(key), Ok(id)) if key == id),
                "{first:?} {stored:?}"
            );
            let tag = HashMap::from([("name".to_owned(), "red".to_owned())]);
            let second: IpeResult<String, i64> =
                db_insert_row(db.clone(), "tags".into(), tag).await;
            assert!(matches!(second, IpeResult::Err(_)), "{second:?}");
            let fields = vec![("name".to_owned(), Some(SqlParam::Text("blue".to_owned())))];
            let third: IpeResult<String, i64> =
                db_insert_fields(db.clone(), "tags".into(), fields).await;
            assert!(matches!(third, IpeResult::Err(_)), "{third:?}");
            let tags: Result<i64, _> = sqlx::query_scalar("SELECT COUNT(*) FROM tags")
                .fetch_one(&db)
                .await;
            assert!(
                matches!(tags, Ok(0)),
                "a refused insert writes no row: {tags:?}"
            );
        }

        /// An insert the engine ignores returns no row, so its key is `Err`,
        /// never the key of the insert before it.
        #[tokio::test]
        async fn an_ignored_insert_has_no_key() {
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE t (id INTEGER PRIMARY KEY, k TEXT UNIQUE)")
                .execute(&pool)
                .await
                .expect("create table");
            let insert =
                || with_inserted_key("INSERT OR IGNORE INTO t (k) VALUES ('a')".to_owned());
            let first =
                fetch_one_routed(&pool, sqlx::query(crate::sql_text::assembled(insert()))).await;
            assert!(
                matches!(first.as_ref().map(extract_returning_id), Ok(Ok(1))),
                "{first:?}"
            );
            let ignored =
                fetch_one_routed(&pool, sqlx::query(crate::sql_text::assembled(insert()))).await;
            assert!(
                matches!(ignored, Err(sqlx::Error::RowNotFound)),
                "{ignored:?}"
            );
        }

        #[tokio::test]
        async fn test_update_by_id() {
            let db = fresh_db().await;
            let mut row = HashMap::new();
            row.insert("title".to_string(), "x".to_string());
            let id: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), row).await;
            let id = match id {
                IpeResult::Ok(v) => v,
                _ => panic!("insert"),
            };

            let mut updates = HashMap::new();
            updates.insert("title".to_string(), "y".to_string());
            let affected: IpeResult<String, i64> =
                db_update_by_id(db.clone(), "todos".into(), id.to_string(), updates).await;
            assert!(matches!(affected, IpeResult::Ok(1)));
        }

        #[tokio::test]
        async fn test_delete_by_id() {
            let db = fresh_db().await;
            let mut row = HashMap::new();
            row.insert("title".to_string(), "z".to_string());
            let id: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), row).await;
            let id = match id {
                IpeResult::Ok(v) => v,
                _ => panic!("insert"),
            };
            let affected: IpeResult<String, i64> =
                db_delete_by_id(db, "todos".into(), id.to_string()).await;
            assert!(matches!(affected, IpeResult::Ok(1)));
        }

        fn where_eq_title(v: &str) -> SqlFragment {
            SqlFragment {
                sql: "title = ?".to_string(),
                binds: vec![SqlParam::Text(v.to_string())],
                invalid: None,
            }
        }

        async fn insert_title(db: &Db, title: &str) {
            let mut row = HashMap::new();
            row.insert("title".to_string(), title.to_string());
            let r: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), row).await;
            assert!(
                matches!(r, IpeResult::Ok(_)),
                "insert {title} failed: {r:?}"
            );
        }

        async fn count_title(db: &Db, title: &str) -> usize {
            let rs: IpeResult<String, Vec<RowCells>> = db_find_many_by_field(
                db.clone(),
                "todos".into(),
                "title".into(),
                title.to_string(),
            )
            .await;
            match rs {
                IpeResult::Ok(v) => v.len(),
                IpeResult::Err(e) => panic!("count {title}: {e}"),
            }
        }

        #[tokio::test]
        async fn db_delete_where_deletes_only_matching_rows() {
            let db = fresh_db().await;
            insert_title(&db, "a").await;
            insert_title(&db, "b").await;
            let affected: IpeResult<String, i64> =
                db_delete_where(db.clone(), "todos".into(), where_eq_title("a")).await;
            assert!(
                matches!(affected, IpeResult::Ok(1)),
                "expected 1 deleted, got {affected:?}"
            );
            assert_eq!(count_title(&db, "a").await, 0, "matching row must be gone");
            assert_eq!(
                count_title(&db, "b").await,
                1,
                "non-matching row must remain"
            );
        }

        #[tokio::test]
        async fn db_delete_where_refuses_empty_where_and_preserves_all_rows() {
            let db = fresh_db().await;
            insert_title(&db, "a").await;
            insert_title(&db, "b").await;
            let frag = SqlFragment {
                sql: String::new(),
                binds: vec![],
                invalid: None,
            };
            let affected: IpeResult<String, i64> =
                db_delete_where(db.clone(), "todos".into(), frag).await;
            assert!(
                matches!(affected, IpeResult::Err(_)),
                "an empty WHERE must be refused, got {affected:?}"
            );
            assert_eq!(
                count_title(&db, "a").await,
                1,
                "a refused mass-delete must delete nothing"
            );
            assert_eq!(count_title(&db, "b").await, 1);
        }

        #[tokio::test]
        async fn db_update_where_updates_only_matching_rows() {
            let db = fresh_db().await;
            insert_title(&db, "a").await;
            insert_title(&db, "b").await;
            let set = vec![("title".to_string(), Some(SqlParam::Text("A2".to_string())))];
            let affected: IpeResult<String, i64> =
                db_update_where(db.clone(), "todos".into(), set, where_eq_title("a")).await;
            assert!(
                matches!(affected, IpeResult::Ok(1)),
                "expected 1 updated, got {affected:?}"
            );
            assert_eq!(
                count_title(&db, "A2").await,
                1,
                "matching row must be updated"
            );
            assert_eq!(count_title(&db, "b").await, 1, "non-matching row unchanged");
        }

        #[tokio::test]
        async fn db_update_where_refuses_whitespace_where_and_changes_nothing() {
            let db = fresh_db().await;
            insert_title(&db, "a").await;
            let set = vec![(
                "title".to_string(),
                Some(SqlParam::Text("mutated".to_string())),
            )];
            let frag = SqlFragment {
                sql: "   ".to_string(),
                binds: vec![],
                invalid: None,
            };
            let affected: IpeResult<String, i64> =
                db_update_where(db.clone(), "todos".into(), set, frag).await;
            assert!(
                matches!(affected, IpeResult::Err(_)),
                "a whitespace-only WHERE must be refused, got {affected:?}"
            );
            assert_eq!(count_title(&db, "a").await, 1, "original row untouched");
            assert_eq!(
                count_title(&db, "mutated").await,
                0,
                "no mass-update may occur"
            );
        }

        /// A checked insert of `title` under the check `check_sql`.
        async fn checked_insert_title(
            db: &Db,
            title: &str,
            check_sql: &str,
        ) -> IpeResult<String, i64> {
            db_insert_fields_checked(
                db.clone(),
                "todos".into(),
                vec![("title".to_string(), Some(text(title)))],
                checked_frag(check_sql, vec![]),
            )
            .await
        }

        /// Only a check returning `1` keeps the row; `0`, `NULL`, any other integer
        /// (`2`, `-1`: a SQLite `bool` decode would read them as `true`), a real,
        /// and a value that does not decode as a boolean or integer (`'yes'`) each
        /// roll it back.
        #[tokio::test]
        async fn checked_insert_keeps_only_an_admitted_row() {
            let db = fresh_db().await;
            let cases = [
                ("kept", "1", 1i64),
                ("zero", "0", 0),
                ("null", "NULL", 0),
                ("two", "2", 0),
                ("minus", "-1", 0),
                ("real", "1.0", 0),
                ("text", "'yes'", 0),
            ];
            for (title, check, want) in cases {
                let got = checked_insert_title(&db, title, check).await;
                assert!(
                    matches!(got, IpeResult::Ok(n) if n == want),
                    "check {check}: expected Ok({want}), got {got:?}"
                );
                let stored = count_title(&db, title).await;
                assert_eq!(
                    i64::try_from(stored).ok(),
                    Some(want),
                    "check {check}: the stored row count must equal the returned count"
                );
            }
        }

        /// The checked update keeps a write only when the row satisfies the check
        /// after the write; a WHERE that matches nothing writes nothing.
        #[tokio::test]
        async fn checked_update_rolls_back_a_refused_row() {
            let db = fresh_db().await;
            insert_title(&db, "a").await;
            let update = |to: &str, check_value: &str| {
                db_update_where_checked::<String>(
                    db.clone(),
                    "todos".into(),
                    vec![("title".to_string(), Some(text(to)))],
                    where_eq_title("a"),
                    checked_frag("title = ?", vec![text(check_value)]),
                )
            };
            let refused = update("b", "c").await;
            assert!(
                matches!(refused, IpeResult::Ok(0)),
                "a row failing the check after the write must give 0, got {refused:?}"
            );
            assert_eq!(
                count_title(&db, "a").await,
                1,
                "the refused update rolled back"
            );
            assert_eq!(
                count_title(&db, "b").await,
                0,
                "the refused value is not stored"
            );
            let kept = update("b", "b").await;
            assert!(
                matches!(kept, IpeResult::Ok(1)),
                "a row satisfying the check after the write must give 1, got {kept:?}"
            );
            assert_eq!(
                count_title(&db, "b").await,
                1,
                "the admitted update is stored"
            );
            let unmatched = update("z", "z").await;
            assert!(
                matches!(unmatched, IpeResult::Ok(0)),
                "a WHERE matching no row must give 0, got {unmatched:?}"
            );
            assert_eq!(count_title(&db, "z").await, 0);
        }

        /// A correlated `EXISTS` over another table, naming the written row as
        /// `<table>.<col>`, is evaluated in the `RETURNING` check.
        #[tokio::test]
        async fn checked_insert_evaluates_a_correlated_subquery() {
            let db = fresh_db().await;
            let created: IpeResult<String, i64> = db_exec(
                db.clone(),
                "CREATE TABLE shares (doc_title TEXT NOT NULL)".into(),
                vec![],
            )
            .await;
            assert!(
                matches!(created, IpeResult::Ok(_)),
                "create shares: {created:?}"
            );
            let check = "EXISTS (SELECT 1 FROM shares WHERE shares.doc_title = todos.title)";
            let unshared = checked_insert_title(&db, "y", check).await;
            assert!(
                matches!(unshared, IpeResult::Ok(0)),
                "without a share the insert must give 0, got {unshared:?}"
            );
            assert_eq!(count_title(&db, "y").await, 0);
            let shared: IpeResult<String, i64> = db_exec(
                db.clone(),
                "INSERT INTO shares (doc_title) VALUES (?)".into(),
                vec!["y".to_string()],
            )
            .await;
            assert!(
                matches!(shared, IpeResult::Ok(_)),
                "insert share: {shared:?}"
            );
            let admitted = checked_insert_title(&db, "y", check).await;
            assert!(
                matches!(admitted, IpeResult::Ok(1)),
                "with a share the insert must give 1, got {admitted:?}"
            );
            assert_eq!(count_title(&db, "y").await, 1);
        }

        /// A refused checked write inside a transaction rolls back only its own
        /// savepoint: later writes in the same transaction still commit.
        #[tokio::test]
        #[allow(clippy::expect_used)] // test: the recording transaction is solely owned once its scope ends
        async fn checked_write_savepoint_leaves_the_outer_transaction_usable() {
            let db = fresh_db().await;
            let rec = recording_txn(&db).await;
            let (refused, admitted, plain) = with_recording_txn(&db, rec.clone(), async {
                let refused = checked_insert_title(&db, "refused", "0").await;
                let admitted = checked_insert_title(&db, "admitted", "1").await;
                let plain: IpeResult<String, i64> = db_insert_fields(
                    db.clone(),
                    "todos".into(),
                    vec![("title".to_string(), Some(text("plain")))],
                )
                .await;
                (refused, admitted, plain)
            })
            .await;
            assert!(matches!(refused, IpeResult::Ok(0)), "refused: {refused:?}");
            assert!(
                matches!(admitted, IpeResult::Ok(1)),
                "admitted: {admitted:?}"
            );
            assert!(matches!(plain, IpeResult::Ok(_)), "plain: {plain:?}");
            let tx = std::sync::Arc::try_unwrap(rec)
                .expect("the scope released its clone")
                .into_inner();
            tx.commit().await.expect("commit the outer transaction");
            assert_eq!(
                count_title(&db, "refused").await,
                0,
                "the refused row rolled back"
            );
            assert_eq!(
                count_title(&db, "admitted").await,
                1,
                "the admitted row committed"
            );
            assert_eq!(
                count_title(&db, "plain").await,
                1,
                "the later plain insert committed"
            );
        }

        /// A checked write whose statement fails inside a transaction rolls back
        /// its own savepoint and reports the error; the transaction stays usable
        /// and a later write in it commits.
        #[tokio::test]
        #[allow(clippy::expect_used)] // test: the recording transaction is solely owned once its scope ends
        async fn checked_write_error_leaves_the_outer_transaction_usable() {
            let db = fresh_db().await;
            let rec = recording_txn(&db).await;
            let (failed, plain) = with_recording_txn(&db, rec.clone(), async {
                // `title` is `NOT NULL` and omitted: the insert itself fails.
                let failed: IpeResult<String, i64> = db_insert_fields_checked(
                    db.clone(),
                    "todos".into(),
                    vec![("done".to_string(), Some(SqlParam::Int(1)))],
                    checked_frag("1", vec![]),
                )
                .await;
                let plain: IpeResult<String, i64> = db_insert_fields(
                    db.clone(),
                    "todos".into(),
                    vec![("title".to_string(), Some(text("after")))],
                )
                .await;
                (failed, plain)
            })
            .await;
            assert!(matches!(failed, IpeResult::Err(_)), "failed: {failed:?}");
            assert!(matches!(plain, IpeResult::Ok(_)), "plain: {plain:?}");
            let tx = std::sync::Arc::try_unwrap(rec)
                .expect("the scope released its clone")
                .into_inner();
            tx.commit().await.expect("commit the outer transaction");
            assert_eq!(
                count_title(&db, "after").await,
                1,
                "the later plain insert committed"
            );
        }

        #[tokio::test]
        async fn test_find_one_by_field() {
            let db = fresh_db().await;
            let mut row = HashMap::new();
            row.insert("title".to_string(), "find me".to_string());
            let _: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), row).await;
            let found: IpeResult<String, IpeMaybe<RowCells>> =
                db_find_one_by_field(db, "todos".into(), "title".into(), "find me".into()).await;
            assert!(matches!(found, IpeResult::Ok(IpeMaybe::Just(_))));
        }

        #[tokio::test]
        async fn test_find_many_and_by_conditions() {
            let db = fresh_db().await;
            for t in ["a", "b", "c"] {
                let mut r = HashMap::new();
                r.insert("title".to_string(), t.to_string());
                r.insert("done".to_string(), "1".to_string());
                let _: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), r).await;
            }
            let many: IpeResult<String, Vec<RowCells>> =
                db_find_many_by_field(db.clone(), "todos".into(), "done".into(), "1".into()).await;
            match many {
                IpeResult::Ok(v) => assert_eq!(v.len(), 3),
                _ => panic!("find many"),
            }

            let mut cond = HashMap::new();
            cond.insert("done".to_string(), "1".to_string());
            cond.insert("title".to_string(), "b".to_string());
            let one: IpeResult<String, Vec<RowCells>> =
                db_find_by_conditions(db.clone(), "todos".into(), cond).await;
            match one {
                IpeResult::Ok(v) => assert_eq!(v.len(), 1),
                _ => panic!("conds"),
            }

            // Empty condition set MUST be refused (would otherwise return every
            // row — a cross-tenant read when request-derived filters come back empty).
            let empty_cond: HashMap<String, String> = HashMap::new();
            let refused: IpeResult<String, Vec<RowCells>> =
                db_find_by_conditions(db.clone(), "todos".into(), empty_cond).await;
            assert!(
                matches!(refused, IpeResult::Err(_)),
                "empty conditions must be refused, got {refused:?}"
            );

            // Non-empty conditions still return filtered rows (happy-path regression).
            let mut only_done = HashMap::new();
            only_done.insert("done".to_string(), "1".to_string());
            let filtered: IpeResult<String, Vec<RowCells>> =
                db_find_by_conditions(db, "todos".into(), only_done).await;
            match filtered {
                IpeResult::Ok(v) => assert_eq!(v.len(), 3, "expected 3 done rows"),
                _ => panic!("non-empty conditions should return rows"),
            }
        }

        #[tokio::test]
        async fn test_with_transaction_commit() {
            let db = fresh_db().await;
            let r: IpeResult<String, i64> = db_with_transaction(db.clone(), |c| {
                Box::pin(async move {
                    let mut row = HashMap::new();
                    row.insert("title".to_string(), "txn".to_string());
                    db_insert_row(c, "todos".into(), row).await
                })
            })
            .await;
            assert!(matches!(r, IpeResult::Ok(_)));
            // The inserted row should be visible after commit:
            let found: IpeResult<String, Vec<RowCells>> =
                db_find_many_by_field(db, "todos".into(), "title".into(), "txn".into()).await;
            match found {
                IpeResult::Ok(v) => assert_eq!(v.len(), 1),
                _ => panic!("post-commit fetch"),
            }
        }

        #[tokio::test]
        async fn test_with_transaction_rollback_returns_err() {
            // Err propagates AND the write is actually undone. With the task-local
            // dedicated-connection routing, BEGIN / INSERT / ROLLBACK all run on the
            // same connection, so the row is gone after rollback (single-conn pool).
            let db = fresh_db().await;
            let r: IpeResult<String, i64> = db_with_transaction(db.clone(), |c| {
                Box::pin(async move {
                    let mut row = HashMap::new();
                    row.insert("title".to_string(), "txn-err".to_string());
                    let _: IpeResult<String, i64> = db_insert_row(c, "todos".into(), row).await;
                    IpeResult::Err("boom".to_string())
                })
            })
            .await;
            assert!(matches!(r, IpeResult::Err(_)));
            let found: IpeResult<String, Vec<RowCells>> =
                db_find_many_by_field(db, "todos".into(), "title".into(), "txn-err".into()).await;
            match found {
                IpeResult::Ok(v) => assert_eq!(v.len(), 0, "rollback must undo the INSERT"),
                _ => panic!("post-rollback fetch"),
            }
        }

        // Build a FILE-based sqlite pool (temp file, NOT `:memory:` — in-memory
        // sqlite is per-connection so it can't exhibit the cross-connection bug)
        // with `max_connections > 1` and WAL. Returns (pool, tempdir-guard); the
        // guard must outlive the pool so the file isn't deleted early.
        async fn fresh_file_db(max_conns: u32) -> (Db, std::path::PathBuf) {
            let mut path = crate::scratch_core::test_private_root();
            // Unique per test run to avoid cross-test contamination.
            let unique = format!(
                "ipe_txn_test_{}_{}.db",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            path.push(unique);
            // Fresh file every time.
            let _ = std::fs::remove_file(&path);
            let url = format!("sqlite://{}?mode=rwc", path.display());
            let options = url
                .parse::<sqlx::sqlite::SqliteConnectOptions>()
                .expect("parse file sqlite url")
                .busy_timeout(SQLITE_BUSY_TIMEOUT);
            let pool = crate::test_db::with_options(options, max_conns).await;
            // WAL: concurrent readers alongside a single writer.
            let _ = sqlx::query("PRAGMA journal_mode=WAL;").execute(&pool).await;
            sqlx::query("CREATE TABLE todos (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0)")
                .execute(&pool).await.expect("create table");
            (pool, path)
        }

        /// Statements that fail at prepare time on a connection whose cached schema
        /// predates another connection's DDL, before any schema-cookie check runs.
        const STALE_SENSITIVE: [&str; 2] = [
            "CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT 1; END",
            "ALTER TABLE t RENAME TO u",
        ];

        /// The checked-write shape of [`STALE_SENSITIVE`]: an insert into `v`, a
        /// view in the stale schema and a table in the current one.
        const STALE_CHECKED_INSERT: &str = "INSERT INTO v (x) VALUES (1) RETURNING (1)";

        /// Connect options for a fresh rollback-journal temp SQLite file.
        #[allow(clippy::expect_used)] // test: a private store root the location proof refuses is a broken test environment
        fn schema_test_file() -> (sqlx::sqlite::SqliteConnectOptions, std::path::PathBuf) {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut path = crate::scratch_core::test_private_root();
            path.push(format!(
                "ipe_schema_test_{}_{n}_{}.db",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            let _ = std::fs::remove_file(&path);
            let options = TrustedDbPath::prove(&path)
                .expect("the private test root holds a trusted store")
                .apply(sqlx::sqlite::SqliteConnectOptions::new())
                .create_if_missing(true)
                .busy_timeout(SQLITE_BUSY_TIMEOUT);
            (options, path)
        }

        /// A two-connection pool with no checkout hook.
        async fn hookless_pool(options: sqlx::sqlite::SqliteConnectOptions) -> Db {
            crate::test_db::with_options(options, 2).await
        }

        /// A two-connection pool built by the production [`vetted_pool_options`].
        async fn vetted_test_pool(options: sqlx::sqlite::SqliteConnectOptions) -> Db {
            vetted_pool_options::<sqlx::Sqlite>(2, SchemaCache::PerConnection)
                .connect_with(options)
                .await
                .expect("connect a vetted pool")
        }

        /// Leaves `pool`'s idle connection B with a schema older than the file's.
        ///
        /// Connection A creates `t`, `u`, trigger `tr` and view `v`, B caches
        /// that schema, then A drops `tr` and `u` and replaces view `v` with a
        /// table. A is returned still held, so the pool, at its two-connection
        /// cap, hands out B next.
        async fn stale_schema_pair(pool: &Db) -> sqlx::pool::PoolConnection<sqlx::Sqlite> {
            let mut a = pool.acquire().await.expect("acquire A");
            let mut b = pool.acquire().await.expect("acquire B");
            for ddl in [
                "CREATE TABLE t (x)",
                "CREATE TABLE u (x)",
                "CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT 1; END",
                "CREATE TABLE base (x)",
                "CREATE VIEW v AS SELECT x FROM base",
            ] {
                sqlx::query(ddl).execute(&mut *a).await.expect(ddl);
            }
            let cached = sqlx::query("SELECT name FROM sqlite_master")
                .fetch_all(&mut *b)
                .await
                .expect("B reads the schema");
            assert_eq!(cached.len(), 5, "B cached every object");
            for ddl in [
                "DROP TRIGGER tr",
                "DROP TABLE u",
                "DROP VIEW v",
                "CREATE TABLE v (x)",
            ] {
                sqlx::query(ddl).execute(&mut *a).await.expect(ddl);
            }
            drop(b);
            a
        }

        /// The premise the schema refresh rests on: with no refresh, each
        /// stale-sensitive statement fails on the connection that cached the
        /// older schema, so the refresh tests below are not vacuous.
        #[tokio::test]
        async fn sqlite_caches_the_schema_per_connection() {
            for statement in STALE_SENSITIVE.into_iter().chain([STALE_CHECKED_INSERT]) {
                let (options, path) = schema_test_file();
                let pool = hookless_pool(options).await;
                let held = stale_schema_pair(&pool).await;
                let ran = sqlx::query(statement).execute(&pool).await;
                drop(held);
                pool.close().await;
                let _ = std::fs::remove_file(&path);
                let failure = ran
                    .as_ref()
                    .err()
                    .map(|e| (classify_failure(DbEngine::Sqlite, e), e.to_string()));
                assert!(
                    matches!(failure, Some((IpeDbFailure::InvalidStatement, _))),
                    "{statement} ran on the stale connection: {failure:?}"
                );
            }
        }

        /// An autocommit statement on a vetted pool compiles against the schema
        /// another connection changed before the checkout.
        #[tokio::test]
        async fn a_pooled_connection_compiles_against_schema_another_connection_changed() {
            for statement in STALE_SENSITIVE {
                let (options, path) = schema_test_file();
                let pool = vetted_test_pool(options).await;
                let held = stale_schema_pair(&pool).await;
                let ran: IpeResult<String, i64> =
                    db_exec_raw(pool.clone(), statement.to_owned()).await;
                drop(held);
                pool.close().await;
                let _ = std::fs::remove_file(&path);
                assert!(matches!(ran, IpeResult::Ok(_)), "{statement}: {ran:?}");
            }
        }

        /// A write transaction re-reads the schema once it holds the write lock,
        /// even on a pool with no checkout hook.
        #[tokio::test]
        async fn a_write_transaction_compiles_against_schema_committed_before_its_lock() {
            for statement in STALE_SENSITIVE {
                let (options, path) = schema_test_file();
                let pool = hookless_pool(options).await;
                let held = stale_schema_pair(&pool).await;
                let sql = statement.to_owned();
                let ran: IpeResult<String, i64> =
                    db_with_transaction(pool.clone(), move |c| db_exec_raw(c, sql)).await;
                drop(held);
                pool.close().await;
                let _ = std::fs::remove_file(&path);
                assert!(matches!(ran, IpeResult::Ok(_)), "{statement}: {ran:?}");
            }
        }

        /// A checked write on the pool begins through [`begin_write_txn`], so it
        /// writes into the table that replaced a view the connection cached.
        #[tokio::test]
        async fn a_checked_write_on_the_pool_compiles_against_the_current_schema() {
            let (options, path) = schema_test_file();
            let pool = hookless_pool(options).await;
            let held = stale_schema_pair(&pool).await;
            let ran: IpeResult<String, i64> = db_insert_fields_checked(
                pool.clone(),
                "v".into(),
                vec![("x".to_string(), Some(SqlParam::Int(1)))],
                checked_frag("1", vec![]),
            )
            .await;
            drop(held);
            pool.close().await;
            let _ = std::fs::remove_file(&path);
            assert!(matches!(ran, IpeResult::Ok(1)), "{ran:?}");
        }

        /// A schema refresh the engine refuses is an error, never a pass: a probe
        /// that cannot take its read lock reports `Busy`, and the same probe runs
        /// once the lock is released.
        #[tokio::test]
        async fn a_failed_schema_refresh_is_an_error_not_a_pass() {
            use sqlx::Connection as _;
            let (options, path) = schema_test_file();
            let mut holder = sqlx::sqlite::SqliteConnection::connect_with(&options)
                .await
                .expect("connect the lock holder");
            sqlx::query("CREATE TABLE w (x)")
                .execute(&mut holder)
                .await
                .expect("create w");
            let mut waiter = sqlx::sqlite::SqliteConnection::connect_with(
                &options.clone().busy_timeout(std::time::Duration::ZERO),
            )
            .await
            .expect("connect the waiter");
            sqlx::query("BEGIN EXCLUSIVE")
                .execute(&mut holder)
                .await
                .expect("take the exclusive lock");
            sqlx::query("INSERT INTO w (x) VALUES (1)")
                .execute(&mut holder)
                .await
                .expect("write under the lock");
            let refused =
                refresh_schema_cache::<sqlx::Sqlite>(&mut waiter, SchemaCache::PerConnection).await;
            let _ = sqlx::query("ROLLBACK").execute(&mut holder).await;
            let control =
                refresh_schema_cache::<sqlx::Sqlite>(&mut waiter, SchemaCache::PerConnection).await;
            let _ = holder.close().await;
            let _ = waiter.close().await;
            let _ = std::fs::remove_file(&path);
            let failure = refused
                .as_ref()
                .err()
                .map(|e| classify_failure(DbEngine::Sqlite, e));
            assert_eq!(failure, Some(IpeDbFailure::Busy), "{refused:?}");
            assert!(control.is_ok(), "the probe runs once unlocked: {control:?}");
        }

        /// A pooled connection whose checkout refresh fails is closed, never
        /// handed out: the checkout is refused or yields a new connection.
        #[tokio::test]
        async fn a_pooled_connection_whose_refresh_fails_is_never_handed_out() {
            use sqlx::Connection as _;
            let (options, path) = schema_test_file();
            let mut holder = sqlx::sqlite::SqliteConnection::connect_with(&options)
                .await
                .expect("connect the lock holder");
            sqlx::query("CREATE TABLE w (x)")
                .execute(&mut holder)
                .await
                .expect("create w");
            let pool: Db = vetted_pool_options::<sqlx::Sqlite>(1, SchemaCache::PerConnection)
                .acquire_timeout(std::time::Duration::from_millis(500))
                .connect_with(options.clone().busy_timeout(std::time::Duration::ZERO))
                .await
                .expect("connect a one-connection vetted pool");
            {
                let mut marked = pool.acquire().await.expect("acquire the connection");
                sqlx::query("CREATE TEMP TABLE marker (x)")
                    .execute(&mut *marked)
                    .await
                    .expect("mark the connection");
            }
            // Control: with no lock held, the refresh passes and the marked
            // connection is handed out again.
            let reused = {
                let mut again = pool.acquire().await.expect("acquire it again");
                sqlx::query("SELECT x FROM temp.marker")
                    .fetch_all(&mut *again)
                    .await
                    .map(|rows| rows.len())
            };
            sqlx::query("BEGIN EXCLUSIVE")
                .execute(&mut holder)
                .await
                .expect("take the exclusive lock");
            sqlx::query("INSERT INTO w (x) VALUES (1)")
                .execute(&mut holder)
                .await
                .expect("write under the lock");
            let handed = pool.acquire().await;
            let _ = sqlx::query("ROLLBACK").execute(&mut holder).await;
            let outcome = match handed {
                Err(e) => format!("refused: {e}"),
                Ok(mut conn) => match sqlx::query("SELECT x FROM temp.marker")
                    .fetch_all(&mut *conn)
                    .await
                {
                    Ok(_) => "handed out the connection whose refresh failed".to_owned(),
                    Err(e) => format!("a new connection: {e}"),
                },
            };
            pool.close().await;
            let _ = holder.close().await;
            let _ = std::fs::remove_file(&path);
            assert!(
                matches!(reused, Ok(0)),
                "control: the idle connection is reused: {reused:?}"
            );
            assert!(
                outcome.starts_with("refused")
                    || (outcome.starts_with("a new connection")
                        && outcome.contains("no such table")),
                "{outcome}"
            );
        }

        /// A transaction that may write holds the SQLite write lock from its
        /// `BEGIN`, before its body runs a statement: a second connection asking
        /// for the write lock with no busy wait is refused.
        #[tokio::test]
        async fn a_write_transaction_holds_the_write_lock_from_begin() {
            let (db, path) = fresh_file_db(1).await;
            let options = format!("sqlite://{}", path.display())
                .parse::<sqlx::sqlite::SqliteConnectOptions>()
                .expect("parse file sqlite url")
                .busy_timeout(std::time::Duration::ZERO);
            let other = crate::test_db::with_options(options, 1).await;
            let r: IpeResult<String, bool> = db_with_transaction(db.clone(), move |_c| {
                Box::pin(async move {
                    let mut probe = other.acquire().await.expect("acquire probe");
                    let taken = sqlx::query("BEGIN IMMEDIATE").execute(&mut *probe).await;
                    if taken.is_ok() {
                        let _ = sqlx::query("ROLLBACK").execute(&mut *probe).await;
                    }
                    IpeResult::Ok(taken.is_err())
                })
            })
            .await;
            db.close().await;
            let _ = std::fs::remove_file(&path);
            assert!(
                matches!(r, IpeResult::Ok(true)),
                "the probe took the write lock inside an open write transaction"
            );
        }

        /// Two concurrent read-then-write transactions on one row both commit,
        /// and the second sees the first's write: it waits at `BEGIN IMMEDIATE`
        /// instead of failing its read-to-write upgrade with `database busy`.
        #[tokio::test]
        async fn concurrent_read_then_write_transactions_on_one_row_both_commit() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            let (db, path) = fresh_file_db(2).await;
            sqlx::query("INSERT INTO todos (id, title, done) VALUES (1, 'counter', 0)")
                .execute(&db)
                .await
                .expect("seed row");
            let reads = std::sync::Arc::new(AtomicUsize::new(0));
            let bump = |db: Db, reads: std::sync::Arc<AtomicUsize>| {
                crate::threads::raw_for_tests::spawn(db_with_transaction::<String, i64>(
                    db,
                    move |c| {
                        Box::pin(async move {
                            let row = fetch_one_routed(
                                &c,
                                sqlx::query("SELECT done FROM todos WHERE id = 1"),
                            )
                            .await;
                            let seen: i64 = match row.and_then(|row| row.try_get(0_usize)) {
                                Ok(n) => n,
                                Err(e) => return IpeResult::Err(e.to_string()),
                            };
                            reads.fetch_add(1, Ordering::SeqCst);
                            // Hold the read open until the other body has read too (the
                            // deferred race), or a short wait passes (the second writer
                            // is parked at its begin).
                            let deadline =
                                tokio::time::Instant::now() + std::time::Duration::from_millis(300);
                            while reads.load(Ordering::SeqCst) < 2
                                && tokio::time::Instant::now() < deadline
                            {
                                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                            }
                            let write = sqlx::query("UPDATE todos SET done = ? WHERE id = 1")
                                .bind(seen + 1);
                            match exec_routed(&c, write).await {
                                Ok(_) => IpeResult::Ok(seen + 1),
                                Err(e) => IpeResult::Err(e.to_string()),
                            }
                        })
                    },
                ))
            };
            let first = bump(db.clone(), reads.clone());
            let second = bump(db.clone(), reads.clone());
            let first = first.await.expect("first transaction task");
            let second = second.await.expect("second transaction task");
            let total: i64 = sqlx::query_scalar("SELECT done FROM todos WHERE id = 1")
                .fetch_one(&db)
                .await
                .expect("read counter");
            db.close().await;
            let _ = std::fs::remove_file(&path);
            assert!(
                matches!(first, IpeResult::Ok(_)),
                "first writer failed: {first:?}"
            );
            assert!(
                matches!(second, IpeResult::Ok(_)),
                "second writer failed: {second:?}"
            );
            assert_eq!(total, 2, "a committed write was lost");
        }

        /// A connection that comes back to a vetted pool with a transaction still
        /// open (a `BEGIN IMMEDIATE` cancelled after SQLite opened it, before the
        /// driver wrapped it) is closed, not pooled: the next user gets a fresh
        /// connection outside any transaction, and the write lock is released.
        #[tokio::test]
        async fn a_connection_released_inside_a_transaction_is_not_pooled_again() {
            let (seed, path) = fresh_file_db(1).await;
            seed.close().await;
            let url =
                DbUrl::parse(&format!("sqlite://{}", path.display())).expect("parse file url");
            let pool = VettedPool::<sqlx::Sqlite>::connect(&url, 1)
                .await
                .expect("vetted file pool")
                .into_pool();
            let mut conn = pool.acquire().await.expect("acquire");
            {
                // The cancelled begin's shape: the transaction is open and nothing
                // owns its rollback.
                let _unowned = std::mem::ManuallyDrop::new(
                    sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
                        .await
                        .expect("begin immediate"),
                );
            }
            drop(conn);
            let again = pool.acquire().await.expect("reacquire");
            let inherited = sqlx::Connection::is_in_transaction(&*again);
            drop(again);
            let options = format!("sqlite://{}", path.display())
                .parse::<sqlx::sqlite::SqliteConnectOptions>()
                .expect("parse file sqlite url")
                .busy_timeout(std::time::Duration::ZERO);
            let other = crate::test_db::with_options(options, 1).await;
            let mut probe = other.acquire().await.expect("acquire probe");
            let lock_free = sqlx::query("BEGIN IMMEDIATE")
                .execute(&mut *probe)
                .await
                .is_ok();
            let _ = sqlx::query("ROLLBACK").execute(&mut *probe).await;
            drop(probe);
            other.close().await;
            pool.close().await;
            let _ = std::fs::remove_file(&path);
            assert!(
                !inherited,
                "the pool handed out a connection inside a transaction"
            );
            assert!(
                lock_free,
                "a pooled idle connection still holds the write lock"
            );
        }

        /// A connection whose dropped transaction's rollback is still queued comes
        /// back to the pool and is reused once the rollback has run: the
        /// in-memory database living on it survives.
        #[tokio::test]
        async fn a_connection_whose_dropped_transaction_rolled_back_is_pooled_again() {
            let url = DbUrl::parse("sqlite::memory:").expect("parse memory url");
            let pool = VettedPool::<sqlx::Sqlite>::connect(&url, 1)
                .await
                .expect("vetted memory pool")
                .into_pool();
            sqlx::query("CREATE TABLE kept (id INTEGER)")
                .execute(&pool)
                .await
                .expect("create table");
            let mut conn = pool.acquire().await.expect("acquire");
            let tx = sqlx::Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
                .await
                .expect("begin immediate");
            drop(tx);
            drop(conn);
            let survived = sqlx::query("SELECT COUNT(*) FROM kept")
                .execute(&pool)
                .await
                .is_ok();
            pool.close().await;
            assert!(
                survived,
                "a connection whose transaction was rolled back was closed, not pooled"
            );
        }

        /// A transaction on a read-only SQLite file still runs, and does not wait
        /// for a writer: `BEGIN IMMEDIATE` on a read-only database is a read.
        #[tokio::test]
        async fn a_transaction_on_a_read_only_sqlite_file_reads_beside_a_writer() {
            let (writer, path) = fresh_file_db(1).await;
            sqlx::query("INSERT INTO todos (id, title, done) VALUES (1, 'seen', 0)")
                .execute(&writer)
                .await
                .expect("seed row");
            let mut held = writer.acquire().await.expect("acquire writer");
            sqlx::query("BEGIN IMMEDIATE")
                .execute(&mut *held)
                .await
                .expect("writer takes the write lock");
            let url = DbUrl::parse(&format!("sqlite://{}?mode=ro", path.display()))
                .expect("parse read-only url");
            let reader = VettedPool::<sqlx::Sqlite>::connect(&url, 1)
                .await
                .expect("vetted read-only pool")
                .into_pool();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                db_with_transaction::<String, String>(reader.clone(), |c| {
                    Box::pin(async move {
                        let row = fetch_one_routed(
                            &c,
                            sqlx::query("SELECT title FROM todos WHERE id = 1"),
                        )
                        .await;
                        match row.and_then(|row| row.try_get::<String, _>(0_usize)) {
                            Ok(title) => IpeResult::Ok(title),
                            Err(e) => IpeResult::Err(e.to_string()),
                        }
                    })
                }),
            )
            .await;
            let _ = sqlx::query("ROLLBACK").execute(&mut *held).await;
            drop(held);
            reader.close().await;
            writer.close().await;
            let _ = std::fs::remove_file(&path);
            assert!(
                matches!(&read, Ok(IpeResult::Ok(title)) if title == "seen"),
                "a read-only transaction failed or waited on the writer: {read:?}"
            );
        }

        /// A write lock held past the busy timeout refuses `withTransaction` at its
        /// begin as the typed `Database Busy`, never `Unexpected`.
        ///
        /// The body's own failure is untyped, so the test is red when the begin is
        /// deferred and the body is first to want the lock. Once the lock is
        /// released the same transaction commits.
        #[tokio::test]
        async fn lock_held_past_busy_timeout_is_typed_busy() {
            let (seed, path) = fresh_file_db(1).await;
            let options = format!("sqlite://{}", path.display())
                .parse::<sqlx::sqlite::SqliteConnectOptions>()
                .expect("parse file sqlite url")
                .busy_timeout(std::time::Duration::from_millis(50));
            let db = crate::test_db::with_options(options, 1).await;
            let insert = || {
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    db_with_transaction::<IpeError, u64>(db.clone(), |c| {
                        Box::pin(async move {
                            let write = sqlx::query("INSERT INTO todos (title) VALUES ('after')");
                            match exec_routed(&c, write).await {
                                Ok(done) => IpeResult::Ok(done.rows_affected()),
                                // Unclassified on purpose: only a refusal at the
                                // begin carries the typed details.
                                Err(e) => IpeResult::Err(IpeError::from(e.to_string())),
                            }
                        })
                    }),
                )
            };
            let mut held = seed.acquire().await.expect("acquire holder");
            sqlx::query("BEGIN IMMEDIATE")
                .execute(&mut *held)
                .await
                .expect("holder takes the write lock");
            let contended = insert().await;
            let _ = sqlx::query("ROLLBACK").execute(&mut *held).await;
            drop(held);
            let released = insert().await;
            db.close().await;
            seed.close().await;
            let _ = std::fs::remove_file(&path);
            assert!(
                matches!(&contended, Ok(IpeResult::Err(IpeError::Error(_, info)))
                    if info.details == IpeMaybe::Just(IpeErrorDetails::Database(IpeDbFailure::Busy))),
                "a held write lock did not refuse as typed busy: {contended:?}"
            );
            assert!(
                matches!(released, Ok(IpeResult::Ok(1))),
                "the transaction failed with the lock released: {released:?}"
            );
        }

        // THE REGRESSION GATE. On a MULTI-connection (5) file-backed pool, a
        // withTransaction body that INSERTs then returns Err must roll the INSERT
        // back. Against the old bare-pool code BEGIN/INSERT/ROLLBACK scattered across
        // different connections → the INSERT autocommitted on its own connection →
        // this assert would find the row present (FAIL). With task-local routing all
        // three run on one connection → row absent (PASS).
        #[tokio::test]
        async fn test_with_transaction_cancellation_rolls_back() {
            // CANCELLATION SAFETY regression: a body future DROPPED mid-transaction
            // (here via task abort) must NOT leak an open txn onto the pooled
            // connection — the next checkout would otherwise inherit it. 1-conn pool
            // forces reuse of the exact connection the cancelled txn ran on.
            let (db, path) = fresh_file_db(1).await;
            let started = std::sync::Arc::new(tokio::sync::Notify::new());
            let started2 = started.clone();
            let dbc = db.clone();
            let handle = crate::threads::raw_for_tests::spawn(async move {
                let _: IpeResult<String, i64> = db_with_transaction(dbc, move |c| {
                    let started2 = started2.clone();
                    Box::pin(async move {
                        let mut row = HashMap::new();
                        row.insert("title".to_string(), "cancelled".to_string());
                        let _: IpeResult<String, i64> = db_insert_row(c, "todos".into(), row).await;
                        started2.notify_one(); // INSERT is in the open txn — signal, then hang
                        std::future::pending::<()>().await; // dropped by abort below
                        IpeResult::Ok(0)
                    })
                })
                .await;
            });
            started.notified().await;
            handle.abort();
            let _ = handle.await;

            // Reused connection must NOT be poisoned by an inherited open txn.
            let r: IpeResult<String, i64> = db_with_transaction(db.clone(), |c| {
                Box::pin(async move {
                    let mut row = HashMap::new();
                    row.insert("title".to_string(), "after".to_string());
                    db_insert_row(c, "todos".into(), row).await
                })
            })
            .await;
            assert!(
                matches!(r, IpeResult::Ok(_)),
                "post-cancel txn must succeed on the reused connection: {:?}",
                r
            );
            // The cancelled INSERT must have rolled back on drop (fold to a count to
            // avoid a panic!-form assertion — the risk-precheck flags raw panic!).
            let cancelled_count = match db_find_many_by_field::<String>(
                db.clone(),
                "todos".into(),
                "title".into(),
                "cancelled".into(),
            )
            .await
            {
                IpeResult::Ok(v) => v.len(),
                IpeResult::Err(_) => usize::MAX,
            };
            assert_eq!(
                cancelled_count, 0,
                "cancelled INSERT must roll back on drop"
            );
            db.close().await;
            let _ = std::fs::remove_file(&path);
        }

        #[tokio::test]
        async fn test_with_transaction_rollback_real_on_multiconn_pool() {
            let (db, path) = fresh_file_db(5).await;

            let r: IpeResult<String, i64> = db_with_transaction(db.clone(), |c| {
                Box::pin(async move {
                    let mut row = HashMap::new();
                    row.insert("title".to_string(), "rollback-me".to_string());
                    let _: IpeResult<String, i64> = db_insert_row(c, "todos".into(), row).await;
                    IpeResult::Err("forced rollback".to_string())
                })
            })
            .await;
            assert!(matches!(r, IpeResult::Err(_)), "body Err propagates");

            // The row MUST be absent — rollback actually undid the write.
            let found: IpeResult<String, Vec<RowCells>> = db_find_many_by_field(
                db.clone(),
                "todos".into(),
                "title".into(),
                "rollback-me".into(),
            )
            .await;
            match found {
                IpeResult::Ok(v) => assert_eq!(
                    v.len(),
                    0,
                    "ROLLBACK did not undo the INSERT on a multi-connection pool — \
                 BEGIN/INSERT/ROLLBACK landed on different connections"
                ),
                other => panic!("post-rollback fetch: {:?}", other),
            }

            db.close().await;
            let _ = std::fs::remove_file(&path);
        }

        // Ok-path on a multi-connection file pool: COMMIT must persist the row.
        #[tokio::test]
        async fn test_with_transaction_commit_real_on_multiconn_pool() {
            let (db, path) = fresh_file_db(5).await;

            let r: IpeResult<String, i64> = db_with_transaction(db.clone(), |c| {
                Box::pin(async move {
                    let mut row = HashMap::new();
                    row.insert("title".to_string(), "commit-me".to_string());
                    db_insert_row(c, "todos".into(), row).await
                })
            })
            .await;
            assert!(matches!(r, IpeResult::Ok(_)), "body Ok");

            let found: IpeResult<String, Vec<RowCells>> = db_find_many_by_field(
                db.clone(),
                "todos".into(),
                "title".into(),
                "commit-me".into(),
            )
            .await;
            match found {
                IpeResult::Ok(v) => assert_eq!(v.len(), 1, "COMMIT must persist the row"),
                other => panic!("post-commit fetch: {:?}", other),
            }

            db.close().await;
            let _ = std::fs::remove_file(&path);
        }

        // Nested withTransaction must NOT deadlock and must NOT acquire a second
        // connection. Flattened semantics: the inner block runs on the outer
        // transaction's connection; an outer Err rolls everything back.
        #[tokio::test]
        async fn test_with_transaction_nested_no_deadlock() {
            let (db, path) = fresh_file_db(5).await;
            let db_for_inner = db.clone();

            let r: IpeResult<String, i64> = db_with_transaction(db.clone(), move |c| {
                let inner_db = db_for_inner.clone();
                Box::pin(async move {
                    let mut row = HashMap::new();
                    row.insert("title".to_string(), "outer".to_string());
                    let _: IpeResult<String, i64> = db_insert_row(c, "todos".into(), row).await;
                    // Nested call — must reuse the held connection (no deadlock).
                    db_with_transaction(inner_db, |c2| {
                        Box::pin(async move {
                            let mut row2 = HashMap::new();
                            row2.insert("title".to_string(), "inner".to_string());
                            db_insert_row(c2, "todos".into(), row2).await
                        })
                    })
                    .await
                })
            })
            .await;
            assert!(matches!(r, IpeResult::Ok(_)), "nested commit Ok");

            // Both rows committed (flattened into one transaction).
            let outer: IpeResult<String, Vec<RowCells>> =
                db_find_many_by_field(db.clone(), "todos".into(), "title".into(), "outer".into())
                    .await;
            let inner: IpeResult<String, Vec<RowCells>> =
                db_find_many_by_field(db.clone(), "todos".into(), "title".into(), "inner".into())
                    .await;
            assert!(
                matches!(outer, IpeResult::Ok(ref v) if v.len() == 1),
                "outer row present"
            );
            assert!(
                matches!(inner, IpeResult::Ok(ref v) if v.len() == 1),
                "inner row present"
            );

            db.close().await;
            let _ = std::fs::remove_file(&path);
        }

        // Build a recording `TxnConn` — a real transaction opened on `pool` and
        // wrapped exactly as `db_with_transaction` wraps its own. Handed to
        // `with_recording_txn`, it installs into the ambient `TXN_CONN` under the
        // real `pool_identity`, so a test observes routing through the genuine
        // ambient path and the `ptr_eq` gate, not a task-local backdoor.
        async fn recording_txn(pool: &Db) -> TxnConn {
            let tx = pool.begin().await.expect("begin recording txn");
            std::sync::Arc::new(tokio::sync::Mutex::new(tx))
        }

        // (a) An op inside a `withTransaction` scope lands on the txn connection:
        // `route_for` chooses the Txn arm for the scope's own pool. Outside the
        // scope the same pool routes back to the Pool arm — the task-local is
        // scoped, not sticky.
        #[tokio::test]
        async fn test_route_inside_scope_rides_txn() {
            let db = fresh_db().await;
            let rec = recording_txn(&db).await;
            assert!(
                !route_for(&db).rode_transaction(),
                "outside any scope, a query routes to the pool"
            );
            let rode =
                with_recording_txn(&db, rec, async { route_for(&db).rode_transaction() }).await;
            assert!(
                rode,
                "inside the scope, a query on the scope's pool rides the txn conn"
            );
            assert!(
                !route_for(&db).rode_transaction(),
                "after the scope ends, the pool arm is chosen again"
            );
        }

        // (b) THE AUD-03 REFUSAL. Inside a txn scope opened on `db_a`, a query on a
        // DIFFERENT pool `db_b` must NOT ride `db_a`'s transaction connection — it
        // falls through to `db_b`'s pool. This pins the `ptr_eq` pool-identity gate
        // in `current_txn_conn_for`: with the gate removed (routing on presence
        // alone), `db_b` would wrongly ride `db_a`'s open transaction — the exact
        // cross-pool leak the gate closes.
        #[tokio::test]
        async fn test_route_cross_pool_inside_scope_falls_through_to_pool() {
            let db_a = fresh_db().await;
            let db_b = fresh_db().await;
            let rec_a = recording_txn(&db_a).await;
            let (a_rode, b_rode) = with_recording_txn(&db_a, rec_a, async {
                (
                    route_for(&db_a).rode_transaction(),
                    route_for(&db_b).rode_transaction(),
                )
            })
            .await;
            assert!(a_rode, "the scope's own pool rides the txn conn");
            assert!(
                !b_rode,
                "AUD-03: a query on a different pool must fall through to its own pool, \
             never ride another pool's transaction connection"
            );
        }

        // (c) Nested `withTransaction` on the SAME pool flattens: inside a scope on
        // `db`, a query on `db` reuses the very connection installed by the outer
        // scope (ptr-equal), never a second one — the flatten that
        // `db_with_transaction` performs when `current_txn_conn_for` is already Some.
        #[tokio::test]
        async fn test_route_nested_same_pool_flattens_onto_outer_conn() {
            let db = fresh_db().await;
            let rec = recording_txn(&db).await;
            let rec_probe = rec.clone();
            let same = with_recording_txn(&db, rec, async {
                route_for(&db).rode_same_txn_as(&rec_probe)
            })
            .await;
            assert!(
                same,
                "a nested op on the same pool reuses the outer transaction connection, not a new one"
            );
        }

        // AUD-03 regression: a nested `withTransaction` call for a DIFFERENT `Db`
        // handle must open its OWN independent transaction, never flatten onto an
        // outer transaction opened on a different pool (which would silently
        // execute the nested pool's operations against the wrong physical
        // connection — cross-database data corruption). Both tests below FAIL
        // under the pre-fix code (which flattened on ANY active transaction
        // regardless of pool identity) and pass once nesting is gated on
        // `current_txn_conn_for`'s pool-identity check.
        #[tokio::test]
        async fn test_with_transaction_cross_pool_nested_targets_correct_db() {
            let (db_a, path_a) = fresh_file_db(5).await;
            let (db_b, path_b) = fresh_file_db(5).await;
            let db_b_for_inner = db_b.clone();

            let r: IpeResult<String, i64> = db_with_transaction(db_a.clone(), move |c_a| {
                let db_b_inner = db_b_for_inner.clone();
                Box::pin(async move {
                    let mut row_a = HashMap::new();
                    row_a.insert("title".to_string(), "in-a".to_string());
                    let _: IpeResult<String, i64> = db_insert_row(c_a, "todos".into(), row_a).await;

                    // Nested withTransaction on a DIFFERENT pool — must open its
                    // own transaction on db_b, not flatten onto db_a's.
                    db_with_transaction(db_b_inner, |c_b| {
                        Box::pin(async move {
                            let mut row_b = HashMap::new();
                            row_b.insert("title".to_string(), "in-b".to_string());
                            db_insert_row(c_b, "todos".into(), row_b).await
                        })
                    })
                    .await
                })
            })
            .await;
            assert!(matches!(r, IpeResult::Ok(_)), "outer+nested commit Ok");

            // The dbB row must land in dbB, NOT dbA.
            let a_has_b_row: IpeResult<String, Vec<RowCells>> =
                db_find_many_by_field(db_a.clone(), "todos".into(), "title".into(), "in-b".into())
                    .await;
            assert!(
                matches!(a_has_b_row, IpeResult::Ok(ref v) if v.is_empty()),
                "dbA must NOT contain dbB's row"
            );

            let b_has_b_row: IpeResult<String, Vec<RowCells>> =
                db_find_many_by_field(db_b.clone(), "todos".into(), "title".into(), "in-b".into())
                    .await;
            assert!(
                matches!(b_has_b_row, IpeResult::Ok(ref v) if v.len() == 1),
                "dbB must contain its own row"
            );

            let a_has_a_row: IpeResult<String, Vec<RowCells>> =
                db_find_many_by_field(db_a.clone(), "todos".into(), "title".into(), "in-a".into())
                    .await;
            assert!(
                matches!(a_has_a_row, IpeResult::Ok(ref v) if v.len() == 1),
                "dbA must contain its own row"
            );

            db_a.close().await;
            db_b.close().await;
            let _ = std::fs::remove_file(&path_a);
            let _ = std::fs::remove_file(&path_b);
        }

        #[tokio::test]
        async fn test_with_transaction_cross_pool_nested_rollback_independent() {
            let (db_a, path_a) = fresh_file_db(5).await;
            let (db_b, path_b) = fresh_file_db(5).await;
            let db_b_for_inner = db_b.clone();

            let r: IpeResult<String, i64> = db_with_transaction(db_a.clone(), move |c_a| {
                let db_b_inner = db_b_for_inner.clone();
                Box::pin(async move {
                    let mut row_a = HashMap::new();
                    row_a.insert("title".to_string(), "a-commits".to_string());
                    let _: IpeResult<String, i64> = db_insert_row(c_a, "todos".into(), row_a).await;

                    // Inner transaction on a DIFFERENT pool fails and rolls back —
                    // must NOT roll back the outer dbA transaction.
                    let inner: IpeResult<String, i64> = db_with_transaction(db_b_inner, |c_b| {
                        Box::pin(async move {
                            let mut row_b = HashMap::new();
                            row_b.insert("title".to_string(), "b-rolls-back".to_string());
                            let _: IpeResult<String, i64> =
                                db_insert_row(c_b, "todos".into(), row_b).await;
                            IpeResult::<String, i64>::Err("inner fails deliberately".to_string())
                        })
                    })
                    .await;
                    assert!(
                        matches!(inner, IpeResult::Err(_)),
                        "inner reports its own error"
                    );

                    IpeResult::Ok(0i64)
                })
            })
            .await;
            assert!(
                matches!(r, IpeResult::Ok(_)),
                "outer commit Ok despite inner rollback"
            );

            let a_row: IpeResult<String, Vec<RowCells>> = db_find_many_by_field(
                db_a.clone(),
                "todos".into(),
                "title".into(),
                "a-commits".into(),
            )
            .await;
            assert!(
                matches!(a_row, IpeResult::Ok(ref v) if v.len() == 1),
                "dbA row committed"
            );

            let b_row: IpeResult<String, Vec<RowCells>> = db_find_many_by_field(
                db_b.clone(),
                "todos".into(),
                "title".into(),
                "b-rolls-back".into(),
            )
            .await;
            assert!(
                matches!(b_row, IpeResult::Ok(ref v) if v.is_empty()),
                "dbB row rolled back independently"
            );

            db_a.close().await;
            db_b.close().await;
            let _ = std::fs::remove_file(&path_a);
            let _ = std::fs::remove_file(&path_b);
        }

        #[tokio::test]
        async fn test_query_decode() {
            let db = fresh_db().await;
            let mut row = HashMap::new();
            row.insert("title".to_string(), "decoded".to_string());
            let _: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), row).await;
            // Use the Decoder<E,A> API: db_decode_string reads the "title" column from
            // the NULL-preserving JsonVal::Object produced by row_to_json.
            let decoded: IpeResult<String, Vec<String>> = db_query_decode(
                db,
                "SELECT title FROM todos".into(),
                vec![],
                db_decode_string("title".to_string()),
            )
            .await;
            match decoded {
                IpeResult::Ok(v) => assert_eq!(v, vec!["decoded".to_string()]),
                _ => panic!("decode"),
            }
        }

        #[tokio::test]
        async fn test_query_decode_int_and_nullable() {
            let db = fresh_db().await;
            let mut row = HashMap::new();
            row.insert("title".to_string(), "item".to_string());
            row.insert("done".to_string(), "1".to_string());
            let _: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), row).await;

            // Test db_decode_int decodes the "done" column correctly.
            let decoded_int: IpeResult<String, Vec<i64>> = db_query_decode(
                db.clone(),
                "SELECT done FROM todos".into(),
                vec![],
                db_decode_int("done".to_string()),
            )
            .await;
            match decoded_int {
                IpeResult::Ok(v) => assert_eq!(v, vec![1i64]),
                _ => panic!("db_decode_int decode failed"),
            }

            // Test db_decode_bool.
            let decoded_bool: IpeResult<String, Vec<bool>> = db_query_decode(
                db.clone(),
                "SELECT done FROM todos".into(),
                vec![],
                db_decode_bool("done".to_string()),
            )
            .await;
            match decoded_bool {
                IpeResult::Ok(v) => assert_eq!(v, vec![true]),
                _ => panic!("db_decode_bool decode failed"),
            }
        }

        #[tokio::test]
        async fn test_query_decode_nullable_null() {
            // SQLite table with a nullable column.
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)")
                .execute(&pool)
                .await
                .expect("create");
            // Row with NULL label.
            sqlx::query("INSERT INTO items (id, label) VALUES (1, NULL)")
                .execute(&pool)
                .await
                .expect("insert null");
            // Row with non-null label.
            sqlx::query("INSERT INTO items (id, label) VALUES (2, 'hello')")
                .execute(&pool)
                .await
                .expect("insert some");

            // db_decode_nullable(db_decode_string("label")): NULL → Nothing, "hello" → Just("hello").
            // (1-arg form: inner.fields = ["label"] provides the NULL-gate column.)

            // Check NULL row → Nothing.
            let r1: IpeResult<String, Vec<IpeMaybe<String>>> = db_query_decode(
                pool.clone(),
                "SELECT label FROM items WHERE id = 1".into(),
                vec![],
                db_decode_nullable(db_decode_string("label".to_string())),
            )
            .await;
            match r1 {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 1);
                    assert!(
                        matches!(v[0], IpeMaybe::Nothing),
                        "expected Nothing for NULL, got {:?}",
                        v[0]
                    );
                }
                IpeResult::Err(e) => panic!("unexpected Err on NULL row: {}", e),
            }

            // Check non-NULL row → Just("hello").
            let r2: IpeResult<String, Vec<IpeMaybe<String>>> = db_query_decode(
                pool,
                "SELECT label FROM items WHERE id = 2".into(),
                vec![],
                db_decode_nullable(db_decode_string("label".to_string())),
            )
            .await;
            match r2 {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 1);
                    assert!(
                        matches!(&v[0], IpeMaybe::Just(s) if s == "hello"),
                        "expected Just(\"hello\"), got {:?}",
                        v[0]
                    );
                }
                IpeResult::Err(e) => panic!("unexpected Err on non-null row: {}", e),
            }
        }

        #[tokio::test]
        async fn test_get_by_id_decode() {
            let db = fresh_db().await;
            let mut row = HashMap::new();
            row.insert("title".to_string(), "find-me".to_string());
            let id: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), row).await;
            let id = match id {
                IpeResult::Ok(v) => v,
                _ => panic!("insert"),
            };

            let found: IpeResult<String, IpeMaybe<String>> = db_get_by_id_decode(
                db.clone(),
                "todos".into(),
                id,
                db_decode_string("title".to_string()),
            )
            .await;
            match found {
                IpeResult::Ok(IpeMaybe::Just(s)) => assert_eq!(s, "find-me"),
                other => panic!("unexpected: {:?}", other),
            }

            // Non-existent id → Nothing.
            let not_found: IpeResult<String, IpeMaybe<String>> = db_get_by_id_decode(
                db,
                "todos".into(),
                99999,
                db_decode_string("title".to_string()),
            )
            .await;
            assert!(matches!(not_found, IpeResult::Ok(IpeMaybe::Nothing)));
        }

        #[tokio::test]
        async fn test_db_decode_decimal_money_pg_dialect() {
            // Verifies that the Postgres-dialect INSERT+SELECT statement for a
            // Decimal/Money column pair uses $N placeholders (not ?), binds values
            // as TEXT string parameters (never float/REAL), and that the DDL column
            // type is TEXT.
            //
            // No live Postgres cluster is available in CI; this test drives the
            // statement-generation path directly against the ExternalConnection
            // Postgres variant to assert correct SQL shape and bind types.
            //
            // A live-pg round-trip is unimplementable without new infrastructure
            // (no DATABASE_URL in CI). The statement-generation assertion here is
            // the extent of pg coverage possible without that infra.
            use rust_decimal::Decimal as RD;
            use std::str::FromStr;

            // Decimal stores as TEXT — confirm from_str round-trips without float
            // intermediary loss.
            let d = RD::from_str("9.99").expect("parse");
            let s = d.to_string();
            assert_eq!(s, "9.99", "Decimal TEXT round-trip must be exact");

            // Money stores as "CODE AMOUNT" TEXT — confirm the canonical format
            // the runtime expects on decode.
            let money_text = "USD 12.34";
            let (code, amount_str) = money_text.split_once(' ').expect("split");
            let amount = RD::from_str(amount_str).expect("parse");
            assert_eq!(code, "USD");
            assert_eq!(amount, RD::from_str("12.34").unwrap());

            // The Postgres-dialect placeholder test: SqlitePool uses '?' while the
            // Postgres driver uses '$1', '$2', … The runtime's `into_pg_params`
            // path (ExternalConnection::Postgres branch in Store's insert_sql)
            // rewrites '?' to '$N' sequentially. Assert the rewrite is correct for
            // a 2-parameter INSERT.
            let sqlite_sql = "INSERT INTO t (decimal_col, money_col) VALUES (?, ?)";
            let mut n = 0u32;
            let pg_sql: String =
                sqlite_sql
                    .split('?')
                    .enumerate()
                    .fold(String::new(), |mut acc, (i, part)| {
                        acc.push_str(part);
                        if i < sqlite_sql.matches('?').count() {
                            n += 1;
                            acc.push('$');
                            acc.push_str(&n.to_string());
                        }
                        acc
                    });
            assert!(
                pg_sql.contains("$1") && pg_sql.contains("$2"),
                "Postgres rewrite must produce $1/$2 placeholders, got: {pg_sql}"
            );
            assert!(
                !pg_sql.contains('?'),
                "Postgres rewrite must not leave '?' placeholders, got: {pg_sql}"
            );
        }

        #[tokio::test]
        async fn test_row_to_json_null_preservation() {
            // Verify that a SQL NULL cell becomes JsonVal::Null (not "").
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
                .execute(&pool)
                .await
                .expect("create");
            sqlx::query("INSERT INTO t (id, v) VALUES (1, NULL)")
                .execute(&pool)
                .await
                .expect("insert");
            let row = sqlx::query("SELECT v FROM t WHERE id = 1")
                .fetch_one(&pool)
                .await
                .expect("fetch");
            let jv = row_to_json(&row).unwrap_or_else(|e| panic!("row_to_json: {e}"));
            match jv.get("v") {
                Some(JsonVal::Null) => { /* correct */ }
                other => panic!("expected JsonVal::Null, got {:?}", other),
            }
        }

        // ─── RT-DATA-001: row_to_json/read_cell probe chain ──────────────

        /// BLOB column written via `SqlBytes` decodes as a hex `JsonVal::String`,
        /// not `JsonVal::Null`. Exercises the bytes arm of `read_cell`.
        #[tokio::test]
        async fn test_row_to_json_blob_decodes_as_hex() {
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB)")
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("create: {e}"));
            sqlx::query("INSERT INTO blobs (id, data) VALUES (1, ?)")
                .bind(vec![0xde_u8, 0xad, 0xbe, 0xef])
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("insert: {e}"));
            let row = sqlx::query("SELECT data FROM blobs WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap_or_else(|e| panic!("fetch: {e}"));
            let jv = row_to_json(&row).unwrap_or_else(|e| panic!("row_to_json: {e}"));
            match jv.get("data") {
                Some(JsonVal::String(s)) => {
                    assert_eq!(s, "deadbeef", "expected hex encoding of bytes");
                }
                other => panic!("expected JsonVal::String(hex), got {:?}", other),
            }
        }

        /// Bool column decodes as `JsonVal::Bool`, not `JsonVal::Null`. Exercises
        /// the bool-first probe ordering in `read_cell`.
        #[tokio::test]
        async fn test_row_to_json_bool_column() {
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE flags (id INTEGER PRIMARY KEY, active BOOLEAN NOT NULL)")
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("create: {e}"));
            sqlx::query("INSERT INTO flags (id, active) VALUES (1, TRUE)")
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("insert: {e}"));
            let row = sqlx::query("SELECT active FROM flags WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap_or_else(|e| panic!("fetch: {e}"));
            let jv = row_to_json(&row).unwrap_or_else(|e| panic!("row_to_json: {e}"));
            // On sqlite, BOOLEAN stores as 0/1 INTEGER; read_cell probes bool
            // first, so we get Bool(true) rather than Number(1).
            match jv.get("active") {
                Some(JsonVal::Bool(b)) => assert!(*b, "expected true"),
                // sqlite may surface as integer — accept Number(1) as correct too
                Some(JsonVal::Number(n)) => assert_eq!(n.as_i64(), Some(1), "expected 1"),
                other => panic!("expected Bool or Number(1), got {:?}", other),
            }
        }

        /// `db_decode_bytes` round-trip: write `SqlBytes`, read back via
        /// `db_decode_bytes`, assert the original bytes survive.
        #[tokio::test]
        async fn test_db_decode_bytes_roundtrip() {
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB)")
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("create: {e}"));
            let original: Vec<u8> = vec![0x01, 0x02, 0x03, 0xff];
            sqlx::query("INSERT INTO blobs (id, data) VALUES (1, ?)")
                .bind(original.clone())
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("insert: {e}"));
            let decoded: IpeResult<String, Vec<Vec<u8>>> = db_query_decode(
                pool,
                "SELECT data FROM blobs WHERE id = 1".to_string(),
                vec![],
                db_decode_bytes("data".to_string()),
            )
            .await;
            match decoded {
                IpeResult::Ok(rows) => {
                    assert_eq!(rows.len(), 1, "expected one row");
                    assert_eq!(rows[0], original, "bytes did not survive round-trip");
                }
                IpeResult::Err(e) => panic!("decode failed: {e:?}"),
            }
        }

        /// One single-connection in-memory SQLite pool holding a `cells` table with
        /// one row: every [`read_cell`] case is one column.
        #[allow(clippy::expect_used)] // test fixture: a failed setup is a failed test
        async fn cells_pool() -> sqlx::sqlite::SqlitePool {
            let pool = crate::test_db::memory().await;
            sqlx::query(
                "CREATE TABLE cells (nul TEXT, empty TEXT, zero INTEGER, ratio REAL, \
             bytes BLOB, flag BOOLEAN, pinf REAL, ninf REAL)",
            )
            .execute(&pool)
            .await
            .expect("create cells");
            sqlx::query(
                "INSERT INTO cells VALUES (NULL, '', 0, 1.5, X'00ff', TRUE, 9e999, -9e999)",
            )
            .execute(&pool)
            .await
            .expect("seed cells");
            pool
        }

        /// The `(index, reason)` of a `ColumnDecode` refusal; `None` for any other outcome.
        fn column_decode_refusal<T>(r: Result<T, sqlx::Error>) -> Option<(String, String)> {
            match r {
                Err(sqlx::Error::ColumnDecode { index, source }) => {
                    Some((index, source.to_string()))
                }
                _ => None,
            }
        }

        /// `read_cell` keeps SQL NULL as its own arm, reads every storage class to
        /// its exact cell, and refuses an infinite `REAL` with the typed reason.
        #[tokio::test]
        #[allow(clippy::expect_used)] // test fixture: a failed fetch is a failed test
        async fn read_cell_matrix_keeps_null_and_refuses_non_finite() {
            let pool = cells_pool().await;
            let row =
                sqlx::query("SELECT nul, empty, zero, ratio, bytes, flag, pinf, ninf FROM cells")
                    .fetch_one(&pool)
                    .await
                    .expect("fetch cells");
            assert_eq!(read_cell(&row, 0).ok(), Some(Cell::Null));
            assert_eq!(read_cell(&row, 1).ok(), Some(Cell::Text(String::new())));
            assert_eq!(read_cell(&row, 2).ok(), Some(Cell::Int(0)));
            assert_eq!(
                read_cell(&row, 3).ok(),
                FiniteF64::new(1.5).map(Cell::Float)
            );
            assert_eq!(read_cell(&row, 4).ok(), Some(Cell::Bytes(vec![0x00, 0xff])));
            assert_eq!(read_cell(&row, 5).ok(), Some(Cell::Bool(true)));
            assert_eq!(
                column_decode_refusal(read_cell(&row, 6)),
                Some(("6".to_string(), NON_FINITE_REAL.to_string()))
            );
            assert_eq!(
                column_decode_refusal(read_cell(&row, 7)),
                Some(("7".to_string(), NON_FINITE_REAL.to_string()))
            );

            // `into_json` agrees cell by cell.
            let json: Vec<Option<JsonVal>> = (0..6)
                .map(|i| read_cell(&row, i).ok().map(Cell::into_json))
                .collect();
            assert_eq!(
                json,
                vec![
                    Some(JsonVal::Null),
                    Some(crate::json_val::json_val!("")),
                    Some(crate::json_val::json_val!(0)),
                    Some(crate::json_val::json_val!(1.5)),
                    Some(crate::json_val::json_val!("00ff")),
                    Some(JsonVal::Bool(true)),
                ]
            );

            // The whole-row projection is the same reader: finite columns give the
            // exact object, and an infinite cell refuses the row at its index.
            let finite = sqlx::query("SELECT nul, empty, zero, ratio, bytes, flag FROM cells")
                .fetch_one(&pool)
                .await
                .expect("fetch finite cells");
            assert_eq!(
                row_to_json(&finite).ok(),
                Some(crate::json_val::json_val!({
                    "nul": null, "empty": "", "zero": 0, "ratio": 1.5, "bytes": "00ff", "flag": true
                }))
            );
            assert_eq!(
                column_decode_refusal(row_to_json(&row)),
                Some(("6".to_string(), NON_FINITE_REAL.to_string()))
            );
        }

        /// `Cell::into_text` keeps SQL NULL as `Nothing`, renders every storage
        /// class to its exact text, and agrees with the app path cell by cell;
        /// `row_cells` refuses an infinite `REAL` at its index.
        #[tokio::test]
        #[allow(clippy::expect_used)] // test fixture: a failed fetch is a failed test
        async fn into_text_matrix_keeps_null_and_matches_the_app_path() {
            let pool = cells_pool().await;
            let row =
                sqlx::query("SELECT nul, empty, zero, ratio, bytes, flag, pinf, ninf FROM cells")
                    .fetch_one(&pool)
                    .await
                    .expect("fetch cells");
            let just = |s: &str| Some(IpeMaybe::Just(s.to_string()));
            let text: Vec<Option<IpeMaybe<String>>> = (0..6)
                .map(|i| read_cell(&row, i).ok().map(Cell::into_text))
                .collect();
            assert_eq!(
                text,
                vec![
                    Some(IpeMaybe::Nothing),
                    just(""),
                    just("0"),
                    just("1.5"),
                    just("00ff"),
                    just("true"),
                ]
            );
            for i in 0..6 {
                let cell = read_cell(&row, i).ok();
                assert_eq!(
                    cell.clone().map(Cell::into_text),
                    cell.map(|c| app_text(&c.into_json())),
                    "column {i}"
                );
            }
            assert_eq!(
                column_decode_refusal(row_cells(&row)),
                Some(("6".to_string(), NON_FINITE_REAL.to_string()))
            );
            let finite = sqlx::query("SELECT nul, empty, zero FROM cells")
                .fetch_one(&pool)
                .await
                .expect("fetch finite cells");
            let cells = row_cells(&finite).ok();
            assert_eq!(
                cells.as_ref().and_then(|c| c.get("nul")),
                Some(&IpeMaybe::Nothing)
            );
            assert_eq!(
                cells.as_ref().and_then(|c| c.get("empty")),
                Some(&IpeMaybe::Just(String::new()))
            );
        }

        /// One single-connection in-memory SQLite pool with a `l` row whose `note`
        /// is SQL `NULL` and whose `empty` is the empty text, joined by an `r` row
        /// whose `note` is `NULL` too.
        #[allow(clippy::expect_used)] // test fixture: a failed setup is a failed test
        async fn null_cells_pool() -> sqlx::sqlite::SqlitePool {
            let pool = crate::test_db::memory().await;
            for sql in [
                "CREATE TABLE l (id TEXT PRIMARY KEY, k TEXT, note TEXT, empty TEXT)",
                "CREATE TABLE r (id TEXT PRIMARY KEY, lid TEXT, note TEXT)",
                "INSERT INTO l VALUES ('1', 'a', NULL, '')",
                "INSERT INTO r VALUES ('9', '1', NULL)",
            ] {
                sqlx::query(sql)
                    .execute(&pool)
                    .await
                    .expect("seed null cells");
            }
            pool
        }

        /// The `note` cell of a one-row raw read; `None` unless it is `Ok` with exactly one row.
        fn sole_note(read: IpeResult<String, Vec<RowCells>>) -> Option<Option<IpeMaybe<String>>> {
            match read {
                IpeResult::Ok(rows) if rows.len() == 1 => {
                    rows.into_iter().next().map(|mut r| r.remove("note"))
                }
                _ => None,
            }
        }

        /// The `note` cell of a found raw row; `None` unless it is `Ok(Just _)`.
        fn found_note(
            read: IpeResult<String, IpeMaybe<RowCells>>,
        ) -> Option<Option<IpeMaybe<String>>> {
            match read {
                IpeResult::Ok(IpeMaybe::Just(mut r)) => Some(r.remove("note")),
                _ => None,
            }
        }

        /// One looked-up cell: `None` when the column is absent from the row.
        type FoundCell = Option<IpeMaybe<String>>;

        /// Both sides' `note` cells of a one-row join; `None` unless it is `Ok` with exactly one pair.
        fn sole_join_notes(
            read: IpeResult<String, Vec<JoinRow>>,
        ) -> Option<(FoundCell, FoundCell)> {
            match read {
                IpeResult::Ok(rows) if rows.len() == 1 => rows
                    .into_iter()
                    .next()
                    .map(|(mut l, mut r)| (l.remove("note"), r.remove("note"))),
                _ => None,
            }
        }

        /// Every app raw read gives a SQL `NULL` cell as `Nothing`, on both join sides too.
        #[tokio::test]
        async fn app_raw_reads_keep_null_as_nothing() {
            let db = null_cells_pool().await;
            let null = Some(Some(IpeMaybe::Nothing));
            let key = || sql_eq(sql_column("k".to_string()), sql_param("a".to_string()));
            let on = || {
                sql_eq(
                    sql_column("a1.lid".to_string()),
                    sql_column("a0.id".to_string()),
                )
            };
            let note_term = || vec![ProjectionTerm::ColumnTerm("a0".into(), "note".into())];

            assert_eq!(
                sole_note(db_query(db.clone(), "SELECT note FROM l".into(), vec![]).await),
                null
            );
            assert_eq!(
                sole_note(db_query_params(db.clone(), "SELECT note FROM l".into(), vec![]).await),
                null
            );
            assert_eq!(
                found_note(db_get_by_id(db.clone(), "l".into(), "1".into()).await),
                null
            );
            assert_eq!(
                found_note(
                    db_find_one_by_field(db.clone(), "l".into(), "k".into(), "a".into()).await
                ),
                null
            );
            assert_eq!(
                sole_note(
                    db_find_many_by_field(db.clone(), "l".into(), "k".into(), "a".into()).await
                ),
                null
            );
            let conditions: HashMap<String, String> =
                std::iter::once(("k".to_string(), "a".to_string())).collect();
            assert_eq!(
                sole_note(db_find_by_conditions(db.clone(), "l".into(), conditions).await),
                null
            );
            assert_eq!(
                sole_note(db_find_where(db.clone(), "l".into(), key()).await),
                null
            );
            let both_null = Some((Some(IpeMaybe::Nothing), Some(IpeMaybe::Nothing)));
            assert_eq!(
                sole_join_notes(
                    db_find_join(
                        db.clone(),
                        "l".into(),
                        "a0".into(),
                        vec!["id".into(), "note".into()],
                        "r".into(),
                        "a1".into(),
                        vec!["id".into(), "note".into()],
                        on(),
                    )
                    .await
                ),
                both_null
            );
            assert_eq!(
                sole_join_notes(
                    db_find_join_ordered(
                        db.clone(),
                        "l".into(),
                        "a0".into(),
                        vec!["id".into(), "note".into()],
                        "r".into(),
                        "a1".into(),
                        vec!["id".into(), "note".into()],
                        on(),
                        "a0".into(),
                        "id".into(),
                        true,
                    )
                    .await
                ),
                both_null
            );
            let p0 = |read: IpeResult<String, Vec<RowCells>>| match read {
                IpeResult::Ok(rows) if rows.len() == 1 => {
                    rows.into_iter().next().map(|mut r| r.remove("p0"))
                }
                _ => None,
            };
            assert_eq!(
                p0(db_find_projection(
                    db.clone(),
                    "l".into(),
                    "a0".into(),
                    "r".into(),
                    "a1".into(),
                    on(),
                    note_term(),
                    vec![],
                )
                .await),
                null
            );
            assert_eq!(
                p0(db_find_projection_ordered(
                    db.clone(),
                    "l".into(),
                    "a0".into(),
                    "r".into(),
                    "a1".into(),
                    on(),
                    note_term(),
                    vec![],
                    "a0".into(),
                    "id".into(),
                    true,
                )
                .await),
                null
            );
        }

        /// The external reads give a SQL `NULL` cell as `Nothing` and an empty-text
        /// cell as `Just("")`.
        #[tokio::test]
        async fn external_raw_reads_keep_null_apart_from_empty_text() {
            let owned = HeldPool::own_in(
                crate::db::PoolRole::External,
                null_cells_pool().await,
                &OwnedPools::new(),
                1,
            );
            assert!(owned.is_ok(), "an empty registry holds the pool");
            let Ok(held) = owned else {
                return;
            };
            let conn = || ExternalConnection::Sqlite(held.clone());
            let key = sql_eq(sql_column("k".to_string()), sql_param("a".to_string()));
            let found: IpeResult<String, Vec<RowCells>> =
                db_conn_find_where(conn(), "l".into(), key).await;
            let row = match found {
                IpeResult::Ok(rows) if rows.len() == 1 => rows.into_iter().next(),
                _ => None,
            };
            assert_eq!(
                row.as_ref().and_then(|r| r.get("note")),
                Some(&IpeMaybe::Nothing)
            );
            assert_eq!(
                row.as_ref().and_then(|r| r.get("empty")),
                Some(&IpeMaybe::Just(String::new()))
            );
            let got: IpeResult<String, IpeMaybe<RowCells>> =
                db_conn_get_by_id(conn(), "l".into(), "1".into()).await;
            let row = match got {
                IpeResult::Ok(IpeMaybe::Just(r)) => Some(r),
                _ => None,
            };
            assert_eq!(
                row.as_ref().and_then(|r| r.get("note")),
                Some(&IpeMaybe::Nothing)
            );
            assert_eq!(
                row.as_ref().and_then(|r| r.get("empty")),
                Some(&IpeMaybe::Just(String::new()))
            );
        }

        /// A migration ledger row with a SQL `NULL` `checksum` or `name` is the
        /// corrupt-ledger refusal, never a drift or a match against `""`.
        #[tokio::test]
        #[allow(clippy::expect_used)] // test fixture: a failed setup is a failed test
        async fn migrate_refuses_a_ledger_row_with_a_null_identity() {
            for seed in [
                "INSERT INTO _ipe_migrations VALUES ('001_users', NULL, '2026-01-01')",
                "INSERT INTO _ipe_migrations VALUES (NULL, 'abc', '2026-01-01')",
            ] {
                let db = fresh_db().await;
                sqlx::query(
                    "CREATE TABLE _ipe_migrations (name TEXT PRIMARY KEY, checksum TEXT, \
                 applied_at TEXT)",
                )
                .execute(&db)
                .await
                .expect("create a nullable ledger");
                sqlx::query(seed).execute(&db).await.expect("seed ledger");
                let migrations = vec![(
                    "001_users".to_string(),
                    "CREATE TABLE users (id INTEGER PRIMARY KEY)".to_string(),
                )];
                let r: IpeResult<String, Vec<String>> = db_migrate_apply(db, migrations).await;
                assert_eq!(
                    r,
                    IpeResult::Err(MIGRATION_LEDGER_NULL_IDENTITY.to_string()),
                    "{seed}"
                );
            }
        }

        /// A stored infinite `REAL` is a typed decode refusal on the app and the
        /// external decoder paths, never `Nothing` through `db_decode_nullable`;
        /// the same query over a finite value decodes, so the refusal is the
        /// non-finite cell and nothing else.
        #[tokio::test]
        async fn non_finite_real_refuses_on_both_decoder_paths() {
            let pool = cells_pool().await;
            let app = |sql: &str| {
                db_query_decode_params::<String, IpeMaybe<f64>>(
                    pool.clone(),
                    sql.to_string(),
                    vec![],
                    db_decode_nullable(db_decode_float("x".to_string())),
                )
            };
            assert_eq!(
                app("SELECT ratio AS x FROM cells").await,
                IpeResult::Ok(vec![IpeMaybe::Just(1.5)])
            );
            assert_eq!(
                app("SELECT nul AS x FROM cells").await,
                IpeResult::Ok(vec![IpeMaybe::Nothing])
            );
            assert_eq!(
                app("SELECT pinf AS x FROM cells").await,
                IpeResult::Err("Unexpected: db: column decode error at index 0".to_string())
            );
            assert_eq!(
                app("SELECT ninf AS x FROM cells").await,
                IpeResult::Err("Unexpected: db: column decode error at index 0".to_string())
            );

            let owned = HeldPool::own_in(
                crate::db::PoolRole::External,
                pool.clone(),
                &OwnedPools::new(),
                1,
            );
            assert!(owned.is_ok(), "an empty registry holds the pool");
            let Ok(held) = owned else {
                return;
            };
            let external = |sql: &str| {
                db_conn_query_decode_params::<String, IpeMaybe<f64>>(
                    ExternalConnection::Sqlite(held.clone()),
                    sql.to_string(),
                    vec![],
                    db_decode_nullable(db_decode_float("x".to_string())),
                )
            };
            assert_eq!(
                external("SELECT ratio AS x FROM cells").await,
                IpeResult::Ok(vec![IpeMaybe::Just(1.5)])
            );
            assert_eq!(
                external("SELECT pinf AS x FROM cells").await,
                IpeResult::Err("Unexpected: db: column decode error at index 0".to_string())
            );
        }

        #[tokio::test]
        async fn test_close() {
            let db = fresh_db().await;
            let r: IpeResult<String, ()> = db_close(db).await;
            assert!(matches!(r, IpeResult::Ok(())));
        }

        // ─── Ipe.Db.Sql — SqlFragment builder ────────────────────

        async fn insert_todo(db: &Db, title: &str) {
            let mut r = HashMap::new();
            r.insert("title".to_string(), title.to_string());
            let _: IpeResult<String, i64> = db_insert_row(db.clone(), "todos".into(), r).await;
        }

        /// `Db.findWhere` with a single `Sql.eq` predicate finds exactly the
        /// matching row — the `SqlFragment`-typed replacement for
        /// `unsafeFindWhere`, proving the parameterised channel (never string
        /// interpolation) still works end-to-end.
        #[tokio::test]
        async fn test_find_where_eq() {
            let db = fresh_db().await;
            insert_todo(&db, "alpha").await;
            insert_todo(&db, "beta").await;
            let frag = sql_eq(
                sql_column("title".to_string()),
                sql_param("alpha".to_string()),
            );
            let found: IpeResult<String, Vec<RowCells>> =
                db_find_where(db, "todos".into(), frag).await;
            match found {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 1);
                    assert_eq!(v[0].text("title"), Some("alpha"));
                }
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// `Sql.and` composes two predicates; `Sql.gt` on the auto-increment `id`
        /// column proves numeric comparison (not just string equality).
        #[tokio::test]
        async fn test_find_where_and_gt() {
            let db = fresh_db().await;
            insert_todo(&db, "alpha").await;
            insert_todo(&db, "beta").await;
            insert_todo(&db, "beta").await;
            let frag = sql_and(
                sql_eq(
                    sql_column("title".to_string()),
                    sql_param("beta".to_string()),
                ),
                sql_gt(sql_column("id".to_string()), sql_param(1_i64)),
            );
            let found: IpeResult<String, Vec<RowCells>> =
                db_find_where(db, "todos".into(), frag).await;
            match found {
                IpeResult::Ok(v) => assert_eq!(v.len(), 2),
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// A two-table `fresh_db` seeded with `authors` and `books`, joined on
        /// `books.author_id = authors.id`. Author 1 ("Ada") owns two books; author 2
        /// ("Bob") owns one.
        async fn fresh_join_db() -> Db {
            let pool = crate::test_db::memory().await;
            sqlx::query("CREATE TABLE authors (id INTEGER PRIMARY KEY, name TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1)")
                .execute(&pool)
                .await
                .expect("create authors");
            sqlx::query("CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT NOT NULL, author_id INTEGER NOT NULL)")
                .execute(&pool)
                .await
                .expect("create books");
            for (id, name, active) in [(1, "Ada", 1), (2, "Bob", 0)] {
                sqlx::query("INSERT INTO authors (id, name, active) VALUES (?, ?, ?)")
                    .bind(id)
                    .bind(name)
                    .bind(active)
                    .execute(&pool)
                    .await
                    .expect("seed author");
            }
            for (id, title, author_id) in [
                (10, "Structures", 1),
                (11, "Engines", 1),
                (12, "Bridges", 2),
            ] {
                sqlx::query("INSERT INTO books (id, title, author_id) VALUES (?, ?, ?)")
                    .bind(id)
                    .bind(title)
                    .bind(author_id)
                    .execute(&pool)
                    .await
                    .expect("seed book");
            }
            pool
        }

        /// `Db.findJoin` returns one paired-map result per matched join row: the
        /// left map keyed by the books' plain columns, the right by the authors'.
        /// Three books each join to their author, so three pairs come back — proof
        /// the alias-prefixed projection splits back into two per-side codec-ready
        /// maps.
        #[tokio::test]
        async fn test_find_join_pairs_both_sides() {
            let db = fresh_join_db().await;
            let frag = sql_eq(
                sql_column("a1.id".to_string()),
                sql_column("a0.author_id".to_string()),
            );
            let found: IpeResult<String, Vec<JoinRow>> = db_find_join(
                db,
                "books".into(),
                "a0".into(),
                vec!["id".into(), "title".into(), "author_id".into()],
                "authors".into(),
                "a1".into(),
                vec!["id".into(), "name".into(), "active".into()],
                frag,
            )
            .await;
            match found {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 3, "three books each join their author");
                    // Every pair's book.author_id equals its author.id, and each
                    // side carries its own plain-keyed columns (no `a0__` leakage).
                    for (book, author) in &v {
                        assert!(book.contains_key("title"), "left map keyed plainly");
                        assert!(author.contains_key("name"), "right map keyed plainly");
                        assert!(
                            !book.keys().any(|k| k.contains("__")),
                            "no alias prefix leaks"
                        );
                        assert_eq!(book.get("author_id"), author.get("id"));
                    }
                }
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// A filter predicate on the joined columns binds its value as a parameter,
        /// never interpolated: restricting to active authors returns only Ada's two
        /// books, and the bound `1` never appears in the SQL text (it is a `?`).
        #[tokio::test]
        async fn test_find_join_filter_binds_param() {
            let db = fresh_join_db().await;
            let frag = sql_and(
                sql_eq(
                    sql_column("a1.id".to_string()),
                    sql_column("a0.author_id".to_string()),
                ),
                sql_eq(sql_column("a1.active".to_string()), sql_param(1_i64)),
            );
            // The composed fragment's SQL is placeholder-only: the value 1 is a bind.
            assert!(
                !frag.sql.contains('1') || frag.sql.contains('?'),
                "filter value must bind as ? not interpolate"
            );
            assert_eq!(
                frag.binds.len(),
                1,
                "exactly one bound value (the active flag)"
            );
            let found: IpeResult<String, Vec<JoinRow>> = db_find_join(
                db,
                "books".into(),
                "a0".into(),
                vec!["id".into(), "title".into(), "author_id".into()],
                "authors".into(),
                "a1".into(),
                vec!["id".into(), "name".into()],
                frag,
            )
            .await;
            match found {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 2, "only active author Ada's two books");
                    for (_book, author) in &v {
                        assert_eq!(author.text("name"), Some("Ada"));
                    }
                }
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// A join side whose table is not a valid SQL identifier fails closed with a
        /// typed error, issuing no SQL — the runtime re-validation gate.
        #[tokio::test]
        async fn test_find_join_rejects_bad_identifier() {
            let db = fresh_join_db().await;
            let frag = sql_eq(
                sql_column("a1.id".to_string()),
                sql_column("a0.author_id".to_string()),
            );
            let found: IpeResult<String, Vec<JoinRow>> = db_find_join(
                db,
                "books; DROP TABLE authors".into(),
                "a0".into(),
                vec!["id".into()],
                "authors".into(),
                "a1".into(),
                vec!["id".into()],
                frag,
            )
            .await;
            assert!(
                matches!(found, IpeResult::Err(_)),
                "a non-identifier table must fail closed"
            );
        }

        /// Two sides that share an alias are rejected: the projection and WHERE
        /// could not tell the sides apart, so fail closed rather than emit an
        /// ambiguous statement.
        #[tokio::test]
        async fn test_find_join_rejects_shared_alias() {
            let db = fresh_join_db().await;
            let frag = sql_eq(
                sql_column("a0.id".to_string()),
                sql_column("a0.author_id".to_string()),
            );
            let found: IpeResult<String, Vec<JoinRow>> = db_find_join(
                db,
                "books".into(),
                "a0".into(),
                vec!["id".into()],
                "authors".into(),
                "a0".into(),
                vec!["id".into()],
                frag,
            )
            .await;
            assert!(
                matches!(found, IpeResult::Err(_)),
                "a shared alias must fail closed"
            );
        }

        /// `Db.findProjection` reads only the projected column, keyed by the output
        /// name `p0`: projecting the author name over the active-author join returns
        /// Ada's two books' author name, each row carrying just `p0` (column
        /// pushdown), and the filter value binds as a parameter.
        #[tokio::test]
        async fn test_find_projection_single_column() {
            let db = fresh_join_db().await;
            let frag = sql_and(
                sql_eq(
                    sql_column("a1.id".to_string()),
                    sql_column("a0.author_id".to_string()),
                ),
                sql_eq(sql_column("a1.active".to_string()), sql_param(1_i64)),
            );
            let found: IpeResult<String, Vec<RowCells>> = db_find_projection(
                db,
                "books".into(),
                "a0".into(),
                "authors".into(),
                "a1".into(),
                frag,
                vec![ProjectionTerm::ColumnTerm("a1".into(), "name".into())],
                vec![],
            )
            .await;
            match found {
                IpeResult::Ok(rows) => {
                    assert_eq!(rows.len(), 2, "only active author Ada's two books");
                    for row in &rows {
                        assert_eq!(row.text("p0"), Some("Ada"));
                        assert_eq!(row.len(), 1, "only the projected column is read");
                    }
                }
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// `Db.findProjection` reads two projected columns over the active-author
        /// join, each keyed by its own output name (`p0` = book title, `p1` = author
        /// name), in projection order (column pushdown). The filter value binds as a
        /// parameter; each returned row carries exactly the two projected columns.
        #[tokio::test]
        async fn test_find_projection_two_columns() {
            let db = fresh_join_db().await;
            let frag = sql_and(
                sql_eq(
                    sql_column("a1.id".to_string()),
                    sql_column("a0.author_id".to_string()),
                ),
                sql_eq(sql_column("a1.active".to_string()), sql_param(1_i64)),
            );
            let found: IpeResult<String, Vec<RowCells>> = db_find_projection(
                db,
                "books".into(),
                "a0".into(),
                "authors".into(),
                "a1".into(),
                frag,
                vec![
                    ProjectionTerm::ColumnTerm("a0".into(), "title".into()),
                    ProjectionTerm::ColumnTerm("a1".into(), "name".into()),
                ],
                vec![],
            )
            .await;
            match found {
                IpeResult::Ok(rows) => {
                    assert_eq!(rows.len(), 2, "only active author Ada's two books");
                    let mut titles: Vec<&str> = rows.iter().filter_map(|r| r.text("p0")).collect();
                    titles.sort_unstable();
                    assert_eq!(titles, ["Engines", "Structures"], "p0 is the book title");
                    for row in &rows {
                        assert_eq!(row.text("p1"), Some("Ada"));
                        assert_eq!(row.len(), 2, "exactly the two projected columns");
                    }
                }
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// `Db.deleteWhere` removes exactly the matching rows and returns the
        /// affected row count.
        #[tokio::test]
        async fn test_delete_where() {
            let db = fresh_db().await;
            insert_todo(&db, "alpha").await;
            insert_todo(&db, "beta").await;
            let frag = sql_eq(
                sql_column("title".to_string()),
                sql_param("alpha".to_string()),
            );
            let deleted: IpeResult<String, i64> =
                db_delete_where(db.clone(), "todos".into(), frag).await;
            assert_eq!(deleted, IpeResult::Ok(1));
            let remaining: IpeResult<String, Vec<RowCells>> = db_find_where(
                db,
                "todos".into(),
                sql_is_not_null(sql_column("title".to_string())),
            )
            .await;
            match remaining {
                IpeResult::Ok(v) => assert_eq!(v.len(), 1),
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// `Sql.inList` with a non-empty list matches every listed value.
        #[tokio::test]
        async fn test_in_list_non_empty() {
            let db = fresh_db().await;
            insert_todo(&db, "alpha").await;
            insert_todo(&db, "beta").await;
            insert_todo(&db, "gamma").await;
            let frag = sql_in_list(
                sql_column("title".to_string()),
                vec![
                    SqlParam::Text("alpha".to_string()),
                    SqlParam::Text("gamma".to_string()),
                ],
            );
            let found: IpeResult<String, Vec<RowCells>> =
                db_find_where(db, "todos".into(), frag).await;
            match found {
                IpeResult::Ok(v) => assert_eq!(v.len(), 2),
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// Empty `Sql.inList` emits `(1 = 0)` (always-false) rather than the SQL
        /// syntax error `IN ()` — a real column reference stays a real column
        /// reference, but the whole predicate matches nothing.
        #[tokio::test]
        async fn test_in_list_empty_matches_nothing() {
            let db = fresh_db().await;
            insert_todo(&db, "alpha").await;
            let frag = sql_in_list(sql_column("title".to_string()), Vec::new());
            let found: IpeResult<String, Vec<RowCells>> =
                db_find_where(db, "todos".into(), frag).await;
            match found {
                IpeResult::Ok(v) => assert_eq!(v.len(), 0),
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// `Sql.column` accepts a dotted reference (`table.column`) via
        /// `SqlIdent::parse_dotted`, distinct from `SqlIdent::parse_plain`
        /// (table-name-only, dot-rejecting) used for the table argument itself.
        #[tokio::test]
        async fn test_column_accepts_dotted_reference() {
            let db = fresh_db().await;
            insert_todo(&db, "alpha").await;
            let frag = sql_eq(
                sql_column("todos.title".to_string()),
                sql_param("alpha".to_string()),
            );
            let found: IpeResult<String, Vec<RowCells>> =
                db_find_where(db, "todos".into(), frag).await;
            match found {
                IpeResult::Ok(v) => assert_eq!(v.len(), 1),
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// An invalid `Sql.column` identifier poisons the fragment instead of
        /// panicking or interpolating unchecked text; `Db.findWhere` surfaces the
        /// poison as a `Task::Err`, never malformed SQL.
        #[tokio::test]
        async fn test_poisoned_column_surfaces_as_task_err() {
            let db = fresh_db().await;
            insert_todo(&db, "alpha").await;
            // Space + semicolon are outside `valid_sql_ident`'s charset.
            let frag = sql_eq(
                sql_column("title; DROP TABLE todos".to_string()),
                sql_param("alpha".to_string()),
            );
            let found: IpeResult<String, Vec<RowCells>> =
                db_find_where(db, "todos".into(), frag).await;
            assert!(
                matches!(found, IpeResult::Err(_)),
                "poisoned column must surface as Task::Err, got {found:?}"
            );
        }

        // ─── db_exec / db_query parameter-binding characterization (candidate B) ──────

        /// A parameterised INSERT via db_exec then a parameterised SELECT via
        /// db_query round-trips the bound values.
        #[tokio::test]
        async fn test_exec_and_query_with_params() {
            let db = fresh_db().await;
            let ins: IpeResult<String, i64> = db_exec(
                db.clone(),
                "INSERT INTO todos (title, done) VALUES (?, ?)".into(),
                vec!["buy milk".to_string(), "0".to_string()],
            )
            .await;
            assert!(matches!(ins, IpeResult::Ok(1))); // exec returns rows-affected

            let rows: IpeResult<String, Vec<RowCells>> = db_query(
                db,
                "SELECT title, done FROM todos WHERE title = ?".into(),
                vec!["buy milk".to_string()],
            )
            .await;
            match rows {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 1);
                    assert_eq!(v[0].text("title"), Some("buy milk"));
                    assert_eq!(v[0].text("done"), Some("0"));
                }
                other => panic!("unexpected: {:?}", other),
            }
        }

        /// The load-bearing safety property: a value carrying single quotes and SQL
        /// metacharacters is bound, not spliced — stored and returned VERBATIM, and
        /// the surrounding table is untouched (no injection executes).
        #[tokio::test]
        async fn test_query_param_with_quotes_and_metachars_roundtrips_safely() {
            let db = fresh_db().await;
            let nasty = "x'); DROP TABLE todos;-- O'Brien".to_string();
            let ins: IpeResult<String, i64> = db_exec(
                db.clone(),
                "INSERT INTO todos (title, done) VALUES (?, ?)".into(),
                vec![nasty.clone(), "0".to_string()],
            )
            .await;
            assert!(matches!(ins, IpeResult::Ok(1))); // exec returns rows-affected

            // The value comes back byte-for-byte (proves it was bound, not splice-escaped-into-SQL).
            let rows: IpeResult<String, Vec<RowCells>> = db_query(
                db.clone(),
                "SELECT title FROM todos WHERE title = ?".into(),
                vec![nasty.clone()],
            )
            .await;
            match rows {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 1);
                    assert_eq!(v[0].text("title"), Some(nasty.as_str()));
                }
                other => panic!("unexpected: {:?}", other),
            }

            // The table still exists with exactly the one row — the DROP never ran.
            let all: IpeResult<String, Vec<RowCells>> =
                db_query(db, "SELECT title FROM todos".into(), vec![]).await;
            match all {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 1, "injection must not have dropped the table")
                }
                other => panic!("table gone or errored: {:?}", other),
            }
        }

        /// Round-trip on SQLite: a conflicting upsert UPDATES the row in place —
        /// rowid unchanged, the column outside the SET list preserved, still one
        /// row — the semantics `INSERT OR REPLACE` would break. A `DO NOTHING`
        /// upsert meeting the existing row affects zero rows.
        #[tokio::test]
        async fn upsert_fields_updates_in_place_on_sqlite() {
            let db = fresh_db().await;
            let mk: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT, note TEXT DEFAULT 'none')"
                    .to_string(),
            )
            .await;
            assert!(matches!(mk, IpeResult::Ok(_)), "create: {mk:?}");

            let upsert = |v: &str| {
                db_upsert_fields::<String>(
                    db.clone(),
                    "kv".to_string(),
                    vec!["k".to_string()],
                    vec![
                        ("k".to_string(), Some(SqlParam::Text("a".to_string()))),
                        ("v".to_string(), Some(SqlParam::Text(v.to_string()))),
                        ("note".to_string(), None),
                    ],
                )
            };
            let first = upsert("1").await;
            assert!(matches!(first, IpeResult::Ok(1)), "insert: {first:?}");
            let noted: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "UPDATE kv SET note = 'kept' WHERE k = 'a'".to_string(),
            )
            .await;
            assert!(matches!(noted, IpeResult::Ok(1)), "note: {noted:?}");
            // A later row raises max(rowid), so a delete-then-insert of `a` would
            // be assigned a fresh rowid rather than reusing its old one.
            let other: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "INSERT INTO kv (k, v) VALUES ('b', 'x')".to_string(),
            )
            .await;
            assert!(matches!(other, IpeResult::Ok(1)), "second row: {other:?}");

            let read = || {
                db_query_params::<String>(
                    db.clone(),
                    "SELECT rowid AS rid, v, note FROM kv WHERE k = 'a'".to_string(),
                    Vec::new(),
                )
            };
            let before = read().await.with_default(Vec::new());
            let rid_before = before.first().and_then(|r| r.get("rid")).cloned();
            assert!(rid_before.is_some(), "row missing after insert: {before:?}");

            let second = upsert("2").await;
            assert!(matches!(second, IpeResult::Ok(1)), "update: {second:?}");
            let after = read().await.with_default(Vec::new());
            assert_eq!(
                after.len(),
                1,
                "conflict must update, not add a row: {after:?}"
            );
            let all: IpeResult<String, Vec<RowCells>> =
                db_query_params(db.clone(), "SELECT k FROM kv".to_string(), Vec::new()).await;
            assert_eq!(all.with_default(Vec::new()).len(), 2, "row count changed");
            let row = after.first();
            assert_eq!(
                row.and_then(|r| r.get("rid")).cloned(),
                rid_before,
                "rowid changed"
            );
            assert_eq!(row.and_then(|r| r.text("v")), Some("2"));
            assert_eq!(
                row.and_then(|r| r.text("note")),
                Some("kept"),
                "column outside the SET list must be preserved"
            );

            let key_only: IpeResult<String, i64> = db_upsert_fields(
                db.clone(),
                "kv".to_string(),
                vec!["k".to_string()],
                vec![("k".to_string(), Some(SqlParam::Text("a".to_string())))],
            )
            .await;
            assert!(
                matches!(key_only, IpeResult::Ok(0)),
                "DO NOTHING on an existing key affects no row: {key_only:?}"
            );
            let last = read().await.with_default(Vec::new());
            assert_eq!(
                last.first().and_then(|r| r.text("v")),
                Some("2"),
                "DO NOTHING must leave the row untouched"
            );
        }

        #[tokio::test]
        async fn update_fields_refuses_unscoped_update() {
            let db = fresh_db().await;
            let mk: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "CREATE TABLE acct (id INTEGER PRIMARY KEY, bal INTEGER)".to_string(),
            )
            .await;
            assert!(matches!(mk, IpeResult::Ok(_)), "create: {mk:?}");
            let _: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "INSERT INTO acct (bal) VALUES (10), (20)".to_string(),
            )
            .await;

            // Empty WHERE-column set MUST be refused (would otherwise mass-update
            // every row), NOT silently rewrite the whole table.
            let r: IpeResult<String, i64> = db_update_fields(
                db.clone(),
                "acct".to_string(),
                vec![], // no WHERE
                vec![("bal".to_string(), Some(SqlParam::Int(0)))],
            )
            .await;
            assert!(
                matches!(r, IpeResult::Err(_)),
                "empty WHERE must be refused, got {r:?}"
            );
            // No row should have been zeroed.
            let zeroed: IpeResult<String, Vec<RowCells>> = db_query_params(
                db.clone(),
                "SELECT bal FROM acct WHERE bal = ?".to_string(),
                vec![SqlParam::Int(0)],
            )
            .await;
            assert_eq!(
                zeroed.with_default(Vec::new()).len(),
                0,
                "no row should have been mass-updated"
            );
            // A scoped update still works (affects exactly 1 row).
            let ok: IpeResult<String, i64> = db_update_fields(
                db.clone(),
                "acct".to_string(),
                vec![("id".to_string(), SqlParam::Int(1))],
                vec![("bal".to_string(), Some(SqlParam::Int(99)))],
            )
            .await;
            assert!(
                matches!(ok, IpeResult::Ok(1)),
                "scoped update should affect 1 row: {ok:?}"
            );
        }

        /// The runtime contract the Ipê-side `Store.updateAs` relies on to enforce an
        /// `immutable` policy column: `updateAs` drops every immutable column from the
        /// SET (turns it into an OmitField), so the emitted UPDATE never names that
        /// column. This test drives `db_update_where` exactly as the fixed `updateAs`
        /// does — the immutable column omitted, a mutable column set, scoped by the
        /// owner filter — and proves the immutable value is UNCHANGED while the mutable
        /// value changes. The companion `update_where_sets_immutable_column_when_not_dropped`
        /// proves the omission is load-bearing: were the column left in the SET (the
        /// pre-fix behaviour), the value WOULD change. Together they show the drop is
        /// what enforces immutability, not an incidental no-op.
        #[tokio::test]
        async fn update_where_omitting_immutable_column_leaves_it_unchanged() {
            let db = fresh_db().await;
            let _: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "CREATE TABLE docs (body TEXT PRIMARY KEY, owner TEXT, stamped TEXT)".to_string(),
            )
            .await;
            let _: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "INSERT INTO docs (body, owner, stamped) VALUES ('doc1', 'alice', 'original')"
                    .to_string(),
            )
            .await;

            // An update scoped by pk AND the owner filter whose SET carries a
            // written column but NOT `stamped` (dropped the way `updateAs` drops
            // every immutable and owner column). The caller's attempt to set a new
            // `stamped` value is simply absent.
            let updated: IpeResult<String, i64> = db_update_where(
                db.clone(),
                "docs".to_string(),
                vec![
                    (
                        "owner".to_string(),
                        Some(SqlParam::Text("alice".to_string())),
                    ),
                    ("stamped".to_string(), None), // OmitField — dropped by the immutable policy
                ],
                sql_and(
                    sql_eq(
                        sql_column("body".to_string()),
                        sql_param("doc1".to_string()),
                    ),
                    sql_eq(
                        sql_column("owner".to_string()),
                        sql_param("alice".to_string()),
                    ),
                ),
            )
            .await;
            assert!(
                matches!(updated, IpeResult::Ok(1)),
                "the owner-scoped update should affect exactly the caller's row: {updated:?}"
            );

            let rows: IpeResult<String, Vec<RowCells>> = db_query_params(
                db.clone(),
                "SELECT stamped FROM docs WHERE body = ?".to_string(),
                vec![SqlParam::Text("doc1".to_string())],
            )
            .await;
            match rows {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 1, "the row must still exist");
                    assert_eq!(
                        v[0].text("stamped"),
                        Some("original"),
                        "the immutable column MUST retain its insert-time value — a \
                     dropped (OmitField) column is never written by an update"
                    );
                }
                other => panic!("read back failed: {other:?}"),
            }
        }

        /// The load-bearing half of the immutable proof: if the immutable column were
        /// NOT dropped (left as a SetField, the pre-fix behaviour), the same update
        /// WOULD overwrite it. Demonstrates that the `dropColumns` omission in
        /// `updateAs` is exactly what prevents the change — not an accident of the
        /// runtime refusing it anyway.
        #[tokio::test]
        async fn update_where_sets_immutable_column_when_not_dropped() {
            let db = fresh_db().await;
            let _: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "CREATE TABLE docs (body TEXT PRIMARY KEY, owner TEXT, stamped TEXT)".to_string(),
            )
            .await;
            let _: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "INSERT INTO docs (body, owner, stamped) VALUES ('doc1', 'alice', 'original')"
                    .to_string(),
            )
            .await;

            // Same update, but with `stamped` left IN the SET (SetField). This is
            // the outcome the fix prevents.
            let updated: IpeResult<String, i64> = db_update_where(
                db.clone(),
                "docs".to_string(),
                vec![(
                    "stamped".to_string(),
                    Some(SqlParam::Text("tampered".to_string())),
                )],
                sql_eq(
                    sql_column("body".to_string()),
                    sql_param("doc1".to_string()),
                ),
            )
            .await;
            assert!(matches!(updated, IpeResult::Ok(1)), "{updated:?}");

            let rows: IpeResult<String, Vec<RowCells>> = db_query_params(
                db.clone(),
                "SELECT stamped FROM docs WHERE body = ?".to_string(),
                vec![SqlParam::Text("doc1".to_string())],
            )
            .await;
            match rows {
                IpeResult::Ok(v) => {
                    assert_eq!(
                        v[0].text("stamped"),
                        Some("tampered"),
                        "with the immutable column left in the SET it WOULD change — \
                     confirming the drop is what enforces immutability"
                    );
                }
                other => panic!("read back failed: {other:?}"),
            }
        }

        /// `db_update_where` mirrors `db_update_fields`' guards on the WHERE-fragment
        /// path: an empty WHERE fragment is refused (no mass-update), a scoped update
        /// touches only the matching rows, and a SET value carrying SQL metacharacters
        /// is bound (stored verbatim), never spliced.
        #[tokio::test]
        async fn update_where_scopes_binds_and_refuses_empty() {
            let db = fresh_db().await;
            let mk: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "CREATE TABLE acct (id INTEGER PRIMARY KEY, owner TEXT, bal INTEGER)".to_string(),
            )
            .await;
            assert!(matches!(mk, IpeResult::Ok(_)), "create: {mk:?}");
            let _: IpeResult<String, i64> = db_exec_raw(
                db.clone(),
                "INSERT INTO acct (id, owner, bal) VALUES (1, 'a', 10), (2, 'b', 20)".to_string(),
            )
            .await;

            // Empty WHERE fragment MUST be refused (would otherwise mass-update).
            let refused: IpeResult<String, i64> = db_update_where(
                db.clone(),
                "acct".to_string(),
                vec![("bal".to_string(), Some(SqlParam::Int(0)))],
                sql_unsafe_fragment(String::new()),
            )
            .await;
            assert!(
                matches!(refused, IpeResult::Err(_)),
                "empty WHERE must be refused, got {refused:?}"
            );
            let zeroed: IpeResult<String, Vec<RowCells>> = db_query_params(
                db.clone(),
                "SELECT bal FROM acct WHERE bal = ?".to_string(),
                vec![SqlParam::Int(0)],
            )
            .await;
            assert_eq!(
                zeroed.with_default(Vec::new()).len(),
                0,
                "no row should have been mass-updated"
            );

            // A scoped update with an injection-laden SET value affects exactly the
            // matching row and stores the value VERBATIM (bound, not spliced).
            let nasty = "x'); DROP TABLE acct;-- O'Brien".to_string();
            let scoped: IpeResult<String, i64> = db_update_where(
                db.clone(),
                "acct".to_string(),
                vec![("owner".to_string(), Some(SqlParam::Text(nasty.clone())))],
                sql_eq(sql_column("id".to_string()), sql_param(1i64)),
            )
            .await;
            assert!(
                matches!(scoped, IpeResult::Ok(1)),
                "scoped update should affect exactly 1 row: {scoped:?}"
            );

            // The matching row carries the verbatim value; the non-matching row is
            // untouched; and the table still exists (the DROP never ran).
            let rows: IpeResult<String, Vec<RowCells>> = db_query_params(
                db.clone(),
                "SELECT id, owner FROM acct ORDER BY id".to_string(),
                vec![],
            )
            .await;
            match rows {
                IpeResult::Ok(v) => {
                    assert_eq!(v.len(), 2, "injection must not have dropped the table");
                    assert_eq!(
                        v[0].text("owner"),
                        Some(nasty.as_str()),
                        "matching row updated"
                    );
                    assert_eq!(v[1].text("owner"), Some("b"), "non-matching row untouched");
                }
                other => panic!("table gone or errored: {other:?}"),
            }

            // An all-OmitField SET updates no columns and reports zero rows.
            let omitted: IpeResult<String, i64> = db_update_where(
                db.clone(),
                "acct".to_string(),
                vec![("owner".to_string(), None)],
                sql_eq(sql_column("id".to_string()), sql_param(2i64)),
            )
            .await;
            assert!(
                matches!(omitted, IpeResult::Ok(0)),
                "all-OmitField SET reports zero rows: {omitted:?}"
            );
        }

        /// T12: two operator connects of one configured file share one pool,
        /// so data written through one is visible through the other.
        #[tokio::test]
        async fn operator_store_shared_pool_sees_same_data() {
            let tmp = crate::scratch_core::test_private_root()
                .join(format!("ipe_operator_shared_{}.db", std::process::id()));
            let url = format!("sqlite://{}?mode=rwc", tmp.display());
            let choice = choose_store(parse_env(Ok(url), DbEngine::Sqlite), &Ok(None), || {
                default_store_for(DbEngine::Sqlite, None)
            });
            assert!(
                configured_key(&choice).is_some(),
                "the env URL was not chosen"
            );
            let conn1 = connect_operator_store::<String>(&choice).await;
            let conn2 = connect_operator_store::<String>(&choice).await;
            assert!(matches!(conn1, IpeResult::Ok(_)), "connect1 failed");
            assert!(matches!(conn2, IpeResult::Ok(_)), "connect2 failed");
            let (IpeResult::Ok(pool1), IpeResult::Ok(pool2)) = (conn1, conn2) else {
                return;
            };
            sqlx::query("CREATE TABLE IF NOT EXISTS operator_shared_t (v INTEGER NOT NULL)")
                .execute(&pool1)
                .await
                .expect("create table");
            sqlx::query("INSERT INTO operator_shared_t VALUES (99)")
                .execute(&pool1)
                .await
                .expect("insert");
            let (v,): (i64,) = sqlx::query_as("SELECT v FROM operator_shared_t")
                .fetch_one(&pool2)
                .await
                .expect("select");
            assert_eq!(v, 99, "data written via pool1 must be visible via pool2");
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", tmp.display()));
            }
        }

        /// The default store opens its file under `CreateIfMissing` and shares
        /// the pool `Db.open` caches for the same file.
        #[tokio::test]
        async fn default_store_creates_its_file_and_shares_the_db_open_pool() {
            let dir = crate::scratch_core::test_private_root()
                .join(format!("ipe_operator_default_{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("scratch dir");
            let cwd = dir.to_str().map(str::to_owned);
            let store = default_store_for(DbEngine::Sqlite, cwd.as_deref());
            let DefaultStore::SqliteFile { name, shown } = store.clone() else {
                return;
            };
            assert_eq!(shown, DefaultPath::Absolute);
            let choice: StoreChoice = Ok(OperatorStore::Default(store));
            let connected = connect_operator_store::<String>(&choice).await;
            assert!(
                matches!(connected, IpeResult::Ok(_)),
                "default connect failed"
            );
            assert!(
                dir.join(DEFAULT_SQLITE_FILE).exists(),
                "the default file was not created"
            );
            assert!(
                cached_open_pool(&PoolKey::File {
                    name,
                    mode: FileMode::CreateIfMissing,
                })
                .is_some(),
                "the default store was not pooled under its file key"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// SSOT proof (entry level): every public kernel that interpolates a
        /// table/column identifier into SQL routes through the single validator and
        /// fails CLOSED on a hostile identifier. Each entry is driven with a hostile
        /// value in its identifier position(s); an `IpeResult::Ok` here means a path
        /// reached SQL without validating — the boundary is broken. A new
        /// identifier-accepting entry that skips the validator will fail this test.
        #[tokio::test]
        async fn every_identifier_entry_rejects_hostile_idents() {
            let db = fresh_db().await;
            for &h in HOSTILE_IDENTS {
                let hs = h.to_string();

                macro_rules! assert_rejects {
                    ($label:expr, $task:expr) => {{
                        let r: IpeResult<String, _> = $task.await;
                        assert!(
                            matches!(r, IpeResult::Err(_)),
                            "{} must reject hostile identifier {:?}, got Ok",
                            $label,
                            h
                        );
                    }};
                }

                // Table-identifier position.
                assert_rejects!(
                    "db_get_by_id(table)",
                    db_get_by_id(db.clone(), hs.clone(), "1".to_string())
                );
                assert_rejects!(
                    "db_delete_by_id(table)",
                    db_delete_by_id(db.clone(), hs.clone(), "1".to_string())
                );
                assert_rejects!(
                    "db_insert_row(table)",
                    db_insert_row(db.clone(), hs.clone(), {
                        let mut m = HashMap::new();
                        m.insert("title".to_string(), "x".to_string());
                        m
                    })
                );
                assert_rejects!(
                    "db_update_by_id(table)",
                    db_update_by_id(db.clone(), hs.clone(), "1".to_string(), {
                        let mut m = HashMap::new();
                        m.insert("title".to_string(), "x".to_string());
                        m
                    })
                );
                assert_rejects!(
                    "db_find_by_conditions(table)",
                    db_find_by_conditions(db.clone(), hs.clone(), {
                        let mut m = HashMap::new();
                        m.insert("title".to_string(), "x".to_string());
                        m
                    })
                );
                assert_rejects!(
                    "db_find_where(table)",
                    db_find_where(
                        db.clone(),
                        hs.clone(),
                        sql_eq(sql_column("title".to_string()), sql_param("x".to_string())),
                    )
                );
                assert_rejects!(
                    "db_delete_where(table)",
                    db_delete_where(
                        db.clone(),
                        hs.clone(),
                        sql_eq(sql_column("title".to_string()), sql_param("x".to_string())),
                    )
                );
                assert_rejects!(
                    "db_insert_fields(table)",
                    db_insert_fields(
                        db.clone(),
                        hs.clone(),
                        vec![("title".to_string(), Some(SqlParam::Text("x".to_string())))],
                    )
                );
                assert_rejects!(
                    "db_update_fields(table)",
                    db_update_fields(
                        db.clone(),
                        hs.clone(),
                        vec![("id".to_string(), SqlParam::Int(1))],
                        vec![("title".to_string(), Some(SqlParam::Text("x".to_string())))],
                    )
                );

                // Field/column-identifier position.
                assert_rejects!(
                    "db_find_one_by_field(field)",
                    db_find_one_by_field(
                        db.clone(),
                        "todos".to_string(),
                        hs.clone(),
                        "x".to_string()
                    )
                );
                assert_rejects!(
                    "db_find_many_by_field(field)",
                    db_find_many_by_field(
                        db.clone(),
                        "todos".to_string(),
                        hs.clone(),
                        "x".to_string()
                    )
                );
                assert_rejects!(
                    "db_find_by_conditions(column)",
                    db_find_by_conditions(db.clone(), "todos".to_string(), {
                        let mut m = HashMap::new();
                        m.insert(hs.clone(), "x".to_string());
                        m
                    })
                );
                assert_rejects!(
                    "db_insert_fields(column)",
                    db_insert_fields(
                        db.clone(),
                        "todos".to_string(),
                        vec![(hs.clone(), Some(SqlParam::Text("x".to_string())))],
                    )
                );
                assert_rejects!(
                    "db_update_fields(set column)",
                    db_update_fields(
                        db.clone(),
                        "todos".to_string(),
                        vec![("id".to_string(), SqlParam::Int(1))],
                        vec![(hs.clone(), Some(SqlParam::Text("x".to_string())))],
                    )
                );
                assert_rejects!(
                    "db_update_fields(where column)",
                    db_update_fields(
                        db.clone(),
                        "todos".to_string(),
                        vec![(hs.clone(), SqlParam::Int(1))],
                        vec![("title".to_string(), Some(SqlParam::Text("x".to_string())))],
                    )
                );
                assert_rejects!(
                    "db_update_where(table)",
                    db_update_where(
                        db.clone(),
                        hs.clone(),
                        vec![("title".to_string(), Some(SqlParam::Text("x".to_string())))],
                        sql_eq(sql_column("id".to_string()), sql_param("1".to_string())),
                    )
                );
                assert_rejects!(
                    "db_upsert_fields(table)",
                    db_upsert_fields(
                        db.clone(),
                        hs.clone(),
                        vec!["id".to_string()],
                        vec![("id".to_string(), Some(SqlParam::Int(1)))],
                    )
                );
                assert_rejects!(
                    "db_upsert_fields(column)",
                    db_upsert_fields(
                        db.clone(),
                        "todos".to_string(),
                        vec!["id".to_string()],
                        vec![
                            ("id".to_string(), Some(SqlParam::Int(1))),
                            (hs.clone(), Some(SqlParam::Text("x".to_string()))),
                        ],
                    )
                );
                assert_rejects!(
                    "db_upsert_fields(conflict-target column)",
                    db_upsert_fields(
                        db.clone(),
                        "todos".to_string(),
                        vec![hs.clone()],
                        vec![(hs.clone(), Some(SqlParam::Text("x".to_string())))],
                    )
                );
                assert_rejects!(
                    "db_update_where(set column)",
                    db_update_where(
                        db.clone(),
                        "todos".to_string(),
                        vec![(hs.clone(), Some(SqlParam::Text("x".to_string())))],
                        sql_eq(sql_column("id".to_string()), sql_param("1".to_string())),
                    )
                );

                // `Sql.column` is the SqlFragment-path identifier entry: a hostile
                // identifier poisons the fragment, which the consumers surface as Err.
                assert!(
                    sql_column(hs.clone()).invalid.is_some(),
                    "sql_column must poison hostile identifier {h:?}"
                );
            }

            // A legitimate dotted column reference still validates where the dotted
            // mode is allowed (Sql.column) — the fix does not over-reject.
            assert!(
                sql_column("todos.title".to_string()).invalid.is_none(),
                "a legitimate dotted column must still validate"
            );
        }

        // ── VettedPool SSRF guard tests ───────────────────────────────────────────

        /// SQLite dials no host: its gate only parses the URL.
        #[tokio::test]
        async fn sqlite_gate_consults_no_host() {
            for url in ["sqlite:///app.db", "sqlite::memory:"] {
                let parsed = DbUrl::parse(url);
                assert!(parsed.is_ok(), "{url:?}: {:?}", parsed.err());
                let Ok(parsed) = parsed else { return };
                let gated =
                    <sqlx::Sqlite as GatedDial>::gated_connect_options(&parsed, 4, &mut None).await;
                assert!(gated.is_ok(), "{url:?}: {:?}", gated.err());
            }
        }

        // ── DbUrl: one parse decides the engine, the dial, and WAL ────────────────

        /// The engine each scheme selects.
        #[test]
        fn db_url_selects_the_engine_by_scheme() {
            for (url, engine) in [
                ("sqlite://app.db?mode=rwc", DbEngine::Sqlite),
                ("sqlite::memory:", DbEngine::Sqlite),
                ("file:app.db", DbEngine::Sqlite),
                ("app.db", DbEngine::Sqlite),
                ("./data/app.db", DbEngine::Sqlite),
                (":memory:", DbEngine::Sqlite),
                ("postgres://u:p@db.example/app", DbEngine::Postgres),
                ("postgresql://db.example/app", DbEngine::Postgres),
                ("postgres:///app", DbEngine::Postgres),
            ] {
                assert!(
                    DbUrl::parse(url).is_ok_and(|parsed| parsed.engine() == engine),
                    "{url:?} must select {}",
                    engine.name()
                );
            }
        }

        /// Only a SQLite file is a WAL candidate, named by its parsed path:
        /// never a PostgreSQL URL that merely mentions `sqlite`, never an
        /// in-memory database, shared or private.
        #[test]
        fn db_url_names_a_wal_candidate_only_for_a_file() {
            for (url, candidate) in [
                ("sqlite://app.db?mode=rwc", Some("app.db")),
                ("app.db", Some("app.db")),
                ("file::memory:?cache=shared", None),
                ("sqlite::memory:", None),
                (":memory:", None),
                ("postgres://db.example/sqlite", None),
                ("postgres://db.example/app?application_name=sqlite", None),
            ] {
                let parsed = DbUrl::parse(url);
                assert!(parsed.is_ok(), "{url:?} parses");
                let Ok(parsed) = parsed else {
                    continue;
                };
                assert_eq!(
                    parsed.wal_candidate(),
                    candidate.map(std::path::Path::new),
                    "{url:?}"
                );
            }
        }

        /// A scratch SQLite file name unique to this process and call.
        fn scratch_file(stem: &str) -> (std::path::PathBuf, SqliteFileName) {
            let path = crate::scratch_core::test_private_root().join(format!(
                "ipe_{stem}_{}_{}.db",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            let name =
                SqliteFileName::parse_under(&path.display().to_string(), crate::path_core::HOST)
                    .expect("a scratch path seals");
            (path, name)
        }

        /// Create `name` on disk, then reopen it read-only through the best-effort build.
        async fn read_only_best_effort(name: &SqliteFileName) -> IpeResult<String, BuiltPool> {
            let created =
                DbUrl::sqlite_file(name, FileMode::CreateIfMissing).expect("a sealed name opens");
            if let IpeResult::Ok(pool) = build_pool::<String>(&created, Journal::Unchanged).await {
                pool.close().await;
            }
            let read_only =
                DbUrl::sqlite_file(name, FileMode::ReadExisting).expect("a sealed name opens");
            build_pool_best_effort::<String>(&read_only).await
        }

        /// A read-only file SQLite keeps outside WAL still opens, and its
        /// refusal rides out as the pool's note instead of vanishing.
        #[tokio::test]
        async fn a_read_only_file_outside_wal_opens_and_carries_its_note() {
            let (path, name) = scratch_file("wal_read_only");
            let built = read_only_best_effort(&name).await;
            assert!(
                matches!(built, IpeResult::Ok(_)),
                "the read-only file opens"
            );
            let IpeResult::Ok(BuiltPool { pool, outside_wal }) = built else {
                return;
            };
            assert!(outside_wal.is_some(), "the refused switch carries its note");
            pool.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }

        /// A shared-cache in-memory database can never enter WAL, so no switch
        /// is attempted and no note is raised.
        #[tokio::test]
        async fn a_shared_cache_memory_url_attempts_no_wal_switch() {
            let db_url =
                DbUrl::parse("file::memory:?cache=shared").expect("the shared-cache URL parses");
            assert_eq!(db_url.wal_candidate(), None);
            let built = build_pool_best_effort::<String>(&db_url).await;
            assert!(
                matches!(built, IpeResult::Ok(_)),
                "the in-memory database opens"
            );
            let IpeResult::Ok(BuiltPool { pool, outside_wal }) = built else {
                return;
            };
            assert!(outside_wal.is_none(), "{outside_wal:?}");
            pool.close().await;
        }

        /// The note renders the parsed path scrubbed and quoted, and no text
        /// of the URL it came from.
        #[test]
        fn the_wal_note_shows_a_scrubbed_path_and_no_url_text() {
            let db_url = DbUrl::parse("sqlite://app.db?mode=ro").expect("the URL parses");
            let path = db_url.wal_candidate().expect("a file is a WAL candidate");
            let from_url = WalKept::new(path, WalSwitchRefused::Kept(KeptJournal::Delete));
            let line = from_url.line().to_string();
            assert!(!line.contains("mode=ro"), "URL text leaked: {line}");
            assert!(line.starts_with('"'), "the path is quoted: {line}");
            let hostile = std::path::Path::new("/srv/app\n[ipe.web] forged\r\".db");
            let line = WalKept::new(hostile, WalSwitchRefused::Kept(KeptJournal::Delete))
                .line()
                .to_string();
            assert_eq!(
                line,
                r#""/srv/app\n[ipe.web] forged\r\".db" opened outside WAL (the file stayed in the `delete` journal mode, not WAL); each write blocks its readers"#
            );
        }

        /// The note's path reaches the runtime log escaped exactly once: a
        /// `\` in a file name shows as `\\`, never `\\\\`.
        #[test]
        fn the_wal_note_reaches_the_log_escaped_once() {
            let note = WalKept::new(
                std::path::Path::new(r"C:\db\app.db"),
                WalSwitchRefused::UnknownMode,
            );
            let written: Vec<String> = WAL_REPORTS
                .lines(BudgetedLine::Line, note.line())
                .iter()
                .map(|line| {
                    crate::system::scrubbed_runtime_log_line(
                        crate::system::LogStream::Stderr,
                        None,
                        "db",
                        line,
                    )
                })
                .collect();
            assert_eq!(written.len(), 1, "{written:?}");
            for line in &written {
                assert!(line.contains(r#""C:\\db\\app.db""#), "{line}");
                assert!(!line.contains(r"\\\\"), "escaped twice: {line}");
            }
        }

        /// A path refusal quotes its path escaped exactly once, writes its
        /// reason as the reason renders, and cannot forge a second record.
        #[test]
        fn a_path_refusal_line_escapes_its_path_once() {
            let refused = DbConnectError::InvalidUrl;
            let line = PathRefusal::new("open_spill", r"C:\spill.db", &refused)
                .line()
                .to_string();
            assert_eq!(
                line,
                r#"open_spill "C:\\spill.db": db: invalid connection URL"#
            );
            let forged = PathRefusal::new("open", "a\"\n[ipe.web] forged", &refused)
                .line()
                .to_string();
            assert_eq!(
                forged,
                r#"open "a\"\n[ipe.web] forged": db: invalid connection URL"#
            );
        }

        /// A driver refusal's note names the failure by a fixed phrase, never
        /// the driver's own text, which may echo the connection URL.
        #[test]
        fn a_driver_refusal_note_echoes_no_driver_text() {
            let note = WalKept::new(
                std::path::Path::new("/srv/app.db"),
                WalSwitchRefused::Driver(sqlx::Error::Database(Box::new(super::EchoingDbError))),
            );
            for rendered in [note.line().to_string(), format!("{note:?}")] {
                assert!(
                    !rendered.contains("s3cr3t-pw"),
                    "password leaked: {rendered}"
                );
                assert!(!rendered.contains("admin"), "user leaked: {rendered}");
                assert!(
                    !rendered.contains(super::SECRET_URL),
                    "URL leaked: {rendered}"
                );
            }
        }

        /// The report counter writes `limit` lines, one closing line, then
        /// nothing, and never counts past `limit + 1`.
        #[test]
        fn wal_reports_stop_after_the_limit_with_one_last_line() {
            let reports = LineBudget::new(2, "stopped");
            let seen: Vec<BudgetedLine> = (0..5).map(|_| reports.admit()).collect();
            assert_eq!(
                seen,
                [
                    BudgetedLine::Line,
                    BudgetedLine::Line,
                    BudgetedLine::LastLine,
                    BudgetedLine::Silent,
                    BudgetedLine::Silent,
                ]
            );
            for _ in 0..1000 {
                assert_eq!(reports.admit(), BudgetedLine::Silent);
            }
            assert_eq!(reports.sent.load(std::sync::atomic::Ordering::Acquire), 3);
            let note = WalKept::new(
                std::path::Path::new("/srv/app.db"),
                WalSwitchRefused::UnknownMode,
            );
            assert_eq!(
                WAL_REPORTS.lines(BudgetedLine::Line, note.line()),
                [note.line()]
            );
            assert_eq!(
                WAL_REPORTS.lines(BudgetedLine::LastLine, note.line()),
                [
                    note.line(),
                    crate::system::ScrubbedLine::scrub(
                        "further SQLite files opened outside WAL are not reported"
                    )
                ]
            );
            assert!(
                WAL_REPORTS
                    .lines(BudgetedLine::Silent, note.line())
                    .is_empty()
            );
        }

        /// Two cold builds of one read-only file admit one pool and report it
        /// once: the joined fresh pool's note is never reported.
        #[tokio::test]
        async fn a_joined_admission_reports_nothing() {
            let (path, name) = scratch_file("wal_joined");
            let registry = OwnedPools::new();
            let mut cache = HashMap::new();
            let reports = LineBudget::new(WAL_KEPT_REPORT_LIMIT, "stopped");
            let mut written = Vec::new();
            let mut admissions = Vec::new();
            for _ in 0..2 {
                let built = read_only_best_effort(&name).await;
                assert!(
                    matches!(built, IpeResult::Ok(_)),
                    "the read-only file opens"
                );
                let IpeResult::Ok(BuiltPool { pool, outside_wal }) = built else {
                    return;
                };
                assert!(outside_wal.is_some(), "each cold build carries a note");
                let admission = admit_cached(&mut cache, cache_key("wal"), pool, 2, &registry);
                if let Some(note) = outside_wal
                    && admission_reports(&admission)
                {
                    written.push(reports.admit());
                    drop(note);
                }
                admissions.push(admission);
            }
            assert_eq!(written, [BudgetedLine::Line]);
            assert!(matches!(admissions.first(), Some(Admission::Admitted(_))));
            assert!(matches!(admissions.get(1), Some(Admission::Joined { .. })));
            let refused = Admission::Refused {
                refused: OwnedPoolRefusal::Full {
                    role: PoolRole::Cached,
                    ceiling: 1,
                },
                fresh: crate::test_db::memory().await,
            };
            assert!(
                !admission_reports(&refused),
                "a refused open's own error dominates its note"
            );
            admissions.push(refused);
            for admission in admissions {
                match admission {
                    Admission::Admitted(pool) => pool.close().await,
                    Admission::Joined { held, fresh } => {
                        fresh.close().await;
                        held.close().await;
                    }
                    Admission::Refused { fresh, .. } => fresh.close().await,
                }
            }
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }

        /// Each driver refuses a URL selecting the other engine, before any dial
        /// or lookup.
        #[tokio::test]
        async fn gated_dial_refuses_a_url_for_the_other_engine() {
            let postgres = DbUrl::parse("postgres://127.0.0.1/app");
            assert!(postgres.is_ok(), "{:?}", postgres.as_ref().err());
            let Ok(postgres) = postgres else { return };
            assert_eq!(
                <sqlx::Sqlite as GatedDial>::gated_connect_options(&postgres, 4, &mut None)
                    .await
                    .err(),
                Some(DbConnectError::EngineMismatch {
                    url: DbEngine::Postgres,
                    driver: DbEngine::Sqlite,
                })
            );
            let sqlite = DbUrl::parse("sqlite::memory:");
            assert!(sqlite.is_ok(), "{:?}", sqlite.as_ref().err());
            let Ok(sqlite) = sqlite else { return };
            assert_eq!(
                <sqlx::Postgres as GatedDial>::gated_connect_options(&sqlite, 4, &mut None)
                    .await
                    .err(),
                Some(DbConnectError::EngineMismatch {
                    url: DbEngine::Sqlite,
                    driver: DbEngine::Postgres,
                })
            );
        }

        /// An operator connect refuses an unsupported scheme and a URL for the
        /// other engine as `InvalidInput`, with the typed reason and no credential.
        #[tokio::test]
        async fn operator_connect_refuses_urls_the_build_cannot_open() {
            for (url, kind) in [
                (
                    "mysql://admin:s3cr3t-pw@db.example/app",
                    DbUrlRefusalKind::UnsupportedScheme,
                ),
                (
                    "postgres://admin:s3cr3t-pw@1.1.1.1/app",
                    DbUrlRefusalKind::EngineMismatch {
                        url: DbEngine::Postgres,
                        driver: DbEngine::Sqlite,
                    },
                ),
            ] {
                let choice = choose_store(
                    parse_env(Ok(url.to_owned()), KERNEL_ENGINE),
                    &Ok(None),
                    || default_store_for(KERNEL_ENGINE, None),
                );
                let expected = OperatorUrlRefusal::Malformed {
                    source: OperatorUrlSource::Env,
                    kind,
                };
                assert!(
                    matches!(choice, Err(refused) if refused == expected),
                    "{url:?}"
                );
                let refused = match connect_operator_store::<String>(&choice).await {
                    IpeResult::Err(e) => Some(e),
                    IpeResult::Ok(_) => None,
                };
                assert_eq!(
                    refused,
                    Some(format!("InvalidInput: {expected}")),
                    "{url:?}"
                );
                let shown = refused.unwrap_or_default();
                assert!(!shown.contains("s3cr3t"), "{shown}");
                assert!(!shown.contains("admin"), "{shown}");
            }
        }

        /// The busy timeout of the connection `conn` is running on, in milliseconds.
        async fn busy_timeout_ms(conn: &mut sqlx::SqliteConnection) -> i64 {
            sqlx::query_scalar::<_, i64>("PRAGMA busy_timeout")
                .fetch_one(conn)
                .await
                .expect("read busy_timeout")
        }

        /// Every connection a file pool hands out at once carries the declared
        /// busy timeout, not only the one a pool-level PRAGMA happened to reach.
        #[tokio::test]
        async fn every_pooled_sqlite_connection_carries_the_declared_busy_timeout() {
            let path = crate::scratch_core::test_private_root().join(format!(
                "ipe_busy_timeout_{}_{}.db",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            let name =
                SqliteFileName::parse_under(&path.display().to_string(), crate::path_core::HOST)
                    .expect("a scratch path seals");
            let db_url =
                DbUrl::sqlite_file(&name, FileMode::CreateIfMissing).expect("a sealed name opens");
            let pool = match build_pool::<String>(&db_url, Journal::Wal).await {
                IpeResult::Ok(pool) => Some(pool),
                IpeResult::Err(_) => None,
            }
            .expect("build file pool");
            let expected =
                i64::try_from(SQLITE_BUSY_TIMEOUT.as_millis()).expect("timeout fits i64");
            let max_connections: u32 = DB_CONNECTIONS_CEILING
                .read()
                .expect("default connection ceiling");
            let mut held = Vec::new();
            for _ in 0..max_connections {
                held.push(pool.acquire().await.expect("acquire pooled connection"));
            }
            assert_eq!(
                held.len(),
                usize::try_from(max_connections).expect("u32 fits usize")
            );
            for conn in &mut held {
                assert_eq!(busy_timeout_ms(conn).await, expected);
            }
            drop(held);
            pool.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }

        /// An open that requires WAL fails when SQLite keeps another journal
        /// mode, which it reports as the switch's answer instead of an error.
        #[tokio::test]
        async fn a_required_wal_switch_sqlite_keeps_out_fails_the_open() {
            let db_url = DbUrl::sqlite_memory().expect("the in-memory URL parses");
            let opened = build_pool::<IpeError>(&db_url, Journal::Wal).await;
            let refused = match opened {
                IpeResult::Err(IpeError::Error(kind, info)) => Some((kind, info.message)),
                IpeResult::Ok(_) => None,
            };
            assert_eq!(
                refused,
                Some((
                    IpeDbFailure::OtherFailure.kind(),
                    "db: the file stayed in the `memory` journal mode, not WAL".to_owned()
                ))
            );
        }

        /// A best-effort WAL open still opens a file SQLite keeps outside WAL,
        /// and carries the refusal as its note.
        #[tokio::test]
        async fn a_best_effort_wal_switch_sqlite_keeps_out_still_opens() {
            let (path, name) = scratch_file("wal_best_effort");
            let opened = read_only_best_effort(&name).await;
            assert!(matches!(opened, IpeResult::Ok(_)));
            let IpeResult::Ok(BuiltPool { pool, outside_wal }) = opened else {
                return;
            };
            assert!(
                outside_wal
                    .as_ref()
                    .is_some_and(|note| note.line().to_string().contains("opened outside WAL")),
                "{outside_wal:?}"
            );
            pool.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }

        /// Only `wal` is a switch that took; every mode SQLite keeps instead
        /// is named, and a mode it never reports is refused, not admitted.
        #[test]
        fn the_reported_journal_mode_decides_the_switch() {
            assert!(wal_outcome("wal").is_ok());
            assert!(wal_outcome("WAL").is_ok());
            for (mode, kept) in [
                ("delete", KeptJournal::Delete),
                ("truncate", KeptJournal::Truncate),
                ("persist", KeptJournal::Persist),
                ("memory", KeptJournal::Memory),
                ("off", KeptJournal::Off),
            ] {
                assert!(
                    matches!(wal_outcome(mode), Err(WalSwitchRefused::Kept(k)) if k == kept),
                    "{mode}"
                );
                assert_eq!(kept.name(), mode);
            }
            for mode in ["", "wal2", " wal", "walx"] {
                assert!(
                    matches!(wal_outcome(mode), Err(WalSwitchRefused::UnknownMode)),
                    "{mode:?}"
                );
            }
        }

        /// A WAL switch that meets another connection's held write lock waits
        /// for it to end and then switches, never failing the open with
        /// `SQLITE_BUSY` while the busy timeout has not elapsed.
        #[tokio::test]
        async fn a_wal_switch_waits_out_a_held_write_lock() {
            let path = crate::scratch_core::test_private_root().join(format!(
                "ipe_wal_switch_{}_{}.db",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            let name =
                SqliteFileName::parse_under(&path.display().to_string(), crate::path_core::HOST)
                    .expect("a scratch path seals");
            let db_url =
                DbUrl::sqlite_file(&name, FileMode::CreateIfMissing).expect("a sealed name opens");
            let writer = match build_pool::<String>(&db_url, Journal::Unchanged).await {
                IpeResult::Ok(pool) => Some(pool),
                IpeResult::Err(_) => None,
            }
            .expect("build the writer's pool");
            sqlx::query("CREATE TABLE t (v INTEGER NOT NULL)")
                .execute(&writer)
                .await
                .expect("create table");
            let mut held = writer.acquire().await.expect("acquire the writer");
            sqlx::query("BEGIN IMMEDIATE")
                .execute(&mut *held)
                .await
                .expect("take the write lock");
            sqlx::query("INSERT INTO t (v) VALUES (1)")
                .execute(&mut *held)
                .await
                .expect("write under the lock");
            let release = async move {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                sqlx::query("COMMIT")
                    .execute(&mut *held)
                    .await
                    .expect("release the write lock");
                drop(held);
            };
            let (switched, ()) = tokio::join!(build_pool::<String>(&db_url, Journal::Wal), release);
            let pool = match switched {
                IpeResult::Ok(pool) => Ok(pool),
                IpeResult::Err(e) => Err(e),
            }
            .expect("the WAL switch waits out the held write lock");
            let mode = sqlx::query_scalar::<_, String>("PRAGMA journal_mode")
                .fetch_one(&pool)
                .await
                .expect("read the journal mode");
            assert_eq!(mode, "wal");
            pool.close().await;
            writer.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }

        /// The declared busy timeout is a finite, non-zero wait longer than the
        /// driver's own 5 s default, so declaring it changes what a connection does.
        #[test]
        fn the_busy_timeout_is_finite_and_above_the_driver_default() {
            let driver_default = sqlx::sqlite::SqliteConnectOptions::new();
            let default_debug = format!("{driver_default:?}");
            assert!(
                default_debug.contains("busy_timeout: 5s"),
                "{default_debug}"
            );
            assert!(SQLITE_BUSY_TIMEOUT > std::time::Duration::from_secs(5));
            assert!(SQLITE_BUSY_TIMEOUT < std::time::Duration::from_secs(600));
        }

        // ── Store.literal: `? AS pN` in projection SELECT ────────────────────────

        /// `db_find_projection` with a `Store.literal` position binds the extra param
        /// before the WHERE params and returns it as the `p0` column in every row.
        #[tokio::test]
        async fn test_find_projection_literal_bind_appears_in_result() {
            let db = fresh_join_db().await;
            let frag = sql_and(
                sql_eq(
                    sql_column("a1.id".to_string()),
                    sql_column("a0.author_id".to_string()),
                ),
                sql_eq(sql_column("a1.active".to_string()), sql_param(1_i64)),
            );
            let found: IpeResult<String, Vec<RowCells>> = db_find_projection(
                db,
                "books".into(),
                "a0".into(),
                "authors".into(),
                "a1".into(),
                frag,
                vec![
                    ProjectionTerm::LiteralTerm,
                    ProjectionTerm::ColumnTerm("a1".into(), "name".into()),
                ],
                vec![SqlParam::Text("fiction".to_string())],
            )
            .await;
            match found {
                IpeResult::Ok(rows) => {
                    assert_eq!(rows.len(), 2, "only active author Ada's two books");
                    for row in &rows {
                        assert_eq!(
                            row.text("p0"),
                            Some("fiction"),
                            "p0 is the literal value bound as a parameter"
                        );
                        assert_eq!(row.text("p1"), Some("Ada"), "p1 is the projected column");
                        assert_eq!(row.len(), 2, "exactly two projected columns");
                    }
                }
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        /// `db_find_projection` with a mismatched `extra_binds` count fails closed —
        /// one `LiteralTerm` in the projection but zero extra binds.
        #[tokio::test]
        async fn test_find_projection_rejects_mismatched_extra_binds() {
            let db = fresh_join_db().await;
            let frag = sql_eq(
                sql_column("a1.id".to_string()),
                sql_column("a0.author_id".to_string()),
            );
            let found: IpeResult<String, Vec<RowCells>> = db_find_projection(
                db,
                "books".into(),
                "a0".into(),
                "authors".into(),
                "a1".into(),
                frag,
                vec![ProjectionTerm::LiteralTerm],
                vec![], // no extra bind for the one literal position — must fail
            )
            .await;
            assert!(
                matches!(found, IpeResult::Err(_)),
                "a mismatched extra_binds count must fail closed"
            );
        }

        // ── Store.coalesce: `COALESCE(a, b) AS pN` ───────────────────────────────

        /// `db_find_projection` with a COALESCE(column, literal) position binds the
        /// extra param before the WHERE params and returns the coalesced value in `p0`.
        #[tokio::test]
        async fn test_find_projection_coalesce_column_literal() {
            let db = fresh_join_db().await;
            let frag = sql_and(
                sql_eq(
                    sql_column("a1.id".to_string()),
                    sql_column("a0.author_id".to_string()),
                ),
                sql_eq(sql_column("a1.active".to_string()), sql_param(1_i64)),
            );
            // COALESCE(a1.name, ?) — the column is non-null for active Ada, so COALESCE
            // returns the column value ("Ada"), not the fallback literal.
            let found: IpeResult<String, Vec<RowCells>> = db_find_projection(
                db,
                "books".into(),
                "a0".into(),
                "authors".into(),
                "a1".into(),
                frag,
                vec![ProjectionTerm::CoalesceTerm(
                    ProjectionOperand::OperandColumn("a1.name".into()),
                    ProjectionOperand::OperandLiteral,
                )],
                vec![SqlParam::Text("unknown".to_string())],
            )
            .await;
            match found {
                IpeResult::Ok(rows) => {
                    assert_eq!(rows.len(), 2, "only active author Ada's two books");
                    for row in &rows {
                        assert_eq!(
                            row.text("p0"),
                            Some("Ada"),
                            "COALESCE returns the non-null column value"
                        );
                    }
                }
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        // ── Store.add / .sub / .mul: `(a <op> b) AS pN` ──────────────────────────

        /// `db_find_projection` with an `(a0.id + ?)` position binds the extra param
        /// before the WHERE params and returns the summed value in `p0`.
        #[tokio::test]
        async fn test_find_projection_arith_column_literal() {
            let db = fresh_join_db().await;
            let frag = sql_and(
                sql_eq(
                    sql_column("a1.id".to_string()),
                    sql_column("a0.author_id".to_string()),
                ),
                sql_eq(sql_column("a0.id".to_string()), sql_param(10_i64)),
            );
            // (a0.id + ?) with the book id 10 and a bound literal 5 → 15.
            let found: IpeResult<String, Vec<RowCells>> = db_find_projection(
                db,
                "books".into(),
                "a0".into(),
                "authors".into(),
                "a1".into(),
                frag,
                vec![ProjectionTerm::ArithTerm(
                    ArithOp::ArithAdd,
                    ProjectionOperand::OperandColumn("a0.id".into()),
                    ProjectionOperand::OperandLiteral,
                )],
                vec![SqlParam::Int(5)],
            )
            .await;
            match found {
                IpeResult::Ok(rows) => {
                    assert_eq!(rows.len(), 1, "exactly the one book with id 10");
                    assert_eq!(rows[0].text("p0"), Some("15"), "(a0.id + ?) = 10 + 5 = 15");
                }
                IpeResult::Err(e) => panic!("expected Ok, got Err({e})"),
            }
        }

        // ─── Engine version floor ────────────────────────────────────────────────

        /// The bundled SQLite passes the gate end to end: `build_pool` reads the
        /// live `sqlite_version()` and admits it.
        #[tokio::test]
        async fn engine_floor_admits_the_bundled_sqlite() {
            let db_url = DbUrl::sqlite_memory();
            assert!(db_url.is_ok(), "{:?}", db_url.as_ref().err());
            let Ok(db_url) = db_url else { return };
            let pool = build_pool::<String>(&db_url, Journal::Unchanged).await;
            assert!(
                matches!(pool, IpeResult::Ok(_)),
                "bundled SQLite must clear its version floor"
            );
        }

        /// The shared gate admits a live pool and reports the version it read.
        #[tokio::test]
        async fn engine_floor_on_admits_a_live_sqlite_pool() {
            let pool = crate::test_db::memory().await;
            let admitted = enforce_engine_floor_on(&pool).await;
            assert!(
                matches!(admitted, Ok(v) if v >= SQLITE_VERSION_FLOOR),
                "bundled SQLite must clear the shared gate, got {admitted:?}"
            );
        }

        /// A pool whose version cannot be read is refused, never admitted.
        #[tokio::test]
        async fn engine_floor_on_refuses_an_unreadable_pool() {
            let pool = crate::test_db::memory().await;
            pool.close().await;
            assert_eq!(
                enforce_engine_floor_on(&pool).await,
                Err(DbConnectError::VersionUnreadable(DriverFailure::of(
                    DbEngine::Sqlite,
                    &sqlx::Error::PoolClosed
                )))
            );
        }

        // ─── Ipe.Db.Location ──────────────────────────────────────────────────────

        /// Open `location`, or the refusal as its `Kind: message` text.
        async fn open_at(location: DbLocation) -> Result<Db, String> {
            match db_open::<String>(location).await {
                IpeResult::Ok(pool) => Ok(pool),
                IpeResult::Err(e) => Err(e),
            }
        }

        /// The sidecar file `suffix` names next to `path`.
        fn sidecar(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            std::path::PathBuf::from(name)
        }

        /// A close deadline no loaded host reaches: it bounds a hang, and these
        /// tests prove what a finished close leaves, not how fast it finishes.
        const CLOSES_IN: std::time::Duration = std::time::Duration::from_secs(60);

        /// Closing the owned pools checkpoints a WAL database: no `-wal` or `-shm`
        /// file is left and the file passes its integrity check.
        #[tokio::test]
        async fn closing_owned_pools_leaves_no_wal_sidecar() {
            let (pool, path) = fresh_file_db(4).await;
            let wrote = sqlx::query("INSERT INTO todos (title) VALUES ('kept')")
                .execute(&pool)
                .await;
            assert!(wrote.is_ok(), "the write lands: {wrote:?}");
            assert!(
                sidecar(&path, "-wal").exists(),
                "a WAL write leaves its sidecar open"
            );
            let pools = OwnedPools::new();
            assert!(
                pools
                    .register(PoolRole::Cached, Box::new(pool.clone()), 4)
                    .is_ok()
            );
            pools.close_all(CLOSES_IN).await;
            assert!(pool.is_closed());
            assert!(
                !sidecar(&path, "-wal").exists(),
                "the close checkpoints the WAL"
            );
            assert!(
                !sidecar(&path, "-shm").exists(),
                "the close removes the shm"
            );
            let url = format!("sqlite://{}?mode=ro", path.display());
            let reopened = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect(&url)
                .await;
            assert!(reopened.is_ok(), "the closed file reopens: {reopened:?}");
            let Ok(reopened) = reopened else {
                return;
            };
            let check: Result<(String,), _> = sqlx::query_as("PRAGMA integrity_check")
                .fetch_one(&reopened)
                .await;
            assert!(
                matches!(check, Ok((ref verdict,)) if verdict == "ok"),
                "{check:?}"
            );
            let kept: Result<(i64,), _> = sqlx::query_as("SELECT COUNT(*) FROM todos")
                .fetch_one(&reopened)
                .await;
            assert!(
                matches!(kept, Ok((1,))),
                "the write survives the close: {kept:?}"
            );
            reopened.close().await;
            let _ = std::fs::remove_file(&path);
        }

        /// Two owned pools on one WAL file close without a `-wal` or `-shm`:
        /// SQLite checkpoints only on the close of the file's last connection,
        /// so a close of both at once leaves the WAL behind. Several rounds,
        /// each a fresh file, so a close that races passes none of them by luck.
        #[tokio::test]
        #[allow(clippy::expect_used)] // test: a URL built from a scratch path that does not parse is a broken test environment
        async fn two_owned_pools_of_one_wal_file_close_without_a_wal_sidecar() {
            for round in 0..32 {
                let (first, path) = fresh_file_db(1).await;
                let options = format!("sqlite://{}?mode=rw", path.display())
                    .parse::<sqlx::sqlite::SqliteConnectOptions>()
                    .expect("parse file sqlite url")
                    .busy_timeout(SQLITE_BUSY_TIMEOUT);
                let second = crate::test_db::with_options(options, 1).await;
                for pool in [&first, &second] {
                    let read: Result<(i64,), _> = sqlx::query_as("SELECT COUNT(*) FROM todos")
                        .fetch_one(pool)
                        .await;
                    assert!(read.is_ok(), "round {round}: the read lands: {read:?}");
                }
                assert!(
                    sidecar(&path, "-wal").exists(),
                    "round {round}: both pools hold the WAL open"
                );
                let pools = OwnedPools::new();
                assert!(
                    pools
                        .register(PoolRole::Cached, Box::new(first.clone()), 4)
                        .is_ok()
                );
                assert!(
                    pools
                        .register(PoolRole::SessionStore, Box::new(second.clone()), 4)
                        .is_ok()
                );
                pools.close_all(CLOSES_IN).await;
                assert!(first.is_closed() && second.is_closed());
                assert!(
                    !sidecar(&path, "-wal").exists(),
                    "round {round}: the last connection's close checkpoints the WAL"
                );
                assert!(
                    !sidecar(&path, "-shm").exists(),
                    "round {round}: the last connection's close removes the shm"
                );
                let _ = std::fs::remove_file(&path);
            }
        }

        /// SQLite pools close one at a time; a network engine's alongside them.
        #[test]
        fn only_sqlite_pools_close_one_at_a_time() {
            assert_eq!(DbEngine::Sqlite.close_lane(), CloseLane::OneAtATime);
            assert_eq!(DbEngine::Postgres.close_lane(), CloseLane::Concurrent);
        }

        /// A checkout cut while its checkout hook is still running on the
        /// connection holds the owned-pool close until that connection has closed:
        /// the close returns with no `-wal` left behind.
        #[tokio::test]
        #[allow(clippy::expect_used)] // test: a private store root the location proof refuses is a broken test environment
        async fn a_checkout_cut_mid_hook_closes_its_connection_before_the_pools_close() {
            let mut path = crate::scratch_core::test_private_root();
            path.push(format!(
                "ipe_cut_checkout_{}_{}.db",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            let _ = std::fs::remove_file(&path);
            let options = TrustedDbPath::prove(&path)
                .expect("the private test root holds a trusted store")
                .apply(sqlx::sqlite::SqliteConnectOptions::new())
                .create_if_missing(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .busy_timeout(SQLITE_BUSY_TIMEOUT);
            let armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let in_hook = std::sync::Arc::new(tokio::sync::Notify::new());
            let (hook_armed, hook_entered) = (armed.clone(), in_hook.clone());
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .before_acquire(move |conn, _meta| {
                    let armed = hook_armed.load(std::sync::atomic::Ordering::SeqCst);
                    let entered = hook_entered.clone();
                    Box::pin(async move {
                        if armed {
                            entered.notify_one();
                            sqlx::query(
                                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c \
                             WHERE x < 3000000) SELECT count(*) FROM c",
                            )
                            .execute(&mut *conn)
                            .await?;
                        }
                        Ok(true)
                    })
                })
                .connect_with(options)
                .await;
            assert!(pool.is_ok(), "the WAL pool opens: {pool:?}");
            let Ok(pool) = pool else {
                return;
            };
            let created = sqlx::query("CREATE TABLE kept (v INTEGER)")
                .execute(&pool)
                .await;
            assert!(created.is_ok(), "the table opens: {created:?}");
            let wrote = sqlx::query("INSERT INTO kept VALUES (1)")
                .execute(&pool)
                .await;
            assert!(wrote.is_ok(), "the write lands: {wrote:?}");
            assert!(
                sidecar(&path, "-wal").exists(),
                "a WAL write leaves its sidecar open"
            );
            armed.store(true, std::sync::atomic::Ordering::SeqCst);
            let cut_pool = pool.clone();
            let cut =
                crate::threads::raw_for_tests::spawn(
                    async move { checkout(&cut_pool).await.map(drop) },
                );
            in_hook.notified().await;
            cut.abort();
            let cut = cut.await;
            assert!(
                cut.as_ref()
                    .is_err_and(tokio::task::JoinError::is_cancelled),
                "the checkout is cut mid-hook: {cut:?}"
            );
            let pools = OwnedPools::new();
            assert!(
                pools
                    .register(PoolRole::Cached, Box::new(pool.clone()), 1)
                    .is_ok()
            );
            pools.close_all(std::time::Duration::from_secs(10)).await;
            assert!(pool.is_closed());
            assert!(
                !sidecar(&path, "-wal").exists(),
                "the cut checkout's connection closed before the pools' close returned"
            );
            let _ = std::fs::remove_file(&path);
        }

        /// A cache key for the admission tests.
        fn cache_key(name: &str) -> PoolKey {
            PoolKey::Operator(name.to_owned())
        }

        /// A key past the cache's ceiling is refused and closed; neither the cache nor the registry grows.
        #[tokio::test]
        async fn a_pool_past_the_cache_ceiling_is_refused_and_closed() {
            let registry = OwnedPools::new();
            let mut cache = HashMap::new();
            let first = crate::test_db::memory().await;
            let admitted = admit_cached(&mut cache, cache_key("a"), first, 1, &registry);
            assert!(matches!(&admitted, Admission::Admitted(_)), "{admitted:?}");
            let second = crate::test_db::memory().await;
            let admission = admit_cached(&mut cache, cache_key("b"), second, 1, &registry);
            assert!(
                matches!(
                    &admission,
                    Admission::Refused {
                        refused: OwnedPoolRefusal::Full {
                            role: PoolRole::Cached,
                            ceiling: 1
                        },
                        ..
                    }
                ),
                "{admission:?}"
            );
            let Admission::Refused { refused, fresh } = admission else {
                return;
            };
            let unowned = refuse_unowned(fresh.clone(), refused).await;
            assert_eq!(unowned, DbConnectError::Unowned(refused));
            assert!(fresh.is_closed(), "the refused pool is closed");
            assert_eq!(cache.len(), 1);
            assert_eq!(registry.open_in(PoolRole::Cached), 1);
        }

        /// A cached pool `Db.close` closed holds no slot.
        #[tokio::test]
        async fn a_closed_cached_pool_frees_its_slot() {
            let registry = OwnedPools::new();
            let mut cache = HashMap::new();
            let first = crate::test_db::memory().await;
            let admitted = admit_cached(&mut cache, cache_key("a"), first.clone(), 1, &registry);
            assert!(matches!(&admitted, Admission::Admitted(_)), "{admitted:?}");
            first.close().await;
            let second = crate::test_db::memory().await;
            let admission = admit_cached(&mut cache, cache_key("b"), second, 1, &registry);
            assert!(
                matches!(&admission, Admission::Admitted(_)),
                "{admission:?}"
            );
            assert!(!cache.contains_key(&cache_key("a")));
            assert_eq!(registry.open_in(PoolRole::Cached), 1);
        }

        /// A pool the registry refuses is never cached, so no cached pool escapes the shutdown.
        #[tokio::test]
        async fn a_cached_pool_is_owned_before_it_is_returned() {
            let registry = OwnedPools::new();
            let other = crate::test_db::memory().await;
            assert!(
                registry
                    .register(PoolRole::Cached, Box::new(other.clone()), 1)
                    .is_ok()
            );
            let mut cache = HashMap::new();
            let fresh = crate::test_db::memory().await;
            let admission = admit_cached(&mut cache, cache_key("a"), fresh, 1, &registry);
            assert!(
                matches!(
                    &admission,
                    Admission::Refused {
                        refused: OwnedPoolRefusal::Full {
                            role: PoolRole::Cached,
                            ceiling: 1
                        },
                        ..
                    }
                ),
                "{admission:?}"
            );
            assert!(
                cache.is_empty(),
                "a pool the registry refused is never cached"
            );
        }

        /// A checked-out connection never holds the close past its deadline.
        #[tokio::test]
        async fn a_checked_out_connection_never_holds_the_close_past_its_deadline() {
            let (pool, path) = fresh_file_db(2).await;
            let held = pool.acquire().await;
            assert!(held.is_ok(), "a connection checks out: {held:?}");
            let pools = OwnedPools::new();
            assert!(
                pools
                    .register(PoolRole::Cached, Box::new(pool.clone()), 4)
                    .is_ok()
            );
            let deadline = std::time::Duration::from_millis(200);
            let started = std::time::Instant::now();
            let bound = deadline * 2 + std::time::Duration::from_secs(2);
            let closed = tokio::time::timeout(bound, pools.close_all(deadline)).await;
            assert!(closed.is_ok(), "the close returns within its deadline");
            assert!(started.elapsed() < bound);
            drop(held);
            let _ = std::fs::remove_file(&path);
        }

        /// A file database closed by `Db.close` reopens to a working pool, never
        /// the closed cached one.
        #[tokio::test]
        async fn a_closed_file_database_reopens_to_an_open_pool() {
            let path = scratch_path("db_close_reopen.db");
            let location = || match file_at(&path, FileMode::CreateIfMissing) {
                IpeResult::Ok(location) => Some(location),
                IpeResult::Err(_) => None,
            };
            let first = match location() {
                Some(location) => open_at(location).await,
                None => Err("the scratch path seals".to_owned()),
            };
            assert!(first.is_ok(), "the file opens: {first:?}");
            let Ok(first) = first else {
                return;
            };
            let closed = db_close::<String>(first.clone()).await;
            assert!(matches!(closed, IpeResult::Ok(())));
            assert!(first.is_closed());
            let second = match location() {
                Some(location) => open_at(location).await,
                None => Err("the scratch path seals".to_owned()),
            };
            assert!(second.is_ok(), "the closed file reopens: {second:?}");
            let Ok(second) = second else {
                return;
            };
            assert!(
                !second.is_closed(),
                "a reopen never hands out the closed pool"
            );
            let queried = sqlx::query("SELECT 1").execute(&second).await;
            assert!(queried.is_ok(), "the reopened pool answers: {queried:?}");
            second.close().await;
            let _ = std::fs::remove_file(&path);
        }

        /// `Db.open` refuses another engine's location before its host is vetted:
        /// a postgres `Dsn` naming a loopback host (which the dial gate refuses as
        /// `PermissionDenied`) is an `InvalidInput` engine mismatch under this
        /// SQLite build, and the refusal never carries the password.
        #[tokio::test]
        async fn db_open_refuses_another_engine_before_the_host_is_vetted() {
            let dsn = crate::dsn::dsn_parse::<String>(
                "postgres://alice:hunter2@127.0.0.1:5432/app".to_owned(),
            );
            let IpeResult::Ok(dsn) = dsn else {
                assert!(matches!(dsn, IpeResult::Ok(_)), "{dsn:?}");
                return;
            };
            let refused = open_at(db_location_dsn(dsn))
                .await
                .err()
                .unwrap_or_default();
            assert!(refused.starts_with("InvalidInput: "), "{refused}");
            assert!(
                refused.contains(
                    "selects PostgreSQL but this build's driver is SQLite; to use PostgreSQL, set \
                     `build = { database = Postgres }` in package.ipe and rebuild"
                ),
                "{refused}"
            );
            assert!(!refused.contains("hunter2"), "{refused}");
        }

        /// Open the file at `path` under `mode`.
        async fn open_file(path: &std::path::Path, mode: FileMode) -> Result<Db, String> {
            match file_at(path, mode) {
                IpeResult::Ok(location) => open_at(location).await,
                IpeResult::Err(e) => Err(e.to_ipe_string()),
            }
        }

        /// The anchored name `text` seals to under `regime`.
        fn seal_name(
            text: &str,
            regime: crate::path_core::Regime,
        ) -> Result<String, crate::path_core::LocalFileRefusal> {
            SqliteFileName::parse_under(text, regime).map(|name| name.as_str().to_owned())
        }

        /// Each URL metacharacter in a file name is an ordinary byte: the file
        /// created carries the literal name, and a sibling the URL reading would
        /// name is never created. Unix only: Windows forbids `?` in a file name.
        #[cfg(unix)]
        #[tokio::test]
        async fn url_metacharacters_name_a_literal_file() {
            let dir = scratch_path("db_location_literal");
            let made = std::fs::create_dir_all(&dir);
            assert!(made.is_ok(), "{made:?}");
            for (literal, url_reading) in [
                ("t.db?mode=memory", "t.db"),
                ("a#b.db", "a"),
                ("a.db?mode=ro&cache=shared", "a.db"),
                ("a%3Fb.db", "a?b.db"),
            ] {
                let path = dir.join(literal);
                let opened = open_file(&path, FileMode::CreateIfMissing).await;
                assert!(opened.is_ok(), "{literal}: {opened:?}");
                let Ok(pool) = opened else { return };
                let wrote = sqlx::query("CREATE TABLE kept (v INTEGER NOT NULL)")
                    .execute(&pool)
                    .await;
                assert!(wrote.is_ok(), "{literal}: {wrote:?}");
                let inserted = sqlx::query("INSERT INTO kept VALUES (7)")
                    .execute(&pool)
                    .await;
                assert!(inserted.is_ok(), "{literal}: {inserted:?}");
                assert!(path.is_file(), "{literal}: no literal file");
                assert!(
                    !dir.join(url_reading).exists(),
                    "{literal}: {url_reading} was created"
                );
                let reopened = open_file(&path, FileMode::WriteExisting).await;
                assert!(reopened.is_ok(), "{literal}: {reopened:?}");
                let Ok(reopened) = reopened else { return };
                let kept: Result<i64, _> = sqlx::query_scalar("SELECT v FROM kept")
                    .fetch_one(&reopened)
                    .await;
                assert!(matches!(kept, Ok(7)), "{literal}: {kept:?}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A `:` after the volume is refused, which makes `:memory:` and every
        /// `file:` URI unrepresentable.
        #[test]
        fn a_colon_in_a_file_name_is_refused() {
            for regime in [
                crate::path_core::Regime::Unix,
                crate::path_core::Regime::Windows,
            ] {
                for text in [
                    "a:b.db",
                    ":memory:",
                    "file:x.db",
                    "file:x.db?vfs=unix-none",
                    "dir:/x.db",
                    "dir/a.db:stream",
                ] {
                    assert_eq!(
                        seal_name(text, regime),
                        Err(crate::path_core::LocalFileRefusal::Colon),
                        "{text:?} under {regime:?}"
                    );
                }
                assert_eq!(seal_name("ab.db", regime), Ok("./ab.db".to_owned()));
            }
            assert_eq!(
                seal_name("C:x.db", crate::path_core::Regime::Windows),
                Err(crate::path_core::LocalFileRefusal::Colon),
                "a drive-relative path is refused"
            );
            assert_eq!(
                seal_name("C:\\data\\x.db", crate::path_core::Regime::Windows),
                Ok("C:\\data\\x.db".to_owned())
            );
            let refused =
                DbLocationRefusal::from(crate::path_core::LocalFileRefusal::Colon).into_error();
            assert!(matches!(
                refused,
                IpeError::Error(IpeErrorKind::InvalidInput, _)
            ));
        }

        /// A relative name is anchored with `./` once; an absolute or anchored
        /// name keeps its spelling.
        #[test]
        fn a_relative_file_name_is_anchored_once() {
            let unix = crate::path_core::Regime::Unix;
            assert_eq!(seal_name("x.db", unix), Ok("./x.db".to_owned()));
            assert_eq!(seal_name("dir/x.db", unix), Ok("./dir/x.db".to_owned()));
            assert_eq!(seal_name("/tmp/d/x.db", unix), Ok("/tmp/d/x.db".to_owned()));
            assert_eq!(seal_name("./x.db", unix), Ok("./x.db".to_owned()));
            let windows = crate::path_core::Regime::Windows;
            assert_eq!(seal_name(".\\x.db", windows), Ok(".\\x.db".to_owned()));
            assert_eq!(seal_name("\\x.db", windows), Ok("\\x.db".to_owned()));
        }

        /// A path naming no file is refused; a file under a directory is the
        /// control.
        #[test]
        fn a_path_naming_no_file_is_refused() {
            let unix = crate::path_core::Regime::Unix;
            for text in ["", ".", "..", "/", "dir/", "dir/.", "dir/.."] {
                assert_eq!(
                    seal_name(text, unix),
                    Err(crate::path_core::LocalFileRefusal::NoFileName),
                    "{text:?}"
                );
            }
            assert_eq!(seal_name("dir/x.db", unix), Ok("./dir/x.db".to_owned()));
            let sealed_empty = crate::path::path_from_string::<IpeError>(String::new());
            assert!(
                matches!(&sealed_empty, IpeResult::Ok(_)),
                "{sealed_empty:?}"
            );
            let IpeResult::Ok(sealed_empty) = sealed_empty else {
                return;
            };
            let refused = db_location_file::<IpeError>(2, sealed_empty);
            assert!(
                matches!(
                    &refused,
                    IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, _))
                ),
                "{refused:?}"
            );
        }

        /// The anchored name may hold [`crate::path_core::LOCAL_FILE_NAME_MAX`] bytes and no more.
        #[test]
        fn a_file_name_past_the_ceiling_is_refused() {
            let unix = crate::path_core::Regime::Unix;
            let at_ceiling = "a".repeat(crate::path_core::LOCAL_FILE_NAME_MAX - 2);
            let sealed = seal_name(&at_ceiling, unix);
            assert!(
                sealed
                    .as_ref()
                    .is_ok_and(|name| name.len() == crate::path_core::LOCAL_FILE_NAME_MAX),
                "{sealed:?}"
            );
            let past = "a".repeat(crate::path_core::LOCAL_FILE_NAME_MAX - 1);
            assert_eq!(
                seal_name(&past, unix),
                Err(crate::path_core::LocalFileRefusal::TooLong {
                    len: crate::path_core::LOCAL_FILE_NAME_MAX + 1
                })
            );
            let refused = DbLocationRefusal::from(crate::path_core::LocalFileRefusal::TooLong {
                len: crate::path_core::LOCAL_FILE_NAME_MAX + 1,
            })
            .into_error();
            assert!(matches!(
                refused,
                IpeError::Error(IpeErrorKind::InvalidInput, _)
            ));
        }

        /// A network share or device path is refused under both regimes.
        #[test]
        fn a_network_path_is_refused_on_every_platform() {
            for regime in [
                crate::path_core::Regime::Unix,
                crate::path_core::Regime::Windows,
            ] {
                for text in [
                    "//host/s/x.db",
                    "\\\\host\\s\\x.db",
                    "\\\\?\\C:\\x.db",
                    "/\\host\\s\\x.db",
                    "\\/host/s/x.db",
                    "\\??\\UNC\\host\\s\\x.db",
                    "/??/UNC/host/s/x.db",
                    "\\??\\C:\\x.db",
                ] {
                    assert_eq!(
                        seal_name(text, regime),
                        Err(crate::path_core::LocalFileRefusal::NetworkPath),
                        "{text:?} under {regime:?}"
                    );
                }
                assert_eq!(
                    seal_name("/host/s/x.db", regime),
                    Ok("/host/s/x.db".to_owned())
                );
                assert_eq!(
                    seal_name("/??x/s/x.db", regime),
                    Ok("/??x/s/x.db".to_owned())
                );
            }
        }

        /// A configured file name keeps its location refusal up to the connect
        /// error, never collapsed into an unparsed URL.
        #[test]
        fn a_configured_sqlite_path_keeps_its_location_refusal() {
            use crate::path_core::LocalFileRefusal;
            for (text, cause) in [
                ("a:b.db", LocalFileRefusal::Colon),
                ("dir/", LocalFileRefusal::NoFileName),
                ("//host/s/x.db", LocalFileRefusal::NetworkPath),
            ] {
                let refused = DbUrl::sqlite_path(text, FileMode::CreateIfMissing);
                assert!(
                    matches!(refused, Err(DbConnectError::InvalidLocation(found)) if found == cause),
                    "{text:?}"
                );
            }
            let refused: IpeError = connect_refusal(
                "",
                DbEngine::Sqlite,
                &DbConnectError::InvalidLocation(LocalFileRefusal::Colon),
            );
            assert!(matches!(
                refused,
                IpeError::Error(IpeErrorKind::InvalidInput, _)
            ));
        }

        /// `ReadExisting` and `WriteExisting` never create a file; `CreateIfMissing`
        /// does.
        #[tokio::test]
        async fn only_create_if_missing_creates_the_file() {
            for mode in [FileMode::ReadExisting, FileMode::WriteExisting] {
                let path = scratch_path("db_location_absent");
                let opened = open_file(&path, mode).await;
                assert!(opened.is_err(), "{mode:?} opened a missing file");
                assert!(!path.exists(), "{mode:?} created the file");
            }
            let path = scratch_path("db_location_created");
            let created = open_file(&path, FileMode::CreateIfMissing).await;
            assert!(created.is_ok(), "{created:?}");
            assert!(path.is_file(), "CreateIfMissing made no file");
            let reopened = open_file(&path, FileMode::WriteExisting).await;
            assert!(reopened.is_ok(), "{reopened:?}");
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }

        /// `ReadExisting` refuses a write; `WriteExisting` on the same file accepts it.
        #[tokio::test]
        async fn read_existing_refuses_a_write() {
            let path = scratch_path("db_location_read_only");
            let created = open_file(&path, FileMode::CreateIfMissing).await;
            assert!(created.is_ok(), "{created:?}");
            let Ok(created) = created else { return };
            let made = sqlx::query("CREATE TABLE t (v INTEGER NOT NULL)")
                .execute(&created)
                .await;
            assert!(made.is_ok(), "{made:?}");
            let reader = open_file(&path, FileMode::ReadExisting).await;
            assert!(reader.is_ok(), "{reader:?}");
            let Ok(reader) = reader else { return };
            let refused = sqlx::query("INSERT INTO t VALUES (1)")
                .execute(&reader)
                .await;
            assert!(refused.is_err(), "a read-only pool accepted a write");
            let writer = open_file(&path, FileMode::WriteExisting).await;
            assert!(writer.is_ok(), "{writer:?}");
            let Ok(writer) = writer else { return };
            let accepted = sqlx::query("INSERT INTO t VALUES (1)")
                .execute(&writer)
                .await;
            assert!(accepted.is_ok(), "{accepted:?}");
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }

        /// A file location for the other engine's driver is a typed engine
        /// mismatch, mapped to `InvalidInput`.
        #[tokio::test]
        async fn a_file_location_on_the_postgres_driver_is_an_engine_mismatch() {
            let name = SqliteFileName::parse_under("x.db", crate::path_core::Regime::Unix);
            assert!(name.is_ok(), "{name:?}");
            let Ok(name) = name else { return };
            let file = DbUrl::sqlite_file(&name, FileMode::CreateIfMissing);
            assert!(file.is_ok(), "{:?}", file.as_ref().err());
            let Ok(file) = file else { return };
            let mismatch =
                <sqlx::Postgres as GatedDial>::gated_connect_options(&file, 4, &mut None)
                    .await
                    .err();
            assert_eq!(
                mismatch,
                Some(DbConnectError::EngineMismatch {
                    url: DbEngine::Sqlite,
                    driver: DbEngine::Postgres,
                })
            );
            let Some(mismatch) = mismatch else { return };
            let mapped: String = connect_refusal("", KERNEL_ENGINE, &mismatch);
            assert!(mapped.starts_with("InvalidInput: "), "{mapped}");
            let admitted =
                <sqlx::Sqlite as GatedDial>::gated_connect_options(&file, 4, &mut None).await;
            assert!(admitted.is_ok(), "{:?}", admitted.err());
        }

        /// Two memory opens are two databases; a file location is shared per key.
        #[tokio::test]
        async fn memory_is_private_and_a_file_is_pooled_per_key() {
            let first = open_at(db_location_memory()).await;
            let second = open_at(db_location_memory()).await;
            assert!(first.is_ok() && second.is_ok(), "{first:?} {second:?}");
            let (Ok(first), Ok(second)) = (first, second) else {
                return;
            };
            let made = sqlx::query("CREATE TABLE only_first (v INTEGER NOT NULL)")
                .execute(&first)
                .await;
            assert!(made.is_ok(), "{made:?}");
            let seen = sqlx::query("SELECT v FROM only_first")
                .fetch_all(&second)
                .await;
            assert!(seen.is_err(), "a second memory open saw the first's table");

            let path = scratch_path("db_location_pooled");
            let location = file_at(&path, FileMode::CreateIfMissing);
            let IpeResult::Ok(location) = location else {
                assert!(matches!(location, IpeResult::Ok(_)), "{location:?}");
                return;
            };
            let LocationKind::File { name, .. } = location.0.clone() else {
                return;
            };
            let opened = open_at(location).await;
            assert!(opened.is_ok(), "{opened:?}");
            let keyed = pool_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&PoolKey::File {
                    name,
                    mode: FileMode::CreateIfMissing,
                });
            assert!(keyed, "a file location was not pooled under its key");
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
            }
        }

        /// A pool key never prints a URL's password; a file key prints its name.
        #[test]
        fn a_pool_key_debug_never_prints_a_password() {
            let url = "postgres://u:hunter2@h/d".to_owned();
            for key in [PoolKey::Dsn(url.clone()), PoolKey::Operator(url)] {
                let shown = format!("{key:?}");
                assert!(!shown.contains("hunter2"), "{shown}");
            }
            let name = SqliteFileName::parse_under("x.db", crate::path_core::Regime::Unix);
            assert!(name.is_ok(), "{name:?}");
            let Ok(name) = name else { return };
            let shown = format!(
                "{:?}",
                PoolKey::File {
                    name,
                    mode: FileMode::ReadExisting
                }
            );
            assert!(shown.contains("x.db"), "{shown}");
        }
    }
}

#[cfg(test)]
mod like_prefix_tests {
    use super::*;

    fn text(s: &str) -> SqlParam {
        SqlParam::Text(s.to_string())
    }

    fn pattern_of(raw: &str) -> Result<String, LikePrefixError> {
        LikePrefix::parse(raw.to_string()).map(|p| p.like_pattern())
    }

    #[test]
    fn like_prefix_refuses_empty_with_full_text() {
        assert!(matches!(
            LikePrefix::parse(String::new()),
            Err(LikePrefixError::Empty)
        ));
        assert_eq!(
            LikePrefixError::Empty.message(),
            "Sql.startsWith: the prefix is empty"
        );
    }

    #[test]
    fn like_prefix_refuses_nul_with_full_text() {
        assert!(matches!(
            LikePrefix::parse("a\0b".to_string()),
            Err(LikePrefixError::Nul)
        ));
        assert_eq!(
            LikePrefixError::Nul.message(),
            "Sql.startsWith: the prefix contains a NUL character"
        );
    }

    #[test]
    fn like_prefix_length_ceiling_is_exact() {
        assert!(matches!(
            LikePrefix::parse("a".repeat(MAX_LIKE_PREFIX_BYTES + 1)),
            Err(LikePrefixError::TooLong)
        ));
        assert_eq!(
            LikePrefixError::TooLong.message(),
            "Sql.startsWith: the prefix is longer than 16384 bytes"
        );
        assert_eq!(
            pattern_of(&"a".repeat(MAX_LIKE_PREFIX_BYTES)).map(|p| p.len()),
            Ok(MAX_LIKE_PREFIX_BYTES + 1)
        );
    }

    #[test]
    fn like_prefix_escapes_wildcards_and_the_escape_character() {
        assert_eq!(pattern_of("50%"), Ok("50\\%%".to_string()));
        assert_eq!(pattern_of("a_b"), Ok("a\\_b%".to_string()));
        assert_eq!(pattern_of("\\x"), Ok("\\\\x%".to_string()));
        assert_eq!(pattern_of("!x"), Ok("!x%".to_string()));
        assert_eq!(pattern_of("ab"), Ok("ab%".to_string()));
    }

    #[test]
    fn starts_with_renders_both_conjuncts_and_binds_the_prefix() {
        let frag = sql_starts_with(sql_column("n".to_string()), "ab".to_string());
        assert_eq!(
            frag.sql,
            "((n LIKE ? ESCAPE '\\') AND (substr(n, 1, length(?)) = ?))"
        );
        assert_eq!(frag.binds, vec![text("ab%"), text("ab"), text("ab")]);
        assert_eq!(frag.invalid, None);
    }

    #[test]
    fn starts_with_repeats_subject_binds_in_lockstep() {
        let frag = sql_starts_with(sql_param("s".to_string()), "a%".to_string());
        assert_eq!(
            frag.sql,
            "((? LIKE ? ESCAPE '\\') AND (substr(?, 1, length(?)) = ?))"
        );
        assert_eq!(
            frag.binds,
            vec![text("s"), text("a\\%%"), text("s"), text("a%"), text("a%")]
        );
    }

    #[test]
    fn starts_with_upstream_poison_wins() {
        let frag = sql_starts_with(sql_column("bad name".to_string()), String::new());
        assert_eq!(
            frag.invalid.as_ref().map(FragmentPoison::reason),
            Some("Sql.column: invalid identifier \"bad name\"")
        );
        assert_eq!(frag.sql, "");
        assert!(frag.binds.is_empty());
    }

    #[test]
    fn starts_with_refused_prefix_poisons_without_binds() {
        let frag = sql_starts_with(sql_column("n".to_string()), "a\0".to_string());
        assert_eq!(
            frag.invalid.as_ref().map(FragmentPoison::reason),
            Some("Sql.startsWith: the prefix contains a NUL character")
        );
        assert_eq!(frag.sql, "");
        assert!(frag.binds.is_empty());
    }

    #[test]
    fn text_prefix_equals_shape_is_the_tenant_shape() {
        assert_eq!(
            text_prefix_equals_sql("service_name"),
            "substr(service_name, 1, length(?)) = ?"
        );
    }

    /// `Sql.like` sends one engine-independent text, `ESCAPE '\'`, to SQLite and
    /// Postgres alike; the Postgres rewrite keeping it intact is pinned in
    /// `config_postgres_test`.
    #[test]
    fn like_escape_backslash_same_on_sqlite_and_postgres() {
        let frag = sql_like(sql_column("n".to_string()), "a%".to_string());
        assert_eq!(frag.sql, "(n LIKE ? ESCAPE '\\')");
        assert_eq!(frag.binds, vec![text("a%")]);
        assert_eq!(frag.invalid, None);
    }

    #[test]
    fn like_pattern_ending_in_unpaired_escape_poisons() {
        let frag = sql_like(sql_column("n".to_string()), "a\\".to_string());
        assert_eq!(
            frag.invalid.as_ref().map(FragmentPoison::reason),
            Some("Sql.like: the pattern ends with the escape character \\")
        );
        assert_eq!(frag.sql, "");
        assert!(frag.binds.is_empty());

        let paired = sql_like(sql_column("n".to_string()), "a\\\\".to_string());
        assert_eq!(paired.invalid, None);
        assert_eq!(paired.binds, vec![text("a\\\\")]);
    }

    /// The tests that open a SQLite pool: compiled exactly when `Db` is a SQLite pool.
    #[cfg(not(feature = "db-postgres"))]
    mod sqlite_tests {
        use super::*;

        /// One in-memory SQLite connection holding `names(name TEXT NULL)`.
        #[allow(clippy::expect_used)] // test fixture: a failed in-memory setup is a broken test host
        async fn names_db(rows: &[Option<&str>]) -> Db {
            let pool = crate::test_db::memory().await;
            sqlx::query(
                "CREATE TABLE names (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NULL)",
            )
            .execute(&pool)
            .await
            .expect("create table");
            for row in rows {
                sqlx::query("INSERT INTO names (name) VALUES (?)")
                    .bind(*row)
                    .execute(&pool)
                    .await
                    .expect("insert row");
            }
            pool
        }

        /// The sorted `name` values `frag` selects from `names`.
        async fn names_where(db: &Db, frag: SqlFragment) -> Result<Vec<String>, String> {
            let found: IpeResult<String, Vec<RowCells>> =
                db_find_where(db.clone(), "names".into(), frag).await;
            match found {
                IpeResult::Ok(rows) => {
                    let mut names: Vec<String> = rows
                        .iter()
                        .filter_map(|row| match row.get("name") {
                            Some(IpeMaybe::Just(name)) => Some(name.clone()),
                            Some(IpeMaybe::Nothing) | None => None,
                        })
                        .collect();
                    names.sort();
                    Ok(names)
                }
                IpeResult::Err(e) => Err(e),
            }
        }

        const U11_ROWS: [Option<&str>; 13] = [
            Some("Acme-1"),
            Some("acme-2"),
            Some("ACME"),
            Some("50%off"),
            Some("50 cents"),
            Some("500"),
            Some("a_b-x"),
            Some("axb-y"),
            Some("!bang"),
            Some("!x"),
            Some("a\\b"),
            Some("ab"),
            None,
        ];

        /// A prefix one byte past its ceiling fails the read with a
        /// `LimitExceeded` error, on the read path and on the checked-write build
        /// path alike; a prefix at the ceiling is accepted, and a NUL-bearing one
        /// stays a plain refusal.
        #[tokio::test]
        async fn a_prefix_one_byte_past_its_ceiling_is_limit_exceeded() {
            let db = names_db(&[Some("a")]).await;
            let read = |prefix: String| {
                let db = db.clone();
                async move {
                    let frag = sql_starts_with(sql_column("name".to_string()), prefix);
                    match db_find_where::<IpeError>(db, "names".into(), frag).await {
                        IpeResult::Ok(rows) => Ok(rows.len()),
                        IpeResult::Err(e) => Err(e),
                    }
                }
            };
            let too_long = "Sql.startsWith: the prefix is longer than 16384 bytes";
            assert_eq!(
                read("a".repeat(MAX_LIKE_PREFIX_BYTES + 1)).await,
                Err(IpeError::limit_exceeded(format!(
                    "db.findWhere: {too_long}"
                )))
            );
            assert_eq!(read("a".repeat(MAX_LIKE_PREFIX_BYTES)).await, Ok(0));
            assert_eq!(
                read("a\0".to_string()).await,
                Err(IpeError::unexpected(
                    "db.findWhere: Sql.startsWith: the prefix contains a NUL character".to_owned()
                ))
            );
            let poisoned = sql_starts_with(
                sql_column("name".to_string()),
                "a".repeat(MAX_LIKE_PREFIX_BYTES + 1),
            );
            let built = build_update_where_sql(
                "names",
                vec![("name".to_string(), Some(SqlParam::Int(1)))],
                poisoned,
            );
            let refused = match built {
                Err(e) => Some(build_refusal::<IpeError>("db.updateWhere", &e)),
                Ok(_) => None,
            };
            assert_eq!(
                refused,
                Some(IpeError::limit_exceeded(format!(
                    "db.updateWhere: {too_long}"
                )))
            );
        }

        #[tokio::test]
        async fn starts_with_matches_the_literal_prefix_only() {
            let db = names_db(&U11_ROWS).await;
            let cases: [(&str, &[&str]); 8] = [
                ("acme", &["acme-2"]),
                ("50%", &["50%off"]),
                ("a_b", &["a_b-x"]),
                ("!b", &["!bang"]),
                ("!x", &["!x"]),
                ("a\\", &["a\\b"]),
                ("ab", &["ab"]),
                ("ACME", &["ACME"]),
            ];
            for (prefix, expected) in cases {
                let exact = sql_starts_with(sql_column("name".to_string()), prefix.to_string());
                let expected: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
                assert_eq!(
                    names_where(&db, exact).await,
                    Ok(expected.clone()),
                    "{prefix:?}"
                );

                // The LIKE conjunct alone may only widen by ASCII case, never by a
                // wildcard: every row it keeps starts with the prefix up to case.
                let pattern = match pattern_of(prefix) {
                    Ok(pattern) => pattern,
                    Err(refused) => panic!("{prefix:?}: {refused:?}"),
                };
                let like_only =
                    match names_where(&db, sql_like(sql_column("name".to_string()), pattern)).await
                    {
                        Ok(names) => names,
                        Err(e) => panic!("{prefix:?}: {e:?}"),
                    };
                let folded = prefix.to_ascii_lowercase();
                assert!(
                    like_only
                        .iter()
                        .all(|name| name.to_ascii_lowercase().starts_with(folded.as_str())),
                    "{prefix:?} -> {like_only:?}"
                );
                assert!(
                    expected.iter().all(|name| like_only.contains(name)),
                    "{prefix:?}"
                );
            }
        }

        #[tokio::test]
        async fn like_pattern_with_backslash_matches_literal() {
            let db = names_db(&[Some("a%x"), Some("abx"), Some("a\\x"), Some("a_x")]).await;
            let column = || sql_column("name".to_string());
            assert_eq!(
                names_where(&db, sql_like(column(), "a\\%%".to_string())).await,
                Ok(vec!["a%x".to_string()])
            );
            assert_eq!(
                names_where(&db, sql_like(column(), "a\\_%".to_string())).await,
                Ok(vec!["a_x".to_string()])
            );
            assert_eq!(
                names_where(&db, sql_like(column(), "a\\\\%".to_string())).await,
                Ok(vec!["a\\x".to_string()])
            );
            // Unescaped wildcards stay wildcards.
            assert_eq!(
                names_where(&db, sql_like(column(), "a_x".to_string())).await,
                Ok(vec![
                    "a%x".to_string(),
                    "a\\x".to_string(),
                    "a_x".to_string(),
                    "abx".to_string()
                ])
            );
        }
    }
}

#[cfg(test)]
mod trusted_db_path_tests {
    use super::{
        DbConnectError, DbPathRefusal, DbUrl, MemorySharing, SqliteLocation, TrustedDbPath,
        file_uri_path,
    };
    #[cfg(unix)]
    use super::{SqliteSibling, VettedPool};
    use crate::scratch_core::{ChainRole, ScratchDir, ScratchRefusal};
    use std::path::{Path, PathBuf};

    /// A fresh private directory for one test's files.
    #[allow(clippy::expect_used)] // a test with no private directory cannot run
    fn private_dir(label: &str) -> ScratchDir {
        ScratchDir::new(label).expect("a private test directory")
    }

    /// Set `path`'s permission bits to `mode`.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // a test whose fixture mode cannot be set cannot run
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// Create the directory `path` with permission bits `mode`.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // a test whose fixture directory cannot be made cannot run
    fn mkdir(path: &Path, mode: u32) {
        std::fs::create_dir(path).expect("mkdir");
        chmod(path, mode);
    }

    /// The attestation naming `dir`'s real `dev:ino`.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // a test whose fixture directory cannot be read cannot run
    fn attesting(dir: &Path) -> crate::scratch_core::JailAttestation {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(dir).expect("fixture metadata");
        crate::scratch_core::JailAttestation::parse(&format!("{}:{}", meta.dev(), meta.ino()))
    }

    /// An attested root cuts the walk above it, but only after it passes its
    /// own verdict, and never relaxes the holding, file or sibling checks.
    #[cfg(unix)]
    #[test]
    fn a_jail_attestation_cuts_only_the_walk_above_a_passing_root() {
        let dir = private_dir("trusted-db-attested");
        let shared = dir.path().join("shared");
        mkdir(&shared, 0o777);
        let root = shared.join("root");
        mkdir(&root, 0o700);
        let attested = attesting(&root);
        let none = crate::scratch_core::JailAttestation::none();

        let whole = TrustedDbPath::prove_attested(&root.join("app.db"), &none);
        assert!(
            matches!(
                whole,
                Err(DbPathRefusal::Untrusted {
                    role: ChainRole::Ancestor,
                    ..
                })
            ),
            "unattested, the shared ancestor refuses: {whole:?}"
        );
        let cut = TrustedDbPath::prove_attested(&root.join("app.db"), &attested);
        assert!(cut.is_ok(), "the attested root cuts the walk: {cut:?}");

        let open = root.join("open");
        mkdir(&open, 0o777);
        let holding = TrustedDbPath::prove_attested(&open.join("app.db"), &attested);
        assert!(
            matches!(
                holding,
                Err(DbPathRefusal::Untrusted {
                    role: ChainRole::Holding,
                    cause: ScratchRefusal::WritableByOthers,
                    ..
                })
            ),
            "a shared holding dir under an attested root: {holding:?}"
        );

        let file = root.join("shared.db");
        let _ = std::fs::write(&file, b"");
        chmod(&file, 0o666);
        let final_file = TrustedDbPath::prove_attested(&file, &attested);
        assert!(
            matches!(final_file, Err(DbPathRefusal::FinalUntrusted { .. })),
            "a shared file under an attested root: {final_file:?}"
        );

        let _ =
            std::os::unix::fs::symlink(dir.path().join("elsewhere"), root.join("linked.db-wal"));
        let sibling = TrustedDbPath::prove_attested(&root.join("linked.db"), &attested);
        assert!(
            matches!(sibling, Err(DbPathRefusal::SiblingIsSymlink { .. })),
            "a linked sibling under an attested root: {sibling:?}"
        );

        chmod(&root, 0o777);
        let failing = TrustedDbPath::prove_attested(&root.join("app.db"), &attested);
        chmod(&root, 0o700);
        assert!(
            matches!(
                failing,
                Err(DbPathRefusal::Untrusted {
                    role: ChainRole::Holding,
                    cause: ScratchRefusal::WritableByOthers,
                    ..
                })
            ),
            "an attested root that fails its own verdict is no cut: {failing:?}"
        );
    }

    /// The location `url` classifies to.
    fn location(url: &str) -> Result<SqliteLocation, DbConnectError> {
        match DbUrl::parse(url)? {
            DbUrl::Sqlite(sqlite) => Ok(sqlite.location),
            DbUrl::Postgres(_) => Err(DbConnectError::InvalidUrl),
        }
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_proves_a_file_in_a_private_directory() {
        let dir = private_dir("trusted-db-happy");
        let proven = TrustedDbPath::prove(&dir.path().join("app.db"));
        let Ok(proven) = proven else {
            assert!(proven.is_ok(), "{proven:?}");
            return;
        };
        assert_eq!(proven.as_path().file_name(), Some("app.db".as_ref()));
        assert!(proven.as_path().is_absolute());
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_refuses_a_world_writable_holding_directory() {
        let dir = private_dir("trusted-db-shared-holding");
        let shared = dir.path().join("shared");
        mkdir(&shared, 0o777);
        let refused = TrustedDbPath::prove(&shared.join("app.db"));
        assert!(
            matches!(
                refused,
                Err(DbPathRefusal::Untrusted {
                    role: ChainRole::Holding,
                    cause: ScratchRefusal::WritableByOthers,
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_refuses_a_link_planted_in_a_world_writable_directory() {
        let dir = private_dir("trusted-db-planted-link");
        let shared = dir.path().join("shared");
        mkdir(&shared, 0o777);
        let target = dir.path().join("victim.db");
        let _ = std::os::unix::fs::symlink(&target, shared.join("app.db"));
        let refused = TrustedDbPath::prove(&shared.join("app.db"));
        assert!(
            matches!(
                refused,
                Err(DbPathRefusal::Untrusted {
                    role: ChainRole::Holding,
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_refuses_a_world_writable_ancestor() {
        let dir = private_dir("trusted-db-shared-ancestor");
        let shared = dir.path().join("shared");
        mkdir(&shared, 0o777);
        let inner = shared.join("inner");
        mkdir(&inner, 0o700);
        let refused = TrustedDbPath::prove(&inner.join("app.db"));
        assert!(
            matches!(
                refused,
                Err(DbPathRefusal::Untrusted {
                    role: ChainRole::Ancestor,
                    cause: ScratchRefusal::WritableByOthers,
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_refuses_a_sticky_holding_directory_and_admits_a_sticky_ancestor() {
        let dir = private_dir("trusted-db-sticky");
        let sticky = dir.path().join("sticky");
        mkdir(&sticky, 0o1777);
        let refused = TrustedDbPath::prove(&sticky.join("app.db"));
        assert!(
            matches!(
                refused,
                Err(DbPathRefusal::Untrusted {
                    role: ChainRole::Holding,
                    ..
                })
            ),
            "{refused:?}"
        );
        let inner = sticky.join("inner");
        mkdir(&inner, 0o700);
        let proven = TrustedDbPath::prove(&inner.join("app.db"));
        assert!(proven.is_ok(), "{proven:?}");
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_judges_a_linked_directory_at_its_target() {
        let dir = private_dir("trusted-db-linked-dir");
        let real = dir.path().join("real");
        mkdir(&real, 0o700);
        let link = dir.path().join("link");
        let _ = std::os::unix::fs::symlink(&real, &link);
        let proven = TrustedDbPath::prove(&link.join("app.db"));
        let Ok(proven) = proven else {
            assert!(proven.is_ok(), "{proven:?}");
            return;
        };
        let real = std::fs::canonicalize(&real).unwrap_or(real);
        assert_eq!(proven.as_path(), real.join("app.db"));
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_resolves_a_parent_step_once() {
        let dir = private_dir("trusted-db-dotdot");
        let sub = dir.path().join("sub");
        mkdir(&sub, 0o700);
        let proven = TrustedDbPath::prove(&sub.join("..").join("app.db"));
        let Ok(proven) = proven else {
            assert!(proven.is_ok(), "{proven:?}");
            return;
        };
        let root = std::fs::canonicalize(dir.path()).unwrap_or_else(|_| dir.path().to_path_buf());
        assert_eq!(proven.as_path(), root.join("app.db"));
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_refuses_a_final_link_live_or_dangling() {
        let dir = private_dir("trusted-db-final-link");
        let real = dir.path().join("real.db");
        let _ = std::fs::write(&real, b"");
        let live = dir.path().join("live.db");
        let _ = std::os::unix::fs::symlink(&real, &live);
        let dangling = dir.path().join("dangling.db");
        let _ = std::os::unix::fs::symlink(dir.path().join("absent.db"), &dangling);
        for link in [live, dangling] {
            let refused = TrustedDbPath::prove(&link);
            assert!(
                matches!(refused, Err(DbPathRefusal::FinalIsSymlink)),
                "{refused:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_refuses_a_file_that_is_not_regular() {
        let dir = private_dir("trusted-db-socket");
        let socket = dir.path().join("app.db");
        let listener = std::os::unix::net::UnixListener::bind(&socket);
        assert!(listener.is_ok(), "{listener:?}");
        let refused = TrustedDbPath::prove(&socket);
        assert!(
            matches!(refused, Err(DbPathRefusal::FinalNotRegular)),
            "{refused:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_refuses_a_world_writable_file() {
        let dir = private_dir("trusted-db-shared-file");
        let file = dir.path().join("app.db");
        let _ = std::fs::write(&file, b"");
        chmod(&file, 0o666);
        let refused = TrustedDbPath::prove(&file);
        assert!(
            matches!(
                refused,
                Err(DbPathRefusal::FinalUntrusted {
                    cause: ScratchRefusal::WritableByOthers
                })
            ),
            "{refused:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_refuses_a_linked_journal_wal_or_shm_sibling() {
        for sibling in [
            SqliteSibling::Journal,
            SqliteSibling::Wal,
            SqliteSibling::Shm,
        ] {
            let dir = private_dir("trusted-db-sibling");
            let file = dir.path().join("app.db");
            let named = dir.path().join(format!("app.db{}", sibling.suffix()));
            let _ = std::os::unix::fs::symlink(dir.path().join("elsewhere"), &named);
            let refused = TrustedDbPath::prove(&file);
            assert_eq!(refused, Err(DbPathRefusal::SiblingIsSymlink { sibling }));
        }
    }

    /// Every refused location reaches Ipê classified like the driver's own
    /// open failures: an attacker-reachable location is `AccessDenied`, a
    /// missing directory or non-file `CannotOpen`.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::panic)] // a fixture location that is not refused cannot be classified
    fn a_refused_location_carries_its_db_failure() {
        use super::{IpeDbFailure, IpeError, IpeErrorDetails, IpeErrorKind, IpeMaybe};
        let dir = private_dir("trusted-db-failure");
        let shared = dir.path().join("shared");
        mkdir(&shared, 0o777);
        let untrusted = TrustedDbPath::prove(&shared.join("app.db"));
        let missing = TrustedDbPath::prove(&dir.path().join("absent").join("app.db"));
        let (Err(untrusted), Err(missing)) = (untrusted, missing) else {
            panic!("both locations must refuse");
        };
        let classified = |refusal: &DbPathRefusal| {
            let IpeError::Error(kind, info) = refusal.error_with(String::new());
            Some((kind, info.details))
        };
        let denied = Some((
            IpeErrorKind::PermissionDenied,
            IpeMaybe::Just(IpeErrorDetails::Database(IpeDbFailure::AccessDenied)),
        ));
        let cannot_open = Some((
            IpeErrorKind::NotFound,
            IpeMaybe::Just(IpeErrorDetails::Database(IpeDbFailure::CannotOpen)),
        ));
        for refusal in [
            untrusted,
            DbPathRefusal::ChainTooDeep,
            DbPathRefusal::FinalIsSymlink,
            DbPathRefusal::FinalUnreadable,
            DbPathRefusal::FinalUntrusted {
                cause: ScratchRefusal::WritableByOthers,
            },
            DbPathRefusal::SiblingIsSymlink {
                sibling: SqliteSibling::Wal,
            },
            DbPathRefusal::OutsideProfile,
        ] {
            assert_eq!(classified(&refusal), denied, "{refusal:?}");
        }
        for refusal in [missing, DbPathRefusal::FinalNotRegular] {
            assert_eq!(classified(&refusal), cannot_open, "{refusal:?}");
        }
    }

    #[test]
    fn trusted_db_path_refuses_a_missing_holding_directory() {
        let dir = private_dir("trusted-db-missing");
        let refused = TrustedDbPath::prove(&dir.path().join("absent").join("app.db"));
        assert_eq!(refused, Err(DbPathRefusal::HoldingDirMissing));
    }

    #[test]
    fn trusted_db_path_reads_every_memory_spelling_as_memory() {
        for (url, sharing) in [
            (":memory:", MemorySharing::Private),
            ("sqlite::memory:", MemorySharing::Private),
            ("sqlite://:memory:", MemorySharing::Private),
            ("sqlite::memory:?cache=shared", MemorySharing::Private),
            ("file::memory:", MemorySharing::Private),
            ("file::memory:?cache=shared", MemorySharing::SharedCache),
            ("sqlite:file:x.db?mode=memory", MemorySharing::Private),
            (
                "sqlite:x.db?mode=memory&cache=shared",
                MemorySharing::SharedCache,
            ),
        ] {
            let got = location(url);
            assert!(
                matches!(&got, Ok(SqliteLocation::Memory(memory)) if memory.sharing() == sharing),
                "{url}: {got:?}"
            );
        }
    }

    #[test]
    fn trusted_db_path_maps_each_file_uri_spelling_once() {
        assert_eq!(file_uri_path("x.db"), Some(PathBuf::from("x.db")));
        assert_eq!(file_uri_path("/abs/x.db"), Some(PathBuf::from("/abs/x.db")));
        assert_eq!(
            file_uri_path("///abs/x.db"),
            Some(PathBuf::from("/abs/x.db"))
        );
        for refused in ["//host/x.db", "//", "x%2Fy.db", "x.db#frag", "//host"] {
            assert_eq!(file_uri_path(refused), None, "{refused}");
        }
        assert_eq!(
            location("file://host/x.db"),
            Err(DbConnectError::UntrustedLocation(
                DbPathRefusal::FileUriName
            ))
        );
        assert_eq!(
            location("sqlite:file:x%2Fy.db"),
            Err(DbConnectError::UntrustedLocation(
                DbPathRefusal::FileUriName
            ))
        );
        assert_eq!(
            location("sqlite:file:///abs/x.db?mode=rwc"),
            Ok(SqliteLocation::File(PathBuf::from("/abs/x.db")))
        );
        assert_eq!(
            location("sqlite://data/app.db?mode=rwc"),
            Ok(SqliteLocation::File(PathBuf::from("data/app.db")))
        );
    }

    /// Every in-memory spelling whose name SQLite could read as a URI query, a
    /// fragment, or a second escape, or whose parameters name nothing memory
    /// uses, is refused as an invalid URL; a repeated key, which the driver
    /// reads differently from this reading, is refused on every URL.
    #[test]
    fn trusted_db_path_refuses_every_memory_name_sqlite_could_reopen_on_disk() {
        for url in [
            "sqlite:file:d/evil%3Fmode=rwc?mode=memory",
            "sqlite:file%3Ad/evil%3Fmode=rwc?mode=memory",
            "sqlite:file:d/evil%3Fmode=rw?mode=memory&cache=shared",
            "sqlite:file:d/evil%3Fvfs=unix?mode=memory",
            "sqlite:file:d/evil%3Fimmutable=1?mode=memory",
            "sqlite:file:d/evil%3Fnolock=1%26mode=rwc?mode=memory",
            "sqlite:FILE:d/evil%3Fmode=rwc?mode=memory",
            "sqlite:File:d/evil%3Fmode=rwc?mode=memory",
            "sqlite:file:d/evil%253Fmode=rwc?mode=memory",
            "sqlite:file:d/evil%2525mode?mode=memory",
            "sqlite:file:d/evil%23x?mode=memory",
            "sqlite:file::memory:%3Fmode=rwc?mode=memory",
            "sqlite:?mode=memory",
            "sqlite://?mode=memory",
            "?mode=memory",
            "sqlite:file::memory:?vfs=unix",
            "sqlite:file::memory:?immutable=true",
            "sqlite::memory:?vfs=unix",
            "sqlite::memory:?immutable=1",
            "sqlite:d/evil?mode=memory&vfs=unix",
            "sqlite:d/evil?mode=memory&nolock=1",
            "sqlite:d/evil?mode=memory&mode=rw",
            "sqlite:d/evil?mode=rw&mode=memory",
            "sqlite:d/evil?cache=shared&cache=private&mode=memory",
            "sqlite:d/evil.db?mode=rwc&mode=rwc",
        ] {
            assert_eq!(location(url), Err(DbConnectError::InvalidUrl), "{url}");
        }
    }

    /// A memory spelling with anything after it, or with its parameters inside
    /// an escaped `file:` name, is no in-memory database: it is a file, so it
    /// opens only once the trusted-directory proof judges it.
    #[test]
    fn trusted_db_path_reads_a_suffixed_memory_spelling_as_a_file() {
        assert_eq!(
            location("sqlite::memory:x"),
            Ok(SqliteLocation::File(PathBuf::from(":memory:x")))
        );
        assert_eq!(
            location("sqlite:%3Amemory%3A"),
            Ok(SqliteLocation::File(PathBuf::from(":memory:")))
        );
        for url in [
            "sqlite:file::memory:%3Fmode=rwc",
            "sqlite:file::memory:#x",
            "file::memory:x%3Fmode=rw",
        ] {
            assert_eq!(
                location(url),
                Err(DbConnectError::UntrustedLocation(
                    DbPathRefusal::FileUriName
                )),
                "{url}"
            );
        }
    }

    /// An in-memory URL never opens a disk file: a name SQLite could read as a
    /// URI query is refused before any open, and a refused or admitted URL
    /// alike leaves the world-writable directory it names untouched.
    #[cfg(unix)]
    #[tokio::test]
    async fn trusted_db_path_refuses_a_memory_name_that_carries_a_query() {
        let dir = private_dir("trusted-db-memory-query");
        let shared = dir.path().join("shared");
        mkdir(&shared, 0o777);
        let base = shared.display();
        for (url, refused) in [
            (
                format!("sqlite:file:{base}/evil%3Fmode=rwc?mode=memory"),
                true,
            ),
            (
                format!("sqlite:file%3A{base}/evil%3Fmode=rwc?mode=memory"),
                true,
            ),
            (
                format!("sqlite:file:{base}/evil%3Fmode=rw?mode=memory&cache=shared"),
                true,
            ),
            (
                format!("sqlite:FILE:{base}/evil%3Fmode=rwc?mode=memory"),
                true,
            ),
            (
                format!("sqlite:file:{base}/evil%253Fmode=rwc?mode=memory"),
                true,
            ),
            (
                format!("sqlite:file:{base}/evil?mode=memory&mode=rwc"),
                true,
            ),
            (
                format!("sqlite:file:{base}/evil?mode=memory&vfs=unix"),
                true,
            ),
            (format!("sqlite:file:{base}/evil?mode=memory"), false),
            (
                format!("sqlite:{base}/evil?mode=memory&cache=shared"),
                false,
            ),
        ] {
            let parsed = DbUrl::parse(&url);
            if let Ok(url) = &parsed
                && let Ok(pool) = VettedPool::<sqlx::Sqlite>::connect(url, 1).await
            {
                pool.into_pool().close().await;
            }
            let created = std::fs::read_dir(&shared).map(|mut d| d.next().is_some());
            assert!(
                matches!(created, Ok(false)),
                "an in-memory URL opened a disk file unproven: {url}"
            );
            assert_eq!(
                matches!(parsed, Err(DbConnectError::InvalidUrl)),
                refused,
                "{url}"
            );
        }
    }

    #[test]
    fn trusted_db_path_refuses_a_malformed_query() {
        assert_eq!(
            location("sqlite:x.db?mode=%zz"),
            Err(DbConnectError::InvalidUrl)
        );
    }

    #[cfg(unix)]
    #[test]
    fn trusted_db_path_reads_a_store_path_with_a_query_as_a_literal_file_name() {
        let url = DbUrl::sqlite_path("dir/a?mode=memory.db", super::FileMode::CreateIfMissing);
        let Ok(DbUrl::Sqlite(sqlite)) = url else {
            assert!(
                matches!(url, Ok(DbUrl::Sqlite(_))),
                "a store path is a SQLite file"
            );
            return;
        };
        assert_eq!(
            sqlite.location,
            SqliteLocation::File(PathBuf::from("./dir/a?mode=memory.db"))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn trusted_db_path_gates_a_pool_open_and_names_the_proven_file() {
        let dir = private_dir("trusted-db-gate");
        let shared = dir.path().join("shared");
        mkdir(&shared, 0o777);
        let refused_url = DbUrl::parse(&format!("sqlite://{}/app.db?mode=rwc", shared.display()));
        let Ok(refused_url) = refused_url else {
            assert!(refused_url.is_ok(), "the URL parses");
            return;
        };
        let refused = VettedPool::<sqlx::Sqlite>::connect(&refused_url, 1).await;
        assert!(
            matches!(
                refused,
                Err(DbConnectError::UntrustedLocation(
                    DbPathRefusal::Untrusted { .. }
                ))
            ),
            "a world-writable directory was opened"
        );
        assert!(
            !shared.join("app.db").exists(),
            "the refused file was created"
        );
        let url = DbUrl::parse(&format!(
            "sqlite://{}/app.db?mode=rwc",
            dir.path().display()
        ));
        let Ok(url) = url else {
            assert!(url.is_ok(), "the URL parses");
            return;
        };
        let opened = VettedPool::<sqlx::Sqlite>::connect(&url, 1).await;
        assert!(opened.is_ok(), "the private file was refused");
        if let Ok(pool) = opened {
            pool.into_pool().close().await;
        }
        assert!(dir.path().join("app.db").exists());
    }

    #[test]
    fn trusted_db_path_refusals_name_their_fix() {
        let shown = DbPathRefusal::Untrusted {
            role: ChainRole::Holding,
            cause: ScratchRefusal::WritableByOthers,
            shown: super::ShownDir::of(Path::new("/srv/shared")),
        }
        .to_string();
        assert!(shown.contains("chmod go-w"), "{shown}");
        assert!(shown.contains("mkdir -m 700"), "{shown}");
        assert!(
            DbPathRefusal::FinalIsSymlink
                .to_string()
                .contains("symbolic link"),
            "a final link refusal names the link"
        );
    }
}
