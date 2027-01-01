// Ipe Runtime — all modules (for standalone crate compilation).
// In generated projects, this file is overridden by the compiler.

// The recursion guard's remaining-stack probe reads a real-stack address so the
// red-zone backstop stays sound under AddressSanitizer, whose stack-use-after-
// return "fake stack" would otherwise relocate a probed local off the real
// stack and defeat the comparison. Excluding the probe from instrumentation
// (`#[sanitize(address = "off")]`) needs a nightly feature; `ipe_asan` (set by
// `build.rs` only when `CARGO_CFG_SANITIZE` contains `address`) gates it, so a
// stable build of the emitted runtime never enables an unstable feature — an
// ASAN build is always nightly, where the feature is available.
#![cfg_attr(ipe_asan, feature(sanitize))]
// ── Pedantic-lint policy for the public emitter API ──────────────────────────
//
// `needless_pass_by_value`: Every `pub fn` in this crate is emitter-facing API
// called by generated Rust code that passes owned `String`/`Vec<T>` values.
// Changing to `&str`/`&[T]` would require a coordinated emitter change; the
// lint is correct in general but wrong at this API boundary.
//
// `implicit_hasher`: Public functions that accept `HashMap` parameters are part
// of the emitter-facing API. Generalising over `S: BuildHasher` is correct in
// library code but requires a matching emitter change to pass the correct hasher
// at call sites; deferred to the emitter/runtime co-evolution task.
//
// `cast_possible_truncation` / `cast_sign_loss` / `cast_precision_loss` /
// `cast_possible_wrap` / `cast_lossless`: The runtime bridges Ipê's uniform
// `i64` integer type to Rust APIs that use `u32`, `usize`, `f64`, etc.
// Ipê's type system guarantees all integer values are valid `i64`; kernel
// pre-conditions narrow the domain further (e.g. a char code is always in
// 0..=0x10FFFF, list indices are always non-negative). Converting these to
// `u32`/`usize`/`f64` at the bridge is correct under those invariants but
// cannot be proven locally. Replacing every bridge cast with `TryFrom` would
// propagate fallibility throughout the runtime without adding safety — the
// caller (emitted code) cannot recover from a type-system invariant violation
// in any way other than returning an Ipe error, which the runtime already
// does. Where an actual runtime boundary (e.g. a value read from JSON or from
// the environment) CAN violate the invariant, checked conversion is already used.
//
// `many_single_char_names`: Combinator functions in `core.rs` (map2/map3/map4…)
// use `A,B,C,D` as type parameters and `a,b,c,d` as their corresponding bound
// values. Single-letter names ARE the idiomatic form for n-ary products in a
// functional-style combinator; renaming would reduce, not improve, clarity.
#![allow(
    clippy::needless_pass_by_value,
    clippy::implicit_hasher,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::many_single_char_names
)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unreachable,
        // Promoted from the quality-audit advisory set to a HARD deny: these are
        // all panic vectors a well-typed Ipe program must never reach. `cargo
        // clippy` now FAILS on any of them in non-test runtime code, so riipe
        // code cannot be merged (CI security-audit gate + local clippy enforce
        // it). See `## Settled rules` in AGENTS.md.
        clippy::todo,
        clippy::unimplemented,
        clippy::panic_in_result_fn
    )
)]

// `db-sqlite` and `db-postgres` are mutually exclusive sqlx driver selectors:
// the emitter enables exactly one, and this guard refuses a hand-written union.
#[cfg(all(feature = "db-sqlite", feature = "db-postgres"))]
compile_error!(
    "db-sqlite and db-postgres are mutually exclusive: a project selects exactly one sqlx driver"
);

// The driver aliases (`DbPool`, `DbRow`, the placeholder and auto-id helpers)
// a dependency-model project links: `db-postgres` selects the PostgreSQL set,
// every other build the SQLite set. A vendored project overwrites `config.rs`.
#[cfg(not(feature = "db-postgres"))]
pub mod config;
#[cfg(feature = "db-postgres")]
#[path = "config_postgres.rs"]
pub mod config;
// The in-memory SQLite pools the runtime's tests open: exists exactly when
// `config` is the sqlite set, so no test can feed a SQLite pool to a Postgres `Db`.
#[cfg(all(test, feature = "db", not(feature = "db-postgres")))]
mod test_db;
// The selected aliases speak the feature's driver: a `config` that drifts from
// its feature is a type error here, not a pool opened on the other engine.
#[cfg(all(feature = "db", feature = "db-postgres"))]
const _: fn(config::DbRow) -> sqlx::postgres::PgRow = |row| row;
#[cfg(all(feature = "db", not(feature = "db-postgres")))]
const _: fn(config::DbRow) -> sqlx::sqlite::SqliteRow = |row| row;
#[cfg(feature = "config")]
pub mod config_decode;
// Behavioral tests for the Postgres `config_postgres.rs` placeholder rewriter
// under both driver selectors: `crate::config` under `db-postgres`, a `#[path]`
// re-include otherwise. Test-only, gated on `db` so the sqlx-typed template
// compiles; nothing here is emitted.
#[cfg(all(test, feature = "db"))]
mod config_postgres_test;
pub mod core;
/// Env var naming the destination for the time-travel recorder's replay-log
/// dump on the cli/worker run loop's exit (`-` = stderr, any other value a
/// filesystem path). Ungated so the `ipe` CLI — which links the runtime WITHOUT
/// the `debugger` feature and injects this var on the executed child — and the
/// gated recorder that reads it share ONE wire name (single source of truth).
pub const RECORD_ENV: &str = crate::env_registry::observe::DEBUGGER_RECORD.name();
/// Env var naming the typed session log an `ipe dev run --replay` child re-folds
/// instead of running live.
///
/// Ungated for the same single-wire-name reason as [`RECORD_ENV`].
pub const REPLAY_ENV: &str = crate::env_registry::observe::DEBUGGER_REPLAY.name();
/// File extension of the typed session log written beside the [`RECORD_ENV`] trace.
///
/// `session.ipelog` gets the sibling `session.ipemsgs`.
pub const TYPED_LOG_EXTENSION: &str = "ipemsgs";
/// The model half of a [`RECORD_ENV`] trace line whose message's `update` had
/// not returned when the process ended.
///
/// Ungated for the same single-wire-name reason as [`RECORD_ENV`].
pub const TRACE_IN_FLIGHT: &str = "(update had not returned when the process ended)";
// Development-only TEA time-travelling debugger core. Only present when the
// `debugger` feature is active (`ipe dev build/run --debugger`). Zero code emitted
// for a non-`--debugger` build. NOT part of the emitted `mod.rs` template —
// the compiler injects the `debugger` feature only on `build`/`run`, never on
// `release`, so production artifacts carry no recorder code.
#[cfg(feature = "debugger")]
pub mod debugger;
// Shape-agnostic dev-loop control wire (hot-swap + time-travel debugger). Present
// under any dev-loop surface: the child-side `web`/`debugger` builds (which also
// compile `control::server`) and the parent-side `control-wire` (the `ipe dev watch`
// sender, codec only — no tokio server). Absent from `ipe release`.
#[cfg(any(feature = "web", feature = "debugger", feature = "control-wire"))]
pub mod control;
// A `view`'s appearance literals as an indexed, dev-overlayable table — the
// hot-appearance mechanism, shared by every render host. Pure `String` storage
// with no web/serde/dom dependency, so it lives at the crate root rather than
// under `web`: the served `web` surface reads it AND a `tui`/`cli` dev-loop
// build (which links the loopback `control-wire`, not `web-core`) reads the SAME
// module. Gated on any dev-loop surface — `web-core` (the served/webview/wasm
// render host), `control-wire` (the loopback tui/cli/worker socket), or the
// `debugger` recorder — so an `ipe release` artifact, which selects none of
// them, carries no overlay code (dev == prod by absence). `web` re-exports it as
// `web::LiteralTable` / `web::literal_table` so its existing paths are unchanged.
#[cfg(any(feature = "web-core", feature = "control-wire", feature = "debugger"))]
pub mod literal_table;

// Constant-time byte equality — the SSOT predicate all secret/tag/key
// newtypes use for `PartialEq`. Gated on `crypto-core` (which pulls `subtle`).
// `secret` implies `crypto-core`, so this gate covers every caller.
#[cfg(feature = "crypto-core")]
pub mod ct_eq;

// The cryptographic floor: the entropy pair, the SHA-2 hash/HMAC family, the RSA
// sign/verify pair, the typed `Key`/`Mac` newtypes and the constant-time compare.
// Behind the `crypto-core` feature (`sha2`/`hmac`/`subtle`): a
// program that reaches no crypto-floor kernel — and no crypto/jwt/db/web/webview/
// email/server surface that reaches the floor (each of those features implies
// `crypto-core`) — drops the module and its subtree. The heavy RSA arms inside
// the module stay `cfg(feature = "crypto")`; wasm32 (`wasm-client` implies
// `crypto-core`) compiles the entropy pair + pure hash family.
#[cfg(feature = "crypto-core")]
pub mod crypto_core;
// Floor re-export, mirroring the emitted `pub use crypto_core::*` — the SHA-2 /
// HMAC family, entropy pair, and typed Key/Mac are reachable at the crate root
// when `crypto-core` is on. When `crypto` is on it implies `crypto-core`, and
// `crypto.rs` re-exports the same items again; a glob of identical items is not
// ambiguous.
#[cfg(feature = "crypto-core")]
pub use crypto_core::*;
// wasm32: `crypto_random_bytes`/`crypto_random_token` (the browser entropy
// substitute) plus the pure hash family compile without the native-only AEAD
// deps — those functions are individually `cfg(not(target_arch = "wasm32"))`
// inside `crypto.rs` (see its module doc). The `crypto` module re-exports the
// `crypto_core` floor so every `crypto::…` path resolves.
#[cfg(any(
    feature = "crypto",
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub mod crypto;
// Heavy-crypto glob re-export — the legacy `crypto_sha1` / `crypto_md5` checksums
// and the AEAD/PBKDF2 kernels are named unqualified at the crate root by emitted
// user bodies (`Crypto.sha1` → `crypto_sha1`), so the glob must surface them.
// Native only: every item `crypto.rs` defines is `cfg(not(target_arch =
// "wasm32"))`, and its `crypto_core` re-glob is already surfaced above, so on
// wasm32 the glob would re-export nothing. When both are on, a glob of
// identical items is not ambiguous.
#[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
pub use crypto::*;
pub mod file;
// `log` is behind the `log` feature: `log.rs`'s native RFC3339-nano timestamp is
// the one always-emittable `chrono` consumer, so a program that reaches no
// `Ipe.Log.*` kernel drops the module — and, via `time-core`, `chrono`. Its
// Ipê-facing kernels return `IpeTask`/`IpeResult` (from `core`, no tokio
// dependency) and its bodies split only on the wasm32 console sink. wasm32:
// `Log.*` routes to `console.{debug,info,warn,error}` (see `log.rs`'s
// `cfg(target_arch = "wasm32")` sink split) using `js_sys::Date`, not `chrono`;
// `wasm-client` implies `log` so the static wasm module set still resolves.
#[cfg(feature = "log")]
pub mod log;
// `Ipe.Random` non-cryptographic PRNG. Behind the `random` feature: a program
// that reaches no `Ipe.Random` kernel drops the module. The feature gates only
// this module. Its wasm seed draws through `entropy::fill_entropy`, the
// runtime's one OS random source, which is always present.
#[cfg(feature = "random")]
pub mod random;
// `system` is always compiled (not tokio-gated): it owns the process-local env
// overlay + the `read_env_var` / `read_env_var_os` / `locked_set_var` /
// `locked_set_var_if_absent` / `locked_remove_var` accessors that EVERY module
// (always-compiled telemetry/core/file/csv/… included) must route process-env
// access through. Ipê env writes land in the overlay, never the real `environ`,
// so no reader of any origin (ours or a libc `getaddrinfo`) can race a mutation.
// Its Ipê-facing helpers return `IpeTask`/`IpeResult` (defined in `core`, no
// tokio dependency) and otherwise use only std, so it compiles without tokio.
pub mod system;
// `terminal_access` is always compiled (std-only, no crossterm): it is the one
// typed "is an interactive terminal available" probe, shared by the `tui`
// runtime guard (`TuiGuard::enter*`) and by `ipe-cli`'s pre-build gate over
// `Shape::Tui`. Neither depends on the `tui` feature's crossterm/tokio stack.
pub mod terminal_access;
// `threads` is always compiled (std-only; its tokio offload is gated inside): it
// is the one start point for OS threads and blocking-pool work, refusing with a
// typed error where the std and tokio starts panic.
pub mod threads;
// wasm32: the pure future-combinator half of `Task.*` (`map`/`andThen`/
// `mapError`/`succeed`/`fail`/`fromResult`/`andThenResult`/`onError`/`lazy`/
// `sequence`) compiles + runs unchanged — no tokio dependency. The
// tokio-bound half (`block_on`/`Task.run`/`Task.parallel`/`Task.retryWith`)
// stays `cfg(not(target_arch = "wasm32"))` inside the file (see its doc).
// `task` is always compiled: its reactor spine (`block_on`, `task_parallel`,
// `task_retry_with`, the shared runtime) is `#[cfg(feature = "tokio")]`, and its
// pure combinators plus the std-only `block_on` compile without tokio — so the
// module is available in every config, mirroring the always-on `pub mod task;`
// in the emitted crate's runtime template.
pub mod task;
// The one home of every integer and float narrowing (`count_from_int`,
// `f64_trunc_to_i64`, the clock reads). Ungated, and needing no crate beyond
// the browser clock `wasm-client` already links, so each kernel module reaches it in any feature set; `pub` so a
// feature set that calls none of its helpers still compiles it warning-free.
pub mod narrow;
// `instant` is the bounded instant and the day bounds: plain `i64` arithmetic,
// so it carries no `chrono` and needs no feature.
pub mod instant;
// `time` is behind the `time-core` feature (base `chrono`). The whole module —
// the reactor-free clock reads (`Time.now`/`unixMillis`), the `Time.sleep`
// timer, and the UTC calendar rules and formatters — lives behind `time-core`;
// a program that reaches no `Ipe.Time` kernel (and no Log/Db/Web surface)
// drops the module and `chrono`. wasm32: the browser clock and timer arms read
// `js_sys::Date`/`gloo-timers`, not `chrono`.
#[cfg(feature = "time-core")]
pub mod time;
// `date` is the calendar date: one day number per day between 0001-01-01 and
// 9999-12-31, date layouts read by `time`'s layout tokenizer, and the strict
// RFC 3339 instant grammar. It needs only `chrono`, so it rides `time-core`.
#[cfg(feature = "time-core")]
pub mod date;
// `tz` is the named time zone, looked up only in the IANA database `jiff`
// embeds; it never reads the host's zone files or `TZ`. Behind its own `tz`
// feature so the embedded database links only into a program that reaches a
// zone.
#[cfg(feature = "tz")]
pub mod tz;
// Always declared, matching the emitted floor and the browser module set: the
// one parse of a transport deadline, shared by `http_client` and `ws_client`
// on every target, with no dependency of its own.
pub mod transport_timeout;
// Always declared, matching the emitted floor (`templates/ipe_runtime/mod.rs`
// declares `pub mod trace;` for every program). `trace.rs` builds a std
// `IpeTask` future (`async move`/`.await` on the boxed future, no `tokio::`
// item), so it compiles under `--no-default-features`; the always-on glob
// re-export below then keeps `trace_span`/`trace_event`/`trace_attr` reachable
// at the crate root for a sync dependency-model program that names them.
pub mod trace;
pub use file::*;

// The lexical path-validation algorithm — the SINGLE source of truth shared
// with the compiler's literal-path gate (the `ipe_path_core` crate `include!`s
// this exact file). A sibling module (not an extern crate) so it also resolves
// when the runtime is vendored as `mod ipe_runtime` into an emitted app. No
// glob re-export: `path` reaches it via `super::path_core::…`.
pub mod path_core;

// The home-directory variable name and value parser — the SINGLE source of
// truth shared with the compiler sandbox (`ipe_sandbox::home` `include!`s this
// exact file). A sibling module so it also resolves when the runtime is vendored
// as `mod ipe_runtime` into an emitted app; `system` reaches it via
// `super::home_core::…`.
pub mod home_core;

// The private scratch primitive — the SINGLE source of truth shared with the
// compiler sandbox (`ipe_sandbox::scratch` `include!`s this exact file). Every
// runtime temporary path is created through it. `scratch_host` supplies this
// host's entropy source and profile lookup; both are sibling modules so they
// also resolve when the runtime is vendored as `mod ipe_runtime`.
pub mod scratch_core;
pub mod scratch_host;

// The `client desktop` shell's storage key and private app-data directory,
// keyed by the bundle id; the packer parses the same key through
// `browser-open`.
#[cfg(all(
    not(target_arch = "wasm32"),
    any(feature = "webview-shell", feature = "browser-open", test)
))]
pub mod app_data;

// The one way to hand a URL to the system browser: a typed URL grammar per
// origin and the platform opener started through the hardened spawner.
#[cfg(all(feature = "browser-open", not(target_arch = "wasm32")))]
pub mod browser_open;

pub mod path;
pub use path::*;

// `url`: behind the `url` feature (the `::url::` crate is now optional). A
// program that reaches no URL/SSRF/HTTP/WebSocket surface drops it, matching the
// emitted floor where `url` is appended only under `uses_url`.
#[cfg(feature = "url")]
pub mod url;
#[cfg(feature = "url")]
pub use url::*;

#[cfg(feature = "db")]
pub mod db;
// `dsn`: the typed, opaque `Ipe.Db.Dsn` connection descriptor
// (parse-don't-validate). Behind `db` (a DSN is a database-domain type); it
// parses with the `url` crate, which `db` now pulls.
#[cfg(feature = "db")]
pub mod dsn;
#[cfg(feature = "db")]
pub use dsn::*;
// `external_conn`: the live `Ipe.Db.Connection` to a database the app was not
// built against, opened from a parsed `Dsn`. Read-only by phantom type; an
// independent pool of the driver the `Dsn` named. Behind `db` (both sqlx
// drivers link under `db`, so either external dialect is buildable).
#[cfg(feature = "db")]
pub mod external_conn;
#[cfg(feature = "db")]
pub use external_conn::*;
#[cfg(feature = "json")]
pub mod json;
#[cfg(feature = "json")]
pub mod json_text;
#[cfg(feature = "json")]
pub mod json_val;
// The Ipê↔JS boundary-seal codec: the total, fail-closed decode gate a generated
// per-seal-type decoder runs behind. Shares the `json` canonical substrate, so it
// carries the same feature gate.
#[cfg(feature = "json")]
pub mod seal_codec;
#[cfg(feature = "db")]
pub use db::*;
// Telemetry spill — write-through SQLite persistence behind the
// db feature; the always-compiled telemetry sink calls its cfg-stubbed hook.
#[cfg(feature = "db")]
pub mod telemetry_spill;
// `sql_text`: the single `sqlx::AssertSqlSafe` site. Behind `db`, the feature
// that links sqlx for every query user (db, auth, web store and hub, spill).
#[cfg(feature = "db")]
mod sql_text;

pub use config::*;
#[cfg(feature = "config")]
pub use config_decode::*;
pub use core::*;
#[cfg(feature = "json")]
pub use json::*;
// Floor-module glob re-exports: the always-declared modules are unconditional,
// matching the emitted floor. Their tokio-bound items are item-gated inside each
// file (`block_on`, `system_load_env`, … carry both a `feature = "tokio"` and a
// `not(feature = "tokio")` arm), so a sync program's generated prelude — which
// names `block_on` / `system_*` unqualified at the crate root — resolves under
// `--no-default-features`. Gating those globs on `tokio` instead would drop the
// std-available items and break every non-async dependency-model program (E0425).
//
// `log` / `time` re-exports track their module gates (`log` / `time-core`): a
// program that reaches no Log/Time surface drops the module, so its glob must
// drop with it. The emitted prelude's `log_*` / `time_*` wrappers are cut in the
// same case (`project::native_runtime_bindings`), so no unqualified name is left
// dangling at the crate root.
#[cfg(feature = "log")]
pub use log::*;
#[cfg(feature = "random")]
pub use random::*;
pub use system::*;
pub use task::*;
#[cfg(feature = "time-core")]
pub use time::*;
pub use trace::*;

// `Ipe.Encoding` codecs (base64 / url-percent / hex). Behind the `encoding`
// feature (the `base64` / `hex` / `percent-encoding` crates are optional): a
// program that reaches no encoding/bytes kernel — and no crypto/db/server/email/
// jwt/web surface that implies `encoding` — drops all three crates.
#[cfg(feature = "encoding")]
pub mod encoding;
#[cfg(feature = "encoding")]
pub use encoding::*;

// The one request-to-asset route and media-type table every client-bundle host
// answers through.
#[cfg(feature = "encoding")]
pub mod bundle_route;

// `Ipe.Bytes` — distinct `Vec<u8>` byte buffer. Behind `encoding` (its hex /
// base64 kernels use those crates; the std-only half moves with it — module-
// granular gating, matched by the emitted `mod.rs` append).
// Divergence from Ipê: Ipê aliases Bytes = String; Rust maps Bytes to Vec<u8>.
#[cfg(feature = "encoding")]
pub mod bytes;
#[cfg(feature = "encoding")]
pub use bytes::*;

// `Ipe.Regex` regular expressions + `String.isUrl` (its validator body lives
// here). Behind the `regex` feature (the `regex` crate is optional): a program
// that reaches neither an `Ipe.Regex` kernel nor `String.isUrl` drops `regex` and
// its aho-corasick / regex-automata / regex-syntax subtree.
#[cfg(feature = "regex")]
pub mod regex_kernel;
#[cfg(feature = "regex")]
pub use regex_kernel::*;

// JWT needs `jsonwebtoken` (decode) plus json (the deterministic JSON encoder for
// the token payload) and crypto (the HMAC / RSA signing primitives the encode
// path reuses for stable-format tokens). Gated on the `jwt` feature,
// which implies both `json` and `crypto`; keeping `jsonwebtoken` out of the
// floor `json` feature so a plain JSON program does not link it.
#[cfg(feature = "jwt")]
pub mod jwt;
#[cfg(feature = "jwt")]
pub use jwt::*;

// `Ipe.Decimal` exact decimal + `Ipe.Money`. Behind the `decimal`
// feature (the `rust_decimal` crate, with its `arrayvec` subtree): `money.rs`
// builds on `decimal.rs`'s `Decimal` newtype, so the two modules gate together.
// A program that reaches no `Decimal.*`/`Money.*` kernel and no `Db` surface
// (whose `SqlValue` numeric columns decode through `rust_decimal`) drops the
// crate. `Decimal`'s show row lives in `decimal.rs`, so it gates with the type.
#[cfg(feature = "decimal")]
pub mod decimal;
#[cfg(feature = "decimal")]
pub use decimal::*;

#[cfg(feature = "compression")]
pub mod compression;
#[cfg(feature = "compression")]
pub use compression::*;

#[cfg(feature = "csv")]
pub mod csv;
#[cfg(feature = "csv")]
pub use csv::*;

#[cfg(feature = "cache_kernel")]
pub mod cache;
#[cfg(feature = "cache_kernel")]
pub use cache::*;

#[cfg(feature = "tui")]
pub mod tui;
// NB: no `pub use tui::*` — its `diff` module name collides with web's `diff`.
// Re-export only the kernels generated code calls unqualified: `tui_app_ui`
// (Element view, `Tui.tea`). `tui_app` is the String-view driver
// reused by the `Ui.cells` raw-cell escape.
#[cfg(feature = "tui")]
pub use tui::{tui_app, tui_app_ui};

// `Ipe.Uuid` v4 / v7 / parse. Behind the `uuid` feature (the `uuid` crate is
// optional, with no RNG feature: ids are built from `entropy::fill_entropy`
// draws): a program that reaches no `Ipe.Uuid` kernel, no `jwt` surface (its
// `jti` builder) and no `server` / `web` surface (both imply `uuid`) drops the
// crate.
#[cfg(feature = "uuid")]
pub mod uuid_kernel;
#[cfg(feature = "uuid")]
pub use uuid_kernel::*;

// `Ipe.Secret` — opaque secret-string wrapper. Behind the `secret` feature (its
// `zeroize`-on-`Drop` buffer + `subtle` compare): a program that reaches no
// `Secret.*` kernel and holds no `Secret`-typed value drops the module and
// `zeroize`. `secret` implies `crypto-core` for the shared `subtle`. The JWT/Auth
// surface reaches it (its `Algorithm` is a `secret::Secret`), so `jwt` implies
// `secret`.
#[cfg(feature = "secret")]
pub mod secret;
#[cfg(feature = "secret")]
pub use secret::*;

// `Ipe.App` runtime-config front door — the process-wide typed settings
// (`Setting`) a shape app installs at startup, with one precedence
// (`env > settings-in-code > built-in fallback`). Always compiled (its host-bind
// resolution has no optional dep); only the `Db.url` carrier variant, which
// holds a `Secret`, is `secret`-gated inside the module.
pub mod app_config;
pub use app_config::*;

// Canonical HTTP header-name casing, shared by Ipe.Web, Ipe.Http.Server AND
// the outbound `http_client` response path (`http_client` does NOT
// imply `server`, so `server`-only gating would break an `http_client`-only
// build). Gated on the union of its consumers; a default-features build
// omits it (dead code otherwise). The EMITTED project's `mod.rs` declares it
// unconditionally (base module set — `http_client` is always emitted).
#[cfg(any(
    feature = "server",
    feature = "http_client",
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub mod http_header;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub use server::*;
#[cfg(feature = "server")]
pub mod server_stream;
#[cfg(feature = "server")]
pub use server_stream::*;

// ssrf: reqwest-free SSRF deny-private validators. Also enabled when any
// feature that dials a network host is active — db (postgres dial), http_client
// (reqwest), websocket_client — so `VettedDial` is available at every outbound
// network boundary regardless of which transport stack is linked.
// wasm32: NOT pulled in — the browser sandbox, not app code, owns DNS/socket
// access; see `http_client.rs`'s wasm32 doc comment for the full rationale.
#[cfg(any(
    feature = "http_client",
    feature = "websocket_client",
    feature = "db",
    feature = "db-sqlite",
    feature = "db-postgres",
))]
pub mod ssrf;

// wasm32: `Http.get`/`post`/`request` route to `fetch` (see `http_client.rs`'s
// `cfg(target_arch = "wasm32")` split) instead of reqwest.
#[cfg(any(
    feature = "http_client",
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub mod http_client;
#[cfg(any(
    feature = "http_client",
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub use http_client::*;
#[cfg(feature = "http_client")]
pub mod http_stream;
#[cfg(feature = "http_client")]
pub use http_stream::*;

#[cfg(feature = "email")]
pub mod email;
#[cfg(feature = "email")]
pub use email::*;

// `tea` carries the target-neutral `IpeCmd`/`IpeSub` types plus the native
// (tokio) loop; on wasm the wasm-client sink drives the same types with the loop
// halves cfg'd out inside the file. The module gate is feature-based (so the
// composed feature universe reaches it); every tokio-*crate* use inside the file
// is additionally `not(target_arch = "wasm32")`, so a wasm build (browser or
// co-located WASI) compiles the module through its wasm arms with the tokio crate
// — native-only in the manifest — absent.
#[cfg(any(
    feature = "tokio",
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub mod tea;
#[cfg(any(
    feature = "tokio",
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub use tea::*;

// `Ipe.Ffi.Js` ports — the raw typed Ipê↔JS transport behind `Js.send` /
// `Js.subscribe`. Rides `IpeCmd`/`IpeSub` (so it follows `tea`'s gate) and the
// `seal_codec` (so it also needs `json`); available on the native tokio server
// path and the browser wasm-client sink, with the two halves cfg-split inside
// the file. On a co-located WASI (`wasm32-wasip1`) build the wasm-client glue is
// absent, so no `Js.*` port kernel is reachable there — fail-closed: no JS host
// to transport through.
#[cfg(all(
    feature = "json",
    any(
        feature = "tokio",
        all(target_arch = "wasm32", feature = "wasm-client")
    )
))]
pub mod js_port;
#[cfg(all(
    feature = "json",
    any(
        feature = "tokio",
        all(target_arch = "wasm32", feature = "wasm-client")
    )
))]
pub use js_port::*;

// Browser-WASM TEA sink (mount / patch-apply / delegated events). Only
// meaningful on wasm32; the feature keeps native builds' dep graph untouched.
#[cfg(all(target_arch = "wasm32", feature = "wasm-client"))]
pub mod wasm;
// `Cmd.publish` / `Cmd.publishNoEcho` / `PubSub.publish` / `PubSub.publishNoEcho`
// / `Sub.subscribeTopic` resolve to `ipe_runtime::web::pubsub::*` natively; the
// wasm target has no `web` module (Layer 3 — no tokio/axum to link), so its
// in-tab broker (`wasm::pubsub`) exports the SAME bare kernel names. Selective
// re-export (not `pub use wasm::pubsub::*;`) so the broker's internal `Broker` /
// `Listener` types stay unexported, matching the native `live/pubsub.rs`
// re-export.
#[cfg(all(target_arch = "wasm32", feature = "wasm-client"))]
pub use wasm::pubsub::{
    cmd_publish, cmd_publish_no_echo, pubsub_publish, pubsub_publish_no_echo, sub_subscribe_topic,
};

// wasm32: `Ipe.WebSocket` client routes to `web_sys::WebSocket` (see
// `ws_client.rs`'s `cfg(target_arch = "wasm32")` split) instead of
// tokio-tungstenite.
#[cfg(any(
    feature = "websocket_client",
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub mod ws_client;
#[cfg(any(
    feature = "websocket_client",
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub use ws_client::*;

// The operator environment registry: every variable the runtime reads, its one
// accepted form, and the startup check that judges them all. Std-only and
// declared in every module set; reached by qualified path, not glob-re-exported.
pub mod env_grammar;
pub mod env_registry;

// The target authority of an inbound request and the Host admission every app
// listener judges it by. Std-only and declared in every native module set; its
// request judgement is gated on `server` inside the file.
pub mod inbound_authority;

// The one HTML escaper (text and attribute forms). Std-only and declared in
// every module set (the emitted floor and the wasm set too): `html`, the
// always-vendored `telemetry` dev banner, and the debugger overlay all call it,
// so it must exist in a headless server that never vendors `html`. Reached by
// qualified path (`crate::escape::…`); not glob-re-exported.
pub mod escape;

// `Redacted<T>`: the field carrier whose `Debug` never prints the value, worn by
// every secret-role field of a runtime type (server, principal, js_port). Std-only
// and declared in every module set (the emitted floor and the wasm set too).
// Reached by qualified path (`crate::redact::…`); not glob-re-exported.
pub mod redact;

// Ipe.Html / Ipe.Ui render surface — the Html/Attribute/Event ADTs + renderer +
// htmlXxx kernel wrappers. Pure (std only), so always available; a non-Web
// Ipe.Ui app renders via Html.toString without the `web` server module. The
// web module re-exports from here.
pub mod html;
pub use html::*;

// Target-neutral DOM data path (diff → `Vec<Patch>`, handler index, form
// decode). Pure over `html`; shared by the Web SSE wire, the Webview bridge,
// and the browser-WASM sink. NOT glob-re-exported at the root: `web` already
// lifts its items, and a second root glob would shadow-collide under `web`.
pub mod dom;

// Shared CSS/style injection-safety encoders (SafeCssValue / SafeCssPropertyName
// / SafeCssSelector / strip_style_close). One policy, one place — imported by the
// Ipe.Ui inline-style path (`ui/render.rs`), the `<style>` sink (`html.rs`),
// and the Ipe.Css renderers (`css.rs`). See design §Q5.
pub mod css_safety;

// Ipe.Css leaf security kernels (safe_value / safe_prop_name / safe_selector /
// strip_style_close_kernel) — the four primitive shims the compiled-source
// `Ipe.Css` funnels every free-string entry through. Re-exported at the
// crate root so the emitted `pub use ipe_runtime::*` resolves the bare kernel
// names that `naming::kernel_name` emits. Typed length/colour constructors +
// the render fold stay pure Ipê in `Std/Css.ipe`.
pub mod css;
pub use css::*;

// Ipe.Color — the one opaque colour type shared by every surface (Ui/Html/Css
// and the terminal Tui/Cli). Constructors clamp/parse at the boundary; the
// conversions out (`to_css`/`to_hex`/`to_ansi`) are the single renderers each
// surface calls. `to_ansi` is the sole truecolour→256→16 degradation point.
// The `color_*` kernel shims are emitted as bare calls, so the module is
// re-exported at the crate root like every other kernel module.
pub mod color;
pub use color::*;

// The shared CSS length-unit renderer — the single spelling of the `Px`/`Vh`/
// `Vw` units common to `Ipe.Ui.Length` and `Ipe.Css.Length`, so no surface
// re-derives how a shared length is written for CSS.
pub mod length;

// In-process telemetry sink (log/error rings + request counters) — always
// compiled so `Ipe.Log.*` can feed it; the Ipe.Web `console` module serves it.
pub mod telemetry;

// The one typed `Content-Security-Policy` builder every HTML response's
// security headers are assembled from.
pub mod csp;

// The runtime's own stylesheets, all in the cascade layer `ipe`. Dependency-free:
// `ui` writes one, every host page shell the other, and the compiler writes the
// client bundle's `index.html` from the same constant.
pub mod page_style;

// The frame origins a program trusts and what a trusted frame may be
// delegated: the delegation table, the `allow` parser, the registered policy.
pub mod frames;

// The runtime's one OS entropy source: every random mint draws through
// `entropy::fill_entropy`, which refuses instead of panicking.
pub mod entropy;

// Ipe.Ui shared element tree — the general UI abstraction (Element/Attribute/
// Length/Color/...). Backends (Web/Tui/WebView) each render it to their target.
// Referenced by qualified path (`ipe_runtime::ui::*`) from generated code; NOT
// glob-re-exported (its `Attribute` would collide with html's).
pub mod ui;

// Native desktop window backend — the webview host of a `web desktop` delivery
// (a TEA app, so gated on the async runtime like `tea`). The cross-platform floor
// (a stub returning a graceful Err) keeps the backend linking everywhere; the real
// wry/tao window backend needs the system webview dev libs. It imports `tea`, so
// it follows `tea`'s feature gate; the real wry/tao arm is behind the opt-in
// `webview` feature, so a wasm build compiles only the tokio-free `Err` stub.
//
// The `client desktop` bundle shell (`webview::bundle_app`) rides the same
// module behind `webview-shell`, which needs no async runtime.
#[cfg(any(feature = "tokio", feature = "webview-shell"))]
pub mod webview;
#[cfg(feature = "tokio")]
pub use webview::{WebViewAppCfg, WebViewWindowCfg, webview_app};

// `CustomElement.node` custom-element glue generator + SRI-pinned asset addressing. A
// standalone surface (needs only `sha2`/`base64` + the shared wire constants),
// decoupled from the heavy `web` server so the native static/wasm bundler can
// drive the ONE glue generator at build time. `web` implies `widget-assets`, so
// the server path reaches it re-exported as `web::widget_assets` (below).
#[cfg(feature = "widget-assets")]
pub mod widget_assets;

// `Ipe.Ffi.Js` port browser surface (`window.ipe.send` / `onReceive` / `onSync`),
// served content-addressed with SRI — the same fixed-asset addressing
// `widget_assets` uses, identical bytes on every target. Rides `widget-assets`
// (it needs only `sha2` + `base64`).
#[cfg(feature = "widget-assets")]
pub mod js_port_glue;

// The server-free HTML page scaffold (`page_shell` + `STATUS_CSS`) — pure
// `format!`, shared by every render host. Declared under the render-core floor
// so the lean `web` shell and the full `web` module both re-export the ONE
// definition.
#[cfg(feature = "web-core")]
pub mod web_page_core;

// ONE `web` module for every render host. Under `web-core` alone — the
// native-window `webview` backend (over a local IPC bridge) and the browser-WASM
// `wasm-client` sink, neither of which runs an HTTP server — the module compiles
// to just its server-free render core (`dom` diff/dispatch/form, `style_inject`,
// `route`, `literal_table`, `template`, the pure hot-swap datum types, and the
// `page_shell` scaffold). The `web` feature turns the full served surface
// (axum router, SSE, session store, CSRF middleware, pub/sub broker) back on;
// every axum/SSE/session item inside `web/` is `#[cfg(feature = "web")]`, never
// `server`: `server` alone carries none of the served surface's deps, so a
// `server` + `web-core` build (a webview app that also serves `Http.Server`)
// compiles the render core only. One
// `pub mod web;` for both hosts — the module-set closure sees a single `web`, no
// shell.
#[cfg(feature = "web-core")]
pub mod web;
#[cfg(feature = "web-core")]
pub use web::*;

pub mod ffi_polyfills;
pub use ffi_polyfills::*;

// `Ipe.Money` — built on `decimal.rs`'s `Decimal`, so it rides the same
// `decimal` feature (see the `decimal` module above).
#[cfg(feature = "decimal")]
pub mod money;
#[cfg(feature = "decimal")]
pub use money::*;

pub mod math;
pub use math::*;

pub mod bitwise;
pub use bitwise::*;

pub mod dict;
pub use dict::*;
pub mod set;
pub use set::*;

pub mod string;
pub use string::*;

// `Ipe.Locale` — opaque BCP-47 locale handle + locale-aware case mapping.
// The `Locale` struct and `locale_from_tag`/`locale_to_tag`/
// `string_to_upper_in`/`string_to_lower_in` fns are always present (the struct
// is a plain `String` newtype with no optional dep); the ICU4X parsing and
// case-mapping bodies activate under `--features locale`.
pub mod locale;
pub use locale::*;

pub mod basics;
pub use basics::*;

pub mod error;
pub use error::*;

pub mod stringify;
pub use stringify::*;

pub mod retained;
pub use retained::{Bytes, RetainedBytes};

// The one `HttpMethod`: std-only and ungated, so naming a method links no
// client or server dependency.
pub mod http_method;
pub use http_method::*;

pub mod char_kernel;
pub use char_kernel::*;

// `Ipe.Char` General_Category predicates (`isAlpha`/`isUnicodeDigit`/`isLower`/
// `isUpper`/`isAlphaNum`). Behind the `char-category` feature (the sole consumer
// of the `unicode-general-category` table): a program that reaches none of these
// predicates drops the crate. The std-only `Ipe.Char` kernels stay in the
// always-compiled `char_kernel` sibling above.
#[cfg(feature = "char-category")]
pub mod char_category;
#[cfg(feature = "char-category")]
pub use char_category::*;

pub mod list;
pub use list::*;

pub mod io;
pub use io::*;

pub mod debug;
pub use debug::*;

// auth.rs's module-level deps are `argon2` + `bcrypt` + `icu_normalizer`
// (passwords), `jsonwebtoken` (jwt) +
// `serde_json` (json), all carried by `jwt` (which implies crypto + json). Its
// DB flows (register/login/setRole, which reach `sqlx`/`Db`) are individually
// `#[cfg(feature = "db")]` INSIDE the file, so the module compiles under `jwt`
// alone — a no-DB auth program (hashPassword/verify/signToken) needs `auth`
// without pulling `db`. Gating the module on `jwt` alone (db surface item-gated
// within) mirrors the emitted floor, which declares `pub mod auth;` for any
// auth program and gates the db wrappers per-item.
#[cfg(feature = "jwt")]
pub mod auth;
#[cfg(feature = "jwt")]
pub use auth::*;

// The authenticated `Principal`. Its subject is minted only by the server auth
// middleware and consumed by the DB secured (`…As`) operations. The module is
// std + `redact` only, so it is declared on every feature set: a program that
// merely names `Principal` (its type row is ungated) resolves it.
// `principal_mint_with_claims` stays crate-internal; the `principal_*` read
// accessors are the exposed kernels.
pub mod principal;
pub use principal::{
    Principal, principal_claim, principal_has_role, principal_member_of, principal_subject,
};

// The runtime revocation store — the session-layer fail-closed gate.
// Gated on `jwt` (which gates the token-verifying `authed_route` that queries it).
// The store itself is always-on when compiled (it is process-global); the gate
// in `authed_route` only consults it when `RevocationMode::Store` is set.
#[cfg(feature = "jwt")]
pub mod revocation;
#[cfg(feature = "jwt")]
pub use revocation::{
    auth_revocation_is_revoked, auth_revocation_restore_user, auth_revocation_revoke_session,
    auth_revocation_revoke_user,
};

// ── Co-located WASI (`wasm32-wasip1`) effect-floor seal ──────────────────────
//
// A compile-time SEAL for the co-located WASI target: it NAMES every effect
// kernel a `Direct` (`Task Error ()` script) program reaches, so a co-located
// `wasm32-wasip1` build of this crate FAILS to compile the instant any of them
// lacks a WASI-reachable arm — the exact ipe-accepts-then-cargo-fails hole the
// pipeline SEAL forbids, turned into a build break here rather than a downstream
// `cargo build --target wasm32-wasip1` failure.
//
// Every kernel below maps to a real WASI capability (stdio, the WASI clock, the
// preopened-dir filesystem, `random_get` entropy) — never a silent no-op of a
// security-relevant effect. Effects with no WASI mapping (subprocess spawn) are
// deliberately absent from this floor: `std::process` compiles on WASI and its
// unsupported spawn returns a typed `Err`, so it stays fail-closed through the
// existing `Result` channel without a special arm. The JS-host/reactor surfaces
// (`Ffi.Js` ports, the TEA loop, the webview) are gated off this target entirely
// (see the `js_port` / `tea` / `webview` gates above).
//
// Gated to the co-located WASI build (`wasm32-wasip1` without the browser
// `wasm-client` glue) so it neither perturbs a native or browser build nor runs
// as a host `cargo test` — its whole job is to make the WASI *build* prove the
// floor resolves. `type_id`-free: it only takes function pointers.
// The always-compiled floor: `io` / `file` / `system` / `task` carry no feature
// gate, so a co-located WASI build at ANY feature set must resolve them.
#[cfg(all(target_arch = "wasm32", not(feature = "wasm-client")))]
const _WASI_EFFECT_FLOOR_SEAL: () = {
    // Binding each kernel (monomorphised at the crate's concrete `IpeError`)
    // forces name resolution at compile time; a missing WASI arm is a hard E0425
    // on the wasip1 build. A bare reference — not an explicit `fn`-pointer type —
    // so the seal proves the symbol without restating each (complex) signature.
    type E = crate::error::IpeError;
    let _ = crate::io::io_write_stdout::<E>;
    let _ = crate::io::io_write_stderr::<E>;
    let _ = crate::io::io_println::<E>;
    let _ = crate::io::io_read_line::<E>;
    let _ = crate::file::file_read_file::<E>;
    let _ = crate::file::file_write_file::<E>;
    let _ = crate::system::system_args::<E>;
    let _ = crate::system::system_getenv::<E>;
    // The reactor spine a `Direct` program's `main` drives through: the std-only
    // single-thread executor (no tokio, no spawn) is the LIVE arm on WASI.
    let _ = crate::task::task_run::<E, ()>;
    let _ = crate::task::block_on::<E, i64>;
    // The entry `fn main` calls: it builds the entry task inside the catch.
    let _ = crate::task::block_on_entry::<E, i64, fn() -> crate::core::IpeTask<E, i64>>;
    let _ = crate::task::task_parallel::<E, i64>;
};

// The `Ipe.Time` clock reads live behind `time-core`; a WASI build that reaches
// a `Time.*` kernel selects it, and then the clock must resolve against the real
// WASI clock (`SystemTime`/`chrono`), never the browser `Date.now()` substitute.
#[cfg(all(
    target_arch = "wasm32",
    not(feature = "wasm-client"),
    feature = "time-core"
))]
const _WASI_TIME_FLOOR_SEAL: () = {
    type E = crate::error::IpeError;
    let _ = crate::time::time_now::<E>;
    let _ = crate::time::time_unix_millis::<E>;
    let _ = crate::time::time_sleep::<E>;
};

/// Source scans over client JavaScript, read through one comment-aware lexer.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod js_document_scan {
    /// Whether `c` can continue a JavaScript identifier.
    const fn is_ident(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_' || c == '$'
    }

    /// `js` with each comment blanked, newlines kept.
    ///
    /// A comment opens only outside a string literal, at a line start or after
    /// whitespace, so a `//` or `/*` inside a string, a URL, a regex or a MIME
    /// pattern stays code and the scan still reads what follows it. A quote or
    /// apostrophe string ends at its line's end, so a quote inside a regex
    /// literal misreads no more than the rest of its line; a template literal
    /// may span lines.
    fn strip_comments(js: &str) -> String {
        let mut out = String::with_capacity(js.len());
        let mut prev = '\n';
        let mut quote: Option<char> = None;
        let mut chars = js.chars().peekable();
        while let Some(c) = chars.next() {
            if let Some(q) = quote {
                out.push(c);
                if c == '\\' {
                    if let Some(escaped) = chars.next() {
                        out.push(escaped);
                    }
                } else if c == q || (c == '\n' && q != '`') {
                    quote = None;
                }
                prev = c;
                continue;
            }
            let opens = prev.is_whitespace() && c == '/';
            match (opens, chars.peek().copied()) {
                (true, Some('/')) => {
                    while chars.peek().is_some_and(|n| *n != '\n') {
                        chars.next();
                    }
                    out.push(' ');
                    prev = ' ';
                }
                (true, Some('*')) => {
                    chars.next();
                    let mut star = false;
                    for n in chars.by_ref() {
                        if n == '\n' {
                            out.push('\n');
                        }
                        if star && n == '/' {
                            break;
                        }
                        star = n == '*';
                    }
                    out.push(' ');
                    prev = ' ';
                }
                _ => {
                    if matches!(c, '"' | '\'' | '`') {
                        quote = Some(c);
                    }
                    out.push(c);
                    prev = c;
                }
            }
        }
        out
    }

    /// Every line of `js` that names the global `document` outside the bound table.
    ///
    /// The two admitted forms are a bare `typeof document`, never followed by a
    /// member access, and the table's closing `})(document)`; any other mention
    /// (`document.body`, `document["body"]`, `typeof document.body`,
    /// `window.document`, `f(document)`) is reported with its line number.
    pub(super) fn unbound_document_reads(js: &str) -> Vec<String> {
        let code = strip_comments(js);
        let mut found = Vec::new();
        for (at, _) in code.match_indices("document") {
            let before = code.get(..at).unwrap_or_default();
            let after = code.get(at + "document".len()..).unwrap_or_default();
            if before.chars().next_back().is_some_and(is_ident)
                || after.chars().next().is_some_and(is_ident)
            {
                continue;
            }
            let is_typeof = before
                .trim_end()
                .strip_suffix("typeof")
                .is_some_and(|rest| !rest.chars().next_back().is_some_and(is_ident))
                && !after.trim_start().starts_with(['.', '[', '?']);
            let is_table_close = before.ends_with("})(") && after.starts_with(')');
            if !(is_typeof || is_table_close) {
                let line = before.matches('\n').count() + 1;
                let text = code.lines().nth(line - 1).unwrap_or_default().trim();
                found.push(format!("line {line}: {text}"));
            }
        }
        found
    }

    /// The byte offset of each mention of `name` in `code` as a whole identifier.
    fn identifier_offsets<'a>(code: &'a str, name: &'a str) -> impl Iterator<Item = usize> + 'a {
        code.match_indices(name).filter_map(move |(at, _)| {
            let before = code.get(..at).unwrap_or_default();
            let after = code.get(at + name.len()..).unwrap_or_default();
            let bounded = !before.chars().next_back().is_some_and(is_ident)
                && !after.chars().next().is_some_and(is_ident);
            bounded.then_some(at)
        })
    }

    /// The trimmed text of the line of `code` that holds byte offset `at`.
    fn line_text(code: &str, at: usize) -> String {
        let start = code
            .get(..at)
            .and_then(|before| before.rfind('\n'))
            .map_or(0, |n| n + 1);
        let end = code
            .get(at..)
            .and_then(|after| after.find('\n'))
            .map_or(code.len(), |n| at + n);
        code.get(start..end).unwrap_or_default().trim().to_owned()
    }

    /// Every code line of `js` that names `name` as a whole identifier, once per mention.
    ///
    /// Comments are skipped; a string literal spelling `name` counts as a mention.
    pub(super) fn name_sites(js: &str, name: &str) -> Vec<String> {
        let code = strip_comments(js);
        identifier_offsets(&code, name)
            .map(|at| line_text(&code, at))
            .collect()
    }

    /// Every code line of `js` that uses one of `globals` other than as `typeof g` or `g.member`.
    ///
    /// A computed read (`g[k]`, `g?.[k]`), an alias (`var w = g`), an argument
    /// (`f(g)`) and a comparison are each reported once per mention, in source order.
    pub(super) fn bare_global_sites(js: &str, globals: &[&str]) -> Vec<String> {
        let code = strip_comments(js);
        let mut found: Vec<(usize, String)> = Vec::new();
        for global in globals {
            for at in identifier_offsets(&code, global) {
                let before = code.get(..at).unwrap_or_default();
                let after = code
                    .get(at + global.len()..)
                    .unwrap_or_default()
                    .trim_start();
                let is_member = after
                    .strip_prefix("?.")
                    .or_else(|| after.strip_prefix('.'))
                    .is_some_and(|rest| rest.trim_start().chars().next().is_some_and(is_ident));
                let is_typeof = before
                    .trim_end()
                    .strip_suffix("typeof")
                    .is_some_and(|rest| !rest.chars().next_back().is_some_and(is_ident))
                    && !after.starts_with(['.', '[', '?']);
                if !(is_member || is_typeof) {
                    found.push((at, line_text(&code, at)));
                }
            }
        }
        found.sort_by_key(|(at, _)| *at);
        found.into_iter().map(|(_, line)| line).collect()
    }

    mod tests {
        use super::{bare_global_sites, name_sites};

        const GLOBALS: &[&str] = &["window", "self", "globalThis", "this"];

        #[test]
        fn the_site_scans_report_every_late_handle_read() {
            let late_dotted = "function f() { window.__ipeNative.postMessage(x); }";
            assert_eq!(
                name_sites(late_dotted, "__ipeNative"),
                vec![late_dotted.to_owned()]
            );
            let late_computed = "function sink() { return window[BRIDGE_CHANNEL]; }";
            assert_eq!(
                name_sites(late_computed, "BRIDGE_CHANNEL"),
                vec![late_computed.to_owned()]
            );
            assert_eq!(
                bare_global_sites(late_computed, GLOBALS),
                vec![late_computed.to_owned()]
            );
            let alias = "var ch = BRIDGE_CHANNEL;";
            assert_eq!(name_sites(alias, "BRIDGE_CHANNEL"), vec![alias.to_owned()]);
            let late_kit = "function g() { return window.webkit.messageHandlers; }";
            assert_eq!(name_sites(late_kit, "webkit"), vec![late_kit.to_owned()]);
            for computed in [
                "var h = window[\"__ipe\" + \"Native\"];",
                "var h = self[x];",
                "var h = globalThis?.[x];",
                "var h = this[x];",
                "var w = window;",
                "keys(window);",
                "var h = window.self[x];",
                "var { __ipeNative: h } = window;",
                "with (window) { h = __x; }",
                "var d = Object.getOwnPropertyDescriptor(window, k);",
                "var h = Reflect.get(globalThis, k);",
                "var h = typeof window[k];",
            ] {
                assert!(
                    !bare_global_sites(computed, GLOBALS).is_empty(),
                    "accepted: {computed}"
                );
            }
        }

        #[test]
        fn the_site_scans_pass_member_reads_typeof_and_comments() {
            let js = "if (typeof window === \"undefined\") {}\n\
                      window.addEventListener(\"focus\", f);\n\
                      var s = window?.speechSynthesis;\n\
                      // window[BRIDGE_CHANNEL] and window.webkit are never read\n\
                      var c = navigator.webkitConnection; var p = window.__ipePortSend;\n";
            assert_eq!(bare_global_sites(js, GLOBALS), Vec::<String>::new());
            assert_eq!(name_sites(js, "BRIDGE_CHANNEL"), Vec::<String>::new());
            assert_eq!(name_sites(js, "webkit"), Vec::<String>::new());
            assert_eq!(name_sites(js, "__ipeNative"), Vec::<String>::new());
        }
    }

    mod document_tests {
        use super::unbound_document_reads;

        #[test]
        fn the_scan_refuses_every_direct_document_read() {
            for js in [
                "var b = document.body;",
                "var b = document[\"body\"];",
                "var b = window.document.body;",
                "f(document);",
                "if (x === document) {}",
                "var u = \"http://x\"; document.title = u;",
                "var t = typeof document.body;",
                "var t = typeof document[\"body\"];",
                "var t = typeof document?.body;",
                "var s = \" //\"; document.body;",
                "var s = ' /*'; document.body; // */",
                "var s = ` //`; document.body;",
            ] {
                assert!(!unbound_document_reads(js).is_empty(), "accepted: {js}");
            }
        }

        #[test]
        fn the_scan_admits_the_table_and_typeof_and_comments() {
            let js = "var t = (function(doc) {\n  return doc;\n})(document);\n\
                      if (typeof document === \"undefined\") {}\n\
                      // document.body is never read\n\
                      x(); /* document.body\n  either */\n\
                      var r = \"documentElement\"; input.accept = \"image/*\";\n";
            assert_eq!(unbound_document_reads(js), Vec::<String>::new());
        }
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod control_surface_absence {
    // The dev-loop control channel — the `control` module and its loopback
    // `server` accept-loop — is present ONLY under a dev-loop surface (`web`,
    // `debugger`, or `control-wire`) and never in an `ipe release` artifact,
    // which carries none of them. The `#[cfg(any(feature = "web", feature =
    // "debugger", feature = "control-wire"))]` on `mod control` (and the native
    // `tokio` gate on `control::server`) IS the compile-time absence proof — a
    // release build cannot name either symbol. Pin the gate itself so a widening
    // of it (e.g. dropping the feature guard) breaks this standing check rather
    // than silently shipping the surface.
    #[test]
    fn control_surface_matches_the_dev_loop_gate() {
        let control_present = cfg!(any(
            feature = "web",
            feature = "debugger",
            feature = "control-wire"
        ));
        let server_present =
            control_present && cfg!(feature = "tokio") && !cfg!(target_arch = "wasm32");
        // A release build selects neither dev-loop feature, so both are absent.
        if !control_present {
            assert!(
                !server_present,
                "the control server cannot be present without the control module"
            );
        }
        // The server is native-only: it can never be present on wasm.
        if cfg!(target_arch = "wasm32") {
            assert!(!server_present, "the control server is native-only");
        }
    }
}

// Names every path the runtime `clippy.toml` denies, so a stale path breaks the
// test build instead of silently disabling its lint.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod clippy_paths_resolve;
