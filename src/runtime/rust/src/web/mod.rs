//! Ipe.Web on the Rust backend — HTTP-first render + SSE patch loop.
//! Generic over the app's (Model, Msg); no `any`, static dispatch only.
// Re-exported from the target-neutral `dom` module (shared with the
// browser-WASM sink); module aliases keep `web::diff::Patch`-style paths valid.
pub use crate::dom::diff;
pub use crate::dom::dispatch;
pub use diff::*;
pub use dispatch::*;
// `sse` is the axum Server-Sent-Events patch channel — server-only.
#[cfg(feature = "web")]
pub mod sse;
pub use crate::dom::form;
pub use form::*;
#[cfg(feature = "web")]
pub use sse::*;
// The appearance-literal table now lives at the crate root (a pure, dev-loop
// module shared with the loopback tui/cli hot-swap path, which links no
// `web-core`). Re-exported here so `web::literal_table` / `web::LiteralTable`
// paths stay valid for the served render host's callers.
pub use crate::literal_table;
pub use crate::literal_table::LiteralTable;
pub mod template;
pub use template::{Template, TemplateAttr, materialize_template, template_of};
pub mod route;
pub use route::*;
// `console` (dev telemetry ingest) and `csrf` (axum CSRF middleware +
// `crate::server` re-exports) are axum/`server`-only. `style_inject` is pure
// render-core and stays unconditional.
#[cfg(feature = "web")]
pub mod console;
#[cfg(feature = "web")]
pub mod csrf;
// A cookieless page request proves its Fetch Metadata before a session is minted.
#[cfg(feature = "web")]
mod mint_proof;
// Every byte a session keeps resident is charged against a nested byte budget.
#[cfg(feature = "web")]
pub(crate) mod budget;
// Every `Perform` Cmd a session starts holds one unit of its nested Cmd budget.
#[cfg(feature = "web")]
mod cmd_admission;
pub mod style_inject;
// Custom-element (`CustomElement.node`) registration glue + SRI-pinned author-JS serving.
// The generator lives at the crate top level (`crate::widget_assets`) so the
// build-time static/wasm bundler can reach it without the server surface; `web`
// re-exports it here so the server's `ipe_runtime::web::widget_assets::*` path
// (the process-start `register` + route mounting) keeps its security shape.
// Populated
// once at process start by the generated `main`; inert for a widget-free program.
// Rides the `web` feature (which lists `widget-assets`); the server surface is
// its only in-module consumer.
#[cfg(feature = "web")]
pub use crate::widget_assets;
// Pre-built console child + reverse-proxy — spawns the bundled console
// binary and proxies /_ipe/console/*; falls back to in-process `console` when the
// binary is absent. Uses reqwest for the reverse-proxy path and the `web`
// surface (tokio process, the hardened child spawner); gated on both so a web
// app that makes no outbound HTTP calls (no `http_client` feature) stays
// reqwest-free and a server-only or webview build never compiles it.
#[cfg(all(feature = "web", feature = "http_client"))]
pub mod console_proxy;
// Observability middleware + noise ingest — axum request/response types, server-only.
#[cfg(feature = "web")]
pub mod observability;
// The worker script bodies served at the app's worker route.
#[cfg(feature = "web")]
pub mod worker;
// The browser install offer: the web app manifest, the icon and their head links.
#[cfg(feature = "web")]
pub mod install;
// Observability export pipelines: federation push to a parent ingest
// and remote-hub OTLP push. Both env-gated + inert by default.
// Use reqwest for outbound push; gated so a web app with no outbound HTTP
// kernel (`http_client` absent) stays reqwest-free.
#[cfg(all(feature = "web", feature = "http_client"))]
pub mod hub_exporter;
#[cfg(all(feature = "web", feature = "http_client"))]
pub mod push_exporter;
// Hub read-side kernels (the bundled console's data plane). Gated on `db` —
// they read the SQLite telemetry spill via sqlx, so a `live`-only program with
// no db never compiles them and stays sqlx-free.
#[cfg(feature = "db")]
pub mod hub;
#[cfg(feature = "db")]
pub use hub::*;
// `req` builds a `WebReq` from an axum request; `store` is the axum/sqlx session
// store — both server-only. Render hosts take their `WebReq` from the
// target-neutral `crate::dom::req` instead.
#[cfg(feature = "web")]
pub mod req;
#[cfg(feature = "web")]
pub use req::*;
#[cfg(feature = "web")]
pub mod store;
#[cfg(feature = "web")]
pub use store::*;
// Additive-superset Model reconstruction: keeps a returning session's state
// when the app's `Model` gains a new field (see the module doc). A pure,
// self-contained decision + splice over a self-describing checkpoint body.
pub mod additive;
// The session-aware pub/sub broker (`crate::tea` + tokio broadcast) — server-only.
#[cfg(feature = "web")]
pub mod pubsub;
// Inert `update`-arm transitions: the logic counterpart of the appearance
// `literal_table`. A data-describable `update` arm (a field record-update, a
// toggle, a setter) reduces to a `Transition` datum run by the compiled
// `apply_transition` — one update semantics, dev == prod (see the module doc).
pub mod transition;
pub use transition::Transition;
// The `apply_transition*` server-side session-Model mutators are gated at their
// definition on `any(db, redis_store, web)`; mirror that on the re-export so the
// render core (which never mutates a server-held Model) drops them cleanly.
#[cfg(any(feature = "db", feature = "redis_store", feature = "web"))]
pub use transition::{apply_transition, apply_transition_hot};
// The additive-only `Msg` SET codec: a schema-tagged descriptor of the running
// program's `Msg` variant surface. Gates whether a live edit that adds a variant
// (plus its arm and a button firing it) may hot-swap — accepted only when the new
// set is a proven additive superset of the live one, so a returning session's
// in-flight `handler_id`s still resolve (see the module doc).
pub mod msg_set;
// Inert `subscriptions`-entry descriptions: the TEA-loop counterpart of the
// `transition` table. A data-describable subscription (`Time.every 1000 Tick`)
// reduces to a `SubDescription` datum built by the compiled `sub_every_hot` —
// one subscription semantics, dev == prod (see the module doc).
pub mod sub_desc;
pub use sub_desc::SubDescription;
#[cfg(any(feature = "db", feature = "redis_store", feature = "web"))]
pub use sub_desc::{build_sub, sub_every_hot};
// Inert session-`init` datum: the STARTING-`Model` counterpart of `transition`.
// A data-describable `init` (a record of closed leaf values, `Cmd.none`) reduces
// to an `InitDatum` decoded by the compiled `apply_init_hot` at session creation
// only — one init semantics, dev == prod, and session-scoped by construction (a
// live session never re-consults it). See the module doc.
pub mod init_datum;
pub use init_datum::InitDatum;
#[cfg(any(feature = "db", feature = "redis_store", feature = "web"))]
pub use init_datum::{apply_init, apply_init_hot};
// Inert `update`-arm Cmd WIRING: which compiled effect an arm fires, as data
// (the effect BODY stays compiled). A wiring edit — an arm now fires a different
// already-compiled effect — is a data patch selected by the compiled
// `select_cmd_hot`; a genuinely-new effect body grows the arm's effect table and
// recompiles. See the module doc.
pub mod cmd_wiring;
pub use cmd_wiring::CmdWiring;
#[cfg(any(feature = "db", feature = "redis_store", feature = "web"))]
pub use cmd_wiring::{fire_cmd_wiring, select_cmd_hot, select_effect};
// Explicit re-export of ONLY the codegen-referenced kernel functions. A glob
// (`pub use pubsub::*`) leaked the broker's `Event<T>` into this namespace,
// colliding with the HTML `Event` enum re-exported below (`pub use …html::*`)
// and surfacing as `error: `Event` is ambiguous` in generated code that names
// `ipe_runtime::Event`. The broker internals (`Event`, `Broker`, `broker`,
// `subscribe`, `publish`) are `pub(crate)` in pubsub.rs — they never leave the
// crate, so they don't need re-exporting here.
#[cfg(feature = "web")]
pub use pubsub::{
    cmd_publish, cmd_publish_no_echo, pubsub_publish, pubsub_publish_no_echo, sub_subscribe_topic,
};

// Html ADTs + renderer now live in the standalone top-level `html` module;
// re-export them so live submodules (diff.rs, store.rs, …) that `use super::*`
// still see Html / Attribute / Event / render_html / html_render_. The render
// core reaches `crate::html` directly, so the re-export rides the server surface.
#[cfg(feature = "web")]
pub use crate::html::*;

#[cfg(feature = "web")]
use super::*;

/// Body returned with a session-miss 404 from `/_ipe/event` and `/_ipe/sse`.
///
/// LOAD-BEARING CONTRACT — `client.js` `__ipeProbeSessionLost` only triggers
/// `__ipeReloadDocument()` (the SSE-reconnect recovery path) when a probe
/// POST gets a 404 + `X-Ipê-Web: 1` AND the body CONTAINS the substring
/// `"session not found"` (client.js l1481/l1530/l1536).  backend returns
/// the same string; diverging it (the old `"no session"` body) silently broke
/// recovery after a server restart — the browser shows "Reconnecting…" forever.
/// Guarded by `session_lost_body_tests`.
#[cfg(feature = "web")]
const SESSION_LOST_BODY: &str = "session not found";

// ─── Client assets ────────────────────────────────────────────────────────────

/// The browser-side Ipe.Web client JS asset. The 12 header `%`-verb
/// lines are replaced with static literals; the two `%%` CSS escapes are
/// un-escaped to `%`.
#[cfg(feature = "web")]
const CLIENT_JS: &str = include_str!("client.js");

/// Content-addressing for the client asset: computed ONCE at first access via
/// `OnceLock`. Holds `(hex16, base64full)` where:
///   - `hex16` — first 16 hex chars of SHA-256(CLIENT_JS) → used in the URL
///     (`/_ipe/client.<hex16>.js`) for cache-busting.
///   - `base64full` — standard base64 of the full 32-byte SHA-256 digest → the
///     `integrity="sha256-<base64full>"` SRI attribute value.
///
/// Both are derived from the same digest, computed once and interned.
/// The `sha2` crate is unconditionally available in every generated Web project
/// (`default` features always include `crypto` which gates `sha2`).
#[cfg(feature = "web")]
static CLIENT_JS_HASH: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();

/// Return `(hex16, base64full)` for `CLIENT_JS`, computing once on first call.
#[cfg(feature = "web")]
fn client_js_hashes() -> &'static (String, String) {
    CLIENT_JS_HASH.get_or_init(|| {
        use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(CLIENT_JS.as_bytes()).into();
        let hex16: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        let base64full = B64.encode(digest);
        (hex16, base64full)
    })
}

/// The content-addressed URL path for the client JS asset, e.g.
/// `/_ipe/client.a1b2c3d4e5f6a7b8.js`. The path is stable for a given
/// `client.js` build and changes whenever the file changes — making
/// `Cache-Control: immutable` safe. Callers may prepend the sub-app `base`.
#[cfg(feature = "web")]
pub fn client_js_path() -> String {
    let (hex16, _) = client_js_hashes();
    format!("/_ipe/client.{}.js", hex16)
}

// ─── Page renders ─────────────────────────────────────────────────────────────

// `page_shell` + its `STATUS_CSS` rules are the server-free page scaffold; they
// live in the render-core `web_page_core` module (shared with the lean render
// hosts) and are re-exported here so every `page_shell(...)` call site in this
// module — and the emitted `ipe_runtime::web::page_shell` path — stays valid.
pub use crate::web_page_core::page_shell;

/// Render `view(model)` to a full HTML page and print it — the static
/// render path (the interactive server is `web_app`).
#[cfg(feature = "web")]
pub fn web_render_static<E, Model, Msg, FView>(view: FView, model: Model) -> IpeTask<E, ()>
where
    E: Send + 'static,
    Model: Send + 'static,
    Msg: Send + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + 'static,
{
    Box::pin(async move {
        let mut tree = view(model);
        assign_ipe_ids(&mut tree, "r");
        style_inject::apply_style_injections(&mut tree);
        crate::system::write_stdout_line(&render_page(&render_html(&tree)));
        IpeResult::Ok(())
    })
}

/// Static SSR page: body only, no client JS.
#[cfg(feature = "web")]
pub fn render_page(body: &str) -> String {
    page_shell("", &format!("<div id=\"ipe-root\">{body}</div>"), "")
}

/// Escape a serde-serialised JSON string for embedding inside a `<script>`
/// element.
///
/// The one JSON-in-HTML escaper: every JSON value a page carries in a
/// `<script type="application/json">` block passes through it. JSON alone is not
/// sufficient in HTML script-data context: a string field containing
/// `</script>` would end the element and break out into markup, and `<!--`
/// would switch the tokenizer into its escaped state. `serde_json`'s own output
/// already encodes control characters, so the five characters below are the
/// only ones left to escape.
///
/// Each becomes its JSON `\uXXXX` escape, which every JSON parser (including
/// `serde_json` and `JSON.parse`) decodes back to the same character:
/// - U+003C `<` (forecloses `</script` and `<!--`)
/// - U+003E `>` (forecloses `]]>` and `-->`)
/// - U+0026 `&` (forecloses HTML character references)
/// - U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR (JSON-legal but
///   line terminators to older JavaScript parsers)
#[cfg(feature = "web")]
pub fn island_escape(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for ch in json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(all(test, feature = "web"))]
mod island_escape_tests {
    use super::island_escape;

    #[test]
    fn escapes_lt_gt_amp() {
        let input = r#"{"k":"<b>&amp;</b>"}"#;
        let out = island_escape(input);
        assert!(!out.contains('<'));
        assert!(!out.contains('>'));
        assert!(!out.contains('&'));
        assert!(out.contains("\\u003c"));
        assert!(out.contains("\\u003e"));
        assert!(out.contains("\\u0026"));
    }

    #[test]
    fn script_injection_foreclosed() {
        let payload = r#"{"x":"</script><script>evil()</script>"}"#;
        let out = island_escape(payload);
        assert!(!out.contains("</script>"), "script tag must not be present");
    }

    #[test]
    fn line_separator_escaped() {
        let payload = "\u{2028}\u{2029}";
        let out = island_escape(payload);
        assert!(!out.contains('\u{2028}'));
        assert!(!out.contains('\u{2029}'));
        assert!(out.contains("\\u2028"));
        assert!(out.contains("\\u2029"));
    }

    #[test]
    fn plain_json_is_lossless() {
        let payload = r#"{"count":42,"name":"hello"}"#;
        let out = island_escape(payload);
        assert_eq!(out, payload); // nothing to escape
    }
}

/// The client's numeric tuning ceilings, keyed by their boot-block name.
///
/// The client reads each under `cfg.tuning`; `0` passes through unchanged.
#[cfg(feature = "web")]
const CLIENT_TUNING_CEILINGS: [(&str, crate::system::EnvCeiling); 8] = {
    const fn tuning(name: &'static str, default: u64) -> crate::system::EnvCeiling {
        crate::system::EnvCeiling::new(
            name,
            default,
            crate::system::ZeroCeiling::Accepted,
            "decimal count",
        )
    }
    [
        (
            "RETRY_BASE_MS",
            tuning(
                crate::env_registry::web_tuning::WEB_RETRY_BASE_MS.name(),
                500,
            ),
        ),
        (
            "RETRY_MAX_MS",
            tuning(
                crate::env_registry::web_tuning::WEB_RETRY_MAX_MS.name(),
                16000,
            ),
        ),
        (
            "RETRY_MAX_ATTEMPTS",
            tuning(
                crate::env_registry::web_tuning::WEB_RETRY_MAX_ATTEMPTS.name(),
                10,
            ),
        ),
        (
            "RETRY_FAST_MS",
            tuning(
                crate::env_registry::web_tuning::WEB_RETRY_FAST_MS.name(),
                200,
            ),
        ),
        (
            "RETRY_FAST_WINDOW_MS",
            tuning(
                crate::env_registry::web_tuning::WEB_RETRY_FAST_WINDOW_MS.name(),
                3000,
            ),
        ),
        (
            "EVENT_QUEUE_MAX",
            tuning(crate::env_registry::web_tuning::WEB_QUEUE_MAX.name(), 50),
        ),
        (
            "HELLO_TIMEOUT_MS",
            tuning(
                crate::env_registry::web_tuning::WEB_HELLO_TIMEOUT_MS.name(),
                8000,
            ),
        ),
        (
            "HEARTBEAT_TTL_MS",
            tuning(
                crate::env_registry::web_tuning::WEB_HEARTBEAT_TTL_MS.name(),
                35000,
            ),
        ),
    ]
};

/// The client's numeric tuning values, keyed by their [`CLIENT_TUNING_CEILINGS`]
/// name.
#[cfg(feature = "web")]
type ClientTuning = std::collections::BTreeMap<&'static str, u64>;

/// The client's numeric tuning values, resolved once per process.
///
/// [`build_web_router`] refuses to start on a refusal here, so every page a
/// served app renders reads the resolved `Ok`; a render that still meets a
/// refusal refuses the page ([`BootRefusal::TuningRefused`]).
#[cfg(feature = "web")]
fn client_tuning() -> &'static Result<ClientTuning, crate::system::EnvCeilingRefusal> {
    static TUNING: std::sync::OnceLock<Result<ClientTuning, crate::system::EnvCeilingRefusal>> =
        std::sync::OnceLock::new();
    TUNING.get_or_init(|| {
        CLIENT_TUNING_CEILINGS
            .into_iter()
            .map(|(key, ceiling)| ceiling.read::<u64>().map(|value| (key, value)))
            .collect()
    })
}

/// Whether the client's connection banner is on.
///
/// `IPE_WEB_BANNER` set to `off`, `0` or `false` turns it off; anything else,
/// or no value, leaves it on.
#[cfg(feature = "web")]
fn web_banner_enabled() -> bool {
    !matches!(
        crate::env_registry::web_tuning::WEB_BANNER.raw()
            .ok()
            .map(|s| s.trim().to_ascii_lowercase()),
        Some(ref v) if v == "off" || v == "0" || v == "false"
    )
}

/// Whether this process runs behind the dev-watch blue-green proxy.
///
/// `IPE_WEB_SWAP_TOAST` set to a non-empty value other than `0` means a
/// reconnect is an expected rebuild cutover, not an outage: the client then
/// greets a reconnect with a brief "updated ✓" toast instead of the amber
/// "Reconnecting…" banner. Only the `ipe dev watch` blue-green path sets it; a
/// release or `ipe dev run` server never does, so it defaults off there.
#[cfg(feature = "web")]
fn web_swap_toast() -> bool {
    matches!(
        crate::env_registry::web_tuning::WEB_SWAP_TOAST.raw()
            .ok()
            .map(|s| s.trim().to_string()),
        Some(ref v) if !v.is_empty() && v != "0"
    )
}

/// The client configuration a live page boots with.
///
/// Every field is required by the client: it refuses to boot on a missing or
/// mistyped one, so there is no client-side default to drift from these.
#[cfg(feature = "web")]
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientConfig<'a> {
    banner_enabled: bool,
    swap_toast: bool,
    tuning: &'a ClientTuning,
    msg_reconnecting: &'a str,
    msg_updated: &'a str,
    msg_offline: &'a str,
}

#[cfg(feature = "web")]
impl<'a> ClientConfig<'a> {
    /// The configuration of this process, over its resolved `tuning`.
    fn from_env(tuning: &'a ClientTuning) -> Self {
        Self {
            banner_enabled: web_banner_enabled(),
            swap_toast: web_swap_toast(),
            tuning,
            msg_reconnecting: "Reconnecting…",
            msg_updated: "updated ✓",
            msg_offline: "Connection lost — refresh to retry",
        }
    }
}

/// The boot data a live page hands its client, serialized as one JSON object.
#[cfg(feature = "web")]
#[derive(serde::Serialize)]
struct BootConfig<'a> {
    sid: &'a str,
    epoch: String,
    base: &'a str,
    csrf: &'a str,
    /// The browser path of the served page, absent when it has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    route: Option<&'a str>,
    cfg: ClientConfig<'a>,
    /// The listed frame origins, as the server's verdict reads them; absent
    /// when none is listed.
    #[serde(rename = "frameOrigins", skip_serializing_if = "Vec::is_empty")]
    frame_origins: Vec<String>,
    /// The granted capability suffixes a trusted frame's gated features
    /// need; absent when none is granted.
    #[serde(rename = "frameGrants", skip_serializing_if = "Vec::is_empty")]
    frame_grants: Vec<&'static str>,
    /// Whether a trusted frame's popups may leave its sandbox; absent when
    /// they may not.
    #[serde(rename = "escapePopups", skip_serializing_if = "std::ops::Not::not")]
    escape_popups: bool,
}

/// Whether a served page holds escaped popups: only when an origin is
/// `listed` and the page is not `framed` by another site, so its
/// `Cross-Origin-Opener-Policy: same-origin` binds.
#[cfg(feature = "web")]
const fn escaped_popups(listed: bool, framed: bool) -> crate::frames::EscapedPopups {
    crate::frames::EscapedPopups::when(listed && !framed)
}

/// The escaped-popup mark of every page this process serves.
#[cfg(feature = "web")]
fn served_popups() -> crate::frames::EscapedPopups {
    escaped_popups(
        !crate::frames::policy().origins().is_empty(),
        csrf::frame_ancestors().is_some(),
    )
}

/// The authority a served page's frame verdict reads: the one the host
/// admission judged, or `Unknown` when none was, or when the origin check
/// is `Off` (the operator has declared that `Host` does not name the public
/// origin).
#[cfg(feature = "web")]
const fn served_page_authority(
    admitted: Option<&crate::inbound_authority::Authority>,
    origin_check: crate::env_grammar::EnvFlag,
) -> Option<&crate::inbound_authority::Authority> {
    match origin_check {
        crate::env_grammar::EnvFlag::On => admitted,
        crate::env_grammar::EnvFlag::Off => None,
    }
}

/// The `id` of the boot data block; `client.js` reads the element by it.
#[cfg(feature = "web")]
const BOOT_BLOCK_ID: &str = "ipe-boot";

/// Why a live page could not be built; the page is refused with a 500.
#[cfg(feature = "web")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootRefusal {
    /// A client tuning value was refused by its ceiling.
    TuningRefused,
    /// The boot data did not serialize to JSON.
    EncodeFailed,
}

/// The boot data block: `boot` as escaped JSON inside an inert data element.
///
/// `serde_json` writes the JSON and [`island_escape`] escapes it for script-data
/// context, so no field value can end the element, open a comment, or change
/// how the page parses. A `type="application/json"` script is never executed.
#[cfg(feature = "web")]
fn boot_block(boot: &BootConfig<'_>) -> Result<String, BootRefusal> {
    let json = serde_json::to_string(boot).map_err(|_| BootRefusal::EncodeFailed)?;
    let escaped = island_escape(&json);
    Ok(format!(
        "<script type=\"application/json\" id=\"{BOOT_BLOCK_ID}\">{escaped}</script>"
    ))
}

/// A rendered page's boot data block, parsed as JSON.
#[cfg(all(test, feature = "web"))]
fn boot_json_of(html: &str) -> Option<serde_json::Value> {
    let open = format!("<script type=\"application/json\" id=\"{BOOT_BLOCK_ID}\">");
    let rest = html.get(html.find(&open)? + open.len()..)?;
    serde_json::from_str(rest.get(..rest.find("</script>")?)?).ok()
}

/// Whether the dev watch/status banner endpoint should be mounted.
///
/// [`watch_banner_active_with`] over the process dev intent.
#[cfg(feature = "web")]
fn watch_banner_active(base: &str) -> bool {
    watch_banner_active_with(base, crate::telemetry::dev_intent_from_env().as_ref())
}

/// Whether the banner endpoint mounts under an explicit dev-intent proof.
///
/// True when `dev` holds, the banner is enabled (not explicitly disabled via
/// `IPE_WEB_BANNER` off/0/false), and the app is root-mounted (not a sub-app).
/// Mirrors the conditions the banner injection already uses so no new env var
/// is needed.
#[cfg(feature = "web")]
fn watch_banner_active_with(base: &str, dev: Option<&crate::telemetry::DevIntent>) -> bool {
    if dev.is_none() {
        return false;
    }
    if !base.is_empty() {
        return false;
    }
    // Banner explicitly disabled → no endpoint either.
    web_banner_enabled()
}

/// Full live page: the SSR body, the boot data block and the external client.
///
/// See [`render_live_page`]; this is the shell without a debugger overlay.
///
/// # Errors
///
/// [`BootRefusal`] when the boot data cannot be built; the page is refused.
#[cfg(feature = "web")]
pub fn render_page_full(
    sid: &str,
    base: &crate::encoding::MountBase,
    body: &str,
    epoch: &RenderEpoch,
    route: &PageUrl,
    csrf_token: &str,
) -> Result<String, BootRefusal> {
    render_live_page(
        client_tuning().as_ref(),
        install::registered(),
        sid,
        base,
        body,
        epoch,
        route,
        csrf_token,
        "",
    )
}

/// The one live-page builder every shell renders through.
///
/// The page carries no inline executable script. In document order its tail is:
///   1. The boot data block ([`boot_block`]): the per-session values and the
///      client config as inert, escaped JSON. It is never executed, so
///      `script-src` needs no `'unsafe-inline'` and no nonce for it, and it is
///      per-session, so it lives in the page, never in the cached client file.
///   2. The external client, `…/_ipe/client.<hash>.js` with an SRI `integrity`.
///      The URL is content-addressed, so it is cacheable as `immutable`; the
///      client reads the boot block before any other of its code runs.
///   3. The widget glue and the `Ipe.Ffi.Js` port glue, each external and
///      SRI-pinned.
///
/// `tuning` is the process's resolved client tuning; a refused one refuses the
/// page. `install` is the build's install offer: with one, the head carries
/// the manifest and touch-icon links; with none, the page has neither.
/// `route` is the page's URL the client records; `overlay` is raw HTML placed
/// after `#ipe-root` (empty for none).
#[cfg(feature = "web")]
#[allow(clippy::too_many_arguments)] // the one builder of every live page; each input is a distinct page fact
fn render_live_page(
    tuning: Result<&ClientTuning, &crate::system::EnvCeilingRefusal>,
    install: Option<&install::InstallOffer>,
    sid: &str,
    base: &crate::encoding::MountBase,
    body: &str,
    epoch: &RenderEpoch,
    route: &PageUrl,
    csrf_token: &str,
    overlay: &str,
) -> Result<String, BootRefusal> {
    let prefix = base.prefix();
    let tuning = tuning.map_err(|_| BootRefusal::TuningRefused)?;
    let boot = boot_block(&BootConfig {
        sid,
        epoch: epoch.to_token(),
        base: prefix,
        csrf: csrf_token,
        route: route.path(),
        cfg: ClientConfig::from_env(tuning),
        frame_origins: crate::frames::policy()
            .origins()
            .iter()
            .map(crate::frames::ListedOrigin::written)
            .collect(),
        frame_grants: crate::frames::policy()
            .grants()
            .suffixes()
            .map(crate::frames::GrantSuffix::as_str)
            .collect(),
        escape_popups: served_popups().is_held(),
    })?;
    let dev_banner = dev_console_banner(prefix);
    // Content-addressed client asset URL and SRI hash — computed once at first call.
    let (hex16, b64) = client_js_hashes();
    let client_script = client_script_tag(prefix, hex16, b64);
    let mut head_extra = base_meta(prefix);
    head_extra.push_str(&install::head_links(install, base));
    let body_inner = format!("<div id=\"ipe-root\">{body}</div>{dev_banner}{overlay}");
    // Custom-element glue: an EXTERNAL, SRI-pinned `<script type="module">` plus a
    // `modulepreload` SRI pin per author asset. Empty when the program registers
    // no widget, so a widget-free page is byte-identical and its CSP is unchanged.
    // It loads AFTER the client core so `__ipeEmitWidgetUp` can reuse `__ipeSend`.
    let widget_scripts = widget_assets::page_scripts(base, widget_assets::WidgetTransport::Server);
    let port_glue = port_glue_script(prefix);
    let tail_scripts = format!("{boot}{client_script}{widget_scripts}{port_glue}");
    Ok(page_shell(&head_extra, &body_inner, &tail_scripts))
}

/// The `<meta name="ipe-base">` tag naming the app's base `prefix` to the client.
///
/// The prefix is attribute-escaped: the mount-base grammar already admits only
/// unreserved bytes, and the escape keeps the tag inert should a caller ever
/// hand it anything else.
#[cfg(feature = "web")]
fn base_meta(prefix: &str) -> String {
    let content = crate::escape::html_attr(prefix);
    format!("<meta name=\"ipe-base\" content=\"{content}\">")
}

/// The SRI-pinned `<script>` tag that loads the content-addressed client core.
///
/// The URL honours the base `prefix`, so the request goes through a parent
/// proxy like `/_ipe/sse` and `/_ipe/event` do; it is attribute-escaped like
/// [`base_meta`].
#[cfg(feature = "web")]
fn client_script_tag(prefix: &str, hex16: &str, b64: &str) -> String {
    let src = crate::escape::html_attr(&format!("{prefix}/_ipe/client.{hex16}.js"));
    let integrity = crate::escape::html_attr(&format!("sha256-{b64}"));
    format!("<script src=\"{src}\" integrity=\"{integrity}\" crossorigin=\"anonymous\"></script>")
}

/// The SRI-pinned `<script>` tag that loads the `Ipe.Ffi.Js` browser port surface,
/// or an empty string when the glue is unavailable. Loaded AFTER the client core
/// so `window.__ipePortSend` (the inbound seam) and the `port` SSE listener are
/// already installed when `window.ipe.send` first fires. Content-addressed +
/// integrity-pinned exactly like the client core, so a tampered byte makes the
/// browser refuse the module.
#[cfg(feature = "widget-assets")]
fn port_glue_script(base: &str) -> String {
    let path = crate::js_port_glue::port_glue_path();
    let src = crate::escape::html_attr(&format!("{base}{path}"));
    let integrity = crate::escape::html_attr(&crate::js_port_glue::port_glue_integrity());
    format!("<script src=\"{src}\" integrity=\"{integrity}\" crossorigin=\"anonymous\"></script>")
}

/// No `Ipe.Ffi.Js` port glue when the widget-asset serving surface is absent: the
/// page carries no port `<script>` and `window.ipe` is never wired. Gated with
/// `server` to match its callers (`render_page_full*`, server-only): the
/// server-free `web-core` render core reaches neither the stub nor a caller.
#[cfg(all(feature = "web", not(feature = "widget-assets")))]
fn port_glue_script(_base: &str) -> String {
    String::new()
}

/// [`render_page_full`] with `overlay` (raw HTML) appended after `#ipe-root`.
///
/// The overlay must carry `data-ipe-debugger` so the diff/patch engine ignores
/// it. The shell, boot block and scripts are the ones [`render_live_page`]
/// builds for every live page.
#[cfg(all(feature = "web", feature = "debugger"))]
fn render_page_full_with_overlay(
    sid: &str,
    base: &crate::encoding::MountBase,
    body: &str,
    epoch: &RenderEpoch,
    route: &PageUrl,
    csrf_token: &str,
    overlay: &str,
) -> Result<String, BootRefusal> {
    render_live_page(
        client_tuning().as_ref(),
        install::registered(),
        sid,
        base,
        body,
        epoch,
        route,
        csrf_token,
        overlay,
    )
}

/// Floating "🔍 Console" link injected into every dev-mode page. The
/// implementation lives in the always-compiled `telemetry` module so the
/// Ipe.Http.Server path (`server.rs`) shares the identical byte-exact banner;
/// this is a thin re-export for the Web page renderer.
#[cfg(feature = "web")]
fn dev_console_banner(base: &str) -> String {
    crate::telemetry::dev_console_banner(base)
}

// ─── web_app: axum mount + per-session TEA driver over SSE ─────────────────

#[cfg(feature = "web")]
use crate::retained::{Bytes, RetainedBytes};
#[cfg(feature = "web")]
use crate::tea::{IpeCmd, IpeSub, SubRuntime, SubSink};
#[cfg(feature = "web")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "web")]
use std::sync::{Arc, Mutex, Weak};
#[cfg(feature = "web")]
use tokio::sync::mpsc::{self, Receiver, Sender};

/// A browser event's Msg waiting for its session's driver.
///
/// It holds the Msg's bytes against the session's budget until the driver
/// takes it, so a session's queued events count toward its byte ceiling.
#[cfg(feature = "web")]
pub struct QueuedEvent<Msg> {
    msg: Msg,
    charge: budget::Charge,
    /// The tab and per-tab seq the event named, when it named both.
    sent: Option<TabEvent>,
}

/// How many browser events one session's driver queue holds.
///
/// The worst-case backlog one session can hold is this many events, each
/// costing its update, render, diff, index and recharge once the driver takes
/// it; a full queue answers `429`.
#[cfg(feature = "web")]
const EVENT_QUEUE_CAP: usize = 64;

/// How many Msgs one session's driver queue holds (Cmd results, refusals,
/// subscription deliveries).
#[cfg(feature = "web")]
const MSG_QUEUE_CAP: usize = 1024;

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a session's admitted Cmds could outnumber the Msg queue slots their results land in [ledger #boundary]
#[cfg(feature = "web")]
const _: () = assert!(budget::SESSION_CMD_CEILING.get() <= MSG_QUEUE_CAP as u64);

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a session's browser-event backlog could outgrow its Msg queue [ledger #boundary]
#[cfg(feature = "web")]
const _: () = assert!(EVENT_QUEUE_CAP <= MSG_QUEUE_CAP);

/// Per-session live state behind an `Arc<Mutex<…>>`. `rendered` is advanced by
/// every commit; `sse_tx` is filled when the browser attaches the SSE channel;
/// `msg_tx` and `event_tx` feed the per-session driver loop.
#[cfg(feature = "web")]
pub struct SessionEntry<Model, Msg> {
    pub model: Model,
    /// The last committed view and the handler indexes of the retained
    /// renders, each under its epoch; an event resolves only at its own epoch.
    pub rendered: Rendered<Msg>,
    /// The last event seq each recent tab posted, so a duplicate is acked
    /// without a second dispatch.
    pub tabs: TabSeqs,
    pub seq: u64,
    pub sse_tx: Option<SseTx>,
    /// Feeds the driver the Msgs a Cmd or a subscription produces.
    pub msg_tx: Sender<Msg>,
    /// Feeds the driver the Msgs browser events resolve to, each charged.
    pub event_tx: Sender<QueuedEvent<Msg>>,
    /// The base-relative path the session last entered, so a reconnect that
    /// reports the same path does not enter (and run its Cmd) a second time.
    pub entered_path: Option<route::DecodedPath>,
    /// Feeds URL entries to the per-session driver, which serialises them with
    /// `update`; bounded by [`ENTER_QUEUE_CAP`].
    pub enter_tx: Sender<EnterRequest>,
    /// Bounded rolling message log for time-travel scrubbing. Present only
    /// when the `debugger` feature is active; absent builds pay no cost.
    #[cfg(feature = "debugger")]
    pub history: crate::debugger::RecordBuffer<Msg, Model, crate::debugger::Measured>,
    /// Current scrub cursor for `back`/`forward` stepping.
    ///
    /// `None` = live mode (no active time-travel); `Some(n)` = the last step
    /// committed by `step_to`/`back`/`forward`. Reset to `None` on `reset`.
    #[cfg(feature = "debugger")]
    pub debug_cursor: Option<usize>,
    /// The session's credential scope and the switch that ends its channels.
    pub liveness: SessionLiveness,
    /// The resident bytes this session holds against the byte budget,
    /// returned when the entry drops.
    pub(crate) charge: budget::Charge,
    /// The session's in-flight Cmd budget, shared with its driver: a Cmd holds
    /// one of its units from its start until its Msg is queued.
    pub(crate) cmds: Arc<budget::SessionCmds>,
    /// The `Ipe.Ffi.Js` port life this session's publication opened, written
    /// under this entry's lock. An attach binds its sink only into this life;
    /// `None` (not yet opened, or no life could open) refuses the attach.
    pub(crate) port_life: Option<crate::js_port::PortLife>,
}

#[cfg(feature = "web")]
impl<Model: RetainedBytes, Msg: RetainedBytes> SessionEntry<Model, Msg> {
    /// The bytes this session keeps resident, or `None` when a part has no measure.
    fn resident_bytes(&self) -> Option<Bytes> {
        let bytes = budget::ENTRY_OVERHEAD
            .plus(&self.model)?
            .checked_add(self.rendered.resident_bytes()?)?;
        #[cfg(feature = "debugger")]
        let bytes = bytes.plus(&self.history)?;
        Some(bytes)
    }

    /// Recharge this session to its resident bytes.
    ///
    /// # Errors
    ///
    /// The bound the bytes would pass; a part with no measure passes the
    /// session's own ceiling.
    fn recharge_resident(&mut self) -> Result<(), budget::OverBudget> {
        let bytes = self.resident_bytes().ok_or(budget::OverBudget::Session)?;
        self.charge.recharge(bytes)
    }
}

#[cfg(feature = "web")]
impl<Model, Msg> SessionEntry<Model, Msg> {
    /// Whether nothing on its way to this session's `update` would be lost were it evicted now.
    ///
    /// No Cmd holds a unit of its budget, no input taken off its queues is
    /// still on its way to starting its Cmds, and its Msg, event and entry
    /// queues are empty. A session whose driver is gone has nothing left to
    /// deliver. Judged under the entry's lock, the lock the driver takes an
    /// input under, so a taken input is either still queued or in its turn.
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        fn drained<T>(tx: &Sender<T>) -> bool {
            tx.capacity() == tx.max_capacity()
        }
        self.msg_tx.is_closed()
            || (self.cmds.used().get() == 0
                && !self.cmds.in_turn()
                && drained(&self.msg_tx)
                && drained(&self.event_tx)
                && drained(&self.enter_tx))
    }

    /// The credential section a checkpoint of this session carries.
    ///
    /// Armed, the session's bound set encoded by
    /// [`crate::revocation::encode_bindings`], the empty set included, so an
    /// armed anonymous session stays apart from a row written unarmed.
    /// Unarmed, `None`. A poisoned credential lock is `None` too: the row is
    /// then sectionless, which an armed reader refuses.
    #[cfg(feature = "jwt")]
    #[must_use]
    pub fn checkpoint_section(&self) -> Option<Vec<u8>> {
        crate::revocation::ArmedGate::resolve(crate::revocation::process_mode())?;
        self.liveness
            .scope
            .bindings()
            .lock()
            .ok()
            .map(|held| crate::revocation::encode_bindings(&held))
    }

    /// Without `jwt` no credential is ever bound, so no section is written.
    #[cfg(not(feature = "jwt"))]
    #[must_use]
    pub const fn checkpoint_section(&self) -> Option<Vec<u8>> {
        None
    }
}

/// Whether a session is open, or why the runtime closed it.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Liveness {
    /// The session runs.
    Open,
    /// [`close_session`] ended the session for this reason.
    Closed(CloseReason),
}

#[cfg(feature = "web")]
impl Liveness {
    /// The reason the session was closed, or `None` while it is open.
    #[must_use]
    pub const fn closed(self) -> Option<CloseReason> {
        match self {
            Self::Open => None,
            Self::Closed(reason) => Some(reason),
        }
    }
}

/// Why the runtime closed a session, as the browser is told it.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// Its resident state passed its byte bound.
    OverCeiling,
    /// Its bound credentials no longer stand.
    Revoked,
    /// Its render history cannot mint another epoch, or its driver or a Cmd
    /// it started tripped or panicked.
    Ended,
}

#[cfg(feature = "web")]
impl CloseReason {
    /// The fixed tag the `closed` frame carries; no model or server text enters it.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::OverCeiling => "over_ceiling",
            Self::Revoked => "revoked",
            Self::Ended => "ended",
        }
    }
}

/// A live session's credential scope and the switch that ends its channels.
#[cfg(feature = "web")]
pub struct SessionLiveness {
    /// The scope every call into user code on behalf of the session runs in;
    /// it carries the session's bound credentials.
    pub scope: pubsub::SessionScope,
    /// Set to [`Liveness::Closed`] by [`close_session`]; the SSE stream tells
    /// the browser why and ends, and its heartbeat ends, even while other
    /// senders on the channel are still held.
    pub closer: tokio::sync::watch::Sender<Liveness>,
    /// Revocation rechecks the driver ran, read by the coalescing test.
    #[cfg(test)]
    pub rechecks: Arc<AtomicUsize>,
}

#[cfg(feature = "web")]
impl SessionLiveness {
    /// The liveness of an open session running under `scope`.
    #[must_use]
    pub fn new(scope: pubsub::SessionScope) -> Self {
        Self {
            scope,
            closer: tokio::sync::watch::Sender::new(Liveness::Open),
            #[cfg(test)]
            rechecks: Arc::default(),
        }
    }
}

#[cfg(all(test, feature = "web"))]
impl Default for SessionLiveness {
    fn default() -> Self {
        Self::new(pubsub::SessionScope::new(String::new()))
    }
}

/// Whether a session's bound credentials still stand.
// Without `jwt` no gate exists, so nothing ever constructs `Revoked`.
#[cfg_attr(not(feature = "jwt"), allow(dead_code))]
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
enum Standing {
    /// Every bound credential re-proved, or no gate is armed.
    Live,
    /// A credential is revoked, past its deadline, or cannot be proved.
    Revoked,
}

/// Re-prove the credentials bound in `scope` now, and never earlier than `at_least`.
///
/// The gate is resolved at the check and never cached, so the kernel that
/// binds and every point that enforces read one source. Unarmed, it costs one
/// branch. A poisoned credential lock proves nothing, so it is `Revoked`.
#[cfg(all(feature = "web", feature = "jwt"))]
fn recheck_scope(scope: &pubsub::SessionScope, at_least: Option<i64>) -> Standing {
    let Some(gate) = crate::revocation::ArmedGate::resolve(crate::revocation::process_mode())
    else {
        return Standing::Live;
    };
    let now = crate::jwt::now_unix_seconds();
    let now = at_least.map_or(now, |floor| now.max(floor));
    let proved = scope
        .bindings()
        .lock()
        .is_ok_and(|held| held.recheck_all(gate, now).is_ok());
    if proved {
        Standing::Live
    } else {
        Standing::Revoked
    }
}

/// Without `jwt` no credential is ever bound, so every session stands.
#[cfg(all(feature = "web", not(feature = "jwt")))]
const fn recheck_scope(_scope: &pubsub::SessionScope, _at_least: Option<i64>) -> Standing {
    Standing::Live
}

/// Prove a cold row's persisted credential `section` into `scope`, then re-prove the union.
///
/// Unarmed, the section is skipped unread and the row stands. Armed, a row
/// without a section, one whose section does not decode, a union past
/// [`crate::revocation::MAX_SESSION_CREDENTIALS`], a poisoned credential lock,
/// or any credential that no longer re-proves is `Revoked`: the row is never
/// restored unbound. `scope` holds what the lazy `init` bound, so a rebuilt
/// row is proved over the persisted set and the new one together.
#[cfg(all(feature = "web", feature = "jwt"))]
fn prove_persisted(section: &store::CredSection, scope: &pubsub::SessionScope) -> Standing {
    let Some(gate) = crate::revocation::ArmedGate::resolve(crate::revocation::process_mode())
    else {
        return Standing::Live;
    };
    let store::CredSection::Present(bytes) = section else {
        return Standing::Revoked;
    };
    let Ok(persisted) = crate::revocation::decode_bindings(bytes) else {
        return Standing::Revoked;
    };
    let now = crate::jwt::now_unix_seconds();
    let proved = scope.bindings().lock().is_ok_and(|mut held| {
        held.absorb(persisted).is_ok() && held.recheck_all(gate, now).is_ok()
    });
    if proved {
        Standing::Live
    } else {
        Standing::Revoked
    }
}

/// Without `jwt` no gate exists, so every cold row stands.
#[cfg(all(feature = "web", not(feature = "jwt")))]
const fn prove_persisted(_section: &store::CredSection, _scope: &pubsub::SessionScope) -> Standing {
    Standing::Live
}

/// A cold `rejoin` of `sid` whose credentials re-prove into `scope`, else a miss.
///
/// A refused row is deleted before its claim is released, so no later request
/// restores it; the caller's miss path then mints a new sid and runs `init`.
/// A live hit and a miss pass through unchanged.
#[cfg(feature = "web")]
async fn prove_rejoin<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    sid: &str,
    rejoin: store::Rejoin<Model, Msg>,
    scope: &pubsub::SessionScope,
) -> store::Rejoin<Model, Msg>
where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    let standing = match &rejoin {
        store::Rejoin::Restored { section, .. } | store::Rejoin::Rebuilt { section, .. } => {
            prove_persisted(section, scope)
        }
        store::Rejoin::Live(_) | store::Rejoin::Miss => Standing::Live,
    };
    if standing == Standing::Live {
        return rejoin;
    }
    delete_session(store, sid).await;
    drop(rejoin);
    store::Rejoin::Miss
}

/// A session-store write that did not land, as the metric counts it.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug)]
enum StoreWriteFailure {
    /// A fresh session's checkpoint was refused; the session was not published.
    SetRefused,
    /// A held session's checkpoint failed; it stays live and unevictable.
    SetDiverged,
    /// A delete left the persisted row; the sid is tombstoned.
    DeletePending,
    /// A TTL sweep did not finish its deletes.
    SweepFailed,
}

#[cfg(feature = "web")]
impl StoreWriteFailure {
    /// The bounded `op` and `outcome` labels of this failure.
    const fn labels(self) -> [(&'static str, &'static str); 2] {
        let (op, outcome) = match self {
            Self::SetRefused => ("set", "refused"),
            Self::SetDiverged => ("set", "diverged"),
            Self::DeletePending => ("delete", "pending"),
            Self::SweepFailed => ("sweep", "failed"),
        };
        [("op", op), ("outcome", outcome)]
    }

    /// Count this failure in `ipe_web_store_write_failures_total`.
    fn count(self) {
        crate::telemetry::metric_inc("ipe_web_store_write_failures_total", &self.labels(), 1);
    }
}

/// Delete session `sid` from `store`, counting a delete that left its row.
///
/// The store has already tombstoned the sid and logged the fault.
#[cfg(feature = "web")]
async fn delete_session<Model, Msg>(store: &Arc<dyn store::SessionStore<Model, Msg>>, sid: &str)
where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    match store.delete(sid).await {
        store::Deleted::Removed => {}
        store::Deleted::Pending(_) => StoreWriteFailure::DeletePending.count(),
    }
}

/// End session `sid`: flip its closer, detach its SSE sender, drop it from the store.
///
/// The closer ends the SSE stream and its heartbeat although they still hold
/// sender clones. The store delete removes the live entry and the persisted
/// row on every backend, so the next request for the sid takes the
/// session-lost path. The closer flips before the delete, so a
/// [`checkpoint`] racing this close either sees it and undoes its write, or
/// writes before the delete runs. Idempotent: a second close finds nothing
/// left to end; the first reason stands.
#[cfg(feature = "web")]
async fn close_session<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    sid: &str,
    entry: Option<&store::SessionHandle<Model, Msg>>,
    reason: CloseReason,
) where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    if let Some(entry) = entry {
        let mut e = entry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        e.liveness
            .closer
            .send_if_modified(|liveness| match *liveness {
                Liveness::Open => {
                    *liveness = Liveness::Closed(reason);
                    true
                }
                Liveness::Closed(_) => false,
            });
        e.sse_tx = None;
    }
    delete_session(store, sid).await;
}

/// Whether a [`checkpoint`] left the session in the store.
///
/// No `PartialEq`: every caller matches each outcome.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug)]
#[must_use]
enum Checkpoint {
    /// The session is stored and open.
    Stored,
    /// The session is held and open; its write did not land.
    ///
    /// It stays live and unevictable until a checkpoint lands.
    Diverged,
    /// The session was closed; the write is undone.
    Closed,
    /// Another handle holds the sid; nothing was written.
    Displaced,
    /// The store refused to persist a sid it held no entry for.
    ///
    /// The session is no longer in the store.
    Refused,
}

/// Write session `sid` through to the store, unless it was closed or
/// displaced meanwhile.
///
/// The closer is read after the write, whatever the store answered: a
/// [`close_session`] that flipped it before this read has its delete repeated
/// here, and one that flips it after deletes this write itself. A closed
/// session is never stored again. The read covers a displaced or refused
/// write too: a write that lands after a close's delete emptied the slot
/// reports [`store::Installed::Displaced`] while its row stands, and a refused
/// write may have landed before its driver failed. An open displaced handle
/// deletes nothing: the sid is another handle's.
#[cfg(feature = "web")]
async fn checkpoint<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    sid: &str,
    entry: &store::SessionHandle<Model, Msg>,
) -> Checkpoint
where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    let open = match store.set(sid, Arc::clone(entry)).await {
        store::Installed::Held => Checkpoint::Stored,
        store::Installed::Diverged(_) => {
            StoreWriteFailure::SetDiverged.count();
            Checkpoint::Diverged
        }
        store::Installed::Refused(_) => {
            StoreWriteFailure::SetRefused.count();
            Checkpoint::Refused
        }
        store::Installed::Displaced => Checkpoint::Displaced,
    };
    let closed = entry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .liveness
        .closer
        .borrow()
        .closed();
    if closed.is_some() {
        delete_session(store, sid).await;
        Checkpoint::Closed
    } else {
        open
    }
}

/// A session a request resolved whose credentials re-proved.
#[cfg(feature = "web")]
struct LiveSession<Model, Msg> {
    /// The sid the session is stored under.
    sid: String,
    handle: store::SessionHandle<Model, Msg>,
    scope: pubsub::SessionScope,
}

/// What a sid resolves to in this process.
#[cfg(feature = "web")]
enum SessionLookup<Model, Msg> {
    /// The session is live and its credentials re-proved.
    Live(LiveSession<Model, Msg>),
    /// No live session holds the sid.
    Absent,
    /// The session's credentials no longer stand; the lookup closed it.
    Closed,
}

/// The session-lost answer: 404, `X-Ipê-Web: 1` and [`SESSION_LOST_BODY`].
///
/// The client reloads on exactly this shape.
#[cfg(feature = "web")]
struct SessionLost;

#[cfg(feature = "web")]
impl axum::response::IntoResponse for SessionLost {
    fn into_response(self) -> axum::response::Response {
        (
            axum::http::StatusCode::NOT_FOUND,
            [(axum::http::HeaderName::from_static("x-ipe-web"), "1")],
            SESSION_LOST_BODY,
        )
            .into_response()
    }
}

/// Re-prove the credentials of a live `handle` stored under `sid`.
///
/// `None` when they no longer stand: the session is closed here and never
/// handed to the caller.
#[cfg(feature = "web")]
async fn admit_live<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    sid: &str,
    handle: store::SessionHandle<Model, Msg>,
) -> Option<LiveSession<Model, Msg>>
where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    let scope = handle
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .liveness
        .scope
        .clone();
    match recheck_scope(&scope, None) {
        Standing::Live => Some(LiveSession {
            sid: sid.to_owned(),
            handle,
            scope,
        }),
        Standing::Revoked => {
            close_session(store, sid, Some(&handle), CloseReason::Revoked).await;
            None
        }
    }
}

/// Resolve `sid` to its live session; the one place a sid becomes a live entry.
#[cfg(feature = "web")]
async fn lookup_session<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    sid: &str,
) -> SessionLookup<Model, Msg>
where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    let Some(handle) = store.get(sid).await else {
        return SessionLookup::Absent;
    };
    admit_live(store, sid, handle)
        .await
        .map_or(SessionLookup::Closed, SessionLookup::Live)
}

/// Resolve `sid` to a live session, or the session-lost answer.
#[cfg(feature = "web")]
async fn live_session_for<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    sid: &str,
) -> Result<LiveSession<Model, Msg>, SessionLost>
where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    match lookup_session(store, sid).await {
        SessionLookup::Live(live) => Ok(live),
        SessionLookup::Absent | SessionLookup::Closed => Err(SessionLost),
    }
}

/// Resolve the session a rejoin proof admits to a live session, or the session-lost answer.
#[cfg(feature = "web")]
async fn live_session<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    proof: mint_proof::RejoinProof,
) -> Result<LiveSession<Model, Msg>, SessionLost>
where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    live_session_for(store, proof.into_key().as_str()).await
}

/// Why a request's session cookie admits no session.
#[cfg(feature = "web")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CookieRefusal {
    /// No cookie, or one that is not a well-formed sid: the session-lost answer.
    Lost,
    /// A cookie the request's Fetch Metadata does not admit: the fixed 403.
    Refused(mint_proof::RejoinRefusal),
}

#[cfg(feature = "web")]
impl axum::response::IntoResponse for CookieRefusal {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Lost => SessionLost.into_response(),
            Self::Refused(why) => mint_proof::refused_rejoin(why),
        }
    }
}

/// The request's session cookie, admitted by its Fetch Metadata before any store read.
///
/// # Errors
///
/// The [`CookieRefusal`] naming why the cookie admits no session.
#[cfg(feature = "web")]
fn rejoin_from_cookie(
    headers: &axum::http::HeaderMap,
    base: &crate::encoding::MountBase,
) -> Result<mint_proof::RejoinProof, CookieRefusal> {
    let key = sid_from_cookie(headers, base)
        .as_deref()
        .and_then(store::SessionKey::parse)
        .ok_or(CookieRefusal::Lost)?;
    mint_proof::Arrival::judge(headers, mint_proof::Embedding::configured())
        .rejoin(key)
        .map_err(CookieRefusal::Refused)
}

/// Resolve once the session's closer reads closed, with the reason.
///
/// A dropped closer counts as closed with no reason: its session entry is gone.
#[cfg(feature = "web")]
async fn session_closed(
    closer: &mut tokio::sync::watch::Receiver<Liveness>,
) -> Option<CloseReason> {
    closer
        .wait_for(|liveness| liveness.closed().is_some())
        .await
        .ok()
        .and_then(|liveness| liveness.closed())
}

/// The one frame a closed session's stream ends with: `closed`, its data the
/// reason's fixed tag.
#[cfg(feature = "web")]
fn closed_frame(reason: CloseReason) -> String {
    sse::frame("closed", reason.tag())
}

/// A session's SSE body: its queued frames until the session closes or the server drains.
///
/// `keep` lives as long as the body. On a drain the body yields the frames
/// already queued, at most the channel's capacity, then ends, so a frame a
/// shutdown hook queued (the dev reload) still reaches the browser. On a close
/// it yields the [`closed_frame`] for the reason, then ends.
#[cfg(feature = "web")]
fn session_stream<K: Send + 'static>(
    rx: tokio::sync::mpsc::Receiver<SsePatch>,
    keep: K,
    closer: tokio::sync::watch::Receiver<Liveness>,
    drain: crate::server::shutdown::Drain,
) -> impl futures_util::Stream<Item = Result<axum::body::Bytes, std::io::Error>> + Send {
    futures_util::stream::unfold(
        (rx, keep, closer, drain, false),
        |(mut rx, keep, mut closer, mut drain, drained)| async move {
            if drained {
                return None;
            }
            let frame = tokio::select! {
                biased;
                reason = session_closed(&mut closer) => {
                    let closed = Ok(axum::body::Bytes::from(closed_frame(reason?)));
                    return Some((closed, (rx, keep, closer, drain, true)));
                },
                () = drain.wait() => {
                    let queued = queued_frames(&mut rx);
                    if queued.is_empty() {
                        return None;
                    }
                    let flushed = Ok(axum::body::Bytes::from(queued));
                    return Some((flushed, (rx, keep, closer, drain, true)));
                },
                frame = rx.recv() => frame,
            };
            frame.map(|SsePatch(s)| {
                (
                    Ok(axum::body::Bytes::from(s)),
                    (rx, keep, closer, drain, false),
                )
            })
        },
    )
}

/// The frames already queued on `rx`, concatenated, at most its capacity.
#[cfg(feature = "web")]
fn queued_frames(rx: &mut tokio::sync::mpsc::Receiver<SsePatch>) -> String {
    let mut queued = String::new();
    for _ in 0..rx.max_capacity() {
        let Ok(SsePatch(frame)) = rx.try_recv() else {
            break;
        };
        queued.push_str(&frame);
    }
    queued
}

/// How long a session waits after a revocation before it re-proves its credentials.
///
/// A burst of revocations inside one interval costs each open session at most
/// one recheck beyond the first, whatever the burst size, so a party that can
/// trigger revocations cannot amplify the recheck rate.
#[cfg(all(feature = "web", feature = "jwt"))]
const RECHECK_COALESCE: std::time::Duration = std::time::Duration::from_secs(1);

/// Why a session driver woke to re-prove its credentials.
// Without `jwt` the watch never wakes, so nothing constructs a variant.
#[cfg_attr(not(feature = "jwt"), allow(dead_code))]
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wake {
    /// A revocation landed; recheck at the current time.
    Revocation,
    /// The earliest bound deadline (Unix seconds) passed; recheck no earlier than it.
    Deadline(i64),
    /// The revocation generation can no longer be observed.
    Lost,
}

/// A session driver's view of the revocation generation and its credential deadline.
///
/// Subscribed before the session's first credential is admitted, so a
/// revocation landing between that admission and the driver's start still
/// wakes the driver.
#[cfg(all(feature = "web", feature = "jwt"))]
struct RevocationWatch {
    generation: tokio::sync::watch::Receiver<u64>,
    /// When the last coalesced revocation recheck ran.
    last_recheck: Option<tokio::time::Instant>,
    /// When the pending coalesced recheck runs; the generation is not polled meanwhile.
    recheck_due: Option<tokio::time::Instant>,
    /// The earliest bound deadline, as a timer instant and as Unix seconds.
    deadline: Option<(tokio::time::Instant, i64)>,
    /// The generation sender is gone; no further revocation can be observed.
    lost: bool,
}

#[cfg(all(feature = "web", feature = "jwt"))]
impl RevocationWatch {
    /// Subscribe to the revocation generation.
    fn subscribe() -> Self {
        Self {
            generation: crate::revocation::subscribe(),
            last_recheck: None,
            recheck_due: None,
            deadline: None,
            lost: false,
        }
    }

    /// Wait for the next reason to recheck.
    ///
    /// A generation change schedules one recheck at most [`RECHECK_COALESCE`]
    /// after the previous one; every change before it fires folds into it. Each
    /// branch updates state synchronously, so dropping the future mid-wait (the
    /// driver's `select!`) loses nothing.
    async fn wait(&mut self) -> Wake {
        loop {
            let now = tokio::time::Instant::now();
            let recheck_due = self.recheck_due;
            let deadline = self.deadline;
            tokio::select! {
                changed = self.generation.changed(), if recheck_due.is_none() && !self.lost => {
                    if changed.is_err() {
                        self.lost = true;
                        return Wake::Lost;
                    }
                    self.recheck_due = Some(
                        self.last_recheck
                            .and_then(|last| last.checked_add(RECHECK_COALESCE))
                            .map_or(now, |due| due.max(now)),
                    );
                }
                () = sleep_until_opt(recheck_due) => {
                    // Seen before the recheck reads the store: a revocation
                    // written after this point bumps the generation again.
                    self.generation.mark_unchanged();
                    self.recheck_due = None;
                    self.last_recheck = Some(tokio::time::Instant::now());
                    return Wake::Revocation;
                }
                () = sleep_until_opt(deadline.map(|(at, _)| at)) => {
                    return Wake::Deadline(deadline.map_or(i64::MIN, |(_, unix)| unix));
                }
            }
        }
    }

    /// Re-arm the deadline timer from the credentials bound in `scope`.
    ///
    /// Run after every action, because the action may have bound a credential.
    /// Unarmed, no timer runs. A poisoned credential lock arms an immediate
    /// timer, whose recheck then refuses.
    fn rearm(&mut self, scope: &pubsub::SessionScope) {
        self.deadline = crate::revocation::ArmedGate::resolve(crate::revocation::process_mode())
            .and_then(|_| {
                scope.bindings().lock().map_or(Some(i64::MIN), |held| {
                    held.earliest_deadline()
                        .map(crate::revocation::UnixSecs::get)
                })
            })
            .and_then(|unix| deadline_instant(unix).map(|at| (at, unix)));
    }
}

/// The timer instant at Unix second `unix`; `None` past the representable range.
#[cfg(all(feature = "web", feature = "jwt"))]
fn deadline_instant(unix: i64) -> Option<tokio::time::Instant> {
    let wait = u64::try_from(unix.saturating_sub(crate::jwt::now_unix_seconds())).unwrap_or(0);
    tokio::time::Instant::now().checked_add(std::time::Duration::from_secs(wait))
}

/// Sleep until `at`, or forever when it is `None`.
#[cfg(all(feature = "web", feature = "jwt"))]
async fn sleep_until_opt(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The standing a [`Wake`] leaves `scope` in.
#[cfg(all(feature = "web", feature = "jwt"))]
fn standing_after(scope: &pubsub::SessionScope, wake: Wake) -> Standing {
    match wake {
        Wake::Revocation => recheck_scope(scope, None),
        Wake::Deadline(unix) => recheck_scope(scope, Some(unix)),
        // Revocations can no longer be observed: an armed session cannot stay open.
        Wake::Lost => {
            if crate::revocation::ArmedGate::resolve(crate::revocation::process_mode()).is_some() {
                Standing::Revoked
            } else {
                Standing::Live
            }
        }
    }
}

/// Without `jwt` there is no revocation generation; the watch never wakes.
#[cfg(all(feature = "web", not(feature = "jwt")))]
struct RevocationWatch;

#[cfg(all(feature = "web", not(feature = "jwt")))]
impl RevocationWatch {
    /// A watch that never wakes.
    const fn subscribe() -> Self {
        Self
    }

    /// Pend forever.
    async fn wait(&mut self) -> Wake {
        std::future::pending().await
    }

    /// No deadline exists to arm.
    const fn rearm(&mut self, _scope: &pubsub::SessionScope) {}
}

/// Without `jwt` every session stands.
#[cfg(all(feature = "web", not(feature = "jwt")))]
const fn standing_after(_scope: &pubsub::SessionScope, _wake: Wake) -> Standing {
    Standing::Live
}

/// SSE patches envelope. The browser client (`web/client.js`) consumes the
/// `event: patches` frame as `{globalSeq, patches}` and routes it through
/// `__ipeHandleResponse(undefined, _, globalSeq)` → `__ipeApplyPatches`.
/// `globalSeq` is the session's commit count; it is carried apart from the
/// `seq` of a full-body `patch` frame, so each frame kind keeps its own
/// monotonic gate in the client.
///
/// `from` / `to` are the epochs the commit moved between: the client applies
/// the patches only onto the DOM of `from`, then adopts `to`. `route` is the
/// committed page's browser path, absent when the page has none, and
/// `history` is how the client records it.
#[derive(serde::Serialize)]
#[cfg(feature = "web")]
struct PatchEnvelope<'a> {
    #[serde(rename = "globalSeq")]
    global_seq: u64,
    from: String,
    to: String,
    patches: &'a [crate::web::diff::Patch],
    #[serde(skip_serializing_if = "Option::is_none")]
    route: Option<&'a str>,
    history: HistoryWrite,
    /// The tab whose own event produced the render.
    #[serde(skip_serializing_if = "Option::is_none")]
    tab: Option<String>,
    /// That tab's seq for the event, so the tab checks focus against the
    /// moment it sent this event and no other.
    #[serde(rename = "tabSeq", skip_serializing_if = "Option::is_none")]
    tab_seq: Option<u64>,
    /// The element that tab focuses once the patches apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    focus: Option<&'a crate::web::diff::StampedId>,
}

/// How a client records a committed page's route in its history.
#[derive(serde::Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
#[cfg(feature = "web")]
enum HistoryWrite {
    /// A new history entry: only for the tab whose own event made the commit.
    Push,
    /// The current entry is rewritten: every other origin of a commit.
    Replace,
}

#[cfg(feature = "web")]
impl HistoryWrite {
    /// A push for a render one tab's own event produced, a replace otherwise.
    const fn of(addressed: Option<&Addressed>) -> Self {
        match addressed {
            Some(_) => Self::Push,
            None => Self::Replace,
        }
    }
}

/// The tab event a render answers, with the element it asks that tab to focus.
#[cfg(feature = "web")]
struct Addressed {
    event: TabEvent,
    focus: Option<crate::web::diff::StampedId>,
}

#[cfg(feature = "web")]
impl Addressed {
    /// The address of a render of `origin` from `old` to `new`; `None` unless
    /// one tab's own event produced it.
    fn of<M>(origin: Origin, old: &Html<M>, new: &Html<M>) -> Option<Self> {
        match origin {
            Origin::Tab(event) => Some(Self {
                event,
                focus: crate::web::diff::focus_target(old, new),
            }),
            Origin::None => None,
        }
    }
}

/// Push one commit's `patches` frame, empty patches included, so the client's
/// epoch always follows the server's.
#[cfg(feature = "web")]
async fn send_patches_frame(
    sse: Option<SseTx>,
    global_seq: u64,
    step: EpochStep,
    patches: &[crate::web::diff::Patch],
    addressed: Option<&Addressed>,
) {
    log_unrenderable(step.route());
    let Some(sse) = sse else {
        return;
    };
    if let Some(json) = patches_json(global_seq, &step, patches, addressed) {
        let _ = sse.send(SsePatch(sse::frame("patches", &json))).await;
    }
}

/// One commit's `patches` frame body: its epochs, patches, route and address.
#[cfg(feature = "web")]
fn patches_json(
    global_seq: u64,
    step: &EpochStep,
    patches: &[crate::web::diff::Patch],
    addressed: Option<&Addressed>,
) -> Option<String> {
    let env = PatchEnvelope {
        global_seq,
        from: step.from.to_token(),
        to: step.to.to_token(),
        patches,
        route: step.route().path(),
        history: HistoryWrite::of(addressed),
        tab: addressed.map(|a| a.event.tab.to_token()),
        tab_seq: addressed.map(|a| a.event.seq),
        focus: addressed.and_then(|a| a.focus.as_ref()),
    };
    serde_json::to_string(&env).ok()
}

/// Log a committed page whose route does not render: its URL is left as it is.
///
/// Called once per commit, so once per epoch; the refusal goes to the runtime
/// log, never into the page.
#[cfg(feature = "web")]
fn log_unrenderable(route: &PageUrl) {
    if let PageUrl::Unrenderable(refusal) = route {
        crate::system::emit_runtime_log(
            "web",
            &format!("route.unrenderable: the page's URL is left unchanged: {refusal}"),
        );
    }
}

/// The number of tabs whose last event seq a session remembers.
#[cfg(feature = "web")]
pub const TAB_SEQ_CAP: std::num::NonZeroUsize = std::num::NonZeroUsize::MIN.saturating_add(15);

/// The random id a browser tab mints once per page load and echoes with its events.
#[cfg(feature = "web")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TabId(u128);

#[cfg(feature = "web")]
impl TabId {
    /// Parse exactly 32 lowercase hex characters; anything else is `None`.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        let well_formed = token.len() == 32
            && token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !well_formed {
            return None;
        }
        u128::from_str_radix(token, 16).ok().map(Self)
    }

    /// The 32 lowercase hex characters `parse` reads back.
    #[must_use]
    pub fn to_token(self) -> String {
        format!("{:032x}", self.0)
    }
}

/// One browser event of one tab: the tab it named and that tab's seq for it.
#[cfg(feature = "web")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TabEvent {
    /// The tab that sent the event.
    pub tab: TabId,
    /// The tab's own seq for the event.
    pub seq: u64,
}

/// Which tab's own action produced a render.
///
/// A commit folds exactly one Msg, so its origin is that Msg's.
#[cfg(feature = "web")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// The Msg came from this event of one tab.
    Tab(TabEvent),
    /// No tab's event produced the Msg: a Cmd or Sub result, or an event that
    /// named no tab or no seq.
    None,
}

#[cfg(feature = "web")]
impl Origin {
    /// The origin of one Msg: the tab event its browser event named, else `None`.
    #[must_use]
    pub const fn of(sent: Option<TabEvent>) -> Self {
        match sent {
            Some(event) => Self::Tab(event),
            None => Self::None,
        }
    }
}

/// How many seqs at and below a tab's highest dispatched seq its window
/// remembers one by one.
#[cfg(feature = "web")]
pub const TAB_SEQ_WINDOW: u32 = u128::BITS;

/// The seqs one tab has had dispatched: its highest seq, and for each of the
/// [`TAB_SEQ_WINDOW`] seqs at and below it whether it was dispatched.
///
/// A tab's events can reach the server out of order: two posts in flight race
/// for the session lock, and a retried event lands after a later one. So an
/// earlier seq is a duplicate only when that exact seq was dispatched, never
/// merely because a later one was.
#[cfg(feature = "web")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct SeqWindow {
    top: u64,
    /// Bit `k` is set when seq `top - k` was dispatched.
    seen: u128,
}

#[cfg(feature = "web")]
impl SeqWindow {
    const fn first(seq: u64) -> Self {
        Self { top: seq, seen: 1 }
    }

    /// The bit of `seq`, when `seq` is at most `top` and inside the window.
    fn bit(self, seq: u64) -> Option<u128> {
        let back = u32::try_from(self.top.checked_sub(seq)?).ok()?;
        1_u128.checked_shl(back)
    }

    /// Whether `seq` was dispatched. A seq above `top` is new; one older than
    /// the window can no longer be told apart and counts as dispatched.
    fn has(self, seq: u64) -> bool {
        if seq > self.top {
            return false;
        }
        self.bit(seq).is_none_or(|bit| (self.seen & bit) != 0)
    }

    fn mark(&mut self, seq: u64) {
        if let Some(ahead) = seq.checked_sub(self.top).filter(|&ahead| ahead > 0) {
            let kept = u32::try_from(ahead)
                .ok()
                .and_then(|ahead| self.seen.checked_shl(ahead))
                .unwrap_or(0);
            self.top = seq;
            self.seen = kept | 1;
        } else if let Some(bit) = self.bit(seq) {
            self.seen |= bit;
        }
    }
}

/// The dispatched event seqs of the most recently active tabs, at most
/// [`TAB_SEQ_CAP`] tabs.
///
/// An event whose seq its tab already had dispatched is a duplicate and is
/// acked without a dispatch. An unknown or evicted tab is accepted; the render
/// epoch, not this map, is what keeps a replay from retargeting.
#[cfg(feature = "web")]
#[derive(Default)]
pub struct TabSeqs {
    recent: std::collections::VecDeque<(TabId, SeqWindow)>,
}

#[cfg(feature = "web")]
impl TabSeqs {
    /// Whether `tab` already had an event at `seq` dispatched.
    #[must_use]
    pub fn is_duplicate(&self, tab: TabId, seq: u64) -> bool {
        self.recent
            .iter()
            .any(|&(t, window)| t == tab && window.has(seq))
    }

    /// Record `seq` as dispatched for `tab`, making `tab` the most recent.
    pub fn record(&mut self, tab: TabId, seq: u64) {
        let window = self
            .recent
            .iter()
            .position(|&(t, _)| t == tab)
            .and_then(|pos| self.recent.remove(pos))
            .map_or(SeqWindow::first(seq), |(_, mut window)| {
                window.mark(seq);
                window
            });
        self.recent.push_back((tab, window));
        while self.recent.len() > TAB_SEQ_CAP.get() {
            self.recent.pop_front();
        }
    }
}

/// Body for the dev-only `POST /_ipe/watch/status` endpoint.
///
/// Sent by `ipe dev watch` to push build state to connected browsers.
/// Only mounted when the dev banner is active (non-production, root-mounted,
/// and `IPE_WEB_BANNER` not explicitly disabled).
#[derive(serde::Deserialize)]
#[cfg(feature = "web")]
struct WatchStatusBody {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    /// Optional lifecycle phase. `"recompiling"` is pushed when a rebuild starts
    /// so the browser can show a soft-yellow "Recompiling app" banner during the
    /// otherwise-silent cargo build; absent for the terminal ok/error result.
    #[serde(default)]
    phase: Option<String>,
}

/// Latest build status from `ipe dev watch`, held in the server's shared state.
///
/// `None` = no status yet (initial state or production). Set by the
/// `/_ipe/watch/status` endpoint and replayed to new SSE connections so a
/// browser refresh during a failed build still shows the error.
#[derive(Clone, Debug)]
#[cfg(feature = "web")]
struct WatchBuildStatus {
    ok: bool,
    error: Option<String>,
}

/// Serialise a build-status verdict into the `ipe-build-status` SSE `data`
/// payload. `serde_json` escapes every control char below 0x20 as `\u00XX`, so
/// a compiler excerpt carrying carriage returns or ANSI escapes yields JSON the
/// browser can parse — hand-rolled backslash/quote escaping alone left those
/// raw, and a raw newline inside the value would break the `data:` line framing.
/// A crafted excerpt is confined to the `error` string value: it cannot inject
/// sibling fields.
#[cfg(feature = "web")]
fn watch_status_sse_payload(ok: bool, error: Option<&str>) -> String {
    let value = if ok {
        serde_json::json!({ "ok": true })
    } else {
        serde_json::json!({ "ok": false, "error": error.unwrap_or("") })
    };
    value.to_string()
}

/// Wire shape POSTed by the browser client to `/_ipe/event`
/// (`live/client.js` __ipeSend): `{sessionId, seq, msg, args, handlerId}`.
/// `handlerId` is the element's `data-ipe-hid` (== its ipe-id); `msg` is the
/// `ipe-<event>` marker. We resolve handlers server-side by ipe-id + event,
/// so `handlerId` is the authoritative locator; `event` is derived below.
#[derive(serde::Deserialize)]
#[cfg(feature = "web")]
struct EventBody {
    #[serde(default)]
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(default)]
    #[serde(rename = "handlerId")]
    handler_id: String,
    /// Some senders use `id` instead of `handlerId`; accept both.
    #[serde(default)]
    id: String,
    /// Event name. The client posts the `ipe-<event>` marker value as `msg`;
    /// `render_html` makes that value the event name (click / input / submit / …),
    /// so `msg` is the authoritative event. `event` is an explicit-override slot
    /// for future senders. Resolution: `event` ?: `msg` ?: "click".
    #[serde(default)]
    event: String,
    #[serde(default)]
    msg: String,
    /// Event args. For click/input/keydown `args[0]` is a string; for `submit`
    /// `args[0]` is the form-data object `{name: value, …}`. Parsed as JSON
    /// values so both shapes decode.
    #[serde(default)]
    args: Vec<serde_json::Value>,
    /// The render epoch whose DOM the event came from; resolved only against
    /// that render's handler index. Absent refuses.
    #[serde(default)]
    epoch: Option<String>,
    /// The posting tab's id and its per-tab event seq: a repeat of a recorded
    /// seq is acked without a second dispatch. Either absent skips that check.
    #[serde(default)]
    tab: Option<String>,
    #[serde(default)]
    seq: Option<u64>,
}

/// Why `POST /_ipe/event` refuses to resolve an event.
#[cfg(feature = "web")]
enum EventRefusal {
    /// The body names no render epoch.
    Missing,
    /// The epoch token is not well formed; an honest client never sends one.
    Malformed(EpochParseError),
    /// The tab id is not well formed; an honest client never sends one.
    MalformedTab,
    /// The epoch names no retained render of this session.
    Stale(StaleEpoch),
}

/// The `409` stale-render refusal: the current epoch and full render, so the
/// client replaces its DOM and never re-sends the refused event.
#[cfg(feature = "web")]
fn stale_render_response<Model, Msg: Clone>(
    e: &SessionEntry<Model, Msg>,
) -> axum::response::Response {
    let page = e.rendered.page();
    let body = serde_json::json!({
        "refused": "stale-render",
        "epoch": e.rendered.epoch().to_token(),
        "route": e.rendered.route().path(),
        "seq": e.seq,
        "body": page.as_str(),
    })
    .to_string();
    session_body_response(
        axum::http::StatusCode::CONFLICT,
        "application/json",
        &[("x-ipe-web", "1")],
        axum::body::Body::from(body),
    )
}

/// The one constructor of a response whose body carries a session's render or
/// model.
///
/// A render's style elements hold the nonce of its history, and both are the
/// session's alone, so no cache may store the body: the response is
/// `no-store`, with `content_type` and the `marks` headers. A page response
/// takes the same `no-store` from its security headers.
#[cfg(feature = "web")]
fn session_body_response(
    status: axum::http::StatusCode,
    content_type: &'static str,
    marks: &[(&'static str, &'static str)],
    body: axum::body::Body,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let mut builder = axum::http::Response::builder()
        .status(status)
        .header(axum::http::header::CONTENT_TYPE, content_type)
        .header(axum::http::header::CACHE_CONTROL, "no-store");
    for &(name, value) in marks {
        builder = builder.header(name, value);
    }
    builder
        .body(body)
        .unwrap_or_else(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// The HTTP answer to an [`EventRefusal`], one arm per variant.
///
/// A missing or stale epoch answers `409` with the current render; a
/// malformed epoch or tab id answers `400`, like any other malformed body.
#[cfg(feature = "web")]
fn event_refusal_response<Model, Msg: Clone>(
    refusal: EventRefusal,
    e: &SessionEntry<Model, Msg>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let bad_body = || (axum::http::StatusCode::BAD_REQUEST, "bad body").into_response();
    match refusal {
        EventRefusal::Missing => stale_render_response(e),
        EventRefusal::Stale(why) => {
            crate::system::emit_runtime_log(
                "live",
                &format!("event_handler: render epoch refused ({why:?}); resyncing the page"),
            );
            stale_render_response(e)
        }
        EventRefusal::Malformed(why) => {
            crate::system::emit_runtime_log(
                "live",
                &format!("event_handler: malformed render epoch ({why:?})"),
            );
            bad_body()
        }
        EventRefusal::MalformedTab => bad_body(),
    }
}

/// The `200` ack of an accepted event; real patches flow over SSE.
///
/// `X-Ipe-Web: 1` marks a genuine Ipe.Web response: the client treats a `200`
/// without it as a wedged-proxy signal. A duplicate is acked as such and was
/// not dispatched a second time.
#[cfg(feature = "web")]
fn event_ack(seq: u64, duplicate: bool) -> axum::response::Response {
    use axum::response::IntoResponse;
    let body = if duplicate {
        format!("{{\"seq\":{seq},\"patches\":[],\"duplicate\":true}}")
    } else {
        format!("{{\"seq\":{seq},\"patches\":[]}}")
    };
    (
        axum::http::StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/json"),
            (axum::http::HeaderName::from_static("x-ipe-web"), "1"),
        ],
        body,
    )
        .into_response()
}

/// Coerce a wire arg `Value` to the string the click/input/keydown path expects.
#[cfg(feature = "web")]
fn value_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Boxed route entry: a model + decoded base-relative path → the entered model and the page's entry Cmd.
///
/// The only way a URL reaches a session's model; the Cmd is `#[must_use]` in
/// [`route::Entered`] and is dispatched by whoever commits the model.
#[cfg(feature = "web")]
type RouteEntry<Model, Msg> =
    Arc<dyn Fn(Model, &route::DecodedPath) -> route::Entered<Model, IpeCmd<Msg>> + Send + Sync>;

/// Enters `path` for a new driver of the session `scope` names, running `seed_cmd` before the entry Cmd.
///
/// Every page-handler arm that builds a driver (miss, restored, rebuilt) goes
/// through here, so the order `[seed, entry]` and the session scope live in
/// one place. Relies on one invariant: constructing an `IpeCmd` performs no
/// effect, only `run_cmd` does, so a seed built for a session that is then
/// discarded never fires.
#[cfg(feature = "web")]
fn enter_session<Model, Msg>(
    route_entry: &RouteEntry<Model, Msg>,
    scope: &pubsub::SessionScope,
    model: Model,
    seed_cmd: IpeCmd<Msg>,
    path: &route::DecodedPath,
) -> (Model, IpeCmd<Msg>) {
    let entered = pubsub::with_session(scope, || route_entry(model, path));
    (entered.model, IpeCmd::Batch(vec![seed_cmd, entered.cmd]))
}

/// Pending URL entries a session driver holds before a new one is refused with 503.
#[cfg(feature = "web")]
const ENTER_QUEUE_CAP: std::num::NonZeroUsize = std::num::NonZeroUsize::MIN.saturating_add(7);

/// How long a request waits for the driver to commit its entry before answering 503.
#[cfg(feature = "web")]
const ENTER_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether the session driver enters a queued path unconditionally or only when it is new.
///
/// The choice is made by the driver when it commits, the one point that
/// serialises every entry of a session, so two requests queued for one path
/// cannot both see it as new.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnterMode {
    /// A page GET: its requester renders the reply, so the path is always entered.
    Load,
    /// A reconnect's displayed path: entered only when it differs from the
    /// session's `entered_path` at commit time.
    Reconcile,
}

/// A URL entry for a session driver: the base-relative path, how to enter it, and where to send the rendered body.
#[cfg(feature = "web")]
pub struct EnterRequest {
    path: route::DecodedPath,
    mode: EnterMode,
    reply: tokio::sync::oneshot::Sender<EnterReply>,
}

/// A committed session render served as a page: its stamped markup and its
/// epoch.
///
/// It is the one input of a page response, whose policy takes its nonce from
/// `html`, so the header and the markup carry the same nonce.
#[cfg(feature = "web")]
pub struct PageRender {
    html: StampedHtml,
    epoch: RenderEpoch,
    route: PageUrl,
}

#[cfg(feature = "web")]
impl PageRender {
    /// The last committed view of `rendered`, at its current epoch and URL.
    fn current<M: Clone>(rendered: &Rendered<M>) -> Self {
        Self {
            html: rendered.page(),
            epoch: rendered.epoch(),
            route: rendered.route().clone(),
        }
    }
}

/// The driver's answer to an [`EnterRequest`]: the committed page's render.
///
/// Only the render crosses back; the entry Cmd stays with the driver, so a
/// requester that stops waiting loses nothing.
#[cfg(feature = "web")]
pub struct EnterReply {
    page: PageRender,
}

/// Queue an entry of `path` in `mode` on the session driver behind `enter_tx`.
///
/// `None` when the queue is full or the driver is gone; the caller refuses
/// rather than waiting without a bound.
#[cfg(feature = "web")]
fn queue_entry(
    enter_tx: &Sender<EnterRequest>,
    path: route::DecodedPath,
    mode: EnterMode,
) -> Option<tokio::sync::oneshot::Receiver<EnterReply>> {
    let (reply, reply_rx) = tokio::sync::oneshot::channel();
    enter_tx
        .try_send(EnterRequest { path, mode, reply })
        .ok()
        .map(|()| reply_rx)
}

/// Wait at most [`ENTER_REPLY_TIMEOUT`] for the driver's entry reply.
///
/// `None` on timeout or when the driver dropped the request unanswered.
#[cfg(feature = "web")]
async fn await_entry(reply_rx: tokio::sync::oneshot::Receiver<EnterReply>) -> Option<EnterReply> {
    tokio::time::timeout(ENTER_REPLY_TIMEOUT, reply_rx)
        .await
        .ok()
        .and_then(Result::ok)
}

/// What reconnect reconciliation did with the path the browser reports.
#[cfg(feature = "web")]
pub enum ReconcileOutcome {
    /// The path is invalid, unrouted, or outside the base.
    Unchanged,
    /// The driver accepted a `Reconcile` entry; await it before
    /// the resync frame. A path the session already entered when the driver
    /// reaches it is dropped unanswered.
    Entering(tokio::sync::oneshot::Receiver<EnterReply>),
    /// The enter queue is full or closed; the current view stands and the next reconnect retries.
    Refused,
}

/// Reconcile a reconnecting session with the path its browser displays.
///
/// `path` is the base-relative path [`client_route_path`] parsed from the SSE
/// client's `location.pathname`. A routed path is queued as a
/// [`EnterMode::Reconcile`] entry. The driver enters it only when it differs
/// from the session's `entered_path` at commit time, so the GET that created
/// the page, the SSE open that follows it, and concurrent reconnects at one
/// path run the page's entry Cmd once.
#[cfg(feature = "web")]
fn reconcile_path<Model, Msg>(
    entry: &store::SessionHandle<Model, Msg>,
    route_matched: &RouteMatched,
    path: &route::DecodedPath,
) -> ReconcileOutcome {
    // A routed path is queued under its canonical form, so `/items/7/` and
    // `/items/7` dedupe against one `entered_path`.
    let key = match route_matched(path) {
        RouteLookup::Unrouted => return ReconcileOutcome::Unchanged,
        RouteLookup::Root => path.clone(),
        RouteLookup::Page { canonical, .. } => canonical.decoded().clone(),
    };
    let enter_tx = entry
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .enter_tx
        .clone();
    queue_entry(&enter_tx, key, EnterMode::Reconcile)
        .map_or(ReconcileOutcome::Refused, ReconcileOutcome::Entering)
}

/// The 503 a request gets when its session cannot enter the URL within the bounds.
#[cfg(feature = "web")]
fn entry_unavailable() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::RETRY_AFTER, "1")],
        "session busy entering a page",
    )
        .into_response()
}

/// The 503 a request gets when the store cannot persist its new session.
///
/// Sent with no cookie: no session this process cannot persist is published.
#[cfg(feature = "web")]
fn store_unavailable() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::RETRY_AFTER, "1")],
        "session store unavailable",
    )
        .into_response()
}

/// The page's CSRF double-submit token, reused from a well-formed cookie or minted.
///
/// Reusing the browser's per-app cookie keeps a reload on the same token. A
/// refused mint is the 503 [`entry_unavailable`] answer, sent with no cookie;
/// there is no fallback token.
#[cfg(feature = "web")]
fn page_csrf_token(
    headers: &axum::http::HeaderMap,
    base: &crate::encoding::MountBase,
    mint: impl FnOnce() -> Result<String, crate::entropy::EntropyError>,
) -> Result<String, Box<axum::response::Response>> {
    csrf::cookie_value(headers, &csrf::csrf_cookie_name_for(base))
        .filter(|t| csrf::token_is_well_formed(t))
        .map_or_else(mint, Ok)
        .map_err(|_| Box::new(entry_unavailable()))
}

/// The 503 a request gets when the process holds as many sessions as it admits.
#[cfg(feature = "web")]
fn at_capacity() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::RETRY_AFTER, "2")],
        "server at session capacity",
    )
        .into_response()
}

/// The 503 a session gets when its resident state would pass its own byte ceiling.
#[cfg(feature = "web")]
fn over_ceiling() -> axum::response::Response {
    crate::system::emit_runtime_log(
        "web",
        "session.over_ceiling: a session's resident state would pass its byte ceiling; refused",
    );
    too_large()
}

/// The fixed 503 body for a session refused for its resident bytes.
#[cfg(feature = "web")]
fn too_large() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "session state too large",
    )
        .into_response()
}

/// Keep a debugger-edited session within its byte bound, or close it.
///
/// `false` when its new state passes a byte bound; the session is then closed.
#[cfg(all(feature = "web", feature = "debugger"))]
async fn debug_resident<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    sid: &str,
    handle: &store::SessionHandle<Model, Msg>,
) -> bool
where
    Model: RetainedBytes + Send + 'static,
    Msg: RetainedBytes + Send + 'static,
{
    if keep_resident(handle, store.as_ref()).await {
        return true;
    }
    close_session(store, sid, Some(handle), CloseReason::OverCeiling).await;
    false
}

/// The 503 for a refused byte charge, naming the bound it would pass.
#[cfg(feature = "web")]
fn refused_charge(why: budget::OverBudget) -> axum::response::Response {
    match why {
        budget::OverBudget::Session => over_ceiling(),
        budget::OverBudget::Process => at_capacity(),
    }
}

/// Why a page GET was refused a session.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmitRefusal {
    /// Every driver slot is taken.
    Capacity,
    /// The session's fixed bytes would pass a byte bound.
    Bytes(budget::OverBudget),
}

#[cfg(feature = "web")]
impl AdmitRefusal {
    /// The 503 this refusal answers.
    fn response(self) -> axum::response::Response {
        match self {
            Self::Capacity => at_capacity(),
            Self::Bytes(why) => refused_charge(why),
        }
    }
}

/// A page GET's driver slot and the byte charge its session holds.
#[cfg(feature = "web")]
struct Admission {
    slot: SessionSlot,
    charge: budget::Charge,
}

/// Evict unconnected sessions toward `need` free bytes of `process`, waiting
/// at most [`budget::EVICT_WAIT`] for their bytes to return.
#[cfg(feature = "web")]
async fn make_room<Model, Msg>(
    store: &dyn store::SessionStore<Model, Msg>,
    process: &budget::SessionBudget,
    need: Bytes,
) {
    if store.evict_unconnected(need).await.get() == 0 {
        return;
    }
    let _ = tokio::time::timeout(budget::EVICT_WAIT, async {
        loop {
            // Enabled before the check, so a release between the two still wakes it.
            let freed = process.freed();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if process.room().get() >= need.get() {
                break;
            }
            freed.await;
        }
    })
    .await;
}

/// Charge `charge` up to `bytes`, evicting unconnected sessions once when the
/// process budget is short.
///
/// # Errors
///
/// The bound the charge still passes; `None` bytes pass the session's own ceiling.
#[cfg(feature = "web")]
async fn charge_up<Model, Msg>(
    store: &dyn store::SessionStore<Model, Msg>,
    charge: &mut budget::Charge,
    bytes: Option<Bytes>,
) -> Result<(), budget::OverBudget> {
    let bytes = bytes.ok_or(budget::OverBudget::Session)?;
    match charge.recharge(bytes) {
        Err(budget::OverBudget::Process) => {
            let need = Bytes::new(bytes.get().saturating_sub(charge.held().get()));
            make_room(store, charge.budget().process_of().as_ref(), need).await;
            charge.recharge(bytes)
        }
        settled => settled,
    }
}

/// Reserve a driver slot and charge a new session's fixed bytes, before any `init`.
///
/// # Errors
///
/// The cap or the byte bound the admission would pass.
#[cfg(feature = "web")]
async fn admit<Model, Msg>(
    store: &dyn store::SessionStore<Model, Msg>,
    count: &Arc<AtomicUsize>,
    cap: std::num::NonZeroUsize,
    process: &Arc<budget::SessionBudget>,
) -> Result<Admission, AdmitRefusal> {
    let Some(slot) = SessionSlot::reserve(count, cap) else {
        return Err(AdmitRefusal::Capacity);
    };
    let session = budget::SessionBudget::session(process, budget::SESSION_CEILING);
    let mut charge = session
        .try_charge(Bytes::ZERO)
        .map_err(AdmitRefusal::Bytes)?;
    charge_up(store, &mut charge, Some(budget::ENTRY_OVERHEAD))
        .await
        .map_err(AdmitRefusal::Bytes)?;
    Ok(Admission { slot, charge })
}

/// Recharge a live session to its resident bytes.
///
/// `false` when its state passes a byte bound even after eviction; the caller
/// then closes the session.
#[cfg(feature = "web")]
async fn keep_resident<Model, Msg>(
    entry: &Arc<Mutex<SessionEntry<Model, Msg>>>,
    store: &dyn store::SessionStore<Model, Msg>,
) -> bool
where
    Model: RetainedBytes,
    Msg: RetainedBytes,
{
    let short = {
        let mut e = entry.lock().unwrap_or_else(|e| e.into_inner());
        match e.recharge_resident() {
            Ok(()) => return true,
            Err(budget::OverBudget::Session) => None,
            Err(budget::OverBudget::Process) => e.resident_bytes().map(|bytes| {
                let need = Bytes::new(bytes.get().saturating_sub(e.charge.held().get()));
                (need, e.charge.budget().process_of())
            }),
        }
    };
    let Some((need, process)) = short else {
        return refused_resident();
    };
    make_room(store, process.as_ref(), need).await;
    let kept = entry
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .recharge_resident()
        .is_ok();
    kept || refused_resident()
}

/// Log a live session refused for its resident bytes; always `false`.
#[cfg(feature = "web")]
fn refused_resident() -> bool {
    crate::system::emit_runtime_log(
        "web",
        "session.over_ceiling: a live session's state passed its byte bound; closed",
    );
    false
}

// A claim waiter is a request queued on its session, so it waits no longer and
// in no larger numbers than an entry queued on a live driver.
#[cfg(feature = "web")]
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a session's claim waiters outnumber its enter queue [ledger #boundary]
const _: () = assert!(store::MAX_CLAIM_WAITERS.get() <= ENTER_QUEUE_CAP.get());
#[cfg(feature = "web")]
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the claim wait drifts from the enter reply timeout [ledger #boundary]
const _: () = assert!(store::CLAIM_WAIT.as_millis() == ENTER_REPLY_TIMEOUT.as_millis());
// Every minted sid parses back as a `SessionKey`.
#[cfg(feature = "web")]
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a minted sid's length drifts from the session key's [ledger #boundary]
const _: () = assert!(2 * size_of::<u128>() == store::SESSION_ID_LEN);

/// Build the routed entry from the route table, the `notFound` page, the
/// app's emitted `set_page`, and its page renderer.
#[cfg(feature = "web")]
fn routed_entry<Model, Msg, Page, FSetPage, FRender>(
    routes: Arc<Vec<route::Route<Page>>>,
    not_found: Page,
    set_page: FSetPage,
    render: Arc<FRender>,
) -> RouteEntry<Model, Msg>
where
    Page: Clone + Send + Sync + 'static,
    FSetPage: Fn(Page, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FRender: Fn(&Page) -> Result<route::RoutePath, route::RenderRefusal> + Send + Sync + 'static,
{
    Arc::new(move |model, path| {
        route::enter(
            route::resolve(&routes, path, &*render),
            &not_found,
            model,
            &set_page,
        )
    })
}

/// The route lookup over a route table: a page that renders back is
/// [`RouteLookup::Page`] with its canonical path; a table with no routes
/// serves only `/`.
#[cfg(feature = "web")]
fn routed_lookup<Page, FRender>(
    routes: Arc<Vec<route::Route<Page>>>,
    render: Arc<FRender>,
) -> RouteMatched
where
    Page: Send + Sync + 'static,
    FRender: Fn(&Page) -> Result<route::RoutePath, route::RenderRefusal> + Send + Sync + 'static,
{
    Arc::new(move |path| {
        if routes.is_empty() {
            return RouteLookup::single_page(path);
        }
        match route::resolve(&routes, path, &*render) {
            route::Matched::Hit {
                canonical, label, ..
            } => RouteLookup::Page { canonical, label },
            route::Matched::Miss => RouteLookup::Unrouted,
        }
    })
}

/// Boxed page URL: a committed model → the URL its page answers to.
///
/// Every commit of a session takes its route from here, so the URL is minted
/// with the epoch from the model the view was rendered from.
#[cfg(feature = "web")]
type PageUrlOf<Model> = Arc<dyn Fn(&Model) -> PageUrl + Send + Sync>;

/// The page URL of an app with no route table: never written.
#[cfg(feature = "web")]
fn unrouted_page_url<Model>() -> PageUrlOf<Model> {
    Arc::new(|_model| PageUrl::Unrouted)
}

/// The resolvers every routed builder installs, all over one route table and
/// one renderer, so the entry, `req.params`, the lookup and the committed
/// page's URL agree on which route a path resolves to.
#[cfg(feature = "web")]
struct RoutedResolvers<Model, Msg> {
    route_entry: RouteEntry<Model, Msg>,
    param_resolver: ParamResolver,
    route_matched: RouteMatched,
    page_url: PageUrlOf<Model>,
}

/// Build the [`RoutedResolvers`] of a route table served under `base`.
///
/// `page_of` projects a model onto its page, the dual of `set_page`; the
/// page's URL is `render` of that page joined to `base`.
#[cfg(feature = "web")]
fn routed_resolvers<Model, Msg, Page, FSetPage, FPageOf, FRender>(
    routes: Vec<route::Route<Page>>,
    not_found: Page,
    set_page: FSetPage,
    page_of: FPageOf,
    render: FRender,
    base: crate::encoding::EncodedBase,
) -> RoutedResolvers<Model, Msg>
where
    Page: Clone + Send + Sync + 'static,
    FSetPage: Fn(Page, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FPageOf: for<'a> Fn(&'a Model) -> &'a Page + Send + Sync + 'static,
    FRender: Fn(&Page) -> Result<route::RoutePath, route::RenderRefusal> + Send + Sync + 'static,
{
    let routes = Arc::new(routes);
    let render = Arc::new(render);
    let routes_for_params = Arc::clone(&routes);
    let route_matched = routed_lookup(Arc::clone(&routes), Arc::clone(&render));
    let render_for_url = Arc::clone(&render);
    let route_entry = routed_entry(routes, not_found, set_page, render);
    let param_resolver: ParamResolver =
        Arc::new(move |path| route::match_params(&routes_for_params, path));
    let page_url: PageUrlOf<Model> =
        Arc::new(move |model| route::page_url(&base, (*render_for_url)(page_of(model))));
    RoutedResolvers {
        route_entry,
        param_resolver,
        route_matched,
        page_url,
    }
}
/// Boxed param resolver: a decoded GET path → the matched route's
/// `:name`→value params.
#[cfg(feature = "web")]
type ParamResolver = Arc<dyn Fn(&route::DecodedPath) -> crate::dict::IpeDict<String> + Send + Sync>;
/// What a decoded GET path is to the page handler.
#[cfg(feature = "web")]
#[derive(Clone, Debug)]
enum RouteLookup {
    /// Not a page URL: browser noise, or a path no route builds a page for.
    Unrouted,
    /// The root of an app with no route table, its one page URL.
    Root,
    /// A routed page, the canonical path that page renders back to, and the
    /// label of the route that built it.
    Page {
        canonical: route::RoutePath,
        label: crate::encoding::RouteLabel,
    },
}

#[cfg(feature = "web")]
impl RouteLookup {
    /// The lookup of an app with no route table: only `/` is a page URL.
    fn single_page(path: &route::DecodedPath) -> Self {
        if path.is_root() {
            Self::Root
        } else {
            Self::Unrouted
        }
    }

    /// Is the path a page URL at all?
    fn is_routed(&self) -> bool {
        !matches!(self, Self::Unrouted)
    }

    /// The label a response to this lookup's request is recorded under: the
    /// route's pattern, `/` for the one page of an app with no route table,
    /// `<unrouted>` for a path that is no page URL.
    fn label(&self) -> crate::encoding::RouteLabel {
        match self {
            Self::Unrouted => crate::encoding::RouteLabel::unrouted(),
            Self::Root => crate::encoding::RouteLabel::root(),
            Self::Page { label, .. } => label.clone(),
        }
    }
}

/// Boxed route lookup: what a decoded GET path is to the page handler.
/// Gates the page handler's canonical redirect, browser-noise 404 and the
/// unrouted-GET-against-a-live-session 404 — see `page`.
#[cfg(feature = "web")]
type RouteMatched = Arc<dyn Fn(&route::DecodedPath) -> RouteLookup + Send + Sync>;

/// The session-log codec the debugger's export and import routes go through.
///
/// The compiler picks it per program from what its `Msg` encodes, so no web
/// entry point needs a serde bound on `Msg`.
#[cfg(all(feature = "web", feature = "debugger"))]
pub(crate) type WebCodec<Msg, Model> = Arc<
    dyn crate::debugger::session_log::SessionCodec<Msg, Model, crate::debugger::Measured>
        + Send
        + Sync,
>;

/// Shared axum state: the session store + Arc'd TEA callbacks.
#[cfg(feature = "web")]
pub(crate) struct WebState<Model, Msg, FInit, FUpdate, FView, FSubs> {
    store: Arc<dyn store::SessionStore<Model, Msg>>,
    init: Arc<FInit>,
    update: Arc<FUpdate>,
    view: Arc<FView>,
    subs: Arc<FSubs>,
    /// Enters a base-relative path: the model whose `page` reflects the
    /// matched route, plus the page's entry Cmd. `web_app` enters unchanged
    /// with `Cmd.none` (no routing); the routed builders capture the route
    /// table + `set_page`. `Page`/`set_page` are erased into this boxed
    /// closure, so `WebState` keeps its original 6 type params.
    route_entry: RouteEntry<Model, Msg>,
    /// Maps a GET path to the matched route's `:name`→value params (for
    /// `req.params`). Model-independent so the page handler can build `req`
    /// BEFORE calling `init`. `web_app` returns empty; `web_app_routed`
    /// captures the route table.
    param_resolver: ParamResolver,
    /// Does a GET path match a declared route? `web_app` treats only `/` as
    /// routed; `web_app_routed` captures the route table. An unrouted GET must
    /// never re-route a live session's
    /// model or rebuild its handler index: that wipes the handlers of the
    /// page the browser is showing, silently killing every subsequent event
    /// (form submits included).
    route_matched: RouteMatched,
    /// The URL of a committed model's page: every commit mints it with the
    /// epoch. `web_app` never writes one; the routed builders render the
    /// model's page under the app's base.
    page_url: PageUrlOf<Model>,
    /// Web driver count for admission control. Each spawned `drive_session`
    /// holds a `SessionSlot` that decrements this on exit; a GET that would
    /// push it past `max_sessions` is answered 503 instead of spawning a
    /// driver. Decremented ONLY via `SessionSlot::drop`.
    session_count: Arc<AtomicUsize>,
    /// The most session drivers `session_count` admits at once.
    max_sessions: std::num::NonZeroUsize,
    /// The byte budget every session's resident state is charged against.
    budget: Arc<budget::SessionBudget>,
    /// Latest build status from `ipe dev watch`. `None` until the first status
    /// POST arrives. Replayed to new SSE connections so a browser refresh
    /// during a failed build immediately shows the sticky error banner.
    /// Populated only when the dev watch/status endpoint is mounted;
    /// inert (always `None`) in production.
    watch_build_status: Arc<Mutex<Option<WatchBuildStatus>>>,
    /// Where this app is served: every base-scoped URL and cookie derives from it.
    mount: Arc<MountContext>,
    /// How the debugger's export and import routes read and write this app's
    /// session log.
    #[cfg(feature = "debugger")]
    codec: WebCodec<Msg, Model>,
}

// Manual Clone — derive would demand Clone on the closures (they're behind Arc).
#[cfg(feature = "web")]
impl<Model, Msg, FInit, FUpdate, FView, FSubs> Clone
    for WebState<Model, Msg, FInit, FUpdate, FView, FSubs>
{
    fn clone(&self) -> Self {
        WebState {
            store: self.store.clone(),
            init: self.init.clone(),
            update: self.update.clone(),
            view: self.view.clone(),
            subs: self.subs.clone(),
            route_entry: self.route_entry.clone(),
            param_resolver: self.param_resolver.clone(),
            route_matched: self.route_matched.clone(),
            page_url: self.page_url.clone(),
            session_count: self.session_count.clone(),
            max_sessions: self.max_sessions,
            budget: self.budget.clone(),
            watch_build_status: self.watch_build_status.clone(),
            mount: self.mount.clone(),
            #[cfg(feature = "debugger")]
            codec: self.codec.clone(),
        }
    }
}

/// The operator's session-driver cap, judged at startup by the env registry.
///
/// # Errors
///
/// The refusal for a value that is not a positive decimal count.
#[cfg(feature = "web")]
fn max_sessions() -> Result<std::num::NonZeroUsize, crate::system::EnvCeilingRefusal> {
    let cap: std::num::NonZeroU64 = crate::env_registry::web::MAX_SESSIONS.ceiling().read()?;
    // A cap past the address space admits every driver the process can hold.
    Ok(std::num::NonZeroUsize::try_from(cap).unwrap_or(std::num::NonZeroUsize::MAX))
}

/// RAII admission slot: decrements `WebState::session_count` exactly once when
/// the owning `drive_session` task exits (any path). Paired 1:1 with the
/// `fetch_add` reservation at the session-create site — the ONLY decrement.
#[cfg(feature = "web")]
struct SessionSlot {
    count: Arc<AtomicUsize>,
}
#[cfg(feature = "web")]
impl SessionSlot {
    /// Reserve one driver slot under `cap`, or `None` while `cap` are held.
    fn reserve(count: &Arc<AtomicUsize>, cap: std::num::NonZeroUsize) -> Option<Self> {
        count
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |held| {
                (held < cap.get()).then(|| held.saturating_add(1))
            })
            .ok()
            .map(|_| Self {
                count: Arc::clone(count),
            })
    }
}
#[cfg(feature = "web")]
impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Who a page GET's new driver belongs to: a claimed returning sid, or a freshly minted one.
///
/// A rejoined session's sid is its claim's key, so the published sid and the
/// claim it is published under cannot differ.
#[cfg(feature = "web")]
enum SessionOwner {
    /// A returning session rebuilt or restored under its claim; the claim is released once the session is live.
    Rejoined(store::SidClaim),
    /// A new session under a sid no other request knows.
    Minted(String),
}

#[cfg(feature = "web")]
impl SessionOwner {
    /// The sid the session is published under.
    fn sid(&self) -> &str {
        match self {
            Self::Rejoined(claim) => claim.key().as_str(),
            Self::Minted(sid) => sid,
        }
    }
}

/// Fire a `Cmd`: None/Batch recurse; Perform starts the composed task→Msg body
/// under one of the session's Cmd units and pushes the result back into the
/// per-session loop.
///
/// The spawned task runs inside `scope` across every poll, so a credential the
/// task admits binds to the session that dispatched it. A Perform past the
/// session's [`budget::SESSION_CMD_CEILING`] is never started: its own
/// decoder turns a `LimitExceeded` error into the Msg the session receives.
///
/// The session's credentials are re-proved at dispatch, with no await between
/// the check and the effects: a revocation that returned while the caller
/// awaited its SSE send or checkpoint write drops the whole Cmd.
#[cfg(feature = "web")]
fn run_cmd<Msg: Send + 'static>(
    cmd: IpeCmd<Msg>,
    tx: &Sender<Msg>,
    scope: &pubsub::SessionScope,
    cmds: &budget::SessionCmds,
) {
    if recheck_scope(scope, None) == Standing::Revoked {
        return;
    }
    dispatch_cmd(cmd, tx, scope, cmds);
}

/// Fire a `Cmd` whose session [`run_cmd`] just re-proved.
#[cfg(feature = "web")]
fn dispatch_cmd<Msg: Send + 'static>(
    cmd: IpeCmd<Msg>,
    tx: &Sender<Msg>,
    scope: &pubsub::SessionScope,
    cmds: &budget::SessionCmds,
) {
    match cmd {
        IpeCmd::None => {}
        IpeCmd::Batch(items) => {
            for c in items {
                dispatch_cmd(c, tx, scope, cmds);
            }
        }
        IpeCmd::Perform(body) => match cmd_admission::admit(body, cmds) {
            cmd_admission::Admit::Run(cmd) => {
                let tx = tx.clone();
                let started = crate::threads::spawn_task(
                    "session Cmd",
                    crate::threads::TaskScope::RuntimeOwned(
                        "a Cmd runs in its session's scope, which it carries",
                    ),
                    scope.clone().scoped(async move {
                        // Bounded send: the Msg waits for queue room, and is
                        // dropped with a warn once the session queue is closed.
                        if let Some(line) = finished_line(&cmd.finish(&tx).await) {
                            crate::system::emit_runtime_log("live", line);
                        }
                    }),
                );
                // A refused start ends the session, as a trip in the Cmd would.
                match started {
                    Ok(task) => task.detach(crate::threads::Detached::IpeOwned(cmds.ends())),
                    Err(refused) => cmds.ends().end(crate::threads::OwnerEnd::Refused(refused)),
                }
            }
            cmd_admission::Admit::Refused(msg) => cmd_admission::deliver_refusal(msg, tx, cmds),
        },
        IpeCmd::Publish(thunk) => {
            // Inject this session's sid as the broadcast origin (
            // liveApp.Publish sets Origin = session.sid). Fire-and-forget.
            let _ = thunk(scope.sid());
        }
    }
}

/// The operator line for how one `Perform` ended, if it is one an operator reads.
///
/// A Cmd the shutdown cancelled has no result to drop: it writes no line, and
/// the shutdown's one cancel line counts it.
#[cfg(feature = "web")]
const fn finished_line<M>(
    finished: &Result<cmd_admission::Delivery, tokio::sync::mpsc::error::SendError<M>>,
) -> Option<&'static str> {
    match finished {
        Ok(cmd_admission::Delivery::Delivered | cmd_admission::Delivery::Cancelled) => None,
        Err(_) => Some("run_cmd: session msg channel closed; dropping Perform result"),
    }
}

/// The unit of shutdown work one driver turn holds, or `None` once the
/// shutdown closes.
///
/// A turn the work ceiling refuses waits for room, as a Msg waits for queue
/// room; the wait ends at the close, where every unit is born cancelled.
#[cfg(feature = "web")]
async fn turn_work(
    drain: &crate::server::shutdown::Drain,
) -> Option<crate::server::shutdown::WorkGuard> {
    loop {
        if let Ok(work) = drain.work() {
            return open_work(work).await;
        }
        tokio::time::sleep(TURN_WORK_RETRY).await;
    }
}

/// How long a driver turn the work ceiling refused waits before it asks again.
#[cfg(feature = "web")]
const TURN_WORK_RETRY: std::time::Duration = std::time::Duration::from_millis(10);

/// `work`, unless the shutdown already closed.
#[cfg(feature = "web")]
async fn open_work(
    mut work: crate::server::shutdown::WorkGuard,
) -> Option<crate::server::shutdown::WorkGuard> {
    work.unless_cancelled(std::future::ready(())).await?;
    Some(work)
}

/// Run `publish` to its end under `work`; `None`, with `publish` never
/// polled, once the shutdown closed first.
///
/// `publish` is not raced against the cancel: it runs whole or not at all,
/// and the close waits for it.
#[cfg(feature = "web")]
async fn under_work<T>(
    work: crate::server::shutdown::WorkGuard,
    publish: impl std::future::Future<Output = T>,
) -> Option<T> {
    let work = open_work(work).await?;
    let out = publish.await;
    drop(work);
    Some(out)
}

/// The periodic TTL sweep of `store`, one sweep per `period`.
///
/// Each sweep is one unit of shutdown work run to its end; the loop ends
/// once the server drains, so no sweep starts after the close. A tick the
/// work ceiling refuses is skipped.
#[cfg(feature = "web")]
async fn sweep_sessions<Model, Msg>(
    store: Arc<dyn store::SessionStore<Model, Msg>>,
    mut drain: crate::server::shutdown::Drain,
    period: std::time::Duration,
) {
    let mut tick = tokio::time::interval(period);
    loop {
        tokio::select! {
            biased;
            () = drain.wait() => return,
            _ = tick.tick() => {}
        }
        let Ok(work) = drain.work() else {
            continue;
        };
        match under_work(work, store.sweep()).await {
            None => return,
            Some(Ok(())) => {}
            Some(Err(_)) => StoreWriteFailure::SweepFailed.count(),
        }
    }
}

/// A session's message queue as a subscription sink.
///
/// A timer waits for queue room (backpressure on a slow session) and stops once
/// the driver is gone; a source drops a message the full queue cannot take.
/// Terminal input handlers in a Web session's `Sub` are dropped by
/// [`SubRuntime::reconcile`]: a Web session has no terminal input.
#[cfg(feature = "web")]
impl<Msg: Send + 'static> SubSink<Msg> for Sender<Msg> {
    fn deliver(&self, msg: Msg) -> impl std::future::Future<Output = bool> + Send {
        let tx = self.clone();
        async move { tx.send(msg).await.is_ok() }
    }
    fn emit(&self, msg: Msg) {
        let _ = self.try_send(msg);
    }
}

/// What the session driver did with one queued [`EnterRequest`].
#[cfg(feature = "web")]
enum EntryCommit<Model, Msg> {
    /// The path was entered and committed; the driver runs the Cmd.
    Entered(Model, IpeCmd<Msg>),
    /// A [`EnterMode::Reconcile`] path the session had already entered; nothing ran.
    AlreadyEntered,
    /// The session is gone; the driver exits.
    SessionGone,
}

/// Commit one URL entry on the session driver and hand back the entered model and its Cmd.
///
/// A [`EnterMode::Reconcile`] request whose path equals the session's
/// `entered_path` is dropped unanswered here, on the driver, so the check and
/// the commit that follows cannot interleave with another entry. Otherwise
/// enters `request.path` under the session's scope, renders, commits model, view,
/// index and `entered_path`, then replies with the rendered body. A requester
/// that stopped waiting gets the committed page as a full resync frame over
/// the attached SSE channel instead, so the browser never keeps a DOM the
/// server no longer diffs against.
#[cfg(feature = "web")]
async fn commit_entry<Model, Msg, FView>(
    entry: &Weak<Mutex<SessionEntry<Model, Msg>>>,
    request: EnterRequest,
    route_entry: &RouteEntry<Model, Msg>,
    page_url: &PageUrlOf<Model>,
    view: &FView,
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    scope: &pubsub::SessionScope,
) -> EntryCommit<Model, Msg>
where
    Model: Clone + Send + RetainedBytes + 'static,
    Msg: Clone + Send + RetainedBytes + 'static,
    FView: Fn(Model) -> Html<Msg> + ?Sized,
{
    let Some(strong) = entry.upgrade() else {
        return EntryCommit::SessionGone;
    };
    let EnterRequest { path, mode, reply } = request;
    let (model, marks) = {
        let g = strong.lock().unwrap_or_else(|e| e.into_inner());
        let already_entered = match mode {
            EnterMode::Load => false,
            EnterMode::Reconcile => g.entered_path.as_ref() == Some(&path),
        };
        if already_entered {
            return EntryCommit::AlreadyEntered;
        }
        (g.model.clone(), g.rendered.marks())
    };
    let sid = scope.sid();
    let entered = pubsub::with_session(scope, || route_entry(model, &path));
    let mut tree = pubsub::with_session(scope, || view(entered.model.clone()));
    assign_ipe_ids(&mut tree, "r");
    style_inject::apply_style_injections(&mut tree);
    let html = render_stamped(&tree, &marks);
    let route = page_url(&entered.model);
    // Re-prove after user code ran: a revocation that landed meanwhile drops
    // the entry, its reply and its Cmd.
    if recheck_scope(scope, None) == Standing::Revoked {
        close_session(store, sid, Some(&strong), CloseReason::Revoked).await;
        return EntryCommit::SessionGone;
    }
    let committed = {
        let mut e = strong.lock().unwrap_or_else(|e| e.into_inner());
        match e.rendered.commit(tree, route) {
            Ok(step) => {
                e.model = entered.model.clone();
                e.entered_path = Some(path);
                Some(step)
            }
            Err(EpochExhausted) => None,
        }
    };
    let Some(step) = committed else {
        // The render history cannot mint another epoch: close the session so
        // the next request takes the session-lost path.
        close_session(store, sid, Some(&strong), CloseReason::Ended).await;
        return EntryCommit::SessionGone;
    };
    // The entered model is charged before any reply or Cmd: a session it
    // pushes past its byte bound closes instead.
    if !keep_resident(&strong, store.as_ref()).await {
        close_session(store, sid, Some(&strong), CloseReason::OverCeiling).await;
        return EntryCommit::SessionGone;
    }
    log_unrenderable(step.route());
    let page = PageRender {
        html,
        epoch: step.to,
        route: step.route().clone(),
    };
    if let Err(EnterReply { page }) = reply.send(EnterReply { page }) {
        let (frame, sse_tx) = {
            let mut e = strong.lock().unwrap_or_else(|e| e.into_inner());
            e.seq += 1;
            (
                serde_json::json!({
                    "seq": e.seq,
                    "epoch": page.epoch.to_token(),
                    "route": page.route.path(),
                    "body": page.html.as_str(),
                })
                .to_string(),
                e.sse_tx.clone(),
            )
        };
        if let Some(sse_tx) = sse_tx {
            let _ = sse_tx.send(SsePatch(sse::frame("patch", &frame))).await;
        }
    }
    match checkpoint(store, sid, &strong).await {
        Checkpoint::Stored | Checkpoint::Diverged => {
            EntryCommit::Entered(entered.model, entered.cmd)
        }
        Checkpoint::Closed | Checkpoint::Displaced | Checkpoint::Refused => {
            EntryCommit::SessionGone
        }
    }
}

/// What [`take_input`] took off one session queue.
#[cfg(feature = "web")]
enum Taken<T> {
    /// The next input, and the turn that keeps the session from eviction
    /// until the input's Cmds hold their own units.
    Input(T, budget::Turn),
    /// The queue's senders are gone.
    Closed,
    /// The session is gone.
    Gone,
}

/// Take the next input off `rx`, beginning its turn under the session's lock.
///
/// An eviction judges quiescence under the same lock, so it sees the input
/// either still queued or in its turn, never neither.
#[cfg(feature = "web")]
async fn take_input<Model, Msg, T>(
    entry: &Weak<Mutex<SessionEntry<Model, Msg>>>,
    cmds: &Arc<budget::SessionCmds>,
    rx: &mut Receiver<T>,
) -> Taken<T> {
    std::future::poll_fn(|cx| {
        let Some(strong) = entry.upgrade() else {
            return std::task::Poll::Ready(Taken::Gone);
        };
        let held = strong
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let taken = match rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(item)) => {
                std::task::Poll::Ready(Taken::Input(item, cmds.begin_turn()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Taken::Closed),
            std::task::Poll::Pending => std::task::Poll::Pending,
        };
        drop(held);
        taken
    })
    .await
}

/// The 500 a session publication answers when it panicked or tripped.
///
/// `reference` is the correlation id the fault was logged under.
#[cfg(feature = "web")]
fn publication_500(reference: &str) -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        crate::core::internal_error_body(reference),
    )
        .into_response()
}

/// Leave the session `driver` running, joined by a runtime-owned joiner: a
/// trip or a panic in it is logged and closes the session.
#[cfg(feature = "web")]
fn join_driver<Model, Msg>(
    driver: crate::threads::TaskHandle<()>,
    store: Arc<dyn store::SessionStore<Model, Msg>>,
    sid: String,
    entry: Weak<Mutex<SessionEntry<Model, Msg>>>,
) where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    let joiner = crate::threads::spawn_task(
        "session driver join",
        crate::threads::TaskScope::RuntimeOwned(
            "a session driver outlives the request that opened it",
        ),
        async move {
            let Err(unjoined) = driver.join_contained().await else {
                return;
            };
            let error = match unjoined {
                crate::threads::Unjoined::Trip(fault) => fault.to_ipe_error(),
                crate::threads::Unjoined::Ended(ended) => {
                    ended.into_error::<crate::error::IpeError>("session driver")
                }
            };
            crate::system::emit_runtime_log(
                "live",
                &format!(
                    "the session driver ended: {}",
                    crate::ipe_error_message(error)
                ),
            );
            close_session(&store, &sid, entry.upgrade().as_ref(), CloseReason::Ended).await;
        },
    );
    if let Ok(joiner) = joiner {
        joiner.detach(crate::threads::Detached::NoIpeCode(
            "it joins the session driver and closes the session on its failure",
        ));
    }
}

/// The per-session driver: folds each Msg through `update`, diffs the new view
/// against the last, pushes patches over SSE (if attached), runs the resulting
/// Cmd, and re-evaluates subscriptions.
///
/// URL entries arrive on `enter_rx` and are committed by the same loop, so an
/// entry and an in-flight `update` never overwrite each other's model.
// Distinct per-session runtime handles (entry, both Msg channel ends, the
// entry queue, the three Arc'd TEA callbacks, the route entry, the page URL, the store, the
// session scope, the revocation watch, the shutdown drain, the port lease) — bundling them into a struct purely to satisfy the 7-arg heuristic
// would add indirection without clarifying anything.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "web")]
async fn drive_session<Model, Msg, FUpdate, FView, FSubs>(
    // WEAK ref: the driver must NOT keep the session alive. The strong holders are
    // the store map (until TTL evict) and any open SSE connection (pins the entry
    // for the connection lifetime — see sse_handler). When BOTH release, the entry
    // drops and the driver exits (tick `upgrade()` → None), closing the leak where
    // a strong-Arc + own-msg_tx made `recv()` never return None → immortal task.
    entry: Weak<Mutex<SessionEntry<Model, Msg>>>,
    mut msg_rx: Receiver<Msg>,
    msg_tx: Sender<Msg>,
    mut event_rx: Receiver<QueuedEvent<Msg>>,
    mut enter_rx: Receiver<EnterRequest>,
    update: Arc<FUpdate>,
    view: Arc<FView>,
    subs: Arc<FSubs>,
    route_entry: RouteEntry<Model, Msg>,
    page_url: PageUrlOf<Model>,
    store: Arc<dyn store::SessionStore<Model, Msg>>,
    scope: pubsub::SessionScope,
    // The session's in-flight Cmd budget, shared with the page handler's seed Cmd.
    cmds: Arc<budget::SessionCmds>,
    // The one owner of `cmds`' trip sink, taken by the page handler before any
    // Cmd can start: a Cmd's trip or panic delivered there ends the session.
    cmd_ends: crate::threads::TripOwner,
    // Subscribed by the page handler before the session's first credential was
    // admitted, so no revocation between that admission and this start is missed.
    mut revocation: RevocationWatch,
    // The shutdown each turn holds a unit of work on; the parked driver holds none.
    drain: crate::server::shutdown::Drain,
    // This life's `Ipe.Ffi.Js` port endpoints, opened by the publication once the
    // store made this session the sid's owner. Held for the driver's whole run:
    // the driver is the session's single mortal owner, so its exit (every path)
    // ends the life's endpoints, and a superseded life's exit touches nothing.
    _port_lease: Option<crate::js_port::PortLease>,
    // Admission-control slot: decrements WebState::session_count on driver exit.
    _slot: SessionSlot,
) where
    // PartialEq: the `noop` signal compares old vs new Model by structural
    // equality. Generated Model structs always derive PartialEq.
    Model: Clone + PartialEq + Send + RetainedBytes + 'static,
    // `Debug` is required to derive the BOUNDED Msg variant-name label for the
    // `ipe_web_msg_seconds` histogram (telemetry::variant_name). Generated Msg
    // enums always derive Debug, so this internal bound is always satisfiable.
    Msg: Clone + Send + std::fmt::Debug + RetainedBytes + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
{
    let sid = scope.sid().to_owned();
    // One keyed subscription runtime per session: a re-evaluation keeps a
    // still-requested `Sub.every` timer and its phase.
    let mut sub_runtime = SubRuntime::new(msg_tx.clone(), cmds.ends());

    // Register initial subscriptions at session creation, before the first
    // event. Without this a watch-only session never subscribes until it
    // dispatches its own Msg, so a pub/sub broadcast (or a Sub.every ticker)
    // would never reach a freshly loaded session. Wrapped in the session
    // scope so SkipOrigin filtering binds the right owner.
    {
        // Upgrade transiently; if the session is already gone there is nothing to drive.
        let Some(strong) = entry.upgrade() else {
            return;
        };
        let model0 = {
            strong
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .model
                .clone()
        };
        pubsub::with_session(&scope, || {
            sub_runtime.reconcile(subs(model0));
        });
    }
    revocation.rearm(&scope);
    // Periodic liveness check: the driver holds only a Weak ref, but it also holds
    // its own `msg_tx` clone, so `recv()` alone never returns None. The tick
    // upgrades the Weak — once the store has evicted the session AND no SSE
    // connection pins it, `upgrade()` returns None and the driver exits (freeing
    // the entry, the channel, and the admission slot). 30 s bounds a dead driver's
    // lifetime to one interval past eviction.
    let mut liveness = tokio::time::interval(std::time::Duration::from_secs(30));
    liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The entry holds the only event sender; once it is gone the arm is
    // disabled and the liveness tick ends the driver.
    let mut events_open = true;
    loop {
        // Each input is taken with its turn, held until the Cmds it produced
        // hold their own units: dropped at the end of the iteration, after
        // `run_cmd`, or on the way out. The turn's unit of shutdown work is
        // held as long, so the close waits for its checkpoint; an input taken
        // once the shutdown closed ends the driver before `update` runs.
        let (msg, queued, origin, _turn, work) = tokio::select! {
            taken = take_input(&entry, &cmds, &mut msg_rx) => match taken {
                Taken::Input(m, turn) => {
                    let Some(work) = turn_work(&drain).await else {
                        break;
                    };
                    (m, None, Origin::None, turn, work)
                }
                Taken::Closed | Taken::Gone => break,
            },
            taken = take_input(&entry, &cmds, &mut event_rx), if events_open => match taken {
                Taken::Input(QueuedEvent { msg, charge, sent }, turn) => {
                    let Some(work) = turn_work(&drain).await else {
                        break;
                    };
                    (msg, Some(charge), Origin::of(sent), turn, work)
                }
                Taken::Closed => {
                    events_open = false;
                    continue;
                }
                Taken::Gone => break,
            },
            taken = take_input(&entry, &cmds, &mut enter_rx) => {
                let Taken::Input(request, turn) = taken else {
                    break;
                };
                let Some(work) = turn_work(&drain).await else {
                    break;
                };
                // Re-prove the credentials before the entry runs; a refused
                // entry's request is dropped, so its requester answers 503.
                if recheck_scope(&scope, None) == Standing::Revoked {
                    close_session(&store, &sid, entry.upgrade().as_ref(), CloseReason::Revoked)
                        .await;
                    break;
                }
                let committed = commit_entry(
                    &entry,
                    request,
                    &route_entry,
                    &page_url,
                    &*view,
                    &store,
                    &scope,
                )
                .await;
                let (next, cmd) = match committed {
                    EntryCommit::Entered(next, cmd) => (next, cmd),
                    EntryCommit::AlreadyEntered => continue,
                    EntryCommit::SessionGone => break,
                };
                pubsub::with_session(&scope, || {
                    run_cmd(cmd, &msg_tx, &scope, &cmds);
                    sub_runtime.reconcile(subs(next));
                });
                drop(turn);
                revocation.rearm(&scope);
                if open_work(work).await.is_none() {
                    break;
                }
                continue;
            }
            wake = revocation.wait() => {
                #[cfg(test)]
                if wake == Wake::Revocation
                    && let Some(strong) = entry.upgrade()
                {
                    let rechecks = Arc::clone(
                        &strong
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .liveness
                            .rechecks,
                    );
                    rechecks.fetch_add(1, Ordering::Relaxed);
                }
                if standing_after(&scope, wake) == Standing::Revoked {
                    // The close's delete is a unit of shutdown work; once the
                    // shutdown closed, the store is left to the close.
                    let Some(_work) = turn_work(&drain).await else {
                        break;
                    };
                    close_session(&store, &sid, entry.upgrade().as_ref(), CloseReason::Revoked)
                        .await;
                    break;
                }
                revocation.rearm(&scope);
                continue;
            }
            _ = liveness.tick() => {
                if entry.upgrade().is_none() {
                    break;
                }
                continue;
            }
            end = cmd_ends.ended() => {
                crate::system::emit_runtime_log(
                    "live",
                    &format!(
                        "a Cmd ended its session: {}",
                        crate::ipe_error_message(end.to_ipe_error())
                    ),
                );
                close_session(&store, &sid, entry.upgrade().as_ref(), CloseReason::Ended).await;
                break;
            }
        };
        // Upgrade for THIS iteration only; drop `strong` before the next select!
        // (holding it across the park would re-pin the entry and re-introduce the
        // leak). None ⇒ the session was evicted between messages ⇒ stop.
        let Some(strong) = entry.upgrade() else {
            break;
        };
        // Re-prove the credentials before the Msg runs: a revoked session
        // applies no further action.
        if recheck_scope(&scope, None) == Standing::Revoked {
            close_session(&store, &sid, Some(&strong), CloseReason::Revoked).await;
            break;
        }
        // Clone the model under a short lock, release before update.
        let model = {
            strong
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .model
                .clone()
        };
        // Msg-handling latency histogram (`ipe_web_msg_seconds{name}`).
        // The `name` label is the BOUNDED Msg variant name
        // (finite cardinality), never a payload — see telemetry::variant_name.
        // Extracted BEFORE `update` consumes `msg`.
        let msg_name = crate::telemetry::variant_name(&msg);
        #[cfg(feature = "debugger")]
        let msg_for_history = msg.clone();
        let msg_started = std::time::Instant::now();
        // Run `update` inside the session scope: a `Task` it returns (e.g.
        // `Geo.current`, `Clipboard.read`) captures the owning session's sid at
        // construction time via `scope_sid()`, so its outbound `Ipe.Ffi.Js` port
        // frame addresses THIS session's SSE sink. Without the scope the sid is
        // unset and a port-using Task's outbound frame reaches no sink — the
        // request never leaves the server and the awaited reply never arrives.
        let (next, cmd) = pubsub::with_session(&scope, || update(msg, model));
        // The event's Msg is consumed; its bytes leave the queue's charge here,
        // before the commit charges the state it produced.
        drop(queued);
        crate::telemetry::metric_observe(
            "ipe_web_msg_seconds",
            &[("name", &msg_name)],
            msg_started.elapsed().as_secs_f64(),
        );
        // Borrow (not move) cmd to detect a no-command update; cmd is moved into
        // run_cmd later. Part of the `noop` signal below.
        let cmd_is_none = matches!(cmd, IpeCmd::None);

        let mut tree = pubsub::with_session(&scope, || view(next.clone()));
        assign_ipe_ids(&mut tree, "r");
        style_inject::apply_style_injections(&mut tree);
        let route = page_url(&next);

        // Re-prove after user code ran: a revocation that landed meanwhile
        // drops this Msg's commit and its Cmd.
        if recheck_scope(&scope, None) == Standing::Revoked {
            close_session(&store, &sid, Some(&strong), CloseReason::Revoked).await;
            break;
        }

        let committed = {
            let mut e = strong.lock().unwrap_or_else(|e| e.into_inner());
            let patches = e.rendered.diff_to(&tree);
            let addressed = Addressed::of(origin, e.rendered.last_view(), &tree);
            // noop. Here
            // `e.model` STILL holds the OLD model (top-of-loop cloned it OUT; the
            // store isn't updated until the assignment below), so `e.model ==
            // next` is old==new — a STRUCTURAL equality (no hash-collision false
            // noop, unlike  hash), computed with NO extra clone. The Rust
            // dispatch has no error channel, so the `err==nil` conjunct is always
            // true and is dropped.
            let noop = cmd_is_none && e.model == next;
            // The commit builds the handler index and mints the epoch with the
            // page's URL, then moves the tree into the last view, avoiding a
            // deep VDOM clone.
            match e.rendered.commit(tree, route) {
                Ok(step) => {
                    e.model = next.clone();
                    e.seq += 1;
                    #[cfg(feature = "debugger")]
                    pubsub::with_session(&scope, || {
                        e.history
                            .record(msg_for_history, next.clone(), &|m, mdl| (*update)(m, mdl));
                    });
                    Some((patches, step, e.seq, e.sse_tx.clone(), noop, addressed))
                }
                Err(EpochExhausted) => None,
            }
        };
        let Some((patches, step, seq, sse, noop, addressed)) = committed else {
            // The render history cannot mint another epoch: close the session so
            // the next request takes the session-lost path.
            close_session(&store, &sid, Some(&strong), CloseReason::Ended).await;
            break;
        };
        // The committed model (and its history) is charged before any patch,
        // checkpoint or Cmd: a session it pushes past its byte bound closes.
        if !keep_resident(&strong, store.as_ref()).await {
            close_session(&store, &sid, Some(&strong), CloseReason::OverCeiling).await;
            break;
        }
        // Msg counter. All
        // labels bounded: name = finite variant set, outcome = "ok" (this path
        // has no error channel), noop ∈ {true,false}. Emitted OUTSIDE the entry
        // lock (no registry-lock-under-entry-lock nesting).
        crate::telemetry::metric_inc(
            "ipe_web_msg_total",
            &[
                ("name", &msg_name),
                ("outcome", "ok"),
                ("noop", if noop { "true" } else { "false" }),
            ],
            1,
        );

        send_patches_frame(sse, seq, step, &patches, addressed.as_ref()).await;

        // Write-through: checkpoint the committed model to the store (a touch
        // for memory; a re-serialize for persistent backends) on every commit.
        // Re-inserting an evicted-but-active session with a fresh last-seen is
        // intended: a session that processes a Msg is
        // alive. `strong` is dropped at the end of this iteration (block scope),
        // before the next select! park — never held across the await loop.
        // A session a request closed meanwhile is not stored again, and its
        // Cmd never runs; nor is one another handle displaced, nor one the
        // store refused. A diverged write keeps the turn: the live model is
        // the truth, and the entry stays unevictable until a write lands.
        match checkpoint(&store, &sid, &strong).await {
            Checkpoint::Stored | Checkpoint::Diverged => {}
            Checkpoint::Closed | Checkpoint::Displaced | Checkpoint::Refused => break,
        }

        pubsub::with_session(&scope, || {
            run_cmd(cmd, &msg_tx, &scope, &cmds);
            sub_runtime.reconcile(subs(next.clone()));
        });
        revocation.rearm(&scope);
        // A shutdown that closed during this turn ends the driver here: the
        // turn's checkpoint is written, and no later input runs.
        if open_work(work).await.is_none() {
            break;
        }
    }
    drop(sub_runtime);
}

/// A session id from 128 bits `fill` draws, as 32 lowercase-hex chars.
///
/// SECURITY: the sid is the SOLE bearer credential for a Ipe.Web session
/// (`sid_from_cookie` + `store.get` authorise every event off it), so its bits
/// come from the OS CSPRNG and nothing else. A failed draw is an error the
/// caller refuses the request with; there is no fallback value.
#[cfg(feature = "web")]
fn sid_from(
    fill: impl FnOnce(&mut [u8; 16]) -> Result<(), crate::entropy::EntropyError>,
) -> Result<String, crate::entropy::EntropyError> {
    let mut bits = [0; 16];
    fill(&mut bits)?;
    Ok(format!(
        "{:0width$x}",
        u128::from_be_bytes(bits),
        width = store::SESSION_ID_LEN
    ))
}

/// A fresh sid for a request whose mint was proved first-party.
///
/// # Errors
///
/// Returns [`crate::entropy::EntropyError`] when the OS yields no entropy.
#[cfg(feature = "web")]
fn minted_sid(_proof: mint_proof::MintProof) -> Result<String, crate::entropy::EntropyError> {
    sid_from(|bits| crate::entropy::fill_entropy(bits))
}

/// A fresh sid for a test fixture.
#[cfg(all(test, feature = "web"))]
#[allow(clippy::expect_used)] // the test host's CSPRNG yields entropy
fn new_sid() -> String {
    sid_from(|bits| crate::entropy::fill_entropy(bits))
        .expect("the test host's CSPRNG yields entropy")
}

/// Where a live web app is served, fixed once when its router state is built.
///
/// Every base-scoped value the app produces (page URLs, cookie names and
/// paths, the CSRF cookie it reads) is derived from this one value, so two
/// apps in one process never share a base through process state.
#[cfg(feature = "web")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MountContext {
    /// A standalone app at the root of its own listener.
    Root,
    /// A standalone app a parent process reverse-proxies below `base`.
    ProxiedChild { base: crate::encoding::MountBase },
    /// An app `Server.mountApp` serves below `base` on the server's listener.
    Embedded { base: crate::encoding::MountBase },
}

/// The base of a [`MountContext::Root`] app.
#[cfg(feature = "web")]
static ROOT_BASE: crate::encoding::MountBase = crate::encoding::MountBase::root();

#[cfg(feature = "web")]
impl MountContext {
    /// The base every URL and cookie of this app is scoped to.
    pub(crate) fn base(&self) -> &crate::encoding::MountBase {
        match self {
            Self::Root => &ROOT_BASE,
            Self::ProxiedChild { base } | Self::Embedded { base } => base,
        }
    }

    /// Whether another app owns this app's console and request telemetry.
    pub(crate) const fn is_sub_app(&self) -> bool {
        !matches!(self, Self::Root)
    }

    /// The standalone app's context, from the `IPE_WEB_BASE_PATH` reading fixed
    /// before the program's first line.
    ///
    /// # Errors
    ///
    /// [`StartupRefusal::MountBase`] for a value outside the mount-base grammar.
    fn from_env() -> Result<Self, StartupRefusal> {
        Self::standalone(launched_base_path())
    }

    /// The standalone app's context for the variable's value `raw`, `None` when unset.
    ///
    /// # Errors
    ///
    /// [`StartupRefusal::MountBase`] for a value outside the mount-base grammar.
    fn standalone(raw: Option<&str>) -> Result<Self, StartupRefusal> {
        let base = parse_mount_base(raw.unwrap_or_default())?;
        Ok(if base.prefix().is_empty() {
            Self::Root
        } else {
            Self::ProxiedChild { base }
        })
    }
}

/// The process's `IPE_WEB_BASE_PATH`, read once before the program's first
/// line, so a base the program writes later never re-scopes its URLs or
/// session cookie. `None` when unset. A value that is not Unicode is kept by
/// its lossy spelling, whose `U+FFFD` the mount-base grammar refuses, so it
/// never reads as unset.
#[cfg(feature = "web")]
fn launched_base_path() -> Option<&'static str> {
    static BASE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    BASE.get_or_init(
        || match crate::env_registry::web_tuning::WEB_BASE_PATH.raw() {
            Ok(raw) => Some(raw),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(raw)) => Some(raw.to_string_lossy().into_owned()),
        },
    )
    .as_deref()
}

/// Fixes the process's web reading (`IPE_WEB_BASE_PATH`, `IPE_WEB_STATIC_DIR`)
/// before the program's first line.
#[cfg(feature = "web")]
pub(crate) fn fix_launch_env() {
    let _ = launched_base_path();
    let _ = launched_static_dir();
}

/// The session cookie name of the app served at `base`. At the root,
/// `__Host-ipe_sid` in secure mode (production / frame-ancestors) else `ipe_sid`;
/// below a base, `ipe_sid` followed by the base's injective
/// [`crate::encoding::CookieSuffix`], so no two mounts, and no mount and the
/// root app, share a session cookie in one browser's jar.
///
/// SECURITY (root, secure mode): the session cookie is the SOLE bearer credential
/// (`sid_from_cookie` + `store.get` authorise every `/_ipe/event` + `/_ipe/sse`),
/// so it gets the `__Host-` prefix — the browser then refuses any `Set-Cookie`
/// carrying a `Domain=` attribute, closing the sibling-subdomain cookie-tossing →
/// session-fixation vector (an attacker on `evil.example.com` with a valid cert
/// could otherwise plant `ipe_sid` for `example.com`). `__Host-` MANDATES
/// Secure + Path=/ + no-Domain — `page_response` satisfies all three in secure
/// mode (Secure flag set, the root cookie path is `/`, no Domain attribute).
/// Mirrors `csrf::csrf_cookie_name_for`. Plain-HTTP dev keeps the bare `ipe_sid`
/// (`__Host-` requires Secure, which a browser drops over `http://`). A sub-app
/// (Path != `/`) can never use `__Host-`, so it keeps the base-scoped name.
#[cfg(feature = "web")]
fn cookie_name_for(base: &crate::encoding::MountBase) -> crate::server::CookieName {
    cookie_name_with(base, csrf::cookies_secure())
}

/// [`cookie_name_for`] under an explicit `Secure` decision.
#[cfg(feature = "web")]
fn cookie_name_with(base: &crate::encoding::MountBase, secure: bool) -> crate::server::CookieName {
    use crate::server::{CookieName, RuntimeCookie};
    if base.prefix().is_empty() {
        let root = if secure {
            RuntimeCookie::HostSession
        } else {
            RuntimeCookie::Session
        };
        CookieName::runtime(root, "")
    } else {
        CookieName::runtime(RuntimeCookie::Session, base.cookie_suffix().as_str())
    }
}

/// Cookie `Path` for the app served at `base`: the base for a sub-app (scopes
/// the cookie to `/<base>/*` so it is never sent to the parent's own routes —
/// protecting the parent session), else `/`.
#[cfg(feature = "web")]
fn cookie_path_for(base: &crate::encoding::MountBase) -> &str {
    if base.prefix().is_empty() {
        "/"
    } else {
        base.prefix()
    }
}

/// The session cookie line of the app served at `base`: `Path` is the base,
/// `HttpOnly`, `Max-Age` is the store `ttl`. `Secure` when cookies are secure or
/// this request arrived over TLS at a trusted proxy; `SameSite=None` (always
/// `Secure`) when the app may be framed cross-origin, else `Lax`.
#[cfg(feature = "web")]
fn session_set_cookie(
    sid: &str,
    base: &crate::encoding::MountBase,
    headers: &axum::http::HeaderMap,
    ttl: std::time::Duration,
) -> crate::server::SetCookie {
    use crate::server::{CookieAttributes, CookiePath, CookieValue, SameSite, SetCookie};
    SetCookie::new(
        &cookie_name_for(base),
        &CookieValue::encode(sid),
        CookieAttributes {
            path: CookiePath::encode(cookie_path_for(base)),
            http_only: true,
            same_site: if csrf::frame_ancestors().is_some() {
                SameSite::None
            } else {
                SameSite::Lax
            },
            secure: csrf::cookies_secure() || request_is_https(headers),
            max_age_secs: Some(ttl.as_secs()),
        },
    )
}

/// Whether to trust `X-Forwarded-Proto` for TLS-termination detection. Mirrors
/// `server.rs`'s `IPE_TRUSTED_PROXY` gate (same env var, same rationale: a
/// client-supplied header must never be trusted by default — an operator opts
/// in only when a real reverse proxy sits in front of this process).
///
/// Read from the process's security posture, fixed before the program's
/// first line.
#[cfg(feature = "web")]
fn trust_proxy_headers() -> bool {
    crate::env_registry::security::security_posture()
        .trusted_proxy
        .trusts()
}

/// Request-scoped HTTPS detection, parameterised on the trust decision so it's
/// unit-testable without mutating the real (OnceLock-cached) process env —
/// `trust_proxy_headers()` snapshots once per process, so a test that mutates
/// `IPE_TRUSTED_PROXY` and expects `request_is_https` to observe the change
/// would be flaky/order-dependent. Only consulted (via `request_is_https`)
/// when `trust` is true — otherwise a client could forge `X-Forwarded-Proto`
/// to fool the Secure-cookie decision (the same footgun `server.rs` already
/// closed for `X-Forwarded-For`).
#[cfg(feature = "web")]
fn request_is_https_with_trust(headers: &axum::http::HeaderMap, trust: bool) -> bool {
    if !trust {
        return false;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

/// Request-scoped HTTPS detection: true when THIS request arrived over TLS at
/// the trusted proxy (`X-Forwarded-Proto: https`). See
/// `request_is_https_with_trust` for the testable core.
#[cfg(feature = "web")]
fn request_is_https(headers: &axum::http::HeaderMap) -> bool {
    request_is_https_with_trust(headers, trust_proxy_headers())
}

/// Build the full-page HTTP response for a GET (initial render or reuse): the
/// client-bearing HTML wrap + the session cookie (name/path base-path-aware).
#[cfg(all(feature = "web", not(feature = "debugger")))]
fn page_response(
    sid: &str,
    base: &crate::encoding::MountBase,
    page: &PageRender,
    csrf_token: &str,
    headers: &axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(html) = render_page_full(
        sid,
        base,
        page.html.as_str(),
        &page.epoch,
        &page.route,
        csrf_token,
    ) else {
        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    // Session cookie carries `Secure` without a dev intent / in frame-ancestors mode, OR
    // when this specific request arrived over TLS at a trusted proxy
    // (`request_is_https`, opt-in via `IPE_TRUSTED_PROXY` — closes the gap where
    // `csrf::cookies_secure()` snapshots the dev intent and
    // `frame_ancestors().is_some()` ONCE at process start and never inspects this
    // request's TLS / `X-Forwarded-Proto`, so a dev process fronted by a TLS
    // proxy would otherwise emit a non-Secure session cookie even though the
    // browser connection was HTTPS). The untrusted-proxy case (operator hasn't
    // set `IPE_TRUSTED_PROXY`) keeps the process-wide behaviour — still SOUND, just not
    // maximally precise, because it never marks a cookie Secure incorrectly,
    // only potentially fails to mark one Secure that could safely have been.
    //
    // NOTE: this does NOT change the `__Host-` cookie-NAME decision
    // (`csrf::cookies_secure()`, still process-global) — the cookie's identity
    // must stay stable across a browser session, or the double-submit compare
    // would spuriously fail whenever proxy-scheme detection flips between
    // requests. Only the SESSION cookie's `Secure` ATTRIBUTE becomes
    // request-scoped.
    //
    // SameSite=Lax stays so top-level navigations keep the session.
    let Ok(ttl) = web_ttl() else {
        return ttl_unavailable_response();
    };
    let session_cookie = session_set_cookie(sid, base, headers, ttl);
    let csrf_cookie = csrf::csrf_set_cookie(csrf_token, base);
    let resp = (
        axum::http::StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/html; charset=utf-8".to_string(),
            ),
            // The epoch of the served render, read by client navigation.
            (
                axum::http::HeaderName::from_static("x-ipe-epoch"),
                page.epoch.to_token(),
            ),
        ],
        html,
    )
        .into_response();
    with_page_headers(
        with_route_header(resp, &page.route),
        &[&session_cookie, &csrf_cookie],
        &page.html,
    )
}

/// Same as [`page_response`] but injects `overlay` (raw HTML) after `#ipe-root`
/// via [`render_page_full_with_overlay`]. Active only with the `debugger` feature.
#[cfg(all(feature = "web", feature = "debugger"))]
fn page_response_with_overlay(
    sid: &str,
    base: &crate::encoding::MountBase,
    page: &PageRender,
    overlay: &str,
    csrf_token: &str,
    headers: &axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(html) = render_page_full_with_overlay(
        sid,
        base,
        page.html.as_str(),
        &page.epoch,
        &page.route,
        csrf_token,
        overlay,
    ) else {
        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Ok(ttl) = web_ttl() else {
        return ttl_unavailable_response();
    };
    let session_cookie = session_set_cookie(sid, base, headers, ttl);
    let csrf_cookie = csrf::csrf_set_cookie(csrf_token, base);
    let resp = (
        axum::http::StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/html; charset=utf-8".to_string(),
            ),
            (
                axum::http::HeaderName::from_static("x-ipe-epoch"),
                page.epoch.to_token(),
            ),
        ],
        html,
    )
        .into_response();
    with_page_headers(
        with_route_header(resp, &page.route),
        &[&session_cookie, &csrf_cookie],
        &page.html,
    )
}

/// `resp` carrying the served page's browser path as `X-Ipe-Route`.
///
/// A page with no path, or a path with no header representation, carries no
/// header, so the client leaves the URL where it is.
#[cfg(feature = "web")]
fn with_route_header(
    mut resp: axum::response::Response,
    route: &PageUrl,
) -> axum::response::Response {
    if let Some(value) = route
        .path()
        .and_then(|path| axum::http::HeaderValue::from_str(path).ok())
    {
        resp.headers_mut()
            .insert(axum::http::HeaderName::from_static(ROUTE_HEADER), value);
    }
    resp
}

/// The response header naming a served page's browser path; `client.js`
/// reads it on navigation.
#[cfg(feature = "web")]
const ROUTE_HEADER: &str = "x-ipe-route";

/// `resp` with one `Set-Cookie` header per line of `cookies`, then the
/// security headers of the page serving `markup`.
///
/// A cookie line or a security header with no header representation answers
/// `500`: a page never ships without the session or CSRF cookie it was built
/// with, nor without its framing policy.
#[cfg(feature = "web")]
fn with_page_headers(
    resp: axum::response::Response,
    cookies: &[&crate::server::SetCookie],
    markup: &StampedHtml,
) -> axum::response::Response {
    with_page_headers_checked(resp, cookies, csrf::security_headers(markup))
}

/// [`with_page_headers`] over the outcome of reading the security headers: a
/// refused framing policy answers `500` with no cookie and no header set.
#[cfg(feature = "web")]
fn with_page_headers_checked(
    resp: axum::response::Response,
    cookies: &[&crate::server::SetCookie],
    security: Result<Vec<(&'static str, String)>, crate::telemetry::FrameAncestorsRefusal>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(security) = security else {
        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    with_page_headers_from(resp, cookies, security)
}

/// [`with_page_headers`] over an explicit security-header set.
#[cfg(feature = "web")]
fn with_page_headers_from(
    mut resp: axum::response::Response,
    cookies: &[&crate::server::SetCookie],
    security: Vec<(&'static str, String)>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let h = resp.headers_mut();
    // One header per cookie — `append`, not `insert`, so every line lands.
    for cookie in cookies {
        let Some(v) = cookie.header_value() else {
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        h.append(axum::http::header::SET_COOKIE, v);
    }
    for (name, val) in security {
        let Ok(v) = axum::http::HeaderValue::from_str(&val) else {
            return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        h.insert(axum::http::HeaderName::from_static(name), v);
    }
    resp
}

#[cfg(test)]
#[cfg(all(feature = "web", not(target_arch = "wasm32")))]
mod page_headers_tests {
    use super::{with_page_headers_checked, with_page_headers_from};
    use crate::server::SetCookie;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    fn ok() -> axum::response::Response {
        StatusCode::OK.into_response()
    }

    fn framing() -> Vec<(&'static str, String)> {
        vec![("x-frame-options", "SAMEORIGIN".to_owned())]
    }

    /// Every cookie line lands as its own header, next to the security headers.
    #[test]
    fn page_headers_append_every_cookie_line() {
        let session = SetCookie::unchecked_for_test("ipe_sid=a; Path=/");
        let csrf = SetCookie::unchecked_for_test("__ipe_csrf=b; Path=/");
        let resp = with_page_headers_from(ok(), &[&session, &csrf], framing());
        assert_eq!(resp.status(), StatusCode::OK);
        let lines: Vec<_> = resp.headers().get_all(header::SET_COOKIE).iter().collect();
        assert_eq!(lines, ["ipe_sid=a; Path=/", "__ipe_csrf=b; Path=/"]);
        assert!(resp.headers().get("x-frame-options").is_some());
    }

    /// A cookie line with no header representation answers 500: the page is
    /// never sent without its session cookie.
    #[test]
    fn page_headers_refuse_an_unrepresentable_cookie_line() {
        let session = SetCookie::unchecked_for_test("ipe_sid=a\r\nX-Injected: 1");
        let csrf = SetCookie::unchecked_for_test("__ipe_csrf=b; Path=/");
        let resp = with_page_headers_from(ok(), &[&session, &csrf], framing());
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
        assert!(resp.headers().get("x-injected").is_none());
    }

    /// A security header with no header representation answers 500: the page
    /// is never sent without its framing policy.
    #[test]
    fn page_headers_refuse_an_unrepresentable_security_header() {
        let session = SetCookie::unchecked_for_test("ipe_sid=a; Path=/");
        let csp = vec![(
            "content-security-policy",
            "frame-ancestors https://a.example\r\nX-Injected: 1".to_owned(),
        )];
        let resp = with_page_headers_from(ok(), &[&session], csp);
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(resp.headers().get("content-security-policy").is_none());
    }

    /// A refused `IPE_WEB_FRAME_ANCESTORS` answers 500: the page ships neither
    /// its cookies nor a header set missing the framing policy.
    #[test]
    fn page_headers_refuse_a_refused_framing_policy() {
        let session = SetCookie::unchecked_for_test("ipe_sid=a; Path=/");
        let resp = with_page_headers_checked(
            ok(),
            &[&session],
            Err(crate::telemetry::FrameAncestorsRefusal::Blank),
        );
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
        assert!(resp.headers().get("x-frame-options").is_none());
        let framed = with_page_headers_checked(ok(), &[&session], Ok(framing()));
        assert_eq!(framed.status(), StatusCode::OK);
    }
}

/// Maximum request body bytes for `/_ipe/event`: `IPE_WEB_MAX_BODY_BYTES`,
/// default 5 MiB (5 << 20 = 5 242 880). The default covers `Event.onFile` /
/// `Event.onImage` data-URL payloads; override for larger file uploads.
///
/// The same variable sets `Server.listen`'s request-body ceiling
/// (`server::MAX_BODY_CEILING`), whose default differs.
#[cfg(feature = "web")]
pub const WEB_MAX_BODY_CEILING: crate::system::EnvCeiling = crate::system::EnvCeiling::new(
    crate::env_registry::web_tuning::WEB_MAX_BODY_BYTES.name(),
    5 << 20,
    crate::system::ZeroCeiling::Refused,
    "decimal byte count",
);

#[cfg(test)]
#[cfg(all(feature = "web", not(target_arch = "wasm32")))]
mod web_max_body_bytes_tests {
    // A zero cap would 413 every /_ipe/event POST, so `0` is refused like any
    // other malformed value; the parse is driven without touching the shared
    // environment variable `server::tests::max_body_env_override` mutates.
    use super::WEB_MAX_BODY_CEILING;

    fn parse(raw: Option<&str>) -> Result<usize, crate::system::EnvCeilingRefusal> {
        WEB_MAX_BODY_CEILING.parse_as(raw.map(str::to_owned).ok_or(std::env::VarError::NotPresent))
    }

    #[test]
    fn web_max_body_bytes_refuses_zero() {
        assert_eq!(parse(None), Ok(5 << 20));
        assert_eq!(parse(Some("1024")), Ok(1024));
        assert!(parse(Some("0")).is_err(), "a zero body cap is refused");
        assert!(
            parse(Some(" 1024")).is_err(),
            "a padded body cap is refused"
        );
    }
}

/// The session idle-TTL the environment may set: `IPE_WEB_TTL`, whole seconds
/// or `h` / `m` / `s` segments (`30m`, `1h30m`), at most 400 days.
#[cfg(feature = "web")]
const WEB_TTL: crate::system::EnvDuration = crate::system::EnvDuration::new(
    crate::env_registry::web_tuning::WEB_TTL.name(),
    1800,
    "duration (whole seconds, or h/m/s segments such as 30m or 1h30m)",
)
.at_most(400 * 24 * 60 * 60);

/// Session idle-TTL under the one config precedence `env > setting-in-code >
/// fallback`: `IPE_WEB_TTL` wins, else an installed `Web.sessionTtl` setting,
/// else the default 1800 (30 min).
///
/// # Errors
///
/// A refusal naming `IPE_WEB_TTL` when it is present but not a positive
/// duration within the bound, or naming `Web.sessionTtl` when that setting is
/// not; a present value is never replaced by a default.
#[cfg(feature = "web")]
fn web_ttl() -> Result<std::time::Duration, crate::system::EnvCeilingRefusal> {
    let raw = WEB_TTL.lookup();
    if matches!(raw, Err(std::env::VarError::NotPresent))
        && let Some(secs) = crate::app_config::resolve_session_ttl_override(WEB_TTL)?
    {
        return Ok(std::time::Duration::from_secs(secs));
    }
    WEB_TTL.parse(raw).map(std::time::Duration::from_secs)
}

/// The `503` a request answers when the session TTL or the mount base cannot
/// be resolved.
#[cfg(feature = "web")]
fn ttl_unavailable_response() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        FAIL_CLOSED_BODY,
    )
        .into_response()
}

/// Returns `true` when `IPE_WEB_RESET_STATE=1` (or any truthy value) is set in
/// the process environment.
///
/// When `true`, the web request handler skips the session-checkpoint lookup
/// (`get_reconstructing`) and forces every returning session to a fresh `init`,
/// bypassing the additive-splice algorithm entirely. This is the escape hatch
/// for `ipe dev watch --reset-state`: the watch process sets the flag in the child's
/// env for the lifetime of that binary. Dev-only; a release binary is never
/// launched with this flag by the CLI.
///
/// Fail-closed by design: any read failure or unrecognised value is treated as
/// `false` (the additive algorithm runs normally), so a misconfigured env never
/// silently corrupts state — it only fails to reset.
#[cfg(feature = "web")]
pub(crate) fn reset_state_from_env() -> bool {
    crate::env_registry::web_tuning::WEB_RESET_STATE
        .raw()
        .ok()
        .as_deref()
        .is_some_and(|v| matches!(v, "1" | "true" | "yes" | "on"))
}

/// Best-effort bounded flush of all active telemetry exporters (push + hub).
///
/// The two flushes run concurrently, each bounded by its exporter's flush
/// deadline (its connect timeout plus one send budget), so shutdown waits at
/// most the larger deadline, never their sum, and never past
/// `push_exporter::FLUSH_DEADLINE_CEILING_MS`. Never panics. `process::exit`
/// skips Drop, so the mpsc Sender never drops and the batchers'
/// channel-close drain path never runs without this explicit flush; every
/// process exit reaches it through `system::exit_process`
/// (`flush_exporters_before_exit`).
///
/// No-op unless both `web` and `http_client` are on: the push/hub exporters
/// make outbound HTTP calls and are gated behind both features; a server with
/// no outbound HTTP kernel has no exporters to flush.
#[cfg(all(feature = "web", feature = "http_client"))]
pub(crate) async fn flush_exporters() {
    tokio::join!(push_exporter::flush_now(), hub_exporter::flush_now());
}

/// Runs `flush_exporters` to completion from synchronous code, bounded by `push_exporter::EXIT_FLUSH_BOUND`.
///
/// The pre-exit stage of `system::exit_process`, callable from any thread: a
/// runtime worker, the entry's `block_on` thread, or a thread outside any
/// runtime. The flush runs on a fresh thread through the exporters' own
/// runtime handle (`Handle::block_on` from a thread with no runtime context, so
/// no runtime is nested inside another), and the caller waits for it at most
/// the bound. On a multi-thread runtime worker the wait goes through
/// `block_in_place`, which hands the worker's queued tasks, the batchers among
/// them, to another thread first. No-op when no exporter was enabled or the
/// flush thread cannot start. Never panics.
#[cfg(all(feature = "web", feature = "http_client", not(target_arch = "wasm32")))]
pub(crate) fn flush_exporters_before_exit() {
    let Some(handle) = push_exporter::exporter_runtime() else {
        return;
    };
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let flush = crate::threads::spawn_named("ipe-exit-flush", move || {
        handle.block_on(flush_exporters());
        let _ = done_tx.send(());
    });
    if flush.is_err() {
        return;
    }
    let wait = || {
        let _ = done_rx.recv_timeout(push_exporter::EXIT_FLUSH_BOUND);
    };
    let on_multi_thread = tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    if on_multi_thread {
        tokio::task::block_in_place(wait);
    } else {
        wait();
    }
}

/// Push a bounded `event: reload` frame to every session THIS PROCESS is
/// currently serving over SSE, so a connected browser skips its own
/// reconnect-wait and refetches immediately instead of waiting out the
/// retry backoff ladder. Dev-mode only — see H23 ("dev-only reload channel
/// ABSENT, not disabled, in production"): the production gate lives at the
/// ONE call site chain ([`maybe_push_reload_to_web_sessions`], a hook of
/// `serve_web`'s shutdown plan), never inside this helper — a caller that
/// reaches this function has already decided dev-mode applies. Delivery is
/// best-effort, at-most-once, never retried: a full/closed channel just
/// drops that one session's frame (the browser's own reconnect logic
/// already covers the restart-detection floor; this only shaves latency),
/// and a session that disconnects between the enumerate and the push
/// misses a frame it can't act on anyway.
#[cfg(feature = "web")]
async fn push_reload_to_web_sessions<Model, Msg>(store: &Arc<dyn store::SessionStore<Model, Msg>>)
where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    for handle in store.web_sessions().await {
        let tx = handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sse_tx
            .clone();
        if let Some(tx) = tx {
            let _ = tx.send(SsePatch(sse::frame("reload", "{}"))).await;
        }
    }
}

/// Apply a dev appearance-hot-swap patch to every session THIS PROCESS serves,
/// then re-render each session's `view(currentModel)` and push the resulting
/// VDOM diff over the same SSE `patches` channel a normal `update` uses.
///
/// This is the running server's half of Step 2's live socket: the dev control
/// path calls it with a table patch `[(idx, value)]` and the view's baked
/// defaults signature. It registers the patch in the [`LiteralTable`] dev
/// overlay, so a re-render of `view(model)` reads the patched literals — then it
/// re-renders each live session from its *current* Model (never through
/// `update`, so scroll/form/tab/counter state is preserved), diffs against the
/// session's last view, and reuses the existing diff → SSE-push → DOM-patch
/// machinery. One render semantics: the diff a hot-swap pushes is exactly the
/// diff a full recompile-and-reconnect would have produced for the same edit.
///
/// Dev-only: gated by [`literal_table::dev_overlay_active`] (flag on AND
/// non-production). When inactive it registers nothing and pushes no frame, so
/// no appearance patch is ever observable in a production build.
#[cfg(feature = "web")]
async fn apply_literal_patch_to_web_sessions<Model, Msg, FView>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    view: &Arc<FView>,
    defaults: &[String],
    patch: Vec<(usize, String)>,
) where
    Model: RetainedBytes + Clone + Send + 'static,
    Msg: RetainedBytes + Clone + Send + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
{
    if !literal_table::dev_overlay_active() {
        return;
    }
    // Register first, so the re-render below reads the patched literals.
    literal_table::register_dev_patch(defaults, patch);

    for handle in store.web_sessions().await {
        // Clone the current Model under a short lock; release before rendering.
        // A hot-swap NEVER runs `update`, so the Model is carried through
        // unchanged — this feeds the render its current input, it does not
        // advance the app's state.
        let (model, scope) = {
            let e = handle.lock().unwrap_or_else(|e| e.into_inner());
            (e.model.clone(), e.liveness.scope.clone())
        };
        // A session whose credentials no longer stand renders nothing more.
        if recheck_scope(&scope, None) == Standing::Revoked {
            close_session(store, scope.sid(), Some(&handle), CloseReason::Revoked).await;
            continue;
        }
        let mut tree = pubsub::with_session(&scope, || view(model));
        assign_ipe_ids(&mut tree, "r");
        style_inject::apply_style_injections(&mut tree);

        // Commit + diff under the entry lock, mirroring the driver's commit
        // block: diff against the last view, then commit it under a new epoch
        // and advance seq so the client's monotonic seq gate accepts the frame
        // and the next real Msg diffs against this rendered view. The Model is
        // deliberately left as-is.
        let committed = {
            let mut e = handle.lock().unwrap_or_else(|e| e.into_inner());
            let patches = e.rendered.diff_to(&tree);
            // The model is unchanged, so the page and its URL are too.
            let route = e.rendered.route().clone();
            match e.rendered.commit(tree, route) {
                Ok(step) => {
                    e.seq += 1;
                    Some((patches, step, e.seq, e.sse_tx.clone()))
                }
                // The view and its epoch stay as they were; the session's
                // driver drops the session on its own next commit.
                Err(EpochExhausted) => None,
            }
        };
        let Some((patches, step, seq, sse)) = committed else {
            continue;
        };
        // The re-rendered view is charged before it is pushed, as a commit
        // the driver makes is.
        if !keep_resident(&handle, store.as_ref()).await {
            close_session(store, scope.sid(), Some(&handle), CloseReason::OverCeiling).await;
            continue;
        }
        send_patches_frame(sse, seq, step, &patches, None).await;
    }
}

/// The dev-only gate over [`push_reload_to_web_sessions`], over the process dev intent.
///
/// Without a [`DevIntent`](crate::telemetry::DevIntent) (a release build, or a
/// production posture) the push path is unreachable. A hook of `serve_web`'s
/// shutdown plan, split out so the gate is unit-testable without delivering a
/// real signal.
#[cfg(feature = "web")]
async fn maybe_push_reload_to_web_sessions<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
) where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    let dev = crate::telemetry::dev_intent_from_env();
    maybe_push_reload_with(store, dev.as_ref()).await;
}

/// [`maybe_push_reload_to_web_sessions`] under an explicit dev-intent proof.
#[cfg(feature = "web")]
async fn maybe_push_reload_with<Model, Msg>(
    store: &Arc<dyn store::SessionStore<Model, Msg>>,
    dev: Option<&crate::telemetry::DevIntent>,
) where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    if dev.is_some() {
        push_reload_to_web_sessions(store).await;
    }
}

/// `serve_web`'s shutdown plan: the dev reload push, then the console child's stop.
///
/// The reload push runs before the drain, so a connected browser refetches at
/// once instead of waiting out its reconnect backoff; it is dev-gated. The
/// console child is tracked in a `static` whose `kill_on_drop` never runs on a
/// process exit, so its explicit stop here is what leaves no orphan child.
#[cfg(feature = "web")]
fn web_shutdown_plan<Model, Msg>(
    store: Arc<dyn store::SessionStore<Model, Msg>>,
) -> crate::server::shutdown::ShutdownPlan
where
    Model: Send + 'static,
    Msg: Send + 'static,
{
    let plan = crate::server::shutdown::ShutdownPlan::new("web")
        .then(move || async move { maybe_push_reload_to_web_sessions(&store).await });
    #[cfg(all(feature = "web", feature = "http_client"))]
    let plan = plan.then(|| async { console_proxy::shutdown_console() });
    plan
}

/// `Ipe.Web.tea { init, update, view, subscriptions }` — serve via axum.
///
/// HTTP-first: a GET renders the full page with the embedded client, opens a
/// per-session TEA loop, and serves an SSE patch channel + a POST event
/// endpoint. The driver diffs view-over-view and pushes patches over SSE.
///
/// `init` receives a typed `req::WebReq` (path/query/method/params/headers/
/// cookies) built from the incoming request; the driver calls `init(req)` so a
/// req-reader can bootstrap session state on first render. A non-req init is
/// monomorphised to ignore the threaded `WebReq`.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "web")]
pub fn web_app<E, Model, Msg, FInit, FUpdate, FView, FSubs>(
    init: FInit,
    update: FUpdate,
    view: FView,
    subscriptions: FSubs,
    store_kind: String,
    store_path: String,
    schema_tag: [u8; 32],
    // The debugger's export/import codec, chosen by the compiler.
    #[cfg(feature = "debugger")] codec: impl crate::debugger::session_log::SessionCodec<
        Msg,
        Model,
        crate::debugger::Measured,
    > + Send
    + Sync
    + 'static,
) -> IpeTask<E, ()>
where
    E: crate::FromIpeError + Send + 'static,
    // IpeStringify: forwarded to serve_web → inspect_handler for the live-
    // datum surface. Generated Model types always satisfy this bound.
    Model: RetainedBytes
        + serde::Serialize
        + serde::de::DeserializeOwned
        + Clone
        + PartialEq
        + Send
        + Sync
        + crate::stringify::IpeStringify
        + 'static,
    // Debug: forwarded through serve_web → drive_session for the
    // ipe_web_msg_seconds{name} label. Generated Msg enums always derive Debug.
    // IpeStringify: forwarded through serve_web → page for debugger overlay
    // labels via `ipe_show`. Generated Msg enums always satisfy this bound.
    // No serde bound: a `Msg` may carry a `Secret`, which has no encoding; the
    // debugger's export/import reads it only through the compiler-chosen codec.
    Msg: RetainedBytes
        + Clone
        + Send
        + Sync
        + std::fmt::Debug
        + crate::stringify::IpeStringify
        + 'static,
    FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
{
    Box::pin(async move {
        // A fail-closed store config (e.g. prod `IPE_WEB_STORE=sqlite` in a
        // build with no `db` feature) surfaces as a task error → stderr + exit
        // 1, never a silent downgrade to a different backend.
        // The app's base is read from the environment once, here; a value
        // outside the mount-base grammar refuses the start.
        let mount = match MountContext::from_env() {
            Ok(mount) => mount,
            Err(refusal) => return IpeResult::Err(E::from_ipe_error(refusal.into())),
        };
        let ttl = match web_ttl() {
            Ok(ttl) => ttl,
            Err(refusal) => {
                return IpeResult::Err(E::from_ipe_error(StartupRefusal::Ceiling(refusal).into()));
            }
        };
        let max_sessions = match max_sessions() {
            Ok(cap) => cap,
            Err(refusal) => {
                return IpeResult::Err(E::from_ipe_error(StartupRefusal::Ceiling(refusal).into()));
            }
        };
        let store = match store::choose_store::<Model, Msg>(
            &store_kind,
            &store_path,
            ttl,
            schema_tag,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                return IpeResult::Err(E::from_ipe_error(StartupRefusal::SessionStore(e).into()));
            }
        };
        let state = WebState {
            store,
            init: Arc::new(init),
            update: Arc::new(update),
            view: Arc::new(view),
            subs: Arc::new(subscriptions),
            // No routing: GET serves the freshly-init'd model unchanged; no params.
            route_entry: Arc::new(|model, _path| route::Entered {
                model,
                cmd: IpeCmd::None,
            }),
            param_resolver: Arc::new(|_path| crate::dict::dict_empty()),
            // No route table: only `/` is a page URL.
            route_matched: Arc::new(RouteLookup::single_page),
            page_url: unrouted_page_url(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions,
            budget: budget::shared(),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(mount),
            #[cfg(feature = "debugger")]
            codec: Arc::new(codec),
        };
        serve_web(state).await
    })
}

/// `Web.embed`'s mount router-builder: same single-page `WebState` as
/// [`web_app`], but instead of binding a listener it returns a closure that —
/// given the mount base-path prefix — builds the fully-layered axum `Router`
/// (via [`build_web_router`]) for `Server.mountApp` to nest under that prefix
/// on the shared server port.
///
/// The mount's parsed base is carried in this app's router state as a
/// [`MountContext::Embedded`], so its session-cookie / CSRF-cookie / asset
/// paths scope to the mount and to no other app in the process. The
/// console/proxy surface is OFF for a mounted sub-app (the parent server owns
/// those concerns), so `use_console_proxy` is `false`.
///
/// `Model`/`Msg`/the four callbacks stay concrete inside the returned closure —
/// only the outer builder is boxed (no `dyn` over the app's handlers).
#[cfg_attr(feature = "debugger", allow(clippy::too_many_arguments))] // the cfg record's fields plus the compiler-chosen codec
#[cfg(feature = "web")]
pub fn web_embed_router<Model, Msg, FInit, FUpdate, FView, FSubs>(
    init: FInit,
    update: FUpdate,
    view: FView,
    subscriptions: FSubs,
    store_kind: String,
    store_path: String,
    schema_tag: [u8; 32],
    // The debugger's export/import codec, chosen by the compiler.
    #[cfg(feature = "debugger")] codec: impl crate::debugger::session_log::SessionCodec<
        Msg,
        Model,
        crate::debugger::Measured,
    > + Send
    + Sync
    + 'static,
) -> crate::tea::MountBuilder
where
    // IpeStringify: forwarded to serve_web → inspect_handler for the live-
    // datum surface. Generated Model types always satisfy this bound.
    Model: RetainedBytes
        + serde::Serialize
        + serde::de::DeserializeOwned
        + Clone
        + PartialEq
        + Send
        + Sync
        + crate::stringify::IpeStringify
        + 'static,
    Msg: RetainedBytes
        + Clone
        + Send
        + Sync
        + std::fmt::Debug
        + crate::stringify::IpeStringify
        + 'static,
    FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
{
    Box::new(move |base: crate::encoding::MountBase| {
        Box::pin(async move {
            // A mount has no task-error channel (it yields a served router, not
            // an `IpeTask`), so an unhonourable store config fails closed as a
            // router that answers every path with the fixed 503 body (the
            // operator detail goes to the runtime log) — never a silent downgrade to a different backend and never a mount
            // that quietly serves real sessions on the wrong store.
            let ttl = match web_ttl() {
                Ok(ttl) => ttl,
                Err(refusal) => return fail_closed_router(&StartupRefusal::Ceiling(refusal)),
            };
            let max_sessions = match max_sessions() {
                Ok(cap) => cap,
                Err(refusal) => return fail_closed_router(&StartupRefusal::Ceiling(refusal)),
            };
            let store =
                match store::choose_store::<Model, Msg>(&store_kind, &store_path, ttl, schema_tag)
                    .await
                {
                    Ok(s) => s,
                    Err(e) => return fail_closed_router(&StartupRefusal::SessionStore(e)),
                };
            let state = WebState {
                store,
                init: Arc::new(init),
                update: Arc::new(update),
                view: Arc::new(view),
                subs: Arc::new(subscriptions),
                route_entry: Arc::new(|model, _path| route::Entered {
                    model,
                    cmd: IpeCmd::None,
                }),
                param_resolver: Arc::new(|_path| crate::dict::dict_empty()),
                route_matched: Arc::new(RouteLookup::single_page),
                page_url: unrouted_page_url(),
                session_count: Arc::new(AtomicUsize::new(0)),
                max_sessions,
                budget: budget::shared(),
                watch_build_status: Arc::new(Mutex::new(None)),
                mount: Arc::new(MountContext::Embedded { base }),
                #[cfg(feature = "debugger")]
                codec: Arc::new(codec),
            };
            // The router is E-free (E only surfaces on the standalone
            // `serve_web` task's result), so `build_web_router` carries no `E`.
            build_web_router::<Model, Msg, FInit, FUpdate, FView, FSubs>(state, false)
                .unwrap_or_else(|cause| fail_closed_router(&cause))
        })
            as std::pin::Pin<
                Box<dyn std::future::Future<Output = crate::server::ServedRouter> + Send>,
            >
    })
}

/// `Web.embed` of a ROUTED app (`Model` has a `page` field): the routed sibling
/// of [`web_embed_router`]. It builds the SAME routed `WebState` as
/// [`web_app_routed`] — a `route_entry` / `param_resolver` / `route_matched`
/// derived from the route table + `set_page` — but, exactly like
/// [`web_embed_router`], returns a [`crate::tea::MountBuilder`] that yields the
/// fully-layered `Router` for `Server.mountApp` to nest under a prefix on the
/// shared server port, instead of binding its own listener.
///
/// `Page` / `FSetPage` are erased into the boxed entry closures, so
/// `build_web_router` / `WebState` keep the original six type params — no `dyn`
/// over the app's handlers (§9).
#[allow(clippy::too_many_arguments)] // mirrors web_app_routed's routed cfg (callbacks + route table + set_page + store)
#[cfg(feature = "web")]
pub fn web_embed_router_routed<
    Model,
    Msg,
    Page,
    FInit,
    FUpdate,
    FView,
    FSubs,
    FSetPage,
    FPageOf,
    FRender,
>(
    init: FInit,
    update: FUpdate,
    view: FView,
    subscriptions: FSubs,
    routes: Vec<route::Route<Page>>,
    not_found: Page,
    set_page: FSetPage,
    page_of: FPageOf,
    render: FRender,
    store_kind: String,
    store_path: String,
    schema_tag: [u8; 32],
    // The debugger's export/import codec, chosen by the compiler.
    #[cfg(feature = "debugger")] codec: impl crate::debugger::session_log::SessionCodec<
        Msg,
        Model,
        crate::debugger::Measured,
    > + Send
    + Sync
    + 'static,
) -> crate::tea::MountBuilder
where
    Model: RetainedBytes
        + serde::Serialize
        + serde::de::DeserializeOwned
        + Clone
        + PartialEq
        + Send
        + Sync
        + crate::stringify::IpeStringify
        + 'static,
    Msg: RetainedBytes
        + Clone
        + Send
        + Sync
        + std::fmt::Debug
        + crate::stringify::IpeStringify
        + 'static,
    Page: Clone + Send + Sync + 'static,
    FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
    FSetPage: Fn(Page, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FPageOf: for<'a> Fn(&'a Model) -> &'a Page + Send + Sync + 'static,
    FRender: Fn(&Page) -> Result<route::RoutePath, route::RenderRefusal> + Send + Sync + 'static,
{
    Box::new(move |base: crate::encoding::MountBase| {
        Box::pin(async move {
            // A malformed route pattern refuses the mount, never a dead route.
            if let Err(refusal) = route::check_route_table(&routes) {
                return fail_closed_router(&StartupRefusal::RouteTable(refusal));
            }
            // Routed resolvers — identical construction to `web_app_routed`; only
            // the terminal `build_web_router` (vs `serve_web`) differs.
            let RoutedResolvers {
                route_entry,
                param_resolver,
                route_matched,
                page_url,
            } = routed_resolvers(routes, not_found, set_page, page_of, render, base.encoded());
            // A mount has no task-error channel, so an unhonourable store config
            // fails closed as a 503-everywhere router (see `web_embed_router`).
            let ttl = match web_ttl() {
                Ok(ttl) => ttl,
                Err(refusal) => return fail_closed_router(&StartupRefusal::Ceiling(refusal)),
            };
            let max_sessions = match max_sessions() {
                Ok(cap) => cap,
                Err(refusal) => return fail_closed_router(&StartupRefusal::Ceiling(refusal)),
            };
            let store =
                match store::choose_store::<Model, Msg>(&store_kind, &store_path, ttl, schema_tag)
                    .await
                {
                    Ok(s) => s,
                    Err(e) => return fail_closed_router(&StartupRefusal::SessionStore(e)),
                };
            let state = WebState {
                store,
                init: Arc::new(init),
                update: Arc::new(update),
                view: Arc::new(view),
                subs: Arc::new(subscriptions),
                route_entry,
                param_resolver,
                route_matched,
                page_url,
                session_count: Arc::new(AtomicUsize::new(0)),
                max_sessions,
                budget: budget::shared(),
                watch_build_status: Arc::new(Mutex::new(None)),
                mount: Arc::new(MountContext::Embedded { base }),
                #[cfg(feature = "debugger")]
                codec: Arc::new(codec),
            };
            build_web_router::<Model, Msg, FInit, FUpdate, FView, FSubs>(state, false)
                .unwrap_or_else(|cause| fail_closed_router(&cause))
        })
            as std::pin::Pin<
                Box<dyn std::future::Future<Output = crate::server::ServedRouter> + Send>,
            >
    })
}

/// `Web.embed`'s mountable handle over one evaluation of the single-page cfg.
///
/// Carries both run modes of the same app: the standalone `serve` task
/// ([`web_app`]) and the [`web_embed_router`] mount builder. Each callback is
/// shared between the two through an `Arc`, so the cfg's values — and every
/// local they capture, `Clone` or not (a function-typed parameter, a `Cmd`) —
/// are built once and never duplicated or cloned.
#[cfg_attr(feature = "debugger", allow(clippy::too_many_arguments))] // the cfg record's fields plus the compiler-chosen codec
#[cfg(feature = "web")]
pub fn web_embed<Model, Msg, FInit, FUpdate, FView, FSubs>(
    init: FInit,
    update: FUpdate,
    view: FView,
    subscriptions: FSubs,
    store_kind: String,
    store_path: String,
    schema_tag: [u8; 32],
    // The debugger's export/import codec, chosen by the compiler.
    #[cfg(feature = "debugger")] codec: impl crate::debugger::session_log::SessionCodec<
        Msg,
        Model,
        crate::debugger::Measured,
    > + Send
    + Sync
    + 'static,
) -> crate::tea::WebApp
where
    Model: RetainedBytes
        + serde::Serialize
        + serde::de::DeserializeOwned
        + Clone
        + PartialEq
        + Send
        + Sync
        + crate::stringify::IpeStringify
        + 'static,
    Msg: RetainedBytes
        + Clone
        + Send
        + Sync
        + std::fmt::Debug
        + crate::stringify::IpeStringify
        + 'static,
    FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
{
    let init = Arc::new(init);
    let update = Arc::new(update);
    let view = Arc::new(view);
    let subscriptions = Arc::new(subscriptions);
    #[cfg(feature = "debugger")]
    let codec = Arc::new(codec);
    let serve = {
        let (init, update, view, subscriptions) = (
            Arc::clone(&init),
            Arc::clone(&update),
            Arc::clone(&view),
            Arc::clone(&subscriptions),
        );
        web_app::<crate::error::IpeError, Model, Msg, _, _, _, _>(
            move |req| (*init)(req),
            move |msg, model| (*update)(msg, model),
            move |model| (*view)(model),
            move |model| (*subscriptions)(model),
            store_kind.clone(),
            store_path.clone(),
            schema_tag,
            #[cfg(feature = "debugger")]
            Arc::clone(&codec),
        )
    };
    let router = web_embed_router::<Model, Msg, _, _, _, _>(
        move |req| (*init)(req),
        move |msg, model| (*update)(msg, model),
        move |model| (*view)(model),
        move |model| (*subscriptions)(model),
        store_kind,
        store_path,
        schema_tag,
        #[cfg(feature = "debugger")]
        codec,
    );
    crate::tea::WebApp(crate::tea::WebAppKind::Mountable { serve, router })
}

/// `Web.embed`'s mountable handle over one evaluation of the routed cfg.
///
/// The routed sibling of [`web_embed`]: [`web_app_routed`] serves standalone,
/// [`web_embed_router_routed`] builds the mount. The callbacks and `set_page`
/// are shared through an `Arc`; the route table and `notFound` page are `Clone`
/// by their bounds, so each half owns a copy.
#[allow(clippy::too_many_arguments)] // mirrors web_app_routed's routed cfg (callbacks + route table + set_page + store)
#[cfg(feature = "web")]
pub fn web_embed_routed<
    Model,
    Msg,
    Page,
    FInit,
    FUpdate,
    FView,
    FSubs,
    FSetPage,
    FPageOf,
    FRender,
>(
    init: FInit,
    update: FUpdate,
    view: FView,
    subscriptions: FSubs,
    routes: Vec<route::Route<Page>>,
    not_found: Page,
    set_page: FSetPage,
    page_of: FPageOf,
    render: FRender,
    store_kind: String,
    store_path: String,
    schema_tag: [u8; 32],
    // The debugger's export/import codec, chosen by the compiler.
    #[cfg(feature = "debugger")] codec: impl crate::debugger::session_log::SessionCodec<
        Msg,
        Model,
        crate::debugger::Measured,
    > + Send
    + Sync
    + 'static,
) -> crate::tea::WebApp
where
    Model: RetainedBytes
        + serde::Serialize
        + serde::de::DeserializeOwned
        + Clone
        + PartialEq
        + Send
        + Sync
        + crate::stringify::IpeStringify
        + 'static,
    Msg: RetainedBytes
        + Clone
        + Send
        + Sync
        + std::fmt::Debug
        + crate::stringify::IpeStringify
        + 'static,
    Page: Clone + Send + Sync + 'static,
    FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
    FSetPage: Fn(Page, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FPageOf: for<'a> Fn(&'a Model) -> &'a Page + Send + Sync + 'static,
    FRender: Fn(&Page) -> Result<route::RoutePath, route::RenderRefusal> + Send + Sync + 'static,
{
    let init = Arc::new(init);
    let update = Arc::new(update);
    let view = Arc::new(view);
    let subscriptions = Arc::new(subscriptions);
    let set_page = Arc::new(set_page);
    let page_of = Arc::new(page_of);
    let render = Arc::new(render);
    #[cfg(feature = "debugger")]
    let codec = Arc::new(codec);
    let serve = {
        let (init, update, view, subscriptions, set_page, page_of, render) = (
            Arc::clone(&init),
            Arc::clone(&update),
            Arc::clone(&view),
            Arc::clone(&subscriptions),
            Arc::clone(&set_page),
            Arc::clone(&page_of),
            Arc::clone(&render),
        );
        web_app_routed::<crate::error::IpeError, Model, Msg, Page, _, _, _, _, _, _, _>(
            move |req| (*init)(req),
            move |msg, model| (*update)(msg, model),
            move |model| (*view)(model),
            move |model| (*subscriptions)(model),
            routes.clone(),
            not_found.clone(),
            move |page, model| (*set_page)(page, model),
            route::page_of(move |model: &Model| (*page_of)(model)),
            move |page: &Page| (*render)(page),
            store_kind.clone(),
            store_path.clone(),
            schema_tag,
            #[cfg(feature = "debugger")]
            Arc::clone(&codec),
        )
    };
    let router = web_embed_router_routed::<Model, Msg, Page, _, _, _, _, _, _, _>(
        move |req| (*init)(req),
        move |msg, model| (*update)(msg, model),
        move |model| (*view)(model),
        move |model| (*subscriptions)(model),
        routes,
        not_found,
        move |page, model| (*set_page)(page, model),
        route::page_of(move |model: &Model| (*page_of)(model)),
        move |page: &Page| (*render)(page),
        store_kind,
        store_path,
        schema_tag,
        #[cfg(feature = "debugger")]
        codec,
    );
    crate::tea::WebApp(crate::tea::WebAppKind::Mountable { serve, router })
}

/// Why a live web app refused to start as declared.
///
/// Its render is the operator detail: escaped once for the runtime log (a
/// mount) or raw in the `IpeError` a standalone app returns, never in a
/// response body.
#[cfg(feature = "web")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartupRefusal {
    /// The route table holds a malformed pattern.
    RouteTable(route::RoutePatternRefusal),
    /// The session store config cannot be honoured.
    SessionStore(store::StoreConfigError),
    /// The base path (`IPE_WEB_BASE_PATH`) is outside the mount-base grammar.
    MountBase {
        base: crate::system::RefusedText,
        refusal: crate::encoding::MountBaseRefusal,
    },
    /// An environment ceiling the app applies is present but malformed.
    Ceiling(crate::system::EnvCeilingRefusal),
    /// `IPE_WEB_FRAME_ANCESTORS` has no `frame-ancestors` representation.
    FrameAncestors(crate::telemetry::FrameAncestorsRefusal),
    /// `IPE_HTTP_BIND` is present but not an IP address.
    Bind(crate::system::EnvValueRefusal),
    /// The auth configuration asks for a session gate the app cannot enforce.
    Auth(crate::app_config::AuthStartupRefusal),
    /// `DATABASE_URL` or the `Db.url` setting is set but refused.
    #[cfg(feature = "db-operator")]
    Database(crate::db::OperatorUrlRefusal),
}

#[cfg(feature = "web")]
impl crate::system::ScrubbedDisplay for StartupRefusal {
    fn render(&self, out: &mut crate::system::Render) -> std::fmt::Result {
        use std::fmt::Write as _;
        match self {
            Self::RouteTable(refusal) => refusal.render(out),
            Self::SessionStore(e) => {
                out.write_str("session store misconfigured: ")?;
                e.render(out)
            }
            Self::MountBase { base, refusal } => {
                out.write_str("web base path ")?;
                base.render(out)?;
                write!(out, " is not a mount base: {refusal}")
            }
            Self::Ceiling(refusal) => refusal.render(out),
            Self::FrameAncestors(refusal) => write!(out, "{refusal}"),
            Self::Bind(refusal) => refusal.render(out),
            Self::Auth(refusal) => refusal.render(out),
            #[cfg(feature = "db-operator")]
            Self::Database(refusal) => write!(out, "{refusal}"),
        }
    }
}

/// Every startup refusal is a fault in the app's or the operator's
/// configuration: typed `InvalidInput`, never the `Unexpected` catch-all.
#[cfg(feature = "web")]
impl From<StartupRefusal> for crate::error::IpeError {
    fn from(cause: StartupRefusal) -> Self {
        Self::invalid_input(crate::system::refusal_text(&cause))
    }
}

/// The operator log message of a fail-closed mount: the refusal rendered with
/// each text it quotes escaped exactly once.
#[cfg(feature = "web")]
fn fail_closed_log_message(cause: &StartupRefusal) -> crate::system::ScrubbedLine {
    crate::system::ScrubbedLine::of_refusal(cause).after("mounted web app disabled: ")
}

/// The fixed public body of a fail-closed mount's 503. One constant for every
/// [`StartupRefusal`], so a response never carries the operator detail.
#[cfg(feature = "web")]
pub(crate) const FAIL_CLOSED_BODY: &str =
    "Service Unavailable: this app could not start. The server log names the fault.";

/// Parse a raw base into the [`crate::encoding::MountBase`] every page,
/// widget and cookie of an app is scoped to. `""` and `"/"` are the root.
///
/// # Errors
///
/// [`StartupRefusal::MountBase`] for a base outside the mount-base grammar.
#[cfg(feature = "web")]
fn parse_mount_base(base: &str) -> Result<crate::encoding::MountBase, StartupRefusal> {
    crate::encoding::MountBase::parse(base).map_err(|refusal| StartupRefusal::MountBase {
        base: crate::system::RefusedText::new(base),
        refusal,
    })
}

/// The `/static` file service of a `Web` app over `dir`: one `/static`
/// mount, so the listener's parse and the URI are re-based below the prefix
/// as every `Server` mount re-bases them. Every response it serves, a file
/// or a miss, carries the mount's label, `/static/*`.
///
/// # Errors
///
/// `StartupRefusal::MountBase` if `/static` were outside the mount-base
/// grammar.
#[cfg(feature = "web")]
fn web_static_mount(
    dir: std::path::PathBuf,
) -> Result<crate::server::ServedRouter, StartupRefusal> {
    use crate::server::ServedRouter;
    let base = parse_mount_base(WEB_STATIC_PREFIX)?;
    let label = crate::encoding::RouteLabel::mount(&base);
    Ok(ServedRouter::nothing()
        .below_mounts(vec![(base, ServedRouter::static_files(dir))])
        .labeled(label))
}

/// The prefix a `Web` app's `[web] static` directory is served below.
#[cfg(feature = "web")]
const WEB_STATIC_PREFIX: &str = "/static";

/// A router that answers EVERY path with `503 Service Unavailable` and the
/// fixed [`FAIL_CLOSED_BODY`]. Used when a mounted `Web.embed` cannot start as
/// declared (fail-closed): the mount stays reachable enough to report that it
/// is down, but never serves a real session on a silently-degraded store or a
/// silently-dead route. The cause is logged once here, server-side only.
#[cfg(feature = "web")]
fn fail_closed_router(cause: &StartupRefusal) -> crate::server::ServedRouter {
    crate::system::emit_runtime_log_scrubbed("live", &fail_closed_log_message(cause));
    crate::server::ServedRouter::answering_everywhere(|| async {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            FAIL_CLOSED_BODY,
        )
    })
}

/// `Ipe.Web.tea { …, routes, notFound }` with URL routing — serve via axum.
///
/// Identical to `web_app` except a `route_entry` is built from the route
/// table + `set_page`: each URL entry matches the path to a `Page` value
/// (param strings applied via the route closures) and enters it through
/// `set_page`, which yields the model and the page's entry Cmd. `Page`/`FSetPage`
/// are erased into the boxed entry, so `serve_web`/`WebState` keep the
/// original 6 type params.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "web")]
pub fn web_app_routed<
    E,
    Model,
    Msg,
    Page,
    FInit,
    FUpdate,
    FView,
    FSubs,
    FSetPage,
    FPageOf,
    FRender,
>(
    init: FInit,
    update: FUpdate,
    view: FView,
    subscriptions: FSubs,
    routes: Vec<route::Route<Page>>,
    not_found: Page,
    set_page: FSetPage,
    page_of: FPageOf,
    render: FRender,
    store_kind: String,
    store_path: String,
    schema_tag: [u8; 32],
    // The debugger's export/import codec, chosen by the compiler.
    #[cfg(feature = "debugger")] codec: impl crate::debugger::session_log::SessionCodec<
        Msg,
        Model,
        crate::debugger::Measured,
    > + Send
    + Sync
    + 'static,
) -> IpeTask<E, ()>
where
    E: crate::FromIpeError + Send + 'static,
    // IpeStringify: forwarded to serve_web → inspect_handler for the live-
    // datum surface. Generated Model types always satisfy this bound.
    Model: RetainedBytes
        + serde::Serialize
        + serde::de::DeserializeOwned
        + Clone
        + PartialEq
        + Send
        + Sync
        + crate::stringify::IpeStringify
        + 'static,
    // Debug: forwarded through serve_web → drive_session for the
    // ipe_web_msg_seconds{name} label. Generated Msg enums always derive Debug.
    // IpeStringify: forwarded through serve_web → page for debugger overlay
    // labels via `ipe_show`. Generated Msg enums always satisfy this bound.
    // No serde bound: a `Msg` may carry a `Secret`, which has no encoding; the
    // debugger's export/import reads it only through the compiler-chosen codec.
    Msg: RetainedBytes
        + Clone
        + Send
        + Sync
        + std::fmt::Debug
        + crate::stringify::IpeStringify
        + 'static,
    Page: Clone + Send + Sync + 'static,
    FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
    FSetPage: Fn(Page, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FPageOf: for<'a> Fn(&'a Model) -> &'a Page + Send + Sync + 'static,
    FRender: Fn(&Page) -> Result<route::RoutePath, route::RenderRefusal> + Send + Sync + 'static,
{
    Box::pin(async move {
        // A malformed route pattern refuses to start, never a dead route.
        if let Err(refusal) = route::check_route_table(&routes) {
            return IpeResult::Err(E::from_ipe_error(
                StartupRefusal::RouteTable(refusal).into(),
            ));
        }
        // Fail-closed on an unhonourable store config (see `web_app`).
        // The app's base is read from the environment once, here; a value
        // outside the mount-base grammar refuses the start.
        let mount = match MountContext::from_env() {
            Ok(mount) => mount,
            Err(refusal) => return IpeResult::Err(E::from_ipe_error(refusal.into())),
        };
        let RoutedResolvers {
            route_entry,
            param_resolver,
            route_matched,
            page_url,
        } = routed_resolvers(
            routes,
            not_found,
            set_page,
            page_of,
            render,
            mount.base().encoded(),
        );
        let ttl = match web_ttl() {
            Ok(ttl) => ttl,
            Err(refusal) => {
                return IpeResult::Err(E::from_ipe_error(StartupRefusal::Ceiling(refusal).into()));
            }
        };
        let max_sessions = match max_sessions() {
            Ok(cap) => cap,
            Err(refusal) => {
                return IpeResult::Err(E::from_ipe_error(StartupRefusal::Ceiling(refusal).into()));
            }
        };
        let store = match store::choose_store::<Model, Msg>(
            &store_kind,
            &store_path,
            ttl,
            schema_tag,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                return IpeResult::Err(E::from_ipe_error(StartupRefusal::SessionStore(e).into()));
            }
        };
        let state = WebState {
            store,
            init: Arc::new(init),
            update: Arc::new(update),
            view: Arc::new(view),
            subs: Arc::new(subscriptions),
            route_entry,
            param_resolver,
            route_matched,
            page_url,
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions,
            budget: budget::shared(),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(mount),
            #[cfg(feature = "debugger")]
            codec: Arc::new(codec),
        };
        serve_web(state).await
    })
}

///go `isBrowserNoisePath`): a path a browser or crawler
/// requests automatically (favicon, service-worker probe, source-map fetch,
/// `.well-known` discovery, static asset by extension). When unrouted, these
/// must never touch session state: they'd otherwise race the real `GET /`
/// for session creation (double `init`) or — worse — re-route a LIVE
/// session's model and rebuild its handler index from the `notFound` view,
/// orphaning every handler on the page the browser is actually showing (all
/// subsequent events, form submits included, would silently resolve to
/// nothing).
#[cfg(feature = "web")]
fn is_browser_noise_path(p: &str) -> bool {
    if matches!(
        p,
        "/favicon.ico"
            | "/robots.txt"
            | "/sitemap.xml"
            | "/apple-touch-icon.png"
            | "/apple-touch-icon-precomposed.png"
            | "/service-worker.js"
            | "/sw.js"
            | "/manifest.json"
    ) || p.starts_with("/.well-known/")
    {
        return true;
    }
    // Requests for assets by well-known extension are browser noise — real
    // page routes never end in these suffixes.
    [
        ".ico",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".css",
        ".js",
        ".map",
        ".woff",
        ".woff2",
        ".ttf",
        ".webmanifest",
    ]
    .iter()
    .any(|ext| p.ends_with(ext))
}

/// The directory `IPE_WEB_STATIC_DIR` names for `/static`, read once before
/// the program's first line, so a directory the program writes later is never
/// served. `None` when unset or empty.
#[cfg(feature = "web")]
fn launched_static_dir() -> Option<&'static str> {
    static DIR: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        crate::env_registry::web_tuning::WEB_STATIC_DIR
            .raw()
            .ok()
            .filter(|d| !d.is_empty())
    })
    .as_deref()
}

/// Serve an unrouted browser-noise file from the static dir's root when it
/// exists there.
///
/// Browsers probe `/favicon.ico` (and friends) at the origin root, never under
/// `/static/`, so without this shortcut an author with a configured static dir
/// has no way to suppress the 404. `None` means the caller answers 404: no
/// static dir, a request path [`noise_candidate`] refuses, or an entry that is
/// absent, a directory or unreadable.
#[cfg(feature = "web")]
async fn serve_noise_from_static_root(path: &str) -> Option<axum::response::Response> {
    use axum::response::IntoResponse;
    let dir = launched_static_dir()?;
    let (candidate, mime) = noise_candidate(dir, path, crate::path_core::HOST)?;
    let bytes = tokio::fs::read(&candidate).await.ok()?;
    Some(crate::server::with_security_headers(
        (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, mime)],
            bytes,
        )
            .into_response(),
        crate::server::response_security_headers(),
    ))
}

/// The file beneath `dir` a browser-noise request path names under `regime`,
/// with its content type, or `None` when the path may not reach the
/// filesystem.
///
/// The request path is parsed by the one static-request parse
/// ([`crate::server::static_request`]): decoded once by the strict core, every
/// segment a plain name under the regime. The candidate is the checked join
/// ([`crate::path::join_rel`]), never a raw `Path::join`.
#[cfg(feature = "web")]
fn noise_candidate(
    dir: &str,
    uri_path: &str,
    regime: crate::path_core::Regime,
) -> Option<(std::path::PathBuf, &'static str)> {
    let crate::server::StaticRequest::File(rel) =
        crate::server::static_request(uri_path, std::path::Path::new(dir), regime).ok()?
    else {
        return None;
    };
    let candidate = std::path::PathBuf::from(crate::path::join_rel(dir, &rel).ok()?);
    let mime = static_noise_mime(rel.last().rsplit('.').next().unwrap_or(""));
    Some((candidate, mime))
}

/// Content type for a browser-noise file served from the static root: the
/// one bundle media-type table ([`crate::bundle_route::MediaType`]), so a file
/// the static root answers and the same file in a client bundle carry one type.
/// Anything unknown falls back to octet-stream rather than guessing.
#[cfg(feature = "web")]
fn static_noise_mime(ext: &str) -> &'static str {
    crate::bundle_route::MediaType::of_extension(ext).header_value()
}

/// Where an SSE reconnect's `?path=` lands in this app's route table.
///
/// The client sends its raw `location.pathname`, which includes any
/// reverse-proxy or mount prefix. The path is parsed once into a
/// [`route::DecodedPath`] (each segment decoded once by the strict core): a
/// malformed one is the fixed `BadRequest`, answered before any session is
/// touched. A value that is not a bare path (no leading `/`, or carrying a `?`
/// or `#`) names nothing to reconcile (`Ok(None)`).
///
/// `base` is the decoded form of the app's `MountBase`, parsed once when its
/// state is built (the root when unset, which strips nothing). It is stripped on a
/// whole-segment boundary ([`route::DecodedPath::strip_base`]): base `/app`
/// strips `/app/x` to `/x` and `/app` to `/`, and never touches `/apple`. A
/// path not under the base names nothing this app displays (`Ok(None)`).
///
/// # Errors
///
/// `RequestRejection::BadRequest` for a `path` that is not a well-formed
/// RFC 3986 path.
#[cfg(feature = "web")]
fn client_route_path(
    raw: &str,
    base: &route::DecodedPath,
) -> Result<Option<route::DecodedPath>, crate::server::RequestRejection> {
    match route::app_path(raw, base) {
        Ok(path) => Ok(Some(path)),
        Err(route::PathMiss::Malformed(_)) => Err(crate::server::RequestRejection::BadRequest),
        Err(
            route::PathMiss::Unreadable
            | route::PathMiss::NotBarePath
            | route::PathMiss::OutsideBase,
        ) => Ok(None),
    }
}

#[cfg(feature = "web")]
mod handlers {
    use super::*;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};

    // ── GET page (root + any path) ────────────────────────────────────
    /// Serve a page, every response varying on the headers a mint is judged by.
    pub(super) async fn page<Model, Msg, FInit, FUpdate, FView, FSubs>(
        state: State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        method: axum::http::Method,
        uri: axum::http::Uri,
        strict: Option<axum::Extension<crate::server::StrictUrl>>,
        admitted: Option<axum::Extension<crate::inbound_authority::AdmittedAuthority>>,
        headers: axum::http::HeaderMap,
    ) -> Response
    where
        Model: RetainedBytes + Clone + PartialEq + Send + 'static,
        Msg: RetainedBytes
            + Clone
            + Send
            + std::fmt::Debug
            + crate::stringify::IpeStringify
            + 'static,
        FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
        FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
        FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
        FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
    {
        let admitted = served_page_authority(
            admitted
                .as_deref()
                .map(crate::inbound_authority::AdmittedAuthority::authority),
            crate::env_registry::security::security_posture().csrf_origin_check,
        )
        .cloned();
        // The page reads the listener's one URL parse; a request reaching it
        // without that parse is refused, never parsed afresh. Every route
        // resolver reads this path. Each response after the lookup carries
        // the label of the route that served it, the one name request
        // telemetry gives it.
        let mut resp = match crate::server::strict_url(strict.as_deref()) {
            Ok(strict) => {
                let lookup = (state.route_matched)(strict.path());
                let label = lookup.label();
                let mut resp =
                    serve_page(state, method, uri, strict, lookup, admitted, headers).await;
                resp.extensions_mut().insert(label);
                resp
            }
            Err(rejection) => rejection.status_and_reason().into_response(),
        };
        mint_proof::vary_on_mint_inputs(resp.headers_mut());
        resp
    }

    /// Serve the page `lookup` resolved `strict`'s path to, whose frame
    /// verdicts read `page_host`, the authority the host admission judged
    /// under the security posture.
    async fn serve_page<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        method: axum::http::Method,
        uri: axum::http::Uri,
        strict: &crate::server::StrictUrl,
        lookup: RouteLookup,
        page_host: Option<crate::inbound_authority::Authority>,
        headers: axum::http::HeaderMap,
    ) -> Response
    where
        Model: RetainedBytes + Clone + PartialEq + Send + 'static,
        // Debug: the GET handler creates a session and spawns drive_session,
        // which needs the bound for the ipe_web_msg_seconds{name} label.
        // IpeStringify: the debugger overlay renders message labels via
        // `ipe_show` so `Secret`-bearing fields are structurally redacted.
        // Generated Msg types always satisfy both bounds.
        Msg: RetainedBytes
            + Clone
            + Send
            + std::fmt::Debug
            + crate::stringify::IpeStringify
            + 'static,
        FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
        FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
        FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
        FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
    {
        let path = strict.path();
        let mount = Arc::clone(&st.mount);
        // A routed page reached by a path other than the one it renders to (a
        // trailing `/`, an escape its route decodes, `007` for an `Int` `7`) is
        // redirected there before any session work, so a session only ever
        // enters canonical paths.
        if let RouteLookup::Page { canonical, .. } = &lookup
            && (method == axum::http::Method::GET || method == axum::http::Method::HEAD)
        {
            let base = mount.base().encoded();
            match route::canonical_redirect(
                &base,
                strict.spelling(),
                uri.path(),
                uri.query(),
                canonical,
            ) {
                route::Redirect::Serve => {}
                route::Redirect::To(target) => {
                    return (
                        StatusCode::PERMANENT_REDIRECT,
                        [(axum::http::header::LOCATION, target.location().clone())],
                    )
                        .into_response();
                }
                route::Redirect::BadQuery => {
                    return (StatusCode::BAD_REQUEST, "400 malformed query").into_response();
                }
            }
        }
        // Cookie-based session lifecycle:
        //   * Web hit  → reuse the in-process session; its driver enters this
        //                 GET's path and runs the entry Cmd (no new driver).
        //   * Restored  → a persisted model (post-restart / different replica);
        //                 hydrate a fresh driver seeded with it (no init).
        //   * Rebuilt   → a persisted model spliced onto a fresh `init` across an
        //                 additive Model change; init's Cmd runs, then the entry's.
        //   * miss      → init a new session.
        let cookie_sid = sid_from_cookie(&headers, mount.base());
        // CSRF double-submit token: reuse the browser's existing well-formed
        // per-app CSRF cookie (so a reload keeps the same token), else mint a
        // fresh one. `page_response` sets the cookie + injects the value into
        // the page JS; the client echoes it back in the `X-Ipê-Csrf` header.
        let csrf_tok = match page_csrf_token(&headers, mount.base(), csrf::mint_token) {
            Ok(token) => token,
            Err(refusal) => return *refusal,
        };

        //
        // serve from the static root) BEFORE any session work — they must
        // never run `init` (double-init race against the real `GET /`) and
        // never touch an existing session (see the routed guards below).
        let routed = lookup.is_routed();
        if !routed && is_browser_noise_path(uri.path()) {
            if let Some(resp) = serve_noise_from_static_root(uri.path()).await {
                return resp;
            }
            return crate::server::with_security_headers(
                (StatusCode::NOT_FOUND, "404 page not found").into_response(),
                crate::server::response_security_headers(),
            );
        }

        // A returning session whose persisted checkpoint predates a purely
        // ADDITIVE Model change is reconstructed rather than dropped: the store
        // splices the persisted fields onto a live `init` value and keeps the
        // session (old state preserved, each new field filled from `init`) iff
        // the change is a proven additive superset. `make_init` sources that
        // value from THIS incoming GET request — the exact same `init(req)` the
        // clean-reinit miss path runs — so a reconstructed session's new fields
        // hold precisely what a fresh visit would have produced, with no
        // synthetic request and no surprising default. It runs under the
        // cookie's sid (the sid a rebuilt session keeps) and returns init's
        // whole `(Model, Cmd)` pair: the store hands the Cmd back beside the
        // rebuilt model, and `enter_session` runs it. It is invoked LAZILY:
        // only on a schema-mismatched cold row, never on a live hit or a
        // matched-schema restore. Any non-additive change (removed / retyped
        // field), corrupt / oversized body, or pre-`v2` row falls back to the
        // clean re-init the store's flat miss always produced.
        // `IPE_WEB_RESET_STATE=1` (set by `ipe dev watch --reset-state` in the child
        // env) bypasses the checkpoint lookup entirely: every returning session
        // is treated as a miss and falls through to a fresh `init`. The flag is
        // evaluated once per request (cheap env read, cached by the OS) and is
        // fail-closed — any value other than a recognised truthy string leaves
        // the additive algorithm in place.
        // A cookie that is not a well-formed sid is a miss: it reaches neither
        // the claim table nor the store. A well-formed one is claimed first,
        // so at most one request per sid turns a persisted checkpoint into a
        // live driver; a request behind the claim waits for the holder to
        // publish the session and then joins it live. A refused claim is the
        // 503 a busy session or a full process already answers with.
        // The request's Fetch Metadata is parsed once, before any session
        // work: a cookie's key reaches the store only through a rejoin proof,
        // and a fresh sid only through a mint proof, both judged from it. A
        // refused rejoin answers 403 before any lookup, claim, `init` or
        // credential re-proof.
        let arrival = mint_proof::Arrival::judge(&headers, mint_proof::Embedding::configured());
        let cookie_key = match cookie_sid.as_deref().and_then(store::SessionKey::parse) {
            Some(key) if !reset_state_from_env() => match arrival.rejoin(key) {
                Ok(proof) => Some(proof),
                Err(why) => return mint_proof::refused_rejoin(why),
            },
            Some(_) | None => None,
        };
        // Subscribed before any credential this request admits (in `init`,
        // the route entry or the first view), so a revocation landing between
        // that admission and the driver's start still wakes the driver.
        let revocation = RevocationWatch::subscribe();
        // The scope a claimed rejoin's lazy `init` ran in: the credentials it
        // admitted stay bound to the session the claim publishes. A restored or
        // rebuilt row always has one once proved; absent, the entry is refused
        // rather than entered with its bindings dropped.
        let mut claim_scope = None;
        // A claimed rejoin's driver slot and fixed bytes, taken before its row
        // is decoded or rebuilt; a rejoin that falls to a miss mints under it.
        let mut admission: Option<Admission> = None;
        let hit = match cookie_key {
            Some(proof) => 'rejoin: {
                let key = proof.into_key();
                // A live session never contends for the claim table: the
                // claim serialises only the cold-to-live transition.
                if let Some(handle) = st.store.get(key.as_str()).await {
                    break 'rejoin Some((key.as_str().to_owned(), store::Rejoin::Live(handle)));
                }
                // Once claimed, `get_reconstructing` checks live again first:
                // the previous holder's publish may have landed while this waited.
                let claim = match st.store.claim(key).await {
                    Ok(claim) => claim,
                    Err(store::ClaimRefusal::InFlight | store::ClaimRefusal::Crowded) => {
                        return entry_unavailable();
                    }
                    Err(store::ClaimRefusal::Saturated) => return at_capacity(),
                };
                admission = match admit(
                    st.store.as_ref(),
                    &st.session_count,
                    st.max_sessions,
                    &st.budget,
                )
                .await
                {
                    Ok(admitted) => Some(admitted),
                    Err(refused) => return refused.response(),
                };
                let sid = claim.key().as_str().to_owned();
                let scope = pubsub::SessionScope::new(sid.clone());
                let make_init = || {
                    pubsub::with_session(&scope, || {
                        let params = (st.param_resolver)(path);
                        let req = req::web_req(&method, &uri, &headers, strict.headers(), params);
                        (st.init)(req)
                    })
                };
                let rejoin = st.store.get_reconstructing(claim, &make_init).await;
                claim_scope = Some(scope);
                Some((sid, rejoin))
            }
            None => None,
        };
        // A live session joins only while its credentials re-prove; one whose
        // credentials no longer stand is closed here and this GET takes the
        // miss path, minting a fresh sid.
        let hit = match hit {
            Some((sid, store::Rejoin::Live(handle))) => {
                Some(match admit_live(&st.store, &sid, handle).await {
                    Some(live) => (live.sid, store::Rejoin::Live(live.handle)),
                    None => (sid, store::Rejoin::Miss),
                })
            }
            other => other,
        };
        // A cold row restores only once its persisted credentials re-prove
        // under the armed gate, together with any `init` bound while
        // rebuilding it; a refused row is deleted and this GET takes the miss
        // path, minting a fresh sid.
        let hit = match hit {
            Some((
                sid,
                rejoin @ (store::Rejoin::Restored { .. } | store::Rejoin::Rebuilt { .. }),
            )) => {
                let scope =
                    claim_scope.get_or_insert_with(|| pubsub::SessionScope::new(sid.clone()));
                let rejoin = prove_rejoin(&st.store, &sid, rejoin, scope).await;
                Some((sid, rejoin))
            }
            other => other,
        };

        //
        // session (live or persisted) 404s WITHOUT touching it. Re-routing
        // here would write the `notFound` page into the model and rebuild
        // the handler index from that view, orphaning every handler on the
        // page the browser is still showing — the next event POST (form
        // submit, click, input) would silently resolve to nothing.
        let known = match &hit {
            Some((
                _,
                store::Rejoin::Live(_)
                | store::Rejoin::Restored { .. }
                | store::Rejoin::Rebuilt { .. },
            )) => true,
            Some((_, store::Rejoin::Miss)) | None => false,
        };
        if !routed && known {
            return (StatusCode::NOT_FOUND, "404 page not found").into_response();
        }

        let (owner, scope, admitted, model, cmd0) = match hit {
            Some((sid, store::Rejoin::Live(handle))) => {
                // The live driver already holds this session's slot and bytes.
                drop(admission.take());
                // A rejoin keeps the session's marks, narrowed to the
                // authority it was admitted under before anything renders.
                handle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .rendered
                    .narrow_page(page_host.as_ref());
                // sid is carried from the cookie lookup; the "hit but no sid"
                // state is unrepresentable. The live driver enters the path,
                // serialised with its `update`s, commits, touches the store and
                // runs the entry Cmd; this request waits for the body, bounded
                // by the queue cap and the reply timeout.
                let enter_tx = handle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .enter_tx
                    .clone();
                let Some(reply_rx) = queue_entry(&enter_tx, path.clone(), EnterMode::Load) else {
                    return entry_unavailable();
                };
                let Some(EnterReply { page }) = await_entry(reply_rx).await else {
                    return entry_unavailable();
                };
                #[cfg(feature = "debugger")]
                {
                    let labels: Vec<String> = handle
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .history
                        .labels();
                    let overlay = crate::debugger::server::overlay_html(
                        &labels,
                        labels.len(),
                        mount.base().prefix(),
                    );
                    return page_response_with_overlay(
                        &sid,
                        mount.base(),
                        &page,
                        &overlay,
                        &csrf_tok,
                        &headers,
                    );
                }
                #[cfg(not(feature = "debugger"))]
                return page_response(&sid, mount.base(), &page, &csrf_tok, &headers);
            }
            Some((_, store::Rejoin::Restored { claim, model, .. })) => {
                // A returning session drives under the admission its claim
                // took, so its slot and bytes are given back on every exit,
                // a cancelled request included.
                let (Some(scope), Some(admitted)) = (claim_scope.take(), admission.take()) else {
                    return entry_unavailable();
                };
                let (m, c) = enter_session(&st.route_entry, &scope, model, IpeCmd::None, path);
                (SessionOwner::Rejoined(claim), scope, admitted, m, c)
            }
            Some((
                _,
                store::Rejoin::Rebuilt {
                    claim,
                    model,
                    init_cmd,
                    ..
                },
            )) => {
                // Returning user, same admission as `Restored`; the rebuilt
                // model's `init` Cmd runs first, exactly as on a new session.
                let (Some(scope), Some(admitted)) = (claim_scope.take(), admission.take()) else {
                    return entry_unavailable();
                };
                let (m, c) = enter_session(&st.route_entry, &scope, model, init_cmd, path);
                (SessionOwner::Rejoined(claim), scope, admitted, m, c)
            }
            Some((_, store::Rejoin::Miss)) | None => {
                // Only a first-party arrival mints: a cross-site subresource or
                // frame request is refused before any slot, `init` or cookie.
                let proof = match arrival.mint() {
                    Ok(proof) => proof,
                    Err(why) => return mint_proof::refused(why),
                };
                // A rejoin that fell to a miss mints under its admission;
                // otherwise the slot and the fixed bytes are taken now, before
                // `init` builds a model. Over the cap or the byte budget the
                // GET answers 503 and nothing is built.
                let admitted = match admission.take() {
                    Some(admitted) => admitted,
                    None => match admit(
                        st.store.as_ref(),
                        &st.session_count,
                        st.max_sessions,
                        &st.budget,
                    )
                    .await
                    {
                        Ok(admitted) => admitted,
                        Err(refused) => return refused.response(),
                    },
                };
                // Build the request context (params from routing — empty when
                // unrouted) and init a fresh model. The param_resolver is
                // model-independent, breaking the init↔routing cycle.
                let params = (st.param_resolver)(path);
                let req = req::web_req(&method, &uri, &headers, strict.headers(), params);
                // Session fixation guard: a store MISS means this sid is NOT a
                // known session, so NEVER adopt the client-supplied cookie value
                // — always mint a fresh sid. (A HIT path keeps cookie_sid.)
                // Minted first so `init` and the entry run under it; with no
                // entropy for it the page is refused.
                let Ok(sid) = minted_sid(proof) else {
                    return entry_unavailable();
                };
                let scope = pubsub::SessionScope::new(sid);
                let (m, init_cmd) = pubsub::with_session(&scope, || (st.init)(req));
                let (m, c) = enter_session(&st.route_entry, &scope, m, init_cmd, path);
                (
                    SessionOwner::Minted(scope.sid().to_owned()),
                    scope,
                    admitted,
                    m,
                    c,
                )
            }
        };
        let sid = owner.sid().to_owned();

        let mut tree = pubsub::with_session(&scope, || (st.view)(model.clone()));
        assign_ipe_ids(&mut tree, "r");
        style_inject::apply_style_injections(&mut tree);
        // A session without fresh keys is refused, never given fixed ones.
        let Ok(keys) = SessionKeys::mint() else {
            return entry_unavailable();
        };
        let page_authority = page_host.map_or(
            crate::frames::PageAuthority::Unknown,
            crate::frames::PageAuthority::Known,
        );
        let rendered = Rendered::first(
            keys.under(mount.base().encoded())
                .serving(page_authority)
                .escaping(served_popups()),
            tree,
            (st.page_url)(&model),
        );
        log_unrenderable(rendered.route());
        let page = PageRender::current(&rendered);

        // Bounded per-session Msg queue: a fast client cannot grow it without
        // bound (per-session memory DoS). On overflow events are dropped with a
        // warn (see event_handler). The cap is far above any legitimate burst of
        // user-driven events, and at least the session's Cmd ceiling.
        let (msg_tx, msg_rx) = mpsc::channel::<Msg>(MSG_QUEUE_CAP);
        let cmds = Arc::new(budget::SessionCmds::new());
        // The session's Cmd tasks deliver a trip or a panic to this one owner,
        // which the driver holds; a fresh budget's sink has no other.
        let Ok(cmd_ends) = cmds.ends().owner() else {
            return entry_unavailable();
        };
        let publication_ends = cmds.ends();
        let (event_tx, event_rx) = mpsc::channel::<QueuedEvent<Msg>>(EVENT_QUEUE_CAP);
        let (enter_tx, enter_rx) = mpsc::channel::<EnterRequest>(ENTER_QUEUE_CAP.get());
        #[cfg(feature = "debugger")]
        let history_init = crate::debugger::RecordBuffer::measured(
            model.clone(),
            crate::debugger::DEFAULT_HISTORY_CAP,
        );
        let Admission { slot, charge } = admitted;
        let mut resident = SessionEntry {
            model,
            rendered,
            tabs: TabSeqs::default(),
            seq: 0,
            sse_tx: None,
            msg_tx: msg_tx.clone(),
            event_tx,
            entered_path: Some(path.clone()),
            enter_tx,
            #[cfg(feature = "debugger")]
            history: history_init,
            #[cfg(feature = "debugger")]
            debug_cursor: None,
            liveness: SessionLiveness::new(scope.clone()),
            charge,
            cmds: Arc::clone(&cmds),
            port_life: None,
        };
        // The first model is charged before the store, the driver or the
        // cookie learn of the session: a refused one runs no Cmd.
        let bytes = resident.resident_bytes();
        if let Err(why) = charge_up(st.store.as_ref(), &mut resident.charge, bytes).await {
            return refused_charge(why);
        }
        let entry = Arc::new(Mutex::new(resident));

        // Publishing the session is one task the request cannot cancel: the
        // store write, the driver spawn and the seed Cmd all run, and only
        // then is the claim released, so the next request for the sid finds
        // the live session. The driver holds a WEAK entry ref (the store +
        // any SSE connection are the strong holders) so it is mortal: it
        // exits once the session is evicted and unconnected, releasing
        // `slot`, which decrements `session_count`.
        let store = st.store.clone();
        let update = st.update.clone();
        let view = st.view.clone();
        let subs = st.subs.clone();
        let route_entry = st.route_entry.clone();
        let page_url = st.page_url.clone();
        // The session's first turn: from before the store holds it until its
        // seed Cmd holds its own unit.
        let birth = cmds.begin_turn();
        // The publication is one unit of shutdown work, taken here and held
        // across the store write, the driver spawn and the seed Cmd: the close
        // waits for it, and one admitted after the close publishes nothing.
        let drain = crate::server::shutdown::drain();
        let Ok(work) = drain.work() else {
            return entry_unavailable();
        };
        let commit = crate::threads::spawn_task(
            "session publication",
            crate::threads::TaskScope::RuntimeOwned(
                "a session's publication outlives the request that opened it",
            ),
            under_work(work, async move {
                let sid = owner.sid();
                let installed = store.set(sid, entry.clone()).await;
                match installed {
                    store::Installed::Held => {}
                    // A fresh handle never diverges; were it to, the session is
                    // held live and published like a held one.
                    store::Installed::Diverged(_) => StoreWriteFailure::SetDiverged.count(),
                    store::Installed::Refused(_) => {
                        StoreWriteFailure::SetRefused.count();
                        drop(owner);
                        return Ok(installed);
                    }
                    store::Installed::Displaced => {
                        drop(owner);
                        return Ok(installed);
                    }
                }
                // The life's port endpoints open now the store holds this session,
                // before the driver or the seed Cmd can reach them. The life is
                // recorded on the entry under its lock, the lock an attach binds
                // under, so an attach binds into this life or none.
                let port_lease = {
                    let mut e = entry.lock().unwrap_or_else(|e| e.into_inner());
                    let lease = crate::js_port::SessionId::parse(sid)
                        .and_then(|s| crate::js_port::session_open(&s));
                    e.port_life = lease.as_ref().map(crate::js_port::PortLease::life);
                    lease
                };
                let driver = crate::threads::spawn_task(
                    "session driver",
                    crate::threads::TaskScope::RuntimeOwned(
                        "a session driver outlives the request that opened it; it runs user code in the session's own scope",
                    ),
                    drive_session(
                        Arc::downgrade(&entry),
                        msg_rx,
                        msg_tx.clone(),
                        event_rx,
                        enter_rx,
                        update,
                        view,
                        subs,
                        route_entry,
                        page_url,
                        store.clone(),
                        scope.clone(),
                        Arc::clone(&cmds),
                        cmd_ends,
                        revocation,
                        drain,
                        port_lease,
                        slot,
                    ),
                );
                match driver {
                    Ok(driver) => join_driver(
                        driver,
                        store.clone(),
                        sid.to_owned(),
                        Arc::downgrade(&entry),
                    ),
                    // No driver would ever take the session's Msgs: the session
                    // ends before its seed Cmd runs, and nothing is published.
                    Err(refused) => {
                        crate::system::emit_runtime_log("live", &refused.to_string());
                        close_session(&store, sid, Some(&entry), CloseReason::Ended).await;
                        drop(birth);
                        drop(owner);
                        return Err(refused);
                    }
                }
                // Fire the entry Cmd into the loop (batched after init's on a miss).
                pubsub::with_session(&scope, || run_cmd(cmd0, &msg_tx, &scope, &cmds));
                drop(birth);
                drop(owner);
                Ok(installed)
            }),
        );
        let Ok(commit) = commit else {
            return entry_unavailable();
        };
        // The publication runs to its end even when this request is dropped.
        match commit
            .join_shielded(crate::threads::Detached::IpeOwned(publication_ends.clone()))
            .await
        {
            Ok(Some(Ok(store::Installed::Held | store::Installed::Diverged(_)))) => {}
            // The store cannot persist the session: nothing was published,
            // no cookie is set, and the claim is released.
            Ok(Some(Ok(store::Installed::Refused(_)))) => return store_unavailable(),
            // A displaced sid, a session whose driver could not start, or a
            // shutdown that closed first: nothing was published, and the
            // claim is released.
            Ok(Some(Ok(store::Installed::Displaced) | Err(_)) | None) => {
                return entry_unavailable();
            }
            // A publication that tripped or panicked ends the session it
            // published, as a fault in any of the session's tasks does.
            Err(crate::threads::Unjoined::Trip(fault)) => {
                let reference = crate::core::classify_and_log_panic(&fault);
                publication_ends.end(crate::threads::OwnerEnd::Trip(fault));
                return publication_500(&reference);
            }
            Err(crate::threads::Unjoined::Ended(crate::threads::TaskEnded::Panicked(payload))) => {
                let reference = crate::core::classify_and_log_panic(&*payload);
                publication_ends.end(crate::threads::OwnerEnd::Panicked {
                    role: "session publication",
                    reference: reference.clone(),
                });
                return publication_500(&reference);
            }
            Err(crate::threads::Unjoined::Ended(crate::threads::TaskEnded::Cancelled(_))) => {
                return entry_unavailable();
            }
        }

        #[cfg(feature = "debugger")]
        {
            let overlay = crate::debugger::server::overlay_html(&[], 0, mount.base().prefix());
            page_response_with_overlay(&sid, mount.base(), &page, &overlay, &csrf_tok, &headers)
        }
        #[cfg(not(feature = "debugger"))]
        page_response(&sid, mount.base(), &page, &csrf_tok, &headers)
    }

    // ── GET /_ipe/sse ─────────────────────────────────────────────────
    pub(super) async fn sse_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        strict: Option<axum::Extension<crate::server::StrictUrl>>,
        headers: axum::http::HeaderMap,
        base: Arc<route::DecodedPath>,
    ) -> Response
    where
        Model: Clone + Send + 'static,
        Msg: Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        // The query is the listener's one URL parse; a request reaching this
        // handler without that parse is refused, never parsed afresh.
        let qs = match crate::server::strict_url(strict.as_deref()) {
            Ok(strict) => strict.query(),
            Err(rejection) => return rejection.status_and_reason().into_response(),
        };
        // `?path=` is parsed once into the route path it names; a malformed
        // one gets the fixed 400 before any session is touched.
        let client_route = match qs
            .get("path")
            .map(|p| client_route_path(p.trim(), &base))
            .transpose()
        {
            Ok(route) => route.flatten(),
            Err(rejection) => return rejection.status_and_reason().into_response(),
        };
        // The cookie reaches the store only through a rejoin proof judged from
        // this request's Fetch Metadata: the `?path=` reconcile below runs a
        // route entry, so a subresource (a cross-site `<img>` carrying a
        // `SameSite=None` cookie) is refused before any lookup.
        let proof = match rejoin_from_cookie(&headers, st.mount.base()) {
            Ok(proof) => proof,
            Err(refused) => return refused.into_response(),
        };
        // X-Ipê-Web: 1 on the session-lost 404 lets the client distinguish a
        // genuine lost session (reload to recover) from a wedged proxy.
        let LiveSession {
            sid,
            handle: entry,
            scope: _,
        } = match live_session(&st.store, proof).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };

        // Reconnect reconciliation: the client sends
        // `?path=<encodeURIComponent(location.pathname)>` on every (re)open,
        // so after a bfcache Back/Forward, reload, or full-page navigation the
        // server knows which URL the browser is actually displaying. A routed
        // path the session has not entered is entered by the driver (its Cmd
        // runs there) before the resync render; the path the session already
        // entered, an unroutable path, or an absent param keeps the current
        // view. A refused entry (queue full or closed) keeps it too, and the
        // next reconnect retries.
        // `client_route_path` already stripped the sub-app base on a segment
        // boundary, so a mounted sub-app reconciles against its own table.
        if let Some(route_path) = &client_route
            && let ReconcileOutcome::Entering(reply_rx) =
                reconcile_path(&entry, &st.route_matched, route_path)
        {
            let _ = await_entry(reply_rx).await;
        }

        // A malformed buffer ceiling refuses the stream, never the default.
        let Ok((tx, rx)) = sse::channel() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        // Attached and subscribed under one lock: a close that lands after
        // the lookup has already set the closer, so the stream ends at once.
        // A session evicted since the lookup is lost: the eviction removed it
        // under this same lock, so the store no longer holds it here.
        let closer = {
            let mut e = entry.lock().unwrap_or_else(|e| e.into_inner());
            if !st.store.holds(&sid, &entry) {
                return SessionLost.into_response();
            }
            // Bind this session's `Ipe.Ffi.Js` outbound port sink to THIS SSE
            // connection: every `js_send` whose origin is this sid is forwarded to
            // the browser as an `event: port` frame over the same stream that
            // carries DOM patches (mirroring how the custom-element served-widget
            // transport delivers per-session). The sink is keyed by (sid, life) in the port
            // registry, so a frame can only ever reach the session that produced it
            // — never another session's stream. `try_send` is non-blocking (this
            // sink runs on the synchronous Cmd-dispatch path): a full SSE buffer
            // drops the one frame rather than blocking the dispatch loop, the same
            // fire-and-forget contract the port carries client-side. The sink
            // binds into the port life this entry's publication opened, never
            // the sid's current one: a session another life of the sid has
            // replaced binds nothing. An entry with no life yet, or whose life
            // no longer holds port endpoints, is a lost session, refused before
            // the stream is attached. The sink binds only while the store holds
            // this session, under the lock an eviction takes.
            let (Some(port_life), Some(port_sid)) =
                (e.port_life, crate::js_port::SessionId::parse(&sid))
            else {
                return SessionLost.into_response();
            };
            let port_tx = tx.clone();
            let bound = crate::js_port::register_out_sink_for(
                &port_sid,
                port_life,
                std::sync::Arc::new(move |encoded: &str| {
                    let _ = port_tx.try_send(SsePatch(sse::frame("port", encoded)));
                }),
            );
            if bound.is_err() {
                return SessionLost.into_response();
            }
            e.sse_tx = Some(tx.clone());
            e.liveness.closer.subscribe()
        };

        // Metrics (ipe_web_sse_connections_total /
        // ipe_web_sessions_active). Count the connection and mark the session
        // active; the gauge is decremented when the response body stream is
        // dropped on disconnect (the SessionGauge guard below).
        crate::telemetry::metric_inc("ipe_web_sse_connections_total", &[], 1);
        crate::telemetry::metric_add_gauge("ipe_web_sessions_active", &[], 1);

        // Immediate hello + ~2KB proxy-buffer padding comment, then a 15s
        // heartbeat keepalive.
        let _ = tx
            .send(SsePatch(format!(": {}\n\n", " ".repeat(2048))))
            .await;
        // Hello payload: `{"v":1,"sid":...,"ts":<ms>}`. The sid is the live
        // session's (the client already holds it via window.__IPE_SID — the
        // body is confirmatory). A live session is stored only under a minted
        // or `SessionKey`-parsed hex sid ⇒ JSON-safe without escaping.
        let hello_sid = sid.as_str();
        let hello_ts = chrono::Utc::now().timestamp_millis();
        let _ = tx
            .send(SsePatch(sse::frame(
                "hello",
                &format!("{{\"v\":1,\"sid\":\"{hello_sid}\",\"ts\":{hello_ts}}}"),
            )))
            .await;

        // Dev-watch blue-green cutover cue. When this process runs behind the
        // watch proxy (`IPE_WEB_SWAP_TOAST` set), announce ourselves on every
        // SSE open with a lightweight `swapped` frame. The client shows the
        // brief positive "updated ✓" toast only when it is a RECONNECT (it
        // already saw a prior `hello` this page-life), so a first page load is
        // silent. A release / `ipe dev run` server never sets the env, so this
        // frame is never emitted there.
        if crate::env_registry::web_tuning::WEB_SWAP_TOAST
            .raw()
            .ok()
            .map(|s| s.trim().to_string())
            .is_some_and(|v| !v.is_empty() && v != "0")
        {
            let _ = tx.send(SsePatch(sse::frame("swapped", "{}"))).await;
        }

        // Reconnect-resync.
        // A session restored from the store on a cold hit — or any process
        // restart / `ipe dev watch` rebuild / redeploy paired with a persistent
        // store — has no live subscriptions from the previous process, so
        // nothing pushes until the next user Msg. Render the current view once
        // and ship it as a full-body `event: patch` frame; the client consumes
        // `{seq, body}` → __ipePatch full replace (client.js:1318). No globalSeq
        // field → the client's broadcast-dedup guard (globalSeq>0) can never
        // drop this authoritative, idempotent frame. Bump seq under the same
        // lock the event path uses so it stays monotonic vs later patches; drop
        // the guard before the await (never hold a std Mutex across .await).
        //
        // When the reconnect reconciliation above entered a path, the driver
        // already committed model and last_view; the render here picks them up.
        let resync = {
            let mut g = entry.lock().unwrap_or_else(|e| e.into_inner());
            g.seq += 1;
            // The current render at its current epoch: a resync re-sends the
            // view, it mints no epoch and changes no handler index.
            let html = g.rendered.page();
            serde_json::json!({
                "seq": g.seq,
                "epoch": g.rendered.epoch().to_token(),
                "route": g.rendered.route().path(),
                "body": html.as_str(),
            })
            .to_string()
        };
        let _ = tx.send(SsePatch(sse::frame("patch", &resync))).await;

        // Replay the latest build-status so a browser refresh during a failed
        // build immediately shows the sticky error banner without waiting for
        // the next `ipe dev watch` status POST. A `None` status (no build has run
        // yet, or production) sends nothing. Best-effort: a full channel is
        // fine — the next reload or real status event will catch up.
        {
            let status_snapshot = st
                .watch_build_status
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(WatchBuildStatus { ok, error }) = status_snapshot {
                let payload = watch_status_sse_payload(ok, error.as_deref());
                let _ = tx
                    .send(SsePatch(sse::frame("ipe-build-status", &payload)))
                    .await;
            }
        }

        let drain = crate::server::shutdown::drain();
        {
            let tx = tx.clone();
            let mut closer = closer.clone();
            let mut drain = drain.clone();
            let beating = crate::threads::spawn_service(
                "sse heartbeat",
                "the SSE stream's heartbeat frames",
                async move {
                    loop {
                        // A closed session or a draining server stops its
                        // heartbeat: the sender clone held here must not
                        // outlive the stream it keeps alive.
                        tokio::select! {
                            _ = session_closed(&mut closer) => break,
                            () = drain.wait() => break,
                            () = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
                        }
                        if tx
                            .send(SsePatch(sse::frame("heartbeat", "{}")))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                },
            );
            if let Err(refused) = beating {
                crate::system::emit_runtime_log("live", &refused.to_string());
            }
        }

        // Drop guard tied to the stream lifetime: when the client disconnects
        // (axum drops the response body) or the channel closes, the unfold
        // state — and this guard — drops, decrementing the active-sessions
        // gauge exactly once.
        struct SessionGauge;
        impl Drop for SessionGauge {
            fn drop(&mut self) {
                crate::telemetry::metric_add_gauge("ipe_web_sessions_active", &[], -1);
            }
        }
        // Pin the STRONG entry Arc into the stream state for the connection's
        // whole life. This is load-bearing: the driver now holds only a Weak
        // ref, so without this an idle-but-SSE-connected (watch-only) session
        // — one receiving Cmd.publish / Sub.every broadcasts but sending no
        // user Msgs, hence never written-through to refresh store last-seen —
        // would be TTL-evicted, its last strong ref dropped, and its driver
        // would exit mid-stream. Holding the strong Arc here keeps it (and its
        // driver) alive exactly as long as the client stays connected; on
        // disconnect axum drops the body → this Arc releases.
        // The closer ends the stream when the session is closed, although
        // the driver, Cmd tasks and the heartbeat may still hold senders.
        let body_stream = session_stream(rx, (SessionGauge, entry), closer, drain);
        // Its frames carry renders, nonced styles included.
        session_body_response(
            StatusCode::OK,
            "text/event-stream",
            &[("x-accel-buffering", "no")],
            axum::body::Body::from_stream(body_stream),
        )
    }

    // ── POST /_ipe/event ──────────────────────────────────────────────
    pub(super) async fn event_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> Response
    where
        Model: Clone + Send + 'static,
        Msg: RetainedBytes + Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        let parsed: EventBody = match crate::json_text::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad body").into_response(),
        };
        // Authenticate the target session by the COOKIE sid ONLY — never the
        // body-supplied `sessionId`. Trusting a body id lets a caller act on
        // ANY session by naming it (an auth-bypass that, paired with a
        // guessable sid, was a hijack path). A legitimate browser always has
        // the HttpOnly session cookie by the time an event fires (the page
        // GET set it). No cookie → no session. A session whose credentials
        // no longer stand is closed by the lookup and answers session-lost.
        // A mutating POST: the CSRF middleware's token pair is its cross-site gate.
        let _ = &parsed.session_id; // body field retained for wire-compat; not trusted for auth
        let Some(cookie_sid) = sid_from_cookie(&headers, st.mount.base()) else {
            return SessionLost.into_response();
        };
        let LiveSession {
            handle: entry,
            scope,
            ..
        } = match live_session_for(&st.store, &cookie_sid).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };

        let hid = if !parsed.handler_id.is_empty() {
            parsed.handler_id
        } else {
            parsed.id
        };
        // Event name: explicit `event` override, else the `msg` marker
        // (render_html sets it to the event name), else default to click.
        let event = if !parsed.event.is_empty() {
            parsed.event
        } else if !parsed.msg.is_empty() {
            parsed.msg
        } else {
            "click".to_string()
        };

        let at = parsed
            .epoch
            .as_deref()
            .map_or(Err(EventRefusal::Missing), |token| {
                RenderEpoch::parse(token).map_err(EventRefusal::Malformed)
            });
        let tab = parsed
            .tab
            .as_deref()
            .map(|token| TabId::parse(token).ok_or(EventRefusal::MalformedTab))
            .transpose();

        // One lock covers resolve, the duplicate check, the enqueue and the
        // seq record, so two copies of one event cannot both dispatch.
        let mut e = entry.lock().unwrap_or_else(|e| e.into_inner());
        let (at, tab) = match (at, tab) {
            (Ok(at), Ok(tab)) => (at, tab),
            (Err(refusal), _) | (Ok(_), Err(refusal)) => {
                return event_refusal_response(refusal, &e);
            }
        };
        let resolved = if event == "submit" {
            // args[0] is the form-data object {name: value, …}.
            let fd: FormData = parsed
                .args
                .first()
                .and_then(|v| v.as_object())
                .map(|o| {
                    o.iter()
                        .map(|(k, v)| (k.clone(), value_to_string(v)))
                        .collect()
                })
                .unwrap_or_default();
            pubsub::with_session(&scope, || e.rendered.resolve_form(&at, &hid, &event, fd))
        } else {
            let args: Vec<String> = parsed.args.iter().map(value_to_string).collect();
            pubsub::with_session(&scope, || e.rendered.resolve(&at, &hid, &event, &args))
        };
        let msg = match resolved {
            Ok(msg) => msg,
            Err(why) => return event_refusal_response(EventRefusal::Stale(why), &e),
        };
        let replay_key = tab.zip(parsed.seq);
        if let Some((tab, seq)) = replay_key
            && e.tabs.is_duplicate(tab, seq)
        {
            return event_ack(e.seq, true);
        }
        // The Msg is charged against the session's budget before it is
        // queued: one that would pass a byte bound is refused with the 503 a
        // refused charge answers, and nothing is queued.
        let queued = match msg {
            Some(msg) => {
                let charged = msg
                    .retained_bytes()
                    .ok_or(budget::OverBudget::Session)
                    .and_then(|bytes| e.charge.budget().try_charge(bytes));
                match charged {
                    Ok(charge) => Some(QueuedEvent {
                        msg,
                        charge,
                        sent: replay_key.map(|(tab, seq)| TabEvent { tab, seq }),
                    }),
                    Err(why) => return refused_charge(why),
                }
            }
            None => None,
        };
        // try_send is non-blocking; on a full queue drop the event and return
        // 429 so the client can back off. The seq is not recorded, so the
        // client's retry of the same event is not mistaken for a duplicate.
        if let Some(event) = queued
            && let Err(err) = e.event_tx.try_send(event)
        {
            crate::system::emit_runtime_log(
                "live",
                &format!("event_handler: session msg queue full or closed; dropping event ({err})"),
            );
            // The refused event holds its charge; dropping it here releases
            // the bytes before the 429 is answered.
            drop(err);
            return (StatusCode::TOO_MANY_REQUESTS, "event queue full").into_response();
        }
        if let Some((tab, seq)) = replay_key {
            e.tabs.record(tab, seq);
        }
        event_ack(e.seq, false)
    }

    // ── POST /_ipe/hot-appearance (dev-only) ──────────────────────────
    // The running server's inbound leg of the appearance-hot-swap live socket.
    // The `ipe dev watch` process (a SEPARATE process from the running app) computes
    // an appearance-only table patch for an edited `view` and POSTs it here; the
    // handler registers it and re-renders every live session's `view(currentModel)`,
    // pushing the resulting VDOM diff over the existing SSE `patches` channel —
    // no recompile, no reconnect, Model preserved.
    //
    // Dev-only surface, guarded three ways so it is inert in production:
    //   1. The route is MOUNTED only when `dev_overlay_active()` (flag on AND
    //      non-production), so in a production build it does not exist at all.
    //   2. A per-process control token (`IPE_WATCH_HOT_TOKEN`) must match the
    //      `X-Ipe-Hot-Token` header, so even on a `0.0.0.0`-bound dev server a
    //      LAN peer without the token (set by the watch that launched the app)
    //      cannot drive a re-render.
    //   3. The body carries only inert leaf values `[(idx, value)]` + the view's
    //      baked-defaults signature; the patch is applied through the total
    //      `LiteralTable::apply_patch` (out-of-range indices ignored). No
    //      handler, control flow, or Model-touching value can cross this path.
    pub(super) async fn hot_appearance_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> Response
    where
        Model: RetainedBytes + Clone + Send + 'static,
        Msg: RetainedBytes + Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        // Defence in depth: even though the route is only mounted under the dev
        // gate, re-check here so the handler is inert if ever reached otherwise.
        if !literal_table::dev_overlay_active() {
            return StatusCode::NOT_FOUND.into_response();
        }
        // Per-process control token. Absent token ⇒ the endpoint is unusable
        // (fail closed), so a dev server with the flag set but no token minted
        // cannot be driven by an untrusted caller.
        let expected = crate::control::transport::control_token_from_env();
        let presented = headers
            .get("x-ipe-hot-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match (expected, presented) {
            (Some(exp), Some(got)) if crate::ct_eq::ct_bytes_eq(exp.as_bytes(), got.as_bytes()) => {
            }
            _ => return StatusCode::FORBIDDEN.into_response(),
        }

        // The body is the shared control wire's appearance patch — one wire
        // definition (`control::AppearancePatch`) for every dev-loop shape,
        // parsed once at the boundary into its typed form.
        let parsed: crate::control::AppearancePatch = match crate::json_text::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad body").into_response(),
        };

        apply_literal_patch_to_web_sessions(&st.store, &st.view, &parsed.defaults, parsed.patch)
            .await;
        StatusCode::OK.into_response()
    }

    // ── POST /_ipe/hot-transition (dev-only) ──────────────────────────
    // The running server's inbound leg of the `update`-arm transition-hot-swap
    // live socket. The `ipe dev watch` process computes a transition patch for an
    // edited data-describable arm and POSTs it here; the handler registers the
    // replacement `Transition` under the arm's baked-datum signature, so the next
    // dispatch of that arm applies the edited transition through the SAME compiled
    // `apply_transition_hot` — no recompile, Model preserved.
    //
    // Guarded EXACTLY like `/_ipe/hot-appearance`, three ways, so it is inert in
    // production:
    //   1. Route MOUNTED only under `dev_overlay_active()` (flag on AND
    //      non-production) — absent from a production build.
    //   2. A per-process control token (`IPE_WATCH_HOT_TOKEN`) must match the
    //      `X-Ipe-Hot-Token` header (constant-time), so a LAN peer without the
    //      token cannot drive a transition.
    //   3. The body carries only two inert JSON strings — the old (key) datum and
    //      the new (replacement) datum. The replacement is STRICT-decoded into a
    //      `Transition` (a field name + a closed op + an inert source); anything
    //      that is not a well-formed `Transition` is rejected. The registered
    //      transition can drive nothing but the bounded, fail-closed
    //      `apply_transition`, which refuses any change it cannot prove applies.
    pub(super) async fn hot_transition_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(_st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> Response
    where
        Model: Clone + Send + 'static,
        Msg: Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        // Defence in depth: re-check the dev gate even though the route is only
        // mounted under it, so the handler is inert if ever reached otherwise.
        if !literal_table::dev_overlay_active() {
            return StatusCode::NOT_FOUND.into_response();
        }
        // Per-process control token — same mechanism as `/_ipe/hot-appearance`.
        // Absent expected token → fail closed (endpoint unusable without a token).
        let expected = crate::control::transport::control_token_from_env();
        let presented = headers
            .get("x-ipe-hot-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match (expected, presented) {
            (Some(exp), Some(got)) if crate::ct_eq::ct_bytes_eq(exp.as_bytes(), got.as_bytes()) => {
            }
            _ => return StatusCode::FORBIDDEN.into_response(),
        }

        #[derive(serde::Deserialize)]
        struct HotTransitionBody {
            /// The arm's PREVIOUS baked datum JSON — the overlay key the running
            /// app's compiled arm matches (it still bakes this string).
            old_json: String,
            /// The edited transition's JSON — strict-decoded into a `Transition`.
            new_json: String,
        }
        let parsed: HotTransitionBody = match crate::json_text::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad body").into_response(),
        };
        // Parse, don't validate: the replacement must be a well-formed
        // `Transition` or the request is rejected. A registered transition can
        // therefore drive nothing but the bounded `apply_transition`.
        let replacement: transition::Transition = match crate::json_text::from_str(&parsed.new_json)
        {
            Ok(t) => t,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad transition").into_response(),
        };
        transition::register_dev_transition(&parsed.old_json, replacement);
        StatusCode::OK.into_response()
    }

    // ── POST /_ipe/hot-msg (dev-only) ─────────────────────────────────
    // The running server's inbound leg of the additive-`Msg`-variant hot-swap
    // live socket. When a source edit adds a `Msg` variant (plus its arm and a
    // button firing it), `ipe dev watch` computes the edited program's `MsgSet`
    // descriptor and POSTs it here alongside the live baked descriptor. The
    // handler accepts it ONLY when it is a proven additive superset of the live
    // set (every live variant present, unchanged), so a returning session's live
    // `handler_id`s still resolve. A non-additive descriptor (a removed/retyped
    // variant) is refused, and the watch loop recompiles.
    //
    // Guarded EXACTLY like `/_ipe/hot-transition`, three ways, so it is inert in
    // production:
    //   1. Route MOUNTED only under `dev_overlay_active()` (flag on AND
    //      non-production) — absent from a production build.
    //   2. A per-process control token (`IPE_WATCH_HOT_TOKEN`) must match the
    //      `X-Ipe-Hot-Token` header (constant-time).
    //   3. The body carries two inert, schema-tagged JSON descriptors — the live
    //      baked set (the key) and the candidate set. Both are STRICT-decoded into
    //      a `MsgSet` (a schema tag + a list of variant name/shape pairs — no
    //      payload value, no code); a non-`MsgSet` body is rejected. The candidate
    //      can drive nothing but the bounded, total `is_additive_superset` gate;
    //      it never mutates the Model and never resolves a handler.
    pub(super) async fn hot_msg_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(_st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> Response
    where
        Model: Clone + Send + 'static,
        Msg: Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        // Defence in depth: re-check the dev gate even though the route is only
        // mounted under it, so the handler is inert if ever reached otherwise.
        if !literal_table::dev_overlay_active() {
            return StatusCode::NOT_FOUND.into_response();
        }
        // Per-process control token — same mechanism as `/_ipe/hot-transition`.
        // Absent expected token → fail closed (endpoint unusable without a token).
        let expected = crate::control::transport::control_token_from_env();
        let presented = headers
            .get("x-ipe-hot-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match (expected, presented) {
            (Some(exp), Some(got)) if crate::ct_eq::ct_bytes_eq(exp.as_bytes(), got.as_bytes()) => {
            }
            _ => return StatusCode::FORBIDDEN.into_response(),
        }

        #[derive(serde::Deserialize)]
        struct HotMsgBody {
            /// The running program's baked `Msg` set descriptor JSON — the live
            /// set the candidate must be an additive superset of.
            live_json: String,
            /// The edited program's `Msg` set descriptor JSON — the candidate.
            candidate_json: String,
        }
        let parsed: HotMsgBody = match crate::json_text::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad body").into_response(),
        };
        // Parse, don't validate: both descriptors must be well-formed `MsgSet`s or
        // the request is rejected. A registered candidate can therefore drive
        // nothing but the bounded additive-superset gate.
        let live = match msg_set::decode_msg_set(parsed.live_json.as_bytes()) {
            Some(s) => s,
            None => return (StatusCode::BAD_REQUEST, "bad live set").into_response(),
        };
        let candidate = match msg_set::decode_msg_set(parsed.candidate_json.as_bytes()) {
            Some(s) => s,
            None => return (StatusCode::BAD_REQUEST, "bad candidate set").into_response(),
        };
        // Accept ONLY a proven additive superset. A non-additive candidate is
        // refused with 409 Conflict, so the watch loop recompiles rather than
        // hot-swapping a change that could orphan or hijack a live `handler_id`.
        if msg_set::register_dev_msg_set(&live, candidate) {
            StatusCode::OK.into_response()
        } else {
            (StatusCode::CONFLICT, "not an additive superset").into_response()
        }
    }

    // ── POST /_ipe/hot-subs (dev-only) ────────────────────────────────
    // The running server's inbound leg of the `subscriptions`-entry hot-swap live
    // socket. The `ipe dev watch` process computes a sub patch for an edited
    // data-describable subscription (an interval or tick-message change) and POSTs
    // it here; the handler registers the replacement `SubDescription` under the
    // entry's baked-datum signature, so the next re-subscribe of that entry builds
    // the edited tick source through the SAME compiled `sub_every_hot` — no
    // recompile, the running Model preserved.
    //
    // Guarded EXACTLY like `/_ipe/hot-transition`, three ways, so it is inert in
    // production:
    //   1. Route MOUNTED only under `dev_overlay_active()` (flag on AND
    //      non-production) — absent from a production build.
    //   2. A per-process control token (`IPE_WATCH_HOT_TOKEN`) must match the
    //      `X-Ipe-Hot-Token` header (constant-time), so a LAN peer without the
    //      token cannot drive a subscription.
    //   3. The body carries only two inert JSON strings — the old (key) datum and
    //      the new (replacement) datum. The replacement is STRICT-decoded into a
    //      `SubDescription` (an interval `i64` + a message JSON string); anything
    //      that is not a well-formed `SubDescription` is rejected. The registered
    //      description can drive nothing but the bounded, fail-closed
    //      `sub_every_hot`, which refuses (installs no subscription) any datum it
    //      cannot prove decodes into a well-typed tick source.
    pub(super) async fn hot_subs_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(_st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> Response
    where
        Model: Clone + Send + 'static,
        Msg: Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        // Defence in depth: re-check the dev gate even though the route is only
        // mounted under it, so the handler is inert if ever reached otherwise.
        if !literal_table::dev_overlay_active() {
            return StatusCode::NOT_FOUND.into_response();
        }
        // Per-process control token — same mechanism as `/_ipe/hot-transition`.
        // Absent expected token → fail closed (endpoint unusable without a token).
        let expected = crate::control::transport::control_token_from_env();
        let presented = headers
            .get("x-ipe-hot-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match (expected, presented) {
            (Some(exp), Some(got)) if crate::ct_eq::ct_bytes_eq(exp.as_bytes(), got.as_bytes()) => {
            }
            _ => return StatusCode::FORBIDDEN.into_response(),
        }

        #[derive(serde::Deserialize)]
        struct HotSubsBody {
            /// The entry's PREVIOUS baked datum JSON — the overlay key the running
            /// app's compiled entry matches (it still bakes this string).
            old_json: String,
            /// The edited description's JSON — strict-decoded into a
            /// `SubDescription`.
            new_json: String,
        }
        let parsed: HotSubsBody = match crate::json_text::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad body").into_response(),
        };
        // Parse, don't validate: the replacement must be a well-formed
        // `SubDescription` or the request is rejected. A registered description can
        // therefore drive nothing but the bounded `sub_every_hot`.
        let replacement: sub_desc::SubDescription =
            match crate::json_text::from_str(&parsed.new_json) {
                Ok(d) => d,
                Err(_) => return (StatusCode::BAD_REQUEST, "bad sub description").into_response(),
            };
        sub_desc::register_dev_sub(&parsed.old_json, replacement);
        StatusCode::OK.into_response()
    }

    // ── POST /_ipe/hot-init (dev-only) ────────────────────────────────
    // The running server's inbound leg of the session-`init` hot-swap live
    // socket. The `ipe dev watch` process computes an init patch for an edited
    // data-describable `init` and POSTs it here; the handler registers the
    // replacement `InitDatum` under the app's baked-datum signature, so the NEXT
    // NEW session decodes the edited init through the SAME compiled
    // `apply_init_hot` — no recompile, and every LIVE session keeps its Model (a
    // live session never re-consults `init`).
    //
    // Guarded EXACTLY like `/_ipe/hot-transition`, three ways, so it is inert in
    // production:
    //   1. Route MOUNTED only under `dev_overlay_active()` (flag on AND
    //      non-production) — absent from a production build.
    //   2. A per-process control token (`IPE_WATCH_HOT_TOKEN`) must match the
    //      `X-Ipe-Hot-Token` header (constant-time), so a LAN peer without the
    //      token cannot drive an init change.
    //   3. The body carries only two inert JSON strings — the old (key) datum and
    //      the new (replacement) datum. The replacement is STRICT-decoded into an
    //      `InitDatum` (a self-describing Model object); anything that is not a
    //      well-formed `InitDatum` is rejected. The registered datum can drive
    //      nothing but the bounded, fail-closed `apply_init`, which returns the
    //      compiled fallback for any body it cannot strict-decode.
    pub(super) async fn hot_init_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(_st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> Response
    where
        Model: Clone + Send + 'static,
        Msg: Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        // Defence in depth: re-check the dev gate even though the route is only
        // mounted under it, so the handler is inert if ever reached otherwise.
        if !literal_table::dev_overlay_active() {
            return StatusCode::NOT_FOUND.into_response();
        }
        // Per-process control token — same mechanism as `/_ipe/hot-transition`.
        // Absent expected token → fail closed (endpoint unusable without a token).
        let expected = crate::control::transport::control_token_from_env();
        let presented = headers
            .get("x-ipe-hot-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match (expected, presented) {
            (Some(exp), Some(got)) if crate::ct_eq::ct_bytes_eq(exp.as_bytes(), got.as_bytes()) => {
            }
            _ => return StatusCode::FORBIDDEN.into_response(),
        }

        #[derive(serde::Deserialize)]
        struct HotInitBody {
            /// The app's PREVIOUS baked init datum JSON — the overlay key the
            /// running app's compiled `init` matches (it still bakes this string).
            old_json: String,
            /// The edited init datum's JSON — strict-decoded into an `InitDatum`.
            new_json: String,
        }
        let parsed: HotInitBody = match crate::json_text::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad body").into_response(),
        };
        // Parse, don't validate: the replacement must be a well-formed
        // `InitDatum` or the request is rejected. A registered datum can therefore
        // drive nothing but the bounded, fail-closed `apply_init`.
        let replacement: init_datum::InitDatum = match crate::json_text::from_str(&parsed.new_json)
        {
            Ok(d) => d,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad init datum").into_response(),
        };
        init_datum::register_dev_init(&parsed.old_json, replacement);
        StatusCode::OK.into_response()
    }

    // ── POST /_ipe/hot-wiring (dev-only) ──────────────────────────────
    // The running server's inbound leg of the `update`-arm Cmd-WIRING hot-swap
    // live socket. The `ipe dev watch` process computes a wiring patch for an edited
    // arm (which compiled effect it fires) and POSTs it here; the handler
    // registers the replacement `CmdWiring` under the arm's baked-datum signature,
    // so the next dispatch of that arm fires the edited (already-compiled) effect
    // through the SAME compiled `select_cmd_hot` — no recompile of the effect
    // body.
    //
    // Guarded EXACTLY like `/_ipe/hot-transition`, three ways, so it is inert in
    // production:
    //   1. Route MOUNTED only under `dev_overlay_active()` (flag on AND
    //      non-production) — absent from a production build.
    //   2. A per-process control token (`IPE_WATCH_HOT_TOKEN`) must match the
    //      `X-Ipe-Hot-Token` header (constant-time), so a LAN peer without the
    //      token cannot drive a wiring change.
    //   3. The body carries only two inert JSON strings — the old (key) datum and
    //      the new (replacement) datum. The replacement is STRICT-decoded into a
    //      `CmdWiring` (an optional effect id); anything else is rejected. A
    //      registered wiring drives only the bounded `select_cmd_hot`, which
    //      selects an effect ONLY if the id indexes the arm's OWN compiled effect
    //      table — an id past the table (a genuinely-new effect this build never
    //      compiled) fires NO effect, so a wiring patch can never fire an
    //      unintended effect.
    pub(super) async fn hot_wiring_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(_st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> Response
    where
        Model: Clone + Send + 'static,
        Msg: Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        // Defence in depth: re-check the dev gate even though the route is only
        // mounted under it, so the handler is inert if ever reached otherwise.
        if !literal_table::dev_overlay_active() {
            return StatusCode::NOT_FOUND.into_response();
        }
        // Per-process control token — same mechanism as `/_ipe/hot-transition`.
        let expected = crate::control::transport::control_token_from_env();
        let presented = headers
            .get("x-ipe-hot-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match (expected, presented) {
            (Some(exp), Some(got)) if crate::ct_eq::ct_bytes_eq(exp.as_bytes(), got.as_bytes()) => {
            }
            _ => return StatusCode::FORBIDDEN.into_response(),
        }

        #[derive(serde::Deserialize)]
        struct HotWiringBody {
            /// The arm's PREVIOUS baked wiring JSON — the overlay key the running
            /// app's compiled arm matches (it still bakes this string).
            old_json: String,
            /// The edited wiring's JSON — strict-decoded into a `CmdWiring`.
            new_json: String,
        }
        let parsed: HotWiringBody = match crate::json_text::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad body").into_response(),
        };
        // Parse, don't validate: the replacement must be a well-formed `CmdWiring`
        // or the request is rejected. A registered wiring can drive nothing but the
        // bounded, fail-closed `select_cmd_hot`.
        let replacement: cmd_wiring::CmdWiring = match crate::json_text::from_str(&parsed.new_json)
        {
            Ok(w) => w,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad wiring").into_response(),
        };
        cmd_wiring::register_dev_wiring(&parsed.old_json, replacement);
        StatusCode::OK.into_response()
    }

    // ── POST /_ipe/watch/status (dev-only) ───────────────────────────
    // Inbound build-status notification from `ipe dev watch`. Guarded two ways
    // so it is inert in production:
    //   1. The route is MOUNTED only when the dev banner is active (non-
    //      production + `IPE_WEB_BANNER` not disabled + root-mounted).
    //   2. The `X-Ipe-Hot-Token` header MUST match the per-process token
    //      set by `ipe dev watch` (the same mechanism as `/_ipe/hot-appearance`).
    //      A web page cannot obtain this token, so the token alone is the
    //      trust boundary (same model as `/_ipe/hot-appearance`).
    //
    // On acceptance: stores the latest status, then broadcasts an
    // `ipe-build-status` SSE event to every connected session.
    pub(super) async fn watch_status_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> Response
    where
        Model: Clone + Send + 'static,
        Msg: Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        // Per-process control token — same mechanism as `/_ipe/hot-appearance`.
        // Absent expected token → fail closed (endpoint unusable without a token).
        let expected = crate::control::transport::control_token_from_env();
        let presented = headers
            .get("x-ipe-hot-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        match (expected, presented) {
            (Some(exp), Some(got)) if crate::ct_eq::ct_bytes_eq(exp.as_bytes(), got.as_bytes()) => {
            }
            _ => return StatusCode::FORBIDDEN.into_response(),
        }
        // Parse and bound-check the body.
        let parsed: WatchStatusBody = match crate::json_text::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad body").into_response(),
        };
        // Truncate the error string to 512 chars (char-boundary-safe).
        let error = parsed
            .error
            .map(|e| e.chars().take(512).collect::<String>());
        // A transient "recompiling" phase — a rebuild is in flight. It carries no
        // terminal ok/error verdict; the browser shows a soft-yellow "Recompiling
        // app" banner and waits for the ok/error that follows.
        let recompiling = parsed.phase.as_deref() == Some("recompiling");
        // Build the JSON payload for the SSE event.
        let sse_payload = if recompiling {
            serde_json::json!({ "phase": "recompiling" }).to_string()
        } else {
            watch_status_sse_payload(parsed.ok, error.as_deref())
        };
        // Update the stored status so new SSE connections see the current state.
        // The recompiling phase is transient (not a terminal verdict), so it does
        // NOT overwrite the sticky replay state — a refresh mid-rebuild should
        // show the last real result, then the imminent ok/error updates it.
        if !recompiling {
            let mut guard = st
                .watch_build_status
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *guard = Some(WatchBuildStatus {
                ok: parsed.ok,
                error: error.clone(),
            });
        }
        // Broadcast to all connected sessions. Dead channels (closed tabs)
        // get a send error — collect and ignore them; the next reload naturally
        // creates fresh channels.
        for handle in st.store.web_sessions().await {
            let tx = handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sse_tx
                .clone();
            if let Some(tx) = tx {
                let _ = tx
                    .send(SsePatch(sse::frame("ipe-build-status", &sse_payload)))
                    .await;
            }
        }
        (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            r#"{"ok":true}"#,
        )
            .into_response()
    }

    // ── POST /_ipe/port ───────────────────────────────────────────────
    // The `Ipe.Ffi.Js` inbound port route: a browser→server port frame. Runs the
    // SAME trust gate as `/_ipe/event` — the CSRF middleware validates the
    // mutating POST, and the target session is authenticated by the session
    // COOKIE sid ONLY (never a body-supplied id), so a caller cannot address
    // another session's port by naming it. The raw payload is checked
    // fail-closed through the bounded seal boundary (byte + depth budget);
    // an oversized/malformed/over-nested frame is DROPPED WHOLE here, and only
    // an accepted frame is delivered to THIS session's inbound channel — never
    // any other session's. The per-subscriber typed seal decode still runs in
    // `js_subscribe`, so a well-formed-but-wrong-type frame is dropped there.
    pub(super) async fn port_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> Response
    where
        Model: Clone + Send + 'static,
        Msg: Clone + Send + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        #[derive(serde::Deserialize)]
        struct PortBody {
            /// The raw seal wire string the browser sent (`JSON.stringify` of
            /// the developer's port value). Decoded fail-closed downstream.
            #[serde(default)]
            payload: String,
        }
        let parsed: PortBody = match crate::json_text::from_slice(&body) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad body").into_response(),
        };
        // Authenticate by the COOKIE sid ONLY (same rule as event_handler) —
        // never trust a body-supplied session id.
        let sid = match sid_from_cookie(&headers, st.mount.base()) {
            Some(s) => s,
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    [(axum::http::HeaderName::from_static("x-ipe-web"), "1")],
                    SESSION_LOST_BODY,
                )
                    .into_response();
            }
        };
        // The session must be live with its credentials standing for the
        // frame to have a destination; anything else is the same session-lost
        // 404 the event path returns.
        if let Err(lost) = live_session_for(&st.store, &sid).await {
            return lost.into_response();
        }
        // Fail-closed boundary gate: reject an oversized / malformed /
        // over-nested frame BEFORE delivering it. A rejected frame is dropped
        // whole (200 ack, nothing delivered) — the client is never trusted, and
        // a bad frame is not an error the browser must retry.
        #[cfg(all(feature = "json", feature = "tokio"))]
        {
            use crate::seal_codec::{SealLimits, seal_boundary_check};
            if seal_boundary_check(&parsed.payload, SealLimits::default()).is_ok() {
                // Parse at the delivery boundary: an invalid/empty sid has no
                // registry entry and cannot be represented as a SessionId.
                if let Some(port_sid) = crate::js_port::SessionId::parse(&sid) {
                    crate::js_port::deliver_inbound_for(&port_sid, parsed.payload);
                }
            }
        }
        (
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "application/json"),
                (axum::http::HeaderName::from_static("x-ipe-web"), "1"),
            ],
            "{\"ok\":true}",
        )
            .into_response()
    }

    /// Install the render of `model` a debugger endpoint shows as the
    /// session's current render, minting its epoch, and return that epoch with
    /// the stamped render and the page URL it commits; `None` when no epoch is
    /// left to mint.
    ///
    /// The route is taken from the shown model before `render` consumes it, so
    /// the URL the epoch carries is the shown step's, never the replaced one's.
    #[cfg(feature = "debugger")]
    fn commit_debug_render<Model, Msg: Clone + RetainedBytes>(
        handle: &store::SessionHandle<Model, Msg>,
        page_url: &PageUrlOf<Model>,
        model: Model,
        render: impl FnOnce(Model) -> Html<Msg>,
    ) -> Option<(RenderEpoch, StampedHtml, PageUrl)> {
        let route = page_url(&model);
        log_unrenderable(&route);
        let tree = render(model);
        let mut e = handle.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = e.rendered.commit(tree, route.clone()).ok()?.to;
        Some((epoch, e.rendered.page(), route))
    }

    /// The retained step a debugger scrub asks to show. The overlay renders
    /// once, so a fixed index from it is bounded by the step count at page
    /// load; the scrubber's end names [`ScrubTarget::Newest`] so it shows the
    /// newest step however many arrived since.
    #[cfg(feature = "debugger")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum ScrubTarget {
        /// The retained step at this index, clamped to the newest.
        Step(usize),
        /// The newest retained step.
        Newest,
    }

    #[cfg(feature = "debugger")]
    impl ScrubTarget {
        /// Parse a scrub request body: exactly `{"index": N}` with `N` a
        /// non-negative integer, or exactly `{"newest": true}`. Any other body
        /// names no step and is `None`.
        pub(super) fn parse(body: &serde_json::Value) -> Option<Self> {
            let fields = body.as_object()?;
            if fields.len() != 1 {
                return None;
            }
            if let Some(index) = fields.get("index") {
                let n = index.as_u64()?;
                return Some(Self::Step(usize::try_from(n).unwrap_or(usize::MAX)));
            }
            match fields.get("newest") {
                Some(serde_json::Value::Bool(true)) => Some(Self::Newest),
                Some(_) | None => None,
            }
        }

        /// The retained step this target names in a window of `len` steps;
        /// `None` when no step is retained.
        pub(super) fn resolve(self, len: usize) -> Option<usize> {
            let newest = len.checked_sub(1)?;
            Some(match self {
                Self::Step(n) => n.min(newest),
                Self::Newest => newest,
            })
        }
    }

    /// A debugger request body read as JSON through the strict reader.
    ///
    /// # Errors
    ///
    /// 415 when the content type is not JSON; 400 when the body is not one
    /// JSON value or an object in it names a key twice.
    #[cfg(feature = "debugger")]
    fn strict_json_body(
        headers: &axum::http::HeaderMap,
        body: &[u8],
    ) -> Result<serde_json::Value, (axum::http::StatusCode, &'static str)> {
        let is_json = headers
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .and_then(|mime| mime.trim().split_once('/'))
            .is_some_and(|(kind, subtype)| {
                kind.eq_ignore_ascii_case("application")
                    && (subtype.eq_ignore_ascii_case("json")
                        || subtype
                            .rsplit_once('+')
                            .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("json")))
            });
        if !is_json {
            return Err((
                axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected a JSON body",
            ));
        }
        crate::json_text::from_slice(body)
            .map_err(|_| (axum::http::StatusCode::BAD_REQUEST, "bad body"))
    }

    // ── POST /_ipe/debug/scrub ────────────────────────────────────────
    // Session-scoped time-travel scrub endpoint. Registered only when the
    // `debugger` feature is active. The CSRF middleware (wrapped around
    // the whole router) already validates `X-Ipe-Csrf` before this handler
    // runs; the handler itself only needs to authenticate the session.
    //
    // Request body: a [`ScrubTarget`] — `{"index": N}` or `{"newest": true}`;
    // any other body is a 400.
    // Response: `{"body": "<html>", "epoch": E, "step": N}` — the view rendered
    // at the retained step N the target names. No Cmd is fired. The recorded
    // history is never mutated — reconstruct is a pure re-fold.
    #[cfg(feature = "debugger")]
    pub(super) async fn scrub_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> axum::response::Response
    where
        Model: RetainedBytes + Clone + PartialEq + Send + 'static,
        Msg: RetainedBytes + Clone + Send + std::fmt::Debug + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Fn(Msg, Model) -> (Model, crate::tea::IpeCmd<Msg>) + Send + Sync + 'static,
        FView: Fn(Model) -> crate::html::Html<Msg> + Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        use axum::response::IntoResponse;
        let body = match strict_json_body(&headers, &body) {
            Ok(body) => body,
            Err(refused) => return refused.into_response(),
        };
        let sid = match sid_from_cookie(&headers, st.mount.base()) {
            Some(s) => s,
            None => {
                return (axum::http::StatusCode::UNAUTHORIZED, "no session").into_response();
            }
        };
        let LiveSession { handle, scope, .. } = match live_session_for(&st.store, &sid).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };
        let Some(target) = ScrubTarget::parse(&body) else {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "scrub body names no step",
            )
                .into_response();
        };
        let reconstructed = {
            let e = handle.lock().unwrap_or_else(|e| e.into_inner());
            target.resolve(e.history.len()).and_then(|step| {
                e.history
                    .reconstruct(step, &|m, mdl| {
                        pubsub::with_session(&scope, || (*st.update)(m, mdl))
                    })
                    .map(|model| (step, model))
            })
        };
        let Some((step, model)) = reconstructed else {
            return (axum::http::StatusCode::NOT_FOUND, "step out of range").into_response();
        };
        // The debugger shows this render, so it becomes the session's current
        // render under a new epoch: the ids in the DOM it shows resolve against
        // its own handler index, never the one it replaced, and the URL it
        // carries is the shown model's.
        let Some((epoch, html_body, route)) =
            commit_debug_render(&handle, &st.page_url, model, |shown| {
                let mut tree = pubsub::with_session(&scope, || (st.view)(shown));
                assign_ipe_ids(&mut tree, "r");
                style_inject::apply_style_injections(&mut tree);
                tree
            })
        else {
            close_session(&st.store, &sid, Some(&handle), CloseReason::Ended).await;
            return (axum::http::StatusCode::NOT_FOUND, "session not found").into_response();
        };
        // The render it now holds is charged as well as the model it shows.
        if !debug_resident(&st.store, &sid, &handle).await {
            return too_large();
        }
        let resp_json = serde_json::json!({
            "body": html_body.as_str(),
            "epoch": epoch.to_token(),
            "step": step,
            "route": route.path(),
        });
        session_body_response(
            axum::http::StatusCode::OK,
            "application/json",
            &[],
            axum::body::Body::from(resp_json.to_string()),
        )
    }

    // ── POST /_ipe/debug/reset ────────────────────────────────────────────
    // Debugger "reset to init" button endpoint. Clears the session's recorded
    // history and resets the live model to a fresh `init` value derived from
    // the current request. The CSRF middleware validates `X-Ipe-Csrf` before
    // this handler runs. On success the client reloads the page (full GET)
    // so the reset model is re-rendered from scratch.
    //
    // Response: 200 OK on success; 401 if no session cookie; 404 if the
    // session has no live handle (it must be in-process for the reset to apply).
    #[cfg(feature = "debugger")]
    pub(super) async fn reset_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        uri: axum::http::Uri,
        strict: Option<axum::Extension<crate::server::StrictUrl>>,
        method: axum::http::Method,
    ) -> axum::response::Response
    where
        Model: RetainedBytes + Clone + PartialEq + Send + 'static,
        Msg: RetainedBytes
            + Clone
            + Send
            + std::fmt::Debug
            + crate::stringify::IpeStringify
            + 'static,
        FInit: Fn(req::WebReq) -> (Model, crate::tea::IpeCmd<Msg>) + Send + Sync + 'static,
        FUpdate: Fn(Msg, Model) -> (Model, crate::tea::IpeCmd<Msg>) + Send + Sync + 'static,
        FView: Fn(Model) -> crate::html::Html<Msg> + Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        use axum::response::IntoResponse;
        let sid = match sid_from_cookie(&headers, st.mount.base()) {
            Some(s) => s,
            None => {
                return (axum::http::StatusCode::UNAUTHORIZED, "no session").into_response();
            }
        };
        let LiveSession { handle, scope, .. } = match live_session_for(&st.store, &sid).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };
        // Build a fresh init model from the current request context — the same
        // path the clean-reinit miss takes — so the reset session holds exactly
        // what a cold-start visit would have produced.
        let strict = match crate::server::strict_url(strict.as_deref()) {
            Ok(strict) => strict,
            Err(rejection) => return rejection.status_and_reason().into_response(),
        };
        let params = (st.param_resolver)(strict.path());
        let req = req::web_req(&method, &uri, &headers, strict.headers(), params);
        let (init_model, _cmd) = pubsub::with_session(&scope, || (st.init)(req));
        {
            let mut e = handle.lock().unwrap_or_else(|e| e.into_inner());
            e.model = init_model.clone();
            e.history.reset_to_init(init_model);
            e.debug_cursor = None;
        }
        if !debug_resident(&st.store, &sid, &handle).await {
            return too_large();
        }
        axum::http::StatusCode::OK.into_response()
    }

    /// The refusal of a debugger log route for a program with no replayable log.
    ///
    /// A fixed body naming why; it never echoes the request.
    #[cfg(feature = "debugger")]
    fn unreplayable_refusal(
        reason: crate::debugger::session_log::Unreplayable,
    ) -> axum::response::Response {
        use crate::debugger::session_log::Unreplayable;
        use axum::response::IntoResponse;
        let body = match reason {
            Unreplayable::MsgNotEncodable => {
                "debugger export and import are unavailable: this app's Msg carries a value \
                 with no encoding, such as a Secret"
            }
            Unreplayable::TypeUnknown => {
                "debugger export and import are unavailable: the compiler could not recover \
                 this app's Msg or Model type"
            }
        };
        (axum::http::StatusCode::CONFLICT, body).into_response()
    }

    // ── GET /_ipe/debug/export ────────────────────────────────────────────
    // Export the session's recorded message log as a session log (the form
    // `debugger::session_log` documents), encoded by the program's codec. A
    // program whose `Msg` has no encoding (it carries a `Secret`) is refused
    // with 409 and nothing is encoded.
    //
    // Security: GET, read-only, no state mutation — CSRF token not required by
    // method. Session-cookie authentication still guards access so a cross-site
    // GET cannot exfiltrate the log. The log is LOCAL-ONLY and dev-build-only
    // (this route is absent from any artifact built without `--debugger`).
    // The exported JSON is bounded by the recorder's ring-buffer cap and the
    // codec's byte cap.
    #[cfg(feature = "debugger")]
    pub(super) async fn export_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
    ) -> axum::response::Response
    where
        Model: Clone + PartialEq + Send + 'static,
        Msg: Clone + Send + std::fmt::Debug + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        use crate::debugger::session_log::ReplayError;
        use axum::response::IntoResponse;
        let sid = match sid_from_cookie(&headers, st.mount.base()) {
            Some(s) => s,
            None => {
                return (axum::http::StatusCode::UNAUTHORIZED, "no session").into_response();
            }
        };
        let LiveSession { handle, .. } = match live_session_for(&st.store, &sid).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };
        if let Err(reason) = st.codec.replayable() {
            return unreplayable_refusal(reason);
        }
        let encoded = {
            let e = handle.lock().unwrap_or_else(|e| e.into_inner());
            st.codec.encode(&e.history)
        };
        match encoded {
            Ok(bytes) => session_body_response(
                axum::http::StatusCode::OK,
                "application/json",
                &[],
                axum::body::Body::from(bytes),
            ),
            Err(ReplayError::Unreplayable(reason)) => unreplayable_refusal(reason),
            Err(ReplayError::Oversized { .. }) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "export failed: the log is larger than the session-log cap",
            )
                .into_response(),
            Err(_) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "export failed: the log could not be encoded",
            )
                .into_response(),
        }
    }

    // ── POST /_ipe/debug/import ───────────────────────────────────────────
    // Load an exported session log into the current session and replay it,
    // replacing the session history with the imported one. The request body
    // must be a log produced by `GET /_ipe/debug/export` from the same program:
    // the codec checks its schema tags before decoding any message.
    //
    // On success the session model is advanced to the final reconstructed
    // step, the history is replaced, and the debug cursor is cleared (live
    // mode). On failure (malformed bytes, type mismatch, oversized blob) the
    // session is left unchanged and 422 Unprocessable Entity is returned; a
    // program with no replayable log is refused with 409 before the body is
    // read. No refusal echoes the body.
    //
    // Security: POST, CSRF-guarded, session-cookie authenticated. The codec
    // rejects a blob exceeding the seal codec byte budget before any
    // allocation. Dev-only (`debugger` feature absent from release artifacts).
    #[cfg(feature = "debugger")]
    pub(super) async fn import_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        uri: axum::http::Uri,
        strict: Option<axum::Extension<crate::server::StrictUrl>>,
        method: axum::http::Method,
        body: axum::body::Bytes,
    ) -> axum::response::Response
    where
        Model: RetainedBytes + Clone + PartialEq + Send + 'static,
        Msg: RetainedBytes
            + Clone
            + Send
            + std::fmt::Debug
            + crate::stringify::IpeStringify
            + 'static,
        FInit: Fn(req::WebReq) -> (Model, crate::tea::IpeCmd<Msg>) + Send + Sync + 'static,
        FUpdate: Fn(Msg, Model) -> (Model, crate::tea::IpeCmd<Msg>) + Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        use axum::response::IntoResponse;
        let sid = match sid_from_cookie(&headers, st.mount.base()) {
            Some(s) => s,
            None => {
                return (axum::http::StatusCode::UNAUTHORIZED, "no session").into_response();
            }
        };
        let LiveSession { handle, scope, .. } = match live_session_for(&st.store, &sid).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };
        if let Err(reason) = st.codec.replayable() {
            return unreplayable_refusal(reason);
        }
        // Derive the init model the same way reset_handler does: build a
        // WebReq from the current request context so route-aware apps get the
        // correct initial state.
        let strict = match crate::server::strict_url(strict.as_deref()) {
            Ok(strict) => strict,
            Err(rejection) => return rejection.status_and_reason().into_response(),
        };
        let params = (st.param_resolver)(strict.path());
        let req = req::web_req(&method, &uri, &headers, strict.headers(), params);
        let (init_model, _cmd) = pubsub::with_session(&scope, || (st.init)(req));

        // Decode whole, then replay. Fail-closed: any malformed, oversized, or
        // type-mismatched log applies nothing.
        let plan = match st.codec.decode(&body) {
            Ok(plan) => plan,
            Err(_) => {
                return (
                    axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    "import failed: malformed, oversized, or type-mismatched log",
                )
                    .into_response();
            }
        };
        let update = st.update.clone();
        let replay_scope = scope.clone();
        let imported_buf = plan.into_buffer::<crate::debugger::Measured, _>(
            init_model,
            crate::debugger::DEFAULT_HISTORY_CAP,
            &move |msg, model| pubsub::with_session(&replay_scope, || (*update)(msg, model)),
        );

        // Advance session model to the final reconstructed step.
        let final_model = if imported_buf.is_empty() {
            imported_buf.base().clone()
        } else {
            let update = st.update.clone();
            imported_buf
                .reconstruct(imported_buf.len() - 1, &move |msg, model| {
                    pubsub::with_session(&scope, || (*update)(msg, model))
                })
                .unwrap_or_else(|| imported_buf.base().clone())
        };

        {
            let mut e = handle.lock().unwrap_or_else(|e| e.into_inner());
            e.history = imported_buf;
            e.model = final_model;
            e.debug_cursor = None;
        }
        if !debug_resident(&st.store, &sid, &handle).await {
            return too_large();
        }
        axum::http::StatusCode::OK.into_response()
    }

    // ── POST /_ipe/debug/step-to ──────────────────────────────────────────
    // Commit time-travel to an absolute step index N: set the live model to
    // the fold of the first N+1 messages, discard the tail (fork), and update
    // the session's debug cursor to N.
    //
    // Request body: `{"index": N}` — target step (0-indexed in the retained
    // window). Out-of-range N returns 404. The CSRF middleware validates
    // `X-Ipe-Csrf` before this handler runs.
    //
    // Response: `{"body": "<html>", "cursor": N, "total": T}`.
    #[cfg(feature = "debugger")]
    pub(super) async fn step_to_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> axum::response::Response
    where
        Model: RetainedBytes + Clone + PartialEq + Send + 'static,
        Msg: RetainedBytes + Clone + Send + std::fmt::Debug + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Fn(Msg, Model) -> (Model, crate::tea::IpeCmd<Msg>) + Send + Sync + 'static,
        FView: Fn(Model) -> crate::html::Html<Msg> + Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        use axum::response::IntoResponse;
        let body = match strict_json_body(&headers, &body) {
            Ok(body) => body,
            Err(refused) => return refused.into_response(),
        };
        let sid = match sid_from_cookie(&headers, st.mount.base()) {
            Some(s) => s,
            None => {
                return (axum::http::StatusCode::UNAUTHORIZED, "no session").into_response();
            }
        };
        let LiveSession { handle, scope, .. } = match live_session_for(&st.store, &sid).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };
        let Some(index) = body.get("index").and_then(serde_json::Value::as_u64) else {
            return (axum::http::StatusCode::BAD_REQUEST, "missing index").into_response();
        };
        // An index no `usize` holds names no retained step.
        let Ok(requested_n) = usize::try_from(index) else {
            return (axum::http::StatusCode::NOT_FOUND, "step out of range").into_response();
        };
        let (model_at_n, cursor, total) = {
            let mut e = handle.lock().unwrap_or_else(|p| p.into_inner());
            let total = e.history.len();
            let stepped = e.history.step_to(requested_n, &|m, mdl| {
                pubsub::with_session(&scope, || (*st.update)(m, mdl))
            });
            match stepped {
                Some(m) => {
                    e.model = m.clone();
                    e.debug_cursor = Some(requested_n);
                    (m, requested_n, total)
                }
                None => {
                    return (axum::http::StatusCode::NOT_FOUND, "step out of range")
                        .into_response();
                }
            }
        };
        if !debug_resident(&st.store, &sid, &handle).await {
            return too_large();
        }
        // The debugger shows this render, so it becomes the session's current
        // render under a new epoch: the ids in the DOM it shows resolve against
        // its own handler index, never the one it replaced, and the URL it
        // carries is the shown model's.
        let Some((epoch, html_body, route)) =
            commit_debug_render(&handle, &st.page_url, model_at_n, |shown| {
                let mut tree = pubsub::with_session(&scope, || (st.view)(shown));
                assign_ipe_ids(&mut tree, "r");
                style_inject::apply_style_injections(&mut tree);
                tree
            })
        else {
            close_session(&st.store, &sid, Some(&handle), CloseReason::Ended).await;
            return (axum::http::StatusCode::NOT_FOUND, "session not found").into_response();
        };
        // The render it now holds is charged as well as the model it shows.
        if !debug_resident(&st.store, &sid, &handle).await {
            return too_large();
        }
        let resp_json = serde_json::json!({
            "body":   html_body.as_str(),
            "epoch":  epoch.to_token(),
            "cursor": cursor,
            "total":  total,
            "route":  route.path(),
        });
        session_body_response(
            axum::http::StatusCode::OK,
            "application/json",
            &[],
            axum::body::Body::from(resp_json.to_string()),
        )
    }

    // ── POST /_ipe/debug/back ─────────────────────────────────────────────
    // Step the debug cursor backward by one: equivalent to step_to(cur - 1).
    // Clamps to 0 when already at the first step. No request body required.
    //
    // Response: `{"body": "<html>", "cursor": N, "total": T}`.
    #[cfg(feature = "debugger")]
    pub(super) async fn back_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
    ) -> axum::response::Response
    where
        Model: RetainedBytes + Clone + PartialEq + Send + 'static,
        Msg: RetainedBytes + Clone + Send + std::fmt::Debug + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Fn(Msg, Model) -> (Model, crate::tea::IpeCmd<Msg>) + Send + Sync + 'static,
        FView: Fn(Model) -> crate::html::Html<Msg> + Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        use axum::response::IntoResponse;
        let sid = match sid_from_cookie(&headers, st.mount.base()) {
            Some(s) => s,
            None => {
                return (axum::http::StatusCode::UNAUTHORIZED, "no session").into_response();
            }
        };
        let LiveSession { handle, scope, .. } = match live_session_for(&st.store, &sid).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };
        let (model_at_n, cursor, total) = {
            let mut e = handle.lock().unwrap_or_else(|p| p.into_inner());
            let len = e.history.len();
            if len == 0 {
                return (axum::http::StatusCode::NOT_FOUND, "no history").into_response();
            }
            // Cursor starts at the last retained step when not yet set.
            let current = e.debug_cursor.unwrap_or(len - 1);
            let target = current.saturating_sub(1);
            match e.history.step_to(target, &|m, mdl| {
                pubsub::with_session(&scope, || (*st.update)(m, mdl))
            }) {
                Some(m) => {
                    e.model = m.clone();
                    e.debug_cursor = Some(target);
                    (m, target, len)
                }
                None => {
                    return (axum::http::StatusCode::NOT_FOUND, "step out of range")
                        .into_response();
                }
            }
        };
        if !debug_resident(&st.store, &sid, &handle).await {
            return too_large();
        }
        // The debugger shows this render, so it becomes the session's current
        // render under a new epoch: the ids in the DOM it shows resolve against
        // its own handler index, never the one it replaced, and the URL it
        // carries is the shown model's.
        let Some((epoch, html_body, route)) =
            commit_debug_render(&handle, &st.page_url, model_at_n, |shown| {
                let mut tree = pubsub::with_session(&scope, || (st.view)(shown));
                assign_ipe_ids(&mut tree, "r");
                style_inject::apply_style_injections(&mut tree);
                tree
            })
        else {
            close_session(&st.store, &sid, Some(&handle), CloseReason::Ended).await;
            return (axum::http::StatusCode::NOT_FOUND, "session not found").into_response();
        };
        // The render it now holds is charged as well as the model it shows.
        if !debug_resident(&st.store, &sid, &handle).await {
            return too_large();
        }
        let resp_json = serde_json::json!({
            "body":   html_body.as_str(),
            "epoch":  epoch.to_token(),
            "cursor": cursor,
            "total":  total,
            "route":  route.path(),
        });
        session_body_response(
            axum::http::StatusCode::OK,
            "application/json",
            &[],
            axum::body::Body::from(resp_json.to_string()),
        )
    }

    // ── POST /_ipe/debug/forward ──────────────────────────────────────────
    // Step the debug cursor forward by one: equivalent to step_to(cur + 1),
    // clamped to the last retained step. No request body required.
    //
    // Note: after a step_to/back call the tail is discarded, so forward can
    // only reach steps that were not yet truncated. When the cursor is already
    // at the tail this is a no-op (returns the same model).
    //
    // Response: `{"body": "<html>", "cursor": N, "total": T}`.
    #[cfg(feature = "debugger")]
    pub(super) async fn forward_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
    ) -> axum::response::Response
    where
        Model: RetainedBytes + Clone + PartialEq + Send + 'static,
        Msg: RetainedBytes + Clone + Send + std::fmt::Debug + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Fn(Msg, Model) -> (Model, crate::tea::IpeCmd<Msg>) + Send + Sync + 'static,
        FView: Fn(Model) -> crate::html::Html<Msg> + Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        use axum::response::IntoResponse;
        let sid = match sid_from_cookie(&headers, st.mount.base()) {
            Some(s) => s,
            None => {
                return (axum::http::StatusCode::UNAUTHORIZED, "no session").into_response();
            }
        };
        let LiveSession { handle, scope, .. } = match live_session_for(&st.store, &sid).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };
        let (model_at_n, cursor, total) = {
            let mut e = handle.lock().unwrap_or_else(|p| p.into_inner());
            let len = e.history.len();
            if len == 0 {
                return (axum::http::StatusCode::NOT_FOUND, "no history").into_response();
            }
            let current = e.debug_cursor.unwrap_or(len - 1);
            // Clamp: cannot go past the last retained step.
            let target = (current + 1).min(len - 1);
            match e.history.step_to(target, &|m, mdl| {
                pubsub::with_session(&scope, || (*st.update)(m, mdl))
            }) {
                Some(m) => {
                    e.model = m.clone();
                    e.debug_cursor = Some(target);
                    (m, target, len)
                }
                None => {
                    return (axum::http::StatusCode::NOT_FOUND, "step out of range")
                        .into_response();
                }
            }
        };
        if !debug_resident(&st.store, &sid, &handle).await {
            return too_large();
        }
        // The debugger shows this render, so it becomes the session's current
        // render under a new epoch: the ids in the DOM it shows resolve against
        // its own handler index, never the one it replaced, and the URL it
        // carries is the shown model's.
        let Some((epoch, html_body, route)) =
            commit_debug_render(&handle, &st.page_url, model_at_n, |shown| {
                let mut tree = pubsub::with_session(&scope, || (st.view)(shown));
                assign_ipe_ids(&mut tree, "r");
                style_inject::apply_style_injections(&mut tree);
                tree
            })
        else {
            close_session(&st.store, &sid, Some(&handle), CloseReason::Ended).await;
            return (axum::http::StatusCode::NOT_FOUND, "session not found").into_response();
        };
        // The render it now holds is charged as well as the model it shows.
        if !debug_resident(&st.store, &sid, &handle).await {
            return too_large();
        }
        let resp_json = serde_json::json!({
            "body":   html_body.as_str(),
            "epoch":  epoch.to_token(),
            "cursor": cursor,
            "total":  total,
            "route":  route.path(),
        });
        session_body_response(
            axum::http::StatusCode::OK,
            "application/json",
            &[],
            axum::body::Body::from(resp_json.to_string()),
        )
    }

    // ── GET /_ipe/debug/inspect ───────────────────────────────────────────────
    // Read-only structural render of the current session model.
    //
    // Returns `{"model": "<ipe_show>"}` — the datum stringified via
    // `IpeStringify::ipe_show`. Never mutates the model or fires any effect:
    // the transition function is the sole mutation path (make-invalid-states-
    // unrepresentable). `Secret`-bearing fields render as `<redacted>`.
    //
    // Security: GET, read-only — CSRF token not required by method. Session-
    // cookie authentication guards access; the route is dev-build-only
    // (`debugger` feature absent from release artifacts).
    #[cfg(feature = "debugger")]
    pub(super) async fn inspect_handler<Model, Msg, FInit, FUpdate, FView, FSubs>(
        State(st): State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
        headers: axum::http::HeaderMap,
    ) -> axum::response::Response
    where
        Model: Clone + PartialEq + Send + crate::stringify::IpeStringify + 'static,
        Msg: Clone + Send + std::fmt::Debug + 'static,
        FInit: Send + Sync + 'static,
        FUpdate: Send + Sync + 'static,
        FView: Send + Sync + 'static,
        FSubs: Send + Sync + 'static,
    {
        use axum::response::IntoResponse;
        let sid = match sid_from_cookie(&headers, st.mount.base()) {
            Some(s) => s,
            None => {
                return (axum::http::StatusCode::UNAUTHORIZED, "no session").into_response();
            }
        };
        let LiveSession { handle, .. } = match live_session_for(&st.store, &sid).await {
            Ok(live) => live,
            Err(lost) => return lost.into_response(),
        };
        let rendered = {
            let e = handle.lock().unwrap_or_else(|e| e.into_inner());
            crate::debugger::server::inspect_model(&e.model)
        };
        let resp_json = serde_json::json!({ "model": rendered });
        session_body_response(
            axum::http::StatusCode::OK,
            "application/json",
            &[],
            axum::body::Body::from(resp_json.to_string()),
        )
    }
}

/// The address a standalone web app binds, under `IPE_HTTP_BIND` > `Host.bind`
/// > `127.0.0.1`.
///
/// # Errors
///
/// [`StartupRefusal::Bind`] when `IPE_HTTP_BIND` is present but not an IP
/// address.
#[cfg(feature = "web")]
fn web_bind_host() -> Result<crate::app_config::ListenHost, StartupRefusal> {
    crate::app_config::resolve_host_bind().map_err(StartupRefusal::Bind)
}

/// Shared server setup for `web_app` / `web_app_routed`: nested HTTP
/// handlers (`page` / `sse_handler` / `event_handler`), router + bind/serve.
/// The only per-entry difference (the `route_entry`) lives on `state`.
#[cfg(feature = "web")]
async fn serve_web<E, Model, Msg, FInit, FUpdate, FView, FSubs>(
    state: WebState<Model, Msg, FInit, FUpdate, FView, FSubs>,
) -> IpeResult<E, ()>
where
    E: crate::FromIpeError + Send + 'static,
    // IpeStringify: required by inspect_handler for the live-datum GET
    // (`/_ipe/debug/inspect`). Generated Model types always satisfy this bound.
    Model: RetainedBytes + Clone + PartialEq + Send + crate::stringify::IpeStringify + 'static,
    // Debug: forwarded to drive_session for the ipe_web_msg_seconds{name} label.
    // IpeStringify: forwarded to the page handler for debugger overlay labels.
    // Generated Msg types always satisfy all bounds. No serde bound: a `Msg`
    // may carry a `Secret`; export/import go through `state.codec`.
    Msg: RetainedBytes + Clone + Send + std::fmt::Debug + crate::stringify::IpeStringify + 'static,
    FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
{
    // Enable the telemetry SQLite spill when
    // IPE_CONSOLE_DB_PATH is set — the console child reads it via the
    // hub kernels. db-gated; a no-op for live-without-db apps. Enabled
    // BEFORE the console child spawns so early telemetry lands in the spill
    // the child will read.
    #[cfg(feature = "db")]
    crate::telemetry_spill::enable_from_env().await;

    // Observability export pipelines: federation push to a parent ingest
    // (IPE_PARENT_URL) and remote-hub OTLP push (IPE_CONSOLE_HUB).
    // Both env-gated + inert by default. Only available when `http_client`
    // is active: these pipelines make outbound HTTP calls via reqwest.
    #[cfg(all(feature = "web", feature = "http_client"))]
    push_exporter::enable_from_env().await;
    #[cfg(all(feature = "web", feature = "http_client"))]
    hub_exporter::enable_from_env().await;

    // Console precedence: try the pre-built console child +
    // reverse-proxy; fall back to the in-process console when the binary is
    // absent / spawn fails / readiness times out / the gate is closed.
    // Decided HERE (before the router is built) so both the proxy routes and
    // the in-process console routes sit under the same `track` middleware,
    // and the two never collide on `/_ipe/console`.
    // Only when `http_client` is active: the console proxy uses reqwest for
    // the reverse-proxy path. Without it, always use the in-process console.
    //
    // The bind host is resolved once, here, and its listen scope recorded
    // before any console gate reads it: a dev surface exists only while every
    // app listener is loopback.
    let host = match web_bind_host() {
        Ok(host) => crate::server::RecordedHost::record(host),
        Err(cause) => return IpeResult::Err(E::from_ipe_error(cause.into())),
    };
    #[cfg(all(feature = "web", feature = "http_client"))]
    let use_console_proxy = console_proxy::ensure_console_proxy(&state.mount).await;

    // Cloned for the shutdown path's dev-only reload push — the router's
    // `.with_state(state)` takes ownership of `state` below.
    let shutdown_store = state.store.clone();
    let sweep_store = state.store.clone();

    #[cfg(all(feature = "web", feature = "http_client"))]
    let console_proxy_flag = use_console_proxy;
    #[cfg(not(all(feature = "web", feature = "http_client")))]
    let console_proxy_flag = false;

    let app = match build_web_router::<Model, Msg, FInit, FUpdate, FView, FSubs>(
        state,
        console_proxy_flag,
    ) {
        Ok(app) => app,
        Err(cause) => return IpeResult::Err(E::from_ipe_error(cause.into())),
    };
    let grace = match crate::server::shutdown::shutdown_grace() {
        Ok(grace) => grace,
        Err(refusal) => {
            return IpeResult::Err(E::from_ipe_error(crate::error::IpeError::invalid_input(
                format!("Web.tea: {refusal}"),
            )));
        }
    };

    // Port precedence (shared with `Ipe.Http.Server`): the supervisor's
    // relocation var > `IPE_WEB_PORT` (operator) > 8000. A set env layer that
    // is not a port refuses the listen, naming its variable; no layer can
    // yield `0`.
    let default_port = crate::env_registry::web::WEB_DEFAULT_PORT;
    let Some(source) = crate::system::SourcePort::parse(i64::from(default_port)) else {
        return IpeResult::Err(E::from_ipe_error(crate::error::IpeError::invalid_input(
            format!("Web.tea: port {default_port} is not a TCP port in 1..=65535"),
        )));
    };
    let resolved =
        match crate::system::listen_port_from_env(crate::env_registry::web::WEB_PORT, source) {
            Ok(resolved) => resolved,
            Err(refusal) => {
                return IpeResult::Err(E::from_ipe_error(crate::error::IpeError::invalid_input(
                    format!("Web.tea: {refusal}"),
                )));
            }
        };
    // The same host-bind precedence and bind site as the Ipe.Http.Server path
    // (`IPE_HTTP_BIND` > `Host.bind` setting > `127.0.0.1`). `host` is the
    // value resolved and recorded above, before the console gates.
    let port = resolved.port.get();
    let addr = host.addr(port);
    // Armed before the bind, so no accepted connection precedes the owner.
    let armed = match crate::server::shutdown::arm(web_shutdown_plan(shutdown_store), grace) {
        Ok(armed) => armed,
        Err(e) => {
            return IpeResult::Err(E::from_ipe_error(crate::error::IpeError::io(format!(
                "Web.tea: shutdown signals: {}",
                crate::system::scrub_log_controls(&e.to_string())
            ))));
        }
    };
    // Background TTL eviction: sweep idle-expired sessions every 60 s under
    // the armed owner. Persistent backends also prune their checkpoint table
    // in `sweep`.
    let swept = crate::threads::spawn_service(
        "session sweep",
        "the session store's TTL eviction",
        sweep_sessions(
            sweep_store,
            armed.drain(),
            std::time::Duration::from_secs(60),
        ),
    );
    if let Err(refused) = swept {
        return IpeResult::Err(E::from_ipe_error(
            refused.into_error::<crate::error::IpeError>(),
        ));
    }
    // Logs the bind-address line (stderr), and the exposure warning if any.
    let listener = match crate::server::bind_app_listener("web", host, port).await {
        Ok(l) => l,
        Err(crate::server::AppBindError::Admission(refusal)) => {
            return IpeResult::Err(E::from_ipe_error(crate::error::IpeError::invalid_input(
                format!("Web.tea: {refusal}"),
            )));
        }
        Err(crate::server::AppBindError::Jail(refusal)) => {
            return IpeResult::Err(E::from_ipe_error(crate::error::IpeError::invalid_input(
                format!("Web.tea: {refusal}"),
            )));
        }
        Err(crate::server::AppBindError::Bind(e)) => {
            return IpeResult::Err(E::from_ipe_error(
                resolved.bind_refusal("Web.tea", addr, &e),
            ));
        }
    };
    match crate::server::serve_app(listener, app, armed).await {
        Ok(crate::server::shutdown::Stopped { .. }) => {
            // A console child spawned after the plan's teardown is stopped too.
            #[cfg(all(feature = "web", feature = "http_client"))]
            console_proxy::shutdown_console();
            ok_res(())
        }
        Err(e) => IpeResult::Err(E::from_ipe_error(crate::error::IpeError::io(format!(
            "Web.tea: serve: {}",
            crate::system::scrub_log_controls(&e.to_string())
        )))),
    }
}

/// Assemble the fully-layered axum `Router` for a live web app WITHOUT
/// binding a listener. `serve_web` binds this router on the standalone port;
/// the mount path (`Server.mountApp`) nests the same router under a path
/// prefix on the shared server port. `use_console_proxy` is decided by the
/// caller so this stays feature-clean (the caller passes `false` when
/// `http_client` is off).
#[cfg(feature = "web")]
pub(crate) fn build_web_router<Model, Msg, FInit, FUpdate, FView, FSubs>(
    state: WebState<Model, Msg, FInit, FUpdate, FView, FSubs>,
    // Read only when `http_client` is active (the console-proxy arm); the
    // in-process console path ignores it, so it is unused without that feature.
    #[cfg_attr(
        not(all(feature = "web", feature = "http_client")),
        allow(unused_variables)
    )]
    use_console_proxy: bool,
) -> Result<crate::server::ServedRouter, StartupRefusal>
where
    // IpeStringify: required by inspect_handler for the live-datum GET.
    // Generated Model types always satisfy this bound.
    Model: RetainedBytes + Clone + PartialEq + Send + crate::stringify::IpeStringify + 'static,
    // No serde bound: the compiler admits a `Msg` carrying a `Secret`, which has
    // no encoding. The dev-only export/import routes go through `state.codec`.
    Msg: RetainedBytes + Clone + Send + std::fmt::Debug + crate::stringify::IpeStringify + 'static,
    FInit: Fn(req::WebReq) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + Sync + 'static,
    FView: Fn(Model) -> Html<Msg> + Send + Sync + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + Sync + 'static,
{
    use crate::server::{MethodSet, RouteTable};

    // The app's base, parsed once where its state was built: the SSE
    // reconnect strips it from a client route, the widget routes scope to it,
    // and the CSRF and telemetry layers read the app's own context.
    let mount = Arc::clone(&state.mount);
    let sse_base = Arc::new(mount.base().to_decoded().clone());
    // Every environment ceiling the app applies resolves here, so a malformed
    // one refuses the router instead of a request; the per-request sites
    // re-read and refuse that request on their own.
    let body_limit: usize = WEB_MAX_BODY_CEILING
        .read()
        .map_err(StartupRefusal::Ceiling)?;
    web_ttl().map_err(StartupRefusal::Ceiling)?;
    #[cfg(feature = "jwt")]
    crate::app_config::auth_ceilings().map_err(StartupRefusal::Ceiling)?;
    // A requested revocation gate arms every session; a build without the
    // token verifier could bind nothing to it, so it refuses the router.
    crate::app_config::refuse_unbound_web_revocation(cfg!(feature = "jwt"))
        .map_err(StartupRefusal::Auth)?;
    max_sessions().map_err(StartupRefusal::Ceiling)?;
    sse::buffer_capacity().map_err(StartupRefusal::Ceiling)?;
    if let Err(refusal) = client_tuning() {
        return Err(StartupRefusal::Ceiling(refusal.clone()));
    }
    // The framing policy every page carries is parsed here, so a value with no
    // header representation refuses the router; the page path re-checks it.
    crate::telemetry::frame_ancestors_config().map_err(StartupRefusal::FrameAncestors)?;
    // A `DATABASE_URL` or `Db.url` that is set but refused stops the start
    // before a port binds, never at the first request.
    #[cfg(feature = "db-operator")]
    crate::db::check_operator_url_at_start().map_err(StartupRefusal::Database)?;
    let sse_route = MethodSet::GET.on(
        move |st: axum::extract::State<WebState<Model, Msg, FInit, FUpdate, FView, FSubs>>,
              strict: Option<axum::Extension<crate::server::StrictUrl>>,
              headers: axum::http::HeaderMap| {
            handlers::sse_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>(
                st,
                strict,
                headers,
                Arc::clone(&sse_base),
            )
        },
    );

    // Body-size cap on /_ipe/event. axum's DefaultBodyLimit applies
    // before the handler sees the bytes, so an over-sized payload is
    // rejected at the extract layer with 413 Payload Too Large.
    let event_route = MethodSet::POST
        .on(handlers::event_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>)
        .body_limit(body_limit);

    // Inbound `Ipe.Ffi.Js` port route: same body-size cap as `/_ipe/event`, so an
    // over-sized port frame is rejected at the extract layer (413) before the
    // handler's own seal-boundary budget even runs.
    let port_route = MethodSet::POST
        .on(handlers::port_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>)
        .body_limit(body_limit);

    // Content-addressed client JS asset route. The URL is computed once at
    // startup from SHA-256(CLIENT_JS) so the path changes when the file
    // changes, making `Cache-Control: immutable` safe. This route is CSRF-
    // exempt (GET; the CSRF middleware only checks mutating verbs) and open
    // to all (it's a static public asset). It is registered BEFORE the
    // catch-all `/{*path}` route so it is matched first.
    let client_js_route_path = client_js_path(); // e.g. "/_ipe/client.a1b2c3d4e5f6a7b8.js"
    async fn serve_client_js() -> impl axum::response::IntoResponse {
        use axum::http::header;
        (
            [
                (
                    header::CONTENT_TYPE,
                    "application/javascript; charset=utf-8",
                ),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            CLIENT_JS,
        )
    }

    // Serve one content-addressed widget asset / glue module. Same static
    // immutable discipline as `serve_client_js`; the exact bytes here are what
    // the page's SRI pins, so integrity is verified by the browser.
    fn serve_widget_js(body: &'static str) -> impl axum::response::IntoResponse {
        use axum::http::header;
        (
            [
                (
                    header::CONTENT_TYPE,
                    "application/javascript; charset=utf-8",
                ),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            body,
        )
    }

    // Serve the app's worker script. The route answers in every build, so a
    // worker an earlier build installed is always retired; `no-cache` makes
    // the browser revalidate it on every update check, and no cookie is set.
    async fn serve_worker() -> axum::response::Response {
        use axum::http::header;
        use axum::response::IntoResponse;
        crate::server::with_security_headers(
            (
                [
                    (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
                worker::WorkerBody::Retire.source(),
            )
                .into_response(),
            crate::server::response_security_headers(),
        )
    }

    let router = RouteTable::new()
        .route("/_ipe/sse", sse_route)
        .route("/_ipe/event", event_route)
        .route("/_ipe/port", port_route)
        .route(&client_js_route_path, MethodSet::GET.on(serve_client_js))
        // The worker route is root-relative like every route here; a mount
        // strips its base before this router sees the path.
        .route(
            &format!("/{}", crate::server::WORKER_SCRIPT_NAME),
            MethodSet::GET.on(serve_worker),
        );
    // The `Ipe.Ffi.Js` browser port surface (`window.ipe`), served
    // content-addressed with SRI — the same static, immutable discipline as
    // the client core and widget glue. A GET of fixed bytes (no user input),
    // so it is CSRF-exempt by method and open. Registered before the page
    // catch-all so the glue URL hits its static handler.
    #[cfg(feature = "widget-assets")]
    let router = router.route(
        &crate::js_port_glue::port_glue_path(),
        MethodSet::GET.on(|| async { serve_widget_js(crate::js_port_glue::port_glue_js()) }),
    );
    #[cfg(feature = "debugger")]
    let router = router.route(
        "/_ipe/debug/scrub",
        MethodSet::POST.on(handlers::scrub_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>),
    );
    #[cfg(feature = "debugger")]
    let router = router.route(
        "/_ipe/debug/reset",
        MethodSet::POST.on(handlers::reset_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>),
    );
    #[cfg(feature = "debugger")]
    let router = router.route(
        "/_ipe/debug/export",
        MethodSet::GET.on(handlers::export_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>),
    );
    #[cfg(feature = "debugger")]
    let router = router.route(
        "/_ipe/debug/import",
        MethodSet::POST.on(handlers::import_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>),
    );
    #[cfg(feature = "debugger")]
    let router = router.route(
        "/_ipe/debug/step-to",
        MethodSet::POST.on(handlers::step_to_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>),
    );
    #[cfg(feature = "debugger")]
    let router = router.route(
        "/_ipe/debug/back",
        MethodSet::POST.on(handlers::back_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>),
    );
    #[cfg(feature = "debugger")]
    let router = router.route(
        "/_ipe/debug/forward",
        MethodSet::POST.on(handlers::forward_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>),
    );
    #[cfg(feature = "debugger")]
    let router = router.route(
        "/_ipe/debug/inspect",
        MethodSet::GET.on(handlers::inspect_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>),
    );
    // Dev-only appearance-hot-swap control leg. MOUNTED only when the hot
    // overlay is active (flag on AND non-production), so the route is entirely
    // absent from a production build — an appearance patch cannot even be POSTed
    // to a prod server. The handler additionally token-gates each request.
    let router = if literal_table::dev_overlay_active() {
        router.route(
            csrf::HOT_APPEARANCE_PATH,
            MethodSet::POST
                .on(handlers::hot_appearance_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>)
                .body_limit(body_limit),
        )
    } else {
        router
    };
    // Dev-only `update`-arm transition-hot-swap control leg. Guarded IDENTICALLY
    // to `/_ipe/hot-appearance`: MOUNTED only under the same dev overlay gate
    // (flag on AND non-production), token-gated per request, and bounded. A
    // transition patch mutates the server-held Model, so it flows through the
    // total, fail-closed `apply_transition` alone — never arbitrary logic.
    let router = if literal_table::dev_overlay_active() {
        router.route(
            csrf::HOT_TRANSITION_PATH,
            MethodSet::POST
                .on(handlers::hot_transition_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>)
                .body_limit(body_limit),
        )
    } else {
        router
    };
    // Dev-only additive-`Msg`-variant hot-swap control leg. Guarded IDENTICALLY
    // to `/_ipe/hot-transition`: MOUNTED only under the same dev overlay gate
    // (flag on AND non-production), token-gated per request, and bounded. The
    // candidate descriptor drives nothing but the total `is_additive_superset`
    // gate — it is accepted only when it is a proven additive superset of the
    // live `Msg` set, never resolving a handler or mutating the Model.
    let router = if literal_table::dev_overlay_active() {
        router.route(
            csrf::HOT_MSG_PATH,
            MethodSet::POST
                .on(handlers::hot_msg_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>)
                .body_limit(body_limit),
        )
    } else {
        router
    };
    // Dev-only session-`init` hot-swap control leg. Guarded IDENTICALLY to
    // `/_ipe/hot-transition`: MOUNTED only under the same dev overlay gate (flag
    // on AND non-production), token-gated per request, and bounded. An init patch
    // registers a replacement starting-Model datum that drives only the total,
    // fail-closed `apply_init` at SESSION CREATION — never a live session's Model.
    let router = if literal_table::dev_overlay_active() {
        router.route(
            csrf::HOT_INIT_PATH,
            MethodSet::POST
                .on(handlers::hot_init_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>)
                .body_limit(body_limit),
        )
    } else {
        router
    };
    // Dev-only `subscriptions`-entry hot-swap control leg. Guarded IDENTICALLY to
    // `/_ipe/hot-transition`: MOUNTED only under the same dev overlay gate (flag on
    // AND non-production), token-gated per request, and bounded. A sub patch
    // installs a subscription on the server, so it flows through the total,
    // fail-closed `sub_every_hot` alone — never arbitrary logic.
    let router = if literal_table::dev_overlay_active() {
        router.route(
            csrf::HOT_SUBS_PATH,
            MethodSet::POST
                .on(handlers::hot_subs_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>)
                .body_limit(body_limit),
        )
    } else {
        router
    };
    // Dev-only `update`-arm Cmd-wiring hot-swap control leg. Guarded IDENTICALLY
    // to `/_ipe/hot-transition`: MOUNTED only under the same dev overlay gate,
    // token-gated per request, and bounded. A wiring patch selects one of the
    // arm's OWN compiled effects (or none) through the total, fail-closed
    // `select_cmd_hot` — never an out-of-range effect, never an unintended one.
    let router = if literal_table::dev_overlay_active() {
        router.route(
            csrf::HOT_WIRING_PATH,
            MethodSet::POST
                .on(handlers::hot_wiring_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>)
                .body_limit(body_limit),
        )
    } else {
        router
    };
    // Dev-only build-status notification leg. MOUNTED only when the dev banner
    // is active (non-production + banner not disabled + root-mounted). The
    // handler additionally token-gates each request (same `IPE_WATCH_HOT_TOKEN`
    // mechanism as `/_ipe/hot-appearance`). Never reachable in production.
    let router = if watch_banner_active(mount.base().prefix()) {
        router.route(
            csrf::WATCH_STATUS_PATH,
            MethodSet::POST
                .on(handlers::watch_status_handler::<Model, Msg, FInit, FUpdate, FView, FSubs>)
                .body_limit(body_limit),
        )
    } else {
        router
    };
    let mut router = router
        // Observability surface.
        .route("/_ipe/healthz", MethodSet::GET.on(observability::healthz))
        .route("/_ipe/readyz", MethodSet::GET.on(observability::readyz))
        .route(
            "/_ipe/buildinfo",
            MethodSet::GET.on(observability::buildinfo),
        )
        .route("/_ipe/metrics", MethodSet::GET.on(observability::metrics))
        // Observability federation receiver stays on the parent regardless
        // of console mode (sub-apps push telemetry here). Body-capped (reuses
        // the /_ipe/event limit) so an unbounded ingest POST can't exhaust
        // memory before the JSON parse.
        .route(
            "/_ipe/observability/ingest",
            MethodSet::POST.on(console::ingest).body_limit(body_limit),
        );

    // The console + metrics auth gate applies whether or not a console is
    // mounted, so its effective posture/mode/source is always logged once.
    crate::system::emit_runtime_log(
        "console",
        &crate::telemetry::ConsoleAuthResolution::from_env().startup_message(),
    );

    // When `http_client` is active and the pre-built console binary is
    // present, the proxy replaces the in-process console: a child process is
    // spawned and all `/_ipe/console/*` traffic is forwarded to it via
    // reqwest. The child is its own process: its `session store: …` and
    // `reverse-proxy ready` lines report the store and listener it chose.
    #[cfg(all(feature = "web", feature = "http_client"))]
    if use_console_proxy {
        router = console_proxy::proxy_routes(router);
    }

    // The in-process console (`/_ipe/console` + `/_ipe/console/api/*`) is
    // reqwest-free and mounts under `web` alone — no `http_client` required.
    // A web app without an outbound HTTP kernel still serves the developer
    // dashboard. The proxy override above takes precedence when active: when
    // the proxy is live (`use_console_proxy` true) it owns `/_ipe/console`,
    // so we skip this block to avoid duplicate route registration.
    let proxy_active = {
        #[cfg(all(feature = "web", feature = "http_client"))]
        {
            use_console_proxy
        }
        #[cfg(not(all(feature = "web", feature = "http_client")))]
        {
            false
        }
    };
    if !proxy_active && console::gate_allows(&mount) {
        crate::system::emit_runtime_log(
            "console",
            &format!(
                "inline console mounted as Ipe.Web sub-app at /_ipe/console mode={}",
                console::console_auth_mode_label()
            ),
        );
        router = console::mount_inline(router);
    }
    // The console proxy needs `http_client` (outbound reqwest). The
    // in-process console is served under `web` whenever the mount gate
    // allows, so a web app without an outbound HTTP kernel still gets
    // `/_ipe/console`.

    // Custom-element (`CustomElement.node`) assets: one content-addressed route per
    // registered author module + one for the generated registration glue.
    // Each serves a `&'static str` (the bytes interned in the process-global
    // registry at startup) with the same `immutable` discipline as the client
    // asset. Registered BEFORE the `/{*path}` page catch-all so a widget URL
    // hits its static handler, not the page handler. The routes are static
    // public GETs (CSRF-exempt, open) — the served bytes are the exact bytes
    // the page's SRI pins, so a tampered asset makes the browser refuse the
    // module. A widget-free program registers nothing here (no extra routes).
    if widget_assets::has_widgets() {
        // The child router is root-relative: a parent proxy strips the base
        // before forwarding, so routes sit at the root and only the URLs the
        // page and glue carry are built from the app's base.
        let route_root = crate::encoding::MountBase::root();
        for (asset_path, content) in widget_assets::served_assets(widget_assets::registered()) {
            let path = route_root.url_of(&asset_path);
            router = router.route(
                &path,
                MethodSet::GET.on(move || async move { serve_widget_js(content) }),
            );
        }
        let glue_path = route_root.url_of(&widget_assets::glue_path(
            mount.base(),
            widget_assets::WidgetTransport::Server,
        ));
        // The glue body folds in the base-prefixed author URLs, so it is
        // computed once here per mounted app (its base is fixed in its state)
        // and leaked to `'static` for the handler — a bounded allocation sized
        // by the program's widget count, never per-request.
        let glue_body: &'static str = Box::leak(
            widget_assets::glue_js(mount.base(), widget_assets::WidgetTransport::Server)
                .into_boxed_str(),
        );
        router = router.route(
            &glue_path,
            MethodSet::GET.on(move || async move { serve_widget_js(glue_body) }),
        );
    }

    // The install offer's manifest and icon: explicit content-addressed
    // routes, registered before the page catch-alls so they never reach the
    // page handler or touch a session. No offer mounts nothing.
    router = install::mount_routes(router, install::registered(), mount.base());

    // `IPE_WEB_STATIC_DIR`, set by whoever runs the app → serve files at
    // /static/* via ServeDir. The nest outranks the `/{*path}` page catch-all, so
    // a /static/<file> request hits ServeDir, not the page handler (which
    // would return HTML). Inside the nest a `MountTable` re-bases the
    // listener's parse and the URI below `/static` exactly as a `Server.static`
    // mount does, so the static gate judges that parse: a rest the parser
    // could never produce (`/static//x`) is a 404. `strict_serve_dir` admits
    // only a path whose segments are plain names under the host regime, the
    // join re-checked, before `ServeDir` reads it. NOTE: like http.FileServer
    // it FOLLOWS symlinks inside the dir — the dir is operator-controlled
    // (`IPE_WEB_STATIC_DIR`), so that is the intended contract, NOT a
    // confinement guarantee. Absent/empty → no static mount.
    if let Some(dir) = launched_static_dir() {
        router = router.nest_served("/static", web_static_mount(std::path::PathBuf::from(dir))?);
    }

    let router = router
        .route(
            "/",
            MethodSet::GET.on(handlers::page::<Model, Msg, FInit, FUpdate, FView, FSubs>),
        )
        .route(
            "/{*path}",
            MethodSet::GET.on(handlers::page::<Model, Msg, FInit, FUpdate, FView, FSubs>),
        );
    // The layers wrap the router alone: the `Allow` oracle beside it runs no
    // handler, so it needs none of them.
    let app = router.into_served(|router| {
        router
            // Layer order (axum: last `.layer` = outermost): CSRF is INNER of
            // observability::track so a rejected CSRF POST still gets counted +
            // access-logged.
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&mount),
                csrf::csrf_middleware,
            ))
            // Second boundary over every route here (page, SSE, event, port,
            // assets, static): a request that reaches this router without the
            // listener's URL parse is answered with the fixed 500 before CSRF or
            // any handler runs. Inner of `track`, so a refusal is still counted
            // and access-logged.
            .layer(axum::middleware::from_fn(
                crate::server::refuse_unparsed_url,
            ))
            // Every worker script fetch but one of this app's worker route is
            // refused before CSRF or any handler runs, so a static file, a
            // browser-noise file or a page can never be installed as a worker.
            // The router is root-relative, so the admitted base is the root; a
            // parent `Ipe.Http.Server` gates the unstripped path too.
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(crate::server::AdmittedWorkerPaths::of_bases([
                    &crate::encoding::MountBase::root(),
                ])),
                crate::server::refuse_foreign_worker,
            ))
            // Per-request panic recovery: a handler or csrf-mw panic becomes a 500
            // instead of an unwound tokio task that drops the connection with no
            // response. Symmetric with Ipe.Http.Server (server.rs). The Rust thesis
            // is that well-typed Ipê can't panic, so this is the defense-in-depth
            // FLOOR, not the foundation. Placed INNER of `track` (and OUTER of
            // csrf + the route handlers) so the converted 500 returns through
            // track's `next.run().await` normally — track still counts +
            // access-logs + histograms it as status 500
            // recover is innermost; the outer middleware observes the 500). If it
            // were outermost the panic would unwind through track, skipping its
            // post-`next.run` metering. The custom responder classifies + logs the
            // panic SERVER-SIDE (errId, via core::panic_500_body) and returns a 500
            // carrying ONLY the errId — never the panic message (no info leak).
            // Symmetric with Ipe.Http.Server (the body shape is shared in `core`).
            .layer(tower_http::catch_panic::CatchPanicLayer::custom(
                |err: Box<dyn std::any::Any + Send + 'static>| {
                    use axum::response::IntoResponse;
                    (
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        crate::core::panic_500_body(&*err),
                    )
                        .into_response()
                },
            ))
            .layer(axum::middleware::from_fn_with_state(
                mount,
                observability::track,
            ))
            .with_state(state)
    });

    pubsub::mark_web_running();
    WEB_SERVING.store(true, std::sync::atomic::Ordering::Release);
    Ok(app)
}

/// Set once a `Web` router passed its startup checks in this process; never cleared.
#[cfg(feature = "web")]
static WEB_SERVING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether a `Web` app serves in this process.
///
/// While it does, an armed `Auth.verifyToken` that no session or request owns
/// is refused: the credential would bind to nothing a revocation could close.
#[cfg(feature = "web")]
#[must_use]
pub fn web_serving() -> bool {
    WEB_SERVING.load(std::sync::atomic::Ordering::Acquire)
}

/// The session cookie of the app served at `base` from request headers.
///
/// The name is the base-scoped [`cookie_name_for`], so a sub-app reads its own
/// cookie, never the parent's or a sibling mount's.
#[cfg(feature = "web")]
fn sid_from_cookie(
    headers: &axum::http::HeaderMap,
    base: &crate::encoding::MountBase,
) -> Option<String> {
    crate::server::request_cookie(headers, &cookie_name_for(base))
}

// The Ipe.Html `Ffi.callPure "htmlXxx"` kernel wrappers (html_render_,
// html_escape_text_, html_escape_attr_, html_attr_to_string_) now live in the
// standalone top-level `ipe_runtime::html` module (re-exported here via
// `use super::*`), so a non-Web Ipe.Html / Ipe.Ui render doesn't pull this
// server module in.

#[cfg(all(test, feature = "web"))]
mod reload_push_tests {
    use super::*;
    use crate::web::store::{MemoryStore, SessionHandle, SessionStore};
    use std::time::Duration;
    use tokio::sync::mpsc::channel;

    fn handle_with(sse_tx: Option<SseTx>) -> SessionHandle<(), ()> {
        let (tx, _rx) = channel::<()>(1);
        let tree: Html<()> = Html::HText(String::new());
        Arc::new(Mutex::new(SessionEntry {
            model: (),
            rendered: Rendered::first(SessionKeys::distinct(), tree, PageUrl::Unrouted),
            tabs: TabSeqs::default(),
            seq: 0,
            sse_tx,
            msg_tx: tx,
            event_tx: tokio::sync::mpsc::channel(1).0,
            entered_path: None,
            enter_tx: tokio::sync::mpsc::channel(1).0,
            #[cfg(feature = "debugger")]
            history: crate::debugger::RecordBuffer::measured(
                (),
                crate::debugger::DEFAULT_HISTORY_CAP,
            ),
            #[cfg(feature = "debugger")]
            debug_cursor: None,
            liveness: crate::web::SessionLiveness::default(),
            charge: crate::web::budget::Charge::detached(),
            cmds: Arc::new(crate::web::budget::SessionCmds::new()),
            port_life: None,
        }))
    }

    /// Every SSE-attached live session receives exactly ONE `event: reload`
    /// frame; a session with no SSE connection is skipped without panicking.
    #[tokio::test]
    async fn push_reload_to_web_sessions_sends_one_frame_per_web_session() {
        let store_impl: MemoryStore<(), ()> = MemoryStore::new(Duration::from_secs(60));
        let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
        assert!(matches!(
            store_impl.set("with_sse", handle_with(Some(sse_tx))).await,
            crate::web::Installed::Held
        ));
        assert!(matches!(
            store_impl.set("without_sse", handle_with(None)).await,
            crate::web::Installed::Held
        ));
        let store: Arc<dyn SessionStore<(), ()>> = Arc::new(store_impl);

        push_reload_to_web_sessions(&store).await;

        let frame = sse_rx
            .try_recv()
            .expect("the SSE-attached session must receive a reload frame");
        assert_eq!(frame.0, sse::frame("reload", "{}"));
        assert!(
            sse_rx.try_recv().is_err(),
            "exactly one frame per live session, never more"
        );
    }

    /// Without a dev intent the reload push is unreachable; with one it
    /// pushes. The env-driven gate under `ENV=dev` on the release test binary
    /// pushes nothing. (`maybe_push_reload_to_web_sessions` is the exact hook
    /// `serve_web`'s shutdown plan runs right after `mark_draining`, split out
    /// so no real OS signal is needed here.)
    #[tokio::test]
    async fn reload_push_skipped_on_release_under_env_dev() {
        let store_impl: MemoryStore<(), ()> = MemoryStore::new(Duration::from_secs(60));
        let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
        assert!(matches!(
            store_impl.set("s", handle_with(Some(sse_tx))).await,
            crate::web::Installed::Held
        ));
        let store: Arc<dyn SessionStore<(), ()>> = Arc::new(store_impl);

        maybe_push_reload_with(&store, None).await;
        assert!(
            sse_rx.try_recv().is_err(),
            "no dev intent: NO reachable path pushes the reload frame"
        );
        if !cfg!(feature = "dev-posture") {
            crate::system::locked_set_var("ENV", "dev");
            maybe_push_reload_to_web_sessions(&store).await;
            assert!(
                sse_rx.try_recv().is_err(),
                "ENV=dev on a release build must not push the reload frame"
            );
            crate::system::locked_remove_var("ENV");
        }

        let dev = crate::telemetry::test_dev_intent();
        maybe_push_reload_with(&store, Some(&dev)).await;
        assert!(
            sse_rx.try_recv().is_ok(),
            "a dev intent pushes the reload frame"
        );
    }
}

#[cfg(all(test, feature = "web"))]
mod hot_appearance_push_tests {
    //! Applying an appearance patch to the running app re-renders
    //! `view(currentModel)` from the CURRENT Model (never through `update`) and
    //! pushes the resulting VDOM diff over the existing SSE `patches` channel —
    //! with the flag off, no frame is produced.
    use super::*;
    use crate::web::literal_table;
    use crate::web::literal_table::overlay_test_lock as guard;
    use crate::web::store::{MemoryStore, SessionHandle, SessionStore};
    use std::time::Duration;

    // The app view: an `i64` counter Model rendered into a div whose `style`
    // reads the hot-swappable padding literal from a per-view `LiteralTable`.
    // The counter appears as static text so the diff distinguishes a Model
    // change (text) from an appearance change (style value).
    const PADDING_DEFAULTS: &[&str] = &["padding: 12px"];
    fn app_view(count: i64) -> Html<()> {
        let t = LiteralTable::from_defaults(PADDING_DEFAULTS);
        Html::HElement(
            "div".to_string(),
            vec![Attribute::Attr("style".to_string(), t.get(0).to_string())],
            vec![Html::HText(format!("count: {count}"))],
        )
    }

    fn session_with_current_view(count: i64, sse_tx: Option<SseTx>) -> SessionHandle<i64, ()> {
        let mut tree = app_view(count);
        assign_ipe_ids(&mut tree, "r");
        style_inject::apply_style_injections(&mut tree);
        let (msg_tx, _rx) = mpsc::channel::<()>(1);
        Arc::new(Mutex::new(SessionEntry {
            model: count,
            rendered: Rendered::first(SessionKeys::distinct(), tree, PageUrl::Unrouted),
            tabs: TabSeqs::default(),
            seq: 0,
            sse_tx,
            msg_tx,
            event_tx: tokio::sync::mpsc::channel(1).0,
            entered_path: None,
            enter_tx: tokio::sync::mpsc::channel(1).0,
            #[cfg(feature = "debugger")]
            history: crate::debugger::RecordBuffer::measured(
                count,
                crate::debugger::DEFAULT_HISTORY_CAP,
            ),
            #[cfg(feature = "debugger")]
            debug_cursor: None,
            liveness: crate::web::SessionLiveness::default(),
            charge: crate::web::budget::Charge::detached(),
            cmds: Arc::new(crate::web::budget::SessionCmds::new()),
            port_life: None,
        }))
    }

    #[allow(clippy::expect_used)] // test helper — panic on bad fixture is correct
    fn parse_patch_frame(frame: &str) -> serde_json::Value {
        // frame = "event: patches\ndata: <json>\n\n"; recover the json line.
        let data = frame
            .lines()
            .find_map(|l| l.strip_prefix("data: "))
            .expect("a patches frame carries a data line");
        serde_json::from_str(data).expect("the patches frame data is JSON")
    }

    // Run an async test body on a fresh current-thread runtime while holding the
    // process-global overlay guard in SYNC scope, so the guard never crosses an
    // await point (the overlay statics are the shared state being serialised).
    #[allow(clippy::expect_used)] // test helper — runtime build failure is a test environment issue
    fn with_overlay_serialised<F: std::future::Future<Output = ()>>(body: impl FnOnce() -> F) {
        let _g = guard();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime must build for the test");
        rt.block_on(body());
        literal_table::clear_dev_overlay_for_test();
        literal_table::set_dev_overlay_active_for_test(None);
    }

    /// Flag ON: applying a padding patch to a running session re-renders from
    /// the CURRENT Model and pushes a VDOM diff reflecting the new literal; the
    /// Model is left unchanged (one render, no `update`).
    #[test]
    fn patch_re_renders_current_model_and_pushes_diff() {
        with_overlay_serialised(|| async {
            literal_table::set_dev_overlay_active_for_test(Some(true));
            literal_table::clear_dev_overlay_for_test();

            let store_impl: MemoryStore<i64, ()> = MemoryStore::new(Duration::from_secs(60));
            let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
            // A non-initial Model, to prove the re-render uses the CURRENT Model.
            assert!(matches!(
                store_impl
                    .set("live", session_with_current_view(7, Some(sse_tx)))
                    .await,
                crate::web::Installed::Held
            ));
            let store: Arc<dyn SessionStore<i64, ()>> = Arc::new(store_impl);
            let view: Arc<fn(i64) -> Html<()>> = Arc::new(app_view);

            let defaults: Vec<String> = PADDING_DEFAULTS.iter().map(|s| (*s).to_string()).collect();
            apply_literal_patch_to_web_sessions(
                &store,
                &view,
                &defaults,
                vec![(0, "padding: 16px".to_string())],
            )
            .await;

            let frame = sse_rx
                .try_recv()
                .expect("an SSE-attached session must receive a patches frame");
            let json = parse_patch_frame(&frame.0);
            let dump = json.to_string();
            assert!(
                dump.contains("padding: 16px"),
                "the pushed diff must carry the new literal value: {dump}"
            );
            assert!(
                !dump.contains("padding: 12px"),
                "the old literal must be gone from the diff: {dump}"
            );
            // The diff is strictly flatter than a general VDOM diff: an
            // appearance hot-swap touches only the style attribute value at a
            // fixed id, never the text (the Model-derived `count: N`) or
            // structure. The absence of a `text`/`html` patch is the proof the
            // Model was NOT advanced — the re-render used the current Model,
            // whose text is identical to last_view.
            assert!(
                !dump.contains("\"text\"") && !dump.contains("\"html\""),
                "an appearance hot-swap emits only the value delta, no structure patch: {dump}"
            );
            let model_after = store
                .get("live")
                .await
                .map(|h| h.lock().unwrap_or_else(|e| e.into_inner()).model)
                .expect("session still present");
            assert_eq!(model_after, 7, "a hot-swap must not advance the Model");
        });
    }

    /// An appearance re-render commits like any other render: it mints a new
    /// epoch, its frame names the epochs it moved between, and the epoch the
    /// client held stays resolvable in the history.
    #[test]
    #[allow(clippy::expect_used)] // the session and the frame are fixtures
    fn patch_commit_mints_an_epoch_and_keeps_the_previous_one() {
        with_overlay_serialised(|| async {
            literal_table::set_dev_overlay_active_for_test(Some(true));
            literal_table::clear_dev_overlay_for_test();

            let store_impl: MemoryStore<i64, ()> = MemoryStore::new(Duration::from_secs(60));
            let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
            let handle = session_with_current_view(7, Some(sse_tx));
            let before = handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .rendered
                .epoch();
            assert!(matches!(
                store_impl.set("live", handle.clone()).await,
                crate::web::Installed::Held
            ));
            let store: Arc<dyn SessionStore<i64, ()>> = Arc::new(store_impl);
            let view: Arc<fn(i64) -> Html<()>> = Arc::new(app_view);

            let defaults: Vec<String> = PADDING_DEFAULTS.iter().map(|s| (*s).to_string()).collect();
            apply_literal_patch_to_web_sessions(
                &store,
                &view,
                &defaults,
                vec![(0, "padding: 16px".to_string())],
            )
            .await;

            let frame = sse_rx
                .try_recv()
                .expect("an SSE-attached session must receive a patches frame");
            let json = parse_patch_frame(&frame.0);
            let e = handle.lock().unwrap_or_else(|e| e.into_inner());
            let after = e.rendered.epoch();
            assert_ne!(after, before, "an appearance commit must mint a new epoch");
            let from = before.to_token();
            let to = after.to_token();
            assert_eq!(
                json.get("from").and_then(serde_json::Value::as_str),
                Some(from.as_str())
            );
            assert_eq!(
                json.get("to").and_then(serde_json::Value::as_str),
                Some(to.as_str())
            );
            assert_eq!(
                e.rendered.resolve(&before, "r", "click", &[]),
                Ok(None),
                "the previous epoch stays in the history"
            );
        });
    }

    /// Flag OFF: the apply path is inert — it registers nothing and pushes NO
    /// frame, so no `literal-patch`-derived diff is ever produced.
    #[test]
    fn patch_is_inert_when_flag_off() {
        with_overlay_serialised(|| async {
            literal_table::set_dev_overlay_active_for_test(Some(false));
            literal_table::clear_dev_overlay_for_test();

            let store_impl: MemoryStore<i64, ()> = MemoryStore::new(Duration::from_secs(60));
            let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
            assert!(matches!(
                store_impl
                    .set("live", session_with_current_view(3, Some(sse_tx)))
                    .await,
                crate::web::Installed::Held
            ));
            let store: Arc<dyn SessionStore<i64, ()>> = Arc::new(store_impl);
            let view: Arc<fn(i64) -> Html<()>> = Arc::new(app_view);

            let defaults: Vec<String> = PADDING_DEFAULTS.iter().map(|s| (*s).to_string()).collect();
            apply_literal_patch_to_web_sessions(
                &store,
                &view,
                &defaults,
                vec![(0, "padding: 16px".to_string())],
            )
            .await;

            assert!(
                sse_rx.try_recv().is_err(),
                "flag off: the apply path must push no frame at all"
            );
        });
    }
}

#[cfg(all(test, feature = "web"))]
mod dev_banner_tests {
    use super::dev_console_banner;

    #[test]
    fn banner_byte_matches_go_dev_banner_markup() {
        // Same id, target/rel/title, monospace blue style, `&#128269;` ENTITY
        // (not a literal emoji). The banner renders only under a dev surface.
        let surface = crate::telemetry::test_dev_surface();
        let b = crate::telemetry::dev_console_banner_with("", Some(&surface));
        let expected = "<a id=\"__ipe-dev-console\" href=\"/_ipe/console\" target=\"_blank\" \
            rel=\"noopener\" title=\"Ipe Console (dev only)\" \
            style=\"position:fixed;right:12px;bottom:12px;z-index:2147483646;\
            font:12px/1.4 ui-monospace,Menlo,monospace;\
            background:#1c2027;color:#7eb6ff;\
            border:1px solid #353b46;border-radius:6px;\
            padding:6px 10px;text-decoration:none;\
            box-shadow:0 2px 8px rgba(0,0,0,0.4);\">\
            &#128269; Console</a>";
        assert_eq!(b, expected, "dev console banner must match golden");
        assert!(
            !b.contains("🔍"),
            "must use the &#128269; entity, not a literal emoji"
        );
    }

    #[test]
    fn banner_suppressed_for_subapp() {
        // A non-empty base = sub-app (e.g. the console child) → no recursive link.
        assert_eq!(dev_console_banner("/_ipe/console"), "");
    }
}

#[cfg(all(test, feature = "web"))]
mod duration_parse_tests {
    use super::{WEB_TTL, web_ttl};
    use crate::system::{locked_remove_var, locked_set_var};
    use std::time::Duration;

    fn ttl_with(raw: &str) -> Result<Duration, crate::system::EnvCeilingRefusal> {
        locked_set_var("IPE_WEB_TTL", raw);
        let resolved = web_ttl();
        locked_remove_var("IPE_WEB_TTL");
        resolved
    }

    #[test]
    fn the_web_ttl_honours_the_duration_contract() {
        crate::system::assert_env_duration_contract(WEB_TTL);
    }

    #[test]
    fn duration_formats_and_bare_seconds() {
        for (raw, secs) in [
            ("1800", 1800),
            ("30m", 1800),
            ("1h", 3600),
            ("24h", 86_400),
            ("90s", 90),
            ("1h30m", 5400),
            ("45m", 2700),
            ("34560000", 34_560_000),
            ("9600h", 34_560_000),
        ] {
            assert_eq!(ttl_with(raw), Ok(Duration::from_secs(secs)), "{raw:?}");
        }
        assert_eq!(
            web_ttl(),
            Ok(Duration::from_secs(1800)),
            "absent is the default"
        );
    }

    #[test]
    fn a_malformed_ttl_is_refused_never_defaulted() {
        for raw in [
            "",
            "abc",
            "1d",
            "1h30",
            "m",
            "-5m",
            "0",
            "0s",
            "0h0m",
            " 1h",
            "1h ",
            "30m1h",
            "1m1m",
            "34560001",
            "9601h",
            "99999999999999999999",
        ] {
            let outcome = ttl_with(raw);
            assert!(
                outcome.as_ref().is_err_and(|r| r.name() == "IPE_WEB_TTL"),
                "{raw:?} must be refused naming IPE_WEB_TTL, got {outcome:?}"
            );
        }
    }
}

#[cfg(all(test, feature = "web"))]
mod request_is_https_tests {
    use super::request_is_https_with_trust;

    #[test]
    fn ignored_without_trust_opt_in() {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(
            !request_is_https_with_trust(&h, false),
            "must ignore X-Forwarded-Proto without IPE_TRUSTED_PROXY opt-in"
        );
    }

    #[test]
    fn honoured_when_trusted() {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(request_is_https_with_trust(&h, true));

        let mut h2 = axum::http::HeaderMap::new();
        h2.insert("x-forwarded-proto", "http".parse().unwrap());
        assert!(!request_is_https_with_trust(&h2, true));
    }

    #[test]
    fn missing_header_is_not_https() {
        let h = axum::http::HeaderMap::new();
        assert!(!request_is_https_with_trust(&h, true));
    }
}

#[cfg(all(test, feature = "web"))]
mod canonical_redirect_handler_tests {
    //! The page handler redirects a GET/HEAD for a non-canonical spelling of a
    //! routed page to its canonical path (308) before any session work: no
    //! cookie, no `init`, a same-origin relative `Location` under the base.

    use super::*;
    use crate::web::req::WebReq;
    use crate::web::route::{RenderArg, RenderRefusal, Route, RoutePath, render_route};
    use crate::web::store::MemoryStore;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::routing::get;
    use serde::{Deserialize, Serialize};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tower::ServiceExt; // oneshot

    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    struct Model {
        page: u8,
    }
    impl crate::retained::RetainedBytes for Model {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    impl crate::stringify::IpeStringify for Model {
        fn ipe_show(&self) -> String {
            format!("Model {{ page: {} }}", self.page)
        }
    }

    #[derive(Clone, Debug, PartialEq)]
    enum Page {
        Home,
        About,
        Slug(String),
    }

    fn routes() -> Vec<Route<Page>> {
        vec![
            Route::new("/", |_| Some(Page::Home)),
            Route::new("/about", |_| Some(Page::About)),
            Route::new("/:slug", |p| p.first().cloned().map(Page::Slug)),
        ]
    }

    fn render(page: &Page) -> Result<RoutePath, RenderRefusal> {
        match page {
            Page::Home => render_route(&routes(), 0, &[]),
            Page::About => render_route(&routes(), 1, &[]),
            Page::Slug(s) => render_route(&routes(), 2, &[RenderArg::Text(s)]),
        }
    }

    static INIT_RUNS: AtomicUsize = AtomicUsize::new(0);

    fn init(_req: WebReq) -> (Model, IpeCmd<()>) {
        INIT_RUNS.fetch_add(1, Ordering::SeqCst);
        (Model { page: 0 }, IpeCmd::None)
    }
    fn update(_msg: (), model: Model) -> (Model, IpeCmd<()>) {
        (model, IpeCmd::None)
    }
    fn view(_model: Model) -> Html<()> {
        Html::HText(String::new())
    }
    fn subs(_model: Model) -> IpeSub<()> {
        IpeSub::None
    }

    type Init = fn(WebReq) -> (Model, IpeCmd<()>);
    type Update = fn((), Model) -> (Model, IpeCmd<()>);
    type View = fn(Model) -> Html<()>;
    type Subs = fn(Model) -> IpeSub<()>;

    fn make_router() -> Router {
        make_router_at(crate::web::MountContext::Root)
    }

    fn make_router_at(mount: crate::web::MountContext) -> Router {
        static HOME: Page = Page::Home;
        let RoutedResolvers {
            route_entry,
            param_resolver,
            route_matched,
            page_url,
        } = routed_resolvers(
            routes(),
            Page::Home,
            |_page: Page, model: Model| (model, IpeCmd::None),
            |_model: &Model| &HOME,
            render,
            mount.base().encoded(),
        );
        let state: WebState<Model, (), Init, Update, View, Subs> = WebState {
            store: Arc::new(MemoryStore::<Model, ()>::new(Duration::from_secs(60)))
                as Arc<dyn store::SessionStore<Model, ()>>,
            init: Arc::new(init),
            update: Arc::new(update),
            view: Arc::new(view),
            subs: Arc::new(subs),
            route_entry,
            param_resolver,
            route_matched,
            page_url,
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(mount),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            )),
        };
        crate::server::behind_listener(
            Router::new()
                .fallback(get(handlers::page::<Model, (), Init, Update, View, Subs>))
                .with_state(state),
        )
    }

    #[allow(clippy::expect_used)] // test helper: request build and router failure are environment issues
    async fn send(method: &str, uri: &str) -> axum::response::Response {
        send_to(make_router(), method, uri).await
    }

    #[allow(clippy::expect_used)] // test helper: request build and router failure are environment issues
    async fn send_to(router: Router, method: &str, uri: &str) -> axum::response::Response {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .expect("build request");
        router.oneshot(req).await.expect("router responds")
    }

    fn location(resp: &axum::response::Response) -> Option<String> {
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    #[allow(clippy::expect_used)] // test helper: an in-memory body read cannot fail
    async fn body_len(resp: axum::response::Response) -> usize {
        axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("body")
            .len()
    }

    /// A 308 carries the canonical `Location`, no cookie and no body, and
    /// runs no `init`; GET and HEAD agree.
    #[tokio::test]
    async fn non_canonical_get_and_head_redirect_before_init() {
        let before = INIT_RUNS.load(Ordering::SeqCst);
        for method in ["GET", "HEAD"] {
            let resp = send(method, "/about/?x=1").await;
            assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT, "{method}");
            assert_eq!(
                location(&resp).as_deref(),
                Some("/about?x=1"),
                "{method}: query kept"
            );
            assert!(
                resp.headers().get(header::SET_COOKIE).is_none(),
                "{method}: a redirect mints no cookie"
            );
            assert_eq!(body_len(resp).await, 0, "{method}: a redirect has no body");
        }
        assert_eq!(INIT_RUNS.load(Ordering::SeqCst), before, "no init ran");
    }

    /// The canonical spelling is served, not redirected.
    #[tokio::test]
    async fn canonical_get_is_served() {
        let resp = send("GET", "/about").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(location(&resp).is_none());
    }

    /// An escape the route decodes redirects to the canonical encoding, and a
    /// redirect never leaves the origin: `Location` is one `/` then a non-`/`.
    #[tokio::test]
    async fn redirect_location_is_same_origin_relative() {
        let resp = send("GET", "/%2f%2fevil.com").await;
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(location(&resp).as_deref(), Some("/%2F%2Fevil.com"));
        for raw in ["//evil.com", "/%5c%5cevil.com", "/%2f%2fevil.com", "///"] {
            let resp = send("GET", raw).await;
            if let Some(loc) = location(&resp) {
                let bytes = loc.as_bytes();
                assert!(
                    bytes.first() == Some(&b'/') && !matches!(bytes.get(1), Some(b'/' | b'\\')),
                    "{raw}: Location {loc} must be same-origin relative"
                );
            }
        }
    }

    /// Under a base path the redirect targets the base plus the canonical path.
    #[tokio::test]
    #[allow(clippy::expect_used)] // `/app` is a grammar base
    async fn redirect_targets_the_base() {
        let mount = crate::web::MountContext::standalone(Some("/app")).expect("a grammar base");
        let resp = send_to(make_router_at(mount), "GET", "/about/").await;
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(location(&resp).as_deref(), Some("/app/about"));
    }
}

#[cfg(all(test, feature = "web"))]
mod base_path_tests {
    use super::{
        Html, MountContext, RenderEpoch, Rendered, SessionKeys, client_js_path, cookie_name_for,
        cookie_name_with, cookie_path_for, render_page_full,
    };
    use crate::encoding::MountBase;

    /// A standalone base is taken as given: unset, empty and `/` are the root,
    /// a grammar base is a proxied child, and a value the grammar refuses (a
    /// trailing `/`, a missing leading `/`, padding, a cookie or HTML
    /// metacharacter) refuses the start instead of being repaired.
    #[test]
    fn standalone_base_is_parsed_never_normalised() {
        for root in [None, Some(""), Some("/")] {
            assert_eq!(
                MountContext::standalone(root),
                Ok(MountContext::Root),
                "{root:?}"
            );
        }
        assert!(matches!(
            MountContext::standalone(Some("/billing")),
            Ok(MountContext::ProxiedChild { ref base }) if base.prefix() == "/billing"
        ));
        for bad in [
            "/billing/",
            "billing",
            "  /billing",
            "/a;b",
            "/a\"b",
            "/a<b",
            "/a?b",
            "/a#b",
            "/a\u{fffd}",
        ] {
            assert!(
                matches!(
                    MountContext::standalone(Some(bad)),
                    Err(super::StartupRefusal::MountBase { ref base, .. }) if base.raw() == bad
                ),
                "{bad:?} must refuse the start"
            );
        }
    }

    #[test]
    #[allow(clippy::expect_used)] // the bases are grammar bases
    fn cookie_name_is_ipe_sid_at_root_distinct_under_base() {
        let root = MountBase::root();
        let console = MountBase::parse("/_ipe/console").expect("a grammar base");
        // Plain-http dev: the root cookie keeps its plain name.
        assert_eq!(cookie_name_with(&root, false).text(), "ipe_sid");
        assert_eq!(cookie_name_with(&root, true).text(), "__Host-ipe_sid");
        // Distinct from the parent's `ipe_sid` so the proxied child can't clobber it.
        for secure in [false, true] {
            assert_eq!(
                cookie_name_with(&console, secure).text(),
                "ipe_sid_2F_5Fipe_2Fconsole"
            );
        }
        assert_eq!(
            cookie_name_for(&console).text(),
            "ipe_sid_2F_5Fipe_2Fconsole"
        );
    }

    /// Bases the old alphanumeric map folded onto one name get distinct session
    /// cookies, so co-mounted apps never read each other's session.
    #[test]
    #[allow(clippy::expect_used)] // the bases are grammar bases
    fn session_cookie_names_are_distinct_per_base() {
        let names: Vec<_> = ["/a-b", "/a_b", "/a/b", "/a.b", "/a~b"]
            .into_iter()
            .map(|raw| cookie_name_for(&MountBase::parse(raw).expect("a grammar base")))
            .collect();
        for (i, a) in names.iter().enumerate() {
            for b in names.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
    }

    // A release binary under `ENV=dev` still names its root session cookie
    // `__Host-`: it is always `Secure`.
    #[cfg(not(feature = "dev-posture"))]
    #[test]
    fn session_cookie_host_prefixed_on_release_under_env_dev() {
        crate::system::locked_set_var("ENV", "dev");
        assert!(super::csrf::cookies_secure());
        assert_eq!(cookie_name_for(&MountBase::root()).text(), "__Host-ipe_sid");
        crate::system::locked_remove_var("ENV");
    }

    #[test]
    #[allow(clippy::expect_used)] // `/_ipe/console` is a grammar base
    fn cookie_path_scopes_to_base() {
        assert_eq!(cookie_path_for(&MountBase::root()), "/");
        // Scoped → the cookie is never sent to the parent's own routes.
        let console = MountBase::parse("/_ipe/console").expect("a grammar base");
        assert_eq!(cookie_path_for(&console), "/_ipe/console");
    }

    /// The typed session line keeps the exact bytes of the hand-formatted one,
    /// so an existing browser session cookie is replaced, never duplicated.
    #[test]
    fn session_set_cookie_keeps_the_session_line_bytes() {
        let headers = axum::http::HeaderMap::new();
        let ttl = std::time::Duration::from_secs(1800);
        let secure = if super::csrf::cookies_secure() {
            "; Secure"
        } else {
            ""
        };
        let same_site = if super::csrf::frame_ancestors().is_some() {
            "None"
        } else {
            "Lax"
        };
        let base = MountBase::root();
        let expected = format!(
            "{}=0f3a-sid; Path={}; HttpOnly; SameSite={same_site}{secure}; Max-Age={}",
            cookie_name_for(&base),
            cookie_path_for(&base),
            ttl.as_secs()
        );
        assert_eq!(
            super::session_set_cookie("0f3a-sid", &base, &headers, ttl).as_str(),
            expected
        );
    }

    #[test]
    fn render_page_threads_base_into_meta_and_boot_block() {
        let root = page(
            "sid1",
            &crate::encoding::MountBase::root(),
            &page_epoch(),
            "deadbeef",
        );
        assert!(root.contains("<meta name=\"ipe-base\" content=\"\">"));
        assert_eq!(boot_str(&root, "/base").as_deref(), Some(""));

        let sub = page("sid1", &console_base(), &page_epoch(), "deadbeef");
        assert!(sub.contains("<meta name=\"ipe-base\" content=\"/_ipe/console\">"));
        assert_eq!(boot_str(&sub, "/base").as_deref(), Some("/_ipe/console"));
    }

    #[test]
    fn render_page_emits_external_client_script_with_sri() {
        let epoch = page_epoch();
        let root = page("sid1", &crate::encoding::MountBase::root(), &epoch, "tok1");
        // Per-session values ride the boot data block, never a script literal.
        assert_eq!(boot_str(&root, "/sid").as_deref(), Some("sid1"));
        assert_eq!(boot_str(&root, "/epoch"), Some(epoch.to_token()));
        assert_eq!(boot_str(&root, "/csrf").as_deref(), Some("tok1"));
        assert!(!root.contains("window.__IPE_"), "{root}");
        // CLIENT_JS body must NOT be inlined.
        assert!(!root.contains("var __ipeSid"));
        // External script tag with content-addressed src.
        assert!(root.contains("<script src=\"/_ipe/client."));
        assert!(root.contains(".js\" integrity=\"sha256-"));
        assert!(root.contains("crossorigin=\"anonymous\">"));
        // SRI attribute is present and non-empty.
        assert!(root.contains("integrity=\"sha256-"));
    }

    #[test]
    fn render_page_sub_app_prefixes_client_src() {
        let sub = page("sid1", &console_base(), &page_epoch(), "tok1");
        // External script src must carry the base prefix.
        assert!(root_or_sub_has_prefixed_client_src(&sub, "/_ipe/console"));
    }

    /// Every `<script>` the live shell emits is external or an inert JSON block.
    #[test]
    fn page_has_no_inline_executable_script() {
        for base in [crate::encoding::MountBase::root(), console_base()] {
            let html = page("sid1", &base, &page_epoch(), "tok1");
            assert_eq!(inline_executable_scripts(&html), Vec::<String>::new());
            assert_eq!(html.matches("type=\"application/json\"").count(), 1);
        }
    }

    /// The debugger shell renders through the same builder: no inline script.
    #[cfg(feature = "debugger")]
    #[test]
    #[allow(clippy::expect_used)] // the default tuning resolves in a clean test env
    fn page_with_overlay_has_no_inline_executable_script() {
        let html = super::render_page_full_with_overlay(
            "sid1",
            &crate::encoding::MountBase::root(),
            "<b>x</b>",
            &page_epoch(),
            &crate::dom::PageUrl::Unrouted,
            "tok1",
            "<div data-ipe-debugger></div>",
        )
        .expect("the page builds");
        assert!(html.contains("<div data-ipe-debugger></div>"));
        assert_eq!(inline_executable_scripts(&html), Vec::<String>::new());
        assert_eq!(boot_str(&html, "/sid").as_deref(), Some("sid1"));
    }

    /// Text that ends a script element, opens a comment, closes a CDATA section
    /// or terminates a JavaScript line, if it reached the page unescaped.
    const HOSTILE: &str =
        "</script><script>alert(1)</script><!-- ]]> --> \u{2028}\u{2029} &amp; </SCRIPT >";

    /// Hostile boot values neither break out of the block nor change its value.
    #[test]
    #[allow(clippy::expect_used)] // a serializable struct of strings and integers
    fn boot_block_escapes_breakout() {
        let tuning = super::ClientTuning::from([("RETRY_BASE_MS", 1)]);
        let block = super::boot_block(&super::BootConfig {
            sid: HOSTILE,
            epoch: HOSTILE.to_string(),
            base: HOSTILE,
            csrf: HOSTILE,
            route: Some(HOSTILE),
            cfg: super::ClientConfig {
                banner_enabled: true,
                swap_toast: false,
                tuning: &tuning,
                msg_reconnecting: HOSTILE,
                msg_updated: HOSTILE,
                msg_offline: HOSTILE,
            },
            frame_origins: vec![HOSTILE.to_owned()],
            frame_grants: Vec::new(),
            escape_popups: true,
        })
        .expect("the block serializes");
        let body = block
            .strip_prefix(boot_open_tag().as_str())
            .and_then(|rest| rest.strip_suffix("</script>"));
        assert!(body.is_some(), "the block is one element: {block}");
        let Some(body) = body else { return };
        for raw in ["<", ">", "&", "\u{2028}", "\u{2029}"] {
            assert!(!body.contains(raw), "{raw:?} reached the block raw: {body}");
        }
        let parsed: serde_json::Value = serde_json::from_str(body).expect("the block is JSON");
        for path in [
            "/sid",
            "/epoch",
            "/base",
            "/csrf",
            "/route",
            "/cfg/msgReconnecting",
            "/cfg/msgUpdated",
            "/cfg/msgOffline",
        ] {
            assert_eq!(
                parsed.pointer(path).and_then(serde_json::Value::as_str),
                Some(HOSTILE),
                "{path} must round-trip"
            );
        }
    }

    /// A refused tuning value refuses the page; it never boots on defaults.
    #[test]
    fn refused_tuning_refuses_the_page() {
        let [(_, ceiling), ..] = super::CLIENT_TUNING_CEILINGS;
        let refused = ceiling.parse(Ok("not-a-count".to_string()));
        assert!(refused.is_err(), "a non-decimal value is refused");
        let Err(refusal) = refused else { return };
        let page = super::render_live_page(
            Err(&refusal),
            None,
            "sid1",
            &crate::encoding::MountBase::root(),
            "<b>x</b>",
            &page_epoch(),
            &crate::dom::PageUrl::Unrouted,
            "tok1",
            "",
        );
        assert_eq!(page, Err(super::BootRefusal::TuningRefused));
    }

    /// A hostile sid and CSRF token leave the whole page's script set unchanged.
    #[test]
    fn hostile_session_values_do_not_change_page_parse() {
        let html = page(
            HOSTILE,
            &crate::encoding::MountBase::root(),
            &page_epoch(),
            HOSTILE,
        );
        assert_eq!(inline_executable_scripts(&html), Vec::<String>::new());
        assert_eq!(
            html.matches("</script>").count(),
            html.matches("<script").count()
        );
        assert_eq!(boot_str(&html, "/sid").as_deref(), Some(HOSTILE));
        assert_eq!(boot_str(&html, "/csrf").as_deref(), Some(HOSTILE));
    }

    /// The keys `client.js` requires at each level of the boot block are exactly
    /// the keys the server writes there.
    ///
    /// The client refuses to boot on a missing key, so a key the server drops
    /// or renames while the client still requires it would refuse every page;
    /// a key the server adds that the client never reads is dead data. Each
    /// level is compared as a set, in both directions.
    #[test]
    #[allow(clippy::expect_used)] // the default tuning resolves in a clean test env
    fn client_requires_exactly_the_boot_fields() {
        let js = super::CLIENT_JS;
        let required = |name: &str| -> std::collections::BTreeSet<String> {
            let list = js_string_array(js, name);
            assert!(list.is_some(), "client.js declares `{name}`");
            list.unwrap_or_default().into_iter().collect()
        };
        let html = page(
            "sid1",
            &crate::encoding::MountBase::root(),
            &page_epoch(),
            "t",
        );
        let boot = boot_of(&html).expect("the page carries a boot block");
        let keys_at = |pointer: &str| -> std::collections::BTreeSet<String> {
            let object = boot.pointer(pointer).and_then(serde_json::Value::as_object);
            assert!(object.is_some(), "{pointer:?} is an object");
            object.into_iter().flat_map(|o| o.keys().cloned()).collect()
        };
        let with = |mut set: std::collections::BTreeSet<String>, nested: &str| {
            set.insert(nested.to_string());
            set
        };
        assert_eq!(keys_at(""), with(required("__IPE_BOOT_STRINGS"), "cfg"));
        let cfg_required: std::collections::BTreeSet<String> = required("__IPE_CFG_BOOLEANS")
            .into_iter()
            .chain(required("__IPE_CFG_STRINGS"))
            .collect();
        assert_eq!(keys_at("/cfg"), with(cfg_required, "tuning"));
        let tuning_keys: std::collections::BTreeSet<String> = super::CLIENT_TUNING_CEILINGS
            .iter()
            .map(|(key, _)| (*key).to_string())
            .collect();
        assert_eq!(keys_at("/cfg/tuning"), tuning_keys);
        assert_eq!(required("__IPE_TUNING_KEYS"), tuning_keys);
    }

    /// The client takes the element right before its own tag as the boot
    /// block, so every live shell places the block immediately before it.
    #[test]
    fn boot_block_immediately_precedes_the_client_script() {
        for base in [crate::encoding::MountBase::root(), console_base()] {
            let html = page("sid1", &base, &page_epoch(), "tok1");
            let client = format!("<script src=\"{}/_ipe/client.", base.prefix());
            let adjacent = boot_block_end(&html)
                .and_then(|end| html.get(end..))
                .is_some_and(|rest| rest.starts_with(&client));
            assert!(adjacent, "the client tag follows the boot block: {html}");
        }
        let js = super::CLIENT_JS;
        assert!(
            js.contains(&format!("node.id !== \"{}\"", super::BOOT_BLOCK_ID)),
            "client.js checks the block's id"
        );
        assert!(
            js.contains("own.previousElementSibling")
                && !js.contains("getElementById(\"ipe-boot\")"),
            "client.js binds the block to its own tag, never by an id lookup"
        );
        // `<img name="currentScript">` in page content shadows the document's
        // own property with itself; only the prototype getter answers for the
        // browser.
        assert!(
            js.contains("script: prop(\"currentScript\")")
                && js.contains("var own = __ipeDoc.script();"),
            "client.js reads its own tag through the `Document.prototype` getter"
        );
        assert!(
            !js.contains("getElementById(\"__ipe-status\")"),
            "the boot-failure banner never defers to an element page content can carry"
        );
    }

    /// The client reads no document member through the document's own lookup.
    ///
    /// Page content names a document property with an `img`, `form`, `embed`,
    /// `object` or `iframe`, and that element then answers `document.body`,
    /// `document.activeElement` or `document.addEventListener`; only the
    /// prototype-bound table answers for the browser.
    #[test]
    fn client_reads_the_document_only_through_the_bound_table() {
        let js = super::CLIENT_JS;
        assert_eq!(
            crate::js_document_scan::unbound_document_reads(js),
            Vec::<String>::new(),
            "client.js names `document` only in the `__ipeDoc` table"
        );
        assert_eq!(
            js.matches("})(document);").count(),
            1,
            "client.js binds one document table"
        );
    }

    /// A fetched page reaches `#ipe-root` through one parse by the document's
    /// own parser. A `DOMParser` document has no scripting, so it reads a
    /// `<noscript>` body as markup; re-serializing that and parsing it again
    /// with scripting reads the body as text, and an attribute value holding
    /// `</noscript><img onerror=…>` then closes the element and runs.
    #[test]
    fn client_parses_a_fetched_page_once_with_scripting() {
        let js = super::CLIENT_JS;
        assert!(
            !js.contains("DOMParser") && !js.contains("parseFromString"),
            "client.js never parses server markup in a scripting-free document"
        );
        assert!(
            js.contains("__ipeSwapPreservingFocus(root, parsed)")
                && js.contains("var parsed = __ipeShellRoot(__ipeParseFor(root, t, stripped), t);"),
            "__ipePatch splices the nodes of its one parse, never a re-serialized copy"
        );
    }

    /// A `closed` frame ends the client's session for good, and its notice is
    /// the client's own text.
    ///
    /// The frame's tag only picks a fixed notice, written through
    /// `textContent`; every path that would reopen the stream, send, post,
    /// beacon or retry an event, send a port message, probe the session or
    /// reload the page returns at once on an ended session, and a follower tab
    /// is relayed the frame.
    #[test]
    fn client_ends_a_closed_session_with_its_own_notice() {
        let js = super::CLIENT_JS;
        let body_of = |name: &str| -> Option<&'static str> {
            let open = format!("\nfunction {name}(");
            let rest = js.get(js.find(&open)?..)?;
            rest.get(..rest.find("\n}\n")?)
        };
        let end = body_of("__ipeEndSession").unwrap_or_default();
        assert!(
            end.contains("__ipeStatusMsgEl.textContent = notice;")
                && end.contains("var notice = __ipeClosedNotice(tag);")
                && !end.contains("innerHTML")
                && !end.contains("insertAdjacentHTML"),
            "the notice is the client's text, set as text"
        );
        assert!(
            end.contains("__ipeCloseSSE();")
                && end.contains("__ipeEventQueue.length = 0;")
                && end.contains("__ipeLoaderEnd();"),
            "an ended session drops its stream, its queued events and its loader"
        );
        let notice = body_of("__ipeClosedNotice").unwrap_or_default();
        assert!(
            notice.contains("    default:\n      return \""),
            "a tag outside the set gets the generic notice"
        );
        assert!(
            !notice.contains("+ tag") && !notice.contains("tag +"),
            "the tag never enters the notice"
        );
        for guarded in [
            "__ipeOpenSSE",
            "__ipeForceReopenSSE",
            "__ipeResyncRender",
            "__ipePostEvent",
            "__ipeScheduleRetry",
            "__ipeDrainQueue",
            "__ipeWatchdog",
            "__ipeSend",
            "__ipeSendEvent",
            "__ipeFlushOnLeave",
            "__ipeReloadDocument",
        ] {
            let body = body_of(guarded).unwrap_or_default();
            assert!(
                body.contains(") {\n  if (__ipeEnded) return;\n"),
                "`{guarded}` returns first on an ended session"
            );
        }
        assert!(
            body_of("__ipeProbeSessionLost")
                .unwrap_or_default()
                .contains("  if (__ipeEnded || __ipeProbedReload) return;\n"),
            "an ended session never probes for a reload"
        );
        assert!(
            js.contains("window.__ipePortSend = function(raw) {\n  if (__ipeEnded) return;\n"),
            "an ended session sends no port message"
        );
        // Every network or page-load sink sits in a definition that returns
        // first on an ended session, or in a navigation the reader starts; a
        // new sink anywhere else is refused here.
        let guarded_heads = [
            "function __ipePostEvent(",
            "window.__ipePortSend = function(",
            "function __ipeReloadDocument(",
            "function __ipeOpenSSE(",
            "function __ipeProbeSessionLost(",
        ];
        let reader_heads = [
            "function __ipeLoad(",
            "__ipeDoc.on(\"click\", function(",
            "window.addEventListener(\"popstate\", function(",
        ];
        let sinks = [
            "fetch(",
            "sendBeacon(",
            "new EventSource(",
            "location.reload(",
            "location.assign(",
            "location.replace(",
            "location.href =",
            "new WebSocket(",
            "XMLHttpRequest",
        ];
        let mut head = "";
        let mut kinds = std::collections::BTreeSet::new();
        for line in js.lines() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if !line.starts_with([' ', '}', ')']) && !line.is_empty() {
                head = line;
            }
            for sink in sinks.iter().filter(|s| line.contains(**s)) {
                kinds.insert(*sink);
                assert!(
                    guarded_heads
                        .iter()
                        .chain(reader_heads.iter())
                        .any(|h| head.starts_with(h)),
                    "`{line}` issues `{sink}` outside a guarded definition (under `{head}`)"
                );
            }
        }
        for sink in ["fetch(", "new EventSource(", "location.reload("] {
            assert!(kinds.contains(sink), "the scan saw no `{sink}`");
        }
        for head in guarded_heads {
            let at = js.find(&format!("\n{head}")).unwrap_or(js.len());
            let rest = js.get(at..).unwrap_or_default();
            let body = rest
                .get(..rest.find("\n}").unwrap_or(0))
                .unwrap_or_default();
            assert!(
                body.contains("  if (__ipeEnded) return;\n")
                    || body.contains("  if (__ipeEnded || __ipeProbedReload) return;\n"),
                "`{head}` returns first on an ended session"
            );
        }
        assert!(
            js.contains("  closed: function(text, relayed) {\n    __ipeEndSession(text);\n  }"),
            "the `closed` frame ends the session"
        );
        assert!(
            js_string_array(js, "__ipeLiveRelayed")
                .is_some_and(|types| types.iter().any(|t| t == "closed")),
            "a leader relays the `closed` frame to its followers"
        );
    }

    /// The client moves its render epoch only through its two adopt
    /// functions, and patches the DOM by diff only through `__ipeAdoptPatches`.
    ///
    /// Each adopt function admits only a token parsed as an epoch of the
    /// document's own history, and a diff only as the next step from the render
    /// on screen; a frame or an answer that bypassed them could move the epoch
    /// to an unparsed token, or apply patches onto a DOM they were not diffed
    /// from.
    #[test]
    fn client_moves_its_epoch_only_through_the_adopt_gates() {
        let js = super::CLIENT_JS;
        let body_of = |name: &str| -> Option<&'static str> {
            let open = format!("\nfunction {name}(");
            let rest = js.get(js.find(&open)?..)?;
            rest.get(..rest.find("\n}\n")?)
        };
        let writes = |text: &str| -> usize {
            text.match_indices("__ipeEpoch")
                .filter(|(at, name)| {
                    text.get(at + name.len()..).is_some_and(|after| {
                        let after = after.trim_start();
                        after.starts_with('=') && !after.starts_with("==")
                    })
                })
                .count()
        };
        let full = body_of("__ipeAdoptFullBody").unwrap_or_default();
        let diff = body_of("__ipeAdoptPatches").unwrap_or_default();
        let step = body_of("__ipePatchStep").unwrap_or_default();
        assert_eq!(
            js.matches("var __ipeEpoch = __ipeBoot[\"epoch\"];").count(),
            1
        );
        assert_eq!(
            (writes(js), writes(full), writes(diff)),
            (3, 1, 1),
            "`__ipeEpoch` is written at boot and in the two adopt functions only"
        );
        assert!(
            full.contains("var next = __ipeOwnEpoch(token);")
                && diff.contains("__ipePatchStep(frame.from, frame.to) !== \"next\"")
                && step.contains("var a = __ipeOwnEpoch(from);")
                && step.contains("var b = __ipeOwnEpoch(to);"),
            "each adopt function parses the epochs it adopts"
        );
        assert_eq!(
            js.matches("__ipeApplyPatches(").count(),
            2,
            "`__ipeApplyPatches` has its definition and one caller"
        );
        assert!(
            diff.contains("__ipeApplyPatches(frame.patches);"),
            "the one caller of `__ipeApplyPatches` is `__ipeAdoptPatches`"
        );
    }

    /// The client writes its history in `__ipeRecordNav` only: no other site
    /// names the history API, whatever receiver it reaches it through.
    ///
    /// A second writer, such as a render's route calling
    /// `history.pushState` itself, moves the URL without the location the
    /// popstate handler compares against, so Back stops at an entry it takes
    /// for the current one, and a navigation pushes its URL twice.
    #[test]
    fn client_writes_its_history_through_one_writer() {
        let js = super::CLIENT_JS;
        let body_of = |name: &str| -> Option<&'static str> {
            let open = format!("\nfunction {name}(");
            let rest = js.get(js.find(&open)?..)?;
            rest.get(..rest.find("\n}\n")?)
        };
        // `history` followed by a member access, `.name` or `[`.
        let history_reads = |text: &str| -> usize {
            text.match_indices("history")
                .filter(|(at, name)| {
                    let after = text.get(at + name.len()..).unwrap_or_default();
                    after.starts_with('[')
                        || after
                            .strip_prefix('.')
                            .and_then(|rest| rest.chars().next())
                            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
                })
                .count()
        };
        let record = body_of("__ipeRecordNav").unwrap_or_default();
        let sync = body_of("__ipeSyncRoute").unwrap_or_default();
        assert_eq!(
            (history_reads(js), history_reads(record)),
            (2, 2),
            "the history API is reached in `__ipeRecordNav` only"
        );
        for api in ["pushState", "replaceState"] {
            assert_eq!(
                (js.matches(api).count(), record.matches(api).count()),
                (1, 1),
                "`{api}` is named in `__ipeRecordNav` only"
            );
        }
        assert!(
            sync.contains("__ipeRecordNav(path, push, at);"),
            "a render's route is recorded through `__ipeRecordNav`"
        );
        // A forged route such as `/app/../evil` or `/app/%2e%2e/evil` passes a
        // base check on its raw text and resolves outside the base: the route
        // must resolve to itself, and the base is checked on the resolved path.
        let at = |needle: &str| sync.find(needle);
        let (parsed, unchanged, base, recorded) = (
            at("u = new URL(route, window.location.href);"),
            at("if (u.origin !== window.location.origin || u.pathname !== route) return;"),
            at(
                "if (__ipeBase && path !== __ipeBase && path.indexOf(__ipeBase + \"/\") !== 0) return;",
            ),
            at("__ipeRecordNav(path, push, at);"),
        );
        assert!(
            matches!(
                (parsed, unchanged, base, recorded),
                (Some(p), Some(u), Some(b), Some(r)) if p < u && u < b && b < r
            ),
            "the route is resolved, refused unless unchanged, then base-checked: \
             {parsed:?} {unchanged:?} {base:?} {recorded:?}"
        );
        assert!(
            !sync.contains("route.indexOf(__ipeBase"),
            "the base is never checked on the unresolved route text"
        );
        assert!(
            record.contains(
                "else if (new URL(url, window.location.href).href !== window.location.href) {"
            ),
            "a push of the current location adds no history entry"
        );
    }

    /// A location is recorded only when no newer navigation answer or render
    /// already named one: the newest names the route every later render
    /// shows, whatever order the answers arrive in.
    ///
    /// Ordering by the navigations started instead lets an older answer that
    /// arrives last, to the last navigation started, move the URL off the
    /// render on screen.
    #[test]
    fn client_records_the_location_of_the_newest_answer_or_render() {
        let js = super::CLIENT_JS;
        let body_of = |name: &str| -> Option<&'static str> {
            let open = format!("\nfunction {name}(");
            let rest = js.get(js.find(&open)?..)?;
            rest.get(..rest.find("\n}\n")?)
        };
        let record = body_of("__ipeRecordNav").unwrap_or_default();
        let full = body_of("__ipeAdoptFullBody").unwrap_or_default();
        let diff = body_of("__ipeAdoptPatches").unwrap_or_default();
        assert!(
            record.contains(
                "if (__ipeNavEpoch && __ipeCounterOrder(at, __ipeNavEpoch) < 0) return;\n  __ipeNavEpoch = at;"
            ),
            "a location older than the one recorded is refused"
        );
        assert!(
            !js.contains("__ipeNavCount"),
            "no count of started navigations orders their answers"
        );
        assert_eq!(
            js.matches("__ipeRecordNav(").count(),
            4,
            "`__ipeRecordNav` has its definition, the route sync, the link and the popstate answer"
        );
        assert!(
            js.contains("__ipeRecordNav(res.url, true, next);")
                && js.contains("__ipeRecordNav(res.url, false, next);"),
            "each navigation answer names its location at its own epoch"
        );
        assert_eq!(
            (
                js.matches("__ipeSyncRoute(").count(),
                full.matches("__ipeEpoch = token;\n    __ipeSyncRoute(route, false, next);")
                    .count(),
                diff.matches(
                    "__ipeEpoch = frame.to;\n    __ipeSyncRoute(frame.route, own, __ipeOwnEpoch(frame.to));"
                )
                .count()
            ),
            (4, 1, 1),
            "a render's route is recorded after its epoch is adopted, in the two adopt functions and at boot only"
        );
        assert!(
            !js.contains("data-ipe-path") && !js.contains("__ipeRunPaths"),
            "no element of a render names the location"
        );
    }

    /// A navigation whose answer the document cannot show loads its own
    /// target, and only while it is the newest navigation the reader started;
    /// a reload of the document goes where a pending navigation was going.
    ///
    /// Loading the location instead loads whatever a later answer or render
    /// recorded while the navigation was pending: Back whose fetch fails after
    /// a link's answer pushed its URL reloads the link, not the popped entry.
    #[test]
    fn client_loads_a_navigation_target_never_the_location() {
        let js = super::CLIENT_JS;
        let body_of = |name: &str| -> Option<&'static str> {
            let open = format!("\nfunction {name}(");
            let rest = js.get(js.find(&open)?..)?;
            rest.get(..rest.find("\n}\n")?)
        };
        let load = body_of("__ipeLoad").unwrap_or_default();
        let load_nav = body_of("__ipeLoadNav").unwrap_or_default();
        let reload = body_of("__ipeReloadDocument").unwrap_or_default();
        let stale = body_of("__ipeStaleDocument").unwrap_or_default();
        let probe = body_of("__ipeProbeSessionLost").unwrap_or_default();
        assert_eq!(
            (
                js.matches("location.reload()").count(),
                load.matches("location.reload()").count(),
                reload.matches("location.reload()").count(),
            ),
            // `__ipeLoad` reloads the location, and reloads a same-document
            // fragment target once it is the location.
            (3, 2, 1),
            "the document reloads in `__ipeLoad` and `__ipeReloadDocument` only"
        );
        assert_eq!(
            (
                js.matches("location.assign(").count(),
                load.matches("location.assign(").count()
            ),
            // `__ipeLoad` assigns a same-document fragment target before its
            // reload, and any other document's target as its full load.
            (2, 2),
            "the document assigns its location in `__ipeLoad` only"
        );
        assert!(
            !js.contains("location.href =") && !js.contains("location.href="),
            "no site assigns `location.href`"
        );
        assert!(
            load_nav.contains("if (intent !== __ipeNavIntent) return;")
                && load_nav.contains("__ipeLoad(url);"),
            "only the newest navigation loads, and it loads its own target"
        );
        // Assigning `/A#x` from `/A` is a fragment navigation, which loads
        // nothing: it moves the location to the target, which then reloads.
        // Reloading the location alone would drop the target's fragment and
        // entry. Assigning `/A` from `/A#y` is a full load, which a reload
        // after it would cancel.
        assert!(
            load.contains("var here = window.location.href;")
                && load.contains("if (target === here) {\n    window.location.reload();\n  }")
                && load.contains(
                    "} else if (target.indexOf(\"#\") >= 0 && __ipeDocumentOf(target) === __ipeDocumentOf(here)) {\n    window.location.assign(target);\n    window.location.reload();\n  }"
                )
                && load.contains("} else {\n    window.location.assign(target);\n  }"),
            "the reader lands on the target, freshly loaded, whatever its fragment"
        );
        let document_of = body_of("__ipeDocumentOf").unwrap_or_default();
        assert!(
            document_of.contains("var at = href.indexOf(\"#\");")
                && document_of.contains("return at < 0 ? href : href.slice(0, at);"),
            "the document of a URL is the URL before its fragment"
        );
        assert_eq!(
            js.matches("__ipeDocumentOf(").count(),
            3,
            "`__ipeDocumentOf` has its definition and the two sides of `__ipeLoad`'s compare"
        );
        assert!(
            reload.contains("if (typeof wanted === \"string\") __ipeLoad(wanted);"),
            "a reload goes where the pending navigation was going"
        );
        assert!(
            stale.contains("__ipeReloadDocument();") && probe.contains("__ipeReloadDocument();"),
            "the stale-document and lost-session reloads go through `__ipeReloadDocument`"
        );
        assert_eq!(
            js.matches("__ipeStartNav(").count(),
            3,
            "`__ipeStartNav` has its definition, the link and the popstate"
        );
        for fallback in [
            ".catch(function() { __ipeLoadNav(intent, target); });",
            ".catch(function() { __ipeLoadNav(intent, popped); });",
            "if (!next || next.inc !== __ipeBootInc || __ipeStale) {\n        __ipeLoadNav(intent, target);",
            "if (!next || __ipeStale) {\n        __ipeLoadNav(intent, popped);",
            "if (__ipeStale) {\n    __ipeLoadNav(intent, popped);",
        ] {
            assert_eq!(js.matches(fallback).count(), 1, "{fallback}");
        }
        assert_eq!(
            js.matches("__ipeLoadNav(intent, ").count(),
            6,
            "`__ipeLoadNav` has its definition and the five navigation fallbacks"
        );
    }

    /// The string items of `var {name} = [ … ];` in `js`.
    fn js_string_array(js: &str, name: &str) -> Option<Vec<String>> {
        let open = format!("var {name} = [");
        let rest = js.get(js.find(&open)? + open.len()..)?;
        let body = rest.get(..rest.find("];")?)?;
        body.split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| {
                item.strip_prefix('"')
                    .and_then(|i| i.strip_suffix('"'))
                    .map(str::to_string)
            })
            .collect()
    }

    /// `client.js` spends the load's autofocus on the same events the wasm
    /// loader hears, so both clients leave it alone after the same acts.
    #[test]
    fn both_clients_spend_the_load_autofocus_on_the_same_events() {
        let listed = js_string_array(super::CLIENT_JS, "__IPE_AUTOFOCUS_SPENDING");
        let shared: Vec<String> = crate::dom::diff::AUTOFOCUS_SPENDING_EVENTS
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        assert_eq!(listed, Some(shared));
    }

    /// Every frame `client.js` commits runs inside the focus keep, which alone
    /// puts lost focus back.
    ///
    /// A repair inside one patch kind's path (the swap) leaves every other kind
    /// (an attribute written in place) dropping focus to the body; the keep
    /// brackets the commit, so where focus ends never depends on the patch the
    /// diff chose.
    #[test]
    fn client_applies_frames_only_inside_the_focus_keep() {
        let js = super::CLIENT_JS;
        let full = js_function(js, "__ipeAdoptFullBody").unwrap_or_default();
        let diff = js_function(js, "__ipeAdoptPatches").unwrap_or_default();
        let keep = js_function(js, "__ipeKeepFocus").unwrap_or_default();
        let settle = js_function(js, "__ipeFocusSettleDue").unwrap_or_default();
        let swap = js_function(js, "__ipeSwapPreservingFocus").unwrap_or_default();
        assert_eq!(
            js.matches("__ipeKeepFocus(").count(),
            3,
            "`__ipeKeepFocus` has its definition and the two adopt functions as callers"
        );
        assert!(
            full.contains("__ipeKeepFocus(function() {\n    applyFn();")
                && full.contains("  }, null);")
                && diff
                    .contains("__ipeKeepFocus(function() {\n    __ipeApplyPatches(frame.patches);")
                && diff.contains("  }, frame.patches);"),
            "each adopt function commits its frame inside the focus keep; a whole-body swap arms no drop check"
        );
        let patch_calls: Vec<&str> = js
            .lines()
            .filter(|line| line.contains("__ipePatch(") && !line.contains("function __ipePatch("))
            .collect();
        assert!(
            !patch_calls.is_empty()
                && patch_calls
                    .iter()
                    .all(|line| line.contains("__ipeAdoptFullBody(")),
            "a full render is committed only through `__ipeAdoptFullBody`: {patch_calls:?}"
        );
        assert_eq!(
            (
                js.matches("__ipeRestoreFocus(").count(),
                keep.matches("__ipeRestoreFocus(").count()
            ),
            (3, 1),
            "`__ipeRestoreFocus` is called only by the keep's check and the drop check"
        );
        assert!(
            !swap.contains("__ipeRestoreFocus") && !swap.contains("__ipeNode.focus("),
            "a swap restores no focus itself"
        );
        let cleared = keep.find("__ipeFocusPending = null;");
        let run = keep.find("run();");
        assert!(
            keep.contains("var earlier = __ipeFocusPending;")
                && keep.contains(
                    "__ipeFocusCarries(earlier.held === before, earlier.rec.epoch === epoch)"
                )
                && keep.contains("!!held && held !== __ipeDoc.body(), carried)"),
            "the commit hands an earlier frame's armed drop check on, never drops it unanswered"
        );
        assert!(
            matches!((cleared, run), (Some(c), Some(r)) if c < r)
                && !js.contains("requestAnimationFrame")
                && !js.contains("__ipeFocusKeep"),
            "the commit clears the armed drop check before it runs, and no check counts animation frames"
        );
        let drop = js
            .split_once("__ipeDoc.on(__IPE_FOCUS_DROP_EVENT, function(ev) {")
            .and_then(|(_, rest)| rest.split_once("\n}, true);\n"))
            .map_or("", |(body, _)| body);
        assert!(
            drop.contains("__ipeFocusDropAnswers(")
                && drop.contains("__ipeFocusPending = null;")
                && drop.contains("setTimeout(")
                && drop.contains("__ipeFocusSettleDue(pending.rec)")
                && drop.contains("__ipeRestoreFocus(pending.rec.chain)")
                && !drop.contains("queueMicrotask")
                && !drop.contains("Promise"),
            "the drop check is taken once and runs the keep's check in a posted task, never a microtask"
        );
        assert!(
            settle.contains("return !held && __ipeFocusEpoch === rec.epoch && __ipeEpoch === rec.frame &&\n      !__ipeRuntimeFocusing;"),
            "the keep refuses focus held, a user focus move, a newer frame and a runtime move"
        );
    }

    /// `client.js` answers a focus drop by the runtime's own drop event and
    /// decides by the runtime's own predicates.
    #[test]
    fn client_focus_drop_event_matches_the_runtime() {
        let js = super::CLIENT_JS;
        let open = "var __IPE_FOCUS_DROP_EVENT = \"";
        let event = js
            .find(open)
            .and_then(|at| js.get(at + open.len()..))
            .and_then(|rest| rest.get(..rest.find('"')?));
        assert_eq!(event, Some(crate::dom::focus::FOCUS_DROP_EVENT));
        assert_eq!(
            js_function(js, "__ipeFocusArms").unwrap_or_default(),
            "\nfunction __ipeFocusArms(chain, patched, heldUnchanged, focusHeld, carried) {\n  return focusHeld && heldUnchanged && (carried || chain.some(function(link) { return patched(link.id); }));",
            "`__ipeFocusArms` is `dom::focus::arms`"
        );
        assert_eq!(
            js_function(js, "__ipeFocusCarries").unwrap_or_default(),
            "\nfunction __ipeFocusCarries(armedOnHeld, noMoveSince) {\n  return armedOnHeld && noMoveSince;",
            "`__ipeFocusCarries` is `dom::focus::carries`"
        );
        assert_eq!(
            js_function(js, "__ipeFocusDropAnswers").unwrap_or_default(),
            "\nfunction __ipeFocusDropAnswers(targetIsHeld, relatedIsNull) {\n  return targetIsHeld && relatedIsNull;",
            "`__ipeFocusDropAnswers` is `dom::focus::drop_answers`"
        );
    }

    /// `client.js` bounds the view chain it records by the runtime's own bound.
    #[test]
    fn client_focus_chain_max_matches_the_runtime() {
        let js = super::CLIENT_JS;
        let open = "var __IPE_FOCUS_CHAIN_MAX = ";
        let bound = js
            .find(open)
            .and_then(|at| js.get(at + open.len()..))
            .and_then(|rest| rest.get(..rest.find(';')?))
            .and_then(|n| n.parse::<usize>().ok());
        assert_eq!(bound, Some(crate::dom::focus::FOCUS_CHAIN_MAX));
    }

    /// Focus leaving the document is a user focus move in `client.js`, as in
    /// the wasm client, and only when the window itself is the event's target.
    ///
    /// Without it the deferred focus check would take focus back after the
    /// user tabbed into the browser chrome; counting an element's own `blur`
    /// instead would refuse the check for the node a patch made unfocusable.
    #[test]
    fn client_window_blur_counts_a_focus_move() {
        let js = super::CLIENT_JS;
        let shared: Vec<String> = crate::dom::focus::WINDOW_FOCUS_MOVES
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        assert_eq!(
            js_string_array(js, "__IPE_WINDOW_FOCUS_MOVES"),
            Some(shared)
        );
        assert!(
            js.contains(
                "__IPE_WINDOW_FOCUS_MOVES.forEach(function(type) {\n  window.addEventListener(type, function(ev) {\n    if (ev.target === window && !__ipeRuntimeFocusing) __ipeFocusEpoch += 1;"
            ),
            "a window blur counts a focus move only with the window as its target"
        );
    }

    /// The keys of `var {name} = Object.freeze({ key: 1, … });` in `js`.
    fn js_flag_keys(js: &str, name: &str) -> Option<Vec<String>> {
        let open = format!("var {name} = Object.freeze({{");
        let rest = js.get(js.find(&open)? + open.len()..)?;
        let body = rest.get(..rest.find("});")?)?;
        body.split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| item.strip_suffix(": 1").map(str::to_string))
            .collect()
    }

    /// Only a bound event can be a user act, and no event the runtime or a
    /// render raises is one: a focus change the runtime puts back, a pointer
    /// crossing a layout shift brings under a pointer at rest.
    #[test]
    fn client_user_acts_are_bound_deliberate_inputs() {
        let bound = js_string_array(super::CLIENT_JS, "__IPE_BOUND_EVENTS");
        let acts = js_flag_keys(super::CLIENT_JS, "__IPE_USER_ACTS");
        assert!(bound.is_some() && acts.is_some(), "both tables parse");
        let (Some(bound), Some(acts)) = (bound, acts) else {
            return;
        };
        assert!(!acts.is_empty());
        for act in &acts {
            assert!(bound.contains(act), "user act `{act}` is not a bound event");
        }
        for raised in [
            "focus",
            "blur",
            "focusin",
            "focusout",
            "mouseover",
            "mouseout",
        ] {
            assert!(
                !acts.iter().any(|act| act == raised),
                "`{raised}` counts as a user act"
            );
        }
    }

    /// The text of `function {name}(` in `js`, up to its closing line.
    fn js_function<'a>(js: &'a str, name: &str) -> Option<&'a str> {
        let open = format!("\nfunction {name}(");
        let rest = js.get(js.find(&open)?..)?;
        rest.get(..rest.find("\n}\n")?)
    }

    /// A key or edit an input method is still composing is no user act: the
    /// client refuses it, on the key code the wasm client reads, before it
    /// reads the act's epoch.
    #[test]
    fn client_refuses_a_composing_input_as_a_user_act() {
        let body = js_function(super::CLIENT_JS, "__ipeUserActEpoch").unwrap_or_default();
        let refusal = format!(
            "if (ev.isComposing === true || ev.keyCode === {}) return undefined;",
            crate::dom::diff::COMPOSING_KEY_CODE
        );
        let refused = body.find(&refusal);
        let read = body.find("return __ipeFocusEpoch;");
        assert!(
            refused.is_some(),
            "`__ipeUserActEpoch` refuses a composing input"
        );
        assert!(read.is_some(), "`__ipeUserActEpoch` reads the epoch");
        assert!(refused < read, "the refusal comes before the epoch is read");
    }

    /// The runtime-focusing flag is written only where it is declared and in
    /// `__ipeAsRuntimeFocus`, which restores the value it found, so a focus
    /// move nested in another never clears the outer one's flag early.
    #[test]
    fn client_runtime_focus_restores_the_flag_it_found() {
        let js = super::CLIENT_JS;
        let name = "__ipeRuntimeFocusing";
        let mut writes = Vec::new();
        for (at, _) in js.match_indices(name) {
            let after = js.get(at + name.len()..).unwrap_or_default().trim_start();
            if after.starts_with('=') && !after.starts_with("==") {
                let start = js
                    .get(..at)
                    .and_then(|head| head.rfind('\n'))
                    .map_or(0, |n| n + 1);
                let end = js
                    .get(at..)
                    .and_then(|tail| tail.find('\n'))
                    .map_or(js.len(), |n| at + n);
                writes.push(js.get(start..end).unwrap_or_default().trim());
            }
        }
        assert_eq!(
            writes,
            [
                "var __ipeRuntimeFocusing = false;",
                "__ipeRuntimeFocusing = true;",
                "try { return move(); } finally { __ipeRuntimeFocusing = was; }",
            ]
        );
        let guard = js_function(js, "__ipeAsRuntimeFocus").unwrap_or_default();
        assert!(
            guard.contains("var was = __ipeRuntimeFocusing;\n  __ipeRuntimeFocusing = true;"),
            "the guard saves the flag before it sets it"
        );
        assert_eq!(
            js.matches("__ipeAsRuntimeFocus(function() {").count(),
            2,
            "the node focus and the swap's live-field refocus both go through the guard"
        );
    }

    /// The byte offset just past the boot block's closing `</script>`.
    fn boot_block_end(html: &str) -> Option<usize> {
        let open = boot_open_tag();
        let at = html.find(&open)? + open.len();
        let close = html.get(at..)?.find("</script>")?;
        Some(at + close + "</script>".len())
    }

    #[allow(clippy::expect_used)] // the default tuning resolves in a clean test env
    fn page(
        sid: &str,
        base: &crate::encoding::MountBase,
        epoch: &RenderEpoch,
        csrf: &str,
    ) -> String {
        render_page_full(
            sid,
            base,
            "<b>x</b>",
            epoch,
            &crate::dom::PageUrl::Unrouted,
            csrf,
        )
        .expect("the page builds")
    }

    fn boot_open_tag() -> String {
        format!(
            "<script type=\"application/json\" id=\"{}\">",
            super::BOOT_BLOCK_ID
        )
    }

    /// The page's boot data block, parsed as JSON.
    fn boot_of(html: &str) -> Option<serde_json::Value> {
        super::boot_json_of(html)
    }

    /// The string at JSON `pointer` in the page's boot data block.
    fn boot_str(html: &str, pointer: &str) -> Option<String> {
        boot_of(html)?
            .pointer(pointer)?
            .as_str()
            .map(str::to_string)
    }

    /// Every `<script>` open tag with neither a `src` nor a JSON `type`.
    fn inline_executable_scripts(html: &str) -> Vec<String> {
        let mut found = Vec::new();
        let mut rest = html;
        while let Some(at) = rest.find("<script") {
            let tail = rest.get(at..).unwrap_or_default();
            let end = tail.find('>').unwrap_or(tail.len());
            let open = tail.get(..end).unwrap_or_default();
            if !open.contains(" src=\"") && !open.contains(" type=\"application/json\"") {
                found.push(open.to_string());
            }
            rest = tail.get(end..).unwrap_or_default();
        }
        found
    }

    /// The first epoch of a fresh render history, as a page GET serves it.
    fn page_epoch() -> RenderEpoch {
        Rendered::first(
            SessionKeys::distinct(),
            Html::<()>::HText(String::new()),
            crate::dom::PageUrl::Unrouted,
        )
        .epoch()
    }

    #[allow(clippy::expect_used)] // a fixed literal inside the mount-base grammar
    fn console_base() -> crate::encoding::MountBase {
        crate::encoding::MountBase::parse("/_ipe/console").expect("a well-formed base")
    }

    fn root_or_sub_has_prefixed_client_src(html: &str, base: &str) -> bool {
        // Find `<script src="` and check the src starts with `base/_ipe/client.`
        let needle = format!("<script src=\"{}/_ipe/client.", base);
        html.contains(&needle)
    }

    #[test]
    fn client_js_path_is_content_addressed_and_stable() {
        let p1 = client_js_path();
        let p2 = client_js_path();
        // Same result on repeated calls (OnceLock).
        assert_eq!(p1, p2);
        // Path format: /_ipe/client.<16 hex chars>.js
        assert!(p1.starts_with("/_ipe/client."));
        assert!(p1.ends_with(".js"));
        let hash_part = p1
            .trim_start_matches("/_ipe/client.")
            .trim_end_matches(".js");
        assert_eq!(hash_part.len(), 16, "URL hash should be 16 hex chars");
        assert!(
            hash_part.chars().all(|c| c.is_ascii_hexdigit()),
            "URL hash should be hex: {hash_part}"
        );
    }

    /// An installable build's facts, for the page renders below.
    static INSTALL_FACTS: super::install::InstallFacts = super::install::InstallFacts {
        name: "todo",
        icon_png: b"\x89PNG\r\n\x1a\nicon",
        icon_side: 512,
    };

    /// The live page under `base` at `epoch` with `install`, as every shell
    /// renders it.
    #[allow(clippy::expect_used)] // the default tuning resolves in a clean test env
    fn page_with(
        base: &MountBase,
        epoch: &RenderEpoch,
        install: Option<&super::install::InstallOffer>,
    ) -> String {
        super::render_live_page(
            super::client_tuning().as_ref(),
            install,
            "sid1",
            base,
            "<b>x</b>",
            epoch,
            &crate::dom::PageUrl::Unrouted,
            "tok1",
            "",
        )
        .expect("the page builds")
    }

    /// With no install offer the page is the page without the feature: its
    /// head ends at the base meta, with no manifest and no touch-icon link.
    #[test]
    #[allow(clippy::expect_used)] // `/app` is a grammar base
    fn install_off_page_has_no_install_links() {
        for base in [
            MountBase::root(),
            MountBase::parse("/app").expect("a grammar base"),
        ] {
            let epoch = page_epoch();
            let off = page_with(&base, &epoch, None);
            assert_eq!(off, page("sid1", &base, &epoch, "tok1"));
            let head_end = format!("{}</head>", super::base_meta(base.prefix()));
            assert!(off.contains(&head_end), "the head ends at the base meta");
            assert!(!off.contains("rel=\"manifest\""), "no manifest link");
            assert!(!off.contains("apple-touch-icon"), "no touch-icon link");
        }
    }

    /// With an install offer the head carries exactly the two links, after the
    /// base meta and before any page content, under the app's base.
    #[test]
    #[allow(clippy::expect_used)] // `/app` is a grammar base; the fixture facts make an offer
    fn install_on_page_carries_both_links_in_the_head() {
        let offer = super::install::InstallOffer::of(&INSTALL_FACTS).expect("an offer");
        for base in [
            MountBase::root(),
            MountBase::parse("/app").expect("a grammar base"),
        ] {
            let meta = super::base_meta(base.prefix());
            let links = super::install::head_links(Some(&offer), &base);
            let epoch = page_epoch();
            let on = page_with(&base, &epoch, Some(&offer));
            let off = page_with(&base, &epoch, None);
            assert_eq!(
                on,
                off.replacen(
                    &format!("{meta}</head>"),
                    &format!("{meta}{links}</head>"),
                    1
                )
            );
            let manifest = format!("href=\"{}/_ipe/manifest.", base.prefix());
            assert!(on.contains(&manifest), "{manifest}");
            assert!(!on.contains("theme-color"), "no theme colour");
        }
    }

    /// The inline console page never carries a manifest link.
    #[tokio::test]
    #[allow(clippy::expect_used)] // the console body is in memory
    async fn the_console_page_has_no_manifest_link() {
        let resp = super::console::console_html().await;
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read the console body");
        let html = std::str::from_utf8(&body).expect("the console page is UTF-8");
        assert!(html.contains("Ipe Console"), "the console page");
        assert!(!html.contains("rel=\"manifest\""), "no manifest link");
        assert!(!html.contains("apple-touch-icon"), "no touch-icon link");
    }
}

#[cfg(all(test, feature = "web"))]
mod session_lost_body_tests {
    //! Guards the LOAD-BEARING session-lost 404 wire contract.
    //!
    //! After a server restart, the browser recovers ONLY because
    //! `client.js` `__ipeProbeSessionLost` reloads the page when its probe
    //! POST to `/_ipe/event` gets a 404 + `X-Ipe-Web: 1` whose body CONTAINS
    //! the substring `"session not found"` (client.js l1481/l1530/l1536). A
    //! refactor that flips the body back to the old `"no session"` would
    //! silently strand every client on a permanent "Reconnecting…" banner —
    //! this module makes that regression a compile/test failure.
    use super::SESSION_LOST_BODY;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderName, Request, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use tower::ServiceExt; // for `oneshot`

    /// The exact response shape both real `event_handler` session-miss arms
    /// emit (no-cookie + store-miss), reproduced here over `SESSION_LOST_BODY`
    /// — the SAME constant the handlers reference — so the substring contract
    /// is mechanically checked against the real source of truth.
    async fn no_session_event_handler() -> Response {
        (
            StatusCode::NOT_FOUND,
            [(HeaderName::from_static("x-ipe-web"), "1")],
            SESSION_LOST_BODY,
        )
            .into_response()
    }

    #[test]
    fn const_body_satisfies_client_probe_substring() {
        // client.js: `if (body.indexOf("session not found") < 0) return;`
        assert!(
            SESSION_LOST_BODY.contains("session not found"),
            "session-lost 404 body must contain the client-probed substring \
             \"session not found\"; got {SESSION_LOST_BODY:?}"
        );
        // Belt-and-braces: the old broken body must never reappear.
        assert_ne!(
            SESSION_LOST_BODY, "no session",
            "session-lost body regressed to \"no session\" — client recovery breaks"
        );
    }

    #[tokio::test]
    async fn event_session_miss_returns_404_marker_and_contract_body() {
        let app = Router::new().route("/_ipe/event", post(no_session_event_handler));

        let req = Request::builder()
            .method("POST")
            .uri("/_ipe/event")
            .body(Body::from("{}"))
            .expect("build probe request");

        let resp = app.oneshot(req).await.expect("router responds");

        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "must be a 404");
        assert_eq!(
            resp.headers()
                .get("x-ipe-web")
                .expect("x-ipe-web header present")
                .to_str()
                .expect("ascii header value"),
            "1",
            "X-Ipe-Web marker distinguishes session-lost from a wedged proxy"
        );

        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("collect body");
        let body = String::from_utf8(bytes.to_vec()).expect("utf8 body");
        assert!(
            body.contains("session not found"),
            "body must contain the client-probed recovery substring; got {body:?}"
        );
    }
}

#[cfg(all(test, feature = "web"))]
mod admission_control_tests {
    use super::*;

    // Closes the leak/cap coupling: SessionSlot decrements EXACTLY once on drop,
    // paired 1:1 with the reservation fetch_add — no underflow, no double-count.
    #[test]
    fn session_slot_decrements_once_on_drop() {
        let count = Arc::new(AtomicUsize::new(0));
        // Simulate a reservation (what the Cold/None arm does).
        count.fetch_add(1, Ordering::SeqCst);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        {
            let _slot = SessionSlot {
                count: count.clone(),
            };
            assert_eq!(
                count.load(Ordering::SeqCst),
                1,
                "slot construction must not change the count"
            );
        } // _slot drops here → one decrement
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "slot drop must decrement exactly once"
        );
    }

    // Reserve/drop M >> N times returns to 0 (counter exactness, no leak/underflow).
    #[test]
    fn reserve_then_release_balances_to_zero() {
        let count = Arc::new(AtomicUsize::new(0));
        for _ in 0..1000 {
            count.fetch_add(1, Ordering::SeqCst);
            let _slot = SessionSlot {
                count: count.clone(),
            };
        }
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }

    /// The session cap reads the registry key: unset is the default, `0` and a
    /// malformed value refuse, naming the variable.
    #[test]
    fn max_sessions_refuses_zero_and_malformed() {
        let name = crate::env_registry::web::MAX_SESSIONS.entry().name();
        crate::system::locked_remove_var(name);
        let absent = max_sessions().map(std::num::NonZeroUsize::get);
        crate::system::locked_set_var(name, "7");
        let seven = max_sessions().map(std::num::NonZeroUsize::get);
        crate::system::locked_set_var(name, "0");
        let zero = max_sessions();
        crate::system::locked_set_var(name, "lots");
        let lots = max_sessions();
        crate::system::locked_remove_var(name);
        assert_eq!(absent, Ok(50_000));
        assert_eq!(seven, Ok(7));
        assert!(
            zero.is_err_and(|r| r.name() == "IPE_WEB_MAX_SESSIONS"),
            "0 is refused, never unlimited"
        );
        assert!(
            lots.is_err_and(|r| r.name() == "IPE_WEB_MAX_SESSIONS"),
            "a malformed value is refused, never the default"
        );
    }

    /// A slot reservation admits exactly `cap` drivers; the next is refused.
    #[test]
    fn max_sessions_reserve_stops_at_the_cap() {
        let count = Arc::new(AtomicUsize::new(0));
        let cap = std::num::NonZeroUsize::MIN.saturating_add(1);
        let first = SessionSlot::reserve(&count, cap);
        let second = SessionSlot::reserve(&count, cap);
        assert!(
            first.is_some() && second.is_some(),
            "two slots under a cap of 2"
        );
        assert!(
            SessionSlot::reserve(&count, cap).is_none(),
            "one past the cap refuses"
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            2,
            "a refusal reserves nothing"
        );
        drop(first);
        assert!(
            SessionSlot::reserve(&count, cap).is_some(),
            "a freed slot readmits"
        );
    }

    #[test]
    fn web_ceilings_honour_the_shared_contract() {
        crate::system::assert_env_ceiling_contract(WEB_MAX_BODY_CEILING);
        for (_, ceiling) in CLIENT_TUNING_CEILINGS {
            crate::system::assert_env_ceiling_contract(ceiling);
        }
    }
}

#[cfg(all(test, feature = "web"))]
mod sse_drain_tests {
    use super::*;
    use futures_util::StreamExt as _;

    #[tokio::test]
    async fn a_draining_sse_body_yields_its_queued_frames_then_ends() {
        let (armed, signals) = crate::server::shutdown::tests::armed_with(
            crate::server::shutdown::ShutdownPlan::bare("test"),
            std::time::Duration::from_secs(5),
            Arc::new(std::sync::atomic::AtomicI32::new(0)),
        );
        let (tx, rx) = tokio::sync::mpsc::channel::<SsePatch>(4);
        let (_closer_tx, closer) = tokio::sync::watch::channel(Liveness::Open);
        let mut body = std::pin::pin!(session_stream(rx, (), closer, armed.drain()));
        assert!(tx.send(SsePatch("live".into())).await.is_ok());
        let first = body.next().await;
        assert!(matches!(first, Some(Ok(ref b)) if b.as_ref() == b"live"));
        assert!(tx.send(SsePatch("reload".into())).await.is_ok());
        assert!(
            signals
                .send(crate::server::shutdown::Signal::Terminate)
                .await
                .is_ok()
        );
        let bound = std::time::Duration::from_secs(5);
        let last = tokio::time::timeout(bound, body.next()).await;
        assert!(
            matches!(last, Ok(Some(Ok(ref b))) if b.as_ref() == b"reload"),
            "the queued frame is delivered on the drain: {last:?}"
        );
        let end = tokio::time::timeout(bound, body.next()).await;
        assert!(matches!(end, Ok(None)), "the body ends after the drain");
        drop(tx);
    }

    #[tokio::test]
    async fn a_draining_sse_body_with_nothing_queued_ends_at_once() {
        let (armed, signals) = crate::server::shutdown::tests::armed_with(
            crate::server::shutdown::ShutdownPlan::bare("test"),
            std::time::Duration::from_secs(5),
            Arc::new(std::sync::atomic::AtomicI32::new(0)),
        );
        let (tx, rx) = tokio::sync::mpsc::channel::<SsePatch>(4);
        let (_closer_tx, closer) = tokio::sync::watch::channel(Liveness::Open);
        let mut body = std::pin::pin!(session_stream(rx, (), closer, armed.drain()));
        assert!(
            signals
                .send(crate::server::shutdown::Signal::Terminate)
                .await
                .is_ok()
        );
        let end = tokio::time::timeout(std::time::Duration::from_secs(5), body.next()).await;
        assert!(matches!(end, Ok(None)), "an empty drained body ends");
        drop(tx);
    }

    /// The tag the `closed` frame must carry for `reason`; a new reason
    /// breaks this match until its tag is named here.
    const fn expected_tag(reason: CloseReason) -> &'static str {
        match reason {
            CloseReason::OverCeiling => "over_ceiling",
            CloseReason::Revoked => "revoked",
            CloseReason::Ended => "ended",
        }
    }

    // Every close reason ends the stream with one `closed` frame whose data is
    // that reason's fixed tag, and nothing after it.
    #[tokio::test]
    async fn a_closed_session_stream_ends_with_its_fixed_tag() {
        let reasons = [
            CloseReason::OverCeiling,
            CloseReason::Revoked,
            CloseReason::Ended,
        ];
        let tags: Vec<&str> = reasons.iter().map(|r| expected_tag(*r)).collect();
        for reason in reasons {
            let (armed, _signals) = crate::server::shutdown::tests::armed_with(
                crate::server::shutdown::ShutdownPlan::bare("test"),
                std::time::Duration::from_secs(5),
                Arc::new(std::sync::atomic::AtomicI32::new(0)),
            );
            let (tx, rx) = tokio::sync::mpsc::channel::<SsePatch>(4);
            let (closer_tx, closer) = tokio::sync::watch::channel(Liveness::Open);
            let mut body = std::pin::pin!(session_stream(rx, (), closer, armed.drain()));
            assert!(tx.send(SsePatch("live".into())).await.is_ok());
            let first = body.next().await;
            assert!(matches!(first, Some(Ok(ref b)) if b.as_ref() == b"live"));
            closer_tx.send_replace(Liveness::Closed(reason));
            assert!(tx.send(SsePatch("late".into())).await.is_ok());
            let bound = std::time::Duration::from_secs(5);
            let closed = tokio::time::timeout(bound, body.next()).await;
            let want = format!("event: closed\ndata: {}\n\n", expected_tag(reason));
            assert!(
                matches!(closed, Ok(Some(Ok(ref b))) if b.as_ref() == want.as_bytes()),
                "{reason:?} yields its fixed frame: {closed:?}"
            );
            assert!(
                tags.contains(&reason.tag()),
                "{reason:?} tag is in the fixed set"
            );
            let end = tokio::time::timeout(bound, body.next()).await;
            assert!(
                matches!(end, Ok(None)),
                "{reason:?}: nothing follows the closed frame"
            );
        }
    }

    // A closer dropped with the session entry still open ends the stream with
    // no `closed` frame: there is no reason to tell.
    #[tokio::test]
    async fn a_dropped_closer_ends_the_stream_without_a_frame() {
        let (armed, _signals) = crate::server::shutdown::tests::armed_with(
            crate::server::shutdown::ShutdownPlan::bare("test"),
            std::time::Duration::from_secs(5),
            Arc::new(std::sync::atomic::AtomicI32::new(0)),
        );
        let (tx, rx) = tokio::sync::mpsc::channel::<SsePatch>(4);
        let (closer_tx, closer) = tokio::sync::watch::channel(Liveness::Open);
        let mut body = std::pin::pin!(session_stream(rx, (), closer, armed.drain()));
        drop(closer_tx);
        let end = tokio::time::timeout(std::time::Duration::from_secs(5), body.next()).await;
        assert!(matches!(end, Ok(None)), "a dropped closer ends the body");
        drop(tx);
    }
}

#[cfg(all(test, feature = "web"))]
mod sse_reconnect_reconcile_tests {
    //! Drives the production reconnect reconciliation (`reconcile_path`) and
    //! the driver's entry commit (`commit_entry`):
    //! 1. A reconnect whose `?path=` differs from the session's entered path
    //!    enters it once, re-rendering `last_view` id-stamped for the resync.
    //! 2. A reconnect at the already-entered path enters nothing: the driver
    //!    drops it at commit time.
    //! 3. An invalid path (contains `?` or `#`, or no leading `/`) or an
    //!    unrouted path enters nothing.
    //! 4. The sub-app base prefix is stripped once before matching, on a
    //!    segment boundary (`/app` never strips `/apple`); a path outside the
    //!    base enters nothing.
    //! 5. A full enter queue refuses rather than waits.
    //! 6. Reconnects queued at one new path enter it once; a page load
    //!    re-enters even the entered path.
    //! 7. A malformed `?path=` is refused as `BadRequest`.
    //! 8. A malformed base path is refused once, when the router is built.

    use super::*;
    use crate::web::route::{RenderArg, RenderRefusal, Route, RoutePath, render_route};
    use crate::web::store::MemoryStore;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::mpsc::channel;

    /// A minimal two-page model: `Home` or `Detail(String)`.
    #[derive(Clone, Debug, PartialEq)]
    enum TestPage {
        Home,
        Detail(String),
    }

    impl crate::retained::RetainedBytes for TestPage {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    type TestView = Arc<dyn Fn(TestPage) -> Html<()> + Send + Sync>;

    /// A session seeded on one page plus the collaborators `sse_handler` and the driver use.
    struct Fixture {
        entry: SessionHandle<TestPage, ()>,
        enter_rx: Receiver<EnterRequest>,
        route_entry: RouteEntry<TestPage, ()>,
        route_matched: RouteMatched,
        view: TestView,
        store: Arc<dyn store::SessionStore<TestPage, ()>>,
        /// How many times the app's entry fn ran, i.e. how many entry Cmds were produced.
        entry_fn_runs: Arc<AtomicUsize>,
    }

    fn routes() -> Vec<Route<TestPage>> {
        vec![
            Route::new("/", |_| Some(TestPage::Home)),
            Route::new("/items/:id", |p| p.first().cloned().map(TestPage::Detail)),
        ]
    }

    /// The fixture's page renderer, as the emitter writes one per page type.
    fn render(page: &TestPage) -> Result<RoutePath, RenderRefusal> {
        match page {
            TestPage::Home => render_route(&routes(), 0, &[]),
            TestPage::Detail(id) => render_route(&routes(), 1, &[RenderArg::Text(id)]),
        }
    }

    /// The page variant as text, so a test can assert which page a resync ships.
    fn label_view() -> TestView {
        Arc::new(|p| {
            Html::HText(match p {
                TestPage::Home => "home-page".to_string(),
                TestPage::Detail(id) => format!("detail-{id}"),
            })
        })
    }

    /// Parse a test path the way the request boundary does.
    #[allow(clippy::expect_used)] // test helper: every path passed here is well-formed
    fn dp(path: &str) -> route::DecodedPath {
        route::DecodedPath::parse(path).expect("well-formed test path")
    }

    /// `client_route_path` under `base`, stripped the way `build_web_router`
    /// strips it (the decoded form of the app's [`crate::encoding::MountBase`]).
    #[allow(clippy::expect_used)] // test helper: every base passed here is well-formed
    fn route_path(
        raw: &str,
        base: &str,
    ) -> Result<Option<route::DecodedPath>, crate::server::RequestRejection> {
        let base = parse_mount_base(base).expect("well-formed test base");
        client_route_path(raw, base.to_decoded())
    }

    fn make_session(page: TestPage, entered_path: Option<&str>, view: TestView) -> Fixture {
        let routes_arc = Arc::new(routes());
        let routes_for_match = routes_arc.clone();
        let render = Arc::new(render);
        let entry_fn_runs = Arc::new(AtomicUsize::new(0));
        let runs = entry_fn_runs.clone();
        let route_entry = routed_entry(
            routes_arc,
            TestPage::Home,
            move |p: TestPage, _m: TestPage| {
                runs.fetch_add(1, Ordering::SeqCst);
                (p, IpeCmd::None)
            },
            Arc::clone(&render),
        );
        let route_matched = routed_lookup(routes_for_match, render);
        let model = page.clone();
        let last_view = (view)(model.clone());
        let (msg_tx, _rx) = channel::<()>(1);
        let (enter_tx, enter_rx) = channel::<EnterRequest>(ENTER_QUEUE_CAP.get());
        let entry = Arc::new(Mutex::new(SessionEntry {
            model,
            rendered: Rendered::first(SessionKeys::distinct(), last_view, PageUrl::Unrouted),
            tabs: TabSeqs::default(),
            seq: 0,
            sse_tx: None,
            msg_tx,
            event_tx: tokio::sync::mpsc::channel(1).0,
            entered_path: entered_path.map(dp),
            enter_tx,
            #[cfg(feature = "debugger")]
            history: crate::debugger::RecordBuffer::measured(
                page,
                crate::debugger::DEFAULT_HISTORY_CAP,
            ),
            #[cfg(feature = "debugger")]
            debug_cursor: None,
            liveness: crate::web::SessionLiveness::default(),
            charge: crate::web::budget::Charge::detached(),
            cmds: Arc::new(crate::web::budget::SessionCmds::new()),
            port_life: None,
        }));
        Fixture {
            entry,
            enter_rx,
            route_entry,
            route_matched,
            view,
            store: Arc::new(MemoryStore::new(Duration::from_secs(60))),
            entry_fn_runs,
        }
    }

    /// Commit one queued request as the driver would: 1 when it entered, 0 when it was already entered.
    async fn drive_one(fx: &Fixture, request: EnterRequest) -> usize {
        let commit = commit_entry(
            &Arc::downgrade(&fx.entry),
            request,
            &fx.route_entry,
            &unrouted_page_url(),
            &*fx.view,
            &fx.store,
            &pubsub::SessionScope::new("sid-test".to_owned()),
        )
        .await;
        assert!(
            !matches!(commit, EntryCommit::SessionGone),
            "a live session never reports itself gone"
        );
        usize::from(matches!(commit, EntryCommit::Entered(..)))
    }

    /// Reconcile `client_path` under `base` exactly as `sse_handler` does
    /// (`client_route_path`, then `reconcile_path`) and, when an entry was
    /// queued, commit it as the driver would.
    ///
    /// Returns how many entries the driver committed (0 or 1) and the reply body.
    async fn reconnect(fx: &mut Fixture, client_path: &str, base: &str) -> (usize, Option<String>) {
        let outcome = match route_path(client_path, base) {
            Ok(Some(path)) => reconcile_path(&fx.entry, &fx.route_matched, &path),
            Ok(None) | Err(_) => ReconcileOutcome::Unchanged,
        };
        let ReconcileOutcome::Entering(reply_rx) = outcome else {
            assert!(
                fx.enter_rx.try_recv().is_err(),
                "a non-entering reconcile must queue nothing"
            );
            return (0, None);
        };
        let queued = fx.enter_rx.try_recv();
        assert!(
            queued.is_ok(),
            "an Entering outcome must have queued a request"
        );
        let Ok(request) = queued else {
            return (0, None);
        };
        let committed = drive_one(fx, request).await;
        (
            committed,
            await_entry(reply_rx)
                .await
                .map(|r| r.page.html.as_str().to_owned()),
        )
    }

    /// Two reconnects at one new path, both queued before the driver runs,
    /// enter it once: the driver, not the enqueuer, decides "already entered".
    #[tokio::test]
    async fn concurrent_reconciles_at_one_path_enter_once() {
        let mut fx = make_session(
            TestPage::Detail("42".into()),
            Some("/items/42"),
            label_view(),
        );
        let first = reconcile_path(&fx.entry, &fx.route_matched, &dp("/items/7"));
        let second = reconcile_path(&fx.entry, &fx.route_matched, &dp("/items/7/"));
        assert!(matches!(first, ReconcileOutcome::Entering(_)));
        assert!(matches!(second, ReconcileOutcome::Entering(_)));

        let mut committed = 0;
        while let Ok(request) = fx.enter_rx.try_recv() {
            committed += drive_one(&fx, request).await;
        }

        assert_eq!(committed, 1, "one path, one committed entry");
        assert_eq!(
            fx.entry_fn_runs.load(Ordering::SeqCst),
            1,
            "the entry fn (and so its Cmd) ran once"
        );
        assert_eq!(model_of(&fx.entry), TestPage::Detail("7".into()));
    }

    /// A reconnect at another spelling of the entered path (`/items/%41` after
    /// `/items/A`) dedupes against one canonical key and enters nothing.
    #[tokio::test]
    async fn reconcile_at_an_alternate_spelling_enters_nothing() {
        let mut fx = make_session(TestPage::Detail("A".into()), Some("/items/A"), label_view());
        let (committed, _) = reconnect(&mut fx, "/items/%41", "").await;
        assert_eq!(committed, 0, "one canonical path, no second entry");
        assert_eq!(
            fx.entry_fn_runs.load(Ordering::SeqCst),
            0,
            "no entry Cmd ran"
        );
    }

    /// A page GET re-enters even the path the session already entered, so a
    /// reload runs the entry Cmd again.
    #[tokio::test]
    async fn load_of_the_entered_path_enters_again() {
        let mut fx = make_session(TestPage::Home, Some("/"), label_view());
        let enter_tx = fx
            .entry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .enter_tx
            .clone();
        assert!(queue_entry(&enter_tx, dp("/"), EnterMode::Load).is_some());
        let queued = fx.enter_rx.try_recv();
        assert!(queued.is_ok(), "the load was queued");
        let Ok(request) = queued else {
            return;
        };
        assert_eq!(drive_one(&fx, request).await, 1);
        assert_eq!(fx.entry_fn_runs.load(Ordering::SeqCst), 1);
    }

    /// Helper: read the current rendered text from the session's `last_view`.
    fn rendered_text(entry: &SessionHandle<TestPage, ()>) -> String {
        render_html(
            entry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .rendered
                .last_view(),
        )
    }

    fn model_of(entry: &SessionHandle<TestPage, ()>) -> TestPage {
        entry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .model
            .clone()
    }

    #[tokio::test]
    async fn differing_url_enters_once_then_is_unchanged() {
        // Entered at Detail("42"), but the browser now shows "/".
        let mut fx = make_session(
            TestPage::Detail("42".into()),
            Some("/items/42"),
            label_view(),
        );
        assert!(rendered_text(&fx.entry).contains("detail-42"));

        let (entered, body) = reconnect(&mut fx, "/", "").await;
        assert_eq!(entered, 1, "a differing path enters once");
        assert!(
            body.is_some_and(|b| b.contains("home-page")),
            "the reply carries the entered page's body"
        );
        assert_eq!(model_of(&fx.entry), TestPage::Home);
        assert!(rendered_text(&fx.entry).contains("home-page"));

        let (again, _) = reconnect(&mut fx, "/", "").await;
        assert_eq!(again, 0, "a reconnect at the entered path enters nothing");
    }

    /// The reconcile commit leaves `last_view` and `index` id-stamped, as the
    /// page and update renders do, so a click on the resynced page resolves.
    #[tokio::test]
    async fn entry_stamps_ids_so_handlers_resolve() {
        let view: TestView = Arc::new(|_p| {
            Html::HElement(
                "div".into(),
                vec![Attribute::EventAttr(Event::OnMsg(
                    "click".into(),
                    Box::new(()),
                ))],
                vec![Html::HText("go".into())],
            )
        });
        let mut fx = make_session(TestPage::Home, None, view);

        let (entered, _) = reconnect(&mut fx, "/", "").await;
        assert_eq!(entered, 1);

        let g = fx.entry.lock().unwrap_or_else(|e| e.into_inner());
        let body = render_html(g.rendered.last_view());
        assert!(
            body.contains("data-ipe-hid=\"r\""),
            "entered resync body must stamp data-ipe-hid: {body}"
        );
        assert!(
            body.contains("ipe-id=\"r\""),
            "entered resync body must stamp ipe-id: {body}"
        );
        assert_eq!(
            g.rendered.resolve(&g.rendered.epoch(), "r", "click", &[]),
            Ok(Some(())),
            "entered handler index must resolve the stamped ipe-id"
        );
        assert_eq!(g.entered_path, Some(dp("/")));
    }

    #[tokio::test]
    async fn same_entered_path_is_unchanged() {
        let mut fx = make_session(TestPage::Home, Some("/"), label_view());
        let before = rendered_text(&fx.entry);

        let (entered, _) = reconnect(&mut fx, "/", "").await;

        assert_eq!(entered, 0);
        assert_eq!(model_of(&fx.entry), TestPage::Home);
        assert_eq!(rendered_text(&fx.entry), before);
    }

    #[tokio::test]
    async fn invalid_path_enters_nothing() {
        let mut fx = make_session(TestPage::Home, None, label_view());
        let before = rendered_text(&fx.entry);
        for bad in ["/?foo=bar", "/#anchor", "items/1", ""] {
            let (entered, _) = reconnect(&mut fx, bad, "").await;
            assert_eq!(entered, 0, "invalid path {bad:?} must enter nothing");
        }
        assert_eq!(rendered_text(&fx.entry), before);
    }

    #[tokio::test]
    async fn unroutable_path_enters_nothing() {
        let mut fx = make_session(TestPage::Home, None, label_view());
        let before = rendered_text(&fx.entry);

        let (entered, _) = reconnect(&mut fx, "/favicon.ico", "").await;

        assert_eq!(entered, 0);
        assert_eq!(rendered_text(&fx.entry), before);
    }

    /// A sub-app at "/app" reports its full `location.pathname`; the base is
    /// stripped once and the base-relative path is what the session records.
    #[tokio::test]
    async fn sub_app_base_prefix_is_stripped_before_matching() {
        let mut fx = make_session(TestPage::Home, Some("/"), label_view());

        let (entered, _) = reconnect(&mut fx, "/app/items/5", "/app").await;

        assert_eq!(entered, 1);
        assert_eq!(model_of(&fx.entry), TestPage::Detail("5".into()));
        assert_eq!(
            fx.entry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entered_path,
            Some(dp("/items/5")),
            "entered_path is base-relative"
        );
        let (again, _) = reconnect(&mut fx, "/app/items/5", "/app").await;
        assert_eq!(again, 0, "the base-relative dedupe holds under a base");
    }

    /// A sub-app opened at its bare base: the proxy forwarded "/", the browser
    /// reports "/app"; both are the root page, so the entry Cmd does not rerun.
    #[tokio::test]
    async fn bare_base_is_the_entered_root() {
        let mut fx = make_session(TestPage::Home, Some("/"), label_view());

        let (entered, _) = reconnect(&mut fx, "/app", "/app").await;

        assert_eq!(
            entered, 0,
            "\"/app\" under base \"/app\" is the entered \"/\""
        );
    }

    /// A trailing slash names the page the matcher already entered.
    #[tokio::test]
    async fn trailing_slash_is_the_entered_path() {
        let mut fx = make_session(TestPage::Detail("5".into()), Some("/items/5"), label_view());

        let (entered, _) = reconnect(&mut fx, "/items/5/", "").await;

        assert_eq!(entered, 0, "\"/items/5/\" is the entered \"/items/5\"");
    }

    /// The base is stripped only at a segment boundary; a path outside the
    /// base enters nothing.
    #[tokio::test]
    async fn path_outside_the_base_enters_nothing() {
        let mut fx = make_session(TestPage::Home, Some("/"), label_view());
        let before = rendered_text(&fx.entry);

        let (glued, _) = reconnect(&mut fx, "/appitems/5", "/app").await;
        let (outside, _) = reconnect(&mut fx, "/items/5", "/app").await;

        assert_eq!(glued, 0, "\"/appitems/5\" is not under \"/app\"");
        assert_eq!(outside, 0, "\"/items/5\" is not under \"/app\"");
        assert_eq!(model_of(&fx.entry), TestPage::Home);
        assert_eq!(rendered_text(&fx.entry), before);
    }

    /// A driver whose enter queue is full refuses the entry instead of waiting.
    #[tokio::test]
    async fn full_enter_queue_is_refused() {
        let fx = make_session(TestPage::Home, None, label_view());
        let enter_tx = fx
            .entry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .enter_tx
            .clone();
        for _ in 0..ENTER_QUEUE_CAP.get() {
            assert!(queue_entry(&enter_tx, dp("/"), EnterMode::Load).is_some());
        }
        assert!(matches!(
            reconcile_path(&fx.entry, &fx.route_matched, &dp("/items/1")),
            ReconcileOutcome::Refused
        ));
        drop(fx.enter_rx);
        assert!(
            queue_entry(&enter_tx, dp("/"), EnterMode::Load).is_none(),
            "a closed driver queue refuses"
        );
    }
    /// The base is a path prefix, not a string prefix: `/app` strips `/app/x`
    /// to `/x` and `/app` to `/`, and `/apple` is not under it.
    #[tokio::test]
    async fn base_strip_is_segment_bounded() {
        let parsed = |p: &str| route::DecodedPath::parse(p).ok();
        assert_eq!(route_path("/app/x", "/app").ok().flatten(), parsed("/x"));
        assert_eq!(route_path("/app", "/app").ok().flatten(), parsed("/"));
        assert_eq!(route_path("/app/", "/app").ok().flatten(), parsed("/"));
        assert_eq!(
            route_path("/apple", "/app").ok().flatten(),
            None,
            "/apple is not under base /app"
        );
        // Stripping compares decoded segments: an encoded base segment is the
        // same segment.
        assert_eq!(
            route_path("/%61pp/items/5", "/app").ok().flatten(),
            parsed("/items/5")
        );

        // End to end: `/apple/items/5` under base `/app` is never read as
        // `le/items/5` or `/items/5`; it enters nothing.
        let mut fx = make_session(TestPage::Home, None, label_view());
        let before = rendered_text(&fx.entry);
        let (entered, _) = reconnect(&mut fx, "/apple/items/5", "/app").await;
        assert_eq!(entered, 0);
        assert_eq!(model_of(&fx.entry), TestPage::Home);
        assert_eq!(rendered_text(&fx.entry), before);
        // `/app` itself enters the sub-app's root route.
        let mut fx = make_session(TestPage::Detail("9".into()), Some("/items/9"), label_view());
        let (entered, _) = reconnect(&mut fx, "/app", "/app").await;
        assert_eq!(entered, 1);
        assert_eq!(model_of(&fx.entry), TestPage::Home);
    }

    /// A malformed `?path=` is the fixed `BadRequest`, answered before any
    /// session is touched; a non-path value names nothing to reconcile.
    #[test]
    fn malformed_client_path_is_bad_request() {
        for bad in ["/items/%zz", "/%", "/items/%C0%AF"] {
            assert!(
                matches!(
                    route_path(bad, ""),
                    Err(crate::server::RequestRejection::BadRequest)
                ),
                "{bad} must be refused"
            );
        }
        for skip in ["items/1", "/?a=b", "/#x"] {
            assert!(
                matches!(route_path(skip, ""), Ok(None)),
                "{skip} names no route path"
            );
        }
    }

    /// A base path outside the mount-base grammar is refused when the router
    /// is built, as the typed `StartupRefusal::MountBase` naming the base; a
    /// well-formed base and the empty root are admitted.
    #[test]
    fn non_mount_base_path_is_refused_at_build() {
        for bad in ["/a b", "/app/x%41", "/a\"b", "/a//b", "/app/.."] {
            assert!(
                matches!(
                    parse_mount_base(bad),
                    Err(StartupRefusal::MountBase { ref base, .. }) if base.raw() == bad
                ),
                "base {bad} must be refused"
            );
        }
        assert_eq!(parse_mount_base(""), Ok(crate::encoding::MountBase::root()));
        assert!(parse_mount_base("/_ipe/console").is_ok_and(|b| b.prefix() == "/_ipe/console"));
    }

    /// A refused base path is escaped once on the operator line: a `\` in it
    /// renders as `\\`, never re-escaped to `\\\\`.
    #[test]
    fn startup_refusal_scrubs_the_base_once() {
        let refusals = [
            parse_mount_base("/%zz\\").err(),
            parse_mount_base("/a\\b").err(),
        ];
        let expected = [
            "web base path \"/%zz\\\\\" is not a mount base",
            "web base path \"/a\\\\b\" is not a mount base",
        ];
        for (refusal, expected) in refusals.into_iter().zip(expected) {
            let rendered = refusal
                .map(|r| crate::system::ScrubbedLine::of_refusal(&r).to_string())
                .unwrap_or_default();
            assert!(
                rendered.starts_with(expected) && !rendered.contains("\\\\\\\\"),
                "{rendered:?} must start with {expected:?}"
            );
        }
    }

    /// A refused base path renders bidi overrides and control characters as
    /// visible escapes, never raw into the startup log.
    #[test]
    fn startup_refusal_scrubs_bidi_and_controls() {
        let hostile = "/%zz\u{202e}\n\u{1b}[31m";
        {
            let refusal = parse_mount_base(hostile).err();
            assert!(
                matches!(
                    &refusal,
                    Some(StartupRefusal::MountBase { base, .. })
                        if *base == crate::system::RefusedText::new(hostile)
                ),
                "{refusal:?}"
            );
            let rendered = refusal
                .map(|r| crate::system::ScrubbedLine::of_refusal(&r).to_string())
                .unwrap_or_default();
            assert!(
                !rendered.contains('\u{202e}')
                    && !rendered.contains('\n')
                    && !rendered.contains('\u{1b}'),
                "a startup refusal must scrub the base it names: {rendered:?}"
            );
        }
    }

    /// A base path that does not decode is refused where the app's context is
    /// built, as the typed `StartupRefusal::MountBase` naming the base; the
    /// empty base is the root, which strips nothing.
    #[test]
    fn malformed_base_path_is_refused_at_build() {
        for bad in ["/%zz", "/app/%", "/%C0%AF"] {
            assert!(
                matches!(
                    parse_mount_base(bad),
                    Err(StartupRefusal::MountBase { ref base, .. }) if base.raw() == bad
                ),
                "base {bad} must be refused"
            );
        }
        assert_eq!(
            parse_mount_base("").map(|base| base.to_decoded().clone()),
            Ok(dp("/"))
        );
        assert_eq!(
            route_path("/items/5", "").ok().flatten(),
            Some(dp("/items/5"))
        );
    }
}

#[cfg(all(test, feature = "web"))]
mod static_noise_mime_tests {
    use super::{noise_candidate, static_noise_mime};
    use crate::path_core::Regime;

    #[test]
    fn noise_candidate_windows_refuses_escaping_paths() {
        for uri in [
            "/con.ico",
            "/C:x.ico",
            "/x:y.ico",
            "/.well-known/..%5C..%5Cx",
            "/.well-known/a.",
        ] {
            assert_eq!(
                noise_candidate("C:\\site", uri, Regime::Windows),
                None,
                "{uri:?}"
            );
        }
        let ok = noise_candidate("C:\\site", "/a/favicon.ico", Regime::Windows);
        assert_eq!(
            ok,
            Some((
                std::path::PathBuf::from("C:\\site\\a\\favicon.ico"),
                "image/x-icon"
            ))
        );
    }

    #[test]
    fn noise_candidate_unix_decodes_once_and_accepts_legal_names() {
        assert_eq!(
            noise_candidate("/srv/site", "/con.ico", Regime::Unix),
            Some((
                std::path::PathBuf::from("/srv/site/con.ico"),
                "image/x-icon"
            ))
        );
        assert_eq!(
            noise_candidate("/srv/site", "/fav%69con.ico", Regime::Unix),
            Some((
                std::path::PathBuf::from("/srv/site/favicon.ico"),
                "image/x-icon"
            ))
        );
        for uri in ["/", "/a/../x.ico", "/a%2F..%2Fx.ico", "/a//b.ico"] {
            assert_eq!(
                noise_candidate("/srv/site", uri, Regime::Unix),
                None,
                "{uri:?}"
            );
        }
    }

    #[test]
    fn known_browser_noise_extensions_map() {
        assert_eq!(static_noise_mime("ico"), "image/x-icon");
        assert_eq!(static_noise_mime("png"), "image/png");
        assert_eq!(static_noise_mime("css"), "text/css; charset=utf-8");
        assert_eq!(static_noise_mime("js"), "text/javascript; charset=utf-8");
        assert_eq!(static_noise_mime("json"), "application/json");
        assert_eq!(static_noise_mime("woff2"), "font/woff2");
    }

    #[test]
    fn wasm_serves_as_application_wasm() {
        assert_eq!(static_noise_mime("wasm"), "application/wasm");
    }

    #[test]
    fn static_noise_mime_agrees_with_media_type() {
        use crate::bundle_route::MediaType;
        for (ext, media) in MediaType::BY_EXTENSION {
            assert_eq!(static_noise_mime(ext), media.header_value(), "{ext}");
        }
        for (ext, kept) in [
            ("ico", "image/x-icon"),
            ("png", "image/png"),
            ("jpg", "image/jpeg"),
            ("jpeg", "image/jpeg"),
            ("gif", "image/gif"),
            ("svg", "image/svg+xml"),
            ("webp", "image/webp"),
            ("css", "text/css; charset=utf-8"),
            ("map", "application/json"),
            ("json", "application/json"),
            ("txt", "text/plain; charset=utf-8"),
            ("xml", "application/xml"),
            ("woff", "font/woff"),
            ("woff2", "font/woff2"),
            ("ttf", "font/ttf"),
            ("wasm", "application/wasm"),
        ] {
            assert_eq!(static_noise_mime(ext), kept, "{ext}");
        }
    }

    #[test]
    fn unknown_extension_falls_back_to_octet_stream() {
        assert_eq!(static_noise_mime("dat"), "application/octet-stream");
        assert_eq!(static_noise_mime(""), "application/octet-stream");
    }
}

// Live-session isolation for a recursion trip. `drive_session` folds each Msg
// through the user `update` inside a `tokio::spawn`ed task; a recursion trip in
// `update` unwinds into that spawn boundary, ending only the tripping session's
// driver while the process — and every other session's driver — survives. This
// module pins that isolation at the spawn boundary the driver uses.
#[cfg(all(test, feature = "tokio", not(target_arch = "wasm32")))]
mod recursion_session_isolation_tests {
    // A session-`update` that trips the recursion guard, spawned exactly as
    // `drive_session` spawns its fold task, dies as a panicking `JoinError`
    // (its session is lost) — and a sibling session's spawned update, driven
    // concurrently, still completes. The process outlives the trip.
    #[tokio::test]
    async fn a_recursion_trip_in_update_ends_only_its_session() {
        // The tripping session: its update raises the exact recursion-guard trip
        // message inside the spawned task, mirroring an unbounded `update`.
        let tripping = crate::threads::raw_for_tests::spawn(async {
            let _g = crate::core::recursion_guard();
            panic!("maximum recursion depth exceeded");
        });

        // A healthy sibling session driven concurrently on its own spawned task.
        let healthy = crate::threads::raw_for_tests::spawn(async { 21_i64 * 2 });

        let tripping_result = tripping.await;
        let healthy_result = healthy.await;

        // The tripping session's driver ended by panic — that session is lost.
        let join_err = tripping_result
            .expect_err("the tripping session's task must end by panic, not complete");
        assert!(
            join_err.is_panic(),
            "the session driver ends via the spawn boundary's panic funnel, \
             so the trip is isolated to this one session"
        );

        // The process survived: the sibling session completed normally.
        assert_eq!(
            healthy_result.expect("a healthy concurrent session must complete"),
            42,
            "a concurrent session is unaffected by another session's trip"
        );
    }
}

/// Env-var coverage for the security-critical `IPE_WEB_*` settings.
///
/// Each test covers: (a) the `IPE_WEB_*` name takes effect, (b) unset →
/// unchanged default behavior.
///
/// These tests mutate the runtime's env overlay (never the process `environ`;
/// see the rationale in `system.rs`). Each test cleans up after itself.
#[cfg(all(test, feature = "web"))]
mod security_env_tests {

    // ── IPE_WEB_CSRF_ORIGIN_CHECK ─────────────────────────────────────────────
    //
    // The switch is part of the process's security posture, fixed once; its
    // name is read through the registered key.

    #[test]
    fn csrf_origin_check_new_name_takes_effect() {
        use crate::env_grammar::EnvFlag;
        use crate::env_registry::security::WEB_CSRF_ORIGIN_CHECK;
        let posture = |pairs: &'static [(&str, &str)]| {
            crate::env_registry::security::SecurityPosture::from_lookup(|name| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
                    .ok_or(std::env::VarError::NotPresent)
            })
        };
        assert_eq!(WEB_CSRF_ORIGIN_CHECK.name(), "IPE_WEB_CSRF_ORIGIN_CHECK");
        // (a) set → "off" takes effect.
        assert_eq!(
            posture(&[("IPE_WEB_CSRF_ORIGIN_CHECK", "off")]).csrf_origin_check,
            EnvFlag::Off
        );
        // (b) unset → on, the secure default.
        assert_eq!(posture(&[]).csrf_origin_check, EnvFlag::On);
    }

    // ── IPE_WEB_FRAME_ANCESTORS ───────────────────────────────────────────────
    //
    // `frame_ancestors()` is memoized in a `OnceLock`. We test the env-read
    // layer: set → value, unset → Err (→ `None` in production).

    #[test]
    fn frame_ancestors_new_name_takes_effect() {
        crate::system::locked_remove_var("IPE_WEB_FRAME_ANCESTORS");

        // (a) set → value
        crate::system::locked_set_var("IPE_WEB_FRAME_ANCESTORS", "https://app.example.com");
        assert_eq!(
            crate::env_registry::web_tuning::WEB_FRAME_ANCESTORS
                .raw()
                .as_deref(),
            Ok("https://app.example.com"),
            "IPE_WEB_FRAME_ANCESTORS must be read"
        );
        crate::system::locked_remove_var("IPE_WEB_FRAME_ANCESTORS");

        // (b) unset → Err; frame_ancestors() returns None (same-origin mode).
        assert!(
            crate::env_registry::web_tuning::WEB_FRAME_ANCESTORS
                .raw()
                .is_err(),
            "unset → Err; frame_ancestors defaults to None (same-origin mode)"
        );
    }

    // ── IPE_WEB_MAX_BODY_BYTES (Web path) ────────────────────────────────────
    //
    // The Web path's ceiling reads live from env each call (not memoized), so
    // the production read is driven directly.

    #[test]
    fn web_max_body_bytes_new_name_and_default() {
        let read = || super::WEB_MAX_BODY_CEILING.read::<usize>();
        crate::system::locked_remove_var("IPE_WEB_MAX_BODY_BYTES");
        // Unset → default (5 MiB); a rename bug that silently zeros this would
        // reject all /_ipe/event POSTs.
        let absent = read();
        crate::system::locked_set_var("IPE_WEB_MAX_BODY_BYTES", "8192");
        let overridden = read();
        crate::system::locked_remove_var("IPE_WEB_MAX_BODY_BYTES");
        assert_eq!(
            absent,
            Ok(5 << 20),
            "unset → 5 MiB default must be preserved"
        );
        assert_eq!(
            overridden,
            Ok(8192),
            "IPE_WEB_MAX_BODY_BYTES must take effect"
        );
    }
}

#[cfg(all(test, feature = "web"))]
mod watch_status_handler_tests {
    //! Regression-locks the `POST /_ipe/watch/status` trust boundary.
    //!
    //! The endpoint is a dev-only, token-gated build-status sink. Every refusal
    //! path and every side-effect path is covered here without weakening any gate.
    //!
    //! Tests call the handler through a minimal axum router built directly from
    //! `WebState`, matching the pattern used by `session_lost_body_tests` and
    //! `reload_push_tests` in this file.

    use super::*;
    use crate::system::{locked_remove_var, locked_set_var};
    use crate::web::sse;
    use crate::web::store::{MemoryStore, SessionStore};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use std::time::Duration;
    use tower::ServiceExt; // oneshot

    // ── Minimal WebState fixture ──────────────────────────────────────────────
    //
    // The handler only touches `watch_build_status` (the status store) and
    // `store.web_sessions()` (to broadcast SSE). Every other WebState field
    // is unused by this handler, so we erase the generics to `()` throughout.

    type TestModel = ();
    type TestMsg = ();
    type TestStore = MemoryStore<TestModel, TestMsg>;
    type TestWebState = WebState<
        TestModel,
        TestMsg,
        fn() -> (),
        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
        fn(TestModel) -> Html<TestMsg>,
        fn(TestModel) -> IpeSub<TestMsg>,
    >;

    // Named fn items so `Arc::new(<fn>)` produces the exact fn-pointer type
    // encoded in `TestWebState` — anonymous closures have distinct opaque
    // types that Rust will not coerce to `fn(…)` pointers in Arc struct fields.
    fn test_init() {}
    fn test_update(_msg: TestMsg, model: TestModel) -> (TestModel, IpeCmd<TestMsg>) {
        (model, IpeCmd::None)
    }
    fn test_view(_model: TestModel) -> Html<TestMsg> {
        Html::HText(String::new())
    }
    fn test_subs(_model: TestModel) -> IpeSub<TestMsg> {
        IpeSub::None
    }
    fn test_param_resolver(_path: &crate::web::route::DecodedPath) -> crate::dict::IpeDict<String> {
        crate::dict::dict_empty()
    }
    fn test_route_matched(p: &crate::web::route::DecodedPath) -> crate::web::RouteLookup {
        crate::web::RouteLookup::single_page(p)
    }

    fn make_state(store: Arc<TestStore>) -> TestWebState {
        WebState {
            store: store as Arc<dyn store::SessionStore<TestModel, TestMsg>>,
            init: Arc::new(test_init),
            update: Arc::new(test_update),
            view: Arc::new(test_view),
            subs: Arc::new(test_subs),
            route_entry: Arc::new(|model, _path| route::Entered {
                model,
                cmd: IpeCmd::None,
            }),
            param_resolver: Arc::new(test_param_resolver),
            route_matched: Arc::new(test_route_matched),
            page_url: crate::web::unrouted_page_url(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(crate::web::MountContext::Root),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            )),
        }
    }

    fn make_router(state: TestWebState) -> Router {
        Router::new()
            .route(
                "/_ipe/watch/status",
                post(
                    handlers::watch_status_handler::<
                        TestModel,
                        TestMsg,
                        fn() -> (),
                        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
                        fn(TestModel) -> Html<TestMsg>,
                        fn(TestModel) -> IpeSub<TestMsg>,
                    >,
                ),
            )
            .with_state(state)
    }

    fn make_session_handle(sse_tx: Option<SseTx>) -> store::SessionHandle<TestModel, TestMsg> {
        let (msg_tx, _rx) = mpsc::channel::<TestMsg>(1);
        let tree: Html<TestMsg> = Html::HText(String::new());
        Arc::new(Mutex::new(SessionEntry {
            model: (),
            rendered: Rendered::first(SessionKeys::distinct(), tree, PageUrl::Unrouted),
            tabs: TabSeqs::default(),
            seq: 0,
            sse_tx,
            msg_tx,
            event_tx: tokio::sync::mpsc::channel(1).0,
            entered_path: None,
            enter_tx: tokio::sync::mpsc::channel(1).0,
            #[cfg(feature = "debugger")]
            history: crate::debugger::RecordBuffer::measured(
                (),
                crate::debugger::DEFAULT_HISTORY_CAP,
            ),
            #[cfg(feature = "debugger")]
            debug_cursor: None,
            liveness: crate::web::SessionLiveness::default(),
            charge: crate::web::budget::Charge::detached(),
            cmds: Arc::new(crate::web::budget::SessionCmds::new()),
            port_life: None,
        }))
    }

    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn post_status(
        router: Router,
        token_header: Option<&str>,
        body: &str,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/_ipe/watch/status")
            .header("content-type", "application/json");
        if let Some(tok) = token_header {
            builder = builder.header("x-ipe-hot-token", tok);
        }
        let req = builder
            .body(Body::from(body.to_owned()))
            .expect("build request");
        router.oneshot(req).await.expect("router responds")
    }

    // ── 1. Token refusal ─────────────────────────────────────────────────────

    /// No `X-Ipe-Hot-Token` header → 403.
    #[tokio::test]
    async fn token_missing_is_403() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "secret-token");

        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let router = make_router(make_state(store));
        let resp = post_status(router, None, r#"{"ok":true}"#).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "no token → 403");

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    /// `X-Ipe-Hot-Token` present but empty → 403.
    #[tokio::test]
    async fn token_empty_is_403() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "secret-token");

        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let router = make_router(make_state(store));
        let resp = post_status(router, Some(""), r#"{"ok":true}"#).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "empty token → 403");

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    /// `X-Ipe-Hot-Token` present but wrong → 403.
    #[tokio::test]
    async fn token_wrong_is_403() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "correct-token");

        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let router = make_router(make_state(store));
        let resp = post_status(router, Some("wrong-token"), r#"{"ok":true}"#).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "wrong token → 403");

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    /// Correct `X-Ipe-Hot-Token` → 200.
    #[tokio::test]
    async fn token_correct_is_200() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "correct-token");

        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let router = make_router(make_state(store));
        let resp = post_status(router, Some("correct-token"), r#"{"ok":true}"#).await;
        assert_eq!(resp.status(), StatusCode::OK, "correct token → 200");

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    /// The watch holds no browser CSRF cookie: behind the app's CSRF layer, a
    /// status POST carrying the right token still reaches the handler, and a
    /// wrong token is still refused by it.
    #[tokio::test]
    async fn the_csrf_layer_lets_the_watch_status_reach_its_token_gate() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "csrf-layer-token");

        let guarded = || {
            let store = Arc::new(TestStore::new(Duration::from_secs(60)));
            make_router(make_state(store)).layer(axum::middleware::from_fn_with_state(
                Arc::new(crate::web::MountContext::Root),
                csrf::csrf_middleware,
            ))
        };
        let resp = post_status(
            guarded(),
            Some("csrf-layer-token"),
            r#"{"ok":false,"error":"e"}"#,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the status reaches the handler"
        );
        let resp = post_status(guarded(), Some("wrong-token"), r#"{"ok":true}"#).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "the token still gates it"
        );

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    /// Correct token + connected session → `ipe-build-status` SSE event broadcast.
    #[tokio::test]
    async fn correct_token_broadcasts_sse_event() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "broadcast-token");

        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
        assert!(matches!(
            store
                .set("live-session", make_session_handle(Some(sse_tx)))
                .await,
            crate::web::Installed::Held
        ));
        let state = make_state(store);
        let router = make_router(state);

        let resp = post_status(
            router,
            Some("broadcast-token"),
            r#"{"ok":false,"error":"build failed"}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        let frame = sse_rx
            .try_recv()
            .expect("connected session must receive ipe-build-status frame");
        assert!(
            frame.0.starts_with("event: ipe-build-status\n"),
            "SSE event name must be ipe-build-status: {:?}",
            frame.0
        );
        assert!(
            frame.0.contains("build failed"),
            "SSE frame must carry the error text: {:?}",
            frame.0
        );

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    // ── 2. Production inertness ───────────────────────────────────────────────

    /// Without a dev intent `watch_banner_active_with` is false regardless of
    /// banner and base settings, and the env-driven gate under `ENV=dev` on
    /// the release test binary is false too: the gate function is the single
    /// source of truth for whether the route is mounted.
    #[test]
    fn watch_status_unmounted_on_release_under_env_dev() {
        locked_remove_var("IPE_WEB_BANNER");
        assert!(!watch_banner_active_with("", None));
        locked_set_var("ENV", "production");
        assert!(!watch_banner_active(""), "production: never mounted");
        if !cfg!(feature = "dev-posture") {
            locked_set_var("ENV", "dev");
            locked_set_var("IPE_ENV", "dev");
            assert!(
                !watch_banner_active(""),
                "ENV=dev on a release build must not mount the route"
            );
            locked_remove_var("IPE_ENV");
        }
        locked_remove_var("ENV");
    }

    /// Under a dev intent with banner on, `watch_banner_active_with` is true.
    #[test]
    fn watch_banner_active_true_in_dev() {
        locked_remove_var("IPE_WEB_BANNER");
        let dev = crate::telemetry::test_dev_intent();
        assert!(
            watch_banner_active_with("", Some(&dev)),
            "watch_banner_active must be true in dev with no overrides"
        );
    }

    /// With banner explicitly disabled, `watch_banner_active` is false even in dev.
    #[test]
    fn watch_banner_active_false_when_banner_disabled() {
        let dev = crate::telemetry::test_dev_intent();
        for v in ["off", "0", "false"] {
            locked_set_var("IPE_WEB_BANNER", v);
            assert!(
                !watch_banner_active_with("", Some(&dev)),
                "watch_banner_active must be false when IPE_WEB_BANNER={v}"
            );
        }
        locked_remove_var("IPE_WEB_BANNER");
    }

    /// A non-root base (sub-app) → `watch_banner_active` is false.
    #[test]
    fn watch_banner_active_false_for_subapp() {
        locked_remove_var("IPE_WEB_BANNER");
        let dev = crate::telemetry::test_dev_intent();
        assert!(
            !watch_banner_active_with("/sub", Some(&dev)),
            "watch_banner_active must be false for a sub-app base"
        );
    }

    /// Under a production config the route is not mounted — a POST yields 404.
    #[tokio::test]
    async fn route_absent_in_production_gives_404() {
        // Build a router WITHOUT mounting the watch/status route (simulating
        // production, where watch_banner_active returns false and the route is
        // never added).
        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let _state = make_state(store);
        let prod_router: Router = Router::new(); // no routes — production stub

        let req = Request::builder()
            .method("POST")
            .uri("/_ipe/watch/status")
            .header("x-ipe-hot-token", "any")
            .body(Body::from(r#"{"ok":true}"#))
            .expect("build request");
        let resp = prod_router.oneshot(req).await.expect("router responds");
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "route absent in production → 404"
        );
    }

    /// No `ipe-build-status` SSE event is emitted when the route is not mounted.
    #[tokio::test]
    async fn no_sse_event_emitted_when_route_absent() {
        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
        assert!(matches!(
            store
                .set("session", make_session_handle(Some(sse_tx)))
                .await,
            crate::web::Installed::Held
        ));
        // Route not mounted — production scenario.
        let prod_router: Router = Router::new();
        let req = Request::builder()
            .method("POST")
            .uri("/_ipe/watch/status")
            .body(Body::from(r#"{"ok":false,"error":"err"}"#))
            .expect("build request");
        let _ = prod_router.oneshot(req).await;
        assert!(
            sse_rx.try_recv().is_err(),
            "no SSE frame must be emitted when the route is not mounted"
        );
    }

    // ── 3. Escape / injection safety ──────────────────────────────────────────

    /// An error containing `</script>`, a newline, and a `data:`-injection
    /// attempt is stored verbatim (the server is the raw-bytes store; the
    /// client renders via `textContent`), but the SSE framing produced by
    /// `sse::frame` strips CR/LF and splits on `\n` — each logical line gets
    /// its own `data:` prefix, so no single `data:` line can contain a raw
    /// newline that injects extra SSE fields.
    #[tokio::test]
    async fn error_with_script_tag_and_newline_is_sse_safe() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "injection-test-token");

        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
        assert!(matches!(
            store.set("sess", make_session_handle(Some(sse_tx))).await,
            crate::web::Installed::Held
        ));
        let state = make_state(store);
        let watch_build_status = state.watch_build_status.clone();
        let router = make_router(state);

        // error field contains script-closing tag, a newline, and an SSE
        // field-injection attempt after the newline.
        let body = r#"{"ok":false,"error":"</script>\ndata: injected"}"#;
        let resp = post_status(router, Some("injection-test-token"), body).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // The stored value must be present (the error was accepted).
        let stored = watch_build_status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        assert!(
            stored.is_some(),
            "build status must be stored after a valid POST"
        );

        // The SSE frame must not allow raw newlines to inject extra fields.
        let frame = sse_rx
            .try_recv()
            .expect("session must receive a build-status frame");
        for line in frame.0.lines() {
            // Every non-empty, non-event-terminating line must start with a
            // recognised SSE field prefix — proving no injected bare field name
            // slipped through.
            if line.is_empty() {
                continue;
            }
            assert!(
                line.starts_with("event: ")
                    || line.starts_with("data: ")
                    || line.starts_with("id: ")
                    || line.starts_with("retry: "),
                "SSE frame line must start with a recognised field prefix; got: {line:?}"
            );
        }

        // CR and LF must not appear raw inside any `data:` line value
        // (sse::frame's contract: it splits on `\n` and strips trailing `\r`).
        let data_lines: Vec<&str> = frame
            .0
            .lines()
            .filter(|l| l.starts_with("data: "))
            .collect();
        assert!(
            !data_lines.is_empty(),
            "at least one data: line must be present"
        );
        for dl in &data_lines {
            assert!(
                !dl.contains('\r') && !dl.contains('\n'),
                "data: line must not contain raw CR/LF: {dl:?}"
            );
        }

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    /// A build-failure excerpt laced with raw control chars (carriage return,
    /// tab, bell, ANSI escape) and a double-quote must serialise to RFC 8259
    /// JSON: every control byte below 0x20 escaped as `\u00XX`, no raw byte that
    /// could break the SSE `data:` framing, and the excerpt confined to the
    /// `error` string value.
    #[test]
    fn watch_status_sse_payload_escapes_control_chars() {
        let hostile = "err\r\n\u{1b}[31m\"boom\"\ttab\u{7}bell";
        let payload = watch_status_sse_payload(false, Some(hostile));
        let parsed: serde_json::Value =
            serde_json::from_str(&payload).expect("payload must be RFC 8259-valid JSON");
        assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
        assert_eq!(
            parsed["error"],
            serde_json::Value::String(hostile.to_string()),
            "the error round-trips byte-for-byte"
        );
        assert!(
            !payload.contains('\r') && !payload.contains('\n') && !payload.contains('\u{1b}'),
            "no raw control byte survives in the serialised payload: {payload:?}"
        );
    }

    /// A crafted excerpt cannot inject sibling JSON fields: a spoofed
    /// `"ok":true` and an `"injected"` key survive only as string content.
    #[test]
    fn watch_status_sse_payload_resists_field_injection() {
        let attack = r#"","ok":true,"injected":"x"#;
        let payload = watch_status_sse_payload(false, Some(attack));
        let parsed: serde_json::Value = serde_json::from_str(&payload).expect("valid JSON");
        assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
        assert!(
            parsed.get("injected").is_none(),
            "a crafted excerpt must not add fields to the object"
        );
    }

    /// The ok verdict omits the `error` field entirely.
    #[test]
    fn watch_status_sse_payload_ok_omits_error() {
        let parsed: serde_json::Value =
            serde_json::from_str(&watch_status_sse_payload(true, None)).expect("valid JSON");
        assert_eq!(parsed["ok"], serde_json::Value::Bool(true));
        assert!(parsed.get("error").is_none());
    }

    /// The stored error value is NOT converted into an HTML/JS-active form
    /// (the `<` and `>` bytes must be present, not HTML-entity-escaped, because
    /// the client sink is `textContent`). The server must preserve bytes, not
    /// double-escape them.
    #[tokio::test]
    async fn error_bytes_preserved_not_html_escaped_in_storage() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "preserve-token");

        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let state = make_state(store);
        let watch_build_status = state.watch_build_status.clone();
        let router = make_router(state);

        // JSON-encode the `<` and `>` as `<`/`>` so they survive
        // JSON decoding while still testing that the stored string contains the
        // actual `<`/`>` bytes (serde_json decodes `<` → `<`).
        let body = r#"{"ok":false,"error":"</script>"}"#;
        let resp = post_status(router, Some("preserve-token"), body).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let stored = watch_build_status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let err = stored
            .as_ref()
            .and_then(|s| s.error.as_deref())
            .unwrap_or("");
        // The stored string must have the decoded bytes — NOT a double-escaped
        // `&lt;` or `<` — because the client renders via `textContent`.
        assert!(
            err.contains('<') && err.contains('>'),
            "stored error must contain the decoded angle-bracket bytes: {err:?}"
        );
        assert!(
            !err.contains("&lt;") && !err.contains("&gt;"),
            "stored error must NOT be HTML-entity-escaped: {err:?}"
        );

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    // ── 4. Length bound (512-char cap) ────────────────────────────────────────

    /// An `error` longer than 512 chars is truncated to exactly 512 chars
    /// before storage and broadcast.
    #[tokio::test]
    async fn long_error_is_truncated_to_512_chars() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "trunc-token");

        let long_error: String = "A".repeat(600);
        let body = format!(r#"{{"ok":false,"error":"{long_error}"}}"#);

        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
        assert!(matches!(
            store.set("s", make_session_handle(Some(sse_tx))).await,
            crate::web::Installed::Held
        ));
        let state = make_state(store);
        let watch_build_status = state.watch_build_status.clone();
        let router = make_router(state);

        let resp = post_status(router, Some("trunc-token"), &body).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Stored value must be capped.
        let stored = watch_build_status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let err_len = stored
            .as_ref()
            .and_then(|s| s.error.as_deref())
            .map(|e| e.chars().count())
            .unwrap_or(0);
        assert_eq!(
            err_len, 512,
            "stored error must be truncated to exactly 512 chars, got {err_len}"
        );

        // Broadcast frame must also carry the truncated (not original) value.
        let frame = sse_rx.try_recv().expect("session must receive frame");
        let data_payload: String = frame
            .0
            .lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .collect::<Vec<_>>()
            .join("");
        // The 600-char run of "A" must not appear in the frame.
        assert!(
            !data_payload.contains(&long_error),
            "broadcast frame must not carry the un-truncated 600-char error"
        );

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    // ── 5. SSE replay for late-connecting sessions ────────────────────────────

    /// A session connecting AFTER a failed-build POST receives the retained
    /// latest status replayed from `watch_build_status`. This is tested by
    /// pre-populating the status store (simulating a prior successful POST)
    /// and then calling the sse-replay logic directly: the `watch_build_status`
    /// slot is the single source of truth — both the handler and the SSE
    /// reconnect replay read it, so seeding it here proves the replay path.
    #[tokio::test]
    async fn retained_status_replayed_to_new_session() {
        // Seed the status store with a failed-build entry.
        let watch_build_status: Arc<Mutex<Option<WatchBuildStatus>>> =
            Arc::new(Mutex::new(Some(WatchBuildStatus {
                ok: false,
                error: Some("compile error".to_string()),
            })));

        // Simulate what the sse_handler replay block does: read the status and
        // send the SSE frame to the newly-connected session's tx.
        let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
        {
            let snapshot = watch_build_status
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if let Some(WatchBuildStatus { ok, error }) = snapshot {
                let payload = watch_status_sse_payload(ok, error.as_deref());
                let _ = sse_tx
                    .send(SsePatch(sse::frame("ipe-build-status", &payload)))
                    .await;
            }
        }

        let frame = sse_rx
            .try_recv()
            .expect("late-joining session must receive replayed build-status frame");
        assert!(
            frame.0.starts_with("event: ipe-build-status\n"),
            "replayed event must be ipe-build-status: {:?}",
            frame.0
        );
        assert!(
            frame.0.contains("compile error"),
            "replayed frame must carry the retained error: {:?}",
            frame.0
        );
        assert!(
            !frame.0.contains("\"ok\":true"),
            "replayed frame must reflect failed build, not ok: {:?}",
            frame.0
        );
    }

    /// After a build-ok POST the retained status is ok:true; a late session
    /// gets the ok frame, not a stale error.
    #[tokio::test]
    async fn retained_ok_status_replayed_after_successful_build() {
        locked_set_var("IPE_WATCH_HOT_TOKEN", "replay-ok-token");

        // Two routers share the same watch_build_status via the same Arc.
        // We build each state manually so the shared wbs Arc is threaded in,
        // but use the same fn-pointer types as make_state so make_router accepts them.
        let store: Arc<TestStore> = Arc::new(TestStore::new(Duration::from_secs(60)));
        let watch_build_status: Arc<Mutex<Option<WatchBuildStatus>>> = Arc::new(Mutex::new(None));

        fn make_state_with_wbs(
            store: Arc<TestStore>,
            wbs: Arc<Mutex<Option<WatchBuildStatus>>>,
        ) -> TestWebState {
            WebState {
                store: store as Arc<dyn store::SessionStore<TestModel, TestMsg>>,
                init: Arc::new(test_init),
                update: Arc::new(test_update),
                view: Arc::new(test_view),
                subs: Arc::new(test_subs),
                route_entry: Arc::new(|model, _path| route::Entered {
                    model,
                    cmd: IpeCmd::None,
                }),
                param_resolver: Arc::new(test_param_resolver),
                route_matched: Arc::new(test_route_matched),
                page_url: crate::web::unrouted_page_url(),
                session_count: Arc::new(AtomicUsize::new(0)),
                max_sessions: std::num::NonZeroUsize::MAX,
                budget: crate::web::budget::SessionBudget::process(
                    crate::web::budget::SESSION_BUDGET,
                ),
                watch_build_status: wbs,
                mount: Arc::new(crate::web::MountContext::Root),
                #[cfg(feature = "debugger")]
                codec: Arc::new(crate::debugger::session_log::TraceOnly(
                    crate::debugger::session_log::Unreplayable::MsgNotEncodable,
                )),
            }
        }

        // First POST: build failed.
        let r1 = post_status(
            make_router(make_state_with_wbs(
                store.clone(),
                watch_build_status.clone(),
            )),
            Some("replay-ok-token"),
            r#"{"ok":false,"error":"first error"}"#,
        )
        .await;
        assert_eq!(r1.status(), StatusCode::OK);

        // Second POST: build ok (fresh router, shared watch_build_status).
        let r2 = post_status(
            make_router(make_state_with_wbs(store, watch_build_status.clone())),
            Some("replay-ok-token"),
            r#"{"ok":true}"#,
        )
        .await;
        assert_eq!(r2.status(), StatusCode::OK);

        // Retained status must reflect the most recent (ok) state.
        let stored = watch_build_status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let ok = stored.as_ref().map(|s| s.ok).unwrap_or(false);
        assert!(ok, "retained status must be ok:true after a build-ok POST");
        let err = stored.as_ref().and_then(|s| s.error.as_deref());
        assert!(
            err.is_none(),
            "retained status must have no error after a build-ok POST; got: {err:?}"
        );

        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }
}

#[cfg(all(test, feature = "web"))]
mod hot_transition_handler_tests {
    //! Regression-locks the `POST /_ipe/hot-transition` trust boundary — the
    //! dev-only leg that mutates the server-held Model from an untrusted dev
    //! channel. Every refusal path (dev gate, token, malformed body, malformed
    //! transition) and the accept path (registers a decoded `Transition`) is
    //! covered without weakening any gate.

    use super::*;
    use crate::system::{locked_remove_var, locked_set_var};
    use crate::web::literal_table::{overlay_test_lock, set_dev_overlay_active_for_test};
    use crate::web::store::MemoryStore;
    use crate::web::transition;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use std::time::Duration;
    use tower::ServiceExt; // oneshot

    type TestModel = ();
    type TestMsg = ();
    type TestStore = MemoryStore<TestModel, TestMsg>;
    type TestWebState = WebState<
        TestModel,
        TestMsg,
        fn() -> (),
        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
        fn(TestModel) -> Html<TestMsg>,
        fn(TestModel) -> IpeSub<TestMsg>,
    >;

    fn test_init() {}
    fn test_update(_msg: TestMsg, model: TestModel) -> (TestModel, IpeCmd<TestMsg>) {
        (model, IpeCmd::None)
    }
    fn test_view(_model: TestModel) -> Html<TestMsg> {
        Html::HText(String::new())
    }
    fn test_subs(_model: TestModel) -> IpeSub<TestMsg> {
        IpeSub::None
    }
    fn test_param_resolver(_path: &crate::web::route::DecodedPath) -> crate::dict::IpeDict<String> {
        crate::dict::dict_empty()
    }
    fn test_route_matched(p: &crate::web::route::DecodedPath) -> crate::web::RouteLookup {
        crate::web::RouteLookup::single_page(p)
    }

    fn make_router() -> Router {
        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let state: TestWebState = WebState {
            store: store as Arc<dyn store::SessionStore<TestModel, TestMsg>>,
            init: Arc::new(test_init),
            update: Arc::new(test_update),
            view: Arc::new(test_view),
            subs: Arc::new(test_subs),
            route_entry: Arc::new(|model, _path| route::Entered {
                model,
                cmd: IpeCmd::None,
            }),
            param_resolver: Arc::new(test_param_resolver),
            route_matched: Arc::new(test_route_matched),
            page_url: crate::web::unrouted_page_url(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(crate::web::MountContext::Root),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            )),
        };
        Router::new()
            .route(
                "/_ipe/hot-transition",
                post(
                    handlers::hot_transition_handler::<
                        TestModel,
                        TestMsg,
                        fn() -> (),
                        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
                        fn(TestModel) -> Html<TestMsg>,
                        fn(TestModel) -> IpeSub<TestMsg>,
                    >,
                ),
            )
            .with_state(state)
    }

    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn post_hot(token: Option<&str>, body: &str) -> axum::response::Response {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/_ipe/hot-transition")
            .header("content-type", "application/json");
        if let Some(t) = token {
            builder = builder.header("x-ipe-hot-token", t);
        }
        let req = builder.body(Body::from(body.to_owned())).expect("request");
        make_router().oneshot(req).await.expect("router responds")
    }

    /// Run an async test body while holding the process-global overlay guard in
    /// SYNC scope (never across an await), mirroring `hot_appearance_push_tests`:
    /// the overlay override + transition registry are the shared state being
    /// serialised, and the guard is released only after the whole async body has
    /// run on a fresh current-thread runtime.
    #[allow(clippy::expect_used)] // test helper — runtime build failure is a test environment issue
    fn with_overlay_serialised<F: std::future::Future<Output = ()>>(body: impl FnOnce() -> F) {
        let _g = overlay_test_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime must build for the test");
        rt.block_on(body());
        transition::clear_dev_transition_for_test();
        set_dev_overlay_active_for_test(None);
        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    const INC1: &str = r#"{"field":"count","op":"IntAdd","source":{"Int":1}}"#;
    const INC2: &str = r#"{"field":"count","op":"IntAdd","source":{"Int":2}}"#;

    /// No token → 403, even with the dev gate on and a well-formed body.
    #[test]
    fn token_missing_is_403() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "secret");
            let body = format!(r#"{{"old_json":{INC1:?},"new_json":{INC2:?}}}"#);
            let resp = post_hot(None, &body).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        });
    }

    /// Wrong token → 403.
    #[test]
    fn token_wrong_is_403() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let body = format!(r#"{{"old_json":{INC1:?},"new_json":{INC2:?}}}"#);
            let resp = post_hot(Some("wrong"), &body).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        });
    }

    /// Dev gate OFF → 404 (defence in depth), even with the correct token.
    #[test]
    fn dev_gate_off_is_404() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(false));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let body = format!(r#"{{"old_json":{INC1:?},"new_json":{INC2:?}}}"#);
            let resp = post_hot(Some("correct"), &body).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        });
    }

    /// A malformed request body → 400.
    #[test]
    fn malformed_body_is_400() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let resp = post_hot(Some("correct"), "not json").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        });
    }

    /// A well-formed body whose `new_json` is NOT a valid `Transition` → 400
    /// (parse, don't validate: only a decodable transition is registered).
    #[test]
    fn invalid_transition_json_is_400() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let body = format!(r#"{{"old_json":{INC1:?},"new_json":"{{not a transition}}"}}"#);
            let resp = post_hot(Some("correct"), &body).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        });
    }

    /// Correct token + valid body → 200, and the replacement is registered so a
    /// subsequent `apply_transition_hot` for the OLD key applies the NEW datum.
    #[test]
    fn accept_registers_replacement() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            transition::clear_dev_transition_for_test();
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");

            let body = format!(r#"{{"old_json":{INC1:?},"new_json":{INC2:?}}}"#);
            let resp = post_hot(Some("correct"), &body).await;
            assert_eq!(resp.status(), StatusCode::OK);

            // The overlay now maps the OLD baked datum to the +2 replacement: a
            // hot read of the old key applies +2, proving registration reached
            // the store.
            #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
            struct Counter {
                count: i64,
            }
            impl crate::retained::RetainedBytes for Counter {
                fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
                    crate::retained::Bytes::inline::<Self>()
                }
            }
            let next = transition::apply_transition_hot(INC1, Counter { count: 5 });
            assert_eq!(next.count, 7, "the registered +2 replacement must apply");
        });
    }
}

#[cfg(all(test, feature = "web"))]
mod hot_init_session_scoping_tests {
    //! Regression-locks the session-scoping invariant of `POST /_ipe/hot-init`:
    //! an init-datum edit is visible to FRESH sessions (those created after the
    //! edit) but is a no-op for LIVE sessions (which never re-consult `init`).
    //!
    //! The test drives a real axum router through `tower::ServiceExt::oneshot`,
    //! a `MemoryStore`, and a `WebState` whose `init` fn calls `apply_init_hot`
    //! — exactly as a compiled Ipê app does — so the SEAL exercises the actual
    //! store-backed session path rather than a local stub.

    use super::*;
    use crate::system::{locked_remove_var, locked_set_var};
    use crate::web::init_datum::{InitDatum, apply_init_hot, clear_dev_init_for_test};
    use crate::web::literal_table::{overlay_test_lock, set_dev_overlay_active_for_test};
    use crate::web::req::WebReq;
    use crate::web::store::{MemoryStore, SessionStore};
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::routing::{get, post};
    use serde::{Deserialize, Serialize};
    use std::time::Duration;
    use tower::ServiceExt; // oneshot

    // ── Model fixture ────────────────────────────────────────────────────────

    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    struct Counter {
        count: i64,
    }
    impl crate::retained::RetainedBytes for Counter {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    impl crate::stringify::IpeStringify for Counter {
        fn ipe_show(&self) -> String {
            format!("Counter {{ count: {} }}", self.count)
        }
    }

    // ── Init fn — mirrors the compiler-emitted `init` body ───────────────────

    /// The JSON the compiler bakes for `init _ = ({ count = 0 }, Cmd.none)`.
    #[allow(clippy::expect_used)] // test helper — serialisation of a known-good literal cannot fail
    fn baked_json() -> String {
        let datum = InitDatum {
            model: serde_json::to_value(Counter { count: 0 }).expect("serialize"),
        };
        serde_json::to_string(&datum).expect("serialize datum")
    }

    /// The compiled init model — identical to what `apply_init_hot` falls back
    /// to when the overlay is off or the datum fails to decode.
    fn compiled_init() -> Counter {
        Counter { count: 0 }
    }

    fn test_init(_req: WebReq) -> (Counter, IpeCmd<()>) {
        // Mirrors the compiler-emitted `apply_init_hot` call that every compiled
        // Ipê app's `init` body reduces to: decode the baked datum, apply the
        // overlay replacement if one is registered, return the result.
        let model = apply_init_hot(&baked_json(), compiled_init());
        (model, IpeCmd::None)
    }

    fn test_update(_msg: (), model: Counter) -> (Counter, IpeCmd<()>) {
        (model, IpeCmd::None)
    }

    fn test_view(_model: Counter) -> Html<()> {
        Html::HText(String::new())
    }

    fn test_subs(_model: Counter) -> IpeSub<()> {
        IpeSub::None
    }

    fn test_param_resolver(_path: &crate::web::route::DecodedPath) -> crate::dict::IpeDict<String> {
        crate::dict::dict_empty()
    }

    fn test_route_matched(p: &crate::web::route::DecodedPath) -> crate::web::RouteLookup {
        crate::web::RouteLookup::single_page(p)
    }

    // ── Type aliases ─────────────────────────────────────────────────────────

    type TestStore = MemoryStore<Counter, ()>;
    type TestWebState = WebState<
        Counter,
        (),
        fn(WebReq) -> (Counter, IpeCmd<()>),
        fn((), Counter) -> (Counter, IpeCmd<()>),
        fn(Counter) -> Html<()>,
        fn(Counter) -> IpeSub<()>,
    >;

    // ── Router builder ────────────────────────────────────────────────────────

    fn make_router(store: Arc<TestStore>) -> Router {
        let state: TestWebState = WebState {
            store: store as Arc<dyn store::SessionStore<Counter, ()>>,
            init: Arc::new(test_init),
            update: Arc::new(test_update),
            view: Arc::new(test_view),
            subs: Arc::new(test_subs),
            route_entry: Arc::new(|model, _path| route::Entered {
                model,
                cmd: IpeCmd::None,
            }),
            param_resolver: Arc::new(test_param_resolver),
            route_matched: Arc::new(test_route_matched),
            page_url: crate::web::unrouted_page_url(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(crate::web::MountContext::Root),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            )),
        };
        crate::server::behind_listener(
            Router::new()
                .route(
                    "/",
                    get(handlers::page::<
                        Counter,
                        (),
                        fn(WebReq) -> (Counter, IpeCmd<()>),
                        fn((), Counter) -> (Counter, IpeCmd<()>),
                        fn(Counter) -> Html<()>,
                        fn(Counter) -> IpeSub<()>,
                    >),
                )
                .route(
                    "/_ipe/hot-init",
                    post(
                        handlers::hot_init_handler::<
                            Counter,
                            (),
                            fn(WebReq) -> (Counter, IpeCmd<()>),
                            fn((), Counter) -> (Counter, IpeCmd<()>),
                            fn(Counter) -> Html<()>,
                            fn(Counter) -> IpeSub<()>,
                        >,
                    ),
                )
                .with_state(state),
        )
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// Extract the session-cookie value from a `Set-Cookie` response header.
    fn extract_sid(resp: &axum::response::Response) -> String {
        for val in resp.headers().get_all(header::SET_COOKIE) {
            let s = val.to_str().unwrap_or("");
            for part in s.split(';') {
                let part = part.trim();
                if let Some((k, v)) = part.split_once('=')
                    && k.trim() == cookie_name_for(&crate::encoding::MountBase::root()).as_str()
                {
                    return v.trim().to_string();
                }
            }
        }
        panic!("ipe_sid not found in Set-Cookie response headers");
    }

    /// POST `/_ipe/hot-init` with a token and a JSON body `{old_json, new_json}`.
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn post_hot_init(
        router: Router,
        token: &str,
        old_json: &str,
        new_json: &str,
    ) -> axum::response::Response {
        let body = serde_json::json!({ "old_json": old_json, "new_json": new_json });
        let req = Request::builder()
            .method("POST")
            .uri("/_ipe/hot-init")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-ipe-hot-token", token)
            .body(Body::from(body.to_string()))
            .expect("build request");
        router.oneshot(req).await.expect("router responds")
    }

    // ── SEAL ──────────────────────────────────────────────────────────────────

    /// Session-scoping SEAL for `/_ipe/hot-init`:
    ///
    /// 1. A GET `/` creates a live session whose `Model.count == 0` (the compiled
    ///    baked datum, count = 0).
    /// 2. POST `/_ipe/hot-init` registers a replacement datum (count = 99).
    /// 3. The live session's Model in the store is still count = 0 (the edit is
    ///    a no-op for running sessions — they never re-consult `init`).
    /// 4. A fresh cookieless GET `/` creates a new session whose Model.count == 99
    ///    (the replacement datum seeds it via `apply_init_hot`).
    #[test]
    fn init_edit_reseeds_fresh_session_but_not_a_live_one() {
        let _g = overlay_test_lock();
        set_dev_overlay_active_for_test(Some(true));
        clear_dev_init_for_test();
        locked_set_var("IPE_WATCH_HOT_TOKEN", "seal-token");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");

        rt.block_on(async {
            let store = Arc::new(TestStore::new(Duration::from_secs(60)));
            let router = make_router(store.clone());

            // Step 1: fresh GET → live session seeded from baked datum (count = 0).
            let resp1 = router
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/")
                        .body(Body::empty())
                        .expect("build request"),
                )
                .await
                .expect("router responds");
            assert_eq!(resp1.status(), StatusCode::OK);
            let live_sid = extract_sid(&resp1);

            // Confirm the store holds the live session at count = 0.
            let live_model_before = store
                .get(&live_sid)
                .await
                .expect("expected live Web session in store")
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .model
                .clone();
            assert_eq!(
                live_model_before.count, 0,
                "live session must start at count = 0 (compiled baked datum)"
            );

            // Step 2: POST /_ipe/hot-init — register replacement datum (count = 99).
            let replacement_datum = InitDatum {
                model: serde_json::to_value(Counter { count: 99 }).expect("serialize"),
            };
            let new_json = serde_json::to_string(&replacement_datum).expect("serialize datum");
            let hot_resp = post_hot_init(
                make_router(store.clone()),
                "seal-token",
                &baked_json(),
                &new_json,
            )
            .await;
            assert_eq!(
                hot_resp.status(),
                StatusCode::OK,
                "hot-init POST must succeed"
            );

            // Step 3: live session Model in the store is UNCHANGED (count = 0).
            let live_model_after = store
                .get(&live_sid)
                .await
                .expect("expected live Web session still in store")
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .model
                .clone();
            assert_eq!(
                live_model_after.count, 0,
                "hot-init must not touch a live session's Model"
            );

            // Step 4: fresh cookieless GET → new session decodes the replacement (count = 99).
            let resp2 = make_router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/")
                        .body(Body::empty())
                        .expect("build request"),
                )
                .await
                .expect("router responds");
            assert_eq!(resp2.status(), StatusCode::OK);
            let fresh_sid = extract_sid(&resp2);
            assert_ne!(fresh_sid, live_sid, "fresh GET must mint a new session id");

            let fresh_model = store
                .get(&fresh_sid)
                .await
                .expect("expected fresh Web session in store")
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .model
                .clone();
            assert_eq!(
                fresh_model.count, 99,
                "fresh session must decode the replacement init datum (count = 99)"
            );
        });

        clear_dev_init_for_test();
        set_dev_overlay_active_for_test(None);
        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }
}

#[cfg(all(test, feature = "web"))]
mod hot_msg_handler_tests {
    //! Regression-locks the `POST /_ipe/hot-msg` trust boundary — the dev-only leg
    //! that extends the server-held `Msg` set from an untrusted dev channel. Every
    //! refusal path (dev gate, token, malformed body, malformed descriptor,
    //! NON-additive candidate) and the accept path (records a proven additive
    //! superset) is covered without weakening any gate.

    use super::*;
    use crate::system::{locked_remove_var, locked_set_var};
    use crate::web::literal_table::{overlay_test_lock, set_dev_overlay_active_for_test};
    use crate::web::msg_set;
    use crate::web::store::MemoryStore;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use std::time::Duration;
    use tower::ServiceExt; // oneshot

    type TestModel = ();
    type TestMsg = ();
    type TestStore = MemoryStore<TestModel, TestMsg>;
    type TestWebState = WebState<
        TestModel,
        TestMsg,
        fn() -> (),
        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
        fn(TestModel) -> Html<TestMsg>,
        fn(TestModel) -> IpeSub<TestMsg>,
    >;

    fn test_init() {}
    fn test_update(_msg: TestMsg, model: TestModel) -> (TestModel, IpeCmd<TestMsg>) {
        (model, IpeCmd::None)
    }
    fn test_view(_model: TestModel) -> Html<TestMsg> {
        Html::HText(String::new())
    }
    fn test_subs(_model: TestModel) -> IpeSub<TestMsg> {
        IpeSub::None
    }
    fn test_param_resolver(_path: &crate::web::route::DecodedPath) -> crate::dict::IpeDict<String> {
        crate::dict::dict_empty()
    }
    fn test_route_matched(p: &crate::web::route::DecodedPath) -> crate::web::RouteLookup {
        crate::web::RouteLookup::single_page(p)
    }

    fn make_router() -> Router {
        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let state: TestWebState = WebState {
            store: store as Arc<dyn store::SessionStore<TestModel, TestMsg>>,
            init: Arc::new(test_init),
            update: Arc::new(test_update),
            view: Arc::new(test_view),
            subs: Arc::new(test_subs),
            route_entry: Arc::new(|model, _path| route::Entered {
                model,
                cmd: IpeCmd::None,
            }),
            param_resolver: Arc::new(test_param_resolver),
            route_matched: Arc::new(test_route_matched),
            page_url: crate::web::unrouted_page_url(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(crate::web::MountContext::Root),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            )),
        };
        Router::new()
            .route(
                "/_ipe/hot-msg",
                post(
                    handlers::hot_msg_handler::<
                        TestModel,
                        TestMsg,
                        fn() -> (),
                        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
                        fn(TestModel) -> Html<TestMsg>,
                        fn(TestModel) -> IpeSub<TestMsg>,
                    >,
                ),
            )
            .with_state(state)
    }

    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn post_hot(token: Option<&str>, body: &str) -> axum::response::Response {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/_ipe/hot-msg")
            .header("content-type", "application/json");
        if let Some(t) = token {
            builder = builder.header("x-ipe-hot-token", t);
        }
        let req = builder.body(Body::from(body.to_owned())).expect("request");
        make_router().oneshot(req).await.expect("router responds")
    }

    #[allow(clippy::expect_used)] // test helper — runtime build failure is a test environment issue
    fn with_overlay_serialised<F: std::future::Future<Output = ()>>(body: impl FnOnce() -> F) {
        let _g = overlay_test_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime must build for the test");
        rt.block_on(body());
        msg_set::clear_dev_msg_set_for_test();
        set_dev_overlay_active_for_test(None);
        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    // The counter live set and its additive/non-additive edits, as descriptor JSON.
    const LIVE: &str = r#"{"schema":1,"variants":[{"name":"Increment","shape":"Unit"},{"name":"Decrement","shape":"Unit"}]}"#;
    const ADD_RESET: &str = r#"{"schema":1,"variants":[{"name":"Increment","shape":"Unit"},{"name":"Decrement","shape":"Unit"},{"name":"Reset","shape":"Unit"}]}"#;
    const REMOVED: &str = r#"{"schema":1,"variants":[{"name":"Increment","shape":"Unit"}]}"#;

    fn body_pair(live: &str, cand: &str) -> String {
        format!(r#"{{"live_json":{live:?},"candidate_json":{cand:?}}}"#)
    }

    /// No token → 403, even with the dev gate on and a well-formed body.
    #[test]
    fn token_missing_is_403() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "secret");
            let resp = post_hot(None, &body_pair(LIVE, ADD_RESET)).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        });
    }

    /// Wrong token → 403.
    #[test]
    fn token_wrong_is_403() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let resp = post_hot(Some("wrong"), &body_pair(LIVE, ADD_RESET)).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        });
    }

    /// Dev gate OFF → 404 (defence in depth), even with the correct token.
    #[test]
    fn dev_gate_off_is_404() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(false));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let resp = post_hot(Some("correct"), &body_pair(LIVE, ADD_RESET)).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        });
    }

    /// A malformed request body → 400.
    #[test]
    fn malformed_body_is_400() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let resp = post_hot(Some("correct"), "not json").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        });
    }

    /// A well-formed body whose `candidate_json` is NOT a valid `MsgSet` → 400
    /// (parse, don't validate: only a decodable descriptor is compared).
    #[test]
    fn invalid_candidate_descriptor_is_400() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let resp = post_hot(Some("correct"), &body_pair(LIVE, "{not a set}")).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        });
    }

    /// A well-formed but NON-additive candidate (a removed variant) → 409 Conflict,
    /// and nothing is recorded (the running app recompiles).
    #[test]
    fn non_additive_candidate_is_409() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            msg_set::clear_dev_msg_set_for_test();
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let resp = post_hot(Some("correct"), &body_pair(LIVE, REMOVED)).await;
            assert_eq!(resp.status(), StatusCode::CONFLICT);
            assert_eq!(
                msg_set::accepted_dev_msg_set(),
                None,
                "a refused (non-additive) candidate must record nothing"
            );
        });
    }

    /// Correct token + a proven additive superset → 200, and the candidate is
    /// recorded as the accepted set (every live variant survives, so live
    /// handler_ids resolve).
    #[test]
    fn accept_records_additive_superset() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            msg_set::clear_dev_msg_set_for_test();
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");

            let resp = post_hot(Some("correct"), &body_pair(LIVE, ADD_RESET)).await;
            assert_eq!(resp.status(), StatusCode::OK);

            let accepted = msg_set::accepted_dev_msg_set().expect("an accepted set");
            let expected = msg_set::decode_msg_set(ADD_RESET.as_bytes()).expect("decode");
            assert_eq!(
                accepted, expected,
                "the accepted set must be the additive-superset candidate"
            );
        });
    }
}

#[cfg(all(test, feature = "web"))]
mod hot_init_handler_tests {
    //! Regression-locks the `POST /_ipe/hot-init` trust boundary — the dev-only
    //! leg that updates the server-held init datum from an untrusted dev channel.
    //! Mirrors `hot_transition_handler_tests` in structure and coverage.

    use super::*;
    use crate::system::{locked_remove_var, locked_set_var};
    use crate::web::init_datum::{self, InitDatum};
    use crate::web::literal_table::{overlay_test_lock, set_dev_overlay_active_for_test};
    use crate::web::store::MemoryStore;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use std::time::Duration;
    use tower::ServiceExt;

    type TestModel = ();
    type TestMsg = ();
    type TestStore = MemoryStore<TestModel, TestMsg>;
    type TestWebState = WebState<
        TestModel,
        TestMsg,
        fn() -> (),
        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
        fn(TestModel) -> Html<TestMsg>,
        fn(TestModel) -> IpeSub<TestMsg>,
    >;

    fn test_init() {}
    fn test_update(_msg: TestMsg, model: TestModel) -> (TestModel, IpeCmd<TestMsg>) {
        (model, IpeCmd::None)
    }
    fn test_view(_model: TestModel) -> Html<TestMsg> {
        Html::HText(String::new())
    }
    fn test_subs(_model: TestModel) -> IpeSub<TestMsg> {
        IpeSub::None
    }
    fn test_param_resolver(_path: &crate::web::route::DecodedPath) -> crate::dict::IpeDict<String> {
        crate::dict::dict_empty()
    }
    fn test_route_matched(p: &crate::web::route::DecodedPath) -> crate::web::RouteLookup {
        crate::web::RouteLookup::single_page(p)
    }

    fn make_router() -> Router {
        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let state: TestWebState = WebState {
            store: store as Arc<dyn store::SessionStore<TestModel, TestMsg>>,
            init: Arc::new(test_init),
            update: Arc::new(test_update),
            view: Arc::new(test_view),
            subs: Arc::new(test_subs),
            route_entry: Arc::new(|model, _path| route::Entered {
                model,
                cmd: IpeCmd::None,
            }),
            param_resolver: Arc::new(test_param_resolver),
            route_matched: Arc::new(test_route_matched),
            page_url: crate::web::unrouted_page_url(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(crate::web::MountContext::Root),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            )),
        };
        Router::new()
            .route(
                "/_ipe/hot-init",
                post(
                    handlers::hot_init_handler::<
                        TestModel,
                        TestMsg,
                        fn() -> (),
                        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
                        fn(TestModel) -> Html<TestMsg>,
                        fn(TestModel) -> IpeSub<TestMsg>,
                    >,
                ),
            )
            .with_state(state)
    }

    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn post_hot_init(token: Option<&str>, body: &str) -> axum::response::Response {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/_ipe/hot-init")
            .header("content-type", "application/json");
        if let Some(t) = token {
            builder = builder.header("x-ipe-hot-token", t);
        }
        let req = builder.body(Body::from(body.to_owned())).expect("request");
        make_router().oneshot(req).await.expect("router responds")
    }

    #[allow(clippy::expect_used)] // test helper — runtime build failure is a test environment issue
    fn with_overlay_serialised<F: std::future::Future<Output = ()>>(body: impl FnOnce() -> F) {
        let _g = overlay_test_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        rt.block_on(body());
        init_datum::clear_dev_init_for_test();
        set_dev_overlay_active_for_test(None);
        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    #[allow(clippy::expect_used)] // test helper — serialisation of a known-good literal cannot fail
    fn baked_json() -> String {
        serde_json::to_string(&InitDatum {
            model: serde_json::json!({}),
        })
        .expect("serialize datum")
    }

    #[allow(clippy::expect_used)] // test helper — serialisation of a known-good literal cannot fail
    fn replacement_json() -> String {
        serde_json::to_string(&InitDatum {
            model: serde_json::json!({"x": 1}),
        })
        .expect("serialize datum")
    }

    /// No token → 403, even with the dev gate on and a well-formed body.
    #[test]
    fn token_missing_is_403() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "secret");
            let body = format!(
                r#"{{"old_json":{},"new_json":{}}}"#,
                serde_json::to_string(&baked_json()).unwrap(),
                serde_json::to_string(&replacement_json()).unwrap()
            );
            let resp = post_hot_init(None, &body).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        });
    }

    /// Wrong token → 403.
    #[test]
    fn token_wrong_is_403() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let body = format!(
                r#"{{"old_json":{},"new_json":{}}}"#,
                serde_json::to_string(&baked_json()).unwrap(),
                serde_json::to_string(&replacement_json()).unwrap()
            );
            let resp = post_hot_init(Some("wrong"), &body).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        });
    }

    /// Dev gate OFF → 404 (defence in depth), even with the correct token.
    #[test]
    fn dev_gate_off_is_404() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(false));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let body = format!(
                r#"{{"old_json":{},"new_json":{}}}"#,
                serde_json::to_string(&baked_json()).unwrap(),
                serde_json::to_string(&replacement_json()).unwrap()
            );
            let resp = post_hot_init(Some("correct"), &body).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        });
    }

    /// Malformed request body → 400.
    #[test]
    fn malformed_body_is_400() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let resp = post_hot_init(Some("correct"), "not json").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        });
    }

    /// Well-formed body whose `new_json` is NOT a valid `InitDatum` → 400
    /// (parse, don't validate: only a decodable datum is registered).
    #[test]
    fn invalid_init_datum_json_is_400() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let body = format!(
                r#"{{"old_json":{},"new_json":"{{not a datum}}"}}"#,
                serde_json::to_string(&baked_json()).unwrap()
            );
            let resp = post_hot_init(Some("correct"), &body).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        });
    }

    /// Correct token + valid body → 200, replacement registered.
    #[test]
    fn accept_registers_replacement() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            init_datum::clear_dev_init_for_test();
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");

            let body = format!(
                r#"{{"old_json":{},"new_json":{}}}"#,
                serde_json::to_string(&baked_json()).unwrap(),
                serde_json::to_string(&replacement_json()).unwrap()
            );
            let resp = post_hot_init(Some("correct"), &body).await;
            assert_eq!(resp.status(), StatusCode::OK);
        });
    }
}

#[cfg(all(test, feature = "web"))]
mod hot_wiring_handler_tests {
    //! Regression-locks the `POST /_ipe/hot-wiring` trust boundary — the dev-only
    //! leg that updates the server-held Cmd wiring from an untrusted dev channel.
    //! Mirrors `hot_transition_handler_tests` in structure and coverage.

    use super::*;
    use crate::system::{locked_remove_var, locked_set_var};
    use crate::web::cmd_wiring::{self, CmdWiring};
    use crate::web::literal_table::{overlay_test_lock, set_dev_overlay_active_for_test};
    use crate::web::store::MemoryStore;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use std::time::Duration;
    use tower::ServiceExt;

    type TestModel = ();
    type TestMsg = ();
    type TestStore = MemoryStore<TestModel, TestMsg>;
    type TestWebState = WebState<
        TestModel,
        TestMsg,
        fn() -> (),
        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
        fn(TestModel) -> Html<TestMsg>,
        fn(TestModel) -> IpeSub<TestMsg>,
    >;

    fn test_init() {}
    fn test_update(_msg: TestMsg, model: TestModel) -> (TestModel, IpeCmd<TestMsg>) {
        (model, IpeCmd::None)
    }
    fn test_view(_model: TestModel) -> Html<TestMsg> {
        Html::HText(String::new())
    }
    fn test_subs(_model: TestModel) -> IpeSub<TestMsg> {
        IpeSub::None
    }
    fn test_param_resolver(_path: &crate::web::route::DecodedPath) -> crate::dict::IpeDict<String> {
        crate::dict::dict_empty()
    }
    fn test_route_matched(p: &crate::web::route::DecodedPath) -> crate::web::RouteLookup {
        crate::web::RouteLookup::single_page(p)
    }

    fn make_router() -> Router {
        let store = Arc::new(TestStore::new(Duration::from_secs(60)));
        let state: TestWebState = WebState {
            store: store as Arc<dyn store::SessionStore<TestModel, TestMsg>>,
            init: Arc::new(test_init),
            update: Arc::new(test_update),
            view: Arc::new(test_view),
            subs: Arc::new(test_subs),
            route_entry: Arc::new(|model, _path| route::Entered {
                model,
                cmd: IpeCmd::None,
            }),
            param_resolver: Arc::new(test_param_resolver),
            route_matched: Arc::new(test_route_matched),
            page_url: crate::web::unrouted_page_url(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(crate::web::MountContext::Root),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            )),
        };
        Router::new()
            .route(
                "/_ipe/hot-wiring",
                post(
                    handlers::hot_wiring_handler::<
                        TestModel,
                        TestMsg,
                        fn() -> (),
                        fn(TestMsg, TestModel) -> (TestModel, IpeCmd<TestMsg>),
                        fn(TestModel) -> Html<TestMsg>,
                        fn(TestModel) -> IpeSub<TestMsg>,
                    >,
                ),
            )
            .with_state(state)
    }

    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn post_hot_wiring(token: Option<&str>, body: &str) -> axum::response::Response {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/_ipe/hot-wiring")
            .header("content-type", "application/json");
        if let Some(t) = token {
            builder = builder.header("x-ipe-hot-token", t);
        }
        let req = builder.body(Body::from(body.to_owned())).expect("request");
        make_router().oneshot(req).await.expect("router responds")
    }

    #[allow(clippy::expect_used)] // test helper — runtime build failure is a test environment issue
    fn with_overlay_serialised<F: std::future::Future<Output = ()>>(body: impl FnOnce() -> F) {
        let _g = overlay_test_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        rt.block_on(body());
        cmd_wiring::clear_dev_wiring_for_test();
        set_dev_overlay_active_for_test(None);
        locked_remove_var("IPE_WATCH_HOT_TOKEN");
    }

    #[allow(clippy::expect_used)] // test helper — serialisation of a known-good literal cannot fail
    fn baked_none_json() -> String {
        serde_json::to_string(&CmdWiring::none()).expect("serialize wiring")
    }

    #[allow(clippy::expect_used)] // test helper — serialisation of a known-good literal cannot fail
    fn wiring_effect_0_json() -> String {
        serde_json::to_string(&CmdWiring::effect(0)).expect("serialize wiring")
    }

    /// No token → 403, even with the dev gate on and a well-formed body.
    #[test]
    fn token_missing_is_403() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "secret");
            let body = format!(
                r#"{{"old_json":{},"new_json":{}}}"#,
                serde_json::to_string(&baked_none_json()).unwrap(),
                serde_json::to_string(&wiring_effect_0_json()).unwrap()
            );
            let resp = post_hot_wiring(None, &body).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        });
    }

    /// Wrong token → 403.
    #[test]
    fn token_wrong_is_403() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let body = format!(
                r#"{{"old_json":{},"new_json":{}}}"#,
                serde_json::to_string(&baked_none_json()).unwrap(),
                serde_json::to_string(&wiring_effect_0_json()).unwrap()
            );
            let resp = post_hot_wiring(Some("wrong"), &body).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        });
    }

    /// Dev gate OFF → 404 (defence in depth), even with the correct token.
    #[test]
    fn dev_gate_off_is_404() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(false));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let body = format!(
                r#"{{"old_json":{},"new_json":{}}}"#,
                serde_json::to_string(&baked_none_json()).unwrap(),
                serde_json::to_string(&wiring_effect_0_json()).unwrap()
            );
            let resp = post_hot_wiring(Some("correct"), &body).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        });
    }

    /// Malformed request body → 400.
    #[test]
    fn malformed_body_is_400() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let resp = post_hot_wiring(Some("correct"), "not json").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        });
    }

    /// Well-formed body whose `new_json` is NOT a valid `CmdWiring` → 400
    /// (parse, don't validate: only a decodable wiring is registered).
    #[test]
    fn invalid_wiring_json_is_400() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");
            let body = format!(
                r#"{{"old_json":{},"new_json":"{{not a wiring}}"}}"#,
                serde_json::to_string(&baked_none_json()).unwrap()
            );
            let resp = post_hot_wiring(Some("correct"), &body).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        });
    }

    /// Correct token + valid body → 200, replacement registered.
    #[test]
    fn accept_registers_replacement() {
        with_overlay_serialised(|| async {
            set_dev_overlay_active_for_test(Some(true));
            cmd_wiring::clear_dev_wiring_for_test();
            locked_set_var("IPE_WATCH_HOT_TOKEN", "correct");

            let body = format!(
                r#"{{"old_json":{},"new_json":{}}}"#,
                serde_json::to_string(&baked_none_json()).unwrap(),
                serde_json::to_string(&wiring_effect_0_json()).unwrap()
            );
            let resp = post_hot_wiring(Some("correct"), &body).await;
            assert_eq!(resp.status(), StatusCode::OK);

            // Verify the replacement was registered: the baked `none` key now
            // selects effect id 0 from the arm's table.
            assert_eq!(
                cmd_wiring::select_cmd_hot(&baked_none_json(), 2),
                Some(0),
                "registered wiring must select effect id 0"
            );
        });
    }
}

/// The longest UTF-8 prefix of streamed body bytes. A chunk boundary may
/// split a code point, so an unfinished tail waits for the next chunk; bytes
/// are never replaced, so a marker past an invalid sequence is never found.
#[cfg(all(test, feature = "web"))]
fn utf8_prefix(bytes: &[u8]) -> &str {
    match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(split) => bytes
            .get(..split.valid_up_to())
            .and_then(|valid| std::str::from_utf8(valid).ok())
            .unwrap_or_default(),
    }
}

#[cfg(all(test, feature = "web", not(target_arch = "wasm32")))]
mod bind_error_tests {
    use crate::telemetry::BuildPosture;

    /// `Web.tea`'s port resolution: `relocation` over the operator's
    /// `IPE_WEB_PORT` over the default port, each layer parsed by its key.
    fn try_resolve(
        relocation: Option<&str>,
        operator: Option<&str>,
    ) -> Result<crate::system::ResolvedPort, crate::env_grammar::EnvRefusal> {
        let lookup = |value: Option<&str>| {
            value.map_or(Err(std::env::VarError::NotPresent), |v| Ok(v.to_owned()))
        };
        let key = crate::env_registry::web::WEB_PORT;
        #[allow(clippy::expect_used)] // the default port is a TCP port
        let source =
            crate::system::SourcePort::parse(i64::from(crate::env_registry::web::WEB_DEFAULT_PORT))
                .expect("the default port is a TCP port");
        crate::system::resolve_listen_port(
            crate::env_registry::listen::LISTEN_PORT_RELOCATION.parse(lookup(relocation)),
            (key.name(), key.parse(lookup(operator))),
            source,
        )
    }

    /// [`try_resolve`] over layers that all parse.
    #[allow(clippy::expect_used)] // every caller passes well-formed layers
    fn resolve(relocation: Option<&str>, operator: Option<&str>) -> crate::system::ResolvedPort {
        try_resolve(relocation, operator).expect("well-formed layers resolve")
    }

    /// A set `IPE_WEB_PORT` that is not a port refuses, naming the variable,
    /// rather than serving on the default.
    #[test]
    fn malformed_web_port_refuses_rather_than_defaulting() {
        for raw in ["abc", "0", "65536", "", "+8080"] {
            let outcome = try_resolve(None, Some(raw));
            assert!(
                outcome.as_ref().is_err_and(
                    |r| r.name() == "IPE_WEB_PORT" && r.to_string().contains("1..=65535")
                ),
                "IPE_WEB_PORT={raw:?} must refuse, got {outcome:?}"
            );
        }
        assert_eq!(resolve(None, None).port.get(), 8000);
    }

    /// The `Web.tea` refusal of a bind that failed with `kind` under `posture`,
    /// as the `String` sink renders it.
    fn refusal(
        r: crate::system::ResolvedPort,
        posture: BuildPosture,
        kind: std::io::ErrorKind,
    ) -> (crate::IpeErrorKind, String) {
        let error = r.bind_refusal_for(
            posture,
            "Web.tea",
            std::net::SocketAddr::from(([127, 0, 0, 1], 8000)),
            &std::io::Error::from(kind),
        );
        (
            crate::ipe_error_kind(error.clone()),
            <String as crate::FromIpeError>::from_ipe_error(error),
        )
    }

    /// A port another socket holds refuses `Web.tea` as a typed `Conflict`,
    /// never the `Unexpected` catch-all; the fix line names `IPE_WEB_PORT` and
    /// how this build starts, and a release binary names no `ipe` verb.
    #[test]
    fn web_port_in_use_is_a_typed_conflict_with_a_posture_fix_line() {
        use std::io::ErrorKind;
        for r in [resolve(None, None), resolve(None, Some("9200"))] {
            for (posture, launch) in [
                (BuildPosture::Development, "ipe dev run"),
                (BuildPosture::Release, "./<program>"),
            ] {
                let (kind, text) = refusal(r, posture, ErrorKind::AddrInUse);
                assert_eq!(kind, crate::IpeErrorKind::Conflict, "{text}");
                assert!(text.starts_with("Conflict: port "), "{text}");
                assert!(!text.contains("Unexpected"), "{text}");
                assert!(
                    text.contains(&format!("IPE_WEB_PORT=8123 {launch}"))
                        && !text.contains("IPE_SERVER_PORT"),
                    "{posture:?}: {text}"
                );
                assert!(
                    text.contains("IPE_WEB_PORT=8123 ./<program>"),
                    "a {posture:?} build may run as a built binary: {text}"
                );
            }
            let (_, release) = refusal(r, BuildPosture::Release, ErrorKind::AddrInUse);
            assert!(
                !release.contains("ipe dev"),
                "a built binary is not started by `ipe dev run`: {release}"
            );
        }
        let relocated = resolve(Some("9100"), Some("9200"));
        assert_eq!(relocated.port.get(), 9100);
        for posture in [BuildPosture::Development, BuildPosture::Release] {
            let (kind, text) = refusal(relocated, posture, ErrorKind::AddrInUse);
            assert_eq!(kind, crate::IpeErrorKind::Conflict, "{text}");
            assert!(
                !text.contains("IPE_WEB_PORT") && !text.contains("IPE_SERVER_PORT"),
                "a supervisor-chosen port must not advise an operator var: {text}"
            );
        }
        let (other_kind, other) = refusal(
            resolve(None, None),
            BuildPosture::Release,
            ErrorKind::ConnectionReset,
        );
        let expected = crate::io_error_kind(ErrorKind::ConnectionReset);
        assert_eq!(other_kind, expected, "{other}");
        assert!(
            other.starts_with(&format!(
                "{}: Web.tea: bind 127.0.0.1:8000: ",
                crate::ipe_error_kind_name(expected)
            )),
            "{other}"
        );
    }
}

#[cfg(all(test, feature = "web"))]
mod reset_state_tests {
    use super::reset_state_from_env;

    // `reset_state_from_env` must return `false` when the env var is absent.
    // We cannot mutate the env in a parallel test suite without data-racing
    // other tests that also read env, so we test the logic inline by mirroring
    // the function's match arm directly. The match arm is the ONLY branch — the
    // env-read layer is trivially covered by the function signature test below.

    #[test]
    fn truthy_values_recognised() {
        for v in ["1", "true", "yes", "on"] {
            assert!(
                matches!(v, "1" | "true" | "yes" | "on"),
                "value {v:?} must be truthy"
            );
        }
    }

    #[test]
    fn non_truthy_values_rejected() {
        for v in ["0", "false", "no", "off", "", "maybe", "2"] {
            assert!(
                !matches!(v, "1" | "true" | "yes" | "on"),
                "value {v:?} must not be truthy"
            );
        }
    }

    #[test]
    fn unset_env_returns_false() {
        // IPE_WEB_RESET_STATE must be absent in the test harness (it is never set
        // by cargo nextest for unit tests). If it IS set, the test would wrongly
        // pass regardless of our logic — that is acceptable: the gate's behaviour
        // when set is correct by construction and the env is not unit-test-owned.
        if crate::env_registry::web_tuning::WEB_RESET_STATE
            .raw()
            .is_ok()
        {
            return; // env is present — skip this particular assertion
        }
        assert!(
            !reset_state_from_env(),
            "unset IPE_WEB_RESET_STATE must return false"
        );
    }
}

#[cfg(all(test, feature = "web"))]
mod emitted_router_behavior_tests {
    //! In-process behavior tier for THE SEAL's live-server guarantees.
    //!
    //! The heavy `live_e2e` SEAL tests each `ipe`-emit a counter app, run a full
    //! cold `cargo build`, bind a real TCP port, spawn the binary, and drive it
    //! over an HTTP/1.1 socket — the maximally-expensive way to prove a
    //! *behavior* (GET renders the initial model; a click increments it; the SSE
    //! resync frame stamps event ids; a typed-record form submit decodes and
    //! dispatches). The build-and-behave cost is the 4-6 min per-golden wall
    //! that stacks into the multi-shard straggler.
    //!
    //! The BEHAVIOR half needs none of that. `build_web_router` is the exact,
    //! fully-layered `axum::Router` the served app runs — the same handlers, the
    //! same CSRF/panic/observability middleware stack — assembled from a
    //! `WebState`. Driving it through `tower::ServiceExt::oneshot` exercises the
    //! whole TEA wire loop (`init → view → event → update → re-view` and the SSE
    //! resync) in-process: no socket, no subprocess, no port TOCTOU, no
    //! stderr-scrape, no sleeps for a spawned build. The COMPILE half stays the
    //! `*_build_only` seals (a real `ipe` + `cargo` build) and one socket smoke
    //! per transport keeps the bind/serve path standing; together the three
    //! tiers prove exactly what the old single socket test did, split so a
    //! build regression fails in the compile-proof and a behavior regression
    //! fails here — neither needs the full cold build+socket every run.
    //!
    //! These are ordinary crate tests (no `IPE_E2E` gate): they compile and run
    //! in the normal `cargo test` pass because they never shell out.

    use super::*;
    use crate::web::req::WebReq;
    use crate::web::store::{MemoryStore, SessionStore};
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use serde::{Deserialize, Serialize};
    use std::time::Duration;
    use tower::ServiceExt; // oneshot

    // ── Counter fixture — the hand-written twin of the `IPE_LIVE_COUNTER`
    //    program the socket `live_e2e` tests emit. `update` and `view` carry the
    //    real behavior the socket tests assert over the wire. ──────────────────

    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    struct Creds {
        username: String,
        password: String,
    }

    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    struct Model {
        count: i64,
        last_username: String,
    }
    impl crate::retained::RetainedBytes for Model {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    impl crate::stringify::IpeStringify for Model {
        fn ipe_show(&self) -> String {
            format!(
                "Model {{ count: {}, last_username: {:?} }}",
                self.count, self.last_username
            )
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    enum Msg {
        Increment,
        Decrement,
        SignIn(Creds),
    }
    impl crate::retained::RetainedBytes for Msg {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    impl crate::stringify::IpeStringify for Msg {
        fn ipe_show(&self) -> String {
            format!("{self:?}")
        }
    }

    fn init(_req: WebReq) -> (Model, IpeCmd<Msg>) {
        (
            Model {
                count: 0,
                last_username: String::new(),
            },
            IpeCmd::None,
        )
    }

    fn update(msg: Msg, model: Model) -> (Model, IpeCmd<Msg>) {
        let next = match msg {
            Msg::Increment => Model {
                count: model.count + 1,
                ..model
            },
            Msg::Decrement => Model {
                count: model.count - 1,
                ..model
            },
            Msg::SignIn(creds) => Model {
                last_username: creds.username,
                ..model
            },
        };
        (next, IpeCmd::None)
    }

    /// The hand-written twin of the counter app's `view`:
    /// `Ui.el [onClick Increment] (text "+")`, the count text, an
    /// `Ui.el [onClick Decrement] (text "-")`, and a typed-record `onSubmit`
    /// form (`SignIn : Creds -> Msg`). The renderer stamps `data-ipe-hid` on
    /// every element carrying a handler, exactly as the socket path does.
    fn view(model: Model) -> Html<Msg> {
        use crate::html::{Attribute, Event};
        let plus = Html::HElement(
            "div".to_string(),
            vec![Attribute::EventAttr(Event::OnMsg(
                "click".to_string(),
                Box::new(Msg::Increment),
            ))],
            vec![Html::HText("+".to_string())],
        );
        let count = Html::HText(model.count.to_string());
        let minus = Html::HElement(
            "div".to_string(),
            vec![Attribute::EventAttr(Event::OnMsg(
                "click".to_string(),
                Box::new(Msg::Decrement),
            ))],
            vec![Html::HText("-".to_string())],
        );
        // Typed-record form: OnForm decodes the posted FormData into `Creds` and
        // dispatches `SignIn`. A decode miss yields `None` (no Msg) — the exact
        // `decode_form_or_warn::<Creds>` contract the emitted `Ui.onSubmit` uses.
        let form = Html::HElement(
            "form".to_string(),
            vec![Attribute::EventAttr(Event::OnForm(
                "submit".to_string(),
                std::sync::Arc::new(|fd: crate::html::FormData| {
                    let username = fd.get("username").cloned().unwrap_or_default();
                    let password = fd.get("password").cloned().unwrap_or_default();
                    Some(Msg::SignIn(Creds { username, password }))
                }),
            ))],
            vec![Html::HElement(
                "input".to_string(),
                vec![Attribute::Attr("name".to_string(), "username".to_string())],
                vec![],
            )],
        );
        let username_echo = Html::HText(model.last_username.clone());
        Html::HElement(
            "div".to_string(),
            vec![],
            vec![plus, count, minus, form, username_echo],
        )
    }

    fn subs(_model: Model) -> IpeSub<Msg> {
        IpeSub::None
    }

    type Store = MemoryStore<Model, Msg>;
    type State = WebState<
        Model,
        Msg,
        fn(WebReq) -> (Model, IpeCmd<Msg>),
        fn(Msg, Model) -> (Model, IpeCmd<Msg>),
        fn(Model) -> Html<Msg>,
        fn(Model) -> IpeSub<Msg>,
    >;

    fn param_resolver(_path: &crate::web::route::DecodedPath) -> crate::dict::IpeDict<String> {
        crate::dict::dict_empty()
    }
    fn route_matched(p: &crate::web::route::DecodedPath) -> crate::web::RouteLookup {
        crate::web::RouteLookup::single_page(p)
    }

    fn make_state(store: Arc<Store>) -> State {
        WebState {
            store: store as Arc<dyn store::SessionStore<Model, Msg>>,
            init: Arc::new(init),
            update: Arc::new(update),
            view: Arc::new(view),
            subs: Arc::new(subs),
            route_entry: Arc::new(|model, _path| route::Entered {
                model,
                cmd: IpeCmd::None,
            }),
            param_resolver: Arc::new(param_resolver),
            route_matched: Arc::new(route_matched),
            page_url: crate::web::unrouted_page_url(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(crate::web::MountContext::Root),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            )),
        }
    }

    /// The real production router — the same one `web_app` serves. CSRF is
    /// disabled for the test the SAME way the socket `live_e2e` tests do it
    /// (`IPE_CSRF=off`), so a raw POST exercises the full handler chain without
    /// cookie plumbing.
    #[allow(clippy::expect_used)] // test helper: the test process sets no base path
    fn make_router(store: Arc<Store>) -> axum::Router {
        build_web_router::<
            Model,
            Msg,
            fn(WebReq) -> (Model, IpeCmd<Msg>),
            fn(Msg, Model) -> (Model, IpeCmd<Msg>),
            fn(Model) -> Html<Msg>,
            fn(Model) -> IpeSub<Msg>,
        >(make_state(store), false)
        .map(crate::server::behind_listener)
        .expect("the unset test base parses")
    }

    /// `data-ipe-hid` on the nearest element start-tag that directly wraps the
    /// `>text<` node — mirrors the socket test's `extract_hid_near_text`.
    fn hid_near_text(html: &str, text: &str) -> Option<String> {
        let marker = format!(">{text}<");
        let before = &html[..html.find(&marker)?];
        let prefix = "data-ipe-hid=\"";
        let pos = before.rfind(prefix)?;
        let after = &before[pos + prefix.len()..];
        Some(after[..after.find('"')?].to_string())
    }

    /// `data-ipe-hid` on the first `<tag …>` open tag — mirrors
    /// `extract_hid_for_open_tag`.
    fn hid_for_open_tag(html: &str, tag: &str) -> Option<String> {
        let open = format!("<{tag} ");
        let after_tag = &html[html.find(&open)?..];
        let tag_slice = &after_tag[..after_tag.find('>')?];
        let prefix = "data-ipe-hid=\"";
        let pos = tag_slice.find(prefix)?;
        let after = &tag_slice[pos + prefix.len()..];
        Some(after[..after.find('"')?].to_string())
    }

    /// GET `path` (optionally with a session cookie) and return
    /// `(minted_sid, body)`. `minted_sid` is the session cookie from any `Set-Cookie`
    /// header (the response also sets a CSRF cookie, so scan ALL of them), or
    /// empty when none was set.
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn get(router: axum::Router, path: &str, cookie: Option<&str>) -> (String, String) {
        let mut b = Request::builder().method("GET").uri(path);
        if let Some(c) = cookie {
            b = b.header(
                header::COOKIE,
                format!(
                    "{}={c}",
                    cookie_name_for(&crate::encoding::MountBase::root())
                ),
            );
        }
        let resp = router
            .oneshot(b.body(Body::empty()).expect("build GET"))
            .await
            .expect("router responds");
        let mut sid = String::new();
        for val in resp.headers().get_all(header::SET_COOKIE) {
            let s = val.to_str().unwrap_or("");
            if let Some(rest) = s.strip_prefix(&format!(
                "{}=",
                cookie_name_for(&crate::encoding::MountBase::root())
            )) {
                sid = rest.split(';').next().unwrap_or("").trim().to_string();
                break;
            }
        }
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        (
            sid,
            String::from_utf8(bytes.to_vec()).expect("a UTF-8 body"),
        )
    }

    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn post_event(router: axum::Router, cookie: &str, body: &str) -> StatusCode {
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_ipe/event")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(
                        header::COOKIE,
                        format!(
                            "{}={cookie}",
                            cookie_name_for(&crate::encoding::MountBase::root())
                        ),
                    )
                    .body(Body::from(body.to_owned()))
                    .expect("build POST"),
            )
            .await
            .expect("router responds");
        resp.status()
    }

    /// The store's live Model for `sid` (the driver commits `update` results
    /// here; polling it avoids a fixed sleep — the same commit the second socket
    /// GET observes).
    async fn model_of(store: &Arc<Store>, sid: &str) -> Option<Model> {
        store
            .get(sid)
            .await
            .map(|h| h.lock().unwrap_or_else(|e| e.into_inner()).model.clone())
    }

    /// Wait (bounded) for the async `drive_session` task to commit a model
    /// satisfying `pred`. Fails the test on timeout rather than hanging —
    /// deterministic seconds, never the socket path's fixed `sleep(200ms)`.
    async fn await_model(store: &Arc<Store>, sid: &str, pred: impl Fn(&Model) -> bool) -> Model {
        for _ in 0..200 {
            if let Some(m) = model_of(store, sid).await
                && pred(&m)
            {
                return m;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("model did not reach the expected state within 2s");
    }

    #[allow(clippy::expect_used)] // test helper — runtime build failure is a test environment issue
    fn with_csrf_off<F: std::future::Future<Output = ()>>(body: impl FnOnce() -> F) {
        // Serialize env mutation across these tests; `IPE_CSRF` is process-global.
        let _g = crate::web::literal_table::overlay_test_lock();
        crate::system::locked_set_var("IPE_CSRF", "off");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("multi-thread runtime");
        rt.block_on(body());
        crate::system::locked_remove_var("IPE_CSRF");
    }

    /// A malformed session TTL or auth ceiling refuses the router at startup,
    /// naming the variable, instead of answering requests under a default.
    #[tokio::test]
    async fn a_malformed_ttl_or_auth_ceiling_refuses_the_router() {
        let mut cases = vec![("IPE_WEB_TTL", "1h30")];
        if cfg!(feature = "jwt") {
            cases.extend([
                ("IPE_AUTH_MAX_LIFETIME", "8h"),
                ("IPE_AUTH_SLIDE_WINDOW", "0"),
                ("IPE_REVOCATION_CAPACITY", " 1024"),
            ]);
        }
        for (name, raw) in cases {
            crate::system::locked_set_var(name, raw);
            let refused = build_web_router::<
                Model,
                Msg,
                fn(WebReq) -> (Model, IpeCmd<Msg>),
                fn(Msg, Model) -> (Model, IpeCmd<Msg>),
                fn(Model) -> Html<Msg>,
                fn(Model) -> IpeSub<Msg>,
            >(
                make_state(Arc::new(Store::new(Duration::from_secs(60)))),
                false,
            )
            .err();
            crate::system::locked_remove_var(name);
            assert!(
                matches!(&refused, Some(StartupRefusal::Ceiling(r)) if r.name() == name),
                "{name}={raw:?} must refuse the router, got {refused:?}"
            );
        }
    }

    /// A base path that decodes but is outside the mount-base grammar refuses
    /// the app's context at startup, so no router, page or widget URL is built
    /// from it; a grammar base is admitted.
    #[test]
    fn a_non_mount_base_path_refuses_the_start() {
        let refused = MountContext::standalone(Some("/app/x%41")).err();
        assert!(
            matches!(&refused, Some(StartupRefusal::MountBase { base, .. }) if base.raw() == "/app/x%41"),
            "a non-mount base must refuse the start, got {refused:?}"
        );
        assert!(MountContext::standalone(Some("/app/xA")).is_ok());
    }

    /// The router built with the current environment and installed config.
    fn router_refusal() -> Option<StartupRefusal> {
        build_web_router::<
            Model,
            Msg,
            fn(WebReq) -> (Model, IpeCmd<Msg>),
            fn(Msg, Model) -> (Model, IpeCmd<Msg>),
            fn(Model) -> Html<Msg>,
            fn(Model) -> IpeSub<Msg>,
        >(
            make_state(Arc::new(Store::new(Duration::from_secs(60)))),
            false,
        )
        .err()
    }

    /// Whether the process-wide revocation gate resolves armed right now.
    #[cfg(feature = "jwt")]
    fn gate_armed() -> bool {
        crate::revocation::ArmedGate::resolve(crate::revocation::process_mode()).is_some()
    }

    /// Without `jwt` no gate type is compiled, so nothing is ever armed.
    #[cfg(not(feature = "jwt"))]
    const fn gate_armed() -> bool {
        false
    }

    /// Assert an armed request's router outcome in this build.
    ///
    /// With the token verifier the router starts and the gate is `armed`;
    /// without it nothing could bind, so the router refuses.
    fn assert_starts_armed(refused: Option<&StartupRefusal>, armed: bool, what: &str) {
        #[cfg(feature = "jwt")]
        {
            assert!(
                refused.is_none(),
                "{what} must start the router, got {refused:?}"
            );
            assert!(armed, "{what} must arm the process gate");
        }
        #[cfg(not(feature = "jwt"))]
        assert!(
            !armed
                && matches!(
                    refused,
                    Some(StartupRefusal::Auth(
                        crate::app_config::AuthStartupRefusal::RevocationUnbound
                    ))
                ),
            "{what} has nothing to bind without a verifier, got {refused:?}"
        );
    }

    /// A requested gate starts the router armed; a malformed mode refuses it.
    #[tokio::test]
    async fn web_revocation_store_starts_armed() {
        for requested in ["store", "STORE", "1"] {
            crate::system::locked_set_var("IPE_AUTH_REVOCATION", requested);
            let refused = router_refusal();
            let armed = gate_armed();
            crate::system::locked_remove_var("IPE_AUTH_REVOCATION");
            assert_starts_armed(
                refused.as_ref(),
                armed,
                &format!("IPE_AUTH_REVOCATION={requested:?}"),
            );
        }
        crate::system::locked_set_var("IPE_AUTH_REVOCATION", "stroe");
        let malformed = router_refusal();
        crate::system::locked_remove_var("IPE_AUTH_REVOCATION");
        assert!(
            matches!(
                &malformed,
                Some(StartupRefusal::Auth(
                    crate::app_config::AuthStartupRefusal::Revocation(r)
                )) if r.name() == "IPE_AUTH_REVOCATION"
            ),
            "an unparseable mode must refuse the router naming its variable, got {malformed:?}"
        );
    }

    /// Set on the child process [`web_revocation_installed_store_starts_armed`]
    /// spawns; its child half is a no-op without it.
    const INSTALL_CHILD_MARKER: &str = "IPE_REVOCATION_INSTALL_CHILD";

    /// Printed by the child half once it has observed both armed starts.
    const INSTALL_CHILD_ARMED: &str = "installed revocation store armed start observed";

    /// `Web.withRevocation` `Store` installed in code starts the router armed too.
    ///
    /// `install_web` fills a process-wide `OnceLock` that the first install
    /// wins, so the install runs in a child process: here it would arm every
    /// other router test of the binary, and an earlier install would mask it.
    #[test]
    fn web_revocation_installed_store_starts_armed() {
        let module = module_path!();
        let module = module.split_once("::").map_or(module, |(_, rest)| rest);
        let filter = format!("{module}::web_revocation_installed_store_child");
        let out = std::env::current_exe().and_then(|exe| {
            std::process::Command::new(exe)
                .args([
                    "--exact",
                    filter.as_str(),
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(INSTALL_CHILD_MARKER, "1")
                .env_remove("IPE_AUTH_REVOCATION")
                .stdin(std::process::Stdio::null())
                .output()
        });
        let observed = out.as_ref().is_ok_and(|out| {
            out.status.success()
                && std::str::from_utf8(&out.stdout)
                    .is_ok_and(|text| text.contains(INSTALL_CHILD_ARMED))
        });
        assert!(observed, "the child must observe the armed start: {out:?}");
    }

    /// The child half of [`web_revocation_installed_store_starts_armed`].
    #[tokio::test]
    #[ignore = "run as a child process by web_revocation_installed_store_starts_armed"]
    async fn web_revocation_installed_store_child() {
        if crate::system::read_env_var(INSTALL_CHILD_MARKER).as_deref() != Ok("1") {
            return;
        }
        crate::app_config::install_web(vec![
            crate::app_config::ipe_setting_web_auth_revocation_mode(1),
        ]);
        let refused = router_refusal();
        assert_starts_armed(refused.as_ref(), gate_armed(), "an installed Store mode");
        crate::system::locked_set_var("IPE_AUTH_REVOCATION", "off");
        let env_off = router_refusal();
        let armed = gate_armed();
        crate::system::locked_remove_var("IPE_AUTH_REVOCATION");
        assert_starts_armed(
            env_off.as_ref(),
            armed,
            "an installed Store mode under IPE_AUTH_REVOCATION=off (the env cannot disarm it)",
        );
        println!("\n{INSTALL_CHILD_ARMED}");
    }

    /// An `Off` or absent mode asks for no gate, so the router starts.
    #[tokio::test]
    async fn web_revocation_off_starts() {
        assert!(router_refusal().is_none(), "no mode must start the router");
        for off in ["off", "0", ""] {
            crate::system::locked_set_var("IPE_AUTH_REVOCATION", off);
            let refused = router_refusal();
            crate::system::locked_remove_var("IPE_AUTH_REVOCATION");
            assert!(
                refused.is_none(),
                "IPE_AUTH_REVOCATION={off:?} asks for no gate, got {refused:?}"
            );
        }
    }

    /// A present `IPE_HTTP_BIND` that is not an IP address refuses the app
    /// before it binds; an IP address is bound as given.
    #[test]
    fn a_bind_that_is_not_an_ip_address_refuses_the_app() {
        for raw in ["localhost", "127.0.0.1:8080", "[::1]", ""] {
            crate::system::locked_set_var("IPE_HTTP_BIND", raw);
            let refused = web_bind_host();
            crate::system::locked_remove_var("IPE_HTTP_BIND");
            assert!(
                matches!(&refused, Err(StartupRefusal::Bind(r)) if r.name() == "IPE_HTTP_BIND"),
                "IPE_HTTP_BIND={raw:?} must refuse the app, got {refused:?}"
            );
            let Err(cause) = refused else {
                panic!("IPE_HTTP_BIND={raw:?} must refuse the app");
            };
            let shown = crate::system::refusal_text(&cause);
            let error = crate::error::IpeError::from(cause);
            assert_eq!(
                crate::ipe_error_kind(error.clone()),
                crate::IpeErrorKind::InvalidInput,
                "an operator's malformed setting is invalid input: {error:?}"
            );
            assert_eq!(crate::ipe_error_message(error), shown);
        }
        crate::system::locked_set_var("IPE_HTTP_BIND", "::1");
        let bound = web_bind_host();
        crate::system::locked_remove_var("IPE_HTTP_BIND");
        assert!(
            matches!(bound, Ok(host @ crate::app_config::ListenHost::Loopback(_))
                if host.ip() == std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
            "a bare IPv6 loopback address is bound as given, got {bound:?}"
        );
    }

    /// The router refuses an `IPE_WEB_FRAME_ANCESTORS` with no
    /// `frame-ancestors` representation at startup. The value is read once per
    /// process, so the check runs in a child holding it.
    #[test]
    fn an_unrepresentable_frame_ancestors_refuses_the_router() {
        let (refused, out) = crate::telemetry::frame_ancestors_child::refused(
            module_path!(),
            "router_frame_ancestors_child",
            "a;b",
        );
        assert!(refused, "the child must observe the refusal:\n{out}");
    }

    /// The child half of `an_unrepresentable_frame_ancestors_refuses_the_router`;
    /// a no-op unless it runs with `IPE_WEB_FRAME_ANCESTORS=a;b`.
    #[tokio::test]
    #[ignore = "run as a child process by an_unrepresentable_frame_ancestors_refuses_the_router"]
    async fn router_frame_ancestors_child() {
        if crate::system::read_env_var(crate::telemetry::FRAME_ANCESTORS_ENV).as_deref()
            != Ok("a;b")
        {
            return;
        }
        let refused = build_web_router::<
            Model,
            Msg,
            fn(WebReq) -> (Model, IpeCmd<Msg>),
            fn(Msg, Model) -> (Model, IpeCmd<Msg>),
            fn(Model) -> Html<Msg>,
            fn(Model) -> IpeSub<Msg>,
        >(
            make_state(Arc::new(Store::new(Duration::from_secs(60)))),
            false,
        )
        .err();
        assert!(
            matches!(
                refused,
                Some(StartupRefusal::FrameAncestors(
                    crate::telemetry::FrameAncestorsRefusal::DirectiveSeparator
                ))
            ),
            "a `;` must refuse the router, got {refused:?}"
        );
        println!("\n{}", crate::telemetry::frame_ancestors_child::REFUSED);
    }

    // ── (ii) In-process behavior — ported from the socket `live_e2e` tests ────

    /// Ports `live_get_root_contains_initial_count`: GET `/` renders the initial
    /// model (`>0<`) as a real HTML document.
    #[test]
    fn get_root_renders_initial_count() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (_, body) = get(make_router(store), "/", None).await;
            assert!(
                body.contains(">0<"),
                "initial counter (>0<) missing from GET / body:\n{}",
                &body[..body.len().min(1500)]
            );
            assert!(
                body.contains("<!DOCTYPE html>") || body.contains("<html"),
                "GET / did not return an HTML document"
            );
        });
    }

    /// Ports `live_onclick_increments_counter`: GET → POST click on the `+`
    /// element → the driver applies `update` → the model increments to 1. Drives
    /// the identical wire (`/_ipe/event` with `{"id":hid,"msg":"click"}`) the
    /// socket test does, minus the socket.
    #[test]
    fn onclick_increments_counter() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            assert!(!sid.is_empty(), "GET / must set an ipe_sid cookie");
            let hid = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let epoch = epoch_of(&body).expect("the page carries its render epoch");

            let event = format!(
                r#"{{"id":"{hid}","msg":"click","args":[],"sessionId":"","epoch":"{epoch}"}}"#
            );
            let status = post_event(make_router(store.clone()), &sid, &event).await;
            assert_eq!(status, StatusCode::OK, "click event must be accepted");

            let m = await_model(&store, &sid, |m| m.count == 1).await;
            assert_eq!(m.count, 1, "click must increment the model to 1");

            // And the re-render reflects it over the same GET path the socket
            // test asserts `>1<` on.
            let (_, body2) = get(make_router(store.clone()), "/", Some(&sid)).await;
            assert!(
                body2.contains(">1<"),
                "re-render after click must show >1<:\n{}",
                &body2[..body2.len().min(1500)]
            );
        });
    }

    /// Ports `live_sse_resync_body_carries_event_hids`: the SSE resync frame on
    /// connect must carry `data-ipe-hid` on event elements, or the client DOM is
    /// un-clickable. Reads the streaming body's first frames in-process.
    #[test]
    fn sse_resync_body_carries_event_hids() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, _) = get(make_router(store.clone()), "/", None).await;
            assert!(!sid.is_empty(), "GET / must set an ipe_sid cookie");

            let resp = make_router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/_ipe/sse?path=%2F")
                        .header(header::ACCEPT, "text/event-stream")
                        .header(
                            header::COOKIE,
                            format!(
                                "{}={sid}",
                                cookie_name_for(&crate::encoding::MountBase::root())
                            ),
                        )
                        .body(Body::empty())
                        .expect("build SSE GET"),
                )
                .await
                .expect("router responds");
            assert_eq!(resp.status(), StatusCode::OK, "SSE connect must be 200");

            // Drain the stream until the resync `event: patch` frame arrives (the
            // heartbeat keepalive means it never EOFs, so stop on the frame).
            use futures_util::StreamExt;
            let mut stream = resp.into_body().into_data_stream();
            let mut bytes = Vec::new();
            let read = tokio::time::timeout(Duration::from_secs(5), async {
                while bytes.len() < 256 * 1024 {
                    match stream.next().await {
                        Some(Ok(chunk)) => {
                            bytes.extend_from_slice(&chunk);
                            let text = utf8_prefix(&bytes);
                            if text.contains("event: patch") && text.contains("data-ipe-hid") {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            })
            .await;
            let acc = utf8_prefix(&bytes);
            assert!(read.is_ok(), "SSE read timed out before the resync frame");
            assert!(
                acc.contains("event: patch"),
                "no resync patch frame on SSE connect:\n{}",
                &acc[..acc.len().min(800)]
            );
            assert!(
                acc.contains("data-ipe-hid"),
                "SSE resync body has no data-ipe-hid — event elements un-clickable:\n{}",
                &acc[..acc.len().min(1500)]
            );
        });
    }

    /// Ports `live_onsubmit_typed_record_dispatches_decoded_payload`: submitting
    /// the typed-record form must dispatch `SignIn` with the DECODED `Creds`, so
    /// the re-render shows the username — proving `resolve_form` →
    /// `decode_form_or_warn::<Creds>` → `update` ran with the concrete record.
    #[test]
    fn onsubmit_typed_record_dispatches_decoded_payload() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            assert!(!sid.is_empty(), "GET / must set an ipe_sid cookie");
            let hid = hid_for_open_tag(&body, "form").expect("data-ipe-hid on <form>");
            let epoch = epoch_of(&body).expect("the page carries its render epoch");

            let event = format!(
                r#"{{"id":"{hid}","event":"submit","args":[{{"username":"alice","password":"s3cr3t"}}],"sessionId":"","epoch":"{epoch}"}}"#
            );
            let status = post_event(make_router(store.clone()), &sid, &event).await;
            assert_eq!(status, StatusCode::OK, "submit event must be accepted");

            let m = await_model(&store, &sid, |m| m.last_username == "alice").await;
            assert_eq!(
                m.last_username, "alice",
                "SignIn must dispatch with the decoded Creds record"
            );

            let (_, body2) = get(make_router(store.clone()), "/", Some(&sid)).await;
            assert!(
                body2.contains(">alice<"),
                "re-render after submit must show the decoded username:\n{}",
                &body2[..body2.len().min(1500)]
            );
        });
    }

    // ── Render epochs and per-tab replay through the production router ──────

    /// A well-formed tab id, as a browser tab mints once per page load.
    const TAB: &str = "00112233445566778899aabbccddeeff";

    /// The render epoch the page carries in its boot data block.
    fn epoch_of(page: &str) -> Option<String> {
        super::boot_json_of(page)?
            .get("epoch")?
            .as_str()
            .map(str::to_string)
    }

    /// `token` one render ahead of its own counter: an epoch never committed.
    fn future_of(token: &str) -> Option<String> {
        let (hex, n) = token.split_once('.')?;
        let n: u64 = n.parse().ok()?;
        Some(format!("{hex}.{}", n.checked_add(1)?))
    }

    /// `token` with its incarnation's first hex digit changed: another history.
    fn foreign_of(token: &str) -> Option<String> {
        let (hex, n) = token.split_once('.')?;
        let first = if hex.starts_with('0') { '1' } else { '0' };
        Some(format!("{first}{}.{n}", hex.get(1..)?))
    }

    /// A click event body on `hid`, with an optional epoch and `(tab, seq)`.
    fn click_body(hid: &str, epoch: Option<&str>, tab: Option<(&str, u64)>) -> String {
        let mut body = serde_json::Map::new();
        body.insert("id".to_string(), hid.into());
        body.insert("msg".to_string(), "click".into());
        body.insert("args".to_string(), serde_json::Value::Array(Vec::new()));
        if let Some(epoch) = epoch {
            body.insert("epoch".to_string(), epoch.into());
        }
        if let Some((tab, seq)) = tab {
            body.insert("tab".to_string(), tab.into());
            body.insert("seq".to_string(), seq.into());
        }
        serde_json::Value::Object(body).to_string()
    }

    /// POST an event and return its status, its `X-Ipe-Web` marker and its body.
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn post_event_full(
        router: axum::Router,
        cookie: &str,
        body: &str,
    ) -> (StatusCode, Option<String>, String) {
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_ipe/event")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(
                        header::COOKIE,
                        format!(
                            "{}={cookie}",
                            cookie_name_for(&crate::encoding::MountBase::root())
                        ),
                    )
                    .body(Body::from(body.to_owned()))
                    .expect("build POST"),
            )
            .await
            .expect("router responds");
        let status = resp.status();
        let marker = resp
            .headers()
            .get("x-ipe-web")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        (
            status,
            marker,
            String::from_utf8(bytes.to_vec()).expect("a UTF-8 body"),
        )
    }

    /// GET `path` with the session cookie; return the `X-Ipe-Epoch` header and the body.
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn get_with_epoch(
        router: axum::Router,
        path: &str,
        cookie: &str,
    ) -> (Option<String>, String) {
        let resp = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header(
                        header::COOKIE,
                        format!(
                            "{}={cookie}",
                            cookie_name_for(&crate::encoding::MountBase::root())
                        ),
                    )
                    .body(Body::empty())
                    .expect("build GET"),
            )
            .await
            .expect("router responds");
        let epoch = resp
            .headers()
            .get("x-ipe-epoch")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        (
            epoch,
            String::from_utf8(bytes.to_vec()).expect("a UTF-8 body"),
        )
    }

    /// The session's live entry.
    #[allow(clippy::expect_used)] // test helper — the session was just created by a GET
    async fn session_of(store: &Arc<Store>, sid: &str) -> SessionHandle<Model, Msg> {
        store.get(sid).await.expect("the session is live")
    }

    /// The token of the session's current render epoch.
    async fn current_epoch(store: &Arc<Store>, sid: &str) -> String {
        session_of(store, sid)
            .await
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rendered
            .epoch()
            .to_token()
    }

    /// Route the session's dispatches into `tx`, so a test reads exactly what
    /// `event_handler` enqueued.
    async fn capture_dispatches(store: &Arc<Store>, sid: &str, tx: Sender<QueuedEvent<Msg>>) {
        session_of(store, sid)
            .await
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .event_tx = tx;
    }

    /// `view(model)` stamped exactly as the driver stamps a committed render.
    fn stamped(mut tree: Html<Msg>) -> Html<Msg> {
        assign_ipe_ids(&mut tree, "r");
        style_inject::apply_style_injections(&mut tree);
        tree
    }

    /// The counter view with its two buttons swapped: the `-` button now sits
    /// where `+` was, so it inherits the `+` button's positional hid.
    fn swapped_view() -> Html<Msg> {
        use crate::html::{Attribute, Event};
        let button = |label: &str, msg: Msg| {
            Html::HElement(
                "div".to_string(),
                vec![Attribute::EventAttr(Event::OnMsg(
                    "click".to_string(),
                    Box::new(msg),
                ))],
                vec![Html::HText(label.to_string())],
            )
        };
        stamped(Html::HElement(
            "div".to_string(),
            vec![],
            vec![
                button("-", Msg::Decrement),
                Html::HText("0".to_string()),
                button("+", Msg::Increment),
            ],
        ))
    }

    /// Commit `tree` as the session's next render, as a driver commit would.
    async fn commit_view(store: &Arc<Store>, sid: &str, tree: Html<Msg>) {
        let step = session_of(store, sid)
            .await
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rendered
            .commit(tree, super::PageUrl::Unrouted);
        assert!(step.is_ok(), "a fresh history mints another epoch");
    }

    /// A replayed event resolves against the render it came from: after the
    /// `+` button's position passes to `-`, the old-epoch click still
    /// dispatches `Increment`, while a current-epoch click on the same hid
    /// dispatches `Decrement`.
    #[test]
    #[allow(clippy::expect_used)] // the page and the swapped view are fixtures
    fn an_old_epoch_click_dispatches_the_handler_it_was_rendered_with() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let swapped = swapped_view();
            assert_eq!(
                hid_near_text(&render_html(&swapped), "-").as_deref(),
                Some(plus.as_str()),
                "the swap must hand the `+` hid to the `-` button"
            );
            commit_view(&store, &sid, swapped).await;
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(4);
            capture_dispatches(&store, &sid, tx).await;

            let old = click_body(&plus, Some(&first), None);
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &old).await;
            assert_eq!(status, StatusCode::OK, "a retained epoch resolves");
            assert!(
                matches!(rx.try_recv().map(|queued| queued.msg), Ok(Msg::Increment)),
                "the old-epoch click must dispatch the handler it was rendered with"
            );

            let current = current_epoch(&store, &sid).await;
            let now = click_body(&plus, Some(&current), None);
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &now).await;
            assert_eq!(status, StatusCode::OK);
            assert!(matches!(
                rx.try_recv().map(|queued| queued.msg),
                Ok(Msg::Decrement)
            ));
        });
    }

    /// A queued event holds its Msg's bytes against its own session's budget.
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn a_queued_event_is_charged_to_its_session() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let budget = Arc::clone(
                session_of(&store, &sid)
                    .await
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .charge
                    .budget(),
            );
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(4);
            capture_dispatches(&store, &sid, tx).await;
            let click = click_body(&plus, Some(&first), None);
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &click).await;
            assert_eq!(status, StatusCode::OK);
            let queued = rx.try_recv().expect("the click is queued");
            assert!(
                Arc::ptr_eq(queued.charge.budget(), &budget),
                "charged to its session"
            );
            assert_eq!(Some(queued.charge.held()), queued.msg.retained_bytes());
        });
    }

    /// An event whose Msg would pass its session's byte ceiling is refused
    /// with the 503 of a refused charge, and nothing is queued.
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn an_event_past_the_session_ceiling_is_refused() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let budget = Arc::clone(
                session_of(&store, &sid)
                    .await
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .charge
                    .budget(),
            );
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(4);
            capture_dispatches(&store, &sid, tx).await;
            let full = budget
                .try_charge(budget.room())
                .expect("the session's room is free");
            let click = click_body(&plus, Some(&first), None);
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &click).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(rx.try_recv().is_err(), "a refused event is not queued");
            drop(full);
        });
    }

    /// An epoch evicted from the render history refuses with `409`, the
    /// `X-Ipe-Web` marker and the current render, and dispatches nothing.
    #[test]
    #[allow(clippy::expect_used)] // the page and the refusal JSON are fixtures
    fn an_evicted_epoch_refuses_with_the_current_render_and_no_dispatch() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            for _ in 0..RENDER_HISTORY_DEPTH.get() {
                let model = Model {
                    count: 0,
                    last_username: String::new(),
                };
                commit_view(&store, &sid, stamped(view(model))).await;
            }
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(4);
            capture_dispatches(&store, &sid, tx).await;

            let stale = click_body(&plus, Some(&first), None);
            let (status, marker, reply) =
                post_event_full(make_router(store.clone()), &sid, &stale).await;
            assert_eq!(status, StatusCode::CONFLICT, "an evicted epoch must refuse");
            assert_eq!(
                marker.as_deref(),
                Some("1"),
                "the refusal is a genuine Ipe.Web reply"
            );
            let json: serde_json::Value =
                serde_json::from_str(&reply).expect("the refusal body is JSON");
            assert_eq!(
                json.get("refused").and_then(serde_json::Value::as_str),
                Some("stale-render")
            );
            let current = current_epoch(&store, &sid).await;
            assert_eq!(
                json.get("epoch").and_then(serde_json::Value::as_str),
                Some(current.as_str())
            );
            assert!(json.get("seq").is_some_and(serde_json::Value::is_u64));
            assert!(
                json.get("body")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|b| b.contains("data-ipe-hid")),
                "the refusal carries the current render: {reply}"
            );
            assert!(
                rx.try_recv().map(|queued| queued.msg).is_err(),
                "a refused event must not dispatch"
            );
        });
    }

    /// An event without an epoch refuses with `409` and dispatches nothing: an
    /// absent epoch never means the current render.
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn a_missing_epoch_refuses_and_dispatches_nothing() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(4);
            capture_dispatches(&store, &sid, tx).await;

            let unstamped = click_body(&plus, None, None);
            let (status, marker, _) =
                post_event_full(make_router(store.clone()), &sid, &unstamped).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(marker.as_deref(), Some("1"));
            assert!(
                rx.try_recv().map(|queued| queued.msg).is_err(),
                "an unstamped event must not dispatch"
            );
        });
    }

    /// Every response carrying a session render is `no-store`: the stream,
    /// whose frames carry renders, and the `409` refusal carrying the current
    /// one. Their style elements hold the session's nonce.
    #[test]
    #[allow(clippy::expect_used)] // the page and the requests are fixtures
    fn responses_carrying_a_render_are_never_stored() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let cookie = format!(
                "{}={sid}",
                cookie_name_for(&crate::encoding::MountBase::root())
            );
            let cache = |resp: &axum::response::Response| {
                resp.headers()
                    .get_all(header::CACHE_CONTROL)
                    .iter()
                    .map(|v| v.to_str().map(str::to_owned))
                    .collect::<Result<Vec<_>, _>>()
                    .ok()
            };

            let refusal = make_router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/_ipe/event")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, cookie.as_str())
                        .body(Body::from(click_body(&plus, None, None)))
                        .expect("build POST"),
                )
                .await
                .expect("router responds");
            assert_eq!(refusal.status(), StatusCode::CONFLICT);
            assert_eq!(cache(&refusal), Some(vec!["no-store".to_owned()]));

            let stream = make_router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/_ipe/sse?path=%2F")
                        .header(header::ACCEPT, "text/event-stream")
                        .header(header::COOKIE, cookie.as_str())
                        .body(Body::empty())
                        .expect("build SSE GET"),
                )
                .await
                .expect("router responds");
            assert_eq!(stream.status(), StatusCode::OK);
            assert_eq!(cache(&stream), Some(vec!["no-store".to_owned()]));
        });
    }

    /// A malformed epoch or tab id is a malformed body: `400 bad body`, no dispatch.
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn a_malformed_epoch_or_tab_is_a_bad_body_and_dispatches_nothing() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(4);
            capture_dispatches(&store, &sid, tx).await;

            let bad_epoch = click_body(&plus, Some("not-an-epoch"), None);
            let bad_tab = click_body(&plus, Some(&first), Some(("NOT-A-TAB", 1)));
            // An object naming a key twice, at the top or inside an argument,
            // has no one reading.
            let good = click_body(&plus, Some(&first), None);
            let repeated_top = good.replacen('{', r#"{"msg":"input","#, 1);
            let repeated_arg = good.replacen(r#""args":[]"#, r#""args":[{"a":1,"a":2}]"#, 1);
            assert_ne!(repeated_arg, good, "the fixture carries an empty `args`");
            for event in [bad_epoch, bad_tab, repeated_top, repeated_arg] {
                let (status, _, reply) =
                    post_event_full(make_router(store.clone()), &sid, &event).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{event}");
                assert_eq!(reply, "bad body");
            }
            assert!(
                rx.try_recv().map(|queued| queued.msg).is_err(),
                "a malformed event must not dispatch"
            );
        });
    }

    /// An epoch from the future of this history, or from another history,
    /// refuses with `409` and dispatches nothing.
    #[test]
    #[allow(clippy::expect_used)] // the page and the token mutations are fixtures
    fn a_future_or_foreign_epoch_refuses() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let future = future_of(&first).expect("a well-formed token");
            let foreign = foreign_of(&first).expect("a well-formed token");
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(4);
            capture_dispatches(&store, &sid, tx).await;

            for epoch in [future, foreign] {
                let event = click_body(&plus, Some(&epoch), None);
                let (status, marker, _) =
                    post_event_full(make_router(store.clone()), &sid, &event).await;
                assert_eq!(status, StatusCode::CONFLICT, "{epoch}");
                assert_eq!(marker.as_deref(), Some("1"));
            }
            assert!(
                rx.try_recv().map(|queued| queued.msg).is_err(),
                "a refused event must not dispatch"
            );
        });
    }

    /// A replay of a tab's recorded seq is acked as a duplicate and dispatched
    /// once; the tab's next seq dispatches again.
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn a_replayed_tab_seq_is_acked_as_a_duplicate_and_dispatched_once() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(4);
            capture_dispatches(&store, &sid, tx).await;

            let event = click_body(&plus, Some(&first), Some((TAB, 1)));
            let (status, _, reply) =
                post_event_full(make_router(store.clone()), &sid, &event).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                !reply.contains("duplicate"),
                "the first send is no duplicate: {reply}"
            );
            let (status, _, reply) =
                post_event_full(make_router(store.clone()), &sid, &event).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                reply.contains("\"duplicate\":true"),
                "the replay is a duplicate: {reply}"
            );
            assert!(matches!(
                rx.try_recv().map(|queued| queued.msg),
                Ok(Msg::Increment)
            ));
            assert!(
                rx.try_recv().map(|queued| queued.msg).is_err(),
                "the replay must not dispatch again"
            );

            let next = click_body(&plus, Some(&first), Some((TAB, 2)));
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &next).await;
            assert_eq!(status, StatusCode::OK);
            assert!(matches!(
                rx.try_recv().map(|queued| queued.msg),
                Ok(Msg::Increment)
            ));
        });
    }

    /// A tab's earlier seq that reaches the server after a later one (a retried
    /// event, or two posts racing for the lock) is no duplicate: it dispatches,
    /// and only its own replay is acked as a duplicate.
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn an_earlier_tab_seq_arriving_late_still_dispatches_once() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(4);
            capture_dispatches(&store, &sid, tx).await;

            let later = click_body(&plus, Some(&first), Some((TAB, 2)));
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &later).await;
            assert_eq!(status, StatusCode::OK);
            assert!(matches!(
                rx.try_recv().map(|queued| queued.msg),
                Ok(Msg::Increment)
            ));

            let earlier = click_body(&plus, Some(&first), Some((TAB, 1)));
            let (status, _, reply) =
                post_event_full(make_router(store.clone()), &sid, &earlier).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                !reply.contains("duplicate"),
                "a late earlier seq is no duplicate: {reply}"
            );
            assert!(
                matches!(rx.try_recv().map(|queued| queued.msg), Ok(Msg::Increment)),
                "a late earlier seq must dispatch"
            );

            let (status, _, reply) =
                post_event_full(make_router(store.clone()), &sid, &earlier).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                reply.contains("\"duplicate\":true"),
                "its replay is a duplicate: {reply}"
            );
            assert!(
                rx.try_recv().map(|queued| queued.msg).is_err(),
                "the replay must not dispatch again"
            );
        });
    }

    /// A debugger step commits the render it shows: its reply names a fresh
    /// current epoch whose handler index is the shown DOM's, so a click on the
    /// stepped DOM resolves against that render, never the one it replaced.
    #[cfg(feature = "debugger")]
    #[test]
    #[allow(clippy::expect_used)] // the page and the step reply are fixtures
    fn a_debugger_step_commits_the_render_it_shows() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let event = click_body(&plus, Some(&first), None);
            assert_eq!(
                post_event(make_router(store.clone()), &sid, &event).await,
                StatusCode::OK
            );
            await_model(&store, &sid, |m| m.count == 1).await;
            let before = current_epoch(&store, &sid).await;

            let resp = make_router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/_ipe/debug/step-to")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(
                            header::COOKIE,
                            format!(
                                "{}={sid}",
                                cookie_name_for(&crate::encoding::MountBase::root())
                            ),
                        )
                        .body(Body::from(r#"{"index":0}"#))
                        .expect("build POST"),
                )
                .await
                .expect("router responds");
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            let reply: serde_json::Value =
                serde_json::from_slice(&bytes).expect("the step reply is JSON");
            let after = current_epoch(&store, &sid).await;
            assert_ne!(after, before, "the step must commit a new render");
            assert_eq!(
                reply.get("epoch").and_then(serde_json::Value::as_str),
                Some(after.as_str()),
                "the reply names the committed epoch"
            );
            let shown = render_html(
                session_of(&store, &sid)
                    .await
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .rendered
                    .last_view(),
            );
            assert_eq!(
                reply.get("body").and_then(serde_json::Value::as_str),
                Some(shown.as_str()),
                "the committed render is the one the debugger shows"
            );
        });
    }

    /// The page URL of a count-routed page: `/zero`, `/one`, then `/many`.
    #[cfg(feature = "debugger")]
    fn counted_page_url() -> PageUrlOf<Model> {
        let routes: Arc<[route::Route<()>]> = Arc::new([
            route::Route::new("/zero", |_| Some(())),
            route::Route::new("/one", |_| Some(())),
            route::Route::new("/many", |_| Some(())),
        ]);
        let base = crate::encoding::MountBase::root().encoded();
        Arc::new(move |m: &Model| {
            let index = match m.count {
                0 => 0,
                1 => 1,
                _ => 2,
            };
            route::page_url(&base, route::render_route(&routes, index, &[]))
        })
    }

    /// A debugger step or scrub commits the shown model's URL with the render
    /// it shows, and names it in its reply: the epoch it mints never carries
    /// the route of the render it replaced.
    #[cfg(feature = "debugger")]
    #[test]
    #[allow(clippy::expect_used)] // the page and the step replies are fixtures
    fn a_debugger_step_commits_the_shown_models_route() {
        with_csrf_off(|| async {
            let routed = |store: Arc<Store>| {
                let mut state = make_state(store);
                state.page_url = counted_page_url();
                build_web_router::<
                    Model,
                    Msg,
                    fn(WebReq) -> (Model, IpeCmd<Msg>),
                    fn(Msg, Model) -> (Model, IpeCmd<Msg>),
                    fn(Model) -> Html<Msg>,
                    fn(Model) -> IpeSub<Msg>,
                >(state, false)
                .map(crate::server::behind_listener)
                .expect("the unset test base parses")
            };
            let committed_route = |handle: &SessionHandle<Model, Msg>| {
                handle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .rendered
                    .route()
                    .path()
                    .map(str::to_owned)
            };
            // Each endpoint starts from its own session at `/many`, so a commit
            // that kept the replaced render's route is seen by every endpoint.
            for endpoint in ["/_ipe/debug/step-to", "/_ipe/debug/scrub"] {
                let store = Arc::new(Store::new(Duration::from_secs(60)));
                let (sid, body) = get(routed(store.clone()), "/", None).await;
                let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
                for count in 1..=2 {
                    let epoch = current_epoch(&store, &sid).await;
                    let event = click_body(&plus, Some(&epoch), None);
                    assert_eq!(
                        post_event(routed(store.clone()), &sid, &event).await,
                        StatusCode::OK
                    );
                    await_model(&store, &sid, |m| m.count == count).await;
                }
                let handle = session_of(&store, &sid).await;
                assert_eq!(
                    committed_route(&handle).as_deref(),
                    Some("/many"),
                    "the live render carries the live model's route"
                );
                let resp = routed(store.clone())
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(endpoint)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(
                                header::COOKIE,
                                format!(
                                    "{}={sid}",
                                    cookie_name_for(&crate::encoding::MountBase::root())
                                ),
                            )
                            .body(Body::from(r#"{"index":0}"#))
                            .expect("build POST"),
                    )
                    .await
                    .expect("router responds");
                assert_eq!(resp.status(), StatusCode::OK, "{endpoint}");
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .expect("read body");
                let reply: serde_json::Value =
                    serde_json::from_slice(&bytes).expect("the step reply is JSON");
                let shown = reply.get("route").and_then(serde_json::Value::as_str);
                assert!(
                    matches!(shown, Some("/zero" | "/one")),
                    "{endpoint}: the reply names the shown step's route, got {reply}"
                );
                assert_eq!(
                    committed_route(&handle).as_deref(),
                    shown,
                    "{endpoint}: the committed epoch carries the shown step's route"
                );
            }
        });
    }

    /// A debugger scrub body names its step as exactly `{"index": N}` or
    /// `{"newest": true}`; every other body names none, and an index past
    /// what a `usize` holds saturates rather than truncating.
    #[cfg(feature = "debugger")]
    #[test]
    fn a_scrub_body_parses_to_one_target_or_none() {
        use super::handlers::ScrubTarget;
        let parse = |raw: &str| {
            serde_json::from_str::<serde_json::Value>(raw)
                .ok()
                .and_then(|v| ScrubTarget::parse(&v))
        };
        assert_eq!(parse(r#"{"index":0}"#), Some(ScrubTarget::Step(0)));
        assert_eq!(parse(r#"{"index":7}"#), Some(ScrubTarget::Step(7)));
        assert_eq!(parse(r#"{"newest":true}"#), Some(ScrubTarget::Newest));
        assert_eq!(
            parse(r#"{"index":18446744073709551615}"#),
            Some(ScrubTarget::Step(
                usize::try_from(u64::MAX).unwrap_or(usize::MAX)
            ))
        );
        for refused in [
            "{}",
            "null",
            "[0]",
            "0",
            r#""newest""#,
            r#"{"index":-1}"#,
            r#"{"index":1.5}"#,
            r#"{"index":"1"}"#,
            r#"{"index":null}"#,
            r#"{"newest":false}"#,
            r#"{"newest":1}"#,
            r#"{"index":0,"newest":true}"#,
            r#"{"index":0,"extra":0}"#,
            r#"{"step":0}"#,
        ] {
            assert_eq!(parse(refused), None, "{refused}");
        }
    }

    /// A target resolves within the retained window: a step past the end is
    /// the newest, the newest of `len` steps is `len - 1`, and an empty window
    /// holds no step.
    #[cfg(feature = "debugger")]
    #[test]
    fn a_scrub_target_resolves_within_the_retained_window() {
        use super::handlers::ScrubTarget;
        assert_eq!(ScrubTarget::Step(1).resolve(6), Some(1));
        assert_eq!(ScrubTarget::Step(5).resolve(6), Some(5));
        assert_eq!(ScrubTarget::Step(6).resolve(6), Some(5));
        assert_eq!(ScrubTarget::Step(usize::MAX).resolve(6), Some(5));
        assert_eq!(ScrubTarget::Newest.resolve(6), Some(5));
        assert_eq!(ScrubTarget::Newest.resolve(1), Some(0));
        assert_eq!(ScrubTarget::Newest.resolve(0), None);
        assert_eq!(ScrubTarget::Step(0).resolve(0), None);
    }

    #[cfg(feature = "debugger")]
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn post_scrub(
        store: &Arc<Store>,
        sid: &str,
        body: &str,
    ) -> (StatusCode, Option<serde_json::Value>) {
        let resp = make_router(store.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_ipe/debug/scrub")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(
                        header::COOKIE,
                        format!(
                            "{}={sid}",
                            cookie_name_for(&crate::encoding::MountBase::root())
                        ),
                    )
                    .body(Body::from(body.to_owned()))
                    .expect("build POST"),
            )
            .await
            .expect("router responds");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        (status, serde_json::from_slice(&bytes).ok())
    }

    /// The scrubber's end shows the newest step however many arrived since the
    /// page loaded, a fixed index past the window shows the newest too, and a
    /// body naming no step is refused rather than read as step 0.
    #[cfg(feature = "debugger")]
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn a_scrub_to_newest_shows_steps_that_arrived_after_load() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");

            let (status, _) = post_scrub(&store, &sid, r#"{"newest":true}"#).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "no step is retained yet");

            for count in 1..=3 {
                let epoch = current_epoch(&store, &sid).await;
                let event = click_body(&plus, Some(&epoch), None);
                assert_eq!(
                    post_event(make_router(store.clone()), &sid, &event).await,
                    StatusCode::OK
                );
                await_model(&store, &sid, |m| m.count == count).await;
            }

            let step_of = |reply: Option<serde_json::Value>| {
                reply
                    .as_ref()
                    .and_then(|r| r.get("step"))
                    .and_then(serde_json::Value::as_u64)
            };
            let (status, reply) = post_scrub(&store, &sid, r#"{"newest":true}"#).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(step_of(reply), Some(2), "newest of three steps");

            let (status, reply) = post_scrub(&store, &sid, r#"{"index":1}"#).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(step_of(reply), Some(1));

            let (status, reply) = post_scrub(&store, &sid, r#"{"index":99}"#).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(step_of(reply), Some(2), "past the window clamps to newest");

            for refused in [
                "{}",
                r#"{"index":-1}"#,
                r#"{"newest":false}"#,
                r#"{"index":0,"newest":true}"#,
                // Read last-wins, this names one field and step 1.
                r#"{"index":0,"index":1}"#,
            ] {
                let (status, _) = post_scrub(&store, &sid, refused).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
            }
        });
    }

    /// Each debugger body endpoint reads its body only under a JSON content
    /// type, as axum's `Json` extractor does: no type, or a type that is not
    /// `application/json` or an `application/*+json`, is `415` before the body
    /// is read, and a JSON type with a key named twice is `400`.
    #[cfg(feature = "debugger")]
    #[test]
    #[allow(clippy::expect_used)] // the requests are fixtures
    fn a_debugger_body_needs_a_json_content_type() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, _) = get(make_router(store.clone()), "/", None).await;
            let cookie = format!(
                "{}={sid}",
                cookie_name_for(&crate::encoding::MountBase::root())
            );
            let post =
                |endpoint: &'static str, content_type: Option<&'static str>, body: &'static str| {
                    let mut request = Request::builder()
                        .method("POST")
                        .uri(endpoint)
                        .header(header::COOKIE, cookie.clone());
                    if let Some(content_type) = content_type {
                        request = request.header(header::CONTENT_TYPE, content_type);
                    }
                    let router = make_router(store.clone());
                    async move {
                        router
                            .oneshot(request.body(Body::from(body)).expect("build POST"))
                            .await
                            .expect("router responds")
                            .status()
                    }
                };
            for endpoint in ["/_ipe/debug/step-to", "/_ipe/debug/scrub"] {
                // No step is retained yet, so a body that is read names a
                // missing step.
                for json in [
                    "application/json",
                    "Application/JSON; charset=utf-8",
                    "application/vnd.ipe+json",
                ] {
                    assert_eq!(
                        post(endpoint, Some(json), r#"{"index":0}"#).await,
                        StatusCode::NOT_FOUND,
                        "{endpoint} {json}"
                    );
                }
                for refused in [
                    None,
                    Some("text/plain"),
                    Some("application/jsonx"),
                    Some("application/json+x"),
                    Some("text/json"),
                    Some(""),
                ] {
                    assert_eq!(
                        post(endpoint, refused, r#"{"index":0}"#).await,
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "{endpoint} {refused:?}"
                    );
                }
                assert_eq!(
                    post(
                        endpoint,
                        Some("application/json"),
                        r#"{"index":0,"index":0}"#
                    )
                    .await,
                    StatusCode::BAD_REQUEST,
                    "{endpoint}"
                );
            }
        });
    }

    /// A `429` leaves the tab's seq unrecorded, so the client's retry of the
    /// same event dispatches once the queue drains, and it releases the
    /// refused event's charge and queues nothing.
    #[test]
    #[allow(clippy::expect_used)] // the page and the one-slot channel are fixtures
    fn a_full_queue_does_not_record_the_seq() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let (tx, mut rx) = mpsc::channel::<QueuedEvent<Msg>>(1);
            let budget = Arc::clone(
                session_of(&store, &sid)
                    .await
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .charge
                    .budget(),
            );
            let charge = budget
                .try_charge(crate::retained::Bytes::new(0))
                .expect("an empty charge fits");
            tx.try_send(QueuedEvent {
                msg: Msg::Decrement,
                charge,
                sent: None,
            })
            .map_err(|_| ())
            .expect("the one slot is free");
            capture_dispatches(&store, &sid, tx).await;

            let event = click_body(&plus, Some(&first), Some((TAB, 1)));
            let held = budget.used().get();
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &event).await;
            assert_eq!(
                status,
                StatusCode::TOO_MANY_REQUESTS,
                "a full queue answers 429"
            );
            assert_eq!(
                budget.used().get(),
                held,
                "the refused event's charge is released"
            );
            assert!(
                matches!(rx.try_recv().map(|queued| queued.msg), Ok(Msg::Decrement)),
                "drain the filler"
            );
            assert!(
                matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
                "the refused event is not queued"
            );

            let (status, _, reply) =
                post_event_full(make_router(store.clone()), &sid, &event).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                !reply.contains("duplicate"),
                "a 429 must not burn the seq: {reply}"
            );
            assert!(matches!(
                rx.try_recv().map(|queued| queued.msg),
                Ok(Msg::Increment)
            ));
        });
    }

    /// Open the session's SSE stream.
    #[allow(clippy::expect_used)] // test helper: a fixed request always builds and the router always answers
    async fn open_sse(
        store: &Arc<Store>,
        sid: &str,
    ) -> impl futures_util::Stream<Item = Result<axum::body::Bytes, axum::Error>> {
        let resp = make_router(store.clone())
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_ipe/sse?path=%2F")
                    .header(header::ACCEPT, "text/event-stream")
                    .header(
                        header::COOKIE,
                        format!(
                            "{}={sid}",
                            cookie_name_for(&crate::encoding::MountBase::root())
                        ),
                    )
                    .body(Body::empty())
                    .expect("build SSE GET"),
            )
            .await
            .expect("router responds");
        assert_eq!(resp.status(), StatusCode::OK);
        resp.into_body().into_data_stream()
    }

    /// Whether the store drops session `sid` within 10 s.
    ///
    /// A close flips the closer, which ends the stream, before the store
    /// delete runs, so the end of the stream does not order the delete.
    async fn session_dropped(store: &Arc<Store>, sid: &str) -> bool {
        for _ in 0..1000 {
            if store.get(sid).await.is_none() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// The SSE text read until `stop` holds of it, the stream ends, or 10 s
    /// pass, and whether the stream ended.
    async fn read_sse(
        stream: impl futures_util::Stream<Item = Result<axum::body::Bytes, axum::Error>>,
        stop: impl Fn(&str) -> bool,
    ) -> (String, bool) {
        use futures_util::StreamExt;
        let mut stream = std::pin::pin!(stream);
        let mut bytes = Vec::new();
        let mut ended = false;
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while bytes.len() < 256 * 1024 {
                match stream.next().await {
                    Some(Ok(chunk)) => {
                        bytes.extend_from_slice(&chunk);
                        if stop(utf8_prefix(&bytes)) {
                            break;
                        }
                    }
                    Some(Err(_)) => break,
                    None => {
                        ended = true;
                        break;
                    }
                }
            }
        })
        .await;
        (utf8_prefix(&bytes).to_owned(), ended)
    }

    fn init_port(_req: WebReq) -> (Model, IpeCmd<Msg>) {
        (
            Model {
                count: 0,
                last_username: String::new(),
            },
            crate::js_port::js_send::<i64, Msg>(7),
        )
    }

    /// The production router whose page `init` seeds a port frame.
    #[allow(clippy::expect_used)] // test helper: the test process sets no base path
    fn make_port_router(store: Arc<Store>) -> axum::Router {
        build_web_router::<
            Model,
            Msg,
            fn(WebReq) -> (Model, IpeCmd<Msg>),
            fn(Msg, Model) -> (Model, IpeCmd<Msg>),
            fn(Model) -> Html<Msg>,
            fn(Model) -> IpeSub<Msg>,
        >(
            WebState {
                init: Arc::new(init_port as fn(WebReq) -> (Model, IpeCmd<Msg>)),
                ..make_state(store)
            },
            false,
        )
        .map(crate::server::behind_listener)
        .expect("the unset test base parses")
    }

    /// A port frame the page's seed Cmd sends before any SSE is attached
    /// reaches the session's first SSE stream: the life's endpoints are open
    /// before the seed Cmd runs, and the frame waits in their buffer.
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a fixed request always builds
    fn a_seed_cmd_port_frame_reaches_the_first_sse() {
        let _g = crate::web::literal_table::overlay_test_lock();
        crate::system::locked_set_var("IPE_CSRF", "off");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        rt.block_on(async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, _body) = get(make_port_router(store.clone()), "/", None).await;
            assert!(!sid.is_empty(), "the page mints a session");
            let resp = make_port_router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/_ipe/sse?path=%2F")
                        .header(header::ACCEPT, "text/event-stream")
                        .header(
                            header::COOKIE,
                            format!(
                                "{}={sid}",
                                cookie_name_for(&crate::encoding::MountBase::root())
                            ),
                        )
                        .body(Body::empty())
                        .expect("build SSE GET"),
                )
                .await
                .expect("router responds");
            assert_eq!(resp.status(), StatusCode::OK);
            let (text, _ended) = read_sse(resp.into_body().into_data_stream(), |t| {
                t.contains("event: port")
            })
            .await;
            assert!(
                text.contains("event: port\ndata: 7\n"),
                "the seed Cmd's port frame reaches the first SSE, got {text:?}"
            );
        });
        crate::system::locked_remove_var("IPE_CSRF");
    }

    /// An SSE for a held session whose port life holds no endpoints is lost
    /// before it attaches: the session keeps no stream sender, so it stays
    /// evictable as an unconnected session.
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a fixed request always builds
    fn an_sse_without_port_endpoints_is_lost_before_it_attaches() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, _body) = get(make_router(store.clone()), "/", None).await;
            assert!(!sid.is_empty(), "the page mints a session");
            let ended = crate::js_port::lock_sessions().remove(&sid);
            assert!(ended.is_some(), "the publication opened the life's port");
            drop(ended);
            let resp = make_router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/_ipe/sse?path=%2F")
                        .header(header::ACCEPT, "text/event-stream")
                        .header(
                            header::COOKIE,
                            format!(
                                "{}={sid}",
                                cookie_name_for(&crate::encoding::MountBase::root())
                            ),
                        )
                        .body(Body::empty())
                        .expect("build SSE GET"),
                )
                .await
                .expect("router responds");
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            assert!(
                session_of(&store, &sid)
                    .await
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sse_tx
                    .is_none(),
                "a lost SSE leaves no stream sender on the session"
            );
        });
    }

    /// An SSE for a held session whose entry records no port life is lost
    /// before it attaches, even while a lease holds the sid's port: the
    /// attach binds only into the life its entry's publication opened.
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a fixed request always builds
    fn an_sse_for_an_entry_without_a_port_life_is_lost_before_it_attaches() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, _body) = get(make_router(store.clone()), "/", None).await;
            assert!(!sid.is_empty(), "the page mints a session");
            assert!(
                crate::js_port::lock_sessions().contains_key(&sid),
                "the publication opened the life's port"
            );
            let held = session_of(&store, &sid).await;
            let recorded = held
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .port_life
                .take();
            assert!(recorded.is_some(), "the publication recorded its life");
            let resp = make_router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/_ipe/sse?path=%2F")
                        .header(header::ACCEPT, "text/event-stream")
                        .header(
                            header::COOKIE,
                            format!(
                                "{}={sid}",
                                cookie_name_for(&crate::encoding::MountBase::root())
                            ),
                        )
                        .body(Body::empty())
                        .expect("build SSE GET"),
                )
                .await
                .expect("router responds");
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            assert!(
                held.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sse_tx
                    .is_none(),
                "a lost SSE leaves no stream sender on the session"
            );
        });
    }

    /// A commit that passes the session's byte ceiling closes the session: its
    /// stream yields the one `closed` frame tagged `over_ceiling`, then ends,
    /// and the session is gone.
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn an_over_ceiling_commit_ends_the_stream_with_a_closed_frame() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let stream = open_sse(&store, &sid).await;
            let budget = Arc::clone(
                session_of(&store, &sid)
                    .await
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .charge
                    .budget(),
            );
            // Room for the click's Msg and a little more, never for the
            // render the commit adds to the history.
            let msg = Msg::Increment
                .retained_bytes()
                .expect("a Msg has a measure")
                .get();
            let keep = msg.saturating_add(64);
            let filler = budget
                .try_charge(crate::retained::Bytes::new(
                    budget.room().get().saturating_sub(keep),
                ))
                .expect("the session's room is free");
            let click = click_body(&plus, Some(&first), None);
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &click).await;
            assert_eq!(status, StatusCode::OK, "the click itself fits");
            let (text, ended) = read_sse(stream, |_| false).await;
            assert!(ended, "the stream ends:\n{text}");
            assert!(
                text.ends_with("event: closed\ndata: over_ceiling\n\n"),
                "the last frame names the close:\n{text}"
            );
            assert_eq!(text.matches("event: closed").count(), 1, "{text}");
            assert!(session_dropped(&store, &sid).await, "the session is gone");
            drop(filler);
        });
    }

    /// A commit whose render history cannot mint another epoch closes the
    /// session: its stream yields the one `closed` frame tagged `ended`, then
    /// ends, and the session is gone.
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn an_exhausted_epoch_ends_the_stream_with_a_closed_frame() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let stream = open_sse(&store, &sid).await;
            session_of(&store, &sid)
                .await
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .rendered
                .exhaust();
            let click = click_body(&plus, Some(&first), None);
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &click).await;
            assert_eq!(status, StatusCode::OK, "the click itself resolves");
            let (text, ended) = read_sse(stream, |_| false).await;
            assert!(ended, "the stream ends:\n{text}");
            assert!(
                text.ends_with("event: closed\ndata: ended\n\n"),
                "the last frame names the close:\n{text}"
            );
            assert_eq!(text.matches("event: closed").count(), 1, "{text}");
            assert!(session_dropped(&store, &sid).await, "the session is gone");
        });
    }

    /// The control: the same commit under the ceiling keeps the session and
    /// its stream open, and no `closed` frame is sent.
    #[test]
    #[allow(clippy::expect_used)] // the page is a fixture
    fn a_commit_under_the_ceiling_keeps_the_stream_open() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let stream = open_sse(&store, &sid).await;
            let click = click_body(&plus, Some(&first), None);
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &click).await;
            assert_eq!(status, StatusCode::OK);
            let (text, ended) = read_sse(stream, |t| t.contains("event: patches")).await;
            assert!(!ended, "the stream stays open:\n{text}");
            assert!(
                text.contains("event: patches"),
                "the commit is pushed:\n{text}"
            );
            assert!(!text.contains("event: closed"), "{text}");
            assert!(store.get(&sid).await.is_some(), "the session stays");
        });
    }

    /// A driver commit and a route entry each mint a new epoch, which the page
    /// serves in its boot data block and `X-Ipe-Epoch`; an SSE resync carries
    /// the current epoch without minting one.
    #[test]
    #[allow(clippy::expect_used)] // the page and the SSE request are fixtures
    fn every_commit_advances_the_epoch_and_a_resync_does_not() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            assert_eq!(current_epoch(&store, &sid).await, first);

            let event = click_body(&plus, Some(&first), None);
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &event).await;
            assert_eq!(status, StatusCode::OK);
            await_model(&store, &sid, |m| m.count == 1).await;
            let driven = current_epoch(&store, &sid).await;
            assert_ne!(driven, first, "a driver commit must mint a new epoch");

            let (header_epoch, page) = get_with_epoch(make_router(store.clone()), "/", &sid).await;
            let entered = epoch_of(&page).expect("the page carries its render epoch");
            assert_ne!(entered, driven, "a route entry must mint a new epoch");
            assert_eq!(header_epoch.as_deref(), Some(entered.as_str()));
            assert_eq!(current_epoch(&store, &sid).await, entered);

            let resp = make_router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/_ipe/sse?path=%2F")
                        .header(header::ACCEPT, "text/event-stream")
                        .header(
                            header::COOKIE,
                            format!(
                                "{}={sid}",
                                cookie_name_for(&crate::encoding::MountBase::root())
                            ),
                        )
                        .body(Body::empty())
                        .expect("build SSE GET"),
                )
                .await
                .expect("router responds");
            assert_eq!(resp.status(), StatusCode::OK);
            use futures_util::StreamExt;
            let mut stream = resp.into_body().into_data_stream();
            let mut bytes = Vec::new();
            let want = format!("\"epoch\":\"{entered}\"");
            let read = tokio::time::timeout(Duration::from_secs(5), async {
                while bytes.len() < 256 * 1024 {
                    match stream.next().await {
                        Some(Ok(chunk)) => {
                            bytes.extend_from_slice(&chunk);
                            if utf8_prefix(&bytes).contains(&want) {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            })
            .await;
            assert!(read.is_ok(), "SSE read timed out before the resync frame");
            let acc = utf8_prefix(&bytes);
            assert!(
                acc.contains(&want),
                "the resync names the current epoch:\n{acc}"
            );
            assert_eq!(
                current_epoch(&store, &sid).await,
                entered,
                "a resync must not mint an epoch"
            );
        });
    }

    /// Every driver commit pushes a `patches` frame naming the epochs it moved
    /// between, an update that changes nothing included.
    #[test]
    #[allow(clippy::expect_used)] // the page, the SSE channel and the frames are fixtures
    fn a_patches_frame_names_its_epochs_even_with_no_patches() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, body) = get(make_router(store.clone()), "/", None).await;
            let form = hid_for_open_tag(&body, "form").expect("data-ipe-hid on <form>");
            let plus = hid_near_text(&body, "+").expect("data-ipe-hid near >+<");
            let first = epoch_of(&body).expect("the page carries its render epoch");
            let (sse_tx, mut sse_rx) = sse::channel().expect("the default SSE buffer resolves");
            session_of(&store, &sid)
                .await
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sse_tx = Some(sse_tx);

            // An empty sign-in leaves the model, and so the view, unchanged.
            let unchanged = format!(
                r#"{{"id":"{form}","event":"submit","args":[{{"username":"","password":""}}],"epoch":"{first}"}}"#
            );
            let (status, _, _) =
                post_event_full(make_router(store.clone()), &sid, &unchanged).await;
            assert_eq!(status, StatusCode::OK);
            let frame = tokio::time::timeout(Duration::from_secs(5), sse_rx.recv())
                .await
                .expect("the commit pushes a frame")
                .expect("the SSE channel is open");
            let data = frame
                .0
                .lines()
                .find_map(|l| l.strip_prefix("data: "))
                .expect("a frame carries a data line");
            let json: serde_json::Value = serde_json::from_str(data).expect("the frame is JSON");
            assert!(frame.0.starts_with("event: patches"), "{}", frame.0);
            assert_eq!(
                json.get("from").and_then(serde_json::Value::as_str),
                Some(first.as_str())
            );
            let second = current_epoch(&store, &sid).await;
            assert_ne!(second, first);
            assert_eq!(
                json.get("to").and_then(serde_json::Value::as_str),
                Some(second.as_str())
            );
            assert!(
                json.get("patches")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(Vec::is_empty),
                "an unchanged view still pushes its epoch-only frame: {json}"
            );

            let event = click_body(&plus, Some(&second), None);
            let (status, _, _) = post_event_full(make_router(store.clone()), &sid, &event).await;
            assert_eq!(status, StatusCode::OK);
            let frame = tokio::time::timeout(Duration::from_secs(5), sse_rx.recv())
                .await
                .expect("the commit pushes a frame")
                .expect("the SSE channel is open");
            let data = frame
                .0
                .lines()
                .find_map(|l| l.strip_prefix("data: "))
                .expect("a frame carries a data line");
            let json: serde_json::Value = serde_json::from_str(data).expect("the frame is JSON");
            assert_eq!(
                json.get("from").and_then(serde_json::Value::as_str),
                Some(second.as_str())
            );
            let third = current_epoch(&store, &sid).await;
            assert_eq!(
                json.get("to").and_then(serde_json::Value::as_str),
                Some(third.as_str())
            );
            assert!(
                json.get("patches")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|p| !p.is_empty()),
                "a changed view pushes its patches: {json}"
            );
        });
    }

    /// `init` runs counted by [`counted_init`]; only the mint-gate test reads it.
    static MINT_GATE_INITS: AtomicUsize = AtomicUsize::new(0);

    fn counted_init(req: WebReq) -> (Model, IpeCmd<Msg>) {
        MINT_GATE_INITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        init(req)
    }

    /// One cookieless `GET /` carrying `fetch_metadata`, bounded by a timeout.
    #[allow(clippy::expect_used)] // test helper: request build / router failure / a hung handler is a test environment issue
    async fn cookieless_get(
        router: axum::Router,
        fetch_metadata: [(&str, &str); 3],
    ) -> axum::response::Response {
        let mut b = Request::builder().method("GET").uri("/");
        for (name, value) in fetch_metadata {
            b = b.header(name, value);
        }
        tokio::time::timeout(
            Duration::from_secs(10),
            router.oneshot(b.body(Body::empty()).expect("build GET")),
        )
        .await
        .expect("the page handler answers in time")
        .expect("router responds")
    }

    fn vary_names(resp: &axum::response::Response) -> Vec<String> {
        resp.headers()
            .get_all(header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(',').map(|t| t.trim().to_ascii_lowercase()))
            .collect()
    }

    /// Prove the refusal through the production page handler: a cross-site
    /// subresource GET mints no session, runs no `init` and sets no cookie,
    /// while the same request as a top-level navigation mints one; both vary on
    /// the mint inputs.
    #[test]
    fn cross_site_subresource_get_mints_no_session() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let mut state = make_state(store.clone());
            state.init = Arc::new(counted_init as fn(WebReq) -> (Model, IpeCmd<Msg>));
            let sessions = state.session_count.clone();
            #[allow(clippy::expect_used)] // test fixture: the test process sets no base path
            let router = build_web_router::<
                Model,
                Msg,
                fn(WebReq) -> (Model, IpeCmd<Msg>),
                fn(Msg, Model) -> (Model, IpeCmd<Msg>),
                fn(Model) -> Html<Msg>,
                fn(Model) -> IpeSub<Msg>,
            >(state, false)
            .map(crate::server::behind_listener)
            .expect("the unset test base parses");
            let ord = std::sync::atomic::Ordering::SeqCst;
            let expected_vary = [
                "sec-fetch-site",
                "sec-fetch-mode",
                "sec-fetch-dest",
                "x-ipe-nav",
            ];

            let refused = cookieless_get(
                router.clone(),
                [
                    ("sec-fetch-site", "cross-site"),
                    ("sec-fetch-mode", "no-cors"),
                    ("sec-fetch-dest", "image"),
                ],
            )
            .await;
            assert_eq!(refused.status(), StatusCode::FORBIDDEN);
            assert!(refused.headers().get(header::SET_COOKIE).is_none());
            let names = vary_names(&refused);
            for name in expected_vary {
                assert!(
                    names.iter().any(|n| n == name),
                    "refusal Vary lacks {name}: {names:?}"
                );
            }
            assert_eq!(
                sessions.load(ord),
                0,
                "a refused mint reserves no session slot"
            );
            assert_eq!(MINT_GATE_INITS.load(ord), 0, "a refused mint runs no init");

            let admitted = cookieless_get(
                router,
                [
                    ("sec-fetch-site", "cross-site"),
                    ("sec-fetch-mode", "navigate"),
                    ("sec-fetch-dest", "document"),
                ],
            )
            .await;
            assert_eq!(admitted.status(), StatusCode::OK);
            let session_prefix =
                format!("{}=", cookie_name_for(&crate::encoding::MountBase::root()));
            assert!(
                admitted
                    .headers()
                    .get_all(header::SET_COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .any(|v| v.starts_with(&session_prefix)),
                "a top-level navigation mints a session cookie"
            );
            let names = vary_names(&admitted);
            for name in expected_vary {
                assert!(
                    names.iter().any(|n| n == name),
                    "page Vary lacks {name}: {names:?}"
                );
            }
            assert_eq!(
                MINT_GATE_INITS.load(ord),
                1,
                "the admitted mint runs init once"
            );
            assert_eq!(
                sessions.load(ord),
                1,
                "the admitted mint holds one session slot"
            );
        });
    }

    /// The production router over a state whose route matcher counts its runs:
    /// every page and SSE-reconcile request consults it first, so a zero count
    /// proves no handler logic ran.
    #[allow(clippy::expect_used)] // test helper: the test process sets no base path
    fn make_counting_router(store: Arc<Store>, runs: Arc<AtomicUsize>) -> axum::Router {
        let mut state = make_state(store);
        state.route_matched = Arc::new(move |p: &crate::web::route::DecodedPath| {
            runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            route_matched(p)
        });
        build_web_router::<
            Model,
            Msg,
            fn(WebReq) -> (Model, IpeCmd<Msg>),
            fn(Msg, Model) -> (Model, IpeCmd<Msg>),
            fn(Model) -> Html<Msg>,
            fn(Model) -> IpeSub<Msg>,
        >(state, false)
        .map(crate::server::behind_listener)
        .expect("the unset test base parses")
    }

    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn status_and_body(
        router: axum::Router,
        uri: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, String) {
        let mut b = Request::builder().method("GET").uri(uri);
        if let Some(c) = cookie {
            b = b.header(
                header::COOKIE,
                format!(
                    "{}={c}",
                    cookie_name_for(&crate::encoding::MountBase::root())
                ),
            );
        }
        let resp = router
            .oneshot(b.body(Body::empty()).expect("build GET"))
            .await
            .expect("router responds");
        let status = resp.status();
        if status != StatusCode::BAD_REQUEST {
            // A live SSE stream never ends; only a refusal body is read.
            return (status, String::new());
        }
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("read body");
        (
            status,
            String::from_utf8(bytes.to_vec()).expect("a UTF-8 body"),
        )
    }

    /// Prove the refusals: a malformed page path or query, and a malformed
    /// SSE query or `?path=` value, answer the fixed 400 before any handler
    /// logic runs.
    #[test]
    fn malformed_urls_are_refused_before_any_web_handler() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, _) = get(make_router(store.clone()), "/", None).await;
            assert!(!sid.is_empty(), "GET / must set an ipe_sid cookie");
            for uri in [
                "/%zz",
                "/%C0%AF",
                "/page%C3",
                "/?q=%zz",
                "/_ipe/sse?path=%zz",
                "/_ipe/sse?%C3=1",
                "/_ipe/sse?path=%2F%25zz",
                "/_ipe/sse?path=%2F%25C0%25AF",
            ] {
                let runs = Arc::new(AtomicUsize::new(0));
                let router = make_counting_router(store.clone(), runs.clone());
                let (status, body) = status_and_body(router, uri, Some(&sid)).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri:?}");
                assert_eq!(body, "Bad Request", "{uri:?} must not echo the request");
                assert_eq!(
                    runs.load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "{uri:?} must never reach handler logic"
                );
            }
        });
    }

    /// Prove the refusal: the Web router answers a repeated singleton header
    /// with the listener's fixed 400 before any handler logic runs, exactly as
    /// the Server router does; one copy reaches the page.
    #[test]
    #[allow(clippy::expect_used)] // test: request build / body read failure is a test environment issue
    fn a_repeated_singleton_header_never_reaches_a_web_handler() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            for (copies, refused) in [(2, true), (1, false)] {
                let runs = Arc::new(AtomicUsize::new(0));
                let router = make_counting_router(store.clone(), runs.clone());
                let mut b = Request::builder().method("GET").uri("/");
                for n in 0..copies {
                    b = b.header(header::AUTHORIZATION, format!("Bearer t{n}"));
                }
                let resp = router
                    .oneshot(b.body(Body::empty()).expect("build GET"))
                    .await
                    .expect("router responds");
                let ran = runs.load(std::sync::atomic::Ordering::SeqCst);
                if refused {
                    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
                    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                        .await
                        .expect("read body");
                    assert_eq!(bytes.as_ref(), b"Bad Request", "the refusal never echoes");
                    assert_eq!(
                        ran, 0,
                        "a repeated singleton must never reach handler logic"
                    );
                } else {
                    assert_ne!(resp.status(), StatusCode::BAD_REQUEST);
                    assert!(ran > 0, "one copy reaches the page");
                }
            }
        });
    }

    /// A route table naming a malformed literal pattern.
    fn malformed_routes() -> Vec<crate::web::route::Route<()>> {
        vec![
            crate::web::route::Route::new("/", |_| Some(())),
            crate::web::route::Route::new("/%zz", |_| Some(())),
        ]
    }

    /// GET `/` against a mount, returning the status and body text.
    #[allow(clippy::expect_used)] // test helper: request build / body read failure is a test environment issue
    async fn mounted_get(router: crate::server::ServedRouter) -> (StatusCode, String) {
        let resp = crate::server::behind_listener(router)
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/")
                    .body(Body::empty())
                    .expect("build GET"),
            )
            .await
            .expect("router responds");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let body = String::from_utf8(bytes.to_vec()).expect("the body is UTF-8");
        (status, body)
    }

    #[allow(clippy::expect_used)] // test helper: runtime build failure is a test environment issue
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime")
            .block_on(fut)
    }

    /// A standalone routed app whose table holds a malformed pattern refuses to
    /// start: the task resolves to an error naming the pattern, before any
    /// store is chosen or port bound.
    #[test]
    fn standalone_routed_app_refuses_malformed_route_table() {
        let result = block_on(
            web_app_routed::<String, Model, Msg, (), _, _, _, _, _, _, _>(
                init,
                update,
                view,
                subs,
                malformed_routes(),
                (),
                |_page: (), model: Model| (model, IpeCmd::None),
                crate::web::route::page_of(|_model: &Model| &()),
                |_page: &()| Err(crate::web::route::RenderRefusal::NoRoute),
                "memory".to_string(),
                String::new(),
                [0u8; 32],
                #[cfg(feature = "debugger")]
                crate::debugger::session_log::TraceOnly(
                    crate::debugger::session_log::Unreplayable::MsgNotEncodable,
                ),
            ),
        );
        assert!(
            matches!(
                &result,
                IpeResult::Err(message) if message.contains("route pattern \"/%zz\" is malformed")
            ),
            "a malformed route table must refuse to start, naming the pattern: {result:?}"
        );
    }

    /// A standalone app whose store config a policy gate refuses resolves to a
    /// typed `InvalidInput` startup error naming the store, never the
    /// `Unexpected` catch-all a stringified error lands in.
    #[cfg(feature = "db")]
    #[test]
    fn standalone_app_store_refusal_is_typed() {
        let plain = block_on(web_app::<crate::error::IpeError, Model, Msg, _, _, _, _>(
            init,
            update,
            view,
            subs,
            "postgres".to_string(),
            "mysql://db.example/app".to_string(),
            [0u8; 32],
            #[cfg(feature = "debugger")]
            crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            ),
        ));
        let routed = block_on(web_app_routed::<
            crate::error::IpeError,
            Model,
            Msg,
            (),
            _,
            _,
            _,
            _,
            _,
            _,
            _,
        >(
            init,
            update,
            view,
            subs,
            vec![crate::web::route::Route::new("/", |_| Some(()))],
            (),
            |_page: (), model: Model| (model, IpeCmd::None),
            crate::web::route::page_of(|_model: &Model| &()),
            |_page: &()| Err(crate::web::route::RenderRefusal::NoRoute),
            "postgres".to_string(),
            "mysql://db.example/app".to_string(),
            [0u8; 32],
            #[cfg(feature = "debugger")]
            crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            ),
        ));
        for (what, result) in [("web_app", plain), ("web_app_routed", routed)] {
            let IpeResult::Err(error) = result else {
                panic!("{what}: a refused store must not start");
            };
            assert_eq!(
                crate::error::ipe_error_kind(error.clone()),
                crate::error::IpeErrorKind::InvalidInput,
                "{what}: {error:?}"
            );
            let message = crate::error::ipe_error_message(error);
            assert!(
                message.starts_with("session store misconfigured: "),
                "{what}: {message}"
            );
        }
    }

    /// A store refusal's operator text is scrubbed of controls before it
    /// reaches the log.
    #[test]
    fn store_refusal_display_is_scrubbed() {
        let cause = StartupRefusal::SessionStore(store::StoreConfigError::UnknownBackend {
            kind: crate::system::RefusedText::new("bad\n[ipe.live] forged\u{1b}[31m\u{202e}"),
        });
        let shown = crate::system::ScrubbedLine::of_refusal(&cause).to_string();
        assert!(
            !shown.chars().any(crate::system::is_log_hazard),
            "a raw control survived: {shown:?}"
        );
        assert_eq!(shown.lines().count(), 1, "{shown:?}");
    }

    /// A store refusal's cause is escaped once on the operator line: a `\` in
    /// it renders as `\\`, never `\\\\`; the startup error holds it raw.
    #[test]
    fn store_refusal_scrubs_the_cause_once() {
        let cause = StartupRefusal::SessionStore(store::StoreConfigError::UnknownBackend {
            kind: crate::system::RefusedText::new("host a\\b"),
        });
        assert_eq!(
            crate::error::ipe_error_message(cause.clone().into()),
            "session store misconfigured: IPE_WEB_STORE=\"host a\\b\" names no session \
             store; set IPE_WEB_STORE to one of memory, file, sqlite, postgres, redis"
        );
        assert_eq!(
            crate::system::ScrubbedLine::of_refusal(&cause).to_string(),
            "session store misconfigured: IPE_WEB_STORE=\"host a\\\\b\" names no session \
             store; set IPE_WEB_STORE to one of memory, file, sqlite, postgres, redis"
        );
    }

    /// A fail-closed mount logs its refusal scrubbed once: a `\` the refusal
    /// quotes shows as `\\` in the log line, never `\\\\`, and a control in it
    /// stays a visible escape.
    #[test]
    fn fail_closed_router_message_scrubbed_once() {
        let cause = StartupRefusal::SessionStore(store::StoreConfigError::UnknownBackend {
            kind: crate::system::RefusedText::new("host a\\b\n[ipe.live] forged"),
        });
        let line = crate::system::scrubbed_runtime_log_line(
            crate::system::LogStream::Stderr,
            None,
            "live",
            &fail_closed_log_message(&cause),
        );
        assert_eq!(
            line.trim_start(),
            "[ipe.live] mounted web app disabled: session store misconfigured: \
             IPE_WEB_STORE=\"host a\\\\b\\n[ipe.live] forged\" names no session store; \
             set IPE_WEB_STORE to one of memory, file, sqlite, postgres, redis"
        );
        assert!(!line.contains("a\\\\\\\\b"), "{line:?}");
        assert!(
            !line.chars().any(crate::system::is_log_hazard),
            "a raw control survived: {line:?}"
        );
    }

    /// Every [`StartupRefusal`] keeps the [`crate::system::ScrubbedDisplay`]
    /// promise: built from raw text holding `\` and a newline, each variant's
    /// fail-closed log line shows the `\` once escaped and no raw control. The
    /// match names every variant, so a new one must add its sample here.
    #[test]
    #[allow(clippy::panic)] // a ceiling or base that accepts the hostile value fails the test
    fn every_startup_refusal_logs_scrubbed_once() {
        const RAW: &str = "a\\b\n";
        let Err(base) = parse_mount_base("/a\\b\n") else {
            panic!("a base holding `\\` is refused");
        };
        let Err(ceiling) = crate::server::shutdown::SHUTDOWN_GRACE_CEILING.parse(Ok(RAW.into()))
        else {
            panic!("a non-decimal grace is refused");
        };
        let env = || crate::system::EnvValueRefusal::new("APP_MODE", "a mode", RAW.as_bytes());
        let samples = [
            StartupRefusal::RouteTable(route::RoutePatternRefusal {
                pattern: crate::system::RefusedText::new(RAW),
                refusal: crate::encoding::RouteSegmentRefusal::CatchAll,
            }),
            StartupRefusal::SessionStore(store::StoreConfigError::UnknownBackend {
                kind: crate::system::RefusedText::new(RAW),
            }),
            base,
            StartupRefusal::Ceiling(ceiling),
            StartupRefusal::FrameAncestors(crate::telemetry::FrameAncestorsRefusal::Blank),
            StartupRefusal::Bind(env()),
            StartupRefusal::Auth(crate::app_config::AuthStartupRefusal::Revocation(env())),
            #[cfg(feature = "db-operator")]
            StartupRefusal::Database(crate::db::OperatorUrlRefusal::EnvEmpty),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for cause in &samples {
            let (kind, quotes_raw) = match cause {
                StartupRefusal::RouteTable(_) => ("route", true),
                StartupRefusal::SessionStore(_) => ("store", true),
                StartupRefusal::MountBase { .. } => ("base", true),
                StartupRefusal::Ceiling(_) => ("ceiling", true),
                StartupRefusal::FrameAncestors(_) => ("frame", false),
                StartupRefusal::Bind(_) => ("bind", true),
                StartupRefusal::Auth(_) => ("auth", true),
                #[cfg(feature = "db-operator")]
                StartupRefusal::Database(_) => ("database", false),
            };
            seen.insert(kind);
            let line = crate::system::scrubbed_runtime_log_line(
                crate::system::LogStream::Stderr,
                None,
                "live",
                &fail_closed_log_message(cause),
            );
            assert!(
                !line.chars().any(crate::system::is_log_hazard),
                "{kind}: a raw control survived: {line:?}"
            );
            assert!(
                !line.contains("\\\\\\\\"),
                "{kind}: scrubbed twice: {line:?}"
            );
            if quotes_raw {
                assert!(line.contains("a\\\\b\\n"), "{kind}: {line:?}");
            }
        }
        let variants = 7 + usize::from(cfg!(feature = "db-operator"));
        assert_eq!(seen.len(), variants, "one sample per variant: {seen:?}");
    }

    /// Prove the refusal: a mounted app whose `DATABASE_URL` names another
    /// engine than its build logs both ways out, the manifest fix first.
    #[cfg(feature = "db-operator")]
    #[test]
    fn startup_refusal_names_the_manifest_fix() {
        let cause = StartupRefusal::Database(crate::db::OperatorUrlRefusal::Malformed {
            source: crate::db::OperatorUrlSource::Env,
            kind: crate::db::DbUrlRefusalKind::EngineMismatch {
                url: crate::db::DbEngine::Postgres,
                driver: crate::db::DbEngine::Sqlite,
            },
        });
        let line = crate::system::scrubbed_runtime_log_line(
            crate::system::LogStream::Stderr,
            None,
            "live",
            &fail_closed_log_message(&cause),
        );
        assert!(
            line.contains(
                "mounted web app disabled: db: DATABASE_URL selects PostgreSQL but this build's \
                 driver is SQLite; to use PostgreSQL, set `build = { database = Postgres }` in \
                 package.ipe and rebuild, or point DATABASE_URL at a SQLite database such as \
                 sqlite://app.db?mode=rwc"
            ),
            "{line:?}"
        );
    }

    /// A mounted routed app whose table holds a malformed pattern answers every
    /// path with the fixed 503 body; the pattern stays in the server log.
    #[test]
    fn mounted_routed_app_fails_closed_on_malformed_route_table() {
        let builder = web_embed_router_routed(
            init,
            update,
            view,
            subs,
            malformed_routes(),
            (),
            |_page: (), model: Model| (model, IpeCmd::None),
            crate::web::route::page_of(|_model: &Model| &()),
            |_page: &()| Err(crate::web::route::RenderRefusal::NoRoute),
            "memory".to_string(),
            String::new(),
            [0u8; 32],
            #[cfg(feature = "debugger")]
            crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            ),
        );
        let (status, body) = block_on(async move {
            mounted_get(builder(crate::encoding::MountBase::root()).await).await
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, FAIL_CLOSED_BODY);
        assert!(!body.contains("%zz"), "the 503 must not echo the refusal");
    }

    /// A `Web.embed` app nested in a listener's router: a malformed URL is
    /// refused with 400 before the mount is chosen, and a respelled mount
    /// prefix enters the mount exactly as its canonical spelling does.
    #[test]
    fn embedded_app_sees_only_canonical_urls() {
        let builder = web_embed_router(
            init,
            update,
            view,
            subs,
            "memory".to_string(),
            String::new(),
            [0u8; 32],
            #[cfg(feature = "debugger")]
            crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            ),
        );
        block_on(async move {
            let base = crate::encoding::MountBase::parse("/billing").expect("the prefix parses");
            let sub = builder(base.clone()).await;
            let app = crate::server::behind_listener(
                crate::server::ServedRouter::nothing().below_mounts(vec![(base, sub)]),
            );
            let status_of = |uri: &'static str| {
                let app = app.clone();
                async move {
                    app.oneshot(
                        Request::builder()
                            .method("GET")
                            .uri(uri)
                            .body(Body::empty())
                            .expect("build GET"),
                    )
                    .await
                    .expect("router responds")
                    .status()
                }
            };
            for uri in ["/billing/%zz", "/billing/%", "/%zz", "/billing?q=%zz"] {
                assert_eq!(status_of(uri).await, StatusCode::BAD_REQUEST, "{uri}");
            }
            let canonical = status_of("/billing").await;
            assert_eq!(canonical, StatusCode::OK, "the mount serves its prefix");
            assert_eq!(status_of("/%62illing").await, canonical);
            assert_eq!(status_of("/%62%69lling").await, canonical);
        });
    }

    /// Two `Web.embed` apps on one listener each serve below their own prefix
    /// and scope their session cookie to it, whichever was built first.
    #[test]
    fn two_embedded_apps_serve_their_own_base() {
        let build = || {
            web_embed_router(
                init,
                update,
                view,
                subs,
                "memory".to_string(),
                String::new(),
                [0u8; 32],
                #[cfg(feature = "debugger")]
                crate::debugger::session_log::TraceOnly(
                    crate::debugger::session_log::Unreplayable::MsgNotEncodable,
                ),
            )
        };
        let (first, second) = (build(), build());
        block_on(async move {
            let a = crate::encoding::MountBase::parse("/a").expect("the prefix parses");
            let b = crate::encoding::MountBase::parse("/b").expect("the prefix parses");
            let sub_b = second(b.clone()).await;
            let sub_a = first(a.clone()).await;
            let app = crate::server::behind_listener(
                crate::server::ServedRouter::nothing()
                    .below_mounts(vec![(a.clone(), sub_a), (b.clone(), sub_b)]),
            );
            for base in [a, b] {
                let resp = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri(base.prefix())
                            .body(Body::empty())
                            .expect("build GET"),
                    )
                    .await
                    .expect("router responds");
                assert_eq!(resp.status(), StatusCode::OK, "{}", base.prefix());
                let session = format!("{}=", cookie_name_for(&base).as_str());
                let scoped = format!("Path={}", base.prefix());
                assert!(
                    resp.headers()
                        .get_all(axum::http::header::SET_COOKIE)
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                        .any(|line| line.starts_with(&session) && line.contains(&scoped)),
                    "{} sets its own session cookie",
                    base.prefix()
                );
            }
        });
    }

    /// `Server.mountApp "/"` beside a `Server.get` route: the listener's own
    /// route assembly starts (the router panics on a nest at `/`, so the root
    /// mount must never be one), the handler answers its path and the app
    /// answers every other one, its page and its runtime routes alike.
    #[test]
    #[allow(clippy::expect_used)] // test: fixed requests build and bodies are UTF-8
    fn a_root_mounted_app_starts_beside_server_routes() {
        let app = crate::tea::WebApp(crate::tea::WebAppKind::Mountable {
            serve: Box::pin(async { crate::IpeResult::Ok(()) }),
            router: web_embed_router(
                init,
                update,
                view,
                subs,
                "memory".to_string(),
                String::new(),
                [0u8; 32],
                #[cfg(feature = "debugger")]
                crate::debugger::session_log::TraceOnly(
                    crate::debugger::session_log::Unreplayable::MsgNotEncodable,
                ),
            ),
        });
        let routes = vec![
            crate::server::server_get::<String, _>(
                "/api".to_owned(),
                |_req: crate::server::ServerRequest| {
                    Box::pin(async {
                        crate::IpeResult::Ok(crate::server::server_text("api".to_owned()))
                    }) as crate::IpeTask<String, crate::server::ServerResponse>
                },
            ),
            crate::server::server_mount_app("/".to_owned(), app),
        ];
        block_on(async move {
            let listener = crate::server::listen_router(routes)
                .await
                .expect("a root mount beside a route starts");
            for (uri, status, body) in [
                ("/api", StatusCode::OK, Some("api")),
                ("/", StatusCode::OK, None),
                ("/elsewhere", StatusCode::OK, None),
                ("/_ipe/healthz", StatusCode::OK, None),
            ] {
                let resp = listener
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri(uri)
                            .body(Body::empty())
                            .expect("build GET"),
                    )
                    .await
                    .expect("router responds");
                assert_eq!(resp.status(), status, "{uri}");
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .expect("read body");
                let text = String::from_utf8(bytes.to_vec()).expect("the body is UTF-8");
                if let Some(want) = body {
                    assert_eq!(text, want, "{uri}");
                } else {
                    assert_ne!(text, "api", "{uri} is served by the app");
                }
            }
        });
    }

    /// Prove the refusals: on a listener mounting an app at `/billing` beside
    /// a `Server.get` route, a `TRACE` inside the mount is answered `405`
    /// naming the app's methods for that path, a `TRACE` on the handler path
    /// names the handler's, and a path neither serves is answered `404`.
    #[test]
    #[allow(clippy::expect_used)] // test: fixed requests build
    fn trace_on_a_mounted_app_names_the_apps_methods() {
        let app = crate::tea::WebApp(crate::tea::WebAppKind::Mountable {
            serve: Box::pin(async { crate::IpeResult::Ok(()) }),
            router: web_embed_router(
                init,
                update,
                view,
                subs,
                "memory".to_string(),
                String::new(),
                [0u8; 32],
                #[cfg(feature = "debugger")]
                crate::debugger::session_log::TraceOnly(
                    crate::debugger::session_log::Unreplayable::MsgNotEncodable,
                ),
            ),
        });
        let routes = vec![
            crate::server::server_get::<String, _>(
                "/api".to_owned(),
                |_req: crate::server::ServerRequest| {
                    Box::pin(async {
                        crate::IpeResult::Ok(crate::server::server_text("api".to_owned()))
                    }) as crate::IpeTask<String, crate::server::ServerResponse>
                },
            ),
            crate::server::server_mount_app("/billing".to_owned(), app),
        ];
        block_on(async move {
            let listener = crate::server::listen_router(routes)
                .await
                .expect("a mount beside a route starts");
            for (uri, status, want) in [
                (
                    "/billing",
                    StatusCode::METHOD_NOT_ALLOWED,
                    Some("GET, HEAD"),
                ),
                (
                    "/billing/page",
                    StatusCode::METHOD_NOT_ALLOWED,
                    Some("GET, HEAD"),
                ),
                (
                    "/billing/_ipe/event",
                    StatusCode::METHOD_NOT_ALLOWED,
                    Some("POST"),
                ),
                ("/api", StatusCode::METHOD_NOT_ALLOWED, Some("GET, HEAD")),
                ("/elsewhere", StatusCode::NOT_FOUND, None),
                ("/", StatusCode::NOT_FOUND, None),
            ] {
                let resp = listener
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("TRACE")
                            .uri(uri)
                            .body(Body::empty())
                            .expect("build TRACE"),
                    )
                    .await
                    .expect("router responds");
                assert_eq!(resp.status(), status, "{uri}");
                let allow = resp
                    .headers()
                    .get(header::ALLOW)
                    .and_then(|v| v.to_str().ok());
                assert_eq!(allow, want, "{uri}");
            }
        });
    }

    /// Prove the refusal: a mounted app that failed closed still names every
    /// routable method in its `405`, never `TRACE` or `CONNECT`.
    #[cfg(not(feature = "redis_store"))]
    #[test]
    #[allow(clippy::expect_used)] // test: fixed requests build
    fn trace_on_a_failed_closed_mount_names_every_routable_method() {
        let app = crate::tea::WebApp(crate::tea::WebAppKind::Mountable {
            serve: Box::pin(async { crate::IpeResult::Ok(()) }),
            router: web_embed_router(
                init,
                update,
                view,
                subs,
                "redis".to_string(),
                String::new(),
                [0u8; 32],
                #[cfg(feature = "debugger")]
                crate::debugger::session_log::TraceOnly(
                    crate::debugger::session_log::Unreplayable::MsgNotEncodable,
                ),
            ),
        });
        let routes = vec![crate::server::server_mount_app("/down".to_owned(), app)];
        block_on(async move {
            let listener = crate::server::listen_router(routes)
                .await
                .expect("a failed-closed mount still starts");
            let resp = listener
                .oneshot(
                    Request::builder()
                        .method("TRACE")
                        .uri("/down/anything")
                        .body(Body::empty())
                        .expect("build TRACE"),
                )
                .await
                .expect("router responds");
            assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
            let allow = resp
                .headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok());
            assert_eq!(allow, Some("DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT"));
        });
    }

    /// A mounted app whose store config this build cannot honour answers every
    /// path with the fixed 503 body, never the store detail.
    #[cfg(not(feature = "redis_store"))]
    #[test]
    fn mounted_app_fails_closed_on_unhonourable_store() {
        let builder = web_embed_router(
            init,
            update,
            view,
            subs,
            "redis".to_string(),
            String::new(),
            [0u8; 32],
            #[cfg(feature = "debugger")]
            crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            ),
        );
        let (status, body) = block_on(async move {
            mounted_get(builder(crate::encoding::MountBase::root()).await).await
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, FAIL_CLOSED_BODY);
        assert!(
            !body.contains("redis"),
            "the 503 must not echo the store refusal"
        );
    }

    /// Every startup cause answers with the one fixed body: no route pattern, no
    /// store detail (a connection URL included), no base path reaches it.
    #[test]
    fn fail_closed_body_is_fixed_for_every_cause() {
        let causes = [
            StartupRefusal::RouteTable(
                crate::web::route::check_route_table(&malformed_routes())
                    .expect_err("the table is malformed"),
            ),
            StartupRefusal::SessionStore(store::StoreConfigError::UnknownBackend {
                kind: crate::system::RefusedText::new("postgres://user:hunter2@db.internal/app"),
            }),
            parse_mount_base("/%zz").expect_err("the base is malformed"),
            StartupRefusal::FrameAncestors(
                crate::telemetry::FrameAncestors::parse("https://a.example\r\n")
                    .expect_err("a CR/LF source list is refused"),
            ),
        ];
        for cause in causes {
            let detail = crate::system::refusal_text(&cause);
            let (status, body) = block_on(mounted_get(fail_closed_router(&cause)));
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{detail}");
            assert_eq!(body, FAIL_CLOSED_BODY, "{detail}");
            for leak in ["%zz", "hunter2", "postgres", "malformed"] {
                assert!(!body.contains(leak), "{leak} leaked from {detail}");
            }
        }
    }

    /// Happy path: a well-formed page GET and SSE reconnect reach the handler.
    #[test]
    fn well_formed_urls_reach_the_web_handlers() {
        with_csrf_off(|| async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let (sid, _) = get(make_router(store.clone()), "/", None).await;
            assert!(!sid.is_empty(), "GET / must set an ipe_sid cookie");
            for uri in ["/", "/?q=a+b", "/_ipe/sse?path=%2F"] {
                let runs = Arc::new(AtomicUsize::new(0));
                let router = make_counting_router(store.clone(), runs.clone());
                let (status, _) = status_and_body(router, uri, Some(&sid)).await;
                assert_eq!(status, StatusCode::OK, "{uri:?}");
                assert!(
                    runs.load(std::sync::atomic::Ordering::SeqCst) > 0,
                    "{uri:?} must reach the handler"
                );
            }
        });
    }

    // ── Request telemetry names the route that served a request ──────────
    //    The telemetry rings are process-global, so each test plants its own
    //    sentinels and finds its own record before it checks they are absent.

    /// The page a [`reset_routes`] path enters.
    #[derive(Clone, Debug, PartialEq)]
    enum ResetPage {
        W1(String),
        W5(String),
    }

    /// The route table the telemetry tests serve, one route per test so each
    /// finds its own record by its label.
    fn reset_routes() -> Vec<route::Route<ResetPage>> {
        vec![
            route::Route::new("/reset-w1/:token", |p| {
                p.first().cloned().map(ResetPage::W1)
            }),
            route::Route::new("/reset-w5/:token", |p| {
                p.first().cloned().map(ResetPage::W5)
            }),
        ]
    }

    /// The canonical path of a [`reset_routes`] page.
    fn reset_render(page: &ResetPage) -> Result<route::RoutePath, route::RenderRefusal> {
        match page {
            ResetPage::W1(token) => {
                route::render_route(&reset_routes(), 0, &[route::RenderArg::Text(token)])
            }
            ResetPage::W5(token) => {
                route::render_route(&reset_routes(), 1, &[route::RenderArg::Text(token)])
            }
        }
    }

    /// The production router over [`reset_routes`], CSRF as the process sets it.
    #[allow(clippy::expect_used)] // test helper: the test process sets no base path
    fn make_reset_router() -> axum::Router {
        let state = WebState {
            route_matched: routed_lookup(Arc::new(reset_routes()), Arc::new(reset_render)),
            ..make_state(Arc::new(Store::new(Duration::from_secs(60))))
        };
        build_web_router::<
            Model,
            Msg,
            fn(WebReq) -> (Model, IpeCmd<Msg>),
            fn(Msg, Model) -> (Model, IpeCmd<Msg>),
            fn(Model) -> Html<Msg>,
            fn(Model) -> IpeSub<Msg>,
        >(state, false)
        .map(crate::server::behind_listener)
        .expect("the unset test base parses")
    }

    /// The status of `request` through `router`.
    #[allow(clippy::expect_used)] // test helper — router failure is a test environment issue
    async fn status_of(router: axum::Router, request: Request<Body>) -> StatusCode {
        router
            .oneshot(request)
            .await
            .expect("router responds")
            .status()
    }

    /// A request of `method` to `uri` carrying `headers`.
    #[allow(clippy::expect_used)] // test helper: every request here is well-formed
    fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut b = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            b = b.header(*name, *value);
        }
        b.body(Body::empty()).expect("build request")
    }

    /// The wall clock in the telemetry rings' milliseconds.
    fn telemetry_now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    /// Whether the request log holds, at or after `since_ms`, the record
    /// `{name} -> {status} (…)` and the span `name`.
    fn recorded(since_ms: u64, name: &str, status: StatusCode) -> bool {
        let head = format!("{name} -> {} (", status.as_u16());
        let logged = crate::telemetry::recent_logs(usize::MAX)
            .iter()
            .any(|e| e.ts_ms >= since_ms && e.message.starts_with(&head));
        let span = format!("\"name\":\"{name}\"");
        logged && crate::telemetry::spans_json(usize::MAX).contains(&span)
    }

    /// Whether any request record, span or error names `sentinel`.
    fn telemetry_names(sentinel: &str) -> bool {
        crate::telemetry::recent_logs(usize::MAX)
            .iter()
            .chain(crate::telemetry::recent_errors(usize::MAX).iter())
            .any(|e| e.message.contains(sentinel))
            || crate::telemetry::spans_json(usize::MAX).contains(sentinel)
    }

    /// Prove the refusal: a routed page request is recorded under its route
    /// pattern; neither its path nor its query reaches a log, span or error.
    #[tokio::test]
    async fn web_request_records_route_never_target() {
        let since = telemetry_now_ms();
        let status = status_of(
            make_reset_router(),
            request("GET", "/reset-w1/SECRET_W1?token=SECRET_W2", &[]),
        )
        .await;
        assert!(
            recorded(since, "GET /reset-w1/:token", status),
            "no record of the routed GET"
        );
        for secret in ["SECRET_W1", "SECRET_W2"] {
            assert!(!telemetry_names(secret), "{secret} recorded");
        }
    }

    /// Prove the refusal: a path no route builds is recorded as
    /// `<unrouted>`, never by its path.
    #[tokio::test]
    async fn web_unrouted_records_fixed_token() {
        let since = telemetry_now_ms();
        let status = status_of(
            make_reset_router(),
            request("GET", "/no/such/SECRET_W3", &[]),
        )
        .await;
        assert!(
            recorded(since, "GET <unrouted>", status),
            "no record of the unrouted GET"
        );
        assert!(!telemetry_names("SECRET_W3"), "SECRET_W3 recorded");
    }

    /// Prove the refusal: a `/static` request, a hit and a miss, is recorded
    /// under the mount, never by the file it names.
    #[tokio::test]
    #[allow(clippy::expect_used)] // test: fixture writes
    async fn web_static_records_mount() {
        let dir = crate::scratch_core::test_temp_root()
            .join(format!("ipe-web-static-label-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp static dir");
        std::fs::write(dir.join("SECRET_W4.txt"), "hi").expect("static fixture file");
        let mount = web_static_mount(dir.clone()).expect("`/static` is a mount base");
        let app = crate::server::behind_listener(
            crate::server::RouteTable::new()
                .nest_served("/static", mount)
                .into_served(|router| {
                    router.layer(axum::middleware::from_fn_with_state(
                        Arc::new(MountContext::Root),
                        observability::track,
                    ))
                }),
        );
        let since = telemetry_now_ms();
        let hit = status_of(app.clone(), request("GET", "/static/SECRET_W4.txt", &[])).await;
        let miss = status_of(app, request("GET", "/static/SECRET_W4-gone.txt", &[])).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(hit, StatusCode::OK);
        assert_eq!(miss, StatusCode::NOT_FOUND);
        assert!(
            recorded(since, "GET /static/*", hit),
            "no record of the hit"
        );
        assert!(
            recorded(since, "GET /static/*", miss),
            "no record of the miss"
        );
        assert!(!telemetry_names("SECRET_W4"), "SECRET_W4 recorded");
    }

    /// Prove the refusal: a request refused before routing, a foreign worker
    /// fetch and a POST without its CSRF token, is recorded as `<unlabeled>`,
    /// never by its path.
    #[tokio::test]
    async fn web_refused_before_route_records_unlabeled() {
        let since = telemetry_now_ms();
        let worker = status_of(
            make_reset_router(),
            request("GET", "/x/SECRET_W5", &[("service-worker", "script")]),
        )
        .await;
        assert_eq!(worker, StatusCode::FORBIDDEN);
        assert!(
            recorded(since, "GET <unlabeled>", worker),
            "no record of the worker refusal"
        );
        // The CSRF decision is fixed once per process; nextest runs this test
        // in its own, where it holds its fail-closed default.
        assert!(
            csrf::csrf_enabled(),
            "the CSRF refusal half needs the fail-closed default"
        );
        let csrf = status_of(make_reset_router(), request("POST", "/x/SECRET_W5", &[])).await;
        assert_eq!(csrf, StatusCode::FORBIDDEN);
        assert!(
            recorded(since, "POST <unlabeled>", csrf),
            "no record of the CSRF refusal"
        );
        assert!(!telemetry_names("SECRET_W5"), "SECRET_W5 recorded");
    }

    /// Prove the refusal: a routed path redirected to its canonical form is
    /// recorded under the route it matched, never by the path it was asked
    /// under.
    #[tokio::test]
    async fn web_canonical_redirect_records_route() {
        let since = telemetry_now_ms();
        let status = status_of(
            make_reset_router(),
            request("GET", "/reset-w5/SECRET_W6/", &[]),
        )
        .await;
        assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
        assert!(
            recorded(since, "GET /reset-w5/:token", status),
            "no record of the redirect"
        );
        assert!(!telemetry_names("SECRET_W6"), "SECRET_W6 recorded");
    }
}

#[cfg(all(test, feature = "web"))]
mod page_mount_base_tests {
    use crate::encoding::MountBase;
    use axum::http::{HeaderMap, StatusCode, header};

    /// The first render of a fresh render history.
    fn first_page() -> super::PageRender {
        super::PageRender::current(&super::Rendered::first(
            super::SessionKeys::distinct(),
            super::Html::<()>::HText("x".to_owned()),
            super::PageUrl::Unrouted,
        ))
    }

    /// The page of the app served at `base`.
    #[cfg(not(feature = "debugger"))]
    fn page(base: &MountBase, headers: &HeaderMap) -> axum::response::Response {
        super::page_response("sid", base, &first_page(), "tok", headers)
    }

    /// The page of the app served at `base`.
    #[cfg(feature = "debugger")]
    fn page(base: &MountBase, headers: &HeaderMap) -> axum::response::Response {
        super::page_response_with_overlay("sid", base, &first_page(), "", "tok", headers)
    }

    /// The status, `Set-Cookie` lines and body of the page served at `base`.
    #[allow(clippy::expect_used)] // test helper: a runtime or body failure is an environment issue
    fn served(base: &MountBase) -> (StatusCode, Vec<String>, String) {
        let resp = page(base, &HeaderMap::new());
        let status = resp.status();
        let cookies = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let bytes = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime")
            .block_on(axum::body::to_bytes(resp.into_body(), usize::MAX))
            .expect("read body");
        (
            status,
            cookies,
            String::from_utf8(bytes.to_vec()).expect("utf-8 body"),
        )
    }

    /// A page is built only under a parsed base: a base outside the mount-base
    /// grammar has no [`MountBase`] to render under, and a grammar base renders
    /// the page.
    #[test]
    fn a_page_renders_only_under_a_parsed_base() {
        assert!(MountBase::parse("/a\"b").is_err());
        assert!(MountBase::parse("/a;b").is_err());
        let base = MountBase::parse("/app").expect("a grammar base");
        assert_eq!(served(&base).0, StatusCode::OK);
    }

    /// Two apps in one process each render their own `ipe-base` meta, client
    /// `src`, session cookie name and cookie `Path`, whichever was built first.
    #[test]
    fn two_mounts_render_their_own_base() {
        let a = MountBase::parse("/a").expect("a grammar base");
        let b = MountBase::parse("/b").expect("a grammar base");
        for (base, other) in [(&a, &b), (&b, &a), (&a, &b)] {
            let (status, cookies, body) = served(base);
            assert_eq!(status, StatusCode::OK);
            let prefix = base.prefix();
            assert!(body.contains(&format!("<meta name=\"ipe-base\" content=\"{prefix}\">")));
            assert!(body.contains(&format!("<script src=\"{prefix}/_ipe/client.")));
            assert!(!body.contains(&format!("content=\"{}\"", other.prefix())));
            let session = super::cookie_name_for(base);
            let session_line = cookies
                .iter()
                .find(|line| line.starts_with(&format!("{}=", session.as_str())));
            assert!(
                session_line.is_some_and(|line| line.contains(&format!("Path={prefix};"))
                    || line.ends_with(&format!("Path={prefix}"))),
                "{cookies:?}"
            );
            assert_ne!(super::cookie_name_for(other), session);
            assert!(
                cookies.iter().any(|line| line.starts_with(&format!(
                    "{}=",
                    super::csrf::csrf_cookie_name_for(base).as_str()
                ))),
                "{cookies:?}"
            );
        }
    }
}

#[cfg(all(test, feature = "web"))]
mod route_entry_cmd_tests {
    //! Every server path that commits a routed page from a URL runs that
    //! page's entry Cmd: the first GET (after `init`'s Cmd), a reload of a live
    //! session, a cold-restored session, and an SSE reconnect at a different
    //! path — once per entry, serialised with `update`, and bounded by the
    //! driver's enter queue and reply timeout.

    use super::*;
    use crate::web::req::WebReq;
    use crate::web::route::{RenderArg, RenderRefusal, Route, RoutePath, render_route};
    use crate::web::store::{MemoryStore, SessionStore};
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use serde::{Deserialize, Serialize};
    use std::time::Duration;
    use tower::ServiceExt; // oneshot

    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    enum Page {
        Home,
        Item(String),
    }

    /// The page plus every effect the session has seen, in arrival order.
    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    struct Model {
        page: Page,
        log: Vec<String>,
    }
    impl crate::retained::RetainedBytes for Model {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    impl crate::stringify::IpeStringify for Model {
        fn ipe_show(&self) -> String {
            format!("{self:?}")
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    enum Msg {
        Loaded(String),
    }
    impl crate::retained::RetainedBytes for Msg {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    impl crate::stringify::IpeStringify for Msg {
        fn ipe_show(&self) -> String {
            format!("{self:?}")
        }
    }

    /// A Cmd whose only effect is logging `label` into the model through `update`.
    fn load(label: String) -> IpeCmd<Msg> {
        crate::tea::perform_for_test(
            move || Box::pin(async move { Msg::Loaded(label) }),
            Msg::Loaded("refused".to_owned()),
        )
    }

    thread_local! {
        /// The session sid each fixture `init` call ran under, in call order.
        static INIT_SIDS: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Drain the sids `init` ran under on this thread since the last drain.
    fn take_init_sids() -> Vec<String> {
        INIT_SIDS.with(|sids| std::mem::take(&mut *sids.borrow_mut()))
    }

    /// Records the sid it runs under (where a js port binds its session), then inits.
    fn init(_req: WebReq) -> (Model, IpeCmd<Msg>) {
        INIT_SIDS.with(|sids| sids.borrow_mut().push(pubsub::current_session_sid()));
        (
            Model {
                page: Page::Home,
                log: Vec::new(),
            },
            load("init".to_owned()),
        )
    }

    fn update(msg: Msg, model: Model) -> (Model, IpeCmd<Msg>) {
        let Msg::Loaded(label) = msg;
        let mut log = model.log;
        log.push(label);
        (Model { log, ..model }, IpeCmd::None)
    }

    fn view(model: Model) -> Html<Msg> {
        Html::HText(match model.page {
            Page::Home => "page-home".to_owned(),
            Page::Item(id) => format!("page-item-{id}"),
        })
    }

    fn subs(_model: Model) -> IpeSub<Msg> {
        IpeSub::None
    }

    /// The app's entry fn: commit the page and load it.
    fn set_page(page: Page, model: Model) -> (Model, IpeCmd<Msg>) {
        let label = match &page {
            Page::Home => "enter:home".to_owned(),
            Page::Item(id) => format!("enter:item-{id}"),
        };
        (Model { page, ..model }, load(label))
    }

    fn routes() -> Vec<Route<Page>> {
        vec![
            Route::new("/", |_| Some(Page::Home)),
            Route::new("/items/:id", |p| p.first().cloned().map(Page::Item)),
        ]
    }

    /// The fixture's page renderer, as the emitter writes one per page type.
    fn render(page: &Page) -> Result<RoutePath, RenderRefusal> {
        match page {
            Page::Home => render_route(&routes(), 0, &[]),
            Page::Item(id) => render_route(&routes(), 1, &[RenderArg::Text(id)]),
        }
    }

    type Store = Arc<dyn store::SessionStore<Model, Msg>>;

    /// The fixture app's state, its four fns as plain fn pointers.
    type FixtureState = WebState<
        Model,
        Msg,
        fn(WebReq) -> (Model, IpeCmd<Msg>),
        fn(Msg, Model) -> (Model, IpeCmd<Msg>),
        fn(Model) -> Html<Msg>,
        fn(Model) -> IpeSub<Msg>,
    >;

    /// The root path, as the request boundary decodes `/`.
    #[allow(clippy::expect_used)] // test helper: `/` always decodes
    fn root_path() -> route::DecodedPath {
        route::DecodedPath::parse("/").expect("`/` decodes")
    }

    fn router(store: Store) -> axum::Router {
        router_counted(store, Arc::new(AtomicUsize::new(0)))
    }

    /// The fixture router over `store`, counting its session drivers in `session_count`.
    #[allow(clippy::expect_used)] // test helper: the fixture table and base are well-formed
    fn router_counted(store: Store, session_count: Arc<AtomicUsize>) -> axum::Router {
        build_web_router(fixture_state(store, session_count), false)
            .map(crate::server::behind_listener)
            .expect("the fixture route table and base are well-formed")
    }

    /// The fixture app's state over `store`, counting its session drivers in `session_count`.
    fn fixture_state(store: Store, session_count: Arc<AtomicUsize>) -> FixtureState {
        let RoutedResolvers {
            route_entry,
            route_matched,
            page_url,
            ..
        } = routed_resolvers(
            routes(),
            Page::Home,
            set_page,
            |model: &Model| &model.page,
            render,
            crate::web::MountContext::Root.base().encoded(),
        );
        WebState {
            store,
            init: Arc::new(init),
            update: Arc::new(update),
            view: Arc::new(view),
            subs: Arc::new(subs),
            route_entry,
            param_resolver: Arc::new(|_path| crate::dict::dict_empty()),
            route_matched,
            page_url,
            session_count,
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(crate::web::MountContext::Root),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            )),
        }
    }

    fn memory() -> Store {
        Arc::new(MemoryStore::<Model, Msg>::new(Duration::from_secs(60)))
    }

    /// The fixture router over `store`, charging sessions against `budget`.
    #[allow(clippy::expect_used)] // test helper: the fixture table and base are well-formed
    fn router_budgeted(
        store: Store,
        sessions: Arc<AtomicUsize>,
        budget: Arc<crate::web::budget::SessionBudget>,
    ) -> axum::Router {
        let mut state = fixture_state(store, sessions);
        state.budget = budget;
        build_web_router(state, false)
            .map(crate::server::behind_listener)
            .expect("the fixture route table and base are well-formed")
    }

    /// A mint one byte short of its fixed charge answers 503 before `init`:
    /// no cookie, no driver, no Cmd, and no byte left charged.
    #[test]
    fn over_budget_mint_runs_no_init_cmd() {
        run(false, || async {
            use crate::web::budget::{ENTRY_OVERHEAD, SessionBudget};
            let sessions = Arc::new(AtomicUsize::new(0));
            let short = crate::retained::Bytes::new(ENTRY_OVERHEAD.get().saturating_sub(1));
            let process = SessionBudget::process(short);
            let app = router_budgeted(memory(), sessions.clone(), process.clone());
            take_init_sids();
            let (status, _, sid, _) = get_via(app, "/", None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(sid.is_empty(), "a refused mint sets no cookie");
            assert!(take_init_sids().is_empty(), "a refused mint runs no init");
            assert_eq!(sessions.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(process.used(), crate::retained::Bytes::ZERO);
        });
    }

    /// A flood of cookieless GETs never holds more resident bytes than the
    /// budget, and every mint is served: each one past the budget evicts the
    /// oldest unconnected settled session first, so one session stays resident.
    #[test]
    fn budget_flood_stays_within_the_budget() {
        run(false, || async {
            use crate::web::budget::{ENTRY_OVERHEAD, SessionBudget};
            let sessions = Arc::new(AtomicUsize::new(0));
            let limit = crate::retained::Bytes::new(ENTRY_OVERHEAD.get().saturating_mul(2));
            let process = SessionBudget::process(limit);
            let store = memory();
            let mut minted = Vec::new();
            for _ in 0..6 {
                let app = router_budgeted(store.clone(), sessions.clone(), process.clone());
                let (status, _, sid, _) = get_via(app, "/", None).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "a mint past the budget evicts and is served"
                );
                assert!(
                    process.used().get() <= limit.get(),
                    "resident bytes stay in budget"
                );
                // A session whose `init` and entry Cmds are still on their way
                // is not evictable; let both land and the driver's turn end
                // before the next mint.
                assert!(
                    settled(&store, &sid, 2)
                        .await
                        .is_some_and(|m| m.log.len() == 2)
                );
                assert!(quiescent(&store, &sid).await, "the session settles");
                minted.push(sid);
            }
            assert_eq!(
                store.web_sessions().await.len(),
                1,
                "one session fits the budget"
            );
            let newest = minted.last().cloned().unwrap_or_default();
            assert!(
                store.get(&newest).await.is_some(),
                "the newest session stays"
            );
        });
    }

    #[cfg(feature = "db")]
    thread_local! {
        /// The gate the next [`held_init`] Cmd waits on before its Msg is built.
        static HELD_GATE: std::cell::RefCell<Option<Arc<tokio::sync::Semaphore>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// An `init` whose Cmd yields `held` only once [`HELD_GATE`] lets it through.
    #[cfg(feature = "db")]
    fn held_init(_req: WebReq) -> (Model, IpeCmd<Msg>) {
        let gate = HELD_GATE.with(|g| g.borrow().clone());
        let cmd = crate::tea::perform_for_test(
            move || {
                Box::pin(async move {
                    if let Some(gate) = gate {
                        let _released = gate.acquire().await;
                    }
                    Msg::Loaded("held".to_owned())
                })
            },
            Msg::Loaded("refused".to_owned()),
        );
        (
            Model {
                page: Page::Home,
                log: Vec::new(),
            },
            cmd,
        )
    }

    /// Byte pressure never evicts a SQLite-stored session whose Cmd is still
    /// running: the live handle stays, and the Cmd's Msg reaches its model
    /// once the Cmd finishes.
    #[cfg(feature = "db")]
    #[test]
    #[allow(clippy::expect_used)] // test: the temp store opens and the page stores its session
    fn eviction_keeps_a_session_with_a_cmd_in_flight() {
        run(false, || async {
            let path = crate::scratch_core::test_private_root()
                .join(format!("ipetest_inflight_evict_{}.db", std::process::id()));
            let p = path.to_str().expect("a UTF-8 temp path").to_owned();
            let _ = std::fs::remove_file(p.as_str());
            let store: Store = Arc::new(
                store::SqliteStore::<Model, Msg>::open_text(
                    p.as_str(),
                    Duration::from_secs(60),
                    [7u8; 32],
                )
                .await
                .expect("the temp SQLite store opens"),
            );
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            HELD_GATE.with(|g| *g.borrow_mut() = Some(Arc::clone(&gate)));
            let mut state = fixture_state(store.clone(), Arc::new(AtomicUsize::new(0)));
            state.init = Arc::new(held_init);
            let app = build_web_router(state, false)
                .map(crate::server::behind_listener)
                .expect("the fixture route table and base are well-formed");
            let (status, _, sid, _) = get_via(app, "/", None).await;
            assert_eq!(status, StatusCode::OK);
            let entered = settled(&store, &sid, 1)
                .await
                .expect("the page stored its session");
            assert_eq!(entered.log, vec!["enter:home".to_owned()]);
            let live = Arc::downgrade(&handle_of(&store, &sid).await.expect("the session is live"));

            let _ = store
                .evict_unconnected(crate::retained::Bytes::new(u64::MAX))
                .await;
            let kept = live.upgrade();
            assert!(
                kept.as_ref().is_some_and(|h| store.holds(&sid, h)),
                "a session with a Cmd in flight is never evicted"
            );
            drop(kept);

            gate.add_permits(1);
            let done = settled(&store, &sid, 2)
                .await
                .expect("the session is still live");
            assert_eq!(
                count(&done, "held"),
                1,
                "the Cmd's Msg reached the model: {done:?}"
            );
            HELD_GATE.with(|g| *g.borrow_mut() = None);
            drop(store);
            let _ = std::fs::remove_file(p.as_str());
        });
    }

    /// The count of `ipe_web_store_write_failures_total` for `op` and `outcome`.
    fn store_write_failures(op: &str, outcome: &str) -> u64 {
        let series =
            format!("ipe_web_store_write_failures_total{{op=\"{op}\",outcome=\"{outcome}\"}} ");
        crate::telemetry::write_prom()
            .lines()
            .find_map(|line| line.strip_prefix(series.as_str()))
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or(0)
    }

    /// A memory store that refuses to persist any session it is handed.
    struct RefusingStore(MemoryStore<Model, Msg>);

    #[async_trait::async_trait]
    impl SessionStore<Model, Msg> for RefusingStore {
        async fn get(&self, sid: &str) -> Option<SessionHandle<Model, Msg>> {
            self.0.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.0.admission()
        }
        async fn set(
            &self,
            _sid: &str,
            _handle: SessionHandle<Model, Msg>,
        ) -> crate::web::Installed {
            crate::web::Installed::Refused(crate::web::WriteFault::Encode(
                crate::web::CheckpointRefusal::Model,
            ))
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.0.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<SessionHandle<Model, Msg>> {
            self.0.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.0.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.0.holds(sid, handle)
        }
    }

    /// A page mint the store cannot persist answers 503 with no cookie.
    ///
    /// No session is published: no driver runs and the store holds nothing.
    #[test]
    fn mint_refuses_when_the_store_cannot_persist() {
        run(false, || async {
            let sessions = Arc::new(AtomicUsize::new(0));
            let store: Store = Arc::new(RefusingStore(MemoryStore::new(Duration::from_secs(60))));
            let before = store_write_failures("set", "refused");
            let app = router_counted(store.clone(), sessions.clone());
            let (status, retry_after, sid, body) = get_via(app, "/", None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(retry_after.as_deref(), Some("1"));
            assert_eq!(body, "session store unavailable");
            assert!(sid.is_empty(), "a refused mint sets no cookie");
            assert!(
                store.web_sessions().await.is_empty(),
                "nothing is published"
            );
            assert_eq!(
                sessions.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "no driver holds a session slot"
            );
            assert!(
                store_write_failures("set", "refused") > before,
                "the refusal is counted"
            );
        });
    }

    /// A driver turn whose checkpoint diverges keeps the session live.
    ///
    /// The diverged session is never evicted; once a checkpoint lands it is
    /// evictable again.
    #[cfg(feature = "db")]
    #[test]
    #[allow(clippy::expect_used)] // test: the temp store opens and the page stores its session
    fn driver_continues_on_a_diverged_checkpoint_and_the_session_is_not_evicted() {
        run(false, || async {
            let path = crate::scratch_core::test_private_root()
                .join(format!("ipetest_diverged_turn_{}.db", std::process::id()));
            let p = path.to_str().expect("a UTF-8 temp path").to_owned();
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{p}{suffix}"));
            }
            let bounded = tokio::time::timeout(Duration::from_secs(60), async {
                let sqlite = Arc::new(
                    store::SqliteStore::<Model, Msg>::open_text(
                        p.as_str(),
                        Duration::from_secs(60),
                        [7u8; 32],
                    )
                    .await
                    .expect("the temp SQLite store opens"),
                );
                let store: Store = sqlite.clone();
                let gate = Arc::new(tokio::sync::Semaphore::new(0));
                HELD_GATE.with(|g| *g.borrow_mut() = Some(Arc::clone(&gate)));
                let mut state = fixture_state(store.clone(), Arc::new(AtomicUsize::new(0)));
                state.init = Arc::new(held_init);
                let app = build_web_router(state, false)
                    .map(crate::server::behind_listener)
                    .expect("the fixture route table and base are well-formed");
                let (status, _, sid, _) = get_via(app.clone(), "/", None).await;
                assert_eq!(status, StatusCode::OK);
                assert!(
                    settled(&store, &sid, 1).await.is_some(),
                    "the entry Cmd landed"
                );

                let mut side = sqlite.checkout().await.expect("a side connection");
                sqlx::query("DROP TABLE ipe_sessions")
                    .execute(&mut *side)
                    .await
                    .expect("drop the session table");
                drop(side);
                let before = store_write_failures("set", "diverged");
                gate.add_permits(1);
                let done = settled(&store, &sid, 2)
                    .await
                    .expect("the session is still live");
                assert_eq!(count(&done, "held"), 1, "the turn ran: {done:?}");
                assert!(quiescent(&store, &sid).await, "the session settles");
                assert!(
                    store_write_failures("set", "diverged") > before,
                    "the diverged write is counted"
                );
                let live = handle_of(&store, &sid).await.expect("the session is live");
                let _ = store
                    .evict_unconnected(crate::retained::Bytes::new(u64::MAX))
                    .await;
                assert!(
                    store.holds(&sid, &live),
                    "a diverged session is never evicted to its stale row"
                );

                sqlx::query(
                    "CREATE TABLE ipe_sessions (sid TEXT PRIMARY KEY, blob TEXT NOT NULL, \
                     last_seen INTEGER NOT NULL, schema_tag TEXT NOT NULL)",
                )
                .execute(&mut *sqlite.checkout().await.expect("a side connection"))
                .await
                .expect("recreate the session table");
                let (status, _, _, _) = get_via(app, "/", Some(&sid)).await;
                assert_eq!(status, StatusCode::OK);
                assert!(
                    settled(&store, &sid, 3).await.is_some(),
                    "the reload's turn landed"
                );
                assert!(quiescent(&store, &sid).await, "the session settles");
                let _ = store
                    .evict_unconnected(crate::retained::Bytes::new(u64::MAX))
                    .await;
                assert!(
                    !store.holds(&sid, &live),
                    "a landed checkpoint makes the session evictable again"
                );
            })
            .await;
            HELD_GATE.with(|g| *g.borrow_mut() = None);
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{p}{suffix}"));
            }
            assert!(bounded.is_ok(), "the test finishes within the bound");
        });
    }

    /// A memory store whose deletes remove the live entry but report the row kept.
    struct PendingDelete(MemoryStore<Model, Msg>);

    #[async_trait::async_trait]
    impl SessionStore<Model, Msg> for PendingDelete {
        async fn get(&self, sid: &str) -> Option<SessionHandle<Model, Msg>> {
            self.0.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.0.admission()
        }
        async fn set(&self, sid: &str, handle: SessionHandle<Model, Msg>) -> crate::web::Installed {
            self.0.set(sid, handle).await
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            assert!(matches!(
                self.0.delete(sid).await,
                crate::web::Deleted::Removed
            ));
            crate::web::Deleted::Pending(crate::web::WriteFault::Encode(
                crate::web::CheckpointRefusal::Model,
            ))
        }
        async fn web_sessions(&self) -> Vec<SessionHandle<Model, Msg>> {
            self.0.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.0.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.0.holds(sid, handle)
        }
    }

    /// Closing a session whose delete stays pending counts it, and the live entry is gone.
    #[test]
    fn close_session_counts_a_pending_delete() {
        run(false, || async {
            let store: Store = Arc::new(PendingDelete(MemoryStore::new(Duration::from_secs(60))));
            let (status, _, sid, _) = get(&store, "/", None).await;
            assert_eq!(status, StatusCode::OK);
            let live = handle_of(&store, &sid).await;
            assert!(live.is_some(), "the page stored its session");
            let before = store_write_failures("delete", "pending");
            close_session(&store, &sid, live.as_ref(), CloseReason::Ended).await;
            assert!(
                store_write_failures("delete", "pending") > before,
                "the pending delete is counted"
            );
            assert!(
                handle_of(&store, &sid).await.is_none(),
                "the live entry is gone"
            );
        });
    }

    /// A memory store whose `set` of a model `pause` matches waits, once the
    /// handle is installed, for the test's release, so a test evicts between
    /// a write and the Cmds the writer starts after it.
    struct PausedAfterInstall {
        inner: MemoryStore<Model, Msg>,
        pause: fn(&Model) -> bool,
        entered: tokio::sync::Notify,
        release: tokio::sync::Semaphore,
    }

    impl PausedAfterInstall {
        fn new(pause: fn(&Model) -> bool) -> Self {
            Self {
                inner: MemoryStore::new(Duration::from_secs(60)),
                pause,
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Semaphore::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl SessionStore<Model, Msg> for PausedAfterInstall {
        async fn get(&self, sid: &str) -> Option<SessionHandle<Model, Msg>> {
            self.inner.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.inner.admission()
        }
        async fn set(&self, sid: &str, handle: SessionHandle<Model, Msg>) -> crate::web::Installed {
            let paused = (self.pause)(&handle.lock().unwrap_or_else(|e| e.into_inner()).model);
            let installed = self.inner.set(sid, handle).await;
            if paused {
                self.entered.notify_one();
                if let Ok(permit) = self.release.acquire().await {
                    permit.forget();
                }
            }
            installed
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.inner.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<SessionHandle<Model, Msg>> {
            self.inner.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.inner.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.inner.holds(sid, handle)
        }
    }

    /// Byte pressure while a new session's first write is in progress never
    /// evicts it before its `init` and entry Cmds have started: both Msgs
    /// reach the model.
    #[test]
    #[allow(clippy::expect_used)] // test: the spawned request answers
    fn eviction_never_takes_a_new_session_before_its_cmds_start() {
        run(false, || async {
            let paused = Arc::new(PausedAfterInstall::new(|m| m.log.is_empty()));
            let store: Store = paused.clone();
            let app = router(store.clone());
            let request =
                crate::threads::raw_for_tests::spawn(async move { get_via(app, "/", None).await });
            paused.entered.notified().await;
            let _ = store
                .evict_unconnected(crate::retained::Bytes::new(u64::MAX))
                .await;
            paused.release.add_permits(1);
            let (status, _, sid, _) = request.await.expect("the page answers");
            assert_eq!(status, StatusCode::OK);
            let m = settled(&store, &sid, 2).await;
            assert_eq!(
                m.map(|m| (count(&m, "init"), count(&m, "enter:home"))),
                Some((1, 1)),
                "the session stayed resident until its Cmds started"
            );
        });
    }

    /// The fixture `update`, whose second Msg starts one more Cmd.
    fn chaining_update(msg: Msg, model: Model) -> (Model, IpeCmd<Msg>) {
        let (next, _) = update(msg, model);
        let cmd = if next.log.len() == 2 {
            load("chained".to_owned())
        } else {
            IpeCmd::None
        };
        (next, cmd)
    }

    /// Byte pressure while the driver writes the model an `update` produced
    /// never evicts the session before that update's Cmd has started: the
    /// Cmd's Msg reaches the model.
    #[test]
    #[allow(clippy::expect_used)] // test: the fixture route table and base are well-formed
    fn eviction_never_takes_a_session_mid_update() {
        run(false, || async {
            let paused = Arc::new(PausedAfterInstall::new(|m| m.log.len() == 2));
            let store: Store = paused.clone();
            let mut state = fixture_state(store.clone(), Arc::new(AtomicUsize::new(0)));
            state.update = Arc::new(chaining_update);
            let app = build_web_router(state, false)
                .map(crate::server::behind_listener)
                .expect("the fixture route table and base are well-formed");
            let (status, _, sid, _) = get_via(app, "/", None).await;
            assert_eq!(status, StatusCode::OK);
            paused.entered.notified().await;
            let _ = store
                .evict_unconnected(crate::retained::Bytes::new(u64::MAX))
                .await;
            paused.release.add_permits(1);
            let m = settled(&store, &sid, 3).await;
            assert_eq!(
                m.map(|m| count(&m, "chained")),
                Some(1),
                "the session stayed resident until its update's Cmd started"
            );
        });
    }

    /// A session is charged for its rendered view and handler indexes, not
    /// only its model.
    #[test]
    #[allow(clippy::expect_used)] // test: the fixture page mints a session and its view measures
    fn a_session_is_charged_for_its_rendered_view() {
        run(false, || async {
            use crate::web::budget::ENTRY_OVERHEAD;
            let store = memory();
            let (status, _, sid, _) = get_via(router(store.clone()), "/", None).await;
            assert_eq!(status, StatusCode::OK);
            let handle = store.get(&sid).await.expect("the page stored its session");
            let e = handle.lock().unwrap_or_else(|e| e.into_inner());
            let view = e
                .rendered
                .resident_bytes()
                .expect("the fixture view measures");
            let floor = ENTRY_OVERHEAD
                .checked_add(view)
                .expect("the floor fits u64");
            assert!(
                e.charge.held().get() >= floor.get(),
                "held {:?} < overhead + rendered {:?}",
                e.charge.held(),
                floor
            );
        });
    }

    /// A memory store that, once armed, drops the next session it hands out,
    /// as an eviction landing between an SSE stream's lookup and its attach.
    struct EvictedAfterGet(MemoryStore<Model, Msg>, std::sync::atomic::AtomicBool);

    #[async_trait::async_trait]
    impl SessionStore<Model, Msg> for EvictedAfterGet {
        async fn get(&self, sid: &str) -> Option<SessionHandle<Model, Msg>> {
            let handle = self.0.get(sid).await;
            if self.1.swap(false, std::sync::atomic::Ordering::SeqCst) {
                assert!(matches!(
                    self.0.delete(sid).await,
                    crate::web::Deleted::Removed
                ));
            }
            handle
        }
        fn admission(&self) -> &store::SidAdmission {
            self.0.admission()
        }
        async fn set(&self, sid: &str, handle: SessionHandle<Model, Msg>) -> crate::web::Installed {
            self.0.set(sid, handle).await
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.0.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<SessionHandle<Model, Msg>> {
            self.0.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.0.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &SessionHandle<Model, Msg>) -> bool {
            self.0.holds(sid, handle)
        }
    }

    /// An SSE stream whose session was evicted after its lookup answers
    /// session-lost instead of attaching to a session no request reaches.
    #[test]
    #[allow(clippy::expect_used)] // test: a fixed request always builds and the router responds
    fn an_sse_attach_to_an_evicted_session_is_lost() {
        run(false, || async {
            let evicting = Arc::new(EvictedAfterGet(
                MemoryStore::new(Duration::from_secs(60)),
                std::sync::atomic::AtomicBool::new(false),
            ));
            let store: Store = evicting.clone();
            let (status, _, sid, _) = get_via(router(store.clone()), "/", None).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                store.get(&sid).await.is_some(),
                "the page stored its session"
            );
            evicting.1.store(true, std::sync::atomic::Ordering::SeqCst);
            let resp = router(store.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/_ipe/sse?path=%2F")
                        .header(header::ACCEPT, "text/event-stream")
                        .header(
                            header::COOKIE,
                            format!(
                                "{}={sid}",
                                cookie_name_for(&crate::encoding::MountBase::root())
                            ),
                        )
                        .body(Body::empty())
                        .expect("build SSE GET"),
                )
                .await
                .expect("router responds");
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "the attach answers session-lost"
            );
        });
    }

    /// A Web router reached without the listener's URL parse refuses every
    /// route with the fixed 500 and starts no session: the page, the SSE
    /// stream and the event endpoint alike, a well-formed URL and a malformed
    /// one alike.
    #[test]
    #[allow(clippy::expect_used)] // test: the fixture table builds and a fixed request always builds
    fn web_router_without_the_listener_parse_is_refused() {
        run(false, || async {
            let sessions = Arc::new(AtomicUsize::new(0));
            let bare = build_web_router(fixture_state(memory(), sessions.clone()), false)
                .expect("the fixture route table and base are well-formed")
                .into_router();
            for (method, uri) in [
                ("GET", "/"),
                ("GET", "/items/3"),
                ("GET", "/%zz"),
                ("GET", "/_ipe/sse?path=/"),
                ("POST", "/_ipe/event"),
            ] {
                let resp = bare
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .body(Body::empty())
                            .expect("build request"),
                    )
                    .await
                    .expect("router responds");
                assert_eq!(
                    resp.status(),
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "{method} {uri}"
                );
            }
            assert_eq!(sessions.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert!(take_init_sids().is_empty());
        });
    }

    /// A rebound name reaches no route of a real `serve_web`: the page GET
    /// and the event POST both answer 421, no session driver starts and
    /// `init` never runs; the same listener addressed by its IP literal
    /// serves the page.
    #[test]
    fn dev_posture_pin_web_refuses_a_rebound_host() {
        run(false, || async {
            let port = crate::server::free_loopback_port().unwrap();
            crate::system::locked_set_var("IPE_HTTP_BIND", "127.0.0.1");
            crate::system::locked_set_var("IPE_CONSOLE_EMBED", "off");
            crate::system::locked_remove_var(crate::LISTEN_PORT_RELOCATION_ENV);
            crate::system::locked_set_var(
                crate::env_registry::web::WEB_PORT.name(),
                &port.to_string(),
            );
            let sessions = Arc::new(AtomicUsize::new(0));
            let served = serve_web::<crate::IpeError, _, _, _, _, _, _>(fixture_state(
                memory(),
                sessions.clone(),
            ));
            let checks = async {
                let evil = format!("evil.example:{port}");
                let page = format!("GET / HTTP/1.1\r\nHost: {evil}\r\nConnection: close\r\n\r\n");
                let event = format!(
                    "POST /_ipe/event HTTP/1.1\r\nHost: {evil}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
                for request in [page, event] {
                    let resp = crate::server::raw_exchange(port, &request).await.unwrap();
                    assert_eq!(crate::server::raw_status(&resp), 421, "{request}: {resp}");
                    assert!(resp.contains("host_not_admitted"), "{resp}");
                    assert!(!resp.to_ascii_lowercase().contains("set-cookie"), "{resp}");
                }
                assert_eq!(sessions.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert!(take_init_sids().is_empty());
                let control = format!(
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                );
                let resp = crate::server::raw_exchange(port, &control).await.unwrap();
                assert_eq!(crate::server::raw_status(&resp), 200, "{resp}");
            };
            // The listener serves until shutdown; the checks finishing first is the pass.
            let checked = tokio::select! {
                _ = served => false,
                () = checks => true,
            };
            assert!(checked, "serve_web returned before the checks ran");
            crate::system::locked_remove_var(crate::env_registry::web::WEB_PORT.name());
            crate::system::locked_remove_var("IPE_CONSOLE_EMBED");
            crate::system::locked_remove_var("IPE_HTTP_BIND");
        });
    }

    /// A real `serve_web` admits a name `IPE_HTTP_ALLOWED_HOSTS` declares, and
    /// still refuses a name below it with 421.
    #[test]
    fn dev_posture_pin_declared_name_admits_on_web() {
        run(false, || async {
            let port = crate::server::free_loopback_port().unwrap();
            crate::system::locked_set_var("IPE_HTTP_BIND", "127.0.0.1");
            crate::system::locked_set_var("IPE_CONSOLE_EMBED", "off");
            crate::system::locked_set_var("IPE_HTTP_ALLOWED_HOSTS", "review.example.com");
            crate::system::locked_remove_var(crate::LISTEN_PORT_RELOCATION_ENV);
            crate::system::locked_set_var(
                crate::env_registry::web::WEB_PORT.name(),
                &port.to_string(),
            );
            let sessions = Arc::new(AtomicUsize::new(0));
            let served = serve_web::<crate::error::IpeError, _, _, _, _, _, _>(fixture_state(
                memory(),
                sessions.clone(),
            ));
            let checks = async {
                let page = |host: &str| {
                    format!("GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n")
                };
                let resp = crate::server::raw_exchange(port, &page("review.example.com"))
                    .await
                    .unwrap();
                assert_eq!(crate::server::raw_status(&resp), 200, "{resp}");
                let resp = crate::server::raw_exchange(port, &page("x.review.example.com"))
                    .await
                    .unwrap();
                assert_eq!(crate::server::raw_status(&resp), 421, "{resp}");
                assert!(resp.contains("host_not_admitted"), "{resp}");
            };
            // The listener serves until shutdown; the checks finishing first is the pass.
            let checked = tokio::select! {
                _ = served => false,
                () = checks => true,
            };
            assert!(checked, "serve_web returned before the checks ran");
            crate::system::locked_remove_var(crate::env_registry::web::WEB_PORT.name());
            crate::system::locked_remove_var("IPE_HTTP_ALLOWED_HOSTS");
            crate::system::locked_remove_var("IPE_CONSOLE_EMBED");
            crate::system::locked_remove_var("IPE_HTTP_BIND");
        });
    }

    /// A real `serve_web` refuses a malformed URL with 400 before any route,
    /// and serves another spelling of an internal route as that route: the
    /// respelled event POST gets the event handler's answer, never the page
    /// route's.
    #[test]
    fn web_refuses_a_malformed_url_and_routes_its_canonical_spelling() {
        run(false, || async {
            let port = crate::server::free_loopback_port().unwrap();
            crate::system::locked_set_var("IPE_HTTP_BIND", "127.0.0.1");
            crate::system::locked_set_var("IPE_CONSOLE_EMBED", "off");
            crate::system::locked_remove_var(crate::LISTEN_PORT_RELOCATION_ENV);
            crate::system::locked_set_var(
                crate::env_registry::web::WEB_PORT.name(),
                &port.to_string(),
            );
            let sessions = Arc::new(AtomicUsize::new(0));
            let served = serve_web::<crate::IpeError, _, _, _, _, _, _>(fixture_state(
                memory(),
                sessions.clone(),
            ));
            let checks = async {
                let host = format!("127.0.0.1:{port}");
                for path in ["/%zz", "/%", "/_ipe/%zz", "/no/such/page/%C0%AF", "/?q=%zz"] {
                    let request =
                        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
                    let resp = crate::server::raw_exchange(port, &request).await.unwrap();
                    assert_eq!(crate::server::raw_status(&resp), 400, "{path}: {resp}");
                    assert!(!resp.contains("%zz"), "{path} must not echo the request");
                }
                assert_eq!(sessions.load(std::sync::atomic::Ordering::SeqCst), 0);
                let event = |path: &str| {
                    format!(
                        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                    )
                };
                let canonical = crate::server::raw_exchange(port, &event("/_ipe/event"))
                    .await
                    .unwrap();
                let respelled = crate::server::raw_exchange(port, &event("/_ipe/%65vent"))
                    .await
                    .unwrap();
                let status = crate::server::raw_status(&canonical);
                assert_ne!(status, 405, "the event route answers its POST: {canonical}");
                assert_eq!(crate::server::raw_status(&respelled), status, "{respelled}");
                let body = |resp: &str| resp.split_once("\r\n\r\n").map(|(_, b)| b.to_owned());
                assert_eq!(body(&respelled), body(&canonical));
            };
            // The listener serves until shutdown; the checks finishing first is the pass.
            let checked = tokio::select! {
                _ = served => false,
                () = checks => true,
            };
            assert!(checked, "serve_web returned before the checks ran");
            crate::system::locked_remove_var(crate::env_registry::web::WEB_PORT.name());
            crate::system::locked_remove_var("IPE_CONSOLE_EMBED");
            crate::system::locked_remove_var("IPE_HTTP_BIND");
        });
    }

    /// Prove the refusals: a `TRACE` on a `Web` page or runtime route is
    /// answered `405` before any handler runs, its `Allow` naming the methods
    /// the path serves and never `TRACE` or `CONNECT`; no session starts.
    #[test]
    #[allow(clippy::expect_used)] // test: fixed requests build
    fn trace_on_a_web_page_names_its_methods_in_allow() {
        run(false, || async {
            let sessions = Arc::new(AtomicUsize::new(0));
            let app = router_counted(memory(), sessions.clone());
            for (uri, want) in [
                ("/", "GET, HEAD"),
                ("/somewhere/else", "GET, HEAD"),
                ("/_ipe/event", "POST"),
            ] {
                for method in ["TRACE", "CONNECT"] {
                    let resp = app
                        .clone()
                        .oneshot(
                            Request::builder()
                                .method(method)
                                .uri(uri)
                                .body(Body::empty())
                                .expect("build request"),
                        )
                        .await
                        .expect("router responds");
                    assert_eq!(
                        resp.status(),
                        StatusCode::METHOD_NOT_ALLOWED,
                        "{method} {uri}"
                    );
                    let allow = resp
                        .headers()
                        .get(header::ALLOW)
                        .and_then(|v| v.to_str().ok());
                    assert_eq!(allow, Some(want), "{method} {uri}");
                }
            }
            assert_eq!(sessions.load(Ordering::SeqCst), 0);
        });
    }

    /// Run `body` on a current-thread runtime (deterministic task order); `paused` starts tokio's clock paused.
    #[allow(clippy::expect_used)] // test helper — runtime build failure is a test environment issue
    fn run<F: std::future::Future<Output = ()>>(paused: bool, body: impl FnOnce() -> F) {
        // Serialise with the other in-process router tests: the session cookie
        // name and reset switch read the process-global env overlay.
        let _g = crate::web::literal_table::overlay_test_lock();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(paused)
            .build()
            .expect("current-thread runtime")
            .block_on(body());
    }

    /// GET `path` with an optional session cookie → (status, `Retry-After`, minted sid, body).
    ///
    /// The cookie name comes from `cookie_name_for`, so the helper follows the
    /// posture's name (`ipe_sid` or `__Host-ipe_sid`) instead of pinning one.
    async fn get(
        store: &Store,
        path: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, Option<String>, String, String) {
        get_via(router(store.clone()), path, cookie).await
    }

    /// GET `path` through `app`, answering as [`get`] does.
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn get_via(
        app: axum::Router,
        path: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, Option<String>, String, String) {
        let name = super::cookie_name_for(&crate::encoding::MountBase::root());
        let prefix = format!("{name}=");
        let mut b = Request::builder().method("GET").uri(path);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, format!("{name}={c}"));
        }
        let resp = app
            .oneshot(b.body(Body::empty()).expect("build GET"))
            .await
            .expect("router responds");
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let sid = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|c| c.strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.split(';').next())
            .unwrap_or("")
            .trim()
            .to_owned();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let body = String::from_utf8(bytes.to_vec()).expect("a UTF-8 page body");
        (status, retry_after, sid, body)
    }

    async fn handle_of(store: &Store, sid: &str) -> Option<SessionHandle<Model, Msg>> {
        store.get(sid).await
    }

    async fn model_of(store: &Store, sid: &str) -> Option<Model> {
        handle_of(store, sid)
            .await
            .map(|h| h.lock().unwrap_or_else(|e| e.into_inner()).model.clone())
    }

    /// Wait (bounded) until the session's log has `len` entries, then return the model.
    async fn settled(store: &Store, sid: &str, len: usize) -> Option<Model> {
        for _ in 0..200 {
            if let Some(m) = model_of(store, sid).await
                && m.log.len() >= len
            {
                return Some(m);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        model_of(store, sid).await
    }

    /// Wait (bounded) until the session has nothing on its way to `update`.
    async fn quiescent(store: &Store, sid: &str) -> bool {
        for _ in 0..200 {
            if handle_of(store, sid)
                .await
                .is_some_and(|h| h.lock().unwrap_or_else(|e| e.into_inner()).is_quiescent())
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    fn count(model: &Model, label: &str) -> usize {
        model.log.iter().filter(|l| l.as_str() == label).count()
    }

    /// A first GET runs `init`'s Cmd and then the entered page's Cmd, in that order.
    #[test]
    fn miss_runs_init_cmd_then_entry_cmd() {
        run(false, || async {
            let store = memory();
            let (status, _, sid, body) = get(&store, "/items/1", None).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                body.contains("page-item-1"),
                "the GET renders the entered page"
            );
            let m = settled(&store, &sid, 2).await;
            assert_eq!(
                m.map(|m| m.log),
                Some(vec!["init".to_owned(), "enter:item-1".to_owned()]),
                "init's Cmd runs, then the entry Cmd, each once"
            );
        });
    }

    /// A served page's frame verdicts read the authority its host admission
    /// judged, never one a rejoin or a missing admission could widen.
    mod frame_page_authority {
        use super::*;
        use crate::html::Attribute;
        use crate::inbound_authority::{DeclaredNames, HostAdmission, HostAdmissionLayer};

        /// The listed origins: `app.example` is the page's own when the page is
        /// served on it.
        const LISTED: [&str; 2] = ["https://app.example", "https://frames.example"];

        /// The opaque sandbox of the written `allow-same-origin allow-scripts`.
        const OPAQUE: &str = "sandbox=\"allow-scripts\"";

        /// The trusted sandbox of the written `allow-same-origin allow-scripts`.
        const TRUSTED: &str = "sandbox=\"allow-same-origin allow-scripts\"";

        /// One framed document per listed origin, each asking for the same origin.
        fn framed(_model: Model) -> Html<Msg> {
            let frame = |src: &str| {
                Html::HElement(
                    "iframe".to_owned(),
                    vec![
                        Attribute::Attr("src".to_owned(), src.to_owned()),
                        Attribute::Attr(
                            "sandbox".to_owned(),
                            "allow-same-origin allow-scripts".to_owned(),
                        ),
                    ],
                    vec![],
                )
            };
            Html::HElement(
                "div".to_owned(),
                vec![],
                LISTED.iter().map(|src| frame(src)).collect(),
            )
        }

        /// The sandbox the page `body` paints on the frame of `origin`.
        fn sandbox_of<'b>(body: &'b str, origin: &str) -> Option<&'b str> {
            let at = body.find(&format!("src=\"{origin}\""))?;
            let open = body.get(..at)?.rfind("<iframe")?;
            let tag = body.get(open..)?;
            let tag = tag.get(..tag.find('>')?)?;
            let start = tag.find("sandbox=\"")?;
            let rest = tag.get(start..)?;
            let end = rest.get(9..)?.find('"')?;
            rest.get(..end + 10)
        }

        /// The fixture router painting [`framed`], behind a host admission
        /// declaring `declared` when given.
        #[allow(clippy::expect_used)] // test helper: the fixture table and base are well-formed
        fn framed_router(store: Store, declared: Option<&str>) -> axum::Router {
            crate::frames::register(&LISTED, &["camera"]);
            let mut state = fixture_state(store, Arc::new(AtomicUsize::new(0)));
            state.view = Arc::new(framed);
            let app = build_web_router(state, false)
                .map(crate::server::behind_listener)
                .expect("the fixture route table and base are well-formed");
            match declared {
                Some(declared) => app.layer(HostAdmissionLayer::new(
                    HostAdmission::new(DeclaredNames::parse(declared).expect("declared names")),
                    "test",
                )),
                None => app,
            }
        }

        /// GET `/` through `app` with `Host: host` and an optional session
        /// cookie → (status, minted sid, body).
        #[allow(clippy::expect_used)] // test helper: request build / router failure is a test environment issue
        async fn get_on(
            app: axum::Router,
            host: &str,
            cookie: Option<&str>,
        ) -> (StatusCode, String, String) {
            let name = super::super::cookie_name_for(&crate::encoding::MountBase::root());
            let prefix = format!("{name}=");
            let mut b = Request::builder()
                .method("GET")
                .uri("/")
                .header(header::HOST, host);
            if let Some(c) = cookie {
                b = b.header(header::COOKIE, format!("{name}={c}"));
            }
            let resp = app
                .oneshot(b.body(Body::empty()).expect("build GET"))
                .await
                .expect("router responds");
            let status = resp.status();
            let sid = resp
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find_map(|c| c.strip_prefix(prefix.as_str()))
                .and_then(|rest| rest.split(';').next())
                .unwrap_or("")
                .trim()
                .to_owned();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            (
                status,
                sid,
                String::from_utf8(bytes.to_vec()).expect("a UTF-8 page"),
            )
        }

        /// R10a: a page served on `app.example` withdraws its own origin and
        /// keeps every other listed one.
        #[test]
        fn a_served_page_withdraws_its_own_origin() {
            run(false, || async {
                let app = framed_router(memory(), Some("app.example"));
                let (status, _, body) = get_on(app, "app.example", None).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(sandbox_of(&body, LISTED[0]), Some(OPAQUE), "{body}");
                assert_eq!(sandbox_of(&body, LISTED[1]), Some(TRUSTED), "{body}");
            });
        }

        /// R10c: a page no host admission judged serves, and trusts no frame.
        #[test]
        fn an_unadmitted_page_trusts_no_frame() {
            run(false, || async {
                let app = framed_router(memory(), None);
                let (status, _, body) = get_on(app, "other.example", None).await;
                assert_eq!(status, StatusCode::OK);
                for origin in LISTED {
                    assert_eq!(sandbox_of(&body, origin), Some(OPAQUE), "{origin}: {body}");
                }
            });
        }

        /// R10d: a live rejoin under another admitted authority narrows the
        /// session to `Unknown`, and a later rejoin under the minting one never
        /// widens it back.
        #[test]
        fn a_live_rejoin_narrows_and_never_widens() {
            run(false, || async {
                let store = memory();
                let declared = Some("app.example, other.example");
                let (_, sid, body) = get_on(
                    framed_router(store.clone(), declared),
                    "other.example",
                    None,
                )
                .await;
                assert!(!sid.is_empty(), "the first GET mints a session");
                for origin in LISTED {
                    assert_eq!(sandbox_of(&body, origin), Some(TRUSTED), "{origin}: {body}");
                }
                assert!(settled(&store, &sid, 2).await.is_some());
                let (status, _, body) = get_on(
                    framed_router(store.clone(), declared),
                    "other.example",
                    Some(&sid),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(sandbox_of(&body, LISTED[1]), Some(TRUSTED), "{body}");
                for host in ["app.example", "other.example"] {
                    let (status, _, body) =
                        get_on(framed_router(store.clone(), declared), host, Some(&sid)).await;
                    assert_eq!(status, StatusCode::OK);
                    for origin in LISTED {
                        assert_eq!(
                            sandbox_of(&body, origin),
                            Some(OPAQUE),
                            "{host} {origin}: {body}"
                        );
                    }
                }
            });
        }
    }

    /// A GET on a live session enters through its driver and runs the entry Cmd.
    #[test]
    fn web_hit_runs_entry_cmd_through_the_driver() {
        run(false, || async {
            let store = memory();
            let (_, _, sid, _) = get(&store, "/", None).await;
            assert!(settled(&store, &sid, 2).await.is_some());

            let (status, _, _, body) = get(&store, "/items/2", Some(&sid)).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                body.contains("page-item-2"),
                "the reply carries the driver's rendered entry: {body}"
            );
            let m = settled(&store, &sid, 3).await;
            assert_eq!(
                m.as_ref().map(|m| m.page.clone()),
                Some(Page::Item("2".to_owned())),
                "the driver committed the entered page"
            );
            assert_eq!(m.map(|m| count(&m, "enter:item-2")), Some(1));
        });
    }

    /// A store that answers one sid with a persisted (cold) model, as after a restart.
    struct ColdStore {
        live: MemoryStore<Model, Msg>,
        cold_sid: String,
    }

    #[async_trait::async_trait]
    impl SessionStore<Model, Msg> for ColdStore {
        async fn get(&self, sid: &str) -> Option<SessionHandle<Model, Msg>> {
            self.live.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.live.admission()
        }
        async fn get_reconstructing(
            &self,
            claim: store::SidClaim,
            _make_init: &(dyn Fn() -> (Model, IpeCmd<Msg>) + Sync),
        ) -> store::Rejoin<Model, Msg> {
            if !self.admission().admits(&claim) {
                return store::Rejoin::Miss;
            }
            if let Some(h) = self.live.get(claim.key().as_str()).await {
                return store::Rejoin::Live(h);
            }
            if claim.key().as_str() == self.cold_sid {
                store::Rejoin::Restored {
                    claim,
                    section: store::CredSection::Absent,
                    model: Model {
                        page: Page::Home,
                        log: vec!["persisted".to_owned()],
                    },
                }
            } else {
                store::Rejoin::Miss
            }
        }
        async fn set(&self, sid: &str, handle: SessionHandle<Model, Msg>) -> crate::web::Installed {
            self.live.set(sid, handle).await
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.live.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<SessionHandle<Model, Msg>> {
            self.live.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.live.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.live.holds(sid, handle)
        }
    }

    /// A GET restoring a cold session enters the path and runs its Cmd, without `init`.
    #[test]
    fn cold_hit_runs_entry_cmd_without_init() {
        run(false, || async {
            let cold_sid = new_sid();
            let store: Store = Arc::new(ColdStore {
                live: MemoryStore::new(Duration::from_secs(60)),
                cold_sid: cold_sid.clone(),
            });
            let (status, _, _, _) = get(&store, "/items/3", Some(&cold_sid)).await;
            assert_eq!(status, StatusCode::OK);
            let m = settled(&store, &cold_sid, 2).await;
            assert_eq!(
                m.map(|m| m.log),
                Some(vec!["persisted".to_owned(), "enter:item-3".to_owned()]),
                "a cold restore runs the entry Cmd and never init's"
            );
        });
    }

    /// The live binary's Model schema tag in the file-store fixtures.
    #[cfg(feature = "web")]
    const LIVE_TAG: [u8; 32] = [0x11; 32];
    /// A previous binary's tag: a row under it was written before a Model change.
    #[cfg(feature = "web")]
    const OLD_TAG: [u8; 32] = [0x22; 32];

    /// One checkpoint blob framed as the store writes it: `base64(tag ++ json)`.
    #[cfg(feature = "web")]
    fn checkpoint(tag: [u8; 32], json: &str) -> String {
        use base64::Engine as _;
        let mut framed = tag.to_vec();
        framed.extend_from_slice(json.as_bytes());
        base64::engine::general_purpose::STANDARD.encode(framed)
    }

    /// A file store under `LIVE_TAG` whose one persisted row maps `sid` to `blob`.
    ///
    /// The map lives in a private scratch directory the returned guard removes
    /// on drop, so no fixture writes through a name another local user can plant.
    #[cfg(feature = "web")]
    #[allow(clippy::expect_used)] // test helper — a temp-file write failure is a test environment issue
    fn file_store_with(
        name: &str,
        sid: &str,
        blob: String,
    ) -> (Store, crate::scratch_core::ScratchDir) {
        let dir = crate::scratch_core::ScratchDir::new(&format!("ipetest-rejoin-{name}"))
            .expect("a private scratch dir");
        let path = dir.path().join("sessions.json");
        let last_seen = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let mut map: std::collections::HashMap<String, (String, i64)> =
            std::collections::HashMap::new();
        map.insert(sid.to_owned(), (blob, last_seen));
        std::fs::write(
            &path,
            serde_json::to_string(&map).expect("encode the seed map"),
        )
        .expect("write the seed map");
        let store: Store = Arc::new(store::FileStore::<Model, Msg>::open_text(
            path.to_str().expect("a UTF-8 temp path"),
            Duration::from_secs(60),
            LIVE_TAG,
        ));
        (store, dir)
    }

    /// A session rebuilt across an additive Model change runs init's Cmd, then the entry Cmd, under its kept sid.
    #[cfg(feature = "web")]
    #[test]
    fn schema_rebuilt_session_runs_init_cmd_then_entry_cmd() {
        run(false, || async {
            let sid = new_sid();
            // The old Model had no `log`: an additive change, so the row is rebuilt.
            let (store, _dir) =
                file_store_with("rebuilt", &sid, checkpoint(OLD_TAG, r#"{"page":"Home"}"#));
            let (status, _, cookie_sid, _) = get(&store, "/", Some(&sid)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(cookie_sid, sid, "a rebuilt session keeps the cookie's sid");
            let m = settled(&store, &sid, 2).await;
            assert_eq!(
                m.map(|m| m.log),
                Some(vec!["init".to_owned(), "enter:home".to_owned()]),
                "a rebuilt session runs init's Cmd, then the entry Cmd, each once"
            );
        });
    }

    /// The `init` a rebuild evaluates runs under the session's sid, never the empty default.
    #[cfg(feature = "web")]
    #[test]
    fn rebuilt_init_cmd_binds_session_sid() {
        run(false, || async {
            let sid = new_sid();
            let (store, _dir) =
                file_store_with("bindsid", &sid, checkpoint(OLD_TAG, r#"{"page":"Home"}"#));
            take_init_sids();
            let (status, _, _, _) = get(&store, "/", Some(&sid)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                take_init_sids(),
                vec![sid],
                "init runs once, scoped to the rebuilt session's sid"
            );
        });
    }

    /// A same-tag checkpoint restores verbatim and never evaluates `init`.
    #[cfg(feature = "web")]
    #[test]
    fn exact_tag_restore_never_calls_init() {
        run(false, || async {
            let sid = new_sid();
            let (store, _dir) = file_store_with(
                "exact",
                &sid,
                checkpoint(LIVE_TAG, r#"{"page":"Home","log":["persisted"]}"#),
            );
            take_init_sids();
            let (status, _, cookie_sid, _) = get(&store, "/", Some(&sid)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(cookie_sid, sid, "a restored session keeps the cookie's sid");
            let m = settled(&store, &sid, 2).await;
            assert_eq!(
                m.map(|m| m.log),
                Some(vec!["persisted".to_owned(), "enter:home".to_owned()]),
                "a verbatim restore runs the entry Cmd and never init's"
            );
            assert!(
                take_init_sids().is_empty(),
                "a verbatim restore never evaluates init"
            );
        });
    }

    /// The Fetch Metadata of a sibling-subdomain `<img>`, which carries a `Lax` cookie.
    const SUBRESOURCE: [(&str, &str); 3] = [
        ("sec-fetch-site", "same-site"),
        ("sec-fetch-mode", "no-cors"),
        ("sec-fetch-dest", "image"),
    ];

    /// The same site's top-level navigation, the accepted control.
    const NAVIGATION: [(&str, &str); 3] = [
        ("sec-fetch-site", "same-site"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
    ];

    /// GET `path` with an optional session cookie and `metadata` → (status,
    /// whether any cookie was set, body).
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn get_judged(
        app: axum::Router,
        path: &str,
        cookie: Option<&str>,
        metadata: &[(&str, &str)],
    ) -> (StatusCode, bool, String) {
        let mut b = Request::builder().method("GET").uri(path);
        if let Some(c) = cookie {
            b = b.header(
                header::COOKIE,
                format!(
                    "{}={c}",
                    super::cookie_name_for(&crate::encoding::MountBase::root())
                ),
            );
        }
        for (name, value) in metadata {
            b = b.header(*name, *value);
        }
        let resp = tokio::time::timeout(
            Duration::from_secs(10),
            app.oneshot(b.body(Body::empty()).expect("build GET")),
        )
        .await
        .expect("the page handler answers in time")
        .expect("router responds");
        let status = resp.status();
        let set_cookie = resp.headers().get(header::SET_COOKIE).is_some();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let body = String::from_utf8(bytes.to_vec()).expect("a UTF-8 page body");
        (status, set_cookie, body)
    }

    /// Prove the refusal on the Live arm: a same-site subresource GET carrying
    /// a live session's cookie is refused before the driver enters its path —
    /// 403, no cookie, the entry Cmd never runs — while the same GET as a
    /// navigation enters it.
    #[test]
    fn subresource_never_enters_a_live_session() {
        run(false, || async {
            let store = memory();
            let (_, _, sid, _) = get(&store, "/", None).await;
            assert!(settled(&store, &sid, 2).await.is_some());

            let (status, set_cookie, body) =
                get_judged(router(store.clone()), "/items/9", Some(&sid), &SUBRESOURCE).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(!set_cookie, "a refused rejoin sets no cookie");
            assert!(!body.contains("page-item-9"), "{body}");
            let m = model_of(&store, &sid).await;
            assert_eq!(m.as_ref().map(|m| m.page.clone()), Some(Page::Home));
            assert_eq!(m.map(|m| count(&m, "enter:item-9")), Some(0));

            let (status, _, body) =
                get_judged(router(store.clone()), "/items/9", Some(&sid), &NAVIGATION).await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains("page-item-9"), "{body}");
            let m = settled(&store, &sid, 3).await;
            assert_eq!(m.map(|m| count(&m, "enter:item-9")), Some(1));
        });
    }

    /// Prove the refusal on the Restored arm: a subresource GET carrying a
    /// cold session's cookie publishes no driver and takes no session slot,
    /// while the navigation restores it.
    #[test]
    fn subresource_never_restores_a_cold_session() {
        run(false, || async {
            let cold_sid = new_sid();
            let store: Store = Arc::new(ColdStore {
                live: MemoryStore::new(Duration::from_secs(60)),
                cold_sid: cold_sid.clone(),
            });
            let sessions = Arc::new(AtomicUsize::new(0));
            let app = || router_counted(store.clone(), sessions.clone());

            let (status, set_cookie, _) =
                get_judged(app(), "/items/3", Some(&cold_sid), &SUBRESOURCE).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(!set_cookie, "a refused rejoin sets no cookie");
            assert!(handle_of(&store, &cold_sid).await.is_none());
            assert_eq!(sessions.load(Ordering::SeqCst), 0);

            let (status, _, _) = get_judged(app(), "/items/3", Some(&cold_sid), &NAVIGATION).await;
            assert_eq!(status, StatusCode::OK);
            let m = settled(&store, &cold_sid, 2).await;
            assert_eq!(
                m.map(|m| m.log),
                Some(vec!["persisted".to_owned(), "enter:item-3".to_owned()])
            );
        });
    }

    /// Prove the refusal on the Rebuilt arm: a subresource GET carrying the
    /// cookie of a row predating an additive Model change never runs the
    /// rebuild's lazy `init`, while the navigation rebuilds it under its sid.
    #[cfg(feature = "web")]
    #[test]
    fn subresource_never_rebuilds_a_session() {
        run(false, || async {
            let sid = new_sid();
            let (store, _dir) = file_store_with(
                "rebuild-refused",
                &sid,
                checkpoint(OLD_TAG, r#"{"page":"Home"}"#),
            );
            take_init_sids();

            let (status, set_cookie, _) =
                get_judged(router(store.clone()), "/", Some(&sid), &SUBRESOURCE).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(!set_cookie, "a refused rejoin sets no cookie");
            assert!(take_init_sids().is_empty(), "a refused rejoin runs no init");
            assert!(handle_of(&store, &sid).await.is_none());

            let (status, _, _) =
                get_judged(router(store.clone()), "/", Some(&sid), &NAVIGATION).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(take_init_sids(), vec![sid]);
        });
    }

    /// Prove the refusal of partial Fetch Metadata: it never rejoins a live
    /// session, while a request with none at all (not embeddable) does.
    #[test]
    fn malformed_metadata_never_rejoins() {
        run(false, || async {
            let store = memory();
            let (_, _, sid, _) = get(&store, "/", None).await;
            assert!(settled(&store, &sid, 2).await.is_some());

            let (status, set_cookie, _) = get_judged(
                router(store.clone()),
                "/items/4",
                Some(&sid),
                &[("sec-fetch-site", "same-origin")],
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(!set_cookie, "a refused rejoin sets no cookie");
            assert_eq!(
                model_of(&store, &sid)
                    .await
                    .map(|m| count(&m, "enter:item-4")),
                Some(0)
            );

            let (status, _, body) =
                get_judged(router(store.clone()), "/items/4", Some(&sid), &[]).await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains("page-item-4"), "{body}");
        });
    }

    /// The framing allowlist the embeddable child runs under.
    const EMBEDDER: &str = "https://embedder.example";
    /// Printed by the embeddable child once every assertion held.
    const EMBEDDABLE_CHILD_RAN: &str = "embeddable rejoin child ran";

    /// Prove the refusal of a metadata-less rejoin while the cookie is
    /// `SameSite=None`: the check runs in a child process holding
    /// `IPE_WEB_FRAME_ANCESTORS`, and must report that it ran.
    #[test]
    #[allow(clippy::expect_used)] // test harness: a test binary that cannot re-run itself is an environment issue
    fn embeddable_rejoin_needs_metadata() {
        let module = module_path!()
            .split_once("::")
            .map_or(module_path!(), |(_, rest)| rest);
        let filter = format!("{module}::embeddable_rejoin_child");
        let exe = std::env::current_exe().expect("the test binary");
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                filter.as_str(),
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(crate::telemetry::FRAME_ANCESTORS_ENV, EMBEDDER)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run the child test");
        let stdout = String::from_utf8(out.stdout).unwrap_or_default();
        assert!(out.status.success(), "the child failed: {stdout}");
        assert!(
            stdout.contains(EMBEDDABLE_CHILD_RAN),
            "the child test never ran: {stdout}"
        );
    }

    /// The child half of `embeddable_rejoin_needs_metadata`; a no-op unless it
    /// runs under the embedder allowlist.
    #[test]
    #[ignore = "run as a child process by embeddable_rejoin_needs_metadata"]
    fn embeddable_rejoin_child() {
        if crate::system::read_env_var(crate::telemetry::FRAME_ANCESTORS_ENV).as_deref()
            != Ok(EMBEDDER)
        {
            return;
        }
        run(false, || async {
            assert_eq!(
                mint_proof::Embedding::configured(),
                mint_proof::Embedding::Embeddable
            );
            let store = memory();
            let (_, _, sid, _) = get(&store, "/", None).await;
            assert!(settled(&store, &sid, 2).await.is_some());

            let (status, set_cookie, _) =
                get_judged(router(store.clone()), "/items/5", Some(&sid), &[]).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(!set_cookie, "a refused rejoin sets no cookie");
            assert_eq!(
                model_of(&store, &sid)
                    .await
                    .map(|m| count(&m, "enter:item-5")),
                Some(0)
            );

            let (status, _, body) =
                get_judged(router(store.clone()), "/items/5", Some(&sid), &NAVIGATION).await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains("page-item-5"), "{body}");
        });
        println!("{EMBEDDABLE_CHILD_RAN}");
    }

    /// An undecodable row is a miss: a fresh sid, `init` evaluated exactly once under it.
    #[cfg(feature = "web")]
    #[test]
    fn failed_rebuild_runs_init_once_under_new_sid() {
        run(false, || async {
            let sid = new_sid();
            let (store, _dir) = file_store_with("undecodable", &sid, "!! not base64 !!".to_owned());
            take_init_sids();
            let (status, _, minted, _) = get(&store, "/", Some(&sid)).await;
            assert_eq!(status, StatusCode::OK);
            assert_ne!(minted, sid, "a miss never adopts the client's sid");
            assert_eq!(
                take_init_sids(),
                vec![minted.clone()],
                "init runs exactly once, under the minted sid"
            );
            let m = settled(&store, &minted, 2).await;
            assert_eq!(
                m.map(|m| m.log),
                Some(vec!["init".to_owned(), "enter:home".to_owned()]),
                "the new session runs init's Cmd, then the entry Cmd"
            );
        });
    }

    /// A non-additive old row evaluates `init` for the rebuild attempt, drops that Cmd unrun, and re-inits once.
    #[cfg(feature = "web")]
    #[test]
    fn non_additive_rebuild_discards_its_init_cmd() {
        run(false, || async {
            let sid = new_sid();
            // `log` retyped (a number where the live Model holds a list): not additive.
            let (store, _dir) = file_store_with(
                "retyped",
                &sid,
                checkpoint(OLD_TAG, r#"{"page":"Home","log":5}"#),
            );
            take_init_sids();
            let (status, _, minted, _) = get(&store, "/", Some(&sid)).await;
            assert_eq!(status, StatusCode::OK);
            assert_ne!(
                minted, sid,
                "a failed rebuild never adopts the client's sid"
            );
            assert_eq!(
                take_init_sids(),
                vec![sid, minted.clone()],
                "the rebuild attempt evaluates init under the cookie's sid, the re-init under the minted one"
            );
            // Wait past the expected length: a leaked rebuild Cmd would land a second "init".
            let m = settled(&store, &minted, 3).await;
            assert_eq!(
                m.map(|m| m.log),
                Some(vec!["init".to_owned(), "enter:home".to_owned()]),
                "only the re-init's Cmd runs; the discarded rebuild's Cmd never does"
            );
        });
    }

    /// A store that yields between its claimed lookup and the caller's publish, as a networked store's I/O does.
    ///
    /// Without the yield every fixture lookup completes in one poll, so two
    /// concurrent GETs never interleave between lookup and `set` and a race
    /// test passes with or without the claim.
    #[cfg(feature = "web")]
    struct YieldingStore {
        inner: Store,
    }

    #[cfg(feature = "web")]
    #[async_trait::async_trait]
    impl SessionStore<Model, Msg> for YieldingStore {
        async fn get(&self, sid: &str) -> Option<SessionHandle<Model, Msg>> {
            self.inner.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.inner.admission()
        }
        async fn get_reconstructing(
            &self,
            claim: store::SidClaim,
            make_init: &(dyn Fn() -> (Model, IpeCmd<Msg>) + Sync),
        ) -> store::Rejoin<Model, Msg> {
            let rejoin = self.inner.get_reconstructing(claim, make_init).await;
            tokio::task::yield_now().await;
            rejoin
        }
        async fn set(&self, sid: &str, handle: SessionHandle<Model, Msg>) -> crate::web::Installed {
            self.inner.set(sid, handle).await
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.inner.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<SessionHandle<Model, Msg>> {
            self.inner.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.inner.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.inner.holds(sid, handle)
        }
    }

    /// Two concurrent GETs rejoining one schema-rebuilt sid evaluate `init` once; the second joins live.
    #[cfg(feature = "web")]
    #[test]
    fn two_concurrent_rebuilt_gets_run_init_once() {
        run(false, || async {
            let sid = new_sid();
            let (file, _dir) =
                file_store_with("racedinit", &sid, checkpoint(OLD_TAG, r#"{"page":"Home"}"#));
            let store: Store = Arc::new(YieldingStore { inner: file });
            take_init_sids();
            let ((first, ..), (second, ..)) =
                tokio::join!(get(&store, "/", Some(&sid)), get(&store, "/", Some(&sid)));
            assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
            assert_eq!(
                take_init_sids(),
                vec![sid.clone()],
                "one cold rejoin per sid: init runs once"
            );
            let m = settled(&store, &sid, 3).await;
            assert_eq!(
                m.map(|m| count(&m, "init")),
                Some(1),
                "init's Cmd lands once"
            );
        });
    }

    /// Two concurrent GETs restoring one sid verbatim spawn one session driver.
    #[cfg(feature = "web")]
    #[test]
    fn restored_concurrent_gets_spawn_one_driver() {
        run(false, || async {
            let sid = new_sid();
            let (file, _dir) = file_store_with(
                "raceddriver",
                &sid,
                checkpoint(LIVE_TAG, r#"{"page":"Home","log":["persisted"]}"#),
            );
            let store: Store = Arc::new(YieldingStore { inner: file });
            let drivers = Arc::new(AtomicUsize::new(0));
            let ((first, ..), (second, ..)) = tokio::join!(
                get_via(
                    router_counted(store.clone(), drivers.clone()),
                    "/",
                    Some(&sid)
                ),
                get_via(
                    router_counted(store.clone(), drivers.clone()),
                    "/",
                    Some(&sid)
                )
            );
            assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
            assert_eq!(
                drivers.load(Ordering::SeqCst),
                1,
                "the second rejoin joins the first's live session"
            );
        });
    }

    /// A cold store whose `set` waits for the test's release, so a test cancels a handler mid-commit.
    struct GatedStore {
        inner: ColdStore,
        entered: tokio::sync::Notify,
        release: tokio::sync::Semaphore,
    }

    #[async_trait::async_trait]
    impl SessionStore<Model, Msg> for GatedStore {
        async fn get(&self, sid: &str) -> Option<SessionHandle<Model, Msg>> {
            self.inner.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.inner.admission()
        }
        async fn get_reconstructing(
            &self,
            claim: store::SidClaim,
            make_init: &(dyn Fn() -> (Model, IpeCmd<Msg>) + Sync),
        ) -> store::Rejoin<Model, Msg> {
            self.inner.get_reconstructing(claim, make_init).await
        }
        async fn set(&self, sid: &str, handle: SessionHandle<Model, Msg>) -> crate::web::Installed {
            self.entered.notify_one();
            if let Ok(permit) = self.release.acquire().await {
                permit.forget();
            }
            self.inner.set(sid, handle).await
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.inner.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<SessionHandle<Model, Msg>> {
            self.inner.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.inner.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.inner.holds(sid, handle)
        }
    }

    /// A handler cancelled while its rejoin is being stored still commits the session, its Cmd and its claim release.
    #[test]
    fn cancelled_handler_mid_set_still_commits() {
        run(false, || async {
            let cold_sid = new_sid();
            let gated = Arc::new(GatedStore {
                inner: ColdStore {
                    live: MemoryStore::new(Duration::from_secs(60)),
                    cold_sid: cold_sid.clone(),
                },
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Semaphore::new(0),
            });
            let store: Store = gated.clone();
            let app = router(store.clone());
            let cookie = cold_sid.clone();
            let request = crate::threads::raw_for_tests::spawn(async move {
                get_via(app, "/", Some(cookie.as_str())).await
            });
            gated.entered.notified().await;
            request.abort();
            assert!(
                request.await.is_err(),
                "the handler is cancelled mid-commit"
            );
            gated.release.add_permits(1);
            let m = settled(&store, &cold_sid, 2).await;
            assert_eq!(
                m.map(|m| m.log),
                Some(vec!["persisted".to_owned(), "enter:home".to_owned()]),
                "the cancelled handler's session is stored and its entry Cmd runs"
            );
            gated.release.add_permits(1);
            let (status, ..) = get(&store, "/", Some(&cold_sid)).await;
            assert_eq!(status, StatusCode::OK, "the committed claim was released");
        });
    }

    /// A cold store whose first `set` panics, so a test drives a commit that unwinds mid-publish.
    struct PanicOnceStore {
        inner: ColdStore,
        armed: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl SessionStore<Model, Msg> for PanicOnceStore {
        async fn get(&self, sid: &str) -> Option<SessionHandle<Model, Msg>> {
            self.inner.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.inner.admission()
        }
        async fn get_reconstructing(
            &self,
            claim: store::SidClaim,
            make_init: &(dyn Fn() -> (Model, IpeCmd<Msg>) + Sync),
        ) -> store::Rejoin<Model, Msg> {
            self.inner.get_reconstructing(claim, make_init).await
        }
        async fn set(&self, sid: &str, handle: SessionHandle<Model, Msg>) -> crate::web::Installed {
            if self.armed.swap(false, Ordering::SeqCst) {
                panic!("the first commit unwinds mid-publish");
            }
            self.inner.set(sid, handle).await
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.inner.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<SessionHandle<Model, Msg>> {
            self.inner.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.inner.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.inner.holds(sid, handle)
        }
    }

    /// A commit that panics answers the panic 500 and releases its claim, so a retry restores the session.
    #[test]
    fn panicking_commit_is_500_and_releases_claim() {
        run(false, || async {
            let cold_sid = new_sid();
            let store: Store = Arc::new(PanicOnceStore {
                inner: ColdStore {
                    live: MemoryStore::new(Duration::from_secs(60)),
                    cold_sid: cold_sid.clone(),
                },
                armed: std::sync::atomic::AtomicBool::new(true),
            });
            let (status, _, _, body) = get(&store, "/", Some(&cold_sid)).await;
            assert_eq!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "a panicked commit is the panic 500"
            );
            assert!(
                !body.contains(&cold_sid),
                "the panic body never carries the sid: {body}"
            );
            let (status, _, cookie_sid, _) = get(&store, "/", Some(&cold_sid)).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "the unwound commit released its claim"
            );
            assert_eq!(cookie_sid, cold_sid, "the retry restores the cold session");
        });
    }

    /// A claim held past the wait, or a sid with too many waiters, is the busy 503; a full claim table is the capacity 503.
    #[test]
    fn claim_refusals_map_to_existing_503s() {
        run(true, || async {
            let store = memory();
            let sid = new_sid();
            let key = || store::SessionKey::parse(&sid).expect("a minted sid is a session key");
            let held = store
                .claim(key())
                .await
                .expect("an idle sid is claimed at once");

            let (status, retry_after, ..) = get(&store, "/", Some(&sid)).await;
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "a wait past CLAIM_WAIT"
            );
            assert_eq!(retry_after.as_deref(), Some("1"));

            let mut waiters: Vec<_> = (0..store::MAX_CLAIM_WAITERS.get())
                .map(|_| store.claim(key()))
                .collect();
            for waiter in &mut waiters {
                assert!(
                    futures_util::FutureExt::now_or_never(waiter).is_none(),
                    "a waiter up to the limit queues"
                );
            }
            let (status, retry_after, ..) = get(&store, "/", Some(&sid)).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "a crowded sid");
            assert_eq!(retry_after.as_deref(), Some("1"));
            drop(waiters);
            drop(held);

            let mut table = Vec::with_capacity(store::MAX_CLAIMS_IN_FLIGHT);
            for i in 0..store::MAX_CLAIMS_IN_FLIGHT {
                let k = store::SessionKey::parse(&format!("{i:032x}")).expect("a 32-hex sid");
                table.push(
                    store
                        .claim(k)
                        .await
                        .expect("a sid under the cap is claimed"),
                );
            }
            let (status, retry_after, ..) = get(&store, "/", Some(&sid)).await;
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "a full claim table"
            );
            assert_eq!(retry_after.as_deref(), Some("2"));
        });
    }

    /// A live session's GET never touches the claim table, so a full table cannot refuse it.
    #[test]
    fn live_session_bypasses_a_full_claim_table() {
        run(false, || async {
            let store = memory();
            let (status, _, sid, _) = get(&store, "/", None).await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                settled(&store, &sid, 2).await.is_some(),
                "the session is live"
            );
            let mut table = Vec::with_capacity(store::MAX_CLAIMS_IN_FLIGHT);
            for i in 0..store::MAX_CLAIMS_IN_FLIGHT {
                let k = store::SessionKey::parse(&format!("{i:032x}")).expect("a 32-hex sid");
                table.push(
                    store
                        .claim(k)
                        .await
                        .expect("a sid under the cap is claimed"),
                );
            }
            let cold = store::SessionKey::parse(&new_sid()).expect("a minted sid is a session key");
            assert_eq!(
                store.claim(cold).await.err(),
                Some(store::ClaimRefusal::Saturated),
                "the claim table is full"
            );
            let (status, retry_after, cookie_sid, _) = get(&store, "/", Some(&sid)).await;
            assert_eq!(status, StatusCode::OK, "a live session is never refused");
            assert_eq!(retry_after, None);
            assert_eq!(cookie_sid, sid, "the GET joins the live session");
        });
    }

    /// A cookie that is not a well-formed sid is never looked up: the GET mints a fresh session.
    #[test]
    fn malformed_cookie_mints_without_lookup() {
        run(false, || async {
            let malformed = "persisted-session".to_owned();
            let store: Store = Arc::new(ColdStore {
                live: MemoryStore::new(Duration::from_secs(60)),
                cold_sid: malformed.clone(),
            });
            take_init_sids();
            let (status, _, minted, _) = get(&store, "/", Some(&malformed)).await;
            assert_eq!(status, StatusCode::OK);
            assert_ne!(minted, malformed, "a malformed sid is never adopted");
            assert_eq!(take_init_sids(), vec![minted.clone()]);
            let m = settled(&store, &minted, 2).await;
            assert_eq!(
                m.map(|m| m.log),
                Some(vec!["init".to_owned(), "enter:home".to_owned()]),
                "the store's row under the malformed sid is never restored"
            );
        });
    }

    /// A live session whose driver does not drain its enter queue, so a test holds the queue's far end.
    async fn stalled_session(store: &Store) -> (String, Receiver<EnterRequest>) {
        let sid = new_sid();
        let model = Model {
            page: Page::Home,
            log: Vec::new(),
        };
        let last_view = view(model.clone());
        let (msg_tx, _msg_rx) = mpsc::channel::<Msg>(1);
        let (enter_tx, enter_rx) = mpsc::channel::<EnterRequest>(ENTER_QUEUE_CAP.get());
        let entry = Arc::new(Mutex::new(SessionEntry {
            model: model.clone(),
            rendered: Rendered::first(SessionKeys::distinct(), last_view, PageUrl::Unrouted),
            tabs: TabSeqs::default(),
            seq: 0,
            sse_tx: None,
            msg_tx,
            event_tx: tokio::sync::mpsc::channel(1).0,
            entered_path: Some(root_path()),
            enter_tx,
            #[cfg(feature = "debugger")]
            history: crate::debugger::RecordBuffer::measured(
                model,
                crate::debugger::DEFAULT_HISTORY_CAP,
            ),
            #[cfg(feature = "debugger")]
            debug_cursor: None,
            liveness: crate::web::SessionLiveness::default(),
            charge: crate::web::budget::Charge::detached(),
            cmds: Arc::new(crate::web::budget::SessionCmds::new()),
            port_life: None,
        }));
        assert!(matches!(
            store.set(&sid, entry).await,
            crate::web::Installed::Held
        ));
        (sid, enter_rx)
    }

    /// A full or closed enter queue answers 503 with `Retry-After: 1`, never an unbounded wait.
    #[test]
    fn full_or_closed_enter_queue_is_503() {
        run(false, || async {
            let store = memory();
            let (sid, enter_rx) = stalled_session(&store).await;
            let handle = handle_of(&store, &sid).await;
            assert!(handle.is_some(), "the seeded session is live");
            let Some(handle) = handle else {
                return;
            };
            let enter_tx = handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .enter_tx
                .clone();
            let held: Vec<_> = (0..ENTER_QUEUE_CAP.get())
                .filter_map(|_| queue_entry(&enter_tx, root_path(), EnterMode::Load))
                .collect();
            assert_eq!(held.len(), ENTER_QUEUE_CAP.get());

            let (status, retry, _, _) = get(&store, "/items/4", Some(&sid)).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "full queue");
            assert_eq!(retry.as_deref(), Some("1"));

            drop(enter_rx);
            let (status, retry, _, _) = get(&store, "/items/4", Some(&sid)).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "closed queue");
            assert_eq!(retry.as_deref(), Some("1"));
        });
    }

    /// A driver that never replies within the reply timeout yields 503, not a hung request.
    #[test]
    fn unanswered_entry_times_out_with_503() {
        run(true, || async {
            let store = memory();
            let (sid, _enter_rx) = stalled_session(&store).await;
            let (status, retry, _, _) = get(&store, "/items/5", Some(&sid)).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(retry.as_deref(), Some("1"));
        });
    }

    /// An `update` in flight and a GET re-entry are serialised by the driver, so neither commit is lost.
    #[test]
    fn update_and_reentry_keep_both_effects() {
        run(false, || async {
            let store = memory();
            let (_, _, sid, _) = get(&store, "/", None).await;
            assert!(settled(&store, &sid, 2).await.is_some());
            let handle = handle_of(&store, &sid).await;
            assert!(handle.is_some(), "the session is live");
            let Some(handle) = handle else {
                return;
            };
            let msg_tx = handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .msg_tx
                .clone();
            assert!(msg_tx.try_send(Msg::Loaded("update".to_owned())).is_ok());
            let (status, _, _, _) = get(&store, "/items/6", Some(&sid)).await;
            assert_eq!(status, StatusCode::OK);

            let m = settled(&store, &sid, 4).await;
            assert_eq!(
                m.as_ref().map(|m| m.page.clone()),
                Some(Page::Item("6".to_owned()))
            );
            assert_eq!(m.as_ref().map(|m| count(m, "update")), Some(1));
            assert_eq!(m.map(|m| count(&m, "enter:item-6")), Some(1));
        });
    }

    /// Open the SSE stream for `sid` reporting `path` and read until its resync frame.
    async fn sse_resync(store: &Store, sid: &str, path: &str) -> String {
        sse_resync_via(router(store.clone()), sid, path).await
    }

    /// Open the SSE stream through `app`, answering as [`sse_resync`] does.
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn sse_resync_via(app: axum::Router, sid: &str, path: &str) -> String {
        use futures_util::StreamExt;
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/_ipe/sse?path={}", path.replace('/', "%2F")))
                    .header(header::ACCEPT, "text/event-stream")
                    .header(
                        header::COOKIE,
                        format!(
                            "{}={sid}",
                            super::cookie_name_for(&crate::encoding::MountBase::root())
                        ),
                    )
                    .body(Body::empty())
                    .expect("build SSE GET"),
            )
            .await
            .expect("router responds");
        let mut stream = resp.into_body().into_data_stream();
        let mut bytes = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while bytes.len() < 64 * 1024 && !utf8_prefix(&bytes).contains("event: patch") {
                match stream.next().await {
                    Some(Ok(chunk)) => bytes.extend_from_slice(&chunk),
                    _ => break,
                }
            }
        })
        .await;
        utf8_prefix(&bytes).to_owned()
    }

    /// The fixture view with a `<style>` ahead of the page text.
    fn styled_view(model: Model) -> Html<Msg> {
        Html::HElement(
            "div".into(),
            vec![],
            vec![
                Html::HElement("style".into(), vec![], vec![Html::HRaw("p{}".into())]),
                view(model),
            ],
        )
    }

    /// The fixture router over `store`, rendering [`styled_view`].
    #[allow(clippy::expect_used)] // test helper: the fixture table and base are well-formed
    fn styled_router(store: Store) -> axum::Router {
        let mut state = fixture_state(store, Arc::new(AtomicUsize::new(0)));
        state.view = Arc::new(styled_view as fn(Model) -> Html<Msg>);
        build_web_router(state, false)
            .map(crate::server::behind_listener)
            .expect("the fixture route table and base are well-formed")
    }

    /// Whether `token` occurs in `text`, and every occurrence is the quoted
    /// `nonce` value of a `<style` start tag, with `quote` as the quote.
    fn stamped_only(text: &str, token: &str, quote: &str) -> bool {
        let attr = format!(" nonce={quote}");
        let found: Vec<bool> = text
            .match_indices(token)
            .map(|(at, _)| {
                let head = text.get(..at).unwrap_or_default();
                let tag = head.rfind('<').and_then(|lt| head.get(lt..));
                head.ends_with(&attr)
                    && tag.is_some_and(|t| t.starts_with("<style ") && !t.contains('>'))
            })
            .collect();
        !found.is_empty() && found.iter().all(|ok| *ok)
    }

    /// The session's style nonce reaches the page and the SSE stream only as
    /// the `nonce` attribute of a `<style>` start tag: never in the hello
    /// frame, the frame metadata, or anywhere else.
    #[test]
    fn nonce_never_on_the_stream() {
        run(false, || async {
            let store = memory();
            let (status, _, sid, page) = get_via(styled_router(store.clone()), "/", None).await;
            assert_eq!(status, StatusCode::OK);
            assert!(settled(&store, &sid, 2).await.is_some());
            let handle = handle_of(&store, &sid).await;
            assert!(handle.is_some(), "the session is live");
            let Some(handle) = handle else {
                return;
            };
            let token = handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .rendered
                .stamp()
                .as_token();

            assert!(stamped_only(&page, &token, "\""), "{page}");

            let stream = sse_resync_via(styled_router(store.clone()), &sid, "/").await;
            assert!(stream.contains("event: hello"), "{stream}");
            assert!(stream.contains("event: patch"), "{stream}");
            assert!(stamped_only(&stream, &token, "\\\""), "{stream}");
        });
    }

    /// GET `path` through `app`: the status, the `content-security-policy`,
    /// the sid cookie value and the page body.
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn get_with_policy(
        app: axum::Router,
        path: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, String, String, String) {
        let name = super::cookie_name_for(&crate::encoding::MountBase::root());
        let prefix = format!("{name}=");
        let mut b = Request::builder().method("GET").uri(path);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, format!("{name}={c}"));
        }
        let resp = app
            .oneshot(b.body(Body::empty()).expect("build GET"))
            .await
            .expect("router responds");
        let status = resp.status();
        let policy = resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let sid = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|c| c.strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.split(';').next())
            .unwrap_or("")
            .trim()
            .to_owned();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let body = String::from_utf8(bytes.to_vec()).expect("a UTF-8 page body");
        (status, policy, sid, body)
    }

    /// Every `'nonce-…'` token `policy` names.
    fn policy_nonces(policy: &str) -> Vec<&str> {
        policy
            .split_whitespace()
            .filter_map(|source| source.trim_end_matches(';').strip_prefix("'nonce-"))
            .filter_map(|rest| rest.strip_suffix('\''))
            .collect()
    }

    /// Every `nonce="…"` value in `page`.
    fn markup_nonces(page: &str) -> Vec<&str> {
        page.split(" nonce=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect()
    }

    /// The nonce a served page's policy names is the one every `<style>` of
    /// its markup carries, on the first GET and on a reload of the live
    /// session alike, and another session's page names another.
    #[test]
    fn page_header_nonce_equals_markup_nonce() {
        run(false, || async {
            let store = memory();
            let (status, policy, sid, page) =
                get_with_policy(styled_router(store.clone()), "/", None).await;
            assert_eq!(status, StatusCode::OK);
            let named = policy_nonces(&policy);
            assert_eq!(named.len(), 2, "style-src and style-src-elem: {policy}");
            let token = named.first().copied().unwrap_or_default();
            assert!(named.iter().all(|n| *n == token), "{policy}");
            let stamped = markup_nonces(&page);
            assert!(!stamped.is_empty(), "{page}");
            assert!(stamped.iter().all(|n| *n == token), "{policy} {page}");
            assert!(settled(&store, &sid, 2).await.is_some());

            let (status, reload_policy, _, reload) =
                get_with_policy(styled_router(store.clone()), "/", Some(&sid)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(policy_nonces(&reload_policy), named, "{reload_policy}");
            let restamped = markup_nonces(&reload);
            assert!(!restamped.is_empty(), "{reload}");
            assert!(restamped.iter().all(|n| *n == token), "{reload}");

            let (status, other_policy, other_sid, other) =
                get_with_policy(styled_router(store.clone()), "/", None).await;
            assert_eq!(status, StatusCode::OK);
            assert_ne!(other_sid, sid);
            let other_named = policy_nonces(&other_policy);
            assert_eq!(other_named.len(), 2, "{other_policy}");
            assert!(other_named.iter().all(|n| *n != token), "{other_policy}");
            let other_stamped = markup_nonces(&other);
            assert!(!other_stamped.is_empty(), "{other}");
            assert!(other_stamped.iter().all(|n| *n != token), "{other}");
        });
    }

    /// The GET that creates a page and the SSE open that follows at the same
    /// path enter once; an SSE open at a different path enters again.
    #[test]
    fn get_then_sse_same_path_runs_entry_cmd_once() {
        run(false, || async {
            let store = memory();
            let (_, _, sid, _) = get(&store, "/items/7", None).await;
            assert!(settled(&store, &sid, 2).await.is_some());

            let frame = sse_resync(&store, &sid, "/items/7").await;
            assert!(frame.contains("event: patch"), "resync frame on connect");
            tokio::time::sleep(Duration::from_millis(50)).await;
            let m = model_of(&store, &sid).await;
            assert_eq!(
                m.map(|m| count(&m, "enter:item-7")),
                Some(1),
                "the SSE open at the GET's path must not re-run the entry Cmd"
            );

            let frame = sse_resync(&store, &sid, "/").await;
            assert!(
                frame.contains("page-home"),
                "a differing path resyncs the entered page"
            );
            let m = settled(&store, &sid, 3).await;
            assert_eq!(m.map(|m| count(&m, "enter:home")), Some(1));
        });
    }

    /// The Fetch Metadata of the client's own `EventSource`, the accepted control.
    const EVENT_SOURCE: [(&str, &str); 3] = [
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
    ];

    /// Open the SSE stream for `sid` reporting `path` with `metadata` →
    /// (status, whether any cookie was set, the stream up to its resync frame).
    #[allow(clippy::expect_used)] // test helper — request build / router failure is a test environment issue
    async fn sse_judged(
        store: &Store,
        sid: &str,
        path: &str,
        metadata: &[(&str, &str)],
    ) -> (StatusCode, bool, String) {
        use futures_util::StreamExt;
        let mut b = Request::builder()
            .method("GET")
            .uri(format!("/_ipe/sse?path={}", path.replace('/', "%2F")))
            .header(header::ACCEPT, "text/event-stream")
            .header(
                header::COOKIE,
                format!(
                    "{}={sid}",
                    super::cookie_name_for(&crate::encoding::MountBase::root())
                ),
            );
        for (name, value) in metadata {
            b = b.header(*name, *value);
        }
        let resp = router(store.clone())
            .oneshot(b.body(Body::empty()).expect("build SSE GET"))
            .await
            .expect("router responds");
        let status = resp.status();
        let set_cookie = resp.headers().get(header::SET_COOKIE).is_some();
        let mut stream = resp.into_body().into_data_stream();
        let mut bytes = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while bytes.len() < 64 * 1024 && !utf8_prefix(&bytes).contains("event: patch") {
                match stream.next().await {
                    Some(Ok(chunk)) => bytes.extend_from_slice(&chunk),
                    _ => break,
                }
            }
        })
        .await;
        (status, set_cookie, utf8_prefix(&bytes).to_owned())
    }

    /// Prove the refusal on the SSE reconcile: a same-site subresource open of
    /// `/_ipe/sse?path=` carrying a live session's cookie is refused before
    /// the lookup — 403, no cookie, the path's entry Cmd never runs — while
    /// the client's own `EventSource` open enters it.
    #[test]
    fn subresource_sse_never_enters_a_route() {
        run(false, || async {
            let store = memory();
            let (_, _, sid, _) = get(&store, "/", None).await;
            assert!(settled(&store, &sid, 2).await.is_some());

            let (status, set_cookie, _) = sse_judged(&store, &sid, "/items/8", &SUBRESOURCE).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(!set_cookie, "a refused rejoin sets no cookie");
            tokio::time::sleep(Duration::from_millis(50)).await;
            let m = model_of(&store, &sid).await;
            assert_eq!(m.as_ref().map(|m| m.page.clone()), Some(Page::Home));
            assert_eq!(m.map(|m| count(&m, "enter:item-8")), Some(0));

            let (status, _, frame) = sse_judged(&store, &sid, "/items/8", &EVENT_SOURCE).await;
            assert_eq!(status, StatusCode::OK);
            assert!(frame.contains("page-item-8"), "{frame}");
            let m = settled(&store, &sid, 3).await;
            assert_eq!(m.map(|m| count(&m, "enter:item-8")), Some(1));
        });
    }

    /// The `Service-Worker` value a browser sends on a worker script fetch.
    const WORKER_SCRIPT: (&str, &str) = ("service-worker", "script");

    /// GET `path` through `app` carrying `extra` headers: the status, the
    /// response headers and the body.
    #[allow(clippy::expect_used)] // test helper: a fixed request builds and its body reads
    async fn fetch_with(
        app: axum::Router,
        path: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let mut wire = Request::builder().method("GET").uri(path);
        for (name, value) in extra {
            wire = wire.header(*name, *value);
        }
        let resp = app
            .oneshot(wire.body(Body::empty()).expect("build GET"))
            .await
            .expect("router responds");
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        (status, headers, body.to_vec())
    }

    /// The refusal of a foreign worker fetch: an empty 403 with the security
    /// headers and no cookie.
    fn assert_worker_refused(answer: &(StatusCode, axum::http::HeaderMap, Vec<u8>), what: &str) {
        let (status, headers, body) = answer;
        assert_eq!(*status, StatusCode::FORBIDDEN, "{what}");
        assert!(body.is_empty(), "{what}: a refusal carries no body");
        for name in ["content-security-policy", "x-content-type-options"] {
            assert!(
                headers.contains_key(name),
                "{what}: the refusal lacks {name}"
            );
        }
        assert!(
            !headers.contains_key(header::SET_COOKIE),
            "{what}: a refusal sets no cookie"
        );
    }

    /// A directory holding `sw.js`, served as the app's static dir while `body` runs.
    #[allow(clippy::expect_used)] // test helper: the fixture directory and file are writable
    async fn with_static_worker_file<F: std::future::Future<Output = ()>>(
        body: impl FnOnce() -> F,
    ) {
        let dir = crate::scratch_core::test_temp_root()
            .join(format!("ipe-worker-gate-static-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp static dir");
        std::fs::write(dir.join("sw.js"), "self.planted=1;").expect("static worker file");
        crate::system::locked_set_var(
            "IPE_WEB_STATIC_DIR",
            dir.to_str().expect("a UTF-8 temp path"),
        );
        body().await;
        crate::system::locked_remove_var("IPE_WEB_STATIC_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A static file and a browser-noise file are served to a plain fetch,
    /// and refused to a worker script fetch.
    #[test]
    fn a_static_or_noise_file_is_never_a_worker() {
        run(false, || async {
            with_static_worker_file(|| async {
                for path in ["/static/sw.js", "/sw.js"] {
                    let (status, _, body) = fetch_with(router(memory()), path, &[]).await;
                    assert_eq!(status, StatusCode::OK, "{path} is served to a plain fetch");
                    assert_eq!(body, b"self.planted=1;", "{path}");
                    let answer = fetch_with(router(memory()), path, &[WORKER_SCRIPT]).await;
                    assert_worker_refused(&answer, path);
                }
            })
            .await;
        });
    }

    /// A static directory the program writes after startup is never served.
    #[test]
    fn a_static_dir_written_after_startup_is_not_served() {
        crate::system::locked_remove_var("IPE_WEB_STATIC_DIR");
        assert!(crate::env_registry::startup_check().is_ok());
        run(false, || async {
            with_static_worker_file(|| async {
                for path in ["/static/sw.js", "/sw.js"] {
                    let (status, _, body) = fetch_with(router(memory()), path, &[]).await;
                    assert_ne!(status, StatusCode::OK, "{path} served a planted dir");
                    assert_ne!(body, b"self.planted=1;", "{path}");
                }
            })
            .await;
        });
    }

    /// A base path the program writes after startup never re-bases the app.
    #[test]
    fn a_base_path_written_after_startup_does_not_rebase_the_app() {
        crate::system::locked_remove_var("IPE_WEB_BASE_PATH");
        assert!(crate::env_registry::startup_check().is_ok());
        crate::system::locked_set_var("IPE_WEB_BASE_PATH", "/planted");
        let context = MountContext::from_env();
        crate::system::locked_remove_var("IPE_WEB_BASE_PATH");
        assert!(matches!(context, Ok(MountContext::Root)), "{context:?}");
    }

    /// A page, routed or the root, is never a worker.
    #[test]
    fn a_page_is_never_a_worker() {
        run(false, || async {
            for path in ["/", "/items/7"] {
                let answer = fetch_with(router(memory()), path, &[WORKER_SCRIPT]).await;
                assert_worker_refused(&answer, path);
            }
        });
    }

    /// Only the one exact `script` value reaches the worker route.
    #[test]
    fn an_unknown_worker_value_is_refused_on_the_worker_route() {
        run(false, || async {
            for value in ["Script", "script, script", ""] {
                let answer =
                    fetch_with(router(memory()), "/ipe-sw.js", &[("service-worker", value)]).await;
                assert_worker_refused(&answer, value);
            }
            let (status, _, body) = fetch_with(
                router(memory()),
                "/ipe-sw.js",
                &[WORKER_SCRIPT, WORKER_SCRIPT],
            )
            .await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "a repeated singleton header"
            );
            assert_ne!(body, worker::RETIRE_BODY.as_bytes());
        });
    }

    /// The navigation preload header is another name: a page fetch carrying
    /// it is answered as a page.
    #[test]
    fn a_navigation_preload_fetch_is_answered_normally() {
        run(false, || async {
            let (status, _, body) = fetch_with(
                router(memory()),
                "/",
                &[("service-worker-navigation-preload", "true")],
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert!(
                std::str::from_utf8(&body).is_ok_and(|page| page.contains("page-home")),
                "the page is served"
            );
        });
    }

    /// The worker route answers the retire body to a worker script fetch:
    /// `no-cache`, the security headers, and no cookie.
    #[test]
    fn the_worker_route_serves_the_retire_body() {
        run(false, || async {
            let (status, headers, body) =
                fetch_with(router(memory()), "/ipe-sw.js", &[WORKER_SCRIPT]).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, worker::RETIRE_BODY.as_bytes());
            assert_eq!(
                headers.get(header::CACHE_CONTROL).map(|v| v.as_bytes()),
                Some(b"no-cache".as_slice())
            );
            assert_eq!(
                headers.get(header::CONTENT_TYPE).map(|v| v.as_bytes()),
                Some(b"text/javascript; charset=utf-8".as_slice())
            );
            for name in ["content-security-policy", "x-content-type-options"] {
                assert!(headers.contains_key(name), "the worker route lacks {name}");
            }
            assert!(!headers.contains_key(header::SET_COOKIE), "no cookie");
        });
    }

    /// An installable build's facts, for the install route tests.
    static INSTALL_FACTS: install::InstallFacts = install::InstallFacts {
        name: "todo",
        icon_png: b"\x89PNG\r\n\x1a\nicon",
        icon_side: 512,
    };

    /// A wrong-hash manifest or icon path is browser noise: a 404 with the
    /// security headers, no cookie, and no session, never the page.
    #[test]
    fn a_wrong_hash_install_asset_is_a_404() {
        run(false, || async {
            let sessions = Arc::new(AtomicUsize::new(0));
            for path in [
                "/_ipe/manifest.0000000000000000.webmanifest",
                "/_ipe/icon.0000000000000000.png",
                "/app.webmanifest",
            ] {
                let (status, headers, body) =
                    fetch_with(router_counted(memory(), Arc::clone(&sessions)), path, &[]).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
                assert!(
                    !body.windows(9).any(|w| w == b"page-home"),
                    "{path} is never the page"
                );
                for name in ["content-security-policy", "x-content-type-options"] {
                    assert!(headers.contains_key(name), "{path}: the 404 lacks {name}");
                }
                assert!(
                    !headers.contains_key(header::SET_COOKIE),
                    "{path}: no cookie"
                );
            }
            assert_eq!(
                sessions.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "no session"
            );
        });
    }

    /// A noise file served from the static root carries the security headers.
    #[test]
    fn a_static_root_noise_file_carries_the_security_headers() {
        run(false, || async {
            with_static_worker_file(|| async {
                let (status, headers, _) = fetch_with(router(memory()), "/sw.js", &[]).await;
                assert_eq!(status, StatusCode::OK);
                for name in ["content-security-policy", "x-content-type-options"] {
                    assert!(headers.contains_key(name), "the noise answer lacks {name}");
                }
                assert!(!headers.contains_key(header::SET_COOKIE), "no cookie");
            })
            .await;
        });
    }

    /// The manifest and icon routes answer the same bytes to every caller:
    /// `immutable`, the security headers, no cookie and no `Vary`, and never
    /// the catch-all behind them, under the root and under a base.
    #[test]
    #[allow(clippy::expect_used)] // the fixture facts make an offer; `/app` is a grammar base
    fn the_install_routes_never_reach_the_page() {
        run(false, || async {
            let offer: &'static install::InstallOffer = Box::leak(Box::new(
                install::InstallOffer::of(&INSTALL_FACTS).expect("an offer"),
            ));
            for base in [
                crate::encoding::MountBase::root(),
                crate::encoding::MountBase::parse("/app").expect("a grammar base"),
            ] {
                let page_hits = Arc::new(AtomicUsize::new(0));
                let hits = Arc::clone(&page_hits);
                let catch_all = crate::server::RouteTable::new().route(
                    "/{*path}",
                    crate::server::MethodSet::GET.on(move || {
                        let hits = Arc::clone(&hits);
                        async move {
                            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            ([(header::SET_COOKIE, "ipe_sid=minted")], "page")
                        }
                    }),
                );
                let app = install::mount_routes(catch_all, Some(offer), &base)
                    .into_served(|router| router)
                    .into_router();
                let root = crate::encoding::MountBase::root();
                for (path, content_type, want) in [
                    (
                        root.url_of(offer.manifest_path()),
                        install::MANIFEST_CONTENT_TYPE,
                        offer.manifest_json(&base).into_bytes(),
                    ),
                    (
                        root.url_of(offer.icon_path()),
                        install::ICON_CONTENT_TYPE,
                        offer.icon_png().to_vec(),
                    ),
                ] {
                    let (status, headers, body) =
                        fetch_with(app.clone(), &path, &[("cookie", "ipe_sid=held")]).await;
                    assert_eq!(status, StatusCode::OK, "{path}");
                    assert_eq!(body, want, "{path}");
                    assert_eq!(
                        headers.get(header::CONTENT_TYPE).map(|v| v.as_bytes()),
                        Some(content_type.as_bytes()),
                        "{path}"
                    );
                    assert_eq!(
                        headers.get(header::CACHE_CONTROL).map(|v| v.as_bytes()),
                        Some(install::IMMUTABLE.as_bytes()),
                        "{path}"
                    );
                    for name in ["content-security-policy", "x-content-type-options"] {
                        assert!(headers.contains_key(name), "{path} lacks {name}");
                    }
                    assert!(
                        !headers.contains_key(header::SET_COOKIE),
                        "{path}: no cookie"
                    );
                    assert!(!headers.contains_key(header::VARY), "{path}: no Vary");
                }
                assert_eq!(
                    page_hits.load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "the catch-all is never reached"
                );
            }
        });
    }
}

#[cfg(all(test, feature = "web"))]
mod frame_mark_tests {
    use super::{escaped_popups, served_page_authority};
    use crate::env_grammar::EnvFlag;
    use crate::frames::EscapedPopups;
    use crate::inbound_authority::Authority;

    /// R10h: a page's frame verdict reads the admitted authority only while
    /// the origin check is on; with it off, or with no admission, the page
    /// authority is `Unknown`.
    #[test]
    #[allow(clippy::expect_used)] // every vector is well-formed
    fn served_page_authority_follows_the_origin_check() {
        let authority = Authority::parse("app.example").expect("a well-formed vector");
        assert_eq!(
            served_page_authority(Some(&authority), EnvFlag::On),
            Some(&authority)
        );
        assert_eq!(served_page_authority(Some(&authority), EnvFlag::Off), None);
        assert_eq!(served_page_authority(None, EnvFlag::On), None);
        assert_eq!(served_page_authority(None, EnvFlag::Off), None);
    }

    /// R27: a served page holds escaped popups only with a listed origin and
    /// no frame ancestor allowed.
    #[test]
    fn escaped_popups_need_a_list_and_no_framing() {
        for (listed, framed, held) in [
            (true, false, EscapedPopups::Held),
            (true, true, EscapedPopups::Dropped),
            (false, false, EscapedPopups::Dropped),
            (false, true, EscapedPopups::Dropped),
        ] {
            assert_eq!(escaped_popups(listed, framed), held, "{listed} {framed}");
        }
    }
}

#[cfg(all(test, feature = "web"))]
mod tab_seq_window_tests {
    use super::{TAB_SEQ_CAP, TAB_SEQ_WINDOW, TabId, TabSeqs};

    const TAB: TabId = TabId(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);

    #[test]
    fn only_a_dispatched_seq_is_a_duplicate_inside_the_window() {
        let mut seqs = TabSeqs::default();
        seqs.record(TAB, 500);
        let oldest_tracked = 500 - u64::from(TAB_SEQ_WINDOW) + 1;
        assert!(seqs.is_duplicate(TAB, 500));
        assert!(!seqs.is_duplicate(TAB, 501));
        assert!(!seqs.is_duplicate(TAB, 499));
        assert!(!seqs.is_duplicate(TAB, oldest_tracked));
        seqs.record(TAB, oldest_tracked);
        assert!(seqs.is_duplicate(TAB, oldest_tracked));
        assert!(!seqs.is_duplicate(TAB, oldest_tracked + 1));
    }

    #[test]
    fn a_seq_older_than_the_window_counts_as_dispatched() {
        let mut seqs = TabSeqs::default();
        seqs.record(TAB, 500);
        let past = 500 - u64::from(TAB_SEQ_WINDOW);
        assert!(seqs.is_duplicate(TAB, past));
        assert!(seqs.is_duplicate(TAB, 0));
        seqs.record(TAB, u64::MAX);
        assert!(seqs.is_duplicate(TAB, 0));
        assert!(!seqs.is_duplicate(TAB, u64::MAX - 1));
    }

    #[test]
    fn advancing_slides_the_window_and_keeps_the_marks_inside_it() {
        let mut seqs = TabSeqs::default();
        seqs.record(TAB, 10);
        seqs.record(TAB, 12);
        assert!(seqs.is_duplicate(TAB, 10));
        assert!(!seqs.is_duplicate(TAB, 11));
        seqs.record(TAB, 10 + u64::from(TAB_SEQ_WINDOW));
        assert!(seqs.is_duplicate(TAB, 10), "10 slid out of the window");
        assert!(!seqs.is_duplicate(TAB, 11));
        assert!(seqs.is_duplicate(TAB, 12));
    }

    #[test]
    fn the_least_recent_tab_is_forgotten_past_the_cap() {
        let mut seqs = TabSeqs::default();
        seqs.record(TAB, 1);
        for k in 1..=TAB_SEQ_CAP.get() {
            seqs.record(TabId(u128::try_from(k).unwrap_or(u128::MAX)), 1);
        }
        assert!(!seqs.is_duplicate(TAB, 1), "the oldest tab was evicted");
    }
}

#[cfg(all(test, feature = "web"))]
#[cfg(not(target_arch = "wasm32"))]
mod render_origin_tests {
    use super::{
        Addressed, Attribute, Html, Origin, PageUrl, Rendered, SessionKeys, TabEvent, TabId,
        assign_ipe_ids, patches_json, route,
    };

    const A: TabId = TabId(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);
    const SENT: TabEvent = TabEvent { tab: A, seq: 7 };

    /// U8: a Msg no tab's event produced (a Cmd or Sub result, or an event
    /// naming no tab or no seq) has no origin.
    #[test]
    fn a_msg_of_no_tab_event_has_no_origin() {
        assert_eq!(Origin::of(None), Origin::None);
    }

    /// U8: a Msg of one tab's event answers that event.
    #[test]
    fn a_msg_of_one_tab_event_has_its_origin() {
        assert_eq!(Origin::of(Some(SENT)), Origin::Tab(SENT));
    }

    #[test]
    fn a_tab_token_reads_back_as_its_tab() {
        let small = TabId(1);
        assert_eq!(small.to_token().len(), 32);
        assert_eq!(TabId::parse(&small.to_token()), Some(small));
        assert_eq!(TabId::parse(&A.to_token()), Some(A));
    }

    fn panel(open: bool) -> Html<()> {
        let kids = if open {
            vec![Html::HElement(
                "input".into(),
                vec![Attribute::Attr("autofocus".into(), String::new())],
                vec![],
            )]
        } else {
            vec![]
        };
        let mut h = Html::HElement("div".into(), vec![], kids);
        assign_ipe_ids(&mut h, "r");
        h
    }

    /// The browser path of the one-route table's `/about` page under `/app`.
    fn about() -> PageUrl {
        let routes = [route::Route::new("/about", |_| Some(()))];
        let base = route::DecodedPath::parse("/app")
            .ok()
            .and_then(|path| crate::encoding::EncodedBase::encode(&path).ok());
        assert!(base.is_some(), "`/app` encodes as a base");
        let Some(base) = base else {
            return PageUrl::Unrouted;
        };
        route::page_url(&base, route::render_route(&routes, 0, &[]))
    }

    /// The `patches` frame of a commit of `origin` that leaves the page at `url`.
    fn frame_at(origin: Origin, url: PageUrl) -> serde_json::Value {
        let old = panel(false);
        let new = panel(true);
        let addressed = Addressed::of(origin, &old, &new);
        let mut rendered = Rendered::first(SessionKeys::distinct(), old, PageUrl::Unrouted);
        let step = rendered.commit(new, url);
        assert!(step.is_ok(), "a fresh history mints another epoch");
        let Ok(step) = step else {
            return serde_json::Value::Null;
        };
        patches_json(1, &step, &[], addressed.as_ref())
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default()
    }

    fn frame(origin: Origin) -> serde_json::Value {
        frame_at(origin, PageUrl::Unrouted)
    }

    /// A commit one tab's own event made pushes its route in that tab.
    #[test]
    fn own_event_is_push() {
        let f = frame_at(Origin::Tab(SENT), about());
        assert_eq!(f["route"].as_str(), Some("/app/about"), "{f}");
        assert_eq!(f["history"].as_str(), Some("push"), "{f}");
        assert_eq!(f["tab"].as_str(), Some(A.to_token().as_str()), "{f}");
    }

    /// A commit no tab's event made (a Cmd or Sub result, a relayed frame)
    /// replaces the route and names no tab, so no tab pushes it.
    #[test]
    fn relayed_frame_is_replace() {
        let f = frame_at(Origin::None, about());
        assert_eq!(f["route"].as_str(), Some("/app/about"), "{f}");
        assert_eq!(f["history"].as_str(), Some("replace"), "{f}");
        assert!(f.get("tab").is_none(), "{f}");
    }

    /// A page whose route does not render carries no route: the client leaves
    /// its URL where it is, for a push and a replace alike.
    #[test]
    fn unrenderable_page_writes_no_route() {
        for origin in [Origin::Tab(SENT), Origin::None] {
            let f = frame_at(
                origin,
                PageUrl::Unrenderable(route::RenderRefusal::Shadowed),
            );
            assert!(f.get("route").is_none(), "{f}");
        }
        assert!(
            frame(Origin::None).get("route").is_none(),
            "an unrouted app writes no route"
        );
    }

    /// The step a commit returns carries the route it was committed with.
    #[test]
    fn the_committed_route_is_the_steps_route() {
        let mut rendered =
            Rendered::first(SessionKeys::distinct(), panel(false), PageUrl::Unrouted);
        let step = rendered.commit(panel(true), about());
        assert!(step.is_ok_and(|step| step.route() == rendered.route()));
        assert_eq!(rendered.route().path(), Some("/app/about"));
    }

    /// A render of one tab's event names that tab, the seq of the event it
    /// answers, and the element it focuses.
    #[test]
    fn a_tab_render_frame_names_its_tab_event_and_focus() {
        let f = frame(Origin::Tab(SENT));
        assert_eq!(f["tab"].as_str(), Some(A.to_token().as_str()));
        assert_eq!(f["tabSeq"].as_u64(), Some(SENT.seq), "{f}");
        assert!(f["focus"].as_str().is_some_and(|id| !id.is_empty()), "{f}");
    }

    /// A render no tab's event produced names no tab, no seq and no focus.
    #[test]
    fn a_render_of_no_tab_names_no_tab_and_no_focus() {
        let f = frame(Origin::None);
        assert!(f.get("tab").is_none(), "{f}");
        assert!(f.get("tabSeq").is_none(), "{f}");
        assert!(f.get("focus").is_none(), "{f}");
    }
}

#[cfg(all(test, feature = "web", feature = "jwt"))]
mod web_revocation_tests {
    //! A revoked or expired credential ends the `Web` session it is bound to.
    //!
    //! A test arms the process through the `Server` floor
    //! ([`crate::revocation::arm_process`]), which resolves the same gate the
    //! installed and environment arming do and leaves no setting installed
    //! for the next router. Neither the arming nor the serving flag the router
    //! sets is ever cleared, as in production, so the suite runs one process
    //! per test (nextest).
    //!
    //! A test that covers a request-side or driver-side check revokes through
    //! [`crate::revocation::revoke_subject_unannounced`]: no generation bump
    //! wakes the driver, so only the check under test can see the revocation.

    use super::*;
    use crate::web::req::WebReq;
    use crate::web::store::{MemoryStore, SessionStore};
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::response::Response;
    use serde::{Deserialize, Serialize};
    use std::time::Duration;
    use tower::ServiceExt; // oneshot

    const SECRET: &str = "a-web-revocation-test-secret-of-32-bytes";

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    struct Model {
        sub: String,
        authed: bool,
        n: i64,
        revoked: bool,
        view_token: String,
        task_token: String,
        task_ok: Option<bool>,
    }
    impl crate::retained::RetainedBytes for Model {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    impl crate::stringify::IpeStringify for Model {
        fn ipe_show(&self) -> String {
            format!("{self:?}")
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    enum Msg {
        RevokeSelf,
        Bump,
        RunTask,
        TaskDone(bool),
        /// Counts one step and returns [`revoked_cmd`], revoking nothing itself.
        Effect,
    }
    impl crate::retained::RetainedBytes for Msg {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    impl crate::stringify::IpeStringify for Msg {
        fn ipe_show(&self) -> String {
            format!("{self:?}")
        }
    }

    /// Whether `Auth.verifyToken` admits `token` where it is called.
    fn verifies(token: &str) -> bool {
        matches!(
            crate::auth::auth_verify_token(SECRET.to_owned(), token.to_owned()),
            crate::IpeResult::Ok(_)
        )
    }

    fn init(req: WebReq) -> (Model, IpeCmd<Msg>) {
        let cookie = |name: &str| req.cookies.get(name).cloned().unwrap_or_default();
        let token = cookie("tok");
        let model = Model {
            sub: cookie("sub"),
            authed: !token.is_empty() && verifies(&token),
            n: 0,
            revoked: false,
            view_token: cookie("vtok"),
            task_token: cookie("ttok"),
            task_ok: None,
        };
        (model, IpeCmd::None)
    }

    /// Times `update` ran a `Msg::Bump`, read as a before and after delta.
    static BUMPS: AtomicUsize = AtomicUsize::new(0);
    /// Times a Cmd a revoked session must never dispatch ran.
    static REVOKED_CMDS: AtomicUsize = AtomicUsize::new(0);

    /// A Cmd that counts its own dispatch in [`REVOKED_CMDS`].
    fn revoked_cmd() -> IpeCmd<Msg> {
        crate::tea::perform_for_test(
            || {
                Box::pin(async {
                    REVOKED_CMDS.fetch_add(1, Ordering::Relaxed);
                    Msg::Bump
                })
            },
            Msg::Bump,
        )
    }

    fn update(msg: Msg, model: Model) -> (Model, IpeCmd<Msg>) {
        match msg {
            Msg::RevokeSelf => {
                let revoked =
                    crate::revocation::revoke_subject_unannounced(model.sub.clone()).is_ok();
                let n = model.n + 1;
                (
                    Model {
                        n,
                        revoked,
                        ..model
                    },
                    revoked_cmd(),
                )
            }
            Msg::Bump => {
                BUMPS.fetch_add(1, Ordering::Relaxed);
                let n = model.n + 1;
                (Model { n, ..model }, IpeCmd::None)
            }
            Msg::RunTask => {
                let token = model.task_token.clone();
                let task: IpeCmd<Msg> = crate::tea::perform_for_test(
                    move || Box::pin(async move { Msg::TaskDone(verifies(&token)) }),
                    Msg::TaskDone(false),
                );
                (model, task)
            }
            Msg::TaskDone(ok) => (
                Model {
                    task_ok: Some(ok),
                    ..model
                },
                IpeCmd::None,
            ),
            Msg::Effect => {
                let n = model.n + 1;
                (Model { n, ..model }, revoked_cmd())
            }
        }
    }

    fn view(model: Model) -> Html<Msg> {
        let verdict = if model.view_token.is_empty() {
            "view-none"
        } else if verifies(&model.view_token) {
            "view-authed"
        } else {
            "view-refused"
        };
        Html::HElement(
            "div".to_owned(),
            vec![],
            vec![Html::HText(format!(
                "authed={} n={} {verdict}",
                model.authed, model.n
            ))],
        )
    }

    fn subs(_model: Model) -> IpeSub<Msg> {
        IpeSub::None
    }

    type Store = MemoryStore<Model, Msg>;
    type RouterState = WebState<
        Model,
        Msg,
        fn(WebReq) -> (Model, IpeCmd<Msg>),
        fn(Msg, Model) -> (Model, IpeCmd<Msg>),
        fn(Model) -> Html<Msg>,
        fn(Model) -> IpeSub<Msg>,
    >;

    fn param_resolver(_path: &crate::web::route::DecodedPath) -> crate::dict::IpeDict<String> {
        crate::dict::dict_empty()
    }

    fn route_matched(p: &crate::web::route::DecodedPath) -> crate::web::RouteLookup {
        crate::web::RouteLookup::single_page(p)
    }

    /// The production router over `store`.
    fn make_router(store: &Arc<Store>) -> axum::Router {
        router_over(Arc::clone(store) as Arc<dyn store::SessionStore<Model, Msg>>)
    }

    /// The production router over any session `store`.
    #[allow(clippy::expect_used)] // test helper: an armed router with `jwt` compiled always builds
    fn router_over(store: Arc<dyn store::SessionStore<Model, Msg>>) -> axum::Router {
        let state: RouterState = WebState {
            store,
            init: Arc::new(init),
            update: Arc::new(update),
            view: Arc::new(view),
            subs: Arc::new(subs),
            route_entry: Arc::new(|model, _path| route::Entered {
                model,
                cmd: IpeCmd::None,
            }),
            param_resolver: Arc::new(param_resolver),
            route_matched: Arc::new(route_matched),
            page_url: crate::web::unrouted_page_url(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: std::num::NonZeroUsize::MAX,
            budget: crate::web::budget::SessionBudget::process(crate::web::budget::SESSION_BUDGET),
            watch_build_status: Arc::new(Mutex::new(None)),
            mount: Arc::new(crate::web::MountContext::Root),
            #[cfg(feature = "debugger")]
            codec: Arc::new(crate::debugger::session_log::Full::new([1; 32], [2; 32])),
        };
        build_web_router(state, false)
            .map(crate::server::behind_listener)
            .expect("a router armed through the Server floor builds")
    }

    /// Arm the process through the `Server` floor, then run `body` on a
    /// current-thread runtime, its clock paused when `paused`, with CSRF off.
    fn run<F: std::future::Future<Output = ()>>(paused: bool, body: impl FnOnce() -> F) {
        run_with(true, paused, body);
    }

    /// [`run`], arming the process first only when `armed`.
    #[allow(clippy::expect_used)] // test helper: runtime build failure is a test environment issue
    fn run_with<F: std::future::Future<Output = ()>>(
        armed: bool,
        paused: bool,
        body: impl FnOnce() -> F,
    ) {
        let _g = crate::web::literal_table::overlay_test_lock();
        crate::system::locked_set_var("IPE_CSRF", "off");
        if armed {
            crate::revocation::arm_process();
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(paused)
            .build()
            .expect("current-thread runtime")
            .block_on(body());
        crate::system::locked_remove_var("IPE_CSRF");
    }

    /// An `HS256` token for `sub`, live for an hour, capped `cap_in` seconds from now.
    #[allow(clippy::expect_used)] // test helper: encoding a fixed claim set cannot fail
    fn token(sub: &str, jti: Option<&str>, cap_in: i64) -> String {
        let now = crate::jwt::now_unix_seconds();
        let mut claims = serde_json::json!({
            "sub": sub,
            "iat": now,
            "exp": now + 3600,
            "cap": now + cap_in,
        });
        if let (Some(jti), Some(map)) = (jti, claims.as_object_mut()) {
            map.insert("jti".to_owned(), serde_json::Value::from(jti));
        }
        let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        let key = jsonwebtoken::EncodingKey::from_secret(SECRET.as_bytes());
        jsonwebtoken::encode(&header, &claims, &key).expect("encode a test token")
    }

    /// The session cookie pair for `sid`.
    fn sid_cookie(sid: &str) -> String {
        format!(
            "{}={sid}",
            cookie_name_for(&crate::encoding::MountBase::root())
        )
    }

    /// Send one request through `router`.
    #[allow(clippy::expect_used)] // test helper: a fixed request always builds and the router always answers
    async fn send(
        router: &axum::Router,
        method: &str,
        path: &str,
        cookies: &str,
        body: &str,
    ) -> Response {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, cookies)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("build a request");
        router
            .clone()
            .oneshot(request)
            .await
            .expect("the router answers")
    }

    /// The session sid a response sets, or empty when it sets none.
    fn minted_sid(resp: &Response) -> String {
        let prefix = format!("{}=", cookie_name_for(&crate::encoding::MountBase::root()));
        resp.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| value.strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.split(';').next())
            .unwrap_or_default()
            .trim()
            .to_owned()
    }

    /// The whole body of `resp`, empty when it is not UTF-8.
    async fn text(resp: Response) -> String {
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap_or_default())
            .unwrap_or_default()
    }

    /// Whether `resp` is the session-lost answer the client reloads on.
    async fn is_session_lost(resp: Response) -> bool {
        let shape = resp.status() == StatusCode::NOT_FOUND
            && resp
                .headers()
                .get("x-ipe-web")
                .is_some_and(|value| value == "1");
        shape && text(resp).await.contains(SESSION_LOST_BODY)
    }

    /// A session opened by a page load.
    struct Opened {
        sid: String,
        /// The credential cookies the page load carried, without the sid.
        cookies: String,
        body: String,
    }

    /// Load the page with a token for `sub` capped `cap_in` seconds from now,
    /// plus the cookies in `extra`.
    async fn open_session(router: &axum::Router, sub: &str, cap_in: i64, extra: &str) -> Opened {
        let jti = format!("{sub}-jti");
        let cookies = format!("sub={sub}; tok={}{extra}", token(sub, Some(&jti), cap_in));
        let resp = send(router, "GET", "/", &cookies, "").await;
        let sid = minted_sid(&resp);
        let body = text(resp).await;
        Opened { sid, cookies, body }
    }

    /// The live entry of `sid` in `store`.
    async fn entry_of(store: &Arc<Store>, sid: &str) -> Option<store::SessionHandle<Model, Msg>> {
        store.get(sid).await
    }

    /// Whether the session `handle` closes within `within`.
    async fn closes_within(handle: &store::SessionHandle<Model, Msg>, within: Duration) -> bool {
        let mut closer = handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .liveness
            .closer
            .subscribe();
        tokio::time::timeout(within, closer.wait_for(|l| l.closed().is_some()))
            .await
            .is_ok_and(|seen| seen.is_ok())
    }

    /// An event for a session whose subject is revoked gets the session-lost answer.
    #[test]
    fn event_after_revoke_is_session_lost() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w1-subject", 7200, "").await;
            assert!(opened.body.contains("authed=true"), "{}", opened.body);
            let before = send(
                &router,
                "POST",
                "/_ipe/event",
                &sid_cookie(&opened.sid),
                "{}",
            )
            .await;
            assert_ne!(
                before.status(),
                StatusCode::NOT_FOUND,
                "a live session is found"
            );
            assert!(crate::revocation::revoke_subject_unannounced("w1-subject".to_owned()).is_ok());
            let after = send(
                &router,
                "POST",
                "/_ipe/event",
                &sid_cookie(&opened.sid),
                "{}",
            )
            .await;
            assert!(is_session_lost(after).await, "a revoked session is lost");
        });
    }

    /// The message sender of the live session `handle`.
    fn msg_tx_of(handle: &store::SessionHandle<Model, Msg>) -> tokio::sync::mpsc::Sender<Msg> {
        handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .msg_tx
            .clone()
    }

    /// Let every ready task run.
    async fn settle() {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
    }

    /// The schema tag the persistent test stores write under.
    const TAG: [u8; 32] = [3; 32];

    /// A schema tag of an earlier build of the Model.
    const OLD_TAG: [u8; 32] = [4; 32];

    /// A file session store at `path`, as a fresh process opens it.
    fn file_store(path: &std::path::Path) -> Arc<store::FileStore<Model, Msg>> {
        Arc::new(store::FileStore::open_text(
            path.to_str().unwrap_or_default(),
            Duration::from_secs(60),
            TAG,
        ))
    }

    /// A per-test scratch path for a store file named `name`.
    fn scratch_path(name: &str) -> std::path::PathBuf {
        let path = crate::scratch_core::test_private_root()
            .join(format!("ipetest_webrev_{name}_{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// A persisted row's Model, counting `n`.
    fn row_model(n: i64) -> Model {
        Model {
            sub: String::new(),
            authed: false,
            n,
            revoked: false,
            view_token: String::new(),
            task_token: String::new(),
            task_ok: None,
        }
    }

    /// A checkpoint blob under `tag`, with the credential `section` when given.
    ///
    /// Framed by hand, so a reader drift from the writer shows here.
    fn blob(tag: [u8; 32], section: Option<&[u8]>, body: &[u8]) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
        let mut framed = tag.to_vec();
        if let Some(section) = section {
            framed.push(0x00);
            framed.extend_from_slice(
                &u16::try_from(section.len())
                    .unwrap_or(u16::MAX)
                    .to_be_bytes(),
            );
            framed.extend_from_slice(section);
        }
        framed.extend_from_slice(body);
        B64.encode(framed)
    }

    /// The JSON body of `model`.
    fn body_of(model: &Model) -> Vec<u8> {
        serde_json::to_vec(model).unwrap_or_default()
    }

    /// The JSON body of `model` as an earlier build wrote it, without `task_ok`.
    fn old_body_of(model: &Model) -> Vec<u8> {
        let mut value = serde_json::to_value(model).unwrap_or_default();
        if let Some(map) = value.as_object_mut() {
            map.remove("task_ok");
        }
        serde_json::to_vec(&value).unwrap_or_default()
    }

    /// A persisted credential section binding one live credential per subject.
    fn section_of(subjects: &[String]) -> Vec<u8> {
        let deadline = crate::jwt::now_unix_seconds() + 3600;
        let credentials: Vec<serde_json::Value> = subjects
            .iter()
            .map(|sub| serde_json::json!({ "sub": sub, "jti": format!("{sub}-jti"), "deadline": deadline }))
            .collect();
        serde_json::to_vec(&credentials).unwrap_or_default()
    }

    /// Write the file-store map at `path` holding `rows`.
    fn seed_rows(path: &std::path::Path, rows: &[(&str, String)]) -> bool {
        let seen = crate::jwt::now_unix_seconds();
        let map: std::collections::HashMap<&str, (&str, i64)> = rows
            .iter()
            .map(|(sid, blob)| (*sid, (blob.as_str(), seen)))
            .collect();
        serde_json::to_string(&map).is_ok_and(|json| std::fs::write(path, json).is_ok())
    }

    /// The bytes after the schema tag of `sid`'s row in the file map at `path`.
    fn row_after_tag(path: &std::path::Path, sid: &str) -> Option<Vec<u8>> {
        use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
        let json = std::fs::read_to_string(path).ok()?;
        let map: std::collections::HashMap<String, (String, i64)> =
            serde_json::from_str(&json).ok()?;
        let (blob, _) = map.get(sid)?;
        B64.decode(blob.as_bytes())
            .ok()?
            .get(32..)
            .map(<[u8]>::to_vec)
    }

    /// Whether a fresh `store` still holds a cold row for `sid` that restores.
    async fn cold_row_restores(store: &dyn store::SessionStore<Model, Msg>, sid: &str) -> bool {
        let Some(key) = store::SessionKey::parse(sid) else {
            return false;
        };
        let Ok(claim) = store.claim(key).await else {
            return false;
        };
        let init = || (row_model(0), IpeCmd::None);
        matches!(
            store.get_reconstructing(claim, &init).await,
            store::Rejoin::Restored { .. } | store::Rejoin::Rebuilt { .. }
        )
    }

    /// A page load of `sid` with the extra `cookies`: the sid it answers with and its body.
    async fn reload(router: &axum::Router, sid: &str, cookies: &str) -> (String, String) {
        let resp = send(
            router,
            "GET",
            "/",
            &format!("{}; {cookies}", sid_cookie(sid)),
            "",
        )
        .await;
        let answered = minted_sid(&resp);
        (answered, text(resp).await)
    }

    /// The number of credentials the live session `sid` in `store` holds.
    async fn bound_count(store: &dyn store::SessionStore<Model, Msg>, sid: &str) -> Option<usize> {
        let handle = store.get(sid).await?;
        let bindings = Arc::clone(
            handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .liveness
                .scope
                .bindings(),
        );
        bindings.lock().ok().map(|held| held.len())
    }

    /// A restored row is rechecked against its persisted credentials: it
    /// restores while they stand, and once revoked the row is deleted and the
    /// page load mints a new sid and re-runs `init`.
    #[cfg(feature = "db")]
    #[test]
    #[allow(clippy::expect_used)] // test: a scratch SQLite store that cannot open is a broken test environment, never a pass
    fn restored_row_rechecks_persisted_bindings() {
        run(false, || async {
            let path = scratch_path("restore.db");
            let p = path.to_str().expect("a UTF-8 scratch path");
            let open = || async {
                store::SqliteStore::<Model, Msg>::open_text(p, Duration::from_secs(60), TAG)
                    .await
                    .map(Arc::new)
                    .expect("open the scratch SQLite store")
            };
            let first = open().await;
            let opened = open_session(
                &router_over(first as Arc<dyn store::SessionStore<Model, Msg>>),
                "persist-subject",
                7200,
                "",
            )
            .await;
            assert!(opened.body.contains("authed=true"), "{}", opened.body);
            let second = open().await;
            let (answered, _) = reload(
                &router_over(second as Arc<dyn store::SessionStore<Model, Msg>>),
                &opened.sid,
                &opened.cookies,
            )
            .await;
            assert_eq!(
                answered, opened.sid,
                "a standing credential restores the row"
            );
            assert!(
                crate::revocation::revoke_subject_unannounced("persist-subject".to_owned()).is_ok()
            );
            let third = open().await;
            let (answered, body) = reload(
                &router_over(third as Arc<dyn store::SessionStore<Model, Msg>>),
                &opened.sid,
                &opened.cookies,
            )
            .await;
            assert!(
                !answered.is_empty() && answered != opened.sid,
                "a revoked row is a miss with a new sid"
            );
            assert!(body.contains("authed=false"), "`init` re-ran: {body}");
            let fourth = open().await;
            assert!(
                !cold_row_restores(fourth.as_ref(), &opened.sid).await,
                "the revoked row is deleted"
            );
            let _ = std::fs::remove_file(&path);
        });
    }

    /// Armed, a row without a credential section is a miss with a new sid: a
    /// row an earlier build wrote, and a row this build wrote unarmed.
    #[test]
    fn sectionless_row_when_armed_is_miss_with_new_sid() {
        run_with(false, false, || async {
            let unarmed_path = scratch_path("unarmed.json");
            let opened = open_session(
                &router_over(file_store(&unarmed_path) as Arc<dyn store::SessionStore<Model, Msg>>),
                "sectionless-subject",
                7200,
                "",
            )
            .await;
            assert!(
                row_after_tag(&unarmed_path, &opened.sid)
                    .is_some_and(|rest| rest.first() != Some(&0x00)),
                "an unarmed process writes no section"
            );
            let legacy_path = scratch_path("legacy.json");
            let legacy_sid = new_sid();
            assert!(seed_rows(
                &legacy_path,
                &[(
                    legacy_sid.as_str(),
                    blob(TAG, None, &body_of(&row_model(5)))
                )]
            ));
            crate::revocation::arm_process();
            for (path, sid, cookies) in [
                (&unarmed_path, opened.sid.as_str(), opened.cookies.as_str()),
                (&legacy_path, legacy_sid.as_str(), ""),
            ] {
                let (answered, body) = reload(
                    &router_over(file_store(path) as Arc<dyn store::SessionStore<Model, Msg>>),
                    sid,
                    cookies,
                )
                .await;
                assert!(
                    !answered.is_empty() && answered != sid,
                    "a sectionless row is a miss with a new sid"
                );
                assert!(body.contains("n=0"), "`init` re-ran: {body}");
                assert!(
                    !cold_row_restores(file_store(path).as_ref(), sid).await,
                    "the sectionless row is deleted"
                );
                let _ = std::fs::remove_file(path);
            }
        });
    }

    /// Unarmed, a row without a credential section restores as it always did.
    #[test]
    fn sectionless_row_when_off_restores() {
        run_with(false, false, || async {
            let path = scratch_path("off.json");
            let sid = new_sid();
            assert!(seed_rows(
                &path,
                &[(sid.as_str(), blob(TAG, None, &body_of(&row_model(5))))]
            ));
            let (answered, body) = reload(
                &router_over(file_store(&path) as Arc<dyn store::SessionStore<Model, Msg>>),
                &sid,
                "",
            )
            .await;
            assert_eq!(answered, sid, "the row restores under its sid");
            assert!(body.contains("n=5"), "the persisted model restores: {body}");
            let _ = std::fs::remove_file(&path);
        });
    }

    /// Unarmed, a sectioned row restores with its section skipped unread, and
    /// the next checkpoint writes the row without one.
    #[test]
    fn sectioned_row_when_off_restores_and_skips_section() {
        run_with(false, false, || async {
            let path = scratch_path("offsection.json");
            let sid = new_sid();
            let unreadable = b"not a credential list";
            assert!(seed_rows(
                &path,
                &[(
                    sid.as_str(),
                    blob(TAG, Some(unreadable), &body_of(&row_model(5)))
                )]
            ));
            let (answered, body) = reload(
                &router_over(file_store(&path) as Arc<dyn store::SessionStore<Model, Msg>>),
                &sid,
                "",
            )
            .await;
            assert_eq!(answered, sid, "the row restores under its sid");
            assert!(body.contains("n=5"), "the persisted model restores: {body}");
            assert!(
                row_after_tag(&path, &sid).is_some_and(|rest| rest.first() != Some(&0x00)),
                "the unarmed checkpoint rewrites the row without a section"
            );
            let _ = std::fs::remove_file(&path);
        });
    }

    /// An armed session that bound nothing persists the empty set and restores.
    #[test]
    fn anonymous_armed_session_persists_empty_section() {
        run(false, || async {
            let path = scratch_path("anonymous.json");
            let resp = send(
                &router_over(file_store(&path) as Arc<dyn store::SessionStore<Model, Msg>>),
                "GET",
                "/",
                "",
                "",
            )
            .await;
            let sid = minted_sid(&resp);
            assert!(!sid.is_empty(), "the page load minted a session");
            let empty =
                crate::revocation::encode_bindings(&crate::revocation::SessionBindings::default());
            let mut framed = vec![0x00];
            framed.extend_from_slice(&u16::try_from(empty.len()).unwrap_or(u16::MAX).to_be_bytes());
            framed.extend_from_slice(&empty);
            assert!(
                row_after_tag(&path, &sid).is_some_and(|rest| rest.starts_with(&framed)),
                "the row carries the empty set as a present section"
            );
            let (answered, _) = reload(
                &router_over(file_store(&path) as Arc<dyn store::SessionStore<Model, Msg>>),
                &sid,
                "",
            )
            .await;
            assert_eq!(answered, sid, "the anonymous row restores, never a miss");
            let _ = std::fs::remove_file(&path);
        });
    }

    /// A row rebuilt across an additive Model change keeps its persisted
    /// credentials beside the ones `init` binds, and is a miss with a new sid
    /// once one is revoked or the union passes the bound; a union exactly at
    /// the bound restores.
    #[test]
    fn rebuilt_row_unions_persisted_and_init_bindings() {
        run(false, || async {
            let path = scratch_path("rebuilt.json");
            let kept = new_sid();
            let revoked = new_sid();
            let full = new_sid();
            let at_bound = new_sid();
            let old = old_body_of(&row_model(5));
            let persisted = ["union-persisted".to_owned()];
            let eight: Vec<String> = (0..crate::revocation::MAX_SESSION_CREDENTIALS)
                .map(|n| format!("union-full-{n}"))
                .collect();
            assert!(seed_rows(
                &path,
                &[
                    (
                        kept.as_str(),
                        blob(OLD_TAG, Some(&section_of(&persisted)), &old)
                    ),
                    (
                        revoked.as_str(),
                        blob(
                            OLD_TAG,
                            Some(&section_of(&["union-revoked".to_owned()])),
                            &old
                        )
                    ),
                    (
                        full.as_str(),
                        blob(OLD_TAG, Some(&section_of(&eight)), &old)
                    ),
                    (
                        at_bound.as_str(),
                        blob(OLD_TAG, Some(&section_of(&eight)), &old)
                    ),
                ]
            ));
            assert!(
                crate::revocation::revoke_subject_unannounced("union-revoked".to_owned()).is_ok()
            );
            let store = file_store(&path);
            let router =
                router_over(Arc::clone(&store) as Arc<dyn store::SessionStore<Model, Msg>>);
            let login = format!(
                "sub=union-login; tok={}",
                token("union-login", Some("union-login-jti"), 7200)
            );
            let (answered, body) = reload(&router, &kept, &login).await;
            assert_eq!(answered, kept, "the rebuilt row restores under its sid");
            assert!(
                body.contains("n=5"),
                "the persisted fields are kept: {body}"
            );
            assert_eq!(
                bound_count(store.as_ref(), &kept).await,
                Some(2),
                "the persisted credential and the one `init` bound are both held"
            );
            let (answered, _) = reload(&router, &revoked, "").await;
            assert!(
                !answered.is_empty() && answered != revoked,
                "a revoked persisted credential is a miss with a new sid"
            );
            let (answered, _) = reload(&router, &full, &login).await;
            assert!(
                !answered.is_empty() && answered != full,
                "a union past the bound is a miss with a new sid"
            );
            let (answered, _) = reload(&router, &at_bound, "").await;
            assert_eq!(answered, at_bound, "a union at the bound restores");
            let fresh = file_store(&path);
            assert!(!cold_row_restores(fresh.as_ref(), &revoked).await);
            assert!(!cold_row_restores(fresh.as_ref(), &full).await);
            let _ = std::fs::remove_file(&path);
        });
    }

    /// A Msg whose `update` revokes its own session commits nothing and
    /// dispatches no Cmd, and the Msg queued behind it never runs.
    #[test]
    fn revoking_msg_commits_nothing_and_queued_msg_never_runs() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w2-subject", 7200, "").await;
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            let bumps = BUMPS.load(Ordering::Relaxed);
            let cmds = REVOKED_CMDS.load(Ordering::Relaxed);
            let msg_tx = msg_tx_of(&handle);
            assert!(msg_tx.try_send(Msg::RevokeSelf).is_ok());
            assert!(msg_tx.try_send(Msg::Bump).is_ok());
            assert!(closes_within(&handle, Duration::from_secs(5)).await);
            settle().await;
            let model = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .model
                .clone();
            assert_eq!(model.n, 0, "the revoking Msg's model is never committed");
            assert_eq!(
                REVOKED_CMDS.load(Ordering::Relaxed),
                cmds,
                "the revoking Msg's Cmd is never dispatched"
            );
            assert_eq!(
                BUMPS.load(Ordering::Relaxed),
                bumps,
                "the Msg behind it never reaches `update`"
            );
            assert!(entry_of(&store, &opened.sid).await.is_none());
        });
    }

    /// A Msg for a session whose subject was revoked never reaches `update`.
    #[test]
    fn msg_after_revoke_never_reaches_update() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w2b-subject", 7200, "").await;
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            let bumps = BUMPS.load(Ordering::Relaxed);
            assert!(
                crate::revocation::revoke_subject_unannounced("w2b-subject".to_owned()).is_ok()
            );
            assert!(msg_tx_of(&handle).try_send(Msg::Bump).is_ok());
            assert!(closes_within(&handle, Duration::from_secs(5)).await);
            assert_eq!(
                BUMPS.load(Ordering::Relaxed),
                bumps,
                "`update` never runs for a revoked session"
            );
            assert!(entry_of(&store, &opened.sid).await.is_none());
        });
    }

    /// A URL entry whose route code revokes its own session commits nothing
    /// and dispatches no Cmd.
    #[test]
    fn revoking_entry_commits_nothing() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w2c-subject", 7200, "").await;
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            let scope = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .liveness
                .scope
                .clone();
            let route_entry: RouteEntry<Model, Msg> =
                Arc::new(|model: Model, _path: &route::DecodedPath| {
                    let revoked =
                        crate::revocation::revoke_subject_unannounced(model.sub.clone()).is_ok();
                    route::Entered {
                        model: Model { revoked, ..model },
                        cmd: revoked_cmd(),
                    }
                });
            let path = route::DecodedPath::parse("/other").ok();
            assert!(path.is_some(), "`/other` decodes");
            let Some(path) = path else { return };
            let (reply, replied) = tokio::sync::oneshot::channel();
            let request = EnterRequest {
                path,
                mode: EnterMode::Load,
                reply,
            };
            let dyn_store = Arc::clone(&store) as Arc<dyn store::SessionStore<Model, Msg>>;
            let commit = commit_entry(
                &Arc::downgrade(&handle),
                request,
                &route_entry,
                &unrouted_page_url(),
                &view,
                &dyn_store,
                &scope,
            )
            .await;
            assert!(
                matches!(commit, EntryCommit::SessionGone),
                "the revoking entry ends its session"
            );
            assert!(replied.await.is_err(), "the entry is never answered");
            let model = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .model
                .clone();
            assert!(!model.revoked, "the entered model is never committed");
            assert!(entry_of(&store, &opened.sid).await.is_none());
        });
    }

    /// A checkpoint of a session closed meanwhile undoes its own write, and a
    /// checkpoint of an open session stores it.
    #[test]
    fn checkpoint_never_stores_a_closed_session() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let dyn_store = Arc::clone(&store) as Arc<dyn store::SessionStore<Model, Msg>>;
            let closed = open_session(&router, "w17-closed-subject", 7200, "").await;
            let handle = entry_of(&store, &closed.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .liveness
                .closer
                .send_replace(Liveness::Closed(CloseReason::Ended));
            assert!(matches!(
                store.delete(&closed.sid).await,
                crate::web::Deleted::Removed
            ));
            assert!(matches!(
                checkpoint(&dyn_store, &closed.sid, &handle).await,
                Checkpoint::Closed
            ));
            assert!(
                entry_of(&store, &closed.sid).await.is_none(),
                "a closed session is never stored again"
            );

            let open = open_session(&router, "w17-open-subject", 7200, "").await;
            let handle = entry_of(&store, &open.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            assert!(matches!(
                store.delete(&open.sid).await,
                crate::web::Deleted::Removed
            ));
            assert!(matches!(
                checkpoint(&dyn_store, &open.sid, &handle).await,
                Checkpoint::Stored
            ));
            assert!(entry_of(&store, &open.sid).await.is_some());
        });
    }

    /// A store whose every write lands a row and then answers `Displaced`, as
    /// a write landing after a close's delete emptied its slot, or `Refused`
    /// with `refuse`, as a driver that failed after the statement ran.
    struct LateWrite {
        inner: Store,
        refuse: bool,
        rows: Mutex<std::collections::BTreeSet<String>>,
    }

    impl LateWrite {
        fn rows(&self) -> std::collections::BTreeSet<String> {
            self.rows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    #[async_trait::async_trait]
    impl store::SessionStore<Model, Msg> for LateWrite {
        async fn get(&self, sid: &str) -> Option<store::SessionHandle<Model, Msg>> {
            self.inner.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.inner.admission()
        }
        async fn set(
            &self,
            sid: &str,
            _handle: store::SessionHandle<Model, Msg>,
        ) -> crate::web::Installed {
            self.rows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(sid.to_owned());
            if self.refuse {
                crate::web::Installed::Refused(crate::web::WriteFault::Encode(
                    crate::web::CheckpointRefusal::Model,
                ))
            } else {
                crate::web::Installed::Displaced
            }
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.rows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(sid);
            self.inner.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<store::SessionHandle<Model, Msg>> {
            self.inner.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.inner.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.inner.holds(sid, handle)
        }
    }

    /// A checkpoint of a closed session whose write landed but was answered
    /// displaced or refused still repeats the close's delete, so the row it
    /// wrote never outlives the close; an open displaced handle deletes nothing.
    #[test]
    fn checkpoint_undoes_a_late_write_of_a_closed_session() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            for refuse in [false, true] {
                let subject = if refuse {
                    "late-refused"
                } else {
                    "late-displaced"
                };
                let opened = open_session(&router, subject, 7200, "").await;
                let handle = entry_of(&store, &opened.sid).await;
                assert!(handle.is_some(), "the page load stored a live session");
                let Some(handle) = handle else { return };
                let probe = Arc::new(LateWrite {
                    inner: Store::new(Duration::from_secs(60)),
                    refuse,
                    rows: Mutex::new(std::collections::BTreeSet::new()),
                });
                let dyn_probe = Arc::clone(&probe) as Arc<dyn store::SessionStore<Model, Msg>>;
                let open = checkpoint(&dyn_probe, &opened.sid, &handle).await;
                assert!(
                    matches!(
                        (refuse, open),
                        (false, Checkpoint::Displaced) | (true, Checkpoint::Refused)
                    ),
                    "{open:?}"
                );
                assert_eq!(
                    probe.rows(),
                    std::collections::BTreeSet::from([opened.sid.clone()]),
                    "an open write stays"
                );
                handle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .liveness
                    .closer
                    .send_replace(Liveness::Closed(CloseReason::Ended));
                let closed = checkpoint(&dyn_probe, &opened.sid, &handle).await;
                assert!(matches!(closed, Checkpoint::Closed), "{closed:?}");
                assert!(
                    probe.rows().is_empty(),
                    "the late write of a closed session is deleted"
                );
            }
        });
    }

    /// A memory store that records, at each delete, whether `watched` was already closed.
    struct DeleteProbe {
        inner: Store,
        watched: store::SessionHandle<Model, Msg>,
        closed_at_delete: Mutex<Vec<bool>>,
    }

    #[async_trait::async_trait]
    impl store::SessionStore<Model, Msg> for DeleteProbe {
        async fn get(&self, sid: &str) -> Option<store::SessionHandle<Model, Msg>> {
            self.inner.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.inner.admission()
        }
        async fn set(
            &self,
            sid: &str,
            handle: store::SessionHandle<Model, Msg>,
        ) -> crate::web::Installed {
            self.inner.set(sid, handle).await
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            let closed = self
                .watched
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .liveness
                .closer
                .borrow()
                .closed()
                .is_some();
            self.closed_at_delete
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(closed);
            self.inner.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<store::SessionHandle<Model, Msg>> {
            self.inner.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.inner.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.inner.holds(sid, handle)
        }
    }

    /// Closing a session flips its closer before the store delete runs, so a
    /// racing checkpoint always sees one or the other.
    #[test]
    fn close_session_flips_closer_before_delete() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w18-subject", 7200, "").await;
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            let probe = Arc::new(DeleteProbe {
                inner: Store::new(Duration::from_secs(60)),
                watched: Arc::clone(&handle),
                closed_at_delete: Mutex::new(Vec::new()),
            });
            let dyn_probe = Arc::clone(&probe) as Arc<dyn store::SessionStore<Model, Msg>>;
            close_session(&dyn_probe, &opened.sid, Some(&handle), CloseReason::Revoked).await;
            let seen = probe
                .closed_at_delete
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            assert_eq!(seen, vec![true], "the closer is set when the delete runs");
        });
    }

    /// A session closed twice keeps its first reason: the frame its stream
    /// sends names the close that ended it, never a later one.
    #[test]
    fn a_closed_session_keeps_its_first_reason() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "first-reason", 7200, "").await;
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            let closer = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .liveness
                .closer
                .subscribe();
            let dyn_store = Arc::clone(&store) as Arc<dyn store::SessionStore<Model, Msg>>;
            close_session(
                &dyn_store,
                &opened.sid,
                Some(&handle),
                CloseReason::OverCeiling,
            )
            .await;
            close_session(&dyn_store, &opened.sid, Some(&handle), CloseReason::Revoked).await;
            assert_eq!(
                *closer.borrow(),
                Liveness::Closed(CloseReason::OverCeiling),
                "the first reason stands"
            );
        });
    }

    /// A memory store whose next write revokes `subject`, as a revocation that
    /// returns while a checkpoint write is in flight.
    struct RevokeOnSet {
        inner: Store,
        subject: Mutex<Option<String>>,
    }

    impl RevokeOnSet {
        /// Revoke `subject` at the next write.
        fn arm(&self, subject: &str) {
            *self
                .subject
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(subject.to_owned());
        }

        /// Whether a write has revoked the armed subject.
        fn fired(&self) -> bool {
            self.subject
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_none()
        }
    }

    #[async_trait::async_trait]
    impl store::SessionStore<Model, Msg> for RevokeOnSet {
        async fn get(&self, sid: &str) -> Option<store::SessionHandle<Model, Msg>> {
            self.inner.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.inner.admission()
        }
        async fn set(
            &self,
            sid: &str,
            handle: store::SessionHandle<Model, Msg>,
        ) -> crate::web::Installed {
            let installed = self.inner.set(sid, handle).await;
            let armed = self
                .subject
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(subject) = armed {
                assert!(crate::revocation::revoke_subject_unannounced(subject).is_ok());
            }
            installed
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.inner.delete(sid).await
        }
        async fn web_sessions(&self) -> Vec<store::SessionHandle<Model, Msg>> {
            self.inner.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.inner.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &store::SessionHandle<Model, Msg>) -> bool {
            self.inner.holds(sid, handle)
        }
    }

    /// A revocation that returns while a Msg's checkpoint write is in flight
    /// drops that Msg's Cmd: the commit is already stored, the effect never runs.
    #[test]
    fn revocation_during_checkpoint_dispatches_no_cmd() {
        run(false, || async {
            let store = Arc::new(RevokeOnSet {
                inner: Store::new(Duration::from_secs(60)),
                subject: Mutex::new(None),
            });
            let router =
                router_over(Arc::clone(&store) as Arc<dyn store::SessionStore<Model, Msg>>);
            let opened = open_session(&router, "w19-subject", 7200, "").await;
            let handle = store.get(&opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            settle().await;
            let cmds = REVOKED_CMDS.load(Ordering::Relaxed);
            store.arm("w19-subject");
            assert!(msg_tx_of(&handle).try_send(Msg::Effect).is_ok());
            for _ in 0..200 {
                if store.fired() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            settle().await;
            assert!(
                store.fired(),
                "the Msg's checkpoint write revoked the subject"
            );
            let n = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .model
                .n;
            assert_eq!(n, 1, "the Msg committed before its checkpoint write");
            assert_eq!(
                REVOKED_CMDS.load(Ordering::Relaxed),
                cmds,
                "a Cmd whose session was revoked during its checkpoint is never dispatched"
            );
        });
    }

    /// A Cmd dispatched for a session whose subject is revoked runs nothing,
    /// whichever path hands it over (a Msg, a URL entry, a page load's seed).
    #[test]
    fn run_cmd_for_revoked_session_dispatches_nothing() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w20-subject", 7200, "").await;
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            let scope = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .liveness
                .scope
                .clone();
            let msg_tx = msg_tx_of(&handle);
            let budget = crate::web::budget::SessionCmds::new();
            let cmds = REVOKED_CMDS.load(Ordering::Relaxed);
            run_cmd(revoked_cmd(), &msg_tx, &scope, &budget);
            settle().await;
            let live = REVOKED_CMDS.load(Ordering::Relaxed);
            assert_eq!(live, cmds + 1, "a standing session dispatches its Cmd");
            assert!(
                crate::revocation::revoke_subject_unannounced("w20-subject".to_owned()).is_ok()
            );
            run_cmd(
                IpeCmd::Batch(vec![revoked_cmd(), revoked_cmd()]),
                &msg_tx,
                &scope,
                &budget,
            );
            settle().await;
            assert_eq!(
                REVOKED_CMDS.load(Ordering::Relaxed),
                live,
                "a revoked session dispatches no Cmd"
            );
        });
    }

    /// An idle SSE stream ends once its session's subject is revoked, with no
    /// request arriving to notice.
    #[test]
    fn idle_sse_stream_ends_after_revoke() {
        run(true, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w3-subject", 7200, "").await;
            let stream = send(&router, "GET", "/_ipe/sse", &sid_cookie(&opened.sid), "").await;
            assert_eq!(stream.status(), StatusCode::OK);
            assert!(crate::revocation::revoke_subject("w3-subject".to_owned()).is_ok());
            let ended = tokio::time::timeout(
                RECHECK_COALESCE * 2,
                axum::body::to_bytes(stream.into_body(), usize::MAX),
            )
            .await;
            assert!(ended.is_ok(), "the stream of a revoked session ends");
        });
    }

    /// A session ends when its bound credential's deadline passes, with no
    /// revocation and no request.
    #[test]
    fn session_ends_at_credential_deadline() {
        run(true, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w4-subject", 2, "").await;
            assert!(opened.body.contains("authed=true"), "{}", opened.body);
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            assert!(closes_within(&handle, Duration::from_secs(10)).await);
            assert!(entry_of(&store, &opened.sid).await.is_none());
        });
    }

    /// The SSE and port routes answer a revoked session with session-lost.
    #[test]
    fn sse_and_port_after_revoke_are_session_lost() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let sse = open_session(&router, "w5-sse-subject", 7200, "").await;
            assert!(
                crate::revocation::revoke_subject_unannounced("w5-sse-subject".to_owned()).is_ok()
            );
            let resp = send(&router, "GET", "/_ipe/sse", &sid_cookie(&sse.sid), "").await;
            assert!(
                is_session_lost(resp).await,
                "SSE of a revoked session is lost"
            );

            let port = open_session(&router, "w5-port-subject", 7200, "").await;
            let before = send(&router, "POST", "/_ipe/port", &sid_cookie(&port.sid), "{}").await;
            assert_ne!(
                before.status(),
                StatusCode::NOT_FOUND,
                "a live session is found"
            );
            assert!(
                crate::revocation::revoke_subject_unannounced("w5-port-subject".to_owned()).is_ok()
            );
            let after = send(&router, "POST", "/_ipe/port", &sid_cookie(&port.sid), "{}").await;
            assert!(
                is_session_lost(after).await,
                "a port frame of a revoked session is lost"
            );
        });
    }

    /// The debugger routes answer a revoked session with session-lost.
    #[cfg(feature = "debugger")]
    #[test]
    fn debugger_routes_after_revoke_are_session_lost() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let inspect = open_session(&router, "w5-inspect-subject", 7200, "").await;
            let cookie = sid_cookie(&inspect.sid);
            let before = send(&router, "GET", "/_ipe/debug/inspect", &cookie, "").await;
            assert_eq!(before.status(), StatusCode::OK);
            assert!(
                crate::revocation::revoke_subject_unannounced("w5-inspect-subject".to_owned())
                    .is_ok()
            );
            let after = send(&router, "GET", "/_ipe/debug/inspect", &cookie, "").await;
            assert!(
                is_session_lost(after).await,
                "inspect of a revoked session is lost"
            );

            let export = open_session(&router, "w5-export-subject", 7200, "").await;
            assert!(
                crate::revocation::revoke_subject_unannounced("w5-export-subject".to_owned())
                    .is_ok()
            );
            let resp = send(
                &router,
                "GET",
                "/_ipe/debug/export",
                &sid_cookie(&export.sid),
                "",
            )
            .await;
            assert!(
                is_session_lost(resp).await,
                "export of a revoked session is lost"
            );
        });
    }

    /// The debugger answers carrying a session's message log or model are
    /// `no-store`.
    #[cfg(feature = "debugger")]
    #[test]
    fn debugger_answers_carrying_session_data_are_never_stored() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "debug-cache-subject", 7200, "").await;
            let cookie = sid_cookie(&opened.sid);
            for path in ["/_ipe/debug/export", "/_ipe/debug/inspect"] {
                let resp = send(&router, "GET", path, &cookie, "").await;
                assert_eq!(resp.status(), StatusCode::OK, "{path} answers");
                let cache: Vec<_> = resp
                    .headers()
                    .get_all(header::CACHE_CONTROL)
                    .iter()
                    .map(|v| v.to_str().ok())
                    .collect();
                assert_eq!(cache, [Some("no-store")], "{path} is never stored");
            }
        });
    }

    /// A page load naming a revoked session never rejoins it: it mints a fresh
    /// sid, re-runs `init`, and the old session is gone.
    #[test]
    fn page_live_after_revoke_reinits_with_new_sid() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w6-subject", 7200, "").await;
            assert!(!opened.sid.is_empty());
            assert!(crate::revocation::revoke_subject_unannounced("w6-subject".to_owned()).is_ok());
            let cookies = format!("{}; {}", sid_cookie(&opened.sid), opened.cookies);
            let resp = send(&router, "GET", "/", &cookies, "").await;
            let fresh = minted_sid(&resp);
            let body = text(resp).await;
            assert!(!fresh.is_empty(), "a fresh session is minted");
            assert_ne!(fresh, opened.sid, "the revoked sid is never rejoined");
            assert!(
                body.contains("authed=false"),
                "init re-ran and refused: {body}"
            );
            assert!(entry_of(&store, &opened.sid).await.is_none());
        });
    }

    /// `s` with every comment and string or char literal blanked, newlines kept.
    fn code_only(s: &str) -> String {
        let chars: Vec<char> = s.chars().collect();
        let mut out = String::with_capacity(chars.len());
        let mut i = 0;
        while let Some(&c) = chars.get(i) {
            if let Some(end) = literal_end(&chars, i) {
                let span = chars.get(i..end).unwrap_or_default();
                out.extend(span.iter().map(|&x| if x == '\n' { '\n' } else { ' ' }));
                i = end;
            } else {
                out.push(if c.is_ascii() { c } else { ' ' });
                i += 1;
            }
        }
        out
    }

    /// The end of the comment or literal starting at `i`, if one starts there.
    fn literal_end(chars: &[char], i: usize) -> Option<usize> {
        let at = |k: usize| chars.get(k).copied();
        let len = chars.len();
        let after_ident = i
            .checked_sub(1)
            .and_then(at)
            .is_some_and(|p| p.is_alphanumeric() || p == '_');
        match (at(i)?, at(i + 1)) {
            ('/', Some('/')) => Some((i..len).find(|&k| at(k) == Some('\n')).unwrap_or(len)),
            ('/', Some('*')) => {
                let mut depth = 0_usize;
                let mut k = i;
                while k < len {
                    match (at(k), at(k + 1)) {
                        (Some('/'), Some('*')) => {
                            depth += 1;
                            k += 2;
                        }
                        (Some('*'), Some('/')) => {
                            depth = depth.saturating_sub(1);
                            k += 2;
                            if depth == 0 {
                                return Some(k);
                            }
                        }
                        _ => k += 1,
                    }
                }
                Some(len)
            }
            ('"', _) => {
                let mut k = i + 1;
                loop {
                    match at(k) {
                        None => return Some(len),
                        Some('\\') => k += 2,
                        Some('"') => return Some(k + 1),
                        Some(_) => k += 1,
                    }
                }
            }
            ('r', Some('"' | '#')) if !after_ident => {
                let hashes = (i + 1..len).take_while(|&k| at(k) == Some('#')).count();
                let open = i + 1 + hashes;
                if at(open) != Some('"') {
                    return None;
                }
                let close = (open + 1..len)
                    .find(|&k| at(k) == Some('"') && (1..=hashes).all(|h| at(k + h) == Some('#')));
                Some(close.map_or(len, |k| k + 1 + hashes))
            }
            ('\'', Some('\\')) => (i + 3..len).find(|&k| at(k) == Some('\'')).map(|k| k + 1),
            ('\'', Some(_)) if at(i + 2) == Some('\'') => Some(i + 3),
            _ => None,
        }
    }

    /// `code` with every test-only module, function and impl blanked.
    fn production_only(code: &str) -> String {
        let mut out = code.to_owned();
        let mut from = 0;
        while let Some(at) = code
            .get(from..)
            .and_then(|rest| rest.find("#[cfg("))
            .map(|o| from + o)
        {
            from = at + 1;
            let Some(close) = code
                .get(at..)
                .and_then(|rest| rest.find(")]"))
                .map(|o| at + o)
            else {
                break;
            };
            let predicate = code.get(at + 6..close).unwrap_or_default();
            if !test_only(predicate) {
                continue;
            }
            let mut item = close + 2;
            loop {
                let rest = code.get(item..).unwrap_or_default();
                let trimmed = rest.trim_start();
                item += rest.len() - trimmed.len();
                if !trimmed.starts_with("#[") {
                    break;
                }
                item += trimmed.find(']').map_or(trimmed.len(), |o| o + 1);
            }
            let head = code.get(item..).unwrap_or_default();
            let head = ["pub(crate) ", "pub(super) ", "pub ", "async "]
                .iter()
                .fold(head, |h, prefix| h.strip_prefix(prefix).unwrap_or(h));
            if !["mod ", "fn ", "impl"]
                .iter()
                .any(|kw| head.starts_with(kw))
            {
                continue;
            }
            let Some(open) = code
                .get(item..)
                .and_then(|rest| rest.find('{'))
                .map(|o| item + o)
            else {
                break;
            };
            let end = matching_brace(code, open);
            let blanked: String = code
                .get(at..end)
                .unwrap_or_default()
                .chars()
                .map(|c| if c == '\n' { '\n' } else { ' ' })
                .collect();
            out.replace_range(at..end, &blanked);
            from = end;
        }
        out
    }

    /// Whether a `cfg` predicate holds only under `test`: `test` itself, or an
    /// `all(..)` with `test` among its top-level terms.
    fn test_only(predicate: &str) -> bool {
        let predicate = predicate.trim();
        if predicate == "test" {
            return true;
        }
        let Some(terms) = predicate
            .strip_prefix("all(")
            .and_then(|rest| rest.strip_suffix(')'))
        else {
            return false;
        };
        let mut depth = 0_usize;
        let mut start = 0;
        let mut found = false;
        for (k, c) in terms.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    found |= terms.get(start..k).is_some_and(|t| t.trim() == "test");
                    start = k + 1;
                }
                _ => {}
            }
        }
        found || terms.get(start..).is_some_and(|t| t.trim() == "test")
    }

    /// Every position in `code` of a `receiver.method(` call, whitespace allowed
    /// around the dot.
    fn calls(code: &str, receiver: &str, method: &str) -> Vec<usize> {
        let call = format!("{method}(");
        code.match_indices(call.as_str())
            .filter_map(|(pos, _)| {
                let head = code
                    .get(..pos)?
                    .trim_end()
                    .strip_suffix('.')?
                    .trim_end()
                    .strip_suffix(receiver)?;
                let bounded = head
                    .chars()
                    .next_back()
                    .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
                bounded.then_some(pos)
            })
            .collect()
    }

    /// The enclosing named function of every `receiver.method(` call in `code`.
    fn call_owners(
        code: &str,
        bodies: &[(String, std::ops::Range<usize>)],
        receiver: &str,
        method: &str,
    ) -> Vec<Option<String>> {
        calls(code, receiver, method)
            .into_iter()
            .map(|pos| enclosing_fn(bodies, pos))
            .collect()
    }

    /// The scan helpers find calls across line breaks and blank every
    /// test-only `cfg` form.
    #[test]
    fn scan_helpers_see_through_layout() {
        let code =
            "fn a() { st.store\n    .get(x); store . set(y); restore.get(z); store.try_get(w); }";
        assert_eq!(calls(code, "store", "get").len(), 1);
        assert_eq!(calls(code, "store", "set").len(), 1);
        assert!(test_only("test"));
        assert!(test_only("all(test, feature = \"server\")"));
        assert!(test_only("all(feature = \"server\", test)"));
        assert!(!test_only("all(not(test), feature = \"server\")"));
        assert!(!test_only("feature = \"server\""));
        let blanked =
            production_only("#[cfg(all(feature = \"web\", test))]\nmod t { fn x() {} }\nfn y() {}");
        assert!(!blanked.contains("fn x"), "{blanked}");
        assert!(blanked.contains("fn y"), "{blanked}");
    }

    /// The index just past the brace closing the one at `open`.
    fn matching_brace(code: &str, open: usize) -> usize {
        let mut depth = 0_usize;
        for (k, b) in code.bytes().enumerate().skip(open) {
            match b {
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return k + 1;
                    }
                }
                _ => {}
            }
        }
        code.len()
    }

    /// Every named function in `code` with the span of its body.
    fn fn_bodies(code: &str) -> Vec<(String, std::ops::Range<usize>)> {
        let bytes = code.as_bytes();
        let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        let mut bodies = Vec::new();
        let mut stack: Vec<Option<(String, usize)>> = Vec::new();
        let mut pending: Option<String> = None;
        let mut nest = 0_i64;
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            let word_start = i
                .checked_sub(1)
                .and_then(|p| bytes.get(p))
                .is_none_or(|p| !ident(*p));
            if word_start && code.get(i..).is_some_and(|rest| rest.starts_with("fn ")) {
                let name: String = code
                    .get(i + 3..)
                    .unwrap_or_default()
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    pending = Some(name);
                    nest = 0;
                }
                i += 3;
                continue;
            }
            match b {
                b'(' | b'[' => nest += 1,
                b')' | b']' => nest -= 1,
                b';' if nest == 0 => pending = None,
                b'{' => stack.push(pending.take().map(|name| (name, i))),
                b'}' => {
                    if let Some(Some((name, start))) = stack.pop() {
                        bodies.push((name, start..i + 1));
                    }
                }
                _ => {}
            }
            i += 1;
        }
        bodies
    }

    /// The innermost named function whose body holds `pos`.
    fn enclosing_fn(bodies: &[(String, std::ops::Range<usize>)], pos: usize) -> Option<String> {
        bodies
            .iter()
            .filter(|(_, span)| span.contains(&pos))
            .min_by_key(|(_, span)| span.len())
            .map(|(name, _)| name.clone())
    }

    /// The whitespace-free body of the one production function named `name`.
    fn sole_body(code: &str, bodies: &[(String, std::ops::Range<usize>)], name: &str) -> String {
        let named: Vec<_> = bodies.iter().filter(|(n, _)| n == name).collect();
        assert_eq!(named.len(), 1, "one `{name}` in production code");
        named
            .first()
            .and_then(|(_, span)| code.get(span.clone()))
            .unwrap_or_default()
            .split_whitespace()
            .collect()
    }

    /// Every serialization of a session's tree is stamped with its nonce.
    ///
    /// An unstamped render, and a replaced render history that would carry
    /// other keys, appear only in the static SSR fn that serves no session,
    /// and the keys are minted at exactly one site.
    #[test]
    fn session_serialization_is_stamped() {
        let code = production_only(&code_only(include_str!("mod.rs")));
        let bodies = fn_bodies(&code);
        let mut owners = std::collections::BTreeSet::new();
        let mut sites = 0_usize;
        for marker in ["render_html(", "RenderCtx::Unstamped", ".rendered ="] {
            for (pos, _) in code.match_indices(marker) {
                let bounded = marker.starts_with('.')
                    || code
                        .get(..pos)
                        .and_then(|head| head.chars().next_back())
                        .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
                if bounded {
                    sites += 1;
                    owners.insert(enclosing_fn(&bodies, pos));
                }
            }
        }
        assert!(sites >= 1, "the static SSR render is found");
        assert_eq!(
            owners,
            std::collections::BTreeSet::from([Some("web_render_static".to_owned())]),
            "an unstamped render or a replaced render history serves no session"
        );
        let mints = code.matches("SessionKeys::mint(").count();
        assert_eq!(mints, 1, "a session's keys are minted at one site");
    }

    /// A sid draw that yields no entropy is an error, never a sid, and no
    /// production path mints an id through a generator that panics instead.
    #[test]
    fn sid_mint_refuses_without_entropy() {
        use crate::entropy::EntropyError;
        assert_eq!(super::sid_from(|_| Err(EntropyError)), Err(EntropyError));
        let sid = super::sid_from(|bits| {
            bits.fill(0xa5);
            Ok(())
        });
        assert_eq!(sid, Ok("a5".repeat(16)));
        let parsed = sid
            .as_deref()
            .ok()
            .and_then(crate::web::store::SessionKey::parse);
        assert!(parsed.is_some(), "a minted sid is a session key");
        let code = production_only(&code_only(include_str!("mod.rs")));
        assert!(
            code.contains("fn minted_sid(") && !code.contains("fn new_sid("),
            "the scan sees the production mint and not the test fixture"
        );
        assert_eq!(
            code.matches("sid_from(").count(),
            2,
            "a production sid is drawn only through the fallible `sid_from`"
        );
        assert!(!code.contains("new_v4"), "an id mint panics on no entropy");
    }

    /// Every task a Cmd dispatch spawns runs in the session's scope, every
    /// dispatch re-proves the session first, and a sid becomes a live entry
    /// only through the resolver.
    #[test]
    fn cmd_dispatch_spawns_are_session_scoped() {
        let code = production_only(&code_only(include_str!("mod.rs")));
        let bodies = fn_bodies(&code);
        let body = sole_body(&code, &bodies, "dispatch_cmd");
        let spawns = body.matches("spawn").count();
        let scoped = body.matches("scope.clone().scoped(asyncmove{").count();
        assert!(scoped >= 1, "`dispatch_cmd` spawns its Perform task");
        assert_eq!(
            spawns, scoped,
            "every task `dispatch_cmd` spawns is session-scoped"
        );
        assert!(
            body.contains("IpeCmd::Perform(body)=>matchcmd_admission::admit(body,cmds){")
                && body.contains("cmd_admission::Admit::Run(cmd)=>"),
            "`dispatch_cmd` starts a Perform only under an admitted Cmd unit: {body}"
        );
        let web_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/web");
        let mut pending = vec![web_dir];
        let mut destructures = Vec::new();
        while let Some(dir) = pending.pop() {
            // An unreadable directory or file fails the scan: a source it
            // cannot read is never counted as one without the destructure.
            let entries =
                std::fs::read_dir(&dir).expect("the scan lists every directory of `web/`");
            for path in entries.map(|e| e.expect("the scan reads every entry of `web/`").path()) {
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&path)
                        .expect("the scan reads every source file of `web/`");
                    let stripped: String = production_only(&code_only(&text))
                        .split_whitespace()
                        .collect();
                    destructures.extend(
                        stripped
                            .matches("IpeCmd::Perform(")
                            .map(|_| path.file_name().map(std::ffi::OsStr::to_os_string)),
                    );
                }
            }
        }
        assert_eq!(
            destructures,
            vec![Some(std::ffi::OsString::from("mod.rs"))],
            "`IpeCmd::Perform` is taken apart at one production site in `web/`"
        );
        let gate = sole_body(&code, &bodies, "run_cmd");
        let recheck = gate.find("ifrecheck_scope(scope,None)==Standing::Revoked{return;}");
        let dispatch = gate.find("dispatch_cmd(cmd,tx,scope,cmds)");
        assert!(
            recheck.is_some_and(|r| dispatch.is_some_and(|d| r < d)) && !gate.contains("spawn"),
            "`run_cmd` re-proves the session before it dispatches: {gate}"
        );
        let dispatchers: Vec<_> = code
            .match_indices("dispatch_cmd(")
            .filter(|(pos, _)| {
                code.get(..*pos)
                    .and_then(|head| head.chars().next_back())
                    .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
            })
            .map(|(pos, _)| enclosing_fn(&bodies, pos))
            .collect();
        assert!(
            dispatchers
                .iter()
                .all(|o| matches!(o.as_deref(), Some("run_cmd" | "dispatch_cmd"))),
            "a Cmd is dispatched only through the re-proving `run_cmd`: {dispatchers:?}"
        );

        let owners = call_owners(&code, &bodies, "store", "get");
        let resolver = owners
            .iter()
            .filter(|o| o.as_deref() == Some("lookup_session"))
            .count();
        assert_eq!(resolver, 1, "the resolver reads the store once");
        assert!(
            owners
                .iter()
                .all(|o| matches!(o.as_deref(), Some("lookup_session" | "serve_page"))),
            "a live entry is read only by the resolver and the page rejoin it admits: {owners:?}"
        );

        let rejoins = call_owners(&code, &bodies, "store", "get_reconstructing");
        assert!(
            !rejoins.is_empty() && rejoins.iter().all(|o| o.as_deref() == Some("serve_page")),
            "a session is reconstructed only by the page rejoin: {rejoins:?}"
        );
        let writes = call_owners(&code, &bodies, "store", "set");
        let checkpoints = writes
            .iter()
            .filter(|o| o.as_deref() == Some("checkpoint"))
            .count();
        assert_eq!(checkpoints, 1, "one checkpoint writes a session back");
        assert!(
            writes
                .iter()
                .all(|o| matches!(o.as_deref(), Some("checkpoint" | "serve_page"))),
            "an open session is written back only through the checkpoint: {writes:?}"
        );
        let sweeps = call_owners(&code, &bodies, "store", "web_sessions");
        assert!(
            sweeps.iter().all(|o| matches!(
                o.as_deref(),
                Some(
                    "push_reload_to_web_sessions"
                        | "watch_status_handler"
                        | "apply_literal_patch_to_web_sessions"
                )
            )),
            "a sweep over live sessions sends a fixed frame or re-proves first: {sweeps:?}"
        );
        let patch_sweep: String = bodies
            .iter()
            .filter(|(name, _)| name == "apply_literal_patch_to_web_sessions")
            .filter_map(|(_, span)| code.get(span.clone()))
            .collect();
        assert!(
            patch_sweep.contains("recheck_scope("),
            "the sweep that runs `view` re-proves each session first"
        );
    }

    /// Every task that can touch the session store runs under a unit of shutdown work.
    #[test]
    fn store_tasks_hold_shutdown_work() {
        let code = production_only(&code_only(include_str!("mod.rs")));
        let bodies = fn_bodies(&code);
        let page = sole_body(&code, &bodies, "serve_page");
        let taken =
            page.find("letdrain=crate::server::shutdown::drain();letOk(work)=drain.work()else{");
        let commit = page.find("under_work(work,asyncmove{");
        let write = page.find("store.set(");
        assert!(
            taken.is_some_and(|t| commit.is_some_and(|c| t < c))
                && commit.is_some_and(|c| write.is_some_and(|w| c < w)),
            "the page mint takes its unit from the shutdown and writes the store only inside it: {page}"
        );
        let sweeps = call_owners(&code, &bodies, "store", "sweep");
        assert!(
            !sweeps.is_empty()
                && sweeps
                    .iter()
                    .all(|o| o.as_deref() == Some("sweep_sessions")),
            "only the sweep loop sweeps the store: {sweeps:?}"
        );
        let sweeper = sole_body(&code, &bodies, "sweep_sessions");
        assert!(
            sweeper.contains("under_work(work,store.sweep())"),
            "each sweep runs under a unit of work: {sweeper}"
        );
        let driver = sole_body(&code, &bodies, "drive_session");
        assert!(
            driver.matches("turn_work(&drain)").count() == 4,
            "each driver turn (Msg, event, entry, revoked close) takes a unit of work: {driver}"
        );
        let dispatch = sole_body(&code, &bodies, "dispatch_cmd");
        assert!(
            dispatch.contains("finished_line(") && !dispatch.contains(".is_err()"),
            "`dispatch_cmd` matches a finished Cmd's delivery explicitly: {dispatch}"
        );
    }

    /// A `Perform` task's `verifyToken` binds to the session that ran the Cmd.
    #[test]
    fn perform_task_verify_binds_to_its_session() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let task_token = token("w10-subject", Some("w10-task-jti"), 7200);
            let extra = format!("; ttok={task_token}");
            let opened = open_session(&router, "w10-subject", 7200, &extra).await;
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            let msg_tx = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .msg_tx
                .clone();
            assert!(msg_tx.try_send(Msg::RunTask).is_ok());
            let mut task_ok = None;
            for _ in 0..200 {
                task_ok = handle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .model
                    .task_ok;
                if task_ok.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                task_ok,
                Some(true),
                "the task's verify ran in the session scope"
            );
            let scope = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .liveness
                .scope
                .clone();
            let bound = scope
                .bindings()
                .lock()
                .is_ok_and(|held| held.binds_session("w10-task-jti"));
            assert!(bound, "the task's credential is bound to its session");
        });
    }

    /// A burst of revocations costs an open session at most two rechecks.
    #[test]
    fn revocation_burst_is_coalesced() {
        run(true, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let opened = open_session(&router, "w12-subject", 7200, "").await;
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            let rechecks = Arc::clone(
                &handle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .liveness
                    .rechecks,
            );
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            for n in 0..512 {
                assert!(crate::revocation::revoke_subject(format!("w12-other-{n}")).is_ok());
                tokio::task::yield_now().await;
            }
            tokio::time::sleep(RECHECK_COALESCE * 3).await;
            let ran = rechecks.load(Ordering::Relaxed);
            assert!(
                (1..=2).contains(&ran),
                "a burst costs one or two rechecks, ran {ran}"
            );
            assert!(
                entry_of(&store, &opened.sid).await.is_some(),
                "other subjects' revocations leave the session live"
            );
        });
    }

    /// `verifyToken` in `view` binds to the session it renders for.
    #[test]
    fn verify_token_in_view_binds_not_unscoped() {
        run(false, || async {
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let view_token = token("w13-subject", Some("w13-view-jti"), 7200);
            let extra = format!("; vtok={view_token}");
            let opened = open_session(&router, "w13-subject", 7200, &extra).await;
            assert!(opened.body.contains("view-authed"), "{}", opened.body);
            let handle = entry_of(&store, &opened.sid).await;
            assert!(handle.is_some(), "the page load stored a live session");
            let Some(handle) = handle else { return };
            let scope = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .liveness
                .scope
                .clone();
            let bound = scope
                .bindings()
                .lock()
                .is_ok_and(|held| held.binds_session("w13-view-jti"));
            assert!(bound, "the view's credential is bound to its session");
        });
    }

    /// A `Web` app under an armed `Server` route enforces the gate: a token
    /// with no session id is refused, a revoked session ends.
    #[test]
    fn mounted_web_under_armed_server_route_enforces() {
        run(false, || async {
            assert!(matches!(
                crate::revocation::process_mode(),
                crate::app_config::RevocationMode::Store
            ));
            let store = Arc::new(Store::new(Duration::from_secs(60)));
            let router = make_router(&store);
            let no_jti = format!("sub=w16-subject; tok={}", token("w16-subject", None, 7200));
            let refused = text(send(&router, "GET", "/", &no_jti, "").await).await;
            assert!(
                refused.contains("authed=false"),
                "a token with no jti is refused: {refused}"
            );
            let opened = open_session(&router, "w16-subject", 7200, "").await;
            assert!(opened.body.contains("authed=true"), "{}", opened.body);
            assert!(
                crate::revocation::revoke_subject_unannounced("w16-subject".to_owned()).is_ok()
            );
            let after = send(
                &router,
                "POST",
                "/_ipe/event",
                &sid_cookie(&opened.sid),
                "{}",
            )
            .await;
            assert!(is_session_lost(after).await, "a revoked session is lost");
        });
    }
}

#[cfg(all(test, feature = "web"))]
mod web_static_mount_tests {
    //! A `Web` app's `/static` mount re-bases the listener's parse as every
    //! `Server` mount does.

    use super::web_static_mount;

    /// Serve `uri` through the `Web` static mount over a directory holding
    /// `hello.txt`, behind the listener.
    #[allow(clippy::expect_used)] // test: fixture writes and a fixed request
    async fn serve(uri: &str) -> axum::http::StatusCode {
        use tower::ServiceExt;
        let dir = crate::scratch_core::test_temp_root().join(format!(
            "ipe-web-static-{}-{}",
            std::process::id(),
            uri.len()
        ));
        std::fs::create_dir_all(&dir).expect("temp static dir");
        std::fs::write(dir.join("hello.txt"), "hi").expect("static fixture file");
        let mount = web_static_mount(dir.clone()).expect("`/static` is a mount base");
        let app = crate::server::behind_listener(
            crate::server::RouteTable::new()
                .nest_served("/static", mount)
                .into_served(|router| router),
        );
        let wire = axum::http::Request::builder()
            .method("GET")
            .uri(uri)
            .body(axum::body::Body::empty())
            .expect("test request builds");
        let status = match app.oneshot(wire).await {
            Ok(r) => r.status(),
            Err(e) => match e {},
        };
        let _ = std::fs::remove_dir_all(&dir);
        status
    }

    /// Prove the refusal: a rest led by an empty segment reaches no file,
    /// while the file itself is served.
    #[tokio::test]
    async fn web_static_mount_refuses_a_rest_led_by_an_empty_segment() {
        assert_eq!(serve("/static/hello.txt").await, axum::http::StatusCode::OK);
        for uri in ["/static//hello.txt", "/static///hello.txt"] {
            assert_eq!(serve(uri).await, axum::http::StatusCode::NOT_FOUND, "{uri}");
        }
    }
}

#[cfg(all(test, feature = "web"))]
mod page_csrf_mint_tests {
    //! The page GET's CSRF token is reused or minted, and a refused mint is a 503.

    use super::page_csrf_token;
    use crate::entropy::EntropyError;
    use std::cell::Cell;

    /// A page GET with no cookie and a failing mint answers 503 with
    /// `Retry-After: 1` and sets no cookie.
    #[test]
    fn page_csrf_mint_failure_is_503() {
        let headers = axum::http::HeaderMap::new();
        let refused = page_csrf_token(&headers, &crate::encoding::MountBase::root(), || {
            Err(EntropyError)
        });
        assert!(refused.is_err(), "a refused mint yields no token");
        let Err(resp) = refused else { return };
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert!(resp.headers().get(axum::http::header::SET_COOKIE).is_none());
    }

    /// A well-formed cookie token is reused and the mint is never called.
    #[test]
    #[allow(clippy::expect_used)] // test: a fixed ASCII cookie header
    fn page_csrf_reuses_a_well_formed_cookie_without_minting() {
        let token = "ab".repeat(32);
        let name = super::csrf::csrf_cookie_name_for(&crate::encoding::MountBase::root());
        let mut headers = axum::http::HeaderMap::new();
        let cookie = format!("{}={token}", name.as_str());
        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_str(&cookie).expect("an ASCII cookie header"),
        );
        let mints = Cell::new(0_u32);
        let reused = page_csrf_token(&headers, &crate::encoding::MountBase::root(), || {
            mints.set(mints.get() + 1);
            Err(EntropyError)
        });
        assert_eq!(reused.ok(), Some(token));
        assert_eq!(mints.get(), 0, "a reused token draws nothing");
    }
}

#[cfg(all(
    test,
    feature = "web",
    feature = "debugger",
    not(target_arch = "wasm32")
))]
mod session_history_charge_tests {
    use super::*;
    use tokio::sync::mpsc::channel;

    #[derive(Clone, Debug)]
    enum ChargeMsg {
        Measurable,
        Unmeasurable,
    }

    impl RetainedBytes for ChargeMsg {
        fn retained_bytes(&self) -> Option<Bytes> {
            match self {
                Self::Measurable => Bytes::inline::<Self>(),
                Self::Unmeasurable => None,
            }
        }
    }

    fn entry_after(msg: ChargeMsg) -> SessionEntry<i64, ChargeMsg> {
        let (tx, _rx) = channel::<ChargeMsg>(1);
        let tree: Html<ChargeMsg> = Html::HText(String::new());
        let mut history =
            crate::debugger::RecordBuffer::measured(0_i64, crate::debugger::DEFAULT_HISTORY_CAP);
        history.record(msg, 1, &|_msg, model| (model, IpeCmd::None));
        SessionEntry {
            model: 1,
            rendered: Rendered::first(SessionKeys::distinct(), tree, PageUrl::Unrouted),
            tabs: TabSeqs::default(),
            seq: 0,
            sse_tx: None,
            msg_tx: tx,
            event_tx: tokio::sync::mpsc::channel(1).0,
            entered_path: None,
            enter_tx: tokio::sync::mpsc::channel(1).0,
            history,
            debug_cursor: None,
            liveness: SessionLiveness::default(),
            charge: budget::Charge::detached(),
            cmds: Arc::new(budget::SessionCmds::new()),
            port_life: None,
        }
    }

    // Refusal: a resident history step with no measure fails the session's
    // recharge closed, at its own ceiling.
    #[test]
    fn an_unmeasured_history_step_refuses_the_recharge() {
        let mut entry = entry_after(ChargeMsg::Unmeasurable);
        assert_eq!(entry.resident_bytes(), None);
        assert_eq!(entry.recharge_resident(), Err(budget::OverBudget::Session));

        let mut entry = entry_after(ChargeMsg::Measurable);
        assert!(entry.resident_bytes().is_some());
        assert_eq!(entry.recharge_resident(), Ok(()));
    }
}

#[cfg(all(test, feature = "web"))]
mod shutdown_work_tests {
    use super::*;
    use crate::server::shutdown::{self, Armed, Drain};
    use crate::web::store::{MemoryStore, SessionHandle, SessionStore};
    use std::time::Duration;

    /// How long a test waits for any one event before it fails.
    const BUDGET: Duration = Duration::from_secs(5);

    /// A memory store whose `set` and `sweep` each wait for the test's release.
    struct GatedStore {
        inner: MemoryStore<i64, i64>,
        sets: AtomicUsize,
        sweeps: AtomicUsize,
        entered: tokio::sync::Notify,
        release: tokio::sync::Semaphore,
    }

    impl GatedStore {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: MemoryStore::new(Duration::from_secs(60)),
                sets: AtomicUsize::new(0),
                sweeps: AtomicUsize::new(0),
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Semaphore::new(0),
            })
        }

        async fn released(&self) {
            self.entered.notify_one();
            if let Ok(permit) = self.release.acquire().await {
                permit.forget();
            }
        }
    }

    #[async_trait::async_trait]
    impl SessionStore<i64, i64> for GatedStore {
        async fn get(&self, sid: &str) -> Option<SessionHandle<i64, i64>> {
            self.inner.get(sid).await
        }
        fn admission(&self) -> &store::SidAdmission {
            self.inner.admission()
        }
        async fn set(&self, sid: &str, handle: SessionHandle<i64, i64>) -> crate::web::Installed {
            self.sets.fetch_add(1, Ordering::SeqCst);
            self.released().await;
            self.inner.set(sid, handle).await
        }
        async fn delete(&self, sid: &str) -> crate::web::Deleted {
            self.inner.delete(sid).await
        }
        async fn sweep(&self) -> Result<(), crate::web::WriteFault> {
            self.sweeps.fetch_add(1, Ordering::SeqCst);
            self.released().await;
            self.inner.sweep().await
        }
        async fn web_sessions(&self) -> Vec<SessionHandle<i64, i64>> {
            self.inner.web_sessions().await
        }
        async fn evict_unconnected(&self, need: crate::retained::Bytes) -> crate::retained::Bytes {
            self.inner.evict_unconnected(need).await
        }
        fn holds(&self, sid: &str, handle: &SessionHandle<i64, i64>) -> bool {
            self.inner.holds(sid, handle)
        }
    }

    /// A fresh armed shutdown owner with a long grace.
    fn owner() -> (Armed, Sender<shutdown::Signal>) {
        shutdown::tests::armed_with(
            shutdown::ShutdownPlan::bare("test"),
            Duration::from_secs(30),
            Arc::new(std::sync::atomic::AtomicI32::new(0)),
        )
    }

    /// Resolve once `drain`'s owner has closed.
    async fn closed(drain: &Drain) {
        loop {
            if let Ok(work) = drain.work()
                && open_work(work).await.is_none()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// A session driven by `drive_session` under `drain`, its Msg sender and the driver task.
    ///
    /// `update` adds the Msg to the model and counts itself in `applied`.
    #[allow(clippy::panic)] // test helper: a fresh budget's sink always yields its owner
    fn spawn_driver(
        store: Arc<GatedStore>,
        drain: Drain,
        applied: Arc<AtomicUsize>,
    ) -> (
        SessionHandle<i64, i64>,
        Sender<i64>,
        crate::threads::raw_for_tests::RawJoin<()>,
    ) {
        let scope = pubsub::SessionScope::new(new_sid());
        let (msg_tx, msg_rx) = mpsc::channel::<i64>(8);
        let (event_tx, event_rx) = mpsc::channel::<QueuedEvent<i64>>(1);
        let (enter_tx, enter_rx) = mpsc::channel::<EnterRequest>(1);
        let cmds = Arc::new(budget::SessionCmds::new());
        let Ok(cmd_ends) = cmds.ends().owner() else {
            panic!("a fresh budget's sink has no owner");
        };
        let entry = Arc::new(Mutex::new(SessionEntry {
            model: 0_i64,
            rendered: Rendered::first(
                SessionKeys::distinct(),
                Html::HText(String::new()),
                PageUrl::Unrouted,
            ),
            tabs: TabSeqs::default(),
            seq: 0,
            sse_tx: None,
            msg_tx: msg_tx.clone(),
            event_tx,
            entered_path: None,
            enter_tx,
            #[cfg(feature = "debugger")]
            history: crate::debugger::RecordBuffer::measured(
                0_i64,
                crate::debugger::DEFAULT_HISTORY_CAP,
            ),
            #[cfg(feature = "debugger")]
            debug_cursor: None,
            liveness: SessionLiveness::new(scope.clone()),
            charge: budget::Charge::detached(),
            cmds: Arc::clone(&cmds),
            port_life: None,
        }));
        let update = Arc::new(move |msg: i64, model: i64| {
            applied.fetch_add(1, Ordering::SeqCst);
            (model.saturating_add(msg), IpeCmd::None)
        });
        let view = Arc::new(|model: i64| Html::HText(model.to_string()));
        let subs = Arc::new(|_model: i64| IpeSub::None);
        let route_entry: RouteEntry<i64, i64> =
            Arc::new(|model: i64, _path: &route::DecodedPath| route::Entered {
                model,
                cmd: IpeCmd::None,
            });
        let store: Arc<dyn SessionStore<i64, i64>> = store;
        let port_lease = crate::js_port::SessionId::parse(scope.sid())
            .and_then(|s| crate::js_port::session_open(&s));
        entry.lock().unwrap_or_else(|e| e.into_inner()).port_life =
            port_lease.as_ref().map(crate::js_port::PortLease::life);
        let driver = crate::threads::raw_for_tests::spawn(drive_session(
            Arc::downgrade(&entry),
            msg_rx,
            msg_tx.clone(),
            event_rx,
            enter_rx,
            update,
            view,
            subs,
            route_entry,
            unrouted_page_url(),
            store,
            scope,
            Arc::clone(&cmds),
            cmd_ends,
            RevocationWatch::subscribe(),
            drain,
            port_lease,
            SessionSlot {
                count: Arc::new(AtomicUsize::new(1)),
            },
        ));
        (entry, msg_tx, driver)
    }

    fn model_of(entry: &SessionHandle<i64, i64>) -> i64 {
        entry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .model
    }

    /// A turn running at the close holds it until its checkpoint is written, and a later Msg never runs.
    #[tokio::test]
    async fn a_driver_turn_at_closing_writes_its_checkpoint_then_ends() {
        let (armed, _signals) = owner();
        let probe = armed.drain();
        let store = GatedStore::new();
        let applied = Arc::new(AtomicUsize::new(0));
        let (entry, msg_tx, driver) =
            spawn_driver(Arc::clone(&store), armed.drain(), Arc::clone(&applied));
        assert!(msg_tx.try_send(1).is_ok());
        let reached = tokio::time::timeout(BUDGET, store.entered.notified()).await;
        assert!(reached.is_ok(), "the turn reaches its checkpoint write");
        assert_eq!(armed.work_in_flight(), 1, "the turn holds one unit of work");
        let cancel = crate::threads::raw_for_tests::spawn(async move {
            let _settled = armed.cancel_work().await;
            armed
        });
        assert!(tokio::time::timeout(BUDGET, closed(&probe)).await.is_ok());
        assert!(msg_tx.try_send(2).is_ok());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !cancel.is_finished(),
            "the close waits for the turn's checkpoint write"
        );
        store.release.add_permits(1);
        let settled = tokio::time::timeout(BUDGET, cancel).await;
        assert!(
            matches!(settled, Ok(Ok(ref owner)) if owner.work_in_flight() == 0),
            "the close ends once the turn is done"
        );
        let ended = tokio::time::timeout(BUDGET, driver).await;
        assert!(
            matches!(ended, Ok(Ok(()))),
            "the driver ends after the closing turn"
        );
        assert_eq!(
            applied.load(Ordering::SeqCst),
            1,
            "the later Msg never runs"
        );
        assert_eq!(store.sets.load(Ordering::SeqCst), 1, "one checkpoint write");
        assert_eq!(model_of(&entry), 1, "the closing turn's model is committed");
    }

    /// A session Cmd that trips ends its session typed `Ended`, and its driver.
    #[tokio::test]
    async fn a_tripping_session_cmd_ends_its_session() {
        async fn trips() -> crate::IpeResult<crate::IpeError, i64> {
            crate::core::trip(crate::core::RuntimeTrip::RecursionLimit)
        }
        let (armed, _signals) = owner();
        let store = GatedStore::new();
        let applied = Arc::new(AtomicUsize::new(0));
        let (entry, msg_tx, driver) = spawn_driver(Arc::clone(&store), armed.drain(), applied);
        let (cmds, mut closer) = {
            let e = entry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (Arc::clone(&e.cmds), e.liveness.closer.subscribe())
        };
        let tripping: crate::core::IpeTask<crate::IpeError, i64> = Box::pin(trips());
        dispatch_cmd(
            crate::tea::cmd_perform(tripping, |_| 0_i64),
            &msg_tx,
            &pubsub::SessionScope::new(new_sid()),
            &cmds,
        );
        let closed = tokio::time::timeout(
            BUDGET,
            closer.wait_for(|l| matches!(l.closed(), Some(CloseReason::Ended))),
        )
        .await;
        assert!(
            matches!(closed, Ok(Ok(_))),
            "the Cmd's trip reaches the driver, which ends the session"
        );
        let ended = tokio::time::timeout(BUDGET, driver).await;
        assert!(
            matches!(ended, Ok(Ok(()))),
            "the driver ends with its session"
        );
    }

    /// A Msg a parked driver takes after the close ends it before `update` or a checkpoint runs.
    #[tokio::test]
    async fn a_msg_after_closing_ends_the_driver_unapplied() {
        let (armed, _signals) = owner();
        let store = GatedStore::new();
        let applied = Arc::new(AtomicUsize::new(0));
        let (entry, msg_tx, driver) =
            spawn_driver(Arc::clone(&store), armed.drain(), Arc::clone(&applied));
        let _settled = armed.cancel_work().await;
        assert!(msg_tx.try_send(1).is_ok());
        let ended = tokio::time::timeout(BUDGET, driver).await;
        assert!(
            matches!(ended, Ok(Ok(()))),
            "the driver ends at the closed turn"
        );
        assert_eq!(applied.load(Ordering::SeqCst), 0);
        assert_eq!(store.sets.load(Ordering::SeqCst), 0);
        assert_eq!(model_of(&entry), 0);
    }

    /// The sweep loop of a closed server ends without starting a sweep.
    #[tokio::test]
    async fn the_sweep_loop_ends_at_the_close_without_a_sweep() {
        let (armed, _signals) = owner();
        let _settled = armed.cancel_work().await;
        let store = GatedStore::new();
        let swept = tokio::time::timeout(
            BUDGET,
            sweep_sessions(
                Arc::clone(&store) as Arc<dyn SessionStore<i64, i64>>,
                armed.drain(),
                Duration::from_millis(1),
            ),
        )
        .await;
        assert!(swept.is_ok(), "the loop ends");
        assert_eq!(store.sweeps.load(Ordering::SeqCst), 0, "no sweep starts");
    }

    /// A sweep running at the close holds it until the sweep returns, and the loop ends after it.
    #[tokio::test]
    async fn a_running_sweep_holds_the_close_until_it_returns() {
        let (armed, _signals) = owner();
        let store = GatedStore::new();
        let sweeper = crate::threads::raw_for_tests::spawn(sweep_sessions(
            Arc::clone(&store) as Arc<dyn SessionStore<i64, i64>>,
            armed.drain(),
            Duration::from_secs(3600),
        ));
        let reached = tokio::time::timeout(BUDGET, store.entered.notified()).await;
        assert!(reached.is_ok(), "the first tick starts a sweep");
        assert_eq!(
            armed.work_in_flight(),
            1,
            "the sweep holds one unit of work"
        );
        let cancel = crate::threads::raw_for_tests::spawn(async move {
            let _settled = armed.cancel_work().await;
            armed
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!cancel.is_finished(), "the close waits for the sweep");
        store.release.add_permits(1);
        let settled = tokio::time::timeout(BUDGET, cancel).await;
        assert!(matches!(settled, Ok(Ok(ref owner)) if owner.work_in_flight() == 0));
        let ended = tokio::time::timeout(BUDGET, sweeper).await;
        assert!(matches!(ended, Ok(Ok(()))), "the loop ends after the close");
        assert_eq!(store.sweeps.load(Ordering::SeqCst), 1);
    }

    /// A publication admitted before the close runs whole; one admitted after it never runs.
    #[tokio::test]
    async fn a_page_mint_after_closing_publishes_nothing() {
        let (armed, _signals) = owner();
        let ran = Arc::new(AtomicUsize::new(0));
        let early = armed.drain().work();
        assert!(early.is_ok(), "an idle owner admits a unit of work");
        let Ok(early) = early else { return };
        let probe = Arc::clone(&ran);
        let published = under_work(early, async move {
            probe.fetch_add(1, Ordering::SeqCst);
        })
        .await;
        assert!(published.is_some(), "a publication before the close runs");
        assert_eq!(armed.work_in_flight(), 0, "its unit ends with it");
        let _settled = armed.cancel_work().await;
        let late = armed.drain().work();
        assert!(
            late.is_ok(),
            "a unit after the close is born cancelled, never refused"
        );
        let Ok(late) = late else { return };
        let probe = Arc::clone(&ran);
        let published = under_work(late, async move {
            probe.fetch_add(1, Ordering::SeqCst);
        })
        .await;
        assert!(
            published.is_none(),
            "a publication after the close is refused"
        );
        assert_eq!(ran.load(Ordering::SeqCst), 1, "its body is never polled");
    }

    /// Only a closed session queue logs a dropped result; a delivered or cancelled Cmd writes nothing.
    #[test]
    fn only_a_closed_queue_logs_a_dropped_result() {
        let lost: Result<cmd_admission::Delivery, _> =
            Err(tokio::sync::mpsc::error::SendError(1_i64));
        assert_eq!(
            finished_line(&lost),
            Some("run_cmd: session msg channel closed; dropping Perform result")
        );
        assert_eq!(
            finished_line::<i64>(&Ok(cmd_admission::Delivery::Cancelled)),
            None
        );
        assert_eq!(
            finished_line::<i64>(&Ok(cmd_admission::Delivery::Delivered)),
            None
        );
    }
}

#[cfg(all(test, feature = "web"))]
mod base_sink_escape_tests {
    //! The base reaches the page only through attribute-escaped sinks.

    /// A prefix that would close the attribute and open a tag.
    const HOSTILE: &str = "\"><img src=x onerror=alert(1)></script><script>";

    /// Whether `tag` holds exactly one element of its own: no quote or angle
    /// bracket from `HOSTILE` survived unescaped.
    fn inert(tag: &str, open: &str) -> bool {
        let brackets = if open == "<script" { 2 } else { 1 };
        let inside = tag
            .strip_suffix("></script>")
            .or_else(|| tag.strip_suffix('>'))
            .unwrap_or(tag);
        tag.matches('<').count() == brackets
            && tag.starts_with(open)
            && !tag.contains("<img")
            && !inside.contains("\"><")
    }

    #[test]
    fn base_meta_escapes_the_prefix() {
        assert_eq!(
            super::base_meta("/app"),
            "<meta name=\"ipe-base\" content=\"/app\">"
        );
        let tag = super::base_meta(HOSTILE);
        assert!(inert(&tag, "<meta"), "{tag}");
    }

    #[test]
    fn client_script_tag_escapes_the_prefix() {
        assert_eq!(
            super::client_script_tag("/app", "0123", "AbC="),
            "<script src=\"/app/_ipe/client.0123.js\" integrity=\"sha256-AbC=\" \
             crossorigin=\"anonymous\"></script>"
        );
        let tag = super::client_script_tag(HOSTILE, "0123", "AbC=");
        assert!(inert(&tag, "<script"), "{tag}");
    }

    #[cfg(feature = "widget-assets")]
    #[test]
    fn port_glue_script_escapes_the_prefix() {
        let plain = super::port_glue_script("/app");
        assert!(plain.starts_with("<script src=\"/app/"), "{plain}");
        let tag = super::port_glue_script(HOSTILE);
        assert!(inert(&tag, "<script"), "{tag}");
    }
}

#[cfg(all(test, feature = "web", feature = "secret"))]
mod secret_msg_tests {
    //! A `Msg` carrying a `Secret` has no serde encoding: every web entry point
    //! accepts it, and the debugger's log routes refuse it.

    use super::*;
    use crate::web::req::WebReq;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
    struct Model {
        logins: i64,
    }

    impl crate::retained::RetainedBytes for Model {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            crate::retained::Bytes::inline::<Self>()
        }
    }

    impl crate::stringify::IpeStringify for Model {
        fn ipe_show(&self) -> String {
            format!("{self:?}")
        }
    }

    #[derive(Clone, Debug)]
    enum Msg {
        Login(crate::secret::Secret),
    }

    impl crate::retained::RetainedBytes for Msg {
        fn retained_bytes(&self) -> Option<crate::retained::Bytes> {
            match self {
                Self::Login(secret) => crate::retained::Bytes::inline::<Self>()?.plus(secret),
            }
        }
    }

    impl crate::stringify::IpeStringify for Msg {
        fn ipe_show(&self) -> String {
            format!("{self:?}")
        }
    }

    fn init(_req: WebReq) -> (Model, IpeCmd<Msg>) {
        (Model { logins: 0 }, IpeCmd::None)
    }

    fn update(msg: Msg, model: Model) -> (Model, IpeCmd<Msg>) {
        match msg {
            Msg::Login(_) => (
                Model {
                    logins: model.logins + 1,
                },
                IpeCmd::None,
            ),
        }
    }

    fn view(_model: Model) -> Html<Msg> {
        use crate::html::{Attribute, Event};
        Html::HElement(
            "div".to_owned(),
            vec![Attribute::EventAttr(Event::OnMsg(
                "click".to_owned(),
                Box::new(Msg::Login(crate::secret::secret_from_string(String::new()))),
            ))],
            vec![Html::HText("login".to_owned())],
        )
    }

    fn subs(_model: Model) -> IpeSub<Msg> {
        IpeSub::None
    }

    /// Compile-time pin: no web entry point bounds `Msg` by serde. The closures
    /// are type-checked and never called.
    #[test]
    fn web_entries_take_a_secret_bearing_msg() {
        let _plain = || {
            web_embed(
                init,
                update,
                view,
                subs,
                "memory".to_owned(),
                String::new(),
                [0u8; 32],
                #[cfg(feature = "debugger")]
                crate::debugger::session_log::TraceOnly(
                    crate::debugger::session_log::Unreplayable::MsgNotEncodable,
                ),
            )
        };
        let _routed = || {
            web_embed_routed(
                init,
                update,
                view,
                subs,
                vec![crate::web::route::Route::new("/", |_| Some(()))],
                (),
                |_page: (), model: Model| (model, IpeCmd::None),
                crate::web::route::page_of(|_model: &Model| &()),
                |_page: &()| Err(crate::web::route::RenderRefusal::NoRoute),
                "memory".to_owned(),
                String::new(),
                [0u8; 32],
                #[cfg(feature = "debugger")]
                crate::debugger::session_log::TraceOnly(
                    crate::debugger::session_log::Unreplayable::MsgNotEncodable,
                ),
            )
        };
    }

    /// The export and import routes of a program whose `Msg` carries a
    /// `Secret` refuse with a typed 409 and never echo the request body.
    #[cfg(feature = "debugger")]
    #[test]
    #[allow(clippy::expect_used)] // test: request build or router failure is a test environment issue
    fn secret_bearing_msg_log_routes_refuse() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use tower::ServiceExt; // oneshot

        type Store = crate::web::store::MemoryStore<Model, Msg>;
        const MARKER: &str = "body-marker-never-echoed";

        let _g = crate::web::literal_table::overlay_test_lock();
        crate::system::locked_set_var("IPE_CSRF", "off");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("multi-thread runtime");
        rt.block_on(async {
            let state = WebState {
                store: Arc::new(Store::new(std::time::Duration::from_secs(60)))
                    as Arc<dyn store::SessionStore<Model, Msg>>,
                init: Arc::new(init as fn(WebReq) -> (Model, IpeCmd<Msg>)),
                update: Arc::new(update as fn(Msg, Model) -> (Model, IpeCmd<Msg>)),
                view: Arc::new(view as fn(Model) -> Html<Msg>),
                subs: Arc::new(subs as fn(Model) -> IpeSub<Msg>),
                route_entry: Arc::new(|model, _path| route::Entered {
                    model,
                    cmd: IpeCmd::None,
                }),
                param_resolver: Arc::new(|_path| crate::dict::dict_empty()),
                route_matched: Arc::new(crate::web::RouteLookup::single_page),
                page_url: crate::web::unrouted_page_url(),
                session_count: Arc::new(AtomicUsize::new(0)),
                max_sessions: std::num::NonZeroUsize::MAX,
                budget: crate::web::budget::SessionBudget::process(
                    crate::web::budget::SESSION_BUDGET,
                ),
                watch_build_status: Arc::new(Mutex::new(None)),
                mount: Arc::new(crate::web::MountContext::Root),
                codec: Arc::new(crate::debugger::session_log::TraceOnly(
                    crate::debugger::session_log::Unreplayable::MsgNotEncodable,
                )),
            };
            let router = build_web_router(state, false)
                .map(crate::server::behind_listener)
                .expect("the unset test base parses");
            let cookie_name = cookie_name_for(&crate::encoding::MountBase::root());

            let page = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/")
                        .body(Body::empty())
                        .expect("build GET"),
                )
                .await
                .expect("router responds");
            let sid = page
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find_map(|c| c.strip_prefix(&format!("{cookie_name}=")))
                .and_then(|rest| rest.split(';').next())
                .expect("the page load mints a session")
                .to_owned();

            for (method, uri, body) in [
                ("GET", "/_ipe/debug/export", ""),
                ("POST", "/_ipe/debug/import", MARKER),
            ] {
                let resp = router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .header(header::COOKIE, format!("{cookie_name}={sid}"))
                            .body(Body::from(body))
                            .expect("build request"),
                    )
                    .await
                    .expect("router responds");
                assert_eq!(resp.status(), StatusCode::CONFLICT, "{uri} refuses");
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .expect("read body");
                let text = String::from_utf8(bytes.to_vec()).expect("a UTF-8 body");
                assert!(text.contains("Secret"), "{uri} names the reason: {text}");
                assert!(!text.contains(MARKER), "{uri} never echoes the body");
            }
        });
        crate::system::locked_remove_var("IPE_CSRF");
    }
}
