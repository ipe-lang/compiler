//! The server-free HTML page scaffold shared by every render host.
//!
//! `page_shell` and its `STATUS_CSS` banner rules are pure `format!` over
//! compile-time literals — no axum, no session, no server dependency — so they
//! belong to the render core, not the HTTP `web` server. The full `web` module re-exports
//! `page_shell` from here, and the lean render-core `web` shell (native
//! `webview` + browser-WASM `wasm-client`) does too, so the ONE definition backs
//! every host (single source of truth).

use crate::page_style::PAGE_CSS;

/// Status-banner rules for the live client's `#__ipe-status` element.
///
/// A compile-time constant emitted in the page head next to [`PAGE_CSS`], so the
/// client never creates a `<style>` element and every inline style the shell
/// carries is a fixed literal a hash can admit. It is unlayered, so an author
/// design system never hides the runtime's own banner. The client sets the banner's
/// base layout through CSSOM; these rules map each state class to its colour.
pub(crate) const STATUS_CSS: &str = concat!(
    "#__ipe-status.ipe-status--connected{display:none}",
    "#__ipe-status.ipe-status--reconnecting{background:#b45309}",
    "#__ipe-status.ipe-status--offline{background:#b91c1c}",
    "#__ipe-status.ipe-status--recompiling{background:#b45309}",
    "#__ipe-status.ipe-status--build-ok{background:#166534}",
    "#__ipe-status.ipe-status--build-failed{background:#991b1b;pointer-events:auto;cursor:default}",
    "@media(prefers-color-scheme:dark){",
    "#__ipe-status.ipe-status--recompiling{background:#92400e}",
    "#__ipe-status.ipe-status--build-ok{background:#14532d}",
    "#__ipe-status.ipe-status--build-failed{background:#7f1d1d}",
    "}",
);

// The page policy admits this constant by hash, so it may not close or re-mode
// its `<style>` element before the bytes the hash covers end.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if an inline page style constant could end its element early, serving bytes its policy hash does not cover [ledger #boundary]
const _: () = assert!(!crate::csp::ends_raw_text_early(STATUS_CSS));

/// Shared HTML page scaffold used by every render path.
///
/// Emits, in order:
///   1. Standard HTML5 boilerplate (`<!DOCTYPE html><html>`).
///   2. A `<head>` containing:
///      - `<meta charset="utf-8">` (character encoding, always first).
///      - `<meta name="viewport" …>` (full-bleed on mobile and native webview).
///      - `<style>{PAGE_CSS}</style>` (declares the layer `ipe` first; no user
///        data).
///      - `<style>{STATUS_CSS}</style>` (the status-banner rules; no user data).
///      - `head_extra` — any additional per-backend head content (empty string
///        for backends that need none).
///   3. `<body>{body_inner}</body>` — the pre-rendered HTML body.
///   4. `tail_scripts` — `<script>` tags appended after `</body>` (empty string
///      for backends that carry no scripts).
///
/// `body_inner` must already be HTML-escaped (produced by `render_html`).
/// `head_extra` and `tail_scripts` are compile-time or session-derived
/// literals assembled by the caller; no user-controlled text reaches them.
#[must_use]
pub fn page_shell(head_extra: &str, body_inner: &str, tail_scripts: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head>\
         <meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <style>{PAGE_CSS}</style>\
         <style>{STATUS_CSS}</style>\
         {head_extra}\
         </head>\
         <body>{body_inner}</body>\
         {tail_scripts}\
         </html>"
    )
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;
    use crate::page_style::UI_CSS;

    /// The page sheet is the first `<style>` of every head, so `ipe` is the
    /// first declared layer (CI job `runtime-full-features`).
    #[test]
    fn page_shell_declares_the_ipe_layer_first() {
        let html = page_shell("<style>@layer site{}</style>", "<p>hi</p>", "");
        let sheet = format!("<style>{PAGE_CSS}</style>");
        assert_eq!(html.find("<style"), html.find(&sheet), "{html}");
    }

    /// An `Ipe.Html` page keeps browser defaults: the shell carries no `Ipe.Ui`
    /// neutralisation.
    #[test]
    fn page_shell_carries_no_ui_reset() {
        let html = page_shell("", "<h1>hi</h1><button>go</button>", "");
        assert!(!html.contains(UI_CSS), "{html}");
        for reset in ["h1,", "button{", "box-sizing"] {
            assert!(!html.contains(reset), "{reset}: {html}");
        }
    }

    /// `page_shell` embeds `STATUS_CSS` inside the head.
    #[test]
    fn page_shell_embeds_status_css_in_head() {
        let html = page_shell("<meta name=\"x\">", "<p>hi</p>", "");
        let status = format!("<style>{STATUS_CSS}</style>");
        let at = html.find(&status);
        let head_end = html.find("</head>");
        assert!(
            matches!((at, head_end), (Some(a), Some(h)) if a < h),
            "STATUS_CSS must be emitted inside <head>: {html}"
        );
        assert!(STATUS_CSS.contains("#__ipe-status.ipe-status--offline"));
    }
}
