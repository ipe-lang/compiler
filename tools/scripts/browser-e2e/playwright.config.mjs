/**
 * Playwright configuration for the browser E2E suite (geo-clipboard,
 * layout-fill, the stale-event, boot-data and form-controls refusals and the
 * select-hold and live-property specs on the geo-clipboard app, and the
 * focus-across-patch refusals on their own app, the host-rebind refusal
 * on the layout-fill app, and the live-tabs, closed-session and event-answer
 * refusals on the geo-clipboard app, and the wasm-client port round-trip and
 * glue refusals on the serverless wasm-client-clipboard bundle, and the worker
 * gate, the port-tag and the port-correlation refusals on the geo-clipboard
 * app, the install offer on the install-offer / install-offer-off apps, and
 * the URL that follows the page on the page-navigation app, served and as its
 * browser bundle, and the form fields that follow the view on the
 * control-sync app).
 *
 * A single Chromium project — the only browser target for these tests.
 * The geo/clipboard browser APIs (navigator.geolocation,
 * navigator.clipboard) behave identically across Chromium, Firefox, and
 * WebKit from Playwright's permission-grant model, but Chromium ships with
 * every runner (CI installs chromium; local machines typically have it).
 *
 * Screenshots go to tools/scripts/browser-e2e/artifacts/ (.gitignore'd).
 */

/** @type {import('@playwright/test').PlaywrightTestConfig} */
export default {
  testMatch: [
    "geo-clipboard.spec.mjs",
    "layout-fill.spec.mjs",
    "stale-event.spec.mjs",
    "boot-data.spec.mjs",
    "select-hold.spec.mjs",
    "live-property.spec.mjs",
    "form-controls.spec.mjs",
    "focus-across-patch.spec.mjs",
    "host-rebind.spec.mjs",
    "live-tabs.spec.mjs",
    "csp.spec.mjs",
    "session-closed.spec.mjs",
    "event-refused.spec.mjs",
    "wasm-client-port.spec.mjs",
    "worker-gate.spec.mjs",
    "install.spec.mjs",
    "port-tag-gate.spec.mjs",
    "port-correlation.spec.mjs",
    "page-navigation.spec.mjs",
    "password-strength.spec.mjs",
    "control-sync.spec.mjs",
  ],
  timeout: 30_000,
  retries: 0,
  reporter: "list",
  use: {
    headless: true,
    // `navigator.clipboard` is only available in a secure context.  The
    // Ipe.Web server listens on loopback (127.0.0.1), which browsers treat
    // as a secure context, so no HTTPS setup is needed.
    baseURL: `http://127.0.0.1:${process.env.IPE_GEO_CLIPBOARD_PORT ?? "18080"}`,
  },
  projects: [
    {
      name: "chromium",
      use: { browserName: "chromium" },
    },
  ],
};
