/**
 * Playwright refusal spec: the password rating of `Ipe.Ui.Form.secretInput`.
 *
 * Runs the rating function of the web client, as shipped, against the markup
 * `secretInput` renders. The status line never rates as accepted a password
 * the server refuses by length or by character class, counted as submitted or
 * as NFC code points, and it holds no threshold of its own.
 */
import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";

const client = readFileSync(
  new URL("../../../src/runtime/rust/src/web/client.js", import.meta.url),
  "utf8",
);
const start = client.indexOf("function __ipeRatePassword");
const end = client.indexOf('__ipeDoc.on("input"', start);
const rating = client.slice(start, end);

const shims = `
  window.__ipeFieldValue = (t) => String(t.value);
  window.__ipeNode = {
    tag: (el) => el.tagName,
    attr: (el, n) => el.getAttribute(n),
    closest: (el, s) => el.closest(s),
    parent: (el) => el.parentElement,
    queryAll: (el, s) => el.querySelectorAll(s),
    firstChild: (el) => el.firstChild,
    setText: (el, t) => { el.textContent = t; },
  };
  document.addEventListener("input", (ev) => __ipeRatePassword(ev.target), true);
`;

const markup = (extra) => `
  <div>
    <label><span>Password</span>
      <input type="password" data-password-min="15" data-password-max="30"
             data-password-strong="20" ${extra}></label>
    <p role="status" data-password-meter="true" data-text-short="short"
       data-text-long="long" data-text-digit="digit" data-text-symbol="symbol"
       data-text-good="good" data-text-strong="strong"></p>
  </div>`;

async function open(page, extra = "") {
  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);
  await page.setContent(markup(extra));
  await page.addScriptTag({ content: rating + shims });
}

async function rate(page, value) {
  await page.locator("input").fill(value);
  return page.locator("[data-password-meter]").textContent();
}

test("length boundaries", async ({ page }) => {
  await open(page);
  expect(await rate(page, "a".repeat(14))).toBe("short");
  expect(await rate(page, "a".repeat(15))).toBe("good");
  expect(await rate(page, "a".repeat(19))).toBe("good");
  expect(await rate(page, "a".repeat(20))).toBe("strong");
  expect(await rate(page, "a".repeat(31))).toBe("long");
  expect(await rate(page, "")).toBe("");
});

test("counts code points, and takes the stricter of submitted and NFC", async ({ page }) => {
  await open(page);
  // 14 code points in 28 UTF-16 units.
  expect(await rate(page, "\u{1F600}".repeat(14))).toBe("short");
  // 16 submitted code points that compose to 8.
  expect(await rate(page, "é".repeat(8))).toBe("short");
  // 32 submitted code points that compose to 16: over the submitted ceiling.
  expect(await rate(page, "é".repeat(16))).toBe("long");
});

test("a missing required class is never rated as accepted", async ({ page }) => {
  await open(page, 'data-password-digit="true" data-password-symbol="true"');
  expect(await rate(page, "a".repeat(20))).toBe("digit");
  expect(await rate(page, "a".repeat(19) + "٣")).toBe("digit");
  expect(await rate(page, "a".repeat(19) + "1")).toBe("symbol");
  expect(await rate(page, "a".repeat(18) + "1!")).toBe("strong");
});
