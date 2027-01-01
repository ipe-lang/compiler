/**
 * Playwright refusal spec: a patch never moves keyboard focus.
 *
 * A patch either rewrites the children of the container it targets, dropping a
 * focused node inside it, or writes an attribute in place that makes the
 * focused node unfocusable, after which the browser moves focus to `body` on
 * its own. Either way focus would sit on `body`, where a key handler bound on
 * an ancestor no longer receives keys. Before each frame the client records
 * the server identity (`ipe-id`) and tag of the focused node and of each
 * ancestor below the root; when the frame leaves focus on `body`, at once or
 * when the browser later drops a node a patch of the frame made unfocusable
 * (answered by the `focusout` it raises, once), it puts focus on the deepest
 * node whose whole chain from the root still carries the recorded identities
 * and tags and that takes focus, else on the root. Where focus ends depends on the view, never
 * on the patch the diff chose, and focus the user moved after the frame, or
 * that sits outside the view, is never read or written.
 *
 * The first mount focuses the root's `autofocus` only while the load's own
 * autofocus is still due; a later frame puts lost focus back, and moves focus
 * onto a newly `autofocus` field only when it answers this tab's own key,
 * applies as the next step, and focus has not moved since the key. No
 * `autofocus` attribute reaches the live DOM after load, so the browser's own
 * focus-on-insertion never fires: a page loaded with focus on the body keeps
 * it there through a render it did not cause, and every frame a patch adds
 * connects sandboxed, so the document it loads never shares the app's
 * origin. A form's
 * named controls shadow its members, so every member read on a node that may
 * be a form goes through the element prototypes: one test per read proves it.
 *
 * No test sets focus from the page: focus moves by a real pointer click or a
 * key press. A key reaches the root's handler only while focus is below the
 * root, so a `keys: j` line proves focus survived the patch. A read no
 * fixture event reaches (the namespace the form's content is parsed in, a
 * script revived inside the form, a full re-render) is driven by calling the
 * client's own function from the page. An input method's composition, which
 * no key press makes, goes through the DevTools protocol's input commands.
 *
 * Runs against the focus-across-patch example. Prerequisites and local run:
 * see geo-clipboard.spec.mjs.
 */

import { writeFileSync } from "node:fs";
import { test, expect } from "@playwright/test";
import { untilRoutesLive } from "./routes-live.mjs";

const PORT = process.env.IPE_FOCUS_ACROSS_PATCH_PORT ?? "18082";
const BASE = `http://127.0.0.1:${PORT}`;

/** The id of the focused element, "" when focus is on `body`. */
const focusedId = (page) => page.evaluate(() => document.activeElement?.id ?? "");

/** Opens the fixture; `query` (`noauto`, `tick`, `frame`) picks its load state. */
async function open(page, query = "") {
  await page.goto(query ? `${BASE}/?${query}` : BASE);
  await page.waitForSelector('html[data-ipe-live="1"]', { timeout: 15000 });
}

/**
 * Leaves the first-mount focus to the client alone. Every server-rendered node
 * stays unfocusable until the client script tag is parsed: an observer strips
 * `tabindex` from each added element, and its callbacks run as microtasks,
 * ahead of the rendering step where Chrome focuses an `autofocus` candidate.
 * Each scripted `focus()` is recorded, since Chrome may still focus the
 * patched root natively once it is inserted; the client focuses it in the same
 * task as the insertion, before that rendering step.
 */
function clientOwnsFirstFocus() {
  const focus = HTMLElement.prototype.focus;
  window.__testFocusCalls = [];
  HTMLElement.prototype.focus = function (...args) {
    window.__testFocusCalls.push(this.id);
    return focus.apply(this, args);
  };
  const client = /\/_ipe\/client\.[0-9a-f]+\.js$/;
  const observer = new MutationObserver((records) => {
    for (const record of records) {
      for (const node of record.addedNodes) {
        if (node.nodeType !== Node.ELEMENT_NODE) continue;
        if (node.tagName === "SCRIPT" && client.test(node.getAttribute("src") ?? "")) {
          observer.disconnect();
          return;
        }
        node.removeAttribute("tabindex");
        for (const inner of node.querySelectorAll("[tabindex]")) inner.removeAttribute("tabindex");
      }
    }
  });
  observer.observe(document, { childList: true, subtree: true });
}

test("focus-across-patch: first mount focuses autofocus root", async ({ page }) => {
  await page.addInitScript(clientOwnsFirstFocus);
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  // The client, not the browser's own autofocus, focused the root.
  expect(await page.evaluate(() => window.__testFocusCalls)).toContain("root");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: button click keeps keys alive", async ({ page }) => {
  await open(page);
  await page.click("#add");
  // The panel gained a row: its children were swapped around the button.
  await expect(page.locator("#row")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("add");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: removed focused node falls back to ancestor", async ({ page }) => {
  await open(page);
  await page.click("#drop");
  // The clicked button is gone from the swapped panel.
  await expect(page.locator("#drop")).toHaveCount(0);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: another control at the focused position never takes focus", async ({ page }) => {
  await open(page);
  await page.click("#swap");
  // The clicked button's position now holds a different focusable control.
  await expect(page.locator("#swapped")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: typing survives patch", async ({ page }) => {
  await open(page);
  // A compound selector: matching a descendant combinator walks `parentElement`
  // from every input, including those in the shadowing form below.
  const field = page.locator("input#note");
  await field.click();
  await page.keyboard.type("hello");
  // Let the debounced input event settle before the patch under test.
  await page.waitForTimeout(500);
  await page.keyboard.press("ArrowLeft");
  await page.keyboard.press("ArrowLeft");
  // Escape toggles the panel's row, which swaps the panel around the field.
  await page.keyboard.press("Escape");
  await expect(page.locator("#row")).toHaveCount(1);
  await expect(field).toBeFocused();
  await expect(field).toHaveValue("hello");
  expect(await field.evaluate((el) => [el.selectionStart, el.selectionEnd])).toEqual([3, 3]);
  // Typing continues at the caret in the same node.
  await page.keyboard.type("X");
  await expect(field).toHaveValue("helXlo");
});

/**
 * Gives the first `times` input events an epoch no render of this session has,
 * so the server refuses them as stale; returns every input event posted.
 */
async function staleInputs(page, times) {
  const posted = [];
  await page.route("**/_ipe/event", async (route) => {
    const body = route.request().postDataJSON();
    if (body.msg !== "input") return route.continue();
    posted.push(body);
    if (posted.length > times) return route.continue();
    await route.continue({ postData: JSON.stringify({ ...body, epoch: `${"0".repeat(32)}.1` }) });
  });
  return posted;
}

test("focus-across-patch: an input refused as stale is delivered under the current render", async ({ page }) => {
  await open(page);
  const posted = await staleInputs(page, 1);
  const field = page.locator("input#note");
  await field.fill("hello");
  await expect.poll(() => posted.length).toBe(2);
  expect(posted[1].args).toEqual(["hello"]);
  expect(posted[1].seq).toBeGreaterThan(posted[0].seq);
  await expect(field).toHaveValue("hello");
  // Out of the field the view owns it: the value stands only if `update` got it.
  await page.locator("#add").click();
  await expect(page.locator("#row")).toHaveCount(1);
  await expect(field).toHaveValue("hello");
});

test("focus-across-patch: an input always refused is sent a bounded number of times", async ({ page }) => {
  await open(page);
  const posted = await staleInputs(page, Number.POSITIVE_INFINITY);
  const field = page.locator("input#note");
  await field.fill("hello");
  await expect.poll(() => posted.length).toBe(4);
  await expect(field).toHaveValue("");
  await page.waitForTimeout(500);
  expect(posted.length).toBe(4);
});

test("focus-across-patch: a click refused as stale is never sent again", async ({ page }) => {
  await open(page);
  let clicks = 0;
  await page.route("**/_ipe/event", async (route) => {
    const body = route.request().postDataJSON();
    if (body.msg === "input") return route.continue();
    clicks += 1;
    await route.continue({ postData: JSON.stringify({ ...body, epoch: `${"0".repeat(32)}.1` }) });
  });
  await page.locator("#add").click();
  await expect.poll(() => clicks).toBe(1);
  await page.waitForTimeout(500);
  expect(clicks).toBe(1);
  await expect(page.locator("#row")).toHaveCount(0);
});

test("focus-across-patch: no focus theft into body-level", async ({ page }) => {
  await open(page);
  await page.evaluate(() => {
    document.body.insertAdjacentHTML("beforeend", '<input id="outside" aria-label="outside">');
    // A pressed button takes focus; this one does not, so the click below
    // patches the tree while focus stays on the outside field.
    document.getElementById("add").addEventListener("mousedown", (e) => e.preventDefault());
  });
  await page.click("#outside");
  expect(await focusedId(page)).toBe("outside");
  await page.click("#add");
  await expect(page.locator("#row")).toHaveCount(1);
  expect(await focusedId(page)).toBe("outside");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText(/^keys:\s*$/);
});

test("focus-across-patch: a node whose key spells a former descendant identity never takes focus", async ({ page }) => {
  await open(page);
  await page.click("#kbutton");
  // The keyed item now has key `k_0_button`: its `ipe-id` is the one the
  // clicked button held one level lower, and it is focusable.
  await expect(page.locator("#ktail")).toHaveCount(1);
  await expect(page.locator("#kspoof")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

/**
 * Clicks the centre of `selector` by coordinates. Playwright's own
 * actionability checks walk `parentElement` and read other members up from the
 * target, and the shadowing form's controls answer those reads on the form, so
 * every pointer action at or inside that form is driven this way.
 */
async function clickAt(page, selector) {
  const box = await page.locator(selector).boundingBox();
  expect(box).not.toBeNull();
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
}

/** The value of the field with `id`, read without the form's members. */
const valueOf = (page, id) => page.evaluate((x) => document.getElementById(x).value, id);

/** Every uncaught page error from here on. */
function pageErrors(page) {
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  return errors;
}

// The tests below each drive one read the client makes on a node that may be
// the shadowing form. A read that reverted to the form's own lookup would get
// the control of that name: a method call throws, an accessor answers with a
// node that is not the one asked for. Each test names the reads it proves.

test("focus-across-patch: a form whose controls shadow DOM members keeps its fields across a patch", async ({ page }) => {
  // Container reads on the form: `contains`, `querySelectorAll`, `firstChild`,
  // `removeChild`, `appendChild`. Each reverted one throws (`firstChild` names
  // a nested control, which `removeChild` refuses as not a child; the first
  // appended child holds the `appendChild` control, so the second append reads
  // it), the patch stops, and the form never gains its row.
  await open(page);
  await clickAt(page, "#typed");
  await page.keyboard.type("abc");
  // Let the debounced input event settle before the patch under test.
  await page.waitForTimeout(500);
  // Escape adds the form's row, which swaps the form's children around the field.
  await page.keyboard.press("Escape");
  await expect(page.locator("#formrow")).toHaveCount(1);
  expect(await focusedId(page)).toBe("typed");
  expect(await valueOf(page, "typed")).toBe("abc");
  await page.keyboard.type("X");
  expect(await valueOf(page, "typed")).toBe("abcX");
});

test("focus-across-patch: focus inside a form survives a swap of the form's parent", async ({ page }) => {
  // Reads on the form as an ancestor of the focused node: `getAttribute`
  // (reverted, it throws before the swap and the row never lands), `tagName`
  // (the recorded tag no longer matches and focus falls past the form),
  // `previousElementSibling` (the form's index counts the control's siblings,
  // so the path leaves the container), `firstElementChild` (the walk down
  // stops at the form, which takes focus). `replaceChild` on the new form: its
  // field is spliced into it, and reverted that throws.
  await open(page);
  await clickAt(page, "#fgrow");
  expect(await focusedId(page)).toBe("fgrow");
  await expect(page.locator("#hostrow")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("fgrow");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: focus after a form survives a swap of the form's parent", async ({ page }) => {
  // Reads on the form as a sibling on the focused path: `previousElementSibling`
  // while counting the focused node's index, and `nextElementSibling` while
  // walking back down to it. Reverted, either one lands on another node and
  // focus falls back to the root.
  await open(page);
  await page.click("#nfocus");
  expect(await focusedId(page)).toBe("nfocus");
  await expect(page.locator("#hostrow")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("nfocus");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: a focusable form takes focus back when its focused control leaves", async ({ page }) => {
  // `setAttribute` and `removeAttribute` on the form (its attributes change
  // with the control): reverted, either throws and the control stays.
  // `focus` on the form: reverted, the call throws, the form never takes focus
  // and focus falls past it to the root. `getAttribute` on the form as it loses
  // focus: reverted, the focusout handler throws.
  const errors = pageErrors(page);
  await open(page);
  await clickAt(page, "#fdrop");
  await expect(page.locator("#fdrop")).toHaveCount(0);
  expect(
    await page.evaluate(() => {
      const form = document.getElementById("form");
      return [form.hasAttribute("data-drop"), Element.prototype.getAttribute.call(form, "data-dropped")];
    }),
  ).toEqual([false, "yes"]);
  await expect.poll(() => focusedId(page)).toBe("form");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
  // Focus leaves the form for the root, the nearest focusable node above `#keys`.
  await page.click("#keys");
  expect(await focusedId(page)).toBe("root");
  expect(errors).toEqual([]);
});

test("focus-across-patch: a click inside a form whose control is named parentElement completes", async ({ page }) => {
  await open(page);
  // The click handler walks up from the target to find a link; through the
  // form, `parentElement` is the `parentElement` control, whose parent is the
  // form again, so a reverted read loops.
  await clickAt(page, "#formlabel");
  // The click focused the form, the nearest focusable node above the label.
  await expect.poll(() => focusedId(page)).toBe("form");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: a click whose target is the form completes", async ({ page }) => {
  // `closest` on the click target, which is the form itself: reverted, the
  // capture-phase handler throws.
  const errors = pageErrors(page);
  await open(page);
  await page.evaluate(() => HTMLElement.prototype.click.call(document.getElementById("form")));
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
  expect(errors).toEqual([]);
});

test("focus-across-patch: a form's content is parsed in the HTML namespace", async ({ page }) => {
  // `namespaceURI` on the form: reverted, the control is a namespace that is
  // not HTML's, and the markup is parsed as foreign content into a fragment.
  await open(page);
  const holder = await page.evaluate(() => {
    const t = __ipeParseFor(document.getElementById("form"), "<i>x</i>");
    return t instanceof Element ? t.tagName : "fragment";
  });
  // The holder is a form: the markup is parsed in the form's own context.
  expect(holder).toBe("FORM");
});

test("focus-across-patch: a table body's content is parsed in the table body's context", async ({ page }) => {
  // Reverted to a `div` holder, the parser drops the row and cell tags and
  // keeps only their text.
  await open(page);
  const parsed = await page.evaluate(() => {
    const t = __ipeParseFor(document.getElementById("tb"), "<tr><td id='p'>x</td></tr>");
    const cell = t.querySelector("td#p");
    return cell ? cell.parentElement.tagName : "lost";
  });
  expect(parsed).toBe("TR");
});

test("focus-across-patch: a row added to a table body keeps its row and cell", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("z");
  await expect(page.locator("#keys")).toHaveText("keys: z");
  await expect(page.locator("#tb > tr")).toHaveCount(2);
  await expect(page.locator("#tb > tr > td#two")).toHaveText("two");
  await expect(page.locator("#tb > tr > td#one")).toHaveText("one");
});

test("focus-across-patch: a template's content is parsed into its inert content", async ({ page }) => {
  await open(page);
  const placed = await page.evaluate(() => {
    const host = document.createElement("template");
    document.getElementById("ipe-root").appendChild(host);
    __ipeReplaceHTMLPreservingFocus(host, "<tr><td id='tp' autofocus>x</td></tr>");
    const cell = host.content.querySelector("td#tp");
    const out = {
      children: host.childNodes.length,
      row: cell ? cell.parentElement.tagName : "lost",
      autofocus: cell ? cell.hasAttribute("autofocus") : true,
    };
    host.remove();
    return out;
  });
  expect(placed).toEqual({ children: 0, row: "TR", autofocus: false });
});

test("focus-across-patch: a script inside a form is revived", async ({ page }) => {
  // `replaceChild` on the script's parent, the form: reverted, it throws.
  await open(page);
  const revived = await page.evaluate(() => {
    const form = document.getElementById("form");
    const holder = document.createElement("template");
    holder.innerHTML = '<script src="/_ipe/e2e-absent.js"></script>';
    const old = holder.content.firstChild;
    Node.prototype.appendChild.call(form, old);
    __ipeReviveScripts(document.getElementById("ipe-root"));
    const fresh = Element.prototype.querySelector.call(form, "script");
    return [old.isConnected, fresh !== null && fresh !== old && fresh.hasAttribute("data-ipe-script-revived")];
  });
  expect(revived).toEqual([false, true]);
});

test("focus-across-patch: a node whose own id matches under a different chain never takes focus", async ({ page }) => {
  await open(page);
  await page.click("#xdeep");
  // The column gained a sibling: its items were swapped. `#ydeep` sits at the
  // clicked node's path with its id and tag; the item above it does not match.
  await expect(page.locator("#deeptail")).toHaveCount(1);
  await expect(page.locator("#ydeep")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: a node with the focused id under another tag never takes focus", async ({ page }) => {
  await open(page);
  await page.click("#tbutton");
  // A `button:x` element now holds the id the `button` named `x` held.
  await expect(page.locator("#tspoof")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: a fragment target keeps the first mount from autofocusing", async ({ page }) => {
  // The browser skips autofocus when the URL names a target element; so does
  // the client's first mount.
  await page.addInitScript(clientOwnsFirstFocus);
  await page.goto(`${BASE}/#keys`);
  await page.waitForSelector('html[data-ipe-live="1"]', { timeout: 15000 });
  await expect.poll(() => page.evaluate(() => window.__ipeMounted === true)).toBe(true);
  expect(await page.evaluate(() => window.__testFocusCalls)).not.toContain("root");
  expect(await focusedId(page)).toBe("");
});

test("focus-across-patch: a percent-encoded fragment target keeps the first mount from autofocusing", async ({ page }) => {
  await page.addInitScript(clientOwnsFirstFocus);
  await page.goto(`${BASE}/#ke%79s`);
  await page.waitForSelector('html[data-ipe-live="1"]', { timeout: 15000 });
  await expect.poll(() => page.evaluate(() => window.__ipeMounted === true)).toBe(true);
  expect(await page.evaluate(() => window.__testFocusCalls)).not.toContain("root");
  expect(await focusedId(page)).toBe("");
});

test("focus-across-patch: a full re-render after the user acted never autofocuses", async ({ page }) => {
  await open(page);
  await page.evaluate(() => {
    document.body.insertAdjacentHTML("beforeend", '<div id="blank">blank</div>');
  });
  // A click on a node that takes no focus leaves focus on `body`.
  await page.click("#blank");
  expect(await focusedId(page)).toBe("");
  // A full-page patch the client has not yet counted as its first mount.
  await page.evaluate(() => {
    window.__ipeMounted = false;
    __ipePatch(document.getElementById("ipe-root").innerHTML);
  });
  expect(await focusedId(page)).toBe("");
});

test("focus-across-patch: a DOM member the browser lacks never stops the client", async ({ page }) => {
  // The client reads `nextElementSibling` only to find a full page's root, and
  // `createRange` only to parse foreign (SVG, MathML) content; the first
  // render's swap drops the root's focus, which is put back without either.
  await page.addInitScript(() => {
    delete Element.prototype.nextElementSibling;
    delete Document.prototype.createRange;
  });
  await open(page);
  await page.keyboard.press("j");
  await expect
    .poll(() => page.evaluate(() => document.getElementById("keys").textContent))
    .toBe("keys: j");
});

test("focus-across-patch: a focused MathML element keeps focus across a patch", async ({ page }) => {
  await open(page);
  await page.click("#mfocus");
  expect(await focusedId(page)).toBe("mfocus");
  // `m` adds a row beside the element: its parent's children are swapped.
  await page.keyboard.press("m");
  await expect(page.locator("#mathrow")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("mfocus");
});

test("focus-across-patch: a field whose name needs CSS escaping keeps its value across a patch", async ({ page }) => {
  // The field's `name` holds a backslash and a newline. Escape puts a row
  // ahead of it, so its `ipe-id` changes and the swap finds its slot by name.
  await open(page);
  const field = page.locator("input#escname");
  await field.click();
  await page.keyboard.type("abc");
  await page.waitForTimeout(500);
  await page.keyboard.press("Escape");
  await expect(page.locator("#escrow")).toHaveCount(1);
  await expect(field).toBeFocused();
  await expect(field).toHaveValue("abc");
});

test("focus-across-patch: a backward selection keeps its direction across a patch", async ({ page }) => {
  await open(page);
  const field = page.locator("input#note");
  await field.click();
  await page.keyboard.type("hello");
  await page.waitForTimeout(500);
  await page.keyboard.press("Shift+ArrowLeft");
  await page.keyboard.press("Shift+ArrowLeft");
  await page.keyboard.press("Escape");
  await expect(page.locator("#row")).toHaveCount(1);
  await expect(field).toBeFocused();
  expect(
    await field.evaluate((el) => [el.selectionStart, el.selectionEnd, el.selectionDirection]),
  ).toEqual([3, 5, "backward"]);
});

/** Holds every patches frame the stream delivers until `deliverHeld`. */
async function holdPatches(page) {
  await page.evaluate(() => {
    window.__testDeliver = window.__ipeLiveFrames.patches;
    window.__testHeld = [];
    window.__ipeLiveFrames.patches = (text, relayed) => {
      window.__testHeld.push([text, relayed]);
    };
  });
}

/** Hands the held frames to the client in order and stops holding. */
async function deliverHeld(page) {
  await page.evaluate(() => {
    window.__ipeLiveFrames.patches = window.__testDeliver;
    for (const [text, relayed] of window.__testHeld) window.__testDeliver(text, relayed);
    window.__testHeld = [];
  });
}

/** Waits for the first held frame and returns it parsed, holding it still. */
async function firstHeld(page) {
  await expect.poll(() => page.evaluate(() => window.__testHeld.length)).toBeGreaterThan(0);
  return page.evaluate(() => JSON.parse(window.__testHeld[0][0]));
}

test("focus-across-patch: an autofocus field the user's key opens takes focus", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("F2");
  await expect(page.locator("input#ask")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("ask");
  await page.keyboard.type("abc");
  await expect(page.locator("input#ask")).toHaveValue("abc");
});

test("focus-across-patch: an autofocus field reopened by the user takes focus again", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("F2");
  await expect.poll(() => focusedId(page)).toBe("ask");
  // The key reaches the root's handler from the field: the panel closes and
  // focus falls back to the root.
  await page.keyboard.press("F2");
  await expect(page.locator("input#ask")).toHaveCount(0);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("F2");
  await expect(page.locator("input#ask")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("ask");
});

test("focus-across-patch: typing in an autofocus field never moves its caret", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("F2");
  await expect.poll(() => focusedId(page)).toBe("ask");
  const field = page.locator("input#ask");
  // Each key re-renders the root's key line while the field stays autofocus.
  await page.keyboard.type("hello");
  await page.waitForTimeout(500);
  await page.keyboard.press("ArrowLeft");
  await page.keyboard.press("ArrowLeft");
  await page.keyboard.type("X");
  await expect(page.locator("#keys")).toHaveText("keys: X");
  await expect(field).toBeFocused();
  await expect(field).toHaveValue("helXlo");
  expect(await field.evaluate((el) => [el.selectionStart, el.selectionEnd])).toEqual([4, 4]);
});

test("focus-across-patch: a render another tab's key caused never moves focus", async ({ browser }) => {
  const ctx = await browser.newContext();
  const a = await ctx.newPage();
  await open(a);
  await expect.poll(() => focusedId(a)).toBe("root");
  // Tab A's own key is sent, with focus where it still is, and its POST is
  // held: A keeps the untaken record of its seq 1, and the server renders
  // tab B's key as the next step on A's screen.
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  await a.route(
    "**/_ipe/event",
    async (route) => {
      await held;
      await route.continue();
    },
    { times: 1 },
  );
  await untilRoutesLive(a);
  await a.keyboard.press("j");
  await expect.poll(() => a.evaluate(() => window.__ipeFocusSends.map((r) => r.seq))).toEqual([1]);
  await holdPatches(a);
  const b = await ctx.newPage();
  await open(b);
  await expect.poll(() => focusedId(b)).toBe("root");
  await b.keyboard.press("F2");
  await expect.poll(() => focusedId(b)).toBe("ask");
  // B's frame reaches A naming B's tab and B's seq, the seq A holds a record of.
  const frame = await firstHeld(a);
  expect(frame.tab).not.toBe(await a.evaluate(() => window.__ipeTabId));
  expect(frame.tabSeq).toBe(1);
  expect(typeof frame.focus).toBe("string");
  await deliverHeld(a);
  await expect(a.locator("input#ask")).toHaveCount(1);
  expect(await focusedId(a)).toBe("root");
  expect(await a.evaluate(() => window.__ipeFocusSends.map((r) => r.seq))).toEqual([1]);
  release();
  await ctx.close();
});

/** Waits two rendering steps: the browser focuses an autofocus candidate in one. */
const settle = (page) =>
  page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));

/** Whether focus is on `body` itself. */
const onBody = (page) => page.evaluate(() => document.activeElement === document.body);

test("focus-across-patch: an event a widget's script raises never moves focus", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  // The send a widget's up emit makes: the epoch current at the call, no user act.
  await page.evaluate(() => {
    const root = document.getElementById("root");
    __ipeSend(root.getAttribute("ipe-keydown"), ["F2"], root.getAttribute("data-ipe-hid"), {
      noLoader: true,
      epoch: __ipeEpoch,
    });
  });
  await expect(page.locator("input#ask")).toHaveCount(1);
  await settle(page);
  expect(await focusedId(page)).toBe("root");
});

test("focus-across-patch: a timer's autofocus field never takes focus from the body", async ({ page }) => {
  // No load autofocus and focus on the body: the browser would focus an
  // inserted `autofocus` element itself.
  await open(page, "noauto&tick");
  expect(await page.locator("#root[autofocus]").count()).toBe(0);
  await expect(page.locator("input#subask")).toHaveCount(1, { timeout: 5000 });
  await settle(page);
  expect(await onBody(page)).toBe(true);
  expect(await page.locator("#ipe-root [autofocus]").count()).toBe(0);
});

test("focus-across-patch: a same-origin frame added by a render the tab did not cause never takes focus", async ({ page }) => {
  // The tick adds a frame of the fixture's own root, whose `autofocus` would
  // take focus from the body if the framed document shared the app's origin.
  await open(page, "noauto&tick&frame");
  await expect(page.locator("iframe#frame")).toHaveCount(1, { timeout: 5000 });
  await settle(page);
  expect(await onBody(page)).toBe(true);
  expect(await page.locator("iframe#frame").getAttribute("sandbox")).toBe("");
  // An opaque origin: the app cannot reach the framed document.
  expect(await page.evaluate(() => document.getElementById("frame").contentDocument)).toBeNull();
});

test("focus-across-patch: a raw iframe in a patch connects sandboxed", async ({ page }) => {
  // The raw markup bypasses the render sink: only the client's fence of the
  // detached holder sandboxes this frame.
  await open(page, "noauto&tick&frame");
  await expect(page.locator("iframe#rawframe")).toHaveCount(1, { timeout: 5000 });
  expect(await page.locator("iframe#rawframe").getAttribute("sandbox")).toBe("");
  expect(await page.evaluate(() => document.getElementById("rawframe").contentDocument)).toBeNull();
  await settle(page);
  expect(await onBody(page)).toBe(true);
});

test("focus-across-patch: another tab's autofocus field never takes focus from the body", async ({ browser }) => {
  const ctx = await browser.newContext();
  const a = await ctx.newPage();
  await open(a, "noauto");
  expect(await onBody(a)).toBe(true);
  const b = await ctx.newPage();
  await open(b, "noauto");
  await b.click("#keys");
  await expect.poll(() => focusedId(b)).toBe("root");
  await b.keyboard.press("F2");
  await expect.poll(() => focusedId(b)).toBe("ask");
  await a.bringToFront();
  await expect(a.locator("input#ask")).toHaveCount(1);
  await settle(a);
  expect(await onBody(a)).toBe(true);
  expect(await a.locator("#ipe-root [autofocus]").count()).toBe(0);
  await ctx.close();
});

test("focus-across-patch: a render a timer caused never moves focus", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  // The key arms the timer; the tick's render adds the autofocus field.
  await page.keyboard.press("F3");
  await expect(page.locator("input#subask")).toHaveCount(1, { timeout: 5000 });
  expect(await focusedId(page)).toBe("root");
});

test("focus-across-patch: a render landing after the user moved focus never moves it", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  await holdPatches(page);
  await page.keyboard.press("F2");
  const frame = await firstHeld(page);
  expect(typeof frame.focus).toBe("string");
  // The user clicks another field before the render lands.
  await page.click("input#note");
  expect(await focusedId(page)).toBe("note");
  await deliverHeld(page);
  await expect(page.locator("input#ask")).toHaveCount(1);
  expect(await focusedId(page)).toBe("note");
});

/**
 * Holds every file read the page starts: `readAsDataURL` queues the call, and
 * `__testReleaseReads` makes the queued reads in order.
 */
function holdFileReads() {
  const read = FileReader.prototype.readAsDataURL;
  window.__testReads = [];
  FileReader.prototype.readAsDataURL = function (blob) {
    window.__testReads.push(() => read.call(this, blob));
  };
  window.__testReleaseReads = () => {
    const reads = window.__testReads;
    window.__testReads = [];
    for (const run of reads) run();
  };
}

/**
 * Picks a small text file in `input#pick` and waits until its read is held.
 * The file is a path on disk: Playwright sets a path through the browser, so
 * the pick's `change` is trusted, while a buffer payload's `change` is raised
 * by an injected script and is not.
 */
async function pickHeld(page) {
  const file = test.info().outputPath("pick.txt");
  writeFileSync(file, "x");
  await page.setInputFiles("input#pick", file);
  await expect.poll(() => page.evaluate(() => window.__testReads.length)).toBe(1);
}

test("focus-across-patch: a file read finishing after the user moved focus never moves it", async ({ page }) => {
  // The read finishes after the pick: the event is sent then, and only the
  // act's own focus epoch tells that focus moved in between.
  await page.addInitScript(holdFileReads);
  await open(page);
  await pickHeld(page);
  await page.click("input#note");
  expect(await focusedId(page)).toBe("note");
  await holdPatches(page);
  await page.evaluate(() => window.__testReleaseReads());
  // The pick counted as the user's act: its send keeps a record of the
  // epoch read at the pick, which the click has since moved past.
  const frame = await firstHeld(page);
  expect(typeof frame.focus).toBe("string");
  const sent = await page.evaluate(() => ({
    records: window.__ipeFocusSends.map((r) => r.epoch),
    now: window.__ipeFocusEpoch,
  }));
  expect(sent.records).toHaveLength(1);
  expect(sent.records[0]).toBeLessThan(sent.now);
  await deliverHeld(page);
  await expect(page.locator("input#fileask")).toHaveCount(1);
  await settle(page);
  expect(await focusedId(page)).toBe("note");
});

test("focus-across-patch: a file read the user waited on focuses its autofocus field", async ({ page }) => {
  await page.addInitScript(holdFileReads);
  await open(page);
  await pickHeld(page);
  await page.evaluate(() => window.__testReleaseReads());
  await expect(page.locator("input#fileask")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("fileask");
});

test("focus-across-patch: an autofocus attribute patched onto a node on screen never reaches the DOM", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  const flag = await page.evaluate(() => document.getElementById("flag").getAttribute("ipe-id"));
  expect(flag).not.toBeNull();
  await holdPatches(page);
  await page.keyboard.press("q");
  const frame = await firstHeld(page);
  // The frame patches the attribute, with a non-empty value, onto the node.
  const set = frame.patches.find((p) => p.id === flag && p.attrs);
  expect(set?.attrs?.autofocus).toBe("autofocus");
  await deliverHeld(page);
  await expect(page.locator("#flag[data-on]")).toHaveCount(1);
  expect(await page.locator("#ipe-root [autofocus]").count()).toBe(0);
});

test("focus-across-patch: a frame behind the render on screen never moves focus", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  await holdPatches(page);
  await page.keyboard.press("F2");
  const frame = await firstHeld(page);
  expect(frame.tab).toBe(await page.evaluate(() => window.__ipeTabId));
  expect(typeof frame.focus).toBe("string");
  // The same frame diffed from a later render than the one on screen, naming
  // a target already on screen: only the step gate keeps focus where it is.
  const note = await page.evaluate(() => document.getElementById("note").getAttribute("ipe-id"));
  expect(note).not.toBeNull();
  const [inc, n] = frame.to.split(".");
  const behind = {
    ...frame,
    focus: note,
    from: `${inc}.${Number(n) + 1}`,
    to: `${inc}.${Number(n) + 2}`,
  };
  await page.evaluate((text) => {
    window.__ipeLiveFrames.patches = window.__testDeliver;
    window.__ipeLiveFrames.patches(text, false);
  }, JSON.stringify(behind));
  // The client resyncs to the full current render, which shows the field.
  await expect(page.locator("input#ask")).toHaveCount(1, { timeout: 10000 });
  expect(await focusedId(page)).toBe("root");
});

test("focus-across-patch: a stale frame never moves focus", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
  await holdPatches(page);
  await page.keyboard.press("F2");
  const frame = await firstHeld(page);
  expect(typeof frame.focus).toBe("string");
  const last = await page.evaluate(() => window.__ipeLastGlobalSeq);
  expect(last).toBeGreaterThan(0);
  // It names a target already on screen: only the stale gate keeps focus.
  const note = await page.evaluate(() => document.getElementById("note").getAttribute("ipe-id"));
  expect(note).not.toBeNull();
  const stale = { ...frame, globalSeq: last, focus: note };
  await page.evaluate((text) => {
    window.__testDeliver(text, false);
  }, JSON.stringify(stale));
  await expect(page.locator("input#ask")).toHaveCount(0);
  expect(await focusedId(page)).toBe("root");
  // The frame itself, in order, applies and focuses the field.
  await deliverHeld(page);
  await expect.poll(() => focusedId(page)).toBe("ask");
});

test("focus-across-patch: a target a later patch of the frame removes never takes focus", async ({ page }) => {
  const errors = [];
  page.on("pageerror", (e) => errors.push(e));
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  const host = await page.evaluate(() => document.getElementById("askhost").getAttribute("ipe-id"));
  expect(host).not.toBeNull();
  await holdPatches(page);
  await page.keyboard.press("F2");
  const frame = await firstHeld(page);
  expect(typeof frame.focus).toBe("string");
  // A last patch empties the field's host.
  const emptied = { ...frame, patches: [...frame.patches, { id: host, html: "" }] };
  await page.evaluate((text) => {
    window.__ipeLiveFrames.patches = window.__testDeliver;
    window.__testHeld = [];
    window.__ipeLiveFrames.patches(text, false);
  }, JSON.stringify(emptied));
  await expect.poll(() => page.evaluate(() => window.__ipeEpoch)).toBe(frame.to);
  await expect(page.locator("input#ask")).toHaveCount(0);
  expect(await focusedId(page)).toBe("root");
  expect(errors).toEqual([]);
});

test("focus-across-patch: an event no frame answers never withholds focus from a later one", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  // The answer to this key cannot be read, so the client abandons the event
  // and no frame ever answers it.
  let abandoned = false;
  await page.route(
    "**/_ipe/event",
    (route) => {
      abandoned = true;
      return route.fulfill({
        status: 409,
        headers: { "X-Ipe-Web": "1", "Content-Type": "application/json" },
        body: "{",
      });
    },
    { times: 1 },
  );
  await untilRoutesLive(page);
  await page.keyboard.press("j");
  await expect.poll(() => abandoned).toBe(true);
  // Focus moves after that event was sent, then comes back to the root.
  await page.click("input#note");
  expect(await focusedId(page)).toBe("note");
  await page.click("#keys");
  await expect.poll(() => focusedId(page)).toBe("root");
  // The next key's own render focuses its field.
  await page.keyboard.press("F2");
  await expect(page.locator("input#ask")).toHaveCount(1);
  await expect.poll(() => focusedId(page)).toBe("ask");
});

test("focus-across-patch: a focus the runtime puts back never moves focus by its handler's render", async ({ page }) => {
  await open(page);
  await clickAt(page, "#fchild");
  await expect.poll(() => focusedId(page)).toBe("fchild");
  // The key arms the timer; the tick swaps `fchild` out, the runtime puts
  // focus back on `fhost`, and `fhost`'s focus handler adds the autofocus field.
  await page.keyboard.press("F4");
  await expect(page.locator("#shiftrow")).toHaveCount(1, { timeout: 5000 });
  await expect(page.locator("input#focusask")).toHaveCount(1);
  await settle(page);
  expect(await focusedId(page)).toBe("fhost");
});

test("focus-across-patch: a pointer crossing a layout shift brings never moves focus", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  // The pointer rests where `hovertarget` lands once the tick's row pushes it down.
  const box = await page.locator("#hoverbelow").boundingBox();
  expect(box).not.toBeNull();
  const y = box.y + box.height / 2;
  await page.mouse.move(box.x + 2, y);
  await page.keyboard.press("F5");
  await expect(page.locator("#hoverpad")).toHaveCount(1, { timeout: 5000 });
  // A one-pixel drift: the browser raises the trusted crossing into the node
  // now under the pointer, whether or not it already did on the layout shift.
  await page.mouse.move(box.x + 3, y);
  await expect(page.locator("input#hoverask")).toHaveCount(1);
  await settle(page);
  expect(await focusedId(page)).toBe("root");
});

/**
 * Answers every event POST the page makes itself and records its body: the
 * server never sees the event, so no frame answers a send and takes its focus
 * record. The answer is an accept, so the client posts its next event.
 */
async function holdEvents(page) {
  const posts = [];
  await page.route("**/_ipe/event", async (route) => {
    posts.push(JSON.parse(route.request().postData() ?? "{}"));
    await route
      .fulfill({
        status: 200,
        headers: { "X-Ipe-Web": "1", "Content-Type": "application/json" },
        body: '{"seq":0,"patches":[]}',
      })
      .catch(() => {});
  });
  await untilRoutesLive(page);
  return { posts };
}

/** The seq of the first recorded POST whose first argument is `arg`. */
async function sentWith(events, arg) {
  await expect.poll(() => events.posts.some((b) => b.args?.[0] === arg)).toBe(true);
  return events.posts.find((b) => b.args?.[0] === arg).seq;
}

/** Whether the send at `seq` keeps a record of a user act. */
const recorded = (page, seq) => page.evaluate((s) => window.__ipeFocusSends.some((r) => r.seq === s), seq);

test("focus-across-patch: an edit an input method is still composing is no act of the user's", async ({ page }) => {
  await open(page);
  const field = page.locator("input#note");
  await field.click();
  const events = await holdEvents(page);
  // The DevTools protocol raises the composition as the browser's own trusted input.
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Input.imeSetComposition", { text: "a", selectionStart: 1, selectionEnd: 1 });
  const composed = await sentWith(events, "a");
  expect(await recorded(page, composed)).toBe(false);
  // Committing ends the composition: the next edit is the user's own.
  await cdp.send("Input.insertText", { text: "a" });
  await cdp.send("Input.insertText", { text: "b" });
  const typed = await sentWith(events, "ab");
  expect(await recorded(page, typed)).toBe(true);
  await expect(field).toBeFocused();
});

test("focus-across-patch: a key an input method takes is no act of the user's", async ({ page }) => {
  await open(page);
  await expect.poll(() => focusedId(page)).toBe("root");
  const events = await holdEvents(page);
  // A trusted key with the `keyCode` an input method gives the keys it takes.
  const cdp = await page.context().newCDPSession(page);
  const ime = { key: "Process", code: "KeyA", windowsVirtualKeyCode: 229, nativeVirtualKeyCode: 229 };
  await cdp.send("Input.dispatchKeyEvent", { type: "rawKeyDown", ...ime });
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", ...ime });
  const taken = await sentWith(events, "Process");
  expect(await recorded(page, taken)).toBe(false);
  // A plain key is the user's own.
  await page.keyboard.press("j");
  const pressed = await sentWith(events, "j");
  expect(await recorded(page, pressed)).toBe(true);
  expect(await focusedId(page)).toBe("root");
});

/** Whether `frame` writes `attr` in place and replaces no node's children. */
const inPlace = (frame, attr) =>
  frame.patches.every((p) => p.html === undefined) &&
  frame.patches.some((p) => p.attrs !== undefined && attr in p.attrs);

/** Whether `frame` replaces the children of the element whose `ipe-id` is `id`. */
const swaps = (frame, id) => frame.patches.some((p) => p.id === id && typeof p.html === "string");

/**
 * Focuses `untab` by a click, then presses `key` with the frame it causes held;
 * returns that frame, still held.
 */
async function untabHeld(page, key) {
  await page.click("#untab");
  await expect.poll(() => focusedId(page)).toBe("untab");
  await holdPatches(page);
  await page.keyboard.press(key);
  return firstHeld(page);
}

/** Clicks `selector` with the frame the click causes held; returns that frame. */
async function clickHeld(page, selector) {
  await holdPatches(page);
  await page.click(selector);
  expect(await focusedId(page)).toBe(selector.slice(1));
  return firstHeld(page);
}

/**
 * Hands the held frames to the client while holding back every animation
 * frame callback they request, so no focus check can wait on a frame count;
 * `runHeldAnimationFrames` lets them run.
 */
async function deliverHeldBeforeAnimationFrames(page) {
  await page.evaluate(() => {
    const request = window.requestAnimationFrame;
    window.__testAnimationFrames = [];
    window.requestAnimationFrame = (callback) => window.__testAnimationFrames.push(callback);
    window.__ipeLiveFrames.patches = window.__testDeliver;
    for (const [text, relayed] of window.__testHeld) window.__testDeliver(text, relayed);
    window.__testHeld = [];
    window.requestAnimationFrame = request;
  });
}

/** Runs the animation frame callbacks held back, then waits two rendering steps. */
async function runHeldAnimationFrames(page) {
  await page.evaluate(() => {
    for (const callback of window.__testAnimationFrames) callback(performance.now());
    window.__testAnimationFrames = [];
  });
  await settle(page);
}

test("focus-across-patch: an in-place tabindex removal lands focus on the focusable ancestor", async ({ page }) => {
  await open(page);
  const frame = await untabHeld(page, "F7");
  expect(inPlace(frame, "tabindex")).toBe(true);
  await deliverHeld(page);
  await expect(page.locator("#untab")).not.toHaveAttribute("tabindex");
  await expect.poll(() => focusedId(page)).toBe("keephost");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: a focused button disabled in place lands on the ancestor", async ({ page }) => {
  await open(page);
  const frame = await clickHeld(page, "#disableself");
  expect(inPlace(frame, "disabled")).toBe(true);
  // No animation frame runs until focus has landed: the browser's own drop is
  // answered by the event it raises, whenever it raises it.
  await deliverHeldBeforeAnimationFrames(page);
  await expect(page.locator("#disableself")).toBeDisabled();
  await expect.poll(() => focusedId(page)).toBe("keephost");
  await runHeldAnimationFrames(page);
  expect(await focusedId(page)).toBe("keephost");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: a drop the browser makes after a later untouched frame still lands on the ancestor", async ({ page }) => {
  await open(page);
  const frame = await clickHeld(page, "#disableself");
  expect(inPlace(frame, "disabled")).toBe(true);
  // A second frame, off the button's chain, held behind the first: both commit
  // in one task, before the browser drops focus from the disabled button.
  await page.keyboard.press("j");
  await expect.poll(() => page.evaluate(() => window.__testHeld.length)).toBe(2);
  const later = await page.evaluate(() => JSON.parse(window.__testHeld[1][0]));
  const chain = await page.evaluate(() => {
    const ids = [];
    for (let at = document.getElementById("disableself"); at; at = at.parentElement) {
      const id = at.getAttribute("ipe-id");
      if (id !== null) ids.push(id);
    }
    return ids;
  });
  expect(later.patches.length).toBeGreaterThan(0);
  expect(later.patches.some((p) => chain.includes(String(p.id)))).toBe(false);
  await deliverHeldBeforeAnimationFrames(page);
  await expect(page.locator("#disableself")).toBeDisabled();
  await expect(page.locator("#keys")).toHaveText("keys: j");
  await expect.poll(() => focusedId(page)).toBe("keephost");
  await runHeldAnimationFrames(page);
  expect(await focusedId(page)).toBe("keephost");
});

/** Waits one task posted after every task the page has posted so far, then two rendering steps. */
async function aTaskThenSettle(page) {
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 0)));
  await settle(page);
}

/** Blurs the element `id` from a script, as a page or widget script may. */
const blurById = (page, id) => page.evaluate((x) => document.getElementById(x).blur(), id);

test("focus-across-patch: a script blur of a node the frame did not touch stays on the body", async ({ page }) => {
  await open(page);
  const frame = await untabHeld(page, "j");
  const chain = await page.evaluate(() => {
    const ids = [];
    for (let at = document.getElementById("untab"); at; at = at.parentElement) {
      const id = at.getAttribute("ipe-id");
      if (id !== null) ids.push(id);
    }
    return ids;
  });
  expect(frame.patches.length).toBeGreaterThan(0);
  expect(frame.patches.some((p) => chain.includes(String(p.id)))).toBe(false);
  await deliverHeld(page);
  await expect(page.locator("#keys")).toHaveText("keys: j");
  expect(await focusedId(page)).toBe("untab");
  await blurById(page, "untab");
  await aTaskThenSettle(page);
  expect(await onBody(page)).toBe(true);
});

/** Focuses `note` by a click, then presses Escape with the panel swap it causes held, and delivers it. */
async function armOnNote(page) {
  await page.click("#note");
  await expect.poll(() => focusedId(page)).toBe("note");
  await holdPatches(page);
  await page.keyboard.press("Escape");
  const panel = await page.evaluate(() => document.getElementById("panel").getAttribute("ipe-id"));
  expect(swaps(await firstHeld(page), panel)).toBe(true);
  await deliverHeld(page);
  await expect(page.locator("#row")).toBeVisible();
  expect(await focusedId(page)).toBe("note");
}

test("focus-across-patch: the drop check answers once", async ({ page }) => {
  await open(page);
  await armOnNote(page);
  await blurById(page, "note");
  await expect.poll(() => focusedId(page)).toBe("note");
  await blurById(page, "note");
  await aTaskThenSettle(page);
  expect(await onBody(page)).toBe(true);
});

test("focus-across-patch: Tab to the next control after an armed frame is never taken back", async ({ page }) => {
  await open(page);
  await armOnNote(page);
  await page.keyboard.press("Tab");
  await expect.poll(() => focusedId(page)).toBe("drop");
  await aTaskThenSettle(page);
  expect(await focusedId(page)).toBe("drop");
});

test("focus-across-patch: an attribute that hides the focused node lands on the ancestor", async ({ page }) => {
  await open(page);
  const frame = await clickHeld(page, "#hideself");
  expect(inPlace(frame, "hidden")).toBe(true);
  await deliverHeld(page);
  await expect(page.locator("#hideself")).toBeHidden();
  await expect.poll(() => focusedId(page)).toBe("keephost");
  await page.keyboard.press("j");
  await expect(page.locator("#keys")).toHaveText("keys: j");
});

test("focus-across-patch: a swap and an in-place patch of the same state end on the same node", async ({ browser }) => {
  const ends = [];
  for (const key of ["F7", "F6"]) {
    // A context of its own: tabs of one context share the model.
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await open(page);
    const host = await page.evaluate(() => document.getElementById("keephost").getAttribute("ipe-id"));
    const frame = await untabHeld(page, key);
    expect(key === "F7" ? inPlace(frame, "tabindex") : swaps(frame, host)).toBe(true);
    await deliverHeld(page);
    await expect(page.locator("#untab")).not.toHaveAttribute("tabindex");
    await settle(page);
    await settle(page);
    ends.push(await focusedId(page));
    await ctx.close();
  }
  expect(ends).toEqual(["keephost", "keephost"]);
});

test("focus-across-patch: a click on blank space after a frame keeps focus on the body", async ({ page }) => {
  await open(page);
  await page.evaluate(() => {
    document.body.insertAdjacentHTML("beforeend", '<div id="away">away</div>');
  });
  // Chromium drops focus from a button disabled in place only in a task it
  // posts after the commit; a node made untabbable or hidden loses focus
  // inside the commit, where the keep's first check already lands it. The
  // press on blank space comes in the same task as the commit, before the drop.
  const frame = await clickHeld(page, "#disableself");
  expect(inPlace(frame, "disabled")).toBe(true);
  await page.evaluate(() => {
    window.__ipeLiveFrames.patches = window.__testDeliver;
    for (const [text, relayed] of window.__testHeld) window.__testDeliver(text, relayed);
    window.__testHeld = [];
    document.getElementById("away").dispatchEvent(new PointerEvent("pointerdown", {bubbles: true}));
  });
  await expect.poll(() => onBody(page)).toBe(true);
  await aTaskThenSettle(page);
  expect(await onBody(page)).toBe(true);
});

test("focus-across-patch: Tab into the browser chrome after a frame is never undone", async ({ page }) => {
  await open(page);
  // Chromium drops focus from a button disabled in place only in a task it
  // posts after the commit. A headless browser has no chrome to tab into: the
  // window's own `blur`, which focus leaving the document raises, is
  // dispatched in the same task as the commit, before the drop.
  const frame = await clickHeld(page, "#disableself");
  expect(inPlace(frame, "disabled")).toBe(true);
  await page.evaluate(() => {
    window.__ipeLiveFrames.patches = window.__testDeliver;
    for (const [text, relayed] of window.__testHeld) window.__testDeliver(text, relayed);
    window.__testHeld = [];
    window.dispatchEvent(new FocusEvent("blur"));
  });
  await expect.poll(() => onBody(page)).toBe(true);
  await aTaskThenSettle(page);
  expect(await onBody(page)).toBe(true);
});

test("focus-across-patch: a restore leaves the autofocus spend and the epoch unchanged", async ({ page }) => {
  await open(page);
  const frame = await untabHeld(page, "F7");
  expect(inPlace(frame, "tabindex")).toBe(true);
  const read = () => page.evaluate(() => [window.__ipeAutofocusSpent, window.__ipeFocusEpoch]);
  const before = await read();
  await deliverHeld(page);
  await expect.poll(() => focusedId(page)).toBe("keephost");
  expect(await read()).toEqual(before);
  // The user's next key still moves focus onto the autofocus field it opens.
  await page.keyboard.press("F2");
  await expect.poll(() => focusedId(page)).toBe("ask");
});

test("focus-across-patch: a restore of a drop the browser makes leaves the autofocus spend and the epoch unchanged", async ({ page }) => {
  await open(page);
  const frame = await clickHeld(page, "#disableself");
  expect(inPlace(frame, "disabled")).toBe(true);
  const read = () => page.evaluate(() => [window.__ipeAutofocusSpent, window.__ipeFocusEpoch]);
  const before = await read();
  await deliverHeld(page);
  await expect(page.locator("#disableself")).toBeDisabled();
  await expect.poll(() => focusedId(page)).toBe("keephost");
  expect(await read()).toEqual(before);
  await page.keyboard.press("F2");
  await expect.poll(() => focusedId(page)).toBe("ask");
});
