//! The browser `Ipe.Ffi.Js` port surface, served content-addressed with SRI.
//!
//! One ES module exposes the developer-facing `window.ipe` port object — the
//! IDENTICAL surface on the server-driven and the browser-WASM target:
//!
//! * `ipe.send(value)` — hand a JSON value to the Ipê program's inbound port.
//!   The value is stringified once and delivered to the runtime's in-channel
//!   (`js_subscribe` decodes it fail-closed).
//! * `ipe.onReceive(fn)` — register the handler the runtime calls with each
//!   outbound port frame a `js_send` produced (the frame is the canonical seal
//!   wire string; the handler parses it).
//! * `ipe.onSync(fn)` — alias of `onReceive` for a page that reads the outbound
//!   frame as a state sync rather than a message; one registration slot, so a
//!   page never wires two conflicting receivers.
//!
//! The module is addressed by the hash of its own bytes (`/_ipe/port.<hex16>.js`)
//! and pinned with an `integrity="sha256-<b64>"` SRI attribute — the same
//! content-addressing `widget_assets` uses, so a tampered byte makes the browser
//! refuse the module. The bytes are a fixed asset (no user input is ever spliced
//! in), so the address and SRI are constants of the build.

use sha2::{Digest, Sha256};

#[path = "native_bridge.rs"]
pub mod native_bridge;

/// Schemes a shared URL may carry — the Rust SSOT mirroring `Ipe.Browser.Share.shareSchemes`.
/// The JS `shareSink` scheme check is generated from this slice; adding a scheme here
/// automatically tightens both the typed Ipê layer and the JS defence-in-depth guard.
pub const SHARE_SCHEMES: &[&str] = &["http", "https"];

/// The byte length of a push application key, an uncompressed P-256 point.
pub const PUSH_APPLICATION_KEY_BYTES: usize = 65;

/// The byte length of a push receiver's authentication secret.
pub const PUSH_AUTH_SECRET_BYTES: usize = 16;

/// The version every canonical push subscription text carries.
pub const PUSH_SUBSCRIPTION_VERSION: u32 = 1;

/// The characters `Ipe.Json.Encode` writes as a `\uXXXX` escape where
/// `JSON.stringify` leaves them bare. The glue escapes them in a subscription
/// text, so the text it hands the app is the one spelling the Ipê parser accepts.
pub const PUSH_ENCODE_ESCAPED: [char; 5] = ['&', '<', '>', '\u{2028}', '\u{2029}'];

// --- port glue JS assembly ---
//
// The ES module is assembled from two raw-string halves; the scheme-check snippet
// between them is generated from `SHARE_SCHEMES` so the JS transport guard is
// always consistent with the Ipê typed layer.  The `LazyLock` builds the string
// once per process; `digest()`/`port_glue_path()`/`port_glue_integrity()` all
// derive from the assembled bytes.

/// The module's first lines: its banner and the opening of its closure.
const PORT_GLUE_JS_OPEN: &str =
    "// Ipe.Ffi.Js browser port surface. Values cross as JSON strings only.\n(function () {\n";

/// The native bridge channel: handle capture, the reply grammar, the handshake and routing.
const PORT_GLUE_JS_BRIDGE: &str = r#"  // The native bridge to a mobile shell. The shell's handle is captured once,
  // here, while the glue evaluates; no later code names the window slot, so page
  // content cannot stand in for it. A capability reaches the shell only when the
  // handle exists, the handshake answered this protocol version, and the shell
  // advertised the capability; otherwise its sink takes the web API path.
  var ownKey = Function.prototype.call.bind(Object.prototype.hasOwnProperty);
  function nativeCandidate(h) {
    if (h === null || (typeof h !== "object" && typeof h !== "function")) return null;
    if (typeof Element !== "undefined" && h instanceof Element) return null;
    return typeof h.postMessage === "function" ? h : null;
  }
  function captureNativeHandle() {
    if (typeof window === "undefined") return null;
    try {
      var listener = ownKey(window, BRIDGE_CHANNEL) ? nativeCandidate(window[BRIDGE_CHANNEL]) : null;
      if (listener !== null) {
        return { post: listener.postMessage.bind(listener), events: listener, answers: false };
      }
      var kit = ownKey(window, "webkit") ? window.webkit : null;
      var handlers = kit && typeof kit === "object" ? kit.messageHandlers : null;
      var handler = handlers && typeof handlers === "object" ? nativeCandidate(handlers[BRIDGE_CHANNEL]) : null;
      if (handler !== null) {
        return { post: handler.postMessage.bind(handler), events: null, answers: true };
      }
    } catch (_e) { /* a slot that throws is no handle */ }
    return null;
  }
  var nativeHandle = captureNativeHandle();
  var nativeState = nativeHandle === null ? "absent" : "pending";
  var nativeCaps = Object.create(null);
  var nativePending = Object.create(null);
  var nativePendingCount = 0;
  var nativeQueue = [];
  var nativeNextId = 1;
  // The UTF-8 length of `s`, the unit every bridge ceiling counts in.
  function utf8Bytes(s) {
    var n = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) { n += 1; }
      else if (c < 0x800) { n += 2; }
      else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length &&
               s.charCodeAt(i + 1) >= 0xdc00 && s.charCodeAt(i + 1) <= 0xdfff) { n += 4; i += 1; }
      else { n += 3; }
    }
    return n;
  }
  // Whether the JSON text `text`, already accepted by `JSON.parse`, repeats a
  // key within one object at any depth. `JSON.parse` keeps the last of two
  // equal keys where the runtime's reader refuses the text, so a reply both
  // halves read must carry each key once. Keys compare decoded.
  function hasRepeatedKey(text) {
    var stack = [];
    for (var i = 0; i < text.length; i++) {
      var c = text.charAt(i);
      var level = stack.length > 0 ? stack[stack.length - 1] : null;
      if (c === "\"") {
        var end = i + 1;
        while (end < text.length && text.charAt(end) !== "\"") {
          end += text.charAt(end) === "\\" ? 2 : 1;
        }
        if (level !== null && level.keys !== null && level.expectKey) {
          var key = JSON.parse(text.slice(i, end + 1));
          if (ownKey(level.keys, key)) return true;
          level.keys[key] = true;
          level.expectKey = false;
        }
        i = end;
      } else if (c === "{") {
        stack.push({ keys: Object.create(null), expectKey: true });
      } else if (c === "[") {
        stack.push({ keys: null, expectKey: false });
      } else if (c === "}" || c === "]") {
        stack.pop();
      } else if (c === "," && level !== null && level.keys !== null) {
        level.expectKey = true;
      }
    }
    return false;
  }
  // A reply resolves only the outstanding request it names: one JSON object of
  // `v`, `id` and exactly one of `ok` (an object) or `reject` (one of the closed
  // codes). Anything else is dropped, and its request settles at its deadline.
  function parseBridgeReply(text) {
    if (typeof text !== "string") return null;
    if (utf8Bytes(text) > BRIDGE_MAX_REPLY_BYTES) return null;
    var r;
    try { r = JSON.parse(text); } catch (_e) { return null; }
    if (hasRepeatedKey(text)) return null;
    if (r === null || typeof r !== "object" || Array.isArray(r)) return null;
    var keys = Object.keys(r);
    for (var i = 0; i < keys.length; i++) {
      if (keys[i] !== "v" && keys[i] !== "id" && keys[i] !== "ok" && keys[i] !== "reject") return null;
    }
    if (r.v !== BRIDGE_VERSION) return null;
    if (typeof r.id !== "string" || !ownKey(nativePending, r.id)) return null;
    var hasOk = ownKey(r, "ok");
    if (hasOk === ownKey(r, "reject")) return null;
    if (hasOk) {
      if (r.ok === null || typeof r.ok !== "object" || Array.isArray(r.ok)) return null;
      return { id: r.id, ok: r.ok };
    }
    if (BRIDGE_REJECTS.indexOf(r.reject) === -1) return null;
    return { id: r.id, reject: r.reject };
  }
  function nativeSettle(id, outcome) {
    if (!ownKey(nativePending, id)) return;
    var entry = nativePending[id];
    delete nativePending[id];
    nativePendingCount -= 1;
    clearTimeout(entry.timer);
    try { entry.settle(outcome); } catch (_e) { /* a settled sink never throws past the channel */ }
  }
  function nativeReceive(text) {
    var parsed = parseBridgeReply(text);
    if (parsed !== null) nativeSettle(parsed.id, parsed);
  }
  // Send one request; `settle` receives `{ ok: payload }` or `{ reject: code }`
  // exactly once: the reply, a local refusal, or the deadline.
  function nativeSend(op, args, settle) {
    if (nativePendingCount >= BRIDGE_MAX_OUTSTANDING || nativeNextId >= Number.MAX_SAFE_INTEGER) {
      settle({ reject: REJECT_LIMIT });
      return;
    }
    var id = op === OP_HELLO ? BRIDGE_HELLO_ID : (nativeNextId++).toString(16);
    var text;
    try { text = JSON.stringify({ v: BRIDGE_VERSION, id: id, cap: op[0], op: op[1], args: args }); }
    catch (_e) { settle({ reject: REJECT_REFUSED }); return; }
    if (utf8Bytes(text) > BRIDGE_MAX_REQUEST_BYTES) { settle({ reject: REJECT_LIMIT }); return; }
    var timer = setTimeout(function () { nativeSettle(id, { reject: REJECT_UNAVAILABLE }); }, BRIDGE_REPLY_DEADLINE_MS);
    nativePending[id] = { settle: settle, timer: timer };
    nativePendingCount += 1;
    var answer;
    try { answer = nativeHandle.post(text); }
    catch (_e) { nativeSettle(id, { reject: REJECT_UNAVAILABLE }); return; }
    if (nativeHandle.answers) {
      Promise.resolve(answer).then(
        function (reply) {
          var parsed = parseBridgeReply(reply);
          if (parsed !== null && parsed.id === id) nativeSettle(id, parsed);
        },
        function () { nativeSettle(id, { reject: REJECT_UNAVAILABLE }); }
      );
    }
  }
  // Run `viaNative` when the shell serves `cap`, else `viaWeb`; while the
  // handshake is in flight the call waits in a bounded queue.
  function nativeRoute(cap, viaNative, viaWeb, refuse) {
    if (nativeState === "pending") {
      if (nativeQueue.length >= BRIDGE_MAX_OUTSTANDING) { refuse(REJECT_LIMIT); return; }
      // A queued call runs inside the handshake's settle, past `deliver`: a throw
      // answers its own call unavailable and leaves the rest of the queue running.
      nativeQueue.push(function () {
        try { nativeRoute(cap, viaNative, viaWeb, refuse); } catch (_e) { refuse(REJECT_UNAVAILABLE); }
      });
      return;
    }
    if (nativeState === "ready" && nativeCaps[cap] === true) { viaNative(); } else { viaWeb(); }
  }
  function nativeHandshake(outcome) {
    var ok = outcome.ok;
    var caps = ok && ok.v === BRIDGE_VERSION && Array.isArray(ok.caps) ? ok.caps : null;
    if (caps === null) {
      nativeState = "absent";
    } else {
      for (var i = 0; i < caps.length; i++) {
        if (BRIDGE_CAPS.indexOf(caps[i]) !== -1) nativeCaps[caps[i]] = true;
      }
      nativeState = "ready";
    }
    var queued = nativeQueue;
    nativeQueue = [];
    for (var j = 0; j < queued.length; j++) queued[j]();
  }
  if (nativeHandle !== null) {
    if (nativeHandle.events !== null) {
      var onNativeMessage = function (e) { nativeReceive(e ? e.data : null); };
      if (typeof nativeHandle.events.addEventListener === "function") {
        nativeHandle.events.addEventListener("message", onNativeMessage);
      } else {
        nativeHandle.events.onmessage = onNativeMessage;
      }
    }
    nativeSend(OP_HELLO, {}, nativeHandshake);
  }
"#;

const PORT_GLUE_JS_HEAD: &str = r#"  var onReceive = null;
  // The document members the sinks read, bound from the prototypes before any
  // page content is consulted: an `img`, `form`, `embed`, `object` or `iframe`
  // named after a document member shadows that member with the element. Null
  // where the host has no document.
  var doc = typeof document === "undefined" || typeof Document === "undefined" ? null : (function (d) {
    function prop(name) {
      var desc = Object.getOwnPropertyDescriptor(Document.prototype, name);
      return function () { return desc && desc.get ? desc.get.call(d) : undefined; };
    }
    function method(proto, name) {
      return typeof proto[name] === "function" ? proto[name].bind(d) : null;
    }
    return {
      visibility: prop("visibilityState"),
      root: prop("documentElement"),
      fullscreenElement: prop("fullscreenElement"),
      create: method(Document.prototype, "createElement"),
      exitFullscreen: method(Document.prototype, "exitFullscreen"),
      on: method(EventTarget.prototype, "addEventListener")
    };
  })(document);
  // Return an inbound typed frame to the Ipê program: a decoded intent, never a
  // thrown error, so a host permission denial is an ordinary case the program's
  // subscription decodes (parse-don't-validate at the trust boundary). Each frame
  // carries its sink's `TAG_*` constant; every `Ipe.Browser.*.Internals`
  // decoder fails closed unless the tag is its own `portTag`, and `ipe.send`
  // refuses a page value carrying a reserved tag.
  // When `corId` is non-null, it is echoed untouched under `COR_ID_FIELD` so
  // the runtime routes this reply to the waiter that minted it rather than
  // broadcasting it to `js_subscribe` subscribers.
  function reply(frame, corId) {
    if (corId !== null && corId !== undefined) {
      frame[COR_ID_FIELD] = corId;
    }
    if (typeof window.__ipePortSend === "function") {
      try { window.__ipePortSend(JSON.stringify(frame)); }
      catch (_e) { /* best-effort inbound reply */ }
    }
  }
  // First-party Ipe.Browser.* sinks. Each recognises its own closed outbound
  // command shape and reaches exactly one Web API, trapping any host denial /
  // unavailability / timeout to a typed inbound frame (never a panic, never a
  // throw). The bytes are stdlib's and SRI-pinned, so a dependency cannot
  // substitute them.
  function clipboardSink(value, corId) {
    // Ipe.Browser.Clipboard: `WriteText text` -> navigator.clipboard.writeText.
    if (value && typeof value === "object" && typeof value.WriteText === "string") {
      var text = value.WriteText;
      if (!navigator || !navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        reply({ tag: TAG_CLIPBOARD, event: "write", ok: false, error: "unavailable" }, corId);
        return true;
      }
      navigator.clipboard.writeText(text).then(
        function () { reply({ tag: TAG_CLIPBOARD, event: "write", ok: true }, corId); },
        function () { reply({ tag: TAG_CLIPBOARD, event: "write", ok: false, error: "denied" }, corId); }
      );
      return true;
    }
    // Ipe.Browser.Clipboard: `ReadText` -> navigator.clipboard.readText. The
    // nullary variant is externally tagged as the bare string "ReadText".
    if (value === "ReadText") {
      if (!navigator || !navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
        reply({ tag: TAG_CLIPBOARD, event: "read", ok: false, error: "unavailable" }, corId);
        return true;
      }
      navigator.clipboard.readText().then(
        function (text) { reply({ tag: TAG_CLIPBOARD, event: "read", ok: true, text: String(text) }, corId); },
        function () { reply({ tag: TAG_CLIPBOARD, event: "read", ok: false, error: "denied" }, corId); }
      );
      return true;
    }
    return false;
  }
  // Ipe.Browser.Geolocation: `Current opts` / `Watch opts` / `ClearWatch id`
  // -> navigator.geolocation.getCurrentPosition / watchPosition / clearWatch. A
  // position resolves to a typed `Coords` frame; a host denial, position
  // unavailability, or timeout traps to the matching typed error frame — the
  // three inbound error variants the module enumerates exhaustively.
  var geoWatchIds = [];
  function geoOptions(opts) {
    // The Ipê `Options` record crosses as `{ enableHighAccuracy, timeout,
    // maximumAge }` (milliseconds). A non-positive `timeout` means "no deadline"
    // -> Infinity; a negative `maximumAge` is clamped to a fresh fix (0).
    var o = (opts && typeof opts === "object") ? opts : {};
    return {
      enableHighAccuracy: o.enableHighAccuracy === true,
      timeout: (typeof o.timeout === "number" && o.timeout > 0) ? o.timeout : Infinity,
      maximumAge: (typeof o.maximumAge === "number" && o.maximumAge > 0) ? o.maximumAge : 0,
    };
  }
  function makeGeoCallbacks(corId) {
    return {
      onPosition: function(pos) {
        var c = pos && pos.coords ? pos.coords : {};
        reply({
          tag: TAG_GEOLOCATION, ok: true,
          lat: Number(c.latitude), lng: Number(c.longitude), accuracy: Number(c.accuracy),
        }, corId);
      },
      onError: function(err) {
        // PERMISSION_DENIED=1, POSITION_UNAVAILABLE=2, TIMEOUT=3 — mapped to the
        // module's closed inbound error vocabulary; anything else is unavailable.
        var code = err && typeof err.code === "number" ? err.code : 2;
        var kind = code === 1 ? "denied" : (code === 3 ? "timeout" : "unavailable");
        reply({ tag: TAG_GEOLOCATION, ok: false, error: kind }, corId);
      },
    };
  }
  function geolocationSink(value, corId) {
    // An outbound `JsCmd` is externally tagged: a payload-carrying variant is
    // `{ Current: opts }` / `{ Watch: opts }`; the nullary `ClearWatch` is the
    // bare string `"ClearWatch"`.
    var isClear = value === "ClearWatch" ||
      (value && typeof value === "object" && value.ClearWatch !== undefined);
    var isCurrent = value && typeof value === "object" && value.Current !== undefined;
    var isWatch = value && typeof value === "object" && value.Watch !== undefined;
    if (!isCurrent && !isWatch && !isClear) return false;
    if (isClear) {
      if (geoWatchIds.length > 0 && navigator && navigator.geolocation &&
          typeof navigator.geolocation.clearWatch === "function") {
        for (var i = 0; i < geoWatchIds.length; i++) {
          navigator.geolocation.clearWatch(geoWatchIds[i]);
        }
      }
      geoWatchIds = [];
      return true;
    }
    if (!navigator || !navigator.geolocation) {
      reply({ tag: TAG_GEOLOCATION, ok: false, error: "unavailable" }, corId);
      return true;
    }
    var opts = geoOptions(isCurrent ? value.Current : value.Watch);
    var cbs = makeGeoCallbacks(corId);
    if (isCurrent) {
      if (typeof navigator.geolocation.getCurrentPosition !== "function") {
        reply({ tag: TAG_GEOLOCATION, ok: false, error: "unavailable" }, corId);
        return true;
      }
      navigator.geolocation.getCurrentPosition(cbs.onPosition, cbs.onError, opts);
    } else {
      if (typeof navigator.geolocation.watchPosition !== "function") {
        reply({ tag: TAG_GEOLOCATION, ok: false, error: "unavailable" }, corId);
        return true;
      }
      geoWatchIds.push(navigator.geolocation.watchPosition(cbs.onPosition, cbs.onError, opts));
    }
    return true;
  }
  // Ipe.Browser.Notification: `RequestPermission` / `Show { title, body, tag }`.
  // A shell serving notifications answers over the bridge; otherwise
  // Notification.requestPermission / new Notification. A grant resolves to a
  // typed `granted` frame; a denial or an absent API traps to the matching typed
  // error frame — never a throw.
  function notificationSink(value, corId) {
    // `RequestPermission` is the bare string; `Show` is `{ Show: options }`.
    var isRequest = value === "RequestPermission" ||
      (value && typeof value === "object" && value.RequestPermission !== undefined);
    var isShow = value && typeof value === "object" && value.Show !== undefined;
    if (!isRequest && !isShow) return false;
    var refuse = function (code) {
      reply({ tag: TAG_NOTIFICATION, ok: false, error: NOTIFICATION_REJECT_FRAME[code] }, corId);
    };
    nativeRoute(CAP_NOTIFICATION,
      function () { notificationNative(value, isRequest, corId, refuse); },
      function () { notificationWeb(value, isRequest, corId); },
      refuse);
    return true;
  }
  function notificationNative(value, isRequest, corId, refuse) {
    if (isRequest) {
      nativeSend(OP_NOTIFICATION_REQUEST, {}, function (outcome) {
        if (outcome.reject !== undefined) { refuse(outcome.reject); return; }
        var state = outcome.ok.state;
        if (state === STATE_GRANTED) {
          reply({ tag: TAG_NOTIFICATION, ok: true, event: "granted" }, corId);
        } else if (state === STATE_DENIED) {
          reply({ tag: TAG_NOTIFICATION, ok: false, error: "denied" }, corId);
        } else {
          refuse(REJECT_UNAVAILABLE);
        }
      });
      return;
    }
    var opts = (value.Show && typeof value.Show === "object") ? value.Show : {};
    var title = String(opts.title || "");
    var body = typeof opts.body === "string" ? opts.body : "";
    var tag = typeof opts.tag === "string" ? opts.tag : "";
    if (utf8Bytes(title) > NOTIFICATION_TITLE_MAX_BYTES || utf8Bytes(body) > NOTIFICATION_BODY_MAX_BYTES) {
      refuse(REJECT_LIMIT);
      return;
    }
    if (!NOTIFICATION_TAG_PATTERN.test(tag)) { refuse(REJECT_REFUSED); return; }
    nativeSend(OP_NOTIFICATION_SHOW, { title: title, body: body, tag: tag }, function (outcome) {
      if (outcome.reject !== undefined) { refuse(outcome.reject); return; }
      reply({ tag: TAG_NOTIFICATION, ok: true, event: "shown" }, corId);
    });
  }
  function notificationWeb(value, isRequest, corId) {
    if (typeof Notification === "undefined") {
      reply({ tag: TAG_NOTIFICATION, ok: false, error: "unavailable" }, corId);
      return;
    }
    if (isRequest) {
      if (typeof Notification.requestPermission !== "function") {
        reply({ tag: TAG_NOTIFICATION, ok: false, error: "unavailable" }, corId);
        return;
      }
      Promise.resolve(Notification.requestPermission()).then(
        function (perm) {
          if (perm === "granted") {
            reply({ tag: TAG_NOTIFICATION, ok: true, event: "granted" }, corId);
          } else {
            reply({ tag: TAG_NOTIFICATION, ok: false, error: "denied" }, corId);
          }
        },
        function () { reply({ tag: TAG_NOTIFICATION, ok: false, error: "denied" }, corId); }
      );
      return;
    }
    // Show: only display when permission is already granted; otherwise a typed
    // denial, never a silent no-op and never an unsolicited permission prompt.
    var opts = (value.Show && typeof value.Show === "object") ? value.Show : {};
    if (Notification.permission !== "granted") {
      reply({ tag: TAG_NOTIFICATION, ok: false, error: "denied" }, corId);
      return;
    }
    try {
      var body = typeof opts.body === "string" ? opts.body : "";
      var tag = typeof opts.tag === "string" ? opts.tag : "";
      new Notification(String(opts.title || ""), { body: body, tag: tag });
      reply({ tag: TAG_NOTIFICATION, ok: true, event: "shown" }, corId);
    } catch (_e) {
      reply({ tag: TAG_NOTIFICATION, ok: false, error: "unavailable" }, corId);
    }
  }
  // Ipe.Browser.Push: `PushSubscribe key` / `PushCurrent` / `PushUnsubscribe`.
  // A shell serving push answers over the bridge; otherwise the page's service
  // worker registration and its PushManager. Every call answers exactly one frame:
  // its own event or one closed refusal code, never a throw, and never a wait on
  // a worker that is not registered.
  function pushSink(value, corId) {
    var isObject = value !== null && typeof value === "object" && !Array.isArray(value);
    var op = null;
    var key = null;
    if (isObject && ownKey(value, "PushSubscribe")) {
      op = OP_PUSH_SUBSCRIBE;
      key = value.PushSubscribe;
    } else if (value === "PushCurrent" || (isObject && ownKey(value, "PushCurrent"))) {
      op = OP_PUSH_CURRENT;
    } else if (value === "PushUnsubscribe" || (isObject && ownKey(value, "PushUnsubscribe"))) {
      op = OP_PUSH_UNSUBSCRIBE;
    }
    if (op === null) return false;
    var settled = false;
    var answer = function (frame) {
      if (settled) return;
      settled = true;
      frame.tag = TAG_PUSH;
      reply(frame, corId);
    };
    var refuse = function (code) { answer({ ok: false, error: code }); };
    // The key is parsed again here, so no malformed key reaches either host.
    var keyBytes = null;
    if (op === OP_PUSH_SUBSCRIBE) {
      keyBytes = pushPointBytes(key);
      if (keyBytes === null) { refuse(REJECT_REFUSED); return true; }
    }
    nativeRoute(CAP_PUSH,
      function () { pushNative(op, key, answer, refuse); },
      function () { pushWeb(op, keyBytes, answer, refuse); },
      refuse);
    return true;
  }
  // The `n` bytes `text` spells in unpadded base64url, in its one canonical
  // spelling, or null.
  function pushBase64UrlBytes(text, n) {
    if (typeof text !== "string" || text.length !== Math.ceil(n * 4 / 3)) return null;
    if (!/^[A-Za-z0-9_-]+$/.test(text)) return null;
    var bin;
    try { bin = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "==".slice(0, (4 - text.length % 4) % 4)); }
    catch (_e) { return null; }
    if (bin.length !== n) return null;
    var bytes = new Uint8Array(n);
    for (var i = 0; i < n; i += 1) { bytes[i] = bin.charCodeAt(i); }
    return bufToB64url(bytes.buffer) === text ? bytes : null;
  }
  // An uncompressed P-256 point: 65 bytes led by the tag 0x04.
  function pushPointBytes(text) {
    var bytes = pushBase64UrlBytes(text, PUSH_APPLICATION_KEY_BYTES);
    return bytes !== null && bytes[0] === 4 ? bytes : null;
  }
  function pushNative(op, key, answer, refuse) {
    var args = op === OP_PUSH_SUBSCRIBE ? { applicationKey: key } : {};
    nativeSend(op, args, function (outcome) {
      if (outcome.reject !== undefined) { refuse(outcome.reject); return; }
      if (op === OP_PUSH_UNSUBSCRIBE) { answer({ ok: true, event: "unsubscribed" }); return; }
      var text = ownKey(outcome.ok, "subscription") ? outcome.ok.subscription : undefined;
      var event = op === OP_PUSH_SUBSCRIBE ? "subscribed" : "current";
      if (typeof text === "string" || (text === null && op === OP_PUSH_CURRENT)) {
        answer({ ok: true, event: event, subscription: text });
      } else {
        refuse(REJECT_REFUSED);
      }
    });
  }
  function pushWeb(op, keyBytes, answer, refuse) {
    var workers = typeof navigator !== "undefined" ? navigator.serviceWorker : undefined;
    if (!workers || typeof workers.getRegistration !== "function" || typeof PushManager === "undefined") {
      refuse(REJECT_UNAVAILABLE);
      return;
    }
    Promise.resolve()
      .then(function () { return workers.getRegistration(); })
      .then(function (registration) {
        var manager = registration ? registration.pushManager : null;
        if (!manager) { refuse(REJECT_UNAVAILABLE); return null; }
        if (op === OP_PUSH_SUBSCRIBE) return pushWebSubscribe(manager, keyBytes, answer, refuse);
        return Promise.resolve(manager.getSubscription()).then(function (subscription) {
          if (op === OP_PUSH_CURRENT) {
            if (!subscription) { answer({ ok: true, event: "current", subscription: null }); return null; }
            var text = pushWebText(subscription);
            if (text === null) { refuse(REJECT_UNAVAILABLE); } else { answer({ ok: true, event: "current", subscription: text }); }
            return null;
          }
          if (!subscription) { answer({ ok: true, event: "unsubscribed" }); return null; }
          return Promise.resolve(subscription.unsubscribe()).then(function (done) {
            if (done === false) { refuse(REJECT_UNAVAILABLE); } else { answer({ ok: true, event: "unsubscribed" }); }
          });
        });
      })
      .then(null, function (err) { refuse(pushWebRefusal(err)); });
  }
  // The browser checks the point lies on the curve before the key reaches the
  // Push API: a key it cannot import is refused.
  function pushWebSubscribe(manager, keyBytes, answer, refuse) {
    var subtle = typeof crypto !== "undefined" && crypto && crypto.subtle ? crypto.subtle : null;
    if (subtle === null || typeof subtle.importKey !== "function") { refuse(REJECT_UNAVAILABLE); return null; }
    return Promise.resolve()
      .then(function () { return subtle.importKey("raw", keyBytes, { name: "ECDH", namedCurve: "P-256" }, false, []); })
      .then(
        function () {
          return Promise.resolve(manager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes }))
            .then(function (subscription) {
              var text = pushWebText(subscription);
              if (text === null) { refuse(REJECT_UNAVAILABLE); } else { answer({ ok: true, event: "subscribed", subscription: text }); }
            });
        },
        function () { refuse(REJECT_REFUSED); }
      );
  }
  // The canonical text of a browser subscription, or null when its keys are not
  // the expected sizes. It is spelled as `Ipe.Json.Encode` spells it, which
  // escapes five characters `JSON.stringify` leaves bare: the Ipê parser accepts
  // only the text its own encoder renders.
  function pushWebText(subscription) {
    if (!subscription || typeof subscription.endpoint !== "string" || typeof subscription.getKey !== "function") return null;
    var receiver = bufToB64url(subscription.getKey("p256dh"));
    var auth = bufToB64url(subscription.getKey("auth"));
    if (pushPointBytes(receiver) === null || pushBase64UrlBytes(auth, PUSH_AUTH_SECRET_BYTES) === null) return null;
    return JSON.stringify({
      v: PUSH_SUBSCRIPTION_VERSION, kind: "web", endpoint: subscription.endpoint, p256dh: receiver, auth: auth,
    }).replace(PUSH_ENCODE_ESCAPED, pushEncodeEscape);
  }
  function pushEncodeEscape(c) {
    return "\\u" + ("000" + c.charCodeAt(0).toString(16)).slice(-4);
  }
  function pushWebRefusal(err) {
    return err && err.name === "NotAllowedError" ? REJECT_DENIED : REJECT_UNAVAILABLE;
  }
  // Ipe.Browser.Storage: `Get key` / `Set { key, value }` / `Remove key` / `Clear`
  // -> localStorage.getItem / setItem / removeItem / clear. A read resolves to a
  // typed value frame (value omitted for an absent key); a private-mode quota throw
  // or an absent store traps to `unavailable` — never a throw.
  function storageSink(value, corId) {
    var isGet = value && typeof value === "object" && value.Get !== undefined;
    var isSet = value && typeof value === "object" && value.Set !== undefined;
    var isRemove = value && typeof value === "object" && value.Remove !== undefined;
    var isClear = value === "Clear" ||
      (value && typeof value === "object" && value.Clear !== undefined);
    if (!isGet && !isSet && !isRemove && !isClear) return false;
    var store = null;
    try { store = window.localStorage; } catch (_e) { store = null; }
    if (!store) {
      reply({ tag: TAG_STORAGE, ok: false, error: "unavailable" }, corId);
      return true;
    }
    try {
      if (isGet) {
        var got = store.getItem(String(value.Get));
        if (got === null || got === undefined) {
          reply({ tag: TAG_STORAGE, ok: true, event: "get" }, corId);
        } else {
          reply({ tag: TAG_STORAGE, ok: true, event: "get", value: String(got) }, corId);
        }
      } else if (isSet) {
        var entry = (value.Set && typeof value.Set === "object") ? value.Set : {};
        store.setItem(String(entry.key || ""), String(entry.value || ""));
        reply({ tag: TAG_STORAGE, ok: true, event: "set" }, corId);
      } else if (isRemove) {
        store.removeItem(String(value.Remove));
        reply({ tag: TAG_STORAGE, ok: true, event: "remove" }, corId);
      } else {
        store.clear();
        reply({ tag: TAG_STORAGE, ok: true, event: "clear" }, corId);
      }
    } catch (_e2) {
      reply({ tag: TAG_STORAGE, ok: false, error: "unavailable" }, corId);
    }
    return true;
  }
  // Ipe.Browser.Vibration: `Vibrate ms` / `Pattern [..]` / `Cancel`
  // -> navigator.vibrate(ms) / vibrate([..]) / vibrate(0). A supported actuator
  // replies `vibrated`; an absent API or a rejected request traps to `unavailable`.
  function vibrationSink(value, corId) {
    var isVibrate = value && typeof value === "object" && value.Vibrate !== undefined;
    var isPattern = value && typeof value === "object" && value.Pattern !== undefined;
    var isCancel = value === "Cancel" ||
      (value && typeof value === "object" && value.Cancel !== undefined);
    if (!isVibrate && !isPattern && !isCancel) return false;
    if (!navigator || typeof navigator.vibrate !== "function") {
      reply({ tag: TAG_VIBRATION, ok: false, error: "unavailable" }, corId);
      return true;
    }
    var arg;
    if (isVibrate) {
      arg = Number(value.Vibrate) || 0;
    } else if (isPattern) {
      arg = Array.isArray(value.Pattern) ? value.Pattern.map(function (n) { return Number(n) || 0; }) : [];
    } else {
      arg = 0;
    }
    var accepted = false;
    try { accepted = navigator.vibrate(arg); } catch (_e) { accepted = false; }
    if (accepted) {
      reply({ tag: TAG_VIBRATION, ok: true }, corId);
    } else {
      reply({ tag: TAG_VIBRATION, ok: false, error: "unavailable" }, corId);
    }
    return true;
  }
  // Ipe.Browser.Share: `Share { title, text, url }` -> navigator.share. A
  // completion replies `shared`; a user dismissal (AbortError) traps to
  // `cancelled`, an absent API to `unavailable` — never a throw. Empty payload
  // fields are omitted so the platform sheet only shows populated fields.
  //
  // The URL scheme is allowlisted here to `http`/`https` before it reaches
  // `navigator.share`, mirroring the `Ipe.Browser.Share.shareSchemes` seal. This
  // is a second, transport-level boundary independent of the ipe-level `ShareUrl`
  // type: the raw JS transport is not ipe-typed, so a `data:`/`file:` URL that
  // slips past the type (or is injected at the JS layer) is turned back here.
  // Absent proof the scheme is `http`/`https`, the URL is dropped from the
  // payload — never passed through — so no exfiltrating scheme reaches the sheet.
  // The scheme check itself is generated from the `SHARE_SCHEMES` SSOT and spliced
  // in after this half, so the JS allowlist can never drift from the Ipê layer.
  function shareSink(value, corId) {
    if (!(value && typeof value === "object" && value.Share !== undefined)) return false;
    if (!navigator || typeof navigator.share !== "function") {
      reply({ tag: TAG_SHARE, ok: false, error: "unavailable" }, corId);
      return true;
    }
    var p = (value.Share && typeof value.Share === "object") ? value.Share : {};
    var data = {};
    if (typeof p.title === "string" && p.title !== "") data.title = p.title;
    if (typeof p.text === "string" && p.text !== "") data.text = p.text;
"#;

// The tail of the share sink + rest of the module — spliced in after the
// generated scheme check.
const PORT_GLUE_JS_TAIL: &str = r#"    try {
      navigator.share(data).then(
        function () { reply({ tag: TAG_SHARE, ok: true }, corId); },
        function (err) {
          var name = err && err.name ? String(err.name) : "";
          var kind = name === "AbortError" ? "cancelled" : "unavailable";
          reply({ tag: TAG_SHARE, ok: false, error: kind }, corId);
        }
      );
    } catch (_e) {
      reply({ tag: TAG_SHARE, ok: false, error: "unavailable" }, corId);
    }
    return true;
  }
  // Ipe.Browser.Battery: `Query` / `Watch` -> navigator.getBattery(). A reading
  // frame carries charging / level / chargingTime / dischargingTime; a
  // never-ending time (`Infinity`) is normalised to the -1 sentinel. An absent API
  // traps to `unavailable` — never a throw. `Watch` also attaches change listeners
  // that push fresh readings.
  function batteryReadingFrame(bat, corId) {
    function finite(x) {
      var n = Number(x);
      return (isFinite(n)) ? n : -1;
    }
    reply({
      tag: TAG_BATTERY, ok: true,
      charging: bat.charging === true,
      level: Number(bat.level),
      chargingTime: finite(bat.chargingTime),
      dischargingTime: finite(bat.dischargingTime),
    }, corId);
  }
  function batterySink(value, corId) {
    var isQuery = value === "Query" ||
      (value && typeof value === "object" && value.Query !== undefined);
    var isWatch = value === "Watch" ||
      (value && typeof value === "object" && value.Watch !== undefined);
    if (!isQuery && !isWatch) return false;
    if (!navigator || typeof navigator.getBattery !== "function") {
      reply({ tag: TAG_BATTERY, ok: false, error: "unavailable" }, corId);
      return true;
    }
    navigator.getBattery().then(
      function (bat) {
        batteryReadingFrame(bat, corId);
        if (isWatch) {
          // A watch subscription receives every subsequent change as a fresh
          // broadcast reading; the change events carry no correlation id.
          var push = function () { batteryReadingFrame(bat, null); };
          bat.addEventListener("chargingchange", push);
          bat.addEventListener("levelchange", push);
          bat.addEventListener("chargingtimechange", push);
          bat.addEventListener("dischargingtimechange", push);
        }
      },
      function () { reply({ tag: TAG_BATTERY, ok: false, error: "unavailable" }, corId); }
    );
    return true;
  }
  // Ipe.Browser.NetworkInfo: `Query` / `Watch` -> navigator.connection. A reading
  // frame carries effectiveType / downlink / rtt / saveData; an absent API traps to
  // `unavailable` — never a throw. `Watch` attaches a `change` listener that pushes
  // fresh readings.
  function networkInfoReadingFrame(conn, corId) {
    reply({
      tag: TAG_NETWORK_INFO, ok: true,
      effectiveType: typeof conn.effectiveType === "string" ? conn.effectiveType : "",
      downlink: Number(conn.downlink) || 0,
      rtt: Number(conn.rtt) || 0,
      saveData: conn.saveData === true,
    }, corId);
  }
  function networkInfoSink(value, corId) {
    var isQuery = value === "Query" ||
      (value && typeof value === "object" && value.Query !== undefined);
    var isWatch = value === "Watch" ||
      (value && typeof value === "object" && value.Watch !== undefined);
    if (!isQuery && !isWatch) return false;
    var conn = navigator ? (navigator.connection || navigator.mozConnection || navigator.webkitConnection) : null;
    if (!conn) {
      reply({ tag: TAG_NETWORK_INFO, ok: false, error: "unavailable" }, corId);
      return true;
    }
    networkInfoReadingFrame(conn, corId);
    if (isWatch && typeof conn.addEventListener === "function") {
      // A watch subscription receives every subsequent change as a fresh
      // broadcast reading; the change event carries no correlation id.
      conn.addEventListener("change", function () { networkInfoReadingFrame(conn, null); });
    }
    return true;
  }
  // Ipe.Browser.FilePicker: `PickFile` / `PickImage` -> <input type="file">.
  // A transient file-input element is created programmatically; after the user
  // selects a file, `FileReader.readAsDataURL` reads the contents and the full
  // data: URL is returned as the `dataUrl` field. A user cancellation resolves
  // to the typed `cancelled` frame; an absent File API or a read error to
  // `unavailable` — never a thrown error or a silent drop.
  function filePickerSink(value, corId) {
    var isPickFile = value === "PickFile" ||
      (value && typeof value === "object" && value.PickFile !== undefined);
    var isPickImage = value === "PickImage" ||
      (value && typeof value === "object" && value.PickImage !== undefined);
    if (!isPickFile && !isPickImage) return false;
    if (!doc || typeof File === "undefined" || typeof FileReader === "undefined") {
      reply({ tag: TAG_FILE, ok: false, error: "unavailable" }, corId);
      return true;
    }
    var input = doc.create("input");
    input.type = "file";
    if (isPickImage) {
      input.accept = "image/*";
    }
    var settled = false;
    input.addEventListener("change", function () {
      if (settled) return;
      settled = true;
      var file = input.files && input.files[0];
      if (!file) {
        reply({ tag: TAG_FILE, ok: false, error: "cancelled" }, corId);
        return;
      }
      var reader = new FileReader();
      reader.onload = function (ev) {
        reply({
          tag: TAG_FILE, ok: true,
          name: String(file.name),
          mime: String(file.type || "application/octet-stream"),
          dataUrl: String(ev.target.result),
        }, corId);
      };
      reader.onerror = function () {
        reply({ tag: TAG_FILE, ok: false, error: "unavailable" }, corId);
      };
      reader.readAsDataURL(file);
    });
    // A focus event after the dialog closes without a selection signals cancel.
    window.addEventListener("focus", function onFocus() {
      window.removeEventListener("focus", onFocus);
      setTimeout(function () {
        if (!settled) {
          settled = true;
          reply({ tag: TAG_FILE, ok: false, error: "cancelled" }, corId);
        }
      }, 400);
    }, { once: true });
    input.click();
    return true;
  }
  // Ipe.Browser.Camera: `CapturePhoto` -> <input type="file" capture="environment"
  // accept="image/*">. On mobile this directs the OS to open the camera; on
  // desktop it falls back to a plain image file picker. The result shape is
  // identical: a Captured frame carrying name / mime / dataUrl. A user
  // cancellation resolves to `cancelled`; an absent File API to `unavailable`.
  function cameraSink(value, corId) {
    var isCapture = value === "CapturePhoto" ||
      (value && typeof value === "object" && value.CapturePhoto !== undefined);
    if (!isCapture) return false;
    if (!doc || typeof File === "undefined" || typeof FileReader === "undefined") {
      reply({ tag: TAG_CAMERA, ok: false, error: "unavailable" }, corId);
      return true;
    }
    var input = doc.create("input");
    input.type = "file";
    input.accept = "image/*";
    input.capture = "environment";
    var settled = false;
    input.addEventListener("change", function () {
      if (settled) return;
      settled = true;
      var file = input.files && input.files[0];
      if (!file) {
        reply({ tag: TAG_CAMERA, ok: false, error: "cancelled" }, corId);
        return;
      }
      var reader = new FileReader();
      reader.onload = function (ev) {
        reply({
          tag: TAG_CAMERA, ok: true,
          name: String(file.name),
          mime: String(file.type || "image/jpeg"),
          dataUrl: String(ev.target.result),
        }, corId);
      };
      reader.onerror = function () {
        reply({ tag: TAG_CAMERA, ok: false, error: "unavailable" }, corId);
      };
      reader.readAsDataURL(file);
    });
    window.addEventListener("focus", function onFocus() {
      window.removeEventListener("focus", onFocus);
      setTimeout(function () {
        if (!settled) {
          settled = true;
          reply({ tag: TAG_CAMERA, ok: false, error: "cancelled" }, corId);
        }
      }, 400);
    }, { once: true });
    input.click();
    return true;
  }
  // Ipe.Browser.Microphone: `CaptureAudio { maxDurationMs, mimeType }` →
  // getUserMedia({ audio: true }) → MediaRecorder. The host records for
  // `maxDurationMs` milliseconds (capped at 8 000 ms to fit inside the
  // Js.request deadline), collects ondataavailable chunks, assembles them into
  // one Blob, reads it via FileReader.readAsDataURL, and replies ONCE with the
  // base-64 audio data URL. Every host trap (getUserMedia rejection, absent
  // MediaRecorder, permission denied) → a typed Denied or Unavailable frame,
  // never a throw. No eval, no innerHTML.
  function microphoneSink(value, corId) {
    var opts = value && typeof value === "object" && value.CaptureAudio;
    if (!opts || typeof opts !== "object") return false;
    // Deny-by-default: require corId so the result is only routed to the
    // correct one-shot waiter, never broadcast to js_subscribe subscribers.
    if (corId === null || corId === undefined) {
      return true; // recognised but uncorrelated — swallow, never broadcast
    }
    // Cap maxDurationMs at 8 000 ms: the Js.request deadline is 10 s; the
    // sink needs the remainder for Blob assembly and FileReader.readAsDataURL.
    var maxMs = (typeof opts.maxDurationMs === "number" && opts.maxDurationMs > 0)
      ? Math.min(opts.maxDurationMs, 8000) : 3000;
    var mimeType = (typeof opts.mimeType === "string" && opts.mimeType !== "")
      ? opts.mimeType : "";
    if (!navigator || typeof navigator.mediaDevices === "undefined" ||
        typeof navigator.mediaDevices.getUserMedia !== "function") {
      reply({ tag: TAG_MICROPHONE, ok: false, error: "unavailable" }, corId);
      return true;
    }
    if (typeof MediaRecorder === "undefined") {
      reply({ tag: TAG_MICROPHONE, ok: false, error: "unavailable" }, corId);
      return true;
    }
    navigator.mediaDevices.getUserMedia({ audio: true }).then(
      function (stream) {
        var recOpts = {};
        // Only set the mimeType when the browser reports it as supported;
        // passing an unsupported type throws a NotSupportedError.
        if (mimeType !== "" && MediaRecorder.isTypeSupported(mimeType)) {
          recOpts.mimeType = mimeType;
        }
        var recorder;
        try {
          recorder = new MediaRecorder(stream, recOpts);
        } catch (_e) {
          stream.getTracks().forEach(function (t) { t.stop(); });
          reply({ tag: TAG_MICROPHONE, ok: false, error: "unavailable" }, corId);
          return;
        }
        var chunks = [];
        var actualMime = recorder.mimeType || "audio/webm";
        var startTime = Date.now();
        var settled = false;
        function finish() {
          if (settled) return;
          settled = true;
          stream.getTracks().forEach(function (t) { t.stop(); });
          var blob = new Blob(chunks, { type: actualMime });
          var durationMs = Math.min(Date.now() - startTime, maxMs);
          var reader = new FileReader();
          reader.onload = function (ev) {
            reply({
              tag: TAG_MICROPHONE, ok: true,
              data: String(ev.target.result),
              mime: actualMime,
              durationMs: durationMs,
            }, corId);
          };
          reader.onerror = function () {
            reply({ tag: TAG_MICROPHONE, ok: false, error: "unavailable" }, corId);
          };
          reader.readAsDataURL(blob);
        }
        recorder.ondataavailable = function (ev) {
          if (ev.data && ev.data.size > 0) {
            chunks.push(ev.data);
          }
        };
        recorder.onstop = finish;
        recorder.onerror = function () {
          if (!settled) {
            settled = true;
            stream.getTracks().forEach(function (t) { t.stop(); });
            reply({ tag: TAG_MICROPHONE, ok: false, error: "unavailable" }, corId);
          }
        };
        try {
          recorder.start();
        } catch (_e) {
          stream.getTracks().forEach(function (t) { t.stop(); });
          reply({ tag: TAG_MICROPHONE, ok: false, error: "unavailable" }, corId);
          return;
        }
        setTimeout(function () {
          if (recorder.state !== "inactive") {
            try { recorder.stop(); } catch (_e) { finish(); }
          }
        }, maxMs);
      },
      function (err) {
        // getUserMedia rejection — map to typed denial or unavailability.
        var name = err && err.name ? String(err.name) : "";
        var kind = name === "NotAllowedError" || name === "PermissionDeniedError"
          ? "denied" : "unavailable";
        reply({ tag: TAG_MICROPHONE, ok: false, error: kind }, corId);
      }
    );
    return true;
  }
  // Ipe.Browser.Recorder: `Start { video, mimeType, timesliceMs }` / `Stop` ->
  // getUserMedia({ audio: true[, video: true] }) + MediaRecorder, delivered as a
  // bounded session-stream: one `started` frame, N `chunk` data-URL frames (one
  // per ondataavailable blob), then a terminal `ended` frame on Stop or a
  // host-side track end. All frames are broadcast (corId stripped) exactly like
  // the Gamepad session stream.
  //
  // Fail-closed by construction:
  //   * `recorderActive` is a ONE-WAY flag: `Stop` (and any host-side track end)
  //     flips it to false BEFORE stopping the recorder / releasing the tracks, and
  //     `ondataavailable` drops its blob when the flag is false — so NO `chunk`
  //     frame is ever emitted after the session closes.
  //   * a getUserMedia rejection -> a typed `denied` (NotAllowedError) or
  //     `unavailable` frame; an absent getUserMedia / MediaRecorder -> `unavailable`.
  //     Never a throw, never a leaked track.
  //   * a fresh `Start` first tears the previous session down (flag off, recorder
  //     stopped, tracks released) and bumps the grant epoch, so a double Start
  //     cannot leave two live streams — the earlier, now-stale grant releases its
  //     tracks when it resolves instead of going live.
  //   * a `Stop` (even with nothing active) bumps the grant epoch too, so a Start
  //     whose getUserMedia is still pending is cancelled: when it resolves it
  //     releases the granted tracks and emits no `started`/`chunk` frame.
  var recorderState = null; // { recorder, stream, active }
  // Monotonic generation for the in-flight getUserMedia grant. Each Start
  // captures the current value; a later Stop / teardown / Start bumps it, so a
  // grant that resolves after its session was closed or superseded sees a stale
  // epoch and releases its just-granted tracks instead of going live.
  var recorderEpoch = 0;
  function recorderTeardown() {
    // Invalidate any pending grant so a getUserMedia still in flight cancels.
    recorderEpoch += 1;
    if (recorderState === null) return;
    // Flip the one-way active flag FIRST so a racing ondataavailable is dropped.
    recorderState.active = false;
    var st = recorderState;
    recorderState = null;
    try {
      if (st.recorder && st.recorder.state !== "inactive") { st.recorder.stop(); }
    } catch (_e) { /* best-effort */ }
    try {
      if (st.stream) { st.stream.getTracks().forEach(function (t) { t.stop(); }); }
    } catch (_e) { /* best-effort */ }
  }
  function recorderSink(value, _corId) {
    var startOpts = value && typeof value === "object" && value.Start;
    var isStop = value === "Stop" ||
      (value && typeof value === "object" && value.Stop !== undefined);
    if ((!startOpts || typeof startOpts !== "object") && !isStop) return false;
    if (isStop) {
      // Close the session: teardown flips the flag and releases tracks, then we
      // emit the single terminal `ended` frame. A no-op when nothing is active.
      var wasActive = recorderState !== null;
      recorderTeardown();
      if (wasActive) { reply({ tag: TAG_RECORDER, event: "ended" }, null); }
      return true;
    }
    // isStart. Tear down any prior session so a double Start never leaves two
    // live getUserMedia streams running.
    recorderTeardown();
    var wantVideo = startOpts.video === true;
    var mimeType = (typeof startOpts.mimeType === "string" && startOpts.mimeType !== "")
      ? startOpts.mimeType : "";
    // Clamp the chunk interval to a >= 100 ms floor: a zero/negative timeslice
    // would spin ondataavailable every event-loop tick.
    var timeslice = (typeof startOpts.timesliceMs === "number" && startOpts.timesliceMs >= 100)
      ? startOpts.timesliceMs : 1000;
    if (!navigator || typeof navigator.mediaDevices === "undefined" ||
        typeof navigator.mediaDevices.getUserMedia !== "function" ||
        typeof MediaRecorder === "undefined") {
      reply({ tag: TAG_RECORDER, event: "unavailable" }, null);
      return true;
    }
    var constraints = wantVideo ? { audio: true, video: true } : { audio: true };
    // Capture this Start's generation. If a Stop / teardown / later Start bumps
    // the epoch while getUserMedia is pending, both arms below see the mismatch
    // and abandon the grant.
    var myEpoch = ++recorderEpoch;
    navigator.mediaDevices.getUserMedia(constraints).then(
      function (stream) {
        // A superseded or cancelled grant: release the just-granted tracks and
        // start / emit nothing, so no camera or mic stays live past its session.
        if (myEpoch !== recorderEpoch) {
          stream.getTracks().forEach(function (t) { t.stop(); });
          return;
        }
        var recOpts = {};
        if (mimeType !== "" && MediaRecorder.isTypeSupported(mimeType)) {
          recOpts.mimeType = mimeType;
        }
        var recorder;
        try {
          recorder = new MediaRecorder(stream, recOpts);
        } catch (_e) {
          stream.getTracks().forEach(function (t) { t.stop(); });
          reply({ tag: TAG_RECORDER, event: "unavailable" }, null);
          return;
        }
        var actualMime = recorder.mimeType || (wantVideo ? "video/webm" : "audio/webm");
        recorderState = { recorder: recorder, stream: stream, active: true };
        recorder.ondataavailable = function (ev) {
          // Deny-by-default: drop a blob that arrives after the session closed —
          // this is the no-frame-after-close guarantee at the sink.
          if (!recorderState || recorderState.active !== true) return;
          if (!ev.data || ev.data.size <= 0) return;
          var reader = new FileReader();
          reader.onload = function (rev) {
            // Re-check the flag at delivery time: a Stop may have arrived while the
            // FileReader was decoding this chunk.
            if (!recorderState || recorderState.active !== true) return;
            reply({
              tag: TAG_RECORDER, event: "chunk",
              data: String(rev.target.result),
              mime: actualMime,
            }, null);
          };
          reader.onerror = function () { /* drop an unreadable chunk, never throw */ };
          reader.readAsDataURL(ev.data);
        };
        recorder.onstop = function () {
          // A host-side track end (user revokes, device unplugged) also lands here.
          if (recorderState !== null) {
            recorderTeardown();
            reply({ tag: TAG_RECORDER, event: "ended" }, null);
          }
        };
        recorder.onerror = function () {
          if (recorderState !== null) {
            recorderTeardown();
            reply({ tag: TAG_RECORDER, event: "ended" }, null);
          }
        };
        try {
          recorder.start(timeslice);
        } catch (_e) {
          recorderTeardown();
          reply({ tag: TAG_RECORDER, event: "unavailable" }, null);
          return;
        }
        reply({ tag: TAG_RECORDER, event: "started", mime: actualMime }, null);
      },
      function (err) {
        // A rejection for a superseded or cancelled grant is not this session's
        // to report: stay silent so no stale denied/unavailable frame leaks out.
        if (myEpoch !== recorderEpoch) { return; }
        var name = err && err.name ? String(err.name) : "";
        var kind = name === "NotAllowedError" || name === "PermissionDeniedError"
          ? "denied" : "unavailable";
        reply({ tag: TAG_RECORDER, event: kind }, null);
      }
    );
    return true;
  }
  // Ipe.Browser.Speech: `Speak { text, options }` → speechSynthesis.speak.
  // Cancels any queued utterance first, constructs a SpeechSynthesisUtterance,
  // applies rate/pitch/volume/lang from options, and calls speechSynthesis.speak.
  // Resolves once via `onend` (Spoken) or `onerror` (Failed). An absent API
  // traps to Unavailable — never a throw, never a broadcast.
  // `Cancel` calls speechSynthesis.cancel() and sends no reply.
  function speechSink(value, corId) {
    var isSpeak = value && typeof value === "object" && value.Speak !== undefined;
    var isCancel = value === "Cancel" ||
      (value && typeof value === "object" && value.Cancel !== undefined);
    if (!isSpeak && !isCancel) return false;
    if (isCancel) {
      if (window.speechSynthesis && typeof window.speechSynthesis.cancel === "function") {
        try { window.speechSynthesis.cancel(); } catch (_e) { /* best-effort */ }
      }
      return true;
    }
    // isSpeak — require corId so the result is only routed to the correct
    // one-shot waiter, never broadcast to js_subscribe subscribers.
    if (corId === null || corId === undefined) {
      return true; // recognised but uncorrelated — swallow, never broadcast
    }
    if (!window.speechSynthesis || typeof window.speechSynthesis.speak !== "function" ||
        typeof SpeechSynthesisUtterance === "undefined") {
      reply({ tag: TAG_SPEECH, ok: false, error: "unavailable" }, corId);
      return true;
    }
    var p = (value.Speak && typeof value.Speak === "object") ? value.Speak : {};
    var text = typeof p.text === "string" ? p.text : "";
    var opts = (p.options && typeof p.options === "object") ? p.options : {};
    // Cancel any in-progress utterance so the new one starts immediately.
    try { window.speechSynthesis.cancel(); } catch (_e) { /* best-effort */ }
    var utterance;
    try { utterance = new SpeechSynthesisUtterance(text); } catch (_e) {
      reply({ tag: TAG_SPEECH, ok: false, error: "unavailable" }, corId);
      return true;
    }
    if (typeof opts.rate === "number") { utterance.rate = opts.rate; }
    if (typeof opts.pitch === "number") { utterance.pitch = opts.pitch; }
    if (typeof opts.volume === "number") { utterance.volume = opts.volume; }
    if (typeof opts.lang === "string" && opts.lang !== "") { utterance.lang = opts.lang; }
    var settled = false;
    utterance.onend = function () {
      if (settled) return;
      settled = true;
      reply({ tag: TAG_SPEECH, ok: true }, corId);
    };
    utterance.onerror = function (ev) {
      if (settled) return;
      settled = true;
      // "interrupted" and "cancelled" mean a subsequent cancel() arrived — still
      // a typed Failed outcome, not a throw or a silent drop.
      reply({ tag: TAG_SPEECH, ok: false, error: "failed" }, corId);
    };
    try {
      window.speechSynthesis.speak(utterance);
    } catch (_e) {
      if (!settled) {
        settled = true;
        reply({ tag: TAG_SPEECH, ok: false, error: "unavailable" }, corId);
      }
    }
    return true;
  }
  // Ipe.Browser.Gamepad: `Watch` / `StopWatch` -> navigator.getGamepads() +
  // gamepadconnected / gamepaddisconnected events. A `Watch` command registers
  // the two lifecycle listeners and starts a `requestAnimationFrame` poll that
  // snapshots all connected gamepads once per frame, pushing typed `state`
  // frames inbound. A `StopWatch` cancels the poll and removes the listeners.
  // An absent Gamepad API traps to a typed `unavailable` frame — never a throw.
  // No correlation-id semantics: all frames are broadcast (corId stripped).
  var gamepadRafId = null;
  var gamepadConnectHandler = null;
  var gamepadDisconnectHandler = null;
  function gamepadSink(value, _corId) {
    var isWatch = value === "Watch" ||
      (value && typeof value === "object" && value.Watch !== undefined);
    var isStop = value === "StopWatch" ||
      (value && typeof value === "object" && value.StopWatch !== undefined);
    if (!isWatch && !isStop) return false;
    if (isStop) {
      if (gamepadRafId !== null) {
        cancelAnimationFrame(gamepadRafId);
        gamepadRafId = null;
      }
      if (gamepadConnectHandler !== null && window.removeEventListener) {
        window.removeEventListener("gamepadconnected", gamepadConnectHandler);
        gamepadConnectHandler = null;
      }
      if (gamepadDisconnectHandler !== null && window.removeEventListener) {
        window.removeEventListener("gamepaddisconnected", gamepadDisconnectHandler);
        gamepadDisconnectHandler = null;
      }
      return true;
    }
    // isWatch: check API availability before registering anything.
    if (!navigator || typeof navigator.getGamepads !== "function") {
      reply({ tag: TAG_GAMEPAD, event: "unavailable" }, null);
      return true;
    }
    // Remove any previously registered listeners and cancel an existing poll
    // so a double Watch does not accumulate duplicate handlers.
    if (gamepadRafId !== null) { cancelAnimationFrame(gamepadRafId); gamepadRafId = null; }
    if (gamepadConnectHandler !== null && window.removeEventListener) {
      window.removeEventListener("gamepadconnected", gamepadConnectHandler);
    }
    if (gamepadDisconnectHandler !== null && window.removeEventListener) {
      window.removeEventListener("gamepaddisconnected", gamepadDisconnectHandler);
    }
    // Connect/disconnect handlers push typed lifecycle frames inbound.
    gamepadConnectHandler = function (ev) {
      var gp = ev && ev.gamepad ? ev.gamepad : {};
      reply({
        tag: TAG_GAMEPAD, event: "connected",
        index: Number(gp.index) || 0,
        id: typeof gp.id === "string" ? gp.id : "",
      }, null);
    };
    gamepadDisconnectHandler = function (ev) {
      var gp = ev && ev.gamepad ? ev.gamepad : {};
      reply({ tag: TAG_GAMEPAD, event: "disconnected", index: Number(gp.index) || 0 }, null);
    };
    window.addEventListener("gamepadconnected", gamepadConnectHandler);
    window.addEventListener("gamepaddisconnected", gamepadDisconnectHandler);
    // Poll via requestAnimationFrame: snapshot all connected gamepads each frame.
    // Each connected gamepad emits one `state` frame per animation tick carrying
    // its current button-pressed flags and axis values. The poll runs until
    // `StopWatch` cancels `gamepadRafId`.
    function poll() {
      var gamepads = [];
      try { gamepads = navigator.getGamepads() || []; } catch (_e) { gamepads = []; }
      for (var i = 0; i < gamepads.length; i++) {
        var gp = gamepads[i];
        if (!gp) continue;
        var buttons = [];
        for (var b = 0; b < gp.buttons.length; b++) {
          var btn = gp.buttons[b];
          buttons.push(btn && btn.pressed === true);
        }
        var axes = [];
        for (var a = 0; a < gp.axes.length; a++) {
          axes.push(Number(gp.axes[a]) || 0);
        }
        reply({
          tag: TAG_GAMEPAD, event: "state",
          index: Number(gp.index),
          buttons: buttons,
          axes: axes,
        }, null);
      }
      gamepadRafId = requestAnimationFrame(poll);
    }
    gamepadRafId = requestAnimationFrame(poll);
    return true;
  }
  // Ipe.Browser.Visibility: `Query` / `Watch` -> the visibility state +
  // visibilitychange. A `Query` reads the current state once; a `Watch` also
  // attaches a `visibilitychange` listener that pushes fresh readings. An absent
  // Page Visibility API traps to `unavailable` — never a throw.
  function visibilitySink(value, corId) {
    var isQuery = value === "Query" ||
      (value && typeof value === "object" && value.Query !== undefined);
    var isWatch = value === "Watch" ||
      (value && typeof value === "object" && value.Watch !== undefined);
    if (!isQuery && !isWatch) return false;
    if (!doc || typeof doc.visibility() !== "string") {
      reply({ tag: TAG_VISIBILITY, ok: false, error: "unavailable" }, corId);
      return true;
    }
    reply({ tag: TAG_VISIBILITY, ok: true, visible: doc.visibility() === "visible" }, corId);
    if (isWatch && doc.on) {
      // Each change event delivers a fresh reading; no correlation id on broadcasts.
      doc.on("visibilitychange", function () {
        reply({ tag: TAG_VISIBILITY, ok: true, visible: doc.visibility() === "visible" }, null);
      });
    }
    return true;
  }
  // Ipe.Browser.MediaQuery: `Match { Match: query }` / `Watch { Watch: query }`
  // -> window.matchMedia(query). A `Match` evaluates the query once; a `Watch`
  // also attaches a `change` listener on the returned MediaQueryList. An absent
  // `matchMedia` API traps to `unavailable` — never a throw. The query string
  // comes from the sealed `JsCmd` payload, never from untrusted input.
  function mediaQuerySink(value, corId) {
    var isMatch = value && typeof value === "object" && value.Match !== undefined;
    var isWatch = value && typeof value === "object" && value.Watch !== undefined;
    if (!isMatch && !isWatch) return false;
    var query = isMatch ? value.Match : value.Watch;
    if (typeof query !== "string") {
      reply({ tag: TAG_MEDIA_QUERY, ok: false, error: "unavailable" }, corId);
      return true;
    }
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      reply({ tag: TAG_MEDIA_QUERY, ok: false, error: "unavailable" }, corId);
      return true;
    }
    var mql;
    try { mql = window.matchMedia(query); } catch (_e) { mql = null; }
    if (!mql) {
      reply({ tag: TAG_MEDIA_QUERY, ok: false, error: "unavailable" }, corId);
      return true;
    }
    reply({ tag: TAG_MEDIA_QUERY, ok: true, matches: mql.matches === true }, corId);
    if (isWatch && typeof mql.addEventListener === "function") {
      // Each change event delivers a fresh match result; no correlation id on broadcasts.
      mql.addEventListener("change", function (ev) {
        reply({ tag: TAG_MEDIA_QUERY, ok: true, matches: ev.matches === true }, null);
      });
    }
    return true;
  }
  // Ipe.Browser.Connectivity: `Query` / `Watch` -> navigator.onLine + online/offline
  // window events. A `Query` reads `navigator.onLine` once; a `Watch` also attaches
  // `online`/`offline` event listeners. An absent `navigator.onLine` traps to
  // `unavailable` — never a throw.
  function connectivitySink(value, corId) {
    var isQuery = value === "Query" ||
      (value && typeof value === "object" && value.Query !== undefined);
    var isWatch = value === "Watch" ||
      (value && typeof value === "object" && value.Watch !== undefined);
    if (!isQuery && !isWatch) return false;
    if (typeof navigator === "undefined" || typeof navigator.onLine !== "boolean") {
      reply({ tag: TAG_CONNECTIVITY, ok: false, error: "unavailable" }, corId);
      return true;
    }
    reply({ tag: TAG_CONNECTIVITY, ok: true, online: navigator.onLine === true }, corId);
    if (isWatch && typeof window !== "undefined" && typeof window.addEventListener === "function") {
      // Each online/offline event delivers a fresh state; no correlation id on broadcasts.
      window.addEventListener("online", function () {
        reply({ tag: TAG_CONNECTIVITY, ok: true, online: true }, null);
      });
      window.addEventListener("offline", function () {
        reply({ tag: TAG_CONNECTIVITY, ok: true, online: false }, null);
      });
    }
    return true;
  }
  // Ipe.Browser.Orientation: `Watch` / `StopWatch` -> deviceorientation event.
  // A `Watch` attaches a `deviceorientation` listener on `window`; each event
  // delivers alpha/beta/gamma fields (each may be null when the axis is
  // unsupported). A `StopWatch` removes the listener. An absent event type
  // traps to a typed `unavailable` frame — never a throw.
  var orientationHandler = null;
  function orientationSink(value, _corId) {
    var isWatch = value === "Watch" ||
      (value && typeof value === "object" && value.Watch !== undefined);
    var isStop = value === "StopWatch" ||
      (value && typeof value === "object" && value.StopWatch !== undefined);
    if (!isWatch && !isStop) return false;
    if (isStop) {
      if (orientationHandler !== null && window.removeEventListener) {
        window.removeEventListener("deviceorientation", orientationHandler);
        orientationHandler = null;
      }
      return true;
    }
    // isWatch
    if (typeof window === "undefined" || typeof window.addEventListener !== "function") {
      reply({ tag: TAG_ORIENTATION, event: "unavailable" }, null);
      return true;
    }
    if (orientationHandler !== null && window.removeEventListener) {
      window.removeEventListener("deviceorientation", orientationHandler);
    }
    orientationHandler = function (ev) {
      reply({
        tag: TAG_ORIENTATION,
        event: "reading",
        alpha: (ev.alpha !== null && ev.alpha !== undefined) ? Number(ev.alpha) : null,
        beta: (ev.beta !== null && ev.beta !== undefined) ? Number(ev.beta) : null,
        gamma: (ev.gamma !== null && ev.gamma !== undefined) ? Number(ev.gamma) : null,
      }, null);
    };
    window.addEventListener("deviceorientation", orientationHandler);
    return true;
  }
  // Ipe.Browser.Motion: `Watch` / `StopWatch` -> devicemotion event.
  // A `Watch` attaches a `devicemotion` listener on `window`; each event
  // delivers acceleration (x/y/z in m/s²) and rotationRate (alpha/beta/gamma
  // in deg/s) fields (each may be null when the axis is unsupported). A
  // `StopWatch` removes the listener. An absent event type traps to a typed
  // `unavailable` frame — never a throw.
  var motionHandler = null;
  function motionSink(value, _corId) {
    var isWatch = value === "Watch" ||
      (value && typeof value === "object" && value.Watch !== undefined);
    var isStop = value === "StopWatch" ||
      (value && typeof value === "object" && value.StopWatch !== undefined);
    if (!isWatch && !isStop) return false;
    if (isStop) {
      if (motionHandler !== null && window.removeEventListener) {
        window.removeEventListener("devicemotion", motionHandler);
        motionHandler = null;
      }
      return true;
    }
    // isWatch
    if (typeof window === "undefined" || typeof window.addEventListener !== "function") {
      reply({ tag: TAG_MOTION, event: "unavailable" }, null);
      return true;
    }
    if (motionHandler !== null && window.removeEventListener) {
      window.removeEventListener("devicemotion", motionHandler);
    }
    function maybeNum(v) { return (v !== null && v !== undefined) ? Number(v) : null; }
    motionHandler = function (ev) {
      var a = (ev.acceleration && typeof ev.acceleration === "object") ? ev.acceleration : {};
      var r = (ev.rotationRate && typeof ev.rotationRate === "object") ? ev.rotationRate : {};
      reply({
        tag: TAG_MOTION,
        event: "reading",
        accelX: maybeNum(a.x),
        accelY: maybeNum(a.y),
        accelZ: maybeNum(a.z),
        rotAlpha: maybeNum(r.alpha),
        rotBeta: maybeNum(r.beta),
        rotGamma: maybeNum(r.gamma),
      }, null);
    };
    window.addEventListener("devicemotion", motionHandler);
    return true;
  }
  // Ipe.Browser.Channel: `Open name` / `Send name payload` / `Close name` ->
  // BroadcastChannel. `Open` creates a BroadcastChannel and attaches a `message`
  // listener that routes inbound frames. `Send` posts a string message. `Close`
  // closes and removes the channel. An absent API traps to a typed `unavailable`
  // frame — never a throw. Multiple channels keyed by name are tracked.
  var broadcastChannels = {};
  function channelSink(value, _corId) {
    var isOpen = value && typeof value === "object" && value.Open !== undefined;
    var isSend = value && typeof value === "object" && value.Send !== undefined;
    var isClose = value && typeof value === "object" && value.Close !== undefined;
    if (!isOpen && !isSend && !isClose) return false;
    if (typeof BroadcastChannel === "undefined") {
      reply({ tag: TAG_CHANNEL, event: "unavailable" }, null);
      return true;
    }
    if (isOpen) {
      var name = typeof value.Open === "string" ? value.Open : String(value.Open);
      if (broadcastChannels[name]) { try { broadcastChannels[name].close(); } catch (_e) {} }
      var ch;
      try { ch = new BroadcastChannel(name); } catch (_e) {
        reply({ tag: TAG_CHANNEL, event: "unavailable" }, null);
        return true;
      }
      ch.onmessage = function (ev) {
        var payload = typeof ev.data === "string" ? ev.data : JSON.stringify(ev.data);
        reply({ tag: TAG_CHANNEL, event: "message", payload: payload }, null);
      };
      broadcastChannels[name] = ch;
      return true;
    }
    if (isSend) {
      var parts = (value.Send && typeof value.Send === "object") ? value.Send : {};
      // Send is [name, payload] encoded as { "0": name, "1": payload } or as an array.
      var sendName = (parts && typeof parts[0] === "string") ? parts[0] :
        (typeof parts.name === "string" ? parts.name : null);
      var sendPayload = (parts && typeof parts[1] === "string") ? parts[1] :
        (typeof parts.payload === "string" ? parts.payload : null);
      if (sendName && broadcastChannels[sendName]) {
        try { broadcastChannels[sendName].postMessage(sendPayload !== null ? sendPayload : ""); }
        catch (_e) { /* best-effort */ }
      }
      return true;
    }
    // isClose
    var closeName = typeof value.Close === "string" ? value.Close : String(value.Close);
    if (broadcastChannels[closeName]) {
      try { broadcastChannels[closeName].close(); } catch (_e) {}
      delete broadcastChannels[closeName];
    }
    return true;
  }
  // Ipe.Browser.Fullscreen: `Request` / `Exit` / `Watch` ->
  // the root element's requestFullscreen / the document's exitFullscreen /
  // fullscreenchange. `Request` and `Exit` are correlated one-shot; `Watch`
  // attaches a `fullscreenchange` listener for broadcast state frames. An absent
  // or denied API traps to typed frames — never a throw.
  function fullscreenSink(value, corId) {
    var isRequest = value === "Request" ||
      (value && typeof value === "object" && value.Request !== undefined);
    var isExit = value === "Exit" ||
      (value && typeof value === "object" && value.Exit !== undefined);
    var isWatch = value === "Watch" ||
      (value && typeof value === "object" && value.Watch !== undefined);
    if (!isRequest && !isExit && !isWatch) return false;
    if (isWatch) {
      if (doc && doc.on) {
        doc.on("fullscreenchange", function () {
          var isFull = !!doc.fullscreenElement();
          reply({ tag: TAG_FULLSCREEN, event: "changed", fullscreen: isFull }, null);
        });
      }
      return true;
    }
    if (isRequest) {
      var root = doc ? doc.root() : null;
      if (!root || typeof root.requestFullscreen !== "function") {
        reply({ tag: TAG_FULLSCREEN, event: "unavailable" }, corId);
        return true;
      }
      root.requestFullscreen().then(
        function () { reply({ tag: TAG_FULLSCREEN, event: "ok" }, corId); },
        function () { reply({ tag: TAG_FULLSCREEN, event: "denied" }, corId); }
      );
      return true;
    }
    // isExit
    if (!doc || !doc.exitFullscreen) {
      reply({ tag: TAG_FULLSCREEN, event: "unavailable" }, corId);
      return true;
    }
    doc.exitFullscreen().then(
      function () { reply({ tag: TAG_FULLSCREEN, event: "ok" }, corId); },
      function () { reply({ tag: TAG_FULLSCREEN, event: "denied" }, corId); }
    );
    return true;
  }
  // Ipe.Browser.ScreenOrientation: `Lock typeStr` / `Unlock` / `Query` ->
  // screen.orientation.lock / screen.orientation.unlock / screen.orientation.type.
  // `Lock` and `Unlock` are correlated one-shot; `Query` reads the current type
  // once. An absent or denied API traps to typed frames — never a throw.
  function screenOrientationSink(value, corId) {
    var isLock = value && typeof value === "object" && value.Lock !== undefined;
    var isUnlock = value === "Unlock" ||
      (value && typeof value === "object" && value.Unlock !== undefined);
    var isQuery = value === "Query" ||
      (value && typeof value === "object" && value.Query !== undefined);
    if (!isLock && !isUnlock && !isQuery) return false;
    if (typeof screen === "undefined" || !screen.orientation ||
        typeof screen.orientation.type !== "string") {
      reply({ tag: TAG_SCREEN_ORIENTATION, event: "unavailable" }, corId);
      return true;
    }
    if (isQuery) {
      reply({ tag: TAG_SCREEN_ORIENTATION, event: "orientation", type: screen.orientation.type }, corId);
      return true;
    }
    if (isUnlock) {
      try { screen.orientation.unlock(); } catch (_e) { /* best-effort */ }
      reply({ tag: TAG_SCREEN_ORIENTATION, event: "ok" }, corId);
      return true;
    }
    // isLock
    var lockType = typeof value.Lock === "string" ? value.Lock : "portrait-primary";
    if (typeof screen.orientation.lock !== "function") {
      reply({ tag: TAG_SCREEN_ORIENTATION, event: "unavailable" }, corId);
      return true;
    }
    screen.orientation.lock(lockType).then(
      function () { reply({ tag: TAG_SCREEN_ORIENTATION, event: "ok" }, corId); },
      function () { reply({ tag: TAG_SCREEN_ORIENTATION, event: "denied" }, corId); }
    );
    return true;
  }
  // Ipe.Browser.WakeLock: `Acquire` / `Release` ->
  // navigator.wakeLock.request("screen") / sentinel.release().
  // `Acquire` is a correlated one-shot; `Release` is fire-and-forget. An absent
  // or denied API traps to typed frames — never a throw.
  var wakeLockSentinel = null;
  function wakeLockSink(value, corId) {
    var isAcquire = value === "Acquire" ||
      (value && typeof value === "object" && value.Acquire !== undefined);
    var isRelease = value === "Release" ||
      (value && typeof value === "object" && value.Release !== undefined);
    if (!isAcquire && !isRelease) return false;
    if (isRelease) {
      if (wakeLockSentinel !== null) {
        try { wakeLockSentinel.release(); } catch (_e) { /* best-effort */ }
        wakeLockSentinel = null;
      }
      return true;
    }
    // isAcquire
    if (typeof navigator === "undefined" || !navigator.wakeLock ||
        typeof navigator.wakeLock.request !== "function") {
      reply({ tag: TAG_WAKE_LOCK, event: "unavailable" }, corId);
      return true;
    }
    navigator.wakeLock.request("screen").then(
      function (sentinel) {
        wakeLockSentinel = sentinel;
        reply({ tag: TAG_WAKE_LOCK, event: "acquired" }, corId);
      },
      function () { reply({ tag: TAG_WAKE_LOCK, event: "denied" }, corId); }
    );
    return true;
  }
  // Ipe.Browser.WebAuthn: `Create opts` / `Get opts` ->
  // navigator.credentials.create / navigator.credentials.get. A one-shot
  // ceremony: it requires a corId so its opaque result routes only to the
  // matching Js.request waiter, never broadcast to js_subscribe subscribers.
  //
  // Fail-closed by construction:
  //   * every buffer-shaped field crosses as a base64url string; the sink
  //     decodes challenge / credential ids to ArrayBuffers for the browser and
  //     re-encodes every returned buffer to base64url, so no raw key material is
  //     ever placed in a frame.
  //   * a NotAllowedError / user cancellation / security refusal -> a typed
  //     `denied` frame; an absent navigator.credentials / PublicKeyCredential ->
  //     `unavailable`. Never a throw, never a leaked credential structure.
  function b64urlToBuf(s) {
    // Decode a base64url string to an ArrayBuffer. Invalid input yields an empty
    // buffer rather than throwing — the ceremony then fails closed downstream.
    var str = String(s || "");
    var b64 = str.replace(/-/g, "+").replace(/_/g, "/");
    var pad = b64.length % 4;
    if (pad === 2) { b64 += "=="; } else if (pad === 3) { b64 += "="; }
    var bin;
    try { bin = atob(b64); } catch (_e) { return new ArrayBuffer(0); }
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) { bytes[i] = bin.charCodeAt(i); }
    return bytes.buffer;
  }
  function bufToB64url(buf) {
    if (!buf) { return ""; }
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i += 1) { bin += String.fromCharCode(bytes[i]); }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function webAuthnUnavailable() {
    return (typeof navigator === "undefined" || !navigator.credentials ||
      typeof PublicKeyCredential === "undefined");
  }
  function webAuthnFail(err, corId) {
    // A NotAllowedError / SecurityError / abort maps to a user-facing denial;
    // any other rejection is treated as unavailable. Never rethrown.
    var name = err && err.name ? String(err.name) : "";
    var kind = (name === "NotAllowedError" || name === "SecurityError" ||
      name === "AbortError") ? "denied" : "unavailable";
    reply({ tag: TAG_WEB_AUTHN, ok: false, error: kind }, corId);
  }
  function webAuthnSink(value, corId) {
    if (!value || typeof value !== "object") { return false; }
    var isCreate = value.Create && typeof value.Create === "object";
    var isGet = value.Get && typeof value.Get === "object";
    if (!isCreate && !isGet) { return false; }
    // Deny-by-default: a ceremony result must route to its one-shot waiter only.
    if (corId === null || corId === undefined) {
      return true; // recognised but uncorrelated — swallow, never broadcast
    }
    if (webAuthnUnavailable()) {
      reply({ tag: TAG_WEB_AUTHN, ok: false, error: "unavailable" }, corId);
      return true;
    }
    if (isCreate) {
      var c = value.Create;
      var createOpts = {
        publicKey: {
          rp: { id: String(c.rpId || ""), name: String(c.rpName || "") },
          user: {
            id: b64urlToBuf(c.userId),
            name: String(c.userName || ""),
            displayName: String(c.userDisplayName || ""),
          },
          challenge: b64urlToBuf(c.challenge),
          pubKeyCredParams: (Array.isArray(c.algorithms) ? c.algorithms : []).map(
            function (alg) { return { type: "public-key", alg: Number(alg) }; }
          ),
          timeout: (typeof c.timeoutMs === "number" && c.timeoutMs > 0) ? c.timeoutMs : undefined,
          authenticatorSelection: { userVerification: String(c.userVerification || "preferred") },
        },
      };
      navigator.credentials.create(createOpts).then(
        function (cred) {
          if (!cred || !cred.response) {
            reply({ tag: TAG_WEB_AUTHN, ok: false, error: "unavailable" }, corId);
            return;
          }
          reply({
            tag: TAG_WEB_AUTHN, ok: true, event: "registered",
            id: String(cred.id || ""),
            rawId: bufToB64url(cred.rawId),
            clientDataJson: bufToB64url(cred.response.clientDataJSON),
            attestationObject: bufToB64url(cred.response.attestationObject),
          }, corId);
        },
        function (err) { webAuthnFail(err, corId); }
      );
      return true;
    }
    var g = value.Get;
    var getOpts = {
      publicKey: {
        rpId: String(g.rpId || ""),
        challenge: b64urlToBuf(g.challenge),
        allowCredentials: (Array.isArray(g.allowCredentials) ? g.allowCredentials : []).map(
          function (id) { return { type: "public-key", id: b64urlToBuf(id) }; }
        ),
        timeout: (typeof g.timeoutMs === "number" && g.timeoutMs > 0) ? g.timeoutMs : undefined,
        userVerification: String(g.userVerification || "preferred"),
      },
    };
    navigator.credentials.get(getOpts).then(
      function (cred) {
        if (!cred || !cred.response) {
          reply({ tag: TAG_WEB_AUTHN, ok: false, error: "unavailable" }, corId);
          return;
        }
        reply({
          tag: TAG_WEB_AUTHN, ok: true, event: "asserted",
          id: String(cred.id || ""),
          rawId: bufToB64url(cred.rawId),
          clientDataJson: bufToB64url(cred.response.clientDataJSON),
          authenticatorData: bufToB64url(cred.response.authenticatorData),
          signature: bufToB64url(cred.response.signature),
          userHandle: bufToB64url(cred.response.userHandle),
        }, corId);
      },
      function (err) { webAuthnFail(err, corId); }
    );
    return true;
  }
  // Ipe.Browser.Permission: `Query name` / `Watch name` ->
  // navigator.permissions.query({ name }). Only a constructor named in
  // PERMISSION_NAMES matches, so a geolocation `{ Watch: opts }` record is never
  // taken here. A `Watch` adds one `change` listener per name, broadcast.
  var permissionWatched = Object.create(null);
  function permissionSink(value, corId) {
    if (!value || typeof value !== "object") return false;
    var watch;
    var ctor;
    if (ownKey(value, "Query") && typeof value.Query === "string") {
      watch = false;
      ctor = value.Query;
    } else if (ownKey(value, "Watch") && typeof value.Watch === "string") {
      watch = true;
      ctor = value.Watch;
    } else {
      return false;
    }
    var name = PERMISSION_NAMES[ctor];
    if (typeof name !== "string") return false;
    var unavailable = function () {
      reply({ tag: TAG_PERMISSION, ok: false, error: "unavailable", name: name }, corId);
    };
    var readState = function (status) {
      var state = status && typeof status.state === "string" ? status.state : "";
      return state === "granted" || state === "denied" || state === "prompt" ? state : null;
    };
    if (!navigator || !navigator.permissions || typeof navigator.permissions.query !== "function") {
      unavailable();
      return true;
    }
    var pending;
    try { pending = navigator.permissions.query({ name: name }); } catch (_e) { pending = null; }
    if (!pending || typeof pending.then !== "function") {
      unavailable();
      return true;
    }
    pending.then(
      function (status) {
        var state = readState(status);
        if (state === null) { unavailable(); return; }
        reply({ tag: TAG_PERMISSION, ok: true, name: name, state: state }, corId);
        if (!watch || permissionWatched[name] === true ||
            typeof status.addEventListener !== "function") return;
        permissionWatched[name] = true;
        status.addEventListener("change", function () {
          var changed = readState(status);
          if (changed !== null) {
            reply({ tag: TAG_PERMISSION, ok: true, name: name, state: changed }, null);
          }
        });
      },
      unavailable
    );
    return true;
  }
  function builtinSink(value, corId) {
    if (clipboardSink(value, corId)) return true;
    if (permissionSink(value, corId)) return true;
    if (geolocationSink(value, corId)) return true;
    if (notificationSink(value, corId)) return true;
    if (pushSink(value, corId)) return true;
    if (storageSink(value, corId)) return true;
    if (vibrationSink(value, corId)) return true;
    if (shareSink(value, corId)) return true;
    if (batterySink(value, corId)) return true;
    if (networkInfoSink(value, corId)) return true;
    if (filePickerSink(value, corId)) return true;
    if (cameraSink(value, corId)) return true;
    if (microphoneSink(value, corId)) return true;
    if (recorderSink(value, corId)) return true;
    if (speechSink(value, corId)) return true;
    if (gamepadSink(value, corId)) return true;
    if (visibilitySink(value, corId)) return true;
    if (mediaQuerySink(value, corId)) return true;
    if (connectivitySink(value, corId)) return true;
    if (orientationSink(value, corId)) return true;
    if (motionSink(value, corId)) return true;
    if (channelSink(value, corId)) return true;
    if (fullscreenSink(value, corId)) return true;
    if (screenOrientationSink(value, corId)) return true;
    if (wakeLockSink(value, corId)) return true;
    if (webAuthnSink(value, corId)) return true;
    return false;
  }
  // Answers whether a sink or the registered receiver took the frame: `false`
  // tells the runtime no host exists for it, so a correlated request refuses at
  // once instead of waiting out its deadline.
  function deliver(raw) {
    var value;
    try { value = JSON.parse(raw); } catch (_e) { return false; /* drop a malformed frame */ }
    // If this frame carries its own correlation token, it is a `js_request`
    // envelope: extract the token and the inner payload command, and pass the
    // token through to the reply so the runtime can route it to its waiter.
    var corId = null;
    if (value && typeof value === "object" && ownKey(value, COR_ID_FIELD)) {
      corId = value[COR_ID_FIELD];
      value = value.payload !== undefined ? value.payload : value;
    }
    // A first-party browser-capability command is handled by its built-in sink;
    // anything else is a developer port frame routed to the registered receiver.
    if (builtinSink(value, corId)) return true;
    // For non-first-party frames, if there is a correlation id the developer JS
    // handler must echo it back; we pass it as a second argument to onReceive.
    if (typeof onReceive === "function") { onReceive(value, corId); return true; }
    return false;
  }
  // The runtime calls this with each outbound seal frame (a JSON string).
  window.ipeOnReceive = deliver;
  // Whether a page value, judged on the exact JSON bytes it serialises to,
  // carries a reserved first-party tag at its top level or in its `payload`.
  function carriesReservedTag(raw) {
    var value;
    try { value = JSON.parse(raw); } catch (_e) { return true; }
    if (!value || typeof value !== "object") return false;
    if (ownKey(value, "tag") && RESERVED_TAGS[value.tag] === true) return true;
    var payload = ownKey(value, "payload") ? value.payload : null;
    return !!payload && typeof payload === "object" &&
      ownKey(payload, "tag") && RESERVED_TAGS[payload.tag] === true;
  }
  window.ipe = {
    send: function (value) {
      var raw;
      try { raw = JSON.stringify(value); } catch (_e) { return; }
      if (typeof raw !== "string" || carriesReservedTag(raw)) return;
      if (typeof window.__ipePortSend === "function") {
        window.__ipePortSend(raw);
      }
    },
    onReceive: function (fn) { onReceive = fn; },
    onSync: function (fn) { onReceive = fn; },
  };
})();
"#;

/// A JS string literal of `text`, which holds no quote, backslash or line break.
fn js_string(text: &str) -> String {
    format!("\"{text}\"")
}

/// The glue's pattern over [`PUSH_ENCODE_ESCAPED`], each character named by its
/// code point so the constant holds no escape.
fn push_encode_escaped_js() -> String {
    let points: Vec<String> = PUSH_ENCODE_ESCAPED
        .into_iter()
        .map(|c| format!("0x{:x}", u32::from(c)))
        .collect();
    format!(
        "var PUSH_ENCODE_ESCAPED = new RegExp(\"[\" + String.fromCodePoint({}) + \"]\", \"gu\");",
        points.join(", ")
    )
}

/// The frame tag of each first-party sink the native bridge does not carry.
///
/// Each pair is the glue constant and its wire name; the wire name is the
/// capability's `js-port:<wire>` suffix, so an `Ipe.Browser.*.Internals`
/// decoder's `portTag` matches the frames its own sink replies with. The bridge
/// capabilities take their tag from [`native_bridge::BridgeCap`] instead.
pub(crate) const FRAME_TAGS: &[(&str, &str)] = &[
    ("TAG_GEOLOCATION", "geolocation"),
    ("TAG_CLIPBOARD", "clipboard"),
    ("TAG_STORAGE", "storage"),
    ("TAG_VIBRATION", "vibration"),
    ("TAG_SHARE", "share"),
    ("TAG_BATTERY", "battery"),
    ("TAG_NETWORK_INFO", "network-info"),
    ("TAG_FILE", "file"),
    ("TAG_CAMERA", "camera"),
    ("TAG_MICROPHONE", "microphone"),
    ("TAG_GAMEPAD", "gamepad"),
    ("TAG_RECORDER", "recorder"),
    ("TAG_VISIBILITY", "visibility"),
    ("TAG_MEDIA_QUERY", "media-query"),
    ("TAG_CONNECTIVITY", "connectivity"),
    ("TAG_SPEECH", "speech"),
    ("TAG_PERMISSION", "permission"),
    ("TAG_ORIENTATION", "orientation"),
    ("TAG_MOTION", "motion"),
    ("TAG_CHANNEL", "channel"),
    ("TAG_FULLSCREEN", "fullscreen"),
    ("TAG_SCREEN_ORIENTATION", "screen-orientation"),
    ("TAG_WAKE_LOCK", "wake-lock"),
    ("TAG_WEB_AUTHN", "web-authn"),
];

/// The glue constant holding a bridge capability's frame tag.
const fn bridge_frame_tag(cap: native_bridge::BridgeCap) -> &'static str {
    match cap {
        native_bridge::BridgeCap::Notification => "TAG_NOTIFICATION",
        native_bridge::BridgeCap::Push => "TAG_PUSH",
    }
}

/// The W3C Permissions API name of each `Ipe.Browser.Permission` constructor.
///
/// The permission sink accepts only these constructors and queries the paired
/// name, which `Ipe.Browser.Permission.Internals.nameToken` also yields.
pub const PERMISSION_NAMES: &[(&str, &str)] = &[
    ("Camera", "camera"),
    ("Microphone", "microphone"),
    ("Geolocation", "geolocation"),
    ("Notifications", "notifications"),
    ("PersistentStorage", "persistent-storage"),
    ("ClipboardRead", "clipboard-read"),
    ("ClipboardWrite", "clipboard-write"),
    ("MidiSysex", "midi"),
];

/// The reply-correlation key the glue reads and writes. It mirrors
/// `js_port::COR_ID_FIELD`; the build-time check below pins the two wherever
/// both modules compile (the build-time glue generator links no `js_port`).
const COR_ID_FIELD: &str = "__ipe_id";

#[cfg(all(
    feature = "json",
    any(
        feature = "tokio",
        all(target_arch = "wasm32", feature = "wasm-client")
    )
))]
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the glue's correlation key drifts from the one the runtime routes on [ledger #boundary]
const _: () = assert!(crate::stringify::str_eq(
    COR_ID_FIELD,
    crate::js_port::COR_ID_FIELD
));

/// The frame tag constants, the correlation key, the reserved tag set and the
/// permission names.
fn frame_tags_js() -> Vec<String> {
    let mut lines: Vec<String> = FRAME_TAGS
        .iter()
        .map(|(name, wire)| format!("var {name} = {};", js_string(wire)))
        .collect();
    lines.push(format!("var COR_ID_FIELD = {};", js_string(COR_ID_FIELD)));
    for cap in native_bridge::BridgeCap::ALL {
        lines.push(format!(
            "var {} = {};",
            bridge_frame_tag(*cap),
            cap.glue_name()
        ));
    }
    lines.push("var RESERVED_TAGS = Object.create(null);".to_owned());
    let names = FRAME_TAGS.iter().map(|(name, _)| *name).chain(
        native_bridge::BridgeCap::ALL
            .iter()
            .copied()
            .map(bridge_frame_tag),
    );
    for name in names {
        lines.push(format!("RESERVED_TAGS[{name}] = true;"));
    }
    lines.push("Object.freeze(RESERVED_TAGS);".to_owned());
    lines.push("var PERMISSION_NAMES = Object.create(null);".to_owned());
    for (ctor, token) in PERMISSION_NAMES {
        lines.push(format!(
            "PERMISSION_NAMES[{}] = {};",
            js_string(ctor),
            js_string(token)
        ));
    }
    lines.push("Object.freeze(PERMISSION_NAMES);".to_owned());
    lines
}

/// The bridge constants the glue reads, each rendered from its one Rust definition.
fn bridge_constants_js() -> String {
    use native_bridge::{
        BRIDGE_CHANNEL_NAME, BRIDGE_MAX_OUTSTANDING, BRIDGE_MAX_REPLY_BYTES,
        BRIDGE_MAX_REQUEST_BYTES, BRIDGE_PROTOCOL_VERSION, BRIDGE_REPLY_DEADLINE_MS, BridgeCap,
        BridgeOp, HANDSHAKE_CAP_GLUE_NAME, HANDSHAKE_CAP_NAME, HELLO_ID,
        NOTIFICATION_BODY_MAX_BYTES, NOTIFICATION_TAG_MAX_BYTES, NOTIFICATION_TAG_PUNCTUATION,
        NOTIFICATION_TITLE_MAX_BYTES, PermissionState, Reject,
    };
    let mut lines: Vec<String> = vec![
        format!("var BRIDGE_VERSION = {BRIDGE_PROTOCOL_VERSION};"),
        format!("var BRIDGE_CHANNEL = {};", js_string(BRIDGE_CHANNEL_NAME)),
        format!("var BRIDGE_HELLO_ID = {};", js_string(HELLO_ID)),
        format!("var BRIDGE_MAX_REQUEST_BYTES = {BRIDGE_MAX_REQUEST_BYTES};"),
        format!("var BRIDGE_MAX_REPLY_BYTES = {BRIDGE_MAX_REPLY_BYTES};"),
        format!("var BRIDGE_MAX_OUTSTANDING = {BRIDGE_MAX_OUTSTANDING};"),
        format!("var BRIDGE_REPLY_DEADLINE_MS = {BRIDGE_REPLY_DEADLINE_MS};"),
        format!("var NOTIFICATION_TITLE_MAX_BYTES = {NOTIFICATION_TITLE_MAX_BYTES};"),
        format!("var NOTIFICATION_BODY_MAX_BYTES = {NOTIFICATION_BODY_MAX_BYTES};"),
        format!(
            "var NOTIFICATION_TAG_PATTERN = /^[A-Za-z0-9{NOTIFICATION_TAG_PUNCTUATION}]{{0,{NOTIFICATION_TAG_MAX_BYTES}}}$/;"
        ),
        format!("var PUSH_APPLICATION_KEY_BYTES = {PUSH_APPLICATION_KEY_BYTES};"),
        format!("var PUSH_AUTH_SECRET_BYTES = {PUSH_AUTH_SECRET_BYTES};"),
        format!("var PUSH_SUBSCRIPTION_VERSION = {PUSH_SUBSCRIPTION_VERSION};"),
        push_encode_escaped_js(),
    ];
    for reject in Reject::ALL {
        lines.push(format!(
            "var {} = {};",
            reject.glue_name(),
            js_string(reject.as_str())
        ));
    }
    let rejects: Vec<&str> = Reject::ALL.iter().copied().map(Reject::glue_name).collect();
    lines.push(format!("var BRIDGE_REJECTS = [{}];", rejects.join(", ")));
    lines.push(format!(
        "var {HANDSHAKE_CAP_GLUE_NAME} = {};",
        js_string(HANDSHAKE_CAP_NAME)
    ));
    for cap in BridgeCap::ALL {
        lines.push(format!(
            "var {} = {};",
            cap.glue_name(),
            js_string(cap.as_str())
        ));
    }
    let caps: Vec<&str> = BridgeCap::ALL
        .iter()
        .copied()
        .map(BridgeCap::glue_name)
        .collect();
    lines.push(format!("var BRIDGE_CAPS = [{}];", caps.join(", ")));
    lines.extend(frame_tags_js());
    for op in BridgeOp::ALL {
        lines.push(format!(
            "var {} = [{}, {}];",
            op.glue_name(),
            op.cap_glue_name(),
            js_string(op.op_name())
        ));
    }
    for state in PermissionState::ALL {
        lines.push(format!(
            "var {} = {};",
            state.glue_name(),
            js_string(state.as_str())
        ));
    }
    lines.push("var NOTIFICATION_REJECT_FRAME = Object.create(null);".to_owned());
    for reject in Reject::ALL {
        lines.push(format!(
            "NOTIFICATION_REJECT_FRAME[{}] = {};",
            reject.glue_name(),
            js_string(reject.notification_frame().wire())
        ));
    }
    let mut out = String::new();
    for line in lines {
        out.push_str("  ");
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Assembled ES module: opener + bridge constants + bridge + HEAD + generated scheme check + TAIL.
///
/// The URL scheme check inside `shareSink` is generated from `SHARE_SCHEMES`
/// so the JS transport guard is always consistent with the Ipê typed layer.
static PORT_GLUE_JS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    // Build a JS array literal from SHARE_SCHEMES, e.g. `["http","https"]`.
    let schemes_js: String = {
        let quoted: Vec<String> = SHARE_SCHEMES.iter().map(|s| format!("\"{s}\"")).collect();
        format!("[{}]", quoted.join(","))
    };
    // The generated snippet replaces the bare `data.url = p.url` assignment with
    // a fail-closed scheme guard: only http/https URLs reach the share sheet.
    let url_check = format!(
        "    if (typeof p.url === \"string\" && p.url !== \"\") {{\n      var _s = p.url.split(\":\")[0].toLowerCase();\n      if ({schemes_js}.indexOf(_s) !== -1) {{ data.url = p.url; }}\n    }}"
    );
    let bridge_constants = bridge_constants_js();
    format!(
        "{PORT_GLUE_JS_OPEN}{bridge_constants}{PORT_GLUE_JS_BRIDGE}{PORT_GLUE_JS_HEAD}{url_check}\n{PORT_GLUE_JS_TAIL}"
    )
});

/// The full 32-byte SHA-256 digest of the glue bytes.
fn digest() -> [u8; 32] {
    Sha256::digest(PORT_GLUE_JS.as_bytes()).into()
}

/// The glue module's source bytes.
#[must_use]
pub fn port_glue_js() -> &'static str {
    &PORT_GLUE_JS
}

/// The content-addressed URL PATH (no base prefix) for the port glue asset,
/// `/_ipe/port.<hex16>.js`. Stable for given bytes; changes when the bytes
/// change — making `Cache-Control: immutable` safe.
#[must_use]
pub fn port_glue_path() -> String {
    let d = digest();
    let hex16: String = d[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("/_ipe/port.{hex16}.js")
}

/// The `sha256-<b64>` SRI value for the port glue asset.
#[must_use]
pub fn port_glue_integrity() -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    format!("sha256-{}", B64.encode(digest()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The glue reads no document member through the document's own lookup.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn glue_reads_the_document_only_through_the_bound_table() {
        let js = port_glue_js();
        assert_eq!(
            crate::js_document_scan::unbound_document_reads(js),
            Vec::<String>::new(),
            "the port glue names `document` only in its bound table"
        );
        assert_eq!(js.matches("})(document);").count(), 1);
    }

    /// The shell handle is named only inside `captureNativeHandle`, which runs once
    /// while the glue evaluates; no later code can reach the window slot again.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn glue_reads_the_shell_handle_only_while_it_evaluates() {
        use crate::js_document_scan::{bare_global_sites, name_sites};
        let js = port_glue_js();
        let channel = format!(
            "var BRIDGE_CHANNEL = \"{}\";",
            native_bridge::BRIDGE_CHANNEL_NAME
        );
        let listener = "var listener = ownKey(window, BRIDGE_CHANNEL) ? nativeCandidate(window[BRIDGE_CHANNEL]) : null;";
        let kit = "var kit = ownKey(window, \"webkit\") ? window.webkit : null;";
        let handlers =
            "var handlers = kit && typeof kit === \"object\" ? kit.messageHandlers : null;";
        let handler = "var handler = handlers && typeof handlers === \"object\" ? nativeCandidate(handlers[BRIDGE_CHANNEL]) : null;";
        assert_eq!(
            name_sites(js, native_bridge::BRIDGE_CHANNEL_NAME),
            vec![channel.clone()]
        );
        assert_eq!(
            name_sites(js, "BRIDGE_CHANNEL"),
            vec![
                channel,
                listener.to_owned(),
                listener.to_owned(),
                handler.to_owned()
            ]
        );
        assert_eq!(
            name_sites(js, "webkit"),
            vec![kit.to_owned(), kit.to_owned()]
        );
        assert_eq!(name_sites(js, "messageHandlers"), vec![handlers.to_owned()]);
        assert_eq!(
            name_sites(js, "captureNativeHandle"),
            vec![
                "function captureNativeHandle() {".to_owned(),
                "var nativeHandle = captureNativeHandle();".to_owned(),
            ]
        );
        assert_eq!(
            bare_global_sites(
                js,
                &[
                    "window",
                    "self",
                    "globalThis",
                    "this",
                    "top",
                    "parent",
                    "frames"
                ]
            ),
            vec![listener.to_owned(), listener.to_owned(), kit.to_owned()]
        );
        for reflective in ["Reflect", "eval"] {
            assert_eq!(
                name_sites(js, reflective),
                Vec::<String>::new(),
                "{reflective}"
            );
        }
        assert_eq!(
            name_sites(js, "getOwnPropertyDescriptor"),
            vec![
                "var desc = Object.getOwnPropertyDescriptor(Document.prototype, name);".to_owned()
            ]
        );
    }

    /// The glue's reply reader refuses an oversized reply and a repeated key
    /// before it reads one field, as the runtime's `parse_reply` does, so the
    /// two halves never settle a request on different readings.
    #[test]
    fn glue_reply_reader_refuses_what_the_runtime_reader_refuses() {
        let js = port_glue_js();
        let start = js
            .find("function parseBridgeReply(text) {")
            .unwrap_or(usize::MAX);
        let reader = js.get(start..).unwrap_or_default();
        let size = reader
            .find("if (utf8Bytes(text) > BRIDGE_MAX_REPLY_BYTES) return null;")
            .unwrap_or(usize::MAX);
        let parse = reader.find("r = JSON.parse(text);").unwrap_or(usize::MAX);
        let repeated = reader
            .find("if (hasRepeatedKey(text)) return null;")
            .unwrap_or(usize::MAX);
        let first_field = reader.find("Object.keys(r)").unwrap_or(usize::MAX);
        assert!(start != usize::MAX, "parseBridgeReply is in the glue");
        assert!(size < parse && parse < repeated && repeated < first_field);
        assert_eq!(js.matches("function hasRepeatedKey(text) {").count(), 1);
    }

    /// Each bridge constant is bound once, from its Rust definition, and no
    /// bridge wire value appears in the glue outside that binding.
    #[test]
    fn glue_binds_each_bridge_constant_once_from_its_definition() {
        use native_bridge::{BridgeCap, BridgeOp, PermissionState, Reject};
        let js = port_glue_js();
        let constants = bridge_constants_js();
        assert!(
            constants
                .chars()
                .all(|c| c == '\n' || (c.is_ascii() && !c.is_ascii_control() && c != '\\')),
            "a rendered constant needs no escape"
        );
        assert_eq!(js.matches(constants.as_str()).count(), 1);
        let mut bindings = vec![
            format!(
                "  var BRIDGE_VERSION = {};\n",
                native_bridge::BRIDGE_PROTOCOL_VERSION
            ),
            format!("  var BRIDGE_HELLO_ID = \"{}\";\n", native_bridge::HELLO_ID),
            format!(
                "  var BRIDGE_MAX_REQUEST_BYTES = {};\n",
                native_bridge::BRIDGE_MAX_REQUEST_BYTES
            ),
            format!(
                "  var BRIDGE_MAX_REPLY_BYTES = {};\n",
                native_bridge::BRIDGE_MAX_REPLY_BYTES
            ),
            format!(
                "  var BRIDGE_MAX_OUTSTANDING = {};\n",
                native_bridge::BRIDGE_MAX_OUTSTANDING
            ),
            format!(
                "  var BRIDGE_REPLY_DEADLINE_MS = {};\n",
                native_bridge::BRIDGE_REPLY_DEADLINE_MS
            ),
            format!(
                "  var NOTIFICATION_TITLE_MAX_BYTES = {};\n",
                native_bridge::NOTIFICATION_TITLE_MAX_BYTES
            ),
            format!(
                "  var NOTIFICATION_BODY_MAX_BYTES = {};\n",
                native_bridge::NOTIFICATION_BODY_MAX_BYTES
            ),
            "  var NOTIFICATION_TAG_PATTERN = /^[A-Za-z0-9._-]{0,64}$/;\n".to_owned(),
            "  var CAP_BRIDGE = \"bridge\";\n".to_owned(),
            "  var BRIDGE_REJECTS = [REJECT_DENIED, REJECT_UNAVAILABLE, REJECT_CANCELLED, REJECT_REFUSED, REJECT_LIMIT, REJECT_VERSION];\n".to_owned(),
            "  var BRIDGE_CAPS = [CAP_NOTIFICATION, CAP_PUSH];\n".to_owned(),
        ];
        for reject in Reject::ALL {
            bindings.push(format!(
                "  var {} = \"{}\";\n",
                reject.glue_name(),
                reject.as_str()
            ));
        }
        for cap in BridgeCap::ALL {
            bindings.push(format!(
                "  var {} = \"{}\";\n",
                cap.glue_name(),
                cap.as_str()
            ));
        }
        for op in BridgeOp::ALL {
            bindings.push(format!(
                "  var {} = [{}, \"{}\"];\n",
                op.glue_name(),
                op.cap_glue_name(),
                op.op_name()
            ));
        }
        for state in PermissionState::ALL {
            bindings.push(format!(
                "  var {} = \"{}\";\n",
                state.glue_name(),
                state.as_str()
            ));
        }
        for binding in &bindings {
            assert_eq!(js.matches(binding.as_str()).count(), 1, "{binding}");
        }
        for literal in [
            "\"__ipeNative\"",
            "\"bridge\"",
            "\"hello\"",
            "\"refused\"",
            "\"limit\"",
            "\"version\"",
            "\"push\"",
            "65536",
        ] {
            assert_eq!(js.matches(literal).count(), 1, "{literal}");
        }
    }

    /// A call queued behind the handshake that throws answers itself unavailable,
    /// so neither it nor the calls queued after it wait out a deadline.
    #[test]
    fn a_queued_call_that_throws_answers_unavailable() {
        let js = port_glue_js();
        let guarded = "try { nativeRoute(cap, viaNative, viaWeb, refuse); } catch (_e) { refuse(REJECT_UNAVAILABLE); }";
        assert_eq!(js.matches(guarded).count(), 1);
        let queue_pushes: Vec<&str> = js
            .lines()
            .filter(|line| line.contains("nativeQueue.push("))
            .collect();
        assert_eq!(queue_pushes, ["      nativeQueue.push(function () {"]);
    }

    /// A bridge refusal becomes a notification error frame, never a success.
    #[test]
    fn every_refusal_is_a_notification_error_frame() {
        use native_bridge::{NotificationFrame, Reject};
        let js = port_glue_js();
        for reject in Reject::ALL {
            let frame = reject.notification_frame();
            assert_eq!(frame.field(), "error");
            assert!(matches!(
                frame,
                NotificationFrame::Denied | NotificationFrame::Unavailable
            ));
            let binding = format!(
                "  NOTIFICATION_REJECT_FRAME[{}] = \"{}\";\n",
                reject.glue_name(),
                frame.wire()
            );
            assert_eq!(js.matches(binding.as_str()).count(), 1, "{binding}");
        }
    }

    #[test]
    fn path_is_content_addressed_and_stable() {
        let p = port_glue_path();
        assert!(p.starts_with("/_ipe/port."));
        assert!(p.ends_with(".js"));
        assert_eq!(p, port_glue_path()); // deterministic
    }

    #[test]
    fn integrity_is_a_sha256_sri() {
        let i = port_glue_integrity();
        assert!(i.starts_with("sha256-"));
        assert_eq!(i, port_glue_integrity()); // deterministic
    }

    /// A frame no sink and no receiver takes answers `false`, the runtime's
    /// signal that the page has no host for it.
    #[test]
    fn deliver_answers_whether_a_host_took_the_frame() {
        let js = port_glue_js();
        assert!(js.contains("if (builtinSink(value, corId)) return true;"));
        assert!(js.contains(
            "if (typeof onReceive === \"function\") { onReceive(value, corId); return true; }\n    return false;\n  }"
        ));
        assert!(js.contains("catch (_e) { return false; /* drop a malformed frame */ }"));
    }

    #[test]
    fn surface_exposes_send_receive_sync() {
        let js = port_glue_js();
        assert!(js.contains("window.ipe"));
        assert!(js.contains("send:"));
        assert!(js.contains("onReceive:"));
        assert!(js.contains("onSync:"));
        assert!(js.contains("window.ipeOnReceive"));
        // Values cross as JSON only — never eval.
        assert!(js.contains("JSON.parse"));
        assert!(js.contains("JSON.stringify"));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn clipboard_sink_reaches_the_web_api_and_traps_denial_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Clipboard sink reaches its two Web APIs…
        assert!(js.contains("navigator.clipboard.writeText"));
        assert!(js.contains("navigator.clipboard.readText"));
        assert!(js.contains("WriteText"));
        assert!(js.contains("ReadText"));
        // …and traps a host denial / absence to a typed inbound frame, never a
        // throw: both the denied and the unavailable branches reply, no `eval`.
        assert!(js.contains("\"denied\""));
        assert!(js.contains("\"unavailable\""));
        assert!(js.contains("tag: TAG_CLIPBOARD"));
        assert!(js.contains("reply("));
    }

    #[test]
    fn web_authn_sink_reaches_the_ceremonies_and_keeps_credentials_opaque() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.WebAuthn sink reaches both ceremonies…
        assert!(js.contains("navigator.credentials.create"));
        assert!(js.contains("navigator.credentials.get"));
        assert!(js.contains("value.Create"));
        assert!(js.contains("value.Get"));
        // …emits the two success events…
        assert!(js.contains("event: \"registered\""));
        assert!(js.contains("event: \"asserted\""));
        assert!(js.contains("tag: TAG_WEB_AUTHN"));
        // …carries every buffer field as base64url, never raw bytes…
        assert!(js.contains("bufToB64url"));
        assert!(js.contains("b64urlToBuf"));
        // …and traps a refusal / absence to a typed inbound frame, never a throw.
        assert!(js.contains("NotAllowedError"));
        assert!(js.contains("\"denied\""));
        assert!(js.contains("\"unavailable\""));
        assert!(js.contains("reply("));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn web_authn_sink_requires_a_correlation_id_and_never_broadcasts() {
        let js = port_glue_js();
        // The ceremony is one-shot: an uncorrelated frame is recognised and
        // swallowed, never broadcast to js_subscribe subscribers.
        assert!(js.contains("recognised but uncorrelated"));
    }

    #[test]
    fn geolocation_sink_reaches_the_web_api_and_enumerates_the_three_error_variants() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Geolocation sink reaches its Web APIs…
        assert!(js.contains("navigator.geolocation.getCurrentPosition"));
        assert!(js.contains("navigator.geolocation.watchPosition"));
        assert!(js.contains("navigator.geolocation.clearWatch"));
        assert!(js.contains("Current"));
        assert!(js.contains("Watch"));
        // …resolves a position to a typed Coords frame…
        assert!(js.contains("tag: TAG_GEOLOCATION"));
        assert!(js.contains("lat:"));
        assert!(js.contains("lng:"));
        assert!(js.contains("accuracy:"));
        // …and enumerates all three inbound error variants, never a throw / eval.
        assert!(js.contains("\"denied\""));
        assert!(js.contains("\"unavailable\""));
        assert!(js.contains("\"timeout\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn notification_sink_reaches_the_web_api_and_traps_denial_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Notification sink reaches its Web APIs…
        assert!(js.contains("Notification.requestPermission"));
        assert!(js.contains("new Notification("));
        assert!(js.contains("RequestPermission"));
        assert!(js.contains("value.Show"));
        // …resolves a grant / display to a typed frame…
        assert!(js.contains("tag: TAG_NOTIFICATION"));
        assert!(js.contains("\"granted\""));
        assert!(js.contains("\"shown\""));
        // …and traps a denial / absence to a typed inbound frame, never a throw.
        assert!(js.contains("\"denied\""));
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    /// The push sink parses the application key before either host sees it,
    /// answers a page with no worker registration unavailable at once, and checks
    /// the point on the curve before the Push API.
    #[test]
    fn push_sink_checks_the_key_before_any_host_and_never_waits_on_a_worker() {
        let js = port_glue_js();
        assert_eq!(
            js.matches("    if (pushSink(value, corId)) return true;\n")
                .count(),
            1
        );
        let sink = js
            .find("  function pushSink(value, corId) {")
            .expect("the push sink is assembled");
        let tail = js.get(sink..).expect("the sink starts on a char boundary");
        let recheck = tail
            .find("if (keyBytes === null) { refuse(REJECT_REFUSED); return true; }")
            .expect("the sink re-checks the key");
        let route = tail
            .find("nativeRoute(CAP_PUSH,")
            .expect("the sink routes by the push cap");
        assert!(recheck < route, "the key is checked before routing");
        assert!(js.contains("return bytes !== null && bytes[0] === 4 ? bytes : null;"));
        assert!(js.contains("return bufToB64url(bytes.buffer) === text ? bytes : null;"));
        let import = js
            .find("subtle.importKey(\"raw\", keyBytes, { name: \"ECDH\", namedCurve: \"P-256\" }, false, [])")
            .expect("the browser imports the key as a P-256 point");
        let subscribe = js
            .find("manager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes })")
            .expect("the browser subscribes with the parsed key");
        assert!(
            import < subscribe,
            "the point is imported before it is used"
        );
        assert!(js.contains("workers.getRegistration()"));
        assert!(!js.contains("serviceWorker.ready"));
        for (name, value) in [
            ("PUSH_APPLICATION_KEY_BYTES", PUSH_APPLICATION_KEY_BYTES),
            ("PUSH_AUTH_SECRET_BYTES", PUSH_AUTH_SECRET_BYTES),
        ] {
            let binding = format!("  var {name} = {value};\n");
            assert_eq!(js.matches(binding.as_str()).count(), 1, "{binding}");
        }
        let version = format!("  var PUSH_SUBSCRIPTION_VERSION = {PUSH_SUBSCRIPTION_VERSION};\n");
        assert_eq!(js.matches(version.as_str()).count(), 1);
    }

    /// A browser subscription text is spelled as `Ipe.Json.Encode` spells it: the
    /// characters `JSON.stringify` leaves bare are escaped before the text
    /// reaches the app, so an endpoint carrying `&` still parses.
    #[test]
    fn push_web_text_escapes_what_the_ipe_encoder_escapes() {
        let js = port_glue_js();
        assert_eq!(
            js.matches(
                r#"  var PUSH_ENCODE_ESCAPED = new RegExp("[" + String.fromCodePoint(0x26, 0x3c, 0x3e, 0x2028, 0x2029) + "]", "gu");"#
            )
                .count(),
            1
        );
        let text = js
            .find("  function pushWebText(subscription) {")
            .expect("the push text renderer is assembled");
        let body = js
            .get(text..)
            .expect("the renderer starts on a char boundary");
        let end = body.find("\n  }\n").expect("the renderer ends");
        let body = body
            .get(..end)
            .expect("the renderer ends on a char boundary");
        assert_eq!(body.matches("JSON.stringify(").count(), 1);
        assert!(body.ends_with("}).replace(PUSH_ENCODE_ESCAPED, pushEncodeEscape);"));
        assert_eq!(
            js.matches(r#"    return "\\u" + ("000" + c.charCodeAt(0).toString(16)).slice(-4);"#)
                .count(),
            1
        );
    }

    /// [`PUSH_ENCODE_ESCAPED`] is exactly the set of characters the
    /// `Json.Encode.encode` writer escapes beyond the plain JSON writer, and each
    /// is spelled as the glue spells it: four lowercase hex digits.
    #[cfg(feature = "json")]
    #[test]
    fn push_encode_escaped_is_the_encoder_escape_set() {
        use crate::json_val::{JsonVal, Layout, Policy, write_json};
        let render = |c: char, policy: Policy| {
            let mut out = String::new();
            write_json(
                &mut out,
                &JsonVal::String(c.to_string()),
                Layout::Compact,
                policy,
            );
            out
        };
        let differing: Vec<char> = (0..=0xFFFF_u32)
            .filter_map(char::from_u32)
            .filter(|c| render(*c, Policy::Encode) != render(*c, Policy::Display))
            .collect();
        assert_eq!(differing, PUSH_ENCODE_ESCAPED.to_vec());
        for c in PUSH_ENCODE_ESCAPED {
            assert_eq!(
                render(c, Policy::Encode),
                format!("\"\\u{:04x}\"", u32::from(c))
            );
        }
    }

    #[test]
    fn storage_sink_reaches_web_storage_and_traps_unavailability_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Storage sink reaches localStorage…
        assert!(js.contains("localStorage"));
        assert!(js.contains("store.getItem("));
        assert!(js.contains("store.setItem("));
        assert!(js.contains("store.removeItem("));
        assert!(js.contains("store.clear()"));
        assert!(js.contains("value.Get"));
        assert!(js.contains("value.Set"));
        // …resolves reads / writes to typed events…
        assert!(js.contains("tag: TAG_STORAGE"));
        assert!(js.contains("event: \"get\""));
        assert!(js.contains("event: \"set\""));
        // …and traps a private-mode / absent store to a typed frame, never a throw.
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn vibration_sink_reaches_the_web_api_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Vibration sink reaches navigator.vibrate…
        assert!(js.contains("navigator.vibrate"));
        assert!(js.contains("value.Vibrate"));
        assert!(js.contains("value.Pattern"));
        // …acknowledges a supported actuator…
        assert!(js.contains("tag: TAG_VIBRATION"));
        // …and traps an absent actuator to a typed frame, never a throw.
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn share_sink_reaches_the_web_api_and_traps_cancel_and_absence_to_typed_results() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Share sink reaches navigator.share…
        assert!(js.contains("navigator.share"));
        assert!(js.contains("value.Share"));
        // …acknowledges a completion…
        assert!(js.contains("tag: TAG_SHARE"));
        // …and enumerates the cancel + unavailable outcomes, never a throw.
        assert!(js.contains("AbortError"));
        assert!(js.contains("\"cancelled\""));
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    /// Pin that the JS `shareSink` URL scheme guard is generated from `SHARE_SCHEMES`
    /// and that every scheme in `SHARE_SCHEMES` appears in the assembled JS.
    /// Drift — adding a scheme to `SHARE_SCHEMES` without it reaching the JS — fails
    /// this test, not a silent desync.
    #[test]
    fn share_sink_url_scheme_check_matches_share_schemes() {
        let js = port_glue_js();
        // The assembled JS must contain the generated scheme array literal.
        let schemes_js: String = {
            let quoted: Vec<String> = SHARE_SCHEMES.iter().map(|s| format!("\"{s}\"")).collect();
            format!("[{}]", quoted.join(","))
        };
        assert!(
            js.contains(&schemes_js),
            "JS share sink scheme guard is missing or desynced; expected array {schemes_js:?} in glue"
        );
        // Every individual scheme from the SSOT must appear in the JS guard.
        for scheme in SHARE_SCHEMES {
            assert!(
                js.contains(scheme),
                "SHARE_SCHEMES scheme {scheme:?} missing from assembled JS — SSOT drift"
            );
        }
        // Fail-closed: `data.url = p.url` appears ONLY inside the scheme-checked
        // branch — the guard is generated AND there is no bare/duplicate assignment
        // escaping it.
        assert!(
            js.contains("indexOf(_s) !== -1) { data.url = p.url; }"),
            "the scheme-guarded url assignment is missing — guard not generated"
        );
        assert_eq!(
            js.matches("data.url = p.url").count(),
            1,
            "expected exactly one (guarded) `data.url = p.url`; a bare or duplicate assignment escapes the scheme check"
        );
    }

    /// The static JS harness cannot execute the emitted glue, so this test drives
    /// the scheme predicate directly against the same fail-closed rule the emitted
    /// generated `SHARE_SCHEMES` guard implements, pinning that a `data:`/`file:`/
    /// `javascript:`/relative URL is refused and only `http`/`https` (any case)
    /// is admitted before the URL can reach `navigator.share`.
    #[test]
    fn share_url_scheme_predicate_refuses_non_web_schemes() {
        fn share_scheme_allowed(u: &str) -> bool {
            let scheme = match u.split_once(':') {
                Some((s, _)) if !s.is_empty() => s,
                _ => return false,
            };
            let Some(&head) = scheme.as_bytes().first() else {
                return false;
            };
            if !head.is_ascii_alphabetic() {
                return false;
            }
            if !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
            {
                return false;
            }
            let lowered = scheme.to_ascii_lowercase();
            lowered == "http" || lowered == "https"
        }

        // Refused — the exfiltration / injection schemes the issue flags…
        assert!(!share_scheme_allowed(
            "data:text/html,<script>steal()</script>"
        ));
        assert!(!share_scheme_allowed("file:///etc/passwd"));
        assert!(!share_scheme_allowed("javascript:alert(1)"));
        assert!(!share_scheme_allowed("blob:https://x/y"));
        assert!(!share_scheme_allowed("ftp://host/f"));
        // …and a relative / schemeless URL (no vetted absolute scheme).
        assert!(!share_scheme_allowed("/relative/path"));
        assert!(!share_scheme_allowed("example.com"));
        assert!(!share_scheme_allowed(""));
        // Admitted — only the vetted web schemes, case-insensitively.
        assert!(share_scheme_allowed("http://example.com"));
        assert!(share_scheme_allowed("https://example.com/path?q=1#f"));
        assert!(share_scheme_allowed("HTTPS://EXAMPLE.COM"));
    }

    #[test]
    fn battery_sink_reaches_the_web_api_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Battery sink reaches navigator.getBattery…
        assert!(js.contains("navigator.getBattery"));
        // …emits a typed reading with all four status fields…
        assert!(js.contains("tag: TAG_BATTERY"));
        assert!(js.contains("charging:"));
        assert!(js.contains("level:"));
        assert!(js.contains("chargingTime:"));
        assert!(js.contains("dischargingTime:"));
        // …and traps an absent API to a typed frame, never a throw.
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn network_info_sink_reaches_the_web_api_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.NetworkInfo sink reaches navigator.connection…
        assert!(js.contains("navigator.connection"));
        // …emits a typed reading with all four hint fields…
        assert!(js.contains("tag: TAG_NETWORK_INFO"));
        assert!(js.contains("effectiveType:"));
        assert!(js.contains("downlink:"));
        assert!(js.contains("rtt:"));
        assert!(js.contains("saveData:"));
        // …and traps an absent API to a typed frame, never a throw.
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn file_picker_sink_opens_input_element_and_traps_cancel_and_absence_to_typed_results() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.FilePicker sink creates a file input element…
        assert!(js.contains("filePickerSink"));
        assert!(js.contains("PickFile"));
        assert!(js.contains("PickImage"));
        assert!(js.contains("input.type = \"file\""));
        assert!(js.contains("FileReader"));
        assert!(js.contains("readAsDataURL"));
        // …resolves a selection to a typed frame with name / mime / dataUrl fields…
        assert!(js.contains("tag: TAG_FILE"));
        assert!(js.contains("name:"));
        assert!(js.contains("mime:"));
        assert!(js.contains("dataUrl:"));
        // …and enumerates the cancelled + unavailable outcomes, never a throw.
        assert!(js.contains("\"cancelled\""));
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn camera_sink_uses_capture_attribute_and_traps_cancel_and_absence_to_typed_results() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Camera sink uses the capture attribute…
        assert!(js.contains("cameraSink"));
        assert!(js.contains("CapturePhoto"));
        assert!(js.contains("input.capture = \"environment\""));
        assert!(js.contains("input.accept = \"image/*\""));
        // …reads via FileReader…
        assert!(js.contains("FileReader"));
        assert!(js.contains("readAsDataURL"));
        // …resolves a capture to a typed frame with name / mime / dataUrl fields…
        assert!(js.contains("tag: TAG_CAMERA"));
        // …and enumerates the cancelled + unavailable outcomes, never a throw.
        assert!(js.contains("\"cancelled\""));
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn microphone_sink_reaches_get_user_media_and_traps_denial_and_absence_to_typed_results() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Microphone sink reaches getUserMedia…
        assert!(js.contains("microphoneSink"));
        assert!(js.contains("CaptureAudio"));
        assert!(js.contains("navigator.mediaDevices.getUserMedia"));
        assert!(js.contains("MediaRecorder"));
        // …caps maxDurationMs to 8 000 ms…
        assert!(js.contains("Math.min(opts.maxDurationMs, 8000)"));
        // …assembles chunks via FileReader.readAsDataURL…
        assert!(js.contains("ondataavailable"));
        assert!(js.contains("FileReader"));
        assert!(js.contains("readAsDataURL"));
        // …resolves a recording to a typed frame with data / mime / durationMs fields…
        assert!(js.contains("tag: TAG_MICROPHONE"));
        assert!(js.contains("data:"));
        assert!(js.contains("durationMs:"));
        // …and enumerates the denied + unavailable outcomes, never a throw / eval.
        assert!(js.contains("\"denied\""));
        assert!(js.contains("\"unavailable\""));
        assert!(js.contains("NotAllowedError"));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn recorder_sink_streams_chunks_and_never_emits_after_close() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Recorder sink reaches getUserMedia +
        // MediaRecorder and reacts to the Start / Stop verbs.
        assert!(js.contains("recorderSink"));
        assert!(js.contains("value.Start"));
        assert!(js.contains("value.Stop"));
        assert!(js.contains("navigator.mediaDevices.getUserMedia"));
        assert!(js.contains("MediaRecorder"));
        // The audio-only vs audio+video getUserMedia constraint switch.
        assert!(js.contains("{ audio: true, video: true }"));
        assert!(js.contains("{ audio: true }"));
        // Delivers a session-stream of typed started / chunk / ended frames.
        assert!(js.contains("tag: TAG_RECORDER"));
        assert!(js.contains("event: \"started\""));
        assert!(js.contains("event: \"chunk\""));
        assert!(js.contains("event: \"ended\""));
        assert!(js.contains("ondataavailable"));
        assert!(js.contains("readAsDataURL"));
        // The no-frame-after-close guarantee: a one-way active flag flipped false
        // on teardown, re-checked at chunk delivery time so a late blob is dropped.
        assert!(js.contains("recorderState.active !== true"));
        assert!(js.contains("recorderState.active = false"));
        // Denial + unavailability trap to typed terminal frames, never a throw / eval.
        assert!(js.contains("event: kind"));
        assert!(js.contains("NotAllowedError"));
        assert!(js.contains("event: \"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn recorder_sink_cancels_a_superseded_in_flight_grant_via_epoch() {
        let js = port_glue_js();
        // A monotonic epoch tracks the in-flight getUserMedia grant. Each Start
        // captures the current generation before requesting media.
        assert!(js.contains("var recorderEpoch = 0;"));
        assert!(js.contains("var myEpoch = ++recorderEpoch;"));
        // teardown (hence every Stop, including a no-op null-state Stop) bumps the
        // epoch, so a pending grant becomes cancellable.
        assert!(js.contains("recorderEpoch += 1;"));
        // Stop-before-grant: the success arm of a superseded grant releases the
        // just-granted tracks and starts / emits nothing.
        assert!(js.contains("if (myEpoch !== recorderEpoch) {"));
        assert!(js.contains("stream.getTracks().forEach(function (t) { t.stop(); });"));
        // The reject arm of a superseded grant stays silent — no stale
        // denied / unavailable frame leaks after the session closed.
        assert!(js.contains("if (myEpoch !== recorderEpoch) { return; }"));
    }

    #[test]
    fn speech_sink_reaches_the_web_api_and_traps_absence_and_failure_to_typed_results() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Speech sink reaches speechSynthesis…
        assert!(js.contains("speechSink"));
        assert!(js.contains("value.Speak"));
        assert!(js.contains("window.speechSynthesis.speak"));
        assert!(js.contains("SpeechSynthesisUtterance"));
        assert!(js.contains("window.speechSynthesis.cancel"));
        // …applies rate / pitch / volume / lang options…
        assert!(js.contains("utterance.rate"));
        assert!(js.contains("utterance.pitch"));
        assert!(js.contains("utterance.volume"));
        assert!(js.contains("utterance.lang"));
        // …resolves a completed utterance to a typed Spoken frame…
        assert!(js.contains("tag: TAG_SPEECH"));
        assert!(js.contains("ok: true"));
        // …and traps absence + failure to typed frames, never a throw / eval.
        assert!(js.contains("\"unavailable\""));
        assert!(js.contains("\"failed\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn visibility_sink_reaches_the_web_api_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Visibility sink reads the visibility state…
        assert!(js.contains("visibilitySink"));
        assert!(js.contains("visibility: prop(\"visibilityState\")"));
        assert!(js.contains("visibilitychange"));
        // …emits a typed reading with the `visible` boolean field…
        assert!(js.contains("tag: TAG_VISIBILITY"));
        assert!(js.contains("visible:"));
        // …and traps an absent API to a typed frame, never a throw.
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn media_query_sink_reaches_the_web_api_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.MediaQuery sink reaches window.matchMedia…
        assert!(js.contains("mediaQuerySink"));
        assert!(js.contains("window.matchMedia"));
        assert!(js.contains("mql.matches"));
        // …emits a typed reading with the `matches` boolean field…
        assert!(js.contains("tag: TAG_MEDIA_QUERY"));
        assert!(js.contains("matches:"));
        // …and traps an absent API to a typed frame, never a throw.
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn connectivity_sink_reaches_the_web_api_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Connectivity sink reads navigator.onLine…
        assert!(js.contains("connectivitySink"));
        assert!(js.contains("navigator.onLine"));
        // …attaches online/offline event listeners for the watch path…
        assert!(js.contains("\"online\""));
        assert!(js.contains("\"offline\""));
        // …emits a typed reading with the `online` boolean field…
        assert!(js.contains("tag: TAG_CONNECTIVITY"));
        assert!(js.contains("online:"));
        // …and traps an absent API to a typed frame, never a throw.
        assert!(js.contains("\"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn geolocation_watch_ids_tracked_as_set_so_double_watch_is_fully_clearable() {
        let js = port_glue_js();
        // Ids stored in an array, not a single scalar — a second Watch pushes
        // rather than overwrites, so ClearWatch drains every id in the set.
        assert!(js.contains("geoWatchIds"));
        assert!(js.contains("geoWatchIds.push("));
        assert!(js.contains("geoWatchIds.length"));
        assert!(js.contains("geoWatchIds = []"));
        // No single-id scalar: the old geoWatchId variable must not exist.
        assert!(!js.contains("geoWatchId ="));
        assert!(!js.contains("geoWatchId !=="));
    }

    #[test]
    fn gamepad_sink_polls_via_raf_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        // The first-party Ipe.Browser.Gamepad sink registers lifecycle listeners…
        assert!(js.contains("gamepadSink"));
        assert!(js.contains("Watch"));
        assert!(js.contains("StopWatch"));
        assert!(js.contains("gamepadconnected"));
        assert!(js.contains("gamepaddisconnected"));
        // …polls via requestAnimationFrame, not a busy-loop…
        assert!(js.contains("requestAnimationFrame"));
        assert!(js.contains("cancelAnimationFrame"));
        // …reaches navigator.getGamepads() for state frames…
        assert!(js.contains("navigator.getGamepads"));
        // …emits typed connect / disconnect / state frames with the right fields…
        assert!(js.contains("tag: TAG_GAMEPAD"));
        assert!(js.contains("event: \"connected\""));
        assert!(js.contains("event: \"disconnected\""));
        assert!(js.contains("event: \"state\""));
        assert!(js.contains("buttons:"));
        assert!(js.contains("axes:"));
        // …and traps an absent API to a typed frame, never a throw / eval.
        assert!(js.contains("event: \"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn orientation_sink_attaches_deviceorientation_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        assert!(js.contains("orientationSink"));
        assert!(js.contains("deviceorientation"));
        assert!(js.contains("tag: TAG_ORIENTATION"));
        assert!(js.contains("event: \"reading\""));
        assert!(js.contains("alpha:"));
        assert!(js.contains("beta:"));
        assert!(js.contains("gamma:"));
        assert!(js.contains("event: \"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn motion_sink_attaches_devicemotion_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        assert!(js.contains("motionSink"));
        assert!(js.contains("devicemotion"));
        assert!(js.contains("tag: TAG_MOTION"));
        assert!(js.contains("event: \"reading\""));
        assert!(js.contains("accelX:"));
        assert!(js.contains("rotAlpha:"));
        assert!(js.contains("event: \"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn channel_sink_uses_broadcast_channel_and_traps_absence_to_a_typed_result() {
        let js = port_glue_js();
        assert!(js.contains("channelSink"));
        assert!(js.contains("BroadcastChannel"));
        assert!(js.contains("tag: TAG_CHANNEL"));
        assert!(js.contains("event: \"message\""));
        assert!(js.contains("event: \"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn fullscreen_sink_reaches_the_web_api_and_traps_absence_and_denial_to_typed_results() {
        let js = port_glue_js();
        assert!(js.contains("fullscreenSink"));
        assert!(js.contains("requestFullscreen"));
        assert!(js.contains("exitFullscreen"));
        assert!(js.contains("fullscreenchange"));
        assert!(js.contains("tag: TAG_FULLSCREEN"));
        assert!(js.contains("event: \"ok\""));
        assert!(js.contains("event: \"denied\""));
        assert!(js.contains("event: \"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn screen_orientation_sink_reaches_the_web_api_and_traps_absence_to_typed_results() {
        let js = port_glue_js();
        assert!(js.contains("screenOrientationSink"));
        assert!(js.contains("screen.orientation"));
        assert!(js.contains("tag: TAG_SCREEN_ORIENTATION"));
        assert!(js.contains("event: \"orientation\""));
        assert!(js.contains("event: \"ok\""));
        assert!(js.contains("event: \"unavailable\""));
        assert!(!js.contains("eval("));
    }

    #[test]
    fn wake_lock_sink_reaches_navigator_wake_lock_and_traps_absence_to_typed_results() {
        let js = port_glue_js();
        assert!(js.contains("wakeLockSink"));
        assert!(js.contains("navigator.wakeLock"));
        assert!(js.contains("wakeLock.request"));
        assert!(js.contains("tag: TAG_WAKE_LOCK"));
        assert!(js.contains("event: \"acquired\""));
        assert!(js.contains("event: \"denied\""));
        assert!(js.contains("event: \"unavailable\""));
        assert!(!js.contains("eval("));
    }

    /// The frame tags are exactly the web capabilities' wire names, `raw` aside,
    /// and the bridge capabilities' tags are their bridge wire names.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn frame_tags_are_the_web_capability_wire_names() {
        use ipe_kernels::WebCapability;
        use native_bridge::BridgeCap;
        use std::collections::BTreeSet;
        let tags: BTreeSet<&str> = FRAME_TAGS
            .iter()
            .map(|(_, wire)| *wire)
            .chain(BridgeCap::ALL.iter().copied().map(BridgeCap::as_str))
            .collect();
        let wires: BTreeSet<&str> = WebCapability::ALL
            .iter()
            .copied()
            .filter(|cap| *cap != WebCapability::Raw)
            .map(WebCapability::as_str)
            .collect();
        assert_eq!(tags, wires);
        assert_eq!(
            FRAME_TAGS.len() + BridgeCap::ALL.len(),
            wires.len(),
            "no wire name is listed twice"
        );
        for (name, wire) in FRAME_TAGS {
            let expected = format!("TAG_{}", wire.to_ascii_uppercase().replace('-', "_"));
            assert_eq!(*name, expected.as_str());
        }
        for cap in BridgeCap::ALL {
            let expected = format!("TAG_{}", cap.as_str().to_ascii_uppercase());
            assert_eq!(bridge_frame_tag(*cap), expected.as_str());
        }
    }

    /// Every frame tag reaches the glue through its one constant binding.
    #[test]
    fn glue_names_every_frame_tag_through_its_constant() {
        use native_bridge::BridgeCap;
        let js = port_glue_js();
        for literal in ["tag: \"", "tag:\"", "tag = \"", "\"file-picker\""] {
            assert_eq!(js.matches(literal).count(), 0, "{literal}");
        }
        for (name, wire) in FRAME_TAGS {
            let binding = format!("  var {name} = \"{wire}\";\n");
            assert_eq!(js.matches(binding.as_str()).count(), 1, "{binding}");
            let declared = format!("var {name} ");
            assert_eq!(js.matches(declared.as_str()).count(), 1, "{name}");
        }
        for cap in BridgeCap::ALL {
            let binding = format!("  var {} = {};\n", bridge_frame_tag(*cap), cap.glue_name());
            assert_eq!(js.matches(binding.as_str()).count(), 1, "{binding}");
        }
        assert_eq!(
            js.matches("var TAG_").count(),
            FRAME_TAGS.len() + BridgeCap::ALL.len()
        );
    }

    /// The correlation key reaches the glue through its one constant binding,
    /// read as an own property, never as a literal or a prototype-walking `in`.
    #[test]
    fn glue_reads_the_correlation_key_from_its_constant() {
        let js = port_glue_js();
        let binding = format!("  var COR_ID_FIELD = {};\n", js_string(COR_ID_FIELD));
        assert_eq!(js.matches(binding.as_str()).count(), 1, "{binding}");
        assert_eq!(js.matches("var COR_ID_FIELD ").count(), 1);
        #[cfg(all(
            feature = "json",
            any(
                feature = "tokio",
                all(target_arch = "wasm32", feature = "wasm-client")
            )
        ))]
        assert_eq!(COR_ID_FIELD, crate::js_port::COR_ID_FIELD);
        assert_eq!(
            js.matches("\"__ipe_id\"").count(),
            1,
            "only the binding names the key"
        );
        for literal in [".__ipe_id", "\" in value", "' in value"] {
            assert_eq!(js.matches(literal).count(), 0, "{literal}");
        }
        assert_eq!(js.matches("ownKey(value, COR_ID_FIELD)").count(), 1);
        assert_eq!(js.matches("frame[COR_ID_FIELD] = corId;").count(), 1);
    }

    /// Every reserved tag is emitted by a first-party sink, and the reserved set
    /// is the frozen table of exactly those tags.
    #[test]
    fn every_reserved_tag_has_a_sink_that_replies_with_it() {
        use native_bridge::BridgeCap;
        let js = port_glue_js();
        let names = FRAME_TAGS
            .iter()
            .map(|(name, _)| *name)
            .chain(BridgeCap::ALL.iter().copied().map(bridge_frame_tag));
        for name in names {
            let field = format!("tag: {name},");
            let assigned = format!(".tag = {name};");
            let emitted =
                js.matches(field.as_str()).count() + js.matches(assigned.as_str()).count();
            assert!(emitted > 0, "{name} has no sink replying with it");
            let reserved = format!("  RESERVED_TAGS[{name}] = true;\n");
            assert_eq!(js.matches(reserved.as_str()).count(), 1, "{reserved}");
        }
        assert_eq!(
            js.matches("  RESERVED_TAGS[").count(),
            FRAME_TAGS.len() + BridgeCap::ALL.len()
        );
        assert_eq!(
            js.matches("  var RESERVED_TAGS = Object.create(null);\n")
                .count(),
            1
        );
        assert_eq!(js.matches("  Object.freeze(RESERVED_TAGS);\n").count(), 1);
    }

    /// The arguments of the call whose opening parenthesis is at `open`, split
    /// at top-level commas, or `None` when the parentheses never balance.
    fn call_arguments(js: &str, open: usize) -> Option<Vec<String>> {
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        let mut args = vec![String::new()];
        for c in js.get(open..)?.chars() {
            if let Some(q) = quote {
                args.last_mut()?.push(c);
                if c == q {
                    quote = None;
                }
                continue;
            }
            match c {
                '"' | '\'' => quote = Some(c),
                '(' | '{' | '[' => {
                    depth += 1;
                    if depth == 1 {
                        continue;
                    }
                }
                ')' | '}' | ']' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(args.into_iter().map(|a| a.trim().to_owned()).collect());
                    }
                }
                ',' if depth == 1 => {
                    args.push(String::new());
                    continue;
                }
                _ => {}
            }
            args.last_mut()?.push(c);
        }
        None
    }

    /// The top-level keys of an object literal.
    fn object_keys(object: &str) -> Vec<String> {
        let inner = object
            .strip_prefix('{')
            .and_then(|o| o.strip_suffix('}'))
            .unwrap_or("");
        let mut keys = Vec::new();
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        let mut field = String::new();
        let mut at_key = true;
        for c in inner.chars() {
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                }
                continue;
            }
            match c {
                '"' | '\'' => quote = Some(c),
                '(' | '{' | '[' => depth += 1,
                ')' | '}' | ']' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    at_key = true;
                    field.clear();
                }
                ':' if depth == 0 && at_key => {
                    keys.push(field.trim().to_owned());
                    at_key = false;
                }
                _ if at_key => field.push(c),
                _ => {}
            }
        }
        keys
    }

    /// No correlated reply carries a top-level `payload`, which the waiter
    /// unwraps, so a correlated frame always reaches its decoder with its tag.
    #[test]
    fn no_correlated_reply_hides_its_tag_under_a_payload() {
        let js = port_glue_js();
        let mut literal_frames = 0usize;
        let mut payload_frames = 0usize;
        let mut variable_frames = Vec::new();
        for callee in ["reply(", "answer("] {
            for (at, _) in js.match_indices(callee) {
                let open = at + callee.len() - 1;
                let args = call_arguments(js, open);
                assert!(args.is_some(), "unbalanced call at byte {at}");
                let Some(args) = args else { continue };
                let frame = args.first().map_or("", String::as_str);
                if !frame.starts_with('{') {
                    variable_frames.push(format!("{callee}{})", args.join(", ")));
                    continue;
                }
                literal_frames += 1;
                if object_keys(frame).iter().any(|key| key == "payload") {
                    payload_frames += 1;
                    assert_eq!(callee, "reply(", "an answer is correlated: {frame}");
                    assert_eq!(args.get(1).map(String::as_str), Some("null"), "{frame}");
                }
            }
        }
        assert!(literal_frames > 100, "the scan reads the sinks' frames");
        assert_eq!(
            payload_frames, 1,
            "the channel message is the one payload frame"
        );
        variable_frames.sort();
        assert_eq!(
            variable_frames,
            ["reply(frame, corId)", "reply(frame, corId)"],
            "every other frame is an object literal the scan reads"
        );
    }

    /// `ipe.send` judges the exact bytes it would send and refuses a reserved
    /// tag at the top level or under `payload`, read as own properties only.
    #[test]
    fn page_send_refuses_a_reserved_tag_before_the_port() {
        let js = port_glue_js();
        let send = "      try { raw = JSON.stringify(value); } catch (_e) { return; }\n      if (typeof raw !== \"string\" || carriesReservedTag(raw)) return;\n      if (typeof window.__ipePortSend === \"function\") {\n        window.__ipePortSend(raw);";
        assert_eq!(js.matches(send).count(), 1);
        for check in [
            "try { value = JSON.parse(raw); } catch (_e) { return true; }",
            "if (ownKey(value, \"tag\") && RESERVED_TAGS[value.tag] === true) return true;",
            "var payload = ownKey(value, \"payload\") ? value.payload : null;",
            "ownKey(payload, \"tag\") && RESERVED_TAGS[payload.tag] === true;",
        ] {
            assert_eq!(js.matches(check).count(), 1, "{check}");
        }
        assert_eq!(js.matches("carriesReservedTag(").count(), 2);
    }

    /// The permission sink reaches `navigator.permissions.query` for a known
    /// constructor only, ahead of the geolocation sink's `Watch` shape.
    #[test]
    fn permission_sink_queries_only_a_known_name_and_traps_absence() {
        let js = port_glue_js();
        for site in [
            "navigator.permissions.query({ name: name })",
            "var name = PERMISSION_NAMES[ctor];\n    if (typeof name !== \"string\") return false;",
            "reply({ tag: TAG_PERMISSION, ok: true, name: name, state: state }, corId);",
            "reply({ tag: TAG_PERMISSION, ok: false, error: \"unavailable\", name: name }, corId);",
            "reply({ tag: TAG_PERMISSION, ok: true, name: name, state: changed }, null);",
        ] {
            assert_eq!(js.matches(site).count(), 1, "{site}");
        }
        let permission = js.find("if (permissionSink(value, corId)) return true;");
        let geolocation = js.find("if (geolocationSink(value, corId)) return true;");
        assert!(matches!((permission, geolocation), (Some(p), Some(g)) if p < g));
        for (ctor, token) in PERMISSION_NAMES {
            let binding = format!("  PERMISSION_NAMES[\"{ctor}\"] = \"{token}\";\n");
            assert_eq!(js.matches(binding.as_str()).count(), 1, "{binding}");
        }
        assert_eq!(
            js.matches("  Object.freeze(PERMISSION_NAMES);\n").count(),
            1
        );
    }
}
