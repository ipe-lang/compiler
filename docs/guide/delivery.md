# Delivering an app

You have a working Ipê program; now you want to hand it to someone. This page
takes a `Web` app from source to a desktop bundle and to a mobile shell. Every
command here has been run as written.

## The mental model: shape, then delivery

Two independent questions decide how a program ships:

- **Shape** — what `view` renders. The head of `main` fixes it: `Web.tea` is a
  DOM app, `Tui.tea` terminal cells, `Cli.tea` terminal lines, `Server.listen`
  an HTTP server, and a bare `main : Task Error ()` renders nothing. The shape is
  never written in `package.ipe`; it is read from `main`.
- **Delivery** — for a `Web` app only, *how* the DOM app runs and *where* it is
  hosted. This is two sub-axes:
  - **runtime** — `served` (a co-located server loop; the unnamed default) or
    `client` (a self-contained client compiled to WebAssembly).
  - **host** — where a resolved shape × runtime runs: served, `desktop`, `ios`,
    or `android`.

The knot to spot: **shape is not host.** A "desktop app" and a "mobile app" are
both the *`Web` shape* delivered to a different host — the same `main`, the same
`update`/`view` loop, packaged differently. You do not write a separate program
for each; you name the host in one uniform grammar: `ipe <verb> <shape> <host>`.
`build web <host>` lays out a fast development bundle; `release web <host>` the
production distributable.

Only the `Web` shape has these axes. A `tui`, `cli`, `worker`, or `script` app
builds one way, so it has no runtime or host to choose.

The full rationale — why webview is a host and not a shape, why `served` is never
spelled out — is [ADR 0005](https://github.com/ipe-lang/compiler/blob/main/docs/adr/0005-delivery-shapes-runtimes-hosts-targets.md).

## The `delivery` record

Per-host settings (a window title, a mobile bundle id) live in the `delivery`
record of `package.ipe`. Every field is optional; omit the record for the
defaults.

```ipe ipe:skip a package.ipe fragment: read syntactically, never type-checked, so a partial record is fine here
package : Package
package =
    { name = "ui-layout"
    , version = "0.1.0"
    , delivery =
        { desktop = { title = "UI Layout", width = 1024, height = 768 }
        , mobile = { bundleId = "io.acme.uilayout", orientation = Portrait }
        , browser = { basePath = "/" }
        }
    }
```

`basePath` is the URL path the client bundle is served at; the `web client`
host, static hosts, and mobile shells all serve the bundle under it. It is `"/"`
(or `""`) for the root, or one or more `/segment` parts made only of
`A-Z a-z 0-9 - . _ ~`, with no trailing `/`, no empty, `.`, or `..` segment, and
at most 1024 bytes in all; the manifest refuses any other value.

`installable` (default `False`): when `True`, a `web served` app offers browser
install: a web app manifest, a home-screen icon, and a standalone window. It
requires the top-level `icon`, a PNG that is square, at least 192 by 192 px,
and at most 2 MiB; any other icon stops the build with an error naming the
rule. The served base path comes from the server (`IPE_WEB_BASE_PATH` or
`Server.mountApp`), not from `basePath`.

```ipe ipe:skip a package.ipe fragment: read syntactically, never type-checked, so a partial record is fine here
package : Package
package =
    { name = "todo"
    , icon = "assets/icon-512.png"
    , delivery = { browser = { basePath = "/", installable = True } }
    }
```

An installed app still needs a connection: its model lives on the server.
Offline it shows a notice and nothing else; it never imitates
a working app.

Run `ipe doc Ipe.Package` for every field.

## Desktop: a webview-native bundle

A desktop app is the `Web` shape run `served` inside a native window (a system
webview over a local bridge, not a browser tab). It needs no extra manifest —
the `main` head `Web.tea` is enough.

Package it:

```sh
ipe release build web desktop
```

This compiles the app and lays out a bundle for the host OS. Every release writes
under its own `out/release/<delivery>/` — the delivery words joined by `-`, here
`web-desktop` — so the deliveries of one `release build` never overwrite each other:

```text
packaged `ui-layout` for linux → out/release/web-desktop/dist/linux/ui-layout
  This app requires WebKitGTK at runtime (Debian/Ubuntu: libwebkit2gtk-4.1-0).
```

The Linux bundle is a self-contained tree:

```text
out/release/web-desktop/dist/linux/ui-layout/
  bin/                 the compiled binary
  ui-layout.desktop    the desktop-entry launcher
  RUNTIME.txt          the runtime dependency note
```

`build web desktop` lays out the same bundle (under `out/dist/`) from a fast, unoptimised build for
the inner loop; `release web desktop` produces the optimised distributable. The
bundle is always the **host OS's** — the **Linux** artifact is built end to end on
a Linux host; a macOS `.app` or a Windows `.exe` + zip has its *layout and
manifest* written for inspection here, but the signed, runnable artifact must be
finished on that OS's own runner (cross-OS toolchains are out of scope).

## Desktop client: a wasm client in a native shell

`web client desktop` packs the same wasm client a browser runs into a fixed
native shell for the host OS. The shell serves the bundle from memory on one
local origin: there is no server process, no port, no IPC bridge, and no file
the page can name. The page carries the bundle's own `Content-Security-Policy`,
and the shell sends the same policy as a header.

```sh
ipe release build web client desktop
```

The bundle lands under `out/release/web-client-desktop/dist/<os>/`, laid out
as for `web desktop`; `build web client desktop` writes a fast dev bundle under
`out/dist/`.

- **Storage.** The webview keeps cookies, `localStorage` and caches in a private
  directory keyed by the bundle id (`delivery.mobile.bundleId`, else the one
  derived from the name): `$XDG_DATA_HOME/<bundle id>/webview/` on Linux
  (`~/.local/share` when unset), `%LOCALAPPDATA%\<bundle id>\webview\` on
  Windows, and WebKit's own store for the bundle id on macOS. A relative root, a
  symlinked directory or one another user can read, and a bundle id no OS can
  name a directory by (such as `con.acme`) are refused; the shell never falls
  back to a shared profile.
- **Threat model.** The OS user account is the isolation boundary. The bundle id
  separates honest apps; it does not authenticate one, so any process of the
  same user can read the directory. Dev and release builds of one bundle id share
  it, it stays after the app is removed, and its quota is the engine's.
- **Links.** An `https://` link to a public host opens in the system browser;
  every other navigation away from the bundle is refused, and the window never
  leaves the app.
- **Refused before any build:** push (a custom-scheme page is not a secure
  context for a push service worker on every desktop webview), and a
  `delivery.servers` entry naming a loopback or `localhost` origin.

## Mobile: a wasm client in a system-webview shell

A mobile app is the `Web` shape delivered as a `client` — the DOM app compiled to
WebAssembly and hosted offline from app assets inside a native iOS/Android
webview. Because it is the `client` runtime, the app must enable the wasm client in
`package.ipe`:

```ipe ipe:skip a package.ipe fragment: read syntactically, never type-checked, so a partial record is fine here
package : Package
package =
    { name = "ui-layout"
    , version = "0.1.0"
    , wasm = On { mode = Render }
    }
```

Then package for a device OS. Because mobile is the `client` runtime, the host is
spelled `web client <os>`:

```sh
ipe release build web client android
```

This builds the wasm bundle and materialises a native shell:

```text
  wasm bundle ready at out/release/web-client-android/release/web-client/www/
  bundle size: 196 KB (out/release/web-client-android/release/web-client/www/pkg/ipe_app_bg.wasm)
packaged `ui-layout` for android → out/release/web-client-android/dist/android/ui-layout-android
  note: an unsigned Android Gradle project is written here. To build it:
    ...
```

The Android shell is a ready-to-build Gradle project; the client rides under
`app/src/main/assets/www/` and a `WebViewAssetLoader` serves it same-origin, so
there is no remote host and no `file://` access. See
[Android (emulator)](#android-emulator) below for the build steps.

`ipe release build web client ios` writes the iOS shell as sources, not an Xcode
project: the Swift files of a `WKWebView` + `WKURLSchemeHandler` shell, the
derived-permission `Info.plist`, and the client's assets. You build them in a new
Xcode project on macOS (see [iOS (simulator)](#ios-simulator) below); a signed
`.ipa` also needs a signing identity. As with desktop, `build web client <os>` lays out the same shell
around a fast dev client; `release web client <os>` hosts the production client.

Every client package, desktop or mobile, takes only regular files from the built
`www/`. A symlink, FIFO, socket or device there is refused rather than skipped,
and so is a file over 256 MiB, a bundle over 512 MiB, or an `index.html` over
64 KiB.

## Running and simulating each host

Building lays out a bundle; here is how to actually *run* one locally — including
on a machine without a display (desktop) or without the device (mobile).

### Browser

`ipe dev run web client` builds the client bundle, publishes it to `out/www/`,
and serves it read-only on `127.0.0.1`, then prints the URL and opens it in a
browser. The server answers only with the bytes it published, under
`basePath`, with the bundle's own `Content-Security-Policy`. It listens on the
port `IPE_WEB_PORT` names, or on a free port when that is unset; a malformed
or taken port stops the run with an error naming the variable. Ctrl-C stops
the server.

### Desktop

`ipe dev run web desktop` compiles and opens the app in a native webview window. To
run the packaged build instead, launch the emitted binary directly:

```sh
ipe release build web desktop
./out/release/web-desktop/dist/linux/<name>/bin/<name>
```

Linux needs WebKitGTK (`libwebkit2gtk-4.1-0`); macOS uses the system WebKit;
Windows needs the Edge WebView2 runtime. On a **headless** box (CI, a server),
run it under a virtual display:

```sh
xvfb-run -a ./out/release/web-desktop/dist/linux/<name>/bin/<name>
```

### Android (emulator)

`release web client android` writes a Gradle project to
`out/release/web-client-android/dist/android/<name>-android/`. To **simulate**, boot an emulator
first (or start one from Android Studio's Device Manager):

```sh
emulator -avd <your-avd> &
```

With the Android SDK on `PATH`, `cd` into `out/release/web-client-android/dist/android/<name>-android/`
and:

<!-- android-build-steps -->
1. `gradle wrapper --gradle-version 8.7 --gradle-distribution-sha256-sum 544c35d6bd849ae8a5ed0bcea39ba677dc40f49df7d1835561582da2009b961d` once, with any Gradle 8.x — the project ships no wrapper; the wrapper then downloads Gradle 8.7 and checks that SHA-256 on every run.
   To switch Gradle, rerun this step with another version and the SHA-256 of its `-bin.zip` distribution; only Gradle 8.7 is tested.
2. `./gradlew assembleDebug` (Android SDK, API 34) builds an APK signed with the SDK's debug key, for local install only.
3. `./gradlew installDebug` installs it onto a running emulator or device.
4. Store build: add a `signingConfig` for your keystore to `app/build.gradle`, then run `./gradlew assembleRelease`.
<!-- /android-build-steps -->

`adb`, `emulator`, and `avdmanager` (to create an AVD once) all ship with the
Android SDK.

### iOS (simulator)

`release web client ios` writes the shell's sources to `out/release/web-client-ios/dist/ios/<name>-ios/`
(a `WKWebView` plus a scheme handler serving the wasm client, under `App/`). It is
not an Xcode project, so there is no scheme to build from the command line.
Simulating needs **macOS + Xcode**:

<!-- ios-build-steps -->
1. On macOS, create a new Xcode iOS App project (Interface: Storyboard, Language: Swift) and name its product exactly as the `CFBundleExecutable` value in `App/Info.plist`.
2. Delete the template's `AppDelegate.swift`, `SceneDelegate.swift`, `ViewController.swift`, `Main.storyboard`, `Info.plist` and `Assets.xcassets`: the shell's `App/AppDelegate.swift` is the app's one `@main` entry point, and two entry points do not compile.
3. Add the files under `App/` to the target, with `App/www/` as a folder reference so the client keeps its layout.
4. In the target's Build Settings, set Generate Info.plist File to No and Info.plist File to `App/Info.plist`.
5. Pick an iOS Simulator and press ⌘R. A signed, distributable `.ipa` also needs a signing identity.
<!-- /ios-build-steps -->

iOS cannot be built or simulated on Linux or Windows.

## OS permissions come from your capabilities

A packaged app may only touch an OS capability the app itself accepted. The
packager *derives* every iOS `Info.plist` key and Android `<uses-permission>`
line from the `capabilities.accepts` list in `package.ipe` — it never hand-authors one, so
a bundle can neither under-declare nor smuggle a permission the app never took.

See exactly what a consent set yields, without building, with a read-only
dry-run:

```sh
ipe release build --emit-permissions android
```

For an app that accepts `JsPort Geolocation`, that prints:

```text
OS permissions for `geo-clipboard` on android
  js-port:geolocation → android.permission.ACCESS_FINE_LOCATION, android.permission.ACCESS_COARSE_LOCATION

AndroidManifest.xml fragment:
  <uses-permission android:name="android.permission.ACCESS_COARSE_LOCATION" />
  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
```

Pass `ios` or `macos` for the `Info.plist` keys instead. The optional trailing
path selects a project other than the current directory.

## Where to go next

- [ADR 0005](https://github.com/ipe-lang/compiler/blob/main/docs/adr/0005-delivery-shapes-runtimes-hosts-targets.md) — the two-axis delivery
  model in full: the four TEA shapes plus the direct bucket, the two web runtimes,
  and why each is where it is.
- `ipe doc Ipe.Package` — every `delivery`, `wasm`, and `capabilities` field.
- `ipe dev build --help` / `ipe release --help` — the one delivery grammar (`ipe
  <verb> [shape] [runtime] [host]`): `build` compiles or bundles a single
  delivery for the inner loop, `release` produces the production distributable.
