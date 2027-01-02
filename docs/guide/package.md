# The `package.ipe` manifest

Every project has a `package.ipe`. It is **inert data** the toolchain *reads,
never runs*: it declares one value, `package : Package`. Only
`import Ipe.Package exposing (..)` is allowed, and a typo (`Postgress`, a
misspelt field) is a hard error, never a silent default. Run `ipe doc
Ipe.Package` for the full type.

## Minimal

```ipe ipe:excerpt examples/shapes/non-tea/hello-world/package.ipe
module Package exposing (package)

import Ipe.Package exposing (..)


package : Package
package =
    { name = "ipe-app"
    , version = "0.1.0"
    }
```

`name` is the only required field; every other field has a default.

## Fields

| Field | Type | Default | Purpose |
|-------|------|---------|---------|
| `name` | `String` | *(required)* | Project name |
| `version` | `String` | — | Semver (`"1.2.0"`); validated when present, required to publish |
| `sourceRoot` | `String` | `"src"` | Source directory |
| `icon` | `String` | — | Icon path (project-relative; must exist); a square PNG of at least 192 px when `installable` |
| `dependencies` | `List Dependency` | `[]` | Ipê package deps |
| `rustDependencies` | `List RustDependency` | `[]` | Crates for FFI |
| `capabilities` | `Capabilities` | empty | Declared / accepted capabilities |
| `exposedModules` | `List String` | `[]` | Public modules (for a library) |
| `programs` | `List Program` | `[]` | Extra entry programs (`name`, `entry`) |
| `wasm` | `WasmClient` | `Off` | Web wasm client (see below) |
| `wrapper` | `WrapperSpec` | `NoWrapper` | Local native-crate wrapper |
| `build` | `Build` | defaults | Database, allocator, target, static |
| `delivery` | `Delivery` | defaults | Per-host packaging settings |

A program's shape and control model are the type of its `main`; no field
restates them.

## Dependencies

Build each entry with a smart constructor — never hand-write the record:

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
dependencies =
    [ dep "ipe-http" "^1.2"                                   -- from the index, by semver
    , depGit "lib" "https://github.com/example/lib.git"       -- git, latest
    , depGitRev "lib" "https://github.com/example/lib.git" "v2.0.0"  -- git, pinned rev
    , depPath "local" "../sibling"                            -- local path (manifest-relative)
    ]
```

Each name appears once. A `depPath` is `../` steps (at most eight) and then
`/`-separated directory names, the same on every host; an absolute path, a
drive, a `\`, or a `.` component is refused.

`dep` and `depPath` libraries are compiled; a `depGit` line is refused, by
name, until git dependencies are. A library is pure Ipê (no Rust crates or
wrapper), has no program and no `sourceRoot`, and lists the modules it offers in
`exposedModules`. A `dep` library may declare `dep` lines of its own; a
`depPath` library declares no dependencies. `ipe package publish` refuses a
package that declares any.

A `dep` compiles from the exact tree `ipe.lock` pins, kept under
`.ipe/packages/<name>-<version>`. `ipe dev build`, `ipe dev run`,
`ipe dev watch`, `ipe release build`, `ipe release run`, `ipe test` and
`ipe check types` fetch a pinned tree that is missing, after checking that the
index still publishes the locked source, revision and hash. Every other command
and the editor never fetch: they refuse a missing tree and name the command
that fetches it. A cached tree that no longer hashes to the lock is refused,
never refetched; remove its directory and build again.

`ipe add <pkg>[@<req>]` writes a `dep` line and pins it in `ipe.lock`, and
`ipe remove <pkg>` takes both out; `depGit`/`depPath` lines are author-written
and never rewritten
([Update or remove a dependency](publishing.md#update-or-remove-a-dependency)).
To read a library's API, run `ipe doc list` or `ipe doc <Module>` from the
package directory.

Rust crates for FFI:

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
rustDependencies =
    [ rustDep "uuid" "1.10"
    , rustDepWith "tokio" "1" [ "rt", "macros" ]
    ]
```

## Capabilities

A program's capabilities are *inferred*; `capabilities` lets you pin the
expected set (`declares`) and grant what `ipe release` asks you to accept
(`accepts`: `Unsafe` and each `JsPort <axis>`). Native code is granted by
`NativeFfi` in `declares`. A dependency's own grants never count for your app.

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
capabilities =
    { declares = [ Network, Clock, Database ]
    , accepts = [ JsPort Geolocation, Unsafe ]
    }
```

The vocabulary: `Network`, `Filesystem`, `Database`, `Env`, `Subprocess`,
`Clock`, `Random`, `NativeFfi`, `FfiRaw`, `Unsafe`, `CustomElement`, and
`JsPort <axis>` for a browser port (`Geolocation`, `Clipboard`, `Camera`,
`Microphone`, `Storage`, `Notification`, `WebAuthn`, …). See
[capabilities](https://github.com/ipe-lang/compiler/blob/main/docs/reference/capabilities.md).

## Web delivery: `wasm` and `delivery`

`wasm` turns on a WebAssembly client — required for a `client` web app (browser
or mobile). Off by default:

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
wasm = On { mode = Render }          -- a self-contained SPA
-- On { mode = Hydrate }            -- hydrate a server-rendered page
-- optional: entry, mount ("#app"), publicEnv, optLevel
```

`delivery` holds per-host settings; every sub-record is optional and falls back
to its default:

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
delivery =
    { ships = [ binary, desktop, clientAndroid ]   -- default: [ binary ]
    , desktop = { title = "My App", width = 1024, height = 768 }
    , mobile = { bundleId = "io.acme.myapp", orientation = Any }  -- Any (default) | Portrait | Landscape
    , browser = { basePath = "/" }
    , servers = [ "https://api.example.com" ]   -- default: [] (offline)
    , frameOrigins = [ "https://player.example" ]   -- default: [] (no trusted frame)
    }
```

`bundleId` is the application identifier the Android and iOS shells install
the app under, verbatim. It is two or more `.`-separated labels, each an ASCII
letter then ASCII letters or digits, at most 128 bytes in all, with no label a
Java reserved word, a first label other than `java`, and not under a
store-reserved prefix (`com.apple`, `com.android`, `android`, `com.example`, in
any case) (`io.acme.myapp`, not `com.my-app`, `io.acme.class`, `java.myapp`, or
`com.example.myapp`); the manifest refuses any other value. An absent `bundleId` is `com.ipe.`
followed by the lowercased letters and digits of the package name.
`orientation` is the orientation the app runs in, `Any` (free rotation) when
absent; `Portrait` and `Landscape` lock it.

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

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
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

`servers` lists the origins a client bundle may reach. The bundle's
Content-Security-Policy allows `connect-src` to `'self'` plus each listed
origin over `https://` and `wss://`, and to nothing else; an empty or absent
list is an offline bundle. An [`Ipe.Http`](http.md) request from the bundle to
any other origin is blocked. Each entry is exactly `https://` followed by a
host and an optional `:port`:

- the host is lowercase dot-separated labels of `a-z 0-9 -`, each 1 to 63
  bytes and not starting or ending with `-`, at most 253 bytes in all;
- the port is 1 to 65535 with no leading zero, and never `:443` (the
  `https` default is written without it);
- nothing follows the authority: no path, query or fragment, not even a
  trailing `/`;
- an IP address, a `user@` part, a `*` wildcard, uppercase and non-ASCII are
  refused.

At most 16 origins are listed, each once; the manifest refuses any other
value.

`frameOrigins` lists the origins a served web page trusts to frame. A frame
of a listed origin keeps that origin, so it can sign in, store data and run
its own scripts; a frame of any other origin stays sandboxed with an opaque
origin. The frames are the page's [`Html.iframe`](ui.md) elements. Each entry
is written like a `servers` entry, `https://` then a host
and an optional `:port`. During development an entry may also be
`http://localhost:PORT`, with the port required. A loopback entry is for
served `ipe dev` only: `ipe release` and a browser-built client refuse it.
At most 16 origins are listed, each once, and their bytes in the served
headers must fit 6144 bytes, which holds about seven origins of 30 bytes;
the manifest refuses any other value.

List only origins you trust with the user's session. Never list the app's
own origin, and never a host that serves content other people upload: a
listed origin's frame runs with its own origin's full reach.

Listing any origin changes the served page's policy:

- `frame-src` and `object-src` become exactly the listed origins. `'self'` is
  dropped, so the app can no longer frame its own pages.
- Every page response carries `Cross-Origin-Opener-Policy: same-origin`. A
  popup the app itself opens to another origin, such as an OAuth or payment
  window, loses its `window.opener`; redirect-based flows are unaffected.
- `Permissions-Policy` opens each feature the app's capabilities grant, and
  each device or data feature no capability covers, to the listed origins as
  well as the app. `payment` stays closed.

A popup a trusted frame opens is the listed origin's own top-level page,
opened by a click in the app. It has no handle on the app's tab.

A listed origin delegated a device or data feature, such as USB, serial
ports or clipboard reading, can show the browser's permission prompt for it
inside the app's page. If that origin is compromised, the attacker holds the
prompt while the user sees the app's address bar. Only the frame's `allow`
attribute and the served `Permissions-Policy` stand between the origin and
the prompt; no capability covers these features.

`frameOrigins` is for served web pages only. The manifest refuses a
non-empty list when `ships` names a desktop, Android or iOS shell, and each
shell's packer refuses it again.

`ipe dev build`, `ipe release build` and `ipe check capabilities` print this notice
for an app that lists frame origins, with `<origins>` replaced by the list:

<!-- frame-reach-notice:begin -->
This app lists trusted frame origins (`<origins>`). A page can give a trusted
frame access to accelerometer, ambient light sensor, bluetooth devices,
clipboard reading, compute pressure, screen capture, gyroscope, HID devices,
federated sign-in, idle detection, local fonts, magnetometer, MIDI devices,
one-time codes, passkey creation, passkey sign-in, serial ports, storage
access, USB devices, window management, and XR spatial tracking. The
capability list cannot show whether this program reaches them through a
frame.
<!-- frame-reach-notice:end -->

A mobile app that accepts `JsPort Push` names its push identifiers under
`delivery.mobile.push`:

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
mobile =
    { bundleId = "io.acme.myapp"
    , push =
        { apns = Production                      -- Development | Production
        , fcm =
            { projectId = "example-app"
            , applicationId = "1:1234567890:android:abc123"
            , apiKey = "AIza..."
            , senderId = "1234567890"
            }
        }
    }
```

`apns` is the APNs environment the iOS shell registers in. The four `fcm`
fields are the Firebase client identifiers the Android shell registers with;
each is 1 to 128 bytes of `A-Z a-z 0-9 : _ . -`. Every field is required. The
manifest refuses `push` when `capabilities.accepts` lists no `JsPort Push`, and
an iOS or Android pack refuses an app that accepts `JsPort Push` without it.

`ships` constructors: `binary`, `staticBinary`, `crossBinary "<triple>"`,
`desktop`, `client`, `clientDesktop`, `clientIos`, `clientAndroid`. See [Delivering an
app](delivery.md) for the build/run/simulate grammar these feed.

## Build

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
build =
    { database = Sqlite          -- Sqlite | Postgres
    , static = False             -- link a fully-static musl binary
    , target = HostTarget        -- HostTarget | Cross "<triple>"
    , allocator = AutoAlloc      -- AutoAlloc | System | Dlmalloc | Talc | Mimalloc
    , cFree = False              -- link no C code
    }
```

## A fully-populated manifest

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
module Package exposing (package)

import Ipe.Package exposing (..)


package : Package
package =
    { name = "my-app"
    , version = "1.2.0"
    , dependencies = [ dep "ipe-http" "^1.2" ]
    , rustDependencies = [ rustDepWith "tokio" "1" [ "rt", "macros" ] ]
    , capabilities =
        { declares = [ Network, Clock ]
        , accepts = [ JsPort Geolocation ]
        }
    , wasm = On { mode = Render }
    , build = { database = Postgres, static = False, target = HostTarget, allocator = AutoAlloc, cFree = False }
    , delivery =
        { ships = [ binary, clientAndroid, clientIos ]
        , desktop = { title = "My App", width = 1200, height = 800 }
        , mobile = { bundleId = "io.acme.myapp", orientation = Any }
        , browser = { basePath = "/" }
        }
    }
```

## See also

- [Delivering an app](delivery.md) — build, run, and simulate each host.
- [Publishing a package](publishing.md) — the index, signing, `ipe package publish`.
- `ipe doc Ipe.Package` — every field, type, and constructor from source.
