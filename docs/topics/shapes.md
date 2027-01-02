---
kind: topic
title: "shapes: the app entry shapes"
summary: "The program entry shapes `ipe init` offers (Web, Tui, Cli, Worker, Server, Script) — the entry function that pins each, and when to use it."
idiom: false
aliases: ["app-shapes", "web", "tui", "cli", "worker", "server", "script", "app-entry"]
see_also: ["main", "state", "effects"]
---

# `shapes` — the app entry shapes

The code below is Ipê source, not shell. Every program has one `main`; the
**head of `main`** pins the shape — the compiler reads it, never a config field.
`ipe init` offers these shapes:

<!-- region:shapes -->
| Shape | Entry | `view` renders | Scaffold |
|-------|-------|----------------|----------|
| **Web** *(default)* | `Web.tea` | Browser DOM (`Element`) — served SSR+SSE, or a `client` wasm client | `ipe init app web` |
| **Tui** | `Tui.tea` | Full-screen terminal cells (`Screen`) | `ipe init app tui` |
| **Cli** | `Cli.tea` | Line-oriented terminal output (`Lines`) | `ipe init app cli` |
| **Worker** | `Worker.tea` | *nothing* — a view-less TEA loop | `ipe init app worker` |
| **Server** | bare `main : Task Error ()` running `Server.listen` | *nothing* — an HTTP server | `ipe init app server` |
| **Script** | bare `main : Task Error ()` | *nothing* — a plain effect | `ipe init app script` |
<!-- endregion -->

**Server** scaffolds a convenience template, not a distinct compiler shape: the
generated project is a **Script** program whose starter `main` runs
`Server.listen`, so it compiles and runs exactly as a Script.

A `Server` can host many endpoints and mount a full `Web` app on one port:

```ipe ipe:skip fragment of a server program; health and the app's TEA functions are the app's
main =
    Server.listen 8080
        [ Server.get "/api/health" health
        , Server.mountApp "/app"
            (Web.embed
                -- the same fields as `Web.tea`, written inline
                { init = init, update = update, view = view
                , subscriptions = subscriptions, routes = [], notFound = Home
                }
            )
        ]
```

Web / Tui / Cli / Worker follow [The Elm Architecture](https://guide.elm-lang.org/architecture/):
`init` · `update` · `subscriptions`, plus a `view` for the three that render —
and nothing else. Input is an event like any other, so it arrives through
`subscriptions`: key presses via `Tui.Sub.onKey`, stdin lines via
`Cli.Sub.onLine`. Do not mix a `Cmd`/`Sub` from one shape into another — that
is **IPE-N0035** (`WrongShapeCmdSub`); `Tui` and `Cli` each own their `Sub`
(only the shared `Ipe.Tea.Terminal.Sub`, with no input subscription, serves
both).

## Web

Browser DOM app on the TEA loop. `init` receives a `WebReq`; `view` returns
`Element Msg`; `routes`/`notFound` carry URL routing (`[]` for a single page).
This is `ipe init`'s default.

```ipe
module Main exposing (main)

import Ipe.String as String
import Ipe.Tea.Web exposing (tea)
import Ipe.Tea.Web.Cmd as Cmd
import Ipe.Tea.Web.Sub as Sub
import Ipe.Ui as Ui
import Ipe.Ui.Font as Font


type Page
    = CounterPage


type Msg
    = Increment
    | Decrement


type alias Model =
    { count : Int }


init : WebReq -> ( Model, Cmd Msg )
init _req =
    ( { count = 0 }, Cmd.none )


update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        Increment ->
            ( { model | count = model.count + 1 }, Cmd.none )

        Decrement ->
            ( { model | count = model.count - 1 }, Cmd.none )


subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.none


view : Model -> Element Msg
view model =
    Ui.row [ Ui.spacing 12 ]
        [ Ui.button [] { onPress = Just Decrement, label = Ui.text "-" }
        , Ui.el [ Font.bold ] (Ui.text (String.fromInt model.count))
        , Ui.button [] { onPress = Just Increment, label = Ui.text "+" }
        ]


main =
    tea
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        , routes = []
        , notFound = CounterPage
        }
```

`Web.appWith` (a `List (Setting Web)` prefix) is the same shape with
settings.

In a routed app (a non-empty `routes` list), the browser URL follows
`model.page`. When `update` sets a new page, the runtime writes that page's
route to the address bar. A click or other act of the user adds a history entry,
so Back returns to the previous page. A page change from anything else replaces
the current entry: loading the page, Back and Forward, or a subscription. The
view never names its own path. The `ipe-*`, `nonce` and `data-ipe-*` attribute
names belong to the runtime, and a view that spells one as a literal is refused
(`ipe doc IPE-L0163`).

A link to one of the app's own pages is a `Web.pageLink`. It takes the route
table, the link's attributes, and `{ to, current, label }`:

```ipe ipe:skip fragment of a routed app; its Page, Msg, Web and Ui imports are the app's
routes : List (WebRoute Page)
routes =
    [ Web.route "/" HomePage, Web.route "/about" AboutPage ]

nav : Page -> Element Msg
nav current =
    Web.pageLink routes [] { to = AboutPage, current = current, label = Ui.text "About" }
```

The link's `href` is the path `routes` renders for `to`, so a link can never
name an address the app does not route. When `to` is `current`, the link
carries `aria-current="page"`. A plain click moves to the page in place, as one
new history entry. A click with a modifier key, or on a link that sets `target`
or `download`, is left to the browser. The table must be one top-level value,
and in a routed app it must be the same value the app's `routes` names
(`ipe doc IPE-L0165`, `ipe doc IPE-L0166`). A link to another site is a
`Ui.link` over a `Ui.linkTarget`.

### Delivery: runtime × host

Web is the only shape with a **delivery** choice — two axes ([full
guide](../guide/delivery.md)):

- **runtime** — `served` (co-located SSR+SSE server; the unnamed default) or
  `client` (self-contained WebAssembly client).
- **host** — where it runs: a browser tab, a `desktop` system-webview window, or
  an `ios` / `android` webview shell.

**Shape is not host:** desktop and mobile are the *same* `Web` app — same `main`,
same `view` — delivered differently, so every host shows the identical DOM. One
uniform grammar: `ipe <build|release> web <host>` (`desktop` implies `served`;
mobile is `web client <os>`).

| runtime | host | command | rendered view |
|---------|------|---------|---------------|
| served | browser | `ipe dev run` | ![web · served · browser](https://raw.githubusercontent.com/ipe-lang/compiler/main/docs/assets/shapes/web-served-browser.png) |
| client | browser | `ipe dev build web client` (writes the wasm bundle and prints how to serve it) | ![web · client · browser](https://raw.githubusercontent.com/ipe-lang/compiler/main/docs/assets/shapes/web-client-browser.png) |
| served | desktop | `ipe release build web desktop` | same served view, in a WebKitGTK window ![web · served · desktop](https://raw.githubusercontent.com/ipe-lang/compiler/main/docs/assets/shapes/web-served-browser.png) |
| client | ios | `ipe release build web client ios` | same client view, in a `WKWebView` ![web · client · iOS](https://raw.githubusercontent.com/ipe-lang/compiler/main/docs/assets/shapes/web-client-browser.png) |
| client | android | `ipe release build web client android` | same client view, in an Android `WebView` ![web · client · Android](https://raw.githubusercontent.com/ipe-lang/compiler/main/docs/assets/shapes/web-client-browser.png) |

The last three rows reuse the browser capture on purpose: **every host renders
the identical DOM** — desktop/iOS/Android only wrap it in a native shell — so the
pixels are the same. A native-frame capture needs the target platform (a display
for the desktop webview, an Xcode/Android simulator for mobile); see [Delivering
an app](../guide/delivery.md) for building, running, and simulating each host.

## Tui

Full-screen terminal UI; `view` returns `Screen Msg`. Key input is a
subscription: `Sub.onKey` (from `Ipe.Tea.Tui.Sub`) takes a handler that maps a
`{ kind : String, value : String }` key event to a `Msg`.

```ipe
module Main exposing (main)

import Ipe.String as String
import Ipe.Tea.Tui as Tui
import Ipe.Tea.Tui.Cmd as Cmd
import Ipe.Tea.Tui.Sub as Sub
import Ipe.Ui.Tui as Ui
import Ipe.Ui.Tui exposing (Screen)


type Msg
    = Increment
    | Decrement
    | Quit
    | NoOp


type alias Model =
    { count : Int }


init : () -> ( Model, Cmd Msg )
init _unit =
    ( { count = 0 }, Cmd.none )


update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        Increment ->
            ( { model | count = model.count + 1 }, Cmd.none )

        Decrement ->
            ( { model | count = model.count - 1 }, Cmd.none )

        Quit ->
            ( model, Cmd.none )

        NoOp ->
            ( model, Cmd.none )


view : Model -> Screen Msg
view model =
    Ui.column
        [ Ui.spacing 1, Ui.padding 2 ]
        [ Ui.el [ Ui.bold ] (Ui.text "Ipê counter")
        , Ui.el [ Ui.reverse ] (Ui.text ("count = " ++ String.fromInt model.count))
        , Ui.el [ Ui.dim ] (Ui.text "(Up +, Down -, q quit)")
        ]


type alias KeyEvent =
    { kind : String
    , value : String
    }


onKey : KeyEvent -> Msg
onKey key =
    if key.kind == "up" then
        Increment

    else if key.kind == "down" then
        Decrement

    else if key.kind == "char" && key.value == "q" then
        Quit

    else
        NoOp


subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.onKey onKey


main =
    Tui.tea
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        }
```

Combine keys with other events through `Sub.batch` (e.g.
`Sub.batch [ Sub.onKey onKey, Sub.every 1000 Tick ]`); a key with no active
`onKey` subscription is ignored. Passing `onKey` as a `Tui.tea` config field is
**IPE-N0052**.

An app ends itself by performing `System.exit` from `update`
(`Cmd.perform (System.exit 0) (\_ -> NoOp)`). Ctrl-C always ends it
too, with the terminal restored and exit status 130; it never reaches `onKey`.

The scaffolded counter (`Up` +, `Down` -, `q` quit) renders as:

```text
Ipê counter
 count = 0
(Up +, Down -, q quit)
```

## Cli

Line-oriented terminal app / REPL; `view` returns `Lines Msg`. Line input is a
subscription: `Sub.onLine` (from `Ipe.Tea.Cli.Sub`) takes a handler that maps
each stdin line to a `Msg`.

```ipe
module Main exposing (main)

import Ipe.String as String
import Ipe.Tea.Cli as Cli
import Ipe.Tea.Cli.Cmd as Cmd
import Ipe.Tea.Cli.Sub as Sub
import Ipe.Ui.Cli as Ui
import Ipe.Ui.Cli exposing (Lines)


type Msg
    = Echo String
    | Quit
    | NoOp


type alias Model =
    { count : Int
    , last : String
    }


init : () -> ( Model, Cmd Msg )
init _unit =
    ( { count = 0, last = "" }, Cmd.none )


update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        Echo line ->
            ( { count = model.count + 1, last = line }, Cmd.none )

        Quit ->
            ( model, Cmd.none )

        NoOp ->
            ( model, Cmd.none )


view : Model -> Lines Msg
view model =
    Ui.text
        ("echoed "
            ++ String.fromInt model.count
            ++ " ["
            ++ model.last
            ++ "] > "
        )


onLine : String -> Msg
onLine line =
    case String.trim line of
        "q" ->
            Quit

        "" ->
            NoOp

        trimmed ->
            Echo trimmed


subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.onLine onLine


main =
    Cli.tea
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        }
```

A line with no active `onLine` subscription is ignored. Passing `onLine` as a
`Cli.tea` config field is **IPE-N0052**.

How a render reaches the terminal (prompt vs. plain-line output, styling,
and the documented divergences) is the `Ipe.Ui.Cli` module doc's contract —
see [`ipe doc Ipe.Ui.Cli`](https://github.com/ipe-lang/compiler/blob/main/docs/reference/stdlib/Ui.Cli.md).

The scaffolded echo REPL (type text, `q` quits):

```text
echoed 0 [] > hello
echoed 1 [hello] > q
```

## Worker

A view-less TEA loop — `init` / `update` / `subscriptions`, **no `view`**. For
background jobs, timers, and pipelines.

```ipe
module Main exposing (main)

import Ipe.Io as Io
import Ipe.String as String
import Ipe.Task as Task
import Ipe.Tea.Worker as Worker
import Ipe.Tea.Worker.Cmd as Cmd
import Ipe.Tea.Worker.Sub as Sub


type Msg
    = Tick
    | Logged


type alias Model =
    { ticks : Int }


init : () -> ( Model, Cmd Msg )
init _unit =
    ( { ticks = 0 }, Cmd.none )


update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        Tick ->
            let
                next =
                    model.ticks + 1
            in
            ( { ticks = next }
            , Task.attempt (\_result -> Logged) (Io.println ("tick " ++ String.fromInt next))
            )

        Logged ->
            ( model, Cmd.none )


subscriptions : Model -> Sub Msg
subscriptions model =
    if model.ticks >= 3 then
        Sub.none

    else
        Sub.every 50 Tick


main =
    Worker.tea
        { init = init
        , update = update
        , subscriptions = subscriptions
        }
```

## Script

No model, no loop — `main` is a `Task Error ()`, a description of effects. The
simplest shape; `Server.listen` (an HTTP server) is also a Script.

```ipe
module Main exposing (main)

import Ipe.Io as Io


main : Task Error ()
main =
    Io.println "Hello, world!"
```

## Choosing a shape

- Browser / desktop / mobile app? → **Web**
- Full-screen terminal UI? → **Tui**
- Line-oriented terminal app or REPL? → **Cli**
- Background loop, no UI? → **Worker**
- One-shot script or tool? → **Script**
- HTTP server? → **Server** (`ipe init app server` — a Script scaffold
  preloaded with a `Server.listen` starter)

## Glossary

- **shape** — a `main` entry pattern the compiler reads from `main`'s head: Web,
  Tui, Cli, Worker, Script. `ipe init` also offers **Server**, a Script scaffold
  preloaded with an HTTP starter.
- **`Web.tea`** — browser DOM TEA entry (`Element` view; `served` or `client`).
- **`Tui.tea`** — full-screen terminal TUI entry (`Screen` view).
- **`Tui.Sub.onKey`** — the `Tui` key-input subscription
  (`(KeyEvent -> msg) -> Sub msg`).
- **`Cli.tea`** — line-oriented terminal entry (`Lines` view).
- **`Cli.Sub.onLine`** — the `Cli` line-input subscription
  (`(String -> msg) -> Sub msg`).
- **`Worker.tea`** — view-less TEA loop.
- **runtime / host** — Web-only delivery axes; see [Delivering an app](../guide/delivery.md).
