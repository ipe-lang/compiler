# WebSocket

A WebSocket is a long-lived, bidirectional connection, for a chat stream, a
collaborative editor, or a live feed. `Ipe.WebSocket` is the client: you build a
sealed URL, connect, and receive frames as messages in an `Ipe.Tea.Web` update
loop. A program that serves sockets uses `Ipe.Server.WebSocket`
([below](#serving-a-socket)).

## The mental model

Five knots.

- **A `WsUrl` is proof of scheme.** The only constructor, `WebSocket.url`, takes
  an already-validated `Ipe.Url.Url` and returns `Ok` only when the scheme is
  `ws` or `wss`; any other scheme is a typed `Err`. `connect` takes a `WsUrl`, so
  a non-WebSocket address — an `https://` URL, a bare string — cannot reach a live
  socket. Two parse boundaries compose: `Url.fromString` rejects a malformed URL,
  then `WebSocket.url` narrows the scheme.
- **The connect config is a typed record with builders.** Start from
  `WebSocket.defaultCfg wsUrl`, then override with `withHeaders` (say, an
  `Authorization` header on the upgrade handshake), `withTimeout`, and
  `withPingInterval`. Because you build from `defaultCfg` and refine with `with*`
  helpers, a future field addition never breaks your call site.
- **Durations are typed, not raw milliseconds.** `withTimeout` and
  `withPingInterval` take an `Ipe.Duration` (e.g. `Duration.seconds 10`), not a
  bare `Int`, so a unit mix-up is a type error rather than a socket that pings a
  thousand times too fast.
- **The program owns the socket.** A socket belongs to no web session. It stays
  open until `close`, a close from the peer, or a failed read or write ends it,
  so close it in `update` when you no longer need it.
- **Nothing waits for a slow side.** `send` never blocks: past 1024 queued
  frames it fails. Each subscription buffers up to 64 incoming frames and skips
  what it falls behind on, and a frame that arrives while nothing is subscribed
  is dropped.

## A worked example: sealing URLs and building a config

The example under
[`examples/shapes/script/websocket-url-seal`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/script/websocket-url-seal/src/Main.ipe)
seals candidate URLs and builds a connect config — without opening a socket.

Sealing composes the two boundaries with `Result.andThen`:

```ipe ipe:excerpt examples/shapes/script/websocket-url-seal/src/Main.ipe
seal : String -> Result Error WebSocket.WsUrl
seal raw =
    Url.fromString raw
        |> Result.andThen WebSocket.url
```

A wrong scheme (`https://`) or a malformed string is rejected; only a `ws`/`wss`
URL seals:

```ipe ipe:excerpt examples/shapes/script/websocket-url-seal/src/Main.ipe
describe : String -> String
describe raw =
    case seal raw of
        Ok wsUrl ->
            raw
                ++ "  ->  sealed host="
                ++ Maybe.withDefault "?" (Url.host (WebSocket.toUrl wsUrl))

        Err _ ->
            raw ++ "  ->  REJECTED"
```

The config is a value built from typed durations — nothing connects:

```ipe ipe:excerpt examples/shapes/script/websocket-url-seal/src/Main.ipe
configFor : WebSocket.WsUrl -> WebSocket.WebSocketCfg
configFor wsUrl =
    WebSocket.defaultCfg wsUrl
        |> WebSocket.withHeaders [ ( "authorization", "Bearer token" ) ]
        |> WebSocket.withTimeout (Duration.seconds 10)
        |> WebSocket.withPingInterval (Duration.seconds 15)
```

Running it (`ipe dev run`) shows the `wss` and `ws` candidates sealed with their
hosts, the two wrong candidates rejected, and the config's timeout and ping
interval as milliseconds.

## Driving a live socket

Sealing and configuring are pure; a live socket runs inside an `Ipe.Tea.Web`
app. The browser app
[`examples/wasm/websocket`](https://github.com/ipe-lang/compiler/blob/main/examples/wasm/websocket/src/Main.ipe)
connects to an echo server, sends a frame, and closes.

`WebSocket.connect` is a task whose result is the socket handle (`connectWith`
takes a `WebSocketCfg`). Keep the handle in the model:

```ipe ipe:excerpt examples/wasm/websocket/src/Main.ipe
        Connect ->
            case echoUrl of
                Just wsUrl ->
                    ( { model | status = "connecting..." }
                    , Cmd.perform (WS.connect wsUrl) Connected
                    )
```

Frames and lifecycle events arrive as subscriptions on that handle. An incoming
frame is `Text String` or `Binary Bytes`:

```ipe ipe:excerpt examples/wasm/websocket/src/Main.ipe
subscriptions : Model -> Sub Msg
subscriptions model =
    case model.sock of
        Nothing ->
            Sub.none

        Just sock ->
            Sub.batch
                [ WS.onOpen sock Opened
                , WS.onMessage sock GotFrame
                , WS.onClose sock Closed
                , WS.onError sock Errored
                ]
```

`send` writes a text frame and `sendBinary` a binary one. `close` releases the
connection and is safe to repeat; `closeWithCode` also sends a `CloseCode` and a
reason.

```ipe ipe:excerpt examples/wasm/websocket/src/Main.ipe
                Just sock ->
                    ( model, Cmd.perform (WS.send sock "hello-from-browser") SendDone )
```

```ipe ipe:excerpt examples/wasm/websocket/src/Main.ipe
                Just sock ->
                    ( model, Cmd.perform (WS.close sock) DisconnectDone )
```

`connect` sends no pings; `connectWith` pings every `pingInterval` (30 seconds
in `defaultCfg`). Pongs are not tracked, so a peer that silently stops answering
is not detected by the ping. In a browser build the browser owns the timeouts
and pings.

## Serving a socket

A server route turns an HTTP request into a socket with `upgrade`. The
configuration is `defaultCfg` refined with callbacks; `sendToClient`,
`sendBinaryToClient`, `broadcast`, and `closeClient` act on the client handle
the callbacks receive. This echo server answers each frame with itself:

```ipe
module Main exposing (main)

import Ipe.Error exposing (Error)
import Ipe.Http.Server as Server
import Ipe.Http.Server exposing (Request, Response)
import Ipe.Http.Server.WebSocket as Ws
import Ipe.Task as Task exposing (Task)


echo : Ws.WebSocketServer -> String -> Task Error ()
echo client text =
    Ws.sendToClient client text


handleWs : Request -> Task Error Response
handleWs req =
    Ws.upgrade req
        (Ws.defaultCfg
            |> Ws.withOriginPatterns [ "https://app.example.com" ]
            |> Ws.withOnMessage echo
        )


main =
    Server.listen 8033 [ Server.get "/ws" handleWs ]
```

The upgrade is refused before any socket exists when the request is not a
WebSocket upgrade (`400`), when its `Origin` matches no pattern (`403`), or
when the server already holds `IPE_WS_MAX_CONNECTIONS` clients (`503`). Without
`withOriginPatterns`, only a development run whose listeners are all loopback
accepts upgrades, and only from the same origin; everywhere else each upgrade
gets `403`. A pattern matches the whole `Origin`, where `*` stands for part of
a host, as in `https://*.example.com`; to allow any port, end it with `:*`.
A pattern may end in `*` only that way or as `"*"` alone, which admits every
origin. Any other pattern ending in `*` leaves the end of the origin open, so it
admits nothing and the server reports it.

A served socket does not outlive its credential. It closes with code `1008` once
a token verified for it reaches its deadline (its absolute cap, or its `exp`
when it has no cap), whether the route, the upgrade handler, or `onMessage`
verified it. Closing it sooner, on logout or revocation, needs revocation turned
on.

The server also disconnects a client that does not answer a ping, or does not
accept a frame, within two heartbeat intervals.

An incoming message over the socket's `withMaxMessageBytes` (1 MiB by default)
is refused.
`onMessage` receives text: a binary frame holding UTF-8 reaches it as a
`String`, and any other binary frame closes the socket with code `1007`.

## The why

The `WsUrl` seal is [parse, don't validate][principles]: a value of that type is
proof the scheme was checked, and `connect`'s signature makes an unchecked
target unrepresentable. Typed durations are [make invalid states
unrepresentable][principles] at the unit boundary. Building from `defaultCfg`
with `with*` helpers is [correctness][principles] over time — the record can grow
without breaking existing call sites.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## Configuration

These env vars tune WebSocket behaviour at runtime. Use `ipe doc <VAR>` for the
full entry on any of them.

| Variable | Default | Effect |
|----------|---------|--------|
| `IPE_WS_MAX_MESSAGE_BYTES` | 1048576 (1 MiB) | Largest message a client connection accepts or sends. A served socket uses `withMaxMessageBytes`. |
| `IPE_WS_HEARTBEAT` | 30 | Server: seconds between pings to each client. A client that does not answer one within two intervals is disconnected. |
| `IPE_WS_MAX_CONNECTIONS` | 1024 | Server: clients held at once; a further upgrade gets `503`. |
| `IPE_WS_SEND_BUFFER` | 256 | Server: outbound frames queued per client. |

Outbound connections to private and loopback addresses follow
`IPE_HTTP_DENY_PRIVATE`, as [HTTP](http.md) calls do.

See the [**WebSocket** subsystem](https://github.com/ipe-lang/compiler/blob/main/docs/reference/env.md#websocket) in the
environment variable reference.

## References

- **Per-symbol reference:** `ipe doc Ipe.WebSocket` — every function with its
  signature: `url` / `toUrl`, the `defaultCfg` / `with*` config builders,
  `connect` / `connectWith` / `send` / `close`, and the `onOpen` / `onMessage` /
  `onClose` / `onError` subscriptions. `ipe doc Ipe.Http.Server.WebSocket` covers
  the server side.
- **Sibling guides:** [URLs](url.md) — the validated `Url` `WebSocket.url` seals.
  [HTTP](http.md) — request/response, for when you do not need a long-lived
  bidirectional channel. [Durations](duration.md) — the unit-explicit spans the
  config takes. [Tasks](task.md) — how `connect` / `send` are sequenced.
- **Concepts:** [The parse-don't-validate idiom](../idioms/parse-dont-validate.md).
