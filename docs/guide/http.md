# HTTP

`Ipe.Http` is the outbound HTTP client. Sending a request is a `Task` — an
effect the runtime performs — but the request itself is a typed value you build
purely before anything reaches the network. This guide covers building a
request (the typed target, the closed method set, query parsing), sending it,
and the limits the runtime holds it to.

## The mental model

Six knots.

- **The request target is a typed, scheme-narrowed value, not a raw string.**
  A request carries a `Url` that was parsed once and narrowed to `http`/`https`
  at this layer. `Http.defaultRequestFromString` is the marked boundary: it runs
  the one URL parse and rejects any other scheme, returning `Result Error
  HttpRequest`. A `file:` or `ftp:` target is a typed `Err` at construction — it
  can never become a request that reaches the network, even when the runtime's
  SSRF guard is off in development.
- **`HttpMethod` is a closed set.** The verbs are constructors (`Get`, `Post`,
  `Put`, …), used directly in client code. `Http.methodFromString` is the single
  parse boundary for an inbound verb string (say, a method read off a request
  line); an unrecognised verb is `Nothing`, never a silent default.
- **Building is pure; sending is a task.** `defaultRequest` and the `with*`
  builders (`withMethod`, `withHeader`, `withBody`, `withBodyBytes`,
  `withTimeout`) are ordinary pure functions that refine the typed request. Only
  `get` / `post` / `request` / `requestBytes` are effects. So you assemble and
  inspect a request with no I/O at all.
- **A request body is `Bytes`.** `withBody` sends a text as its UTF-8 bytes;
  `withBodyBytes` sends any bytes unchanged.
- **A text response is UTF-8 or a `Decode` error.** The body `get`, `post` or
  `request` returns, and every chunk a stream delivers, is the exact text the
  server sent. Bytes that are not UTF-8 refuse the call with `Decode`, on any
  status, and the error names the byte offset, never the bytes. A character
  split across two network reads arrives whole in one chunk. For a file, an
  image or any other binary body, send with `requestBytes`, which returns the
  body as `Bytes`.
- **A status code is data, not an error.** A `404` or `500` is an ordinary
  `Ok` response: read `response.status`. An `Err` means there is no response to
  read, because the call was refused, timed out, or broke a limit.
- **Every call is bounded.** A request built by `defaultRequest` times out after
  30 seconds and follows at most 10 redirects (`withTimeout` takes a
  `Duration` from 1 millisecond to 10 minutes; `withRedirects` takes
  `NoRedirects` or `FollowRedirects n`). A response body past
  `IPE_HTTP_MAX_BODY_BYTES` is a `LimitExceeded` error. Loopback, private, and
  link-local addresses are refused, except in a development run whose listeners
  are all loopback; `IPE_HTTP_DENY_PRIVATE=1` refuses them there too. A URL
  with `\` anywhere, or `@` in its path or fragment, is refused.

## A worked example: assembling requests

The example under
[`examples/shapes/script/http-request-builder`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/script/http-request-builder/src/Main.ipe)
builds requests from raw string targets, parses inbound verbs, and decodes a
query string — all without sending.

Building runs the parse boundary, then refines the typed request with the pure
`with*` builders:

```ipe ipe:excerpt examples/shapes/script/http-request-builder/src/Main.ipe
buildRequest : String -> Result Error Http.HttpRequest
buildRequest raw =
    Http.defaultRequestFromString raw
        |> Result.map (Http.withMethod Http.Post)
        |> Result.map (Http.withHeader "content-type" "application/json")
        |> Result.map (Http.withBody "{\"ok\":true}")
```

Because the boundary narrows the scheme, a `file:` or `ftp:` target never yields
a request:

```ipe ipe:excerpt examples/shapes/script/http-request-builder/src/Main.ipe
describe : String -> String
describe raw =
    case buildRequest raw of
        Ok req ->
            raw ++ "  ->  " ++ Http.methodToString req.method ++ " " ++ req.url

        Err _ ->
            raw ++ "  ->  REJECTED"
```

Inbound verbs pass through the single parse boundary, and `Http.parseQuery`
decodes a query string into a `Dict`, percent-decoding each key and value. A
malformed escape or invalid UTF-8 anywhere refuses the whole query as an `Err`:

```ipe ipe:excerpt examples/shapes/script/http-request-builder/src/Main.ipe
queryParam : String -> String -> String
queryParam key raw =
    case Http.parseQuery raw of
        Ok params ->
            Maybe.withDefault "?" (Dict.get key params)

        Err _ ->
            "(refused)"
```

Running it (`ipe dev run`) shows the two http(s) targets assembled into `POST`
requests, the two wrong-scheme targets rejected, the verbs parsed, and the
decoded query value `red shoes`.

### Sending

`Http.get` takes a `Url`, `Http.post` a `Url` and a body, and `Http.request` a
built `HttpRequest`; each is a `Task Error HttpResponse`, where the response is
a record of `status`, `body`, and `headers`. `Http.requestBytes` takes the same
`HttpRequest` and gives an `HttpBytesResponse`, the same record with a `Bytes`
body. The terminal app
[`examples/shapes/terminal/http-shell`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/terminal/http-shell/src/Main.ipe)
reads a URL per line and fetches it, projecting the response down to what it
shows:

```ipe ipe:excerpt examples/shapes/terminal/http-shell/src/Main.ipe
                Get raw ->
                    case Url.fromString raw of
                        Ok url ->
                            ( { model
                                | outcome = "fetching " ++ raw ++ " ..."
                                , requests = model.requests + 1
                              }
                            , Task.attempt Fetched (Task.map summarise (Http.get url))
                            )
```

```ipe ipe:excerpt examples/shapes/terminal/http-shell/src/Main.ipe
summarise : { status : Int, body : String, headers : Dict String String } -> Fetch
summarise response =
    { status = response.status, body = response.body }
```

## When the program is the server

A server built with `Ipe.Http.Server` answers a request body over
`IPE_WEB_MAX_BODY_BYTES` (32 MiB by default) with `413` before any handler
runs. A handler reads the body as the bytes received with `Server.bodyBytes`, or
as text with `Server.body`, which is an `Err` when the bytes are not UTF-8.

## The why

The typed `Url` target is [parse, don't validate][principles] at the SSRF
boundary: the raw string is parsed exactly once, and the scheme narrowing makes
a non-`http(s)` request unrepresentable — a fail-closed defence that does not
depend on the runtime guard being on. The closed `HttpMethod` ADT is
[make invalid states unrepresentable][principles]: there is no "unknown verb"
value to leak downstream, only a `Nothing` at the one parse point.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## Configuration

These environment variables tune HTTP at runtime. `ipe doc <VAR>` gives each
one's accepted values and default.

| Variable | Effect |
|----------|--------|
| `IPE_HTTP_MAX_BODY_BYTES` | Cap on the response body an outbound call reads (100 MiB by default). |
| `IPE_HTTP_DENY_PRIVATE` | Block SSRF-vector private and loopback targets. |
| `IPE_HTTP_BIND` | The server's bind address: an IP address only; anything else refuses startup. |
| `IPE_WEB_MAX_BODY_BYTES` | Cap on a request body the server reads. |

A server binds `127.0.0.1` in every build, release included, unless
`IPE_HTTP_BIND` names another address or the app sets
`Host.bind Host.allInterfaces`; either opt-in prints a startup warning. A
container or PaaS deploy, which must accept other hosts, sets
`IPE_HTTP_BIND=0.0.0.0`.

`ipe doc <VAR>` and the
[environment variable reference](https://github.com/ipe-lang/compiler/blob/main/docs/reference/env.md#http-client)
list each one.

## References

- **Per-symbol reference:** `ipe doc Ipe.Http` — every function with its
  signature: the effect senders `get` / `post` / `request`, the builders, and the
  `HttpMethod` / `RedirectPolicy` helpers.
- **Sibling guides:** [URLs](url.md) — the typed, validated `Url` a request
  targets; `Url.fromString` is the one constructor the request boundary builds
  on. [WebSocket](websocket.md) — the long-lived bidirectional peer connection,
  for when request/response is the wrong shape. [Tasks](task.md) — how the effect
  senders are sequenced and recovered. [Result](result.md), which the request
  builders return.
- **Concepts:** [The parse-don't-validate idiom](../idioms/parse-dont-validate.md).
