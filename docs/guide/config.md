# Configuration

`Ipe.Config` turns an untyped config document — TOML, YAML, or JSON — into a
**typed value** with a `Decoder`. A decoder describes *how* to pull a value of a
given type out of a document; running it yields either the fully-typed value or a
single typed error.

## The mental model

Three knots.

- **A `Decoder a` is a description, not the value.** `Config.string`,
  `Config.int`, `Config.field "port" Config.int` — each is a *recipe* for
  extracting an `a`, built up before any document exists. You compose the recipe,
  then run it against a document with `decodeToml`/`decodeYaml`/`decodeJson`. The
  decoder is data; decoding is the step that produces a value or an `Err`.
- **Build a record with `map2`..`map8`; the first failure wins.** To decode a
  record, apply its constructor to one decoder per field with `Config.map4`
  (or `map2`..`map8`). Every field decoder runs against the same document; the
  first one that fails — missing key, wrong type — short-circuits the whole decode
  into one `Err`. You never get a half-filled record. A record wider than eight
  fields takes a pipeline instead (below).
- **`field` names a key, `at` drills a path.** `Config.field "port" int` decodes
  the `port` key at the current level; `Config.at [ "server", "host" ] string`
  drills into a nested table (the same as `field "server" (field "host"
  string)`). `list`, `nullable`, `maybe`, and `oneOf` handle arrays, optional
  values, and alternatives.

## A worked example: decoding an app config

The example under
[`examples/shapes/script/config-decode`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/script/config-decode/src/Main.ipe)
decodes a TOML document into a typed `AppConfig`, and shows a malformed document
being rejected.

The target record comes first: a plain type alias, one field per value the app
needs.

```ipe ipe:excerpt examples/shapes/script/config-decode/src/Main.ipe
type alias AppConfig =
    { host : String
    , port : Int
    , debug : Bool
    , tags : List String
    }
```

Its decoder sits beside it. `map4` applies the `AppConfig` constructor to the
four field decoders; `at` reaches into the nested `[server]` table:

```ipe ipe:excerpt examples/shapes/script/config-decode/src/Main.ipe
configDecoder : Decoder AppConfig
configDecoder =
    Config.map4 AppConfig
        (Config.at [ "server", "host" ] Config.string)
        (Config.at [ "server", "port" ] Config.int)
        (Config.field "debug" Config.bool)
        (Config.field "tags" (Config.list Config.string))
```

Running the decoder is a `decodeToml` that returns `Result Error AppConfig`. A
document whose `port` is a string where an int is expected fails the whole
decode: one typed error, not a silently coerced value.

```ipe ipe:excerpt examples/shapes/script/config-decode/src/Main.ipe
report : String -> String -> String
report label toml =
    case Config.decodeToml toml configDecoder of
        Ok cfg ->
            label
                ++ ": OK "
                ++ cfg.host
                ++ ":"
                ++ String.fromInt cfg.port
                ++ " debug="
                ++ boolText cfg.debug
                ++ " tags="
                ++ String.join "," cfg.tags

        Err _ ->
            label ++ ": rejected (typed decode error)"
```

To read the document from a file instead, `Config.loadFromFile` takes a
validated `Path` and a decoder, picks TOML, YAML, or JSON from the extension
(`.toml`, `.yaml`, `.yml`; anything else reads as JSON), and returns a
`Task Error a`:

```ipe
import Ipe.Config as Config
import Ipe.Error exposing (Error)
import Ipe.Path as Path
import Ipe.Task as Task exposing (Task)


portFrom : String -> Task Error Int
portFrom file =
    Task.andThen
        (\path -> Config.loadFromFile path (Config.field "port" Config.int))
        (Task.fromResult (Path.fromString file))
```

Running it (`ipe dev run`) over a valid and a broken document prints:

```text
valid : OK 0.0.0.0:8080 debug=on tags=web,api
broken: rejected (typed decode error)
```

### Records wider than `map8`

A `Config` decoder is a `Json.Decode` decoder, so the
`Ipe.Json.Decode.Pipeline` steps work on it. Start the chain with
`Config.succeed` and the record's constructor, then feed the constructor one
field per step: `required` for a field the document must hold, `optional` with
a default for one it may leave out. The golden
[`tests/golden/config_pipeline_wide`](https://github.com/ipe-lang/compiler/blob/main/tests/golden/config_pipeline_wide/src/Main.ipe)
decodes a ten-field `Server` this way:

```ipe
import Ipe.Config as Config exposing (Decoder)
import Ipe.Json.Decode.Pipeline as Pipeline


type alias Server =
    { host : String
    , port : Int
    , workers : Int
    , tls : Bool
    , logLevel : String
    , timeout : Int
    , retries : Int
    , region : String
    , zone : String
    , debug : Bool
    }


serverDecoder : Decoder Server
serverDecoder =
    Config.succeed Server
        |> Pipeline.required "host" Config.string
        |> Pipeline.required "port" Config.int
        |> Pipeline.optional "workers" Config.int 4
        |> Pipeline.required "tls" Config.bool
        |> Pipeline.optional "logLevel" Config.string "info"
        |> Pipeline.required "timeout" Config.int
        |> Pipeline.optional "retries" Config.int 3
        |> Pipeline.required "region" Config.string
        |> Pipeline.required "zone" Config.string
        |> Pipeline.optional "debug" Config.bool False
```

The one decoder reads TOML, YAML and JSON alike, fills each `optional` field
the document leaves out with its default, and names a missing `required` field
in the error:

```text
toml: db.internal:5432 workers=8 tls=on log=info timeout=30 retries=3 sa-east/b debug=off
yaml: cache.internal:6379 workers=4 tls=off log=warn timeout=5 retries=1 us-west/a debug=on
json: api.internal:8443 workers=4 tls=on log=info timeout=10 retries=3 eu-central/c debug=off
missing: Decode: missing required: zone
```

A constructor given to
`succeed` takes at most 32 fields; split a wider record into sub-records, decode
each with its own pipeline, and join them with `Config.map2`.

## The why

A `Decoder` is [parse, don't validate][principles] for configuration. The one
place a raw document meets a type is `decodeToml`; past it, every value is a typed
`AppConfig` field, so no downstream code re-reads the document or re-checks a
type. A config API that returned a generic "config map" you indexed by string
would push a `.get("port")`-then-parse-then-hope onto every reader; a `Decoder`
does that work once and hands back a real record.

It is also [make invalid states unrepresentable][principles]: `map4` yields either
a complete `AppConfig` or an `Err` — there is no representation for a config with a
valid host but an unparsed port. And because a decode failure is an `Err` value,
not a panic, malformed config cannot make the program fall over — the
[soundness][principles] guarantee, at the config boundary.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## The YAML subset

`decodeYaml` (and `loadFromFile` on a `.yaml`/`.yml` file) reads a strict,
predictable subset of YAML, so a config value means one thing everywhere:

- **One document.** A second `---` document is refused.
- **YAML 1.2 core booleans only.** `true` and `false`, in any letter case, are
  booleans; `yes`, `no`, `on`, `off`, `y`, and `n` stay strings.
- **Nulls.** `null` in any letter case, `~`, an empty value (`a:`), and an
  empty or whitespace-only source are null.
- **No duplicate keys and no merge keys.** A mapping that repeats a key, or uses
  `<<` to merge another mapping in, is refused rather than silently resolved.
- **Core tags only.** `!!str`, `!!int`, and the other core-schema tags work;
  `!include`, local tags such as `!secret`, and any other tag are refused. No file
  is ever read and no environment variable is ever expanded from inside a
  document.
- **Finite numbers only.** `.nan` and `.inf` are refused. Integers take the
  `0x`, `0o`, and `0b` prefixes. A plain leading-zero
  number such as `012` decodes as the number 12; quote it (`"012"`) to keep the
  string.
- **Bounded.** Nesting is at most 128 deep, and anchors and aliases are replayed
  under a fixed budget. A source past one of these ceilings, or past
  `IPE_YAML_MAX_BYTES`, is an `Err` of kind `LimitExceeded`.

A refused document is an `Err` that names the class of the problem and its line
and column, never the document's own text, so a secret in a malformed config
does not leak into an error message or a log.

TOML holds to the same finite-number rule: `inf` and `nan`, signed or not, are
refused as a `Decode` error naming `non-finite number` with its line and column,
never read as `null`. A JSON number outside the `Float` range is refused the
same way.

## Configuration

Two env vars cap the size of config files the runtime will parse.
Use `ipe doc <VAR>` for the full entry.

| Variable | Default | Effect |
|----------|---------|--------|
| `IPE_CONFIG_MAX_BYTES` | 16777216 (16 MiB) | Maximum size of a file read by `Config.loadFromFile`. |
| `IPE_YAML_MAX_BYTES` | 4194304 (4 MiB) | Separate ceiling for YAML sources (`Config.decodeYaml`, and a `.yaml`/`.yml` file read by `Config.loadFromFile`). |

See the [**Config** subsystem](https://github.com/ipe-lang/compiler/blob/main/docs/reference/env.md#config) in the
environment variable reference.

## References

- **Per-symbol reference:** `ipe doc Ipe.Config` — every combinator with a
  verified example. `ipe doc Ipe.Config.loadFromFile` reads and decodes a file in
  one step (dispatching on the extension), taking a validated `Path`.
- **Sibling guides:** [Result](result.md), which every decode returns.
  [Files](file.md) — `Config.loadFromFile` builds on the typed `Path` boundary.
  [Dictionaries](dict.md) — `Config.dict` decodes an object into one.
- **Concepts:** [The parse-don't-validate idiom](../idioms/parse-dont-validate.md).
  [Types and inference](types.md) — how the decoded record's type is tracked.
- **Diagnostics:** `ipe doc IPE-L0121` — a `succeed` constructor wider than a
  decoder pipeline takes, and the sub-record split that fixes it.
