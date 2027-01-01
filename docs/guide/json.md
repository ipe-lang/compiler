# JSON

A decoder reads JSON into a typed value, and an encoder writes a typed value as
JSON. `Ipe.Json.Decode` holds the decoders, `Ipe.Json.Encode` the encoders.

## The mental model

Three knots.

- **A decoder describes what you expect.** A `Decoder a` does nothing until
  `Decode.decodeString` runs it on some text. You build it from small decoders
  such as `Decode.string`, `Decode.int` and `Decode.field`.
- **Nothing is coerced.** A missing field, or a value of the wrong JSON type, is
  an error. The string `"36"` is not an `Int`.
- **Failure is a value.** `decodeString` returns a `Result Error a`. You match on
  `Ok` and `Err` before you can use the value.

## A worked example: a library catalogue

Decode one value and handle both outcomes. `Error.toString` turns the error into
text you can log or show:

```ipe
import Ipe.Error as Error
import Ipe.Json.Decode as Decode
import Ipe.String as String


describePages : String -> String
describePages input =
    case Decode.decodeString (Decode.field "pages" Decode.int) input of
        Ok pages ->
            String.fromInt pages ++ " pages"

        Err problem ->
            "rejected: " ++ Error.toString problem
```

`describePages "{\"pages\":320}"` takes the `Ok` branch. Text that is not JSON,
an object without `pages`, and `{"pages":"320"}` all take the `Err` branch.

### A record

`Decode.map2` reads two fields and passes them to a function that builds the
record. `map3` and `map4` read three and four:

```ipe
import Ipe.Json.Decode as Decode


type alias Book =
    { title : String
    , pages : Int
    }


bookDecoder : Decode.Decoder Book
bookDecoder =
    Decode.map2 (\title pages -> { title = title, pages = pages })
        (Decode.field "title" Decode.string)
        (Decode.field "pages" Decode.int)
```

### Lists and optional fields

`Decode.list` decodes an array with one decoder for every element.
`Ipe.Json.Decode.Pipeline` builds a record of any width, one `|>` step per
field. `Pipeline.optional` takes a default, used when the field is absent or
`null`; a field of the wrong type is still an error:

```ipe
import Ipe.Json.Decode as Decode
import Ipe.Json.Decode.Pipeline as Pipeline


type alias Book =
    { title : String
    , tags : List String
    , subtitle : Maybe String
    }


makeBook : String -> List String -> Maybe String -> Book
makeBook title tags subtitle =
    { title = title, tags = tags, subtitle = subtitle }


bookDecoder : Decode.Decoder Book
bookDecoder =
    Decode.succeed makeBook
        |> Pipeline.required "title" Decode.string
        |> Pipeline.optional "tags" (Decode.list Decode.string) []
        |> Pipeline.optional "subtitle" (Decode.map Just Decode.string) Nothing


libraryDecoder : Decode.Decoder (List Book)
libraryDecoder =
    Decode.field "books" (Decode.list bookDecoder)
```

`Decode.nullable` is different: it accepts `null` as `Nothing`, but the field
around it must still be present.

An object whose keys are not known in advance decodes with `Decode.dict`, or
with `Decode.keyValuePairs` when the order of the document matters.

### Encoding

Build a `Value` from the bottom up, then write it with `Encode.encode`. The
first argument is the indentation; `0` writes compact JSON:

```ipe
import Ipe.Json.Encode as Encode


type alias Book =
    { title : String
    , tags : List String
    , subtitle : Maybe String
    }


encodeSubtitle : Maybe String -> Value
encodeSubtitle subtitle =
    case subtitle of
        Just text ->
            Encode.string text

        Nothing ->
            Encode.null


encodeBook : Book -> Value
encodeBook book =
    Encode.object
        [ ( "title", Encode.string book.title )
        , ( "tags", Encode.list Encode.string book.tags )
        , ( "subtitle", encodeSubtitle book.subtitle )
        ]


bookJson : Book -> String
bookJson book =
    Encode.encode 0 (encodeBook book)
```

To hash or sign JSON, write it with `Encode.canonical` instead. It gives the
RFC 8785 form (sorted keys, no spaces, one spelling per number) and returns
`Err` for an `Int` beyond 2^53, which that form cannot hold exactly.

## The why

Decoding at the edge turns untrusted text into a typed value once, so the rest
of the program never re-checks it: [parse, don't validate][principles].
Returning a `Result` instead of failing at run time is [soundness][principles];
the decoder also refuses a repeated key, text after the document, and nesting
beyond its depth limit.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## References

- **Per-symbol reference:** `ipe doc Ipe.Json.Decode`,
  `ipe doc Ipe.Json.Decode.Pipeline`, `ipe doc Ipe.Json.Encode`.
- **Sibling guides:** [Codec](codec.md) — one value that both encodes and
  decodes a type. [Result](result.md) and [Error](error.md) — handling the
  failure. [Configuration](config.md) — the same decoders over TOML and YAML.
- **Concepts:** [The parse-don't-validate idiom](../idioms/parse-dont-validate.md).
