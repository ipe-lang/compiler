# case

Pattern-match a value against one or more branches. Each branch specifies a
pattern and an expression that produces the result when the pattern matches.
Every variant of the matched type must be covered; the compiler rejects a
non-exhaustive `case` at compile time.

## Syntax

```ipe ipe:skip a syntax shape with placeholder names, not valid Ipê
case <expr> of
    <pattern> -> <result>
    <pattern> -> <result>
```

## Example

```ipe
import Ipe.String

describe : Maybe Int -> String
describe m =
    case m of
        Just n  -> "got " ++ String.fromInt n
        Nothing -> "absent"
```

## Patterns

A pattern can be a literal, a name, `_`, a constructor, a tuple or a list, and
patterns nest.

Lists match as empty (`[]`) or as a first element and the rest (`x :: rest`):

```ipe
total : List Int -> Int
total numbers =
    case numbers of
        [] ->
            0

        first :: rest ->
            first + total rest
```

Tuples match each position:

```ipe
import Ipe.String as String

describe : ( Int, Bool ) -> String
describe pair =
    case pair of
        ( 0, _ ) ->
            "zero"

        ( n, True ) ->
            String.fromInt n

        _ ->
            "other"
```

Constructor patterns nest:

```ipe
type Shape
    = Circle Float
    | Rect Float Float

width : Maybe Shape -> Float
width shape =
    case shape of
        Just (Circle r) ->
            r * 2

        Just (Rect w _) ->
            w

        Nothing ->
            0
```

## No guards

A branch takes no condition after its pattern. Bind the value, then test it with
`if` after `->`:

```ipe
sign : Int -> String
sign n =
    case n of
        0 ->
            "zero"

        other ->
            if other > 0 then
                "positive"

            else
                "negative"
```

## Notes

- All branches must produce the same type.
- Patterns are matched top-to-bottom; the first match wins.
- `_` matches any value without binding it.
- Constructor patterns may bind inner values: `Just n`, `Err msg`.
- Alternatives that share a body are one branch: `ipe doc or-pattern`.

## See also

- `Ipe.Maybe`, `Ipe.Result` — the ADTs most often matched with `case`.
