# Divergences from Elm

Ipê draws on Elm for its surface syntax, the Elm Architecture, and much of its
standard-library vocabulary. Where Ipê intentionally differs from an Elm API it
mirrors, the difference is recorded here with its reason, so a reader who knows
Elm is never surprised silently.

## `Ipe.Parser` (vs `elm/parser`)

`Ipe.Parser` is a pure parser-combinator library modelled on `elm/parser`. It
keeps Elm's names and semantics for `succeed`, `map`, `andThen`, `oneOf`,
`backtrackable`, `symbol`, `keyword`, `int`, `float`, `spaces`, `chompIf`,
`chompWhile`, `getChompedString`, `end`, `loop` (`Step = Loop | Done`),
`Problem`, and `DeadEnd`. It differs as follows.

- **`Parser a` is a transparent type alias**, `State -> PStep a`, not an opaque
  wrapper. Elm hides the step function inside an opaque
  `Parser context problem value`. The Rust backend cannot store a function value
  inside a union payload (IPE-L0107), so a `type Parser a = Parser (…)` wrapper
  does not lower, whereas a bare function-typed value does. The alias is the
  sound shape; users still compose only through the combinators.

- **Record building uses `map2` … `map5`, not the `|=` / `|.` pipeline.** Elm
  writes `succeed ctor |= partA |= partB`, threading a curried constructor
  through a parser accumulator. `map2` … `map5` apply the builder directly to
  already-parsed results, so no parser holds a function value. `keep` and
  `ignore` are two-parser sequencers for punctuation (run one, keep the other's
  value), not pipeline stages. The prefix combinators are the standing form;
  their infix aliases `|.` (`keep`) and `|=` (`ignore`) are available after
  `import Ipe.Parser` in any form.

- **No `Parser.Advanced` tier.** Elm's context stack and custom-`problem` type
  parameter are omitted; `Problem` is a fixed union.

The shipped example under `examples/shapes/script/parser-demo` composes the full
combinator surface — `map2`, `keep`, `ignore`, nested `andThen`, and `oneOf` —
and is exercised by the first-party examples sweep.

## `Int` arithmetic and `Float` to `Int` (vs `elm/core` `Basics`)

- **`Int` is 64-bit, and a result outside that range is a typed error.** Elm
  compiles `Int` to a JavaScript number, so a result past `2^53` silently loses
  precision. In Ipê, `+`, `-`, `*`, `//`, `negate`, `abs`,
  `List.sum`, and `List.product` either return the exact result or end in a
  typed `InvalidInput` error — never a wrapped or rounded number. This covers
  the least `Int` divided by `-1` and `negate`/`abs` of the least `Int`.
  Division by zero is not a range error: `x // 0` is `0`, as in Elm, just as
  `modBy 0 x` is `0`.

- **`floor`, `ceil`, `round`, and `trunc` refuse a `Float` with no `Int`
  value.** Elm returns a non-integer number for NaN or an infinity. In Ipê, NaN,
  an infinity, or a value outside the 64-bit `Int` range ends in a typed
  `InvalidInput` error, never a saturated `Int`.

- **`toFloat` can round.** Elm's `Int` is a JavaScript number, so `toFloat`
  there never loses precision. Ipê's `Int` is 64-bit, so `toFloat` is exact
  only up to `2^53`; past that it rounds to the nearest `Float`, ties to even.
  `toFloat` is still total — it never fails and never panics.

- **`Decode.int` and `Config.int` refuse a rounded float form.** A number
  written with a decimal point or an exponent (`1000.0`, `1e3`) decodes as an
  `Int` when it is whole and its magnitude is below `2^53`. From `2^53` on,
  neighbouring integers read as one float, so such a number is a decode error,
  where Elm returns the rounded value. A number written in digits alone keeps
  the full 64-bit range.

## Hexadecimal literals (vs the Elm compiler)

- **A hex literal is bounded to the 64-bit `Int`.** The Elm compiler accepts
  a hex literal of any length and the JavaScript number it compiles to loses
  precision past `2^53`. In Ipê a hex literal past `0x7FFFFFFFFFFFFFFF` is
  refused at compile time (IPE-P0013), never wrapped: `0xFFFFFFFFFFFFFFFF` is
  an error, not `-1`. `-0x8000000000000000` is the least `Int`.
- **A hex literal has at most sixteen digits**, leading zeros included
  (IPE-P0078), so its length is bounded before its value is read.

## `List.range` and `List.repeat` ceilings (vs `elm/core` `List`)

- **A list builder refuses more than 10000000 elements.** Elm builds whatever
  length it is asked for, until memory runs out. In Ipê, `List.range lo hi`
  with a span past 10000000, or `List.repeat n x` with `n` past 10000000,
  ends in a typed `LimitExceeded` error before anything is allocated — never a
  truncated list.

## `String.repeat` and padding ceilings (vs `elm/core` `String`)

- **A string builder refuses an output past its ceiling.** Elm builds whatever
  length it is asked for, until memory runs out. In Ipê, `String.repeat n s`
  whose result passes 67108864 bytes (64 MiB of UTF-8), or `String.padLeft`,
  `String.padRight`, or `String.pad` with a width past 16000000 characters,
  ends in a typed `LimitExceeded` error before anything is allocated — never a
  truncated or unpadded string.

## `Money.allocate` ceiling (no `elm/core` counterpart)

- **A split refuses more than 100000 parts.** `Money.allocate` ends in a typed
  `LimitExceeded` error before anything is allocated — never an empty list.
