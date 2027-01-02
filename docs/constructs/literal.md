---
kind: syntax
title: "literal: number literals"
summary: "Write an Int in decimal or hexadecimal and a Float in decimal; a minus in front negates either."
aliases: ["number", "int-literal", "hex", "hexadecimal", "float-literal"]
see_also: ["case"]
---

# number literals

A number literal is an `Int` or a `Float` written in source. An `Int` is
spelled in decimal (`1635`) or hexadecimal (`0x0663`); both spell the same
value, and the program never sees which spelling you chose. A `Float` is always
decimal and always has a fraction (`1.5`).

## Syntax

```ipe ipe:skip a syntax shape with placeholder names, not valid Ipê
<digits>               -- a decimal Int: 1635
0x<hex digits>         -- a hexadecimal Int: 0x0663
<digits>.<digits>      -- a Float: 1.5
-<literal>             -- a negative literal: -1, -0x10, -1.5
```

## Example

```ipe
import Ipe.String

codePoint : Int
codePoint =
    0x0663


describe : Int -> String
describe n =
    case n of
        0x0A ->
            "newline"

        -0x01 ->
            "minus one"

        _ ->
            String.fromInt n


half : Float
half =
    0.5
```

## Notes

- **Hex is a lone `0`, a lowercase `x`, then one to sixteen hex digits.** A
  digit is `0-9`, `a-f` or `A-F`, in either case. `0X`, a `0x` with no digit,
  a seventeenth digit (leading zeros count) or a `_` among the digits is
  IPE-P0078.
- **Hex is always an `Int`.** `0x1.5` is IPE-P0078; write a `Float` in
  decimal. `e` is a hex digit, so `0x1e5` is `485`, never an exponent.
- **There is no octal or binary literal.** `0o17` and `0b101` are a number
  joined to a name, IPE-P0012.
- **An `Int` literal holds a 64-bit value.** The range is
  `-9223372036854775808` to `9223372036854775807`, or `-0x8000000000000000`
  to `0x7FFFFFFFFFFFFFFF` in hex. A literal past either end is IPE-P0013,
  never a wrapped value: `0xFFFFFFFFFFFFFFFF` is refused, not `-1`.
- **A minus in front negates the literal.** As a function argument it needs
  parentheses: `f (-1)`, `f (-0x10)`. In a `case` pattern a negative literal
  stands alone: `-0x01 ->`.
- **`ipe check format --fix` keeps the radix you wrote.** It writes hex digits uppercase,
  zero-padded to 2, 4, 8 or 16 digits: `0xff` becomes `0xFF`, `0x663` becomes
  `0x0663`.

## See also

- `case` — matching an `Int` against literal patterns.
- `ipe doc arithmetic` — what `Int` and `Float` arithmetic guarantee.
- `ipe explain IPE-P0078`, `ipe explain IPE-P0013`, `ipe explain IPE-P0012`.
