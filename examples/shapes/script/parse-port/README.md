# parse-port

A `Program`-shape tool showing **parse, don't validate**: a `String -> Maybe Net.Port`
boundary parser turns untyped input into the opaque `Ipe.Net` port once —
`String.toInt` refuses non-numbers, `Net.fromInt` (the only `Port` constructor)
refuses anything outside `1..65535` — so no downstream code re-checks the range.
The worked example for the
[parse-don't-validate idiom](../../../../docs/idioms/parse-dont-validate.md).

```
ipe dev build
cargo run --manifest-path out/rust/Cargo.toml
```
