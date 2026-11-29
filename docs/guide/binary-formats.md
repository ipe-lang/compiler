# Binary formats

A package that reads or writes a binary format — a length-prefixed frame, a
tagged container, a signed document — walks untrusted bytes and must produce
the same output every time. The stdlib gives you the pieces (`Bytes`,
`Crypto`, `Dict`, `Time`); this page states the rules for assembling them into
a walker that is bounded, deterministic, and does not hand itself a security
decision it has no business making.

## The mental model

Six knots.

- **Grow output by appending, not by re-measuring it.** `Bytes.append acc
  chunk` grows the accumulator; the offset where the next chunk starts is a
  plain `Int` you already carry into the step, never `Bytes.length acc`
  recomputed inside the loop. Reading the accumulator's length to find "where
  am I" turns a linear build into one with a hidden cost per step.
- **Walk input by offset, not by re-slicing the rest.** Decode at a position
  with `Bytes.get offset buffer` / `Bytes.slice start end buffer`, and thread
  the next offset out of the step. Slicing "everything from here to the end"
  on every step and recursing on *that* shrinking copy looks identical on
  small input and is quadratic on large input — nothing in the type system
  stops you from writing it, so the discipline has to be yours.
- **A read still copies the buffer today.** Until a borrow-mode kernel pass
  lands, every `Bytes.get` or `Bytes.slice` call clones the whole buffer it
  reads from, even though it only looks at a few bytes of it — so a walker
  that calls `get` once per offset, over an `n`-byte buffer, is `n` calls each
  paying an `n`-sized copy: quadratic, not linear. The fix is not fewer
  `Bytes.get` calls; a correct offset-threaded walker like this page's example
  already makes exactly one `get`/`slice` per logical unit it decodes, which
  is the shape you want once the clone is gone. Until then, the cost is real
  on a large buffer and worth naming in a package's own documentation rather
  than leaving a reader to discover it under load.
- **Carry your own depth fuel.** The runtime already refuses a recursion deep
  enough to threaten the native stack, so a fuel-less walker cannot crash the
  process. That is not the same as *your format* handling runaway nesting: a
  package should decrement a typed budget on every recursive step and return
  a typed `Result` when it runs out, so a hostile or malformed input gets a
  value your caller can branch on instead of a process that stops partway
  through for a reason it cannot name.
- **A deterministic format takes time as an argument and trusts `Dict`'s
  order.** A clock read (`Time.now`) is nondeterministic by its type (`Task
  Error Timestamp`); a function that packs a timestamp into a format should
  take a `Timestamp` as a plain argument instead, so the same call always
  produces the same bytes. Use integer coordinates for anything positional —
  a float accumulates rounding that a byte-for-byte format cannot afford.
  `Dict.toList` (and `keys`/`values`) always visits entries in ascending
  key order, so packing a `Dict`'s entries through it gives the same byte
  order regardless of the order they were inserted in; nothing about this
  relies on a hash map's iteration order, because `toList` sorts before you
  ever see it.
- **Never decide trust yourself.** Hash with `Crypto.sha256` and check a tag
  with `Crypto.verifyHmacSha256` (or the other `verify*` function for the
  algorithm in play) — both live in the runtime, so the comparison itself is
  constant-time and the package never rolls its own. There is no runtime call
  today that walks a certificate chain to a trust anchor, so a format that
  needs that (a signed document, a revocation list) cannot make that decision
  in Ipê yet; a package built on this stdlib hashes and verifies tags over
  bytes it already holds, and stops there.

## A worked example: a tiny directory format

The example under
[`examples/shapes/script/binary-directory`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/script/binary-directory/src/Main.ipe)
packs and unpacks a small recursive container: a `File` is a leaf buffer, a
`Directory` holds named children, which may themselves be directories.

```ipe ipe:excerpt examples/shapes/script/binary-directory/src/Main.ipe
type Entry
    = File Bytes
    | Directory (Dict String Entry)


type DecodeError
    = DepthExceeded
    | Malformed String
```

Packing a directory reads its children out through `Dict.toList` — always
ascending by name — and grows the output with `appendChild`, which only ever
calls `Bytes.append`:

```ipe ipe:excerpt examples/shapes/script/binary-directory/src/Main.ipe
-- Pack one entry to bytes. A `Directory`'s children are read out with
-- `Dict.toList`, which always visits them in the same (ascending-key) order,
-- so the same `Entry` value packs to the same bytes on every run, regardless
-- of the order its children were inserted in.
packEntry : Entry -> Bytes
packEntry entry =
    case entry of
        File body ->
            Bytes.concat [ byteOf tagFile, byteOf (Bytes.length body), body ]

        Directory children ->
            let
                ordered =
                    Dict.toList children

                packed =
                    List.foldl appendChild Bytes.empty ordered
            in
            Bytes.concat [ byteOf tagDirectory, byteOf (List.length ordered), packed ]


-- Grow the output with `Bytes.append acc chunk`, one child at a time. Nothing
-- here ever asks `Bytes.length acc` to find where the next child starts —
-- the caller never needs that offset, so it is never computed.
appendChild : ( String, Entry ) -> Bytes -> Bytes
appendChild ( name, entry ) acc =
    let
        nameBytes =
            Bytes.fromString name

        chunk =
            Bytes.concat [ byteOf (Bytes.length nameBytes), nameBytes, packEntry entry ]
    in
    Bytes.append acc chunk
```

Unpacking walks the buffer by offset — every read is `Bytes.get`/`Bytes.slice`
at a position threaded through the call, never a slice of "the rest" — and
carries a `fuel` budget down through nested directories, failing closed with
a typed `Result` instead of trusting the runtime's stack guard alone:

```ipe ipe:excerpt examples/shapes/script/binary-directory/src/Main.ipe
-- Decode one entry starting at `offset`, returning the entry and the offset
-- just past it. Every read is `Bytes.get`/`Bytes.slice` at an offset threaded
-- through the calls — never a `Bytes.slice offset (Bytes.length buffer)
-- buffer` that re-slices "the rest" on each step. `fuel` is a depth budget
-- the caller carries down through `Directory` nesting: the runtime already
-- refuses a recursion deep enough to threaten the stack, but a package
-- reports that as a typed `Result`, not a crashed task.
unpackEntry : Int -> Int -> Bytes -> Result DecodeError ( Entry, Int )
unpackEntry fuel offset buffer =
    if fuel < 0 then
        Err DepthExceeded

    else
        case Bytes.get offset buffer of
            Nothing ->
                Err (Malformed "missing tag byte")

            Just tag ->
                if tag == tagFile then
                    unpackFile offset buffer

                else if tag == tagDirectory then
                    unpackDirectory fuel offset buffer

                else
                    Err (Malformed "unknown tag")
```

The directory never decides whether its own bytes are authentic — it hashes
with `Crypto.sha256` and checks a tag with `Crypto.verifyHmacSha256`, both
provided by the runtime:

```ipe ipe:excerpt examples/shapes/script/binary-directory/src/Main.ipe
-- The package never decides trust on its own: it hashes with `Crypto.sha256`
-- and checks an HMAC tag with `Crypto.verifyHmacSha256`. There is no runtime
-- call yet that checks a certificate chain against a trust anchor, so a
-- format that needs that (a signed document, a CRL) cannot validate one in
-- Ipê today — only hash and verify a tag over bytes it already has.
signAndVerify : Key -> Bytes -> String
signAndVerify key payload =
```

And the manifest line that reports a packed entry's size takes its timestamp
as a plain argument rather than reading a clock:

```ipe ipe:excerpt examples/shapes/script/binary-directory/src/Main.ipe
-- A manifest line takes its timestamp as a plain argument, never reading a
-- clock itself: the same entry and the same instant always print the same
-- line, which is what makes the packed directory's byte-for-byte output
-- reproducible.
manifestLine : Timestamp -> String -> Int -> String
manifestLine at name size =
    name ++ " (" ++ String.fromInt size ++ " bytes) @ " ++ String.fromInt (Time.toMillis at)
```

Packing the two-entry, one-nested-level sample directory this example builds
always produces the same 36-byte buffer, so hashing it, checking the HMAC
tag, and decoding it back are all reproducible:

```text
sample (36 bytes) @ 0
sha256: 3822e50d485cf620914053bc513f8c56c83439718cf0e8f1ccd461f7894bafaf
authentic: true
decoded directory with 2 entries
decode failed: depth exceeded
```

The last line is the fuel budget at work: decoding the same bytes with only
one level of fuel runs out while still inside the nested directory and
reports `DepthExceeded` as a value, not a crash.

## The why

Threading an explicit offset and growing with `append` is [efficiency][principles]
in the order the principles demand it — never ahead of correctness or
soundness, but never given up either when it is this cheap: the quadratic
shape (re-measuring a growing buffer, re-slicing a shrinking one) costs
nothing to avoid and a great deal to hit on real input.

Carrying a typed depth fuel even though the runtime's own stack guard already
stands behind it is [defend in depth][principles]: a security- or
soundness-critical invariant — here, that a recursive walk terminates — is
enforced at more than one independent boundary, so a gap in one is not the
only thing standing between a hostile input and a crash.

Taking time as an argument, using integer coordinates, and relying on
`Dict.toList`'s sorted order are all the same [correctness][principles] idea:
the same well-typed program with the same input must yield the same output
every run, and nondeterminism (a clock read, a float's rounding, an
unspecified map order) is the usual way that promise quietly breaks.

Never validating a certificate chain inside Ipê is [security][principles] by
omission rather than by a half-built check: a trust decision made with an
incomplete implementation is worse than a format that plainly says the
decision is not available yet, because the former looks like safety.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## References

- **Per-symbol reference:** `ipe doc Ipe.Bytes`, `ipe doc Ipe.Dict`, `ipe doc
  Ipe.Crypto`, `ipe doc Ipe.Time`.
- **Sibling guides:** [Bytes](bytes.md) — the buffer type itself, the
  `fromString`/`toString` asymmetry, and the same append/offset rule for a
  flat (non-recursive) walk. [Cryptography](crypto.md) — the typed `Key`,
  constant-time verification, and why a MAC is never compared with `==`.
  [Dict](dict.md) — the sorted-order guarantee this page relies on.
  [Time](time.md) and [Timestamp](timestamp.md) — why a clock read is a
  `Task` and a `Timestamp` is a plain value once you have one.
- **Concepts:** [Pure functions and immutability](pure-functions.md) — why a
  deterministic format is the natural shape for a pure function, not an extra
  constraint on top of it.
