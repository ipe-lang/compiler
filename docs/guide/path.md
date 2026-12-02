# Filesystem paths

`Ipe.Path` is the opaque, lexically sealed filesystem path. Every `Ipe.File`
entry point takes a `Path`, not a raw `String`, so a NUL byte or a relative
climb is refused once, at construction. A `Path` is not confined to any
directory: confinement is a separate operation that takes the root as an
argument.

## The mental model

Three knots.

- **`fromString` seals; it does not confine.** `Path.fromString` is the only
  constructor. It cleans the text and returns `Err` for a NUL byte or for a
  relative path whose cleaned form starts with `..` (one that would climb above
  the directory it is resolved against). It accepts an absolute path:
  `/etc/passwd` is a valid `Path`. So a `Path` proves the text is clean, never
  that it stays inside some directory. The accessors (`base`, `dir`, `ext`,
  `isAbsolute`) are total, because the value is already clean.
- **A root is an argument.** `Path.under root child` joins a relative `child`
  beneath `root` and returns `Err` when the child is empty, absolute, carries a
  `..` element, or the join would not lie below the root (`/repo2/x` is not
  under `/repo`: containment is per component, not a string prefix).
  `File.readBytesBeneath root rel cap` reads beneath `root` and refuses a
  symbolic link at any component. Text from an untrusted source reaches a file
  through one of these two, never through `fromString` alone. Compose with
  `under`, never with `++`.
- **The jail is the only process-wide root, and only for native-bearing
  release runs.** The `filesystem` capability says whether a program may touch
  the disk at all; it carries no path scope. `under` and `absolute` are
  lexical: a symbolic link below the root can still point outside it when the
  path is opened.

## A worked example: joining untrusted names

The example under
[`examples/shapes/script/path-safe-join`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/script/path-safe-join/src/Main.ipe)
joins candidate names beneath an `uploads` directory. Each name is sealed with
`fromString`, then confined with `under`:

```ipe ipe:excerpt examples/shapes/script/path-safe-join/src/Main.ipe
join : Path -> String -> String
join uploads raw =
    case Path.fromString raw of
        Err _ ->
            raw ++ "  ->  REFUSED (starts above its directory, or holds a NUL byte)"

        Ok child ->
            case Path.under uploads child of
                Ok joined ->
                    raw ++ "  ->  " ++ Path.toString joined

                Err _ ->
                    raw ++ "  ->  REFUSED (" ++ reason child ++ ")"
```

The seal refuses `../../etc/passwd` but accepts `/var/log/app.log`; only
`under` refuses the absolute name. Running it (`ipe dev run`) prints:

```text
report.csv  ->  uploads/report.csv
../../etc/passwd  ->  REFUSED (starts above its directory, or holds a NUL byte)
/var/log/app.log  ->  REFUSED (absolute child)
fixtures/cpf.json beside the working directory  abs=yes
```

## Reading a file outside the package

Trusted code sometimes needs a file above the directory it runs in, such as a
fixture shared by sibling packages. `Path.fromString "../fixtures/cpf.json"` is
refused, because a relative path may not start above its directory. Name the
directory instead: resolve the working directory with `Path.absolute`, take its
parent with `Path.dir`, and join the relative name beneath that parent with
`Path.under`:

```ipe ipe:excerpt examples/shapes/script/path-safe-join/src/Main.ipe
besideWorkingDir : String -> Task Error Path
besideWorkingDir name =
    do
        here <- Task.fromResult (Path.fromString ".")
        cwd <- Path.absolute here
        parent <- Task.fromResult (Path.fromString (Path.dir cwd))
        rel <- Task.fromResult (Path.fromString name)
        Task.fromResult (Path.under parent rel)
```

Every step is typed, and the name still passes through `under`, so it cannot be
absolute or climb further. `Path.absolute` reads the working directory, so it
needs the `filesystem` capability.

## The why

The opaque `Path` is [parse, don't validate][principles] applied to the
filesystem: the NUL and relative-climb checks happen once, in `fromString`, and
`Ipe.File` never re-checks them. Confinement is a different fact with a
different input, the root, so it lives in the operations that take one. A type
that claimed to confine without knowing its root would be a promise nothing
enforces.

Refusing at construction rather than at open time is
[deny-by-default][principles]: the failure surfaces where the string *enters*,
close to the code that received it, not deep in a syscall. Keeping the `..`
refusal is fail-closed too: every root-taking operation checks its child again,
independently of the seal.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## References

- **Per-symbol reference:** `ipe doc Ipe.Path` — `fromString`, `toString`, `base`,
  `dir`, `ext`, `isAbsolute`, `under`, `absolute`, and the opaque `Path` type.
  `ipe doc Ipe.File` covers `readBytesBeneath`, the confining read.
- **Sibling guides:** [Files](file.md) — the effectful read/write side that takes a
  `Path`. [Subprocesses](process.md) — `runWith` takes a `Path` for the child's
  working directory. [Results](result.md) — what `fromString` returns.
- **Concepts:** [The parse-don't-validate idiom](../idioms/parse-dont-validate.md)
  — the discipline the opaque `Path` embodies. `ipe doc IPE-P0063` — the
  compile-time check on a widget-hook path literal.
