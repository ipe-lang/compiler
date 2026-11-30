# Files

`Ipe.File` reads and writes the filesystem. Two ideas shape the whole module: a
path is a **typed, sealed value** (not a raw string), and every operation is an
**effect** — a `Task Error _` the runtime performs, never a plain function that
reaches out and touches the disk on its own.

## The mental model

Four knots.

- **A path is sealed once, at `Path.fromString`.** `Ipe.Path.Path` is opaque; the
  only way to build one is `Path.fromString`, which normalises the path and
  **refuses** a NUL byte or a relative path that starts with `..`, returning
  `Result Error Path`. Every `File` entry point takes a `Path`, not a `String`, so
  the check happens at construction, once.
- **A sealed path is not a confined one.** `fromString` accepts an absolute path
  such as `/etc/passwd`. A root is always an explicit argument:
  `File.readBytesBeneath root rel cap` reads beneath `root` and refuses an
  absolute child, a `..` element, and a symbolic link at any component
  (and every call on a platform without a handle-relative open);
  `Path.under root child` joins beneath `root` lexically. A path from an
  untrusted source reaches the disk through one of these two, never through
  `fromString` alone. The run jail is the only process-wide root, and only for a
  native-bearing release run; the `filesystem` capability carries no path scope.
- **File operations are `Task`s, so you sequence them.** `readFile`, `writeFile`,
  `exists`, `readDir` each return `Task Error _`. Nothing happens when you name
  one; it happens when the runtime runs the task. Chain several with a `do` block:
  bare lines run for their effect, `<-` binds a task's success value. This is the
  same shape every effectful program uses.
- **Bridge a `Result` into the chain with `Task.fromResult`.**
  `Path.fromString` returns a `Result`, but the `do` block threads `Task`s. Lift
  the one into the other: `Task.fromResult (Path.fromString raw)` fails the whole
  task on a refused path, so a later step only ever sees a sealed `Path`.

## A worked example: a temp-dir scratchpad

The example under
[`examples/shapes/script/file-scratchpad`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/script/file-scratchpad/src/Main.ipe)
creates a fresh temp directory, writes two notes, reads one back, and lists the
directory — a whole session as one `do` block:

```ipe ipe:excerpt examples/shapes/script/file-scratchpad/src/Main.ipe
main =
    do
        -- `File.tempDir` returns the new directory's absolute path as a String.
        dir <- File.tempDir "scratchpad"
        Io.println ("scratch dir: " ++ dir)
        -- Build sealed paths under it. `toPath` lifts the `Result` from
        -- `Path.fromString` into the task chain with `Task.fromResult`, so a
        -- refused path fails the whole task.
        notePath <- toPath (dir ++ "/note.txt")
        todoPath <- toPath (dir ++ "/todo.txt")
        -- Write two files. `writeFile` overwrites; both return `Task Error ()`.
        File.writeFile notePath "remember to water the plants\n"
        File.writeFile todoPath "- ship the docs\n- rest\n"
        -- Read one back and print it.
        contents <- File.readFile notePath
        Io.println ("note.txt says: " ++ String.trim contents)
        -- Confirm existence through the typed path, and list the directory.
        present <- File.exists todoPath
        Io.println ("todo.txt exists: " ++ boolText present)
        dirPath <- toPath dir
        entries <- File.readDir dirPath
        Io.println ("entries: " ++ String.join ", " (List.sort entries))
```

The `toPath` helper is the parse-don't-validate boundary. Every raw path string
passes through it, becoming a `Path` or failing the task, so `writeFile`,
`readFile`, and the rest only see a sealed `Path`. The directory comes from
`File.tempDir`, not from an untrusted source, so no root is needed here:

```ipe ipe:excerpt examples/shapes/script/file-scratchpad/src/Main.ipe
toPath : String -> Task Error Path
toPath raw =
    Task.fromResult (Path.fromString raw)
```

Running it (`ipe dev run`) prints the session (the temp path varies per run):

```text
scratch dir: /tmp/scratchpad<unique>
note.txt says: remember to water the plants
todo.txt exists: yes
entries: note.txt, todo.txt
```

## Raw bytes

`File.readFile` decodes the file as UTF-8 text. For binary — an image, a
digest input, a length-prefixed frame — read and write `Bytes` instead:
`File.writeBytes` replaces a file with exactly the given bytes and
`File.appendBytes` adds them at its end, through the same writer as
`writeFile` and `append`. `File.readBytes path cap` reads the whole file as
`Bytes`, and `File.readBytesBeneath root rel cap` does so for a relative path
that must resolve under `root`. Both take a `ByteSize` ceiling: a file larger
than it fails the task rather than being truncated, so a read never hands you
a silent prefix. The terminal file browser under
[`examples/shapes/terminal/file-browser`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/terminal/file-browser/src/Main.ipe)
opens a file this way:

```ipe ipe:excerpt examples/shapes/terminal/file-browser/src/Main.ipe
readBytes : String -> Task Error Bytes
readBytes raw =
    Task.andThen (\path -> File.readBytes path readCeiling) (Task.fromResult (Path.fromString raw))
```

A named pipe or other non-regular file is refused rather than read, since its
size cannot be known in advance.

## The why

The typed `Path` is [parse, don't validate][principles] at the filesystem
boundary: there is no `File` function that accepts a `String` path, so the NUL
and relative-climb checks happen once, at construction, and no call site has to
remember them. Confinement needs one more fact, the root, so it lives in the
operations that take one: `readBytesBeneath` and `Path.under` each check their
child again, independently of the seal, which is [defend in depth][principles].
A type that claimed to confine without knowing its root would be a promise
nothing enforces.

Modelling I/O as `Task` is what keeps the rest of the language
[pure](pure-functions.md). A function that returned the file's contents directly
would depend on the disk — its result would change run to run, breaking the
[correctness][principles] guarantee that the same program with the same input
yields the same output. A `Task` *describes* the read; the runtime is the single
place that performs it, so purity holds everywhere else.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## Writing the working tree under the jail

A program granted the filesystem capability runs with its working tree
writable, except the version-control metadata in it: `.git`, `.hg`, `.jj`, and
`_darcs` stay read-only, as does the git directory a `.git` file points to when
it lies in a writable path. That holds at any depth: a submodule's or a nested
checkout's metadata is found and kept read-only as well. Your version-control
tools run code that metadata names (hooks, filters, configured commands), so a
jailed program that could write it could run code outside the jail the next
time you commit. The program still reads the repository, so `git status` and
friends work inside it.

Finding nested metadata means reading every directory of the tree once at each
start of the jail. A tree too large to read in full (too many entries, nested
too deep, or holding too many repositories), a directory in it that cannot be
read, or a directory on another filesystem refuses the jail, since metadata
past it could go unprotected. The refusal names the place and the limit: run
`ipe clean` to drop build output, run from a directory that holds fewer files,
or run without the filesystem grant.

On Linux, each directory between the top of the tree and a nested
repository's metadata is held in place for the run, so the program cannot
rename it away and recreate the metadata writable. Inside the jail, renaming
such a directory fails with `EBUSY`, and moving a file across one fails with
`EXDEV`; tools that move files fall back to copying them.

Keeping the metadata read-only is not enough when its configuration points
back into a writable path: a `core.hooksPath` of `.husky`, a hook that is a
symlink to a script in the tree, or a configured command or included file kept
in the tree. Each build of the jail reads that configuration, and the jail
refuses to start while any setting names, or may name, code the program could
write. The refusal names the file and the setting. Point the setting outside
the writable paths, or run without the filesystem grant. Only the repository's
own configuration is read; your global and system configuration lie outside
the jail's writable paths.

On Windows and FreeBSD the jail cannot yet keep that metadata read-only, so it
refuses to run a granted program from a tree that holds it: run without the
filesystem grant, or from a tree without version-control metadata, nested
repositories included. Metadata the program creates while it runs is not
covered; review a tree a program wrote before running your version-control
tools over it.

## Configuration

`IPE_FILE_READ_MAX` sets the per-call byte ceiling of every `File` read
(`readFileLimit`, `readBytes` and `readBytesBeneath` read at most the smaller of
it and their own cap),
`IPE_PROCESS_OUTPUT_MAX` the ceiling on a subprocess's buffered output, and
`IPE_PROCESS_TIMEOUT` the wall-clock ceiling after which a subprocess is killed.
Their defaults and exact rules live in the [**File** subsystem](https://github.com/ipe-lang/compiler/blob/main/docs/reference/env.md#file)
of the environment variable reference; `ipe doc <VAR>` prints the same entry.
For a per-call cap of your own, `File.readFileLimit` and `File.readBytes` take
a `ByteSize`: `ByteSize.zero` admits only an empty file.

## References

- **Per-symbol reference:** `ipe doc Ipe.File` and `ipe doc Ipe.Path` — every
  function with its signature. `ipe doc Ipe.File.walk` covers recursive directory
  traversal. [Filesystem paths](path.md) — sealing, `Path.under`, and naming a
  file outside the package.
- **Sibling guides:** [Tasks](https://github.com/ipe-lang/compiler/blob/main/docs/reference/stdlib/Task.md) — sequencing, concurrency,
  and error handling for the effects `File` returns. [Result](result.md), which
  `Path.fromString` returns and `Task.fromResult` bridges.
- **Concepts:** [Pure functions and immutability](pure-functions.md) — why disk
  access is a `Task`. [The parse-don't-validate idiom](../idioms/parse-dont-validate.md)
  — why a `Path` is a parsed value. [The `do` notation](../idioms/do-notation.md).
