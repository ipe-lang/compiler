# CLI output

`ipe` is **human-first by default and machine-readable on request**. Every
command reads well in a terminal; the commands that emit data can also print a
clean, scriptable form when you ask for one.

## Human by default

With no output flag, every command prints a human-friendly form: a two-space
left gutter on prose lines, and colour when — and only when — the output is a
terminal. Piped or redirected output, or any run with `NO_COLOR` set, is clean
plain text with no escape codes.

```text
$ ipe capabilities examples/shapes/script/release-preflight
  This program exercises 2 security capabilities:
    • network
    • clock
```

The gutter and colour rule are the same everywhere — every command, and the
installer, indent identically — because they come from one place in the code.

## Stage progress

A multi-step command reports each step as one settled line. While a step runs it
is a light-yellow spinner and label; on success the same line is rewritten in
place to a light-green `✓` and message, on failure to a light-red `✗` and
message. Illustrative — the three states of one line, not three commands:

```text
  ⠙ Resolving the latest release…      (while it runs)
  ✓ Found ipe-v0.1.36                  (on success — the same line)
  ✗ Binary for latest release not found — set IPE_VERSION=ipe-vX.Y.Z (on failure)
```

Off a terminal (piped, redirected, or `NO_COLOR`) each step is a single
flush-left plain line with no spinner, no in-place rewrite, and no ANSI, so
`curl … | sh` logs and scripts stay clean. The installer (`install.sh`)
and `ipe upgrade` render this shape; other commands adopt it incrementally.

## `--plain` and `--json`

The data-producing commands accept two mutually-exclusive machine forms (each
command's `--help` page lists the ones it takes):

- **`--plain`** — unstyled, **flush-left**, one record per line, so `grep`,
  `cut`, and `awk` slice it cleanly.
- **`--json`** — one JSON envelope, so `jq` reads it.

Passing both `--plain` and `--json` together is a usage error.

### The `--json` envelope

Every `--json` record, success or failure, is one line of the same shape:

```json
{"schema":"ipe.cli.<name>/<version>","status":"ok","command":"<command>","payload":{}}
```

- `schema` names the payload's shape and its version.
- `status` is `ok` when the command exits zero and `error` when it does not, so a
  failing gate (`lint`, `fmt --check`, `test`, `verify`, `package audit`) writes
  its own record with `status` `error`.
- `command` is the command that ran.
- `payload` holds the data.

A command that cannot produce its record writes an `ipe.cli.error/1` envelope to
stderr, with `payload.kind` and `payload.message`; a compile diagnostic also
carries `payload.diagnostic`. A `doc` miss adds `payload.results` and
`payload.truncated`.

| Command | `schema` | `payload` keys |
|---|---|---|
| `capabilities` | `ipe.cli.capabilities/1` | `capabilities`, `serves` |
| `version` | `ipe.cli.version/1` | `version` |
| `lint` | `ipe.cli.lint/2` | `findings`, `gate_tripped` |
| `fmt --check` | `ipe.cli.fmt/1` | `unformatted` |
| `clean` | `ipe.cli.clean/2` | `removed` |
| `diff` | `ipe.cli.diff/1` | `compatibility`, `required`, `floor`, `changes` |
| `test` | `ipe.cli.test/1` | `result`, `exitCode` on a failing case |
| `verify` | `ipe.cli.verify/1` | `result`, `stages` or the failing `stage` |
| `package audit` | `ipe.cli.package-audit/1` | `package`, `version`, `certified`, then the tier results or the failing `reason` |
| `health` | `ipe.cli.health/1` | `checks`, `critical_failure` |
| `upgrade` | `ipe.cli.upgrade/1` | `current`, `latest`, `upgradeAvailable`, `reachedFeed`, `action` |
| `upgrade --dry-run` | `ipe.cli.upgrade-dry-run/1` | `wouldRun` |
| `upgrade --agents` | `ipe.cli.upgrade-agents/1` | `outcome`, `file` |
| `dev build` | `ipe.cli.build/1` | `entry`, `out` |
| `dev build --emit-ir` | `ipe.cli.emit-ir/1` | `ir` |
| `doc list` | `ipe.cli.doc-list/1` | `modules` |
| `doc <Module>` | `ipe.cli.doc-module/1` | the module's types and values |
| `doc <key>` | `ipe.cli.doc-entry/1`, `ipe.cli.doc-member/1` | the entry or member |
| `doc` type search | `ipe.cli.doc-matches/1` | `matches` |
| `--help` | `ipe.cli.help/2` | the command grammar |
| `<command> --help` | `ipe.cli.help-command/1` | one command's grammar |

### `capabilities`

```text
$ ipe capabilities --plain <entry>
network
clock

$ ipe capabilities --json <entry>
{"schema":"ipe.cli.capabilities/1","status":"ok","command":"capabilities","payload":{"capabilities":["network","clock"],"serves":null}}
```

`--plain` starts with the bare capability names, one per line — a pure program
in a project with no frame origins prints nothing. `--json` is the shared `{schema, status,
command, payload}` machine envelope; the sorted name array (empty for a pure
program) rides under `payload.capabilities`, so `jq '.payload.capabilities'`
reads it.

A built program that serves — a `Web` host or `Server.listen` — listens on one
inbound port. `--plain` ends with one `serves:web:<port>`, `serves:server:<port>`
or `serves:server:dynamic` line for it (`serves:several` when it reaches both
hosts), and `--json` carries the same token under `payload.serves`, `null` for a
program that serves nothing. The human report names the port and the variable
that overrides it. A project that lists `delivery.frameOrigins` also gets
`frame:`, `frame-program:` and `frame-not-applicable:` lines before it. No
capability name starts with `frame` or `serves:`, so dropping those lines leaves
the bare names.

> **Migration.** For a program that serves nothing and lists no frame origins,
> `--plain` is byte-for-byte the old default `ipe capabilities` output. A script
> that parsed the bare list drops the `frame` and `serves:` lines; the unflagged
> command is now the human report.

### `version`

```text
$ ipe version --plain
0.1.11

$ ipe version --json
{"schema":"ipe.cli.version/1","status":"ok","command":"version","payload":{"version":"0.1.11"}}
```

`--json` is the shared `{schema, status, command, payload}` machine envelope; the
version string rides under `payload.version` (`jq -r '.payload.version'`).

### `doc` (list and module lookups)

`ipe doc list` lists every stdlib and project module; `ipe doc <Module>` shows
one module's types and values with signatures. Both accept the machine forms:
`--plain` prints one entry per line (so `cut`/`awk` slice it), `--json` prints
the machine-readable record. Looking up a single **key** — a diagnostic code
(`ipe doc IPE-L0107`), a symbol (`ipe doc List.map`), a language construct
(`ipe doc case`), or a command (`ipe doc version`) — prints a human teaching page
and takes no output flag.

> **Migration.** `ipe explain` has been folded into `ipe doc`: use `ipe doc
> <key>` to explain a diagnostic code. The old command still forwards to `ipe
> doc` so existing scripts keep working, but it is no longer a data producer.

### `diff`

`--plain` prints one flush-left record per line: a `change\t<detail>` row per
public-API change, then a `bump\t<compatibility>\t<required>\t<floor>` verdict
row. `--json` prints an `ipe.cli.diff/1` envelope with payload
`{"compatibility": …, "required": …, "floor": …, "changes": [<detail>, …]}`.

## `ipe dev run` passes the program through

`ipe dev run` compiles your program and then runs it. **Your program's stdout is
passed through untouched** — no gutter, no colour, no wrapping — so a program
that emits its own machine output stays pipeable. `ipe`'s own messages (compile
progress, errors) go to **stderr**, out of the way of that stdout.

## Errors show the command's help

Misusing a command — a bad or missing argument, an unknown flag, `--plain` and
`--json` together — prints that command's **full `--help` page to stderr** and
exits non-zero. There is no terse one-line `usage:`; the same page you would
read from `ipe <command> --help` is the error output, uniformly across every
command and subcommand. Help you asked for goes to stdout and exits zero; help
shown because of a mistake goes to stderr and exits non-zero.
