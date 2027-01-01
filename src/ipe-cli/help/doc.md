Look up documentation, generate API docs (docs.json + Markdown + HTML), query the stdlib, list modules, preview, or check coverage.

```
ipe doc [list | serve | check | <key> | <Module.Name>] [<path>]
```

## Arguments

- `<key>` — look up any entity by key — a diagnostic code (IPE-L0107), symbol (List.map), module (List), member (Ipe.Time.unixMillis), language construct (case), CLI command (version), lint rule (lint/prefer-pipeline), or binary operator (//, its meaning and precedence), bare or as `kind:key` (construct:case); a path spelled like an operator is written ./-prefixed; a member, documented or not, opens with its checked signature first (`Ipe.String.toInt : String -> Maybe Int`), bare (`toInt`), by any suffix of its module path (`String.toInt`), or qualified; a key more than one member shares (`map`) opens none, exits 1 and lists every owner, however many; a key that names no entry lists up to ten of the entries of every kind that match it, numbered, each as the exact term that opens it, and on a terminal asks which number to open (Enter cancels); when no entry matches it, none is listed and the miss names `ipe doc list` as the next step; `ipe doc guide:agents` opens the coding-agent authoring guide that `ipe init` writes as AGENTS.md
- `<Module.Name>` — show one module's types and values with signatures (e.g. `ipe doc Ipe.List`)
- `[<path>]` — a project directory to read modules from, used with `<key>`, `<Module.Name>`, and `list` (see Notes for the default)

## Subcommands

- `list` — list all stdlib, project and dependency modules (one per line; `--list` is a deprecated alias); without `--plain` or `--json` it also names every guide, topic, idiom and language construct page
- `serve` — build the HTML site and preview it on loopback
- `check` — verify doc-comment coverage for project modules (stdlib is exempt)

## Notes

- `ipe doc learn`, `ipe doc tutorial` and the quoted two-word key `"getting started"` open the first guide, `guide:getting-started`.
- Without a subcommand: generate docs.json + renderings for the project, its dependencies and the stdlib.
- `<key>`, `<Module.Name>` and `list` without a `<path>` read project and dependency modules only when the current directory is a package (it holds `package.ipe` and `src/`); anywhere else they read the stdlib alone.
- A package's documentation reads the sources its build compiles: its own modules and each locked dependency's exposed modules, listed under the package that owns them (`--json` carries them in `dependencyModules`). `doc` fetches nothing; `ipe type-check`, `ipe test`, `ipe dev build`, `ipe dev run`, `ipe dev watch`, `ipe release build` and `ipe release run` fetch a locked package that is missing (`ipe verify` does too, through its steps).

## Options

- `[--out <dir>]` — write the documentation to <dir> (default: doc/); generate only
- `[--write-format markdown|json|html|all]` — which renderings to write beside docs.json (default: all); generate only
- `[--port <n>]` — pin the serve port (default: an auto-selected free one); serve only
- `[--type <type>]` — look up by type signature instead of by name, as in `ipe doc --type "String -> Int"`; takes only `--plain` or `--json` beside it
- `[--plain]` — bare output, one entry per line; list, <module> and <key> only; a miss writes one `term<TAB>kind<TAB>summary` line per closest entry to stderr as the error output, never a prompt
- `[--json]` — one JSON envelope per result, its data under `payload`; list, <module> and <key> only; a miss is the error envelope, written to stderr, its `results` the closest entries' terms in order (empty when nothing matched) and `truncated` set when more matched, its `kind` `doc-ambiguous` for a shared key and `doc-not-found` otherwise; a member payload is `{kind, key, module, name, signature, contract, examples, see_also}`, `contract` the prose of its doc comment and `examples` one `{input, expected, error}` per `-->` claim of its code
