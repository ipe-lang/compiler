Report the security capabilities a program exercises, inferred from its code.

```
ipe capabilities [<path>]
```

## Arguments

- `[<path>]` — a project directory, its package.ipe, or one of its entry files under `src/`; a file must lie in the current directory's project (default: the current directory's project, every entry)

## Notes

- A built program that serves also reports the one inbound port it listens on.

## Options

- `[--plain]` — print the bare capability names, one per line, flush-left
- `[--json]` — print the capability set as a stable JSON envelope for jq
