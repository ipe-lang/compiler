Report the security capabilities a program exercises, inferred from its code.

```
ipe check capabilities [<path>]
```

## Arguments

- `[<path>]` — a project directory, its package.ipe, or one of its entry files under `src/`; a file must lie in the current directory's project (default: the current directory's project, every entry)

## Notes

- A built program that serves also reports the one inbound port it listens on.
- When `package.ipe` sets `delivery.frameOrigins`, the report names the built program the list applies to and every other analysed program. A program the list applies to also lists each trusted origin, with a notice of what a trusted frame reaches that the capability list cannot show.
- There is no `--fix`: a capability is a permission grant a person writes in `package.ipe`.

## Options

- `[--plain]` — print the bare capability names, one per line, flush-left, then these lines where they apply: `frame:<origin>` per trusted origin, `frame-program:<file>`, `frame-not-applicable:<file>` per other program, and `serves:<web|server>:<port|dynamic>` (`serves:several` for two listener hosts)
- `[--json]` — print one `ipe.cli.check-capabilities/1` envelope for jq; the payload holds `capabilities` and `serves` (`null` when nothing is served), then `frameProgram` and `frameNotApplicable` when `delivery.frameOrigins` is set, and `frameOrigins` and `undisclosedThroughFrames` when the list applies
