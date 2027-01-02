Check that Ipê source files are formatted; `--fix` formats them.

```
ipe check format [<path>...]
```

## Arguments

- `[<path>...]` — files and directories to check; a directory covers every `.ipe` under it (`.` when none is given)

## Notes

- A file reached twice is checked once.
- A walked directory skips `out/`, `target/`, version-control metadata and the `.ipe/` cache.
- Without `--fix` nothing is written; an unformatted file makes the exit status non-zero.
- With `--fix`, every file is formatted before any is written, so one refused file leaves them all unchanged.

## Options

- `[--fix]` — rewrite every unformatted file
- `[--stdin]` — read one module from stdin (for editors and pipes) and show what formatting would change; with --fix, write the formatted module to stdout; excludes every <path>
- `[--json|--plain]` — emit one `ipe.cli.check-format/1` envelope (payload {"unformatted":[…]}) or one path per line; not with --fix or --stdin
