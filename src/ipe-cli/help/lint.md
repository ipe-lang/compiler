Run extensible static analysis over Ipê source (idiom, consistency, safety-by-convention).

```
ipe lint [<path>]
```

## Arguments

- `[<path>]` — a module file of this project, whose findings alone are reported and fixed, or a project directory (default: the current directory's project: every module of `src/`, then every module of `tests/` the test program `tests/Main.ipe` sees, when it is present; a `tests/` module at the path of a `src/` module is shadowed, as in `ipe test`)

## Options

- `[--fix]` — apply every machine-applicable (semantics-preserving) fix instead of only reporting
- `[--json]` — emit findings as a JSON array ({"schema":"ipe.cli.lint/1","findings":[…]}); exit non-zero when the gate trips
- `[--plain]` — print one finding per line flush-left (rule:file:line:col: message), no decoration
