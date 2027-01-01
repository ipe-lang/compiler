Apply the compiler's machine-applicable fixes to a source file.

```
ipe fix <path>
```

## Arguments

- `<path>` — the module file to fix, under `src/` or `tests/` of the current directory's project

## Options

- `[--yes|-y]` — apply every fix without per-edit confirmation

## Notes

- Exits non-zero while the file still has an error: no edit to offer, an edit declined or refused, an error in another file, or a further error after the applied edits.
