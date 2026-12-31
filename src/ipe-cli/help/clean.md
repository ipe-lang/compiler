Remove the project's ipe-owned build output (out/, .ipe/).

```
ipe clean
```

## Options

- `[--json]` — emit one `ipe.cli.clean/2` envelope (payload {"removed":[…]})
- `[--plain]` — print one removed path per line, flush-left

## Output

The removed paths. Development builds keep their compiled dependencies in one shared per-user cache directory per compiler version (`<cache>/ipe/t/dev-<key>`), which `ipe clean` keeps and which is removed once unused for 30 days. A per-project directory there (`<cache>/ipe/t/<key>`, used when the host linker cannot open the project path) is removed by `ipe clean`, and otherwise once unused for 30 days. With `CARGO_TARGET_DIR` or another target-dir pin set, a release builds in `<pin>/release-ipe/`. A development build into `out/` also links a copy of the Ipê runtime shared by every project, in `<IPE_HOME>/runtime/` (`IPE_HOME` defaults to `$XDG_DATA_HOME/ipe`, else `~/.ipe`). `ipe clean` keeps it, a later build removes a copy unused for 30 days, and deleting the directory while no build is running is safe: the next build writes it again.
