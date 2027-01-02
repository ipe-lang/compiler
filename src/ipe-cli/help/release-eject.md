Emit a self-contained production Rust project with a tree-shaken runtime.

```
ipe release eject [<dir>]
```

## Arguments

- `[<dir>]` — a project directory (default: the current directory)

## Options

- `--out <dir>` — write the standalone project to <dir>, which must be absent or empty and outside out/, .ipe/ and any other ipe-owned tree (required)
- `[--runtime <dir>]` — build against the Ipê runtime crate at <dir> (same as IPE_RUNTIME_DIR); a release refuses a runtime other than the embedded one

## Notes

- the project ships the `Cargo.lock` of the dependency set ipe tested; build it with `cargo build --release --locked`
- eject needs `cargo` to write the lock, and the network when the crates are not cached
- after editing `Cargo.toml`, a build without `--locked` resolves dependencies outside that set
