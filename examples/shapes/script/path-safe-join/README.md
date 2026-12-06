# path-safe-join

A `Program`-shape tool showing where `Ipe.Path` confines a path. `Path.fromString`
is a lexical seal: it refuses a NUL byte or a relative path that starts with `..`,
but it accepts an absolute path, so it does not confine. `Path.under root child`
does: each untrusted name is joined beneath `uploads`, and an absolute or
`..`-bearing name is refused. The last line names a file beside the working
directory through `Path.absolute` and `Path.under`, with no `..` and no `++` on a
path. The worked example for the [Path guide](../../../../docs/guide/path.md).

```
ipe dev build
cargo run --manifest-path out/rust/Cargo.toml
```
