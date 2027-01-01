Build the production artifact, optimised and with Debug.* gated. Native-bearing apps get a jailed bundle; pure-native apps get a plain optimised binary; `web desktop` and `web client desktop|ios|android` produce a production app bundle (`web client desktop` packs the wasm client into a native shell that serves it from memory, its storage keyed by the bundle id); `web client` produces a production browser bundle.

```
ipe release build [<dir>] [<shape>] [<runtime>] [<host>]
```

## Arguments

- `[<dir>]` — a project directory (default: the current directory)
- `[<shape>]` — the delivery grammar shared with `dev build`, cross-checked against `main`
- `[<runtime>]` — the delivery grammar shared with `dev build`: `web client` is the self-contained browser client; omit it for served (the default)
- `[<host>]` — desktop/ios/android, the delivery grammar shared with `dev build`; lays out the production app bundle for that host (a self-contained desktop bundle, or a native mobile system-webview shell); an `android` host produces an unsigned Gradle project — a store build needs your own keystore configured in Gradle

## Notes

- With no delivery args, `release build` builds every delivery declared in `ships` in package.ipe, each for the target its ship names (the served default when `ships` is absent).
- Each delivery lands in its own `out/release/<delivery>/` (its words joined by `-`, e.g. `out/release/web-client/`, then `-<triple>` for a cross target), one delivery included.
- Before reading sources, fetches every `dep` tree `ipe.lock` pins that `.ipe/packages` lacks, after checking that the registry still publishes the locked source, rev and sha256; a cached tree that no longer matches the lock is refused, never refetched.

## Options

- `[--out <dir>]` — put the artifact under <dir>/release/<delivery>/ (default: out/ in the project)
- `[--target <triple>]` — a musl-static native <triple> (default: x86_64-unknown-linux-musl). The browser bundle is `web client`, never a target; a `web client` or app-bundle delivery takes no target.
- @--static
- @--emit-permissions
- `[--runtime <dir>]` — build against the Ipê runtime crate at <dir> (same as IPE_RUNTIME_DIR); a release refuses a runtime other than the embedded one
- `[--bundle]` — native-bearing only: multi-file opt-out — wrapper + app + profile as siblings (app binary can be run directly, bypassing the sandbox)
- `[--embed]` — native-bearing only: default single self-jailing binary (app + profile fused into wrapper)
- `[--plain|--json]` — the layout of the success report and of a refusal. A success writes to stdout, one record per artifact: `--plain` a tab-separated line of path, size in bytes and target; `--json` one `ipe.cli.release-build/1` envelope. A refusal is the terse flush-left record or one JSON envelope
