Audit a package against the Tier-1 quality gate, publish it to the index, validate an index entry file, or run the index CI's authoritative receiving gate on a submitted entry.

```
ipe package <audit|audit-entry|publish|validate-entry> [<path>]
```

## Arguments

- `[<path>]` — the project directory, `package.ipe`, or entry file the chosen subcommand takes; see Subcommands for which (default: the current project, for `audit`/`publish`)

## Subcommands

- `audit` — takes the project directory or `package.ipe` (default: the current project); regenerates a native package's FFI bindings only inside a jail — a host without bubblewrap, or with `IPE_FFI_ALLOW_UNSANDBOXED=1` set, is refused — and runs `cargo-deny` (0.19.0 or newer, installed separately; a missing or older one is refused) with the supply-chain policy built into the compiler, never one from the package, the working directory, or a runtime tree found on disk. The audited program links the runtime embedded in the compiler: `IPE_RUNTIME_DIR`, `IPE_RUNTIME_VENDORED`, and a runtime tree above the working directory are ignored. A native-bearing library is audited through its `tests/Main.ipe`, which must use every exposed value that reaches native code
- `audit-entry` — takes a `packages/<name>.toml` entry file and runs the full index CI receiving gate: schema, fetch+integrity-verify, and the complete Tier-1 (+ Tier-2) audit for the one new version
- `publish` — takes the project directory or `package.ipe` (default: the current project); runs the same gate as `audit` over a checkout of the committed `HEAD`, so untracked and ignored files are never judged or published. The source it pins must be a GitHub repository
- `validate-entry` — takes a `packages/<name>.toml` entry file (schema check only)

## Options

- `[--index <dir|repo>]` — audit and audit-entry: a local index checkout to read published versions from; publish: the `<owner>/<name>` GitHub repository the PR targets (default: `ipe-lang/registry`)
- `[--advisory-db <dir>]` — audit: check locked dependencies against this advisory database (default: the registry's)
- `[--no-advisory-db]` — audit: skip the advisory check, with a warning
- `[--json|--plain]` — audit: emit one `ipe.cli.package-audit/1` envelope on stdout (payload {"package":…,"certified":…}; non-zero exit on a failing audit)
- `[--dry-run]` — publish: print the computed entry and intended PR without pushing or opening anything; needs no login or signing key, but still runs the audit and reads the index over the network; a reserved package name is refused
- `[--source <url>]` — publish: the GitHub source URL to pin (overrides the git remote)
- `[--rev <sha>]` — publish: the revision to pin (overrides the committed HEAD)
- `[--fork <owner>]` — publish: the GitHub login owning your index fork (default: the source repository's owner)
