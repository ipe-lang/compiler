# Publishing a package

This page takes you from a working library to a published package another
developer can `ipe add`. Create and test the library first:
[Getting started with packages](getting-started-packages.md).

## How the registry works

Ipê packages live in a single **curated public index** — the Git repository
`ipe-lang/registry`, whose
`packages/` directory holds one entry file per package, listing every published
version with the exact source URL, pinned revision, content hash, and the index
dependencies its `package.ipe` declares. The index
is served as a read-only API over GitHub Pages, which is what `ipe add` queries.

You do not push to the index directly. `ipe package publish` opens a **pull
request** against it: a single **signed** commit that adds your new version to
your package's entry file. The index's admission CI re-runs the full receiving
gate on that PR — it re-fetches your source at the pinned revision, verifies the
hash, and re-runs the audit — and merges only when every check passes. Two
independent boundaries therefore stand between an attacker and a published
package: the commit signature (proving *who* published) and the admission gate
(proving *what* was published is sound). This is the model that lets the index
stay open to any GitHub user without a maintainer vetting each upload by hand.

The index also keeps each package's history honest. A published version is never
rewritten or removed, each new version is higher than every published one, every
version of a name comes from the same source repository, and a package holds at
most 1024 versions.

## One-time setup

Publishing signs a commit as *you*, so the index can attribute every version to
a real, verified GitHub identity. Three one-time steps, none repeated per release:

1. **A GitHub account.** The index is hosted on GitHub; your account is your
   publisher identity.

2. **`cargo-deny` 0.19.0 or newer.** `audit` and `publish` run it over your
   package's dependency graph and refuse to pass without it:

   ```sh
   cargo install cargo-deny --locked
   ```

3. **`ipe login`.** This authorizes `ipe` with GitHub over the device flow — it
   prints a short code and a URL; you enter the code in your browser, and `ipe`
   stores a scoped token (`public_repo`, enough to fork the index and open the
   PR) at `~/.config/ipe/token` with `0600` permissions.

   ```sh
   ipe login               # authorize, store the token, offer signing-key setup
   ipe login --status      # show the stored token and the signing key publish uses
   ipe login --signing-key # set up the signing key on its own
   ipe login --logout      # remove the token
   ```

   The login token is also how `publish` learns your account's login and id, so
   it can sign the commit as `you`, using your account's GitHub `noreply` email —
   the address GitHub already treats as verified for you. That is why the signed
   commit comes out "Verified" for every publisher automatically, with no
   maintainer-side key curation.

   **The signing key.** The commit must be signed by an SSH key registered on
   your account as a **Signing Key** — that signature is what ties the commit to
   you. When none is configured, `ipe login` asks (default *no*) whether to set
   one up:
   - it generates a dedicated ed25519 key without a passphrase at
     `~/.config/ipe/signing_key` (`0600`; the public half beside it as
     `signing_key.pub`);
   - it registers the public half as a signing key through a **second, one-time**
     device-flow authorization with the `write:ssh_signing_key` scope. That token
     is used for this single request and never stored (the login token `ipe`
     stores is always requested with `public_repo` alone). Revoke the grant
     under *Authorized OAuth Apps* at <https://github.com/settings/applications>
     — that revokes the stored login token too;
   - if registration fails, the local key is removed — nothing half-configured
     is left behind.

   `ipe package publish` then signs with that key automatically. Review or revoke
   it at *Settings → SSH and GPG keys* on GitHub.

   **Bring your own key instead.** Register an existing key's **public** half at
   *Settings → SSH and GPG keys → New SSH key* with **Key type: Signing Key** (not
   the default *Authentication Key* — this distinction is what lets GitHub mark
   your commits "Verified"), and point `ipe` at the **private-key file**:

   ```sh
   export IPE_PUBLISH_SIGNING_KEY=~/.ssh/id_ed25519
   ```

   When set, `IPE_PUBLISH_SIGNING_KEY` always wins over the key `ipe login`
   stored; if it names no readable file, publish refuses rather than fall back.

> Without a registered signing key, `ipe package publish` **refuses** rather than
> producing an unverifiable commit the index would reject downstream. A refusal
> at your terminal, naming the fix, beats a rejected PR you have to debug.

**Your source lives on GitHub.** A published version points at a public GitHub
repository (`https://github.com/<owner>/<repo>`) with your package at its root.
`publish` refuses any other source host, and a package in a subdirectory of its
repository.

## Prepare a version

`publish` reads two fields of `package.ipe`:

- **`name`** is the package's name in the index — it must be unique there.
- **`version`** is a [semantic version](https://semver.org), required to
  publish: `X.Y.Z`, with an optional `-prerelease` suffix and no `+build`
  metadata. From `1.0.0` on, a release whose public API changed incompatibly
  must bump the major version and an addition must bump the minor. On the
  initial `0.y.z` line the major is reserved, so an incompatible change bumps
  the minor and an addition the patch. The audit **rejects an under-bump** (see
  below); `ipe diff <old> <new>` shows the change between two project
  directories and the bump it needs. A prerelease promises no compatibility and
  is never checked.

Then verify the library:

```sh
ipe check all
```

It checks formatting, types, lint and doc comments, and runs `tests/Main.ipe`
when you have one. It reports the build stage as skipped: a library builds no
program, so `ipe dev build` refuses it.

## Declare what your package can do

Ipê infers the **capabilities** a package exercises — filesystem, network,
subprocess, and so on — from its call graph. A published package must declare
that set in the `declares` list of its manifest's `capabilities` record, and the
audit requires the declared set to **equal** the inferred one exactly: a used-but-undeclared capability is a
hidden effect, and a declared-but-unused one is a misleading claim. Both reject.

See exactly what your package exercises:

```sh
ipe check capabilities          # the inferred set, human-readable
ipe check capabilities --json   # the same set as a JSON envelope
```

Declare that set in `package.ipe` so a consumer sees, up front, precisely what
the package is allowed to do. The report names a capability as `native-ffi`; the
manifest spells it `NativeFfi`:

```ipe ipe:skip a package.ipe field fragment, not a standalone program; Ipe.Package is read only from a project's own manifest, never importable from ordinary Ipê source
    , capabilities = { declares = [ Network, Clock ] }
```

A library declares what it does; it grants nothing. The `accepts` list belongs to
the application that releases with your library (see
[Consume a package](#consume-a-package)).

## Audit before you publish

`ipe package audit` runs the same universal **Tier-1 gate** the index CI will
run on your PR — so you catch every rejection locally, before opening it:

```sh
ipe package audit
```

Its checks, in order:

1. **Reserved names** — no module under `Ipe.` or `Rust.`, and no package name
   starting `ipe-registry-smoke`; those belong to the first-party publisher.
2. **Provenance panic-scan** — your own Rust, if the package has any, is free of
   panic-prone patterns.
3. **Capability consistency** — the inferred capability set equals `declares`
   (above).
4. **Enforced semver** — this version's public API is compared against the
   previous published *stable* version and an under-bump is rejected.
   Prereleases are never the baseline: they promise no compatibility, so a
   stable release answers to the stable release before it. A prerelease
   submission, or a first stable version (no stable predecessor), skips this
   check.
5. **Supply chain** — `cargo-deny` over the emitted project's dependency graph.
   A yanked crate is refused.
6. **Advisories** — no version pinned in `ipe.lock` is listed in the registry's
   advisory database. `--advisory-db <dir>` reads another database and
   `--no-advisory-db` skips the check with a warning.

Native Rust (`rustDependencies`, `NativeFfi` or `FfiRaw`) is built inside a
jail scoped to the declared capabilities (on Linux, macOS, FreeBSD and Windows;
any other host refuses rather than pass), from a program the audit emits. A
package with a program is judged through that program.

A library builds no program, so a native-bearing library is judged through its
own test program. Every exposed value that reaches native code must be used by
`tests/Main.ipe`, from `main` directly or through a test it runs:

```ipe ipe:skip a library's test program, which imports the library's own module
module Main exposing (main)

import Ipe.Io as Io
import Ipe.String
import MyLib


main =
    Io.println (String.fromInt (MyLib.nativeCount 1))
```

The audit refuses a missing `tests/Main.ipe`, and names every exposed value the
tests do not reach. A package with a program whose exposed values reach native
code is judged through both. An exposed module with native code cannot be named
`Main`, the module path the test program takes.

A package may depend on index packages (`dep`). `audit` and `publish` compile it
against the trees `ipe.lock` pins in `.ipe/packages`, so run `ipe check types`
first to fetch them; a missing or changed tree is refused. The index gate trusts
no submitted lock: it fetches each pin again and refuses one the index does not
record. A `depPath` or `depGit` dependency cannot be published.

A passing audit is the precondition for a clean publish — if `audit` rejects, the
index will too, so fix it here first.

## Publish

Commit and push your source, then preview what will be submitted:

```sh
ipe package publish --dry-run
```

This prints the computed index entry (name, version, source URL, pinned
revision, content hash, index dependencies) and the pull request it would open.
It needs no login or signing key and pushes nothing, but it still runs the audit
and reads the index over the network. A package with a reserved name cannot be
previewed. When the entry looks right, publish for real:

```sh
ipe package publish
```

`publish` checks your committed `HEAD` out into a private directory and works
from that checkout alone, so untracked and ignored files in your working tree
never matter. It re-runs the audit, pins your GitHub source URL and that
revision, computes the content hash, signs the commit with your key, pushes to
your fork of the index and opens the PR (through the GitHub API when a login
token or `GITHUB_TOKEN` is present, otherwise printing a browser link). From
there the index's admission CI takes over; when it merges, GitHub Pages serves
your new version within minutes.

It refuses, among other things:

- a failing audit;
- a dirty tree or an unpushed `HEAD`, so the index never points at a revision
  nobody can fetch;
- a source that is not a GitHub repository, a remote URL carrying a user name or
  token, or a package that is not at its repository's root;
- a version the index already lists;
- a package that declares dependencies.

There is no command to withdraw or replace a published version: publish a higher
one.

Flags:

- `--dry-run` — preview, as above.
- `--fork <github-login>` — the owner of *your* fork of the index to push to
  (default: the owner of your source repository).
- `--source <url>` / `--rev <sha>` — name the GitHub source URL or revision
  explicitly, overriding the git remote. `--rev` must name the checked-out
  `HEAD`.
- `--index <owner>/<name>` — open the PR against another index repository
  (default: `ipe-lang/registry`).

## Consume a package

From any project, add a published package by name and version requirement (the
requirement defaults to `*`):

```sh
ipe add mypackage@^0.1
```

`ipe add` resolves the package and everything it depends on against the index,
fetches each pinned revision, **verifies its content hash** before trusting a
byte of it, writes the requirement into the `dependencies` list of `package.ipe`
and the exact revisions into `ipe.lock`, and prints the capabilities of each package
it newly pins. Commit both files: a fresh clone then resolves the same code.

`ipe check types`, `ipe test`, `ipe dev build`, `ipe dev run`, `ipe dev watch`,
`ipe release build` and `ipe release run` fetch a locked tree into
`.ipe/packages` when it is missing (`ipe check all` does too, through its steps),
verify it against `ipe.lock`, and compile your project against the library's
exposed modules. A cached tree that no longer matches the lock is refused.

**You grant what a library reaches for, at release.** `ipe release` refuses until
your own `capabilities` record says yes to each of these, wherever the code that
needs it lives:

| The program uses | Grant in your `package.ipe` |
| --- | --- |
| an `Ipe.<Module>.Unsafe` import | `Unsafe` in `accepts` (or answer the prompt) |
| a browser capability such as the clipboard | the matching `JsPort …` in `accepts` |
| native code | `NativeFfi` in `declares` |

A dependency's own `accepts` never counts. `ipe dev` checks no capability, so run
code from a package you do not trust only through `ipe release`.

## Update or remove a dependency

`ipe.lock` keeps a locked version as long as the requirement allows it, so
running `ipe add mypackage` again does not move it. To move to a newer version:

- give a requirement the locked version does not satisfy
  (`ipe add mypackage@^0.2`); or
- remove the package and add it again. A version another dependency still needs
  stays pinned.

`ipe add` without a requirement records `*`, any version. To drop the package,
run `ipe remove mypackage`; `ipe.lock` keeps only what your remaining
dependencies need.

There is no command that searches the index or updates every dependency. The
`packages/` directory of `ipe-lang/registry` lists each package and its
versions. `ipe upgrade` upgrades the `ipe` toolchain, not dependencies.

## Troubleshooting

- **The index PR shows "Unverified", or `publish` refuses with an identity
  error.** Your commit is not signed by a key GitHub can attribute to you. Check
  that (a) the signing key publish uses — shown by `ipe login --status` — has
  its *public* half registered on your account as a **Signing Key** (the key
  `ipe login --signing-key` generates is registered for you), and (b) you have
  run `ipe login` so `publish` can resolve your identity.
- **`ipe login` says the token is missing or malformed.** Re-run `ipe login`; if
  a stored token is corrupt, `--status` reports it distinctly and re-authorizing
  overwrites it.
- **The audit rejects.** The reject header names the failing check — map it to
  the list [above](#audit-before-you-publish): a capability mismatch means your
  `declares` list and `ipe check capabilities` disagree; an enforced-semver reject
  means the version does not clear the bump `ipe diff` requires; a supply-chain
  reject comes from `cargo-deny`.
- **The supply-chain check says `cargo-deny` is missing or too old.** Install
  0.19.0 or newer (`cargo install cargo-deny --locked`).
- **`publish` refuses your source.** The source must be a GitHub repository; set
  the git remote or pass `--source https://github.com/<owner>/<repo>`.
- **`publish` refuses on a dirty tree or unpushed `HEAD`.** Commit and push your
  source first — the index pins a revision that must be fetchable, so an
  uncommitted or unpushed state fails closed by design.
- **The push to your fork fails.** git pushes over `https` without a terminal
  prompt, so it authenticates only through a git credential helper. Configure
  one (`gh auth setup-git` sets up GitHub's) and make sure your account can
  push to the fork.

## Where to go next

- [Delivering an app](delivery.md) — for an application (not a library), how a
  shape becomes a desktop or mobile distributable.
- [Testing](test.md) — the in-process test framework `ipe test` runs.
- [The `ipe` command reference](https://github.com/ipe-lang/compiler/blob/main/docs/reference/cli.md) — every command and flag,
  including `init`, `add`, `login`, and `package`.
