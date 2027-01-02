<div align="center">
    <img width="180" height="180" alt="Yellow Ipê (Handroanthus serratifolius)" src="https://github.com/user-attachments/assets/870f8739-69ab-4b05-af6a-b56c3e615e1c" />
</div>

<br />

[![Install](https://github.com/ipe-lang/compiler/actions/workflows/install-smoke.yml/badge.svg?branch=main)](https://github.com/ipe-lang/compiler/actions/workflows/install-smoke.yml)
[![Build & test](https://github.com/ipe-lang/compiler/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ipe-lang/compiler/actions/workflows/ci.yml)
[![Sandbox](https://github.com/ipe-lang/compiler/actions/workflows/admission-sandbox.yml/badge.svg?branch=main)](https://github.com/ipe-lang/compiler/actions/workflows/admission-sandbox.yml)
[![Supply-chain security](https://github.com/ipe-lang/compiler/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/ipe-lang/compiler/actions/workflows/security.yml)
[![Static binaries](https://github.com/ipe-lang/compiler/actions/workflows/static.yml/badge.svg?branch=main)](https://github.com/ipe-lang/compiler/actions/workflows/static.yml)
[![Docs deploy](https://github.com/ipe-lang/compiler/actions/workflows/docs-pages.yml/badge.svg?branch=main)](https://github.com/ipe-lang/compiler/actions/workflows/docs-pages.yml)

# Ipê language

> [!CAUTION]
> Although most features work, the code is under a thorough review that may last
> 3–4 months. Please consider [supporting the project](#support) so it is ready sooner :)

**Ipê** (pronounced [/ip'e/](https://ipa-reader.com/?text=%09ip%E2%80%B2e&voice=Vitoria)) is a
pure-functional language that compiles to Rust. It extends [Elm](https://elm-lang.org/)'s 
syntax and partially implements [Sky lang](https://sky-lang.org/) standard library. 

It aims to be a community-centered programming language — check out our [principles](PRINCIPLES.md)
to learn more about it.

## Install

<!-- mirror:docs/guide/install.md#install -->
```sh
curl -fsSL https://raw.githubusercontent.com/ipe-lang/compiler/main/install.sh -o ipe-install.sh && sh ipe-install.sh
```

Or, with GNU Wget:

```sh
wget -qO ipe-install.sh https://raw.githubusercontent.com/ipe-lang/compiler/main/install.sh && sh ipe-install.sh
```
<!-- endmirror -->

Prerequisites:

<!-- mirror:docs/guide/install.md#prerequisites -->
- curl or GNU Wget, and a SHA-256 tool (`sha256sum`, `shasum`, `sha256` or `openssl`) — to install;
- Rust 1.98.1 or later and a C toolchain — to build. The installer names any you lack, with the command that installs it.
<!-- endmirror -->

Per-OS commands and troubleshooting: [Installing on Linux, macOS and FreeBSD](docs/guide/install.md).
For Windows (experimental), follow [these instructions](docs/guide/windows.md).

## Quickstart

<!-- mirror:docs/guide/getting-started.md#first-run -->
```sh
ipe init counter        # scaffolds a served web app — the default shape
cd counter
ipe dev run             # serves at http://localhost:8000 (server-rendered HTML + live SSE)
```

`ipe dev run` builds once; to rebuild and rerun automatically as you edit, run
`ipe dev watch` instead.

On a TTY `ipe init` asks the shape (`web` / `tui` / `cli` / `worker` / `server`
/ `script`) and, for the web shape, the runtime: `served` (a co-located SSR +
SSE server) or `client` (a wasm client).

Name the positionals to skip the wizard: `ipe init <dir> [shape] [runtime]`. The
host is a build-time choice, not an `init` argument.

```sh
ipe init myapp web client     # <dir>=myapp  <shape>=web  <runtime>=client
```

The first build of a new project on a fresh machine also compiles the Rust
dependencies of the runtime, so it takes minutes rather than seconds (longer for
a `client` wasm client). That cost is paid once; later builds reuse the compiled
dependencies — see [faster builds](docs/guide/faster-builds.md).
<!-- endmirror -->

See [Shapes](#shapes) below and the [getting started](docs/guide/getting-started.md) guide.

## Discover the language

The documentation site — guides, topics, and the full stdlib reference — is at
**<https://ipe-lang.github.io/compiler/>**.

The same documentation ships inside the `ipe` binary, so it works offline and
always matches the version you run. `ipe doc <key>` looks up any entity by key:

```sh
ipe doc Ipe.List        # a module's types and values with their signatures
ipe doc List.map        # one function: its signature and doc-comment
ipe doc case            # a language construct
ipe doc shapes          # a topic
ipe doc IPE-N0004       # a diagnostic code, with its explanation and fix
ipe doc version         # a CLI command
ipe doc list            # every stdlib module (and your project's)
```

A key that names no entry exactly prints the closest matches, each as the
exact `ipe doc …` command that opens it.

`ipe doc serve` builds the whole reference — the stdlib plus your project's own
modules and doc-comments — as an HTML site and serves it read-only on loopback
(`--port <n>` pins the port). Plain `ipe doc` writes it to disk instead —
`docs.json`, Markdown, and HTML under `doc/` (`--out <dir>` to change it).
`ipe check docs` fails when an exposed binding of your project lacks a
doc-comment.

## Shapes

One language; the **head of `main` pins the shape**, never a config field. **Web
(served SSR + SSE) is the default**; the same `Ipe.Ui` view also renders on the
terminal. → **[full shapes guide](docs/topics/shapes.md)**

<!-- mirror:docs/topics/shapes.md#shapes -->
| Shape | Entry | `view` renders | Scaffold |
|-------|-------|----------------|----------|
| **Web** *(default)* | `Web.tea` | Browser DOM (`Element`) — served SSR+SSE, or a `client` wasm client | `ipe init app web` |
| **Tui** | `Tui.tea` | Full-screen terminal cells (`Screen`) | `ipe init app tui` |
| **Cli** | `Cli.tea` | Line-oriented terminal output (`Lines`) | `ipe init app cli` |
| **Worker** | `Worker.tea` | *nothing* — a view-less TEA loop | `ipe init app worker` |
| **Server** | bare `main : Task Error ()` running `Server.listen` | *nothing* — an HTTP server | `ipe init app server` |
| **Script** | bare `main : Task Error ()` | *nothing* — a plain effect | `ipe init app script` |
<!-- endmirror -->

Web / Tui / Cli / Worker follow [The Elm Architecture](https://guide.elm-lang.org/architecture/).
A `Server` can host many endpoints and mount a full `Web` app on one port with
`Server.mountApp` — see the [shapes guide](docs/topics/shapes.md).

## Features

- **Elm syntax** — Hindley–Milner inference, exhaustive `case`, immutable data; no `null`, no runtime exceptions.
- **Comprehensive stdlib** — web (SSR + SSE), typed HTTP and SQL, auth, email, cache, pub/sub, WebSockets — all behind one `Task Error a` boundary with a typed `Error`.
- **Compiles to readable Rust**, incrementally (salsa); `ipe dev watch` hot-swaps most edits and recompiles only on a type change. → [faster builds](docs/guide/faster-builds.md)
- **No authored abrupt failure** — the compiler and runtime carry no `panic!` / `unwrap` / `expect` / index panic; every failure is a typed `Result` or diagnostic.
- **Capabilities are inferred, not declared** — `ipe check capabilities <entry>` reports exactly what a program may do (network, fs, env, ffi, …). → [capabilities](docs/reference/capabilities.md)
- **Accessible by default** — real `<button>`s, semantic landmarks, a contrast-safe focus ring, and reduced-motion honored out of the box.
- **Rust FFI** — `ipe rust add <crate>` binds a crate as a generated `Rust.<Crate>` interface (sandbox-inspected; discloses the `native-ffi` capability). → [Rust FFI](docs/guide/rust-ffi.md)
- **Delivery grammar** — `ipe dev build web desktop|ios|android` for a fast dev bundle, `ipe release build web desktop|ios|android` for a production distributable (desktop-webview or mobile system-webview shell). → [delivery](docs/guide/delivery.md)
- **Eject to plain Rust** — `ipe release eject` vendors and tree-shakes the runtime into a standalone Cargo project you build with no `ipe` toolchain. → [`ipe release eject`](docs/reference/cli.md#ipe-release-eject)
- **Static binary** — `ipe dev build --static` produces a fully-static musl single binary — copy and run anywhere. It needs the target's Rust standard library and a C compiler that targets musl. → [target toolchains](docs/reference/requirements.md#target-toolchains)

## Tooling

- `ipe check lint` / `ipe check lint --fix` — advisory static analysis, configured by a `lint.ipe`. → [lint guide](docs/guide/lint.md)
- `ipe lsp` — completion, go-to-definition, find-references, rename, code actions, semantic tokens over stdio. → [editor setup](docs/topics/editor-integration.md)
- `ipe dev run --record` / `--replay` — record a cli/worker app's session and re-run `update` over it with no effect fired. Replay runs the program as it is now, so changed `update` logic is accepted; a log is refused only for a different `Msg` type, or a different `Model` type when it starts from a recorded model. → [record and replay](docs/guide/replay.md)
- `ipe add <pkg>[@<req>]` / `ipe remove <pkg>` — add or remove a package dependency in `package.ipe` and `ipe.lock`. → [package manifest](docs/guide/package.md)
- `ipe check format --fix` · `ipe test` · `ipe check all` · `ipe package audit` — format, test, whole-project gate, and the publish quality gate. → [every command](docs/reference/cli.md)
- `ipe package publish` — run the quality gate, compute the package's index entry, and open the index pull request. One-time setup: run `ipe login` (a GitHub device-code flow), which also offers to set up the SSH signing key the commit is signed with (`ipe login --signing-key` does that alone); `IPE_PUBLISH_SIGNING_KEY` points publish at a key of your own instead. The index requires signed commits, so with no login or no signing key publish fails closed. `--dry-run` prints the computed entry and intended PR without touching the network. → [publishing guide](docs/guide/publishing.md)

## Support

Contributions are **very** welcome, in order of current need:

- **Donations** — [support Ipê's development](https://ko-fi.com/arthur_maciel??g=1). Thank you! ❤️
- **Pull requests** — most valuable are security / correctness / soundness fixes (a mis-compilation, a panic on valid input, an unsound emit). Every PR must be human-reviewed before submission — unfortunately there is not enough time to review unsupervised AI code.
- **Bug reports** — [report any bug you find](https://github.com/ipe-lang/compiler/issues).
