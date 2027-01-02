# Faster Rust builds

The Ipê compiler translates your program to Rust and hands it to Cargo. Most of
your build time is therefore Rust build time. This page explains the tools that
cut it most and how to apply them.

## Start with `ipe check health`

```sh
ipe check health
```

`ipe check health` probes the tools listed on this page and tells you which are
missing or not yet wired in. It only reads. To apply the suggested fixes:

```sh
ipe check health --fix
```

For each fix it offers, it shows a preview of the change and the file it
touches, then asks `[Y/n]`. `--plain` and `--json` only report, and take no
`--fix`.

To apply every offered fix non-interactively (for provisioning or CI):

```sh
ipe check health --fix --yes
```

The rest of this page documents what `ipe check health --fix` configures and how
to do it manually when you prefer.

---

## A fast linker

The linker is the last step of a native build, and it runs again on every
rebuild, so a faster one pays off each time.

**`ipe check health --fix` takes** the first of `mold`, `ld.lld`, `lld` and
`ld.gold` on your `PATH`, test-links with it, and offers to wire it only if your toolchain accepts
it, by writing a `rustflags` array into `~/.cargo/config.toml` under the host
target triple. With the MSVC toolchain it offers nothing: `link.exe` has no such
flag.

### Linux

**mold** is the one `ipe check health` prefers. Install it from your package manager:

```sh
# Debian / Ubuntu
sudo apt install mold

# Fedora / RHEL
sudo dnf install mold

# Arch
sudo pacman -S mold
```

Then tell Cargo to use it for every native build — this is exactly what `ipe check health --fix` writes:

```toml
# ~/.cargo/config.toml
[target.x86_64-unknown-linux-gnu]
rustflags = ["-C", "link-arg=-fuse-ld=mold"]
```

Replace `x86_64-unknown-linux-gnu` with your host triple. Run `rustc -vV` and
look at the `host:` line (e.g. `aarch64-unknown-linux-gnu` on ARM Linux).

**lld** is an alternative if mold is not available. Install it via
`sudo apt install lld` (or the equivalent), then use `link-arg=-fuse-ld=lld`
in the same block.

### macOS (platform-specific — not verified on Linux)

On Apple Silicon and Intel Macs, the system linker (`ld-prime` on recent Xcode)
is already fast. If you want a cross-platform option, install lld via Homebrew:

```sh
brew install llvm
```

Then add to `~/.cargo/config.toml`:

```toml
[target.aarch64-apple-darwin]
rustflags = ["-C", "link-arg=-fuse-ld=lld"]
```

Use `x86_64-apple-darwin` for Intel Macs. `ipe check health --fix` applies the same
`-fuse-ld` flag form on macOS.

### Windows (platform-specific — not verified on Linux)

`rust-lld` ships with the Rust toolchain. Enable it in
`%USERPROFILE%\.cargo\config.toml`:

```toml
[target.x86_64-pc-windows-msvc]
linker = "rust-lld"
```

For the GNU ABI target use `x86_64-pc-windows-gnu` and `linker = "ld.lld"`.

---

## sccache

sccache caches compiled crates across builds and projects. A crate whose source
and flags have not changed is loaded from the cache rather than recompiled. It
matters most for:

- clean builds (warmth survives a `cargo clean`),
- switching between branches that share dependencies,
- CI where a populated cache is restored from an artifact store.

**Install:**

```sh
cargo install sccache
```

**Wire it as the Rust compiler wrapper** — this is exactly what `ipe check health --fix` writes:

```toml
# ~/.cargo/config.toml
[build]
rustc-wrapper = "sccache"
```

After the next build, run `sccache --show-stats` to confirm cache hits are
accumulating.

---

## A shared build target

The first build of a machine's first project is the slow one: Cargo compiles
every dependency. Development builds then share them. Every project built by the
same compiler version compiles into one per-user cache directory
(`<cache>/ipe/t/dev-<key>`), and a build into `out/` links one copy of the Ipê
runtime kept in `<IPE_HOME>/runtime/`, so a second project reuses what the first
one compiled. Release builds compile beside the crate they emit, so each project
pays for its own.

**`ipe check health --fix` offers to configure one shared target for both** under
`$IPE_HOME/target` by writing to `$IPE_HOME/config.toml`:

```toml
# $IPE_HOME/config.toml
[build]
target-dir = "/path/to/ipe-home/target"
```

The key is `build.target-dir`, spelled as Cargo's own
[configuration key](https://doc.rust-lang.org/cargo/reference/config.html#buildtarget-dir).
With it set, development builds compile into that directory and release builds
into its `release-ipe/` subdirectory, whichever project they belong to.
`CARGO_TARGET_DIR` takes precedence over it.

> `ipe check health --fix` writes the key to `$IPE_HOME/config.toml`, not to
> `~/.cargo/config.toml`, so it applies only to `ipe` builds. If you want the
> same directory for your own Cargo projects too, copy the key to
> `~/.cargo/config.toml`.

`ipe clean` removes a project's own `out/` and `.ipe/`, never these shared
directories.

---

## What a build says while it runs

A build with nothing compiled yet announces itself before Cargo starts:

```text
first build here: compiling its dependencies, so this one is slow; later builds reuse them
```

The last clause is there only when later builds can reuse them. While Cargo
runs, one line shows what is being compiled, how many crates are done, the last
one, and the time spent, such as `compiling the emitted program (12 built,
last: serde) 45s`, instead of Cargo's own line per crate. Compiler errors are
shown in full.

---

## The dev profile

`ipe` writes the manifest of the crate it emits, so there is no `Cargo.toml` of
yours to tune. Its development profile is already set for quick rebuilds: no
debug info, incremental compilation, and no overflow checks (`Int` arithmetic
wraps by the language's own rules). Release builds use a separate profile.

---

## How these compose

Each optimisation targets a different cost:

- **A fast linker** shortens the link step of every build.
- **sccache** shortens a clean build or one after a branch switch.
- **A shared target** lets one project's compiled dependencies serve the next.

---

## The dev loop: `ipe dev watch`

Once the build is fast, `ipe dev watch` keeps it running:

```sh
ipe dev watch
```

`ipe dev watch` listens for source changes, in the project and in every
`depPath` library it compiles, runs an incremental rebuild, and restarts the
process.

For a running app **that has a view surface**, `ipe dev watch` goes further on edits
that only change what the view *looks like*: a change to a static style value,
attribute, or text — and to the static *structure* of a subtree, such as adding,
removing, or reordering static elements or attributes — is hot-swapped into the
live program with **no recompile and no restart**, so the app updates in place
while keeping its current state. This applies to any part of a view that does not
depend on the model: an edit that reads the model, branches on it (`if` / `case`),
or touches a handler is a change to the program's behaviour, so it recompiles as
usual. The preview always runs the same code the shipped build does — a hot-swap
shows exactly what a full rebuild of the same source would.

**Which shapes hot-swap.** Appearance hot-swap needs a live, addressable view to
re-render into, so it is scoped to the two view-bearing shapes and delivered over
each one's own channel:

- **`Ipe.Tea.Web`** — over the app's `/_ipe/hot-appearance` endpoint; the browser
  repaints in place.
- **`Ipe.Tea.Tui`** — over the child's loopback control socket; the terminal UI
  repaints in place.

The two viewless / line-oriented shapes **rebuild instead** — appearance hot-swap
is not applicable to them, by design:

- **CLI** (`Ipe.Tea.Cli`) renders its line view synchronously as each line or
  message is folded; its committed transcript is already written and its live
  region is bounded, so there is no out-of-band region to repaint (and off-TTY it
  must never write terminal control codes into a pipe or log).
- **Worker** (`Ipe.Tea.Worker`) has no view at all.

For these shapes every edit — appearance-only or not — takes a full structural
rebuild. A rebuild-only shape never *skips* an edit: the change always lands, just
via a recompile rather than an in-place patch.

### Build-status banner (dev only)

For `Ipe.Tea.Web` apps, `ipe dev watch` surfaces build results directly in the
browser via the existing status banner at the bottom of the page:

- **Rebuilding** — an amber "Recompiling app" banner stands while cargo builds.
- **Success** — a green "Updated!" toast appears briefly (auto-hides after
  ~1.5 s) when a successful build replaces a "Recompiling app" or failure banner.
- **Failure** — a red "Recompilation failed · &lt;first error line&gt;" banner
  appears and stays pinned until the next successful build clears it, a page
  reload or reconnect included. No reload happens; the last-good binary keeps
  running. When the reason is only in the terminal, the banner says so.

The banner is **dev-only**: the endpoint that pushes build status is mounted only
for a build proven to be for development, so a release never shows these states.
Disable the banner entirely with `IPE_WEB_BANNER=off`.

See [Getting started](getting-started.md) for a first project, and
[The Elm Architecture](the-elm-architecture.md) for the program model that
`ipe dev watch` loops over.
