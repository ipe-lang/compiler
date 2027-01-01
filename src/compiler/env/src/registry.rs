//! The registry of `IPE_*` variables the toolchain reads: the `ipe` CLI, its
//! build pipeline, the compiler, the FFI jail and the test harnesses.
//!
//! Each variable is declared once here as an [`EnvKey`]; a read goes through
//! the key ([`EnvKey::var`], [`EnvKey::var_os`]) and a message names it through
//! [`EnvKey::name`], so the name is spelled in this file alone. The emitted
//! program's variables live in the runtime's own registry
//! (`ipe_runtime_rust::env_registry`), which a program links; nothing here is
//! vendored into one, so a program never learns a toolchain variable. The
//! reference (`docs/reference/env.md`) is a projection of both registries.

use std::env::VarError;
use std::ffi::OsString;

/// How a variable's value may be shown and whether the reference documents it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// A knob that changes behaviour or performance.
    Tunable,
    /// A credential: its value never reaches a message or a log line.
    Secret,
    /// A security-boundary switch: loosening it widens the trust boundary.
    SecurityTunable,
    /// Set by an Ipê process on a child it spawns, never by an operator; not
    /// documented.
    Internal,
    /// Read only by a test or CI harness, never by a shipped command; not
    /// documented.
    Harness,
}

impl Class {
    /// Whether the reference documents a variable of this class.
    #[must_use]
    pub const fn is_documented(self) -> bool {
        match self {
            Self::Tunable | Self::Secret | Self::SecurityTunable => true,
            Self::Internal | Self::Harness => false,
        }
    }
}

/// Where the reference groups a toolchain variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subsystem {
    /// `ipe dev build` / static-build pipeline and the dev loop.
    Build,
    /// Type solver and compiler internals.
    Compiler,
    /// `ipe doc` / documentation server.
    Doc,
    /// FFI / Rust-crate binding sandbox.
    Ffi,
    /// Runtime embedding and home directory.
    Runtime,
}

/// What the reference says about a variable, besides its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Doc {
    /// The value applied while it is unset, as a phrase.
    pub default: &'static str,
    /// One paragraph on what it controls.
    pub purpose: &'static str,
    /// How its value may be shown.
    pub class: Class,
    /// Where the reference groups it.
    pub subsystem: Subsystem,
}

/// One toolchain variable: its name and its docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvKey {
    name: &'static str,
    doc: Doc,
}

impl EnvKey {
    /// The variable named `name`, documented by `doc`.
    #[must_use]
    pub const fn new(name: &'static str, doc: Doc) -> Self {
        Self { name, doc }
    }

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// What the reference says about it.
    #[must_use]
    pub const fn doc(self) -> Doc {
        self.doc
    }

    /// The UTF-8 value, read through [`crate::var`].
    ///
    /// # Errors
    ///
    /// `VarError::NotPresent` when unset, `VarError::NotUnicode` when the value
    /// is not UTF-8.
    pub fn var(self) -> Result<String, VarError> {
        crate::var(self.name)
    }

    /// The raw value, read through [`crate::var_os`].
    #[must_use]
    pub fn var_os(self) -> Option<OsString> {
        crate::var_os(self.name)
    }
}

/// Whether `a` and `b` are the same name, for a `const` check.
const fn same_name(a: &str, b: &str) -> bool {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    while let ([x, a_rest @ ..], [y, b_rest @ ..]) = (a, b) {
        if *x != *y {
            return false;
        }
        a = a_rest;
        b = b_rest;
    }
    a.is_empty() && b.is_empty()
}

/// Whether `name` is `IPE_` followed by at least one of `A-Z`, `0-9`, `_`.
const fn is_ipe_name(name: &str) -> bool {
    let [b'I', b'P', b'E', b'_', suffix @ ..] = name.as_bytes() else {
        return false;
    };
    let mut rest: &[u8] = suffix;
    if rest.is_empty() {
        return false;
    }
    while let [b, more @ ..] = rest {
        if !(b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_') {
            return false;
        }
        rest = more;
    }
    true
}

/// Whether every key's name is an `IPE_` name no later key declares again, and
/// every key states a purpose.
const fn well_formed(mut keys: &[EnvKey]) -> bool {
    while let [key, rest @ ..] = keys {
        if !is_ipe_name(key.name) || key.doc.purpose.is_empty() {
            return false;
        }
        let mut later: &[EnvKey] = rest;
        while let [other, more @ ..] = later {
            if same_name(key.name, other.name) {
                return false;
            }
            later = more;
        }
        keys = rest;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD when two keys declare one name, a name is not `IPE_[A-Z0-9_]+`, or a purpose is empty [ledger #boundary]
const _: () = assert!(well_formed(ENTRIES));

/// The `IPE_ALLOC` setting.
pub const ALLOC: EnvKey = EnvKey::new(
    "IPE_ALLOC",
    Doc {
        default: "unset (system allocator)",
        purpose: "Select the memory allocator: `mimalloc`, `jemalloc`, or `system`. \
                  Mirrors `--allocator`; env wins over `package.ipe [rust] allocator`.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_BIN` setting.
pub const BIN: EnvKey = EnvKey::new(
    "IPE_BIN",
    Doc {
        default: "unset",
        purpose: "Path to the `ipe` binary used by the build driver when invoking itself \
                  recursively. Set automatically by the wrapper; operator override is rarely needed.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_BUILD_CACHE` setting.
pub const BUILD_CACHE: EnvKey = EnvKey::new(
    "IPE_BUILD_CACHE",
    Doc {
        default: "on",
        purpose: "`1`, `on`, `true` keep the incremental build cache on (the default); \
                  `0`, `off`, `false` turn it off; any other value, the empty one included, \
                  is refused.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_BUILD_CACHE_DIR` setting.
pub const BUILD_CACHE_DIR: EnvKey = EnvKey::new(
    "IPE_BUILD_CACHE_DIR",
    Doc {
        default: "unset (<out>/.ipe-cache/<per-user salt>)",
        purpose: "Absolute path of the incremental build cache directory, used while the \
                  cache is on; a relative or empty value is refused, the cache on or off.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_CFREE` setting.
pub const CFREE: EnvKey = EnvKey::new(
    "IPE_CFREE",
    Doc {
        default: "unset (false)",
        purpose: "Set to `1` or `true` to build without linking any C code. Mirrors \
                  `--cfree`; incompatible with allocators that require C (e.g. mimalloc).",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_DOC_NO_OPEN` setting.
pub const DOC_NO_OPEN: EnvKey = EnvKey::new(
    "IPE_DOC_NO_OPEN",
    Doc {
        default: "unset",
        purpose: "Set to any non-empty value to prevent `ipe doc` from opening a \
                  browser tab. The URL is always printed to stdout. Useful in CI or \
                  headless environments.",
        class: Class::Tunable,
        subsystem: Subsystem::Doc,
    },
);

/// The `IPE_EMBED_APP` setting.
pub const EMBED_APP: EnvKey = EnvKey::new(
    "IPE_EMBED_APP",
    Doc {
        default: "unset",
        purpose: "Path to the compiled app binary embedded into a wrapper binary. Set \
                  by the build driver; not intended for operator use.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_EMBED_PROFILE` setting.
pub const EMBED_PROFILE: EnvKey = EnvKey::new(
    "IPE_EMBED_PROFILE",
    Doc {
        default: "unset",
        purpose: "Build profile string embedded into a wrapper binary alongside \
                  `IPE_EMBED_APP`. Set by the build driver.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_EMIT_PACKAGE_NAME` setting.
pub const EMIT_PACKAGE_NAME: EnvKey = EnvKey::new(
    "IPE_EMIT_PACKAGE_NAME",
    Doc {
        default: "unset (`ipe-app`)",
        purpose: "Overrides the emitted crate's package name for a single-file build \
                  (validated through the package-name sanitizer), so single-file builds \
                  sharing one cargo target keep distinct crate identities; not intended \
                  for operator use.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_EXHAUST_BUDGET` setting.
pub const EXHAUST_BUDGET: EnvKey = EnvKey::new(
    "IPE_EXHAUST_BUDGET",
    Doc {
        default: "2000000",
        purpose: "Maximum work units the pattern-match exhaustiveness pass spends on a single \
                  `case` before giving up and emitting a budget-exceeded error. Set to `0` for \
                  no limit (escape hatch for a `case` with very many independent or-patterns). \
                  A value that is not a whole number is refused with that error, never read \
                  as the default. Raise when the compiler reports an exhaustiveness \
                  budget-exceeded diagnostic.",
        class: Class::Tunable,
        subsystem: Subsystem::Compiler,
    },
);

/// The `IPE_FFI_ALLOW_UNSANDBOXED` setting.
pub const FFI_ALLOW_UNSANDBOXED: EnvKey = EnvKey::new(
    "IPE_FFI_ALLOW_UNSANDBOXED",
    Doc {
        default: "unset (false)",
        purpose: "Set to `1` to allow `ipe rust add` / `ipe rust install` to run the FFI \
                  inspector without a bubblewrap (`bwrap`) sandbox. Widens the trust \
                  boundary — untrusted build scripts execute without confinement. \
                  Never set in CI or production.",
        class: Class::SecurityTunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_CPU_SECS` setting.
pub const FFI_CPU_SECS: EnvKey = EnvKey::new(
    "IPE_FFI_CPU_SECS",
    Doc {
        default: "unset (sandbox default)",
        purpose: "CPU-time limit (seconds) for each sandboxed FFI inspector phase. \
                  Raise only when inspecting crates with very long compile phases.",
        class: Class::SecurityTunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_DBG` setting.
pub const FFI_DBG: EnvKey = EnvKey::new(
    "IPE_FFI_DBG",
    Doc {
        default: "unset",
        purpose: "Set to any non-empty value to enable verbose debug output from the \
                  FFI inspector. For developer diagnostics only.",
        class: Class::Tunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_FD_CAP` setting.
pub const FFI_FD_CAP: EnvKey = EnvKey::new(
    "IPE_FFI_FD_CAP",
    Doc {
        default: "unset (sandbox default)",
        purpose: "File-descriptor limit for each sandboxed FFI inspector phase.",
        class: Class::SecurityTunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_INSPECTOR` setting.
pub const FFI_INSPECTOR: EnvKey = EnvKey::new(
    "IPE_FFI_INSPECTOR",
    Doc {
        default: "unset (auto-located beside test binary)",
        purpose: "Explicit path to the `ipe-ffi-inspector` binary used in integration \
                  tests. Not needed in normal use.",
        class: Class::Harness,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_OUT_CAP_MB` setting.
pub const FFI_OUT_CAP_MB: EnvKey = EnvKey::new(
    "IPE_FFI_OUT_CAP_MB",
    Doc {
        default: "unset (sandbox default)",
        purpose: "Output-size cap (MB) for each sandboxed FFI inspector phase. \
                  Prevents inspector stdout from exhausting memory.",
        class: Class::SecurityTunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_PROBE_DIR` setting.
pub const FFI_PROBE_DIR: EnvKey = EnvKey::new(
    "IPE_FFI_PROBE_DIR",
    Doc {
        default: "unset (per-run temp dir)",
        purpose: "Root directory for the FFI inspector's probe workspace. Setting a \
                  stable path allows Cargo to reuse dependency build artefacts across \
                  repeated `ipe add` invocations.",
        class: Class::Tunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_PROC_CAP` setting.
pub const FFI_PROC_CAP: EnvKey = EnvKey::new(
    "IPE_FFI_PROC_CAP",
    Doc {
        default: "unset (sandbox default)",
        purpose: "Process-count limit for each sandboxed FFI inspector phase: a whole \
                  number from 1 to 4096. Zero, a larger value, or anything but digits \
                  refuses the inspection.",
        class: Class::SecurityTunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_RSS_MB` setting.
pub const FFI_RSS_MB: EnvKey = EnvKey::new(
    "IPE_FFI_RSS_MB",
    Doc {
        default: "unset (sandbox default)",
        purpose: "RSS memory limit (MB) for each sandboxed FFI inspector phase.",
        class: Class::SecurityTunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_WALL_SECS` setting.
pub const FFI_WALL_SECS: EnvKey = EnvKey::new(
    "IPE_FFI_WALL_SECS",
    Doc {
        default: "unset (sandbox default)",
        purpose: "Wall-clock time limit (seconds) for each sandboxed FFI inspector phase.",
        class: Class::SecurityTunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_XC_LOAD` setting.
pub const FFI_XC_LOAD: EnvKey = EnvKey::new(
    "IPE_FFI_XC_LOAD",
    Doc {
        default: "unset",
        purpose: "Path to a pre-generated cross-compilation manifest to load instead \
                  of running the inspector. Developer / CI optimisation.",
        class: Class::Tunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_FFI_XC_SAVE` setting.
pub const FFI_XC_SAVE: EnvKey = EnvKey::new(
    "IPE_FFI_XC_SAVE",
    Doc {
        default: "unset",
        purpose: "Path at which to save the generated cross-compilation manifest after \
                  an inspector run. Developer / CI optimisation.",
        class: Class::Tunable,
        subsystem: Subsystem::Ffi,
    },
);

/// The `IPE_HOME` setting.
pub const HOME: EnvKey = EnvKey::new(
    "IPE_HOME",
    Doc {
        default: "unset ($XDG_DATA_HOME/ipe, then $HOME/.ipe)",
        purpose: "Per-user data root for config and cached binaries. Overrides the \
                  XDG / home-directory fallback. Must be an absolute path.",
        class: Class::Tunable,
        subsystem: Subsystem::Runtime,
    },
);

/// The `IPE_INDEX_DIR` setting.
pub const INDEX_DIR: EnvKey = EnvKey::new(
    "IPE_INDEX_DIR",
    Doc {
        default: "unset ($XDG_CACHE_HOME/ipe/index, then $HOME/.cache/ipe/index)",
        purpose: "Override the root directory of the package-index checkout used by \
                  `ipe add` / `ipe rust install`. Points to a local mirror of the \
                  registry index. Useful for air-gapped environments. Must be an \
                  absolute path.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_INSTALL_DIR` setting.
pub const INSTALL_DIR: EnvKey = EnvKey::new(
    "IPE_INSTALL_DIR",
    Doc {
        default: "$HOME/.local/bin",
        purpose: "Directory `install.sh` installs the `ipe` binary into.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_PUBLISH_SIGNING_KEY` setting.
pub const PUBLISH_SIGNING_KEY: EnvKey = EnvKey::new(
    "IPE_PUBLISH_SIGNING_KEY",
    Doc {
        default: "unset",
        purpose: "Path to the SSH private-key file `ipe package publish` signs the index \
                  commit with (its public half must be registered as a signing key on your \
                  GitHub account). Overrides the key `ipe login --signing-key` stored; when \
                  set but not a readable file, publish refuses rather than fall back. \
                  Unset with no stored key, publish refuses.",
        class: Class::Secret,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_REGISTRY_URL` setting.
pub const REGISTRY_URL: EnvKey = EnvKey::new(
    "IPE_REGISTRY_URL",
    Doc {
        default: "https://ipe-lang.github.io/registry",
        purpose: "Base URL of the registry's static Pages read API (per-package JSON \
                  mirror + advisory index). `ipe add` and `ipe package audit` read it as \
                  a fast-path, falling back to the `IPE_INDEX_DIR` git checkout on any \
                  network failure or malformed response. The URL must be `https://`, \
                  redirects included, with a host, no userinfo, a port from 1 to 65535 if \
                  one is written, and no query, fragment, whitespace, control or non-ASCII \
                  character. A value that breaks any of these, or is not a well-formed URL, \
                  is refused with an error naming this variable, never fetched or silently \
                  replaced. Set to empty to disable \
                  the HTTP fast-path (air-gapped): resolution then reads the checkout directly. \
                  The pinned rev + sha256 stay the trust root either way.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_RUNTIME_DIR` setting.
pub const RUNTIME_DIR: EnvKey = EnvKey::new(
    "IPE_RUNTIME_DIR",
    Doc {
        default: "unset (the runtime embedded in the compiler)",
        purpose: "Path to a runtime crate root, or to a path under one; \
                  `--runtime` wins over it. The root found by a bounded upward walk \
                  is captured once and must declare the compiler's version, or the \
                  build is refused; a link, a non-regular file, or a tree past its \
                  ceilings is refused too. Both shapes build that crate: a vendored \
                  build copies its module tree, a linked build bundles it. A release \
                  refuses a runtime other than the embedded one, and a package gate \
                  ignores it.",
        class: Class::Tunable,
        subsystem: Subsystem::Runtime,
    },
);

/// The `IPE_RUNTIME_VENDORED` setting.
pub const RUNTIME_VENDORED: EnvKey = EnvKey::new(
    "IPE_RUNTIME_VENDORED",
    Doc {
        default: "unset (linked)",
        purpose: "`1` emits the vendored shape: the runtime module tree is copied \
                  into the emitted project's `src/ipe_runtime/` instead of linked as \
                  a path dependency. `0` keeps the linked shape. Any other value, \
                  the empty one included, is refused.",
        class: Class::Tunable,
        subsystem: Subsystem::Runtime,
    },
);

/// The `IPE_SOLVER_BUDGET` setting.
pub const SOLVER_BUDGET: EnvKey = EnvKey::new(
    "IPE_SOLVER_BUDGET",
    Doc {
        default: "5000000",
        purpose: "Maximum unification steps the type solver takes over the whole program \
                  before giving up and emitting a budget-exceeded error. `0`, and a value that \
                  is not a whole number, is refused with that error: the limit is always a \
                  positive step count. Each module's own \
                  solve runs under the same limit, and a program whose modules together \
                  spend more than half of it is decided by the whole-program solve. Raise \
                  when the compiler reports a budget-exceeded diagnostic.",
        class: Class::Tunable,
        subsystem: Subsystem::Compiler,
    },
);

/// The `IPE_STATIC` setting.
pub const STATIC: EnvKey = EnvKey::new(
    "IPE_STATIC",
    Doc {
        default: "unset (dynamic build)",
        purpose: "Set to `1` or `true` to request a fully-static (musl) binary. Mirrors \
                  `--static`; env wins over `package.ipe [rust] static`.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_TARGET` setting.
pub const TARGET: EnvKey = EnvKey::new(
    "IPE_TARGET",
    Doc {
        default: "unset (native)",
        purpose: "Cross-compilation target for `ipe dev build`/`dev run`: a triple, or \
                  `wasm`/`wasi` as shorthands. `ipe release build` accepts only a native \
                  triple here; its browser bundle is `web client`.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_WATCH_BLUEGREEN` setting.
pub const WATCH_BLUEGREEN: EnvKey = EnvKey::new(
    "IPE_WATCH_BLUEGREEN",
    Doc {
        default: "unset (on)",
        purpose: "Dev-loop blue-green swaps are ON by default: `ipe dev watch` holds the \
                  port behind a proxy and cuts over to the rebuilt binary without \
                  dropping the browser connection. Set to `0`/empty to force it off, \
                  or any other value to force it on; `IPE_WATCH_NO_BLUEGREEN` overrides \
                  either way. Dev-only; no effect on a release build.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_WATCH_NO_BLUEGREEN` setting.
pub const WATCH_NO_BLUEGREEN: EnvKey = EnvKey::new(
    "IPE_WATCH_NO_BLUEGREEN",
    Doc {
        default: "unset (blue-green on)",
        purpose: "Set to any non-empty value other than `0` to opt OUT of dev-loop \
                  blue-green swaps and restore the direct-bind, \
                  kill-old-then-spawn-new `ipe dev watch` path (a rebuild briefly drops \
                  the browser connection). Overrides `IPE_WATCH_BLUEGREEN`. Dev-only; \
                  no effect on a release build.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_WATCH_NO_HOT_APPEARANCE` setting.
pub const WATCH_NO_HOT_APPEARANCE: EnvKey = EnvKey::new(
    "IPE_WATCH_NO_HOT_APPEARANCE",
    Doc {
        default: "unset (hot-swap on)",
        purpose: "Set to any non-empty value other than `0` to opt OUT of dev-loop \
                  appearance hot-swap: `ipe dev watch` normally hot-swaps a style-literal \
                  edit into the running app without a rebuild. This restores the plain \
                  direct-literal emit, so an appearance edit triggers a full recompile. \
                  Dev-only; no effect on `ipe dev build` or a release build.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_WATCH_NO_INCREMENTAL` setting.
pub const WATCH_NO_INCREMENTAL: EnvKey = EnvKey::new(
    "IPE_WATCH_NO_INCREMENTAL",
    Doc {
        default: "unset (incremental on)",
        purpose: "Set to any non-empty value other than `0` to opt OUT of the \
                  dev-loop incremental rebuild path: `ipe dev watch` normally builds the \
                  emitted app with `CARGO_INCREMENTAL=1` and no rustc wrapper (so a \
                  machine-level sccache config cannot force non-incremental), which \
                  speeds the warm view/update-body edit loop and is \
                  behaviour-identical. This restores the machine's normal build \
                  configuration for the watch rebuild. Dev-only; no effect on \
                  `ipe dev build` or `ipe release build`.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_WATCH_TIMING` setting.
pub const WATCH_TIMING: EnvKey = EnvKey::new(
    "IPE_WATCH_TIMING",
    Doc {
        default: "unset (off)",
        purpose: "Set to `1` or `true` to print a per-phase `ipe dev watch` rebuild \
                  breakdown (emit, cargo, restart, reconnect) to stderr. Dev-loop \
                  instrumentation; has no effect outside `ipe dev watch`.",
        class: Class::Tunable,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_E2E` setting.
pub const E2E: EnvKey = EnvKey::new(
    "IPE_E2E",
    Doc {
        default: "unset (off)",
        purpose: "The test tier the end-to-end harness runs: unset runs none; `1` builds and runs the emitted projects.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_E2E_BUILD_TIMEOUT_SECS` setting.
pub const E2E_BUILD_TIMEOUT_SECS: EnvKey = EnvKey::new(
    "IPE_E2E_BUILD_TIMEOUT_SECS",
    Doc {
        default: "unset (the harness default)",
        purpose: "The end-to-end harness's fail-fast cap, in seconds, on one emitted-project build.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_E2E_BUILD_IDLE_SECS` setting.
pub const E2E_BUILD_IDLE_SECS: EnvKey = EnvKey::new(
    "IPE_E2E_BUILD_IDLE_SECS",
    Doc {
        default: "unset (the harness default)",
        purpose: "The end-to-end harness's cap, in seconds, on an emitted-project build that prints nothing.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_ORACLE_SHARED_TARGET` setting.
pub const ORACLE_SHARED_TARGET: EnvKey = EnvKey::new(
    "IPE_ORACLE_SHARED_TARGET",
    Doc {
        default: "unset",
        purpose: "The cargo target directory the oracle harness shares across its emitted builds.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_DOC_EXAMPLES_SHARD` setting.
pub const DOC_EXAMPLES_SHARD: EnvKey = EnvKey::new(
    "IPE_DOC_EXAMPLES_SHARD",
    Doc {
        default: "unset (every example)",
        purpose: "The slice of the doc-example gate one CI job judges.",
        class: Class::Harness,
        subsystem: Subsystem::Doc,
    },
);

/// The `IPE_TEST_RUN_KEY` setting.
pub const TEST_RUN_KEY: EnvKey = EnvKey::new(
    "IPE_TEST_RUN_KEY",
    Doc {
        default: "unset",
        purpose: "The run key `ipe test` hands the test runner crate it builds, read at that crate's compile time.",
        class: Class::Internal,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_UPGRADE_WRAPPED` setting.
pub const UPGRADE_WRAPPED: EnvKey = EnvKey::new(
    "IPE_UPGRADE_WRAPPED",
    Doc {
        default: "unset",
        purpose: "Set by `ipe upgrade` on the installer it spawns, so the installer leaves the failure banner to the wrapper.",
        class: Class::Internal,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_UPGRADE_TAG_FILE` setting.
pub const UPGRADE_TAG_FILE: EnvKey = EnvKey::new(
    "IPE_UPGRADE_TAG_FILE",
    Doc {
        default: "unset",
        purpose: "The file the installer `ipe upgrade` spawns writes the resolved release tag to.",
        class: Class::Internal,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_BLESS` setting.
pub const BLESS: EnvKey = EnvKey::new(
    "IPE_BLESS",
    Doc {
        default: "unset (off)",
        purpose: "Set by a developer to rewrite the expected-output files the snapshot tests compare against, instead of comparing.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_COVERAGE_BUILD_JOBS` setting.
pub const COVERAGE_BUILD_JOBS: EnvKey = EnvKey::new(
    "IPE_COVERAGE_BUILD_JOBS",
    Doc {
        default: "the host's parallelism, at most 8",
        purpose: "How many emitted projects the dynamic stdlib coverage test builds and runs at once.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_E2E_STATIC` setting.
pub const E2E_STATIC: EnvKey = EnvKey::new(
    "IPE_E2E_STATIC",
    Doc {
        default: "unset (off)",
        purpose: "Set to run the static-binary end-to-end tests, which need a static C toolchain.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_FUZZ_ITERS` setting.
pub const FUZZ_ITERS: EnvKey = EnvKey::new(
    "IPE_FUZZ_ITERS",
    Doc {
        default: "unset (a fixed-seed check run)",
        purpose: "How many random programs one fuzz-template run generates, at most 10000.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_FUZZ_SEED` setting.
pub const FUZZ_SEED: EnvKey = EnvKey::new(
    "IPE_FUZZ_SEED",
    Doc {
        default: "1234567",
        purpose: "The seed a fuzz-template run generates its programs from, to replay a run.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_HTTP_TEST_URL` setting.
pub const HTTP_TEST_URL: EnvKey = EnvKey::new(
    "IPE_HTTP_TEST_URL",
    Doc {
        default: "unset",
        purpose: "The local server URL the HTTP end-to-end tests hand the program under test.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_SMOKE_ASKPASS_USER` setting.
pub const SMOKE_ASKPASS_USER: EnvKey = EnvKey::new(
    "IPE_SMOKE_ASKPASS_USER",
    Doc {
        default: "unset",
        purpose: "The user name the registry smoke script hands its git askpass helper.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_SMOKE_TOKEN` setting.
pub const SMOKE_TOKEN: EnvKey = EnvKey::new(
    "IPE_SMOKE_TOKEN",
    Doc {
        default: "unset",
        purpose: "The publish token the registry smoke script publishes its probe packages with.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_TEST_PG_URL` setting.
pub const TEST_PG_URL: EnvKey = EnvKey::new(
    "IPE_TEST_PG_URL",
    Doc {
        default: "unset (tests skipped)",
        purpose: "The PostgreSQL URL the runtime's web-store tests run against.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// The `IPE_TEST_REDIS_URL` setting.
pub const TEST_REDIS_URL: EnvKey = EnvKey::new(
    "IPE_TEST_REDIS_URL",
    Doc {
        default: "unset (tests skipped)",
        purpose: "The Redis URL the runtime's web-store tests run against.",
        class: Class::Harness,
        subsystem: Subsystem::Build,
    },
);

/// Every toolchain variable.
pub const ENTRIES: &[EnvKey] = &[
    ALLOC,
    BIN,
    BLESS,
    BUILD_CACHE,
    BUILD_CACHE_DIR,
    CFREE,
    COVERAGE_BUILD_JOBS,
    DOC_EXAMPLES_SHARD,
    DOC_NO_OPEN,
    E2E,
    E2E_BUILD_IDLE_SECS,
    E2E_BUILD_TIMEOUT_SECS,
    E2E_STATIC,
    EMBED_APP,
    EMBED_PROFILE,
    EMIT_PACKAGE_NAME,
    EXHAUST_BUDGET,
    FFI_ALLOW_UNSANDBOXED,
    FFI_CPU_SECS,
    FFI_DBG,
    FFI_FD_CAP,
    FFI_INSPECTOR,
    FFI_OUT_CAP_MB,
    FFI_PROBE_DIR,
    FFI_PROC_CAP,
    FFI_RSS_MB,
    FFI_WALL_SECS,
    FFI_XC_LOAD,
    FFI_XC_SAVE,
    FUZZ_ITERS,
    FUZZ_SEED,
    HOME,
    HTTP_TEST_URL,
    INDEX_DIR,
    INSTALL_DIR,
    ORACLE_SHARED_TARGET,
    PUBLISH_SIGNING_KEY,
    REGISTRY_URL,
    RUNTIME_DIR,
    RUNTIME_VENDORED,
    SMOKE_ASKPASS_USER,
    SMOKE_TOKEN,
    SOLVER_BUDGET,
    STATIC,
    TARGET,
    TEST_PG_URL,
    TEST_REDIS_URL,
    TEST_RUN_KEY,
    UPGRADE_TAG_FILE,
    UPGRADE_WRAPPED,
    WATCH_BLUEGREEN,
    WATCH_NO_BLUEGREEN,
    WATCH_NO_HOT_APPEARANCE,
    WATCH_NO_INCREMENTAL,
    WATCH_TIMING,
];

/// A host variable no Ipê registry owns — Cargo's, rustup's, the XDG base
/// directories' — read by the toolchain under the name its owner gives it.
///
/// Declared here beside the `IPE_*` keys so every variable the toolchain reads
/// is named in this file; the reference does not document a host variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostKey(&'static str);

impl HostKey {
    /// The host variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }

    /// The UTF-8 value, read through [`crate::var`].
    ///
    /// # Errors
    ///
    /// `VarError::NotPresent` when unset, `VarError::NotUnicode` when the value
    /// is not UTF-8.
    pub fn var(self) -> Result<String, VarError> {
        crate::var(self.0)
    }

    /// The raw value, read through [`crate::var_os`].
    #[must_use]
    pub fn var_os(self) -> Option<OsString> {
        crate::var_os(self.0)
    }
}

/// Cargo's home directory.
pub const CARGO_HOME: HostKey = HostKey("CARGO_HOME");

/// The program Cargo runs every `rustc` through.
pub const RUSTC_WRAPPER: HostKey = HostKey("RUSTC_WRAPPER");

/// The environment form of Cargo's `build.rustc-wrapper` setting.
pub const CARGO_BUILD_RUSTC_WRAPPER: HostKey = HostKey("CARGO_BUILD_RUSTC_WRAPPER");

/// Cargo's build directory.
pub const CARGO_TARGET_DIR: HostKey = HostKey("CARGO_TARGET_DIR");

/// rustup's home directory.
pub const RUSTUP_HOME: HostKey = HostKey("RUSTUP_HOME");

/// The toolchain `rustup` runs, over any toolchain file.
pub const RUSTUP_TOOLCHAIN: HostKey = HostKey("RUSTUP_TOOLCHAIN");

/// Cargo's switch that forbids network access.
pub const CARGO_NET_OFFLINE: HostKey = HostKey("CARGO_NET_OFFLINE");

/// The XDG user configuration base directory.
pub const XDG_CONFIG_HOME: HostKey = HostKey("XDG_CONFIG_HOME");

/// The output directory Cargo hands a build script.
pub const OUT_DIR: HostKey = HostKey("OUT_DIR");

/// The flags Cargo passes every `rustc` run.
pub const RUSTFLAGS: HostKey = HostKey("RUSTFLAGS");

/// The separator-encoded form of [`RUSTFLAGS`] Cargo prefers.
pub const CARGO_ENCODED_RUSTFLAGS: HostKey = HostKey("CARGO_ENCODED_RUSTFLAGS");

/// Windows' 32-bit program directory, where the Visual Studio installer lives.
pub const PROGRAM_FILES_X86: HostKey = HostKey("ProgramFiles(x86)");

/// Set inside a Visual Studio developer environment.
pub const VC_INSTALL_DIR: HostKey = HostKey("VCINSTALLDIR");

/// The linker Cargo is told to use for `triple`
/// (`CARGO_TARGET_<TRIPLE>_LINKER`).
#[must_use]
pub fn cargo_target_linker(triple: &str) -> Option<OsString> {
    let triple = triple.to_ascii_uppercase().replace(['-', '.'], "_");
    crate::var_os(format!("CARGO_TARGET_{triple}_LINKER"))
}

/// Every host variable read under a fixed name.
pub const HOST_KEYS: &[HostKey] = &[
    CARGO_HOME,
    CARGO_TARGET_DIR,
    RUSTUP_HOME,
    RUSTUP_TOOLCHAIN,
    CARGO_NET_OFFLINE,
    XDG_CONFIG_HOME,
    OUT_DIR,
    RUSTFLAGS,
    CARGO_ENCODED_RUSTFLAGS,
    PROGRAM_FILES_X86,
    VC_INSTALL_DIR,
    RUSTC_WRAPPER,
    CARGO_BUILD_RUSTC_WRAPPER,
];

/// Whether no host key is an `IPE_` name or repeats a later one's name.
const fn host_well_formed(mut keys: &[HostKey]) -> bool {
    while let [key, rest @ ..] = keys {
        if let [b'I', b'P', b'E', b'_', ..] = key.0.as_bytes() {
            return false;
        }
        let mut later: &[HostKey] = rest;
        while let [other, more @ ..] = later {
            if same_name(key.0, other.0) {
                return false;
            }
            later = more;
        }
        keys = rest;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD when a host key takes an `IPE_` name (that variable belongs in `ENTRIES`) or two host keys repeat one [ledger #boundary]
const _: () = assert!(host_well_formed(HOST_KEYS));

/// The run-time path Cargo exports for the binary target `bin`
/// (`CARGO_BIN_EXE_<bin>`).
#[must_use]
pub fn cargo_bin_exe(bin: &str) -> Option<OsString> {
    crate::var_os(format!("CARGO_BIN_EXE_{bin}"))
}

/// A C-compiler override the `cc` crate honours: `CC`, `TARGET_CC`,
/// `CROSS_COMPILE`, or a per-target `CC_<triple>`.
///
/// Any other name reads as unset, so this reader never reaches a variable
/// outside that family.
#[must_use]
pub fn c_compiler_override(name: &str) -> Option<OsString> {
    let in_family = matches!(name, "CC" | "TARGET_CC" | "CROSS_COMPILE")
        || name
            .strip_prefix("CC_")
            .is_some_and(|triple| !triple.is_empty());
    if in_family { crate::var_os(name) } else { None }
}
