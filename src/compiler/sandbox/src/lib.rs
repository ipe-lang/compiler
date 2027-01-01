//! The isolation jail every untrusted-crate compile/inspect runs inside.
//!
//! `ipe add <crate>` compiles foreign code, and compiling Rust executes
//! foreign code (`build.rs`, proc-macros) — remote code execution gated only
//! by a crate name. This crate confines that RCE surface so the FFI
//! decode/emit core (`ipe_ffi`) stays process-capability-free:
//!
//! * **bubblewrap is the jail** — `/` read-only, one scoped writable tempdir,
//!   env scrubbed to an allowlist, fresh PID/UTS/IPC/cgroup namespaces,
//!   mandatory rlimit + wall-clock caps. The two-phase driver splits a
//!   network-on `FetchOnly` phase (trusted `cargo` only, no foreign code)
//!   from a `Denied` compile/introspect phase (fresh empty net namespace, no
//!   egress) where the foreign code runs.
//! * **Refusal is the default** (`IPE-F4410`) when bubblewrap is absent OR the
//!   `timeout`/`prlimit` cap helpers are absent — an uncapped jail is never
//!   built. The only override is `IPE_FFI_ALLOW_UNSANDBOXED=1`, which the
//!   driver must surface with a printed trust warning.
//!
//! There is no shell anywhere in this crate: every invocation is a direct
//! argv (`std::process::Command`), so the quoting/injection class does not
//! exist here.

use std::ffi::{OsStr, OsString};
use std::fmt;

use ipe_diagnostics::{Code, Diagnostic as SharedDiag, IPE_F4410, SandboxError};

pub use covers::{JailMounts, bind_exposing, path_covers};
pub use host_tool::{HostTool, ToolPath, ToolRefusal, UserProgramRefusal};
pub use mounts::{CanonicalPath, HomeMasks, JailPathError, MaskedDir};
pub use vcs_config::{
    ConfigFault, ConfigLimits, ConfigRefusal, ConfigRoots, ConfigSetting, Grants, Home, MAX_LINKS,
    MAX_MODULE_DEPTH, MAX_PATH_BYTES, MAX_PATH_COMPONENTS, MAX_WORDS, Named, Unprovable,
    scan as scan_vcs_config,
};
pub use vcs_metadata::{
    CarvePath, JailArm, MAX_CARVE_ENTRIES, MAX_DEPTH, MAX_HELD_NAME_BYTES, MAX_PIN_MOUNTS,
    MAX_WALK_ENTRIES, POINTER_CAP, PointerFault, VcsCarve, VcsKind, WalkCeiling, WalkLimits,
    WritableTree,
};

pub mod build_jail;
// Names the thread and process starts this crate's `clippy.toml` denies, so a
// stale path fails clippy instead of silently disabling its ban.
mod clippy_paths_resolve;
mod covers;
pub mod home;
pub mod host_env;
pub mod host_tool;
mod mounts;
pub mod run_jail;
pub mod scratch;
pub mod seccomp;
#[cfg(test)]
mod test_dir;
mod vcs_config;
mod vcs_keys;
mod vcs_metadata;

/// Why a jail could not be established or a jailed run failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxDefect {
    /// Bubblewrap is not available.
    NoIsolationMechanism,
    /// A mandatory cap helper (`timeout` / `prlimit`) is absent, so a
    /// jail with a wall clock and rlimits cannot be built — refuse rather
    /// than run untrusted code uncapped.
    CapsUnavailable {
        /// The helper names that were missing.
        missing: Vec<&'static str>,
    },
    /// The jailed process could not be spawned or awaited.
    Spawn {
        /// The program that failed to spawn.
        program: String,
        /// The rendered OS error.
        detail: String,
    },
    /// The jailed process produced more output than the configured cap.
    OutputCapExceeded {
        /// The configured cap in bytes.
        cap_bytes: u64,
    },
    /// A seccomp filter was requested but the `bwrap` token could not be found
    /// in the rendered argv, so `--seccomp` could not be attached. Running
    /// without the filter is fail-open, so the jail refuses instead.
    SeccompNotAttached,
    /// A path the jail would mount or hand to the payload could not be
    /// resolved, or a home it must mask is unknown.
    Path(JailPathError),
    /// The OS refused to start an output-drain thread. The child is killed
    /// and reaped before this is returned, so the jail is never left
    /// running.
    DrainThread(std::io::ErrorKind),
    /// The jail's process cap could not be proven to count only the jail's own
    /// tasks (see [`run_jail::prove`]).
    ProcCapUnproven(run_jail::RunJailDefect),
}

impl SandboxDefect {
    /// The stable taxonomy code (`IPE-F4410` for the whole family).
    #[must_use]
    pub const fn code(&self) -> Code {
        IPE_F4410
    }
}

impl From<SandboxDefect> for SandboxError {
    fn from(d: SandboxDefect) -> Self {
        let detail = match &d {
            SandboxDefect::NoIsolationMechanism => {
                "cannot establish an isolation jail (bwrap absent); refusing to compile \
                 an untrusted crate unsandboxed"
                    .to_owned()
            }
            SandboxDefect::CapsUnavailable { missing } => format!(
                "mandatory sandbox cap helper(s) absent ({}); refusing to run untrusted code \
                 without a wall clock and rlimits — install coreutils (timeout) and util-linux \
                 (prlimit)",
                missing.join(", ")
            ),
            SandboxDefect::Spawn { program, detail } => {
                format!("failed to run the jailed process `{program}`: {detail}")
            }
            SandboxDefect::OutputCapExceeded { cap_bytes } => {
                format!("the jailed process exceeded the {cap_bytes}-byte output cap")
            }
            SandboxDefect::SeccompNotAttached => {
                "could not attach the seccomp filter to the jail (bwrap token absent from \
                 the rendered argv); refusing to run untrusted code without its syscall filter"
                    .to_owned()
            }
            SandboxDefect::Path(e) => e.to_string(),
            SandboxDefect::DrainThread(kind) => format!(
                "the OS refused to start an output-drain thread ({kind}); the jailed process \
                 was killed and reaped"
            ),
            SandboxDefect::ProcCapUnproven(defect) => defect.detail(),
        };
        Self::BuildJail {
            detail: detail.into(),
        }
    }
}

impl From<SandboxDefect> for SharedDiag {
    fn from(d: SandboxDefect) -> Self {
        Self::Sandbox {
            msg: SandboxError::from(d),
        }
    }
}

impl fmt::Display for SandboxDefect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shared: SharedDiag = self.clone().into();
        f.write_str(&ipe_diagnostics::render(&shared, "", ""))
    }
}

impl std::error::Error for SandboxDefect {}

// ── capability probe ────────────────────────────────────────────────────────

/// The host tools the jail is built from. `timeout` and `prlimit` are
/// mandatory: an uncapped jail is never constructed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capabilities {
    /// `bwrap` (bubblewrap) — the jail.
    pub bwrap: Option<ToolPath>,
    /// `prlimit` — resource caps (mandatory).
    pub prlimit: Option<ToolPath>,
    /// `timeout` — the wall clock (mandatory).
    pub timeout: Option<ToolPath>,
}

/// Probe `PATH` for the jail tools.
///
/// Only an absolute `PATH` entry can supply a tool ([`host_tool::resolve`]):
/// a jail primitive planted in the working directory never runs.
#[must_use]
pub fn probe() -> Capabilities {
    ipe_env::var_os("PATH").map_or_else(Capabilities::default, |path| probe_in(&path))
}

/// Probe the `PATH` value `path_var` for the jail tools.
fn probe_in(path_var: &OsStr) -> Capabilities {
    let find = |tool| host_tool::resolve_in(path_var, tool, ipe_path_core::HOST).ok();
    Capabilities {
        bwrap: find(HostTool::Bwrap),
        prlimit: find(HostTool::Prlimit),
        timeout: find(HostTool::Timeout),
    }
}

/// The mandatory cap helpers this host is missing (empty ⇒ all present).
#[must_use]
pub fn missing_caps(caps: &Capabilities) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if caps.timeout.is_none() {
        missing.push(HostTool::Timeout.name());
    }
    if caps.prlimit.is_none() {
        missing.push(HostTool::Prlimit.name());
    }
    missing
}

/// The isolation mechanism selected for a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mechanism {
    /// Bubblewrap — fails closed by itself.
    Bwrap(ToolPath),
    /// Bubblewrap is not available: refuse (`IPE-F4410`).
    Refused,
}

/// Select the isolation mechanism (bubblewrap-or-refuse).
#[must_use]
pub fn select_mechanism(caps: &Capabilities) -> Mechanism {
    caps.bwrap
        .clone()
        .map_or(Mechanism::Refused, Mechanism::Bwrap)
}

/// Whether the operator explicitly opted into unsandboxed execution. The
/// driver MUST print a trust warning when honouring this.
#[must_use]
pub fn unsandboxed_override_set() -> bool {
    ipe_env::registry::FFI_ALLOW_UNSANDBOXED
        .var_os()
        .is_some_and(|v| v == "1")
}

// ── jail specification ──────────────────────────────────────────────────────

/// Network posture of one jailed phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPolicy {
    /// Compile / introspect: a NEW empty net namespace — no egress.
    Denied,
    /// The explicit fetch phase: network stays on; every other control
    /// (read-only `/`, scrubbed env, caps) still applies.
    FetchOnly,
}

/// Resource caps for one jailed invocation (env-overridable by the driver,
/// which prints a warning when it does).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Address-space cap in bytes.
    pub rss_bytes: u64,
    /// CPU-seconds cap.
    pub cpu_secs: u64,
    /// Wall-clock cap in seconds (enforced by `timeout`).
    pub wall_secs: u64,
    /// Open-file-descriptor cap.
    pub fd_cap: u64,
    /// Process-count cap.
    pub proc_cap: run_jail::ProcCap,
    /// Maximum bytes read from the jailed process's stdout.
    pub out_cap_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        // Calibrated so ONE large generated SDK crate can be inspected
        // sandboxed without any override: a crate like `async-stripe-shared`
        // (thousands of generated types) builds its whole dependency closure
        // and then rustdoc-expands under one jailed process, whose peak
        // virtual-address-space and wall-clock exceed the caps a small crate
        // needs. The install driver CHUNKS a multi-crate manifest into one
        // jailed process PER crate, so these caps bound a single crate's
        // inspection, not a whole SDK's — a runaway build script is still
        // killed, just at a ceiling a real SDK crate does not hit.
        Self {
            // Address-space (rlimit AS), not resident memory: rustdoc on a huge
            // crate maps far more virtual space than it makes resident, so the
            // 4 GiB AS cap SIGKILLs it while its resident set stays a few hundred
            // MiB. 10 GiB clears that (verified against `async-stripe-shared`)
            // while keeping resident use far below the host memory guard.
            rss_bytes: 10 * 1024 * 1024 * 1024,
            cpu_secs: 900,
            wall_secs: 900,
            fd_cap: 256,
            proc_cap: run_jail::ProcCap::DEFAULT,
            out_cap_bytes: 256 * 1024 * 1024,
        }
    }
}

/// One jailed invocation: where it may write, what it may see, how big it
/// may grow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailSpec {
    /// Network posture for this phase.
    pub network: NetworkPolicy,
    /// The per-invocation scoped tempdir — the ONLY writable mount, the
    /// working directory, and `TMPDIR`.
    pub scoped_tmp: CanonicalPath,
    /// Pre-fetched crate sources, bound read-only (compile jail).
    pub registry_cache: Option<CanonicalPath>,
    /// The pinned nightly toolchain name exported as `RUSTUP_TOOLCHAIN`.
    pub toolchain: Option<String>,
    /// Toolchain directories re-bound read-only through the home masks (a
    /// rustup install lives under the invoking user's home, which the masks
    /// would otherwise hide). Read-only: the payload can execute the toolchain
    /// but never mutate it.
    pub toolchain_ro_binds: Vec<CanonicalPath>,
    /// The invoker's homes, masked wherever they live; below them only the
    /// binds of this spec stay visible.
    pub homes: HomeMasks,
    /// Directories prepended to the jail's `PATH` (toolchain `bin` dirs),
    /// each also bound read-only.
    pub path_prepend: Vec<CanonicalPath>,
    /// The rustup root exported as `RUSTUP_HOME` (the env is scrubbed, so the
    /// proxy binaries cannot discover it from `$HOME`), also bound read-only.
    pub rustup_home: Option<CanonicalPath>,
    /// Resource caps.
    pub limits: ResourceLimits,
}

/// The full jail argv for one payload: `timeout … bwrap … prlimit … payload`.
///
/// Pure — no process is spawned — so the exact isolation surface is
/// unit-testable. The env is scrubbed with `--clearenv`; only the fixed
/// allowlist re-enters. There is NO shell token anywhere in the result.
///
/// `prlimit` and `timeout` are non-optional: an argv that omits the wall
/// clock or the rlimits is unrepresentable, so untrusted code can never run
/// uncapped. A host missing either helper is refused upstream
/// ([`missing_caps`]) before this is reached. `scope` carries the `bwrap` and
/// `prlimit` the argv names, proven to jail with a process cap that counts
/// only the jail's own tasks.
///
/// # Errors
/// Any error of [`mounts::push_mounts`].
fn bwrap_argv(
    scope: &run_jail::NprocScope,
    timeout: &ToolPath,
    spec: &JailSpec,
    payload: &[OsString],
) -> Result<Vec<OsString>, JailPathError> {
    let tools = scope.tools();
    // The wall clock wraps everything: `timeout --kill-after=5s <wall> bwrap …`.
    let mut argv: Vec<OsString> = vec![
        timeout.clone().into(),
        "--kill-after=5s".into(),
        spec.limits.wall_secs.to_string().into(),
        tools.bwrap.clone().into(),
    ];
    if spec.network == NetworkPolicy::Denied {
        argv.push("--unshare-net".into());
    }
    // The user namespace is requested explicitly: the `--nproc` cap counts per
    // namespace only inside it.
    for flag in [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-uts",
        "--unshare-ipc",
        "--unshare-cgroup",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ] {
        argv.push(flag.into());
    }
    argv.push("--ro-bind".into());
    argv.push("/".into());
    argv.push("/".into());
    // Fresh proc mask AFTER the ro-bind of root, same ordering as the run jail.
    // `--ro-bind / /` exposes the host `/proc` (leaks sibling env via
    // `/proc/<pid>/environ`, defeating `--clearenv`, and is a user-namespace
    // escape lever); `--proc /proc` masks it with a fresh minimal procfs.
    // bwrap applies mount ops in argv order, so proc-after-robind wins.
    argv.push("--proc".into());
    argv.push("/proc".into());
    // A fresh minimal devtmpfs: the ro-bound host `/dev` nodes carry no device
    // permissions inside the user namespace, so `/dev/null` opens fail EACCES
    // — which cargo hits when wiring child stdio.
    argv.push("--dev".into());
    argv.push("/dev".into());
    // Mask the homes and `/tmp`, then re-expose the crate sources and the
    // toolchain read-only and the scoped tempdir writable. Every path the
    // payload is handed below (`PATH`, `RUSTUP_HOME`, `--chdir`, `TMPDIR`) is
    // one of these bound values, so none names a masked location.
    let mut binds: Vec<mounts::Bind<'_>> = Vec::new();
    binds.extend(spec.registry_cache.iter().map(mounts::Bind::ReadOnly));
    binds.extend(spec.toolchain_ro_binds.iter().map(mounts::Bind::ReadOnly));
    binds.extend(spec.path_prepend.iter().map(mounts::Bind::ReadOnly));
    binds.extend(spec.rustup_home.iter().map(mounts::Bind::ReadOnly));
    binds.push(mounts::Bind::ReadWrite(&spec.scoped_tmp));
    mounts::push_mounts(&mut argv, &spec.homes, &binds)?;
    let scoped_tmp = spec.scoped_tmp.as_path();
    argv.push("--chdir".into());
    argv.push(scoped_tmp.into());
    let cargo_home = scoped_tmp.join("cargo-home");
    let mut path_value = String::new();
    for dir in &spec.path_prepend {
        path_value.push_str(&dir.as_path().to_string_lossy());
        path_value.push(':');
    }
    path_value.push_str("/usr/bin:/bin");
    let mut setenvs: Vec<(&str, OsString)> = Vec::new();
    // The fetch phase must reach the registry; every compile/introspect
    // phase stays offline.
    if spec.network == NetworkPolicy::Denied {
        setenvs.push(("CARGO_NET_OFFLINE", "1".into()));
    }
    setenvs.push(("CARGO_HOME", cargo_home.into()));
    setenvs.push(("PATH", path_value.into()));
    setenvs.push(("TMPDIR", scoped_tmp.into()));
    for (key, value) in setenvs {
        argv.push("--setenv".into());
        argv.push(key.into());
        argv.push(value);
    }
    if let Some(tc) = &spec.toolchain {
        argv.push("--setenv".into());
        argv.push("RUSTUP_TOOLCHAIN".into());
        argv.push(tc.into());
    }
    if let Some(rustup_home) = &spec.rustup_home {
        argv.push("--setenv".into());
        argv.push("RUSTUP_HOME".into());
        argv.push(rustup_home.as_path().into());
    }
    argv.push("--".into());
    argv.push(tools.prlimit.clone().into());
    argv.push(format!("--as={}", spec.limits.rss_bytes).into());
    argv.push(format!("--cpu={}", spec.limits.cpu_secs).into());
    argv.push(format!("--nofile={}", spec.limits.fd_cap).into());
    argv.push(format!("--nproc={}", spec.limits.proc_cap).into());
    argv.push(format!("--fsize={}", spec.limits.out_cap_bytes).into());
    argv.push("--".into());
    argv.extend(payload.iter().cloned());
    Ok(argv)
}

// ── jailed execution ────────────────────────────────────────────────────────

/// Output of a jailed run, with stdout bounded by the configured cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailedOutput {
    /// Exit status code (`None` when killed by a signal / the wall clock).
    pub status: Option<i32>,
    /// Captured stdout, at most `out_cap_bytes`.
    pub stdout: Vec<u8>,
    /// Captured stderr, bounded by the same cap.
    pub stderr: Vec<u8>,
}

/// Run `payload` inside the bubblewrap jail described by `spec`.
///
/// The payload runs under the seccomp program with `subprocess` granted (an
/// inspection runs cargo, rustc and the linker): every escape primitive and
/// every namespace-creating syscall is refused, process creation is not.
///
/// Stdout is read with a hard byte cap — a 76k-symbol crate must not OOM
/// the host; exceeding the cap is a defect, not a truncation.
///
/// # Errors
///
/// [`SandboxDefect::NoIsolationMechanism`] or [`SandboxDefect::CapsUnavailable`]
/// when a jail tool is absent, or when no seccomp filter can be built for this
/// architecture (fail-closed); [`SandboxDefect::ProcCapUnproven`] when the
/// process cap cannot be proven to count only the jail;
/// [`SandboxDefect::Spawn`] when the jail cannot start;
/// [`SandboxDefect::OutputCapExceeded`] when the payload out-talks the cap.
pub fn run_in_bwrap_jail(
    caps: &Capabilities,
    spec: &JailSpec,
    payload: &[OsString],
) -> Result<JailedOutput, SandboxDefect> {
    run_in_filtered_bwrap_jail(caps, spec, payload, true)
}

/// The jail tools `caps` names, proven to jail with a process cap that counts
/// only the jail's own tasks, and the `timeout` that wraps every jail.
///
/// # Errors
/// [`SandboxDefect::NoIsolationMechanism`] without `bwrap`;
/// [`SandboxDefect::CapsUnavailable`] without `prlimit` or `timeout`;
/// [`SandboxDefect::ProcCapUnproven`] when the proof is refused.
fn proven_scope(caps: &Capabilities) -> Result<(run_jail::NprocScope, &ToolPath), SandboxDefect> {
    let Some(bwrap) = &caps.bwrap else {
        return Err(SandboxDefect::NoIsolationMechanism);
    };
    // Mandatory caps: refuse before building an argv rather than run an
    // uncapped jail. `bwrap_argv`'s non-optional params make this the only
    // way to reach it, so an uncapped jail is unrepresentable.
    let (Some(prlimit), Some(timeout)) = (&caps.prlimit, &caps.timeout) else {
        return Err(SandboxDefect::CapsUnavailable {
            missing: missing_caps(caps),
        });
    };
    let tools = run_jail::RunJailTools::Bwrap(run_jail::BwrapTools {
        bwrap: bwrap.clone(),
        prlimit: prlimit.clone(),
        timeout: Some(timeout.clone()),
    });
    let scope = run_jail::prove(&tools).map_err(SandboxDefect::ProcCapUnproven)?;
    Ok((scope, timeout))
}

/// Run `payload` in the bubblewrap jail under a subprocess-deny seccomp filter.
///
/// The filter denies the subprocess syscalls (`fork`/`vfork`/process-`clone`,
/// with thread-`clone` still allowed; `clone3` is refused with `ENOSYS` so every
/// task creation goes through the inspectable `clone`) — the same
/// [`seccomp::subprocess_deny_program`] the run jail installs, so the two paths
/// cannot drift.
///
/// This is the run posture for untrusted *program execution* (as opposed to a
/// build, which legitimately spawns rustc + a linker). The security boundary a
/// child cannot cross is still the bubblewrap namespace itself — the caller
/// relies on `--unshare-net`, the read-only root, and the `prlimit` caps to
/// confine every task to the parent's capability set. A fork bomb is bounded by
/// the `--nproc` cap, which [`run_jail::NprocScope`] proves counts only the
/// jail's own user namespace, by the pid namespace that keeps every task the
/// jail starts inside the jail, and by the wall clock.
///
/// Fail-closed: on any architecture with no compilable filter (neither `x86_64`
/// nor `aarch64`) this REFUSES rather than running the payload unfiltered.
///
/// # Errors
///
/// [`SandboxDefect::NoIsolationMechanism`] when no seccomp filter can be built for
/// this architecture (fail-closed); otherwise as [`run_in_bwrap_jail`].
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn run_in_bwrap_jail_deny_subprocess(
    caps: &Capabilities,
    spec: &JailSpec,
    payload: &[OsString],
) -> Result<JailedOutput, SandboxDefect> {
    // `allow_subprocess = false` ⇒ the fork/process-clone family is denied.
    run_in_filtered_bwrap_jail(caps, spec, payload, false)
}

/// Prove the jail scope, then run `payload` under the seccomp program for
/// `allow_subprocess`.
///
/// The one body both public bubblewrap entry points share, so no payload jail
/// can run without its filter.
///
/// # Errors
///
/// As [`run_in_bwrap_jail`].
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run_in_filtered_bwrap_jail(
    caps: &Capabilities,
    spec: &JailSpec,
    payload: &[OsString],
    allow_subprocess: bool,
) -> Result<JailedOutput, SandboxDefect> {
    let (scope, timeout) = proven_scope(caps)?;
    let Some(program) = seccomp::subprocess_deny_program(allow_subprocess) else {
        // No filter can be compiled here — refuse rather than run unfiltered.
        return Err(SandboxDefect::NoIsolationMechanism);
    };
    let owned = run_jail::write_seccomp_memfd(&program).map_err(|d| SandboxDefect::Spawn {
        program: "seccomp".to_owned(),
        detail: d.to_string(),
    })?;
    // The launch hands bwrap stdio and this sealed filter alone. Its parent copy
    // stays close-on-exec, so no sibling child inherits it, and closes when the
    // spawn returns, so this long-lived process leaks no descriptor per run.
    let launch = owned
        .launch(|fd| bwrap_argv_with_seccomp(&scope, timeout, spec, payload, &fd))
        .map_err(|refusal| match refusal {
            run_jail::LaunchRefusal::Render(defect) => defect,
            run_jail::LaunchRefusal::Handoff(defect) => SandboxDefect::Spawn {
                program: "bwrap".to_owned(),
                detail: defect.to_string(),
            },
        })?;
    run_bwrap(launch, spec.limits.out_cap_bytes)
}

/// Refuse every bubblewrap payload jail on a target with no seccomp filter.
///
/// The scope is still proven first, so a host missing a jail tool reports
/// that tool; with every tool present the refusal is
/// [`SandboxDefect::NoIsolationMechanism`] — a payload never runs unfiltered.
///
/// # Errors
///
/// As [`run_in_bwrap_jail`]; never `Ok`.
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn run_in_filtered_bwrap_jail(
    caps: &Capabilities,
    _spec: &JailSpec,
    _payload: &[OsString],
    _allow_subprocess: bool,
) -> Result<JailedOutput, SandboxDefect> {
    proven_scope(caps)?;
    Err(SandboxDefect::NoIsolationMechanism)
}

/// The shared spawn+drain core for every bubblewrap payload jail: start
/// `launch` through the runtime descriptor floor with stdin from `/dev/null`,
/// then drain its piped output under `cap`.
///
/// Reached only through the seccomp-carrying jail, which exists only where a
/// filter can be compiled.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run_bwrap(launch: run_jail::JailLaunch, cap: u64) -> Result<JailedOutput, SandboxDefect> {
    let program = launch.program().to_owned();
    let child = launch
        .spawn(std::process::Stdio::piped(), std::process::Stdio::piped())
        .map_err(|defect| SandboxDefect::Spawn {
            program: program.to_string_lossy().into_owned(),
            detail: defect.to_string(),
        })?;
    drain_and_reap(child, cap, &program)
}

/// Which jailed stream a drain thread read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stream {
    Stdout,
    Stderr,
}

/// One drain thread's report: which stream it read and the bounded outcome.
struct DrainOutcome {
    stream: Stream,
    result: Result<Option<Vec<u8>>, std::io::Error>,
}

/// Drain both pipes under the byte cap, killing the child the instant the cap
/// is breached, then reap it.
///
/// Stdout and stderr are read CONCURRENTLY: a payload that fills the stderr
/// pipe while stdout stays open (or vice-versa) would wedge a sequential
/// reader. Each stream is read in its own thread, and every thread reports
/// through one channel so the parent reacts to whichever finishes first rather
/// than blocking on a fixed join order.
// Reached only through the seccomp-carrying jail, which exists only where a
// filter can be compiled; elsewhere nothing calls it.
#[cfg_attr(
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn drain_and_reap(
    mut child: std::process::Child,
    cap: u64,
    program: &std::ffi::OsStr,
) -> Result<JailedOutput, SandboxDefect> {
    let spawn_err = |e: std::io::Error| SandboxDefect::Spawn {
        program: program.to_string_lossy().into_owned(),
        detail: e.to_string(),
    };
    let out_handle = child.stdout.take();
    let err_handle = child.stderr.take();
    let (tx, rx) = std::sync::mpsc::channel::<DrainOutcome>();
    let out_tx = tx.clone();
    // A refused drain thread must not leave the jailed child running
    // unwatched: kill and reap it before returning the typed refusal.
    let out_thread = match std::thread::Builder::new()
        .name("ipe-jail-drain-stdout".to_owned())
        .spawn(move || {
            let _ = out_tx.send(DrainOutcome {
                stream: Stream::Stdout,
                result: read_bounded(out_handle, cap),
            });
        }) {
        Ok(handle) => handle,
        Err(e) => {
            let kind = e.kind();
            let _ = child.kill();
            let _ = child.wait();
            return Err(SandboxDefect::DrainThread(kind));
        }
    };
    let err_thread = match std::thread::Builder::new()
        .name("ipe-jail-drain-stderr".to_owned())
        .spawn(move || {
            let _ = tx.send(DrainOutcome {
                stream: Stream::Stderr,
                result: read_bounded(err_handle, cap),
            });
        }) {
        Ok(handle) => handle,
        Err(e) => {
            let kind = e.kind();
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            return Err(SandboxDefect::DrainThread(kind));
        }
    };
    let join_err = || SandboxDefect::Spawn {
        program: program.to_string_lossy().into_owned(),
        detail: "output-drain thread panicked".to_owned(),
    };
    let mut stdout: Option<Vec<u8>> = None;
    let mut stderr: Option<Vec<u8>> = None;
    let mut cap_exceeded = false;
    let mut read_error: Option<std::io::Error> = None;
    // Both drain threads always report exactly once, so two receives drain the
    // channel. The verdict is decided the instant the cap is breached, so kill
    // the jail on the FIRST cap breach or read error rather than waiting for
    // the still-running child to exit on its own or hit the wall clock.
    // Killing the direct child (the `timeout` wrapper) tears the whole jail
    // down through bwrap's `--die-with-parent`, which unblocks the other
    // reader (its pipe closes) and lets `child.wait()` reap promptly.
    for _ in 0..2 {
        let outcome = match rx.recv() {
            Ok(outcome) => outcome,
            // Each thread sends before returning, so a closed channel means
            // both reports are in; stop rather than block forever.
            Err(std::sync::mpsc::RecvError) => break,
        };
        match outcome.result {
            Ok(Some(bytes)) => match outcome.stream {
                Stream::Stdout => stdout = Some(bytes),
                Stream::Stderr => stderr = Some(bytes),
            },
            Ok(None) => {
                cap_exceeded = true;
                let _ = child.kill();
            }
            Err(e) => {
                read_error = Some(e);
                let _ = child.kill();
            }
        }
    }
    out_thread.join().map_err(|_| join_err())?;
    err_thread.join().map_err(|_| join_err())?;
    let status = child.wait().map_err(spawn_err)?;
    if let Some(e) = read_error {
        return Err(spawn_err(e));
    }
    if cap_exceeded {
        return Err(SandboxDefect::OutputCapExceeded { cap_bytes: cap });
    }
    match (stdout, stderr) {
        (Some(out), Some(err)) => Ok(JailedOutput {
            status: status.code(),
            stdout: out,
            stderr: err,
        }),
        // Unreachable: with no cap breach and no read error each stream yields
        // `Ok(Some(_))`, so both are populated. Fail closed on the cap defect
        // rather than fabricate an empty-output success.
        _ => Err(SandboxDefect::OutputCapExceeded { cap_bytes: cap }),
    }
}

/// [`bwrap_argv`] with the `--seccomp <fd>` flag injected immediately after
/// the `bwrap` program token (bwrap reads the filter from the inherited fd).
///
/// The fd is not optional: a payload jail argv without its filter is
/// unrepresentable. When the `bwrap` token cannot be located in the rendered
/// argv, the seccomp flag cannot be attached to bwrap — dropping it would run
/// the payload without its syscall filter (fail-open). The refusal here keeps
/// the seccomp guarantee: no filter, no run.
// Reached only through the seccomp-carrying jail, which exists only where a
// filter can be compiled; elsewhere nothing calls it.
#[cfg_attr(
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn bwrap_argv_with_seccomp<'fd>(
    scope: &run_jail::NprocScope,
    timeout: &ToolPath,
    spec: &JailSpec,
    payload: &[OsString],
    fd: &run_jail::SeccompFdNumber<'fd>,
) -> Result<run_jail::JailArgv<'fd>, SandboxDefect> {
    let mut argv = run_jail::JailArgv::fd_free(
        bwrap_argv(scope, timeout, spec, payload).map_err(SandboxDefect::Path)?,
    );
    // The argv is `timeout … <wall> bwrap …`; insert `--seccomp <fd>` right after
    // the `bwrap` token so it is a bwrap option, not a timeout one.
    let bwrap = scope.tools().bwrap.as_path().into_os_string();
    if !argv.attach_seccomp_after(&bwrap, fd) {
        return Err(SandboxDefect::SeccompNotAttached);
    }
    Ok(argv)
}

/// Read a stream up to `cap` bytes; `Ok(None)` when the stream exceeds it.
fn read_bounded<R: std::io::Read>(
    stream: Option<R>,
    cap: u64,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    use std::io::Read;
    let Some(stream) = stream else {
        return Ok(Some(Vec::new()));
    };
    let mut buf = Vec::new();
    // Take one extra byte: reaching it proves the cap was exceeded.
    stream.take(cap.saturating_add(1)).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > cap {
        return Ok(None);
    }
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn spec() -> JailSpec {
        JailSpec {
            network: NetworkPolicy::Denied,
            scoped_tmp: CanonicalPath::assumed("/work/tmp-1"),
            registry_cache: Some(CanonicalPath::assumed("/work/registry")),
            toolchain: Some("nightly-2026-01-01".to_owned()),
            toolchain_ro_binds: Vec::new(),
            path_prepend: Vec::new(),
            rustup_home: None,
            homes: HomeMasks::unmasked(),
            limits: ResourceLimits::default(),
        }
    }

    /// The tool assumed under the absolute directory `dir`.
    fn tool(dir: &str, tool: HostTool) -> ToolPath {
        ToolPath::assumed(Path::new(dir), tool).expect("an absolute test directory")
    }

    /// A proof over the `bwrap` in `bwrap_dir` and the system `prlimit`, for
    /// argv-rendering tests.
    fn scope_of(bwrap_dir: &str) -> run_jail::NprocScope {
        run_jail::NprocScope::for_test(run_jail::BwrapTools {
            bwrap: tool(bwrap_dir, HostTool::Bwrap),
            prlimit: tool("/usr/bin", HostTool::Prlimit),
            timeout: None,
        })
    }

    /// The system `timeout`, assumed.
    fn timeout() -> ToolPath {
        tool("/usr/bin", HostTool::Timeout)
    }

    fn rendered_argv(spec: &JailSpec) -> Vec<String> {
        let payload: Vec<OsString> = vec!["ipe-ffi-inspector".into(), "semver".into()];
        bwrap_argv(&scope_of("/usr/bin"), &timeout(), spec, &payload)
            .expect("the argv builds")
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn jail_argv_denies_network_scrubs_env_and_bounds_resources() {
        let argv = rendered_argv(&spec());
        let joined = argv.join(" ");
        // Wall clock wraps everything.
        assert!(joined.starts_with("/usr/bin/timeout --kill-after=5s 900 /usr/bin/bwrap"));
        // Network denied, namespaces fresh, tty detached, env scrubbed.
        for flag in [
            "--unshare-net",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-ipc",
            "--unshare-cgroup",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
        ] {
            assert!(argv.contains(&flag.to_owned()), "missing {flag}: {joined}");
        }
        // Read-only root; tmpfs over every home; one writable mount.
        assert!(joined.contains("--ro-bind / /"), "{joined}");
        assert!(joined.contains("--tmpfs /home"), "{joined}");
        assert!(
            joined.contains("--ro-bind /work/registry /work/registry"),
            "{joined}"
        );
        assert!(
            joined.contains("--bind /work/tmp-1 /work/tmp-1"),
            "{joined}"
        );
        assert!(joined.contains("--chdir /work/tmp-1"), "{joined}");
        // Env allowlist only — offline cargo, scoped CARGO_HOME, fixed PATH.
        assert!(joined.contains("--setenv CARGO_NET_OFFLINE 1"), "{joined}");
        assert!(
            joined.contains("--setenv CARGO_HOME /work/tmp-1/cargo-home"),
            "{joined}"
        );
        assert!(joined.contains("--setenv PATH /usr/bin:/bin"), "{joined}");
        assert!(
            joined.contains("--setenv RUSTUP_TOOLCHAIN nightly-2026-01-01"),
            "{joined}"
        );
        // Resource caps via prlimit, then the payload with NO shell.
        assert!(
            joined.contains(
                "-- /usr/bin/prlimit --as=10737418240 --cpu=900 --nofile=256 --nproc=512"
            ),
            "{joined}"
        );
        assert!(joined.ends_with("-- ipe-ffi-inspector semver"), "{joined}");
        assert!(!joined.contains("sh -c"), "{joined}");
    }

    #[test]
    fn jail_argv_masks_the_invoker_homes_and_rebinds_only_the_toolchain() {
        let base_dir = crate::test_dir::TestDir::new("jail-homes").expect("test dir");
        let base = base_dir.path();
        let cargo_home = base.join("cargo");
        let user_home = base.join("user");
        std::fs::create_dir_all(cargo_home.join("bin")).expect("cargo home");
        std::fs::create_dir_all(&user_home).expect("user home");
        let cargo_home = std::fs::canonicalize(&cargo_home).expect("canonical cargo home");
        let user_home = std::fs::canonicalize(&user_home).expect("canonical user home");
        let bin = cargo_home.join("bin");
        let jail = JailSpec {
            // A whole-cargo-home bind must not survive the mask.
            toolchain_ro_binds: vec![
                CanonicalPath::resolve(&bin).expect("canonical bin"),
                CanonicalPath::resolve(&cargo_home).expect("canonical cargo home"),
            ],
            homes: HomeMasks::resolve(
                Ok(&crate::home::test_home(&user_home)),
                Some(&crate::home::test_tool_home(&cargo_home)),
            )
            .expect("homes"),
            ..spec()
        };
        let argv = rendered_argv(&jail);
        assert_eq!(mounts::bind_after_covered_mask(&argv), None, "{argv:?}");
        let at = |window: &[&str]| {
            argv.windows(window.len())
                .position(|w| w.iter().zip(window).all(|(a, b)| a == b))
        };
        let cargo = cargo_home.to_string_lossy().into_owned();
        let user = user_home.to_string_lossy().into_owned();
        let bin = bin.to_string_lossy().into_owned();
        let mask = at(&["--tmpfs", &cargo]).expect("cargo home masked");
        let rebind = at(&["--ro-bind", &bin, &bin]).expect("cargo bin re-bound");
        assert!(rebind > mask, "{argv:?}");
        assert!(
            at(&["--tmpfs", &user]).is_some(),
            "user home masked: {argv:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn every_path_handed_to_the_payload_is_a_bound_path() {
        // A symlinked rustup home, toolchain bin, and scoped tempdir: the
        // payload must be told the path the jail binds, never the link.
        let base_dir = crate::test_dir::TestDir::new("jail-symlinks").expect("test dir");
        let base = base_dir.path();
        let real = base.join("real");
        let links = base.join("links");
        for dir in ["rustup", "bin", "tmp"] {
            std::fs::create_dir_all(real.join(dir)).expect("real dir");
        }
        std::fs::create_dir_all(&links).expect("links dir");
        for dir in ["rustup", "bin", "tmp"] {
            let link = links.join(dir);
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(real.join(dir), &link).expect("symlink");
        }
        let resolve = |dir: &str| CanonicalPath::resolve(&links.join(dir)).expect("resolve link");
        let jail = JailSpec {
            scoped_tmp: resolve("tmp"),
            rustup_home: Some(resolve("rustup")),
            path_prepend: vec![resolve("bin")],
            ..spec()
        };
        let argv = rendered_argv(&jail);
        let bound: Vec<&str> = argv
            .windows(3)
            .filter_map(|w| match w {
                [flag, from, to] if (flag == "--ro-bind" || flag == "--bind") && from == to => {
                    Some(from.as_str())
                }
                _ => None,
            })
            .collect();
        let value_after = |flag: &[&str]| {
            argv.windows(flag.len() + 1)
                .find(|w| w.iter().zip(flag).all(|(a, b)| a == b))
                .and_then(|w| w.last())
                .cloned()
                .expect("flag present")
        };
        let real = std::fs::canonicalize(&real).expect("canonical real");
        let expect = |dir: &str| real.join(dir).to_string_lossy().into_owned();
        let rustup = value_after(&["--setenv", "RUSTUP_HOME"]);
        let chdir = value_after(&["--chdir"]);
        let tmpdir = value_after(&["--setenv", "TMPDIR"]);
        let path = value_after(&["--setenv", "PATH"]);
        let first_path = path.split(':').next().expect("PATH entry").to_owned();
        assert_eq!(rustup, expect("rustup"), "{argv:?}");
        assert_eq!(chdir, expect("tmp"), "{argv:?}");
        assert_eq!(tmpdir, expect("tmp"), "{argv:?}");
        assert_eq!(first_path, expect("bin"), "{argv:?}");
        for consumed in [&rustup, &chdir, &tmpdir, &first_path] {
            assert!(
                bound.contains(&consumed.as_str()),
                "{consumed} unbound: {argv:?}"
            );
        }
    }

    #[test]
    fn an_undeclared_network_capability_is_denied_fail_closed_at_build() {
        // The wrapper build/inspect runs in the Denied phase: a FRESH empty net
        // namespace with no egress. A wrapper that did not declare `network`
        // cannot reach the network at BUILD time even if its build script tries —
        // the namespace is unshared, so egress is structurally impossible, not
        // merely blocked by a rule that could be misconfigured. This is the
        // build-time half of the fail-closed capability enforcement (§5.3); the
        // run-time half awaits the emitted-app runtime jail.
        let argv = rendered_argv(&spec());
        assert!(
            argv.contains(&"--unshare-net".to_owned()),
            "the Denied phase must unshare the net namespace: {}",
            argv.join(" ")
        );
        assert!(
            argv.contains(&"--setenv".to_owned())
                && argv
                    .windows(2)
                    .any(|w| matches!(w, [k, v] if k == "CARGO_NET_OFFLINE" && v == "1")),
            "offline cargo backs the unshared namespace: {}",
            argv.join(" ")
        );
    }

    #[test]
    fn fetch_phase_keeps_network_but_every_other_control() {
        let mut s = spec();
        s.network = NetworkPolicy::FetchOnly;
        let argv = rendered_argv(&s);
        assert!(!argv.contains(&"--unshare-net".to_owned()));
        // Everything else still applies.
        assert!(argv.contains(&"--clearenv".to_owned()));
        assert!(argv.contains(&"--unshare-pid".to_owned()));
    }

    #[test]
    fn no_secret_bearing_env_enters_the_jail() {
        let argv = rendered_argv(&spec());
        let setenv_keys: Vec<&String> = argv
            .iter()
            .enumerate()
            .filter(|&(i, a)| a == "--setenv" && i + 1 < argv.len())
            .filter_map(|(i, _)| argv.get(i + 1))
            .collect();
        for key in &setenv_keys {
            assert!(
                matches!(
                    key.as_str(),
                    "CARGO_NET_OFFLINE"
                        | "CARGO_HOME"
                        | "PATH"
                        | "TMPDIR"
                        | "RUSTUP_TOOLCHAIN"
                        | "RUSTUP_HOME"
                ),
                "unexpected env var {key} enters the jail"
            );
        }
    }

    #[test]
    fn mechanism_selection_is_bwrap_or_refuse() {
        let with_bwrap = Capabilities {
            bwrap: Some(tool("/usr/bin", HostTool::Bwrap)),
            ..Capabilities::default()
        };
        assert_eq!(
            select_mechanism(&with_bwrap),
            Mechanism::Bwrap(tool("/usr/bin", HostTool::Bwrap))
        );
        assert_eq!(
            select_mechanism(&Capabilities::default()),
            Mechanism::Refused
        );
    }

    #[test]
    fn missing_cap_helpers_are_named_and_the_jail_refuses() {
        // A host with bwrap but no timeout/prlimit runs untrusted code with
        // no wall clock and no rlimits — refuse, naming the missing helpers.
        let caps = Capabilities {
            bwrap: Some(tool("/usr/bin", HostTool::Bwrap)),
            prlimit: None,
            timeout: None,
        };
        assert_eq!(missing_caps(&caps), vec!["timeout", "prlimit"]);
        let r = run_in_bwrap_jail(&caps, &spec(), &["x".into()]);
        assert!(
            matches!(&r, Err(SandboxDefect::CapsUnavailable { missing }) if *missing == vec!["timeout", "prlimit"]),
            "{r:?}"
        );
        // A partial absence names only the missing one.
        let only_timeout = Capabilities {
            bwrap: Some(tool("/usr/bin", HostTool::Bwrap)),
            prlimit: Some(tool("/usr/bin", HostTool::Prlimit)),
            timeout: None,
        };
        assert_eq!(missing_caps(&only_timeout), vec!["timeout"]);
    }

    /// A jail tool planted in a relative `PATH` entry — the working directory,
    /// an untrusted project checkout — is never probed, so the jail refuses
    /// instead of running the planted program.
    #[test]
    fn probe_level_planted_stub() {
        let root = crate::test_dir::TestDir::new("probe-planted").expect("test dir");
        let planted = root.path().join("planted");
        std::fs::create_dir_all(&planted).expect("planted dir");
        for tool in [HostTool::Bwrap, HostTool::Prlimit, HostTool::Timeout] {
            let stub = planted.join(tool.file_name(ipe_path_core::HOST));
            std::fs::write(&stub, b"#!/bin/sh\nexit 0\n").expect("stub");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
                    .expect("mode");
            }
        }
        #[cfg(unix)]
        let planted_entry = {
            let rel = crate::test_dir::relative_spelling(&planted);
            assert!(
                rel.join("timeout").is_file(),
                "the plant is reachable through {rel:?}"
            );
            rel
        };
        #[cfg(not(unix))]
        let planted_entry = std::path::PathBuf::from("planted");
        let relative =
            std::env::join_paths([planted_entry.as_os_str(), OsStr::new("."), OsStr::new("")])
                .expect("no separator inside an entry");
        let caps = probe_in(&relative);
        assert_eq!(caps, Capabilities::default());
        assert_eq!(select_mechanism(&caps), Mechanism::Refused);
        assert!(matches!(
            run_in_bwrap_jail(&caps, &spec(), &["x".into()]),
            Err(SandboxDefect::NoIsolationMechanism)
        ));
        // The same stubs under an absolute entry are what the probe admits.
        let caps = probe_in(planted.as_os_str());
        assert_eq!(
            caps.bwrap.as_ref().map(ToolPath::dir),
            Some(planted.as_path())
        );
        assert!(caps.prlimit.is_some() && caps.timeout.is_some());
    }

    #[test]
    fn caps_unavailable_defect_carries_the_refusal_code_and_advice() {
        let d = SandboxDefect::CapsUnavailable {
            missing: vec!["timeout"],
        };
        assert_eq!(d.code().as_str(), "IPE-F4410");
        let s = d.to_string();
        assert!(s.contains("IPE-F4410"), "{s}");
        assert!(s.contains("timeout"), "{s}");
        assert!(s.contains("refusing"), "{s}");
    }

    #[test]
    fn concurrent_drain_does_not_wedge_on_a_stderr_heavy_stream() {
        // The real jailed run drains both pipes concurrently; here the two
        // bounded readers run in parallel over independent streams and both
        // complete, proving neither blocks the other.
        let out = b"stdout".to_vec();
        let err = vec![b'e'; 4096];
        let cap = 1024_u64;
        let ot = std::thread::Builder::new()
            .spawn(move || read_bounded(Some(&out[..]), cap))
            .expect("spawn test thread");
        let et = std::thread::Builder::new()
            .spawn(move || read_bounded(Some(&err[..]), cap))
            .expect("spawn test thread");
        let out_r = ot.join().expect("join").expect("read");
        let err_r = et.join().expect("join").expect("read");
        assert_eq!(out_r.as_deref(), Some(&b"stdout"[..]));
        // stderr exceeds the cap → flagged, never a hang.
        assert_eq!(err_r, None);
    }

    #[test]
    fn bounded_read_flags_cap_excess_instead_of_truncating() {
        let data = b"0123456789".to_vec();
        let ok = read_bounded(Some(&data[..]), 10).expect("read");
        assert_eq!(ok, Some(data.clone()));
        let over = read_bounded(Some(&data[..]), 9).expect("read");
        assert_eq!(over, None);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::disallowed_methods)] // drives the capture path with a bare child
    fn an_overproducing_child_is_killed_promptly_on_cap_breach() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        // A child that floods stdout forever (and never exits on its own).
        // Before the fix, the parent stopped reading at the cap but left this
        // running until the wall clock; now the cap breach must kill it.
        let mut cmd = Command::new("yes");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let Ok(child) = cmd.spawn() else {
            // `yes` absent: skip rather than fail on a host without coreutils.
            return;
        };
        let started = Instant::now();
        let outcome = drain_and_reap(child, 64 * 1024, std::ffi::OsStr::new("yes"));
        let elapsed = started.elapsed();
        assert!(
            matches!(outcome, Err(SandboxDefect::OutputCapExceeded { .. })),
            "an overproducing child must yield the cap-exceeded defect: {outcome:?}"
        );
        // The verdict is decided at the cap; killing the child must surface it
        // in well under the 900s wall clock. A generous ceiling keeps this
        // robust on a loaded CI runner while still proving the child was killed
        // rather than waited out.
        assert!(
            elapsed < Duration::from_secs(30),
            "cap breach must kill the child promptly, took {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::disallowed_methods)] // drives the capture path with a bare child
    fn a_well_behaved_child_returns_its_bounded_output() {
        use std::process::{Command, Stdio};

        let mut cmd = Command::new("printf");
        cmd.arg("hello")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let Ok(child) = cmd.spawn() else {
            return;
        };
        let out = drain_and_reap(child, 1024, std::ffi::OsStr::new("printf")).expect("run");
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.status, Some(0));
    }

    // RLIMIT_NPROC is a per-process soft limit: lowering THIS test process's
    // own limit refuses only its own future thread/process creation, never
    // another process's (each process carries its own limit value, checked
    // against the real user ID's live thread count at `clone`/`fork` time).
    // No bwrap is needed: the fake child only needs to exist long enough to
    // be killed and reaped.
    #[cfg(target_os = "linux")]
    #[test]
    #[allow(clippy::disallowed_methods)] // drives the capture path with a bare child
    fn a_refused_drain_thread_kills_and_reaps_the_child() {
        use std::process::{Command, Stdio};

        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let Ok(child) = cmd.spawn() else {
            return;
        };
        let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).expect("pid fits i32"))
            .expect("positive pid");

        let original = rustix::process::getrlimit(rustix::process::Resource::Nproc);
        rustix::process::setrlimit(
            rustix::process::Resource::Nproc,
            rustix::process::Rlimit {
                current: Some(1),
                maximum: original.maximum,
            },
        )
        .expect("lower this process's own thread budget");

        let outcome = drain_and_reap(child, 1024, std::ffi::OsStr::new("sleep"));
        // Lift the starved budget before any assertion, so a test runner that
        // shares this process keeps its own threads.
        let restored = rustix::process::setrlimit(rustix::process::Resource::Nproc, original);
        assert!(restored.is_ok(), "restore the thread budget: {restored:?}");
        assert!(
            matches!(outcome, Err(SandboxDefect::DrainThread(_))),
            "a starved thread budget must surface as DrainThread: {outcome:?}"
        );
        assert_eq!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH),
            "the child must be killed and reaped, not left running"
        );
    }

    #[test]
    fn default_limits_match_the_spec_table() {
        let l = ResourceLimits::default();
        // Calibrated for a single large generated SDK crate's inspection
        // (address space and wall a huge rustdoc needs), not a small crate.
        assert_eq!(l.rss_bytes, 10 * 1024 * 1024 * 1024);
        assert_eq!(l.cpu_secs, 900);
        assert_eq!(l.wall_secs, 900);
        assert_eq!(l.fd_cap, 256);
        assert_eq!(l.proc_cap, crate::run_jail::ProcCap::DEFAULT);
        assert_eq!(l.proc_cap.get(), 512);
        assert_eq!(l.out_cap_bytes, 256 * 1024 * 1024);
    }

    #[test]
    fn defect_display_carries_the_refusal_code() {
        let d = SandboxDefect::NoIsolationMechanism;
        assert_eq!(d.code().as_str(), "IPE-F4410");
        assert!(d.to_string().contains("IPE-F4410"));
        assert!(d.to_string().contains("refusing"));
    }

    // ── /proc mask tests ─────────────────────────────────────────────────────

    #[test]
    fn build_argv_contains_proc_mask() {
        let argv = rendered_argv(&spec());
        let joined = argv.join(" ");
        assert!(
            joined.contains("--proc /proc"),
            "--proc /proc must be present in build jail argv: {joined}"
        );
    }

    #[test]
    fn build_argv_proc_mask_follows_ro_bind_root_and_precedes_dev() {
        let argv = rendered_argv(&spec());
        let joined = argv.join(" ");
        let ro_root = joined
            .find("--ro-bind / /")
            .expect("ro-bind root must be present");
        let proc = joined
            .find("--proc /proc")
            .expect("--proc /proc must be present");
        let dev = joined
            .find("--dev /dev")
            .expect("--dev /dev must be present");
        assert!(
            proc > ro_root,
            "--proc /proc must follow --ro-bind / / (bwrap order is load-bearing): {joined}"
        );
        assert!(dev > proc, "--dev /dev must follow --proc /proc: {joined}");
    }

    /// A live stand-in descriptor for a test `SealedFdNumber` to borrow.
    #[cfg(unix)]
    #[allow(clippy::expect_used)] // a test host with no `/dev/null` cannot build the fixture
    fn stand_in_fd() -> std::fs::File {
        std::fs::File::open("/dev/null").expect("open /dev/null")
    }

    #[cfg(unix)]
    #[test]
    fn seccomp_flag_is_injected_after_the_bwrap_token() {
        use std::os::fd::{AsFd as _, AsRawFd as _};
        let filter = stand_in_fd();
        let argv = bwrap_argv_with_seccomp(
            &scope_of("/usr/bin"),
            &timeout(),
            &spec(),
            &[OsString::from("ipe-ffi-inspector")],
            &run_jail::SeccompFdNumber::for_test(filter.as_fd()),
        )
        .expect("bwrap token present, so the seccomp flag attaches");
        let rendered: Vec<String> = argv
            .args()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let bwrap = rendered
            .iter()
            .position(|a| a == "/usr/bin/bwrap")
            .expect("bwrap token present");
        assert_eq!(
            rendered.get(bwrap + 1).map(String::as_str),
            Some("--seccomp")
        );
        let number = filter.as_raw_fd().to_string();
        assert_eq!(
            rendered.get(bwrap + 2).map(String::as_str),
            Some(number.as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn seccomp_is_attached_and_never_silently_dropped() {
        use std::os::fd::{AsFd as _, AsRawFd as _};
        let filter = stand_in_fd();
        // A requested seccomp filter must always reach the argv, whatever the
        // bwrap path — never silently dropped, which would run the payload
        // unfiltered. The `SeccompNotAttached` arm is a fail-closed backstop
        // for the impossible case where the token the builder itself inserted
        // cannot be found again; it turns a silent drop into a hard refusal.
        let argv = bwrap_argv_with_seccomp(
            &scope_of("/nonexistent"),
            &timeout(),
            &spec(),
            &[OsString::from("ipe-ffi-inspector")],
            &run_jail::SeccompFdNumber::for_test(filter.as_fd()),
        )
        .expect("a requested seccomp filter must attach, never drop");
        let rendered: Vec<String> = argv
            .args()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let bwrap = rendered
            .iter()
            .position(|a| a == "/nonexistent/bwrap")
            .expect("the bwrap token is present in the argv");
        assert_eq!(
            rendered.get(bwrap + 1).map(String::as_str),
            Some("--seccomp"),
            "seccomp must be injected right after the bwrap token"
        );
        let number = filter.as_raw_fd().to_string();
        assert_eq!(
            rendered.get(bwrap + 2).map(String::as_str),
            Some(number.as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn every_payload_jail_argv_carries_seccomp() {
        use std::os::fd::AsFd as _;
        // The inspection jail's argv holds exactly one `--seccomp`: the fd is a
        // required parameter, so an argv without the filter has no call site.
        let filter = stand_in_fd();
        let argv = bwrap_argv_with_seccomp(
            &scope_of("/usr/bin"),
            &timeout(),
            &spec(),
            &[OsString::from("ipe-ffi-inspector")],
            &run_jail::SeccompFdNumber::for_test(filter.as_fd()),
        )
        .expect("the inspection argv renders with its filter");
        let seccomp_flags = argv
            .args()
            .iter()
            .filter(|a| a.as_os_str() == "--seccomp")
            .count();
        assert_eq!(seccomp_flags, 1, "the payload argv must carry the filter");
    }

    /// One token of Rust source: a word (an identifier, keyword or number; a
    /// raw `r#` identifier without its prefix) or one punctuation character.
    /// Whitespace, comments, and string and character literals yield none.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Token<'s> {
        Word(&'s str),
        Punct(char),
    }

    /// The tokens of `source`.
    fn lex(source: &str) -> Vec<Token<'_>> {
        let chars: Vec<(usize, char)> = source.char_indices().collect();
        let at = |i: usize| chars.get(i).map(|&(_, c)| c);
        let offset = |i: usize| chars.get(i).map_or(source.len(), |&(o, _)| o);
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let word_end = |mut i: usize| {
            while at(i).is_some_and(is_word) {
                i = i.saturating_add(1);
            }
            i
        };
        // The index past a string body starting at `i`: an escaped string
        // closes at an unescaped `"`, a raw one at `"` and its `#`s.
        let string_end = |mut i: usize, raw_hashes: Option<usize>| loop {
            match (at(i), raw_hashes) {
                (None, _) => break i,
                (Some('\\'), None) => i = i.saturating_add(2),
                (Some('"'), None) => break i.saturating_add(1),
                (Some('"'), Some(hashes)) => {
                    let tail = i.saturating_add(1);
                    if (0..hashes).all(|k| at(tail.saturating_add(k)) == Some('#')) {
                        break tail.saturating_add(hashes);
                    }
                    i = tail;
                }
                (Some(_), _) => i = i.saturating_add(1),
            }
        };
        let mut tokens = Vec::new();
        let mut i = 0_usize;
        while let Some(c) = at(i) {
            let next = at(i.saturating_add(1));
            i = match (c, next) {
                ('/', Some('/')) => {
                    let mut end = i;
                    while at(end).is_some_and(|c| c != '\n') {
                        end = end.saturating_add(1);
                    }
                    end
                }
                ('/', Some('*')) => {
                    let mut depth = 1_usize;
                    let mut end = i.saturating_add(2);
                    while depth > 0 {
                        match (at(end), at(end.saturating_add(1))) {
                            (None, _) => break,
                            (Some('/'), Some('*')) => {
                                depth = depth.saturating_add(1);
                                end = end.saturating_add(2);
                            }
                            (Some('*'), Some('/')) => {
                                depth = depth.saturating_sub(1);
                                end = end.saturating_add(2);
                            }
                            _ => end = end.saturating_add(1),
                        }
                    }
                    end
                }
                ('"', _) => string_end(i.saturating_add(1), None),
                ('\'', Some('\\')) => {
                    let mut end = i.saturating_add(3);
                    while at(end).is_some_and(|c| c != '\'') {
                        end = end.saturating_add(1);
                    }
                    end.saturating_add(1)
                }
                ('\'', Some(_)) if at(i.saturating_add(2)) == Some('\'') => i.saturating_add(3),
                _ if is_word(c) => {
                    let end = word_end(i);
                    let word = source.get(offset(i)..offset(end)).unwrap_or_default();
                    let mut hashes = 0_usize;
                    while at(end.saturating_add(hashes)) == Some('#') {
                        hashes = hashes.saturating_add(1);
                    }
                    let after = end.saturating_add(hashes);
                    match (word, at(after)) {
                        ("r" | "br" | "cr", Some('"')) => {
                            string_end(after.saturating_add(1), Some(hashes))
                        }
                        ("b" | "c", Some('"')) if hashes == 0 => {
                            string_end(after.saturating_add(1), None)
                        }
                        ("r", Some(first)) if hashes == 1 && is_word(first) => {
                            let stop = word_end(after);
                            let raw = source.get(offset(after)..offset(stop)).unwrap_or_default();
                            tokens.push(Token::Word(raw));
                            stop
                        }
                        _ => {
                            tokens.push(Token::Word(word));
                            end
                        }
                    }
                }
                _ if c.is_whitespace() => i.saturating_add(1),
                _ => {
                    tokens.push(Token::Punct(c));
                    i.saturating_add(1)
                }
            };
        }
        tokens
    }

    /// The index past the bracket group opening at `open`, or `None` when
    /// `open` holds no opener or the group never closes.
    fn group_end(tokens: &[Token<'_>], open: usize) -> Option<usize> {
        let (opener, closer) = match tokens.get(open)? {
            Token::Punct('(') => ('(', ')'),
            Token::Punct('[') => ('[', ']'),
            Token::Punct('{') => ('{', '}'),
            _ => return None,
        };
        let mut depth = 0_usize;
        for (k, token) in tokens.iter().enumerate().skip(open) {
            match token {
                Token::Punct(c) if *c == opener => depth = depth.saturating_add(1),
                Token::Punct(c) if *c == closer => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return k.checked_add(1);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The index past the test-only module whose attributes open at `i`: a
    /// `#[cfg(test)]` or `#[cfg(all(test, ..))]` then any further outer
    /// attributes, then `mod <name> { .. }`. `None` when none opens there.
    fn test_module_end(tokens: &[Token<'_>], i: usize) -> Option<usize> {
        use Token::{Punct, Word};
        if tokens.get(i..i.checked_add(4)?)? != [Punct('#'), Punct('['), Word("cfg"), Punct('(')] {
            return None;
        }
        let mut first = i.checked_add(4)?;
        if tokens.get(first..first.checked_add(2)?)? == [Word("all"), Punct('(')] {
            first = first.checked_add(2)?;
        }
        if tokens.get(first)? != &Word("test") {
            return None;
        }
        let mut k = group_end(tokens, i.checked_add(1)?)?;
        while tokens.get(k..k.checked_add(2)?)? == [Punct('#'), Punct('[')] {
            k = group_end(tokens, k.checked_add(1)?)?;
        }
        let (Word("mod"), Word(_)) = (tokens.get(k)?, tokens.get(k.checked_add(1)?)?) else {
            return None;
        };
        group_end(tokens, k.checked_add(2)?)
    }

    /// The tokens of `source` outside its test-only modules.
    fn production_tokens(source: &str) -> Vec<Token<'_>> {
        let all = lex(source);
        let mut kept = Vec::with_capacity(all.len());
        let mut i = 0_usize;
        while let Some(&token) = all.get(i) {
            if let Some(end) = test_module_end(&all, i) {
                i = end;
            } else {
                kept.push(token);
                i = i.saturating_add(1);
            }
        }
        kept
    }

    /// The `std`/`tokio` `Command` methods that start a process from a bare
    /// `Command`: a child started through one inherits every descriptor this
    /// process holds without close-on-exec.
    const START_METHODS: [&str; 3] = ["spawn", "status", "output"];

    /// The names a path-form call or a function value reaches a start through:
    /// the start methods, and `CommandExt`'s `exec` and `pre_exec`.
    const START_PATH_NAMES: [&str; 5] = ["spawn", "status", "output", "exec", "pre_exec"];

    /// The process-free paths ending in a start name: the thread spawns
    /// `clippy_paths_resolve.rs` names to prove the root bans fire.
    const START_PATH_EXEMPT: [&[&str]; 2] = [
        &["std", "thread", "spawn"],
        &["std", "thread", "Scope", "spawn"],
    ];

    /// The crate-local modules a glob `use` may name. Any other glob could
    /// bring `CommandExt` into scope unnamed (`std::os::unix::prelude::*`).
    const GLOB_USE_MODULES: [&str; 5] = ["profile", "linux", "macos", "windows", "scratch_core"];

    /// Every production file that builds a `Command`, with how many it builds;
    /// each hands its `Command` to `JailLaunch` or to
    /// `ipe_runtime_rust::system::spawn_hardened`.
    const COMMAND_BUILD_SITES: [(&str, usize); 3] = [
        // `JailArgv::command`, consumed only by `JailLaunch::new`.
        ("run_jail/mod.rs", 1),
        // `ToolPath::command`: the closed host-tool set, or a user-named program
        // admitted from an absolute path only.
        ("host_tool.rs", 1),
        // The FreeBSD `mount`/`umount`/`rctl` calls, each through `run_host_tool`.
        ("build_jail.rs", 6),
    ];

    /// The ban-proof file: it names each banned start as a value in a `const`,
    /// so nothing in it runs.
    const BAN_PROOF_FILE: &str = "clippy_paths_resolve.rs";

    /// What the ban-proof file's namings read as, pinned exactly so any other
    /// start written there is refused.
    const BAN_PROOF_NAMINGS: [&str; 9] = [
        "::spawn",
        "::status",
        "::output",
        "Command as",
        "CommandExt",
        "::exec",
        "Command as",
        "CommandExt",
        "::pre_exec",
    ];

    /// Every `.rs` file under `dir`, recursively.
    fn rust_sources(dir: &Path, found: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                rust_sources(&path, found)?;
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
        Ok(())
    }

    /// The path segments ending at the word at `end`, read backwards across
    /// `::` separators, leading `::` dropped.
    fn path_ending_at<'s>(tokens: &[Token<'s>], end: usize) -> Vec<&'s str> {
        let mut segments = Vec::new();
        let mut k = end;
        while let Some(Token::Word(word)) = tokens.get(k) {
            segments.push(*word);
            let Some(before) = k.checked_sub(3) else {
                break;
            };
            if tokens.get(before.saturating_add(1)..k)
                != Some(&[Token::Punct(':'), Token::Punct(':')][..])
            {
                break;
            }
            k = before;
        }
        segments.reverse();
        segments
    }

    /// The path segments starting at the word at `start`, read forwards across
    /// `::` separators.
    fn path_starting_at<'s>(tokens: &[Token<'s>], start: usize) -> Vec<&'s str> {
        let mut segments = Vec::new();
        let mut k = start;
        while let Some(Token::Word(word)) = tokens.get(k) {
            segments.push(*word);
            let after = k.saturating_add(1);
            if tokens.get(after..after.saturating_add(2))
                != Some(&[Token::Punct(':'), Token::Punct(':')][..])
            {
                break;
            }
            k = after.saturating_add(2);
        }
        segments
    }

    /// What one file's production code holds: each raw process start, and how
    /// many `Command`s it builds.
    fn process_starts(source: &str) -> (Vec<String>, usize) {
        use Token::{Punct, Word};
        let tokens = production_tokens(source);
        let mut raw = Vec::new();
        let mut built = 0_usize;
        for (i, token) in tokens.iter().enumerate() {
            let ahead = |n: usize| tokens.get(i.saturating_add(n)).copied();
            match (*token, ahead(1), ahead(2), ahead(3)) {
                (Punct('.'), Some(Word(m)), Some(Punct('(')), Some(Punct(')')))
                    if START_METHODS.contains(&m) =>
                {
                    raw.push(format!(".{m}()"));
                }
                (Punct(':'), Some(Punct(':')), Some(Word(m)), _)
                    if START_PATH_NAMES.contains(&m) =>
                {
                    let path = path_ending_at(&tokens, i.saturating_add(2));
                    if !START_PATH_EXEMPT.contains(&path.as_slice()) {
                        raw.push(format!("::{m}"));
                    }
                }
                (Punct('.'), Some(Punct('$')), _, _) => raw.push("macro method".to_owned()),
                (Punct(':'), Some(Punct(':')), Some(Punct('$')), _)
                    if i.checked_sub(1).and_then(|k| tokens.get(k)) != Some(&Word("Self")) =>
                {
                    raw.push("macro method".to_owned());
                }
                (Word("for"), Some(Word(_)), _, _)
                    if path_starting_at(&tokens, i.saturating_add(1)).last()
                        == Some(&"Command") =>
                {
                    raw.push("impl for Command".to_owned());
                }
                (Word("CommandExt"), _, _, _) => raw.push("CommandExt".to_owned()),
                (Word("Command"), Some(Word("as")), _, _) => raw.push("Command as".to_owned()),
                (Word("Command"), Some(Punct(':')), Some(Punct(':')), Some(Word("new"))) => {
                    built = built.saturating_add(1);
                }
                (Word("use"), _, _, _) => {
                    let statement: Vec<Token<'_>> = tokens
                        .iter()
                        .skip(i)
                        .take_while(|t| **t != Punct(';'))
                        .copied()
                        .collect();
                    let local_glob = matches!(
                        statement.as_slice(),
                        [Word("use"), Word(m), Punct(':'), Punct(':'), Punct('*')]
                            if GLOB_USE_MODULES.contains(m)
                    );
                    if statement.contains(&Punct('*')) && !local_glob {
                        raw.push("glob use".to_owned());
                    }
                }
                _ => {}
            }
        }
        (raw, built)
    }

    #[test]
    fn every_process_this_crate_starts_goes_through_the_descriptor_floor() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        let walked = rust_sources(&src, &mut files);
        assert!(
            walked.is_ok(),
            "could not list {}: {walked:?}",
            src.display()
        );
        assert!(
            files.len() > 10,
            "the scan found only {} source files under {}",
            files.len(),
            src.display()
        );
        let mut violations = Vec::new();
        let mut builds: Vec<(String, usize)> = Vec::new();
        for file in &files {
            let relative = file
                .strip_prefix(&src)
                .map(|rel| rel.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            match std::fs::read_to_string(file) {
                Ok(source) => {
                    let (mut raw, built) = process_starts(&source);
                    if relative == BAN_PROOF_FILE && raw == BAN_PROOF_NAMINGS {
                        raw.clear();
                    }
                    violations.extend(raw.iter().map(|needle| format!("{relative}: `{needle}`")));
                    if built > 0 {
                        builds.push((relative, built));
                    }
                }
                Err(e) => violations.push(format!("{relative}: unreadable: {e}")),
            }
        }
        builds.sort();
        let mut admitted: Vec<(String, usize)> = COMMAND_BUILD_SITES
            .iter()
            .map(|&(file, count)| (file.to_owned(), count))
            .collect();
        admitted.sort();
        assert!(
            violations.is_empty(),
            "a process start bypasses the runtime descriptor floor \
             (route it through `JailLaunch` or `ipe_runtime_rust::system::spawn_hardened`):\n{}",
            violations.join("\n")
        );
        assert_eq!(
            builds, admitted,
            "the files building a `Command` drifted from the admitted sites"
        );
    }

    #[test]
    fn the_process_start_scan_refuses_each_raw_start() {
        // Each case is legal Rust starting a process past the floor (or naming
        // the trait that does), paired with what the scan must report.
        let cases: [(&str, &[&str]); 19] = [
            (
                "macro_rules! go { ($m:ident) => { Command::$m(&mut cmd) } }",
                &["macro method"],
            ),
            (
                "impl Start for std::process::Command { fn go(&mut self) {} }",
                &["impl for Command"],
            ),
            (
                "macro_rules! all { ($($v:ident),+) => { [$(Self::$v),+] } }",
                &[],
            ),
            ("fn a() { cmd.spawn(); }", &[".spawn()"]),
            ("fn b() { let _ = cmd\n    .status (); }", &[".status()"]),
            ("fn c() { Command::output(&mut cmd); }", &["::output"]),
            (
                "fn c(c: &mut Command) { let _ = Command::status(c); }",
                &["::status"],
            ),
            (
                "fn c() { cmds.iter_mut().map(Command::spawn); }",
                &["::spawn"],
            ),
            ("fn c() { let _ = cmd.r#spawn(); }", &[".spawn()"]),
            (
                "use std::os::unix::process::CommandExt as _;",
                &["CommandExt"],
            ),
            (
                "use std::os::unix::prelude::*;\nfn e(mut c: Command) { let _ = c.exec(); }",
                &["glob use"],
            ),
            ("use std::os::unix::process::{self as p, *};", &["glob use"]),
            ("use std::process::Command as Spawn;", &["Command as"]),
            (
                "macro_rules! go { ($c:expr, $m:ident) => { $c.$m() } }\nfn g() { go!(cmd, spawn); }",
                &["macro method"],
            ),
            (
                "const S: &str = r#\"say \"hi\"#;\nfn d() { cmd.spawn(); }\nconst T: &str = \"x\";",
                &[".spawn()"],
            ),
            (
                "const S: &str = r\"C:\\\";\nfn d() { cmd.output(); }\nconst T: &str = \"x\";",
                &[".output()"],
            ),
            (
                "#[cfg(test)]\nmod tests {\n}\nfn e() { cmd.spawn(); }",
                &[".spawn()"],
            ),
            (
                "#[cfg(any(test, unix))]\nmod helpers { fn f() { cmd.status(); } }",
                &[".status()"],
            ),
            (
                "fn g() { f(\"a//b\", '\"', '\\'', b'\"'); cmd.spawn(); /* /* */ cmd.output() */ }",
                &[".spawn()"],
            ),
        ];
        for (source, expected) in cases {
            let (raw, _) = process_starts(source);
            assert_eq!(raw, expected.to_vec(), "scanning {source:?}");
        }

        // Neither a test-only module, a comment, a literal, a floor launch, a
        // local glob nor the proven thread-spawn path is a raw start; each
        // `Command::new` outside a test module counts.
        let clean = "pub use profile::*;\n\
                     fn d() { launch.spawn(a, b); } // cmd.spawn() Command::new\n\
                     fn e() { [p].map(Command::new); }\n\
                     const H: &str = \"Command::new cmd.spawn()\";\n\
                     const _T: () = { let _ = ::std::thread::spawn::<fn(), ()>; };\n\
                     #[cfg(all(test, unix))]\n\
                     #[allow(clippy::panic)]\n\
                     mod tests { fn f() { cmd.spawn(); Command::new(p); } }\n\
                     fn h() { let _ = std::process::Command::new(p); }\n";
        assert_eq!(process_starts(clean), (Vec::<String>::new(), 2));
    }
}
