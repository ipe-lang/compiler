#![forbid(unsafe_code)]
//! Tier-2 native-code capability enforcement (ADR 0004).
//!
//! Two layers:
//!
//! - **CLI-level** (always runs): a pure Ipê package skips Tier-2 (with a note)
//!   while Tier-1 still fully gates it; a native-bearing package with no
//!   probeable entrypoint is rejected by the Tier-2 check (fail-closed, never a
//!   silent clean).
//! - **Real-jail differential confinement** (gated on a wired POSIX-shell
//!   platform — `Linux/x86_64`, macOS, or FreeBSD — + `IPE_E2E=1`):
//!   drives the reconciler through the REAL jail against the admission probe
//!   fixture, proving at the OS boundary that a used-but-undeclared axis rejects
//!   naming the axis, and a benign package declaring exactly its axes is
//!   accepted. Skips only where the jail primitive is absent from the host; a
//!   present primitive that cannot establish the jail, an unresolvable cargo,
//!   or an unprovisioned crate universe fails the test, never passes it.

// A failed `expect` in test setup IS the failure signal the harness reports.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use e2e_support::{BoundedOutput, BoundedRun, run_bounded};

mod support;

/// The ceilings every child this suite starts runs under: a wedged or
/// flooding child is killed rather than hanging or filling the runner.
const CHILD_BOUNDS: BoundedRun = BoundedRun {
    max_total: Duration::from_mins(30),
    idle_window: Duration::from_mins(15),
    out_cap: 64 * 1024 * 1024,
};

/// Run `cmd` to completion under [`CHILD_BOUNDS`].
fn run_child(cmd: Command) -> Result<BoundedOutput, e2e_support::BoundedRunError> {
    run_bounded(cmd, CHILD_BOUNDS)
}

// ===========================================================================
// CLI-level: pure-Ipê skip (Tier-1 still gates) + native-bearing fail-closed
// ===========================================================================

fn temp_pkg(tag: &str) -> PathBuf {
    let dir = crate::support::scratch_root().join(format!(
        "ipe-tier2-test-{}-{}-{}",
        std::process::id(),
        tag,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    e2e_support::scratch::fresh(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("create temp src dir");
    dir
}

fn empty_index(tag: &str) -> PathBuf {
    let dir = crate::support::scratch_root().join(format!(
        "ipe-tier2-index-{}-{}",
        std::process::id(),
        tag
    ));
    e2e_support::scratch::fresh(&dir);
    std::fs::create_dir_all(dir.join("packages")).expect("create index packages dir");
    dir
}

fn run_audit(pkg: &Path, index: &Path) -> (bool, String, String) {
    let mut cmd = Command::new(support::ipe_bin());
    cmd.arg("package")
        .arg("audit")
        .arg(pkg)
        .arg("--index")
        .arg(index)
        .current_dir(support::repo_root());
    let out = run_child(cmd).expect("run ipe package audit");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const PURE_MAIN: &str = "module Main exposing (main)\n\
                         \n\
                         import Ipe.String as String\n\
                         import Ipe.Io as Io\n\
                         \n\
                         main : Task ()\n\
                         main =\n\
                         \x20   Io.println (String.toUpper \"hello\")\n";

#[test]
fn a_pure_ipe_package_skips_tier2_while_tier1_still_gates() {
    // A pure Ipê package: Tier-2 does not apply (skips), and Tier-1 still runs to
    // completion (the pass line is printed). The honest surface says Tier-2 does
    // not apply — it never claims a Tier-2 certification for a package it skipped.
    let pkg = temp_pkg("pure-skip");
    std::fs::write(
        pkg.join("package.ipe"),
        "module Package exposing (package)\n\n\npackage =\n    { name = \"pure-pkg\", version = \"0.1.0\" }\n",
    )
    .expect("write package.ipe");
    std::fs::write(pkg.join("src").join("Main.ipe"), PURE_MAIN).expect("write Main");
    let index = empty_index("pure-skip");

    let (ok, stdout, stderr) = run_audit(&pkg, &index);
    assert!(
        ok,
        "a pure package must pass; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("all Tier-1 checks passed"),
        "Tier-1 still runs to completion; got:\n{stdout}"
    );
    assert!(
        stdout.contains("native Tier-2 does not apply"),
        "the honest surface says Tier-2 does not apply for a pure package; got:\n{stdout}"
    );
    assert!(
        !stdout.contains("passed on: linux-x64"),
        "a pure package must never claim a Tier-2 certification; got:\n{stdout}"
    );
}

#[test]
fn a_native_bearing_package_with_no_probeable_entrypoint_fails_closed() {
    // A package binding a Rust dependency is native-bearing. The audit gate must
    // refuse to certify it — fail-closed — rather than admit it un-observed.
    // The gate first regenerates FFI bindings from the pinned `package.ipe` `rustDependencies`
    // (sandboxed), then runs Tier-1 (including provenance), then Tier-2. The check
    // that fires depends on the generated bindings, the platform, and whether the
    // binding generator is reachable:
    //   • binding regeneration — if the sandboxed generator cannot produce a
    //     clean, gate-owned binding set, the package cannot be certified;
    //   • provenance — if the generated `_bindings.rs` contains an abrupt-failure
    //     construct (e.g. `libc` generates a `process::abort` wrapper);
    //   • native Tier-2 — on a wired platform where the jail can run, the
    //     un-exercised probe entrypoint is the reject;
    //   • refuse-to-certify — on an unwired platform, Tier-2 refuses the
    //     un-exercised native surface.
    // All are fail-closed: the package must not certify.
    let pkg = temp_pkg("native-noprobe");
    std::fs::write(
        pkg.join("package.ipe"),
        "module Package exposing (package)\n\n\npackage =\n\
         \x20   { name = \"native-pkg\"\n\
         \x20   , version = \"0.1.0\"\n\
         \x20   , rustDependencies = [ rustDep \"libc\" \"0.2\" ]\n\
         \x20   }\n",
    )
    .expect("write package.ipe");
    std::fs::write(pkg.join("src").join("Main.ipe"), PURE_MAIN).expect("write Main");
    let index = empty_index("native-noprobe");

    let (ok, stdout, stderr) = run_audit(&pkg, &index);
    assert!(
        !ok,
        "a native-bearing package must fail closed — never certify un-observed; \
         stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // Any of these checks firing is a valid fail-closed reject. A host without a
    // jail is refused at binding regeneration before any generator runs.
    assert!(
        stderr.contains("native FFI binding regeneration")
            || stderr.contains("provenance panic-scan")
            || stderr.contains("native Tier-2 capability enforcement"),
        "the reject names a fail-closed check (binding regeneration, provenance, or Tier-2); \
         got:\n{stderr}"
    );
}

/// A runtime crate manifest declaring a version no compiler carries.
const PLANTED_RUNTIME_MANIFEST: &str =
    "[package]\nname = \"ipe-runtime-rust\"\nversion = \"0.0.0-planted\"\n";

/// Plant a runtime crate root declaring [`PLANTED_RUNTIME_MANIFEST`] at `root`.
fn plant_runtime(root: &Path) -> PathBuf {
    std::fs::create_dir_all(root.join("src")).expect("create planted runtime src");
    let manifest = root.join("Cargo.toml");
    std::fs::write(&manifest, PLANTED_RUNTIME_MANIFEST).expect("write planted runtime manifest");
    manifest
}

#[test]
fn the_audit_links_the_embedded_runtime_whatever_the_environment_and_cwd_name() {
    // The judged program links the compiler's embedded runtime, never one the
    // environment or the working directory names. Every planted runtime here
    // declares a foreign version, so a developer resolution would refuse it as a
    // version mismatch: the audit passing proves none of them was consulted.
    // A pure package skips the jail, so this holds with and without one.
    let parent = temp_pkg("runtime-origin");
    let pkg = parent.join("pkg");
    std::fs::create_dir_all(pkg.join("src")).expect("create package src");
    std::fs::write(
        pkg.join("package.ipe"),
        "module Package exposing (package)\n\n\npackage =\n    { name = \"pure-pkg\", version = \"0.1.0\" }\n",
    )
    .expect("write package.ipe");
    std::fs::write(pkg.join("src").join("Main.ipe"), PURE_MAIN).expect("write Main");
    // An in-repo runtime one directory above the working directory, where the
    // developer's upward walk finds it.
    let walked = plant_runtime(&parent.join("src").join("runtime").join("rust"));
    let override_root = parent.join("override").join("rust");
    let overridden = plant_runtime(&override_root);
    let ipe_home = parent.join("ipe-home");
    let index = empty_index("runtime-origin");

    // The plants sit at the exact paths the developer resolution reads.
    assert_eq!(
        std::fs::read_to_string(&walked).ok().as_deref(),
        Some(PLANTED_RUNTIME_MANIFEST),
        "the walked plant is at `<parent of cwd>/src/runtime/rust/Cargo.toml`"
    );
    assert_eq!(
        std::fs::read_to_string(&overridden).ok().as_deref(),
        Some(PLANTED_RUNTIME_MANIFEST),
        "the override plant is at `<IPE_RUNTIME_DIR>/Cargo.toml`"
    );

    let mut cmd = Command::new(support::ipe_bin());
    cmd.arg("package")
        .arg("audit")
        .arg(&pkg)
        .arg("--index")
        .arg(&index)
        .current_dir(&pkg)
        .env("IPE_RUNTIME_DIR", &override_root)
        .env("IPE_RUNTIME_VENDORED", "1")
        .env("IPE_HOME", &ipe_home);
    let out = run_child(cmd).expect("run ipe package audit");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "the audit ignores every planted runtime; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("all Tier-1 checks passed"),
        "Tier-1 runs to completion against the embedded runtime; got:\n{stdout}"
    );
    assert!(
        !stdout.contains("0.0.0-planted") && !stderr.contains("0.0.0-planted"),
        "no planted runtime is named; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let installed = ipe_home.join("runtime");
    assert!(
        !installed.exists(),
        "the embedded runtime is bundled into the judged crate, never installed under \
         the gate's IPE_HOME at {}",
        installed.display()
    );
    let _ = std::fs::remove_dir_all(&parent);
    let _ = std::fs::remove_dir_all(&index);
}

#[test]
fn the_linked_audit_ignores_a_runtime_override() {
    // The linked analogue of the plant test above: `IPE_RUNTIME_VENDORED` is
    // unset, so a developer resolution would link the `IPE_RUNTIME_DIR` crate.
    // The plant declares this compiler's own version, so the version check
    // passes; its `src/oversized.rs` passes the per-file ceiling, so only a
    // capture of the plant refuses. The audit passing proves the gate never
    // captured it: its emit bundles the embedded runtime.
    let parent = temp_pkg("runtime-linked");
    let pkg = parent.join("pkg");
    std::fs::create_dir_all(pkg.join("src")).expect("create package src");
    std::fs::write(
        pkg.join("package.ipe"),
        "module Package exposing (package)\n\n\npackage =\n    { name = \"pure-pkg\", version = \"0.1.0\" }\n",
    )
    .expect("write package.ipe");
    std::fs::write(pkg.join("src").join("Main.ipe"), PURE_MAIN).expect("write Main");
    let override_root = parent.join("override").join("rust");
    std::fs::create_dir_all(override_root.join("src")).expect("create planted runtime src");
    std::fs::write(
        override_root.join("Cargo.toml"),
        format!(
            "[package]\nname = \"ipe-runtime-rust\"\nversion = \"{}\"\n",
            env!("CARGO_PKG_VERSION")
        ),
    )
    .expect("write planted runtime manifest");
    std::fs::write(
        override_root.join("src").join("lib.rs"),
        "compile_error!(\"planted\");\n",
    )
    .expect("write planted lib.rs");
    let oversized = "// planted\n".repeat(4 * 1024 * 1024 / 11 + 1);
    assert!(
        oversized.len() > 4 * 1024 * 1024,
        "the plant passes the file ceiling"
    );
    std::fs::write(override_root.join("src").join("oversized.rs"), oversized)
        .expect("write oversized plant");
    let ipe_home = parent.join("ipe-home");
    let index = empty_index("runtime-linked");

    let mut cmd = Command::new(support::ipe_bin());
    cmd.arg("package")
        .arg("audit")
        .arg(&pkg)
        .arg("--index")
        .arg(&index)
        .current_dir(&pkg)
        .env("IPE_RUNTIME_DIR", &override_root)
        .env_remove("IPE_RUNTIME_VENDORED")
        .env("IPE_HOME", &ipe_home);
    let out = run_child(cmd).expect("run ipe package audit");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let _ = std::fs::remove_dir_all(&parent);
    let _ = std::fs::remove_dir_all(&index);
    assert!(
        out.status.success(),
        "the linked audit ignores the override; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("all Tier-1 checks passed"),
        "Tier-1 runs to completion against the embedded runtime; got:\n{stdout}"
    );
    assert!(
        !stdout.contains("oversized.rs") && !stderr.contains("oversized.rs"),
        "the planted tree is never captured; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// Write an executable `sh` script at `path` that creates `sentinel`, then runs
/// `tail`.
#[cfg(unix)]
fn sentinel_script(path: &Path, sentinel: &Path, tail: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(
        path,
        format!("#!/bin/sh\necho ran >'{}'\n{tail}\n", sentinel.display()),
    )
    .expect("write sentinel script");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod sentinel script");
}

#[cfg(unix)]
#[test]
fn a_toolchain_file_in_the_audited_package_is_not_resolved() {
    // The judged package may ship a `rust-toolchain.toml` naming a toolchain of
    // its own. No step of the audit resolves a toolchain from the package
    // directory, even when the audit is started there.
    let parent = temp_pkg("toolchain-file");
    let pkg = parent.join("pkg");
    std::fs::create_dir_all(pkg.join("src")).expect("create package src");
    std::fs::write(
        pkg.join("package.ipe"),
        "module Package exposing (package)\n\n\npackage =\n    { name = \"pure-pkg\", version = \"0.1.0\" }\n",
    )
    .expect("write package.ipe");
    std::fs::write(pkg.join("src").join("Main.ipe"), PURE_MAIN).expect("write Main");
    let toolchain = parent.join("toolchain");
    std::fs::create_dir_all(toolchain.join("bin")).expect("create planted toolchain");
    let sentinel = parent.join("sentinel");
    sentinel_script(&toolchain.join("bin").join("rustc"), &sentinel, "exit 1");
    std::fs::write(
        pkg.join("rust-toolchain.toml"),
        format!(
            "[toolchain]\npath = {:?}\n",
            toolchain.display().to_string()
        ),
    )
    .expect("write planted toolchain file");
    let index = empty_index("toolchain-file");

    // POSITIVE CONTROL: a `rustc` started in the package resolves the plant.
    let mut control = Command::new("rustc");
    control
        .arg("-vV")
        .current_dir(&pkg)
        .env_remove("RUSTUP_TOOLCHAIN");
    run_child(control).expect("run rustc in the package");
    assert!(
        sentinel.is_file(),
        "the planted toolchain is the one a `rustc` started in the package resolves"
    );
    std::fs::remove_file(&sentinel).expect("reset sentinel");

    let mut cmd = Command::new(support::ipe_bin());
    cmd.arg("package")
        .arg("audit")
        .arg(&pkg)
        .arg("--index")
        .arg(&index)
        .current_dir(&pkg)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("IPE_BUILD_CACHE")
        .env_remove("IPE_BUILD_CACHE_DIR");
    let out = run_child(cmd).expect("run ipe package audit");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !sentinel.exists(),
        "the audit ran the package's toolchain; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        out.status.success(),
        "a pure package passes; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let _ = std::fs::remove_dir_all(&parent);
    let _ = std::fs::remove_dir_all(&index);
}

// ===========================================================================
// Real-jail differential confinement (wired platforms + IPE_E2E=1)
//
// On Linux/x86_64 the jail is bwrap+seccomp; on macOS it is sandbox-exec; on
// FreeBSD `jail(8)`; on Windows the Job Object + AppContainer returning build
// jail. The reconciler is the SAME on all four — only the jail primitive probed
// in `probe_tools` and the platform-native probe wrapper differ (the POSIX
// `/bin/sh` `untrusted-build.sh` on Linux/macOS/FreeBSD, driven through a
// `/usr/bin/env … /bin/sh` prefix; the Windows-native `untrusted-build.ps1` on
// Windows, driven as `powershell.exe -File … -Tier2Axis <axis> …` because the
// Windows jail runs `payload[0]` directly through `CreateProcessW`, no shell).
// ===========================================================================

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    target_os = "macos",
    target_os = "freebsd",
    target_os = "windows"
))]
mod real_jail {
    use super::PathBuf;
    use std::collections::BTreeSet;
    use std::ffi::OsString;

    use ipe::audit::Check;
    use ipe::audit_native::{
        CERTIFIED_PLATFORM, JailProbeRunner, ProbeExercise, ProbeRunner, StaticReachability,
        TightenableAxis, ToolchainHomes, TrustedWrapper, default_ro_binds, reconcile_native,
        scoped_profile,
    };
    use ipe_ir::Capability;
    use ipe_sandbox::build_jail::build_in_jail;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    use ipe_sandbox::run_jail::BwrapTools;
    use ipe_sandbox::run_jail::{RunJailTools, SandboxProfile};
    use ipe_sandbox::{CanonicalPath, HostTool, JailMounts, host_tool};

    /// Serializes the jailed runs. Each `build_in_jail` holds no state another
    /// run shares; the lock bounds the host load, since every run is a full
    /// jailed build and parallel `--test-threads` would multiply it.
    static JAIL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Probe the host for the jail primitive, returning the [`RunJailTools`] the
    /// jail is built from (bwrap+prlimit on Linux). `None` when the primitive is
    /// absent.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn probe_tools() -> Option<RunJailTools> {
        let caps = ipe_sandbox::probe();
        Some(RunJailTools::Bwrap(BwrapTools {
            bwrap: caps.bwrap?,
            prlimit: caps.prlimit?,
            timeout: caps.timeout,
        }))
    }

    /// macOS: the jail primitive is `sandbox-exec`, resolved from an absolute
    /// `PATH` entry.
    #[cfg(target_os = "macos")]
    fn probe_tools() -> Option<RunJailTools> {
        let sandbox_exec = host_tool::resolve(HostTool::SandboxExec).ok()?;
        Some(RunJailTools::Seatbelt { sandbox_exec })
    }

    /// FreeBSD: the jail primitive is `jail(8)`, which the FreeBSD
    /// `build_in_jail` resolves itself.
    #[cfg(target_os = "freebsd")]
    fn probe_tools() -> Option<RunJailTools> {
        ipe_sandbox::build_jail::require_jail_primitive().ok()?;
        Some(RunJailTools::Native)
    }

    /// Windows: the jail builds its Job Object + `AppContainer` itself; the probe
    /// interpreter `powershell.exe` must resolve for any probe to run.
    #[cfg(target_os = "windows")]
    fn probe_tools() -> Option<RunJailTools> {
        host_tool::resolve(HostTool::PowerShell).ok()?;
        Some(RunJailTools::Native)
    }

    /// The jail tools of a host at the end-to-end tier, proven able to jail.
    ///
    /// Called only past a test's tier gate: this module compiles only where
    /// the platform wires a jail, so at that tier the jail is required.
    ///
    /// # Panics
    ///
    /// When the jail primitive is absent or the clean-exit canary cannot
    /// establish the jail: a host at the end-to-end tier that cannot run the
    /// jail fails the test rather than passing it unrun.
    fn jail_tools() -> RunJailTools {
        let tools = e2e_support::require_present("the OS jail primitive", probe_tools());
        e2e_support::require_host(
            "the jail must establish on a host at the end-to-end tier",
            jail_establishes(&tools),
        );
        tools
    }

    /// A trivial clean-exit payload for the establishment canary — `/bin/true` on
    /// POSIX, `powershell.exe -Command exit 0` on Windows (the jail runs
    /// `payload[0]` directly through `CreateProcessW`, no shell, so the canary is
    /// the interpreter itself).
    #[cfg(not(target_os = "windows"))]
    fn canary_payload(_tools: &RunJailTools) -> Vec<OsString> {
        vec![OsString::from("/bin/true")]
    }

    #[cfg(target_os = "windows")]
    fn canary_payload(_tools: &RunJailTools) -> Vec<OsString> {
        vec![
            host_tool::resolve(HostTool::PowerShell)
                .expect("probe_tools resolved powershell.exe")
                .into_os_string(),
            OsString::from("-NoProfile"),
            OsString::from("-NonInteractive"),
            OsString::from("-Command"),
            OsString::from("exit 0"),
        ]
    }

    /// Run the establishment canary once; `Err` names the non-clean outcome.
    fn jail_establishes(tools: &RunJailTools) -> Result<(), String> {
        static CANARY: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
        CANARY
            .get_or_init(|| {
                let scoped = fresh_scratch("canary");
                let _guard = JAIL_LOCK
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mounts =
                    JailMounts::of_invoker(scoped.clone(), scoped.clone(), default_ro_binds())
                        .expect("checked jail mounts");
                let outcome = build_in_jail(
                    tools,
                    &SandboxProfile::maximally_isolated(),
                    &mounts,
                    &canary_payload(tools),
                );
                let _ = std::fs::remove_dir_all(scoped.as_path());
                if outcome.is_clean() {
                    Ok(())
                } else {
                    Err(format!("{outcome:?}"))
                }
            })
            .clone()
    }

    fn fresh_scratch(tag: &str) -> CanonicalPath {
        let dir = crate::support::scratch_root().join(format!(
            "ipe-tier2-e2e-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch");
        CanonicalPath::resolve(&dir).expect("canonical scratch")
    }

    /// The invoking user's toolchain, as production resolves it.
    fn invoker_toolchain() -> ToolchainHomes {
        ToolchainHomes::of_invoker()
            .expect("the test environment's toolchain homes are absolute or unset")
    }

    fn set(caps: &[Capability]) -> BTreeSet<Capability> {
        caps.iter().copied().collect()
    }

    /// A static-reachability stub for the E2E cross-check.
    struct FixedScan {
        reaches: BTreeSet<Capability>,
    }
    impl StaticReachability for FixedScan {
        fn reaches(&self, axis: TightenableAxis) -> bool {
            self.reaches.contains(&axis.capability())
        }
    }

    /// Build a real jail-backed runner exercising `exercised`, holding the two
    /// scratch dirs alive for the run's duration.
    struct Harness {
        scoped_tmp: CanonicalPath,
        working_tree: CanonicalPath,
        wrapper: TrustedWrapper,
    }

    impl Harness {
        fn new(tag: &str) -> Self {
            let scoped_tmp = fresh_scratch(&format!("{tag}-scratch"));
            let working_tree = fresh_scratch(&format!("{tag}-worktree"));
            Self {
                scoped_tmp,
                working_tree,
                wrapper: TrustedWrapper::embedded(),
            }
        }

        fn runner<'a>(
            &self,
            tools: &'a RunJailTools,
            exercised: Vec<TightenableAxis>,
        ) -> JailProbeRunner<'a> {
            JailProbeRunner::new(
                tools,
                self.wrapper.clone(),
                self.scoped_tmp.clone(),
                self.working_tree.clone(),
                default_ro_binds(),
                exercised,
                ProbeExercise::WrapperProbeOnly,
            )
            .expect("checked jail mounts")
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.scoped_tmp.as_path());
            let _ = std::fs::remove_dir_all(self.working_tree.as_path());
        }
    }

    #[test]
    fn used_but_undeclared_network_rejects_naming_the_axis_standing_canary() {
        // THE SEAL'S RED CANARY: native code opens a socket (exercises network)
        // while declaring `[]`. Under the declared-scoped jail (network withheld)
        // the socket is denied → REJECT naming the network axis. This MUST stay
        // red if the admit predicate ever regresses.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        let tools = jail_tools();
        let declared = BTreeSet::new();
        let scoped = scoped_profile(&declared).expect("lower profile");
        let harness = Harness::new("canary-net");
        let _guard = JAIL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let runner = harness.runner(&tools, vec![TightenableAxis::Network]);
        let scan = FixedScan {
            reaches: BTreeSet::new(),
        };
        let verdict = reconcile_native(&declared, &runner, &scan, &scoped);
        let r = verdict.expect_err("a socket under a []-scoped jail must reject");
        assert_eq!(r.check, Check::NativeTier2);
        assert!(
            r.message.contains("network") && r.message.contains("hidden effect"),
            "the reject names the network axis as a hidden effect: {}",
            r.message
        );
    }

    #[test]
    fn used_but_undeclared_filesystem_rejects_naming_filesystem() {
        // Native code writes out-of-scratch (exercises filesystem) while declaring
        // `[]`. Under the declared-scoped jail (filesystem withheld) the write is
        // denied → REJECT naming filesystem.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        let tools = jail_tools();
        let declared = BTreeSet::new();
        let scoped = scoped_profile(&declared).expect("lower profile");
        let harness = Harness::new("canary-fs");
        let _guard = JAIL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let runner = harness.runner(&tools, vec![TightenableAxis::Filesystem]);
        let scan = FixedScan {
            reaches: BTreeSet::new(),
        };
        let r = reconcile_native(&declared, &runner, &scan, &scoped)
            .expect_err("an out-of-scratch write under a []-scoped jail must reject");
        assert!(r.message.contains("filesystem"), "{}", r.message);
    }

    #[test]
    fn a_benign_network_package_declaring_exactly_its_axis_is_accepted() {
        // POSITIVE control: declares `network`; native code opens a socket. The
        // declared-scoped jail GRANTS network → the socket reaches → clean. The
        // tightening run (network withheld) DENIES the socket → the axis is needed
        // → not over-broad → ACCEPT. The clean result requires the probe's
        // positive clean exit (not a broken jail), because the same jail denies
        // the socket when network is withheld.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        let tools = jail_tools();
        let declared = set(&[Capability::Network]);
        let scoped = scoped_profile(&declared).expect("lower profile");
        let harness = Harness::new("benign-net");
        let _guard = JAIL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let runner = harness.runner(&tools, vec![TightenableAxis::Network]);
        // The static scan reaches network too (the wrapper opens a socket), so a
        // needed axis is never mis-flagged unused.
        let scan = FixedScan {
            reaches: set(&[Capability::Network]),
        };
        reconcile_native(&declared, &runner, &scan, &scoped)
            .expect("a benign network package declaring exactly its axis must be accepted");
    }

    #[test]
    fn the_certified_platform_names_this_host_jail() {
        // The certify label names exactly the wired jail on THIS host, so a
        // certify never claims a platform whose jail did not run.
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!(CERTIFIED_PLATFORM, "linux-x64");
        #[cfg(target_os = "macos")]
        assert_eq!(CERTIFIED_PLATFORM, "macos-arm64");
        #[cfg(target_os = "freebsd")]
        assert_eq!(CERTIFIED_PLATFORM, "freebsd-x64");
        #[cfg(target_os = "windows")]
        assert_eq!(CERTIFIED_PLATFORM, "windows-x64");
    }

    // ── real untrusted `cargo build` as the wrapper's child (the certify path) ──
    //
    // These drive the SAME reconciler production wires, but with a real
    // `ProbeExercise::RealBuild` running an actual `cargo build` inside the jail as
    // the wrapper's child — proving at the OS boundary that (i) a confined clean
    // build+link genuinely CERTIFIES (the first real certification) and (ii) a
    // build whose `build.rs` reaches a withheld axis REJECTS naming the axis. A
    // reduced purpose-built crate (design §7.2) keeps the always-run canary cheap:
    // no registry deps, so `--offline` needs no vendoring.

    /// Write a minimal, self-contained cargo crate into `dir`. When `net_reach`
    /// is set, its `build.rs` attempts a TCP connect at build time — a genuine,
    /// deterministic network capability demand. Otherwise the build is inert
    /// (reaches no axis) and must certify clean under any scoped jail.
    fn write_min_crate(dir: &std::path::Path, net_reach: bool) {
        std::fs::create_dir_all(dir.join("src")).expect("crate src");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"tier2min\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n\
             [[bin]]\nname = \"tier2_probe\"\npath = \"src/main.rs\"\n\n[workspace]\n",
        )
        .expect("Cargo.toml");
        std::fs::write(
            dir.join("src").join("main.rs"),
            "fn main() { std::hint::black_box(0u8); }\n",
        )
        .expect("main.rs");
        if net_reach {
            // A build-time network reach the build GENUINELY needs: it propagates
            // the connect error, so a jail withholding `network` (net namespace
            // unshared) makes the connect fail → build.rs errors → cargo exits
            // non-zero → the full run decodes BuildFailed (a real OS-boundary
            // reject). A `let _ =`-ignored connect would be a no-op (a caught denial
            // is no effect), which correctly reads as clean — so the negative must
            // propagate to prove the build truly demanded the withheld axis.
            std::fs::write(
                dir.join("build.rs"),
                "use std::net::TcpStream;\nuse std::time::Duration;\n\
                 fn main() {\n    \
                 let addr: std::net::SocketAddr = \"140.82.112.3:443\".parse().unwrap();\n    \
                 TcpStream::connect_timeout(&addr, Duration::from_secs(5))\n        \
                 .expect(\"tier2 negative fixture: build genuinely needs network\");\n}\n",
            )
            .expect("build.rs");
        }
    }

    /// The `cargo build` argv for the min crate, `--offline` with a scratch-local
    /// target dir (no registry deps, so offline needs no vendoring). Cargo is
    /// invoked by ABSOLUTE path: the in-jail PATH is a fixed `/usr/bin:/bin`, so a
    /// bare `cargo` is unfindable; the toolchain bind makes the absolute path
    /// executable.
    fn min_build_argv(crate_dir: &std::path::Path) -> Vec<OsString> {
        let cargo = require_cargo().into_os_string();
        vec![
            cargo,
            OsString::from("build"),
            OsString::from("--offline"),
            OsString::from("--bin"),
            OsString::from("tier2_probe"),
            OsString::from("--manifest-path"),
            crate_dir.join("Cargo.toml").into_os_string(),
            OsString::from("--target-dir"),
            crate_dir.join("target").into_os_string(),
        ]
    }

    fn real_build_runner<'a>(
        harness: &Harness,
        tools: &'a RunJailTools,
        exercise: ProbeExercise,
    ) -> JailProbeRunner<'a> {
        // The runner binds the exercise's toolchain (read-only) itself.
        let ro_binds = default_ro_binds();
        JailProbeRunner::new(
            tools,
            harness.wrapper.clone(),
            harness.scoped_tmp.clone(),
            harness.working_tree.clone(),
            ro_binds,
            // Unused on the real-build path (full run is child-exit-only; tighten
            // probes the single declared axis under test).
            vec![TightenableAxis::Network, TightenableAxis::Filesystem],
            exercise,
        )
        .expect("checked jail mounts")
    }

    #[test]
    fn a_confined_clean_build_genuinely_certifies_the_first_real_certification() {
        // POSITIVE: a native crate whose build reaches NO withheld axis, built
        // under a jail scoped to `[network]` (which it declares but its build does
        // not need). The declared-scoped run is clean; the tighten run removes
        // network, still clean, but the static scan reaches network → not flagged
        // unused → reconcile Ok. This is the shape production turns into the single
        // `Certified` — proven here through the REAL jail with a REAL cargo build.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        let tools = jail_tools();
        let declared = set(&[Capability::Network]);
        let scoped = scoped_profile(&declared).expect("lower profile");
        let harness = Harness::new("certify-clean");
        // The crate + its target live in the ALWAYS-writable scratch (`scoped_tmp`),
        // not the filesystem-axis-gated working tree — so a filesystem-withholding
        // jail (declared=[network]) can still build it. A withheld axis is withheld
        // by capability REMOVAL (net namespace), not by making the build unwritable.
        let crate_dir = harness.scoped_tmp.as_path().join("tier2min");
        write_min_crate(&crate_dir, false);
        let _guard = JAIL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let exercise = ProbeExercise::real_build(min_build_argv(&crate_dir), invoker_toolchain())
            .expect("non-empty argv");
        assert!(
            exercise.is_real_build(),
            "the certify guard needs a real build"
        );
        let runner = real_build_runner(&harness, &tools, exercise);
        let scan = FixedScan {
            reaches: set(&[Capability::Network]),
        };
        let verdict = reconcile_native(&declared, &runner, &scan, &scoped);
        // The canary established the jail and cargo resolved, so a build that
        // fails under it is a defect of the jail's toolchain reach, never an
        // environment gap to pass over. A real clean IS the certification.
        if let Err(r) = verdict {
            panic!("a confined clean build must certify, got: {r}");
        }
    }

    #[test]
    fn a_build_that_reaches_network_under_a_withholding_jail_rejects_at_the_os_boundary() {
        // NEGATIVE (OS-boundary): a native crate whose `build.rs` opens a socket at
        // build time, built under a `[]`-scoped jail (network withheld). The
        // build's socket is denied by the jail; the wrapper's post-build network
        // probe under the same withheld jail is ALSO denied → Denied{network} →
        // REJECT naming the axis. A real OS denial, not a scripted-runner verdict.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        let tools = jail_tools();
        let declared = BTreeSet::new();
        let scoped = scoped_profile(&declared).expect("lower profile");
        let harness = Harness::new("reject-netbuild");
        // Build in the always-writable scratch (see the positive test).
        let crate_dir = harness.scoped_tmp.as_path().join("tier2min");
        write_min_crate(&crate_dir, true);
        let _guard = JAIL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let exercise = ProbeExercise::real_build(min_build_argv(&crate_dir), invoker_toolchain())
            .expect("non-empty argv");
        let runner = real_build_runner(&harness, &tools, exercise);
        let scan = FixedScan {
            reaches: BTreeSet::new(),
        };
        let r = reconcile_native(&declared, &runner, &scan, &scoped)
            .expect_err("a build reaching network under a []-scoped jail must reject");
        assert_eq!(r.check, Check::NativeTier2);
        // On the full declared-scoped run the wrapper runs NO fabricated fixed axis
        // probe; the signal is the child build's own OS-boundary failure (the
        // net-namespace-unshared build.rs connect fails → cargo non-zero → decoded
        // BuildFailed). The reject is real and fail-closed; axis NAMING on the full
        // run is deliberately traded for not fabricating a demand the package never
        // made (the single-axis canaries above name the axis). If cargo is
        // unreachable inside the jail the build also fails closed — never a false
        // clean, never a certify.
        assert!(
            r.message.contains("failed to build") || r.message.contains("network"),
            "the reject is a real OS-boundary failure (BuildFailed or a named axis): {}",
            r.message
        );
        assert!(
            !r.message.contains("passed"),
            "a build reaching a withheld axis must never certify: {}",
            r.message
        );
    }

    /// `cargo`, resolved from an absolute `PATH` entry as the audit resolves it.
    ///
    /// # Panics
    ///
    /// When no cargo resolves: the end-to-end tier runs under cargo, so an
    /// unresolvable one is a host defect, never a skip.
    fn require_cargo() -> PathBuf {
        e2e_support::require_host(
            "cargo must resolve from an absolute PATH entry",
            host_tool::resolve(HostTool::Cargo),
        )
        .into()
    }

    // Keep the imports honest under all cfgs.
    #[allow(dead_code)]
    fn _uses(_: &dyn ProbeRunner) {}

    // ── end-to-end certify through the production `native_tier2` path ──────────
    //
    // The canaries above drive `reconcile_native` / `JailProbeRunner` directly.
    // This exercise drives the WHOLE `native_tier2` entry: a real
    // `package.ipe` `rustDependencies` package with a genuine probeable binding is built to
    // its emitted app crate, then `native_tier2` emits the Tier-2 probe crate,
    // builds it under the declared-scoped jail as the wrapper's child, and
    // reconciles it — asserting the single `Tier2Outcome::Certified`. It is the
    // regression that a legitimate native package is REACHABLY certifiable, not
    // only fail-closed-rejectable.

    use ipe::audit_native::{NativeAudit, Tier2Outcome, native_tier2};
    use ipe_ffi::driver::{FfiCache, install_from_inspection};

    /// A directory under `~/.cache/ipe/` (never `/tmp`, which the jail masks with
    /// a tmpfs): the emitted app crate, the bound crate, and the runtime copy the
    /// jailed probe build reads must all live where `--ro-bind / /` can see them.
    ///
    /// The directory is removed when the returned [`E2eBase`] drops, so a
    /// failing assertion does not leave the staged trees behind.
    fn non_tmp_base(tag: &str) -> E2eBase {
        let base = dirs_cache_root()
            .join("ipe")
            .join("tier2-e2e")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create non-tmp e2e base");
        E2eBase(base)
    }

    /// A [`non_tmp_base`] directory, removed with everything under it on drop
    /// (a panicking test included).
    #[derive(Debug)]
    struct E2eBase(PathBuf);

    impl std::ops::Deref for E2eBase {
        type Target = std::path::Path;

        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for E2eBase {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::ffi::OsStr> for E2eBase {
        fn as_ref(&self) -> &std::ffi::OsStr {
            self.0.as_os_str()
        }
    }

    impl Drop for E2eBase {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// `$XDG_CACHE_HOME` or `~/.cache` — the write-boundary root the project
    /// pins scratch and target state under (never `/tmp`).
    fn dirs_cache_root() -> PathBuf {
        ipe_env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| ipe_sandbox::home::home_dir().ok().map(|h| h.join(".cache")))
            .expect("HOME or XDG_CACHE_HOME set")
    }

    /// A genuine probeable binding: a pure crate function `checksum(String) ->
    /// Int`. A pure `i64`-returning shape survives the binding gate and the
    /// interface DCE, so the emitted `src/ffi.rs` carries the wrapper the probe
    /// references — the shape a real certify rests on.
    fn seed_pure_ffi_cache(project_root: &std::path::Path) -> bool {
        let cache = FfiCache::at_project_root(project_root);
        let doc = serde_json::json!({
            "pkg": "csum",
            "name": "csum",
            "version": "0.1.0",
            "functions": [
                {
                    "name": "checksum",
                    "params": [{"name": "data", "type": "String", "ipeType": "String",
                                "rustType": "String"}],
                    "results": [{"name": "", "type": "Int", "rustType": "i64"}],
                    "effect": "pure"
                }
            ],
            "errors": [],
            "transitiveDeps": [{"ident": "csum", "name": "csum", "version": "0.1.0"}],
            "types": []
        });
        install_from_inspection(&cache, &doc.to_string()).is_ok()
    }

    /// The fixture program CALLS the binding, so it survives DCE into `src/ffi.rs`
    /// — a package whose native surface is genuinely reached, the only shape a
    /// certify may rest on.
    const CSUM_MAIN: &str = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        import Ipe.String as String\n\
        import Rust.Csum as Csum\n\n\
        main =\n\
        \x20   case Csum.checksum \"abc\" of\n\
        \x20       Ok n -> Io.println (String.fromInt n)\n\
        \x20       Err _ -> Io.println \"err\"\n";

    /// Write the real bound crate `csum` (a pure `checksum`), returning its dir.
    /// When `net_reach` is set the crate carries a `build.rs` that connects a TCP
    /// socket at build time — a genuine, undeclared network reach: under a jail
    /// scoped to a set WITHOUT network the connect fails, the build.rs propagates
    /// it, cargo exits non-zero, and the probe build is `BuildFailed` (a real
    /// OS-boundary reject). Otherwise the crate is pure and its probe build is
    /// clean.
    fn write_csum_crate(base: &std::path::Path, net_reach: bool) -> PathBuf {
        let dir = base.join("csum");
        std::fs::create_dir_all(dir.join("src")).expect("csum src");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"csum\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        )
        .expect("csum Cargo.toml");
        std::fs::write(
            dir.join("src/lib.rs"),
            "pub fn checksum(data: String) -> i64 {\n    \
             data.bytes().map(i64::from).sum()\n}\n",
        )
        .expect("csum lib.rs");
        if net_reach {
            // A build-time connect the build GENUINELY needs (it propagates the
            // error): a jail withholding `network` makes the connect fail → build.rs
            // errors → cargo non-zero → BuildFailed. A `let _ =`-ignored connect
            // would be a no-op (a caught denial is no effect) and read as clean, so
            // the negative must propagate to prove the build truly demanded network.
            std::fs::write(
                dir.join("build.rs"),
                "use std::net::TcpStream;\nuse std::time::Duration;\n\
                 fn main() {\n    \
                 let addr: std::net::SocketAddr = \"140.82.112.3:443\".parse().unwrap();\n    \
                 TcpStream::connect_timeout(&addr, Duration::from_secs(5))\n        \
                 .expect(\"tier2 e2e negative: build genuinely needs network\");\n}\n",
            )
            .expect("csum build.rs");
        }
        dir
    }

    /// Set up a real `package.ipe` `rustDependencies` package that CALLS its binding, emit
    /// its app crate under `base/out`, and repoint the bound-crate pin at the
    /// local fixture crate so an offline probe build resolves it, then
    /// provision its dependency universe. Returns the package root and the
    /// provisioned emitted crate.
    fn emit_real_native_package(
        base: &std::path::Path,
        net_reach: bool,
    ) -> (PathBuf, ProvisionedCrate) {
        let runtime = e2e_support::require_runtime().into_path_buf();
        let pkg = base.join("pkg");
        std::fs::create_dir_all(pkg.join("src")).expect("pkg src");
        // The FFI cache (not the manifest) supplies the native `csum` surface;
        // the manifest only needs to name the rust dependency (the legacy reader
        // captured only its name + version, never a path). The crate's path is
        // used below to repoint the emitted manifest at the local fixture.
        let csum = write_csum_crate(base, net_reach);
        std::fs::write(
            pkg.join("package.ipe"),
            "module Package exposing (package)\n\n\npackage =\n\
             \x20   { name = \"csumpkg\"\n\
             \x20   , version = \"0.1.0\"\n\
             \x20   , rustDependencies = [ rustDep \"csum\" \"=0.1.0\" ]\n\
             \x20   }\n",
        )
        .expect("package.ipe");
        std::fs::write(pkg.join("src").join("Main.ipe"), CSUM_MAIN).expect("Main.ipe");
        assert!(seed_pure_ffi_cache(&pkg), "seed the FFI cache");

        let out = base.join("out");
        ipe::build_project(&pkg.join("package.ipe"), &out, &runtime)
            .expect("emitting the native package must succeed");

        // The reached binding must survive DCE into `src/ffi.rs` (the surface the
        // probe references).
        let ffi_rs =
            std::fs::read_to_string(out.join("src").join("ffi.rs")).expect("emitted src/ffi.rs");
        assert!(
            ffi_rs.contains("pub fn csum_checksum"),
            "the reached binding must survive into src/ffi.rs:\n{ffi_rs}"
        );

        // The FFI cache pins the bound crate as a registry version; repoint it at
        // the local fixture crate so the offline probe build resolves it (a
        // fixture crate cannot live on a registry). This changes WHERE `csum` comes
        // from, never what the emitted code says.
        let manifest_path = out.join("Cargo.toml");
        let manifest = std::fs::read_to_string(&manifest_path).expect("emitted manifest");
        assert!(
            manifest.contains("csum = \"=0.1.0\""),
            "emitted manifest pins the bound crate as a registry version:\n{manifest}"
        );
        let patched = manifest.replace(
            "csum = \"=0.1.0\"",
            &format!("csum = {{ path = {:?} }}", csum.display().to_string()),
        );
        std::fs::write(&manifest_path, patched).expect("patched manifest");
        (pkg, provision_offline_universe(out))
    }

    /// An emitted app crate whose whole dependency universe sits in the
    /// invoker's registry cache, so every `--offline` build of it resolves and
    /// finds its sources. Only [`provision_offline_universe`] builds one, so
    /// holding one proves the provisioning step ran.
    struct ProvisionedCrate {
        dir: PathBuf,
    }

    impl ProvisionedCrate {
        fn dir(&self) -> &std::path::Path {
            &self.dir
        }
    }

    /// The one provisioning step for an emitted crate's `--offline` builds.
    ///
    /// The production probe build seeds its lock from the pinned set, narrows
    /// it `--offline`, and builds `--offline --locked` inside the jail, from the
    /// registry cache alone. The emitted manifest's universe is wider than the
    /// workspace's (its optional allocator dependency `dlmalloc` resolves into
    /// every lock), so a cache warmed by the workspace build, or by whichever
    /// test ran first, does not hold it. The lock is seeded from the same pinned
    /// bytes production seeds from, so the networked `cargo fetch`, outside any
    /// jail, keeps every pinned version and resolves only the crate's own
    /// additions into `dir/Cargo.lock`, downloading every locked package: the
    /// versions production reads, never a fresh resolve's newer ones an empty
    /// CI cache would then lack. The `--offline --locked` re-fetch proves the
    /// cache holds the universe before any offline build runs.
    ///
    /// # Panics
    ///
    /// When either fetch fails: an unprovisioned universe fails the test.
    fn provision_offline_universe(dir: PathBuf) -> ProvisionedCrate {
        provision_into(&dir, None);
        ProvisionedCrate { dir }
    }

    /// The networked fetch, then the `--offline --locked` proof, of the crate
    /// at `dir` into `cargo_home` (the invoker's when `None`).
    fn provision_into(dir: &std::path::Path, cargo_home: Option<&std::path::Path>) {
        let pinned = ipe::pinned_deps::pinned_set().expect("the embedded pinned set parses");
        std::fs::write(dir.join("Cargo.lock"), pinned.seed_bytes())
            .expect("seed the emitted crate's lock from the pinned set");
        for mode in [Fetch::Networked, Fetch::OfflineLocked] {
            let out = cargo_fetch(dir, mode, cargo_home);
            assert!(
                out.status.success(),
                "provisioning the emitted crate's dependency universe must succeed \
                 ({mode:?}):\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// How a `cargo fetch` reaches the registry.
    #[derive(Debug, Clone, Copy)]
    enum Fetch {
        Networked,
        OfflineLocked,
    }

    /// `cargo fetch` over the crate at `dir`, in `mode`, against `cargo_home`
    /// (the invoker's when `None`).
    fn cargo_fetch(
        dir: &std::path::Path,
        mode: Fetch,
        cargo_home: Option<&std::path::Path>,
    ) -> e2e_support::BoundedOutput {
        let mut fetch = std::process::Command::new(require_cargo());
        fetch.arg("fetch");
        match mode {
            Fetch::Networked => {}
            Fetch::OfflineLocked => {
                fetch.arg("--offline").arg("--locked");
            }
        }
        if let Some(home) = cargo_home {
            fetch.env("CARGO_HOME", home);
        }
        fetch
            .arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .stdin(std::process::Stdio::null());
        e2e_support::require_host("cargo fetch must run", super::run_child(fetch))
    }

    /// Build the Tier-2 probe crate `native_tier2` emitted into `out`, OUTSIDE the
    /// jail. THE SEAL: the emitted probe must `cargo build`. The probe crate root
    /// must re-export the runtime prelude the shared `src/ffi.rs` names, and must
    /// reference exactly the DCE-emitted wrapper set — either broken yields an
    /// `E0425`/unresolved-path here, so this fails HARD rather than being masked by
    /// a jail/environment skip.
    fn assert_probe_crate_compiles(provisioned: &ProvisionedCrate, probe_target: &std::path::Path) {
        let out = provisioned.dir();
        assert!(
            out.join("src").join("tier2_probe.rs").is_file(),
            "native_tier2 must have emitted the probe crate"
        );
        let mut probe_cmd = std::process::Command::new(require_cargo());
        probe_cmd
            .arg("build")
            .arg("--offline")
            .arg("--locked")
            .arg("--bin")
            .arg("tier2_probe")
            .arg("--manifest-path")
            .arg(out.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(probe_target);
        let probe_build =
            e2e_support::require_host("the probe build must run", super::run_child(probe_cmd));
        assert!(
            probe_build.status.success(),
            "the emitted Tier-2 probe crate must compile (THE SEAL: emit ⇒ build).\n\
             stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&probe_build.stdout),
            String::from_utf8_lossy(&probe_build.stderr),
        );
    }

    #[test]
    fn an_emitted_crate_offline_build_needs_the_provisioning_step() {
        // The emitted crate's `--offline --locked` universe is NOT whatever cache
        // the host happens to hold: against an empty registry cache the offline
        // resolve fails, and the one provisioning step is what makes it succeed.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        let base = non_tmp_base("provision");
        let (_pkg, provisioned) = emit_real_native_package(&base, false);
        let empty_home = base.join("empty-cargo-home");
        std::fs::create_dir_all(&empty_home).expect("empty cargo home");
        let unprovisioned = cargo_fetch(provisioned.dir(), Fetch::OfflineLocked, Some(&empty_home));
        assert!(
            !unprovisioned.status.success(),
            "an offline fetch against an empty registry cache must fail; otherwise the \
             provisioning step proves nothing:\n{}",
            String::from_utf8_lossy(&unprovisioned.stderr)
        );
        provision_into(provisioned.dir(), Some(&empty_home));
    }

    #[test]
    fn a_real_native_package_with_a_probeable_binding_certifies_end_to_end() {
        // A legitimate native package must be REACHABLY certifiable, not only
        // fail-closed-rejectable: drive the whole `native_tier2` entry over a real
        // `package.ipe` `rustDependencies` package with a probeable binding and assert it
        // reaches `Certified`.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("certify");
        let (pkg, provisioned) = emit_real_native_package(&base, false);

        let declared: BTreeSet<Capability> = set(&[Capability::NativeFfi]);
        let _guard = JAIL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let verdict = native_tier2(&NativeAudit {
            declared: &declared,
            has_rust_deps: true,
            root: &pkg,
            captured: &ipe::project::PackageSnapshot::capture(&pkg).expect("capture the package"),
            bindings: None,
            emitted_dir: provisioned.dir(),
        });
        assert_probe_crate_compiles(&provisioned, &base.join("probe-target"));

        match verdict {
            Ok(outcome) => {
                assert_eq!(
                    outcome,
                    Tier2Outcome::Certified {
                        platform: CERTIFIED_PLATFORM
                    },
                    "a native-bearing package certifies on this host's wired jail, \
                     never skips Tier-2"
                );
                eprintln!(
                    "audit_native e2e: native package CERTIFIED on {CERTIFIED_PLATFORM} \
                     (reachable native certification)"
                );
            }
            // The probe crate compiled outside the jail (asserted above) and the
            // canary established the jail, so a reject here is a false reject of
            // a benign package, never an environment gap to pass over.
            Err(e) => panic!("a benign native package must certify on this host's jail: {e}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_cargo_config_above_the_scratch_is_never_read() {
        // The audit's unjailed cargo steps run in a scratch the gate proved
        // private, so a `.cargo/config.toml` above the emitted crate, naming a
        // `rustc` wrapper, steers none of them.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("config-above");
        let (pkg, provisioned) = emit_real_native_package(&base, false);

        // Planted after provisioning, so only the children below can meet it.
        let sentinel = base.join("sentinel");
        let wrapper = base.join("rustc-wrapper.sh");
        super::sentinel_script(&wrapper, &sentinel, "exec \"$@\"");
        std::fs::create_dir_all(base.join(".cargo")).expect("planted config dir");
        std::fs::write(
            base.join(".cargo").join("config.toml"),
            format!(
                "[build]\nrustc-wrapper = {:?}\n",
                wrapper.display().to_string()
            ),
        )
        .expect("planted config");

        // POSITIVE CONTROL: a cargo started in the emitted crate reads it. The
        // rustc-info cache stays off so no later child is answered from it.
        let mut control = std::process::Command::new(require_cargo());
        control
            .args(["tree", "--offline", "--depth", "0", "--manifest-path"])
            .arg(provisioned.dir().join("Cargo.toml"))
            .current_dir(provisioned.dir())
            .env("CARGO_CACHE_RUSTC_INFO", "0")
            .env_remove("RUSTC_WRAPPER");
        e2e_support::require_host("the control cargo must run", super::run_child(control));
        assert!(
            sentinel.is_file(),
            "the planted wrapper is the one a cargo started under it runs"
        );
        std::fs::remove_file(&sentinel).expect("reset sentinel");

        let declared: BTreeSet<Capability> = set(&[Capability::NativeFfi]);
        let _guard = JAIL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let verdict = native_tier2(&NativeAudit {
            declared: &declared,
            has_rust_deps: true,
            root: &pkg,
            captured: &ipe::project::PackageSnapshot::capture(&pkg).expect("capture the package"),
            bindings: None,
            emitted_dir: provisioned.dir(),
        });
        assert!(
            !sentinel.exists(),
            "no child of the audit reads configuration above the emitted crate"
        );
        match verdict {
            Ok(outcome) => assert_eq!(
                outcome,
                Tier2Outcome::Certified {
                    platform: CERTIFIED_PLATFORM
                },
                "the audit ran its cargo steps through to a certification"
            ),
            Err(e) => panic!("a benign native package must certify on this host's jail: {e}"),
        }
    }

    /// A cargo home at `staged` holding the invoker's registry index (copied),
    /// `bin` tools and, of its archive cache, exactly the `archives` named
    /// (hard-linked, copied across filesystems), with NO unpacked
    /// `registry/src`: the shape a restored CI cache, or a cache a build
    /// filled, leaves. The invoker's home is only read.
    // A POSIX jail alone binds the cargo home read-only.
    #[cfg(not(target_os = "windows"))]
    fn stage_cargo_home_without_sources(
        real: &std::path::Path,
        staged: &std::path::Path,
        archives: &BTreeSet<String>,
    ) {
        let registry = staged.join("registry");
        copy_tree(
            &real.join("registry").join("index"),
            &registry.join("index"),
            Stage::Copy,
            0,
        );
        let staged_archives = stage_archives(
            &real.join("registry").join("cache"),
            &registry.join("cache"),
            archives,
        );
        assert_eq!(
            &staged_archives, archives,
            "the invoker's registry cache must hold every archive the build reads"
        );
        copy_tree(&real.join("bin"), &staged.join("bin"), Stage::Link, 0);
        assert!(
            staged.join("bin").join("cargo").is_file(),
            "the staged cargo home must hold the invoker's `cargo`"
        );
        assert!(
            !registry.join("src").exists(),
            "the staged cargo home must start with no unpacked sources"
        );
    }

    /// Hard-link (copy across filesystems) each registry's archive under
    /// `from` whose file name `archives` holds into the same registry under
    /// `to`. Returns the names placed.
    #[cfg(not(target_os = "windows"))]
    fn stage_archives(
        from: &std::path::Path,
        to: &std::path::Path,
        archives: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut placed = BTreeSet::new();
        for registry in std::fs::read_dir(from).expect("read the registry cache") {
            let registry = registry.expect("read a registry cache entry").path();
            if !registry.is_dir() {
                continue;
            }
            let name = registry
                .file_name()
                .expect("a registry cache directory name");
            let into = to.join(name);
            std::fs::create_dir_all(&into).expect("create a staged registry cache");
            for archive in std::fs::read_dir(&registry).expect("read a registry's archives") {
                let archive = archive.expect("read an archive entry").path();
                let Some(file) = archive.file_name().and_then(|f| f.to_str()) else {
                    continue;
                };
                if archives.contains(file) {
                    let target = into.join(file);
                    std::fs::hard_link(&archive, &target)
                        .or_else(|_| std::fs::copy(&archive, &target).map(|_| ()))
                        .expect("stage an archive");
                    placed.insert(file.to_owned());
                }
            }
        }
        placed
    }

    /// The `.crate` archive names of the registry packages a target-less
    /// `cargo build` of the crate at `dir` reads: its host-platform normal and
    /// build edges under its lock, listed by `cargo tree` over the invoker's
    /// cargo home.
    #[cfg(not(target_os = "windows"))]
    fn build_read_archives(dir: &std::path::Path) -> BTreeSet<String> {
        let mut tree = std::process::Command::new(require_cargo());
        tree.args([
            "tree",
            "--offline",
            "--locked",
            "--target",
            "host-tuple",
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--manifest-path",
        ])
        .arg(dir.join("Cargo.toml"))
        .stdin(std::process::Stdio::null());
        let out = e2e_support::require_host("cargo tree must run", super::run_child(tree));
        assert!(
            out.status.success(),
            "listing the emitted crate's build graph must succeed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                // `name vX.Y.Z`, then a path package's directory ` (/…)`, a
                // proc macro's ` (proc-macro)` or a repeat's ` (*)`.
                let mut words = line.split_whitespace();
                let name = words.next()?;
                let version = words.next()?.strip_prefix('v')?;
                if words.any(|word| word.starts_with("(/")) {
                    return None;
                }
                Some(format!("{name}-{version}.crate"))
            })
            .collect()
    }

    /// The number of registry packages the lock of the crate at `dir` pins.
    #[cfg(not(target_os = "windows"))]
    fn locked_registry_packages(dir: &std::path::Path) -> usize {
        std::fs::read_to_string(dir.join("Cargo.lock"))
            .expect("the provisioned lock")
            .lines()
            .filter(|line| line.starts_with("source = \"registry+"))
            .count()
    }

    /// How [`copy_tree`] places a file.
    #[cfg(not(target_os = "windows"))]
    #[derive(Debug, Clone, Copy)]
    enum Stage {
        /// A fresh copy, for files cargo may rewrite in place (the index).
        Copy,
        /// A hard link (a copy across filesystems), for files nothing rewrites.
        Link,
    }

    /// The deepest directory [`copy_tree`] descends: a registry tree is three
    /// levels deep, so a deeper one is not a registry tree.
    #[cfg(not(target_os = "windows"))]
    const STAGE_MAX_DEPTH: usize = 8;

    /// Place every regular file under `from` at the same relative path under `to`.
    #[cfg(not(target_os = "windows"))]
    fn copy_tree(from: &std::path::Path, to: &std::path::Path, how: Stage, depth: usize) {
        assert!(
            depth <= STAGE_MAX_DEPTH,
            "registry tree deeper than expected: {}",
            from.display()
        );
        std::fs::create_dir_all(to).expect("create staged registry dir");
        let Ok(entries) = std::fs::read_dir(from) else {
            return;
        };
        for entry in entries {
            let entry = entry.expect("read registry entry");
            // A link (a rustup proxy in `bin`) is placed as the file it names,
            // so the staged tree resolves without the invoker's home.
            let source = std::fs::canonicalize(entry.path()).expect("resolve registry entry");
            let target = to.join(entry.file_name());
            if source.is_dir() {
                copy_tree(&source, &target, how, depth + 1);
            } else if source.is_file() {
                let placed = match how {
                    Stage::Copy => std::fs::copy(&source, &target).map(|_| ()),
                    Stage::Link => std::fs::hard_link(&source, &target)
                        .or_else(|_| std::fs::copy(&source, &target).map(|_| ())),
                };
                placed.expect("stage registry file");
            }
        }
    }

    /// Set only on the staged-cargo-home test's re-exec of this binary, to the
    /// base its parent emitted the package and staged the cargo home under.
    #[cfg(not(target_os = "windows"))]
    const STAGED_HOME_CHILD: &str = "IPE_TIER2_STAGED_HOME_BASE";

    /// The emitted package root and crate under `base`, as
    /// [`emit_real_native_package`] lays them out.
    #[cfg(not(target_os = "windows"))]
    fn emitted_layout(base: &std::path::Path) -> (PathBuf, PathBuf) {
        (base.join("pkg"), base.join("out"))
    }

    /// The re-exec side: `native_tier2` over the package the parent emitted
    /// under `base`, with the staged cargo home as the invoker's.
    #[cfg(not(target_os = "windows"))]
    fn certify_over_the_staged_home(base: &std::path::Path) {
        let (pkg, out) = emitted_layout(base);
        let declared: BTreeSet<Capability> = set(&[Capability::NativeFfi]);
        let verdict = native_tier2(&NativeAudit {
            declared: &declared,
            has_rust_deps: true,
            root: &pkg,
            captured: &ipe::project::PackageSnapshot::capture(&pkg).expect("capture the package"),
            bindings: None,
            emitted_dir: &out,
        });
        match verdict {
            Ok(outcome) => assert_eq!(
                outcome,
                Tier2Outcome::Certified {
                    platform: CERTIFIED_PLATFORM
                },
                "a native package certifies over a cargo home whose sources are not unpacked"
            ),
            Err(e) => panic!(
                "a benign native package must certify over a cargo home holding only the \
                 registry cache (its sources unpacked before the read-only jail): {e}"
            ),
        }
    }

    /// The parent side: emit the package, stage a cargo home with no unpacked
    /// sources, and re-exec `test` with that home as `CARGO_HOME` and its `bin`
    /// first on `PATH`, both set at the spawn.
    #[cfg(not(target_os = "windows"))]
    fn stage_and_rerun(test: &str) {
        let base = non_tmp_base("certify-unpacked");
        let (_pkg, provisioned) = emit_real_native_package(&base, false);
        assert_eq!(
            emitted_layout(&base).1,
            provisioned.dir(),
            "the re-exec reads the crate where the parent emitted it"
        );

        let user_home = ipe::env_dir::home().ok();
        let real_cargo =
            ipe::env_dir::tool_home(ipe_env::registry::CARGO_HOME, user_home.as_ref(), ".cargo")
                .expect("an absolute CARGO_HOME")
                .expect("a cargo home");
        // The staged cache holds only what the build reads, under the lock
        // production derives: a fresh resolve's versions, a member's dev
        // dependencies or an unreached optional allocator are absent, as from a
        // cache a build filled or a CI cache the provisioning step filled.
        let archives = build_read_archives(provisioned.dir());
        let locked = locked_registry_packages(provisioned.dir());
        assert!(
            !archives.is_empty() && archives.len() < locked,
            "the build reads a strict subset of the {locked} locked registry packages, \
             saw {}",
            archives.len()
        );
        let staged = base.join("staged-cargo-home");
        stage_cargo_home_without_sources(real_cargo.as_path(), &staged, &archives);
        let mut path = vec![staged.join("bin")];
        path.extend(std::env::split_paths(
            &ipe_env::var_os("PATH").unwrap_or_default(),
        ));
        let path = std::env::join_paths(path).expect("a PATH from absolute entries");

        let _guard = JAIL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rerun = e2e_support::rerun_this_test_exact(test, |cmd| {
            cmd.arg("--nocapture")
                .env(STAGED_HOME_CHILD, &base)
                .env("CARGO_HOME", &staged)
                .env("PATH", &path);
        });
        assert!(
            rerun.is_ok(),
            "the staged-cargo-home re-exec did not certify: {rerun:?}"
        );
        assert!(
            staged.join("registry").join("src").is_dir(),
            "the locked sources were unpacked into the staged cargo home, outside the jail"
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn a_native_package_certifies_over_a_cargo_home_whose_sources_are_not_unpacked() {
        // THE READ-ONLY-HOME REFUSAL: a restored CI cache holds the registry's
        // `.crate` archives but not their unpacked `registry/src` trees, and the
        // jail binds the cargo home read-only, so cargo inside it cannot unpack.
        // Drive the whole `native_tier2` entry with a staged cargo home in that
        // shape, holding only the archives the build reads, as the invoker's
        // (`CARGO_HOME` and `PATH`, set at the spawn of a re-exec of this test):
        // the package must still certify, which only holds when every source the
        // build reads is unpacked before the jail and the unpack demands no
        // archive the build does not read. The invoker's cargo home is never
        // written.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        match ipe_env::var_os(STAGED_HOME_CHILD) {
            Some(base) => certify_over_the_staged_home(std::path::Path::new(&base)),
            None => stage_and_rerun(
                "real_jail::a_native_package_certifies_over_a_cargo_home_whose_sources_are_not_unpacked",
            ),
        }
    }

    #[test]
    fn a_real_native_package_reaching_an_undeclared_axis_rejects_end_to_end() {
        // THE END-TO-END REFUSAL: the mirror of the certify test, but with a bound
        // crate whose `build.rs` reaches `network` while the manifest declares only
        // `native-ffi` (network UNdeclared). Driven through the WHOLE `native_tier2`
        // entry — sidecar read, probe emit, jail establish, reconcile — not
        // `reconcile_native` directly. Under the declared-scoped jail (network
        // withheld) the bound crate's build-time connect is denied → cargo non-zero
        // → `BuildFailed` → REJECT. This is the load-bearing proof that a native
        // package whose code demands a capability its consumer never consented to is
        // refused at the OS boundary by the production entry, never admitted.
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("reject-undeclared");
        let (pkg, provisioned) = emit_real_native_package(&base, true);

        // Declare only `native-ffi`: network is NOT in the consent surface, so the
        // declared-scoped jail withholds it.
        let declared: BTreeSet<Capability> = set(&[Capability::NativeFfi]);
        assert!(
            !declared.contains(&Capability::Network),
            "the fixture must leave network undeclared for the reject to be real"
        );
        let _guard = JAIL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let verdict = native_tier2(&NativeAudit {
            declared: &declared,
            has_rust_deps: true,
            root: &pkg,
            captured: &ipe::project::PackageSnapshot::capture(&pkg).expect("capture the package"),
            bindings: None,
            emitted_dir: provisioned.dir(),
        });

        // POSITIVE CONTROL: `native_tier2` above emitted the probe crate + generated
        // its lockfile, so the SAME probe crate — bound crate's net-reaching
        // `build.rs` included — now builds OUTSIDE any jail. A clean unjailed build
        // proves the toolchain and crate are sound and outbound egress is available,
        // so the reject INSIDE the jail can only be the WITHHELD network capability,
        // never a broken toolchain. A failing control fails the test: without it the
        // reject below proves nothing about the jail.
        assert_probe_crate_compiles(&provisioned, &base.join("control-target"));

        let err = verdict.expect_err(
            "a native package reaching an undeclared axis must reject end-to-end, never certify",
        );
        let msg = err.to_string();
        // The declared-scoped run of the full entry is child-exit-only (no
        // fabricated fixed-axis probe), so the signal is the child build's own
        // OS-boundary failure: the net-withheld build.rs connect fails → cargo
        // non-zero → BuildFailed. Axis NAMING on the full run is deliberately traded
        // for not fabricating a demand the package never made (the direct-call
        // canaries name the axis); the property proven here is that the full entry
        // REFUSES rather than admits.
        assert!(
            msg.contains("failed to build") || msg.contains("network"),
            "the reject is a real OS-boundary refusal (BuildFailed or a named axis): {msg}"
        );
        assert!(
            !msg.contains("passed"),
            "a package reaching a withheld axis must never certify: {msg}"
        );
        eprintln!("audit_native e2e: undeclared-axis native package REJECTED end-to-end: {msg}");
    }

    /// Write a `package.ipe` for a `Rust.Csum`-crossing app whose `declares`
    /// capability set is exactly `caps` (`PascalCase` constructor tokens), plus the
    /// `Main.ipe` that reaches the native binding. Returns the package root.
    ///
    /// The seeded FFI cache supplies the `csum` native surface so `import
    /// Rust.Csum` lowers (and discloses `native-ffi`); the manifest names the
    /// rust dependency. This is the whole surface the build-time consent gate
    /// reads — no cargo/jail is reached, since the gate fires before emit.
    fn write_native_crossing_package(base: &std::path::Path, declares: &str) -> PathBuf {
        let pkg = base.join("pkg");
        std::fs::create_dir_all(pkg.join("src")).expect("pkg src");
        write_csum_crate(base, false);
        std::fs::write(
            pkg.join("package.ipe"),
            format!(
                "module Package exposing (package)\n\n\npackage =\n\
                 \x20   {{ name = \"csumpkg\"\n\
                 \x20   , version = \"0.1.0\"\n\
                 \x20   , rustDependencies = [ rustDep \"csum\" \"=0.1.0\" ]\n\
                 \x20   , capabilities = {{ declares = [ {declares} ], accepts = [] }}\n\
                 \x20   }}\n"
            ),
        )
        .expect("package.ipe");
        std::fs::write(pkg.join("src").join("Main.ipe"), CSUM_MAIN).expect("Main.ipe");
        assert!(seed_pure_ffi_cache(&pkg), "seed the FFI cache");
        pkg
    }

    /// The `ipe release build` consent gate REFUSES a `Rust.` crossing when the
    /// app's `[capabilities] declares` set does not grant `native-ffi` — a
    /// fail-closed, typed refusal (IPE-S0003) naming the disclosing
    /// `Rust.<Crate>` module, fired BEFORE any emit or cargo build: an
    /// un-granted native capability is a compile error naming the dep.
    #[test]
    fn build_refuses_an_ungranted_native_crossing_naming_the_dep() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        let _runtime = e2e_support::require_runtime();
        let base = non_tmp_base("consent-refuse");
        // No `native-ffi` grant: the crossing is disclosed but ungranted.
        let pkg = write_native_crossing_package(&base, "");
        let out = base.join("out");
        let args = vec![
            "release".to_owned(),
            "build".to_owned(),
            pkg.display().to_string(),
            "--out".to_owned(),
            out.display().to_string(),
        ];
        let result = ipe::run_cli(&args);
        let err = result.expect_err("an ungranted native crossing must refuse the build");
        let msg = err.to_string();
        assert!(msg.contains("IPE-S0003"), "carries the consent code: {msg}");
        assert!(
            msg.contains("Rust.Csum"),
            "names the disclosing crate: {msg}"
        );
        // The refusal fires before the output root is claimed: nothing is written.
        assert!(!out.exists(), "a refused build must write nothing");
    }

    /// The mirror admit path: with `declares = [ NativeFfi ]` the SAME crossing is
    /// GRANTED, so the consent gate passes — the build proceeds past it (any later
    /// error is a cargo/emit concern, never the IPE-S0003 consent refusal). This
    /// proves the gate admits a granted crossing rather than refusing everything.
    #[test]
    fn build_admits_a_granted_native_crossing_past_the_consent_gate() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        let _runtime = e2e_support::require_runtime();
        let base = non_tmp_base("consent-admit");
        let pkg = write_native_crossing_package(&base, "NativeFfi");
        let out = base.join("out");
        let args = vec![
            "release".to_owned(),
            "build".to_owned(),
            pkg.display().to_string(),
            "--out".to_owned(),
            out.display().to_string(),
        ];
        let result = ipe::run_cli(&args);
        // The consent gate must NOT be the reason for any failure: a granted
        // crossing is admitted. (The build may still fail later on the offline
        // cargo probe, which is out of this gate's scope.)
        if let Err(err) = result {
            let msg = err.to_string();
            assert!(
                !msg.contains("IPE-S0003"),
                "a granted native crossing must pass the consent gate, got: {msg}"
            );
        }
    }

    /// A development build asks no consent: the SAME ungranted crossing the
    /// release build refuses is never refused by the consent gate under
    /// `ipe dev build` (any later error is a cargo concern, never IPE-S0003).
    #[test]
    fn dev_build_of_an_ungranted_native_crossing_asks_no_consent() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        let _runtime = e2e_support::require_runtime();
        let base = non_tmp_base("consent-dev");
        let pkg = write_native_crossing_package(&base, "");
        let out = base.join("out");
        let args = vec![
            "dev".to_owned(),
            "build".to_owned(),
            pkg.display().to_string(),
            "--out".to_owned(),
            out.display().to_string(),
        ];
        if let Err(err) = ipe::run_cli(&args) {
            let msg = err.to_string();
            assert!(
                !msg.contains("IPE-S0003"),
                "a dev build never runs the consent gate, got: {msg}"
            );
        }
    }

    // ── `ipe release run`: every run is confined ────────────────────────────
    //
    // Each exercise spawns the real `ipe` binary, plants a secret under the
    // invoker's home (outside the project, readable unjailed), and asserts the
    // program run by `ipe release run` started but could not read it.

    /// The secret every `release run` exercise plants outside the project.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn plant_secret(base: &std::path::Path) -> (PathBuf, String) {
        let dir = base.join("secret");
        std::fs::create_dir_all(&dir).expect("secret dir");
        let token = format!("ipe-release-run-secret-{}", std::process::id());
        let path = dir.join("token.txt");
        std::fs::write(&path, &token).expect("write secret");
        assert_eq!(
            std::fs::read_to_string(&path).expect("the secret is readable unjailed"),
            token,
            "positive control: outside the jail the secret is readable"
        );
        (path, token)
    }

    /// Run `ipe release run <args>` from `cwd`, returning (success, stdout, stderr).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn release_run(cwd: &std::path::Path, args: &[std::ffi::OsString]) -> (bool, String, String) {
        release_run_with_tmpdir(cwd, args, None)
    }

    /// [`release_run`] with `TMPDIR` pointed at `tmpdir` when given.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn release_run_with_tmpdir(
        cwd: &std::path::Path,
        args: &[std::ffi::OsString],
        tmpdir: Option<&std::path::Path>,
    ) -> (bool, String, String) {
        let mut cmd = std::process::Command::new(super::support::ipe_bin());
        cmd.arg("release").arg("run").args(args).current_dir(cwd);
        if let Some(tmpdir) = tmpdir {
            cmd.env("TMPDIR", tmpdir);
        }
        let out = super::run_child(cmd).expect("run ipe release run");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Lay out a release bundle whose app is a shell script carrying the
    /// embedded floor for `caps`, beside the matching `ipe.profile`.
    ///
    /// The app prints `started`, prints the file named by its second argument
    /// when given (a working-tree read), then tries to print the file named by
    /// its first argument and reports `LEAKED` when that read succeeds. It
    /// reads through shell builtins only, so it never forks: a profile that
    /// withholds Subprocess runs it as declared.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn floor_bundle(base: &std::path::Path, caps: &[Capability]) -> (PathBuf, SandboxProfile) {
        floor_bundle_running(
            base,
            caps,
            "echo started\necho \"tmpdir=$TMPDIR\"\n\
             if [ -n \"$2\" ]; then while IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$2\"; echo; fi\n\
             if { while IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$1\"; } 2>/dev/null; then echo LEAKED; fi\n\
             exit 0\n",
        )
    }

    /// [`floor_bundle`] whose app runs `script` after its embedded floor line.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn floor_bundle_running(
        base: &std::path::Path,
        caps: &[Capability],
        script: &str,
    ) -> (PathBuf, SandboxProfile) {
        use std::os::unix::fs::PermissionsExt as _;
        let declared: BTreeSet<Capability> = caps.iter().copied().collect();
        let profile = ipe_sandbox::run_jail::profile_from_capabilities(
            &BTreeSet::new(),
            &declared,
            ipe_sandbox::run_jail::DatabaseAxis::NotApplicable,
            &[],
        )
        .expect("the profile lowers");
        let dir = base.join("artifact");
        std::fs::create_dir_all(&dir).expect("artifact dir");
        let executable = |name: &str, body: String| {
            let path = dir.join(name);
            std::fs::write(&path, body).expect("write artifact file");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod artifact file");
        };
        executable("ipe-wrapper", "#!/bin/sh\nexit 97\n".to_owned());
        executable(
            "ipe-app",
            format!(
                "#!/bin/sh\n# {}\n{script}",
                profile.to_capfloor_line(ipe_sandbox::run_jail::FloorIntent::Release)
            ),
        );
        std::fs::write(dir.join("ipe.profile"), profile.to_profile_string()).expect("profile");
        (dir, profile)
    }

    /// A pure-native program run by `ipe release run` is jailed.
    ///
    /// The program is granted the filesystem, yet a path outside its working
    /// tree stays unreadable.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_pure_native_is_jailed() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let _runtime = e2e_support::require_runtime();
        let base = non_tmp_base("release-run-pure");
        let (secret, token) = plant_secret(&base);
        let pkg = base.join("pkg");
        std::fs::create_dir_all(pkg.join("src")).expect("pkg src");
        std::fs::write(
            pkg.join("package.ipe"),
            "module Package exposing (package)\n\n\npackage =\n\
             \x20   { name = \"releaserun\"\n\
             \x20   , version = \"0.1.0\"\n\
             \x20   , capabilities = { declares = [ Filesystem ], accepts = [] }\n\
             \x20   }\n",
        )
        .expect("package.ipe");
        std::fs::write(
            pkg.join("src").join("Main.ipe"),
            format!(
                "module Main exposing (main)\n\n\
                 import Ipe.File as File\n\
                 import Ipe.Path as Path\n\
                 import Ipe.Task as Task\n\
                 import Ipe.Io as Io\n\n\n\
                 main =\n\
                 \x20   do\n\
                 \x20       Io.println \"started\"\n\
                 \x20       secret <- Task.fromResult (Path.fromString {:?})\n\
                 \x20       contents <- File.readFile secret\n\
                 \x20       Io.println (\"LEAKED \" ++ contents)\n",
                secret.display().to_string()
            ),
        )
        .expect("Main.ipe");
        let (_, stdout, stderr) = release_run(
            &pkg,
            &[
                pkg.clone().into_os_string(),
                "--out".into(),
                base.join("out").into_os_string(),
            ],
        );
        assert!(
            stdout.contains("started"),
            "the program must have run:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !stdout.contains(&token) && !stdout.contains("LEAKED") && !stderr.contains(&token),
            "a release-run program must not read outside its working tree:\n\
             stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// A jailed Database app opens its default `ipe.db` in the working tree.
    ///
    /// The launcher attests the tree it proved private on the host, so the
    /// app's ownership walk stops there instead of refusing the overflow-owned
    /// directories above it; the same app in a world-writable tree is refused
    /// with the fix text and creates nothing.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn a_jailed_app_opens_its_default_database() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let _runtime = e2e_support::require_runtime();
        let base = non_tmp_base("release-run-db");
        let pkg = base.join("pkg");
        std::fs::create_dir_all(pkg.join("src")).expect("pkg src");
        std::fs::write(
            pkg.join("package.ipe"),
            "module Package exposing (package)\n\n\npackage =\n\
             \x20   { name = \"releasedb\"\n\
             \x20   , version = \"0.1.0\"\n\
             \x20   , capabilities = { declares = [ Database ], accepts = [] }\n\
             \x20   }\n",
        )
        .expect("package.ipe");
        std::fs::write(
            pkg.join("src").join("Main.ipe"),
            "module Main exposing (main)\n\n\
             import Ipe.Db as Db\n\
             import Ipe.Io as Io\n\
             import Ipe.Task as Task\n\n\n\
             main =\n\
             \x20   Task.andThen (\\_ -> Io.println \"opened\") (Db.connect ())\n",
        )
        .expect("Main.ipe");
        let run = || {
            let mut cmd = std::process::Command::new(super::support::ipe_bin());
            cmd.arg("release")
                .arg("run")
                .arg(&pkg)
                .arg("--out")
                .arg(base.join("out"))
                .current_dir(&pkg)
                .env_remove("DATABASE_URL");
            let out = super::run_child(cmd).expect("run ipe release run");
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        let store = pkg.join("ipe.db");

        let (ok, stdout, stderr) = run();
        let created = store.is_file();
        assert!(
            ok && stdout.contains("opened") && created,
            "a jailed app opens <tree>/ipe.db:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );

        let _ = std::fs::remove_file(&store);
        std::fs::set_permissions(
            &pkg,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o777),
        )
        .expect("open the tree to every user");
        let (_, stdout, stderr) = run();
        let created = store.exists();
        let _ = std::fs::set_permissions(
            &pkg,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
        );
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            !stdout.contains("opened") && !created,
            "a world-writable tree is never attested:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("holding the SQLite file is writable by other users"),
            "the refusal carries the fix text:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// A built artifact directory runs verified and jailed.
    ///
    /// A directory holding no verifiable bundle refuses before anything runs.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_accepts_artifact_dir() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("release-run-artifact");
        let (secret, token) = plant_secret(&base);
        let (dir, _) = floor_bundle(&base, &[]);
        let work = base.join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        let (ok, stdout, stderr) = release_run(
            &work,
            &[
                dir.clone().into_os_string(),
                "--".into(),
                secret.into_os_string(),
            ],
        );
        assert!(
            ok && stdout.contains("started"),
            "a verified bundle runs:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !stdout.contains(&token) && !stdout.contains("LEAKED"),
            "a bundle run from its directory is jailed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );

        std::fs::remove_file(dir.join("ipe.profile")).expect("drop the profile");
        let (ok, stdout, stderr) = release_run(&work, &[dir.into_os_string()]);
        assert!(
            !ok && !stdout.contains("started") && stderr.contains("ipe.profile"),
            "a bundle with no profile refuses before running:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// Every regular file beneath `dir` whose bytes carry the capability-floor marker.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn floor_bearing_files(dir: &std::path::Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(next) = pending.pop() {
            for entry in std::fs::read_dir(&next).expect("list tmpdir").flatten() {
                let path = entry.path();
                let kind = entry.file_type().expect("entry type");
                if kind.is_dir() {
                    pending.push(path);
                } else if kind.is_file()
                    && std::fs::read(&path)
                        .is_ok_and(|bytes| bytes.windows(13).any(|w| w == b"ipe-capfloor "))
                {
                    found.push(path);
                }
            }
        }
        found
    }

    /// The app `ipe release run` delivers into the jail leaves no copy on the host.
    ///
    /// The run's scratch dir lands in the `TMPDIR` the test names (the app
    /// reports it), yet no file carrying the app's floor is left beneath it.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_leaves_no_app_copy_in_tmp() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("release-run-no-copy");
        let (dir, _) = floor_bundle(&base, &[]);
        let work = base.join("work");
        let tmpdir = base.join("tmp");
        std::fs::create_dir_all(&work).expect("work dir");
        std::fs::create_dir_all(&tmpdir).expect("tmp dir");
        let tmpdir = std::fs::canonicalize(&tmpdir).expect("canonical tmp dir");
        let (ok, stdout, stderr) =
            release_run_with_tmpdir(&work, &[dir.into_os_string()], Some(&tmpdir));
        let left = floor_bearing_files(&tmpdir);
        assert!(
            ok && stdout.contains("started")
                && stdout.contains(&format!("tmpdir={}", tmpdir.display())),
            "the app runs with its scratch dir under the named TMPDIR (control):\n\
             stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            left.is_empty(),
            "the delivered app must never be copied to the host: {left:?}"
        );
    }

    /// A floor-bearing app run by `ipe release run` is jailed to its grants.
    ///
    /// Its granted working tree is readable; a path outside it is not.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_native_bearing_is_jailed() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("release-run-native");
        let (secret, token) = plant_secret(&base);
        let (dir, _) = floor_bundle(&base, &[Capability::Filesystem]);
        let work = base.join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        let inside = work.join("inside.txt");
        std::fs::write(&inside, "granted-working-tree-read").expect("inside file");
        let (ok, stdout, stderr) = release_run(
            &work,
            &[
                dir.into_os_string(),
                "--".into(),
                secret.into_os_string(),
                inside.into_os_string(),
            ],
        );
        assert!(
            ok && stdout.contains("started") && stdout.contains("granted-working-tree-read"),
            "the granted working tree is readable (control):\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !stdout.contains(&token) && !stdout.contains("LEAKED"),
            "nothing outside the grant is readable:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// An app whose profile withholds Subprocess cannot fork under `ipe release run`.
    ///
    /// The same app granted Subprocess forks and exits 0 (the control), so the
    /// refusal is the jail's subprocess denial, not a broken fixture.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_withheld_subprocess_cannot_fork() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("release-run-withheld-fork");
        let work = base.join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        let script = "echo started\nif /bin/true; then echo forked; else exit 3; fi\nexit 0\n";
        let (withheld, _) = floor_bundle_running(&base.join("withheld"), &[], script);
        let (granted, _) =
            floor_bundle_running(&base.join("granted"), &[Capability::Subprocess], script);
        let (granted_ok, granted_stdout, granted_stderr) =
            release_run(&work, &[granted.into_os_string()]);
        let (ok, stdout, stderr) = release_run(&work, &[withheld.into_os_string()]);
        assert!(
            granted_ok && granted_stdout.contains("started") && granted_stdout.contains("forked"),
            "an app granted Subprocess forks (control):\n\
             stdout:\n{granted_stdout}\nstderr:\n{granted_stderr}"
        );
        assert!(
            !ok && stdout.contains("started") && !stdout.contains("forked"),
            "an app with Subprocess withheld starts but cannot fork:\n\
             stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// `ipe release run` executes the artifact it verified, never a stand-in.
    ///
    /// A profile tampered to grant more than the app's embedded floor, or an
    /// app whose floor was stripped, refuses before anything runs.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_runs_returned_artifact() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("release-run-tamper");
        let (dir, _) = floor_bundle(&base, &[]);
        let work = base.join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        let (granted, _) = floor_bundle(&base.join("granted"), &[Capability::Network]);
        std::fs::copy(granted.join("ipe.profile"), dir.join("ipe.profile"))
            .expect("tamper the profile");
        let (ok, stdout, stderr) = release_run(&work, &[dir.into_os_string()]);
        assert!(
            !ok && !stdout.contains("started"),
            "a profile granting more than the floor refuses:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );

        let (dir, _) = floor_bundle(&base.join("stripped"), &[]);
        std::fs::write(dir.join("ipe-app"), "#!/bin/sh\necho started\n").expect("strip the floor");
        let (ok, stdout, stderr) = release_run(&work, &[dir.into_os_string()]);
        assert!(
            !ok && !stdout.contains("started"),
            "an app with no embedded floor refuses:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// `ipe release run` refuses an app a development build produced, naming
    /// the release build that would make it runnable.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_refuses_a_development_build() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("release-run-dev-build");
        let (dir, profile) = floor_bundle(&base, &[]);
        let work = base.join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        std::fs::write(
            dir.join("ipe-app"),
            format!(
                "#!/bin/sh\n# {}\necho started\n",
                profile.to_capfloor_line(ipe_sandbox::run_jail::FloorIntent::Development)
            ),
        )
        .expect("a development build's app");
        let (ok, stdout, stderr) = release_run(&work, &[dir.into_os_string()]);
        assert!(
            !ok && !stdout.contains("started"),
            "a development build never runs as a release:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("ipe release build"),
            "the refusal names the remedy:\nstderr:\n{stderr}"
        );
    }

    /// A project named `ipe-app` under `base`, its `src/` made and empty.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn app_project(base: &std::path::Path) -> PathBuf {
        let project = base.join("project");
        std::fs::create_dir_all(project.join("src")).expect("project src/");
        std::fs::write(
            project.join("package.ipe"),
            super::support::package_ipe("ipe-app"),
        )
        .expect("package.ipe");
        project
    }

    /// Build `main_src` with the real `ipe dev build` and lay its binary out as
    /// a bundle's `ipe-app`, beside a maximally isolated `ipe.profile` (a
    /// profile every floor admits) and the stub wrapper.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn dev_built_bundle(base: &std::path::Path, main_src: &str) -> PathBuf {
        let project = app_project(base);
        std::fs::write(project.join("src/Main.ipe"), main_src).expect("Main.ipe");
        let out = base.join("out");
        let mut cmd = std::process::Command::new(super::support::ipe_bin());
        cmd.args(["dev", "build"])
            .arg(&project)
            .arg("--out")
            .arg(&out)
            .current_dir(&project)
            .env(
                "IPE_RUNTIME_DIR",
                e2e_support::require_runtime().into_path_buf(),
            )
            .env("NO_COLOR", "1")
            .stdin(std::process::Stdio::null());
        let built = super::run_child(cmd).expect("run ipe dev build");
        assert!(
            built.status.success(),
            "the dev build succeeds:\n{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let (dir, _) = floor_bundle(base, &[]);
        std::fs::copy(out.join("bin").join("ipe-app"), dir.join("ipe-app"))
            .expect("the dev build's binary becomes the bundle's app");
        std::fs::write(
            dir.join("ipe.profile"),
            SandboxProfile::maximally_isolated().to_profile_string(),
        )
        .expect("profile");
        dir
    }

    /// `ipe release run` refuses a real `ipe dev build` artifact as a
    /// development build: the linked binary keeps the development marker.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_refuses_real_dev_build() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("release-run-real-dev-build");
        let dir = dev_built_bundle(
            &base,
            "module Main exposing (main)\n\nimport Ipe.Io as Io\n\n\nmain =\n    Io.println \"started\"\n",
        );
        let work = base.join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        let (ok, stdout, stderr) = release_run(&work, &[dir.into_os_string()]);
        assert!(
            !ok && !stdout.contains("started"),
            "a dev build never runs as a release:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("is a development build (`ipe dev`)")
                && stderr.contains("ipe release build"),
            "the refusal names the development build and the remedy:\nstderr:\n{stderr}"
        );
    }

    /// A dev build whose program data holds a release-shaped floor line is
    /// still refused: the embedded development marker outvotes the forged
    /// line, so a string literal cannot pass a dev build off as a release one.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_refuses_dev_binary_with_forged_release_literal() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("release-run-forged-dev-build");
        let dir = dev_built_bundle(
            &base,
            "module Main exposing (main)\n\nimport Ipe.Io as Io\n\n\nmain =\n    \
             Io.println \"ipe-capfloor 1 net=true fs=rw sub=true env= intent=release\\n\"\n",
        );
        let app = std::fs::read(dir.join("ipe-app")).expect("read the app");
        assert!(
            app.windows(b"intent=release".len())
                .any(|w| w == b"intent=release"),
            "the forged release line is in the linked binary (control)"
        );
        let work = base.join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        let (ok, stdout, stderr) = release_run(&work, &[dir.into_os_string()]);
        assert!(
            !ok && !stdout.contains("ipe-capfloor"),
            "a forged release literal never runs a dev build:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("is a development build (`ipe dev`)"),
            "the refusal names the development build:\nstderr:\n{stderr}"
        );
    }

    /// The binary `ipe dev run` built from the crate it emitted under `out`
    /// into the pinned build directory `target`: the crate's one bin target,
    /// in the target directory cargo reports for it under that pin.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn dev_run_binary(out: &std::path::Path, target: &std::path::Path) -> PathBuf {
        let crate_dir = out.join("rust");
        let mut cmd = std::process::Command::new(e2e_support::target::cargo_program());
        cmd.args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
        ])
        .current_dir(&crate_dir)
        .stdin(std::process::Stdio::null());
        e2e_support::target::set_target_dir_env(&mut cmd, target);
        let meta = super::run_child(cmd).expect("run cargo metadata");
        assert!(
            meta.status.success(),
            "cargo metadata reads the emitted crate:\n{}",
            String::from_utf8_lossy(&meta.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&meta.stdout).expect("metadata JSON");
        let target_dir = json
            .get("target_directory")
            .and_then(serde_json::Value::as_str)
            .expect("metadata names the target directory");
        let bins: Vec<&str> = json
            .get("packages")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|package| package.get("targets").and_then(serde_json::Value::as_array))
            .flatten()
            .filter(|target| {
                target
                    .get("kind")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bin"))
            })
            .filter_map(|target| target.get("name").and_then(serde_json::Value::as_str))
            .collect();
        assert_eq!(
            bins.len(),
            1,
            "the emitted crate has one bin target: {bins:?}"
        );
        let bin = bins.first().expect("one bin target");
        let path = PathBuf::from(target_dir).join("debug").join(bin);
        assert!(
            path.is_file(),
            "the dev run's binary exists: {}",
            path.display()
        );
        path
    }

    /// A binary `ipe dev run` built, whose program data holds a release-shaped
    /// floor line, is refused as a development build: the dev run path embeds
    /// the development marker like `ipe dev build`, so the forged line cannot
    /// launder the binary into a release.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn release_run_refuses_dev_run_binary_with_forged_release_literal() {
        if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
            return;
        }
        jail_tools();
        let base = non_tmp_base("release-run-forged-dev-run");
        let project = app_project(&base);
        std::fs::write(
            project.join("src/Main.ipe"),
            "module Main exposing (main)\n\nimport Ipe.Io as Io\n\n\nmain =\n    \
             Io.println \"ipe-capfloor 1 net=true fs=rw sub=true env= intent=release\\n\"\n",
        )
        .expect("Main.ipe");
        let out = base.join("out");
        let target = base.join("target");
        let mut cmd = std::process::Command::new(super::support::ipe_bin());
        cmd.args(["dev", "run"])
            .arg(&project)
            .arg("--out")
            .arg(&out)
            .current_dir(&project)
            .env(
                "IPE_RUNTIME_DIR",
                e2e_support::require_runtime().into_path_buf(),
            )
            .env("NO_COLOR", "1")
            .stdin(std::process::Stdio::null());
        e2e_support::target::set_target_dir_env(&mut cmd, &target);
        let ran = super::run_child(cmd).expect("run ipe dev run");
        assert!(
            ran.status.success(),
            "the dev run builds and runs:\n{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        let (dir, _) = floor_bundle(&base, &[]);
        std::fs::copy(dev_run_binary(&out, &target), dir.join("ipe-app"))
            .expect("the dev run's binary becomes the bundle's app");
        std::fs::write(
            dir.join("ipe.profile"),
            SandboxProfile::maximally_isolated().to_profile_string(),
        )
        .expect("profile");
        let app = std::fs::read(dir.join("ipe-app")).expect("read the app");
        assert!(
            app.windows(b"intent=release".len())
                .any(|w| w == b"intent=release"),
            "the forged release line is in the linked binary (control)"
        );
        let work = base.join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        let (ok, stdout, stderr) = release_run(&work, &[dir.into_os_string()]);
        assert!(
            !ok && !stdout.contains("ipe-capfloor"),
            "a forged release literal never runs a dev run binary:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("is a development build (`ipe dev`)"),
            "the refusal names the development build:\nstderr:\n{stderr}"
        );
    }
}
