//! The per-symbol probe: generate a minimal program that references a symbol,
//! and lower / build / run it.
//!
//! A symbol that type-checks but does not lower, or lowers but does not build or
//! run, is the seam the dynamic columns close. The generator emits the smallest
//! program that forces the symbol through the requested stage: a top-level
//! binding to the symbol as a first-class value (which the resolver must resolve
//! and the lowerer must lower), and — for a higher-order symbol — a nested-in-a-
//! closure form that forces the lowerer to descend into the combinator in a
//! nested position, the shape a composed combinator that type-checked but never
//! lowered failed on.
//!
//! The generator references the symbol as a value rather than fully applying it,
//! so it need not fabricate well-typed arguments from an arbitrary scheme: a
//! point-free reference is enough to force name-resolution and lowering, and it
//! cannot manufacture a spurious type error the way a guessed application could.
//! A symbol whose constraint leaves the point-free form ill-typed is applied at
//! a concrete type instead ([`APPLIED_PROBES`]).

use std::fmt::Write as _;
use std::path::Path;

use ipe_env::artifact::{ProvenBin, ResolveError, Source, resolve_bin_from};

use crate::coverage::contract::{StdlibSymbol, SymbolKind};
use crate::coverage::surface::is_module_private;
use crate::project_root::{AnalysisTarget, ScratchRoot, SourceTree};
use crate::remote_ingest::{LocalCeiling, LocalSource, RunError, SELF_RUN_LIMITS, run_local};

/// The browser web axis a symbol's module discloses, when it lives under a
/// reserved `Ipe.Browser.<Api>` module — the structural property that makes a
/// standalone build+run inapplicable to it.
///
/// A symbol homed under `Ipe.Browser.*` binds client-side browser JavaScript
/// (a `js-port:<axis>` capability): its emitted crate serves JS that runs in a
/// live browser page, and merely referencing it discloses the axis to the
/// app-boundary consent gate (`IPE-S0002`), which a bare single-file probe with
/// no `package.ipe` grant cannot satisfy. Even granted, the axis has no server
/// process to exercise — the effect lives in the page, not in the emitted binary —
/// so a standalone build+run cannot RUN it. The web axis is read from the module
/// path through the compiler-owned reserved-namespace SSOT
/// ([`ipe_kernels::WebCapability::for_browser_module`]), never a hand-kept symbol
/// list, so it derives from a real structural property of the symbol.
#[must_use]
pub fn browser_web_axis(sym: &StdlibSymbol) -> Option<ipe_kernels::WebCapability> {
    let segments: Vec<&str> = sym.module.iter().map(String::as_str).collect();
    ipe_kernels::WebCapability::for_browser_module(&segments)
}

/// Why a probe could not be formed for a symbol — distinct from a stage failure,
/// so a symbol the generator cannot express is reported as inapplicable rather
/// than as a false hole.
#[derive(Clone, Debug)]
pub enum ProbeUnavailable {
    /// The symbol is not a value (a type or constructor) — the value-reference
    /// probe does not apply.
    NotAValue,
    /// The symbol is a private binding of its compiled-source module, so no
    /// importer can name it.
    Private,
    /// The symbol is not reachable by a qualified reference (no compiled-source
    /// module to import it from).
    Unaddressable,
}

/// The outcome of driving a probe through one stage.
#[derive(Clone, Debug)]
pub enum StageOutcome {
    /// The stage succeeded.
    Ok,
    /// The stage failed, carrying the rejecting diagnostic's code (when the
    /// failure is a compiler diagnostic rather than a process/IO error) and its
    /// rendered message. The code lets a column tell a genuine stage gap from a
    /// failure the probe FORM provokes — a point-free reference of a value the
    /// language requires be applied directly, whose diagnostic is a limitation of
    /// the probe, not a gap in the symbol.
    Failed {
        /// The rejecting diagnostic's code, when the failure carried one.
        code: Option<ipe_diagnostics::Code>,
        /// Why the boundary seal refused, when the rejecting diagnostic is an
        /// IPE-N0039 seal refusal; `None` for every other failure.
        seal: Option<ipe_diagnostics::SealRejection>,
        /// The rendered failure message.
        message: String,
    },
}

/// The diagnostic code a [`crate::CliError`] carries, when it is a pipeline
/// rejection (the only variant framing a compiler diagnostic).
fn cli_error_code(err: &crate::CliError) -> Option<ipe_diagnostics::Code> {
    match err {
        crate::CliError::Pipeline { diag, .. } => Some(diag.code()),
        _ => None,
    }
}

/// The boundary-seal rejection a [`crate::CliError`] carries, when it is an
/// IPE-N0039 pipeline refusal.
fn cli_error_seal(err: &crate::CliError) -> Option<ipe_diagnostics::SealRejection> {
    match err {
        crate::CliError::Pipeline { diag, .. } => match diag.as_ref() {
            ipe_diagnostics::Diagnostic::Name {
                msg: ipe_diagnostics::NameError::BoundarySealIllegal { reason, .. },
                ..
            } => Some(*reason),
            _ => None,
        },
        _ => None,
    }
}

/// Whether a lowering rejection is a limitation of the probe FORM for the symbol
/// rather than a lowering gap in the symbol.
///
/// A value-reference / nested-reference probe binds the symbol point-free. For a
/// class of symbols the language deliberately refuses a point-free reference — an
/// accessor/spec builder that reads its column from a `.field` at compile time
/// ([`IPE_L0146`]), a committed-literal seal that must see its argument
/// ([`IPE_L0151`]), a handler-wrapping kernel that must see its handler
/// ([`IPE_L0152`]), a `Store.select` terminal that must see its `Store.select`
/// expression at the call site ([`IPE_L0149`]) — or the reference cannot be
/// monomorphized because an unused binding leaves the value fully polymorphic
/// ([`IPE_L0102`]), or the same undetermined type reaches a boundary seal,
/// which refuses a type variable ([`IPE_N0039`] with
/// [`SealRejection::NonConcrete`]). In each the diagnostic is provoked by the probe form, not by a gap in the symbol's own
/// lowering, so the column reports the symbol inapplicable rather than a false
/// hole. This is exactly the "the resolver refuses to pass point-free" /
/// "fully-polymorphic value with no determinable concrete type" case the columns'
/// contracts name. A non-`Clone` handler capture ([`IPE_L0126`]) is NOT in this
/// class: it is a property of the program, so it stays a hole.
#[must_use]
pub fn is_probe_form_limitation(outcome: &StageOutcome) -> bool {
    use ipe_diagnostics::{
        IPE_L0102, IPE_L0146, IPE_L0149, IPE_L0151, IPE_L0152, IPE_N0039, SealRejection,
    };
    match outcome {
        StageOutcome::Failed {
            code: Some(code),
            seal,
            ..
        } => {
            [IPE_L0102, IPE_L0146, IPE_L0149, IPE_L0151, IPE_L0152].contains(code)
                || (*code == IPE_N0039 && *seal == Some(SealRejection::NonConcrete))
        }
        _ => false,
    }
}

/// The name-resolution rejection code, when a probe fails to even NAME-RESOLVE
/// because the point-free reference form cannot address the symbol — distinct
/// from a lowering gap.
///
/// A value-reference probe imports the symbol's module qualified and binds it
/// point-free. For a class of symbols that reference form cannot be formed at the
/// name-resolution layer at all:
///
/// * [`IPE_N0020`] / [`IPE_N0004`] — the symbol's module has no standalone
///   importable home on disk (a shape-scoped module reached only through an app
///   shape, e.g. `Ipe.Cmd` / `Ipe.Sub`), so the generated `import` finds nothing.
/// * [`IPE_N0023`] — the module path does not match the probe module name.
/// * [`IPE_N0033`] — the symbol lives in an `Ipe.Tea.*` shape module (e.g.
///   `Ipe.Tea.Tui.Sub`), which only a TEA app whose `main` is that shape's entry
///   may import; the probe is a plain-`main` Program, so the compiler refuses the
///   import itself, before the symbol is ever referenced.
///
/// In each the rejection is a property of the point-free probe FORM for that
/// symbol — the reference cannot be addressed — not a build+run gap, so the
/// build+run column reports the symbol inapplicable rather than a false hole. This
/// is the name-resolution sibling of [`is_probe_form_limitation`] (which classifies
/// the lowering-layer point-free limitations), and it carries the offending code so
/// the verdict names exactly why the probe form does not apply.
///
/// [`IPE_N0027`] (a qualified-import qualifier collision) and [`IPE_N0005`] (the
/// module has no member of that name) are deliberately NOT in this set. The probe
/// imports every module under a fixed reserved alias ([`PROBE_ALIAS`]) that cannot
/// collide with any real module qualifier, so a genuine N0027 no longer arises from
/// the probe form; and every kernel's canonical surface is backed by a compiled-source
/// member, so an N0005 here signals a real phantom-surface defect (the class fixed by
/// homing the custom-element node at `CustomElement.node`), not a probe-form
/// limitation. Whitelisting either would mask a real resolution defect rather than
/// name a probe-form limitation.
#[must_use]
pub fn probe_form_unaddressable_code(outcome: &StageOutcome) -> Option<ipe_diagnostics::Code> {
    use ipe_diagnostics::{IPE_N0004, IPE_N0020, IPE_N0023, IPE_N0033};
    match outcome {
        StageOutcome::Failed {
            code: Some(code), ..
        } if [IPE_N0020, IPE_N0004, IPE_N0023, IPE_N0033].contains(code) => Some(*code),
        _ => None,
    }
}

/// Whether a lowering rejection is an internal compiler error ([`IPE_I0001`]).
///
/// An ICE is a compiler bug the probe surfaced, distinct both from a clean stage
/// gap and from a probe-form limitation. The columns surface it as an advisory, so
/// a pre-existing lowerer defect the probe reaches is reported without being
/// silently passed or miscast as the column's own seam.
#[must_use]
pub fn is_internal_compiler_error(outcome: &StageOutcome) -> bool {
    use ipe_diagnostics::IPE_I0001;
    matches!(
        outcome,
        StageOutcome::Failed { code: Some(code), .. } if *code == IPE_I0001
    )
}

/// The fixed reserved import alias every probe qualifies its symbol under.
///
/// The probe references the symbol qualified (`Probe_q.map`) so it resolves the
/// exact surface member without an `exposing (..)` widening that could mask a
/// resolution gap behind a re-export. The alias must be a single fixed token that
/// cannot collide with any real module qualifier: deriving it from the module's
/// last dotted segment (as an earlier form did) let a deeply-nested module's short
/// qualifier collide with a different real in-scope module and self-report a
/// spurious [`IPE_N0027`] (e.g. `Ipe.Http.Server` → `Server`), which then masked a
/// genuinely build+runnable symbol as inapplicable. A module qualifier must be
/// capitalised (the resolver rejects a lowercase alias), and no real stdlib module
/// leaf is spelled `Probe_q`, so this token addresses every module collision-free.
const PROBE_ALIAS: &str = "Probe_q";

/// A probe's qualified import: the module's dotted path and the fixed reserved
/// alias it is bound under. A typed pair (rather than a bare `(String, &str)`)
/// names each field at every call site, so a probe cannot transpose the dotted
/// path and the alias.
struct ProbeImport {
    /// The symbol's module as a dotted path, e.g. `Ipe.Http.Server`.
    dotted: String,
}

/// The qualified import for a symbol, or `None` when the symbol has no module
/// path to import from.
///
/// The alias is always the fixed collision-proof [`PROBE_ALIAS`]; only the dotted
/// module path varies per symbol.
fn import_header(sym: &StdlibSymbol) -> Option<ProbeImport> {
    let dotted = sym.module.join(".");
    if dotted.is_empty() {
        return None;
    }
    Some(ProbeImport { dotted })
}

/// A symbol whose point-free reference cannot type-check, with the application
/// that reaches it at a concrete type.
///
/// A constraint on a type variable that only the arguments determine (a text
/// rendering, say) cannot be met by an unapplied reference.
struct AppliedProbe {
    /// The symbol's dotted module path.
    module: &'static str,
    /// The symbol's name.
    name: &'static str,
    /// The import lines the arguments need beyond the symbol's own module.
    imports: &'static [&'static str],
    /// The arguments applied to the qualified symbol.
    args: &'static str,
}

/// Every applied probe; all other values are referenced point-free.
const APPLIED_PROBES: &[AppliedProbe] = &[
    AppliedProbe {
        module: "Ipe.Test",
        name: "fuzz",
        imports: &["import Ipe.Test.Fuzz as Fuzz"],
        args: "Fuzz.int \"p\" (\\_ -> Probe_q.pass)",
    },
    AppliedProbe {
        module: "Ipe.Test",
        name: "fuzzWith",
        imports: &[
            "import Ipe.Maybe exposing (Maybe(..))",
            "import Ipe.Test.Fuzz as Fuzz",
        ],
        args: "{ runs = 1, seed = Nothing } Fuzz.int \"p\" (\\_ -> Probe_q.pass)",
    },
];

/// The expression a probe reaches `name` of module `dotted` through, with the
/// extra import lines it needs.
fn reference_expr(dotted: &str, name: &str) -> (&'static [&'static str], String) {
    let qualified = format!("{PROBE_ALIAS}.{name}");
    match APPLIED_PROBES
        .iter()
        .find(|probe| probe.module == dotted && probe.name == name)
    {
        Some(probe) => (probe.imports, format!("{qualified} {}", probe.args)),
        None => (&[], qualified),
    }
}

/// The import of a value an importer can name.
///
/// # Errors
/// [`ProbeUnavailable`] when the symbol is not a value, is private to its
/// module, or has no module to import it from.
fn addressable(sym: &StdlibSymbol) -> Result<ProbeImport, ProbeUnavailable> {
    if sym.kind != SymbolKind::Value {
        return Err(ProbeUnavailable::NotAValue);
    }
    if is_module_private(sym) {
        return Err(ProbeUnavailable::Private);
    }
    import_header(sym).ok_or(ProbeUnavailable::Unaddressable)
}

/// A complete, buildable `Main` module: the symbol's module under
/// [`PROBE_ALIAS`], the `imports`, one `probe` binding and a minimal `main`.
fn probe_module(dotted: &str, imports: &[&str], probe: &str) -> String {
    let mut out = String::from("module Main exposing (main)\n\n");
    let _ = writeln!(out, "import {dotted} as {PROBE_ALIAS}");
    for import in imports {
        let _ = writeln!(out, "{import}");
    }
    out.push_str("import Ipe.Io as Io\n\n");
    let _ = writeln!(out, "probe = {probe}");
    out.push_str("\nmain : Task Error ()\n");
    out.push_str("main = Io.println \"\"\n");
    out
}

/// Generate a minimal module that binds the symbol as a first-class value,
/// forcing the resolver and lowerer to reach it.
///
/// `probe = <Alias>.<name>`, a point-free reference, or its [`APPLIED_PROBES`]
/// application.
///
/// # Errors
/// [`ProbeUnavailable`] when the symbol is not a value or cannot be named by an
/// importer.
pub fn reference_program(sym: &StdlibSymbol) -> Result<String, ProbeUnavailable> {
    let ProbeImport { dotted } = addressable(sym)?;
    let (imports, expr) = reference_expr(&dotted, &sym.name);
    Ok(probe_module(&dotted, imports, &expr))
}

/// Generate a module that references the symbol in a NESTED closure position.
///
/// This forces the lowerer to descend into the combinator inside another
/// combinator — the composition shape a symbol that type-checked but did not
/// lower failed on.
///
/// `probe = List.map (\_ -> <reference>) []` nests the reference
/// [`reference_program`] binds inside a lambda passed to `List.map`; the lowerer
/// must walk into the lambda body and lower the combinator there.
///
/// # Errors
/// [`ProbeUnavailable`] as for [`reference_program`].
pub fn nested_program(sym: &StdlibSymbol) -> Result<String, ProbeUnavailable> {
    let ProbeImport { dotted } = addressable(sym)?;
    let (imports, expr) = reference_expr(&dotted, &sym.name);
    let mut all_imports = vec!["import Ipe.List as List"];
    all_imports.extend_from_slice(imports);
    let nested = format!("List.map (\\_ -> {expr}) []");
    Ok(probe_module(&dotted, &all_imports, &nested))
}

/// Lower a probe program, returning whether it lowered.
///
/// Writes the source as the one module of a scratch project under `base` and
/// drives it through the same analysis lowering `ipe dev build --emit-ir` runs
/// (name-resolution + type-check + lower), so a symbol that resolves and
/// type-checks but does not lower is reported as a stage failure.
#[must_use]
pub fn lower(source: &str, base: &Path) -> StageOutcome {
    let scratch = match probe_root(source, base) {
        Ok(scratch) => scratch,
        Err(outcome) => return outcome,
    };
    stage_outcome(crate::emit_ir_text(scratch.root(), None).map(|_| ()))
}

/// Type-check a probe program, returning whether it type-checks.
///
/// The precondition a generated nested probe relies on: if the value-reference
/// form does not even type-check, the generator (not the symbol) is at fault, so
/// the nested-lowering column reports the symbol inapplicable rather than a false
/// hole.
#[must_use]
pub fn typechecks(source: &str, base: &Path) -> StageOutcome {
    let scratch = match probe_root(source, base) {
        Ok(scratch) => scratch,
        Err(outcome) => return outcome,
    };
    stage_outcome(crate::driver::typecheck_stage_target(
        &AnalysisTarget::Project {
            root: scratch.root(),
            whole: crate::project_root::WholeProject::Programs,
        },
    ))
}

/// The probe program `source` as the `Main` module of a one-module project in
/// a private directory directly under `base`, removed on drop.
///
/// The project is the probe's whole world: no other file under `base` is a
/// module of it, and it names its emitted crate from its own manifest and
/// directory, so concurrent probes under one `base` never share an identity.
///
/// # Errors
/// A [`StageOutcome::Failed`] naming why the project could not be written or
/// resolved.
fn probe_root(source: &str, base: &Path) -> Result<ScratchRoot, StageOutcome> {
    SourceTree::main(source)
        .resolve_under(base)
        .map_err(|err| StageOutcome::Failed {
            code: cli_error_code(&err),
            seal: cli_error_seal(&err),
            message: format!("could not write the probe project: {err}"),
        })
}

/// A stage's result as a probe outcome.
fn stage_outcome(result: Result<(), crate::CliError>) -> StageOutcome {
    match result {
        Ok(()) => StageOutcome::Ok,
        Err(err) => StageOutcome::Failed {
            code: cli_error_code(&err),
            seal: cli_error_seal(&err),
            message: err.to_string(),
        },
    }
}

/// Locate the `ipe` binary the probe drives `ipe dev run` through.
///
/// Cargo sets `CARGO_BIN_EXE_ipe` in every integration test's environment,
/// pointing at the compiled `ipe` binary — the one that must run the probe. That
/// is preferred over [`std::env::current_exe`], which under an integration test
/// is the TEST-harness binary, not `ipe`: re-invoking the harness with `run`
/// would run libtest (re-entering the very coverage test, or rejecting the
/// arguments) rather than compiling the probe. `current_exe` is the fallback for
/// the case the coverage matrix is driven directly by the `ipe` binary itself
/// (where it already is `ipe`).
///
/// # Errors
/// [`ResolveError`] when neither source names an existing regular file.
fn ipe_binary() -> Result<ProvenBin, ResolveError> {
    let runtime = ipe_env::var_os("CARGO_BIN_EXE_ipe")
        .filter(|v| !v.is_empty())
        .map(|p| (Source::NextestRuntime, std::path::PathBuf::from(p)));
    let current = std::env::current_exe()
        .ok()
        .map(|p| (Source::CurrentExe, p));
    resolve_bin_from("ipe", runtime.into_iter().chain(current))
}

/// Build and RUN a probe program, returning whether the emitted crate builds and
/// the produced binary runs to a zero exit.
///
/// Writes the source as the one module of a scratch project under `base` and
/// re-invokes this binary as `ipe dev run <project>` from that project's
/// directory — the same emit → cargo build → execute path a user's `ipe dev
/// run` takes — so a symbol whose program emits and type-checks but whose
/// emitted crate does not build or whose binary does not run is a real gap.
/// Heavy: the caller gates this behind the E2E path.
///
/// Each probe is its OWN project in a private directory, so the default
/// emitted-project dir (`out/rust`, resolved against the working dir) never
/// collides with a sibling probe nor leaks an `out/` tree into the test's cwd,
/// and is removed with the project. When the CI warm shared cargo target is
/// offered (`IPE_ORACLE_SHARED_TARGET`) the emitted build links its heavy
/// dependency tree from that pre-built target instead of cold-compiling it per
/// symbol. Soundness is preserved by the project's own crate identity, its
/// manifest name joined to a hash of its canonical directory: cargo
/// fingerprints an app crate on its own source hash under its own package id,
/// so a genuinely broken emit still fails to build even against a warm target
/// — the shared target reuses only DEPENDENCY artifacts, never masking a broken
/// app. Without the shared-target env the build inherits the ambient target
/// unchanged (a local `ipe dev run` is untouched).
///
/// The self-run is held to [`SELF_RUN_LIMITS`] through
/// [`run_local`]: its stdout to 1 MiB and its run, cargo build included, to
/// [`crate::remote_ingest::MAX_LOCAL_WALL_SECS`], its process group killed at
/// either ceiling.
#[must_use]
pub fn build_and_run(source: &str, base: &Path) -> StageOutcome {
    let scratch = match probe_root(source, base) {
        Ok(scratch) => scratch,
        Err(outcome) => return outcome,
    };
    let ipe_bin = match ipe_binary() {
        Ok(p) => p.into_path_buf(),
        Err(e) => {
            return StageOutcome::Failed {
                code: None,
                seal: None,
                message: e.to_string(),
            };
        }
    };

    let mut cmd = dev_run_project(&ipe_bin, scratch.root());
    // Link the heavy dependency tree from the warm shared target when the CI
    // job offers one; otherwise inherit the ambient env (isolate — the default
    // for a local run).
    // A blank or relative shared target is refused, never read as "isolate".
    match ipe_env::oracle_target::from_env() {
        Ok(Some(target)) => {
            cmd.env("CARGO_TARGET_DIR", target.into_path_buf());
        }
        Ok(None) => {}
        Err(e) => {
            return StageOutcome::Failed {
                code: None,
                seal: None,
                message: format!("{}: {e}", ipe_env::oracle_target::SHARED_VAR),
            };
        }
    }

    self_run_outcome(cmd, SELF_RUN_LIMITS)
}

/// `ipe dev run` of the project `root`, launched by `ipe_bin` from the project's own directory.
///
/// The project is named by its directory, never by a file in it, and no
/// environment override names its emitted crate: the crate identity is the
/// manifest name joined to the canonical directory, so two projects sharing
/// one cargo target never share an app crate.
#[must_use]
pub(crate) fn dev_run_project(
    ipe_bin: &Path,
    root: &crate::project_root::ProjectRoot,
) -> std::process::Command {
    let mut cmd = std::process::Command::new(ipe_bin);
    cmd.args(crate::verb::Verb::DEV_RUN.argv())
        .arg(root.path())
        .current_dir(root.path());
    cmd
}

/// Run the self-run `cmd` under `ceiling` and judge it.
///
/// A zero exit is [`StageOutcome::Ok`]. A non-zero exit, a crossed ceiling
/// (the child's process group is killed), a failed spawn and a pipe that could
/// not be read whole are each a [`StageOutcome::Failed`] naming why.
fn self_run_outcome(cmd: std::process::Command, ceiling: LocalCeiling) -> StageOutcome {
    let message = match run_local(cmd, ceiling, LocalSource::SelfRun) {
        Ok(captured) if captured.status.success() => return StageOutcome::Ok,
        Ok(captured) => format!(
            "ipe dev run exited non-zero: {}",
            captured.stderr.to_terminal()
        ),
        Err(RunError::Spawn(e)) => format!("ipe dev run failed to spawn: {e}"),
        Err(RunError::Wait(e)) => format!("ipe dev run could not be waited on: {e}"),
        Err(
            refused @ (RunError::Measure(..)
            | RunError::Exceeded(_)
            | RunError::PipeDrainTimeout(_)
            | RunError::PipeRead(..)),
        ) => refused.to_string(),
    };
    StageOutcome::Failed {
        code: None,
        seal: None,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::{StageOutcome, is_probe_form_limitation, probe_form_unaddressable_code};

    fn failed_with(code: ipe_diagnostics::Code) -> StageOutcome {
        StageOutcome::Failed {
            code: Some(code),
            seal: None,
            message: String::new(),
        }
    }

    /// Every point-free refusal the language imposes by design is a probe-form limitation.
    #[test]
    fn point_free_refusals_are_probe_form_limitations() {
        for code in [
            ipe_diagnostics::IPE_L0102,
            ipe_diagnostics::IPE_L0146,
            ipe_diagnostics::IPE_L0149,
            ipe_diagnostics::IPE_L0151,
            ipe_diagnostics::IPE_L0152,
        ] {
            assert!(
                is_probe_form_limitation(&failed_with(code)),
                "{} must classify as a probe-form limitation",
                code.as_str()
            );
        }
    }

    /// A Program probe importing an `Ipe.Tea.*` shape module is a probe-form refusal.
    #[test]
    fn program_importing_a_tea_shape_is_probe_form_unaddressable() {
        let code = ipe_diagnostics::IPE_N0033;
        assert_eq!(
            probe_form_unaddressable_code(&failed_with(code)),
            Some(code)
        );
    }

    /// A missing member, a qualifier collision, or a cross-shape `Cmd`/`Sub` is a real defect.
    #[test]
    fn resolution_defects_are_not_probe_form_unaddressable() {
        for code in [
            ipe_diagnostics::IPE_N0005,
            ipe_diagnostics::IPE_N0027,
            ipe_diagnostics::IPE_N0035,
        ] {
            assert_eq!(
                probe_form_unaddressable_code(&failed_with(code)),
                None,
                "{} must stay a hole, never a probe-form limitation",
                code.as_str()
            );
        }
    }

    /// A non-`Clone` capture refusal is a genuine hole, never masked as a probe-form limitation.
    #[test]
    fn non_clone_capture_is_not_a_probe_form_limitation() {
        assert!(!is_probe_form_limitation(&failed_with(
            ipe_diagnostics::IPE_L0126
        )));
    }

    /// A boundary seal refusing a type variable is the probe's undetermined type,
    /// a probe-form limitation; every other seal refusal is a property of the
    /// symbol and stays a hole.
    #[test]
    fn only_a_non_concrete_seal_refusal_is_a_probe_form_limitation() {
        use ipe_diagnostics::{IPE_N0039, SealRejection};
        let refused = |seal: Option<SealRejection>| StageOutcome::Failed {
            code: Some(IPE_N0039),
            seal,
            message: String::new(),
        };
        assert!(is_probe_form_limitation(&refused(Some(
            SealRejection::NonConcrete
        ))));
        for seal in [
            None,
            Some(SealRejection::NotProvenPlain),
            Some(SealRejection::Function),
            Some(SealRejection::EffectCarrier),
            Some(SealRejection::ViewValue),
            Some(SealRejection::SecretOrSink),
        ] {
            assert!(
                !is_probe_form_limitation(&refused(seal)),
                "{seal:?} must stay a hole"
            );
        }
    }

    /// A success or a code-less failure is never a probe-form limitation.
    #[test]
    fn ok_and_codeless_failure_are_not_probe_form_limitations() {
        assert!(!is_probe_form_limitation(&StageOutcome::Ok));
        assert!(!is_probe_form_limitation(&StageOutcome::Failed {
            code: None,
            seal: None,
            message: String::new(),
        }));
    }
}

#[cfg(test)]
mod reference_tests {
    use super::{
        APPLIED_PROBES, PROBE_ALIAS, ProbeUnavailable, StageOutcome, is_probe_form_limitation,
        lower, nested_program, probe_module, reference_program, typechecks,
    };
    use crate::coverage::contract::{StdlibSymbol, Surface, SymbolKind};
    use crate::coverage::surface::{StdlibSurface, is_module_private};
    use crate::scratch::ScratchDir;

    fn surface() -> Vec<StdlibSymbol> {
        StdlibSurface.all().expect("the live surface enumerates")
    }

    fn point_free(module: &str, name: &str) -> String {
        probe_module(module, &[], &format!("{PROBE_ALIAS}.{name}"))
    }

    fn refused_with(outcome: &StageOutcome, want: ipe_diagnostics::Code) -> bool {
        matches!(outcome, StageOutcome::Failed { code: Some(code), .. } if *code == want)
    }

    /// The point-free `CustomElement.node` probe leaves the handle's seal types
    /// undetermined, so the widget seal refuses it as non-concrete: a probe-form
    /// limitation, not a lowering hole.
    #[test]
    fn an_undetermined_widget_handle_is_a_probe_form_limitation() {
        let base = ScratchDir::new("ipe-probe-widget").expect("scratch base");
        let outcome = lower(&point_free("Ipe.Ffi.Js.CustomElement", "node"), base.path());
        assert!(
            matches!(
                outcome,
                StageOutcome::Failed {
                    code: Some(code),
                    seal: Some(ipe_diagnostics::SealRejection::NonConcrete),
                    ..
                } if code == ipe_diagnostics::IPE_N0039
            ),
            "got {outcome:?}"
        );
        assert!(is_probe_form_limitation(&outcome));
    }

    /// Every row classed private is one the compiler really refuses to an
    /// importer, so the class never hides a reachable symbol.
    #[test]
    fn every_private_binding_is_refused_to_an_importer() {
        let base = ScratchDir::new("ipe-probe-private").expect("scratch base");
        let private: Vec<StdlibSymbol> = surface().into_iter().filter(is_module_private).collect();
        assert!(
            private
                .iter()
                .any(|s| s.module == ["Ipe", "Test"] && s.name == "catchTrip"),
            "control: an internal kernel of `Ipe.Test` is private"
        );
        for sym in &private {
            assert!(
                matches!(reference_program(sym), Err(ProbeUnavailable::Private)),
                "{sym:?}"
            );
            assert!(
                matches!(nested_program(sym), Err(ProbeUnavailable::Private)),
                "{sym:?}"
            );
            let source = point_free(&sym.module.join("."), &sym.name);
            let outcome = typechecks(&source, base.path());
            assert!(
                refused_with(&outcome, ipe_diagnostics::IPE_N0005),
                "{}.{} is classed private but an importer is not refused it: {outcome:?}",
                sym.module.join("."),
                sym.name
            );
        }
    }

    /// An exposed member and a member of a kernel-only module are not private.
    #[test]
    fn exposed_and_kernel_module_members_are_probed() {
        let rows = surface();
        assert!(
            rows.iter()
                .any(|s| s.module == ["Ipe", "Test"] && s.name == "pass" && !is_module_private(s))
        );
        assert!(
            rows.iter().any(|s| s.kind == SymbolKind::Value
                && !s.exported
                && reference_program(s).is_ok()),
            "a kernel homed in a kernel-only module carries no `exposing` row and stays probed"
        );
    }

    /// Each applied probe names an exported value whose point-free form is
    /// still refused, and its application type-checks and lowers.
    #[test]
    fn every_applied_probe_is_needed_and_lowers() {
        let base = ScratchDir::new("ipe-probe-applied").expect("scratch base");
        let rows = surface();
        for applied in APPLIED_PROBES {
            let sym = rows
                .iter()
                .find(|s| {
                    s.kind == SymbolKind::Value
                        && s.exported
                        && s.module.join(".") == applied.module
                        && s.name == applied.name
                })
                .expect("an applied probe names a live exported value");
            let unapplied = typechecks(&point_free(applied.module, applied.name), base.path());
            assert!(
                refused_with(&unapplied, ipe_diagnostics::IPE_T0014),
                "{}.{} no longer needs an applied probe: {unapplied:?}",
                applied.module,
                applied.name
            );
            for program in [reference_program(sym), nested_program(sym)] {
                let program = program.expect("an exported value has a probe");
                let outcome = lower(&program, base.path());
                assert!(
                    matches!(outcome, StageOutcome::Ok),
                    "{}.{}: {outcome:?}\n{program}",
                    applied.module,
                    applied.name
                );
            }
        }
    }
}

#[cfg(test)]
mod root_tests {
    use super::{StageOutcome, probe_root, typechecks};
    use crate::project_root::{AnalysisTarget, ScratchRoot, SourceTree};
    use crate::scratch::ScratchDir;

    /// A probe importing `Helper`.
    const IMPORTS_HELPER: &str =
        "module Main exposing (value)\n\nimport Helper\n\nvalue : Int\nvalue =\n    Helper.h\n";

    /// The module `Helper`.
    const HELPER: &str = "module Helper exposing (h)\n\nh : Int\nh =\n    1\n";

    /// A `Helper.ipe` planted beside a probe's scratch project, in the directory
    /// the project is created under, is no module of it: the import is refused.
    #[test]
    fn a_module_beside_the_probe_project_is_not_importable() {
        let base = ScratchDir::new("ipe-probe-sibling").expect("scratch base");
        std::fs::write(base.path().join("Helper.ipe"), HELPER).expect("plant the sibling");
        let outcome = typechecks(IMPORTS_HELPER, base.path());
        assert!(
            matches!(
                outcome,
                StageOutcome::Failed {
                    code: Some(code),
                    ..
                } if code == ipe_diagnostics::IPE_N0020
            ),
            "a module beside the scratch project must not resolve, got {outcome:?}"
        );
        // Neighbour: the same module inside the project resolves.
        let inside = SourceTree::main(IMPORTS_HELPER)
            .module("Helper", HELPER)
            .resolve_under(base.path())
            .expect("project with its own Helper");
        crate::driver::typecheck_stage_target(&AnalysisTarget::Project {
            root: inside.root(),
            whole: crate::project_root::WholeProject::Programs,
        })
        .expect("a module of the project resolves");
    }

    /// The crate a scratch project's build emits, with no environment consulted.
    fn crate_name(scratch: &ScratchRoot) -> ipe_backend_rust::CrateName {
        let manifest_path = scratch
            .root()
            .path()
            .join(crate::package_manifest::PACKAGE_IPE);
        crate::driver::emit_settings(
            &crate::driver::SettingsSource {
                manifest: scratch.root().manifest(),
                manifest_path: &manifest_path,
                host: crate::delivery::HostIntent::Served,
            },
            &crate::driver::BuildOptions::from_env().expect("BuildOptions from env"),
            crate::runtime_embed::BundleRole::Out,
        )
        .crate_name
    }

    /// A probe run names its project by directory, from that directory, with no
    /// environment override of the emitted crate's name.
    #[test]
    fn a_probe_run_names_its_project_by_directory_with_no_crate_override() {
        let base = ScratchDir::new("ipe-probe-command").expect("scratch base");
        let scratch = probe_root(
            "module Main exposing (main)\n\nmain =\n    1\n",
            base.path(),
        )
        .expect("probe project");
        let project = scratch.root().path();
        let cmd = super::dev_run_project(std::path::Path::new("ipe"), scratch.root());
        let mut want: Vec<&std::ffi::OsStr> = crate::verb::Verb::DEV_RUN
            .argv()
            .into_iter()
            .map(std::ffi::OsStr::new)
            .collect();
        want.push(project.as_os_str());
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), want);
        assert_eq!(cmd.get_current_dir(), Some(project));
        assert!(
            cmd.get_envs().next().is_none(),
            "a probe run sets no environment of its own: {:?}",
            cmd.get_envs().collect::<Vec<_>>()
        );
    }

    /// Two probe projects under one base, as two concurrent probe builds sharing
    /// one cargo target are, each emit the crate named by their own manifest and
    /// canonical directory, so neither can reuse the other's app crate.
    #[test]
    fn two_probe_projects_under_one_base_emit_distinct_crates() {
        let base = ScratchDir::new("ipe-probe-identity").expect("scratch base");
        let source = "module Main exposing (main)\n\nmain =\n    1\n";
        let one = probe_root(source, base.path()).expect("first probe project");
        let two = probe_root(source, base.path()).expect("second probe project");
        for scratch in [&one, &two] {
            let dir = std::fs::canonicalize(scratch.root().path()).expect("canonical dir");
            assert_eq!(
                crate_name(scratch),
                ipe_backend_rust::CrateName::Identity(ipe_backend_rust::crate_identity(
                    &ipe_backend_rust::sanitize_cargo_name(crate::project_root::DEFAULT_NAME),
                    &dir,
                )),
                "a probe crate is named by its manifest and directory alone"
            );
        }
        assert_ne!(
            crate_name(&one),
            crate_name(&two),
            "two probe projects must not share an emitted crate"
        );
    }
}

#[cfg(all(test, unix))]
mod self_run_tests {
    use super::{StageOutcome, self_run_outcome};
    use crate::remote_ingest::{LocalCeiling, LocalSource, LocalWall, SELF_RUN_LIMITS};
    use std::process::Command;
    use std::time::{Duration, Instant};

    /// A `sh -c script` child.
    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    /// The outcome of running `script` as a self-run under `ceiling`.
    fn outcome(script: &str, ceiling: LocalCeiling) -> StageOutcome {
        self_run_outcome(sh(script), ceiling)
    }

    /// Whether `outcome` is a failure naming the self-run's crossed ceiling.
    fn refused_at_its_ceiling(outcome: &StageOutcome) -> bool {
        let source = LocalSource::SelfRun.to_string();
        matches!(outcome, StageOutcome::Failed { code: None, seal: None, message } if message.contains(&source))
    }

    #[test]
    fn a_self_run_one_byte_past_its_stdout_ceiling_is_refused() {
        let past = outcome("head -c 1048577 /dev/zero; exit 0", SELF_RUN_LIMITS);
        assert!(
            refused_at_its_ceiling(&past),
            "a self-run past its stdout ceiling is refused, got {past:?}"
        );
    }

    #[test]
    fn a_self_run_of_exactly_its_stdout_ceiling_runs() {
        let exact = outcome(
            "head -c 1048576 /dev/zero; sleep 1; exit 0",
            SELF_RUN_LIMITS,
        );
        assert!(
            matches!(exact, StageOutcome::Ok),
            "a self-run of exactly its stdout ceiling is kept, got {exact:?}"
        );
    }

    #[test]
    fn a_self_run_past_its_wall_is_refused_at_the_wall() {
        let started = Instant::now();
        let late = outcome(
            "sleep 30; exit 0",
            SELF_RUN_LIMITS.with_wall(LocalWall::of_secs::<1>()),
        );
        assert!(
            refused_at_its_ceiling(&late),
            "a self-run past its wall is refused, got {late:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the refusal lands at the wall, not at the child's exit"
        );
    }

    #[test]
    fn a_self_run_within_its_wall_runs() {
        let in_time = outcome("sleep 2; exit 0", SELF_RUN_LIMITS);
        assert!(
            matches!(in_time, StageOutcome::Ok),
            "the same sleep under the self-run wall finishes, got {in_time:?}"
        );
    }

    #[test]
    fn a_self_run_exiting_non_zero_fails_with_its_stderr() {
        let failed = outcome("echo boom >&2; exit 3", SELF_RUN_LIMITS);
        assert!(
            matches!(&failed, StageOutcome::Failed { code: None, seal: None, message } if message.contains("boom")),
            "a non-zero self-run fails with its stderr, got {failed:?}"
        );
        assert!(
            !refused_at_its_ceiling(&failed),
            "a non-zero exit is not reported as a crossed ceiling"
        );
    }
}
