//! The emitter's own refusal of a kernel its target has no denotation for.
//!
//! The target admission gate (`ipe_db::admitted_program`, over
//! `ipe_canon::target_gate`) refuses, with a spanned and homed diagnostic, a
//! program whose reached code names a kernel outside the target's allowlist.
//! This visitor re-judges every kernel site the emitter is handed, on its own,
//! so a route that reaches the backend without that gate (a cached program, a
//! direct backend caller) or a kernel call the lowerer synthesises still cannot
//! emit Rust naming a runtime symbol the target does not link. A refusal here
//! means the admission gate missed it, so it is a compiler bug.

use ipe_diagnostics::{DResult, Diagnostic};
use ipe_ir::Target;

use crate::kernel_walk::KernelSite;

/// Refuse a kernel site whose kernel has no denotation on `target`.
///
/// # Errors
///
/// [`Diagnostic::CompilerBug`] naming the kernel and the target when
/// `!kernel.available_on(target)`.
pub fn refuse_unavailable_site(site: KernelSite<'_, '_>, target: Target) -> DResult<()> {
    let kernel = match site {
        KernelSite::Call { kernel, .. }
        | KernelSite::Applied { kernel, .. }
        | KernelSite::Value(kernel) => kernel,
    };
    if kernel.available_on(target) {
        return Ok(());
    }
    let decl = kernel.decl();
    Err(Diagnostic::CompilerBug {
        where_: "ipe_backend_rust::target_kernels::refuse_unavailable_site",
        detail: format!(
            "{}.{} reached emission under the {target:?} target — the target \
             admission gate should have refused it",
            decl.qualifier, decl.name
        ),
    })
}
