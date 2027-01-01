//! Refuse to build the backend when the kernel table disagrees with the runtime.
//!
//! Every kernel call the backend emits is spelled from a `KernelDef` row, a
//! hand-written copy of a runtime signature. A drifted row would let `ipe`
//! accept a program whose emitted crate fails `cargo build`, so drift in a
//! symbol, a parameter count or a generic bound stops the compiler build here.

use std::path::PathBuf;

// The one checker, shared with the `ipe_kernels` `kernel_row` test.
#[path = "../../kernels/agreement/runtime_agreement.rs"]
mod runtime_agreement;

fn main() -> Result<(), String> {
    let manifest = ipe_env::var("CARGO_MANIFEST_DIR").map_err(|e| e.to_string())?;
    let runtime = PathBuf::from(manifest).join("../../../runtime/rust/src");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=../../kernels/agreement/runtime_agreement.rs");
    println!("cargo::rerun-if-changed={}", runtime.display());
    for disagreement in runtime_agreement::disagreements(&runtime)? {
        println!("cargo::error=kernel table and runtime disagree: {disagreement}");
    }
    Ok(())
}
