//! A decoded function stays on its decoder's `FnOnce` chain from `succeed` to the pipeline that consumes it.
//!
//! The lowerer builds every `Decoder` type through `IrType::decoder`, which
//! carries a function payload as the curried `FnOnce` chain the runtime's
//! `curryN` builds; the backend renders that payload as it is. The fixture keeps
//! a function payload on the chain through `andThen` returning `succeed`,
//! `oneOf`, and `field`, consumes it with `Json.Decode.Pipeline.required` /
//! `custom` and with `Db.Decode.required`, and decodes each decoder value more
//! than once:
//! `Ann|3 / BO!4 / CY!5 / Di|6 / err / Fay|7,Gil|8`.
//!
//! The load-bearing proof is the SEAL: under `IPE_E2E=1` the emitted crate must
//! `cargo build`, run, and print `expected.txt`.
//!
//! ```text
//! IPE_E2E=1 cargo test -p ipe --test g_fn_pattern golden_decoder_function_payload_chain
//! ```

use std::path::{Path, PathBuf};

use crate::support::repo_root;

const GOLDEN: &str = "decoder_function_payload_chain";

fn fixture_dir(root: &Path) -> PathBuf {
    root.join("tests").join("golden").join(GOLDEN)
}

/// The fixture is accepted and re-emits the checked-in `main.rs` byte for byte.
#[test]
fn decoder_function_payload_chain_emits_byte_identical() {
    let root = repo_root();
    let golden_dir = fixture_dir(&root);
    let out = crate::support::scratch_root().join("ipec_decoder_function_payload_chain_emit");
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden_dir, &out, &runtime);
    assert!(
        built.is_ok(),
        "a function payload kept on its decoder's chain must be accepted, got: {built:?}"
    );

    crate::support::assert_emitted_project_matches_golden_dir(&out, &golden_dir);
}

/// THE SEAL: under `IPE_E2E=1` the emitted crate builds, runs, and prints `expected.txt`.
#[test]
fn decoder_function_payload_chain_builds_and_runs() {
    let root = repo_root();
    let golden_dir = fixture_dir(&root);
    let out = crate::support::scratch_root().join("ipec_decoder_function_payload_chain_e2e");
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden_dir, &out, &runtime);
    assert!(built.is_ok(), "{GOLDEN} must be accepted, got: {built:?}");

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted(GOLDEN, &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "the emitted crate must build and exit 0 with every decoded function on \
             its chain; stdout:\n{}",
            outcome.stdout
        );
        crate::support::assert_go_parity(GOLDEN, &golden_dir, &outcome.stdout);
    }
}
