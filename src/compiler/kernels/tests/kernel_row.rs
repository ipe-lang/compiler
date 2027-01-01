//! Kernel-row invariants: the [`KernelDef`] descriptor must agree with the
//! authoritative per-variant methods it projects, and every kernel whose emitted
//! symbol lives in a declared runtime module must have that symbol actually
//! defined in the vendored runtime source.
//!
//! The second test is the fast pre-cargo tripwire for the exit-0-then-cargo-fail
//! class: a kernel that declares a `runtime_module` but whose `runtime_fn` names
//! no `pub` symbol in that module would let `ipe` accept a program whose emitted
//! crate then fails `cargo build` (E0425/E0412). This scan catches that in the
//! normal test path, before any downstream build.

use std::path::PathBuf;

use ipe_kernels::StdlibKernel;

#[path = "kernel_row/basics_veneer_ssot.rs"]
mod basics_veneer_ssot;
#[path = "kernel_row/runtime_bounds.rs"]
mod runtime_bounds;
#[path = "kernel_row/test_veneer_ssot.rs"]
mod test_veneer_ssot;
mod veneer_helpers;
// The kernel table's agreement with the runtime source, shared with
// `ipe_backend_rust`'s build script, which refuses to build on any drift.
#[path = "../agreement/runtime_agreement.rs"]
mod runtime_agreement;

/// The vendored runtime source root, relative to this crate's manifest.
fn runtime_src_root() -> PathBuf {
    e2e_support::manifest_dir!().join("../../runtime/rust/src")
}

/// `def()` is a pure projection: every field must equal what the authoritative
/// method it delegates to returns.
#[test]
fn def_projects_the_authoritative_methods() {
    for &k in StdlibKernel::ALL {
        let def = k.def();
        let decl = k.decl();
        assert_eq!(def.qualifier, decl.qualifier, "qualifier drift for {k:?}");
        assert_eq!(def.name, decl.name, "name drift for {k:?}");
        assert_eq!(def.arity, decl.arity, "arity drift for {k:?}");
        assert_eq!(def.class, decl.class, "class drift for {k:?}");
        assert_eq!(def.runtime_fn, decl.emit, "runtime_fn drift for {k:?}");
        assert_eq!(
            def.runtime_module,
            k.required_runtime_module(),
            "runtime_module drift for {k:?}"
        );
        assert_eq!(def.capability, k.capability(), "capability drift for {k:?}");
        assert_eq!(
            def.adapted_slots,
            k.adapted_slots(),
            "adapted_slots drift for {k:?}"
        );
        assert_eq!(def.scheme.0, k, "scheme key must point back at the variant");
    }
}

/// Every kernel that declares a `runtime_module` must emit a symbol that the
/// vendored runtime source actually defines in that module. A `runtime_fn` with
/// no defining `pub` symbol fails here, before the emitted crate would fail
/// `cargo build` — the fast tripwire for the module-set SEAL breach class.
#[test]
fn every_declared_runtime_symbol_is_defined_in_its_module() {
    let undefined = runtime_agreement::undefined_symbols(&runtime_src_root());
    assert!(
        undefined.is_empty(),
        "kernels with an undefined runtime symbol in their declared module:\n{}",
        undefined.join("\n")
    );
}

/// The build gate fails closed: a runtime tree missing the kernels' symbols is
/// reported, and a tree that cannot be read proves nothing.
#[test]
fn the_build_gate_refuses_a_drifted_or_unreadable_runtime() {
    let drifted = runtime_agreement::disagreements(&runtime_src_root().join("wasm"));
    assert!(
        drifted.as_ref().is_ok_and(|found| !found.is_empty()),
        "a runtime tree without the kernel symbols must be refused: {drifted:?}"
    );
    let unreadable = runtime_agreement::disagreements(&runtime_src_root().join("no-such-dir"));
    assert!(
        unreadable.is_err(),
        "an unreadable runtime tree must be refused: {unreadable:?}"
    );
}

/// `source_display_name` is the SSOT for the user-facing qualified source name
/// used in diagnostics and IR pretty-printing. The default formula is
/// `"{qualifier}.{name}"` from `def()`; the exception cases here are the
/// kernels whose display path differs from the canon-resolution qualifier (e.g.
/// kernels relocated into `Unsafe` sub-modules after the canon entry was
/// registered). Pin them so a rename of the exception match in `lib.rs` does
/// not silently change what a user sees in a diagnostic.
#[test]
fn source_display_name_matches_known_exceptions() {
    use StdlibKernel::*;
    let cases: &[(StdlibKernel, &str)] = &[
        (ResultOkDefault, "Result.Ok"),
        (DbExecRaw, "Db.Unsafe.unsafeExecRaw"),
        (DbQuery, "Db.Unsafe.unsafeQuery"),
        (DbGetString, "Db.Unsafe.unsafeGetString"),
        (DbGetInt, "Db.Unsafe.unsafeGetInt"),
        (DbGetBool, "Db.Unsafe.unsafeGetBool"),
        (DbGetField, "Db.Unsafe.unsafeGetField"),
        (SqlUnsafeFragment, "Db.Unsafe.unsafeFragment"),
        (HtmlScriptNode, "Html.Unsafe.unsafeScript"),
        // `Cache.*` kernels bind the `*Raw` source functions; `def().name` is
        // the pure Ipê wrapper, so the display name names the kernel node.
        (CacheGet, "Cache.getRaw"),
        (CachePut, "Cache.putRaw"),
        (CacheRemove, "Cache.removeRaw"),
        (CacheClear, "Cache.clearRaw"),
        (CacheSize, "Cache.sizeRaw"),
        (CacheStats, "Cache.statsRaw"),
        (CacheDestroyRaw, "Cache.destroyRaw"),
    ];
    for &(k, expected) in cases {
        assert_eq!(
            k.source_display_name(),
            expected,
            "{k:?}: source_display_name mismatch"
        );
    }
}

/// For every kernel NOT in the exception set, `source_display_name` equals
/// `"{qualifier}.{name}"` derived from `def()`. This guards the default arm
/// of the match in `source_display_name`.
#[test]
fn source_display_name_default_is_qualifier_dot_name() {
    use StdlibKernel::*;
    let exceptions = [
        ResultOkDefault,
        Interpolate,
        DbExecRaw,
        DbQuery,
        DbGetString,
        DbGetInt,
        DbGetBool,
        DbGetField,
        SqlUnsafeFragment,
        HtmlScriptNode,
        CacheGet,
        CachePut,
        CacheRemove,
        CacheClear,
        CacheSize,
        CacheStats,
        CacheDestroyRaw,
    ];
    for &k in StdlibKernel::ALL {
        if exceptions.contains(&k) {
            continue;
        }
        let def = k.def();
        let expected = format!("{}.{}", def.qualifier, def.name);
        assert_eq!(
            k.source_display_name(),
            expected,
            "{k:?}: source_display_name should be qualifier.name for non-exception kernels"
        );
    }
}

/// `Remote.call` is the browser's call of its own backend: the client and the
/// native served shape reach it, a WASI program has no backend to call. The
/// endpoint constructors reach nothing and exist on every target.
#[test]
fn remote_call_is_not_available_on_wasi() {
    use ipe_kernels::Target;

    assert!(!StdlibKernel::RemoteCall.available_on(Target::WasmWasi));
    assert!(StdlibKernel::RemoteCall.available_on(Target::WasmClient));
    assert!(StdlibKernel::RemoteCall.available_on(Target::Native));
    for kernel in StdlibKernel::REMOTE_INTERCEPTED {
        if kernel == StdlibKernel::RemoteCall {
            continue;
        }
        for target in [Target::Native, Target::WasmClient, Target::WasmWasi] {
            assert!(
                kernel.available_on(target),
                "{kernel:?} must be available on {target:?}"
            );
        }
    }
}

/// No native-only `Crypto` digest, MAC, cipher or key kernel has a wasm denotation.
///
/// Both wasm allowlists admit exactly the entropy pair from the crypto
/// families; every other kernel the runtime classifies as `crypto` or
/// `crypto-core` (or that the def table files under `Crypto`) is refused on
/// both targets. Quantified over `ALL`, so a new crypto kernel is covered the
/// moment it is classified.
#[test]
fn browser_target_refuses_native_only_digest() {
    use ipe_kernels::Target;

    const BROWSER_ENTROPY: [StdlibKernel; 2] = [
        StdlibKernel::CryptoRandomBytes,
        StdlibKernel::CryptoRandomToken,
    ];

    for target in [Target::WasmClient, Target::WasmWasi] {
        assert!(
            !StdlibKernel::CryptoSha1.available_on(target),
            "sha1 on {target:?}"
        );
        assert!(
            !StdlibKernel::CryptoMd5.available_on(target),
            "md5 on {target:?}"
        );
        for kernel in BROWSER_ENTROPY {
            assert!(
                kernel.available_on(target),
                "{kernel:?} is the allowlisted entropy pair on {target:?}; drop it from this exemption if that changes"
            );
        }
    }

    let mut covered = 0_usize;
    for &kernel in StdlibKernel::ALL {
        let crypto =
            kernel.is_crypto() || kernel.is_crypto_core() || kernel.def().qualifier == "Crypto";
        if !crypto || BROWSER_ENTROPY.contains(&kernel) {
            continue;
        }
        covered += 1;
        for target in [Target::WasmClient, Target::WasmWasi] {
            assert!(
                !kernel.available_on(target),
                "{kernel:?} is a native-only crypto kernel and must have no {target:?} denotation"
            );
        }
    }
    assert!(
        covered >= 2,
        "the crypto family must hold the native-only kernels sha1 and md5"
    );
}

/// The base-32 and base64url codecs live in `bytes.rs`, which compiles on every target.
#[test]
fn bytes_codec_kernels_are_available_on_every_target() {
    use ipe_kernels::Target;

    for kernel in [
        StdlibKernel::BytesFromBase32,
        StdlibKernel::BytesToBase32,
        StdlibKernel::BytesFromBase64Url,
        StdlibKernel::BytesToBase64Url,
    ] {
        for target in [Target::Native, Target::WasmClient, Target::WasmWasi] {
            assert!(kernel.available_on(target), "{kernel:?} on {target:?}");
        }
    }
}
