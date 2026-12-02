//! SSOT gate: the annotations written in `Basics.ipe` equal the kernel scheme
//! shapes registered in `StdlibKernel::scheme_shape`, and each stub spells the
//! class its kernel owes.
//!
//! For each Basics kernel stub the test parses `Basics.ipe`, converts the
//! written annotation and the kernel's `TyShape` to the same owned form, and
//! asserts structural equality. It then pins each stub's type-variable
//! spellings: an ordering kernel (`compare`, `min`, `max`, `clamp`) spells its
//! variable `comparable`, an arithmetic kernel (`negate`, `abs`) spells it
//! `number`, and a structural one stays plain. The type checker's
//! `kernel_veneer_declares_the_class_its_kernel_owes` derives the same classes
//! from the kernel duties themselves.

mod veneer_helpers;

use ipe_intern::Interner;
use ipe_kernels::StdlibKernel;
use veneer_helpers::{AnnConverter, shape_to_owned};

/// The veneer source, read at compile time so the test is hermetic.
const BASICS_IPE: &str = include_str!("../../../stdlib/Ipe/Basics.ipe");

/// Each Basics kernel, its name in `Basics.ipe`, and the variable spellings
/// its annotation must carry in first-occurrence order.
const BASICS_KERNELS: &[(StdlibKernel, &str, &[&str])] = &[
    (StdlibKernel::BasicsIdentity, "identity", &["a"]),
    (StdlibKernel::BasicsAlways, "always", &["a", "b"]),
    (StdlibKernel::BasicsNot, "not", &[]),
    (StdlibKernel::BasicsFst, "fst", &["a", "b"]),
    (StdlibKernel::BasicsSnd, "snd", &["a", "b"]),
    (StdlibKernel::BasicsClamp, "clamp", &["comparable"]),
    (StdlibKernel::BasicsModBy, "modBy", &[]),
    (StdlibKernel::BasicsNegate, "negate", &["number"]),
    (StdlibKernel::BasicsAbs, "abs", &["number"]),
    (StdlibKernel::BasicsSqrt, "sqrt", &[]),
    (StdlibKernel::BasicsToFloat, "toFloat", &[]),
    (StdlibKernel::BasicsMin, "min", &["comparable"]),
    (StdlibKernel::BasicsMax, "max", &["comparable"]),
    (StdlibKernel::BasicsCompare, "compare", &["comparable"]),
];

/// Every Basics stub's annotation equals its kernel's shape and spells the class its kernel owes.
#[test]
fn basics_veneer_annotation_matches_kernel_scheme_and_class() {
    let mut interner = Interner::new();
    let module = ipe_parse::parse_module(BASICS_IPE, &mut interner)
        .expect("Basics.ipe must parse without errors");

    let mut failures: Vec<String> = Vec::new();

    for &(kernel, fn_name, spellings) in BASICS_KERNELS {
        let value = module
            .values
            .iter()
            .map(|loc| &loc.value)
            .find(|v| interner.resolve(v.name.value) == Some(fn_name));
        let Some(value) = value else {
            failures.push(format!("{fn_name}: value not found in parsed Basics.ipe"));
            continue;
        };
        let Some(ann_loc) = &value.type_annotation else {
            failures.push(format!("{fn_name}: no type annotation in Basics.ipe"));
            continue;
        };
        let Some(shape) = kernel.scheme_shape() else {
            failures.push(format!(
                "{fn_name} ({kernel:?}): kernel has no scheme_shape"
            ));
            continue;
        };

        let mut conv = AnnConverter::new(&interner, "Basics");
        let from_annotation = match conv.convert(&ann_loc.value) {
            Ok(s) => s,
            Err(e) => {
                failures.push(format!("{fn_name}: annotation conversion failed: {e}"));
                continue;
            }
        };
        let from_shape = match shape_to_owned(shape) {
            Ok(s) => s,
            Err(e) => {
                failures.push(format!("{fn_name}: scheme_shape conversion failed: {e}"));
                continue;
            }
        };
        if from_annotation != from_shape {
            failures.push(format!(
                "{fn_name}: annotation {from_annotation:?} ≠ scheme_shape {from_shape:?}"
            ));
        }
        if let Some(mismatch) = conv.element_class_mismatch(kernel) {
            failures.push(format!("{fn_name}: {mismatch}"));
        }
        if conv.var_names() != spellings {
            failures.push(format!(
                "{fn_name}: spells {:?}, but {kernel:?} owes {spellings:?}",
                conv.var_names()
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "Basics veneer annotation / kernel divergence:\n{}",
        failures.join("\n")
    );
}

/// Every Basics stub in the manifest has both a doc-string and a type annotation.
#[test]
fn every_basics_export_has_doc_and_annotation() {
    let mut interner = Interner::new();
    let module = ipe_parse::parse_module(BASICS_IPE, &mut interner)
        .expect("Basics.ipe must parse without errors");

    let mut failures: Vec<String> = Vec::new();

    for &(_, fn_name, _) in BASICS_KERNELS {
        let value = module
            .values
            .iter()
            .map(|loc| &loc.value)
            .find(|v| interner.resolve(v.name.value) == Some(fn_name));
        let Some(value) = value else {
            failures.push(format!("{fn_name}: not found in parsed module"));
            continue;
        };
        if value.doc.is_none() {
            failures.push(format!("{fn_name}: missing {{-| … -}} doc-string"));
        }
        if value.type_annotation.is_none() {
            failures.push(format!("{fn_name}: missing type annotation"));
        }
    }

    assert!(
        failures.is_empty(),
        "Basics exports missing doc or annotation:\n{}",
        failures.join("\n")
    );
}
