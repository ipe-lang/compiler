//! Positive SEAL regression suite: well-formed Ipê programs that `ipe` MUST
//! accept (exit 0) AND whose emitted Rust crate MUST `cargo build` (and, where
//! it can run to exit, produce the expected stdout).
//!
//! `negative_suite.rs` covers THE SEAL's CONTRAPOSITIVE — a malformed program is
//! rejected and never emits. This suite covers THE SEAL ITSELF: accept ⇒
//! cargo-green. Two of the T2 findings (CO-BACKEND-001 local-shadow, and the
//! `mangle_reserved` collision) are exit-0-then-cargo-fail — or worse, a silent
//! wrong-call with NO cargo signal — so their regression test is "compiles at
//! `ipe` AND the emitted crate builds/runs correctly", which the rejection-only
//! harness cannot express.
//!
//! The cargo build+run step is `IPE_E2E`-gated (reuses
//! `e2e_support::build_and_run_rust`), so the default fast
//! pass stays emit-only: without `IPE_E2E` the tests assert only `ipe` exit 0.
//!
//! Run the full seal (`ipe` + cargo + run):
//!   `IPE_E2E=1 cargo test -p ipe --test seal_regression`
//! Emit-only (fast):
//!   `cargo test -p ipe --test seal_regression`

use std::path::PathBuf;

use ipe::CliError;

#[path = "support/mod.rs"]
mod support;

/// A runtime `false` the optimiser cannot fold, so `assert!(false_marker(), …)`
/// reads as a deliberate unconditional failure rather than a suspicious constant
/// condition — keeps this file free of the `clippy::panic` deny.
const fn false_marker() -> bool {
    std::hint::black_box(false)
}

/// Write `source` as the `Main` module of a fresh project fixture, failing the
/// test loudly when the fixture cannot be written.
#[track_caller]
#[allow(clippy::expect_used)] // test setup: an unwritable fixture IS the failure
fn write_single(source: &str) -> ipe::RootFixture {
    ipe::RootFixture::main(source).expect("scratch fixture setup must succeed")
}

/// The scratch output dir for `name`, cleared.
fn out_dir(name: &str) -> PathBuf {
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("seal-out")
        .join(name);
    e2e_support::scratch::fresh(&out);
    out
}

/// Assert that `source` is ACCEPTED by `ipe` (exit 0) and — under `IPE_E2E` —
/// that the emitted crate `cargo build`s and runs to `expected_stdout`. This is
/// the positive-SEAL companion to `negative_suite::assert_rejected`.
#[track_caller]
fn assert_accepted(name: &str, source: &str, expected_stdout: &str) {
    let fixture = write_single(source);
    let out = out_dir(name);
    let runtime = e2e_support::require_runtime().into_path_buf();
    match ipe::build_fixture(&fixture, &out, &runtime).map(drop) {
        Ok(()) => {}
        Err(CliError::Pipeline { diag, .. }) => {
            assert!(
                false_marker(),
                "{name}: ipe REJECTED a well-formed program with {} — a false rejection",
                diag.code().as_str()
            );
            return;
        }
        Err(other) => {
            assert!(
                false_marker(),
                "{name}: non-pipeline build error: {other:?}"
            );
            return;
        }
    }

    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return; // emit-only fast pass
    }
    match e2e_support::build_and_run_rust(name, &out) {
        Ok(run) => assert_eq!(
            run.stdout, expected_stdout,
            "{name}: emitted crate built (SEAL held) but ran to the wrong output — \
             a silent miscompile (e.g. a call bound to a local shadow instead of the \
             top-level fn)"
        ),
        Err(msg) => {
            assert!(
                false_marker(),
                "{name}: ipe accepted (exit 0) but the emitted crate FAILED to build/run — \
                 a SEAL break:\n{msg}"
            );
        }
    }
}

/// Emit `source` and return the emitted `src/main.rs` text. Scratch setup,
/// runtime resolution, and the build itself are all asserted to succeed —
/// this is a well-formed fixture, so any failure here is a bug, not a
/// reason to skip. Used by the move-after-use SEAL tests to prove exactly
/// WHICH reads clone — a behavioural pass alone cannot distinguish "cloned
/// correctly" from "over-cloned", and over-cloning a single-use or `Copy`
/// binding is an Efficiency regression the SEAL's cargo-green gate would
/// silently accept.
fn emit_main_rs(name: &str, source: &str) -> String {
    let fixture = write_single(source);
    let out = out_dir(name);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = ipe::build_fixture(&fixture, &out, &runtime).map(drop);
    assert!(built.is_ok(), "{name}: build failed: {built:?}");
    let text = std::fs::read_to_string(out.join("src").join("main.rs"));
    assert!(
        text.is_ok(),
        "{name}: failed to read emitted src/main.rs: {text:?}"
    );
    text.unwrap_or_default()
}

/// Assert that a multi-file project is ACCEPTED by `ipe` and — under `IPE_E2E` —
/// that the emitted crate `cargo build`s. Cross-module gates (e.g. mod-ident
/// folding) can only be exercised through the sibling-discovery path.
#[track_caller]
fn assert_accepted_project(name: &str, files: &[(&str, &str)], expected_stdout: &str) {
    let tree = files.iter().fold(
        ipe::project_root::SourceTree::new(),
        |tree, (fname, contents)| {
            tree.module(&fname.trim_end_matches(".ipe").replace('/', "."), contents)
        },
    );
    let fixture = ipe::RootFixture::from_tree(&tree);
    assert!(
        fixture.is_ok(),
        "{name}: scratch fixture setup failed: {:?}",
        fixture.as_ref().err()
    );
    let Ok(fixture) = fixture else {
        return;
    };
    let out = out_dir(name);
    let runtime = e2e_support::require_runtime().into_path_buf();
    match ipe::build_fixture(&fixture, &out, &runtime) {
        Ok(_) => {}
        Err(CliError::Pipeline { diag, .. }) => {
            assert!(
                false_marker(),
                "{name}: ipe REJECTED a well-formed project with {} — a false rejection",
                diag.code().as_str()
            );
            return;
        }
        Err(other) => {
            assert!(
                false_marker(),
                "{name}: non-pipeline build error: {other:?}"
            );
            return;
        }
    }

    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    match e2e_support::build_and_run_rust(name, &out) {
        Ok(run) => assert_eq!(
            run.stdout, expected_stdout,
            "{name}: emitted multi-module crate built but ran to the wrong output"
        ),
        Err(msg) => {
            assert!(
                false_marker(),
                "{name}: ipe accepted (exit 0) but the emitted crate FAILED to build/run — \
                 a SEAL break:\n{msg}"
            );
        }
    }
}

const HEAD: &str = "module Main exposing (main)\n";

// ===========================================================================
// CO-BACKEND-001 — a local must never shadow a bare-emitted top-level fn.
// The fix qualifies emitted top-level calls with `crate::`, so a local spelled
// like a top-level fn's folded Rust name cannot intercept the call.
// ===========================================================================

/// A value-typed local (`main_update`) spells the top-level fold of
/// `Main.update`. Pre-fix the call `update main_update 5` emitted a bare
/// `main_update(...)` that bound to the `Int` local → E0618 (a value is not
/// callable), AFTER `ipe` exit 0 — a SEAL break. The `crate::`-qualified call
/// resolves to the top-level fn and the program runs to `8`.
#[test]
fn value_local_shadowing_toplevel_fn_compiles_and_runs() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.String\n\
         update : Int -> Int -> Int\n\
         update a b = a + b\n\n\
         shadowed : Int -> String\n\
         shadowed n =\n    \
         let\n        main_update = n\n    in\n    \
         String.fromInt (update main_update 5)\n\n\
         main = Io.println (shadowed 3)\n"
    );
    // update main_update 5 = update 3 5 = 8.
    assert_accepted("value_local_shadow", &src, "8\n");
}

/// A fn-typed local (`main_helper`, a lambda) spells the top-level fold of
/// `Main.helper`. Pre-fix a later call to the TOP-LEVEL `helper` bound to the
/// LOCAL lambda instead — a SILENT wrong-call with NO cargo signal (both are
/// callable, same arity). Only a behavioural assertion catches it: the local
/// doubles, the top-level fn adds one, so the correct output proves the
/// top-level fn was invoked.
#[test]
fn fn_local_shadowing_toplevel_fn_invokes_the_toplevel() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.String\n\
         helper : Int -> Int\n\
         helper x = x + 1\n\n\
         compute : Int -> Int\n\
         compute n =\n    \
         let\n        main_helper = \\y -> y * 2\n    in\n    \
         main_helper (helper n)\n\n\
         main = Io.println (String.fromInt (compute 10))\n"
    );
    // helper 10 = 11 (top-level, +1); local doubles: 11 * 2 = 22. A wrong-call
    // binding `helper` to the local lambda would give (10*2)=20 doubled = 40.
    assert_accepted("fn_local_shadow", &src, "22\n");
}

/// A local literally spelled `match_` alongside a construct whose Rust fold is
/// the keyword `match` (mangled to `match_`). Pre-fix the non-injective
/// `mangle_reserved` folded both to `match_` → E0428/E0124. The injective
/// mangle sends the user `match_` to `match__`, so both coexist and the program
/// runs. (`match` is a reserved word, so the Ipê identifier itself cannot be
/// `match`; the collision surfaces through the emitted-name fold, which the
/// injective rule now separates — asserted directly by the `naming` unit test
/// `mangle_reserved_is_injective_over_reserved_and_shadows`. Here we prove a
/// user local named `match_` compiles and runs unaffected.)
#[test]
fn user_local_named_like_a_mangled_keyword_compiles() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.String\n\
         main =\n    \
         let\n        match_ = 7\n    in\n    \
         Io.println (String.fromInt match_)\n"
    );
    assert_accepted("user_match_underscore", &src, "7\n");
}

// ===========================================================================
// CO-BACKEND-002 — the injective home->mod_ident fold keeps a dotted module
// path distinct from an underscore-in-segment name, so both compile.
// ===========================================================================

/// `import Ipe.Log` in a helper module plus a `Main` that calls across the
/// module boundary — exercises the multi-module split (2+ homes), whose
/// `mod_ident` fold is now injective and gated by `assert_mod_idents_unique`.
/// A dotted module path (`Lib.Util`) and a distinct sibling must both emit
/// their own `ipe_mods/<ident>.rs` file without collision.
#[test]
fn multi_module_distinct_mod_idents_compile() {
    let files: &[(&str, &str)] = &[
        (
            "Main.ipe",
            "module Main exposing (main)\n\
             import Ipe.Io as Io\n\
             import Lib.Util exposing (greeting)\n\
             import Helper exposing (shout)\n\
             main = Io.println (shout greeting)\n",
        ),
        (
            "Lib/Util.ipe",
            "module Lib.Util exposing (greeting)\n\
             greeting : String\n\
             greeting = \"hi\"\n",
        ),
        (
            "Helper.ipe",
            "module Helper exposing (shout)\n\
             import Ipe.String\n\
             shout : String -> String\n\
             shout s = String.toUpper s\n",
        ),
    ];
    assert_accepted_project("multi_module_distinct", files, "HI\n");
}

// ===========================================================================
// Qualified cross-module ALIAS references expand like exposed ones. A dep's
// record alias reached ONLY through the import qualifier (`Money.Price`, no
// `exposing (Price)`) must unify with the alias expansion flowing out of the
// dep's own functions — qualified access needs no exposure.
// ===========================================================================
#[test]
fn qualified_dep_alias_expands_without_exposing() {
    let files: &[(&str, &str)] = &[
        (
            "Main.ipe",
            "module Main exposing (main)\n\
             import Ipe.Io as Io\n\
             import Lib.Money as Money\n\
             view : Money.Price -> String\n\
             view p = p.original\n\
             main = Io.println (view (Money.mk \"10\"))\n",
        ),
        (
            "Lib/Money.ipe",
            "module Lib.Money exposing (Price, mk)\n\
             type alias Price =\n\
             \x20   { original : String\n\
             \x20   , discounted : String\n\
             \x20   , hasDiscount : Bool\n\
             \x20   }\n\
             mk : String -> Price\n\
             mk s = { original = s, discounted = s, hasDiscount = False }\n",
        ),
    ];
    assert_accepted_project("qualified_dep_alias", files, "10\n");
}

// ===========================================================================
// A `Dict` VALUE stored as a function is carried on the `Arc<dyn Fn>` storage
// carrier. Built through the `Dict.singleton` / `Dict.insert` CONSTRUCTORS (a
// direct value argument, not a `fromList` literal), the value must be promoted
// to that carrier so the emitted construction agrees with the field type —
// otherwise ipe-accepts then `cargo` rejects (`Arc`-vs-`Box` `E0308`), a SEAL
// break. The looked-up function is projected out and called.
// ===========================================================================
#[test]
fn dict_singleton_function_value_builds_and_runs() {
    let src = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        import Ipe.Dict as Dict\n\
        import Ipe.String\n\
        handlers : Dict String (Int -> Int)\n\
        handlers =\n\
        \x20   Dict.singleton \"inc\" (\\n -> n + 1)\n\
        apply : String -> Int -> Int\n\
        apply name x =\n\
        \x20   case Dict.get name handlers of\n\
        \x20       Just f ->\n\
        \x20           f x\n\
        \n\
        \x20       Nothing ->\n\
        \x20           x\n\
        main = Io.println (String.fromInt (apply \"inc\" 41))\n";
    assert_accepted("dict_singleton_fn_value", src, "42\n");
}

#[test]
fn dict_insert_function_value_builds_and_runs() {
    let src = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        import Ipe.Dict as Dict\n\
        import Ipe.String\n\
        handlers : Dict String (Int -> Int)\n\
        handlers =\n\
        \x20   Dict.insert \"double\" (\\n -> n * 2) (Dict.singleton \"inc\" (\\n -> n + 1))\n\
        apply : String -> Int -> Int\n\
        apply name x =\n\
        \x20   case Dict.get name handlers of\n\
        \x20       Just f ->\n\
        \x20           f x\n\
        \n\
        \x20       Nothing ->\n\
        \x20           x\n\
        main = Io.println (String.fromInt (apply \"double\" (apply \"inc\" 20)))\n";
    assert_accepted("dict_insert_fn_value", src, "42\n");
}

// ===========================================================================
// Move-after-use (E0382) on a DESTRUCTURE-PARAMETER component reused after a
// consuming kernel call. A tuple parameter (`( sku, qty )`) lowers to a whole-
// argument binder plus a `let (sku, qty) = arg_0` prologue; the whole-argument
// binder already rides the move-ownership discipline, but its components did
// not — so `Dict.get sku …` MOVED `sku`, then a later `String.padRight … sku`
// used it after the move. `ipe` accepted (exit 0) then the emitted crate failed
// `cargo build` — a SEAL breach in the BORROW class.
// ===========================================================================

/// A `String` tuple-param component used as a `Dict.get` key (a consuming
/// kernel argument) and THEN reused in a later arm. Pre-fix the scrutinee's
/// `sku` moved and the arm's `sku` used-after-move (E0382). The fix clones the
/// non-final (scrutinee) read and moves the final (per-arm) one. Runs to the
/// padded-then-appended receipt line.
#[test]
fn destructure_param_reused_after_kernel_call_builds_and_runs() {
    let src = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        import Ipe.Dict as Dict\n\
        import Ipe.String as String\n\
        priceBook : Dict.Dict String Int\n\
        priceBook =\n\
        \x20   Dict.fromList [ ( \"abc\", 100 ) ]\n\
        lineItem : ( String, Int ) -> String\n\
        lineItem ( sku, qty ) =\n\
        \x20   case Dict.get sku priceBook of\n\
        \x20       Just cents ->\n\
        \x20           String.padRight 8 ' ' sku ++ \"x\" ++ String.fromInt qty\n\
        \n\
        \x20       Nothing ->\n\
        \x20           sku ++ \" (no price)\"\n\
        main = Io.println (lineItem ( \"abc\", 2 ))\n";
    assert_accepted("destructure_param_reused_after_kernel", src, "abc     x2\n");
}

/// No-over-clone proof for the fix. The emitted `line_item` must clone `sku`
/// EXACTLY at its non-final (scrutinee) read and leave the arm reads bare, and
/// the `Copy` `i64` component `qty` must NEVER clone. Asserting on the emitted
/// text is the only way to catch an over-clone: it still cargo-builds and runs
/// correctly (so the SEAL/behaviour gates stay green) yet regresses Efficiency
/// by deep-copying a `String`/scalar that a bare move would have served.
#[test]
fn destructure_param_clone_is_minimal_not_over_cloned() {
    let src = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        import Ipe.Dict as Dict\n\
        import Ipe.String as String\n\
        priceBook : Dict.Dict String Int\n\
        priceBook =\n\
        \x20   Dict.fromList [ ( \"abc\", 100 ) ]\n\
        lineItem : ( String, Int ) -> String\n\
        lineItem ( sku, qty ) =\n\
        \x20   case Dict.get sku priceBook of\n\
        \x20       Just cents ->\n\
        \x20           String.padRight 8 ' ' sku ++ \"x\" ++ String.fromInt qty\n\
        \n\
        \x20       Nothing ->\n\
        \x20           sku ++ \" (no price)\"\n\
        main = Io.println (lineItem ( \"abc\", 2 ))\n";
    let emitted = emit_main_rs("destructure_param_minimal_clone", src);
    // Exactly one `.clone()` on `sku` — the non-final (scrutinee) read.
    let sku_clones = emitted.matches("sku.clone()").count();
    assert_eq!(
        sku_clones, 1,
        "expected exactly one sku.clone() (the non-final scrutinee read), \
         got {sku_clones} — over-clone (Efficiency regression) or under-clone \
         (E0382). Emitted:\n{emitted}"
    );
    // The `Copy` `i64` component `qty` must never clone.
    assert!(
        !emitted.contains("qty.clone()"),
        "a Copy i64 component was cloned — a spurious .clone() on a scalar. \
         Emitted:\n{emitted}"
    );
}

/// A single-use `String` tuple-param component must MOVE (no `.clone()`). This
/// pins the last-use liveness: the sole read is the last read, so it stays a
/// bare move — the discipline must not blanket-clone every component.
#[test]
fn single_use_destructure_param_moves_without_clone() {
    let src = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        import Ipe.String as String\n\
        shout : ( String, Int ) -> String\n\
        shout ( word, _n ) =\n\
        \x20   String.toUpper word\n\
        main = Io.println (shout ( \"hi\", 0 ))\n";
    let emitted = emit_main_rs("single_use_destructure_param", src);
    assert!(
        !emitted.contains("word.clone()"),
        "a single-use String component was cloned — the last (only) use must \
         move, not clone. Emitted:\n{emitted}"
    );
    // And it must still accept + run correctly.
    assert_accepted("single_use_destructure_param_run", src, "HI\n");
}

/// A field read that leaves the field in place borrows its record and clones
/// the field alone, through a nested record too: neither the whole record nor
/// an intermediate one is cloned to reach it.
#[test]
fn field_read_borrows_its_record_instead_of_cloning_it() {
    let src = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        type alias Inner =\n\
        \x20   { name : String }\n\
        type alias Outer =\n\
        \x20   { inner : Inner, tag : String }\n\
        describe : Outer -> String\n\
        describe outer =\n\
        \x20   outer.inner.name ++ outer.tag\n\
        render : Outer -> String\n\
        render outer =\n\
        \x20   describe outer ++ outer.inner.name ++ describe outer\n\
        main = Io.println (render { inner = { name = \"a\" }, tag = \"b\" })\n";
    let emitted = emit_main_rs("field_read_borrows_record", src);
    assert!(
        emitted.contains("(&outer).inner"),
        "a field read of a reused record must borrow it. Emitted:\n{emitted}"
    );
    assert!(
        !emitted.contains("clone()).inner") && !emitted.contains(".inner.clone()"),
        "a field read cloned the record or the intermediate record to reach the \
         field. Emitted:\n{emitted}"
    );
    assert_accepted("field_read_borrows_record_run", src, "abaab\n");
}

/// A field whose tuple type is `Copy` is read without a clone, directly and
/// through a row witness getter; a tuple holding a `String` still clones.
#[test]
fn copy_tuple_field_read_is_not_cloned() {
    let src = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        import Ipe.String\n\
        total : ( Int, Int ) -> Int\n\
        total pair =\n\
        \x20   case pair of\n\
        \x20       ( a, b ) ->\n\
        \x20           a + b\n\
        second : ( Int, String ) -> String\n\
        second pair =\n\
        \x20   case pair of\n\
        \x20       ( _, s ) ->\n\
        \x20           s\n\
        rowTotal : { r | at : ( Int, Int ) } -> Int\n\
        rowTotal row =\n\
        \x20   total row.at\n\
        render : { at : ( Int, Int ), named : ( Int, String ) } -> String\n\
        render pin =\n\
        \x20   String.fromInt (total pin.at + rowTotal pin) ++ second pin.named ++ second pin.named\n\
        main = Io.println (render { at = ( 1, 2 ), named = ( 0, \"x\" ) })\n";
    let emitted = emit_main_rs("copy_tuple_field_read", src);
    assert!(
        !emitted.contains(".at.clone()") && !emitted.contains(".ipe_at().clone()"),
        "a `Copy` tuple field must be copied, not cloned. Emitted:\n{emitted}"
    );
    assert!(
        emitted.contains(".named.clone()"),
        "a tuple field holding a `String` must still clone. Emitted:\n{emitted}"
    );
    assert_accepted("copy_tuple_field_read_run", src, "6xx\n");
}

/// A nested string-literal pattern is matched through a borrowing slot, so a
/// scrutinee that cannot be cloned stays whole for the match that follows.
#[test]
fn string_literal_slot_borrows_so_scrutinee_stays_usable() {
    let src = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        import Ipe.String\n\
        import Ipe.Task\n\
        run : ( String, Task Error Int ) -> Task Error ()\n\
        run p =\n\
        \x20   let\n\
        \x20       bonus =\n\
        \x20           case p of\n\
        \x20               ( \"go\", _ ) ->\n\
        \x20                   1\n\
        \x20               _ ->\n\
        \x20                   0\n\
        \x20   in\n\
        \x20   case p of\n\
        \x20       ( _, job ) ->\n\
        \x20           Task.andThen (\\n -> Io.println (String.fromInt (n + bonus))) job\n\
        main = run ( \"go\", Task.succeed 41 )\n";
    let emitted = emit_main_rs("string_literal_slot_borrows", src);
    assert!(
        emitted.contains("ref __sg"),
        "a literal slot in by-value position must borrow. Emitted:\n{emitted}"
    );
    assert_accepted("string_literal_slot_borrows_run", src, "42\n");
}

// ===========================================================================
// Signature wildcard `any` — a parameter wildcard lowers to a generic bounded
// by exactly its solved obligations, or to the one ground type the body pinned
// it to; every use is held to that fact at `ipe` time.
// ===========================================================================

/// A wildcard parameter interpolated into a log field is an `IpeInterpolate`
/// generic, so calling it at two scalar types builds and runs.
#[test]
fn interpolating_wildcard_param_builds_at_two_types() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.Log as Log\n\
         import Ipe.Task\n\
         f : any -> Task Error ()\n\
         f x =\n\
         \x20   Log.warnWith \"m\" [ x ]\n\
         main =\n\
         \x20   Task.andThen (\\_ -> Task.andThen (\\_ -> Io.println \"ok\") (f 7)) (f \"s\")\n"
    );
    assert_accepted("wildcard_interpolating_two_types", &src, "ok\n");
}

/// A wildcard parameter the body pins to `Int` lowers to `i64` and builds at
/// an `Int` use.
#[test]
fn body_pinned_wildcard_param_builds_at_its_pin() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         h : any -> Bool\n\
         h x =\n\
         \x20   x + x == x\n\
         main = Io.println (if h 0 then \"y\" else \"n\")\n"
    );
    assert_accepted("wildcard_body_pinned", &src, "y\n");
}

/// A body-pinned wildcard parameter exported from another module builds at an
/// `Int` use across the module boundary.
#[test]
fn body_pinned_wildcard_param_builds_across_modules() {
    let main = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Lib exposing (h)\n\
         main = Io.println (if h 0 then \"y\" else \"n\")\n"
    );
    let lib = "module Lib exposing (h)\n\
         h : any -> Bool\n\
         h x =\n\
         \x20   x + x == x\n";
    assert_accepted_project(
        "wildcard_body_pinned_cross_module",
        &[("Main.ipe", &main), ("Lib.ipe", lib)],
        "y\n",
    );
}

/// A wildcard parameter bound as a SQL parameter stays an `Into<SqlParam>`
/// generic, so one helper binds an `Int` and a `String`.
#[test]
fn sql_param_wildcard_builds_at_two_types() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.Db\n\
         import Ipe.Db.Location as Location\n\
         import Ipe.Db.Unsafe\n\
         import Ipe.Task\n\
         insertOne : Db -> any -> Task Error Int\n\
         insertOne conn v =\n\
         \x20   Db.exec conn \"INSERT INTO t (v) VALUES (?)\" [ v ]\n\
         main =\n\
         \x20   Task.andThen\n\
         \x20       (\\conn ->\n\
         \x20           Db.withTransaction conn\n\
         \x20               (\\txconn ->\n\
         \x20                   do\n\
         \x20                       Unsafe.unsafeExecRaw txconn \"CREATE TABLE t (v)\"\n\
         \x20                       insertOne txconn 1\n\
         \x20                       insertOne txconn \"s\"\n\
         \x20                       Io.println \"ok\"\n\
         \x20               )\n\
         \x20       )\n\
         \x20       (Db.open Location.memory)\n"
    );
    assert_accepted("wildcard_sql_param_two_types", &src, "ok\n");
}

/// A wildcard parameter in the `Db.findProjection` bind list stays an
/// `Into<SqlParam>` generic, so one helper binds an `Int` and a `String` and the
/// emitted crate builds. The statement itself fails at run time (no such
/// table); `Task.onError` absorbs it, so the program prints `ok`.
#[test]
fn find_projection_bind_wildcard_builds_at_two_types() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.Db\n\
         import Ipe.Db.Location as Location\n\
         import Ipe.Db.Sql as Sql\n\
         import Ipe.Task\n\
         projectOne : Db -> any -> Task Error ()\n\
         projectOne conn v =\n\
         \x20   Task.onError\n\
         \x20       (\\_ -> Task.succeed ())\n\
         \x20       (Task.map\n\
         \x20           (\\_ -> ())\n\
         \x20           (Db.findProjection conn \"t\" \"a0\" \"u\" \"a1\" (Sql.eq (Sql.column \"a0.id\") (Sql.int 1)) [] [ v ])\n\
         \x20       )\n\
         main =\n\
         \x20   Task.andThen\n\
         \x20       (\\conn ->\n\
         \x20           do\n\
         \x20               projectOne conn 1\n\
         \x20               projectOne conn \"s\"\n\
         \x20               Io.println \"ok\"\n\
         \x20       )\n\
         \x20       (Db.open Location.memory)\n"
    );
    assert_accepted("find_projection_wildcard_two_types", &src, "ok\n");
}

/// `-9223372036854775808` (`i64::MIN`) is a literal in every position it can
/// occur — a let value, a list and a tuple element, a top-level and a `Just`
/// payload `case` arm, and as the left operand of `+` — and a negative literal
/// on the left of `+` (`-1 + x`) keeps its sign. The program type-checks, its
/// crate builds, and it prints the arithmetic's values.
#[test]
fn int_min_literal_builds() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.List\n\
         import Ipe.String\n\n\
         smallest : Int\n\
         smallest =\n\
         \x20   -9223372036854775808\n\n\
         classify : Int -> String\n\
         classify n =\n\
         \x20   case n of\n\
         \x20       -9223372036854775808 ->\n\
         \x20           \"min\"\n\n\
         \x20       _ ->\n\
         \x20           \"other\"\n\n\
         classifyMaybe : Maybe Int -> String\n\
         classifyMaybe m =\n\
         \x20   case m of\n\
         \x20       Just (-9223372036854775808) ->\n\
         \x20           \"just min\"\n\n\
         \x20       Just _ ->\n\
         \x20           \"other\"\n\n\
         \x20       Nothing ->\n\
         \x20           \"nothing\"\n\n\
         pairFirst : ( Int, Int ) -> Int\n\
         pairFirst pair =\n\
         \x20   case pair of\n\
         \x20       ( a, _ ) ->\n\
         \x20           a\n\n\
         shift : Int -> Int\n\
         shift x =\n\
         \x20   -1 + x\n\n\
         main =\n\
         \x20   Io.println\n\
         \x20       (String.join \"\\n\"\n\
         \x20           [ String.fromInt smallest\n\
         \x20           , String.join \",\" (List.map String.fromInt [ -9223372036854775808, 0 ])\n\
         \x20           , String.fromInt (pairFirst ( -9223372036854775808, 1 ))\n\
         \x20           , classify smallest\n\
         \x20           , classifyMaybe (Just (-9223372036854775808))\n\
         \x20           , String.fromInt ((-9223372036854775808) + 1)\n\
         \x20           , String.fromInt (shift 5)\n\
         \x20           ]\n\
         \x20       )\n"
    );
    assert_accepted(
        "int_min_literal",
        &src,
        "-9223372036854775808\n\
         -9223372036854775808,0\n\
         -9223372036854775808\n\
         min\n\
         just min\n\
         -9223372036854775807\n\
         4\n",
    );
}

/// Assert that `shown`, printed from a program that binds `smallest` to
/// `i64::MIN`, overflows `Int`: `ipe` accepts the program and, under `IPE_E2E`,
/// its crate builds, exits non-zero, and prints nothing — an `Int` overflow is
/// a typed runtime trip, never a wrap that reaches stdout.
#[track_caller]
fn assert_int_min_overflow_trips(name: &str, shown: &str) {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.String\n\n\
         smallest : Int\n\
         smallest =\n\
         \x20   -9223372036854775808\n\n\
         main =\n\
         \x20   Io.println ({shown})\n"
    );
    let fixture = write_single(&src);
    let out = out_dir(name);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = ipe::build_fixture(&fixture, &out, &runtime).map(drop);
    assert!(built.is_ok(), "{name}: ipe rejected the program: {built:?}");
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    let ran = e2e_support::build_and_run_rust(name, &out);
    assert!(
        ran.is_ok(),
        "{name}: emitted crate failed to build: {ran:?}"
    );
    let Ok(run) = ran else { return };
    assert_ne!(
        run.exit_code,
        Some(0),
        "{name}: an Int overflow exited 0 — it wrapped instead of tripping"
    );
    assert_eq!(run.stdout, "", "{name}: an overflowed value reached stdout");
}

/// Negating `i64::MIN` overflows `Int` and trips.
#[test]
fn int_min_negation_trips() {
    assert_int_min_overflow_trips("int_min_negate_trips", "String.fromInt (-smallest)");
}

/// Adding `-1` to `i64::MIN` overflows `Int` and trips.
#[test]
fn int_min_minus_one_trips() {
    assert_int_min_overflow_trips("int_min_minus_one_trips", "String.fromInt (-1 + smallest)");
}

/// Render `render(lo, hi)` until the parenthesised expression it returns sits
/// at byte offsets `lo..hi` of the source, and return that source.
///
/// The program spells a name from the operator's own offsets, so the offsets
/// are computed from the rendered text rather than written by hand.
fn converge_compose_source(render: impl Fn(usize, usize) -> (String, String)) -> String {
    let (mut lo, mut hi) = (0_usize, 0_usize);
    let mut last = String::new();
    for _ in 0..8 {
        let (source, expr) = render(lo, hi);
        let found = source.find(&format!("({expr})"));
        assert!(
            found.is_some(),
            "expression `{expr}` not found in:\n{source}"
        );
        let Some(at) = found else {
            return source;
        };
        let next = (at + 1, at + 1 + expr.len());
        if next == (lo, hi) {
            return source;
        }
        (lo, hi) = next;
        last = source;
    }
    assert!(
        false_marker(),
        "compose site offsets did not converge within 8 rounds:\n{last}"
    );
    last
}

/// The compose program whose operand is a parameter spelled like the
/// operator's desugared binder, with `expr` built from that spelling.
fn compose_capture_source(expr: impl Fn(&str) -> String) -> String {
    converge_compose_source(|lo, hi| {
        let name = format!("compose_{lo}_{hi}");
        let expr = expr(&name);
        let source = format!(
            "{HEAD}import Ipe.Io as Io\n\
             import Ipe.String\n\
             show : Int -> String\n\
             show n = String.fromInt n\n\n\
             apply : (Int -> Int) -> String\n\
             apply {name} = ({expr}) 41\n\n\
             main = Io.println (apply (\\n -> n + 1))\n"
        );
        (source, expr)
    })
}

#[test]
fn compose_right_operand_named_like_its_param_compiles_and_runs() {
    let src = compose_capture_source(|name| format!("{name} >> show"));
    assert_accepted("compose_right_operand_capture", &src, "42\n");
}

#[test]
fn compose_left_operand_named_like_its_param_compiles_and_runs() {
    let src = compose_capture_source(|name| format!("show << {name}"));
    assert_accepted("compose_left_operand_capture", &src, "42\n");
}

#[test]
fn accessor_applied_to_a_local_named_like_its_param_compiles() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.String\n\
         main =\n    \
         let\n        ipe_accessor_arg = {{ x = 7 }}\n    in\n    \
         Io.println (String.fromInt (.x ipe_accessor_arg))\n"
    );
    assert_accepted("accessor_param_named_local", &src, "7\n");
}

// ===========================================================================
// Program entry selection — the entry is the demanded module's own `main`.
// ===========================================================================

/// A web page `Main`, built beside a sibling CLI program.
const WEB_PAGE_MAIN: &str = "module Main exposing (main)\n\n\
import Ipe.Tea.Web as Web\nimport Ipe.Ui as Ui\nimport Ipe.Tea.Web.Cmd as Cmd\n\
import Ipe.Tea.Web.Sub as Sub\nimport Ipe.String as String\n\n\
type Msg = Noop\n\ntype alias Model = { count : Int }\n\n\
init : WebReq -> ( Model, Cmd.Cmd Msg )\ninit _req =\n    ( { count = 0 }, Cmd.none )\n\n\
update : Msg -> Model -> ( Model, Cmd.Cmd Msg )\nupdate msg model =\n    case msg of\n        \
Noop ->\n            ( model, Cmd.none )\n\n\
view : Model -> Element Msg\nview model =\n    Ui.column [] [ Ui.text (String.fromInt model.count) ]\n\n\
subscriptions : Model -> Sub.Sub Msg\nsubscriptions _model =\n    Sub.none\n\n\
main =\n    Web.tea\n        { init = init, update = update, view = view, subscriptions = subscriptions\n        \
, routes = [], notFound = Noop\n        }\n";

/// The sibling CLI program of [`WEB_PAGE_MAIN`], with its own task `main`.
const CLI_TASK_MAIN: &str = "module Cli exposing (main)\n\nimport Ipe.Io as Io\n\n\
main : Task ()\nmain =\n    Io.println \"cli\"\n";

/// A web-first two-program project builds its web entry.
///
/// The run form and the `ipe_main` call both name `Main.main`, never the CLI
/// program's `main` that links last, so the crate drives
/// `run_blocking_entry(ipe_main)` and, under `IPE_E2E`, `cargo build`s.
#[test]
fn a_web_first_two_program_project_builds_its_web_entry() -> Result<(), Box<dyn std::error::Error>>
{
    let name = "web_first_two_program";
    let tree = ipe::project_root::SourceTree::new()
        .field(
            "programs = [ { name = \"web\", entry = \"Main.ipe\" }, \
             { name = \"cli\", entry = \"Cli.ipe\" } ]",
        )
        .module("Main", WEB_PAGE_MAIN)
        .module("Cli", CLI_TASK_MAIN);
    let fixture =
        ipe::RootFixture::from_tree(&tree).map_err(|e| format!("{name}: fixture: {e:?}"))?;
    let out = out_dir(name);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = ipe::build_fixture(&fixture, &out, &runtime).map(drop);
    assert!(built.is_ok(), "{name}: ipe refused the project: {built:?}");
    let main_rs = std::fs::read_to_string(out.join("src").join("main.rs"))?;
    assert!(
        main_rs.contains("match run_blocking_entry(ipe_main) {")
            && !main_rs.contains("match block_on_entry(ipe_main) {"),
        "{name}: the web entry must run through `run_blocking_entry`:\n{main_rs}"
    );
    if e2e_support::e2e_tier() != e2e_support::Tier::Unit {
        let cargo = e2e_support::build_rust_binary(name, &out).map(drop);
        assert!(
            cargo.is_ok(),
            "{name}: ipe accepted (exit 0) but the emitted crate FAILED to build, a SEAL break: {cargo:?}"
        );
    }
    Ok(())
}

/// Hex Int literals in expression and pattern position, `i64::MIN` included,
/// emit decimal Rust that builds and runs.
#[test]
fn hex_literal_builds() {
    let src = "module Main exposing (main)\n\
        import Ipe.Io as Io\n\
        import Ipe.String\n\
        minInt : Int\n\
        minInt =\n\
        \x20   -0x8000000000000000\n\
        classify : Int -> Int\n\
        classify n =\n\
        \x20   case n of\n\
        \x20       0x0A ->\n\
        \x20           1\n\
        \n\
        \x20       -0x10 ->\n\
        \x20           2\n\
        \n\
        \x20       _ ->\n\
        \x20           0\n\
        main = Io.println (String.fromInt (0x0663 + classify 10 + classify (-16) + classify minInt))\n";
    assert_accepted("hex_literal", src, "1638\n");
}

/// A tail-recursive def whose function param is read as a value (captured by a
/// closure) and passed on unchanged. The param is promoted to the `Arc`
/// carrier, so its loop variable is `Arc<dyn Fn>` and the jump must write that
/// carrier, not the signature's `Box<dyn Fn>` re-dispatch closure. The loop
/// runs long enough that a jump which re-wrapped the param each iteration
/// (one closure layer per pass) would overflow the stack or run quadratically.
#[test]
fn tail_jump_writes_promoted_fn_param_in_its_loop_carrier() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.List as List\n\
         import Ipe.String as String\n\
         walk : Int -> (Int -> String) -> List String -> List String\n\
         walk n show acc =\n    \
         if n <= 0 then\n        acc\n    \
         else\n        walk (n - 1) show (List.map (\\x -> show x) [ n ] ++ acc)\n\n\
         count : Int -> (Int -> Int) -> Int -> Int\n\
         count n step acc =\n    \
         if n <= 0 then\n        acc\n    \
         else\n        count (n - 1) step (List.foldl (\\x a -> a + step x) acc [ n ])\n\n\
         main : Task ()\n\
         main =\n    \
         Io.println (String.join \",\" (walk 3 (\\i -> String.fromInt (i * 10)) []) ++ \" \" ++ String.fromInt (count 200000 (\\x -> 1) 0))\n"
    );
    assert_accepted("tail_jump_promoted_fn_param", &src, "10,20,30 200000\n");
}

/// A tail jump that writes a DIFFERENT function into a function param: a
/// promoted param re-bound to a top-level function, and two direct-call-only
/// params swapped on every pass. Each jump value must reach the loop variable
/// in that variable's carrier; a callee-only param whose jump writes anything
/// but itself cannot be a per-param generic.
#[test]
fn tail_jump_writes_other_function_into_fn_param() {
    let src = format!(
        "{HEAD}import Ipe.Io as Io\n\
         import Ipe.List as List\n\
         import Ipe.String as String\n\
         tens : Int -> String\n\
         tens i =\n    String.fromInt (i * 10)\n\n\
         relabel : Int -> (Int -> String) -> List String -> List String\n\
         relabel n show acc =\n    \
         if n <= 0 then\n        acc\n    \
         else\n        relabel (n - 1) tens (List.map (\\x -> show x) [ n ] ++ acc)\n\n\
         alternate : Int -> (Int -> Int) -> (Int -> Int) -> Int -> Int\n\
         alternate n f g acc =\n    \
         if n <= 0 then\n        acc\n    \
         else\n        alternate (n - 1) g f (f acc)\n\n\
         main : Task ()\n\
         main =\n    \
         Io.println (String.join \",\" (relabel 3 (\\i -> String.fromInt i) []) ++ \" \" ++ String.fromInt (alternate 3 (\\x -> x + 1) (\\x -> x * 2) 1))\n"
    );
    // relabel: 3 via the lambda, then 2 and 1 via `tens`; alternate: 1+1, *2, +1.
    assert_accepted("tail_jump_other_fn", &src, "10,20,3 5\n");
}

/// A web login form whose `Msg` carries a `Secret`, with a timer subscription.
const SECRET_LOGIN_MAIN: &str = r#"module Main exposing (main)

import Ipe.Tea.Web as Web
import Ipe.Ui as Ui
import Ipe.Tea.Web.Cmd
import Ipe.Tea.Web.Sub as Sub
import Ipe.Dict as Dict exposing (Dict)
import Ipe.Maybe as Maybe
import Ipe.Secret as Secret

type alias State = { email : String }

type alias Login = { email : String, password : Secret }

type Msg
    = Submitted (Result State Login)
    | Idle

type alias Model = { email : String, attempts : Int }

init : WebReq -> ( Model, Cmd Msg )
init _req =
    ( { email = "", attempts = 0 }, Cmd.none )

update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        Submitted (Ok login) ->
            ( { model | email = login.email }, Cmd.none )
        Submitted (Err state) ->
            ( { model | email = state.email, attempts = model.attempts + 1 }, Cmd.none )
        Idle ->
            ( model, Cmd.none )

submitted : Dict String String -> Msg
submitted fields =
    let
        email = Maybe.withDefault "" (Dict.get "email" fields)
        password = Maybe.withDefault "" (Dict.get "password" fields)
    in
    if password == "" then
        Submitted (Err { email = email })

    else
        Submitted (Ok { email = email, password = Secret.fromString password })

view : Model -> Element Msg
view model =
    Ui.form
        [ Ui.onSubmit submitted ]
        [ Ui.input [ Ui.name "email" ]
        , Ui.input [ Ui.name "password" ]
        , Ui.text model.email
        ]

subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.every 1000 Idle

main =
    Web.tea
        { init = init, update = update, view = view, subscriptions = subscriptions
        , routes = [], notFound = Idle
        }
"#;

/// Accept [`SECRET_LOGIN_MAIN`] built with `options` and, under `IPE_E2E`,
/// `cargo build` the emitted server.
fn assert_secret_login_builds(name: &str, options: &ipe::BuildOptions) {
    assert_server_builds(name, SECRET_LOGIN_MAIN, options);
}

/// Accept the long-running program `source` and, under `IPE_E2E`, `cargo build`
/// the emitted server without running it.
fn assert_server_builds(name: &str, source: &str, options: &ipe::BuildOptions) {
    let fixture = write_single(source);
    let out = out_dir(name);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = ipe::build_fixture_with_options(&fixture, &out, &runtime, options).map(drop);
    assert!(built.is_ok(), "{name}: ipe refused the program: {built:?}");
    if e2e_support::e2e_tier() != e2e_support::Tier::Unit {
        let cargo = e2e_support::build_rust_binary(name, &out).map(drop);
        assert!(
            cargo.is_ok(),
            "{name}: ipe accepted (exit 0) but the emitted crate FAILED to build, a SEAL break: {cargo:?}"
        );
    }
}

/// A `Secret`-bearing web `Msg` builds.
#[test]
fn a_secret_bearing_web_msg_builds() -> Result<(), Box<dyn std::error::Error>> {
    assert_secret_login_builds("secret_login", &ipe::BuildOptions::from_env()?);
    Ok(())
}

/// The `--debugger` build of a `Secret`-bearing web `Msg` builds.
#[test]
fn a_secret_bearing_web_msg_builds_with_the_debugger() -> Result<(), Box<dyn std::error::Error>> {
    let options = ipe::BuildOptions {
        intent: ipe_backend_rust::BuildIntent::Development,
        debugger: true,
        ..ipe::BuildOptions::from_env()?
    };
    assert_secret_login_builds("secret_login_debugger", &options);
    Ok(())
}

/// The hot-swap (`ipe dev watch`) emit of a `Secret`-bearing web `Msg` with a
/// timer subscription builds.
#[test]
fn a_secret_bearing_web_msg_builds_with_hot_logic() -> Result<(), Box<dyn std::error::Error>> {
    let options = ipe::BuildOptions {
        intent: ipe_backend_rust::BuildIntent::Development,
        hot_appearance: true,
        ..ipe::BuildOptions::from_env()?
    };
    assert_secret_login_builds("secret_login_hot", &options);
    Ok(())
}

/// A web app whose form is built by a generic helper (`card`, which forwards
/// its handler to `form`), submitting a `__PAYLOAD__`.
const GENERIC_FORM_MAIN: &str = r#"
module Main exposing (main)

import Ipe.Tea.Web as Web
import Ipe.Tea.Web.Cmd as Cmd
import Ipe.Tea.Web.Sub as Sub
import Ipe.Ui as Ui
import Ipe.Ui.Events as Events

type alias Login =
    { name : String }

type alias Tags =
    { tags : List String }

type Msg
    = Submitted __PAYLOAD__

type alias Model =
    { sent : Bool }

form : (a -> msg) -> Element msg
form done =
    Ui.form
        [ Events.onSubmit done ]
        [ Ui.input [ Ui.name "name" ] ]

card : (a -> msg) -> Element msg
card done =
    Ui.column [] [ form done ]

init : WebReq -> ( Model, Cmd.Cmd Msg )
init _req =
    ( { sent = False }, Cmd.none )

update : Msg -> Model -> ( Model, Cmd.Cmd Msg )
update msg model =
    case msg of
        Submitted _ ->
            ( { model | sent = True }, Cmd.none )

subscriptions : Model -> Sub.Sub Msg
subscriptions _model =
    Sub.none

view : Model -> Element Msg
view _model =
    card Submitted

main =
    Web.tea
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        , routes = []
        , notFound = ()
        }
"#;

/// A generic form helper carries the form-payload bound on its emitted generics,
/// so the web build compiles.
#[test]
fn a_generic_form_helper_builds() -> Result<(), Box<dyn std::error::Error>> {
    assert_server_builds(
        "generic_form_helper",
        &GENERIC_FORM_MAIN.replace("__PAYLOAD__", "Login"),
        &ipe::BuildOptions::from_env()?,
    );
    Ok(())
}

/// A generic form helper instantiated at a type no form decodes to is refused
/// with IPE-L0167 at the call, never left to `cargo`.
#[test]
fn a_generic_form_helper_refuses_an_undecodable_payload() {
    for (name, payload) in [("form_string", "String"), ("form_list_field", "Tags")] {
        let fixture = write_single(&GENERIC_FORM_MAIN.replace("__PAYLOAD__", payload));
        let out = out_dir(name);
        let runtime = e2e_support::require_runtime().into_path_buf();
        let built = ipe::build_fixture(&fixture, &out, &runtime).map(drop);
        let Err(CliError::Pipeline { diag, .. }) = built else {
            assert!(
                false_marker(),
                "{name}: expected the IPE-L0167 refusal, got {built:?}"
            );
            continue;
        };
        assert_eq!(diag.code().as_str(), "IPE-L0167", "{name}");
    }
}

/// Assert that `ipe` refuses `source` with the diagnostic `code`.
#[track_caller]
fn assert_refused(name: &str, source: &str, code: &str) {
    let fixture = write_single(source);
    let out = out_dir(name);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = ipe::build_fixture(&fixture, &out, &runtime).map(drop);
    let Err(CliError::Pipeline { diag, .. }) = built else {
        assert!(
            false_marker(),
            "{name}: expected the {code} refusal, got {built:?}"
        );
        return;
    };
    assert_eq!(diag.code().as_str(), code, "{name}");
}

/// A function over a generic record signature, applied to `__ARG__`.
const GENERIC_RECORD_MAIN: &str = r"
module Main exposing (main)

import Ipe.Io as Io
import Ipe.String as String

__SIG__
hitCount stats =
    stats.hits

main =
    Io.println (String.fromInt (hitCount __ARG__))
";

/// A generic record signature takes no record that is a runtime struct: the
/// emitted generic takes a synthesised struct, so `ipe` refuses the call.
#[test]
fn a_generic_record_signature_refuses_a_runtime_struct_record() {
    let stats = "{ hits = 1, misses = 2, evictions = 0 }";
    for (name, signature) in [
        ("fold_row", "hitCount : { r | hits : Int } -> Int"),
        (
            "fold_field",
            "hitCount : { hits : a, misses : Int, evictions : Int } -> a",
        ),
    ] {
        let source = GENERIC_RECORD_MAIN
            .replace("__SIG__", signature)
            .replace("__ARG__", stats);
        assert_refused(name, &source, "IPE-L0164");
    }
}

/// The same signatures accept a record no runtime struct has.
#[test]
fn a_generic_record_signature_takes_an_ordinary_record() {
    for (name, signature) in [
        ("plain_row", "hitCount : { r | hits : Int } -> Int"),
        ("plain_field", "hitCount : { hits : a, misses : Int } -> a"),
    ] {
        let source = GENERIC_RECORD_MAIN
            .replace("__SIG__", signature)
            .replace("__ARG__", "{ hits = 1, misses = 2 }");
        assert_accepted(name, &source, "1\n");
    }
}

/// A record literal with a runtime struct's exact fields constructs that struct.
#[test]
fn a_runtime_struct_shaped_record_literal_builds() {
    assert_accepted(
        "cache_stats_literal",
        r"
module Main exposing (main)

import Ipe.Io as Io
import Ipe.String as String

main =
    let
        stats =
            { hits = 7, misses = 2, evictions = 0 }
    in
    Io.println (String.fromInt stats.hits)
",
        "7\n",
    );
}

/// A union's generic record field: `__HITS__` picks the instance.
const BOXED_RECORD_MAIN: &str = r"
module Main exposing (main)

import Ipe.Io as Io
import Ipe.String as String

type Box a
    = Box { hits : a, misses : Int, evictions : Int }

main =
    case Box { hits = __HITS__, misses = 2, evictions = 0 } of
        Box stats ->
            Io.println (String.fromInt stats.misses)
";

/// A union's generic record field is refused at an instance that makes it a
/// runtime struct.
#[test]
fn a_union_generic_record_field_refuses_a_runtime_struct_instance() {
    assert_refused(
        "fold_ctor",
        &BOXED_RECORD_MAIN.replace("__HITS__", "1"),
        "IPE-L0164",
    );
}

/// The same union builds at an instance no runtime struct has.
#[test]
fn a_union_generic_record_field_takes_an_ordinary_instance() {
    assert_accepted(
        "plain_ctor",
        &BOXED_RECORD_MAIN.replace("__HITS__", "\"one\""),
        "2\n",
    );
}

/// A web app whose Model holds every serde leaf a program can name.
const SERDE_LEAF_MODEL_MAIN: &str = r"
module Main exposing (main)

import Ipe.Decimal exposing (Decimal)
import Ipe.Error exposing (Error, ErrorDetails, ErrorKind)
import Ipe.Http exposing (HttpMethod)
import Ipe.Tea.Web as Web
import Ipe.Tea.Web.Cmd as Cmd
import Ipe.Tea.Web.Sub as Sub
import Ipe.Ui as Ui

type Msg
    = Ignored

type alias Model =
    { int : Maybe Int
    , float : Maybe Float
    , bool : Maybe Bool
    , string : Maybe String
    , char : Maybe Char
    , unit : Maybe ()
    , order : Maybe Order
    , method : Maybe HttpMethod
    , decimal : Maybe Decimal
    , errorKind : Maybe ErrorKind
    , error : Maybe Error
    , errorDetails : Maybe ErrorDetails
    , errorInfo : Maybe ErrorInfo
    , panicInfo : Maybe PanicInfo
    , typeInfo : Maybe TypeInfo
    , json : Maybe Value
    , bytes : Maybe Bytes
    }

init : WebReq -> ( Model, Cmd.Cmd Msg )
init _req =
    ( { int = Nothing
      , float = Nothing
      , bool = Nothing
      , string = Nothing
      , char = Nothing
      , unit = Nothing
      , order = Nothing
      , method = Nothing
      , decimal = Nothing
      , errorKind = Nothing
      , error = Nothing
      , errorDetails = Nothing
      , errorInfo = Nothing
      , panicInfo = Nothing
      , typeInfo = Nothing
      , json = Nothing
      , bytes = Nothing
      }
    , Cmd.none
    )

update : Msg -> Model -> ( Model, Cmd.Cmd Msg )
update msg model =
    case msg of
        Ignored ->
            ( model, Cmd.none )

subscriptions : Model -> Sub.Sub Msg
subscriptions _model =
    Sub.none

view : Model -> Element Msg
view _model =
    Ui.column [] []

main =
    Web.tea
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        , routes = []
        , notFound = ()
        }
";

/// Every leaf the compiler admits into a serialised Model has the serde impls
/// the emitted session store needs.
#[test]
fn a_web_model_holding_every_serde_leaf_builds() -> Result<(), Box<dyn std::error::Error>> {
    assert_server_builds(
        "serde_leaf_model",
        SERDE_LEAF_MODEL_MAIN,
        &ipe::BuildOptions::from_env()?,
    );
    Ok(())
}

/// A web app using `Ipe.Html.Events.onSubmit` with each handler shape: a payload
/// decoder, a fixed message, a generic helper's message, and a message read from
/// a record field (typed only after the deferred field-access pass).
const HTML_ON_SUBMIT_MAIN: &str = r#"
module Main exposing (main)

import Ipe.Tea.Web as Web
import Ipe.Ui as Ui
import Ipe.Html exposing (..)
import Ipe.Html.Attributes exposing (..)
import Ipe.Html.Events exposing (onSubmit)
import Ipe.Tea.Web.Cmd
import Ipe.Tea.Web.Sub

type alias Login =
    { name : String }

type Msg
    = Submitted Login
    | Confirm

type alias Model =
    { sent : Bool }

submitting : msg -> Html msg
submitting done =
    form [ onSubmit done ] [ button [ type_ "submit" ] [ text "Go" ] ]

init : WebReq -> ( Model, Cmd Msg )
init _req =
    ( { sent = False }, Cmd.none )

update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        Submitted _ ->
            ( { model | sent = True }, Cmd.none )

        Confirm ->
            ( { model | sent = True }, Cmd.none )

htmlView : Model -> Html Msg
htmlView _model =
    let
        actions =
            { save = Confirm }
    in
    div []
        [ form [ onSubmit Submitted ] [ input [ type_ "text", name "name" ] ]
        , form [ onSubmit actions.save ] [ button [ type_ "submit" ] [ text "Save" ] ]
        , submitting Confirm
        ]

subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.none

view : Model -> Element Msg
view model =
    Ui.html (htmlView model)

main =
    Web.tea
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        , routes = []
        , notFound = Confirm
        }
"#;

/// Every `Ipe.Html.Events.onSubmit` handler shape the type checker accepts builds.
#[test]
fn every_html_on_submit_handler_shape_builds() -> Result<(), Box<dyn std::error::Error>> {
    assert_server_builds(
        "html_on_submit_shapes",
        HTML_ON_SUBMIT_MAIN,
        &ipe::BuildOptions::from_env()?,
    );
    Ok(())
}

/// Literal elements of a list pattern in a constructor payload match by value:
/// a list of another length or another element falls through to the next arm.
#[test]
fn literal_elements_in_a_ctor_list_pattern_build_and_run() {
    assert_accepted(
        "ctor_list_literal_elements",
        r#"module Main exposing (main)

import Ipe.Io as Io
import Ipe.String


name : Maybe (List String) -> String
name m =
    case m of
        Nothing ->
            "other"

        Just [ "a" ] ->
            "one"

        Just ("a" :: second :: _) ->
            second

        _ ->
            "other"


number : Maybe (List Int) -> String
number m =
    case m of
        Nothing ->
            "other"

        Just [ 1, x ] ->
            String.fromInt x

        Just (2 :: _) ->
            "two"

        _ ->
            "other"


main : Task Error ()
main =
    Io.println
        (String.join ","
            [ name (Just [ "a" ])
            , name (Just [ "a", "b" ])
            , name (Just [ "b" ])
            , name (Just [])
            , number (Just [ 1, 7 ])
            , number (Just [ 2 ])
            , number (Just [ 3 ])
            , number Nothing
            ]
        )
"#,
        "one,b,other,other,7,two,other,other\n",
    );
}

#[test]
fn free_kernel_generics_agree_with_their_uses_builds_and_runs() {
    assert_accepted(
        "free_kernel_generics",
        r#"module Main exposing (main)

import Ipe.Decimal as Decimal
import Ipe.Dict as Dict
import Ipe.Error as Error
import Ipe.Io as Io
import Ipe.List as List
import Ipe.Result as Result
import Ipe.Set as Set
import Ipe.Maybe as Maybe
import Ipe.Task as Task


main : Task Error ()
main =
    let
        failed =
            Task.andThen (\_ -> Io.writeStdout "never") (Task.fail (Error.unexpected "a"))

        mapped =
            Task.andThen (\_ -> Io.writeStdout "never")
                (Task.map (\_ -> 1) (Task.fail (Error.unexpected "b")))

        sorted =
            List.sort []

        biggest =
            List.maximum []

        members =
            Set.toList (Set.fromList [])

        pairs =
            Dict.toList (Dict.fromList [])

        folded =
            Set.foldl (\_ acc -> acc) 0 Set.empty

        counted =
            Dict.foldl (\_ _ acc -> acc) 0 Dict.empty

        head =
            Maybe.map (\_ -> "x") (List.head [])

        tail =
            Maybe.map (List.map (\_ -> "x")) (List.tail [])

        parsed =
            Result.mapError (\_ -> "x") (Decimal.fromString "1")

        errored =
            Result.map (\_ -> 1) (Result.mapError (\_ -> "y") (Err "x"))
    in
    Io.writeStdout "ok"
"#,
        "ok",
    );
}

#[test]
fn undetermined_constructions_name_their_type_builds_and_runs() {
    assert_accepted(
        "undetermined_constructions",
        r#"module Main exposing (main)

import Ipe.Io as Io
import Ipe.List as List
import Ipe.String as String


type Box a
    = Empty
    | Full a


main : Task Error ()
main =
    let
        none =
            Nothing

        good =
            Ok 1

        bad =
            Err "x"

        empty =
            []

        nested =
            [ Nothing ]

        pair =
            ( [], Nothing )

        box =
            Empty
    in
    Io.writeStdout (String.fromInt (List.length nested))
"#,
        "1",
    );
}

/// A function read out of storage under a `Maybe` or `Result` keeps its `Arc`
/// carrier through mapper parameters, `let` bindings, and pattern binders, and
/// is converted to `Box` where it fills a built-in constructor.
#[test]
fn stored_functions_under_maybe_payloads_build_and_runs() {
    assert_accepted(
        "stored_fn_under_maybe",
        r#"module Main exposing (main)

import Ipe.Dict as Dict
import Ipe.Io as Io
import Ipe.Maybe as Maybe
import Ipe.Result as Result


go : (String -> String) -> String
go f =
    f "b"


opt : Maybe String -> String
opt m =
    Maybe.withDefault "" m


opt2 : Maybe (String -> String) -> String
opt2 m =
    case m of
        Just f ->
            f "g"

        Nothing ->
            ""


main : Task Error ()
main =
    let
        d =
            Dict.fromList [ ( 1, \z -> z ++ "!" ) ]

        rs =
            [ \z -> z ++ "?" ]
    in
    let
        m =
            Dict.get 1 d
    in
    case rs of
        r :: _ ->
            Io.writeStdout
                (opt (Maybe.map (\f -> f "a") (Dict.get 1 d))
                    ++ opt (Maybe.map (\f -> f "c") m)
                    ++ opt (Maybe.map (\f -> f "d") (Just r))
                    ++ go r
                    ++ opt2 (Just r)
                    ++ Result.withDefault "" (Result.andMap (Ok "e") (Ok r))
                    ++ go (Maybe.withDefault (\x -> x) (Just r))
                    ++ go (Result.withDefault (\x -> x) (Ok r))
                    ++ (case Just r of
                            Just g ->
                                go g

                            Nothing ->
                                ""
                       )
                )

        [] ->
            Io.writeStdout ""
"#,
        "a!c!d?b?g?e?b?b?b?",
    );
}

/// A stored function cannot fill a declared `Maybe` of a function, whose
/// payload is on `Box`: `ipe` refuses the call.
#[test]
fn a_stored_function_refuses_a_declared_maybe_payload() {
    const SOURCE: &str = r#"module Main exposing (main)

import Ipe.Dict as Dict
import Ipe.Io as Io


run : Maybe (String -> String) -> String
run m =
    case m of
        Just f ->
            f "a"

        Nothing ->
            ""


type W
    = W (Maybe (String -> String))


unwrap : W -> String
unwrap w =
    case w of
        W m ->
            run m


main : Task Error ()
main =
    let
        d =
            Dict.fromList [ ( 1, \z -> z ++ "!" ) ]

        rs =
            [ \z -> z ++ "?" ]
    in
    Io.writeStdout (__ARG__)
"#;
    for (name, arg) in [
        ("maybe_from_dict", "run (Dict.get 1 d)"),
        (
            "maybe_through_value",
            "let\n        go =\n            run\n    in\n    go (Dict.get 1 d)",
        ),
        ("maybe_through_ctor", "unwrap (W (Dict.get 1 d))"),
    ] {
        assert_refused(name, &SOURCE.replace("__ARG__", arg), "IPE-L0107");
    }
}

/// A function that reaches itself at a growing type names one Rust generic
/// instance per round, without end: `ipe` refuses the call.
#[test]
fn a_function_recursing_at_a_growing_type_is_refused() {
    for (name, defs) in [
        (
            "grows_through_a_list",
            "nest : Int -> a -> Int\nnest n x =\n    if n == 0 then\n        0\n\n    else\n        1 + nest (n - 1) [ x ]",
        ),
        (
            "grows_through_a_second_function",
            "nest : Int -> a -> Int\nnest n x =\n    if n == 0 then\n        0\n\n    else\n        back (n - 1) ( x, x )\n\n\nback : Int -> b -> Int\nback n y =\n    nest n y",
        ),
    ] {
        let source = format!(
            "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String as String\n\n\n{defs}\n\n\nmain : Task Error ()\nmain =\n    Io.writeStdout (String.fromInt (nest 3 \"a\"))\n"
        );
        assert_refused(name, &source, "IPE-T0024");
    }
}

/// Recursion that permutes its type variables, or restarts them at a fixed
/// type, has finitely many instances.
#[test]
fn recursion_at_a_finite_set_of_types_builds_and_runs() {
    assert_accepted(
        "finite_instantiations",
        r#"module Main exposing (main)

import Ipe.Io as Io
import Ipe.String as String


swap : Int -> a -> b -> Int
swap n a b =
    if n == 0 then
        0

    else
        1 + swap (n - 1) b a


reset : Int -> a -> Int
reset n x =
    if n == 0 then
        0

    else
        1 + reset (n - 1) [ "q" ]


outer : Int -> c -> Int
outer n x =
    swap n [ x ] ( x, n ) + reset n [ x ]


main : Task Error ()
main =
    Io.writeStdout (String.fromInt (swap 3 "a" 1 + reset 2 True + outer 2 'c'))
"#,
        "9",
    );
}

/// A function value's parameter is a direct position: a function read out of
/// storage is converted where it is passed to a local, a parameter, a record
/// field, or a constructor payload that holds a function.
#[test]
fn stored_functions_passed_to_function_values_build_and_run() {
    assert_accepted(
        "stored_fn_into_value_call",
        r#"module Main exposing (main)

import Ipe.Io as Io
import Ipe.List as List
import Ipe.String as String


type alias R =
    { apply : (String -> String) -> String }


type Holder
    = Holder ((String -> String) -> String)


run : (String -> String) -> String
run f =
    f "z"


run2 : (String -> String) -> Int -> String
run2 f _ =
    f "y"


two : (String -> String) -> (String -> String) -> String
two f g =
    f (g "2")


fs : List (String -> String)
fs =
    [ \z -> z ++ "?" ]


viaParam : ((String -> String) -> String) -> String
viaParam show =
    case fs of
        a :: _ ->
            show a ++ (a |> show) ++ (show <| a) ++ (\f -> f "l") a

        [] ->
            ""


viaLocal : (String -> String) -> String
viaLocal v =
    let
        show =
            run
    in
    case ( v, 1 ) of
        ( a, _ ) ->
            show a


viaPartial : ((String -> String) -> Int -> String) -> String
viaPartial show =
    case fs of
        a :: _ ->
            let
                g =
                    show a
            in
            g 1

        [] ->
            ""


viaStored : R -> Holder -> ((String -> String) -> (String -> String) -> String) -> String
viaStored r b t =
    case ( fs, b ) of
        ( a :: _, Holder h ) ->
            r.apply a ++ h a ++ t a a ++ String.join "" (List.map (\k -> k a) [ run, h ])

        _ ->
            ""


main : Task Error ()
main =
    Io.writeStdout
        (String.join ";"
            [ viaParam run
            , viaLocal (\z -> z ++ "!")
            , viaPartial run2
            , viaStored { apply = run } (Holder run) two
            ]
        )
"#,
        "z?z?z?l?;z!;y?;z?z?2??z?z?",
    );
}

/// A kernel argument that becomes a collection element takes the element's
/// carrier, whether the function is a parameter, is reused, or the kernel is
/// passed as a value.
#[test]
fn a_function_entering_a_collection_through_a_kernel_builds_and_runs() {
    assert_accepted(
        "fn_into_kernel_element",
        r#"module Main exposing (main)

import Ipe.Dict as Dict
import Ipe.Io as Io
import Ipe.List as List
import Ipe.Maybe as Maybe
import Ipe.Result as Result
import Ipe.String as String


run : (String -> String) -> String
run f =
    f "z"


joined : List (String -> String) -> String
joined gs =
    String.join "" (List.map run gs)


fs : List (String -> String)
fs =
    [ \z -> z ++ "?" ]


direct : String -> String
direct z =
    z ++ "d"


once : (String -> String) -> String
once v =
    joined (List.singleton v)


use : (String -> String) -> String
use v =
    String.join ","
        [ joined (List.repeat 2 v)
        , joined (List.intersperse v [ v ])
        , joined (List.cons v [ v ])
        , joined (v :: v :: [])
        , joined (List.foldr List.cons [] [ v, v ])
        , joined (List.concatMap List.singleton [ v, v ])
        , joined (List.concatMap (\n -> List.repeat n v) [ 1, 2 ])
        , joined (List.foldl (\_ acc -> v :: acc) [ v ] [ 1 ])
        , String.join "" (List.map run (Dict.values (Dict.insert 2 v (Dict.singleton 1 v))))
        , run (Maybe.withDefault v (Dict.get 1 (Dict.singleton 1 v)))
        , run (Maybe.withDefault v (List.head fs))
        , run (Maybe.withDefault v Nothing)
        , run (Result.withDefault v (Ok v))
        , run (identity v)
        , run (always v 1)
        ]


main : Task Error ()
main =
    let
        stored =
            case fs of
                x :: _ ->
                    once x ++ ";" ++ use x

                [] ->
                    ""
    in
    Io.writeStdout (stored ++ ";" ++ once direct ++ ";" ++ use direct)
"#,
        "z?;z?z?,z?,z?z?,z?z?,z?z?,z?z?,z?z?z?,z?z?,z?z?,z?,z?,z?,z?,z?,z?;zd;zdzd,zd,zdzd,zdzd,zdzd,zdzd,zdzdzd,zdzd,zdzd,zd,z?,zd,zd,zd,zd",
    );
}

/// One value kind of the use-position matrix.
struct MatrixKind {
    name: &'static str,
    ty: &'static str,
    literal: &'static str,
    /// The body of `show_<name> k`.
    show: &'static str,
    /// What `literal` renders as.
    shown: &'static str,
}

/// One way of using a value `v` more than once, rendered through `show`.
struct MatrixPosition {
    name: &'static str,
    body: &'static str,
    /// How many times the output renders `v`.
    renders: usize,
    /// Whether a function value may stand in this position.
    takes_fun: bool,
    /// Whether `v` may be a type variable in this position.
    takes_generic: bool,
}

const MATRIX_KINDS: &[MatrixKind] = &[
    MatrixKind {
        name: "int",
        ty: "Int",
        literal: "7",
        show: "String.fromInt k",
        shown: "7",
    },
    MatrixKind {
        name: "str",
        ty: "String",
        literal: r#""s""#,
        show: "k",
        shown: "s",
    },
    MatrixKind {
        name: "list",
        ty: "List String",
        literal: r#"[ "a", "b" ]"#,
        show: r#"String.join "," k"#,
        shown: "a,b",
    },
    MatrixKind {
        name: "rec",
        ty: "Person",
        literal: r#"{ name = "r", age = 1 }"#,
        show: "k.name ++ String.fromInt k.age",
        shown: "r1",
    },
    MatrixKind {
        name: "adt",
        ty: "Shape",
        literal: r#"(Named "x")"#,
        show: "showShape k",
        shown: "x",
    },
    MatrixKind {
        name: "tup",
        ty: "( Int, String )",
        literal: r#"( 1, "t" )"#,
        show: "showPair k",
        shown: "1t",
    },
    MatrixKind {
        name: "may",
        ty: "Maybe String",
        literal: r#"(Just "m")"#,
        show: r#"Maybe.withDefault "" k"#,
        shown: "m",
    },
    MatrixKind {
        name: "res",
        ty: "Result String String",
        literal: r#"(Ok "o")"#,
        show: r#"Result.withDefault "" k"#,
        shown: "o",
    },
    MatrixKind {
        name: "dict",
        ty: "Dict String Int",
        literal: r#"(Dict.fromList [ ( "k", 1 ) ])"#,
        show: "String.fromInt (Dict.size k)",
        shown: "1",
    },
    MatrixKind {
        name: "set",
        ty: "Set Int",
        literal: "(Set.fromList [ 1, 2 ])",
        show: "String.fromInt (Set.size k)",
        shown: "2",
    },
    MatrixKind {
        name: "fun",
        ty: "String -> String",
        literal: r#"(\z -> z ++ "!")"#,
        show: r#"k "z""#,
        shown: "z!",
    },
    MatrixKind {
        name: "lrec",
        ty: "List Person",
        literal: r#"[ { name = "q", age = 2 } ]"#,
        show: r#"String.join "" (List.map .name k)"#,
        shown: "q",
    },
    MatrixKind {
        name: "nest",
        ty: "Maybe (List Shape)",
        literal: "(Just [ Circle 3 ])",
        show: r#"String.join "" (List.map showShape (Maybe.withDefault [] k))"#,
        shown: "3",
    },
    MatrixKind {
        name: "chr",
        ty: "Char",
        literal: "'c'",
        show: "String.fromChar k",
        shown: "c",
    },
    MatrixKind {
        name: "flt",
        ty: "Float",
        literal: "1.5",
        show: "String.fromFloat k",
        shown: "1.5",
    },
    MatrixKind {
        name: "bool",
        ty: "Bool",
        literal: "True",
        show: r#"if k then "T" else "F""#,
        shown: "T",
    },
    MatrixKind {
        name: "unit",
        ty: "()",
        literal: "()",
        show: r#""u""#,
        shown: "u",
    },
];

const MATRIX_POSITIONS: &[MatrixPosition] = &[
    MatrixPosition {
        name: "twice",
        body: "show v ++ show v",
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "closure",
        body: r#"String.join "" (List.map (\_ -> show v) [ 1, 2 ]) ++ show v"#,
        renders: 3,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "listed",
        body: r#"String.join "" (List.map show [ v, v ]) ++ show v"#,
        renders: 3,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "tupled",
        body: "case ( v, v ) of
        ( a, b ) ->
            show a ++ show b ++ show v",
        renders: 3,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "recorded",
        body: "let
        r =
            { left = v, right = v }
    in
    show r.left ++ show r.right ++ show v",
        renders: 3,
        takes_fun: false,
        takes_generic: true,
    },
    MatrixPosition {
        name: "maybed",
        body: r#"Maybe.withDefault "" (Maybe.map show (Just v)) ++ show v"#,
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "picked",
        body: "show (pick True v v) ++ show (identity v)",
        renders: 2,
        takes_fun: false,
        takes_generic: true,
    },
    MatrixPosition {
        name: "dictval",
        body: r#"Maybe.withDefault "" (Maybe.map show (Dict.get 1 (Dict.fromList [ ( 1, v ) ]))) ++ show v"#,
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "partial",
        body: "let
        g =
            pick True v
    in
    show (g v) ++ show (g v)",
        renders: 2,
        takes_fun: false,
        takes_generic: true,
    },
    MatrixPosition {
        name: "wrapped",
        body: "case Wrap v of
        Wrap x ->
            show x ++ show v",
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "listpat",
        body: r#"case [ v, v ] of
        x :: rest ->
            show x ++ show x ++ String.join "" (List.map show rest)

        [] ->
            """#,
        renders: 3,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "folded",
        body: r#"List.foldl (\_ acc -> acc ++ show v) "" [ 1, 2, 3 ]"#,
        renders: 3,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "thunks",
        body: r#"let
        fs =
            [ \_ -> show v, \_ -> show v ]
    in
    String.join "" (List.map (\f -> f 1) fs)"#,
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "result",
        body: r#"Result.withDefault "" (Result.map show (Ok v)) ++ show v"#,
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "branch",
        body: "show
        (if String.length (show v) > 0 then
            v

         else
            v
        )",
        renders: 1,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "update",
        body: "let
        r =
            { left = v, right = v }

        s =
            { r | left = r.right }
    in
    show s.left ++ show r.left",
        renders: 2,
        takes_fun: false,
        takes_generic: false,
    },
    MatrixPosition {
        name: "letpoly",
        body: "let
        dup x =
            ( x, x )
    in
    case dup v of
        ( a, _ ) ->
            show a ++ show v",
        renders: 2,
        takes_fun: false,
        takes_generic: true,
    },
    MatrixPosition {
        name: "repeat",
        body: r#"String.join "" (List.map show (List.repeat 2 v)) ++ show v"#,
        renders: 3,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "filtered",
        body: r#"String.join "" (List.map show (List.filter (\_ -> True) (List.reverse [ v ]))) ++ show v"#,
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "mapped",
        body: r#"String.join "" (List.map (\_ -> show v) (List.map (\_ -> v) [ 1, 2 ])) ++ show v"#,
        renders: 3,
        takes_fun: false,
        takes_generic: true,
    },
    MatrixPosition {
        name: "concat",
        body: r#"String.join "" (List.map show (List.concat [ [ v ], [ v ] ])) ++ show v"#,
        renders: 3,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "zipped",
        body: r#"String.join "" (List.map (\( a, b ) -> show a ++ show b) (List.map2 (\a b -> ( a, b )) [ v ] [ v ]))"#,
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "ctorfn",
        body: r#"String.join "" (List.map (\w -> case w of
        Wrap x ->
            show x) (List.map Wrap [ v, v ]))"#,
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
    MatrixPosition {
        name: "justfn",
        body: r#"String.join "" (List.map (\m -> Maybe.withDefault "" (Maybe.map show m)) (List.map Just [ v, v ]))"#,
        renders: 2,
        takes_fun: true,
        takes_generic: true,
    },
];

const MATRIX_HEAD: &str = "module Main exposing (main)

import Ipe.Dict as Dict
import Ipe.Io as Io
import Ipe.List as List
import Ipe.Maybe as Maybe
import Ipe.Result as Result
import Ipe.Set as Set
import Ipe.String as String


type alias Person =
    { name : String, age : Int }


type Shape
    = Circle Int
    | Named String


type Wrap a
    = Wrap a


showShape : Shape -> String
showShape s =
    case s of
        Circle n ->
            String.fromInt n

        Named x ->
            x


showPair : ( Int, String ) -> String
showPair p =
    case p of
        ( n, s ) ->
            String.fromInt n ++ s


pick : Bool -> a -> a -> a
pick b x y =
    if b then
        x

    else
        y


identity : a -> a
identity x =
    x
";

/// The matrix program and the output it must print: every kind in every
/// position, with `v` as a parameter, a `let` local, a collection element, and a
/// type variable.
fn use_position_matrix() -> (String, String) {
    let mut defs: Vec<String> = Vec::new();
    let mut calls: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    for kind in MATRIX_KINDS {
        let ty = if kind.ty.contains("->") {
            format!("({})", kind.ty)
        } else {
            kind.ty.to_owned()
        };
        defs.push(format!(
            "show_{} : {ty} -> String\nshow_{} k =\n    {}\n",
            kind.name, kind.name, kind.show
        ));
    }
    for pos in MATRIX_POSITIONS {
        let (p, body) = (pos.name, pos.body);
        if pos.takes_generic {
            defs.push(format!(
                "gen_{p} : (a -> String) -> a -> String\ngen_{p} show v =\n    {body}\n"
            ));
        }
        for kind in MATRIX_KINDS {
            let (k, literal) = (kind.name, kind.literal);
            let is_fun = kind.ty.contains("->");
            if is_fun && !pos.takes_fun {
                continue;
            }
            let ty = if is_fun {
                format!("({})", kind.ty)
            } else {
                kind.ty.to_owned()
            };
            let rendered = kind.shown.repeat(pos.renders);
            defs.push(format!(
                "par_{p}_{k} : {ty} -> String\npar_{p}_{k} v =\n    let\n        show =\n            show_{k}\n    in\n    {body}\n"
            ));
            calls.push(format!("par_{p}_{k} {literal}"));
            expected.push(rendered.clone());
            // A `let`-bound lambda has no copy to repeat (IPE-L0164).
            if !(is_fun && p == "repeat") {
                defs.push(format!(
                    "loc_{p}_{k} : String\nloc_{p}_{k} =\n    let\n        v =\n            {literal}\n\n        show =\n            show_{k}\n    in\n    {body}\n"
                ));
                calls.push(format!("loc_{p}_{k}"));
                expected.push(rendered.clone());
            }
            defs.push(format!(
                "sto_{p}_{k} : String\nsto_{p}_{k} =\n    let\n        show =\n            show_{k}\n    in\n    case [ {literal} ] of\n        v :: _ ->\n            {}\n\n        [] ->\n            \"\"\n",
                body.replace('\n', "\n    ")
            ));
            calls.push(format!("sto_{p}_{k}"));
            expected.push(rendered.clone());
            // A function at a type variable is refused (IPE-L0107).
            if pos.takes_generic && !is_fun {
                calls.push(format!("gen_{p} show_{k} {literal}"));
                expected.push(rendered);
            }
        }
    }
    let source = format!(
        "{MATRIX_HEAD}\n\n{}\n\nmain : Task Error ()\nmain =\n    Io.writeStdout\n        (String.join \";\"\n            [ {}\n            ]\n        )\n",
        defs.join("\n\n"),
        calls.join("\n            , ")
    );
    (source, expected.join(";"))
}

/// Value kinds crossed with the ways a value is reused: ownership, carrier, and
/// trait bounds must hold in every cell, not only in the shapes a fixture names.
#[test]
fn every_value_kind_in_every_use_position_builds_and_runs() {
    let (source, expected) = use_position_matrix();
    assert_accepted("use_position_matrix", &source, &expected);
}
