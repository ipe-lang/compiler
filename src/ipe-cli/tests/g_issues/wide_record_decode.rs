//! A decoder pipeline takes a `succeed` constructor of up to `DECODE_SUCCEED_MAX_ARITY` fields; a wider one is refused at the call.
//!
//! The runtime curries a `succeed` constructor through one helper per
//! parameter count, so the widest constructor a pipeline can feed is a single
//! constant. A wider constructor is refused IPE-L0121 at the `succeed` call,
//! by `ipe type-check` as by a build, and the remedy the refusal names (split
//! into sub-records joined with `map2`) builds. Each source goes through the
//! real build front end, never accepted and left to fail `cargo build`.
//!
//! | Test | Shape | Outcome |
//! |---|---|---|
//! | `succeed_arity_32_builds` | `Config.succeed` of a 32-field record through `Json.Decode.Pipeline.required` | accepted; runs under `IPE_E2E=1` |
//! | `succeed_arity_33_refused_at_the_call` | `Json.Decode.succeed` of a 33-field record alias, and of a 33-parameter named function | IPE-L0121 at `Json.Decode.succeed` |
//! | `type_check_refuses_succeed_arity_33_naming_the_line` | that record alias under `ipe type-check` | non-zero exit naming IPE-L0121 and the `succeed` line |
//! | `sub_record_remedy_builds_and_runs` | the 33 fields as two sub-records joined with `Json.Decode.map2` | accepted; runs under `IPE_E2E=1` |
//!
//! ```text
//! IPE_E2E=1 cargo nextest run --profile ci -p ipe --test g_issues wide_record_decode
//! ```

use std::path::PathBuf;
use std::process::Command;

use ipe::CliError;
use ipe_diagnostics::{Diagnostic, IPE_L0121, LowerError, Span};

fn out_dir(name: &str) -> PathBuf {
    let out = crate::support::scratch_root().join(format!("ipec_wide_record_{name}"));
    e2e_support::scratch::fresh(&out);
    out
}

/// The build outcome of `source` as the whole `Main` module, emitted into `out`.
fn build_main(source: &str, out: &std::path::Path) -> Result<(), CliError> {
    let program = crate::root_fixture::main(source);
    let runtime = e2e_support::require_runtime().into_path_buf();
    crate::root_fixture::build(&program, out, &runtime)
}

/// Field names `f<from>` .. `f<to>`, inclusive.
fn fields(from: usize, to: usize) -> Vec<String> {
    (from..=to).map(|k| format!("f{k}")).collect()
}

/// A record alias `name` of `Int` fields.
fn record_alias(name: &str, names: &[String]) -> String {
    let body = names
        .iter()
        .map(|n| format!("{n} : Int"))
        .collect::<Vec<_>>()
        .join("\n    , ");
    format!("type alias {name} =\n    {{ {body}\n    }}\n\n\n")
}

/// `decoder : Decode.Decoder ty`, a `succeed ctor` pipeline over `names` with `module`'s `int`.
fn pipeline(decoder: &str, ty: &str, ctor: &str, module: &str, names: &[String]) -> String {
    let steps = names
        .iter()
        .map(|n| format!("\n        |> Pipeline.required \"{n}\" {module}.int"))
        .collect::<Vec<_>>()
        .concat();
    format!(
        "{decoder} : {module}.Decoder {ty}\n{decoder} =\n    {module}.succeed {ctor}{steps}\n\n\n"
    )
}

/// A JSON object holding `names`, each set to its own index.
fn document(names: &[String]) -> String {
    let pairs = names
        .iter()
        .enumerate()
        .map(|(k, n)| format!("\\\"{n}\\\": {k}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{ {pairs} }}")
}

/// The module header shared by the `Json.Decode` sources.
const JSON_HEADER: &str = "module Main exposing (main)

import Ipe.Io as Io
import Ipe.Json.Decode as Decode
import Ipe.Json.Decode.Pipeline as Pipeline
import Ipe.String as String


";

/// The IPE-L0121 refusal's span, when `built` is exactly that refusal.
fn arity_refusal_span(built: &Result<(), CliError>) -> Option<Span> {
    match built {
        Err(CliError::Pipeline { diag, .. })
            if diag.code() == IPE_L0121
                && matches!(
                    diag.as_ref(),
                    Diagnostic::Lower {
                        msg: LowerError::DecodeSucceedArityTooHigh { .. },
                        ..
                    }
                ) =>
        {
            Some(diag.primary_span())
        }
        _ => None,
    }
}

/// Build `source` under `IPE_E2E=1` and assert it runs, printing `expect`.
#[track_caller]
fn assert_runs(name: &str, out: &std::path::Path, expect: &str) {
    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted(name, out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "{name}: the emitted crate must build and exit 0; stdout: {}",
            outcome.stdout
        );
        assert!(
            outcome.stdout.contains(expect),
            "{name}: the decoded record must print `{expect}`; stdout: {}",
            outcome.stdout
        );
    }
}

/// A `Config.succeed` pipeline at exactly the cap builds, and decodes every field under `IPE_E2E=1`.
#[test]
fn succeed_arity_32_builds() {
    let names = fields(1, ipe_kernels::DECODE_SUCCEED_MAX_ARITY);
    let source = format!(
        "module Main exposing (main)

import Ipe.Config as Config
import Ipe.Io as Io
import Ipe.Json.Decode.Pipeline as Pipeline
import Ipe.String as String


{alias}{decoder}main =
    case Config.decodeJson \"{doc}\" wide of
        Ok w ->
            Io.println (\"wide-ok \" ++ String.fromInt w.f32)

        Err _ ->
            Io.println \"err\"
",
        alias = record_alias("Wide", &names),
        decoder = pipeline("wide", "Wide", "Wide", "Config", &names),
        doc = document(&names),
    );
    let out = out_dir("arity_32");
    let built = build_main(&source, &out);
    assert!(
        built.is_ok(),
        "a {}-field `Config.succeed` pipeline must be accepted; got {built:?}",
        ipe_kernels::DECODE_SUCCEED_MAX_ARITY
    );
    assert_runs("wide_record_arity_32", &out, "wide-ok 31");
}

/// The 33-field record alias source, decoded by `Json.Decode.succeed`.
fn wide_33_source() -> String {
    let names = fields(1, ipe_kernels::DECODE_SUCCEED_MAX_ARITY + 1);
    format!(
        "{JSON_HEADER}{alias}{decoder}main =
    case Decode.decodeString wide \"{{}}\" of
        Ok w ->
            Io.println (String.fromInt w.f1)

        Err _ ->
            Io.println \"err\"
",
        alias = record_alias("Wide", &names),
        decoder = pipeline("wide", "Wide", "Wide", "Decode", &names),
    )
}

/// Byte offset of `needle` in `source`, as a span's `lo`.
fn offset_of(source: &str, needle: &str) -> Option<u32> {
    source.find(needle).and_then(|lo| u32::try_from(lo).ok())
}

/// One constructor past the cap is refused IPE-L0121 at the `succeed` call, for a record alias and a named function alike.
#[test]
fn succeed_arity_33_refused_at_the_call() {
    let alias_source = wide_33_source();
    let built = build_main(&alias_source, &out_dir("arity_33_alias"));
    let at = offset_of(&alias_source, "Decode.succeed");
    assert!(
        arity_refusal_span(&built).is_some_and(|span| Some(span.lo) == at),
        "a 33-field record alias must be refused IPE-L0121 at `Decode.succeed`; got {built:?}"
    );

    let names = fields(1, ipe_kernels::DECODE_SUCCEED_MAX_ARITY + 1);
    let params = names.join(" ");
    let arrows = vec!["Int"; names.len() + 1].join(" -> ");
    let function_source = format!(
        "{JSON_HEADER}first : {arrows}\nfirst {params} =\n    f1\n\n\n{decoder}main =
    case Decode.decodeString wide \"{{}}\" of
        Ok n ->
            Io.println (String.fromInt n)

        Err _ ->
            Io.println \"err\"
",
        decoder = pipeline("wide", "Int", "first", "Decode", &names),
    );
    let built = build_main(&function_source, &out_dir("arity_33_function"));
    let at = offset_of(&function_source, "Decode.succeed");
    assert!(
        arity_refusal_span(&built).is_some_and(|span| Some(span.lo) == at),
        "a 33-parameter named function must be refused IPE-L0121 at `Decode.succeed`; got {built:?}"
    );
}

/// `ipe type-check` refuses the 33-field pipeline, naming IPE-L0121 and the `succeed` line.
#[test]
#[allow(clippy::expect_used)] // a binary that cannot spawn fails the test
fn type_check_refuses_succeed_arity_33_naming_the_line() {
    let source = wide_33_source();
    let line = source
        .lines()
        .position(|l| l.contains("Decode.succeed"))
        .map(|k| k + 1);
    assert!(line.is_some(), "the fixture holds a `succeed` call");
    let program = crate::root_fixture::main(&source);
    let ran = Command::new(crate::support::ipe_bin())
        .args(["type-check", "--json"])
        .current_dir(program.path())
        .output()
        .expect("spawn the ipe binary");
    let stderr = String::from_utf8_lossy(&ran.stderr);
    assert!(
        !ran.status.success(),
        "`ipe type-check` must refuse a 33-field `succeed`; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("IPE-L0121"),
        "`ipe type-check` must name IPE-L0121; stderr:\n{stderr}"
    );
    let at_line = line.map(|n| format!("\"line\":{n},"));
    assert!(
        at_line.is_some_and(|l| stderr.contains(&l)),
        "`ipe type-check` must name the `succeed` line {line:?}; stderr:\n{stderr}"
    );
}

/// The remedy IPE-L0121 names clears it: the 33 fields as two sub-records joined with `map2` build and run.
#[test]
fn sub_record_remedy_builds_and_runs() {
    let max = ipe_kernels::DECODE_SUCCEED_MAX_ARITY;
    let head = fields(1, 17);
    let tail = fields(18, max + 1);
    let all = fields(1, max + 1);
    let source = format!(
        "{JSON_HEADER}{head_alias}{tail_alias}type alias Wide =
    {{ head : Head, tail : Tail }}


{head_decoder}{tail_decoder}wide : Decode.Decoder Wide
wide =
    Decode.map2 Wide headDecoder tailDecoder


main =
    case Decode.decodeString wide \"{doc}\" of
        Ok w ->
            Io.println (\"split-ok \" ++ String.fromInt w.tail.f33)

        Err _ ->
            Io.println \"err\"
",
        head_alias = record_alias("Head", &head),
        tail_alias = record_alias("Tail", &tail),
        head_decoder = pipeline("headDecoder", "Head", "Head", "Decode", &head),
        tail_decoder = pipeline("tailDecoder", "Tail", "Tail", "Decode", &tail),
        doc = document(&all),
    );
    let out = out_dir("sub_record_remedy");
    let built = build_main(&source, &out);
    assert!(
        built.is_ok(),
        "the sub-record remedy must be accepted; got {built:?}"
    );
    assert_runs("wide_record_sub_record_remedy", &out, "split-ok 32");
}
