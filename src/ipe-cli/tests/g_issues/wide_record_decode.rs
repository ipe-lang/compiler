//! A decoder pipeline takes a `succeed` constructor of up to `DECODE_SUCCEED_MAX_ARITY` fields; a wider one is refused at the call.
//!
//! The runtime curries a `succeed` constructor through one helper per
//! parameter count, so the widest constructor a pipeline can feed is a single
//! constant. A wider constructor is refused IPE-L0121 at the `succeed` call,
//! by `ipe check types` as by a build, and the remedy the refusal names (split
//! into sub-records joined with `map2`) builds. Each source goes through the
//! real build front end, never accepted and left to fail `cargo build`.
//!
//! | Test | Shape | Outcome |
//! |---|---|---|
//! | `succeed_arity_32_builds` | `Config.succeed` of a 32-field record through `Json.Decode.Pipeline.required` | accepted; runs under `IPE_E2E=1` |
//! | `succeed_arity_33_refused_at_the_call` | `Json.Decode.succeed` of a 33-field record alias, and of a 33-parameter named function | IPE-L0121 at `Json.Decode.succeed` |
//! | `type_check_refuses_succeed_arity_33_naming_the_line` | that record alias under `ipe check types` | non-zero exit naming IPE-L0121 and the `succeed` line |
//! | `sub_record_remedy_builds_and_runs` | the 33 fields as two sub-records joined with `Json.Decode.map2` | accepted; runs under `IPE_E2E=1` |
//! | `codec_auto_wider_than_the_cap_refused_at_the_call` | `Codec.auto` of a 33-field witness, and of a witness nesting a 33-field record | IPE-N0041 at `Codec.auto` |
//! | `codec_auto_nested_remedy_builds_and_runs` | the 33 fields as two nested records under `Codec.auto` | accepted; runs under `IPE_E2E=1` |
//! | `docs_state_the_succeed_cap` | the docs stating the cap | each `at most N fields` is `DECODE_SUCCEED_MAX_ARITY` |
//!
//! ```text
//! IPE_E2E=1 cargo nextest run --profile ci -p ipe --test g_issues wide_record_decode
//! ```

use std::path::PathBuf;
use std::process::Command;

use ipe::CliError;
use ipe_diagnostics::{CodecAutoRejection, Diagnostic, IPE_L0121, LowerError, NameError, Span};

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

/// `ipe check types` refuses the 33-field pipeline, naming IPE-L0121 and the `succeed` line.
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
        .args(["check", "types", "--json"])
        .current_dir(program.path())
        .output()
        .expect("spawn the ipe binary");
    let stderr = String::from_utf8_lossy(&ran.stderr);
    assert!(
        !ran.status.success(),
        "`ipe check types` must refuse a 33-field `succeed`; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("IPE-L0121"),
        "`ipe check types` must name IPE-L0121; stderr:\n{stderr}"
    );
    let at_line = line.map(|n| format!("\"line\":{n},"));
    assert!(
        at_line.is_some_and(|l| stderr.contains(&l)),
        "`ipe check types` must name the `succeed` line {line:?}; stderr:\n{stderr}"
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

/// A `Codec.auto` source over the witness `blank : Wide`, with `prelude` declaring both.
fn codec_auto_source(prelude: &str) -> String {
    format!(
        "module Main exposing (main)

import Ipe.Codec as Codec exposing (Codec)
import Ipe.Io as Io


{prelude}wideCodec : Codec Wide
wideCodec =
    Codec.auto blank


main =
    Io.println (Codec.toJson wideCodec blank)
"
    )
}

/// A record value setting every field of `names` to `0`.
fn zero_record(names: &[String]) -> String {
    let body = names
        .iter()
        .map(|n| format!("{n} = 0"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{ {body} }}")
}

/// The IPE-N0041 too-many-fields refusal's span and owning field, when `built` is exactly that refusal one field past the cap.
fn codec_width_refusal(built: &Result<(), CliError>) -> Option<(Span, String)> {
    let max = ipe_kernels::DECODE_SUCCEED_MAX_ARITY;
    match built {
        Err(CliError::Pipeline { diag, .. }) => match diag.as_ref() {
            Diagnostic::Name {
                span,
                msg:
                    NameError::CodecAutoUnderivable {
                        reason: CodecAutoRejection::TooManyFields { fields, max: cap },
                        field,
                    },
            } if *fields == max + 1 && *cap == max => Some((*span, field.to_string())),
            _ => None,
        },
        Err(_) | Ok(()) => None,
    }
}

/// `Codec.auto` over a record one field past the cap, as the witness or as a nested field, is refused IPE-N0041 at the `Codec.auto` call.
#[test]
fn codec_auto_wider_than_the_cap_refused_at_the_call() {
    let names = fields(1, ipe_kernels::DECODE_SUCCEED_MAX_ARITY + 1);
    let witness_source = codec_auto_source(&format!(
        "{alias}blank : Wide\nblank =\n    {value}\n\n\n",
        alias = record_alias("Wide", &names),
        value = zero_record(&names),
    ));
    let built = build_main(&witness_source, &out_dir("codec_auto_33"));
    let at = offset_of(&witness_source, "Codec.auto blank");
    assert!(
        codec_width_refusal(&built)
            .is_some_and(|(span, field)| Some(span.lo) == at && field.is_empty()),
        "a 33-field `Codec.auto` witness must be refused IPE-N0041 at `Codec.auto`; got {built:?}"
    );

    let nested_source = codec_auto_source(&format!(
        "{alias}type alias Wide =\n    {{ inner : Inner }}\n\n\nblank : Wide\nblank =\n    {{ inner = {value} }}\n\n\n",
        alias = record_alias("Inner", &names),
        value = zero_record(&names),
    ));
    let built = build_main(&nested_source, &out_dir("codec_auto_33_nested"));
    let at = offset_of(&nested_source, "Codec.auto blank");
    assert!(
        codec_width_refusal(&built)
            .is_some_and(|(span, field)| Some(span.lo) == at && field == "inner"),
        "a 33-field nested record must be refused IPE-N0041 at `Codec.auto`, naming `inner`; got {built:?}"
    );
}

/// The remedy IPE-N0041 names clears it: the 33 fields as two nested records derive, build and run.
#[test]
fn codec_auto_nested_remedy_builds_and_runs() {
    let head = fields(1, 17);
    let tail = fields(18, ipe_kernels::DECODE_SUCCEED_MAX_ARITY + 1);
    let source = codec_auto_source(&format!(
        "{head_alias}{tail_alias}type alias Wide =\n    {{ head : Head, tail : Tail }}\n\n\nblank : Wide\nblank =\n    {{ head = {head_value}, tail = {tail_value} }}\n\n\n",
        head_alias = record_alias("Head", &head),
        tail_alias = record_alias("Tail", &tail),
        head_value = zero_record(&head),
        tail_value = zero_record(&tail),
    ));
    let out = out_dir("codec_auto_nested_remedy");
    let built = build_main(&source, &out);
    assert!(
        built.is_ok(),
        "the nested-record remedy must be accepted; got {built:?}"
    );
    assert_runs("wide_record_codec_auto_nested", &out, "f33");
}

/// Every "at most N fields" in the docs stating the `succeed` cap reads `DECODE_SUCCEED_MAX_ARITY`.
#[test]
#[allow(clippy::expect_used)] // an unreadable checked-in doc fails the test
fn docs_state_the_succeed_cap() {
    let root = e2e_support::manifest_dir!().join("..").join("..");
    let docs = [
        "src/compiler/diagnostics/explain/IPE-L0121.md",
        "src/compiler/diagnostics/explain/IPE-N0041.md",
        "src/stdlib/Ipe/Config.ipe",
        "docs/guide/config.md",
    ];
    let max = ipe_kernels::DECODE_SUCCEED_MAX_ARITY.to_string();
    for doc in docs {
        let text = std::fs::read_to_string(root.join(doc)).expect("read a checked-in doc");
        let stated: Vec<&str> = text
            .split("at most ")
            .skip(1)
            .filter_map(|rest| {
                let end = rest
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(rest.len());
                let counts_fields = rest.get(end..).is_some_and(|t| t.starts_with(" field"));
                rest.get(..end).filter(|n| !n.is_empty() && counts_fields)
            })
            .collect();
        assert!(
            !stated.is_empty() && stated.iter().all(|n| *n == max),
            "{doc} must state the `succeed` cap as `at most {max}`; it states {stated:?}"
        );
    }
}
