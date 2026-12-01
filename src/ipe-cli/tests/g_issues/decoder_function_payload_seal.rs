//! A wrapper-kernel callback returning a function, and a function leaving its decoder, are refused at `ipe` time.
//!
//! `decode_mapN`, `task_map`, and every other boxed-wrapper kernel apply their
//! stored callback at the exact arity of the runtime slot, so a callback whose
//! final result is an arrow has no sound lowering: IPE-T0014 (the
//! callback-result duty). A function decoded by a `Decoder` is carried as a
//! curried chain a decode run calls once, so only a decode pipeline consumes
//! it; any other way out of the decoder is IPE-L0114
//! (`decoder-function-payload`). Each source here goes through the real build
//! front end, never accepted and left to fail `cargo build`.
//!
//! | Test | Shape | Outcome |
//! |---|---|---|
//! | `config_map3_arrow_result_is_refused` | `Config.map3 (\a b c -> \n -> …)` | IPE-T0014 |
//! | `config_list_of_arrow_decoder_is_refused` | `Config.list` of that decoder, decoded | IPE-T0014 |
//! | `task_map_arrow_result_is_refused` | `Task.map (\x -> \y -> …)` | IPE-T0014 |
//! | `config_list_of_function_decoder_is_refused` | `Config.list (Config.succeed greet)`, decoded | IPE-L0114 |
//! | `decoder_payload_mapper_is_refused` | `map`/`andThen` mappers calling a decoded function, once, twice, or named | IPE-L0114 |
//! | `generic_run_of_function_decoder_is_refused` | `run : Decoder a -> Result Error a` at a function | IPE-L0114 |
//! | `hand_rolled_pipeline_step_is_refused` | `with n d p = Config.map2 (\f x -> f x) p (Config.field n d)` | IPE-L0114 at `map2` |
//! | `pipeline_remedy_builds_and_runs` | that pipeline through `Json.Decode.Pipeline.required` | accepted; runs under `IPE_E2E=1` |
//! | `union_holding_a_function_decoder_is_refused` | `Wrapper (Int -> Int)` / `Outer (Int -> Int)` over a `Decoder a` field | IPE-L0114 |
//! | `union_holding_a_plain_decoder_builds_and_runs` | those unions at `Int` | accepted; runs under `IPE_E2E=1` |
//!
//! ```text
//! cargo test -p ipe --test g_issues decoder_function_payload_seal
//! ```

use std::path::PathBuf;

use ipe::CliError;
use ipe_diagnostics::{Diagnostic, Feature, IPE_L0114, LowerError, Owed, Span, TypeError};

/// The module header every source here shares.
const HEADER: &str = "module Main exposing (main)

import Ipe.Config as Config exposing (Decoder)
import Ipe.Error exposing (Error)
import Ipe.Io as Io
import Ipe.Task as Task


";

/// A three-field decoder whose callback returns a `String -> String`.
const ARROW_DECODER: &str = "greeter : Decoder (String -> String)
greeter =
    Config.map3 (\\a b c -> \\name -> a ++ b ++ c ++ name)
        (Config.field \"a\" Config.string)
        (Config.field \"b\" Config.string)
        (Config.field \"c\" Config.string)


";

fn out_dir(name: &str) -> PathBuf {
    let out = crate::support::scratch_root().join(format!("ipec_g30_{name}"));
    e2e_support::scratch::fresh(&out);
    out
}

/// Assert `ipe` refuses `HEADER` + `body` with the callback-result duty.
#[track_caller]
fn assert_callback_duty_refused(name: &str, body: &str) {
    let program = crate::root_fixture::main(&format!("{HEADER}{body}"));
    let out = out_dir(name);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::root_fixture::build(&program, &out, &runtime);
    let refused = matches!(
        &built,
        Err(CliError::Pipeline { diag, .. })
            if matches!(
                diag.as_ref(),
                Diagnostic::Type {
                    msg: TypeError::SuperTypeUnsatisfied {
                        owed: Owed::PlainCallbackResult,
                        ..
                    },
                    ..
                }
            )
    );
    assert!(
        refused,
        "{name}: ipe must refuse with IPE-T0014 (callback result); got {built:?}"
    );
}

/// The reported decoder: `Config.map3` with an arrow-valued callback result.
#[test]
fn config_map3_arrow_result_is_refused() {
    let body = format!(
        "{ARROW_DECODER}main : Task Error ()
main =
    case Config.decodeJson \"{{}}\" (Config.map (\\_ -> 1) greeter) of
        Ok _ ->
            Io.println \"ok\"

        Err _ ->
            Io.println \"err\"
"
    );
    assert_callback_duty_refused("config_map3_arrow_result", &body);
}

/// The reported program: a list of arrow-result decoders read from a document.
#[test]
fn config_list_of_arrow_decoder_is_refused() {
    let body = format!(
        "{ARROW_DECODER}cases : Result Error (List (String -> String))
cases =
    Config.decodeJson \"[]\" (Config.field \"cases\" (Config.list greeter))


main : Task Error ()
main =
    case cases of
        Ok _ ->
            Io.println \"ok\"

        Err _ ->
            Io.println \"err\"
"
    );
    assert_callback_duty_refused("config_list_of_arrow_decoder", &body);
}

/// `Task.map` applies its callback to one argument; a curried one is refused.
#[test]
fn task_map_arrow_result_is_refused() {
    let body = "main : Task Error ()
main =
    Task.map (\\x -> \\y -> x ++ y) (Task.succeed \"a\")
        |> Task.andThen (\\f -> Io.println (f \"b\"))
";
    assert_callback_duty_refused("task_map_arrow_result", body);
}

/// The build outcome of `source` as the whole `Main` module.
fn build_main(name: &str, source: &str) -> Result<(), CliError> {
    let program = crate::root_fixture::main(source);
    let out = out_dir(name);
    let runtime = e2e_support::require_runtime().into_path_buf();
    crate::root_fixture::build(&program, &out, &runtime)
}

/// The decoder-release refusal's span, when `built` is exactly that refusal with code IPE-L0114.
fn decoder_release_span(built: &Result<(), CliError>) -> Option<Span> {
    match built {
        Err(CliError::Pipeline { diag, .. })
            if diag.code() == IPE_L0114
                && matches!(
                    diag.as_ref(),
                    Diagnostic::Lower {
                        msg: LowerError::Unsupported(Feature::DecoderFunctionPayload),
                        ..
                    }
                ) =>
        {
            Some(diag.primary_span())
        }
        _ => None,
    }
}

/// Assert `ipe` refuses `source` with IPE-L0114 `decoder-function-payload`.
#[track_caller]
fn assert_decoder_release_refused(name: &str, source: &str) {
    let built = build_main(name, source);
    assert!(
        decoder_release_span(&built).is_some(),
        "{name}: ipe must refuse with IPE-L0114 (decoder-function-payload); got {built:?}"
    );
}

/// A one-argument function every decoder-release source decodes.
const GREET: &str = "greet : String -> String
greet name =
    \"hi \" ++ name


";

/// The G30 shape on a function decoder `ipe` accepts: a list of decoded functions.
#[test]
fn config_list_of_function_decoder_is_refused() {
    let source = format!(
        "{HEADER}{GREET}greeters : Result Error (List (String -> String))
greeters =
    Config.decodeJson \"[1]\" (Config.list (Config.succeed greet))


main : Task Error ()
main =
    case greeters of
        Ok _ ->
            Io.println \"ok\"

        Err _ ->
            Io.println \"err\"
"
    );
    assert_decoder_release_refused("config_list_of_function_decoder", &source);
}

/// The module header of the decode-mapper sources.
const MAPPER_HEADER: &str = "module Main exposing (main)

import Ipe.Json.Decode as JsonDec exposing (Decoder)
import Ipe.Io as Io
import Ipe.Result
import Ipe.String


addN : Int -> Int -> Int
addN base x =
    base + x


adderDecoder : Decoder (Int -> Int)
adderDecoder =
    JsonDec.succeed (addN 5)


useNamed : (Int -> Int) -> Int
useNamed f =
    f 1


";

/// A mapper parameter receiving a decoded function is refused, however the mapper uses it.
///
/// The former `decoder_payload_mapper` golden's two shapes (`map` calling the
/// function once, `andThen` calling it inside `succeed`), a mapper calling it
/// twice, and a named mapper: each takes the function out of its decoder.
#[test]
fn decoder_payload_mapper_is_refused() {
    let shapes = [
        ("mapper_map_once", "JsonDec.map (\\f -> f 10) adderDecoder"),
        (
            "mapper_and_then",
            "JsonDec.andThen (\\f -> JsonDec.succeed (f 100)) adderDecoder",
        ),
        (
            "mapper_map_twice",
            "JsonDec.map (\\f -> f 1 + f 2) adderDecoder",
        ),
        ("mapper_named", "JsonDec.map useNamed adderDecoder"),
    ];
    for (name, decoder) in shapes {
        let source = format!(
            "{MAPPER_HEADER}applied : Decoder Int
applied =
    {decoder}


main =
    Io.println (String.fromInt (Result.withDefault 0 (JsonDec.decodeString applied \"{{}}\")))
"
        );
        assert_decoder_release_refused(name, &source);
    }
}

/// A generic decode runner instantiated at a function decoder releases the function.
#[test]
fn generic_run_of_function_decoder_is_refused() {
    let source = format!(
        "{HEADER}{GREET}run : Decoder a -> Result Error a
run decoder =
    Config.decodeJson \"{{}}\" decoder


main : Task Error ()
main =
    case run (Config.succeed greet) of
        Ok _ ->
            Io.println \"ok\"

        Err _ ->
            Io.println \"err\"
"
    );
    assert_decoder_release_refused("generic_run_of_function_decoder", &source);
}

/// A record decoded through a `Decoder (Int -> String -> Pair)` pipeline, given the step `with`.
fn pair_pipeline(imports: &str, with: &str, step: &str) -> String {
    format!(
        "module Main exposing (main)

import Ipe.Config as Config exposing (Decoder)
import Ipe.Error exposing (Error)
import Ipe.Io as Io
import Ipe.Task as Task
{imports}

type alias Pair =
    {{ a : Int, b : String }}


{with}pair : Decoder Pair
pair =
    Config.succeed Pair
        |> {step} \"a\" Config.int
        |> {step} \"b\" Config.string


main : Task Error ()
main =
    case Config.decodeJson \"{{\\\"a\\\":1,\\\"b\\\":\\\"pair-ok\\\"}}\" pair of
        Ok p ->
            Io.println p.b

        Err _ ->
            Io.println \"err\"
"
    )
}

/// A hand-rolled pipeline step over `Config.map2` is refused at `map2` in the step's body.
#[test]
fn hand_rolled_pipeline_step_is_refused() {
    let with = "with : String -> Decoder a -> Decoder (a -> b) -> Decoder b
with name decoder pipeline =
    Config.map2 (\\f x -> f x) pipeline (Config.field name decoder)


";
    let source = pair_pipeline("", with, "with");
    let built = build_main("hand_rolled_pipeline_step", &source);
    let at = source
        .find("Config.map2")
        .and_then(|lo| u32::try_from(lo).ok());
    assert!(
        decoder_release_span(&built).is_some_and(|span| Some(span.lo) == at),
        "the step's `map2` must be refused with IPE-L0114 at `Config.map2`; got {built:?}"
    );
}

/// The remedy IPE-L0114 names clears the refusal: the same pipeline through `Json.Decode.Pipeline.required` builds, and runs under `IPE_E2E=1`.
#[test]
fn pipeline_remedy_builds_and_runs() {
    let source = pair_pipeline(
        "import Ipe.Json.Decode.Pipeline as Pipeline\n",
        "",
        "Pipeline.required",
    );
    let program = crate::root_fixture::main(&source);
    let out = out_dir("pipeline_remedy");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::root_fixture::build(&program, &out, &runtime);
    assert!(
        built.is_ok(),
        "the pipeline remedy must be accepted; got {built:?}"
    );
    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("pipeline_remedy", &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "the pipeline remedy must build and exit 0; stdout: {}",
            outcome.stdout
        );
        assert!(
            outcome.stdout.contains("pair-ok"),
            "the pipeline remedy must decode the record; stdout: {}",
            outcome.stdout
        );
    }
}

/// A program union whose parameter a `Decoder` field holds, applied to `payload`, built from `value`.
fn held_decoder_union(payload: &str, value: &str) -> String {
    format!(
        "{MAPPER_HEADER}type Wrapper a
    = Wrapper (Decoder a)


type Outer a
    = Outer (List (Wrapper a))


held : Outer ({payload})
held =
    Outer [ Wrapper ({value}) ]


count : Outer a -> Int
count outer =
    case outer of
        Outer ws ->
            case ws of
                [] ->
                    0

                _ ->
                    1


main =
    Io.println (String.fromInt (count held))
"
    )
}

/// A union parameter a `Decoder` field holds, directly or through another union, is refused at a function.
///
/// The union's type argument is stored on the `Arc` function carrier while
/// the decoder field holds its function on the decoder's `FnOnce` chain, so
/// spelling `Wrapper (Int -> Int)` or `Outer (Int -> Int)` would emit an
/// enum whose field and value disagree.
#[test]
fn union_holding_a_function_decoder_is_refused() {
    let nested = held_decoder_union("Int -> Int", "JsonDec.succeed (addN 5)");
    assert_decoder_release_refused("union_held_function_decoder_nested", &nested);
    let direct = format!(
        "{MAPPER_HEADER}type Wrapper a
    = Wrapper (Decoder a)


held : Wrapper (Int -> Int)
held =
    Wrapper adderDecoder


main =
    case held of
        Wrapper _ ->
            Io.println \"held\"
"
    );
    assert_decoder_release_refused("union_held_function_decoder_direct", &direct);
}

/// The same unions holding a decoder of plain data are accepted, and run under `IPE_E2E=1`: the refusal is keyed on a function argument.
#[test]
fn union_holding_a_plain_decoder_builds_and_runs() {
    let source = held_decoder_union("Int", "JsonDec.succeed 5");
    let program = crate::root_fixture::main(&source);
    let out = out_dir("union_held_plain_decoder");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::root_fixture::build(&program, &out, &runtime);
    assert!(
        built.is_ok(),
        "a union holding a plain decoder must be accepted; got {built:?}"
    );
    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("union_held_plain_decoder", &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "a union holding a plain decoder must build and exit 0; stdout: {}",
            outcome.stdout
        );
        assert!(
            outcome.stdout.contains('1'),
            "the union must hold its one wrapper; stdout: {}",
            outcome.stdout
        );
    }
}
