//! A wrapper-kernel callback returning a function is refused at `ipe` time.
//!
//! `decode_mapN`, `task_map`, and every other boxed-wrapper kernel apply their
//! stored callback at the exact arity of the runtime slot, so a callback whose
//! final result is an arrow has no sound lowering. Each source here is refused
//! with IPE-T0014 (the callback-result duty) through the real build front
//! end, never accepted and left to fail `cargo build`.
//!
//! | Test | Shape | Outcome |
//! |---|---|---|
//! | `config_map3_arrow_result_is_refused` | `Config.map3 (\a b c -> \n -> …)` | IPE-T0014 |
//! | `config_list_of_arrow_decoder_is_refused` | `Config.list` of that decoder, decoded | IPE-T0014 |
//! | `task_map_arrow_result_is_refused` | `Task.map (\x -> \y -> …)` | IPE-T0014 |
//!
//! ```text
//! cargo test -p ipe --test g_issues decoder_function_payload_seal
//! ```

use std::path::PathBuf;

use ipe::CliError;
use ipe_diagnostics::{Diagnostic, Owed, TypeError};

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
