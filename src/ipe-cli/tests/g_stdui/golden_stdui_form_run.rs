//! What `Ipe.Ui.Form.run` refuses, on a login form.
//!
//! Under `IPE_E2E` the emitted program calls `run` on each submit: a missing
//! field, an undeclared name, an over-long text and a failed `check` are all
//! refused, and a submitted password reaches no `State`, problem text or
//! rendered input.

use std::path::PathBuf;

const PASSWORD: &str = "hunter2-sentinel";

const MAIN_IPE: &str = r#"module Main exposing (main)

import Ipe.Dict as Dict
import Ipe.Html as Html
import Ipe.Io
import Ipe.List as List
import Ipe.Result exposing (Result(..))
import Ipe.Secret as Secret exposing (Secret)
import Ipe.String as String
import Ipe.Ui as Ui
import Ipe.Ui.Form as Form exposing (Problem(..))


type alias Login =
    { email : String, password : Secret }


requireAt : String -> Result String String
requireAt address =
    if String.contains "@" address then
        Ok address

    else
        Err "Enter an email address."


emailField : Form.Field String
emailField =
    Form.text "email"
        |> Form.check requireAt


passwordField : Form.SecretField
passwordField =
    Form.password "password"


loginForm : Form.Form Login
loginForm =
    Form.fields
        { email = Form.field emailField
        , password = Form.secretField passwordField
        }


problemName : Form.Problem -> String
problemName problem =
    case problem of
        Missing ->
            "missing"

        TooShort n ->
            "short " ++ String.fromInt n

        TooLong n ->
            "long " ++ String.fromInt n

        NeedsDigit ->
            "digit"

        NeedsSymbol ->
            "symbol"

        Invalid message ->
            "invalid " ++ message


flag : Bool -> String
flag on =
    if on then
        "yes"

    else
        "no"


page : Form.State -> String
page state =
    Html.htmlRender
        (Ui.layout []
            (Ui.column []
                [ Form.input state emailField "Email"
                , Form.secretInput state passwordField "Password"
                ]
            )
        )


refused : Form.State -> String
refused state =
    "problems=["
        ++ String.join ";" (List.map (\( key, problem ) -> key ++ ":" ++ problemName problem) (Dict.toList state.problems))
        ++ "] kept=["
        ++ String.join ";" (List.map (\( key, value ) -> key ++ ":" ++ String.fromInt (String.length value)) (Dict.toList state.values))
        ++ "] unexpected="
        ++ flag state.unexpected


submit : String -> List ( String, String ) -> String
submit label pairs =
    case Form.run loginForm (Dict.fromList pairs) of
        Ok login ->
            label ++ " ok " ++ String.fromInt (Secret.use login.password (\raw -> String.length raw))

        Err state ->
            label ++ " " ++ refused state ++ "\n" ++ label ++ " page " ++ page state


secret : String
secret =
    "hunter2-sentinel"


main =
    Io.println
        (String.join "\n"
            [ submit "valid" [ ( "email", "a@b.c" ), ( "password", secret ) ]
            , submit "noemail" [ ( "password", secret ) ]
            , submit "emptyemail" [ ( "email", "" ), ( "password", secret ) ]
            , submit "nopassword" [ ( "email", "a@b.c" ) ]
            , submit "unknown" [ ( "email", "a@b.c" ), ( "password", secret ), ( "admin", "true" ) ]
            , submit "atceiling" [ ( "email", "@" ++ String.repeat 1023 "a" ), ( "password", secret ) ]
            , submit "longemail" [ ( "email", "@" ++ String.repeat 1024 "a" ), ( "password", secret ) ]
            , submit "longpassword" [ ( "email", "a@b.c" ), ( "password", secret ++ String.repeat 1009 "x" ) ]
            , submit "failedcheck" [ ( "email", "nobody" ), ( "password", secret ) ]
            , submit "both" [ ( "email", "nobody" ) ]
            ]
        )
"#;

#[allow(clippy::expect_used)]
fn build() -> (PathBuf, Result<(), ipe::CliError>) {
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("stdui_form_run");
    e2e_support::scratch::fresh(&out);
    std::fs::create_dir_all(&out).expect("create the scratch output dir");
    let fixture = ipe::RootFixture::main(MAIN_IPE).expect("the inline Main project resolves");
    let emit = out.join("emit");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let res = ipe::build_fixture(&fixture, &emit, &runtime).map(drop);
    (emit, res)
}

#[test]
fn run_refuses_bad_submits_and_never_returns_the_password() {
    let (emit, res) = build();
    assert!(res.is_ok(), "a login form must build: {:?}", res.err());
    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("stdui_form_run", &emit);
        assert_eq!(outcome.exit_code, Some(0), "emitted binary must exit 0");
        for expected in [
            "valid ok 16",
            "noemail problems=[email:missing] kept=[] unexpected=no",
            "emptyemail problems=[email:missing] kept=[email:0] unexpected=no",
            "nopassword problems=[password:missing] kept=[email:5] unexpected=no",
            "unknown problems=[] kept=[email:5] unexpected=yes",
            "atceiling ok 16",
            "longemail problems=[email:long 1024] kept=[] unexpected=no",
            "longpassword problems=[password:long 1024] kept=[email:5] unexpected=no",
            "failedcheck problems=[email:invalid Enter an email address.] kept=[email:6] unexpected=no",
            "both problems=[email:invalid Enter an email address.;password:missing] kept=[email:6] unexpected=no",
            r#"value="nobody""#,
            r#"aria-invalid="true""#,
            r#"role="alert""#,
        ] {
            assert!(
                outcome.stdout.contains(expected),
                "missing {expected:?} in:\n{}",
                outcome.stdout
            );
        }
        assert!(
            !outcome.stdout.contains(PASSWORD),
            "a submitted password reached the output:\n{}",
            outcome.stdout
        );
    }
}
