//! What `Ipe.Ui.Form.runAnswers` refuses, on a login form read answer by answer.
//!
//! Under `IPE_E2E` the emitted program hands `runAnswers` answer lists: a
//! missing field, a second answer, an undeclared field, an answer of the wrong
//! kind, an over-long value and a failed `check` are all refused, and an
//! answered password reaches no `State`, problem text or rendered input.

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
import Ipe.Ui.Form as Form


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
        ++ String.join ";" (List.map (\( key, problem ) -> key ++ ":" ++ Form.describe problem) (Dict.toList state.problems))
        ++ "] kept=["
        ++ String.join ";" (List.map (\( key, value ) -> key ++ ":" ++ String.fromInt (String.length value)) (Dict.toList state.values))
        ++ "] unexpected="
        ++ flag state.unexpected


submit : String -> List Form.Answer -> String
submit label answers =
    case Form.runAnswers loginForm answers of
        Ok login ->
            label ++ " ok " ++ String.fromInt (Secret.use login.password (\raw -> String.length raw))

        Err state ->
            label ++ " " ++ refused state ++ "\n" ++ label ++ " page " ++ page state


email : String -> Form.Answer
email address =
    Form.answer emailField address


password : String -> Form.Answer
password raw =
    Form.answerSecret passwordField (Secret.fromString raw)


sealedAs : String -> String -> Form.Answer
sealedAs name raw =
    Form.answerSecret (Form.password name) (Secret.fromString raw)


secret : String
secret =
    "hunter2-sentinel"


main =
    Io.println
        (String.join "\n"
            [ submit "valid" [ email "a@b.c", password secret ]
            , submit "reordered" [ password secret, email "a@b.c" ]
            , submit "noemail" [ password secret ]
            , submit "emptyemail" [ email "", password secret ]
            , submit "nopassword" [ email "a@b.c" ]
            , submit "emptypassword" [ email "a@b.c", password "" ]
            , submit "twiceemail" [ email "a@b.c", password secret, email "second@b.c" ]
            , submit "twicepassword" [ email "a@b.c", password secret, password secret ]
            , submit "unknown" [ email "a@b.c", password secret, Form.answer (Form.text "admin") "true" ]
            , submit "unknownsecret" [ email "a@b.c", password secret, sealedAs "pin" secret ]
            , submit "passwordastext" [ email "a@b.c", Form.answer (Form.text "password") secret ]
            , submit "textassecret" [ sealedAs "email" "a@b.c", password secret ]
            , submit "atceiling" [ email ("@" ++ String.repeat 1023 "a"), password secret ]
            , submit "longemail" [ email ("@" ++ String.repeat 1024 "a"), password secret ]
            , submit "longpassword" [ email "a@b.c", password (secret ++ String.repeat 1009 "x") ]
            , submit "failedcheck" [ email "nobody", password secret ]
            ]
        )
"#;

#[allow(clippy::expect_used)]
fn build() -> (PathBuf, Result<(), ipe::CliError>) {
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("stdui_form_answers");
    e2e_support::scratch::fresh(&out);
    std::fs::create_dir_all(&out).expect("create the scratch output dir");
    let fixture = ipe::RootFixture::main(MAIN_IPE).expect("the inline Main project resolves");
    let emit = out.join("emit");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let res = ipe::build_fixture(&fixture, &emit, &runtime).map(drop);
    (emit, res)
}

#[test]
fn run_answers_refuses_bad_answers_and_never_returns_the_password() {
    let (emit, res) = build();
    assert!(res.is_ok(), "a login form must build: {:?}", res.err());
    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("stdui_form_answers", &emit);
        assert_eq!(outcome.exit_code, Some(0), "emitted binary must exit 0");
        for expected in [
            "valid ok 16",
            "reordered ok 16",
            "noemail problems=[email:This field is required.] kept=[] unexpected=no",
            "emptyemail problems=[email:This field is required.] kept=[email:0] unexpected=no",
            "nopassword problems=[password:This field is required.] kept=[email:5] unexpected=no",
            "emptypassword problems=[password:This field is required.] kept=[email:5] unexpected=no",
            "twiceemail problems=[] kept=[email:5] unexpected=yes",
            "twicepassword problems=[] kept=[email:5] unexpected=yes",
            "unknown problems=[] kept=[email:5] unexpected=yes",
            "unknownsecret problems=[] kept=[email:5] unexpected=yes",
            "passwordastext problems=[password:This field is required.] kept=[email:5] unexpected=yes",
            "textassecret problems=[email:This field is required.] kept=[] unexpected=yes",
            "atceiling ok 16",
            "longemail problems=[email:Use at most 1024 characters.] kept=[] unexpected=no",
            "longpassword problems=[password:Use at most 1024 characters.] kept=[email:5] unexpected=no",
            "failedcheck problems=[email:Enter an email address.] kept=[email:6] unexpected=no",
            r#"value="nobody""#,
        ] {
            assert!(
                outcome.stdout.contains(expected),
                "missing {expected:?} in:\n{}",
                outcome.stdout
            );
        }
        assert!(
            !outcome.stdout.contains(PASSWORD),
            "an answered password reached the output:\n{}",
            outcome.stdout
        );
    }
}
