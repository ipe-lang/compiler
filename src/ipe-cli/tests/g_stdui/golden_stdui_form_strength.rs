//! `Ipe.Ui.Form.strength` and the password status line of `secretInput`.
//!
//! The emit test resolves, type-checks and lowers the module. Under `IPE_E2E`
//! the emitted program runs: every refused password has no strength, and the
//! rendered input carries each threshold and phrase the browser rates with.

use std::path::PathBuf;

const MAIN_IPE: &str = r#"module Main exposing (main)

import Ipe.Html as Html
import Ipe.Io
import Ipe.Result exposing (Result(..))
import Ipe.Secret as Secret
import Ipe.String as String
import Ipe.Ui as Ui
import Ipe.Ui.Form as Form


name : Result Form.Problem Form.Strength -> String
name rating =
    case rating of
        Ok Form.Good ->
            "good"

        Ok Form.Strong ->
            "strong"

        Err Form.Missing ->
            "missing"

        Err (Form.TooShort _) ->
            "short"

        Err (Form.TooLong _) ->
            "long"

        Err Form.NeedsDigit ->
            "digit"

        Err Form.NeedsSymbol ->
            "symbol"

        Err (Form.Invalid _) ->
            "invalid"


rated : Form.SecretField -> String -> String
rated field raw =
    name (Form.strength field (Secret.fromString raw))


letters : Int -> String
letters count =
    String.repeat count "a"


main =
    let
        plain =
            Form.newPassword "password" []
    in
    Io.println
        (String.join "\n"
            [ "empty=" ++ rated plain ""
            , "at14=" ++ rated plain (letters 14)
            , "at15=" ++ rated plain (letters 15)
            , "at19=" ++ rated plain (letters 19)
            , "at20=" ++ rated plain (letters 20)
            , "at1024=" ++ rated plain (letters 1024)
            , "at1025=" ++ rated plain (letters 1025)
            , "login14=" ++ rated (Form.password "password") (letters 14)
            , "min25=" ++ rated (Form.newPassword "password" [ Form.MinLength 25 ]) (letters 24)
            , "nodigit=" ++ rated (Form.newPassword "password" [ Form.RequireDigit ]) (letters 20)
            , "nosymbol=" ++ rated (Form.newPassword "password" [ Form.RequireSymbol ]) (letters 20)
            , Html.htmlRender (Ui.layout [] (Form.secretInput Form.blank plain "Password"))
            ])
"#;

#[allow(clippy::expect_used)]
fn build(slot: &str) -> (PathBuf, Result<(), ipe::CliError>) {
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("stdui_form_{slot}"));
    e2e_support::scratch::fresh(&out);
    std::fs::create_dir_all(&out).expect("create the scratch output dir");
    let fixture = ipe::RootFixture::main(MAIN_IPE).expect("the inline Main project resolves");
    let emit = out.join("emit");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let res = ipe::build_fixture(&fixture, &emit, &runtime).map(drop);
    (emit, res)
}

#[test]
fn form_module_resolves_and_type_checks() {
    let (_, res) = build("emit");
    assert!(
        res.is_ok(),
        "`import Ipe.Ui.Form` must build: {:?}",
        res.err()
    );
}

#[test]
fn strength_refuses_what_run_refuses_and_the_page_carries_the_rules() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    let (emit, res) = build("e2e");
    assert!(res.is_ok(), "form E2E build must succeed: {:?}", res.err());

    let outcome = crate::support::build_and_run_emitted("stdui_form_strength", &emit);
    assert_eq!(outcome.exit_code, Some(0), "emitted binary must exit 0");
    for expected in [
        "empty=missing",
        "at14=short",
        "at15=good",
        "at19=good",
        "at20=strong",
        "at1024=strong",
        "at1025=long",
        "login14=short",
        "min25=short",
        "nodigit=digit",
        "nosymbol=symbol",
        r#"data-password-min="15""#,
        r#"data-password-max="1024""#,
        r#"data-password-strong="20""#,
        r#"aria-describedby="password-hint-password""#,
        r#"id="password-hint-password""#,
        r#"role="status""#,
        r#"data-text-short="Use at least 15 characters.""#,
        r#"data-text-long="Use at most 1024 characters.""#,
        r#"data-text-good="Password strength: good.""#,
        r#"data-text-strong="Password strength: strong.""#,
    ] {
        assert!(
            outcome.stdout.contains(expected),
            "missing {expected:?} in:\n{}",
            outcome.stdout
        );
    }
}
