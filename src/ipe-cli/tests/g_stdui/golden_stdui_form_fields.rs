//! What the compiler accepts and refuses at `Ipe.Ui.Form.fields`.
//!
//! Under `IPE_E2E` each accepted program also runs: each field takes its own wire
//! value, every bad field is reported, the first declared problem of a name wins,
//! the two pipe spellings build what the direct call builds and a `let`-bound
//! record builds the form its binding holds.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use ipe::CliError;
use ipe_diagnostics::{Diagnostic, FormFieldsFault, NameError};

const HEADER: &str = r#"module Main exposing (main)

import Ipe.Dict as Dict
import Ipe.Io
import Ipe.List as List
import Ipe.Result exposing (Result(..))
import Ipe.String as String
import Ipe.Ui.Form as Form exposing (Problem(..))


emailField : Form.Field String
emailField =
    Form.text "email"


passwordField : Form.SecretField
passwordField =
    Form.password "password"

"#;

const MAIN: &str = "\nmain =\n    Io.println \"ok\"\n";

fn program(body: &str) -> String {
    format!("{HEADER}\n{body}\n{MAIN}")
}

#[allow(clippy::expect_used)]
fn build(name: &str, fixture: &ipe::RootFixture) -> (PathBuf, Result<(), CliError>) {
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("stdui_form_fields")
        .join(name);
    e2e_support::scratch::fresh(&out);
    std::fs::create_dir_all(&out).expect("create the scratch output dir");
    let emit = out.join("emit");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let res = ipe::build_fixture(fixture, &emit, &runtime).map(drop);
    (emit, res)
}

#[allow(clippy::expect_used)]
fn build_main(name: &str, source: &str) -> (PathBuf, Result<(), CliError>) {
    let fixture = ipe::RootFixture::main(source).expect("the inline Main project resolves");
    build(name, &fixture)
}

fn assert_fault(name: &str, body: &str, expected: FormFieldsFault) {
    let (_, res) = build_main(name, &program(body));
    let got = match &res {
        Err(CliError::Pipeline { diag, .. }) => match &**diag {
            Diagnostic::Name {
                msg: NameError::FormFieldsMalformed { cause },
                ..
            } => Some(*cause),
            _ => None,
        },
        _ => None,
    };
    assert_eq!(got, Some(expected), "{name}: {res:?}");
}

fn assert_code(name: &str, body: &str, expected: ipe_diagnostics::Code) {
    let (_, res) = build_main(name, &program(body));
    let got = match &res {
        Err(CliError::Pipeline { diag, .. }) => Some(diag.code()),
        _ => None,
    };
    assert_eq!(got, Some(expected), "{name}: {res:?}");
}

#[test]
fn an_argument_that_is_not_a_record_literal_is_refused() {
    let spec = "spec =\n    { email = Form.field emailField }\n\n\n";
    for (name, body) in [
        (
            "helper",
            format!("{spec}helper x =\n    spec\n\n\nbad =\n    Form.fields (helper 1)\n"),
        ),
        (
            "update",
            format!("{spec}bad =\n    Form.fields {{ spec | email = Form.field emailField }}\n"),
        ),
    ] {
        assert_fault(name, &body, FormFieldsFault::NotARecordLiteral);
    }
}

#[test]
fn fields_used_without_a_direct_call_is_refused() {
    let record = "{ email = Form.field emailField }";
    for (name, body) in [
        ("top_value", "bad =\n    Form.fields\n".to_owned()),
        (
            "let_value",
            "bad =\n    let\n        f =\n            Form.fields\n    in\n    f\n".to_owned(),
        ),
        ("mapped", "bad =\n    List.map Form.fields []\n".to_owned()),
        (
            "record_value",
            "bad =\n    { build = Form.fields }\n".to_owned(),
        ),
        (
            "piped_into_a_composition",
            format!("bad =\n    {record} |> Form.fields >> Form.map (\\x -> x)\n"),
        ),
        (
            "piped_through_another",
            format!("keep x =\n    x\n\n\nbad =\n    {record} |> keep |> Form.fields\n"),
        ),
        (
            "piped_away",
            "keep x =\n    x\n\n\nbad =\n    Form.fields |> keep\n".to_owned(),
        ),
        (
            "compose_right",
            "bad =\n    Form.fields >> Form.map (\\x -> x)\n".to_owned(),
        ),
        (
            "compose_left",
            "bad =\n    Form.map (\\x -> x) << Form.fields\n".to_owned(),
        ),
    ] {
        assert_fault(name, &body, FormFieldsFault::NotCalled);
    }
}

#[test]
fn the_refusal_follows_the_name_not_its_spelling() {
    for (name, import, used) in [
        ("alias", "import Ipe.Ui.Form as F", "F.fields"),
        ("exposed", "import Ipe.Ui.Form exposing (fields)", "fields"),
    ] {
        let source = format!(
            "module Main exposing (main)\n\nimport Ipe.Io\n{import}\n\n\nbad =\n    {used}\n{MAIN}"
        );
        let (_, res) = build_main(name, &source);
        assert!(
            matches!(&res, Err(CliError::Pipeline { diag, .. }) if diag.code() == ipe_diagnostics::IPE_N0056),
            "{name}: {res:?}"
        );
    }
}

#[test]
fn an_extra_argument_and_an_empty_record_are_refused() {
    assert_fault(
        "extra",
        "bad =\n    Form.fields { email = Form.field emailField } 1\n",
        FormFieldsFault::ExtraArgument,
    );
    assert_fault(
        "empty",
        "bad =\n    Form.fields {}\n",
        FormFieldsFault::EmptyRecord,
    );
    assert_fault(
        "piped_empty",
        "bad =\n    {} |> Form.fields\n",
        FormFieldsFault::EmptyRecord,
    );
}

#[test]
fn a_duplicate_label_a_wrong_value_and_a_removed_name_are_refused() {
    assert_code(
        "duplicate",
        "bad =\n    Form.fields { email = Form.field emailField, email = Form.field emailField }\n",
        ipe_diagnostics::IPE_N0010,
    );
    assert_code(
        "secret_as_text",
        "bad =\n    Form.field passwordField\n",
        ipe_diagnostics::IPE_T0001,
    );
    assert_code(
        "not_a_form",
        "bad =\n    Form.fields { email = \"x\" }\n",
        ipe_diagnostics::IPE_T0001,
    );
    for removed in ["succeed", "with", "withSecret"] {
        assert_code(
            removed,
            &format!("bad =\n    Form.{removed}\n"),
            ipe_diagnostics::IPE_N0005,
        );
    }
}

#[test]
fn a_users_own_fields_is_an_ordinary_name() {
    let (_, res) = build_main(
        "own_function",
        &program("fields n =\n    n\n\n\nused =\n    List.map fields [ 1 ]\n"),
    );
    assert!(res.is_ok(), "own `fields`: {res:?}");

    let tree = ipe::project_root::SourceTree::new()
        .module(
            "Main",
            "module Main exposing (main)\n\nimport Forms as Form\nimport Ipe.Io\n\n\nused =\n    Form.fields\n\n\nmain =\n    Io.println \"ok\"\n",
        )
        .module(
            "Forms",
            "module Forms exposing (fields)\n\n\nfields =\n    1\n",
        );
    let fixture = ipe::RootFixture::from_tree(&tree);
    assert!(fixture.is_ok(), "fixture: {:?}", fixture.as_ref().err());
    if let Ok(fixture) = fixture {
        let (_, res) = build("own_module", &fixture);
        assert!(res.is_ok(), "own module as `Form`: {res:?}");
    }
}

/// A record type, its form over `count` text fields named `{tag}0..`, the wire
/// pairs that fill them and the line a successful run prints.
fn shape(tag: &str, count: usize) -> (String, String, String) {
    let mut types = Vec::new();
    let mut forms = Vec::new();
    let mut pairs = Vec::new();
    let mut reads = Vec::new();
    let mut line = format!("{tag} ");
    for i in 0..count {
        types.push(format!("f{i} : String"));
        forms.push(format!("f{i} = Form.field (Form.text \"{tag}{i}\")"));
        pairs.push(format!("( \"{tag}{i}\", \"v{i}\" )"));
        reads.push(format!("r.f{i}"));
        let _ = write!(line, "v{i};");
    }
    let body = format!(
        "type alias R{tag} =\n    {{ {} }}\n\n\nform{tag} : Form.Form R{tag}\nform{tag} =\n    Form.fields\n        {{ {} }}\n\n\nshow{tag} : List ( String, String ) -> String\nshow{tag} pairs =\n    case Form.run form{tag} (Dict.fromList pairs) of\n        Ok r ->\n            \"{tag} \" ++ String.join \"\" [ {} ]\n\n        Err state ->\n            \"{tag} bad \" ++ String.join \",\" (Dict.keys state.problems)\n\n\nfull{tag} =\n    show{tag} [ {} ]\n",
        types.join(", "),
        forms.join("\n        , "),
        reads
            .iter()
            .map(|read| format!("{read} ++ \";\""))
            .collect::<Vec<_>>()
            .join(", "),
        pairs.join(", "),
    );
    (body, format!("full{tag}"), line)
}

fn rust_sources(dir: &Path, found: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && let Ok(text) = std::fs::read_to_string(&path)
        {
            found.push(text);
        }
    }
}

#[test]
fn every_field_takes_its_own_value_and_fields_is_never_emitted() {
    let mut bodies = String::new();
    let mut prints = vec!["showE []".to_owned()];
    let mut expected = vec!["E bad E0,E1,E2,E3,E4,E5,E6,E7,E8,E9,E10,E11".to_owned()];
    for (tag, count) in [("A", 1), ("B", 2), ("C", 3), ("D", 5), ("E", 12)] {
        let (body, call, line) = shape(tag, count);
        bodies.push_str(&body);
        bodies.push_str("\n\n");
        prints.push(call);
        expected.push(line);
    }
    // `Dict.keys` is ordered by name.
    if let Some(all_bad) = expected.first_mut() {
        *all_bad = "E bad E0,E1,E10,E11,E2,E3,E4,E5,E6,E7,E8,E9".to_owned();
    }
    let source = format!(
        "{HEADER}\n{bodies}\nmain =\n    Io.println (String.join \"\\n\" [ {} ])\n",
        prints.join(", ")
    );
    let (emit, res) = build_main("values", &source);
    assert!(res.is_ok(), "1, 2, 3, 5 and 12 fields build: {res:?}");

    let mut sources = Vec::new();
    rust_sources(&emit, &mut sources);
    assert!(!sources.is_empty(), "no emitted source under {emit:?}");
    assert!(
        !sources
            .iter()
            .any(|text| text.contains("ipe_ui_form_fields")),
        "`Form.fields` reached the emitted program"
    );

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("stdui_form_fields", &emit);
        assert_eq!(outcome.exit_code, Some(0), "emitted binary must exit 0");
        for line in expected {
            assert!(
                outcome.stdout.lines().any(|printed| printed == line),
                "missing {line:?} in:\n{}",
                outcome.stdout
            );
        }
    }
}

#[test]
fn nested_records_and_a_shared_wire_name_build_and_report_the_first_problem() {
    let body = r#"refuse : String -> String -> Result String String
refuse why _ =
    Err why


shared =
    Form.fields
        { inner =
            Form.fields
                { a = Form.field (Form.check (refuse "first") (Form.text "x")) }
        , b = Form.field (Form.check (refuse "second") (Form.text "x"))
        }


problem : Form.Problem -> String
problem found =
    case found of
        Invalid why ->
            why

        Missing ->
            "other"

        NeedsDigit ->
            "other"

        NeedsSymbol ->
            "other"

        TooLong _ ->
            "other"

        TooShort _ ->
            "other"


report =
    case Form.run shared (Dict.fromList [ ( "x", "v" ) ]) of
        Ok r ->
            "ok " ++ r.inner.a ++ r.b

        Err state ->
            String.join "," (List.map problem (Dict.values state.problems))
"#;
    let source = format!("{HEADER}\n{body}\n\nmain =\n    Io.println report\n");
    let (emit, res) = build_main("nested", &source);
    assert!(res.is_ok(), "nested `fields` builds: {res:?}");
    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("stdui_form_fields_nested", &emit);
        assert_eq!(outcome.exit_code, Some(0), "emitted binary must exit 0");
        assert_eq!(outcome.stdout.trim(), "first");
    }
}

#[test]
fn sixty_four_and_sixty_five_fields_build() {
    for (tag, count) in [("W", 64), ("X", 65)] {
        let (body, call, _) = shape(tag, count);
        let source = format!("{HEADER}\n{body}\n\nmain =\n    Io.println {call}\n");
        let (_, res) = build_main(tag, &source);
        assert!(res.is_ok(), "{count} fields build: {res:?}");
    }
}

#[test]
fn the_pipe_spellings_are_the_same_call() {
    let body = r#"type alias Contact =
    { email : String }


type alias Outer =
    { inner : Contact }


emailOf : Contact -> String
emailOf contact =
    contact.email


innerEmail : Outer -> String
innerEmail outer =
    outer.inner.email


piped : Form.Form String
piped =
    { email = Form.field emailField } |> Form.fields |> Form.map emailOf


backed : Form.Form String
backed =
    Form.map emailOf <| Form.fields <| { email = Form.field emailField }


nested : Form.Form Outer
nested =
    { inner = { email = Form.field emailField } |> Form.fields } |> Form.fields


shown : String -> Form.Form String -> String
shown tag form =
    case Form.run form (Dict.fromList [ ( "email", "v" ) ]) of
        Ok email ->
            tag ++ ":" ++ email

        Err _ ->
            tag ++ ":bad"


report =
    String.join ","
        [ shown "right" piped
        , shown "left" backed
        , shown "nested" (Form.map innerEmail nested)
        ]
"#;
    let source = format!("{HEADER}\n{body}\n\nmain =\n    Io.println report\n");
    let (emit, res) = build_main("pipes", &source);
    assert!(res.is_ok(), "piped `fields` builds: {res:?}");
    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("stdui_form_fields_pipes", &emit);
        assert_eq!(outcome.exit_code, Some(0), "emitted binary must exit 0");
        assert_eq!(outcome.stdout.trim(), "right:v,left:v,nested:v");
    }
}

/// A web app whose Model keeps the function a `check` yields.
const FUNCTION_IN_MODEL: &str = r#"module Main exposing (main)

import Ipe.Dict as Dict
import Ipe.Result exposing (Result(..))
import Ipe.Tea.Web as Web
import Ipe.Tea.Web.Cmd
import Ipe.Tea.Web.Sub
import Ipe.Ui as Ui
import Ipe.Ui.Form as Form


type alias Settings =
    { prefix : String -> String }


type alias Model =
    { saved : List Settings }


type Msg
    = Save
    | Idle


wrap : String -> Result String (String -> String)
wrap prefix =
    Ok (\text -> prefix ++ text)


settings : Form.Form Settings
settings =
    Form.fields { prefix = Form.field (Form.check wrap (Form.text "prefix")) }


init : WebReq -> ( Model, Cmd Msg )
init _req =
    ( { saved = [] }, Cmd.none )


update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        Save ->
            case Form.run settings (Dict.fromList [ ( "prefix", "p" ) ]) of
                Ok found ->
                    ( { model | saved = [ found ] }, Cmd.none )

                Err _ ->
                    ( model, Cmd.none )

        Idle ->
            ( model, Cmd.none )


view : Model -> Element Msg
view _model =
    Ui.none


subscriptions : Model -> Sub Msg
subscriptions _model =
    Sub.none


main =
    Web.tea
        { init = init, update = update, view = view, subscriptions = subscriptions
        , routes = [], notFound = Idle
        }
"#;

/// The refusal raised after the expansion points into the user's file, never at
/// a synthetic span.
#[test]
#[allow(clippy::panic)] // an accepted program is the test failure
fn a_function_a_check_yields_is_refused_in_the_model_at_a_user_span() {
    let (_, res) = build_main("function_in_model", FUNCTION_IN_MODEL);
    let Err(CliError::Pipeline { src, diag, .. }) = &res else {
        panic!("a function in the Model must be refused: {res:?}");
    };
    assert_eq!(diag.code(), ipe_diagnostics::IPE_L0120, "{diag:?}");
    assert_eq!(src.as_str(), FUNCTION_IN_MODEL);
    let span = diag.primary_span();
    assert_ne!(span, ipe_diagnostics::Span::DUMMY);
    let at = usize::try_from(span.lo)
        .ok()
        .zip(usize::try_from(span.hi).ok())
        .and_then(|(lo, hi)| src.get(lo..hi));
    assert!(
        at.is_some_and(|text| text.contains("tea")),
        "the span must cover the app entry: {at:?}"
    );
}

/// A `check` yielding a `Task` is built into a crate cargo accepts, or refused by
/// `ipe` with a diagnostic about the program.
#[test]
fn a_task_a_check_yields_builds_or_is_refused_at_ipe_time() {
    let body = r#"later text =
    Ok (Task.succeed text)


queued =
    Form.fields { job = Form.field (Form.check later (Form.text "job")) }


report =
    case Form.run queued (Dict.fromList [ ( "job", "v" ) ]) of
        Ok _ ->
            "ok"

        Err _ ->
            "bad"
"#;
    let header = HEADER.replace(
        "import Ipe.String as String\n",
        "import Ipe.String as String\nimport Ipe.Task as Task\n",
    );
    let source = format!("{header}\n{body}\n\nmain =\n    Io.println report\n");
    let (emit, res) = build_main("task_value", &source);
    match &res {
        Err(refusal) => assert!(
            matches!(
                refusal,
                CliError::Pipeline { diag, .. } if !matches!(**diag, Diagnostic::CompilerBug { .. })
            ),
            "a `Task` value must be refused as a program diagnostic: {refusal:?}"
        ),
        Ok(()) if e2e_support::e2e_tier() == e2e_support::Tier::E2e => {
            let outcome = crate::support::build_and_run_emitted("stdui_form_fields_task", &emit);
            assert_eq!(outcome.exit_code, Some(0), "emitted binary must exit 0");
            assert_eq!(outcome.stdout.trim(), "ok");
        }
        Ok(()) => {}
    }
}

/// The text `at`, where it stands between `lead` and `trail`.
type Site<'a> = (&'a str, &'a str, &'a str);

/// `res` is a pipeline refusal with `code` whose span is exactly the last `site`
/// in `source`.
#[allow(clippy::panic, clippy::expect_used)] // an accepted program is the test failure
fn assert_refused_at<'a>(
    name: &str,
    res: &'a Result<(), CliError>,
    source: &str,
    code: ipe_diagnostics::Code,
    (lead, at, trail): Site<'_>,
) -> &'a Diagnostic {
    let Err(CliError::Pipeline { diag, .. }) = res else {
        panic!("{name}: not refused by the pipeline: {res:?}");
    };
    assert_eq!(diag.code(), code, "{name}: {diag:?}");
    let lo = source
        .rfind(&format!("{lead}{at}{trail}"))
        .expect("the site is in the source")
        .saturating_add(lead.len());
    let span = diag.primary_span();
    assert_eq!(
        usize::try_from(span.lo)
            .ok()
            .zip(usize::try_from(span.hi).ok()),
        Some((lo, lo.saturating_add(at.len()))),
        "{name}: {diag:?}"
    );
    diag
}

fn assert_cause(name: &str, diag: &Diagnostic, expected: FormFieldsFault) {
    assert!(
        matches!(
            diag,
            Diagnostic::Name {
                msg: NameError::FormFieldsMalformed { cause },
                ..
            } if *cause == expected
        ),
        "{name}: {diag:?}"
    );
}

fn assert_fault_at(name: &str, body: &str, expected: FormFieldsFault, site: Site<'_>) {
    let source = program(body);
    let (_, res) = build_main(name, &source);
    let diag = assert_refused_at(name, &res, &source, ipe_diagnostics::IPE_N0056, site);
    assert_cause(name, diag, expected);
}

fn assert_code_at(name: &str, body: &str, code: ipe_diagnostics::Code, site: Site<'_>) {
    let source = program(body);
    let (_, res) = build_main(name, &source);
    assert_refused_at(name, &res, &source, code, site);
}

/// A record of one form, as a literal.
const RECORD: &str = "{ email = Form.field emailField }";

/// `bad` as a `let` of `bindings` around `result`.
fn bad_let(bindings: &[&str], result: &str) -> String {
    let mut body = "bad =\n    let\n".to_owned();
    for binding in bindings {
        let _ = write!(body, "        {binding}\n\n");
    }
    let _ = writeln!(body, "    in\n    {result}");
    body
}

/// The argument of the direct call of `fields` on `campos`.
const CAMPOS: Site<'static> = ("Form.fields ", "campos", "");

#[test]
fn a_parameter_is_not_a_local_record() {
    for (name, body, site) in [
        (
            "function_parameter",
            "bad campos =\n    Form.fields campos\n",
            CAMPOS,
        ),
        (
            "lambda_parameter",
            "bad =\n    \\campos -> Form.fields campos\n",
            CAMPOS,
        ),
        (
            "piped_parameter",
            "bad campos =\n    campos |> Form.fields\n",
            ("    ", "campos", " |> Form.fields"),
        ),
        (
            "back_piped_parameter",
            "bad campos =\n    Form.fields <| campos\n",
            ("<| ", "campos", ""),
        ),
    ] {
        assert_fault_at(name, body, FormFieldsFault::NotALocalRecord, site);
    }
}

#[test]
fn a_top_level_value_is_not_a_local_record() {
    let spec = format!("spec =\n    {RECORD}\n\n\n");
    for (name, used, site) in [
        (
            "top_value_argument",
            "Form.fields spec",
            ("Form.fields ", "spec", ""),
        ),
        (
            "piped_top_value",
            "spec |> Form.fields",
            ("    ", "spec", " |> Form.fields"),
        ),
        (
            "back_piped_top_value",
            "Form.fields <| spec",
            ("<| ", "spec", ""),
        ),
    ] {
        let body = format!("{spec}bad =\n    {used}\n");
        assert_fault_at(name, &body, FormFieldsFault::NotALocalRecord, site);
    }
}

#[test]
fn an_imported_value_is_not_a_local_record() {
    let forms = "module Forms exposing (spec)\n\nimport Ipe.Ui.Form as Form\n\n\nspec : { email : Form.Form String }\nspec =\n    { email = Form.field (Form.text \"email\") }\n";
    for (name, import, used) in [
        ("imported_bare", "import Forms exposing (spec)", "spec"),
        ("imported_qualified", "import Forms", "Forms.spec"),
    ] {
        let main = format!(
            "module Main exposing (main)\n\nimport Ipe.Io\nimport Ipe.Ui.Form as Form\n{import}\n\n\nbad =\n    Form.fields {used}\n{MAIN}"
        );
        let tree = ipe::project_root::SourceTree::new()
            .module("Main", &main)
            .module("Forms", forms);
        let fixture = ipe::RootFixture::from_tree(&tree);
        assert!(fixture.is_ok(), "fixture: {:?}", fixture.as_ref().err());
        if let Ok(fixture) = fixture {
            let (_, res) = build(name, &fixture);
            let site = ("Form.fields ", used, "");
            let diag = assert_refused_at(name, &res, &main, ipe_diagnostics::IPE_N0056, site);
            assert_cause(name, diag, FormFieldsFault::NotALocalRecord);
        }
    }
}

#[test]
fn a_let_that_does_not_bind_a_record_literal_is_refused() {
    let record = format!("campos = {RECORD}");
    assert_fault_at(
        "alias_of_record",
        &bad_let(&[&record, "a = campos"], "Form.fields a"),
        FormFieldsFault::NotALocalRecord,
        ("Form.fields ", "a", ""),
    );

    let base = format!("base = {RECORD}");
    let make = format!("make x = {RECORD}");
    let branch = format!("campos = if True then {RECORD} else {RECORD}");
    let matched = format!(
        "campos =\n            case 1 of\n                _ ->\n                    {RECORD}"
    );
    let nested = format!(
        "campos =\n            let\n                inner = {RECORD}\n            in\n            inner"
    );
    let tuple = format!("( campos, other ) = ( {RECORD}, 1 )");
    let destructured = format!("{{ campos }} = {{ campos = {RECORD} }}");
    let function = format!("campos arg = {RECORD}");
    let updated = "campos = { base | email = Form.field emailField }";
    for (name, bindings) in [
        ("bound_to_call", vec![make.as_str(), "campos = make 1"]),
        ("bound_to_if", vec![branch.as_str()]),
        ("bound_to_case", vec![matched.as_str()]),
        ("bound_to_let", vec![nested.as_str()]),
        ("bound_to_update", vec![base.as_str(), updated]),
        ("bound_by_tuple", vec![tuple.as_str()]),
        ("bound_by_record_pattern", vec![destructured.as_str()]),
        ("bound_to_function", vec![function.as_str()]),
    ] {
        let body = bad_let(&bindings, "Form.fields campos");
        assert_fault_at(name, &body, FormFieldsFault::NotALocalRecord, CAMPOS);
    }
}

#[test]
fn a_record_let_shadowed_by_another_binder_is_refused() {
    let record = format!("campos = {RECORD}");
    for (name, bindings, result) in [
        (
            "shadowed_by_lambda",
            vec![record.as_str()],
            "(\\campos -> Form.fields campos)",
        ),
        (
            "shadowed_by_case",
            vec![record.as_str()],
            "case 1 of\n        campos ->\n            Form.fields campos",
        ),
    ] {
        let body = bad_let(&bindings, result);
        assert_fault_at(name, &body, FormFieldsFault::NotALocalRecord, CAMPOS);
    }
    // A `let` never rebinds a name, so an alias cannot hide the record at all.
    assert_code_at(
        "rebound_by_alias_let",
        &bad_let(
            &[&record, "other = campos"],
            "let\n        campos = other\n    in\n    Form.fields campos",
        ),
        ipe_diagnostics::IPE_N0054,
        ("", "campos", " = other"),
    );
}

#[test]
fn a_field_of_a_record_and_an_update_at_the_call_are_not_record_literals() {
    let outer = format!("outer = {{ campos = {RECORD} }}");
    assert_fault_at(
        "field_of_record",
        &bad_let(&[&outer], "Form.fields outer.campos"),
        FormFieldsFault::NotARecordLiteral,
        ("Form.fields ", "outer.campos", ""),
    );
    let update = "{ campos | email = Form.field emailField }";
    let record = format!("campos = {RECORD}");
    assert_fault_at(
        "update_at_call",
        &bad_let(&[&record], &format!("Form.fields {update}")),
        FormFieldsFault::NotARecordLiteral,
        ("Form.fields ", update, ""),
    );
}

#[test]
fn a_let_bound_record_is_checked_like_a_written_one() {
    assert_fault_at(
        "bound_empty",
        &bad_let(&["campos = {}"], "Form.fields campos"),
        FormFieldsFault::EmptyRecord,
        CAMPOS,
    );
    let record = format!("campos = {RECORD}");
    assert_fault_at(
        "bound_extra",
        &bad_let(&[&record], "Form.fields campos 1"),
        FormFieldsFault::ExtraArgument,
        ("Form.fields campos ", "1", ""),
    );
    assert_code_at(
        "bound_duplicate",
        &bad_let(
            &["campos = { email = Form.field emailField, email = Form.field emailField }"],
            "Form.fields campos",
        ),
        ipe_diagnostics::IPE_N0010,
        (", ", "email", " = "),
    );
    assert_code_at(
        "unknown_argument",
        "bad =\n    Form.fields nothing\n",
        ipe_diagnostics::IPE_N0001,
        ("Form.fields ", "nothing", ""),
    );
}

#[test]
fn a_bound_field_that_is_not_a_form_is_reported_at_its_label() {
    for (name, result) in [
        ("bound_not_a_form", "Form.fields campos"),
        (
            "bound_not_a_form_twice",
            "( Form.fields campos, Form.fields campos )",
        ),
    ] {
        assert_code_at(
            name,
            &bad_let(&["campos = { email = \"x\" }"], result),
            ipe_diagnostics::IPE_T0001,
            ("{ ", "email", " = \"x\" }"),
        );
    }
}

/// The program each diagnostic's help advises.
#[test]
fn the_advised_remedy_compiles() {
    let body = r"type alias Contact =
    { email : String }


direct : Form.Form Contact
direct =
    Form.fields { email = Form.field emailField }


bound : Form.Form Contact
bound =
    let
        campos = { email = Form.field emailField }
    in
    Form.fields campos
";
    let (_, res) = build_main("advised_remedy", &program(body));
    assert!(res.is_ok(), "the advised program builds: {res:?}");
}

/// What the accepted `let`-bound programs read a `Form String` with.
const SHOWN: &str = r#"type alias Contact =
    { email : String }


emailOf : Contact -> String
emailOf contact =
    contact.email


shown : Form.Form String -> String
shown form =
    case Form.run form (Dict.fromList [ ( "email", "v" ) ]) of
        Ok email ->
            email

        Err _ ->
            "bad"
"#;

/// `body` builds without referencing `fields`, and under `IPE_E2E` prints
/// `stdout`.
fn assert_accepted(name: &str, body: &str, stdout: &str) {
    let source = format!("{HEADER}\n{SHOWN}\n\n{body}");
    let (emit, res) = build_main(name, &source);
    assert!(res.is_ok(), "{name} builds: {res:?}");

    let mut sources = Vec::new();
    rust_sources(&emit, &mut sources);
    assert!(
        !sources.is_empty(),
        "no emitted source under {}",
        emit.display()
    );
    assert!(
        !sources
            .iter()
            .any(|text| text.contains("ipe_ui_form_fields")),
        "{name}: `Form.fields` reached the emitted program"
    );

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let golden = format!("stdui_form_fields_{name}");
        let outcome = crate::support::build_and_run_emitted(&golden, &emit);
        assert_eq!(outcome.exit_code, Some(0), "emitted binary must exit 0");
        assert_eq!(outcome.stdout.trim(), stdout, "{name}");
    }
}

/// `body` with a `main` that prints `report`.
fn reporting(body: &str) -> String {
    format!("{body}\n\nmain =\n    Io.println report\n")
}

#[test]
fn every_call_form_reads_a_let_bound_record() {
    let body = r#"report =
    let
        campos =
            { email = Form.field emailField }
    in
    String.join ","
        [ shown (Form.map emailOf (Form.fields campos))
        , shown (Form.map emailOf (Form.fields <| campos))
        , shown (Form.map emailOf (campos |> Form.fields))
        , shown (campos |> Form.fields |> Form.map emailOf)
        ]
"#;
    assert_accepted("bound_call_forms", &reporting(body), "v,v,v,v");
}

#[test]
fn an_inner_record_let_rebinding_an_outer_one_is_refused() {
    let body = r#"report =
    let
        campos =
            { email = Form.field (Form.text "outer") }
    in
    let
        campos =
            { email = Form.field emailField }
    in
    shown (Form.map emailOf (Form.fields campos))
"#;
    let source = format!("{HEADER}\n{SHOWN}\n\n{}", reporting(body));
    let (_, res) = build_main("bound_shadowing", &source);
    let site = ("let\n        ", "campos", " =\n");
    assert_refused_at(
        "bound_shadowing",
        &res,
        &source,
        ipe_diagnostics::IPE_N0054,
        site,
    );
}

#[test]
fn one_bound_record_serves_two_calls_and_a_direct_read() {
    let body = r#"report =
    let
        campos =
            { email = Form.field emailField }

        first =
            Form.fields campos

        second =
            Form.fields campos
    in
    String.join ","
        [ shown (Form.map emailOf first)
        , shown (Form.map emailOf second)
        , shown campos.email
        ]
"#;
    assert_accepted("bound_reused", &reporting(body), "v,v,v");
}

/// Copying the literal to the call would read the rebound `wire`.
#[test]
fn a_bound_record_keeps_the_values_of_its_binding() {
    let body = r#"named : String -> String
named wire =
    let
        campos =
            { email = Form.field (Form.text wire) }
    in
    (\wire -> wire ++ ":" ++ shown (Form.map emailOf (Form.fields campos))) "other"


report =
    named "email"
"#;
    assert_accepted("bound_rebound_name", &reporting(body), "other:v");
}

#[test]
fn a_do_block_binding_is_a_let() {
    let body = r"main =
    do
        campos =
            { email = Form.field emailField }

        Io.println (shown (Form.map emailOf (Form.fields campos)))
";
    assert_accepted("bound_in_do", body, "v");
}

#[test]
fn a_bound_record_is_read_from_a_lambda_and_a_local_function() {
    let body = r#"report =
    let
        campos =
            { email = Form.field emailField }

        build suffix =
            shown (Form.map emailOf (Form.fields campos)) ++ suffix

        mapped =
            List.map (\suffix -> shown (Form.map emailOf (Form.fields campos)) ++ suffix) [ "a", "b" ]
    in
    String.join "," [ build "c", String.join "," mapped ]
"#;
    assert_accepted("bound_nested_use", &reporting(body), "vc,va,vb");
}

#[test]
fn a_bound_record_follows_the_parameter_of_each_call() {
    let body = r#"named : String -> String
named wire =
    let
        campos =
            { email = Form.field (Form.text wire) }

        sent =
            Dict.fromList [ ( wire, wire ) ]
    in
    case Form.run (Form.map emailOf (Form.fields campos)) sent of
        Ok value ->
            value

        Err _ ->
            "bad"


report =
    String.join "," [ named "one", named "two" ]
"#;
    assert_accepted("bound_parameter", &reporting(body), "one,two");
}
