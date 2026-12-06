//! The in-browser compiler admits the program for the browser target.
//!
//! The playground compiles for `WasmClient`, so `ipe_db::emit_manifest`'s
//! target admission refuses a reached kernel with no browser denotation
//! (IPE-N0029), framed at the playground's own source file.

/// A `Web.tea` counter whose `countLabel` renders the count as `label_expr`,
/// with `extra_imports` in scope.
fn counter(extra_imports: &str, label_expr: &str) -> String {
    format!(
        "module Main exposing (main)\n\
         import Ipe.String as String\n\
         import Ipe.Tea.Web exposing (tea)\n\
         import Ipe.Tea.Web.Cmd as Cmd\n\
         import Ipe.Tea.Web.Sub as Sub\n\
         import Ipe.Ui as Ui\n\
         {extra_imports}\
         \n\
         type Page = CounterPage\n\
         type Msg = Increment\n\
         type alias Model = {{ count : Int }}\n\
         \n\
         init : WebReq -> ( Model, Cmd Msg )\n\
         init _req = ( {{ count = 0 }}, Cmd.none )\n\
         \n\
         update : Msg -> Model -> ( Model, Cmd Msg )\n\
         update _msg model = ( {{ model | count = model.count + 1 }}, Cmd.none )\n\
         \n\
         subscriptions : Model -> Sub Msg\n\
         subscriptions _model = Sub.none\n\
         \n\
         countLabel : Model -> String\n\
         countLabel model = {label_expr}\n\
         \n\
         view : Model -> Element Msg\n\
         view model =\n\
         \x20   Ui.button [] {{ onPress = Just Increment, label = Ui.text (countLabel model) }}\n\
         \n\
         main =\n\
         \x20   tea\n\
         \x20       {{ init = init\n\
         \x20       , update = update\n\
         \x20       , view = view\n\
         \x20       , subscriptions = subscriptions\n\
         \x20       , routes = []\n\
         \x20       , notFound = CounterPage\n\
         \x20       }}\n"
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn the_playground_refuses_a_server_only_kernel() {
    let outcome = ipe_wasm::compile(&counter(
        "import Ipe.Bytes as Bytes\nimport Ipe.Crypto as Crypto\n",
        "Crypto.digestToHex (Crypto.sha1 (Bytes.fromString (String.fromInt model.count)))",
    ));
    assert!(
        !outcome.ok,
        "a browser bundle naming Crypto.sha1 must be refused"
    );
    assert!(
        outcome.diagnostics.contains("IPE-N0029"),
        "expected IPE-N0029: {}",
        outcome.diagnostics
    );
    assert!(
        outcome.diagnostics.contains("<playground>/Main.ipe"),
        "the refusal is framed at the playground source: {}",
        outcome.diagnostics
    );
    assert!(outcome.emitted_rust.is_empty(), "no Rust is emitted");
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn the_same_program_without_the_kernel_compiles() {
    let outcome = ipe_wasm::compile(&counter("", "String.fromInt model.count"));
    assert!(outcome.ok, "{}", outcome.diagnostics);
}
