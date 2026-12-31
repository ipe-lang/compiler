//! The `-->` results documented for `Dict.foldl` and `Dict.foldr` are the ones
//! the runtime kernels produce.

use ipe_docs::stdlib_docs::all_module_docs;
use ipe_runtime_rust::dict::{dict_foldl, dict_foldr, dict_from_list};
use std::collections::HashMap;

/// The dictionary both examples fold over, inserted out of key order.
const PAIRS: &str = r#"Dict.fromList [ ( "b", 2 ), ( "c", 3 ), ( "a", 1 ) ]"#;

fn sample() -> HashMap<String, i64> {
    dict_from_list(vec![
        ("b".to_owned(), 2),
        ("c".to_owned(), 3),
        ("a".to_owned(), 1),
    ])
}

/// The `\k _ visited -> k :: visited` step of the examples.
fn cons(key: String, _value: i64, mut visited: Vec<String>) -> Vec<String> {
    visited.insert(0, key);
    visited
}

/// An Ipê list of strings that need no escaping.
fn ipe_list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| format!("\"{item}\"")).collect();
    format!("[ {} ]", quoted.join(", "))
}

fn assert_documented(name: &str, result: &[String]) {
    let doc = all_module_docs()
        .into_iter()
        .find(|module| module.dotted == "Ipe.Dict")
        .and_then(|module| module.exports.into_iter().find(|e| e.name == name))
        .and_then(|export| export.doc)
        .unwrap_or_default();
    let example = format!(
        "{PAIRS}\n    |> Dict.{name} (\\k _ visited -> k :: visited) []\n--> {}\n",
        ipe_list(result)
    );
    assert!(
        doc.contains(&example),
        "`Dict.{name}` must document the runtime result:\n{example}\ngot:\n{doc}"
    );
}

#[test]
fn foldl_example_matches_the_runtime() {
    assert_documented("foldl", &dict_foldl(cons, Vec::new(), sample()));
}

#[test]
fn foldr_example_matches_the_runtime() {
    assert_documented("foldr", &dict_foldr(cons, Vec::new(), sample()));
}
