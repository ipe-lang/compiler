//! The text the `Ipe.Json.Encode` module example promises is the text the
//! runtime encoder writes.

use ipe_runtime_rust::json::{json_enc_encode, json_enc_list, json_enc_object, json_enc_string};

const PAGE: &str = include_str!("../../../stdlib/kernel-docs/JsonEnc.ipe");

/// The module comment, without its `--` markers.
fn module_comment() -> String {
    PAGE.lines()
        .take_while(|line| !line.starts_with("module "))
        .map(|line| {
            let text = line.strip_prefix("--").unwrap_or(line);
            text.strip_prefix(' ').unwrap_or(text)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn module_example_matches_the_runtime_encoder() {
    let roles = vec!["admin".to_owned(), "author".to_owned()];
    let body = json_enc_encode(
        0,
        json_enc_object(vec![
            ("name".to_owned(), json_enc_string("Ada".to_owned())),
            ("roles".to_owned(), json_enc_list(json_enc_string, roles)),
        ]),
    );
    let comment = module_comment();
    let promised = format!("-- body is \"{}\"", body.replace('"', "\\\""));
    assert!(
        comment.contains(&promised),
        "the example must promise what the encoder writes:\n{promised}\ngot:\n{comment}"
    );
    assert!(
        comment.contains(r#"( "roles", Encode.list Encode.string [ "admin", "author" ] )"#),
        "the example must build the value the test encodes:\n{comment}"
    );
}
