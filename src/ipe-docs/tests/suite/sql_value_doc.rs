//! `ipe doc SqlValue` tells a new user how to build a query parameter and where
//! to pass it.

const PAGE: &str = include_str!("../../../stdlib/kernel-docs/Builtins.ipe");

/// The comment block directly above `type SqlValue`, without its `--` markers.
fn sql_value_comment() -> String {
    let before = PAGE
        .split_once("\ntype SqlValue\n")
        .map_or("", |(before, _)| before);
    let block = before.rsplit_once("\n\n").map_or("", |(_, block)| block);
    block
        .lines()
        .map(|line| {
            line.trim_start_matches("-- |")
                .trim_start_matches("--")
                .trim()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn sql_value_prose_shows_how_to_bind_a_parameter() {
    let comment = sql_value_comment();
    for shown in [
        "`SqlString \"Ada\"`",
        "`SqlInt 42`",
        "`SqlNull (SqlInt 0)`",
        "`Db.exec`",
        "`Store.delete`",
    ] {
        assert!(
            comment.contains(shown),
            "the `SqlValue` prose must show {shown}; got: {comment}"
        );
    }
}
