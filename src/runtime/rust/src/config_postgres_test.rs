// Behavioral tests for the Postgres `db_format_sql` placeholder rewriter, and
// the pins on each engine's generated-key expression.
//
// The rewriter lives in `config_postgres.rs`, the template the emitter
// `include_str!`s into every postgres project. The bytes under test are the
// bytes that ship, reached through exactly one module load per build:
// - under `db-postgres` the crate root compiles that file as `config`, so the
//   suite drives `crate::config`;
// - under every other selector the crate root compiles the sqlite `config.rs`,
//   so the suite re-includes the template under `#[path]` as `pg`.
// An edit to the quote-aware scan that desyncs placeholder numbering fails here
// under both selectors. Nothing here is ever emitted.

// The re-included template carries the full driver surface (`DbPool`,
// `db_auto_id_column`, ...); only `db_format_sql` and `DB_INSERT_KEY_EXPR` are
// read, so the rest reads as dead code in this test-only view.
#[cfg(not(feature = "db-postgres"))]
#[allow(dead_code)]
#[path = "config_postgres.rs"]
mod pg;
#[cfg(feature = "db-postgres")]
use crate::config as pg;

#[cfg(test)]
mod tests {
    use super::pg::db_format_sql;

    // Convenience: rewrite and return the placeholder-numbered string.
    fn fmt(s: &str) -> String {
        db_format_sql(s.to_string())
    }

    #[test]
    fn plain_placeholders_number_sequentially() {
        assert_eq!(
            fmt("SELECT * FROM t WHERE a = ? AND b = ? AND c = ?"),
            "SELECT * FROM t WHERE a = $1 AND b = $2 AND c = $3"
        );
    }

    #[test]
    fn adjacent_placeholders_number_sequentially() {
        assert_eq!(fmt("??"), "$1$2");
        assert_eq!(fmt("(?,?,?)"), "($1,$2,$3)");
    }

    #[test]
    fn question_in_single_quoted_literal_is_not_renumbered() {
        // The `?` inside 'why?' is data, not a placeholder; the trailing `?`
        // is $1.
        assert_eq!(
            fmt("SELECT * FROM t WHERE note = 'why?' AND id = ?"),
            "SELECT * FROM t WHERE note = 'why?' AND id = $1"
        );
    }

    #[test]
    fn question_in_double_quoted_identifier_is_not_renumbered() {
        assert_eq!(
            fmt(r#"SELECT "col?" FROM t WHERE id = ?"#),
            r#"SELECT "col?" FROM t WHERE id = $1"#
        );
    }

    #[test]
    fn doubled_single_quote_is_an_escaped_quote_not_a_terminator() {
        // '' is an embedded quote: the literal spans the whole `'a''?''b'`, so
        // its inner `?` stays literal and the real placeholder is $1.
        assert_eq!(fmt("SELECT 'a''?''b' , ?"), "SELECT 'a''?''b' , $1");
    }

    #[test]
    fn doubled_double_quote_is_an_escaped_quote_not_a_terminator() {
        assert_eq!(fmt(r#"SELECT "a""?""b" , ?"#), r#"SELECT "a""?""b" , $1"#);
    }

    #[test]
    fn empty_dollar_quote_tag_spans_its_body() {
        // `$$…$$` (empty tag): the `?` inside is literal, the outer `?` is $1.
        assert_eq!(fmt("SELECT $$why?$$ , ?"), "SELECT $$why?$$ , $1");
    }

    #[test]
    fn named_dollar_quote_tag_spans_its_body() {
        assert_eq!(
            fmt("SELECT $tag$why?$tag$ , ?"),
            "SELECT $tag$why?$tag$ , $1"
        );
    }

    #[test]
    fn dollar_quote_with_digit_in_tag_after_first_char() {
        // A tag char may be a digit after the first position (`t1`).
        assert_eq!(fmt("SELECT $t1$why?$t1$ , ?"), "SELECT $t1$why?$t1$ , $1");
    }

    #[test]
    fn dollar_quote_inner_prefix_tag_does_not_close_early() {
        // The closer must be the FULL `$ab$`; an inner `$a$` that is a prefix of
        // the tag must NOT terminate the span. The `?` between them is literal.
        assert_eq!(fmt("SELECT $ab$x$a$?$ab$ , ?"), "SELECT $ab$x$a$?$ab$ , $1");
    }

    #[test]
    fn bare_dollar_not_opening_a_tag_is_copied_and_following_question_numbers() {
        // `$ ` is not a dollar-quote opener (space is not a tag char and there
        // is no closing `$`), so it is copied verbatim and the `?` after is $1.
        assert_eq!(fmt("cost $ ?"), "cost $ $1");
        // A lone trailing `$` likewise: not an opener.
        assert_eq!(fmt("a$ ?"), "a$ $1");
    }

    #[test]
    fn unterminated_dollar_quote_copies_remainder_verbatim() {
        // No matching `$tag$` closer: the remainder (including its `?`) is
        // copied as-is; no placeholder is emitted for the swallowed `?`.
        assert_eq!(fmt("SELECT $tag$why? and ?"), "SELECT $tag$why? and ?");
    }

    #[test]
    fn line_comment_to_end_of_line_is_skipped() {
        // A `?` after `--` on the same line is literal; the `?` on the next
        // line is $1.
        assert_eq!(
            fmt("SELECT 1 -- why? note\n WHERE id = ?"),
            "SELECT 1 -- why? note\n WHERE id = $1"
        );
    }

    #[test]
    fn line_comment_running_to_end_of_input_is_skipped() {
        // `--` with no trailing newline consumes to EOF; the inner `?` stays
        // literal and no placeholder is emitted.
        assert_eq!(fmt("SELECT 1 -- trailing ?"), "SELECT 1 -- trailing ?");
    }

    #[test]
    fn block_comment_is_skipped() {
        assert_eq!(
            fmt("SELECT 1 /* why? */ WHERE id = ?"),
            "SELECT 1 /* why? */ WHERE id = $1"
        );
    }

    #[test]
    fn nested_block_comment_is_skipped_to_the_outer_close() {
        // Postgres nests block comments: the span must close only at the outer
        // `*/`, so the `?` between the inner and outer closers is still literal.
        assert_eq!(
            fmt("SELECT 1 /* a /* ? */ ? */ WHERE id = ?"),
            "SELECT 1 /* a /* ? */ ? */ WHERE id = $1"
        );
    }

    #[test]
    fn unterminated_block_comment_consumes_the_remainder() {
        // No closing `*/`: the rest is a comment, its `?` stays literal.
        assert_eq!(fmt("SELECT 1 /* why? and ?"), "SELECT 1 /* why? and ?");
    }

    #[test]
    fn cross_span_numbering_from_the_issue() {
        // The canonical mixed-span example: placeholders in ordinary text are
        // $1..$6 in order; every `?` inside a literal / dollar-quote / line
        // comment / block comment is copied verbatim and does NOT advance the
        // counter.
        let input = "? '?' ? $$?$$ ? -- ?\n ? /* ? */ ?";
        assert_eq!(fmt(input), "$1 '?' $2 $$?$$ $3 -- ?\n $4 /* ? */ $5");
    }

    #[test]
    fn multibyte_utf8_text_is_preserved_and_placeholders_still_number() {
        // A non-ASCII codepoint inside a literal must be copied opaquely and
        // must not desync the following placeholder.
        assert_eq!(
            fmt("SELECT 'café?' , ? , 'naïve' , ?"),
            "SELECT 'café?' , $1 , 'naïve' , $2"
        );
    }

    #[test]
    fn like_escape_clause_survives_the_placeholder_rewrite() {
        assert_eq!(
            fmt("SELECT * FROM t WHERE (n LIKE ? ESCAPE '\\')"),
            "SELECT * FROM t WHERE (n LIKE $1 ESCAPE '\\')"
        );
        assert_eq!(
            fmt("SELECT * FROM t WHERE ((n LIKE ? ESCAPE '\\') AND (substr(n, 1, length(?)) = ?))"),
            "SELECT * FROM t WHERE ((n LIKE $1 ESCAPE '\\') AND (substr(n, 1, length($2)) = $3))"
        );
    }

    #[test]
    fn no_placeholders_is_identity() {
        assert_eq!(fmt("SELECT 1"), "SELECT 1");
        assert_eq!(fmt(""), "");
    }

    #[test]
    fn dollar_tag_with_inner_prefix_needs_full_tag_to_close() {
        // A `$ta$` inside a `$tag$...$tag$` body is NOT the closer; only the full
        // `$tag$` ends the span, so the `?` before the real close stays hidden.
        assert_eq!(
            fmt("SELECT $tag$x $ta$ y?$tag$ , ?"),
            "SELECT $tag$x $ta$ y?$tag$ , $1"
        );
    }

    #[test]
    fn dollar_tag_cannot_start_with_a_digit() {
        // `$1$` is not a valid dollar-quote opening tag (a tag may not start
        // with a digit), so the text is ordinary and the later `?` renumbers.
        assert_eq!(fmt("SELECT $1$ , ?"), "SELECT $1$ , $1");
    }

    #[test]
    fn lone_trailing_delimiters_are_ordinary_text() {
        for sql in ["?$", "?-", "?/", "? $é", "?-é", "?/é"] {
            let expected = sql.replacen('?', "$1", 1);
            assert_eq!(fmt(sql), expected, "{sql}");
        }
    }

    #[test]
    fn unterminated_quote_consumes_remainder() {
        assert_eq!(fmt("? 'never closes ?"), "$1 'never closes ?");
        assert_eq!(fmt("? \"never closes ?"), "$1 \"never closes ?");
        assert_eq!(fmt("'"), "'");
    }

    #[test]
    fn escape_string_backslash_quote_keeps_span_open() {
        // In `E'...'` a `\'` is an embedded quote, so the `?` after it is still
        // inside the literal; only the later `?` is a placeholder.
        assert_eq!(fmt(r"SELECT E'it\'s?' , ?"), r"SELECT E'it\'s?' , $1");
        assert_eq!(fmt(r"SELECT e'\\' , ?"), r"SELECT e'\\' , $1");
        assert_eq!(fmt(r"SELECT E'a''b?' , ?"), r"SELECT E'a''b?' , $1");
        assert_eq!(fmt(r"? E'\"), r"$1 E'\");
        assert_eq!(fmt(r"? E'never closes ?"), r"$1 E'never closes ?");
    }

    #[test]
    fn an_identifier_ending_in_e_opens_no_escape_string() {
        // `type'a\'` is the identifier `type` then the standard literal `'a\'`,
        // where a backslash is ordinary text, so the literal closes there.
        assert_eq!(fmt(r"SELECT type'a\' , ?"), r"SELECT type'a\' , $1");
    }

    #[test]
    fn a_dollar_inside_an_identifier_opens_no_dollar_quote() {
        // `a$b$` and `y$b$` are identifiers, not a `$b$...$b$` dollar quote, so
        // both placeholders between and after them renumber.
        assert_eq!(
            fmt("SELECT a$b$ FROM t WHERE x = ? AND y$b$ = ?"),
            "SELECT a$b$ FROM t WHERE x = $1 AND y$b$ = $2"
        );
        assert_eq!(fmt("SELECT é$$a?$$"), "SELECT é$$a$1$$");
    }

    /// Each engine's generated key is the expression its insert returns: `id`
    /// on PostgreSQL.
    #[test]
    fn postgres_insert_key_is_the_id_column() {
        assert_eq!(super::pg::DB_INSERT_KEY_EXPR, "id");
    }

    /// The SQLite selector's generated key is the `rowid`.
    #[cfg(not(feature = "db-postgres"))]
    #[test]
    fn sqlite_insert_key_is_the_rowid() {
        assert_eq!(crate::config::DB_INSERT_KEY_EXPR, "rowid");
    }

    /// The symbols of a key read from a driver query result; no engine defines
    /// one.
    const QUERY_RESULT_KEY_SYMBOLS: [&str; 4] = [
        "db_last_insert_id",
        "DB_USES_RETURNING_ID",
        "last_insert_rowid",
        "last_insert_id",
    ];

    /// The members of `QUERY_RESULT_KEY_SYMBOLS` that `src` names.
    fn query_result_key_symbols(src: &str) -> Vec<&'static str> {
        QUERY_RESULT_KEY_SYMBOLS
            .into_iter()
            .filter(|symbol| src.contains(symbol))
            .collect()
    }

    /// No engine config and no shared kernel reads a key from a query result:
    /// every insert key comes from the one `with_inserted_key` row.
    #[test]
    fn no_source_reads_a_key_from_a_query_result() {
        for (file, src) in [
            ("config.rs", include_str!("config.rs")),
            ("config_postgres.rs", include_str!("config_postgres.rs")),
            ("db.rs", include_str!("db.rs")),
            ("auth.rs", include_str!("auth.rs")),
        ] {
            assert_eq!(query_result_key_symbols(src), Vec::<&str>::new(), "{file}");
        }
    }

    /// Prove the refusal: a re-added stub, or a direct rowid read, is found.
    #[test]
    fn query_result_key_scan_finds_a_planted_stub() {
        assert_eq!(
            query_result_key_symbols("pub fn db_last_insert_id(_: &R) -> i64 { 0 }"),
            vec!["db_last_insert_id", "last_insert_id"]
        );
        assert_eq!(
            query_result_key_symbols("res.last_insert_rowid()"),
            vec!["last_insert_rowid"]
        );
        assert_eq!(
            query_result_key_symbols("pub const DB_USES_RETURNING_ID: bool = true;"),
            vec!["DB_USES_RETURNING_ID"]
        );
    }
}
