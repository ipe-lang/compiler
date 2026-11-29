//! `Store.ipe`'s SQL value-keyword list is exactly the runtime's.
//!
//! The runtime identifier gate `SqlIdent::parse` refuses a segment spelled as
//! one of `SQL_VALUE_KEYWORDS` (`runtime/rust/src/db.rs`), and the Store's
//! `validSqlIdent` / `validSqlIdentPlain` refuse the words of
//! `sqlValueKeywords` (`stdlib/Ipe/Db/Store.ipe`). The `.ipe` mirror cannot
//! import the Rust const, so this scan reads each with its own language's
//! parser (`syn` for the runtime, the compiler's `ipe_parse::parse_module` for
//! the stdlib) and asserts the two lists are equal, in order. Both gates fold
//! ASCII case before comparing, so every word is lower case and listed once.

use ipe_intern::Interner;
use ipe_syntax::Expr_;

/// The runtime source holding `SQL_VALUE_KEYWORDS`.
const RUNTIME_DB_RS: &str = include_str!("../../../runtime/rust/src/db.rs");

/// The stdlib source holding `sqlValueKeywords`.
const STORE_IPE: &str = include_str!("../../../stdlib/Ipe/Db/Store.ipe");

/// The runtime const the scan reads.
const RUNTIME_CONST: &str = "SQL_VALUE_KEYWORDS";

/// The Store value the scan reads.
const STORE_VALUE: &str = "sqlValueKeywords";

/// Why a source does not yield a keyword list the scan can trust.
#[derive(Debug, PartialEq, Eq)]
enum ScanRefusal {
    /// The source does not parse.
    Unparsable,
    /// The list is declared this many times, not once.
    DeclCount(usize),
    /// The declaration's body is not a list or array literal.
    NotAList,
    /// An element of the list is not a plain string literal.
    NotALiteral,
    /// The list is empty.
    Empty,
}

/// `list`, refused when it holds no word.
fn non_empty(list: Vec<String>) -> Result<Vec<String>, ScanRefusal> {
    if list.is_empty() {
        Err(ScanRefusal::Empty)
    } else {
        Ok(list)
    }
}

/// The words of the one top-level `const SQL_VALUE_KEYWORDS` array in `src`.
fn runtime_keywords(src: &str) -> Result<Vec<String>, ScanRefusal> {
    let file = syn::parse_file(src).map_err(|_| ScanRefusal::Unparsable)?;
    let decls: Vec<&syn::ItemConst> = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Const(decl) if decl.ident == RUNTIME_CONST => Some(decl),
            _ => None,
        })
        .collect();
    let [decl] = decls.as_slice() else {
        return Err(ScanRefusal::DeclCount(decls.len()));
    };
    let syn::Expr::Array(array) = decl.expr.as_ref() else {
        return Err(ScanRefusal::NotAList);
    };
    let words = array
        .elems
        .iter()
        .map(|elem| match elem {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) => Ok(text.value()),
            _ => Err(ScanRefusal::NotALiteral),
        })
        .collect::<Result<Vec<_>, _>>()?;
    non_empty(words)
}

/// The words of the one argument-free `sqlValueKeywords` list in `src`.
fn store_keywords(src: &str) -> Result<Vec<String>, ScanRefusal> {
    let mut interner = Interner::new();
    let module =
        ipe_parse::parse_module(src, &mut interner).map_err(|_| ScanRefusal::Unparsable)?;
    let decls: Vec<&ipe_syntax::Value> = module
        .values
        .iter()
        .map(|value| &value.value)
        .filter(|value| interner.resolve(value.name.value) == Some(STORE_VALUE))
        .collect();
    let [decl] = decls.as_slice() else {
        return Err(ScanRefusal::DeclCount(decls.len()));
    };
    let Expr_::List(items) = &decl.body.value else {
        return Err(ScanRefusal::NotAList);
    };
    if !decl.patterns.is_empty() {
        return Err(ScanRefusal::NotAList);
    }
    let words = items
        .iter()
        .map(|item| match &item.value {
            Expr_::Str(text) => Ok(text.clone()),
            _ => Err(ScanRefusal::NotALiteral),
        })
        .collect::<Result<Vec<_>, _>>()?;
    non_empty(words)
}

/// The Store mirror lists the runtime's value keywords, in order, each lower
/// case and listed once.
#[test]
fn store_value_keywords_mirror_the_runtime() {
    let runtime = runtime_keywords(RUNTIME_DB_RS);
    let store = store_keywords(STORE_IPE);
    assert!(runtime.is_ok(), "{runtime:?}");
    assert_eq!(runtime, store);
    let words = runtime.unwrap_or_default();
    for (at, word) in words.iter().enumerate() {
        assert_eq!(
            *word,
            word.to_ascii_lowercase(),
            "{word:?} is not lower case"
        );
        assert!(
            !words.iter().take(at).any(|earlier| earlier == word),
            "{word:?} is listed twice"
        );
    }
}

/// Prove the refusal: a dropped word, a non-literal element and a missing or
/// repeated declaration each fail the scan.
#[test]
fn value_keyword_scan_refuses_drift() {
    let runtime = runtime_keywords(RUNTIME_DB_RS).unwrap_or_default();
    let store = |body: &str| format!("module M exposing (x)\n\n{STORE_VALUE} =\n    {body}\n");
    let dropped = store("[ \"user\", \"null\" ]");
    assert_eq!(
        store_keywords(&dropped),
        Ok(vec!["user".to_owned(), "null".to_owned()])
    );
    assert_ne!(store_keywords(&dropped).unwrap_or_default(), runtime);
    assert_eq!(
        store_keywords(&store("[ \"user\", other ]")),
        Err(ScanRefusal::NotALiteral)
    );
    assert_eq!(
        store_keywords(&store("List.map String.toLower [ \"user\" ]")),
        Err(ScanRefusal::NotAList)
    );
    assert_eq!(store_keywords(&store("[]")), Err(ScanRefusal::Empty));
    assert_eq!(
        store_keywords("module M exposing (x)\n\nx =\n    1\n"),
        Err(ScanRefusal::DeclCount(0))
    );

    let rust = |body: &str| format!("pub(crate) const {RUNTIME_CONST}: [&str; 2] = {body};\n");
    assert_eq!(
        runtime_keywords(&rust("[\"user\", NULL]")),
        Err(ScanRefusal::NotALiteral)
    );
    assert_eq!(
        runtime_keywords(&format!(
            "{}{}",
            rust("[\"a\", \"b\"]"),
            rust("[\"a\", \"b\"]")
        )),
        Err(ScanRefusal::DeclCount(2))
    );
    assert_eq!(
        runtime_keywords("fn f() {}\n"),
        Err(ScanRefusal::DeclCount(0))
    );
}
