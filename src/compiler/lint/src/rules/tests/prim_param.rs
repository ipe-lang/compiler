//! Positive and refusal tests for `prim-param`: the rule fires only on a
//! resolved application of a stdlib entry function to the parameter, never on
//! the parameter's spelling, and is silent without resolution.
//!
//! Each fixture carries the resolver's answers as literal rows over its own
//! text, so a test pins exactly which resolution makes the rule fire.

use ipe_diagnostics::Span;
use ipe_intern::Interner;

use crate::{Finding, LintConfig, Resolution, Resolved, ResolvedNames, SourceModule, run};

const RULE: &str = "prim-param";

/// What one fixture row says an occurrence resolved to.
enum Row {
    /// A declaration `module.name`.
    Decl(&'static [&'static str], &'static str),
    /// A local naming the binder at the `nth` occurrence of `needle`.
    Local(&'static str, usize),
}

/// The span of the `nth` occurrence (from zero) of `needle` in `text`.
fn span_of(text: &str, needle: &str, nth: usize) -> Span {
    let lo = text.match_indices(needle).nth(nth).map_or(0, |(at, _)| at);
    let lo = u32::try_from(lo).unwrap_or(0);
    let hi = lo.saturating_add(u32::try_from(needle.len()).unwrap_or(0));
    Span::new(lo, hi)
}

/// The resolver's answers over `text`: each row resolves the `nth`
/// occurrence of `needle`.
fn names(text: &str, rows: &[(&str, usize, Row)]) -> ResolvedNames {
    ResolvedNames::from_rows(
        text,
        rows.iter().map(|(needle, nth, row)| {
            let resolved = match row {
                Row::Decl(module, name) => Resolved::Decl {
                    module: module.iter().map(|s| (*s).to_owned()).collect(),
                    name: (*name).to_owned(),
                },
                Row::Local(binder, at) => Resolved::Local {
                    binder: span_of(text, binder, *at),
                },
            };
            (span_of(text, needle, *nth), resolved)
        }),
    )
}

/// The `prim-param` findings over `text` linted with `resolution`.
fn findings(text: &str, resolution: Resolution) -> Vec<Finding> {
    let m = SourceModule {
        module: vec!["Main".to_owned()],
        source: text.to_owned(),
        resolution,
    };
    let Ok(report) = run(&[m], &LintConfig::default(), &crate::NeverCancel);
    report
        .findings
        .into_iter()
        .filter(|f| f.rule == RULE)
        .collect()
}

/// The span of the first value's type annotation in `text`.
fn signature_span(text: &str) -> Option<Span> {
    let mut interner = Interner::new();
    let parsed = ipe_parse::parse_module(text, &mut interner).ok()?;
    let value = parsed.values.first()?;
    value.value.type_annotation.as_ref().map(|ann| ann.span)
}

const NET: &[&str] = &["Ipe", "Net"];

/// `connect port = Net.fromInt port`, the parse-inside shape.
const PARSE_INSIDE: &str = "module Main exposing (connect)\n\nimport Ipe.Net as Net\n\n\
                            connect : Int -> String\nconnect port =\n    Net.fromInt port\n";

/// The resolver's answers for [`PARSE_INSIDE`].
fn parse_inside_names() -> ResolvedNames {
    names(
        PARSE_INSIDE,
        &[
            ("Net.fromInt", 0, Row::Decl(NET, "fromInt")),
            ("port", 0, Row::Local("port", 0)),
            ("port", 1, Row::Local("port", 0)),
        ],
    )
}

/// Assert `found` is exactly one finding over the signature of `text`, and
/// return its message.
fn sole_message(text: &str, found: &[Finding]) -> String {
    assert_eq!(found.len(), 1, "exactly one finding, got {found:?}");
    let Some(finding) = found.first() else {
        return String::new();
    };
    assert_eq!(Some(finding.span), signature_span(text), "{finding:?}");
    assert!(
        finding.fix.is_none(),
        "`prim-param` is advisory: {finding:?}"
    );
    finding.message.clone()
}

#[test]
fn prim_param_fires_on_a_parse_inside() {
    let found = findings(PARSE_INSIDE, Resolution::Resolved(parse_inside_names()));
    let message = sole_message(PARSE_INSIDE, &found);
    assert!(message.contains("`Ipe.Net.fromInt`"), "{message}");
    assert!(message.contains("`Ipe.Net.Port`"), "{message}");
    assert!(message.contains("`port`"), "{message}");
}

#[test]
fn prim_param_fires_through_either_pipe() {
    for body in ["port |> Net.fromInt", "Net.fromInt <| port"] {
        let text = format!(
            "module Main exposing (connect)\n\nimport Ipe.Net as Net\n\n\
             connect : Int -> String\nconnect port =\n    {body}\n"
        );
        let resolved = names(
            &text,
            &[
                ("Net.fromInt", 0, Row::Decl(NET, "fromInt")),
                ("port", 0, Row::Local("port", 0)),
                ("port", 1, Row::Local("port", 0)),
            ],
        );
        let found = findings(&text, Resolution::Resolved(resolved));
        let message = sole_message(&text, &found);
        assert!(message.contains("`Ipe.Net.fromInt`"), "{body}: {message}");
    }
}

#[test]
fn prim_param_names_the_unit_seen() {
    let text = "module Main exposing (wait)\n\nimport Ipe.Duration as Duration\n\n\
                wait : Int -> String\nwait count =\n    Duration.seconds count\n";
    let resolved = names(
        text,
        &[
            (
                "Duration.seconds",
                0,
                Row::Decl(&["Ipe", "Duration"], "seconds"),
            ),
            ("count", 0, Row::Local("count", 0)),
            ("count", 1, Row::Local("count", 0)),
        ],
    );
    let found = findings(text, Resolution::Resolved(resolved));
    let message = sole_message(text, &found);
    assert!(message.contains("`Ipe.Duration.seconds`"), "{message}");
    assert!(message.contains("`Duration`"), "{message}");
    assert!(!message.contains("millis"), "{message}");
}

#[test]
fn prim_param_is_silent_without_resolution() {
    assert_eq!(findings(PARSE_INSIDE, Resolution::Unresolved), Vec::new());
}

#[test]
fn prim_param_is_silent_when_the_text_changed() {
    let changed = format!("{PARSE_INSIDE}\n");
    let found = findings(&changed, Resolution::Resolved(parse_inside_names()));
    assert_eq!(found, Vec::new());
}

#[test]
fn prim_param_ignores_a_url_path_named_path() {
    let text = "module Main exposing (route)\n\nimport Ipe.String as String\n\n\
                route : String -> String\nroute path =\n    String.append \"/\" path\n";
    let resolved = names(
        text,
        &[
            ("String.append", 0, Row::Decl(&["Ipe", "String"], "append")),
            ("path", 0, Row::Local("path", 0)),
            ("path", 1, Row::Local("path", 0)),
        ],
    );
    assert_eq!(findings(text, Resolution::Resolved(resolved)), Vec::new());
}

#[test]
fn prim_param_ignores_a_day_count_named_interval() {
    let text = "module Main exposing (every)\n\nimport Ipe.Duration as Duration\n\n\
                every : Int -> String\nevery interval =\n    Duration.seconds (interval * 86400)\n";
    let resolved = names(
        text,
        &[
            (
                "Duration.seconds",
                0,
                Row::Decl(&["Ipe", "Duration"], "seconds"),
            ),
            ("interval", 0, Row::Local("interval", 0)),
            ("interval", 1, Row::Local("interval", 0)),
        ],
    );
    assert_eq!(findings(text, Resolution::Resolved(resolved)), Vec::new());
}

#[test]
fn prim_param_ignores_a_parameter_also_used_raw() {
    let text = "module Main exposing (connect)\n\nimport Ipe.Net as Net\n\n\
                connect : Int -> String\nconnect port =\n    ( Net.fromInt port, port )\n";
    let resolved = names(
        text,
        &[
            ("Net.fromInt", 0, Row::Decl(NET, "fromInt")),
            ("port", 0, Row::Local("port", 0)),
            ("port", 1, Row::Local("port", 0)),
            ("port", 2, Row::Local("port", 0)),
        ],
    );
    assert_eq!(findings(text, Resolution::Resolved(resolved)), Vec::new());
}

#[test]
fn prim_param_ignores_a_shadowed_name() {
    let text = "module Main exposing (connect)\n\nimport Ipe.Net as Net\n\n\
                connect : Int -> String\nconnect port =\n    let\n        port = 80\n    in\n    \
                Net.fromInt port\n";
    let resolved = names(
        text,
        &[
            ("Net.fromInt", 0, Row::Decl(NET, "fromInt")),
            ("port", 0, Row::Local("port", 0)),
            ("port", 1, Row::Local("port", 1)),
            ("port", 2, Row::Local("port", 1)),
        ],
    );
    assert_eq!(findings(text, Resolution::Resolved(resolved)), Vec::new());
}

#[test]
fn prim_param_ignores_a_local_function_spelled_like_an_entry() {
    let text = "module Main exposing (connect)\n\nimport Net\n\n\
                connect : Int -> String\nconnect port =\n    Net.fromInt port\n";
    let resolved = names(
        text,
        &[
            ("Net.fromInt", 0, Row::Decl(&["Net"], "fromInt")),
            ("port", 0, Row::Local("port", 0)),
            ("port", 1, Row::Local("port", 0)),
        ],
    );
    assert_eq!(findings(text, Resolution::Resolved(resolved)), Vec::new());
}
