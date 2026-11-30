//! `prim-param` — an exported signature takes a bare primitive at an API edge
//! where a domain newtype fits.
//!
//! `connect : String -> Int -> Task Error Conn` is perfectly sound — the type
//! checker must accept it. Whether *this* `Int` is a port that should be `Port`
//! is contextual and heuristic, which is exactly why it is a lint, not a
//! compiler error. The heuristic is deliberately conservative (false positives
//! erode trust faster than misses): it fires only when a parameter's NAME, at an
//! EXPORTED binding, matches a curated (name → newtype) pair AND the annotated
//! type is the bare primitive that newtype wraps.
//!
//! The finding is advisory: the remedy changes an exported signature and makes
//! every caller handle a fallible parse, a design decision no mechanical edit
//! can make.

use crate::finding::Finding;
use crate::rules::{self, Ctx};

/// One curated correspondence: a parameter-name token, the bare primitive it
/// is typically (mis)typed as, the newtype that fits, and the parse to reach it.
struct Domain {
    /// A lower-cased whole-token name that signals the domain (`port`). Matched
    /// against a tokenized parameter name, never as a raw substring.
    name_hint: &'static str,
    /// The bare primitive constructor the parameter is annotated with (`Int`).
    bare: &'static str,
    /// The fully-qualified newtype that fits (`Ipe.Net.Port`).
    newtype: &'static str,
    /// The parse-at-the-edge constructor (`Port.fromInt`).
    parse: &'static str,
}

/// The curated table, seeded from the stdlib newtypes that exist today. Kept
/// small and specific — every entry names a real newtype with a real parser.
/// Each entry has been verified against the stdlib source before being added:
/// a domain is only added when a newtype AND a parse constructor both exist.
const DOMAINS: &[Domain] = &[
    Domain {
        name_hint: "port",
        bare: "Int",
        newtype: "Ipe.Net.Port",
        parse: "Port.fromInt",
    },
    Domain {
        name_hint: "url",
        bare: "String",
        newtype: "Ipe.Url.Url",
        parse: "Url.fromString",
    },
    Domain {
        name_hint: "href",
        bare: "String",
        newtype: "Ipe.Url.Url",
        parse: "Url.fromString",
    },
    // `email`/`emailAddress` — `Ipe.Email.EmailAddress` with `Email.parseAddress`.
    // Verified: `Ipe.Email` exports `EmailAddress` and `parseAddress : String ->
    // Maybe EmailAddress`.
    Domain {
        name_hint: "email",
        bare: "String",
        newtype: "Ipe.Email.EmailAddress",
        parse: "Email.parseAddress",
    },
    // `path`/`filePath` — `Ipe.Path.Path` with `Path.fromString`.
    // Verified: `Ipe.Path` exports `Path` and `fromString : String ->
    // Result Error Path`.
    Domain {
        name_hint: "path",
        bare: "String",
        newtype: "Ipe.Path.Path",
        parse: "Path.fromString",
    },
    Domain {
        name_hint: "filepath",
        bare: "String",
        newtype: "Ipe.Path.Path",
        parse: "Path.fromString",
    },
    // `timeout`/`delay`/`interval`/`ttl`/`duration` — `Ipe.Duration.Duration`
    // with `Duration.millis` as the most general constructor.
    // Verified: `Ipe.Duration` exports `Duration` and `millis : Int -> Duration`.
    Domain {
        name_hint: "timeout",
        bare: "Int",
        newtype: "Ipe.Duration.Duration",
        parse: "Duration.millis",
    },
    Domain {
        name_hint: "delay",
        bare: "Int",
        newtype: "Ipe.Duration.Duration",
        parse: "Duration.millis",
    },
    Domain {
        name_hint: "interval",
        bare: "Int",
        newtype: "Ipe.Duration.Duration",
        parse: "Duration.millis",
    },
    Domain {
        name_hint: "ttl",
        bare: "Int",
        newtype: "Ipe.Duration.Duration",
        parse: "Duration.millis",
    },
    Domain {
        name_hint: "duration",
        bare: "Int",
        newtype: "Ipe.Duration.Duration",
        parse: "Duration.millis",
    },
    // `imageTarget`/`mediaSrc`/`mediaTarget` — `Ipe.Ui.MediaTarget` with
    // `Ui.imageSrc`. Verified: `Ipe.Ui` exports `MediaTarget` and
    // `imageSrc : String -> Result Error MediaTarget`.
    // NOTE: bare `src` is NOT added — see the comment below.
    Domain {
        name_hint: "imagetarget",
        bare: "String",
        newtype: "Ipe.Ui.MediaTarget",
        parse: "Ui.imageSrc",
    },
    Domain {
        name_hint: "mediasrc",
        bare: "String",
        newtype: "Ipe.Ui.MediaTarget",
        parse: "Ui.imageSrc",
    },
    Domain {
        name_hint: "mediatarget",
        bare: "String",
        newtype: "Ipe.Ui.MediaTarget",
        parse: "Ui.imageSrc",
    },
    // A media `src` is deliberately NOT a domain here. Unlike `url`/`href`, the
    // name `src` is overloaded — it reads equally as a media source (an
    // `Ipe.Ui.MediaTarget` fetch sink) or as source text (a parser input
    // `String`, e.g. `Parser.run parser src`). A name-only heuristic cannot
    // tell them apart, so steering every `src : String` to `MediaTarget` would
    // misfire on legitimate source-text params — the false positive this rule's
    // conservative contract forbids. The media-`src` boundary is instead closed
    // in the type surface (`Html.Attributes.src`/`Ui.image` take a `MediaTarget`,
    // never a bare `String`).
    //
    // `data`/`payload`/`body` for `Bytes` — `Ipe.Bytes.Bytes` with
    // `Bytes.fromString`. Verified: `Ipe.Bytes` exports `Bytes` and
    // `fromString : String -> Bytes`.
    Domain {
        name_hint: "payload",
        bare: "String",
        newtype: "Ipe.Bytes.Bytes",
        parse: "Bytes.fromString",
    },
];

pub fn check(ctx: &Ctx) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (value, ann) in rules::annotated_values(ctx) {
        if !rules::is_exported(ctx, value.value.name.value) {
            continue;
        }
        let (params, _ret) = rules::flatten_arrow(&ann.value);
        // Parameter names come from the binding's argument patterns; a param
        // without a plain-variable pattern (a wildcard, a destructure) carries no
        // name to match on and is skipped.
        for (idx, param_ty) in params.iter().enumerate() {
            let Some(param_name) = nth_param_name(ctx, value, idx) else {
                continue;
            };
            let Some(bare) = rules::con_head_name(ctx, param_ty) else {
                continue;
            };
            let tokens = tokenize_name(param_name);
            let head = head_noun(&tokens);
            for domain in DOMAINS {
                if bare == domain.bare && head == Some(domain.name_hint) {
                    let name = ctx.text(value.value.name.value);
                    findings.push(ctx.advisory(
                        "prim-param",
                        ann.span,
                        format!(
                            "exported `{name}` takes a bare `{bare}` for `{param_name}` where \
                             `{}` fits",
                            domain.newtype
                        ),
                        vec![
                            format!(
                                "`{}` makes an invalid `{param_name}` unrepresentable; parse at \
                                 the edge with `{}`",
                                domain.newtype, domain.parse
                            ),
                            "suppress: `-- ipe-lint: allow prim-param`".to_owned(),
                        ],
                    ));
                    break;
                }
            }
        }
    }
    findings
}

/// Split a parameter name into lower-cased segments on token boundaries, so a
/// `name_hint` is matched against a whole token (the head noun, via
/// [`head_noun`]), never a raw substring — `ttl` must not match inside
/// `throttle`. Boundaries: `_`, a camelCase hump (lower→upper), a letter↔digit
/// transition, and the end of an acronym run (`HTTPTimeout` → `HTTP` |
/// `Timeout`, so the fused acronym does not swallow the `timeout` hint). Total
/// and bounded — one linear pass, no panic on empty, all-digit, or unicode names.
///
/// `httpTimeout` → [`http`, `timeout`]; `read_ttl` → [`read`, `ttl`];
/// `HTTPTimeout` → [`http`, `timeout`]; `readTtl2` → [`read`, `ttl`, `2`].
fn tokenize_name(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '_' {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        let boundary = match (i.checked_sub(1).and_then(|j| chars.get(j).copied()), ch) {
            (Some(p), _) => {
                // camelCase hump (lower→upper), letter↔digit, or the end of an
                // acronym run: an UPPER preceded by an UPPER but followed by a
                // lower starts a new word (`HTTPTimeout` → `HTTP` | `Timeout`),
                // so a fused acronym does not swallow the next word's hint.
                (p.is_ascii_lowercase() && ch.is_ascii_uppercase())
                    || (p.is_ascii_alphabetic() && ch.is_ascii_digit())
                    || (p.is_ascii_digit() && ch.is_ascii_alphabetic())
                    || (p.is_ascii_uppercase()
                        && ch.is_ascii_uppercase()
                        && chars.get(i + 1).is_some_and(char::is_ascii_lowercase))
            }
            (None, _) => false,
        };
        if boundary && !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
        current.extend(ch.to_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// The head-noun token of a parameter name: the last token that is not a pure
/// numeric suffix. A domain hint matches only the head, so `userEmail`/`readTtl`
/// (head `email`/`ttl`) flag but `emailBody`/`pathSegment` (head `body`/`segment`
/// — the value is a body/segment, not an email/path) do not. A trailing numeric
/// disambiguator (`readTtl2`) is skipped so it does not mask the real head.
fn head_noun(tokens: &[String]) -> Option<&str> {
    tokens
        .iter()
        .rev()
        .find(|t| !t.bytes().all(|b| b.is_ascii_digit()))
        .map(String::as_str)
}

/// The name of the `idx`-th parameter of `value`, when that parameter is a plain
/// variable pattern. A wildcard or destructuring pattern yields `None`.
fn nth_param_name<'a>(
    ctx: &'a Ctx,
    value: &ipe_diagnostics::Located<ipe_syntax::Value>,
    idx: usize,
) -> Option<&'a str> {
    use ipe_syntax::Pattern_;
    match value.value.patterns.get(idx).map(|p| &p.value) {
        Some(Pattern_::PVar(sym)) => Some(ctx.text(*sym)),
        _ => None,
    }
}
