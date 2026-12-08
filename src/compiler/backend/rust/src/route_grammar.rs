//! The route grammar the runtime enforces at startup, applied to literal paths
//! at `ipe` time.
//!
//! A literal `Web.route` pattern is judged by the runtime's own
//! `RoutePattern::parse_located` and a literal `Server.*` path by its own
//! `ServerPattern::parse_located`, the parsers the runtime runs on the same
//! text at startup, so a literal `ipe` accepts is one the runtime accepts. This
//! module holds no grammar: it maps each runtime refusal, with the segment it
//! names, onto the IPE-L0156 `RoutePatternDefect`.
//!
//! - A `Server.api` spec is split by the runtime's `api_spec_split`, and its
//!   method, when it names one, must be one the runtime's
//!   `EndpointMethod::parse` admits.
//! - A `Server.static` or `Server.mountApp` prefix is a string literal parsed
//!   by the runtime's `MountBase::parse`, and no two mounts of one literal
//!   `Server.listen` list share a prefix.

use std::collections::HashSet;

use ipe_diagnostics::terminal::is_display_hazard;
use ipe_diagnostics::{
    DResult, Diagnostic, LowerError, MountPrefixFault, QuotedByte, RoutePatternDefect, Span,
};
use ipe_ir::{Callee, Expr, KernelFn};

use crate::kernel_walk::KernelSite;
use ipe_runtime_rust::encoding::{
    DecodeRefusal, EncodeRefusal, EndpointMethod, MAX_MOUNT_BASE_LEN, MountBase, MountBaseRefusal,
    ParamNameRefusal, PatternSeg, RoutePattern, RouteSegmentRefusal, SegmentSpan, ServerPattern,
    ServerPatternRefusal, api_spec_split,
};

/// How many characters of an offending name or segment a diagnostic quotes.
const EXCERPT_CHARS: usize = 64;

/// A bounded, visibly escaped quote of `raw` for a diagnostic: control and
/// format characters are escaped, and text past [`EXCERPT_CHARS`] is elided.
pub fn excerpt(raw: &str) -> Box<str> {
    let mut out = String::new();
    let mut chars = raw.chars();
    for c in chars.by_ref().take(EXCERPT_CHARS) {
        if is_display_hazard(c) {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    if chars.next().is_some() {
        out.push('…');
    }
    out.into_boxed_str()
}

/// The defect a runtime segment refusal names, quoting the refused segment
/// of `pattern` that `segment` locates (the whole pattern when none is
/// located).
fn segment_defect(
    pattern: &str,
    segment: Option<SegmentSpan>,
    refusal: RouteSegmentRefusal,
) -> RoutePatternDefect {
    let text = segment
        .and_then(|span| span.text(pattern))
        .unwrap_or(pattern);
    match refusal {
        RouteSegmentRefusal::Decode(DecodeRefusal::MalformedEscape { at }) => {
            RoutePatternDefect::MalformedEscape {
                segment: excerpt(text),
                at: QuotedByte::new(at.get()),
            }
        }
        RouteSegmentRefusal::Decode(DecodeRefusal::InvalidUtf8 { at }) => {
            RoutePatternDefect::InvalidUtf8 {
                segment: excerpt(text),
                at: QuotedByte::new(at.get()),
            }
        }
        RouteSegmentRefusal::Decode(DecodeRefusal::TooLong { cap }) => {
            RoutePatternDefect::TooLong { cap: cap.get() }
        }
        RouteSegmentRefusal::ParamName(ParamNameRefusal::Empty) => RoutePatternDefect::ParamEmpty,
        RouteSegmentRefusal::ParamName(ParamNameRefusal::NotIdentifier { at }) => {
            RoutePatternDefect::ParamNotIdentifier {
                name: excerpt(text.strip_prefix(':').unwrap_or(text)),
                at: QuotedByte::new(at.get()),
            }
        }
        RouteSegmentRefusal::ParamName(ParamNameRefusal::Duplicate { name }) => {
            RoutePatternDefect::ParamDuplicate {
                name: excerpt(name.as_str()),
            }
        }
        RouteSegmentRefusal::CatchAll => RoutePatternDefect::CatchAll {
            segment: excerpt(text),
        },
        RouteSegmentRefusal::MidSegmentSigil { at } => RoutePatternDefect::MidSegmentSigil {
            segment: excerpt(text),
            at: QuotedByte::new(at.get()),
        },
    }
}

/// Check a literal `Web.route` pattern with the runtime's `RoutePattern`
/// parser.
///
/// # Errors
///
/// The defect of the runtime's refusal.
pub fn web_route_pattern(pattern: &str) -> Result<(), RoutePatternDefect> {
    web_route_segments(pattern).map(drop)
}

/// One segment of a `Web.route` pattern, as the runtime matches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentShape {
    /// A `:name` parameter: matches any one segment its field type parses.
    Param,
    /// A literal segment, held percent-decoded.
    Literal(String),
}

/// Parse a literal `Web.route` pattern with the runtime's `RoutePattern`
/// parser into the segments it matches. A root pattern (`/`, or empty) has no
/// segments.
///
/// # Errors
///
/// As [`web_route_pattern`].
pub fn web_route_segments(pattern: &str) -> Result<Vec<SegmentShape>, RoutePatternDefect> {
    let parsed = RoutePattern::parse_located(pattern)
        .map_err(|located| segment_defect(pattern, located.segment, located.refusal))?;
    Ok(parsed
        .segments()
        .iter()
        .map(|seg| match seg {
            PatternSeg::Param(_) => SegmentShape::Param,
            PatternSeg::Literal(text) => SegmentShape::Literal(text.clone()),
        })
        .collect())
}

/// Check a literal `Server.*` route path with the runtime's `ServerPattern`
/// parser.
///
/// # Errors
///
/// The defect of the runtime's refusal.
pub fn server_route_path(path: &str) -> Result<(), RoutePatternDefect> {
    ServerPattern::parse_located(path)
        .map(drop)
        .map_err(|located| match located.refusal {
            ServerPatternRefusal::NotAbsolute => RoutePatternDefect::NotAbsolute,
            ServerPatternRefusal::Segment(refusal) => {
                segment_defect(path, located.segment, refusal)
            }
            ServerPatternRefusal::TooManyParams { cap } => {
                RoutePatternDefect::TooManyParams { cap }
            }
            ServerPatternRefusal::Render(EncodeRefusal::TooLong { cap }) => {
                RoutePatternDefect::TooLong { cap: cap.get() }
            }
            ServerPatternRefusal::Render(EncodeRefusal::Empty | EncodeRefusal::Dot) => {
                RoutePatternDefect::UnrenderableLiteral {
                    segment: excerpt(path),
                }
            }
        })
}

/// Check a literal `Server.api` spec, split by the runtime's
/// `api_spec_split`: its method against the runtime's method grammar, then
/// its path as a `Server.*` route path.
///
/// # Errors
///
/// `UnknownMethod` for a method the server does not serve, else the defect
/// of [`server_route_path`].
pub fn server_api_spec(spec: &str) -> Result<(), RoutePatternDefect> {
    let (method, path) = api_spec_split(spec);
    if let Some(method) = method
        && EndpointMethod::parse(method).is_none()
    {
        return Err(RoutePatternDefect::UnknownMethod {
            method: excerpt(method),
        });
    }
    server_route_path(path)
}

/// Turn a grammar verdict for a literal path passed to `call` into the
/// IPE-L0156 refusal.
///
/// # Errors
///
/// `LowerError::RoutePatternMalformed` carrying the defect.
pub fn refuse_malformed(call: &str, verdict: Result<(), RoutePatternDefect>) -> DResult<()> {
    verdict.map_err(|defect| Diagnostic::Lower {
        span: Span::DUMMY,
        msg: LowerError::RoutePatternMalformed {
            call: call.into(),
            defect,
        },
    })
}

/// The mount-base rule `refusal` names.
const fn mount_fault(refusal: &MountBaseRefusal) -> MountPrefixFault {
    match refusal {
        MountBaseRefusal::TooLong { .. } => MountPrefixFault::TooLong {
            cap: MAX_MOUNT_BASE_LEN,
        },
        MountBaseRefusal::NoLeadingSlash => MountPrefixFault::NotAbsolute,
        MountBaseRefusal::TrailingSlash => MountPrefixFault::TrailingSlash,
        MountBaseRefusal::EmptySegment => MountPrefixFault::EmptySegment,
        MountBaseRefusal::DotSegment => MountPrefixFault::DotSegment,
        MountBaseRefusal::Reserved { byte } => MountPrefixFault::Reserved { byte: *byte },
    }
}

/// Parse a literal `Server.static` or `Server.mountApp` prefix with the
/// runtime's mount-base parser.
///
/// # Errors
///
/// `MountPrefix` naming the rule the prefix breaks.
pub fn mount_prefix(prefix: &str) -> Result<MountBase, RoutePatternDefect> {
    MountBase::parse(prefix).map_err(|refusal| RoutePatternDefect::MountPrefix {
        prefix: excerpt(prefix),
        fault: mount_fault(&refusal),
    })
}

/// Refuse a literal `Server.listen` route list in which two mounts serve one
/// prefix.
fn refuse_duplicate_mounts(routes: &[Expr]) -> DResult<()> {
    let mut seen: HashSet<MountBase> = HashSet::new();
    for route in routes {
        if let Expr::Call {
            callee: Callee::Kernel(k),
            args,
            ..
        } = route
            && matches!(route_path_of(*k), Some(RoutePath::Mount))
            && let Some(Expr::Str(lit)) = args.first()
            && let Ok(base) = MountBase::parse(lit)
            && !seen.insert(base)
        {
            return refuse_malformed(
                "Server.listen",
                Err(RoutePatternDefect::MountPrefixDuplicate {
                    prefix: excerpt(lit),
                }),
            );
        }
    }
    Ok(())
}

/// The grammar a route kernel holds its first (path) argument to.
#[derive(Clone, Copy)]
enum RoutePath {
    /// A `Web.route` pattern.
    Web,
    /// A `Server.*` route path.
    Server,
    /// A `Server.api` spec, whose path follows an optional method.
    ServerApi,
    /// A `Server.static` or `Server.mountApp` prefix: a literal mount base.
    Mount,
}

/// The path grammar of `k`'s first argument, or `None` for a kernel that
/// takes no route path.
const fn route_path_of(k: KernelFn) -> Option<RoutePath> {
    match k {
        KernelFn::WebRoute => Some(RoutePath::Web),
        KernelFn::ServerApi => Some(RoutePath::ServerApi),
        KernelFn::ServerGet
        | KernelFn::ServerPost
        | KernelFn::ServerPut
        | KernelFn::ServerDelete
        | KernelFn::ServerAny
        | KernelFn::ServerGetAuthed
        | KernelFn::ServerPostAuthed
        | KernelFn::ServerPutAuthed
        | KernelFn::ServerDeleteAuthed => Some(RoutePath::Server),
        KernelFn::ServerStatic | KernelFn::ServerMountApp => Some(RoutePath::Mount),
        _ => None,
    }
}

/// Hold one literal path passed to route kernel `k` to its grammar.
fn refuse_literal(k: KernelFn, grammar: RoutePath, lit: &str) -> DResult<()> {
    let d = k.decl();
    let call = format!("{}.{}", d.qualifier, d.name);
    let verdict = match grammar {
        RoutePath::Web => web_route_pattern(lit),
        RoutePath::Server => server_route_path(lit),
        RoutePath::ServerApi => server_api_spec(lit),
        RoutePath::Mount => mount_prefix(lit).map(drop),
    };
    refuse_malformed(&call, verdict)
}

/// Refuse mount kernel `k` reached with a prefix that is not a string literal.
fn refuse_unliteral_mount(k: KernelFn) -> DResult<()> {
    let d = k.decl();
    refuse_malformed(
        &format!("{}.{}", d.qualifier, d.name),
        Err(RoutePatternDefect::MountPrefixNotLiteral),
    )
}

/// Refuse a malformed literal route path at one kernel site.
///
/// It runs over every kernel site of the whole lowered program (see
/// `kernel_walk`) rather than riding on route emission, so a route the
/// emitted app never serves (an unrouted `Web.tea` whose `routes` list is
/// dropped, an unreachable helper) is refused the same as one that is served.
///
/// # Errors
///
/// IPE-L0156 for a malformed literal path at this site.
pub fn refuse_route_site(site: KernelSite<'_, '_>) -> DResult<()> {
    match site {
        KernelSite::Value(k) if matches!(route_path_of(k), Some(RoutePath::Mount)) => {
            refuse_unliteral_mount(k)
        }
        KernelSite::Call { kernel, args, .. } => {
            // A mount prefix must be written at the call; a route path is
            // judged wherever a literal reaches it, a partial application's
            // hoisted capture included.
            if let Some(grammar) = route_path_of(kernel) {
                match (grammar, args.first(), site.literal_arg(0)) {
                    (RoutePath::Mount, Some(Expr::Str(lit)), _) => {
                        refuse_literal(kernel, grammar, lit.as_str())?;
                    }
                    (RoutePath::Mount, _, _) => refuse_unliteral_mount(kernel)?,
                    (RoutePath::Web | RoutePath::Server | RoutePath::ServerApi, _, Some(lit)) => {
                        refuse_literal(kernel, grammar, lit)?;
                    }
                    (RoutePath::Web | RoutePath::Server | RoutePath::ServerApi, _, None) => {}
                }
            }
            if matches!(kernel, KernelFn::ServerListen)
                && let Some(Expr::List { items, .. }) = args.get(1)
            {
                refuse_duplicate_mounts(items)?;
            }
            Ok(())
        }
        KernelSite::Value(_) | KernelSite::Applied { .. } => Ok(()),
    }
}

/// Refuse every malformed literal route path inside `expr`.
#[cfg(test)]
fn literal_routes(expr: &Expr) -> DResult<()> {
    crate::kernel_walk::each_kernel_site_in(expr, &mut refuse_route_site)
}

#[cfg(test)]
mod tests {
    use ipe_runtime_rust::encoding::{MAX_SERVER_PARAMS, MAX_URL_COMPONENT_LEN};

    use super::{
        QuotedByte, RoutePatternDefect, SegmentShape, excerpt, server_api_spec, server_route_path,
        web_route_pattern, web_route_segments,
    };

    /// The runtime's longest pattern, in bytes.
    const MAX_PATH_LEN: usize = MAX_URL_COMPONENT_LEN.get();

    /// Prove the refusal: a `Server.api` method the server does not serve is
    /// refused at compile time, as the server refuses it at listen.
    #[test]
    fn a_server_api_spec_with_an_unknown_method_is_refused() {
        for (spec, method) in [
            ("FETCH /x", "FETCH"),
            ("MOUNT /x", "MOUNT"),
            ("po\u{17f}t /x", "po\u{17f}t"),
            ("G-ET /x", "G-ET"),
            ("TRACE  /a/:id", "TRACE"),
            ("trace /x", "trace"),
            ("connect /x", "connect"),
        ] {
            assert_eq!(
                server_api_spec(spec),
                Err(RoutePatternDefect::UnknownMethod {
                    method: excerpt(method)
                }),
                "{spec:?}"
            );
        }
        for spec in [
            "GET /x",
            "GET\t /x",
            "patch /x",
            "Any /x",
            "/x",
            " /x",
            "DELETE  /a/:id",
        ] {
            assert_eq!(server_api_spec(spec), Ok(()), "{spec:?}");
        }
    }

    /// A `Server.api` spec's path is held to the `Server.*` path grammar.
    #[test]
    fn a_server_api_spec_path_is_a_server_path() {
        assert_eq!(
            server_api_spec("GET /v1/:id/:id"),
            Err(RoutePatternDefect::ParamDuplicate { name: "id".into() })
        );
        assert_eq!(
            server_api_spec("POST api"),
            Err(RoutePatternDefect::NotAbsolute)
        );
    }

    #[test]
    fn web_patterns_the_runtime_serves_are_accepted() {
        for ok in [
            "/",
            "",
            "//",
            "/posts/:id/:slug",
            "/a+b",
            "/caf%C3%A9",
            "/_x/:_y1",
            "/:_/:__",
            "//a//",
            "/a//b",
            "/%2E/..",
            "/a+b~c.d_e-f",
            "/a%3Ab",
            "/%2Arest",
            "/%3Aid",
            "/e/%00",
            ":lead",
        ] {
            assert_eq!(web_route_pattern(ok), Ok(()), "{ok:?}");
        }
    }

    /// The segments a pattern matches are the runtime's parse, decoded.
    #[test]
    fn web_pattern_segments_are_the_runtime_reading() {
        assert_eq!(web_route_segments("/"), Ok(Vec::new()));
        assert_eq!(
            web_route_segments("/a/%41/:x/caf%C3%A9/%2F"),
            Ok(vec![
                SegmentShape::Literal("a".to_owned()),
                SegmentShape::Literal("A".to_owned()),
                SegmentShape::Param,
                SegmentShape::Literal("café".to_owned()),
                SegmentShape::Literal("/".to_owned()),
            ])
        );
    }

    /// Prove the refusals: each segment defect is reported with the offending
    /// segment (or name) quoted and the offset of the bad byte within it, the
    /// same for a `Web.route` pattern and a `Server.*` path.
    #[test]
    fn each_segment_defect_names_its_segment_and_byte() {
        use RoutePatternDefect as D;
        let not_ident = |name: &str, at| D::ParamNotIdentifier {
            name: name.into(),
            at: QuotedByte::new(at),
        };
        let escape = |segment: &str, at| D::MalformedEscape {
            segment: segment.into(),
            at: QuotedByte::new(at),
        };
        let utf8 = |segment: &str, at| D::InvalidUtf8 {
            segment: segment.into(),
            at: QuotedByte::new(at),
        };
        let sigil = |segment: &str, at| D::MidSegmentSigil {
            segment: segment.into(),
            at: QuotedByte::new(at),
        };
        let catch_all = |segment: &str| D::CatchAll {
            segment: segment.into(),
        };
        for (pattern, defect) in [
            ("/:", D::ParamEmpty),
            ("/a/:/b", D::ParamEmpty),
            ("/:post-id", not_ident("post-id", 4)),
            ("/:1st", not_ident("1st", 0)),
            ("/x/:a-b", not_ident("a-b", 1)),
            ("/u/:\u{e9}a", not_ident("\u{e9}a", 0)),
            ("/:a*b", not_ident("a*b", 1)),
            ("/:id/:id", D::ParamDuplicate { name: "id".into() }),
            ("/a%zz", escape("a%zz", 1)),
            ("/x/%4", escape("%4", 0)),
            ("/x/%", escape("%", 0)),
            ("///a//%", escape("%", 0)),
            ("/ok/x%4/", escape("x%4", 1)),
            ("/plain/100%zz", escape("100%zz", 3)),
            ("/ab%C0%AF", utf8("ab%C0%AF", 2)),
            ("/%E2%82", utf8("%E2%82", 0)),
            ("/ok/%ff/:n", utf8("%ff", 0)),
            ("/f/*rest", catch_all("*rest")),
            ("/f/*", catch_all("*")),
            ("/*", catch_all("*")),
            ("/:id/*id", catch_all("*id")),
            ("/v-:id", sigil("v-:id", 2)),
            ("/a:b/c", sigil("a:b", 1)),
            ("/tail:", sigil("tail:", 4)),
            ("/x/ab*", sigil("ab*", 2)),
            ("/q/a*:b", sigil("a*:b", 1)),
            ("/a%3A:b", sigil("a%3A:b", 4)),
            ("/f/%2A*", sigil("%2A*", 3)),
        ] {
            assert_eq!(
                web_route_pattern(pattern),
                Err(defect.clone()),
                "{pattern:?}"
            );
            assert_eq!(server_route_path(pattern), Err(defect), "{pattern:?}");
        }
    }

    #[test]
    fn web_pattern_one_past_the_ceiling_is_refused() {
        let at_cap = "a".repeat(MAX_PATH_LEN);
        assert_eq!(web_route_pattern(&at_cap), Ok(()));
        let past = "a".repeat(MAX_PATH_LEN + 1);
        assert_eq!(
            web_route_pattern(&past),
            Err(RoutePatternDefect::TooLong { cap: MAX_PATH_LEN })
        );
    }

    #[test]
    fn server_paths_the_runtime_serves_are_accepted() {
        for ok in [
            "/",
            "//",
            "/u/:id/f/:name",
            "/caf%C3%A9",
            "/a/%3Ax",
            "/a/",
            "/%2E/..",
        ] {
            assert_eq!(server_route_path(ok), Ok(()), "{ok:?}");
        }
    }

    /// Prove the refusals: a relative path, one past the parameter ceiling and
    /// one past the length ceiling are each refused with their ceiling.
    #[test]
    fn whole_server_path_defects_are_refused() {
        for relative in ["api", "", ":lead"] {
            assert_eq!(
                server_route_path(relative),
                Err(RoutePatternDefect::NotAbsolute),
                "{relative:?}"
            );
        }
        let params = |n: usize| -> String {
            (0..n)
                .flat_map(|i| ["/:v".to_owned(), i.to_string()])
                .collect()
        };
        assert_eq!(server_route_path(&params(MAX_SERVER_PARAMS)), Ok(()));
        assert_eq!(
            server_route_path(&params(MAX_SERVER_PARAMS + 1)),
            Err(RoutePatternDefect::TooManyParams {
                cap: MAX_SERVER_PARAMS
            })
        );
        let past = "a".repeat(MAX_PATH_LEN + 1);
        assert_eq!(
            server_route_path(&past),
            Err(RoutePatternDefect::TooLong { cap: MAX_PATH_LEN })
        );
    }

    /// A path within the parse ceiling whose router spelling grows past it is
    /// refused, as the runtime refuses it at listen.
    #[test]
    fn server_path_spelled_past_the_ceiling_is_refused() {
        let at_cap = format!("/{}", "a".repeat(MAX_PATH_LEN - 1));
        assert_eq!(server_route_path(&at_cap), Ok(()));
        let past_by_slash = format!("/{}/", "a".repeat(MAX_PATH_LEN - 1));
        let too_long = Err(RoutePatternDefect::TooLong { cap: MAX_PATH_LEN });
        assert_eq!(server_route_path(&past_by_slash), too_long);
        for grows in [
            format!("/{}", "+".repeat(MAX_PATH_LEN / 2)),
            format!("/{}", "%2E/".repeat(MAX_PATH_LEN / 4)),
        ] {
            assert_eq!(server_route_path(&grows), too_long, "{}", grows.len());
        }
    }

    /// The method names the IPE-L0156 hint offers are exactly the methods a
    /// route may serve, so the hint never offers a refused method nor omits a
    /// served one.
    #[test]
    fn unknown_method_hint_names_the_routable_set() {
        use ipe_runtime_rust::http_method::HttpMethod;
        let mut hint = ipe_diagnostics::ROUTABLE_METHOD_NAMES.to_vec();
        let mut served: Vec<&str> = HttpMethod::ALL
            .into_iter()
            .map(HttpMethod::as_str)
            .collect();
        hint.sort_unstable();
        served.sort_unstable();
        assert_eq!(hint, served);
    }

    #[test]
    fn excerpt_escapes_controls_and_bounds_length() {
        assert_eq!(&*excerpt("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(&*excerpt("x\u{202e}y"), "x\\u{202e}y");
        let long = excerpt(&"n".repeat(1000));
        assert_eq!(long.chars().count(), super::EXCERPT_CHARS + 1);
    }
}

/// The whole-program walk refuses a malformed literal route wherever it sits,
/// including positions no route emission reaches.
#[cfg(test)]
mod walk_tests {
    use ipe_diagnostics::{Diagnostic, LowerError, MountPrefixFault, RoutePatternDefect};
    use ipe_ir::{CallPin, Callee, Expr, IrType, KernelFn, OnFormKind};
    use ipe_runtime_rust::encoding::MAX_MOUNT_BASE_LEN;

    use super::literal_routes;

    fn call(k: KernelFn, path: &str) -> Expr {
        Expr::Call {
            callee: Callee::Kernel(k),
            args: vec![Expr::Str(path.to_owned()), Expr::Unit],
            pin: CallPin::None,
            on_form: OnFormKind::NotForm,
        }
    }

    fn defect(expr: &Expr) -> Option<(Box<str>, RoutePatternDefect)> {
        match literal_routes(expr) {
            Err(Diagnostic::Lower {
                msg: LowerError::RoutePatternMalformed { call, defect },
                ..
            }) => Some((call, defect)),
            Ok(()) | Err(_) => None,
        }
    }

    #[test]
    fn a_route_in_an_unserved_routes_list_is_refused() {
        let routes = Expr::Tuple(vec![
            Expr::Unit,
            Expr::List {
                elem: IrType::Unit,
                items: vec![
                    call(KernelFn::WebRoute, "/"),
                    call(KernelFn::WebRoute, "/:"),
                ],
            },
        ]);
        assert_eq!(
            defect(&routes),
            Some(("Web.route".into(), RoutePatternDefect::ParamEmpty))
        );
    }

    #[test]
    fn a_server_api_path_under_a_lambda_is_refused() {
        let handler = Expr::Lambda {
            params: Vec::new(),
            ret: IrType::Unit,
            body: Box::new(call(KernelFn::ServerApi, "GET /v1/:id/:id")),
        };
        assert_eq!(
            defect(&handler),
            Some((
                "Server.api".into(),
                RoutePatternDefect::ParamDuplicate { name: "id".into() }
            ))
        );
    }

    /// Prove the refusal: a partially applied route kernel reads its path
    /// through the hoisted `let`, so a malformed path is refused there too.
    #[test]
    fn a_partially_applied_route_path_is_refused() {
        let cap = ipe_intern::Symbol::from_raw(1);
        let eta = ipe_intern::Symbol::from_raw(2);
        let partial = Expr::Let {
            name: cap,
            value: Box::new(Expr::Str("/:".to_owned())),
            body: Box::new(Expr::Lambda {
                params: vec![(eta, IrType::Unit)],
                ret: IrType::Unit,
                body: Box::new(Expr::Call {
                    callee: Callee::Kernel(KernelFn::WebRoute),
                    args: vec![Expr::CloneVar(cap), Expr::Var(eta)],
                    pin: CallPin::None,
                    on_form: OnFormKind::NotForm,
                }),
            }),
        };
        assert_eq!(
            defect(&partial),
            Some(("Web.route".into(), RoutePatternDefect::ParamEmpty))
        );
    }

    fn listen(routes: Vec<Expr>) -> Expr {
        Expr::Call {
            callee: Callee::Kernel(KernelFn::ServerListen),
            args: vec![
                Expr::Int(8000),
                Expr::List {
                    elem: IrType::Unit,
                    items: routes,
                },
            ],
            pin: CallPin::None,
            on_form: OnFormKind::NotForm,
        }
    }

    /// Prove the refusals: a mount prefix that is not a mount base is refused
    /// with the rule it breaks.
    #[test]
    fn a_malformed_mount_prefix_is_refused() {
        for (prefix, fault) in [
            ("/a?b", MountPrefixFault::Reserved { byte: b'?' }),
            ("/a#b", MountPrefixFault::Reserved { byte: b'#' }),
            ("/a/%zz", MountPrefixFault::Reserved { byte: b'%' }),
            ("/a%62", MountPrefixFault::Reserved { byte: b'%' }),
            ("/a:b", MountPrefixFault::Reserved { byte: b':' }),
            ("/:id", MountPrefixFault::Reserved { byte: b':' }),
            ("/files/*rest", MountPrefixFault::Reserved { byte: b'*' }),
            ("/caf\u{e9}", MountPrefixFault::Reserved { byte: 0xC3 }),
            ("app", MountPrefixFault::NotAbsolute),
            ("/app/", MountPrefixFault::TrailingSlash),
            ("/a//b", MountPrefixFault::EmptySegment),
            ("/a/..", MountPrefixFault::DotSegment),
        ] {
            for k in [KernelFn::ServerStatic, KernelFn::ServerMountApp] {
                let Some((_, defect)) = defect(&call(k, prefix)) else {
                    assert!(defect(&call(k, prefix)).is_some(), "{prefix:?}");
                    return;
                };
                assert_eq!(
                    defect,
                    RoutePatternDefect::MountPrefix {
                        prefix: prefix.into(),
                        fault
                    },
                    "{prefix:?}"
                );
            }
        }
        let long = format!("/{}", "a".repeat(MAX_MOUNT_BASE_LEN));
        assert!(matches!(
            defect(&call(KernelFn::ServerStatic, &long)),
            Some((_, RoutePatternDefect::MountPrefix { fault: MountPrefixFault::TooLong { cap }, .. }))
                if cap == MAX_MOUNT_BASE_LEN
        ));
    }

    /// Prove the refusals: a mount prefix computed at run time, or a mount
    /// kernel passed as a value, is refused at compile time.
    #[test]
    fn a_computed_mount_prefix_is_refused() {
        for k in [KernelFn::ServerStatic, KernelFn::ServerMountApp] {
            let computed = Expr::Call {
                callee: Callee::Kernel(k),
                args: vec![Expr::Var(ipe_intern::Symbol::from_raw(1)), Expr::Unit],
                pin: CallPin::None,
                on_form: OnFormKind::NotForm,
            };
            let as_value = Expr::FuncValue {
                callee: Callee::Kernel(k),
                ty: IrType::Unit,
            };
            for expr in [computed, as_value] {
                assert!(
                    defect(&expr)
                        .is_some_and(|(_, d)| d == RoutePatternDefect::MountPrefixNotLiteral),
                    "{k:?}"
                );
            }
        }
    }

    /// Prove the refusal: two mounts of one literal route list on one prefix
    /// are refused, whatever spelling of the root they use.
    #[test]
    fn two_mounts_on_one_prefix_are_refused() {
        for (a, b) in [("/a", "/a"), ("/", ""), ("/", "/"), ("/app/v2", "/app/v2")] {
            for (ka, kb) in [
                (KernelFn::ServerStatic, KernelFn::ServerMountApp),
                (KernelFn::ServerMountApp, KernelFn::ServerMountApp),
            ] {
                let routes = listen(vec![
                    call(ka, a),
                    call(KernelFn::ServerGet, "/x"),
                    call(kb, b),
                ]);
                assert_eq!(
                    defect(&routes),
                    Some((
                        "Server.listen".into(),
                        RoutePatternDefect::MountPrefixDuplicate { prefix: b.into() }
                    )),
                    "{a:?} {b:?}"
                );
            }
        }
    }

    /// Nested mount prefixes, a handler on a mount's prefix, and the root
    /// beside a prefix are all accepted.
    #[test]
    fn distinct_mount_prefixes_pass() {
        let routes = listen(vec![
            call(KernelFn::ServerMountApp, "/billing"),
            call(KernelFn::ServerMountApp, "/billing/admin"),
            call(KernelFn::ServerGet, "/billing"),
            call(KernelFn::ServerStatic, "/"),
            call(KernelFn::ServerStatic, "/a-b/c.d~e_f"),
        ]);
        assert_eq!(literal_routes(&routes).ok(), Some(()));
    }

    #[test]
    fn well_formed_routes_and_non_route_kernels_pass() {
        let ok = Expr::Tuple(vec![
            call(KernelFn::WebRoute, "/posts/:id"),
            call(KernelFn::ServerGet, "/users/:id"),
            call(KernelFn::IoPrintln, "/:"),
        ]);
        assert_eq!(literal_routes(&ok).ok(), Some(()));
    }
}
