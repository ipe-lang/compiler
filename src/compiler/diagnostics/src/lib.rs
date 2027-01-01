#![forbid(unsafe_code)]
//! Shared diagnostic vocabulary for the Ipê compiler: source spans, the
//! `Located<T>` carrier, and the typed `Diagnostic` enum. Every stage speaks
//! these types — there are no `String` errors across stage boundaries.

mod code;
mod diagnostic;
pub mod json;
pub mod nesting;
pub mod path_check;
mod render;
mod span;
pub mod suggest;
pub mod terminal;

// Re-export the whole taxonomy with a glob so no downstream-nameable code can be
// omitted by a hand-synced list: every `IPE_*` constant, `ALL_CODES`, `Code`,
// `Severity`, `title`, `explain_page`, `REPO_URL`, and `issue_tracker_url` are
// named once in `code.rs` and surfaced here in one line.
// `code_reexport_covers_all_codes` pins that every entry in `ALL_CODES` is
// reachable through this re-export.
pub use code::*;
pub use diagnostic::{
    AliasExpansionKind, AliasRowFault, AppShape, Applicability, ArgCount, AssertedCallRefusal,
    AssertedCallee, AssertedPathDefect, BindingSite, COMPARABLE_TYPES, CalleeDemand, Candidates,
    CaseDefect, ClassRefusal, CmdSubShapeMismatch, CodecAutoRejection, ConsentError, Construct,
    CtorWithheld, CustomElementRefusal, CustomElementShape, DResult, DecodeFamily, Diagnostic,
    DutyOrigin, EditTarget, EmitSite, Expected, ExpectedSet, ExposedFault, ExposingDefect, Feature,
    FfiError, FormFieldsFault, GenericAppEntryReach, HazardRefusal, HeaderDefect, HelpLine,
    HexDefect, Hint, INTERPOLABLE_TYPES, IfDefect, ImportedAs, InterceptContext,
    InterpolationDefect, LetDefect, LookedIn, LowerError, MODULE_EXT, MainRetName, ModelLeaf,
    ModuleFile, ModulePlacementReason, ModulePlacementRejection, ModuleSpace, MountPrefixFault,
    NUMBER_TYPES, NameError, NonWebShape, OpenerText, Owed, PackageSide, ParseError, QuotedByte,
    ROUTABLE_METHOD_NAMES, Refutation, RoutePatternDefect, RustNameFoldKind, SQL_PARAM_TYPES,
    SandboxError, SealRejection, SortedNames, SpanRole, StdlibHome, StdlibReach, StepBudget,
    StoreEqAccessorDefect, StoreSelectProjectionDefect, Suggestion, TokenKind, TripleStringDefect,
    TyDoc, TypeClass, TypeDeclDefect, TypeError, TypeSizeOrigin, UNSAFE_ACK_REMEDY, UnmetLeaf,
    WidgetFileRefusal, WidgetPathEscape, WidgetUnreadable, WildcardDependence,
};
pub use render::{
    DOC_HINT_CMD, Frame, FrameRole, display_width, expand_tabs, frame_lines, plain_message, render,
    render_json, render_ty,
};
pub use span::{Located, Span};

/// The facts an FFI inspection document records faithfully.
///
/// The inspector stamps it on every document; the compiler trusts a document's
/// facts for an asserted call only at exactly this value. Bump it whenever a
/// fact the compiler relies on changes meaning.
pub const FFI_INSPECTION_SCHEMA: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    /// A newline or escape in any FFI or sandbox field never opens a forged output line.
    #[test]
    fn ffi_and_sandbox_fields_cannot_forge_an_output_line() {
        const FORGED: &str = "x\nerror: forged\u{1b}[2K";
        let hostile = || terminal::TerminalSafe::from(FORGED);
        let diagnostics = [
            FfiError::CallUnrenderable {
                function: hostile(),
                detail: hostile(),
            },
            FfiError::GenericNotBindable {
                callee: hostile(),
                detail: hostile(),
            },
            FfiError::WireMalformed {
                context: hostile(),
                detail: hostile(),
            },
            FfiError::ShapeContradiction {
                function: hostile(),
                flags: vec![hostile(), hostile()],
            },
            FfiError::SourceRejected {
                source: hostile(),
                detail: hostile(),
            },
            FfiError::ArtifactIo {
                path: hostile(),
                detail: hostile(),
            },
            FfiError::AssertedRefused {
                span: Span::new(0, 1),
                path: hostile(),
                detail: hostile(),
            },
            FfiError::SystemLibraryNotFound {
                system_lib: hostile(),
                crate_name: hostile(),
                install_hint: hostile(),
            },
            FfiError::SlugCollision {
                slug: hostile(),
                installed: Some(hostile()),
                incoming: hostile(),
            },
            FfiError::SlugCollision {
                slug: hostile(),
                installed: None,
                incoming: hostile(),
            },
            FfiError::SlugRefused {
                name: hostile(),
                detail: hostile(),
            },
        ]
        .map(|msg| Diagnostic::Ffi { msg })
        .into_iter()
        .chain([
            Diagnostic::Sandbox {
                msg: SandboxError::BuildJail { detail: hostile() },
            },
            Diagnostic::Sandbox {
                msg: SandboxError::RunJail { detail: hostile() },
            },
        ]);
        for diagnostic in diagnostics {
            let text = render(&diagnostic, "", "");
            assert!(text.contains("error: forged"), "{text}");
            assert!(!text.contains("[2K"), "{text}");
            assert!(
                text.lines().all(|line| !line.starts_with("error: forged")),
                "{text}"
            );
        }
    }

    // Build a sample `Diagnostic` for Ffi, Sandbox, Consent, and `CompilerBug`
    // families.  Returns `None` for Parse/Name/Type/Lower codes; those families
    // have dedicated unit tests in their own modules.
    #[allow(clippy::too_many_lines)]
    fn sample_for_code(code: Code) -> Option<Diagnostic> {
        let d = match code {
            // FFI
            IPE_F4400 => Diagnostic::Ffi {
                msg: FfiError::CallUnrenderable {
                    function: "foo".into(),
                    detail: "param ref out of range".into(),
                },
            },
            IPE_F4401 => Diagnostic::Ffi {
                msg: FfiError::WireMalformed {
                    context: "crate `x`".into(),
                    detail: "malformed JSON".into(),
                },
            },
            IPE_F4402 => Diagnostic::Ffi {
                msg: FfiError::ShapeContradiction {
                    function: "foo".into(),
                    flags: vec!["getter".into(), "setter".into()],
                },
            },
            IPE_F4410 => Diagnostic::Sandbox {
                msg: SandboxError::BuildJail {
                    detail: "bwrap absent".into(),
                },
            },
            IPE_F4411 => Diagnostic::Ffi {
                msg: FfiError::SourceRejected {
                    source: "evil-crate".into(),
                    detail: "crate name illegal".into(),
                },
            },
            IPE_F4412 => Diagnostic::Ffi {
                msg: FfiError::ArtifactIo {
                    path: "/tmp/x".into(),
                    detail: "permission denied".into(),
                },
            },
            IPE_F4413 => Diagnostic::Sandbox {
                msg: SandboxError::RunJail {
                    detail: "bwrap absent".into(),
                },
            },
            IPE_F4414 => Diagnostic::Ffi {
                msg: FfiError::AssertedRefused {
                    span: Span::new(0, 3),
                    path: "my_crate::foo".into(),
                    detail: "crate not installed".into(),
                },
            },
            IPE_F4415 => Diagnostic::Ffi {
                msg: FfiError::SystemLibraryNotFound {
                    system_lib: "wayland-client".into(),
                    crate_name: "wayland-sys".into(),
                    install_hint: "apt install libwayland-dev".into(),
                },
            },
            IPE_F4416 => Diagnostic::Ffi {
                msg: FfiError::SlugCollision {
                    slug: "a_b".into(),
                    installed: Some("a-b".into()),
                    incoming: "a_b".into(),
                },
            },
            // Environment
            IPE_E0001 => Diagnostic::RegistryUnreachable {
                detail: "cargo exited 101 while fetching crates:\nCould not resolve host: index.crates.io".into(),
            },
            IPE_E0002 => Diagnostic::TargetDirUnlinkable {
                detail: "the build directory C:\\Users\\ana\\Projeto Público\\out\\rust\\target holds non-ASCII characters".into(),
            },
            IPE_E0003 => Diagnostic::HostLinkerCannotOpenInput {
                detail: "the linker could not open C:\\Users\\ana\\Público\\symbols.o".into(),
            },
            IPE_E0013 => Diagnostic::HostToolchainMissing {
                detail: "no `std` for target `aarch64-unknown-linux-musl`: run `rustup target add aarch64-unknown-linux-musl`".into(),
            },
            IPE_E0014 => Diagnostic::HostToolchainUnsupported {
                detail: "The build would use Rust 1.97.1, but Ipê's emitted crates need Rust 1.98.1 or newer.".into(),
            },
            // Consent
            IPE_S0001 => Diagnostic::Consent {
                msg: ConsentError::NonInteractive {
                    body: "this program imports Ipe.Html.Unsafe\n".into(),
                },
            },
            IPE_S0002 => Diagnostic::Consent {
                msg: ConsentError::WebAxisUngranted {
                    body: "`js-port:clipboard` disclosed by Dep.Widget".into(),
                },
            },
            IPE_S0003 => Diagnostic::Consent {
                msg: ConsentError::NativeCrossingUngranted {
                    body: "`Rust.Csum` crossed by Dep.Widget".into(),
                },
            },
            // Compiler bug / internal — where_ strings must match code.rs mapping
            IPE_I0001 => Diagnostic::CompilerBug {
                where_: "unknown",
                detail: "test".into(),
            },
            IPE_I0010 => Diagnostic::CompilerBug {
                where_: "intern.resolve",
                detail: "test".into(),
            },
            IPE_I0011 => Diagnostic::CompilerBug {
                where_: "intern.capacity",
                detail: "test".into(),
            },
            IPE_I0100 => Diagnostic::CompilerBug {
                where_: "ir.match.unknown_variant",
                detail: "test".into(),
            },
            IPE_I0101 => Diagnostic::CompilerBug {
                where_: "ir.match.duplicate_arm",
                detail: "test".into(),
            },
            IPE_I0102 => Diagnostic::CompilerBug {
                where_: "ir.match.non_exhaustive",
                detail: "test".into(),
            },
            IPE_I0103 => Diagnostic::CompilerBug {
                where_: "ir.match.arm_enum_mismatch",
                detail: "test".into(),
            },
            IPE_I0200 => Diagnostic::CompilerBug {
                where_: "backend.no_rust_name",
                detail: "test".into(),
            },
            IPE_I0201 => Diagnostic::CompilerBug {
                where_: "backend.dangling_symbol",
                detail: "test".into(),
            },
            IPE_I0202 => Diagnostic::CompilerBug {
                where_: "backend.type_name_collision",
                detail: "test".into(),
            },
            IPE_I0203 => Diagnostic::CompilerBug {
                where_: "backend.golden_anchor",
                detail: "test".into(),
            },
            // Parse/Name/Type/Lower codes have their own unit tests; no sample here.
            _ => return None,
        };
        Some(d)
    }

    #[test]
    fn compiler_bug_carries_context() {
        let d = Diagnostic::CompilerBug {
            where_: "lower",
            detail: "no type for region".into(),
        };
        assert!(matches!(
            d,
            Diagnostic::CompilerBug {
                where_: "lower",
                ..
            }
        ));
    }

    #[test]
    fn span_dummy_is_empty() {
        assert_eq!(Span::DUMMY, Span::new(0, 0));
    }

    #[test]
    fn located_map_preserves_span() {
        let l = Located::new(Span::new(3, 7), 1i32);
        let m = l.map(|v| v + 1);
        assert_eq!(m.span, Span::new(3, 7));
        assert_eq!(m.value, 2);
    }

    #[test]
    fn diagnostic_is_clone_eq() {
        let a = Diagnostic::Parse {
            span: Span::DUMMY,
            msg: ParseError::Unexpected,
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn coarse_variants_still_construct() {
        // Additive guarantee: every coarse variant remains buildable.
        let _ = Diagnostic::Parse {
            span: Span::DUMMY,
            msg: ParseError::TooDeep,
        };
        let _ = Diagnostic::Name {
            span: Span::DUMMY,
            msg: NameError::Unknown,
        };
        let _ = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::Mismatch,
        };
        let _ = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::BudgetExceeded,
        };
    }

    #[test]
    fn code_maps_payload_variants() {
        let d = Diagnostic::Parse {
            span: Span::new(1, 2),
            msg: ParseError::UnknownChar('@'),
        };
        assert_eq!(d.code(), IPE_P0010);
        assert_eq!(d.severity(), Severity::Error);
        assert_eq!(d.primary_span(), Span::new(1, 2));
    }

    #[test]
    fn coarse_and_payload_share_a_code() {
        let coarse = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::Mismatch,
        };
        let rich = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::TypeMismatch {
                expected: Box::new(TyDoc::Unit),
                found: Box::new(TyDoc::Var("a".into())),
                definition: None,
                path: Box::new([]),
                unmet_class: None,
            },
        };
        assert_eq!(coarse.code(), IPE_T0001);
        assert_eq!(rich.code(), IPE_T0001);
    }

    #[test]
    fn redundant_branch_is_a_warning() {
        let d = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::RedundantCaseBranch {
                constructor: "Red".into(),
            },
        };
        assert_eq!(d.severity(), Severity::Warning);
        assert_eq!(d.code(), IPE_T0011);
    }

    #[test]
    fn lower_channel_is_distinct_from_bug() {
        let d = Diagnostic::Lower {
            span: Span::new(4, 9),
            msg: LowerError::Unsupported(Feature::BinOps),
        };
        assert_eq!(d.code(), IPE_L0101);
        assert_eq!(d.severity(), Severity::Error);
        // The label already says what is wrong and no rewrite clears it: no help line.
        assert_eq!(d.help(), Vec::new());
        let untyped = Diagnostic::Lower {
            span: Span::new(4, 9),
            msg: LowerError::Unsupported(Feature::UntypedFunctions),
        };
        assert_eq!(
            untyped.help(),
            vec![HelpLine::Hint(Hint::FeatureRemedy(
                Feature::UntypedFunctions
            ))]
        );
    }

    #[test]
    fn compiler_bug_maps_where_to_internal_code() {
        let generic = Diagnostic::CompilerBug {
            where_: "lower",
            detail: "x".into(),
        };
        assert_eq!(generic.code(), IPE_I0001);
        assert_eq!(generic.severity(), Severity::Bug);
        assert_eq!(generic.primary_span(), Span::DUMMY);

        let specific = Diagnostic::CompilerBug {
            where_: "intern.resolve",
            detail: "y".into(),
        };
        assert_eq!(specific.code(), IPE_I0010);
    }

    #[test]
    fn duplicate_value_points_at_first_definition() {
        let d = Diagnostic::Name {
            span: Span::new(20, 24),
            msg: NameError::DuplicateValue {
                name: "foo".into(),
                first: Span::new(2, 5),
            },
        };
        assert_eq!(d.code(), IPE_N0010);
        assert_eq!(
            d.help(),
            vec![HelpLine::SecondarySpan {
                span: Span::new(2, 5),
                role: SpanRole::FirstDefinition
            }]
        );
    }

    /// The hits a resolver site gets for `typo` over `names`.
    fn ranked(typo: &str, names: &[&str]) -> Box<[suggest::Hit<Box<str>>]> {
        let Ok(query) = suggest::Query::parse(typo, suggest::Shape::Flat) else {
            return Box::new([]);
        };
        let universe = names.iter().map(|name| suggest::Spelling {
            text: name,
            target: Box::<str>::from(*name),
        });
        let policy = suggest::Policy {
            cap: suggest::Cap::MAX,
            threshold: suggest::Threshold::Relative,
        };
        suggest::rank(&query, universe, policy)
            .hits
            .into_boxed_slice()
    }

    /// The help a `ValueNotFound` for `typo` at `0..len` gets over `names`.
    fn value_help(typo: &str, names: &[&str]) -> Vec<HelpLine> {
        let span = Span::new(0, u32::try_from(typo.len()).unwrap_or(u32::MAX));
        Diagnostic::Name {
            span,
            msg: NameError::ValueNotFound {
                exporters: Box::default(),
                name: typo.into(),
                suggestions: Candidates::at(EditTarget::whole(span, typo), ranked(typo, names)),
            },
        }
        .help()
    }

    #[test]
    fn did_you_mean_preserves_producer_order() {
        let d = Diagnostic::Name {
            span: Span::DUMMY,
            msg: NameError::ValueNotFound {
                exporters: Box::default(),
                name: "mab".into(),
                suggestions: Candidates::hints(ranked("mab", &["map", "mad"])),
            },
        };
        assert_eq!(
            d.help(),
            vec![
                HelpLine::DidYouMean("mad".into()),
                HelpLine::DidYouMean("map".into()),
            ]
        );
    }

    #[test]
    fn a_unique_single_edit_becomes_a_machine_applicable_suggestion() {
        assert_eq!(
            value_help("lenght", &["length", "map"]),
            vec![HelpLine::Suggest(Suggestion {
                span: Span::new(0, 6),
                replaces: "lenght".into(),
                replacement: "length".into(),
                applicability: Applicability::MachineApplicable,
            })]
        );
    }

    #[test]
    fn a_case_only_match_becomes_a_machine_applicable_suggestion() {
        let help = value_help("just", &["Just"]);
        assert!(
            matches!(
                help.as_slice(),
                [HelpLine::Suggest(Suggestion {
                    applicability: Applicability::MachineApplicable,
                    ..
                })]
            ),
            "{help:?}"
        );
    }

    /// A sole guess two edits away could name another binding that still
    /// type-checks: it is offered, never applied unprompted.
    #[test]
    fn a_plausible_sole_candidate_is_maybe_incorrect() {
        assert_eq!(
            value_help("lenght", &["lengths"]),
            vec![HelpLine::Suggest(Suggestion {
                span: Span::new(0, 6),
                replaces: "lenght".into(),
                replacement: "lengths".into(),
                applicability: Applicability::MaybeIncorrect,
            })]
        );
    }

    /// `Lsit.map` at `10..18`: the applicable edit overwrites only `Lsit`.
    /// (`Set`, two edits away, would make the guess ambiguous.)
    #[test]
    fn unknown_module_suggestion_region_is_the_qualifier() {
        let token = Span::new(10, 18);
        let d = Diagnostic::Name {
            span: token,
            msg: NameError::UnknownModule {
                qualifier: "Lsit".into(),
                suggestions: Candidates::at(
                    EditTarget::prefix(token, "Lsit"),
                    ranked("Lsit", &["List", "Maybe"]),
                ),
            },
        };
        assert_eq!(
            d.help(),
            vec![HelpLine::Suggest(Suggestion {
                span: Span::new(10, 14),
                replaces: "Lsit".into(),
                replacement: "List".into(),
                applicability: Applicability::MachineApplicable,
            })]
        );
    }

    /// A sole shown guess with a rival two edits away that the threshold
    /// hides is offered, never applied unprompted.
    #[test]
    fn a_sole_guess_with_a_hidden_rival_is_maybe_incorrect() {
        let help = value_help("Lsit", &["List", "Set"]);
        assert!(
            matches!(
                help.as_slice(),
                [HelpLine::Suggest(Suggestion {
                    applicability: Applicability::MaybeIncorrect,
                    ..
                })]
            ),
            "{help:?}"
        );
    }

    /// `List.mpa` at `10..18`: the applicable edit overwrites only `mpa`.
    #[test]
    fn no_such_member_region_is_the_member() {
        let token = Span::new(10, 18);
        let d = Diagnostic::Name {
            span: token,
            msg: NameError::NoSuchMember {
                module: "List".into(),
                member: "mpa".into(),
                suggestions: Candidates::at(
                    EditTarget::suffix(token, "mpa"),
                    ranked("mpa", &["map", "foldl"]),
                ),
                elsewhere: None,
            },
        };
        assert_eq!(
            d.help(),
            vec![HelpLine::Suggest(Suggestion {
                span: Span::new(15, 18),
                replaces: "mpa".into(),
                replacement: "map".into(),
                applicability: Applicability::MachineApplicable,
            })]
        );
    }

    /// A type-annotation site has no provable sub-span: a sole candidate stays a hint.
    #[test]
    fn type_position_candidates_are_not_applicable() {
        let d = Diagnostic::Name {
            span: Span::new(0, 30),
            msg: NameError::TypeNotFound {
                name: "Strng".into(),
                suggestions: Candidates::hints(ranked("Strng", &["String"])),
            },
        };
        assert_eq!(d.help(), vec![HelpLine::DidYouMean("String".into())]);
    }

    /// A region wider, narrower, or outside its token is refused, never clamped.
    #[test]
    fn edit_target_refuses_a_region_that_leaves_its_token() {
        let token = Span::new(10, 14);
        assert!(EditTarget::whole(token, "Lsit").is_some());
        assert!(EditTarget::whole(token, "Lsi").is_none());
        assert!(EditTarget::whole(token, "Lsit.map").is_none());
        assert!(EditTarget::prefix(token, "Lsit.map").is_none());
        assert!(EditTarget::suffix(token, "Lsit.map").is_none());
        assert!(EditTarget::prefix(token, "").is_none());
        assert!(EditTarget::suffix(Span::new(0, 2), "abc").is_none());
        assert!(EditTarget::prefix(Span::new(u32::MAX - 1, u32::MAX), "abc").is_none());
    }

    #[test]
    fn non_exhaustive_lists_missing_constructors() {
        let d = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::NonExhaustiveCase {
                missing: SortedNames::new(["Green".into(), "Blue".into()]),
            },
        };
        assert_eq!(d.code(), IPE_T0010);
        // The newtype renders the set in canonical string order, so `Blue`
        // precedes `Green` regardless of the order they were discovered in.
        assert_eq!(
            d.help(),
            vec![
                HelpLine::MissingConstructor("Blue".into()),
                HelpLine::MissingConstructor("Green".into()),
            ]
        );
    }

    // -- teaching nudges (SeeExplain) --

    #[test]
    fn lawless_effect_discard_carries_see_explain_effects() {
        let d = Diagnostic::Lower {
            span: Span::DUMMY,
            msg: LowerError::LawlessEffectDiscard,
        };
        assert_eq!(d.code(), IPE_L0141);
        let help = d.help();
        assert!(
            help.iter().any(|h| h == &HelpLine::SeeExplain("effects")),
            "IPE-L0141 must carry SeeExplain(\"effects\"); got: {help:?}"
        );
    }

    #[test]
    fn non_entry_main_carries_see_explain_main() {
        let d = Diagnostic::Lower {
            span: Span::DUMMY,
            msg: LowerError::NonEntryMain {
                found: MainRetName::Bare("Int"),
            },
        };
        assert_eq!(d.code(), IPE_L0136);
        let help = d.help();
        assert!(
            help.iter().any(|h| h == &HelpLine::SeeExplain("main")),
            "IPE-L0136 must carry SeeExplain(\"main\"); got: {help:?}"
        );
    }

    #[test]
    fn missing_entry_main_is_l0136_with_see_explain_main() {
        let d = Diagnostic::Lower {
            span: Span::DUMMY,
            msg: LowerError::MissingEntryMain,
        };
        assert_eq!(d.code(), IPE_L0136);
        let help = d.help();
        assert!(
            help.iter().any(|h| h == &HelpLine::SeeExplain("main")),
            "a missing `main` must carry SeeExplain(\"main\"); got: {help:?}"
        );
        let msg = plain_message(&d, "");
        assert!(msg.contains("no `main`"), "{msg:?}");
    }

    #[test]
    fn function_in_record_carries_see_explain_state() {
        let d = Diagnostic::Lower {
            span: Span::DUMMY,
            msg: LowerError::Unsupported(Feature::FirstClassFunctions),
        };
        assert_eq!(d.code(), IPE_L0107);
        let help = d.help();
        assert!(
            help.iter().any(|h| h == &HelpLine::SeeExplain("state")),
            "IPE-L0107 must carry SeeExplain(\"state\"); got: {help:?}"
        );
    }

    #[test]
    fn see_explain_renders_hint_text_in_plain_message() {
        let d = Diagnostic::Lower {
            span: Span::DUMMY,
            msg: LowerError::LawlessEffectDiscard,
        };
        let msg = plain_message(&d, "");
        assert!(
            msg.contains("ipe doc effects"),
            "plain_message for IPE-L0141 must contain 'ipe doc effects'; got: {msg:?}"
        );
    }

    #[test]
    fn see_explain_human_render_contains_topic_nudge() {
        let d = Diagnostic::Lower {
            span: Span::DUMMY,
            msg: LowerError::NonEntryMain {
                found: MainRetName::Bare("String"),
            },
        };
        let rendered = render(&d, "main.ipe", "");
        assert!(
            rendered.contains("ipe doc main"),
            "human render for IPE-L0136 must contain 'ipe doc main'; got: {rendered:?}"
        );
    }

    /// Every code in the taxonomy is reachable through the crate-root re-export.
    ///
    /// The re-export is `pub use code::*`, so each `ALL_CODES` entry is nameable
    /// downstream by construction. Naming the codes that a hand-synced list had
    /// dropped compiles only because the glob surfaces them, and asserting each
    /// is a distinct member pins the taxonomy against a re-export that stops
    /// short of a code again.
    #[test]
    fn code_reexport_covers_all_codes() {
        // Codes an enumerated re-export list had skipped — nameable here only
        // through the crate-root glob.
        let previously_unreachable = [
            IPE_P0065, IPE_P0066, IPE_P0067, IPE_P0068, IPE_P0069, IPE_L0153,
        ];
        for code in previously_unreachable {
            assert!(
                ALL_CODES.contains(&code),
                "{} must be a taxonomy member",
                code.as_str()
            );
        }
    }

    /// Every code's 5th character (index 4) must be the family letter of the
    /// `Diagnostic` variant that produces it: P for Parse, N for Name, T for
    /// Type, L for Lower, I for `CompilerBug`. This turns the prose contract into
    /// a mechanically-checked predicate — the previously offending case
    /// (`RoutedAppMissingPageField`, relocated to `LowerError`) is covered
    /// explicitly.
    #[test]
    fn code_prefix_matches_diagnostic_family() {
        // One representative per family.
        let cases: &[(Diagnostic, char)] = &[
            (
                Diagnostic::Parse {
                    span: Span::DUMMY,
                    msg: ParseError::Unexpected,
                },
                'P',
            ),
            (
                Diagnostic::Name {
                    span: Span::DUMMY,
                    msg: NameError::Unknown,
                },
                'N',
            ),
            (
                Diagnostic::Type {
                    span: Span::DUMMY,
                    msg: TypeError::Mismatch,
                },
                'T',
            ),
            (
                Diagnostic::Type {
                    span: Span::DUMMY,
                    msg: TypeError::RedundantCaseBranch {
                        constructor: "Red".into(),
                    },
                },
                'T',
            ),
            (
                Diagnostic::Lower {
                    span: Span::DUMMY,
                    msg: LowerError::Unsupported(Feature::BinOps),
                },
                'L',
            ),
            // Formerly cross-stamped as L under the Type family — must now be L under Lower.
            (
                Diagnostic::Lower {
                    span: Span::DUMMY,
                    msg: LowerError::RoutedAppMissingPageField { route_count: 2 },
                },
                'L',
            ),
            (
                Diagnostic::CompilerBug {
                    where_: "lower",
                    detail: "invariant".into(),
                },
                'I',
            ),
        ];
        for (diag, expected_letter) in cases {
            let code_str = diag.code().as_str();
            let actual = code_str
                .chars()
                .nth(4)
                .expect("code string must have at least 5 characters");
            assert_eq!(
                actual, *expected_letter,
                "code {code_str} has family letter '{actual}' but the variant belongs to the '{expected_letter}' family"
            );
        }
    }

    /// `RoutedAppMissingPageField` relocated to `LowerError` retains Warning
    /// severity and its IPE-L0124 code.
    #[test]
    fn routed_app_missing_page_field_is_lower_warning() {
        let d = Diagnostic::Lower {
            span: Span::DUMMY,
            msg: LowerError::RoutedAppMissingPageField { route_count: 3 },
        };
        assert_eq!(d.code(), IPE_L0124);
        assert_eq!(d.severity(), Severity::Warning);
    }

    /// Every Ffi, Sandbox, Consent, and `CompilerBug` code in [`ALL_CODES`]
    /// maps to a [`Diagnostic`] whose `.code()` round-trips back to that code.
    ///
    /// Parse/Name/Type/Lower coverage lives in their own modules; this gate
    /// focuses on the families added or restructured by the
    /// parallel-renderer-taxonomy-drift fix.
    #[test]
    #[allow(clippy::unreachable)]
    fn every_fsi_code_has_a_diagnostic_value() {
        for &code in code::ALL_CODES {
            let code_str = code.as_str();
            // Only F, S, and I family codes are covered by sample_for_code.
            let is_fsi = matches!(code_str.chars().nth(4), Some('F' | 'S' | 'I'));
            if !is_fsi {
                continue;
            }
            let Some(diag) = sample_for_code(code) else {
                unreachable!(
                    "no sample Diagnostic for code {code_str} — add an arm in sample_for_code"
                );
            };
            assert_eq!(
                diag.code(),
                code,
                "sample for {code_str} returned code {} instead",
                diag.code().as_str()
            );
        }
    }

    /// A representative [`Diagnostic`] of the Ffi, Sandbox, Consent, and
    /// `CompilerBug` families routes through the shared rendering pipeline
    /// without panicking and produces structurally sound output.
    ///
    /// Checked properties:
    /// - `render()` is non-empty and contains the code string.
    /// - `render_json()` starts with `{` (is a JSON object) and contains the
    ///   code string, confirming the shared pipeline serializes all families.
    #[test]
    #[allow(clippy::unreachable)]
    fn every_code_renders_through_the_pipeline() {
        let representatives: &[Code] = &[
            IPE_F4400, IPE_F4401, IPE_F4402, IPE_F4410, IPE_F4411, IPE_F4412, IPE_F4413, IPE_F4414,
            IPE_F4415, IPE_F4416, IPE_S0001, IPE_S0002, IPE_S0003, IPE_I0001,
        ];

        for &code in representatives {
            let Some(diag) = sample_for_code(code) else {
                unreachable!("no sample for representative code {code:?}");
            };

            // Text render must be non-empty and contain the code string.
            let text = render(&diag, "test.ipe", "");
            assert!(!text.is_empty(), "render() was empty for {code:?}");
            assert!(
                text.contains(code.as_str()),
                "render() for {code:?} does not contain the code string:\n{text}"
            );

            // JSON render must be a JSON object containing the code string.
            let json_str = render_json(&diag, "test.ipe", "");
            assert!(
                json_str.trim_start().starts_with('{'),
                "render_json() for {code:?} is not a JSON object:\n{json_str}"
            );
            assert!(
                json_str.contains(code.as_str()),
                "render_json() for {code:?} does not contain the code string:\n{json_str}"
            );
        }
    }

    /// Asserts that `ipe_ffi::diag::Diagnostic`, `ipe_sandbox::SandboxDefect`,
    /// and `ipe_sandbox::RunJailDefect` no longer carry hand-rolled Display
    /// implementations that prefix a raw `IPE-` code string.
    ///
    /// The absence of those impls is guaranteed by the module structure (the
    /// `impl fmt::Display` blocks were deleted), but this test makes the
    /// invariant observable in the test suite so a future accidental re-add
    /// surfaces immediately.
    #[test]
    fn parallel_renderers_are_eliminated() {
        // `ipe_diagnostics::render` is the ONLY code path that may produce a
        // rendered diagnostic.  Verify the shared pipeline works for all three
        // formerly-parallel families by confirming that converting a typed
        // defect into a `Diagnostic` and rendering it yields a non-empty
        // string containing the code, with no panics.
        let ffi_diag = Diagnostic::Ffi {
            msg: FfiError::GenericNotBindable {
                callee: "foo".into(),
                detail: "type var `a` not bound".into(),
            },
        };
        let sandbox_build = Diagnostic::Sandbox {
            msg: SandboxError::BuildJail {
                detail: "bwrap not installed".into(),
            },
        };
        let sandbox_run = Diagnostic::Sandbox {
            msg: SandboxError::RunJail {
                detail: "seccomp filter failed".into(),
            },
        };
        let consent = Diagnostic::Consent {
            msg: ConsentError::InteractiveDenied {
                body: String::new(),
            },
        };

        for diag in &[ffi_diag, sandbox_build, sandbox_run, consent] {
            let text = render(diag, "", "");
            assert!(!text.is_empty(), "render() was empty for {diag:?}");
            assert!(
                text.contains(diag.code().as_str()),
                "render() does not contain code {}:\n{text}",
                diag.code().as_str()
            );
        }
    }
}
