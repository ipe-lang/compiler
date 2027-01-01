//! Typed compiler diagnostics. No stage ever returns a `String` error; every
//! failure is one of these enums. `CompilerBug.detail` is the only free-form
//! `String`, reserved for "this should never happen" contract violations.
//!
//! Payloads are **owned and structured**: a producer resolves every `Symbol`
//! and zonks every type at the failure point, so the reporter needs neither the
//! interner nor the type arena. Messages are rendered from data, never from a
//! pre-formatted string. Variants are **additive**: the coarse variants from
//! Milestone 0 (`ParseError::Unexpected`, `NameError::Unknown`, …) are retained
//! so existing call sites keep compiling while producers migrate.

use crate::code::{
    Code, Family, IPE_E0001, IPE_E0002, IPE_E0003, IPE_E0013, IPE_E0014, IPE_F4400, IPE_F4401,
    IPE_F4402, IPE_F4410, IPE_F4411, IPE_F4412, IPE_F4413, IPE_F4414, IPE_F4415, IPE_F4416,
    IPE_I0001, IPE_I0010, IPE_I0011, IPE_I0100, IPE_I0101, IPE_I0102, IPE_I0103, IPE_I0200,
    IPE_I0201, IPE_I0202, IPE_I0203, IPE_L0100, IPE_L0101, IPE_L0102, IPE_L0103, IPE_L0104,
    IPE_L0105, IPE_L0106, IPE_L0107, IPE_L0108, IPE_L0110, IPE_L0111, IPE_L0112, IPE_L0113,
    IPE_L0114, IPE_L0115, IPE_L0116, IPE_L0117, IPE_L0119, IPE_L0120, IPE_L0121, IPE_L0122,
    IPE_L0123, IPE_L0124, IPE_L0125, IPE_L0126, IPE_L0127, IPE_L0128, IPE_L0129, IPE_L0130,
    IPE_L0131, IPE_L0132, IPE_L0134, IPE_L0135, IPE_L0136, IPE_L0140, IPE_L0141, IPE_L0142,
    IPE_L0143, IPE_L0144, IPE_L0145, IPE_L0146, IPE_L0147, IPE_L0148, IPE_L0149, IPE_L0150,
    IPE_L0151, IPE_L0152, IPE_L0153, IPE_L0154, IPE_L0155, IPE_L0156, IPE_L0157, IPE_L0158,
    IPE_L0159, IPE_L0160, IPE_L0161, IPE_L0162, IPE_L0163, IPE_L0164, IPE_L0165, IPE_L0166,
    IPE_L0167, IPE_L0168, IPE_L0200, IPE_L0201, IPE_N0001, IPE_N0002, IPE_N0003, IPE_N0004,
    IPE_N0005, IPE_N0010, IPE_N0011, IPE_N0012, IPE_N0013, IPE_N0020, IPE_N0021, IPE_N0022,
    IPE_N0023, IPE_N0024, IPE_N0025, IPE_N0026, IPE_N0027, IPE_N0028, IPE_N0029, IPE_N0030,
    IPE_N0031, IPE_N0032, IPE_N0033, IPE_N0034, IPE_N0035, IPE_N0036, IPE_N0038, IPE_N0039,
    IPE_N0040, IPE_N0041, IPE_N0042, IPE_N0043, IPE_N0044, IPE_N0045, IPE_N0046, IPE_N0047,
    IPE_N0048, IPE_N0049, IPE_N0050, IPE_N0051, IPE_N0052, IPE_N0053, IPE_N0054, IPE_N0055,
    IPE_N0056, IPE_N0060, IPE_N0061, IPE_N0062, IPE_P0001, IPE_P0002, IPE_P0003, IPE_P0010,
    IPE_P0011, IPE_P0012, IPE_P0013, IPE_P0014, IPE_P0015, IPE_P0016, IPE_P0017, IPE_P0018,
    IPE_P0020, IPE_P0021, IPE_P0030, IPE_P0031, IPE_P0040, IPE_P0041, IPE_P0050, IPE_P0060,
    IPE_P0061, IPE_P0062, IPE_P0063, IPE_P0064, IPE_P0065, IPE_P0066, IPE_P0067, IPE_P0068,
    IPE_P0069, IPE_P0070, IPE_P0071, IPE_P0072, IPE_P0073, IPE_P0074, IPE_P0075, IPE_P0076,
    IPE_P0077, IPE_P0078, IPE_S0001, IPE_S0002, IPE_S0003, IPE_T0001, IPE_T0002, IPE_T0003,
    IPE_T0004, IPE_T0010, IPE_T0011, IPE_T0012, IPE_T0013, IPE_T0014, IPE_T0015, IPE_T0016,
    IPE_T0017, IPE_T0018, IPE_T0019, IPE_T0020, IPE_T0021, IPE_T0022, IPE_T0023, IPE_T0024,
    Severity,
};
use crate::span::Span;
use crate::suggest::{Confidence, Hit};
use crate::terminal::TerminalSafe;
use std::num::NonZeroU32;

// ===========================================================================
// Plain-old-data payload enums
// ===========================================================================

/// A set-valued list of names/patterns rendered in a diagnostic.
///
/// The elements are held in a canonical order that depends only on the strings
/// themselves — never on hash-map iteration order or interner-allocation order.
/// The only way to build one sorts and de-duplicates its input, so an unsorted
/// set-diagnostic is not representable and the rendered bytes are stable for a
/// given set, regardless of the order the producer discovered the elements.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SortedNames(Box<[Box<str>]>);

impl SortedNames {
    /// Collect an iterator of already-resolved names into canonical
    /// (lexicographic, de-duplicated) order.
    pub fn new(names: impl IntoIterator<Item = Box<str>>) -> Self {
        let mut names: Vec<Box<str>> = names.into_iter().collect();
        names.sort();
        names.dedup();
        Self(names.into_boxed_slice())
    }

    /// Collect a fallible iterator of names, short-circuiting on the first
    /// error, then canonicalise the successes. For producers that resolve each
    /// element through a fallible interner lookup.
    ///
    /// # Errors
    /// The first `Err` yielded by `names`.
    pub fn try_new<E>(names: impl IntoIterator<Item = Result<Box<str>, E>>) -> Result<Self, E> {
        let mut collected: Vec<Box<str>> = Vec::new();
        for name in names {
            collected.push(name?);
        }
        Ok(Self::new(collected))
    }

    #[must_use]
    pub fn as_slice(&self) -> &[Box<str>] {
        &self.0
    }
}

impl core::ops::Deref for SortedNames {
    type Target = [Box<str>];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// A lexical token category, with no payload — the structural shape a parser
/// reports as "found" without carrying the lexeme.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TokenKind {
    Module,
    Import,
    Exposing,
    As,
    Type,
    /// The `foreign` keyword — opens an FFI type declaration.
    Foreign,
    Case,
    Of,
    Let,
    In,
    If,
    Then,
    Else,
    Do,
    LParen,
    RParen,
    LBrace,
    RBrace,
    /// `[` — opens a list literal / pattern.
    LBracket,
    /// `]` — closes a list literal / pattern.
    RBracket,
    /// `::` — the list cons operator / pattern head.
    ColonColon,
    Equals,
    Pipe,
    Colon,
    Arrow,
    /// `<-` — the `do`-block bind arrow.
    LeftArrow,
    /// A lambda lead-in `\`.
    Backslash,
    DotDot,
    /// A lone `.` field-access operator (`(r).field`).
    Dot,
    Comma,
    Underscore,
    Plus,
    /// The append operator `++`.
    PlusPlus,
    Minus,
    Star,
    Slash,
    SlashEq,
    /// `//` — the integer-division operator.
    SlashSlash,
    EqEq,
    Lt,
    Gt,
    Le,
    Ge,
    AmpAmp,
    PipePipe,
    /// The forward-pipe operator `|>`.
    PipeGt,
    /// The backward-pipe operator `<|`.
    LtPipe,
    /// The parser-pipeline keep operator `|=` — apply right parser, keep its result.
    PipeEq,
    /// The parser-pipeline ignore operator `|.` — apply right parser, discard its result.
    PipeDot,
    /// The forward-composition operator `>>`.
    GtGt,
    /// The backward-composition operator `<<`.
    LtLt,
    Ident,
    Int,
    /// A floating-point literal `1.5`, `3.0`, `1.5e3`.
    Float,
    /// A string literal `"…"`.
    Str,
    /// A character literal `'…'`.
    Char,
    /// End of input.
    Eof,
}

/// A single grammatical item the parser expected at the failure position.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Expected {
    ModuleKeyword,
    ExposingKeyword,
    OfKeyword,
    InKeyword,
    ThenKeyword,
    ElseKeyword,
    Equals,
    Arrow,
    Pipe,
    Comma,
    Colon,
    LParen,
    RParen,
    RBrace,
    Identifier,
    Constructor,
    TypeAtom,
    Expression,
    Pattern,
}

/// The set of items that would have been accepted where a token was rejected.
/// Owned and bounded; ordered by the producer for deterministic rendering.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ExpectedSet(pub Box<[Expected]>);

/// The enclosing construct a parser was inside when input ran out or nesting
/// tripped a guard.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Construct {
    ModuleHeader,
    ExposingList,
    Definition,
    TypeDeclaration,
    CaseBranch,
    Type,
    ParenGroup,
    Expression,
    Pattern,
    Let,
    If,
    Tuple,
    Record,
    Lambda,
}

/// The function a post-lowering refusal fired in.
///
/// The IR carries no source spans, so a refusal raised while emitting a body
/// names its function instead: `home` routes it to the defining module's file
/// and the rendered message names the function.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct EmitSite {
    /// The defining module's path, one segment per dotted name part.
    pub home: Box<[Box<str>]>,
    /// The function's source name.
    pub name: Box<str>,
}

impl EmitSite {
    /// The function's module-qualified name, as source code spells it.
    #[must_use]
    pub fn qualified(&self) -> String {
        let mut out = self.home.join(".");
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&self.name);
        out
    }
}

/// Which part of a module header is malformed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum HeaderDefect {
    /// The file does not begin with `module`.
    NotModuleKeyword,
    /// The module name is missing.
    MissingName,
    /// The module name is not an identifier.
    NameNotIdentifier,
    /// The `exposing` keyword is missing.
    MissingExposing,
}

/// Which part of an `exposing (...)` list is malformed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ExposingDefect {
    /// The opening `(` is missing.
    MissingOpenParen,
    /// An item separator is neither `,` nor `)`.
    BadSeparator,
    /// An exposed name is not an identifier.
    NameNotIdentifier,
    /// A `Type(..)` constructor list is malformed.
    MalformedCtorList,
}

/// Which part of a `type` declaration is malformed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TypeDeclDefect {
    /// The type name is missing.
    MissingName,
    /// The `=` before the constructors is missing.
    MissingEquals,
    /// A constructor name does not start with an uppercase letter.
    CtorNotUppercase,
    /// A constructor name is not an identifier.
    CtorNotIdentifier,
    /// Two constructors are separated by `=` instead of `|`.
    EqualsBetweenCtors,
}

/// Which part of a `case … of` expression is malformed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CaseDefect {
    /// `of` is missing after the scrutinee.
    MissingOf,
    /// A branch is missing its `->`.
    MissingArrow,
    /// A branch pattern is followed by `if`, as a guard would be.
    Guard,
    /// The case has zero branches.
    NoBranches,
    /// The first branch is not indented past `case`.
    FirstBranchNotIndented,
}

/// Which part of a `let … in` expression is malformed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum LetDefect {
    /// `let` is immediately followed by `in` (or end of input) — no bindings.
    NoBindings,
    /// A binding name is not a lowercase identifier.
    BindingNameNotLower,
    /// A binding name is not followed by `=` or any binder-atom-start token.
    /// This covers e.g. `let x 2 in x`, where a literal sits where `=` was
    /// expected (function parameters `let f x = …` are desugared, not rejected).
    MissingEquals,
    /// The `in` keyword is missing after the bindings.
    MissingIn,
    /// The entire bound pattern is a bare `_` wildcard, which binds nothing
    /// and silently discards the right-hand side. Use a `do` bare-run line or
    /// `|> Task.andThen (\_ -> …)` to sequence an effect. [IPE-P0064]
    BareWildcardBinding,
}

/// What follows the opening `"""` of a string that runs past its line.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum OpenerText {
    /// Only spaces or tabs: trailing whitespace after the opener.
    Whitespace,
    /// Content the multiline form puts on the next line.
    Content,
}

/// Which shape rule of a triple-quoted string a literal breaks.
///
/// A `"""` string has two forms: one line (`"""text"""`), or a block whose
/// opener ends its line and whose closer stands alone in the opener's column
/// (the margin). Each variant carries the span of the defect itself; columns
/// count Unicode scalars from 1, as the lexer does.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TripleStringDefect {
    /// Text follows the opening `"""` of a string that runs past its line. [IPE-P0075]
    TextAfterOpener { span: Span, text: OpenerText },
    /// The closing `"""` of a block ends a line that holds content. [IPE-P0075]
    CloserEndsContentLine { span: Span, margin: NonZeroU32 },
    /// The closing `"""` stands alone, but not in the opener's column. [IPE-P0075]
    Misaligned {
        span: Span,
        opener: Span,
        closer_col: NonZeroU32,
        margin: NonZeroU32,
    },
    /// A body line holds a non-space character left of the margin. [IPE-P0076]
    LineUnderMargin {
        span: Span,
        line: NonZeroU32,
        margin: NonZeroU32,
    },
    /// A tab stands left of the margin. [IPE-P0076]
    TabInMargin { span: Span, margin: NonZeroU32 },
}

impl TripleStringDefect {
    /// The source span of the defect itself.
    #[must_use]
    pub const fn span(self) -> Span {
        match self {
            Self::TextAfterOpener { span, .. }
            | Self::CloserEndsContentLine { span, .. }
            | Self::Misaligned { span, .. }
            | Self::LineUnderMargin { span, .. }
            | Self::TabInMargin { span, .. } => span,
        }
    }
}

/// Why a `{{…}}` interpolation in a `"""` string is refused.
///
/// The body between `{{` and the first `}}` after it is one expression, read
/// by the language's own lexer and parser. [IPE-P0077]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum InterpolationDefect {
    /// The body holds no expression: `{{}}` or only whitespace.
    Empty,
    /// A `{{` with no `}}` after it in the string.
    Unclosed,
    /// The body holds one whole expression and more tokens after it.
    TrailingTokens,
    /// The first `}}` ends the body before its expression is complete.
    BodyEnded,
    /// A string with an interpolation stands where a pattern is expected.
    InPattern,
}

/// Why a hexadecimal Int literal (`0x0663`) is refused.
///
/// Hex starts only after a lone `0` and a lowercase `x`, holds one to
/// sixteen digits `0-9a-fA-F` (`ipe_syntax::HEX_MAX_DIGITS`), and is always
/// an `Int`. [IPE-P0078]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum HexDefect {
    /// `0x` with no hex digit after it.
    NoDigits,
    /// A name character that is not a hex digit, glued to the literal.
    NotHexDigit(char),
    /// The marker spelled `0X`.
    UppercaseMarker,
    /// More than sixteen hex digits, leading zeros included.
    TooManyDigits,
    /// A `.` and a digit after the hex digits: a fraction.
    Fraction,
}

/// Which part of an `if … then … else …` expression is malformed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum IfDefect {
    /// A condition is missing (e.g. `if then …` or end of input where the
    /// condition was expected).
    MissingCondition,
    /// The `then` keyword is missing after a condition.
    MissingThen,
    /// A `=` stands where the condition compares two values.
    AssignInCondition,
    /// The `else` keyword is missing after a `then` branch.
    MissingElse,
}

// ===========================================================================
// Owned, pretty-printable type document
// ===========================================================================

/// A fully-resolved, interner-free rendering of a type.
///
/// Built by the type checker at the failure point (it zonks the type and
/// resolves every name), so the reporter renders this without touching
/// `VarId`s or the interner.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TyDoc {
    /// A type constructor application, e.g. `List Int` or `Ipe.Maybe a`.
    Con {
        module: Box<str>,
        name: Box<str>,
        args: Box<[Self]>,
    },
    /// A function type `a -> b`.
    Fun(Box<Self>, Box<Self>),
    /// A type variable, e.g. `a`.
    Var(Box<str>),
    /// The unit type `()`.
    Unit,
    /// An anonymous product (tuple) type `(T1, T2, ...)`. Invariant: arity ≥ 2.
    Tuple(Box<[Self]>),
    /// A closed record type `{ x : Int, y : Bool }`. Fields are `(name, type)`
    /// pairs in field-name order (the producer sorts them, so rendering is
    /// deterministic).
    Record(Box<[(Box<str>, Self)]>),
}

// ===========================================================================
// Stage error enums (additive)
// ===========================================================================

/// Errors raised during lexing / parsing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ParseError {
    /// Coarse "a token was unexpected" (Milestone 0 — retained additively).
    Unexpected,
    /// Coarse "recursion-depth guard tripped" (Milestone 0 — retained).
    TooDeep,
    /// A token was found where the grammar wanted one of `expected`. [IPE-P0001]
    UnexpectedToken {
        found: TokenKind,
        expected: ExpectedSet,
    },
    /// Input ended while `construct` still required more tokens. [IPE-P0002]
    UnexpectedEof { construct: Construct },
    /// Nesting of `construct` exceeded `limit`. [IPE-P0003]
    NestingTooDeep { construct: Construct, limit: u16 },
    /// A byte that is not a recognised character. [IPE-P0010]
    UnknownChar(char),
    /// A lone `.` not part of `..` or a qualified name. [IPE-P0011]
    StrayDot,
    /// A `.` with whitespace before it in expression position, e.g. `f .x`.
    /// No longer produced: `f .x` now parses as the first-class accessor `.x`
    /// (the getter `\r -> r.x`) applied to `f`. The code is retained in the
    /// catalog so historical diagnostics/explanations resolve. [IPE-P0018]
    SpaceBeforeDot,
    /// A digit immediately followed by an identifier character. [IPE-P0012]
    NumberJoinedToName(char),
    /// An integer literal that does not fit in `i64`. [IPE-P0013]
    IntLiteralOutOfRange,
    /// A float literal whose magnitude overflows `f64` to infinity
    /// (e.g. `1e400`). [IPE-P0016]
    FloatLiteralOutOfRange,
    /// A string literal `"…` whose closing `"` is missing before end of input
    /// (or before the line ends). [IPE-P0014]
    UnterminatedString,
    /// A character literal `'…` that is malformed — unterminated, empty (`''`),
    /// or carrying more than one character before the closing `'`. [IPE-P0015]
    MalformedChar,
    /// A block comment `{- … ` whose closing `-}` is missing before end of
    /// input. Nesting is supported (`{- {- -} -}`), so the scanner counts
    /// depth; depth > 0 at EOF triggers this error. [IPE-P0017]
    UnterminatedBlockComment,
    /// The module header is malformed. [IPE-P0020]
    MalformedModuleHeader(HeaderDefect),
    /// The `exposing (...)` list is malformed. [IPE-P0021]
    MalformedExposingList(ExposingDefect),
    /// A value binding's patterns are not followed by `=`. [IPE-P0030]
    MissingEquals { binding: Box<str> },
    /// A `type` declaration is malformed. [IPE-P0031]
    MalformedTypeDeclaration(TypeDeclDefect),
    /// Type arguments applied to a non-constructor. [IPE-P0040]
    TypeArgsOnNonConstructor,
    /// A token that cannot begin a type. [IPE-P0041]
    ExpectedType,
    /// A `(` opened something that never closed; `opener` is the `(` span. [IPE-P0050]
    UnclosedDelimiter { opener: Span },
    /// A `case … of` expression is malformed. [IPE-P0060]
    MalformedCase(CaseDefect),
    /// A `let … in` expression is malformed. [IPE-P0061]
    MalformedLet(LetDefect),
    /// An `if … then … else …` expression is malformed. [IPE-P0062]
    MalformedIf(IfDefect),
    /// A `CustomElement.fromFile` path literal that fails compile-time validation.
    ///
    /// `refusal` names the separator regime whose seal refused the literal and
    /// why (a NUL byte, a Windows-disguised `..`, or a `..` escape). `literal`
    /// is the original unmodified source string. [IPE-P0063]
    InvalidPathLiteral {
        literal: Box<str>,
        refusal: ipe_path_core::LiteralRefusal,
    },
    /// A `do` block whose statements are all pure `=` bindings with no `<-`
    /// Task bind and no bare-run Task step — pure code masquerading as `do`.
    /// Use `let … in` for pure bindings; lift with `Task.succeed` if a `Task`
    /// result is genuinely needed. [IPE-P0065]
    SteplessDo,
    /// A `where` block under an expression; Ipê binds local names with
    /// `let … in`. [IPE-P0001]
    WhereClause,
    /// A doc-string (`{-| … -}`) is attached to a non-exported binding.
    ///
    /// Only exported symbols are reachable by doc-tooling; a doc-string on an
    /// unexported binding is unreachable and is likely misplaced. **Warning** —
    /// the program still compiles. [IPE-P0066]
    DocOnUnexported { name: Box<str> },
    /// An exported symbol has no doc-string. Emitted only when the opt-in lint
    /// (`--lint missing-docs`) is enabled; off by default. **Warning** — the
    /// program still compiles. [IPE-P0067]
    MissingDocString { name: Box<str> },
    /// A standalone `name : T` type annotation whose `name` has no matching
    /// value binding in the module — an orphan the compiler would otherwise
    /// silently drop, discarding the author's stated type. [IPE-P0068]
    AnnotationWithoutBinding { name: Box<str> },
    /// Two or more `name : T` type annotations declare the same `name`. Only
    /// one type can bind a value; the extras would otherwise be silently
    /// dropped last-write-wins. [IPE-P0069]
    DuplicateAnnotation { name: Box<str> },
    /// The source file exceeds the addressable span range: byte offsets are
    /// stored as `u32`, so a file larger than `u32::MAX` bytes cannot be given
    /// accurate spans. Rather than clamp offsets (which would misreport every
    /// position past the limit), the lexer turns the file away. [IPE-P0070]
    SourceTooLarge { bytes: usize },
    /// A `\r` not followed by `\n`. An editor or viewer ends a line there and the
    /// compiler does not, so the two would read different line structures
    /// (code a reader sees on its own line the compiler reads as part of a
    /// comment). A `\r\n` pair is one line break and stays accepted. [IPE-P0071]
    LoneCarriageReturn,
    /// A character a viewer draws as a line break or as reordered text, where
    /// the compiler reads no such structure: code a reader sees could be
    /// comment text to the compiler, or a literal could look closed where it is
    /// not. `ch` is the character, `refusal` why its position refuses it.
    /// [IPE-P0072]
    SourceDisplayHazard { ch: char, refusal: HazardRefusal },
    /// A raw C0 control, `DEL` or C1 control other than TAB, LF, CR and the
    /// line breaks [`ParseError::SourceDisplayHazard`] covers. A terminal that
    /// shows the raw file runs it as a command (ESC or CSI moves the cursor or
    /// erases a line, BS steps back), so it can overwrite or hide the code
    /// around it. Refused in every position, literals included: a program
    /// builds such a character with `Char.fromCode`. [IPE-P0073]
    SourceTerminalControl { ch: char },
    /// A `Module.Ctor` name where a pattern expects a constructor. Patterns
    /// take only the bare constructor name; the fix is to bring the type's
    /// constructors into unqualified scope with `exposing (Type(..))`.
    /// `qualified` is the full dotted name as written, `bare` the trailing
    /// unqualified segment. [IPE-P0074]
    QualifiedCtorInPattern { qualified: Box<str>, bare: Box<str> },
    /// A `"""` string in neither of its two forms, or with a line left of its
    /// margin. [IPE-P0075] for the form, [IPE-P0076] for the margin.
    MalformedTripleString(TripleStringDefect),
    /// A `{{…}}` interpolation that is not one whole expression, or one in a
    /// pattern. [IPE-P0077]
    MalformedInterpolation(InterpolationDefect),
    /// A malformed hexadecimal Int literal. [IPE-P0078]
    HexLiteral(HexDefect),
}

/// Why a source display hazard is refused where it stands.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum HazardRefusal {
    /// VT, FF, NEL, or a bidi embedding, pop or override: refused in every position.
    Anywhere,
    /// A line or paragraph separator, a bidi mark or a bidi isolate in a comment or among code.
    OutsideLiteral,
    /// An isolate opener its literal does not close before the literal or its line ends.
    UnclosedIsolate,
    /// An isolate closer with no isolate open before it in its literal and line.
    UnopenedIsolate,
}

/// Why an import's constructor clause `T(..)` or `T(C)` delivers nothing it asks for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CtorWithheld {
    /// `T` is exported without any of its constructors.
    Abstract,
    /// `ctor` is not among the constructors `T` exports; `suggestions` ranks the
    /// ones it does.
    Unknown {
        ctor: Box<str>,
        suggestions: Candidates,
    },
    /// `T` is a type alias, which has no constructors.
    Alias,
    /// `T` is an opaque builtin type, which has no constructors.
    Opaque,
}

/// Why a `module` line's `exposing` item exports nothing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ExposedFault {
    /// No declaration spells the name; `suggestions` ranks the declared ones.
    Absent { suggestions: Candidates },
    /// The name is a constructor of `type_name`, which exports it.
    Constructor { type_name: Box<str> },
    /// The name is imported from `from`, and a module exports only what it
    /// declares.
    Imported { from: Box<str> },
    /// The item's `(…)` clause asks for constructors the declaration does not
    /// have.
    Constructors(CtorWithheld),
}

/// The extension of every module file.
pub const MODULE_EXT: &str = ".ipe";

/// A module path as the file it would live in: `A.B` is `A/B.ipe`.
///
/// Built only by [`ModuleFile::of`], the one module-to-file rule.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ModuleFile(Box<str>);

impl ModuleFile {
    /// The file of the module whose dotted path is `segments`, relative to a source directory.
    #[must_use]
    pub fn of(segments: &[impl AsRef<str>]) -> Self {
        let mut file = segments
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<&str>>()
            .join("/");
        file.push_str(MODULE_EXT);
        Self(file.into_boxed_str())
    }

    /// The file path, `/`-separated.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where a missing module was searched for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ModuleSpace {
    /// An `Ipe.*` path: the standard library has no such module.
    Stdlib,
    /// A project path: no source file declares it.
    Sources {
        /// The file the module would live in, below a source directory.
        file: ModuleFile,
        /// The source directories searched.
        looked_in: LookedIn,
    },
}

/// The source directories a front end searched for a module's file.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LookedIn {
    /// The front end does not know the directories (LSP, wasm, a bare db query).
    Unrecorded,
    /// Each directory, in search order, relative to the project root or the loose entry's directory.
    Dirs(Box<[Box<str>]>),
}

/// Errors raised during name resolution / canonicalisation.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum NameError {
    /// Coarse "a name did not resolve" (Milestone 0 — retained additively).
    Unknown,
    /// A bare value name resolves to nothing. [IPE-N0001]
    ValueNotFound {
        name: Box<str>,
        suggestions: Candidates,
        /// The stdlib modules that export `name`, none of them imported here.
        exporters: Box<[StdlibHome]>,
    },
    /// A type name is undefined. [IPE-N0002]
    TypeNotFound {
        name: Box<str>,
        suggestions: Candidates,
    },
    /// A constructor is undefined/misspelled. [IPE-N0003]
    ConstructorNotFound {
        name: Box<str>,
        suggestions: Candidates,
    },
    /// A qualifier names no module/import alias. [IPE-N0004]
    UnknownModule {
        qualifier: Box<str>,
        suggestions: Candidates,
    },
    /// A qualifier names a known module the importing module never imported.
    ///
    /// `String.join` with no `import Ipe.String`, or `Util.f` with no
    /// `import Util`. Distinct from [`Self::UnknownModule`] (a genuinely unknown
    /// qualifier): here the module exists and the fix is to add its import.
    /// `reached` is how the use site reached the module; `candidates` holds
    /// every importable module whose bare import binds that spelling, sorted
    /// and deduplicated (never empty). `imported_as` is set when one of the
    /// candidates IS imported, under an alias the use site did not write.
    /// [IPE-N0034]
    ImportRequired {
        reached: StdlibReach,
        candidates: Box<[Box<str>]>,
        imported_as: Option<Box<ImportedAs>>,
    },
    /// An operator desugars into a call to a module the using module never
    /// imported: `p |= q` with no `import Ipe.Parser`.
    ///
    /// `operator` is the spelling the use site wrote and `module` the one
    /// module it desugars into; any import form of `module` brings `operator`
    /// into reach. [IPE-N0034]
    OperatorImportRequired {
        operator: Box<str>,
        module: Box<str>,
    },
    /// The qualifier resolves but the member is absent. [IPE-N0005]
    NoSuchMember {
        module: Box<str>,
        member: Box<str>,
        suggestions: Candidates,
        /// The one stdlib module that exports `member`, when this module does
        /// not import it.
        elsewhere: Option<Box<StdlibHome>>,
    },
    /// Two top-level values share a name; `first` is the earlier span. [IPE-N0010]
    DuplicateValue { name: Box<str>, first: Span },
    /// Two constructors share a name; `first` is the earlier span. [IPE-N0011]
    DuplicateConstructor { name: Box<str>, first: Span },
    /// Two types share a name; `first` is the earlier span. [IPE-N0012]
    DuplicateType { name: Box<str>, first: Span },
    /// A `type alias` is applied with the wrong number of type arguments —
    /// `Pair Int Bool` for a one-parameter `Pair a`, or a bare `Pair` where one
    /// argument is required. A type alias must be fully applied. [IPE-N0013]
    AliasArity {
        name: Box<str>,
        expected: usize,
        found: usize,
    },
    /// A module named in an `import` is in no module space; `space` says which
    /// one was searched and for which file (boxed so `Diagnostic` stays under
    /// clippy's `result_large_err` threshold). `suggestions` lists close
    /// matches in the shared ranker's order. [IPE-N0020]
    ModuleNotFound {
        name: Box<str>,
        space: Box<ModuleSpace>,
        suggestions: Candidates,
    },
    /// The import graph for the project contains a cycle; `path` lists the
    /// module names in cycle order (last element imports the first). [IPE-N0021]
    ImportCycle { path: Box<[Box<str>]> },
    /// An `import M exposing (x)` names a member `x` that `M` does not expose.
    /// `suggestions` lists close matches among `M`'s public exports. [IPE-N0022]
    NameNotExposed {
        module: Box<str>,
        name: Box<str>,
        suggestions: Candidates,
    },
    /// An `import M exposing (T(..))` or `T(C)` asks for constructors `M` does
    /// not expose under `T`; `why` says which. [IPE-N0022]
    CtorNotExposed {
        module: Box<str>,
        type_name: Box<str>,
        why: Box<CtorWithheld>,
    },
    /// A `module` line's `exposing` item `name` names nothing the module can
    /// export; `fault` says why. [IPE-N0062]
    ExposedUnknown {
        name: Box<str>,
        fault: Box<ExposedFault>,
    },
    /// The `module` declaration at the top of a `.ipe` file does not match the
    /// path I derived from the file's location under `source_root`. [IPE-N0023]
    ModulePathMismatch {
        declared: Box<str>,
        expected: Box<str>,
    },
    /// Two `import` statements bring the same unqualified name into scope;
    /// `modules` lists the origins. [IPE-N0024]
    AmbiguousImport {
        name: Box<str>,
        modules: SortedNames,
    },
    /// A local module's name starts with `Ipê` or `Std`, which are reserved for
    /// the standard library. [IPE-N0025]
    ReservedNamespace { name: Box<str> },
    /// A user `type` / `type alias` declaration reuses a name the compiler
    /// reserves for a built-in type constructor (`Int`, `Maybe`, `Html`, `Cmd`,
    /// `Length`, …). The lowerer matches these names ahead of the user-enum
    /// lookup, so accepting the shadow would silently override the user type and
    /// miscompile with no diagnostic; it is rejected at the declaration instead.
    /// [IPE-N0026]
    ReservedBuiltinType { name: Box<str> },
    /// Two `import` statements register the same qualifier (an explicit
    /// `as Alias`, or two module paths sharing a last segment) against
    /// DIFFERENT dep modules — `Utils.format` / `Http.get` would otherwise
    /// silently resolve to whichever import came last in source order, with
    /// no diagnostic. Re-importing the SAME dep module under the same
    /// qualifier (a diamond dependency) is NOT an error — only a genuine
    /// clash between two distinct dep modules is. `first` is the earlier
    /// import's span. [IPE-N0027]
    DuplicateQualifier { qualifier: Box<str>, first: Span },
    /// A standard-library binding `f = Kernel.kernel "Name"` (a Stage-4 kernel
    /// alias) names a kernel that is not registered in the kernel table. The
    /// `alias` is the raw string; `module` / `function` are its first-`_` split.
    /// FAIL-CLOSED (THE SEAL): accepting this would emit a call to a kernel that
    /// does not exist, type-checking in `ipe` but failing the downstream Rust
    /// build — so the alias is rejected at compile time. [IPE-N0028]
    UnknownKernelAlias {
        alias: Box<str>,
        module: Box<str>,
        function: Box<str>,
    },
    /// A kernel with no denotation for the browser-WASM target is named in a
    /// `--target wasm` build. The client bundle is fully public, so server
    /// effects (and their secrets) must be unrepresentable in it — the fix is
    /// to run the effect on the server and reach it via an HTTP route.
    /// [IPE-N0029]
    ServerOnlyKernelForWasm { qualifier: Box<str>, name: Box<str> },
    /// Layer 2 of the wasm security gate (spec Q5): the client entry's
    /// reachability closure transitively reaches a module classified
    /// `server` (one of its own defs directly names a kernel with no
    /// `WasmClient` denotation). `chain` names the exact import path from
    /// the entry to the offending module, e.g. `Main(client) -> View(shared)
    /// -> Data(server: imports Ipe.Db.query)` — never just "not allowed".
    /// [IPE-N0030]
    ServerModuleReachableFromWasmClient { chain: Box<str> },
    /// A built-in container type constructor is applied to the wrong number of
    /// type arguments — a bare `List`, a `Maybe (List String)` written
    /// unparenthesised as `Maybe List String` (`Maybe` seeing two args and
    /// `List` seeing none), `Dict String`, `Result Error`. These constructors
    /// have a fixed arity (`List`/`Maybe`/`Set` take 1, `Dict`/`Result` take
    /// 2); an under- or over-application is caught at name resolution, ahead of
    /// the lowerer's `ir_type_from_canon` — where a mis-arity builtin would
    /// otherwise reach the empty-home catch-all and ICE (IPE-I0001). The
    /// sibling of `AliasArity` for every non-alias type constructor with a
    /// fixed arity: the closed builtin table, `CustomElement`, and each declared
    /// union (`X Int Int` or a bare `X` for `type X a`, which no emitted Rust
    /// type can spell). [IPE-N0031]
    TypeArity {
        name: Box<str>,
        expected: usize,
        found: usize,
    },
    /// A `type alias` expansion exceeded the compiler's recursion-depth or
    /// node-count budget. `kind` names which of the two independent limits
    /// was hit; `limit` is the configured threshold.
    ///
    /// Two limits guard two distinct failure modes:
    ///
    /// * [`AliasExpansionKind::Depth`] — a long straight chain of distinct
    ///   aliases (`type alias A1 = A0`, `type alias A2 = A1`, …) grows the
    ///   native call stack by one frame per expansion. The resolver's
    ///   `TYPE_EXPANSION_DEPTH_LIMIT` caps it below the thread stack limit in
    ///   every build profile.
    ///
    /// * [`AliasExpansionKind::Nodes`] — a diamond of aliases (`type alias
    ///   A1 = (A0, A0)`, …) is acyclic so the path-based cycle guard never
    ///   fires, but the total nodes produced double at every level. The
    ///   resolver's `TYPE_EXPANSION_NODE_LIMIT` bounds this regardless of tree
    ///   shape.
    ///
    /// [IPE-N0032]
    TypeExpansionTooDeep {
        kind: AliasExpansionKind,
        limit: u32,
    },
    /// A Program — a plain-`main` module whose `main` is not a managed-update-loop
    /// (TEA) app entry — imports a shape module under `Ipe.Tea.*`. The
    /// `Ipe.Tea.*` namespace holds only live-loop machinery; importing any part
    /// of it marks a module a TEA app, so a Program that does so is a
    /// contradiction rejected here. The one admitted Program is a server whose
    /// `main` ends in a direct `Server.listen` call, mounting a `Web.embed` app.
    /// `module` is the offending `Ipe.Tea.*` import path. [IPE-N0033]
    ProgramImportsTeaShape { module: Box<str> },
    /// A TEA app imports another shape's `Cmd` / `Sub` re-export module. `Cmd`
    /// and `Sub` are shape-specific and reached through the app's own shape
    /// (`Ipe.Tea.Web.Cmd` in a `Web` app, `Ipe.Tea.Tui.Sub` in a `Tui` app,
    /// `Ipe.Tea.Cli.Sub` in a `Cli` app, …). The app's shape is proven from its
    /// entry kernel; a `Cmd` / `Sub` import from a different shape has no
    /// denotation in this app and fails closed here. `imported` is the offending
    /// import path; `imported_shape` and `app_shape` name the two shapes;
    /// `expected` is the correct import path for the app's shape. [IPE-N0035]
    WrongShapeCmdSub(Box<CmdSubShapeMismatch>),
    /// One module imports two different TEA shape modules.
    ///
    /// A module builds at most one app shape, and each shape import brings
    /// that shape's own `Cmd` / `Sub`, so a second shape has no denotation.
    /// `first_module` is the earlier shape import (at `first`);
    /// `second_module` is the import refused. [IPE-N0035]
    TwoShapeImports {
        first_module: Box<str>,
        second_module: Box<str>,
        first: Span,
    },
    /// A surface binding that has been intentionally removed from the stdlib.
    /// `qualifier.name` is the call site; `replacement` is the migration hint
    /// (empty when no direct replacement exists). [IPE-N0036]
    RemovedSurface {
        qualifier: Box<str>,
        name: Box<str>,
        replacement: Box<str>,
    },
    /// An asserted foreign call (`callee` names the spelling written) is
    /// malformed at its use site: applied to a non-literal path, referenced without application,
    /// carrying an invalid Rust path, or placed anywhere other than the whole
    /// body of an annotated top-level definition. `cause` names the specific
    /// rule broken. [IPE-N0038]
    AssertedCallMalformed {
        callee: AssertedCallee,
        cause: AssertedCallRefusal,
    },
    /// A `CustomElement down up` boundary type parameter is not a plain, closed,
    /// concrete value type — the SEAL. Every value crossing the Ipê↔JS seam is
    /// encoded down / decoded up as canonical JSON, so a boundary parameter must
    /// be a primitive, record, list, tuple, `Maybe`, or user ADT over those,
    /// transitively. A function, an effect carrier (`Cmd`/`Task`/`Sub`), a view
    /// value (`Html`/`Element`/`Attribute`), a `Secret` or reserved sink type, an
    /// open row, or a type variable is rejected here at the type level rather
    /// than serialised across the seam (Security #6, fail-closed: absent proof
    /// that a crossing value is safe, it is refused). `seal_type` is the rendered
    /// offending parameter; `reason` names why it is illegal. [IPE-N0039]
    BoundarySealIllegal {
        seal_type: Box<str>,
        reason: SealRejection,
    },
    /// A `Db.Decode` / `Json.Decode.Pipeline` `required` / `optional` /
    /// `requiredAt` / `custom` combinator is hand-nested rather than threaded
    /// with `|>`. The combinators bind fields to the constructor in the order
    /// they RECEIVE the accumulator, so the innermost hand-nested call binds
    /// first — reversing source order and silently swapping any two same-typed
    /// fields with no type error. Rejected fail-closed; the message shows the
    /// order-preserving `|>` rewrite. [IPE-N0040]
    NestedDecoderPipeline,
    /// `Ipe.Codec.auto` cannot derive a codec for the witness it was applied to.
    /// The derive elaborates a record type into the field-by-field `Codec` a
    /// hand-written codec would build; a witness that is not an annotated record
    /// value, or a record carrying a field whose type has no derivable leaf codec
    /// (a function, a `Secret`, a data-carrying ADT, an opaque handle), has no
    /// such elaboration. Rejected fail-closed at the call site — there is no
    /// partial codec and no deferred emit failure. `reason` names the specific
    /// rule; `field` names the offending field (empty when the witness itself is
    /// wrong rather than one of its fields). [IPE-N0041]
    CodecAutoUnderivable {
        reason: CodecAutoRejection,
        field: Box<str>,
    },
    /// A `f = Kernel.kernel "Name"` kernel-alias binding appears in USER source. A
    /// kernel alias binds a name directly to a built-in kernel, bypassing the
    /// capability model: an unsafe-tier kernel (a raw-`<script>` sink, a secret
    /// reveal, a raw SQL exec) is reachable through it with no `unsafe`
    /// disclosure and no `.Unsafe` import to acknowledge. Minting a kernel is
    /// therefore the sole privilege of driver-vouched
    /// [`crate::resolve::ModuleOrigin::EmbeddedStdlib`] / `FfiInterface` modules
    /// (the standard library and the generated FFI interface); user code reaches
    /// a kernel only through the sanctioned surface that imports and discloses
    /// it. Mirrors the `Ffi.binding` origin gate — `Kernel.kernel` in user source
    /// is unrepresentable, not merely discouraged (Security #1, fail-closed).
    /// `alias` is the raw kernel string the binding named. [IPE-N0042]
    KernelAliasInUserSource { alias: Box<str> },
    /// A top-level `config` binding (the app's cross-cutting `List (Setting
    /// shape)`) is declared but never threaded into an app entry, so it is inert
    /// data the runtime never installs. Mirrors the discarded-`Task` lint
    /// posture (IPE-L0141): a value whose whole purpose is a runtime effect must
    /// reach the site that consumes it. A `config` binding is consumed only by
    /// being passed to a shape app entry (`Web.tea` / `Web.appWith`); one left
    /// unthreaded silently drops every setting it lists (a missed host bind, an
    /// un-enforced CSRF posture, an unset secret), so it is rejected here rather
    /// than compiled into an app that ignores it. [IPE-N0043]
    DiscardedConfig,
    /// A `CustomElement.fromFile "<js-path>"` use is refused, for its shape or for its file.
    ///
    /// Like the `Kernel.kernel` literal gate, `CustomElement.fromFile` is legal
    /// ONLY as the entire body of a `CustomElement`-annotated binding, applied
    /// to a SINGLE STRING LITERAL naming the author's widget-hook JS file. The
    /// JS source is a VALUE argument, never a type parameter — the two seal
    /// params are the down/up types only. `cause` is one of two families:
    /// * [`CustomElementRefusal::Shape`] — canon refuses the use site itself (a
    ///   non-literal argument, a bare or nested reference, a missing or other
    ///   annotation, a parameterised binding, a rooted path);
    /// * [`CustomElementRefusal::File`] — the shape is right, and the build stage
    ///   that owns the project root refuses the file it names (outside the
    ///   project, missing, unreadable, or sharing its tag with another file);
    /// * [`CustomElementRefusal::FromDependency`] — a dependency's module holds
    ///   the constructor, and only the project's own modules name a widget file.
    ///
    /// Fail-closed (Security #1): a build-time path is cleaned, contained,
    /// read whole and proven unique before the widget can be registered. [IPE-N0044]
    CustomElementCtorMalformed { cause: CustomElementRefusal },
    /// `main` selects its shape at runtime: after peeling application, `let`, and
    /// `\… ->` the head of `main`'s body is an `if` / `case` whose branches reach
    /// app entries (`Web.tea` / `Tui.tea` / `Cli.tea`). A program's shape is
    /// pinned by the entry head at compile
    /// time, not chosen from a runtime value — so a shape-branching `main` fails
    /// closed here (static pinning, Correctness #2). The carrying
    /// [`Diagnostic::Name`] span points at the branching head. [IPE-N0045]
    RuntimeBranchedMain,
    /// `Web.tea`'s `init` field has an annotation whose first argument is a free
    /// type variable (`a`, `req`, etc.) rather than the concrete `WebReq` type.
    /// The request type is always `WebReq` — the SSR/request-context shape is
    /// not user-choosable. Writing `init : a -> …` hides the concrete type and
    /// makes the app's init signature a lie: the function is compiled as if it
    /// accepts any type, defeating SSR path/query/cookie access. Use the concrete
    /// annotation `init : WebReq -> (Model, Cmd Msg)` or omit the annotation and
    /// let inference fill in `WebReq`. [IPE-N0046]
    WebInitPolyArg,
    /// A standard-library module is imported in a shape × runtime placement the
    /// library single-source-of-truth table does not admit (spec § 5). A
    /// program's placement is fixed by two orthogonal axes — its shape (what
    /// `view` renders, pinned by `main`) and, for the Web shape, its runtime
    /// (co-located `served` vs sandboxed `client`). One table classifies every stdlib
    /// module by the placements it is admissible in; an import outside that set
    /// is refused here at resolve time, before any downstream cargo build (THE
    /// SEAL) can break and before a native effect could reach a sandboxed
    /// browser bundle (Security > ease of use, fail-closed). The carried
    /// [`ModulePlacementRejection`] names the module, the placement, and why the
    /// two axes forbid it, so the rendered message teaches the fix. [IPE-N0047]
    ModuleNotAllowedInPlacement(Box<ModulePlacementRejection>),
    /// Two DISTINCT Ipê definitions collapse to one generated Rust identifier
    /// after name mangling — the backend's `naming.rs` fold is not injective, so
    /// e.g. `Std.Ui.borderRounded` and `Std.Ui.Border.rounded` both fold to
    /// `std_ui_border_rounded`, and `firstName` / `first_name` both fold to the
    /// witness trait `IpeHasFirstName`. Emitting both items under one name is
    /// `rustc` E0428, so the backend fails closed here rather than emit a broken
    /// crate. Unlike [`NameError::DuplicateValue`] (a genuine same-name source
    /// redefinition, carrying real spans), this is a mangling collision between
    /// two differently-spelled Ipê definitions; the IR carries no source spans,
    /// so it names both Ipê definitions and the shared Rust name and asks for a
    /// rename. [IPE-N0048]
    RustNameFold {
        /// The first (already-claimed) Ipê definition, as a dotted path.
        first: Box<str>,
        /// The second Ipê definition that folds onto the same Rust name.
        second: Box<str>,
        /// The generated Rust identifier both definitions produce.
        rust_name: Box<str>,
        /// Whether the collision is in the value or type namespace — selects the
        /// noun the message uses.
        kind: RustNameFoldKind,
    },
    /// A single pattern binds the same variable name more than once (e.g.
    /// `( x, x )`). Each bound name is a distinct value in the branch body, so
    /// two bindings of one name are ambiguous; the pattern is rejected rather
    /// than silently shadowing one with the other. `first` is the span of the
    /// earlier binder. [IPE-N0049]
    DuplicatePatternBinder { name: Box<str>, first: Span },
    /// A **Script** (a `main : Task Error ()` whose head is a plain `Task`, not a
    /// shape entry) imports a shape's view/UI module. A Script renders nothing —
    /// it has no `view` — so the imported UI never reaches a screen. This is a
    /// **Warning**, not a rejection: the program is a legal Script and still
    /// compiles. The hint nudges toward the entry the author likely meant
    /// (`main = <Shape>.app { … }`). `shape_ui_module` is the offending imported
    /// UI path; `shape` is the shape it belongs to; `entry` is the app entry that
    /// would render it. [IPE-N0050]
    ScriptImportsShapeView {
        shape_ui_module: Box<str>,
        shape: Box<str>,
        entry: Box<str>,
    },
    /// An app entry (`Web.tea`, `Web.embed`, `Web.appWith`, `Tui.tea`,
    /// `Cli.tea`, `Worker.tea`, …) is referenced inside a definition generic
    /// over a type variable its cfg still mentions — a helper generic over `msg`
    /// that builds the cfg. The running app stores, serialises, compares, and
    /// prints its model and messages, which needs one concrete `Model` / `Msg`;
    /// an unfixed type variable there is refused rather than deferred to a
    /// failing Rust build (THE SEAL). `entry` is the entry's qualified name,
    /// `type_var` the offending variable, `reach` whether the entry is proven
    /// to mention it or only cannot be proven free of it. [IPE-N0051]
    GenericAppEntry {
        entry: Box<str>,
        type_var: Box<str>,
        reach: GenericAppEntryReach,
    },
    /// An app entry whose model or message type the program never fixes — an
    /// `update` that ignores its message and a view that emits none leave
    /// `msg` a type variable no definition is generic over. The running app
    /// needs one concrete `Model` / `Msg` exactly as for
    /// [`NameError::GenericAppEntry`]. `entry` is the entry's qualified name.
    /// [IPE-N0051]
    UnpinnedAppEntry { entry: Box<str> },
    /// A `Tui.tea` / `Cli.tea` config still passes terminal input as a field.
    ///
    /// The entry config is the canonical four TEA fields (`init` /
    /// `update` / `view` / `subscriptions`); input is a subscription. `entry` is
    /// the entry (`Tui.tea`), `field` the stray field (`onKey`), and `sub_module`
    /// the shape's `Sub` module whose same-named member replaces it
    /// (`Ipe.Tea.Tui.Sub`). [IPE-N0052]
    InputFieldIsSubscription {
        entry: Box<str>,
        field: Box<str>,
        sub_module: Box<str>,
    },
    /// A row-parameter argument of a type alias cannot extend the alias's record.
    ///
    /// `alias` is the alias applied (`Named` for `type alias Named r = { r |
    /// name : String }`) and `fault` says why its row argument is refused.
    /// [IPE-N0053]
    AliasRowArgument {
        alias: Box<str>,
        fault: AliasRowFault,
    },
    /// A `let` binds a name that an earlier binding of the same `let`, or an
    /// enclosing function scope, already bound. A name keeps one value
    /// throughout its scope, so the second binding is refused rather than
    /// shadowing the first. `first` is the earlier binder's span. [IPE-N0054]
    LetRebinding { name: Box<str>, first: Span },
    /// A `let` binding's value names something the same `let` binds only at or
    /// after it: a binding sees the bindings above it, not itself or those
    /// below. `bound` is the binder's span. [IPE-N0055]
    LetUsedBeforeBound { name: Box<str>, bound: Span },
    /// The project imports a module its dependency `package` holds but does
    /// not list in its `exposedModules`. [IPE-N0060]
    DependencyModuleInternal { module: Box<str>, package: Box<str> },
    /// An import crosses a package boundary the importer may not cross: a
    /// dependency reaching the project, another dependency, a generated FFI
    /// interface or a native FFI module, or a stdlib or FFI interface module
    /// reaching a dependency. [IPE-N0061]
    ImportOutsidePackage {
        module: Box<str>,
        importer: PackageSide,
        target: PackageSide,
    },
    /// `Ipe.Ui.Form.fields` is used other than as a call with one non-empty
    /// record, written at the call or bound to a name by a `let`, from which
    /// the compiler reads the field names.
    /// [IPE-N0056]
    FormFieldsMalformed { cause: FormFieldsFault },
}

/// Which package side of an import an [`NameError::ImportOutsidePackage`]
/// names.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PackageSide {
    /// The project's own `src/` and `tests/` modules.
    Project,
    /// The compiler's injected stdlib.
    Stdlib,
    /// A driver-generated `Rust.*` FFI interface module.
    Foreign,
    /// A native FFI kernel module (`Ipe.Ffi.*`).
    NativeFfi,
    /// The declared dependency of this name.
    Dependency(Box<str>),
}

/// Why a [`NameError::FormFieldsMalformed`] refuses a use of `Form.fields`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FormFieldsFault {
    /// The argument is neither a record literal nor a name.
    NotARecordLiteral,
    /// The argument is a name that no `let` binds directly to a record literal.
    NotALocalRecord,
    /// The name is used without being called where it is written.
    NotCalled,
    /// The call has more than the one record argument.
    ExtraArgument,
    /// The record literal has no field.
    EmptyRecord,
}

/// Why a [`NameError::AliasRowArgument`] refuses a row-parameter argument.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AliasRowFault {
    /// The argument is not a record or a type variable; `found` names it.
    NotARecord { found: Box<str> },
    /// The argument's record already has the alias's own label `field`.
    FieldClash { field: Box<str> },
}

/// How a [`NameError::GenericAppEntry`] refusal relates the entry to its
/// generic — selects the rendered message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GenericAppEntryReach {
    /// The entry's solved instantiation mentions the generic.
    Mentioned,
    /// The generic is in scope and no type information shows whether the
    /// entry's model or message reaches it (a row generic of the annotation,
    /// or an entry reference with no solved type); refused fail-closed.
    Undetermined,
}

/// Which namespace a [`NameError::RustNameFold`] collision falls in — selects
/// the noun the rendered message uses ("value" vs "type").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RustNameFoldKind {
    /// A value-namespace fold: two functions, or a record struct / row-witness
    /// trait, collapsing onto one Rust identifier.
    Value,
    /// A type-namespace fold: two enums collapsing onto one Rust type name.
    Type,
}

impl RustNameFoldKind {
    /// The noun for this namespace, used in the rendered message.
    #[must_use]
    pub const fn noun(self) -> &'static str {
        match self {
            Self::Value => "values",
            Self::Type => "types",
        }
    }
}

/// Why a standard-library module is not admissible in a shape × runtime
/// placement, reported inside [`NameError::ModuleNotAllowedInPlacement`].
///
/// Boxed on the `NameError` so `Diagnostic` stays under clippy's
/// `result_large_err` threshold. `module` is the offending import path;
/// `placement` is the human placement phrase (`script`, `terminal`, `server`,
/// `web served`, `web client`); `reason` selects the kind-teacher sentence and its
/// suggested fix (spec § 6). The prose lives with the renderer so the message
/// set is itself a single source of truth.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ModulePlacementRejection {
    /// The offending stdlib import path, e.g. `Ipe.Db.Store`.
    pub module: Box<str>,
    /// The program's placement phrase, e.g. `web client`.
    pub placement: Box<str>,
    /// Why this module family is inadmissible in that placement.
    pub reason: ModulePlacementReason,
}

/// The specific library-SSOT rule a rejected import broke (spec § 5, § 6).
///
/// Each variant selects a distinct kind-teacher sentence naming what is wrong,
/// the big-picture reason (which of the two axes forbids it), and the fix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModulePlacementReason {
    /// A native effect (`Ipe.Db` / `Ipe.File` / `Ipe.Http.Server` / a secret) in
    /// a sandboxed `client` runtime — the DB/secret-to-browser leak. Move it behind
    /// an HTTP boundary, or deliver as `web` (served).
    NativeEffectInSandbox,
    /// A `Ipe.Browser.*` host capability in a placement with no JS host
    /// (`terminal` / `server` / `script`).
    BrowserOutsideBrowserHost,
}

/// Why `Ipe.Codec.auto` could not derive a codec.
///
/// Reported inside [`NameError::CodecAutoUnderivable`]. Each variant names a
/// distinct non-derivable category so the diagnostic teaches the specific rule
/// broken and points at the sanctioned explicit-codec escape.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CodecAutoRejection {
    /// The witness argument is not a bare reference to a top-level value carrying
    /// a record-type annotation — the one form whose fields the derive can read.
    WitnessNotRecordValue,
    /// `auto` was applied to the wrong number of arguments (it takes exactly one
    /// witness value).
    ArityMismatch,
    /// A field is a `Secret` or a reserved sink type — encoding it to JSON or a
    /// column is exactly the leak the Security principle forbids.
    SecretField,
    /// A field is a function type — not a serialisable value.
    FunctionField,
    /// A field is a data-carrying ADT, an opaque handle, an effect/decoder
    /// carrier, or otherwise has no derivable leaf codec. The escape is an
    /// explicit `Codec` (`taggedUnion`/`varN` for a data ADT).
    UnsupportedField,
    /// A derived record holds more fields than one decoder pipeline feeds its
    /// constructor. The escape is grouping the fields into nested records.
    TooManyFields {
        /// The record's field count.
        fields: usize,
        /// The widest record one derived decoder builds.
        max: usize,
    },
}

/// Which asserted-call surface a callee names.
///
/// Both spellings mint the SAME [`AssertedPath`] and the same generated
/// forwarder; they differ only in how the path is written at the call site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssertedCallee {
    /// The legacy single-literal spelling `Rust.Ffi.call "<crate>::<path>"`.
    Call,
    /// The taxonomy-native two-literal spelling
    /// `Rust.fn "<crate>" "<path>"` (`import Ipe.Ffi.Rust as Rust`).
    RustFn,
    /// The native-constant two-literal spelling
    /// `Rust.const "<crate>" "<path>"` — an infallible bare-scalar read.
    RustConst,
}

impl AssertedCallee {
    /// The name the call site writes.
    #[must_use]
    pub const fn spelling(self) -> &'static str {
        match self {
            Self::Call => "Rust.Ffi.call",
            Self::RustFn => "Rust.fn",
            Self::RustConst => "Rust.const",
        }
    }

    /// The accepted body of a definition using this spelling.
    #[must_use]
    pub const fn accepted_shape(self) -> &'static str {
        match self {
            Self::Call => "Rust.Ffi.call \"<crate>::<function>\"",
            Self::RustFn => "Rust.fn \"<crate>\" \"<function>\"",
            Self::RustConst => "Rust.const \"<crate>\" \"<constant>\"",
        }
    }
}

/// Why an IPE-N0038 asserted call is refused.
///
/// Carried by [`NameError::AssertedCallMalformed`] and rendered in one place,
/// so no producer lays out its own prose.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AssertedCallRefusal {
    /// The definition takes parameters on the left of the `=`.
    TakesParameters,
    /// The definition has no type annotation to assert.
    NoAnnotation,
    /// The call is only part of the definition's body.
    NotWholeBody,
    /// The spelling is referenced without being applied.
    BareReference,
    /// `Rust.Ffi.call` is applied to no arguments at all.
    NoArguments,
    /// The call does not take the literal arguments its spelling names a path with.
    PathArity,
    /// A path argument is not a string literal.
    NonLiteralArgument,
    /// The path the literals spell breaks a path rule.
    Path(AssertedPathDefect),
    /// Another import owns the `Ffi` qualifier the binding resolves through.
    ForeignFfiQualifier {
        /// The asserted Rust path.
        path: Box<str>,
    },
    /// No generated binding exists for the path.
    NoBinding {
        /// The asserted Rust path.
        path: Box<str>,
    },
    /// `Rust.const` is applied to value arguments.
    ConstTakesArguments,
}

/// The closed set of rules an asserted-call path can break.
///
/// Its rendered text is the detail of the IPE-N0038 diagnostic at the call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssertedPathDefect {
    /// The path is empty.
    Empty,
    /// The path has leading or trailing whitespace.
    SurroundingWhitespace,
    /// The path has no `::` separating the crate from the item.
    NoCrateSeparator {
        /// The path as written.
        raw: String,
    },
    /// The path has an empty `::` segment.
    EmptySegment {
        /// The path as written.
        raw: String,
    },
    /// A segment is not a plain Rust identifier.
    NotAPlainSegment {
        /// The offending segment.
        segment: String,
    },
    /// A segment is the lone `_` wildcard token.
    WildcardSegment,
    /// A segment is spelled as a Rust keyword.
    RustKeyword {
        /// The offending segment.
        segment: String,
    },
    /// The crate half of the two-literal form is itself a `::` path.
    CrateNotSingleIdent {
        /// The crate half as written.
        krate: String,
    },
}

impl std::fmt::Display for AssertedPathDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("the path is empty"),
            Self::SurroundingWhitespace => {
                f.write_str("the path has leading or trailing whitespace")
            }
            Self::NoCrateSeparator { raw } => write!(
                f,
                "`{raw}` has no `::` — the path must name both the crate and the function \
                 (`<crate>::<function>`)"
            ),
            Self::EmptySegment { raw } => write!(f, "`{raw}` has an empty path segment"),
            Self::NotAPlainSegment { segment } => write!(
                f,
                "`{segment}` is not a plain Rust path segment (letters, digits, `_`; \
                 no generics or spaces)"
            ),
            Self::WildcardSegment => {
                f.write_str("`_` is not an identifier and cannot be a path segment")
            }
            Self::RustKeyword { segment } => write!(
                f,
                "`{segment}` is a Rust keyword and cannot be a path segment"
            ),
            Self::CrateNotSingleIdent { krate } => write!(
                f,
                "the crate `{krate}` must be a single identifier, not a `::` path — \
                 name the item beneath it in the second argument"
            ),
        }
    }
}

impl std::error::Error for AssertedPathDefect {}

/// Why an IPE-N0044 `CustomElement.fromFile` use is refused.
///
/// Carried by [`NameError::CustomElementCtorMalformed`] and rendered in one
/// place, so no producer lays out its own prose.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CustomElementRefusal {
    /// The use site is not the one accepted shape (canon).
    Shape(CustomElementShape),
    /// The shape is right; the widget-hook file it names is refused (build stage).
    File {
        /// The cleaned widget path, relative to the entry module's directory.
        path: Box<str>,
        /// Why the file is refused.
        refusal: WidgetFileRefusal,
    },
    /// The constructor sits in a dependency's module, whose path never names a
    /// file of the project (build stage).
    FromDependency {
        /// The dependency whose module holds the constructor.
        package: Box<str>,
    },
}

/// The shape rule a `CustomElement.fromFile` use site breaks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CustomElementShape {
    /// Referenced bare, nested, or applied outside a binding's whole body.
    Unapplied,
    /// The binding carries parameters.
    TakesParameters,
    /// The binding has no type annotation.
    NoAnnotation,
    /// The binding is annotated with a type other than `CustomElement`.
    NotCustomElementAnnotation,
    /// The constructor is not applied to exactly one argument.
    ArgumentCount,
    /// The one argument is not a string literal.
    NonLiteralArgument,
    /// The literal is a rooted path under some separator regime.
    RootedPath,
}

/// Why the build stage refuses a well-shaped `CustomElement.fromFile` file.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum WidgetFileRefusal {
    /// The path resolves outside the project directory.
    Escapes(WidgetPathEscape),
    /// No file exists at the path.
    Missing,
    /// The file exists but cannot be read whole.
    Unreadable(WidgetUnreadable),
    /// Another widget-hook file maps to the same custom-element tag.
    TagCollision {
        /// The path that first claimed the tag.
        other_path: Box<str>,
        /// The shared custom-element tag.
        tag: Box<str>,
    },
}

/// How a widget-hook path leaves the project directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WidgetPathEscape {
    /// A `..` component climbs out.
    ParentTraversal,
    /// The path is absolute.
    Absolute,
    /// A link on the way resolves above the project root.
    OutsideRoot,
}

/// Why an existing widget-hook file cannot be read.
///
/// Holds no host path and no OS message, so the diagnostic is the same on
/// every build machine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WidgetUnreadable {
    /// A link stands where none is followed.
    Link,
    /// The entry is not a regular file (a FIFO, device, socket or directory).
    NotRegularFile,
    /// The open is denied.
    Denied,
    /// Another program holds the file open without sharing it.
    InUse,
    /// The file is longer than the read cap.
    TooLarge {
        /// The cap in bytes.
        cap_bytes: u64,
    },
    /// A directory on the way holds more entries than the cap.
    TooManyEntries {
        /// The cap in entries.
        cap: u64,
    },
    /// A level of the path is not one plain entry name.
    NotPlainName,
    /// The content is not valid UTF-8.
    NotUtf8,
    /// Another filesystem failure, of this kind.
    Io(std::io::ErrorKind),
}

/// Why a `CustomElement` boundary type parameter fails the SEAL.
///
/// Reported inside [`NameError::BoundarySealIllegal`]. Each variant names a
/// distinct non-serialisable category so the rendered diagnostic teaches the
/// specific rule broken rather than a blanket "not allowed".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SealRejection {
    /// A function type (`a -> b`) — not a plain value, not serialisable.
    Function,
    /// An effect carrier — `Cmd`, `Task`, or `Sub`.
    EffectCarrier,
    /// A view value — `Html`, `Element`, `Attribute`, `Event`, or a `Ipe.Ui`
    /// plain type — clonable but not a boundary-serialisable data value.
    ViewValue,
    /// A `Secret` or a reserved sink type (`SqlFragment`, a CSS-safety marker):
    /// a secret- or sink-privileged value must never cross the JS seam.
    SecretOrSink,
    /// A type variable or an open row — the seal is monomorphic and concrete;
    /// prefer-concrete codegen generates one codec per concrete type.
    NonConcrete,
    /// Any other type the seal cannot PROVE is plain-and-safe (an opaque handle,
    /// an async/decoder type, a not-yet-classified builtin). Fail-closed: the
    /// conservative branch refuses it rather than guess.
    NotProvenPlain,
}

/// How a use site reached a module it never imported, reported by IPE-N0034.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum StdlibReach {
    /// A qualified reference `Qualifier.member`, by its qualifier spelling.
    Qualifier(Box<str>),
}

impl StdlibReach {
    /// The spelling the use site wrote.
    #[must_use]
    pub fn spelling(&self) -> &str {
        match self {
            Self::Qualifier(qualifier) => qualifier,
        }
    }
}

/// A candidate module the importing module already imports under an alias.
///
/// Boxed inside [`NameError::ImportRequired`] so `NameError` stays small.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ImportedAs {
    /// The imported module path.
    pub module: Box<str>,
    /// The alias it is imported as.
    pub alias: Box<str>,
}

/// A stdlib module that exports a name nothing where it was written binds.
///
/// Boxed inside [`NameError::NoSuchMember`] and listed by
/// [`NameError::ValueNotFound`], so `NameError` stays small.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StdlibHome {
    /// The module path to import.
    pub module: Box<str>,
    /// The qualifier a bare `import` of it binds.
    pub qualifier: Box<str>,
}

/// The four names IPE-N0035 reports.
///
/// Boxed inside [`NameError::WrongShapeCmdSub`] so `NameError` (and thus
/// [`Diagnostic`]) stays under clippy's `result_large_err` threshold on the
/// `Result<_, Diagnostic>` hot paths.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CmdSubShapeMismatch {
    pub imported: Box<str>,
    pub imported_shape: Box<str>,
    pub app_shape: Box<str>,
    pub expected: Box<str>,
}

/// Which expansion budget was exhausted, reported as part of
/// [`NameError::TypeExpansionTooDeep`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AliasExpansionKind {
    /// The recursion-depth limit was hit (a long straight alias chain).
    Depth,
    /// The node-count budget was exhausted (an exponentially-fanning diamond).
    Nodes,
}

/// The closed set of Ipê types that `{{…}}` interpolation and `Log.*With`
/// attributes accept.
///
/// The single table the type gate (`ipe_types::super_bounds::INTERPOLABLE`),
/// the diagnostic sentence, and the runtime's sealed `IpeInterpolate` impl set
/// are all checked against.
pub const INTERPOLABLE_TYPES: [&str; 5] = ["String", "Int", "Float", "Bool", "Char"];

/// The Ipê types a SQL statement binds as a parameter (`Db.exec`,
/// `Db.query`, `Db.queryDecode`).
///
/// The renderable list the IPE-T0014 sentence names; the types crate asserts
/// it equals the set its SQL-parameter gate accepts.
pub const SQL_PARAM_TYPES: [&str; 5] = ["Int", "Float", "String", "Bool", "SqlValue"];

/// The methods one `Ipe.Server` route may name besides `ANY`, in hint order.
///
/// Mirrors the runtime's routable method set
/// (`ipe_runtime_rust::http_method::HttpMethod::ALL`), which the diagnostics
/// crate cannot import; the backend's route grammar tests assert the two agree.
pub const ROUTABLE_METHOD_NAMES: [&str; 7] =
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// The Ipê types that satisfy the `number` class (`+`, `-`, `*`).
///
/// The single table the type gate (`ipe_types::super_bounds::NUMBER`) and the
/// help line for [`TypeClass::Number`] read.
pub const NUMBER_TYPES: [&str; 2] = ["Int", "Float"];

/// The Ipê types with a built-in ordering: the `comparable` class (`<`, `>`,
/// sorting, a `Set` element, a `Dict` key) at a concrete type.
///
/// The single table the type gate (`ipe_types::super_bounds::ORD` and
/// `COMPARABLE_KEY`) and the help line for [`TypeClass::Comparable`] read.
pub const COMPARABLE_TYPES: [&str; 5] = ["Int", "Float", "Char", "String", "Bool"];

/// A class a constrained type variable owes, as a diagnostic names it.
///
/// A solved variable owing one renders by the class stem (`number`,
/// `comparable`, …), never a bare letter. A [`TypeError::TypeMismatch`] whose
/// concrete side lacks the class carries it, so the help line says what the
/// class admits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum TypeClass {
    /// `+ - *`: exactly [`NUMBER_TYPES`].
    Number,
    /// `< > <= >=`, sorting, and `Set` elements / `Dict` keys.
    Comparable,
    /// `++`: `String` and `List`.
    Appendable,
    /// `== /=`: every type that holds no function.
    Equatable,
}

impl TypeClass {
    /// The stem a variable owing this class renders as.
    #[must_use]
    pub const fn stem(self) -> &'static str {
        match self {
            Self::Number => "number",
            Self::Comparable => "comparable",
            Self::Appendable => "appendable",
            Self::Equatable => "equatable",
        }
    }
}

/// The duty a constrained type variable owes, as a refusal states it.
///
/// Every solver obligation maps to exactly one variant: a class a user can
/// name ([`TypeClass`]), or a duty a kernel imposes on one of its slots. The
/// declaration order is the order a refusal picks among several unmet duties.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Owed {
    /// One of the user-nameable classes.
    Class(TypeClass),
    /// `Debug.log` and `Error.toString`: a value with a rendering at every leaf
    /// (no function).
    Stringify,
    /// A higher-order kernel's callback result: a plain value, never a
    /// function, because the kernel applies its callback at one exact arity.
    PlainCallbackResult,
    /// A SQL parameter: exactly [`SQL_PARAM_TYPES`].
    SqlParam,
    /// `{{…}}` interpolation and `Log.*With` attributes: exactly
    /// [`INTERPOLABLE_TYPES`].
    Interpolable,
}

/// Why a class-named type variable refuses a use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClassRefusal {
    /// The body needs a duty outside the declared class; `write` is the
    /// narrowest class whose name would declare it, when one would.
    Undeclared {
        declared: TypeClass,
        write: Option<TypeClass>,
    },
    /// A number literal meets a `number` variable, whose Rust type no literal
    /// can be written in.
    NumberLiteral,
    /// The `compappend` class, which Ipê does not have: its `comparable` holds
    /// only scalars, so the class would admit `String` alone.
    CompAppend,
}

/// Where a duty was imposed: the kernel that owes it and the reference to
/// that kernel in the source.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DutyOrigin {
    /// The kernel as the user reads it (`Dict.map`).
    pub kernel_label: Box<str>,
    /// The reference to the kernel.
    pub at: Span,
}

/// The argument count of a call against the count its function takes.
///
/// Built only through [`Self::new`], which refuses an equal pair: a call that
/// gives a function exactly the arguments it takes has no arity fault.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ArgCount {
    takes: usize,
    given: usize,
}

impl ArgCount {
    /// The count pair, or `None` when the call gives what the function takes.
    #[must_use]
    pub const fn new(takes: usize, given: usize) -> Option<Self> {
        if takes == given {
            None
        } else {
            Some(Self { takes, given })
        }
    }

    /// How many arguments the function takes.
    #[must_use]
    pub const fn takes(self) -> usize {
        self.takes
    }

    /// How many arguments the call gives it.
    #[must_use]
    pub const fn given(self) -> usize {
        self.given
    }

    /// Whether the call gives more arguments than the function takes.
    #[must_use]
    pub const fn is_surplus(self) -> bool {
        self.given > self.takes
    }
}

/// The binding position a refused pattern sits in (IPE-T0015).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BindingSite {
    /// A parameter of a top-level or `let`-bound function definition.
    FunctionParam,
    /// A parameter of a lambda.
    LambdaParam,
    /// The pattern of a `let` binding.
    LetBinder,
}

/// Why a pattern in a binding position is refused (IPE-T0015).
///
/// Decided once, where the refusal is decided, from the pattern and the union
/// signatures; the renderer draws every word from it.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Refutation {
    /// The type's only constructor: the pattern always matches, but a binding
    /// position does not unwrap constructors.
    SoleCtor {
        /// The constructor the pattern names.
        ctor: Box<str>,
        /// The union it belongs to.
        ty: Box<str>,
    },
    /// One of several constructors.
    Ctor {
        /// The constructor the pattern names.
        ctor: Box<str>,
        /// The first other constructor of its union, in declaration order.
        other: Box<str>,
    },
    /// A literal, which matches one value.
    Literal,
    /// A list pattern, which matches lists of one shape.
    ListShape,
    /// An or-pattern none of whose alternatives matches every value.
    OrPattern,
}

/// Errors raised during type inference / checking.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TypeError {
    /// Coarse "two types failed to unify" (Milestone 0 — retained additively).
    Mismatch,
    /// Coarse "solver step budget exhausted" (Milestone 0 — retained).
    BudgetExceeded,
    /// Two types fail to unify, with rendered expected/found. [IPE-T0001]
    ///
    /// `TyDoc`s are boxed so the `Diagnostic` enum stays small (the `Err`
    /// half of every `DResult` in the compiler).
    TypeMismatch {
        expected: Box<TyDoc>,
        found: Box<TyDoc>,
        /// Optional secondary span of the definition that fixed the type.
        definition: Option<Span>,
        /// The diverging field/row path, e.g. `["user", "age"]`, if applicable.
        path: Box<[Box<str>]>,
        /// The class a constrained type variable on one side owes and the
        /// other side's type lacks, when that is why the two diverge.
        unmet_class: Option<TypeClass>,
    },
    /// A call gives a function more arguments than it takes, or fewer where
    /// its result is used as a finished value. `callee` names the function
    /// when the call names it; `signature` is the function's type. [IPE-T0001]
    CallArity {
        callee: Option<Box<str>>,
        count: ArgCount,
        signature: Box<TyDoc>,
    },
    /// A `-` written `x -y`, spaced from its left operand and glued to its
    /// right one, whose left operand is the function type `found`: a negative
    /// argument written without parentheses. [IPE-T0001]
    NegativeArgument { found: Box<TyDoc> },
    /// Occurs-check failure: `var` would have to equal a type containing it. [IPE-T0002]
    InfiniteType { var: Box<str>, ty: Box<TyDoc> },
    /// The solver step budget `budget` was exhausted. [IPE-T0003]
    StepBudgetExceeded { budget: u64 },
    /// A step budget variable holds no whole number, so no ceiling is
    /// guessed for it. [IPE-T0003]
    BudgetSettingMalformed { budget: StepBudget },
    /// A typed binding has more parameter patterns than its annotation has
    /// arrows. [IPE-T0004]
    TooManyParameters {
        binding: Box<str>,
        signature: Box<TyDoc>,
    },
    /// A case does not cover every constructor; `missing` lists them. [IPE-T0010]
    NonExhaustiveCase { missing: SortedNames },
    /// Two arms cover the same constructor (warning). [IPE-T0011]
    RedundantCaseBranch { constructor: Box<str> },
    /// A `record.field` access whose `field` is not present in the (closed)
    /// record type `record` — or whose base is not a record at all. [IPE-T0012]
    NoSuchField { field: Box<str>, record: Box<TyDoc> },
    /// A record UPDATE (`{ p | message = … }`) on a nominal BUILTIN type
    /// (`PanicInfo` / `TypeInfo` / `ErrorInfo` / `Request`). Those types expose
    /// readable fields through a fixed table (`p.message` type-checks), but
    /// they are not structural records — there is no user-writable
    /// record-update form, and nowhere sound for the updated structural value
    /// to flow. A plain [`TypeError::NoSuchField`] here would be misleading
    /// ("no field `message`" for a field that IS readable). [IPE-T0017]
    BuiltinRecordUpdate { name: Box<str> },
    /// A constructor pattern binds a number of payload sub-patterns that differs
    /// from the constructor's declared field count (`Just` with no payload, or
    /// `Node l r` for a three-field `Node`). [IPE-T0013]
    CtorPatternArity {
        ctor: Box<str>,
        expected: usize,
        found: usize,
    },
    /// A value meets a type variable that owes a duty its type does not
    /// fulfil: `double True`, where `double` adds; a record bound as a SQL
    /// parameter; a callback returning a function to a higher-order kernel.
    /// `owed` is the unmet duty, `found` the offending type, `origin` the
    /// kernel that imposed the duty when one did. [IPE-T0014]
    SuperTypeUnsatisfied {
        owed: Owed,
        found: Box<TyDoc>,
        origin: Option<DutyOrigin>,
    },
    /// A type variable whose name declares a class (`number`, `comparable`,
    /// `appendable`, `equatable`) meets a use its name does not declare.
    /// [IPE-T0014]
    DeclaredClassRefusal {
        /// The variable as the signature spells it.
        var: Box<str>,
        /// What the declaration cannot admit.
        reason: ClassRefusal,
    },
    /// A use of a generic binding leaves one of its type variables
    /// undetermined while that variable owes a duty: no type the program
    /// fixes answers it, so the emitted Rust could not infer one
    /// (`List.length (empties 1)` with `empties : Int -> List comparable`).
    /// [IPE-T0014]
    GenericUndetermined {
        /// The variable as the referenced binding's signature spells it.
        var: Box<str>,
        /// The duty it owes.
        owed: Owed,
    },
    /// A pattern in a binding position (lambda param, function-def head, or
    /// `let` binder) is refused: it can fail to match (`\(Just x) ->`, `\(1) ->`,
    /// `\([a]) ->`), or it unwraps a constructor (`f (Meters n) =`), which a
    /// binding position does not do. Rejecting it here — before lowering —
    /// makes a runtime match-failure on a well-typed program unrepresentable (no
    /// emitted panic arm, no `DoS`/500 surface). The offending sub-pattern's span
    /// rides on the wrapping [`Diagnostic::Type`]. [IPE-T0015]
    RefutablePatternParameter {
        /// The binding position the pattern sits in.
        site: BindingSite,
        /// Why the pattern is refused.
        cause: Refutation,
    },
    /// A top-level catch-all (`_` or a bare variable) in a `case` over a FINITE,
    /// CLOSED, user-evolvable union (a `Head::Adt` — a user `type` or a Prelude
    /// built-in like `Maybe` / `Result`) where the catch-all absorbs a
    /// constructor no earlier arm named. Each remaining variant must be handled
    /// explicitly so that adding a new variant forces an update at this match
    /// site instead of falling through silently. (Error.) `Bool`, `List`, and
    /// open domains are excluded by the pass and never produce this diagnostic.
    /// `constructors` names each absorbed variant. [IPE-T0018]
    WildcardCoversKnownConstructors { constructors: SortedNames },
    /// An **or-pattern** `p1 | p2 | …` whose alternatives do not all bind the
    /// **same set of variable names**. The arm body reads a binder without
    /// knowing which alternative matched, so every name it might read must be
    /// bound on every alternative at one type. `names` lists the variables bound
    /// by some but not all alternatives (the name-set difference). Checked
    /// fail-fast in canon, before the
    /// solver runs; the same-name / different-type half rides the standard
    /// [`TypeError::TypeMismatch`] path instead. [IPE-T0019]
    OrPatternBindingMismatch { names: SortedNames },
    /// A `Task` type constructor applied to a number of type arguments other than
    /// 1 (the internal unary form `Task a`) or 2 (the canonical user annotation
    /// `Task Error a`). Reachable from source because canonicalisation validates
    /// arity only for type *aliases* (`NameError::AliasArity`), never for a
    /// non-alias type-constructor application like `Task Error Int Bool` (3 args)
    /// or a bare `Task` (0 args). Converts a former `CompilerBug` ICE into a clean
    /// fail-closed diagnostic naming the found argument count. [IPE-T0016]
    ///
    /// `carrier` is the async-carrier constructor name — `"Task"` (expects 1
    /// or 2 args), `"Cmd"` / `"Sub"` (expect exactly 1) — so the rendered
    /// message names the actual type the user mis-applied, not always `Task`.
    TaskArity { carrier: &'static str, found: usize },
    /// An `Html` value is used where an `Element` is required — most often a
    /// managed-update-loop (`Web.tea`) `view` whose body called
    /// `Ui.layout` / `Ui.layoutWith` (which turn an `Element` into `Html`) when
    /// the shape wanted the inner `Element` and applies the layout itself. The
    /// remedy is the same wherever it arises: wrap the `Html` with `Ui.html`, or
    /// return the `Element`. Emitted for any `Element`/`Html` unification clash,
    /// so the wildcard-`any` view case — which a plain type-mismatch would blame
    /// generically — reads as this tailored, actionable hint. For the view case
    /// this also keeps the SEAL: rejecting it here means the accepted program
    /// still `cargo build`s (the emitted `ui_layout` would otherwise reject an
    /// `Html` where it wants an `Element`, E0308). [IPE-T0020]
    WebViewReturnsHtml,
    /// A wildcard `any` parameter whose body-solved type is neither an
    /// independent free variable nor one ground type the lowerer can pin.
    ///
    /// Each use of a signature instantiates its own fresh copy of every
    /// wildcard, independent of the scheme's other variables, and the lowerer
    /// mints one independent generic per wildcard occurrence. A wildcard the
    /// body tied to a type variable, shared with another parameter's `any`, or
    /// solved to a structure that still carries a variable therefore has no
    /// single sound lowering: accepting it would emit Rust that fails `cargo`
    /// (E0308). `parameter` is the 1-based parameter the wildcard sits in.
    /// [IPE-T0021]
    WildcardNotIndependent {
        parameter: usize,
        dependence: WildcardDependence,
    },
    /// A type nests deeper than the checker's type ceiling. [IPE-T0022]
    ///
    /// `depth` is the measured depth, saturated at `u16::MAX`, and `limit` the
    /// ceiling it passed. The type itself is never carried: printing a type
    /// past the ceiling would walk that same depth.
    TypeTooDeep { depth: u16, limit: u16 },
    /// A type unfolds to more nodes than the checker's size ceiling. [IPE-T0023]
    ///
    /// `limit` is the node ceiling and `origin` what built the type. The type
    /// itself is never carried: printing it would unfold every one of those
    /// nodes.
    TypeTooLarge { limit: u64, origin: TypeSizeOrigin },
    /// A custom type reaches itself with one of its parameters wrapped in a
    /// larger type, so its uses nest without bound. [IPE-T0024]
    ///
    /// `union` names the custom type refused and `param` the parameter that
    /// grows on the way around the cycle.
    ExpansiveRecursion { union: Box<str>, param: Box<str> },
}

/// Which step budget a setting names, under [`TypeError::BudgetSettingMalformed`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StepBudget {
    /// The whole-program constraint solver's step ceiling.
    Solver,
    /// The per-`case` exhaustiveness pass's work ceiling.
    Exhaust,
}

impl StepBudget {
    /// The environment variable that sets this budget.
    #[must_use]
    pub const fn variable(self) -> &'static str {
        match self {
            Self::Solver => ipe_env::registry::SOLVER_BUDGET.name(),
            Self::Exhaust => ipe_env::registry::EXHAUST_BUDGET.name(),
        }
    }
}

/// What built a type past the size ceiling, under [`TypeError::TypeTooLarge`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TypeSizeOrigin {
    /// A value's inferred type.
    Value,
    /// A custom type's constructor instantiating a type of its own recursive
    /// group with larger arguments.
    Declaration,
}

/// Why a wildcard `any` parameter has no independent lowering, under
/// [`TypeError::WildcardNotIndependent`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum WildcardDependence {
    /// The body unified the wildcard with an annotation type variable, named
    /// when it is one of the signature's own variables.
    TypeVariable { name: Option<Box<str>> },
    /// The body unified the wildcard with the wildcard of an earlier
    /// parameter (1-based) that is no single ground type.
    SharedWith { parameter: usize },
    /// The body solved the wildcard to a structure that still carries a type
    /// variable or an open record.
    PartialStructure { found: Box<TyDoc> },
}

/// How `main`'s inadmissible return type should be named in the
/// [`LowerError::NonEntryMain`] message.
///
/// `Bare` carries a single type-name identifier (`"Int"`, `"String"`, …) that
/// the renderer will article-wrap: `an_article("Int")` → `` an `Int` ``.
/// `Phrase` carries a complete noun phrase that already contains backticks
/// (the catch-all "value that is not a `` `Task` ``"); the renderer emits it
/// verbatim — no article, no extra backticks.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum MainRetName {
    /// A bare type identifier: wrap with an article and backticks.
    Bare(&'static str),
    /// A complete noun phrase with embedded backticks: emit verbatim.
    Phrase(&'static str),
}

/// Declare [`Feature`] with its complete [`Feature::ALL`] list.
macro_rules! features {
    ($(#[$enum_meta:meta])* pub enum Feature { $($(#[$meta:meta])* $variant:ident,)+ }) => {
        $(#[$enum_meta])*
        pub enum Feature {
            $($(#[$meta])* $variant,)+
        }

        impl Feature {
            /// Every feature, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
        }
    };
}

features! {
/// A language feature that the Milestone-0 lowerer does not yet support. Each
/// maps to an `IPE-L01##` code; the `[feature: …]` tag matches the spec.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Feature {
    /// Wildcard/variable/literal patterns. [IPE-L0100]
    CasePatternKinds,
    /// Binary operators other than `+`/`-`. [IPE-L0101]
    BinOps,
    /// A value whose type stays fully polymorphic — the solver never pinned it
    /// to a concrete instance, so the lowerer cannot monomorphise it (the
    /// backend emits generic *functions*, but cannot yet represent an
    /// under-determined polymorphic *value*). [IPE-L0102]
    Polymorphism,
    /// Function types in argument/return position of a value annotation. [IPE-L0103]
    HigherOrderValues,
    /// Task types other than `Task ()`. [IPE-L0104]
    TaskResults,
    /// Non-variable function parameters. [IPE-L0105]
    ParamPatterns,
    /// Unannotated top-level functions with parameters. [IPE-L0106]
    UntypedFunctions,
    /// Bare function references / non-name callees. [IPE-L0107]
    FirstClassFunctions,
    /// A function value that reaches a position on another function carrier inside a container.
    ///
    /// A function is emitted on a direct `Box` carrier or a shared `Arc`
    /// carrier. Where a value meets a position planned on the other carrier
    /// at the top level, lowering converts it; under a `Maybe`/`Result`
    /// payload, or through a generic type argument, the conversion would
    /// rebuild the container, so the program is refused here rather than
    /// emitted as Rust `cargo` rejects. [IPE-L0107]
    FnCarrierConflict,
    /// Kernel calls beyond the supported set. [IPE-L0108]
    Kernels,
    /// A call whose argument count differs from the callee's declared arity:
    /// partial application (`add 2` where `add` takes two) or over-application
    /// across the arity boundary (`f 1 2` where `f` takes one). [IPE-L0110]
    PartialOverApplication,
    /// A functional update `{ r | … }` on a record whose type is generic (a field
    /// typed by a type variable). The backend copies the base record with
    /// `.clone()`, which needs the type parameter to be `Clone`-bounded —
    /// bounded generics are unsupported, so this is a not-yet gap rather than
    /// broken Rust. Field access + construction on generic records DO work.
    /// [IPE-L0111]
    BoundedRecordUpdate,
    /// A RECORD sub-pattern nested inside a constructor payload or a tuple
    /// element (`Just { x }`, `( { x }, y )`). The lowerer handles nested
    /// variable / wildcard / constructor / tuple sub-patterns, and a record pattern at the
    /// `case` scrutinee or a `let` destructure — but a record pattern in a
    /// nested carrier needs that carrier's record type threaded to the lowerer,
    /// which lands later. The plain nested shapes (`Just (a, b)`,
    /// `Node (Node …) x r`) are accepted; only the nested-record carrier is
    /// gated here. [IPE-L0112]
    NestedPayloadPatterns,
    /// An `as`-alias in a REFUTABLE match-arm position whose inner pattern
    /// itself needs Rust-level runtime dispatch (a nested constructor,
    /// literal, or list/cons pattern anywhere) — `Just ((Ok x) as w)`. The
    /// common alias shape (`(a, b) as w`, dispatch-free) is fully supported;
    /// only a dispatch-NEEDING inner is gated here, because honoring it
    /// soundly by value would double-move a non-`Copy` payload
    /// and honoring it by reference would require matching the
    /// whole arm by reference — a materially larger redesign. [IPE-L0128]
    AliasOverRefutablePayload,
    /// A routed `Web.tea` (Model with a `page` field + `routes`) compiled
    /// with `--target wasm`. The browser client runs the single-page loop
    /// today; the client-side router is a staged follow-up. [IPE-L0129]
    WasmRoutedApp,
    /// A data constructor named as a first-class function *value* — referenced
    /// bare (`map Just xs`) or partially applied (`Node l 1` for a three-field
    /// `Node`). The lowerer handles a *saturated* construction (`Just 5`, `Node l 1 r`);
    /// constructor-as-function awaits the same first-class-value machinery as a
    /// partially-applied top-level function. [IPE-L0113]
    CtorAsFunction,
    /// A function value stored in a CONSTRUCTOR PAYLOAD — declared
    /// (`type Box = Mk (Int -> Int)`) or laundered there through a type variable
    /// (`type Box a = Mk a` applied as `Mk (\n -> n + 1)`). The generated Rust
    /// enum derives `Clone`/`Debug`/`PartialEq` + `IpeStringify`, none of which a
    /// `Box<dyn Fn>` payload field satisfies, so accepting it would emit
    /// cargo-failing Rust. The sibling of [`Self::FirstClassFunctions`] (a
    /// function in a *record* field), split out so the message names the
    /// constructor-payload carrier and blames the construction site. [IPE-L0114]
    CtorPayloadFunction,
    /// A tuple pattern used in a position the lowerer cannot yet handle: a
    /// `case` on a tuple with MORE THAN ONE arm (needs product/literal-pattern
    /// exhaustiveness), or a tuple destructure binder (a single-arm tuple `case`
    /// or a tuple function parameter) whose element is REFUTABLE — a constructor
    /// or literal — so the binding could fail at run time. The lowerer supports
    /// a single irrefutable tuple destructure (elements are variables / wildcards /
    /// nested irrefutable tuples); the richer shapes land later. [IPE-L0115]
    TuplePatternMatch,
    /// A refutable pattern-discrimination shape the lowerer cannot yet route to
    /// a Rust `match`. Several `case` arms head-matching the same CONSTRUCTOR and
    /// discriminating on their nested sub-patterns (`Som (Som x)` then `Som Non`
    /// then `Non`) ARE supported — each arm lowers one-to-one to a Rust arm in
    /// source order. This gate is reserved for the shapes that still lack their
    /// carrier: a list pattern in a constructor whose elements are not binders
    /// or literals, or that sits below a direct argument; a binding list
    /// pattern over effect elements in a constructor; an aliased cons tail or a
    /// string literal over effect elements; a nested list arm with no final
    /// catch-all; and an or-pattern that cannot be split into arms. The
    /// exhaustiveness checker validates the `case` first (a non-exhaustive one is
    /// IPE-T0010), so an unsupported shape reaching here is gated cleanly rather
    /// than mis-lowered. [IPE-L0116]
    NestedCtorDiscrimination,
    /// A `Set Float` or `Dict Float v`. Ipê's `Float` is `comparable`, so the
    /// type checker accepts it (the typing follows Ipê); but the Rust backings
    /// — `BTreeSet<f64>` / `HashMap<f64, V>` — cannot exist, because `f64`
    /// implements neither `Ord` (no total order: NaN) nor `Hash` / `Eq`. This
    /// is a deliberate backend divergence, not an unimplemented feature: a
    /// `Float`-keyed collection has no sound Rust representation in the standard
    /// library, so it is rejected here at lowering rather than emitting Rust
    /// `cargo` rejects. Divergence from Ipê, rationale: Rust backend capability.
    /// [IPE-L0117]
    FloatKeyedCollection,
    /// The cfg record for an app entry point (`Web.tea` / `Tui.tea`
    /// / `Cli.tea`) was written as a let-bound
    /// variable (or any non-record expression) rather than an inline record
    /// literal. The Rust backend reads the cfg's field expressions directly at
    /// the call site to emit the runtime entry call, so a non-literal cfg has no
    /// fields to read. Inline the record until non-literal cfg lowering lands.
    /// [IPE-L0119]
    LetBoundAppCfg,
    /// A function/task/decoder value captured by a closure can only be
    /// called, not forwarded; bind the result outside the closure or wrap
    /// the forwarding in a named top-level function. [IPE-L0125]
    NonCloneCapture,
    /// A binding whose type embeds a function (a bare function value, or one
    /// held inside a `Maybe`/`Result`/user-union payload) was used more
    /// than once in a value-consuming (non-callee) position. `Box<dyn Fn>` is
    /// not `Clone`, so a second consuming use would double-move in the
    /// emitted Rust (E0382). Calling the function is unlimited (a call
    /// borrows, never moves); only a second non-call use is rejected. A
    /// narrow, conservative gate — superseded once a general last-use clone
    /// pass (an extension of [`Self::NonCloneCapture`]'s analysis) lands.
    /// [IPE-L0127]
    FunctionValueReuse,
    /// A foreign opaque handle bound from an FFI crate (`Rust.*` interface) was
    /// used more than once in a value-consuming position. The handle is the real
    /// foreign Rust type, which need not be `Clone` (e.g. `bevy_ecs::World`), so
    /// the multi-use `.clone()` the backend would insert may not compile. Fails
    /// closed here rather than emitting a `cargo`-rejecting clone. Thread the
    /// handle linearly (use a receiver-returning method, then read it once at the
    /// end) until borrow-threaded FFI receivers land. [IPE-L0130]
    ForeignHandleReuse,
    /// A row-polymorphic record annotation `{ r | f : T }` in a position with no
    /// backend emission. An argument-position open row of one or more
    /// closed-typed fields IS emittable — it erases to a rustc generic bounded by
    /// one field-witness trait per field, monomorphised per call-site shape. This
    /// feature gates the forms that have no emission yet: an open row in return
    /// position, nested under a container / record / tuple, or one whose field
    /// type itself embeds an open row. Use a closed record annotation, or drop
    /// the annotation and let the parameter's shape be inferred at its call site,
    /// until each such form lands. [IPE-L0131]
    RowPolyRecordAnnotation,
    /// A `Js.send` payload or a `Js.subscribe` decoder crossed the Ipê↔JS port
    /// seam with a type that is NOT seal-legal: a `Secret` or reserved-sink type
    /// (a secret must never be serialised to JS), an untyped `Value`/`Json` (the
    /// untyped channel cannot be spelled — name the payload with a declared ADT
    /// instead), a function, an effect carrier, or another non-plain value. The
    /// crossing value must be a plain, closed, concrete value type, exactly the
    /// seal the `CustomElement down up` boundary enforces. Fail closed here rather
    /// than serialise a value the boundary cannot prove safe. [IPE-L0148]
    JsPortBoundarySeal,
    /// A collection element that embeds a function reached a collection kernel
    /// that cannot represent it: an equality-/ordering-requiring kernel
    /// (`List.member` / `List.sort` / `List.unique` / `List.maximum` /
    /// `List.minimum`), or a higher-order kernel whose mapper/comparator frontier
    /// is not yet function-aware (`List.partition` / `List.map2`…`5` / `Dict.map`
    /// / `Dict.foldl`/`foldr` / `Dict.filter` / `Dict.partition`). A stored
    /// function value is carried on the `Clone` `Arc<dyn Fn>` carrier, so it CAN
    /// live in a `List`/`Dict` value and flow through the frontier-closed
    /// `List.map` family; but the equality/ordering kernels have no comparison for
    /// it, and the open-frontier kernels would pass it to a `Box`-carrier closure
    /// parameter (`Arc`-vs-`Box` mismatch). Rejected here at lowering — the
    /// element capability audit (`StdlibKernel::element_capability`) forbids these
    /// kernels over a function element — rather than emitting Rust `cargo`
    /// rejects. [IPE-L0134]
    FunctionElementEquality,
    /// A higher-order kernel reference whose solved callback final result is a function.
    ///
    /// The runtime kernel takes an exact-arity closure, while the IR flattens a
    /// curried callback into one multi-parameter function, so the partial
    /// application the kernel would have to build has no representation.
    /// The type checker refuses this first (IPE-T0014 / IPE-T0001); this is
    /// the lowering backstop keyed on the resolved kernel. [IPE-L0154]
    HofCallbackFunctionResult,
    /// A collection mapper whose stored-function re-carrying needs more eta parameters than one call site may draw.
    ///
    /// The wrapper around a named mapper binds one parameter per mapper
    /// argument and each `Arc`-to-`Box` adapter one per function argument;
    /// the eta pool charges every call site a fixed ceiling, so a demand past
    /// it is refused rather than overrunning the pool. [IPE-L0155]
    EtaSiteLimit,
    /// A binding whose type is not `Clone` — a `Task`/`Cmd`/`Sub` effect value,
    /// bare or inside a `Maybe`/`Result`/tuple/record/user-union payload — was
    /// used more than once in a value-consuming position. A generic union
    /// derives `Clone where T: Clone`, but the concrete payload here is a
    /// `Task`/`Cmd`/`Sub` (an opaque boxed future — never `Clone`), so the
    /// value-reuse rewrite has no sound `.clone()` to insert: a second consuming
    /// use would double-move in the emitted Rust (E0382 / E0277). Sibling to
    /// [`Self::ForeignHandleReuse`] (an FFI foreign handle) and
    /// [`Self::FunctionValueReuse`] (an embedded function value) — the same
    /// non-`Clone`-reuse SEAL, for the effect-carrier payload those two do not
    /// cover. Thread the value linearly (use it once) instead. [IPE-L0135]
    NonCloneValueReuse,
    /// A shared handler captured a value it cannot copy per call.
    ///
    /// A `Stream.stream` request handler or a `Ui`/`Html` event handler (the
    /// `requires_sync_capture` kernels) is shared and called again and again,
    /// and each captured local is cloned into it, so a capture must be `Clone`:
    /// a destructure-bound function, a `Task`/`Cmd`/`Sub`, or a capture whose
    /// type could not be resolved is refused. Bind a captured function with a plain `let` or take
    /// it as a parameter, and build a captured task inside the handler. A
    /// partially-applied or point-free handler kernel is a separate fact,
    /// [`LowerError::UnsaturatedHandlerKernel`]. [IPE-L0126]
    StreamHandlerCapture,
    /// A closure a partial application rebuilds would move a value it cannot copy.
    ///
    /// A partial or over-application passed as a function value is rebuilt as a
    /// closure over its supplied arguments. When one of those arguments reads a
    /// `Task` or `Decoder` value, or a function bound by a pattern, the closure
    /// moves that value on its first call, so it may run only once; it is
    /// refused wherever the receiving position may call it again (a `List.map`
    /// mapper, a stored or returned function, a user-function argument). The
    /// span is the moved value's use. Take the function as its own parameter or
    /// bind it with a plain `let`, or write an explicit lambda that builds the
    /// `Task` or `Decoder` inside its body. [IPE-L0126]
    RebuiltClosureMovesCapture,
    /// A `Task.loop` whose state type `s` embeds a function. The state is both
    /// the loop's direct `init` argument and the payload of the `Step`
    /// constructor `Continue`, and a function takes a different carrier in each
    /// position (the direct `Box<dyn Fn>` versus the constructor-payload
    /// `Arc<dyn Fn>`), so the two cannot meet in one runtime state type.
    /// [IPE-L0114]
    TaskLoopFunctionState,
    /// A function decoded by a `Decoder` leaves the decoder: a decode run's
    /// result, a mapping callback's parameter or result, a collection or
    /// `Maybe` decoder's element, or a pipeline field's value. A decoded
    /// function is carried as a curried chain called once per decode, which
    /// only a decode pipeline (`Json.Decode.Pipeline.required`,
    /// `Db.Decode.required`) consumes. [IPE-L0114]
    DecoderFunctionPayload,
}
}

/// The app shape whose entry point rejected an inadmissible Model. Drives the
/// required-trait wording rendered for [`LowerError::InadmissibleAppModel`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum AppShape {
    /// `Ipe.Tea.Web` — the Model is persisted to the session store, so
    /// it must be `serde`-serialisable (as well as `Clone` + `PartialEq`).
    Web,
    /// `Ipe.Tea.Tui` — the full-screen terminal app form. The Model is kept in
    /// memory, so it must be `Clone`. Folds onto the `Terminal` canonical shape.
    Tui,
    /// A `web desktop` app (a `Web.tea` app in a native webview window). The
    /// Model is kept in memory, so it must be `Clone`.
    WebView,
    /// `Ipe.Tea.Cli` — the line-oriented terminal app form. The Model is kept in
    /// memory, so it must be `Clone`. Folds onto the `Terminal` canonical shape.
    Cli,
}

impl AppShape {
    /// Whether this shape's loop bounds its `Msg`, so an admissibility gate
    /// judges it. Every shape gates its Model.
    ///
    /// The one table lowering and the backend both read.
    #[must_use]
    pub const fn gates_msg(self) -> bool {
        match self {
            Self::Web | Self::WebView | Self::Tui => true,
            Self::Cli => false,
        }
    }
}

/// A delivery shape that serves no browser page.
///
/// It cannot carry a browser custom element. Mirrors the canon delivery shapes
/// other than Web; canon maps its shape onto this through a total `match`.
/// Drives the wording rendered for [`LowerError::UiWidgetInNonWebShape`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum NonWebShape {
    /// `main : Task ()`: a native binary that renders nothing.
    Script,
    /// `main = Tui.tea …`: a full-screen terminal app.
    Tui,
    /// `main = Cli.tea …`: a line-oriented terminal app.
    Cli,
    /// `main = Worker.tea …`: a view-less TEA loop.
    Worker,
}

impl NonWebShape {
    /// The shape as the user wrote it, for a diagnostic sentence.
    #[must_use]
    pub const fn phrase(self) -> &'static str {
        match self {
            Self::Script => "a script (`main : Task ()`)",
            Self::Tui => "a terminal app (`Tui.tea`)",
            Self::Cli => "a terminal app (`Cli.tea`)",
            Self::Worker => "a worker (`Worker.tea`)",
        }
    }
}

/// The category of the non-admissible payload found inside a Model.
///
/// The leaf whose rendered Rust type lacks the trait the app entry requires. The
/// renderer owns the exact wording; this enum keeps the presentation-free
/// classification.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ModelLeaf {
    /// A first-class function (`a -> b`).
    Function,
    /// A `Cmd` command.
    Command,
    /// A `Sub` subscription.
    Subscription,
    /// A `Task` effect.
    Task,
    /// A JSON `Decoder`.
    Decoder,
    /// An opaque `Db` / server / live request or response handle.
    Handle,
    /// A view value — `Html` / `Element` / a UI `Attribute` / a `Color` or other
    /// `Ipe.Ui` plain value. Clonable and comparable, but not serialisable; only
    /// reachable as the offending leaf for a `Ipe.Web` Model.
    ViewValue,
}

/// What a referenced function does with a value, as IPE-L0164 names it.
///
/// Each variant is one runtime capability a function's compiled code needs
/// of its argument; the message says it in Ipê words, never as a Rust trait.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CalleeDemand {
    /// The function makes copies of the value.
    Copies,
    /// The function compares the value for equality.
    Compares,
    /// The function shares the value across threads.
    SharesAcrossThreads,
    /// The function reads the value as a database row.
    ReadsAsRow,
    /// The function uses the value as a `Set` element or a `Dict` key.
    Keys,
    /// The function or type leaves the value's record shape generic, and the
    /// value is a built-in record with a fixed compiled form.
    Generalizes,
}

impl CalleeDemand {
    /// The demand as a verb phrase: "copies", "compares", ...
    #[must_use]
    pub const fn phrase(self) -> &'static str {
        match self {
            Self::Copies => "copies",
            Self::Compares => "compares",
            Self::SharesAcrossThreads => "shares across threads",
            Self::ReadsAsRow => "reads as a database row",
            Self::Keys => "keys a Set or Dict by",
            Self::Generalizes => "abstracts over",
        }
    }

    /// What the value cannot be, as an adjective phrase: "copied", "compared", ...
    #[must_use]
    pub const fn passive(self) -> &'static str {
        match self {
            Self::Copies => "copied",
            Self::Compares => "compared",
            Self::SharesAcrossThreads => "shared across threads",
            Self::ReadsAsRow => "read as a database row",
            Self::Keys => "used as a Set element or Dict key",
            Self::Generalizes => "abstracted over",
        }
    }
}

/// The part of a value's type an IPE-L0164 refusal blames.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum UnmetLeaf {
    /// A part of the type that lacks the capability, as the message names it (`Task`).
    Named(Box<str>),
    /// A part whose type is never fixed, so no capability of it can be proven.
    Unfixed,
}

impl From<&str> for UnmetLeaf {
    fn from(name: &str) -> Self {
        Self::Named(name.into())
    }
}

impl From<Box<str>> for UnmetLeaf {
    fn from(name: Box<str>) -> Self {
        Self::Named(name)
    }
}

/// The decoder family whose `succeed` a refused constructor was given, as IPE-L0121 names it.
///
/// Each family names its own `succeed` and `map2`, so the remedy a refusal
/// renders is one that type-checks in the user's family.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DecodeFamily {
    /// `Ipe.Json.Decode`, stepped by `Json.Decode.Pipeline.required`.
    JsonDecode,
    /// `Ipe.Config`, stepped by `Json.Decode.Pipeline.required` (one carrier with `Json.Decode`).
    Config,
    /// `Ipe.Db.Decode`, stepped by `Db.Decode.required`.
    DbDecode,
}

impl DecodeFamily {
    /// The family's module as user code names it: `Json.Decode`, `Config`, `Db.Decode`.
    #[must_use]
    pub const fn module(self) -> &'static str {
        match self {
            Self::JsonDecode => "Json.Decode",
            Self::Config => "Config",
            Self::DbDecode => "Db.Decode",
        }
    }

    /// The pipeline step that feeds one field to a `succeed` constructor of this family.
    #[must_use]
    pub const fn pipeline_step(self) -> &'static str {
        match self {
            Self::JsonDecode | Self::Config => "Json.Decode.Pipeline.required",
            Self::DbDecode => "Db.Decode.required",
        }
    }
}

/// Errors raised during lowering / emission: "not supported yet" or
/// "inadmissible for the target" — distinct from `CompilerBug` ("the compiler is
/// broken").
///
/// Not `Copy`: [`LowerError::InadmissibleAppModel`] carries an owned field name.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum LowerError {
    /// A feature the lowerer does not implement. [IPE-L01##]
    Unsupported(Feature),
    /// A `Web`/`Terminal`/`WebView` app-entry Model type whose Rust rendering
    /// does not satisfy the runtime bound the entry requires (`Web` needs
    /// `serde::Serialize + serde::de::DeserializeOwned + Clone + PartialEq`;
    /// `Terminal`/`WebView` need `Clone`). `app` drives the wording, `field` names the
    /// offending Model field (empty when the Model is not a record), and `leaf`
    /// categorises the payload. Converts a would-be `cargo` trait-bound failure
    /// into a fail-closed `ipe` error. [IPE-L0120]
    InadmissibleAppModel {
        app: AppShape,
        field: Box<str>,
        leaf: ModelLeaf,
    },
    /// A `Web`/`Terminal`/`WebView` app-entry Msg type whose Rust rendering does
    /// not satisfy the runtime bound the entry requires (`Web`/`Terminal`/`WebView`
    /// all need `Clone + Send + 'static`; `Web` additionally needs `Sync +
    /// Debug`). The predicate used is `ir_type_is_derivable` (NOT serde), so
    /// `Html`/`Element`/`Color`-carrying Msg variants are accepted (they derive
    /// `Clone + Debug + PartialEq`). Converts a would-be `cargo` trait-bound
    /// failure into a fail-closed `ipe` error. [IPE-L0125]
    InadmissibleAppMsg {
        app: AppShape,
        field: Box<str>,
        leaf: ModelLeaf,
    },
    /// A form's submit handler takes an argument with no serde encoding, so the
    /// runtime cannot decode the submitted form into it. `field` names the
    /// offending record field (empty when the argument is not a record).
    /// [IPE-L0167]
    FormTypeNotDecodable { field: Box<str> },
    /// Expression nesting exceeded the backend's bounded emit depth. [IPE-L0200]
    ///
    /// `func` names the function whose body crossed the bound. It is `None`
    /// only while the refusal is still inside the expression walk: the function
    /// emitter fills it before the diagnostic leaves the backend, so the driver
    /// frames it against the function's own module.
    BackendNestingTooDeep { limit: u16, func: Option<EmitSite> },
    /// A rendered Rust type nests past the backend's type-depth backstop. [IPE-L0201]
    ///
    /// The type checker's ceiling refuses every such type first; this is the
    /// emitter's independent second boundary. `func` names the function whose
    /// emission crossed the bound, filled in by the function emitter exactly as
    /// for [`LowerError::BackendNestingTooDeep`]; it stays `None` for a type
    /// rendered outside any function body.
    BackendTypeTooDeep { limit: u16, func: Option<EmitSite> },
    /// A refusal the emitter raised while lowering one definition. Its code is
    /// the code of `refusal`.
    ///
    /// The IR carries no source spans, so the refusal names its definition:
    /// `site.home` routes it to the defining module's file and the definition
    /// frames it.
    InDefinition { site: EmitSite, refusal: Box<Self> },
    /// A `Json.Decode`, `Config` or `Db.Decode` `succeed` is given a constructor
    /// of more parameters than a decoder pipeline takes. The span is the
    /// `succeed` call. [IPE-L0121]
    DecodeSucceedArityTooHigh {
        /// The constructor's parameter count.
        n: usize,
        /// The widest constructor a pipeline takes.
        max: usize,
        /// The family whose `succeed` was called, naming the remedy's `map2`.
        family: DecodeFamily,
    },
    /// A `Web.route` pattern has a different number of `:param` segments than
    /// the page-constructor has payload fields. The extra params would be
    /// silently discarded or the constructor could never be fully applied.
    /// [IPE-L0122]
    RouteParamCountMismatch {
        /// The URL pattern string (e.g. `"/apps/:id/:slug"`).
        pattern: Box<str>,
        /// How many `:param` segments the pattern contains.
        param_count: usize,
        /// How many payload fields the page constructor declares.
        ctor_payload_count: usize,
    },
    /// A literal `Web.route` pattern or `Server.*` route path breaks the route
    /// grammar the runtime enforces at startup: a `:param` / `*param` name is
    /// empty, not an identifier (`[A-Za-z_][A-Za-z0-9_]*`), or repeated, or a
    /// literal segment is not strictly percent-decodable UTF-8. [IPE-L0156]
    RoutePatternMalformed {
        /// The dotted call that received the path (e.g. `Web.route`).
        call: Box<str>,
        /// Why the path was refused.
        defect: RoutePatternDefect,
    },
    /// A `Web.route` page builder is not a bare page constructor (a lambda, a
    /// named or let-bound function, a partial application). A function builder
    /// has no inverse, so the page's canonical path cannot be rendered.
    /// [IPE-L0123]
    RouteBuilderUnsupportedShape,
    /// Two routes of a routed app have equivalent patterns (same segment count;
    /// at each position both parameters, or both literals with equal decoded
    /// text) but build different page constructors. [IPE-L0157]
    RouteAmbiguous {
        /// The earlier route's pattern (a bounded excerpt).
        first: Box<str>,
        /// The later route's pattern (a bounded excerpt).
        second: Box<str>,
    },
    /// A route of a routed app can never match: an earlier route matches every
    /// path it matches and always builds its page. [IPE-L0158]
    RouteUnreachable {
        /// The unreachable route's pattern (a bounded excerpt).
        pattern: Box<str>,
        /// The earlier pattern that matches first (a bounded excerpt).
        earlier: Box<str>,
    },
    /// A constructor of a routed app's page type has no route, so the page has
    /// no canonical path to render. [IPE-L0159]
    RoutedPageWithoutRoute {
        /// The constructor's name.
        ctor: Box<str>,
    },
    /// A routed app's `routes` is not a list of `Web.route "<literal>" Ctor`
    /// the compiler can read, inline or as a top-level binding. [IPE-L0160]
    RouteTableOpaque,
    /// A routed app's `Model.page` field is not a custom type. [IPE-L0161]
    RoutedPageNotCustomType,
    /// An app sets `onNavigate` but its Model has no `page` field, so nothing
    /// would ever call it. [IPE-L0162]
    OnNavigateWithoutPage,
    /// A view spells, as a literal, an attribute name the runtime owns: an
    /// `ipe-*` marker, `nonce`, or any `data-ipe-*` name. The runtime's
    /// attribute constructors drop such a name, so the attribute would never
    /// reach the page. [IPE-L0163]
    ReservedAttributeName {
        /// The dotted call that received the name (e.g. `Attr.attribute`).
        call: Box<str>,
        /// A bounded, escaped excerpt of the refused name.
        name: Box<str>,
    },
    /// The route table a `Web.pageLink` names is not a reference to one
    /// top-level binding whose body is a literal list of `Web.route` calls, so
    /// no page renderer can be derived from it. [IPE-L0165]
    PageLinkTableOpaque,
    /// The route table a `Web.pageLink` names is a top-level binding whose
    /// page type is not one closed custom type: an empty table, whose type
    /// stays open, or a table over another type. [IPE-L0165]
    PageLinkTableOpenPage,
    /// A `Web.pageLink` table is not the program's one table: a routed app's
    /// `routes` is not that binding, or two page links name different
    /// bindings. [IPE-L0166]
    PageLinkTableNotAppRoutes,
    /// An `onSubmit` handler takes an argument the form decoder cannot build
    /// from the submitted text values: a record field whose type is not
    /// `String`, `Int`, `Float`, `Bool`, `Char`, a payload-free custom type, or
    /// a `Maybe` of one, or an argument that is not a record. [IPE-L0167]
    UndecodableFormHandler {
        /// The dotted call that received the handler (e.g. `Ui.onSubmit`).
        call: Box<str>,
        /// The first refused record field, or `None` when the argument is
        /// not a record.
        field: Option<Box<str>>,
    },
    /// A function's compiled code needs a capability of a value that the
    /// value's type does not have: `List.repeat` copies its element, so a
    /// `Task` element cannot build. [IPE-L0164]
    CalleeBoundUnmet {
        /// The function referenced (e.g. `List.repeat`, or a user function).
        callee: Box<str>,
        /// What the function does with the value.
        demand: CalleeDemand,
        /// The part of the value's type that lacks the capability (e.g. `Task`).
        leaf: UnmetLeaf,
    },
    /// Emitted code requires `Send` or `Sync` of a value holding a runtime
    /// effect (`Task` / `Cmd` / `Sub`) that lacks it on the configured target.
    /// [IPE-L0168]
    AutoTraitUnmet {
        /// The function referenced, or `a function value` for a capture.
        demander: Box<str>,
        /// The effect the value holds (`Task`, `Cmd`, or `Sub`).
        carrier: &'static str,
        /// The missing Rust auto trait (`Send` or `Sync`).
        auto_trait: &'static str,
    },
    /// A `Web.route` page-constructor payload field has a type that cannot be
    /// decoded from a URL `:param` string (only `String`, `Int`, `Float`, and
    /// `Bool` are supported). [IPE-L0123]
    RouteParamUnsupportedType {
        /// Zero-based index of the offending constructor payload field.
        field_index: usize,
        /// Short display name of the unsupported IR type.
        type_name: Box<str>,
    },
    /// A development-only `Debug.*` escape hatch — a `Debug.log` / `Debug.todo`
    /// / `Debug.explain` call OR a `Debug._` catch-all pattern — was used in an
    /// `ipe release` build. Debug constructs are for local inspection only; a
    /// release build rejects them rather than silently stripping the call,
    /// shipping a stray stderr write, or letting an unhandled variant fall
    /// through a dev-only catch-all. [IPE-L0140]
    DevOnlyKernelInProduction {
        /// The dotted family name reported to the user (`Debug.*`).
        kernel: Box<str>,
    },
    /// A committed source-text string LITERAL reached a `Secret`-typed
    /// position (e.g. `Secret.fromString "sk_live_…"` or a `Secret` field /
    /// argument set to a literal). A secret must not be baked into source: the
    /// recommended source is `App.fromEnvRequired "VAR"` (read at runtime), or
    /// sealing a `String` the program obtained at runtime. Carries no payload —
    /// the diagnostic must never echo the literal text. A runtime `String`
    /// reaching the same position is fine; only a literal is refused. The
    /// SECURITY-tier fail-closed gate converts a would-be committed-credential
    /// leak into an ipe-time error. [IPE-L0150]
    SecretFromStringLiteral,
    /// `Secret.fromString` was referenced without being fully applied — passed
    /// as a value (`List.map Secret.fromString …`), let-bound (`seal =
    /// Secret.fromString`), or otherwise used point-free. The committed-literal
    /// seal gate ([`Self::SecretFromStringLiteral`]) inspects the ARGUMENT of a
    /// saturated call; an un-applied reference routes around it (the argument is
    /// supplied later, out of the gate's sight), reopening the committed-secret
    /// leak. `Secret.fromString` is therefore legal only as a direct
    /// one-argument call, so every argument is seen. Carries no payload. The
    /// SECURITY-tier fail-closed gate makes the seal structural: every path into
    /// a `Secret` flows through the argument check. [IPE-L0151]
    SecretFromStringUnapplied,
    /// `Ui.cells` (a raw terminal cell grid) appears in a `Web`/`WebView`
    /// program. It paints directly to the terminal and has no denotation in a
    /// browser view, so it is admissible only under the `Terminal` shape
    /// (`Tui.tea` / `Cli.tea`). The carried [`AppShape`] is
    /// the web-family shape that rejected it — the SECURITY-tier fail-closed
    /// gate converts a would-be wrong-render into an ipe-time error. [IPE-L0132]
    UiCellsInWebShape(AppShape),
    /// `Ui.cells` (a raw terminal cell grid) appears in a `Cli`
    /// (`Cli.tea`) program. A Cli view returns `String` (line I/O),
    /// so a `Cells` grid has no string denotation. Rejected at ipe time.
    /// [IPE-L0153]
    UiCellsInCliShape(AppShape),
    /// A `CustomElement.fromFile` handle is constructed in a program that serves
    /// no browser page: no `Web.tea` entry and no mounted `Web.embed` app on a
    /// listening server. The handle's JS ships with the crate whether or not a
    /// view mounts it, and only a served page runs it, so the refusal falls on
    /// every constructor the program links, at the constructor's span.
    /// [IPE-L0147]
    UiWidgetInNonWebShape {
        /// The entry's shape, named in the message.
        shape: NonWebShape,
    },
    /// A `Task`-typed value was discarded as `let _ = <task>` inside a
    /// non-`Task` context (a function whose return type is not itself a
    /// `Task`). Emitting this discard would run the effect through an implicit
    /// `task_run`, so a plainly-typed function (e.g. `String -> String`) would
    /// silently perform I/O — an effect escaping the `Task` discipline every
    /// other effect obeys. A `Task` runs only through `Task.run`, or by being
    /// sequenced inside a `Task`-returning function. [IPE-L0141]
    LawlessEffectDiscard,
    /// `Web.tea` carries a non-empty `routes` list but the Model type has no
    /// `page` field, so the routes are forwarded to the non-routed path and
    /// never update the Model (warning — the program still compiles, matching
    /// the reference's silent no-op). Usually a mis-named routed-page field.
    /// [IPE-L0124]
    RoutedAppMissingPageField {
        /// How many routes were declared.
        route_count: usize,
    },
    /// The program's `main` is not an entry a runnable program can have. A
    /// `main` is the one effect a program runs, so it must be a `Task Error ()`
    /// — either written directly (a script, `main = Io.println "…"`) or produced
    /// by an app entry (`Web.tea`, `Tui.tea`, `Cli.tea`, whose
    /// result is itself a `Task Error ()`). A `main` of any other type (an
    /// `Int`, a `String`, a function, …) has no effect to run. `found` is a
    /// short, plain-English name for what this `main`'s type is. Fails closed at
    /// `ipe` time — the emitted entry wraps `main` in the runtime's single run
    /// site, which needs a `Task`, so a non-`Task` `main` would otherwise ship a
    /// crate that cannot build. [IPE-L0136]
    NonEntryMain { found: MainRetName },
    /// The program has no `main` at all: the demanded `Main` module defines
    /// none, so the emitted `fn main` would call an entry the crate does not
    /// define. Fails closed at `ipe` time, before any Rust is built.
    /// [IPE-L0136]
    MissingEntryMain,
    /// A wildcard `any` in the RETURN type of a signature contributes a generic
    /// that no parameter type carries and the body does not pin to a concrete
    /// type. A wildcard `any` promises exactly one concrete type per position,
    /// so it must be *determinable* — read off the body, or shared with a
    /// parameter a caller supplies. A return-only `any` is determinable by
    /// neither: the emitted function would carry a type parameter that appears
    /// only in its result, which no call site can fix. Rejected fail-closed at
    /// `ipe` time rather than emitting Rust a caller can never satisfy.
    /// [IPE-L0142]
    UndeterminableReturnAny,
    /// A call site passes a record whose field type does not match the type the
    /// callee's body requires for that field. The callee's parameter is a
    /// wildcard `any` that the body reads as a record field — the body's solved
    /// region type pins the required field type to a concrete `IrType`, which
    /// the backend emits as an associated-type witness bound
    /// (`IpeHas<field><Name = required_ty>`). Because `any` severs caller-callee
    /// type-checker unification, a caller whose field has a different concrete
    /// type is accepted by the type checker but emits Rust that fails cargo with
    /// E0271 (`<RecName as IpeHas<field>>::Name == required_ty` unsatisfied).
    /// Rejected fail-closed here at lowering time. [IPE-L0143]
    WildcardAnyFieldTypeMismatch {
        /// The record field whose type mismatches (e.g. `"name"`).
        field: Box<str>,
        /// The type the callee's body requires for that field (e.g. `"String"`).
        required: Box<str>,
        /// The type the caller's record actually provides (e.g. `"Bool"`).
        found: Box<str>,
    },
    /// A non-record value is passed at a row-generic parameter position. The
    /// callee's parameter is a wildcard `any` whose body reads record fields,
    /// so the backend emits `IpeHas*` witness bounds on that parameter. Only a
    /// record type can carry those bounds; any other concrete type (`Int`,
    /// `Bool`, `String`, a custom ADT, …) causes the emitted Rust to fail cargo
    /// with `error[E0277]`. Because the type checker accepts the call (wildcard
    /// `any` severs caller-callee unification), this is caught fail-closed at
    /// lowering time. [IPE-L0144]
    WildcardAnyArgNotRecord {
        /// A short, plain-English name for the type the caller actually passed
        /// (e.g. `"Int"`, `"Bool"`).
        found: Box<str>,
    },
    /// A `Store.eq` / `Store.eqBy` column argument is not a usable field
    /// accessor. The typed query leaf reads its column from a bare `.field`
    /// accessor at lowering; the argument fell outside that shape. [IPE-L0145]
    StoreEqAccessorInvalid(StoreEqAccessorDefect),
    /// A `Store.select` projection lambda is not a lowerable column projection.
    /// The typed projection reads each column from a bare `cols.field` reference
    /// over one of the two bound side records at lowering; the lambda body fell
    /// outside that shape. [IPE-L0149]
    StoreSelectProjectionInvalid(StoreSelectProjectionDefect),
    /// An accessor-typed `Store.*` query leaf or column-spec builder
    /// (`Store.eq`, `Store.gt`, `Store.serial`, `Store.primaryKey`, …) was used
    /// point-free / partially applied, rather than applied directly with its
    /// accessor and value. These leaves have no runtime function: the lowering
    /// accessor-intercept rewrites the SATURATED call inline (the `.field`
    /// accessor becomes the validated column). A partial application routes
    /// through eta-expansion, which would emit the never-defined placeholder
    /// symbol (`store_eq_col`, `store_serial`, …) — accepted by the frontend
    /// but a `cargo` E0425. Rejected fail-closed here so the invariant holds:
    /// `ipe` accepts ⇒ the emitted Rust builds. `kernel` is the dotted name
    /// (e.g. `Store.eq`). [IPE-L0146]
    PointFreeAccessorKernel {
        /// The dotted kernel name that was partially applied (e.g. `Store.eq`).
        kernel: Box<str>,
    },
    /// An intercept-only `Store.*` kernel was applied outside its rewrite context.
    ///
    /// `Store.add`, `Store.literal`, `Store.coalesce`, … have no runtime
    /// function: `Store.select` reads them structurally as projection elements,
    /// and the accessor leaves are rewritten only as a saturated direct call. A
    /// call anywhere else (a plain forwarder `bump a b = Store.add a b`, an
    /// over-application) would emit the never-defined placeholder symbol
    /// (`store_add`, …), a `cargo` E0425. `kernel` is the dotted name; `context`
    /// is the one place its rewrite runs. [IPE-L0146]
    AccessorKernelOffIntercept {
        /// The dotted kernel name that was misplaced (e.g. `Store.add`).
        kernel: Box<str>,
        /// The only context in which this kernel's rewrite runs.
        context: InterceptContext,
    },
    /// A kernel whose handler the backend re-wraps per call was used unsaturated.
    ///
    /// A kernel with an adapted handler slot (`Stream.stream`, `Ui.onKeyDown`,
    /// `Lazy.lazy`, `Task.retryWith`, …) calls its handler again and again and
    /// needs the handler expression in hand at the call to classify its
    /// captures. Point-free or partially applied before its handler, the
    /// handler is the synthesized closure's own parameter — a bare function
    /// value with no copyable form — so the kernel is legal only with its
    /// handler supplied (`<|` / `|>` spines are flattened to one call first).
    /// `kernel` is the dotted name from the kernel registry (e.g.
    /// `Stream.stream`). [IPE-L0152]
    UnsaturatedHandlerKernel {
        /// The dotted kernel name that was used unsaturated (e.g. `Stream.stream`).
        kernel: Box<str>,
    },
    /// An unannotated binding's type mentions a type variable another binding keeps generic.
    ///
    /// A same-module use of an unannotated `helper` inside the annotated,
    /// generic `owner` shares the helper's one type with the owner's type
    /// variable `var`. The owner emits `var` as its own Rust generic, but the
    /// helper has no type parameter for it and would read it as free (`()` in
    /// a message slot), so the call between the two emitted functions would
    /// not type-check under cargo. Refused fail-closed at `ipe` time; the fix
    /// is a signature on the helper. [IPE-L0102]
    ForeignTypeVariable {
        /// The unannotated binding (e.g. `chip`).
        helper: Box<str>,
        /// The generic binding whose type variable it borrows (e.g. `row`).
        owner: Box<str>,
        /// The owner's type variable (e.g. `msg`).
        var: Box<str>,
    },
    /// A call leaves open a type variable only the callee's arguments name,
    /// and the callee's generated function still returns it.
    ///
    /// The callee's generated function drops the arguments that name `var`
    /// (a parameter of a program union no constructor holds), so no argument
    /// it takes fixes `var`, while its result still mentions it: the caller
    /// would observe a type nothing at the call decides. Refused fail-closed at `ipe` time;
    /// the fix is a type annotation that fixes the variable at the call.
    /// [IPE-L0102]
    UninferableErasedParameter {
        /// The called function (e.g. `empties`).
        callee: Box<str>,
        /// The callee's type variable (e.g. `a`).
        var: Box<str>,
    },
}

/// A byte position inside the source text a [`RoutePatternDefect`] quotes
/// (a segment, or a parameter name), kept apart from the ceilings a defect
/// carries so neither can stand in for the other.
///
/// ```compile_fail,E0308
/// let _ = ipe_diagnostics::RoutePatternDefect::MalformedEscape {
///     segment: "a%zz".into(),
///     at: 1_usize,
/// };
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct QuotedByte(usize);

impl QuotedByte {
    /// The position `at` bytes into the quoted source text.
    #[must_use]
    pub const fn new(at: usize) -> Self {
        Self(at)
    }

    /// The position as a plain byte index.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl std::fmt::Display for QuotedByte {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Why a literal route pattern or server route path was refused under
/// [IPE-L0156]. Every text field is a bounded, escaped excerpt of the source
/// literal, never the whole literal.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum RoutePatternDefect {
    /// A `:` segment marker is followed by no name.
    ParamEmpty,
    /// A parameter name is not an identifier.
    ParamNotIdentifier {
        /// The offending parameter name.
        name: Box<str>,
        /// Byte offset of the first non-identifier byte within the name.
        at: QuotedByte,
    },
    /// Two parameters in one path share a name.
    ParamDuplicate {
        /// The repeated parameter name.
        name: Box<str>,
    },
    /// A literal segment has a `%` not followed by two hex digits.
    MalformedEscape {
        /// The offending literal segment.
        segment: Box<str>,
        /// Byte offset of the `%` within the segment.
        at: QuotedByte,
    },
    /// A literal segment percent-decodes to bytes that are not UTF-8.
    InvalidUtf8 {
        /// The offending literal segment.
        segment: Box<str>,
        /// Byte offset within the segment where the invalid sequence starts.
        at: QuotedByte,
    },
    /// The whole path exceeds the runtime's component length ceiling.
    TooLong {
        /// The ceiling in bytes.
        cap: usize,
    },
    /// A literal segment of a routed app's pattern decodes to the empty text,
    /// `.` or `..`, which no rendered URL can carry back, so the route's page
    /// would have no address.
    UnrenderableLiteral {
        /// The offending literal segment, as written.
        segment: Box<str>,
    },
    /// A `Server.*` route path does not start with `/`.
    NotAbsolute,
    /// A `Server.*` route path holds more `:` parameters than the server
    /// routes.
    TooManyParams {
        /// The most parameters one path holds.
        cap: usize,
    },
    /// A route pattern or path has a segment led by `*`: a catch-all, which
    /// no route serves.
    CatchAll {
        /// The offending segment.
        segment: Box<str>,
    },
    /// A literal segment of a route pattern or path holds a `:` or `*` after
    /// its first byte.
    MidSegmentSigil {
        /// The offending segment.
        segment: Box<str>,
        /// Byte offset of the sigil within the segment.
        at: QuotedByte,
    },
    /// A `Server.api` spec names a method the server does not serve.
    UnknownMethod {
        /// The method, as written.
        method: Box<str>,
    },
    /// A `Server.static` or `Server.mountApp` prefix is not a string literal.
    MountPrefixNotLiteral,
    /// A `Server.static` or `Server.mountApp` prefix is not a mount base.
    MountPrefix {
        /// The offending prefix.
        prefix: Box<str>,
        /// The mount-base rule it breaks.
        fault: MountPrefixFault,
    },
    /// Two mounts in one `Server.listen` list serve the same prefix.
    MountPrefixDuplicate {
        /// The shared prefix.
        prefix: Box<str>,
    },
}

/// The mount-base rule a literal `Server.static` or `Server.mountApp` prefix
/// breaks.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum MountPrefixFault {
    /// A non-root prefix that does not start with `/`.
    NotAbsolute,
    /// A non-root prefix that ends with `/`.
    TrailingSlash,
    /// Two adjacent separators.
    EmptySegment,
    /// A `.` or `..` segment.
    DotSegment,
    /// A byte outside `A-Z a-z 0-9 - . _ ~` and the `/` separator.
    Reserved {
        /// The offending byte.
        byte: u8,
    },
    /// Longer than the mount-base ceiling.
    TooLong {
        /// The ceiling in bytes.
        cap: usize,
    },
}

/// Why a `Store.eq` / `Store.eqBy` column argument was rejected at lowering.
/// Each variant names one fail-closed cause under [IPE-L0145].
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum StoreEqAccessorDefect {
    /// The column argument is not a bare field accessor (`.field`) — a
    /// let-bound name, a multi-statement lambda, a non-field body, etc.
    NotAnAccessor,
    /// The accessor names a field the row type does not have. `field` is the
    /// field name the accessor read.
    UnknownField {
        /// The field the accessor referenced.
        field: Box<str>,
    },
    /// Plain `eq` requires a scalar field type (`String` / `Int` / `Bool` /
    /// `Float`); this field is an enum, newtype, or other non-scalar. `field`
    /// names it; `found` is a short name for its type. Use `eqBy` with the
    /// field's codec.
    NonScalarField {
        /// The field whose type is not a scalar.
        field: Box<str>,
        /// A short, plain-English name for that field's type.
        found: Box<str>,
    },
    /// The column name derived from the accessor is not a valid SQL identifier.
    /// `column` is the offending name.
    InvalidColumn {
        /// The derived column name that failed the identifier charset gate.
        column: Box<str>,
    },
}

/// The only context in which an intercept-only `Store.*` kernel is rewritten.
///
/// Carried by [`LowerError::AccessorKernelOffIntercept`] so the help text is
/// chosen by the kernel's role, never by matching its name.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum InterceptContext {
    /// A projection element (`Store.add`, `Store.literal`, `Store.upper`, …),
    /// valid only as a direct element of a `Store.select` projection body.
    SelectProjection,
    /// An accessor leaf or builder (`Store.eq`, `Store.serial`, …), valid only
    /// as a saturated direct call.
    SaturatedCall,
}

/// Where an intercept-only `Store.*` kernel may appear, as one phrase.
///
/// The single wording source for [`InterceptContext`], shared by the help line
/// and the rendered prose and label.
#[must_use]
pub const fn intercept_context_phrase(context: InterceptContext) -> &'static str {
    match context {
        InterceptContext::SelectProjection => {
            "valid only as a direct element of a `Store.select` projection body"
        }
        InterceptContext::SaturatedCall => {
            "valid only as a saturated direct call, with its accessor and every argument"
        }
    }
}

/// Why a `Store.select` projection lambda was rejected at lowering. Each variant
/// names one fail-closed cause under [IPE-L0149].
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum StoreSelectProjectionDefect {
    /// The projection lambda is not the expected `\( colsA, colsB ) -> body`
    /// shape (a two-binder tuple parameter over a projection body).
    NotAProjectionLambda,
    /// The projection body is not a single `cols.field` column reference over
    /// one of the two bound side records, nor a tuple whose every element is such
    /// a reference. A computed value, a literal, or a reference to something other
    /// than a bound side record takes this cause.
    UnsupportedProjectionBody,
    /// A projected tuple element is itself a tuple. A multi-column projection is
    /// a flat tuple of `side.field` references; nesting is not a column shape.
    NestedProjectionTuple,
    /// The projection references a field absent from the side's row type.
    /// `field` is the field name the projection read.
    UnknownField {
        /// The field the projection referenced.
        field: Box<str>,
    },
    /// The column name derived from the projected field is not a valid SQL
    /// identifier. `column` is the offending name.
    InvalidColumn {
        /// The derived column name that failed the identifier charset gate.
        column: Box<str>,
    },
    /// A `Store.literal` element's argument type is not one of the four scalar
    /// types the projection layer can read back (String / Int / Bool / Float).
    /// `ty` is a short human-readable label for the unsupported type.
    LiteralTypeUnsupported {
        /// Short human-readable Ipê type label for the unsupported type.
        ty: Box<str>,
    },
    /// The `Select` argument of `Store.selectToList` / `Store.selectToMaybe` is
    /// not a `Store.select` expression visible at the call.
    ///
    /// A `Select` bound to a name, taken as a parameter, or returned by a
    /// function hides the projected column types the per-row decode is built
    /// from.
    SelectArgNotProjection,
    /// `Store.selectToList` / `Store.selectToMaybe` is referenced other than as
    /// one call holding its `Db` and its `Store.select` expression.
    ///
    /// A partial application or a function value has no projection visible at
    /// the call, so no per-row decode can be built for it.
    SelectToNotSaturated,
}

// ===========================================================================
// FFI / sandbox / consent payload types (canonical home; producer crates
// re-export from here so a single representation exists).
// ===========================================================================

/// The closed defect payload for FFI-generator diagnostics (`IPE-F44xx`).
///
/// Every field is [`TerminalSafe`]: a name or detail may come from a crate,
/// its build output, or the filesystem, and the renderer places it inline,
/// so a newline in it continues the sentence instead of opening a forged
/// output line.
///
/// Each variant names exactly one taxonomy code. Producer crates construct
/// these and convert them to [`Diagnostic::Ffi`]; the shared renderer is the
/// only place that turns a `FfiError` into bytes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FfiError {
    /// `IPE-F4400` — a foreign-call AST failed a structural check that makes
    /// rendering total; refused before emission.
    CallUnrenderable {
        /// The wrapper-reference name of the function whose call was refused.
        function: TerminalSafe,
        /// A short description of which structural check failed.
        detail: TerminalSafe,
    },
    /// `IPE-F4400` — a generic FFI call site (or its binding) cannot be
    /// soundly bound; the instantiation falls outside the closed bindable set.
    GenericNotBindable {
        /// The qualified Ipê callee.
        callee: TerminalSafe,
        /// A short description of which bindability rule was broken.
        detail: TerminalSafe,
    },
    /// `IPE-F4401` — inspector wire data carried a value outside its closed
    /// legal set.
    WireMalformed {
        /// Where in the wire document the defect was met.
        context: TerminalSafe,
        /// A short description of which wire rule was broken.
        detail: TerminalSafe,
    },
    /// `IPE-F4402` — a function's shape flags are contradictory.
    ShapeContradiction {
        /// The function whose flags contradict.
        function: TerminalSafe,
        /// The flag names that were simultaneously set.
        flags: Vec<TerminalSafe>,
    },
    /// `IPE-F4411` — an untrusted crate source was rejected at the driver
    /// gate.
    SourceRejected {
        /// The offending input, verbatim.
        source: TerminalSafe,
        /// A short description of which gate rule was broken.
        detail: TerminalSafe,
    },
    /// `IPE-F4412` — an FFI cache artifact could not be read, written, or
    /// removed.
    ArtifactIo {
        /// The artifact path.
        path: TerminalSafe,
        /// The rendered OS error.
        detail: TerminalSafe,
    },
    /// `IPE-F4414` — an author-asserted foreign call (`Rust.Ffi.call`) was
    /// refused at validation.
    AssertedRefused {
        /// The refused definition's asserted call, in the user file.
        span: Span,
        /// The asserted Rust path, verbatim.
        path: TerminalSafe,
        /// A short description of which rule refused it.
        detail: TerminalSafe,
    },
    /// `IPE-F4415` — the inspector's build failed because a required system
    /// library is not installed on the host.
    SystemLibraryNotFound {
        /// The `pkg-config` library name that was not found.
        system_lib: TerminalSafe,
        /// The Rust crate whose `build.rs` required the library.
        crate_name: TerminalSafe,
        /// A short OS-aware install hint.
        install_hint: TerminalSafe,
    },
    /// `IPE-F4416` — a crate being installed maps to the module slug another
    /// installed crate already holds.
    SlugCollision {
        /// The module slug both crates map to.
        slug: TerminalSafe,
        /// The package name of the crate already installed under the slug,
        /// or `None` when its inspection document does not decode.
        installed: Option<TerminalSafe>,
        /// The package name of the crate being installed.
        incoming: TerminalSafe,
    },
    /// `IPE-F4416` — a crate being installed has a package name that folds to
    /// no legal module slug.
    SlugRefused {
        /// The package name being installed.
        name: TerminalSafe,
        /// Which slug rule the folded name breaks.
        detail: TerminalSafe,
    },
}

/// The closed defect payload for sandbox diagnostics (`IPE-F441x`).
///
/// The detail is [`TerminalSafe`]: it may carry an OS error or a path.
///
/// Covers both the build-jail (`IPE-F4410`, produced by `ipe_sandbox`) and
/// the run-jail (`IPE-F4413`, produced by `ipe_sandbox::run_jail`). Producer
/// crates convert these to [`Diagnostic::Sandbox`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SandboxError {
    /// `IPE-F4410` — no isolation jail could be established for compiling an
    /// untrusted crate (bubblewrap absent, cap helpers absent, spawn failed,
    /// or output cap exceeded).
    BuildJail {
        /// A short description of why the jail could not be established.
        detail: TerminalSafe,
    },
    /// `IPE-F4413` — no runtime jail could be established around the emitted
    /// app, or a jailed run failed.
    RunJail {
        /// A short description of why the jail could not be established or
        /// the run failed.
        detail: TerminalSafe,
    },
}

/// The payload for the unsafe-escape-hatch consent gate (`IPE-S0001`).
///
/// Produced by the CLI acknowledgment layer; converted to
/// [`Diagnostic::Consent`] so the shared renderer handles the message.
///
/// `body` is the pre-formatted per-module risk disclosure assembled by the
/// CLI (which knows the module vocabulary); the renderer folds it into the
/// prose band unchanged. This keeps module-specific risk wording in the CLI
/// (where it belongs) while routing the final output through the single
/// shared renderer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ConsentError {
    /// Non-interactive build with no pre-recorded consent: fail closed.
    NonInteractive {
        /// The pre-formatted risk disclosure (which modules, what risk).
        body: String,
    },
    /// Interactive terminal: the user typed something other than `y`.
    InteractiveDenied {
        /// The pre-formatted risk disclosure (which modules, what risk).
        body: String,
    },
    /// A disclosed browser web axis the top-level app has not granted
    /// (`IPE-S0002`).
    WebAxisUngranted {
        /// The pre-formatted disclosure: each axis, the modules that disclose it,
        /// and the remedy.
        body: String,
    },
    /// A native `Rust.` crossing the top-level app has not granted
    /// (`IPE-S0003`).
    NativeCrossingUngranted {
        /// The pre-formatted disclosure: each crate crossed, the modules that
        /// cross it, and the remedy.
        body: String,
    },
}

// ===========================================================================
// The diagnostic currency
// ===========================================================================

/// The single typed error currency of the compiler.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Diagnostic {
    Parse {
        span: Span,
        msg: ParseError,
    },
    Name {
        span: Span,
        msg: NameError,
    },
    Type {
        span: Span,
        msg: TypeError,
    },
    /// A feature that is not supported yet (distinct from a compiler bug).
    Lower {
        span: Span,
        msg: LowerError,
    },
    /// A violated internal invariant — illegal IR, missing region type, etc.
    /// `where_` names the stage; `detail` is the only free-form message.
    CompilerBug {
        where_: &'static str,
        detail: String,
    },
    /// An FFI-generator failure (`IPE-F44xx`). Span-free: the defect is in
    /// the foreign binding, not in a user source location.
    Ffi {
        msg: FfiError,
    },
    /// A sandbox establishment or run failure (`IPE-F4410` / `IPE-F4413`).
    /// Span-free: the defect is in the host environment, not in the source.
    Sandbox {
        msg: SandboxError,
    },
    /// A consent gate refused (`IPE-S0001` through `IPE-S0003`). Span-free: the
    /// refusal is at build/run invocation time, not at a source location.
    Consent {
        msg: ConsentError,
    },
    /// The crate registry could not be reached while building the emitted crate
    /// (`IPE-E0001`). Span-free: the defect is in the host environment (network
    /// or DNS), not in the user's source.
    RegistryUnreachable {
        /// The cargo stderr detail, trimmed, for display.
        detail: String,
    },
    /// The build directory or toolchain holds a path the host linker cannot open (`IPE-E0002`).
    ///
    /// Span-free: the defect is in the host environment (the project or
    /// toolchain location), not in the user's source.
    TargetDirUnlinkable {
        /// Which directory is refused, and how to fix it, ready for display.
        detail: String,
    },
    /// The host linker could not open one of its input files (`IPE-E0003`).
    ///
    /// Span-free: the defect is in the host environment (a path the linker
    /// family cannot open), not in the user's source.
    HostLinkerCannotOpenInput {
        /// The file the linker could not open, and how to fix it, ready for display.
        detail: String,
    },
    /// The host is missing a toolchain component a build needs (`IPE-E0013`).
    ///
    /// Span-free: the defect is in the host environment (a C compiler, a
    /// linker, or a target's Rust standard library), not in the user's source.
    /// Which component is missing is typed once, by the producer's gap type in
    /// the CLI; this variant carries only that gap's rendered remedy.
    HostToolchainMissing {
        /// The missing component and how to install it, ready for display.
        detail: String,
    },
    /// The Rust toolchain a build would use is one the emitted crates do not
    /// support (`IPE-E0014`): present, but older than the pinned release, or
    /// of a release that cannot be read.
    ///
    /// Span-free: the defect is in the host environment, not in the user's
    /// source. The CLI's floor refusal types what was found; this variant
    /// carries only its rendered remedy.
    HostToolchainUnsupported {
        /// The toolchain found, the release required, and how to fix it,
        /// ready for display.
        detail: String,
    },
}

/// Result alias used throughout the compiler.
pub type DResult<T> = Result<T, Diagnostic>;

// ===========================================================================
// Help lines (structured, payload-derived)
// ===========================================================================

/// The role a secondary span plays in a diagnostic.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SpanRole {
    /// The earlier of two conflicting definitions.
    FirstDefinition,
    /// The opening delimiter of an unclosed group.
    Opener,
    /// The definition that fixed an inferred type.
    Definition,
    /// The opening `"""` whose column is a block string's margin.
    MarginOpener,
    /// The reference to the function that imposed an unmet duty.
    DutyOrigin,
    /// The `let` binder of a name used before it.
    LaterBinding,
}

/// A fixed, payload-free guidance line. Keeping these as an enum (not a
/// `String`) preserves the no-stringly-typed-channel invariant; the renderer
/// owns the wording.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Hint {
    /// The one fix for a malformed `"""` string, worded from its defect.
    TripleStringFix(TripleStringDefect),
    /// The one fix for a malformed `{{…}}` interpolation, worded from its defect.
    InterpolationFix(InterpolationDefect),
    /// The one fix for a malformed hex literal, worded from its defect.
    HexFix(HexDefect),
    /// Show the canonical module header `module Main exposing (main)`.
    ModuleHeaderExample,
    /// Suggest `..` or `Module.name` for a stray dot.
    UseDotDotOrQualified,
    /// Name both readings of a space before `.` and point to the field-access
    /// fix (remove the space); the accessor-function reading is unsupported.
    RemoveSpaceBeforeDot,
    /// Suggest separating a number and a name with a space.
    SeparateWithSpace,
    /// State the `i64` integer-literal range.
    IntegerLiteralRange,
    /// State the `f64` float-literal magnitude limit.
    FloatLiteralRange,
    /// Explain how to raise the solver budget via `IPE_SOLVER_BUDGET`.
    RaiseSolverBudget,
    /// Explain that a nesting bound is deliberate (fail-fast).
    NestingBoundDeliberate,
    /// List the forms a type atom can take.
    TypeAtomForms,
    /// State that constructors must be uppercase.
    ConstructorMustBeUppercase,
    /// Show that `|`, not `=`, separates constructors.
    SeparateCtorsWithPipe,
    /// The one rewrite that clears a lowering refusal of this feature; emitted
    /// only for a feature whose remedy exists.
    FeatureRemedy(Feature),
    /// Suggest `import Module exposing (Type(..))` to bring a type's
    /// constructors into unqualified scope for use in a pattern (IPE-P0074).
    QualifiedCtorInPattern,
}

/// How confidently a [`Suggestion`] can be applied to source, mirroring rustc's
/// model. Governs whether `ipe fix` may auto-apply the edit.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Applicability {
    /// The replacement is correct and self-contained; eligible for auto-patch.
    MachineApplicable,
    /// The replacement is a best guess that may not be what the author meant.
    MaybeIncorrect,
    /// The replacement still contains placeholders the author must fill in.
    HasPlaceholders,
}

/// A typed, span-scoped source edit the compiler proposes as a fix.
///
/// The span is the region to replace; `replaces` is the text the producer
/// expects to find there and `replacement` the literal text to write over it.
/// An applier must refuse the edit when the source at `span` is not exactly
/// `replaces`. Only [`Applicability::MachineApplicable`] suggestions are
/// auto-applied; the others are shown but require explicit per-edit
/// confirmation.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Suggestion {
    /// The source region the edit replaces.
    pub span: Span,
    /// The source text the edit expects to find at `span`.
    pub replaces: Box<str>,
    /// The literal text to substitute for the region.
    pub replacement: Box<str>,
    /// How safe the edit is to apply automatically.
    pub applicability: Applicability,
}

/// A source region paired with the exact text a producer proved sits there.
///
/// The fields are private: a target is only built by [`Self::whole`],
/// [`Self::prefix`] or [`Self::suffix`], which refuse a region whose width is
/// not the text's length or that leaves its token. A machine-applicable edit
/// therefore never inherits a wider diagnostic span, and an applier re-checks
/// the expected text against the source before writing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EditTarget {
    span: Span,
    replaces: Box<str>,
}

impl EditTarget {
    /// The whole of `token`, which must be exactly `text` wide.
    #[must_use]
    pub fn whole(token: Span, text: &str) -> Option<Self> {
        let width = u32::try_from(text.len()).ok()?;
        (token.hi.checked_sub(token.lo)? == width && width > 0).then(|| Self {
            span: token,
            replaces: text.into(),
        })
    }

    /// The leading `text` of `token` (a qualifier of a qualified name).
    #[must_use]
    pub fn prefix(token: Span, text: &str) -> Option<Self> {
        let width = u32::try_from(text.len()).ok()?;
        let hi = token.lo.checked_add(width)?;
        (width > 0 && hi <= token.hi).then(|| Self {
            span: Span::new(token.lo, hi),
            replaces: text.into(),
        })
    }

    /// The trailing `text` of `token` (the member of a qualified name).
    #[must_use]
    pub fn suffix(token: Span, text: &str) -> Option<Self> {
        let width = u32::try_from(text.len()).ok()?;
        let lo = token.hi.checked_sub(width)?;
        (width > 0 && lo >= token.lo).then(|| Self {
            span: Span::new(lo, token.hi),
            replaces: text.into(),
        })
    }
}

/// Ranked did-you-mean names for an unresolved name, plus where a fix may land.
///
/// Built only from the hits of [`crate::suggest::rank`], so the names keep the
/// ranker's order and each name carries the ranker's confidence in it.
/// `region` is `None` when the producer cannot prove the exact sub-span the
/// replacement would overwrite (a type annotation carries one span for the
/// whole annotation); such candidates only ever render as "did you mean"
/// lines, never as an edit.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Candidates {
    /// The region a sole candidate replaces, when provable (boxed so
    /// `Diagnostic` stays under clippy's `result_large_err` threshold).
    region: Option<Box<EditTarget>>,
    /// The ranked hits, best first.
    hits: Box<[Hit<Box<str>>]>,
}

impl Candidates {
    /// Ranked hits with a proven (or absent) replace region.
    #[must_use]
    pub fn at(region: Option<EditTarget>, hits: Box<[Hit<Box<str>>]>) -> Self {
        Self {
            region: region.map(Box::new),
            hits,
        }
    }

    /// Ranked hits that are hints only: no region, so never an edit.
    #[must_use]
    pub fn hints(hits: Box<[Hit<Box<str>>]>) -> Self {
        Self::at(None, hits)
    }

    /// The candidate names, best first.
    #[must_use]
    pub fn names(&self) -> impl ExactSizeIterator<Item = &str> {
        self.hits.iter().map(|hit| &**hit.target())
    }
}

/// How sure an edit to a sole candidate the ranker rated `confidence` may be.
///
/// Only a case-only match or a unique single edit is unambiguous enough to
/// apply unprompted; any other guess could rewrite the code to a different
/// binding that still type-checks, so it needs the author's confirmation.
const fn sole_applicability(confidence: Confidence) -> Applicability {
    match confidence {
        Confidence::CaseOnly | Confidence::UniqueSingleEdit => Applicability::MachineApplicable,
        Confidence::Plausible => Applicability::MaybeIncorrect,
    }
}

/// One line of help under a diagnostic. Names are carried as owned `Box<str>`;
/// everything else is a POD enum, so help text is rendered from data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HelpLine {
    /// "did you mean `<name>`?"
    DidYouMean(Box<str>),
    /// A free-form `note:` line whose text is built by the producer. Used when
    /// the message must carry producer-specific detail (e.g. the offending Model
    /// field name for [`LowerError::InadmissibleAppModel`]) and the diagnostic
    /// has no source span to hang a caret label on.
    Note(Box<str>),
    /// A fixed guidance line.
    Hint(Hint),
    /// Point at a related source location.
    SecondarySpan { span: Span, role: SpanRole },
    /// Name a constructor missing from an exhaustive match.
    MissingConstructor(Box<str>),
    /// A concrete, span-scoped fix the reader can apply (and `ipe fix` may
    /// auto-apply when [`Applicability::MachineApplicable`]).
    Suggest(Suggestion),
    /// Nudge toward an `ipe doc <topic>` teaching page.
    ///
    /// The string is either a topic-page name ingested from `docs/topics/` by
    /// `ipe-cli`'s `doc_bundle::ingest_markdown_dir` (e.g. `"effects"`,
    /// `"state"`, `"main"`) or a diagnostic code naming an explain page (e.g.
    /// `"IPE-L0142"`). The renderer appends a hint like `→ run ipe doc <name>`
    /// to the diagnostic's help output. The diagnostics crate carries only the
    /// static string, keeping the dependency direction clean (diagnostics → cli
    /// would be a cycle). A test in this crate asserts every referenced topic
    /// name resolves to a live page under `docs/topics/`.
    SeeExplain(&'static str),
    /// The rewrite clearing a refused binding-position pattern (IPE-T0015).
    BindingRemedy(Refutation),
}

// ===========================================================================
// Total accessors
// ===========================================================================

impl Diagnostic {
    /// This diagnostic with the source directories a front end searched filled in.
    ///
    /// Only an IPE-N0020 whose project search is [`LookedIn::Unrecorded`]
    /// changes; every other diagnostic, and a search already recorded, is
    /// returned as it was.
    #[must_use]
    pub fn with_looked_in(mut self, searched: &LookedIn) -> Self {
        if let Self::Name {
            msg: NameError::ModuleNotFound { space, .. },
            ..
        } = &mut self
            && let ModuleSpace::Sources {
                looked_in: looked_in @ LookedIn::Unrecorded,
                ..
            } = &mut **space
        {
            looked_in.clone_from(searched);
        }
        self
    }

    /// The stable error code for this diagnostic. Total: every variant — and
    /// every inner enum variant — has an explicit arm.
    #[must_use]
    pub fn code(&self) -> Code {
        match self {
            Self::Parse { msg, .. } => parse_code(msg),
            Self::Name { msg, .. } => name_code(msg),
            Self::Type { msg, .. } => type_code(msg),
            Self::Lower { msg, .. } => lower_code(msg),
            Self::CompilerBug { where_, .. } => bug_code(where_),
            Self::Ffi { msg } => ffi_code(msg),
            Self::Sandbox { msg } => sandbox_code(msg),
            Self::Consent { msg } => consent_code(msg),
            Self::RegistryUnreachable { .. } => IPE_E0001,
            Self::TargetDirUnlinkable { .. } => IPE_E0002,
            Self::HostLinkerCannotOpenInput { .. } => IPE_E0003,
            Self::HostToolchainMissing { .. } => IPE_E0013,
            Self::HostToolchainUnsupported { .. } => IPE_E0014,
        }
    }

    /// The severity of this diagnostic.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::Parse {
                msg: ParseError::DocOnUnexported { .. } | ParseError::MissingDocString { .. },
                ..
            }
            // A Script that imports a shape's UI still compiles — the hint is a
            // Warning, never a rejection of a legal Script.
            | Self::Name {
                msg: NameError::ScriptImportsShapeView { .. },
                ..
            } => Severity::Warning,
            Self::Parse { .. }
            | Self::Name { .. }
            | Self::Ffi { .. }
            | Self::Sandbox { .. }
            | Self::Consent { .. }
            | Self::RegistryUnreachable { .. }
            | Self::TargetDirUnlinkable { .. }
            | Self::HostLinkerCannotOpenInput { .. }
            | Self::HostToolchainMissing { .. }
            | Self::HostToolchainUnsupported { .. } => Severity::Error,
            Self::Lower { msg, .. } => match msg {
                LowerError::RoutedAppMissingPageField { .. } => Severity::Warning,
                _ => Severity::Error,
            },
            Self::Type { msg, .. } => match msg {
                TypeError::RedundantCaseBranch { .. } => Severity::Warning,
                // A catch-all over a closed, user-evolvable union is an error:
                // it lets a future variant fall through silently. Scoped to
                // `Head::Adt` in the exhaustiveness pass (Bool/List/open types
                // never produce this diagnostic).
                TypeError::WildcardCoversKnownConstructors { .. }
                | TypeError::Mismatch
                | TypeError::BudgetExceeded
                | TypeError::TypeMismatch { .. }
                | TypeError::CallArity { .. }
                | TypeError::NegativeArgument { .. }
                | TypeError::InfiniteType { .. }
                | TypeError::StepBudgetExceeded { .. }
                | TypeError::BudgetSettingMalformed { .. }
                | TypeError::TooManyParameters { .. }
                | TypeError::NonExhaustiveCase { .. }
                | TypeError::NoSuchField { .. }
                | TypeError::BuiltinRecordUpdate { .. }
                | TypeError::CtorPatternArity { .. }
                | TypeError::SuperTypeUnsatisfied { .. }
                | TypeError::DeclaredClassRefusal { .. }
                | TypeError::GenericUndetermined { .. }
                | TypeError::RefutablePatternParameter { .. }
                | TypeError::OrPatternBindingMismatch { .. }
                | TypeError::TaskArity { .. }
                | TypeError::WebViewReturnsHtml
                | TypeError::WildcardNotIndependent { .. }
                | TypeError::TypeTooDeep { .. }
                | TypeError::TypeTooLarge { .. }
                | TypeError::ExpansiveRecursion { .. } => Severity::Error,
            },
            Self::CompilerBug { .. } => Severity::Bug,
        }
    }

    /// The primary source span. Span-free variants (`CompilerBug`, `Sandbox`,
    /// `Consent`, and every `Ffi` refusal but an asserted call's) return
    /// [`Span::DUMMY`].
    #[must_use]
    pub const fn primary_span(&self) -> Span {
        match self {
            Self::Parse { span, .. }
            | Self::Name { span, .. }
            | Self::Type { span, .. }
            | Self::Lower { span, .. } => *span,
            Self::Ffi { msg } => ffi_span(msg),
            Self::CompilerBug { .. }
            | Self::Sandbox { .. }
            | Self::Consent { .. }
            | Self::RegistryUnreachable { .. }
            | Self::TargetDirUnlinkable { .. }
            | Self::HostLinkerCannotOpenInput { .. }
            | Self::HostToolchainMissing { .. }
            | Self::HostToolchainUnsupported { .. } => Span::DUMMY,
        }
    }

    /// The structured help lines for this diagnostic, derived from its payload.
    /// Total over every variant.
    #[must_use]
    pub fn help(&self) -> Vec<HelpLine> {
        match self {
            Self::Parse { msg, .. } => parse_help(msg),
            Self::Name { msg, .. } => name_help(msg),
            Self::Type { msg, .. } => type_help(msg),
            Self::Lower { msg, .. } => lower_help(msg),
            Self::Ffi { msg } => ffi_help(msg),
            Self::Sandbox { msg } => sandbox_help(msg),
            Self::Consent { msg } => consent_help(msg),
            Self::CompilerBug { .. }
            | Self::RegistryUnreachable { .. }
            | Self::TargetDirUnlinkable { .. }
            | Self::HostLinkerCannotOpenInput { .. }
            | Self::HostToolchainMissing { .. }
            | Self::HostToolchainUnsupported { .. } => Vec::new(),
        }
    }
}

// --- code() helpers --------------------------------------------------------
//
// The SEAL invariant (PRINCIPLES: "a diagnostic's code family with its prefix
// letter — assert that agreement at build time so the instant they drift the
// build breaks") is enforced here by routing every arm's returned [`Code`]
// through a family chokepoint. Each `in_<family>` const fn asserts the code's
// [`Code::family`] before returning it, so a mis-filed arm (e.g. a `TypeError`
// mapped to an `IPE-N` code by a one-character typo) makes the chokepoint's
// assertion the reachable outcome — turned back the moment any test or build
// drives that arm, never rendered as a mislabelled diagnostic. The per-producer
// `const _` blocks below force the family chokepoints to be exercised at
// compile time for the representative constant each producer's family owns, so a
// wrong chokepoint wiring (`parse_code` routing through `in_name`) is a build
// error, not a runtime one.

/// A family chokepoint: assert `c` belongs to `f`, then return it unchanged.
///
/// Const so it can gate a `const fn` producer's arms and be evaluated at
/// compile time. `debug_assert` is not enough — the guarantee must hold in
/// release builds too — so this is a hard `assert`; it is unreachable for a
/// correctly-wired arm (the code and its family are the same fact).
const fn in_family(c: Code, f: Family) -> Code {
    // IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); it fails the BUILD if a code's family disagrees with its producer's arm, the code-to-family SEAL invariant PRINCIPLES mandates be build-enforced [ledger #boundary]
    assert!(
        code_family_eq(c.family(), f),
        "diagnostic code family drift: this code does not belong to the producer's family"
    );
    c
}

/// `PartialEq` is not `const`-callable on [`Family`]; this is the const
/// equality the chokepoint needs.
const fn code_family_eq(a: Family, b: Family) -> bool {
    matches!(
        (a, b),
        (Family::Parse, Family::Parse)
            | (Family::Name, Family::Name)
            | (Family::Type, Family::Type)
            | (Family::Lower, Family::Lower)
            | (Family::Ffi, Family::Ffi)
            | (Family::Security, Family::Security)
            | (Family::Environment, Family::Environment)
            | (Family::Internal, Family::Internal)
    )
}

const fn in_parse(c: Code) -> Code {
    in_family(c, Family::Parse)
}
const fn in_name(c: Code) -> Code {
    in_family(c, Family::Name)
}
const fn in_type(c: Code) -> Code {
    in_family(c, Family::Type)
}
const fn in_lower(c: Code) -> Code {
    in_family(c, Family::Lower)
}
const fn in_ffi(c: Code) -> Code {
    in_family(c, Family::Ffi)
}
const fn in_internal(c: Code) -> Code {
    in_family(c, Family::Internal)
}

// Compile-time proof that each producer routes through the chokepoint of its own
// family: these const evaluations run at build time, so a chokepoint wired to
// the wrong family fails the build (not a deletable test). One representative
// constant per family is enough — every arm of a producer goes through the same
// chokepoint, so pinning the chokepoint pins the whole producer.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); one conjunction pins every producer to its family at build time (Consent/RegistryUnreachable return their code directly in `code()`, so pin those constants too), so a mis-wired chokepoint is a build error, not a mislabelled diagnostic [ledger #boundary]
const _: () = assert!(
    matches!(parse_code_family().family(), Family::Parse)
        && matches!(name_code_family().family(), Family::Name)
        && matches!(type_code_family().family(), Family::Type)
        && matches!(lower_code_family().family(), Family::Lower)
        && matches!(ffi_code_family().family(), Family::Ffi)
        && matches!(bug_code_family().family(), Family::Internal)
        && matches!(IPE_S0001.family(), Family::Security)
        && matches!(IPE_S0002.family(), Family::Security)
        && matches!(IPE_S0003.family(), Family::Security)
        && matches!(IPE_E0001.family(), Family::Environment)
        && matches!(IPE_E0002.family(), Family::Environment)
        && matches!(IPE_E0003.family(), Family::Environment)
        && matches!(IPE_E0013.family(), Family::Environment)
        && matches!(IPE_E0014.family(), Family::Environment),
    "diagnostic code family drift: a producer returns a code outside its family",
);

const fn parse_code_family() -> Code {
    in_parse(IPE_P0001)
}
const fn name_code_family() -> Code {
    in_name(IPE_N0001)
}
const fn type_code_family() -> Code {
    in_type(IPE_T0001)
}
const fn lower_code_family() -> Code {
    in_lower(IPE_L0100)
}
const fn ffi_code_family() -> Code {
    in_ffi(IPE_F4400)
}
const fn bug_code_family() -> Code {
    in_internal(IPE_I0001)
}

const fn parse_code(msg: &ParseError) -> Code {
    in_parse(match msg {
        ParseError::Unexpected | ParseError::UnexpectedToken { .. } | ParseError::WhereClause => {
            IPE_P0001
        }
        ParseError::UnexpectedEof { .. } => IPE_P0002,
        ParseError::TooDeep | ParseError::NestingTooDeep { .. } => IPE_P0003,
        ParseError::UnknownChar(_) => IPE_P0010,
        ParseError::StrayDot => IPE_P0011,
        ParseError::SpaceBeforeDot => IPE_P0018,
        ParseError::NumberJoinedToName(_) => IPE_P0012,
        ParseError::IntLiteralOutOfRange => IPE_P0013,
        ParseError::FloatLiteralOutOfRange => IPE_P0016,
        ParseError::UnterminatedString => IPE_P0014,
        ParseError::MalformedChar => IPE_P0015,
        ParseError::UnterminatedBlockComment => IPE_P0017,
        ParseError::MalformedModuleHeader(_) => IPE_P0020,
        ParseError::MalformedExposingList(_) => IPE_P0021,
        ParseError::MissingEquals { .. } => IPE_P0030,
        ParseError::MalformedTypeDeclaration(_) => IPE_P0031,
        ParseError::TypeArgsOnNonConstructor => IPE_P0040,
        ParseError::ExpectedType => IPE_P0041,
        ParseError::UnclosedDelimiter { .. } => IPE_P0050,
        ParseError::MalformedCase(_) => IPE_P0060,
        ParseError::MalformedLet(LetDefect::BareWildcardBinding) => IPE_P0064,
        ParseError::MalformedLet(_) => IPE_P0061,
        ParseError::MalformedIf(_) => IPE_P0062,
        ParseError::InvalidPathLiteral { .. } => IPE_P0063,
        ParseError::SteplessDo => IPE_P0065,
        ParseError::DocOnUnexported { .. } => IPE_P0066,
        ParseError::MissingDocString { .. } => IPE_P0067,
        ParseError::AnnotationWithoutBinding { .. } => IPE_P0068,
        ParseError::DuplicateAnnotation { .. } => IPE_P0069,
        ParseError::SourceTooLarge { .. } => IPE_P0070,
        ParseError::LoneCarriageReturn => IPE_P0071,
        ParseError::SourceDisplayHazard { .. } => IPE_P0072,
        ParseError::SourceTerminalControl { .. } => IPE_P0073,
        ParseError::QualifiedCtorInPattern { .. } => IPE_P0074,
        ParseError::MalformedTripleString(
            TripleStringDefect::TextAfterOpener { .. }
            | TripleStringDefect::CloserEndsContentLine { .. }
            | TripleStringDefect::Misaligned { .. },
        ) => IPE_P0075,
        ParseError::MalformedTripleString(
            TripleStringDefect::LineUnderMargin { .. } | TripleStringDefect::TabInMargin { .. },
        ) => IPE_P0076,
        ParseError::MalformedInterpolation(_) => IPE_P0077,
        ParseError::HexLiteral(_) => IPE_P0078,
    })
}

const fn name_code(msg: &NameError) -> Code {
    in_name(match msg {
        NameError::Unknown | NameError::ValueNotFound { .. } => IPE_N0001,
        NameError::TypeNotFound { .. } => IPE_N0002,
        NameError::ConstructorNotFound { .. } => IPE_N0003,
        NameError::UnknownModule { .. } => IPE_N0004,
        NameError::ImportRequired { .. } | NameError::OperatorImportRequired { .. } => IPE_N0034,
        NameError::NoSuchMember { .. } => IPE_N0005,
        NameError::DuplicateValue { .. } => IPE_N0010,
        NameError::DuplicateConstructor { .. } => IPE_N0011,
        NameError::DuplicateType { .. } => IPE_N0012,
        NameError::AliasArity { .. } => IPE_N0013,
        NameError::ModuleNotFound { .. } => IPE_N0020,
        NameError::ImportCycle { .. } => IPE_N0021,
        NameError::NameNotExposed { .. } | NameError::CtorNotExposed { .. } => IPE_N0022,
        NameError::ExposedUnknown { .. } => IPE_N0062,
        NameError::ModulePathMismatch { .. } => IPE_N0023,
        NameError::AmbiguousImport { .. } => IPE_N0024,
        NameError::ReservedNamespace { .. } => IPE_N0025,
        NameError::ReservedBuiltinType { .. } => IPE_N0026,
        NameError::DuplicateQualifier { .. } => IPE_N0027,
        NameError::UnknownKernelAlias { .. } => IPE_N0028,
        NameError::ServerOnlyKernelForWasm { .. } => IPE_N0029,
        NameError::ServerModuleReachableFromWasmClient { .. } => IPE_N0030,
        NameError::TypeArity { .. } => IPE_N0031,
        NameError::TypeExpansionTooDeep { .. } => IPE_N0032,
        NameError::ProgramImportsTeaShape { .. } => IPE_N0033,
        NameError::WrongShapeCmdSub(..) | NameError::TwoShapeImports { .. } => IPE_N0035,
        NameError::RemovedSurface { .. } => IPE_N0036,
        NameError::AssertedCallMalformed { .. } => IPE_N0038,
        NameError::BoundarySealIllegal { .. } => IPE_N0039,
        NameError::NestedDecoderPipeline => IPE_N0040,
        NameError::CodecAutoUnderivable { .. } => IPE_N0041,
        NameError::KernelAliasInUserSource { .. } => IPE_N0042,
        NameError::DiscardedConfig => IPE_N0043,
        NameError::CustomElementCtorMalformed { .. } => IPE_N0044,
        NameError::RuntimeBranchedMain => IPE_N0045,
        NameError::WebInitPolyArg => IPE_N0046,
        NameError::ModuleNotAllowedInPlacement(..) => IPE_N0047,
        NameError::RustNameFold { .. } => IPE_N0048,
        NameError::DuplicatePatternBinder { .. } => IPE_N0049,
        NameError::ScriptImportsShapeView { .. } => IPE_N0050,
        NameError::GenericAppEntry { .. } | NameError::UnpinnedAppEntry { .. } => IPE_N0051,
        NameError::InputFieldIsSubscription { .. } => IPE_N0052,
        NameError::AliasRowArgument { .. } => IPE_N0053,
        NameError::LetRebinding { .. } => IPE_N0054,
        NameError::LetUsedBeforeBound { .. } => IPE_N0055,
        NameError::DependencyModuleInternal { .. } => IPE_N0060,
        NameError::ImportOutsidePackage { .. } => IPE_N0061,
        NameError::FormFieldsMalformed { .. } => IPE_N0056,
    })
}

const fn type_code(msg: &TypeError) -> Code {
    in_type(match msg {
        TypeError::Mismatch
        | TypeError::TypeMismatch { .. }
        | TypeError::CallArity { .. }
        | TypeError::NegativeArgument { .. } => IPE_T0001,
        TypeError::InfiniteType { .. } => IPE_T0002,
        TypeError::BudgetExceeded
        | TypeError::StepBudgetExceeded { .. }
        | TypeError::BudgetSettingMalformed { .. } => IPE_T0003,
        TypeError::TooManyParameters { .. } => IPE_T0004,
        TypeError::NonExhaustiveCase { .. } => IPE_T0010,
        TypeError::RedundantCaseBranch { .. } => IPE_T0011,
        TypeError::WildcardCoversKnownConstructors { .. } => IPE_T0018,
        TypeError::NoSuchField { .. } => IPE_T0012,
        TypeError::BuiltinRecordUpdate { .. } => IPE_T0017,
        TypeError::CtorPatternArity { .. } => IPE_T0013,
        TypeError::SuperTypeUnsatisfied { .. }
        | TypeError::DeclaredClassRefusal { .. }
        | TypeError::GenericUndetermined { .. } => IPE_T0014,
        TypeError::RefutablePatternParameter { .. } => IPE_T0015,
        TypeError::OrPatternBindingMismatch { .. } => IPE_T0019,
        TypeError::TaskArity { .. } => IPE_T0016,
        TypeError::WebViewReturnsHtml => IPE_T0020,
        TypeError::WildcardNotIndependent { .. } => IPE_T0021,
        TypeError::TypeTooDeep { .. } => IPE_T0022,
        TypeError::TypeTooLarge { .. } => IPE_T0023,
        TypeError::ExpansiveRecursion { .. } => IPE_T0024,
    })
}

const fn lower_code(msg: &LowerError) -> Code {
    in_lower(match msg {
        LowerError::InDefinition { refusal, .. } => return lower_code(refusal),
        LowerError::Unsupported(f) => feature_code(*f),
        LowerError::InadmissibleAppModel { .. } => IPE_L0120,
        LowerError::InadmissibleAppMsg { .. } => IPE_L0125,
        LowerError::FormTypeNotDecodable { .. } | LowerError::UndecodableFormHandler { .. } => {
            IPE_L0167
        }
        LowerError::SecretFromStringLiteral => IPE_L0150,
        LowerError::SecretFromStringUnapplied => IPE_L0151,
        LowerError::BackendNestingTooDeep { .. } => IPE_L0200,
        LowerError::BackendTypeTooDeep { .. } => IPE_L0201,
        LowerError::DecodeSucceedArityTooHigh { .. } => IPE_L0121,
        LowerError::RouteParamCountMismatch { .. } => IPE_L0122,
        LowerError::RoutePatternMalformed { .. } => IPE_L0156,
        LowerError::RouteBuilderUnsupportedShape | LowerError::RouteParamUnsupportedType { .. } => {
            IPE_L0123
        }
        LowerError::RouteAmbiguous { .. } => IPE_L0157,
        LowerError::RouteUnreachable { .. } => IPE_L0158,
        LowerError::RoutedPageWithoutRoute { .. } => IPE_L0159,
        LowerError::RouteTableOpaque => IPE_L0160,
        LowerError::RoutedPageNotCustomType => IPE_L0161,
        LowerError::OnNavigateWithoutPage => IPE_L0162,
        LowerError::ReservedAttributeName { .. } => IPE_L0163,
        LowerError::CalleeBoundUnmet { .. } => IPE_L0164,
        LowerError::AutoTraitUnmet { .. } => IPE_L0168,
        LowerError::PageLinkTableOpaque | LowerError::PageLinkTableOpenPage => IPE_L0165,
        LowerError::PageLinkTableNotAppRoutes => IPE_L0166,
        LowerError::DevOnlyKernelInProduction { .. } => IPE_L0140,
        LowerError::UiCellsInWebShape(_) => IPE_L0132,
        LowerError::UiCellsInCliShape(_) => IPE_L0153,
        LowerError::UiWidgetInNonWebShape { .. } => IPE_L0147,
        LowerError::LawlessEffectDiscard => IPE_L0141,
        LowerError::RoutedAppMissingPageField { .. } => IPE_L0124,
        LowerError::NonEntryMain { .. } | LowerError::MissingEntryMain => IPE_L0136,
        LowerError::UndeterminableReturnAny => IPE_L0142,
        LowerError::WildcardAnyFieldTypeMismatch { .. } => IPE_L0143,
        LowerError::WildcardAnyArgNotRecord { .. } => IPE_L0144,
        LowerError::StoreEqAccessorInvalid(_) => IPE_L0145,
        LowerError::PointFreeAccessorKernel { .. }
        | LowerError::AccessorKernelOffIntercept { .. } => IPE_L0146,
        LowerError::UnsaturatedHandlerKernel { .. } => IPE_L0152,
        LowerError::ForeignTypeVariable { .. } | LowerError::UninferableErasedParameter { .. } => {
            IPE_L0102
        }
        LowerError::StoreSelectProjectionInvalid(_) => IPE_L0149,
    })
}

const fn feature_code(f: Feature) -> Code {
    in_lower(match f {
        Feature::CasePatternKinds => IPE_L0100,
        Feature::BinOps => IPE_L0101,
        Feature::Polymorphism => IPE_L0102,
        Feature::HigherOrderValues => IPE_L0103,
        Feature::TaskResults => IPE_L0104,
        Feature::ParamPatterns => IPE_L0105,
        Feature::UntypedFunctions => IPE_L0106,
        Feature::FirstClassFunctions | Feature::FnCarrierConflict => IPE_L0107,
        Feature::Kernels => IPE_L0108,
        Feature::PartialOverApplication => IPE_L0110,
        Feature::BoundedRecordUpdate => IPE_L0111,
        Feature::NestedPayloadPatterns => IPE_L0112,
        Feature::AliasOverRefutablePayload => IPE_L0128,
        Feature::WasmRoutedApp => IPE_L0129,
        Feature::CtorAsFunction => IPE_L0113,
        Feature::CtorPayloadFunction
        | Feature::TaskLoopFunctionState
        | Feature::DecoderFunctionPayload => IPE_L0114,
        Feature::TuplePatternMatch => IPE_L0115,
        Feature::NestedCtorDiscrimination => IPE_L0116,
        Feature::FloatKeyedCollection => IPE_L0117,
        Feature::LetBoundAppCfg => IPE_L0119,
        Feature::NonCloneCapture
        | Feature::StreamHandlerCapture
        | Feature::RebuiltClosureMovesCapture => IPE_L0126,
        Feature::FunctionValueReuse => IPE_L0127,
        Feature::ForeignHandleReuse => IPE_L0130,
        Feature::RowPolyRecordAnnotation => IPE_L0131,
        Feature::FunctionElementEquality => IPE_L0134,
        Feature::HofCallbackFunctionResult => IPE_L0154,
        Feature::EtaSiteLimit => IPE_L0155,
        Feature::NonCloneValueReuse => IPE_L0135,
        Feature::JsPortBoundarySeal => IPE_L0148,
    })
}

/// Maps a `CompilerBug.where_` tag to a stable `IPE-I####`. Unknown tags fall
/// back to the generic [`IPE_I0001`]; producers opt into a specific code by
/// stamping one of the recognised tags.
fn bug_code(where_: &str) -> Code {
    in_internal(match where_ {
        "intern.resolve" => IPE_I0010,
        "intern.capacity" => IPE_I0011,
        "ir.match.unknown_variant" => IPE_I0100,
        "ir.match.duplicate_arm" => IPE_I0101,
        "ir.match.non_exhaustive" => IPE_I0102,
        "ir.match.arm_enum_mismatch" => IPE_I0103,
        "backend.no_rust_name" => IPE_I0200,
        "backend.dangling_symbol" => IPE_I0201,
        "backend.type_name_collision" => IPE_I0202,
        "backend.golden_anchor" => IPE_I0203,
        _ => IPE_I0001,
    })
}

// --- help() helpers --------------------------------------------------------

fn parse_help(msg: &ParseError) -> Vec<HelpLine> {
    match msg {
        ParseError::MalformedModuleHeader(_) => vec![HelpLine::Hint(Hint::ModuleHeaderExample)],
        ParseError::StrayDot => vec![HelpLine::Hint(Hint::UseDotDotOrQualified)],
        ParseError::SpaceBeforeDot => vec![HelpLine::Hint(Hint::RemoveSpaceBeforeDot)],
        ParseError::NumberJoinedToName(_) => vec![HelpLine::Hint(Hint::SeparateWithSpace)],
        ParseError::IntLiteralOutOfRange => vec![HelpLine::Hint(Hint::IntegerLiteralRange)],
        ParseError::FloatLiteralOutOfRange => vec![HelpLine::Hint(Hint::FloatLiteralRange)],
        ParseError::ExpectedType => vec![HelpLine::Hint(Hint::TypeAtomForms)],
        ParseError::MalformedTypeDeclaration(defect) => {
            let hint = match defect {
                TypeDeclDefect::EqualsBetweenCtors => Hint::SeparateCtorsWithPipe,
                TypeDeclDefect::MissingName
                | TypeDeclDefect::MissingEquals
                | TypeDeclDefect::CtorNotUppercase
                | TypeDeclDefect::CtorNotIdentifier => Hint::ConstructorMustBeUppercase,
            };
            vec![HelpLine::Hint(hint)]
        }
        ParseError::TooDeep | ParseError::NestingTooDeep { .. } => {
            vec![HelpLine::Hint(Hint::NestingBoundDeliberate)]
        }
        ParseError::UnclosedDelimiter { opener } => vec![HelpLine::SecondarySpan {
            span: *opener,
            role: SpanRole::Opener,
        }],
        ParseError::MalformedChar => vec![HelpLine::Note(
            "single quotes hold exactly one character; a string is written in double quotes, \
             `\"like this\"`"
                .into(),
        )],
        ParseError::WhereClause => vec![HelpLine::Note(
            "bind the names before the expression that uses them: \
             `let greeting = \"hi\" in Io.println greeting`"
                .into(),
        )],
        ParseError::Unexpected
        | ParseError::UnexpectedToken { .. }
        | ParseError::UnexpectedEof { .. }
        | ParseError::UnknownChar(_)
        | ParseError::UnterminatedString
        | ParseError::UnterminatedBlockComment
        | ParseError::MalformedExposingList(_)
        | ParseError::MissingEquals { .. }
        | ParseError::TypeArgsOnNonConstructor
        | ParseError::MalformedCase(_)
        | ParseError::MalformedLet(_)
        | ParseError::MalformedIf(_)
        | ParseError::InvalidPathLiteral { .. }
        | ParseError::SteplessDo
        | ParseError::DocOnUnexported { .. }
        | ParseError::MissingDocString { .. }
        | ParseError::AnnotationWithoutBinding { .. }
        | ParseError::DuplicateAnnotation { .. }
        | ParseError::SourceTooLarge { .. }
        | ParseError::LoneCarriageReturn
        | ParseError::SourceDisplayHazard { .. }
        | ParseError::SourceTerminalControl { .. } => Vec::new(),
        ParseError::QualifiedCtorInPattern { .. } => {
            vec![HelpLine::Hint(Hint::QualifiedCtorInPattern)]
        }
        ParseError::MalformedTripleString(defect) => triple_string_help(*defect),
        ParseError::MalformedInterpolation(defect) => {
            vec![HelpLine::Hint(Hint::InterpolationFix(*defect))]
        }
        ParseError::HexLiteral(defect) => vec![HelpLine::Hint(Hint::HexFix(*defect))],
    }
}

/// The help for a malformed `"""` string: the opener that sets the margin, when
/// the closer strays from it, then the one fix for the defect.
fn triple_string_help(defect: TripleStringDefect) -> Vec<HelpLine> {
    let fix = HelpLine::Hint(Hint::TripleStringFix(defect));
    match defect {
        TripleStringDefect::Misaligned { opener, .. } => vec![
            HelpLine::SecondarySpan {
                span: opener,
                role: SpanRole::MarginOpener,
            },
            fix,
        ],
        TripleStringDefect::TextAfterOpener { .. }
        | TripleStringDefect::CloserEndsContentLine { .. }
        | TripleStringDefect::LineUnderMargin { .. }
        | TripleStringDefect::TabInMargin { .. } => vec![fix],
    }
}

/// The help for an unbound value, naming `Maybe` when it spells another
/// language's absent value.
fn unbound_value_help(
    name: &str,
    suggestions: &Candidates,
    exporters: &[StdlibHome],
) -> Vec<HelpLine> {
    let mut lines = value_not_found_help(name, suggestions, exporters);
    if matches!(name, "null" | "nil" | "undefined" | "None") {
        lines.push(HelpLine::Note(
            "there is no `null`: a value that may be missing is a `Maybe`, written \
             `Nothing` or `Just x`"
                .into(),
        ));
    }
    if matches!(name, "print" | "println" | "printf" | "puts" | "putStrLn") {
        lines.push(HelpLine::Note(
            "to print a line, `import Ipe.Io as Io` and call `Io.println \"hi\"`".into(),
        ));
    }
    if name == "where" {
        lines.push(HelpLine::Note(
            "there is no `where` block: bind local names with `let … in`".into(),
        ));
    }
    lines
}

fn name_help(msg: &NameError) -> Vec<HelpLine> {
    match msg {
        NameError::ValueNotFound {
            name,
            suggestions,
            exporters,
        } => unbound_value_help(name, suggestions, exporters),
        NameError::TypeNotFound { suggestions, .. }
        | NameError::ConstructorNotFound { suggestions, .. }
        | NameError::UnknownModule { suggestions, .. }
        | NameError::ModuleNotFound { suggestions, .. }
        | NameError::NameNotExposed { suggestions, .. } => did_you_mean(suggestions),
        NameError::NoSuchMember {
            member,
            suggestions,
            elsewhere,
            ..
        } => no_such_member_help(member, suggestions, elsewhere.as_deref()),
        NameError::CtorNotExposed {
            module,
            type_name,
            why,
        } => ctor_not_exposed_help(module, type_name, why),
        NameError::ExposedUnknown { name, fault } => exposed_unknown_help(name, fault),
        NameError::DuplicateValue { first, .. }
        | NameError::DuplicateConstructor { first, .. }
        | NameError::DuplicateType { first, .. }
        | NameError::DuplicatePatternBinder { first, .. }
        | NameError::DuplicateQualifier { first, .. }
        | NameError::TwoShapeImports { first, .. }
        | NameError::LetRebinding { first, .. } => vec![HelpLine::SecondarySpan {
            span: *first,
            role: SpanRole::FirstDefinition,
        }],
        NameError::LetUsedBeforeBound { bound, .. } => vec![HelpLine::SecondarySpan {
            span: *bound,
            role: SpanRole::LaterBinding,
        }],
        NameError::WrongShapeCmdSub(m) => vec![HelpLine::Note(
            format!(
                "this app's shape reaches `Cmd` / `Sub` through `{}`",
                m.expected
            )
            .into_boxed_str(),
        )],
        // The IR carries no source spans, so there is no caret to hang the fix
        // label on; carry it as a note instead, which renders whether or not a
        // snippet is shown.
        NameError::RustNameFold {
            first,
            second,
            rust_name,
            kind,
        } => vec![HelpLine::Note(
            format!(
                "`{first}` and `{second}` are distinct Ipê {}, but after name mangling both \
                 become the Rust name `{rust_name}`, which can only be defined once. Rename one \
                 of the two so they fold to different Rust names.",
                kind.noun(),
            )
            .into_boxed_str(),
        )],
        NameError::Unknown
        | NameError::AliasArity { .. }
        | NameError::TypeArity { .. }
        | NameError::ImportCycle { .. }
        | NameError::ModulePathMismatch { .. }
        | NameError::AmbiguousImport { .. }
        | NameError::ReservedNamespace { .. }
        | NameError::ReservedBuiltinType { .. }
        | NameError::UnknownKernelAlias { .. }
        | NameError::ServerOnlyKernelForWasm { .. }
        | NameError::ServerModuleReachableFromWasmClient { .. }
        | NameError::TypeExpansionTooDeep { .. }
        | NameError::ProgramImportsTeaShape { .. }
        | NameError::ImportRequired { .. }
        | NameError::OperatorImportRequired { .. }
        | NameError::RemovedSurface { .. }
        | NameError::AssertedCallMalformed { .. }
        | NameError::BoundarySealIllegal { .. }
        | NameError::NestedDecoderPipeline
        | NameError::CodecAutoUnderivable { .. }
        | NameError::KernelAliasInUserSource { .. }
        | NameError::DiscardedConfig
        | NameError::CustomElementCtorMalformed { .. }
        | NameError::RuntimeBranchedMain
        | NameError::ModuleNotAllowedInPlacement(..)
        | NameError::ScriptImportsShapeView { .. }
        | NameError::GenericAppEntry { .. }
        | NameError::UnpinnedAppEntry { .. }
        | NameError::InputFieldIsSubscription { .. }
        | NameError::AliasRowArgument { .. }
        | NameError::DependencyModuleInternal { .. }
        | NameError::ImportOutsidePackage { .. }
        | NameError::FormFieldsMalformed { .. }
        | NameError::WebInitPolyArg => Vec::new(), // no span-based help
    }
}

/// A type mismatch points at the definition that fixed the type, then names
/// the class the other side lacks.
fn mismatch_help(definition: Option<Span>) -> Vec<HelpLine> {
    definition
        .into_iter()
        .map(|span| HelpLine::SecondarySpan {
            span,
            role: SpanRole::Definition,
        })
        .collect()
}

/// The builtin head of `ty` (`Int`, `String`, `Maybe`, `Task`, …), or `None`
/// for a variable, a function, or a module's own type.
fn builtin_head(ty: &TyDoc) -> Option<&str> {
    match ty {
        TyDoc::Con { module, name, .. } if module.is_empty() => Some(name),
        _ => None,
    }
}

/// Whether `found` is a function of `()` whose result is what was `expected`,
/// so only the call is missing.
fn lacks_unit_call(expected: &TyDoc, found: &TyDoc) -> bool {
    let TyDoc::Fun(argument, result) = found else {
        return false;
    };
    let head = builtin_head(expected);
    **argument == TyDoc::Unit
        && (**result == *expected || (head.is_some() && head == builtin_head(result)))
}

/// The conversion that closes the gap between `expected` and `found`, when the
/// pair names one.
fn mismatch_fix(
    expected: &TyDoc,
    found: &TyDoc,
    unmet_class: Option<TypeClass>,
) -> Option<&'static str> {
    if lacks_unit_call(expected, found) {
        return Some("this function takes `()`: call it by passing `()`, as in `Io.readLine ()`");
    }
    let expected_var = matches!(expected, TyDoc::Var(_));
    let found_var = matches!(found, TyDoc::Var(_));
    match (builtin_head(expected), builtin_head(found)) {
        (Some("String"), Some("Int")) => {
            Some("turn the `Int` into text with `String.fromInt` (`import Ipe.String as String`)")
        }
        (Some("String"), Some("Float")) => Some(
            "turn the `Float` into text with `String.fromFloat` (`import Ipe.String as String`)",
        ),
        (Some("String"), None) if found_var && unmet_class == Some(TypeClass::Number) => Some(
            "turn the number into text with `String.fromInt` (or `String.fromFloat`), from \
             `import Ipe.String as String`",
        ),
        (None, Some("String")) if expected_var && unmet_class == Some(TypeClass::Number) => Some(
            "`+`, `-` and `*` work on numbers only: to join strings use `++`, and to read a \
             number out of a `String` use `String.toInt` or `String.toFloat`",
        ),
        (Some("Int" | "Float"), Some("String")) => Some(
            "read a number out of the `String` with `String.toInt` or `String.toFloat`, which \
             answer with a `Maybe`",
        ),
        (Some("Int"), Some("Float")) => Some(
            "`/` answers with a `Float`: divide whole numbers with `//`, or convert with \
             `Math.round` (`import Ipe.Math as Math`); to write a `Float` as text, use \
             `String.fromFloat`",
        ),
        (Some("Float"), Some("Int")) => Some("turn the `Int` into a `Float` with `toFloat`"),
        (Some("Path"), Some("String")) => Some(
            "build a `Path` with `Path.fromString` (`import Ipe.Path as Path`), which answers \
             with a `Result`",
        ),
        (head, Some("Maybe"))
            if head != Some("Maybe") && (!expected_var || unmet_class.is_some()) =>
        {
            Some(
                "a `Maybe` may hold nothing: handle `Just` and `Nothing` with `case`, or give a \
                 fallback with `Maybe.withDefault`",
            )
        }
        _ => None,
    }
}

/// Whether the result `ty`'s arrows end in is a `Task`.
fn returns_task(ty: &TyDoc) -> bool {
    match ty {
        TyDoc::Fun(_, result) => returns_task(result),
        _ => builtin_head(ty) == Some("Task"),
    }
}

#[allow(clippy::too_many_lines)] // one arm per TypeError variant — mechanical dispatch
fn type_help(msg: &TypeError) -> Vec<HelpLine> {
    match msg {
        TypeError::TypeMismatch {
            expected,
            found,
            definition,
            unmet_class,
            ..
        } => {
            let mut lines = mismatch_help(*definition);
            // A named conversion says more than the class rule it follows from.
            let note = mismatch_fix(expected, found, *unmet_class)
                .map(str::to_owned)
                .or_else(|| unmet_class.map(class_note));
            lines.extend(note.map(|n| HelpLine::Note(n.into())));
            lines
        }
        TypeError::CallArity {
            count, signature, ..
        } => {
            let mut lines = vec![HelpLine::Note(arity_note(*count).into())];
            if count.is_surplus() && returns_task(signature) {
                lines.push(HelpLine::Note(
                    "a following line is read as one more argument: to run tasks one after \
                     another, put each on its own line in a `do` block, or chain them with \
                     `Task.andThen`"
                        .into(),
                ));
            }
            lines
        }
        TypeError::NegativeArgument { .. } => vec![HelpLine::Note(
            "`f -1` subtracts `1` from `f`; to pass a negative argument, write `(-1)`: `f (-1)`"
                .into(),
        )],
        TypeError::BudgetExceeded | TypeError::StepBudgetExceeded { .. } => {
            vec![HelpLine::Hint(Hint::RaiseSolverBudget)]
        }
        TypeError::BudgetSettingMalformed { budget } => vec![HelpLine::Note(
            format!(
                "set `{variable}` to a whole number of steps, or unset it to use the default",
                variable = budget.variable()
            )
            .into(),
        )],
        TypeError::NonExhaustiveCase { missing } => missing
            .iter()
            .map(|c| HelpLine::MissingConstructor(c.clone()))
            .collect(),
        TypeError::RefutablePatternParameter { cause, .. } => {
            vec![HelpLine::BindingRemedy(cause.clone())]
        }
        TypeError::OrPatternBindingMismatch { names } => {
            let listed = names
                .iter()
                .map(|n| format!("`{n}`"))
                .collect::<Vec<_>>()
                .join(", ");
            vec![HelpLine::Note(
                format!(
                    "the arm body reads a bound variable without knowing which \
                     alternative matched, so every alternative must bind the same \
                     variables. {listed} is bound by some alternatives but not all. \
                     Add the missing binding to every alternative, or drop it."
                )
                .into_boxed_str(),
            )]
        }
        TypeError::WildcardCoversKnownConstructors { constructors } => constructors
            .iter()
            .map(|c| HelpLine::MissingConstructor(c.clone()))
            .collect(),
        TypeError::WebViewReturnsHtml => vec![HelpLine::Note(
            "wrap the `Html` with `Ui.html (…)` to get an `Element`. In a \
             `Web.tea` `view`, prefer returning the inner \
             `Element` directly (annotate `view : Model -> Element Msg`) and let \
             the shape apply `Ui.layout` for you."
                .into(),
        )],
        TypeError::TypeTooDeep { .. } => vec![HelpLine::Note(
            "each binding whose value wraps the one before it adds a level to its \
             type, and each custom type adds a level over the types its \
             constructors hold. Keep a long sequence in a `List` or a recursive \
             custom type, whose depth does not grow with its length, or \
             restructure the chain so no value nests this deep."
                .into(),
        )],
        TypeError::ExpansiveRecursion { .. } => vec![HelpLine::Note(
            "a custom type may refer to itself only with its parameters as they \
             are (`List a` inside `type List a`). Hold the growing part in a \
             field of its own type instead, such as a `List` of the values one \
             level down."
                .into(),
        )],
        TypeError::TypeTooLarge {
            origin: TypeSizeOrigin::Value,
            ..
        } => vec![HelpLine::Note(
            "a value that holds the same value twice doubles its type each time. \
             Name the repeated part with its own custom type, or build the \
             structure from a list instead of nested pairs."
                .into(),
        )],
        TypeError::TypeTooLarge {
            origin: TypeSizeOrigin::Declaration,
            ..
        } => vec![HelpLine::Note(
            "a custom type that refers to itself with larger arguments builds a \
             larger type at each level, however shallow. Pass its parameters on \
             as they are, or hold the growing part in a field of its own type, \
             such as a `List`."
                .into(),
        )],
        TypeError::WildcardNotIndependent { .. } => vec![HelpLine::Note(
            "each use of the signature gives every `any` its own independent \
             type, so an `any` the body ties to another type cannot be emitted \
             as one Rust type. Name the shared type with a type variable in the \
             signature (`a -> a -> Bool` instead of `any -> any -> Bool`), or \
             write the concrete type the body needs (`List Int` instead of `any`)."
                .into(),
        )],
        TypeError::DeclaredClassRefusal { var, reason } => {
            vec![HelpLine::Note(class_refusal_help(var, *reason).into())]
        }
        TypeError::GenericUndetermined { var, .. } => vec![HelpLine::Note(
            format!(
                "annotate the value this use produces or consumes so its type fixes \
                 `{var}` (for example a typed `let` binding)"
            )
            .into(),
        )],
        TypeError::SuperTypeUnsatisfied {
            origin: Some(origin),
            ..
        } => vec![HelpLine::SecondarySpan {
            span: origin.at,
            role: SpanRole::DutyOrigin,
        }],
        TypeError::Mismatch
        | TypeError::InfiniteType { .. }
        | TypeError::TooManyParameters { .. }
        | TypeError::RedundantCaseBranch { .. }
        | TypeError::NoSuchField { .. }
        | TypeError::BuiltinRecordUpdate { .. }
        | TypeError::CtorPatternArity { .. }
        | TypeError::SuperTypeUnsatisfied { origin: None, .. }
        | TypeError::TaskArity { .. } => Vec::new(),
    }
}

/// The fix for a class-named variable's refusal.
fn class_refusal_help(var: &str, reason: ClassRefusal) -> String {
    match reason {
        ClassRefusal::Undeclared {
            write: Some(class), ..
        } => format!(
            "rename `{var}` to `{stem}` (or `{stem}` followed by any suffix) so the \
             signature declares every operation the body uses",
            stem = class.stem(),
        ),
        ClassRefusal::Undeclared { write: None, .. } => format!(
            "no class declares every operation the body uses on `{var}`: write the \
             concrete type instead"
        ),
        ClassRefusal::NumberLiteral => {
            format!("a number literal has no generic form: write `Int` or `Float` for `{var}`")
        }
        ClassRefusal::CompAppend => format!(
            "Ipê has no `compappend` class: write `String` for `{var}`, or split it into \
             a `comparable` and an `appendable` variable"
        ),
    }
}

/// What a class admits, for a mismatch whose concrete side lacks it.
fn class_note(class: TypeClass) -> String {
    match class {
        TypeClass::Number => format!(
            "only {} are numbers: `+`, `-`, `*` and every function built on them \
             take no other type",
            listed(&NUMBER_TYPES)
        ),
        TypeClass::Comparable => format!(
            "only {} have a built-in ordering, so only they can be compared with `<` or \
             `>`, sorted with `List.sort`, or used as a `Set` element or `Dict` key. Use a \
             value of one of those types derived from yours instead: `List.sortBy` sorts \
             by such a key, `List.sortWith` by your own ordering",
            listed(&COMPARABLE_TYPES)
        ),
        TypeClass::Appendable => {
            "only `String` and `List` values can be joined with `++`".to_owned()
        }
        TypeClass::Equatable => "a function has no equality, so a value holding one can't be \
             compared with `==` or `/=`. Compare the values the function produces instead"
            .to_owned(),
    }
}

/// `["Int", "Float", "Char"]` as `` `Int`, `Float` and `Char` ``.
fn listed(types: &[&str]) -> String {
    let quoted: Vec<String> = types.iter().map(|t| format!("`{t}`")).collect();
    match quoted.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => quoted.concat(),
    }
}

/// The remedy for a call that gives a function the wrong number of arguments.
fn arity_note(count: ArgCount) -> String {
    if count.takes() == 0 {
        "only a function can be applied to arguments: remove the arguments, or call \
         a function that takes them"
            .to_owned()
    } else if count.is_surplus() {
        "pass exactly the arguments the function takes. An argument that is itself a \
         call goes in parentheses: `f (g x)` gives `f` one argument, `f g x` gives it two"
            .to_owned()
    } else {
        "pass the missing arguments. A call given fewer arguments than its function \
         takes is a function still waiting for the rest, not a finished value"
            .to_owned()
    }
}

/// The human message for [`LowerError::InadmissibleAppModel`], shared by the
/// `note:` help line (span-free path) and the render caret label (when a span is
/// present). Names the offending field, the leaf kind, and the required trait.
#[must_use]
pub fn inadmissible_model_message(app: AppShape, field: &str, leaf: ModelLeaf) -> String {
    let (shape, requirement) = match app {
        AppShape::Web => (
            "Ipe.Tea.Web",
            "serialisable (it is persisted to the session store)",
        ),
        AppShape::Tui => ("Ipe.Tea.Tui", "clonable"),
        AppShape::Cli => ("Ipe.Tea.Cli", "clonable"),
        AppShape::WebView => ("`web desktop`", "clonable"),
    };
    let leaf_phrase = match leaf {
        ModelLeaf::Function => "a function",
        ModelLeaf::Command => "a command (`Cmd`)",
        ModelLeaf::Subscription => "a subscription (`Sub`)",
        ModelLeaf::Task => "a task (`Task`)",
        ModelLeaf::Decoder => "a decoder (`Decoder`)",
        ModelLeaf::Handle => "an opaque handle (`Db` / server / live request)",
        ModelLeaf::ViewValue => "a view value (`Html` / `Element` / `Color`)",
    };
    if field.is_empty() {
        format!(
            "a {shape} Model must be {requirement}, but this Model is {leaf_phrase}, \
             which is not — keep only plain data in the Model"
        )
    } else {
        format!(
            "a {shape} Model must be {requirement}, but its field `{field}` is {leaf_phrase}, \
             which is not — keep only plain data in the Model"
        )
    }
}

/// The human message for [`LowerError::InadmissibleAppMsg`], shared by the
/// `note:` help line (span-free path) and the render caret label (when a span is
/// present). Names the offending variant/field, the leaf kind, and the required
/// trait. Mirrors [`inadmissible_model_message`] but uses the Msg wording.
#[must_use]
pub fn inadmissible_msg_message(app: AppShape, field: &str, leaf: ModelLeaf) -> String {
    let shape = match app {
        AppShape::Web => "Ipe.Tea.Web",
        AppShape::Tui => "Ipe.Tea.Tui",
        AppShape::Cli => "Ipe.Tea.Cli",
        AppShape::WebView => "`web desktop`",
    };
    let leaf_phrase = match leaf {
        ModelLeaf::Function => "a function",
        ModelLeaf::Command => "a command (`Cmd`)",
        ModelLeaf::Subscription => "a subscription (`Sub`)",
        ModelLeaf::Task => "a task (`Task`)",
        ModelLeaf::Decoder => "a decoder (`Decoder`)",
        ModelLeaf::Handle => "an opaque handle (`Db` / server / live request)",
        ModelLeaf::ViewValue => "a view value (`Html` / `Element` / `Color`)",
    };
    if field.is_empty() {
        format!(
            "a {shape} Msg must be clonable and sendable, but this Msg is {leaf_phrase}, \
             which is not — keep only plain data in Msg variants"
        )
    } else {
        format!(
            "a {shape} Msg must be clonable and sendable, but its variant/field `{field}` \
             is {leaf_phrase}, which is not — keep only plain data in Msg variants"
        )
    }
}

/// The IPE-L0164 remedy for the blamed part `leaf` under `demand`.
///
/// A never-fixed type is cleared by stating it; a named one by not asking the
/// value for what its type lacks.
fn unmet_leaf_help(demand: CalleeDemand, leaf: &UnmetLeaf) -> Box<str> {
    let UnmetLeaf::Named(leaf) = leaf else {
        let example = match demand {
            CalleeDemand::Keys => "keys : Set String",
            CalleeDemand::Copies
            | CalleeDemand::Compares
            | CalleeDemand::SharesAcrossThreads
            | CalleeDemand::ReadsAsRow
            | CalleeDemand::Generalizes => "empty : List String",
        };
        return format!(
            "nothing fixes this value's type: give it a concrete one with a type annotation \
             that names it, on the definition that passes it, e.g. `{example}`."
        )
        .into_boxed_str();
    };
    match demand {
        CalleeDemand::Keys => format!(
            "a `{leaf}` value cannot be a `Set` element or a `Dict` key: use a key type that \
             has equality and order: `String`, `Int`, `Char`, or `Bool`."
        )
        .into_boxed_str(),
        CalleeDemand::Compares => "compare the data the value holds or produces instead, e.g. \
                                   run each decoder and compare its results."
            .into(),
        CalleeDemand::ReadsAsRow => "pass a database row, such as a `Dict String String`.".into(),
        CalleeDemand::Generalizes => format!(
            "`{leaf}` is a built-in record, which only its exact field types accept: write \
             those types in the signature, with no type variable and no `{{ r | ... }}`, or \
             copy the fields you need into a record with other field names."
        )
        .into_boxed_str(),
        CalleeDemand::Copies | CalleeDemand::SharesAcrossThreads => format!(
            "a `{leaf}` value cannot be copied, compared, or shared, so build each one \
             where it is needed instead: for tasks, build each task inside a function, \
             e.g. `List.map (\\_ -> Io.println \"x\") (List.range 1 3)`."
        )
        .into_boxed_str(),
    }
}

/// The message of [`LowerError::FormTypeNotDecodable`], shared by the `note:`
/// help line and the caret label.
#[must_use]
pub fn form_type_message(field: &str) -> String {
    let subject = if field.is_empty() {
        "this form handler's argument".to_owned()
    } else {
        format!("the field `{field}` of this form handler's argument")
    };
    format!(
        "a form decodes only plain data, but {subject} is not plain data; for a password, \
         take a `Dict String String` and wrap the field with `Secret.fromString`"
    )
}

#[allow(clippy::too_many_lines)] // one help arm per lowerer diagnostic variant
fn lower_help(msg: &LowerError) -> Vec<HelpLine> {
    match msg {
        LowerError::InDefinition { site, refusal } => {
            let mut help = lower_help(refusal);
            help.push(HelpLine::Note(
                format!("in the definition of `{}`", site.qualified()).into_boxed_str(),
            ));
            help
        }
        LowerError::Unsupported(f) => {
            let mut help: Vec<HelpLine> = crate::render::feature_remedy(*f)
                .map(|_| HelpLine::Hint(Hint::FeatureRemedy(*f)))
                .into_iter()
                .collect();
            // Function-in-record-field: the state topic covers TEA-only state and
            // why functions do not belong in records.
            if matches!(f, Feature::FirstClassFunctions) {
                help.push(HelpLine::SeeExplain("state"));
            }
            help
        }
        // The Model gate has no source span (the IR is span-free at emit), so the
        // field-naming message is carried as a `note:` line here — the caret
        // label at [`crate::render`] only renders when a snippet is present.
        LowerError::InadmissibleAppModel { app, field, leaf } => vec![HelpLine::Note(
            inadmissible_model_message(*app, field, *leaf).into_boxed_str(),
        )],
        // Same span-free note pattern as the Model gate.
        LowerError::InadmissibleAppMsg { app, field, leaf } => vec![HelpLine::Note(
            inadmissible_msg_message(*app, field, *leaf).into_boxed_str(),
        )],
        LowerError::FormTypeNotDecodable { field } => vec![HelpLine::Note(
            form_type_message(field).into_boxed_str(),
        )],
        LowerError::BackendNestingTooDeep { func, .. } => {
            // The IR is span-free, so the function is named on a `note:` line.
            let mut lines = Vec::with_capacity(2);
            if let Some(site) = func {
                lines.push(HelpLine::Note(
                    format!("in the body of `{}`", site.qualified()).into_boxed_str(),
                ));
            }
            lines.push(HelpLine::Hint(Hint::NestingBoundDeliberate));
            lines
        }
        LowerError::BackendTypeTooDeep { func, .. } => {
            func.as_ref().map_or_else(Vec::new, |site| {
                vec![HelpLine::Note(
                    format!("in the emitted code of `{}`", site.qualified()).into_boxed_str(),
                )]
            })
        }
        LowerError::DecodeSucceedArityTooHigh { max, family, .. } => {
            let module = family.module();
            vec![HelpLine::Note(
                format!(
                    "split the record into sub-records of at most {max} fields each, \
                     decode each sub-record with its own `{module}.succeed` pipeline \
                     (`|> {step} ...`), and join the sub-records with `{module}.map2`",
                    step = family.pipeline_step(),
                )
                .into_boxed_str(),
            )]
        }
        LowerError::RouteParamCountMismatch {
            pattern,
            param_count,
            ctor_payload_count,
        } => vec![HelpLine::Note(
            format!(
                "pattern `{pattern}` has {param_count} `:param` segment(s) but the \
                 page constructor has {ctor_payload_count} payload field(s). \
                 Add or remove `:param` segments in the pattern to match the \
                 constructor's arity, or use a nullary constructor for routes \
                 without parameters."
            )
            .into_boxed_str(),
        )],
        LowerError::RoutePatternMalformed { defect, .. } => route_pattern_malformed_help(defect),
        LowerError::RouteBuilderUnsupportedShape => vec![HelpLine::Note(
            "pass the page constructor itself, e.g. `Web.route \"/apps/:id\" AppPage`; \
             the route's `:param` segments fill its payload fields in order. Reshape a \
             parameter in `update` or `view`, not in the builder."
                .into(),
        )],
        LowerError::RouteAmbiguous { first, .. } => vec![HelpLine::Note(
            format!(
                "`{first}` already matches every path this route matches, whatever the \
                 parameter types. Give one of the two routes a distinct literal segment."
            )
            .into_boxed_str(),
        )],
        LowerError::RouteUnreachable { earlier, .. } => vec![HelpLine::Note(
            format!(
                "`{earlier}` matches first. Remove this route, or list the more specific \
                 route before `{earlier}`."
            )
            .into_boxed_str(),
        )],
        LowerError::RoutedPageWithoutRoute { ctor } => vec![HelpLine::Note(
            format!(
                "add a `Web.route` that builds `{ctor}`; every page, `notFound` included, \
                 needs a path. The first route listed for a page is its canonical path."
            )
            .into_boxed_str(),
        )],
        LowerError::RouteTableOpaque => vec![HelpLine::Note(
            "write `routes` as a list of `Web.route \"<literal path>\" PageConstructor`, \
             inline or as a top-level value."
                .into(),
        )],
        LowerError::RoutedPageNotCustomType => vec![HelpLine::Note(
            "declare the pages as a custom type, e.g. `type Page = HomePage | PostPage String`, \
             and give `Model.page` that type."
                .into(),
        )],
        LowerError::OnNavigateWithoutPage => vec![HelpLine::Note(
            "add a `page` field to the Model to route the app, or remove `onNavigate`.".into(),
        )],
        LowerError::ReservedAttributeName { .. } => vec![HelpLine::Note(
            "rename the attribute out of the `ipe-` and `data-ipe-` namespaces and away \
             from `nonce`. A routed app's URL already follows `model.page`, so set the page in `update` instead \
             of naming a path; attach events with the `Ui.on*` attributes."
                .into(),
        )],
        LowerError::PageLinkTableOpaque | LowerError::PageLinkTableOpenPage => vec![HelpLine::Note(
            "bind the routes to one top-level name annotated with the page type, e.g. \
             `routes : List (WebRoute Page)`, list a `Web.route` for every page \
             constructor, and pass that name to `Web.pageLink`."
                .into(),
        )],
        LowerError::PageLinkTableNotAppRoutes => vec![HelpLine::Note(
            "name the app's routes once as a top-level value, set `routes` to that name, \
             and pass the same name to every `Web.pageLink`."
                .into(),
        )],
        LowerError::UndecodableFormHandler { .. } => vec![HelpLine::Note(
            "a form posts named text values: give the record one field per input, each a \
             `String`, `Int`, `Float`, `Bool`, `Char`, a custom type without payloads, or a \
             `Maybe` of one. For any other value, keep it in the Model through `Ui.onInput` \
             and pass `onSubmit` a bare `Msg`."
                .into(),
        )],
        LowerError::CalleeBoundUnmet { demand, leaf, .. } => {
            vec![HelpLine::Note(unmet_leaf_help(*demand, leaf))]
        }
        LowerError::AutoTraitUnmet { carrier, .. } => vec![HelpLine::Note(
            format!(
                "a `{carrier}` is work for the runtime, not data: return it from `update` or \
                 chain it where it runs, and pass the values it needs instead of the `{carrier}` \
                 itself."
            )
            .into_boxed_str(),
        )],
        LowerError::RouteParamUnsupportedType {
            field_index,
            type_name,
        } => vec![HelpLine::Note(
            format!(
                "payload field {field_index} has type `{type_name}`, which cannot be \
                 decoded from a URL `:param` string. Change the field type to `String`, \
                 `Int`, `Float`, or `Bool`, or use a nullary constructor for routes \
                 without `:param` segments."
            )
            .into_boxed_str(),
        )],
        LowerError::DevOnlyKernelInProduction { kernel } => vec![HelpLine::Note(
            format!(
                "`{kernel}` is a development-only debugging tool. Remove it before \
                 releasing, or switch to `ipe dev build` / `ipe dev run` for development. \
                 To log in production, use `Io.eprintln` or `Log.info`."
            )
            .into_boxed_str(),
        )],
        LowerError::SecretFromStringLiteral => vec![HelpLine::Note(
            "a `Secret` must not be committed to source as a string literal. Read the \
             credential from the environment at runtime with `App.fromEnvRequired \"VAR\"` \
             (which returns a `Secret` directly), or seal a `String` the program obtained \
             at runtime with `Secret.fromString`. A runtime `String` is accepted here; only \
             a source-text literal is refused."
                .into(),
        )],
        LowerError::SecretFromStringUnapplied => vec![HelpLine::Note(
            "`Secret.fromString` seals its argument into a `Secret`, so it must be \
             applied directly to that argument — the seal gate that refuses a committed \
             literal reads the call's argument, and an un-applied reference hides the \
             argument from it. Write `Secret.fromString runtimeString` (or, to map a list, \
             `List.map (\\s -> Secret.fromString s) runtimeStrings`) instead of passing \
             `Secret.fromString` as a value or binding it to a name."
                .into(),
        )],
        LowerError::UiCellsInWebShape(_) => vec![HelpLine::Note(
            "`Ui.cells` paints a raw character grid onto the terminal, which a browser \
             cannot render. Use it only under `Tui.tea`; \
             for the same content in a Web view, render it with `Ui.text` (or a \
             `Ui.column` of rows) instead."
                .into(),
        )],
        LowerError::UiCellsInCliShape(_) => vec![HelpLine::Note(
            "`Ui.cells` paints a terminal character grid — a Cli (line-oriented) view \
             returns `String`, so there is no character-grid surface to paint on. \
             Use it only under `Tui.tea`; for line output, \
             format the content as a `String` instead."
                .into(),
        )],
        LowerError::UiWidgetInNonWebShape { shape } => vec![HelpLine::Note(
            format!(
                "This program is {}, which serves no browser page. A `CustomElement` \
             handle ships its JS whether or not a view mounts it, so construct it \
             only in a program that serves a web app (a `Web.tea` entry, or a \
             listening server that mounts a `Web.embed` app), or build the view from native \
             `Ipe.Ui` elements (`Ui.text`, `Ui.column`, inputs) instead.",
                shape.phrase()
            )
            .into(),
        )],
        LowerError::LawlessEffectDiscard => lawless_effect_discard_help(),
        LowerError::RoutedAppMissingPageField { route_count } => {
            routed_app_missing_page_field_help(*route_count)
        }
        LowerError::NonEntryMain { .. } => non_entry_main_help(),
        LowerError::MissingEntryMain => missing_entry_main_help(),
        LowerError::UndeterminableReturnAny => undeterminable_return_any_help(),
        LowerError::WildcardAnyFieldTypeMismatch {
            field, required, ..
        } => wildcard_any_field_type_mismatch_help(field, required),
        LowerError::WildcardAnyArgNotRecord { .. } => wildcard_any_arg_not_record_help(),
        LowerError::StoreEqAccessorInvalid(defect) => store_eq_accessor_invalid_help(defect),
        LowerError::PointFreeAccessorKernel { kernel } => point_free_accessor_kernel_help(kernel),
        LowerError::AccessorKernelOffIntercept { kernel, context } => {
            accessor_kernel_off_intercept_help(kernel, *context)
        }
        LowerError::UnsaturatedHandlerKernel { kernel } => unsaturated_handler_kernel_help(kernel),
        LowerError::ForeignTypeVariable { helper, owner, var } => {
            foreign_type_variable_help(helper, owner, var)
        }
        LowerError::UninferableErasedParameter { callee, var } => {
            uninferable_erased_parameter_help(callee, var)
        }
        LowerError::StoreSelectProjectionInvalid(defect) => {
            store_select_projection_invalid_help(defect)
        }
    }
}

/// The help lines for [`LowerError::StoreSelectProjectionInvalid`], factored out
/// so [`lower_help`] stays a thin per-variant dispatcher.
fn store_select_projection_invalid_help(defect: &StoreSelectProjectionDefect) -> Vec<HelpLine> {
    let note: Box<str> = match defect {
        StoreSelectProjectionDefect::NotAProjectionLambda => {
            "write the projection as `Store.select (\\( left, right ) -> right.name)` — a \
             two-binder tuple parameter over a column reference on one side."
                .into()
        }
        StoreSelectProjectionDefect::UnsupportedProjectionBody => {
            "project columns as bare `side.field` references — one column \
             `Store.select (\\( _, author ) -> author.name)`, or a tuple of \
             columns `Store.select (\\( book, author ) -> ( book.title, author.name ))`. \
             A computed value or a literal is not a column; do the transform in \
             ordinary code after `Store.selectToList`."
                .into()
        }
        StoreSelectProjectionDefect::NestedProjectionTuple => {
            "a multi-column projection is a flat tuple of `side.field` references, \
             such as `( book.title, author.name )` — a tuple element cannot itself \
             be a tuple."
                .into()
        }
        StoreSelectProjectionDefect::UnknownField { field } => format!(
            "the side's row type has no `{field}` field; name a field the store's \
             row declares (the same field its codec names)."
        )
        .into_boxed_str(),
        StoreSelectProjectionDefect::InvalidColumn { column } => format!(
            "the column name `{column}` is not a valid SQL identifier — use letters, \
             digits, and underscore only."
        )
        .into_boxed_str(),
        StoreSelectProjectionDefect::LiteralTypeUnsupported { ty } => format!(
            "`Store.literal` accepts String, Int, Bool, or Float — the projection \
             layer binds one of those scalars as a SQL parameter. `{ty}` is not a \
             supported scalar; do any transformation in ordinary code after \
             `Store.selectToList`."
        )
        .into_boxed_str(),
        StoreSelectProjectionDefect::SelectArgNotProjection => {
            "pass the `Store.select` expression itself, directly or through `|>`: \
             `Store.join a .x b .y |> Store.select (\\( l, r ) -> r.name) |> \
             Store.selectToList db`. A `Select` bound to a name, taken as a \
             parameter, or returned by a function hides the projected column types \
             the decode is built from."
                .into()
        }
        StoreSelectProjectionDefect::SelectToNotSaturated => {
            "call `Store.selectToList` / `Store.selectToMaybe` with its `Db` and its \
             `Store.select` expression at one call site, directly or through `|>`. \
             It cannot be partially applied or passed as a function value, because \
             the per-row decode is built from the projection visible at the call."
                .into()
        }
    };
    vec![HelpLine::Note(note)]
}

/// The help lines for [`LowerError::PointFreeAccessorKernel`], factored out so
/// [`lower_help`] stays a thin per-variant dispatcher.
fn point_free_accessor_kernel_help(kernel: &str) -> Vec<HelpLine> {
    vec![HelpLine::Note(
        format!(
            "`{kernel}` reads its column from the `.field` accessor at compile time, \
             so it has no value you can pass around: apply it directly, `{kernel} \
             .field value`. If you need a function value (say for `List.map` or \
             `Result.map`), wrap it in a lambda that supplies the accessor: \
             `\\x -> {kernel} .field x`."
        )
        .into_boxed_str(),
    )]
}

/// The help lines for [`LowerError::AccessorKernelOffIntercept`], factored out
/// so [`lower_help`] stays a thin per-variant dispatcher.
fn accessor_kernel_off_intercept_help(kernel: &str, context: InterceptContext) -> Vec<HelpLine> {
    let phrase = intercept_context_phrase(context);
    let fix = match context {
        InterceptContext::SelectProjection => format!(
            "move it into the projection lambda, for example \
             `Store.select (\\( item, _ ) -> {kernel} item.price (Store.literal 1))`; \
             outside a query, write the plain expression instead"
        ),
        InterceptContext::SaturatedCall => {
            format!("apply it directly, for example `{kernel} .field value`")
        }
    };
    vec![HelpLine::Note(
        format!(
            "`{kernel}` has no runtime function: the compiler rewrites it in place, \
             so it is {phrase}. Here it is called somewhere else; {fix}."
        )
        .into_boxed_str(),
    )]
}

/// The help lines for [`LowerError::ForeignTypeVariable`], factored out so
/// [`lower_help`] stays a thin per-variant dispatcher.
fn foreign_type_variable_help(helper: &str, owner: &str, var: &str) -> Vec<HelpLine> {
    vec![
        HelpLine::Note(
            format!(
                "give `{helper}` its own type annotation, generic over its own type \
                 variable; it is used inside `{owner}`, whose type variable `{var}` it \
                 would otherwise borrow without being generic over it"
            )
            .into_boxed_str(),
        ),
        HelpLine::SeeExplain("IPE-L0102"),
    ]
}

/// The help lines for [`LowerError::UninferableErasedParameter`], factored
/// out so [`lower_help`] stays a thin per-variant dispatcher.
fn uninferable_erased_parameter_help(callee: &str, var: &str) -> Vec<HelpLine> {
    vec![
        HelpLine::Note(
            format!(
                "fix `{var}` at this call: pass `{callee}` an argument whose type names \
                 `{var}` concretely (`Tag Int`, not `Tag a`), or annotate the binding \
                 that holds the result with a concrete type"
            )
            .into_boxed_str(),
        ),
        HelpLine::SeeExplain("IPE-L0102"),
    ]
}

/// The help lines for [`LowerError::UnsaturatedHandlerKernel`], factored out so
/// [`lower_help`] stays a thin per-variant dispatcher.
fn unsaturated_handler_kernel_help(kernel: &str) -> Vec<HelpLine> {
    vec![HelpLine::Note(
        format!(
            "`{kernel}` calls its handler again and again, so it needs the handler \
             in hand where it is called: apply it to its handler at the call, or pipe \
             the handler in with `<|` / `|>`. Do not bind `{kernel}` (or a partial \
             application of it that still lacks the handler) to a name or pass it as \
             a value."
        )
        .into_boxed_str(),
    )]
}

/// The help lines for [`LowerError::StoreEqAccessorInvalid`], factored out so
/// [`lower_help`] stays a thin per-variant dispatcher.
/// Help for [`LowerError::RoutePatternMalformed`]: the grammar rule the defect
/// broke and the rewrite that satisfies it.
fn route_pattern_malformed_help(defect: &RoutePatternDefect) -> Vec<HelpLine> {
    let note = match defect {
        RoutePatternDefect::ParamEmpty => "every `:` segment needs a name after it — \
             write `/posts/:id`, not `/posts/:`"
            .to_string(),
        RoutePatternDefect::ParamNotIdentifier { name, .. } => format!(
            "a parameter name is a letter or `_` followed by letters, digits, or `_` — \
             rename `{name}` (for example `post_id` instead of `post-id`)"
        ),
        RoutePatternDefect::ParamDuplicate { name } => format!(
            "each parameter in one path has its own name — rename one of the `{name}` \
             segments (for example `/:user_id/:post_id`)"
        ),
        RoutePatternDefect::MalformedEscape { .. } => {
            "a `%` in a path must start an escape of two hex digits — write `%25` for a \
             literal percent sign"
                .to_string()
        }
        RoutePatternDefect::InvalidUtf8 { .. } => {
            "percent escapes in a path must decode to valid UTF-8 — escape each byte of a \
             real UTF-8 character, or write the character itself"
                .to_string()
        }
        RoutePatternDefect::TooLong { cap } => {
            format!("a route path is at most {cap} bytes — shorten it")
        }
        RoutePatternDefect::TooManyParams { .. } => {
            "split the route, or carry the extra values in the query string or the body".to_string()
        }
        RoutePatternDefect::NotAbsolute => {
            "a server route path starts with `/` — write `/health`, not `health`".to_string()
        }
        RoutePatternDefect::CatchAll { .. } => {
            "a route matches a fixed number of segments — name each one \
             (`/files/:dir/:name`) instead of a `*` catch-all"
                .to_string()
        }
        RoutePatternDefect::MidSegmentSigil { .. } => {
            "a parameter is a whole segment led by `:` — split `/v-:id` into `/v/:id`, or \
             write the literal `:` or `*` as `%3A` or `%2A`"
                .to_string()
        }
        RoutePatternDefect::UnrenderableLiteral { .. } => {
            "a page's path is rendered back into a URL, and a browser drops an empty, \
             `.` or `..` segment — remove the empty segment or rename the literal"
                .to_string()
        }
        RoutePatternDefect::UnknownMethod { .. } => {
            let names: Vec<String> = ROUTABLE_METHOD_NAMES
                .iter()
                .map(|name| format!("`{name}`"))
                .collect();
            format!(
                "name one of {} or `ANY` before the path — or omit the method to serve \
                 them all; no route serves `TRACE` or `CONNECT`",
                names.join(", ")
            )
        }
        RoutePatternDefect::MountPrefixNotLiteral => {
            "write the mount prefix as a string literal (`Server.static \"/assets\" dir`), so \
             it is checked when the program compiles"
                .to_string()
        }
        RoutePatternDefect::MountPrefix { .. } => {
            "a mount prefix is `/` or `/`-separated segments of the letters, digits, `-`, `.`, \
             `_` and `~`, with no trailing `/` — write `/assets` or `/app/v2`"
                .to_string()
        }
        RoutePatternDefect::MountPrefixDuplicate { .. } => {
            "give each mount its own prefix; a longer prefix nested under another is served \
             by the longer one"
                .to_string()
        }
    };
    vec![HelpLine::Note(note.into_boxed_str())]
}

fn store_eq_accessor_invalid_help(defect: &StoreEqAccessorDefect) -> Vec<HelpLine> {
    let note: Box<str> = match defect {
        StoreEqAccessorDefect::NotAnAccessor => {
            "write the column as a bare field accessor — `Store.eq .age 18` — so the \
             accessor names the column; a let-bound name or a computed lambda cannot \
             be read as a column."
                .into()
        }
        StoreEqAccessorDefect::UnknownField { field } => format!(
            "the row type has no `{field}` field; name a field the store's row \
             declares (the same field its codec or column list names)."
        )
        .into_boxed_str(),
        StoreEqAccessorDefect::NonScalarField { field, found } => format!(
            "`{field}` is `{found}`; plain `Store.eq` binds only scalar fields \
             (String / Int / Bool / Float). For an enum or newtype column, use \
             `Store.eqBy` with the field's codec so its wire form is bound."
        )
        .into_boxed_str(),
        StoreEqAccessorDefect::InvalidColumn { column } => format!(
            "the column name `{column}` is not a valid SQL identifier — use letters, \
             digits, and underscore only."
        )
        .into_boxed_str(),
    };
    vec![HelpLine::Note(note)]
}

/// The help lines for [`LowerError::LawlessEffectDiscard`], factored out so
/// [`lower_help`] stays a thin per-variant dispatcher.
fn lawless_effect_discard_help() -> Vec<HelpLine> {
    vec![
        HelpLine::Note(
            "a `Task` runs its effect only through `Task.run`, or by being sequenced \
             inside a function whose own return type is a `Task`. Discarding it with \
             `let _ = <task>` in a non-`Task` function would run it through a hidden \
             `Task.run`. Give the enclosing function a `Task e ()` return type and let \
             its result be the sequenced tasks, or run the effect explicitly with \
             `Task.run`. To print a value while debugging, use `Debug.log` (rejected in \
             production builds)."
                .into(),
        ),
        HelpLine::SeeExplain("effects"),
    ]
}

/// The help lines for [`LowerError::WildcardAnyFieldTypeMismatch`], factored out
/// so [`lower_help`] stays a thin per-variant dispatcher.
fn wildcard_any_field_type_mismatch_help(field: &str, required: &str) -> Vec<HelpLine> {
    vec![HelpLine::Note(
        format!(
            "the callee's body reads the `.{field}` field and requires it to be \
             `{required}`; change the record field's value to match, or annotate \
             the callee's parameter with a closed record type such as \
             `{{ {field} : {required} }}` so the type-checker enforces the \
             constraint at every call site"
        )
        .into_boxed_str(),
    )]
}

/// The help lines for [`LowerError::WildcardAnyArgNotRecord`], factored out so
/// [`lower_help`] stays a thin per-variant dispatcher.
fn wildcard_any_arg_not_record_help() -> Vec<HelpLine> {
    vec![HelpLine::Note(
        "the callee's parameter is `any`, but its body reads record fields — \
         only a record can satisfy the `IpeHas*` witness bounds the backend emits. \
         Pass a record value, or annotate the callee's parameter with a closed \
         record type so the type-checker enforces the constraint at every call site."
            .into(),
    )]
}

/// The help lines for [`LowerError::NonEntryMain`], factored out so
/// [`lower_help`] stays a thin per-variant dispatcher.
fn non_entry_main_help() -> Vec<HelpLine> {
    vec![
        HelpLine::Note(
            "`main` is the one effect your whole program runs, so it has to be a \
             `Task Error ()`. Write it directly — `main = Io.println \"hello\"` prints a \
             line, `main = someTask` runs any task you built — or start an app with \
             `Web.tea { … }`, `Tui.tea { … }`, or `Cli.tea { … }`, each \
             of which is itself a `Task Error ()`. To turn a plain value into an effect, \
             do something with it: `main = Io.println (String.fromInt 42)`."
                .into(),
        ),
        HelpLine::SeeExplain("main"),
    ]
}

/// The help lines for [`LowerError::MissingEntryMain`], factored out so
/// [`lower_help`] stays a thin per-variant dispatcher.
fn missing_entry_main_help() -> Vec<HelpLine> {
    vec![
        HelpLine::Note(
            "a program runs its entry module's `main`, and this one defines none. \
             Add one — `main = Io.println \"hello\"` prints a line, `main = someTask` runs \
             any task you built. `ipe type-check` refuses it as the build does; only a \
             module no program enters at, like a library's, needs no `main`."
                .into(),
        ),
        HelpLine::SeeExplain("main"),
    ]
}

/// The help lines for [`LowerError::RoutedAppMissingPageField`], factored out
/// so [`lower_help`] stays a thin per-variant dispatcher.
fn routed_app_missing_page_field_help(route_count: usize) -> Vec<HelpLine> {
    vec![HelpLine::Note(
        format!(
            "the `routes` list has {route_count} route(s) but the Model has no \
             `page` field, so routing is disabled and every URL serves the same \
             app. The routed-page field must be named exactly `page` (of the \
             `Page` ADT whose constructors appear as route destinations). Rename \
             the field to `page`, or remove the `routes` list if routing is not \
             needed."
        )
        .into_boxed_str(),
    )]
}

/// The help lines for [`LowerError::UndeterminableReturnAny`], factored out so
/// [`lower_help`] stays a thin per-variant dispatcher.
fn undeterminable_return_any_help() -> Vec<HelpLine> {
    vec![
        HelpLine::Note(
            "a wildcard `any` stands for one concrete type the compiler must be able to \
             work out. In the return type it can only be worked out from the body — the \
             body must produce a concrete value. Here it does not, so no caller could ever \
             pin it. Annotate a concrete return type, or return a concrete value from the \
             body. To keep it genuinely polymorphic instead — letting each caller choose \
             the type — use a named type variable such as `a`, not a wildcard `any`."
                .into(),
        ),
        HelpLine::SeeExplain("IPE-L0142"),
    ]
}

// --- ffi_code / sandbox_code / ffi_help / sandbox_help / consent_help -------

const fn ffi_code(msg: &FfiError) -> Code {
    in_ffi(match msg {
        FfiError::CallUnrenderable { .. } | FfiError::GenericNotBindable { .. } => IPE_F4400,
        FfiError::WireMalformed { .. } => IPE_F4401,
        FfiError::ShapeContradiction { .. } => IPE_F4402,
        FfiError::SourceRejected { .. } => IPE_F4411,
        FfiError::ArtifactIo { .. } => IPE_F4412,
        FfiError::AssertedRefused { .. } => IPE_F4414,
        FfiError::SystemLibraryNotFound { .. } => IPE_F4415,
        FfiError::SlugCollision { .. } | FfiError::SlugRefused { .. } => IPE_F4416,
    })
}

/// The sandbox is the FFI jail, so its diagnostics deliberately live in the
/// `IPE-F` family rather than a family of their own — the one sanctioned
/// family cross in the taxonomy. Routing through `in_ffi` (not `in_internal`)
/// encodes that as an explicit, asserted choice: a sandbox arm that returned a
/// non-`IPE-F` code would fail the chokepoint, so the exception cannot silently
/// widen into an unremarked hole in the family invariant.
const fn sandbox_code(msg: &SandboxError) -> Code {
    in_ffi(match msg {
        SandboxError::BuildJail { .. } => IPE_F4410,
        SandboxError::RunJail { .. } => IPE_F4413,
    })
}

/// The user-source span an FFI refusal names: an asserted call's definition,
/// or none for a refusal about the installed catalog or the host.
const fn ffi_span(msg: &FfiError) -> Span {
    match msg {
        FfiError::AssertedRefused { span, .. } => *span,
        FfiError::CallUnrenderable { .. }
        | FfiError::GenericNotBindable { .. }
        | FfiError::WireMalformed { .. }
        | FfiError::ShapeContradiction { .. }
        | FfiError::SourceRejected { .. }
        | FfiError::ArtifactIo { .. }
        | FfiError::SystemLibraryNotFound { .. }
        | FfiError::SlugCollision { .. }
        | FfiError::SlugRefused { .. } => Span::DUMMY,
    }
}

fn ffi_help(msg: &FfiError) -> Vec<HelpLine> {
    match msg {
        FfiError::AssertedRefused { .. } => vec![HelpLine::SeeExplain("IPE-F4414")],
        FfiError::SystemLibraryNotFound {
            system_lib,
            crate_name,
            ..
        } => vec![
            HelpLine::Note(
                format!(
                    "install the `{system_lib}` development package and re-run \
                     `ipe rust add {crate_name}`"
                )
                .into_boxed_str(),
            ),
            HelpLine::Note(
                "if the library is in a non-standard location, set PKG_CONFIG_PATH \
                 before re-running"
                    .into(),
            ),
            HelpLine::SeeExplain("IPE-F4415"),
        ],
        FfiError::SlugCollision {
            installed: Some(installed),
            ..
        } => vec![
            HelpLine::Note(
                format!(
                    "remove `{installed}` with `ipe rust remove {installed}` before adding \
                     the other crate, or keep only one of the two"
                )
                .into_boxed_str(),
            ),
            HelpLine::SeeExplain("IPE-F4416"),
        ],
        FfiError::SlugCollision {
            installed: None,
            incoming,
            ..
        } => vec![
            HelpLine::Note(
                format!(
                    "remove the undecodable record with `ipe rust remove {incoming}`, \
                     then add the crate again"
                )
                .into_boxed_str(),
            ),
            HelpLine::SeeExplain("IPE-F4416"),
        ],
        FfiError::SlugRefused { .. } => vec![
            HelpLine::Note(
                "no crate with this package name can be installed; pick another crate \
                 or wrap it in a local wrapper crate under a different name"
                    .into(),
            ),
            HelpLine::SeeExplain("IPE-F4416"),
        ],
        FfiError::CallUnrenderable { .. }
        | FfiError::GenericNotBindable { .. }
        | FfiError::WireMalformed { .. }
        | FfiError::ShapeContradiction { .. }
        | FfiError::SourceRejected { .. }
        | FfiError::ArtifactIo { .. } => Vec::new(),
    }
}

fn sandbox_help(msg: &SandboxError) -> Vec<HelpLine> {
    match msg {
        SandboxError::BuildJail { .. } => vec![HelpLine::Note(
            "install bubblewrap (bwrap), coreutils (timeout), and util-linux (prlimit) \
             to enable the isolation jail for compiling untrusted crates"
                .into(),
        )],
        SandboxError::RunJail { .. } => vec![HelpLine::Note(
            "this program reaches native Rust code whose effects cannot be proven \
             safe; install bubblewrap (bwrap on Linux) or sandbox-exec (macOS) to \
             confine it"
                .into(),
        )],
    }
}

/// The manifest edit that acknowledges an `Ipe.<M>.Unsafe` import, shared by the
/// refusal (`IPE-S0001`) and the interactive prompt.
pub const UNSAFE_ACK_REMEDY: &str = "add `Unsafe` to `accepts = [ … ]` in the \
     `capabilities` record of package.ipe to take responsibility and proceed";

fn consent_help(msg: &ConsentError) -> Vec<HelpLine> {
    let unsafe_remedy = HelpLine::Note(UNSAFE_ACK_REMEDY.into());
    match msg {
        ConsentError::NonInteractive { .. } => vec![
            unsafe_remedy,
            HelpLine::Note(
                "this is a non-interactive build; it will not prompt — \
                 pre-accept with the manifest token"
                    .into(),
            ),
        ],
        ConsentError::InteractiveDenied { .. } => vec![unsafe_remedy],
        // The remedy for these refusals is part of the disclosed body: it names
        // the manifest field and value to add.
        ConsentError::WebAxisUngranted { .. } | ConsentError::NativeCrossingUngranted { .. } => {
            Vec::new()
        }
    }
}

/// The code each consent refusal carries.
const fn consent_code(msg: &ConsentError) -> Code {
    match msg {
        ConsentError::NonInteractive { .. } | ConsentError::InteractiveDenied { .. } => IPE_S0001,
        ConsentError::WebAxisUngranted { .. } => IPE_S0002,
        ConsentError::NativeCrossingUngranted { .. } => IPE_S0003,
    }
}

/// The remedy for an import constructor clause `module` withholds under `type_name`.
fn ctor_not_exposed_help(module: &str, type_name: &str, why: &CtorWithheld) -> Vec<HelpLine> {
    let note = |text: String| vec![HelpLine::Note(text.into_boxed_str())];
    match why {
        CtorWithheld::Abstract => {
            let alone = format!(
                "Import the type alone, `{type_name}`, and build values through the functions \
                 `{module}` exposes."
            );
            if is_stdlib_module(module) {
                note(alone)
            } else {
                note(format!(
                    "{alone} If you own `{module}`, export `{type_name}(..)` in its `module` line."
                ))
            }
        }
        CtorWithheld::Unknown { suggestions, .. } => {
            if suggestions.names().next().is_none() {
                note(format!(
                    "`{type_name}(..)` imports every constructor `{module}` exposes under \
                     `{type_name}`."
                ))
            } else {
                did_you_mean(suggestions)
            }
        }
        CtorWithheld::Alias | CtorWithheld::Opaque => {
            note(format!("Write `{type_name}` without `(…)`."))
        }
    }
}

/// The remedy for a `module` line's `exposing` item that exports nothing.
fn exposed_unknown_help(name: &str, fault: &ExposedFault) -> Vec<HelpLine> {
    let note = |text: String| vec![HelpLine::Note(text.into_boxed_str())];
    match fault {
        ExposedFault::Absent { suggestions } => {
            if suggestions.names().next().is_none() {
                note(format!(
                    "Declare `{name}` in this module, or remove it from `exposing`."
                ))
            } else {
                did_you_mean(suggestions)
            }
        }
        ExposedFault::Constructor { type_name } => note(format!(
            "Export the type with `{type_name}(..)` or `{type_name}({name})`."
        )),
        ExposedFault::Imported { from } => note(format!(
            "Remove `{name}` from `exposing`, and `import {from}` where you need it."
        )),
        ExposedFault::Constructors(CtorWithheld::Unknown { suggestions, .. }) => {
            if suggestions.names().next().is_none() {
                note(format!(
                    "`{name}(..)` exports every constructor `{name}` declares."
                ))
            } else {
                did_you_mean(suggestions)
            }
        }
        ExposedFault::Constructors(
            CtorWithheld::Abstract | CtorWithheld::Alias | CtorWithheld::Opaque,
        ) => note(format!("Write `{name}` without `(…)`.")),
    }
}

/// Whether `module` is a standard-library path, which no user edits.
fn is_stdlib_module(module: &str) -> bool {
    ["Ipe", "Ipê"].iter().any(|root| {
        module
            .strip_prefix(root)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    })
}

/// The IPE-N0005 help: the import that reaches `member`, then the spellings
/// the written module does export.
///
/// With a stdlib home the member is spelled right, so no spelling candidate is
/// offered as an applicable edit.
fn no_such_member_help(
    member: &str,
    suggestions: &Candidates,
    elsewhere: Option<&StdlibHome>,
) -> Vec<HelpLine> {
    let Some(StdlibHome { module, qualifier }) = elsewhere else {
        return did_you_mean(suggestions);
    };
    let import = HelpLine::Note(
        format!(
            "`{module}` exports `{member}`: add `import {module}` and write \
             `{qualifier}.{member}`."
        )
        .into_boxed_str(),
    );
    std::iter::once(import)
        .chain(
            suggestions
                .hits
                .iter()
                .map(|hit| HelpLine::DidYouMean(hit.target().clone())),
        )
        .collect()
}

/// The help for a bare name nothing in scope binds: the stdlib modules that
/// export it, else the spelling candidates.
///
/// Several exporters are listed by name, and the writer picks one.
fn value_not_found_help(
    name: &str,
    suggestions: &Candidates,
    exporters: &[StdlibHome],
) -> Vec<HelpLine> {
    match exporters {
        [] => no_such_member_help(name, suggestions, None),
        [sole] => no_such_member_help(name, suggestions, Some(sole)),
        several => {
            let listed = several
                .iter()
                .map(|StdlibHome { module, qualifier }| {
                    format!("`{qualifier}.{name}` (`import {module}`)")
                })
                .collect::<Vec<_>>()
                .join(" or ");
            let import = HelpLine::Note(
                format!("more than one module exports `{name}`: write {listed}.").into_boxed_str(),
            );
            std::iter::once(import)
                .chain(
                    suggestions
                        .hits
                        .iter()
                        .map(|hit| HelpLine::DidYouMean(hit.target().clone())),
                )
                .collect()
        }
    }
}

// --- did_you_mean ------------------------------------------------------------

/// Turns ranked candidates into help lines.
///
/// A single candidate with a proven [`EditTarget`] becomes a [`Suggestion`]
/// over exactly that region, applicable unprompted only when the ranker found
/// it unambiguous ([`sole_applicability`]); any other shape
/// (several candidates, or no provable region) stays a non-committal "did you
/// mean" line per name, in the ranker's order.
fn did_you_mean(candidates: &Candidates) -> Vec<HelpLine> {
    match (&*candidates.hits, &candidates.region) {
        ([only], Some(target)) => vec![HelpLine::Suggest(Suggestion {
            span: target.span,
            replaces: target.replaces.clone(),
            replacement: only.target().clone(),
            applicability: sole_applicability(only.confidence()),
        })],
        (many, _) => many
            .iter()
            .map(|hit| HelpLine::DidYouMean(hit.target().clone()))
            .collect(),
    }
}

#[cfg(test)]
mod code_family_tests {
    use super::{
        ConsentError, Diagnostic, Feature, FfiError, LowerError, NameError, ParseError,
        SandboxError, TypeError,
    };
    use crate::code::{Family, Severity};
    use crate::span::Span;

    /// One representative [`Diagnostic`] for every family, paired with the
    /// family its rendered [`Diagnostic::code`] must belong to. `Sandbox` is
    /// deliberately paired with [`Family::Ffi`] — the one sanctioned family
    /// cross (the sandbox is the FFI jail) — so this table pins the exception
    /// too, not only the rule.
    fn family_representatives() -> Vec<(Diagnostic, Family)> {
        [
            (
                Diagnostic::Parse {
                    span: Span::DUMMY,
                    msg: ParseError::Unexpected,
                },
                Family::Parse,
            ),
            (
                Diagnostic::Name {
                    span: Span::DUMMY,
                    msg: NameError::Unknown,
                },
                Family::Name,
            ),
            (
                Diagnostic::Type {
                    span: Span::DUMMY,
                    msg: TypeError::Mismatch,
                },
                Family::Type,
            ),
            (
                Diagnostic::Lower {
                    span: Span::DUMMY,
                    msg: LowerError::Unsupported(Feature::CasePatternKinds),
                },
                Family::Lower,
            ),
            (
                Diagnostic::Ffi {
                    msg: FfiError::WireMalformed {
                        context: "test".into(),
                        detail: "test".into(),
                    },
                },
                Family::Ffi,
            ),
            (
                Diagnostic::Sandbox {
                    msg: SandboxError::BuildJail {
                        detail: "test".into(),
                    },
                },
                Family::Ffi,
            ),
            (
                Diagnostic::Consent {
                    msg: ConsentError::NonInteractive {
                        body: "test".to_owned(),
                    },
                },
                Family::Security,
            ),
            (
                Diagnostic::Consent {
                    msg: ConsentError::WebAxisUngranted {
                        body: "test".to_owned(),
                    },
                },
                Family::Security,
            ),
            (
                Diagnostic::Consent {
                    msg: ConsentError::NativeCrossingUngranted {
                        body: "test".to_owned(),
                    },
                },
                Family::Security,
            ),
            (
                Diagnostic::CompilerBug {
                    where_: "ir.match.non_exhaustive",
                    detail: "test".to_owned(),
                },
                Family::Internal,
            ),
        ]
        .into_iter()
        .chain(environment_representatives())
        .collect()
    }

    /// One representative [`Diagnostic`] for every environment fault, each
    /// paired with [`Family::Environment`].
    fn environment_representatives() -> Vec<(Diagnostic, Family)> {
        [
            Diagnostic::RegistryUnreachable {
                detail: "test".to_owned(),
            },
            Diagnostic::TargetDirUnlinkable {
                detail: "test".to_owned(),
            },
            Diagnostic::HostLinkerCannotOpenInput {
                detail: "test".to_owned(),
            },
            Diagnostic::HostToolchainMissing {
                detail: "test".to_owned(),
            },
            Diagnostic::HostToolchainUnsupported {
                detail: "test".to_owned(),
            },
        ]
        .into_iter()
        .map(|diagnostic| (diagnostic, Family::Environment))
        .collect()
    }

    /// Every representative diagnostic's rendered code belongs to the family it
    /// is filed under — the runtime companion to the compile-time chokepoints in
    /// `code()`'s helpers. Drives the real `code()` path, so a producer arm that
    /// returned a wrong-family code (a typo one edit could introduce) is turned
    /// back here even for a variant no const-eval representative exercises.
    #[test]
    fn every_representative_code_matches_its_family() {
        for (diag, family) in family_representatives() {
            assert_eq!(
                diag.code().family(),
                family,
                "{} has family {:?}, expected {family:?}",
                diag.code().as_str(),
                diag.code().family()
            );
        }
    }

    /// The severity/family biconditional the SEAL demands:
    /// `severity == Bug` **iff** `family == Internal`. A `Bug` outside the
    /// internal family, or an internal code that is not a `Bug`, mislabels the
    /// diagnostic's exit policy and "please report" framing — so both directions
    /// are pinned.
    #[test]
    fn bug_severity_iff_internal_family() {
        for (diag, _) in family_representatives() {
            let is_bug = matches!(diag.severity(), Severity::Bug);
            let is_internal = matches!(diag.code().family(), Family::Internal);
            assert_eq!(
                is_bug,
                is_internal,
                "{}: severity==Bug is {is_bug} but family==Internal is {is_internal}",
                diag.code().as_str()
            );
        }
    }

    /// A code's derived family round-trips its wire prefix over the whole
    /// taxonomy: every `IPE-I####` derives [`Family::Internal`] and every other
    /// code derives a non-`Internal` family. This is the fail-closed guard on
    /// [`crate::code::Code::family`]'s byte-4 derivation across all shipped codes.
    #[test]
    fn every_taxonomy_code_derives_a_prefix_consistent_family() {
        for &c in crate::code::ALL_CODES {
            let internal = matches!(c.family(), Family::Internal);
            assert_eq!(
                internal,
                c.as_str().starts_with("IPE-I"),
                "{} derives Internal={internal} but its wire prefix disagrees",
                c.as_str()
            );
        }
    }
}

#[cfg(test)]
mod foreign_type_variable_help_tests {
    use super::{HelpLine, foreign_type_variable_help};

    /// The fix the note names fits every shape: a non-message borrow
    /// (`ident` under `f : a -> a`) is never told to return a UI carrier.
    #[test]
    fn note_names_the_binding_and_no_type_constructor() {
        let lines = foreign_type_variable_help("ident", "f", "a");
        let notes: Vec<&str> = lines
            .iter()
            .filter_map(|line| match line {
                HelpLine::Note(text) => Some(&**text),
                HelpLine::DidYouMean(_)
                | HelpLine::Hint(_)
                | HelpLine::SecondarySpan { .. }
                | HelpLine::MissingConstructor(_)
                | HelpLine::Suggest(_)
                | HelpLine::SeeExplain(_)
                | HelpLine::BindingRemedy(_) => None,
            })
            .collect();
        assert_eq!(notes.len(), 1, "exactly one note: {lines:?}");
        assert!(
            notes
                .iter()
                .all(|n| n.contains("`ident`") && n.contains("`f`") && n.contains("`a`")),
            "the note names helper, owner, and variable: {notes:?}"
        );
        assert!(
            notes.iter().all(|n| {
                !["Html", "Element", "Attribute", "Event"]
                    .iter()
                    .any(|carrier| n.contains(carrier))
            }),
            "the note must not prescribe a UI carrier for a non-message borrow: {notes:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| matches!(line, HelpLine::SeeExplain("IPE-L0102"))),
            "the help points at the explain page: {lines:?}"
        );
    }
}

#[cfg(test)]
mod unmet_leaf_help_tests {
    use super::{CalleeDemand, UnmetLeaf, unmet_leaf_help};

    /// A never-fixed type is cleared by naming it, not by moving where a value is built.
    #[test]
    fn an_unfixed_type_asks_for_an_annotation() {
        for demand in [CalleeDemand::Copies, CalleeDemand::Keys] {
            let help = unmet_leaf_help(demand, &UnmetLeaf::Unfixed);
            assert!(help.contains("type annotation"), "{help}");
            assert!(!help.contains("task"), "{help}");
        }
    }

    /// A refused key names the key types, not the task remedy.
    #[test]
    fn a_refused_key_names_the_key_types() {
        let help = unmet_leaf_help(CalleeDemand::Keys, &UnmetLeaf::from("Float"));
        assert!(
            help.contains("`Float`") && help.contains("`Char`"),
            "{help}"
        );
        assert!(!help.contains("task"), "{help}");
    }

    /// A refused comparison and a refused row each name their own way out.
    #[test]
    fn a_refused_comparison_or_row_names_its_own_remedy() {
        let compared = unmet_leaf_help(CalleeDemand::Compares, &UnmetLeaf::from("Decoder"));
        assert!(compared.contains("compare the data"), "{compared}");
        assert!(!compared.contains("task"), "{compared}");

        let row = unmet_leaf_help(CalleeDemand::ReadsAsRow, &UnmetLeaf::from("List"));
        assert!(row.contains("`Dict String String`"), "{row}");
        assert!(!row.contains("task"), "{row}");
    }
}

#[cfg(test)]
mod sorted_names_tests {
    use super::SortedNames;

    fn boxed(items: &[&str]) -> Vec<Box<str>> {
        items.iter().map(|s| (*s).into()).collect()
    }

    #[test]
    fn canonicalises_to_string_order() {
        let names = SortedNames::new(boxed(&["zebra", "alpha", "mango"]));
        let rendered: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
        assert_eq!(rendered, vec!["alpha", "mango", "zebra"]);
    }

    #[test]
    fn collapses_duplicates() {
        let names = SortedNames::new(boxed(&["dup", "dup", "one", "one", "two"]));
        let rendered: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
        assert_eq!(rendered, vec!["dup", "one", "two"]);
    }

    #[test]
    fn output_is_independent_of_input_order() {
        // Every permutation of one set must produce byte-identical output —
        // this encodes that no representable value is unsorted, so discovery
        // order (hash-map iteration, interner id) can never leak into a message.
        let base = ["gamma", "alpha", "beta"];
        let permutations = [
            ["gamma", "alpha", "beta"],
            ["gamma", "beta", "alpha"],
            ["alpha", "gamma", "beta"],
            ["alpha", "beta", "gamma"],
            ["beta", "alpha", "gamma"],
            ["beta", "gamma", "alpha"],
        ];
        let canonical = SortedNames::new(boxed(&base));
        for perm in permutations {
            assert_eq!(
                SortedNames::new(boxed(&perm)),
                canonical,
                "permutation {perm:?} must canonicalise identically"
            );
        }
    }

    #[test]
    fn try_new_short_circuits_on_error() {
        let result: Result<SortedNames, &str> =
            SortedNames::try_new([Ok("ok".into()), Err("boom"), Ok("late".into())]);
        assert!(matches!(result, Err("boom")));
    }

    #[test]
    fn try_new_canonicalises_successes() {
        let result: Result<SortedNames, ()> =
            SortedNames::try_new([Ok("z".into()), Ok("a".into()), Ok("a".into())]);
        let names = result.expect("try_new over all-Ok must succeed");
        let rendered: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
        assert_eq!(rendered, vec!["a", "z"]);
    }
}

#[cfg(test)]
mod see_explain_topic_tests {
    /// Every `SeeExplain` argument that names a topic page (not an `IPE-` code)
    /// must resolve to a live `docs/topics/<name>.md` — the drift-guard the
    /// `SeeExplain` doc promises. A code argument is covered by the explain-page
    /// build gate instead, so it is excluded here.
    #[test]
    fn every_see_explain_topic_has_a_live_page() {
        let this_file = include_str!("diagnostic.rs");
        let topics_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/topics");

        // Assembled from parts so the needle does not appear verbatim in this
        // file — otherwise the scan would match its own literal.
        let needle = format!("SeeExplain({}", '"');

        let mut checked = 0usize;
        for (idx, _) in this_file.match_indices(&needle) {
            // The argument is the text between the opening quote (just past the
            // needle) and the next quote. `match_indices` yields the match, not
            // the tail, so slice the tail from the file at the match offset.
            let tail = this_file.get(idx + needle.len()..).unwrap_or("");
            let arg = tail.split('"').next().unwrap_or("");
            // A code argument is covered by the explain-page build gate; an
            // empty match is not a topic.
            if arg.is_empty() || arg.starts_with("IPE-") {
                continue;
            }
            let page = topics_dir.join(format!("{arg}.md"));
            assert!(
                page.is_file(),
                "SeeExplain({arg:?}) has no live topic page at {}",
                page.display()
            );
            checked += 1;
        }
        assert!(
            checked > 0,
            "found no SeeExplain topic literals to check — scan is broken"
        );
    }
}

#[cfg(test)]
mod fix_note_tests {
    use super::{TyDoc, TypeClass, mismatch_fix, returns_task};

    fn con(module: &str, name: &str) -> TyDoc {
        TyDoc::Con {
            module: module.into(),
            name: name.into(),
            args: Box::new([]),
        }
    }

    #[test]
    fn each_conversion_names_its_function() {
        let cases = [
            ("String", "Int", "String.fromInt"),
            ("String", "Float", "String.fromFloat"),
            ("Int", "String", "String.toInt"),
            ("Int", "Float", "`//`"),
            ("Int", "Float", "String.fromFloat"),
            ("Float", "Int", "toFloat"),
            ("Int", "Maybe", "Maybe.withDefault"),
            ("Path", "String", "Path.fromString"),
        ];
        for (expected, found, fix) in cases {
            let note = mismatch_fix(&con("", expected), &con("", found), None);
            assert!(
                note.is_some_and(|n| n.contains(fix)),
                "{expected} / {found}: {note:?}"
            );
        }
    }

    #[test]
    fn no_conversion_is_invented() {
        let var = TyDoc::Var("a".into());
        for (expected, found) in [
            (con("", "Bool"), con("", "Int")),
            (con("Main", "String"), con("", "Int")),
            (con("", "Maybe"), con("", "Maybe")),
            (var.clone(), con("", "Maybe")),
            (var.clone(), con("", "String")),
        ] {
            assert_eq!(mismatch_fix(&expected, &found, None), None);
        }
        assert_eq!(
            mismatch_fix(&var, &con("", "Bool"), Some(TypeClass::Number)),
            None
        );
    }

    #[test]
    fn an_uncalled_unit_function_is_told_to_pass_unit() {
        let thunk = |result: TyDoc| TyDoc::Fun(Box::new(TyDoc::Unit), Box::new(result));
        for name in ["Task", "String"] {
            let note = mismatch_fix(&con("", name), &thunk(con("", name)), None);
            assert!(note.is_some_and(|n| n.contains("`()`")), "{name}: {note:?}");
        }
        for (expected, found) in [
            (con("", "Int"), thunk(con("", "String"))),
            (
                con("", "Int"),
                TyDoc::Fun(Box::new(con("", "Int")), Box::new(con("", "Int"))),
            ),
            (TyDoc::Var("a".into()), thunk(con("", "String"))),
        ] {
            assert_eq!(mismatch_fix(&expected, &found, None), None);
        }
    }

    #[test]
    fn only_a_task_result_reads_as_two_statements() {
        let task = TyDoc::Fun(Box::new(con("", "String")), Box::new(con("", "Task")));
        assert!(returns_task(&task));
        assert!(!returns_task(&con("", "Int")));
        assert!(!returns_task(&con("Main", "Task")));
    }
}

#[cfg(test)]
mod app_shape_wording_tests {
    use super::{AppShape, ModelLeaf, inadmissible_model_message, inadmissible_msg_message};

    #[test]
    fn inadmissible_app_messages_name_each_shape_as_written() {
        for (app, lead) in [
            (AppShape::Web, "a Ipe.Tea.Web "),
            (AppShape::Tui, "a Ipe.Tea.Tui "),
            (AppShape::Cli, "a Ipe.Tea.Cli "),
            (AppShape::WebView, "a `web desktop` "),
        ] {
            let model = inadmissible_model_message(app, "", ModelLeaf::Function);
            assert!(model.starts_with(lead), "{model}");
            let msg = inadmissible_msg_message(app, "", ModelLeaf::Function);
            assert!(msg.starts_with(lead), "{msg}");
        }
    }
}
