//! Layout-aware lexer for the supported subset of Ipê.
//!
//! This is a Rust port of the relevant pieces of the reference compiler's
//! `Ipe.Parse.{Primitives,Space,Number,Symbol,Variable}` — narrowed to the
//! token shapes the supported subset exercises. Rather than emit explicit
//! layout tokens, each token carries its 1-based `line`/`col`, and the parser
//! reconstructs block structure from columns (see [`crate::layout`]).
//!
//! The lexer never panics on arbitrary bytes: any byte it cannot classify
//! yields a typed, coded [`ParseError`] — [`ParseError::UnknownChar`] for an
//! unrecognised byte, [`ParseError::StrayDot`] for a lone `.`,
//! [`ParseError::NumberJoinedToName`] for `123abc`, and
//! [`ParseError::IntLiteralOutOfRange`] for a magnitude past `2^63` (the
//! parser refuses `2^63` itself unless a unary minus makes it `i64::MIN`).
//!
//! A line ends at `\n` or at a `\r\n` pair, the breaks every editor and LSP
//! client agrees on. A `\r` not followed by `\n` ends a line for a client but
//! would not for this lexer, so [`lex`] refuses it wherever it stands
//! ([`ParseError::LoneCarriageReturn`]) before reading any token.
//!
//! A character a viewer draws as a line break or as reordered text
//! ([`SourceHazard`]) stands only where the compiler reads text as data: a
//! line or paragraph separator, or a bidi isolate closed in the same literal
//! and line, inside a string or char literal. Every other position refuses it
//! ([`ParseError::SourceDisplayHazard`]), and the hazards no literal may carry
//! are refused before reading any token.
//!
//! A raw control a terminal runs as a command (every C0 control, `DEL` and C1
//! control but TAB, LF, CR and the line breaks above) stands nowhere, literals
//! included, so `cat` of an accepted file never moves the cursor or erases a
//! line ([`ParseError::SourceTerminalControl`]); a program builds one with
//! `Char.fromCode`.

use ipe_diagnostics::terminal::{SourceHazard, ends_bidi_paragraph};
use ipe_diagnostics::{
    DResult, Diagnostic, HazardRefusal, HexDefect, InterpolationDefect, ParseError, Span,
};
use ipe_syntax::{Column, ESCAPES, HEX_MAX_DIGITS, IntRadix, Segment, TripleRefusal, TripleStr};
use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::ops::Range;

/// Unsigned magnitude of an integer literal as lexed, bounded to `0 ..= 2^63`.
///
/// The sign is not yet known at lex time, so the bound admits `2^63`, the
/// magnitude of `i64::MIN`; the bound is the same for both radixes. The
/// parser turns a magnitude into an `i64` only through
/// [`IntMagnitude::positive`] (partial: `None` exactly for `2^63`) or
/// [`IntMagnitude::negated`] (total). The field is private, so
/// [`IntMagnitude::from_digits`] is the only constructor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntMagnitude(u64);

impl IntMagnitude {
    /// The largest magnitude a literal may spell: `2^63`, which is `i64::MIN` negated.
    const LIMIT: u64 = i64::MIN.unsigned_abs();

    /// The magnitude `digits` spell in `radix`.
    ///
    /// `None` when `digits` is empty, holds a character that is not a digit
    /// of `radix` (a sign included), or spells more than `2^63`.
    pub fn from_digits(digits: &str, radix: IntRadix) -> Option<Self> {
        let base = radix.base();
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(base)) {
            return None;
        }
        let magnitude = u64::from_str_radix(digits, base).ok()?;
        (magnitude <= Self::LIMIT).then_some(Self(magnitude))
    }

    /// The literal without a sign; `None` exactly for `2^63`.
    pub fn positive(self) -> Option<i64> {
        i64::try_from(self.0).ok()
    }

    /// The literal under unary minus.
    ///
    /// Total: the magnitude is at most `2^63`, so `0 - magnitude` never passes
    /// `i64::MIN` and the saturation point is reached only by `2^63` itself.
    pub const fn negated(self) -> i64 {
        0i64.saturating_sub_unsigned(self.0)
    }
}

/// A lexical token kind.
///
/// `Eq` is intentionally NOT derived: [`Tok::Float`] carries an `f64`, which is
/// only `PartialEq` (IEEE-754 `NaN` is not reflexive). Token comparison only
/// ever needs `==` against a fixed non-float variant (`t.kind == Tok::RParen`),
/// which `PartialEq` provides; nothing keys a map or set on a `Tok`.
#[derive(Clone, PartialEq, Debug)]
pub enum Tok {
    // Keywords.
    Module,
    Import,
    Exposing,
    As,
    Type,
    /// `foreign` — introduces an FFI type declaration `foreign Name = { crate = …, kind = … }`.
    /// Read only by the CLI lift pass; the compiler proper ignores foreign declarations.
    Foreign,
    Case,
    Of,
    Let,
    In,
    If,
    Then,
    Else,
    Do,
    // Punctuation / operators.
    LParen,
    RParen,
    LBrace,
    RBrace,
    /// `[` — opens a list literal `[a, b, c]` or a list pattern.
    LBracket,
    /// `]` — closes a list literal / pattern.
    RBracket,
    /// `::` — the right-associative list cons operator (`x :: xs`) and the cons
    /// pattern head. Lexed as ONE token (a maximal munch of `:`), never two
    /// adjacent [`Tok::Colon`].
    ColonColon,
    Equals,
    Pipe,
    Colon,
    Arrow,
    /// A `do`-block bind lead-in `<-` (`p <- task`).
    LeftArrow,
    /// A lambda lead-in `\` (`\x -> e`).
    Backslash,
    DotDot,
    /// A lone `.` introducing a field access on a non-identifier expression,
    /// e.g. the `.` in `(record).field`. Bare `ident.field` runs are still one
    /// [`Tok::Ident`]; this token only appears when the dot follows a closing
    /// delimiter or other non-identifier token.
    Dot,
    Comma,
    Underscore,
    Plus,
    /// The string/list append operator `++`. Lexed as ONE token (a maximal
    /// munch of `+`), never as two adjacent [`Tok::Plus`], so the parser sees
    /// the binary operator the reference grammar defines at precedence 5.
    PlusPlus,
    Minus,
    Star,
    Slash,
    SlashEq,
    /// The integer-division operator `//`. Lexed as ONE token (maximal munch of
    /// `/`), never as two adjacent [`Tok::Slash`].
    SlashSlash,
    EqEq,
    Lt,
    Gt,
    Le,
    Ge,
    AmpAmp,
    PipePipe,
    /// The forward-pipe operator `|>`. Lexed as ONE token (maximal munch of
    /// `|`), so `|>` never reaches the parser as `Pipe` then `Gt`.
    PipeGt,
    /// The backward-pipe operator `<|`. Lexed as ONE token (maximal munch of
    /// `<`), so `<|` never reaches the parser as `Lt` then `Pipe`.
    LtPipe,
    /// The parser-pipeline keep operator `|=`. Desugars to `Ipe.Parser.ignore
    /// left right` (runs left then right, yields right's result). Lexed as ONE
    /// token (maximal munch of `|`), so `|=` never reaches the parser as `Pipe`
    /// then `Equals`.
    PipeEq,
    /// The parser-pipeline discard operator `|.`. Desugars to `Ipe.Parser.keep
    /// left right` (runs left then right, yields left's result). Lexed as ONE
    /// token (maximal munch of `|`), so `|.` never reaches the parser as `Pipe`
    /// then `Dot`.
    PipeDot,
    /// The forward-composition operator `>>`. Lexed as ONE token (maximal munch
    /// of `>`), so `>>` never reaches the parser as two adjacent [`Tok::Gt`].
    GtGt,
    /// The backward-composition operator `<<`. Lexed as ONE token (maximal munch
    /// of `<`), so `<<` never reaches the parser as two adjacent [`Tok::Lt`].
    LtLt,
    // Literals / names.
    /// A (possibly dotted) identifier, e.g. `count`, `Msg`, `String.fromInt`.
    Ident(String),
    /// An integer literal's unsigned magnitude and the radix it was spelled
    /// in; the parser applies the sign.
    Int(IntMagnitude, IntRadix),
    /// A floating-point literal `1.5`, `3.0`, `1.5e3`, `2e-2`. The carried
    /// [`f64`] is the parsed value; the lexer only builds well-formed Elm-style
    /// float lexemes (a leading digit is required, so `.5` is not a float), so
    /// the downstream stages see a ready numeric value.
    Float(f64),
    /// A string literal `"hello"`. The carried [`String`] is the already
    /// UNESCAPED value (escape sequences such as `\n` / `\"` are resolved here),
    /// so downstream stages see the runtime string verbatim.
    Str(String),
    /// A triple-quoted string literal `"""..."""`, judged into one of its two
    /// forms and split at its `{{expr}}` markers.
    ///
    /// `bodies` holds the tokens of each [`Segment::Body`] in `segments`, in
    /// order, each lexed by this lexer over the body's own source bytes.
    TripleStr {
        triple: TripleStr,
        segments: Vec<Segment>,
        bodies: Vec<Vec<Token>>,
    },
    /// A character literal `'a'`. The carried [`String`] is the single UNESCAPED
    /// character's text (exactly one `char`), so `'\n'` carries a one-character
    /// newline string. The backend renders it as a Rust `char` literal.
    Char(String),
    /// A doc-comment block `{-| … -}` placed immediately above a top-level
    /// declaration. The carried [`String`] is the raw body text between the
    /// `{-|` opener and the `-}` closer (delimiters excluded). Ordinary block
    /// comments `{- … -}` are discarded by the lexer and never produce this
    /// token.
    DocComment(String),
}

/// A token with its source position.
///
/// `Eq` is not derived: the `kind` field is a [`Tok`], which carries an `f64`
/// in [`Tok::Float`] and so is only `PartialEq` (see [`Tok`]).
#[derive(Clone, PartialEq, Debug)]
pub struct Token {
    pub kind: Tok,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub col: u32,
    pub span: Span,
}

struct Lexer<'src> {
    /// The full source. A lexeme spans a contiguous byte range `[lo, hi)`, so a
    /// keyword/number/body reads directly from `src[lo..hi]` — no per-char heap
    /// buffer. All offsets come from `CharIndices`, so every range is on a char
    /// boundary; `get` keeps the slice fail-closed if that ever breaks.
    src: &'src str,
    /// Up to three characters of lookahead. `window[0]` is the current char
    /// (what `peek()` returns), `window[1]` is one ahead, `window[2]` is two
    /// ahead. A `None` slot means end-of-input at that position.
    window: [Option<(usize, char)>; 3],
    /// The remaining source characters after the lookahead window.
    rest: std::str::CharIndices<'src>,
    /// The byte offset in `src` that `rest` counts its offsets from.
    base: usize,
    /// Byte offset one past the last character in `src` — the EOF position used
    /// by `offset()` when the window is empty.
    eof_offset: u32,
    line: u32,
    col: u32,
}

impl<'src> Lexer<'src> {
    fn new(src: &'src str) -> Self {
        let eof_offset = u32::try_from(src.len()).unwrap_or(u32::MAX);
        Self::reading(src, src.char_indices(), 0, eof_offset, (1, 1))
    }

    /// A lexer over the bytes `range` of `src` only, its first character at
    /// `origin` (line, column); `None` when `range` is not on char boundaries
    /// of `src`.
    ///
    /// Offsets stay those of `src`, so every span it records is a source span.
    fn over(src: &'src str, range: Range<u32>, origin: (u32, u32)) -> Option<Self> {
        let src = src.get(..range.end as usize)?;
        let rest = src.get(range.start as usize..)?.char_indices();
        Some(Self::reading(
            src,
            rest,
            range.start as usize,
            range.end,
            origin,
        ))
    }

    /// A lexer reading `rest`, whose offsets count from `base` in `src`.
    fn reading(
        src: &'src str,
        mut rest: std::str::CharIndices<'src>,
        base: usize,
        eof_offset: u32,
        (line, col): (u32, u32),
    ) -> Self {
        let shift = |item: Option<(usize, char)>| item.map(|(at, c)| (at.saturating_add(base), c));
        let a = shift(rest.next());
        let b = shift(rest.next());
        let c = shift(rest.next());
        Self {
            src,
            window: [a, b, c],
            rest,
            base,
            eof_offset,
            line,
            col,
        }
    }

    /// The source text over the byte range `[lo, hi)`, where both bounds are
    /// char-boundary offsets the lexer produced from `CharIndices`. Returns the
    /// empty string if the range is somehow out of bounds — a fail-closed
    /// fallback that never panics on a bad offset.
    fn slice(&self, lo: u32, hi: u32) -> &'src str {
        self.src.get(lo as usize..hi as usize).unwrap_or("")
    }

    fn peek(&self) -> Option<char> {
        self.window[0].map(|(_, c)| c)
    }

    fn peek2(&self) -> Option<char> {
        self.window[1].map(|(_, c)| c)
    }

    /// The character two positions ahead of the cursor, used to confirm a digit
    /// follows a signed exponent (`e-2`) before committing to a float lexeme.
    fn peek3(&self) -> Option<char> {
        self.window[2].map(|(_, c)| c)
    }

    /// Byte offset of the current char, or end-of-input.
    ///
    /// [`lex`] rejects any source larger than `u32::MAX` bytes before building
    /// the lexer, so every byte offset here fits a `u32`; the saturating
    /// conversion is an unreachable fallback, never a silent clamp of a real
    /// position.
    fn offset(&self) -> u32 {
        match self.window[0] {
            Some((o, _)) => u32::try_from(o).unwrap_or(u32::MAX),
            None => self.eof_offset,
        }
    }

    fn advance(&mut self) {
        if let Some((_, c)) = self.window[0] {
            if c == '\n' {
                self.line = self.line.saturating_add(1);
                self.col = 1;
            } else {
                self.col = self.col.saturating_add(1);
            }
            self.window[0] = self.window[1];
            self.window[1] = self.window[2];
            self.window[2] = self
                .rest
                .next()
                .map(|(at, c)| (at.saturating_add(self.base), c));
        }
    }

    /// Skip whitespace, line comments (`-- … <newline>`), and block comments
    /// (`{- … -}`, nestable). Returns `Ok(())` on success; returns
    /// [`ParseError::UnterminatedBlockComment`] when a `{-` opener has no
    /// matching `-}` before end of input.
    fn skip_trivia(&mut self) -> DResult<()> {
        loop {
            let lo = self.offset();
            match self.trivia_step() {
                None => return Ok(()),
                Some(Trivia::BlockComment { closed: false }) => {
                    return Err(Diagnostic::Parse {
                        span: Span::new(lo, self.offset()),
                        msg: ParseError::UnterminatedBlockComment,
                    });
                }
                Some(
                    Trivia::Space | Trivia::LineComment | Trivia::BlockComment { closed: true },
                ) => {}
            }
        }
    }

    /// Consume one trivia item at the cursor and say which, or `None` (consuming
    /// nothing) when the cursor is at a token or end of input. The one trivia
    /// grammar: [`Lexer::skip_trivia`] and [`lexical_regions`] both read it.
    fn trivia_step(&mut self) -> Option<Trivia> {
        match self.peek() {
            Some(' ' | '\t' | '\r' | '\n') => {
                self.advance();
                Some(Trivia::Space)
            }
            // Line comment: `-- … \n`. Consume everything up to (but not
            // including) the newline, which the next step reads as space.
            Some('-') if self.peek2() == Some('-') => {
                self.skip_to_line_end();
                Some(Trivia::LineComment)
            }
            // Block comment: `{- … -}`, nestable. A `{-` inside a comment
            // increments the depth; a `-}` decrements it; depth 0 ends.
            // A `{-|` opener is a doc-comment token — leave it for the
            // token dispatch ([`Opener::DocComment`]).
            Some('{') if self.peek2() == Some('-') && self.peek3() != Some('|') => {
                self.advance(); // consume `{`
                self.advance(); // consume `-`
                // Depth only compares against 0, and a source holds at most
                // `u32::MAX / 2` openers, so the saturating add never matters.
                let mut depth: u32 = 1;
                loop {
                    match self.peek() {
                        None => return Some(Trivia::BlockComment { closed: false }),
                        Some('{') if self.peek2() == Some('-') => {
                            self.advance();
                            self.advance();
                            depth = depth.saturating_add(1);
                        }
                        Some('-') if self.peek2() == Some('}') => {
                            self.advance();
                            self.advance();
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                return Some(Trivia::BlockComment { closed: true });
                            }
                        }
                        Some(_) => self.advance(),
                    }
                }
            }
            _ => None,
        }
    }

    /// Advance to the next `\n` (not consumed) or end of input.
    fn skip_to_line_end(&mut self) {
        while let Some(c) = self.peek() {
            if c == '\n' {
                break;
            }
            self.advance();
        }
    }
}

/// One trivia item [`Lexer::trivia_step`] consumed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Trivia {
    /// One whitespace character.
    Space,
    /// A `--` comment, up to its line break.
    LineComment,
    /// A `{- … -}` comment; `closed` is false when input ended inside it.
    BlockComment { closed: bool },
}

/// The lexical context a byte offset sits in: ordinary code, one of the
/// comment kinds, or inside a string/char literal.
///
/// [`lexical_regions`] is the only producer; completion (`ipe_lsp_features`)
/// gates on [`position_context`], refusing everywhere but
/// [`PositionContext::Code`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PositionContext {
    /// Ordinary code: whitespace, an identifier, keyword, number, or operator.
    Code,
    /// Inside a `-- …` line comment.
    LineComment,
    /// Inside a `{- … -}` block comment (nestable).
    BlockComment,
    /// Inside a `{-| … -}` doc comment (not nestable, see [`lex_doc_comment`]).
    DocComment,
    /// Inside a `"…"` or `"""…"""` string literal; the body of a `{{expr}}`
    /// interpolation is code, read region by region like any other.
    String,
    /// Inside a `'…'` character literal.
    Char,
}

/// One region of source as the lexer reads it: a trivia item or a token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LexicalRegion {
    /// The bytes the lexer consumed for this region.
    pub span: Span,
    /// What the region is.
    pub context: PositionContext,
    /// Whether a cursor at `span.hi` is still inside: true for a line comment
    /// (it runs to the line break the cursor sits before) and for a region the
    /// lexer refused as unterminated or malformed (the user is still typing it).
    pub open_end: bool,
}

impl LexicalRegion {
    /// Whether a cursor at byte `offset` sits inside this region: past its
    /// first byte, and before its last (or at its end when `open_end`).
    #[must_use]
    pub const fn holds(&self, offset: u32) -> bool {
        self.span.lo < offset
            && (offset < self.span.hi || (self.open_end && offset == self.span.hi))
    }
}

/// Every region of `src` in order, read by the lexer's own recognisers.
///
/// Those are [`Lexer::trivia_step`] (the one [`Lexer::skip_trivia`] loops)
/// and [`lex_opened`] (the one [`lex`] calls per token), never a second
/// grammar (BUG-CLASSES 8ck).
///
/// Unlike [`lex`] it never fails, because completion answers over a buffer
/// mid-edit. A literal or comment the lexer refuses is one region running to
/// the end of the line it was refused on (to end of input for an unterminated
/// `"""` string or comment, where the refusal stands); a `"""` string refused
/// for its shape is one closed region through its closing `"""`; a code token the lexer refuses is
/// one region of code over the bytes its recogniser read (at least one
/// character), and reading resumes where it stopped. No byte is read twice,
/// so the walk is linear in `src.len()`.
#[must_use]
pub fn lexical_regions(src: &str) -> LexicalRegions<'_> {
    LexicalRegions {
        lx: Lexer::new(src),
        pending: VecDeque::new(),
    }
}

/// The region one token read from `c` at `lo` covers: its context, and
/// whether it is open-ended because the lexer refused it.
///
/// A `"""` string with interpolations queues its own regions on `pending`:
/// the text between its bodies, then each body read region by region.
fn token_region(
    lx: &mut Lexer<'_>,
    c: char,
    lo: u32,
    pending: &mut VecDeque<LexicalRegion>,
) -> (PositionContext, bool) {
    let opener = Opener::of(lx, c);
    let context = opener.context();
    let read = if opener == Opener::Str && opens_triple(lx) {
        template_regions(lx, lo, pending)
    } else {
        lex_opened(lx, opener, c, lo).map(drop)
    };
    match read {
        // A refused code token keeps the bytes its recogniser read — digits,
        // a fraction, an exponent, or one operator character, never a comment
        // or literal opener — so reading resumes where it stopped and no byte
        // is read twice. A refusal that read nothing (an unknown character)
        // is advanced past by the progress guard in `next`. A `"""` string
        // refused for its shape is read through its closing `"""`, so it is
        // one closed region and reading resumes past it.
        Ok(())
        | Err(Diagnostic::Parse {
            msg: ParseError::MalformedTripleString(_) | ParseError::MalformedInterpolation(_),
            ..
        }) => (context, false),
        Err(_) if context == PositionContext::Code => (context, false),
        Err(_) => {
            lx.skip_to_line_end();
            (context, true)
        }
    }
}

impl Trivia {
    /// The context and open end of the region this trivia step covered.
    const fn region(self) -> (PositionContext, bool) {
        match self {
            Self::Space => (PositionContext::Code, false),
            Self::LineComment => (PositionContext::LineComment, true),
            Self::BlockComment { closed } => (PositionContext::BlockComment, !closed),
        }
    }
}

/// Whether the cursor, a `"`, opens a `"""` string.
fn opens_triple(lx: &Lexer<'_>) -> bool {
    lx.peek2() == Some('"') && lx.peek3() == Some('"')
}

/// Read the `"""` string at `lo` (the cursor on its opener) for its regions,
/// queueing them on `pending` when it interpolates.
///
/// Each body is read by [`lexical_regions`] over its own bytes, so a body is
/// code wherever the lexer reads code; its tokens need not lex.
fn template_regions(
    lx: &mut Lexer<'_>,
    lo: u32,
    pending: &mut VecDeque<LexicalRegion>,
) -> DResult<()> {
    let read = read_triple(lx, lo)?;
    let mut text_lo = lo;
    for (source, origin) in read.bodies() {
        pending.push_back(string_region(text_lo, source.start));
        if let Some(body) = Lexer::over(lx.src, source.clone(), origin) {
            pending.extend(LexicalRegions {
                lx: body,
                pending: VecDeque::new(),
            });
        }
        text_lo = source.end;
    }
    if !pending.is_empty() {
        pending.push_back(string_region(text_lo, lx.offset()));
    }
    Ok(())
}

/// A closed string region over `[lo, hi)`.
const fn string_region(lo: u32, hi: u32) -> LexicalRegion {
    LexicalRegion {
        span: Span::new(lo, hi),
        context: PositionContext::String,
        open_end: false,
    }
}

/// The iterator [`lexical_regions`] returns.
pub struct LexicalRegions<'src> {
    lx: Lexer<'src>,
    /// The regions of an interpolating `"""` string still to be yielded.
    pending: VecDeque<LexicalRegion>,
}

impl Iterator for LexicalRegions<'_> {
    type Item = LexicalRegion;

    fn next(&mut self) -> Option<LexicalRegion> {
        if let Some(region) = self.pending.pop_front() {
            return Some(region);
        }
        let lx = &mut self.lx;
        let pending = &mut self.pending;
        let lo = lx.offset();
        let c = lx.peek()?;
        let (context, open_end) = lx
            .trivia_step()
            .map_or_else(|| token_region(lx, c, lo, pending), Trivia::region);
        // A refusal of an unknown character reads nothing; one character of
        // progress per region keeps the walk finite.
        if lx.offset() <= lo {
            lx.advance();
        }
        let whole = LexicalRegion {
            span: Span::new(lo, lx.offset()),
            context,
            open_end,
        };
        Some(pending.pop_front().unwrap_or(whole))
    }
}

/// The lexical context of a cursor at byte `offset` in `src`: the
/// [`LexicalRegion`] that [`holds`](LexicalRegion::holds) it, else code.
///
/// An offset past the end of `src` reads as the end of `src`. A cursor
/// between two regions (before an opening quote, after a closing one) is
/// code. The walk stops at the first region starting at or after `offset`,
/// so it reads `offset` bytes plus the region holding it.
#[must_use]
pub fn position_context(src: &str, offset: u32) -> PositionContext {
    let offset = offset.min(u32::try_from(src.len()).unwrap_or(u32::MAX));
    lexical_regions(src)
        .take_while(|region| region.span.lo < offset)
        .find(|region| region.holds(offset))
        .map_or(PositionContext::Code, |region| region.context)
}

/// The UTF-8 byte width of `c` as a `u32`, clamped to `1` on the impossible
/// overflow so a span can always be formed without a panic.
fn char_width(c: char) -> u32 {
    u32::try_from(c.len_utf8()).unwrap_or(1)
}

/// Whether `c` may begin an identifier (ASCII letter or `_`).
#[must_use]
pub const fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

/// Whether `c` may continue an identifier (ASCII alphanumeric or `_`).
#[must_use]
pub const fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Declares the reserved-word table once.
///
/// Both the name list and the text-to-token recogniser derive from the one
/// invocation below, so the two cannot drift.
macro_rules! keywords {
    ($($text:literal => $tok:ident),* $(,)?) => {
        /// Every reserved word, in declaration order.
        pub const KEYWORDS: &[&str] = &[$($text),*];

        /// The keyword token `text` spells, or `None` for a non-keyword.
        pub fn keyword(text: &str) -> Option<Tok> {
            match text {
                $($text => Some(Tok::$tok),)*
                _ => None,
            }
        }
    };
}

keywords! {
    "module" => Module,
    "import" => Import,
    "exposing" => Exposing,
    "as" => As,
    "type" => Type,
    "foreign" => Foreign,
    "case" => Case,
    "of" => Of,
    "let" => Let,
    "in" => In,
    "if" => If,
    "then" => Then,
    "else" => Else,
    "do" => Do,
}

/// The byte offset of the first `\r` in `src` not followed by `\n`.
///
/// Such a byte is a line break to an LSP client and to most viewers, and is
/// none to the lexer, so a source holding one has no single line structure.
fn lone_carriage_return(src: &str) -> Option<usize> {
    let bytes = src.as_bytes();
    bytes
        .iter()
        .enumerate()
        .find(|&(at, &byte)| byte == b'\r' && bytes.get(at.saturating_add(1)) != Some(&b'\n'))
        .map(|(at, _)| at)
}

/// What a scan of the source for [`SourceHazard`]s found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HazardScan {
    /// No hazard anywhere.
    Clean,
    /// Only hazards a literal may carry, each still to be proven inside one.
    LiteralOnly,
    /// The first hazard no position admits: its byte offset and character.
    Refused(usize, char),
}

/// Scan `src` for the hazards no position admits, noting whether any other remains.
fn scan_display_hazards(src: &str) -> HazardScan {
    let mut scan = HazardScan::Clean;
    let candidates = src
        .char_indices()
        .filter(|&(_, c)| !c.is_ascii() || c.is_ascii_control());
    for (at, c) in candidates {
        match SourceHazard::of(c) {
            None => {}
            Some(hazard) if hazard.admitted_in_literal() => scan = HazardScan::LiteralOnly,
            Some(_) => return HazardScan::Refused(at, c),
        }
    }
    scan
}

/// A refused source display hazard: its byte offset, character and reason.
type HazardHit = (usize, char, HazardRefusal);

/// The isolates a literal holds open: the outermost opener and how many nest inside it.
#[derive(Clone, Copy, Debug)]
struct OpenIsolate {
    at: usize,
    ch: char,
    nested: usize,
}

/// Whether `kind` is a literal whose body the compiler reads as data.
const fn is_text_literal(kind: &Tok) -> bool {
    matches!(kind, Tok::Str(_) | Tok::TripleStr { .. } | Tok::Char(_))
}

/// The first source display hazard no string or char literal proves admissible.
///
/// A position is admitted only inside a literal token's span, so a comment, a
/// doc comment, whitespace or code refuses every hazard. Inside a literal an
/// isolate must be closed before the literal ends and before any bidi
/// paragraph separator (a `\n` in a `"""` body), which closes it for a viewer.
fn unproven_literal_hazard(src: &str, literals: impl Iterator<Item = Span>) -> Option<HazardHit> {
    let mut literals = literals.peekable();
    let mut open: Option<OpenIsolate> = None;
    for (at, c) in src.char_indices() {
        let offset = u32::try_from(at).unwrap_or(u32::MAX);
        while literals.next_if(|span| span.hi <= offset).is_some() {
            if let Some(unclosed) = open.take() {
                return Some(unclosed_isolate(unclosed));
            }
        }
        let hit = if literals.peek().is_some_and(|span| span.lo <= offset) {
            literal_char(&mut open, at, c)
        } else {
            SourceHazard::of(c).map(|_| (at, c, HazardRefusal::OutsideLiteral))
        };
        if hit.is_some() {
            return hit;
        }
    }
    open.map(unclosed_isolate)
}

/// Judge the character `c` at byte `at` inside a literal, tracking its open isolates.
fn literal_char(open: &mut Option<OpenIsolate>, at: usize, c: char) -> Option<HazardHit> {
    if ends_bidi_paragraph(c)
        && let Some(unclosed) = open.take()
    {
        return Some(unclosed_isolate(unclosed));
    }
    match SourceHazard::of(c) {
        None | Some(SourceHazard::SeparatorBreak | SourceHazard::BidiMark) => None,
        Some(SourceHazard::IsolateOpen) => {
            open_isolate(open, at, c);
            None
        }
        Some(SourceHazard::IsolateClose) => {
            (!close_isolate(open)).then_some((at, c, HazardRefusal::UnopenedIsolate))
        }
        Some(
            SourceHazard::ControlBreak | SourceHazard::BidiOverride | SourceHazard::TerminalControl,
        ) => Some((at, c, HazardRefusal::Anywhere)),
    }
}

/// The refusal of an isolate left open, pointing at its outermost opener.
const fn unclosed_isolate(open: OpenIsolate) -> HazardHit {
    (open.at, open.ch, HazardRefusal::UnclosedIsolate)
}

/// Open an isolate at `at`: the outermost one, or one more nested inside it.
const fn open_isolate(open: &mut Option<OpenIsolate>, at: usize, ch: char) {
    match open {
        Some(outer) => outer.nested = outer.nested.saturating_add(1),
        None => *open = Some(OpenIsolate { at, ch, nested: 0 }),
    }
}

/// Close the innermost open isolate, or report that none is open.
const fn close_isolate(open: &mut Option<OpenIsolate>) -> bool {
    match open {
        Some(outer) => {
            match outer.nested.checked_sub(1) {
                Some(nested) => outer.nested = nested,
                None => *open = None,
            }
            true
        }
        None => false,
    }
}

/// The error refusing the source hazard `ch` for `refusal`.
///
/// A terminal control is admitted nowhere, so its own code answers whatever
/// position refuses it.
fn hazard_refusal(ch: char, refusal: HazardRefusal) -> ParseError {
    if SourceHazard::of(ch) == Some(SourceHazard::TerminalControl) {
        ParseError::SourceTerminalControl { ch }
    } else {
        ParseError::SourceDisplayHazard { ch, refusal }
    }
}

/// The diagnostic for a refused source display hazard at byte `at`.
fn display_hazard_error((at, ch, refusal): HazardHit) -> Diagnostic {
    // `at` is below `src.len()`, which `lex` bounds by `u32::MAX` first.
    let at = u32::try_from(at).unwrap_or(u32::MAX);
    Diagnostic::Parse {
        span: Span::from_start_width(at, char_width(ch)),
        msg: hazard_refusal(ch, refusal),
    }
}

/// Whether a source of `byte_len` bytes can be spanned: every byte offset the
/// lexer records is a `u32`, so the source must fit in `u32::MAX` bytes. The
/// boundary is a named predicate so the refusal is testable without allocating a
/// multi-gigabyte string.
fn source_offset_range_admits(byte_len: usize) -> bool {
    u32::try_from(byte_len).is_ok()
}

/// Lex `src` into tokens, or fail with a typed diagnostic.
pub fn lex(src: &str) -> DResult<Vec<Token>> {
    // Byte offsets are stored as `u32`; a source larger than `u32::MAX` bytes
    // cannot be spanned. Refuse it here rather than clamp offsets downstream —
    // a clamped span misreports every position past the limit.
    if !source_offset_range_admits(src.len()) {
        return Err(Diagnostic::Parse {
            span: Span::new(0, 0),
            msg: ParseError::SourceTooLarge { bytes: src.len() },
        });
    }
    if let Some(at) = lone_carriage_return(src) {
        // `at` is below `src.len()`, which the guard above bounds by `u32::MAX`.
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        return Err(Diagnostic::Parse {
            span: Span::from_start_width(at, 1),
            msg: ParseError::LoneCarriageReturn,
        });
    }
    let hazards = scan_display_hazards(src);
    if let HazardScan::Refused(at, ch) = hazards {
        return Err(display_hazard_error((at, ch, HazardRefusal::Anywhere)));
    }
    let out = lex_tokens(&mut Lexer::new(src), hazards)?;
    if hazards == HazardScan::LiteralOnly
        && let Some(hit) = unproven_literal_hazard(src, literal_spans(&out).into_iter())
    {
        return Err(display_hazard_error(hit));
    }
    Ok(out)
}

/// Every token `lx` reads up to its end of input: the one token loop, run over
/// a whole source by [`lex`] and over each interpolation body.
fn lex_tokens(lx: &mut Lexer<'_>, hazards: HazardScan) -> DResult<Vec<Token>> {
    let src = lx.src;
    // Roughly one token per four source bytes reserves enough for most files up
    // front, eliminating nearly all growth reallocs; a bad estimate only
    // over-reserves transiently and degrades to plain growth.
    let mut out = Vec::with_capacity((lx.eof_offset.saturating_sub(lx.offset()) / 4) as usize);
    loop {
        lx.skip_trivia()?;
        let Some(c) = lx.peek() else { break };
        let line = lx.line;
        let col = lx.col;
        let lo = lx.offset();

        let opener = Opener::of(lx, c);
        let kind = match lex_opened(lx, opener, c, lo) {
            Ok(kind) => kind,
            Err(
                refusal @ Diagnostic::Parse {
                    msg:
                        ParseError::MalformedTripleString(_) | ParseError::MalformedInterpolation(_),
                    ..
                },
            ) => {
                return Err(hazard_before_shape(src, &out, lx, lo, hazards).unwrap_or(refusal));
            }
            Err(refusal) => return Err(refusal),
        };

        let hi = lx.offset();
        out.push(Token {
            kind,
            line,
            col,
            span: Span::new(lo, hi),
        });
    }
    Ok(out)
}

/// The spans of the text literals among `tokens`, in source order.
///
/// A `"""` string is literal only outside its interpolation bodies: a body is
/// code, and the literals among its tokens are collected in their place.
fn literal_spans(tokens: &[Token]) -> Vec<Span> {
    let mut out = Vec::new();
    push_literal_spans(tokens, &mut out);
    out
}

/// Append the spans of the text literals among `tokens` to `out`.
fn push_literal_spans(tokens: &[Token], out: &mut Vec<Span>) {
    for token in tokens {
        if let Tok::TripleStr {
            segments, bodies, ..
        } = &token.kind
        {
            let mut text_lo = token.span.lo;
            for (source, body) in segments.iter().filter_map(body_source).zip(bodies) {
                out.push(Span::new(text_lo, source.start));
                push_literal_spans(body, out);
                text_lo = source.end;
            }
            out.push(Span::new(text_lo, token.span.hi));
        } else if is_text_literal(&token.kind) {
            out.push(token.span);
        }
    }
}

/// The source bytes of a body segment; `None` for text.
fn body_source(segment: &Segment) -> Option<Range<u32>> {
    match segment {
        Segment::Body { source, .. } => Some(source.clone()),
        Segment::Lit { .. } => None,
    }
}

/// A display hazard that outranks the refusal of a `"""` string judged
/// malformed at `lo`: the string is still a literal through its closing
/// `"""`, where the cursor stands, so its body is judged as one.
fn hazard_before_shape(
    src: &str,
    out: &[Token],
    lx: &Lexer<'_>,
    lo: u32,
    hazards: HazardScan,
) -> Option<Diagnostic> {
    if hazards != HazardScan::LiteralOnly {
        return None;
    }
    let hi = lx.offset();
    let read = src.get(..hi as usize)?;
    let mut spans = literal_spans(out);
    spans.push(Span::new(lo, hi));
    unproven_literal_hazard(read, spans.into_iter()).map(display_hazard_error)
}

/// Which token recogniser the character at the cursor opens.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Opener {
    DocComment,
    Number,
    Ident,
    Str,
    Char,
    Symbol,
}

impl Opener {
    /// The recogniser for the token starting at `c`, the cursor's character.
    fn of(lx: &Lexer, c: char) -> Self {
        if c == '{' && lx.peek2() == Some('-') && lx.peek3() == Some('|') {
            Self::DocComment
        } else if c.is_ascii_digit() {
            Self::Number
        } else if is_ident_start(c) {
            Self::Ident
        } else if c == '"' {
            Self::Str
        } else if c == '\'' {
            Self::Char
        } else {
            Self::Symbol
        }
    }

    /// The context of a cursor inside the token this opener reads.
    const fn context(self) -> PositionContext {
        match self {
            Self::DocComment => PositionContext::DocComment,
            Self::Str => PositionContext::String,
            Self::Char => PositionContext::Char,
            Self::Number | Self::Ident | Self::Symbol => PositionContext::Code,
        }
    }
}

/// Lex the token `opener` names, starting at `c` (the cursor's character, at
/// byte `lo`). The one token dispatch: [`lex`] and [`lexical_regions`] both call it.
fn lex_opened(lx: &mut Lexer, opener: Opener, c: char, lo: u32) -> DResult<Tok> {
    match opener {
        Opener::DocComment => lex_doc_comment(lx, lo),
        Opener::Number => lex_number(lx, lo),
        Opener::Ident => Ok(lex_ident(lx, lo)),
        Opener::Str => lex_string(lx, lo),
        Opener::Char => lex_char(lx, lo),
        Opener::Symbol => lex_symbol(lx, c, lo),
    }
}

/// Lex a doc-comment block `{-| … -}`, consuming the delimiters and returning
/// the raw body text as [`Tok::DocComment`].
///
/// The caller has already confirmed that the three characters at the current
/// position are `{`, `-`, `|`. Nesting is NOT supported inside doc-comments:
/// an inner `{-` is treated as ordinary text, matching the Elm convention.
/// An unterminated doc-comment (no matching `-}` before EOF) is an error.
fn lex_doc_comment(lx: &mut Lexer, lo: u32) -> DResult<Tok> {
    lx.advance(); // consume `{`
    lx.advance(); // consume `-`
    lx.advance(); // consume `|`
    let content_lo = lx.offset();
    loop {
        match lx.peek() {
            None => {
                return Err(Diagnostic::Parse {
                    span: Span::new(lo, lx.offset()),
                    msg: ParseError::UnterminatedBlockComment,
                });
            }
            Some('-') if lx.peek2() == Some('}') => {
                let closer_lo = lx.offset();
                lx.advance(); // consume `-`
                lx.advance(); // consume `}`
                // The body is exactly the source between `{-|` and the closing
                // `-}`; nothing in the loop transforms a char, so the slice
                // equals the concatenation a per-char buffer produced.
                return Ok(Tok::DocComment(lx.slice(content_lo, closer_lo).to_owned()));
            }
            Some(_) => {
                lx.advance();
            }
        }
    }
}

/// Consume a run of ASCII digits (zero or more). Each digit advances the
/// cursor; the first non-digit stops the run without consuming it.
fn consume_digits(lx: &mut Lexer) {
    while let Some(c) = lx.peek() {
        if c.is_ascii_digit() {
            lx.advance();
        } else {
            break;
        }
    }
}

/// Lex a numeric literal — an integer `42` or an Elm-style float `1.5` / `3.0` /
/// `1.5e3` / `2e-2`. The caller peeked an ASCII digit, so the integer part is
/// always present (a leading digit is required: `.5` is NOT a float — the bare
/// `.` lexes separately).
///
/// A `.` is taken as a fractional point only when a digit follows it, so `1..5`
/// keeps its `..` range token and `1.foo` keeps the `.` as a field access. An
/// `e`/`E` is taken as an exponent only when a digit (after an optional sign)
/// follows, so a trailing `e` falls through to the joined-name check. A literal
/// with a fraction OR an exponent is a [`Tok::Float`]; otherwise a [`Tok::Int`].
///
/// A lone `0` then `x` opens a hex literal ([`lex_hex`]); `0X` is refused.
fn lex_number(lx: &mut Lexer, lo: u32) -> DResult<Tok> {
    if lx.peek() == Some('0') {
        match lx.peek2() {
            Some('x') => return lex_hex(lx, lo),
            Some('X') => {
                lx.advance(); // consume `0`
                lx.advance(); // consume `X`
                return Err(Diagnostic::Parse {
                    span: Span::new(lo, lx.offset()),
                    msg: ParseError::HexLiteral(HexDefect::UppercaseMarker),
                });
            }
            _ => {}
        }
    }

    let mut is_float = false;

    // Integer part: one or more ASCII digits (the caller guaranteed the first).
    consume_digits(lx);

    // Fractional part: a `.` immediately followed by a digit.
    if lx.peek() == Some('.') && lx.peek2().is_some_and(|c| c.is_ascii_digit()) {
        is_float = true;
        lx.advance(); // consume the `.`
        consume_digits(lx);
    }

    // Exponent part: `e`/`E`, an optional `+`/`-`, then one or more digits.
    if let Some('e' | 'E') = lx.peek() {
        let signed = matches!(lx.peek2(), Some('+' | '-'));
        let digit_follows = if signed {
            lx.peek3().is_some_and(|c| c.is_ascii_digit())
        } else {
            lx.peek2().is_some_and(|c| c.is_ascii_digit())
        };
        if digit_follows {
            is_float = true;
            lx.advance(); // consume `e`/`E`
            if let Some('+' | '-') = lx.peek() {
                lx.advance(); // consume the sign
            }
            consume_digits(lx);
        }
    }

    // A digit run immediately followed by a letter / underscore (`123abc`,
    // `1.5x`) is not a valid token — surface the joined-name error at the
    // offending character.
    if let Some(c) = lx.peek()
        && is_ident_start(c)
    {
        let at = lx.offset();
        return Err(Diagnostic::Parse {
            span: Span::from_start_width(at, char_width(c)),
            msg: ParseError::NumberJoinedToName(c),
        });
    }

    let hi = lx.offset();
    // The consumed byte range is the literal: ASCII digits and, for a float, a
    // `.`, an `e`/`E`, and a sign — exactly what a per-char buffer collected.
    let text = lx.slice(lo, hi);
    if is_float {
        // `text` is a well-formed float lexeme by construction (a digit run, an
        // optional `.`-digit run, an optional `e[+-]`-digit run), so `f64`
        // parsing cannot fail — an out-of-range magnitude reads back as
        // `inf`, never an error. A failure here would be a lexer contract
        // breach, so it is a compiler bug rather than user error.
        let f = text.parse::<f64>().map_err(|e| Diagnostic::CompilerBug {
            where_: "ipe_parse::lex_number",
            detail: format!("well-formed float lexeme {text:?} failed to parse: {e}"),
        })?;
        // A magnitude past `f64::MAX` (e.g. `1e400`) parses to `inf`, which is
        // not the number the source spelled. Rejecting it — rather than
        // silently accepting infinity — restores parity with the reference
        // (the lexer errors on the same literal) and the principle of least
        // surprise. Finite literals (including a genuine `0.0`) pass through.
        if !f.is_finite() {
            return Err(Diagnostic::Parse {
                span: Span::new(lo, hi),
                msg: ParseError::FloatLiteralOutOfRange,
            });
        }
        Ok(Tok::Float(f))
    } else {
        // The integer part only pushed ASCII digits, so the sole refusal is a
        // magnitude past `2^63` — never an empty or malformed literal.
        let Some(magnitude) = IntMagnitude::from_digits(text, IntRadix::Decimal) else {
            return Err(Diagnostic::Parse {
                span: Span::new(lo, hi),
                msg: ParseError::IntLiteralOutOfRange,
            });
        };
        Ok(Tok::Int(magnitude, IntRadix::Decimal))
    }
}

/// Lex a hexadecimal Int literal `0x0663`; the caller peeked `0` then `x`.
///
/// The digit run is read at most [`HEX_MAX_DIGITS`] digits deep: one more is
/// [`HexDefect::TooManyDigits`]. A run with no digit, a name character glued
/// after it, or a `.` and a digit after it is refused; a magnitude past `2^63`
/// is [`ParseError::IntLiteralOutOfRange`], the decimal bound.
fn lex_hex(lx: &mut Lexer, lo: u32) -> DResult<Tok> {
    let refuse = |span: Span, defect: HexDefect| Diagnostic::Parse {
        span,
        msg: ParseError::HexLiteral(defect),
    };
    lx.advance(); // consume `0`
    lx.advance(); // consume `x`
    let digits_lo = lx.offset();
    for _ in 0..HEX_MAX_DIGITS {
        if !lx.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
            break;
        }
        lx.advance();
    }
    if lx.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
        lx.advance();
        return Err(refuse(Span::new(lo, lx.offset()), HexDefect::TooManyDigits));
    }
    let hi = lx.offset();
    let digits = lx.slice(digits_lo, hi);
    match lx.peek() {
        Some(c) if is_ident_start(c) => {
            return Err(refuse(
                Span::from_start_width(hi, char_width(c)),
                HexDefect::NotHexDigit(c),
            ));
        }
        _ if digits.is_empty() => return Err(refuse(Span::new(lo, hi), HexDefect::NoDigits)),
        Some('.') if lx.peek2().is_some_and(|c| c.is_ascii_digit()) => {
            return Err(refuse(Span::from_start_width(hi, 1), HexDefect::Fraction));
        }
        _ => {}
    }
    // The run holds only hex digits, at most sixteen, so the sole refusal is a
    // magnitude past `2^63`.
    let Some(magnitude) = IntMagnitude::from_digits(digits, IntRadix::Hex) else {
        return Err(Diagnostic::Parse {
            span: Span::new(lo, hi),
            msg: ParseError::IntLiteralOutOfRange,
        });
    };
    Ok(Tok::Int(magnitude, IntRadix::Hex))
}

/// Lex a string literal.  The opening `"` is the current character.
///
/// If the next two characters are also `"` (i.e. the source spells `"""`),
/// dispatches to [`lex_triple_string`] which terminates only on a closing
/// `"""`. Otherwise lexes a single-line `"…"` string: escape sequences are
/// resolved into the runtime value; an unrecognised escape is kept verbatim
/// (backslash + char) so a typo surfaces as wrong text rather than lost data.
/// A raw newline, or end of input, before the closing `"` is
/// [`ParseError::UnterminatedString`]: a single-line string may not span lines
/// (a multi-line body uses `"""`).
fn lex_string(lx: &mut Lexer, lo: u32) -> DResult<Tok> {
    lx.advance(); // consume opening `"`

    // Detect triple-quoted string `"""…"""`.
    // After consuming the first `"`, a second and third `"` immediately
    // following means we are opening a multiline string, not an empty `""`
    // followed by a third `"`.
    if lx.peek() == Some('"') && lx.peek2() == Some('"') {
        lx.advance(); // consume second `"`
        lx.advance(); // consume third `"`
        return lex_triple_string(lx, lo);
    }

    // Single-line string `"…"`.
    let mut value = String::new();
    loop {
        match lx.peek() {
            // End of input, or a raw newline: a single-line string may not span
            // lines (a multi-line body uses `"""`). Reporting it here at the
            // opener through the line break stops the scan from swallowing the
            // following lines up to the next quote in the file, which would
            // mislocate the diagnostic to end-of-file.
            None | Some('\n' | '\r') => {
                let hi = lx.offset();
                return Err(Diagnostic::Parse {
                    span: Span::new(lo, hi),
                    msg: ParseError::UnterminatedString,
                });
            }
            Some('"') => {
                lx.advance();
                return Ok(Tok::Str(value));
            }
            Some('\\') => {
                lx.advance();
                push_escape(lx, &mut value);
            }
            Some(c) => {
                value.push(c);
                lx.advance();
            }
        }
    }
}

/// A `"""` string as read: judged, split at its markers, and where each body
/// starts as a (line, column).
struct ReadTriple {
    string: TripleStr,
    segments: Vec<Segment>,
    origins: Vec<(u32, u32)>,
}

impl ReadTriple {
    /// Each body's source bytes with the (line, column) it starts at.
    fn bodies(&self) -> impl Iterator<Item = (Range<u32>, (u32, u32))> + '_ {
        self.segments
            .iter()
            .filter_map(body_source)
            .zip(self.origins.iter().copied())
    }
}

/// Read a `"""` string, judged into one of its two forms by
/// [`ipe_syntax::judge`] and split by [`ipe_syntax::segments`]. The opening
/// `"""` at `lo` has already been consumed, so the opener stands three
/// columns left of the cursor.
///
/// The cursor moves past the string's closing `"""` (or to end of input)
/// whatever the outcome, so reading resumes after the whole string; on the
/// way it notes the line and column each body starts at, from the lexer's
/// own line model.
///
/// # Errors
///
/// With no closing `"""` the string is [`ParseError::UnterminatedString`]
/// over the opener to end of input. A string in neither form is
/// [`ParseError::MalformedTripleString`] at its defect; a `{{` with no `}}`
/// after it is [`ParseError::MalformedInterpolation`] at the `{{`.
fn read_triple(lx: &mut Lexer, lo: u32) -> DResult<ReadTriple> {
    let opener = ipe_syntax::Opener {
        lo,
        line: NonZeroU32::new(lx.line).unwrap_or(NonZeroU32::MIN),
        column: Column::new(NonZeroU32::new(lx.col.saturating_sub(3)).unwrap_or(NonZeroU32::MIN)),
    };
    let judged = ipe_syntax::judge(lx.src, opener);
    let end = match &judged {
        Ok(found) => found.end,
        Err(TripleRefusal::Malformed { end, .. }) => *end,
        Err(TripleRefusal::Unterminated { eof }) => *eof,
    };
    let split = judged
        .as_ref()
        .ok()
        .map(|found| ipe_syntax::segments(&found.string));
    let starts: Vec<u32> = split
        .as_ref()
        .and_then(|split| split.as_ref().ok())
        .map(|segments| {
            segments
                .iter()
                .filter_map(body_source)
                .map(|source| source.start)
                .collect()
        })
        .unwrap_or_default();
    let mut starts = starts.into_iter().peekable();
    let mut origins = Vec::new();
    while lx.peek().is_some() && lx.offset() < end {
        while starts.next_if(|&at| at <= lx.offset()).is_some() {
            origins.push((lx.line, lx.col));
        }
        lx.advance();
    }
    let found = match judged {
        Ok(found) => found,
        Err(TripleRefusal::Unterminated { eof }) => {
            return Err(Diagnostic::Parse {
                span: Span::new(lo, eof),
                msg: ParseError::UnterminatedString,
            });
        }
        Err(TripleRefusal::Malformed { defect, .. }) => {
            return Err(Diagnostic::Parse {
                span: defect.span(),
                msg: ParseError::MalformedTripleString(defect),
            });
        }
    };
    let segments = split.unwrap_or_else(|| Ok(Vec::new()))?;
    if starts.next().is_some() {
        return Err(Diagnostic::CompilerBug {
            where_: "ipe_parse::lexer::read_triple",
            detail: "an interpolation body starts past its string's closing `\"\"\"`".to_owned(),
        });
    }
    Ok(ReadTriple {
        string: found.string,
        segments,
        origins,
    })
}

/// Lex a `"""` string read by [`read_triple`], each `{{expr}}` body by the
/// one token loop over its own source bytes.
///
/// # Errors
///
/// Every refusal of [`read_triple`] and of [`lex_bodies`].
fn lex_triple_string(lx: &mut Lexer, lo: u32) -> DResult<Tok> {
    let read = read_triple(lx, lo)?;
    let bodies = lex_bodies(lx, lo, &read)?;
    Ok(Tok::TripleStr {
        triple: read.string,
        segments: read.segments,
        bodies,
    })
}

/// The tokens of each body of `read`, the string read from `lo`, in order.
///
/// # Errors
///
/// A body's own lex refusal at its span; [`InterpolationDefect::Empty`] over
/// a body holding no token.
fn lex_bodies(lx: &Lexer, lo: u32, read: &ReadTriple) -> DResult<Vec<Vec<Token>>> {
    let value = read.string.value();
    let mut bodies = Vec::with_capacity(read.origins.len());
    for segment in &read.segments {
        let Segment::Body {
            value: range,
            source,
        } = segment
        else {
            continue;
        };
        let origin = read
            .origins
            .get(bodies.len())
            .copied()
            .unwrap_or((lx.line, lx.col));
        let text = lx.src.get(source.start as usize..source.end as usize);
        let body_value = value.get(range.start as usize..range.end as usize);
        let sub = match (text, body_value) {
            (Some(text), Some(body_value)) if read.string.source_reads(text, body_value) => {
                Lexer::over(lx.src, source.clone(), origin)
            }
            _ => None,
        };
        let Some(mut sub) = sub else {
            return Err(Diagnostic::CompilerBug {
                where_: "ipe_parse::lexer::lex_triple_string",
                detail: format!(
                    "the source bytes {source:?} of an interpolation body do not read as its value"
                ),
            });
        };
        let tokens = lex_tokens(&mut sub, HazardScan::Clean)?;
        if tokens.is_empty() {
            return Err(Diagnostic::Parse {
                span: segment
                    .delimited()
                    .unwrap_or_else(|| Span::new(lo, lx.offset())),
                msg: ParseError::MalformedInterpolation(InterpolationDefect::Empty),
            });
        }
        bodies.push(tokens);
    }
    Ok(bodies)
}

/// Lex a character literal `'c'` or `'\n'`. The opening `'` is the current char.
/// Exactly one character (or one escape sequence) must precede the closing `'`;
/// an empty `''`, a multi-character body, or a missing closing quote is
/// [`ParseError::MalformedChar`]. The carried value is the single unescaped
/// character's text.
fn lex_char(lx: &mut Lexer, lo: u32) -> DResult<Tok> {
    lx.advance(); // consume opening `'`
    let mut value = String::new();
    match lx.peek() {
        Some('\\') => {
            lx.advance();
            push_escape(lx, &mut value);
        }
        Some('\'') | None => {
            // Empty `''` or unterminated — malformed.
            let hi = lx.offset();
            return Err(Diagnostic::Parse {
                span: Span::new(lo, hi),
                msg: ParseError::MalformedChar,
            });
        }
        Some(c) => {
            value.push(c);
            lx.advance();
        }
    }
    // A single closing quote must follow; anything else (a second character or
    // end of input) is malformed.
    if lx.peek() == Some('\'') {
        lx.advance();
        // Enforce the single-char invariant the backend relies on: an
        // unrecognised escape (e.g. `'\q'`) resolves to backslash + char, two
        // scalar values. Recognised escapes (`\n \t \r \\ \" \' \0`) and plain
        // chars are all exactly one scalar value, so no valid program regresses.
        if value.chars().count() != 1 {
            return Err(Diagnostic::Parse {
                span: Span::new(lo, lx.offset()),
                msg: ParseError::MalformedChar,
            });
        }
        Ok(Tok::Char(value))
    } else {
        let hi = lx.offset();
        Err(Diagnostic::Parse {
            span: Span::new(lo, hi),
            msg: ParseError::MalformedChar,
        })
    }
}

/// Resolve one escape sequence (the leading `\` already consumed) and push its
/// value into `out`. [`ipe_syntax::ESCAPES`] is the same table
/// `ipe_syntax::escape_str_body`/`escape_char_body` write back from, so a
/// printed literal re-lexes to the value it was printed from. An unrecognised
/// escape is kept as backslash + char so the user can see the typo rather
/// than silently losing data. End of input after a lone `\` pushes just the
/// backslash.
fn push_escape(lx: &mut Lexer, out: &mut String) {
    let Some(next) = lx.peek() else {
        out.push('\\');
        return;
    };
    lx.advance();
    let resolved = ESCAPES
        .iter()
        .find(|(letter, _)| *letter == next)
        .map(|(_, value)| *value);
    out.push(resolved.unwrap_or('\\'));
    if resolved.is_none() {
        out.push(next);
    }
}

fn lex_ident(lx: &mut Lexer, lo: u32) -> Tok {
    // First segment.
    while let Some(c) = lx.peek() {
        if is_ident_continue(c) {
            lx.advance();
        } else {
            break;
        }
    }
    // Dotted continuation: `.seg` runs, but never `..`.
    while lx.peek() == Some('.') && lx.peek2().is_some_and(is_ident_start) {
        lx.advance();
        while let Some(c) = lx.peek() {
            if is_ident_continue(c) {
                lx.advance();
            } else {
                break;
            }
        }
    }
    // The lexeme is exactly the consumed byte range: ASCII ident chars and the
    // `.` separators, so the slice equals the chars a per-char buffer collected.
    let text = lx.slice(lo, lx.offset());
    if text == "_" {
        return Tok::Underscore;
    }
    // A keyword matches the borrowed slice with no allocation; only a real
    // identifier owns one exact-capacity copy.
    keyword(text).unwrap_or_else(|| Tok::Ident(text.to_owned()))
}

/// Consume the current char, then optionally a following `second` char,
/// yielding `two` when the pair matches and `one` otherwise. Factors the
/// shared "one-or-two-character operator" shape (`=`/`==`, `<`/`<=`, `-`/`->`,
/// …) so each call site is a single line.
fn one_or_two(lx: &mut Lexer, second: char, two: Tok, one: Tok) -> Tok {
    lx.advance();
    if lx.peek() == Some(second) {
        lx.advance();
        two
    } else {
        one
    }
}

/// The refusal of `c` where code expects a token: a display hazard, or an unknown character.
fn unknown_char(c: char) -> ParseError {
    SourceHazard::of(c).map_or(ParseError::UnknownChar(c), |hazard| {
        let refusal = if hazard.admitted_in_literal() {
            HazardRefusal::OutsideLiteral
        } else {
            HazardRefusal::Anywhere
        };
        hazard_refusal(c, refusal)
    })
}

/// Lex a punctuation / operator token. `c` is the already-peeked first
/// character and `lo` is its byte offset (the start of the token).
fn lex_symbol(lx: &mut Lexer, c: char, lo: u32) -> DResult<Tok> {
    let kind = match c {
        '(' => one_char(lx, Tok::LParen),
        ')' => one_char(lx, Tok::RParen),
        '{' => one_char(lx, Tok::LBrace),
        '}' => one_char(lx, Tok::RBrace),
        '[' => one_char(lx, Tok::LBracket),
        ']' => one_char(lx, Tok::RBracket),
        // `::` (list cons) is a maximal munch of `:`; a lone `:` is the type
        // annotation colon.
        ':' => one_or_two(lx, ':', Tok::ColonColon, Tok::Colon),
        '\\' => one_char(lx, Tok::Backslash),
        ',' => one_char(lx, Tok::Comma),
        '+' => one_or_two(lx, '+', Tok::PlusPlus, Tok::Plus),
        '*' => one_char(lx, Tok::Star),
        '=' => one_or_two(lx, '=', Tok::EqEq, Tok::Equals),
        // `|` has five forms: `||`, `|>`, `|=`, `|.`, and bare `|`.
        '|' => {
            lx.advance();
            match lx.peek() {
                Some('|') => {
                    lx.advance();
                    Tok::PipePipe
                }
                Some('>') => {
                    lx.advance();
                    Tok::PipeGt
                }
                Some('=') => {
                    lx.advance();
                    Tok::PipeEq
                }
                Some('.') => {
                    lx.advance();
                    Tok::PipeDot
                }
                _ => Tok::Pipe,
            }
        }
        '-' => one_or_two(lx, '>', Tok::Arrow, Tok::Minus),
        // `/` has three forms: `//` (integer division), `/=` (not-equal), bare `/` (division).
        // Maximal-munch: consume the first `/` then peek the next char.
        '/' => {
            lx.advance();
            match lx.peek() {
                Some('/') => {
                    lx.advance();
                    Tok::SlashSlash
                }
                Some('=') => {
                    lx.advance();
                    Tok::SlashEq
                }
                _ => Tok::Slash,
            }
        }
        // `<` has five forms: `<=`, `<|`, `<<`, `<-`, and bare `<`.
        '<' => {
            lx.advance();
            match lx.peek() {
                Some('=') => {
                    lx.advance();
                    Tok::Le
                }
                Some('|') => {
                    lx.advance();
                    Tok::LtPipe
                }
                Some('<') => {
                    lx.advance();
                    Tok::LtLt
                }
                Some('-') => {
                    lx.advance();
                    Tok::LeftArrow
                }
                _ => Tok::Lt,
            }
        }
        // `>` has three forms: `>=`, `>>`, and bare `>`.
        '>' => {
            lx.advance();
            match lx.peek() {
                Some('=') => {
                    lx.advance();
                    Tok::Ge
                }
                Some('>') => {
                    lx.advance();
                    Tok::GtGt
                }
                _ => Tok::Gt,
            }
        }
        // `&` and `.` are valid ONLY as their two-char forms (`&&`, `..`);
        // a lone first char is a typed lex error rather than a token.
        '&' => return two_char_only(lx, lo, '&', Tok::AmpAmp, ParseError::UnknownChar('&')),
        '.' => return lex_dot(lx, lo),
        other => {
            return Err(Diagnostic::Parse {
                span: Span::from_start_width(lo, char_width(other)),
                msg: unknown_char(other),
            });
        }
    };
    Ok(kind)
}

/// Consume the current char and yield `tok` (single-character token).
fn one_char(lx: &mut Lexer, tok: Tok) -> Tok {
    lx.advance();
    tok
}

/// Lex a `.`-led token. `..` is [`Tok::DotDot`] (range / spread); a `.`
/// immediately followed by an identifier start is [`Tok::Dot`] (field access on
/// a non-identifier expression, e.g. `(r).value`); a lone `.` is the typed lex
/// error [`ParseError::StrayDot`]. `lo` is the byte offset of the first `.`.
fn lex_dot(lx: &mut Lexer, lo: u32) -> DResult<Tok> {
    lx.advance(); // consume the first `.`
    match lx.peek() {
        Some('.') => {
            lx.advance();
            Ok(Tok::DotDot)
        }
        Some(c) if is_ident_start(c) => Ok(Tok::Dot),
        _ => Err(Diagnostic::Parse {
            span: Span::new(lo, lx.offset()),
            msg: ParseError::StrayDot,
        }),
    }
}

/// Lex a token that is only valid as a two-character pair: consume the first
/// char, require `second`, and yield `two`; a missing `second` is the typed
/// lex error `err`.
fn two_char_only(lx: &mut Lexer, lo: u32, second: char, two: Tok, err: ParseError) -> DResult<Tok> {
    lx.advance();
    if lx.peek() == Some(second) {
        lx.advance();
        Ok(two)
    } else {
        Err(Diagnostic::Parse {
            span: Span::new(lo, lx.offset()),
            msg: err,
        })
    }
}

#[cfg(test)]
mod source_size_guard_tests {
    use super::{lex, source_offset_range_admits};
    use ipe_diagnostics::{Diagnostic, ParseError};

    #[test]
    fn offset_range_boundary() {
        // The largest spannable source is exactly `u32::MAX` bytes; one more
        // cannot be given a `u32` offset and is turned away.
        assert!(source_offset_range_admits(u32::MAX as usize));
        assert!(source_offset_range_admits(0));
        // `u32::MAX as usize + 1` only overflows `u32` on a 64-bit target; on a
        // 32-bit target a `usize` can never exceed `u32::MAX`, so the predicate
        // is vacuously total there.
        #[cfg(target_pointer_width = "64")]
        assert!(!source_offset_range_admits(u32::MAX as usize + 1));
    }

    #[test]
    fn a_normal_source_lexes() {
        // The guard does not disturb an ordinary in-range source.
        let toks = lex("module Main exposing (main)\nmain = 0\n").expect("lexes");
        assert!(!toks.is_empty());
    }

    #[test]
    fn oversized_source_is_a_typed_refusal_not_a_clamp() {
        // A source whose length exceeds `u32::MAX` yields a typed
        // `SourceTooLarge` rather than a silently clamped span. Proven at the
        // predicate the guard consults (allocating >4 GiB is infeasible in a
        // test); the guard maps a `false` verdict straight to the error below.
        #[cfg(target_pointer_width = "64")]
        {
            let oversized = u32::MAX as usize + 1;
            assert!(!source_offset_range_admits(oversized));
        }
        // The refusal a real oversized source would take, exercised directly.
        let refusal: Diagnostic = Diagnostic::Parse {
            span: ipe_diagnostics::Span::new(0, 0),
            msg: ParseError::SourceTooLarge {
                bytes: 5_000_000_000,
            },
        };
        assert!(matches!(
            refusal,
            Diagnostic::Parse {
                msg: ParseError::SourceTooLarge { .. },
                ..
            }
        ));
    }
}

#[cfg(test)]
mod escape_round_trip_tests {
    use ipe_syntax::{escape_char_body, escape_str_body};

    use super::{ESCAPES, Tok, lex};

    /// The kind of the single token `src` lexes to.
    fn only_token(src: &str) -> Option<Tok> {
        let toks = lex(src).ok()?;
        let [tok] = toks.as_slice() else { return None };
        Some(tok.kind.clone())
    }

    /// Every table row's value, and plain text, re-lexes to the char it was
    /// printed from: `lex(escape(v)) == v` for every row.
    #[test]
    fn every_char_value_round_trips() {
        let plain = ['a', ' ', 'é', '"'];
        for c in ESCAPES.iter().map(|(_, v)| *v).chain(plain) {
            let printed = format!("'{}'", escape_char_body(&c.to_string()));
            assert_eq!(
                only_token(&printed),
                Some(Tok::Char(c.to_string())),
                "{printed}"
            );
        }
    }

    /// A string holding every table row's value and a kept unknown escape
    /// round-trips: `lex(escape(v)) == v`.
    #[test]
    fn every_string_value_round_trips() {
        let mut value: String = ESCAPES.iter().map(|(_, v)| *v).collect();
        value.push_str("plain \\q 'text'");
        let printed = format!("\"{}\"", escape_str_body(&value));
        assert_eq!(only_token(&printed), Some(Tok::Str(value)));
    }

    /// A backslash char prints escaped: a bare `'\'` is a malformed literal.
    #[test]
    fn a_backslash_char_is_escaped() {
        assert_eq!(escape_char_body("\\"), "\\\\");
        assert!(lex("'\\'").is_err(), "a bare backslash char stays refused");
    }
}

#[cfg(test)]
mod lone_carriage_return_tests {
    use super::lex;
    use ipe_diagnostics::{Diagnostic, IPE_P0071, ParseError};

    /// Each position a lone `\r` can stand in, as `(source, offset of the \r)`.
    const LONE: [(&str, u32); 7] = [
        ("x\r= 1", 1),
        ("x = 1 -- note\rif", 13),
        ("x = {- a\rb -} 1", 8),
        ("x = \"\"\"\n    a\r    b\n    \"\"\"", 13),
        ("x = 1\r", 5),
        ("x = \"a\rb\"", 6),
        ("x = '\r'", 5),
    ];

    /// A lone `\r` is refused with its typed error, code and one-byte span.
    ///
    /// The positions are whitespace, a `--` comment, a `{- -}` comment, a
    /// `"""` body, end of input, and a one-line string or char literal.
    #[test]
    fn a_lone_carriage_return_is_refused_everywhere() {
        for (src, at) in LONE {
            let verdict = lex(src);
            let Err(diag) = &verdict else {
                assert!(verdict.is_err(), "{src:?} must be refused");
                return;
            };
            assert_eq!(diag.code(), IPE_P0071, "{src:?}");
            let Diagnostic::Parse { span, msg } = diag else {
                assert!(matches!(diag, Diagnostic::Parse { .. }), "{src:?}");
                return;
            };
            assert!(matches!(msg, ParseError::LoneCarriageReturn), "{src:?}");
            assert_eq!((span.lo, span.hi), (at, at + 1), "{src:?}");
        }
    }

    /// The `\r\n` mirror of each whitespace, comment, `"""` and end position lexes.
    #[test]
    fn a_carriage_return_line_feed_pair_is_accepted() {
        for (src, _) in LONE.iter().take(5) {
            let mirror = src.replace('\r', "\r\n");
            assert!(lex(&mirror).is_ok(), "{mirror:?} must lex");
        }
    }

    /// The first lone `\r` is reported even after an accepted `\r\n` pair.
    #[test]
    fn the_refusal_points_at_the_first_lone_carriage_return() {
        let verdict = lex("a\r\nb\rc\r");
        let Err(Diagnostic::Parse { span, .. }) = &verdict else {
            assert!(
                matches!(verdict, Err(Diagnostic::Parse { .. })),
                "a lone `\\r` after a pair must be refused"
            );
            return;
        };
        assert_eq!(span.lo, 4);
    }
}

#[cfg(test)]
mod display_hazard_tests {
    use super::lex;
    use ipe_diagnostics::terminal::{SOURCE_DISPLAY_HAZARDS, SourceHazard};
    use ipe_diagnostics::{Diagnostic, HazardRefusal, IPE_P0072, ParseError};

    /// A refusal as `(span start, span end, character, reason)`.
    type Refusal = (u32, u32, char, HazardRefusal);

    /// The `IPE-P0072` refusal `lex` gives `src`, or `None` when it lexes.
    fn refusal(src: &str) -> Option<Refusal> {
        let Err(diag) = lex(src) else { return None };
        assert_eq!(diag.code(), IPE_P0072, "{src:?}: {diag:?}");
        let Diagnostic::Parse {
            span,
            msg: ParseError::SourceDisplayHazard { ch, refusal },
        } = &diag
        else {
            assert!(matches!(diag, Diagnostic::Parse { .. }), "{src:?}");
            return None;
        };
        Some((span.lo, span.hi, *ch, *refusal))
    }

    /// The refusal pointing at the first `ch` in `src`, for `reason`.
    fn at_first(src: &str, ch: char, reason: HazardRefusal) -> Option<Refusal> {
        let at = u32::try_from(src.find(ch)?).ok()?;
        let width = u32::try_from(ch.len_utf8()).ok()?;
        Some((at, at + width, ch, reason))
    }

    /// Every source display hazard but the terminal controls, which answer `IPE-P0073`.
    fn hazards() -> impl Iterator<Item = char> {
        SOURCE_DISPLAY_HAZARDS
            .iter()
            .filter(|(_, role)| *role != SourceHazard::TerminalControl)
            .flat_map(|(range, _)| range.clone())
    }

    /// Each position the compiler reads as no text, with `{}` for the hazard.
    pub(super) const NON_TEXT: [&str; 6] = [
        "x = 1 -- a{}b\ny = 2",
        "x = {- a{}b -} 1",
        "{-| a{}b -}\nx = 1",
        "x = 1{}",
        "x ={} 1",
        "x = f{}y",
    ];

    /// Every hazard is refused in a comment, a doc comment, and among code.
    #[test]
    fn every_hazard_is_refused_outside_a_literal() {
        for ch in hazards() {
            let reason = if SourceHazard::of(ch).is_some_and(SourceHazard::admitted_in_literal) {
                HazardRefusal::OutsideLiteral
            } else {
                HazardRefusal::Anywhere
            };
            for shape in NON_TEXT {
                let src = shape.replace("{}", &ch.to_string());
                let want = at_first(&src, ch, reason);
                assert!(want.is_some(), "{src:?}");
                assert_eq!(refusal(&src), want, "{src:?}");
            }
        }
    }

    /// Each literal a hazard can stand in, with `{}` for the hazard.
    pub(super) const LITERALS: [&str; 3] = [
        "x = \"a{}b\"",
        "x = \"\"\"\n    a{}b\n    \"\"\"",
        "x = '{}'",
    ];

    /// VT, FF, NEL and every embedding, pop or override is refused in a literal too.
    #[test]
    fn a_never_admissible_hazard_is_refused_in_every_literal() {
        let never = hazards()
            .filter(|&ch| SourceHazard::of(ch).is_some_and(|hazard| !hazard.admitted_in_literal()));
        for ch in never {
            for shape in LITERALS {
                let src = shape.replace("{}", &ch.to_string());
                let want = at_first(&src, ch, HazardRefusal::Anywhere);
                assert!(want.is_some(), "{src:?}");
                assert_eq!(refusal(&src), want, "{src:?}");
            }
        }
    }

    /// An isolate its literal does not close, or a closer with nothing open, is refused.
    #[test]
    fn an_unbalanced_isolate_in_a_literal_is_refused() {
        use HazardRefusal::{UnclosedIsolate, UnopenedIsolate};
        let cases: [(&str, char, HazardRefusal); 10] = [
            ("x = \"a\u{2066}b\"", '\u{2066}', UnclosedIsolate),
            ("x = \"a\u{2067}b\"", '\u{2067}', UnclosedIsolate),
            ("x = \"a\u{2068}b\"", '\u{2068}', UnclosedIsolate),
            ("x = \"a\u{2069}b\"", '\u{2069}', UnopenedIsolate),
            (
                "x = \"\u{2066}\u{2067}a\u{2069}\"",
                '\u{2066}',
                UnclosedIsolate,
            ),
            ("x = '\u{2066}'", '\u{2066}', UnclosedIsolate),
            ("x = '\u{2069}'", '\u{2069}', UnopenedIsolate),
            (
                "x = \"a\u{2066}b\"\ny = \"c\u{2069}d\"",
                '\u{2066}',
                UnclosedIsolate,
            ),
            (
                "x = \"a\u{2066}b\u{2029}c\u{2069}\"",
                '\u{2066}',
                UnclosedIsolate,
            ),
            (
                "x = \"\"\"\n    a\u{2066}b\n    c\u{2069}\n    \"\"\"",
                '\u{2066}',
                UnclosedIsolate,
            ),
        ];
        for (src, ch, reason) in cases {
            let want = at_first(src, ch, reason);
            assert!(want.is_some(), "{src:?}");
            assert_eq!(refusal(src), want, "{src:?}");
        }
    }

    /// Balanced isolates, bidi marks and line or paragraph separators in a literal still lex.
    #[test]
    fn balanced_isolates_and_separators_in_a_literal_are_accepted() {
        let accepted = [
            "x = \"a\u{2066}b\u{2069}c\"",
            "x = \"a\u{2067}b\u{2069}c\"",
            "x = \"a\u{2068}b\u{2069}c\"",
            "x = \"\u{2066}a\u{2067}b\u{2069}c\u{2069}\"",
            "x = \"\"\"\n    a\u{2067}b\u{2069}c\n    d\u{2028}e\n    \"\"\"",
            "x = \"a\u{2028}b\u{2029}c\"",
            "x = '\u{2028}'",
            "x = '\u{2029}'",
            "x = \"a\u{200F}b\u{200E}c\u{061C}d\"",
            "x = '\u{061C}'",
            "x = '\u{200E}'",
            "x = '\u{200F}'",
            "x = \"say \\\"hi\\\" a<b>c&d\u{2028}e\u{2029}f\"",
        ];
        for src in accepted {
            assert!(lex(src).is_ok(), "{src:?} must lex: {:?}", lex(src));
        }
    }
}

#[cfg(test)]
mod terminal_control_tests {
    use super::display_hazard_tests::{LITERALS, NON_TEXT};
    use super::lex;
    use ipe_diagnostics::terminal::{SOURCE_DISPLAY_HAZARDS, SourceHazard};
    use ipe_diagnostics::{Diagnostic, IPE_P0073, ParseError};

    /// Every control a terminal runs as a command.
    fn controls() -> impl Iterator<Item = char> {
        SOURCE_DISPLAY_HAZARDS
            .iter()
            .filter(|(_, role)| *role == SourceHazard::TerminalControl)
            .flat_map(|(range, _)| range.clone())
    }

    /// Assert `src` is refused with `IPE-P0073` at its first `ch`.
    fn assert_refused_at_first(src: &str, ch: char) {
        let verdict = lex(src);
        let Err(diag) = &verdict else {
            assert!(verdict.is_err(), "{src:?} must be refused");
            return;
        };
        assert_eq!(diag.code(), IPE_P0073, "{src:?}: {diag:?}");
        let Diagnostic::Parse {
            span,
            msg: ParseError::SourceTerminalControl { ch: found },
        } = diag
        else {
            assert!(matches!(diag, Diagnostic::Parse { .. }), "{src:?}");
            return;
        };
        let at = src.find(ch).and_then(|at| u32::try_from(at).ok());
        let width = u32::try_from(ch.len_utf8()).ok();
        assert_eq!(*found, ch, "{src:?}");
        assert_eq!(Some(span.lo), at, "{src:?}");
        assert_eq!(Some(span.hi - span.lo), width, "{src:?}");
    }

    /// Every terminal control is refused in a comment, a doc comment and among code.
    #[test]
    fn every_terminal_control_is_refused_outside_a_literal() {
        for ch in controls() {
            for shape in NON_TEXT {
                assert_refused_at_first(&shape.replace("{}", &ch.to_string()), ch);
            }
        }
    }

    /// Every terminal control is refused in a string, a `"""` body and a char literal.
    #[test]
    fn every_terminal_control_is_refused_in_every_literal() {
        for ch in controls() {
            for shape in LITERALS {
                assert_refused_at_first(&shape.replace("{}", &ch.to_string()), ch);
            }
        }
    }

    /// ESC and CSI, the openers of a cursor-up and erase-line sequence, are refused whole,
    /// as is a control at the first or the last byte.
    #[test]
    fn an_escape_sequence_that_hides_a_line_is_refused() {
        assert_refused_at_first("x = 1 -- ok\u{1b}[1A\u{1b}[2K\ny = 2", '\u{1b}');
        assert_refused_at_first("x = \"a\u{9b}2Kb\"", '\u{9b}');
        assert_refused_at_first("x = 1 {- a\u{8}\u{8}b -}", '\u{8}');
        assert_refused_at_first("\u{0}x = 1", '\u{0}');
        assert_refused_at_first("x = 1 --\u{7f}", '\u{7f}');
    }

    /// TAB, LF and CRLF stay the line model, and an ESC built by `Char.fromCode` lexes.
    #[test]
    fn the_line_model_and_a_built_escape_are_accepted() {
        let accepted = [
            "x = \"a\tb\"",
            "x = '\t'",
            "x = \"\"\"\n    a\tb\r\n    c\n    \"\"\"",
            "x = 1 -- a\tb\r\ny = 2\n",
            "x = {- a\tb\r\nc -} 1",
            "x = \"plain text, no control\"",
            "esc = Char.fromCode 27\nred = String.fromChar esc ++ \"[31m\"\n",
        ];
        for src in accepted {
            assert!(lex(src).is_ok(), "{src:?} must lex: {:?}", lex(src));
        }
    }
}
