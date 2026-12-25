//! Ipe.Tui — terminal cell grid + total rune sanitisation.
//!
//! Pure (no terminal I/O): the building block for the cell renderer. Every
//! access is total — out-of-bounds writes are no-ops, reads return `None`, and
//! `sanitize_rune` maps every display hazard to a space — so no Ipê-reachable
//! path can panic or index out of bounds (the `#![cfg_attr(not(test), deny(...))]`
//! gate), and no display sink holds a character that reorders or splits a line.

use core::ops::RangeInclusive;
use unicode_width::UnicodeWidthChar;

/// A single terminal cell. `width` is display columns: 1 (normal), 2 (wide CJK
/// / emoji), or 0 (the trailing half of a wide char — renders nothing).
#[derive(Clone, PartialEq, Debug)]
pub struct Cell {
    pub ch: char,
    pub width: u8,
    pub fg: Option<(u8, u8, u8)>,
    pub bg: Option<(u8, u8, u8)>,
    pub bold: bool,
    pub underline: bool,
    pub dim: bool,
    pub reverse: bool,
}

impl Cell {
    pub fn blank() -> Self {
        Cell {
            ch: ' ',
            width: 1,
            fg: None,
            bg: None,
            bold: false,
            underline: false,
            dim: false,
            reverse: false,
        }
    }
}

impl Default for Cell {
    fn default() -> Self {
        Cell::blank()
    }
}

/// Whether a terminal would run `c` as a command or draw it reordered, hidden or broken.
///
/// Exactly the runtime's one terminal hazard set, `crate::system::is_log_hazard`
/// (Unicode `Cc ∪ Cf ∪ Zl ∪ Zp`, equal to the compiler's
/// `ipe_diagnostics::terminal::is_display_hazard`): the controls, the bidi
/// controls, the line separators, and every other format character (zero-width
/// space and joiners, soft hyphen, word joiner, byte-order mark, the TAG block).
#[must_use]
pub fn is_display_hazard(c: char) -> bool {
    crate::system::is_log_hazard(c)
}

/// Map a display hazard to a space, every other character to itself.
///
/// A lone character has no emoji context, so a ZERO WIDTH JOINER or a TAG
/// character is blanked here too; text goes through [`sanitize_text`], which
/// keeps the two emoji forms a terminal draws as one visible glyph.
#[must_use]
pub fn sanitize_rune(c: char) -> char {
    if is_display_hazard(c) { ' ' } else { c }
}

/// ZERO WIDTH JOINER, kept only inside an emoji ZWJ sequence.
const ZERO_WIDTH_JOINER: char = '\u{200D}';
/// VARIATION SELECTOR-16, the emoji presentation selector.
const EMOJI_PRESENTATION: char = '\u{FE0F}';
/// The emoji modifiers (skin tones).
const EMOJI_MODIFIERS: RangeInclusive<char> = '\u{1F3FB}'..='\u{1F3FF}';
/// WAVING BLACK FLAG, the one base of an emoji tag sequence.
const FLAG_BASE: char = '\u{1F3F4}';
/// CANCEL TAG, the end of an emoji tag sequence.
const CANCEL_TAG: char = '\u{E007F}';
/// The most joiners one emoji ZWJ sequence keeps; a later joiner is blanked.
///
/// The longest recommended sequence joins four elements with three joiners;
/// the cap bounds how far one grapheme can grow.
const MAX_EMOJI_JOINS: u8 = 7;
/// The longest subdivision id a flag tag sequence spells (2 letters, then 1 to 4).
const MAX_FLAG_TAG_SPEC: usize = 6;

/// Unicode `Extended_Pictographic` (Unicode 16.0), the characters an emoji ZWJ
/// sequence joins: sorted, disjoint ranges. A test pins it char for char to the
/// `regex` crate's `\p{Extended_Pictographic}`.
const EXTENDED_PICTOGRAPHIC: &[RangeInclusive<char>] = &[
    '\u{00A9}'..='\u{00A9}',
    '\u{00AE}'..='\u{00AE}',
    '\u{203C}'..='\u{203C}',
    '\u{2049}'..='\u{2049}',
    '\u{2122}'..='\u{2122}',
    '\u{2139}'..='\u{2139}',
    '\u{2194}'..='\u{2199}',
    '\u{21A9}'..='\u{21AA}',
    '\u{231A}'..='\u{231B}',
    '\u{2328}'..='\u{2328}',
    '\u{2388}'..='\u{2388}',
    '\u{23CF}'..='\u{23CF}',
    '\u{23E9}'..='\u{23F3}',
    '\u{23F8}'..='\u{23FA}',
    '\u{24C2}'..='\u{24C2}',
    '\u{25AA}'..='\u{25AB}',
    '\u{25B6}'..='\u{25B6}',
    '\u{25C0}'..='\u{25C0}',
    '\u{25FB}'..='\u{25FE}',
    '\u{2600}'..='\u{2605}',
    '\u{2607}'..='\u{2612}',
    '\u{2614}'..='\u{2685}',
    '\u{2690}'..='\u{2705}',
    '\u{2708}'..='\u{2712}',
    '\u{2714}'..='\u{2714}',
    '\u{2716}'..='\u{2716}',
    '\u{271D}'..='\u{271D}',
    '\u{2721}'..='\u{2721}',
    '\u{2728}'..='\u{2728}',
    '\u{2733}'..='\u{2734}',
    '\u{2744}'..='\u{2744}',
    '\u{2747}'..='\u{2747}',
    '\u{274C}'..='\u{274C}',
    '\u{274E}'..='\u{274E}',
    '\u{2753}'..='\u{2755}',
    '\u{2757}'..='\u{2757}',
    '\u{2763}'..='\u{2767}',
    '\u{2795}'..='\u{2797}',
    '\u{27A1}'..='\u{27A1}',
    '\u{27B0}'..='\u{27B0}',
    '\u{27BF}'..='\u{27BF}',
    '\u{2934}'..='\u{2935}',
    '\u{2B05}'..='\u{2B07}',
    '\u{2B1B}'..='\u{2B1C}',
    '\u{2B50}'..='\u{2B50}',
    '\u{2B55}'..='\u{2B55}',
    '\u{3030}'..='\u{3030}',
    '\u{303D}'..='\u{303D}',
    '\u{3297}'..='\u{3297}',
    '\u{3299}'..='\u{3299}',
    '\u{1F000}'..='\u{1F0FF}',
    '\u{1F10D}'..='\u{1F10F}',
    '\u{1F12F}'..='\u{1F12F}',
    '\u{1F16C}'..='\u{1F171}',
    '\u{1F17E}'..='\u{1F17F}',
    '\u{1F18E}'..='\u{1F18E}',
    '\u{1F191}'..='\u{1F19A}',
    '\u{1F1AD}'..='\u{1F1E5}',
    '\u{1F201}'..='\u{1F20F}',
    '\u{1F21A}'..='\u{1F21A}',
    '\u{1F22F}'..='\u{1F22F}',
    '\u{1F232}'..='\u{1F23A}',
    '\u{1F23C}'..='\u{1F23F}',
    '\u{1F249}'..='\u{1F3FA}',
    '\u{1F400}'..='\u{1F53D}',
    '\u{1F546}'..='\u{1F64F}',
    '\u{1F680}'..='\u{1F6FF}',
    '\u{1F774}'..='\u{1F77F}',
    '\u{1F7D5}'..='\u{1F7FF}',
    '\u{1F80C}'..='\u{1F80F}',
    '\u{1F848}'..='\u{1F84F}',
    '\u{1F85A}'..='\u{1F85F}',
    '\u{1F888}'..='\u{1F88F}',
    '\u{1F8AE}'..='\u{1F8FF}',
    '\u{1F90C}'..='\u{1F93A}',
    '\u{1F93C}'..='\u{1F945}',
    '\u{1F947}'..='\u{1FAFF}',
    '\u{1FC00}'..='\u{1FFFD}',
];

fn is_extended_pictographic(c: char) -> bool {
    EXTENDED_PICTOGRAPHIC
        .binary_search_by(|range| {
            if *range.end() < c {
                core::cmp::Ordering::Less
            } else if *range.start() > c {
                core::cmp::Ordering::Greater
            } else {
                core::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Where the text read so far stands in an emoji ZWJ sequence.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EmojiTail {
    /// No emoji element ends here.
    Outside,
    /// An `Extended_Pictographic` character ends here; one presentation
    /// selector or one modifier may still dress it.
    Pictograph,
    /// A dressed element (`P FE0F` or `P M`) ends here.
    Dressed,
    /// A kept joiner ends here; the next character is a pictograph.
    Joiner,
}

impl EmojiTail {
    /// The state after the drawn character `c`.
    fn after(self, c: char) -> Self {
        if is_extended_pictographic(c) {
            EmojiTail::Pictograph
        } else if self == EmojiTail::Pictograph
            && (c == EMOJI_PRESENTATION || EMOJI_MODIFIERS.contains(&c))
        {
            EmojiTail::Dressed
        } else {
            EmojiTail::Outside
        }
    }

    const fn ends_element(self) -> bool {
        matches!(self, EmojiTail::Pictograph | EmojiTail::Dressed)
    }
}

/// How many characters after a [`FLAG_BASE`] form a well-formed flag tag sequence.
///
/// The UTS #51 tag spec of a flag: two TAG lowercase letters, one to four TAG
/// lowercase letters or digits, then [`CANCEL_TAG`]. The count includes the
/// cancel tag; 0 when `rest` does not start with such a sequence. Reads at most
/// `MAX_FLAG_TAG_SPEC + 1` characters.
fn flag_tag_sequence_len(rest: core::str::Chars<'_>) -> usize {
    let is_tag_letter = |c: char| ('\u{E0061}'..='\u{E007A}').contains(&c);
    let is_tag_digit = |c: char| ('\u{E0030}'..='\u{E0039}').contains(&c);
    let mut spec = 0usize;
    for c in rest.take(MAX_FLAG_TAG_SPEC.saturating_add(1)) {
        if c == CANCEL_TAG {
            return if spec >= 3 { spec.saturating_add(1) } else { 0 };
        }
        let fits = if spec < 2 {
            is_tag_letter(c)
        } else {
            is_tag_letter(c) || is_tag_digit(c)
        };
        if !fits || spec >= MAX_FLAG_TAG_SPEC {
            return 0;
        }
        spec = spec.saturating_add(1);
    }
    0
}

/// Whether drawn text keeps its line breaks as rows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rows {
    Keep,
    Blank,
}

/// The one text sanitiser behind [`sanitize_text`] and
/// [`sanitize_text_keeping_newlines`].
fn sanitize_with(s: &str, rows: Rows) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s.chars();
    let mut tail = EmojiTail::Outside;
    let mut joins: u8 = 0;
    while let Some(c) = rest.next() {
        match c {
            '\n' if rows == Rows::Keep => {
                out.push('\n');
                tail = EmojiTail::Outside;
            }
            '\r' if rows == Rows::Keep && rest.clone().next() == Some('\n') => {}
            ZERO_WIDTH_JOINER
                if tail.ends_element()
                    && joins < MAX_EMOJI_JOINS
                    && rest.clone().next().is_some_and(is_extended_pictographic) =>
            {
                out.push(c);
                joins = joins.saturating_add(1);
                tail = EmojiTail::Joiner;
            }
            FLAG_BASE => {
                out.push(c);
                let tags = flag_tag_sequence_len(rest.clone());
                if tags == 0 {
                    tail = EmojiTail::Pictograph;
                } else {
                    out.extend(rest.by_ref().take(tags));
                    tail = EmojiTail::Outside;
                }
            }
            other => {
                let drawn = sanitize_rune(other);
                out.push(drawn);
                tail = tail.after(drawn);
            }
        }
        if tail == EmojiTail::Outside {
            joins = 0;
        }
    }
    out
}

/// Make text safe to draw on one row.
///
/// Every display hazard becomes a space, with two exceptions a terminal draws
/// as one visible glyph: a ZERO WIDTH JOINER between an emoji element (`P`,
/// `P FE0F` or `P M`) and an `Extended_Pictographic` character, at most
/// `MAX_EMOJI_JOINS` per sequence, and the TAG characters of a well-formed
/// flag tag sequence after U+1F3F4. Every text a Cli `Line` or a Tui view
/// shows passes through here or [`sanitize_text_keeping_newlines`].
#[must_use]
pub fn sanitize_text(s: &str) -> String {
    sanitize_with(s, Rows::Blank)
}

/// Make text whose line breaks are structure safe to draw, keeping its rows.
///
/// The runtime's one line model for drawn text: a `'\n'`, or a `"\r\n"` pair,
/// is a row break and comes out as `'\n'`; every other character, a lone
/// `'\r'` included, is sanitised as [`sanitize_text`] does. A paragraph, a
/// textarea's value and its edits, and a String view's frame all read rows
/// this way.
#[must_use]
pub fn sanitize_text_keeping_newlines(s: &str) -> String {
    sanitize_with(s, Rows::Keep)
}

/// Make a whole text frame safe to write to a raw-mode terminal.
///
/// The rows [`sanitize_text_keeping_newlines`] keeps, each break written
/// `"\r\n"` because raw mode moves the cursor down without returning it; the
/// frame carries no control sequence and no format character of its own
/// beyond the emoji sequences [`sanitize_text`] keeps.
#[must_use]
pub fn sanitize_frame(s: &str) -> String {
    sanitize_text_keeping_newlines(s).replace('\n', "\r\n")
}

/// Display width of a char, clamped to [0, 2]. A control char (no width) reads
/// as 1 (it is sanitised to a space upstream).
pub fn char_width(c: char) -> u8 {
    UnicodeWidthChar::width(c).unwrap_or(1).min(2) as u8
}

/// A row-major terminal cell grid. All accesses are bounds-checked and total.
pub struct Grid {
    pub cols: usize,
    pub rows: usize,
    cells: Vec<Cell>,
}

impl Grid {
    pub fn new(cols: usize, rows: usize) -> Self {
        Grid {
            cols,
            rows,
            cells: vec![Cell::blank(); cols.saturating_mul(rows)],
        }
    }

    fn idx(&self, col: usize, row: usize) -> Option<usize> {
        if col < self.cols && row < self.rows {
            Some(row.saturating_mul(self.cols).saturating_add(col))
        } else {
            None
        }
    }

    pub fn get(&self, col: usize, row: usize) -> Option<&Cell> {
        self.idx(col, row).and_then(|i| self.cells.get(i))
    }

    /// Total write — a position outside the grid is a no-op.
    pub fn set(&mut self, col: usize, row: usize, cell: Cell) {
        if let Some(i) = self.idx(col, row)
            && let Some(slot) = self.cells.get_mut(i)
        {
            *slot = cell;
        }
    }

    /// Reset every cell to blank (e.g. before re-rendering a frame).
    pub fn clear(&mut self) {
        for c in self.cells.iter_mut() {
            *c = Cell::blank();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_maps_controls_to_space() {
        assert_eq!(sanitize_rune('\n'), ' ');
        assert_eq!(sanitize_rune('\x1b'), ' '); // ESC
        assert_eq!(sanitize_rune('\x7f'), ' '); // DEL
        assert_eq!(sanitize_rune('A'), 'A');
        assert_eq!(sanitize_rune('é'), 'é');
    }

    /// The sanitiser blanks exactly the runtime's one terminal hazard set.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn sanitize_blanks_exactly_the_log_hazard_set() -> Result<(), String> {
        for c in char::MIN..=char::MAX {
            let want = if crate::system::is_log_hazard(c) {
                ' '
            } else {
                c
            };
            if sanitize_rune(c) != want {
                return Err(format!("U+{:04X} sanitises wrongly", u32::from(c)));
            }
        }
        Ok(())
    }

    /// The format characters beyond the bidi controls are blanked too.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn invisible_format_characters_are_blanked() {
        for c in [
            '\u{00AD}',
            '\u{180E}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{2060}',
            '\u{2064}',
            '\u{206A}',
            '\u{206F}',
            '\u{FEFF}',
            '\u{FFF9}',
            '\u{E0001}',
            '\u{E0041}',
            '\u{E007F}',
        ] {
            assert_eq!(sanitize_rune(c), ' ', "U+{:04X}", u32::from(c));
            assert_eq!(
                sanitize_text(&format!("a{c}b")),
                "a b",
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    /// Between two letters, every non-control hazard is blanked in text, the
    /// emoji exceptions included.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn every_format_hazard_between_letters_is_blanked() -> Result<(), String> {
        for c in (char::MIN..=char::MAX).filter(|&c| is_display_hazard(c) && !c.is_control()) {
            for text in [
                sanitize_text(&format!("a{c}b")),
                sanitize_frame(&format!("a{c}b")),
            ] {
                if text != "a b" {
                    return Err(format!("U+{:04X} drew as {text:?}", u32::from(c)));
                }
            }
        }
        Ok(())
    }

    /// The pictograph table is Unicode `Extended_Pictographic`, char for char.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn pictograph_table_is_extended_pictographic() -> Result<(), String> {
        let oracle =
            regex::Regex::new(r"^\p{Extended_Pictographic}$").map_err(|e| e.to_string())?;
        for c in char::MIN..=char::MAX {
            if is_extended_pictographic(c) != oracle.is_match(&c.to_string()) {
                return Err(format!("U+{:04X} disagrees", u32::from(c)));
            }
        }
        Ok(())
    }

    /// Well-formed emoji ZWJ and flag tag sequences draw unchanged.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn emoji_sequences_are_kept() {
        for text in [
            // family: man, woman, girl
            "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
            // transgender flag: white flag + VS16, ZWJ, symbol + VS16
            "\u{1F3F3}\u{FE0F}\u{200D}\u{26A7}\u{FE0F}",
            // couple with heart, skin tones
            "\u{1F9D1}\u{1F3FB}\u{200D}\u{2764}\u{FE0F}\u{200D}\u{1F9D1}\u{1F3FC}",
            // pirate flag: the flag base in a ZWJ sequence
            "\u{1F3F4}\u{200D}\u{2620}\u{FE0F}",
            // England: flag base, tags g b e n g, cancel tag
            "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
            // a 3-char and a 6-char subdivision id
            "\u{1F3F4}\u{E0075}\u{E0073}\u{E0074}\u{E007F}",
            "\u{1F3F4}\u{E0075}\u{E0073}\u{E0063}\u{E0061}\u{E0031}\u{E0032}\u{E007F}",
            // both kinds in one text, around plain words
            "a \u{1F468}\u{200D}\u{1F469} b \u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F} c",
        ] {
            assert_eq!(sanitize_text(text), text);
            assert_eq!(sanitize_text_keeping_newlines(text), text);
        }
    }

    /// A joiner or a tag outside a well-formed emoji sequence is blanked.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn malformed_emoji_sequences_are_blanked() {
        for (text, want) in [
            // leading, trailing, and doubled joiners
            ("\u{200D}\u{1F469}", " \u{1F469}"),
            ("\u{1F468}\u{200D}", "\u{1F468} "),
            ("\u{1F468}\u{200D}\u{200D}\u{1F469}", "\u{1F468}  \u{1F469}"),
            // a joiner touching a letter on either side
            ("\u{1F468}\u{200D}a", "\u{1F468} a"),
            ("a\u{200D}\u{1F469}", "a \u{1F469}"),
            // an element dressed twice is no element
            (
                "\u{1F468}\u{FE0F}\u{FE0F}\u{200D}\u{1F469}",
                "\u{1F468}\u{FE0F}\u{FE0F} \u{1F469}",
            ),
            // a joiner after a row break: the break ends the element
            ("\u{1F468}\n\u{200D}\u{1F469}", "\u{1F468}  \u{1F469}"),
            // tags with no flag base
            ("\u{E0067}\u{E0062}\u{E007F}", "   "),
            // a flag tag sequence with no cancel tag
            (
                "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}",
                "\u{1F3F4}     ",
            ),
            // uppercase tags, a digit in the region, too short and too long a spec
            (
                "\u{1F3F4}\u{E0047}\u{E0042}\u{E0045}\u{E007F}",
                "\u{1F3F4}    ",
            ),
            (
                "\u{1F3F4}\u{E0067}\u{E0031}\u{E0065}\u{E007F}",
                "\u{1F3F4}    ",
            ),
            ("\u{1F3F4}\u{E0067}\u{E0062}\u{E007F}", "\u{1F3F4}   "),
            (
                "\u{1F3F4}\u{E0061}\u{E0062}\u{E0063}\u{E0064}\u{E0065}\u{E0066}\u{E0067}\u{E007F}",
                "\u{1F3F4}        ",
            ),
            // a tag past a well-formed sequence's cancel tag
            (
                "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}\u{E0041}",
                "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F} ",
            ),
            // a joiner after a tag sequence
            (
                "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}\u{200D}\u{1F469}",
                "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F} \u{1F469}",
            ),
        ] {
            assert_eq!(sanitize_text(text), want, "{text:?}");
        }
        assert_eq!(
            sanitize_text_keeping_newlines("\u{1F468}\n\u{200D}\u{1F469}"),
            "\u{1F468}\n \u{1F469}"
        );
    }

    /// One sequence keeps at most `MAX_EMOJI_JOINS` joiners; the next is blanked.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn an_emoji_sequence_keeps_a_bounded_number_of_joiners() {
        let joined = |n: usize| vec!["\u{1F600}"; n].join("\u{200D}");
        let cap = usize::from(MAX_EMOJI_JOINS);
        let at_cap = joined(cap.saturating_add(1));
        assert_eq!(sanitize_text(&at_cap), at_cap);
        let past = sanitize_text(&joined(cap.saturating_add(2)));
        assert_eq!(past.matches('\u{200D}').count(), cap);
        assert_eq!(past.matches(' ').count(), 1);
    }

    /// A format character in a Tui text never reaches the frame.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn format_hazard_never_reaches_a_cell() -> Result<(), String> {
        use super::super::layout::element_to_cells;
        use crate::ui::Element;
        for c in (char::MIN..=char::MAX).filter(|&c| is_display_hazard(c) && !c.is_control()) {
            let view: Element<()> = Element::Text(format!("a{c}b"));
            let frame = element_to_cells(&view, 20, 2);
            if frame.contains(c) {
                return Err(format!("U+{:04X} reached a frame", u32::from(c)));
            }
            if !frame.contains("a b") {
                return Err(format!("U+{:04X} was not blanked", u32::from(c)));
            }
        }
        Ok(())
    }

    /// A frame keeps its row breaks as `"\r\n"` and blanks every other hazard.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn sanitize_frame_keeps_rows_and_blanks_hazards() {
        assert_eq!(
            sanitize_frame("a\x1b]0;x\x07\u{202E}b\nc\r\nd\re"),
            "a ]0;x  b\r\nc\r\nd e"
        );
        assert_eq!(sanitize_frame(""), "");
        assert_eq!(sanitize_frame("\n"), "\r\n");
        assert_eq!(sanitize_frame("\r"), " ");
    }

    /// Every character but the row break leaves a frame as [`sanitize_rune`] maps it.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn sanitize_frame_agrees_with_the_rune_sanitiser() -> Result<(), String> {
        for c in char::MIN..=char::MAX {
            if c == '\n' {
                continue;
            }
            let framed = sanitize_frame(&c.to_string());
            if framed != sanitize_rune(c).to_string() {
                return Err(format!("U+{:04X} frames as {framed:?}", u32::from(c)));
            }
            if sanitize_text_keeping_newlines(&c.to_string()) != sanitize_rune(c).to_string() {
                return Err(format!("U+{:04X} kept-newline text differs", u32::from(c)));
            }
        }
        if sanitize_text_keeping_newlines("\n") == "\n" {
            Ok(())
        } else {
            Err("the kept line break was blanked".to_owned())
        }
    }

    /// A `"\r\n"` is one row break in kept-newline text, as it is in a frame;
    /// a lone `'\r'` is blanked in both.
    ///
    /// CI job `runtime-full-features-run`.
    #[test]
    fn kept_newline_text_reads_rows_like_a_frame() {
        assert_eq!(sanitize_text_keeping_newlines("a\r\nb\rc\n"), "a\nb c\n");
        assert_eq!(sanitize_text_keeping_newlines("\r\r\n"), " \n");
        for text in ["a\r\nb", "a\nb\r", "\r\r\n\x1b\n", "x\u{2028}y\r\n"] {
            assert_eq!(
                sanitize_frame(text),
                sanitize_text_keeping_newlines(text).replace('\n', "\r\n")
            );
        }
    }

    #[test]
    fn widths() {
        assert_eq!(char_width('A'), 1);
        assert_eq!(char_width('中'), 2); // wide CJK
        assert_eq!(char_width(' '), 1);
    }

    #[test]
    fn grid_is_total() {
        let mut g = Grid::new(3, 2);
        g.set(
            1,
            1,
            Cell {
                ch: 'x',
                ..Cell::blank()
            },
        );
        assert_eq!(g.get(1, 1).map(|c| c.ch), Some('x'));
        assert_eq!(g.get(0, 0).map(|c| c.ch), Some(' '));
        // out of bounds: write is a no-op, read is None
        g.set(
            99,
            99,
            Cell {
                ch: 'z',
                ..Cell::blank()
            },
        );
        assert_eq!(g.get(99, 99), None);
        assert_eq!(g.get(3, 0), None); // col == cols (boundary)
        g.clear();
        assert_eq!(g.get(1, 1).map(|c| c.ch), Some(' '));
    }
}
