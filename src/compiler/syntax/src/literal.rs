//! The escape table shared by every Ipê string and char literal, and the Int literal.
//!
//! The lexer reads `\letter` as [`ESCAPES`]' `value`; [`escape_str_body`] and
//! [`escape_char_body`] write a `value` back as `\letter`. One table drives
//! both directions, so a literal printed from a value re-lexes to the value
//! it was printed from.
//!
//! An Int literal carries its value and the radix it was spelled in
//! ([`IntLiteral`]); [`IntLiteral::render`] is the one spelling the formatter
//! writes, and its widest hex output is [`HEX_MAX_DIGITS`], the lexer's digit
//! ceiling.

/// The escapes an Ipê string or char literal resolves, as `(letter, value)`
/// pairs.
pub const ESCAPES: [(char, char); 7] = [
    ('n', '\n'),
    ('t', '\t'),
    ('r', '\r'),
    ('\\', '\\'),
    ('"', '"'),
    ('\'', '\''),
    ('0', '\0'),
];

/// The source text of a string literal's body (no surrounding `"`s): every
/// [`ESCAPES`] value writes back as `\letter`, except a bare `'`, which a
/// string literal never needs to escape.
#[must_use]
pub fn escape_str_body(value: &str) -> String {
    escape_body(value, '\'')
}

/// The source text of a char literal's body (no surrounding `'`s): every
/// [`ESCAPES`] value writes back as `\letter`, except a bare `"`, which a
/// char literal never needs to escape.
#[must_use]
pub fn escape_char_body(value: &str) -> String {
    escape_body(value, '"')
}

/// Shared by [`escape_str_body`] and [`escape_char_body`]: every char writes
/// back as `\letter` except `bare_quote` (the other literal kind's
/// delimiter), which stays bare since this literal kind never needs to
/// escape it.
fn escape_body(value: &str, bare_quote: char) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if c == bare_quote {
            out.push(c);
            continue;
        }
        match ESCAPES.iter().find(|(_, v)| *v == c) {
            Some((letter, _)) => {
                out.push('\\');
                out.push(*letter);
            }
            None => out.push(c),
        }
    }
    out
}

/// How an Int literal was spelled; surface-only, since name resolution drops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IntRadix {
    /// `1635`.
    Decimal,
    /// `0x0663`.
    Hex,
}

impl IntRadix {
    /// The numeric base of this radix's digits.
    #[must_use]
    pub const fn base(self) -> u32 {
        match self {
            Self::Decimal => 10,
            Self::Hex => 16,
        }
    }
}

/// The most hex digits a literal may spell, leading zeros included: an `Int` is 64 bits.
pub const HEX_MAX_DIGITS: usize = 16;

/// The hex digit count [`IntLiteral::render`] pads `magnitude` to: 2, 4, 8 or 16.
///
/// The widths follow `elm-format`: the narrowest of the four that holds the
/// magnitude.
#[must_use]
pub const fn hex_pad_width(magnitude: u64) -> usize {
    if magnitude <= 0xFF {
        2
    } else if magnitude <= 0xFFFF {
        4
    } else if magnitude <= 0xFFFF_FFFF {
        8
    } else {
        16
    }
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the formatter's widest hex spelling stops being the lexer's digit ceiling, so a formatted literal always re-lexes [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    hex_pad_width(u64::MAX) == HEX_MAX_DIGITS,
    "the widest rendered hex literal must be the lexer's digit ceiling"
);

/// An Int literal: its value and the radix it was spelled in.
///
/// Every value with every radix is a valid literal, so each constructor is
/// total.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IntLiteral {
    value: i64,
    radix: IntRadix,
}

impl IntLiteral {
    /// A decimal literal, for nodes built outside the lexer.
    #[must_use]
    pub const fn decimal(value: i64) -> Self {
        Self {
            value,
            radix: IntRadix::Decimal,
        }
    }

    /// A literal of `value` spelled in `radix`.
    #[must_use]
    pub const fn new(value: i64, radix: IntRadix) -> Self {
        Self { value, radix }
    }

    /// The literal's value.
    #[must_use]
    pub const fn value(self) -> i64 {
        self.value
    }

    /// The radix the literal was spelled in.
    #[must_use]
    pub const fn radix(self) -> IntRadix {
        self.radix
    }

    /// The literal's canonical source text.
    ///
    /// Decimal prints the value; hex prints `[-]0x` and the uppercase digits of
    /// the magnitude, zero-padded to [`hex_pad_width`]. The magnitude is
    /// `unsigned_abs`, so `i64::MIN` spells `-0x8000000000000000`.
    #[must_use]
    pub fn render(self) -> String {
        match self.radix {
            IntRadix::Decimal => self.value.to_string(),
            IntRadix::Hex => {
                let magnitude = self.value.unsigned_abs();
                let sign = if self.value < 0 { "-" } else { "" };
                format!(
                    "{sign}0x{magnitude:0width$X}",
                    width = hex_pad_width(magnitude)
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ESCAPES, HEX_MAX_DIGITS, IntLiteral, IntRadix, escape_char_body, escape_str_body,
        hex_pad_width,
    };

    /// Every table value writes back as its letter, in both a string and a
    /// char body, except each literal kind's own bare delimiter.
    #[test]
    fn every_escape_writes_back_as_its_letter() {
        for (letter, value) in ESCAPES {
            let text = value.to_string();
            if value == '\'' {
                assert_eq!(escape_str_body(&text), text, "bare in a string: {letter}");
            } else {
                assert_eq!(escape_str_body(&text), format!("\\{letter}"));
            }
            if value == '"' {
                assert_eq!(escape_char_body(&text), text, "bare in a char: {letter}");
            } else {
                assert_eq!(escape_char_body(&text), format!("\\{letter}"));
            }
        }
    }

    /// Text outside the table prints unchanged.
    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(escape_str_body("plain é"), "plain é");
        assert_eq!(escape_char_body("é"), "é");
    }

    /// Hex renders uppercase, padded to the narrowest of 2/4/8/16 digits.
    #[test]
    fn hex_renders_uppercase_padded_to_elm_format_widths() {
        let cases: [(i64, &str); 13] = [
            (0, "0x00"),
            (0xF, "0x0F"),
            (0xFF, "0xFF"),
            (0x100, "0x0100"),
            (0x663, "0x0663"),
            (0xFFFF, "0xFFFF"),
            (0x1_0000, "0x00010000"),
            (0xFFFF_FFFF, "0xFFFFFFFF"),
            (0x1_0000_0000, "0x0000000100000000"),
            (i64::MAX, "0x7FFFFFFFFFFFFFFF"),
            (i64::MIN, "-0x8000000000000000"),
            (-0x10, "-0x10"),
            (-1, "-0x01"),
        ];
        for (value, text) in cases {
            assert_eq!(
                IntLiteral::new(value, IntRadix::Hex).render(),
                text,
                "{value}"
            );
        }
    }

    /// Decimal renders the value as written in base ten.
    #[test]
    fn decimal_renders_the_value() {
        assert_eq!(IntLiteral::decimal(1635).render(), "1635");
        assert_eq!(
            IntLiteral::decimal(i64::MIN).render(),
            "-9223372036854775808"
        );
    }

    /// The widest padding is the lexer's digit ceiling.
    #[test]
    fn widest_pad_is_the_digit_ceiling() {
        assert_eq!(hex_pad_width(u64::MAX), HEX_MAX_DIGITS);
    }
}
