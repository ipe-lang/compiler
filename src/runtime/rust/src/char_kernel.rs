//! Ipe.Char kernels — the std-only single-code-point helpers.
//!
//! A Ipê `Char` lowers to a Rust `char` (one Unicode scalar value), so these
//! kernels take/return `char` directly — no `any` boxing. Everything here
//! resolves through Rust std alone (ASCII ranges + `char::to_lowercase` /
//! `to_uppercase` / `from_u32`), so the module is always compiled.
//!
//! The `General_Category`-keyed predicates (`isAlpha` / `isUnicodeDigit` /
//! `isLower` / `isUpper` / `isAlphaNum`) — the only `Ipe.Char` kernels that need
//! the `unicode-general-category` table — live in the feature-gated
//! `char_category` sibling. A program that reaches none of them drops that crate.
//!
//! * `isDigit` is ASCII `0-9` only: the alphabet `String.toInt` parses, so a
//!   character that passes the check is one the parse accepts.
//! * `toLower`/`toUpper` return a single-rune **String** (the kernel registry
//!   shape is `Char -> String`).
//! * `fromCode` out of the valid scalar range (negative, > 0x10FFFF, or a
//!   surrogate D800–DFFF that `char` cannot hold) yields the Unicode
//!   replacement character `'\u{FFFD}'`.

/// `isDigit` — an ASCII decimal digit (`0-9`), exactly the digit alphabet
/// `String.toInt` / `String.toFloat` parse. A Unicode decimal digit outside
/// ASCII (`'٣'`, `'０'`) is `isUnicodeDigit`, never `isDigit`.
#[must_use]
pub fn char_is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// `isHexDigit` — an ASCII hexadecimal digit (`0-9`, `a-f`, `A-F`). Matches
/// Elm's code-point ranges exactly (ASCII only, never Unicode digits).
#[must_use]
pub fn char_is_hex_digit(c: char) -> bool {
    c.is_ascii_hexdigit()
}

/// `isOctDigit` — an ASCII octal digit (`0-7`). Matches Elm's code-point range
/// exactly (ASCII only).
#[must_use]
pub fn char_is_oct_digit(c: char) -> bool {
    ('0'..='7').contains(&c)
}

#[must_use]
pub fn char_to_lower(c: char) -> String {
    c.to_lowercase().to_string()
}
#[must_use]
pub fn char_to_upper(c: char) -> String {
    c.to_uppercase().to_string()
}

/// `toCode 'A' -> 65` — the Unicode code point as an integer.
#[must_use]
pub fn char_to_code(c: char) -> i64 {
    i64::from(c as u32)
}

/// `fromCode 65 -> 'A'`. Out-of-range / surrogate -> U+FFFD.
#[must_use]
pub fn char_from_code(n: i64) -> char {
    u32::try_from(n)
        .ok()
        .and_then(char::from_u32)
        .unwrap_or('\u{FFFD}')
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    #[test]
    fn case_conversion_returns_string() {
        assert_eq!(char_to_lower('A'), "a");
        assert_eq!(char_to_upper('a'), "A");
    }

    #[test]
    fn code_roundtrip() {
        assert_eq!(char_to_code('A'), 65);
        assert_eq!(char_from_code(65), 'A');
        assert_eq!(char_from_code(0x1F600), '\u{1F600}'); // 😀
    }

    #[test]
    fn from_code_out_of_range_is_replacement() {
        assert_eq!(char_from_code(-1), '\u{FFFD}');
        assert_eq!(char_from_code(0x0011_0000), '\u{FFFD}');
        assert_eq!(char_from_code(0xD800), '\u{FFFD}'); // lone surrogate
    }

    /// A code past `u32` is refused whole, never wrapped to its low 32 bits:
    /// `2^32 + 65` is not `'A'`.
    #[test]
    fn from_code_past_u32_is_replacement_not_wrapped() {
        assert_eq!(char_from_code((1_i64 << 32) + 65), '\u{FFFD}');
        assert_eq!(char_from_code(i64::MAX), '\u{FFFD}');
        assert_eq!(char_from_code(i64::MIN + 65), '\u{FFFD}');
    }

    /// `isDigit` admits exactly ASCII `0-9`: the neighbours `'/'` and `':'`, the
    /// Arabic-Indic `'٣'` and fullwidth `'０'` (both `Nd`), and the superscript
    /// `'²'` (`No`) are all refused.
    #[test]
    fn digit_is_ascii_only() {
        assert!(char_is_digit('0'));
        assert!(char_is_digit('9'));
        assert!(!char_is_digit('/'));
        assert!(!char_is_digit(':'));
        assert!(!char_is_digit('\u{0663}'));
        assert!(!char_is_digit('\u{FF10}'));
        assert!(!char_is_digit('\u{00B2}'));
    }

    /// The check alphabet is the parse alphabet: over every Unicode scalar,
    /// `isDigit c` holds exactly when `String.toInt` parses the one-character
    /// string `c`.
    #[test]
    fn digit_alphabet_is_the_to_int_alphabet() {
        let disagreements = (0..=u32::from(char::MAX))
            .filter_map(char::from_u32)
            .filter(|c| {
                let parses = matches!(
                    super::super::string::string_to_int(c.to_string()),
                    super::super::IpeMaybe::Just(_)
                );
                char_is_digit(*c) != parses
            })
            .count();
        assert_eq!(disagreements, 0);
    }

    #[test]
    fn hex_oct_match_elm() {
        // isHexDigit: 0-9 a-f A-F only (ASCII).
        assert!(char_is_hex_digit('0'));
        assert!(char_is_hex_digit('9'));
        assert!(char_is_hex_digit('a'));
        assert!(char_is_hex_digit('F'));
        assert!(!char_is_hex_digit('g'));
        assert!(!char_is_hex_digit('G'));

        // isOctDigit: 0-7 only.
        assert!(char_is_oct_digit('0'));
        assert!(char_is_oct_digit('7'));
        assert!(!char_is_oct_digit('8'));
        assert!(!char_is_oct_digit('9'));
        assert!(!char_is_oct_digit('a'));
    }
}
