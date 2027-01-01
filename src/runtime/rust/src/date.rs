//! Calendar dates: one day number per day, its civil fields, date layouts and
//! the strict RFC 3339 instant grammar.
//!
//! A [`Day`] is the number of days since 1970-01-01 in the proleptic Gregorian
//! calendar, and only a day between 0001-01-01 and 9999-12-31 is
//! representable. Every operation that can leave that range or meet malformed
//! text says so in its type: a refusal is a typed [`DateRefusal`] or
//! [`Rfc3339Refusal`], an out-of-range step is `None`. Nothing here trips.
//!
//! A [`DateLayout`] reads the same Go reference tokens as `Time.format`,
//! through the one tokenizer in [`crate::time`]. A layout holds the year, the
//! month and the day exactly once each, at the fixed widths 4, 2 and 2, so
//! `parse` inverts `format` for every day in range.

use std::cmp::Ordering;
use std::fmt::{self, Write as _};

use chrono::{Datelike, Months, NaiveDate};

use crate::error::IpeError;
use crate::instant::Instant;
use crate::time::{LayoutPiece, LayoutToken, parse_layout};

/// The day bounds, owned by the instant range so both have one source.
pub use crate::instant::{MAX_DAY, MIN_DAY, MS_PER_DAY};

/// The chrono day-from-CE number of 1970-01-01.
const EPOCH_CE_DAY: i64 = 719_163;

/// The first representable year.
const MIN_YEAR: i32 = 1;

/// The last representable year.
const MAX_YEAR: i32 = 9999;

/// The longest layout `DateLayout::parse` reads, in bytes.
pub const MAX_LAYOUT_BYTES: usize = 32;

/// The longest text `DateLayout::parse_day` and `parse_rfc3339` read, in bytes.
pub const MAX_INPUT_BYTES: usize = 64;

/// A civil field of a date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateField {
    /// The year, `2006` in a layout, four digits.
    Year,
    /// The month number, `01` in a layout, two digits.
    Month,
    /// The day of the month, `02` in a layout, two digits.
    Day,
}

impl DateField {
    /// The date field a layout token spells, if it spells one.
    const fn of_token(token: LayoutToken) -> Option<Self> {
        match token {
            LayoutToken::Year => Some(Self::Year),
            LayoutToken::Month => Some(Self::Month),
            LayoutToken::Day => Some(Self::Day),
            LayoutToken::Hour
            | LayoutToken::Minute
            | LayoutToken::Second
            | LayoutToken::MonthName
            | LayoutToken::WeekdayName
            | LayoutToken::ZoneName
            | LayoutToken::Millis
            | LayoutToken::Micros
            | LayoutToken::UpperMeridiem
            | LayoutToken::LowerMeridiem => None,
        }
    }

    /// The fixed number of digits the field takes in text.
    const fn width(self) -> usize {
        match self {
            Self::Year => 4,
            Self::Month | Self::Day => 2,
        }
    }

    /// The field's name in a refusal message.
    const fn name(self) -> &'static str {
        match self {
            Self::Year => "year",
            Self::Month => "month",
            Self::Day => "day",
        }
    }

    /// The field's layout token in a refusal message.
    const fn token(self) -> &'static str {
        match self {
            Self::Year => "2006",
            Self::Month => "01",
            Self::Day => "02",
        }
    }
}

/// Why a date layout, a date text or a civil date was refused.
///
/// No variant carries the refused text, so a message never echoes input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateRefusal {
    /// The layout is longer than [`MAX_LAYOUT_BYTES`].
    LayoutTooLong,
    /// The layout spells a reference token that is not a date field.
    LayoutNotADateToken,
    /// An ASCII letter or digit outside a date token.
    LayoutStrayLetterOrDigit,
    /// The layout lacks this field.
    LayoutFieldMissing(DateField),
    /// The layout spells this field more than once.
    LayoutFieldRepeated(DateField),
    /// The text is longer than [`MAX_INPUT_BYTES`].
    InputTooLong,
    /// The text's length differs from the layout's fixed width.
    WrongLength {
        /// The byte length every text of the layout has.
        expected: usize,
    },
    /// A separator differs from the layout's, byte for byte.
    SeparatorMismatch,
    /// The field is not all ASCII digits.
    NotDigits(DateField),
    /// The field is outside its range: year 1 to 9999, month 1 to 12, day 1
    /// to 31.
    OutOfRange(DateField),
    /// The month does not have that day.
    NoSuchDay,
}

impl DateRefusal {
    /// The `InvalidInput` error this refusal becomes.
    pub fn into_error<E: From<IpeError>>(self) -> E {
        IpeError::invalid_input(self.to_string()).into()
    }
}

impl fmt::Display for DateRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LayoutTooLong => write!(
                f,
                "a date layout is at most {MAX_LAYOUT_BYTES} bytes long"
            ),
            Self::LayoutNotADateToken => f.write_str(
                "a date layout takes only the date fields `2006`, `01` and `02`; time, name and zone fields are refused",
            ),
            Self::LayoutStrayLetterOrDigit => f.write_str(
                "a date layout's separators contain no ASCII letter or digit; only `2006`, `01` and `02` may",
            ),
            Self::LayoutFieldMissing(field) => write!(
                f,
                "a date layout needs the {} field `{}`",
                field.name(),
                field.token()
            ),
            Self::LayoutFieldRepeated(field) => write!(
                f,
                "a date layout spells the {} field `{}` only once",
                field.name(),
                field.token()
            ),
            Self::InputTooLong => {
                write!(f, "a date text is at most {MAX_INPUT_BYTES} bytes long")
            }
            Self::WrongLength { expected } => {
                write!(f, "a date in this layout is exactly {expected} bytes long")
            }
            Self::SeparatorMismatch => {
                f.write_str("a separator in the date differs from the layout's")
            }
            Self::NotDigits(field) => write!(
                f,
                "the date's {} is not {} ASCII digits",
                field.name(),
                field.width()
            ),
            Self::OutOfRange(field) => match field {
                DateField::Year => f.write_str("the date's year is outside 1 to 9999"),
                DateField::Month => f.write_str("the date's month is outside 1 to 12"),
                DateField::Day => f.write_str("the date's day is outside 1 to 31"),
            },
            Self::NoSuchDay => f.write_str("the date's month does not have that day"),
        }
    }
}

/// A calendar day between 0001-01-01 and 9999-12-31.
///
/// The private date is in range by construction, so every accessor and
/// `DateLayout::format` are total.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(NaiveDate);

impl Day {
    /// The day with this day number, if it lies between [`MIN_DAY`] and
    /// [`MAX_DAY`].
    #[must_use]
    pub fn from_number(number: i64) -> Option<Self> {
        if !(MIN_DAY..=MAX_DAY).contains(&number) {
            return None;
        }
        let ce = i32::try_from(number.checked_add(EPOCH_CE_DAY)?).ok()?;
        NaiveDate::from_num_days_from_ce_opt(ce).and_then(Self::from_date)
    }

    /// The day from a year, a month and a day of the month.
    ///
    /// # Errors
    ///
    /// Refuses a year outside 1 to 9999, a month outside 1 to 12, a day
    /// outside 1 to 31, and a day the month does not have.
    pub fn from_calendar(year: i64, month: i64, day: i64) -> Result<Self, DateRefusal> {
        let year = i32::try_from(year)
            .ok()
            .filter(|y| (MIN_YEAR..=MAX_YEAR).contains(y))
            .ok_or(DateRefusal::OutOfRange(DateField::Year))?;
        let month = u32::try_from(month)
            .ok()
            .filter(|m| (1..=12).contains(m))
            .ok_or(DateRefusal::OutOfRange(DateField::Month))?;
        let day = u32::try_from(day)
            .ok()
            .filter(|d| (1..=31).contains(d))
            .ok_or(DateRefusal::OutOfRange(DateField::Day))?;
        NaiveDate::from_ymd_opt(year, month, day)
            .map(Self)
            .ok_or(DateRefusal::NoSuchDay)
    }

    /// The date, if its year is in range.
    fn from_date(date: NaiveDate) -> Option<Self> {
        (MIN_YEAR..=MAX_YEAR)
            .contains(&date.year())
            .then_some(Self(date))
    }

    /// The day number: days since 1970-01-01.
    #[must_use]
    pub fn number(self) -> i64 {
        i64::from(self.0.num_days_from_ce()) - EPOCH_CE_DAY
    }

    /// The year, 1 to 9999.
    #[must_use]
    pub fn year(self) -> i64 {
        i64::from(self.0.year())
    }

    /// The month, 1 to 12.
    #[must_use]
    pub fn month(self) -> i64 {
        i64::from(self.0.month())
    }

    /// The day of the month, 1 to 31.
    #[must_use]
    pub fn day(self) -> i64 {
        i64::from(self.0.day())
    }

    /// The day `days` later, or earlier when negative, if it is in range.
    #[must_use]
    pub fn add_days(self, days: i64) -> Option<Self> {
        Self::from_number(self.number().checked_add(days)?)
    }

    /// The day `months` later, or earlier when negative, clamped to the
    /// target month's last day, if it is in range.
    ///
    /// Clamping does not chain: one month after 31/01 is 28/02, and one more
    /// is 28/03, while two months after 31/01 is 31/03.
    #[must_use]
    pub fn add_months(self, months: i64) -> Option<Self> {
        let step = Months::new(u32::try_from(months.unsigned_abs()).ok()?);
        let date = if months < 0 {
            self.0.checked_sub_months(step)
        } else {
            self.0.checked_add_months(step)
        };
        date.and_then(Self::from_date)
    }

    /// The number of days from `earlier` to `self`, negative when `self` is
    /// the earlier day.
    #[must_use]
    pub fn diff_days(self, earlier: Self) -> i64 {
        // Both numbers lie within `MIN_DAY..=MAX_DAY`, so the difference fits.
        self.number() - earlier.number()
    }

    /// How `self` orders against `other`.
    #[must_use]
    pub fn compare(self, other: Self) -> Ordering {
        self.cmp(&other)
    }

    /// The ISO 8601 calendar date `YYYY-MM-DD`.
    #[must_use]
    pub fn to_iso(self) -> String {
        DateLayout::iso().format(self)
    }

    /// The day an ISO 8601 calendar date `YYYY-MM-DD` names.
    ///
    /// # Errors
    ///
    /// Refuses what [`DateLayout::parse_day`] refuses under `2006-01-02`.
    pub fn from_iso(text: &str) -> Result<Self, DateRefusal> {
        DateLayout::iso().parse_day(text)
    }
}

/// The order in which a layout spells the year, the month and the day.
///
/// Each variant names all three fields once, so no layout can lack or repeat
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldOrder {
    /// Year, month, day.
    Ymd,
    /// Year, day, month.
    Ydm,
    /// Month, year, day.
    Myd,
    /// Month, day, year.
    Mdy,
    /// Day, year, month.
    Dym,
    /// Day, month, year.
    Dmy,
}

impl FieldOrder {
    /// The order these three fields spell, if each field appears once.
    const fn of(fields: [DateField; 3]) -> Option<Self> {
        use DateField::{Day as D, Month as M, Year as Y};
        match fields {
            [Y, M, D] => Some(Self::Ymd),
            [Y, D, M] => Some(Self::Ydm),
            [M, Y, D] => Some(Self::Myd),
            [M, D, Y] => Some(Self::Mdy),
            [D, Y, M] => Some(Self::Dym),
            [D, M, Y] => Some(Self::Dmy),
            _ => None,
        }
    }

    /// The fields in layout order.
    const fn fields(self) -> [DateField; 3] {
        use DateField::{Day as D, Month as M, Year as Y};
        match self {
            Self::Ymd => [Y, M, D],
            Self::Ydm => [Y, D, M],
            Self::Myd => [M, Y, D],
            Self::Mdy => [M, D, Y],
            Self::Dym => [D, Y, M],
            Self::Dmy => [D, M, Y],
        }
    }

    /// The year, month and day from values read in layout order.
    const fn civil(self, [a, b, c]: [i64; 3]) -> (i64, i64, i64) {
        match self {
            Self::Ymd => (a, b, c),
            Self::Ydm => (a, c, b),
            Self::Myd => (b, a, c),
            Self::Mdy => (c, a, b),
            Self::Dym => (b, c, a),
            Self::Dmy => (c, b, a),
        }
    }
}

/// A date layout parsed once: separators around the year, the month and the
/// day, each spelled exactly once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DateLayout {
    /// The separator text before the first field.
    lead: String,
    /// The order of the three fields.
    order: FieldOrder,
    /// The separator text after each field, in layout order.
    trails: [String; 3],
}

impl DateLayout {
    /// The ISO 8601 calendar-date layout `2006-01-02`.
    fn iso() -> Self {
        Self {
            lead: String::new(),
            order: FieldOrder::Ymd,
            trails: ["-".to_owned(), "-".to_owned(), String::new()],
        }
    }

    /// Parses a layout in the Go reference tokens `2006`, `01` and `02`.
    ///
    /// # Errors
    ///
    /// Refuses a layout longer than [`MAX_LAYOUT_BYTES`], any reference token
    /// other than the three date fields, an ASCII letter or digit outside
    /// them, and a field missing or repeated.
    pub fn parse(layout: &str) -> Result<Self, DateRefusal> {
        if layout.len() > MAX_LAYOUT_BYTES {
            return Err(DateRefusal::LayoutTooLong);
        }
        let mut lead = String::new();
        let mut spelled: Vec<(DateField, String)> = Vec::with_capacity(3);
        for piece in parse_layout(layout) {
            match piece {
                LayoutPiece::Literal(text) => {
                    if text.bytes().any(|b| b.is_ascii_alphanumeric()) {
                        return Err(DateRefusal::LayoutStrayLetterOrDigit);
                    }
                    spelled
                        .last_mut()
                        .map_or(&mut lead, |(_, trail)| trail)
                        .push_str(text);
                }
                LayoutPiece::Token(token) => {
                    let field =
                        DateField::of_token(token).ok_or(DateRefusal::LayoutNotADateToken)?;
                    if spelled.iter().any(|(seen, _)| *seen == field) {
                        return Err(DateRefusal::LayoutFieldRepeated(field));
                    }
                    spelled.push((field, String::new()));
                }
            }
        }
        let Ok([(f0, t0), (f1, t1), (f2, t2)]) = <[(DateField, String); 3]>::try_from(spelled)
        else {
            return Err(Self::missing_field(layout));
        };
        let order = FieldOrder::of([f0, f1, f2]).ok_or_else(|| Self::missing_field(layout))?;
        Ok(Self {
            lead,
            order,
            trails: [t0, t1, t2],
        })
    }

    /// The refusal naming the first date field `layout` lacks.
    fn missing_field(layout: &str) -> DateRefusal {
        let spells = |field: DateField| {
            parse_layout(layout).any(|piece| {
                matches!(piece, LayoutPiece::Token(token) if DateField::of_token(token) == Some(field))
            })
        };
        let field = [DateField::Year, DateField::Month]
            .into_iter()
            .find(|field| !spells(*field))
            .unwrap_or(DateField::Day);
        DateRefusal::LayoutFieldMissing(field)
    }

    /// The layout text `DateLayout::parse` reads back as `self`.
    #[must_use]
    pub fn source(&self) -> String {
        let mut out = String::with_capacity(self.width());
        out.push_str(&self.lead);
        for (field, trail) in self.order.fields().into_iter().zip(&self.trails) {
            out.push_str(match field {
                DateField::Year => "2006",
                DateField::Month => "01",
                DateField::Day => "02",
            });
            out.push_str(trail);
        }
        out
    }

    /// The byte length of every text in this layout.
    fn width(&self) -> usize {
        self.trails
            .iter()
            .map(String::len)
            .chain(self.order.fields().map(DateField::width))
            .fold(self.lead.len(), usize::saturating_add)
    }

    /// The day in this layout; total, since every day has a four-digit year.
    #[must_use]
    pub fn format(&self, day: Day) -> String {
        let mut out = String::with_capacity(self.width());
        out.push_str(&self.lead);
        for (field, trail) in self.order.fields().into_iter().zip(&self.trails) {
            // Each width is the token's own constant; no input decides it.
            let _ = match field {
                DateField::Year => write!(out, "{:04}", day.0.year()),
                DateField::Month => write!(out, "{:02}", day.0.month()),
                DateField::Day => write!(out, "{:02}", day.0.day()),
            };
            out.push_str(trail);
        }
        out
    }

    /// The day `text` spells in this layout.
    ///
    /// # Errors
    ///
    /// Refuses text longer than [`MAX_INPUT_BYTES`], text whose length is not
    /// the layout's, a separator that differs byte for byte, a field that is
    /// not all ASCII digits, a field out of range, and a day the month lacks.
    pub fn parse_day(&self, text: &str) -> Result<Day, DateRefusal> {
        if text.len() > MAX_INPUT_BYTES {
            return Err(DateRefusal::InputTooLong);
        }
        let expected = self.width();
        if text.len() != expected {
            return Err(DateRefusal::WrongLength { expected });
        }
        let mut rest = text
            .as_bytes()
            .strip_prefix(self.lead.as_bytes())
            .ok_or(DateRefusal::SeparatorMismatch)?;
        let mut values = [0_i64; 3];
        for ((field, trail), value) in self
            .order
            .fields()
            .into_iter()
            .zip(&self.trails)
            .zip(&mut values)
        {
            let (digits, after) = rest
                .split_at_checked(field.width())
                .ok_or(DateRefusal::WrongLength { expected })?;
            *value = ascii_number(digits).ok_or(DateRefusal::NotDigits(field))?;
            rest = after
                .strip_prefix(trail.as_bytes())
                .ok_or(DateRefusal::SeparatorMismatch)?;
        }
        let (year, month, day) = self.order.civil(values);
        Day::from_calendar(year, month, day)
    }
}

/// The value of a run of at most four ASCII digits, refusing any other byte.
fn ascii_number(digits: &[u8]) -> Option<i64> {
    if digits.is_empty() || digits.len() > 4 {
        return None;
    }
    digits.iter().try_fold(0_i64, |acc, &b| {
        b.is_ascii_digit().then(|| acc * 10 + i64::from(b - b'0'))
    })
}

/// A day travels as its ISO 8601 text.
#[cfg(feature = "json")]
impl serde::Serialize for Day {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_iso())
    }
}

/// Read back only through [`Day::from_iso`].
#[cfg(feature = "json")]
impl<'de> serde::Deserialize<'de> for Day {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::from_iso(&text).map_err(serde::de::Error::custom)
    }
}

/// A layout travels as its source text.
#[cfg(feature = "json")]
impl serde::Serialize for DateLayout {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.source())
    }
}

/// Read back only through [`DateLayout::parse`].
#[cfg(feature = "json")]
impl<'de> serde::Deserialize<'de> for DateLayout {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Why an RFC 3339 instant was refused.
///
/// No variant carries the refused text, so a message never echoes input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rfc3339Refusal {
    /// The text is longer than [`MAX_INPUT_BYTES`].
    TooLong,
    /// The text is outside the RFC 3339 `date-time` grammar.
    Malformed,
    /// The text has no offset, so it names no instant.
    MissingOffset,
    /// The offset's hours exceed 23 or its minutes exceed 59.
    OffsetOutOfRange,
    /// The hour exceeds 23 or the minute exceeds 59.
    TimeOutOfRange,
    /// The second is 60; a leap second has no instant.
    LeapSecond,
    /// The fraction has a non-zero digit below the millisecond.
    SubMillisecond,
    /// The date does not exist or its year is outside 1 to 9999.
    Date(DateRefusal),
    /// The instant lies outside the [`Instant`] range.
    OutsideInstantRange,
}

impl Rfc3339Refusal {
    /// The `InvalidInput` error this refusal becomes.
    pub fn into_error<E: From<IpeError>>(self) -> E {
        IpeError::invalid_input(self.to_string()).into()
    }
}

impl fmt::Display for Rfc3339Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(
                f,
                "an RFC 3339 timestamp is at most {MAX_INPUT_BYTES} bytes long"
            ),
            Self::Malformed => f.write_str(
                "the text is not an RFC 3339 date-time `YYYY-MM-DDTHH:MM:SS[.fff](Z|+HH:MM|-HH:MM)`",
            ),
            Self::MissingOffset => f.write_str(
                "the RFC 3339 timestamp has no offset (`Z` or `+HH:MM`), so it names no instant",
            ),
            Self::OffsetOutOfRange => f.write_str(
                "the RFC 3339 offset's hours exceed 23 or its minutes exceed 59",
            ),
            Self::TimeOutOfRange => {
                f.write_str("the RFC 3339 hour exceeds 23 or its minute exceeds 59")
            }
            Self::LeapSecond => f.write_str(
                "the RFC 3339 second is 60; a leap second has no timestamp",
            ),
            Self::OutsideInstantRange => f.write_str(
                "the instant lies outside the range a timestamp holds (years 1 to 9999 in every zone)",
            ),
            Self::SubMillisecond => f.write_str(
                "the RFC 3339 fraction has a non-zero digit below the millisecond",
            ),
            Self::Date(refusal) => write!(f, "the RFC 3339 date is refused: {refusal}"),
        }
    }
}

/// A forward reader over the bytes of an RFC 3339 text.
struct Cursor<'a> {
    /// The bytes not yet read.
    rest: &'a [u8],
}

impl Cursor<'_> {
    /// Reads exactly `width` ASCII digits as a number.
    fn digits(&mut self, width: usize) -> Result<i64, Rfc3339Refusal> {
        let (digits, after) = self
            .rest
            .split_at_checked(width)
            .ok_or(Rfc3339Refusal::Malformed)?;
        let value = ascii_number(digits).ok_or(Rfc3339Refusal::Malformed)?;
        self.rest = after;
        Ok(value)
    }

    /// Reads one byte `accept` takes.
    fn byte(&mut self, accept: impl Fn(u8) -> bool) -> Result<u8, Rfc3339Refusal> {
        let (&first, after) = self
            .rest
            .split_first()
            .filter(|(b, _)| accept(**b))
            .ok_or(Rfc3339Refusal::Malformed)?;
        self.rest = after;
        Ok(first)
    }

    /// The next byte, unread.
    fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }
}

/// The Unix milliseconds an RFC 3339 `date-time` names.
///
/// `T`/`t` and `Z`/`z` are accepted, as RFC 3339 §5.6 allows. A fraction keeps
/// its first three digits; any further digit must be `0`.
///
/// # Errors
///
/// Refuses text longer than [`MAX_INPUT_BYTES`], anything outside the
/// grammar, a missing offset, an offset beyond `23:59`, an hour beyond 23 or a
/// minute beyond 59, second 60, a non-zero digit below the millisecond, and a
/// date that does not exist or lies outside years 1 to 9999.
pub fn parse_rfc3339(text: &str) -> Result<i64, Rfc3339Refusal> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(Rfc3339Refusal::TooLong);
    }
    let mut cur = Cursor {
        rest: text.as_bytes(),
    };
    let year = cur.digits(4)?;
    cur.byte(|b| b == b'-')?;
    let month = cur.digits(2)?;
    cur.byte(|b| b == b'-')?;
    let mday = cur.digits(2)?;
    cur.byte(|b| matches!(b, b'T' | b't'))?;
    let hour = cur.digits(2)?;
    cur.byte(|b| b == b':')?;
    let minute = cur.digits(2)?;
    cur.byte(|b| b == b':')?;
    let second = cur.digits(2)?;
    let millis = if cur.peek() == Some(b'.') {
        cur.byte(|b| b == b'.')?;
        fraction_millis(&mut cur)?
    } else {
        0
    };
    let offset_minutes = match cur.peek() {
        None => return Err(Rfc3339Refusal::MissingOffset),
        Some(b'Z' | b'z') => {
            cur.byte(|_| true)?;
            0
        }
        Some(b'+' | b'-') => {
            let sign = cur.byte(|_| true)?;
            let hours = cur.digits(2)?;
            cur.byte(|b| b == b':')?;
            let minutes = cur.digits(2)?;
            if hours > 23 || minutes > 59 {
                return Err(Rfc3339Refusal::OffsetOutOfRange);
            }
            let total = hours * 60 + minutes;
            if sign == b'-' { -total } else { total }
        }
        Some(_) => return Err(Rfc3339Refusal::Malformed),
    };
    if !cur.rest.is_empty() {
        return Err(Rfc3339Refusal::Malformed);
    }
    if hour > 23 || minute > 59 {
        return Err(Rfc3339Refusal::TimeOutOfRange);
    }
    if second == 60 {
        return Err(Rfc3339Refusal::LeapSecond);
    }
    if second > 59 {
        return Err(Rfc3339Refusal::TimeOutOfRange);
    }
    let day = Day::from_calendar(year, month, mday).map_err(Rfc3339Refusal::Date)?;
    // Every term is bounded by the checks above, so this sum cannot overflow:
    // `|day| * MS_PER_DAY` stays below 2^49.
    let local =
        day.number() * MS_PER_DAY + hour * 3_600_000 + minute * 60_000 + second * 1_000 + millis;
    Ok(local - offset_minutes * 60_000)
}

/// [`parse_rfc3339`] into a bounded [`Instant`].
///
/// # Errors
///
/// Refuses what [`parse_rfc3339`] refuses, and an instant outside the
/// [`Instant`] range.
pub fn parse_rfc3339_instant(text: &str) -> Result<Instant, Rfc3339Refusal> {
    Instant::from_unix_millis(parse_rfc3339(text)?).ok_or(Rfc3339Refusal::OutsideInstantRange)
}

/// Reads the digits after a fraction's `.`: at least one, the first three as
/// milliseconds, every later one `0`.
fn fraction_millis(cur: &mut Cursor<'_>) -> Result<i64, Rfc3339Refusal> {
    let len = cur.rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let (digits, after) = cur
        .rest
        .split_at_checked(len)
        .filter(|(digits, _)| !digits.is_empty())
        .ok_or(Rfc3339Refusal::Malformed)?;
    let (kept, below) = digits.split_at_checked(3).unwrap_or((digits, &[]));
    if below.iter().any(|&b| b != b'0') {
        return Err(Rfc3339Refusal::SubMillisecond);
    }
    let scale = match kept.len() {
        1 => 100,
        2 => 10,
        _ => 1,
    };
    let value = ascii_number(kept).ok_or(Rfc3339Refusal::Malformed)?;
    cur.rest = after;
    Ok(value * scale)
}

/// The RFC 3339 text of the instant `millis` at a fixed UTC offset, with
/// milliseconds and a numeric offset, if its local date is in range.
///
/// An offset with a seconds part, which only historical local mean times
/// have, is written truncated to whole minutes and the local time follows the
/// written offset, so the text names exactly `millis` and re-parses to it.
#[must_use]
pub fn format_rfc3339_at_offset(millis: i64, offset_seconds: i32) -> Option<String> {
    let offset_minutes = i64::from(offset_seconds / 60);
    let local = millis.checked_add(offset_minutes.checked_mul(60_000)?)?;
    let day = Day::from_number(local.div_euclid(MS_PER_DAY))?;
    let of_day = local.rem_euclid(MS_PER_DAY);
    let (hours, minutes) = (offset_minutes.abs() / 60, offset_minutes.abs() % 60);
    if hours > 23 {
        return None;
    }
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let mut out = String::with_capacity(29);
    out.push_str(&day.to_iso());
    let _ = write!(
        out,
        "T{:02}:{:02}:{:02}.{:03}{sign}{hours:02}:{minutes:02}",
        of_day / 3_600_000,
        of_day / 60_000 % 60,
        of_day / 1_000 % 60,
        of_day % 1_000,
    );
    Some(out)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{
        DateField, DateLayout, DateRefusal, Day, MAX_DAY, MIN_DAY, Rfc3339Refusal,
        format_rfc3339_at_offset, parse_rfc3339,
    };
    use chrono::{Datelike, NaiveDate};

    fn day(year: i64, month: i64, mday: i64) -> Day {
        let parsed = Day::from_calendar(year, month, mday);
        assert!(parsed.is_ok(), "{year}-{month}-{mday}: {parsed:?}");
        parsed.unwrap_or_else(|_| Day::from_number(0).unwrap_or(Day(NaiveDate::MIN)))
    }

    fn layout(text: &str) -> DateLayout {
        let parsed = DateLayout::parse(text);
        assert!(parsed.is_ok(), "{text}: {parsed:?}");
        parsed.unwrap_or_else(|_| DateLayout::iso())
    }

    #[test]
    fn range_ends_match_chrono() {
        let first = NaiveDate::from_ymd_opt(1, 1, 1).map(|d| d.num_days_from_ce());
        let last = NaiveDate::from_ymd_opt(9999, 12, 31).map(|d| d.num_days_from_ce());
        let epoch = NaiveDate::from_ymd_opt(1970, 1, 1).map(|d| d.num_days_from_ce());
        assert_eq!(
            first.zip(epoch).map(|(f, e)| i64::from(f - e)),
            Some(MIN_DAY)
        );
        assert_eq!(
            last.zip(epoch).map(|(l, e)| i64::from(l - e)),
            Some(MAX_DAY)
        );
        assert_eq!(day(1, 1, 1).number(), MIN_DAY);
        assert_eq!(day(9999, 12, 31).number(), MAX_DAY);
        assert_eq!(day(1970, 1, 1).number(), 0);
    }

    #[test]
    fn day_number_is_refused_one_past_each_end() {
        assert!(Day::from_number(MIN_DAY).is_some());
        assert!(Day::from_number(MIN_DAY - 1).is_none());
        assert!(Day::from_number(MAX_DAY).is_some());
        assert!(Day::from_number(MAX_DAY + 1).is_none());
        assert!(Day::from_number(i64::MIN).is_none());
        assert!(Day::from_number(i64::MAX).is_none());
    }

    #[test]
    fn every_day_number_in_range_round_trips() {
        for number in [MIN_DAY, -1, 0, 1, 19_689, MAX_DAY] {
            assert_eq!(Day::from_number(number).map(Day::number), Some(number));
        }
    }

    #[test]
    fn from_calendar_refuses_each_field_past_its_range() {
        assert!(Day::from_calendar(1, 1, 1).is_ok());
        assert_eq!(
            Day::from_calendar(0, 1, 1),
            Err(DateRefusal::OutOfRange(DateField::Year))
        );
        assert!(Day::from_calendar(9999, 1, 1).is_ok());
        assert_eq!(
            Day::from_calendar(10_000, 1, 1),
            Err(DateRefusal::OutOfRange(DateField::Year))
        );
        assert!(Day::from_calendar(2026, 12, 1).is_ok());
        assert_eq!(
            Day::from_calendar(2026, 13, 1),
            Err(DateRefusal::OutOfRange(DateField::Month))
        );
        assert_eq!(
            Day::from_calendar(2026, 0, 1),
            Err(DateRefusal::OutOfRange(DateField::Month))
        );
        assert!(Day::from_calendar(2026, 1, 31).is_ok());
        assert_eq!(
            Day::from_calendar(2026, 1, 32),
            Err(DateRefusal::OutOfRange(DateField::Day))
        );
        assert_eq!(
            Day::from_calendar(2026, 1, 0),
            Err(DateRefusal::OutOfRange(DateField::Day))
        );
        assert_eq!(
            Day::from_calendar(i64::MAX, 1, 1),
            Err(DateRefusal::OutOfRange(DateField::Year))
        );
    }

    #[test]
    fn from_calendar_refuses_a_day_the_month_lacks() {
        assert!(Day::from_calendar(2028, 2, 29).is_ok());
        assert_eq!(Day::from_calendar(2027, 2, 29), Err(DateRefusal::NoSuchDay));
        assert!(Day::from_calendar(2026, 4, 30).is_ok());
        assert_eq!(Day::from_calendar(2026, 4, 31), Err(DateRefusal::NoSuchDay));
    }

    #[test]
    fn add_months_clamps_to_the_last_day() {
        assert_eq!(day(2026, 1, 31).add_months(1), Some(day(2026, 2, 28)));
        assert_eq!(day(2028, 1, 31).add_months(1), Some(day(2028, 2, 29)));
        assert_eq!(day(2026, 3, 31).add_months(-1), Some(day(2026, 2, 28)));
        assert_eq!(day(2026, 1, 31).add_months(2), Some(day(2026, 3, 31)));
        assert_eq!(day(2026, 1, 15).add_months(0), Some(day(2026, 1, 15)));
    }

    #[test]
    fn add_months_out_of_range_is_none() {
        assert_eq!(day(9999, 11, 30).add_months(1), Some(day(9999, 12, 30)));
        assert_eq!(day(9999, 12, 1).add_months(1), None);
        assert_eq!(day(1, 2, 1).add_months(-1), Some(day(1, 1, 1)));
        assert_eq!(day(1, 1, 31).add_months(-1), None);
        assert_eq!(day(2026, 1, 1).add_months(i64::MAX), None);
        assert_eq!(day(2026, 1, 1).add_months(i64::MIN), None);
        assert_eq!(day(2026, 1, 1).add_months(i64::from(u32::MAX)), None);
    }

    #[test]
    fn add_days_past_either_end_is_none() {
        assert_eq!(day(9999, 12, 30).add_days(1), Some(day(9999, 12, 31)));
        assert_eq!(day(9999, 12, 31).add_days(1), None);
        assert_eq!(day(1, 1, 2).add_days(-1), Some(day(1, 1, 1)));
        assert_eq!(day(1, 1, 1).add_days(-1), None);
        assert_eq!(day(2026, 1, 1).add_days(i64::MAX), None);
        assert_eq!(day(2026, 1, 1).add_days(i64::MIN), None);
        assert_eq!(day(2026, 2, 28).add_days(1), Some(day(2026, 3, 1)));
    }

    #[test]
    fn diff_days_and_compare_agree() {
        let early = day(2026, 1, 1);
        let late = day(2026, 3, 1);
        assert_eq!(late.diff_days(early), 59);
        assert_eq!(early.diff_days(late), -59);
        assert_eq!(day(9999, 12, 31).diff_days(day(1, 1, 1)), MAX_DAY - MIN_DAY);
        assert_eq!(early.compare(late), std::cmp::Ordering::Less);
        assert_eq!(late.compare(early), std::cmp::Ordering::Greater);
        assert_eq!(early.compare(early), std::cmp::Ordering::Equal);
    }

    #[test]
    fn iso_layout_is_the_parsed_reference_layout() {
        assert_eq!(DateLayout::parse("2006-01-02"), Ok(DateLayout::iso()));
        assert_eq!(day(2026, 11, 28).to_iso(), "2026-11-28");
        assert_eq!(day(1, 1, 1).to_iso(), "0001-01-01");
        assert_eq!(Day::from_iso("2026-11-28"), Ok(day(2026, 11, 28)));
    }

    #[test]
    fn layout_longer_than_the_cap_is_refused() {
        let at_cap = format!("2006-01-02{}", "-".repeat(22));
        assert_eq!(at_cap.len(), 32);
        assert!(DateLayout::parse(&at_cap).is_ok());
        let past_cap = format!("{at_cap}-");
        assert_eq!(
            DateLayout::parse(&past_cap),
            Err(DateRefusal::LayoutTooLong)
        );
    }

    #[test]
    fn layout_refuses_every_non_date_token() {
        assert!(DateLayout::parse("02/01/2006").is_ok());
        for text in [
            "2006-01-02 15",
            "2006-01-02 04",
            "2006-01-02 05",
            "Jan 02 2006 01",
            "Mon 2006-01-02",
            "2006-01-02 MST",
            "2006-01-02.000",
            "2006-01-02.000000",
            "2006-01-02 PM",
            "2006-01-02 pm",
        ] {
            assert_eq!(
                DateLayout::parse(text),
                Err(DateRefusal::LayoutNotADateToken),
                "{text}"
            );
        }
    }

    #[test]
    fn layout_refuses_a_stray_letter_or_digit() {
        assert!(DateLayout::parse("2006/01/02").is_ok());
        for text in [
            "06/01/02",
            "_2/01/2006",
            "2006-01-02x",
            "d2006-01-02",
            "2006-1-02",
        ] {
            assert_eq!(
                DateLayout::parse(text),
                Err(DateRefusal::LayoutStrayLetterOrDigit),
                "{text}"
            );
        }
    }

    #[test]
    fn layout_refuses_a_missing_field() {
        assert!(DateLayout::parse("01.02.2006").is_ok());
        assert_eq!(
            DateLayout::parse("01/02"),
            Err(DateRefusal::LayoutFieldMissing(DateField::Year))
        );
        assert_eq!(
            DateLayout::parse("2006/02"),
            Err(DateRefusal::LayoutFieldMissing(DateField::Month))
        );
        assert_eq!(
            DateLayout::parse("2006/01"),
            Err(DateRefusal::LayoutFieldMissing(DateField::Day))
        );
        assert_eq!(
            DateLayout::parse(""),
            Err(DateRefusal::LayoutFieldMissing(DateField::Year))
        );
    }

    #[test]
    fn layout_refuses_a_repeated_field() {
        assert!(DateLayout::parse("2006 01 02").is_ok());
        assert_eq!(
            DateLayout::parse("2006 01 02 2006"),
            Err(DateRefusal::LayoutFieldRepeated(DateField::Year))
        );
        assert_eq!(
            DateLayout::parse("01 01 02 2006"),
            Err(DateRefusal::LayoutFieldRepeated(DateField::Month))
        );
        assert_eq!(
            DateLayout::parse("02 2006 01 02"),
            Err(DateRefusal::LayoutFieldRepeated(DateField::Day))
        );
    }

    #[test]
    fn layout_accepts_non_ascii_separators_byte_for_byte() {
        let dotted = layout("02 · 01 · 2006");
        assert_eq!(dotted.format(day(2026, 11, 28)), "28 · 11 · 2026");
        assert_eq!(dotted.parse_day("28 · 11 · 2026"), Ok(day(2026, 11, 28)));
        assert_eq!(
            dotted.parse_day("28 . 11 . 2026"),
            Err(DateRefusal::WrongLength { expected: 16 })
        );
    }

    #[test]
    fn parse_accepts_the_last_day_and_refuses_the_next() {
        let br = layout("02/01/2006");
        assert_eq!(br.parse_day("28/02/2027"), Ok(day(2027, 2, 28)));
        assert_eq!(br.parse_day("29/02/2027"), Err(DateRefusal::NoSuchDay));
        assert_eq!(br.parse_day("30/04/2026"), Ok(day(2026, 4, 30)));
        assert_eq!(br.parse_day("31/04/2026"), Err(DateRefusal::NoSuchDay));
        assert_eq!(br.parse_day("28/02/2026"), Ok(day(2026, 2, 28)));
        assert_eq!(br.parse_day("31/02/2026"), Err(DateRefusal::NoSuchDay));
    }

    #[test]
    fn parse_refuses_input_past_the_cap_first() {
        let br = layout("02/01/2006");
        let at_cap = "x".repeat(64);
        assert_eq!(
            br.parse_day(&at_cap),
            Err(DateRefusal::WrongLength { expected: 10 })
        );
        let past_cap = "x".repeat(65);
        assert_eq!(br.parse_day(&past_cap), Err(DateRefusal::InputTooLong));
    }

    #[test]
    fn parse_refuses_the_wrong_length() {
        let br = layout("02/01/2006");
        assert!(br.parse_day("01/02/2026").is_ok());
        for text in ["1/2/2026", "01/02/26", "01/02/20260", ""] {
            assert_eq!(
                br.parse_day(text),
                Err(DateRefusal::WrongLength { expected: 10 }),
                "{text}"
            );
        }
    }

    #[test]
    fn parse_refuses_a_separator_mismatch() {
        let br = layout("02/01/2006");
        assert!(br.parse_day("01/02/2026").is_ok());
        assert_eq!(
            br.parse_day("01-02/2026"),
            Err(DateRefusal::SeparatorMismatch)
        );
        assert_eq!(
            br.parse_day("01/02-2026"),
            Err(DateRefusal::SeparatorMismatch)
        );
        let led = layout("[2006-01-02]");
        assert!(led.parse_day("[2026-01-02]").is_ok());
        assert_eq!(
            led.parse_day("(2026-01-02]"),
            Err(DateRefusal::SeparatorMismatch)
        );
        assert_eq!(
            led.parse_day("[2026-01-02)"),
            Err(DateRefusal::SeparatorMismatch)
        );
    }

    #[test]
    fn parse_refuses_a_field_that_is_not_all_digits() {
        let br = layout("02/01/2006");
        assert!(br.parse_day("01/01/2026").is_ok());
        for (text, field) in [
            ("+1/01/2026", DateField::Day),
            ("-1/01/2026", DateField::Day),
            (" 1/01/2026", DateField::Day),
            ("01/+1/2026", DateField::Month),
            ("01/01/+026", DateField::Year),
            ("01/01/2O26", DateField::Year),
        ] {
            assert_eq!(
                br.parse_day(text),
                Err(DateRefusal::NotDigits(field)),
                "{text}"
            );
        }
        // A full-width digit is three bytes, so the length check refuses it
        // first; with the length padded away it is still not an ASCII digit.
        assert!(br.parse_day("０1/01/2026").is_err());
        let wide = layout("2006-01-02");
        assert_eq!(
            wide.parse_day("２0-01-02"),
            Err(DateRefusal::NotDigits(DateField::Year))
        );
    }

    #[test]
    fn parse_refuses_each_field_out_of_range() {
        let br = layout("02/01/2006");
        assert!(br.parse_day("01/12/2026").is_ok());
        assert_eq!(
            br.parse_day("01/13/2026"),
            Err(DateRefusal::OutOfRange(DateField::Month))
        );
        assert_eq!(
            br.parse_day("01/00/2026"),
            Err(DateRefusal::OutOfRange(DateField::Month))
        );
        assert!(br.parse_day("31/01/2026").is_ok());
        assert_eq!(
            br.parse_day("32/01/2026"),
            Err(DateRefusal::OutOfRange(DateField::Day))
        );
        assert_eq!(
            br.parse_day("00/01/2026"),
            Err(DateRefusal::OutOfRange(DateField::Day))
        );
        assert!(br.parse_day("01/01/0001").is_ok());
        assert_eq!(
            br.parse_day("01/01/0000"),
            Err(DateRefusal::OutOfRange(DateField::Year))
        );
    }

    #[test]
    fn parse_inverts_format_at_the_edges() {
        for text in [
            "2006-01-02",
            "02/01/2006",
            "01.02.2006",
            "20060102",
            "2006 02 01",
        ] {
            let l = layout(text);
            for d in [
                day(1, 1, 1),
                day(9999, 12, 31),
                day(2028, 2, 29),
                day(2026, 12, 31),
                day(1970, 1, 1),
            ] {
                assert_eq!(l.parse_day(&l.format(d)), Ok(d), "{text} {d:?}");
            }
        }
    }

    #[test]
    fn refusal_messages_never_echo_input() {
        let br = layout("02/01/2006");
        let refused = br.parse_day("31/02/2026");
        assert!(matches!(refused, Err(DateRefusal::NoSuchDay)));
        let Err(refusal) = refused else { return };
        let message = refusal.to_string();
        assert!(!message.contains("31/02"), "{message}");
        let err: crate::error::IpeError = refusal.into_error();
        assert!(matches!(
            err,
            crate::error::IpeError::Error(crate::error::IpeErrorKind::InvalidInput, _)
        ));
    }

    #[test]
    fn rfc3339_parses_utc_and_offsets() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(parse_rfc3339("1970-01-01t00:00:00z"), Ok(0));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00.5Z"), Ok(500));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00.12Z"), Ok(120));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00.123000Z"), Ok(123));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00-03:00"), Ok(10_800_000));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00+23:59"), Ok(-86_340_000));
        assert_eq!(
            parse_rfc3339("2026-11-28T10:15:00.000-03:00"),
            Ok(1_795_871_700_000)
        );
    }

    #[test]
    fn rfc3339_refuses_input_past_the_cap_first() {
        let at_cap = format!("1970-01-01T00:00:00.{}Z", "0".repeat(43));
        assert_eq!(at_cap.len(), 64);
        assert_eq!(parse_rfc3339(&at_cap), Ok(0));
        let past_cap = format!("1970-01-01T00:00:00.{}Z", "0".repeat(44));
        assert_eq!(parse_rfc3339(&past_cap), Err(Rfc3339Refusal::TooLong));
    }

    #[test]
    fn rfc3339_refuses_text_outside_the_grammar() {
        assert!(parse_rfc3339("2026-11-28T10:15:00Z").is_ok());
        for text in [
            "2026-11-28 10:15:00Z",
            "2026-11-28T10:15Z",
            "2026-11-28T10:15:00.Z",
            "2026-11-28T10:15:00ZZ",
            "2026-11-28T10:15:00+0300",
            "2026-11-28T10:15:00+03",
            "+2026-11-28T10:15:00Z",
            "26-11-28T10:15:00Z",
            "2026-11-28T10:15:00 Z",
            "2026-11-28T1:15:00Z",
            "",
        ] {
            assert_eq!(
                parse_rfc3339(text),
                Err(Rfc3339Refusal::Malformed),
                "{text}"
            );
        }
    }

    #[test]
    fn rfc3339_refuses_a_missing_offset() {
        assert!(parse_rfc3339("2026-11-28T10:15:00.123Z").is_ok());
        assert_eq!(
            parse_rfc3339("2026-11-28T10:15:00"),
            Err(Rfc3339Refusal::MissingOffset)
        );
        assert_eq!(
            parse_rfc3339("2026-11-28T10:15:00.123"),
            Err(Rfc3339Refusal::MissingOffset)
        );
    }

    #[test]
    fn rfc3339_refuses_an_offset_out_of_range() {
        assert!(parse_rfc3339("2026-11-28T10:15:00+23:59").is_ok());
        assert_eq!(
            parse_rfc3339("2026-11-28T10:15:00+24:00"),
            Err(Rfc3339Refusal::OffsetOutOfRange)
        );
        assert_eq!(
            parse_rfc3339("2026-11-28T10:15:00-00:60"),
            Err(Rfc3339Refusal::OffsetOutOfRange)
        );
    }

    #[test]
    fn rfc3339_refuses_a_time_out_of_range() {
        assert!(parse_rfc3339("2026-11-28T23:59:59Z").is_ok());
        assert_eq!(
            parse_rfc3339("2026-11-28T24:00:00Z"),
            Err(Rfc3339Refusal::TimeOutOfRange)
        );
        assert_eq!(
            parse_rfc3339("2026-11-28T23:60:00Z"),
            Err(Rfc3339Refusal::TimeOutOfRange)
        );
        assert_eq!(
            parse_rfc3339("2026-11-28T23:59:61Z"),
            Err(Rfc3339Refusal::TimeOutOfRange)
        );
    }

    #[test]
    fn rfc3339_refuses_a_leap_second() {
        assert!(parse_rfc3339("2016-12-31T23:59:59Z").is_ok());
        assert_eq!(
            parse_rfc3339("2016-12-31T23:59:60Z"),
            Err(Rfc3339Refusal::LeapSecond)
        );
    }

    #[test]
    fn rfc3339_refuses_a_digit_below_the_millisecond() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00.0010Z"), Ok(1));
        assert_eq!(
            parse_rfc3339("1970-01-01T00:00:00.0001Z"),
            Err(Rfc3339Refusal::SubMillisecond)
        );
        assert_eq!(
            parse_rfc3339("1970-01-01T00:00:00.999999999Z"),
            Err(Rfc3339Refusal::SubMillisecond)
        );
    }

    #[test]
    fn rfc3339_refuses_a_date_that_does_not_exist() {
        assert!(parse_rfc3339("2028-02-29T00:00:00Z").is_ok());
        assert_eq!(
            parse_rfc3339("2027-02-29T00:00:00Z"),
            Err(Rfc3339Refusal::Date(DateRefusal::NoSuchDay))
        );
        assert!(parse_rfc3339("0001-01-01T00:00:00Z").is_ok());
        assert_eq!(
            parse_rfc3339("0000-12-31T00:00:00Z"),
            Err(Rfc3339Refusal::Date(DateRefusal::OutOfRange(
                DateField::Year
            )))
        );
        assert_eq!(
            parse_rfc3339("2026-13-01T00:00:00Z"),
            Err(Rfc3339Refusal::Date(DateRefusal::OutOfRange(
                DateField::Month
            )))
        );
    }

    #[test]
    fn rfc3339_format_then_parse_is_the_same_instant() {
        for (millis, offset) in [
            (0, 0),
            (1_795_871_700_123, -10_800),
            (1_541_419_200_000, -7_200),
            (-1, 0),
            (-1, 50_400),
            (MIN_DAY * 86_400_000, 0),
            (MAX_DAY * 86_400_000 + 86_399_999, 0),
            (-1_700_000_000_000, -11_188),
        ] {
            let text = format_rfc3339_at_offset(millis, offset);
            assert!(text.is_some(), "{millis} {offset}");
            let Some(text) = text else { return };
            assert_eq!(parse_rfc3339(&text), Ok(millis), "{text}");
        }
        assert_eq!(
            format_rfc3339_at_offset(0, 0).as_deref(),
            Some("1970-01-01T00:00:00.000+00:00")
        );
        assert_eq!(
            format_rfc3339_at_offset(1_795_871_700_000, -10_800).as_deref(),
            Some("2026-11-28T10:15:00.000-03:00")
        );
    }

    #[test]
    fn rfc3339_format_outside_the_year_range_is_none() {
        assert!(format_rfc3339_at_offset(MIN_DAY * 86_400_000, 0).is_some());
        assert_eq!(format_rfc3339_at_offset(MIN_DAY * 86_400_000 - 1, 0), None);
        assert_eq!(format_rfc3339_at_offset(MIN_DAY * 86_400_000, -60), None);
        assert_eq!(format_rfc3339_at_offset(i64::MAX, 3_600), None);
        assert_eq!(format_rfc3339_at_offset(i64::MIN, 0), None);
        assert!(format_rfc3339_at_offset(0, 23 * 3_600 + 59 * 60).is_some());
        assert_eq!(format_rfc3339_at_offset(0, 24 * 3_600), None);
    }

    #[test]
    fn year_accessors_cover_the_whole_range() {
        let first = day(1, 1, 1);
        assert_eq!((first.year(), first.month(), first.day()), (1, 1, 1));
        let last = day(9999, 12, 31);
        assert_eq!((last.year(), last.month(), last.day()), (9999, 12, 31));
        assert_eq!(last.0.year(), 9999);
    }

    #[test]
    fn layout_source_round_trips() {
        for text in [
            "2006-01-02",
            "2006/02/01",
            "01.2006.02",
            "01/02/2006",
            "02 2006 01",
            "[02/01/2006]",
        ] {
            let layout = super::DateLayout::parse(text);
            assert_eq!(
                layout.as_ref().ok().map(super::DateLayout::source),
                Some(text.to_owned())
            );
        }
    }

    #[test]
    fn parse_rfc3339_refuses_outside_the_instant_bound() {
        for text in ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59Z"] {
            assert_eq!(
                super::parse_rfc3339_instant(text),
                Err(super::Rfc3339Refusal::OutsideInstantRange),
                "{text}"
            );
        }
        assert!(super::parse_rfc3339_instant("2026-11-28T10:15:00Z").is_ok());
    }

    #[cfg(feature = "json")]
    #[test]
    fn day_serde_round_trips_through_iso() {
        let day = super::Day::from_calendar(2028, 2, 29).ok();
        let text = serde_json::to_string(&day).unwrap_or_default();
        assert_eq!(text, "\"2028-02-29\"");
        assert_eq!(
            serde_json::from_str::<Option<super::Day>>(&text).ok(),
            Some(day)
        );
    }

    #[cfg(feature = "json")]
    #[test]
    fn day_and_layout_deserialize_refuse_bad_values() {
        for refused in ["\"0000-01-01\"", "\"2026-02-30\"", "\"20785\"", "20785"] {
            assert!(
                serde_json::from_str::<super::Day>(refused).is_err(),
                "{refused}"
            );
        }
        for refused in ["\"15:04\"", "\"2006-01\""] {
            assert!(
                serde_json::from_str::<super::DateLayout>(refused).is_err(),
                "{refused}"
            );
        }
    }
}
