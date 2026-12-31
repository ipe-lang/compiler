//! A bounded instant: Unix milliseconds whose local date lies in years 1 to
//! 9999 in every time zone.
//!
//! An [`Instant`] can only be built inside `MIN_MILLIS..=MAX_MILLIS`, so no
//! reader of one has an out-of-range case: every offset a zone can have keeps
//! it between 0001-01-01 and 9999-12-31. Out-of-range input is `None`, a
//! deserialize error or a typed [`ClockRefusal`]; nothing clamps or trips.
//!
//! The day bounds live here, so the calendar-day range and the instant range
//! have one source.

use std::fmt;

use crate::error::IpeError;

/// The day number of 0001-01-01, the first representable day.
pub const MIN_DAY: i64 = -719_162;

/// The day number of 9999-12-31, the last representable day.
pub const MAX_DAY: i64 = 2_932_896;

/// Milliseconds in one day.
pub const MS_PER_DAY: i64 = 86_400_000;

/// The widest offset from UTC any zone can have, in seconds (25:59:59).
pub const MAX_OFFSET_SECONDS: i64 = 93_599;

/// The earliest instant, in Unix milliseconds (0001-01-02T01:59:59Z).
pub const MIN_MILLIS: i64 = MIN_DAY * MS_PER_DAY + MAX_OFFSET_SECONDS * 1_000;

/// The latest instant, in Unix milliseconds (9999-12-30T22:00:00.999Z).
pub const MAX_MILLIS: i64 = (MAX_DAY + 1) * MS_PER_DAY - 1 - MAX_OFFSET_SECONDS * 1_000;

// IPE-RUST-AUDIT:ACCEPTED — compile-time `const` assertion (not a runtime panic); it fails the build if the instant range stops straddling the epoch
const _: () = assert!(MIN_MILLIS < 0 && 0 < MAX_MILLIS);

// The widest difference of two instants fits, so `diff_millis` is total.
const _: i64 = MAX_MILLIS - MIN_MILLIS;

/// An instant between [`MIN_MILLIS`] and [`MAX_MILLIS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(i64);

impl Instant {
    /// The instant `millis` Unix milliseconds names, if it is in range.
    #[must_use]
    pub const fn from_unix_millis(millis: i64) -> Option<Self> {
        if millis < MIN_MILLIS || millis > MAX_MILLIS {
            None
        } else {
            Some(Self(millis))
        }
    }

    /// The instant's Unix milliseconds.
    #[must_use]
    pub const fn unix_millis(self) -> i64 {
        self.0
    }

    /// The instant `delta` milliseconds later, or earlier when negative, if it
    /// is in range.
    #[must_use]
    pub const fn add_millis(self, delta: i64) -> Option<Self> {
        match self.0.checked_add(delta) {
            Some(millis) => Self::from_unix_millis(millis),
            None => None,
        }
    }

    /// The milliseconds from `earlier` to `self`, negative when `self` is the
    /// earlier instant.
    #[must_use]
    pub const fn diff_millis(self, earlier: Self) -> i64 {
        // Both lie in `MIN_MILLIS..=MAX_MILLIS`, so the difference fits.
        self.0 - earlier.0
    }

    /// The wall clock's current instant.
    ///
    /// # Errors
    ///
    /// Refuses a clock reading outside the instant range.
    pub fn read_clock() -> Result<Self, ClockRefusal> {
        Self::of_clock_reading(crate::narrow::wall_clock_millis())
    }

    /// The instant a signed clock reading names; a reading with no `i64` form
    /// or outside the range is refused, never clamped.
    fn of_clock_reading(reading: Option<i64>) -> Result<Self, ClockRefusal> {
        reading.and_then(Self::from_unix_millis).ok_or(ClockRefusal)
    }
}

/// The wall clock reads a time outside the instant range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockRefusal;

impl ClockRefusal {
    /// The `Unavailable` error this refusal becomes.
    pub fn into_error<E: From<IpeError>>(self) -> E {
        IpeError::unavailable(self.to_string()).into()
    }
}

impl fmt::Display for ClockRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the system clock reads a time outside the years 1 to 9999")
    }
}

/// An instant travels as its Unix milliseconds, the form `Codec.timestamp`
/// writes.
#[cfg(feature = "json")]
impl serde::Serialize for Instant {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i64(self.0)
    }
}

/// Read back only through [`Instant::from_unix_millis`].
#[cfg(feature = "json")]
impl<'de> serde::Deserialize<'de> for Instant {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let millis = <i64 as serde::Deserialize>::deserialize(deserializer)?;
        Self::from_unix_millis(millis)
            .ok_or_else(|| serde::de::Error::custom("an instant outside the years 1 to 9999"))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{
        ClockRefusal, Instant, MAX_DAY, MAX_MILLIS, MAX_OFFSET_SECONDS, MIN_DAY, MIN_MILLIS,
        MS_PER_DAY,
    };

    #[test]
    fn from_unix_millis_refuses_one_past_each_edge() {
        assert!(Instant::from_unix_millis(MIN_MILLIS).is_some());
        assert!(Instant::from_unix_millis(MAX_MILLIS).is_some());
        for refused in [MIN_MILLIS - 1, MAX_MILLIS + 1, i64::MIN, i64::MAX] {
            assert_eq!(Instant::from_unix_millis(refused), None, "{refused}");
        }
    }

    #[test]
    fn add_refuses_across_each_edge() {
        let first = Instant::from_unix_millis(MIN_MILLIS);
        let last = Instant::from_unix_millis(MAX_MILLIS);
        assert_eq!(first.and_then(|i| i.add_millis(-1)), None);
        assert_eq!(last.and_then(|i| i.add_millis(1)), None);
        assert_eq!(last.and_then(|i| i.add_millis(i64::MAX)), None);
        assert_eq!(first.and_then(|i| i.add_millis(i64::MIN)), None);
        assert_eq!(
            first.and_then(|i| i.add_millis(MAX_MILLIS - MIN_MILLIS)),
            last
        );
    }

    #[test]
    fn margin_covers_every_offset() {
        let offset = MAX_OFFSET_SECONDS * 1_000;
        assert_eq!((MIN_MILLIS - offset).div_euclid(MS_PER_DAY), MIN_DAY);
        assert_eq!(
            (MIN_MILLIS - offset - 1).div_euclid(MS_PER_DAY),
            MIN_DAY - 1
        );
        assert_eq!((MAX_MILLIS + offset).div_euclid(MS_PER_DAY), MAX_DAY);
        assert_eq!(
            (MAX_MILLIS + offset + 1).div_euclid(MS_PER_DAY),
            MAX_DAY + 1
        );
    }

    #[test]
    fn a_clock_reading_outside_the_range_is_refused() {
        for reading in [None, Some(MIN_MILLIS - 1), Some(MAX_MILLIS + 1)] {
            assert_eq!(Instant::of_clock_reading(reading), Err(ClockRefusal));
        }
        assert_eq!(
            Instant::of_clock_reading(Some(-1)).map(Instant::unix_millis),
            Ok(-1)
        );
    }

    #[cfg(feature = "json")]
    #[test]
    fn instant_serde_refuses_out_of_range() {
        for refused in [
            (MAX_MILLIS + 1).to_string(),
            (MIN_MILLIS - 1).to_string(),
            "1.5".to_owned(),
            "\"0\"".to_owned(),
        ] {
            assert!(
                serde_json::from_str::<Instant>(&refused).is_err(),
                "{refused}"
            );
        }
    }

    #[cfg(feature = "json")]
    #[test]
    fn instant_serde_round_trips() {
        for millis in [MIN_MILLIS, -1, 0, MAX_MILLIS] {
            let text =
                serde_json::to_string(&Instant::from_unix_millis(millis)).unwrap_or_default();
            assert_eq!(text, millis.to_string());
            assert_eq!(
                serde_json::from_str::<Option<Instant>>(&text).ok(),
                Some(Instant::from_unix_millis(millis))
            );
        }
    }
}
