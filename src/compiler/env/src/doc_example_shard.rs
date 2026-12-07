//! The one parser of the doc-example gate's slice variable.
//!
//! `ipe doc --check-examples` judges every block every stdlib doc page serves.
//! CI's `doc-examples-run` matrix splits that run across jobs by setting
//! [`SHARD_VAR`] to one of [`SPELLINGS`]; each job judges only its slice, so
//! the jobs partition the blocks by construction. The raw value is parsed here
//! once into a [`Shard`]; a malformed value is refused, never read as every
//! block or as none.

use std::ffi::{OsStr, OsString};

/// The variable naming the one slice of the doc-example gate this process
/// judges; unset, the gate judges every block.
pub const SHARD_VAR: &str = crate::registry::DOC_EXAMPLES_SHARD.name();

/// Every spelling [`SHARD_VAR`] admits, in slice order. Their count is the
/// slice count, and the `doc-examples-run` matrix lists exactly these.
pub const SPELLINGS: [&str; 6] = ["1", "2", "3", "4", "5", "6"];

/// One position of [`SPELLINGS`].
///
/// Built only by [`parse`] and [`Shard::slices`], so the index is always in
/// range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slice(usize);

/// Which blocks of the doc-example gate one process judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shard {
    /// Every block.
    Whole,
    /// The blocks whose ordinal within their class is this position of
    /// [`SPELLINGS`] modulo its length.
    Slice(Slice),
}

impl Shard {
    /// Every slice, in [`SPELLINGS`] order.
    pub fn slices() -> impl Iterator<Item = Self> {
        (0..SPELLINGS.len()).map(|index| Self::Slice(Slice(index)))
    }

    /// Whether the block with `ordinal` within its class is this slice's.
    #[must_use]
    pub fn owns(self, ordinal: usize) -> bool {
        match self {
            Self::Whole => true,
            Self::Slice(Slice(index)) => ordinal.checked_rem(SPELLINGS.len()) == Some(index),
        }
    }

    /// The slice's spelling; `None` for every block.
    #[must_use]
    pub fn spelling(self) -> Option<&'static str> {
        match self {
            Self::Whole => None,
            Self::Slice(Slice(index)) => SPELLINGS.get(index).copied(),
        }
    }
}

/// A set [`SHARD_VAR`] value outside [`SPELLINGS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unrecognised(OsString);

impl Unrecognised {
    /// The refused raw value.
    #[must_use]
    pub fn raw(&self) -> &OsStr {
        &self.0
    }
}

/// Parse a raw [`SHARD_VAR`] value; `None` (unset) is [`Shard::Whole`].
///
/// # Errors
///
/// [`Unrecognised`] for a set value outside [`SPELLINGS`], the empty and the
/// non-UTF-8 value included.
pub fn parse(raw: Option<&OsStr>) -> Result<Shard, Unrecognised> {
    let Some(raw) = raw else {
        return Ok(Shard::Whole);
    };
    SPELLINGS
        .iter()
        .position(|spelling| raw == OsStr::new(spelling))
        .map(|index| Shard::Slice(Slice(index)))
        .ok_or_else(|| Unrecognised(raw.to_os_string()))
}

/// The shard [`SHARD_VAR`] names in this process's environment.
///
/// # Errors
///
/// [`Unrecognised`] as [`parse`].
pub fn from_env() -> Result<Shard, Unrecognised> {
    parse(crate::registry::DOC_EXAMPLES_SHARD.var_os().as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A set value outside the spellings is refused, never read as every
    /// block or none; unset is every block.
    #[test]
    fn a_malformed_shard_is_refused() {
        assert_eq!(parse(None), Ok(Shard::Whole));
        assert_eq!(parse(Some(OsStr::new("1"))), Ok(Shard::Slice(Slice(0))));
        assert_eq!(parse(Some(OsStr::new("6"))), Ok(Shard::Slice(Slice(5))));
        for raw in ["", "0", "7", "01", " 1", "1/6", "-1", "one"] {
            assert_eq!(
                parse(Some(OsStr::new(raw))),
                Err(Unrecognised(OsString::from(raw))),
                "{raw:?} must be refused"
            );
        }
    }

    /// Each slice's spelling is the one that parses back to it.
    #[test]
    fn every_slice_round_trips_through_its_spelling() {
        for shard in Shard::slices() {
            let spelling = shard.spelling().map(OsStr::new);
            assert!(spelling.is_some());
            assert_eq!(parse(spelling), Ok(shard));
        }
        assert_eq!(Shard::slices().count(), SPELLINGS.len());
    }
}
