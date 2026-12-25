//! The carrier of a recursive type's self-edge.
//!
//! An emitted enum whose payload reaches the enum itself stores that field as
//! a [`Rec`], which keeps the Rust type finite-sized. Every walk the emitted
//! type derives (`Clone`, `PartialEq`, `Debug`, `Serialize`, `Deserialize`,
//! `IpeStringify`, `RetainedBytes`) descends one level of the value at each
//! `Rec`, and each of those impls takes one walk level before descending. A
//! value deep enough to exhaust the stack therefore ends the walk in a typed
//! [`crate::core::RuntimeTrip::RecursionLimit`] (a trip, the serializer's error, or no
//! measure), never in a native stack-overflow abort.
//!
//! Every impl is otherwise transparent: the wire form, the `Debug` text and
//! the shown text of a `Rec<T>` are exactly those of `T`.
//!
//! Dropping a value is the one walk not bounded here. Drop cannot fail, so the
//! only bound that would hold it is a ceiling on how deep a value may be built.

use std::fmt;
use std::ops::Deref;

use crate::core::{WalkLevel, enter_walk_level, trip};
use crate::retained::{Bytes, RetainedBytes};

/// A heap-allocated self-edge of a recursive value.
pub struct Rec<T> {
    inner: Box<T>,
}

impl<T> Rec<T> {
    /// The self-edge holding `value`.
    #[must_use]
    #[inline]
    pub fn new(value: T) -> Self {
        Self {
            inner: Box::new(value),
        }
    }

    /// The value this self-edge holds, moved out.
    #[must_use]
    #[inline]
    pub fn into_inner(self) -> T {
        *self.inner
    }
}

impl<T> Deref for Rec<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.inner
    }
}

/// One walk level, or the trip a walk that cannot return an error raises.
///
/// `pub(crate)`: the show impl lives with the other hand-written rows in
/// `stringify.rs` and takes its level here.
pub(crate) fn walk_level() -> WalkLevel {
    match enter_walk_level() {
        Ok(level) => level,
        Err(fault) => trip(fault),
    }
}

impl<T: Clone> Clone for Rec<T> {
    fn clone(&self) -> Self {
        let _level = walk_level();
        Self::new(T::clone(&self.inner))
    }
}

impl<T: PartialEq> PartialEq for Rec<T> {
    fn eq(&self, other: &Self) -> bool {
        let _level = walk_level();
        *self.inner == *other.inner
    }
}

impl<T: fmt::Debug> fmt::Debug for Rec<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _level = walk_level();
        fmt::Debug::fmt(&*self.inner, f)
    }
}

impl<T: RetainedBytes> RetainedBytes for Rec<T> {
    // `plus` takes the measure's own level: a measure too deep is `None`.
    fn retained_bytes(&self) -> Option<Bytes> {
        Bytes::inline::<Self>()?.plus(&*self.inner)
    }
}

#[cfg(feature = "serde")]
impl<T: serde::Serialize> serde::Serialize for Rec<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let _level = enter_walk_level()
            .map_err(|fault| <S::Error as serde::ser::Error>::custom(fault.message()))?;
        T::serialize(&self.inner, serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for Rec<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _level = enter_walk_level()
            .map_err(|fault| <D::Error as serde::de::Error>::custom(fault.message()))?;
        T::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stringify::IpeStringify;

    /// A recursive value shaped like an emitted one: its self-edge is a `Rec`.
    #[derive(Clone, Debug, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
    enum Chain {
        End,
        Link(Rec<Chain>),
    }

    impl IpeStringify for Chain {
        fn ipe_show(&self) -> String {
            match self {
                Self::End => "End".to_owned(),
                Self::Link(next) => format!("Link ({})", next.ipe_show()),
            }
        }
    }

    impl RetainedBytes for Chain {
        fn retained_bytes(&self) -> Option<Bytes> {
            match self {
                Self::End => Bytes::inline::<Self>(),
                Self::Link(next) => Bytes::inline::<Self>()?.plus(next),
            }
        }
    }

    /// A chain `depth` links long, built iteratively.
    fn chain(depth: usize) -> Chain {
        (0..depth).fold(Chain::End, |next, _| Chain::Link(Rec::new(next)))
    }

    #[test]
    fn a_shallow_walk_is_transparent() {
        let value = chain(3);
        // The text a `Box` self-edge derives: the carrier adds no wrapper.
        assert_eq!(format!("{value:?}"), "Link(Link(Link(End)))");
        assert_eq!(value.clone(), value);
        assert_ne!(value, chain(2));
        assert_eq!(value.ipe_show(), "Link (Link (Link (End)))");
        let edge = Rec::new(chain(2));
        assert_eq!(edge.retained_bytes(), Box::new(chain(2)).retained_bytes());
        assert_eq!(edge.into_inner(), chain(2));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn a_shallow_wire_form_is_the_boxed_one() {
        let value = chain(2);
        let wire = serde_json::to_string(&value).expect("serialize");
        // The externally tagged form a `Box` self-edge derives.
        assert_eq!(wire, r#"{"Link":{"Link":"End"}}"#);
        let back: Chain = serde_json::from_str(&wire).expect("deserialize");
        assert_eq!(back, value);
    }

    /// The deep walks: each would overflow the small stack without its level.
    #[cfg(not(target_arch = "wasm32"))]
    mod deep {
        use super::*;
        use crate::core::{RuntimeTrip, record_stack_floor, runtime_trip};

        /// 4 MiB: room for the 256 KiB red zone and for the measure's own
        /// [`crate::retained::MEASURE_STACK`] bound, far too little for a walk
        /// over [`DEEP`] links.
        const SMALL_STACK: usize = 4 * 1024 * 1024;

        /// Deep enough that an unguarded walk overflows [`SMALL_STACK`] even at
        /// a few bytes per level.
        const DEEP: usize = 1_000_000;

        /// Takes a chain apart one link at a time, so dropping it never recurses.
        fn dismantle(mut value: Chain) {
            while let Chain::Link(next) = value {
                value = next.into_inner();
            }
        }

        /// Runs `walk` over a [`DEEP`] chain on a small stack whose floor is
        /// recorded, returning what it answers.
        fn on_small_stack<R: Send + 'static>(walk: fn(&Chain) -> R) -> R {
            std::thread::Builder::new()
                .stack_size(SMALL_STACK)
                .spawn(move || {
                    record_stack_floor(SMALL_STACK);
                    let value = chain(DEEP);
                    let answer = walk(&value);
                    dismantle(value);
                    answer
                })
                .expect("spawn test thread")
                .join()
                .expect("test thread panicked")
        }

        /// Whether `walk` over a [`DEEP`] chain ends in the recursion trip.
        fn trips(walk: fn(&Chain)) -> bool {
            std::thread::Builder::new()
                .stack_size(SMALL_STACK)
                .spawn(move || {
                    record_stack_floor(SMALL_STACK);
                    let value = chain(DEEP);
                    let caught =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| walk(&value)));
                    dismantle(value);
                    caught
                        .err()
                        .and_then(|payload| runtime_trip(payload.as_ref()))
                        == Some(RuntimeTrip::RecursionLimit)
                })
                .expect("spawn test thread")
                .join()
                .expect("test thread panicked")
        }

        #[test]
        fn a_deep_clone_trips_instead_of_overflowing() {
            assert!(trips(|value| dismantle(value.clone())));
        }

        #[test]
        fn a_deep_equality_trips_instead_of_overflowing() {
            assert!(trips(|value| {
                std::hint::black_box(std::hint::black_box(value) == value);
            }));
        }

        #[test]
        fn a_deep_debug_trips_instead_of_overflowing() {
            assert!(trips(|value| {
                std::hint::black_box(format!("{value:?}"));
            }));
        }

        #[test]
        fn a_deep_show_trips_instead_of_overflowing() {
            assert!(trips(|value| {
                std::hint::black_box(value.ipe_show());
            }));
        }

        #[test]
        fn a_deep_measure_is_refused_instead_of_overflowing() {
            assert!(on_small_stack(|value| value.retained_bytes().is_none()));
        }

        /// A self-edge beside a payload wide enough that each clone level
        /// takes kilobytes of stack: the frame the type dictates.
        #[derive(Clone)]
        enum FatChain {
            End,
            Link(Rec<FatChain>, [u64; 256]),
        }

        /// Takes a fat chain apart one link at a time.
        fn dismantle_fat(mut value: FatChain) {
            while let FatChain::Link(next, pad) = value {
                std::hint::black_box(pad);
                value = next.into_inner();
            }
        }

        // The level is a stack-address probe, not a count, so a frame the type
        // makes fat still trips before the stack ends: a count sized for thin
        // frames would let these overflow first.
        #[test]
        fn a_deep_fat_clone_trips_instead_of_overflowing() {
            let tripped = std::thread::Builder::new()
                .stack_size(SMALL_STACK)
                .spawn(|| {
                    record_stack_floor(SMALL_STACK);
                    let value = (0..20_000).fold(FatChain::End, |next, step| {
                        FatChain::Link(Rec::new(next), [step; 256])
                    });
                    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        dismantle_fat(value.clone());
                    }));
                    dismantle_fat(value);
                    caught
                        .err()
                        .and_then(|payload| runtime_trip(payload.as_ref()))
                        == Some(RuntimeTrip::RecursionLimit)
                })
                .expect("spawn test thread")
                .join()
                .expect("test thread panicked");
            assert!(tripped);
        }

        #[cfg(feature = "serde")]
        #[test]
        fn a_deep_serialize_is_the_recursion_error_instead_of_an_overflow() {
            let written = on_small_stack(|value| {
                serde_json::to_string(value).map_err(|e| ToString::to_string(&e))
            });
            assert_eq!(
                written,
                Err(RuntimeTrip::RECURSION_LIMIT_MESSAGE.to_owned())
            );
        }
    }
}
