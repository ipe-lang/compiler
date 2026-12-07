// Constant-time equality — the single byte-comparison predicate every
// secret/tag/key newtype in this runtime uses for `PartialEq`.
//
// Length is treated as non-secret metadata (mismatch short-circuits); the
// per-byte comparison, when lengths match, is constant-time via
// `subtle::ConstantTimeEq`.

use subtle::ConstantTimeEq;

/// The canonical constant-time byte equality predicate.
///
/// Returns `true` iff `a` and `b` have the same length AND every byte is
/// equal, with the byte comparison taking time independent of the content
/// (not the length). Use this as the sole equality body for any newtype
/// wrapping secret or MAC material.
#[inline]
#[must_use]
pub fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Emit a constant-time `PartialEq` impl for a newtype `$t` over its inner field `self.0`.
///
/// Two forms:
/// - `impl_ct_eq!(T)`: the inner field is a byte carrier (`AsRef<[u8]>`: a
///   `String`, a `Zeroizing<Vec<u8>>`); equality is [`ct_bytes_eq`] over it.
/// - `impl_ct_eq!(tagged T)`: the inner field is an algorithm-tagged enum with
///   an `as_bytes()` accessor (`MacTag`, `DigestTag`). The variant (public
///   metadata) is compared first, then the bytes in constant time, so two
///   outputs of different algorithms are unequal whatever their widths.
///
/// A type that invokes this macro MUST NOT also carry `#[derive(PartialEq)]`:
/// the two impls conflict (E0119), making the timing-unsafe derive a hard
/// compile error — the structural guarantee that the class stays closed.
macro_rules! impl_ct_eq {
    (tagged $t:ty) => {
        impl PartialEq for $t {
            fn eq(&self, other: &Self) -> bool {
                ::core::mem::discriminant(&self.0) == ::core::mem::discriminant(&other.0)
                    && $crate::ct_eq::ct_bytes_eq(self.0.as_bytes(), other.0.as_bytes())
            }
        }
    };
    ($t:ty) => {
        impl PartialEq for $t {
            fn eq(&self, other: &Self) -> bool {
                $crate::ct_eq::ct_bytes_eq(
                    ::core::convert::AsRef::<[u8]>::as_ref(&self.0),
                    ::core::convert::AsRef::<[u8]>::as_ref(&other.0),
                )
            }
        }
    };
}

pub(crate) use impl_ct_eq;

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::ct_bytes_eq;

    #[test]
    fn equal_slices_return_true() {
        assert!(ct_bytes_eq(b"hello", b"hello"));
    }

    #[test]
    fn equal_length_differing_content_returns_false() {
        assert!(!ct_bytes_eq(b"hello", b"world"));
    }

    #[test]
    fn different_length_returns_false() {
        assert!(!ct_bytes_eq(b"short", b"much-longer"));
    }

    #[test]
    fn both_empty_returns_true() {
        assert!(ct_bytes_eq(b"", b""));
    }

    #[test]
    fn one_empty_returns_false() {
        assert!(!ct_bytes_eq(b"", b"x"));
        assert!(!ct_bytes_eq(b"x", b""));
    }

    /// Verifies that a single differing byte at each position returns false —
    /// no partial-match leak from the implementation.
    #[test]
    fn single_byte_diff_at_any_position_returns_false() {
        let base = b"abcdefgh";
        for i in 0..base.len() {
            let mut other = *base;
            other[i] = other[i].wrapping_add(1);
            assert!(!ct_bytes_eq(base, &other));
        }
    }

    /// Same-width outputs of two algorithms, the shape `tagged` equality must tell apart.
    #[derive(Clone)]
    enum ProbeTag {
        First([u8; 4]),
        Second([u8; 4]),
    }

    impl ProbeTag {
        fn as_bytes(&self) -> &[u8] {
            match self {
                Self::First(b) | Self::Second(b) => b,
            }
        }
    }

    struct Probe(ProbeTag);

    crate::ct_eq::impl_ct_eq!(tagged Probe);

    /// Equal bytes under different algorithm tags are unequal: the tag decides,
    /// never the width.
    #[test]
    fn tagged_equality_refuses_equal_bytes_under_another_tag() {
        let bytes = [1, 2, 3, 4];
        assert!(Probe(ProbeTag::First(bytes)) != Probe(ProbeTag::Second(bytes)));
        assert!(Probe(ProbeTag::First(bytes)) == Probe(ProbeTag::First(bytes)));
        assert!(Probe(ProbeTag::Second(bytes)) != Probe(ProbeTag::Second([1, 2, 3, 5])));
    }
}
