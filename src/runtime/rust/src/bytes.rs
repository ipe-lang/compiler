//! `Ipe.Bytes` kernels — arbitrary byte buffer (`Vec<u8>`).
//!
//! Divergence from Ipê: Ipê defines `type alias Bytes = String` ( `string`
//! is a byte sequence, making the alias cost-free). Rust's `String` is
//! constrained to valid UTF-8; mapping `Bytes` to `String` would be unsound for
//! non-UTF-8 binary payloads. Ipê-Rust makes `Bytes` a distinct primitive
//! lowering to `Vec<u8>` — lossless for arbitrary binary, with explicit UTF-8
//! conversion via `bytes_from_string` / `bytes_to_string`.
//!
//! All functions are total: no `unwrap` / `expect` / `panic` / raw indexing.
//! Fallible operations return `IpeMaybe<T>` (Ipê's `Maybe`).

use base64::{
    Engine,
    alphabet::URL_SAFE,
    engine::{
        DecodePaddingMode,
        general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD as B64},
    },
};

use super::IpeMaybe;

/// The `Bytes` base64url codec: unpadded output, and `=` refused on decode.
/// Non-zero trailing bits stay refused (the crate default).
const B64_URL: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

// ── Arity-0 ──────────────────────────────────────────────────────────────

/// `Bytes.empty : Bytes` — the empty byte buffer.
#[must_use]
pub fn bytes_empty() -> Vec<u8> {
    Vec::new()
}

// ── Arity-1 ──────────────────────────────────────────────────────────────

/// `Bytes.length : Bytes -> Int` — the number of bytes in the buffer.
#[must_use]
pub fn bytes_length(b: Vec<u8>) -> i64 {
    super::narrow::count_to_int(b.len())
}

/// `Bytes.isEmpty : Bytes -> Bool`.
#[must_use]
pub fn bytes_is_empty(b: Vec<u8>) -> bool {
    b.is_empty()
}

/// `Bytes.fromString : String -> Bytes` — UTF-8-encode a Ipê string into bytes.
///
/// Every Ipê `String` is valid UTF-8 (the Ipê type system enforces this), so
/// this conversion is total and always succeeds.
#[must_use]
pub fn bytes_from_string(s: String) -> Vec<u8> {
    s.into_bytes()
}

/// `Bytes.toString : Bytes -> Maybe String` — UTF-8-decode bytes into a string.
///
/// Returns `Just s` when the buffer is valid UTF-8, `Nothing` otherwise.
#[must_use]
pub fn bytes_to_string(b: Vec<u8>) -> IpeMaybe<String> {
    match String::from_utf8(b) {
        Ok(s) => IpeMaybe::Just(s),
        Err(_) => IpeMaybe::Nothing,
    }
}

/// `Bytes.fromHex : String -> Maybe Bytes` — decode a hex string into bytes.
///
/// Accepts lowercase and uppercase hex digits. Returns `Nothing` when the
/// input has an odd number of characters or contains any non-hex character.
#[must_use]
pub fn bytes_from_hex(s: String) -> IpeMaybe<Vec<u8>> {
    // Odd-length inputs can never be valid hex (every byte needs two digits).
    if !s.len().is_multiple_of(2) {
        return IpeMaybe::Nothing;
    }
    match hex::decode(&s) {
        Ok(bytes) => IpeMaybe::Just(bytes),
        Err(_) => IpeMaybe::Nothing,
    }
}

/// `Bytes.toHex : Bytes -> String` — hex-encode bytes (lowercase output).
#[must_use]
pub fn bytes_to_hex(b: Vec<u8>) -> String {
    hex::encode(b)
}

/// `Bytes.fromBase64 : String -> Maybe Bytes` — standard (RFC 4648) base-64 decode.
///
/// Returns `Nothing` on invalid padding or non-base-64 characters.
#[must_use]
pub fn bytes_from_base64(s: String) -> IpeMaybe<Vec<u8>> {
    match B64.decode(s.as_bytes()) {
        Ok(bytes) => IpeMaybe::Just(bytes),
        Err(_) => IpeMaybe::Nothing,
    }
}

/// `Bytes.toBase64 : Bytes -> String` — standard (RFC 4648) base-64 encode.
#[must_use]
pub fn bytes_to_base64(b: Vec<u8>) -> String {
    B64.encode(b)
}

/// `Bytes.fromBase64Url : String -> Maybe Bytes` — strict unpadded base64url decode.
///
/// `Nothing` for any `=`, any byte outside the RFC 4648 §5 alphabet, a length
/// of 1 mod 4, and non-zero unused bits in the last character.
#[must_use]
pub fn bytes_from_base64_url(s: String) -> IpeMaybe<Vec<u8>> {
    B64_URL
        .decode(s.as_bytes())
        .map_or(IpeMaybe::Nothing, IpeMaybe::Just)
}

/// `Bytes.toBase64Url : Bytes -> String` — RFC 4648 §5 encode, unpadded.
#[must_use]
pub fn bytes_to_base64_url(b: Vec<u8>) -> String {
    B64_URL.encode(b)
}

/// The RFC 4648 §6 base-32 alphabet; a symbol's index is its 5-bit value.
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `Bytes.fromBase32 : String -> Maybe Bytes` — strict RFC 4648 §6 base-32 decode.
///
/// Every accepted string has exactly one byte meaning. Letters are read
/// case-insensitively (the alphabet has no case-distinct symbols). The input
/// is either unpadded or carries exactly the canonical `=` run for its final
/// group. Returns `Nothing` for any other byte (whitespace, `0`, `1`, `8`, `9`,
/// `=` before the end), a final group of 1, 3 or 6 symbols, a wrong `=` count,
/// and non-zero trailing bits in the final symbol.
#[must_use]
pub fn bytes_from_base32(s: String) -> IpeMaybe<Vec<u8>> {
    base32_decode(s.as_bytes()).map_or(IpeMaybe::Nothing, IpeMaybe::Just)
}

/// `Bytes.toBase32 : Bytes -> String` — RFC 4648 §6 base-32 encode, upper-case and unpadded.
#[must_use]
pub fn bytes_to_base32(b: Vec<u8>) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(5).saturating_mul(8));
    for group in b.chunks(5) {
        let filled = group
            .iter()
            .fold(0_u64, |acc, &byte| (acc << 8) | u64::from(byte));
        // Left-align the group in 40 bits, so symbol `i` is the 5 bits at `35 - 5i`.
        let aligned = filled << (8 * (5 - group.len()));
        let symbols = (8 * group.len()).div_ceil(5);
        out.extend((0..symbols).filter_map(|i| base32_symbol((aligned >> (35 - 5 * i)) & 0x1f)));
    }
    out
}

/// The alphabet symbol for a 5-bit value.
fn base32_symbol(value: u64) -> Option<char> {
    usize::try_from(value)
        .ok()
        .and_then(|i| BASE32_ALPHABET.get(i))
        .map(|&b| char::from(b))
}

/// The 5-bit value of an alphabet symbol in either case; `None` for any other byte.
const fn base32_value(symbol: u8) -> Option<u8> {
    match symbol {
        b'A'..=b'Z' => Some(symbol - b'A'),
        b'a'..=b'z' => Some(symbol - b'a'),
        b'2'..=b'7' => Some(symbol - b'2' + 26),
        _ => None,
    }
}

/// The canonical decode behind [`bytes_from_base32`]; `None` for any non-canonical spelling.
fn base32_decode(input: &[u8]) -> Option<Vec<u8>> {
    let data = input
        .iter()
        .rposition(|&b| b != b'=')
        .and_then(|last| input.get(..=last))
        .unwrap_or_default();
    let pad = input.len() - data.len();
    // Padding completes the final group to 8 symbols with the one count its
    // data length fixes: 2 symbols + 6, 4 + 4, 5 + 3, 7 + 1.
    if pad > 0 && !matches!((data.len() % 8, pad), (2, 6) | (4, 4) | (5, 3) | (7, 1)) {
        return None;
    }
    let mut out = Vec::with_capacity((data.len() / 8).saturating_add(1).saturating_mul(5));
    for group in data.chunks(8) {
        // A final group of 1, 3 or 6 symbols holds a whole symbol no encoder emits.
        let bytes = match group.len() {
            2 => 1,
            4 => 2,
            5 => 3,
            7 => 4,
            8 => 5,
            _ => return None,
        };
        let mut acc = 0_u64;
        for &symbol in group {
            acc = (acc << 5) | u64::from(base32_value(symbol)?);
        }
        let trailing = 5 * group.len() - 8 * bytes;
        if acc & ((1_u64 << trailing) - 1) != 0 {
            return None;
        }
        // Left-align the value bits in 40 bits; the group's bytes are then
        // bytes 3.. of the big-endian `u64`.
        let aligned = (acc >> trailing) << (8 * (5 - bytes));
        out.extend(aligned.to_be_bytes().iter().skip(3).take(bytes));
    }
    Some(out)
}

/// `Bytes.fromList : List Int -> Maybe Bytes` — one byte per element, in order.
///
/// Returns `Nothing` when any element lies outside `0..=255`; a byte is never
/// truncated or wrapped into range.
#[must_use]
pub fn bytes_from_list(items: Vec<i64>) -> IpeMaybe<Vec<u8>> {
    items
        .into_iter()
        .map(|i| u8::try_from(i).ok())
        .collect::<Option<Vec<u8>>>()
        .map_or(IpeMaybe::Nothing, IpeMaybe::Just)
}

/// `Bytes.toList : Bytes -> List Int` — each byte as an `Int` in `0..=255`.
#[must_use]
pub fn bytes_to_list(b: Vec<u8>) -> Vec<i64> {
    b.into_iter().map(i64::from).collect()
}

/// `Bytes.concat : List Bytes -> Bytes` — join the buffers in order.
///
/// The output is allocated once at the summed length. The sum is checked
/// ([`concat_len`]); every part is already resident, so it cannot overflow, and
/// were it to, the join still proceeds without the size hint rather than wrap.
#[must_use]
pub fn bytes_concat(parts: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::with_capacity(concat_len(parts.iter().map(Vec::len)).unwrap_or(0));
    for part in parts {
        out.extend_from_slice(&part);
    }
    out
}

/// The summed length of buffers of `lens` bytes, `None` past `usize::MAX`.
fn concat_len(lens: impl IntoIterator<Item = usize>) -> Option<usize> {
    lens.into_iter().try_fold(0_usize, usize::checked_add)
}

// ── Arity-2 ──────────────────────────────────────────────────────────────

/// `Bytes.get : Int -> Bytes -> Maybe Int` — the byte at 0-based index `i`.
///
/// Returns `Nothing` for `i < 0` or `i >= length`; unlike `slice`, a negative
/// index does not count from the end.
#[must_use]
pub fn bytes_get(i: i64, b: Vec<u8>) -> IpeMaybe<i64> {
    usize::try_from(i)
        .ok()
        .and_then(|i| b.get(i).copied())
        .map_or(IpeMaybe::Nothing, |byte| IpeMaybe::Just(i64::from(byte)))
}

/// `Bytes.append : Bytes -> Bytes -> Bytes` — concatenate two byte buffers.
#[must_use]
pub fn bytes_append(a: Vec<u8>, b: Vec<u8>) -> Vec<u8> {
    let mut out = a;
    out.extend_from_slice(&b);
    out
}

// ── Arity-3 ──────────────────────────────────────────────────────────────

/// `Bytes.slice : Int -> Int -> Bytes -> Bytes` — byte-indexed slice.
///
/// Mirrors `String.slice` semantics:
/// - Negative indices count from the end of the buffer.
/// - Out-of-range indices are clamped to the buffer boundaries.
/// - `start >= end` (after normalisation) returns the empty buffer.
///
/// No `panic` / raw indexing — all bounds are validated before slicing.
#[must_use]
pub fn bytes_slice(start: i64, end: i64, b: Vec<u8>) -> Vec<u8> {
    let len = super::narrow::count_to_int(b.len());

    // Normalise negative indices to their from-end equivalents.
    let norm = |i: i64| -> i64 {
        if i < 0 {
            // e.g. -1 on a 5-byte buffer → 4.  Saturate at 0 if still negative.
            (len + i).max(0)
        } else {
            i.min(len) // clamp to [0, len]
        }
    };

    let s = super::narrow::count_from_int(norm(start));
    let e = super::narrow::count_from_int(norm(end));

    if s >= e {
        return Vec::new();
    }
    // Safety: s and e are both ≤ len (clamped above), and s < e.
    // Use `.get(s..e)` to satisfy the no-indexing clippy gate; the bounds
    // check above guarantees this never returns None.
    b.get(s..e).map(<[u8]>::to_vec).unwrap_or_default()
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    // ── empty / length / isEmpty ─────────────────────────────────────────

    #[test]
    fn empty_has_length_zero() {
        let b = bytes_empty();
        assert_eq!(bytes_length(b.clone()), 0);
        assert!(bytes_is_empty(b));
    }

    #[test]
    fn non_empty_is_not_empty() {
        let b = bytes_from_string("hi".to_string());
        assert!(!bytes_is_empty(b.clone()));
        assert_eq!(bytes_length(b), 2);
    }

    // ── fromString / toString ────────────────────────────────────────────

    #[test]
    fn from_string_is_utf8_bytes() {
        let b = bytes_from_string("Hi!".to_string());
        assert_eq!(b, vec![0x48, 0x69, 0x21]);
    }

    #[test]
    fn to_string_roundtrips_ascii() {
        let b = bytes_from_string("Hi!".to_string());
        assert!(matches!(bytes_to_string(b), IpeMaybe::Just(ref s) if s == "Hi!"));
    }

    #[test]
    fn to_string_nothing_on_invalid_utf8() {
        // 0x9e alone is not a valid UTF-8 sequence.
        let b = vec![0x9e_u8];
        assert!(matches!(bytes_to_string(b), IpeMaybe::Nothing));
    }

    // ── fromHex / toHex ─────────────────────────────────────────────────

    #[test]
    fn to_hex_ascii() {
        let b = bytes_from_string("Hi!".to_string());
        assert_eq!(bytes_to_hex(b), "486921");
    }

    #[test]
    fn from_hex_ascii_roundtrip() {
        let b = bytes_from_hex("486921".to_string());
        assert!(matches!(b, IpeMaybe::Just(ref v) if *v == vec![0x48, 0x69, 0x21]));
    }

    #[test]
    fn from_hex_odd_length_nothing() {
        assert!(matches!(
            bytes_from_hex("abc".to_string()),
            IpeMaybe::Nothing
        ));
    }

    #[test]
    fn from_hex_non_hex_char_nothing() {
        assert!(matches!(
            bytes_from_hex("zz".to_string()),
            IpeMaybe::Nothing
        ));
    }

    #[test]
    fn binary_hex_roundtrip() {
        // 0x9e 0xfe — high bytes that are not valid UTF-8.
        let b = bytes_from_hex("9efe".to_string());
        match b {
            IpeMaybe::Just(v) => {
                assert_eq!(v, vec![0x9e, 0xfe]);
                assert_eq!(bytes_to_hex(v), "9efe");
            }
            IpeMaybe::Nothing => panic!("expected Just"),
        }
    }

    // ── fromBase64Url / toBase64Url ──

    fn decoded_url(s: &str) -> Option<Vec<u8>> {
        match bytes_from_base64_url(s.to_owned()) {
            IpeMaybe::Just(b) => Some(b),
            IpeMaybe::Nothing => None,
        }
    }

    #[test]
    fn base64_url_is_unpadded_and_uses_the_url_alphabet() {
        assert_eq!(bytes_to_base64_url(b"f".to_vec()), "Zg");
        assert_eq!(bytes_to_base64_url(vec![0xfb, 0xff]), "-_8");
        assert_eq!(decoded_url("-_8"), Some(vec![0xfb, 0xff]));
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decoded_url(&bytes_to_base64_url(all.clone())), Some(all));
        assert_eq!(decoded_url(""), Some(Vec::new()));
    }

    #[test]
    fn base64_url_refuses_every_non_canonical_spelling() {
        for text in [
            "AA==", "AA=", "=", "A+", "A/", "AB", "AAB", "A", "AAAAA", "AA AA", "AA\n",
        ] {
            assert_eq!(decoded_url(text), None, "{text:?}");
        }
    }

    // ── fromBase32 / toBase32 ────────────────────────────────────────────

    /// RFC 4648 §10 base-32 test vectors (unpadded encoder form, padded form).
    const BASE32_RFC4648: [(&str, &str, &str); 7] = [
        ("", "", ""),
        ("f", "MY", "MY======"),
        ("fo", "MZXQ", "MZXQ===="),
        ("foo", "MZXW6", "MZXW6==="),
        ("foob", "MZXW6YQ", "MZXW6YQ="),
        ("fooba", "MZXW6YTB", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI", "MZXW6YTBOI======"),
    ];

    fn decoded(s: &str) -> Option<Vec<u8>> {
        match bytes_from_base32(s.to_string()) {
            IpeMaybe::Just(v) => Some(v),
            IpeMaybe::Nothing => None,
        }
    }

    #[test]
    fn base32_rfc4648_vectors_encode_unpadded() {
        for (plain, unpadded, _) in BASE32_RFC4648 {
            assert_eq!(
                bytes_to_base32(plain.as_bytes().to_vec()),
                unpadded,
                "{plain:?}"
            );
        }
    }

    #[test]
    fn base32_rfc4648_vectors_decode_padded_and_unpadded() {
        for (plain, unpadded, padded) in BASE32_RFC4648 {
            assert_eq!(
                decoded(unpadded).as_deref(),
                Some(plain.as_bytes()),
                "{unpadded:?}"
            );
            assert_eq!(
                decoded(padded).as_deref(),
                Some(plain.as_bytes()),
                "{padded:?}"
            );
        }
    }

    #[test]
    fn base32_rfc6238_secret_round_trips() {
        let secret = b"12345678901234567890".to_vec();
        assert_eq!(
            bytes_to_base32(secret.clone()),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        assert_eq!(decoded("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), Some(secret));
    }

    #[test]
    fn base32_round_trips_every_byte_and_length() {
        let all: Vec<u8> = (0..=255).collect();
        for len in 0..=all.len() {
            let Some(prefix) = all.get(..len) else {
                return;
            };
            let text = bytes_to_base32(prefix.to_vec());
            assert_eq!(decoded(&text).as_deref(), Some(prefix), "{len}");
        }
    }

    #[test]
    fn base32_decodes_lower_case_as_upper_case() {
        assert_eq!(decoded("my"), Some(b"f".to_vec()));
        assert_eq!(decoded("mzXw6"), decoded("MZXW6"));
    }

    #[test]
    fn base32_refuses_bad_alphabet_and_bad_padding() {
        let refused = [
            // Symbols outside the alphabet: digits 0, 1, 8, 9 and other bytes.
            "0",
            "1",
            "8",
            "9",
            "MZ0W6",
            "MZ1W6",
            "MZ8W6",
            "MY+",
            "MY/",
            "MY-",
            "MY_",
            "MY\u{e9}",
            // Whitespace anywhere.
            "MY ",
            " MY",
            "M Y",
            "MY\n",
            "MZXW6\tYQ",
            // `=` before the end, or a padded run that is not the canonical count.
            "MY=Y",
            "=MY",
            "MY=",
            "MY==",
            "MY=====",
            "MY=======",
            "MZXQ===",
            "MZXQ=====",
            "MZXW6==",
            "MZXW6====",
            "MZXW6YQ==",
            "MZXW6YTB========",
            "========",
            "=",
            "MY======MY======",
            // A final group of 1, 3 or 6 symbols.
            "M",
            "MZX",
            "MZXW6Y",
            "MZXW6YTBO",
            "M=======",
            "MZX=====",
            "MZXW6Y==",
            // Non-zero trailing bits in the final symbol.
            "MZ",
            "MZ======",
            "MZXR",
            "MZXW7",
            "MZXW6YR",
            "MZXW6YTBOJ",
        ];
        for text in refused {
            assert_eq!(decoded(text), None, "{text:?} must be refused");
        }
    }

    // ── fromBase64 / toBase64 ────────────────────────────────────────────

    #[test]
    fn to_base64_ascii() {
        let b = bytes_from_string("Hi!".to_string());
        assert_eq!(bytes_to_base64(b), "SGkh");
    }

    #[test]
    fn from_base64_ascii_roundtrip() {
        let b = bytes_from_base64("SGkh".to_string());
        assert!(matches!(b, IpeMaybe::Just(ref v) if *v == vec![0x48, 0x69, 0x21]));
    }

    #[test]
    fn from_base64_invalid_nothing() {
        assert!(matches!(
            bytes_from_base64("not valid base64!@#".to_string()),
            IpeMaybe::Nothing
        ));
    }

    #[test]
    fn binary_base64_roundtrip() {
        let orig = vec![0x9e_u8, 0xfe_u8];
        let b64 = bytes_to_base64(orig.clone());
        assert_eq!(b64, "nv4=");
        match bytes_from_base64(b64) {
            IpeMaybe::Just(v) => assert_eq!(v, orig),
            IpeMaybe::Nothing => panic!("expected Just"),
        }
    }

    // ── append ───────────────────────────────────────────────────────────

    #[test]
    fn append_two_buffers() {
        let a = bytes_from_string("Hi".to_string());
        let b = bytes_from_string("!".to_string());
        assert_eq!(bytes_append(a, b), vec![0x48, 0x69, 0x21]);
    }

    #[test]
    fn append_with_empty_is_identity() {
        let b = bytes_from_string("Hi!".to_string());
        assert_eq!(bytes_append(b.clone(), bytes_empty()), b);
        assert_eq!(bytes_append(bytes_empty(), b.clone()), b);
    }

    // ── slice ────────────────────────────────────────────────────────────

    #[test]
    fn slice_basic() {
        let b = bytes_from_string("Hello".to_string()); // [72,101,108,108,111]
        // slice(1, 3) -> "el"
        let s = bytes_slice(1, 3, b);
        assert_eq!(s, vec![0x65, 0x6c]); // 'e', 'l'
    }

    #[test]
    fn slice_negative_end() {
        // slice(0, -2) on [H,e,l,l,o] -> [H,e,l] (drops last 2)
        let b = bytes_from_string("Hello".to_string());
        let s = bytes_slice(0, -2, b);
        assert_eq!(s, vec![0x48, 0x65, 0x6c]); // 'H', 'e', 'l'
    }

    #[test]
    fn slice_start_ge_end_is_empty() {
        let b = bytes_from_string("Hi".to_string());
        assert!(bytes_slice(3, 1, b.clone()).is_empty());
        assert!(bytes_slice(2, 2, b).is_empty());
    }

    #[test]
    fn slice_oob_clamped() {
        let b = bytes_from_string("Hi".to_string());
        // start beyond end: clamps to full buffer
        let s = bytes_slice(-100, 100, b.clone());
        assert_eq!(s, vec![0x48, 0x69]);
    }

    // ── 49-bytes-core equivalent ─────────────────────────────────────────
    // Cross-checks the key values the runtime e2e test 49-bytes-core expects.

    #[test]
    fn corpus_ascii_surface() {
        let ascii = bytes_from_string("Hi!".to_string());
        assert_eq!(bytes_to_hex(ascii.clone()), "486921");
        assert_eq!(bytes_to_base64(ascii.clone()), "SGkh");
        assert_eq!(bytes_length(ascii.clone()), 3);
        assert!(matches!(bytes_to_string(ascii), IpeMaybe::Just(ref s) if s == "Hi!"));
    }

    #[test]
    fn corpus_binary_surface() {
        let binary = match bytes_from_hex("9efe".to_string()) {
            IpeMaybe::Just(v) => v,
            IpeMaybe::Nothing => panic!("expected Just"),
        };
        assert_eq!(bytes_to_hex(binary.clone()), "9efe");
        assert_eq!(bytes_to_base64(binary.clone()), "nv4=");
        assert_eq!(bytes_length(binary.clone()), 2);
        assert!(matches!(bytes_to_string(binary.clone()), IpeMaybe::Nothing));

        // round-trip binary through base64 back to hex
        let b64 = bytes_to_base64(binary.clone());
        match bytes_from_base64(b64) {
            IpeMaybe::Just(v) => assert_eq!(bytes_to_hex(v), "9efe"),
            IpeMaybe::Nothing => panic!("expected Just from base64 roundtrip"),
        }
    }

    // ── fromList / toList ────────────────────────────────────────────────

    #[test]
    fn from_list_accepts_every_byte_value() {
        assert!(matches!(bytes_from_list(vec![0, 255]), IpeMaybe::Just(ref v) if v == &[0, 255]));
        assert!(matches!(bytes_from_list(Vec::new()), IpeMaybe::Just(ref v) if v.is_empty()));
    }

    #[test]
    fn from_list_refuses_out_of_range_elements() {
        for refused in [
            vec![256],
            vec![-1],
            vec![0, 300, 1],
            vec![i64::MIN],
            vec![i64::MAX],
        ] {
            assert!(
                matches!(bytes_from_list(refused.clone()), IpeMaybe::Nothing),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn to_list_roundtrips_from_list() {
        assert_eq!(bytes_to_list(vec![0, 7, 255]), vec![0, 7, 255]);
        assert!(bytes_to_list(Vec::new()).is_empty());
    }

    // ── get ──────────────────────────────────────────────────────────────

    #[test]
    fn get_reads_in_range_indices() {
        let b = vec![10, 20, 30];
        assert!(matches!(bytes_get(0, b.clone()), IpeMaybe::Just(10)));
        assert!(matches!(bytes_get(2, b), IpeMaybe::Just(30)));
    }

    #[test]
    fn get_refuses_out_of_range_indices() {
        let b = vec![10, 20, 30];
        for i in [-1, 3, i64::MIN, i64::MAX] {
            assert!(matches!(bytes_get(i, b.clone()), IpeMaybe::Nothing), "{i}");
        }
        assert!(matches!(bytes_get(0, Vec::new()), IpeMaybe::Nothing));
    }

    // ── concat ───────────────────────────────────────────────────────────

    #[test]
    fn concat_joins_in_order() {
        assert_eq!(
            bytes_concat(vec![vec![1], Vec::new(), vec![2, 3]]),
            vec![1, 2, 3]
        );
        assert!(bytes_concat(Vec::new()).is_empty());
    }

    #[test]
    fn concat_len_refuses_an_overflowing_sum() {
        assert_eq!(concat_len([usize::MAX, 1]), None);
        assert_eq!(concat_len([usize::MAX - 1, 1]), Some(usize::MAX));
        assert_eq!(concat_len([]), Some(0));
    }
}
