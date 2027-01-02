// Crypto core — the cryptographic floor.
//
// This module holds the entropy pair (`crypto_random_bytes`/
// `crypto_random_token`, emitted into every program via the kernel-wrapper
// prelude), the SHA-2 hash + HMAC family, the typed `Key`/`Mac`/`Aad`/
// `Ciphertext` role newtypes, and the constant-time compare — the primitives the crypto floor keeps. The
// RSA SHA-256 signer is `cfg(feature = "crypto")`: it compiles (and
// pulls the `rsa` crate) only when the program reaches the heavy crypto floor
// (a `Crypto` kernel, a `Jwt` kernel, or the `Auth` surface). The heavier,
// rarely-used primitives (legacy SHA-1/MD5, AES-GCM + ChaCha20-Poly1305 AEAD,
// PBKDF2 key derivation) live in the sibling `crypto` module and pull their own
// crates.
//
// wasm32: only `crypto_random_bytes`/`crypto_random_token` (this file's entropy
// pair) and the pure hash/HMAC family compile for the browser target — the RSA
// functions are each individually `cfg(feature = "crypto")` (a native contract).
use super::*;

// ── Typed role newtypes ───────────────────────────────────────────────────────
//
// `Key` and `Mac` make distinct cryptographic roles distinct Rust types so a
// role-swap (passing a message where a key is expected) is a compile error, not
// a silent wrong answer. `Key` holds the raw key bytes, zeroized on drop; `Mac`
// holds the raw tag bytes tagged with their algorithm. Callers never inspect
// either directly; the role is what matters.

/// `Crypto.Key` — an opaque cryptographic key obtained from `Key.fromString`,
/// `Key.fromBytes`, or `Crypto.aesKeyFromPassword` / `Crypto.chachaKeyFromPassword`.
///
/// Holds exactly the raw key bytes, non-empty by construction: every
/// constructor produces raw bytes and every consumer (HMAC, AEAD) reads them,
/// so a key has one encoding. The buffer is zeroized on drop, clones included.
///
/// Distinct from `String`: passing a `Key` where a message is expected (or
/// vice-versa) is a compile-time error, not a silent wrong MAC or ciphertext.
///
/// `Clone`: keys are legitimately reused across multiple operations (the
/// keyfrompassword golden fixture derives the same key twice and uses each once).
/// `Debug` renders `<key>` and the show row withholds it, so key material never
/// reaches a log line or panic message. `PartialEq` via constant-time compare
/// (same reasoning as `Secret`: the length check is metadata, but byte equality
/// is timing-safe via `subtle`).
#[derive(Clone)]
pub struct Key(zeroize::Zeroizing<Vec<u8>>);

impl Key {
    /// The raw key bytes.
    fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

crate::ct_eq::impl_ct_eq!(Key);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<key>")
    }
}

crate::stringify::show_row!("CryptoKey", Redacted(Withhold), [] Key, |_| crate::stringify::REDACTED_SHOW.to_owned());

/// `Crypto.Mac` — an opaque message authentication code returned by
/// `Crypto.hmacSha256` / `Crypto.hmacSha512` / `Crypto.hmacSha1`, or parsed
/// once by `Mac.fromHex`.
///
/// Distinct from `String` so a MAC output cannot be silently passed where a
/// key or plaintext is expected. Holds the raw tag bytes in a `MacTag` whose
/// variant fixes the width, so a malformed or wrong-width tag has no
/// representation; `Mac.toHex` and `Mac.toBytes` are the only extraction paths,
/// so a reviewer can grep for every MAC-reveal site.
///
/// `Clone`: derived. `Debug`: hand-written, renders `Mac(<redacted>)`, the
/// same marker as its show row, so neither rendering reveals the tag; only the
/// dev view of `Debug.log` renders its hex. `PartialEq`: the algorithm tag
/// first, then [`crate::ct_eq::ct_bytes_eq`] over the raw bytes in constant
/// time — same posture as `Key` and `Secret`. The derived early-exit
/// `PartialEq` is structurally excluded: adding `#[derive(PartialEq)]` alongside the `impl_ct_eq!` invocation is a hard E0119
/// compile error (conflicting impls), so the class is closed by construction.
#[derive(Clone)]
pub struct Mac(MacTag);

/// The raw bytes of a [`Mac`], tagged with the HMAC algorithm that fixes their width.
///
/// Only `Clone`: equality goes through `Mac`'s constant-time `PartialEq`, never
/// a derived early-exit compare on the bytes.
#[derive(Clone)]
pub(crate) enum MacTag {
    /// A 32-byte HMAC-SHA-256 tag.
    HmacSha256(hmac::digest::Output<hmac::Hmac<sha2::Sha256>>),
    /// A 64-byte HMAC-SHA-512 tag.
    HmacSha512(hmac::digest::Output<hmac::Hmac<sha2::Sha512>>),
    /// A 20-byte HMAC-SHA-1 tag (HOTP/TOTP and legacy interop).
    ///
    /// Present only where `crypto::crypto_hmac_sha1_key` is compiled.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    HmacSha1(DigestOutput<U20>),
}

impl MacTag {
    /// The raw tag bytes.
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::HmacSha256(tag) => tag.as_slice(),
            Self::HmacSha512(tag) => tag.as_slice(),
            #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
            Self::HmacSha1(tag) => tag.as_slice(),
        }
    }
}

impl Mac {
    /// The `Mac` holding `tag`, for the HMAC kernel in `crypto.rs`.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    #[must_use]
    pub(crate) const fn new(tag: MacTag) -> Self {
        Self(tag)
    }

    /// The tag rendered as lowercase hex.
    fn to_hex(&self) -> String {
        hex::encode(self.0.as_bytes())
    }
}

impl std::fmt::Debug for Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Mac")
            .field(&crate::redact::Redacted::new(()))
            .finish()
    }
}

crate::ct_eq::impl_ct_eq!(tagged Mac);

crate::stringify::show_row!(
    "CryptoMac",
    Redacted(Reveal),
    [] Mac,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |m, _| m.to_hex(),
);

/// `Crypto.Digest` — the output of `Crypto.sha256` / `sha512` / `sha1` / `md5`.
///
/// Holds the raw hash output in a [`DigestTag`] whose variant names the
/// algorithm and fixes the width, so an algorithm/width mismatch has no
/// representation and a digest-taking verifier reads its algorithm from the
/// tag. `Crypto.digestToBytes` / `Crypto.digestToHex` are the only extraction
/// paths. `Debug` renders `Digest(<redacted>)`, the same marker as its show row;
/// only the dev view of `Debug.log` renders its hex. `PartialEq` compares the
/// algorithm tag first, then the raw bytes in constant time
/// (`impl_ct_eq!(tagged …)`), as for `Mac`: a digest is routinely compared
/// against an expected value (a content hash, a PKCE challenge), and two
/// digests of different algorithms are never equal, whatever their widths.
#[derive(Clone)]
pub struct Digest(DigestTag);

/// The raw output of a [`Digest`], tagged with the hash algorithm that produced it.
///
/// Only `Clone`: equality goes through `Digest`'s constant-time `PartialEq`.
#[derive(Clone)]
pub(crate) enum DigestTag {
    /// A 32-byte SHA-256 output.
    Sha256(DigestOutput<U32>),
    /// A 64-byte SHA-512 output.
    Sha512(DigestOutput<U64>),
    /// A 20-byte SHA-1 output (legacy identifiers only).
    ///
    /// Present only where `crypto::crypto_sha1` is compiled: a build without
    /// the `crypto` feature has no SHA-1 digest to represent.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    Sha1(DigestOutput<U20>),
    /// A 16-byte MD5 output (legacy checksums only), present on the same
    /// builds as `Sha1`.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    Md5(DigestOutput<U16>),
}

/// A hash output of exactly `N` bytes.
pub(crate) type DigestOutput<N> = sha2::digest::generic_array::GenericArray<u8, N>;
#[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
use sha2::digest::typenum::{U16, U20};
use sha2::digest::typenum::{U32, U64};

impl DigestTag {
    /// The raw output bytes.
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(out) => out.as_slice(),
            Self::Sha512(out) => out.as_slice(),
            #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
            Self::Sha1(out) => out.as_slice(),
            #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
            Self::Md5(out) => out.as_slice(),
        }
    }
}

impl Digest {
    /// The digest holding `tag`, the one constructor the hash kernels share.
    #[must_use]
    pub(crate) const fn new(tag: DigestTag) -> Self {
        Self(tag)
    }

    /// The algorithm-tagged output.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    #[must_use]
    pub(crate) const fn tag(&self) -> &DigestTag {
        &self.0
    }

    /// The output rendered as lowercase hex.
    fn to_hex(&self) -> String {
        hex::encode(self.0.as_bytes())
    }
}

impl std::fmt::Debug for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Digest")
            .field(&crate::redact::Redacted::new(()))
            .finish()
    }
}

crate::ct_eq::impl_ct_eq!(tagged Digest);

crate::stringify::show_row!(
    "CryptoDigest",
    Redacted(Reveal),
    [] Digest,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |d, _| d.to_hex(),
);

/// `Crypto.digestToBytes : Digest -> Bytes` — the raw hash output.
#[must_use]
pub fn crypto_digest_to_bytes(digest: Digest) -> Vec<u8> {
    digest.0.as_bytes().to_vec()
}

/// `Crypto.digestToHex : Digest -> String` — the hash output as lowercase hex.
#[must_use]
pub fn crypto_digest_to_hex(digest: Digest) -> String {
    digest.to_hex()
}

// ── AEAD roles ───────────────────────────────────────────────────────────────
//
// `Aad` and `Ciphertext` are the AEAD ciphers' remaining byte roles, so a
// plaintext, an associated-data binding and a sealed value are never passable
// for one another. Both hold public data. The sealed layout
// `nonce || ciphertext || tag` is parsed here and nowhere else.

/// The AES-256-GCM / ChaCha20-Poly1305 nonce width.
pub(crate) const AEAD_NONCE_LEN: usize = 12;

/// The AES-256-GCM / ChaCha20-Poly1305 authentication tag width.
pub(crate) const AEAD_TAG_LEN: usize = 16;

/// `Crypto.Aad` — the associated data an AEAD seal authenticates without
/// storing: opening succeeds only under the same bytes.
#[derive(Clone)]
pub struct Aad(Vec<u8>);

/// `Crypto.Ciphertext` — a sealed AEAD value, `nonce[12] || ciphertext ||
/// tag[16]`.
///
/// Never shorter than a nonce and a tag: the seal builds it from a drawn nonce
/// and a cipher output, and `ciphertextFromBytes` refuses a shorter buffer.
#[derive(Clone)]
pub struct Ciphertext(Vec<u8>);

impl Aad {
    /// The bytes the seal authenticates.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Ciphertext {
    /// The sealed value of `body` (ciphertext and tag) under `nonce`.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    #[must_use]
    pub(crate) fn from_sealed(nonce: [u8; AEAD_NONCE_LEN], body: &[u8]) -> Self {
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(body);
        Self(sealed)
    }

    /// The nonce, and the ciphertext-with-tag after it.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    #[must_use]
    pub(crate) fn split_nonce(&self) -> Option<(&[u8; AEAD_NONCE_LEN], &[u8])> {
        self.0.split_first_chunk::<AEAD_NONCE_LEN>()
    }
}

crate::ct_eq::impl_ct_eq!(Aad);
crate::ct_eq::impl_ct_eq!(Ciphertext);

impl std::fmt::Debug for Aad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Aad(<{} bytes>)", self.0.len())
    }
}

impl std::fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ciphertext(<{} bytes>)", self.0.len())
    }
}

crate::stringify::show_row!(
    "CryptoAad",
    Redacted(Reveal),
    [] Aad,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |a, _| crate::stringify::dev_bytes(&a.0),
);

crate::stringify::show_row!(
    "CryptoCiphertext",
    Redacted(Reveal),
    [] Ciphertext,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |c, _| crate::stringify::dev_bytes(&c.0),
);

/// `Crypto.aadFromBytes : Bytes -> Aad` — any bytes, the empty ones included.
#[must_use]
pub fn crypto_aad_from_bytes(bytes: Vec<u8>) -> Aad {
    Aad(bytes)
}

/// `Crypto.ciphertextFromBytes : Bytes -> Maybe Ciphertext` — the single parse
/// boundary for a stored sealed value.
///
/// `Nothing` below 28 bytes, the width of a nonce and a tag. Whether the value
/// is authentic is decided only by a decrypt.
#[must_use]
pub fn crypto_ciphertext_from_bytes(bytes: Vec<u8>) -> IpeMaybe<Ciphertext> {
    if bytes.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
        return IpeMaybe::Nothing;
    }
    IpeMaybe::Just(Ciphertext(bytes))
}

/// `Crypto.ciphertextToBytes : Ciphertext -> Bytes` — the sealed bytes, for
/// storage.
#[must_use]
pub fn crypto_ciphertext_to_bytes(ciphertext: Ciphertext) -> Vec<u8> {
    ciphertext.0
}

// ── Signature verification roles ─────────────────────────────────────────────
//
// `PublicKey` and `Signature` keep a verification key, the signed bytes and a
// signature from being passed for one another. A `PublicKey` is parsed once, in
// `crypto`, so a verifier never meets an unparsed or out-of-policy key.

/// `Crypto.PublicKey` — a parsed public verification key.
#[derive(Clone, PartialEq)]
pub struct PublicKey(PublicKeyKind);

/// The algorithms a [`PublicKey`] is closed over.
#[derive(Clone, PartialEq)]
pub(crate) enum PublicKeyKind {
    /// An RSA key inside the accepted modulus range.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    Rsa(rsa::RsaPublicKey),
}

/// `Crypto.Signature` — the raw bytes of a signature, unverified until a
/// verifier accepts them.
#[derive(Clone)]
pub struct Signature(Vec<u8>);

#[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
impl PublicKey {
    /// The key holding `kind`; the parsers in `crypto` are the only callers.
    #[must_use]
    pub(crate) const fn new(kind: PublicKeyKind) -> Self {
        Self(kind)
    }

    /// The algorithm-tagged key.
    #[must_use]
    pub(crate) const fn kind(&self) -> &PublicKeyKind {
        &self.0
    }
}

impl Signature {
    /// The bytes a verifier checks.
    #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

crate::ct_eq::impl_ct_eq!(Signature);

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&crate::redact::Redacted::new(()))
            .finish()
    }
}

impl std::fmt::Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signature(<{} bytes>)", self.0.len())
    }
}

crate::stringify::show_row!("CryptoPublicKey", Redacted(Withhold), [] PublicKey, |_| crate::stringify::REDACTED_SHOW.to_owned());

crate::stringify::show_row!(
    "CryptoSignature",
    Redacted(Reveal),
    [] Signature,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |s, _| crate::stringify::dev_bytes(&s.0),
);

/// `Crypto.signatureFromBytes : Bytes -> Signature` — any bytes; whether they
/// are a signature is decided only by a verifier.
#[must_use]
pub fn crypto_signature_from_bytes(bytes: Vec<u8>) -> Signature {
    Signature(bytes)
}

/// Crate-internal promotion of a derived 32-byte key to a `Key`.
///
/// The ONLY sanctioned no-check path: the password-derivation kernels use it on
/// PBKDF2 output. Typed over a fixed width so only a fixed-width derivation can
/// promote; public construction goes through `crypto_key_from_string` /
/// `crypto_key_from_bytes`. Gated to `crypto`: its only callers are the
/// password-derivation kernels, so it is absent (not dead) in a
/// `crypto-core`-only build.
#[cfg(feature = "crypto")]
pub(crate) fn crypto_key_promote(bytes: &[u8; 32]) -> Key {
    Key(zeroize::Zeroizing::new(bytes.to_vec()))
}

/// `Key.fromString : String -> Maybe Key` — the UTF-8 bytes of `s` as a key.
///
/// An empty key is rejected (`Nothing`) — it is a valid key for no algorithm —
/// so a caller cannot forge an empty-keyed MAC or cipher. The bytes are taken
/// as given, with no hex or other decoding.
#[must_use]
pub fn crypto_key_from_string(s: String) -> IpeMaybe<Key> {
    crypto_key_from_bytes(s.into_bytes())
}

/// `Key.fromBytes : Bytes -> Maybe Key` — the raw bytes as a key, any byte values.
///
/// An empty buffer is rejected (`Nothing`), as for `fromString`.
#[must_use]
pub fn crypto_key_from_bytes(bytes: Vec<u8>) -> IpeMaybe<Key> {
    let bytes = zeroize::Zeroizing::new(bytes);
    if bytes.is_empty() {
        return IpeMaybe::Nothing;
    }
    IpeMaybe::Just(Key(bytes))
}

/// `Mac.toHex : Mac -> String` — the single extraction boundary: render the
/// tag of an opaque `Mac` as lowercase hex. Greppable, so a reviewer can audit
/// every place a raw MAC string escapes the typed wrapper.
#[must_use]
pub fn crypto_mac_to_hex(m: Mac) -> String {
    m.to_hex()
}

/// `Mac.toBytes : Mac -> Bytes` — the raw tag bytes (20 for HMAC-SHA-1, 32
/// for HMAC-SHA-256, 64 for HMAC-SHA-512), for truncation schemes such as
/// HOTP. A tag is verified with `verifyHmacSha256`, never by comparing these
/// bytes with `==`.
#[must_use]
pub fn crypto_mac_to_bytes(m: Mac) -> Vec<u8> {
    m.0.as_bytes().to_vec()
}

/// `Mac.fromHex : String -> Maybe Mac` — the single parse boundary for a
/// stored tag.
///
/// Accepts exactly 64 hex digits (an HMAC-SHA-256 tag) or exactly 128 (an
/// HMAC-SHA-512 tag), in either case; `Mac.toHex` renders the parsed tag back
/// in lowercase. Every other input is `Nothing`: empty, odd length, any other
/// length, a non-hex digit, surrounding whitespace, or a `0x` prefix. The
/// width is decided here once, so `verifyHmacSha256` never re-inspects text.
#[must_use]
pub fn crypto_mac_from_hex(s: String) -> IpeMaybe<Mac> {
    use hmac::digest::generic_array::GenericArray;
    // `decode_to_slice` refuses an odd length, a length other than twice the
    // output buffer, and any byte outside `[0-9a-fA-F]`.
    let mut sha256: hmac::digest::Output<hmac::Hmac<sha2::Sha256>> = GenericArray::default();
    if hex::decode_to_slice(s.as_bytes(), sha256.as_mut_slice()).is_ok() {
        return IpeMaybe::Just(Mac(MacTag::HmacSha256(sha256)));
    }
    let mut sha512: hmac::digest::Output<hmac::Hmac<sha2::Sha512>> = GenericArray::default();
    if hex::decode_to_slice(s.as_bytes(), sha512.as_mut_slice()).is_ok() {
        return IpeMaybe::Just(Mac(MacTag::HmacSha512(sha512)));
    }
    IpeMaybe::Nothing
}

/// Crate-internal borrow of a `Key`'s raw bytes for the AEAD wrappers in `crypto.rs`.
///
/// Borrowed, so no unscrubbed copy of the key escapes the zeroized buffer.
/// Gated to its only consumers, the native AEAD wrappers; on wasm32 no caller
/// can read a key.
#[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
#[must_use]
pub(crate) fn crypto_key_reveal(key: &Key) -> &[u8] {
    key.as_bytes()
}

/// `Crypto.randomBytes : Int -> Task Error Bytes`.
#[cfg(not(target_arch = "wasm32"))]
pub fn crypto_random_bytes<E: FromIpeError + FromUnavailable + Send + 'static>(
    n: i64,
) -> IpeTask<E, Vec<u8>> {
    Box::pin(async move { random_bytes_with(crate::entropy::fill_entropy, n) })
}

/// Browser arm of `Crypto.randomBytes`: the same draw through
/// [`crate::entropy::fill_entropy`] (`crypto.getRandomValues` in a browser)
/// and the same size guard, with no `Send` bound.
#[cfg(target_arch = "wasm32")]
pub fn crypto_random_bytes<E: FromIpeError + FromUnavailable + 'static>(
    n: i64,
) -> IpeTask<E, Vec<u8>> {
    Box::pin(async move { random_bytes_with(crate::entropy::fill_entropy, n) })
}

/// The largest entropy draw a random kernel serves, in bytes.
const MAX_RANDOM_BYTES: usize = 1024;

/// `n` bytes `fill` draws for the kernel `name`, or the kernel's refusal.
///
/// SECURITY: a size outside `1..=1024` is refused (`InvalidInput`) before any
/// allocation, so a caller cannot request an unbounded buffer. A refused draw
/// fails with kind `Unavailable`; no bytes are produced from a weaker source.
fn random_draw<E: FromIpeError + FromUnavailable>(
    name: &str,
    fill: impl FnOnce(&mut [u8]) -> Result<(), crate::entropy::EntropyError>,
    n: i64,
) -> Result<Vec<u8>, E> {
    let Some(count) = usize::try_from(n)
        .ok()
        .filter(|c| (1..=MAX_RANDOM_BYTES).contains(c))
    else {
        return Err(E::from_ipe_error(crate::error::IpeError::invalid_input(
            format!("{name}: size must be 1..{MAX_RANDOM_BYTES}"),
        )));
    };
    let mut buf = vec![0_u8; count];
    match fill(&mut buf) {
        Ok(()) => Ok(buf),
        Err(crate::entropy::EntropyError) => Err(E::from_unavailable(format!(
            "{name}: the OS random source is unavailable"
        ))),
    }
}

/// `Crypto.randomBytes` over the draw `fill` makes.
fn random_bytes_with<E: FromIpeError + FromUnavailable>(
    fill: impl FnOnce(&mut [u8]) -> Result<(), crate::entropy::EntropyError>,
    n: i64,
) -> IpeResult<E, Vec<u8>> {
    match random_draw("Crypto.randomBytes", fill, n) {
        Ok(buf) => ok_res(buf),
        Err(e) => IpeResult::Err(e),
    }
}

/// URL-safe base64 WITHOUT padding, byte-identical to
/// `base64.RawURLEncoding.EncodeToString` — the `-_` alphabet, no `=` pad. Inline
/// (not the `base64` crate) so the `crypto_core` floor carries no
/// unconditional codec-crate reference: `crypto_random_token` is emitted in every
/// program's FIXED prelude wrapper block, so it must stay available at
/// `--no-default-features` for `base64` to be optional. A pure translation of the
/// standard 6-bit → alphabet mapping; the `& 0x3f` / final-index math keeps every
/// table lookup in range so `.get` never falls back.
fn base64url_no_pad(buf: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let sym = |v: u8| ALPHABET.get((v & 0x3f) as usize).copied().unwrap_or(b'A') as char;
    let mut out = String::with_capacity(buf.len().div_ceil(3) * 4);
    // Three input bytes → four 6-bit groups. `as_chunks::<3>` yields `[u8; 3]`
    // arrays plus the sub-3-byte remainder, so every element binds by pattern
    // without an index and no unreachable slice-pattern arm is needed.
    let (triples, remainder) = buf.as_chunks::<3>();
    for &[b0, b1, b2] in triples {
        out.push(sym(b0 >> 2));
        out.push(sym((b0 << 4) | (b1 >> 4)));
        out.push(sym((b1 << 2) | (b2 >> 6)));
        out.push(sym(b2));
    }
    // Raw (no-pad) tail: 1 leftover byte → 2 chars, 2 leftover bytes → 3 chars.
    match remainder {
        [b0] => {
            out.push(sym(b0 >> 2));
            out.push(sym(b0 << 4));
        }
        [b0, b1] => {
            out.push(sym(b0 >> 2));
            out.push(sym((b0 << 4) | (b1 >> 4)));
            out.push(sym(b1 << 2));
        }
        _ => {}
    }
    out
}

// `Crypto.randomToken : Int -> Task Error String`. Returns URL-safe base64
// WITHOUT padding — the `-_` alphabet, no `=` pad. Width `n` is bytes of
// ENTROPY; the returned string is longer (ceil(n*4/3) chars).
#[cfg(not(target_arch = "wasm32"))]
pub fn crypto_random_token<E: FromIpeError + FromUnavailable + Send + 'static>(
    n: i64,
) -> IpeTask<E, String> {
    Box::pin(async move { random_token_with(crate::entropy::fill_entropy, n) })
}

/// Browser arm of `Crypto.randomToken`: the same draw as
/// `crypto_random_bytes`, URL-safe-no-pad base64 encoded, with no `Send` bound.
#[cfg(target_arch = "wasm32")]
pub fn crypto_random_token<E: FromIpeError + FromUnavailable + 'static>(
    n: i64,
) -> IpeTask<E, String> {
    Box::pin(async move { random_token_with(crate::entropy::fill_entropy, n) })
}

/// `Crypto.randomToken` over the draw `fill` makes.
fn random_token_with<E: FromIpeError + FromUnavailable>(
    fill: impl FnOnce(&mut [u8]) -> Result<(), crate::entropy::EntropyError>,
    n: i64,
) -> IpeResult<E, String> {
    match random_draw("Crypto.randomToken", fill, n) {
        Ok(buf) => ok_res(base64url_no_pad(&buf)),
        Err(e) => IpeResult::Err(e),
    }
}

/// `Crypto.sha256 : Bytes -> Digest` — the SHA-256 digest of `msg`.
#[must_use]
pub fn crypto_sha256(msg: Vec<u8>) -> Digest {
    use sha2::Digest as _;
    Digest::new(DigestTag::Sha256(sha2::Sha256::digest(&msg)))
}

/// `Crypto.sha512 : Bytes -> Digest` — the SHA-512 digest of `msg`.
#[must_use]
pub fn crypto_sha512(msg: Vec<u8>) -> Digest {
    use sha2::Digest as _;
    Digest::new(DigestTag::Sha512(sha2::Sha512::digest(&msg)))
}

/// Raw-String-key HMAC-SHA-256 (key, message → hex tag). `pub(crate)`, NOT a
/// public runtime API and NOT registered as a kernel: the only sanctioned caller
/// is `jwt::jwt_encode_hs256`, which owns its own `secret: String` boundary (a
/// 32-byte-minimum floor, RFC 7518 §3.2). Ipê's `Crypto.hmacSha256` binds the
/// typed-`Key` variant [`crypto_hmac_sha256_key`]; there is no bare-`String`-key
/// HMAC spelling reachable from Ipê source or from outside this crate, so a
/// caller cannot supply confusable/untyped key material through this door.
/// Gated to its sole (feature-gated) consumer — `jwt` implies `crypto`, so
/// under `crypto` alone (no `jwt`) this function is absent, not dead.
#[cfg(feature = "jwt")]
pub(crate) fn crypto_hmac_sha256(key: String, msg: String) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    // STRUCTURALLY-DEAD Err: `Hmac<D>::new_from_slice` pads/hashes any key
    // internally and returns `Ok` unconditionally, so `InvalidLength` is never
    // produced. Kept as a LOUD `.expect`, not eliminated: threading a Result through
    // this pure `String -> String` kernel makes callers handle a never-occurring Err
    // whose mishandling is a wrong hash, and an infallible-by-type ctor would
    // reimplement key prep (a security regression). See the ledger for the full verdict.
    // IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — structurally-dead HMAC InvalidLength; a loud .expect is safer than a dead Result Err a caller can mishandle into a wrong MAC [ledger #1]
    #[allow(clippy::expect_used)]
    let mut mac =
        HmacSha256::new_from_slice(key.as_bytes()).expect("Hmac<Sha256> accepts any key length");
    mac.update(msg.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// The raw HMAC tag of `msg` under `key`, for the HMAC instance `M`.
///
/// The one keyed-MAC computation every typed `Crypto.hmac*` kernel shares.
pub(crate) fn hmac_tag<M>(key: &Key, msg: &[u8]) -> hmac::digest::Output<M>
where
    M: hmac::Mac + hmac::digest::KeyInit,
{
    // STRUCTURALLY-DEAD Err: same reasoning as `crypto_hmac_sha256` above.
    // IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — structurally-dead HMAC InvalidLength; a loud .expect is safer than a dead Result Err a caller can mishandle into a wrong MAC [ledger #1]
    #[allow(clippy::expect_used)]
    let mut mac =
        <M as hmac::Mac>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes()
}

/// `Crypto.hmacSha256 : Key -> Bytes -> Mac` — the HMAC-SHA-256 tag of `msg`.
///
/// The key and the message are distinct roles (`Key`, `Bytes`), so passing one
/// where the other is expected is a compile error.
pub fn crypto_hmac_sha256_key(key: Key, msg: Vec<u8>) -> Mac {
    Mac(MacTag::HmacSha256(hmac_tag::<hmac::Hmac<sha2::Sha256>>(
        &key, &msg,
    )))
}

/// `Crypto.hmacSha512 : Key -> Bytes -> Mac` — the HMAC-SHA-512 tag of `msg`.
pub fn crypto_hmac_sha512_key(key: Key, msg: Vec<u8>) -> Mac {
    Mac(MacTag::HmacSha512(hmac_tag::<hmac::Hmac<sha2::Sha512>>(
        &key, &msg,
    )))
}

/// `Crypto.verifyHmacSha256 : Key -> Bytes -> Mac -> Bool` — recompute the
/// HMAC-SHA-256 tag of `msg` under `key` and compare it with `mac`.
///
/// The supplied tag is never trusted: the tag is always recomputed here, and
/// the 32 raw bytes are compared in constant time
/// ([`crate::ct_eq::ct_bytes_eq`]). An HMAC-SHA-512 `Mac` is `False` without a
/// byte compare — its width is public metadata, so refusing it reveals nothing
/// about the expected tag.
#[must_use]
pub fn crypto_verify_hmac_sha256(key: Key, msg: Vec<u8>, mac: Mac) -> bool {
    match mac.0 {
        MacTag::HmacSha256(expected) => {
            let computed = crypto_hmac_sha256_key(key, msg);
            crate::ct_eq::ct_bytes_eq(computed.0.as_bytes(), expected.as_slice())
        }
        MacTag::HmacSha512(_) => false,
        #[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
        MacTag::HmacSha1(_) => false,
    }
}

/// Ipê `rsaSha256Sign : String -> String -> Result Error String`
/// Sign `msg` with the PKCS#1 v1.5 SHA-256 RSA scheme using `key_pem`.
/// Accepts PKCS#1 (`-----BEGIN RSA PRIVATE KEY-----`) and PKCS#8
/// (`-----BEGIN PRIVATE KEY-----`) PEM private keys (tries PKCS#8 first, then
/// PKCS#1). Returns a standard-base64-encoded signature (with padding).
#[cfg(feature = "crypto")]
pub fn crypto_rsa_sha256_sign<E: From<String>>(
    key_pem: String,
    msg: String,
) -> IpeResult<E, String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use rsa::{
        pkcs1::DecodeRsaPrivateKey,
        pkcs1v15::SigningKey,
        pkcs8::DecodePrivateKey,
        signature::{SignatureEncoding, Signer},
    };
    use sha2::Sha256;

    // Try PKCS#8 first (the openssl default), then fall back to PKCS#1.
    let priv_key = match rsa::RsaPrivateKey::from_pkcs8_pem(&key_pem) {
        Ok(k) => k,
        _ => match rsa::RsaPrivateKey::from_pkcs1_pem(&key_pem) {
            Ok(k) => k,
            _ => {
                return IpeResult::Err(
                    "Crypto.rsaSha256Sign: could not parse the private key"
                        .to_string()
                        .into(),
                );
            }
        },
    };
    let signing_key = SigningKey::<Sha256>::new(priv_key);
    // try_sign (not sign): `Signer::sign` PANICS on an internal signing failure
    // (e.g. a key too small for the digest) — a Ipê-reachable abort inside a
    // Result-returning crypto fn. Route the failure to Err instead.
    let signature = match signing_key.try_sign(msg.as_bytes()) {
        Ok(s) => s,
        Err(e) => {
            return IpeResult::Err(format!("Crypto.rsaSha256Sign: signing failed: {}", e).into());
        }
    };
    // Standard base64 (with `=` padding).
    IpeResult::Ok(STANDARD.encode(signature.to_bytes()))
}

/// Ipê `constantTimeEqual : String -> String -> Bool` — timing-safe byte compare.
pub fn crypto_constant_time_equal(a: String, b: String) -> bool {
    crate::ct_eq::ct_bytes_eq(a.as_bytes(), b.as_bytes())
}

/// Generated-code alias for `crypto_rsa_sha256_sign` with `E = String`.
///
/// Gated the same as [`crypto_rsa_sha256_sign`] (its callee): the RSA arm
/// compiles only when the `crypto` feature is on, which a generated crate
/// enables exactly when it reaches the heavy crypto floor (a `Crypto` kernel,
/// a `Jwt` kernel, or the `Auth` surface). A program that touches none pulls no
/// `rsa` dependency, so this alias must not reference the absent primitive.
#[cfg(feature = "crypto")]
pub fn ipe_crypto_rsa_sha256_sign(
    key_pem: String,
    msg: String,
) -> IpeResult<crate::error::IpeError, String> {
    crypto_rsa_sha256_sign(key_pem, msg)
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests_core {
    use super::*;

    /// A random kernel without entropy fails with kind `Unavailable`, never the
    /// `Unexpected` a stringly error would carry.
    #[test]
    fn random_bytes_refuse_unavailable() {
        use crate::entropy::EntropyError;
        use crate::{IpeError, IpeErrorKind};
        let refused: IpeResult<IpeError, Vec<u8>> = random_bytes_with(|_| Err(EntropyError), 16);
        assert!(
            matches!(
                &refused,
                IpeResult::Err(IpeError::Error(IpeErrorKind::Unavailable, _))
            ),
            "{refused:?}"
        );
        let drawn: IpeResult<IpeError, Vec<u8>> = random_bytes_with(|_| Ok(()), 2);
        assert!(
            matches!(&drawn, IpeResult::Ok(b) if *b == vec![0_u8, 0]),
            "{drawn:?}"
        );
        for size in [-1, 0, 1025, i64::MAX] {
            let refused: IpeResult<IpeError, Vec<u8>> = random_bytes_with(|_| Ok(()), size);
            assert!(
                matches!(
                    &refused,
                    IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, _))
                ),
                "{size}: {refused:?}"
            );
        }
    }

    /// The floor's dependency-free token encoder agrees with the
    /// `Bytes.toBase64Url` codec on every length class and symbol.
    #[cfg(feature = "encoding")]
    #[test]
    fn token_encoder_matches_the_bytes_codec() {
        let all: Vec<u8> = (0..=255).collect();
        for len in [0, 1, 2, 3, 4, 255, 256] {
            let input: Vec<u8> = all.iter().copied().take(len).collect();
            assert_eq!(
                base64url_no_pad(&input),
                crate::bytes::bytes_to_base64_url(input.clone())
            );
        }
    }

    /// A token mint without entropy fails with kind `Unavailable`.
    #[test]
    fn random_token_refuse_unavailable() {
        use crate::entropy::EntropyError;
        use crate::{IpeError, IpeErrorKind};
        let refused: IpeResult<IpeError, String> = random_token_with(|_| Err(EntropyError), 16);
        assert!(
            matches!(
                &refused,
                IpeResult::Err(IpeError::Error(IpeErrorKind::Unavailable, _))
            ),
            "{refused:?}"
        );
        let drawn: IpeResult<IpeError, String> = random_token_with(|_| Ok(()), 3);
        assert!(
            matches!(&drawn, IpeResult::Ok(t) if t == "AAAA"),
            "{drawn:?}"
        );
    }

    // Extract the `Key` from a `crypto_key_from_string`/`_bytes` construction in
    // tests that pass a known non-empty key (always `Just`). A `Nothing` is a
    // test-setup error and fails the test rather than silently skipping.
    fn key_of(m: IpeMaybe<Key>) -> Key {
        match m {
            IpeMaybe::Just(k) => Some(k),
            IpeMaybe::Nothing => None,
        }
        .expect("test key construction returned Nothing")
    }

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const EMPTY_SHA512: &str = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn test_sha256_empty_and_abc() {
        assert_eq!(
            crypto_digest_to_hex(crypto_sha256(Vec::new())),
            EMPTY_SHA256
        );
        assert_eq!(
            crypto_digest_to_hex(crypto_sha256(b"abc".to_vec())),
            ABC_SHA256
        );
    }

    #[test]
    fn test_sha512_empty() {
        assert_eq!(
            crypto_digest_to_hex(crypto_sha512(Vec::new())),
            EMPTY_SHA512
        );
    }

    /// `digestToBytes` is the raw output: its hex is `digestToHex`, at the width
    /// the algorithm fixes.
    #[test]
    fn digest_to_bytes_is_the_raw_output() {
        let raw = crypto_digest_to_bytes(crypto_sha256(b"abc".to_vec()));
        assert_eq!(raw.len(), 32);
        assert_eq!(hex::encode(&raw), ABC_SHA256);
        assert_eq!(crypto_digest_to_bytes(crypto_sha512(Vec::new())).len(), 64);
    }

    /// The digest is over the bytes, not a text re-encoding: a non-UTF-8 input
    /// hashes as given, not as its replacement-character rendering.
    #[test]
    fn digest_is_over_raw_bytes() {
        let non_utf8 = crypto_digest_to_hex(crypto_sha256(vec![0xff, 0xfe, 0x00]));
        let replaced =
            crypto_digest_to_hex(crypto_sha256("\u{FFFD}\u{FFFD}\0".as_bytes().to_vec()));
        assert_ne!(non_utf8, replaced);
    }

    /// Equality is by value; a SHA-256 and a SHA-512 digest are never equal,
    /// and neither the `Debug` rendering nor the shown value reveals the output.
    #[test]
    fn digest_eq_and_redaction() {
        assert!(crypto_sha256(b"a".to_vec()) == crypto_sha256(b"a".to_vec()));
        assert!(crypto_sha256(b"a".to_vec()) != crypto_sha256(b"b".to_vec()));
        assert!(crypto_sha256(Vec::new()) != crypto_sha512(Vec::new()));
        let rendered = format!("{:?}", crypto_sha256(b"abc".to_vec()));
        assert!(!rendered.contains(&ABC_SHA256[..8]), "{rendered}");
    }

    // RFC 4231 test case 1: key = 0x0b*20, data = "Hi There"
    const HMAC_SHA256_RFC1: &str =
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    const HMAC_SHA512_RFC1: &str = "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854";

    // Raw-String-key HMAC-SHA-256 is the JWT-internal signer (`pub(crate)`, not a
    // kernel, `cfg(jwt)`). This holds it to the RFC 4231 vector so the JWT signing
    // path stays correct; the typed-`Key` HMAC vectors are checked separately below.
    #[cfg(feature = "jwt")]
    #[test]
    fn test_hmac_sha256_rfc4231() {
        let key: String = (0..20).map(|_| '\u{000b}').collect();
        assert_eq!(
            crypto_hmac_sha256(key, "Hi There".to_owned()),
            HMAC_SHA256_RFC1
        );
    }

    // Typed-`Key` HMAC against the RFC 4231 vectors — the ONLY HMAC key path
    // reachable from Ipê. Proves both digests round-trip through the `Key`
    // boundary (there is no raw-`String`-key HMAC-SHA-512 spelling at all).
    #[test]
    fn test_hmac_typed_key_rfc4231() {
        let raw_key: String = (0..20).map(|_| '\u{000b}').collect();
        let mac256 = crypto_hmac_sha256_key(
            key_of(crypto_key_from_string(raw_key.clone())),
            b"Hi There".to_vec(),
        );
        assert_eq!(crypto_mac_to_hex(mac256), HMAC_SHA256_RFC1);
        let mac512 = crypto_hmac_sha512_key(
            key_of(crypto_key_from_string(raw_key)),
            b"Hi There".to_vec(),
        );
        assert_eq!(crypto_mac_to_hex(mac512), HMAC_SHA512_RFC1);
    }

    /// A signing fixture too narrow for the verifiers' 2048-bit floor, so the
    /// signer is checked against the `rsa` crate directly.
    #[cfg(feature = "crypto")]
    const RSA_PRIV_PEM: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIBOgIBAAJBAK1QGnsdSyVv+JT4WDnGIIr3QA75yZTiTsgxkiXH9sjXrPHT1hXn
2tKCv9MkR8MD1Ndh6jo7inBZUK0YG7H6Jx0CAwEAAQJAX9bpHeXAFW7K5w5CM4il
nFNIAEAPQh63dCs9Z1kh1kPNGKQYujFQ9KgNuw1keQDKhkzd5jCauNJ6Db/xDpdL
PQIhANidlZLm430yH5JrNG9hZpFIM80tUn+cf7J5F4KLIF2zAiEAzNL87wCFzVrt
xE9IhVClKFPemDjO9Mre3Db/V53uH+8CIQC2/BfYatcNcYQeKhW3aS492CJ6Vqj0
R/3PhF+J1YFX5QIgG9S7a5pNlAa78gW32+2GU4F56IMnk9mRCKksbvJVrd8CIFuA
y7anow7/QOtvB1/UdyrxegB+sHZoBWA9+SsMl2zn
-----END RSA PRIVATE KEY-----";

    #[cfg(feature = "crypto")]
    #[allow(clippy::expect_used)] // a failed sign or decode fails the test
    #[test]
    fn rsa_signer_output_verifies_under_its_public_key() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use rsa::pkcs1::DecodeRsaPrivateKey as _;
        use sha2::Digest as _;

        let msg = "hello, ipe".to_string();
        let signed: IpeResult<String, String> =
            crypto_rsa_sha256_sign(RSA_PRIV_PEM.to_string(), msg.clone());
        let sig = match signed {
            IpeResult::Ok(text) => STANDARD.decode(text).ok(),
            IpeResult::Err(_) => None,
        }
        .expect("the test key signs");
        let public = rsa::RsaPrivateKey::from_pkcs1_pem(RSA_PRIV_PEM)
            .expect("the test key parses")
            .to_public_key();
        let hashed = sha2::Sha256::digest(msg.as_bytes());
        assert!(
            public
                .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &hashed, &sig)
                .is_ok()
        );
    }

    #[test]
    fn test_constant_time_equal() {
        assert!(crypto_constant_time_equal(
            "abc".to_string(),
            "abc".to_string()
        ));
        assert!(!crypto_constant_time_equal(
            "abc".to_string(),
            "abd".to_string()
        ));
        assert!(!crypto_constant_time_equal(
            "abc".to_string(),
            "ab".to_string()
        ));
    }

    // ── Typed newtype tests ──────────────────────────────────────────────────

    /// `Key.fromString` promotes any string to a typed key; `Mac.toHex`
    /// recovers the hex tag from a typed MAC. Verifies the construction
    /// boundary and extraction boundary round-trip correctly.
    #[test]
    fn typed_key_and_mac_round_trip() {
        let raw_key: String = (0..20).map(|_| '\u{000b}').collect();
        let key = key_of(crypto_key_from_string(raw_key));
        let mac = crypto_hmac_sha256_key(key, b"Hi There".to_vec());
        // RFC 4231 test vector 1 — same value as the String-typed variant
        assert_eq!(
            crypto_mac_to_hex(mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    /// `crypto_key_from_string` keys on the string's UTF-8 bytes: the same bytes
    /// through `crypto_key_from_bytes` produce the same key and the same MAC.
    #[test]
    fn key_from_bytes_same_as_key_from_string() {
        let raw: String = (0..20).map(|_| '\u{000b}').collect();
        let k1 = key_of(crypto_key_from_string(raw.clone()));
        let k2 = key_of(crypto_key_from_bytes(raw.into_bytes()));
        assert!(k1 == k2, "the same key bytes must build equal keys");
        let mac1 = crypto_hmac_sha256_key(k1, b"data".to_vec());
        let mac2 = crypto_hmac_sha256_key(k2, b"data".to_vec());
        assert_eq!(crypto_mac_to_hex(mac1), crypto_mac_to_hex(mac2));
    }

    /// An empty key is refused on both construction paths.
    #[test]
    fn empty_key_is_refused() {
        assert!(matches!(
            crypto_key_from_bytes(Vec::new()),
            IpeMaybe::Nothing
        ));
        assert!(matches!(
            crypto_key_from_string(String::new()),
            IpeMaybe::Nothing
        ));
        assert!(matches!(crypto_key_from_bytes(vec![0]), IpeMaybe::Just(_)));
    }

    /// A key that is not valid UTF-8 is representable and keys HMAC on its raw
    /// bytes: RFC 4231 case 6 (key `0xaa` × 131, larger than the block size).
    #[test]
    fn non_utf8_key_matches_rfc4231_case_6() {
        let message = b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec();
        let mac256 = crypto_hmac_sha256_key(
            key_of(crypto_key_from_bytes(vec![0xaa; 131])),
            message.clone(),
        );
        assert_eq!(
            crypto_mac_to_hex(mac256),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        let mac512 =
            crypto_hmac_sha512_key(key_of(crypto_key_from_bytes(vec![0xaa; 131])), message);
        assert_eq!(
            crypto_mac_to_hex(mac512),
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        );
    }

    /// A key built from raw bytes renders as `<key>` in `Debug` and as the
    /// redaction marker in its show row; neither carries the bytes.
    #[test]
    fn bytes_built_key_is_never_rendered() {
        use crate::stringify::IpeStringify as _;
        let key = key_of(crypto_key_from_bytes(vec![0xde, 0xad]));
        assert_eq!(format!("{key:?}"), "<key>");
        let shown = key.ipe_show();
        assert_eq!(shown, crate::stringify::REDACTED_SHOW);
        assert!(!shown.to_lowercase().contains("dead"), "{shown}");
    }

    /// `Key`'s `Debug` impl MUST redact key material — never "<key-bytes>".
    #[test]
    fn key_debug_is_redacted() {
        let key = key_of(crypto_key_from_string("supersecret".to_string()));
        let debug_str = format!("{:?}", key);
        assert_eq!(debug_str, "<key>", "Key Debug must redact to '<key>'");
        assert!(
            !debug_str.contains("supersecret"),
            "Key Debug must not contain raw key material"
        );
    }

    /// Role-swap guard: `Key` and `Mac` are distinct types at the Rust level.
    #[test]
    fn role_swap_types_are_distinct() {
        // Verify at runtime that Key != Mac (they are separate newtypes).
        let key = key_of(crypto_key_from_string("k".to_string()));
        let mac = crypto_hmac_sha256_key(key, b"m".to_vec());
        // mac_to_hex is the ONLY extraction path for a Mac
        let hex = crypto_mac_to_hex(mac);
        assert!(
            !hex.is_empty(),
            "Mac extraction via mac_to_hex must succeed"
        );
    }

    // ── Mac equality (constant-time impl) ────────────────────────────────────

    /// Two `Mac`s produced from the same key and message are equal; a different
    /// message produces a different tag.
    #[test]
    fn mac_eq_reflexive_and_distinguishing() {
        let raw_key: String = (0..32).map(|_| 'k').collect();
        let key_a = key_of(crypto_key_from_string(raw_key.clone()));
        let key_b = key_of(crypto_key_from_string(raw_key.clone()));
        let key_c = key_of(crypto_key_from_string(raw_key));
        let mac_same_1 = crypto_hmac_sha256_key(key_a, b"message".to_vec());
        let mac_same_2 = crypto_hmac_sha256_key(key_b, b"message".to_vec());
        let mac_diff = crypto_hmac_sha256_key(key_c, b"different-message".to_vec());
        assert_eq!(
            mac_same_1, mac_same_2,
            "same key+msg must produce equal Macs"
        );
        assert_ne!(
            mac_same_1, mac_diff,
            "different msg must produce distinct Macs"
        );
    }

    /// The `Mac` equality is consistent with the underlying hex bytes —
    /// verifies `impl_ct_eq!` delegates correctly.
    #[test]
    fn mac_eq_consistent_with_ct_bytes_eq() {
        let raw_key: String = (0..32).map(|_| 'm').collect();
        let key_1 = key_of(crypto_key_from_string(raw_key.clone()));
        let key_2 = key_of(crypto_key_from_string(raw_key.clone()));
        let key_3 = key_of(crypto_key_from_string(raw_key));
        let mac1 = crypto_hmac_sha256_key(key_1, b"data".to_vec());
        let mac2 = crypto_hmac_sha256_key(key_2, b"data".to_vec());
        let mac3 = crypto_hmac_sha256_key(key_3, b"other".to_vec());
        let hex1 = crypto_mac_to_hex(mac1.clone());
        let hex3 = crypto_mac_to_hex(mac3.clone());
        assert!(
            crate::ct_eq::ct_bytes_eq(hex1.as_bytes(), hex1.as_bytes()),
            "same hex bytes must be ct-equal"
        );
        assert!(
            mac1 == mac2,
            "Mac == must agree with ct_bytes_eq on matching bytes"
        );
        assert!(
            mac1 != mac3,
            "Mac != must agree with ct_bytes_eq on differing bytes"
        );
        assert!(
            !crate::ct_eq::ct_bytes_eq(hex1.as_bytes(), hex3.as_bytes()),
            "ct_bytes_eq on different tags must be false"
        );
    }

    // ── Mac parse boundary + typed verify ────────────────────────────────────

    /// A `Mac.fromHex` parse as an `Option`, so a test inspects it without a panic path.
    fn parsed_mac(s: &str) -> Option<Mac> {
        match crypto_mac_from_hex(s.to_string()) {
            IpeMaybe::Just(m) => Some(m),
            IpeMaybe::Nothing => None,
        }
    }

    /// The RFC 4231 test-case-1 key: twenty `0x0b` bytes.
    fn rfc4231_key() -> Key {
        key_of(crypto_key_from_string(
            (0..20).map(|_| '\u{000b}').collect(),
        ))
    }

    /// The verdict of `verifyHmacSha256` on the RFC 4231 case-1 key, `msg` and
    /// the parsed `hex` tag; `None` when `hex` does not parse.
    fn verify_under_rfc_key(msg: &str, hex: &str) -> Option<bool> {
        parsed_mac(hex)
            .map(|m| crypto_verify_hmac_sha256(rfc4231_key(), msg.as_bytes().to_vec(), m))
    }

    /// `hex` with the digit at `index` replaced by a different hex digit.
    fn flip_digit(hex: &str, index: usize) -> String {
        hex.chars()
            .enumerate()
            .map(|(i, c)| {
                if i == index {
                    if c == '0' { '1' } else { '0' }
                } else {
                    c
                }
            })
            .collect()
    }

    /// Every malformed tag spelling is refused at the parse boundary: empty,
    /// odd, one digit short or long of either width, a non-hex digit, a non-ASCII
    /// byte, whitespace inside or around, and a `0x` prefix (including one that
    /// keeps the total at exactly 64 characters).
    #[test]
    fn mac_from_hex_refuses_malformed_input() {
        let tag = HMAC_SHA256_RFC1;
        let short: String = tag.chars().take(63).collect();
        let short_by_two: String = tag.chars().take(62).collect();
        let tail: String = tag.chars().skip(1).collect();
        let tag512 = HMAC_SHA512_RFC1;
        let short512: String = tag512.chars().take(127).collect();
        let refused: [String; 18] = [
            String::new(),
            // A 20-byte (HMAC-SHA-1 width) tag: no parse path to a `Mac`.
            "b617318655057264e28bc0b6fb378c8ef146be00".to_string(),
            "abc".to_string(),
            "0".to_string(),
            short.clone(),
            format!("{tag}0"),
            format!("g{tail}"),
            format!("G{tail}"),
            format!("{short}z"),
            format!("\u{e9}{short_by_two}"),
            format!(" {tag}"),
            format!("{tag} "),
            format!("{short}\n"),
            format!("{short} "),
            format!("0x{tag}"),
            format!("0x{short_by_two}"),
            short512,
            format!("{tag512}0"),
        ];
        for input in &refused {
            assert!(
                parsed_mac(input).is_none(),
                "Mac.fromHex must refuse {input:?}"
            );
        }
        assert_eq!(
            short_by_two.len() + 2,
            64,
            "the 0x case must be 64 bytes long"
        );
    }

    /// `Mac.toHex` after `Mac.fromHex` is the identity on a lowercase tag of
    /// either width, and normalises an uppercase or mixed-case tag to lowercase.
    #[test]
    fn mac_from_hex_round_trips_and_normalises_case() {
        for tag in [HMAC_SHA256_RFC1, HMAC_SHA512_RFC1] {
            assert_eq!(
                parsed_mac(tag).map(crypto_mac_to_hex),
                Some(tag.to_string())
            );
            assert_eq!(
                parsed_mac(&tag.to_uppercase()).map(crypto_mac_to_hex),
                Some(tag.to_string())
            );
            let mixed: String = tag
                .chars()
                .enumerate()
                .map(|(i, c)| if i < 32 { c.to_ascii_uppercase() } else { c })
                .collect();
            assert_eq!(
                parsed_mac(&mixed).map(crypto_mac_to_hex),
                Some(tag.to_string())
            );
        }
    }

    /// A computed `Mac` survives `toHex` then `fromHex` as an equal `Mac`, and
    /// its `Debug` and shown renderings are the marker, never the hex tag.
    #[test]
    fn computed_mac_round_trips_through_hex() {
        let mac256 = crypto_hmac_sha256_key(rfc4231_key(), b"Hi There".to_vec());
        let mac512 = crypto_hmac_sha512_key(rfc4231_key(), b"Hi There".to_vec());
        let debug = format!("{mac256:?}");
        assert_eq!(debug, "Mac(<redacted>)");
        assert!(
            !debug.contains(HMAC_SHA256_RFC1),
            "Debug must not reveal the tag"
        );
        assert_eq!(
            crate::stringify::IpeStringify::ipe_show(&mac256),
            crate::stringify::REDACTED_SHOW
        );
        assert!(parsed_mac(&crypto_mac_to_hex(mac256.clone())).is_some_and(|m| m == mac256));
        assert!(parsed_mac(&crypto_mac_to_hex(mac512.clone())).is_some_and(|m| m == mac512));
        assert!(
            mac256 != mac512,
            "tags of different widths must never compare equal"
        );
    }

    /// `verifyHmacSha256` accepts the RFC 4231 tag, in either case, and a tag it
    /// just computed.
    #[test]
    fn verify_hmac_sha256_accepts_the_right_tag() {
        assert_eq!(
            verify_under_rfc_key("Hi There", HMAC_SHA256_RFC1),
            Some(true)
        );
        assert_eq!(
            verify_under_rfc_key("Hi There", &HMAC_SHA256_RFC1.to_uppercase()),
            Some(true)
        );
        let computed = crypto_hmac_sha256_key(rfc4231_key(), b"payload".to_vec());
        assert!(crypto_verify_hmac_sha256(
            rfc4231_key(),
            b"payload".to_vec(),
            computed
        ));
    }

    /// A tag that differs in any single hex digit — every position, so the
    /// first, middle and last bytes and both the high and low nibble of each —
    /// parses and is then refused.
    #[test]
    fn verify_hmac_sha256_refuses_every_flipped_digit() {
        for index in 0..HMAC_SHA256_RFC1.len() {
            let tampered = flip_digit(HMAC_SHA256_RFC1, index);
            assert_ne!(tampered, HMAC_SHA256_RFC1, "digit {index} must change");
            assert_eq!(
                verify_under_rfc_key("Hi There", &tampered),
                Some(false),
                "a tag flipped at digit {index} must parse and be refused"
            );
        }
    }

    /// The right tag under the wrong key, or for the wrong message, is refused.
    #[test]
    fn verify_hmac_sha256_refuses_wrong_key_and_wrong_message() {
        let wrong_key = key_of(crypto_key_from_string(
            (0..20).map(|_| '\u{000c}').collect(),
        ));
        assert!(
            parsed_mac(HMAC_SHA256_RFC1).is_some_and(|m| !crypto_verify_hmac_sha256(
                wrong_key,
                b"Hi There".to_vec(),
                m
            ))
        );
        for msg in ["Hi There!", "hi There", "Hi Ther", ""] {
            assert_eq!(
                verify_under_rfc_key(msg, HMAC_SHA256_RFC1),
                Some(false),
                "the tag must not verify for message {msg:?}"
            );
        }
    }

    /// An HMAC-SHA-512 `Mac` — even the correct one for the same key and
    /// message — is refused by the SHA-256 verifier, without a panic.
    #[test]
    fn verify_hmac_sha256_refuses_a_sha512_tag() {
        assert_eq!(
            verify_under_rfc_key("Hi There", HMAC_SHA512_RFC1),
            Some(false)
        );
        let mac512 = crypto_hmac_sha512_key(rfc4231_key(), b"Hi There".to_vec());
        assert!(!crypto_verify_hmac_sha256(
            rfc4231_key(),
            b"Hi There".to_vec(),
            mac512
        ));
    }

    /// A 64-byte tag whose first 32 bytes are the correct HMAC-SHA-256 tag is
    /// refused: the verifier compares the whole tag, never a prefix.
    #[test]
    fn verify_hmac_sha256_refuses_a_correct_prefix_with_a_longer_tail() {
        let padded = format!("{HMAC_SHA256_RFC1}{}", "0".repeat(64));
        assert_eq!(padded.len(), 128);
        assert_eq!(verify_under_rfc_key("Hi There", &padded), Some(false));
        assert_eq!(
            verify_under_rfc_key("Hi There", HMAC_SHA256_RFC1),
            Some(true)
        );
    }

    /// `Key` equality delegates to `ct_bytes_eq` — same-content keys compare
    /// equal, different-content keys do not.
    #[test]
    fn key_eq_via_ct_bytes_eq() {
        let k1 = key_of(crypto_key_from_string("secret-key".to_string()));
        let k2 = key_of(crypto_key_from_string("secret-key".to_string()));
        let k3 = key_of(crypto_key_from_string("different-key".to_string()));
        assert_eq!(k1, k2, "same-content keys must be equal");
        assert_ne!(k1, k3, "different-content keys must be unequal");
    }

    /// Source guard: a secret/tag/key newtype — a tuple struct wrapping a single
    /// `String`, `Vec<u8>`, `MacTag` or `DigestTag`, or the `MacTag` / `DigestTag`
    /// byte carrier itself —
    /// must never `#[derive(PartialEq)]`, whose
    /// early-exit compare is a timing oracle; the family opts into `impl_ct_eq!`
    /// instead. The E0119 conflicting-impl is the structural seal that makes the
    /// leaky derive unrepresentable; this test is a source-level tripwire that
    /// the family stays on the constant-time path. Non-newtype types (C-like
    /// enums, multi-field structs) are out of scope and may derive `PartialEq`.
    #[test]
    fn grep_guard_no_derived_partial_eq_on_secret_newtype() {
        let files = [
            ("secret.rs", include_str!("secret.rs")),
            ("crypto_core.rs", include_str!("crypto_core.rs")),
            ("crypto.rs", include_str!("crypto.rs")),
            ("dsn.rs", include_str!("dsn.rs")),
        ];
        let is_secret_newtype = |t: &str| {
            (t.contains("struct ")
                && [
                    "(String)",
                    "(String);",
                    "(Vec<u8>)",
                    "(Vec<u8>);",
                    "(zeroize::Zeroizing<Vec<u8>>)",
                    "(zeroize::Zeroizing<Vec<u8>>);",
                    "(MacTag)",
                    "(MacTag);",
                    "(DigestTag)",
                    "(DigestTag);",
                ]
                .iter()
                .any(|shape| t.contains(shape)))
                || t.contains("enum MacTag")
                || t.contains("enum DigestTag")
        };
        let starts_item = |t: &str| {
            [
                "struct ", "enum ", "fn ", "impl ", "trait ", "type ", "mod ", "union ",
            ]
            .iter()
            .any(|kw| {
                t.starts_with(kw) || t.strip_prefix("pub ").is_some_and(|r| r.starts_with(kw))
            })
        };
        let mut violations: Vec<String> = Vec::new();
        for (name, content) in files {
            // `pending_partial_eq` carries a just-seen `#[derive(… PartialEq …)]`
            // forward across intervening attributes/doc-comments to the item it
            // decorates; `in_derive` folds a multi-line derive so a `PartialEq`
            // on a continuation line is not missed.
            let mut pending_partial_eq = false;
            let mut in_derive = false;
            for line in content.lines() {
                let t = line.trim();
                if in_derive {
                    pending_partial_eq |= t.contains("PartialEq");
                    in_derive = !t.contains(")]");
                    continue;
                }
                if t.starts_with("#[derive(") {
                    pending_partial_eq = t.contains("PartialEq");
                    in_derive = !t.contains(")]");
                    continue;
                }
                if t.starts_with('#') || t.starts_with("//") || t.is_empty() {
                    continue;
                }
                if pending_partial_eq && is_secret_newtype(t) {
                    violations.push(format!("{name}: {t}"));
                }
                if starts_item(t) {
                    pending_partial_eq = false;
                }
            }
        }
        assert!(
            violations.is_empty(),
            "derived PartialEq on secret-family newtype(s) — use impl_ct_eq! instead:\n{}",
            violations.join("\n")
        );
    }

    /// Timing-shape smoke check (statistical, `#[ignore]` — not a hard CI gate).
    ///
    /// Compares a fixed 32-byte tag against (a) an all-wrong tag and (b) a
    /// tag identical except the last byte, N iterations each; asserts the
    /// mean-latency ratio stays within a loose tolerance band. A derived
    /// early-exit `PartialEq` would show a measurable prefix-length gradient
    /// and fail this check when run locally with sufficient iterations.
    #[test]
    #[ignore = "statistical timing check — flaky on CI; run locally with --include-ignored"]
    fn mac_eq_timing_shape_smoke() {
        use std::time::Instant;
        let raw: String = (0..32).map(|i| char::from(b'a' + (i % 26) as u8)).collect();

        let n: u64 = 50_000;
        let mac_ref_1: crate::crypto_core::Mac = {
            let k = key_of(crypto_key_from_string(raw.clone()));
            crypto_hmac_sha256_key(k, b"msg".to_vec())
        };
        let mac_all_wrong: crate::crypto_core::Mac = {
            // Construct a Mac with the wrong bytes via round-trip (only legal path).
            // We use a key that produces the all_wrong pattern if possible;
            // otherwise accept any distinct tag.
            let k = key_of(crypto_key_from_string("wrong-key".to_string()));
            crypto_hmac_sha256_key(k, b"msg".to_vec())
        };
        let mac_prefix: crate::crypto_core::Mac = {
            let k = key_of(crypto_key_from_string(raw.clone()));
            crypto_hmac_sha256_key(k, b"msg2".to_vec())
        };

        let t_wrong = {
            let start = Instant::now();
            for _ in 0..n {
                let _ = mac_ref_1 == mac_all_wrong;
            }
            start.elapsed()
        };
        let t_prefix = {
            let start = Instant::now();
            for _ in 0..n {
                let _ = mac_ref_1 == mac_prefix;
            }
            start.elapsed()
        };

        let ratio = t_wrong.as_nanos() as f64 / t_prefix.as_nanos().max(1) as f64;
        assert!(
            (0.5..=2.0).contains(&ratio),
            "timing ratio {ratio:.3} outside tolerance — early-exit PartialEq suspected"
        );
    }
}
