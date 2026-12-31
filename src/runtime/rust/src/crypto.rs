// Crypto heavy primitives — the gated, rarely-used cryptography.
//
// This module holds the legacy checksum hashes (SHA-1/MD5), HMAC-SHA-1, the symmetric AEAD
// ciphers (AES-256-GCM + ChaCha20-Poly1305) and the PBKDF2 password-key
// derivation — each pulling a crate used nowhere else (`sha1`, `md-5`,
// `aes-gcm`, `chacha20poly1305`, `pbkdf2`). The crypto floor — the entropy
// pair, the SHA-2 hash/HMAC family, the RSA sign/verify pair, the typed
// `Key`/`Mac` newtypes and the constant-time compare — lives in the sibling
// `crypto_core` module and is re-exported here, so every `crypto::…` path
// (including the ones the kernel-wrapper prelude and generated user code name)
// keeps resolving unchanged.
//
// wasm32: every function in THIS file is individually `cfg(not(target_arch =
// "wasm32"))` (a stated M4 exclusion, same class as the M0 floor's
// crypto-feature exclusion: untested browser entropy support across the whole
// RustCrypto stack, and no browser-bundle reason to pull
// `aes-gcm`/`chacha20poly1305`/`pbkdf2` for symmetric AEAD that isn't in the M4
// scope). `Ipe.Crypto.aesGcmEncrypt`/friends therefore stay UNTAGGED in the
// `WasmClient` kernel registry — the wrapper is compiled out entirely, not
// merely unreachable.
use super::*;

// The cryptographic floor (`crypto_core`) is re-exported through this
// module so every `crypto::…` path — the kernel-wrapper prelude's
// `crypto_random_bytes`/`crypto_random_token`, `jwt`'s
// `crypto_hmac_sha256`/`crypto_rsa_sha256_sign` reaches, and generated user
// code naming `crypto::Key`/`crypto::Mac` — resolves regardless of this split.
pub use crate::crypto_core::*;
#[cfg(not(target_arch = "wasm32"))]
use crate::crypto_core::{MacTag, hmac_tag};

/// SECURITY (parity-locked): `sha1` and `md5` below are COLLISION-BROKEN and are
/// exposed ONLY as named checksum/interop hashes, matching the
/// surface. They MUST NOT be used as a security primitive (password hashing,
/// signatures, integrity against an adversary) — those paths use SHA-256/512 +
/// HMAC + bcrypt/PBKDF2 elsewhere in this module. Removing them would break
/// parity; the hardening is this contract note. (Audit finding: low/weak-crypto.)
///
/// `Crypto.sha1 : Bytes -> Digest` — the SHA-1 digest of `msg`.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn crypto_sha1(msg: Vec<u8>) -> Digest {
    use sha1::Digest as _;
    Digest::new(DigestTag::Sha1(sha1::Sha1::digest(&msg)))
}

/// `Crypto.hmacSha1 : Key -> Bytes -> Mac` — the HMAC-SHA-1 tag of `msg`
/// (RFC 2104), for HOTP/TOTP (RFC 4226/6238) and legacy interop.
///
/// HMAC-SHA-1 stays sound where bare SHA-1 is collision-broken; new designs use
/// HMAC-SHA-256. No verifier accepts its tag: `verifyHmacSha256` answers `False`.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn crypto_hmac_sha1_key(key: Key, msg: Vec<u8>) -> Mac {
    Mac::new(MacTag::HmacSha1(hmac_tag::<hmac::Hmac<sha1::Sha1>>(
        &key, &msg,
    )))
}

/// `Crypto.md5 : Bytes -> Digest` — the MD5 digest of `msg`.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn crypto_md5(msg: Vec<u8>) -> Digest {
    use md5::Digest as _;
    Digest::new(DigestTag::Md5(md5::Md5::digest(&msg)))
}

// ═══════════════════════════════════════════════════════════
// Symmetric AEAD — AES-256-GCM + ChaCha20-Poly1305
// ═══════════════════════════════════════════════════════════
//
// Output format: base64( nonce[12] || ciphertext || tag[16] ) — a single
// opaque UTF-8 string. The key is the `Key`'s raw bytes, exactly 32 of them;
// any other length is refused before a cipher is built.

#[cfg(not(target_arch = "wasm32"))]
const AEAD_KEY_BYTES: usize = 32;
// PBKDF2-HMAC-SHA256 work factor. PINNED to the  value: a
// password-derived key/blob produced on one backend must verify/decrypt on the
// other, so this is a cross-backend interop contract, NOT a Rust-local knob.
// It is below current OWASP guidance (≈600k for PBKDF2-SHA256); raising it is a
// COORDINATED cross-backend migration (re-derive + re-encrypt existing data),
// not a unilateral Rust change. (Audit finding: low/weak-crypto — accepted,
// parity/key-compat-locked.)
#[cfg(not(target_arch = "wasm32"))]
const PBKDF2_ITERS: u32 = 100_000;

/// An AEAD key whose raw length is not exactly [`AEAD_KEY_BYTES`].
///
/// Carries the kernel name and the length only, never a key byte.
#[cfg(not(target_arch = "wasm32"))]
struct AeadKeyLength {
    kernel: &'static str,
    got: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Display for AeadKeyLength {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: key must be exactly {AEAD_KEY_BYTES} bytes, got {}",
            self.kernel, self.got
        )
    }
}

/// The 32 raw bytes of `key`, or the refusal naming its length.
///
/// The fixed-width borrow is what lets each cipher use its infallible
/// constructor: a key of any other width never reaches one.
#[cfg(not(target_arch = "wasm32"))]
fn aead_read_key<'k>(
    kernel: &'static str,
    key: &'k Key,
) -> Result<&'k [u8; AEAD_KEY_BYTES], AeadKeyLength> {
    let bytes = crate::crypto_core::crypto_key_reveal(key);
    <&[u8; AEAD_KEY_BYTES]>::try_from(bytes).map_err(|_| AeadKeyLength {
        kernel,
        got: bytes.len(),
    })
}

// Crypto.aesGcmEncrypt : Key -> String -> Result Error String  (typed key)
#[cfg(not(target_arch = "wasm32"))]
pub fn crypto_aes_gcm_encrypt_key<E: From<String> + FromUnavailable>(
    key: Key,
    plaintext: String,
) -> IpeResult<E, String> {
    crypto_aes_gcm_encrypt(&key, plaintext)
}

// Crypto.aesGcmDecrypt : Key -> String -> Result Error String  (typed key)
#[cfg(not(target_arch = "wasm32"))]
pub fn crypto_aes_gcm_decrypt_key<E: From<String>>(
    key: Key,
    encoded: String,
) -> IpeResult<E, String> {
    crypto_aes_gcm_decrypt(&key, encoded)
}

// Internal AES-256-GCM core — `pub(crate)`, reached only through the typed
// `crypto_aes_gcm_encrypt_key` wrapper. Not a public runtime API and not a kernel.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn crypto_aes_gcm_encrypt<E: From<String> + FromUnavailable>(
    key: &Key,
    plaintext: String,
) -> IpeResult<E, String> {
    crypto_aes_gcm_encrypt_with(crate::entropy::fill_entropy, key, plaintext)
}

/// [`crypto_aes_gcm_encrypt`] drawing its 12-byte nonce from `fill`.
///
/// A refused draw produces no ciphertext and fails with kind `Unavailable`.
#[cfg(not(target_arch = "wasm32"))]
fn crypto_aes_gcm_encrypt_with<E: From<String> + FromUnavailable>(
    fill: impl FnOnce(&mut [u8]) -> Result<(), crate::entropy::EntropyError>,
    key: &Key,
    plaintext: String,
) -> IpeResult<E, String> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
    use base64::{Engine, engine::general_purpose::STANDARD};
    let k = match aead_read_key("Crypto.aesGcmEncrypt", key) {
        Ok(k) => k,
        Err(refusal) => return IpeResult::Err(refusal.to_string().into()),
    };
    let cipher = Aes256Gcm::new(k.into());
    let mut nonce_bytes = [0u8; 12];
    if fill(&mut nonce_bytes).is_err() {
        return IpeResult::Err(E::from_unavailable(
            "Crypto.aesGcmEncrypt: the OS random source is unavailable".to_owned(),
        ));
    }
    let nonce = Nonce::from_slice(&nonce_bytes);
    match cipher.encrypt(nonce, plaintext.as_bytes()) {
        Ok(ct) => {
            let mut out = nonce_bytes.to_vec();
            out.extend_from_slice(&ct);
            IpeResult::Ok(STANDARD.encode(out))
        }
        Err(e) => IpeResult::Err(format!("Crypto.aesGcmEncrypt: {}", e).into()),
    }
}

// Internal AES-256-GCM core — `pub(crate)`, reached only through the typed
// `crypto_aes_gcm_decrypt_key` wrapper.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn crypto_aes_gcm_decrypt<E: From<String>>(
    key: &Key,
    encoded: String,
) -> IpeResult<E, String> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
    use base64::{Engine, engine::general_purpose::STANDARD};
    let k = match aead_read_key("Crypto.aesGcmDecrypt", key) {
        Ok(k) => k,
        Err(refusal) => return IpeResult::Err(refusal.to_string().into()),
    };
    let buf = match STANDARD.decode(encoded.as_bytes()) {
        Ok(b) => b,
        Err(e) => {
            return IpeResult::Err(format!("Crypto.aesGcmDecrypt: invalid base64: {}", e).into());
        }
    };
    if buf.len() < 12 {
        return IpeResult::Err(
            "Crypto.aesGcmDecrypt: ciphertext too short"
                .to_string()
                .into(),
        );
    }
    let (nonce_bytes, ct) = buf.split_at(12);
    let cipher = Aes256Gcm::new(k.into());
    match cipher.decrypt(Nonce::from_slice(nonce_bytes), ct) {
        // A Ipê String is UTF-8 by construction.  oracle returns string(pt)
        // , but lossy-replacing invalid UTF-8 here
        // would silently corrupt the plaintext. Reject non-UTF-8 plaintext with a
        // structured Err instead — total, and surfaces the mismatch at the boundary.
        Ok(pt) => match String::from_utf8(pt) {
            Ok(s) => IpeResult::Ok(s),
            Err(_) => IpeResult::Err(
                "Crypto.aesGcmDecrypt: decrypted plaintext is not valid UTF-8"
                    .to_string()
                    .into(),
            ),
        },
        Err(e) => IpeResult::Err(format!("Crypto.aesGcmDecrypt: {}", e).into()),
    }
}

// Crypto.chacha20Encrypt : Key -> String -> Result Error String  (typed key)
#[cfg(not(target_arch = "wasm32"))]
pub fn crypto_chacha20_encrypt_key<E: From<String> + FromUnavailable>(
    key: Key,
    plaintext: String,
) -> IpeResult<E, String> {
    crypto_chacha20_encrypt(&key, plaintext)
}

// Crypto.chacha20Decrypt : Key -> String -> Result Error String  (typed key)
#[cfg(not(target_arch = "wasm32"))]
pub fn crypto_chacha20_decrypt_key<E: From<String>>(
    key: Key,
    encoded: String,
) -> IpeResult<E, String> {
    crypto_chacha20_decrypt(&key, encoded)
}

// Internal ChaCha20-Poly1305 core — `pub(crate)`, reached only through the typed
// `crypto_chacha20_encrypt_key` wrapper.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn crypto_chacha20_encrypt<E: From<String> + FromUnavailable>(
    key: &Key,
    plaintext: String,
) -> IpeResult<E, String> {
    crypto_chacha20_encrypt_with(crate::entropy::fill_entropy, key, plaintext)
}

/// [`crypto_chacha20_encrypt`] drawing its 12-byte nonce from `fill`.
///
/// A refused draw produces no ciphertext and fails with kind `Unavailable`.
#[cfg(not(target_arch = "wasm32"))]
fn crypto_chacha20_encrypt_with<E: From<String> + FromUnavailable>(
    fill: impl FnOnce(&mut [u8]) -> Result<(), crate::entropy::EntropyError>,
    key: &Key,
    plaintext: String,
) -> IpeResult<E, String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::Aead};
    let k = match aead_read_key("Crypto.chacha20Encrypt", key) {
        Ok(k) => k,
        Err(refusal) => return IpeResult::Err(refusal.to_string().into()),
    };
    let cipher = ChaCha20Poly1305::new(k.into());
    let mut nonce_bytes = [0u8; 12];
    if fill(&mut nonce_bytes).is_err() {
        return IpeResult::Err(E::from_unavailable(
            "Crypto.chacha20Encrypt: the OS random source is unavailable".to_owned(),
        ));
    }
    let nonce = Nonce::from_slice(&nonce_bytes);
    match cipher.encrypt(nonce, plaintext.as_bytes()) {
        Ok(ct) => {
            let mut out = nonce_bytes.to_vec();
            out.extend_from_slice(&ct);
            IpeResult::Ok(STANDARD.encode(out))
        }
        Err(e) => IpeResult::Err(format!("Crypto.chacha20Encrypt: {}", e).into()),
    }
}

// Internal ChaCha20-Poly1305 core — `pub(crate)`, reached only through the typed
// `crypto_chacha20_decrypt_key` wrapper.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn crypto_chacha20_decrypt<E: From<String>>(
    key: &Key,
    encoded: String,
) -> IpeResult<E, String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::Aead};
    let k = match aead_read_key("Crypto.chacha20Decrypt", key) {
        Ok(k) => k,
        Err(refusal) => return IpeResult::Err(refusal.to_string().into()),
    };
    let buf = match STANDARD.decode(encoded.as_bytes()) {
        Ok(b) => b,
        Err(e) => {
            return IpeResult::Err(format!("Crypto.chacha20Decrypt: invalid base64: {}", e).into());
        }
    };
    if buf.len() < 12 {
        return IpeResult::Err(
            "Crypto.chacha20Decrypt: ciphertext too short"
                .to_string()
                .into(),
        );
    }
    let (nonce_bytes, ct) = buf.split_at(12);
    let cipher = ChaCha20Poly1305::new(k.into());
    match cipher.decrypt(Nonce::from_slice(nonce_bytes), ct) {
        // A Ipê String is UTF-8 by construction (see aesGcmDecrypt note). Reject
        // non-UTF-8 plaintext with a structured Err rather than lossy-corrupting it.
        Ok(pt) => match String::from_utf8(pt) {
            Ok(s) => IpeResult::Ok(s),
            Err(_) => IpeResult::Err(
                "Crypto.chacha20Decrypt: decrypted plaintext is not valid UTF-8"
                    .to_string()
                    .into(),
            ),
        },
        Err(e) => IpeResult::Err(format!("Crypto.chacha20Decrypt: {}", e).into()),
    }
}

/// PBKDF2-HMAC-SHA256 over `password` and `salt`: the 32 raw derived bytes as a `Key`.
///
/// The derived bytes live only in a zeroized buffer until promoted.
#[cfg(not(target_arch = "wasm32"))]
fn derive_password_key(password: &str, salt: &str) -> Key {
    let mut key = zeroize::Zeroizing::new([0u8; AEAD_KEY_BYTES]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
        password.as_bytes(),
        salt.as_bytes(),
        PBKDF2_ITERS,
        key.as_mut_slice(),
    );
    crypto_key_promote(&key)
}

// Crypto.aesKeyFromPassword : String -> String -> Key
//
// Returns a typed `Key` rather than a bare `String` so the derived key can
// only be passed to typed AEAD operations, making a role-swap a compile error.
#[cfg(not(target_arch = "wasm32"))]
pub fn crypto_aes_key_from_password_key(password: String, salt: String) -> Key {
    derive_password_key(&password, &salt)
}

// Crypto.chachaKeyFromPassword : String -> String -> Key
#[cfg(not(target_arch = "wasm32"))]
pub fn crypto_chacha_key_from_password_key(password: String, salt: String) -> Key {
    derive_password_key(&password, &salt)
}

// ── Concrete (non-generic) wrappers for generated Ipê code ─────────────
//
// The generic `crypto_aes_gcm_encrypt<E>`, `crypto_aes_gcm_decrypt<E>`,
// `crypto_chacha20_encrypt<E>`, `crypto_chacha20_decrypt<E>` above use a
// flexible `E: From<String>` bound so the error type can be inferred from
// context. Generated Ipê code sets `IpeError = ipe_runtime::error::IpeError`,
// but Rust's type inference cannot pin `E` when the error arm is discarded
// (e.g. `Err _ ->` in a case expression). These concrete aliases pin
// `E = IpeError` up-front, eliminating the ambiguity without changing runtime
// semantics.

/// Generated-code alias for `crypto_aes_gcm_encrypt_key` with `E = IpeError`.
#[cfg(not(target_arch = "wasm32"))]
pub fn ipe_aes_gcm_encrypt_key(
    key: Key,
    plaintext: String,
) -> IpeResult<crate::error::IpeError, String> {
    crypto_aes_gcm_encrypt_key(key, plaintext)
}

/// Generated-code alias for `crypto_aes_gcm_decrypt_key` with `E = IpeError`.
#[cfg(not(target_arch = "wasm32"))]
pub fn ipe_aes_gcm_decrypt_key(
    key: Key,
    encoded: String,
) -> IpeResult<crate::error::IpeError, String> {
    crypto_aes_gcm_decrypt_key(key, encoded)
}

/// Generated-code alias for `crypto_chacha20_encrypt_key` with `E = IpeError`.
#[cfg(not(target_arch = "wasm32"))]
pub fn ipe_chacha20_encrypt_key(
    key: Key,
    plaintext: String,
) -> IpeResult<crate::error::IpeError, String> {
    crypto_chacha20_encrypt_key(key, plaintext)
}

/// Generated-code alias for `crypto_chacha20_decrypt_key` with `E = IpeError`.
#[cfg(not(target_arch = "wasm32"))]
pub fn ipe_chacha20_decrypt_key(
    key: Key,
    encoded: String,
) -> IpeResult<crate::error::IpeError, String> {
    crypto_chacha20_decrypt_key(key, encoded)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests_heavy_hashes {
    use super::*;

    const EMPTY_SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
    const EMPTY_MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";

    #[test]
    fn test_sha1_empty() {
        assert_eq!(crypto_digest_to_hex(crypto_sha1(Vec::new())), EMPTY_SHA1);
    }

    #[test]
    fn test_md5_empty() {
        assert_eq!(crypto_digest_to_hex(crypto_md5(Vec::new())), EMPTY_MD5);
    }

    /// The `Key` over `bytes`; a refused construction fails the test.
    #[allow(clippy::expect_used)] // a refused test key fails the test
    fn key_over(bytes: Vec<u8>) -> Key {
        match crypto_key_from_bytes(bytes) {
            IpeMaybe::Just(k) => Some(k),
            IpeMaybe::Nothing => None,
        }
        .expect("a non-empty test key builds")
    }

    /// The seven HMAC-SHA-1 test cases of RFC 2202 section 3.
    #[test]
    fn hmac_sha1_matches_rfc2202() {
        let cases: [(Vec<u8>, Vec<u8>, &str); 7] = [
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "b617318655057264e28bc0b6fb378c8ef146be00",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
            ),
            (
                (0x01..=0x19).collect(),
                vec![0xcd; 50],
                "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
            ),
            (
                vec![0x0c; 20],
                b"Test With Truncation".to_vec(),
                "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04",
            ),
            (
                vec![0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                "aa4ae5e15272d00e95705637ce8a3b55ed402112",
            ),
            (
                vec![0xaa; 80],
                b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data"
                    .to_vec(),
                "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
            ),
        ];
        for (key, msg, tag) in cases {
            let mac = crypto_hmac_sha1_key(key_over(key), msg);
            assert_eq!(crypto_mac_to_hex(mac), tag);
        }
    }

    /// An HMAC-SHA-1 tag is 20 raw bytes, never verifies as HMAC-SHA-256 and
    /// never equals an HMAC-SHA-256 tag of the same key and message.
    #[test]
    fn hmac_sha1_tag_stays_in_its_own_algorithm() {
        let key = || key_over(vec![0x0b; 20]);
        let msg = b"Hi There".to_vec();
        let sha1 = crypto_hmac_sha1_key(key(), msg.clone());
        assert_eq!(crypto_mac_to_bytes(sha1.clone()).len(), 20);
        assert!(!crypto_verify_hmac_sha256(key(), msg.clone(), sha1.clone()));
        assert!(sha1 != crypto_hmac_sha256_key(key(), msg.clone()));
        assert!(sha1 == crypto_hmac_sha1_key(key(), msg));
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::entropy::EntropyError;
    use crate::{IpeError, IpeErrorKind};

    /// The `Key` a test built; a refused construction fails the test.
    #[allow(clippy::expect_used)] // a refused test key fails the test
    fn built(key: IpeMaybe<Key>) -> Key {
        match key {
            IpeMaybe::Just(k) => Some(k),
            IpeMaybe::Nothing => None,
        }
        .expect("a non-empty test key builds")
    }

    /// A `Key` of `len` zero bytes.
    fn key_of_len(len: usize) -> Key {
        built(crypto_key_from_bytes(vec![0; len]))
    }

    /// The ciphertext or plaintext of `r`; an `Err` fails the test.
    #[allow(clippy::expect_used)] // a refused AEAD call fails the test
    fn sealed_text(r: IpeResult<IpeError, String>) -> String {
        match r {
            IpeResult::Ok(text) => Ok(text),
            IpeResult::Err(e) => Err(e),
        }
        .expect("the AEAD call succeeds under a 32-byte key")
    }

    /// The 32-byte all-zero key, which `aead_read_key` accepts.
    fn key() -> Key {
        key_of_len(AEAD_KEY_BYTES)
    }

    fn is_unavailable(r: &IpeResult<IpeError, String>) -> bool {
        matches!(
            r,
            IpeResult::Err(IpeError::Error(IpeErrorKind::Unavailable, _))
        )
    }

    /// An AES-GCM encryption without entropy yields no ciphertext and kind
    /// `Unavailable`.
    #[test]
    fn aes_gcm_encrypt_refuses_without_entropy() {
        let refused: IpeResult<IpeError, String> =
            crypto_aes_gcm_encrypt_with(|_| Err(EntropyError), &key(), "msg".to_string());
        assert!(is_unavailable(&refused), "{refused:?}");
        let sealed: IpeResult<IpeError, String> =
            crypto_aes_gcm_encrypt_with(|_| Ok(()), &key(), "msg".to_string());
        assert!(matches!(sealed, IpeResult::Ok(_)), "{sealed:?}");
    }

    /// A ChaCha20-Poly1305 encryption without entropy yields no ciphertext and
    /// kind `Unavailable`.
    #[test]
    fn chacha20_encrypt_refuses_without_entropy() {
        let refused: IpeResult<IpeError, String> =
            crypto_chacha20_encrypt_with(|_| Err(EntropyError), &key(), "msg".to_string());
        assert!(is_unavailable(&refused), "{refused:?}");
        let sealed: IpeResult<IpeError, String> =
            crypto_chacha20_encrypt_with(|_| Ok(()), &key(), "msg".to_string());
        assert!(matches!(sealed, IpeResult::Ok(_)), "{sealed:?}");
    }

    /// The kernel-error text of `r`, when it is an `Err`.
    fn err_text(r: &IpeResult<IpeError, String>) -> Option<String> {
        match r {
            IpeResult::Err(e) => Some(format!("{e:?}")),
            IpeResult::Ok(_) => None,
        }
    }

    /// An AEAD key of any length but 32 raw bytes is refused by all four
    /// kernels, and the refusal names the length, never a key byte.
    #[test]
    fn aead_refuses_a_key_that_is_not_32_raw_bytes() {
        for len in [1, 18, 31, 33, 44, 64] {
            let key = built(crypto_key_from_bytes(vec![0xa7; len]));
            let results: [IpeResult<IpeError, String>; 4] = [
                crypto_aes_gcm_encrypt(&key, "msg".to_owned()),
                crypto_aes_gcm_decrypt(&key, "AAAA".to_owned()),
                crypto_chacha20_encrypt(&key, "msg".to_owned()),
                crypto_chacha20_decrypt(&key, "AAAA".to_owned()),
            ];
            for r in &results {
                let text = err_text(r).unwrap_or_default();
                assert!(
                    text.contains(&format!("key must be exactly 32 bytes, got {len}")),
                    "{text}"
                );
                let lower = text.to_lowercase();
                assert!(!lower.contains("a7") && !lower.contains("167"), "{text}");
            }
        }
    }

    /// The 44-character base64 spelling of a 32-byte key is 44 raw bytes, so it
    /// is refused: a key holds one encoding, its raw bytes.
    #[test]
    fn aead_refuses_a_base64_spelled_key() {
        let spelled = built(crypto_key_from_string(format!("{}=", "A".repeat(43))));
        let refused: IpeResult<IpeError, String> =
            crypto_aes_gcm_encrypt(&spelled, "msg".to_owned());
        let text = err_text(&refused).unwrap_or_default();
        assert!(text.contains("got 44"), "{text}");
    }

    /// A 32-byte raw key round-trips through both AEAD ciphers.
    #[test]
    fn aead_round_trips_under_a_32_byte_raw_key() {
        let key = key_of_len(AEAD_KEY_BYTES);
        let sealed: IpeResult<IpeError, String> = crypto_aes_gcm_encrypt(&key, "hello".to_owned());
        let ct = sealed_text(sealed);
        let opened: IpeResult<IpeError, String> = crypto_aes_gcm_decrypt(&key, ct);
        assert!(
            matches!(&opened, IpeResult::Ok(pt) if pt == "hello"),
            "{opened:?}"
        );
        let sealed: IpeResult<IpeError, String> = crypto_chacha20_encrypt(&key, "hello".to_owned());
        let ct = sealed_text(sealed);
        let opened: IpeResult<IpeError, String> = crypto_chacha20_decrypt(&key, ct);
        assert!(
            matches!(&opened, IpeResult::Ok(pt) if pt == "hello"),
            "{opened:?}"
        );
    }

    /// PBKDF2 interop pin: the derived key holds the same 32 bytes the
    /// base64-in-`Key` encoding stored, so existing ciphertexts stay decryptable.
    #[test]
    fn pbkdf2_key_bytes_are_unchanged() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let stored = STANDARD
            .decode("A5Si7eMyyaE+uC6bJGMWBMMd+Xi04vD70sVJlE+deaU=")
            .unwrap_or_default();
        let derived = crypto_aes_key_from_password_key("password".to_owned(), "salt".to_owned());
        assert_eq!(
            crate::crypto_core::crypto_key_reveal(&derived),
            stored.as_slice()
        );
        let chacha = crypto_chacha_key_from_password_key("password".to_owned(), "salt".to_owned());
        assert!(
            chacha == derived,
            "both derivations share one PBKDF2 output"
        );
    }
}
