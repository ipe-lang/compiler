// Crypto heavy primitives — the gated, rarely-used cryptography.
//
// This module holds RSA key parsing and signature verification, the legacy checksum
// hashes (SHA-1/MD5), HMAC-SHA-1, the symmetric AEAD
// ciphers (AES-256-GCM + ChaCha20-Poly1305) and the PBKDF2 password-key
// derivation — each pulling a crate used nowhere else (`sha1`, `md-5`,
// `aes-gcm`, `chacha20poly1305`, `pbkdf2`). The crypto floor — the entropy
// pair, the SHA-2 hash/HMAC family, the RSA signer, the typed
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
use crate::crypto_core::{AEAD_NONCE_LEN, MacTag, PublicKeyKind, hmac_tag};
#[cfg(not(target_arch = "wasm32"))]
use crate::error::IpeError;
#[cfg(not(target_arch = "wasm32"))]
use aes_gcm::{
    Aes256Gcm,
    aead::{
        Aead, AeadCore, KeyInit, KeySizeUser, Payload,
        consts::{U12, U32},
    },
};
#[cfg(not(target_arch = "wasm32"))]
use chacha20poly1305::ChaCha20Poly1305;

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
// A sealed value is a `Ciphertext`, `nonce[12] || ciphertext || tag[16]`. The
// key is the `Key`'s raw bytes, exactly 32 of them; any other length is refused
// before a cipher is built. The `Aad` is authenticated and not stored. Every
// nonce is drawn here: no entry point takes one.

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

/// The 32 raw bytes of `key`, or the refusal naming its length, never a byte.
///
/// The fixed-width borrow is what lets each cipher use its infallible
/// constructor: a key of any other width never reaches one.
#[cfg(not(target_arch = "wasm32"))]
fn aead_read_key<'k>(kernel: &str, key: &'k Key) -> Result<&'k [u8; AEAD_KEY_BYTES], IpeError> {
    let bytes = crate::crypto_core::crypto_key_reveal(key);
    <&[u8; AEAD_KEY_BYTES]>::try_from(bytes).map_err(|_| {
        IpeError::invalid_input(format!(
            "{kernel}: key must be exactly {AEAD_KEY_BYTES} bytes, got {}",
            bytes.len()
        ))
    })
}

/// `plaintext` sealed under `key` with `aad`, the 12-byte nonce drawn from `fill`.
///
/// A refused draw produces no ciphertext and fails with kind `Unavailable`.
#[cfg(not(target_arch = "wasm32"))]
fn aead_seal<C>(
    kernel: &str,
    fill: impl FnOnce(&mut [u8]) -> Result<(), crate::entropy::EntropyError>,
    key: &Key,
    aad: &Aad,
    plaintext: &[u8],
) -> IpeResult<IpeError, Ciphertext>
where
    C: Aead + KeyInit + KeySizeUser<KeySize = U32> + AeadCore<NonceSize = U12>,
{
    let k = match aead_read_key(kernel, key) {
        Ok(k) => k,
        Err(refusal) => return IpeResult::Err(refusal),
    };
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    if fill(&mut nonce).is_err() {
        return IpeResult::Err(IpeError::unavailable(format!(
            "{kernel}: the OS random source is unavailable"
        )));
    }
    let payload = Payload {
        msg: plaintext,
        aad: aad.as_bytes(),
    };
    match C::new(k.into()).encrypt((&nonce).into(), payload) {
        Ok(body) => IpeResult::Ok(Ciphertext::from_sealed(nonce, &body)),
        Err(_) => IpeResult::Err(IpeError::invalid_input(format!(
            "{kernel}: plaintext is too long"
        ))),
    }
}

/// The plaintext of `ciphertext` under `key` and `aad`.
///
/// Every authentication failure (a wrong key, a different `aad`, an altered
/// nonce, body or tag) is one `Decode` error with one constant text.
#[cfg(not(target_arch = "wasm32"))]
fn aead_open<C>(
    kernel: &str,
    key: &Key,
    aad: &Aad,
    ciphertext: &Ciphertext,
) -> IpeResult<IpeError, Vec<u8>>
where
    C: Aead + KeyInit + KeySizeUser<KeySize = U32> + AeadCore<NonceSize = U12>,
{
    let k = match aead_read_key(kernel, key) {
        Ok(k) => k,
        Err(refusal) => return IpeResult::Err(refusal),
    };
    let opened = ciphertext.split_nonce().and_then(|(nonce, body)| {
        let payload = Payload {
            msg: body,
            aad: aad.as_bytes(),
        };
        C::new(k.into()).decrypt(nonce.into(), payload).ok()
    });
    match opened {
        Some(plaintext) => IpeResult::Ok(plaintext),
        None => IpeResult::Err(IpeError::decode(format!("{kernel}: authentication failed"))),
    }
}

/// `Crypto.aesGcmEncrypt : Key -> Aad -> Bytes -> Task Error Ciphertext` —
/// AES-256-GCM under a fresh random nonce.
#[cfg(not(target_arch = "wasm32"))]
pub fn ipe_aes_gcm_encrypt_key(
    key: Key,
    aad: Aad,
    plaintext: Vec<u8>,
) -> IpeTask<IpeError, Ciphertext> {
    Box::pin(async move {
        aead_seal::<Aes256Gcm>(
            "Crypto.aesGcmEncrypt",
            crate::entropy::fill_entropy,
            &key,
            &aad,
            &plaintext,
        )
    })
}

/// `Crypto.aesGcmDecrypt : Key -> Aad -> Ciphertext -> Result Error Bytes`.
#[cfg(not(target_arch = "wasm32"))]
pub fn ipe_aes_gcm_decrypt_key(
    key: Key,
    aad: Aad,
    ciphertext: Ciphertext,
) -> IpeResult<IpeError, Vec<u8>> {
    aead_open::<Aes256Gcm>("Crypto.aesGcmDecrypt", &key, &aad, &ciphertext)
}

/// `Crypto.chacha20Encrypt : Key -> Aad -> Bytes -> Task Error Ciphertext` —
/// ChaCha20-Poly1305 under a fresh random nonce.
#[cfg(not(target_arch = "wasm32"))]
pub fn ipe_chacha20_encrypt_key(
    key: Key,
    aad: Aad,
    plaintext: Vec<u8>,
) -> IpeTask<IpeError, Ciphertext> {
    Box::pin(async move {
        aead_seal::<ChaCha20Poly1305>(
            "Crypto.chacha20Encrypt",
            crate::entropy::fill_entropy,
            &key,
            &aad,
            &plaintext,
        )
    })
}

/// `Crypto.chacha20Decrypt : Key -> Aad -> Ciphertext -> Result Error Bytes`.
#[cfg(not(target_arch = "wasm32"))]
pub fn ipe_chacha20_decrypt_key(
    key: Key,
    aad: Aad,
    ciphertext: Ciphertext,
) -> IpeResult<IpeError, Vec<u8>> {
    aead_open::<ChaCha20Poly1305>("Crypto.chacha20Decrypt", &key, &aad, &ciphertext)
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

// ═══════════════════════════════════════════════════════════
// RSA signature verification
// ═══════════════════════════════════════════════════════════

/// The narrowest RSA modulus a parsed key may have.
#[cfg(not(target_arch = "wasm32"))]
const RSA_MIN_MODULUS_BITS: usize = 2048;

/// The widest RSA modulus a parsed key may have.
#[cfg(not(target_arch = "wasm32"))]
const RSA_MAX_MODULUS_BITS: usize = 4096;

/// The longest encoded key input (PEM text, DER, or certificate) a parser reads.
#[cfg(not(target_arch = "wasm32"))]
const MAX_KEY_INPUT_BYTES: usize = 64 * 1024;

/// The `InvalidInput` refusal of a key parser.
#[cfg(not(target_arch = "wasm32"))]
fn key_refusal<A>(source: &str, reason: &str) -> IpeResult<IpeError, A> {
    IpeResult::Err(IpeError::invalid_input(format!("{source}: {reason}")))
}

/// Admit a decoded key: the one modulus policy every parser goes through.
#[cfg(not(target_arch = "wasm32"))]
fn admit_rsa_key(source: &str, key: Option<rsa::RsaPublicKey>) -> IpeResult<IpeError, PublicKey> {
    use rsa::traits::PublicKeyParts as _;
    let Some(key) = key else {
        return key_refusal(source, "not a well-formed RSA public key");
    };
    if !(RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS).contains(&key.n().bits()) {
        return key_refusal(source, "the RSA modulus must be 2048 to 4096 bits");
    }
    IpeResult::Ok(PublicKey::new(PublicKeyKind::Rsa(key)))
}

/// The key of a DER `SubjectPublicKeyInfo`, with nothing after it.
#[cfg(not(target_arch = "wasm32"))]
fn spki_key(der: &[u8]) -> Option<rsa::RsaPublicKey> {
    use rsa::pkcs8::DecodePublicKey as _;
    rsa::RsaPublicKey::from_public_key_der(der).ok()
}

/// The key of a DER PKCS#1 `RSAPublicKey`, with nothing after it.
#[cfg(not(target_arch = "wasm32"))]
fn pkcs1_key(der: &[u8]) -> Option<rsa::RsaPublicKey> {
    use rsa::pkcs1::DecodeRsaPublicKey as _;
    rsa::RsaPublicKey::from_pkcs1_der(der).ok()
}

/// The subject key of a DER X.509 certificate, with nothing after it.
///
/// No trust decision is made: validity, chain, revocation and usage are not read.
#[cfg(not(target_arch = "wasm32"))]
fn certificate_key(der: &[u8]) -> Option<rsa::RsaPublicKey> {
    use x509_cert::der::{Decode as _, Encode as _};
    let certificate = x509_cert::Certificate::from_der(der).ok()?;
    let spki = certificate
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .ok()?;
    spki_key(&spki)
}

/// `Crypto.publicKeyFromPem : String -> Result Error PublicKey` — exactly one
/// PEM block, labelled `PUBLIC KEY`, `RSA PUBLIC KEY` or `CERTIFICATE`.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn crypto_public_key_from_pem(pem: String) -> IpeResult<IpeError, PublicKey> {
    const SOURCE: &str = "Crypto.publicKeyFromPem";
    if pem.len() > MAX_KEY_INPUT_BYTES {
        return key_refusal(SOURCE, "the input is too large");
    }
    let Ok((label, der)) = rsa::pkcs8::der::pem::decode_vec(pem.trim().as_bytes()) else {
        return key_refusal(SOURCE, "expected exactly one PEM block");
    };
    let key = match label {
        "PUBLIC KEY" => spki_key(&der),
        "RSA PUBLIC KEY" => pkcs1_key(&der),
        "CERTIFICATE" => certificate_key(&der),
        _ => return key_refusal(SOURCE, "the PEM label names no public key or certificate"),
    };
    admit_rsa_key(SOURCE, key)
}

/// `Crypto.publicKeyFromDer : Bytes -> Result Error PublicKey` — a DER
/// `SubjectPublicKeyInfo`.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn crypto_public_key_from_der(der: Vec<u8>) -> IpeResult<IpeError, PublicKey> {
    const SOURCE: &str = "Crypto.publicKeyFromDer";
    if der.len() > MAX_KEY_INPUT_BYTES {
        return key_refusal(SOURCE, "the input is too large");
    }
    admit_rsa_key(SOURCE, spki_key(&der))
}

/// `Crypto.publicKeyFromCertificate : Bytes -> Result Error PublicKey` — the
/// subject key of a DER X.509 certificate, which is not checked for trust.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn crypto_public_key_from_certificate(der: Vec<u8>) -> IpeResult<IpeError, PublicKey> {
    const SOURCE: &str = "Crypto.publicKeyFromCertificate";
    if der.len() > MAX_KEY_INPUT_BYTES {
        return key_refusal(SOURCE, "the input is too large");
    }
    admit_rsa_key(SOURCE, certificate_key(&der))
}

/// Whether `signature` is the PKCS#1 v1.5 signature of `hashed` under `key`.
#[cfg(not(target_arch = "wasm32"))]
fn rsa_pkcs1_verifies(
    key: &PublicKey,
    scheme: rsa::Pkcs1v15Sign,
    hashed: &[u8],
    signature: &Signature,
) -> bool {
    match key.kind() {
        PublicKeyKind::Rsa(rsa_key) => rsa_key.verify(scheme, hashed, signature.as_bytes()).is_ok(),
    }
}

/// `Crypto.verifyRsaSha256 : PublicKey -> Bytes -> Signature -> Bool` —
/// PKCS#1 v1.5 with SHA-256 over `msg`.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn crypto_verify_rsa_sha256(key: PublicKey, msg: Vec<u8>, signature: Signature) -> bool {
    use sha2::Digest as _;
    rsa_pkcs1_verifies(
        &key,
        rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
        &sha2::Sha256::digest(&msg),
        &signature,
    )
}

/// `Crypto.verifyRsaPkcs1Digest : PublicKey -> Digest -> Signature -> Bool` —
/// PKCS#1 v1.5 over a digest, with the hash the digest is tagged with.
///
/// A SHA-1 or MD5 digest is `False`: both are collision-broken.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn crypto_verify_rsa_pkcs1_digest(
    key: PublicKey,
    digest: Digest,
    signature: Signature,
) -> bool {
    let (scheme, hashed) = match digest.tag() {
        DigestTag::Sha256(out) => (rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), out.as_slice()),
        DigestTag::Sha512(out) => (rsa::Pkcs1v15Sign::new::<sha2::Sha512>(), out.as_slice()),
        DigestTag::Sha1(_) | DigestTag::Md5(_) => return false,
    };
    rsa_pkcs1_verifies(&key, scheme, hashed, &signature)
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

    /// A refused test value fails the test.
    #[allow(clippy::expect_used)] // a refused test value fails the test
    fn just<A>(value: IpeMaybe<A>) -> A {
        match value {
            IpeMaybe::Just(v) => Some(v),
            IpeMaybe::Nothing => None,
        }
        .expect("the test value builds")
    }

    /// The value of `r`; an `Err` fails the test.
    #[allow(clippy::expect_used)] // a refused AEAD call fails the test
    fn accepted<A>(r: IpeResult<IpeError, A>) -> A {
        match r {
            IpeResult::Ok(a) => Ok(a),
            IpeResult::Err(e) => Err(e),
        }
        .expect("the AEAD call succeeds")
    }

    /// The bytes of a hex test vector.
    #[allow(clippy::expect_used)] // a mistyped vector fails the test
    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("a test vector is hex")
    }

    /// The `Key` over the hex `text`.
    fn key_hex(text: &str) -> Key {
        just(crypto_key_from_bytes(unhex(text)))
    }

    /// The `Key` of `len` bytes of `0xa7`.
    fn key_of_len(len: usize) -> Key {
        just(crypto_key_from_bytes(vec![0xa7; len]))
    }

    /// A 32-byte key, which `aead_read_key` accepts.
    fn key() -> Key {
        key_of_len(AEAD_KEY_BYTES)
    }

    fn aad(bytes: &[u8]) -> Aad {
        crypto_aad_from_bytes(bytes.to_vec())
    }

    fn sealed_of(bytes: Vec<u8>) -> Ciphertext {
        just(crypto_ciphertext_from_bytes(bytes))
    }

    /// A `fill` that hands the seal the nonce `iv`, for a known-answer seal.
    fn fixed(iv: Vec<u8>) -> impl FnOnce(&mut [u8]) -> Result<(), EntropyError> {
        move |out: &mut [u8]| {
            if out.len() != iv.len() {
                return Err(EntropyError);
            }
            out.copy_from_slice(&iv);
            Ok(())
        }
    }

    fn is_unavailable<A>(r: &IpeResult<IpeError, A>) -> bool {
        matches!(
            r,
            IpeResult::Err(IpeError::Error(IpeErrorKind::Unavailable, _))
        )
    }

    /// The `(kind, message)` of `r`, when it is an `Err`.
    fn refusal<A>(r: &IpeResult<IpeError, A>) -> Option<(IpeErrorKind, String)> {
        match r {
            IpeResult::Err(IpeError::Error(kind, info)) => Some((*kind, info.message.clone())),
            IpeResult::Ok(_) => None,
        }
    }

    /// The one refusal of an AES-GCM open.
    fn aes_auth_failure() -> Option<(IpeErrorKind, String)> {
        Some((
            IpeErrorKind::Decode,
            "Crypto.aesGcmDecrypt: authentication failed".to_owned(),
        ))
    }

    /// One AES-256-GCM known answer: hex `key`, `iv`, `pt`, `aad`, `ct`, `tag`.
    struct Kat {
        key: &'static str,
        iv: &'static str,
        pt: &'static str,
        aad: &'static str,
        ct: &'static str,
        tag: &'static str,
    }

    impl Kat {
        /// The stored layout of this answer: `iv || ct || tag`.
        fn sealed(&self) -> Vec<u8> {
            [unhex(self.iv), unhex(self.ct), unhex(self.tag)].concat()
        }
    }

    /// NIST CAVP `gcmtestvectors`, `gcmEncryptExtIV256.rsp`, `[Keylen = 256]`
    /// `[IVlen = 96]` `[PTlen = 128]` `[Taglen = 128]`: `Count = 0` of the
    /// `[AADlen = 0]` and `[AADlen = 128]` sections.
    const NIST_ENCRYPT: [Kat; 2] = [
        Kat {
            key: "31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22",
            iv: "0d18e06c7c725ac9e362e1ce",
            pt: "2db5168e932556f8089a0622981d017d",
            aad: "",
            ct: "fa4362189661d163fcd6a56d8bf0405a",
            tag: "d636ac1bbedd5cc3ee727dc2ab4a9489",
        },
        Kat {
            key: "92e11dcdaa866f5ce790fd24501f92509aacf4cb8b1339d50c9c1240935dd08b",
            iv: "ac93a1a6145299bde902f21a",
            pt: "2d71bcfa914e4ac045b2aa60955fad24",
            aad: "1e0889016f67601c8ebea4943bc23ad6",
            ct: "8995ae2e6df3dbf96fac7b7137bae67f",
            tag: "eca5aa77d51d4a0a14d9c51e1da474ab",
        },
    ];

    /// `gcmDecrypt256.rsp`, same parameters: `Count = 0` of the `[AADlen = 0]`
    /// and `[AADlen = 128]` sections.
    const NIST_DECRYPT: [Kat; 2] = [
        Kat {
            key: "4c8ebfe1444ec1b2d503c6986659af2c94fafe945f72c1e8486a5acfedb8a0f8",
            iv: "473360e0ad24889959858995",
            pt: "7789b41cb3ee548814ca0b388c10b343",
            aad: "",
            ct: "d2c78110ac7e8f107c0df0570bd7c90c",
            tag: "c26a379b6d98ef2852ead8ce83a833a7",
        },
        Kat {
            key: "54e352ea1d84bfe64a1011096111fbe7668ad2203d902a01458c3bbd85bfce14",
            iv: "df7c3bca00396d0c018495d9",
            pt: "85fc3dfad9b5a8d3258e4fc44571bd3b",
            aad: "7e968d71b50c1f11fd001f3fef49d045",
            ct: "426e0efc693b7be1f3018db7ddbb7e4d",
            tag: "ee8257795be6a1164d7e1d2d6cac77a7",
        },
    ];

    /// `gcmDecrypt256.rsp`, same parameters: `Count = 2` of each section, both
    /// marked `FAIL`; `pt` is empty because the answer is a refusal.
    const NIST_FAIL: [Kat; 2] = [
        Kat {
            key: "c997768e2d14e3d38259667a6649079de77beb4543589771e5068e6cd7cd0b14",
            iv: "835090aed9552dbdd45277e2",
            pt: "",
            aad: "",
            ct: "9f6607d68e22ccf21928db0986be126e",
            tag: "f32617f67c574fd9f44ef76ff880ab9f",
        },
        Kat {
            key: "9a0343f850a6427120f764789ffec6d237447b898fbf51d2182f065d3861497d",
            iv: "3deef6f453dd70d92143adcd",
            pt: "",
            aad: "dbb8226a624520863db6897017b2a4f8",
            ct: "e93165935ac18e3a2845d15fe31a9286",
            tag: "f5fc50d18766bc3d9e16dd136d45816b",
        },
    ];

    #[test]
    fn aes_gcm_encrypt_matches_the_nist_vectors() {
        for kat in &NIST_ENCRYPT {
            let sealed = accepted(aead_seal::<Aes256Gcm>(
                "Crypto.aesGcmEncrypt",
                fixed(unhex(kat.iv)),
                &key_hex(kat.key),
                &aad(&unhex(kat.aad)),
                &unhex(kat.pt),
            ));
            assert_eq!(crypto_ciphertext_to_bytes(sealed), kat.sealed());
        }
    }

    #[test]
    fn aes_gcm_decrypt_matches_the_nist_vectors() {
        for kat in &NIST_DECRYPT {
            let opened = accepted(ipe_aes_gcm_decrypt_key(
                key_hex(kat.key),
                aad(&unhex(kat.aad)),
                sealed_of(kat.sealed()),
            ));
            assert_eq!(opened, unhex(kat.pt));
        }
    }

    #[test]
    fn aes_gcm_decrypt_refuses_the_nist_fail_vectors() {
        for kat in &NIST_FAIL {
            let opened = ipe_aes_gcm_decrypt_key(
                key_hex(kat.key),
                aad(&unhex(kat.aad)),
                sealed_of(kat.sealed()),
            );
            assert_eq!(refusal(&opened), aes_auth_failure(), "{}", kat.iv);
        }
    }

    /// A flipped bit in the nonce, the body or the tag, a different `aad` and a
    /// wrong key are one refusal.
    #[test]
    fn aes_gcm_open_fails_one_way() {
        let [_, kat] = &NIST_DECRYPT;
        let open = |key: Key, bound: &[u8], sealed: Vec<u8>| {
            refusal(&ipe_aes_gcm_decrypt_key(key, aad(bound), sealed_of(sealed)))
        };
        for index in [0, AEAD_NONCE_LEN, kat.sealed().len() - 1] {
            let altered: Vec<u8> = kat
                .sealed()
                .into_iter()
                .enumerate()
                .map(|(i, b)| if i == index { b ^ 1 } else { b })
                .collect();
            assert_eq!(
                open(key_hex(kat.key), &unhex(kat.aad), altered),
                aes_auth_failure(),
                "byte {index}"
            );
        }
        let bound = unhex(kat.aad);
        let altered: Vec<u8> = bound
            .iter()
            .enumerate()
            .map(|(i, b)| if i == 0 { b ^ 1 } else { *b })
            .collect();
        for other in [altered, Vec::new()] {
            assert_eq!(
                open(key_hex(kat.key), &other, kat.sealed()),
                aes_auth_failure()
            );
        }
        assert_eq!(open(key(), &bound, kat.sealed()), aes_auth_failure());
    }

    /// A value sealed with an empty `aad` does not open under a non-empty one.
    #[test]
    fn an_unbound_seal_does_not_open_under_a_binding() {
        let [kat, _] = &NIST_DECRYPT;
        let opened =
            ipe_aes_gcm_decrypt_key(key_hex(kat.key), aad(b"row-1"), sealed_of(kat.sealed()));
        assert_eq!(refusal(&opened), aes_auth_failure());
    }

    /// RFC 8439 section 2.8.2, AEAD_CHACHA20_POLY1305.
    #[test]
    fn chacha20_matches_rfc8439() {
        let key = || key_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let bound = unhex("50515253c0c1c2c3c4c5c6c7");
        let iv = unhex("070000004041424344454647");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you \
only one tip for the future, sunscreen would be it."
            .to_vec();
        let body = unhex(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
            "3ff4def08e4b7a9de576d26586cec64b6116",
            "1ae10b594f09e26a7e902ecbd0600691",
        ));
        let stored = [iv.clone(), body].concat();
        let sealed = accepted(aead_seal::<ChaCha20Poly1305>(
            "Crypto.chacha20Encrypt",
            fixed(iv),
            &key(),
            &aad(&bound),
            &plaintext,
        ));
        assert_eq!(crypto_ciphertext_to_bytes(sealed), stored);
        let opened = accepted(ipe_chacha20_decrypt_key(
            key(),
            aad(&bound),
            sealed_of(stored.clone()),
        ));
        assert_eq!(opened, plaintext);
        let refused = ipe_chacha20_decrypt_key(key(), aad(b""), sealed_of(stored));
        assert_eq!(
            refusal(&refused),
            Some((
                IpeErrorKind::Decode,
                "Crypto.chacha20Decrypt: authentication failed".to_owned()
            ))
        );
    }

    /// An encryption without entropy yields no ciphertext and kind
    /// `Unavailable`, under either cipher.
    #[test]
    fn aead_encrypt_refuses_without_entropy() {
        let aes = aead_seal::<Aes256Gcm>(
            "Crypto.aesGcmEncrypt",
            |_| Err(EntropyError),
            &key(),
            &aad(b""),
            b"msg",
        );
        assert!(is_unavailable(&aes), "{aes:?}");
        let chacha = aead_seal::<ChaCha20Poly1305>(
            "Crypto.chacha20Encrypt",
            |_| Err(EntropyError),
            &key(),
            &aad(b""),
            b"msg",
        );
        assert!(is_unavailable(&chacha), "{chacha:?}");
    }

    /// An AEAD key of any length but 32 raw bytes is refused by all four
    /// operations, and the refusal names the length, never a key byte. The
    /// 44-character base64 spelling of a 32-byte key is 44 raw bytes.
    #[test]
    fn aead_refuses_a_key_that_is_not_32_raw_bytes() {
        for len in [1, 18, 31, 33, 44, 64] {
            let key = key_of_len(len);
            let sealed = sealed_of(vec![0; 28]);
            let refusals = [
                refusal(&aead_seal::<Aes256Gcm>(
                    "Crypto.aesGcmEncrypt",
                    |_| Ok(()),
                    &key,
                    &aad(b""),
                    b"msg",
                )),
                refusal(&aead_seal::<ChaCha20Poly1305>(
                    "Crypto.chacha20Encrypt",
                    |_| Ok(()),
                    &key,
                    &aad(b""),
                    b"msg",
                )),
                refusal(&ipe_aes_gcm_decrypt_key(
                    key.clone(),
                    aad(b""),
                    sealed.clone(),
                )),
                refusal(&ipe_chacha20_decrypt_key(key.clone(), aad(b""), sealed)),
            ];
            for r in refusals {
                let (kind, text) = r.unwrap_or((IpeErrorKind::Unexpected, String::new()));
                assert_eq!(kind, IpeErrorKind::InvalidInput, "{text}");
                assert!(
                    text.ends_with(&format!("key must be exactly 32 bytes, got {len}")),
                    "{text}"
                );
                assert!(!text.contains("a7") && !text.contains("167"), "{text}");
            }
        }
    }

    /// A sealed value needs a nonce and a tag: 27 bytes and none are refused at
    /// the parse boundary, 28 are accepted (and then fail authentication).
    #[test]
    fn ciphertext_from_bytes_refuses_under_28_bytes() {
        for len in [0, 12, 27] {
            assert!(
                matches!(
                    crypto_ciphertext_from_bytes(vec![0; len]),
                    IpeMaybe::Nothing
                ),
                "{len}"
            );
        }
        let opened = ipe_aes_gcm_decrypt_key(key(), aad(b""), sealed_of(vec![0; 28]));
        assert_eq!(refusal(&opened), aes_auth_failure());
    }

    /// Two seals of one plaintext draw different nonces, and both open to the
    /// bytes sealed, which need not be UTF-8.
    #[test]
    fn each_seal_draws_its_own_nonce_and_round_trips_raw_bytes() {
        let plaintext = vec![0xff, 0x00, 0xfe];
        let seal = || {
            accepted(aead_seal::<Aes256Gcm>(
                "Crypto.aesGcmEncrypt",
                crate::entropy::fill_entropy,
                &key(),
                &aad(b"row-1"),
                &plaintext,
            ))
        };
        let (first, second) = (seal(), seal());
        assert!(first != second);
        for sealed in [first, second] {
            let opened = accepted(ipe_aes_gcm_decrypt_key(key(), aad(b"row-1"), sealed));
            assert_eq!(opened, plaintext);
        }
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests_rsa {
    use super::*;
    use crate::{IpeError, IpeErrorKind};

    /// The bytes every fixture signature covers.
    const MSG: &[u8] = b"ipe rsa fixture";

    // Public material generated once with openssl; no private key is kept.
    const KEY_A_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAo4IQ+IJ3ro98iiloj3vc
EOgDFLMRlahCJQ22Zmw1juOUZh5gv09LrpQE2yPVcLHC1t9daZucqLQZXbahlyg6
/zss52PfETaH/DiZd4znv1V2lqdX0/RR2SgdUF37bSuzPRo1nQrhzi2G+iJ6SjVe
FWeGRhdAfVk6bo9jNDTFspBobZ7JfbF0HBjf99tKlejPpUcHbNqygPqsGZSFQ/g+
1P/1xF6U9yC9z7p0FM+X1CxF0RBvzNNsy158OT/5nC+jn3F1b69i2J3+hXpyA7J1
94aMxoOqHPj9B10DjE34YkN/W+9P5OavcEWWFi/28zBXr55TzQjWG8eCvQPPzNaL
nwIDAQAB
-----END PUBLIC KEY-----
";
    const KEY_A_PKCS1_PEM: &str = "-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAo4IQ+IJ3ro98iiloj3vcEOgDFLMRlahCJQ22Zmw1juOUZh5gv09L
rpQE2yPVcLHC1t9daZucqLQZXbahlyg6/zss52PfETaH/DiZd4znv1V2lqdX0/RR
2SgdUF37bSuzPRo1nQrhzi2G+iJ6SjVeFWeGRhdAfVk6bo9jNDTFspBobZ7JfbF0
HBjf99tKlejPpUcHbNqygPqsGZSFQ/g+1P/1xF6U9yC9z7p0FM+X1CxF0RBvzNNs
y158OT/5nC+jn3F1b69i2J3+hXpyA7J194aMxoOqHPj9B10DjE34YkN/W+9P5Oav
cEWWFi/28zBXr55TzQjWG8eCvQPPzNaLnwIDAQAB
-----END RSA PUBLIC KEY-----
";
    const KEY_B_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0KToqU7y00A+RqKIVHIm
Kw1prcFV52XE3o8YgudTVoyf9st0KjXMat3nP1rYpUbkXv+iORTV2isnM+iYMYRj
Eou/JMoiUpF6CZGDL3bIvihBqcUK/bboAtIpSTJSU541LYv0WJELDC+uqC3pAc+O
+hFOmMjm0MhUxX4QmqMeqOklaXxns4gyw62EKD0AcJFgO9/AdViIkiZYP+0+hn0t
DSeMOPzHqaY+RYXsmNg8y3AIiqlzWgW4ENQSLHA8FI+y2M9EWlWSzs5stJDsnPSw
9JvilJWIlTVW+1NiU/6PtviZRcaarTLas3zIaTeyOUOvFLwk6YNNBw9CZCm6v600
MwIDAQAB
-----END PUBLIC KEY-----
";
    const CERT_A_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIDDzCCAfegAwIBAgIUfugBF/8UVlJ0IB1mrtzEwl8HOzgwDQYJKoZIhvcNAQEL
BQAwFjEUMBIGA1UEAwwLaXBlLWZpeHR1cmUwIBcNMjYxMjMxMjIyNjI1WhgPMjEy
NjEyMDcyMjI2MjVaMBYxFDASBgNVBAMMC2lwZS1maXh0dXJlMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAo4IQ+IJ3ro98iiloj3vcEOgDFLMRlahCJQ22
Zmw1juOUZh5gv09LrpQE2yPVcLHC1t9daZucqLQZXbahlyg6/zss52PfETaH/DiZ
d4znv1V2lqdX0/RR2SgdUF37bSuzPRo1nQrhzi2G+iJ6SjVeFWeGRhdAfVk6bo9j
NDTFspBobZ7JfbF0HBjf99tKlejPpUcHbNqygPqsGZSFQ/g+1P/1xF6U9yC9z7p0
FM+X1CxF0RBvzNNsy158OT/5nC+jn3F1b69i2J3+hXpyA7J194aMxoOqHPj9B10D
jE34YkN/W+9P5OavcEWWFi/28zBXr55TzQjWG8eCvQPPzNaLnwIDAQABo1MwUTAd
BgNVHQ4EFgQUPECtuK1BvVBUBFEk8hZpqHe1mmkwHwYDVR0jBBgwFoAUPECtuK1B
vVBUBFEk8hZpqHe1mmkwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOC
AQEAb1wYM0oMW3JEpDz8f9v+JOsPUJLZxWnC1reSQ8wuoPUAgUBmHZeJ9Ys+Fuy/
3FmYCOPkXDbZBASEgPH38FLp0Cprk0WkDakl4A0dCDFrvnfs2wr4LEjA2CS1Whay
hphJpgc5CR2sVGEYhhOE5SgYK3FgawUH+kDvDLTLvDEyx3exql4IrJyCAia1aKTx
6p/184wraK40LnFOqPYzta8tvTiEettcFuh9QVEXwNVLkFaCx+ZkMsAop9tJdc4A
v7C/iLJItMH5/F2cXtydIkj3wl6FFwLW12GqS2hZu8iX+wDw9HpiT68EK1JNlLT3
+0KwVkMQO9hREuwCGmENJSk4OA==
-----END CERTIFICATE-----
";
    const KEY_1024_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCmIjdkT5dmTNNvZRU1+8ngawhP
e5W9Jb7+aBWzYh74b2O4wBFa0gLrcaax/SmXwT0G9sR6JZqJMRuvVHtpgx4AbbCr
ngcacDYtiu8z+/Sys9K1s/2tMtUtbMM0OPErEnYGYgvAfxEsdU+mlR5qeDl2xuTf
4BBhMG1yj5mbsjnVgQIDAQAB
-----END PUBLIC KEY-----
";
    const KEY_8192_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIEIjANBgkqhkiG9w0BAQEFAAOCBA8AMIIECgKCBAEAz/bLqDwKgZ9Hwbhfk8qY
oMOZ2fRIN4PnXZ42Sb189nksIH7xJMWbSKDRDbVIcNaE9zKQKtfI7m05Tg0jIZyV
OhzKUQzy3Bp90/L6wGeG/jO76JsYLZ0xLlW7TkoeqB4O0HWWdTY6eRUkT5QLvjKm
EOkfVKlNali7SGqwPmDbGPPj4HxSUgVg4QZ2uGfrwvvzZwfHw5/rc6XeLZ+8jxDf
RGO93/+djVoeFWw6JMUdqe1JeX46xe/jnFzTIvgUAbizKf6PhyzeH48WXpLXbFaH
ocoGRKnBov86Am+mEfzAbVW00HC8QZKcW45lPbuCZkPqaHUiGDi9FD798qcEPLg1
byyDEu1r4mHln6HuAKwnvEvWFWQyGHpTIudW1v92el4tcpyyovy8lJoL3OgC/Xpd
y4gRCJI0VaHM81lc7hDPY0B05MNK25f/El6eFbg71N3qAfLmPCcbxz0kuQvzBxCX
znOBMvY5b+QslpRfaE6mJGro7mnhjDusMjKJrpubDYTwkhQMpByzgW5aJSU0Hdu5
6GXfFGoXXm2BStvwz+QGfNOragBOhDxJNAnOPekl3IM5pv7VhiBhhjlIC/EoIUz6
+r0NPfrKh5hBytf65JNz3TluLn67YccJ1b5Dq74qNAz+hjd+nLwXGO85HIQT3muu
kP8dDDjoMt+uQwGw6BcsbluzyqJFNnjiVI6+jPCIbOSF80ZWBots7Or0qffTiExT
7h/uoDeDt28N7HoYKzUluVxQelKztWSMLJ3mxso3BJaaPkYRTSXyCSeI8NmZR5Wm
4wXZtyW+xgchdQZZ9aNzkcTzOO5X6wrfAEohTSAvaO9eYdHzDDep/CFPMsQ3AoGx
4xrvUGPTn3phl4a3lTqi0nVrKadUN7tHW0ywZlFX5HrkNrN7TMkq4TEZd6RcVPtz
894koUH5qjIFjk55K9X+qwp/bAnweozKUDZTyGFiO+PB2jFOEWP0duA7Z9KGddBy
CvavG9rxhuvSqhbrGUtUi7wQr5WBr5xjlqmLCgdRFDVNrdOkrl9zOnaDgEcGS/eD
PrK6YJ3skIizo2UrHuguG8Ed15d6VnwdXvx4wOVGWbxpmerVv310BuA9ui7ExiWV
13X1rpimWhkV9D5rbMoSHQS2/eJaWH99IYUZ+Z6qTh8oQxAyiYl++8R20rmNLWMA
0gCkvvZbbLlMqHajcFftjjWb2AutCPA1tk3Z0i4rT5eqJM9y8G+S0CxqFVd17Xp3
BMX6uFHw2Wo15smr2mMFQQN+IPDC522XNFruJmuZGYqumJAbHjT98ueUTd0d0ldK
WrQpSvHRO6m0/2A0rKLsPJl0xyL/aLwtnYuQHuPAWoK3fo0fR2PIH4vmmqIPD4K0
cQIDAQAB
-----END PUBLIC KEY-----
";
    const KEY_EC_PEM: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEicoaVm7/HZVTqS2J/n0vuFKN7yuD
OGT49LnEC0G4vcNphevU99j8Ppq7TllAdf+wmlFGdnRNagz7TmG+JmihmA==
-----END PUBLIC KEY-----
";
    const KEY_A_DER: &str = "30820122300d06092a864886f70d01010105000382010f003082010a0282010100a38210f882 \
        77ae8f7c8a29688f7bdc10e80314b31195a842250db6666c358ee394661e60bf4f4bae9404db \
        23d570b1c2d6df5d699b9ca8b4195db6a197283aff3b2ce763df113687fc3899778ce7bf5576 \
        96a757d3f451d9281d505dfb6d2bb33d1a359d0ae1ce2d86fa227a4a355e1567864617407d59 \
        3a6e8f633434c5b290686d9ec97db1741c18dff7db4a95e8cfa547076cdab280faac19948543 \
        f83ed4fff5c45e94f720bdcfba7414cf97d42c45d1106fccd36ccb5e7c393ff99c2fa39f7175 \
        6faf62d89dfe857a7203b275f7868cc683aa1cf8fd075d038c4df862437f5bef4fe4e6af7045 \
        96162ff6f33057af9e53cd08d61bc782bd03cfccd68b9f0203010001";
    const CERT_A_DER: &str = "3082030f308201f7a00302010202147ee80117ff14565274201d66aedcc4c25f073b38300d06 \
        092a864886f70d01010b050030163114301206035504030c0b6970652d666978747572653020 \
        170d3236313233313232323632355a180f32313236313230373232323632355a301631143012 \
        06035504030c0b6970652d6669787475726530820122300d06092a864886f70d010101050003 \
        82010f003082010a0282010100a38210f88277ae8f7c8a29688f7bdc10e80314b31195a84225 \
        0db6666c358ee394661e60bf4f4bae9404db23d570b1c2d6df5d699b9ca8b4195db6a197283a \
        ff3b2ce763df113687fc3899778ce7bf557696a757d3f451d9281d505dfb6d2bb33d1a359d0a \
        e1ce2d86fa227a4a355e1567864617407d593a6e8f633434c5b290686d9ec97db1741c18dff7 \
        db4a95e8cfa547076cdab280faac19948543f83ed4fff5c45e94f720bdcfba7414cf97d42c45 \
        d1106fccd36ccb5e7c393ff99c2fa39f71756faf62d89dfe857a7203b275f7868cc683aa1cf8 \
        fd075d038c4df862437f5bef4fe4e6af704596162ff6f33057af9e53cd08d61bc782bd03cfcc \
        d68b9f0203010001a3533051301d0603551d0e041604143c40adb8ad41bd5054045124f21669 \
        a877b59a69301f0603551d230418301680143c40adb8ad41bd5054045124f21669a877b59a69 \
        300f0603551d130101ff040530030101ff300d06092a864886f70d01010b050003820101006f \
        5c18334a0c5b7244a43cfc7fdbfe24eb0f5092d9c569c2d6b79243cc2ea0f5008140661d9789 \
        f58b3e16ecbfdc599808e3e45c36d904048480f1f7f052e9d02a6b9345a40da925e00d1d0831 \
        6bbe77ecdb0af82c48c0d824b55a16b2869849a60739091dac546118861384e528182b71606b \
        0507fa40ef0cb4cbbc3132c777b1aa5e08ac9c820226b568a4f1ea9ff5f38c2b68ae342e714e \
        a8f633b5af2dbd38847adb5c16e87d415117c0d54b905682c7e66432c028a7db4975ce00bfb0 \
        bf88b248b4c1f9fc5d9c5edc9d2248f7c25e851702d6d761aa4b6859bbc897fb00f0f47a624f \
        af042b524d94b4f7fb42b05643103bd85112ec021a610d25293838";
    const CERT_EC_DER: &str = "308201793082011fa00302010202140c5c57dbebb5e2b09345e686e2c42a82c33fb674300a06 \
        082a8648ce3d0403023011310f300d06035504030c066970652d65633020170d323631323331 \
        3232333031395a180f32313236313230373232333031395a3011310f300d06035504030c0669 \
        70652d65633059301306072a8648ce3d020106082a8648ce3d0301070342000489ca1a566eff \
        1d9553a92d89fe7d2fb8528def2b833864f8f4b9c40b41b8bdc36985ebd4f7d8fc3e9abb4e59 \
        4075ffb09a514676744d6a0cfb4e61be2668a198a3533051301d0603551d0e04160414afe900 \
        01f02ce8f08addd5e9c95d1913fec21551301f0603551d23041830168014afe90001f02ce8f0 \
        8addd5e9c95d1913fec21551300f0603551d130101ff040530030101ff300a06082a8648ce3d \
        040302034800304502201f3f443b605d9ebc743046a5d9af76b8f1b4fbd9cd090c73a3c90a5a \
        708e0625022100af9d56ca1079a778b9b491abc1db43df02bbb7e90fda9ec3d0512b944d47c8 \
        70";
    const SIG_SHA1: &str = "9b917e314381832c832f10ddfc2b21aadfe76f2f85131bcbf0ab5792060a00ca996395147519 \
        a5f30edec5a5a176b0b9ec838fc823260e95bc49b0181745f2884ca25bf79505946fc2993e0c \
        e8454287b312aea0a4940f14306323c9d3572f8c247ef205fc1e42250a26e4c8ce56af7205de \
        9b79575077e2b6462b28840f040c863fa0d9d4444c51d5eebb1afcfecd2768e57ec0116d2ce0 \
        c1490391badbe76e6f5608d8c70829761b11762298b79e575756c7b76b0afd6f03b9e9a23424 \
        92740bf0c005e646feccd8b8fa058ea0f42a811254dda40ee5e8d80245329d95676f972f931c \
        d54405ba3961d030519359e70e33dfee82f82ca8d33bd871c71bab11";
    const SIG_SHA256: &str = "122d3626365fdf206f25d6b6f952676360ab7890db8c9e6bdf2272e59c2d206607c4d2541348 \
        2e9de121316f1be8980936364fc6de3a034102274d0964bd03f0b3e762464726757927548849 \
        2039a32ad5995bea5f746934496a985c8f7a0d9fed418c95641171d235c47c61aa291254b33e \
        03cf2a30c78345c815d69059d4e55358aa27c5a557c2156e3a21520fc52abdfa870b60fd4bc7 \
        82ad1530b0c34d068d8ef1593d7512515fa740e2cc828d6661796e60ebd63b480e7214ca827e \
        2b61f5e7de89a41543f4d70cfd8401bc08b51f2354e4df1ab8286b96f2f871f22cc7211999ca \
        a70639932b87130779676a85344a81edc17c41cc52dd211582d8c7b2";
    const SIG_SHA512: &str = "638106fbe5fade64d74edc1e44d4b61926512568b9f554f52e1f13ff784e40182f789d96c21f \
        ddf203a2ae948251fc88a3f63612b834da7a0707ffed11a12834426a3134d701f7cff15bb7cb \
        0263b592af3a649618a092695a91b82876fcdda8529d14621c70da1174978f00d702e8ea65d2 \
        d83811ff3cbf2b77dc0f9cfab54e04cfd006eac02a64e72ed503a81b534134ef12be16352555 \
        1c19ad3922dab652071fdafc186d60f7ecf845c0e9e5195727da863076d7ad5bc46de76c1fd2 \
        8f2e6caedacd398ef1105f6ede9401f2d52334bbc0c657369eaaf17b0f58bb9b68a47476f2d5 \
        3b4964834c1ae5e2a807e23ced34146874aaf074408c2a821ddeb5f0";

    /// The bytes of a hex fixture.
    #[allow(clippy::expect_used)] // a mistyped fixture fails the test
    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("a fixture is hex")
    }

    /// The key of `r`; a refusal fails the test.
    #[allow(clippy::expect_used)] // a refused fixture key fails the test
    fn accepted(r: IpeResult<IpeError, PublicKey>) -> PublicKey {
        match r {
            IpeResult::Ok(key) => Ok(key),
            IpeResult::Err(e) => Err(e),
        }
        .expect("the fixture key parses")
    }

    fn key_a() -> PublicKey {
        accepted(crypto_public_key_from_pem(KEY_A_PEM.to_owned()))
    }

    fn signature(hex_text: &str) -> Signature {
        crypto_signature_from_bytes(unhex(hex_text))
    }

    /// Whether `r` is an `InvalidInput` refusal.
    fn invalid_input(r: &IpeResult<IpeError, PublicKey>) -> bool {
        matches!(
            r,
            IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, _))
        )
    }

    #[test]
    fn every_accepted_encoding_yields_the_same_key() {
        let key = key_a();
        for pem in [KEY_A_PKCS1_PEM, CERT_A_PEM] {
            assert!(accepted(crypto_public_key_from_pem(pem.to_owned())) == key);
        }
        assert!(accepted(crypto_public_key_from_der(unhex(KEY_A_DER))) == key);
        assert!(accepted(crypto_public_key_from_certificate(unhex(CERT_A_DER))) == key);
        assert!(accepted(crypto_public_key_from_pem(KEY_B_PEM.to_owned())) != key);
    }

    #[test]
    fn pem_refuses_weak_foreign_and_malformed_keys() {
        let two_blocks = format!("{KEY_A_PEM}{KEY_B_PEM}");
        let two_labels = format!("{KEY_A_PEM}{CERT_A_PEM}");
        let trailing = format!("{KEY_A_PEM}trailing");
        let private_label = KEY_A_PEM.replace("PUBLIC KEY", "PRIVATE KEY");
        let wrong_label = KEY_A_PEM.replace("PUBLIC KEY", "RSA PUBLIC KEY");
        let oversized = format!("{}\n{KEY_A_PEM}", "a".repeat(MAX_KEY_INPUT_BYTES));
        let refused = [
            KEY_1024_PEM,
            KEY_8192_PEM,
            KEY_EC_PEM,
            two_blocks.as_str(),
            two_labels.as_str(),
            trailing.as_str(),
            private_label.as_str(),
            wrong_label.as_str(),
            oversized.as_str(),
            "",
            "not a key",
        ];
        for (index, pem) in refused.into_iter().enumerate() {
            assert!(
                invalid_input(&crypto_public_key_from_pem(pem.to_owned())),
                "refused input {index} was accepted"
            );
        }
    }

    #[test]
    fn der_refuses_truncated_trailing_and_foreign_bytes() {
        let spki = unhex(KEY_A_DER);
        let mut truncated = spki.clone();
        truncated.pop();
        let mut trailing = spki.clone();
        trailing.push(0);
        for der in [truncated, trailing, unhex(CERT_A_DER), Vec::new()] {
            assert!(invalid_input(&crypto_public_key_from_der(der)));
        }
    }

    #[test]
    fn certificate_refuses_truncated_trailing_and_non_rsa_input() {
        let certificate = unhex(CERT_A_DER);
        let mut truncated = certificate.clone();
        truncated.pop();
        let mut trailing = certificate.clone();
        trailing.push(0);
        for der in [truncated, trailing, unhex(CERT_EC_DER), unhex(KEY_A_DER)] {
            assert!(invalid_input(&crypto_public_key_from_certificate(der)));
        }
    }

    #[test]
    fn genuine_signatures_verify() {
        assert!(crypto_verify_rsa_sha256(
            key_a(),
            MSG.to_vec(),
            signature(SIG_SHA256)
        ));
        assert!(crypto_verify_rsa_pkcs1_digest(
            key_a(),
            crypto_sha256(MSG.to_vec()),
            signature(SIG_SHA256)
        ));
        assert!(crypto_verify_rsa_pkcs1_digest(
            key_a(),
            crypto_sha512(MSG.to_vec()),
            signature(SIG_SHA512)
        ));
    }

    #[test]
    fn tampered_signature_wrong_key_and_wrong_data_are_refused() {
        let genuine = unhex(SIG_SHA256);
        let mut flipped = genuine.clone();
        if let Some(last) = flipped.last_mut() {
            *last ^= 1;
        }
        let mut short = genuine.clone();
        short.pop();
        let mut long = genuine.clone();
        long.push(0);
        for bytes in [flipped, short, long, Vec::new()] {
            assert!(!crypto_verify_rsa_sha256(
                key_a(),
                MSG.to_vec(),
                crypto_signature_from_bytes(bytes)
            ));
        }
        let other = accepted(crypto_public_key_from_pem(KEY_B_PEM.to_owned()));
        assert!(!crypto_verify_rsa_sha256(
            other,
            MSG.to_vec(),
            signature(SIG_SHA256)
        ));
        assert!(!crypto_verify_rsa_sha256(
            key_a(),
            b"ipe rsa fixturf".to_vec(),
            signature(SIG_SHA256)
        ));
    }

    #[test]
    fn a_wrong_or_broken_hash_is_refused() {
        // Genuine SHA-1 signature: refused for its algorithm, not its bytes.
        let sha1 = crypto_sha1(MSG.to_vec());
        assert!(!crypto_verify_rsa_pkcs1_digest(
            key_a(),
            sha1,
            signature(SIG_SHA1)
        ));
        assert!(!crypto_verify_rsa_pkcs1_digest(
            key_a(),
            crypto_md5(MSG.to_vec()),
            signature(SIG_SHA256)
        ));
        assert!(!crypto_verify_rsa_pkcs1_digest(
            key_a(),
            crypto_sha512(MSG.to_vec()),
            signature(SIG_SHA256)
        ));
        assert!(!crypto_verify_rsa_sha256(
            key_a(),
            MSG.to_vec(),
            signature(SIG_SHA512)
        ));
    }
}
