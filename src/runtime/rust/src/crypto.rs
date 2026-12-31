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
use crate::crypto_core::{AEAD_NONCE_LEN, MacTag, hmac_tag};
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
