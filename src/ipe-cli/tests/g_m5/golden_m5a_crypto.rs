//! `Ipe.Crypto` parity gate — hashes, HMAC, AEAD, key-derivation,
//! constant-time comparison, and random primitives.
//!
//! Every test compiles a Ipê program through `ipe`, builds the emitted Rust
//! project with the shared cargo target, runs the binary, and asserts its stdout
//! matches the cached oracle (`tests/golden/m5a_crypto_*/expected_go.txt`).
//! All tests are gated on `IPE_E2E=1`; without it they return early.
//!
//! ## Golden catalogue
//!
//! * `crypto_sha_hash` — `sha256` / `sha512` / `sha1` / `md5` of `"abc"`;
//!   known standard test vectors; byte-identical output.
//!
//! * `crypto_digest_bytes` — `digestToBytes` widths per algorithm, its hex
//!   agreeing with `digestToHex`, digest equality, and a hash over non-UTF-8
//!   bytes.
//!
//! * `crypto_hmac` — `hmacSha256` / `hmacSha512` (typed, `Key` argument) with
//!   RFC 4231 case-1 key (`0x0b × 20` via `keyFromBytes`) and message `"Hi
//!   There"`; known test vectors; byte-parity.
//!
//! * `crypto_mac_verify` — `macFromHex` then `verifyHmacSha256` on the RFC
//!   4231 case-1 key: the right tag (either case) and a freshly computed tag
//!   verify; the wrong message, a flipped digit and an HMAC-SHA-512 tag do not;
//!   a `0x`-prefixed tag does not parse.
//!
//! * `crypto_hmac_sha1_rfc2202` — `hmacSha1` over the seven HMAC-SHA-1 test
//!   cases of RFC 2202.
//!
//! * `crypto_hotp_rfc4226` — HOTP and TOTP written in Ipê over `hmacSha1` and
//!   `macToBytes`; the RFC 4226 and RFC 6238 (SHA-1) published values.
//!
//! * `crypto_rsa_verify_bytes` — `verifyRsaSha256` and `verifyRsaPkcs1Digest`
//!   over openssl public values, with every refused key and signature.
//!
//! * `crypto_constant_time` — `constantTimeEqual "abc" "abc"` → `true`;
//!   `constantTimeEqual "abc" "abd"` → `false`.
//!
//! * `crypto_aes_roundtrip` — `aesGcmEncrypt` then `aesGcmDecrypt` under the
//!   same `Aad` recovers the plaintext.  Nonce is random so ciphertext differs
//!   per run; only `"ok"` is checked.
//!
//! * `crypto_chacha_roundtrip` — `chacha20Encrypt` then `chacha20Decrypt` over
//!   the value read back from `ciphertextToBytes`.
//!
//! * `crypto_aead_kat` — NIST CAVP and RFC 8439 decryption vectors, a wrong
//!   `Aad` refused, and a 27-byte stored value refused.
//!
//! * `crypto_keyfrompassword` — `aesKeyFromPassword` is deterministic:
//!   derive the key twice; encrypt with the first, decrypt with the second;
//!   both keys must agree.
//!
//! * `crypto_random_bytes` — `Crypto.randomBytes 16` compiles and the
//!   program exits cleanly (`"ok"`).
//!
//! * `crypto_random_token` — `Crypto.randomToken 8` compiles and the
//!   program exits cleanly (`"ok"`).
//!
//! Run:
//!
//! ```text
//! IPE_E2E=1 cargo test golden_m5a
//! ```

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let joined = e2e_support::manifest_dir!().join("..").join("..");
    std::fs::canonicalize(&joined).unwrap_or(joined)
}

fn golden_dir(root: &Path, name: &str) -> PathBuf {
    root.join("tests").join("golden").join(name)
}

/// Compile `tests/golden/<name>/src/Main.ipe`, build the emitted Cargo project,
/// run it, and assert its stdout matches the cached oracle.  Gated on
/// `IPE_E2E=1`.
fn assert_runs_and_matches_oracle(name: &str) {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }

    let root = repo_root();
    let dir = golden_dir(&root, name);
    let out = crate::support::scratch_root().join(format!("ipec_{name}_e2e"));
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&dir, &out, &runtime);
    assert!(built.is_ok(), "build failed for {name}: {:?}", built.err());

    let outcome = crate::support::build_and_run_emitted(name, &out);
    crate::support::assert_go_parity(name, &dir, &outcome.stdout);
    assert_eq!(outcome.exit_code, Some(0), "exit 0, matching the oracle");
}

// ── RSA verification ────────────────────────────────────────────────────────

/// The PEM, DER and certificate encodings of one public key accept a genuine
/// SHA-256 or SHA-512 signature; a SHA-1 digest, a tampered signature, another
/// message, another key and a weak or unreadable key are refused.
#[test]
fn crypto_rsa_verify_bytes() {
    assert_runs_and_matches_oracle("crypto_rsa_verify_bytes");
}

/// RSA verification is native only: a browser build naming it is refused by
/// `ipe` itself, never by `cargo`.
#[test]
#[allow(clippy::panic)] // test assertion: a non-pipeline error variant IS the failure
fn crypto_rsa_verify_is_refused_for_the_browser() {
    let fixture = ipe::RootFixture::main(
        "module Main exposing (main)\n\
         import Ipe.Bytes as Bytes\n\
         import Ipe.Crypto as Crypto\n\
         import Ipe.Task as Task\n\
         \n\
         main =\n\
         \x20   case Crypto.publicKeyFromPem \"\" of\n\
         \x20       Ok key -> Task.succeed (Crypto.verifyRsaSha256 key (Bytes.fromString \"m\") (Crypto.signatureFromBytes (Bytes.fromString \"s\")))\n\
         \x20       Err e -> Task.fail e\n",
    );
    assert!(fixture.is_ok(), "fixture setup: {:?}", fixture.err());
    let Ok(fixture) = fixture else { return };
    let out = crate::support::scratch_root().join("ipec_crypto_rsa_verify_wasm");
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let options = ipe::BuildOptions {
        target: ipe_ir::Target::WasmClient,
        ..ipe::BuildOptions::default()
    };
    let built = ipe::build_fixture_with_options(&fixture, &out, &runtime, &options).map(drop);
    let Err(ipe::CliError::Pipeline { diag, .. }) = built else {
        panic!("expected a pipeline diagnostic, got: {built:?}");
    };
    let rendered = format!("{diag:?}");
    assert!(
        rendered.contains("ServerOnlyKernelForWasm"),
        "expected IPE-N0029, got: {rendered}"
    );
}

// ── sha256 / sha512 / sha1 / md5 ────────────────────────────────────────────

/// `Crypto.digestToHex (Crypto.sha256 (Bytes.fromString "abc"))` → the
/// standard SHA-256 hex digest; likewise for sha512, sha1, and md5.  All four
/// values are byte-for-byte the well-known test vectors.
#[test]
fn crypto_sha_hash() {
    assert_runs_and_matches_oracle("crypto_sha_hash");
}

/// A `Digest` reads as its algorithm's output width in raw bytes (32 / 64 /
/// 20 / 16), whose hex is `digestToHex`; equal input hashes to an equal
/// digest and a different input does not; non-UTF-8 input hashes.
#[test]
fn crypto_digest_bytes() {
    assert_runs_and_matches_oracle("crypto_digest_bytes");
}

// ── HMAC-SHA256 / HMAC-SHA512 ────────────────────────────────────────────────

/// `Crypto.hmacSha256` and `Crypto.hmacSha512` over the bytes of `"Hi There"`
/// with the RFC 4231 test-case-1 key (`0x0b` × 20, constructed via
/// `Crypto.keyFromBytes`) produce the standard known MAC values (RFC 4231
/// test vectors).
#[test]
fn crypto_hmac() {
    assert_runs_and_matches_oracle("crypto_hmac");
}

/// `Crypto.hmacSha1` produces the RFC 2202 tags, short and larger-than-block
/// keys included.
#[test]
fn crypto_hmac_sha1_rfc2202() {
    assert_runs_and_matches_oracle("crypto_hmac_sha1_rfc2202");
}

/// The `Mac.toBytes` tag truncates to the HOTP and TOTP values the RFCs
/// publish.
#[test]
fn crypto_hotp_rfc4226() {
    assert_runs_and_matches_oracle("crypto_hotp_rfc4226");
}

/// A stored tag parsed by `Crypto.macFromHex` is checked by
/// `Crypto.verifyHmacSha256`, which recomputes it: the emitted program accepts
/// the right tag and refuses each tampered, wrong-message and wrong-width one.
#[test]
fn crypto_mac_verify() {
    assert_runs_and_matches_oracle("crypto_mac_verify");
}

// ── constantTimeEqual ────────────────────────────────────────────────────────

/// `Crypto.constantTimeEqual "abc" "abc"` → `"true"`;
/// `Crypto.constantTimeEqual "abc" "abd"` → `"false"`.
/// Output: `"true false"`.
#[test]
fn crypto_constant_time() {
    assert_runs_and_matches_oracle("crypto_constant_time");
}

// ── AES-GCM round-trip ───────────────────────────────────────────────────────

/// `Crypto.aesGcmEncrypt key aad plaintext` followed by `Crypto.aesGcmDecrypt
/// key aad ciphertext` recovers the original plaintext.  The nonce is random so the
/// ciphertext differs each run; only `"ok"` is asserted.
#[test]
fn crypto_aes_roundtrip() {
    assert_runs_and_matches_oracle("crypto_aes_roundtrip");
}

// ── ChaCha20-Poly1305 round-trip ─────────────────────────────────────────────

/// `Crypto.chacha20Encrypt key aad plaintext`, stored and read back, followed
/// by `Crypto.chacha20Decrypt key aad ciphertext` recovers the plaintext.  Nonce is random; only
/// `"ok"` is asserted.
#[test]
fn crypto_chacha_roundtrip() {
    assert_runs_and_matches_oracle("crypto_chacha_roundtrip");
}

// ── AEAD known answers ───────────────────────────────────────────────────────

/// The emitted program opens the NIST and RFC 8439 stored values, and refuses
/// a wrong `Aad` and a value shorter than a nonce and a tag.
#[test]
fn crypto_aead_kat() {
    assert_runs_and_matches_oracle("crypto_aead_kat");
}

// ── Key-from-password determinism ────────────────────────────────────────────

/// `Crypto.aesKeyFromPassword` is deterministic: deriving the key twice from
/// the same password and salt produces the same bytes.  Encrypt with key1 and
/// decrypt with independently-derived key2; if they match, the round-trip
/// succeeds and `"ok"` is printed.
#[test]
fn crypto_keyfrompassword() {
    assert_runs_and_matches_oracle("crypto_keyfrompassword");
}

// ── randomBytes ──────────────────────────────────────────────────────────────

/// `Crypto.randomBytes 16` compiles and the program exits cleanly.  The result
/// is discarded; `"ok"` is printed.
#[test]
fn crypto_random_bytes() {
    assert_runs_and_matches_oracle("crypto_random_bytes");
}

// ── randomToken ──────────────────────────────────────────────────────────────

/// `Crypto.randomToken 8` compiles and the program exits cleanly.  The result
/// is discarded; `"ok"` is printed.
#[test]
fn crypto_random_token() {
    assert_runs_and_matches_oracle("crypto_random_token");
}

// ── String-as-key type-error seals ───────────────────────────────────────────

/// Compile `tests/golden/<name>/src/Main.ipe` and assert `ipe` REJECTS it — the
/// program passes a bare `String` where a typed `Key` is required (or treats a
/// derived `Key` as a `String`), which must be a compile-time type error.  Not
/// gated on `IPE_E2E`: rejection happens at type-check, before any emit/build.
fn assert_rejected(name: &str) {
    let root = repo_root();
    let golden_project = golden_dir(&root, name);
    let out = crate::support::scratch_root().join(format!("ipec_{name}"));
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden_project, &out, &runtime);
    assert!(
        built.is_err(),
        "{name}: a raw-String-key crypto call must be a type error, but ipe accepted it: {built:?}"
    );
}

/// Passing a bare `String` where `Crypto.hmacSha256` expects a `Key` is a
/// compile-time type error — the `Key` newtype makes message-as-key impossible.
#[test]
fn crypto_hmac_string_key_is_type_error() {
    assert_rejected("crypto_hmac_string_key_rejected");
}

/// `aesGcmEncrypt` requires a `Key`; a bare `String` in the key position is a
/// compile-time type error, so plaintext/password-as-key is unrepresentable.
#[test]
fn crypto_aesgcm_encrypt_string_key_is_type_error() {
    assert_rejected("crypto_aesgcm_encrypt_string_key_rejected");
}

/// `aesGcmDecrypt` requires a `Key`; a bare `String` in the key position is a
/// compile-time type error.
#[test]
fn crypto_aesgcm_decrypt_string_key_is_type_error() {
    assert_rejected("crypto_aesgcm_decrypt_string_key_rejected");
}

/// `chacha20Encrypt` requires a `Key`; a bare `String` in the key position is a
/// compile-time type error.
#[test]
fn crypto_chacha20_encrypt_string_key_is_type_error() {
    assert_rejected("crypto_chacha20_encrypt_string_key_rejected");
}

/// `chacha20Decrypt` requires a `Key`; a bare `String` in the key position is a
/// compile-time type error.
#[test]
fn crypto_chacha20_decrypt_string_key_is_type_error() {
    assert_rejected("crypto_chacha20_decrypt_string_key_rejected");
}

/// `aesKeyFromPassword` returns an opaque `Key`, never a raw `String`; using the
/// derived value as a `String` is a compile-time type error, so a derived key
/// cannot leak into logs or flow into a `String`-typed sink.
#[test]
fn crypto_aeskeyfrompassword_returns_key_not_string() {
    assert_rejected("crypto_aeskeyfrompassword_returns_key_not_string");
}

/// `chachaKeyFromPassword` returns an opaque `Key`, never a raw `String`; using
/// the derived value as a `String` is a compile-time type error.
#[test]
fn crypto_chachakeyfrompassword_returns_key_not_string() {
    assert_rejected("crypto_chachakeyfrompassword_returns_key_not_string");
}
