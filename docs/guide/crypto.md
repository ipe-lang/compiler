# Cryptography

`Ipe.Crypto` is the cryptographic toolbox: hashes, HMAC, AEAD encryption, RSA
signatures, and secure randomness. Its distinguishing move is a typed `Key`: every
keyed operation requires one, so a plaintext message can never be mistaken for a
key at a call site — a whole class of misuse becomes a compile error rather than a
silent vulnerability.

## The mental model

Three knots.

- **Hashes take `Bytes` and return a `Digest`; keyed operations take a `Key`.**
  `sha256`, `sha512`, `sha1`, and `md5` are pure `Bytes -> Digest`
  fingerprints — deterministic, no key. Text enters as bytes through
  `Bytes.fromString`, so the encoding being hashed is always named. A `Digest`
  is opaque: read it with `digestToBytes` (32, 64, 20 or 16 raw bytes) or
  `digestToHex`; two digests compare equal in constant time, and digests of
  different algorithms never do. The HMAC message is `Bytes` too. Everything
  keyed — `hmacSha256`, the AEAD encrypt/decrypt pairs — requires a typed
  `Key`, not a bare `String`. You build a `Key` once, at the boundary, with
  `keyFromString` (or a password-derivation function); passing a message where a
  `Key` is expected does not type-check. Key/message role confusion is
  unrepresentable.
- **A MAC is a typed value; verify it in constant time.** `hmacSha256` returns a
  `Mac`, not a `String`. Render it with `macToHex` for storage; to check a stored
  or presented tag, parse it once with `macFromHex` (exactly 64 or 128 hex digits,
  `Nothing` otherwise) and pass the `Mac` to `verifyHmacSha256 key message mac`,
  which recomputes the tag and compares the raw bytes in constant time — never
  `==` on the hex. A normal equality check exits at the first differing byte, and
  that early exit leaks — through timing — how long a prefix matched, which is
  enough to forge a signature one byte at a time.
- **AEAD takes the nonce away and asks for the context; randomness is an effect.**
  `aesGcmEncrypt` and `chacha20Encrypt` take a `Key`, an `Aad` and the plaintext
  `Bytes`, and return a `Ciphertext`. Each call draws a fresh random nonce, which
  travels inside the `Ciphertext`, so no function takes a nonce and none can be
  reused by mistake. Because they draw entropy, as `randomBytes` and
  `randomToken` do, they are `Task Error _`: nondeterministic effects, sequenced
  like any other. Decryption draws nothing and returns a `Result`.

## A worked example: signing and verifying

The example under
[`examples/shapes/script/crypto-sign`](https://github.com/ipe-lang/compiler/blob/main/examples/shapes/script/crypto-sign/src/Main.ipe)
hashes a string, builds a signing key once, signs a message, and verifies both a
correct and a tampered signature.

The key is built at the boundary — `keyFromString` returns `Maybe Key`, so the
fallible parse happens once and everything downstream holds a real `Key`:

```ipe
import Ipe.Crypto as Crypto


signingKey =
    Crypto.keyFromString "s3cret-signing-key"
```

`sign` takes a `Key` (it cannot be called with a bare string), and `verify`
compares in constant time:

```ipe ipe:excerpt examples/shapes/script/crypto-sign/src/Main.ipe
sign : Key -> String -> String
sign key message =
    Crypto.macToHex (Crypto.hmacSha256 key (Bytes.fromString message))
```

```ipe ipe:excerpt examples/shapes/script/crypto-sign/src/Main.ipe
verify : Key -> String -> String -> Bool
verify key message presented =
    Crypto.constantTimeEqual (sign key message) presented
```

The hash in `main` names its input encoding and renders the digest:

```ipe ipe:excerpt examples/shapes/script/crypto-sign/src/Main.ipe
        Io.println ("sha256(hello): " ++ Crypto.digestToHex (Crypto.sha256 (Bytes.fromString "hello")))
```

Running it (`ipe dev run`) prints the hash, the signature, and the two verifications:

```text
sha256(hello): 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
signature: 2c69896ccfef8cf87755eab6f2d7525f23a4ea54455d196d952d3c64e6cbbeb9
verify (correct): accepted
verify (tampered): rejected
```

## Encrypting stored values

An `Aad` (associated data) is the context a value belongs to. It is authenticated
and not stored, and decryption succeeds only under the same bytes. Bind each
stored value to its place, here a format version, the column and the row id, so
that a ciphertext copied into another row or column does not open:

```ipe
import Ipe.Bytes as Bytes
import Ipe.Crypto as Crypto exposing (Aad, Key)
import Ipe.String as String
import Ipe.Task as Task


ssnBinding : String -> Aad
ssnBinding rowId =
    Crypto.aadFromBytes (Bytes.fromString ("v1:patient.ssn:" ++ rowId))


sealSsn : Key -> String -> String -> Task Error String
sealSsn key rowId ssn =
    Crypto.aesGcmEncrypt key (ssnBinding rowId) (Bytes.fromString ssn)
        |> Task.map (\sealed -> "v1:" ++ Bytes.toBase64 (Crypto.ciphertextToBytes sealed))


openSsn : Key -> String -> String -> Maybe String
openSsn key rowId stored =
    if String.startsWith "v1:" stored then
        case Bytes.fromBase64 (String.dropLeft 3 stored) of
            Just bytes ->
                case Crypto.ciphertextFromBytes bytes of
                    Just sealed ->
                        case Crypto.aesGcmDecrypt key (ssnBinding rowId) sealed of
                            Ok plaintext ->
                                Bytes.toString plaintext

                            Err _ ->
                                Nothing

                    Nothing ->
                        Nothing

            Nothing ->
                Nothing

    else
        Nothing
```

- **The key is exactly 32 bytes.** `aesKeyFromPassword` and
  `chachaKeyFromPassword` derive one; a key of another length is refused.
- **`ciphertextFromBytes` only checks the length** (at least 28 bytes: nonce and
  tag). Authenticity is decided by decryption, and a wrong key, a wrong `Aad` and
  an altered value give the same `Err`.
- **Encode the context unambiguously.** Two different contexts must never produce
  the same bytes. The empty `Aad` binds the value to nothing.
- **Rotate keys.** Nonces are random, so one key should seal no more than about
  2^32 values. A version prefix such as `v1:` in the stored text names the key
  and format to open with.

## Verifying an RSA signature

`verifyRsaSha256` takes a `PublicKey`, the signed `Bytes` and a `Signature`, so
none of the three can be passed for another. It checks an RSA PKCS#1 v1.5
SHA-256 signature, the kind `rsaSha256Sign` makes. That function returns base64,
so decode it before wrapping it with `signatureFromBytes`:

```ipe
import Ipe.Bytes as Bytes
import Ipe.Crypto as Crypto exposing (PublicKey)


signedBy : PublicKey -> String -> String -> Bool
signedBy key body signatureBase64 =
    case Bytes.fromBase64 signatureBase64 of
        Just raw ->
            Crypto.verifyRsaSha256 key (Bytes.fromString body) (Crypto.signatureFromBytes raw)

        Nothing ->
            False


checkWebhook : String -> String -> String -> Bool
checkWebhook publicKeyPem body signatureBase64 =
    case Crypto.publicKeyFromPem publicKeyPem of
        Ok key ->
            signedBy key body signatureBase64

        Err _ ->
            False
```

- **Parse the key once.** `publicKeyFromPem` and `publicKeyFromDer` accept only
  an RSA key of 2048 to 4096 bits and return an `Err` for anything else, so a
  program can refuse a bad key when it starts and pass the `PublicKey` around.
- **A hash you already have** goes to `verifyRsaPkcs1Digest`, with a `sha256` or
  `sha512` digest.
- **SHA-1 and MD5 cannot verify.** Two different messages with the same hash can
  be constructed for both, so a signature over such a digest does not say which
  message was signed. `verifyRsaPkcs1Digest` returns `False` for them.
- **A certificate's key is not trust in the certificate.**
  `publicKeyFromCertificate` reads the subject key and checks nothing else: not
  the certificate's signature, issuer, chain, validity dates, names or
  revocation. Anyone can make a certificate holding their own key, so use it
  only for a certificate you already trust, such as one pinned in your program.
- **Native targets only.** A browser build that names these functions is refused.

## One-time passwords (HOTP / TOTP)

`hmacSha1` exists for HOTP (RFC 4226), TOTP (RFC 6238) and legacy interop; for a
new design use `hmacSha256`. `macToBytes` gives the raw tag the truncation step
reads. The key is the shared secret as raw bytes (decode a base32 secret first),
at least 16 bytes long.

```ipe
import Ipe.Bitwise as Bitwise
import Ipe.Bytes as Bytes exposing (Bytes)
import Ipe.Crypto as Crypto exposing (Key)
import Ipe.List as List
import Ipe.Maybe as Maybe
import Ipe.String as String


hotp : Key -> Int -> Maybe String
hotp key counter =
    Bytes.fromList
        (List.map
            (\shift -> Bitwise.and 255 (Bitwise.shiftRightZfBy shift counter))
            [ 56, 48, 40, 32, 24, 16, 8, 0 ]
        )
        |> Maybe.map (\message -> sixDigits (Crypto.macToBytes (Crypto.hmacSha1 key message)))


sixDigits : Bytes -> String
sixDigits tag =
    let
        byteAt index =
            Maybe.withDefault 0 (Bytes.get index tag)

        offset =
            Bitwise.and 15 (byteAt 19)

        number =
            Bitwise.and 127 (byteAt offset)
                * 16777216
                + byteAt (offset + 1)
                * 65536
                + byteAt (offset + 2)
                * 256
                + byteAt (offset + 3)
    in
    String.padLeft 6 '0' (String.fromInt (modBy 1000000 number))


totp : Key -> Int -> Maybe String
totp key unixSeconds =
    hotp key (unixSeconds // 30)
```

When checking a presented code, compare it with `constantTimeEqual`, refuse a
counter or time step already used, and rate-limit attempts: six digits are
guessable without a limit.

## The why

The typed `Key` is [make invalid states unrepresentable][principles] pointed at a
security boundary: "encrypt this message with that message" is a real,
catastrophic bug in stringly-typed crypto APIs, and here it simply does not
type-check. The key material is opaque and never logged, so it cannot leak through
a stray debug line.

Forcing `constantTimeEqual` for MAC comparison rather than `==` is
[deny-by-default][principles] against a timing side channel: the safe compare is the
one the API hands you, and the leaky one (`==` on the raw bytes) is not even
reachable, because a `Mac` is opaque. Generating the AEAD nonce internally is the
same idea — the single most common way to catastrophically misuse AES-GCM (nonce
reuse) is removed by never letting the caller supply one. The required `Aad` and
the separate `Ciphertext` type close two more: a value cannot be sealed without
stating what it belongs to, and stored bytes, context and plaintext cannot trade
places in a call.

[principles]: https://github.com/ipe-lang/compiler/blob/main/PRINCIPLES.md

## References

- **Per-symbol reference:** `ipe doc Ipe.Crypto` — hashes, `Digest` with
  `digestToBytes` / `digestToHex`, `hmacSha256` /
  `hmacSha512` / `hmacSha1`, the AEAD pairs (`aesGcmEncrypt` / `aesGcmDecrypt`,
  `chacha20Encrypt` / `chacha20Decrypt`) with `aadFromBytes`,
  `ciphertextFromBytes` / `ciphertextToBytes`, `keyFromString` / `keyFromBytes`,
  `macToHex` / `macToBytes` / `macFromHex`, `verifyHmacSha256`, `constantTimeEqual`,
  `rsaSha256Sign`, `publicKeyFromPem` / `publicKeyFromDer` / `publicKeyFromCertificate`,
  `signatureFromBytes`, `verifyRsaSha256` / `verifyRsaPkcs1Digest`, and
  `randomBytes` / `randomToken`.
- **Sibling guides:** [Text encodings](encoding.md) — hex and base64 for rendering
  digests and ciphertext. [Bytes](bytes.md) — the raw octet type. [Tasks](task.md)
  — how the randomness effects are sequenced. [Network primitives](net.md) and the
  [HTTP client](http.md) — the boundaries where signed tokens travel.
