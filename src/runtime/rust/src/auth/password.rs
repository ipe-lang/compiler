//! The password boundary of `Ipe.Auth`: what a password is, what a stored hash
//! is, and the only place a password KDF runs.
//!
//! New hashes are Argon2id; bcrypt is read for existing rows and written only
//! for interop. Every KDF call takes a [`HashPermit`], so no caller can derive
//! without a share of the process-wide memory budget.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU32, Ordering};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::common_passwords::COMMON;
use crate::IpeError;
use crate::secret::Secret;

/// The fewest characters a new password may have.
pub(super) const PASSWORD_MIN_CHARS: usize = 15;
/// The most characters any password may have.
pub(super) const PASSWORD_MAX_CHARS: usize = 1024;
/// The most bytes read from an input before normalising it.
const PASSWORD_INPUT_MAX_BYTES: usize = 4 * 4 * PASSWORD_MAX_CHARS;
/// The most bytes bcrypt reads; a longer input would be silently truncated.
const BCRYPT_INPUT_MAX_BYTES: usize = 72;
/// The message for an input bcrypt cannot hash whole.
const BCRYPT_INPUT_REFUSED: &str = "a bcrypt password must be at most 72 bytes";

// ── Passwords ───────────────────────────────────────────────────────────────

/// Why an input is not an admissible password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PasswordRefusal {
    /// Over the byte or character ceiling.
    TooLong,
    /// Under the floor for the role asked of it.
    TooShort,
    /// On the common-password list.
    Common,
}

impl PasswordRefusal {
    /// The caller-facing error; its message never carries the input.
    pub(super) fn into_error(self) -> IpeError {
        IpeError::invalid_input(match self {
            Self::TooLong => format!("password must be at most {PASSWORD_MAX_CHARS} characters"),
            Self::TooShort => format!("password must be at least {PASSWORD_MIN_CHARS} characters"),
            Self::Common => "password is on the list of common passwords".to_owned(),
        })
    }
}

/// An input within the byte ceiling, as the caller typed it.
#[derive(Clone, Copy)]
struct RawPassword<'s>(&'s str);

impl<'s> RawPassword<'s> {
    fn parse(secret: &'s Secret) -> Result<Self, PasswordRefusal> {
        let text = secret.expose();
        if text.len() > PASSWORD_INPUT_MAX_BYTES {
            return Err(PasswordRefusal::TooLong);
        }
        Ok(Self(text))
    }
}

/// The NFC form of a password, wiped on drop when normalising had to copy it.
enum Normalized<'s> {
    Unchanged(&'s str),
    Composed(Zeroizing<String>),
}

/// A password that can be checked against a hash: NFC, 1 to
/// [`PASSWORD_MAX_CHARS`] characters.
pub(super) struct Password<'s>(Normalized<'s>);

fn nfc(text: &str) -> Cow<'_, str> {
    icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(text)
}

impl<'s> Password<'s> {
    fn parse(raw: RawPassword<'s>) -> Result<Self, PasswordRefusal> {
        Self::normalized_by(raw, nfc)
    }

    fn normalized_by(
        raw: RawPassword<'s>,
        normalize: impl FnOnce(&'s str) -> Cow<'s, str>,
    ) -> Result<Self, PasswordRefusal> {
        let text = match normalize(raw.0) {
            Cow::Borrowed(text) => Normalized::Unchanged(text),
            Cow::Owned(text) => Normalized::Composed(Zeroizing::new(text)),
        };
        let password = Self(text);
        match password.chars() {
            0 => Err(PasswordRefusal::TooShort),
            chars if chars > PASSWORD_MAX_CHARS => Err(PasswordRefusal::TooLong),
            _ => Ok(password),
        }
    }

    fn as_str(&self) -> &str {
        match &self.0 {
            Normalized::Unchanged(text) => text,
            Normalized::Composed(text) => text,
        }
    }

    fn chars(&self) -> usize {
        self.as_str().chars().take(PASSWORD_MAX_CHARS + 1).count()
    }
}

/// A password that may be set: [`PASSWORD_MIN_CHARS`] or more, and not common.
pub(super) struct NewPassword<'s>(Password<'s>);

impl<'s> NewPassword<'s> {
    fn parse(raw: RawPassword<'s>) -> Result<Self, PasswordRefusal> {
        let password = Password::parse(raw)?;
        if password.chars() < PASSWORD_MIN_CHARS {
            return Err(PasswordRefusal::TooShort);
        }
        let lowered = Zeroizing::new(password.as_str().to_lowercase());
        let folded = Zeroizing::new(nfc(&lowered).into_owned());
        if COMMON.binary_search(&folded.as_str()).is_ok() {
            return Err(PasswordRefusal::Common);
        }
        Ok(Self(password))
    }
}

/// An input bcrypt reads whole.
#[derive(Clone, Copy)]
pub(super) struct BcryptInput<'r>(&'r str);

impl<'r> BcryptInput<'r> {
    const fn parse(raw: RawPassword<'r>) -> Option<Self> {
        if raw.0.len() > BCRYPT_INPUT_MAX_BYTES {
            return None;
        }
        Some(Self(raw.0))
    }
}

// ── Stored hashes ───────────────────────────────────────────────────────────

const BCRYPT_COST_MIN: u32 = 4;
const BCRYPT_COST_MAX: u32 = 15;
/// The lowest cost the interop writer produces.
const BCRYPT_WRITE_COST_MIN: u32 = 10;
/// The cost every login's bcrypt work adds up to.
const BCRYPT_PARITY_COST: u32 = 12;

/// A bcrypt cost within 4 to 15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BcryptCost(u32);

impl BcryptCost {
    /// The cost of an existing hash, refused outside the range.
    fn of_hash(cost: u32) -> Option<Self> {
        (BCRYPT_COST_MIN..=BCRYPT_COST_MAX)
            .contains(&cost)
            .then_some(Self(cost))
    }

    /// The cost the interop writer uses for `requested`, clamped to 10 to 15.
    fn interop(requested: i64) -> Self {
        let clamped = requested.clamp(i64::from(BCRYPT_WRITE_COST_MIN), i64::from(BCRYPT_COST_MAX));
        Self(u32::try_from(clamped).unwrap_or(BCRYPT_PARITY_COST))
    }

    const fn get(self) -> u32 {
        self.0
    }
}

/// Why a stored string is not a hash this runtime derives against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StoredHashRefusal {
    TooLong,
    UnknownScheme,
    Argon2Variant,
    Version,
    Shape,
    Decimal,
    Memory,
    Passes,
    Lanes,
    Work,
    Base64,
    SaltLength,
    DigestLength,
    NotBcrypt,
    CostOverCeiling,
}

impl StoredHashRefusal {
    fn into_error(self) -> IpeError {
        let what = match self {
            Self::Memory | Self::Passes | Self::Lanes | Self::Work | Self::CostOverCeiling => {
                "auth.verifyPassword: stored hash cost exceeds the ceiling"
            }
            Self::TooLong
            | Self::UnknownScheme
            | Self::Argon2Variant
            | Self::Version
            | Self::Shape
            | Self::Decimal
            | Self::Base64
            | Self::SaltLength
            | Self::DigestLength
            | Self::NotBcrypt => {
                "auth.verifyPassword: stored hash is not an Argon2id or bcrypt hash"
            }
        };
        IpeError::invalid_input(what.to_owned())
    }
}

const BCRYPT_PREFIX_LEN: usize = 7;
const BCRYPT_SALT_CHARS: usize = 22;
const BCRYPT_BODY_CHARS: usize = 53;
const BCRYPT_SALT_BYTES: usize = 16;
const BCRYPT_DIGEST_BYTES: usize = 23;
/// bcrypt's own base64 alphabet, unpadded.
const BCRYPT_BASE64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::BCRYPT,
    base64::engine::general_purpose::NO_PAD,
);

/// A canonical bcrypt hash whose cost is within the ceiling.
#[derive(Debug, Clone, Copy)]
pub(super) struct BcryptHash<'a> {
    text: &'a str,
    #[cfg_attr(not(feature = "db"), allow(dead_code))] // only a login reads the cost
    cost: BcryptCost,
}

impl<'a> BcryptHash<'a> {
    fn parse(text: &'a str) -> Result<Self, StoredHashRefusal> {
        let refused = StoredHashRefusal::NotBcrypt;
        let (prefix, body) = text.split_at_checked(BCRYPT_PREFIX_LEN).ok_or(refused)?;
        let cost = match prefix.as_bytes() {
            [
                b'$',
                b'2',
                b'a' | b'b' | b'x' | b'y',
                b'$',
                tens,
                ones,
                b'$',
            ] if tens.is_ascii_digit() && ones.is_ascii_digit() => {
                u32::from(tens - b'0') * 10 + u32::from(ones - b'0')
            }
            _ => return Err(refused),
        };
        if cost > BCRYPT_COST_MAX {
            return Err(StoredHashRefusal::CostOverCeiling);
        }
        let cost = BcryptCost::of_hash(cost).ok_or(refused)?;
        if body.len() != BCRYPT_BODY_CHARS {
            return Err(refused);
        }
        let (salt, digest) = body.split_at_checked(BCRYPT_SALT_CHARS).ok_or(refused)?;
        let decodes_to = |part: &str, len: usize| {
            BCRYPT_BASE64
                .decode(part)
                .is_ok_and(|bytes| bytes.len() == len)
        };
        if !decodes_to(salt, BCRYPT_SALT_BYTES) || !decodes_to(digest, BCRYPT_DIGEST_BYTES) {
            return Err(refused);
        }
        Ok(Self { text, cost })
    }
}

const ARGON2_LANES_MAX: u32 = 4;
const ARGON2_PASSES_MAX: u32 = 8;
const ARGON2_MEMORY_MAX_KIB: u32 = 65_536;
/// Ceiling on memory times passes, the work one derivation does.
const ARGON2_WORK_MAX: u32 = 155_648;
const ARGON2_SALT_MIN: usize = 8;
const ARGON2_SALT_MAX: usize = 48;
const ARGON2_DIGEST_MIN: usize = 16;
const ARGON2_DIGEST_MAX: usize = 64;
/// Salt and digest lengths of the hashes this runtime writes.
const ARGON2_NEW_SALT_LEN: usize = 16;
const ARGON2_NEW_DIGEST_LEN: usize = 32;
/// The longest stored string parsed.
const STORED_HASH_MAX_BYTES: usize = 256;

/// Argon2id cost parameters within the ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Argon2Params {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

/// The parameters of every new hash.
const ARGON2_CURRENT: Argon2Params = Argon2Params {
    memory_kib: 19_456,
    passes: 2,
    lanes: 1,
};

impl Argon2Params {
    fn new(memory_kib: u32, passes: u32, lanes: u32) -> Result<Self, StoredHashRefusal> {
        if !(1..=ARGON2_LANES_MAX).contains(&lanes) {
            return Err(StoredHashRefusal::Lanes);
        }
        if !(1..=ARGON2_PASSES_MAX).contains(&passes) {
            return Err(StoredHashRefusal::Passes);
        }
        if !(lanes.saturating_mul(8)..=ARGON2_MEMORY_MAX_KIB).contains(&memory_kib) {
            return Err(StoredHashRefusal::Memory);
        }
        if memory_kib.saturating_mul(passes) > ARGON2_WORK_MAX {
            return Err(StoredHashRefusal::Work);
        }
        Ok(Self {
            memory_kib,
            passes,
            lanes,
        })
    }
}

/// A parsed `$argon2id$v=19$` hash.
#[derive(Debug, Clone)]
pub(super) struct Argon2idHash {
    params: Argon2Params,
    salt: Vec<u8>,
    digest: Vec<u8>,
}

/// An unsigned decimal with no sign and no leading zero.
fn decimal(text: &str) -> Result<u32, StoredHashRefusal> {
    let canonical = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'));
    if !canonical {
        return Err(StoredHashRefusal::Decimal);
    }
    text.bytes()
        .try_fold(0_u32, |total, digit| {
            total.checked_mul(10)?.checked_add(u32::from(digit - b'0'))
        })
        .ok_or(StoredHashRefusal::Decimal)
}

/// Canonical unpadded base64 of `min..=max` bytes.
fn argon2_field(
    text: &str,
    min: usize,
    max: usize,
    length: StoredHashRefusal,
) -> Result<Vec<u8>, StoredHashRefusal> {
    let bytes = STANDARD_NO_PAD
        .decode(text)
        .map_err(|_| StoredHashRefusal::Base64)?;
    if !(min..=max).contains(&bytes.len()) {
        return Err(length);
    }
    Ok(bytes)
}

impl Argon2idHash {
    fn parse(text: &str) -> Result<Self, StoredHashRefusal> {
        let rest = text
            .strip_prefix("$argon2id$")
            .ok_or(StoredHashRefusal::Argon2Variant)?;
        let mut parts = rest.split('$');
        let (Some(version), Some(params), Some(salt), Some(digest), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(StoredHashRefusal::Shape);
        };
        if version != "v=19" {
            return Err(StoredHashRefusal::Version);
        }
        let mut fields = params.split(',');
        let mut field = |name: &str| {
            fields
                .next()
                .and_then(|f| f.strip_prefix(name))
                .ok_or(StoredHashRefusal::Shape)
        };
        let memory = field("m=")?;
        let passes = field("t=")?;
        let lanes = field("p=")?;
        if fields.next().is_some() {
            return Err(StoredHashRefusal::Shape);
        }
        Ok(Self {
            params: Argon2Params::new(decimal(memory)?, decimal(passes)?, decimal(lanes)?)?,
            salt: argon2_field(
                salt,
                ARGON2_SALT_MIN,
                ARGON2_SALT_MAX,
                StoredHashRefusal::SaltLength,
            )?,
            digest: argon2_field(
                digest,
                ARGON2_DIGEST_MIN,
                ARGON2_DIGEST_MAX,
                StoredHashRefusal::DigestLength,
            )?,
        })
    }

    /// The only writer of the stored form.
    fn encode(&self) -> String {
        let Argon2Params {
            memory_kib,
            passes,
            lanes,
        } = self.params;
        format!(
            "$argon2id$v=19$m={memory_kib},t={passes},p={lanes}${}${}",
            STANDARD_NO_PAD.encode(&self.salt),
            STANDARD_NO_PAD.encode(&self.digest),
        )
    }
}

/// A stored hash of either scheme.
#[derive(Debug)]
pub(super) enum StoredHash<'a> {
    Argon2id(Argon2idHash),
    Bcrypt(BcryptHash<'a>),
}

impl<'a> StoredHash<'a> {
    fn parse(text: &'a str) -> Result<Self, StoredHashRefusal> {
        if text.len() > STORED_HASH_MAX_BYTES {
            return Err(StoredHashRefusal::TooLong);
        }
        if text.starts_with("$argon2") {
            Argon2idHash::parse(text).map(Self::Argon2id)
        } else if text.starts_with("$2") {
            BcryptHash::parse(text).map(Self::Bcrypt)
        } else {
            Err(StoredHashRefusal::UnknownScheme)
        }
    }
}

// ── Memory budget ───────────────────────────────────────────────────────────

/// Memory all derivations in flight may hold together.
const HASH_BUDGET_KIB: u32 = 4 * ARGON2_CURRENT.memory_kib;

/// The process-wide budget.
pub(super) static HASH_BUDGET: HashBudget = HashBudget::new(HASH_BUDGET_KIB);

/// A ceiling on derivation memory that refuses instead of queueing.
pub(super) struct HashBudget {
    used: AtomicU32,
    limit: u32,
}

impl HashBudget {
    const fn new(limit: u32) -> Self {
        Self {
            used: AtomicU32::new(0),
            limit,
        }
    }

    /// Takes a share covering `memory_kib`, and never less than a current
    /// derivation's.
    pub(super) fn try_charge(&'static self, memory_kib: u32) -> Result<HashPermit, IpeError> {
        let kib = memory_kib.max(ARGON2_CURRENT.memory_kib);
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(kib).filter(|total| *total <= self.limit)
            })
            .map_err(|_| IpeError::unavailable("password hashing is at capacity".to_owned()))?;
        Ok(HashPermit { budget: self, kib })
    }

    /// Takes the share of one current derivation.
    pub(super) fn try_charge_current(&'static self) -> Result<HashPermit, IpeError> {
        self.try_charge(ARGON2_CURRENT.memory_kib)
    }
}

/// A held share of the budget, returned on drop.
#[must_use]
pub(super) struct HashPermit {
    budget: &'static HashBudget,
    kib: u32,
}

impl Drop for HashPermit {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.kib, Ordering::AcqRel);
    }
}

// ── Derivations ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
enum HashFailure {
    Entropy,
    Kdf,
}

impl HashFailure {
    fn into_error(self) -> IpeError {
        match self {
            Self::Entropy => {
                IpeError::unavailable("auth: no entropy to salt a password hash".to_owned())
            }
            Self::Kdf => IpeError::unexpected("auth: password hashing failed".to_owned()),
        }
    }
}

fn argon2_digest(
    permit: &HashPermit,
    input: &[u8],
    params: Argon2Params,
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), HashFailure> {
    if params.memory_kib > permit.kib {
        return Err(HashFailure::Kdf);
    }
    let cost = Params::new(
        params.memory_kib,
        params.passes,
        params.lanes,
        Some(out.len()),
    )
    .map_err(|_| HashFailure::Kdf)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, cost)
        .hash_password_into(input, salt, out)
        .map_err(|_| HashFailure::Kdf)
}

fn bcrypt_matches(_permit: &HashPermit, input: BcryptInput<'_>, row: &BcryptHash<'_>) -> bool {
    bcrypt::verify(input.0, row.text).unwrap_or(false)
}

fn bcrypt_write(
    _permit: &HashPermit,
    input: BcryptInput<'_>,
    cost: BcryptCost,
) -> Result<String, HashFailure> {
    bcrypt::hash(input.0, cost.get()).map_err(|_| HashFailure::Kdf)
}

fn argon2_matches(permit: &HashPermit, input: &[u8], row: &Argon2idHash) -> bool {
    let mut derived = Zeroizing::new([0_u8; ARGON2_DIGEST_MAX]);
    let Some(out) = derived.get_mut(..row.digest.len()) else {
        return false;
    };
    argon2_digest(permit, input, row.params, &row.salt, out).is_ok()
        && bool::from(out.ct_eq(&row.digest))
}

fn argon2_new_hash(permit: &HashPermit, input: &str) -> Result<String, HashFailure> {
    let mut salt = [0_u8; ARGON2_NEW_SALT_LEN];
    crate::entropy::fill_entropy(&mut salt).map_err(|_| HashFailure::Entropy)?;
    let mut digest = vec![0_u8; ARGON2_NEW_DIGEST_LEN];
    argon2_digest(permit, input.as_bytes(), ARGON2_CURRENT, &salt, &mut digest)?;
    Ok(Argon2idHash {
        params: ARGON2_CURRENT,
        salt: salt.to_vec(),
        digest,
    }
    .encode())
}

// ── Login and registration ──────────────────────────────────────────────────

#[cfg(feature = "db")]
pub(super) use login::{LoginVerdict, hash_new_password, join_permitted, login_job};

/// What only the DB flows do.
#[cfg(feature = "db")]
mod login {
    use super::*;
    use std::ops::Range;

    /// What a decoy derivation hashes in place of an input it must not read.
    const DECOY_INPUT: &str = "ipe-login-timing-defence";
    const DECOY_BCRYPT_INPUT: BcryptInput<'static> = BcryptInput(DECOY_INPUT);

    /// Why a row cannot take part in a login.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum LoginHashRefusal {
        Stored(StoredHashRefusal),
        /// An Argon2id row at parameters this runtime does not write.
        NotCurrent,
    }

    /// A row a login derives against: current Argon2id, or legacy bcrypt.
    #[derive(Debug)]
    enum LoginHash<'a> {
        Current(Argon2idHash),
        Legacy(BcryptHash<'a>),
    }

    impl<'a> LoginHash<'a> {
        fn parse(text: &'a str) -> Result<Self, LoginHashRefusal> {
            match StoredHash::parse(text).map_err(LoginHashRefusal::Stored)? {
                StoredHash::Bcrypt(row) => Ok(Self::Legacy(row)),
                StoredHash::Argon2id(row) => {
                    let current = row.params == ARGON2_CURRENT
                        && row.salt.len() == ARGON2_NEW_SALT_LEN
                        && row.digest.len() == ARGON2_NEW_DIGEST_LEN;
                    if current {
                        Ok(Self::Current(row))
                    } else {
                        Err(LoginHashRefusal::NotCurrent)
                    }
                }
            }
        }
    }

    /// What a login derives against when no current row is there to read.
    fn decoy_row() -> Argon2idHash {
        Argon2idHash {
            params: ARGON2_CURRENT,
            salt: b"ipeDecoySaltV001".to_vec(),
            digest: vec![0; ARGON2_NEW_DIGEST_LEN],
        }
    }

    /// Runs `f` on the blocking pool; `permit` is held until `f` returns, even when
    /// the awaiting future is dropped.
    pub(in super::super) async fn join_permitted<T: Send + 'static>(
        role: &'static str,
        permit: HashPermit,
        f: impl FnOnce(&HashPermit) -> T + Send + 'static,
    ) -> Result<T, crate::threads::BlockingFailure> {
        crate::threads::join_blocking(role, move || f(&permit)).await
    }

    /// The derivations a login makes, so a test can count them.
    trait Kdfs {
        fn argon2id(&mut self, input: &[u8], row: &Argon2idHash) -> bool;
        fn bcrypt(&mut self, input: BcryptInput<'_>, row: &BcryptHash<'_>) -> bool;
    }

    struct PermittedKdfs<'p>(&'p HashPermit);

    impl Kdfs for PermittedKdfs<'_> {
        fn argon2id(&mut self, input: &[u8], row: &Argon2idHash) -> bool {
            argon2_matches(self.0, input, row)
        }

        fn bcrypt(&mut self, input: BcryptInput<'_>, row: &BcryptHash<'_>) -> bool {
            bcrypt_matches(self.0, input, row)
        }
    }

    /// The bcrypt work a login did, and so what it still owes to reach the work of
    /// one cost-12 derivation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum BcryptPlan {
        /// One decoy at the parity cost.
        Decoy,
        /// A row at `cost`, then one decoy at each cost from there to the parity.
        Row { cost: BcryptCost },
    }

    impl BcryptPlan {
        const fn padding(self) -> Range<u32> {
            match self {
                Self::Decoy => 0..0,
                Self::Row { cost } => cost.get()..BCRYPT_PARITY_COST,
            }
        }
    }

    /// The parity-cost decoy row.
    const DECOY_FALLBACK_HASH: &str =
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";

    const fn bcrypt_decoy(cost: u32) -> &'static str {
        match cost {
            4 => "$2b$04$ipeDecoySaltValue.....3sYwCvCt/F.t/KJwD86ir66cw/GWF12",
            5 => "$2b$05$ipeDecoySaltValue.....Gsx6uwzkTN1uBHxSMGPscsv.zMcucsK",
            6 => "$2b$06$ipeDecoySaltValue.....aResY9f8KgmHVpL2xbRzITmZedzf4wu",
            7 => "$2b$07$ipeDecoySaltValue.....mqVC8BjTc5Sj2L81eXej8d13J.tDQAO",
            8 => "$2b$08$ipeDecoySaltValue.....gOEoIB.EuTCycfWhVEVwK5ivdq2wsGy",
            9 => "$2b$09$ipeDecoySaltValue.....4XLy1YcWzO1xde7s4ydbXguByz0tG16",
            10 => "$2b$10$ipeDecoySaltValue.....lsGRE8qepf0FfXktOdx965snvxSRqiK",
            11 => "$2b$11$ipeDecoySaltValue.....rj7aUJZR6OKYwGuAolSNdmRtq1ZsEDO",
            _ => DECOY_FALLBACK_HASH,
        }
    }

    fn run_bcrypt_decoy(kdfs: &mut impl Kdfs, cost: u32) {
        if let Ok(row) = BcryptHash::parse(bcrypt_decoy(cost)) {
            let _ = kdfs.bcrypt(DECOY_BCRYPT_INPUT, &row);
        }
    }

    enum LoginOutcome<'s> {
        Refused,
        Admitted,
        /// Admitted against a legacy row, which is due a current hash.
        Migrate(Password<'s>),
    }

    /// One Argon2id derivation and cost-12 bcrypt work on every path, whether the
    /// row is current, legacy, absent or unusable.
    fn run_login<'s>(
        secret: &'s Secret,
        stored: Option<&str>,
        kdfs: &mut impl Kdfs,
    ) -> (LoginOutcome<'s>, BcryptPlan) {
        let parsed = RawPassword::parse(secret)
            .and_then(|raw| Password::parse(raw).map(|password| (raw, password)));
        let Ok((raw, password)) = parsed else {
            let _ = kdfs.argon2id(DECOY_INPUT.as_bytes(), &decoy_row());
            run_bcrypt_decoy(kdfs, BCRYPT_PARITY_COST);
            return (LoginOutcome::Refused, BcryptPlan::Decoy);
        };
        let candidate = password.as_str().as_bytes();
        match stored.map(LoginHash::parse) {
            None | Some(Err(_)) => {
                let _ = kdfs.argon2id(candidate, &decoy_row());
                run_bcrypt_decoy(kdfs, BCRYPT_PARITY_COST);
                (LoginOutcome::Refused, BcryptPlan::Decoy)
            }
            Some(Ok(LoginHash::Current(row))) => {
                let matched = kdfs.argon2id(candidate, &row);
                run_bcrypt_decoy(kdfs, BCRYPT_PARITY_COST);
                let outcome = if matched {
                    LoginOutcome::Admitted
                } else {
                    LoginOutcome::Refused
                };
                (outcome, BcryptPlan::Decoy)
            }
            Some(Ok(LoginHash::Legacy(row))) => {
                let _ = kdfs.argon2id(candidate, &decoy_row());
                let Some(input) = BcryptInput::parse(raw) else {
                    run_bcrypt_decoy(kdfs, BCRYPT_PARITY_COST);
                    return (LoginOutcome::Refused, BcryptPlan::Decoy);
                };
                let matched = kdfs.bcrypt(input, &row);
                let plan = BcryptPlan::Row { cost: row.cost };
                for cost in plan.padding() {
                    run_bcrypt_decoy(kdfs, cost);
                }
                let outcome = if matched {
                    LoginOutcome::Migrate(password)
                } else {
                    LoginOutcome::Refused
                };
                (outcome, plan)
            }
        }
    }

    /// What a login decided.
    #[derive(Debug)]
    pub(in super::super) enum LoginVerdict {
        Refused,
        Admitted,
        /// Admitted; the legacy row should now hold this hash.
        Migrated(String),
    }

    /// Verifies a login and, for a legacy row, derives its replacement under the
    /// same permit.
    pub(in super::super) fn login_job(
        permit: &HashPermit,
        secret: &Secret,
        stored: Option<&str>,
    ) -> Result<LoginVerdict, IpeError> {
        let (outcome, _) = run_login(secret, stored, &mut PermittedKdfs(permit));
        match outcome {
            LoginOutcome::Refused => Ok(LoginVerdict::Refused),
            LoginOutcome::Admitted => Ok(LoginVerdict::Admitted),
            LoginOutcome::Migrate(password) => argon2_new_hash(permit, password.as_str())
                .map(LoginVerdict::Migrated)
                .map_err(HashFailure::into_error),
        }
    }

    /// The Argon2id hash of a new password, under a permit already held.
    pub(in super::super) fn hash_new_password(
        permit: &HashPermit,
        secret: &Secret,
    ) -> Result<String, IpeError> {
        let password = new_password(secret)?;
        argon2_new_hash(permit, password.0.as_str()).map_err(HashFailure::into_error)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::secret::secret_from_string;

        fn typed(text: &str) -> Secret {
            secret_from_string(text.to_owned())
        }

        /// Counts the derivations asked for, matching none or all of them.
        #[derive(Default)]
        struct Counting {
            matches: bool,
            argon2: Vec<Argon2Params>,
            bcrypt: Vec<u32>,
        }

        impl Kdfs for Counting {
            fn argon2id(&mut self, _input: &[u8], row: &Argon2idHash) -> bool {
                self.argon2.push(row.params);
                self.matches
            }

            fn bcrypt(&mut self, _input: BcryptInput<'_>, row: &BcryptHash<'_>) -> bool {
                self.bcrypt.push(row.cost.get());
                self.matches
            }
        }

        /// The bcrypt work, in cost-0 units.
        fn work(costs: &[u32]) -> u64 {
            costs.iter().map(|cost| 1_u64 << cost).sum()
        }

        fn login_work(secret: &Secret, stored: Option<&str>) -> Counting {
            let mut kdfs = Counting::default();
            let (outcome, _) = run_login(secret, stored, &mut kdfs);
            assert!(matches!(outcome, LoginOutcome::Refused));
            kdfs
        }

        #[test]
        fn every_login_path_does_the_same_derivations() {
            let current = decoy_row().encode();
            let long = "a".repeat(1025);
            let mut stored_rows: Vec<Option<String>> =
                vec![None, Some("junk".to_owned()), Some(current)];
            stored_rows.extend(
                (4..=11)
                    .chain([12])
                    .map(|cost| Some(bcrypt_decoy(cost).to_owned())),
            );
            for stored in &stored_rows {
                for password in ["correct horse battery staple", "", long.as_str()] {
                    let did = login_work(&typed(password), stored.as_deref());
                    assert_eq!(did.argon2, [ARGON2_CURRENT], "{stored:?}");
                    assert_eq!(work(&did.bcrypt), 1 << BCRYPT_PARITY_COST, "{stored:?}");
                }
            }
        }

        #[test]
        fn an_admitted_legacy_row_is_due_a_rewrite_and_a_current_one_is_not() {
            let secret = typed("hunter2!");
            let mut kdfs = Counting {
                matches: true,
                ..Counting::default()
            };
            let (outcome, plan) = run_login(&secret, Some(bcrypt_decoy(10)), &mut kdfs);
            assert!(matches!(outcome, LoginOutcome::Migrate(_)));
            assert_eq!(plan.padding(), 10..12);
            let (outcome, _) = run_login(&secret, Some(&decoy_row().encode()), &mut kdfs);
            assert!(matches!(outcome, LoginOutcome::Admitted));
        }

        #[test]
        fn the_decoys_are_hashes_at_their_costs() {
            for cost in 4..=12 {
                let row = BcryptHash::parse(bcrypt_decoy(cost));
                assert!(row.is_ok_and(|row| row.cost.get() == cost), "{cost}");
            }
            assert!(matches!(
                LoginHash::parse(&decoy_row().encode()),
                Ok(LoginHash::Current(_))
            ));
        }

        #[test]
        fn only_a_current_argon2id_row_takes_part_in_a_login() {
            let weaker = decoy_row().encode().replacen("t=2", "t=1", 1);
            assert_eq!(
                LoginHash::parse(&weaker).err(),
                Some(LoginHashRefusal::NotCurrent)
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_dropped_future_keeps_its_share_until_the_job_ends() {
            static BUDGET: HashBudget = HashBudget::new(ARGON2_CURRENT.memory_kib);
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let (started, running) = std::sync::mpsc::channel::<()>();
            let Ok(permit) = BUDGET.try_charge_current() else {
                #[allow(clippy::panic)] // test
                {
                    panic!("an empty budget")
                }
            };
            let job = join_permitted("test", permit, move |_| {
                let _ = started.send(());
                let _ = wait.recv();
            });
            let timed = tokio::time::timeout(std::time::Duration::from_millis(50), job).await;
            assert!(timed.is_err());
            assert!(running.recv().is_ok());
            assert!(BUDGET.try_charge_current().is_err());
            assert!(release.send(()).is_ok());
            for _ in 0..500 {
                if BUDGET.try_charge_current().is_ok() {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            #[allow(clippy::panic)] // test
            {
                panic!("the share was never returned")
            }
        }
    }
}

// ── Operations ──────────────────────────────────────────────────────────────

fn new_password(secret: &Secret) -> Result<NewPassword<'_>, IpeError> {
    RawPassword::parse(secret)
        .and_then(NewPassword::parse)
        .map_err(PasswordRefusal::into_error)
}

/// The policy verdict on a password that would be set; derives nothing.
pub(super) fn check_password(secret: &Secret) -> Result<(), IpeError> {
    new_password(secret).map(|_| ())
}

/// Hashes a new password with Argon2id.
pub(super) fn hash_password(
    budget: &'static HashBudget,
    secret: &Secret,
) -> Result<String, IpeError> {
    let password = new_password(secret)?;
    let permit = budget.try_charge_current()?;
    crate::threads::run_cpu_bound(|| argon2_new_hash(&permit, password.0.as_str()))
        .map_err(HashFailure::into_error)
}

/// Hashes a new password with bcrypt, over the bytes as typed, for a system
/// that reads only bcrypt.
pub(super) fn hash_password_bcrypt(
    budget: &'static HashBudget,
    secret: &Secret,
    cost: i64,
) -> Result<String, IpeError> {
    new_password(secret)?;
    let input = RawPassword::parse(secret)
        .map_err(PasswordRefusal::into_error)
        .and_then(|raw| {
            BcryptInput::parse(raw)
                .ok_or_else(|| IpeError::invalid_input(BCRYPT_INPUT_REFUSED.to_owned()))
        })?;
    let permit = budget.try_charge_current()?;
    crate::threads::run_cpu_bound(|| bcrypt_write(&permit, input, BcryptCost::interop(cost)))
        .map_err(HashFailure::into_error)
}

/// Whether the password matches the stored hash. A string that is not a hash
/// within the ceilings is an error, not a mismatch.
pub(super) fn verify_password(
    budget: &'static HashBudget,
    secret: &Secret,
    stored: &str,
) -> Result<bool, IpeError> {
    let hash = StoredHash::parse(stored).map_err(StoredHashRefusal::into_error)?;
    let raw = RawPassword::parse(secret).map_err(PasswordRefusal::into_error)?;
    match hash {
        StoredHash::Argon2id(row) => {
            // An empty password matches nothing a hash was written from.
            let password = match Password::parse(raw) {
                Ok(password) => password,
                Err(PasswordRefusal::TooShort) => return Ok(false),
                Err(refusal) => return Err(refusal.into_error()),
            };
            let permit = budget.try_charge(row.params.memory_kib)?;
            Ok(crate::threads::run_cpu_bound(|| {
                argon2_matches(&permit, password.as_str().as_bytes(), &row)
            }))
        }
        StoredHash::Bcrypt(row) => {
            let input = BcryptInput::parse(raw)
                .ok_or_else(|| IpeError::invalid_input(BCRYPT_INPUT_REFUSED.to_owned()))?;
            let permit = budget.try_charge_current()?;
            Ok(crate::threads::run_cpu_bound(|| {
                bcrypt_matches(&permit, input, &row)
            }))
        }
    }
}

/// A legacy bcrypt row for a test, at any cost bcrypt accepts.
#[cfg(test)]
pub(super) fn legacy_row(password: &str, cost: u32) -> Option<String> {
    bcrypt::hash(password, cost).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::secret_from_string;

    fn typed(text: &str) -> Secret {
        secret_from_string(text.to_owned())
    }

    fn current_row() -> String {
        Argon2idHash {
            params: ARGON2_CURRENT,
            salt: vec![1; ARGON2_NEW_SALT_LEN],
            digest: vec![0; ARGON2_NEW_DIGEST_LEN],
        }
        .encode()
    }

    #[test]
    fn a_written_hash_reads_back() {
        let written = current_row();
        let read = Argon2idHash::parse(&written).map(|row| row.encode());
        assert_eq!(read, Ok(written));
    }

    #[test]
    fn each_malformed_stored_hash_has_its_refusal() {
        use StoredHashRefusal as R;
        const SALT: &str = "c2FsdHNhbHRzYWx0c2FsdA";
        const DIGEST: &str = "AAAAAAAAAAAAAAAAAAAAAA";
        let row = |params: &str, salt: &str, digest: &str| {
            format!("$argon2id$v=19${params}${salt}${digest}")
        };
        let ok = "m=19456,t=2,p=1";
        let cases = [
            ("x".repeat(257), R::TooLong),
            ("plain".to_owned(), R::UnknownScheme),
            (
                format!("$argon2i$v=19${ok}${SALT}${DIGEST}"),
                R::Argon2Variant,
            ),
            (format!("$argon2id$v=16${ok}${SALT}${DIGEST}"), R::Version),
            (format!("$argon2id$v=19${ok}${SALT}"), R::Shape),
            (row("m=19456,t=2,p=1,x=1", SALT, DIGEST), R::Shape),
            (row("t=2,m=19456,p=1", SALT, DIGEST), R::Shape),
            (row("m=019456,t=2,p=1", SALT, DIGEST), R::Decimal),
            (row("m=+19456,t=2,p=1", SALT, DIGEST), R::Decimal),
            (row("m=4294967296,t=2,p=1", SALT, DIGEST), R::Decimal),
            (row("m=65537,t=1,p=1", SALT, DIGEST), R::Memory),
            (row("m=7,t=1,p=1", SALT, DIGEST), R::Memory),
            (row("m=19456,t=9,p=1", SALT, DIGEST), R::Passes),
            (row("m=19456,t=2,p=5", SALT, DIGEST), R::Lanes),
            (row("m=65536,t=3,p=1", SALT, DIGEST), R::Work),
            (row(ok, "c2FsdA==", DIGEST), R::Base64),
            (row(ok, "c2FsdA", DIGEST), R::SaltLength),
            (row(ok, SALT, "AAAA"), R::DigestLength),
            ("$2z$10$abc".to_owned(), R::NotBcrypt),
            (
                "$2b$16$ipeDecoySaltValue.....lsGRE8qepf0FfXktOdx965snvxSRqiK".to_owned(),
                R::CostOverCeiling,
            ),
        ];
        for (stored, expected) in cases {
            assert_eq!(StoredHash::parse(&stored).err(), Some(expected), "{stored}");
        }
    }

    #[test]
    fn an_over_long_input_is_refused_before_normalising() {
        let long = typed(&"a".repeat(PASSWORD_INPUT_MAX_BYTES + 1));
        assert_eq!(
            RawPassword::parse(&long).err(),
            Some(PasswordRefusal::TooLong)
        );
    }

    #[test]
    fn the_interop_cost_is_clamped() {
        for (asked, used) in [(i64::MIN, 10), (9, 10), (12, 12), (16, 15), (i64::MAX, 15)] {
            assert_eq!(BcryptCost::interop(asked).get(), used, "{asked}");
        }
    }

    #[test]
    fn a_full_budget_refuses_and_a_dropped_permit_frees_its_share() {
        static BUDGET: HashBudget = HashBudget::new(HASH_BUDGET_KIB);
        let held: Vec<_> = (0..4).map(|_| BUDGET.try_charge_current()).collect();
        assert!(held.iter().all(Result::is_ok));
        let secret = typed("correct horse battery staple");
        for refused in [
            hash_password(&BUDGET, &secret).map(|_| ()),
            verify_password(&BUDGET, &secret, &current_row()).map(|_| ()),
        ] {
            assert!(matches!(
                refused,
                Err(IpeError::Error(crate::IpeErrorKind::Unavailable, _))
            ));
        }
        drop(held);
        assert!(BUDGET.try_charge(ARGON2_MEMORY_MAX_KIB).is_ok());
    }

    #[test]
    fn a_large_row_takes_the_share_of_its_memory() {
        static BUDGET: HashBudget = HashBudget::new(HASH_BUDGET_KIB);
        let large = BUDGET.try_charge(ARGON2_MEMORY_MAX_KIB);
        assert!(large.is_ok());
        assert!(BUDGET.try_charge(ARGON2_MEMORY_MAX_KIB).is_err());
    }

    #[test]
    fn a_panicking_derivation_frees_its_share() {
        static BUDGET: HashBudget = HashBudget::new(ARGON2_CURRENT.memory_kib);
        let unwound = std::panic::catch_unwind(|| {
            let _permit = BUDGET.try_charge_current();
            std::panic::resume_unwind(Box::new("derivation"));
        });
        assert!(unwound.is_err());
        assert!(BUDGET.try_charge_current().is_ok());
    }
}
