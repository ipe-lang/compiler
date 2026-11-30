//! The runtime's host hooks for the shared scratch primitive in `scratch_core`.
//!
//! `scratch_core` is the single scratch implementation, shared verbatim with
//! the compiler sandbox; this module supplies what differs per host: the
//! entropy source, the profile variable name, and the profile directory.

use super::scratch_core::EntropyUnavailable;

pub use super::home_core::{HomeDir, HomeRefusal};

/// The variable naming the current user's profile directory on Windows.
pub const PROFILE_VAR: &str = super::home_core::WINDOWS_HOME_VAR;

/// The variable a jail launcher sets to the roots it proved trusted on the host.
pub const JAIL_TRUSTED_ROOTS_VAR: &str = super::env_registry::data::JAIL_TRUSTED_ROOTS.name();

/// The group-write rule a trusted file location is judged under.
///
/// A development build keeps the owner's own group; every release build
/// also requires that group to be a user-private one.
pub const TRUST_POSTURE: super::scratch_core::GroupWritePosture = if cfg!(feature = "dev-posture") {
    super::scratch_core::GroupWritePosture::OwnGroup
} else {
    super::scratch_core::GroupWritePosture::PrivateGroup
};

/// A directory as a refusal shows it: scrubbed, capped and quoted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownDir(String);

impl ShownDir {
    /// `dir`, scrubbed of control characters and capped.
    #[must_use]
    pub(crate) fn of(dir: &std::path::Path) -> Self {
        Self(super::error::shown_path(&dir.display().to_string()))
    }
}

impl std::fmt::Display for ShownDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Prove `path` a trusted file location under [`TRUST_POSTURE`], the chain walk stopping at a root `attested` names.
///
/// A refused directory is held only as its [`ShownDir`].
///
/// # Errors
/// The [`FileLocationRefusal`](super::scratch_core::FileLocationRefusal)
/// naming the first condition that fails.
pub fn prove_file_location(
    path: &std::path::Path,
    attested: &super::scratch_core::JailAttestation,
) -> Result<
    super::scratch_core::TrustedFileLocation,
    super::scratch_core::FileLocationRefusal<ShownDir>,
> {
    super::scratch_core::TrustedFileLocation::prove_attested(path, TRUST_POSTURE, attested)
        .map_err(|refused| refused.map_dir(|dir| ShownDir::of(&dir)))
}

/// Fill `buf` from the runtime's one OS random source.
///
/// # Errors
/// [`EntropyUnavailable`] when the OS random source cannot be read.
pub fn fill_entropy(buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
    fill_with(super::entropy::fill_entropy, buf)
}

/// Fill `buf` through `fill`, naming a refusal as [`EntropyUnavailable`].
fn fill_with(
    fill: impl FnOnce(&mut [u8]) -> Result<(), super::entropy::EntropyError>,
    buf: &mut [u8],
) -> Result<(), EntropyUnavailable> {
    fill(buf).map_err(|e| EntropyUnavailable {
        detail: e.to_string(),
    })
}

/// The current user's profile directory, which off Unix must contain every scratch base.
///
/// # Errors
/// The [`HomeRefusal`] the profile variable earns.
#[cfg(not(unix))]
pub fn profile_dir() -> Result<HomeDir, HomeRefusal> {
    super::system::home_dir()
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    /// A refused draw surfaces as [`EntropyUnavailable`] naming the source.
    #[test]
    fn entropy_failure_maps() {
        let mut buf = [0_u8; 8];
        let refused = fill_with(|_| Err(super::super::entropy::EntropyError), &mut buf);
        assert_eq!(
            refused.map_err(|e| e.detail),
            Err("the OS random source is unavailable".to_owned())
        );
        assert!(fill_entropy(&mut buf).is_ok(), "the test host has entropy");
    }
}
