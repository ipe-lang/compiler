#![forbid(unsafe_code)]
//! `ipe_db` — the salsa incremental-compilation database.
//!
//! Decision record: `docs/adr/0007-build-incrementality-and-release-infra.md`.
//!
//! The earliest front-end stages sit behind memoized salsa queries:
//!
//! - **Inputs** (the parse-don't-validate boundary): [`SourceFile`] (module
//!   path + text, one per in-scope `.ipe` module) and [`SourceRoot`] (the
//!   in-scope file set — the design spec's `file_set()`).
//! - **Tracked queries**: [`parse`] (per-file AST, errors as values) and
//!   [`imports`] (per-file import list via the same string-scan the driver's
//!   topological sort uses).
//!
//! The canonicalisation tier (spec §5 row 2): [`resolve_imports`] (the
//! closed-enum module-resolution edge, AST-derived), [`canonicalize`]
//! (per-module name resolution), and [`module_interface`] (the export-surface
//! firewall — importers early-cut on dep body-only edits via salsa
//! backdating).
//!
//! INV-1 (no hidden inputs): no query in this crate names an ambient API (the
//! filesystem, the working directory, the environment, the process id,
//! standard input or the clock). The crate's `clippy.toml` bans those APIs,
//! and the `clippy_paths_resolve` module proves each ban fires. File reading
//! stays in the driver, which is where inputs are set. The inference queries
//! (`typecheck`, `infer_module_scoped`, `program_types`) read the solver step
//! budget and the scoped variable ceiling from the [`SolveLimits`] input,
//! which the database reads from `IPE_SOLVER_BUDGET` once, at construction,
//! and tests replace through [`IpeDatabase::set_solve_limits`]. One budget is
//! still read inside `ipe_types` on each inference: the `IPE_EXHAUST_BUDGET`
//! exhaustiveness budget, so a memoised result holds for the exhaustiveness
//! budget of the process that computed it.
//!
//! The solver step budget `P` has one meaning: the joint program's budget.
//! Each scoped module solve runs under the ceiling `P`, and the scoped
//! assembly is served only while the modules' steps sum to at most `P / 2`;
//! past either bound the joint solve decides under `P`, so every budget
//! refusal is the joint solve's. Work is at most `(n + 1) · P` for `n`
//! modules. A program whose joint solve spends more than twice its scoped
//! solves' sum, while that sum sits inside the band, is the one shape the
//! band does not route to the joint solve: a deliberate bound.
//!
//! The interning story is the plan's Option 3a: the database owns a
//! [`SharedInterner`] (`Arc<Mutex<ipe_intern::Interner>>`) shared with the
//! driver. Interning is **append-only** — symbols are never freed or
//! renumbered — so a memoized `Module` from an earlier revision always
//! resolves against the current interner. Symbol *numbering* depends on the
//! query-demand order; the one-shot `ipe` driver demands queries in a fixed
//! topological order against a cold database, so emitted bytes are identical
//! to the non-incremental pipeline (enforced by the golden-oracle suite).
//! Warm-db reuse in production (`ipe dev watch`, the LSP session) is covered by
//! the clean-vs-incremental parity gate
//! (`src/ipe-cli/tests/clean_vs_incremental_parity.rs`), which drives the
//! same [`sync_source_root`] + `compile_prepared` primitives `ipe dev watch`
//! calls and proves warm output byte-identical to a cold build across the
//! full golden corpus plus a dedicated identifier-adding edit sequence. The
//! LSP session never reaches emission (diagnostics-only), so the byte-level
//! hazard this gate guards does not apply to it.
//!
//! Append-only interning and input creation need a bound in a process that
//! outlives one build: such a process reaches its database only through
//! [`LongLivedDb`], which drops the whole generation (database, interner and
//! every handle into them) past [`LONG_LIVED_CEILING`] and rebuilds cold.

mod clippy_paths_resolve;
mod long_lived;
pub mod lsp_degraded;
mod metadata;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Re-exported so drivers and tests can name the trust tag and interface
/// type without a direct `ipe_canon` dependency.
pub use ipe_canon::{ModuleExports, ModuleOrigin};
use ipe_diagnostics::{Diagnostic, NameError, PackageSide};
use ipe_intern::{Interner, Symbol};
use ipe_syntax::Module;
use salsa::Setter as _;

pub use long_lived::{
    BuildConfigFields, Generation, GrowthCeiling, LONG_LIVED_CEILING, LongLivedDb, Synced,
};
pub use metadata::{ProgramMetadata, ProgramMetadataResult, program_metadata};

// ---------------------------------------------------------------------------
// The shared interner (Option 3a)
// ---------------------------------------------------------------------------

/// A database-owned, append-only interner shared between salsa queries and
/// the (non-salsa) driver stages that still take `&mut Interner`.
///
/// Cloning is cheap (an `Arc` bump) and every clone refers to the same
/// underlying table — symbol identity is preserved across the whole build.
#[derive(Clone, Default)]
pub struct SharedInterner(Arc<Mutex<Interner>>);

impl SharedInterner {
    /// A fresh, empty interner.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Lock the interner for use.
    ///
    /// Poison-safe: interning is append-only, so a panic mid-`intern` cannot
    /// leave the table in a logically-invalid state — recovering the guard
    /// from a poisoned mutex is sound (the same pattern the runtime uses for
    /// its poison-safe locks).
    pub fn lock(&self) -> MutexGuard<'_, Interner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The underlying `Arc<Mutex<Interner>>` handle.
    ///
    /// Exists alongside [`Self::lock`] for callers that need the Arc ITSELF
    /// rather than a guard — specifically `ipe::cache`'s on-disk lowered-IR
    /// tier, which installs this database's interner as
    /// the ambient `serde` context for `ipe_intern::Symbol`
    /// (`ipe_intern::SerdeInternerGuard::install`) around a
    /// `ipe_ir::Program` (de)serialize call. Cloning the `Arc` is cheap (a
    /// refcount bump); the underlying table is unaffected.
    #[must_use]
    pub const fn as_arc(&self) -> &Arc<Mutex<Interner>> {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------

/// The database trait tracked functions run against: salsa plus access to
/// the shared interner.
#[salsa::db]
pub trait Db: salsa::Database {
    /// The build-wide shared interner (see [`SharedInterner`]).
    fn interner(&self) -> &SharedInterner;
}

/// The concrete Ipê compiler database.
#[salsa::db]
#[derive(Clone)]
pub struct IpeDatabase {
    storage: salsa::Storage<Self>,
    interner: SharedInterner,
}

impl Default for IpeDatabase {
    fn default() -> Self {
        Self::new()
    }
}

impl IpeDatabase {
    /// A fresh (cold) database with a fresh interner.
    ///
    /// Its [`SolveLimits`] are the ones the environment names.
    #[must_use]
    pub fn new() -> Self {
        Self::with_storage(salsa::Storage::default())
    }

    /// A fresh database that forwards every salsa runtime event to
    /// `callback` — the observability hook the incrementality tests use to
    /// assert memo hits (`EventKind::WillExecute` absence/presence).
    #[must_use]
    pub fn with_event_callback(
        callback: Box<dyn Fn(salsa::Event) + Send + Sync + 'static>,
    ) -> Self {
        Self::with_storage(salsa::Storage::new(Some(callback)))
    }

    /// A database over `storage`, holding the environment's solve limits.
    fn with_storage(storage: salsa::Storage<Self>) -> Self {
        let db = Self {
            storage,
            interner: SharedInterner::new(),
        };
        SolveLimitsInput::new(&db, SolveLimits::from_env());
        PackageScopesInput::new(&db, PackageScopes::none());
        db
    }

    /// Replace the dependency modules every import is judged against.
    ///
    /// Setting an equal value leaves every memo valid.
    pub fn set_package_scopes(&mut self, scopes: PackageScopes) {
        match PackageScopesInput::try_get(self) {
            Some(input) if input.scopes(self) == &scopes => {}
            Some(input) => {
                let _previous = input.set_scopes(self).to(scopes);
            }
            None => {
                PackageScopesInput::new(self, scopes);
            }
        }
    }

    /// The dependency modules every import is judged against, when the database holds them.
    #[must_use]
    pub fn package_scopes(&self) -> Option<&PackageScopes> {
        PackageScopesInput::try_get(self).map(|input| input.scopes(self))
    }

    /// Replace the solve limits every inference query reads.
    ///
    /// A refused setting makes every program refuse with its diagnostic.
    pub fn set_solve_limits(&mut self, setting: SolveSetting) {
        match SolveLimitsInput::try_get(self) {
            Some(input) => {
                let _previous = input.set_setting(self).to(setting);
            }
            None => {
                SolveLimitsInput::new(self, setting);
            }
        }
    }
}

#[salsa::db]
impl salsa::Database for IpeDatabase {}

#[salsa::db]
impl Db for IpeDatabase {
    fn interner(&self) -> &SharedInterner {
        &self.interner
    }
}

// ---------------------------------------------------------------------------
// Inputs (the parse-don't-validate boundary; the driver sets these)
// ---------------------------------------------------------------------------

/// The ceilings every solve in a database runs under.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SolveLimits {
    /// The joint program's solver step budget, which is also each scoped
    /// module solve's ceiling.
    pub steps: ipe_types::SolverSteps,
    /// The variable id space of a scoped renumbering (a module's slice and
    /// the assembly); the joint solve's renumbering keeps the full solver
    /// space.
    pub var_ceiling: ipe_types::VarCeiling,
}

impl SolveLimits {
    /// The default step budget over the full solver-variable space.
    pub const DEFAULT: Self = Self {
        steps: ipe_types::SolverSteps::DEFAULT,
        var_ceiling: ipe_types::VarCeiling::SOLVER,
    };

    /// The limits the environment names, read once.
    ///
    /// # Errors
    /// [`ipe_types::SolverStepsError`] when the solver budget is `0` or not a
    /// whole number.
    pub fn from_env() -> SolveSetting {
        ipe_types::SolverSteps::from_env().map(|steps| Self {
            steps,
            ..Self::DEFAULT
        })
    }
}

/// A database's solve limits, or the refusal of a setting that names none.
pub type SolveSetting = Result<SolveLimits, ipe_types::SolverStepsError>;

/// The solve setting as a salsa input, so every inference memo depends on it.
#[salsa::input(singleton)]
struct SolveLimitsInput {
    setting: SolveSetting,
}

/// The solve limits, or the refusal every inference reports.
///
/// A database holding no limits is refused as a compiler bug, never solved
/// under a guessed budget.
fn solve_limits(db: &dyn Db) -> Result<SolveLimits, Diagnostic> {
    SolveLimitsInput::try_get(db).map_or_else(
        || {
            Err(Diagnostic::CompilerBug {
                where_: "ipe_db.solve_limits",
                detail: "the database holds no solve limits".to_owned(),
            })
        },
        |input| {
            input
                .setting(db)
                .map_err(ipe_types::SolverStepsError::into_diagnostic)
        },
    )
}

/// The declared dependency a module belongs to, by its manifest name.
///
/// Two modules belong to one dependency exactly when their names are equal:
/// a declared name is unique among a manifest's dependencies.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct DepPackage(Arc<str>);

impl DepPackage {
    /// The dependency declared under `name`.
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self(Arc::from(name))
    }

    /// The declared name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// Whether a dependency lists a module in its `exposedModules`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exposure {
    /// Listed: the project may import it.
    Exposed,
    /// Not listed: only the dependency's own modules may import it.
    Internal,
}

/// Whether the project's own manifest declares a dependency.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach {
    /// The project declares it: the project may import its exposed modules.
    Direct,
    /// Only another dependency declares it: the project may not import it.
    Transitive,
}

/// The dependencies a dependency's own manifest declares: the packages its
/// modules may import.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DepImports(Arc<BTreeSet<DepPackage>>);

impl DepImports {
    /// A dependency that declares no dependency.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// A dependency that declares exactly `packages`.
    #[must_use]
    pub fn new(packages: BTreeSet<DepPackage>) -> Self {
        Self(Arc::new(packages))
    }

    /// Whether the dependency declares `package`.
    #[must_use]
    pub fn contains(&self, package: &DepPackage) -> bool {
        self.0.contains(package)
    }
}

/// A dependency module's package, exposure, reach and declared edges.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DepScope {
    /// The dependency the module belongs to.
    pub package: DepPackage,
    /// Whether the dependency exposes the module.
    pub exposure: Exposure,
    /// Whether the project declares the dependency.
    pub reach: Reach,
    /// The dependencies the module's own package declares.
    pub imports: DepImports,
}

/// The package a module belongs to, the subject of the import rule.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PackageScope {
    /// The project's own `src/` and `tests/` modules.
    Project,
    /// A compiled-source stdlib module the driver injected.
    Stdlib,
    /// A driver-generated `Rust.*` FFI interface module.
    Foreign,
    /// A module of a declared dependency.
    Dependency(DepScope),
}

/// Every dependency module of a build, by module path.
///
/// A module this map does not name is the project's, the stdlib's or a
/// generated FFI interface's, by its [`ModuleOrigin`].
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PackageScopes(BTreeMap<Vec<String>, DepScope>);

impl PackageScopes {
    /// A build with no dependency module.
    #[must_use]
    pub const fn none() -> Self {
        Self(BTreeMap::new())
    }

    /// The dependency modules `modules` names.
    #[must_use]
    pub const fn new(modules: BTreeMap<Vec<String>, DepScope>) -> Self {
        Self(modules)
    }

    /// The dependency scope of the module at `path`, if it is a dependency's.
    #[must_use]
    pub fn get(&self, path: &[String]) -> Option<&DepScope> {
        self.0.get(path)
    }

    /// Whether the build holds no dependency module.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The dependency modules as a salsa input, so every import verdict depends
/// on them.
#[salsa::input(singleton)]
struct PackageScopesInput {
    #[returns(ref)]
    scopes: PackageScopes,
}

/// The package `file` belongs to.
///
/// # Errors
/// [`Diagnostic::CompilerBug`] when the database holds no dependency scopes,
/// or names a stdlib or FFI interface module as a dependency's.
pub fn package_scope(db: &dyn Db, file: SourceFile) -> Result<PackageScope, Diagnostic> {
    let scopes = PackageScopesInput::try_get(db).ok_or_else(|| Diagnostic::CompilerBug {
        where_: "ipe_db.package_scope",
        detail: "the database holds no dependency scopes".to_owned(),
    })?;
    let dep = scopes.scopes(db).get(file.module_path(db));
    match (*file.origin(db), dep) {
        (ModuleOrigin::User, None) => Ok(PackageScope::Project),
        (ModuleOrigin::User, Some(dep)) => Ok(PackageScope::Dependency(dep.clone())),
        (ModuleOrigin::EmbeddedStdlib, None) => Ok(PackageScope::Stdlib),
        (ModuleOrigin::FfiInterface, None) => Ok(PackageScope::Foreign),
        (ModuleOrigin::EmbeddedStdlib | ModuleOrigin::FfiInterface, Some(_)) => {
            Err(Diagnostic::CompilerBug {
                where_: "ipe_db.package_scope",
                detail: "a stdlib or FFI interface module is named as a dependency's".to_owned(),
            })
        }
    }
}

/// The side of an import a diagnostic names for `scope`.
fn package_side(scope: &PackageScope) -> PackageSide {
    match scope {
        PackageScope::Project => PackageSide::Project,
        PackageScope::Stdlib => PackageSide::Stdlib,
        PackageScope::Foreign => PackageSide::Foreign,
        PackageScope::Dependency(dep) => PackageSide::Dependency(dep.package.name().into()),
    }
}

/// Whether a module of `importer` may import the module `module` of `target`,
/// or the refusal naming why not.
///
/// Among the project, the stdlib and generated FFI interfaces every import
/// stands (a generated interface imports the project homes its bindings
/// name). A dependency imports its own modules, the stdlib, and the exposed
/// modules of the dependencies its own manifest declares; the project imports
/// only the exposed modules of the dependencies it declares; nothing else
/// imports a dependency.
#[must_use]
pub fn import_refusal(
    importer: &PackageScope,
    target: &PackageScope,
    module: &str,
) -> Option<NameError> {
    let outside = || NameError::ImportOutsidePackage {
        module: module.into(),
        importer: package_side(importer),
        target: package_side(target),
    };
    let internal = |to: &DepScope| NameError::DependencyModuleInternal {
        module: module.into(),
        package: to.package.name().into(),
    };
    match (importer, target) {
        (
            PackageScope::Project | PackageScope::Stdlib | PackageScope::Foreign,
            PackageScope::Project | PackageScope::Stdlib | PackageScope::Foreign,
        )
        | (PackageScope::Dependency(_), PackageScope::Stdlib)
        | (
            PackageScope::Project,
            PackageScope::Dependency(DepScope {
                exposure: Exposure::Exposed,
                reach: Reach::Direct,
                ..
            }),
        ) => None,
        (
            PackageScope::Project,
            PackageScope::Dependency(DepScope {
                reach: Reach::Transitive,
                ..
            }),
        ) => Some(outside()),
        (
            PackageScope::Project,
            PackageScope::Dependency(
                to @ DepScope {
                    exposure: Exposure::Internal,
                    reach: Reach::Direct,
                    ..
                },
            ),
        ) => Some(internal(to)),
        (PackageScope::Dependency(from), PackageScope::Dependency(to)) => {
            if from.package == to.package {
                None
            } else if from.imports.contains(&to.package) {
                match to.exposure {
                    Exposure::Exposed => None,
                    Exposure::Internal => Some(internal(to)),
                }
            } else {
                Some(outside())
            }
        }
        (PackageScope::Stdlib | PackageScope::Foreign, PackageScope::Dependency(_))
        | (PackageScope::Dependency(_), PackageScope::Project | PackageScope::Foreign) => {
            Some(outside())
        }
    }
}

/// The native FFI kernel modules' path prefix, outside every dependency.
const NATIVE_FFI_PREFIX: [&str; 2] = ["Ipe", "Ffi"];

/// The refusal of an import of `path` that resolves to no module of the
/// build, made by a module of `importer`: a dependency reaching a native FFI
/// kernel module (`Ipe.Ffi.*`) is refused; every other unresolved import is
/// left to canonicalisation (a kernel module, or IPE-N0020).
fn unresolved_import_refusal(importer: &PackageScope, path: &[String]) -> Option<NameError> {
    let native = path.len() >= NATIVE_FFI_PREFIX.len()
        && path
            .iter()
            .zip(NATIVE_FFI_PREFIX)
            .all(|(segment, prefix)| segment == prefix);
    match importer {
        PackageScope::Dependency(_) if native => Some(NameError::ImportOutsidePackage {
            module: path.join(".").into(),
            importer: package_side(importer),
            target: PackageSide::NativeFfi,
        }),
        PackageScope::Dependency(_)
        | PackageScope::Project
        | PackageScope::Stdlib
        | PackageScope::Foreign => None,
    }
}

/// One in-scope `.ipe` module: its module path (identity/diagnostic key) and
/// full UTF-8 source text (the real input).
#[salsa::input(debug)]
pub struct SourceFile {
    /// Module path segments, e.g. `["Std", "List"]`.
    #[returns(ref)]
    pub module_path: Vec<String>,
    /// Full source text.
    #[returns(ref)]
    pub text: String,
    /// The driver-vouched trust tag. `EmbeddedStdlib` is only ever
    /// set by the driver for module paths it injected from the compiler's own
    /// embed table — a user file squatting on `Ipe.Foo` arrives as `User` and
    /// stays IPE-N0025-rejected. Unforgeable from module text by construction:
    /// inputs are set exclusively at the driver boundary.
    pub origin: ModuleOrigin,
}

/// The in-scope file set — the design spec's `file_set()` input. Makes the
/// "ALL modules" quantifier an explicit input rather than an implicit walk.
#[salsa::input]
pub struct SourceRoot {
    /// Module path → source file, for every module in the build.
    #[returns(ref)]
    pub files: BTreeMap<Vec<String>, SourceFile>,
}

/// Driver-boundary helper: update `file`'s text only when the bytes changed.
///
/// Salsa dirties on every `set_*` regardless of value, so the
/// byte-equal-re-save no-op lives here, at the boundary. Returns `true` when
/// a set happened.
pub fn set_text_if_changed(db: &mut IpeDatabase, file: SourceFile, new_text: &str) -> bool {
    if file.text(db) == new_text {
        return false;
    }
    file.set_text(db).to(new_text.to_owned());
    true
}

// ---------------------------------------------------------------------------
// Tracked queries: parse + imports
// ---------------------------------------------------------------------------

/// The memoized result of parsing one module. Errors are **values** — a
/// query must be total, so a red parse yields `Err(diagnostic)` for every
/// downstream consumer instead of unwinding.
pub type ParseResult = Result<Arc<Module>, Diagnostic>;

/// Parse one module. Keyed on `file` — depends only on `text(self)` (plus
/// the append-only shared interner), so an edit to module B never re-parses
/// module A.
#[salsa::tracked]
pub fn parse(db: &dyn Db, file: SourceFile) -> ParseResult {
    let text = file.text(db);
    let mut interner = db.interner().lock();
    ipe_parse::parse_module(text, &mut interner).map(Arc::new)
}

/// The import list of one module, keyed on `file`'s text.
///
/// Backed by [`extract_imports_from_source`] — a token-level scan (real
/// lexer) whose edge set is a superset-or-equal of the AST's import edges,
/// which is what makes the driver's IPE-N0021 cycle gate sound.
/// Deliberately pre-parse rather than derived from [`parse`]: the topo sort
/// must still work on files whose parse would fail (a lex-failing file falls
/// back to the line scan for ordering only — it contributes no AST edges),
/// and deriving from the AST is an observable ordering change that belongs
/// behind the clean-vs-incremental parity gate.
#[salsa::tracked]
pub fn imports(db: &dyn Db, file: SourceFile) -> Arc<Vec<Vec<String>>> {
    Arc::new(extract_imports_from_source(file.text(db)))
}

// ---------------------------------------------------------------------------
// Tracked queries: resolve_imports + module_interface + canonicalize
// ---------------------------------------------------------------------------

/// Closed-enum result of resolving one `import` path against the file set.
///
/// `Ambiguous` (two files claiming one module path) is deliberately absent:
/// [`SourceRoot`]'s `files` map is a `BTreeMap` keyed by module path — the
/// same invariant the driver's source map enforces (its stdlib injection
/// skips pre-existing keys) — so a double claim is *unrepresentable* at the
/// input boundary, not merely checked here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ImportResolution {
    /// The import names an in-scope project module (user source or injected
    /// compiled-source stdlib).
    Resolved(SourceFile),
    /// Not in the file set: either a kernel module (canonicalisation resolves
    /// those against its built-in table) or a genuinely missing module
    /// (canonicalisation emits IPE-N0020).
    Unresolved,
}

/// Per-import resolutions in import-declaration order, or the module's parse
/// diagnostic (the resolution of an unparseable module is *unknown*, not
/// empty — parse-don't-validate).
pub type ImportResolutions = Result<Arc<Vec<(Vec<String>, ImportResolution)>>, Diagnostic>;

/// Resolve every `import` of `file` against the project file set.
///
/// Derived from the parsed AST, NOT the pre-parse string-scan [`imports`]
/// query — this query's consumer is [`canonicalize`], which iterates the
/// AST's import declarations, so the two must agree exactly. The string-scan
/// stays in service of the driver's topological sort only (recorded parity
/// choice, spec §3.4).
///
/// Reads the whole `files` field, so adding/removing/renaming ANY file
/// re-validates every module's resolutions (the set-vs-contents gate);
/// unchanged results backdate and cut dependents.
#[salsa::tracked]
pub fn resolve_imports(db: &dyn Db, root: SourceRoot, file: SourceFile) -> ImportResolutions {
    let module = parse(db, file).clone()?;
    let files = root.files(db);
    let importer = package_scope(db, file)?;
    let interner = db.interner().lock();
    let mut resolutions = Vec::with_capacity(module.imports.len());
    for import in &module.imports {
        let path = import
            .name
            .value
            .iter()
            .map(|&segment| {
                interner.resolve(segment).map(str::to_owned).ok_or_else(|| {
                    Diagnostic::CompilerBug {
                        where_: "ipe_db.resolve_imports",
                        detail: "parsed import path contains an unresolvable symbol".to_owned(),
                    }
                })
            })
            .collect::<Result<Vec<String>, Diagnostic>>()?;
        let refusal = match files.get(&path) {
            Some(dep) => import_refusal(&importer, &package_scope(db, *dep)?, &path.join(".")),
            None => unresolved_import_refusal(&importer, &path),
        };
        if let Some(msg) = refusal {
            return Err(Diagnostic::Name {
                span: import.name.span,
                msg,
            });
        }
        let resolution = files
            .get(&path)
            .map_or(ImportResolution::Unresolved, |dep| {
                ImportResolution::Resolved(*dep)
            });
        resolutions.push((path, resolution));
    }
    Ok(Arc::new(resolutions))
}

/// The output of canonicalising one module: the AST, exports and name index.
///
/// The name index is module-local: it is not part of the export surface, so
/// [`module_interface`] never carries it to an importer.
#[derive(Clone, PartialEq, Debug)]
pub struct CanonicalModule {
    /// The name-resolved module.
    pub module: ipe_canon::ast::Module,
    /// The module's cross-module-observable export surface.
    pub exports: ModuleExports,
    /// Every name occurrence the resolver resolved, by source span.
    pub names: ipe_canon::name_index::NameIndex,
}

/// The memoized result of canonicalising one module.
pub type CanonResult = Result<Arc<CanonicalModule>, Diagnostic>;

/// Canonicalise one module: `parse(self)` + `resolve_imports(self)` +
/// `module_interface(dep)` for each resolved dep.
///
/// Import cycles: the driver's topological sort rejects cycles (IPE-N0021)
/// before any `canonicalize` demand. That gate is sound because the topo
/// sort's edge set ([`extract_imports_from_source`], a token-level scan via
/// the real lexer) is a superset-or-equal of the AST import edges this query
/// walks — a scan that missed lexer-legal edges (`import\tB`,
/// `import {- c -} B`) would let a scan-invisible cycle reach salsa's
/// dependency-cycle panic on the production path. A *direct* demand on a
/// cyclic import graph (test/LSP misuse, bypassing the driver's gate) still
/// hits salsa's cycle panic — fail-loud, never a stale or fixpointed value.
#[salsa::tracked]
pub fn canonicalize(db: &dyn Db, root: SourceRoot, file: SourceFile) -> CanonResult {
    let parsed = parse(db, file).clone()?;
    // Demand every dep interface BEFORE taking the interner lock: a cold
    // demand recurses into `canonicalize(dep)`, which locks the
    // (non-reentrant) interner itself.
    let mut dep_interfaces: Vec<(Vec<String>, Arc<ModuleExports>)> = Vec::new();
    for (path, dep) in canon_dep_files(db, root, file)? {
        dep_interfaces.push((path, module_interface(db, root, dep).clone()?));
    }
    canonicalise_against(
        db,
        root,
        file,
        &dep_interfaces,
        |input, interner| {
            let (module, exports, names) = ipe_canon::canonicalise_module_indexed(
                input.module,
                input.expected_path,
                input.deps,
                input.catalog,
                input.origin,
                interner,
            )?;
            Ok(Arc::new(CanonicalModule {
                module,
                exports,
                names,
            }))
        },
        &parsed,
    )
}

/// The resolved dependencies whose interfaces canonicalising `file` reads, by import path.
///
/// Every resolved import in source order, then the driver-generated
/// `Rust.Ffi` forwarder module when `file` imports `Ipe.Ffi.Rust` without
/// importing `Rust.Ffi` itself.
fn canon_dep_files(
    db: &dyn Db,
    root: SourceRoot,
    file: SourceFile,
) -> Result<Vec<(Vec<String>, SourceFile)>, Diagnostic> {
    let resolutions = resolve_imports(db, root, file).clone()?;
    let importer = package_scope(db, file)?;
    let mut dep_files: Vec<(Vec<String>, SourceFile)> = Vec::new();
    // Track whether this module imports `Ipe.Ffi.Rust` — the taxonomy-native
    // native-binding qualifier. When it does, the resolver's
    // `canonicalise_asserted_call` rewrites `Rust.fn` calls to references in
    // the driver-generated `Rust.Ffi` forwarder module. Without an explicit
    // `import Rust.Ffi`, that module would be absent from `deps`, causing
    // IPE-N0038 despite a valid call, so its interface is injected when (a)
    // `Ipe.Ffi.Rust` is imported and (b) the driver generated the `Rust.Ffi`
    // module (it is present in `root.files`).
    let mut imports_ipe_ffi_rust = false;
    for (path, resolution) in resolutions.iter() {
        if let ImportResolution::Resolved(dep) = resolution {
            dep_files.push((path.clone(), *dep));
        }
        if path.as_slice() == ["Ipe", "Ffi", "Rust"] {
            imports_ipe_ffi_rust = true;
        }
    }
    // A dependency never reaches the forwarder: its `Ipe.Ffi.Rust` import is
    // refused in `resolve_imports`, and the injection is withheld here too.
    let injects_forwarder = match importer {
        PackageScope::Dependency(_) => false,
        PackageScope::Project | PackageScope::Stdlib | PackageScope::Foreign => {
            imports_ipe_ffi_rust
        }
    };
    if injects_forwarder {
        let files = root.files(db);
        let rust_ffi_path = vec!["Rust".to_owned(), "Ffi".to_owned()];
        if let Some(rust_ffi_file) = files.get(&rust_ffi_path) {
            // Only inject when not already explicitly imported — idempotent.
            let already_present = dep_files
                .iter()
                .any(|(p, _)| p.as_slice() == ["Rust", "Ffi"]);
            if !already_present {
                dep_files.push((rust_ffi_path, *rust_ffi_file));
            }
        }
    }
    // Every interface canonicalisation reads is judged again: an import the
    // rule refuses reaching here is a resolver defect, never a build.
    for (path, dep) in &dep_files {
        if import_refusal(&importer, &package_scope(db, *dep)?, &path.join(".")).is_some() {
            return Err(Diagnostic::CompilerBug {
                where_: "ipe_db.canon_dep_files",
                detail: format!(
                    "the interface of `{}` crosses a package boundary past the resolver",
                    path.join(".")
                ),
            });
        }
    }
    Ok(dep_files)
}

/// What one canonicalisation of a module reads, its paths interned.
struct CanonInput<'a> {
    /// The parsed module.
    module: &'a Module,
    /// The module path the driver expects the module to declare.
    expected_path: &'a [Symbol],
    /// Each dependency's interface, by interned module path.
    deps: &'a BTreeMap<Vec<Symbol>, &'a ModuleExports>,
    /// The importable-module catalog.
    catalog: &'a ipe_canon::ModuleCatalog,
    /// The trust origin of the module's source.
    origin: ipe_canon::ModuleOrigin,
}

/// Run `canonicalise` over `file` against `dep_interfaces`, under the interner lock.
///
/// One lock scope covers expected-path interning and canonicalisation, the
/// exact interning sequence every canonicalisation of a module produces (dep
/// paths were interned when each dep's own canonicalisation ran, so those
/// interns are lookups, not appends).
fn canonicalise_against<T>(
    db: &dyn Db,
    root: SourceRoot,
    file: SourceFile,
    dep_interfaces: &[(Vec<String>, Arc<ModuleExports>)],
    canonicalise: impl FnOnce(&CanonInput<'_>, &mut Interner) -> Result<T, Diagnostic>,
    parsed: &Module,
) -> Result<T, Diagnostic> {
    // The importable-module catalog: project files plus compiled-source stdlib
    // modules (the kernel paths are seeded by the catalog itself). Read only on
    // diagnostic paths (IPE-N0020 did-you-mean, IPE-N0034 for an unbound
    // qualifier). Strings only: interning module paths here (before their own
    // canonicalize runs) would perturb the build-wide symbol numbering the
    // byte-identity SEAL pins.
    let importer = package_scope(db, file)?;
    let judges_scope =
        PackageScopesInput::try_get(db).is_some_and(|input| !input.scopes(db).is_empty());
    let mut importable: Vec<Box<str>> = Vec::with_capacity(root.files(db).len());
    for (path, candidate) in root.files(db) {
        let dotted = path.join(".");
        // With no dependency module every import stands, so no scope is read.
        let refused = judges_scope
            && import_refusal(&importer, &package_scope(db, *candidate)?, &dotted).is_some();
        if !refused {
            importable.push(dotted.into_boxed_str());
        }
    }
    let catalog = ipe_canon::ModuleCatalog::new(
        importable.into_iter().chain(
            ipe_stdlib::COMPILED_STD_MODULES
                .iter()
                .map(|module| Box::<str>::from(module.dotted)),
        ),
    );
    let origin = file.origin(db);

    let mut interner = db.interner().lock();
    let expected_path: Vec<Symbol> = file
        .module_path(db)
        .iter()
        .map(|segment| interner.intern(segment))
        .collect::<Result<_, _>>()?;
    let mut deps: BTreeMap<Vec<Symbol>, &ModuleExports> = BTreeMap::new();
    for (path, interface) in dep_interfaces {
        let key: Vec<Symbol> = path
            .iter()
            .map(|segment| interner.intern(segment))
            .collect::<Result<_, _>>()?;
        deps.insert(key, interface.as_ref());
    }
    let input = CanonInput {
        module: parsed,
        expected_path: &expected_path,
        deps: &deps,
        catalog: &catalog,
        origin: *origin,
    };
    canonicalise(&input, &mut interner)
}

/// The cross-module interface of one module — its export surface, projected
/// out of [`canonicalize`].
///
/// This is the PRIMARY invalidation firewall: when a body-only edit re-runs
/// `canonicalize(A)` but the exports come out **equal**, salsa
/// backdates this query's memo and every importer's `canonicalize` stays
/// valid without re-executing. Deliberately a projection of `canonicalize`
/// rather than a second parse-only summarizer: one export-computation code
/// path can never drift from what canonicalisation actually injects
/// (correctness > efficiency).
///
/// Minimal-invalidation note: [`ModuleExports`] is span-free — every field is
/// keyed by `Symbol`, and exported alias bodies are span-free `TypeAnnotation`s
/// — so a span-only edit (reformatting, a comment) leaves the interface value
/// unchanged and does not re-canonicalise importers. Dependency tracking at
/// this seam is already minimal in both directions: no under-invalidation, and
/// no span-shift over-invalidation to erase.
#[salsa::tracked]
pub fn module_interface(
    db: &dyn Db,
    root: SourceRoot,
    file: SourceFile,
) -> Result<Arc<ModuleExports>, Diagnostic> {
    let canonical = canonicalize(db, root, file).clone()?;
    Ok(Arc::new(canonical.exports.clone()))
}

// ---------------------------------------------------------------------------
// Tracked queries: topo_order + linked_program + kernel_types
// ---------------------------------------------------------------------------

/// An import cycle detected during topological ordering.
///
/// `path` holds the dot-joined module names along the DFS path, ending with
/// the back-edge target (so the first and last entries name the same module
/// when the cycle closes on the DFS root).
#[derive(Clone, Debug)]
pub struct CycleError {
    /// The cycle, in DFS-discovery order (dot-joined module names).
    pub path: Vec<String>,
}

/// DFS stack frame: (`module_path`, `remaining_deps`, `dfs_path_for_cycle_report`).
type DfsFrame = (Vec<String>, Vec<Vec<String>>, Vec<String>);

/// Three-colour DFS node state.
#[derive(PartialEq)]
enum Color {
    White,
    Gray,
    Black,
}

/// Build a dependency-first topological order of `modules` (module paths),
/// given `imports_of(module_path)` returning the modules each source module
/// imports.
///
/// This is the SINGLE topo-sort algorithm: the driver's
/// `ipe::project::topological_order` delegates here (mapping its
/// `DiscoveredModule`s to paths and back), and the memoized [`topo_order`]
/// query calls it directly — one code path, so the two orders can never
/// drift.
///
/// Only modules whose path appears in `modules` are followed; stdlib /
/// kernel imports are silently ignored. The DFS starts from `entry_path`, so
/// the traversal (and therefore the dep-first prefix of the result) is
/// independent of the order of `modules`; modules NOT reachable from the
/// entry are then visited by the SAME DFS in `modules` order, so the whole
/// file set — reachable prefix and orphan suffix alike — is cycle-checked.
///
/// # Errors
/// Returns [`CycleError`] when an import cycle is detected ANYWHERE in the
/// file set, orphans included — this gate is what keeps a cyclic graph away
/// from the recursive `canonicalize` / `module_interface` demands (whose
/// direct misuse would hit salsa's dependency-cycle panic).
pub fn topological_order_paths<F>(
    modules: &[Vec<String>],
    entry_path: &[String],
    imports_of: F,
) -> Result<Vec<Vec<String>>, CycleError>
where
    F: Fn(&[String]) -> Vec<Vec<String>>,
{
    let module_set: BTreeSet<&[String]> = modules.iter().map(Vec::as_slice).collect();

    let mut color: BTreeMap<&[String], Color> = modules
        .iter()
        .map(|m| (m.as_slice(), Color::White))
        .collect();

    let mut result: Vec<Vec<String>> = Vec::new();

    // One stack-based 3-colour DFS, seeded from an arbitrary White root. Both
    // the entry seed and every orphan seed run THIS traversal, so a cycle is
    // detected identically whether or not it is reachable from the entry — the
    // whole file set is cycle-checked, matching the modules `linked_program`
    // will `canonicalize`.
    let dfs_from = |seed: &[String],
                    color: &mut BTreeMap<&[String], Color>,
                    result: &mut Vec<Vec<String>>|
     -> Result<(), CycleError> {
        // Explicit stack avoids recursion-stack overflow on deep dep graphs.
        let mut stack: Vec<DfsFrame> = Vec::new();
        let seed_deps = imports_of(seed)
            .into_iter()
            .filter(|d| module_set.contains(d.as_slice()))
            .collect();
        if let Some(color_seed) = color.get_mut(seed) {
            *color_seed = Color::Gray;
        }
        stack.push((seed.to_vec(), seed_deps, vec![seed.join(".")]));

        while let Some((node, mut deps, dfs_path)) = stack.pop() {
            if let Some(next_dep) = deps.pop() {
                match color.get(next_dep.as_slice()) {
                    Some(Color::Gray) => {
                        // Back edge → cycle. Build the cycle path from this
                        // node's ancestor path (owned here — the node was
                        // popped, not yet re-pushed).
                        let target = next_dep.join(".");
                        let mut cycle_path = dfs_path;
                        cycle_path.push(target);
                        return Err(CycleError { path: cycle_path });
                    }
                    Some(Color::Black) | None => {
                        // Black: already fully visited — skip.
                        // None: not in module_set (stdlib import) — skip;
                        // IPE-N0020 fires later if it's a real local dep that's
                        // missing. Re-push the current node with its remaining
                        // deps, reusing the ancestor path — no child frame needs
                        // a copy here.
                        stack.push((node, deps, dfs_path));
                    }
                    Some(Color::White) => {
                        // First visit — push with its deps. The child's ancestor
                        // path extends this node's, so it is the only copy taken;
                        // the current node is re-pushed with the original.
                        let sub_deps: Vec<Vec<String>> = imports_of(&next_dep)
                            .into_iter()
                            .filter(|d| module_set.contains(d.as_slice()))
                            .collect();
                        if let Some(c) = color.get_mut(next_dep.as_slice()) {
                            *c = Color::Gray;
                        }
                        let mut sub_path = dfs_path.clone();
                        sub_path.push(next_dep.join("."));
                        stack.push((node, deps, dfs_path));
                        stack.push((next_dep, sub_deps, sub_path));
                    }
                }
            } else {
                // All deps processed — mark node Black and record it.
                if let Some(c) = color.get_mut(node.as_slice()) {
                    *c = Color::Black;
                }
                result.push(node);
            }
        }
        Ok(())
    };

    // Seed from `entry_path` first so the reachable prefix (and therefore the
    // byte-identity SEAL against the driver's interning order) is independent
    // of the order of `modules`.
    dfs_from(entry_path, &mut color, &mut result)?;

    // Then seed the SAME cycle-detecting DFS from every module the entry never
    // reached (orphans), in `modules` order. A cycle among orphans surfaces as
    // `CycleError` exactly like a reachable one, so every module
    // `linked_program` canonicalises is cycle-checked — the recursive
    // `canonicalize` / `module_interface` demand can never hit salsa's
    // dependency-cycle panic.
    for m in modules {
        if matches!(color.get(m.as_slice()), Some(Color::White)) {
            dfs_from(m, &mut color, &mut result)?;
        }
    }

    Ok(result)
}

/// The memoized dep-first module order of the whole project, or the
/// IPE-N0021 import-cycle diagnostic.
pub type TopoOrderResult = Result<Arc<Vec<Vec<String>>>, Diagnostic>;

/// The project's dependency-first module order, rooted at `entry`.
///
/// Depends on `files(root)` plus [`imports`] of every file — so an edit that
/// does not change any module's import list backdates every import memo and
/// this order validates without re-sorting. Modules unreachable from the
/// entry are appended after the reachable prefix in sorted module-path order
/// (`SourceRoot.files` is a `BTreeMap`).
///
/// Cycle handling: returns the IPE-N0021 diagnostic as a **value**. This
/// query itself never recurses (the DFS is internal, `imports` is per-file),
/// so demanding it on a cyclic graph is safe — which is exactly why
/// [`linked_program`] routes through it BEFORE demanding any `canonicalize`.
#[salsa::tracked]
pub fn topo_order(db: &dyn Db, root: SourceRoot, entry: SourceFile) -> TopoOrderResult {
    let files = root.files(db);
    let module_paths: Vec<Vec<String>> = files.keys().cloned().collect();
    let entry_path = entry.module_path(db);
    topological_order_paths(&module_paths, entry_path, |path| {
        files
            .get(path)
            .map(|file| (**imports(db, *file)).clone())
            .unwrap_or_default()
    })
    .map(Arc::new)
    .map_err(|cycle| Diagnostic::Name {
        span: ipe_diagnostics::Span::DUMMY,
        msg: ipe_diagnostics::NameError::ImportCycle {
            path: cycle.path.into_iter().map(String::into_boxed_str).collect(),
        },
    })
}

/// The whole-program output of the canonicalisation tier: every module
/// canonicalised and merged (`ipe_canon::link`) into the single module the
/// back half (infer → lower → emit) consumes.
#[derive(Clone, PartialEq, Debug)]
pub struct LinkedProgram {
    /// The entry module's interned path (what `link` keyed the merge on).
    pub entry_name: Vec<Symbol>,
    /// The merged whole-program module.
    pub module: ipe_canon::ast::Module,
}

/// The memoized result of linking the whole program.
pub type LinkedProgramResult = Result<Arc<LinkedProgram>, Diagnostic>;

/// Assemble the per-module [`canonicalize`] results into the linked
/// whole-program module — the COARSE spine.
///
/// Deliberately coarse: any edit that re-canonicalises any module re-links
/// the world (link output value-equality still backdates dependents-to-be).
/// The point is the query **seam**: a per-module `typecheck` / `lower`
/// refinement replaces the consumer side of this query without the driver
/// changing shape, and the clean-vs-incremental parity gate guards that
/// refinement.
///
/// Demand order: modules are canonicalised in the [`topo_order`] dep-first
/// order, which on a cold database reproduces the driver's interning
/// sequence exactly (byte-identity SEAL). The cycle gate runs FIRST, so a
/// cyclic graph yields the IPE-N0021 diagnostic as a value — never salsa's
/// dependency-cycle panic — even on a direct demand.
#[salsa::tracked]
pub fn linked_program(db: &dyn Db, root: SourceRoot, entry: SourceFile) -> LinkedProgramResult {
    let order = topo_order(db, root, entry).clone()?;
    let files = root.files(db);
    let mut modules: Vec<ipe_canon::ast::Module> = Vec::with_capacity(order.len());
    for path in order.iter() {
        let Some(file) = files.get(path) else {
            // Unreachable by construction: `topo_order` only emits keys of
            // `files(root)`. Fail loud as a value, never panic.
            return Err(Diagnostic::CompilerBug {
                where_: "ipe_db.linked_program",
                detail: format!("topo order names unknown module {}", path.join(".")),
            });
        };
        let canonical = canonicalize(db, root, *file).clone()?;
        modules.push(canonical.module.clone());
    }

    // One lock scope for the entry-path interning (lookups — the entry's own
    // canonicalize already interned it) and the link pass (which only reads).
    let mut interner = db.interner().lock();
    let entry_name: Vec<Symbol> = entry
        .module_path(db)
        .iter()
        .map(|segment| interner.intern(segment))
        .collect::<Result<_, _>>()?;
    let module = ipe_canon::link::link(entry_name.clone(), modules, &interner)?;
    // Link was the guard's last consumer; release it before constructing the
    // return value (clippy::significant_drop_tightening).
    drop(interner);
    Ok(Arc::new(LinkedProgram { entry_name, module }))
}

/// The memoized kernel type-scheme table.
pub type KernelTypesResult = Result<Arc<ipe_types::KernelSchemeTable>, Diagnostic>;

/// The kernel type-scheme table: every wired [`ipe_kernels::StdlibKernel`],
/// schemed or explicitly unschemed, with the inference scheme constraint
/// generation applies at its call sites, materialized once per
/// database via [`ipe_types::kernel_type_table`] (the same code path
/// inference reads — no second scheme table to drift).
///
/// Keyed on `root` as the forward seam: when FFI package interfaces become
/// salsa inputs (the parked `ffi_package_interface(PackageId)` query), this
/// query unions them in per project and re-executes only when a package
/// interface changes. Today it reads no input at all, so it never re-executes
/// within a database revision history — a source edit does not re-derive the
/// table.
#[salsa::tracked]
pub fn kernel_types(db: &dyn Db, root: SourceRoot) -> KernelTypesResult {
    // `root` is deliberately unread today (see the doc above); silence the
    // unused-binding without changing the key shape.
    let _ = root;
    let mut interner = db.interner().lock();
    ipe_types::kernel_type_table(&mut interner).map(Arc::new)
}

// ---------------------------------------------------------------------------
// Tracked queries: typecheck + lower — the coarse per-program SEAM
// ---------------------------------------------------------------------------

/// Why [`typecheck`] produced no solved program.
///
/// A link refusal and a type-checker refusal are distinct stages: the link
/// diagnostic is [`linked_program`]'s own, carried verbatim, and is never
/// re-classified as a type-checker error (which must name its owning module).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TypecheckError {
    /// [`linked_program`] refused the program, so the type checker never ran.
    Link(Diagnostic),
    /// The type checker refused the linked program.
    Infer(ipe_types::InferError),
}

impl TypecheckError {
    /// The refusing diagnostic, whichever stage produced it.
    #[must_use]
    pub const fn diagnostic(&self) -> &Diagnostic {
        match self {
            Self::Link(diag) => diag,
            Self::Infer(err) => err.diagnostic(),
        }
    }
}

/// The memoized result of type-checking [`linked_program`]'s merge.
///
/// The error is why it was refused: the link diagnostic, or the type-checker
/// error sited at its owning module (see [`ipe_types::infer_attributed`]).
pub type TypecheckResult = Result<Arc<ipe_types::SolvedTypes>, TypecheckError>;

/// Type-check the linked whole-program module in one joint solve.
///
/// Keyed on `(root, entry)` over [`linked_program`], so an edit anywhere in
/// the reachable module graph re-runs it in full, and a repeat demand or a
/// byte-equal re-save executes nothing. One constraint graph spans every
/// module, and the post-solve passes (Boundary Scheme Promotion, the
/// field-access/record-update deferred-resolution fixpoint, routed-`Web.tea`
/// witness checks) run over that joint set.
///
/// This is the reference the scoped tier is measured against and the solve
/// [`program_types`] falls back to; every error a program reports comes from
/// here. Its solver variables carry the joint solve's raw numbering, so a
/// consumer of the typed program reads it through [`program_types`], which
/// serves it in canonical form.
#[salsa::tracked]
pub fn typecheck(db: &dyn Db, root: SourceRoot, entry: SourceFile) -> TypecheckResult {
    let linked = linked_program(db, root, entry)
        .clone()
        .map_err(TypecheckError::Link)?;
    let limits = solve_limits(db)
        .map_err(|refused| TypecheckError::Infer(ipe_types::InferError::unsited(refused)))?;
    let mut interner = db.interner().lock();
    ipe_types::infer_attributed_with_budget(&linked.module, &mut interner, limits.steps)
        .map(Arc::new)
        .map_err(TypecheckError::Infer)
}

/// The type-checker's results for ONE module — the per-module view the LSP
/// consumes.
///
/// Every map is the `(home, _)` run of the matching [`ipe_types::SolvedTypes`]
/// field of the module's canonical slice (see [`typecheck_module`]), with the
/// home dropped from the key.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ModuleTypes {
    /// Type of each top-level binding this module declares, keyed by bare name
    /// (the home is fixed to this module, so it drops out of the key).
    pub env: BTreeMap<Symbol, ipe_types::Ty>,
    /// Inferred type of each sub-expression region in this module, keyed by
    /// span.
    pub regions: BTreeMap<ipe_diagnostics::Span, ipe_types::Ty>,
    /// Contextually-expected type at each region in this module (the
    /// type-directed-completion sidecar), keyed by span.
    pub expected: BTreeMap<ipe_diagnostics::Span, ipe_types::Ty>,
    /// Super-type obligations of this module's typed bindings' generic
    /// variables, keyed by bare def name.
    pub bounds: BTreeMap<Symbol, BTreeMap<Symbol, ipe_types::TyBounds>>,
}

/// The memoized per-module result of [`typecheck_module`].
///
/// The module's types on success, or the joint solve's own refusal when the
/// module falls back to it.
pub type ModuleTypesResult = Result<Arc<ModuleTypes>, TypecheckError>;

/// The least second key component of a `(home, _)`-keyed solved map.
///
/// A range starting at `(home, least)` lands on the first entry of `home`'s
/// contiguous run.
trait LeastKey: Ord {
    /// The minimum value of the key type.
    fn least() -> Self;
}

impl LeastKey for Symbol {
    fn least() -> Self {
        Self::from_raw(0)
    }
}

impl LeastKey for ipe_diagnostics::Span {
    fn least() -> Self {
        Self::DUMMY
    }
}

/// The entries of one home's contiguous run in a `(home, _)`-keyed map.
fn home_run<'a, K: LeastKey, V>(
    map: &'a BTreeMap<(Vec<Symbol>, K), V>,
    home: &'a [Symbol],
) -> impl Iterator<Item = (&'a (Vec<Symbol>, K), &'a V)> + 'a {
    use std::ops::Bound;

    // A `BTreeMap` orders by the tuple, so one home's entries are contiguous:
    // range from the run's start and stop at the first key of another home.
    map.range((
        Bound::Included((home.to_vec(), K::least())),
        Bound::Unbounded,
    ))
    .take_while(move |((h, _), _)| h.as_slice() == home)
}

/// One home's run of a `(home, _)`-keyed map, keys kept whole.
fn home_slice<K: LeastKey + Clone, V: Clone>(
    map: &BTreeMap<(Vec<Symbol>, K), V>,
    home: &[Symbol],
) -> BTreeMap<(Vec<Symbol>, K), V> {
    home_run(map, home)
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// One home's run of a `(home, _)`-keyed map, keyed by the second component.
fn home_projection<K: LeastKey + Copy, V: Clone>(
    map: &BTreeMap<(Vec<Symbol>, K), V>,
    home: &[Symbol],
) -> BTreeMap<K, V> {
    home_run(map, home)
        .map(|((_, key), value)| (*key, value.clone()))
        .collect()
}

/// The [`ModuleTypes`] view of one module in a typed program.
///
/// Each map is the `(home, _)` run of the matching [`ipe_types::SolvedTypes`]
/// field, with the home dropped from the key.
#[must_use]
pub fn project_module_types(solved: &ipe_types::SolvedTypes, home: &[Symbol]) -> ModuleTypes {
    ModuleTypes {
        env: home_projection(&solved.env, home),
        regions: home_projection(&solved.regions, home),
        expected: home_projection(&solved.expected, home),
        bounds: home_projection(&solved.bounds, home),
    }
}

/// Every field of a typed program restricted to one module.
///
/// Keeps each `(home, _)` entry of all nine fields and each warning owned by
/// `home`, so the slice is the module's whole share of the program: nothing
/// dropped, nothing filled in. Entries of other homes are other modules'
/// shares of the joint solve and are left out. A scoped solve's output is
/// sliced by [`scoped_module_slice`] instead, which refuses a foreign entry
/// rather than dropping it.
#[must_use]
pub fn module_slice(solved: &ipe_types::SolvedTypes, home: &[Symbol]) -> ipe_types::SolvedTypes {
    let ipe_types::SolvedTypes {
        env,
        regions,
        expected,
        bounds,
        warnings,
        poly_var_map,
        untyped_type_params,
        msg_defaulted_vars,
        signature_wildcards,
    } = solved;
    ipe_types::SolvedTypes {
        env: home_slice(env, home),
        regions: home_slice(regions, home),
        expected: home_slice(expected, home),
        bounds: home_slice(bounds, home),
        warnings: warnings
            .iter()
            .filter(|warning| warning.home() == home)
            .cloned()
            .collect(),
        poly_var_map: home_slice(poly_var_map, home),
        untyped_type_params: home_slice(untyped_type_params, home),
        msg_defaulted_vars: home_slice(msg_defaulted_vars, home),
        signature_wildcards: home_slice(signature_wildcards, home),
    }
}

/// One module's slice of a typed program in per-module canonical form.
///
/// # Errors
/// [`ipe_types::CanonicalizeError::VarSpaceExhausted`] when the slice holds
/// more distinct solver variables than the solver space admits.
pub fn canonical_module_slice(
    solved: &ipe_types::SolvedTypes,
    home: &[Symbol],
) -> Result<ipe_types::CanonicalTypes, ipe_types::CanonicalizeError> {
    ipe_types::canonicalize(
        module_slice(solved, home),
        ipe_types::VarScope::PerHome,
        ipe_types::VarCeiling::SOLVER,
    )
}

/// One module's [`ModuleTypes`] read out of a whole typed program, in the
/// numbering the scoped tier serves.
///
/// # Errors
/// [`ipe_types::CanonicalizeError::VarSpaceExhausted`] as
/// [`canonical_module_slice`].
pub fn canonical_module_types(
    solved: &ipe_types::SolvedTypes,
    home: &[Symbol],
) -> Result<ModuleTypes, ipe_types::CanonicalizeError> {
    canonical_module_slice(solved, home).map(|slice| project_module_types(&slice, home))
}

/// Why a module, or a whole program, is served by the joint solve.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FallbackReason {
    /// The import graph is cyclic.
    Cycle,
    /// A module failed to canonicalize.
    CanonError,
    /// A module's imports failed to resolve.
    ResolveError,
    /// A module path could not be interned.
    InternError,
    /// A resolved dep has no closed typed interface.
    MissingInterface,
    /// The module's own interface is open: an importer can pin one of its
    /// residual variables.
    OpenInterface,
    /// The module's interface is closed, but its own solved facts read its
    /// importers' use sites.
    ImporterDependent,
    /// The module's scoped solve refused it.
    SolveError,
    /// The module's scoped solve ran past the solver step budget, or the
    /// budget setting names no ceiling.
    BudgetExceeded,
    /// The scoped solves together spent more than half the solver step
    /// budget, so the joint solve decides acceptance under the full budget.
    BudgetBand,
    /// A renumbering ran out of solver-variable ids below its ceiling.
    VarSpaceExhausted,
    /// Two slices claim one key, or a slice holds a key outside its own home.
    AssemblyConflict,
    /// A linked module has no slice in the assembly.
    IncompleteCover,
}

impl From<ipe_types::CanonicalizeError> for FallbackReason {
    fn from(err: ipe_types::CanonicalizeError) -> Self {
        match err {
            ipe_types::CanonicalizeError::VarSpaceExhausted => Self::VarSpaceExhausted,
        }
    }
}

/// One scoped solve's output restricted to its own home, refusing every entry
/// the solve should never have produced.
///
/// A scoped solve over `home` holds its own home's entries plus, in `env`
/// only, each dep interface value it was seeded with; those seeds are dropped,
/// since each dep's own slice serves them. Any other foreign entry means the
/// scoped solve and its dep interfaces disagree, so it is refused rather than
/// dropped.
///
/// # Errors
/// [`FallbackReason::AssemblyConflict`] when `env` holds a foreign key that is
/// not a value of the matching dep's interface, when any other keyed field
/// holds a foreign key, or when a warning is owned by another home.
pub fn scoped_module_slice(
    solved: &ipe_types::SolvedTypes,
    home: &[Symbol],
    deps: &BTreeMap<Vec<Symbol>, Arc<ipe_types::TypedInterface>>,
) -> Result<ipe_types::SolvedTypes, FallbackReason> {
    let ipe_types::SolvedTypes {
        env,
        regions,
        expected,
        bounds,
        warnings,
        poly_var_map,
        untyped_type_params,
        msg_defaulted_vars,
        signature_wildcards,
    } = solved;
    let mut own_env = BTreeMap::new();
    for ((key_home, name), ty) in env {
        if key_home == home {
            own_env.insert((key_home.clone(), *name), ty.clone());
        } else if !deps
            .get(key_home)
            .is_some_and(|interface| interface.values.contains_key(name))
        {
            return Err(FallbackReason::AssemblyConflict);
        }
    }
    if warnings.iter().any(|warning| warning.home() != home) {
        return Err(FallbackReason::AssemblyConflict);
    }
    Ok(ipe_types::SolvedTypes {
        env: own_env,
        regions: own_home_only(regions, home)?,
        expected: own_home_only(expected, home)?,
        bounds: own_home_only(bounds, home)?,
        warnings: warnings.clone(),
        poly_var_map: own_home_only(poly_var_map, home)?,
        untyped_type_params: own_home_only(untyped_type_params, home)?,
        msg_defaulted_vars: own_home_only(msg_defaulted_vars, home)?,
        signature_wildcards: own_home_only(signature_wildcards, home)?,
    })
}

/// A copy of a `(home, _)`-keyed map, refused when any key is of another home.
fn own_home_only<K: Clone, V: Clone>(
    map: &BTreeMap<(Vec<Symbol>, K), V>,
    home: &[Symbol],
) -> Result<BTreeMap<(Vec<Symbol>, K), V>, FallbackReason> {
    if map.keys().all(|(key_home, _)| key_home == home) {
        Ok(map.clone())
    } else {
        Err(FallbackReason::AssemblyConflict)
    }
}

/// The memoized outcome of one module's scoped solve: a per-module result, or
/// the reason only the joint solve is faithful for this module.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ScopedModuleTypes {
    /// The module's scoped solve is green, every dep interface is closed, and
    /// the module's own interface is closed.
    PerModule {
        /// The module's full slice of the typed program, in per-module
        /// canonical form.
        solved: Arc<ipe_types::CanonicalTypes>,
        /// The module's closed typed interface, for importers' scoped solves.
        interface: Arc<ipe_types::TypedInterface>,
        /// The solver steps the module's scoped solve spent.
        steps: u64,
    },
    /// The module's interface is closed, so its importers solve against it,
    /// but its own solved facts read its importers' use sites, so its own
    /// types come from the joint solve.
    InterfaceOnly {
        /// The module's closed typed interface, for importers' scoped solves.
        interface: Arc<ipe_types::TypedInterface>,
    },
    /// Only the joint solve is faithful for this module. A scoped result that
    /// could disagree with the joint solve is never served.
    WholeProgram(FallbackReason),
}

/// One module's scoped solve over its deps' typed interfaces.
///
/// Demands `typed_interface(dep)` for every resolved dep BEFORE running
/// [`ipe_types::infer_module`] over this module's own canonical AST: the
/// dependency-first generalization order is a salsa dependency EDGE, so the
/// invalidation firewall is structural. A dep body edit re-runs the dep's
/// scoped solve; when the dep's interface comes out equal, `typed_interface`
/// backdates and THIS query's memo stands without re-executing.
///
/// The solve runs under the [`SolveLimits`] step budget as its ceiling and
/// renumbers within its variable ceiling.
///
/// Total (never `Err`): every shortfall yields
/// [`ScopedModuleTypes::WholeProgram`] with its [`FallbackReason`]. The cycle
/// gate reuses [`topo_order`] with this module as the DFS root, so a cyclic
/// graph resolves as a value here and never reaches the recursive
/// `typed_interface` demand.
#[salsa::tracked]
pub fn infer_module_scoped(db: &dyn Db, root: SourceRoot, module: SourceFile) -> ScopedModuleTypes {
    if topo_order(db, root, module).is_err() {
        return ScopedModuleTypes::WholeProgram(FallbackReason::Cycle);
    }
    let Ok(canonical) = canonicalize(db, root, module) else {
        return ScopedModuleTypes::WholeProgram(FallbackReason::CanonError);
    };
    let Ok(resolutions) = resolve_imports(db, root, module) else {
        return ScopedModuleTypes::WholeProgram(FallbackReason::ResolveError);
    };
    let Ok(limits) = solve_limits(db) else {
        return ScopedModuleTypes::WholeProgram(FallbackReason::BudgetExceeded);
    };

    // Demand every dep interface BEFORE taking the interner lock: a cold
    // demand recurses into `infer_module_scoped(dep)`, which locks the
    // (non-reentrant) interner itself.
    let mut dep_interfaces: Vec<(Vec<String>, Arc<ipe_types::TypedInterface>)> = Vec::new();
    for (path, resolution) in resolutions.iter() {
        if let ImportResolution::Resolved(dep) = resolution {
            let Some(interface) = typed_interface(db, root, *dep) else {
                return ScopedModuleTypes::WholeProgram(FallbackReason::MissingInterface);
            };
            dep_interfaces.push((path.clone(), interface.clone()));
        }
    }

    let mut interner = db.interner().lock();
    let mut deps: BTreeMap<Vec<Symbol>, Arc<ipe_types::TypedInterface>> = BTreeMap::new();
    for (path, interface) in dep_interfaces {
        let Ok(key) = intern_module_path(&mut interner, &path) else {
            return ScopedModuleTypes::WholeProgram(FallbackReason::InternError);
        };
        deps.insert(key, interface);
    }
    let Ok(home) = intern_module_path(&mut interner, module.module_path(db)) else {
        return ScopedModuleTypes::WholeProgram(FallbackReason::InternError);
    };

    let inference = ipe_types::infer_module_with_budget(
        &canonical.module,
        &canonical.exports,
        &deps,
        &mut interner,
        limits.steps,
    );
    drop(interner);
    match inference {
        Ok(inference) => match inference.interface {
            ipe_types::InterfaceStatus::Closed(interface) => {
                scoped_module_slice(&inference.solved, &home, &deps)
                    .and_then(|slice| {
                        ipe_types::canonicalize(
                            slice,
                            ipe_types::VarScope::PerHome,
                            limits.var_ceiling,
                        )
                        .map_err(FallbackReason::from)
                    })
                    .map_or_else(ScopedModuleTypes::WholeProgram, |solved| {
                        ScopedModuleTypes::PerModule {
                            solved: Arc::new(solved),
                            interface: Arc::new(interface),
                            steps: inference.steps,
                        }
                    })
            }
            ipe_types::InterfaceStatus::ImporterDependent(interface) => {
                ScopedModuleTypes::InterfaceOnly {
                    interface: Arc::new(interface),
                }
            }
            ipe_types::InterfaceStatus::Open => {
                ScopedModuleTypes::WholeProgram(FallbackReason::OpenInterface)
            }
        },
        Err(err) if exceeds_step_budget(&err) => {
            ScopedModuleTypes::WholeProgram(FallbackReason::BudgetExceeded)
        }
        Err(_) => ScopedModuleTypes::WholeProgram(FallbackReason::SolveError),
    }
}

/// Whether a solve refusal is a step-budget exhaustion.
const fn exceeds_step_budget(err: &ipe_types::InferError) -> bool {
    matches!(
        err.diagnostic(),
        Diagnostic::Type {
            msg: ipe_diagnostics::TypeError::StepBudgetExceeded { .. },
            ..
        }
    )
}

/// Intern each segment of a module path.
fn intern_module_path(interner: &mut Interner, path: &[String]) -> Result<Vec<Symbol>, Diagnostic> {
    path.iter()
        .map(|segment| interner.intern(segment))
        .collect::<Result<_, _>>()
}

/// The typed cross-module interface of one module, projected out of
/// [`infer_module_scoped`] — the typed tier's invalidation firewall, the
/// [`module_interface`] sibling one level up.
///
/// `None` means OPEN: no per-module interface is faithful for this module
/// (see [`ScopedModuleTypes::WholeProgram`]), and every importer's scoped
/// solve must fall back to the whole-program path. Deliberately a projection
/// of the scoped solve rather than a second scheme summarizer: one
/// scheme-computation code path can never drift from what the scoped solve
/// actually instantiates.
#[salsa::tracked]
pub fn typed_interface(
    db: &dyn Db,
    root: SourceRoot,
    module: SourceFile,
) -> Option<Arc<ipe_types::TypedInterface>> {
    match infer_module_scoped(db, root, module) {
        ScopedModuleTypes::PerModule { interface, .. }
        | ScopedModuleTypes::InterfaceOnly { interface } => Some(interface.clone()),
        ScopedModuleTypes::WholeProgram(_) => None,
    }
}

/// Where [`typecheck_module`] reads a module's types from.
enum ModuleSource {
    /// The module's scoped slice, already canonical.
    Scoped(Arc<ipe_types::CanonicalTypes>),
    /// The joint solve, sliced and canonicalized on read.
    Joint(Arc<ipe_types::SolvedTypes>),
}

/// Type-check `module` (the per-module query).
///
/// Keyed `(root, entry, module)`; consumers read one module's types by name.
/// Both bodies serve the module's slice of the typed program in per-module
/// canonical form, through the one renumbering [`ipe_types::canonicalize`]:
///
/// - **Scoped path**: [`infer_module_scoped`] solved this module over its
///   deps' closed typed interfaces. The result depends on this module's own
///   canonicalisation and its deps' `typed_interface` values only, so an edit
///   to an unrelated module leaves this memo untouched, and a dep body edit
///   that preserves the dep's exported schemes backdates away before reaching
///   it. A red edit elsewhere in the program does not blank this module's
///   types (diagnostics still come from the joint [`typecheck`]).
/// - **Fallback path**: the module's slice of the joint solve, for modules the
///   scoped tier cannot faithfully stand for, with the joint solve's own error
///   surfaced verbatim on a red program.
#[salsa::tracked]
pub fn typecheck_module(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    module: SourceFile,
) -> ModuleTypesResult {
    // Both solves are demanded before the interner lock: a cold solve locks
    // the (non-reentrant) interner itself.
    let source = match infer_module_scoped(db, root, module) {
        ScopedModuleTypes::PerModule { solved, .. } => ModuleSource::Scoped(solved.clone()),
        ScopedModuleTypes::InterfaceOnly { .. } | ScopedModuleTypes::WholeProgram(_) => {
            ModuleSource::Joint(typecheck(db, root, entry).clone()?)
        }
    };
    let home = {
        let mut interner = db.interner().lock();
        intern_module_path(&mut interner, module.module_path(db))
            .map_err(|d| TypecheckError::Infer(ipe_types::InferError::unsited(d)))?
    };
    match source {
        ModuleSource::Scoped(solved) => Ok(Arc::new(project_module_types(&solved, &home))),
        ModuleSource::Joint(joint) => canonical_module_types(&joint, &home)
            .map(Arc::new)
            .map_err(canonicalize_failure),
    }
}

/// The typed refusal for a renumbering of the joint solve that ran out of ids.
///
/// Unreachable for a real program (the joint solve mints fewer distinct
/// variables than the solver space holds), and still a typed error.
fn canonicalize_failure(err: ipe_types::CanonicalizeError) -> TypecheckError {
    match err {
        ipe_types::CanonicalizeError::VarSpaceExhausted => {
            TypecheckError::Infer(ipe_types::InferError::unsited(Diagnostic::CompilerBug {
                where_: "ipe_db.canonicalize_types",
                detail: "the typed program holds more solver variables than its id space"
                    .to_owned(),
            }))
        }
    }
}

/// Which solve produced a [`ProgramTypes`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TypedBy {
    /// Every reachable module's scoped slice, assembled.
    Scoped {
        /// How many module slices the assembly merged.
        modules: NonZeroUsize,
    },
    /// The joint solve, for the given reason.
    Joint(FallbackReason),
}

/// The typed program in canonical form, with the solve that produced it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProgramTypes {
    /// The typed program.
    pub types: Arc<ipe_types::CanonicalTypes>,
    /// Which solve produced [`Self::types`].
    pub typed_by: TypedBy,
}

/// The memoized result of [`program_types`].
pub type ProgramTypesResult = Result<Arc<ProgramTypes>, TypecheckError>;

/// One module's canonical slice, keyed by its interned home.
pub type ModuleSlice = (Vec<Symbol>, Arc<ipe_types::CanonicalTypes>);

/// Merge per-module canonical slices into one typed program.
///
/// Every slice must hold only keys and warnings of its own home, no two slices
/// may share a home, a slice holding entries must be of a home in
/// `linked_homes`, and every home in `linked_homes` must have a slice; the
/// merge is then renumbered under [`ipe_types::VarScope::PerHome`] within
/// `ceiling`.
///
/// # Errors
/// - [`FallbackReason::AssemblyConflict`] when two slices share a home, a
///   slice holds a key or warning of another home, or a slice with entries
///   belongs to a home the linked program lacks.
/// - [`FallbackReason::IncompleteCover`] when a linked home has no slice.
/// - [`FallbackReason::VarSpaceExhausted`] when the merge holds more distinct
///   solver variables than `ceiling` admits.
pub fn assemble_scoped(
    slices: &[ModuleSlice],
    linked_homes: &BTreeSet<Vec<Symbol>>,
    ceiling: ipe_types::VarCeiling,
) -> Result<ipe_types::CanonicalTypes, FallbackReason> {
    let mut assembled = ipe_types::SolvedTypes {
        env: BTreeMap::new(),
        regions: BTreeMap::new(),
        expected: BTreeMap::new(),
        bounds: BTreeMap::new(),
        warnings: Vec::new(),
        poly_var_map: BTreeMap::new(),
        untyped_type_params: BTreeMap::new(),
        msg_defaulted_vars: BTreeMap::new(),
        signature_wildcards: BTreeMap::new(),
    };
    let mut covered: BTreeSet<&[Symbol]> = BTreeSet::new();
    for (home, slice) in slices {
        if !covered.insert(home.as_slice()) {
            return Err(FallbackReason::AssemblyConflict);
        }
        let ipe_types::SolvedTypes {
            env,
            regions,
            expected,
            bounds,
            warnings,
            poly_var_map,
            untyped_type_params,
            msg_defaulted_vars,
            signature_wildcards,
        } = slice.as_solved();
        let holds_entries = !(env.is_empty()
            && regions.is_empty()
            && expected.is_empty()
            && bounds.is_empty()
            && warnings.is_empty()
            && poly_var_map.is_empty()
            && untyped_type_params.is_empty()
            && msg_defaulted_vars.is_empty()
            && signature_wildcards.is_empty());
        if holds_entries && !linked_homes.contains(home.as_slice()) {
            return Err(FallbackReason::AssemblyConflict);
        }
        merge_home(&mut assembled.env, env, home)?;
        merge_home(&mut assembled.regions, regions, home)?;
        merge_home(&mut assembled.expected, expected, home)?;
        merge_home(&mut assembled.bounds, bounds, home)?;
        if warnings
            .iter()
            .any(|warning| warning.home() != home.as_slice())
        {
            return Err(FallbackReason::AssemblyConflict);
        }
        assembled.warnings.extend(warnings.iter().cloned());
        merge_home(&mut assembled.poly_var_map, poly_var_map, home)?;
        merge_home(
            &mut assembled.untyped_type_params,
            untyped_type_params,
            home,
        )?;
        merge_home(&mut assembled.msg_defaulted_vars, msg_defaulted_vars, home)?;
        merge_home(
            &mut assembled.signature_wildcards,
            signature_wildcards,
            home,
        )?;
    }
    if linked_homes
        .iter()
        .any(|home| !covered.contains(home.as_slice()))
    {
        return Err(FallbackReason::IncompleteCover);
    }
    ipe_types::canonicalize(assembled, ipe_types::VarScope::PerHome, ceiling)
        .map_err(FallbackReason::from)
}

/// Insert every entry of `src` into `dst`, refusing a key outside `home` or a
/// key `dst` already holds.
fn merge_home<K: Ord + Clone, V: Clone>(
    dst: &mut BTreeMap<(Vec<Symbol>, K), V>,
    src: &BTreeMap<(Vec<Symbol>, K), V>,
    home: &[Symbol],
) -> Result<(), FallbackReason> {
    use std::collections::btree_map::Entry;

    for (key, value) in src {
        if key.0 != home {
            return Err(FallbackReason::AssemblyConflict);
        }
        match dst.entry(key.clone()) {
            Entry::Vacant(slot) => {
                slot.insert(value.clone());
            }
            Entry::Occupied(_) => return Err(FallbackReason::AssemblyConflict),
        }
    }
    Ok(())
}

/// The home of every def and union in a linked program.
fn linked_homes(module: &ipe_canon::ast::Module) -> BTreeSet<Vec<Symbol>> {
    module
        .defs
        .iter()
        .map(|def| def.home().to_vec())
        .chain(module.unions.iter().map(|union| union.home.clone()))
        .collect()
}

/// The typed program in canonical form — the one source every consumer of a
/// whole program's types reads.
///
/// Serves the scoped assembly only when every module in [`topo_order`] is
/// [`ScopedModuleTypes::PerModule`], the modules' solver steps sum to at most
/// half the [`SolveLimits`] step budget, and the assembly covers every linked
/// module within the variable ceiling ([`assemble_scoped`]). Past the budget
/// band the joint solve decides acceptance under the full budget
/// ([`FallbackReason::BudgetBand`]). Otherwise it serves the joint [`typecheck`]
/// renumbered under [`ipe_types::VarScope::Program`], with the joint solve's
/// error verbatim on a red program, so every error diagnostic comes from the
/// joint solve. [`ProgramTypes::typed_by`] records which solve was served.
///
/// A body-only edit to a module re-runs that module's scoped solve and this
/// assembly; an importer whose dep interfaces came out equal is not
/// re-solved.
#[salsa::tracked]
pub fn program_types(db: &dyn Db, root: SourceRoot, entry: SourceFile) -> ProgramTypesResult {
    let Ok(limits) = solve_limits(db) else {
        return joint_program_types(db, root, entry, FallbackReason::BudgetExceeded);
    };
    let slices = match scoped_slices(db, root, entry, limits.steps) {
        Ok(slices) => slices,
        Err(reason) => return joint_program_types(db, root, entry, reason),
    };
    let linked = linked_program(db, root, entry)
        .clone()
        .map_err(TypecheckError::Link)?;
    let Some(modules) = NonZeroUsize::new(slices.len()) else {
        return joint_program_types(db, root, entry, FallbackReason::IncompleteCover);
    };
    assemble_scoped(&slices, &linked_homes(&linked.module), limits.var_ceiling).map_or_else(
        |reason| joint_program_types(db, root, entry, reason),
        |types| {
            Ok(Arc::new(ProgramTypes {
                types: Arc::new(types),
                typed_by: TypedBy::Scoped { modules },
            }))
        },
    )
}

/// Every module's scoped slice in [`topo_order`], or the first module's reason
/// to fall back.
///
/// # Errors
/// [`FallbackReason::BudgetBand`] when the modules' solver steps sum past half
/// of `budget`, an overflowing sum included.
fn scoped_slices(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    budget: ipe_types::SolverSteps,
) -> Result<Vec<ModuleSlice>, FallbackReason> {
    let Ok(order) = topo_order(db, root, entry) else {
        return Err(FallbackReason::Cycle);
    };
    let files = root.files(db);
    let mut scoped: Vec<(&[String], Arc<ipe_types::CanonicalTypes>)> =
        Vec::with_capacity(order.len());
    let mut spent = Some(0_u64);
    for path in order.iter() {
        let Some(file) = files.get(path) else {
            return Err(FallbackReason::IncompleteCover);
        };
        match infer_module_scoped(db, root, *file) {
            ScopedModuleTypes::PerModule { solved, steps, .. } => {
                spent = spent.and_then(|sum| sum.checked_add(*steps));
                scoped.push((path.as_slice(), solved.clone()));
            }
            ScopedModuleTypes::InterfaceOnly { .. } => {
                return Err(FallbackReason::ImporterDependent);
            }
            ScopedModuleTypes::WholeProgram(reason) => return Err(*reason),
        }
    }
    if spent.is_none_or(|sum| sum > budget.get() / 2) {
        return Err(FallbackReason::BudgetBand);
    }
    let mut interner = db.interner().lock();
    scoped
        .into_iter()
        .map(|(path, solved)| {
            intern_module_path(&mut interner, path)
                .map(|home| (home, solved))
                .map_err(|_| FallbackReason::InternError)
        })
        .collect()
}

/// The joint solve in canonical form, attributed to `reason`.
///
/// Renumbered within the full solver space: the joint solve's ids never
/// exceed it.
fn joint_program_types(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    reason: FallbackReason,
) -> ProgramTypesResult {
    let joint = typecheck(db, root, entry).as_ref().map_err(Clone::clone)?;
    let types = ipe_types::canonicalize(
        ipe_types::SolvedTypes::clone(joint),
        ipe_types::VarScope::Program,
        ipe_types::VarCeiling::SOLVER,
    )
    .map_err(canonicalize_failure)?;
    Ok(Arc::new(ProgramTypes {
        types: Arc::new(types),
        typed_by: TypedBy::Joint(reason),
    }))
}

/// Why the pipeline up to lowering refused a program.
///
/// A type-checker error keeps its typed site; a link or lowering error is the
/// diagnostic paired with the module path the lowerer blamed, empty when it
/// blamed none.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PipelineError {
    /// The type checker refused the program.
    Infer(ipe_types::InferError),
    /// Linking or lowering refused the program.
    Lower(Diagnostic, Vec<Symbol>),
}

impl From<TypecheckError> for PipelineError {
    /// A link refusal is the link diagnostic with no blamed module, exactly as
    /// [`lower_program`] reports a link refusal of its own.
    fn from(err: TypecheckError) -> Self {
        match err {
            TypecheckError::Link(diag) => Self::Lower(diag, Vec::new()),
            TypecheckError::Infer(err) => Self::Infer(err),
        }
    }
}

impl From<PipelineError> for (Diagnostic, Vec<Symbol>) {
    /// The diagnostic with its owning module path, empty for a whole-program one.
    fn from(err: PipelineError) -> Self {
        match err {
            PipelineError::Infer(ipe_types::InferError::Sited { diag, home }) => {
                (diag, home.into_path())
            }
            PipelineError::Infer(ipe_types::InferError::Program(program)) => {
                (program.into_diagnostic(), Vec::new())
            }
            PipelineError::Lower(diag, home) => (diag, home),
        }
    }
}

/// The memoized result of lowering [`linked_program`]'s whole-program merge
/// against [`typecheck`]'s solved types into the backend-agnostic IR.
pub type LowerResult = Result<Arc<ipe_ir::Program>, PipelineError>;

/// Lower the linked whole-program module as the program its entry runs.
///
/// The program is cut down to what the entry module's own `main` reaches
/// ([`ipe_lower::Roots::Entry`]). Admission runs in build order: link, type-check, the IPE-N0040
/// decoder-direction gate, then lowering; the first refusal is the result.
///
/// Keyed on `(root, entry)` over [`linked_program`] and [`typecheck`], so it
/// re-executes exactly when either input changes, and a repeat demand or a
/// no-op re-save executes nothing.
///
/// Lowering spans the whole program because the monotonic-cursor fresh-symbol
/// pools (`arg_`, `anyp_`, `destr_thunk_`, `ncons_`, `nstrlit_`) number each
/// site from `lower::count_*_sites(m)` over every def in the merged module: a
/// site's name depends on how many sites precede it program-wide. The
/// position-indexed `eta_` / `cap_` pools are per module
/// (`lower::max_def_arity_per_module`).
#[salsa::tracked]
pub fn lower_program(db: &dyn Db, root: SourceRoot, entry: SourceFile) -> LowerResult {
    lower_rooted(db, root, entry, ipe_lower::Roots::Entry)
}

/// Lower the linked whole-program module as an API, every function a root.
///
/// The package-capability audit's view of a module
/// ([`ipe_lower::Roots::WholeApi`]): no function is pruned, no entry is
/// named, and no `main` is gated as a program entry, so an exposed function
/// no local `main` calls still discloses its capabilities. Admission is
/// [`lower_program`]'s otherwise, keyed on the same `(root, entry)`.
#[salsa::tracked]
pub fn lower_package_api(db: &dyn Db, root: SourceRoot, entry: SourceFile) -> LowerResult {
    lower_rooted(db, root, entry, ipe_lower::Roots::WholeApi)
}

/// What an analysed entry module is to the build.
///
/// The caller that knows the project's manifest names it: a program root is a
/// module the build emits a `fn main` for, so it must name its `main`; any
/// other module is judged on its own and needs none.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntryRole {
    /// A program the build emits: one of the manifest's programs, or the
    /// project's test program `tests/Main.ipe`.
    ProgramRoot,
    /// A module judged on its own: a library's exposed module, or a module file
    /// no build enters at.
    Module,
}

/// Admit `entry` through the build front end short of emit, as `role` demands.
///
/// Every stage of [`lower_program`] and every `Send` / `Sync` demand no target
/// meets (IPE-L0168); then, for a [`EntryRole::ProgramRoot`],
/// the entry rule emit refuses a program root by
/// ([`ipe_ir::ProgramEntry::of_root`]), so a program root with no `main` is
/// refused here with the `IPE-L0136` the build gives, blamed on the entry
/// module.
///
/// # Errors
/// The first refusal of [`lower_program`]; for a program root, the
/// [`ipe_ir::ProgramEntry::of_root`] refusal.
pub fn admit_entry(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    role: EntryRole,
) -> LowerResult {
    let program = lower_program(db, root, entry).clone()?;
    // A demand native cannot meet is met by no target.
    reject_unmet_auto_trait(&program, ipe_ir::Target::Native)
        .map_err(|(diag, home)| PipelineError::Lower(diag, home))?;
    match role {
        EntryRole::ProgramRoot => {
            if let Err(diag) = ipe_ir::ProgramEntry::of_root(&program) {
                let home = linked_program(db, root, entry)
                    .as_ref()
                    .map(|linked| linked.module.name.clone())
                    .unwrap_or_default();
                return Err(PipelineError::Lower(diag, home));
            }
        }
        EntryRole::Module => {}
    }
    Ok(program)
}

/// [`admit_entry`] for a program root `config` builds, its target's refusals too.
///
/// The order is the build's: [`target_admission`] first, then type-check and
/// lowering, then [`admitted_program`]'s post-lowering judgements.
///
/// # Errors
/// The first refusal of any of those stages, or of [`admit_entry`].
pub fn admit_built_program(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    config: BuildConfig,
) -> Result<(), PipelineError> {
    target_admission(db, root, entry, config)
        .clone()
        .map_err(|(diag, home)| PipelineError::Lower(diag, home))?;
    lower_program(db, root, entry).clone()?;
    admitted_program(db, root, entry, config)
        .clone()
        .map_err(|(diag, home)| PipelineError::Lower(diag, home))?;
    admit_entry(db, root, entry, EntryRole::ProgramRoot).map(drop)
}

/// The body of [`lower_program`] and [`lower_package_api`], lowered from `roots`.
fn lower_rooted(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    roots: ipe_lower::Roots,
) -> LowerResult {
    let linked = linked_program(db, root, entry)
        .clone()
        .map_err(|d| PipelineError::Lower(d, Vec::new()))?;
    let types = typecheck(db, root, entry)
        .clone()
        .map_err(PipelineError::from)?;
    // The IPE-N0040 decoder-direction gate is part of lowering's admission, so
    // every consumer of the lowered program (build, type-check, LSP) refuses a
    // hand-nested decoder pipeline through this one query.
    ipe_canon::decoder_pipeline_gate::check_decoder_pipelines(&linked.module)
        .map_err(|d| PipelineError::Lower(d, Vec::new()))?;
    let shape = entry_shape(db, entry)?;
    let program = {
        let mut interner = db.interner().lock();
        // Provide the entry file's display path and source text so the lowerer
        // can inject `<file>:<line>` into `Debug.todo` call sites.
        let src_path = entry.module_path(db).join(".");
        let src_path = format!("{src_path}.ipe");
        let src_text = entry.text(db).clone();
        ipe_lower::lower(
            &linked.module,
            &types,
            &mut interner,
            &src_path,
            &src_text,
            roots,
        )
        .map_err(|(diag, home)| PipelineError::Lower(diag, home))?
    };
    // The IPE-L0147 widget-placement gate rides the same admission, so every
    // consumer refuses a browser custom element in a program that serves no web
    // page, at its constructor, before emit splices a registration no page
    // serves. It runs after lowering because the facts it judges are the
    // lowered program's.
    ipe_canon::custom_element_gate::check_widget_placement(
        &linked.module,
        shape,
        widget_host(&program),
    )
    .map_err(|d| PipelineError::Lower(d, Vec::new()))?;
    // The `Ui.cells` placement gate (IPE-L0132 / IPE-L0153) rides the same
    // admission, judged by the surfaces the lowered program links.
    ipe_canon::custom_element_gate::check_ui_cells_placement(
        &linked.module,
        &db.interner().lock(),
        roots,
        cells_surface(&program),
    )
    .map_err(|(diag, home)| PipelineError::Lower(diag, home))?;
    Ok(Arc::new(program))
}

/// The surface `program` links, as far as `Ui.cells` goes: the same facts the
/// backend's emit guard reads.
fn cells_surface(program: &ipe_ir::Program) -> ipe_canon::custom_element_gate::CellsSurface {
    use ipe_canon::custom_element_gate::CellsSurface;
    if program.modules.iter().any(|m| m.uses_console) {
        CellsSurface::Cli
    } else if ipe_backend_rust::links_web_surface(program) {
        CellsSurface::Web
    } else {
        CellsSurface::Paintable
    }
}

/// Whether `program` can host a browser widget: it links the `web` runtime and
/// serves a web page.
///
/// The link half is the per-module `uses_web` fact the backend unions into its
/// own `uses_web` feature selector, so an admitted widget's registration always
/// links.
fn widget_host(program: &ipe_ir::Program) -> ipe_canon::custom_element_gate::WidgetHost {
    if program.modules.iter().any(|m| m.uses_web) && ipe_lower::program_serves_page(program) {
        ipe_canon::custom_element_gate::WidgetHost::Served
    } else {
        ipe_canon::custom_element_gate::WidgetHost::Unserved
    }
}

/// The delivery shape the entry's `main` pins, read from its parsed module.
fn entry_shape(
    db: &dyn Db,
    entry: SourceFile,
) -> Result<ipe_canon::shape_runtime::Shape, PipelineError> {
    let module = parse(db, entry)
        .clone()
        .map_err(|d| PipelineError::Lower(d, Vec::new()))?;
    let interner = db.interner().lock();
    Ok(ipe_canon::shape_runtime::Shape::from_main(
        ipe_canon::shape_source::classify_main_shape(&module, &interner),
    ))
}

/// [`lower_program`]'s IR after Phase-2 partial evaluation — the ONE program the
/// backend emits from.
///
/// Runs [`ipe_backend_rust::fold_program`] over the lowered program: a pure
/// literal builder pipeline feeding an appearance-kernel argument
/// (`Ipe.Ui.Animation` / `Ipe.Css`) folds to a direct literal, so the
/// appearance-literal registry hot-swaps it downstream. The fold is
/// value-preserving, so a folded program emits the same behaviour as the
/// unfolded one — only the appearance argument is now a direct literal the
/// registry recognises.
///
/// Every emit entry ([`emit_project`], [`emit_spine_file`], [`emit_rust_file`],
/// [`emit_manifest`]) reads THIS query, only through [`admitted_program`],
/// rather than [`lower_program`] directly, so the fold applies uniformly
/// across the single-file and the multi-module split paths — the two paths
/// render from the identical folded IR.
#[salsa::tracked]
pub fn folded_program(db: &dyn Db, root: SourceRoot, entry: SourceFile) -> LowerResult {
    let lowered = lower_program(db, root, entry).clone()?;
    let mut program = (*lowered).clone();
    let interner = db.interner().lock();
    ipe_backend_rust::fold_program(&mut program, &interner);
    Ok(Arc::new(program))
}

// ---------------------------------------------------------------------------
// Per-Rust-file salsa domain
// (spec: `docs/architecture/phase5-emit-rust-file-design-2026-07-12.md` §4.1)
// ---------------------------------------------------------------------------

/// One Rust source file the backend emits for a Ipê module's OWN
/// declarations (§4.1). A genuine `#[salsa::interned]` key: interning the
/// same `home` twice returns the same salsa id, so a per-file emit query
/// keyed on it memoizes independently of every OTHER file.
///
/// **Distinct from [`ipe_backend_rust`]'s own `RustFileId`.** That backend
/// type is a plain, non-interned `enum { Spine, IpeModule(ModPath) }`
/// used internally for partitioning; it never reaches salsa. This one is the
/// salsa domain: it carries ONLY a `home` (`Spine` is NOT a `RustFileId` —
/// it is always present and never added/removed by a module add/delete, so it
/// is produced by the separate [`emit_spine_file`] query, §4.2).
///
/// [`ipe_ir::ModPath`] already derives `Clone + Eq + Ord + Hash`
/// (`crates/ipe_ir/src/ir.rs`) — usable as a `#[salsa::interned]` field with
/// no new trait work.
#[salsa::interned(debug)]
pub struct RustFileId {
    /// The Ipê module's defining path (`ipe_ir::Func::home` /
    /// `EnumDef::home`'s value) — never empty on the real driver path.
    pub home: ipe_ir::ModPath,
}

// ---------------------------------------------------------------------------
// Tracked queries: `BuildConfig` + emit_project
// ---------------------------------------------------------------------------

/// The build-wide, driver-supplied configuration that affects emission but
/// nothing upstream of it.
///
/// It holds one [`ipe_backend_rust::EmitSettings`] value, and every emit query
/// ([`emit_project`], [`emit_spine_file`], [`emit_rust_file`],
/// [`emit_manifest`]) configures the backend from all of it through
/// [`ipe_backend_rust::RustBackend::configured`], so the single-home and the
/// split paths emit with the same settings. A settings change re-runs every
/// emit query and never [`linked_program`] / [`typecheck`] /
/// [`lower_program`]: config lives on its own input, separate from
/// [`SourceRoot`]/[`SourceFile`].
#[salsa::input]
pub struct BuildConfig {
    /// Every emit setting the build chose.
    #[returns(ref)]
    pub settings: ipe_backend_rust::EmitSettings,
}

/// The memoized result of emitting the linked, lowered program to Rust
/// source text.
// Error carries the owning-module `home` (empty for a homeless backend/emit
// diagnostic) so the driver attributes a LOWERING error surfaced through the
// emit demand to the correct source file, mirroring [`TypecheckResult`]. A
// pure-backend emit error is homeless → driver heuristic.
pub type EmitResult = Result<Arc<ipe_backend::EmittedProject>, (Diagnostic, Vec<Symbol>)>;

/// The production `Debug.*` gate (IPE-L0140): a `release` build rejects any
/// reachable development-only escape hatch (`Debug.log` / `Debug.todo` /
/// `Debug.explain`) fail-closed. Membership in `Ipe.Debug` is the gate — the
/// lowerer sets `uses_debug` unconditionally on any module whose surviving
/// (DCE-reachable) IR names a dev-only kernel, so a dead-code `Debug.*` that
/// prunes away never trips it.
///
/// Its single call site is [`admitted_program`], the one read every emit query
/// makes of the program, so the single-home collapse, the multi-home split and
/// each per-file query all refuse a reachable `Debug.*` in a release build.
fn reject_dev_only_in_production(
    db: &dyn Db,
    program: &ipe_ir::Program,
    config: BuildConfig,
) -> Result<(), (Diagnostic, Vec<Symbol>)> {
    if config.settings(db).intent == ipe_backend_rust::BuildIntent::Release
        && let Some(home) = program
            .modules
            .iter()
            .find(|m| m.uses_debug)
            .map(|m| m.name.0.clone())
    {
        let diag = Diagnostic::Lower {
            span: ipe_diagnostics::Span::DUMMY,
            msg: ipe_diagnostics::LowerError::DevOnlyKernelInProduction {
                kernel: "Debug.*".into(),
            },
        };
        return Err((diag, home));
    }
    Ok(())
}

/// The memoized result of a target's canonical admission.
pub type TargetAdmissionResult = Result<(), (Diagnostic, Vec<Symbol>)>;

/// Admit the linked program for the build's delivery target.
///
/// Runs [`ipe_canon::target_gate::check_target`] over [`linked_program`] for
/// `config`'s target: on `WasmClient` the reachability chain (IPE-N0030) then
/// every reached kernel (IPE-N0029), on `WasmWasi` the sealed floor
/// (IPE-N0029), on `Native` nothing. It depends on the link and the config
/// only, so it runs before type-checking and a reached denied kernel is the
/// refusal even when the program also has a type error.
///
/// A link refusal is returned verbatim with an empty home; a gate refusal
/// carries the module of the def that holds the refused reference.
#[salsa::tracked]
pub fn target_admission(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    config: BuildConfig,
) -> TargetAdmissionResult {
    let linked = linked_program(db, root, entry)
        .clone()
        .map_err(|d| (d, Vec::new()))?;
    let interner = db.interner().lock();
    ipe_canon::target_gate::check_target(&linked.module, &interner, config.settings(db).target)
        .map_err(|refusal| (refusal.diag, refusal.home))
}

/// The memoized program every emit query reads, admitted for the build.
pub type EmitProgramResult = Result<Arc<ipe_ir::Program>, (Diagnostic, Vec<Symbol>)>;

/// [`folded_program`] admitted for `config`: the ONLY read of the program an
/// emit query makes.
///
/// Admission runs in order: [`target_admission`], then type-check and
/// lowering (through [`folded_program`]), then the post-lowering re-judge of
/// every function the emitted crate contains against the target's
/// allowlist, then the target's `Send` / `Sync` demands (IPE-L0168), then the
/// production `Debug.*` gate (IPE-L0140). Every emit
/// query ([`emit_project`], [`emit_spine_file`], [`emit_rust_file`],
/// [`emit_manifest`]) demands this query instead of [`folded_program`], so no
/// consumer can obtain emitted Rust for a target its admission refuses.
#[salsa::tracked]
pub fn admitted_program(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    config: BuildConfig,
) -> EmitProgramResult {
    target_admission(db, root, entry, config).clone()?;
    let program = folded_program(db, root, entry).clone()?;
    let target = config.settings(db).target;
    match target {
        ipe_ir::Target::Native => {}
        ipe_ir::Target::WasmClient | ipe_ir::Target::WasmWasi => {
            let linked = linked_program(db, root, entry)
                .clone()
                .map_err(|d| (d, Vec::new()))?;
            let emitted: Vec<(&[Symbol], Symbol)> = program
                .modules
                .iter()
                .flat_map(|module| module.funcs.iter())
                .map(|func| (func.home.0.as_slice(), func.name))
                .collect();
            let interner = db.interner().lock();
            ipe_canon::target_gate::check_emitted_for_target(
                &linked.module,
                &emitted,
                &interner,
                target,
            )
            .map_err(|refusal| (refusal.diag, refusal.home))?;
        }
    }
    reject_unmet_auto_trait(&program, target)?;
    reject_dev_only_in_production(db, &program, config)?;
    Ok(program)
}

/// Refuse (IPE-L0168) the first recorded `Send` / `Sync` demand that `target`
/// cannot meet, so cargo never sees the unmet bound.
fn reject_unmet_auto_trait(
    program: &ipe_ir::Program,
    target: ipe_ir::Target,
) -> Result<(), (Diagnostic, Vec<Symbol>)> {
    let Some(demand) = ipe_ir::auto_traits::first_unmet(&program.effect_demands, target) else {
        return Ok(());
    };
    let diag = Diagnostic::Lower {
        span: demand.span(),
        msg: ipe_diagnostics::LowerError::AutoTraitUnmet {
            demander: demand.demander.clone(),
            carrier: demand.carrier.name(),
            auto_trait: demand.need.name(),
        },
    };
    Err((diag, demand.home.0.clone()))
}

/// Emit [`lower_program`]'s IR to a Rust [`ipe_backend::EmittedProject`].
///
/// **Coarse per-program SEAM**, the [`lower_program`] sibling: depends on
/// [`lower_program`] (the IR) and [`BuildConfig::settings`] (the ONE
/// emit-relevant config field), so it re-executes exactly when either would
/// re-run [`ipe_backend_rust::RustBackend::emit`], now as a memoized salsa
/// node. Memoizing here — the same win [`typecheck`]/[`lower_program`] get one
/// layer up the pipeline — is what lets a warm no-op rebuild skip the whole
/// backend pass instead of re-running it.
///
/// Depending on `config` (not just `root`/`entry`) is what makes the
/// field-granularity property observable: a `db_driver` edit re-executes
/// THIS query without touching [`linked_program`] / [`typecheck`] /
/// [`lower_program`] at all — proven by
/// `emit_project_config_change_does_not_retrigger_lower`
/// (`crates/ipe_db/tests/phase6_build_config.rs`).
#[salsa::tracked]
pub fn emit_project(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    config: BuildConfig,
) -> EmitResult {
    use ipe_backend::Backend as _;

    let program = admitted_program(db, root, entry, config).clone()?;

    let interner = db.interner().lock();
    ipe_backend_rust::RustBackend::configured(&interner, config.settings(db))
        .emit(&program)
        .map(Arc::new)
        .map_err(|d| (d, Vec::new()))
}

// ---------------------------------------------------------------------------
// The per-Rust-file tracked query graph
// (spec: `docs/architecture/phase5-emit-rust-file-design-2026-07-12.md` §4.2)
// ---------------------------------------------------------------------------

/// The memoized text of ONE emitted Rust file.
///
/// `Spine`'s content, or a single Ipê-module's own file. Same
/// `Result<Arc<..>, Diagnostic>` shape as [`EmitResult`], carrying the
/// rendered `String` rather than a whole project.
pub type EmitTextResult = Result<Arc<String>, (Diagnostic, Vec<Symbol>)>;

/// The set of [`RustFileId`]s the program emits an OWN Ipê-module file for —
/// the `home`-set quantifier (§4.2). Mirrors `program_metadata`'s
/// `program_modules()` role in the original design doc: it makes "which files
/// exist" a first-class, salsa-tracked value, so an add/delete of a Ipê module
/// (which changes the `home` set) is a VISIBLE dependency edge, not an implicit
/// side effect of [`lower_program`] re-running.
///
/// Depends only on [`lower_program`] (the IR) — the `home` set is a pure
/// function of the lowered program's items, independent of the emit config.
/// Wraps the thin backend helper [`ipe_backend_rust::rust_file_homes`]
/// (`partition_items`' `IpeModule` bucket keys, `Spine` excluded).
///
/// **Return shape — honest deviation from §4.2's `Arc<BTreeSet<RustFileId>>`.**
/// A `#[salsa::interned]` key derives `Eq`/`Hash` but NOT `Ord`, so it cannot
/// populate a `BTreeSet`; and its `'db` lifetime cannot be memoized inside an
/// `Arc<_>` container from a `#[salsa::tracked]` fn taking a `&dyn Db` trait
/// object (salsa's `Update` machinery demands `'static` there). So this query
/// returns the home set as an OWNED, `'static`, DETERMINISTICALLY-ORDERED
/// `Vec<ModPath>` — built straight from the backend's `BTreeSet<ModPath>`
/// (`rust_file_homes`), so its order and uniqueness are the `BTreeSet`'s.
/// The salsa `RustFileId` domain remains load-bearing where it matters — as
/// the per-file KEY of [`emit_rust_file`]; callers intern each `home` to a
/// `RustFileId` at the demand site ([`emit_manifest`] does exactly this). This
/// preserves §4.2's whole point for THIS query — making "which files exist" a
/// first-class, salsa-tracked value whose change (a module add/delete) is a
/// visible dependency edge — without paying a container-of-interned-keys
/// lifetime tax that buys nothing here.
#[salsa::tracked]
pub fn program_rust_file_ids(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
) -> Result<Arc<Vec<ipe_ir::ModPath>>, (Diagnostic, Vec<Symbol>)> {
    let program = lower_program(db, root, entry).clone()?;
    let homes = {
        let interner = db.interner().lock();
        ipe_backend_rust::rust_file_homes(&program, &interner)
    };
    Ok(Arc::new(homes.into_iter().collect()))
}

/// The `Spine` tier's text (§4.2): preamble, kernel-wrapper prelude, record
/// structs, DB-projection impls, TEA/Auth aliases, epilogue, `fn main()`, and
/// the `Spine`-bucket `SqlValue`/`SqlField` enums — everything that is
/// program-wide rather than Ipê-module-owned. The `mod`/`pub(crate) use`
/// barrel lines are NOT baked in here (they are a pure function of
/// [`program_rust_file_ids`]); [`emit_manifest`] appends them during assembly,
/// keeping this query's memoized value byte-stable under a barrel-only change.
///
/// Depends on [`lower_program`] and [`BuildConfig::settings`] — re-executes
/// exactly when either would re-run the backend's spine render, now as a
/// memoized salsa node.
#[salsa::tracked]
pub fn emit_spine_file(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    config: BuildConfig,
) -> EmitTextResult {
    let program = admitted_program(db, root, entry, config).clone()?;
    let interner = db.interner().lock();
    ipe_backend_rust::RustBackend::configured(&interner, config.settings(db))
        .emit_spine(&program)
        .map(Arc::new)
        .map_err(|d| (d, Vec::new()))
}

/// One `IpeModule` file's text (§4.2): that `home`'s `EnumDef`s + `Func`s only,
/// each `pub(crate)` behind a `use crate::*;` glob header.
///
/// Depends on [`lower_program`], [`BuildConfig::settings`], AND the `file` key
/// — the `file` key is what makes this SEPARATELY memoized per module. §4.3's
/// honest divergence: because it depends on the COARSE whole-program
/// [`lower_program`] (per-module lowering does not exist yet), a body edit
/// ANYWHERE forces this query to RE-EXECUTE for every file. The
/// incrementality win is the RED-GREEN one: for an UNRELATED module's
/// `file`, the re-execution reads a byte-identical slice of the freshly-lowered
/// program and produces a byte-identical `String`, so salsa backdates its memo
/// and [`emit_manifest`]'s dependency on it early-cuts — the on-disk write
/// skips, preserving `cargo`'s per-compilation-unit incrementality.
#[salsa::tracked]
pub fn emit_rust_file<'db>(
    db: &'db dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    config: BuildConfig,
    file: RustFileId<'db>,
) -> EmitTextResult {
    let program = admitted_program(db, root, entry, config).clone()?;
    let home = file.home(db);
    let interner = db.interner().lock();
    ipe_backend_rust::RustBackend::configured(&interner, config.settings(db))
        .emit_module_file(&program, home)
        .map(Arc::new)
        .map_err(|d| (d, Vec::new()))
}

/// The complete intended [`ipe_backend::EmittedProject`] — the top-level driver
/// demand, replacing [`emit_project`] as `compile_prepared`'s call site (§4.4).
///
/// Assembles from the per-file query graph so the incrementality win is real:
/// it demands [`emit_spine_file`] + every [`emit_rust_file`] for the homes in
/// [`program_rust_file_ids`], so a body edit to an UNRELATED module early-cuts
/// that module's `emit_rust_file` (byte-identical value → salsa backdate →
/// [`assemble_split_manifest`](ipe_backend_rust::RustBackend::assemble_split_manifest)
/// sees no change → the on-disk write skips, §4.3).
///
/// **Spine-collapse routing (§3.3/§4.4).** With 0 or 1 distinct `IpeModule`
/// home the project is a single `src/main.rs` — this query delegates straight
/// to [`emit_project`], which is BYTE-IDENTICAL to the pre-split single-file
/// output (there is no cross-module early-cut to gain in a single-module
/// program anyway — its own edit forces the whole coarse floor to re-run). The
/// per-file assembly path fires only for genuine 2+-home programs. Either way
/// the return SHAPE is [`EmitResult`], so `compile_prepared` /
/// `write_emitted_project` need zero changes (§4.4). [`emit_project`] remains
/// live — the whole-program non-split oracle (`ipe_backend_rust`'s golden
/// tests) calls it directly.
#[salsa::tracked]
pub fn emit_manifest(
    db: &dyn Db,
    root: SourceRoot,
    entry: SourceFile,
    config: BuildConfig,
) -> EmitResult {
    // Admission runs before the home split, so every route out of this query
    // (the collapse and the split) is refused for a program its target bars.
    let program = admitted_program(db, root, entry, config).clone()?;
    let homes = program_rust_file_ids(db, root, entry).clone()?;

    // Spine-collapse: 0 or 1 distinct IpeModule home → the byte-identical
    // single-`main.rs` path. `emit_project` IS the collapse rendering.
    if homes.len() < 2 {
        return emit_project(db, root, entry, config).clone();
    }

    // Real split: demand the per-file query outputs (creating the salsa
    // dependency edges that make the §4.3 early-cut observable), then hand the
    // verbatim texts to the backend's file-count-agnostic assembler.
    let spine = emit_spine_file(db, root, entry, config).clone()?;
    let mut module_texts: BTreeMap<ipe_ir::ModPath, String> = BTreeMap::new();
    for home in homes.iter() {
        let file = RustFileId::new(db, home.clone());
        let text = emit_rust_file(db, root, entry, config, file).clone()?;
        module_texts.insert(home.clone(), (*text).clone());
    }

    let interner = db.interner().lock();
    ipe_backend_rust::RustBackend::configured(&interner, config.settings(db))
        .assemble_split_manifest(&program, &spine, &module_texts)
        .map(Arc::new)
        .map_err(|d| (d, Vec::new()))
}

/// The identifier words of one module's source text — the per-file slice of
/// the fresh-name collision universe (`Interner::set_fresh_avoid`).
///
/// Primary path: [`ipe_parse::scan_identifier_words`] (real lexer — exactly
/// the identifier strings the parser interns, plus `{{…}}` interpolation
/// words). Fallback for source that does not lex: a raw word scan over the
/// whole text — a sound over-approximation (an unlexable module never
/// reaches lowering anyway; totality keeps the query panic-free).
///
/// Keyed on `file`'s text only, so the union the driver builds re-validates
/// cheaply: an edit that adds no new identifier words backdates this memo.
#[salsa::tracked]
pub fn identifier_words(db: &dyn Db, file: SourceFile) -> Arc<BTreeSet<String>> {
    let text = file.text(db);
    Arc::new(ipe_parse::scan_identifier_words(text).unwrap_or_else(|| raw_word_scan(text)))
}

/// Every maximal `[A-Za-z0-9_]+` run in `src` — the totality fallback for
/// [`identifier_words`]. Over-approximates identifiers (comments and string
/// contents contribute words), which is the sound direction for a collision
/// universe.
fn raw_word_scan(src: &str) -> BTreeSet<String> {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

// ---------------------------------------------------------------------------
// Driver-boundary input reconciliation
// ---------------------------------------------------------------------------

/// Reconcile the database inputs against `desired` — the driver-computed
/// "module path → (text, origin)" map for the current build (user sources +
/// injected stdlib closure).
///
/// Boundary discipline (same family as [`set_text_if_changed`]): existing
/// files are updated ONLY when their text/origin actually changed, new files
/// get fresh [`SourceFile`] inputs, and `root.files` is re-set only when the
/// membership (or any handle) changed — a byte-identical re-sync dirties
/// nothing. Removed module paths simply drop out of the map; their orphaned
/// `SourceFile` inputs stay in the database (unreachable from any query once
/// no resolution points at them); [`LongLivedDb`] bounds how many accumulate.
pub fn sync_source_root<T: AsRef<str>>(
    db: &mut IpeDatabase,
    root: SourceRoot,
    desired: &BTreeMap<Vec<String>, (T, ModuleOrigin)>,
) {
    reconcile_source_root(db, root, desired);
}

/// [`sync_source_root`], returning how many fresh [`SourceFile`] inputs it
/// created.
pub fn reconcile_source_root<T: AsRef<str>>(
    db: &mut IpeDatabase,
    root: SourceRoot,
    desired: &BTreeMap<Vec<String>, (T, ModuleOrigin)>,
) -> u64 {
    let mut created: u64 = 0;
    let current = root.files(db).clone();
    let mut next: BTreeMap<Vec<String>, SourceFile> = BTreeMap::new();
    for (path, (text, origin)) in desired {
        let text = text.as_ref();
        if let Some(&file) = current.get(path) {
            set_text_if_changed(db, file, text);
            if *file.origin(db) != *origin {
                file.set_origin(db).to(*origin);
            }
            next.insert(path.clone(), file);
        } else {
            // Own the text only at the real mutation point — a fresh input.
            next.insert(
                path.clone(),
                SourceFile::new(db, path.clone(), text.to_owned(), *origin),
            );
            created = created.saturating_add(1);
        }
    }
    if next != current {
        root.set_files(db).to(next);
    }
    created
}

/// Extract `import A.B.C` module paths from raw source.
///
/// Primary path: [`ipe_parse::scan_import_paths`] — a token-level scan using
/// the REAL lexer, so the returned edge set is a guaranteed
/// superset-or-equal of the import edges in the parsed AST (the parser
/// consumes the same token stream). That superset property is load-bearing:
/// the driver's topological sort uses these edges for its IPE-N0021
/// import-cycle gate, and a missed edge would let a cyclic
/// `module_interface` demand reach salsa's dependency-cycle panic. A plain
/// line scan that keyed on the literal prefix `"import "` would miss
/// lexer-legal edges such as `import\tB` or `import {- c -} B`; the
/// token-level scan does not.
///
/// Fallback (source that does not lex): the line scan, for topo *ordering*
/// only. An unlexable module cannot parse, so it contributes
/// no AST import edges — the fallback's under-approximation cannot bypass
/// the cycle gate.
///
/// Kernel imports are included verbatim; the caller filters against its
/// known-module set (unknown paths are skipped by the topo sort and later
/// surface as IPE-N0020 in canonicalisation). Returns a `Vec<Vec<String>>`
/// of path segments.
#[must_use]
pub fn extract_imports_from_source(source: &str) -> Vec<Vec<String>> {
    if let Some(imports) = ipe_parse::scan_import_paths(source) {
        return imports;
    }
    line_scan_imports(source)
}

/// Best-effort line scan (`import <path>` at line start), used ONLY when the
/// source does not lex — see [`extract_imports_from_source`].
fn line_scan_imports(source: &str) -> Vec<Vec<String>> {
    scan_import_spellings(source)
        .into_iter()
        .map(|spelling| spelling.path)
        .collect()
}

/// One `import <path>[ as <alias>]` header line: the dotted path plus its
/// optional alias, exactly as written — no `exposing(...)` clause is parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSpelling {
    pub path: Vec<String>,
    pub alias: Option<String>,
}

/// Best-effort line scan of every `import <path>[ as <alias>]` header line in
/// `source`, capturing the alias the [`extract_imports_from_source`] path
/// scan drops.
///
/// Pure text scanning (`str::lines`/`split`, no lexing), so it is total on
/// any buffer — including one that does not lex at all, such as a buffer
/// with a completion trigger's dangling `Font.` at the cursor. A qualifier
/// resolver reads this alongside `ipe_canon::import_qualifiers` to learn
/// which import a typed qualifier spelling names, without re-implementing
/// canon's own alias/full-path rule.
#[must_use]
pub fn scan_import_spellings(source: &str) -> Vec<ImportSpelling> {
    let mut imports = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        let Some(after_import) = trimmed.strip_prefix("import ") else {
            continue;
        };
        let rest = after_import.trim_start();
        let Some(path_end) = rest.find(|c: char| c.is_whitespace() || c == '(') else {
            let path: Vec<String> = rest.split('.').map(str::to_owned).collect();
            if path.first().is_some_and(|s| !s.is_empty()) {
                imports.push(ImportSpelling { path, alias: None });
            }
            continue;
        };
        let path_str = rest.get(..path_end).unwrap_or("");
        let path: Vec<String> = path_str.split('.').map(str::to_owned).collect();
        if path.first().is_none_or(String::is_empty) {
            continue;
        }
        let after_path = rest.get(path_end..).unwrap_or("").trim_start();
        let alias = after_path.strip_prefix("as ").and_then(|rest| {
            let alias_str = rest
                .trim_start()
                .split(|c: char| c.is_whitespace() || c == '(')
                .next()
                .unwrap_or("");
            (!alias_str.is_empty()).then(|| alias_str.to_owned())
        });
        imports.push(ImportSpelling { path, alias });
    }
    imports
}

#[cfg(test)]
mod import_spelling_tests {
    use super::{ImportSpelling, scan_import_spellings};

    #[test]
    fn bare_import_has_no_alias() {
        let src = "module Main exposing (main)\nimport Ipe.Ui.Font\nmain = 1\n";
        assert_eq!(
            scan_import_spellings(src),
            vec![ImportSpelling {
                path: vec!["Ipe".to_owned(), "Ui".to_owned(), "Font".to_owned()],
                alias: None,
            }]
        );
    }

    #[test]
    fn aliased_import_captures_alias() {
        let src = "module Main exposing (main)\nimport Ipe.Ui.Font as F\nmain = 1\n";
        assert_eq!(
            scan_import_spellings(src),
            vec![ImportSpelling {
                path: vec!["Ipe".to_owned(), "Ui".to_owned(), "Font".to_owned()],
                alias: Some("F".to_owned()),
            }]
        );
    }

    #[test]
    fn import_with_exposing_after_path_has_no_alias() {
        let src = "module Main exposing (main)\nimport Ipe.Ui.Font exposing (bold)\nmain = 1\n";
        assert_eq!(
            scan_import_spellings(src),
            vec![ImportSpelling {
                path: vec!["Ipe".to_owned(), "Ui".to_owned(), "Font".to_owned()],
                alias: None,
            }]
        );
    }

    #[test]
    fn aliased_import_on_an_otherwise_unlexable_buffer_still_scans() {
        // The buffer's own trailing completion trigger (`Font.`) is a lex
        // error; the import header line above it must still scan.
        let src = "module Main exposing (main)\nimport Ipe.Ui.Font as F\nmain = F.\n";
        assert_eq!(
            scan_import_spellings(src),
            vec![ImportSpelling {
                path: vec!["Ipe".to_owned(), "Ui".to_owned(), "Font".to_owned()],
                alias: Some("F".to_owned()),
            }]
        );
    }
}
