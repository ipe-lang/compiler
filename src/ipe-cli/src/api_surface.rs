//! Extract a package's public API surface from its typed module interfaces.
//!
//! `ipe diff` compares two package versions by their exported values and types.
//! The comparable surface is projected out of each module's
//! [`ipe_types::TypedInterface`] — the exported-name → generalized-scheme
//! boundary the compiler already computes — into a canonical, order-independent
//! [`PublicApi`]: every value name maps to its α-canonicalised signature string,
//! every exported union to its parameter arity and its constructors' argument
//! signatures. Two structurally-equal public APIs (up to source order and
//! type-variable spelling) project to an EQUAL `PublicApi`, so the diff in
//! [`crate::diff`] is a pure structural comparison.
//!
//! Fail closed (Security first): a module whose interface is OPEN (a scheme
//! reaches a residual variable an importer could pin) or a package that does not
//! typecheck is a hard [`DiffError`], never a partial surface — an API we cannot
//! faithfully type is one we must not silently diff.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ipe_diagnostics::{Diagnostic, TyDoc, render_ty};
use ipe_types::{Ty, TypedInterface, VarNamer, canon_type_to_doc, ty_to_doc};

use crate::dep_library::DepRefusalKind;
use crate::driver::SnapshotRoot;
use crate::package_name::PackageName;
use crate::project;
use crate::project_root::{ProjectRoot, RootArg, SourceDir};
use crate::published_version::PublishedVersion;
use crate::source_snapshot::{
    ClosureModules, Limits, SnapshotModule, SourceOrigin, SourceSnapshot,
};

/// A module path as dot-free segments (`["Lib", "Utils"]`), the key space of a
/// [`PublicApi`]'s modules.
pub type ModulePath = Vec<String>;

/// The canonical, order-independent public API of one package version.
///
/// Keyed by module path; each module carries its exported values and unions.
/// `BTreeMap` ordering makes the whole structure a deterministic function of the
/// API alone — source order cannot perturb it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicApi {
    /// Exported module path → its public surface.
    pub modules: BTreeMap<ModulePath, ModuleApi>,
}

/// One module's exported values and union types.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ModuleApi {
    /// Exported value name → its α-canonicalised type signature.
    pub values: BTreeMap<String, String>,
    /// Exported value name → its resolved type document.
    ///
    /// The same type the string in [`Self::values`] renders, kept in its
    /// structured [`TyDoc`] form so a consumer (`ipe doc`'s cross-reference
    /// linker) can reach each constructor's already-resolved module + name
    /// rather than re-parsing the flat string. `ipe diff` reads only the string;
    /// this is threaded alongside it, not in place of it.
    pub value_types: BTreeMap<String, TyDoc>,
    /// Exported union type name → its exported shape.
    pub unions: BTreeMap<String, UnionApi>,
    /// Exported kernel aliases whose kernel carries no scheme.
    ///
    /// Every use of such a kernel is refused (IPE-L0108), so the type checker
    /// holds no signature for it and it is absent from [`Self::values`]; it is
    /// listed here so a consumer that documents the module accounts for it
    /// rather than losing it.
    pub unbacked_kernel_aliases: BTreeSet<String>,
}

/// The scheme an exported kernel alias carries.
enum AliasScheme {
    /// The kernel's registered scheme, from the kernel type table.
    Kernel(Ty),
    /// The kernel carries no scheme: every use is refused (IPE-L0108).
    Unbacked,
}

/// One exported union type's diff-relevant shape: its type-parameter arity and
/// its constructors' argument signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnionApi {
    /// The number of type parameters the union quantifies (`Maybe a` → 1).
    pub params: usize,
    /// Constructor name → its argument signatures, in declaration order.
    pub ctors: BTreeMap<String, Vec<String>>,
    /// Constructor name → its arguments' resolved type documents, in declaration
    /// order (parallel to [`Self::ctors`]). Threaded for cross-reference linking;
    /// `ipe diff` reads only the string form above.
    pub ctor_types: BTreeMap<String, Vec<TyDoc>>,
}

/// Why a package's public API could not be extracted.
///
/// Every variant is a hard failure: the diff cannot proceed on an API it cannot
/// faithfully type. Typed, not stringly — the CLI maps each to a message and the
/// gate can branch on the cause.
#[derive(Debug)]
pub enum DiffError {
    /// A source file (or the tree root) could not be read.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// The package did not typecheck; carries the first compiler diagnostic.
    Typecheck {
        module: ModulePath,
        diag: Box<Diagnostic>,
    },
    /// A module's exported interface is OPEN — a scheme reaches a residual
    /// variable an importer could pin, so no per-module interface is faithful
    /// and the API cannot be soundly compared.
    OpenInterface { module: ModulePath },
    /// The tree carries no `.ipe` modules to compare.
    Empty { path: PathBuf },
    /// A locked dependency's tree is not in the package cache, and the command
    /// reading it fetches nothing.
    DependencyNotFetched {
        name: PackageName,
        version: PublishedVersion,
    },
    /// Reading the source tree was refused for a typed reason other than I/O.
    ///
    /// A discovery limit or a refused source keeps its own cause, so it never
    /// reads as an empty tree or a bare I/O failure.
    Source(Box<crate::CliError>),
    /// The required bump overflows a version component of the predecessor.
    FloorOverflow(crate::diff::FloorOverflow),
}

impl std::fmt::Display for DiffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "io error at {}: {source}", path.display()),
            Self::Typecheck { module, .. } => {
                write!(
                    f,
                    "package does not typecheck (module {})",
                    module.join(".")
                )
            }
            Self::OpenInterface { module } => write!(
                f,
                "module {} has an open public interface — its exported types are \
                 not fully determined, so its API cannot be compared",
                module.join(".")
            ),
            Self::Empty { path } => {
                write!(f, "no Ipê modules found under {}", path.display())
            }
            Self::DependencyNotFetched { name, version } => write!(
                f,
                "{}",
                crate::text::msg::dependency_not_fetched(&name.as_str(), version, &"ipe dev build")
            ),
            Self::FloorOverflow(overflow) => write!(f, "{overflow}"),
            Self::Source(refusal) => write!(f, "{refusal}"),
        }
    }
}

impl std::error::Error for DiffError {}

impl From<crate::CliError> for DiffError {
    fn from(err: crate::CliError) -> Self {
        match err {
            crate::CliError::Io { path, source, .. } => Self::Io { path, source },
            other => Self::Source(Box::new(other)),
        }
    }
}

impl From<crate::diff::FloorOverflow> for DiffError {
    fn from(overflow: crate::diff::FloorOverflow) -> Self {
        Self::FloorOverflow(overflow)
    }
}

/// The tree [`read_tree`] reads for `root`: the file itself, `root/src`, or `root`.
///
/// A conventional package keeps modules under `src/`; a directory without one
/// (a flat fixture tree) is walked from `root` itself. The one decision point
/// for the walked root: [`WalkedTree::root`] carries its answer to callers.
fn tree_walk_root(root: &Path) -> PathBuf {
    let candidate = root.join("src");
    if root.is_dir() && candidate.is_dir() {
        candidate
    } else {
        root.to_path_buf()
    }
}

/// The modules [`read_tree`] read, with the tree root it walked to find them.
#[derive(Debug)]
pub struct WalkedTree {
    /// The root actually walked: the `.ipe` file, `src/`, or a flat directory.
    ///
    /// A command that writes beside the tree (`ipe doc`'s site) proves itself
    /// clear of exactly this root, never a second resolution of it.
    pub root: PathBuf,
    /// Every module read, as `(path, source)` keyed by module path.
    pub modules: BTreeMap<ModulePath, (PathBuf, String)>,
}

/// Read every `.ipe` module under a package source tree, with the root walked.
///
/// `root` may be a directory (walked for `*.ipe`) or a single `.ipe` file
/// (taken as a one-module `Main`-shaped package).
///
/// Public so `ipe doc` reads a bare tree or file through the identical discovery
/// rule `ipe diff` does. `ipe doc` never documents a package through this walk
/// (see `DocTree`).
///
/// The walk reads the package's own `src/` without reading `package.ipe`, so
/// no declared dependency joins the tree. The extraction over it type-checks
/// exactly these sources: a module that imports one a declared dependency
/// provides fails as an unresolved module, never a silently narrower API.
///
/// # Errors
/// [`DiffError::Io`] on a read failure, [`DiffError::Source`] when discovery or
/// a source read is refused for any other typed reason, and
/// [`DiffError::Empty`] when the tree carries no `.ipe` modules.
pub fn read_tree(root: &Path) -> Result<WalkedTree, DiffError> {
    let walked = tree_walk_root(root);
    let walked_dir = walked.is_dir();
    let discovered = if walked_dir {
        project::discover_modules(&walked)?
    } else {
        // A single `.ipe` file is its own module; name it by its stem.
        let stem = root
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Main")
            .to_owned();
        vec![project::DiscoveredModule::user(
            root.to_path_buf(),
            vec![stem],
        )]
    };

    let mut sources = BTreeMap::new();
    for m in discovered {
        let src = if walked_dir {
            crate::io_bounded::read_walked_source(m.path())?
        } else {
            crate::io_bounded::read_user_named(
                crate::PathRole::Entry,
                m.path(),
                crate::io_bounded::SOURCE_CAP,
            )?
        };
        let (path, module_path) = m.into_paths();
        sources.insert(module_path, (path, src));
    }
    if sources.is_empty() {
        return Err(DiffError::Empty {
            path: root.to_path_buf(),
        });
    }
    Ok(WalkedTree {
        root: walked,
        modules: sources,
    })
}

/// The modules `ipe doc` documents, with the source they are type-checked from.
///
/// A package is read once through [`SourceSnapshot`], the reader every build
/// compiles from, so the documented surface is the project's own modules plus
/// each locked dependency module the project may import. A directory with no
/// `package.ipe`, or a single file, holds no dependency and is read by
/// [`read_tree`].
#[derive(Debug)]
pub(crate) struct DocTree {
    /// The documented modules, and the root a command writing beside them must stay clear of.
    pub(crate) documented: WalkedTree,
    /// The package owning each documented dependency module; a project module has no entry.
    pub(crate) owners: BTreeMap<ModulePath, String>,
    /// Every module a package's build compiles; `None` for a bare tree or file.
    build: Option<BTreeMap<ModulePath, SnapshotModule>>,
}

impl DocTree {
    /// Read the tree at `path`: a directory holding `package.ipe` as a package,
    /// anything else by [`read_tree`].
    ///
    /// # Errors
    /// Every refusal of [`ProjectRoot::resolve`] and [`Self::of_project`] for a
    /// package; every refusal of [`read_tree`] otherwise.
    pub(crate) fn read(path: &Path) -> Result<Self, DiffError> {
        if path.is_dir() && project::manifest_in_dir(path).is_some() {
            return Self::of_project(&ProjectRoot::resolve(RootArg::at(path))?);
        }
        Ok(Self {
            documented: read_tree(path)?,
            owners: BTreeMap::new(),
            build: None,
        })
    }

    /// Read the package at `root` as its build would, fetching nothing.
    ///
    /// # Errors
    /// Every refusal of [`SourceSnapshot::read`], with a locked dependency
    /// absent from the package cache as [`DiffError::DependencyNotFetched`];
    /// [`DiffError::Empty`] when there is no module to document.
    pub(crate) fn of_project(root: &ProjectRoot) -> Result<Self, DiffError> {
        let snapshot = SourceSnapshot::read(root, Limits::DEFAULT).map_err(documented_refusal)?;
        let build = snapshot.modules().clone();

        let mut modules = BTreeMap::new();
        let mut owners = BTreeMap::new();
        for (module, held) in &build {
            match held.origin() {
                SourceOrigin::Own(SourceDir::Src) => {}
                SourceOrigin::Dependency => {
                    let Some(owner) = importable_owner(held, module) else {
                        continue;
                    };
                    owners.insert(module.clone(), owner);
                }
                SourceOrigin::Own(SourceDir::Tests)
                | SourceOrigin::Stdlib
                | SourceOrigin::FfiInterface => continue,
            }
            modules.insert(
                module.clone(),
                (held.path().to_path_buf(), held.text().to_owned()),
            );
        }
        if modules.is_empty() {
            return Err(DiffError::Empty {
                path: root.path().to_path_buf(),
            });
        }
        Ok(Self {
            documented: WalkedTree {
                root: tree_walk_root(root.path()),
                modules,
            },
            owners,
            build: Some(build),
        })
    }

    /// The public API of exactly the documented modules, type-checked under the
    /// package boundaries the build enforces.
    ///
    /// # Errors
    /// [`DiffError`] on a typecheck failure or an open interface.
    pub(crate) fn extract(&self) -> Result<PublicApi, DiffError> {
        let Some(build) = &self.build else {
            return extract_walked(&self.documented);
        };
        let targets: BTreeSet<Vec<String>> = self.documented.modules.keys().cloned().collect();
        crate::threads::run_compile(move || {
            let SnapshotRoot {
                db, source_root, ..
            } = crate::driver::snapshot_root(build);
            extract_from_db(&db, source_root, &targets)
        })?
    }
}

/// The package owning dependency module `module`, when the project may import it.
fn importable_owner(held: &SnapshotModule, module: &[String]) -> Option<String> {
    let scope = held.dep_scope()?;
    let owner = scope.package.name().to_owned();
    ipe_db::import_refusal(
        &ipe_db::PackageScope::Project,
        &ipe_db::PackageScope::Dependency(scope),
        &module.join("."),
    )
    .is_none()
    .then_some(owner)
}

/// A snapshot refusal as a command that fetches nothing reports it: a locked
/// tree absent from the package cache names the command that fetches it.
fn documented_refusal(err: crate::CliError) -> DiffError {
    if let crate::CliError::DependencyRefused(refusal) = &err
        && let DepRefusalKind::NotFetched { version, .. } = refusal.kind()
    {
        return DiffError::DependencyNotFetched {
            name: refusal.name().clone(),
            version: version.clone(),
        };
    }
    DiffError::from(err)
}

/// Render a generalized scheme's [`Ty`] into its resolved [`TyDoc`].
///
/// A FRESH [`VarNamer`] per scheme assigns type variables stable first-seen
/// letters, so two schemes render to the same string (via [`render_ty`]) exactly
/// when they are equal up to variable renaming (α-equivalence) — the equivalence
/// a public type signature must be compared under. The `TyDoc`'s `Con` nodes also
/// carry each type's resolved module + name, which `ipe doc` threads through for
/// cross-reference linking.
fn signature_doc(ty: &Ty, interner: &ipe_intern::Interner) -> Result<TyDoc, Diagnostic> {
    let mut namer = VarNamer::new();
    ty_to_doc(ty, interner, &mut namer)
}

/// Project one module's [`TypedInterface`] plus its exported kernel aliases into
/// a [`ModuleApi`].
///
/// A kernel alias (`f = Kernel.kernel "Module_function"`) emits no body, so the
/// typed interface omits it; its public scheme is the kernel's own, from the
/// kernel type table. Both enter the same `values` map, so every exported value
/// reaches the surface whichever way it is bound.
fn project_interface(
    interface: &TypedInterface,
    kernel_aliases: &[(ipe_intern::Symbol, AliasScheme)],
    interner: &ipe_intern::Interner,
    module: &ModulePath,
) -> Result<ModuleApi, DiffError> {
    let typecheck_err = |diag: Diagnostic| DiffError::Typecheck {
        module: module.clone(),
        diag: Box::new(diag),
    };

    let mut values = BTreeMap::new();
    let mut value_types = BTreeMap::new();
    for (name, scheme) in &interface.values {
        let name = interface_name(interner, *name, module)?;
        let doc = signature_doc(&scheme.ty, interner).map_err(typecheck_err)?;
        values.insert(name.to_owned(), render_ty(&doc));
        value_types.insert(name.to_owned(), doc);
    }
    let mut unbacked_kernel_aliases = BTreeSet::new();
    for (name, scheme) in kernel_aliases {
        let name = interface_name(interner, *name, module)?;
        if values.contains_key(name) {
            continue;
        }
        let ty = match scheme {
            AliasScheme::Kernel(ty) => ty,
            AliasScheme::Unbacked => {
                unbacked_kernel_aliases.insert(name.to_owned());
                continue;
            }
        };
        let doc = signature_doc(ty, interner).map_err(typecheck_err)?;
        values.insert(name.to_owned(), render_ty(&doc));
        value_types.insert(name.to_owned(), doc);
    }

    let mut unions = BTreeMap::new();
    for union in &interface.unions {
        let name = interface_name(interner, union.name, module)?;
        let mut ctors = BTreeMap::new();
        let mut ctor_types = BTreeMap::new();
        for ctor in &union.ctors {
            let ctor_name = interface_name(interner, ctor.name, module)?;
            let mut args = Vec::with_capacity(ctor.args.len());
            let mut arg_docs = Vec::with_capacity(ctor.args.len());
            for arg in &ctor.args {
                args.push(type_signature(arg, interner).map_err(typecheck_err)?);
                arg_docs.push(canon_type_to_doc(arg, interner).map_err(typecheck_err)?);
            }
            ctors.insert(ctor_name.to_owned(), args);
            ctor_types.insert(ctor_name.to_owned(), arg_docs);
        }
        unions.insert(
            name.to_owned(),
            UnionApi {
                params: union.vars.len(),
                ctors,
                ctor_types,
            },
        );
    }

    Ok(ModuleApi {
        values,
        value_types,
        unions,
        unbacked_kernel_aliases,
    })
}

/// The spelling of an exported name, refusing a symbol the interner lacks.
///
/// A name that does not resolve is never skipped: a dropped export is absent
/// on both sides of an API comparison, so its removal would read as no change.
fn interface_name<'i>(
    interner: &'i ipe_intern::Interner,
    name: ipe_intern::Symbol,
    module: &ModulePath,
) -> Result<&'i str, DiffError> {
    interner.resolve(name).ok_or_else(|| DiffError::Typecheck {
        module: module.clone(),
        diag: Box::new(Diagnostic::CompilerBug {
            where_: "api_surface.interface_name",
            detail: format!(
                "exported name symbol {} of module `{}` is not in the interner",
                name.as_raw(),
                module.join(".")
            ),
        }),
    })
}

/// α-canonicalising name assignment for a constructor's type variables: each
/// distinct annotation symbol gets a stable first-seen letter, so two unions
/// differing only in variable spelling render identically.
#[derive(Default)]
struct CtorVars {
    names: BTreeMap<u32, String>,
}

impl CtorVars {
    fn name_of(&mut self, sym: ipe_intern::Symbol) -> String {
        let raw = sym.as_raw();
        if let Some(existing) = self.names.get(&raw) {
            return existing.clone();
        }
        let name =
            ipe_types::letters(u32::try_from(self.names.len()).unwrap_or(u32::MAX)).to_string();
        self.names.insert(raw, name.clone());
        name
    }
}

/// Render a canon-level [`ipe_canon::ast::Type`] (a constructor's declared
/// argument or an alias body) into a stable signature string, α-canonicalising
/// its variables.
///
/// # Errors
/// [`Diagnostic::CompilerBug`] when a symbol of `ty` has no backing string in
/// `interner`.
pub fn type_signature(
    ty: &ipe_canon::ast::Type,
    interner: &ipe_intern::Interner,
) -> Result<String, Diagnostic> {
    let mut vars = CtorVars::default();
    canon_type_to_string(ty, interner, &mut vars)
}

/// Recursively render a canon type. Type variables are named by first-seen
/// order (shared across one constructor's argument list via `vars`), matching
/// the α-canonicalisation the value signatures use.
fn canon_type_to_string(
    ty: &ipe_canon::ast::Type,
    interner: &ipe_intern::Interner,
    vars: &mut CtorVars,
) -> Result<String, Diagnostic> {
    use ipe_canon::ast::Type;
    let render_symbol = |sym: ipe_intern::Symbol| -> Result<String, Diagnostic> {
        interner
            .resolve(sym)
            .map(str::to_owned)
            .ok_or_else(|| Diagnostic::CompilerBug {
                where_: "diff.canon_type",
                detail: format!("no backing string for symbol {}", sym.as_raw()),
            })
    };
    match ty {
        Type::Var(sym) => Ok(vars.name_of(*sym)),
        Type::Wildcard => Ok(ipe_canon::ast::WILDCARD_SPELLING.to_owned()),
        Type::Con { home, name, args } => {
            let mut head = String::new();
            for seg in home {
                head.push_str(&render_symbol(*seg)?);
                head.push('.');
            }
            head.push_str(&render_symbol(*name)?);
            if args.is_empty() {
                return Ok(head);
            }
            let mut rendered = Vec::with_capacity(args.len());
            for a in args {
                rendered.push(canon_type_arg(a, interner, vars)?);
            }
            Ok(format!("{head} {}", rendered.join(" ")))
        }
        Type::Lambda(a, b) => {
            let a = canon_type_arg(a, interner, vars)?;
            let b = canon_type_to_string(b, interner, vars)?;
            Ok(format!("{a} -> {b}"))
        }
        Type::Tuple(elems) => {
            let mut rendered = Vec::with_capacity(elems.len());
            for e in elems {
                rendered.push(canon_type_to_string(e, interner, vars)?);
            }
            Ok(format!("({})", rendered.join(", ")))
        }
        Type::Unit => Ok("()".to_owned()),
        Type::Record(fields) => {
            let mut entries = Vec::with_capacity(fields.len());
            for (fname, fty) in fields {
                entries.push(format!(
                    "{} : {}",
                    render_symbol(*fname)?,
                    canon_type_to_string(fty, interner, vars)?
                ));
            }
            entries.sort();
            Ok(format!("{{ {} }}", entries.join(", ")))
        }
        Type::RecordOpen(row_var, fields) => {
            let mut entries = Vec::with_capacity(fields.len());
            for (fname, fty) in fields {
                entries.push(format!(
                    "{} : {}",
                    render_symbol(*fname)?,
                    canon_type_to_string(fty, interner, vars)?
                ));
            }
            entries.sort();
            Ok(format!(
                "{{ {} | {} }}",
                vars.name_of(*row_var),
                entries.join(", ")
            ))
        }
    }
}

/// Render a canon type in argument position, parenthesising applications and
/// arrows so `List (Maybe a)` and `(a -> b) -> c` read unambiguously.
fn canon_type_arg(
    ty: &ipe_canon::ast::Type,
    interner: &ipe_intern::Interner,
    vars: &mut CtorVars,
) -> Result<String, Diagnostic> {
    use ipe_canon::ast::Type;
    let inner = canon_type_to_string(ty, interner, vars)?;
    let needs_parens =
        matches!(ty, Type::Lambda(..)) || matches!(ty, Type::Con { args, .. } if !args.is_empty());
    if needs_parens {
        Ok(format!("({inner})"))
    } else {
        Ok(inner)
    }
}

/// Extract the public API surface of the package rooted at `root`.
///
/// Reads every module, typechecks the package, and projects each module's typed
/// interface into a canonical [`PublicApi`].
///
/// # Errors
/// [`DiffError`] on a read failure, a typecheck failure, an open interface, or an
/// empty tree.
pub fn extract_tree(root: &Path) -> Result<PublicApi, DiffError> {
    extract_walked(&read_tree(root)?)
}

/// Extract the public API surface of an already-read module tree.
///
/// Typechecks exactly the sources `tree` holds, so a caller that also reads
/// those sources (`ipe doc`'s comments) sees the same tree the API came from.
///
/// # Errors
/// [`DiffError`] on a typecheck failure or an open interface.
pub fn extract_walked(tree: &WalkedTree) -> Result<PublicApi, DiffError> {
    extract_sources(&tree.modules)
}

/// Extract the public API surface of exactly the module `sources` given.
///
/// The one extraction every caller reaches, so the API a verdict judges comes
/// from the very text the caller holds (a [`project::PackageSnapshot`]'s
/// sources) and never from a second read of the files.
///
/// # Errors
/// [`DiffError`] on a typecheck failure or an open interface.
pub fn extract_sources(sources: &project::ModuleSources) -> Result<PublicApi, DiffError> {
    let discovered: Vec<project::DiscoveredModule> = sources
        .iter()
        .map(|(p, (path, _))| project::DiscoveredModule::user(path.clone(), p.clone()))
        .collect();
    let user_modules: BTreeSet<Vec<String>> = sources.keys().cloned().collect();
    extract_on_compile_stack(
        sources.clone(),
        discovered,
        &user_modules,
        project::CompiledDeps::none(),
    )
}

/// [`extract_sources`] of a package compiled against its index `closure`, whose
/// modules are read under their package scopes and never projected.
///
/// # Errors
/// As [`extract_sources`].
pub(crate) fn extract_compiled(
    sources: &project::ModuleSources,
    closure: &ClosureModules,
) -> Result<PublicApi, DiffError> {
    let mut prepared = sources.clone();
    let mut discovered: Vec<project::DiscoveredModule> = sources
        .iter()
        .map(|(p, (path, _))| project::DiscoveredModule::user(path.clone(), p.clone()))
        .collect();
    let user_modules: BTreeSet<Vec<String>> = sources.keys().cloned().collect();
    let deps = closure.join(&mut prepared, &mut discovered);
    extract_on_compile_stack(prepared, discovered, &user_modules, deps)
}

/// Inject `prepared`'s stdlib closure, then project the public API of
/// `targets`, on the compile door.
///
/// Extraction parses and typechecks author source, so it runs on a
/// [`crate::threads::run_compile`] thread, whose stack holds every nesting the
/// parser admits, never on the caller's.
///
/// # Errors
/// [`DiffError::Source`] when the OS refuses the compile thread; otherwise as
/// [`extract_from_db`].
fn extract_on_compile_stack(
    mut prepared: BTreeMap<Vec<String>, (PathBuf, String)>,
    mut discovered: Vec<project::DiscoveredModule>,
    targets: &BTreeSet<Vec<String>>,
    deps: project::CompiledDeps,
) -> Result<PublicApi, DiffError> {
    crate::threads::run_compile(move || {
        let injected = project::inject_compiled_std_closure(&mut prepared, &mut discovered);
        let mut db = ipe_db::IpeDatabase::new();
        db.set_package_scopes(deps.scopes().clone());
        let source_root = crate::create_source_root(&db, &prepared, &injected, &BTreeSet::new());
        extract_from_db(&db, source_root, targets)
    })?
}

/// Extract the public API surface of one compiled-source stdlib module.
///
/// The module declares into the reserved `Ipe.*` namespace, which a *user* module
/// may not — so classifying it as a user module rejects it with a
/// reserved-namespace error. Here the target carries
/// [`ipe_canon::ModuleOrigin::EmbeddedStdlib`], the same origin it has inside a
/// real project's injected stdlib closure, so name resolution accepts the
/// reserved declaration and its interface projects with full signatures.
///
/// `segments` names the module (`["Ipe", "Url"]`); `source` is its embedded Ipê
/// text. The module's own compiled-source imports are injected as dependencies.
///
/// # Errors
/// [`DiffError`] on a typecheck failure or open interface.
pub fn extract_stdlib_module(segments: &[String], source: &str) -> Result<PublicApi, DiffError> {
    let mut prepared: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    let synth_path = PathBuf::from("<embedded-stdlib>").join(segments.join("."));
    prepared.insert(segments.to_vec(), (synth_path.clone(), source.to_owned()));

    // The target's own `embedded_stdlib` record makes it trusted alongside the
    // dependencies its compiled-source import closure injects, so it may
    // declare into the reserved namespace.
    let discovered = vec![project::DiscoveredModule::embedded_stdlib(
        synth_path,
        segments.to_vec(),
    )];

    // Project only the target module — its injected dependencies are not part of
    // the surface being documented.
    let target: BTreeSet<Vec<String>> = std::iter::once(segments.to_vec()).collect();
    extract_on_compile_stack(prepared, discovered, &target, project::CompiledDeps::none())
}

/// Project the public API of `user_modules` out of an already-populated database.
///
/// Separated from [`extract_tree`] so the extraction logic is exercised over a
/// controlled source set (the user modules only — never the injected stdlib
/// closure, which is not part of the package's own public API).
fn extract_from_db(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    user_modules: &BTreeSet<Vec<String>>,
) -> Result<PublicApi, DiffError> {
    use ipe_db::Db as _;

    let files: BTreeMap<Vec<String>, ipe_db::SourceFile> = source_root
        .files(db)
        .iter()
        .map(|(p, f)| (p.clone(), *f))
        .collect();

    let mut modules = BTreeMap::new();
    for (path, file) in &files {
        if !user_modules.contains(path) {
            continue;
        }
        let Some(interface) = ipe_db::typed_interface(db, source_root, *file) else {
            return Err(closed_interface_refusal(db, source_root, *file, path));
        };
        // Demanded before the interner lock: both queries lock it themselves.
        let kernel_aliases = exported_kernel_aliases(db, source_root, *file, path)?;
        // Scope the interner lock to the projection only — it must not outlive
        // this statement, and the mutex is not reentrant.
        let module_api = {
            let interner = db.interner().lock();
            project_interface(interface, &kernel_aliases, &interner, path)?
        };
        modules.insert(path.clone(), module_api);
    }

    if modules.is_empty() {
        return Err(DiffError::OpenInterface { module: Vec::new() });
    }
    Ok(PublicApi { modules })
}

/// The exported kernel aliases of `file`, each paired with its kernel's scheme.
///
/// Each alias's scheme is its kernel's table row, read through
/// [`alias_scheme`]: an unschemed kernel is [`AliasScheme::Unbacked`] (not
/// callable, so the surface carries no checker signature for it).
fn exported_kernel_aliases(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    file: ipe_db::SourceFile,
    path: &[String],
) -> Result<Vec<(ipe_intern::Symbol, AliasScheme)>, DiffError> {
    let typecheck_err = |diag: Diagnostic| DiffError::Typecheck {
        module: path.to_vec(),
        diag: Box::new(diag),
    };
    let canonical = ipe_db::canonicalize(db, source_root, file)
        .clone()
        .map_err(typecheck_err)?;
    if canonical.exports.kernel_aliases.is_empty() {
        return Ok(Vec::new());
    }
    let table = ipe_db::kernel_types(db, source_root)
        .clone()
        .map_err(typecheck_err)?;
    canonical
        .exports
        .kernel_aliases
        .iter()
        .map(|(name, alias)| {
            alias_scheme(&table, alias.id)
                .map(|scheme| (*name, scheme))
                .map_err(typecheck_err)
        })
        .collect()
}

/// An exported kernel alias's scheme, read from its kernel's table row.
///
/// A kernel with no row is not wired, so an alias naming it is a compiler bug,
/// never a silently unbacked value.
fn alias_scheme(
    table: &ipe_types::KernelSchemeTable,
    kernel: ipe_kernels::StdlibKernel,
) -> Result<AliasScheme, Diagnostic> {
    match table.scheme(kernel) {
        Some(ipe_types::KernelScheme::Schemed(ty)) => Ok(AliasScheme::Kernel(ty.clone())),
        Some(ipe_types::KernelScheme::Unschemed) => Ok(AliasScheme::Unbacked),
        None => Err(Diagnostic::CompilerBug {
            where_: "api_surface.kernel_alias",
            detail: format!("kernel {kernel:?} has no kernel type table row"),
        }),
    }
}

/// Why a module has no typed interface: a red program or an open one.
///
/// `linked_program` is demanded first so a parse or resolve error anywhere in
/// the program refuses the package even when this module's own scoped solve
/// stands. A red module yields its typed diagnostic (fail closed on a package that does
/// not typecheck); a green-but-open module reports the open-interface refusal.
fn closed_interface_refusal(
    db: &ipe_db::IpeDatabase,
    source_root: ipe_db::SourceRoot,
    file: ipe_db::SourceFile,
    path: &[String],
) -> DiffError {
    if let Err(diag) = ipe_db::linked_program(db, source_root, file) {
        return DiffError::Typecheck {
            module: path.to_vec(),
            diag: Box::new(diag.clone()),
        };
    }
    match ipe_db::typecheck_module(db, source_root, file, file) {
        Ok(_) => DiffError::OpenInterface {
            module: path.to_vec(),
        },
        Err(err) => DiffError::Typecheck {
            module: path.to_vec(),
            diag: Box::new(err.diagnostic().clone()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A caller stack far smaller than the compile stack: one extraction run
    /// on it, rather than on the compile door, overflows.
    const SMALL_CALLER_STACK: usize = 128 << 10;

    /// A module `Deep` whose value is a `let` block of `n` bindings after `x0`.
    fn deep_let(n: usize) -> project::ModuleSources {
        let mut src = String::from(
            "module Deep exposing (deep)\n\n\ndeep : Int\ndeep =\n    let\n        x0 = 0\n",
        );
        for i in 1..=n {
            src.push_str("        x");
            src.push_str(&i.to_string());
            src.push_str(" = x");
            src.push_str(&(i - 1).to_string());
            src.push_str(" + 1\n");
        }
        src.push_str("    in\n    x");
        src.push_str(&n.to_string());
        src.push('\n');
        std::iter::once((vec!["Deep".to_owned()], (PathBuf::from("Deep.ipe"), src))).collect()
    }

    /// A package nested to the parser's ceiling extracts from a small caller
    /// stack, and one binding deeper is the parser's typed refusal: the
    /// extraction runs on the compile door, never on the caller's stack.
    #[test]
    fn extraction_at_the_ceiling_runs_on_the_compile_stack() {
        let limit =
            usize::try_from(ipe_diagnostics::nesting::SOURCE_NESTING_LIMIT).unwrap_or(usize::MAX);
        let parses = |n: &usize| {
            deep_let(*n).values().all(|(_, src)| {
                ipe_parse::parse_module(src, &mut ipe_intern::Interner::new()).is_ok()
            })
        };
        let deepest = (0..=2 * limit).take_while(parses).last();
        assert!(
            deepest.is_some_and(|n| n > 0 && n < 2 * limit),
            "the parser must admit some depth and refuse a deeper one: {deepest:?}"
        );
        let Some(n) = deepest else {
            return;
        };
        let (at, past) = (deep_let(n), deep_let(n + 1));
        let caller = std::thread::Builder::new()
            .stack_size(SMALL_CALLER_STACK)
            .spawn(move || (extract_sources(&at), extract_sources(&past)))
            .expect("spawn the small caller");
        let (admitted, refused) = caller.join().expect("the small caller returns");
        assert!(
            admitted.is_ok(),
            "{n} bindings must extract from a small caller stack: {admitted:?}"
        );
        assert!(
            matches!(
                &refused,
                Err(DiffError::Typecheck { diag, .. })
                    if matches!(
                        **diag,
                        Diagnostic::Parse {
                            msg: ipe_diagnostics::ParseError::NestingTooDeep { .. },
                            ..
                        }
                    )
            ),
            "{} bindings must be the parser's refusal: {refused:?}",
            n + 1
        );
    }

    /// A discovery refusal keeps its typed cause: it never reads as an empty
    /// tree, and it reaches the CLI as the refusal itself.
    #[test]
    fn a_refused_discovery_is_not_an_empty_tree() {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe-api-surface-deep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let deep = (0..70).fold(root.join("src"), |dir, _| dir.join("d"));
        std::fs::create_dir_all(&deep).expect("mk deep tree");
        let result = read_tree(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(&result, Err(DiffError::Source(refusal))
                if matches!(**refusal, crate::CliError::DiscoveryLimitReached { .. })),
            "{result:?}"
        );
        let Err(err) = result else {
            return;
        };
        assert!(matches!(
            crate::CliError::from(err),
            crate::CliError::DiscoveryLimitReached { .. }
        ));
    }

    /// A single `.ipe` file the user named through a link is read through it.
    #[cfg(unix)]
    #[test]
    fn a_user_named_single_file_link_is_followed() {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe-api-surface-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert!(std::fs::create_dir_all(&root).is_ok(), "make scratch dir");
        let target = root.join("Real.ipe");
        let link = root.join("Lib.ipe");
        assert!(
            std::fs::write(&target, "module Lib exposing (one)\n\none = 1\n").is_ok(),
            "write module"
        );
        assert!(
            std::os::unix::fs::symlink(&target, &link).is_ok(),
            "make link"
        );
        let result = read_tree(&link);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            result.as_ref().is_ok_and(|tree| tree.modules.len() == 1),
            "a named single-file link must be followed: {result:?}"
        );
    }

    /// Extracting from the sources a tree holds is the same extraction as the tree's own.
    #[test]
    fn extract_sources_equals_extract_walked() {
        let root = ipe_test_temp::temp_root()
            .join(format!("ipe-api-surface-sources-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).expect("mk src");
        std::fs::write(
            root.join("src").join("Main.ipe"),
            "module Main exposing (answer)\n\nanswer : Int\nanswer =\n    42\n",
        )
        .expect("write Main");
        let tree = read_tree(&root).expect("read tree");
        let _ = std::fs::remove_dir_all(&root);
        let walked = extract_walked(&tree).expect("walked api");
        let sources = extract_sources(&tree.modules).expect("sources api");
        assert_eq!(walked, sources);
    }

    /// Every kernel-table state maps to its own alias scheme: an unschemed row
    /// is unbacked, a schemed row carries its scheme, and an unwired kernel
    /// (no row) is a compiler bug rather than a silently unbacked value.
    #[test]
    fn alias_scheme_names_every_table_state() {
        let mut interner = ipe_intern::Interner::new();
        let table = ipe_types::kernel_type_table(&mut interner).expect("the kernel table derives");
        let unschemed = table.rows().find_map(|(kernel, scheme)| {
            matches!(scheme, ipe_types::KernelScheme::Unschemed).then_some(kernel)
        });
        let schemed = table.schemed().next().map(|(kernel, _)| kernel);
        assert!(
            unschemed.is_some() && schemed.is_some(),
            "the live table must carry both an unschemed and a schemed row"
        );
        let (Some(unschemed), Some(schemed)) = (unschemed, schemed) else {
            return;
        };
        assert!(matches!(
            alias_scheme(&table, unschemed),
            Ok(AliasScheme::Unbacked)
        ));
        assert!(matches!(
            alias_scheme(&table, schemed),
            Ok(AliasScheme::Kernel(_))
        ));
        assert!(matches!(
            alias_scheme(&table, ipe_kernels::StdlibKernel::TaskRun),
            Err(Diagnostic::CompilerBug {
                where_: "api_surface.kernel_alias",
                ..
            })
        ));
    }

    /// An exported value or kernel alias whose name the interner cannot
    /// resolve refuses the projection instead of vanishing from the surface.
    #[test]
    fn project_interface_refuses_an_uninterned_export_name() {
        let interner = ipe_intern::Interner::new();
        let mut foreign_interner = ipe_intern::Interner::new();
        let foreign = foreign_interner
            .intern("internedElsewhere")
            .expect("intern a foreign name");
        let module: ModulePath = vec!["Lib".to_owned()];
        let empty = TypedInterface {
            values: BTreeMap::new(),
            unions: Vec::new(),
            reachable_unions: Vec::new(),
        };
        let with_value = TypedInterface {
            values: std::iter::once((
                foreign,
                ipe_types::TypedScheme {
                    ty: Ty::Unit,
                    bounds: BTreeMap::new(),
                    wildcard_pins: BTreeMap::new(),
                },
            ))
            .collect(),
            ..empty.clone()
        };
        let refused = |result: &Result<ModuleApi, DiffError>| {
            matches!(
                result,
                Err(DiffError::Typecheck { diag, .. })
                    if matches!(
                        **diag,
                        Diagnostic::CompilerBug {
                            where_: "api_surface.interface_name",
                            ..
                        }
                    )
            )
        };
        let value = project_interface(&with_value, &[], &interner, &module);
        assert!(refused(&value), "an uninterned value name: {value:?}");
        let alias = project_interface(
            &empty,
            &[(foreign, AliasScheme::Unbacked)],
            &interner,
            &module,
        );
        assert!(
            refused(&alias),
            "an uninterned kernel alias name: {alias:?}"
        );

        let union_of = |name, ctor| ipe_canon::ast::Union {
            home: Vec::new(),
            name,
            name_span: ipe_diagnostics::Span::DUMMY,
            vars: Vec::new(),
            ctors: vec![ipe_canon::ast::Ctor {
                name: ctor,
                index: 0,
                arity: 0,
                args: Vec::new(),
                span: ipe_diagnostics::Span::DUMMY,
            }],
        };
        let with_union = |def| TypedInterface {
            unions: vec![def],
            ..empty.clone()
        };
        let union_name = project_interface(
            &with_union(union_of(foreign, foreign)),
            &[],
            &interner,
            &module,
        );
        assert!(
            refused(&union_name),
            "an uninterned union name: {union_name:?}"
        );

        let mut named = ipe_intern::Interner::new();
        let color = named.intern("Color").expect("intern the union name");
        let uninterned_ctor = foreign_interner
            .intern("Red")
            .expect("intern a second foreign name");
        assert!(
            named.resolve(uninterned_ctor).is_none(),
            "the constructor symbol must be foreign to `named`"
        );
        let ctor_name = project_interface(
            &with_union(union_of(color, uninterned_ctor)),
            &[],
            &named,
            &module,
        );
        assert!(
            refused(&ctor_name),
            "an uninterned constructor name: {ctor_name:?}"
        );
    }
}
