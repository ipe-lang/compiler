//! The standard-library export table: which module exports a name.
//!
//! Read only while refusing a qualified name (IPE-N0005), to name the one
//! stdlib module the member lives in. It never installs or imports anything.
//!
//! A kernel module's exports are the resolver's own member tables; a compiled
//! module's are the `exposing` list of its embedded source. Both are keyed by
//! the [`STDLIB`] registry, so a retired, documentation-only or internal module
//! is never offered.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use ipe_diagnostics::StdlibHome;
use ipe_intern::{Interner, Symbol};
use ipe_stdlib::{Role, STDLIB, StdTier};
use ipe_syntax as src;

use crate::env::{
    Env, KernelModule, ModuleIdentity, bare_import_binds, stdlib_canonical_qualifier,
};

/// The namespace a qualified name is looked up in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Namespace {
    /// Functions, values and constructors.
    Value,
    /// Types and type aliases.
    Type,
}

/// The names one compiled stdlib module exports.
#[derive(Default)]
struct Exports {
    values: BTreeSet<Box<str>>,
    types: BTreeSet<Box<str>>,
}

impl Exports {
    const fn of(&self, namespace: Namespace) -> &BTreeSet<Box<str>> {
        match namespace {
            Namespace::Value => &self.values,
            Namespace::Type => &self.types,
        }
    }
}

/// The exports of every public compiled stdlib module, by dotted path; `None`
/// when any embedded source fails to parse, so an incomplete table never names
/// a module as the only exporter.
fn compiled_exports() -> Option<&'static BTreeMap<&'static str, Exports>> {
    static TABLE: OnceLock<Option<BTreeMap<&'static str, Exports>>> = OnceLock::new();
    TABLE
        .get_or_init(|| {
            STDLIB
                .iter()
                .filter_map(|row| match row.role {
                    Role::Compiled {
                        source,
                        tier: StdTier::Public,
                    }
                    | Role::CompiledVeneer {
                        source,
                        tier: StdTier::Public,
                    } => Some((row.dotted, source)),
                    Role::Compiled { .. }
                    | Role::CompiledVeneer { .. }
                    | Role::Kernel { .. }
                    | Role::Retired
                    | Role::DocOnly { .. } => None,
                })
                .map(|(dotted, source)| Some((dotted, source_exports(source)?)))
                .collect()
        })
        .as_ref()
}

/// The names the module in `source` exports.
fn source_exports(source: &str) -> Option<Exports> {
    let mut interner = Interner::new();
    let module = ipe_parse::parse_module(source, &mut interner).ok()?;
    let text = |sym: Symbol| interner.resolve(sym).map(Box::<str>::from);
    let mut exports = Exports::default();
    match &module.exposing.value {
        src::Exposing::All => {
            exports.values.extend(
                module
                    .values
                    .iter()
                    .filter_map(|v| text(v.value.name.value)),
            );
            for union in &module.unions {
                exports.types.extend(text(union.value.name.value));
                exports
                    .values
                    .extend(ctors_of(&module, union.value.name.value).filter_map(text));
            }
            exports.types.extend(
                module
                    .aliases
                    .iter()
                    .filter_map(|a| text(a.value.name.value)),
            );
        }
        src::Exposing::List(items) => {
            for item in items {
                match &item.value {
                    src::Exposed::Value(name) => exports.values.extend(text(*name)),
                    src::Exposed::Type(name, privacy) => {
                        exports.types.extend(text(*name));
                        match privacy {
                            src::Privacy::Public => {
                                exports
                                    .values
                                    .extend(ctors_of(&module, *name).filter_map(text));
                            }
                            src::Privacy::PublicCtors(ctors) => {
                                exports
                                    .values
                                    .extend(ctors.iter().copied().filter_map(text));
                            }
                            src::Privacy::Private => {}
                        }
                    }
                }
            }
        }
    }
    Some(exports)
}

/// The constructors `module` declares for the type `type_name`.
fn ctors_of(module: &src::Module, type_name: Symbol) -> impl Iterator<Item = Symbol> + '_ {
    module
        .unions
        .iter()
        .filter(move |union| union.value.name.value == type_name)
        .flat_map(|union| union.value.ctors.iter().map(|ctor| ctor.value.name))
}

/// Whether the kernel `module` exports `name` in `namespace`.
fn kernel_exports(
    env: &Env,
    module: KernelModule,
    name: &str,
    namespace: Namespace,
    interner: &Interner,
) -> bool {
    match namespace {
        Namespace::Value => {
            let is_name = |sym: &Symbol| interner.resolve(*sym) == Some(name);
            env.kernel_members
                .get(&module)
                .is_some_and(|members| members.keys().any(is_name))
                || env
                    .kernel_ctors
                    .get(&module)
                    .is_some_and(|ctors| ctors.keys().any(is_name))
        }
        Namespace::Type => env
            .kernel_types
            .get(&module)
            .is_some_and(|types| types.contains_key(name)),
    }
}

/// The most modules a bare-name miss lists; a name more modules export names none.
const MAX_BARE_EXPORTERS: usize = 3;

/// One stdlib module that exports a sought name.
struct Exporter {
    home: StdlibHome,
    imported: bool,
}

/// The one stdlib module that exports `name` in `namespace`, when this module
/// does not import it.
///
/// `None` when no stdlib module exports the name, when several do, or when the
/// only one is already imported.
pub fn sole_unimported_exporter(
    name: &str,
    namespace: Namespace,
    env: &Env,
    interner: &Interner,
) -> Option<Box<StdlibHome>> {
    let sole = exporters(name, namespace, env, interner, 1)?.pop()?;
    (!sole.imported).then(|| Box::new(sole.home))
}

/// The stdlib modules that export the value `name`, for a bare use of it.
///
/// Empty when none does, when more than [`MAX_BARE_EXPORTERS`] do, or when one
/// of them is already imported.
pub fn unimported_value_exporters(name: &str, env: &Env, interner: &Interner) -> Box<[StdlibHome]> {
    match exporters(name, Namespace::Value, env, interner, MAX_BARE_EXPORTERS) {
        Some(found) if found.iter().all(|exporter| !exporter.imported) => {
            found.into_iter().map(|exporter| exporter.home).collect()
        }
        _ => Box::default(),
    }
}

/// The stdlib modules that export `name` in `namespace`, or `None` when more
/// than `ceiling` of them do.
fn exporters(
    name: &str,
    namespace: Namespace,
    env: &Env,
    interner: &Interner,
    ceiling: usize,
) -> Option<Vec<Exporter>> {
    let compiled = compiled_exports()?;
    let mut seen_kernels: BTreeSet<KernelModule> = BTreeSet::new();
    let mut found: Vec<Exporter> = Vec::new();
    for row in STDLIB {
        let segments: Vec<&str> = row.dotted.split('.').collect();
        let (kernel, canonical) = match row.role {
            Role::Kernel { .. } => {
                let Some(canonical) = stdlib_canonical_qualifier(&segments) else {
                    continue;
                };
                let Some(module) = interner
                    .lookup(canonical)
                    .and_then(|sym| env.kernel_module_of(sym))
                else {
                    continue;
                };
                // A kernel module with two import paths is one module.
                if !seen_kernels.insert(module)
                    || !kernel_exports(env, module, name, namespace, interner)
                {
                    continue;
                }
                (Some(module), Some(canonical))
            }
            Role::Compiled { .. } | Role::CompiledVeneer { .. } => {
                if !compiled
                    .get(row.dotted)
                    .is_some_and(|exports| exports.of(namespace).contains(name))
                {
                    continue;
                }
                (None, None)
            }
            Role::Retired | Role::DocOnly { .. } => continue,
        };
        if found.len() >= ceiling {
            return None;
        }
        let last = segments.last().copied()?;
        let qualifier = match canonical {
            Some(canonical) if !bare_import_binds(row.dotted, last) => canonical,
            _ => last,
        };
        let imported = env
            .import_scope
            .imported_modules
            .iter()
            .any(|identity| match identity {
                ModuleIdentity::Kernel(module) => Some(*module) == kernel,
                ModuleIdentity::Source(path) => path
                    .iter()
                    .map(|seg| interner.resolve(*seg))
                    .eq(row.dotted.split('.').map(Some)),
            });
        found.push(Exporter {
            home: StdlibHome {
                module: row.dotted.into(),
                qualifier: qualifier.into(),
            },
            imported,
        });
    }
    Some(found)
}
