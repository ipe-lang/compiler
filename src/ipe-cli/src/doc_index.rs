//! The one index every `ipe doc` member lookup answers from.
//!
//! Each exposed member of every documented standard-library module is one
//! [`Row`], documented or not; so is each built-in type every module sees
//! without an import, and each constructor source can name of a built-in
//! union. Each row is filed under every key that names it ([`member_keys`]). A
//! key holds a [`RowSet`], which is non-empty by construction; a key two rows
//! share is an explicit ambiguity, never a silent pick of one, unless the key
//! spells one of them in full.
//!
//! The rows carry names only. The checked signature is computed for the hit
//! alone, by type-checking its one module, so building the index never
//! type-checks the whole standard library.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ipe_canon::builtins::BUILTIN_UNIONS;
use ipe_intern::Interner;
use ipe_kernels::{BUILTIN_TYPES, BuiltinRow, KernelHome};
use ipe_stdlib::{Role, STDLIB, StdlibModule};
use ipe_syntax::{Exposed, Exposing};

/// The built-in types with no documentation entry, each with why.
///
/// Every other [`BUILTIN_TYPES`] row is documented or declared by a
/// standard-library module; a test holds the three sets disjoint and complete.
pub const INTERNAL_BUILTINS: &[(&str, &str)] = &[
    (
        "Event",
        "a view-lowering head: only the lowerer's event arms produce it, no stdlib signature names it",
    ),
    (
        "LayoutContext",
        "the UI runtime's layout context: no kernel scheme or stdlib signature names it",
    ),
    (
        "Session",
        "a runtime-implicit opaque carrier: no kernel scheme or stdlib signature names it",
    ),
    (
        "Store",
        "a runtime-implicit opaque carrier: the typed store a program names is `Ipe.Db.Store.Store`",
    ),
    (
        "VNode",
        "a runtime-implicit virtual-DOM node: a view is an `Element`, `Html`, `Screen` or `Lines`",
    ),
];

/// A parsed lookup key: one or more non-empty dotted segments, no whitespace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(String);

impl Key {
    /// `text` as a key, or `None` when it is not dotted segments.
    pub fn parse(text: &str) -> Option<Self> {
        let well_formed = !text.is_empty()
            && text
                .split('.')
                .all(|segment| !segment.is_empty() && !segment.chars().any(char::is_whitespace));
        well_formed.then(|| Self(text.to_owned()))
    }
}

/// The position of a row in [`DocIndex::rows`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RowId(usize);

/// The rows one key names: at least one, by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RowSet {
    first: RowId,
    rest: Vec<RowId>,
}

impl RowSet {
    /// Add `id`, unless the set already holds it.
    fn add(&mut self, id: RowId) {
        if self.first != id && !self.rest.contains(&id) {
            self.rest.push(id);
        }
    }

    fn ids(&self) -> impl Iterator<Item = RowId> + '_ {
        std::iter::once(self.first).chain(self.rest.iter().copied())
    }
}

/// One documented name: a module member, a built-in type, or a built-in
/// constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    /// An exposed member of a standard-library module.
    Member {
        /// The owning module's registry row.
        module: &'static StdlibModule,
        /// The member's name as exposed.
        name: String,
    },
    /// A built-in type no module declares.
    Builtin(&'static BuiltinRow),
    /// A source-visible constructor of a built-in union.
    Ctor {
        /// The union's type name.
        union: &'static str,
        /// The constructor's name.
        ctor: &'static str,
    },
}

impl PartialOrd for Row {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Row {
    /// Qualified-key order; a qualified key is unique per variant.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.qualified(), self.rank()).cmp(&(other.qualified(), other.rank()))
    }
}

impl Row {
    /// The fully qualified key: `Ipe.File.readFile`, `SqlValue`,
    /// `Ipe.Tea.WebApp`, `SqlValue.SqlInt`.
    pub fn qualified(&self) -> String {
        match self {
            Self::Member { module, name } => format!("{}.{name}", module.dotted),
            Self::Builtin(row) => builtin_qualified(row),
            Self::Ctor { union, ctor } => format!("{union}.{ctor}"),
        }
    }

    /// The variant's place among rows of one qualified key.
    const fn rank(&self) -> u8 {
        match self {
            Self::Builtin(_) => 0,
            Self::Ctor { .. } => 1,
            Self::Member { .. } => 2,
        }
    }
}

/// The qualified key of built-in `row`: its name, under its home when it has one.
pub fn builtin_qualified(row: &BuiltinRow) -> String {
    match row.home() {
        KernelHome::Builtin => row.name().to_owned(),
        KernelHome::Module(home) => format!("{home}.{}", row.name()),
    }
}

/// What a key names.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolved<'a> {
    /// Exactly one row.
    One(&'a Row),
    /// More than one row, in qualified-key order.
    Ambiguous(Vec<&'a Row>),
}

/// Why the index could not be built.
#[derive(Debug)]
pub enum DocIndexError {
    /// A registered module's embedded source did not parse.
    Parse {
        /// The module's dotted name.
        module: &'static str,
        /// The parser's diagnostic.
        diagnostic: Box<ipe_diagnostics::Diagnostic>,
    },
    /// The built-in constructor table could not be derived.
    Builtins(Box<ipe_diagnostics::Diagnostic>),
}

impl fmt::Display for DocIndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { module, diagnostic } => {
                write!(f, "parse error in {module}: {diagnostic:?}")
            }
            Self::Builtins(diagnostic) => {
                write!(f, "built-in constructor table: {diagnostic:?}")
            }
        }
    }
}

/// Every exposed standard-library member and documented built-in, filed under
/// every key that names it.
#[derive(Debug, Default)]
pub struct DocIndex {
    rows: Vec<Row>,
    by_key: BTreeMap<Key, RowSet>,
    #[cfg(test)]
    declared: Vec<(&'static BuiltinRow, &'static str)>,
}

/// Every trailing segment run of module path `dotted`, the full path first.
///
/// `Ipe.Ui.Input` yields itself, `Ui.Input`, and `Input`: the one rule by which
/// a partial module path names a module, at every depth.
pub fn module_suffixes(dotted: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(dotted), |path| {
        path.split_once('.').map(|(_, tail)| tail)
    })
}

/// Every key naming member `name` of module `dotted`: the qualified key, the
/// key under each proper suffix of the module path, and the bare name.
///
/// The suffixes are the spellings `import … as` binds by default: `Ipe.Ui.Input`
/// is reachable as `Ui.Input` and `Input`, so `Input.labelHidden` names its
/// member. The resolver's own alias table is import-driven and private to the
/// canonicaliser, so the rule is stated here over the dotted path.
pub fn member_keys(dotted: &str, name: &str) -> Vec<String> {
    let mut keys: Vec<String> = module_suffixes(dotted)
        .map(|suffix| format!("{suffix}.{name}"))
        .collect();
    keys.push(name.to_owned());
    keys
}

impl DocIndex {
    /// The index over `members`, each `(module, name)` one row.
    #[cfg(test)]
    pub fn from_members(
        members: impl IntoIterator<Item = (&'static StdlibModule, String)>,
    ) -> Self {
        Self::from_rows(members.into_iter().map(|(module, name)| {
            let keys = member_keys(module.dotted, &name);
            (Row::Member { module, name }, keys)
        }))
    }

    /// The index over `rows`, each filed under its keys; a row listed twice is
    /// one row under the union of its keys.
    fn from_rows(rows: impl IntoIterator<Item = (Row, Vec<String>)>) -> Self {
        let mut unique: BTreeMap<Row, BTreeSet<String>> = BTreeMap::new();
        for (row, keys) in rows {
            unique.entry(row).or_default().extend(keys);
        }
        let mut index = Self::default();
        for (row, keys) in unique {
            let id = RowId(index.rows.len());
            for key in keys {
                let Some(key) = Key::parse(&key) else {
                    continue;
                };
                match index.by_key.get_mut(&key) {
                    Some(set) => set.add(id),
                    None => {
                        index.by_key.insert(
                            key,
                            RowSet {
                                first: id,
                                rest: Vec::new(),
                            },
                        );
                    }
                }
            }
            index.rows.push(row);
        }
        index
    }

    /// The index over every documented [`STDLIB`] member and every documented
    /// built-in type and constructor.
    ///
    /// A kernel module's members are `kernel_members(dotted)`, the names its
    /// kernel documentation lists; a module with a source exposes what its
    /// `exposing` clause names.
    ///
    /// A built-in type is one row unless [`INTERNAL_BUILTINS`] lists it or a
    /// module that reaches it declares and exposes it, which makes that
    /// module's member its entry ([`Self::declared`]). A module member that
    /// re-exports a documented built-in type it does not declare is filed under
    /// the built-in row, so one type has one entry.
    ///
    /// # Errors
    /// [`DocIndexError::Parse`] when a registered source does not parse;
    /// [`DocIndexError::Builtins`] when the built-in constructor table cannot
    /// be derived.
    pub fn build(kernel_members: impl Fn(&str) -> Vec<String>) -> Result<Self, DocIndexError> {
        let mut members: Vec<(&'static StdlibModule, String)> = Vec::new();
        let mut declared_types: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
        for module in STDLIB {
            let (source, exposure) = match module.role {
                Role::Retired => continue,
                Role::Kernel { veneer } => {
                    members.extend(
                        kernel_members(module.dotted)
                            .into_iter()
                            .map(|n| (module, n)),
                    );
                    // A kernel module's types (`Crypto.Key`, `Http.HttpMethod`)
                    // are declared by its veneer, not its kernel table.
                    let Some(source) = veneer else {
                        continue;
                    };
                    (source, Exposure::TypesOnly)
                }
                Role::Compiled { source, .. }
                | Role::CompiledVeneer { source, .. }
                | Role::DocOnly { source } => (source, Exposure::Every),
            };
            let surface = module_surface(module.dotted, source, exposure)?;
            members.extend(surface.exposed.into_iter().map(|n| (module, n)));
            declared_types.insert(module.dotted, surface.declared);
        }
        // A derived member is named by no source and no kernel table.
        members.extend(ipe_kernels::DERIVED_MEMBERS.iter().filter_map(|derived| {
            let module = STDLIB.iter().find(|m| m.dotted == derived.module)?;
            Some((module, derived.name.to_owned()))
        }));
        let module_declares = |dotted: &str, name: &str| {
            declared_types
                .get(dotted)
                .is_some_and(|types| types.contains(name))
        };
        let exposed: BTreeSet<(&str, &str)> = members
            .iter()
            .map(|(module, name)| (module.dotted, name.as_str()))
            .collect();

        #[cfg(test)]
        let mut declared = Vec::new();
        let mut documented: Vec<&'static BuiltinRow> = Vec::new();
        for row in BUILTIN_TYPES {
            if is_internal(row) {
                continue;
            }
            let owner = STDLIB.iter().map(|m| m.dotted).find(|dotted| {
                reached_through(row, dotted)
                    && module_declares(dotted, row.name())
                    && exposed.contains(&(*dotted, row.name()))
            });
            match owner {
                #[cfg(test)]
                Some(dotted) => declared.push((row, dotted)),
                #[cfg(not(test))]
                Some(_) => {}
                None => documented.push(row),
            }
        }

        let mut rows: Vec<(Row, Vec<String>)> = Vec::new();
        for (module, name) in members {
            let keys = member_keys(module.dotted, &name);
            let reexported =
                if name.starts_with(char::is_uppercase) && !module_declares(module.dotted, &name) {
                    reexport_target(&documented, module.dotted, &name)
                } else {
                    None
                };
            let row = reexported.map_or(Row::Member { module, name }, Row::Builtin);
            rows.push((row, keys));
        }
        for row in &documented {
            rows.push((Row::Builtin(row), builtin_keys(row)));
        }
        rows.extend(ctor_rows(&documented)?);
        let index = Self::from_rows(rows);
        #[cfg(test)]
        let index = Self { declared, ..index };
        Ok(index)
    }

    /// Every row, in qualified-key order.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// Every built-in type a module declares, with that module's dotted name;
    /// the module's member is its entry.
    #[cfg(test)]
    pub fn declared(&self) -> &[(&'static BuiltinRow, &'static str)] {
        &self.declared
    }

    /// What `text` names, or `None` when it names no row.
    ///
    /// A key that spells one of its rows' qualified key in full names that row
    /// alone: `Color` is the built-in `Color`, though `Ipe.Css` exposes one too.
    pub fn resolve(&self, text: &str) -> Option<Resolved<'_>> {
        let set = self.by_key.get(&Key::parse(text)?)?;
        let mut rows: Vec<&Row> = set
            .ids()
            .filter_map(|RowId(at)| self.rows.get(at))
            .collect();
        rows.sort();
        if let Some(canonical) = rows.iter().find(|row| row.qualified() == text) {
            return Some(Resolved::One(canonical));
        }
        match rows.as_slice() {
            [] => None,
            [one] => Some(Resolved::One(one)),
            _ => Some(Resolved::Ambiguous(rows)),
        }
    }
}

/// Whether [`INTERNAL_BUILTINS`] lists `row`.
fn is_internal(row: &BuiltinRow) -> bool {
    let qualified = builtin_qualified(row);
    INTERNAL_BUILTINS.iter().any(|(name, _)| *name == qualified)
}

/// Whether source reaches `row` through module `dotted`: its home, the module
/// that declares it, or a module a qualifier it is reachable through names.
fn reached_through(row: &BuiltinRow, dotted: &str) -> bool {
    matches!(row.home(), KernelHome::Module(home) if home == dotted)
        || row.declared_in() == Some(dotted)
        || row.qualified_via().iter().any(|via| {
            ipe_canon::STDLIB_MODULE_QUALIFIERS
                .iter()
                .any(|(segments, qualifier)| qualifier == via && segments.join(".") == dotted)
        })
}

/// The documented built-in row a member `name` of module `dotted` re-exports:
/// one reached through `dotted`, else the empty-home row of that name.
fn reexport_target(
    documented: &[&'static BuiltinRow],
    dotted: &str,
    name: &str,
) -> Option<&'static BuiltinRow> {
    let named = || documented.iter().copied().filter(|row| row.name() == name);
    named()
        .find(|row| reached_through(row, dotted))
        .or_else(|| named().find(|row| row.home() == KernelHome::Builtin))
}

/// Every key naming built-in `row`: the bare name, the module keys of its
/// home, and the key under each qualifier it is reachable through.
fn builtin_keys(row: &BuiltinRow) -> Vec<String> {
    let mut keys = match row.home() {
        KernelHome::Builtin => vec![row.name().to_owned()],
        KernelHome::Module(home) => member_keys(home, row.name()),
    };
    keys.extend(
        row.qualified_via()
            .iter()
            .map(|via| format!("{via}.{}", row.name())),
    );
    keys
}

/// A row per source-visible constructor of each documented empty-home built-in
/// union, keyed `Ctor`, `Type.Ctor`, and `Home.Ctor` when the union is
/// reachable qualified.
///
/// The constructor list is the compiler's own: [`BUILTIN_UNIONS`] in
/// declaration order, less the sealed constructors source can never name.
///
/// # Errors
/// [`DocIndexError::Builtins`] when the constructor table cannot be derived.
fn ctor_rows(documented: &[&'static BuiltinRow]) -> Result<Vec<(Row, Vec<String>)>, DocIndexError> {
    let visible = visible_ctors()?;
    let mut rows = Vec::new();
    for union in BUILTIN_UNIONS {
        let is_documented = documented
            .iter()
            .any(|row| row.home() == KernelHome::Builtin && row.name() == union.type_name);
        if !is_documented {
            continue;
        }
        for (ctor, _, _) in union.ctors {
            if !visible.contains(&(union.type_name, *ctor)) {
                continue;
            }
            let mut keys = vec![(*ctor).to_owned(), format!("{}.{ctor}", union.type_name)];
            keys.extend(union.qualified_home.map(|home| format!("{home}.{ctor}")));
            rows.push((
                Row::Ctor {
                    union: union.type_name,
                    ctor,
                },
                keys,
            ));
        }
    }
    Ok(rows)
}

/// Every `(union, constructor)` of [`BUILTIN_UNIONS`] source may name.
///
/// # Errors
/// [`DocIndexError::Builtins`] when the constructor table cannot be derived.
pub fn visible_ctors() -> Result<BTreeSet<(&'static str, &'static str)>, DocIndexError> {
    let mut interner = Interner::new();
    let table = ipe_types::Builtins::new(&mut interner)
        .and_then(|builtins| builtins.ctor_schemes(&mut interner))
        .map_err(|diagnostic| DocIndexError::Builtins(Box::new(diagnostic)))?;
    let named: BTreeSet<(&str, &str)> = table
        .schemes
        .iter()
        .filter_map(|((_, union, ctor), _)| {
            Some((interner.resolve(*union)?, interner.resolve(*ctor)?))
        })
        .collect();
    Ok(BUILTIN_UNIONS
        .iter()
        .flat_map(|union| {
            union
                .ctors
                .iter()
                .map(move |(ctor, _, _)| (union.type_name, *ctor))
        })
        .filter(|pair| named.contains(pair))
        .collect())
}

/// Which exposed names [`exposed_names`] keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exposure {
    /// Values, unions and aliases.
    Every,
    /// Unions and aliases only.
    TypesOnly,
}

/// What one module source exposes and which types it declares.
struct Surface {
    /// The exposed names, kept per [`Exposure`].
    exposed: Vec<String>,
    /// Every union and alias the source declares.
    declared: BTreeSet<String>,
}

/// The names `source`'s `exposing` clause names, kept per `exposure`; for `exposing (..)`, every
/// top-level value, union and alias.
///
/// # Errors
/// [`DocIndexError::Parse`] when `source` does not parse.
#[cfg(test)]
pub fn exposed_names(
    module: &'static str,
    source: &str,
    exposure: Exposure,
) -> Result<Vec<String>, DocIndexError> {
    module_surface(module, source, exposure).map(|surface| surface.exposed)
}

/// `source`'s exposed names, kept per `exposure`, and its declared types.
///
/// # Errors
/// [`DocIndexError::Parse`] when `source` does not parse.
fn module_surface(
    module: &'static str,
    source: &str,
    exposure: Exposure,
) -> Result<Surface, DocIndexError> {
    let mut interner = Interner::new();
    let parsed = ipe_parse::parse_module(source, &mut interner).map_err(|diagnostic| {
        DocIndexError::Parse {
            module,
            diagnostic: Box::new(diagnostic),
        }
    })?;
    let types: Vec<ipe_intern::Symbol> = parsed
        .unions
        .iter()
        .map(|u| u.value.name.value)
        .chain(parsed.aliases.iter().map(|a| a.value.name.value))
        .collect();
    let symbols: Vec<ipe_intern::Symbol> = match &parsed.exposing.value {
        Exposing::List(items) => items
            .iter()
            .filter_map(|item| match &item.value {
                Exposed::Value(symbol) => (exposure == Exposure::Every).then_some(*symbol),
                Exposed::Type(symbol, _) => Some(*symbol),
            })
            .collect(),
        Exposing::All => parsed
            .values
            .iter()
            .filter(|_| exposure == Exposure::Every)
            .map(|v| v.value.name.value)
            .chain(types.iter().copied())
            .collect(),
    };
    let named = |symbols: Vec<ipe_intern::Symbol>| {
        symbols
            .into_iter()
            .filter_map(|symbol| interner.resolve(symbol).map(str::to_owned))
    };
    Ok(Surface {
        exposed: named(symbols).collect(),
        declared: named(types).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(dotted: &str) -> &'static StdlibModule {
        STDLIB
            .iter()
            .find(|m| m.dotted == dotted)
            .expect("a registered module")
    }

    fn fixture() -> DocIndex {
        DocIndex::from_members([
            (module("Ipe.File"), "readFile".to_owned()),
            (module("Ipe.Parser"), "int".to_owned()),
            (module("Ipe.Url.Parser"), "int".to_owned()),
            (module("Ipe.Ui.Input"), "labelHidden".to_owned()),
        ])
    }

    fn builtin(name: &str) -> &'static BuiltinRow {
        BUILTIN_TYPES
            .iter()
            .find(|r| r.name() == name && r.home() == KernelHome::Builtin)
            .expect("a built-in row")
    }

    #[test]
    fn a_member_is_filed_under_its_qualified_key_each_suffix_and_its_bare_name() {
        assert_eq!(
            member_keys("Ipe.Ui.Input", "labelHidden"),
            [
                "Ipe.Ui.Input.labelHidden",
                "Ui.Input.labelHidden",
                "Input.labelHidden",
                "labelHidden"
            ]
        );
        let index = fixture();
        for key in ["readFile", "File.readFile", "Ipe.File.readFile"] {
            assert!(
                matches!(index.resolve(key), Some(Resolved::One(row)) if row.qualified() == "Ipe.File.readFile"),
                "{key}"
            );
        }
        assert!(matches!(
            index.resolve("Input.labelHidden"),
            Some(Resolved::One(row)) if row.qualified() == "Ipe.Ui.Input.labelHidden"
        ));
    }

    #[test]
    #[allow(clippy::panic)] // a wrong variant in a unit test IS the failure
    fn a_shared_suffix_lists_every_owner_and_picks_none() {
        let index = fixture();
        let Some(Resolved::Ambiguous(rows)) = index.resolve("Parser.int") else {
            panic!("`Parser.int` names two members");
        };
        let owners: Vec<String> = rows.iter().map(|r| r.qualified()).collect();
        assert_eq!(owners, ["Ipe.Parser.int", "Ipe.Url.Parser.int"]);
        assert!(matches!(
            index.resolve("Url.Parser.int"),
            Some(Resolved::One(row)) if row.qualified() == "Ipe.Url.Parser.int"
        ));
    }

    #[test]
    fn a_malformed_or_unknown_key_names_nothing() {
        let index = fixture();
        for key in [
            "",
            " ",
            "File.",
            ".readFile",
            "File..readFile",
            "read File",
            "zzqqxx",
        ] {
            assert_eq!(index.resolve(key), None, "{key:?}");
        }
    }

    #[test]
    fn a_member_listed_twice_is_one_row() {
        let index = DocIndex::from_members([
            (module("Ipe.File"), "readFile".to_owned()),
            (module("Ipe.File"), "readFile".to_owned()),
        ]);
        assert_eq!(index.rows().len(), 1);
        assert!(matches!(index.resolve("readFile"), Some(Resolved::One(_))));
    }

    #[test]
    fn a_key_spelling_one_row_in_full_names_that_row_alone() {
        let index = DocIndex::from_rows([
            (Row::Builtin(builtin("Color")), vec!["Color".to_owned()]),
            (
                Row::Member {
                    module: module("Ipe.Css"),
                    name: "Color".to_owned(),
                },
                member_keys("Ipe.Css", "Color"),
            ),
        ]);
        assert!(matches!(
            index.resolve("Color"),
            Some(Resolved::One(Row::Builtin(row))) if row.name() == "Color"
        ));
        assert!(matches!(
            index.resolve("Css.Color"),
            Some(Resolved::One(row)) if row.qualified() == "Ipe.Css.Color"
        ));
    }

    #[test]
    fn a_shared_key_spelling_no_row_in_full_stays_ambiguous() {
        let index = DocIndex::from_rows([
            (Row::Builtin(builtin("Color")), vec!["Shade".to_owned()]),
            (
                Row::Member {
                    module: module("Ipe.Css"),
                    name: "Color".to_owned(),
                },
                vec!["Shade".to_owned()],
            ),
        ]);
        assert!(matches!(
            index.resolve("Shade"),
            Some(Resolved::Ambiguous(rows)) if rows.len() == 2
        ));
    }

    #[test]
    fn a_builtin_constructor_is_filed_under_its_union() {
        let rows = ctor_rows(&[builtin("SqlValue")]).expect("the constructor table");
        let (row, keys) = rows
            .iter()
            .find(|(row, _)| row.qualified() == "SqlValue.SqlInt")
            .expect("`SqlInt` is a source-visible `SqlValue` constructor");
        assert_eq!(
            row,
            &Row::Ctor {
                union: "SqlValue",
                ctor: "SqlInt"
            }
        );
        assert!(keys.iter().any(|k| k == "SqlInt"));
        assert!(keys.iter().any(|k| k == "SqlValue.SqlInt"));
    }

    #[test]
    fn a_sealed_builtin_constructor_has_no_row() {
        let rows = ctor_rows(&[builtin("StreamId")]).expect("the constructor table");
        assert!(
            rows.is_empty(),
            "a sealed constructor source cannot name is no entry: {rows:?}"
        );
    }

    #[test]
    fn every_internal_builtin_names_a_real_row() {
        for (name, reason) in INTERNAL_BUILTINS {
            assert!(
                BUILTIN_TYPES.iter().any(|r| builtin_qualified(r) == *name),
                "INTERNAL_BUILTINS lists `{name}`, which no BUILTIN_TYPES row is"
            );
            assert!(!reason.is_empty(), "`{name}` carries no reason");
        }
    }
}
