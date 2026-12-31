//! The two type levels of inference, ported from the supported subset of
//! `Ipe.Type.Type` (derivative of elm/compiler's `Type.Type`, BSD-3-Clause).
//!
//! * [`Ty`] — the *resolved*, immutable, canonical type read back after the
//!   solver settles. This is what [`crate::SolvedTypes`] hands to the lowerer.
//! * [`Content`] / [`FlatType`] — the *solver-level* descriptors stored inside
//!   union-find nodes during inference. The lattice spans functions,
//!   type-constructor applications, unit, tuples, records with a row tail, and
//!   super-typed variables (`comparable` / `number`, see [`TyBounds`]).
//!
//! # Open records (row-poly)
//!
//! Row-polymorphic records mirror `../ipe`'s `TRecord (Map …) (Maybe var)` /
//! `Record1 map var` / `EmptyRecord1`.
//!
//! * [`RowTail::Closed`] — field set is exact (the common case for all
//!   user-written records).
//! * [`RowTail::Open(u32)`] — the record can absorb extra fields via the row
//!   variable whose representative id is carried here; the `u32` is consistent
//!   with [`Ty::Var`]'s id space.
//!
//! At the solver level, [`FlatType::EmptyRecord`] is the closed-tail sentinel
//! (mirrors `EmptyRecord1`); an open tail is a plain [`Content::Flex`] variable.
//! The only open record currently is the `Web.tea` kernel cfg record, which
//! absorbs optional fields (`head` / `consoleAuth` / `guard` / `status` …)
//! without forcing every app to enumerate empty optionals.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use ipe_canon::ast as canon;
use ipe_diagnostics::{Span, TypeClass};
use ipe_intern::{Interner, Symbol};
use ipe_kernels::StdlibKernel;

use crate::homed::ModuleHome;
use crate::unionfind::VarId;

/// A resolved type (post-solve, immutable).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Ty {
    /// A type variable. Carries a raw `u32` from ONE OF TWO DISJOINT id
    /// spaces (AUD-13):
    ///
    /// 1. **Annotation-symbol space** — [`ipe_intern::Symbol::as_raw`] of a
    ///    source-level type-variable name (`a`, `msg`, a kernel scheme's
    ///    `tv_a`/`tv_e` placeholder, a declared ADT type param, including one
    ///    spelled `any`). Every `Ty` built from a canonicalized annotation
    ///    ([`crate::ty::from_canon`], ctor schemes, kernel schemes) lives
    ///    here. The wildcard is never a `Var`: it is [`Ty::Wildcard`].
    /// 2. **Solver-representative space** — a [`crate::unionfind::VarId`]
    ///    (itself a bare `u32` alias, see `unionfind.rs`) surviving past
    ///    [`crate::constrain::zonk`]. These ids are tagged with
    ///    [`SOLVER_VAR_TAG`] before being stored here so they can never
    ///    numerically collide with an annotation-symbol raw: both spaces are
    ///    independent small sequential counters starting at 0.
    ///
    /// A `Ty` containing a tagged (solver-space) `Var` must never be fed to
    /// `instantiate_in`/`instantiate_tracked`/`instantiate_logging_wildcards` — those
    /// only handle annotation-space ids. A tagged raw is an opaque key
    /// (`crate::doc::ty_to_doc`'s `VarNamer`, `SolvedTypes::poly_var_map`):
    /// readers compare it whole and never recover the bare
    /// [`crate::unionfind::VarId`].
    Var(u32),
    /// The wildcard `any` of an annotation.
    ///
    /// Each occurrence instantiates to its own fresh unknown; it names no
    /// variable, so no other occurrence and no declared parameter shares it.
    /// Only annotation-built types carry it; a solved type never does.
    Wildcard,
    /// A function `arg -> result`.
    Fun(Box<Self>, Box<Self>),
    /// A type-constructor application. `module` is the defining module (empty
    /// for built-ins like `Int` / `String` that have no user home); `name` is
    /// the interned type name; `args` its type arguments.
    Con {
        module: Vec<Symbol>,
        name: Symbol,
        args: Vec<Self>,
    },
    /// The unit type `()`.
    Unit,
    /// An anonymous product (tuple) type `(T1, T2, ...)`. Invariant: arity ≥ 2 —
    /// a 0-tuple is [`Ty::Unit`] and a 1-tuple is just its element.
    Tuple(Vec<Self>),
    /// A record type `{ x : Int, y : Bool }`, keyed by field name. The
    /// [`BTreeMap`] fixes iteration order (by [`Symbol`]); consumers that need a
    /// source-like order re-sort by the resolved field name.
    ///
    /// The [`RowTail`] distinguishes closed records (field set exact) from open
    /// records (extra fields flow into a row variable: a row-polymorphic
    /// signature, a record a field read or update left unpinned, a kernel cfg
    /// record).
    Record(BTreeMap<Symbol, Self>, RowTail),
}

impl Ty {
    /// Whether any type variable or open record row occurs in the type.
    #[must_use]
    pub fn holds_variable(&self) -> bool {
        let mut pending: Vec<&Self> = vec![self];
        while let Some(ty) = pending.pop() {
            match ty {
                Self::Var(_) | Self::Record(_, RowTail::Open(_)) => return true,
                Self::Wildcard | Self::Unit => {}
                Self::Fun(arg, result) => {
                    pending.push(arg);
                    pending.push(result);
                }
                Self::Con { args, .. } | Self::Tuple(args) => pending.extend(args),
                Self::Record(fields, RowTail::Closed) => pending.extend(fields.values()),
            }
        }
        false
    }
}

/// Reserved high bit marking a [`Ty::Var`] raw as solver-representative space
/// (a tagged [`VarId`]) rather than annotation-symbol space (a
/// [`ipe_intern::Symbol`] raw). See [`Ty::Var`]'s doc comment (AUD-13) for the
/// full rationale. Both id spaces are independent counters starting at 0 and
/// allocate nowhere near 2^31 entries in any real compiled program, so this
/// bit can never collide with a genuine id from either space.
const SOLVER_VAR_TAG: u32 = 1 << 31;

// The tag is a single non-zero bit, so every id below it is untagged and
// `VarCeiling::SOLVER` is exactly the count of distinct tagged ids.
// IPE-RUST-AUDIT:ACCEPTED — compile-time `const` assertion (not a runtime panic); it fails the build if the tag stops being a single non-zero bit
const _: () = assert!(SOLVER_VAR_TAG.is_power_of_two() && SOLVER_VAR_TAG > 0);

/// Tag a solver [`VarId`] for storage in a [`Ty::Var`].
///
/// Marks it as solver-representative space (from [`crate::constrain::zonk`])
/// so no reader can misinterpret it as an annotation symbol.
#[must_use]
pub const fn tag_solver_var(id: VarId) -> u32 {
    id | SOLVER_VAR_TAG
}

/// True iff a [`Ty::Var`] raw is solver-representative space.
///
/// I.e. tagged by [`tag_solver_var`] rather than an annotation-symbol raw.
/// Callers that resolve a `Ty::Var` raw through the interner MUST skip
/// that resolution when this returns true — a tagged raw is structurally
/// guaranteed to never be a real interned symbol. Every table keyed by solver variables
/// (`SolvedTypes::poly_var_map`) stores the tagged form only, so a reader
/// answers for a tagged raw by exact lookup and for an untagged raw (an
/// annotation symbol) not at all; probing both forms would match a symbol
/// against a variable key.
#[must_use]
pub const fn is_solver_var(raw: u32) -> bool {
    raw & SOLVER_VAR_TAG != 0
}

/// A solver variable as a table key: always the tagged raw `zonk` writes into a [`Ty::Var`].
///
/// The field is private, so a key is built only from a [`VarId`] (tagging
/// it) or from a raw that already carries the tag; an annotation-symbol raw
/// has no `SolverVar`. A table keyed by solver variables
/// (`SolvedTypes::poly_var_map`) therefore cannot hold, or be probed with,
/// an untagged raw.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct SolverVar(u32);

impl SolverVar {
    /// The key of a union-find variable.
    #[must_use]
    pub const fn from_var(id: VarId) -> Self {
        Self(tag_solver_var(id))
    }

    /// The key a [`Ty::Var`] raw names, or `None` for an annotation-symbol raw.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        if is_solver_var(raw) {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// The tagged [`Ty::Var`] raw.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// The union-find variable this key names.
    #[must_use]
    pub const fn var(self) -> VarId {
        self.0 & !SOLVER_VAR_TAG
    }
}

/// The exclusive upper bound on the dense ids a renumbering may mint.
///
/// Held in `1..=SOLVER_VAR_TAG`: an id below the bound never carries the tag
/// bit, so tagging it can neither alias another id nor read back as an
/// annotation symbol. Built only through [`Self::SOLVER`] or [`Self::at_most`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct VarCeiling(u32);

impl VarCeiling {
    /// The full solver-variable space: ids `0..2^31`.
    pub const SOLVER: Self = Self(SOLVER_VAR_TAG);

    /// A ceiling of `n` ids, clamped to the solver-variable space.
    #[must_use]
    pub const fn at_most(n: NonZeroU32) -> Self {
        if n.get() > SOLVER_VAR_TAG {
            Self::SOLVER
        } else {
            Self(n.get())
        }
    }

    /// The exclusive upper bound.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// The tail of a record type's row variable — whether the record is closed
/// (field set exact) or open (extra fields flow into a named row variable).
///
/// On a solver read-back ([`crate::zonk`]) the tail is faithful: `Closed`
/// exactly when the record's row chain ends in `EmptyRecord`, `Open` over the
/// tagged representative exactly when it ends in a variable (`Flex`, `Rigid`
/// or `Super`), and the record's fields are the union of the fields along the
/// chain. Any other terminal, or a label repeated along the chain, is refused
/// by the read-back, never a value of this type. The emitted-type read-back
/// ([`crate::zonk_emitted`]) differs in one place: a chain ending in
/// a non-rigid variable reads `Closed`, the struct of its known fields the
/// backend emits.
///
/// Mirrors `Maybe String` on `TRecord (Map …) (Maybe String)` in
/// `../ipe/src/Ipe/AST/Canonical.hs:159`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RowTail {
    /// Closed record — no extension variable; the field set is exact.
    /// Corresponds to `Nothing` on the reference compiler `TRecord` / `EmptyRecord1`
    /// at the solver level.
    Closed,
    /// Open record — extra fields are absorbed by the row variable whose raw
    /// representative id is carried here. The id space is the same as
    /// [`Ty::Var`]'s, so `Open(n)` is the open tail linked to type variable
    /// `n`. Corresponds to `Just var` / `Content::Flex` at the solver level.
    Open(u32),
}

/// The field names of the kernel-managed `RetryPolicy e` record.
///
/// In [`BTreeMap`]/alphabetical order — the order the emitted Rust struct also
/// uses: `{ baseMs : Int, maxAttempts : Int, shouldRetry : e -> Bool,
/// strategy : BackoffStrategy }`.
///
/// This is the single source of truth for the field-name set. The type
/// checker interns exactly these strings for the `RetryPolicy` scheme, and the
/// lowering gate recognises the closed record by matching this exact set — a
/// record that is not exactly these four closed fields is not a `RetryPolicy`
/// and must not take the kernel-struct exemption.
pub const RETRY_POLICY_FIELDS: [&str; 4] = ["baseMs", "maxAttempts", "shouldRetry", "strategy"];

/// The super-type obligations a type variable carries: the operations a body
/// performs on it that only *some* types support.
///
/// A bare type variable is structurally parametric — the body passes it through
/// untouched, so any type works. The moment a body adds it (`x + x`), orders
/// it (`a > b`), or compares it for equality (`a == b`), the variable is no
/// longer "any type": it must be a type that supports that operation. Ipê's
/// relevant super-types are **Number** (the numeric operators `+ - *`, satisfied
/// by `Int` / `Float`), **Comparable** (the ordering comparisons `< > <= >=`,
/// satisfied by the scalar primitives), and **Equatable** (the equality
/// comparisons `== /=`, satisfied by every non-function type — Rust's
/// `PartialEq` is derivable for primitives, tuples, records, and enums but never
/// for a function).
///
/// Each obligation is one bit, so two variables that unify merge their
/// obligations with a bitwise OR ([`Self::union`]) — the merged variable owes
/// everything either side owed. The set is read back when generalising: a
/// variable that owes `Add` becomes a generic parameter bounded by Rust's
/// `Add` trait, and so on.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct TyBounds(u16);

/// Declare every obligation flag of [`TyBounds`] exactly once.
///
/// Each `Variant => NAME = n;` row becomes the private flag const
/// `NAME = 1 << n`, an entry of [`TyBounds::ALL_BITS`], a term of the `ALL`
/// union and the [`ObligationBit`] variant `Variant`, so a flag cannot be
/// declared without entering every coverage list the build-time proofs walk,
/// nor without a row in the exhaustive [`obligation_class`] match.
macro_rules! obligation_flags {
    ($($(#[$doc:meta])* $variant:ident => $name:ident = $bit:literal;)+) => {
        impl TyBounds {
            $($(#[$doc])* const $name: u16 = 1 << $bit;)+

            /// Every individual obligation bit as a single-bit set, one per flag.
            ///
            /// The use-site super-bound gate's completeness test walks this so a newly-added bit that no gate clause covers fails the
            /// build (an uncovered bit would vacuously admit a function type at a
            /// generic emission — the ipe-accepts-then-cargo-rejects seal break
            /// this guards).
            pub const ALL_BITS: &'static [Self] = &[$(Self(Self::$name)),+];

            /// The OR of every declared obligation flag.
            const ALL: u16 = $(Self::$name)|+;
        }

        /// One obligation flag of [`TyBounds`], by name.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum ObligationBit {
            $(#[doc = concat!("The `", stringify!($name), "` flag.")] $variant,)+
        }

        impl ObligationBit {
            /// Every obligation flag, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The single-bit obligation set this flag stands for.
            #[must_use]
            pub const fn bounds(self) -> TyBounds {
                match self {
                    $(Self::$variant => TyBounds(TyBounds::$name),)+
                }
            }
        }
    };
}

obligation_flags! {
    Add => ADD = 0;
    Sub => SUB = 1;
    Mul => MUL = 2;
    Ord => ORD = 3;
    Eq => EQ = 4;
    SetElem => SET_ELEM = 5;
    DictKey => DICT_KEY = 6;
    Show => SHOW = 7;
    /// The append obligation (`++` → `Appendable a ⊇ { String, List a }`).
    Append => APPEND = 8;
    /// The SQL-bind-parameter obligation: this variable is the ELEMENT type of
    /// a `List a` argument bound into `Db.exec` / `Db.query` / `Db.queryDecode`'s
    /// params position (raw scheme-var 0 for `exec`/`query`, var 1 for
    /// `queryDecode`). The Rust runtime can bind a bare `String` / `Int` /
    /// `Float` / `Bool` or the `SqlValue` ADT as a SQL parameter (each has a
    /// `From<T> for SqlParam` impl in `ipe_runtime::db`); nothing else does.
    /// Backend realises this as `T{n}: Into<ipe_runtime::db::SqlParam>`.
    /// Mirrors the Set/Dict comparable-key obligation shape: attached to a
    /// kernel's scheme var, propagated through union-find unification, and
    /// (unlike the comparable-key obligations) defaulted to `SqlValue` when a
    /// call-site instantiation is left completely unconstrained (an empty
    /// `List a` argument) — see the `sql_param` arm of the numeric-defaulting
    /// loop in `crate::lib`.
    SqlParam => SQL_PARAM = 10;
    /// The interpolation obligation: this variable is rendered by `{{…}}`
    /// string interpolation or passed as a `Log.*With` attribute. Satisfied by
    /// exactly the closed scalar set in `crate::super_bounds::INTERPOLABLE`
    /// (`String`, `Int`, `Float`, `Bool`, `Char`); the backend realises it as
    /// the sealed runtime trait `IpeInterpolate`, implemented for those five
    /// types only. Defaulted to `String` when a call-site instantiation is
    /// left completely unconstrained (an empty `Log.*With` attribute list).
    Interpolable => INTERPOLABLE = 11;
}

impl TyBounds {
    /// No obligation — a structurally-parametric variable.
    pub const EMPTY: Self = Self(0);

    /// The single-obligation sets, one per operator family.
    #[must_use]
    pub const fn add() -> Self {
        Self(Self::ADD)
    }
    #[must_use]
    pub const fn sub() -> Self {
        Self(Self::SUB)
    }
    #[must_use]
    pub const fn mul() -> Self {
        Self(Self::MUL)
    }
    /// The ordering obligation (`< > <= >=` → Rust `PartialOrd`).
    #[must_use]
    pub const fn ord() -> Self {
        Self(Self::ORD)
    }
    /// The equality obligation (`== /=` → Rust `PartialEq`).
    #[must_use]
    pub const fn eq() -> Self {
        Self(Self::EQ)
    }
    /// The Set-element obligation: this variable is used as a `Set` element, so
    /// it must be a Ipê `comparable` whose Rust backing — `BTreeSet<A>` —
    /// requires `A : Ord`. Distinct from [`Self::ord`] (which renders Rust
    /// `PartialOrd`, insufficient for `BTreeSet`'s key requirement): a generic
    /// `a -> Set a` must lift `Ord` onto its emitted type parameter.
    #[must_use]
    pub const fn set_elem() -> Self {
        Self(Self::SET_ELEM)
    }
    /// The Dict-key obligation: this variable is used as a `Dict` key, so it
    /// must be a Ipê `comparable` whose Rust backing — `HashMap<K, V>` with
    /// determinism-sorted key iteration — requires `K : Hash + Eq + Ord`.
    /// Distinct from [`Self::ord`] / [`Self::eq`] (which render `PartialOrd` /
    /// `PartialEq`, neither of which satisfies `HashMap`'s `Hash + Eq` nor the
    /// sorted-iteration `Ord`): a generic `a -> Dict a v` must lift the full
    /// trait set onto its emitted type parameter.
    #[must_use]
    pub const fn dict_key() -> Self {
        Self(Self::DICT_KEY)
    }
    /// The stringify obligation (`Debug.log` / `Error.toString` → Rust
    /// `IpeStringify`). Satisfied by every NON-FUNCTION type — every scalar
    /// primitive plus every codegen-emitted record/ADT gets a `IpeStringify` impl;
    /// a bare function does not. Same head/deep discipline as [`Self::eq`]: a
    /// function at the head (or nested) fails closed at type-check rather than
    /// emitting an unbounded generic `cargo` rejects.
    #[must_use]
    pub const fn show() -> Self {
        Self(Self::SHOW)
    }
    /// The append obligation (`++`). Satisfied by `String` and `List a` only.
    /// The lowerer dispatches to [`ipe_ir::BinOp::Append`] for `String` and
    /// [`ipe_ir::KernelFn::ListAppend`] for `List a`.
    #[must_use]
    pub const fn appendable() -> Self {
        Self(Self::APPEND)
    }
    /// The SQL-bind-parameter obligation — see [`Self::SQL_PARAM`].
    #[must_use]
    pub const fn sql_param() -> Self {
        Self(Self::SQL_PARAM)
    }
    /// The interpolation obligation — see [`Self::INTERPOLABLE`].
    #[must_use]
    pub const fn interpolable() -> Self {
        Self(Self::INTERPOLABLE)
    }

    /// Whether this set carries no obligation at all.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    #[must_use]
    pub const fn has_add(self) -> bool {
        self.0 & Self::ADD != 0
    }
    #[must_use]
    pub const fn has_sub(self) -> bool {
        self.0 & Self::SUB != 0
    }
    #[must_use]
    pub const fn has_mul(self) -> bool {
        self.0 & Self::MUL != 0
    }
    #[must_use]
    pub const fn has_ord(self) -> bool {
        self.0 & Self::ORD != 0
    }
    #[must_use]
    pub const fn has_eq(self) -> bool {
        self.0 & Self::EQ != 0
    }
    /// Whether the Set-element obligation is set.
    #[must_use]
    pub const fn has_set_elem(self) -> bool {
        self.0 & Self::SET_ELEM != 0
    }
    /// Whether the Dict-key obligation is set.
    #[must_use]
    pub const fn has_dict_key(self) -> bool {
        self.0 & Self::DICT_KEY != 0
    }
    /// Whether the stringify obligation is set (`→ Rust IpeStringify`).
    #[must_use]
    pub const fn has_show(self) -> bool {
        self.0 & Self::SHOW != 0
    }
    /// Whether the append obligation is set (`++` on `String` or `List _`).
    #[must_use]
    pub const fn has_append(self) -> bool {
        self.0 & Self::APPEND != 0
    }
    /// Whether the SQL-bind-parameter obligation is set — see
    /// [`Self::SQL_PARAM`].
    #[must_use]
    pub const fn has_sql_param(self) -> bool {
        self.0 & Self::SQL_PARAM != 0
    }
    /// Whether the interpolation obligation is set — see
    /// [`Self::INTERPOLABLE`].
    #[must_use]
    pub const fn has_interpolable(self) -> bool {
        self.0 & Self::INTERPOLABLE != 0
    }
    /// Whether this variable carries a Ipê `comparable`-key obligation — used as
    /// a `Set` element or a `Dict` key. Both are satisfied by exactly the Ipê
    /// `comparable` scalar primitives at type-check; the per-container Rust
    /// trait differences (`Ord` vs `Hash + Eq + Ord`) surface only at emission.
    #[must_use]
    pub const fn has_comparable_key(self) -> bool {
        self.0 & (Self::SET_ELEM | Self::DICT_KEY) != 0
    }

    /// Whether any numeric operator (`+ - *`) constrains this variable — i.e. it
    /// must be a `Number` (`Int` / `Float`).
    #[must_use]
    pub const fn has_number(self) -> bool {
        self.0 & (Self::ADD | Self::SUB | Self::MUL) != 0
    }

    /// The union of two obligation sets — what a merged variable owes.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The OR-fold of every entry in [`Self::ALL_BITS`] — a `const fn` so the
    /// completeness link below is a compile-time check, not a skippable test.
    const fn all_bits_union() -> u16 {
        let mut acc = 0u16;
        let mut rest = Self::ALL_BITS;
        while let [first, tail @ ..] = rest {
            acc |= first.0;
            rest = tail;
        }
        acc
    }
}

/// Build-time completeness link: `ALL_BITS` holds exactly the flags in `ALL`,
/// each once.
///
/// Both lists expand from the one `obligation_flags!` declaration, so a flag
/// cannot reach one list without the other. The length-vs-popcount equality
/// refuses two declared flags sharing a bit position, which would union to
/// `ALL` while listing one duty twice. Either drift fails the build, so the
/// use-site-clause completeness walk can never pass vacuously over a bit.
const _: () = {
    // IPE-RUST-AUDIT:ACCEPTED compile-time completeness assert — a `const` build
    // check evaluated at compile time, never a runtime panic path.
    assert!(
        TyBounds::all_bits_union() == TyBounds::ALL
            && TyBounds::ALL_BITS.len() == TyBounds::ALL.count_ones() as usize,
        "TyBounds::ALL_BITS must enumerate exactly the flags in TyBounds::ALL, each \
         once — two flags declared at one bit position break this build"
    );
};

/// How a generic emission discharges one obligation bit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ObligationClass {
    /// A Rust trait bound on the emitted type parameter discharges it, so an
    /// annotation variable may carry it.
    Traited,
    /// No Rust trait expresses it: lowering dispatches on the concrete type,
    /// so only a variable that solves to a concrete type may owe it, never an
    /// annotation variable.
    ConcreteOnly,
}

/// The class of the obligation `bit`, decided once for every bit.
///
/// An exhaustive match with no wildcard: declaring a new flag without
/// classifying it is a build error.
#[must_use]
pub const fn obligation_class(bit: ObligationBit) -> ObligationClass {
    match bit {
        ObligationBit::Add
        | ObligationBit::Sub
        | ObligationBit::Mul
        | ObligationBit::Ord
        | ObligationBit::Eq
        | ObligationBit::SetElem
        | ObligationBit::DictKey
        | ObligationBit::Show
        | ObligationBit::SqlParam
        | ObligationBit::Interpolable => ObligationClass::Traited,
        ObligationBit::Append => ObligationClass::ConcreteOnly,
    }
}

impl TyBounds {
    /// Every bit a Rust trait bound discharges ([`ObligationClass::Traited`]).
    pub const TRAITED: Self = Self::of_class(ObligationClass::Traited);

    /// Every bit only a concrete type meets ([`ObligationClass::ConcreteOnly`]).
    pub const CONCRETE_ONLY: Self = Self::of_class(ObligationClass::ConcreteOnly);

    /// The bits of `class`, folded from [`obligation_class`].
    const fn of_class(class: ObligationClass) -> Self {
        let mut acc = 0u16;
        let mut rest = ObligationBit::ALL;
        while let [bit, tail @ ..] = rest {
            let same = matches!(
                (obligation_class(*bit), class),
                (ObligationClass::Traited, ObligationClass::Traited)
                    | (ObligationClass::ConcreteOnly, ObligationClass::ConcreteOnly)
            );
            if same {
                acc |= bit.bounds().0;
            }
            rest = tail;
        }
        Self(acc)
    }

    /// The bits of this set only a concrete type meets.
    #[must_use]
    pub const fn concrete_only(self) -> Self {
        Self(self.0 & Self::CONCRETE_ONLY.0)
    }

    /// The bits of this set a Rust trait bound on a generic discharges.
    #[must_use]
    pub const fn traited(self) -> Self {
        Self(self.0 & Self::TRAITED.0)
    }
}

/// Build-time partition: the obligation classes cover every declared bit, and
/// no bit sits in two.
const _: () = {
    let traited = TyBounds::TRAITED.0;
    let concrete = TyBounds::CONCRETE_ONLY.0;
    // IPE-RUST-AUDIT:ACCEPTED compile-time partition assert — evaluated by the
    // build, never a runtime panic path.
    assert!(
        traited | concrete == TyBounds::ALL
            && traited & concrete == 0
            && ObligationBit::ALL.len() == TyBounds::ALL_BITS.len(),
        "the obligation classes must partition TyBounds::ALL"
    );
};

/// What an annotation variable's spelling declares about its bound.
///
/// Decided once per spelling by [`VarName::of_spelling`]; no other site reads
/// the text of a type-variable name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VarName {
    /// No class prefix: a fully parametric variable.
    Plain,
    /// A class prefix (`number`, `comparable1`, `equatableKey`): the variable
    /// carries exactly [`TyBounds::closure`] of the class.
    Class(TypeClass),
    /// The `compappend` prefix, which Ipê refuses: its `comparable` is
    /// scalar-only, so the name would admit only `String`.
    CompAppend,
}

/// The class prefixes, one row per [`TypeClass`] plus `compappend`.
///
/// A spelling declares the row whose prefix it starts with, so `number1` and
/// `comparableKey` are distinct variables of their class (the Elm rule).
const CLASS_PREFIXES: [(&str, VarName); 5] = [
    ("number", VarName::Class(TypeClass::Number)),
    ("comparable", VarName::Class(TypeClass::Comparable)),
    ("appendable", VarName::Class(TypeClass::Appendable)),
    ("equatable", VarName::Class(TypeClass::Equatable)),
    ("compappend", VarName::CompAppend),
];

/// The bit a declaration occupies in the prefix-table coverage mask.
const fn declaration_slot(name: VarName) -> u8 {
    match name {
        VarName::Plain => 0,
        VarName::Class(TypeClass::Number) => 1,
        VarName::Class(TypeClass::Comparable) => 2,
        VarName::Class(TypeClass::Appendable) => 3,
        VarName::Class(TypeClass::Equatable) => 4,
        VarName::CompAppend => 5,
    }
}

/// Build-time coverage: the prefix table names every class and `compappend`
/// exactly once, and never `Plain`.
const _: () = {
    let mut mask = 0u8;
    let mut rest: &[(&str, VarName)] = &CLASS_PREFIXES;
    while let [(_, name), tail @ ..] = rest {
        mask |= 1 << declaration_slot(*name);
        rest = tail;
    }
    // IPE-RUST-AUDIT:ACCEPTED compile-time coverage assert — evaluated by the
    // build, never a runtime panic path.
    assert!(
        mask == 0b11_1110 && CLASS_PREFIXES.len() == 5,
        "CLASS_PREFIXES must hold one row per TypeClass plus compappend"
    );
};

impl VarName {
    /// The declaration the type-variable spelling `name` makes.
    #[must_use]
    pub fn of_spelling(name: &str) -> Self {
        CLASS_PREFIXES
            .iter()
            .find(|(prefix, _)| name.starts_with(prefix))
            .map_or(Self::Plain, |(_, declared)| *declared)
    }

    /// The declaration the annotation variable `name` makes.
    #[must_use]
    pub fn of_skolem(interner: &Interner, name: SkolemName) -> Self {
        interner
            .resolve(name.symbol())
            .map_or(Self::Plain, Self::of_spelling)
    }

    /// The class this declaration fixes, if any.
    #[must_use]
    pub const fn class(self) -> Option<TypeClass> {
        match self {
            Self::Class(class) => Some(class),
            Self::Plain | Self::CompAppend => None,
        }
    }
}

impl TyBounds {
    /// Every obligation a variable named for `class` carries.
    ///
    /// The set depends on the name alone, never on a body, so the Rust bound
    /// set the name emits is fixed and every admitted type meets all of it.
    #[must_use]
    pub const fn closure(class: TypeClass) -> Self {
        match class {
            TypeClass::Number => {
                Self(Self::ADD | Self::SUB | Self::MUL | Self::ORD | Self::EQ | Self::SHOW)
            }
            TypeClass::Comparable => Self(Self::ORD | Self::EQ | Self::SHOW),
            TypeClass::Equatable => Self(Self::EQ | Self::SHOW),
            TypeClass::Appendable => Self(Self::APPEND),
        }
    }

    /// Whether every obligation of `other` is in this set.
    #[must_use]
    pub const fn covers(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    /// The narrowest class whose closure covers this set, if one does.
    #[must_use]
    pub const fn narrowest_class(self) -> Option<TypeClass> {
        let mut rest: &[TypeClass] = &CLASS_ORDER;
        while let [class, tail @ ..] = rest {
            if Self::closure(*class).covers(self) {
                return Some(*class);
            }
            rest = tail;
        }
        None
    }
}

/// The classes from narrowest to widest, the order a fix names one in.
const CLASS_ORDER: [TypeClass; 4] = [
    TypeClass::Equatable,
    TypeClass::Comparable,
    TypeClass::Number,
    TypeClass::Appendable,
];

/// Build-time lattice: `equatable` within `comparable` within `number`, as in Elm.
const _: () = {
    // IPE-RUST-AUDIT:ACCEPTED compile-time lattice assert — evaluated by the
    // build, never a runtime panic path.
    assert!(
        TyBounds::closure(TypeClass::Number).covers(TyBounds::closure(TypeClass::Comparable))
            && TyBounds::closure(TypeClass::Comparable)
                .covers(TyBounds::closure(TypeClass::Equatable)),
        "class closures must nest: equatable within comparable within number"
    );
};

/// The annotation type variable a rigid (skolem) solver variable stands for.
///
/// Built only from an annotation-space raw ([`Ty::Var`] or an open row tail of
/// a written signature), which is the interned [`Symbol`] of the variable the
/// user wrote; a solver-tagged raw has no annotation behind it and builds none.
/// A rigid therefore always carries the spelling a refusal prints.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SkolemName(Symbol);

impl SkolemName {
    /// The name of the annotation variable whose raw id is `raw`, or `None` for
    /// a solver-tagged raw, which names no annotation variable.
    #[must_use]
    pub const fn of_annotation_var(raw: u32) -> Option<Self> {
        if is_solver_var(raw) {
            None
        } else {
            Some(Self(Symbol::from_raw(raw)))
        }
    }

    /// The annotation variable's interned spelling.
    #[must_use]
    pub const fn symbol(self) -> Symbol {
        self.0
    }
}

/// What a kernel reference owes on one of its scheme variables.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Duty {
    /// The obligation bits a super-typed variable carries.
    Bounds(TyBounds),
    /// A higher-order kernel's callback result must not be a function. It is
    /// judged on the solved type after solving, never a bit a variable carries.
    CallbackResult,
}

/// The kernel reference that imposed a duty on a variable.
///
/// Minted only where a kernel reference ties one of its scheme variables to an
/// obligation, so an operator or literal obligation carries none. `owes` is the
/// duty that kernel imposed, which a merge never widens: a refusal names the
/// kernel only for a duty in `owes`. `home` is the module whose file `at`
/// and `blame` frame against: a linked program's spans are offsets every
/// module shares, so a span without its home names no place. `blame` is the
/// first expression in `home` the duty attached to apart from the reference
/// itself (a higher-order kernel's callback), the place a refusal points at.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DutyOrigin {
    kernel: StdlibKernel,
    owes: Duty,
    home: Arc<ModuleHome>,
    at: Span,
    blame: Option<Span>,
}

impl DutyOrigin {
    /// The duty `owes` imposed by the reference to `kernel` at `at` in
    /// `home`, blamed on no expression yet.
    #[must_use]
    pub const fn new(kernel: StdlibKernel, owes: Duty, home: Arc<ModuleHome>, at: Span) -> Self {
        Self {
            kernel,
            owes,
            home,
            at,
            blame: None,
        }
    }

    /// The kernel that imposed the duty.
    #[must_use]
    pub const fn kernel(&self) -> StdlibKernel {
        self.kernel
    }

    /// The duty the kernel imposed.
    #[must_use]
    pub const fn owes(&self) -> Duty {
        self.owes
    }

    /// Whether this origin's spans frame against `home`'s file.
    #[must_use]
    pub fn framed_in(&self, home: &ModuleHome) -> bool {
        *self.home == *home
    }

    /// The reference to the kernel.
    #[must_use]
    pub const fn at(&self) -> Span {
        self.at
    }

    /// The expression the duty first attached to, if any.
    #[must_use]
    pub const fn blame(&self) -> Option<Span> {
        self.blame
    }

    /// This origin after its variable meets another at `span` in `home`: the
    /// first such meeting in the origin's own module away from the kernel
    /// reference names the blamed expression, and every later one keeps it.
    /// A meeting in another module frames against another file, so it blames
    /// nothing.
    #[must_use]
    pub fn met_at(&self, span: Span, home: &ModuleHome) -> Self {
        let blames =
            self.blame.is_none() && span != self.at && span != Span::DUMMY && self.framed_in(home);
        Self {
            blame: if blames { Some(span) } else { self.blame },
            ..self.clone()
        }
    }
}

/// The origin a variable keeps after a merge at `span` in `home`: the first of
/// `first` and `second` that has one, the order the two met in.
#[must_use]
pub fn merged_origin(
    first: Option<&DutyOrigin>,
    second: Option<&DutyOrigin>,
    span: Span,
    home: &ModuleHome,
) -> Option<DutyOrigin> {
    first.or(second).map(|origin| origin.met_at(span, home))
}

/// What a union-find variable resolves to during inference.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Content {
    /// An unconstrained (flexible) inference variable.
    Flex,
    /// A *rigid* (skolem) variable minted from a user annotation's type variable
    /// while checking that binding's body. Mirrors the compiler `Content.RigidVar`.
    ///
    /// A rigid variable may unify with a flexible one (the flex adopts it), but
    /// never with a concrete [`FlatType`] nor with a *different* rigid — so a body
    /// cannot force an annotated `a` to a concrete shape (`f : a -> a; f x = x + 1`
    /// is a mismatch, not silently accepted) nor collapse two distinct annotated
    /// variables (`f : a -> b; f x = x` is a mismatch). Distinctness is by
    /// union-find identity: two occurrences of the *same* annotation variable
    /// share one rigid node (via the per-signature instantiation map), so they are
    /// `equivalent`; two different variables are separate nodes that cannot unify.
    ///
    /// The [`SkolemName`] is the annotation variable the rigid stands for, so a
    /// refusal names it as the user wrote it.
    Rigid(SkolemName),
    /// A variable constrained to a Ipê super-type ([`TyBounds`]) but not yet
    /// pinned to a concrete structure. `rigid` distinguishes a super-typed
    /// *annotation skolem* (`Some` of its annotation name: it must stay generic,
    /// surfacing its obligations as trait bounds on the emitted type parameter)
    /// from a super-typed *flex* (`None`: an inferred variable that may still
    /// pin to a matching concrete type).
    ///
    /// A super-typed flex pins to any structure that satisfies its obligations
    /// (`Int` / `Float` for Number; the scalar primitives for Comparable; any
    /// non-function type for Equatable); a
    /// super-typed rigid against a concrete structure is a mismatch, exactly as a
    /// plain rigid is — the annotation promised a generic the body is now trying
    /// to pin down.
    ///
    /// `origin` is the kernel reference that imposed the obligation, when one
    /// did (see [`DutyOrigin`]).
    Super {
        rigid: Option<SkolemName>,
        bounds: TyBounds,
        origin: Option<DutyOrigin>,
    },
    /// A resolved concrete structure.
    Structure(FlatType),
}

/// A concrete type structure whose children are union-find variables (so
/// unification can refine them in place). Mirrors the compiler `FlatType`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FlatType {
    /// Function `arg -> result`.
    Fun(VarId, VarId),
    /// Type-constructor application over variable arguments.
    Con {
        module: Vec<Symbol>,
        name: Symbol,
        args: Vec<VarId>,
    },
    /// Unit `()`.
    Unit,
    /// Anonymous product (tuple) over variable elements. Invariant: arity ≥ 2.
    Tuple(Vec<VarId>),
    /// Record `{ name : var, ... }`, keyed by field name; each value is the
    /// union-find variable of that field's type, refined in place by
    /// unification. The second `VarId` is the **extension variable**: when it
    /// resolves to [`FlatType::EmptyRecord`] the record is closed (field set
    /// exact); when it resolves to [`Content::Flex`] the record is open and can
    /// absorb additional fields. This mirrors `Record1 (Map …) Variable` in
    /// `../ipe/src/Ipe/Type/Type.hs:75`.
    Record(BTreeMap<Symbol, VarId>, VarId),
    /// The closed-tail sentinel — mirrors `EmptyRecord1` in `Type.hs:75`.
    ///
    /// An extension variable that resolves to `EmptyRecord` means the record it
    /// belongs to is closed: no extra fields are allowed. A plain
    /// [`Content::Flex`] extension variable means the record is open.
    EmptyRecord,
}

/// Convert a canonical annotation type into a resolved [`Ty`].
///
/// Used to seed `env[update]` directly from its written signature and to
/// instantiate annotated parameter/return types into the solver. A type
/// variable's interned [`Symbol`] is carried through via its raw id so distinct
/// variables stay distinct.
#[must_use]
pub fn from_canon(t: &canon::Type) -> Ty {
    match t {
        canon::Type::Lambda(a, b) => Ty::Fun(Box::new(from_canon(a)), Box::new(from_canon(b))),
        canon::Type::Var(s) => Ty::Var(s.as_raw()),
        canon::Type::Wildcard => Ty::Wildcard,
        canon::Type::Con { home, name, args } => Ty::Con {
            module: home.clone(),
            name: *name,
            args: args.iter().map(from_canon).collect(),
        },
        canon::Type::Unit => Ty::Unit,
        canon::Type::Tuple(elems) => Ty::Tuple(elems.iter().map(from_canon).collect()),
        // A closed record annotation `{ field : T, ... }`. Keyed by field name in
        // the [`BTreeMap`] (fixing iteration order); a field type variable carries
        // through via its raw id exactly as a top-level [`canon::Type::Var`] does,
        // so an annotated record field var becomes a rigid skolem when the
        // signature is instantiated to check the body.
        // User-written annotations never carry a row tail, so always `RowTail::Closed`.
        canon::Type::Record(fields) => Ty::Record(
            fields
                .iter()
                .map(|(name, fty)| (*name, from_canon(fty)))
                .collect(),
            RowTail::Closed,
        ),
        // A row-polymorphic annotation `{ r | field : T, ... }` carries an OPEN
        // tail keyed by the row variable's raw id, so unification lets the
        // record absorb extra fields (mechanism 1, `unifyRecords`). The row var
        // is quantified by the binding's scheme exactly like a field type
        // variable, so instantiating the signature freshens the tail id per use
        // site — the same freshening the closed case gives its field vars.
        canon::Type::RecordOpen(row_var, fields) => Ty::Record(
            fields
                .iter()
                .map(|(name, fty)| (*name, from_canon(fty)))
                .collect(),
            RowTail::Open(row_var.as_raw()),
        ),
    }
}

#[cfg(test)]
mod aud13_tag_tests {
    use super::{SolverVar, is_solver_var, tag_solver_var};

    /// An annotation-symbol raw has no solver-variable key; a tagged raw is the key of its variable.
    #[test]
    fn solver_var_key_refuses_an_untagged_raw() {
        for id in [0u32, 7, 1_000_000, u32::MAX >> 1] {
            assert_eq!(
                SolverVar::from_raw(id),
                None,
                "untagged raw {id} is a symbol"
            );
            assert_eq!(
                SolverVar::from_raw(tag_solver_var(id)),
                Some(SolverVar::from_var(id)),
                "tagged raw names the key of variable {id}"
            );
            assert_eq!(SolverVar::from_var(id).raw(), tag_solver_var(id));
        }
    }

    #[test]
    fn tag_is_detectable_and_preserves_the_id_bits() {
        for raw in [0u32, 1, 42, 1_000_000, u32::MAX >> 1] {
            let tagged = tag_solver_var(raw);
            assert!(
                is_solver_var(tagged),
                "tagged raw must report as solver-space"
            );
            assert_eq!(
                tagged & !(1u32 << 31),
                raw,
                "tagging must only set the reserved bit, never touch the id's own bits"
            );
        }
    }

    #[test]
    fn untagged_raw_never_reports_as_solver_var() {
        for raw in [0u32, 1, 42, 1_000_000] {
            assert!(
                !is_solver_var(raw),
                "a plain annotation-symbol raw must never look tagged"
            );
        }
    }
}

#[cfg(test)]
mod var_ceiling_tests {
    use super::{SOLVER_VAR_TAG, VarCeiling};
    use std::num::NonZeroU32;

    /// A ceiling above the solver tag would let a dense id carry the tag bit, so it clamps to the tag.
    #[test]
    fn ceiling_never_exceeds_the_solver_tag() -> Result<(), String> {
        for n in [SOLVER_VAR_TAG + 1, u32::MAX] {
            let n = NonZeroU32::new(n).ok_or_else(|| format!("zero ceiling {n}"))?;
            assert_eq!(VarCeiling::at_most(n), VarCeiling::SOLVER);
        }
        assert_eq!(VarCeiling::SOLVER.get(), SOLVER_VAR_TAG);
        Ok(())
    }

    /// A ceiling at or below the tag is kept exactly.
    #[test]
    fn ceiling_below_the_tag_is_kept() -> Result<(), String> {
        for n in [1, 2, 1_000, SOLVER_VAR_TAG] {
            let nz = NonZeroU32::new(n).ok_or_else(|| format!("zero ceiling {n}"))?;
            assert_eq!(VarCeiling::at_most(nz).get(), n);
        }
        Ok(())
    }
}

#[cfg(test)]
mod obligation_flag_tests {
    use super::{SkolemName, TyBounds, tag_solver_var};

    /// Every named obligation constructor is one distinct entry of the macro-derived `ALL_BITS`.
    #[test]
    fn all_bits_covers_every_declared_flag_once() {
        let named = [
            TyBounds::add(),
            TyBounds::sub(),
            TyBounds::mul(),
            TyBounds::ord(),
            TyBounds::eq(),
            TyBounds::set_elem(),
            TyBounds::dict_key(),
            TyBounds::show(),
            TyBounds::appendable(),
            TyBounds::sql_param(),
            TyBounds::interpolable(),
        ];
        assert_eq!(TyBounds::ALL_BITS.len(), named.len());
        for (i, flag) in named.iter().enumerate() {
            assert!(
                TyBounds::ALL_BITS.contains(flag),
                "named flag {i} is missing from ALL_BITS"
            );
            assert_eq!(flag.0.count_ones(), 1, "named flag {i} must be one bit");
            assert_eq!(TyBounds::ALL & flag.0, flag.0, "ALL must hold flag {i}");
        }
        let union = named
            .iter()
            .fold(TyBounds::EMPTY, |acc, flag| acc.union(*flag));
        assert_eq!(union.0, TyBounds::ALL, "ALL must hold no undeclared bit");
    }

    /// A solver-tagged raw names no annotation variable, so it builds no skolem name.
    #[test]
    fn a_solver_raw_builds_no_skolem_name() {
        assert_eq!(SkolemName::of_annotation_var(tag_solver_var(3)), None);
        assert!(SkolemName::of_annotation_var(3).is_some());
    }
}
