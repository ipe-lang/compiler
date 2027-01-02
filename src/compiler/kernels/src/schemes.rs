//! Every kernel's type scheme: the [`SchemeStatus`] a row carries and the
//! structural [`TyShape`] constants a [`SchemeStatus::Schemed`] row points at.
//!
//! A shape may be monomorphic (an arrow spine over the primitive built-ins) or
//! rank-1 polymorphic (over [`TyShape::Var`]). Constants are named by their
//! curried signature, and one constant serves every row with that spine.

use crate::{BuiltinTag, FieldTag, HTTP_BYTES_RESPONSE, HTTP_RESPONSE, RowTailShape, TyShape};

/// Whether a kernel's type scheme is backed end to end, and if not, where its
/// reference is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemeStatus {
    /// Backed end to end: lowering, emit arm, runtime fn.
    Schemed(&'static TyShape),
    /// Named and resolvable, with no runtime fn or emit arm.
    ///
    /// Every reference is refused with IPE-L0108.
    Unbacked,
}

impl SchemeStatus {
    /// The scheme's shape, or `None` for a row whose references are refused.
    #[must_use]
    pub const fn shape(self) -> Option<&'static TyShape> {
        match self {
            Self::Schemed(shape) => Some(shape),
            Self::Unbacked => None,
        }
    }
}

// ── Primitive leaves (nullary constructor applications). ──
pub const INT: TyShape = TyShape::Con(BuiltinTag::Int, &[]);
pub const FLOAT: TyShape = TyShape::Con(BuiltinTag::Float, &[]);
pub const BOOL: TyShape = TyShape::Con(BuiltinTag::Bool, &[]);
pub const STRING: TyShape = TyShape::Con(BuiltinTag::String, &[]);
pub const CHAR: TyShape = TyShape::Con(BuiltinTag::Char, &[]);
pub const BYTES: TyShape = TyShape::Con(BuiltinTag::Bytes, &[]);
// ── Arrow spines, each named by its curried signature. ──
pub const INT_TO_INT: TyShape = TyShape::Fun(&INT, &INT);
pub const INT_TO_INT_TO_INT: TyShape = TyShape::Fun(&INT, &INT_TO_INT);
pub const INT_TO_BOOL: TyShape = TyShape::Fun(&INT, &BOOL);
pub const INT_TO_STRING: TyShape = TyShape::Fun(&INT, &STRING);
pub const INT_TO_CHAR: TyShape = TyShape::Fun(&INT, &CHAR);
pub const FLOAT_TO_FLOAT: TyShape = TyShape::Fun(&FLOAT, &FLOAT);
pub const FLOAT_TO_INT: TyShape = TyShape::Fun(&FLOAT, &INT);
pub const INT_TO_FLOAT: TyShape = TyShape::Fun(&INT, &FLOAT);
pub const FLOAT_TO_BOOL: TyShape = TyShape::Fun(&FLOAT, &BOOL);
pub const FLOAT_TO_STRING: TyShape = TyShape::Fun(&FLOAT, &STRING);
pub const FLOAT_TO_FLOAT_TO_FLOAT: TyShape = TyShape::Fun(&FLOAT, &FLOAT_TO_FLOAT);
pub const BOOL_TO_BOOL: TyShape = TyShape::Fun(&BOOL, &BOOL);
pub const CHAR_TO_BOOL: TyShape = TyShape::Fun(&CHAR, &BOOL);
pub const CHAR_TO_INT: TyShape = TyShape::Fun(&CHAR, &INT);
pub const CHAR_TO_STRING: TyShape = TyShape::Fun(&CHAR, &STRING);
pub const BOOL_TO_STRING: TyShape = TyShape::Fun(&BOOL, &STRING);
pub const CHAR_TO_CHAR: TyShape = TyShape::Fun(&CHAR, &CHAR);
pub const STRING_TO_INT: TyShape = TyShape::Fun(&STRING, &INT);
pub const STRING_TO_BOOL: TyShape = TyShape::Fun(&STRING, &BOOL);
pub const STRING_TO_STRING: TyShape = TyShape::Fun(&STRING, &STRING);
pub const STRING_TO_BYTES: TyShape = TyShape::Fun(&STRING, &BYTES);
pub const STRING_TO_INT_TO_STRING: TyShape = TyShape::Fun(&STRING, &INT_TO_STRING);
pub const STRING_TO_STRING_TO_STRING: TyShape = TyShape::Fun(&STRING, &STRING_TO_STRING);
pub const STRING_TO_STRING_TO_BOOL: TyShape = TyShape::Fun(&STRING, &STRING_TO_BOOL);
pub const STRING_TO_STRING_TO_STRING_TO_STRING: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_STRING_TO_STRING);
pub const BYTES_TO_INT: TyShape = TyShape::Fun(&BYTES, &INT);
pub const BYTES_TO_BOOL: TyShape = TyShape::Fun(&BYTES, &BOOL);
pub const BYTES_TO_STRING: TyShape = TyShape::Fun(&BYTES, &STRING);
pub const BYTES_TO_BYTES: TyShape = TyShape::Fun(&BYTES, &BYTES);
pub const BYTES_TO_BYTES_TO_BYTES: TyShape = TyShape::Fun(&BYTES, &BYTES_TO_BYTES);
pub const INT_TO_BYTES_TO_BYTES: TyShape = TyShape::Fun(&INT, &BYTES_TO_BYTES);
pub const INT_TO_INT_TO_BYTES_TO_BYTES: TyShape = TyShape::Fun(&INT, &INT_TO_BYTES_TO_BYTES);
pub const INT_TO_STRING_TO_STRING: TyShape = TyShape::Fun(&INT, &STRING_TO_STRING);
pub const INT_TO_INT_TO_STRING_TO_STRING: TyShape = TyShape::Fun(&INT, &INT_TO_STRING_TO_STRING);
pub const CHAR_TO_STRING_TO_STRING: TyShape = TyShape::Fun(&CHAR, &STRING_TO_STRING);
pub const INT_TO_CHAR_TO_STRING_TO_STRING: TyShape = TyShape::Fun(&INT, &CHAR_TO_STRING_TO_STRING);
// Higher-order-over-`Char` spines (the callback is itself an all-primitive
// arrow — no type variable, so still fully monomorphic).
pub const CHAR_TO_CHAR_ARROW: TyShape = TyShape::Fun(&CHAR_TO_CHAR, &STRING_TO_STRING);
pub const CHAR_TO_BOOL_TO_STRING_STRING: TyShape = TyShape::Fun(&CHAR_TO_BOOL, &STRING_TO_STRING);
pub const STRING_TO_BOOL_SPINE: TyShape = TyShape::Fun(&STRING, &BOOL);
pub const CHAR_TO_BOOL_TO_STRING_BOOL: TyShape = TyShape::Fun(&CHAR_TO_BOOL, &STRING_TO_BOOL_SPINE);
// `String -> String -> Int -> Int -> Task Error Bool` (RateLimit.allow).
pub const INT_TO_TASK_BOOL: TyShape = TyShape::Fun(&INT, &TASK_BOOL);
pub const INT_TO_INT_TO_TASK_BOOL: TyShape = TyShape::Fun(&INT, &INT_TO_TASK_BOOL);
pub const STRING_TO_INT_TO_INT_TO_TASK_BOOL: TyShape =
    TyShape::Fun(&STRING, &INT_TO_INT_TO_TASK_BOOL);
pub const STRING_TO_STRING_TO_INT_TO_INT_TO_TASK_BOOL: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_INT_TO_INT_TO_TASK_BOOL);

// ── Polymorphic leaves for the core `List` combinator family. ──
// Scheme-local type variables `a` (index 0) and `b` (index 1); `Int` /
// `Bool` reuse the primitive leaves above.
pub const A: TyShape = TyShape::Var(0);
pub const B: TyShape = TyShape::Var(1);
// `List a` / `List b` / `List Int` / `List (List a)` and `Maybe a` /
// `Maybe (List a)` / `Maybe b` constructor applications, spelled once and
// reused by reference.
pub const LIST_A: TyShape = TyShape::Con(BuiltinTag::List, &[A]);
pub const LIST_B: TyShape = TyShape::Con(BuiltinTag::List, &[B]);
pub const LIST_INT: TyShape = TyShape::Con(BuiltinTag::List, &[INT]);
pub const LIST_LIST_A: TyShape = TyShape::Con(BuiltinTag::List, &[LIST_A]);
pub const MAYBE_A: TyShape = TyShape::Con(BuiltinTag::Maybe, &[A]);
pub const MAYBE_B: TyShape = TyShape::Con(BuiltinTag::Maybe, &[B]);
pub const MAYBE_LIST_A: TyShape = TyShape::Con(BuiltinTag::Maybe, &[LIST_A]);
// Shared arrow spines over the `List` variables.
pub const LIST_A_TO_LIST_A: TyShape = TyShape::Fun(&LIST_A, &LIST_A);
pub const LIST_A_TO_LIST_B: TyShape = TyShape::Fun(&LIST_A, &LIST_B);
pub const LIST_A_TO_BOOL: TyShape = TyShape::Fun(&LIST_A, &BOOL);
pub const LIST_A_TO_MAYBE_A: TyShape = TyShape::Fun(&LIST_A, &MAYBE_A);
// map : (a -> b) -> List a -> List b
pub const A_TO_B: TyShape = TyShape::Fun(&A, &B);
pub const LIST_MAP: TyShape = TyShape::Fun(&A_TO_B, &LIST_A_TO_LIST_B);
// filter / any / find : (a -> Bool) -> List a -> (List a | Bool | Maybe a)
pub const A_TO_BOOL: TyShape = TyShape::Fun(&A, &BOOL);
pub const LIST_FILTER: TyShape = TyShape::Fun(&A_TO_BOOL, &LIST_A_TO_LIST_A);
pub const LIST_ANY: TyShape = TyShape::Fun(&A_TO_BOOL, &LIST_A_TO_BOOL);
pub const LIST_FIND: TyShape = TyShape::Fun(&A_TO_BOOL, &LIST_A_TO_MAYBE_A);
// length : List a -> Int
pub const LIST_LENGTH: TyShape = TyShape::Fun(&LIST_A, &INT);
// tail : List a -> Maybe (List a)
pub const LIST_TAIL: TyShape = TyShape::Fun(&LIST_A, &MAYBE_LIST_A);
// member / cons / intersperse : a -> List a -> (Bool | List a)
pub const LIST_MEMBER: TyShape = TyShape::Fun(&A, &LIST_A_TO_BOOL);
pub const LIST_CONS: TyShape = TyShape::Fun(&A, &LIST_A_TO_LIST_A);
// range : Int -> Int -> List Int
pub const INT_TO_LIST_INT: TyShape = TyShape::Fun(&INT, &LIST_INT);
pub const LIST_RANGE: TyShape = TyShape::Fun(&INT, &INT_TO_LIST_INT);
// append : List a -> List a -> List a
pub const LIST_APPEND: TyShape = TyShape::Fun(&LIST_A, &LIST_A_TO_LIST_A);
// concat : List (List a) -> List a
pub const LIST_CONCAT: TyShape = TyShape::Fun(&LIST_LIST_A, &LIST_A);
// take / drop : Int -> List a -> List a
pub const INT_TO_LIST_A_TO_LIST_A: TyShape = TyShape::Fun(&INT, &LIST_A_TO_LIST_A);
// singleton : a -> List a; repeat : Int -> a -> List a
pub const A_TO_LIST_A: TyShape = TyShape::Fun(&A, &LIST_A);
pub const LIST_REPEAT: TyShape = TyShape::Fun(&INT, &A_TO_LIST_A);
// concatMap : (a -> List b) -> List a -> List b
pub const A_TO_LIST_B: TyShape = TyShape::Fun(&A, &LIST_B);
pub const LIST_CONCAT_MAP: TyShape = TyShape::Fun(&A_TO_LIST_B, &LIST_A_TO_LIST_B);
// filterMap : (a -> Maybe b) -> List a -> List b
pub const A_TO_MAYBE_B: TyShape = TyShape::Fun(&A, &MAYBE_B);
pub const LIST_FILTER_MAP: TyShape = TyShape::Fun(&A_TO_MAYBE_B, &LIST_A_TO_LIST_B);

// ── Further scheme-local variables and constructor leaves. ──
// Vars `c` (2), `d` (3), `e` (4), `f` (5), `g` (6) for the N-ary
// combinators; `Order` / `Set a` / `Set b` / `Result e a` and the `Dict`
// key/value applications, spelled once and reused by reference.
pub const C: TyShape = TyShape::Var(2);
pub const D: TyShape = TyShape::Var(3);
pub const E: TyShape = TyShape::Var(4);
pub const F: TyShape = TyShape::Var(5);
pub const G: TyShape = TyShape::Var(6);
pub const ORDER: TyShape = TyShape::Con(BuiltinTag::Order, &[]);

// ── List fold / sort / reduce (rank-1 polymorphic, arrow-only). ──
// foldl / foldr : (a -> b -> b) -> b -> List a -> b
pub const A_TO_B_TO_B: TyShape = TyShape::Fun(&A, &TyShape::Fun(&B, &B));
pub const LIST_A_TO_B: TyShape = TyShape::Fun(&LIST_A, &B);
pub const B_TO_LIST_A_TO_B: TyShape = TyShape::Fun(&B, &LIST_A_TO_B);
pub const LIST_FOLD: TyShape = TyShape::Fun(&A_TO_B_TO_B, &B_TO_LIST_A_TO_B);
// sort : List a -> List a  (base scheme; the Ord obligation is layered
// separately, so the shape is exercised only by the totality / oracle
// tripwires, never in production).
pub const LIST_SORT: TyShape = LIST_A_TO_LIST_A;
// sortBy : (a -> b) -> List a -> List a  (base scheme).
pub const LIST_SORT_BY: TyShape = TyShape::Fun(&A_TO_B, &LIST_A_TO_LIST_A);
// sortWith : (a -> a -> Order) -> List a -> List a
pub const A_TO_A_TO_ORDER: TyShape = TyShape::Fun(&A, &TyShape::Fun(&A, &ORDER));
pub const LIST_SORT_WITH: TyShape = TyShape::Fun(&A_TO_A_TO_ORDER, &LIST_A_TO_LIST_A);
// sum / product : List a -> a  (base scheme; number obligation layered).
pub const LIST_SUM: TyShape = TyShape::Fun(&LIST_A, &A);
// maximum / minimum : List a -> Maybe a  (base scheme; Ord obligation
// layered).
pub const LIST_MAX_MIN: TyShape = LIST_A_TO_MAYBE_A;

// ── Basics (rank-1 polymorphic, arrow-only). ──
// identity : a -> a; negate / abs : a -> a (base scheme).
pub const A_TO_A: TyShape = TyShape::Fun(&A, &A);
// always : a -> b -> a
pub const B_TO_A: TyShape = TyShape::Fun(&B, &A);
pub const BASICS_ALWAYS: TyShape = TyShape::Fun(&A, &B_TO_A);
// modBy : Int -> Int -> Int
pub const INT_TO_INT_TO_INT_LEAF: TyShape = INT_TO_INT_TO_INT;
// clamp / min / max : a -> a -> a (base scheme; Ord obligation layered).
pub const A_TO_A_TO_A: TyShape = TyShape::Fun(&A, &A_TO_A);
pub const BASICS_CLAMP: TyShape = TyShape::Fun(&A, &A_TO_A_TO_A);
// interpolate : a -> String (base scheme; interpolable obligation layered).
pub const A_TO_STRING: TyShape = TyShape::Fun(&A, &STRING);
// compare : a -> a -> Order (base scheme; Ord obligation layered).
pub const A_TO_ORDER: TyShape = TyShape::Fun(&A, &ORDER);
pub const BASICS_COMPARE: TyShape = TyShape::Fun(&A, &A_TO_ORDER);

// ── Maybe combinators (rank-1 polymorphic, arrow-only). ──
// withDefault : a -> Maybe a -> a
pub const MAYBE_A_TO_A: TyShape = TyShape::Fun(&MAYBE_A, &A);
pub const MAYBE_WITH_DEFAULT: TyShape = TyShape::Fun(&A, &MAYBE_A_TO_A);
// map : (a -> b) -> Maybe a -> Maybe b
pub const MAYBE_A_TO_MAYBE_B: TyShape = TyShape::Fun(&MAYBE_A, &MAYBE_B);
pub const MAYBE_MAP: TyShape = TyShape::Fun(&A_TO_B, &MAYBE_A_TO_MAYBE_B);
// andThen : (a -> Maybe b) -> Maybe a -> Maybe b
pub const MAYBE_AND_THEN: TyShape = TyShape::Fun(&A_TO_MAYBE_B, &MAYBE_A_TO_MAYBE_B);
// map2 : (a -> b -> c) -> Maybe a -> Maybe b -> Maybe c
pub const MAYBE_C: TyShape = TyShape::Con(BuiltinTag::Maybe, &[C]);
pub const A_TO_B_TO_C: TyShape = TyShape::Fun(&A, &TyShape::Fun(&B, &C));
pub const MAYBE_MAP2: TyShape = TyShape::Fun(
    &A_TO_B_TO_C,
    &TyShape::Fun(&MAYBE_A, &TyShape::Fun(&MAYBE_B, &MAYBE_C)),
);
// map3 : (a -> b -> c -> d) -> Maybe a -> Maybe b -> Maybe c -> Maybe d
pub const MAYBE_D: TyShape = TyShape::Con(BuiltinTag::Maybe, &[D]);
pub const A_TO_B_TO_C_TO_D: TyShape = TyShape::Fun(&A, &TyShape::Fun(&B, &TyShape::Fun(&C, &D)));
pub const MAYBE_MAP3: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D,
    &TyShape::Fun(
        &MAYBE_A,
        &TyShape::Fun(&MAYBE_B, &TyShape::Fun(&MAYBE_C, &MAYBE_D)),
    ),
);
// map4 : (a -> b -> c -> d -> e) -> Maybe a..d -> Maybe e
pub const MAYBE_E: TyShape = TyShape::Con(BuiltinTag::Maybe, &[E]);
pub const A_TO_B_TO_C_TO_D_TO_E: TyShape = TyShape::Fun(
    &A,
    &TyShape::Fun(&B, &TyShape::Fun(&C, &TyShape::Fun(&D, &E))),
);
pub const MAYBE_MAP4: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E,
    &TyShape::Fun(
        &MAYBE_A,
        &TyShape::Fun(
            &MAYBE_B,
            &TyShape::Fun(&MAYBE_C, &TyShape::Fun(&MAYBE_D, &MAYBE_E)),
        ),
    ),
);
// map5 : (a -> b -> c -> d -> e -> f) -> Maybe a..e -> Maybe f
pub const MAYBE_F: TyShape = TyShape::Con(BuiltinTag::Maybe, &[F]);
pub const A_TO_B_TO_C_TO_D_TO_E_TO_F: TyShape = TyShape::Fun(
    &A,
    &TyShape::Fun(
        &B,
        &TyShape::Fun(&C, &TyShape::Fun(&D, &TyShape::Fun(&E, &F))),
    ),
);
pub const MAYBE_MAP5: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E_TO_F,
    &TyShape::Fun(
        &MAYBE_A,
        &TyShape::Fun(
            &MAYBE_B,
            &TyShape::Fun(
                &MAYBE_C,
                &TyShape::Fun(&MAYBE_D, &TyShape::Fun(&MAYBE_E, &MAYBE_F)),
            ),
        ),
    ),
);
// andMap : Maybe a -> Maybe (a -> b) -> Maybe b
pub const MAYBE_A_TO_B: TyShape = TyShape::Con(BuiltinTag::Maybe, &[A_TO_B]);
pub const MAYBE_AND_MAP: TyShape = TyShape::Fun(&MAYBE_A, &TyShape::Fun(&MAYBE_A_TO_B, &MAYBE_B));
// combine : List (Maybe a) -> Maybe (List a)
pub const LIST_MAYBE_A: TyShape = TyShape::Con(BuiltinTag::List, &[MAYBE_A]);
pub const MAYBE_LIST_A_LEAF: TyShape = MAYBE_LIST_A;
pub const MAYBE_COMBINE: TyShape = TyShape::Fun(&LIST_MAYBE_A, &MAYBE_LIST_A_LEAF);
// isJust : Maybe a -> Bool
pub const MAYBE_IS_JUST: TyShape = TyShape::Fun(&MAYBE_A, &BOOL);
// isNothing : Maybe a -> Bool
pub const MAYBE_IS_NOTHING: TyShape = TyShape::Fun(&MAYBE_A, &BOOL);

// ── Result combinators (rank-1 polymorphic, arrow-only). Var indices
//    follow each kernel's published signature exactly. ──
// withDefault : a -> Result b a -> a   (var(0)=a, var(1)=b)
pub const RESULT_B_A: TyShape = TyShape::Con(BuiltinTag::Result, &[B, A]);
pub const RESULT_B_A_TO_A: TyShape = TyShape::Fun(&RESULT_B_A, &A);
pub const RESULT_WITH_DEFAULT: TyShape = TyShape::Fun(&A, &RESULT_B_A_TO_A);
// map : (a -> b) -> Result c a -> Result c b  (var(0)=a, var(1)=b, var(2)=c)
pub const RESULT_C_A: TyShape = TyShape::Con(BuiltinTag::Result, &[C, A]);
pub const RESULT_C_B: TyShape = TyShape::Con(BuiltinTag::Result, &[C, B]);
pub const RESULT_MAP: TyShape = TyShape::Fun(&A_TO_B, &TyShape::Fun(&RESULT_C_A, &RESULT_C_B));
// andThen : (a -> Result b c) -> Result b a -> Result b c
pub const RESULT_B_C: TyShape = TyShape::Con(BuiltinTag::Result, &[B, C]);
pub const A_TO_RESULT_B_C: TyShape = TyShape::Fun(&A, &RESULT_B_C);
pub const RESULT_AND_THEN: TyShape =
    TyShape::Fun(&A_TO_RESULT_B_C, &TyShape::Fun(&RESULT_B_A, &RESULT_B_C));
// mapError : (a -> b) -> Result a c -> Result b c
pub const RESULT_A_C: TyShape = TyShape::Con(BuiltinTag::Result, &[A, C]);
pub const RESULT_B_C2: TyShape = TyShape::Con(BuiltinTag::Result, &[B, C]);
pub const RESULT_MAP_ERROR: TyShape =
    TyShape::Fun(&A_TO_B, &TyShape::Fun(&RESULT_A_C, &RESULT_B_C2));
// map2 : (a -> b -> c) -> Result d a -> Result d b -> Result d c
pub const RESULT_D_A: TyShape = TyShape::Con(BuiltinTag::Result, &[D, A]);
pub const RESULT_D_B: TyShape = TyShape::Con(BuiltinTag::Result, &[D, B]);
pub const RESULT_D_C: TyShape = TyShape::Con(BuiltinTag::Result, &[D, C]);
pub const RESULT_MAP2: TyShape = TyShape::Fun(
    &A_TO_B_TO_C,
    &TyShape::Fun(&RESULT_D_A, &TyShape::Fun(&RESULT_D_B, &RESULT_D_C)),
);
// map3 : (a -> b -> c -> d) -> Result e a -> Result e b -> Result e c -> Result e d
pub const RESULT_E_A: TyShape = TyShape::Con(BuiltinTag::Result, &[E, A]);
pub const RESULT_E_B: TyShape = TyShape::Con(BuiltinTag::Result, &[E, B]);
pub const RESULT_E_C: TyShape = TyShape::Con(BuiltinTag::Result, &[E, C]);
pub const RESULT_E_D: TyShape = TyShape::Con(BuiltinTag::Result, &[E, D]);
pub const RESULT_MAP3: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D,
    &TyShape::Fun(
        &RESULT_E_A,
        &TyShape::Fun(&RESULT_E_B, &TyShape::Fun(&RESULT_E_C, &RESULT_E_D)),
    ),
);
// map4 : (a -> b -> c -> d -> e) -> Result f a..d -> Result f e
pub const RESULT_F_A: TyShape = TyShape::Con(BuiltinTag::Result, &[F, A]);
pub const RESULT_F_B: TyShape = TyShape::Con(BuiltinTag::Result, &[F, B]);
pub const RESULT_F_C: TyShape = TyShape::Con(BuiltinTag::Result, &[F, C]);
pub const RESULT_F_D: TyShape = TyShape::Con(BuiltinTag::Result, &[F, D]);
pub const RESULT_F_E: TyShape = TyShape::Con(BuiltinTag::Result, &[F, E]);
pub const RESULT_MAP4: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E,
    &TyShape::Fun(
        &RESULT_F_A,
        &TyShape::Fun(
            &RESULT_F_B,
            &TyShape::Fun(&RESULT_F_C, &TyShape::Fun(&RESULT_F_D, &RESULT_F_E)),
        ),
    ),
);
// map5 : (a -> b -> c -> d -> e -> f) -> Result g a..e -> Result g f
pub const RESULT_G_A: TyShape = TyShape::Con(BuiltinTag::Result, &[G, A]);
pub const RESULT_G_B: TyShape = TyShape::Con(BuiltinTag::Result, &[G, B]);
pub const RESULT_G_C: TyShape = TyShape::Con(BuiltinTag::Result, &[G, C]);
pub const RESULT_G_D: TyShape = TyShape::Con(BuiltinTag::Result, &[G, D]);
pub const RESULT_G_E: TyShape = TyShape::Con(BuiltinTag::Result, &[G, E]);
pub const RESULT_G_F: TyShape = TyShape::Con(BuiltinTag::Result, &[G, F]);
pub const RESULT_MAP5: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E_TO_F,
    &TyShape::Fun(
        &RESULT_G_A,
        &TyShape::Fun(
            &RESULT_G_B,
            &TyShape::Fun(
                &RESULT_G_C,
                &TyShape::Fun(&RESULT_G_D, &TyShape::Fun(&RESULT_G_E, &RESULT_G_F)),
            ),
        ),
    ),
);
// andMap : Result c a -> Result c (a -> b) -> Result c b
pub const RESULT_C_A_TO_B: TyShape = TyShape::Con(BuiltinTag::Result, &[C, A_TO_B]);
pub const RESULT_AND_MAP: TyShape =
    TyShape::Fun(&RESULT_C_A, &TyShape::Fun(&RESULT_C_A_TO_B, &RESULT_C_B));
// combine : List (Result b a) -> Result b (List a)   (var(0)=a, var(1)=b)
pub const LIST_RESULT_B_A: TyShape = TyShape::Con(BuiltinTag::List, &[RESULT_B_A]);
pub const RESULT_B_LIST_A: TyShape = TyShape::Con(BuiltinTag::Result, &[B, LIST_A]);
pub const RESULT_COMBINE: TyShape = TyShape::Fun(&LIST_RESULT_B_A, &RESULT_B_LIST_A);
// traverse : (a -> Result c b) -> List a -> Result c (List b)
pub const A_TO_RESULT_C_B: TyShape = TyShape::Fun(&A, &RESULT_C_B);
pub const RESULT_C_LIST_B: TyShape = TyShape::Con(BuiltinTag::Result, &[C, LIST_B]);
pub const RESULT_TRAVERSE: TyShape =
    TyShape::Fun(&A_TO_RESULT_C_B, &TyShape::Fun(&LIST_A, &RESULT_C_LIST_B));
// toMaybe : Result a b -> Maybe b   (var(0)=a, var(1)=b)
pub const RESULT_A_B: TyShape = TyShape::Con(BuiltinTag::Result, &[A, B]);
pub const RESULT_TO_MAYBE: TyShape = TyShape::Fun(&RESULT_A_B, &MAYBE_B);
// fromMaybe : a -> Maybe b -> Result a b   (var(0)=a, var(1)=b)
pub const MAYBE_B_TO_RESULT_A_B: TyShape = TyShape::Fun(&MAYBE_B, &RESULT_A_B);
pub const RESULT_FROM_MAYBE: TyShape = TyShape::Fun(&A, &MAYBE_B_TO_RESULT_A_B);
// okDefault : a -> Result b a   (var(0)=a, var(1)=b)
pub const RESULT_OK_DEFAULT: TyShape = TyShape::Fun(&A, &RESULT_B_A);

// ── Set combinators (base schemes; the `set_elem` Ord obligation is
//    layered in `constrain_var_kernel`, so these shapes are exercised
//    only by the totality / oracle tripwires, never in production). ──
pub const SET_A: TyShape = TyShape::Con(BuiltinTag::Set, &[A]);
pub const SET_B: TyShape = TyShape::Con(BuiltinTag::Set, &[B]);
pub const SET_A_TO_SET_A: TyShape = TyShape::Fun(&SET_A, &SET_A);
// size : Set a -> Int
pub const SET_SIZE: TyShape = TyShape::Fun(&SET_A, &INT);
// insert / remove : a -> Set a -> Set a
pub const SET_INSERT: TyShape = TyShape::Fun(&A, &SET_A_TO_SET_A);
// member : a -> Set a -> Bool
pub const SET_A_TO_BOOL: TyShape = TyShape::Fun(&SET_A, &BOOL);
pub const SET_MEMBER: TyShape = TyShape::Fun(&A, &SET_A_TO_BOOL);
// toList : Set a -> List a; fromList : List a -> Set a
pub const SET_TO_LIST: TyShape = TyShape::Fun(&SET_A, &LIST_A);
pub const SET_FROM_LIST: TyShape = TyShape::Fun(&LIST_A, &SET_A);
// union / intersect / diff : Set a -> Set a -> Set a
pub const SET_UNION: TyShape = TyShape::Fun(&SET_A, &SET_A_TO_SET_A);
// isEmpty : Set a -> Bool
pub const SET_IS_EMPTY: TyShape = TyShape::Fun(&SET_A, &BOOL);
// singleton : a -> Set a
pub const SET_SINGLETON: TyShape = TyShape::Fun(&A, &SET_A);
// foldl / foldr : (a -> b -> b) -> b -> Set a -> b
pub const SET_A_TO_B: TyShape = TyShape::Fun(&SET_A, &B);
pub const B_TO_SET_A_TO_B: TyShape = TyShape::Fun(&B, &SET_A_TO_B);
pub const SET_FOLD: TyShape = TyShape::Fun(&A_TO_B_TO_B, &B_TO_SET_A_TO_B);
// map : (a -> b) -> Set a -> Set b
pub const SET_A_TO_SET_B: TyShape = TyShape::Fun(&SET_A, &SET_B);
pub const SET_MAP: TyShape = TyShape::Fun(&A_TO_B, &SET_A_TO_SET_B);
// filter : (a -> Bool) -> Set a -> Set a
pub const SET_FILTER: TyShape = TyShape::Fun(&A_TO_BOOL, &SET_A_TO_SET_A);

// ── Dict combinators (base schemes; the `dict_key` obligation is layered
//    in `constrain_var_kernel`, so these shapes are exercised only by the
//    totality / oracle tripwires, never in production). Var(0)=k, Var(1)=v,
//    higher indices as each scheme requires. ──
pub const DICT_A_B: TyShape = TyShape::Con(BuiltinTag::Dict, &[A, B]);
pub const DICT_A_B_TO_DICT_A_B: TyShape = TyShape::Fun(&DICT_A_B, &DICT_A_B);
// empty : Dict k v
pub const DICT_EMPTY: TyShape = DICT_A_B;
// isEmpty : Dict k v -> Bool
pub const DICT_IS_EMPTY: TyShape = TyShape::Fun(&DICT_A_B, &BOOL);
// size : Dict k v -> Int
pub const DICT_SIZE: TyShape = TyShape::Fun(&DICT_A_B, &INT);
// insert : k -> v -> Dict k v -> Dict k v
pub const B_TO_DICT_A_B_TO_DICT_A_B: TyShape = TyShape::Fun(&B, &DICT_A_B_TO_DICT_A_B);
pub const DICT_INSERT: TyShape = TyShape::Fun(&A, &B_TO_DICT_A_B_TO_DICT_A_B);
// get : k -> Dict k v -> Maybe v
pub const DICT_A_B_TO_MAYBE_B: TyShape = TyShape::Fun(&DICT_A_B, &MAYBE_B);
pub const DICT_GET: TyShape = TyShape::Fun(&A, &DICT_A_B_TO_MAYBE_B);
// remove : k -> Dict k v -> Dict k v
pub const DICT_REMOVE: TyShape = TyShape::Fun(&A, &DICT_A_B_TO_DICT_A_B);
// member : k -> Dict k v -> Bool
pub const DICT_A_B_TO_BOOL: TyShape = TyShape::Fun(&DICT_A_B, &BOOL);
pub const DICT_MEMBER: TyShape = TyShape::Fun(&A, &DICT_A_B_TO_BOOL);
// keys : Dict k v -> List k
pub const DICT_KEYS: TyShape = TyShape::Fun(&DICT_A_B, &LIST_A);
// values : Dict k v -> List v
pub const DICT_VALUES: TyShape = TyShape::Fun(&DICT_A_B, &LIST_B);
// map : (k -> v -> c) -> Dict k v -> Dict k c
pub const DICT_A_C: TyShape = TyShape::Con(BuiltinTag::Dict, &[A, C]);
pub const A_TO_B_TO_C_LEAF: TyShape = A_TO_B_TO_C;
pub const DICT_MAP: TyShape = TyShape::Fun(&A_TO_B_TO_C_LEAF, &TyShape::Fun(&DICT_A_B, &DICT_A_C));
// foldl / foldr : (k -> v -> c -> c) -> c -> Dict k v -> c
pub const A_TO_B_TO_C_TO_C: TyShape = TyShape::Fun(&A, &TyShape::Fun(&B, &TyShape::Fun(&C, &C)));
pub const DICT_A_B_TO_C: TyShape = TyShape::Fun(&DICT_A_B, &C);
pub const C_TO_DICT_A_B_TO_C: TyShape = TyShape::Fun(&C, &DICT_A_B_TO_C);
pub const DICT_FOLD: TyShape = TyShape::Fun(&A_TO_B_TO_C_TO_C, &C_TO_DICT_A_B_TO_C);
// union / intersect / diff : Dict k v -> Dict k v -> Dict k v
pub const DICT_UNION: TyShape = TyShape::Fun(&DICT_A_B, &DICT_A_B_TO_DICT_A_B);
// singleton : k -> v -> Dict k v
pub const B_TO_DICT_A_B: TyShape = TyShape::Fun(&B, &DICT_A_B);
pub const DICT_SINGLETON: TyShape = TyShape::Fun(&A, &B_TO_DICT_A_B);
// filter : (k -> v -> Bool) -> Dict k v -> Dict k v
pub const A_TO_B_TO_BOOL: TyShape = TyShape::Fun(&A, &TyShape::Fun(&B, &BOOL));
pub const DICT_FILTER: TyShape = TyShape::Fun(&A_TO_B_TO_BOOL, &DICT_A_B_TO_DICT_A_B);
// update : k -> (Maybe v -> Maybe v) -> Dict k v -> Dict k v
pub const MAYBE_B_TO_MAYBE_B: TyShape = TyShape::Fun(&MAYBE_B, &MAYBE_B);
pub const DICT_UPDATE: TyShape = TyShape::Fun(
    &A,
    &TyShape::Fun(&MAYBE_B_TO_MAYBE_B, &DICT_A_B_TO_DICT_A_B),
);

// ── Bytes decode / codec (arrow-only over `Maybe`). ──
// toString : Bytes -> Maybe String
pub const MAYBE_STRING: TyShape = TyShape::Con(BuiltinTag::Maybe, &[STRING]);
pub const BYTES_TO_MAYBE_STRING: TyShape = TyShape::Fun(&BYTES, &MAYBE_STRING);
// fromHex / fromBase64 / fromBase32 : String -> Maybe Bytes
pub const MAYBE_BYTES: TyShape = TyShape::Con(BuiltinTag::Maybe, &[BYTES]);
pub const STRING_TO_MAYBE_BYTES: TyShape = TyShape::Fun(&STRING, &MAYBE_BYTES);
// fromList : List Int -> Maybe Bytes / toList : Bytes -> List Int
pub const LIST_INT_TO_MAYBE_BYTES: TyShape = TyShape::Fun(&LIST_INT, &MAYBE_BYTES);
pub const BYTES_TO_LIST_INT: TyShape = TyShape::Fun(&BYTES, &LIST_INT);
// get : Int -> Bytes -> Maybe Int
pub const BYTES_TO_MAYBE_INT: TyShape = TyShape::Fun(&BYTES, &MAYBE_INT);
pub const INT_TO_BYTES_TO_MAYBE_INT: TyShape = TyShape::Fun(&INT, &BYTES_TO_MAYBE_INT);
// concat : List Bytes -> Bytes
pub const LIST_BYTES: TyShape = TyShape::Con(BuiltinTag::List, &[BYTES]);
pub const LIST_BYTES_TO_BYTES: TyShape = TyShape::Fun(&LIST_BYTES, &BYTES);

// ── Tuple-shaped schemes (pairs / paired projections). ──
// fst / snd : (a, b) -> a  /  (a, b) -> b
pub const TUPLE_A_B: TyShape = TyShape::Tuple(&[A, B]);
pub const BASICS_FST: TyShape = TyShape::Fun(&TUPLE_A_B, &A);
pub const BASICS_SND: TyShape = TyShape::Fun(&TUPLE_A_B, &B);

// List.zip : List a -> List b -> List (a, b)
pub const LIST_TUPLE_A_B: TyShape = TyShape::Con(BuiltinTag::List, &[TUPLE_A_B]);
pub const LIST_B_TO_LIST_TUPLE: TyShape = TyShape::Fun(&LIST_B, &LIST_TUPLE_A_B);
pub const LIST_ZIP: TyShape = TyShape::Fun(&LIST_A, &LIST_B_TO_LIST_TUPLE);
// List.unzip : List (a, b) -> (List a, List b)
pub const TUPLE_LIST_A_LIST_B: TyShape = TyShape::Tuple(&[LIST_A, LIST_B]);
pub const LIST_UNZIP: TyShape = TyShape::Fun(&LIST_TUPLE_A_B, &TUPLE_LIST_A_LIST_B);
// List.partition : (a -> Bool) -> List a -> (List a, List a)
pub const TUPLE_LIST_A_LIST_A: TyShape = TyShape::Tuple(&[LIST_A, LIST_A]);
pub const LIST_A_TO_TUPLE_LISTS: TyShape = TyShape::Fun(&LIST_A, &TUPLE_LIST_A_LIST_A);
pub const LIST_PARTITION: TyShape = TyShape::Fun(&A_TO_BOOL, &LIST_A_TO_TUPLE_LISTS);

// Set.partition : (a -> Bool) -> Set a -> (Set a, Set a)
pub const TUPLE_SET_A_SET_A: TyShape = TyShape::Tuple(&[SET_A, SET_A]);
pub const SET_A_TO_TUPLE_SETS: TyShape = TyShape::Fun(&SET_A, &TUPLE_SET_A_SET_A);
pub const SET_PARTITION: TyShape = TyShape::Fun(&A_TO_BOOL, &SET_A_TO_TUPLE_SETS);

// Dict.toList : Dict a b -> List (a, b)
pub const LIST_TUPLE_DICT: TyShape = TyShape::Con(BuiltinTag::List, &[TUPLE_A_B]);
pub const DICT_TO_LIST: TyShape = TyShape::Fun(&DICT_A_B, &LIST_TUPLE_DICT);
// Dict.fromList : List (a, b) -> Dict a b
pub const DICT_FROM_LIST: TyShape = TyShape::Fun(&LIST_TUPLE_DICT, &DICT_A_B);
// Dict.partition : (a -> b -> Bool) -> Dict a b -> (Dict a b, Dict a b)
pub const TUPLE_DICT_DICT: TyShape = TyShape::Tuple(&[DICT_A_B, DICT_A_B]);
pub const DICT_A_B_TO_TUPLE_DICTS: TyShape = TyShape::Fun(&DICT_A_B, &TUPLE_DICT_DICT);
pub const DICT_PARTITION: TyShape = TyShape::Fun(&A_TO_B_TO_BOOL, &DICT_A_B_TO_TUPLE_DICTS);

// Random.seededInt : Int -> Int -> Int -> (Int, Int)
pub const TUPLE_INT_INT: TyShape = TyShape::Tuple(&[INT, INT]);
pub const INT_TO_TUPLE_INT_INT: TyShape = TyShape::Fun(&INT, &TUPLE_INT_INT);
pub const INT_TO_INT_TO_TUPLE: TyShape = TyShape::Fun(&INT, &INT_TO_TUPLE_INT_INT);
pub const RANDOM_SEEDED_INT: TyShape = TyShape::Fun(&INT, &INT_TO_INT_TO_TUPLE);
// Random.seededFloat : Int -> (Float, Int)
pub const TUPLE_FLOAT_INT: TyShape = TyShape::Tuple(&[FLOAT, INT]);
pub const RANDOM_SEEDED_FLOAT: TyShape = TyShape::Fun(&INT, &TUPLE_FLOAT_INT);
// Random.seededChoiceRaw : Int -> List a -> (Maybe a, Int)
pub const TUPLE_MAYBE_A_INT: TyShape = TyShape::Tuple(&[MAYBE_A, INT]);
pub const LIST_A_TO_TUPLE_MAYBE_A_INT: TyShape = TyShape::Fun(&LIST_A, &TUPLE_MAYBE_A_INT);
pub const RANDOM_SEEDED_CHOICE: TyShape = TyShape::Fun(&INT, &LIST_A_TO_TUPLE_MAYBE_A_INT);
// Test.catchTrip : (() -> a) -> Result Error a
pub const UNIT_TO_A: TyShape = TyShape::Fun(&UNIT, &A);
pub const TEST_CATCH_TRIP: TyShape = TyShape::Fun(&UNIT_TO_A, &RESULT_ERR_A);
// Random.choice : List a -> Task Error (Maybe a)
pub const TASK_MAYBE_A: TyShape = TyShape::Con(BuiltinTag::Task, &[MAYBE_A]);
pub const RANDOM_CHOICE_MAYBE: TyShape = TyShape::Fun(&LIST_A, &TASK_MAYBE_A);
// Random.weighted : List (Float, a) -> Task Error (Maybe a)
pub const TUPLE_FLOAT_A: TyShape = TyShape::Tuple(&[FLOAT, A]);
pub const LIST_TUPLE_FLOAT_A: TyShape = TyShape::Con(BuiltinTag::List, &[TUPLE_FLOAT_A]);
pub const RANDOM_WEIGHTED: TyShape = TyShape::Fun(&LIST_TUPLE_FLOAT_A, &TASK_MAYBE_A);
// Random.shuffle : List a -> Task Error (List a)
pub const RANDOM_SHUFFLE: TyShape = TyShape::Fun(&LIST_A, &TASK_LIST_A);

// ── List higher-arity mappers (arrow-only, rank-1 polymorphic). ──
// indexedMap : (Int -> a -> b) -> List a -> List b
pub const INT_TO_A_TO_B: TyShape = TyShape::Fun(&INT, &A_TO_B);
pub const LIST_INDEXED_MAP: TyShape = TyShape::Fun(&INT_TO_A_TO_B, &LIST_A_TO_LIST_B);
// map2 : (a -> b -> c) -> List a -> List b -> List c   (vars 0=a,1=b,2=c)
pub const LIST_C: TyShape = TyShape::Con(BuiltinTag::List, &[C]);
pub const LIST_MAP2: TyShape = TyShape::Fun(
    &A_TO_B_TO_C,
    &TyShape::Fun(&LIST_A, &TyShape::Fun(&LIST_B, &LIST_C)),
);
// map3 : (a -> b -> c -> d) -> List a -> List b -> List c -> List d
pub const LIST_D: TyShape = TyShape::Con(BuiltinTag::List, &[D]);
pub const LIST_MAP3: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D,
    &TyShape::Fun(
        &LIST_A,
        &TyShape::Fun(&LIST_B, &TyShape::Fun(&LIST_C, &LIST_D)),
    ),
);
// map4 : (a -> b -> c -> d -> e) -> List a..d -> List e
pub const LIST_E: TyShape = TyShape::Con(BuiltinTag::List, &[E]);
pub const LIST_MAP4: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E,
    &TyShape::Fun(
        &LIST_A,
        &TyShape::Fun(
            &LIST_B,
            &TyShape::Fun(&LIST_C, &TyShape::Fun(&LIST_D, &LIST_E)),
        ),
    ),
);
// map5 : (a -> b -> c -> d -> e -> f) -> List a..e -> List f
pub const LIST_F: TyShape = TyShape::Con(BuiltinTag::List, &[F]);
pub const LIST_MAP5: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E_TO_F,
    &TyShape::Fun(
        &LIST_A,
        &TyShape::Fun(
            &LIST_B,
            &TyShape::Fun(
                &LIST_C,
                &TyShape::Fun(&LIST_D, &TyShape::Fun(&LIST_E, &LIST_F)),
            ),
        ),
    ),
);

// ── String combinators (arrow spines over the primitives and `Char`). ──
pub const LIST_CHAR: TyShape = TyShape::Con(BuiltinTag::List, &[CHAR]);
pub const STRING_LIST: TyShape = TyShape::Con(BuiltinTag::List, &[STRING]);
pub const MAYBE_INT: TyShape = TyShape::Con(BuiltinTag::Maybe, &[INT]);
pub const MAYBE_FLOAT: TyShape = TyShape::Con(BuiltinTag::Maybe, &[FLOAT]);
// toInt : String -> Maybe Int; toFloat : String -> Maybe Float
pub const STRING_TO_MAYBE_INT: TyShape = TyShape::Fun(&STRING, &MAYBE_INT);
pub const STRING_TO_MAYBE_FLOAT: TyShape = TyShape::Fun(&STRING, &MAYBE_FLOAT);
// fromList : List Char -> String
pub const STRING_FROM_LIST: TyShape = TyShape::Fun(&LIST_CHAR, &STRING);
// concat : List String -> String
pub const STRING_CONCAT: TyShape = TyShape::Fun(&STRING_LIST, &STRING);
// words / lines : String -> List String
pub const STRING_TO_LIST_STRING: TyShape = TyShape::Fun(&STRING, &STRING_LIST);
// toList : String -> List Char
pub const STRING_TO_LIST_CHAR: TyShape = TyShape::Fun(&STRING, &LIST_CHAR);
// join : String -> List String -> String  (`STRING_CONCAT` is the shared
// `List String -> String` tail).
pub const STRING_JOIN: TyShape = TyShape::Fun(&STRING, &STRING_CONCAT);
// split : String -> String -> List String
pub const STRING_SPLIT: TyShape = TyShape::Fun(&STRING, &STRING_TO_LIST_STRING);
// uncons : String -> Maybe (Char, String)
pub const TUPLE_CHAR_STRING: TyShape = TyShape::Tuple(&[CHAR, STRING]);
pub const MAYBE_TUPLE_CHAR_STRING: TyShape = TyShape::Con(BuiltinTag::Maybe, &[TUPLE_CHAR_STRING]);
pub const STRING_UNCONS: TyShape = TyShape::Fun(&STRING, &MAYBE_TUPLE_CHAR_STRING);
// indexes : String -> String -> List Int
pub const STRING_TO_LIST_INT: TyShape = TyShape::Fun(&STRING, &LIST_INT);
pub const STRING_INDEXES: TyShape = TyShape::Fun(&STRING, &STRING_TO_LIST_INT);
// foldl / foldr : (Char -> b -> b) -> b -> String -> b   (b = var(0))
pub const CHAR_TO_A_TO_A: TyShape = TyShape::Fun(&CHAR, &A_TO_A);
pub const STRING_TO_A: TyShape = TyShape::Fun(&STRING, &A);
pub const A_TO_STRING_TO_A: TyShape = TyShape::Fun(&A, &STRING_TO_A);
pub const STRING_FOLD: TyShape = TyShape::Fun(&CHAR_TO_A_TO_A, &A_TO_STRING_TO_A);

// ── `String -> Maybe String` parsers (CSS-safety guards, Uuid.parse). ──
pub const STRING_TO_MAYBE_STRING: TyShape = TyShape::Fun(&STRING, &MAYBE_STRING);

// ── Miscellaneous arrow-only polymorphic / primitive schemes. ──
// Debug.log : String -> a -> a   (base scheme; STRINGIFY obligation layered)
pub const STRING_TO_A_TO_A: TyShape = TyShape::Fun(&STRING, &A_TO_A);
// System.exit : Int -> a
pub const INT_TO_A: TyShape = TyShape::Fun(&INT, &A);
pub const DICT_STRING_STRING: TyShape = TyShape::Con(BuiltinTag::Dict, &[STRING, STRING]);
// A raw Db row as every row-returning read gives it: column name → cell
// text, SQL `NULL` as `Nothing` (`Ipe.Db.Store.Row`).
pub const ROW: TyShape = TyShape::Con(BuiltinTag::Dict, &[STRING, MAYBE_STRING]);
// Db.getString / getField : String -> Dict String String -> String
pub const DICT_TO_STRING: TyShape = TyShape::Fun(&DICT_STRING_STRING, &STRING);
pub const DB_GET_STRING: TyShape = TyShape::Fun(&STRING, &DICT_TO_STRING);
// Db.getInt : String -> Dict String String -> Int
pub const DICT_TO_INT: TyShape = TyShape::Fun(&DICT_STRING_STRING, &INT);
pub const DB_GET_INT: TyShape = TyShape::Fun(&STRING, &DICT_TO_INT);
// Db.getBool : String -> Dict String String -> Bool
pub const DICT_TO_BOOL: TyShape = TyShape::Fun(&DICT_STRING_STRING, &BOOL);
pub const DB_GET_BOOL: TyShape = TyShape::Fun(&STRING, &DICT_TO_BOOL);

// ── Opaque-constructor leaves for the effect / scalar-opaque families. ──
// The unit type `()` and the nullary opaque constructors, each spelled
// once and shared by reference.
pub const UNIT: TyShape = TyShape::Unit;
pub const ERROR: TyShape = TyShape::Con(BuiltinTag::Error, &[]);
pub const ERRORKIND: TyShape = TyShape::Con(BuiltinTag::ErrorKind, &[]);
pub const ERRORDETAILS: TyShape = TyShape::Con(BuiltinTag::ErrorDetails, &[]);
pub const DECIMAL: TyShape = TyShape::Con(BuiltinTag::Decimal, &[]);
pub const DB: TyShape = TyShape::Con(BuiltinTag::Db, &[]);
pub const SQLVALUE: TyShape = TyShape::Con(BuiltinTag::SqlValue, &[]);
pub const SQLFIELD: TyShape = TyShape::Con(BuiltinTag::SqlField, &[]);
pub const SQLFRAGMENT: TyShape = TyShape::Con(BuiltinTag::SqlFragment, &[]);
pub const SECRET: TyShape = TyShape::Con(BuiltinTag::Secret, &[]);
pub const PATH: TyShape = TyShape::Con(BuiltinTag::Path, &[]);
pub const REGEX: TyShape = TyShape::Con(BuiltinTag::Regex, &[]);
pub const URL: TyShape = TyShape::Con(BuiltinTag::Url, &[]);
pub const DSN: TyShape = TyShape::Con(BuiltinTag::Dsn, &[]);
pub const DB_LOCATION: TyShape = TyShape::Con(BuiltinTag::DbLocation, &[]);
pub const LOCALE: TyShape = TyShape::Con(BuiltinTag::Locale, &[]);
pub const HTTP_METHOD: TyShape = TyShape::Con(BuiltinTag::HttpMethod, &[]);
pub const CRYPTO_KEY: TyShape = TyShape::Con(BuiltinTag::CryptoKey, &[]);
pub const CRYPTO_MAC: TyShape = TyShape::Con(BuiltinTag::CryptoMac, &[]);
pub const CRYPTO_DIGEST: TyShape = TyShape::Con(BuiltinTag::CryptoDigest, &[]);
pub const CRYPTO_AAD: TyShape = TyShape::Con(BuiltinTag::CryptoAad, &[]);
pub const CRYPTO_CIPHERTEXT: TyShape = TyShape::Con(BuiltinTag::CryptoCiphertext, &[]);
pub const CRYPTO_PUBLIC_KEY: TyShape = TyShape::Con(BuiltinTag::CryptoPublicKey, &[]);
pub const CRYPTO_SIGNATURE: TyShape = TyShape::Con(BuiltinTag::CryptoSignature, &[]);
pub const RESULT_ERR_CRYPTO_PUBLIC_KEY: TyShape =
    TyShape::Con(BuiltinTag::Result, &[ERROR, CRYPTO_PUBLIC_KEY]);
pub const STRING_TO_RESULT_ERR_CRYPTO_PUBLIC_KEY: TyShape =
    TyShape::Fun(&STRING, &RESULT_ERR_CRYPTO_PUBLIC_KEY);
pub const BYTES_TO_RESULT_ERR_CRYPTO_PUBLIC_KEY: TyShape =
    TyShape::Fun(&BYTES, &RESULT_ERR_CRYPTO_PUBLIC_KEY);
pub const BYTES_TO_CRYPTO_SIGNATURE: TyShape = TyShape::Fun(&BYTES, &CRYPTO_SIGNATURE);
const CRYPTO_SIGNATURE_TO_BOOL: TyShape = TyShape::Fun(&CRYPTO_SIGNATURE, &BOOL);
const BYTES_TO_CRYPTO_SIGNATURE_TO_BOOL: TyShape = TyShape::Fun(&BYTES, &CRYPTO_SIGNATURE_TO_BOOL);
const CRYPTO_DIGEST_TO_CRYPTO_SIGNATURE_TO_BOOL: TyShape =
    TyShape::Fun(&CRYPTO_DIGEST, &CRYPTO_SIGNATURE_TO_BOOL);
pub const CRYPTO_PUBLIC_KEY_TO_BYTES_TO_CRYPTO_SIGNATURE_TO_BOOL: TyShape =
    TyShape::Fun(&CRYPTO_PUBLIC_KEY, &BYTES_TO_CRYPTO_SIGNATURE_TO_BOOL);
pub const CRYPTO_PUBLIC_KEY_TO_CRYPTO_DIGEST_TO_CRYPTO_SIGNATURE_TO_BOOL: TyShape = TyShape::Fun(
    &CRYPTO_PUBLIC_KEY,
    &CRYPTO_DIGEST_TO_CRYPTO_SIGNATURE_TO_BOOL,
);
pub const EMAIL_ADDRESS: TyShape = TyShape::Con(BuiltinTag::EmailAddress, &[]);
pub const CLAIMS: TyShape = TyShape::Con(BuiltinTag::Claims, &[]);
// The nullary config-tag ADTs, returned by their constructor kernels.
pub const HOST_MODE: TyShape = TyShape::Con(BuiltinTag::HostMode, &[]);
pub const LOG_LEVEL: TyShape = TyShape::Con(BuiltinTag::LogLevel, &[]);
pub const CSRF_MODE: TyShape = TyShape::Con(BuiltinTag::CsrfMode, &[]);
pub const REVOCATION_MODE: TyShape = TyShape::Con(BuiltinTag::RevocationMode, &[]);
pub const PRINCIPAL: TyShape = TyShape::Con(BuiltinTag::Principal, &[]);
pub const PRINCIPAL_TO_STRING: TyShape = TyShape::Fun(&PRINCIPAL, &STRING);
pub const STRING_TO_PRINCIPAL_TO_MAYBE_STRING: TyShape =
    TyShape::Fun(&STRING, &TyShape::Fun(&PRINCIPAL, &MAYBE_STRING));
pub const STRING_TO_PRINCIPAL_TO_BOOL: TyShape =
    TyShape::Fun(&STRING, &TyShape::Fun(&PRINCIPAL, &BOOL));
pub const ALGORITHM: TyShape = TyShape::Con(BuiltinTag::Algorithm, &[]);
pub const JSON_VALUE: TyShape = TyShape::Con(BuiltinTag::JsonValue, &[]);
pub const STREAM_ID: TyShape = TyShape::Con(BuiltinTag::StreamId, &[]);
pub const STREAM_WRITER: TyShape = TyShape::Con(BuiltinTag::StreamWriter, &[]);
pub const WS_SERVER: TyShape = TyShape::Con(BuiltinTag::WsServer, &[]);
pub const WS_SERVER_CFG: TyShape = TyShape::Con(BuiltinTag::WsServerCfg, &[]);
pub const SERVER_REQUEST: TyShape = TyShape::Con(BuiltinTag::ServerRequest, &[]);
pub const SERVER_COOKIE: TyShape = TyShape::Con(BuiltinTag::ServerCookie, &[]);
pub const SERVER_ROUTE: TyShape = TyShape::Con(BuiltinTag::ServerRoute, &[]);
pub const AUTH_CONFIG: TyShape = TyShape::Con(BuiltinTag::AuthConfig, &[]);
pub const TOKEN_SOURCE: TyShape = TyShape::Con(BuiltinTag::TokenSource, &[]);
// Scheme-local vars beyond `g` (index 6) for the widest `Config.map*`.
pub const H: TyShape = TyShape::Var(7);
pub const I_VAR: TyShape = TyShape::Var(8);
// `Task a` / `Task ()` / `Cmd msg` / `Sub msg` / `Topic a` / `Decoder a`
// applications reused across the effect families.
pub const TASK_A: TyShape = TyShape::Con(BuiltinTag::Task, &[A]);
pub const TASK_B: TyShape = TyShape::Con(BuiltinTag::Task, &[B]);
pub const TASK_UNIT: TyShape = TyShape::Con(BuiltinTag::Task, &[UNIT]);
pub const TASK_INT: TyShape = TyShape::Con(BuiltinTag::Task, &[INT]);
pub const TASK_STRING: TyShape = TyShape::Con(BuiltinTag::Task, &[STRING]);
pub const TASK_BOOL: TyShape = TyShape::Con(BuiltinTag::Task, &[BOOL]);
pub const TASK_FLOAT: TyShape = TyShape::Con(BuiltinTag::Task, &[FLOAT]);
pub const TASK_BYTES: TyShape = TyShape::Con(BuiltinTag::Task, &[BYTES]);
pub const TASK_SECRET: TyShape = TyShape::Con(BuiltinTag::Task, &[SECRET]);
pub const CMD_A: TyShape = TyShape::Con(BuiltinTag::Cmd, &[A]);
pub const CMD_B: TyShape = TyShape::Con(BuiltinTag::Cmd, &[B]);
pub const SUB_A: TyShape = TyShape::Con(BuiltinTag::Sub, &[A]);
pub const SUB_B: TyShape = TyShape::Con(BuiltinTag::Sub, &[B]);
pub const TOPIC_A: TyShape = TyShape::Con(BuiltinTag::Topic, &[A]);
pub const TOPIC_B: TyShape = TyShape::Con(BuiltinTag::Topic, &[B]);
pub const DEC_A: TyShape = TyShape::Con(BuiltinTag::Decoder, &[A]);
pub const DEC_B: TyShape = TyShape::Con(BuiltinTag::Decoder, &[B]);
pub const DEC_STRING: TyShape = TyShape::Con(BuiltinTag::Decoder, &[STRING]);
pub const DEC_INT: TyShape = TyShape::Con(BuiltinTag::Decoder, &[INT]);
pub const DEC_FLOAT: TyShape = TyShape::Con(BuiltinTag::Decoder, &[FLOAT]);
pub const DEC_BOOL: TyShape = TyShape::Con(BuiltinTag::Decoder, &[BOOL]);
// `Result Error _` — the fixed-error-channel result the opaque families
// return (`e = Error`).
pub const RESULT_ERR_STRING: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, STRING]);
pub const RESULT_ERR_BOOL: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, BOOL]);
pub const RESULT_ERR_A: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, A]);
pub const RESULT_ERR_REGEX: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, REGEX]);
pub const RESULT_ERR_PATH: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, PATH]);
pub const RESULT_ERR_URL: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, URL]);
pub const RESULT_ERR_DSN: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, DSN]);
pub const RESULT_ERR_DICT_SS: TyShape =
    TyShape::Con(BuiltinTag::Result, &[ERROR, DICT_STRING_STRING]);

// ── Effect / scalar-opaque per-kernel shapes. ──
// `Log.*`, `Time.sleep`, `System.loadEnv`, `Io.*` → `String -> Task ()`.
pub const STRING_TO_TASK_UNIT: TyShape = TyShape::Fun(&STRING, &TASK_UNIT);
// `Log.*With : String -> List a -> Task ()`.
pub const LIST_A_TO_TASK_UNIT: TyShape = TyShape::Fun(&LIST_A, &TASK_UNIT);
pub const LOG_WITH: TyShape = TyShape::Fun(&STRING, &LIST_A_TO_TASK_UNIT);
// `File.remove/mkdirAll/delete : Path -> Task ()`.
pub const PATH_TO_TASK_UNIT: TyShape = TyShape::Fun(&PATH, &TASK_UNIT);
// `() -> Task ()` (system.loadEnv).
pub const UNIT_TO_TASK_UNIT: TyShape = TyShape::Fun(&UNIT, &TASK_UNIT);
// `() -> Task String`.
pub const UNIT_TO_TASK_STRING: TyShape = TyShape::Fun(&UNIT, &TASK_STRING);
// `String -> Task String` (getenv / tempFile / tempDir).
pub const STRING_TO_TASK_STRING: TyShape = TyShape::Fun(&STRING, &TASK_STRING);
// `String -> Task Secret` (readSecret): the prompt goes in, an opaque
// sealed `Secret` comes out — the plaintext is reachable only through the
// scoped `Secret.use` / `Secret.reveal` API, never as a bare `String`.
pub const STRING_TO_TASK_SECRET: TyShape = TyShape::Fun(&STRING, &TASK_SECRET);
// `Path -> Task String` (readFile).
pub const PATH_TO_TASK_STRING: TyShape = TyShape::Fun(&PATH, &TASK_STRING);
// `() -> Task Int` (time.now / unixMillis).
pub const UNIT_TO_TASK_INT: TyShape = TyShape::Fun(&UNIT, &TASK_INT);
// `Int -> Task ()` (time.sleep).
pub const INT_TO_TASK_UNIT: TyShape = TyShape::Fun(&INT, &TASK_UNIT);
// `Int -> a -> Sub a` (time.every / sub.every).
pub const A_TO_SUB_A: TyShape = TyShape::Fun(&A, &SUB_A);
pub const INT_TO_A_TO_SUB_A: TyShape = TyShape::Fun(&INT, &A_TO_SUB_A);
// `() -> Task (List String)` (system.args).
pub const LIST_STRING: TyShape = TyShape::Con(BuiltinTag::List, &[STRING]);
pub const TASK_LIST_STRING: TyShape = TyShape::Con(BuiltinTag::Task, &[LIST_STRING]);
pub const UNIT_TO_TASK_LIST_STRING: TyShape = TyShape::Fun(&UNIT, &TASK_LIST_STRING);
// `String -> String -> Task ()` (system.setenv).
pub const STRING_TO_STRING_TO_TASK_UNIT: TyShape = TyShape::Fun(&STRING, &STRING_TO_TASK_UNIT);
// `Path -> String -> Task ()` (file.writeFile / append).
pub const PATH_TO_STRING_TO_TASK_UNIT: TyShape = TyShape::Fun(&PATH, &STRING_TO_TASK_UNIT);
// `Path -> Path -> Task ()` (file.copy / rename).
pub const PATH_TO_PATH_TO_TASK_UNIT: TyShape = TyShape::Fun(&PATH, &PATH_TO_TASK_UNIT);
// `Int -> Task (Maybe String)` (system.getArg).
pub const TASK_MAYBE_STRING: TyShape = TyShape::Con(BuiltinTag::Task, &[MAYBE_STRING]);
pub const INT_TO_TASK_MAYBE_STRING: TyShape = TyShape::Fun(&INT, &TASK_MAYBE_STRING);
// `String -> Task Int` / `String -> Task Bool` (getenvInt/getenvBool).
pub const STRING_TO_TASK_INT: TyShape = TyShape::Fun(&STRING, &TASK_INT);
pub const STRING_TO_TASK_BOOL: TyShape = TyShape::Fun(&STRING, &TASK_BOOL);
// `Path -> Task Bool` (file.exists / isDir).
pub const PATH_TO_TASK_BOOL: TyShape = TyShape::Fun(&PATH, &TASK_BOOL);
// `Int -> Int -> Task Int` (random.int).
pub const INT_TO_TASK_INT: TyShape = TyShape::Fun(&INT, &TASK_INT);
pub const INT_TO_INT_TO_TASK_INT: TyShape = TyShape::Fun(&INT, &INT_TO_TASK_INT);
// `Float -> Float -> Task Float` (random.float).
pub const FLOAT_TO_TASK_FLOAT: TyShape = TyShape::Fun(&FLOAT, &TASK_FLOAT);
pub const FLOAT_TO_FLOAT_TO_TASK_FLOAT: TyShape = TyShape::Fun(&FLOAT, &FLOAT_TO_TASK_FLOAT);
// `List a -> Task a` (random.choice).
pub const LIST_A_TO_TASK_A: TyShape = TyShape::Fun(&LIST_A, &TASK_A);
// `String -> List String -> Task String` (process.run).
pub const LIST_STRING_TO_TASK_STRING: TyShape = TyShape::Fun(&LIST_STRING, &TASK_STRING);
pub const PROCESS_RUN: TyShape = TyShape::Fun(&STRING, &LIST_STRING_TO_TASK_STRING);
// `{ command, args, cwd, env } -> Task { exitCode, stdout, stderr }` (process.runWith).
pub const MAYBE_PATH: TyShape = TyShape::Con(BuiltinTag::Maybe, &[PATH]);
// `List (String, String)` for env overrides.
pub const TUPLE_STRING_STRING_PLAIN: TyShape = TyShape::Tuple(&[STRING, STRING]);
pub const LIST_TUPLE_SS: TyShape = TyShape::Con(BuiltinTag::List, &[TUPLE_STRING_STRING_PLAIN]);
// Input record: fields in ascending resolved-symbol (intern) order.
// Intern sequence: command, args, cwd, env → symbol IDs: command < args < cwd < env.
pub const PROCESS_RUN_WITH_INPUT: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::ProcessCommand, &STRING),
        (FieldTag::ProcessArgs, &LIST_STRING),
        (FieldTag::ProcessCwd, &MAYBE_PATH),
        (FieldTag::ProcessEnv, &LIST_TUPLE_SS),
    ],
    tail: RowTailShape::Closed,
};
// Output record: fields in ascending resolved-symbol (intern) order.
// Intern sequence: exitCode, stdout, stderr → symbol IDs: exitCode < stdout < stderr.
pub const PROCESS_RUN_WITH_OUTPUT: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::ProcessExitCode, &INT),
        (FieldTag::ProcessStdout, &STRING),
        (FieldTag::ProcessStderr, &STRING),
    ],
    tail: RowTailShape::Closed,
};
pub const TASK_PROCESS_OUTPUT: TyShape = TyShape::Con(BuiltinTag::Task, &[PROCESS_RUN_WITH_OUTPUT]);
pub const PROCESS_RUN_WITH: TyShape = TyShape::Fun(&PROCESS_RUN_WITH_INPUT, &TASK_PROCESS_OUTPUT);
// `{ command, args, cwd, env, cols, rows } -> Task { exitCode, output }`
// (process.runInPty). Input fields in ascending resolved-symbol (intern)
// order: `rows` shares the earlier-interned `csv` `"rows"` symbol so it
// sorts first; the rest are first-interned in the Process block in the
// order command < args < cwd < env < cols.
pub const PROCESS_RUN_IN_PTY_INPUT: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::ProcessRows, &INT),
        (FieldTag::ProcessCommand, &STRING),
        (FieldTag::ProcessArgs, &LIST_STRING),
        (FieldTag::ProcessCwd, &MAYBE_PATH),
        (FieldTag::ProcessEnv, &LIST_TUPLE_SS),
        (FieldTag::ProcessCols, &INT),
    ],
    tail: RowTailShape::Closed,
};
pub const PROCESS_RUN_IN_PTY_OUTPUT: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::ProcessExitCode, &INT),
        (FieldTag::ProcessOutput, &STRING),
    ],
    tail: RowTailShape::Closed,
};
pub const TASK_PROCESS_PTY_OUTPUT: TyShape =
    TyShape::Con(BuiltinTag::Task, &[PROCESS_RUN_IN_PTY_OUTPUT]);
pub const PROCESS_RUN_IN_PTY: TyShape =
    TyShape::Fun(&PROCESS_RUN_IN_PTY_INPUT, &TASK_PROCESS_PTY_OUTPUT);
// `Path -> Task (List String)` (file.readDir).
pub const PATH_TO_TASK_LIST_STRING: TyShape = TyShape::Fun(&PATH, &TASK_LIST_STRING);
// `Path -> Int -> Task String` (file.readFileLimit).
pub const INT_TO_TASK_STRING: TyShape = TyShape::Fun(&INT, &TASK_STRING);
pub const PATH_TO_INT_TO_TASK_STRING: TyShape = TyShape::Fun(&PATH, &INT_TO_TASK_STRING);
// `Path -> Int -> Task Bytes` (file.readBytes).
pub const INT_TO_TASK_BYTES: TyShape = TyShape::Fun(&INT, &TASK_BYTES);
pub const PATH_TO_INT_TO_TASK_BYTES: TyShape = TyShape::Fun(&PATH, &INT_TO_TASK_BYTES);
// `Path -> Path -> Int -> Task Bytes` (file.readBytesBeneath).
pub const PATH_TO_PATH_TO_INT_TO_TASK_BYTES: TyShape =
    TyShape::Fun(&PATH, &PATH_TO_INT_TO_TASK_BYTES);
// `Path -> Bytes -> Task ()` (file.writeBytes / appendBytes).
pub const BYTES_TO_TASK_UNIT: TyShape = TyShape::Fun(&BYTES, &TASK_UNIT);
pub const PATH_TO_BYTES_TO_TASK_UNIT: TyShape = TyShape::Fun(&PATH, &BYTES_TO_TASK_UNIT);
// `Path -> Task (List Path)` (file.walk).
pub const LIST_PATH: TyShape = TyShape::Con(BuiltinTag::List, &[PATH]);
pub const TASK_LIST_PATH: TyShape = TyShape::Con(BuiltinTag::Task, &[LIST_PATH]);
pub const PATH_TO_TASK_LIST_PATH: TyShape = TyShape::Fun(&PATH, &TASK_LIST_PATH);
// `Path -> (Path -> Bool) -> Task (List Path)` (file.walkMatching).
// PATH_TO_BOOL is already defined (used by Path.isAbsolute).
pub const PATH_TO_BOOL_TO_TASK_LIST_PATH: TyShape =
    TyShape::Fun(&PATH, &TyShape::Fun(&PATH_TO_BOOL, &TASK_LIST_PATH));
// `Int -> a` (system.exit).
// (INT_TO_A already defined above.)

// ── Task combinator shapes. ──
// `a -> Task a` (succeed).
pub const A_TO_TASK_A: TyShape = TyShape::Fun(&A, &TASK_A);
// `Error -> Task a` (fail).
pub const ERROR_TO_TASK_A: TyShape = TyShape::Fun(&ERROR, &TASK_A);
// `(a -> b) -> Task a -> Task b` (map).
pub const TASK_A_TO_TASK_B: TyShape = TyShape::Fun(&TASK_A, &TASK_B);
pub const TASK_MAP: TyShape = TyShape::Fun(&A_TO_B, &TASK_A_TO_TASK_B);
// map2..5 spines share the callback shapes with the List/Maybe families
// (A_TO_B_TO_C etc are defined in the polymorphic block below or here).
pub const TASK_C: TyShape = TyShape::Con(BuiltinTag::Task, &[C]);
pub const TASK_D: TyShape = TyShape::Con(BuiltinTag::Task, &[D]);
pub const TASK_E: TyShape = TyShape::Con(BuiltinTag::Task, &[E]);
pub const TASK_F: TyShape = TyShape::Con(BuiltinTag::Task, &[F]);
// Curried callback spines `A_TO_B_TO_C` … `A_TO_B_TO_C_TO_D_TO_E_TO_F`
// are already defined by the polymorphic `List`/`Maybe` map families
// above; reused here by reference.
pub const TASK_MAP2: TyShape = TyShape::Fun(
    &A_TO_B_TO_C,
    &TyShape::Fun(&TASK_A, &TyShape::Fun(&TASK_B, &TASK_C)),
);
pub const TASK_MAP3: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D,
    &TyShape::Fun(
        &TASK_A,
        &TyShape::Fun(&TASK_B, &TyShape::Fun(&TASK_C, &TASK_D)),
    ),
);
pub const TASK_MAP4: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E,
    &TyShape::Fun(
        &TASK_A,
        &TyShape::Fun(
            &TASK_B,
            &TyShape::Fun(&TASK_C, &TyShape::Fun(&TASK_D, &TASK_E)),
        ),
    ),
);
pub const TASK_MAP5: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E_TO_F,
    &TyShape::Fun(
        &TASK_A,
        &TyShape::Fun(
            &TASK_B,
            &TyShape::Fun(
                &TASK_C,
                &TyShape::Fun(&TASK_D, &TyShape::Fun(&TASK_E, &TASK_F)),
            ),
        ),
    ),
);
// `Task.attempt : (Result Error a -> msg) -> Task a -> Cmd msg`.
pub const RESULT_ERR_A_TO_B: TyShape = TyShape::Fun(&RESULT_ERR_A, &B);
pub const TASK_A_TO_CMD_B: TyShape = TyShape::Fun(&TASK_A, &CMD_B);
pub const TASK_ATTEMPT: TyShape = TyShape::Fun(&RESULT_ERR_A_TO_B, &TASK_A_TO_CMD_B);
// `andThen : (a -> Task b) -> Task a -> Task b`.
pub const A_TO_TASK_B: TyShape = TyShape::Fun(&A, &TASK_B);
pub const TASK_AND_THEN: TyShape = TyShape::Fun(&A_TO_TASK_B, &TASK_A_TO_TASK_B);
// `mapError : (Error -> Error) -> Task a -> Task a`.
pub const ERROR_TO_ERROR: TyShape = TyShape::Fun(&ERROR, &ERROR);
pub const TASK_A_TO_TASK_A: TyShape = TyShape::Fun(&TASK_A, &TASK_A);
pub const TASK_MAP_ERROR: TyShape = TyShape::Fun(&ERROR_TO_ERROR, &TASK_A_TO_TASK_A);
// `onError : (Error -> Task a) -> Task a -> Task a`.
pub const TASK_ON_ERROR: TyShape = TyShape::Fun(&ERROR_TO_TASK_A, &TASK_A_TO_TASK_A);
// `fromResult : Result Error a -> Task a`. The `Result`'s error slot is
// the `Task`'s fixed `Error` channel.
pub const TASK_FROM_RESULT: TyShape = TyShape::Fun(&RESULT_ERR_A, &TASK_A);
// `andThenResult : (a -> Result Error b) -> Task a -> Task b`.
pub const RESULT_ERR_B: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, B]);
pub const A_TO_RESULT_ERR_B: TyShape = TyShape::Fun(&A, &RESULT_ERR_B);
pub const TASK_AND_THEN_RESULT: TyShape = TyShape::Fun(&A_TO_RESULT_ERR_B, &TASK_A_TO_TASK_B);
// `sequence / parallel : List (Task a) -> Task (List a)`.
pub const LIST_TASK_A: TyShape = TyShape::Con(BuiltinTag::List, &[TASK_A]);
pub const TASK_LIST_A: TyShape = TyShape::Con(BuiltinTag::Task, &[LIST_A]);
pub const TASK_SEQUENCE: TyShape = TyShape::Fun(&LIST_TASK_A, &TASK_LIST_A);
// `run / perform : Task a -> Result Error a`.
pub const TASK_A_TO_RESULT_ERR_A: TyShape = TyShape::Fun(&TASK_A, &RESULT_ERR_A);
// `lazy : (() -> Task a) -> Task a`.
pub const UNIT_TO_TASK_A: TyShape = TyShape::Fun(&UNIT, &TASK_A);
pub const TASK_LAZY: TyShape = TyShape::Fun(&UNIT_TO_TASK_A, &TASK_A);
// `loop : Int -> s -> (s -> Task (Step s a)) -> Task a`, with `s` = `A`
// and `a` = `B`.
pub const STEP_A_B: TyShape = TyShape::Con(BuiltinTag::TaskStep, &[A, B]);
pub const TASK_STEP_A_B: TyShape = TyShape::Con(BuiltinTag::Task, &[STEP_A_B]);
pub const A_TO_TASK_STEP: TyShape = TyShape::Fun(&A, &TASK_STEP_A_B);
pub const STEP_FN_TO_TASK_B: TyShape = TyShape::Fun(&A_TO_TASK_STEP, &TASK_B);
pub const A_TO_STEP_FN_TO_TASK_B: TyShape = TyShape::Fun(&A, &STEP_FN_TO_TASK_B);
pub const TASK_LOOP: TyShape = TyShape::Fun(&INT, &A_TO_STEP_FN_TO_TASK_B);

// ── Cmd / Sub shapes. ──
// `Cmd.batch : List (Cmd a) -> Cmd a`.
pub const LIST_CMD_A: TyShape = TyShape::Con(BuiltinTag::List, &[CMD_A]);
pub const CMD_BATCH: TyShape = TyShape::Fun(&LIST_CMD_A, &CMD_A);
// `Cmd.perform : Task a -> (Result Error a -> b) -> Cmd b`.
pub const RESULT_ERR_A_TO_B_TO_CMD_B: TyShape = TyShape::Fun(&RESULT_ERR_A_TO_B, &CMD_B);
pub const CMD_PERFORM: TyShape = TyShape::Fun(&TASK_A, &RESULT_ERR_A_TO_B_TO_CMD_B);
// `Cmd.map / Sub.map : (a -> b) -> Cmd a -> Cmd b`.
pub const CMD_A_TO_CMD_B: TyShape = TyShape::Fun(&CMD_A, &CMD_B);
pub const CMD_MAP: TyShape = TyShape::Fun(&A_TO_B, &CMD_A_TO_CMD_B);
pub const SUB_A_TO_SUB_B: TyShape = TyShape::Fun(&SUB_A, &SUB_B);
pub const SUB_MAP: TyShape = TyShape::Fun(&A_TO_B, &SUB_A_TO_SUB_B);
// `Cmd.publish : Topic b -> b -> Cmd a`. var(0)=msg, var(1)=payload.
pub const B_TO_CMD_A: TyShape = TyShape::Fun(&B, &CMD_A);
pub const CMD_PUBLISH: TyShape = TyShape::Fun(&TOPIC_B, &B_TO_CMD_A);
// `Sub.batch : List (Sub a) -> Sub a`.
pub const LIST_SUB_A: TyShape = TyShape::Con(BuiltinTag::List, &[SUB_A]);
pub const SUB_BATCH: TyShape = TyShape::Fun(&LIST_SUB_A, &SUB_A);
// `Sub.subscribeTopic : Topic b -> (b -> a) -> Sub a`.
// (`B_TO_A` defined above.)
pub const B_TO_A_TO_SUB_A: TyShape = TyShape::Fun(&B_TO_A, &SUB_A);
pub const SUB_SUBSCRIBE_TOPIC: TyShape = TyShape::Fun(&TOPIC_B, &B_TO_A_TO_SUB_A);
// `PubSub.publish : Topic a -> a -> Task Int`.
pub const A_TO_TASK_INT: TyShape = TyShape::Fun(&A, &TASK_INT);
pub const PUBSUB_PUBLISH: TyShape = TyShape::Fun(&TOPIC_A, &A_TO_TASK_INT);
// `PubSub.topic : String -> Topic a`.
pub const STRING_TO_TOPIC_A: TyShape = TyShape::Fun(&STRING, &TOPIC_A);

// ── Decoder families (Json.Decode / Db.Decode / Config), sharing the
//    `Decoder a` carrier. ──
// Bare primitive decoders (`Decoder String` … arity 0).
// (DEC_STRING/DEC_INT/DEC_FLOAT/DEC_BOOL defined above.)
// `field/at/index : … -> Decoder a -> Decoder a`.
pub const DEC_A_TO_DEC_A: TyShape = TyShape::Fun(&DEC_A, &DEC_A);
pub const STRING_TO_DEC_A_TO_DEC_A: TyShape = TyShape::Fun(&STRING, &DEC_A_TO_DEC_A);
pub const LIST_STRING_TO_DEC_A_TO_DEC_A: TyShape = TyShape::Fun(&LIST_STRING, &DEC_A_TO_DEC_A);
pub const INT_TO_DEC_A_TO_DEC_A: TyShape = TyShape::Fun(&INT, &DEC_A_TO_DEC_A);
// `map : (a -> b) -> Decoder a -> Decoder b`.
pub const DEC_A_TO_DEC_B: TyShape = TyShape::Fun(&DEC_A, &DEC_B);
pub const DEC_MAP: TyShape = TyShape::Fun(&A_TO_B, &DEC_A_TO_DEC_B);
// `andThen : (a -> Decoder b) -> Decoder a -> Decoder b`.
pub const A_TO_DEC_B: TyShape = TyShape::Fun(&A, &DEC_B);
pub const DEC_AND_THEN: TyShape = TyShape::Fun(&A_TO_DEC_B, &DEC_A_TO_DEC_B);
// `succeed : a -> Decoder a`.
pub const A_TO_DEC_A: TyShape = TyShape::Fun(&A, &DEC_A);
// `fail : String -> Decoder a`.
pub const STRING_TO_DEC_A: TyShape = TyShape::Fun(&STRING, &DEC_A);
// `list : Decoder a -> Decoder (List a)`.
pub const DEC_LIST_A: TyShape = TyShape::Con(BuiltinTag::Decoder, &[LIST_A]);
pub const DEC_LIST: TyShape = TyShape::Fun(&DEC_A, &DEC_LIST_A);
// `nullable / maybe : Decoder a -> Decoder (Maybe a)`.
pub const DEC_MAYBE_A: TyShape = TyShape::Con(BuiltinTag::Decoder, &[MAYBE_A]);
pub const DEC_NULLABLE: TyShape = TyShape::Fun(&DEC_A, &DEC_MAYBE_A);
// `oneOf : List (Decoder a) -> Decoder a`.
pub const LIST_DEC_A: TyShape = TyShape::Con(BuiltinTag::List, &[DEC_A]);
pub const DEC_ONE_OF: TyShape = TyShape::Fun(&LIST_DEC_A, &DEC_A);
// `map2..8 : (a -> … -> r) -> Decoder a -> … -> Decoder r`.
pub const DEC_MAP2: TyShape = TyShape::Fun(
    &A_TO_B_TO_C,
    &TyShape::Fun(&DEC_A, &TyShape::Fun(&DEC_B, &DEC_C)),
);
pub const DEC_C: TyShape = TyShape::Con(BuiltinTag::Decoder, &[C]);
pub const DEC_D: TyShape = TyShape::Con(BuiltinTag::Decoder, &[D]);
pub const DEC_E: TyShape = TyShape::Con(BuiltinTag::Decoder, &[E]);
pub const DEC_F: TyShape = TyShape::Con(BuiltinTag::Decoder, &[F]);
pub const DEC_G: TyShape = TyShape::Con(BuiltinTag::Decoder, &[G]);
pub const DEC_H: TyShape = TyShape::Con(BuiltinTag::Decoder, &[H]);
pub const DEC_I: TyShape = TyShape::Con(BuiltinTag::Decoder, &[I_VAR]);
pub const DEC_MAP3: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D,
    &TyShape::Fun(&DEC_A, &TyShape::Fun(&DEC_B, &TyShape::Fun(&DEC_C, &DEC_D))),
);
pub const DEC_MAP4: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E,
    &TyShape::Fun(
        &DEC_A,
        &TyShape::Fun(&DEC_B, &TyShape::Fun(&DEC_C, &TyShape::Fun(&DEC_D, &DEC_E))),
    ),
);
pub const DEC_MAP5: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E_TO_F,
    &TyShape::Fun(
        &DEC_A,
        &TyShape::Fun(
            &DEC_B,
            &TyShape::Fun(&DEC_C, &TyShape::Fun(&DEC_D, &TyShape::Fun(&DEC_E, &DEC_F))),
        ),
    ),
);
// 7-ary callback spine `a -> b -> c -> d -> e -> f -> g` and map6.
pub const A_TO_G_SPINE7: TyShape = TyShape::Fun(
    &A,
    &TyShape::Fun(
        &B,
        &TyShape::Fun(
            &C,
            &TyShape::Fun(&D, &TyShape::Fun(&E, &TyShape::Fun(&F, &G))),
        ),
    ),
);
pub const DEC_MAP6: TyShape = TyShape::Fun(
    &A_TO_G_SPINE7,
    &TyShape::Fun(
        &DEC_A,
        &TyShape::Fun(
            &DEC_B,
            &TyShape::Fun(
                &DEC_C,
                &TyShape::Fun(&DEC_D, &TyShape::Fun(&DEC_E, &TyShape::Fun(&DEC_F, &DEC_G))),
            ),
        ),
    ),
);
// 8-ary callback spine and map7.
pub const A_TO_H_SPINE8: TyShape = TyShape::Fun(
    &A,
    &TyShape::Fun(
        &B,
        &TyShape::Fun(
            &C,
            &TyShape::Fun(
                &D,
                &TyShape::Fun(&E, &TyShape::Fun(&F, &TyShape::Fun(&G, &H))),
            ),
        ),
    ),
);
pub const DEC_MAP7: TyShape = TyShape::Fun(
    &A_TO_H_SPINE8,
    &TyShape::Fun(
        &DEC_A,
        &TyShape::Fun(
            &DEC_B,
            &TyShape::Fun(
                &DEC_C,
                &TyShape::Fun(
                    &DEC_D,
                    &TyShape::Fun(&DEC_E, &TyShape::Fun(&DEC_F, &TyShape::Fun(&DEC_G, &DEC_H))),
                ),
            ),
        ),
    ),
);
// 9-ary callback spine and map8.
pub const A_TO_I_SPINE9: TyShape = TyShape::Fun(
    &A,
    &TyShape::Fun(
        &B,
        &TyShape::Fun(
            &C,
            &TyShape::Fun(
                &D,
                &TyShape::Fun(
                    &E,
                    &TyShape::Fun(&F, &TyShape::Fun(&G, &TyShape::Fun(&H, &I_VAR))),
                ),
            ),
        ),
    ),
);
pub const DEC_MAP8: TyShape = TyShape::Fun(
    &A_TO_I_SPINE9,
    &TyShape::Fun(
        &DEC_A,
        &TyShape::Fun(
            &DEC_B,
            &TyShape::Fun(
                &DEC_C,
                &TyShape::Fun(
                    &DEC_D,
                    &TyShape::Fun(
                        &DEC_E,
                        &TyShape::Fun(&DEC_F, &TyShape::Fun(&DEC_G, &TyShape::Fun(&DEC_H, &DEC_I))),
                    ),
                ),
            ),
        ),
    ),
);
// `required/optional/custom` pipeline: `next : Decoder (a -> b)`.
pub const A_TO_B_FN: TyShape = A_TO_B;
pub const DEC_A_TO_B: TyShape = TyShape::Con(BuiltinTag::Decoder, &[A_TO_B_FN]);
pub const DEC_AB_TO_DEC_B: TyShape = TyShape::Fun(&DEC_A_TO_B, &DEC_B);
pub const DEC_A_TO_DEC_AB_TO_DEC_B: TyShape = TyShape::Fun(&DEC_A, &DEC_AB_TO_DEC_B);
// `required : String -> Decoder a -> Decoder (a -> b) -> Decoder b`.
pub const DEC_REQUIRED: TyShape = TyShape::Fun(&STRING, &DEC_A_TO_DEC_AB_TO_DEC_B);
// `requiredAt : List String -> Decoder a -> Decoder (a -> b) -> Decoder b`.
pub const DEC_REQUIRED_AT: TyShape = TyShape::Fun(&LIST_STRING, &DEC_A_TO_DEC_AB_TO_DEC_B);
// `custom : Decoder a -> Decoder (a -> b) -> Decoder b`.
pub const DEC_CUSTOM: TyShape = DEC_A_TO_DEC_AB_TO_DEC_B;
// `optional : String -> Decoder a -> a -> Decoder (a -> b) -> Decoder b`.
pub const A_TO_DEC_AB_TO_DEC_B: TyShape = TyShape::Fun(&A, &DEC_AB_TO_DEC_B);
pub const DEC_A_TO_A_TO_DEC_AB_TO_DEC_B: TyShape = TyShape::Fun(&DEC_A, &A_TO_DEC_AB_TO_DEC_B);
pub const DEC_OPTIONAL: TyShape = TyShape::Fun(&STRING, &DEC_A_TO_A_TO_DEC_AB_TO_DEC_B);
// `decodeString : Decoder a -> String -> Result Error a`.
pub const STRING_TO_RESULT_ERR_A: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_A);
pub const DEC_DECODE_STRING: TyShape = TyShape::Fun(&DEC_A, &STRING_TO_RESULT_ERR_A);
// `value : Decoder Value` — the identity decoder, yielding the raw JSON
// node so a caller can re-serialise it or introspect it in Ipê.
pub const DEC_JSON_VALUE: TyShape = TyShape::Con(BuiltinTag::Decoder, &[JSON_VALUE]);
// `decodeValue : Decoder a -> Value -> Result Error a` — run a decoder
// against an in-memory `Value`, sharing the exact decode path
// `decodeString` uses after its parse step (no second decoder).
pub const VALUE_TO_RESULT_ERR_A: TyShape = TyShape::Fun(&JSON_VALUE, &RESULT_ERR_A);
pub const DEC_DECODE_VALUE: TyShape = TyShape::Fun(&DEC_A, &VALUE_TO_RESULT_ERR_A);
// Config `decodeToml/Yaml/Json : String -> Decoder a -> Result Error a`.
pub const DEC_A_TO_RESULT_ERR_A: TyShape = TyShape::Fun(&DEC_A, &RESULT_ERR_A);
pub const CONFIG_DECODE: TyShape = TyShape::Fun(&STRING, &DEC_A_TO_RESULT_ERR_A);
// Config `loadFromFile : String -> Decoder a -> Task a`.
pub const DEC_A_TO_TASK_A: TyShape = TyShape::Fun(&DEC_A, &TASK_A);
pub const CONFIG_LOAD: TyShape = TyShape::Fun(&PATH, &DEC_A_TO_TASK_A);
// `keyValuePairs : Decoder a -> Decoder (List (String, a))`.
pub const TUPLE_STRING_A: TyShape = TyShape::Tuple(&[STRING, A]);
pub const LIST_TUPLE_STRING_A: TyShape = TyShape::Con(BuiltinTag::List, &[TUPLE_STRING_A]);
pub const DEC_LIST_TUPLE_STRING_A: TyShape =
    TyShape::Con(BuiltinTag::Decoder, &[LIST_TUPLE_STRING_A]);
pub const DEC_KVP: TyShape = TyShape::Fun(&DEC_A, &DEC_LIST_TUPLE_STRING_A);
// `dict : Decoder a -> Decoder (Dict String a)`.
pub const DICT_STRING_A: TyShape = TyShape::Con(BuiltinTag::Dict, &[STRING, A]);
pub const DEC_DICT_STRING_A: TyShape = TyShape::Con(BuiltinTag::Decoder, &[DICT_STRING_A]);
pub const DEC_DICT: TyShape = TyShape::Fun(&DEC_A, &DEC_DICT_STRING_A);
// Db.Decode extras.
// `Db.Decode.money : String -> Decoder (Decimal, String)`.
pub const TUPLE_DECIMAL_STRING: TyShape = TyShape::Tuple(&[DECIMAL, STRING]);
pub const DEC_TUPLE_DECIMAL_STRING: TyShape =
    TyShape::Con(BuiltinTag::Decoder, &[TUPLE_DECIMAL_STRING]);
pub const DB_DEC_MONEY: TyShape = TyShape::Fun(&STRING, &DEC_TUPLE_DECIMAL_STRING);
// `Db.Decode.decimal : String -> Decoder Decimal`.
pub const DEC_DECIMAL: TyShape = TyShape::Con(BuiltinTag::Decoder, &[DECIMAL]);
pub const DB_DEC_DECIMAL: TyShape = TyShape::Fun(&STRING, &DEC_DECIMAL);
// `Db.Decode.bytes : String -> Decoder (List Int)`.
pub const DEC_LIST_INT: TyShape = TyShape::Con(BuiltinTag::Decoder, &[LIST_INT]);
pub const DB_DEC_BYTES: TyShape = TyShape::Fun(&STRING, &DEC_LIST_INT);
// Db.Decode column primitives: `String -> Decoder <prim>`.
pub const STRING_TO_DEC_STRING: TyShape = TyShape::Fun(&STRING, &DEC_STRING);
pub const STRING_TO_DEC_INT: TyShape = TyShape::Fun(&STRING, &DEC_INT);
pub const STRING_TO_DEC_FLOAT: TyShape = TyShape::Fun(&STRING, &DEC_FLOAT);
pub const STRING_TO_DEC_BOOL: TyShape = TyShape::Fun(&STRING, &DEC_BOOL);

// ── JsonEnc encoders (`Value = any`). ──
pub const STRING_TO_VALUE: TyShape = TyShape::Fun(&STRING, &JSON_VALUE);
pub const INT_TO_VALUE: TyShape = TyShape::Fun(&INT, &JSON_VALUE);
pub const FLOAT_TO_VALUE: TyShape = TyShape::Fun(&FLOAT, &JSON_VALUE);
pub const BOOL_TO_VALUE: TyShape = TyShape::Fun(&BOOL, &JSON_VALUE);
pub const A_TO_VALUE: TyShape = TyShape::Fun(&A, &JSON_VALUE);
pub const LIST_A_TO_VALUE: TyShape = TyShape::Fun(&LIST_A, &JSON_VALUE);
pub const JSON_ENC_LIST: TyShape = TyShape::Fun(&A_TO_VALUE, &LIST_A_TO_VALUE);
pub const TUPLE_STRING_VALUE: TyShape = TyShape::Tuple(&[STRING, JSON_VALUE]);
pub const LIST_TUPLE_STRING_VALUE: TyShape = TyShape::Con(BuiltinTag::List, &[TUPLE_STRING_VALUE]);
pub const JSON_ENC_OBJECT: TyShape = TyShape::Fun(&LIST_TUPLE_STRING_VALUE, &JSON_VALUE);
pub const VALUE_TO_STRING: TyShape = TyShape::Fun(&JSON_VALUE, &STRING);
pub const JSON_ENC_ENCODE: TyShape = TyShape::Fun(&INT, &VALUE_TO_STRING);
pub const VALUE_TO_RESULT_ERR_STRING: TyShape = TyShape::Fun(&JSON_VALUE, &RESULT_ERR_STRING);

// ── Error ADT family. ──
pub const STRING_TO_ERROR: TyShape = TyShape::Fun(&STRING, &ERROR);
pub const ERROR_TO_ERROR_SPINE: TyShape = TyShape::Fun(&ERROR, &ERROR);
pub const STRING_TO_ERROR_TO_ERROR: TyShape = TyShape::Fun(&STRING, &ERROR_TO_ERROR_SPINE);
pub const ERROR_TO_BOOL: TyShape = TyShape::Fun(&ERROR, &BOOL);
pub const ERRORDETAILS_TO_ERROR_TO_ERROR: TyShape =
    TyShape::Fun(&ERRORDETAILS, &ERROR_TO_ERROR_SPINE);
pub const ERROR_TO_ERRORKIND: TyShape = TyShape::Fun(&ERROR, &ERRORKIND);
pub const ERROR_TO_STRING: TyShape = TyShape::Fun(&ERROR, &STRING);
pub const ERRORKIND_TO_STRING: TyShape = TyShape::Fun(&ERRORKIND, &STRING);

// ── Scalar-opaque families (Secret / Regex / Path / Url / Locale /
//    Crypto typed-key / EmailAddress / Sql / Auth / Compression /
//    Trace / HttpStream / WebSocket / Ws-server / Encoding / Uuid). ──
// Secret.
pub const STRING_TO_SECRET: TyShape = TyShape::Fun(&STRING, &SECRET);
pub const SECRET_TO_STRING: TyShape = TyShape::Fun(&SECRET, &STRING);
// Regex.
pub const STRING_TO_RESULT_ERR_REGEX: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_REGEX);
pub const STRING_TO_BOOL_LEAF: TyShape = TyShape::Fun(&STRING, &BOOL);
pub const REGEX_TO_STRING_TO_BOOL: TyShape = TyShape::Fun(&REGEX, &STRING_TO_BOOL_LEAF);
pub const STRING_TO_MAYBE_STRING_LEAF: TyShape = TyShape::Fun(&STRING, &MAYBE_STRING);
pub const REGEX_TO_STRING_TO_MAYBE_STRING: TyShape =
    TyShape::Fun(&REGEX, &STRING_TO_MAYBE_STRING_LEAF);
pub const REGEX_TO_STRING_TO_LIST_STRING: TyShape =
    TyShape::Fun(&REGEX, &TyShape::Fun(&STRING, &LIST_STRING));
pub const REGEX_TO_STRING_TO_STRING_TO_STRING: TyShape = TyShape::Fun(
    &REGEX,
    &TyShape::Fun(&STRING, &TyShape::Fun(&STRING, &STRING)),
);
// Path.
pub const STRING_TO_RESULT_ERR_PATH: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_PATH);
pub const PATH_TO_STRING: TyShape = TyShape::Fun(&PATH, &STRING);
pub const PATH_TO_BOOL: TyShape = TyShape::Fun(&PATH, &BOOL);
pub const PATH_TO_RESULT_ERR_PATH: TyShape = TyShape::Fun(&PATH, &RESULT_ERR_PATH);
pub const PATH_TO_PATH_TO_RESULT_ERR_PATH: TyShape = TyShape::Fun(&PATH, &PATH_TO_RESULT_ERR_PATH);
pub const TASK_PATH: TyShape = TyShape::Con(BuiltinTag::Task, &[PATH]);
pub const PATH_TO_TASK_PATH: TyShape = TyShape::Fun(&PATH, &TASK_PATH);
// Url.
pub const STRING_TO_RESULT_ERR_URL: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_URL);
pub const URL_TO_STRING: TyShape = TyShape::Fun(&URL, &STRING);
pub const URL_TO_MAYBE_STRING: TyShape = TyShape::Fun(&URL, &MAYBE_STRING);
// (`MAYBE_INT` defined above.)
pub const URL_TO_MAYBE_INT: TyShape = TyShape::Fun(&URL, &MAYBE_INT);
pub const TUPLE_STRING_STRING: TyShape = TyShape::Tuple(&[STRING, STRING]);
pub const LIST_TUPLE_STRING_STRING: TyShape =
    TyShape::Con(BuiltinTag::List, &[TUPLE_STRING_STRING]);
pub const URL_BUILD_QUERY: TyShape = TyShape::Fun(&LIST_TUPLE_STRING_STRING, &STRING);
// Url.Relative — the opaque same-origin relative reference.
pub const RELATIVE: TyShape = TyShape::Con(BuiltinTag::UrlRelative, &[]);
pub const RESULT_ERR_RELATIVE: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, RELATIVE]);
pub const STRING_TO_RESULT_ERR_RELATIVE: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_RELATIVE);
pub const RELATIVE_TO_STRING: TyShape = TyShape::Fun(&RELATIVE, &STRING);
pub const RELATIVE_TO_MAYBE_STRING: TyShape = TyShape::Fun(&RELATIVE, &MAYBE_STRING);
// Dsn — the parse-don't-validate descriptor. Accessors return primitive
// tags (`Int`) the compiled-source wrapper re-tags into the `Driver` /
// `TlsMode` ADTs; the descriptor itself is the opaque `DSN` leaf.
pub const STRING_TO_RESULT_ERR_DSN: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_DSN);
pub const DSN_TO_STRING: TyShape = TyShape::Fun(&DSN, &STRING);
pub const DSN_TO_INT: TyShape = TyShape::Fun(&DSN, &INT);
// `build : Int -> String -> Int -> String -> String -> Secret -> Int
//   -> Result Error Dsn` (driverTag, host, port, database, user,
//   password, tlsTag).
pub const SECRET_TO_INT_TO_RESULT_ERR_DSN: TyShape =
    TyShape::Fun(&SECRET, &TyShape::Fun(&INT, &RESULT_ERR_DSN));
pub const STRING_TO_SECRET_TO_INT_TO_RESULT_ERR_DSN: TyShape =
    TyShape::Fun(&STRING, &SECRET_TO_INT_TO_RESULT_ERR_DSN);
pub const STRING_TO_STRING_TO_SECRET_TO_INT_TO_RESULT_ERR_DSN: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_SECRET_TO_INT_TO_RESULT_ERR_DSN);
pub const INT_TO_STRING_TO_STRING_TO_SECRET_TO_INT_TO_RESULT_ERR_DSN: TyShape =
    TyShape::Fun(&INT, &STRING_TO_STRING_TO_SECRET_TO_INT_TO_RESULT_ERR_DSN);
pub const STRING_TO_INT_TO_STRING_TO_STRING_TO_SECRET_TO_INT_TO_RESULT_ERR_DSN: TyShape =
    TyShape::Fun(
        &STRING,
        &INT_TO_STRING_TO_STRING_TO_SECRET_TO_INT_TO_RESULT_ERR_DSN,
    );
pub const DSN_BUILD: TyShape = TyShape::Fun(
    &INT,
    &STRING_TO_INT_TO_STRING_TO_STRING_TO_SECRET_TO_INT_TO_RESULT_ERR_DSN,
);
// ── External Connection — read-only-by-type foreign-DB handle. ──
// The phantom access mode is a real type at inference (so `ReadOnly` ≠
// `ReadWrite` and a read-only value cannot unify into a write kernel),
// erased at emit. `open` yields `Connection ReadOnly`; the raw
// `unsafeExecRawOn` REQUIRES `Connection ReadWrite`.
pub const CONN_READONLY: TyShape = TyShape::Con(BuiltinTag::ConnReadOnly, &[]);
pub const CONN_READWRITE: TyShape = TyShape::Con(BuiltinTag::ConnReadWrite, &[]);
pub const CONNECTION_READONLY: TyShape = TyShape::Con(BuiltinTag::Connection, &[CONN_READONLY]);
pub const CONNECTION_READWRITE: TyShape = TyShape::Con(BuiltinTag::Connection, &[CONN_READWRITE]);
// `close` is polymorphic over the access mode — it accepts `Connection a`.
pub const CONNECTION_MODE: TyShape = TyShape::Con(BuiltinTag::Connection, &[A]);
pub const TASK_CONNECTION_READONLY: TyShape =
    TyShape::Con(BuiltinTag::Task, &[CONNECTION_READONLY]);
// `open : Dsn -> Task Error (Connection ReadOnly)`.
pub const DSN_TO_TASK_CONN_RO: TyShape = TyShape::Fun(&DSN, &TASK_CONNECTION_READONLY);
// `close : Connection a -> Task Error ()`.
pub const CONN_MODE_TO_TASK_UNIT: TyShape = TyShape::Fun(&CONNECTION_MODE, &TASK_UNIT);
// `unsafeExecRawOn : Connection ReadWrite -> String -> Task Error Int`.
pub const STRING_TO_TASK_INT_CONN: TyShape = TyShape::Fun(&STRING, &TASK_INT);
pub const CONN_RW_TO_STRING_TO_TASK_INT: TyShape =
    TyShape::Fun(&CONNECTION_READWRITE, &STRING_TO_TASK_INT_CONN);
// ── External read path — mode-polymorphic `Connection a` first arg. ──
// A read is available on any access mode, so the mode is a free var (`a`
// for the single-var reads; `c` for `queryDecodeOn`, whose `a`/`b` are the
// decoder element and params element). The `Connection` handle is one
// concrete pool at emit — the phantom mode is erased.
//
// `findWhereOn : Connection a -> String -> SqlFragment
//                -> Task Error (List (Dict String (Maybe String)))`.
pub const CONN_FIND_WHERE: TyShape = TyShape::Fun(&CONNECTION_MODE, &STRING_TO_FIND_WHERE);
// `getByIdOn : Connection a -> String -> String
//              -> Task Error (Maybe (Dict String (Maybe String)))`.
pub const CONN_GET_BY_ID: TyShape =
    TyShape::Fun(&CONNECTION_MODE, &STRING_TO_STRING_TO_TASK_MAYBE_ROW);
// `queryDecodeOn : Connection c -> String -> List b -> Decoder a
//                  -> Task Error (List a)`. Mode var is `c` (Var 2) so it
// never unifies with the decoder's `a` or the params list's `b`.
pub const CONNECTION_MODE_C: TyShape = TyShape::Con(BuiltinTag::Connection, &[C]);
pub const CONN_QUERY_DECODE: TyShape = TyShape::Fun(&CONNECTION_MODE_C, &STRING_TO_QUERY_DECODE);
// Locale.
pub const MAYBE_LOCALE: TyShape = TyShape::Con(BuiltinTag::Maybe, &[LOCALE]);
pub const STRING_TO_MAYBE_LOCALE: TyShape = TyShape::Fun(&STRING, &MAYBE_LOCALE);
pub const LOCALE_TO_STRING: TyShape = TyShape::Fun(&LOCALE, &STRING);
pub const LOCALE_TO_STRING_TO_STRING: TyShape =
    TyShape::Fun(&LOCALE, &TyShape::Fun(&STRING, &STRING));
// Crypto typed-key.
pub const MAYBE_CRYPTO_KEY: TyShape = TyShape::Con(BuiltinTag::Maybe, &[CRYPTO_KEY]);
pub const STRING_TO_MAYBE_CRYPTO_KEY: TyShape = TyShape::Fun(&STRING, &MAYBE_CRYPTO_KEY);
pub const BYTES_TO_MAYBE_CRYPTO_KEY: TyShape = TyShape::Fun(&BYTES, &MAYBE_CRYPTO_KEY);
pub const STRING_TO_CRYPTO_KEY: TyShape = TyShape::Fun(&STRING, &CRYPTO_KEY);
pub const CRYPTO_MAC_TO_STRING: TyShape = TyShape::Fun(&CRYPTO_MAC, &STRING);
pub const CRYPTO_MAC_TO_BYTES: TyShape = TyShape::Fun(&CRYPTO_MAC, &BYTES);
pub const BYTES_TO_CRYPTO_MAC: TyShape = TyShape::Fun(&BYTES, &CRYPTO_MAC);
pub const CRYPTO_KEY_TO_BYTES_TO_CRYPTO_MAC: TyShape =
    TyShape::Fun(&CRYPTO_KEY, &BYTES_TO_CRYPTO_MAC);
// Hashes: `Bytes -> Digest`, read back as `Bytes` or hex.
pub const BYTES_TO_CRYPTO_DIGEST: TyShape = TyShape::Fun(&BYTES, &CRYPTO_DIGEST);
pub const CRYPTO_DIGEST_TO_BYTES: TyShape = TyShape::Fun(&CRYPTO_DIGEST, &BYTES);
pub const CRYPTO_DIGEST_TO_STRING: TyShape = TyShape::Fun(&CRYPTO_DIGEST, &STRING);
pub const MAYBE_CRYPTO_MAC: TyShape = TyShape::Con(BuiltinTag::Maybe, &[CRYPTO_MAC]);
pub const STRING_TO_MAYBE_CRYPTO_MAC: TyShape = TyShape::Fun(&STRING, &MAYBE_CRYPTO_MAC);
pub const CRYPTO_MAC_TO_BOOL: TyShape = TyShape::Fun(&CRYPTO_MAC, &BOOL);
pub const BYTES_TO_CRYPTO_MAC_TO_BOOL: TyShape = TyShape::Fun(&BYTES, &CRYPTO_MAC_TO_BOOL);
pub const CRYPTO_KEY_TO_BYTES_TO_CRYPTO_MAC_TO_BOOL: TyShape =
    TyShape::Fun(&CRYPTO_KEY, &BYTES_TO_CRYPTO_MAC_TO_BOOL);
pub const STRING_TO_STRING_TO_CRYPTO_KEY: TyShape = TyShape::Fun(&STRING, &STRING_TO_CRYPTO_KEY);
pub const STRING_TO_RESULT_ERR_STRING: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_STRING);
// AEAD: `Key -> Aad -> Bytes -> Task Error Ciphertext` and
// `Key -> Aad -> Ciphertext -> Result Error Bytes`.
pub const BYTES_TO_CRYPTO_AAD: TyShape = TyShape::Fun(&BYTES, &CRYPTO_AAD);
pub const MAYBE_CRYPTO_CIPHERTEXT: TyShape = TyShape::Con(BuiltinTag::Maybe, &[CRYPTO_CIPHERTEXT]);
pub const BYTES_TO_MAYBE_CRYPTO_CIPHERTEXT: TyShape =
    TyShape::Fun(&BYTES, &MAYBE_CRYPTO_CIPHERTEXT);
pub const CRYPTO_CIPHERTEXT_TO_BYTES: TyShape = TyShape::Fun(&CRYPTO_CIPHERTEXT, &BYTES);
pub const TASK_CRYPTO_CIPHERTEXT: TyShape = TyShape::Con(BuiltinTag::Task, &[CRYPTO_CIPHERTEXT]);
pub const BYTES_TO_TASK_CRYPTO_CIPHERTEXT: TyShape = TyShape::Fun(&BYTES, &TASK_CRYPTO_CIPHERTEXT);
pub const AAD_TO_BYTES_TO_TASK_CIPHERTEXT: TyShape =
    TyShape::Fun(&CRYPTO_AAD, &BYTES_TO_TASK_CRYPTO_CIPHERTEXT);
pub const CRYPTO_KEY_TO_AAD_TO_BYTES_TO_TASK_CIPHERTEXT: TyShape =
    TyShape::Fun(&CRYPTO_KEY, &AAD_TO_BYTES_TO_TASK_CIPHERTEXT);
pub const RESULT_ERR_BYTES: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, BYTES]);
pub const CIPHERTEXT_TO_RESULT_ERR_BYTES: TyShape =
    TyShape::Fun(&CRYPTO_CIPHERTEXT, &RESULT_ERR_BYTES);
pub const AAD_TO_CIPHERTEXT_TO_RESULT_ERR_BYTES: TyShape =
    TyShape::Fun(&CRYPTO_AAD, &CIPHERTEXT_TO_RESULT_ERR_BYTES);
pub const CRYPTO_KEY_TO_AAD_TO_CIPHERTEXT_TO_RESULT_ERR_BYTES: TyShape =
    TyShape::Fun(&CRYPTO_KEY, &AAD_TO_CIPHERTEXT_TO_RESULT_ERR_BYTES);
// Crypto/Jwt `String -> String -> Result Error String`.
pub const STRING_TO_STRING_TO_RESULT_ERR_STRING: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_RESULT_ERR_STRING);
// Jwt.decodeHs256 / decodeRs256.
pub const STRING_TO_STRING_TO_TASK_STRING: TyShape = TyShape::Fun(&STRING, &STRING_TO_TASK_STRING);
// Crypto.randomToken : Int -> Task String.
pub const INT_TO_TASK_STRING_LEAF: TyShape = TyShape::Fun(&INT, &TASK_STRING);
// EmailAddress.
pub const MAYBE_EMAIL_ADDRESS: TyShape = TyShape::Con(BuiltinTag::Maybe, &[EMAIL_ADDRESS]);
pub const STRING_TO_MAYBE_EMAIL_ADDRESS: TyShape = TyShape::Fun(&STRING, &MAYBE_EMAIL_ADDRESS);
pub const EMAIL_ADDRESS_TO_STRING: TyShape = TyShape::Fun(&EMAIL_ADDRESS, &STRING);
// Email.send : EmailProvider -> EmailMessage -> Task String  (record → S4).
// Auth.
pub const DICT_SS_TO_INT_TO_TASK_STRING: TyShape =
    TyShape::Fun(&DICT_STRING_STRING, &TyShape::Fun(&INT, &TASK_STRING));
pub const AUTH_SIGN_TOKEN: TyShape = TyShape::Fun(&SECRET, &DICT_SS_TO_INT_TO_TASK_STRING);
pub const STRING_TO_RESULT_ERR_DICT_SS: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_DICT_SS);
// Auth.verifyToken : Secret -> String -> Result AuthError (Dict String String).
pub const AUTH_ERROR: TyShape = TyShape::Con(BuiltinTag::AuthError, &[]);
pub const RESULT_AUTH_ERROR_DICT_SS: TyShape =
    TyShape::Con(BuiltinTag::Result, &[AUTH_ERROR, DICT_STRING_STRING]);
pub const AUTH_VERIFY_TOKEN: TyShape =
    TyShape::Fun(&SECRET, &TyShape::Fun(&STRING, &RESULT_AUTH_ERROR_DICT_SS));
pub const STRING_TO_RESULT_ERR_BOOL: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_BOOL);
// Auth passwords cross as `Secret`; a stored hash stays a `String`.
pub const SECRET_TO_TASK_STRING: TyShape = TyShape::Fun(&SECRET, &TASK_STRING);
pub const SECRET_TO_STRING_TO_RESULT_ERR_BOOL: TyShape =
    TyShape::Fun(&SECRET, &STRING_TO_RESULT_ERR_BOOL);
pub const SECRET_TO_RESULT_ERR_UNIT: TyShape = TyShape::Fun(&SECRET, &RESULT_ERR_UNIT);
pub const SECRET_TO_INT_TO_TASK_STRING: TyShape = TyShape::Fun(&SECRET, &INT_TO_TASK_STRING);
pub const DB_TO_STRING_TO_SECRET_TO_TASK_INT: TyShape = TyShape::Fun(
    &DB,
    &TyShape::Fun(&STRING, &TyShape::Fun(&SECRET, &TASK_INT)),
);
pub const DB_TO_INT_TO_STRING_TO_TASK_UNIT: TyShape =
    TyShape::Fun(&DB, &TyShape::Fun(&INT, &TyShape::Fun(&STRING, &TASK_UNIT)));
// Auth.Revocation: `Principal -> String -> Task ()` (revokeUser / restoreUser).
pub const PRINCIPAL_TO_STRING_TO_TASK_UNIT: TyShape =
    TyShape::Fun(&PRINCIPAL, &TyShape::Fun(&STRING, &TASK_UNIT));
// Auth.Revocation: `Principal -> String -> Int -> Task ()` (revokeSession).
pub const PRINCIPAL_TO_STRING_TO_INT_TO_TASK_UNIT: TyShape = TyShape::Fun(
    &PRINCIPAL,
    &TyShape::Fun(&STRING, &TyShape::Fun(&INT, &TASK_UNIT)),
);
// Auth.Revocation: `String -> Task Bool` (isRevoked).
pub const STRING_TO_TASK_BOOL_REVOKE: TyShape = TyShape::Fun(&STRING, &TASK_BOOL);
// Compression : Bytes -> Task Bytes.
pub const BYTES_TO_TASK_BYTES: TyShape = TyShape::Fun(&BYTES, &TASK_BYTES);
// Trace.
pub const TASK_A_TO_TASK_A_TRACE: TyShape = TyShape::Fun(&TASK_A, &TASK_A);
pub const STRING_TO_TASK_A_TO_TASK_A: TyShape = TyShape::Fun(&STRING, &TASK_A_TO_TASK_A_TRACE);
pub const STRING_TO_STRING_TO_TASK_UNIT_TRACE: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_TASK_UNIT);
// HttpStream.
pub const STREAM_ID_TO_TASK_UNIT: TyShape = TyShape::Fun(&STREAM_ID, &TASK_UNIT);
pub const STRING_TO_TASK_UNIT_LEAF: TyShape = TyShape::Fun(&STRING, &TASK_UNIT);
pub const STREAM_ID_FOR_EACH: TyShape = TyShape::Fun(
    &STREAM_ID,
    &TyShape::Fun(&STRING_TO_TASK_UNIT_LEAF, &TASK_UNIT),
);
pub const A_TO_B_TO_SUB_B: TyShape = TyShape::Fun(&A_TO_B, &SUB_B);
pub const STREAM_ID_CHUNKS: TyShape = TyShape::Fun(&STREAM_ID, &A_TO_B_TO_SUB_B);
// WebSocket client (raw Int handle).
pub const INT_TO_TASK_UNIT_LEAF: TyShape = TyShape::Fun(&INT, &TASK_UNIT);
pub const STRING_TO_TASK_INT_LEAF: TyShape = TyShape::Fun(&STRING, &TASK_INT);
pub const INT_TO_STRING_TO_TASK_UNIT: TyShape = TyShape::Fun(&INT, &STRING_TO_TASK_UNIT);
pub const INT_TO_BYTES_TO_TASK_UNIT: TyShape =
    TyShape::Fun(&INT, &TyShape::Fun(&BYTES, &TASK_UNIT));
pub const WS_CLOSE_WITH_CODE: TyShape = TyShape::Fun(
    &INT,
    &TyShape::Fun(&STRING, &TyShape::Fun(&INT, &TASK_UNIT)),
);
pub const SUB_SUBSCRIBE_WS: TyShape =
    TyShape::Fun(&INT, &TyShape::Fun(&STRING, &TyShape::Fun(&A, &SUB_B)));
// Ipe.Ffi.Js ports. `send : a -> Cmd msg` — payload `a` is the scheme's `A`
// (the sealed crossing value), `msg` is `B` (so `Cmd msg` reuses `CMD_B`).
// `subscribe : Decoder a -> (a -> msg) -> Sub msg` — decoded `a` is `A`,
// `msg` is `B`, reusing `DEC_A` / `A_TO_B` / `SUB_B`. The seal-legality of the concrete
// `a` is not expressible as a `TyShape` bound (it is a structural predicate,
// not a class), so it is enforced separately at lowering
// (`reject_illegal_js_port_seal`), exactly as `CustomElement`'s seal is a
// canon gate rather than a scheme constraint.
pub const JS_SEND: TyShape = TyShape::Fun(&A, &CMD_B);
pub const JS_SUBSCRIBE: TyShape = TyShape::Fun(&DEC_A, &TyShape::Fun(&A_TO_B, &SUB_B));
// `request : a -> Decoder b -> Task b` — correlated one-shot port request.
// Outbound payload `a` = var 0, decoded reply `b` = var 1.
pub const JS_REQUEST: TyShape = TyShape::Fun(&A, &TyShape::Fun(&DEC_B, &TASK_B));
// Ipe.Ffi.Js session-stream primitive. `SessionHandle` is the opaque leaf
// address (nullary). Same seal-legality discipline as the other ports (the
// concrete `openCmd`/`frame`/`sessionCmd`/`closeCmd`/`terminal` are checked
// at lowering, not as a scheme bound).
//   `openSession   : openCmd -> Decoder frame -> Task SessionHandle`
//       openCmd = var 0 (`A`), frame = var 1 (`B`).
//   `sessionFrames : SessionHandle -> (frame -> msg) -> Sub msg`
//       frame = var 0 (`A`), msg = var 1 (`B`).
//   `sendToSession : SessionHandle -> sessionCmd -> Cmd msg`
//       sessionCmd = var 0 (`A`), msg = var 1 (`B`).
//   `closeSession  : SessionHandle -> closeCmd -> Decoder terminal -> Task terminal`
//       closeCmd = var 0 (`A`), terminal = var 1 (`B`).
pub const SESSION_HANDLE: TyShape = TyShape::Con(BuiltinTag::SessionHandle, &[]);
pub const TASK_SESSION_HANDLE: TyShape = TyShape::Con(BuiltinTag::Task, &[SESSION_HANDLE]);
pub const JS_OPEN_SESSION: TyShape = TyShape::Fun(&A, &TyShape::Fun(&DEC_B, &TASK_SESSION_HANDLE));
pub const JS_SESSION_FRAMES: TyShape = TyShape::Fun(
    &SESSION_HANDLE,
    &TyShape::Fun(&DEC_A, &TyShape::Fun(&A_TO_B, &SUB_B)),
);
pub const JS_SEND_TO_SESSION: TyShape = TyShape::Fun(&SESSION_HANDLE, &TyShape::Fun(&A, &CMD_B));
pub const JS_CLOSE_SESSION: TyShape = TyShape::Fun(
    &SESSION_HANDLE,
    &TyShape::Fun(&A, &TyShape::Fun(&DEC_B, &TASK_B)),
);
// Ws server.
pub const WS_ON_CB_TO_CFG: TyShape = TyShape::Fun(
    &TyShape::Fun(&WS_SERVER, &TASK_UNIT),
    &TyShape::Fun(&WS_SERVER_CFG, &WS_SERVER_CFG),
);
pub const WS_ON_MESSAGE: TyShape = TyShape::Fun(
    &TyShape::Fun(&WS_SERVER, &STRING_TO_TASK_UNIT),
    &TyShape::Fun(&WS_SERVER_CFG, &WS_SERVER_CFG),
);
pub const WS_ON_ERROR: TyShape = TyShape::Fun(
    &TyShape::Fun(&WS_SERVER, &TyShape::Fun(&ERROR, &TASK_UNIT)),
    &TyShape::Fun(&WS_SERVER_CFG, &WS_SERVER_CFG),
);
pub const INT_TO_CFG_TO_CFG: TyShape =
    TyShape::Fun(&INT, &TyShape::Fun(&WS_SERVER_CFG, &WS_SERVER_CFG));
pub const LIST_STRING_TO_CFG_TO_CFG: TyShape =
    TyShape::Fun(&LIST_STRING, &TyShape::Fun(&WS_SERVER_CFG, &WS_SERVER_CFG));
pub const WS_SEND_TO_CLIENT: TyShape = TyShape::Fun(&WS_SERVER, &STRING_TO_TASK_UNIT);
pub const WS_SEND_BINARY: TyShape = TyShape::Fun(&WS_SERVER, &TyShape::Fun(&BYTES, &TASK_UNIT));
pub const LIST_WS_SERVER: TyShape = TyShape::Con(BuiltinTag::List, &[WS_SERVER]);
pub const WS_BROADCAST: TyShape = TyShape::Fun(&LIST_WS_SERVER, &STRING_TO_TASK_UNIT);
pub const WS_CLOSE_CLIENT: TyShape = TyShape::Fun(&WS_SERVER, &TASK_UNIT);
// Server (route/cookie only — non-record arms).
pub const STRING_TO_STRING_TO_ROUTE: TyShape =
    TyShape::Fun(&STRING, &TyShape::Fun(&STRING, &SERVER_ROUTE));
// `Server.cookie : String -> String -> Result Error Cookie` (an empty
// name is an `Error`).
pub const RESULT_ERROR_COOKIE: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, SERVER_COOKIE]);
pub const STRING_TO_STRING_TO_RESULT_COOKIE: TyShape =
    TyShape::Fun(&STRING, &TyShape::Fun(&STRING, &RESULT_ERROR_COOKIE));
pub const REQ_TO_STRING: TyShape = TyShape::Fun(&SERVER_REQUEST, &STRING);
pub const REQ_TO_RESULT_STRING: TyShape = TyShape::Fun(&SERVER_REQUEST, &RESULT_ERR_STRING);
pub const REQ_TO_BYTES: TyShape = TyShape::Fun(&SERVER_REQUEST, &BYTES);
pub const STRING_TO_REQ_TO_MAYBE_STRING: TyShape =
    TyShape::Fun(&STRING, &TyShape::Fun(&SERVER_REQUEST, &MAYBE_STRING));
// Jwt builder.
pub const STRING_TO_ALGORITHM: TyShape = TyShape::Fun(&STRING, &ALGORITHM);
pub const STRING_TO_CLAIMS_TO_CLAIMS: TyShape =
    TyShape::Fun(&STRING, &TyShape::Fun(&CLAIMS, &CLAIMS));
pub const INT_TO_CLAIMS_TO_CLAIMS: TyShape = TyShape::Fun(&INT, &TyShape::Fun(&CLAIMS, &CLAIMS));
pub const JWT_WITH_CLAIM: TyShape = TyShape::Fun(
    &STRING,
    &TyShape::Fun(&JSON_VALUE, &TyShape::Fun(&CLAIMS, &CLAIMS)),
);
pub const JWT_ENCODE: TyShape =
    TyShape::Fun(&ALGORITHM, &TyShape::Fun(&CLAIMS, &RESULT_ERR_STRING));
pub const JWT_DECODE: TyShape = TyShape::Fun(
    &ALGORITHM,
    &TyShape::Fun(&INT, &TyShape::Fun(&STRING, &RESULT_ERR_STRING)),
);
// Sql fragment builders.
pub const STRING_TO_SQLFRAGMENT: TyShape = TyShape::Fun(&STRING, &SQLFRAGMENT);
pub const SQLVALUE_TO_SQLFRAGMENT: TyShape = TyShape::Fun(&SQLVALUE, &SQLFRAGMENT);
pub const INT_TO_SQLFRAGMENT: TyShape = TyShape::Fun(&INT, &SQLFRAGMENT);
pub const FLOAT_TO_SQLFRAGMENT: TyShape = TyShape::Fun(&FLOAT, &SQLFRAGMENT);
pub const BOOL_TO_SQLFRAGMENT: TyShape = TyShape::Fun(&BOOL, &SQLFRAGMENT);
pub const SQLFRAGMENT_TO_SQLFRAGMENT: TyShape = TyShape::Fun(&SQLFRAGMENT, &SQLFRAGMENT);
pub const SQLFRAGMENT_BINOP: TyShape = TyShape::Fun(&SQLFRAGMENT, &SQLFRAGMENT_TO_SQLFRAGMENT);
pub const LIST_SQLVALUE: TyShape = TyShape::Con(BuiltinTag::List, &[SQLVALUE]);
pub const SQL_IN_LIST: TyShape =
    TyShape::Fun(&SQLFRAGMENT, &TyShape::Fun(&LIST_SQLVALUE, &SQLFRAGMENT));
pub const SQL_LIKE: TyShape = TyShape::Fun(&SQLFRAGMENT, &TyShape::Fun(&STRING, &SQLFRAGMENT));
// `exists : String -> SqlFragment -> SqlFragment` — table name + inner
// fragment to a correlated-subquery existence test.
pub const SQL_EXISTS: TyShape = TyShape::Fun(&STRING, &TyShape::Fun(&SQLFRAGMENT, &SQLFRAGMENT));
// `maskedColumn : SqlFragment -> String -> SqlFragment` — a predicate
// fragment + a column name to a `CASE WHEN … THEN col ELSE NULL END AS col`
// masking projection term.
pub const SQL_MASKED_COLUMN: TyShape =
    TyShape::Fun(&SQLFRAGMENT, &TyShape::Fun(&STRING, &SQLFRAGMENT));
// Server-side stream (opaque `StreamWriter` handle).
// `emit : String -> StreamWriter -> Task ()`.
pub const SW_TO_TASK_UNIT: TyShape = TyShape::Fun(&STREAM_WRITER, &TASK_UNIT);
pub const STRING_TO_SW_TO_TASK_UNIT: TyShape = TyShape::Fun(&STRING, &SW_TO_TASK_UNIT);
// Db.insertFields / updateFields (opaque `SqlField` / `SqlValue`, no record).
// `insertFields : Db -> String -> List (String, SqlField) -> Task Int`.
pub const TUPLE_STRING_SQLFIELD: TyShape = TyShape::Tuple(&[STRING, SQLFIELD]);
pub const LIST_TUPLE_STRING_SQLFIELD: TyShape =
    TyShape::Con(BuiltinTag::List, &[TUPLE_STRING_SQLFIELD]);
pub const LIST_SQLFIELD_TO_TASK_INT: TyShape = TyShape::Fun(&LIST_TUPLE_STRING_SQLFIELD, &TASK_INT);
pub const STRING_TO_LIST_SQLFIELD_TO_TASK_INT: TyShape =
    TyShape::Fun(&STRING, &LIST_SQLFIELD_TO_TASK_INT);
pub const DB_INSERT_FIELDS: TyShape = TyShape::Fun(&DB, &STRING_TO_LIST_SQLFIELD_TO_TASK_INT);
// `updateFields : Db -> String -> List (String, SqlValue)
//                 -> List (String, SqlField) -> Task Int`.
pub const TUPLE_STRING_SQLVALUE: TyShape = TyShape::Tuple(&[STRING, SQLVALUE]);
pub const LIST_TUPLE_STRING_SQLVALUE: TyShape =
    TyShape::Con(BuiltinTag::List, &[TUPLE_STRING_SQLVALUE]);
pub const LIST_SQLVALUE_TO_LIST_SQLFIELD_TO_TASK_INT: TyShape =
    TyShape::Fun(&LIST_TUPLE_STRING_SQLVALUE, &LIST_SQLFIELD_TO_TASK_INT);
pub const STRING_TO_UPDATE_FIELDS: TyShape =
    TyShape::Fun(&STRING, &LIST_SQLVALUE_TO_LIST_SQLFIELD_TO_TASK_INT);
pub const DB_UPDATE_FIELDS: TyShape = TyShape::Fun(&DB, &STRING_TO_UPDATE_FIELDS);
// `upsertFields : Db -> String -> List String
//                 -> List (String, SqlField) -> Task Int`.
pub const LIST_STRING_TO_LIST_SQLFIELD_TO_TASK_INT: TyShape =
    TyShape::Fun(&LIST_STRING, &LIST_SQLFIELD_TO_TASK_INT);
pub const STRING_TO_UPSERT_FIELDS: TyShape =
    TyShape::Fun(&STRING, &LIST_STRING_TO_LIST_SQLFIELD_TO_TASK_INT);
pub const DB_UPSERT_FIELDS: TyShape = TyShape::Fun(&DB, &STRING_TO_UPSERT_FIELDS);
// Db.exec / query / findWhere / deleteWhere / etc. (opaque Db + Dict rows,
// no record).
// `Db.connect : () -> Task Db`.
pub const TASK_DB: TyShape = TyShape::Con(BuiltinTag::Task, &[DB]);
pub const UNIT_TO_TASK_DB: TyShape = TyShape::Fun(&UNIT, &TASK_DB);
// `Db.open : DbLocation -> Task Db`.
pub const DB_LOCATION_TO_TASK_DB: TyShape = TyShape::Fun(&DB_LOCATION, &TASK_DB);
// `Ipe.Db.Location.file : Int -> Path -> Result Error DbLocation` (modeTag, path).
pub const RESULT_ERR_DB_LOCATION: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, DB_LOCATION]);
pub const PATH_TO_RESULT_ERR_DB_LOCATION: TyShape = TyShape::Fun(&PATH, &RESULT_ERR_DB_LOCATION);
pub const INT_TO_PATH_TO_RESULT_ERR_DB_LOCATION: TyShape =
    TyShape::Fun(&INT, &PATH_TO_RESULT_ERR_DB_LOCATION);
// `Ipe.Db.Location.dsn : Dsn -> DbLocation`.
pub const DSN_TO_DB_LOCATION: TyShape = TyShape::Fun(&DSN, &DB_LOCATION);
// `Db.close : Db -> Task ()`.
pub const DB_TO_TASK_UNIT: TyShape = TyShape::Fun(&DB, &TASK_UNIT);
// `Db.execRaw : Db -> String -> Task Int`.
pub const STRING_TO_TASK_INT_LEAF2: TyShape = TyShape::Fun(&STRING, &TASK_INT);
pub const DB_EXEC_RAW: TyShape = TyShape::Fun(&DB, &STRING_TO_TASK_INT_LEAF2);
// `Db.exec : Db -> String -> List a -> Task Int`.
pub const LIST_A_TO_TASK_INT: TyShape = TyShape::Fun(&LIST_A, &TASK_INT);
pub const STRING_TO_LIST_A_TO_TASK_INT: TyShape = TyShape::Fun(&STRING, &LIST_A_TO_TASK_INT);
pub const DB_EXEC: TyShape = TyShape::Fun(&DB, &STRING_TO_LIST_A_TO_TASK_INT);
// `Db.query : Db -> String -> List a -> Task (List (Dict String (Maybe String)))`.
pub const LIST_ROW: TyShape = TyShape::Con(BuiltinTag::List, &[ROW]);
pub const TASK_LIST_ROW: TyShape = TyShape::Con(BuiltinTag::Task, &[LIST_ROW]);
pub const LIST_A_TO_TASK_LIST_ROW: TyShape = TyShape::Fun(&LIST_A, &TASK_LIST_ROW);
pub const STRING_TO_LIST_A_TO_TASK_LIST_ROW: TyShape =
    TyShape::Fun(&STRING, &LIST_A_TO_TASK_LIST_ROW);
pub const DB_QUERY: TyShape = TyShape::Fun(&DB, &STRING_TO_LIST_A_TO_TASK_LIST_ROW);
// `Db.queryDecode : Db -> String -> List b -> Decoder a -> Task (List a)`.
pub const DEC_A_TO_TASK_LIST_A: TyShape = TyShape::Fun(&DEC_A, &TASK_LIST_A);
pub const LIST_B_TO_DEC_A_TO_TASK_LIST_A: TyShape = TyShape::Fun(&LIST_B, &DEC_A_TO_TASK_LIST_A);
pub const STRING_TO_QUERY_DECODE: TyShape = TyShape::Fun(&STRING, &LIST_B_TO_DEC_A_TO_TASK_LIST_A);
pub const DB_QUERY_DECODE: TyShape = TyShape::Fun(&DB, &STRING_TO_QUERY_DECODE);
// `Db.findWhereMasked : Db -> String -> List SqlFragment -> SqlFragment
//                        -> Decoder a -> Task (List a)`. The projection
// fragment list is the masked/unmasked SELECT terms; the trailing
// `SqlFragment` is the WHERE; the `Decoder a` reads each NULL-preserving
// row back to the store's row type.
pub const LIST_SQLFRAGMENT: TyShape = TyShape::Con(BuiltinTag::List, &[SQLFRAGMENT]);
pub const DEC_A_TO_TASK_LIST_A_MASKED: TyShape = TyShape::Fun(&DEC_A, &TASK_LIST_A);
pub const SQLFRAGMENT_TO_DEC_A_TO_FIND_MASKED: TyShape =
    TyShape::Fun(&SQLFRAGMENT, &DEC_A_TO_TASK_LIST_A_MASKED);
pub const LIST_SQLFRAGMENT_TO_FIND_MASKED: TyShape =
    TyShape::Fun(&LIST_SQLFRAGMENT, &SQLFRAGMENT_TO_DEC_A_TO_FIND_MASKED);
pub const STRING_TO_FIND_MASKED: TyShape = TyShape::Fun(&STRING, &LIST_SQLFRAGMENT_TO_FIND_MASKED);
pub const DB_FIND_WHERE_MASKED: TyShape = TyShape::Fun(&DB, &STRING_TO_FIND_MASKED);
// `Db.insertRow : Db -> String -> Dict String String -> Task Int`.
pub const DICT_SS_TO_TASK_INT: TyShape = TyShape::Fun(&DICT_STRING_STRING, &TASK_INT);
pub const STRING_TO_DICT_SS_TO_TASK_INT: TyShape = TyShape::Fun(&STRING, &DICT_SS_TO_TASK_INT);
pub const DB_INSERT_ROW: TyShape = TyShape::Fun(&DB, &STRING_TO_DICT_SS_TO_TASK_INT);
// `Db.getById : Db -> String -> String -> Task (Maybe (Dict String (Maybe String)))`.
pub const MAYBE_ROW: TyShape = TyShape::Con(BuiltinTag::Maybe, &[ROW]);
pub const TASK_MAYBE_ROW: TyShape = TyShape::Con(BuiltinTag::Task, &[MAYBE_ROW]);
pub const STRING_TO_TASK_MAYBE_ROW: TyShape = TyShape::Fun(&STRING, &TASK_MAYBE_ROW);
pub const STRING_TO_STRING_TO_TASK_MAYBE_ROW: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_TASK_MAYBE_ROW);
pub const DB_GET_BY_ID: TyShape = TyShape::Fun(&DB, &STRING_TO_STRING_TO_TASK_MAYBE_ROW);
// `Db.updateById : Db -> String -> String -> Dict String String -> Task Int`.
pub const STRING_TO_DICT_SS_TO_TASK_INT_2: TyShape = TyShape::Fun(&STRING, &DICT_SS_TO_TASK_INT);
pub const STRING_TO_UPDATE_BY_ID: TyShape = TyShape::Fun(&STRING, &STRING_TO_DICT_SS_TO_TASK_INT_2);
pub const DB_UPDATE_BY_ID: TyShape = TyShape::Fun(&DB, &STRING_TO_UPDATE_BY_ID);
// `Db.deleteById : Db -> String -> String -> Task Int`.
pub const STRING_TO_TASK_INT_2: TyShape = TyShape::Fun(&STRING, &TASK_INT);
pub const STRING_TO_STRING_TO_TASK_INT: TyShape = TyShape::Fun(&STRING, &STRING_TO_TASK_INT_2);
pub const DB_DELETE_BY_ID: TyShape = TyShape::Fun(&DB, &STRING_TO_STRING_TO_TASK_INT);
// `Db.findOneByField : Db -> String -> String -> String
//                      -> Task (Maybe (Dict String (Maybe String)))`.
pub const STRING_TO_STRING_TO_TASK_MAYBE_ROW_2: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_TASK_MAYBE_ROW);
pub const STRING_TO_FIND_ONE: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_STRING_TO_TASK_MAYBE_ROW_2);
pub const DB_FIND_ONE_BY_FIELD: TyShape = TyShape::Fun(&DB, &STRING_TO_FIND_ONE);
// `Db.findManyByField : Db -> String -> String -> String
//                       -> Task (List (Dict String (Maybe String)))`.
pub const STRING_TO_TASK_LIST_ROW: TyShape = TyShape::Fun(&STRING, &TASK_LIST_ROW);
pub const STRING_TO_STRING_TO_TASK_LIST_ROW: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_TASK_LIST_ROW);
pub const STRING_TO_FIND_MANY: TyShape = TyShape::Fun(&STRING, &STRING_TO_STRING_TO_TASK_LIST_ROW);
pub const DB_FIND_MANY_BY_FIELD: TyShape = TyShape::Fun(&DB, &STRING_TO_FIND_MANY);
// `Db.findByConditions : Db -> String -> Dict String String
//                        -> Task (List (Dict String (Maybe String)))`.
pub const DICT_SS_TO_TASK_LIST_ROW: TyShape = TyShape::Fun(&DICT_STRING_STRING, &TASK_LIST_ROW);
pub const STRING_TO_FIND_BY_COND: TyShape = TyShape::Fun(&STRING, &DICT_SS_TO_TASK_LIST_ROW);
pub const DB_FIND_BY_CONDITIONS: TyShape = TyShape::Fun(&DB, &STRING_TO_FIND_BY_COND);
// `Db.findWhere : Db -> String -> SqlFragment
//                 -> Task (List (Dict String (Maybe String)))`.
pub const SQLFRAGMENT_TO_TASK_LIST_ROW: TyShape = TyShape::Fun(&SQLFRAGMENT, &TASK_LIST_ROW);
pub const STRING_TO_FIND_WHERE: TyShape = TyShape::Fun(&STRING, &SQLFRAGMENT_TO_TASK_LIST_ROW);
pub const DB_FIND_WHERE: TyShape = TyShape::Fun(&DB, &STRING_TO_FIND_WHERE);
// `Db.findJoin : Db -> String -> String -> List String -> String
//                -> String -> List String -> SqlFragment
//                -> Task (List (Dict String (Maybe String), Dict String (Maybe String)))`.
pub const TUPLE_ROW_ROW: TyShape = TyShape::Tuple(&[ROW, ROW]);
pub const LIST_TUPLE_ROW_ROW: TyShape = TyShape::Con(BuiltinTag::List, &[TUPLE_ROW_ROW]);
pub const TASK_LIST_TUPLE_ROW_ROW: TyShape = TyShape::Con(BuiltinTag::Task, &[LIST_TUPLE_ROW_ROW]);
pub const SQLFRAGMENT_TO_FIND_JOIN: TyShape = TyShape::Fun(&SQLFRAGMENT, &TASK_LIST_TUPLE_ROW_ROW);
pub const LIST_STRING_TO_FIND_JOIN: TyShape = TyShape::Fun(&LIST_STRING, &SQLFRAGMENT_TO_FIND_JOIN);
pub const STRING_TO_LIST_STRING_TO_FIND_JOIN: TyShape =
    TyShape::Fun(&STRING, &LIST_STRING_TO_FIND_JOIN);
pub const STRING_2_TO_FIND_JOIN: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_LIST_STRING_TO_FIND_JOIN);
pub const LIST_STRING_2_TO_FIND_JOIN: TyShape = TyShape::Fun(&LIST_STRING, &STRING_2_TO_FIND_JOIN);
pub const STRING_3_TO_FIND_JOIN: TyShape = TyShape::Fun(&STRING, &LIST_STRING_2_TO_FIND_JOIN);
pub const STRING_4_TO_FIND_JOIN: TyShape = TyShape::Fun(&STRING, &STRING_3_TO_FIND_JOIN);
pub const DB_FIND_JOIN: TyShape = TyShape::Fun(&DB, &STRING_4_TO_FIND_JOIN);
// `Db.findProjection : Db -> String -> String -> String -> String
//                      -> SqlFragment -> List ProjectionTerm -> List a
//                      -> Task (List (Dict String (Maybe String)))`.
// `List a` (= `LIST_A`) is the `extraBinds` parameter — `Store.literal`
// bind values, schemed polymorphically so a concrete `SqlValue` element unifies.
pub const PROJECTION_TERM: TyShape = TyShape::Con(BuiltinTag::ProjectionTerm, &[]);
pub const LIST_PROJECTION_TERM: TyShape = TyShape::Con(BuiltinTag::List, &[PROJECTION_TERM]);
pub const LIST_A_TO_FIND_PROJECTION: TyShape = TyShape::Fun(&LIST_A, &TASK_LIST_ROW);
pub const LIST_PT_TO_FIND_PROJECTION: TyShape =
    TyShape::Fun(&LIST_PROJECTION_TERM, &LIST_A_TO_FIND_PROJECTION);
pub const SQLFRAGMENT_TO_FIND_PROJECTION: TyShape =
    TyShape::Fun(&SQLFRAGMENT, &LIST_PT_TO_FIND_PROJECTION);
pub const STRING_TO_FIND_PROJECTION: TyShape =
    TyShape::Fun(&STRING, &SQLFRAGMENT_TO_FIND_PROJECTION);
pub const STRING_2_TO_FIND_PROJECTION: TyShape = TyShape::Fun(&STRING, &STRING_TO_FIND_PROJECTION);
pub const STRING_3_TO_FIND_PROJECTION: TyShape =
    TyShape::Fun(&STRING, &STRING_2_TO_FIND_PROJECTION);
pub const STRING_4_TO_FIND_PROJECTION: TyShape =
    TyShape::Fun(&STRING, &STRING_3_TO_FIND_PROJECTION);
pub const DB_FIND_PROJECTION: TyShape = TyShape::Fun(&DB, &STRING_4_TO_FIND_PROJECTION);
// `Db.findJoinOrdered : Db -> String -> String -> List String -> String
//                       -> String -> List String -> SqlFragment
//                       -> String -> String -> Bool
//                       -> Task (List (Dict String (Maybe String), Dict String (Maybe String)))`.
// Identical to `DB_FIND_JOIN` plus 3 trailing args: orderAlias, orderCol, Bool.
pub const BOOL_TO_FIND_JOIN_ORDERED: TyShape = TyShape::Fun(&BOOL, &TASK_LIST_TUPLE_ROW_ROW);
pub const STRING_TO_BOOL_TO_FIND_JOIN_ORDERED: TyShape =
    TyShape::Fun(&STRING, &BOOL_TO_FIND_JOIN_ORDERED);
pub const STRING_2_ORDER_TO_FIND_JOIN: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_BOOL_TO_FIND_JOIN_ORDERED);
pub const SQLFRAGMENT_TO_FIND_JOIN_ORD: TyShape =
    TyShape::Fun(&SQLFRAGMENT, &STRING_2_ORDER_TO_FIND_JOIN);
pub const LIST_STRING_TO_FIND_JOIN_ORD: TyShape =
    TyShape::Fun(&LIST_STRING, &SQLFRAGMENT_TO_FIND_JOIN_ORD);
pub const STR_TO_LS_TO_FIND_JOIN_ORD: TyShape =
    TyShape::Fun(&STRING, &LIST_STRING_TO_FIND_JOIN_ORD);
pub const STR2_TO_FIND_JOIN_ORD: TyShape = TyShape::Fun(&STRING, &STR_TO_LS_TO_FIND_JOIN_ORD);
pub const LS_STR2_TO_FIND_JOIN_ORD: TyShape = TyShape::Fun(&LIST_STRING, &STR2_TO_FIND_JOIN_ORD);
pub const STR3_TO_FIND_JOIN_ORD: TyShape = TyShape::Fun(&STRING, &LS_STR2_TO_FIND_JOIN_ORD);
pub const STR4_TO_FIND_JOIN_ORD: TyShape = TyShape::Fun(&STRING, &STR3_TO_FIND_JOIN_ORD);
pub const DB_FIND_JOIN_ORDERED: TyShape = TyShape::Fun(&DB, &STR4_TO_FIND_JOIN_ORD);
// `Db.findProjectionOrdered : Db -> String -> String -> String -> String
//                             -> SqlFragment -> List ProjectionTerm -> List a
//                             -> String -> String -> Bool
//                             -> Task (List (Dict String (Maybe String)))`.
// `List a` is `extraBinds` (same as in `DB_FIND_PROJECTION`).
// Three trailing args after `extraBinds`: orderAlias, orderCol, Bool.
pub const BOOL_TO_FIND_PROJ_ORD: TyShape = TyShape::Fun(&BOOL, &TASK_LIST_ROW);
pub const STRING_TO_BOOL_TO_FIND_PROJ_ORD: TyShape = TyShape::Fun(&STRING, &BOOL_TO_FIND_PROJ_ORD);
pub const STRING_2_ORDER_TO_FIND_PROJ: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_BOOL_TO_FIND_PROJ_ORD);
pub const LIST_A_TO_FIND_PROJ_ORD: TyShape = TyShape::Fun(&LIST_A, &STRING_2_ORDER_TO_FIND_PROJ);
pub const LIST_PT_TO_FIND_PROJ_ORD: TyShape =
    TyShape::Fun(&LIST_PROJECTION_TERM, &LIST_A_TO_FIND_PROJ_ORD);
pub const SQLFRAGMENT_TO_FIND_PROJ_ORD: TyShape =
    TyShape::Fun(&SQLFRAGMENT, &LIST_PT_TO_FIND_PROJ_ORD);
pub const STR_TO_FIND_PROJ_ORD: TyShape = TyShape::Fun(&STRING, &SQLFRAGMENT_TO_FIND_PROJ_ORD);
pub const STR2_TO_FIND_PROJ_ORD: TyShape = TyShape::Fun(&STRING, &STR_TO_FIND_PROJ_ORD);
pub const STR3_TO_FIND_PROJ_ORD: TyShape = TyShape::Fun(&STRING, &STR2_TO_FIND_PROJ_ORD);
pub const STR4_TO_FIND_PROJ_ORD: TyShape = TyShape::Fun(&STRING, &STR3_TO_FIND_PROJ_ORD);
pub const DB_FIND_PROJECTION_ORDERED: TyShape = TyShape::Fun(&DB, &STR4_TO_FIND_PROJ_ORD);
// `Db.deleteWhere : Db -> String -> SqlFragment -> Task Int`.
pub const SQLFRAGMENT_TO_TASK_INT: TyShape = TyShape::Fun(&SQLFRAGMENT, &TASK_INT);
pub const STRING_TO_DELETE_WHERE: TyShape = TyShape::Fun(&STRING, &SQLFRAGMENT_TO_TASK_INT);
pub const DB_DELETE_WHERE: TyShape = TyShape::Fun(&DB, &STRING_TO_DELETE_WHERE);
// `Db.updateWhere : Db -> String -> List (String, SqlField) -> SqlFragment
//                   -> Task Int`.
pub const LIST_SQLFIELD_TO_UPDATE_WHERE: TyShape =
    TyShape::Fun(&LIST_TUPLE_STRING_SQLFIELD, &SQLFRAGMENT_TO_TASK_INT);
pub const STRING_TO_UPDATE_WHERE: TyShape = TyShape::Fun(&STRING, &LIST_SQLFIELD_TO_UPDATE_WHERE);
pub const DB_UPDATE_WHERE: TyShape = TyShape::Fun(&DB, &STRING_TO_UPDATE_WHERE);
// `Db_updateWhereChecked : Db -> String -> List (String, SqlField)
//                          -> SqlFragment -> SqlFragment -> Task Int`.
pub const SQLFRAGMENT_TO_SQLFRAGMENT_TO_TASK_INT: TyShape =
    TyShape::Fun(&SQLFRAGMENT, &SQLFRAGMENT_TO_TASK_INT);
pub const LIST_SQLFIELD_TO_UPDATE_WHERE_CHECKED: TyShape = TyShape::Fun(
    &LIST_TUPLE_STRING_SQLFIELD,
    &SQLFRAGMENT_TO_SQLFRAGMENT_TO_TASK_INT,
);
pub const STRING_TO_UPDATE_WHERE_CHECKED: TyShape =
    TyShape::Fun(&STRING, &LIST_SQLFIELD_TO_UPDATE_WHERE_CHECKED);
pub const DB_UPDATE_WHERE_CHECKED: TyShape = TyShape::Fun(&DB, &STRING_TO_UPDATE_WHERE_CHECKED);
// `Db.insertFieldsReturning : Db -> String -> List (String, SqlField)
//                             -> String -> Decoder a -> Task (List a)`.
pub const DEC_A_TO_TASK_LIST_A_2: TyShape = TyShape::Fun(&DEC_A, &TASK_LIST_A);
pub const STRING_TO_DEC_A_TO_TASK_LIST_A: TyShape = TyShape::Fun(&STRING, &DEC_A_TO_TASK_LIST_A_2);
pub const LIST_SQLFIELD_TO_RETURNING: TyShape =
    TyShape::Fun(&LIST_TUPLE_STRING_SQLFIELD, &STRING_TO_DEC_A_TO_TASK_LIST_A);
pub const STRING_TO_INSERT_RETURNING: TyShape = TyShape::Fun(&STRING, &LIST_SQLFIELD_TO_RETURNING);
pub const DB_INSERT_FIELDS_RETURNING: TyShape = TyShape::Fun(&DB, &STRING_TO_INSERT_RETURNING);
// `Db.withTransaction : Db -> (Db -> Task a) -> Task a`.
pub const DB_TO_TASK_A: TyShape = TyShape::Fun(&DB, &TASK_A);
pub const DB_TO_TASK_A_TO_TASK_A: TyShape = TyShape::Fun(&DB_TO_TASK_A, &TASK_A);
pub const DB_WITH_TRANSACTION: TyShape = TyShape::Fun(&DB, &DB_TO_TASK_A_TO_TASK_A);

// Encoding decoders / Env / HttpMethod.
pub const HTTP_METHOD_TO_STRING: TyShape = TyShape::Fun(&HTTP_METHOD, &STRING);
pub const MAYBE_HTTP_METHOD: TyShape = TyShape::Con(BuiltinTag::Maybe, &[HTTP_METHOD]);
pub const STRING_TO_MAYBE_HTTP_METHOD: TyShape = TyShape::Fun(&STRING, &MAYBE_HTTP_METHOD);
pub const STRING_TO_MAYBE_STRING_ENV: TyShape = TyShape::Fun(&STRING, &MAYBE_STRING);

// ── Ipe.Ui / Ipe.Html / style constructor leaves. ──
// The message-parametric constructors carry the scheme's first variable
// `msg` (`A` = `Var(0)`). `HTML_ATTR_A` is the module-qualified
// `Ipe.Html.Attribute msg` (its interpreted `Con` carries the `Html`
// module path — see `builtin_con_module`); `UI_ATTR_A` is the bare
// `Ipe.Ui.Attribute msg`. `LENGTH` / `COLOR` / `DESCRIPTION` /
// `PSEUDO_CLASS` are nullary value types.
pub const UI_ATTR_A: TyShape = TyShape::Con(BuiltinTag::UiAttribute, &[A]);
pub const HTML_ATTR_A: TyShape = TyShape::Con(BuiltinTag::HtmlAttribute, &[A]);
// Every DOM combinator yields `View Web msg` (SSOT): the engine tag
// reuses `Program`'s Web shape tag, so `Element msg` and `View Web msg`
// are one type. `A` = `Var(0)` = msg.
pub const UI_ELEM_A: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_WEB, A]);
pub const HTML_A: TyShape = TyShape::Con(BuiltinTag::Html, &[A]);
pub const LENGTH: TyShape = TyShape::Con(BuiltinTag::UiLength, &[]);
pub const COLOR: TyShape = TyShape::Con(BuiltinTag::UiColor, &[]);
pub const DESCRIPTION: TyShape = TyShape::Con(BuiltinTag::UiDescription, &[]);
pub const PSEUDO_CLASS: TyShape = TyShape::Con(BuiltinTag::UiPseudoClass, &[]);
pub const LABEL_A: TyShape = TyShape::Con(BuiltinTag::InputLabel, &[A]);
pub const PLACEHOLDER_A: TyShape = TyShape::Con(BuiltinTag::InputPlaceholder, &[A]);
pub const RADIO_OPTION_A: TyShape = TyShape::Con(BuiltinTag::InputRadioOption, &[A]);
// `List (Attribute msg)` / `List (Element msg)` / `List (Html msg)` /
// `List (Html.Attribute msg)` slots.
pub const LIST_UI_ATTR_A: TyShape = TyShape::Con(BuiltinTag::List, &[UI_ATTR_A]);
pub const LIST_UI_ELEM_A: TyShape = TyShape::Con(BuiltinTag::List, &[UI_ELEM_A]);
pub const LIST_HTML_A: TyShape = TyShape::Con(BuiltinTag::List, &[HTML_A]);
pub const LIST_HTML_ATTR_A: TyShape = TyShape::Con(BuiltinTag::List, &[HTML_ATTR_A]);
// `Screen msg` (var(0) = msg), and derived forms for `Ipe.Ui.Tui`
// builders. The internal `Cells` tag is the exposed `Screen` type.
pub const CELLS_A: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_TUI, A]);
pub const LIST_CELLS_A: TyShape = TyShape::Con(BuiltinTag::List, &[CELLS_A]);
// The cell-native attribute type `Ipe.Ui.Tui.Attribute msg` and its
// list slot — DISTINCT from the DOM `UI_ATTR_A`, so a `Screen` builder
// rejects a DOM attribute at type-check (make-invalid-states-unrepresentable).
pub const TUI_ATTR_A: TyShape = TyShape::Con(BuiltinTag::TuiAttr, &[A]);
pub const LIST_TUI_ATTR_A: TyShape = TyShape::Con(BuiltinTag::List, &[TUI_ATTR_A]);
// `String -> Screen msg`
pub const STRING_TO_CELLS_A: TyShape = TyShape::Fun(&STRING, &CELLS_A);
// `List (Attribute msg) -> Screen msg -> Screen msg` (el)
pub const CELLS_A_TO_CELLS_A: TyShape = TyShape::Fun(&CELLS_A, &CELLS_A);
pub const CELLS_EL: TyShape = TyShape::Fun(&LIST_TUI_ATTR_A, &CELLS_A_TO_CELLS_A);
// `List (Attribute msg) -> List (Screen msg) -> Screen msg` (row / column)
pub const LIST_CELLS_A_TO_CELLS_A: TyShape = TyShape::Fun(&LIST_CELLS_A, &CELLS_A);
pub const CELLS_CONTAINER: TyShape = TyShape::Fun(&LIST_TUI_ATTR_A, &LIST_CELLS_A_TO_CELLS_A);
// `List (List Char) -> Screen msg` (cells)
pub const LIST_LIST_CHAR_TO_CELLS_A: TyShape = TyShape::Fun(&LIST_LIST_CHAR, &CELLS_A);
// Cell-native attribute builders.
pub const INT_TO_TUI_ATTR_A: TyShape = TyShape::Fun(&INT, &TUI_ATTR_A);
// ── Ipe.Color kernel scheme shapes (the unified `Color` value type). ──
// Reuses the existing `COLOR` const (`BuiltinTag::UiColor` and
// `BuiltinTag::Color` share the one runtime `color::Color` carrier).
pub const INT_TO_INT_TO_INT_TO_COLOR: TyShape =
    TyShape::Fun(&INT, &TyShape::Fun(&INT, &TyShape::Fun(&INT, &COLOR)));
pub const INT_TO_INT_TO_INT_TO_FLOAT_TO_COLOR: TyShape = TyShape::Fun(
    &INT,
    &TyShape::Fun(&INT, &TyShape::Fun(&INT, &TyShape::Fun(&FLOAT, &COLOR))),
);
pub const FLOAT_TO_FLOAT_TO_FLOAT_TO_COLOR: TyShape =
    TyShape::Fun(&FLOAT, &TyShape::Fun(&FLOAT, &TyShape::Fun(&FLOAT, &COLOR)));
pub const FLOAT_TO_FLOAT_TO_FLOAT_TO_FLOAT_TO_COLOR: TyShape = TyShape::Fun(
    &FLOAT,
    &TyShape::Fun(&FLOAT, &TyShape::Fun(&FLOAT, &TyShape::Fun(&FLOAT, &COLOR))),
);
pub const COLOR_TO_FLOAT: TyShape = TyShape::Fun(&COLOR, &FLOAT);
pub const COLOR_TO_COLOR: TyShape = TyShape::Fun(&COLOR, &COLOR);
pub const COLOR_TO_COLOR_TO_COLOR: TyShape = TyShape::Fun(&COLOR, &COLOR_TO_COLOR);
pub const FLOAT_TO_COLOR_TO_COLOR: TyShape = TyShape::Fun(&FLOAT, &COLOR_TO_COLOR);
pub const FLOAT_TO_COLOR_TO_COLOR_TO_COLOR: TyShape =
    TyShape::Fun(&FLOAT, &COLOR_TO_COLOR_TO_COLOR);
// ── Ipe.Color a11y / profile / parse companion-type scheme shapes. ──
// The opaque companion carriers (`ColorError` / `TermProfile` /
// `AnsiColor` / `WcagLevel` / `TextSize` / `Deficiency`), each a nullary
// `Con` over its dedicated `BuiltinTag`, and the kernel arrows over them.
pub const COLOR_ERROR: TyShape = TyShape::Con(BuiltinTag::ColorError, &[]);
pub const TERM_PROFILE: TyShape = TyShape::Con(BuiltinTag::TermProfile, &[]);
pub const ANSI_COLOR: TyShape = TyShape::Con(BuiltinTag::AnsiColor, &[]);
pub const WCAG_LEVEL: TyShape = TyShape::Con(BuiltinTag::WcagLevel, &[]);
pub const TEXT_SIZE: TyShape = TyShape::Con(BuiltinTag::TextSize, &[]);
pub const DEFICIENCY: TyShape = TyShape::Con(BuiltinTag::Deficiency, &[]);
// `String -> Result ColorError Color` (fromHex / fromName).
pub const RESULT_COLOR_ERROR_COLOR: TyShape =
    TyShape::Con(BuiltinTag::Result, &[COLOR_ERROR, COLOR]);
pub const STRING_TO_RESULT_COLOR_ERROR_COLOR: TyShape =
    TyShape::Fun(&STRING, &RESULT_COLOR_ERROR_COLOR);
// `TermProfile -> Color -> AnsiColor` (toAnsi).
pub const TERM_PROFILE_TO_COLOR_TO_ANSI: TyShape =
    TyShape::Fun(&TERM_PROFILE, &TyShape::Fun(&COLOR, &ANSI_COLOR));
// `Color -> Color -> Float` (contrastRatio).
pub const COLOR_TO_COLOR_TO_FLOAT: TyShape = TyShape::Fun(&COLOR, &COLOR_TO_FLOAT);
// `WcagLevel -> TextSize -> Color -> Color -> Bool` (meetsWcag).
pub const WCAG_LEVEL_TO_TEXT_SIZE_TO_COLOR_TO_COLOR_TO_BOOL: TyShape = TyShape::Fun(
    &WCAG_LEVEL,
    &TyShape::Fun(
        &TEXT_SIZE,
        &TyShape::Fun(&COLOR, &TyShape::Fun(&COLOR, &BOOL)),
    ),
);
// `Color -> List Color -> Color` (maximumContrast).
pub const LIST_COLOR: TyShape = TyShape::Con(BuiltinTag::List, &[COLOR]);
pub const COLOR_TO_LIST_COLOR_TO_COLOR: TyShape =
    TyShape::Fun(&COLOR, &TyShape::Fun(&LIST_COLOR, &COLOR));
// `Deficiency -> Color -> Color` (simulate).
pub const DEFICIENCY_TO_COLOR_TO_COLOR: TyShape = TyShape::Fun(&DEFICIENCY, &COLOR_TO_COLOR);
pub const COLOR_TO_TUI_ATTR_A: TyShape = TyShape::Fun(&ANSI_COLOR, &TUI_ATTR_A);
// `Lines msg` (var(0) = msg) and the Cli line-native attribute type and
// list slots — DISTINCT from both DOM `UI_ATTR_A` and cell `TUI_ATTR_A`.
pub const LINES_A: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_CLI, A]);
pub const LIST_LINES_A: TyShape = TyShape::Con(BuiltinTag::List, &[LINES_A]);
pub const CLI_ATTR_A: TyShape = TyShape::Con(BuiltinTag::CliAttr, &[A]);
pub const LIST_CLI_ATTR_A: TyShape = TyShape::Con(BuiltinTag::List, &[CLI_ATTR_A]);
// `String -> Lines msg` (text)
pub const STRING_TO_LINES_A: TyShape = TyShape::Fun(&STRING, &LINES_A);
// `List (Attribute msg) -> String -> Lines msg` (line)
pub const STRING_TO_LINES_A_INNER: TyShape = TyShape::Fun(&STRING, &LINES_A);
pub const CLI_LINE: TyShape = TyShape::Fun(&LIST_CLI_ATTR_A, &STRING_TO_LINES_A_INNER);
// `List (Lines msg) -> Lines msg` (lines)
pub const LIST_LINES_A_TO_LINES_A: TyShape = TyShape::Fun(&LIST_LINES_A, &LINES_A);
// Line-native colour attribute builders.
pub const COLOR_TO_CLI_ATTR_A: TyShape = TyShape::Fun(&ANSI_COLOR, &CLI_ATTR_A);
// Terminal palette constructors — build the shared `AnsiColor` carrier.
pub const INT_TO_INT_TO_INT_TO_ANSI_COLOR: TyShape =
    TyShape::Fun(&INT, &TyShape::Fun(&INT, &TyShape::Fun(&INT, &ANSI_COLOR)));
pub const INT_TO_INT_TO_INT_TO_FLOAT_TO_ANSI_COLOR: TyShape = TyShape::Fun(
    &INT,
    &TyShape::Fun(
        &INT,
        &TyShape::Fun(&INT, &TyShape::Fun(&FLOAT, &ANSI_COLOR)),
    ),
);

// ── Ipe.Ui element / layout arrows. ──
// `layout : List (Attribute msg) -> Element msg -> Html msg`.
pub const UI_ELEM_A_TO_HTML_A: TyShape = TyShape::Fun(&UI_ELEM_A, &HTML_A);
pub const UI_LAYOUT: TyShape = TyShape::Fun(&LIST_UI_ATTR_A, &UI_ELEM_A_TO_HTML_A);
pub const UI_ELEM_A_TO_UI_ELEM_A: TyShape = TyShape::Fun(&UI_ELEM_A, &UI_ELEM_A);
// `column / row / … : List (Attribute msg) -> List (Element msg) -> Element msg`.
pub const LIST_UI_ELEM_A_TO_UI_ELEM_A: TyShape = TyShape::Fun(&LIST_UI_ELEM_A, &UI_ELEM_A);
pub const UI_CONTAINER: TyShape = TyShape::Fun(&LIST_UI_ATTR_A, &LIST_UI_ELEM_A_TO_UI_ELEM_A);
// `node : Description -> List (Attribute msg) -> List (Element msg) -> Element msg`.
pub const UI_NODE: TyShape = TyShape::Fun(&DESCRIPTION, &UI_CONTAINER);
// `taggedNode : String -> Description -> List (Attribute msg) -> List (Element msg) -> Element msg`.
pub const UI_TAGGED_NODE: TyShape = TyShape::Fun(&STRING, &UI_NODE);
// `widget : CustomElement down up -> down -> (up -> msg) -> Element msg`.
// `msg` is the scheme's first variable `A` (so `Element msg` reuses the
// shared `UI_ELEM_A`); `down` = `B`, `up` = `C`. The `CustomElement down up`
// handle is the opaque JS-widget boundary; the up-callback maps a decoded
// typed event into the app's `msg`.
pub const CUSTOM_ELEMENT_B_C: TyShape = TyShape::Con(BuiltinTag::CustomElement, &[B, C]);
pub const C_TO_A: TyShape = TyShape::Fun(&C, &A);
pub const C_TO_A_TO_UI_ELEM_A: TyShape = TyShape::Fun(&C_TO_A, &UI_ELEM_A);
pub const B_TO_C_TO_A_TO_UI_ELEM_A: TyShape = TyShape::Fun(&B, &C_TO_A_TO_UI_ELEM_A);
pub const UI_WIDGET: TyShape = TyShape::Fun(&CUSTOM_ELEMENT_B_C, &B_TO_C_TO_A_TO_UI_ELEM_A);
// `above / below / … : Element msg -> Attribute msg`.
pub const UI_ELEM_A_TO_UI_ATTR_A: TyShape = TyShape::Fun(&UI_ELEM_A, &UI_ATTR_A);
// `onClick / … : msg -> Attribute msg`.
pub const A_TO_UI_ATTR_A: TyShape = TyShape::Fun(&A, &UI_ATTR_A);
// `onInput / … : (String -> msg) -> Attribute msg` (reuses `STRING_TO_A`).
pub const STRING_TO_A_TO_UI_ATTR_A: TyShape = TyShape::Fun(&STRING_TO_A, &UI_ATTR_A);
// `onBool : (Bool -> msg) -> Attribute msg`.
pub const BOOL_TO_A: TyShape = TyShape::Fun(&BOOL, &A);
pub const BOOL_TO_A_TO_UI_ATTR_A: TyShape = TyShape::Fun(&BOOL_TO_A, &UI_ATTR_A);
// `onSubmit : (formData -> msg) -> Attribute msg`, form-data var `B`
// (reuses `B_TO_A`).
pub const B_TO_A_TO_UI_ATTR_A: TyShape = TyShape::Fun(&B_TO_A, &UI_ATTR_A);
// `text : String -> Element msg`; `html : Html msg -> Element msg`.
pub const STRING_TO_UI_ELEM_A: TyShape = TyShape::Fun(&STRING, &UI_ELEM_A);
pub const HTML_A_TO_UI_ELEM_A: TyShape = TyShape::Fun(&HTML_A, &UI_ELEM_A);
// `cells : List (List Char) -> Element msg` (reuses `LIST_CHAR`).
pub const LIST_LIST_CHAR: TyShape = TyShape::Con(BuiltinTag::List, &[LIST_CHAR]);
pub const LIST_LIST_CHAR_TO_UI_ELEM_A: TyShape = TyShape::Fun(&LIST_LIST_CHAR, &UI_ELEM_A);

// ── Attribute builders by argument shape. ──
pub const INT_TO_UI_ATTR_A: TyShape = TyShape::Fun(&INT, &UI_ATTR_A);
pub const FLOAT_TO_UI_ATTR_A: TyShape = TyShape::Fun(&FLOAT, &UI_ATTR_A);
pub const LENGTH_TO_UI_ATTR_A: TyShape = TyShape::Fun(&LENGTH, &UI_ATTR_A);
pub const COLOR_TO_UI_ATTR_A: TyShape = TyShape::Fun(&COLOR, &UI_ATTR_A);
pub const STRING_TO_UI_ATTR_A: TyShape = TyShape::Fun(&STRING, &UI_ATTR_A);
// `paddingXY / aspectRatioWH : Int -> Int -> Attribute msg`.
pub const INT_TO_INT_TO_UI_ATTR_A: TyShape = TyShape::Fun(&INT, &INT_TO_UI_ATTR_A);
// `htmlAttribute / style / gridTracks : String -> String -> Attribute msg`.
pub const STRING_TO_UI_ATTR_A_INNER: TyShape = TyShape::Fun(&STRING, &UI_ATTR_A);
pub const STRING_TO_STRING_TO_UI_ATTR_A: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_UI_ATTR_A_INNER);
// `transition : String -> Bool -> Attribute msg`.
pub const BOOL_TO_UI_ATTR_A: TyShape = TyShape::Fun(&BOOL, &UI_ATTR_A);
pub const STRING_TO_BOOL_TO_UI_ATTR_A: TyShape = TyShape::Fun(&STRING, &BOOL_TO_UI_ATTR_A);
// `animate : String -> String -> String -> Bool -> Attribute msg`.
pub const STRING_TO_STRING_TO_BOOL_TO_UI_ATTR_A: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_BOOL_TO_UI_ATTR_A);
pub const UI_ANIMATE_RAW: TyShape = TyShape::Fun(&STRING, &STRING_TO_STRING_TO_BOOL_TO_UI_ATTR_A);
// `Background.linearGradient : Float -> List (Float, Color) -> Attribute msg`.
pub const FLOAT_COLOR: TyShape = TyShape::Tuple(&[FLOAT, COLOR]);
pub const LIST_FLOAT_COLOR: TyShape = TyShape::Con(BuiltinTag::List, &[FLOAT_COLOR]);
pub const LIST_FLOAT_COLOR_TO_UI_ATTR_A: TyShape = TyShape::Fun(&LIST_FLOAT_COLOR, &UI_ATTR_A);
pub const BG_LINEAR_GRADIENT: TyShape = TyShape::Fun(&FLOAT, &LIST_FLOAT_COLOR_TO_UI_ATTR_A);

// ── breakpoint / mediaQuery : String -> List (Attribute msg)
//    -> Element msg -> Element msg. ──
pub const LIST_UI_ATTR_A_TO_UI_ELEM_A_TO_UI_ELEM_A: TyShape =
    TyShape::Fun(&LIST_UI_ATTR_A, &UI_ELEM_A_TO_UI_ELEM_A);
pub const UI_BREAKPOINT: TyShape = TyShape::Fun(&STRING, &LIST_UI_ATTR_A_TO_UI_ELEM_A_TO_UI_ELEM_A);

// ── PseudoClass + onPseudo. ──
// `onPseudo : PseudoClass -> List (Attribute msg) -> Attribute msg`.
pub const LIST_UI_ATTR_A_TO_UI_ATTR_A: TyShape = TyShape::Fun(&LIST_UI_ATTR_A, &UI_ATTR_A);
pub const UI_ON_PSEUDO: TyShape = TyShape::Fun(&PSEUDO_CLASS, &LIST_UI_ATTR_A_TO_UI_ATTR_A);

// ── Ipe.Html node / attribute / render arrows. ──
// `render / toString : Html msg -> String`; `attrToString : Html.Attribute msg -> String`.
pub const HTML_A_TO_STRING: TyShape = TyShape::Fun(&HTML_A, &STRING);
pub const HTML_ATTR_A_TO_STRING: TyShape = TyShape::Fun(&HTML_ATTR_A, &STRING);
// `textNode / titleNode : String -> Html msg`.
pub const STRING_TO_HTML_A: TyShape = TyShape::Fun(&STRING, &HTML_A);
// container node: `List (Html.Attribute msg) -> List (Html msg) -> Html msg`.
pub const LIST_HTML_A_TO_HTML_A: TyShape = TyShape::Fun(&LIST_HTML_A, &HTML_A);
pub const HTML_CONTAINER: TyShape = TyShape::Fun(&LIST_HTML_ATTR_A, &LIST_HTML_A_TO_HTML_A);
// generic `node : String -> List (Html.Attribute msg) -> List (Html msg) -> Html msg`.
pub const HTML_NODE: TyShape = TyShape::Fun(&STRING, &HTML_CONTAINER);
// void node: `List (Html.Attribute msg) -> Html msg`.
pub const LIST_HTML_ATTR_A_TO_HTML_A: TyShape = TyShape::Fun(&LIST_HTML_ATTR_A, &HTML_A);
// `voidNode : String -> List (Html.Attribute msg) -> Html msg`.
pub const STRING_TO_LIST_HTML_ATTR_A_TO_HTML_A: TyShape =
    TyShape::Fun(&STRING, &LIST_HTML_ATTR_A_TO_HTML_A);
// `doctype : List (Html msg) -> Html msg`.
pub const LIST_HTML_A_TO_HTML_A_TOP: TyShape = TyShape::Fun(&LIST_HTML_A, &HTML_A);
// `styleNode : List (Html.Attribute msg) -> String -> Html msg`.
pub const STRING_TO_HTML_A_INNER: TyShape = TyShape::Fun(&STRING, &HTML_A);
pub const HTML_STYLE_NODE: TyShape = TyShape::Fun(&LIST_HTML_ATTR_A, &STRING_TO_HTML_A_INNER);
// Html.Attributes retained primitives.
pub const BOOL_TO_HTML_ATTR_A: TyShape = TyShape::Fun(&BOOL, &HTML_ATTR_A);
// `attribute : String -> String -> Html.Attribute msg`.
pub const STRING_TO_HTML_ATTR_A_INNER: TyShape = TyShape::Fun(&STRING, &HTML_ATTR_A);
pub const STRING_TO_STRING_TO_HTML_ATTR_A: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_HTML_ATTR_A_INNER);
// `boolAttribute : String -> Bool -> Html.Attribute msg`.
pub const STRING_TO_BOOL_TO_HTML_ATTR_A: TyShape = TyShape::Fun(&STRING, &BOOL_TO_HTML_ATTR_A);

// ── Html.Events builders (`html_event_shape`). ──
// Msg form: `msg -> Html.Attribute msg`.
pub const A_TO_HTML_ATTR_A: TyShape = TyShape::Fun(&A, &HTML_ATTR_A);
// String form: `(String -> msg) -> Html.Attribute msg`.
pub const STRING_TO_A_TO_HTML_ATTR_A: TyShape = TyShape::Fun(&STRING_TO_A, &HTML_ATTR_A);
// Bool form: `(Bool -> msg) -> Html.Attribute msg`.
pub const BOOL_TO_A_TO_HTML_ATTR_A: TyShape = TyShape::Fun(&BOOL_TO_A, &HTML_ATTR_A);
// Raw (onSubmit) form: `handler -> Html.Attribute msg`, handler var `B`.
pub const B_TO_HTML_ATTR_A: TyShape = TyShape::Fun(&B, &HTML_ATTR_A);

// ── Ipe.Ui.Keyed : List (Attribute msg)
//    -> List (String, Element msg) -> Element msg. ──
pub const STRING_UI_ELEM_A: TyShape = TyShape::Tuple(&[STRING, UI_ELEM_A]);
pub const LIST_STRING_UI_ELEM_A: TyShape = TyShape::Con(BuiltinTag::List, &[STRING_UI_ELEM_A]);
pub const LIST_STRING_UI_ELEM_A_TO_UI_ELEM_A: TyShape =
    TyShape::Fun(&LIST_STRING_UI_ELEM_A, &UI_ELEM_A);
pub const KEYED_CONTAINER: TyShape =
    TyShape::Fun(&LIST_UI_ATTR_A, &LIST_STRING_UI_ELEM_A_TO_UI_ELEM_A);

// ── Region attribute builders. ──
pub const INT_TO_UI_ATTR_A_REGION: TyShape = TyShape::Fun(&INT, &UI_ATTR_A);
pub const STRING_TO_UI_ATTR_A_REGION: TyShape = TyShape::Fun(&STRING, &UI_ATTR_A);

// ── Ui.describe / Description constructors. ──
// `describe : Description -> Attribute msg`.
pub const DESCRIPTION_TO_UI_ATTR_A: TyShape = TyShape::Fun(&DESCRIPTION, &UI_ATTR_A);
// `descHeading : Int -> Description`; `descLabel : String -> Description`.
pub const INT_TO_DESCRIPTION: TyShape = TyShape::Fun(&INT, &DESCRIPTION);
pub const STRING_TO_DESCRIPTION: TyShape = TyShape::Fun(&STRING, &DESCRIPTION);

// ── Ipe.Ui.Input non-record constructors. ──
// label*: `List (Attribute msg) -> Element msg -> Label msg`.
pub const UI_ELEM_A_TO_LABEL_A: TyShape = TyShape::Fun(&UI_ELEM_A, &LABEL_A);
pub const INPUT_LABEL: TyShape = TyShape::Fun(&LIST_UI_ATTR_A, &UI_ELEM_A_TO_LABEL_A);
// `labelHidden : String -> Label msg`.
pub const STRING_TO_LABEL_A: TyShape = TyShape::Fun(&STRING, &LABEL_A);
// `placeholder : List (Attribute msg) -> Element msg -> Placeholder msg`.
pub const UI_ELEM_A_TO_PLACEHOLDER_A: TyShape = TyShape::Fun(&UI_ELEM_A, &PLACEHOLDER_A);
pub const INPUT_PLACEHOLDER: TyShape = TyShape::Fun(&LIST_UI_ATTR_A, &UI_ELEM_A_TO_PLACEHOLDER_A);
// `option : String -> Element msg -> RadioOption msg`.
pub const UI_ELEM_A_TO_RADIO_OPTION_A: TyShape = TyShape::Fun(&UI_ELEM_A, &RADIO_OPTION_A);
pub const INPUT_OPTION: TyShape = TyShape::Fun(&STRING, &UI_ELEM_A_TO_RADIO_OPTION_A);

// ── Ipe.Ui.Lazy (function reuse, arity 1..5). ──
// `lazy : (a -> Element msg) -> a -> Element msg`, msg var `B`.
pub const A_TO_UI_ELEM_B: TyShape =
    TyShape::Fun(&A, &TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_WEB, B]));
pub const LAZY_LAZY: TyShape = TyShape::Fun(&A_TO_UI_ELEM_B, &A_TO_UI_ELEM_B);
// `lazy2 : (a -> b -> Element msg) -> a -> b -> Element msg`, msg var `C`.
pub const UI_ELEM_C: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_WEB, C]);
pub const B_TO_UI_ELEM_C: TyShape = TyShape::Fun(&B, &UI_ELEM_C);
pub const A_TO_B_TO_UI_ELEM_C: TyShape = TyShape::Fun(&A, &B_TO_UI_ELEM_C);
pub const LAZY_LAZY2: TyShape = TyShape::Fun(&A_TO_B_TO_UI_ELEM_C, &A_TO_B_TO_UI_ELEM_C);
// `lazy3`, msg var `D`.
pub const UI_ELEM_D: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_WEB, D]);
pub const C_TO_UI_ELEM_D: TyShape = TyShape::Fun(&C, &UI_ELEM_D);
pub const B_TO_C_TO_UI_ELEM_D: TyShape = TyShape::Fun(&B, &C_TO_UI_ELEM_D);
pub const A_TO_B_TO_C_TO_UI_ELEM_D: TyShape = TyShape::Fun(&A, &B_TO_C_TO_UI_ELEM_D);
pub const LAZY_LAZY3: TyShape = TyShape::Fun(&A_TO_B_TO_C_TO_UI_ELEM_D, &A_TO_B_TO_C_TO_UI_ELEM_D);
// `lazy4`, msg var `E`.
pub const UI_ELEM_E: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_WEB, E]);
pub const D_TO_UI_ELEM_E: TyShape = TyShape::Fun(&D, &UI_ELEM_E);
pub const C_TO_D_TO_UI_ELEM_E: TyShape = TyShape::Fun(&C, &D_TO_UI_ELEM_E);
pub const B_TO_C_TO_D_TO_UI_ELEM_E: TyShape = TyShape::Fun(&B, &C_TO_D_TO_UI_ELEM_E);
pub const A_TO_B_TO_C_TO_D_TO_UI_ELEM_E: TyShape = TyShape::Fun(&A, &B_TO_C_TO_D_TO_UI_ELEM_E);
pub const LAZY_LAZY4: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_UI_ELEM_E,
    &A_TO_B_TO_C_TO_D_TO_UI_ELEM_E,
);
// `lazy5`, msg var `F`.
pub const UI_ELEM_F: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_WEB, F]);
pub const E_TO_UI_ELEM_F: TyShape = TyShape::Fun(&E, &UI_ELEM_F);
pub const D_TO_E_TO_UI_ELEM_F: TyShape = TyShape::Fun(&D, &E_TO_UI_ELEM_F);
pub const C_TO_D_TO_E_TO_UI_ELEM_F: TyShape = TyShape::Fun(&C, &D_TO_E_TO_UI_ELEM_F);
pub const B_TO_C_TO_D_TO_E_TO_UI_ELEM_F: TyShape = TyShape::Fun(&B, &C_TO_D_TO_E_TO_UI_ELEM_F);
pub const A_TO_B_TO_C_TO_D_TO_E_TO_UI_ELEM_F: TyShape =
    TyShape::Fun(&A, &B_TO_C_TO_D_TO_E_TO_UI_ELEM_F);
pub const LAZY_LAZY5: TyShape = TyShape::Fun(
    &A_TO_B_TO_C_TO_D_TO_E_TO_UI_ELEM_F,
    &A_TO_B_TO_C_TO_D_TO_E_TO_UI_ELEM_F,
);

// ── Ui length / color builders. ──
pub const INT_TO_LENGTH: TyShape = TyShape::Fun(&INT, &LENGTH);
pub const LENGTH_TO_LENGTH: TyShape = TyShape::Fun(&LENGTH, &LENGTH);
pub const INT_TO_LENGTH_TO_LENGTH: TyShape = TyShape::Fun(&INT, &LENGTH_TO_LENGTH);
pub const INT_TO_COLOR: TyShape = TyShape::Fun(&INT, &COLOR);
pub const INT_TO_INT_TO_COLOR: TyShape = TyShape::Fun(&INT, &INT_TO_COLOR);
pub const UI_RGB: TyShape = TyShape::Fun(&INT, &INT_TO_INT_TO_COLOR);
pub const FLOAT_TO_COLOR: TyShape = TyShape::Fun(&FLOAT, &COLOR);
pub const INT_TO_FLOAT_TO_COLOR: TyShape = TyShape::Fun(&INT, &FLOAT_TO_COLOR);
pub const INT_TO_INT_TO_FLOAT_TO_COLOR: TyShape = TyShape::Fun(&INT, &INT_TO_FLOAT_TO_COLOR);
pub const UI_RGBA: TyShape = TyShape::Fun(&INT, &INT_TO_INT_TO_FLOAT_TO_COLOR);
pub const COLOR_TO_STRING: TyShape = TyShape::Fun(&COLOR, &STRING);

// ── ServerListen : Int -> List ServerRoute -> Task (). ──
pub const LIST_SERVER_ROUTE: TyShape = TyShape::Con(BuiltinTag::List, &[SERVER_ROUTE]);
pub const LIST_SERVER_ROUTE_TO_TASK_UNIT: TyShape = TyShape::Fun(&LIST_SERVER_ROUTE, &TASK_UNIT);
pub const SERVER_LISTEN: TyShape = TyShape::Fun(&INT, &LIST_SERVER_ROUTE_TO_TASK_UNIT);

// ── Record field-value shapes + the record nodes themselves. ──
// The interpreter re-sorts a record's fields by resolved field symbol, so
// fields are declared here in ascending resolved-symbol order. The `label`
// field symbol is shared across the `Ui.button` / `Ui.link` / `Input`
// records via `FieldTag::Label`.
pub const WEB_REQ: TyShape = TyShape::Con(BuiltinTag::WebReq, &[]);
pub const WEB_ROUTE_C: TyShape = TyShape::Con(BuiltinTag::WebRoute, &[C]);
pub const UI_ELEM_B: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_WEB, B]);
pub const LIST_LIST_STRING: TyShape = TyShape::Con(BuiltinTag::List, &[LIST_STRING]);
pub const MAYBE_PLACEHOLDER_A: TyShape = TyShape::Con(BuiltinTag::Maybe, &[PLACEHOLDER_A]);
pub const LIST_RADIO_OPTION_A: TyShape = TyShape::Con(BuiltinTag::List, &[RADIO_OPTION_A]);

// Migration `{ name : String, sql : String }`.
pub const MIGRATION: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::MigrationName, &STRING),
        (FieldTag::MigrationSql, &STRING),
    ],
    tail: RowTailShape::Closed,
};
// Server `Response { body, contentType, headers, status }`.
pub const SERVER_RESPONSE: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::HttpBody, &STRING),
        (FieldTag::HttpHeaders, &DICT_STRING_STRING),
        (FieldTag::HttpStatus, &INT),
        (FieldTag::ServerContentType, &STRING),
    ],
    tail: RowTailShape::Closed,
};
pub const REDIRECT_POLICY: TyShape = TyShape::Con(BuiltinTag::RedirectPolicy, &[]);
pub const DURATION: TyShape = TyShape::Con(BuiltinTag::Duration, &[]);
// `HttpRequest { body, headers, method, url, timeout, redirects }`.
// Field order matches the BTreeMap iteration order (ascending intern-symbol
// order from the Builtins constructor): body, headers, method, url, timeout,
// redirects — NOT alphabetical order.
pub const HTTP_REQUEST: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::HttpBody, &BYTES),
        (FieldTag::HttpHeaders, &LIST_TUPLE_STRING_STRING),
        (FieldTag::HttpMethod, &HTTP_METHOD),
        (FieldTag::HttpUrl, &STRING),
        (FieldTag::HttpTimeout, &INT),
        (FieldTag::HttpRedirects, &REDIRECT_POLICY),
    ],
    tail: RowTailShape::Closed,
};
// `Csv { header : List String, rows : List (List String) }`.
pub const CSV: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::CsvHeader, &LIST_STRING),
        (FieldTag::CsvRows, &LIST_LIST_STRING),
    ],
    tail: RowTailShape::Closed,
};
// `CacheCfg { maxEntries, ttlMs, maxBytes }`.
pub const CACHE_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::CacheMaxEntries, &INT),
        (FieldTag::CacheTtlMs, &INT),
        (FieldTag::CacheMaxBytes, &INT),
    ],
    tail: RowTailShape::Closed,
};
// `CacheStats { hits, misses, evictions }`.
pub const CACHE_STATS: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::CacheHits, &INT),
        (FieldTag::CacheMisses, &INT),
        (FieldTag::CacheEvictions, &INT),
    ],
    tail: RowTailShape::Closed,
};
// `WebSocketCfg { url, headers : List (String, String), timeout,
// pingInterval }`.
pub const WS_CLIENT_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::WsHeaders, &LIST_TUPLE_STRING_STRING),
        (FieldTag::WsUrl, &STRING),
        (FieldTag::WsTimeout, &INT),
        (FieldTag::WsPingInterval, &INT),
    ],
    tail: RowTailShape::Closed,
};
// `EmailAttachment { filename, mimeType, content : Bytes }`.
pub const EMAIL_ATTACHMENT: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::EmailFilename, &STRING),
        (FieldTag::EmailMimeType, &STRING),
        (FieldTag::EmailContent, &BYTES),
    ],
    tail: RowTailShape::Closed,
};
pub const LIST_EMAIL_ATTACHMENT: TyShape = TyShape::Con(BuiltinTag::List, &[EMAIL_ATTACHMENT]);
// `EmailMessage { from, to, cc, bcc, subject, textBody, htmlBody,
// attachments : List Attachment, replyTo }`.
pub const LIST_EMAIL_ADDRESS: TyShape = TyShape::Con(BuiltinTag::List, &[EMAIL_ADDRESS]);
pub const EMAIL_MESSAGE: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::EmailFrom, &EMAIL_ADDRESS),
        (FieldTag::EmailTo, &LIST_EMAIL_ADDRESS),
        (FieldTag::EmailCc, &LIST_EMAIL_ADDRESS),
        (FieldTag::EmailBcc, &LIST_EMAIL_ADDRESS),
        (FieldTag::EmailSubject, &STRING),
        (FieldTag::EmailTextBody, &STRING),
        (FieldTag::EmailHtmlBody, &STRING),
        (FieldTag::EmailAttachments, &LIST_EMAIL_ATTACHMENT),
        (FieldTag::EmailReplyTo, &EMAIL_ADDRESS),
    ],
    tail: RowTailShape::Closed,
};
// `BackoffStrategy` — the four-constructor retry-strategy ADT.
pub const BACKOFF_STRATEGY: TyShape = TyShape::Con(BuiltinTag::BackoffStrategy, &[]);
// `RetryPolicy e { baseMs, maxAttempts, shouldRetry : e -> Bool, strategy }`.
// `e` = var(0). `A_TO_BOOL` (`shouldRetry : a -> Bool`) is defined above.
// Fields in alphabetical BTreeMap order: baseMs, maxAttempts, shouldRetry, strategy.
pub const RETRY_POLICY: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::RetryBaseMs, &INT),
        (FieldTag::RetryMaxAttempts, &INT),
        (FieldTag::RetryShouldRetry, &A_TO_BOOL),
        (FieldTag::RetryStrategy, &BACKOFF_STRATEGY),
    ],
    tail: RowTailShape::Closed,
};
// `RetryPolicy Error` — `Task.retryWith`'s policy fixes the error channel
// to `Error`, so `shouldRetry : Error -> Bool`.
pub const RETRY_POLICY_ERROR: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::RetryBaseMs, &INT),
        (FieldTag::RetryMaxAttempts, &INT),
        (FieldTag::RetryShouldRetry, &ERROR_TO_BOOL),
        (FieldTag::RetryStrategy, &BACKOFF_STRATEGY),
    ],
    tail: RowTailShape::Closed,
};
// `Ui.layoutWith { wrapperAttrs, rootAttrs } : List (Attribute msg)` each.
pub const LAYOUT_WITH_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::LayoutWrapperAttrs, &LIST_UI_ATTR_A),
        (FieldTag::LayoutRootAttrs, &LIST_UI_ATTR_A),
    ],
    tail: RowTailShape::Closed,
};
// `Ui.button { onPress : Maybe msg, label : Element msg }`.
pub const BUTTON_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::ButtonOnPress, &MAYBE_A),
        (FieldTag::Label, &UI_ELEM_A),
    ],
    tail: RowTailShape::Closed,
};
// ── App-entry cfg records. var(0)=model, var(1)=msg, var(2)=page,
// var(3)=appExt (open-row tail on Web.tea). ──
pub const TUPLE_A_CMD_B: TyShape = TyShape::Tuple(&[A, CMD_B]);
pub const WEB_REQ_TO_TUPLE: TyShape = TyShape::Fun(&WEB_REQ, &TUPLE_A_CMD_B);
pub const UNIT_TO_TUPLE: TyShape = TyShape::Fun(&UNIT, &TUPLE_A_CMD_B);
pub const A_TO_TUPLE: TyShape = TyShape::Fun(&A, &TUPLE_A_CMD_B);
pub const UPDATE_FN: TyShape = TyShape::Fun(&B, &A_TO_TUPLE);
pub const VIEW_ELEM_FN: TyShape = TyShape::Fun(&A, &UI_ELEM_B);
pub const CELLS_B: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_TUI, B]);
pub const VIEW_CELLS_FN: TyShape = TyShape::Fun(&A, &CELLS_B);
pub const SUBS_FN: TyShape = TyShape::Fun(&A, &SUB_B);
pub const LIST_WEB_ROUTE_C: TyShape = TyShape::Con(BuiltinTag::List, &[WEB_ROUTE_C]);
// `Web.tea` cfg — OPEN row (var(3) absorbs optional extra fields).
pub const WEB_APP_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::AppInit, &WEB_REQ_TO_TUPLE),
        (FieldTag::AppUpdate, &UPDATE_FN),
        (FieldTag::AppView, &VIEW_ELEM_FN),
        (FieldTag::AppSubscriptions, &SUBS_FN),
        (FieldTag::AppRoutes, &LIST_WEB_ROUTE_C),
        (FieldTag::AppNotFound, &C),
    ],
    tail: RowTailShape::Open(3),
};
// `Tui.Sub.onKey : (KeyEvent -> msg) -> Sub msg` — the pinned, CLOSED
// `KeyEvent` record the runtime's flat `(kind, value)` key event fills.
pub const KEY_EVENT: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::TerminalKeyKind, &STRING),
        (FieldTag::TerminalKeyValue, &STRING),
    ],
    tail: RowTailShape::Closed,
};
pub const KEY_EVENT_TO_A: TyShape = TyShape::Fun(&KEY_EVENT, &A);
pub const TUI_SUB_ON_KEY: TyShape = TyShape::Fun(&KEY_EVENT_TO_A, &SUB_A);
// `Cli.Sub.onLine : (String -> msg) -> Sub msg`.
pub const CLI_SUB_ON_LINE: TyShape = TyShape::Fun(&STRING_TO_A, &SUB_A);
// `Tui.tea` — the canonical four TEA fields, CLOSED: input arrives
// through `subscriptions` (`Tui.Sub.onKey`), so no extra field has a
// denotation and a stray one is refused rather than silently dropped.
pub const TERMINAL_SCREEN_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::AppInit, &UNIT_TO_TUPLE),
        (FieldTag::AppUpdate, &UPDATE_FN),
        (FieldTag::AppView, &VIEW_CELLS_FN),
        (FieldTag::AppSubscriptions, &SUBS_FN),
    ],
    tail: RowTailShape::Closed,
};
// `Cli.tea` — `view : model -> Lines msg`, the canonical four TEA
// fields, CLOSED: line input arrives through `Cli.Sub.onLine`.
pub const LINES_B: TyShape = TyShape::Con(BuiltinTag::View, &[PROGRAM_SHAPE_CLI, B]);
pub const VIEW_LINES_FN: TyShape = TyShape::Fun(&A, &LINES_B);
pub const TERMINAL_LINES_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::AppInit, &UNIT_TO_TUPLE),
        (FieldTag::AppUpdate, &UPDATE_FN),
        (FieldTag::AppView, &VIEW_LINES_FN),
        (FieldTag::AppSubscriptions, &SUBS_FN),
    ],
    tail: RowTailShape::Closed,
};
// Edge record `{ top, right, bottom, left }` (Ui.paddingEach /
// Border.widthEach).
pub const EDGE: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::EdgeTop, &INT),
        (FieldTag::EdgeRight, &INT),
        (FieldTag::EdgeBottom, &INT),
        (FieldTag::EdgeLeft, &INT),
    ],
    tail: RowTailShape::Closed,
};
// Shadow record `{ offsetX, offsetY, blur, spread, color }`
// (Border.shadow / innerShadow).
pub const SHADOW: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::ShadowOffsetX, &INT),
        (FieldTag::ShadowOffsetY, &INT),
        (FieldTag::ShadowBlur, &INT),
        (FieldTag::ShadowSpread, &INT),
        (FieldTag::ShadowColor, &COLOR),
    ],
    tail: RowTailShape::Closed,
};
// ── Input config records. var(0) = msg. Shared `label` via
// `FieldTag::Label`. ──
pub const BOOL_TO_UI_ELEM_A: TyShape = TyShape::Fun(&BOOL, &UI_ELEM_A);
// `Input.text` / email / … `{ onChange, text, placeholder, label }`.
pub const INPUT_TEXT_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::Label, &LABEL_A),
        (FieldTag::InputOnChange, &STRING_TO_A),
        (FieldTag::InputText, &STRING),
        (FieldTag::InputPlaceholder, &MAYBE_PLACEHOLDER_A),
    ],
    tail: RowTailShape::Closed,
};
// `Input.multiline` — adds `spellcheck : Bool`.
pub const INPUT_MULTILINE_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::Label, &LABEL_A),
        (FieldTag::InputOnChange, &STRING_TO_A),
        (FieldTag::InputText, &STRING),
        (FieldTag::InputPlaceholder, &MAYBE_PLACEHOLDER_A),
        (FieldTag::InputSpellcheck, &BOOL),
    ],
    tail: RowTailShape::Closed,
};
// `Input.checkbox` — `{ onChange : Bool -> msg, icon : Bool -> Element
// msg, checked, label }`.
pub const INPUT_CHECKBOX_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::Label, &LABEL_A),
        (FieldTag::InputOnChange, &BOOL_TO_A),
        (FieldTag::InputChecked, &BOOL),
        (FieldTag::InputIcon, &BOOL_TO_UI_ELEM_A),
    ],
    tail: RowTailShape::Closed,
};
// `Input.slider` — `{ onChange, value, min, max, step, label }`.
pub const INPUT_SLIDER_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::InputValue, &STRING),
        (FieldTag::Label, &LABEL_A),
        (FieldTag::InputOnChange, &STRING_TO_A),
        (FieldTag::InputMin, &STRING),
        (FieldTag::InputMax, &STRING),
        (FieldTag::InputStep, &STRING),
    ],
    tail: RowTailShape::Closed,
};
// `Input.radio` / `radioRow` — `{ onChange, options, selected, label }`.
pub const INPUT_RADIO_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::Label, &LABEL_A),
        (FieldTag::InputOnChange, &STRING_TO_A),
        (FieldTag::InputOptions, &LIST_RADIO_OPTION_A),
        (FieldTag::InputSelected, &STRING),
    ],
    tail: RowTailShape::Closed,
};
// `Ui.link { url : String, label : Element msg }`.
pub const LINK_CFG: TyShape = TyShape::Record {
    fields: &[(FieldTag::HttpUrl, &STRING), (FieldTag::Label, &UI_ELEM_A)],
    tail: RowTailShape::Closed,
};
// `Ui.image { src : String, description : String }`.
pub const IMAGE_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::ImageSrc, &STRING),
        (FieldTag::ImageDescription, &STRING),
    ],
    tail: RowTailShape::Closed,
};

// ── Whole-signature spines over the record nodes. ──
// Migration.
pub const DB_DEFAULT_MIGRATION: TyShape = TyShape::Fun(&STRING, &MIGRATION);
pub const LIST_MIGRATION: TyShape = TyShape::Con(BuiltinTag::List, &[MIGRATION]);
// `Db.migrate : Db -> List Migration -> Task (List String)`.
pub const LIST_MIGRATION_TO_TASK: TyShape = TyShape::Fun(&LIST_MIGRATION, &TASK_LIST_STRING);
pub const DB_MIGRATE: TyShape = TyShape::Fun(&DB, &LIST_MIGRATION_TO_TASK);
// Http.
pub const TASK_HTTP_RESPONSE: TyShape = TyShape::Con(BuiltinTag::Task, &[HTTP_RESPONSE]);
pub const HTTP_GET: TyShape = TyShape::Fun(&URL, &TASK_HTTP_RESPONSE);
pub const STRING_TO_TASK_HTTP_RESPONSE: TyShape = TyShape::Fun(&STRING, &TASK_HTTP_RESPONSE);
pub const HTTP_POST: TyShape = TyShape::Fun(&URL, &STRING_TO_TASK_HTTP_RESPONSE);
pub const HTTP_DO_REQUEST: TyShape = TyShape::Fun(&HTTP_REQUEST, &TASK_HTTP_RESPONSE);
pub const TASK_HTTP_BYTES_RESPONSE: TyShape =
    TyShape::Con(BuiltinTag::Task, &[HTTP_BYTES_RESPONSE]);
pub const HTTP_DO_REQUEST_BYTES: TyShape = TyShape::Fun(&HTTP_REQUEST, &TASK_HTTP_BYTES_RESPONSE);
pub const RESULT_ERROR_HTTP_REQUEST: TyShape =
    TyShape::Con(BuiltinTag::Result, &[ERROR, HTTP_REQUEST]);
pub const HTTP_DEFAULT_REQUEST: TyShape = TyShape::Fun(&URL, &RESULT_ERROR_HTTP_REQUEST);
pub const HTTP_DEFAULT_REQUEST_FROM_STRING: TyShape =
    TyShape::Fun(&STRING, &RESULT_ERROR_HTTP_REQUEST);
pub const HTTP_REQUEST_TO_HTTP_REQUEST: TyShape = TyShape::Fun(&HTTP_REQUEST, &HTTP_REQUEST);
pub const HTTP_WITH_METHOD: TyShape = TyShape::Fun(&HTTP_METHOD, &HTTP_REQUEST_TO_HTTP_REQUEST);
pub const HTTP_WITH_TIMEOUT: TyShape = TyShape::Fun(&DURATION, &HTTP_REQUEST_TO_HTTP_REQUEST);
pub const HTTP_WITH_REDIRECTS: TyShape =
    TyShape::Fun(&REDIRECT_POLICY, &HTTP_REQUEST_TO_HTTP_REQUEST);
pub const HTTP_WITH_BODY: TyShape = TyShape::Fun(&STRING, &HTTP_REQUEST_TO_HTTP_REQUEST);
pub const HTTP_WITH_BODY_BYTES: TyShape = TyShape::Fun(&BYTES, &HTTP_REQUEST_TO_HTTP_REQUEST);
pub const STRING_TO_HTTP_REQUEST_TO_HTTP_REQUEST: TyShape =
    TyShape::Fun(&STRING, &HTTP_REQUEST_TO_HTTP_REQUEST);
pub const HTTP_WITH_HEADER: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_HTTP_REQUEST_TO_HTTP_REQUEST);
pub const HTTP_REQUEST_TO_RESULT: TyShape = TyShape::Fun(&HTTP_REQUEST, &RESULT_ERROR_HTTP_REQUEST);
pub const HTTP_WITH_URL: TyShape = TyShape::Fun(&URL, &HTTP_REQUEST_TO_RESULT);
// Server.
pub const RESP_HANDLER: TyShape = TyShape::Fun(&SERVER_REQUEST, &TASK_SERVER_RESPONSE);
pub const TASK_SERVER_RESPONSE: TyShape = TyShape::Con(BuiltinTag::Task, &[SERVER_RESPONSE]);
pub const HANDLER_TO_ROUTE: TyShape = TyShape::Fun(&RESP_HANDLER, &SERVER_ROUTE);
pub const SERVER_ROUTE_KERNEL: TyShape = TyShape::Fun(&STRING, &HANDLER_TO_ROUTE);
// Authed routes. `authConfig : Secret -> TokenSource -> AuthConfig`;
// `cookieToken : String -> Result Error TokenSource` (an empty name is
// an `Error`); the route kernels take a two-argument handler
// `Request -> Principal -> Task Error Response`.
pub const SECRET_TO_TOKEN_SOURCE_TO_AUTH_CONFIG: TyShape =
    TyShape::Fun(&SECRET, &TyShape::Fun(&TOKEN_SOURCE, &AUTH_CONFIG));
pub const RESULT_ERROR_TOKEN_SOURCE: TyShape =
    TyShape::Con(BuiltinTag::Result, &[ERROR, TOKEN_SOURCE]);
pub const STRING_TO_RESULT_TOKEN_SOURCE: TyShape =
    TyShape::Fun(&STRING, &RESULT_ERROR_TOKEN_SOURCE);
// `withRevocation : RevocationMode -> AuthConfig -> AuthConfig` — arms the gate.
pub const REVOCATION_MODE_TO_AUTH_CONFIG_TO_AUTH_CONFIG: TyShape =
    TyShape::Fun(&REVOCATION_MODE, &TyShape::Fun(&AUTH_CONFIG, &AUTH_CONFIG));
pub const AUTHED_HANDLER: TyShape = TyShape::Fun(
    &SERVER_REQUEST,
    &TyShape::Fun(&PRINCIPAL, &TASK_SERVER_RESPONSE),
);
pub const AUTHED_HANDLER_TO_ROUTE: TyShape = TyShape::Fun(&AUTHED_HANDLER, &SERVER_ROUTE);
pub const CONFIG_TO_HANDLER_TO_ROUTE: TyShape =
    TyShape::Fun(&AUTH_CONFIG, &AUTHED_HANDLER_TO_ROUTE);
pub const SERVER_AUTHED_ROUTE_KERNEL: TyShape = TyShape::Fun(&STRING, &CONFIG_TO_HANDLER_TO_ROUTE);
pub const STRING_TO_RESPONSE: TyShape = TyShape::Fun(&STRING, &SERVER_RESPONSE);
pub const RESPONSE_TO_RESPONSE: TyShape = TyShape::Fun(&SERVER_RESPONSE, &SERVER_RESPONSE);
pub const SERVER_WITH_STATUS: TyShape = TyShape::Fun(&INT, &RESPONSE_TO_RESPONSE);
// `Server.withHeader : String -> String -> Response -> Result Error Response`
// (a name or value with no header representation is an `Error`).
pub const RESULT_ERROR_RESPONSE: TyShape =
    TyShape::Con(BuiltinTag::Result, &[ERROR, SERVER_RESPONSE]);
pub const SERVER_WITH_HEADER: TyShape = TyShape::Fun(
    &STRING,
    &TyShape::Fun(
        &STRING,
        &TyShape::Fun(&SERVER_RESPONSE, &RESULT_ERROR_RESPONSE),
    ),
);
// Server withCookie : Cookie -> Response -> Response.
pub const SERVER_WITH_COOKIE: TyShape = TyShape::Fun(&SERVER_COOKIE, &RESPONSE_TO_RESPONSE);
// Middleware — every wrapper is a `Handler -> Handler` transform over the
// response handler `Request -> Task Response`, some behind leading config
// arguments. `Handler` reuses the `RESP_HANDLER` spine.
pub const MIDDLEWARE_TRANSFORM: TyShape = TyShape::Fun(&RESP_HANDLER, &RESP_HANDLER);
// withCors : List String -> Handler -> Handler.
pub const MIDDLEWARE_WITH_CORS: TyShape = TyShape::Fun(&LIST_STRING, &MIDDLEWARE_TRANSFORM);
// withBasicAuth : String -> String -> Handler -> Handler.
pub const STRING_TO_MIDDLEWARE_TRANSFORM: TyShape = TyShape::Fun(&STRING, &MIDDLEWARE_TRANSFORM);
pub const MIDDLEWARE_WITH_BASIC_AUTH: TyShape =
    TyShape::Fun(&STRING, &STRING_TO_MIDDLEWARE_TRANSFORM);
// withRateLimit : String -> Int -> Int -> Handler -> Handler.
pub const INT_TO_MIDDLEWARE_TRANSFORM: TyShape = TyShape::Fun(&INT, &MIDDLEWARE_TRANSFORM);
pub const INT_TO_INT_TO_MIDDLEWARE_TRANSFORM: TyShape =
    TyShape::Fun(&INT, &INT_TO_MIDDLEWARE_TRANSFORM);
pub const MIDDLEWARE_WITH_RATE_LIMIT: TyShape =
    TyShape::Fun(&STRING, &INT_TO_INT_TO_MIDDLEWARE_TRANSFORM);
// Stream.stream : String -> (StreamWriter -> Task ()) -> Task Response.
pub const STREAM_STREAM: TyShape = TyShape::Fun(
    &STRING,
    &TyShape::Fun(&SW_TO_TASK_UNIT, &TASK_SERVER_RESPONSE),
);
// HttpStream.open : HttpRequest -> Task StreamId.
pub const TASK_STREAM_ID: TyShape = TyShape::Con(BuiltinTag::Task, &[STREAM_ID]);
pub const HTTP_STREAM_OPEN: TyShape = TyShape::Fun(&HTTP_REQUEST, &TASK_STREAM_ID);
// Ws.upgrade : Request -> WsServerCfg -> Task Response.
pub const WS_UPGRADE: TyShape = TyShape::Fun(
    &SERVER_REQUEST,
    &TyShape::Fun(&WS_SERVER_CFG, &TASK_SERVER_RESPONSE),
);
// Csv.
pub const RESULT_ERROR_CSV: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, CSV]);
pub const CSV_PARSE: TyShape = TyShape::Fun(&STRING, &RESULT_ERROR_CSV);
pub const STRING_TO_RESULT_ERROR_CSV: TyShape = TyShape::Fun(&STRING, &RESULT_ERROR_CSV);
pub const CSV_PARSE_WITH_DELIMITER: TyShape = TyShape::Fun(&STRING, &STRING_TO_RESULT_ERROR_CSV);
pub const CSV_ENCODE: TyShape = TyShape::Fun(&CSV, &STRING);
pub const CSV_TO_STRING: TyShape = TyShape::Fun(&CSV, &STRING);
pub const CSV_ENCODE_WITH_DELIMITER: TyShape = TyShape::Fun(&STRING, &CSV_TO_STRING);
// Cache.
pub const CACHE_NEW_RAW: TyShape = TyShape::Fun(&CACHE_CFG, &TASK_INT);
pub const TASK_CACHE_STATS: TyShape = TyShape::Con(BuiltinTag::Task, &[CACHE_STATS]);
pub const CACHE_STATS_KERNEL: TyShape = TyShape::Fun(&INT, &TASK_CACHE_STATS);
// WebSocket client.
pub const WS_CONNECT_WITH: TyShape = TyShape::Fun(&WS_CLIENT_CFG, &TASK_INT);
// Email — `send : EmailProvider -> EmailMessage -> Task String`.
pub const EMAIL_PROVIDER: TyShape = TyShape::Con(BuiltinTag::EmailProvider, &[]);
pub const EMAIL_MESSAGE_TO_TASK: TyShape = TyShape::Fun(&EMAIL_MESSAGE, &TASK_STRING);
pub const EMAIL_SEND: TyShape = TyShape::Fun(&EMAIL_PROVIDER, &EMAIL_MESSAGE_TO_TASK);
// RetryPolicy builders.
pub const RETRY_POLICY_TO_RETRY_POLICY: TyShape = TyShape::Fun(&RETRY_POLICY, &RETRY_POLICY);
pub const INT_TO_RETRY_POLICY: TyShape = TyShape::Fun(&INT, &RETRY_POLICY);
pub const TASK_BACKOFF: TyShape = TyShape::Fun(&INT, &INT_TO_RETRY_POLICY);
pub const INT_TO_RETRY_TO_RETRY: TyShape = TyShape::Fun(&INT, &RETRY_POLICY_TO_RETRY_POLICY);
pub const RETRY_ON: TyShape = TyShape::Fun(&A_TO_BOOL, &RETRY_POLICY_TO_RETRY_POLICY);
// `retryWith : RetryPolicy Error -> Task e a -> Task e a`. var(0) = a.
pub const RETRY_WITH: TyShape = TyShape::Fun(&RETRY_POLICY_ERROR, &TASK_A_TO_TASK_A);
// App-entry whole signatures — `cfg -> Program <shape> msg`.
// Each entry builder returns the uniform shape carrier `Program shape msg`
// (not `Task ()`): the phantom `shape` tag distinguishes the surface at
// inference and erases at lower to the shape's opaque app leaf; `msg`
// (scheme var `B`, the cfg's message type) erases the same way.
pub const PROGRAM_SHAPE_WEB: TyShape = TyShape::Con(BuiltinTag::ProgramShapeWeb, &[]);
pub const PROGRAM_SHAPE_TUI: TyShape = TyShape::Con(BuiltinTag::ProgramShapeTui, &[]);
pub const PROGRAM_SHAPE_CLI: TyShape = TyShape::Con(BuiltinTag::ProgramShapeCli, &[]);
pub const PROGRAM_SHAPE_WORKER: TyShape = TyShape::Con(BuiltinTag::ProgramShapeWorker, &[]);
pub const PROGRAM_WEB: TyShape = TyShape::Con(BuiltinTag::Program, &[PROGRAM_SHAPE_WEB, B]);
pub const PROGRAM_TUI: TyShape = TyShape::Con(BuiltinTag::Program, &[PROGRAM_SHAPE_TUI, B]);
pub const PROGRAM_CLI: TyShape = TyShape::Con(BuiltinTag::Program, &[PROGRAM_SHAPE_CLI, B]);
pub const PROGRAM_WORKER: TyShape = TyShape::Con(BuiltinTag::Program, &[PROGRAM_SHAPE_WORKER, B]);
// The opaque per-shape app leaf still names `Server.mountApp`'s §9 gate.
pub const WEB_APP_LEAF: TyShape = TyShape::Con(BuiltinTag::WebApp, &[]);
pub const WEB_APP: TyShape = TyShape::Fun(&WEB_APP_CFG, &PROGRAM_WEB);
// `Web.embed` keeps the opaque `WebApp` leaf as its result: an embedded
// handle is `Server.mountApp`'d, whose §9 nominal gate is `WebApp` (a
// `Program` carrier is not a mountable handle).
pub const WEB_EMBED: TyShape = TyShape::Fun(&WEB_APP_CFG, &WEB_APP_LEAF);
// `Server.mountApp : String -> WebApp -> ServerRoute` — nominal `WebApp`
// in the second slot is the §9 type gate: only a `Web.embed`/`Web.tea`
// handle mounts; a `TuiApp`/`CliApp` is rejected at unify.
pub const WEB_APP_LEAF_TO_SERVER_ROUTE: TyShape = TyShape::Fun(&WEB_APP_LEAF, &SERVER_ROUTE);
pub const MOUNT_APP: TyShape = TyShape::Fun(&STRING, &WEB_APP_LEAF_TO_SERVER_ROUTE);
pub const TERMINAL_APP_SCREEN: TyShape = TyShape::Fun(&TERMINAL_SCREEN_CFG, &PROGRAM_TUI);
pub const TERMINAL_APP_LINES: TyShape = TyShape::Fun(&TERMINAL_LINES_CFG, &PROGRAM_CLI);
// `Ipe.Tea.Worker.tea` — view-less cfg, CLOSED. `init : () -> (model, Cmd msg)`,
// `update : msg -> model -> (model, Cmd msg)`, `subscriptions : model ->
// Sub msg`. No `view`, no input handler; reuses the app-entry field shapes
// (`UNIT_TO_TUPLE`/`UPDATE_FN`/`SUBS_FN`), var(0)=model, var(1)=msg.
pub const WORKER_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::AppInit, &UNIT_TO_TUPLE),
        (FieldTag::AppUpdate, &UPDATE_FN),
        (FieldTag::AppSubscriptions, &SUBS_FN),
    ],
    tail: RowTailShape::Closed,
};
pub const WORKER_APP: TyShape = TyShape::Fun(&WORKER_CFG, &PROGRAM_WORKER);
// Ui builders taking a record.
pub const LAYOUT_WITH: TyShape = {
    const HTML_A_INNER: TyShape = TyShape::Con(BuiltinTag::Html, &[A]);
    const ELEM_TO_HTML: TyShape = TyShape::Fun(&UI_ELEM_A, &HTML_A_INNER);
    TyShape::Fun(&LAYOUT_WITH_CFG, &ELEM_TO_HTML)
};
pub const BUTTON: TyShape = {
    const CFG_TO_ELEM: TyShape = TyShape::Fun(&BUTTON_CFG, &UI_ELEM_A);
    TyShape::Fun(&LIST_UI_ATTR_A, &CFG_TO_ELEM)
};
pub const PADDING_EACH: TyShape = TyShape::Fun(&EDGE, &UI_ATTR_A);
pub const WIDTH_EACH: TyShape = TyShape::Fun(&EDGE, &UI_ATTR_A);
pub const SHADOW_ATTR: TyShape = TyShape::Fun(&SHADOW, &UI_ATTR_A);
pub const LINK: TyShape = {
    const CFG_TO_ELEM: TyShape = TyShape::Fun(&LINK_CFG, &UI_ELEM_A);
    TyShape::Fun(&LIST_UI_ATTR_A, &CFG_TO_ELEM)
};
pub const IMAGE: TyShape = {
    const CFG_TO_ELEM: TyShape = TyShape::Fun(&IMAGE_CFG, &UI_ELEM_A);
    TyShape::Fun(&LIST_UI_ATTR_A, &CFG_TO_ELEM)
};
// Input builders — `List (Attribute msg) -> cfg -> Element msg`.
pub const INPUT_TEXT: TyShape = {
    const CFG_TO_ELEM: TyShape = TyShape::Fun(&INPUT_TEXT_CFG, &UI_ELEM_A);
    TyShape::Fun(&LIST_UI_ATTR_A, &CFG_TO_ELEM)
};
pub const INPUT_MULTILINE: TyShape = {
    const CFG_TO_ELEM: TyShape = TyShape::Fun(&INPUT_MULTILINE_CFG, &UI_ELEM_A);
    TyShape::Fun(&LIST_UI_ATTR_A, &CFG_TO_ELEM)
};
pub const INPUT_CHECKBOX: TyShape = {
    const CFG_TO_ELEM: TyShape = TyShape::Fun(&INPUT_CHECKBOX_CFG, &UI_ELEM_A);
    TyShape::Fun(&LIST_UI_ATTR_A, &CFG_TO_ELEM)
};
pub const INPUT_SLIDER: TyShape = {
    const CFG_TO_ELEM: TyShape = TyShape::Fun(&INPUT_SLIDER_CFG, &UI_ELEM_A);
    TyShape::Fun(&LIST_UI_ATTR_A, &CFG_TO_ELEM)
};
pub const INPUT_RADIO: TyShape = {
    const CFG_TO_ELEM: TyShape = TyShape::Fun(&INPUT_RADIO_CFG, &UI_ELEM_A);
    TyShape::Fun(&LIST_UI_ATTR_A, &CFG_TO_ELEM)
};

// ── Ipe.Decimal / Ipe.Money value shapes. ──
pub const RESULT_ERR_DECIMAL: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, DECIMAL]);
pub const RESULT_ERR_UNIT: TyShape = TyShape::Con(BuiltinTag::Result, &[ERROR, UNIT]);
pub const LIST_DECIMAL: TyShape = TyShape::Con(BuiltinTag::List, &[DECIMAL]);
pub const INT_TO_DECIMAL: TyShape = TyShape::Fun(&INT, &DECIMAL);
pub const FLOAT_TO_DECIMAL: TyShape = TyShape::Fun(&FLOAT, &DECIMAL);
pub const STRING_TO_RESULT_ERR_DECIMAL: TyShape = TyShape::Fun(&STRING, &RESULT_ERR_DECIMAL);
pub const INT_TO_INT_TO_DECIMAL: TyShape = TyShape::Fun(&INT, &INT_TO_DECIMAL);
pub const DECIMAL_TO_STRING: TyShape = TyShape::Fun(&DECIMAL, &STRING);
pub const DECIMAL_TO_FLOAT: TyShape = TyShape::Fun(&DECIMAL, &FLOAT);
pub const DECIMAL_TO_INT: TyShape = TyShape::Fun(&DECIMAL, &INT);
pub const DECIMAL_TO_BOOL: TyShape = TyShape::Fun(&DECIMAL, &BOOL);
pub const DECIMAL_TO_DECIMAL: TyShape = TyShape::Fun(&DECIMAL, &DECIMAL);
pub const INT_TO_DECIMAL_TO_STRING: TyShape = TyShape::Fun(&INT, &DECIMAL_TO_STRING);
pub const INT_TO_DECIMAL_TO_INT: TyShape = TyShape::Fun(&INT, &DECIMAL_TO_INT);
pub const DECIMAL_TO_DECIMAL_TO_DECIMAL: TyShape = TyShape::Fun(&DECIMAL, &DECIMAL_TO_DECIMAL);
pub const DECIMAL_TO_DECIMAL_TO_INT: TyShape = TyShape::Fun(&DECIMAL, &DECIMAL_TO_INT);
pub const DECIMAL_TO_DECIMAL_TO_BOOL: TyShape = TyShape::Fun(&DECIMAL, &DECIMAL_TO_BOOL);
pub const DECIMAL_TO_RESULT_ERR_DECIMAL: TyShape = TyShape::Fun(&DECIMAL, &RESULT_ERR_DECIMAL);
pub const DECIMAL_TO_DECIMAL_TO_RESULT_ERR_DECIMAL: TyShape =
    TyShape::Fun(&DECIMAL, &DECIMAL_TO_RESULT_ERR_DECIMAL);
pub const INT_TO_DECIMAL_TO_DECIMAL: TyShape = TyShape::Fun(&INT, &DECIMAL_TO_DECIMAL);
// `Decimal.formatWith : String -> String -> Int -> Decimal -> String`.
pub const STRING_TO_STRING_TO_INT_TO_DECIMAL_TO_STRING: TyShape = {
    const TAIL: TyShape = TyShape::Fun(&STRING, &INT_TO_DECIMAL_TO_STRING);
    TyShape::Fun(&STRING, &TAIL)
};
// `Money.format / formatWithCode : String -> Decimal -> String`.
pub const STRING_TO_DECIMAL_TO_STRING: TyShape = TyShape::Fun(&STRING, &DECIMAL_TO_STRING);
// `Money.allocate : Int -> Int -> Decimal -> List Decimal`.
pub const DECIMAL_TO_LIST_DECIMAL: TyShape = TyShape::Fun(&DECIMAL, &LIST_DECIMAL);
pub const INT_TO_DECIMAL_TO_LIST_DECIMAL: TyShape = TyShape::Fun(&INT, &DECIMAL_TO_LIST_DECIMAL);
pub const MONEY_ALLOCATE: TyShape = TyShape::Fun(&INT, &INT_TO_DECIMAL_TO_LIST_DECIMAL);
// `Money.setRate : String -> String -> Decimal -> Task Error ()`.
pub const DECIMAL_TO_TASK_UNIT: TyShape = TyShape::Fun(&DECIMAL, &TASK_UNIT);
pub const STRING_TO_DECIMAL_TO_TASK_UNIT: TyShape = TyShape::Fun(&STRING, &DECIMAL_TO_TASK_UNIT);
pub const MONEY_SET_RATE: TyShape = TyShape::Fun(&STRING, &STRING_TO_DECIMAL_TO_TASK_UNIT);
// `Money.getRate : String -> String -> Task Error Decimal`.
pub const TASK_DECIMAL: TyShape = TyShape::Con(BuiltinTag::Task, &[DECIMAL]);
pub const STRING_TO_TASK_DECIMAL: TyShape = TyShape::Fun(&STRING, &TASK_DECIMAL);
pub const MONEY_GET_RATE: TyShape = TyShape::Fun(&STRING, &STRING_TO_TASK_DECIMAL);
// `Money.hasRate : String -> String -> Task Error Bool`.
pub const MONEY_HAS_RATE: TyShape = TyShape::Fun(&STRING, &STRING_TO_TASK_BOOL);

// ── Ipe.App runtime-config front door / Ipe.Web settings. ──
pub const SETTING_A: TyShape = TyShape::Con(BuiltinTag::Setting, &[A]);
pub const SHAPE_WEB_TAG: TyShape = TyShape::Con(BuiltinTag::ShapeWeb, &[]);
pub const SETTING_WEB: TyShape = TyShape::Con(BuiltinTag::Setting, &[SHAPE_WEB_TAG]);
pub const HOST_MODE_TO_SETTING_A: TyShape = TyShape::Fun(&HOST_MODE, &SETTING_A);
pub const LOG_LEVEL_TO_SETTING_A: TyShape = TyShape::Fun(&LOG_LEVEL, &SETTING_A);
pub const SECRET_TO_SETTING_A: TyShape = TyShape::Fun(&SECRET, &SETTING_A);
pub const CSRF_MODE_TO_SETTING_WEB: TyShape = TyShape::Fun(&CSRF_MODE, &SETTING_WEB);
pub const INT_TO_SETTING_WEB: TyShape = TyShape::Fun(&INT, &SETTING_WEB);
pub const REVOCATION_MODE_TO_SETTING_WEB: TyShape = TyShape::Fun(&REVOCATION_MODE, &SETTING_WEB);
// `Web.appWith : List (Setting Web) -> WEB_APP_CFG -> Program Web msg`.
pub const LIST_SETTING_WEB: TyShape = TyShape::Con(BuiltinTag::List, &[SETTING_WEB]);
pub const WEB_APP_WITH: TyShape = {
    const CFG_TO_PROGRAM: TyShape = TyShape::Fun(&WEB_APP_CFG, &PROGRAM_WEB);
    TyShape::Fun(&LIST_SETTING_WEB, &CFG_TO_PROGRAM)
};
// `Web.route : String -> builder -> WebRoute page` (builder = B, page = A).
pub const WEB_ROUTE_A: TyShape = TyShape::Con(BuiltinTag::WebRoute, &[A]);
pub const B_TO_WEB_ROUTE_A: TyShape = TyShape::Fun(&B, &WEB_ROUTE_A);
pub const WEB_ROUTE_KERNEL: TyShape = TyShape::Fun(&STRING, &B_TO_WEB_ROUTE_A);
// `Web.pageLink : List (WebRoute page) -> List (Attribute msg)
//     -> { to : page, current : page, label : Element msg } -> Element msg`
// (msg = A, page = B).
pub const PAGE_LINK_CFG: TyShape = TyShape::Record {
    fields: &[
        (FieldTag::PageTo, &B),
        (FieldTag::PageCurrent, &B),
        (FieldTag::Label, &UI_ELEM_A),
    ],
    tail: RowTailShape::Closed,
};
pub const WEB_PAGE_LINK: TyShape = {
    const WEB_ROUTE_B: TyShape = TyShape::Con(BuiltinTag::WebRoute, &[B]);
    const LIST_WEB_ROUTE_B: TyShape = TyShape::Con(BuiltinTag::List, &[WEB_ROUTE_B]);
    const CFG_TO_ELEM: TyShape = TyShape::Fun(&PAGE_LINK_CFG, &UI_ELEM_A);
    const ATTRS_TO_CFG_TO_ELEM: TyShape = TyShape::Fun(&LIST_UI_ATTR_A, &CFG_TO_ELEM);
    TyShape::Fun(&LIST_WEB_ROUTE_B, &ATTRS_TO_CFG_TO_ELEM)
};
// `Web.renderStatic : (a -> Html b) -> a -> Task ()`.
pub const HTML_B: TyShape = TyShape::Con(BuiltinTag::Html, &[B]);
pub const A_TO_HTML_B: TyShape = TyShape::Fun(&A, &HTML_B);
pub const A_TO_TASK_UNIT: TyShape = TyShape::Fun(&A, &TASK_UNIT);
pub const WEB_RENDER_STATIC: TyShape = TyShape::Fun(&A_TO_HTML_B, &A_TO_TASK_UNIT);

// ── Ipe.Cache (the raw-Int-handle read/write kernels). ──
pub const TASK_MAYBE_B: TyShape = TyShape::Con(BuiltinTag::Task, &[MAYBE_B]);
pub const A_TO_TASK_MAYBE_B: TyShape = TyShape::Fun(&A, &TASK_MAYBE_B);
pub const CACHE_GET: TyShape = TyShape::Fun(&INT, &A_TO_TASK_MAYBE_B);
pub const B_TO_TASK_UNIT: TyShape = TyShape::Fun(&B, &TASK_UNIT);
pub const A_TO_B_TO_TASK_UNIT: TyShape = TyShape::Fun(&A, &B_TO_TASK_UNIT);
pub const CACHE_PUT: TyShape = TyShape::Fun(&INT, &A_TO_B_TO_TASK_UNIT);
pub const INT_TO_A_TO_TASK_UNIT: TyShape = TyShape::Fun(&INT, &A_TO_TASK_UNIT);
pub const CACHE_REMOVE: TyShape = INT_TO_A_TO_TASK_UNIT;
pub const CACHE_CLEAR: TyShape = TyShape::Fun(&INT, &TASK_UNIT);
pub const CACHE_SIZE: TyShape = TyShape::Fun(&INT, &TASK_INT);

// ── Ipe.Secret.use : Secret -> (String -> a) -> a. ──
// The callback `(String -> a)` sits in ARGUMENT position, distinct from
// the existing `STRING_TO_A_TO_A` (`String -> a -> a`).
pub const STRING_TO_A_ARROW_TO_A: TyShape = TyShape::Fun(&STRING_TO_A, &A);
pub const SECRET_USE: TyShape = TyShape::Fun(&SECRET, &STRING_TO_A_ARROW_TO_A);

// ── Ipe.Csv.parseStreamFromFile : Path -> Task (List (List String)). ──
pub const LIST_LIST_STRING_CSV: TyShape = TyShape::Con(BuiltinTag::List, &[LIST_STRING]);
pub const TASK_LIST_LIST_STRING: TyShape = TyShape::Con(BuiltinTag::Task, &[LIST_LIST_STRING_CSV]);
pub const CSV_PARSE_STREAM_FROM_FILE: TyShape = TyShape::Fun(&PATH, &TASK_LIST_LIST_STRING);

// ── Border.glow : Int -> Color -> Attribute msg. ──
pub const BORDER_GLOW: TyShape = TyShape::Fun(&INT, &COLOR_TO_UI_ATTR_A);

// ── Ipe.Db.Store query-algebra shapes. ──
// ADT applications over the store home (interpreted via `builtin_con_module`).
pub const STORE_A: TyShape = TyShape::Con(BuiltinTag::DbStore, &[A]);
pub const STORE_B: TyShape = TyShape::Con(BuiltinTag::DbStore, &[B]);
pub const DRAFT_A: TyShape = TyShape::Con(BuiltinTag::DbDraft, &[A]);
pub const JOINED_A_B: TyShape = TyShape::Con(BuiltinTag::DbJoined, &[A, B]);
pub const SELECT_C: TyShape = TyShape::Con(BuiltinTag::DbSelect, &[C]);
pub const POLICY_A: TyShape = TyShape::Con(BuiltinTag::DbPolicy, &[A]);
pub const COND_A: TyShape = TyShape::Con(BuiltinTag::DbCond, &[A]);
pub const CODEC_B: TyShape = TyShape::Con(BuiltinTag::Codec, &[B]);
pub const DB_ORDER: TyShape = TyShape::Con(BuiltinTag::DbOrder, &[]);
// `join : Store a -> (a -> k) -> Store b -> (b -> k) -> Joined a b`
// (k = var(2) = C).
pub const STORE_JOIN: TyShape = {
    const A_TO_C: TyShape = TyShape::Fun(&A, &C);
    const B_TO_C: TyShape = TyShape::Fun(&B, &C);
    const B_TO_C_TO_JOINED: TyShape = TyShape::Fun(&B_TO_C, &JOINED_A_B);
    const STORE_B_TO_REST: TyShape = TyShape::Fun(&STORE_B, &B_TO_C_TO_JOINED);
    const A_TO_C_TO_REST: TyShape = TyShape::Fun(&A_TO_C, &STORE_B_TO_REST);
    TyShape::Fun(&STORE_A, &A_TO_C_TO_REST)
};
// `select : ((a, b) -> row) -> Joined a b -> Select row` (row = var(2) = C).
pub const STORE_SELECT: TyShape = {
    const TUPLE_A_B: TyShape = TyShape::Tuple(&[A, B]);
    const TUPLE_TO_C: TyShape = TyShape::Fun(&TUPLE_A_B, &C);
    const JOINED_TO_SELECT: TyShape = TyShape::Fun(&JOINED_A_B, &SELECT_C);
    TyShape::Fun(&TUPLE_TO_C, &JOINED_TO_SELECT)
};
// `literal : t -> t` (t = var(0)).
pub const A_TO_A_IDENT: TyShape = TyShape::Fun(&A, &A);
// `upper / lower : String -> String` — reuse STRING_TO_STRING.
// `coalesce / add / sub / mul : a -> a -> a` (a = var(0)).
pub const A_TO_A_TO_A_STORE: TyShape = {
    const TAIL: TyShape = TyShape::Fun(&A, &A);
    TyShape::Fun(&A, &TAIL)
};
// Accessor query leaf: `(row -> t) -> t -> Cond row`
// (row = var(0), t = var(1)).
pub const A_TO_B_GETTER: TyShape = TyShape::Fun(&A, &B);
pub const B_TO_COND_A: TyShape = TyShape::Fun(&B, &COND_A);
pub const STORE_EQ_COL: TyShape = TyShape::Fun(&A_TO_B_GETTER, &B_TO_COND_A);
// `*By : Codec t -> (row -> t) -> t -> Cond row`.
pub const STORE_EQ_BY: TyShape = TyShape::Fun(&CODEC_B, &STORE_EQ_COL);
// `like / startsWith : (row -> String) -> String -> Cond row`.
pub const A_TO_STRING_GETTER: TyShape = TyShape::Fun(&A, &STRING);
pub const STRING_TO_COND_A: TyShape = TyShape::Fun(&STRING, &COND_A);
pub const STORE_LIKE: TyShape = TyShape::Fun(&A_TO_STRING_GETTER, &STRING_TO_COND_A);
// `isNull / notNull : (row -> t) -> Cond row`.
pub const STORE_IS_NULL: TyShape = TyShape::Fun(&A_TO_B_GETTER, &COND_A);
// `inList : (row -> t) -> List t -> Cond row`.
pub const LIST_B_TO_COND_A: TyShape = {
    const LIST_B_INNER: TyShape = TyShape::Con(BuiltinTag::List, &[B]);
    TyShape::Fun(&LIST_B_INNER, &COND_A)
};
pub const STORE_IN_LIST_COL: TyShape = TyShape::Fun(&A_TO_B_GETTER, &LIST_B_TO_COND_A);
// `inListBy : Codec t -> (row -> t) -> List t -> Cond row`.
pub const STORE_IN_LIST_BY: TyShape = TyShape::Fun(&CODEC_B, &STORE_IN_LIST_COL);
// Schema builders: `(row -> t) -> Draft row -> Draft row`.
pub const DRAFT_A_TO_DRAFT_A: TyShape = TyShape::Fun(&DRAFT_A, &DRAFT_A);
pub const STORE_SCHEMA_BUILDER: TyShape = TyShape::Fun(&A_TO_B_GETTER, &DRAFT_A_TO_DRAFT_A);
// `defaultText : (row -> String) -> String -> Draft row -> Draft row`.
pub const STRING_TO_DRAFT_A_TO_DRAFT_A: TyShape = TyShape::Fun(&STRING, &DRAFT_A_TO_DRAFT_A);
pub const STORE_DEFAULT_TEXT: TyShape =
    TyShape::Fun(&A_TO_STRING_GETTER, &STRING_TO_DRAFT_A_TO_DRAFT_A);
// `defaultInt : (row -> Int) -> Int -> Draft row -> Draft row`.
pub const A_TO_INT_GETTER: TyShape = TyShape::Fun(&A, &INT);
pub const INT_TO_DRAFT_A_TO_DRAFT_A: TyShape = TyShape::Fun(&INT, &DRAFT_A_TO_DRAFT_A);
pub const STORE_DEFAULT_INT: TyShape = TyShape::Fun(&A_TO_INT_GETTER, &INT_TO_DRAFT_A_TO_DRAFT_A);
// `compositePrimaryKey2 : (row -> a) -> (row -> b) -> Draft row -> Draft row`
// (row = var(0); each key column keeps its own field type).
pub const A_TO_C_GETTER: TyShape = TyShape::Fun(&A, &C);
pub const A_TO_D_GETTER: TyShape = TyShape::Fun(&A, &D);
pub const STORE_COMPOSITE_PK2_TAIL: TyShape = TyShape::Fun(&A_TO_C_GETTER, &DRAFT_A_TO_DRAFT_A);
pub const STORE_COMPOSITE_PK2: TyShape = TyShape::Fun(&A_TO_B_GETTER, &STORE_COMPOSITE_PK2_TAIL);
// `compositePrimaryKey3 : (row -> a) -> (row -> b) -> (row -> c) -> Draft row -> Draft row`.
pub const STORE_COMPOSITE_PK3_TAIL: TyShape = {
    const D_TAIL: TyShape = TyShape::Fun(&A_TO_D_GETTER, &DRAFT_A_TO_DRAFT_A);
    TyShape::Fun(&A_TO_C_GETTER, &D_TAIL)
};
pub const STORE_COMPOSITE_PK3: TyShape = TyShape::Fun(&A_TO_B_GETTER, &STORE_COMPOSITE_PK3_TAIL);
// Policy builders: `(row -> t) -> Policy row`.
pub const STORE_POLICY_BUILDER: TyShape = TyShape::Fun(&A_TO_B_GETTER, &POLICY_A);
// Correlated-subquery row-security ADTs (phantom in the row type).
pub const PRED_A: TyShape = TyShape::Con(BuiltinTag::DbPred, &[A]);
// `mask : (row -> t) -> Pred row -> Policy row -> Policy row` (row = A,
// t = B). The accessor names the masked column; the `Pred row` is the
// authorization predicate; the policy is refined with the masked column.
pub const STORE_MASK: TyShape = {
    const POLICY_A_TO_POLICY_A: TyShape = TyShape::Fun(&POLICY_A, &POLICY_A);
    const PRED_A_TO_POLICY_A_TO_POLICY_A: TyShape = TyShape::Fun(&PRED_A, &POLICY_A_TO_POLICY_A);
    TyShape::Fun(&A_TO_B_GETTER, &PRED_A_TO_POLICY_A_TO_POLICY_A)
};
pub const PRED_B: TyShape = TyShape::Con(BuiltinTag::DbPred, &[B]);
pub const SECURED_A: TyShape = TyShape::Con(BuiltinTag::DbSecured, &[A]);
// `correlate : t -> t -> Pred share` (t = var(0) = A, share = var(1) = B).
// Both arguments are column VALUES read directly at the call site
// (`correlate share.docRef doc.author`), sharing one column type `t` so a
// share-side column and an outer-side column of unequal type cannot be
// equated. The lowering intercept reads each argument structurally as a
// `.field` access on its binder; `existsIn` ties this `Pred share` result
// to its lambda's share binder.
pub const STORE_CORRELATE: TyShape = {
    const T_TO_PRED_SHARE: TyShape = TyShape::Fun(&A, &PRED_B);
    TyShape::Fun(&A, &T_TO_PRED_SHARE)
};
// `existsIn : Secured share -> (share -> row -> Pred share) -> Pred row`
// (share = var(0) = A, row = var(1) = B).
pub const STORE_EXISTS_IN: TyShape = {
    const ROW_TO_PRED_SHARE: TyShape = TyShape::Fun(&B, &PRED_A);
    const SHARE_TO_ROW_TO_PRED_SHARE: TyShape = TyShape::Fun(&A, &ROW_TO_PRED_SHARE);
    const LAMBDA_TO_PRED_ROW: TyShape = TyShape::Fun(&SHARE_TO_ROW_TO_PRED_SHARE, &PRED_B);
    TyShape::Fun(&SECURED_A, &LAMBDA_TO_PRED_ROW)
};
// `orderByLeft : (a -> k) -> Order -> Joined a b -> Joined a b` (k = var(2)).
pub const JOINED_TO_JOINED: TyShape = TyShape::Fun(&JOINED_A_B, &JOINED_A_B);
pub const ORDER_TO_JOINED_TO_JOINED: TyShape = TyShape::Fun(&DB_ORDER, &JOINED_TO_JOINED);
pub const STORE_ORDER_BY_LEFT: TyShape = {
    const A_TO_C: TyShape = TyShape::Fun(&A, &C);
    TyShape::Fun(&A_TO_C, &ORDER_TO_JOINED_TO_JOINED)
};
pub const STORE_ORDER_BY_RIGHT: TyShape = {
    const B_TO_C: TyShape = TyShape::Fun(&B, &C);
    TyShape::Fun(&B_TO_C, &ORDER_TO_JOINED_TO_JOINED)
};
