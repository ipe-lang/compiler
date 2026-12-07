//! Typed tables for super-type prim-set membership.
//!
//! Each primitive obligation (Number, Ord, `ComparableKey`, `SqlParam`, Append,
//! Interpolable) is declared once here. The unifier's head pin and the
//! resolved-type gate (`super_bounds_satisfied`, shared by a concrete pin and a
//! generic's use) read these tables through the `prim_satisfies_*` predicates
//! instead of restating the literal `matches!` arms.
//!
//! No obligation varies by site: an emitted ordering generic is
//! `PartialOrd + Clone` (no `Copy`), so every `comparable` type it admits at a
//! concrete pin it also admits through a type variable.

/// Prim names that satisfy the `number` super-type (`+`, `-`, `*`) — exactly
/// [`ipe_diagnostics::NUMBER_TYPES`], the table the help line names.
pub const NUMBER: &[&str] = &ipe_diagnostics::NUMBER_TYPES;

/// Prim names that satisfy `ord` (`< > <= >=`, sorting) — exactly
/// [`ipe_diagnostics::COMPARABLE_TYPES`], the table the help line names.
pub const ORD: &[&str] = &ipe_diagnostics::COMPARABLE_TYPES;

/// Prim names that satisfy the `comparable` key constraint (`Set` element /
/// `Dict` key at the Ipê type level).
///
/// `Float` is admitted here because Ipê's type system accepts it as
/// `comparable`; the Rust-backend reality that `f64` is neither `Hash` nor
/// `Eq` is enforced at lowering (see `ipe_lower`'s `float_key_rejected`).
/// Exactly [`ipe_diagnostics::COMPARABLE_TYPES`], the table the help line names.
pub const COMPARABLE_KEY: &[&str] = &ipe_diagnostics::COMPARABLE_TYPES;

/// Prim names that satisfy the SQL-bind-parameter constraint.
pub const SQL_PARAM: &[&str] = &ipe_diagnostics::SQL_PARAM_TYPES;

/// The bare scalar prim that satisfies `append` (the `++` operator on scalars).
///
/// `List _` is also appendable, but it carries a type argument and is checked
/// structurally at the call sites; only the bare-scalar membership lives here.
pub const APPEND_PRIM: &[&str] = &["String"];

/// Prim names that satisfy the interpolation constraint (`{{…}}` / `Log.*With`
/// attributes) — exactly [`ipe_diagnostics::INTERPOLABLE_TYPES`], the closed
/// scalar set the runtime's sealed `IpeInterpolate` trait is implemented for.
pub const INTERPOLABLE: &[&str] = &ipe_diagnostics::INTERPOLABLE_TYPES;

/// Whether primitive name `prim` satisfies super-type bound `bound` at
/// call-site `site`.
///
/// Returns `false` for `None` (non-bare-prim types do not satisfy prim-set
/// bounds via this table; structural checks such as `List _` for `append` are
/// handled at the call sites).
#[must_use]
#[inline]
pub fn prim_satisfies_number(prim: Option<&str>) -> bool {
    prim.is_some_and(|p| NUMBER.contains(&p))
}

#[must_use]
#[inline]
pub fn prim_satisfies_ord(prim: Option<&str>) -> bool {
    prim.is_some_and(|p| ORD.contains(&p))
}

#[must_use]
#[inline]
pub fn prim_satisfies_comparable_key(prim: Option<&str>) -> bool {
    prim.is_some_and(|p| COMPARABLE_KEY.contains(&p))
}

#[must_use]
#[inline]
pub fn prim_satisfies_sql_param(prim: Option<&str>) -> bool {
    prim.is_some_and(|p| SQL_PARAM.contains(&p))
}

#[must_use]
#[inline]
pub fn prim_satisfies_append_prim(prim: Option<&str>) -> bool {
    prim.is_some_and(|p| APPEND_PRIM.contains(&p))
}

#[must_use]
#[inline]
pub fn prim_satisfies_interpolable(prim: Option<&str>) -> bool {
    prim.is_some_and(|p| INTERPOLABLE.contains(&p))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_PRIMS: &[&str] = &["Int", "Float", "Char", "String", "Bool", "SqlValue", "Unit"];

    /// Every prim satisfies the exact bounds declared in the tables.
    #[test]
    fn super_bound_predicates_agree() {
        // NUMBER
        for p in ALL_PRIMS {
            let expected = NUMBER.contains(p);
            assert_eq!(
                prim_satisfies_number(Some(p)),
                expected,
                "NUMBER mismatch for {p}"
            );
        }
        assert!(!prim_satisfies_number(None));

        // ORD
        for p in ALL_PRIMS {
            let expected = ORD.contains(p);
            assert_eq!(
                prim_satisfies_ord(Some(p)),
                expected,
                "ORD mismatch for {p}"
            );
        }
        assert!(!prim_satisfies_ord(None));

        // COMPARABLE_KEY
        for p in ALL_PRIMS {
            let expected = COMPARABLE_KEY.contains(p);
            assert_eq!(
                prim_satisfies_comparable_key(Some(p)),
                expected,
                "COMPARABLE_KEY mismatch for {p}"
            );
        }

        // SQL_PARAM
        for p in ALL_PRIMS {
            let expected = SQL_PARAM.contains(p);
            assert_eq!(
                prim_satisfies_sql_param(Some(p)),
                expected,
                "SQL_PARAM mismatch for {p}"
            );
        }

        // APPEND_PRIM
        for p in ALL_PRIMS {
            let expected = APPEND_PRIM.contains(p);
            assert_eq!(
                prim_satisfies_append_prim(Some(p)),
                expected,
                "APPEND_PRIM mismatch for {p}"
            );
        }

        // INTERPOLABLE
        for p in ALL_PRIMS {
            let expected = INTERPOLABLE.contains(p);
            assert_eq!(
                prim_satisfies_interpolable(Some(p)),
                expected,
                "INTERPOLABLE mismatch for {p}"
            );
        }
        assert!(!prim_satisfies_interpolable(None));
    }

    /// The interpolation set is exactly the five scalars — `Unit` and
    /// `SqlValue` (and every non-bare-prim type) are refused.
    #[test]
    fn interpolable_is_exactly_the_five_scalars() {
        for p in ["String", "Int", "Float", "Bool", "Char"] {
            assert!(prim_satisfies_interpolable(Some(p)), "{p} must interpolate");
        }
        for p in ["Unit", "SqlValue", "List", "Maybe", "Secret", "Request"] {
            assert!(
                !prim_satisfies_interpolable(Some(p)),
                "{p} must not interpolate"
            );
        }
    }

    /// The ordering set is exactly the `comparable` scalars: `String` is in it
    /// (an ordering generic is `PartialOrd + Clone`, never `Copy`), and `Unit`
    /// and `SqlValue` are not.
    #[test]
    fn ord_is_exactly_the_comparable_scalars() {
        for p in ["Int", "Float", "Char", "String", "Bool"] {
            assert!(prim_satisfies_ord(Some(p)), "{p} must order");
        }
        for p in ["Unit", "SqlValue", "List", "Maybe"] {
            assert!(!prim_satisfies_ord(Some(p)), "{p} must not order");
        }
    }
}
