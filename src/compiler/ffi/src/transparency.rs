//! The transparent-or-opaque representation decision — made ONCE, at decode.
//!
//! The inspector reports per-type structural FACTS (`types` in the inspection
//! document): member lists, the `#[non_exhaustive]` fact, and a hidden-members
//! fact. This module is the decode boundary that turns those facts into the
//! per-type representation classification of the FFI design's representation
//! axis: a type decodes **transparent** (a Rust struct surfaces as an Ipê
//! record, a Rust enum as an Ipê closed union) only when every fact
//! affirmatively qualifies — every member visible, every member type an exact
//! identity carrier, every name a validated identifier, the member set a
//! stable contract. Anything less keeps today's sound default: an **opaque**
//! nominal handle, with the disqualifying reason recorded for the coverage
//! ledger (over-drop is only honest when every drop names its reason).
//!
//! Fail-closed in both layers: the inspector reads detection failure as the
//! disqualifying fact, and this decode refuses any entry it cannot fully
//! validate — a forged or corrupted `types` entry can only ever produce an
//! opaque type, never an unsound transparent one.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

use crate::carrier::{Carrier, EnumDef, ScalarCarrier, StructDef};
use crate::naming::{IdentPath, RustIdent};

// ── wire layer ──────────────────────────────────────────────────────────────

/// One reported member on the wire: a struct field or a variant payload slot.
#[derive(Debug, Deserialize)]
pub(crate) struct WireTypeMember {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    ty: String,
    #[serde(default, rename = "rustType")]
    rust_type: String,
}

/// One reported enum variant on the wire.
#[derive(Debug, Deserialize)]
pub(crate) struct WireTypeVariant {
    #[serde(default)]
    name: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    members: Vec<WireTypeMember>,
}

/// One reported foreign type's structural facts on the wire.
#[derive(Debug, Deserialize)]
pub(crate) struct WireForeignType {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "rustPath")]
    rust_path: String,
    #[serde(default)]
    kind: String,
    #[serde(default, rename = "nonExhaustive")]
    non_exhaustive: bool,
    #[serde(default, rename = "hiddenMembers")]
    hidden_members: bool,
    #[serde(default)]
    fields: Vec<WireTypeMember>,
    #[serde(default)]
    variants: Vec<WireTypeVariant>,
}

// ── domain layer ────────────────────────────────────────────────────────────

/// A named member of a transparent foreign type: the Rust field name (also
/// the Ipê record field name) and its identity carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignMember {
    /// The validated member name.
    pub name: RustIdent,
    /// The member's scalar carrier — identical spelling on both sides of the
    /// boundary, so conversion glue is a total field-for-field move.
    pub carrier: ScalarCarrier,
}

/// The payload of one transparent enum variant.
///
/// Unit variants carry nothing, tuple variants carry positional carriers,
/// struct variants named members — a members-on-unit or names-on-tuple
/// confusion is unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForeignVariantPayload {
    /// No payload.
    Unit,
    /// Positional payload carriers, in declaration order.
    Tuple(Vec<ScalarCarrier>),
    /// Named payload members, in declaration order.
    Struct(Vec<ForeignMember>),
}

/// One variant of a transparent foreign enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignVariant {
    /// The validated, capitalized variant name (also the Ipê union ctor).
    pub name: RustIdent,
    /// The validated payload shape.
    pub payload: ForeignVariantPayload,
}

/// A foreign type that decoded transparent — the Ipê program sees its
/// structure instead of holding a sealed handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransparentType {
    /// A named-field Rust struct surfacing as an Ipê record.
    Struct {
        /// The validated, capitalized Ipê-visible nominal.
        name: RustIdent,
        /// The validated Rust path the conversion glue references.
        rust_path: IdentPath,
        /// The full field set, in declaration order.
        fields: Vec<ForeignMember>,
    },
    /// A Rust enum surfacing as an Ipê closed union, exhaustiveness intact.
    Enum {
        /// The validated, capitalized Ipê-visible nominal.
        name: RustIdent,
        /// The validated Rust path the conversion glue references.
        rust_path: IdentPath,
        /// The full variant set, in declaration order.
        variants: Vec<ForeignVariant>,
    },
}

impl TransparentType {
    /// The Ipê-visible nominal.
    #[must_use]
    pub const fn name(&self) -> &RustIdent {
        match self {
            Self::Struct { name, .. } | Self::Enum { name, .. } => name,
        }
    }

    /// The validated Rust path the conversion glue references.
    #[must_use]
    pub const fn rust_path(&self) -> &IdentPath {
        match self {
            Self::Struct { rust_path, .. } | Self::Enum { rust_path, .. } => rust_path,
        }
    }
}

/// Where a struct member or struct-variant member sits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberContext {
    /// A struct field.
    Field,
    /// A member of the named struct variant.
    Variant(RustIdent),
}

impl fmt::Display for MemberContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Field => f.write_str("field"),
            Self::Variant(name) => write!(f, "variant `{name}`"),
        }
    }
}

/// Where a `define` carrier sits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefineSite {
    /// A struct field.
    Field(RustIdent),
    /// A positional slot of an enum variant.
    VariantSlot {
        /// The variant.
        variant: RustIdent,
        /// The zero-based slot position.
        index: usize,
    },
}

impl fmt::Display for DefineSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Field(name) => write!(f, "field `{name}`"),
            Self::VariantSlot { variant, index } => {
                write!(f, "variant `{variant}` slot {index}")
            }
        }
    }
}

/// Why a type stays an opaque handle instead of surfacing transparently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransparencyError {
    /// A reported member name is not an identifier.
    MemberNameIllegal {
        /// The member's position.
        context: MemberContext,
        /// The reported name.
        name: String,
    },
    /// A member name cannot be an Ipê record field.
    MemberNotLowercase {
        /// The member's position.
        context: MemberContext,
        /// The member.
        name: RustIdent,
    },
    /// A member name is a Rust or Ipê keyword.
    MemberReserved {
        /// The member's position.
        context: MemberContext,
        /// The member.
        name: RustIdent,
    },
    /// A member type is outside the identity carrier set.
    MemberCarrier {
        /// The member's position.
        context: MemberContext,
        /// The member.
        name: RustIdent,
        /// The reported Ipê spelling.
        ipe: String,
        /// The reported Rust spelling.
        rust: String,
    },
    /// A reported variant name is not an identifier.
    VariantNameIllegal {
        /// The reported name.
        name: String,
    },
    /// A variant name cannot be an Ipê union constructor.
    VariantNotCapitalized {
        /// The variant.
        variant: RustIdent,
    },
    /// A unit variant reports members.
    UnitVariantWithMembers {
        /// The variant.
        variant: RustIdent,
    },
    /// A tuple slot's reported name is not its position.
    TupleSlotMisnamed {
        /// The variant.
        variant: RustIdent,
        /// The zero-based slot position.
        index: usize,
        /// The reported name.
        name: String,
    },
    /// A tuple slot type is outside the identity carrier set.
    TupleSlotCarrier {
        /// The variant.
        variant: RustIdent,
        /// The zero-based slot position.
        index: usize,
        /// The reported Ipê spelling.
        ipe: String,
        /// The reported Rust spelling.
        rust: String,
    },
    /// A tuple variant reports no slots.
    TupleWithoutSlots {
        /// The variant.
        variant: RustIdent,
    },
    /// A struct variant reports no members.
    StructVariantWithoutMembers {
        /// The variant.
        variant: RustIdent,
    },
    /// A variant kind this decode does not know.
    UnknownVariantKind {
        /// The variant.
        variant: RustIdent,
        /// The reported kind.
        kind: String,
    },
    /// The type is `#[non_exhaustive]`.
    NonExhaustive,
    /// The type has members the inspection cannot report.
    HiddenMembers,
    /// A reported type name is not an identifier.
    TypeNameIllegal {
        /// The reported name.
        name: String,
    },
    /// A type name is not capitalized.
    TypeNameNotCapitalized {
        /// The type.
        name: RustIdent,
    },
    /// A type name shadows an Ipê builtin type.
    TypeNameShadowsBuiltin {
        /// The type.
        name: RustIdent,
    },
    /// A `define` type named `Self`.
    SelfTypeName,
    /// A reported Rust path is not an identifier path.
    RustPathIllegal {
        /// The reported path.
        path: String,
    },
    /// An inspected Rust path without a crate qualifier.
    RustPathUnqualified {
        /// The path.
        path: IdentPath,
    },
    /// A struct entry reporting variants.
    StructWithVariants,
    /// An inspected struct reporting no fields.
    NoReportedFields,
    /// A `define` struct declaring no fields.
    NoDeclaredFields,
    /// An enum entry reporting fields.
    EnumWithFields,
    /// An inspected enum reporting no variants.
    NoVariants,
    /// The one unit variant is named like its type.
    SoleUnitPlaceholder {
        /// The variant.
        variant: RustIdent,
    },
    /// A type kind this decode does not know.
    UnknownTypeKind {
        /// The reported kind.
        kind: String,
    },
    /// A `define` field name cannot be an Ipê record field.
    DefineFieldNotLowercase {
        /// The field.
        name: RustIdent,
    },
    /// A `define` field name is a Rust or Ipê keyword.
    DefineFieldReserved {
        /// The field.
        name: RustIdent,
    },
    /// A `define` carrier is outside the identity set.
    DefineCarrier {
        /// The carrier's position.
        site: DefineSite,
        /// The carrier's Ipê spelling.
        ty: String,
    },
    /// A `define` variant named `Self`.
    ReservedSelfVariant,
    /// A `define` nominal that is not a legal path.
    NominalNotPath {
        /// The nominal.
        name: RustIdent,
    },
    /// Two reported types claim one nominal.
    DuplicateNominal {
        /// The nominal.
        name: String,
    },
    /// A transparent and a non-transparent type claim one nominal.
    MixedNominal {
        /// The nominal.
        name: String,
    },
    /// Another `define` surface holds the type at a member seam.
    HeldByDefineSurface,
    /// An inspected foreign type claims the same nominal.
    ClaimedByImport,
}

impl fmt::Display for TransparencyError {
    #[allow(clippy::too_many_lines)] // one declarative arm per cause
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberNameIllegal { context, name } => {
                write!(
                    f,
                    "{context} member name {name:?} is not a legal identifier"
                )
            }
            Self::MemberNotLowercase { context, name } => write!(
                f,
                "{context} member `{name}` is not lowercase-led (required of an Ipê record field)"
            ),
            Self::MemberReserved { context, name } => {
                write!(f, "{context} member `{name}` is a reserved keyword")
            }
            Self::MemberCarrier {
                context,
                name,
                ipe,
                rust,
            } => write!(
                f,
                "{context} member `{name}` type ({ipe}, {rust}) is outside the identity carrier set"
            ),
            Self::VariantNameIllegal { name } => {
                write!(f, "variant name {name:?} is not a legal identifier")
            }
            Self::VariantNotCapitalized { variant } => write!(
                f,
                "variant `{variant}` is not capitalized (required of an Ipê union constructor)"
            ),
            Self::UnitVariantWithMembers { variant } => {
                write!(f, "variant `{variant}` is unit-kind but reports members")
            }
            Self::TupleSlotMisnamed {
                variant,
                index,
                name,
            } => write!(
                f,
                "variant `{variant}` tuple slot {index} is misnamed {name:?}"
            ),
            Self::TupleSlotCarrier {
                variant,
                index,
                ipe,
                rust,
            } => write!(
                f,
                "variant `{variant}` slot {index} type ({ipe}, {rust}) is outside the identity \
                 carrier set"
            ),
            Self::TupleWithoutSlots { variant } => {
                write!(f, "variant `{variant}` is tuple-kind but reports no slots")
            }
            Self::StructVariantWithoutMembers { variant } => write!(
                f,
                "variant `{variant}` is struct-kind but reports no members"
            ),
            Self::UnknownVariantKind { variant, kind } => {
                write!(f, "variant `{variant}` has unknown kind {kind:?}")
            }
            Self::NonExhaustive => {
                f.write_str("#[non_exhaustive]: the member set is not a stable contract")
            }
            Self::HiddenMembers => f.write_str("has private, hidden, or unreportable members"),
            Self::TypeNameIllegal { name } => {
                write!(f, "type name {name:?} is not a legal identifier")
            }
            Self::TypeNameNotCapitalized { name } => {
                write!(f, "type name `{name}` is not capitalized")
            }
            Self::TypeNameShadowsBuiltin { name } => {
                write!(f, "type name `{name}` shadows an Ipê builtin type")
            }
            Self::SelfTypeName => f.write_str("type name `Self` is reserved"),
            Self::RustPathIllegal { path } => {
                write!(f, "Rust path {path:?} is not a legal identifier path")
            }
            Self::RustPathUnqualified { path } => {
                write!(f, "Rust path `{}` has no crate qualifier", path.as_str())
            }
            Self::StructWithVariants => f.write_str("struct entry reports enum variants"),
            Self::NoReportedFields => f.write_str("reports no fields"),
            Self::NoDeclaredFields => f.write_str("has no fields"),
            Self::EnumWithFields => f.write_str("enum entry reports struct fields"),
            Self::NoVariants => f.write_str("reports no variants"),
            Self::SoleUnitPlaceholder { variant } => write!(
                f,
                "sole unit variant `{variant}` spells the opaque-handle placeholder declaration"
            ),
            Self::UnknownTypeKind { kind } => write!(f, "unknown type kind {kind:?}"),
            Self::DefineFieldNotLowercase { name } => write!(
                f,
                "field `{name}` is not lowercase-led (required of an Ipê record field)"
            ),
            Self::DefineFieldReserved { name } => {
                write!(f, "field `{name}` is a reserved keyword")
            }
            Self::DefineCarrier { site, ty } => {
                write!(f, "{site} type `{ty}` is outside the identity carrier set")
            }
            Self::ReservedSelfVariant => f.write_str("variant name `Self` is reserved"),
            Self::NominalNotPath { name } => write!(f, "nominal `{name}` is not a legal path"),
            Self::DuplicateNominal { name } => {
                write!(f, "two reported types claim the nominal `{name}`")
            }
            Self::MixedNominal { name } => write!(
                f,
                "the nominal `{name}` is also claimed by a non-transparent reported type"
            ),
            Self::HeldByDefineSurface => f.write_str(
                "another define surface holds it as an opaque handle — a seam the conversion \
                 glue does not cover",
            ),
            Self::ClaimedByImport => {
                f.write_str("an inspected foreign type of the crate claims the same nominal")
            }
        }
    }
}

impl std::error::Error for TransparencyError {}

/// One coverage row for a reported type that stays opaque: the nominal and
/// the disqualifying fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueTypeReason {
    /// The Ipê-visible nominal as reported (unvalidated — display only).
    pub name: String,
    /// Why the type stays an opaque handle.
    pub reason: TransparencyError,
}

/// The decoded representation axis for one package: which reported types
/// surface transparently, and why each remaining reported type stays opaque.
///
/// A type the inspector reported nothing for appears in neither list — it is
/// opaque by default and was never a candidate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForeignTypeCatalog {
    transparent: BTreeMap<String, TransparentType>,
    opaque: Vec<OpaqueTypeReason>,
}

impl ForeignTypeCatalog {
    /// The types that decoded transparent, keyed by Ipê-visible nominal.
    #[must_use]
    pub const fn transparent(&self) -> &BTreeMap<String, TransparentType> {
        &self.transparent
    }

    /// The reported types that stay opaque, each with its reason.
    #[must_use]
    pub fn opaque_reasons(&self) -> &[OpaqueTypeReason] {
        &self.opaque
    }

    /// Classify every reported type. Per-entry failure is never a package
    /// failure: the entry falls back to opaque with its reason recorded.
    pub(crate) fn classify(wire: &[WireForeignType]) -> Self {
        let mut transparent: BTreeMap<String, TransparentType> = BTreeMap::new();
        let mut opaque: Vec<OpaqueTypeReason> = Vec::new();
        // Two entries claiming one nominal are ambiguous — neither may
        // surface structure under that name.
        let mut duplicated: Vec<String> = Vec::new();
        for w in wire {
            match classify_one(w) {
                Ok(t) => {
                    let key = t.name().as_str().to_owned();
                    if transparent.insert(key.clone(), t).is_some() {
                        duplicated.push(key);
                    }
                }
                Err(reason) => opaque.push(OpaqueTypeReason {
                    name: w.name.clone(),
                    reason,
                }),
            }
        }
        for name in duplicated {
            transparent.remove(&name);
            opaque.push(OpaqueTypeReason {
                reason: TransparencyError::DuplicateNominal { name: name.clone() },
                name,
            });
        }
        // The MIXED collision poisons too: a nominal claimed by one
        // transparent entry and one refused-to-opaque entry (two same-leaf
        // types from different modules, one qualifying) is the same Ipê-side
        // ambiguity — the record and the opaque handle would share a name.
        let mixed: Vec<String> = transparent
            .keys()
            .filter(|k| opaque.iter().any(|r| &r.name == *k))
            .cloned()
            .collect();
        for name in mixed {
            transparent.remove(&name);
            opaque.push(OpaqueTypeReason {
                reason: TransparencyError::MixedNominal { name: name.clone() },
                name,
            });
        }
        Self {
            transparent,
            opaque,
        }
    }
}

/// The identity-carrier pairs a transparent member may cross with: the Ipê
/// spelling and the Rust spelling must BOTH match one closed pair, so the
/// record surface and the conversion glue agree by construction and no
/// coercion (saturating, narrowing, or otherwise) ever hides inside a
/// transparent member.
fn member_carrier(ipe: &str, rust: &str) -> Option<ScalarCarrier> {
    match (ipe, rust) {
        ("Int", "i64") => Some(ScalarCarrier::Int),
        ("Float", "f64") => Some(ScalarCarrier::Float),
        ("Bool", "bool") => Some(ScalarCarrier::Bool),
        ("Char", "char") => Some(ScalarCarrier::Char),
        ("String", "String") => Some(ScalarCarrier::Str),
        _ => None,
    }
}

/// `true` when `name` can never be a member name.
///
/// Refuses every Rust keyword (a rendered `value.match` would not parse) and
/// every Ipê keyword (the lexer's own table — the record field would not parse
/// Ipê-side). [`RustIdent`] checks charset only, so the keyword gate lives here
/// at the classification.
fn is_reserved_member_name(name: &str) -> bool {
    ipe_intern::is_rust_keyword(name) || ipe_parse::is_keyword(name)
}

/// Validate one named member (a struct field or a struct-variant member).
fn named_member(
    context: &MemberContext,
    m: &WireTypeMember,
) -> Result<ForeignMember, TransparencyError> {
    let name = RustIdent::parse(&m.name).map_err(|_| TransparencyError::MemberNameIllegal {
        context: context.clone(),
        name: m.name.clone(),
    })?;
    if !name.as_str().starts_with(|c: char| c.is_ascii_lowercase()) {
        return Err(TransparencyError::MemberNotLowercase {
            context: context.clone(),
            name,
        });
    }
    if is_reserved_member_name(name.as_str()) {
        return Err(TransparencyError::MemberReserved {
            context: context.clone(),
            name,
        });
    }
    let Some(carrier) = member_carrier(&m.ty, &m.rust_type) else {
        return Err(TransparencyError::MemberCarrier {
            context: context.clone(),
            name,
            ipe: m.ty.clone(),
            rust: m.rust_type.clone(),
        });
    };
    Ok(ForeignMember { name, carrier })
}

/// Validate one enum variant against its declared kind.
fn variant(v: &WireTypeVariant) -> Result<ForeignVariant, TransparencyError> {
    let name = RustIdent::parse(&v.name).map_err(|_| TransparencyError::VariantNameIllegal {
        name: v.name.clone(),
    })?;
    if !name.as_str().starts_with(|c: char| c.is_ascii_uppercase()) {
        return Err(TransparencyError::VariantNotCapitalized { variant: name });
    }
    let payload = match v.kind.as_str() {
        "unit" => {
            if !v.members.is_empty() {
                return Err(TransparencyError::UnitVariantWithMembers { variant: name });
            }
            ForeignVariantPayload::Unit
        }
        "tuple" => {
            let mut carriers = Vec::with_capacity(v.members.len());
            for (i, m) in v.members.iter().enumerate() {
                // A tuple slot's reported name is its decimal position; a
                // mismatch means the member list is not in declaration order.
                if m.name != i.to_string() {
                    return Err(TransparencyError::TupleSlotMisnamed {
                        variant: name,
                        index: i,
                        name: m.name.clone(),
                    });
                }
                let Some(carrier) = member_carrier(&m.ty, &m.rust_type) else {
                    return Err(TransparencyError::TupleSlotCarrier {
                        variant: name,
                        index: i,
                        ipe: m.ty.clone(),
                        rust: m.rust_type.clone(),
                    });
                };
                carriers.push(carrier);
            }
            if carriers.is_empty() {
                return Err(TransparencyError::TupleWithoutSlots { variant: name });
            }
            ForeignVariantPayload::Tuple(carriers)
        }
        "struct" => {
            if v.members.is_empty() {
                return Err(TransparencyError::StructVariantWithoutMembers { variant: name });
            }
            let context = MemberContext::Variant(name.clone());
            let members = v
                .members
                .iter()
                .map(|m| named_member(&context, m))
                .collect::<Result<Vec<_>, _>>()?;
            ForeignVariantPayload::Struct(members)
        }
        other => {
            return Err(TransparencyError::UnknownVariantKind {
                kind: other.to_owned(),
                variant: name,
            });
        }
    };
    Ok(ForeignVariant { name, payload })
}

/// Classify one reported type: transparent when every fact affirmatively
/// qualifies, else the disqualifying reason.
fn classify_one(w: &WireForeignType) -> Result<TransparentType, TransparencyError> {
    if w.non_exhaustive {
        return Err(TransparencyError::NonExhaustive);
    }
    if w.hidden_members {
        return Err(TransparencyError::HiddenMembers);
    }
    let name = RustIdent::parse(&w.name).map_err(|_| TransparencyError::TypeNameIllegal {
        name: w.name.clone(),
    })?;
    if !name.as_str().starts_with(|c: char| c.is_ascii_uppercase()) {
        return Err(TransparencyError::TypeNameNotCapitalized { name });
    }
    if crate::naming::IPE_BUILTIN_HEADS.contains(&name.as_str()) {
        return Err(TransparencyError::TypeNameShadowsBuiltin { name });
    }
    let rust_path =
        IdentPath::parse(&w.rust_path).map_err(|_| TransparencyError::RustPathIllegal {
            path: w.rust_path.clone(),
        })?;
    // A bare (single-segment) Rust path is reserved for define-defined types,
    // whose crate-local module path resolves downstream where the cache slug
    // is known. An inspected crate type always carries its crate qualifier, so
    // a bare import path is a malformed report, not a resolvable type.
    if !rust_path.as_str().contains("::") {
        return Err(TransparencyError::RustPathUnqualified { path: rust_path });
    }
    match w.kind.as_str() {
        "struct" => {
            if !w.variants.is_empty() {
                return Err(TransparencyError::StructWithVariants);
            }
            if w.fields.is_empty() {
                // An empty record surfaces nothing the opaque handle does not.
                return Err(TransparencyError::NoReportedFields);
            }
            let fields = w
                .fields
                .iter()
                .map(|m| named_member(&MemberContext::Field, m))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(TransparentType::Struct {
                name,
                rust_path,
                fields,
            })
        }
        "enum" => {
            if !w.fields.is_empty() {
                return Err(TransparencyError::EnumWithFields);
            }
            if w.variants.is_empty() {
                return Err(TransparencyError::NoVariants);
            }
            let variants = w
                .variants
                .iter()
                .map(variant)
                .collect::<Result<Vec<_>, _>>()?;
            // A sole unit variant named like its type renders exactly the
            // opaque-handle placeholder (`type N = N`), so the two module
            // shapes could no longer be told apart downstream — the lowerer
            // and the conversion glue would disagree on the representation.
            // Refuse transparency; the opaque handle loses nothing here (a
            // one-unit-variant enum carries no data).
            if let [only] = variants.as_slice()
                && only.payload == ForeignVariantPayload::Unit
                && only.name.as_str() == name.as_str()
            {
                return Err(TransparencyError::SoleUnitPlaceholder {
                    variant: only.name.clone(),
                });
            }
            Ok(TransparentType::Enum {
                name,
                rust_path,
                variants,
            })
        }
        other => Err(TransparencyError::UnknownTypeKind {
            kind: other.to_owned(),
        }),
    }
}

// ── define-defined types (the write side of the representation axis) ────────
//
// A `[[rust.define.struct/enum]]` type whose every member is an identity
// carrier is definitionally transparent: Ipê authored the shape, so the same
// record/union surface and conversion glue that serve a transparent IMPORT
// serve it too. The classification below applies the SAME member gates the
// import path uses; anything less than full qualification keeps the sound
// opaque-nominal default, with the reason recorded for the coverage ledger.
//
// A define-defined type lives at `crate::ffi::<slug>::<Name>` in the emitted
// app crate; the slug is unknown at this layer, so the recorded `rust_path`
// is the BARE nominal — the established define convention — and the glue
// assembler resolves it crate-locally where the slug is known. The import
// classification refuses bare paths, so the two provenances cannot blur.

/// The identity [`ScalarCarrier`] for a define member, or the refusal reason.
///
/// `Bytes` and opaque handles are outside the identity set the record/union
/// conversion glue moves field-for-field, so they disqualify transparency
/// (the member is still a legal OPAQUE define carrier).
fn identity_scalar(site: DefineSite, c: &Carrier) -> Result<ScalarCarrier, TransparencyError> {
    match c {
        Carrier::Int => Ok(ScalarCarrier::Int),
        Carrier::Float => Ok(ScalarCarrier::Float),
        Carrier::Bool => Ok(ScalarCarrier::Bool),
        Carrier::Char => Ok(ScalarCarrier::Char),
        Carrier::Str => Ok(ScalarCarrier::Str),
        Carrier::Bytes | Carrier::Opaque(_) => Err(TransparencyError::DefineCarrier {
            site,
            ty: c.ipe_surface().to_owned(),
        }),
    }
}

/// Validate a define type's own nominal for the transparent surface.
fn define_nominal(name: &RustIdent) -> Result<(), TransparencyError> {
    if !name.as_str().starts_with(|c: char| c.is_ascii_uppercase()) {
        return Err(TransparencyError::TypeNameNotCapitalized { name: name.clone() });
    }
    if name.as_str() == "Self" {
        return Err(TransparencyError::SelfTypeName);
    }
    if crate::naming::IPE_BUILTIN_HEADS.contains(&name.as_str()) {
        return Err(TransparencyError::TypeNameShadowsBuiltin { name: name.clone() });
    }
    Ok(())
}

/// Classify one `define.struct` for the transparent record surface:
/// transparent when every fact affirmatively qualifies, else the reason it
/// stays an opaque nominal.
///
/// # Errors
///
/// The first disqualifying fact.
pub fn classify_define_struct(def: &StructDef) -> Result<TransparentType, TransparencyError> {
    define_nominal(&def.name)?;
    if def.fields.is_empty() {
        // An empty record surfaces nothing the opaque handle does not.
        return Err(TransparencyError::NoDeclaredFields);
    }
    let mut fields = Vec::with_capacity(def.fields.len());
    for (fname, carrier) in &def.fields {
        if !fname.as_str().starts_with(|c: char| c.is_ascii_lowercase()) {
            return Err(TransparencyError::DefineFieldNotLowercase {
                name: fname.clone(),
            });
        }
        if is_reserved_member_name(fname.as_str()) {
            return Err(TransparencyError::DefineFieldReserved {
                name: fname.clone(),
            });
        }
        let carrier = identity_scalar(DefineSite::Field(fname.clone()), carrier)?;
        fields.push(ForeignMember {
            name: fname.clone(),
            carrier,
        });
    }
    let rust_path =
        IdentPath::parse(def.name.as_str()).map_err(|_| TransparencyError::NominalNotPath {
            name: def.name.clone(),
        })?;
    Ok(TransparentType::Struct {
        name: def.name.clone(),
        rust_path,
        fields,
    })
}

/// Classify one `define.enum` for the transparent closed-union surface:
/// transparent when every fact affirmatively qualifies, else the reason it
/// stays an opaque nominal.
///
/// # Errors
///
/// The first disqualifying fact.
pub fn classify_define_enum(def: &EnumDef) -> Result<TransparentType, TransparencyError> {
    define_nominal(&def.name)?;
    let mut variants = Vec::with_capacity(def.variants.len());
    for v in &def.variants {
        if !v
            .name
            .as_str()
            .starts_with(|c: char| c.is_ascii_uppercase())
        {
            return Err(TransparencyError::VariantNotCapitalized {
                variant: v.name.clone(),
            });
        }
        if v.name.as_str() == "Self" {
            return Err(TransparencyError::ReservedSelfVariant);
        }
        let payload = if v.payload.is_empty() {
            ForeignVariantPayload::Unit
        } else {
            let mut carriers = Vec::with_capacity(v.payload.len());
            for (i, c) in v.payload.iter().enumerate() {
                let site = DefineSite::VariantSlot {
                    variant: v.name.clone(),
                    index: i,
                };
                carriers.push(identity_scalar(site, c)?);
            }
            ForeignVariantPayload::Tuple(carriers)
        };
        variants.push(ForeignVariant {
            name: v.name.clone(),
            payload,
        });
    }
    // A sole unit variant named like its type spells the opaque-handle
    // placeholder declaration (`type N = N`) — the same ambiguity the import
    // classification refuses, refused here for the same reason.
    if let [only] = variants.as_slice()
        && only.payload == ForeignVariantPayload::Unit
        && only.name.as_str() == def.name.as_str()
    {
        return Err(TransparencyError::SoleUnitPlaceholder {
            variant: only.name.clone(),
        });
    }
    let rust_path =
        IdentPath::parse(def.name.as_str()).map_err(|_| TransparencyError::NominalNotPath {
            name: def.name.clone(),
        })?;
    Ok(TransparentType::Enum {
        name: def.name.clone(),
        rust_path,
        variants,
    })
}

#[cfg(test)]
#[allow(clippy::panic, reason = "test assertions")]
mod tests {
    use super::*;

    /// Every lexer keyword and every Rust keyword is a reserved member name.
    #[test]
    fn every_keyword_is_a_reserved_member_name() {
        for kw in ipe_parse::KEYWORDS.iter().chain(ipe_intern::RUST_KEYWORDS) {
            assert!(is_reserved_member_name(kw), "{kw:?} not reserved");
        }
        assert!(is_reserved_member_name("foreign"));
        assert!(!is_reserved_member_name("port"));
    }

    fn decode_types(v: &serde_json::Value) -> Vec<WireForeignType> {
        serde_json::from_value(v.clone()).expect("wire decode")
    }

    fn point_and_shade() -> serde_json::Value {
        serde_json::json!([
            {
                "name": "Point",
                "rustPath": "tm::Point",
                "kind": "struct",
                "fields": [
                    {"name": "x", "type": "Int", "rustType": "i64"},
                    {"name": "y", "type": "Float", "rustType": "f64"}
                ]
            },
            {
                "name": "Shade",
                "rustPath": "tm::Shade",
                "kind": "enum",
                "variants": [
                    {"name": "On", "kind": "unit"},
                    {"name": "Level", "kind": "tuple",
                     "members": [{"name": "0", "type": "Int", "rustType": "i64"}]},
                    {"name": "Mix", "kind": "struct",
                     "members": [{"name": "amount", "type": "Int", "rustType": "i64"}]}
                ]
            }
        ])
    }

    #[test]
    fn qualifying_struct_and_enum_decode_transparent() {
        let catalog = ForeignTypeCatalog::classify(&decode_types(&point_and_shade()));
        assert!(catalog.opaque_reasons().is_empty(), "{:?}", catalog.opaque);
        let point = catalog.transparent().get("Point").expect("Point");
        let TransparentType::Struct {
            rust_path, fields, ..
        } = point
        else {
            panic!("Point must be a transparent struct");
        };
        assert_eq!(rust_path.as_str(), "tm::Point");
        let got: Vec<(&str, ScalarCarrier)> = fields
            .iter()
            .map(|f| (f.name.as_str(), f.carrier))
            .collect();
        assert_eq!(
            got,
            vec![("x", ScalarCarrier::Int), ("y", ScalarCarrier::Float)]
        );
        let shade = catalog.transparent().get("Shade").expect("Shade");
        let TransparentType::Enum { variants, .. } = shade else {
            panic!("Shade must be a transparent enum");
        };
        assert_eq!(
            variants.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(),
            vec!["On", "Level", "Mix"]
        );
        assert_eq!(
            variants.first().map(|v| &v.payload),
            Some(&ForeignVariantPayload::Unit)
        );
        assert_eq!(
            variants.get(1).map(|v| &v.payload),
            Some(&ForeignVariantPayload::Tuple(vec![ScalarCarrier::Int]))
        );
    }

    #[test]
    fn non_exhaustive_and_hidden_members_stay_opaque() {
        let wire = decode_types(&serde_json::json!([
            {"name": "A", "rustPath": "tm::A", "kind": "struct", "nonExhaustive": true,
             "fields": [{"name": "x", "type": "Int", "rustType": "i64"}]},
            {"name": "B", "rustPath": "tm::B", "kind": "struct", "hiddenMembers": true,
             "fields": [{"name": "x", "type": "Int", "rustType": "i64"}]}
        ]));
        let catalog = ForeignTypeCatalog::classify(&wire);
        assert!(catalog.transparent().is_empty());
        let reasons: Vec<&str> = catalog
            .opaque_reasons()
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(reasons, vec!["A", "B"]);
    }

    #[test]
    fn non_identity_carrier_members_stay_opaque() {
        // A saturating pair (Int, u64), a mismatched spoof (String, i64), and
        // a container are all outside the identity set.
        for (ipe, rust) in [("Int", "u64"), ("String", "i64"), ("List Int", "Vec<i64>")] {
            let wire = decode_types(&serde_json::json!([
                {"name": "T", "rustPath": "tm::T", "kind": "struct",
                 "fields": [{"name": "x", "type": ipe, "rustType": rust}]}
            ]));
            let catalog = ForeignTypeCatalog::classify(&wire);
            assert!(
                catalog.transparent().is_empty(),
                "({ipe}, {rust}) must not decode transparent"
            );
        }
    }

    #[test]
    fn malformed_names_and_paths_stay_opaque() {
        let cases = serde_json::json!([
            // Path injection.
            {"name": "Evil", "rustPath": "tm::Evil; use std::process::Command",
             "kind": "struct", "fields": [{"name": "x", "type": "Int", "rustType": "i64"}]},
            // Builtin shadow.
            {"name": "String", "rustPath": "tm::String", "kind": "struct",
             "fields": [{"name": "x", "type": "Int", "rustType": "i64"}]},
            // Keyword field.
            {"name": "Kw", "rustPath": "tm::Kw", "kind": "struct",
             "fields": [{"name": "type", "type": "Int", "rustType": "i64"}]},
            // Lowercase type nominal.
            {"name": "lower", "rustPath": "tm::lower", "kind": "struct",
             "fields": [{"name": "x", "type": "Int", "rustType": "i64"}]},
            // Unknown kind.
            {"name": "Un", "rustPath": "tm::Un", "kind": "union",
             "fields": [{"name": "x", "type": "Int", "rustType": "i64"}]},
            // Capitalized variant required.
            {"name": "E", "rustPath": "tm::E", "kind": "enum",
             "variants": [{"name": "lower", "kind": "unit"}]},
            // Tuple slot order must match declaration order.
            {"name": "F", "rustPath": "tm::F", "kind": "enum",
             "variants": [{"name": "V", "kind": "tuple",
                "members": [{"name": "1", "type": "Int", "rustType": "i64"}]}]},
            // Kind/member contradictions.
            {"name": "G", "rustPath": "tm::G", "kind": "enum",
             "variants": [{"name": "V", "kind": "unit",
                "members": [{"name": "0", "type": "Int", "rustType": "i64"}]}]},
            {"name": "H", "rustPath": "tm::H", "kind": "struct",
             "fields": [{"name": "x", "type": "Int", "rustType": "i64"}],
             "variants": [{"name": "V", "kind": "unit"}]},
            // Empty member sets gain nothing over the opaque handle.
            {"name": "I", "rustPath": "tm::I", "kind": "struct"},
            {"name": "J", "rustPath": "tm::J", "kind": "enum"}
        ]);
        let catalog = ForeignTypeCatalog::classify(&decode_types(&cases));
        assert!(
            catalog.transparent().is_empty(),
            "all malformed entries must stay opaque: {:?}",
            catalog.transparent
        );
        assert_eq!(catalog.opaque_reasons().len(), 11);
    }

    /// Each refused entry records its own typed cause, rendered in one place.
    #[test]
    fn each_refused_report_carries_its_typed_cause() {
        let catalog = ForeignTypeCatalog::classify(&decode_types(&serde_json::json!([
            {"name": "A", "rustPath": "tm::A", "kind": "struct", "nonExhaustive": true},
            {"name": "B", "rustPath": "tm::B", "kind": "struct"},
            {"name": "C", "rustPath": "tm::C", "kind": "union"},
            {"name": "D", "rustPath": "tm::D", "kind": "struct",
             "fields": [{"name": "x", "type": "Int", "rustType": "u64"}]}
        ])));
        let reasons: Vec<String> = catalog
            .opaque_reasons()
            .iter()
            .map(|r| r.reason.to_string())
            .collect();
        assert!(
            matches!(
                catalog
                    .opaque_reasons()
                    .iter()
                    .map(|r| &r.reason)
                    .collect::<Vec<_>>()
                    .as_slice(),
                [
                    TransparencyError::NonExhaustive,
                    TransparencyError::NoReportedFields,
                    TransparencyError::UnknownTypeKind { .. },
                    TransparencyError::MemberCarrier { .. },
                ]
            ),
            "{:?}",
            catalog.opaque_reasons()
        );
        assert_eq!(
            reasons,
            [
                "#[non_exhaustive]: the member set is not a stable contract",
                "reports no fields",
                "unknown type kind \"union\"",
                "field member `x` type (Int, u64) is outside the identity carrier set",
            ]
        );
    }

    #[test]
    fn placeholder_shaped_enum_stays_opaque() {
        // `enum Marker { Marker }` would render `type Marker = Marker` — the
        // opaque-handle placeholder spelling — so it must classify opaque.
        let wire = decode_types(&serde_json::json!([
            {"name": "Marker", "rustPath": "tm::Marker", "kind": "enum",
             "variants": [{"name": "Marker", "kind": "unit"}]}
        ]));
        let catalog = ForeignTypeCatalog::classify(&wire);
        assert!(catalog.transparent().is_empty());
        assert!(
            catalog.opaque_reasons().iter().any(|r| r.name == "Marker"
                && matches!(r.reason, TransparencyError::SoleUnitPlaceholder { .. })),
            "{:?}",
            catalog.opaque_reasons()
        );
        // A same-named unit variant among OTHERS is fine (no placeholder
        // ambiguity — the declaration has more than one constructor).
        let wire = decode_types(&serde_json::json!([
            {"name": "Mode", "rustPath": "tm::Mode", "kind": "enum",
             "variants": [
                {"name": "Mode", "kind": "unit"},
                {"name": "Alt", "kind": "unit"}
             ]}
        ]));
        let catalog = ForeignTypeCatalog::classify(&wire);
        assert!(catalog.transparent().contains_key("Mode"));
    }

    #[test]
    fn bare_import_paths_stay_opaque() {
        // A single-segment Rust path is reserved for define-defined types; an
        // inspected report carrying one is malformed and must stay opaque.
        let wire = decode_types(&serde_json::json!([
            {"name": "Point", "rustPath": "Point", "kind": "struct",
             "fields": [{"name": "x", "type": "Int", "rustType": "i64"}]}
        ]));
        let catalog = ForeignTypeCatalog::classify(&wire);
        assert!(catalog.transparent().is_empty());
        assert!(
            catalog
                .opaque_reasons()
                .iter()
                .any(|r| matches!(r.reason, TransparencyError::RustPathUnqualified { .. })),
            "{:?}",
            catalog.opaque_reasons()
        );
    }

    #[test]
    fn qualifying_define_struct_and_enum_classify_transparent() {
        let s = StructDef::parse(
            "Counter",
            &[
                ("value".to_owned(), "i64".to_owned()),
                ("label".to_owned(), "String".to_owned()),
            ],
            &["Clone".to_owned()],
        )
        .expect("parses");
        let t = classify_define_struct(&s).expect("transparent");
        let TransparentType::Struct {
            rust_path, fields, ..
        } = &t
        else {
            panic!("Counter must classify as a transparent struct");
        };
        assert_eq!(rust_path.as_str(), "Counter", "bare define nominal");
        assert_eq!(
            fields
                .iter()
                .map(|f| (f.name.as_str(), f.carrier))
                .collect::<Vec<_>>(),
            vec![("value", ScalarCarrier::Int), ("label", ScalarCarrier::Str)]
        );

        let e = EnumDef::parse(
            "Message",
            &[
                ("Increment".to_owned(), vec![]),
                ("SetValue".to_owned(), vec!["i64".to_owned()]),
            ],
            &[],
        )
        .expect("parses");
        let t = classify_define_enum(&e).expect("transparent");
        let TransparentType::Enum { variants, .. } = &t else {
            panic!("Message must classify as a transparent enum");
        };
        assert_eq!(
            variants.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(),
            vec!["Increment", "SetValue"]
        );
        assert_eq!(
            variants.first().map(|v| &v.payload),
            Some(&ForeignVariantPayload::Unit)
        );
        assert_eq!(
            variants.get(1).map(|v| &v.payload),
            Some(&ForeignVariantPayload::Tuple(vec![ScalarCarrier::Int]))
        );
    }

    #[test]
    fn disqualified_define_shapes_keep_the_opaque_default() {
        // Bytes is a legal define carrier but outside the identity set.
        let bytes = StructDef::parse("Blob", &[("data".to_owned(), "Bytes".to_owned())], &[])
            .expect("parses");
        assert!(
            classify_define_struct(&bytes).is_err(),
            "Bytes member must disqualify"
        );
        // An opaque handle field.
        let opaque = StructDef::parse("Wrap", &[("inner".to_owned(), "Widget".to_owned())], &[])
            .expect("parses");
        assert!(
            classify_define_struct(&opaque).is_err(),
            "opaque member must disqualify"
        );
        // A fieldless struct surfaces nothing the handle does not.
        let empty = StructDef::parse("Unit", &[], &[]).expect("parses");
        assert!(classify_define_struct(&empty).is_err());
        // A keyword field cannot be an Ipê record field.
        let keyword =
            StructDef::parse("Kw", &[("case".to_owned(), "i64".to_owned())], &[]).expect("parses");
        assert!(classify_define_struct(&keyword).is_err());
        // A reserved Rust keyword field cannot render as `value.try`.
        for kw in ["try", "gen"] {
            let rust_kw =
                StructDef::parse("Kw", &[(kw.to_owned(), "i64".to_owned())], &[]).expect("parses");
            let got = classify_define_struct(&rust_kw);
            assert!(
                matches!(got, Err(TransparencyError::DefineFieldReserved { .. })),
                "{kw} field should be refused, got: {got:?}"
            );
        }
        // The weak keyword `union` is a legal field name.
        let weak = StructDef::parse("Span", &[("union".to_owned(), "i64".to_owned())], &[])
            .expect("parses");
        assert!(
            classify_define_struct(&weak).is_ok(),
            "`union` is a legal Rust field name"
        );
        // The placeholder-shaped enum spells the opaque-handle declaration.
        let placeholder =
            EnumDef::parse("Marker", &[("Marker".to_owned(), vec![])], &[]).expect("parses");
        assert!(classify_define_enum(&placeholder).is_err());
        // A builtin shadow.
        let shadow = EnumDef::parse("Result", &[("Ok".to_owned(), vec![])], &[]).expect("parses");
        assert!(classify_define_enum(&shadow).is_err());
        // A reserved `Self` variant cannot render as a Rust constructor path.
        let selfish = EnumDef::parse("Mode", &[("Self".to_owned(), vec![])], &[]).expect("parses");
        assert!(classify_define_enum(&selfish).is_err());
        // A Bytes payload disqualifies the enum.
        let bytes_payload = EnumDef::parse(
            "Packet",
            &[("Data".to_owned(), vec!["Bytes".to_owned()])],
            &[],
        )
        .expect("parses");
        assert!(classify_define_enum(&bytes_payload).is_err());
    }

    #[test]
    fn define_classification_writes_its_wire_form() {
        let e = EnumDef::parse(
            "Message",
            &[
                ("Increment".to_owned(), vec![]),
                ("SetValue".to_owned(), vec!["i64".to_owned()]),
            ],
            &[],
        )
        .expect("parses");
        let original = classify_define_enum(&e).expect("transparent");
        assert_eq!(
            crate::emit::transparent_type_json(&original),
            serde_json::json!({
                "name": "Message", "kind": "enum", "rustPath": "Message",
                "variants": [
                    {"name": "Increment", "kind": "unit"},
                    {"name": "SetValue", "kind": "tuple", "carriers": ["Int"]}
                ]
            })
        );
    }

    #[test]
    fn duplicate_nominals_poison_both_entries() {
        let wire = decode_types(&serde_json::json!([
            {"name": "Point", "rustPath": "tm::a::Point", "kind": "struct",
             "fields": [{"name": "x", "type": "Int", "rustType": "i64"}]},
            {"name": "Point", "rustPath": "tm::b::Point", "kind": "struct",
             "fields": [{"name": "y", "type": "Int", "rustType": "i64"}]}
        ]));
        let catalog = ForeignTypeCatalog::classify(&wire);
        assert!(
            catalog.transparent().is_empty(),
            "an ambiguous nominal must not surface structure"
        );
        assert!(
            catalog.opaque_reasons().iter().any(|r| r.name == "Point"
                && matches!(r.reason, TransparencyError::DuplicateNominal { .. })),
            "the ambiguity must be recorded"
        );
    }

    #[test]
    fn mixed_transparent_and_opaque_nominal_collision_poisons_the_transparent_claimant() {
        // One qualifying `a::Point` plus one refused `b::Point` (hidden
        // members): the record and the opaque handle would share the Ipê
        // nominal, so the transparent claimant must fall back to opaque —
        // regardless of report order.
        let qualifying = serde_json::json!(
            {"name": "Point", "rustPath": "tm::a::Point", "kind": "struct",
             "fields": [{"name": "x", "type": "Int", "rustType": "i64"}]});
        let refused = serde_json::json!(
            {"name": "Point", "rustPath": "tm::b::Point", "kind": "struct",
             "hiddenMembers": true});
        for order in [
            serde_json::json!([qualifying, refused]),
            serde_json::json!([refused, qualifying]),
        ] {
            let catalog = ForeignTypeCatalog::classify(&decode_types(&order));
            assert!(
                catalog.transparent().is_empty(),
                "a mixed nominal collision must not surface structure"
            );
            assert!(
                catalog.opaque_reasons().iter().any(|r| r.name == "Point"
                    && matches!(r.reason, TransparencyError::MixedNominal { .. })),
                "the mixed ambiguity must be recorded"
            );
        }
    }
}
