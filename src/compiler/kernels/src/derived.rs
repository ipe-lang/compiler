//! Stdlib members the compiler derives at their call site.
//!
//! No module declares such a member, so no source carries its doc. Its name,
//! signature and prose live here, the one place the resolver and `ipe doc`
//! both read.

/// One member recognised structurally where it is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerivedMember {
    /// The dotted module the member is qualified by.
    pub module: &'static str,
    /// The member's name.
    pub name: &'static str,
    /// The member's type, as documentation shows it.
    pub signature: &'static str,
    /// The member's doc comment.
    pub doc: &'static str,
}

/// `Ipe.Codec.auto`, the compile-time record-codec derive.
pub const CODEC_AUTO: DerivedMember = DerivedMember {
    module: "Ipe.Codec",
    name: "auto",
    signature: "a -> Codec a",
    doc: "`auto witness` — the codec of a record, derived at compile time.\n\
          The witness is a top-level value annotated with the record type, as in\n\
          `Codec.auto blankUser` where `blankUser : User`; only its type is read.\n\
          A field with no derivable codec, such as a `Secret` or a function, is\n\
          refused (IPE-N0041).",
};

/// Every derived member.
pub const DERIVED_MEMBERS: &[DerivedMember] = &[CODEC_AUTO];
