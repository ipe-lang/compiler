//! Shared `Ipe.Ui` element tree — the general UI abstraction.
//!
//! These types mirror `ipe-stdlib/Ipe/Ui.ipe`'s ADTs **variant-for-variant and
//! field-for-field**. They live in the runtime (not generated per-project) so
//! that every backend — Ipe.Web (→ HTML), Ipe.Tui (→ ANSI cells), the `web desktop` webview
//! (→ native webview) — renders the SAME structured `Element` tree to its own
//! target (`
//! structured Element ADT directly; it never round-trips through CSS).
//!
//! The Rust codegen maps the Ipê `Ipe.Ui.*` types onto these via
//! `runtimeOpaqueTypes` (the same `{M}` mechanism that makes `Html` a shared
//! type), so `Ipe.Ui.column` etc. construct `ipe_runtime::ui::Element` and the
//! pure-Ipê render chain (`renderElement` → `Html`) pattern-matches them.
//!
//! INVARIANT (load-bearing): the variant names + field order MUST stay identical
//! to `Ipe.Ui.ipe:39-190`. The opaque alias hides any drift from the Rust
//! compiler, so a mismatch mis-renders at runtime rather than failing to build —
//! the byte-identical-HTML regression on the Web backend is the safety net.

use std::num::NonZeroU32;

use super::super::html::{Attribute as HtmlAttribute, Html, RuntimeMarker};
use crate::length::PxBounds;

/// `Ipe.Ui.Color` = `Rgba Int Int Int Float` (R/G/B 0-255 ints, alpha 0..1).
#[derive(Clone, Debug, PartialEq)]
pub enum Color {
    Rgba(i64, i64, i64, f64),
}

/// The share of a parent's leftover space a `fill` sibling claims: positive by
/// construction, at most [`Portion::MAX`].
///
/// Every backend reads the same value, so none can observe a zero or negative
/// portion. A program `Int` enters only through [`Length::fill_portion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Portion(NonZeroU32);

impl Portion {
    /// One share: `Ui.fill`.
    pub const ONE: Self = Self(NonZeroU32::MIN);

    /// The largest portion. A larger `fillPortion` clamps to it on every
    /// backend: beside it a one-share sibling gets 1/100 000 of the leftover,
    /// below one terminal cell or one CSS pixel on any real canvas.
    pub const MAX: Self = match NonZeroU32::new(100_000) {
        Some(n) => Self(n),
        None => Self::ONE,
    };

    /// `Some` for a positive `n` (clamped to [`Portion::MAX`]), `None` for
    /// `n <= 0`.
    #[must_use]
    pub fn from_int(n: i64) -> Option<Self> {
        let clamped = u32::try_from(n.min(i64::from(Self::MAX.get()))).ok()?;
        NonZeroU32::new(clamped).map(Self)
    }

    /// The portion as a share count, in `1..=Portion::MAX`.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// The size an `Ipe.Ui.Length` asks for before its `minimum` / `maximum` bounds.
///
/// A bound is never a base: bounds fold into the [`Length`]'s [`PxBounds`], so
/// no consumer walks a wrapper chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseLength {
    /// `Ui.px n`.
    Px(i64),
    /// `Ui.content` / `Ui.shrink`: the content's natural size.
    Content,
    /// `Ui.fill` / `Ui.fillPortion n`: a share of the parent's leftover space.
    Fill(Portion),
    /// `Ui.vh n`: percent of the viewport height.
    Vh(i64),
    /// `Ui.vw n`: percent of the viewport width.
    Vw(i64),
}

impl BaseLength {
    /// The unit spelling of a `Px` / `Vh` / `Vw` base, `None` for a base with
    /// no single-unit CSS value.
    ///
    /// The shared units are spelled by the one runtime renderer
    /// ([`crate::length::CssUnit`]), byte-equal to `Ipe.Css.lengthToString`
    /// (held by the `css_length_color_ssot` equivalence guards).
    #[must_use]
    pub(crate) fn unit_css(self) -> Option<String> {
        use crate::length::CssUnit;
        match self {
            Self::Px(n) => Some(CssUnit::Px.css(n)),
            Self::Vh(n) => Some(CssUnit::Vh.css(n)),
            Self::Vw(n) => Some(CssUnit::Vw.css(n)),
            Self::Content | Self::Fill(_) => None,
        }
    }
}

/// A size quantity floored at 0: a negative size has no CSS value (a browser
/// drops the declaration) and no cell count, so every backend reads it as 0.
const fn non_negative(n: i64) -> i64 {
    if n < 0 { 0 } else { n }
}

/// `Ipe.Ui.Length`: a non-negative base size clamped by a non-negative px
/// interval.
///
/// The flat normal form of every `minimum` / `maximum` chain, folded in nesting
/// order by [`PxBounds`] when the chain is built, so the carrier is `Copy` at any
/// program nesting depth and every backend applies the same clamp
/// `max(lo, min(hi, base))`. A bounded value has no single CSS value; the web
/// renderer writes the base and each bound as separate declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Length {
    base: BaseLength,
    bounds: PxBounds,
}

impl Length {
    const fn unbounded(base: BaseLength) -> Self {
        Self {
            base,
            bounds: PxBounds::NONE,
        }
    }

    /// `Ui.px n`; a negative `n` is 0, the smallest size any backend lays out.
    #[must_use]
    pub const fn px(n: i64) -> Self {
        Self::unbounded(BaseLength::Px(non_negative(n)))
    }

    /// `Ui.content` / `Ui.shrink`.
    #[must_use]
    pub const fn content() -> Self {
        Self::unbounded(BaseLength::Content)
    }

    /// A fill of `portion` shares.
    #[must_use]
    pub const fn fill(portion: Portion) -> Self {
        Self::unbounded(BaseLength::Fill(portion))
    }

    /// `Ui.vh n`; a negative `n` is 0.
    #[must_use]
    pub const fn vh(n: i64) -> Self {
        Self::unbounded(BaseLength::Vh(non_negative(n)))
    }

    /// `Ui.vw n`; a negative `n` is 0.
    #[must_use]
    pub const fn vw(n: i64) -> Self {
        Self::unbounded(BaseLength::Vw(non_negative(n)))
    }

    /// `Ui.fillPortion n`: a fill of `n` shares, or `Content` (`Ui.shrink`) when
    /// `n <= 0`, so a non-positive portion is content-sized on every backend.
    #[must_use]
    pub fn fill_portion(n: i64) -> Self {
        Portion::from_int(n).map_or_else(Self::content, Self::fill)
    }

    /// `Ui.minimum n self`: never smaller than `n` px.
    #[must_use]
    pub fn at_least(self, n: i64) -> Self {
        Self {
            base: self.base,
            bounds: self.bounds.at_least(n),
        }
    }

    /// `Ui.maximum n self`: never larger than `n` px.
    #[must_use]
    pub fn at_most(self, n: i64) -> Self {
        Self {
            base: self.base,
            bounds: self.bounds.at_most(n),
        }
    }

    /// The size asked for before the bounds.
    #[must_use]
    pub const fn base(self) -> BaseLength {
        self.base
    }

    /// The folded `minimum` / `maximum` bounds.
    #[must_use]
    pub const fn bounds(self) -> PxBounds {
        self.bounds
    }
}

// The carrier stays flat: a `Length` is a fixed-size `Copy` value however
// deeply a program nests its bounds.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if `Length` grows past a flat carrier [ledger #boundary]
const _: () = assert!(std::mem::size_of::<Length>() <= 48);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum HAlign {
    AlignLeft,
    CenterX,
    AlignRight,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum VAlign {
    AlignTop,
    CenterY,
    AlignBottom,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Location {
    Above,
    Below,
    OnRight,
    OnLeft,
    InFront,
    Behind,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PseudoClass {
    Hover,
    Focus,
    FocusVisible,
    Active,
    Disabled,
}

impl PseudoClass {
    /// Stable wire tag consumed by
    /// `ipe_runtime::web::style_inject::pseudo_selector_for_tag` when
    /// decoding the `data-ipe-pc-rules` marker attribute. MUST stay in
    /// lock-step with that function and with `pseudoClassTag` in
    /// `../ipe`'s `Ipe.Ui.ipe` (the shared wire-format contract).
    #[must_use]
    pub const fn wire_tag(self) -> &'static str {
        match self {
            Self::Hover => "h",
            Self::Focus => "f",
            Self::FocusVisible => "v",
            Self::Active => "a",
            Self::Disabled => "d",
        }
    }
}

/// A heading level, always at least 1; 1-6 have a native tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadingLevel(i64);

impl HeadingLevel {
    /// The level for a requested `n`; `n < 1` saturates to 1.
    #[must_use]
    pub const fn from_requested(n: i64) -> Self {
        Self(if n < 1 { 1 } else { n })
    }

    /// The level as a number, at least 1.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Description {
    NoDescription,
    DescMain,
    DescNavigation,
    DescContentInfo,
    DescComplementary,
    DescHeading(HeadingLevel),
    DescLabel(String),
    DescLivePolite,
    DescLiveAssertive,
    DescButton,
    DescParagraph,
    /// A document section; its first child may be its heading.
    DescSection,
    /// The heading of the enclosing section, ranked by section depth.
    DescSectionHeading,
    /// A preformatted block of code.
    DescCodeBlock,
    /// An inline run of code.
    DescCode,
    /// An inline run of keyboard input.
    DescKbd,
    /// A column of text blocks.
    DescTextColumn,
    /// A form that groups input controls.
    DescForm,
}

impl Description {
    /// The heading level this description requests, if it is a heading.
    #[must_use]
    pub const fn heading_level(&self) -> Option<HeadingLevel> {
        match self {
            Self::DescHeading(level) => Some(*level),
            Self::NoDescription
            | Self::DescMain
            | Self::DescNavigation
            | Self::DescContentInfo
            | Self::DescComplementary
            | Self::DescLabel(_)
            | Self::DescLivePolite
            | Self::DescLiveAssertive
            | Self::DescButton
            | Self::DescParagraph
            | Self::DescSection
            | Self::DescSectionHeading
            | Self::DescCodeBlock
            | Self::DescCode
            | Self::DescKbd
            | Self::DescTextColumn
            | Self::DescForm => None,
        }
    }
}

/// How a text box treats white-space and line breaks.
///
/// The CSS `white-space` keyword of each mode is its `css()` text; the terminal
/// renderer reads the same mode through `wraps()` and `preserves_newlines()`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum WhiteSpace {
    #[default]
    Normal,
    NoWrap,
    Pre,
    PreWrap,
    PreLine,
    BreakSpaces,
}

impl WhiteSpace {
    /// Every mode, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::Normal,
        Self::NoWrap,
        Self::Pre,
        Self::PreWrap,
        Self::PreLine,
        Self::BreakSpaces,
    ];

    /// The CSS `white-space` keyword of this mode.
    #[must_use]
    pub const fn css(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::NoWrap => "nowrap",
            Self::Pre => "pre",
            Self::PreWrap => "pre-wrap",
            Self::PreLine => "pre-line",
            Self::BreakSpaces => "break-spaces",
        }
    }

    /// True when a line longer than its box wraps.
    #[must_use]
    pub const fn wraps(self) -> bool {
        match self {
            Self::Normal | Self::PreWrap | Self::PreLine | Self::BreakSpaces => true,
            Self::NoWrap | Self::Pre => false,
        }
    }

    /// True when a newline in the text starts a new line.
    #[must_use]
    pub const fn preserves_newlines(self) -> bool {
        match self {
            Self::Pre | Self::PreWrap | Self::PreLine | Self::BreakSpaces => true,
            Self::Normal | Self::NoWrap => false,
        }
    }
}

/// True when two ASCII keywords are byte-equal.
const fn same_keyword(a: &str, b: &str) -> bool {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        match (a.split_first(), b.split_first()) {
            (None, None) => return true,
            (Some((x, a_rest)), Some((y, b_rest))) => {
                if *x != *y {
                    return false;
                }
                a = a_rest;
                b = b_rest;
            }
            (Some(_), None) | (None, Some(_)) => return false,
        }
    }
}

/// True when the `css()` texts of `WhiteSpace::ALL` are pairwise distinct.
const fn white_space_texts_distinct() -> bool {
    let mut rest: &[WhiteSpace] = &WhiteSpace::ALL;
    while let Some((head, tail)) = rest.split_first() {
        let mut others = tail;
        while let Some((other, more)) = others.split_first() {
            if same_keyword(head.css(), other.css()) {
                return false;
            }
            others = more;
        }
        rest = tail;
    }
    true
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if two `WhiteSpace` modes share a CSS keyword [ledger #boundary]
const _: () = assert!(white_space_texts_distinct());

/// `Ipe.Ui.LayoutContext` — the flex direction a parent imposes on its children.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LayoutContext {
    AsRow,
    AsColumn,
    AsEl,
    AsParagraph,
    AsTextColumn,
}

/// `Ipe.Ui.Attribute msg` — the typed layout/style/event attributes. Variant
/// order matches `Ipe.Ui.ipe:55-123` EXACTLY. `AttrEvent any` carries the
/// `Ipe.Html.Attributes.Attribute` (the codegen's existing any-carrier mapping);
/// `AttrNearby` is self-referential through `Element<M>`.
#[derive(Clone, Debug, PartialEq)]
pub enum Attribute<M> {
    NoAttribute,
    AttrWidth(Length),
    AttrHeight(Length),
    AttrAlignX(HAlign),
    AttrAlignY(VAlign),
    AttrNearby(Location, Element<M>),
    AttrPadding(i64, i64, i64, i64),
    AttrSpacing(i64),
    AttrStyle(String, String),
    AttrDescribe(Description),
    AttrClass(String),
    AttrEvent(HtmlAttribute<M>),
    /// `Ui.htmlAttribute name value` escape hatch — an arbitrary, possibly
    /// attacker-derived attribute name + value. The TUI renderer (the only
    /// current sink) emits ANSI cells, so there is no markup-injection surface.
    /// SECURITY CONTRACT for the Ipe.Ui→HTML lowering: an `AttrAttribute`
    /// MUST be lowered to a `html::Attribute::Attr` and emitted through
    /// `html::render` (whose `render_into_ctx` gates every name via
    /// `SafeAttrName` and every URL value via `sanitise_url_attr`). A bespoke
    /// renderer that bypasses that path would reintroduce the `onerror=` /
    /// `href="javascript:"` XSS class — do not write one.
    AttrAttribute(String, String),
    /// A runtime-owned marker and its value; only the runtime builds one.
    AttrMarker(RuntimeMarker, String),
    /// Native checkedness of a checkbox or radio; constructed only by
    /// `ui::input`, never an Ipê-visible constructor.
    AttrChecked(bool),
    AttrFontSize(i64),
    AttrFontColor(crate::color::Color),
    AttrFontFamily(String),
    AttrFontWeight(i64),
    AttrFontItalic,
    AttrFontUnderline,
    AttrFontDecoration(String),
    AttrFontLetterSpacing(f64),
    AttrFontWordSpacing(f64),
    AttrFontAlign(String),
    AttrBgColor(crate::color::Color),
    AttrBgImage(String),
    AttrBgGradient(String),
    AttrBorderWidth(i64),
    AttrBorderWidthEach(i64, i64, i64, i64),
    AttrBorderColor(crate::color::Color),
    AttrBorderRounded(i64),
    AttrBorderStyle(String),
    AttrBorderShadow(i64, i64, i64, i64, crate::color::Color),
    AttrBorderInsetShadow(i64, i64, i64, i64, crate::color::Color),
    AttrPointer,
    /// `Debug.explain` — draws visible outlines on this element and all
    /// descendants to make the invisible layout box tree visible during
    /// development.  Never changes layout; Web/WebView only.
    AttrExplain,
    AttrOverflow(String, String),
    AttrPseudoRule(PseudoClass, String),
    AttrTransition(String, bool),
    AttrGridTracks(String, String),
    AttrAnimation(String, String, String, bool),
    /// `Font.whiteSpace` — the closed white-space mode of a text box.
    AttrFontWhiteSpace(WhiteSpace),
    /// A page link's target.
    ///
    /// Only `ui::helpers::web_page_link` builds one, never an Ipê-visible
    /// constructor; it lowers to `html::Attribute::PageHref`, the one
    /// producer of the `ipe-nav` marker.
    #[cfg(feature = "web-core")]
    PageHref(crate::html::PageTarget),
}

/// `Ipe.Ui.Element msg` — the layout tree. Variant order matches
/// `Ipe.Ui.ipe:39-53`. `Raw any` carries a `Ipe.Html` node (the codegen's
/// any-carrier mapping) so user code can drop native HTML into the tree.
#[derive(Clone, Debug, PartialEq)]
pub enum Element<M> {
    Empty,
    Text(String),
    Node(Description, Vec<Attribute<M>>, Vec<Element<M>>),
    TaggedNode(String, Description, Vec<Attribute<M>>, Vec<Element<M>>),
    Raw(Html<M>),
    /// `Ui.cells`: a raw terminal cell grid (rows of characters), painted
    /// verbatim by the terminal backend and embeddable as an island inside an
    /// otherwise-structured `Ipe.Ui` view under `Tui.tea`.
    Cells(Vec<Vec<char>>),
}

/// Tagged elements that present a box of their own with no child content: an
/// image, a rule, a form control, or an embedded document, video or gauge.
/// `input` and `audio` are judged by `presents_itself`.
const SELF_PRESENTING_TAGS: [&str; 12] = [
    "img", "hr", "embed", "textarea", "select", "iframe", "object", "canvas", "video", "progress",
    "meter", "input",
];

/// Tags that hold nothing of their own: a generic container, or a line or word
/// break. Every other tag may carry behaviour without a visible box (a hidden
/// input, an autoplaying `audio`, a `meta`, `link` or `source`), so dropping it
/// would lose something.
const INERT_TAGS: [&str; 5] = ["div", "span", "p", "br", "wbr"];

/// The internal direction markers `ui_row_` / `ui_column_` and the content
/// model place as `AttrStyle` keys: each only lays out children.
const LAYOUT_MARKERS: [&str; 6] = [
    "__row",
    "__col",
    "__inline",
    "__inline_row",
    "__inline_col",
    "__wrappedrow",
];

/// True when a tagged element presents a box of its own whatever its children:
/// a `SELF_PRESENTING_TAGS` member, except an `input` whose first `type`
/// attribute is `hidden`, and an `audio` only when it carries `controls` (an
/// `audio` without them renders nothing).
fn presents_itself<M>(tag: &str, attrs: &[Attribute<M>]) -> bool {
    if tag.eq_ignore_ascii_case("audio") {
        return attrs.iter().any(|a| {
            matches!(a, Attribute::AttrAttribute(name, _) if name.eq_ignore_ascii_case("controls"))
        });
    }
    if tag.eq_ignore_ascii_case("input") {
        let input_type = attrs.iter().find_map(|a| match a {
            Attribute::AttrAttribute(name, value) if name.eq_ignore_ascii_case("type") => {
                Some(value.as_str())
            }
            _ => None,
        });
        return !input_type.is_some_and(|t| t.eq_ignore_ascii_case("hidden"));
    }
    SELF_PRESENTING_TAGS
        .iter()
        .any(|t| tag.eq_ignore_ascii_case(t))
}

/// True when a description adds nothing to an element with no content. A
/// landmark, a label and a button are announced or focusable even when empty.
const fn description_is_inert(desc: &Description) -> bool {
    match desc {
        Description::NoDescription
        | Description::DescHeading(_)
        | Description::DescParagraph
        | Description::DescSection
        | Description::DescSectionHeading
        | Description::DescCodeBlock
        | Description::DescCode
        | Description::DescKbd
        | Description::DescTextColumn
        | Description::DescForm => true,
        Description::DescLivePolite
        | Description::DescLiveAssertive
        | Description::DescMain
        | Description::DescNavigation
        | Description::DescContentInfo
        | Description::DescComplementary
        | Description::DescLabel(_)
        | Description::DescButton => false,
    }
}

/// True when an attribute adds nothing to an element with no content: text
/// styling, alignment, a cursor, a transition, or a layout marker. A size, a
/// box decoration, a class, an author HTML attribute, an event or an overlay
/// may each make an empty element visible, announced or interactive.
fn attribute_is_inert<M>(attr: &Attribute<M>) -> bool {
    match attr {
        Attribute::NoAttribute
        | Attribute::AttrAlignX(_)
        | Attribute::AttrAlignY(_)
        | Attribute::AttrFontSize(_)
        | Attribute::AttrFontColor(_)
        | Attribute::AttrFontFamily(_)
        | Attribute::AttrFontWeight(_)
        | Attribute::AttrFontItalic
        | Attribute::AttrFontUnderline
        | Attribute::AttrFontDecoration(_)
        | Attribute::AttrFontLetterSpacing(_)
        | Attribute::AttrFontWordSpacing(_)
        | Attribute::AttrFontAlign(_)
        | Attribute::AttrFontWhiteSpace(_)
        | Attribute::AttrPointer
        | Attribute::AttrTransition(_, _) => true,
        Attribute::AttrStyle(key, _) => LAYOUT_MARKERS.contains(&key.as_str()),
        Attribute::AttrDescribe(desc) => description_is_inert(desc),
        Attribute::AttrWidth(_)
        | Attribute::AttrHeight(_)
        | Attribute::AttrNearby(_, _)
        | Attribute::AttrPadding(..)
        | Attribute::AttrSpacing(_)
        | Attribute::AttrClass(_)
        | Attribute::AttrEvent(_)
        | Attribute::AttrAttribute(_, _)
        | Attribute::AttrMarker(..)
        | Attribute::AttrChecked(_)
        | Attribute::AttrBgColor(_)
        | Attribute::AttrBgImage(_)
        | Attribute::AttrBgGradient(_)
        | Attribute::AttrBorderWidth(_)
        | Attribute::AttrBorderWidthEach(..)
        | Attribute::AttrBorderColor(_)
        | Attribute::AttrBorderRounded(_)
        | Attribute::AttrBorderStyle(_)
        | Attribute::AttrBorderShadow(..)
        | Attribute::AttrBorderInsetShadow(..)
        | Attribute::AttrExplain
        | Attribute::AttrOverflow(_, _)
        | Attribute::AttrPseudoRule(_, _)
        | Attribute::AttrGridTracks(_, _)
        | Attribute::AttrAnimation(..) => false,
        #[cfg(feature = "web-core")]
        Attribute::PageHref(_) => false,
    }
}

/// True when a node's own description and attributes add nothing.
fn shell_is_inert<M>(desc: &Description, attrs: &[Attribute<M>]) -> bool {
    description_is_inert(desc) && attrs.iter().all(attribute_is_inert)
}

/// What an element's subtree holds, judged in one walk by `presence`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// Nothing at all, so dropping the subtree loses nothing: empty elements,
    /// text of Unicode `White_Space` only, and `Node`s or `INERT_TAGS`
    /// elements whose description and attributes are inert.
    Inert,
    /// Something a drop would lose (a hidden input, an attribute-bearing box,
    /// an empty landmark) but no visible or announced content.
    Unannounced,
    /// Visible or announced content: non-`White_Space` text, a tagged element
    /// that presents itself (`presents_itself`), an `AttrNearby` overlay, raw
    /// markup, or a cell grid.
    Announced,
}

/// Classify an element's subtree in one walk that stops at the first announced
/// content. The walk is iterative and stops at `MAX_HTML_DEPTH`, where it
/// answers `Announced`, so the subtree is kept and the render's own depth
/// ceiling decides.
#[must_use]
pub fn presence<M>(elem: &Element<M>) -> Presence {
    let mut pending: Vec<(&Element<M>, usize)> = vec![(elem, 0)];
    let mut lossy = false;
    while let Some((node, depth)) = pending.pop() {
        if depth >= crate::html::MAX_HTML_DEPTH {
            return Presence::Announced;
        }
        let below = depth.saturating_add(1);
        match node {
            Element::Empty => {}
            Element::Text(s) => {
                if s.chars().any(|c| !c.is_whitespace()) {
                    return Presence::Announced;
                }
            }
            Element::Node(desc, attrs, kids) => {
                if has_overlay(attrs) {
                    return Presence::Announced;
                }
                lossy = lossy || !shell_is_inert(desc, attrs);
                pending.extend(kids.iter().map(|k| (k, below)));
            }
            Element::TaggedNode(tag, desc, attrs, kids) => {
                if presents_itself(tag, attrs) || has_overlay(attrs) {
                    return Presence::Announced;
                }
                lossy = lossy
                    || !INERT_TAGS.iter().any(|t| tag.eq_ignore_ascii_case(t))
                    || !shell_is_inert(desc, attrs);
                pending.extend(kids.iter().map(|k| (k, below)));
            }
            Element::Raw(_) | Element::Cells(_) => return Presence::Announced,
        }
    }
    if lossy {
        Presence::Unannounced
    } else {
        Presence::Inert
    }
}

/// True when a node carries an `AttrNearby` overlay, which renders whatever
/// the node's own children are.
fn has_overlay<M>(attrs: &[Attribute<M>]) -> bool {
    attrs
        .iter()
        .any(|a| matches!(a, Attribute::AttrNearby(_, _)))
}

/// What the first child of a node contributes as a section heading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionHead {
    /// The node is not a `DescSection`, or its first child is not a
    /// `DescSectionHeading`.
    NoHeading,
    /// The section's first child is an inert heading (`Presence::Inert`): it
    /// renders nothing and the heading level is kept.
    Empty,
    /// The section's first child is a heading that announces nothing but holds
    /// something a drop would lose: it renders and the heading level is kept.
    Unannounced,
    /// The section's first child is a heading with announced content: the
    /// section's descendants rank one level deeper.
    Present,
}

/// Classify a node's first child as its section heading. HTML and the terminal
/// share this one rule, so only a section's first child is ever its heading,
/// and only a `Node` heading: a `TaggedNode` renders its written tag and ranks
/// nothing below it.
///
/// Cost: each call walks the first child's subtree once (`presence`, which
/// stops at the first announced content). A node lies inside at most
/// `MAX_HTML_DEPTH / 2` enclosing first-child headings, since a section and its
/// heading take two levels and both renderers stop at a depth of 1024, so a
/// render walks each node at most 512 times beyond its own visit.
#[must_use]
pub fn section_head<M>(desc: &Description, kids: &[Element<M>]) -> SectionHead {
    if !matches!(desc, Description::DescSection) {
        return SectionHead::NoHeading;
    }
    let Some(first) = kids.first() else {
        return SectionHead::NoHeading;
    };
    match first {
        Element::Node(Description::DescSectionHeading, _, _) => match presence(first) {
            Presence::Inert => SectionHead::Empty,
            Presence::Unannounced => SectionHead::Unannounced,
            Presence::Announced => SectionHead::Present,
        },
        Element::Node(_, _, _)
        | Element::TaggedNode(_, _, _, _)
        | Element::Empty
        | Element::Text(_)
        | Element::Raw(_)
        | Element::Cells(_) => SectionHead::NoHeading,
    }
}

/// Move every `Element` nested inside a node's attributes (an `AttrNearby`
/// overlay is the one attribute variant that carries an `Element`) onto the
/// worklist, so an overlay chain is dismantled iteratively alongside the child
/// chain rather than recursing. The attributes themselves are consumed here;
/// what remains after this call holds no further `Element`.
fn drain_nearby_overlays<M>(attrs: &mut Vec<Attribute<M>>, pending: &mut Vec<Element<M>>) {
    for attr in std::mem::take(attrs) {
        if let Attribute::AttrNearby(_, overlay) = attr {
            pending.push(overlay);
        }
        // Every other attribute (including `AttrEvent`, whose `Html` self-drops
        // iteratively) drops here without descending into an `Element`.
    }
}

impl<M> super::super::html::TrustedRawChild for Element<M> {
    /// Only a `Ui.html` wrapper around a trusted raw `Html` node counts; every
    /// other element is layout or text the safe surface built.
    fn is_trusted_raw(&self) -> bool {
        matches!(self, Element::Raw(Html::HRaw(_)))
    }
}

impl<M> Drop for Element<M> {
    /// Dismantle the layout tree iteratively so dropping a deeply nested
    /// `Element` can never overflow the native stack. An `Element` tree's depth
    /// is data-influenced (a materialized view or decoded template whose nesting
    /// tracks model or untrusted input), so the derived recursive destructor
    /// would abort the process on a deep tree. Draining each node's children —
    /// and the `Element` an `AttrNearby` overlay carries — onto an explicit heap
    /// worklist keeps teardown O(depth) heap and O(1) stack. A nested `Raw(Html)`
    /// carries its own iterative destructor, so it too drops without recursion
    /// once this node's fields fall.
    fn drop(&mut self) {
        let mut pending: Vec<Element<M>> = Vec::new();
        match self {
            Element::Node(_, attrs, children) | Element::TaggedNode(_, _, attrs, children) => {
                pending.append(&mut std::mem::take(children));
                drain_nearby_overlays(attrs, &mut pending);
            }
            Element::Empty | Element::Text(_) | Element::Raw(_) | Element::Cells(_) => return,
        }
        while let Some(mut node) = pending.pop() {
            match &mut node {
                Element::Node(_, attrs, children) | Element::TaggedNode(_, _, attrs, children) => {
                    pending.append(&mut std::mem::take(children));
                    drain_nearby_overlays(attrs, &mut pending);
                }
                Element::Empty | Element::Text(_) | Element::Raw(_) | Element::Cells(_) => {}
            }
            // `node` (now child- and overlay-free) drops here without recursion.
        }
    }
}

// ─── Show rows for the Ipe.Ui runtime types ─────────────────────────────────
// `Internals` leaves: a generated record or Model holding one renders the
// `<Module.Type>` marker, never the tree or its `M` payload.
crate::stringify::show_row!("Length", Internals, [] Length, |_| "<Ipe.Ui.Length>".to_owned());
crate::stringify::show_row!("HAlign", Internals, [] HAlign, |_| "<Ipe.Ui.HAlign>".to_owned());
crate::stringify::show_row!("VAlign", Internals, [] VAlign, |_| "<Ipe.Ui.VAlign>".to_owned());
crate::stringify::show_row!("Location", Internals, [] Location, |_| "<Ipe.Ui.Location>".to_owned());
crate::stringify::show_row!("PseudoClass", Internals, [] PseudoClass, |_| "<Ipe.Ui.PseudoClass>".to_owned());
crate::stringify::show_row!("Description", Internals, [] Description, |_| "<Ipe.Ui.Description>".to_owned());
crate::stringify::show_row!("LayoutContext", Internals, [] LayoutContext, |_| "<Ipe.Ui.LayoutContext>".to_owned());
crate::stringify::show_row!("UiAttribute", Internals, [M] Attribute<M>, |_| "<Ipe.Ui.Attribute>".to_owned());
crate::stringify::show_row!("Element", Internals, [M] Element<M>, |_| "<Ipe.Ui.Element>".to_owned());

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    // SSOT: the inline-style path, the `Ui.colorCss` kernel, and the direct
    // `Color::css` renderer must format one colour byte-identically. A second
    // renderer for the same value would break exactly this assertion.
    #[test]
    fn colour_renders_identically_across_paths() {
        let c = crate::color::Color::rgba(18, 52, 86, 0.5);
        let direct = c.to_css_rgba();
        let kernel = super::super::helpers::ui_color_css_(c);

        enum Msg {}
        let style = super::super::render::build_style_string(&[Attribute::<Msg>::AttrBgColor(c)]);

        assert_eq!(direct, "rgba(18,52,86,0.5)");
        assert_eq!(kernel, direct);
        assert_eq!(style, format!("background-color:{direct}"));
    }

    // Cross-language SSOT equivalence: `BaseLength::unit_css` output must be
    // byte-for-byte identical to `Ipe.Css.lengthToString` for every shared value
    // shape.
    //
    // Shared shapes: `Px n`, `Vh n`, `Vw n`.
    // Out of scope (no `Ipe.Css` spelling): `Fill`/`Content` and the
    // `minimum`/`maximum` bounds are layout intent in `Ipe.Ui` with no
    // counterpart in `Ipe.Css`.
    // The `.ipe` side of this assertion is exercised by the
    // `golden_css_length_color_ssot` fixture in the `g_stdui` integration suite.
    #[test]
    fn length_css_matches_ipe_css_length_to_string_for_shared_shapes() {
        let unit = |b: BaseLength| b.unit_css();
        assert_eq!(unit(BaseLength::Px(0)).as_deref(), Some("0px"));
        assert_eq!(unit(BaseLength::Px(16)).as_deref(), Some("16px"));
        assert_eq!(unit(BaseLength::Px(100)).as_deref(), Some("100px"));
        assert_eq!(unit(BaseLength::Vh(50)).as_deref(), Some("50vh"));
        assert_eq!(unit(BaseLength::Vh(100)).as_deref(), Some("100vh"));
        assert_eq!(unit(BaseLength::Vw(50)).as_deref(), Some("50vw"));
        assert_eq!(unit(BaseLength::Vw(100)).as_deref(), Some("100vw"));
        assert_eq!(unit(BaseLength::Content), None);
        assert_eq!(unit(BaseLength::Fill(Portion::ONE)), None);
    }

    // A bounded length renders through the one width renderer: the base and each
    // bound as separate declarations, never a CSS math function.
    #[test]
    fn length_renders_identically_across_paths() {
        let len = Length::vh(80).at_most(320);
        enum Msg {}
        let style = super::super::render::block_style_string(&[Attribute::<Msg>::AttrWidth(len)]);
        assert_eq!(style, "width:80vh;max-width:320px");
        let floor = Length::fill(Portion::ONE).at_least(100);
        let style = super::super::render::block_style_string(&[Attribute::<Msg>::AttrWidth(floor)]);
        assert_eq!(
            style, "width:100%;min-width:100px",
            "minimum is a lower bound"
        );
    }

    /// Refusal of a program-depth carrier: a million alternated bounds stay one
    /// flat `Copy` value that renders, lays out and drops on a small stack.
    #[test]
    fn deep_bound_chain_is_flat() {
        use super::super::helpers::{ui_maximum_, ui_minimum_, ui_shrink_};
        let worker = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let mut len = ui_shrink_();
                for i in 0..1_000_000_i64 {
                    len = if i % 2 == 0 {
                        ui_minimum_(i % 500, len)
                    } else {
                        ui_maximum_(1000 - i % 400, len)
                    };
                }
                enum Msg {}
                let css =
                    super::super::render::block_style_string(&[Attribute::<Msg>::AttrWidth(len)]);
                #[cfg(feature = "tui")]
                {
                    let view: Element<()> = Element::Node(
                        Description::NoDescription,
                        vec![Attribute::AttrWidth(len)],
                        vec![Element::Text("x".into())],
                    );
                    let _ = crate::tui::layout::element_to_cells(&view, 40, 10);
                }
                css
            });
        #[allow(clippy::expect_used)] // a failed spawn is a test-harness fault, not the subject
        let worker = worker.expect("spawn the small-stack worker");
        let css = worker.join();
        assert!(
            matches!(css.as_deref(), Ok(s) if s.starts_with("width:fit-content")),
            "{css:?}"
        );
    }

    // Cross-language SSOT equivalence: `Color::css` output must be byte-for-byte
    // identical to `Ipe.Css.colorToString` for the shared `Rgba` shape.
    //
    // Alpha formatting: uses the `'g'`-format float rule.
    // For `1.0` that yields `"1"` (no trailing `.0`); for `0.5` it yields `"0.5"`.
    // The `.ipe` side of this assertion is exercised by the
    // `golden_css_length_color_ssot` fixture in the `g_stdui` integration suite.
    #[test]
    fn color_css_matches_ipe_css_color_to_string_for_rgba() {
        use crate::color::Color as C;
        assert_eq!(C::rgba(0, 0, 0, 1.0).to_css_rgba(), "rgba(0,0,0,1)");
        assert_eq!(C::rgba(255, 0, 0, 1.0).to_css_rgba(), "rgba(255,0,0,1)");
        assert_eq!(C::rgba(0, 128, 255, 1.0).to_css_rgba(), "rgba(0,128,255,1)");
        assert_eq!(C::rgba(0, 0, 0, 0.0).to_css_rgba(), "rgba(0,0,0,0)");
        assert_eq!(
            C::rgba(255, 128, 0, 0.5).to_css_rgba(),
            "rgba(255,128,0,0.5)"
        );
    }
}
