//! Ipe.Ui style-marker injection.
//!
//! The shared `Ipe.Ui` stdlib emits `data-ipe-{mq,pc,tr,anim}-*` marker
//! *attributes* on elements for `Ui.breakpoint` / `Ui.mediaQuery`,
//! `Background.hoverColor` / `Ui.onPseudo`, `Transition.attribute`, and
//! `Animation.attribute`, consumed into ipe-id-scoped
//! `<style>` blocks; without this pass the Rust backend rendered the markers
//! inert and produced zero CSS, so hover / breakpoint / media-query /
//! transition / animation were entirely dead.
//!
//! Pre-condition: `assign_ipe_ids` has stamped a `ipe-id` attr on every
//! element. Post-condition: every marker attr is stripped (even on no-match, so
//! an empty marker never leaks as an inert `data-*`) and a `<style>` child is
//! prepended, carrying its own `ipe-id` so a later change to its CSS reaches the
//! client as a patch. Under an element that keeps no `<style>` (see
//! `bars_style`), the block is hoisted after the outermost such element.
//!
//! SECURITY: the `<style>` body is emitted as an `HRaw` node (CSS cannot be
//! entity-escaped without breaking it). A marker is its own attribute variant
//! ([`RuntimeMarker`]), which no program-facing constructor builds, but its
//! value is a plain string, so every builder below also re-validates its marker
//! payload through the shared `css_safety` policy (`SafeCssMediaQuery` / `sink_safe_declaration_list` / `SafeCssValue`
//! / `sink_safe_keyframes_body`) and drops the block fail-closed on any
//! breakout. The close-tag strip applied to EVERY CSS fragment stays as
//! belt-and-braces and must never be dropped. The selector uses the element's
//! own ipe-id (`assign_ipe_ids`), never a user attr. That id holds only
//! `[A-Za-z0-9_.:-]` (every tag and key byte outside `[A-Za-z0-9-]` is
//! hex-escaped behind `.`), so the quoted selector cannot be broken out of either.
//!
//! Idempotent: a second run finds the markers already stripped and is a no-op
//! (matches  idempotency contract), a belt-and-braces against a missed
//! call site.

use crate::html::{Attribute, Html, RAW_OR_RCDATA_TAGS, RuntimeMarker, is_void};

/// True when no `<style>` element may be written in the subtree of a `tag`
/// element, the element itself included.
///
/// A void element has no children. An RCDATA or RAWTEXT element reads a
/// `<style>` child as its text. A `<script>` or `<style>` is admitted only over
/// trusted raw children (`crate::html::admit_element`). Inside a `<select>`,
/// `<optgroup>` or `<option>` the parser drops the `<style>` tag and keeps the
/// CSS as label text; a `<colgroup>` is closed by it; under `<math>` it is not
/// a style element. Names match without regard to ASCII case, as the tag gate's
/// do.
fn bars_style(tag: &str) -> bool {
    is_void(tag)
        || RAW_OR_RCDATA_TAGS
            .iter()
            .chain(&[
                "script", "style", "select", "optgroup", "option", "colgroup", "math",
            ])
            .any(|t| tag.eq_ignore_ascii_case(t))
}

/// The four kinds of scoped `<style>` block the injection passes build.
///
/// Each kind owns its marker attrs, the owner attr its block carries, and the
/// segment that names its block's `ipe-id`; [`StyleBlock::ALL`] lists every kind,
/// so every consumer reads one table.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StyleBlock {
    MediaQuery,
    PseudoClass,
    Transition,
    Animation,
}

impl StyleBlock {
    /// Every kind, in the fixed pass order (the declaration order `Ord` reads).
    const ALL: [Self; 4] = [
        Self::MediaQuery,
        Self::PseudoClass,
        Self::Transition,
        Self::Animation,
    ];

    /// The marker attrs this kind's pass consumes.
    const fn markers(self) -> &'static [RuntimeMarker] {
        match self {
            Self::MediaQuery => &[RuntimeMarker::MqQuery, RuntimeMarker::MqRules],
            Self::PseudoClass => &[RuntimeMarker::PcRules],
            Self::Transition => &[RuntimeMarker::TrRules],
            Self::Animation => &[RuntimeMarker::AnimRules],
        }
    }

    /// The attr naming the owner's `ipe-id` on this kind's block.
    const fn owner_attr(self) -> RuntimeMarker {
        match self {
            Self::MediaQuery => RuntimeMarker::MqOwner,
            Self::PseudoClass => RuntimeMarker::PcOwner,
            Self::Transition => RuntimeMarker::TrOwner,
            Self::Animation => RuntimeMarker::AnimOwner,
        }
    }

    /// The field appended to the owner's `ipe-id` to name this kind's block.
    const fn id_field(self) -> &'static str {
        match self {
            Self::MediaQuery => "mq",
            Self::PseudoClass => "pc",
            Self::Transition => "tr",
            Self::Animation => "anim",
        }
    }

    /// The `ipe-id` of the block this kind builds for the element `owner`.
    ///
    /// The diff addresses every patch by `ipe-id`, and the block is built after
    /// the stamper ran, so it is stamped here, the one place it is built. A
    /// stamped id is a root segment followed by `_<index>_<tag>` steps: an odd
    /// number of `_`-separated fields, since no segment holds a `_`. This id is
    /// the owner's plus one field, an even count, so it equals no stamped id,
    /// and the blocks of one owner differ in that last field. The block's own
    /// rules select `[ipe-id="<owner>"]` exactly, which this id never matches.
    fn block_id(self, owner: &str) -> String {
        format!("{owner}_{}", self.id_field())
    }

    /// The CSS this kind's markers build on an element whose id is `owner`.
    fn build<M>(self, owner: &str, attrs: &[Attribute<M>]) -> String {
        match self {
            Self::MediaQuery => build_mq(owner, attrs),
            Self::PseudoClass => build_pc(owner, attrs),
            Self::Transition => build_tr(owner, attrs),
            Self::Animation => build_anim(owner, attrs),
        }
    }
}

/// Hard recursion-depth bound for the style-injection tree walk.
///
/// Same rationale and value as html's `MAX_HTML_DEPTH`: a deeply-nested
/// (attacker-influenced) tree would overflow the thread stack. Past the cap the
/// walk stops descending (deeper nodes keep their markers) rather than abort
/// the process.
const MAX_STYLE_DEPTH: usize = 1024;

/// Build every kind's scoped `<style>` block over the tree in one walk.
///
/// Call immediately after `assign_ipe_ids`, on the SAME tree that becomes both
/// the render output AND the diff baseline (applied before render + before
/// storing the tree, so the diff compares two already-injected trees and never
/// sees a marker-attr-vs-style-child asymmetry → no spurious replace).
///
/// The walk visits each element once and builds all of its blocks from the
/// [`StyleBlock::ALL`] table, so its cost does not grow with the number of
/// kinds. Each kind reads and strips only its own markers, and blocks are
/// placed in reverse `ALL` order, so the tree equals the one built by one walk
/// per kind run in `ALL` order.
///
/// A tree root that bars `<style>` has no parent to take the blocks of its
/// subtree: they are dropped, and the markers are still stripped. `Ui.layout`
/// wraps every view it renders in a `<div>`, so its trees never have such a root.
pub fn apply_style_injections<M>(node: &mut Html<M>) {
    drop(inject_pass(node, false, 0));
}

/// The blocks a subtree built but could not hold, in document order.
type Pending<M> = Vec<(StyleBlock, Html<M>)>;

/// The style-injection walk over a subtree.
///
/// An element that may hold a `<style>` prepends its own blocks and takes each
/// child's pending blocks into the sibling slots right after that child. One
/// under a barring element (`barred`, or its own tag) places nothing and returns
/// every block of its subtree to its parent.
fn inject_pass<M>(node: &mut Html<M>, barred: bool, depth: usize) -> Pending<M> {
    // Stack-overflow guard: stop descending a pathologically deep tree (deeper
    // nodes keep their markers — a truncated injection beats a process abort).
    if depth >= MAX_STYLE_DEPTH {
        return Vec::new();
    }
    let (tag, attrs, kids) = match node {
        Html::HElement(t, a, k) => (t, a, k),
        _ => return Vec::new(),
    };
    let barred = barred || bars_style(tag);
    // `build_style_node` strips the markers whether or not it builds a block.
    let own = StyleBlock::ALL
        .into_iter()
        .zip(build_style_blocks(attrs))
        .rev()
        .filter_map(|(kind, block)| block.map(|b| (kind, b)));
    if barred {
        let mut pending: Pending<M> = own.collect();
        for child in kids.iter_mut() {
            pending.extend(inject_pass(child, true, depth + 1));
        }
        return pending;
    }
    let mut out: Vec<Html<M>> = Vec::with_capacity(kids.len());
    out.extend(own.map(|(_, block)| block));
    for mut child in std::mem::take(kids) {
        let mut pending = inject_pass(&mut child, false, depth + 1);
        out.push(child);
        // Stable: within one kind the blocks keep document order.
        pending.sort_by_key(|(kind, _)| std::cmp::Reverse(*kind));
        out.extend(pending.into_iter().map(|(_, block)| block));
    }
    *kids = out;
    Vec::new()
}

/// One optional block per kind, slotted in [`StyleBlock::ALL`] order.
type StyleBlocks<M> = [Option<Html<M>>; StyleBlock::ALL.len()];

/// The block slots of an element that builds no block.
const fn no_style_blocks<M>() -> StyleBlocks<M> {
    [None, None, None, None]
}

/// Build every kind's block for one element and strip every marker it holds.
///
/// An element holding no marker key of any kind (the common case) builds
/// nothing and has nothing to strip, so it costs one scan of its attrs.
fn build_style_blocks<M>(attrs: &mut Vec<Attribute<M>>) -> StyleBlocks<M> {
    if !has_marker_key(attrs) {
        return no_style_blocks();
    }
    StyleBlock::ALL.map(|kind| build_style_node(attrs, kind))
}

/// True when `attrs` holds any kind's marker key, empty-valued included.
fn has_marker_key<M>(attrs: &[Attribute<M>]) -> bool {
    attrs.iter().any(|a| {
        matches!(a, Attribute::Marker(m, _)
            if StyleBlock::ALL.iter().any(|kind| kind.markers().contains(m)))
    })
}

/// Build the `<style>` node for an element's markers and strip those markers
/// from its attrs. Returns `None` (markers still stripped) when there's no
/// ipe-id, an ipe-id outside [`is_selector_safe_ipe_id`], no non-empty marker,
/// or the built CSS is empty.
fn build_style_node<M>(attrs: &mut Vec<Attribute<M>>, kind: StyleBlock) -> Option<Html<M>> {
    let markers = kind.markers();
    let ipe_id = match attr_get(attrs, "ipe-id") {
        Some(s) if is_selector_safe_ipe_id(&s) => s,
        _ => {
            strip_markers(attrs, markers);
            return None;
        }
    };
    let has_any = markers
        .iter()
        .any(|m| marker_get(attrs, *m).is_some_and(|v| !v.is_empty()));
    if !has_any {
        strip_markers(attrs, markers);
        return None;
    }
    let css = kind.build(&ipe_id, attrs); // reads markers BEFORE they're stripped
    strip_markers(attrs, markers);
    if css.is_empty() {
        return None;
    }
    Some(Html::HElement(
        "style".to_string(),
        vec![
            Attribute::Attr("ipe-id".to_string(), kind.block_id(&ipe_id)),
            Attribute::Marker(kind.owner_attr(), ipe_id),
        ],
        vec![Html::HRaw(css)],
    ))
}

/// The ipe-id is spliced raw into `[ipe-id="…"]` inside an `HRaw` `<style>`
/// body. `assign_ipe_ids` builds it from `[A-Za-z0-9_:.-]` alone (every tag
/// and key byte outside `[A-Za-z0-9-]` is hex-escaped behind `.`); an id with
/// any other byte (a `"`, `]`, `{`, `<`, `\`) did not come from that stamper
/// and gets no style block.
fn is_selector_safe_ipe_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
}

/// Read an attribute's value by key (owned clone — values are short and this
/// keeps the helper lifetime-free, which also dodges a false-positive in the
/// runtime indexing-precheck on `&'a [T]`).
fn attr_get<M>(attrs: &[Attribute<M>], key: &str) -> Option<String> {
    attrs.iter().find_map(|a| match a {
        Attribute::Attr(k, v) if k == key => Some(v.clone()),
        _ => None,
    })
}

/// Read a runtime marker's value. A program attribute spelling the same name is
/// not one.
fn marker_get<M>(attrs: &[Attribute<M>], marker: RuntimeMarker) -> Option<String> {
    attrs.iter().find_map(|a| match a {
        Attribute::Marker(m, v) if *m == marker => Some(v.clone()),
        _ => None,
    })
}

/// Every value of a repeatable marker, in attribute order.
fn marker_values<M>(attrs: &[Attribute<M>], marker: RuntimeMarker) -> Vec<String> {
    attrs
        .iter()
        .filter_map(|a| match a {
            Attribute::Marker(m, v) if *m == marker => Some(v.clone()),
            _ => None,
        })
        .collect()
}

fn strip_markers<M>(attrs: &mut Vec<Attribute<M>>, markers: &[RuntimeMarker]) {
    attrs.retain(|a| !matches!(a, Attribute::Marker(m, _) if markers.contains(m)));
}

// `strip_style_close` moved to the shared `css_safety` module (design §Q5: one
// policy, one place). Imported below so the Ipe.Ui pseudo-class / media-query
// `<style>` path and the Ipe.Css / styleNode `<style>` sink share the identical
// close-tag stripper.
use super::super::css_safety::{
    MotionRule, SafeCssMediaQuery, SafeCssValue, css_ident, sink_safe_declaration_list,
    sink_safe_keyframes_body, split_rule_body, strip_style_close,
};

fn build_mq<M>(ipe_id: &str, attrs: &[Attribute<M>]) -> String {
    let query = marker_get(attrs, RuntimeMarker::MqQuery).unwrap_or_default();
    let body = marker_get(attrs, RuntimeMarker::MqRules).unwrap_or_default();
    if query.is_empty() || body.is_empty() {
        return String::new();
    }
    // Sink-side re-validation. A marker value is a plain string, so it is
    // validated at THIS boundary and a breakout drops the whole block
    // fail-closed. `strip_style_close` stays as the final gate below.
    let safe_query = match SafeCssMediaQuery::parse(&query) {
        Some(q) => q.as_str().to_owned(),
        None => return String::new(),
    };
    let (declarations, motion) = split_rule_body(&body);
    let selector = format!("[ipe-id=\"{ipe_id}\"]");
    let mut rules = String::new();
    if !declarations.trim().is_empty() {
        let safe_rules = match sink_safe_declaration_list(declarations) {
            Some(r) => strip_style_close(r),
            None => return String::new(),
        };
        // The layout renderer writes `display:flex` and its siblings as INLINE
        // `style=""` declarations, which outrank a normal stylesheet rule. A
        // breakpoint that re-lays-out an element (`display:none`,
        // `align-items`, …) must therefore mark its declarations `!important`
        // to beat that inline layout. This does not defeat a caller's own
        // inline `!important`: an inline important declaration still wins over
        // a stylesheet important one, so an author who deliberately pins a
        // property inline keeps precedence.
        let important_rules = mark_declarations_important(&safe_rules);
        rules = format!("{selector} {{ {important_rules} }}");
    }
    let scope = format!("{}_mq", ipe_id_to_css_ident(ipe_id));
    let moving = motion_css(&selector, &scope, " !important", &motion);
    push_rule(&mut rules, &moving);
    if rules.is_empty() {
        return String::new();
    }
    format!("@media {safe_query} {{ {rules} }}")
}

/// Append `rule` to a space-separated rule list.
fn push_rule(rules: &mut String, rule: &str) {
    if rule.is_empty() {
        return;
    }
    if !rules.is_empty() {
        rules.push(' ');
    }
    rules.push_str(rule);
}

/// Append `!important` to each `;`-separated declaration in an already-safe
/// declaration list. A declaration that already carries `!important` (a caller
/// wrote it explicitly) is left untouched, so the output is idempotent. Empty
/// segments are dropped. Input MUST have passed `sink_safe_declaration_list`.
fn mark_declarations_important(rules: &str) -> String {
    let mut out = String::new();
    for decl in rules.split(';') {
        let d = decl.trim();
        if d.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(';');
        }
        out.push_str(d);
        if !d.to_ascii_lowercase().contains("!important") {
            out.push_str(" !important");
        }
    }
    out
}

fn build_pc<M>(ipe_id: &str, attrs: &[Attribute<M>]) -> String {
    let selector = format!("[ipe-id=\"{ipe_id}\"]");
    let ident = ipe_id_to_css_ident(ipe_id);
    let mut out = String::new();
    for entry in marker_values(attrs, RuntimeMarker::PcRules) {
        let (tag, body) = match entry.split_once('|') {
            Some(x) => x,
            None => continue,
        };
        let (pseudo, hover_gated) = match pseudo_selector_for_tag(tag) {
            Some(x) => x,
            None => continue,
        };
        let (declarations, motion) = split_rule_body(body);
        let scoped = format!("{selector}{pseudo}");
        let mut rules = String::new();
        if !declarations.trim().is_empty() {
            // Sink-side re-validation (see `build_mq`). A declaration that
            // fails drops THIS pseudo-rule only; sibling rules and the element
            // still render.
            let safe_css = match sink_safe_declaration_list(declarations) {
                Some(c) => strip_style_close(c),
                None => continue,
            };
            rules = format!("{scoped} {{ {safe_css} }}");
        }
        let moving = motion_css(&scoped, &format!("{ident}_{tag}"), "", &motion);
        push_rule(&mut rules, &moving);
        if rules.is_empty() {
            continue;
        }
        if hover_gated {
            push_rule(&mut out, &format!("@media (hover: hover) {{ {rules} }}"));
        } else {
            push_rule(&mut out, &rules);
        }
    }
    out
}

/// Wire-format pseudo-class tag → (selector, hover-gated). Keep in lock-step
/// with `pseudoClassTag` in Ipe.Ui.ipe /  `pseudoSelectorForTag`.
fn pseudo_selector_for_tag(tag: &str) -> Option<(&'static str, bool)> {
    match tag {
        "h" => Some((":hover", true)),
        "f" => Some((":focus", false)),
        "v" => Some((":focus-visible", false)),
        "a" => Some((":active", false)),
        "d" => Some((":disabled", false)),
        _ => None,
    }
}

fn build_tr<M>(ipe_id: &str, attrs: &[Attribute<M>]) -> String {
    element_motion_css(ipe_id, RuntimeMarker::TrRules, attrs)
}

fn build_anim<M>(ipe_id: &str, attrs: &[Attribute<M>]) -> String {
    element_motion_css(ipe_id, RuntimeMarker::AnimRules, attrs)
}

/// The motion rules an element's `marker` values add to the element itself.
fn element_motion_css<M>(ipe_id: &str, marker: RuntimeMarker, attrs: &[Attribute<M>]) -> String {
    let wires = marker_values(attrs, marker);
    let motion: Vec<MotionRule<'_>> = wires.iter().filter_map(|w| MotionRule::decode(w)).collect();
    let selector = format!("[ipe-id=\"{ipe_id}\"]");
    motion_css(&selector, &ipe_id_to_css_ident(ipe_id), "", &motion)
}

/// The CSS `motion` adds to `selector`, the one renderer of motion.
///
/// Each animation's `@keyframes` comes first, under its name suffixed by
/// `scope`, so two same-named animations with different keyframes do not
/// collide. The ungated rule follows, then the rule under
/// `prefers-reduced-motion: no-preference`, whose `animation` lists every
/// animation so it does not replace the ungated ones. `priority` follows each
/// declaration.
///
/// SECURITY: every field is re-validated here; one that fails drops its own
/// motion rule fail-closed, and `strip_style_close` stays as the final gate.
fn motion_css(selector: &str, scope: &str, priority: &str, motion: &[MotionRule<'_>]) -> String {
    let mut keyframes_css = String::new();
    let mut transition: Option<(String, bool)> = None;
    let mut animations: Vec<(String, bool)> = Vec::new();
    for rule in motion {
        match *rule {
            MotionRule::Transition { shorthand, respect } => {
                if let Some(v) = SafeCssValue::parse(shorthand) {
                    transition = Some((strip_style_close(v.as_str()), respect));
                }
            }
            MotionRule::Animation {
                name,
                tail,
                keyframes,
                respect,
            } => {
                let safe_name = sanitise_animation_name(name);
                let safe_tail = match SafeCssValue::parse(tail) {
                    Some(t) => strip_style_close(t.as_str()),
                    None => continue,
                };
                if safe_name.is_empty() {
                    continue;
                }
                // No keyframes: the name is one the page defines itself.
                let effective = if keyframes.is_empty() {
                    safe_name
                } else {
                    // The keyframes BODY legitimately contains `{ } ;`, so it
                    // goes through the keyframe-grammar validator.
                    let safe_body = match sink_safe_keyframes_body(keyframes) {
                        Some(b) => strip_style_close(b),
                        None => continue,
                    };
                    let effective = format!("{safe_name}__{scope}");
                    push_rule(
                        &mut keyframes_css,
                        &format!("@keyframes {effective} {{ {safe_body} }}"),
                    );
                    effective
                };
                animations.push((format!("{effective} {safe_tail}"), respect));
            }
        }
    }

    let mut ungated = String::new();
    let mut gated = String::new();
    if let Some((value, respect)) = &transition {
        let target = if *respect { &mut gated } else { &mut ungated };
        target.push_str(&format!(" transition: {value}{priority};"));
    }
    let always: Vec<&str> = animations
        .iter()
        .filter(|(_, respect)| !respect)
        .map(|(value, _)| value.as_str())
        .collect();
    if !always.is_empty() {
        ungated.push_str(&format!(" animation: {}{priority};", always.join(", ")));
    }
    if animations.iter().any(|(_, respect)| *respect) {
        let all: Vec<&str> = animations.iter().map(|(value, _)| value.as_str()).collect();
        gated.push_str(&format!(" animation: {}{priority};", all.join(", ")));
    }

    let mut out = keyframes_css;
    if !ungated.is_empty() {
        push_rule(&mut out, &format!("{selector} {{{ungated} }}"));
    }
    if !gated.is_empty() {
        push_rule(
            &mut out,
            &format!(
                "@media (prefers-reduced-motion: no-preference) {{ {selector} {{{gated} }} }}"
            ),
        );
    }
    out
}

/// ipe-id (`r_0_li:k`) → CSS-safe ident suffix (`r_0_li_k`) for @keyframes
/// names. Delegates to the single CSS-ident owner `css_safety::css_ident`.
fn ipe_id_to_css_ident(s: &str) -> String {
    css_ident(s)
}

/// An animation name (developer-authored) → a valid CSS `@keyframes` ident.
/// Delegates to the single CSS-ident owner `css_safety::css_ident`.
fn sanitise_animation_name(s: &str) -> String {
    css_ident(s)
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;
    use crate::css_safety::join_rule_body;

    /// The runtime's marker under its painted name, or a program attribute.
    fn attr(k: &str, v: &str) -> Attribute<()> {
        [
            RuntimeMarker::MqQuery,
            RuntimeMarker::MqRules,
            RuntimeMarker::PcRules,
            RuntimeMarker::TrRules,
            RuntimeMarker::AnimRules,
        ]
        .into_iter()
        .find(|m| m.name() == k)
        .map_or_else(
            || Attribute::Attr(k.to_string(), v.to_string()),
            |m| Attribute::Marker(m, v.to_string()),
        )
    }

    /// Prove the refusal: a program attribute spelling a marker name is not the
    /// marker, so it builds no `<style>` block.
    #[test]
    fn program_attribute_spelling_a_marker_name_builds_no_style_block() {
        let mut tree: Html<()> = Html::HElement(
            "button".to_string(),
            vec![
                attr("ipe-id", "r"),
                Attribute::Attr("data-ipe-pc-rules".into(), "h|color: red".into()),
                Attribute::Attr("data-ipe-mq-q".into(), "screen".into()),
                Attribute::Attr("data-ipe-mq-rules".into(), "color:red".into()),
                Attribute::Attr("data-ipe-tr-rules".into(), "color 200ms".into()),
            ],
            vec![],
        );
        apply_style_injections(&mut tree);
        assert_eq!(count_styles(&tree), 0);
    }

    /// An animation marker attr that honours reduced motion unless `respect`
    /// is false.
    fn anim_attr(name: &str, tail: &str, keyframes: &str, respect: bool) -> Attribute<()> {
        let rule = MotionRule::Animation {
            name,
            tail,
            keyframes,
            respect,
        };
        attr("data-ipe-anim-rules", &rule.encode().unwrap_or_default())
    }

    /// A transition marker attr.
    fn tr_attr(shorthand: &str, respect: bool) -> Attribute<()> {
        let rule = MotionRule::Transition { shorthand, respect };
        attr("data-ipe-tr-rules", &rule.encode().unwrap_or_default())
    }

    fn count_styles(n: &Html<()>) -> usize {
        match n {
            Html::HElement(t, _, kids) => {
                (if t == "style" { 1 } else { 0 }) + kids.iter().map(count_styles).sum::<usize>()
            }
            _ => 0,
        }
    }

    // SECURITY regression: the close-tag strip must be TOTAL — no spelling of
    // `</style` survives, including mixed case and post-removal reconstruction.
    #[test]
    fn strip_style_close_is_total() {
        // plain
        assert!(
            !strip_style_close("a</style>b")
                .to_ascii_lowercase()
                .contains("</style")
        );
        // mixed case (HTML end-tags are ASCII-case-insensitive)
        assert!(
            !strip_style_close("a</StYle>b")
                .to_ascii_lowercase()
                .contains("</style")
        );
        assert!(
            !strip_style_close("a</STYLE>b")
                .to_ascii_lowercase()
                .contains("</style")
        );
        // reconstruction across the join seam after a single removal
        assert!(
            !strip_style_close("</sty</stylele>")
                .to_ascii_lowercase()
                .contains("</style")
        );
        assert!(
            !strip_style_close("</st</STYLEyle>")
                .to_ascii_lowercase()
                .contains("</style")
        );
        // benign content is untouched
        assert_eq!(strip_style_close("color: red;"), "color: red;");
    }

    // SECURITY regression: a `</style><script>` payload in any CSS fragment must
    // be neutralised by the close-tag strip so it cannot break out of the raw
    // <style> block (stored-XSS). One test per build fn that takes raw-ish CSS.
    #[test]
    fn pc_strips_style_close_breakout() {
        let attrs = vec![
            attr("ipe-id", "r_0_button"),
            attr(
                "data-ipe-pc-rules",
                "h|color: red } </style><script>alert(1)</script>",
            ),
        ];
        let css = build_pc("r_0_button", &attrs);
        // Sink hardening: the forged rule carries a ruleset
        // breakout (`}`) + `</style>`; `sink_safe_declaration_list` drops the
        // whole pseudo-rule FAIL-CLOSED (stronger than the old strip-only
        // contract that let the sanitised `:hover` block through).
        assert!(!css.contains("</style"), "breakout not stripped: {css}");
        assert!(
            !css.to_ascii_lowercase().contains("<script"),
            "script leaked: {css}"
        );
        assert_eq!(
            css, "",
            "forged breakout pseudo-rule must drop fail-closed: {css}"
        );
    }

    #[test]
    fn mq_strips_style_close_in_query_and_rules() {
        let attrs = vec![
            attr("data-ipe-mq-q", "(max-width: 600px) </style>"),
            attr(
                "data-ipe-mq-rules",
                "color: blue </style><script>x</script>",
            ),
        ];
        let css = build_mq("r0", &attrs);
        // Sink hardening: both markers carry a `</style>`
        // breakout, so `SafeCssMediaQuery` (query) and `sink_safe_declaration_list`
        // (rules) each reject and `build_mq` drops the whole @media block
        // fail-closed — stronger than the old strip-then-still-emit contract.
        assert!(!css.contains("</style"), "{css}");
        assert_eq!(
            css, "",
            "forged breakout @media block must drop fail-closed: {css}"
        );
    }

    // Snapshot port of ../ipe fixture `70-style-injection`: the exact raw
    // media-query breakout probe must be neutralised — no `</style>` survives and
    // no `</style><script` breakout sequence forms (the injected `<script>` is
    // trapped inert inside the `<style>` block).
    #[test]
    fn fixture70_mediaquery_breakout_probe_neutralised() {
        let attrs = vec![
            attr(
                "data-ipe-mq-q",
                "(min-width: 1px) </style><script>alert(1)</script>",
            ),
            attr("data-ipe-mq-rules", "background-color:rgb(1,2,3)"),
        ];
        let css = build_mq("r_2_el", &attrs);
        assert!(!css.to_ascii_lowercase().contains("</style"), "{css}");
        assert!(
            !css.to_ascii_lowercase().contains("</style><script"),
            "{css}"
        );
        // Sink hardening: the query carries a `</style><script>`
        // breakout → `SafeCssMediaQuery` rejects it → `build_mq` drops the whole
        // @media block fail-closed (even though the rules half is legit).
        assert_eq!(
            css, "",
            "forged breakout query must drop the whole @media block: {css}"
        );
    }

    #[test]
    fn anim_strips_breakout_and_sanitises_name() {
        let attrs = vec![anim_attr(
            "9bad name!",
            "300ms ease",
            "0% { opacity: 0 } </style>",
            true,
        )];
        let css = build_anim("r.0#div", &attrs);
        assert!(!css.contains("</style"), "{css}");
        // Sink hardening: the body carries trailing content
        // after the last keyframe block (`</style>`), so
        // `sink_safe_keyframes_body` rejects it and the whole entry drops
        // FAIL-CLOSED (stronger than the old strip-then-still-emit contract).
        assert_eq!(
            css, "",
            "forged breakout keyframes body must drop the entry: {css}"
        );
    }

    #[test]
    fn anim_sanitises_name_on_legit_entry() {
        // Name sanitisation (leading digit prefixed, non-ident chars → `_`,
        // ipe-id-derived ident suffix) still applies on the legit path.
        let attrs = vec![anim_attr(
            "9bad name!",
            "300ms ease",
            "0% { opacity: 0 } 100% { opacity: 1 }",
            true,
        )];
        let css = build_anim("r.0#div", &attrs);
        assert!(css.contains("@keyframes _9bad_name___r_0_div"), "{css}");
        assert!(
            css.contains("@media (prefers-reduced-motion: no-preference)"),
            "respect=1 must keep the reduced-motion gate: {css}"
        );
    }

    /// An animation name starting with `-` followed by a digit must still
    /// become a valid CSS identifier (prefixed with `_`), never the invalid
    /// `-1x`-shaped ident the browser silently ignores.
    #[test]
    fn anim_name_leading_dash_digit_is_a_valid_css_ident() {
        let attrs = vec![anim_attr(
            "-1x",
            "300ms",
            "0% { opacity: 0 } 100% { opacity: 1 }",
            true,
        )];
        let css = build_anim("r.0", &attrs);
        assert!(css.contains("@keyframes _-1x__r_0"), "{css}");
    }

    /// The keyed ipe-id suffix goes through the same owner as the name: the
    /// key separator `:` maps to `_` rather than vanishing, so `li:k` and the
    /// unkeyed tag `lik` no longer share one `@keyframes` name.
    #[test]
    fn keyed_ipe_id_colon_maps_to_underscore_instead_of_vanishing() {
        let attrs = vec![anim_attr(
            "a:b",
            "300ms",
            "0% { opacity: 0 } 100% { opacity: 1 }",
            true,
        )];
        let keyed = build_anim("r_0_li:k", &attrs);
        assert!(keyed.contains("@keyframes a_b__r_0_li_k "), "{keyed}");
        let unkeyed = build_anim("r_0_lik", &attrs);
        assert!(unkeyed.contains("@keyframes a_b__r_0_lik "), "{unkeyed}");
    }

    #[test]
    fn build_anim_sink_keeps_legit_entries_byte_identical() {
        let attrs = vec![anim_attr(
            "fadeIn",
            "300ms ease-out 0ms 1 none",
            "0% { opacity: 0; transform: translateY(10px) } 100% { opacity: 1; transform: translateY(0px) }",
            false,
        )];
        let css = build_anim("r.0", &attrs);
        assert!(
            css.contains(
                "@keyframes fadeIn__r_0 { 0% { opacity: 0; transform: translateY(10px) } \
                 100% { opacity: 1; transform: translateY(0px) } }"
            ),
            "legit keyframes must survive byte-identical: {css}"
        );
        assert!(
            css.contains("animation: fadeIn__r_0 300ms ease-out 0ms 1 none;"),
            "legit shorthand tail must survive: {css}"
        );
        assert!(
            !css.contains("prefers-reduced-motion"),
            "respect=0 must skip the media gate: {css}"
        );
    }

    #[test]
    fn build_anim_sink_drops_forged_body_breakout() {
        // Forged body: valid first block, then a close-and-inject page-wide
        // rule + at-rule — exactly what `strip_style_close` alone missed.
        let attrs = vec![anim_attr(
            "x",
            "300ms",
            "0% { opacity: 0 } } body { display:none } @import url(//evil/x.css) {",
            true,
        )];
        assert_eq!(
            build_anim("r.0", &attrs),
            "",
            "forged keyframes-body breakout must drop the entry fail-closed"
        );
    }

    #[test]
    fn build_anim_sink_drops_forged_tail_breakout() {
        let attrs = vec![anim_attr(
            "x",
            "300ms; } [y] { color:red",
            "0% { opacity: 0 }",
            true,
        )];
        assert_eq!(
            build_anim("r.0", &attrs),
            "",
            "forged shorthand-tail breakout must drop the entry fail-closed"
        );
    }

    #[test]
    fn build_anim_sink_drops_only_the_forged_entry() {
        // Per-entry fail-closed posture (same as build_pc): the forged entry
        // drops, the legit sibling animation still renders.
        let attrs = vec![
            anim_attr(
                "evil",
                "300ms",
                "0% { opacity: 0 } </style><script>alert(1)</script>",
                true,
            ),
            anim_attr(
                "good",
                "200ms linear",
                "0% { opacity: 0 } 100% { opacity: 1 }",
                true,
            ),
        ];
        let css = build_anim("r.0", &attrs);
        assert!(!css.contains("evil__"), "forged entry must drop: {css}");
        assert!(
            !css.to_ascii_lowercase().contains("<script"),
            "script must never render: {css}"
        );
        assert!(
            css.contains("@keyframes good__r_0"),
            "legit sibling entry must survive: {css}"
        );
    }

    /// An ipe-id the stamper could not have produced never reaches the raw
    /// `[ipe-id="…"]` selector: no style block, markers still stripped.
    #[test]
    fn forged_ipe_id_outside_the_stamper_charset_gets_no_style_block() {
        for forged in [
            "x\"]{}*{color:red}[a=\"",
            "a]",
            "a{",
            "a\\22",
            "a\\",
            "a<b",
            "r_0_!x",
            "",
        ] {
            let mut tree: Html<()> = Html::HElement(
                "button".to_string(),
                vec![
                    attr("ipe-id", forged),
                    attr("data-ipe-pc-rules", "h|color: red"),
                ],
                vec![],
            );
            apply_style_injections(&mut tree);
            assert_eq!(count_styles(&tree), 0, "forged ipe-id {forged:?}");
            match &tree {
                Html::HElement(_, attrs, _) => assert!(
                    !attrs
                        .iter()
                        .any(|a| matches!(a, Attribute::Marker(RuntimeMarker::PcRules, _))),
                    "marker must be stripped for {forged:?}"
                ),
                _ => panic!("expected element"),
            }
        }
        // A stamper-shaped id (keyed, escaped doctype pseudo-tag) still styles.
        let mut tree: Html<()> = Html::HElement(
            "button".to_string(),
            vec![
                attr("ipe-id", "r_0_.21doctype-wrapper_0_li.x:k-1"),
                attr("data-ipe-pc-rules", "h|color: red"),
            ],
            vec![],
        );
        apply_style_injections(&mut tree);
        assert_eq!(count_styles(&tree), 1);
    }

    #[test]
    fn apply_prepends_style_child_and_strips_marker() {
        let mut tree: Html<()> = Html::HElement(
            "button".to_string(),
            vec![
                attr("ipe-id", "r"),
                attr("data-ipe-pc-rules", "h|color: red"),
            ],
            vec![Html::HText("x".to_string())],
        );
        apply_style_injections(&mut tree);
        match &tree {
            Html::HElement(_, attrs, kids) => {
                assert!(
                    !attrs
                        .iter()
                        .any(|a| matches!(a, Attribute::Marker(RuntimeMarker::PcRules, _))),
                    "marker must be stripped"
                );
                assert!(
                    matches!(kids.first(), Some(Html::HElement(t, _, _)) if t == "style"),
                    "style child must be prepended"
                );
            }
            _ => panic!("expected element"),
        }
    }

    #[test]
    fn void_element_hoists_style_to_sibling() {
        // An <input> (void) carrying a marker can't take a child <style>; it must
        // be hoisted to a sibling slot right after the input.
        let mut tree: Html<()> = Html::HElement(
            "div".to_string(),
            vec![attr("ipe-id", "r")],
            vec![Html::HElement(
                "input".to_string(),
                vec![
                    attr("ipe-id", "r_0_input"),
                    attr("data-ipe-pc-rules", "f|outline: none"),
                ],
                vec![],
            )],
        );
        apply_style_injections(&mut tree);
        if let Html::HElement(_, _, kids) = &tree {
            assert_eq!(kids.len(), 2, "input + hoisted style sibling");
            assert!(matches!(&kids[0], Html::HElement(t, _, _) if t == "input"));
            assert!(matches!(&kids[1], Html::HElement(t, _, _) if t == "style"));
        } else {
            panic!("expected element");
        }
    }

    #[test]
    fn textarea_pseudo_class_hoists_style_to_sibling_not_into_value() {
        use crate::html::render_html;
        // A <textarea>'s children ARE its text value, so a scoped <style> must be
        // hoisted to a sibling slot after it — never prepended as a child, which
        // would render raw CSS as the field's content. The user's typed value
        // (splice-as-content) must survive untouched.
        let mut tree: Html<()> = Html::HElement(
            "div".to_string(),
            vec![attr("ipe-id", "r")],
            vec![Html::HElement(
                "textarea".to_string(),
                vec![
                    attr("ipe-id", "r_0_textarea"),
                    attr("value", "user body"),
                    attr("data-ipe-pc-rules", "f|border-color: blue"),
                ],
                vec![],
            )],
        );
        apply_style_injections(&mut tree);
        if let Html::HElement(_, _, kids) = &tree {
            assert_eq!(kids.len(), 2, "textarea + hoisted style sibling");
            match &kids[0] {
                Html::HElement(t, _, ta_kids) => {
                    assert_eq!(t, "textarea");
                    assert!(
                        ta_kids.is_empty(),
                        "no <style> child may nest inside the textarea"
                    );
                }
                _ => panic!("expected textarea"),
            }
            assert!(matches!(&kids[1], Html::HElement(t, _, _) if t == "style"));
        } else {
            panic!("expected element");
        }
        // End-to-end HTML: the textarea's body is the user's value, NOT CSS.
        let s = render_html(&tree);
        assert!(
            s.contains(">user body</textarea>"),
            "textarea body must be the user's value: {s}"
        );
        assert!(
            !s.contains("<style") || s.find("<style").unwrap() > s.find("</textarea>").unwrap(),
            "the <style> must sit after (outside) the textarea, never in its value: {s}"
        );
        assert!(
            !s.contains("data-ipe-pc-rules"),
            "pseudo-class marker must be consumed into a style rule: {s}"
        );
    }

    #[test]
    fn raw_text_element_hoists_style_to_sibling_and_keeps_its_body() {
        use crate::html::render_html;
        // A `<script>` or `<style>` renders only over trusted raw children, so
        // a prepended `<style>` child would make the sink refuse the element
        // and drop its body: the scoped style must be hoisted instead.
        for tag in ["script", "STYLE"] {
            let mut tree: Html<()> = Html::HElement(
                "div".to_string(),
                vec![attr("ipe-id", "r")],
                vec![Html::HElement(
                    tag.to_string(),
                    vec![
                        attr("ipe-id", "r_0_x"),
                        attr("data-ipe-pc-rules", "h|color: red"),
                    ],
                    vec![Html::HRaw("raw_body".to_string())],
                )],
            );
            apply_style_injections(&mut tree);
            let Html::HElement(_, _, kids) = &tree else {
                assert!(matches!(tree, Html::HElement(..)), "{tag}: {tree:?}");
                return;
            };
            assert_eq!(kids.len(), 2, "{tag}: element + hoisted style: {tree:?}");
            assert!(
                matches!(kids.first(), Some(Html::HElement(t, _, k))
                    if t == tag && matches!(k.as_slice(), [Html::HRaw(b)] if b == "raw_body")),
                "{tag}: the body must stay the one trusted raw child: {tree:?}"
            );
            assert!(
                matches!(kids.get(1), Some(Html::HElement(t, _, _)) if t == "style"),
                "{tag}: {tree:?}"
            );
            let s = render_html(&tree);
            assert!(
                s.contains("raw_body"),
                "{tag}: element body must render: {s}"
            );
        }
    }

    /// A `<style>` inside `<select>` is dropped by the parser and its CSS
    /// becomes label text: the block of an `<option>`, grouped or not, is
    /// hoisted after the `<select>` (CI job `runtime-full-features`).
    #[test]
    fn option_styles_are_hoisted_out_of_the_select() {
        use crate::html::render_html;
        let option = |id: &str| marked("option", Some(id), &[PC], vec![]);
        let mut tree = marked(
            "div",
            Some("r"),
            &[],
            vec![marked(
                "select",
                Some("r_0_select"),
                &[TR],
                vec![
                    option("r_0_select_0_option"),
                    marked(
                        "optgroup",
                        Some("r_0_select_1_optgroup"),
                        &[PC],
                        vec![option("r_0_select_1_optgroup_0_option")],
                    ),
                ],
            )],
        );
        apply_style_injections(&mut tree);
        let out = render_html(&tree);
        let (inside, after) = out.split_at(out.find("</select>").unwrap_or(out.len()));
        assert!(!inside.contains("<style"), "{out}");
        assert_eq!(after.matches("<style").count(), 4, "{out}");
        for owner in [
            "r_0_select_0_option",
            "r_0_select_1_optgroup",
            "r_0_select_1_optgroup_0_option",
        ] {
            let selector = format!("[ipe-id=\"{owner}\"]:hover");
            assert!(after.contains(&selector), "{selector}: {out}");
        }
        assert!(!leaks_marker(&tree), "{tree:?}");
    }

    /// Every element under a barring one, at any depth, hands its blocks up.
    #[test]
    fn no_style_is_written_anywhere_under_a_barring_element() {
        for tag in [
            "SELECT", "noscript", "iframe", "textarea", "math", "colgroup",
        ] {
            let styled = marked("span", Some("r_0_x_0_b_0_span"), &[PC], vec![]);
            let bar = marked(
                tag,
                Some("r_0_x"),
                &[],
                vec![marked("b", Some("r_0_x_0_b"), &[], vec![styled])],
            );
            let mut tree = marked("div", Some("r"), &[], vec![bar]);
            apply_style_injections(&mut tree);
            let Html::HElement(_, _, kids) = &tree else {
                assert!(matches!(tree, Html::HElement(..)), "{tag}: {tree:?}");
                return;
            };
            assert_eq!(kids.len(), 2, "{tag}: {tree:?}");
            assert!(
                matches!(kids.get(1), Some(Html::HElement(t, _, _)) if t == "style"),
                "{tag}: {tree:?}"
            );
            assert_eq!(count_styles(&tree), 1, "{tag}: {tree:?}");
        }
    }

    #[test]
    fn void_root_strips_its_markers() {
        // A void element at the tree root has no parent to hoist a sibling style
        // and is never self-handled; its markers must still be stripped so they
        // don't leak as inert data-* attrs (post-condition).
        let mut tree: Html<()> = Html::HElement(
            "input".to_string(),
            vec![
                attr("ipe-id", "r"),
                attr("data-ipe-pc-rules", "f|outline: none"),
            ],
            vec![],
        );
        apply_style_injections(&mut tree);
        if let Html::HElement(_, attrs, _) = &tree {
            assert!(
                !attrs
                    .iter()
                    .any(|a| matches!(a, Attribute::Marker(RuntimeMarker::PcRules, _))),
                "void-root marker must be stripped"
            );
        } else {
            panic!("expected element");
        }
    }

    /// `Ui` attributes through the whole live pipeline, without the runtime's
    /// own sheet.
    fn rendered(attrs: Vec<crate::ui::element::Attribute<()>>) -> String {
        use crate::html::{assign_ipe_ids, render_html};
        use crate::ui::element::Element;
        use crate::ui::render::ui_layout;

        let mut html = ui_layout(attrs, Element::Text("hi".to_owned()));
        assign_ipe_ids(&mut html, "r");
        apply_style_injections(&mut html);
        render_html(&html).replace(crate::page_style::UI_CSS, "")
    }

    const FADE: &str = "0% { opacity: 0 } 100% { opacity: 1 }";
    const GATE: &str = "@media (prefers-reduced-motion: no-preference) {";

    fn animate(name: &str, keyframes: &str, respect: bool) -> crate::ui::element::Attribute<()> {
        crate::ui::helpers::ui_animate_raw_(
            name.to_owned(),
            "300ms ease".to_owned(),
            keyframes.to_owned(),
            respect,
        )
    }

    fn transition(shorthand: &str, respect: bool) -> crate::ui::element::Attribute<()> {
        crate::ui::helpers::ui_transition_raw_(shorthand.to_owned(), respect)
    }

    #[test]
    fn element_motion_is_a_gated_stylesheet_rule_with_its_keyframes() {
        let out = rendered(vec![
            transition("color 100ms", true),
            transition("opacity 200ms", true),
            animate("fadeIn", FADE, true),
        ]);
        assert!(out.contains("@keyframes fadeIn__r"), "{out}");
        assert!(out.contains(GATE), "{out}");
        assert!(out.contains("transition: opacity 200ms;"), "{out}");
        assert!(!out.contains("color 100ms"), "last transition wins: {out}");
        assert!(out.contains("animation: fadeIn__r"), "{out}");
        assert!(
            !out.contains("transition:opacity") && !out.contains("animation:fadeIn"),
            "motion is never an inline declaration: {out}"
        );
        assert!(!out.contains("data-ipe-tr-rules"), "{out}");
        assert!(!out.contains("data-ipe-anim-rules"), "{out}");
    }

    #[test]
    fn motion_opting_out_of_the_reduced_motion_gate_is_ungated() {
        let out = rendered(vec![
            transition("opacity 200ms", false),
            animate("spin", FADE, false),
        ]);
        assert!(out.contains("transition: opacity 200ms;"), "{out}");
        assert!(out.contains("animation: spin__r"), "{out}");
        assert!(!out.contains("prefers-reduced-motion"), "{out}");
    }

    /// The gated rule replaces the ungated `animation`, so it lists both.
    #[test]
    fn a_gated_animation_keeps_its_ungated_sibling() {
        let out = rendered(vec![
            animate("spin", FADE, false),
            animate("fadeIn", FADE, true),
        ]);
        let gated = out.split(GATE).nth(1).unwrap_or_default();
        assert!(
            gated.contains("spin__r") && gated.contains("fadeIn__r"),
            "{out}"
        );
    }

    /// Empty keyframes name a `@keyframes` the page defines itself.
    #[test]
    fn an_animation_without_keyframes_names_the_page_keyframes_and_is_gated() {
        let out = rendered(vec![animate("fadeIn", "", true)]);
        assert!(!out.contains("@keyframes"), "{out}");
        let gated = out.split(GATE).nth(1).unwrap_or_default();
        assert!(gated.contains("animation: fadeIn 300ms ease;"), "{out}");
    }

    #[test]
    fn pseudo_rule_motion_is_gated_and_carries_its_keyframes() {
        use crate::ui::helpers::{ui_hover_, ui_on_pseudo_};

        let out = rendered(vec![ui_on_pseudo_(
            ui_hover_(),
            vec![
                transition("opacity 200ms", true),
                animate("fadeIn", FADE, true),
            ],
        )]);
        assert!(out.contains("@keyframes fadeIn__r"), "{out}");
        assert!(out.contains("_h 300ms ease;"), "{out}");
        let gated = out.split(GATE).nth(1).unwrap_or_default();
        assert!(
            gated.contains(":hover") && gated.contains("transition: opacity 200ms;"),
            "{out}"
        );
        assert!(!out.contains("transition:opacity"), "{out}");
    }

    #[test]
    fn media_rule_motion_is_gated_inside_its_query() {
        use crate::ui::element::Element;
        use crate::ui::helpers::ui_media_query_;
        use crate::ui::render::ui_layout;

        let elem = ui_media_query_(
            "screen".to_owned(),
            vec![
                transition("opacity 200ms", true),
                animate("fadeIn", FADE, true),
            ],
            Element::Text("hi".to_owned()),
        );
        let mut html = ui_layout(vec![], elem);
        crate::html::assign_ipe_ids(&mut html, "r");
        apply_style_injections(&mut html);
        let out = crate::html::render_html(&html).replace(crate::page_style::UI_CSS, "");
        let query = out.split("@media screen {").nth(1).unwrap_or_default();
        assert!(query.contains("@keyframes fadeIn__r"), "{out}");
        assert!(query.contains(GATE), "{out}");
        assert!(
            query.contains("transition: opacity 200ms !important;"),
            "{out}"
        );
    }

    #[test]
    fn breakout_payloads_in_motion_reach_no_stylesheet_rule() {
        let out = rendered(vec![
            transition("all 1s } body{}", true),
            animate("a } body {", FADE, true),
            animate("ok", "0% { opacity: 0 } } body { display: none", true),
            crate::ui::helpers::ui_animate_raw_(
                "tail".to_owned(),
                "1s } body{}".to_owned(),
                FADE.to_owned(),
                true,
            ),
        ]);
        assert!(
            !out.contains("body{") && !out.contains("body {") && !out.contains("display: none"),
            "{out}"
        );
    }

    /// A declaration value or a motion field holding a separator opens no
    /// motion rule.
    #[test]
    fn a_separator_in_author_text_forges_no_motion_rule() {
        let forged = "x\u{1e}t\u{1f}0\u{1f}all 9s";
        let body = join_rule_body(&format!("color:{forged}"), &[]);
        assert!(split_rule_body(&body).1.is_empty(), "{body:?}");
        let rule = MotionRule::Transition {
            shorthand: forged,
            respect: true,
        };
        assert_eq!(rule.encode(), None);
        let out = rendered(vec![transition(forged, true)]);
        assert!(!out.contains("9s"), "{out}");
    }

    /// #113 spec §1.4 end-to-end: the FULL pipeline from a Rust
    /// `Attribute::AttrPseudoRule` (as `Background.hoverColor` constructs it)
    /// through `ui_layout` → `assign_ipe_ids` → `apply_style_injections` →
    /// `render_html` must produce a ipe-id-scoped `<style>` rule and leave NO
    /// `data-ipe-pc-rules` marker in the final HTML. Composes the whole
    /// pipeline, not just each half in isolation.
    #[test]
    fn end_to_end_ui_hover_color_renders_scoped_style_and_leaves_no_marker() {
        use crate::color::Color;
        use crate::html::{assign_ipe_ids, render_html};
        use crate::ui::element::Element;
        use crate::ui::helpers::ui_bg_hover_color_;
        use crate::ui::render::ui_layout;

        let attrs = vec![ui_bg_hover_color_::<()>(Color::rgba(0, 92, 215, 1.0))];
        let elem: Element<()> = Element::Text("hover me".to_owned());
        let mut html = ui_layout(attrs, elem);
        assign_ipe_ids(&mut html, "r");
        apply_style_injections(&mut html);
        let s = render_html(&html);
        assert!(
            !s.contains("data-ipe-pc-rules"),
            "marker must be consumed, never leak into final HTML: {s}"
        );
        assert!(
            s.contains("<style"),
            "scoped <style> block must render: {s}"
        );
        assert!(
            s.contains(":hover") && s.contains("background-color:rgba(0,92,215,1)"),
            "hover rule with the exact CSS must render: {s}"
        );
        assert!(
            s.contains("@media (hover: hover)"),
            "hover rules must be wrapped in the touch-device guard: {s}"
        );
    }

    /// UI CSS-escaping hardening (spec §6.2), the direct regression for
    /// Repro A: an adversarial `Font.family` value routed through
    /// `Ui.onPseudo` → `build_style_string` → `collect_html_attrs` →
    /// `apply_style_injections` must not survive into the emitted `<style>`
    /// block as a page-wide rule. The `}` breakout is dropped upstream in
    /// `build_style_string`, so no `body{`/`display:none` reaches the sink,
    /// while the scoped `:hover` rule + `@media (hover: hover)` guard stay.
    #[test]
    fn onpseudo_font_family_breakout_is_neutralised_end_to_end() {
        use crate::html::{assign_ipe_ids, render_html};
        use crate::ui::element::Element;
        use crate::ui::helpers::{ui_hover_, ui_on_pseudo_};
        use crate::ui::render::ui_layout;

        let evil = "s } body { display:none } .x:hover {".to_owned();
        let pseudo = ui_on_pseudo_::<()>(
            ui_hover_(),
            vec![crate::ui::element::Attribute::AttrFontFamily(evil)],
        );
        let mut html = ui_layout(vec![pseudo], Element::Text("hi".to_owned()));
        assign_ipe_ids(&mut html, "r");
        apply_style_injections(&mut html);
        // The runtime's own sheet has a `body` rule; only author CSS is judged.
        let out = render_html(&html).replace(crate::page_style::UI_CSS, "");
        assert!(
            !out.contains("body {") && !out.contains("body{") && !out.contains("display:none"),
            "page-wide selector must not survive the collector gate: {out}"
        );
    }

    /// Refusal of a bounded width the sink drops: `Ui.onPseudo Hover [Ui.width
    /// (Ui.minimum 96 Ui.shrink)]` reaches the scoped `<style>` block as plain
    /// `width` / `min-width` declarations the CSS gate admits.
    #[test]
    fn pseudo_rule_with_bounded_width_survives_sink() {
        use crate::html::{assign_ipe_ids, render_html};
        use crate::ui::element::Element;
        use crate::ui::helpers::{ui_hover_, ui_minimum_, ui_on_pseudo_, ui_shrink_, ui_width_};
        use crate::ui::render::ui_layout;

        let pseudo =
            ui_on_pseudo_::<()>(ui_hover_(), vec![ui_width_(ui_minimum_(96, ui_shrink_()))]);
        let mut html = ui_layout(vec![pseudo], Element::Text("hi".to_owned()));
        assign_ipe_ids(&mut html, "r");
        apply_style_injections(&mut html);
        let out = render_html(&html);
        let style = out
            .split("<style")
            .skip(1)
            .find(|block| block.contains(":hover"))
            .unwrap_or("");
        assert!(
            style.contains("min-width:96px"),
            "hover rule keeps the floor: {out}"
        );
        assert!(
            style.contains("width:fit-content"),
            "hover rule keeps the base: {out}"
        );
        assert!(!out.contains("max(96px"), "no CSS math function: {out}");
    }

    /// Repro B: an `@import` breakout through `Background.image` inside
    /// `Ui.onPseudo` must not reach the emitted `<style>` block.
    #[test]
    fn onpseudo_bg_image_import_breakout_is_neutralised_end_to_end() {
        use crate::html::{assign_ipe_ids, render_html};
        use crate::ui::element::Element;
        use crate::ui::helpers::{ui_hover_, ui_on_pseudo_};
        use crate::ui::render::ui_layout;

        let evil = "x) } @import url(\"https://evil.example/x.css\") ; .y:hover { background:url(x"
            .to_owned();
        let pseudo = ui_on_pseudo_::<()>(
            ui_hover_(),
            vec![crate::ui::element::Attribute::AttrBgImage(evil)],
        );
        let mut html = ui_layout(vec![pseudo], Element::Text("hi".to_owned()));
        assign_ipe_ids(&mut html, "r");
        apply_style_injections(&mut html);
        let out = render_html(&html);
        assert!(
            !out.contains("@import"),
            "remote @import must not survive the collector gate: {out}"
        );
    }

    /// `Ui.mediaQuery` exact-output pin at the injector: the marker pair on a
    /// ipe-id-stamped element must expand to EXACTLY the shape
    /// `<style data-ipe-mq="<sid>" ipe-id="<sid>_mq">@media <q> { [ipe-id="<sid>"] { <rules> } }</style>`
    /// prepended as the first child, with both markers stripped.
    #[test]
    fn media_query_markers_expand_to_exact_scoped_style_block() {
        use crate::html::render_html;

        let mut tree: Html<()> = Html::HElement(
            "div".to_string(),
            vec![
                attr("ipe-id", "mq0"),
                attr("data-ipe-mq-q", "(min-width: 768px)"),
                attr("data-ipe-mq-rules", "background-color:rgba(18,18,24,1)"),
            ],
            vec![Html::HText("responsive".to_string())],
        );
        apply_style_injections(&mut tree);
        let s = render_html(&tree);
        assert!(
            s.contains(
                "<style data-ipe-mq=\"mq0\" ipe-id=\"mq0_mq\">@media (min-width: 768px) { \
                 [ipe-id=\"mq0\"] { background-color:rgba(18,18,24,1) !important } }</style>"
            ),
            "exact <style data-ipe-mq=…> block must render (with !important so the \
             breakpoint beats inline layout): {s}"
        );
        assert!(
            !s.contains("data-ipe-mq-q") && !s.contains("data-ipe-mq-rules"),
            "markers must be consumed, never leak into final HTML: {s}"
        );
    }

    /// `Ui.mediaQuery` FULL-pipeline end-to-end (producer → consumer): the
    /// runtime helper's wrapper (`ui_media_query_`) through `ui_layout` →
    /// `assign_ipe_ids` → `apply_style_injections` → `render_html` must
    /// produce a ipe-id-scoped `@media` `<style>` block, leave no marker, and
    /// keep the rule keyed to the wrapper's own ipe-id so two media queries
    /// on one page cannot cross-contaminate.
    #[test]
    fn end_to_end_ui_media_query_renders_scoped_style_and_leaves_no_marker() {
        use crate::color::Color;
        use crate::html::{assign_ipe_ids, render_html};
        use crate::ui::element::{Attribute, Element};
        use crate::ui::helpers::ui_media_query_;
        use crate::ui::render::ui_layout;

        let elem = ui_media_query_::<()>(
            "(min-width: 768px)".to_owned(),
            vec![Attribute::AttrBgColor(Color::rgba(18, 18, 24, 1.0))],
            Element::Text("responsive".to_owned()),
        );
        let mut html = ui_layout(vec![], elem);
        assign_ipe_ids(&mut html, "r");
        apply_style_injections(&mut html);
        let s = render_html(&html);
        assert!(
            !s.contains("data-ipe-mq-q") && !s.contains("data-ipe-mq-rules"),
            "markers must be consumed, never leak into final HTML: {s}"
        );
        assert!(
            s.contains("<style data-ipe-mq=\""),
            "scoped <style data-ipe-mq=…> block must render: {s}"
        );
        assert!(
            s.contains("@media (min-width: 768px) { [ipe-id=\""),
            "@media rule must be ipe-id-scoped: {s}"
        );
        assert!(
            s.contains("background-color:rgba(18,18,24,1) !important } }"),
            "collector rules must land inside the scoped block, marked !important \
             so the breakpoint beats inline layout: {s}"
        );
    }

    /// Render-proof for the fillPortion + mediaQuery layout fixes: the exact
    /// repros through the full producer -> assign_ipe_ids ->
    /// apply_style_injections -> render_html pipeline. Emits the whole page
    /// HTML (printed under `--nocapture` for a live browser computed-style
    /// check) and asserts the load-bearing CSS: each `fillPortion` column
    /// carries `flex-grow:<n>` + `flex-basis:0` so the portion, not the
    /// content, drives its width inside the `flex-wrap:wrap` row; and the
    /// `display:none` media rule lands on the styled node's own selector AND
    /// carries `!important`, so it beats the element's inline `display:flex`.
    #[test]
    fn render_proof_fill_portion_and_media_query() {
        use crate::html::{assign_ipe_ids, render_html};
        use crate::ui::element::{Attribute, Element, Length};
        use crate::ui::helpers::{ui_column_, ui_el_, ui_media_query_, ui_row_, ui_wrapped_row_};
        use crate::ui::render::ui_layout;

        // Two fillPortion columns (7 / 3) inside a wrappedRow.
        let row: Element<()> = ui_wrapped_row_(
            vec![],
            vec![
                ui_el_(
                    vec![Attribute::AttrWidth(Length::fill_portion(7))],
                    Element::Text("left".to_owned()),
                ),
                ui_el_(
                    vec![Attribute::AttrWidth(Length::fill_portion(3))],
                    Element::Text("right".to_owned()),
                ),
            ],
        );
        // A nav hidden below 999px — its inline display:flex (from the row
        // marker) must lose to the media rule.
        let nav: Element<()> = ui_media_query_(
            "(max-width: 999px)".to_owned(),
            vec![Attribute::AttrStyle(
                "display".to_owned(),
                "none".to_owned(),
            )],
            ui_row_(vec![], vec![Element::Text("nav".to_owned())]),
        );

        let page = ui_column_(vec![], vec![row, nav]);
        let mut html = ui_layout(vec![], page);
        assign_ipe_ids(&mut html, "r");
        apply_style_injections(&mut html);
        let s = render_html(&html);
        println!("RENDER_PROOF_HTML_START\n{s}\nRENDER_PROOF_HTML_END");

        // Both portions drive width via flex-grow + flex-basis:0.
        assert!(
            s.contains("flex-grow:7") && s.contains("flex-grow:3"),
            "both fillPortion columns must emit their flex-grow: {s}"
        );
        assert!(
            s.matches("flex-basis:0").count() >= 2,
            "each fillPortion column must emit flex-basis:0 so the portion (not \
             content) drives width: {s}"
        );
        // The media rule targets a real node selector, is !important, and the
        // nav still carries its inline display:flex to be overridden.
        assert!(
            s.contains("@media (max-width: 999px) { [ipe-id=")
                && s.contains("display:none !important"),
            "breakpoint rule must be ipe-id-scoped and !important: {s}"
        );
        assert!(
            s.contains("display:flex"),
            "nav keeps its inline layout for the media rule to override: {s}"
        );
    }

    /// SECURITY end-to-end: a breakout media-query string through the real
    /// producer must be neutralised — the `SafeCssMediaQuery` gate drops the
    /// markers at construction, so the pipeline emits NO `@media`, NO
    /// `</style` breakout, and NO `<script>`, while the child still renders.
    #[test]
    fn end_to_end_ui_media_query_breakout_is_neutralised() {
        use crate::color::Color;
        use crate::html::{assign_ipe_ids, render_html};
        use crate::ui::element::{Attribute, Element};
        use crate::ui::helpers::ui_media_query_;
        use crate::ui::render::ui_layout;

        let elem = ui_media_query_::<()>(
            "(min-width: 1px) </style><script>alert(1)</script> { } @import url(evil)".to_owned(),
            vec![Attribute::AttrBgColor(Color::rgba(1, 2, 3, 1.0))],
            Element::Text("still here".to_owned()),
        );
        let mut html = ui_layout(vec![], elem);
        assign_ipe_ids(&mut html, "r");
        apply_style_injections(&mut html);
        let s = render_html(&html);
        let low = s.to_ascii_lowercase();
        assert!(
            !low.contains("</style><script"),
            "breakout must not form: {s}"
        );
        assert!(!low.contains("<script"), "script must never render: {s}");
        assert!(
            !low.contains("@media"),
            "gated query must emit no rule: {s}"
        );
        assert!(!low.contains("@import"), "at-rule must not survive: {s}");
        assert!(s.contains("still here"), "child must still render: {s}");
    }

    // ── Sink-side forgery gates ───────────────
    // A marker value is a plain string that carries no proof it passed the
    // producer's `SafeCssValue` / `SafeCssMediaQuery` gates, so the sink builders
    // re-validate it and drop the block fail-closed on any breakout.

    #[test]
    fn build_mq_sink_drops_forged_rules_breakout() {
        // Forged rules containing a ruleset breakout + at-rule injection.
        let attrs = vec![
            attr("data-ipe-mq-q", "screen"),
            attr(
                "data-ipe-mq-rules",
                "color:red } [ipe-id=\"x\"] { } @import url(//evil/x.css)",
            ),
        ];
        assert_eq!(
            build_mq("r.0", &attrs),
            "",
            "forged breakout rules must drop the whole @media block"
        );
    }

    #[test]
    fn build_mq_sink_drops_forged_query_breakout() {
        let attrs = vec![
            attr("data-ipe-mq-q", "screen { } [x] { }"),
            attr("data-ipe-mq-rules", "color:red"),
        ];
        assert_eq!(
            build_mq("r.0", &attrs),
            "",
            "forged breakout query must drop the whole @media block"
        );
    }

    #[test]
    fn build_mq_sink_keeps_legit_markers() {
        let attrs = vec![
            attr("data-ipe-mq-q", "(min-width: 768px)"),
            attr("data-ipe-mq-rules", "background-color:rgba(18,18,24,1)"),
        ];
        let out = build_mq("r.0", &attrs);
        assert!(
            out.contains("@media (min-width: 768px) { [ipe-id=\"r.0\"]"),
            "legit query + selector must survive: {out}"
        );
        assert!(
            out.contains("background-color:rgba(18,18,24,1) !important"),
            "legit rules must survive, marked !important to beat inline layout: {out}"
        );
    }

    #[test]
    fn build_mq_marks_declarations_important_and_respects_explicit_important() {
        // Every emitted declaration gets `!important` so the breakpoint beats
        // the inline layout props the renderer writes on `style=""`; a caller's
        // own `!important` is not doubled.
        let attrs = vec![
            attr("data-ipe-mq-q", "(max-width: 999px)"),
            attr("data-ipe-mq-rules", "display:none;color:red !important"),
        ];
        let out = build_mq("r.0", &attrs);
        assert!(
            out.contains("display:none !important;color:red !important"),
            "each declaration marked !important, existing !important not doubled: {out}"
        );
        assert!(
            !out.contains("!important !important"),
            "must never double an existing !important: {out}"
        );
    }

    #[test]
    fn build_tr_sink_drops_forged_breakout() {
        let attrs = vec![tr_attr("x } [y] { color:red } @import url(evil)", true)];
        assert_eq!(
            build_tr("r.0", &attrs),
            "",
            "forged transition breakout must drop the block"
        );
    }

    #[test]
    fn build_pc_sink_drops_forged_breakout() {
        let attrs = vec![attr(
            "data-ipe-pc-rules",
            "h|color:red } [x] { } @import url(evil)",
        )];
        assert_eq!(
            build_pc("r.0", &attrs),
            "",
            "forged pseudo-class breakout must drop that rule"
        );
    }

    /// SECURITY (appearance-hot-swap sink preservation, raw-CSS kernel): a
    /// `Ui.animate` keyframes body / shorthand tail that reaches the live
    /// `build_anim` sink from a dev-patched `LiteralTable` slot must be
    /// neutralised byte-identically to the same value baked as a direct literal.
    /// The hoist changes only WHERE the String originates; the sink
    /// (`sink_safe_keyframes_body` on the body, `SafeCssValue` on the tail,
    /// `sanitise_animation_name` on the name, `strip_style_close` belt-and-braces)
    /// is a pure function of the marker String, so dev == prod. Vectors probe the
    /// `}`/`@import`/`</style>` breakout and whitespace evasion of the body.
    #[test]
    fn animate_dev_patched_body_is_neutralised_identically_to_baked() {
        use crate::web::LiteralTable;

        // The keyframes body of the `Ui.animate` marker is the String this
        // slice hoists. Each vector is an adversarial BODY.
        let bodies = [
            "0% { opacity: 0 } } body { display:none } @import url(//evil/x.css) {",
            "0% { opacity: 0 } </style><script>alert(1)</script>",
            "0% { opacity: 0 }   }   [x]{color:red",
        ];
        for body in bodies {
            let baked = build_anim("r.0#div", &[anim_attr("anim", "300ms ease", body, true)]);

            // Dev-patched path: the body is read back from a patched table slot,
            // the exact emitted read shape, then encoded into the same marker.
            let mut table = LiteralTable::from_defaults(&["0% { opacity: 0 } 100% { opacity: 1 }"]);
            table.apply_patch(&[(0, body.to_owned())]);
            let patched = build_anim(
                "r.0#div",
                &[anim_attr("anim", "300ms ease", &table.get(0), true)],
            );

            assert_eq!(
                baked, patched,
                "dev-patched keyframes body must render identically to the baked \
                 literal (one sink, dev == prod) for body {body:?}"
            );
            // The sink drops the whole entry fail-closed on a breakout body.
            assert_eq!(
                patched, "",
                "adversarial keyframes body must drop fail-closed at the sink for {body:?}"
            );
        }
    }

    #[test]
    fn idempotent_second_run_adds_no_duplicate_style() {
        let mut tree: Html<()> = Html::HElement(
            "div".to_string(),
            vec![attr("ipe-id", "r"), tr_attr("color 200ms", true)],
            vec![],
        );
        apply_style_injections(&mut tree);
        let first = count_styles(&tree);
        apply_style_injections(&mut tree);
        assert_eq!(first, count_styles(&tree), "second run must be a no-op");
    }

    /// A session's view of a `button` whose hover colour is `color`, stamped
    /// and injected the way every render is.
    fn hover_page(color: &str) -> Html<()> {
        let mut tree: Html<()> = Html::HElement(
            "div".to_string(),
            vec![],
            vec![Html::HElement(
                "button".to_string(),
                vec![attr("data-ipe-pc-rules", &format!("h|color: {color}"))],
                vec![Html::HText("x".to_string())],
            )],
        );
        crate::html::assign_ipe_ids(&mut tree, "r");
        apply_style_injections(&mut tree);
        tree
    }

    /// A changed hover colour reaches the client as a text patch of the
    /// existing block, so the element keeps its nonce and its place.
    #[test]
    fn changed_injected_css_is_a_text_patch_at_its_own_block() {
        let patches = crate::dom::diff(
            &hover_page("red"),
            &hover_page("green"),
            &crate::html::RenderCtx::Unstamped,
        );
        assert_eq!(patches.len(), 1, "{patches:?}");
        let Some(patch) = patches.first() else {
            return;
        };
        assert_eq!(patch.id, "r_0_button_pc", "{patch:?}");
        assert!(patch.html.is_none() && patch.attrs.is_empty(), "{patch:?}");
        assert!(
            patch
                .text
                .as_deref()
                .is_some_and(|css| css.contains("green") && !css.contains("red")),
            "{patch:?}"
        );
    }

    /// An unchanged hover colour yields no patch.
    #[test]
    fn unchanged_injected_css_yields_no_patch() {
        let patches = crate::dom::diff(
            &hover_page("red"),
            &hover_page("red"),
            &crate::html::RenderCtx::Unstamped,
        );
        assert!(patches.is_empty(), "{patches:?}");
    }

    fn collect_ids(n: &Html<()>, elements: &mut usize, ids: &mut Vec<(String, String)>) {
        if let Html::HElement(tag, attrs, kids) = n {
            *elements += 1;
            if let Some(id) = attr_get(attrs, "ipe-id") {
                ids.push((tag.clone(), id));
            }
            for kid in kids {
                collect_ids(kid, elements, ids);
            }
        }
    }

    /// Every element of an injected tree carries an `ipe-id`, no two alike: a
    /// block's id names no stamped element, keyed and hoisted owners included.
    #[test]
    fn every_injected_block_has_its_own_ipe_id() {
        let mut tree: Html<()> = Html::HElement(
            "div".to_string(),
            vec![],
            vec![
                Html::HElement(
                    "li".to_string(),
                    vec![
                        attr("ipe-key", "a_b"),
                        attr("data-ipe-mq-q", "(min-width: 768px)"),
                        attr("data-ipe-mq-rules", "background-color:rgba(18,18,24,1)"),
                        attr("data-ipe-pc-rules", "h|color: red"),
                        tr_attr("color 200ms", true),
                    ],
                    vec![Html::HElement("pc".to_string(), vec![], vec![])],
                ),
                Html::HElement(
                    "input".to_string(),
                    vec![
                        attr("name", "x_pc"),
                        attr("data-ipe-pc-rules", "f|outline: none"),
                    ],
                    vec![],
                ),
            ],
        );
        crate::html::assign_ipe_ids(&mut tree, "r");
        apply_style_injections(&mut tree);
        let (mut elements, mut ids) = (0, vec![]);
        collect_ids(&tree, &mut elements, &mut ids);
        assert_eq!(count_styles(&tree), 4, "{ids:?}");
        assert_eq!(ids.len(), elements, "an element lacks an ipe-id: {ids:?}");
        let mut distinct: Vec<&str> = ids.iter().map(|(_, id)| id.as_str()).collect();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(
            distinct.len(),
            ids.len(),
            "two elements share an ipe-id: {ids:?}"
        );
        for (tag, id) in &ids {
            let fields = id.split('_').count();
            assert_eq!(
                fields % 2 == 0,
                tag == "style",
                "only a block id has an even field count: {tag} {id}"
            );
        }
        for kind in StyleBlock::ALL {
            let id = kind.block_id("r");
            assert_eq!(
                StyleBlock::ALL
                    .iter()
                    .filter(|other| other.block_id("r") == id)
                    .count(),
                1,
                "{id}"
            );
        }
    }

    /// The tree one walk per kind builds, in `ALL` order: the reference the
    /// fused walk must reproduce byte for byte.
    fn reference_apply(node: &mut Html<()>) {
        for kind in StyleBlock::ALL {
            drop(reference_pass(node, kind, false, 0));
        }
    }

    /// One kind's walk: returns the blocks the subtree under `node` could not
    /// hold.
    fn reference_pass(
        node: &mut Html<()>,
        kind: StyleBlock,
        barred: bool,
        depth: usize,
    ) -> Vec<Html<()>> {
        if depth >= MAX_STYLE_DEPTH {
            return Vec::new();
        }
        let Html::HElement(tag, attrs, kids) = node else {
            return Vec::new();
        };
        let barred = barred || bars_style(tag);
        let own = build_style_node(attrs, kind);
        let mut out = Vec::with_capacity(kids.len());
        let mut pending = Vec::new();
        if barred {
            pending.extend(own);
        } else {
            out.extend(own);
        }
        for mut child in std::mem::take(kids) {
            let up = reference_pass(&mut child, kind, barred, depth + 1);
            out.push(child);
            if barred {
                pending.extend(up);
            } else {
                out.extend(up);
            }
        }
        *kids = out;
        pending
    }

    /// Inject `tree` with the fused walk and with the reference.
    ///
    /// Both must render the same bytes and be the same tree; the fused tree is
    /// returned.
    fn fused_matches_reference(tree: &Html<()>) -> Html<()> {
        use crate::html::render_html;
        let mut fused = tree.clone();
        apply_style_injections(&mut fused);
        let mut reference = tree.clone();
        reference_apply(&mut reference);
        assert_eq!(render_html(&fused), render_html(&reference));
        assert_eq!(fused, reference);
        fused
    }

    type Markers = &'static [(&'static str, &'static str)];

    const MQ: Markers = &[
        ("data-ipe-mq-q", "(min-width: 768px)"),
        ("data-ipe-mq-rules", "color:red"),
    ];
    const PC: Markers = &[
        ("data-ipe-pc-rules", "h|color: blue"),
        ("data-ipe-pc-rules", "f|outline: none"),
    ];
    const TR: Markers = &[("data-ipe-tr-rules", "t\u{1f}0\u{1f}color 200ms")];
    const ANIM: Markers = &[(
        "data-ipe-anim-rules",
        "a\u{1f}1\u{1f}spin\u{1f}300ms ease\u{1f}0% { opacity: 0 } 100% { opacity: 1 }",
    )];
    const ALL_KINDS: [Markers; 4] = [MQ, PC, TR, ANIM];
    const EMPTY_MQ_RULES: Markers = &[
        ("data-ipe-mq-q", "(min-width: 1px)"),
        ("data-ipe-mq-rules", ""),
    ];
    const REFUSED_MQ_QUERY: Markers = &[
        ("data-ipe-mq-q", "(x){"),
        ("data-ipe-mq-rules", "color:red"),
    ];

    /// An element with an optional `ipe-id`, the given marker groups and kids.
    fn marked(tag: &str, id: Option<&str>, groups: &[Markers], kids: Vec<Html<()>>) -> Html<()> {
        let mut attrs: Vec<Attribute<()>> = id.map(|i| attr("ipe-id", i)).into_iter().collect();
        attrs.extend(
            groups
                .iter()
                .flat_map(|g| g.iter().map(|(k, v)| attr(k, v))),
        );
        Html::HElement(tag.to_string(), attrs, kids)
    }

    /// A tree carrying every kind, nested, repeated and hoisted.
    ///
    /// It also drives each branch that builds no block: an empty marker, no
    /// `ipe-id`, a forged `ipe-id`, and CSS the sink refuses.
    fn representative_tree() -> Html<()> {
        let rows = vec![
            marked("li", Some("r_2_ul_0_li"), &[PC, TR], vec![]),
            marked("li", Some("r_2_ul_1_li"), &[EMPTY_MQ_RULES], vec![]),
            marked("li", Some("r_2_ul_2_li"), &[PC, TR], vec![]),
        ];
        let options = vec![marked("option", Some("r_3_select_0_option"), &[PC], vec![])];
        marked(
            "div",
            Some("r"),
            &ALL_KINDS,
            vec![
                Html::HText("lead".to_string()),
                marked("input", Some("r_1_input"), &ALL_KINDS, vec![]),
                marked("ul", Some("r_2_ul"), &[], rows),
                marked("select", Some("r_3_select"), &[PC, ANIM], options),
                marked("textarea", Some("r_4_textarea"), &[TR], vec![]),
                marked("span", None, &[PC], vec![]),
                marked("button", Some("a]"), &[PC, MQ], vec![]),
                marked("div", Some("r_7_div"), &[REFUSED_MQ_QUERY], vec![]),
                marked("input", Some("r_8_input"), &[MQ, ANIM], vec![]),
                marked("img", Some("r_9_img"), &[], vec![]),
                Html::HRaw("<b>raw</b>".to_string()),
            ],
        )
    }

    fn leaks_marker(n: &Html<()>) -> bool {
        match n {
            Html::HElement(_, attrs, kids) => {
                has_marker_key(attrs) || kids.iter().any(leaks_marker)
            }
            _ => false,
        }
    }

    /// The fused walk builds the same tree as one walk per kind on a tree that
    /// carries every kind, and that tree holds every block it should.
    #[test]
    fn fused_walk_matches_one_walk_per_kind_on_a_representative_tree() {
        let fused = fused_matches_reference(&representative_tree());
        assert_eq!(count_styles(&fused), 18, "{fused:?}");
        assert!(!leaks_marker(&fused), "{fused:?}");
        let Html::HElement(_, _, kids) = &fused else {
            assert!(matches!(fused, Html::HElement(..)), "{fused:?}");
            return;
        };
        let leading: Vec<Option<String>> = kids
            .iter()
            .take(7)
            .map(|k| match k {
                Html::HElement(_, a, _) => attr_get(a, "ipe-id"),
                _ => None,
            })
            .collect();
        let expected = [
            Some("r_anim"),
            Some("r_tr"),
            Some("r_pc"),
            Some("r_mq"),
            None,
            Some("r_1_input"),
            Some("r_1_input_anim"),
        ];
        assert_eq!(
            leading.iter().map(Option::as_deref).collect::<Vec<_>>(),
            expected,
            "own blocks lead in reverse kind order, hoisted ones follow their owner"
        );
    }

    /// An already-injected tree is left as it is, by both walks.
    #[test]
    fn fused_walk_matches_one_walk_per_kind_on_an_injected_tree() {
        let once = fused_matches_reference(&representative_tree());
        let twice = fused_matches_reference(&once);
        assert_eq!(twice, once);
    }

    /// Roots that bar `<style>` lose their markers; empty or
    /// marker-free roots stay as they are.
    #[test]
    fn fused_walk_matches_one_walk_per_kind_at_the_root() {
        let opt = marked("option", Some("r_0_option"), &[PC], vec![]);
        let roots = [
            marked("input", Some("r"), &ALL_KINDS, vec![]),
            marked(
                "textarea",
                Some("r"),
                &ALL_KINDS,
                vec![Html::HText("v".to_string())],
            ),
            marked("select", Some("r"), &[TR], vec![opt]),
            marked("div", Some("r"), &[], vec![]),
            marked("div", None, &[], vec![]),
            Html::HElement(
                "div".to_string(),
                vec![
                    Attribute::BoolAttr("hidden".to_string(), true),
                    Attribute::NoAttr,
                ],
                vec![],
            ),
            Html::HText("text".to_string()),
            Html::HRaw(String::new()),
        ];
        for root in &roots {
            let fused = fused_matches_reference(root);
            assert!(!leaks_marker(&fused), "{fused:?}");
        }
    }

    /// Past the depth cap both walks stop descending, and the deeper markers
    /// stay where they are.
    #[test]
    fn fused_walk_matches_one_walk_per_kind_past_the_depth_cap() {
        let mut node = marked("input", Some("leaf"), &[PC, TR], vec![]);
        for d in (0..MAX_STYLE_DEPTH + 2).rev() {
            let id = format!("r{d}");
            node = marked("div", Some(&id), &[PC, MQ], vec![node]);
        }
        let fused = fused_matches_reference(&node);
        assert_eq!(
            count_styles(&fused),
            2 * MAX_STYLE_DEPTH,
            "one pc and one mq block per walked div"
        );
        assert!(leaks_marker(&fused), "markers below the cap stay");
    }
}
