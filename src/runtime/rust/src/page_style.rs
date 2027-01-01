//! The stylesheets the runtime writes, all in the cascade layer `ipe`.
//!
//! [`PAGE_CSS`] is the first `<style>` of every host page's `<head>`, so `ipe`
//! is the first declared layer and every author style, layered or not, wins
//! over the runtime's own rules. [`UI_CSS`] carries the `Ipe.Ui` model and is
//! written by `Ui.layout` alone, so an `Ipe.Html` page keeps browser defaults.
//!
//! Both are compile-time constants with no dependency, shared by the runtime
//! and by the compiler that writes the client bundle's `index.html`.

/// The page sheet: the default accessible focus ring, in the layer `ipe`.
///
/// A `3px` solid accent ring at `2px` offset plus a white halo keeps at least
/// 3:1 non-text contrast (WCAG 2.2 §1.4.11) on light and dark backgrounds.
/// Under `forced-colors` the ring takes the system `Highlight` colour. Any
/// author `:focus-visible` rule replaces it.
pub const PAGE_CSS: &str = concat!(
    "@layer ipe{",
    ":focus-visible{outline:3px solid #0060df;outline-offset:2px;box-shadow:0 0 0 5px #fff}",
    "@media (forced-colors:active){:focus-visible{outline-color:Highlight;box-shadow:none}}",
    "}",
);

/// The `Ipe.Ui` model sheet: the neutralised element defaults the layout
/// kernels assume, in the layer `ipe`.
///
/// Typography sits on `html`, so an author rule on `body` or any descendant
/// replaces it by inheritance alone.
pub const UI_CSS: &str = concat!(
    "@layer ipe{",
    "*,*::before,*::after{box-sizing:border-box}",
    "html{font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\",Roboto,\"Helvetica Neue\",Arial,sans-serif;line-height:1.4}",
    "html,body{margin:0;padding:0;min-height:100%}",
    "body{min-height:100vh;display:flex;flex-direction:column}",
    "#ipe-root{display:flex;flex-direction:column;flex:1 0 auto;min-height:0}",
    "h1,h2,h3,h4,h5,h6,p,ul,ol,li,figure,blockquote,pre,dl,dd{margin:0;padding:0;font-weight:inherit;font-size:inherit}",
    "button,input,select,textarea{font:inherit;color:inherit}",
    "button{background:none;border:0;padding:0;cursor:pointer;text-align:inherit}",
    "a{color:inherit;text-decoration:none}",
    "img,video,canvas,svg{display:block;max-width:100%}",
    "}",
);

// A page policy admits `PAGE_CSS` by hash, so neither sheet may close or
// re-mode its `<style>` element before its last byte.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if an inline style constant could end its element early, serving bytes its policy hash does not cover [ledger #boundary]
const _: () =
    assert!(!crate::csp::ends_raw_text_early(PAGE_CSS) && !crate::csp::ends_raw_text_early(UI_CSS));

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    /// The preludes of the rules at the top level of `css`, or `None` when its
    /// braces do not balance or text follows the last rule.
    fn top_level_preludes(css: &str) -> Option<Vec<&str>> {
        let mut preludes = Vec::new();
        let mut depth = 0usize;
        let mut start = 0usize;
        for (at, c) in css.char_indices() {
            match c {
                '{' => {
                    if depth == 0 {
                        preludes.push(css.get(start..at)?.trim());
                    }
                    depth += 1;
                }
                '}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        start = at + 1;
                    }
                }
                _ => {}
            }
        }
        (depth == 0 && css.get(start..)?.trim().is_empty()).then_some(preludes)
    }

    /// An unlayered runtime rule would beat an author's layered design system.
    #[test]
    fn every_runtime_rule_sits_in_the_ipe_layer() {
        for sheet in [PAGE_CSS, UI_CSS] {
            assert_eq!(
                top_level_preludes(sheet),
                Some(vec!["@layer ipe"]),
                "{sheet}"
            );
        }
        assert_eq!(
            top_level_preludes("@layer ipe{a{}}b{color:red}"),
            Some(vec!["@layer ipe", "b"]),
            "the walker reports a rule outside the layer"
        );
    }

    /// Typography belongs to `html`: a `body` rule of the runtime would shadow
    /// what an author sets on `html`.
    #[test]
    fn no_body_rule_declares_typography() {
        let bodies: Vec<&str> = UI_CSS
            .split("body{")
            .skip(1)
            .filter_map(|rest| rest.split('}').next())
            .collect();
        assert!(!bodies.is_empty(), "the walker must see the body rules");
        for declarations in bodies {
            for property in ["font", "line-height"] {
                assert!(!declarations.contains(property), "{declarations}");
            }
        }
    }

    /// The page sheet neutralises no element: that is the `Ipe.Ui` sheet's job.
    #[test]
    fn the_page_sheet_is_the_focus_ring_alone() {
        for rule in [
            ":focus-visible",
            "outline:3px solid",
            "outline-offset:2px",
            "box-shadow",
            "forced-colors",
            "Highlight",
        ] {
            assert!(PAGE_CSS.contains(rule), "{rule}: {PAGE_CSS}");
        }
        for reset in ["margin:0", "box-sizing", "font-family", "display:"] {
            assert!(!PAGE_CSS.contains(reset), "{reset}: {PAGE_CSS}");
        }
    }
}
