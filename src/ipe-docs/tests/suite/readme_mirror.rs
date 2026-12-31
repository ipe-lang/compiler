//! `README.md`'s mirrored blocks equal the guide regions they copy, and every
//! shape a mirror cannot copy faithfully is refused.
//!
//! The committed tree is checked by [`ipe_docs::mirror::fill`], the function
//! `gen-readme` writes with.

use ipe_docs::mirror::{MAX_REGION_BYTES, MirrorError, README, Slot, fill};

const README_MD: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md"));
const INSTALL_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/guide/install.md"
));
const GETTING_STARTED_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/guide/getting-started.md"
));
const SHAPES_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/topics/shapes.md"
));

const PAGE: &str = "docs/guide/a.md";
const SLOT: &str = "<!-- mirror:docs/guide/a.md#r -->\n<!-- endmirror -->";

/// The committed page `README.md` names, or why the test holds no such source.
fn committed(page: &str) -> Result<String, String> {
    match page {
        "docs/guide/install.md" => Ok(INSTALL_MD.to_owned()),
        "docs/guide/getting-started.md" => Ok(GETTING_STARTED_MD.to_owned()),
        "docs/topics/shapes.md" => Ok(SHAPES_MD.to_owned()),
        other => Err(format!("`{other}` is not a source this test includes")),
    }
}

/// `readme` filled from the single page `page`.
fn filled(readme: &str, page: &str) -> Result<String, MirrorError> {
    fill(readme, |_| Ok(page.to_owned())).map(|(text, _)| text)
}

/// A page whose region `r` holds `body`.
fn region(body: &str) -> String {
    format!("<!-- region:r -->\n{body}\n<!-- endregion -->")
}

#[test]
fn readme_blocks_equal_their_guide_regions() {
    let result = fill(README_MD, committed);
    assert_eq!(
        result.as_ref().map(|(text, _)| text.as_str()),
        Ok(README_MD),
        "README.md differs from its sources: run `cargo run -p ipe_docs --bin gen-readme`"
    );
}

#[test]
fn readme_mirrors_the_expected_regions() {
    let slot = |page: &str, region: &str| Slot {
        page: page.to_owned(),
        region: region.to_owned(),
    };
    assert_eq!(
        fill(README_MD, committed).map(|(_, slots)| slots),
        Ok(vec![
            slot("docs/guide/install.md", "install"),
            slot("docs/guide/install.md", "prerequisites"),
            slot("docs/guide/getting-started.md", "first-run"),
            slot("docs/topics/shapes.md", "shapes"),
        ])
    );
}

#[test]
fn a_hand_edited_block_is_replaced_by_its_region() {
    let readme =
        "# T\n<!-- mirror:docs/guide/a.md#r -->\nedited by hand\n<!-- endmirror -->\ntail\n";
    assert_eq!(
        filled(readme, &region("owned")),
        Ok("# T\n<!-- mirror:docs/guide/a.md#r -->\nowned\n<!-- endmirror -->\ntail\n".to_owned())
    );
}

#[test]
fn relative_links_are_rebased_and_code_is_copied() {
    let body = "[a](b.md#s) [c](../topics/c.md) [d](#e) [f](https://x.example/) `[g](h.md)`\n\
                ```sh\n[i](j.md)\n```";
    let want = "[a](docs/guide/b.md#s) [c](docs/topics/c.md) [d](docs/guide/a.md#e) \
                [f](https://x.example/) `[g](h.md)`\n```sh\n[i](j.md)\n```";
    assert_eq!(
        filled(SLOT, &region(body)),
        Ok(format!(
            "<!-- mirror:docs/guide/a.md#r -->\n{want}\n<!-- endmirror -->"
        ))
    );
}

#[test]
fn a_marker_shown_in_a_readme_fence_is_text() {
    let readme = "```md\n<!-- mirror:docs/guide/a.md#r -->\n```\n<!-- other:begin -->\n";
    assert_eq!(filled(readme, ""), Ok(readme.to_owned()));
}

#[test]
fn a_slot_outside_docs_is_refused() {
    for path in [
        "src/a.md",
        "docs/../a.md",
        "docs/a.txt",
        "/docs/a.md",
        "docs//a.md",
    ] {
        let readme = format!("<!-- mirror:{path}#r -->\n<!-- endmirror -->");
        assert_eq!(
            filled(&readme, &region("x")),
            Err(MirrorError::OutsideDocs {
                path: path.to_owned()
            })
        );
    }
}

#[test]
fn a_misspelt_readme_marker_is_refused() {
    for readme in [
        "<!-- mirror:docs/guide/a.md -->",
        "<!-- mirror:docs/guide/a.md#R -->",
        "text <!-- endmirror -->",
        "<!-- region:r -->",
        "<!-- endregion -->",
    ] {
        assert_eq!(
            filled(readme, &region("x")),
            Err(MirrorError::BadMarker {
                file: README.to_owned(),
                line: 1
            }),
            "{readme}"
        );
    }
}

#[test]
fn an_unbalanced_readme_slot_is_refused() {
    let page = region("x");
    assert_eq!(
        filled("<!-- mirror:docs/guide/a.md#r -->\ntail", &page),
        Err(MirrorError::Unterminated {
            file: README.to_owned(),
            line: 1
        })
    );
    assert_eq!(
        filled("<!-- endmirror -->", &page),
        Err(MirrorError::StrayEnd {
            file: README.to_owned(),
            line: 1
        })
    );
    let nested = "<!-- mirror:docs/guide/a.md#r -->\n<!-- mirror:docs/guide/a.md#r -->";
    assert_eq!(
        filled(nested, &page),
        Err(MirrorError::Nested {
            file: README.to_owned(),
            line: 2
        })
    );
}

#[test]
fn an_unreadable_source_is_refused() {
    assert_eq!(
        fill(SLOT, |_| Err("gone".to_owned())),
        Err(MirrorError::Unreadable {
            file: PAGE.to_owned(),
            reason: "gone".to_owned()
        })
    );
}

#[test]
fn a_missing_or_repeated_region_is_refused() {
    assert_eq!(
        filled(SLOT, "no markers"),
        Err(MirrorError::UnknownRegion {
            page: PAGE.to_owned(),
            region: "r".to_owned()
        })
    );
    assert_eq!(
        filled(SLOT, &format!("{}\n{}", region("x"), region("y"))),
        Err(MirrorError::DuplicateRegion {
            page: PAGE.to_owned(),
            region: "r".to_owned()
        })
    );
}

#[test]
fn an_unbalanced_page_marker_is_refused() {
    let file = PAGE.to_owned();
    assert_eq!(
        filled(SLOT, "<!-- region:r -->\nx"),
        Err(MirrorError::Unterminated {
            file: file.clone(),
            line: 1
        })
    );
    assert_eq!(
        filled(SLOT, "<!-- region:r -->\n<!-- region:s -->"),
        Err(MirrorError::Nested {
            file: file.clone(),
            line: 2
        })
    );
    assert_eq!(
        filled(SLOT, "<!-- endregion -->"),
        Err(MirrorError::StrayEnd {
            file: file.clone(),
            line: 1
        })
    );
    for page in ["<!-- region:r --> tail", "<!-- endmirror -->"] {
        assert_eq!(
            filled(SLOT, page),
            Err(MirrorError::BadMarker {
                file: file.clone(),
                line: 1
            }),
            "{page}"
        );
    }
}

#[test]
fn a_region_with_a_heading_or_no_text_is_refused() {
    let page = PAGE.to_owned();
    let name = "r".to_owned();
    for body in ["## Heading", "Title\n---", "Title\n==="] {
        assert_eq!(
            filled(SLOT, &region(body)),
            Err(MirrorError::HeadingInRegion {
                page: page.clone(),
                region: name.clone()
            }),
            "{body}"
        );
    }
    assert_eq!(
        filled(SLOT, &region("")),
        Err(MirrorError::EmptyRegion {
            page: page.clone(),
            region: name.clone()
        })
    );
    assert_eq!(
        filled(SLOT, &region("```\n<!-- endmirror -->\n```")),
        Err(MirrorError::MarkerInRegion { page, region: name })
    );
}

#[test]
fn a_region_over_the_ceiling_is_refused() {
    assert!(filled(SLOT, &region(&"a".repeat(MAX_REGION_BYTES - 1))).is_ok());
    assert_eq!(
        filled(SLOT, &region(&"a".repeat(MAX_REGION_BYTES))),
        Err(MirrorError::RegionTooLarge {
            page: PAGE.to_owned(),
            region: "r".to_owned(),
            bytes: MAX_REGION_BYTES + 1
        })
    );
}

#[test]
fn a_link_form_the_copy_cannot_rewrite_is_refused() {
    for line in [
        "[a][b]",
        "[b]: x.md",
        "<a href=\"x.md\">x</a>",
        "<img src=\"x.png\">",
        "[a](x(1).md)",
        "[a]()",
        "[a](x.md",
    ] {
        assert_eq!(
            filled(SLOT, &region(line)),
            Err(MirrorError::UnsupportedLink {
                page: PAGE.to_owned(),
                text: line.to_owned()
            }),
            "{line}"
        );
    }
}

#[test]
fn a_link_leaving_the_repository_is_refused() {
    for target in ["/x.md", "../../../x.md"] {
        assert_eq!(
            filled(SLOT, &region(&format!("[a]({target})"))),
            Err(MirrorError::LinkEscapesRepo {
                page: PAGE.to_owned(),
                target: target.to_owned()
            })
        );
    }
}
