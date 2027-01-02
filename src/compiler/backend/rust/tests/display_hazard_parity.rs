//! The runtime display sanitiser and the compiler's terminal hazard set name one set.
//!
//! Neither crate can import the other, and this crate already sees both, so the
//! pin lives here: widening or narrowing either set turns a test red. CI job
//! `test-run`.

use ipe_diagnostics::terminal::{SourceHazard, is_display_hazard};
use ipe_runtime_rust::tui::cell::{self, sanitize_rune};

/// The runtime cell hazard set is the compiler's terminal set, char for char.
#[test]
fn runtime_cell_set_is_the_compiler_terminal_set() -> Result<(), String> {
    for c in char::MIN..=char::MAX {
        let compiler = is_display_hazard(c);
        let runtime = cell::is_display_hazard(c);
        if compiler != runtime {
            return Err(format!(
                "U+{:04X}: compiler set {compiler}, runtime cell set {runtime}",
                u32::from(c)
            ));
        }
    }
    Ok(())
}

/// Every character the lexer refuses as a display hazard the runtime draws as a space.
#[test]
fn every_source_hazard_is_blanked_by_the_runtime_sanitiser() -> Result<(), String> {
    for c in char::MIN..=char::MAX {
        if SourceHazard::of(c).is_some() && sanitize_rune(c) != ' ' {
            return Err(format!("U+{:04X} reaches a runtime display", u32::from(c)));
        }
    }
    Ok(())
}
