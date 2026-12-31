//! The build-time app-boundary consent gate for disclosed `js-port:<axis>` web
//! capabilities.
//!
//! A browser web axis is *disclosed* by whichever module imports a reserved
//! `Ipe.Browser.<Api>` submodule (import-derived, union-folded across the whole
//! linked program — a dependency cannot hide its axis). Disclosure is not
//! consent: only the top-level application's `[capabilities] accept` set grants a
//! web axis, and the grant deliberately does NOT compose down the dependency tree.
//! A dependency reaching an axis the app has not granted is a compile error naming
//! the disclosing module — never a silent inheritance.
//!
//! This gate is the sibling of [`crate::unsafe_ack::gate`] and shares its
//! fail-closed posture: absent an explicit grant, the secure branch (refuse) is
//! the only reachable outcome, and a non-interactive build never prompts — it
//! refuses with the typed diagnostic and the remedy. Unlike `unsafe` (an author
//! exposing their own program, offered an interactive yes), an ungranted web axis
//! reached by a dependency is a supply-chain event: the only remedy is an explicit
//! reviewed manifest grant, so there is no interactive fast-path here.

use std::collections::{BTreeMap, BTreeSet};

use ipe_diagnostics::ConsentError;
use ipe_ir::{Capability, WebCapability};

use crate::CliError;
use crate::consent_source::ScannedModule;

/// Which modules disclosed each web axis — the provenance the refusal names.
///
/// Built by scanning every module source (the app's and its dependencies') for
/// reserved `Ipe.Browser.<Api>` imports and, for `raw`, imports of the raw port
/// module, so the map is TOTAL over the disclosing modules: every disclosed axis has at least one namable importing module. An
/// axis that the inferred set carries but no source attributes is an
/// un-attributable disclosure — a fail-closed refusal (§ `gate`), never a silent
/// drop of the axis.
#[derive(Debug, Default, Clone)]
pub struct WebAxisProvenance {
    by_axis: BTreeMap<WebCapability, BTreeSet<ScannedModule>>,
}

impl WebAxisProvenance {
    /// Scan `sources` (each a `(module, source-text)` pair spanning the app
    /// and every dependency) for reserved-`Ipe.Browser.<Api>` imports, recording
    /// the importing module and its package against the disclosed axis.
    #[must_use]
    pub fn from_sources<'a>(
        sources: impl IntoIterator<Item = (&'a ScannedModule, &'a str)>,
    ) -> Self {
        let mut by_axis: BTreeMap<WebCapability, BTreeSet<ScannedModule>> = BTreeMap::new();
        for (module, src) in sources {
            for axis in browser_axes_imported_by(src) {
                by_axis.entry(axis).or_default().insert(module.clone());
            }
        }
        Self { by_axis }
    }

    /// The disclosing modules for `axis`, sorted, or an empty slice-like set when
    /// no scanned source attributes it (the un-attributable case the gate refuses).
    #[must_use]
    fn discloser_of(&self, axis: WebCapability) -> Option<&BTreeSet<ScannedModule>> {
        self.by_axis.get(&axis)
    }
}

/// The stdlib module whose `Js.*` port kernels disclose [`WebCapability::Raw`]
/// when an app or dependency module calls them. A reserved `Ipe.Browser.<Api>`
/// module's own calls disclose its axis instead, so a module importing this one
/// is the discloser the `raw` refusal names.
const RAW_PORT_MODULE: [&str; 3] = ["Ipe", "Ffi", "Js"];

/// Scan one module's source for the reserved `Ipe.Browser.<Api>` imports it names,
/// yielding the disclosed [`WebCapability`] for each, plus
/// [`WebCapability::Raw`] when it imports the raw port module
/// ([`RAW_PORT_MODULE`]).
///
/// Text-level (not a full parse), the same discipline as
/// [`crate::unsafe_ack::unsafe_modules_in_sources`]: it reads only the leading
/// `import <path>` token of each line — stable across surface syntax, and it keys
/// on the canonical reserved path via [`WebCapability::for_browser_module`], so a
/// local alias never changes the result.
fn browser_axes_imported_by(src: &str) -> BTreeSet<WebCapability> {
    let mut axes = BTreeSet::new();
    for line in src.lines() {
        let trimmed = line.trim_start();
        let Some(rest) = trimmed.strip_prefix("import ") else {
            continue;
        };
        let Some(path) = rest.split_whitespace().next() else {
            continue;
        };
        let segments: Vec<&str> = path.split('.').collect();
        if let Some(axis) = WebCapability::for_browser_module(&segments) {
            axes.insert(axis);
        } else if segments == RAW_PORT_MODULE {
            axes.insert(WebCapability::Raw);
        }
    }
    axes
}

/// The app-boundary web-consent gate.
///
/// - Every disclosed `js-port:<axis>` in `inferred` that is present in `granted`
///   proceeds silently.
/// - A disclosed axis absent from `granted` is a fail-closed, typed refusal naming
///   the disclosing module(s) and the remedy (add `JsPort <Axis>` to `accepts`
///   in the app's `package.ipe`, or drop the dependency). `granted` is ONLY the
///   top-level app manifest's `accepts` set — the grant does not compose.
/// - An axis disclosed but attributed to NO scanned module (un-attributable) is
///   ALSO a refusal, stating the axis cannot be attributed — never a silent drop.
///
/// # Errors
/// [`CliError`] carrying the typed refusal when any disclosed web axis is
/// ungranted or un-attributable.
pub fn gate(
    inferred: &BTreeSet<Capability>,
    granted: &BTreeSet<Capability>,
    provenance: &WebAxisProvenance,
) -> Result<(), CliError> {
    let mut ungranted: Vec<crate::text::Message> = Vec::new();
    for cap in inferred {
        let Capability::JsPort(axis) = cap else {
            continue;
        };
        if granted.contains(cap) {
            continue;
        }
        let wire = cap.as_str();
        match provenance.discloser_of(*axis) {
            Some(modules) => {
                let via = modules
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                ungranted.push(crate::text::web_consent_disclosure(&wire, &via));
            }
            None => {
                // Fail-closed: the axis is inferred (a reachable module discloses
                // it through the link-fold) but no scanned source attributes it —
                // refuse stating exactly that, rather than dropping the axis.
                ungranted.push(crate::text::web_consent_disclosure_unattributed(&wire));
            }
        }
    }
    if ungranted.is_empty() {
        return Ok(());
    }
    Err(refusal(&ungranted))
}

/// The typed, fail-closed refusal naming each ungranted web axis, its disclosing
/// module(s), and the remedy.
fn refusal(ungranted: &[crate::text::Message]) -> CliError {
    let body = crate::text::Message::lines(
        ungranted
            .iter()
            .map(|item| crate::text::msg::consent_item(item))
            .chain(std::iter::once(crate::text::msg::web_consent_remedy())),
    );
    CliError::consent_refused(ConsentError::WebAxisUngranted {
        body: body.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consent_source::Owner;

    fn caps(items: &[Capability]) -> BTreeSet<Capability> {
        items.iter().copied().collect()
    }

    /// A module of the dependency `widget`.
    fn dep(module: &str) -> ScannedModule {
        ScannedModule {
            module: module.to_owned(),
            owner: Owner::Dependency(ipe_db::DepPackage::new("widget")),
        }
    }

    const CLIPBOARD_DEP: &str =
        "module Dep.Widget exposing (w)\nimport Ipe.Browser.Clipboard as Clip\nw = 1\n";

    #[test]
    fn granted_axis_proceeds() {
        let prov = WebAxisProvenance::from_sources([(&dep("Dep.Widget"), CLIPBOARD_DEP)]);
        let inferred = caps(&[Capability::JsPort(WebCapability::Clipboard)]);
        let granted = caps(&[Capability::JsPort(WebCapability::Clipboard)]);
        gate(&inferred, &granted, &prov).expect("a granted web axis proceeds");
    }

    #[test]
    fn ungranted_axis_is_refused_naming_the_module() {
        let prov = WebAxisProvenance::from_sources([(&dep("Dep.Widget"), CLIPBOARD_DEP)]);
        let inferred = caps(&[Capability::JsPort(WebCapability::Clipboard)]);
        let granted = BTreeSet::new();
        let err = gate(&inferred, &granted, &prov).expect_err("an ungranted web axis is refused");
        let msg = err.to_string();
        assert!(msg.contains("IPE-S0002"), "carries the code: {msg}");
        assert!(msg.contains("js-port:clipboard"), "names the axis: {msg}");
        assert!(
            msg.contains("Dep.Widget (from package widget)"),
            "names the discloser and its package: {msg}"
        );
        assert!(
            msg.contains("`JsPort <Axis>`, to `accepts = [ … ]` in the `capabilities` record"),
            "the remedy names the manifest field the gate reads: {msg}"
        );
    }

    #[test]
    fn raw_floor_is_gated_independently_of_a_characterised_grant() {
        // A `js-port:raw` disclosure is not admitted by a `js-port:clipboard`
        // grant — the coarse-axis-as-bypass is designed out. `:raw` has no
        // characterised importing module, so it is the un-attributable refusal.
        let prov = WebAxisProvenance::from_sources([(&dep("Dep.Widget"), CLIPBOARD_DEP)]);
        let inferred = caps(&[Capability::JsPort(WebCapability::Raw)]);
        let granted = caps(&[Capability::JsPort(WebCapability::Clipboard)]);
        let err = gate(&inferred, &granted, &prov)
            .expect_err("a raw port is not admitted by a clipboard grant");
        assert!(err.to_string().contains("js-port:raw"));
    }

    /// An ungranted `js-port:raw` names the module that imports the raw port
    /// module, not the characterised browser importer beside it.
    #[test]
    fn ungranted_raw_names_the_raw_port_importer() {
        let raw_app = "module Main exposing (main)\nimport Ipe.Ffi.Js as Js\nmain = 1\n";
        let app = ScannedModule {
            module: "Main".to_owned(),
            owner: Owner::Project,
        };
        let prov = WebAxisProvenance::from_sources([
            (&app, raw_app),
            (&dep("Dep.Widget"), CLIPBOARD_DEP),
        ]);
        let inferred = caps(&[
            Capability::JsPort(WebCapability::Raw),
            Capability::JsPort(WebCapability::Clipboard),
        ]);
        let granted = caps(&[Capability::JsPort(WebCapability::Clipboard)]);
        let err = gate(&inferred, &granted, &prov).expect_err("an ungranted raw port is refused");
        let msg = err.to_string();
        assert!(msg.contains("js-port:raw"), "names the axis: {msg}");
        assert!(msg.contains("Main"), "names the raw port importer: {msg}");
        assert!(
            !msg.contains("Dep.Widget"),
            "a characterised importer is not the raw discloser: {msg}"
        );
        assert!(!msg.contains("could not attribute"), "attributed: {msg}");
    }

    /// A submodule of the raw port module is not the raw port module.
    #[test]
    fn a_raw_port_submodule_import_is_not_a_raw_discloser() {
        let axes = browser_axes_imported_by("import Ipe.Ffi.Js.CustomElement as Ce\n");
        assert!(axes.is_empty(), "{axes:?}");
    }

    #[test]
    fn a_non_web_program_is_never_gated() {
        let prov = WebAxisProvenance::default();
        let inferred = caps(&[Capability::Network, Capability::Filesystem]);
        gate(&inferred, &BTreeSet::new(), &prov).expect("no web axis, no gate");
    }

    /// A hostile discloser name cannot carry an escape sequence or open a line.
    #[test]
    fn a_hostile_discloser_name_renders_inert() {
        let module = "Dep\u{1b}]0;title\u{7}\n\u{1b}[2Kerror: forged";
        let prov = WebAxisProvenance::from_sources([(&dep(module), CLIPBOARD_DEP)]);
        let inferred = caps(&[Capability::JsPort(WebCapability::Clipboard)]);
        let err =
            gate(&inferred, &BTreeSet::new(), &prov).expect_err("an ungranted axis is refused");
        let msg = err.to_string();
        assert!(!msg.contains('\u{1b}'), "{msg:?}");
        assert!(!msg.contains('\u{7}'), "{msg:?}");
        assert!(!msg.lines().any(|l| l.starts_with("error:")), "{msg:?}");
    }

    #[test]
    fn an_unattributable_disclosed_axis_fails_closed() {
        // MUST-FIX #4: an axis in the inferred set that no scanned source
        // attributes (a dep that fails standalone-lower but is reachable via the
        // link-fold) is refused stating it cannot be attributed — never dropped.
        let prov = WebAxisProvenance::default();
        let inferred = caps(&[Capability::JsPort(WebCapability::Geolocation)]);
        let err = gate(&inferred, &BTreeSet::new(), &prov)
            .expect_err("an un-attributable disclosed axis fails closed");
        let msg = err.to_string();
        assert!(msg.contains("js-port:geolocation"), "names the axis: {msg}");
        assert!(
            msg.contains("could not attribute"),
            "states unattributable: {msg}"
        );
    }
}
