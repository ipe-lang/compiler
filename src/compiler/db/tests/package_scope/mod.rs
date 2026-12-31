//! The import rule across package boundaries, judged in `resolve_imports`.
//!
//! Every refusal runs beside a control: the same sources with the importer or
//! the target moved to a side the rule admits canonicalise cleanly, so a
//! refusal cannot pass because the input fails for another reason.

use std::collections::{BTreeMap, BTreeSet};

use ipe_db::{
    DepImports, DepPackage, DepScope, Exposure, IpeDatabase, ModuleOrigin, PackageScopes, Reach,
    SourceFile, SourceRoot,
};
use ipe_diagnostics::{Diagnostic, NameError};

/// One module of the fixture: its dotted path, text and origin.
struct Module {
    path: &'static str,
    text: &'static str,
    origin: ModuleOrigin,
}

const fn user(path: &'static str, text: &'static str) -> Module {
    Module {
        path,
        text,
        origin: ModuleOrigin::User,
    }
}

fn segments(dotted: &str) -> Vec<String> {
    dotted.split('.').map(str::to_owned).collect()
}

/// A module of the dependency `package` the project declares, which itself declares none.
fn direct(package: &str, exposure: Exposure) -> DepScope {
    DepScope {
        package: DepPackage::new(package),
        exposure,
        reach: Reach::Direct,
        imports: DepImports::none(),
    }
}

/// A module of `package` at `reach`, whose own manifest declares `imports`.
fn scoped(package: &str, exposure: Exposure, reach: Reach, imports: &[&str]) -> DepScope {
    DepScope {
        package: DepPackage::new(package),
        exposure,
        reach,
        imports: DepImports::new(imports.iter().map(|name| DepPackage::new(name)).collect()),
    }
}

/// `modules` as one source root, with `scopes` naming the dependency modules,
/// every one a direct dependency that declares none.
fn build(
    modules: &[Module],
    scopes: &[(&str, &str, Exposure)],
) -> (IpeDatabase, SourceRoot, BTreeMap<&'static str, SourceFile>) {
    let scopes: Vec<(&str, DepScope)> = scopes
        .iter()
        .map(|(path, package, exposure)| (*path, direct(package, *exposure)))
        .collect();
    build_scoped(modules, &scopes)
}

/// `modules` as one source root, with `scopes` naming each dependency module's scope.
fn build_scoped(
    modules: &[Module],
    scopes: &[(&str, DepScope)],
) -> (IpeDatabase, SourceRoot, BTreeMap<&'static str, SourceFile>) {
    let mut db = IpeDatabase::new();
    let mut by_name = BTreeMap::new();
    let mut files = BTreeMap::new();
    for module in modules {
        let file = SourceFile::new(
            &db,
            segments(module.path),
            module.text.to_owned(),
            module.origin,
        );
        by_name.insert(module.path, file);
        files.insert(segments(module.path), file);
    }
    let root = SourceRoot::new(&db, files);
    db.set_package_scopes(PackageScopes::new(
        scopes
            .iter()
            .map(|(path, scope)| (segments(path), scope.clone()))
            .collect(),
    ));
    (db, root, by_name)
}

/// The canonicalisation error of `module`, if any.
fn refusal(
    db: &IpeDatabase,
    root: SourceRoot,
    files: &BTreeMap<&'static str, SourceFile>,
    module: &str,
) -> Option<Diagnostic> {
    let file = files.get(module).copied();
    assert!(file.is_some(), "fixture holds no module `{module}`");
    file.and_then(|file| ipe_db::canonicalize(db, root, file).as_ref().err().cloned())
}

/// The code of a refusal, `None` when the module was accepted.
fn code_of(diagnostic: Option<&Diagnostic>) -> Option<&'static str> {
    Some(diagnostic?.code().as_str())
}

const MAIN_IMPORTS_INTERNAL: &str = "module Main exposing (main)\n\nimport Geo.Internal\n\nmain : Int\nmain =\n    Geo.Internal.side\n";
const MAIN_IMPORTS_GEO: &str =
    "module Main exposing (main)\n\nimport Geo\n\nmain : Int\nmain =\n    Geo.area\n";
const GEO: &str = "module Geo exposing (area)\n\nimport Geo.Internal\n\narea : Int\narea =\n    Geo.Internal.side\n";
const GEO_INTERNAL: &str = "module Geo.Internal exposing (side)\n\nside : Int\nside =\n    2\n";
const GEO_IMPORTS_MAIN: &str =
    "module Geo exposing (area)\n\nimport Main\n\narea : Int\narea =\n    Main.main\n";
const GEO_IMPORTS_UNITS: &str =
    "module Geo exposing (area)\n\nimport Units\n\narea : Int\narea =\n    Units.one\n";
const UNITS: &str = "module Units exposing (one)\n\none : Int\none =\n    1\n";
const GEO_IMPORTS_FFI: &str =
    "module Geo exposing (area)\n\nimport Ipe.Ffi.Rust\n\narea : Int\narea =\n    1\n";
const PLAIN_MAIN: &str = "module Main exposing (main)\n\nmain : Int\nmain =\n    1\n";

#[test]
fn the_project_importing_an_internal_dependency_module_is_refused() {
    let modules = [
        user("Main", MAIN_IMPORTS_INTERNAL),
        user("Geo", GEO),
        user("Geo.Internal", GEO_INTERNAL),
    ];
    let (db, root, files) = build(
        &modules,
        &[
            ("Geo", "geo", Exposure::Exposed),
            ("Geo.Internal", "geo", Exposure::Internal),
        ],
    );
    let refused = refusal(&db, root, &files, "Main");
    assert_eq!(code_of(refused.as_ref()), Some("IPE-N0060"), "{refused:?}");
    assert!(
        matches!(
            refused,
            Some(Diagnostic::Name {
                msg: NameError::DependencyModuleInternal { ref module, ref package },
                ..
            }) if &**module == "Geo.Internal" && &**package == "geo"
        ),
        "{refused:?}"
    );
    // The dependency's own exposed module imports its internal one.
    assert_eq!(code_of(refusal(&db, root, &files, "Geo").as_ref()), None);
}

#[test]
fn the_same_import_of_an_exposed_dependency_module_stands() {
    let modules = [
        user("Main", MAIN_IMPORTS_INTERNAL),
        user("Geo", GEO),
        user("Geo.Internal", GEO_INTERNAL),
    ];
    let (db, root, files) = build(
        &modules,
        &[
            ("Geo", "geo", Exposure::Exposed),
            ("Geo.Internal", "geo", Exposure::Exposed),
        ],
    );
    assert_eq!(code_of(refusal(&db, root, &files, "Main").as_ref()), None);
}

#[test]
fn the_project_importing_an_exposed_dependency_module_stands() {
    let modules = [
        user("Main", MAIN_IMPORTS_GEO),
        user("Geo", GEO),
        user("Geo.Internal", GEO_INTERNAL),
    ];
    let (db, root, files) = build(
        &modules,
        &[
            ("Geo", "geo", Exposure::Exposed),
            ("Geo.Internal", "geo", Exposure::Internal),
        ],
    );
    assert_eq!(code_of(refusal(&db, root, &files, "Main").as_ref()), None);
}

#[test]
fn a_dependency_importing_the_project_is_refused() {
    let modules = [user("Main", PLAIN_MAIN), user("Geo", GEO_IMPORTS_MAIN)];
    let (db, root, files) = build(&modules, &[("Geo", "geo", Exposure::Exposed)]);
    let refused = refusal(&db, root, &files, "Geo");
    assert_eq!(code_of(refused.as_ref()), Some("IPE-N0061"), "{refused:?}");
    // Control: the same module as the project's own imports `Main`.
    let (db, root, files) = build(&modules, &[]);
    assert_eq!(code_of(refusal(&db, root, &files, "Geo").as_ref()), None);
}

#[test]
fn a_dependency_importing_another_dependency_is_refused() {
    let modules = [user("Geo", GEO_IMPORTS_UNITS), user("Units", UNITS)];
    let (db, root, files) = build(
        &modules,
        &[
            ("Geo", "geo", Exposure::Exposed),
            ("Units", "units", Exposure::Exposed),
        ],
    );
    let refused = refusal(&db, root, &files, "Geo");
    assert_eq!(code_of(refused.as_ref()), Some("IPE-N0061"), "{refused:?}");
    // Control: the same module inside one package.
    let (db, root, files) = build(
        &modules,
        &[
            ("Geo", "geo", Exposure::Exposed),
            ("Units", "geo", Exposure::Internal),
        ],
    );
    assert_eq!(code_of(refusal(&db, root, &files, "Geo").as_ref()), None);
}

#[test]
fn a_dependency_importing_an_exposed_module_of_a_dependency_it_declares_stands() {
    let modules = [user("Geo", GEO_IMPORTS_UNITS), user("Units", UNITS)];
    let (db, root, files) = build_scoped(
        &modules,
        &[
            (
                "Geo",
                scoped("geo", Exposure::Exposed, Reach::Direct, &["units"]),
            ),
            (
                "Units",
                scoped("units", Exposure::Exposed, Reach::Transitive, &[]),
            ),
        ],
    );
    assert_eq!(code_of(refusal(&db, root, &files, "Geo").as_ref()), None);
    // Refusal: the same edge, undeclared by `geo`'s manifest.
    let (db, root, files) = build_scoped(
        &modules,
        &[
            (
                "Geo",
                scoped("geo", Exposure::Exposed, Reach::Direct, &["other"]),
            ),
            (
                "Units",
                scoped("units", Exposure::Exposed, Reach::Transitive, &[]),
            ),
        ],
    );
    let refused = refusal(&db, root, &files, "Geo");
    assert_eq!(code_of(refused.as_ref()), Some("IPE-N0061"), "{refused:?}");
}

#[test]
fn a_dependency_importing_an_internal_module_of_a_dependency_it_declares_is_refused() {
    let modules = [user("Geo", GEO_IMPORTS_UNITS), user("Units", UNITS)];
    let (db, root, files) = build_scoped(
        &modules,
        &[
            (
                "Geo",
                scoped("geo", Exposure::Exposed, Reach::Direct, &["units"]),
            ),
            (
                "Units",
                scoped("units", Exposure::Internal, Reach::Transitive, &[]),
            ),
        ],
    );
    let refused = refusal(&db, root, &files, "Geo");
    assert_eq!(code_of(refused.as_ref()), Some("IPE-N0060"), "{refused:?}");
}

#[test]
fn the_project_importing_a_transitive_dependency_is_refused() {
    let modules = [
        user("Main", MAIN_IMPORTS_GEO),
        user("Geo", GEO),
        user("Geo.Internal", GEO_INTERNAL),
    ];
    let geo = |reach: Reach| {
        [
            ("Geo", scoped("geo", Exposure::Exposed, reach, &[])),
            (
                "Geo.Internal",
                scoped("geo", Exposure::Internal, reach, &[]),
            ),
        ]
    };
    let refused = {
        let (db, root, files) = build_scoped(&modules, &geo(Reach::Transitive));
        refusal(&db, root, &files, "Main")
    };
    assert_eq!(code_of(refused.as_ref()), Some("IPE-N0061"), "{refused:?}");
    // Control: the same package declared by the project.
    let (db, root, files) = build_scoped(&modules, &geo(Reach::Direct));
    assert_eq!(code_of(refusal(&db, root, &files, "Main").as_ref()), None);
}

#[test]
fn a_dependency_imports_set_names_only_what_it_holds() {
    let imports = DepImports::new(BTreeSet::from([DepPackage::new("units")]));
    assert!(imports.contains(&DepPackage::new("units")));
    assert!(!imports.contains(&DepPackage::new("geo")));
    assert!(!DepImports::none().contains(&DepPackage::new("units")));
}

#[test]
fn a_dependency_importing_native_ffi_is_refused() {
    let modules = [user("Geo", GEO_IMPORTS_FFI)];
    let (db, root, files) = build(&modules, &[("Geo", "geo", Exposure::Exposed)]);
    let refused = refusal(&db, root, &files, "Geo");
    assert_eq!(code_of(refused.as_ref()), Some("IPE-N0061"), "{refused:?}");
    assert!(
        matches!(
            refused,
            Some(Diagnostic::Name {
                msg: NameError::ImportOutsidePackage {
                    target: ipe_diagnostics::PackageSide::NativeFfi,
                    ..
                },
                ..
            })
        ),
        "{refused:?}"
    );
    // Control: the project's own module importing it is not refused by the rule.
    let (db, root, files) = build(&modules, &[]);
    assert_ne!(
        code_of(refusal(&db, root, &files, "Geo").as_ref()),
        Some("IPE-N0061")
    );
}

#[test]
fn a_stdlib_or_ffi_interface_module_importing_a_dependency_is_refused() {
    for (path, origin, text) in [
        (
            "Ipe.Probe",
            ModuleOrigin::EmbeddedStdlib,
            "module Ipe.Probe exposing (one)\n\nimport Geo\n\none : Int\none =\n    Geo.area\n",
        ),
        (
            "Rust.Probe",
            ModuleOrigin::FfiInterface,
            "module Rust.Probe exposing (one)\n\nimport Geo\n\none : Int\none =\n    Geo.area\n",
        ),
    ] {
        let modules = [
            Module { path, text, origin },
            user(
                "Geo",
                "module Geo exposing (area)\n\narea : Int\narea =\n    1\n",
            ),
        ];
        let (db, root, files) = build(&modules, &[("Geo", "geo", Exposure::Exposed)]);
        let refused = refusal(&db, root, &files, path);
        assert_eq!(
            code_of(refused.as_ref()),
            Some("IPE-N0061"),
            "{path}: {refused:?}"
        );
        // Control: with `Geo` the project's, the rule admits the import.
        let (db, root, files) = build(&modules, &[]);
        assert_ne!(
            code_of(refusal(&db, root, &files, path).as_ref()),
            Some("IPE-N0061"),
            "{path}"
        );
    }
}

#[test]
fn a_stdlib_module_named_as_a_dependency_is_a_compiler_bug() {
    let modules = [Module {
        path: "Ipe.Probe",
        text: "module Ipe.Probe exposing (one)\n\none : Int\none =\n    1\n",
        origin: ModuleOrigin::EmbeddedStdlib,
    }];
    let (db, root, files) = build(&modules, &[("Ipe.Probe", "geo", Exposure::Exposed)]);
    let refused = refusal(&db, root, &files, "Ipe.Probe");
    assert!(
        matches!(refused, Some(Diagnostic::CompilerBug { .. })),
        "{refused:?}"
    );
}

#[test]
fn an_internal_dependency_module_is_never_suggested_to_the_project() {
    let modules = [
        user(
            "Main",
            "module Main exposing (main)\n\nimport Geo.Internl\n\nmain : Int\nmain =\n    1\n",
        ),
        user("Geo", GEO),
        user("Geo.Internal", GEO_INTERNAL),
    ];
    let suggested = |exposure: Exposure| {
        let (db, root, files) = build(
            &modules,
            &[
                ("Geo", "geo", Exposure::Exposed),
                ("Geo.Internal", "geo", exposure),
            ],
        );
        match refusal(&db, root, &files, "Main") {
            Some(Diagnostic::Name {
                msg: NameError::ModuleNotFound { suggestions, .. },
                ..
            }) => suggestions.names().any(|name| name == "Geo.Internal"),
            other => {
                assert_eq!(code_of(other.as_ref()), Some("IPE-N0020"), "{other:?}");
                false
            }
        }
    };
    // Control: once exposed, the near miss is suggested.
    assert!(suggested(Exposure::Exposed));
    assert!(!suggested(Exposure::Internal));
}

#[test]
fn setting_equal_scopes_keeps_the_verdict_and_new_scopes_change_it() {
    let modules = [
        user("Main", MAIN_IMPORTS_INTERNAL),
        user("Geo", GEO),
        user("Geo.Internal", GEO_INTERNAL),
    ];
    let scopes = |exposure: Exposure| {
        PackageScopes::new(
            [
                (segments("Geo"), direct("geo", Exposure::Exposed)),
                (segments("Geo.Internal"), direct("geo", exposure)),
            ]
            .into_iter()
            .collect(),
        )
    };
    let (mut db, root, files) = build(&modules, &[]);
    assert_eq!(code_of(refusal(&db, root, &files, "Main").as_ref()), None);
    db.set_package_scopes(scopes(Exposure::Internal));
    assert_eq!(
        code_of(refusal(&db, root, &files, "Main").as_ref()),
        Some("IPE-N0060")
    );
    db.set_package_scopes(scopes(Exposure::Internal));
    assert_eq!(
        code_of(refusal(&db, root, &files, "Main").as_ref()),
        Some("IPE-N0060")
    );
    db.set_package_scopes(PackageScopes::none());
    assert_eq!(code_of(refusal(&db, root, &files, "Main").as_ref()), None);
}
