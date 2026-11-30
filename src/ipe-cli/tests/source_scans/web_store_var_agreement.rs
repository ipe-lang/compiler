//! The session-store variables a runtime refusal names are ones the emitted
//! entry reads.
//!
//! A session-store refusal tells the operator to set `IPE_WEB_STORE` or
//! `IPE_WEB_STORE_PATH`, each spelled in `store.rs` through a runtime
//! constant that reads its name off the `Ipe.Web` registry entry, while the
//! backend emits the env read that supplies it. Neither crate can import the
//! other's spelling, so this scan reads all three sources and asserts each
//! runtime constant resolves, through the registry, to a variable the
//! emitted entry reads. A drift anywhere in that chain would name a fix no
//! program honours.

/// The runtime source holding the store refusal's variable constants.
const RUNTIME_STORE_RS: &str = include_str!("../../../runtime/rust/src/web/store.rs");

/// The runtime source holding the `Ipe.Web` registry entries the above
/// constants read their names from.
const ENV_REGISTRY_WEB_RS: &str = include_str!("../../../runtime/rust/src/env_registry/web.rs");

/// The backend source emitting the web entry's store env reads.
const EMIT_WEB_RS: &str = include_str!("../../../compiler/backend/rust/src/emit_web.rs");

/// The runtime constants the scan reads, by name.
const STORE_CONSTS: [&str; 2] = ["STORE_VAR", "STORE_PATH_VAR"];

/// The registry key the one `const <name>: &str =
/// crate::env_registry::web::<KEY>.name();` in `src` reads.
fn const_registry_key<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    let head = format!("const {name}: &str = crate::env_registry::web::");
    let mut found = src
        .lines()
        .filter_map(|line| line.trim().strip_prefix(head.as_str()))
        .filter_map(|rest| rest.strip_suffix(".name();"));
    let key = found.next()?;
    found.next().is_none().then_some(key)
}

/// The one registry entry name literal for `pub const <key>: ... = ...::new(`
/// in `src` — the key's first string argument.
fn registry_entry_name<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    let head = format!("pub const {key}:");
    let (_, after) = src.split_once(head.as_str())?;
    let (_, after_quote) = after.split_once('"')?;
    let (value, _) = after_quote.split_once('"')?;
    (!value.is_empty() && value.starts_with("IPE_")).then_some(value)
}

/// The env var `store_src`'s constant `name` resolves to, through the
/// registry key it names in `registry_src`.
fn const_value(store_src: &str, registry_src: &str, name: &str) -> Option<String> {
    let key = const_registry_key(store_src, name)?;
    registry_entry_name(registry_src, key).map(str::to_owned)
}

/// The emitted store-argument text: the body of `emit_web.rs`'s `WEB_STORE_ARGS` const.
fn web_store_args(emit: &str) -> Option<&str> {
    let (_, rest) = emit.split_once("const WEB_STORE_ARGS: &str = \"")?;
    let (body, _) = rest.split_once("IPE_WEB_MODEL_SCHEMA_TAG\";")?;
    Some(body)
}

/// Whether the emitted entry reads the env variable `name` through the
/// runtime's overlay-first accessor.
fn emitted_reads(emit: &str, name: &str) -> bool {
    let read = format!("system_getenv_or(\\\n     ::std::string::String::from(\\\"{name}\\\")");
    web_store_args(emit).is_some_and(|args| args.contains(&read))
}

/// Each store variable a runtime refusal names is read by the emitted web entry.
#[test]
fn store_refusal_vars_are_emitted_reads() {
    for name in STORE_CONSTS {
        let value = const_value(RUNTIME_STORE_RS, ENV_REGISTRY_WEB_RS, name);
        assert!(
            value
                .as_deref()
                .is_some_and(|value| emitted_reads(EMIT_WEB_RS, value)),
            "{name} = {value:?} is not an env var the emitted web entry reads"
        );
    }
}

/// Prove the refusal: a drifted registry spelling, a missing constant, a
/// doubled constant, and a registry entry missing its name literal each fail
/// the scan.
#[test]
fn store_var_scan_refuses_drift() {
    let drifted_registry =
        "pub const WEB_STORE: ChoiceKey = ChoiceKey::new(\n    \"IPE_WEB_SESSIONS\",\n";
    assert!(
        !const_value(RUNTIME_STORE_RS, drifted_registry, "STORE_VAR")
            .is_some_and(|v| emitted_reads(EMIT_WEB_RS, &v))
    );
    assert_eq!(const_registry_key("", "STORE_VAR"), None);
    let doubled = "const STORE_VAR: &str = crate::env_registry::web::WEB_STORE.name();\n\
                   const STORE_VAR: &str = crate::env_registry::web::WEB_STORE.name();\n";
    assert_eq!(const_registry_key(doubled, "STORE_VAR"), None);
    assert_eq!(
        registry_entry_name(
            "pub const WEB_STORE: ChoiceKey = ChoiceKey::new(",
            "WEB_STORE"
        ),
        None
    );
}
