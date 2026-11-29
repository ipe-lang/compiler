//! The session-store variable a runtime refusal names is one the emitted entry reads.
//!
//! A session-store refusal tells the operator to set `IPE_WEB_STORE`, spelled
//! through a runtime constant, while the backend emits the env read that
//! supplies it. Neither crate can import the other's spelling, so this scan
//! reads both and asserts each runtime constant is a variable the emitted
//! entry reads. A drift would name a fix no program honours.

/// The runtime source holding the store refusal's variable constants.
const RUNTIME_STORE_RS: &str = include_str!("../../../runtime/rust/src/web/store.rs");

/// The backend source emitting the web entry's store env reads.
const EMIT_WEB_RS: &str = include_str!("../../../compiler/backend/rust/src/emit_web.rs");

/// The runtime constants the scan reads, by name.
const STORE_CONSTS: [&str; 1] = ["STORE_VAR"];

/// The value of the one `const <name>: &str = "<value>";` in `src`.
fn const_value<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    let head = format!("const {name}: &str = \"");
    let mut found = src
        .lines()
        .filter_map(|line| line.trim().strip_prefix(head.as_str()))
        .filter_map(|rest| rest.strip_suffix("\";"));
    let value = found.next()?;
    found.next().is_none().then_some(value)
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
        let value = const_value(RUNTIME_STORE_RS, name);
        assert!(
            value.is_some_and(|value| emitted_reads(EMIT_WEB_RS, value)),
            "{name} = {value:?} is not an env var the emitted web entry reads"
        );
    }
}

/// Prove the refusal: a drifted spelling, a missing constant and a doubled
/// constant each fail the scan.
#[test]
fn store_var_scan_refuses_drift() {
    let drifted = "const STORE_VAR: &str = \"IPE_WEB_SESSIONS\";\n";
    assert!(!const_value(drifted, "STORE_VAR").is_some_and(|v| emitted_reads(EMIT_WEB_RS, v)));
    assert_eq!(const_value("", "STORE_VAR"), None);
    let doubled = format!("{drifted}{drifted}");
    assert_eq!(const_value(&doubled, "STORE_VAR"), None);
}
