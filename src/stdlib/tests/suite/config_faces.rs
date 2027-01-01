//! `Ipe.Config` names the `Json.Decode` kernels for every format-independent combinator.

use ipe_intern::Interner;
use ipe_kernels::StdlibKernel;
use ipe_stdlib::{COMPILED_STD_MODULES, KERNEL_DOC_SOURCES};
use ipe_syntax::Expr_;

/// The `Ipe.Config` values that are kernels of their own.
const FRONT_ENDS: [&str; 4] = ["decodeToml", "decodeYaml", "decodeJson", "loadFromFile"];

/// Every `name = Kernel.kernel "target"` of `Ipe.Config` as `(name, target)`.
fn config_aliases() -> Vec<(String, String)> {
    let mut interner = Interner::new();
    let Some(source) = COMPILED_STD_MODULES
        .iter()
        .find(|m| m.dotted == "Ipe.Config")
        .map(|m| m.source)
    else {
        return Vec::new();
    };
    let Ok(module) = ipe_parse::parse_module(source, &mut interner) else {
        return Vec::new();
    };
    module
        .values
        .iter()
        .filter_map(|v| {
            let value = &v.value;
            let Expr_::Call(callee, args) = &value.body.value else {
                return None;
            };
            let Expr_::VarQual(qualifier, member) = &callee.value else {
                return None;
            };
            let is_kernel = interner.resolve(*qualifier) == Some("Kernel")
                && interner.resolve(*member) == Some("kernel");
            let [arg] = args.as_slice() else {
                return None;
            };
            let Expr_::Str(target) = &arg.value else {
                return None;
            };
            let name = interner.resolve(value.name.value)?;
            is_kernel.then(|| (name.to_owned(), target.clone()))
        })
        .collect()
}

#[test]
fn config_ipe_combinators_alias_jsondec() {
    let aliases = config_aliases();
    assert!(
        aliases.len() > FRONT_ENDS.len(),
        "`Ipe.Config` must parse and name its kernels: {aliases:?}"
    );
    for (name, target) in &aliases {
        let qualifier = if FRONT_ENDS.contains(&name.as_str()) {
            "Config"
        } else {
            "JsonDec"
        };
        assert_eq!(
            target,
            &format!("{qualifier}_{name}"),
            "`Config.{name}` must name the `{qualifier}` kernel"
        );
        assert!(
            StdlibKernel::ALL.iter().any(|k| {
                let decl = k.decl();
                decl.qualifier == qualifier && decl.name == name.as_str()
            }),
            "`{target}` is not a registered kernel"
        );
    }
}

/// `ipe doc` states that `Json.Decode.keyValuePairs` keeps the order of the document.
#[test]
fn key_value_pairs_doc_states_document_order() {
    let doc = KERNEL_DOC_SOURCES
        .iter()
        .find(|m| m.qualifier == "JsonDec")
        .map(|m| m.source);
    assert!(
        doc.is_some_and(|d| d.contains("in the order the keys appear in the document")),
        "the `Json.Decode` prose must state the order of `keyValuePairs`"
    );
}
