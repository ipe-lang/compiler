//! One row per kernel: the fact table [`crate::StdlibKernel::row`] folds
//! identity, capability, serves, the runtime-module override, and the
//! adapted call-site slots into a single per-variant match, so every fact
//! about one kernel sits on one line instead of scattered across five.

#[cfg(test)]
mod tests {
    use crate::StdlibKernel;

    /// Prints one ready-to-paste match arm per [`StdlibKernel::ALL`] member
    /// plus the unwired variants, read from the authoritative per-axis
    /// methods through `Debug` — never from source text.
    ///
    /// Its output becomes the body of `StdlibKernel::row`; this test and the
    /// methods it reads are deleted once that body is pasted and proven to
    /// agree with them.
    #[test]
    #[ignore = "throwaway generator, deleted once its output is pasted into StdlibKernel::row"]
    fn print_kernel_rows() {
        for &k in StdlibKernel::ALL.iter().chain(StdlibKernel::UNWIRED.iter()) {
            let id = k.identity();
            let capability = match k.capability_classification() {
                Some(c) => format!("Some(Capability::{c:?})"),
                None => "PURE".to_owned(),
            };
            let serves = match k.serves_classification() {
                Some(s) => format!("Some(ServedListenerKind::{s:?})"),
                None => "None".to_owned(),
            };
            let runtime_module = match k.required_runtime_module() {
                Some(m) => format!("Some(RuntimeModule::{m:?})"),
                None => "None".to_owned(),
            };
            let slots = k.adapted_slots();
            let adapted_slots = if slots.is_empty() {
                "NO_SLOTS".to_owned()
            } else {
                let items: Vec<String> = slots
                    .iter()
                    .map(|s| format!("AdaptedSlot::{s:?}"))
                    .collect();
                format!("&[{}]", items.join(", "))
            };
            println!(
                "Self::{k:?} => row(d({:?}, {:?}, {}, {:?}, {:?}, {:?}), {capability}, {serves}, {runtime_module}, {adapted_slots}),",
                id.qualifier, id.name, id.arity, id.class, id.emit, id.arg_order,
            );
        }
    }
}
