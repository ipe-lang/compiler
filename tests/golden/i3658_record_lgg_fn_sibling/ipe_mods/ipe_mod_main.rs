use crate::*;

pub(crate) fn main_apply_f<T1: Clone>(
    r: RecFX<::std::sync::Arc<dyn Fn(i64) -> i64 + Send + Sync + 'static>, T1>,
) -> i64 {
    let _ipe_recursion_guard = crate::recursion_guard();
    (r).f.clone()(41i64)
}

pub(crate) fn main_label<T1: Clone>(r: RecFX<T1, i64>) -> i64 {
    let _ipe_recursion_guard = crate::recursion_guard();
    (r).x
}

pub(crate) fn main_read_x<R1: IpeHasX<X = i64> + Clone>(rec: R1) -> i64 {
    let _ipe_recursion_guard = crate::recursion_guard();
    *(rec).ipe_x()
}

pub(crate) fn main_render<T1: ipe_runtime::stringify::IpeStringify + Clone>(
    value: T1,
) -> String {
    let _ipe_recursion_guard = crate::recursion_guard();
    match crate::user_ipe_test_err(crate::main_wrap(value)) {
        IpeTestTestResult::Failed(reason) => string_replace(
            "expected Err but got Ok ".to_string(),
            "".to_string(),
            reason,
        ),
        IpeTestTestResult::Passed => "".to_string(),
    }
}

pub(crate) fn main_wrap<T1: Clone>(value: T1) -> IpeResult<(), T1> {
    let _ipe_recursion_guard = crate::recursion_guard();
    IpeResult::Ok(value)
}

pub(crate) fn ipe_main() -> IpeTask<()> {
    let _ipe_recursion_guard = crate::recursion_guard();
    io_println(format!(
        "{}{}",
        crate::main_render(RecFX { f: 1i64, x: 2i64 }),
        format!(
            "{}{}",
            " ".to_string(),
            format!(
                "{}{}",
                string_from_int(crate::main_apply_f(RecFX {
                    f: {
                        let __ipe_fn: ::std::sync::Arc<
                            dyn Fn(i64) -> i64 + Send + Sync + 'static,
                        > = ::std::sync::Arc::new(move |n: i64| -> i64 {
                            ipe_runtime::math::ipe_int_add(n, 1i64)
                        });
                        __ipe_fn
                    },
                    x: "s".to_string(),
                })),
                format!(
                    "{}{}",
                    " ".to_string(),
                    format!(
                        "{}{}",
                        string_from_int(crate::main_label(RecFX { f: 3.5, x: 7i64 })),
                        format!(
                            "{}{}",
                            " ".to_string(),
                            string_from_int(crate::main_read_x(RecFX { f: true, x: 9i64 }))
                        )
                    )
                )
            )
        )
    ))
}
