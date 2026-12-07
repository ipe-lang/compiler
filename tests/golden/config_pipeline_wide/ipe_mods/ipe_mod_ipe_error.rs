use crate::*;

pub(crate) fn user_ipe_error_to_string(err: ipe_runtime::error::IpeError) -> String {
    let _ipe_recursion_guard = crate::recursion_guard();
    basics_error_to_string(err)
}
