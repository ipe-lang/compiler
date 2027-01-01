use crate::*;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum IpeTestTestResult {
    Passed,
    Failed(String),
}

impl IpeStringify for IpeTestTestResult {
    fn ipe_show(&self) -> String {
        match self {
            IpeTestTestResult::Passed => "Passed".to_string(),
            IpeTestTestResult::Failed(p0) => format!("Failed {}", IpeStringify::ipe_argument(p0)),
        }
    }
}

impl RetainedBytes for IpeTestTestResult {
    fn retained_bytes(&self) -> Option<Bytes> {
        match self {
            IpeTestTestResult::Passed => Bytes::inline::<Self>(),
            IpeTestTestResult::Failed(p0) => Bytes::inline::<Self>()?.plus(p0),
        }
    }
}

pub(crate) fn user_ipe_test_err<T1: ipe_runtime::stringify::IpeStringify + Clone, T2: Clone>(
    result: IpeResult<T2, T1>,
) -> IpeTestTestResult {
    let _ipe_recursion_guard = crate::recursion_guard();
    match result {
        IpeResult::Err(_) => IpeTestTestResult::Passed,
        IpeResult::Ok(v) => IpeTestTestResult::Failed(format!(
            "{}{}",
            "expected Err but got Ok ".to_string(),
            basics_error_to_string(v)
        )),
    }
}
