// Ipe.Trace — opt-in app-level tracing spans / events / attributes.
//
// `span name task` runs `task` and
// returns its result UNCHANGED (the value/error flow through untouched), plus a
// span around it; `event` / `attr` mark a point / annotate the active span.
// Output is opt-in via IPE_TRACE (off by default → zero noise), but the wrapped
// task ALWAYS runs regardless, so spans never change program behaviour.
use super::*;
use std::time::Instant;

use crate::system::scrub_log_controls as scrub;

fn trace_enabled() -> bool {
    crate::env_registry::observe::TRACE
        .raw()
        .map(|v| !v.is_empty() && v != "0" && v != "false")
        .unwrap_or(false)
}

// Trace.span : String -> Task e a -> Task e a
pub fn trace_span<E: Send + 'static, A: Send + 'static>(
    name: String,
    task: IpeTask<E, A>,
) -> IpeTask<E, A> {
    Box::pin(async move {
        let on = trace_enabled();
        let start = Instant::now();
        if on {
            crate::system::write_stderr_line(&format!("[trace] span start {}", scrub(&name)));
        }
        let result = task.await;
        let elapsed = start.elapsed();
        let ok = matches!(result, IpeResult::Ok(_));
        // Always record the span into the telemetry ring (the Ipê Console reads
        // it); the stderr line stays opt-in via IPE_TRACE.
        super::telemetry::record_span(&name, elapsed.as_micros() as u64, ok);
        if on {
            let outcome = if ok { "ok" } else { "err" };
            crate::system::write_stderr_line(&format!(
                "[trace] span end {} ({} ms, {})",
                scrub(&name),
                elapsed.as_millis(),
                outcome
            ));
        }
        result
    })
}

// Trace.event : String -> Task Error ()
pub fn trace_event<E: Send + 'static>(name: String) -> IpeTask<E, ()> {
    Box::pin(async move {
        if trace_enabled() {
            crate::system::write_stderr_line(&format!("[trace] event {}", scrub(&name)));
        }
        ok_res(())
    })
}

// Trace.attr : String -> String -> Task Error ()
// Keys are namespaced under `ipe.trace.`.
pub fn trace_attr<E: Send + 'static>(key: String, value: String) -> IpeTask<E, ()> {
    Box::pin(async move {
        if trace_enabled() {
            crate::system::write_stderr_line(&format!(
                "[trace] attr ipe.trace.{} = {}",
                scrub(&key),
                scrub(&value)
            ));
        }
        ok_res(())
    })
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    #[test]
    fn scrub_strips_log_and_terminal_injection() {
        // A trace value carrying CRLF + an ANSI escape must not survive into the
        // emitted line — control chars are escaped so it can neither forge a
        // log record nor inject a terminal control sequence.
        let evil = "ok\r\n[error] forged record\x1b[2J\x07";
        let cleaned = scrub(evil);
        assert!(!cleaned.contains('\r'));
        assert!(!cleaned.contains('\n'));
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\x07'));
        // Printable content is preserved (only controls are escaped).
        assert!(cleaned.contains("forged record"));
        assert!(cleaned.starts_with("ok"));
    }
}
