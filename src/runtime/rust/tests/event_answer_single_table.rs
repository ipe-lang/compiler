//! One reading of an event answer: `__ipeEventAnswer` maps every status to one outcome.
//!
//! The browser client posts each event to `/_ipe/event` and reads the answer's
//! status in exactly one function, `__ipeEventAnswer`, which maps it into the
//! closed set `__IPE_EVENT_ANSWER`. The answer handler switches over that set
//! with one arm per outcome and a `default` that throws, so a status no row
//! names falls to the table's last row (`REFUSED`), never to acceptance. Every
//! post ends in one function, `__ipeSettle`, which frees the one event slot
//! and sends the next event or queues this one again, once per attempt.
//! These checks read `client.js` as text: its line comments are dropped first
//! and whitespace runs are collapsed to one space, so a reflow keeps them true.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;

/// The browser client source the runtime serves.
const CLIENT_JS: &str = include_str!("../src/web/client.js");

/// The one function that reads an event answer's status.
const THE_TABLE: &str = "__ipeEventAnswer";

/// The function that posts an event.
const THE_POSTER: &str = "__ipePostEvent";

/// The function that dispatches on an event answer.
const THE_ANSWER: &str = "__ipeOnEventAnswer";

/// The one function that ends a post.
const THE_SETTLE: &str = "__ipeSettle";

/// A settle that sends the next event.
const ANSWERED: &str = "__ipeSettle(attempt, __IPE_POST_SETTLED.ANSWERED)";

/// A settle that queues the event again.
const RETRY: &str = "__ipeSettle(attempt, __IPE_POST_SETTLED.RETRY);";

/// The client source with `//` line comments dropped and whitespace collapsed.
fn code() -> String {
    let mut out = String::new();
    for line in CLIENT_JS.lines() {
        let kept = line_code(line);
        out.push_str(kept);
        out.push('\n');
    }
    collapse(&out)
}

/// `line` up to a `//` comment that starts the line or follows whitespace.
fn line_code(line: &str) -> &str {
    let mut search = 0;
    while let Some(found) = line.get(search..).and_then(|rest| rest.find("//")) {
        let at = search + found;
        let before = line.get(..at).unwrap_or_default();
        if before.trim().is_empty() || before.ends_with(char::is_whitespace) {
            return before;
        }
        search = at + 2;
    }
    line
}

/// `text` with every whitespace run replaced by one space.
fn collapse(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The source of `function name(`, from its head through its matching close brace.
fn body_of(source: &str, name: &str) -> String {
    let head = format!("function {name}(");
    let start = source.find(&head);
    assert!(start.is_some(), "client.js defines no `{head}`");
    let rest = source.get(start.unwrap_or_default()..).unwrap_or_default();
    let end = matching_close(rest);
    assert!(end.is_some(), "`{head}` has no matching close brace");
    rest.get(..end.unwrap_or_default())
        .unwrap_or_default()
        .to_owned()
}

/// The byte just past the brace closing the first `{` in `text`, skipping string literals.
fn matching_close(text: &str) -> Option<usize> {
    let mut depth = 0_usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        if let Some(open) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == open {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' | '`' => quote = Some(c),
            '{' => depth += 1,
            '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Every `function __ipe` head's byte offset, paired with its name, in source order.
fn function_starts(source: &str) -> Vec<(usize, String)> {
    let mut starts = Vec::new();
    let mut search = 0;
    while let Some(found) = source
        .get(search..)
        .and_then(|rest| rest.find("function __ipe"))
    {
        let at = search + found;
        let name_start = at + "function ".len();
        let name: String = source
            .get(name_start..)
            .unwrap_or_default()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        starts.push((at, name));
        search = at + 1;
    }
    starts
}

/// The name of the top-level function enclosing byte `at`, or empty at top level.
fn enclosing(starts: &[(usize, String)], at: usize) -> String {
    starts
        .iter()
        .take_while(|(start, _)| *start <= at)
        .last()
        .map_or_else(String::new, |(_, name)| name.clone())
}

/// Each `<receiver>.<field>` read in `source`, paired with its byte offset.
fn field_reads(source: &str, field: &str) -> Vec<(usize, String)> {
    let needle = format!(".{field}");
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    let mut reads = Vec::new();
    let mut search = 0;
    while let Some(found) = source.get(search..).and_then(|rest| rest.find(&needle)) {
        let at = search + found;
        search = at + needle.len();
        let after = source.get(search..).and_then(|rest| rest.chars().next());
        if after.is_some_and(is_ident) {
            continue;
        }
        let before = source.get(..at).unwrap_or_default();
        let receiver: String = before
            .chars()
            .rev()
            .take_while(|c| is_ident(*c))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        reads.push((at, receiver));
    }
    reads
}

/// The keys of the frozen `__IPE_EVENT_ANSWER` outcome set.
fn outcome_keys(source: &str) -> BTreeSet<String> {
    let head = "var __IPE_EVENT_ANSWER = Object.freeze({";
    let start = source.find(head);
    assert!(start.is_some(), "client.js defines no `{head}`");
    let rest = source
        .get(start.unwrap_or_default() + head.len()..)
        .unwrap_or_default();
    let literal = rest
        .get(..rest.find('}').unwrap_or_default())
        .unwrap_or_default();
    literal
        .split(',')
        .filter_map(|entry| entry.split(':').next())
        .map(|key| key.trim().to_owned())
        .filter(|key| !key.is_empty())
        .collect()
}

#[test]
fn the_poster_reads_no_status() {
    let source = code();
    for name in [THE_POSTER, THE_ANSWER] {
        let body = body_of(&source, name);
        for field in ["status", "ok", "statusText"] {
            let reads = field_reads(&body, field);
            assert!(
                reads.is_empty(),
                "`{name}` reads `.{field}` ({reads:?}); only `{THE_TABLE}` reads an answer's status"
            );
        }
    }
    let answer = body_of(&source, THE_ANSWER);
    assert!(
        answer.contains("var kind = __ipeEventAnswer(r); switch (kind) {"),
        "`{THE_ANSWER}` must dispatch on `{THE_TABLE}(r)`"
    );
}

#[test]
fn only_the_table_reads_an_answer_status() {
    let source = code();
    let starts = function_starts(&source);
    let mut table_reads = 0;
    for (at, receiver) in field_reads(&source, "status") {
        let owner = enclosing(&starts, at);
        if owner == THE_TABLE && receiver == "r" {
            table_reads += 1;
            continue;
        }
        // The tab mirror's message names a status string; it is no answer.
        let is_mirror_message = owner == "__ipeLiveOnMessage" && receiver == "m";
        assert!(
            is_mirror_message,
            "`{receiver}.status` is read in `{owner}`; an event answer's status is read only in `{THE_TABLE}`"
        );
    }
    assert!(
        table_reads == 1,
        "`{THE_TABLE}` must read `r.status` exactly once, read {table_reads} times"
    );
}

#[test]
fn every_outcome_has_exactly_one_arm() {
    let source = code();
    let keys = outcome_keys(&source);
    let expected: BTreeSet<String> = [
        "ACCEPTED",
        "STALE",
        "SESSION_LOST",
        "TRANSIENT",
        "TOO_LARGE",
        "REFUSED",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert!(
        keys == expected,
        "`__IPE_EVENT_ANSWER` names {keys:?}, the answer's arms cover {expected:?}"
    );
    let answer = body_of(&source, THE_ANSWER);
    for key in &keys {
        let arm = format!("case __IPE_EVENT_ANSWER.{key}:");
        let arms = answer.matches(&arm).count();
        assert!(
            arms == 1,
            "`{THE_ANSWER}` has {arms} `{arm}` arms; every outcome has exactly one"
        );
    }
    let cases = answer.matches("case ").count();
    assert!(
        cases == keys.len(),
        "`{THE_ANSWER}` has {cases} `case` arms for {} outcomes",
        keys.len()
    );
    assert!(
        answer.contains("default: throw new Error("),
        "`{THE_ANSWER}`'s `default` arm must throw, never fall through to acceptance"
    );
}

#[test]
fn the_table_returns_only_named_outcomes_and_ends_refused() {
    let source = code();
    let keys = outcome_keys(&source);
    let table = body_of(&source, THE_TABLE);
    let mut search = 0;
    let needle = "return __IPE_EVENT_ANSWER.";
    let mut returns = 0;
    while let Some(found) = table.get(search..).and_then(|rest| rest.find(needle)) {
        let at = search + found + needle.len();
        search = at;
        let key: String = table
            .get(at..)
            .unwrap_or_default()
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || *c == '_')
            .collect();
        assert!(
            keys.contains(&key),
            "`{THE_TABLE}` returns `{key}`, which `__IPE_EVENT_ANSWER` does not name"
        );
        returns += 1;
    }
    assert!(
        returns > 0,
        "`{THE_TABLE}` returns no `__IPE_EVENT_ANSWER` outcome"
    );
    assert!(
        table
            .trim_end()
            .ends_with("return __IPE_EVENT_ANSWER.REFUSED; }"),
        "`{THE_TABLE}`'s last row must be `REFUSED`, so a status no row names is refused"
    );
    assert!(
        table.matches("return ").count() == returns,
        "every `return` in `{THE_TABLE}` must name an outcome"
    );
}

#[test]
fn a_transient_answer_keeps_the_queue_order() {
    let source = code();
    let poster = body_of(&source, THE_POSTER);
    let answer = body_of(&source, THE_ANSWER);
    let retries = answer.matches(RETRY.trim_end_matches(";")).count();
    assert!(
        retries == 2,
        "`{THE_ANSWER}` queues the event again from {retries} arms; `SESSION_LOST` and `TRANSIENT` are the two"
    );
    assert!(
        answer.matches("__ipeSettle(").count() == retries + answer.matches(ANSWERED).count(),
        "every settle in `{THE_ANSWER}` must name the attempt it answers and a `__IPE_POST_SETTLED` outcome"
    );
    let settle = body_of(&source, THE_SETTLE);
    assert!(
        settle.contains("__ipeEnqueue(attempt.body, true);"),
        "`{THE_SETTLE}` must put a failed event back at the head: every queued event was sent after it"
    );
    assert!(
        source.matches("__ipeEnqueue(").count() == 3
            && poster.contains("__ipeEnqueue(body, false);"),
        "only `{THE_SETTLE}` (at the head) and `{THE_POSTER}` (at the tail) queue an event"
    );
    let enqueue = body_of(&source, "__ipeEnqueue");
    assert!(
        enqueue.contains(
            "if (atHead) __ipeEventQueue.unshift(body); else __ipeEventQueue.push(body);"
        ),
        "`__ipeEnqueue` must keep a failed head at the head and append anything else"
    );
    let drain = body_of(&source, "__ipeDrainQueue");
    assert!(
        drain.contains("if (__ipeEventInFlight) return;"),
        "`__ipeDrainQueue` must post one event at a time"
    );
    assert!(
        drain.contains("__ipePostEvent(head, true);"),
        "`__ipeDrainQueue` must mark the body it posts as the queue's head"
    );
    assert!(
        poster.contains(
            "if (!fromQueue && (__ipeEventQueue.length > 0 || __ipeEventInFlight)) { __ipeEnqueue(body, false);"
        ),
        "an event posted while the queue holds events or an event is in flight must join its tail"
    );
}

#[test]
fn an_event_is_posted_after_every_edit_typed_before_it() {
    let source = code();
    let send = body_of(&source, "__ipeSend");
    assert!(
        send.contains("if (__ipeEnded) return; __ipeSendAllPendingInput();"),
        "`__ipeSend` must post every pending debounced input before its own event"
    );
    assert!(
        send.contains(
            "__ipeSendAllPendingInput(); __ipeSendEvent(msgName, args, handlerId, opts); }"
        ),
        "`__ipeSend` must post its own event through `__ipeSendEvent` after the flush"
    );
    let event = body_of(&source, "__ipeSendEvent");
    assert!(
        !event.contains("PendingInput("),
        "`__ipeSendEvent` must flush nothing: a pending input's sender orders the flush"
    );
    let all = body_of(&source, "__ipeSendAllPendingInput");
    assert!(
        all.contains("__ipeSendOnePendingInput(keys[i]);"),
        "`__ipeSendAllPendingInput` must send each pending input"
    );
    let one = body_of(&source, "__ipeSendOnePendingInput");
    assert!(
        one.contains("clearTimeout(__ipeInputTimers[key]); delete __ipeInputPending[key];"),
        "`__ipeSendOnePendingInput` must retire the debounce it sends, so it is never sent twice"
    );
}

/// Pending edits reach the server in the order of their latest edits (CI job
/// `test`). A pending input's own send that flushed every other pending input
/// first would post an edit the user made later ahead of it, and a flush loop
/// whose send flushed again would post the pending inputs in reverse.
#[test]
fn pending_edits_are_posted_in_the_order_they_were_made() {
    let source = code();
    let one = body_of(&source, "__ipeSendOnePendingInput");
    assert!(
        one.contains("__ipeSendEvent(p.msgName,") && !one.contains("__ipeSend("),
        "a pending input's own event must go through `__ipeSendEvent`, which flushes nothing"
    );
    let keyed = body_of(&source, "__ipeSendPendingInput");
    assert!(
        keyed.contains(
            "if (!__ipeInputPending[key]) return; var keys = Object.keys(__ipeInputPending); for (var i = 0; i < keys.length; i++) { __ipeSendOnePendingInput(keys[i]); if (keys[i] === key) return; }"
        ),
        "`__ipeSendPendingInput` must send every input edited before `key`, then `key`, and none edited after it"
    );
    let debounce = body_of(&source, "__ipeDebouncedSend");
    assert!(
        debounce.contains("delete __ipeInputPending[key]; __ipeInputPending[key] = {"),
        "a new edit must move its key to the end of the pending order"
    );
}

#[test]
fn a_refused_event_is_never_sent_again() {
    let source = code();
    let answer = body_of(&source, THE_ANSWER);
    for key in ["TOO_LARGE", "REFUSED"] {
        let arm = format!(
            "case __IPE_EVENT_ANSWER.{key}: __ipeOnPostRefused(attempt, __IPE_EVENT_ANSWER.{key}); return;"
        );
        assert!(
            answer.contains(&arm),
            "`{THE_ANSWER}`'s `{key}` arm must end in `__ipeOnPostRefused` and return"
        );
    }
    let refused = body_of(&source, "__ipeOnPostRefused");
    assert!(
        refused.contains(&format!("{{ if (!{ANSWERED}) return;")),
        "`__ipeOnPostRefused` must settle its event as answered before anything else"
    );
    for retry in [
        "__ipeEnqueue(",
        "__IPE_POST_SETTLED.RETRY",
        "__ipeScheduleRetry(",
        "__ipePostEvent(",
    ] {
        assert!(
            !refused.contains(retry),
            "`__ipeOnPostRefused` calls `{retry}`; a refused event is never sent again"
        );
    }
    assert!(
        refused.contains("e.refusedValue = sent[ids[i]].value;"),
        "`__ipeOnPostRefused` must record each value the refused event carried"
    );
    let snapshot = body_of(&source, "__ipeInputsSnapshot");
    assert!(
        snapshot.contains("if (e.refusedValue !== null) continue;"),
        "`__ipeInputsSnapshot` must leave out a value a refused event carried"
    );
    assert!(
        snapshot.contains(
            "if (e.refusedValue !== null && e.refusedValue !== e.liveValue) e.refusedValue = null;"
        ),
        "`__ipeInputsSnapshot` must release a refused value once the input no longer shows it"
    );
}

#[test]
fn no_answer_field_is_read_by_name() {
    let source = code();
    for field in ["status", "ok", "statusText"] {
        for quote in ['"', '\'', '`'] {
            let read = format!("[{quote}{field}{quote}]");
            assert!(
                !source.contains(&read),
                "client.js reads `{read}`; an event answer's status is read only as `r.status` in `{THE_TABLE}`"
            );
        }
    }
    let ok_reads = field_reads(&source, "ok");
    let stray: Vec<&(usize, String)> = ok_reads
        .iter()
        .filter(|(_, receiver)| receiver != "data")
        .collect();
    assert!(
        stray.is_empty(),
        "`.ok` is read off {stray:?}; only the stream's `data.ok` frame field is read"
    );
    assert!(
        ok_reads.len() == 2,
        "client.js reads `data.ok` {} times, expected the stream frame's 2",
        ok_reads.len()
    );
}

/// One post holds the event slot at a time, and only `__ipeSettle` frees it,
/// once per attempt (CI job `test`). A second release site is one a branch can
/// forget, and an answer acted on twice re-queues an event the server already
/// answered, behind an event already sent after it.
#[test]
fn the_event_slot_is_released_only_by_the_settle_of_the_post_holding_it() {
    let source = code();
    let poster = body_of(&source, THE_POSTER);
    assert!(
        source.contains("var __ipeEventInFlight = null;"),
        "`__ipeEventInFlight` must hold the posted attempt or null"
    );
    assert!(
        poster.contains("var attempt = { body: body, bound: null }; __ipeEventInFlight = attempt;"),
        "`{THE_POSTER}` must hold the event slot with a fresh attempt for every post, live or queued"
    );
    let settle = body_of(&source, THE_SETTLE);
    assert!(
        settle.contains(
            "{ if (__ipeEventInFlight !== attempt) return false; __ipeEventInFlight = null; clearTimeout(attempt.bound);"
        ),
        "`{THE_SETTLE}` must act only for the attempt holding the slot, and free it and its bound first"
    );
    let writes = source.matches("__ipeEventInFlight = ").count();
    assert!(
        writes == 3,
        "client.js writes `__ipeEventInFlight` {writes} times; only its declaration, the post taking it and `{THE_SETTLE}` do"
    );
    assert!(
        settle.contains(
            "if (outcome === __IPE_POST_SETTLED.ANSWERED) { __ipeDrainQueue(); return true; } __ipeEnqueue(attempt.body, true); __ipeShowReconnecting(); __ipeScheduleRetry(); return true;"
        ),
        "`{THE_SETTLE}` sends the next event on an answer and queues this one again on anything else"
    );
}

/// Every answer arm settles its attempt before it acts on the answer, so an
/// arm that throws afterwards, or a late answer to an attempt already past its
/// bound, can neither re-queue the event nor act on it twice; and a post that
/// no arm settles ends in a retry (CI job `test`).
#[test]
fn every_answer_settles_its_post_once_before_acting_on_it() {
    let source = code();
    let poster = body_of(&source, THE_POSTER);
    assert!(
        poster.contains(&format!(
            ".then(function(r) {{ return {THE_ANSWER}(attempt, r); }}) .then(function() {{ {RETRY} }}, function() {{ {RETRY} }});"
        )),
        "`{THE_POSTER}` must end every post the answer leaves unsettled, or a network failure, in a retry"
    );
    let answer = body_of(&source, THE_ANSWER);
    let successes = answer.matches("__ipeOnPostSuccess(").count();
    let settled_first = answer
        .matches(&format!("if (!{ANSWERED}) return; __ipeOnPostSuccess();"))
        .count();
    assert!(
        successes == 2 && settled_first == successes,
        "`{THE_ANSWER}` must settle an accepted or stale answer before it acts on it"
    );
    let success = body_of(&source, "__ipeOnPostSuccess");
    assert!(
        !success.contains("__ipeDrainQueue(") && !success.contains("__ipeSettle("),
        "`__ipeOnPostSuccess` keeps the connection's state only; the settle before it sent the next event"
    );
    assert!(
        answer.contains(&format!("}}, function() {{ {ANSWERED}; }});")),
        "an unreadable stale answer still answers its event"
    );
    assert!(
        answer.contains(
            "case __IPE_EVENT_ANSWER.SESSION_LOST: if (!__ipeSettle(attempt, __IPE_POST_SETTLED.RETRY)) return; __ipeProbeSessionLost(); return;"
        ),
        "a lost-session answer settles before it probes, so a late answer to a settled post acts on nothing"
    );
}

/// A post that gets no answer within `__ipeEventAnswerBoundMs` is aborted and
/// retried in order, so a hung request never holds back the tab's later
/// events (CI job `test`).
#[test]
fn an_unanswered_post_is_retried_past_its_bound() {
    let source = code();
    let poster = body_of(&source, THE_POSTER);
    assert!(
        poster.contains(&format!(
            "attempt.bound = setTimeout(function() {{ {RETRY} if (controller) controller.abort(); }}, __ipeEventAnswerBoundMs);"
        )),
        "`{THE_POSTER}` must bound every post and retry it past the bound"
    );
    assert!(
        poster.contains("if (controller) init.signal = controller.signal;"),
        "`{THE_POSTER}` must abort the request it gave up on"
    );
    assert!(
        source.matches("var __ipeEventAnswerBoundMs = ").count() == 1
            && source.matches("__ipeEventAnswerBoundMs").count() == 2,
        "the bound is declared once and read only by `{THE_POSTER}`"
    );
}

/// An input event queued right behind one of the same debounce key replaces
/// it, so typing while an event is in flight queues one event per field
/// instead of filling the queue (CI job `test`).
#[test]
fn queued_input_coalesces_by_its_debounce_key() {
    let source = code();
    let one = body_of(&source, "__ipeSendOnePendingInput");
    assert!(
        one.contains("coalesce: key"),
        "`__ipeSendOnePendingInput` must name the debounce key its event coalesces under"
    );
    let enqueue = body_of(&source, "__ipeEnqueue");
    assert!(
        enqueue.contains(
            "if (!atHead && key !== undefined && tail !== null && __ipeCoalesceKey.get(tail) === key) { __ipeEventQueue.pop(); __ipeFocusTakeSent(tail.seq); }"
        ),
        "`__ipeEnqueue` must replace only the tail, only for an appended event of the same key"
    );
    let coalesce = enqueue.find("__ipeEventQueue.pop();");
    let cap = enqueue.find("__ipeEventQueueMax");
    assert!(
        coalesce.zip(cap).is_some_and(|(pop, max)| pop < max),
        "`__ipeEnqueue` must coalesce before it applies the queue's cap"
    );
}

/// An edit still waiting on its debounce when the page is left is sent through
/// the one ordered channel, never a side channel that skips the queue or the
/// server's epoch check (CI job `test`).
#[test]
fn leaving_the_page_sends_pending_edits_in_order() {
    let source = code();
    let leave = body_of(&source, "__ipeFlushOnLeave");
    assert!(
        leave.contains(
            "__ipeLeaving = true; try { __ipeSendAllPendingInput(); } finally { __ipeLeaving = false; }"
        ),
        "`__ipeFlushOnLeave` must send the pending edits through `__ipeSend`"
    );
    for listener in [
        "window.addEventListener(\"beforeunload\", __ipeFlushOnLeave);",
        "window.addEventListener(\"pagehide\", __ipeFlushOnLeave);",
    ] {
        assert!(
            source.contains(listener),
            "client.js must register `{listener}`"
        );
    }
    for side in ["sendBeacon(", "batch:", "keepalive: true"] {
        assert!(
            !source.contains(side),
            "client.js posts `{side}` outside the ordered event channel"
        );
    }
    let starts = function_starts(&source);
    let posters: BTreeSet<String> = source
        .match_indices("\"/_ipe/event\"")
        .map(|(at, _)| enclosing(&starts, at))
        .collect();
    let expected: BTreeSet<String> = [THE_POSTER, "__ipeProbeSessionLost"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(
        posters == expected,
        "`/_ipe/event` is posted from {posters:?}; events go through `{THE_POSTER}` alone, beside the session probe"
    );
}

#[test]
fn a_refusal_notice_stands_for_a_connection_that_is_up() {
    let source = code();
    let mapping = body_of(&source, "__ipeConnectionStatus");
    for notice in ["refused", "recompiling", "build-failed", "build-ok"] {
        assert!(
            mapping.contains(&format!("__ipeStatus === \"{notice}\"")),
            "`__ipeConnectionStatus` must read a `{notice}` notice as a connection that is up"
        );
    }
    assert!(
        mapping.contains("return notice ? \"connected\" : __ipeStatus;"),
        "`__ipeConnectionStatus` must answer \"connected\" for a notice"
    );
    assert!(
        !source.contains("__ipeStatus === \"connected\""),
        "a test of `__ipeStatus === \"connected\"` misses the refusal notice; test `__ipeConnectionStatus()`"
    );
    let not_connected = "__ipeStatus !== \"connected\"";
    let setter = format!("{not_connected}) {{ __ipeSetStatus(\"connected\", \"\");");
    let setters = source.matches(&setter).count();
    let tests = source.matches(not_connected).count();
    assert!(
        tests == setters,
        "{tests} tests of `{not_connected}`, {setters} of them only to set \"connected\"; any other must test `__ipeConnectionStatus()`"
    );
    let beat = body_of(&source, "__ipeLiveBeat");
    assert!(
        beat.contains("status: __ipeConnectionStatus()"),
        "the leader must tell the other tabs its connection state, never its own refusal notice"
    );
    let mirror = body_of(&source, "__ipeLiveMirror");
    assert!(
        mirror.contains("var mine = __ipeConnectionStatus(); if (status === mine) return;")
            && !mirror.contains("__ipeLiveStatuses.indexOf(__ipeStatus)"),
        "a tab mirrors the leader's connection against its own connection state, its refusal notice included"
    );
    assert!(
        source.contains("var __ipeLiveStatuses = [\"connected\", \"reconnecting\", \"offline\"];"),
        "the statuses tabs share are the connection's three; a refusal notice is one tab's own"
    );
}

/// A dev build notice stands until a build result resolves it: a recovered
/// connection draws it again, and only the stream's build result clears it
/// (CI job `test`).
#[test]
fn a_build_notice_stands_until_a_good_build() {
    let source = code();
    let setter = body_of(&source, "__ipeSetStatus");
    assert!(
        setter.contains(
            "if (build !== null && (state === \"connected\" || state === build.state)) { state = build.state; msg = build.msg; }"
        ),
        "`__ipeSetStatus` must draw a standing build notice over \"connected\""
    );
    let notice = body_of(&source, "__ipeSetBuildNotice");
    assert!(
        notice.contains("__ipeBuildStanding = { state: state, msg: msg };"),
        "`__ipeSetBuildNotice` must record the notice as standing"
    );
    for drawn in [
        "__ipeSetBuildNotice(\"recompiling\", \"Recompiling app\")",
        "__ipeSetBuildNotice(\"build-failed\", \"Recompilation failed",
        "data.ok === true && __ipeBuildStanding !== null",
    ] {
        assert!(source.contains(drawn), "client.js must contain `{drawn}`");
    }
    assert!(
        !source.contains("__ipeSetStatus(\"build-failed\""),
        "a failure drawn outside `__ipeSetBuildNotice` is wiped by the next \"connected\""
    );
    assert_eq!(
        source.matches("__ipeBuildStanding = null").count(),
        2,
        "only the declaration and a good build result clear a standing notice"
    );
}

/// Every pending field value ends on a message the server sends, so the
/// view's value reaches a field once the user's edit has landed (CI job
/// `test`). The ends are the stale answer, a stream frame of this tab's own
/// event, and a full render after the accept; no end waits on an ack field
/// the server never writes.
#[test]
fn a_pending_field_value_ends_on_a_message_the_server_sends() {
    let source = code();
    assert!(
        !source.contains("ackInputs"),
        "client.js reads `ackInputs`, which no server writes; a value pending on it never ends"
    );
    let entry = body_of(&source, "__ipeInputEntry");
    assert!(
        entry.contains(
            "liveValue: \"\", edited: false, pendingSeq: 0, refusedValue: null, posts: false, node: null"
        ),
        "an input entry holds its live value, edit flag, pending seq, refused value, posting flag and node"
    );
    let stamp = body_of(&source, "__ipeStampEdited");
    assert!(
        stamp.contains(
            "if (!e.edited) continue; if (!e.posts && !(carried && carried.indexOf(ids[i]) !== -1)) continue; e.pendingSeq = seq; e.edited = false;"
        ),
        "an event stamps the edited fields whose values it carries, never by their value"
    );
    let send = body_of(&source, "__ipeSendEvent");
    assert!(
        send.contains(
            "__ipeStampEdited(mySeq, opts.carries); var snapshot = __ipeInputsSnapshot();"
        ),
        "`__ipeSendEvent` stamps the edited fields before it reads the snapshot"
    );
    let snapshot = body_of(&source, "__ipeInputsSnapshot");
    assert!(
        snapshot.contains("if (!e.posts || e.pendingSeq <= __ipeAckedSeq) continue;")
            && snapshot.contains("out[ids[i]] = {value: e.liveValue, seq: e.pendingSeq};"),
        "the snapshot carries the posting values the server has not accepted"
    );
    let retire = body_of(&source, "__ipeRetirePending");
    assert!(
        retire.contains("if (e.pendingSeq > 0 && e.pendingSeq <= seq) e.pendingSeq = 0;"),
        "an answer to an event ends every value pending at or before it"
    );
    let answer = body_of(&source, THE_ANSWER);
    assert!(
        answer.contains("__ipeOnPostSuccess(); __ipeRetirePending(body.seq);"),
        "a stale answer ends the values its event carried"
    );
    assert!(
        answer.contains(
            "if (ipeMark !== \"1\" || typeof data.seq !== \"number\") return; if (!__ipeTabId) __ipeRetirePending(body.seq); else if (body.seq > __ipeAckedSeq) __ipeAckedSeq = body.seq;"
        ),
        "a marked accept records this tab's seq for the event; only a page no frame names ends values on it"
    );
    let own = body_of(&source, "__ipeRetireOwnFrame");
    assert!(
        own.contains("frame.tab !== __ipeTabId")
            && own.contains("__ipeRetirePending(frame.tabSeq);"),
        "a stream frame ends only this tab's own event's values"
    );
    assert!(
        source.contains("__ipeRetireOwnFrame(frame); if (step === \"behind\") {"),
        "a `patches` frame ends this tab's own event's values, adopted or resynced"
    );
    assert!(
        source.contains("__ipeRetirePending(__ipeAckedSeq); if (!frame.body) return;"),
        "a full `patch` frame ends every accepted value: it names no tab"
    );
}

/// One rule decides who owns a field's value: the browser while the server has
/// not answered the user's edit, the view otherwise (CI job `test`). Focus
/// alone holds nothing, so the render that answers a submit reaches the field
/// the user is still in.
#[test]
fn the_view_owns_a_field_once_the_users_edit_is_answered() {
    let source = code();
    let dirty = body_of(&source, "__ipeIsDirty");
    assert!(
        !dirty.contains("if (el === __ipeDoc.active()) return true;"),
        "focus alone must not hold a field against the server's render"
    );
    assert!(
        dirty.contains("if (e.pendingSeq > __ipeAckedSeq) return true;")
            && dirty.contains("if (e.pendingSeq > 0) return inside;"),
        "a field is the user's while its value is unanswered"
    );
    let swap = body_of(&source, "__ipeSwapPreservingFocus");
    assert!(
        swap.contains(
            "var usersValue = __ipeIsDirty(live) || __ipePlaceholderUncontrolled(placeholder);"
        ) && swap.contains("if (!usersValue) __ipeWriteViewValue(placeholder, live);"),
        "a swap that keeps a field's node writes the view's value unless the user owns it"
    );
    let write = body_of(&source, "__ipeWriteViewValue");
    assert!(
        write.contains("live.value = placeholder.value;")
            && write.contains("__ipeResyncField(live);"),
        "the view's value is written to the kept node and re-read into its entry"
    );
}

/// A field with no `input` handler hands its value to the server only in its
/// `change` or its form's `submit`, so those events name it (CI job `test`).
/// Unnamed, its value is never answered and the render after a submit cannot
/// reach it while it holds focus.
#[test]
fn a_change_or_submit_names_the_fields_it_carries() {
    let source = code();
    assert!(
        source.contains(
            "__ipeDoc.on(\"input\", function(ev) { __ipeRecordEdit(ev.target); }, true);"
        ),
        "every field's edit is recorded, a bound handler or not"
    );
    let carried = body_of(&source, "__ipeCarriedFields");
    assert!(
        carried.contains("ev.type === \"change\" ? [ev.target]")
            && carried.contains("ev.type === \"submit\" ? __ipeNode.controls(ev.target) : null"),
        "a change carries its field, a submit every field of its form"
    );
    let bind = body_of(&source, "__ipeBindOne");
    assert!(
        bind.contains(
            "var carries = __ipeCarriedFields(ev); __ipeSend(msgName, args, hid, { epoch: epoch, focus: focus, carries: carries });"
        ),
        "a bound `change` or `submit` sends the fields it carries"
    );
}

/// An answer's `seq` is the session's commit count, never this tab's event
/// seq, so no pending value is retired by it and the frame gate never folds
/// it (CI job `test`). Read as an event seq it retires a value a later,
/// unanswered event carries, or holds one past its own answer; folded into
/// the frame gate it drops a reconnect's resync `patch` frame whose count the
/// ack already reached.
#[test]
fn an_answers_session_seq_neither_retires_nor_gates() {
    let source = code();
    for read in [
        "__ipeRetirePending(data.",
        "__ipeHandleResponse(data.",
        "__ipeIngestSeq(data.",
    ] {
        assert!(
            !source.contains(read),
            "client.js reads an answer's session seq through `{read}`"
        );
    }
    let answer = body_of(&source, THE_ANSWER);
    assert_eq!(
        answer.matches("__ipeRetirePending(").count(),
        answer.matches("__ipeRetirePending(body.seq)").count(),
        "the answer retires by the seq of the event it posted, nothing else"
    );
}

/// The live value mirrors the field after every server write, and the entry
/// of a field the page no longer holds is dropped (CI job `test`).
#[test]
fn the_input_table_follows_the_live_document() {
    let source = code();
    let swap = body_of(&source, "__ipeSwapPreservingFocus");
    assert!(
        swap.contains("__ipeResyncInputs();"),
        "a swap re-reads every entry's field and drops the gone ones"
    );
    let resync = body_of(&source, "__ipeResyncInputs");
    assert!(
        resync.contains("if (!__ipeIsField(el)) { delete __ipeInputs[ids[i]]; continue; }")
            && resync.contains("__ipeInputs[ids[i]].liveValue = String(__ipeFieldValue(el));"),
        "the resync drops a gone field's entry and re-reads a live one"
    );
    assert!(
        source.contains("if (wroteAuthority) __ipeResyncField(el);"),
        "an attribute patch that writes a field's value re-reads it"
    );
    let placeholder = body_of(&source, "__ipePlaceholderUncontrolled");
    assert!(
        placeholder.contains("if (placeholder.hasAttribute(__IPE_CONTROLLED_ATTR)) return false;"),
        "a field the view marks as its own is never kept as the user's"
    );
}

/// `client.js` keeps form fields by the same tables `dom/keep.rs` declares.
///
/// The browser client decides which live field survives a swap, and which
/// server attribute write a field the user is editing refuses, from three
/// tables: the field tags, the authority attributes, and the controlled
/// marker. Each is declared once in `dom::keep` and once in `client.js`; these
/// checks render the Rust tables as the JS declarations and require exactly
/// that declaration in the client, so a tag or attribute added on one side
/// alone fails here. The client's own spelled-out copies of the tables are
/// refused, so every client decision reads the declared table.
mod field_keep_parity {
    use super::CLIENT_JS;
    use ipe_runtime_rust::dom::keep::{AUTHORITY_ATTRS, CONTROLLED_ATTR, FIELD_TAGS};

    /// The JS declaration `var NAME = ["a", "b"];` of a string list.
    fn list_decl(name: &str, items: &[&str]) -> String {
        let quoted: Vec<String> = items.iter().map(|item| format!("\"{item}\"")).collect();
        format!("var {name} = [{}];", quoted.join(", "))
    }

    /// Exactly one line of the client is `decl`, and no other line declares `name`.
    fn assert_declared_once(name: &str, decl: &str) {
        let head = format!("var {name} =");
        let declared: Vec<&str> = CLIENT_JS
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with(&head))
            .collect();
        assert_eq!(declared, vec![decl], "client.js must declare `{decl}`");
    }

    /// The client's field tags are `dom::keep::FIELD_TAGS`, in order.
    #[test]
    fn client_field_tags_match_the_runtime() {
        assert_declared_once(
            "__IPE_FIELD_TAGS",
            &list_decl("__IPE_FIELD_TAGS", &FIELD_TAGS),
        );
    }

    /// The client's authority attributes are `dom::keep::AUTHORITY_ATTRS`, in order.
    #[test]
    fn client_authority_attrs_match_the_runtime() {
        assert_declared_once(
            "__IPE_AUTHORITY_ATTRS",
            &list_decl("__IPE_AUTHORITY_ATTRS", &AUTHORITY_ATTRS),
        );
    }

    /// The client's controlled marker is `dom::keep::CONTROLLED_ATTR`.
    #[test]
    fn client_controlled_marker_matches_the_runtime() {
        assert_declared_once(
            "__IPE_CONTROLLED_ATTR",
            &format!("var __IPE_CONTROLLED_ATTR = \"{CONTROLLED_ATTR}\";"),
        );
    }

    /// No client decision spells a table out instead of reading it.
    #[test]
    fn client_spells_no_table_out() {
        for spelled in [
            "\"input, textarea, select\"",
            "n === \"value\"",
            "k === \"value\" || k === \"checked\"",
            "hasAttribute(\"value\")",
            "hasAttribute(\"checked\")",
            "hasAttribute(\"selected\")",
            "tag === \"INPUT\" || tag === \"TEXTAREA\"",
            "focusTag === \"INPUT\"",
        ] {
            assert!(
                !CLIENT_JS.contains(spelled),
                "client.js spells `{spelled}` instead of reading the declared table"
            );
        }
    }

    /// The client's swap runs `dom::keep::keep`'s ownership rule, the one the
    /// wasm client runs: `usersValue` is `dom::keep::owner` (`__ipeIsDirty` is
    /// an unanswered edit, an uncontrolled placeholder an uncontrolled field),
    /// a field neither focused nor the user's is rebuilt, and a kept field the
    /// view owns takes the view's value. Every case of the rule, read off the
    /// client's own lines, must agree with `keep`; the attribute patch drops
    /// authority writes exactly while the user owns a field the view controls.
    #[test]
    fn client_swap_runs_the_runtimes_ownership_rule() {
        use ipe_runtime_rust::dom::keep::{Control, Edit, Field, Keep, Owner, keep, owner};

        let swap = super::body_of(&super::code(), "__ipeSwapPreservingFocus");
        for line in [
            "var usersValue = __ipeIsDirty(live) || __ipePlaceholderUncontrolled(placeholder);",
            "if (!isFocused && !usersValue) {",
            "if (!usersValue) __ipeWriteViewValue(placeholder, live);",
        ] {
            assert!(swap.contains(line), "client.js's swap must hold `{line}`");
        }
        let patch = super::body_of(&super::code(), "__ipeApplyPatches");
        assert!(
            patch.contains("var dirty = __ipeIsDirty(el);")
                && patch.contains("if (dirty && authority) continue;"),
            "client.js's attribute patch drops authority writes while the user owns the field"
        );
        for focused in [false, true] {
            for edit in [Edit::Unanswered, Edit::Answered] {
                for control in [Control::Controlled, Control::Uncontrolled] {
                    let dirty = edit == Edit::Unanswered;
                    let uncontrolled = control == Control::Uncontrolled;
                    let users_value = dirty || uncontrolled;
                    // `if (!isFocused && !usersValue)` rebuilds; a kept field
                    // writes the view's value `if (!usersValue)`.
                    let client = match (focused, users_value) {
                        (_, true) => Keep::Field(Field::Input, Owner::User),
                        (true, false) => Keep::Field(Field::Input, Owner::View),
                        (false, false) => Keep::Rebuild,
                    };
                    assert_eq!(
                        keep("input", focused, || edit, |_| control),
                        client,
                        "focused {focused}, {edit:?}, {control:?}"
                    );
                    assert_eq!(
                        owner(edit, Control::Controlled) == Owner::User,
                        dirty,
                        "an authority patch is dropped exactly while the edit is unanswered"
                    );
                }
            }
        }
    }
}
