//! Ipê TEA runtime core — Cmd/Sub + the Ipe.Console line-oriented loop.
//!
//! Cmd/Sub are generic over the message type M (NOT `any`): the intermediate
//! value `a` in `Cmd.perform` is erased inside a boxed M-producing future, but M
//! stays concrete. This file ships the types, the kernels, the keyed
//! subscription reconcile every TEA loop re-evaluates `Sub.every` tickers and
//! subscription sources through, the `SubManager` that also holds the active
//! terminal input handlers (`Tui.Sub.onKey` / `Cli.Sub.onLine`), and the Cli.tea
//! loop (stdin line -> active `onLine` handlers -> update -> view).

use super::*;
use std::future::Future;
use std::pin::Pin;

/// Ipê `Cmd msg`.
///
/// Perform carries the effect's body, which either starts the effect or turns
/// it into its failure message unstarted (the task's success/error type is
/// erased inside; M is concrete).
pub enum IpeCmd<M> {
    None,
    Batch(Vec<IpeCmd<M>>),
    Perform(Box<dyn PerformBody<M>>),
    /// pub/sub broadcast. The thunk receives the publishing session's sid (the
    /// origin), injected by the Web dispatch loop, and returns the subscriber
    /// count. Not generic over the payload type T — T is captured inside the
    /// thunk (the same erasure-free pattern as `Perform`'s boxed future).
    Publish(Box<dyn FnOnce(&str) -> i64 + Send>),
}

crate::stringify::show_row!("Cmd", Internals, [M] IpeCmd<M>, |_| "<Ipe.Cmd>".to_owned());

/// The future a started [`PerformBody`] resolves to its message.
///
/// Same cfg-split rationale as `IpeTask` (`core.rs`): wasm futures touch the
/// DOM and are `!Send`; the native bound backs `tokio::spawn`.
#[cfg(not(target_arch = "wasm32"))]
pub type PerformFuture<M> = Pin<Box<dyn Future<Output = M> + Send>>;
#[cfg(target_arch = "wasm32")]
pub type PerformFuture<M> = Pin<Box<dyn Future<Output = M>>>;

/// The effect inside [`IpeCmd::Perform`].
///
/// A runtime either starts it (`run`) or turns it into its failure message
/// without starting it (`refuse`); each body is consumed by exactly one.
#[cfg(not(target_arch = "wasm32"))]
pub trait PerformBody<M>: Send {
    /// Start the effect.
    fn run(self: Box<Self>) -> PerformFuture<M>;
    /// The Cmd's failure message for `refusal`, without starting the effect.
    fn refuse(self: Box<Self>, refusal: LimitRefusal) -> M;
}

/// The effect inside [`IpeCmd::Perform`] (single-threaded browser host).
///
/// A runtime either starts it (`run`) or turns it into its failure message
/// without starting it (`refuse`); each body is consumed by exactly one.
#[cfg(target_arch = "wasm32")]
pub trait PerformBody<M> {
    /// Start the effect.
    fn run(self: Box<Self>) -> PerformFuture<M>;
    /// The Cmd's failure message for `refusal`, without starting the effect.
    fn refuse(self: Box<Self>, refusal: LimitRefusal) -> M;
}

/// A `Cmd.perform` body: the task and the decoder its result goes through.
struct TaskPerform<E, A, F> {
    task: IpeTask<E, A>,
    to_msg: F,
}

#[cfg(not(target_arch = "wasm32"))]
impl<E, A, M, F> PerformBody<M> for TaskPerform<E, A, F>
where
    E: FromLimitExceeded + Send + 'static,
    A: Send + 'static,
    M: Send + 'static,
    F: FnOnce(IpeResult<E, A>) -> M + Send + 'static,
{
    fn run(self: Box<Self>) -> PerformFuture<M> {
        let Self { task, to_msg } = *self;
        Box::pin(async move { to_msg(task.await) })
    }

    fn refuse(self: Box<Self>, refusal: LimitRefusal) -> M {
        let Self { to_msg, .. } = *self;
        to_msg(IpeResult::Err(refusal.into_error::<E>()))
    }
}

#[cfg(target_arch = "wasm32")]
impl<E, A, M, F> PerformBody<M> for TaskPerform<E, A, F>
where
    E: FromLimitExceeded + 'static,
    A: 'static,
    M: 'static,
    F: FnOnce(IpeResult<E, A>) -> M + 'static,
{
    fn run(self: Box<Self>) -> PerformFuture<M> {
        let Self { task, to_msg } = *self;
        Box::pin(async move { to_msg(task.await) })
    }

    fn refuse(self: Box<Self>, refusal: LimitRefusal) -> M {
        let Self { to_msg, .. } = *self;
        to_msg(IpeResult::Err(refusal.into_error::<E>()))
    }
}

/// A body whose message goes through `f`, on both the run and the refusal arm.
struct Mapped<A, F> {
    inner: Box<dyn PerformBody<A>>,
    f: F,
}

#[cfg(not(target_arch = "wasm32"))]
impl<A, M> PerformBody<M> for Mapped<A, std::sync::Arc<dyn Fn(A) -> M + Send + Sync>>
where
    A: Send + 'static,
    M: Send + 'static,
{
    fn run(self: Box<Self>) -> PerformFuture<M> {
        let Self { inner, f } = *self;
        let fut = inner.run();
        Box::pin(async move { f(fut.await) })
    }

    fn refuse(self: Box<Self>, refusal: LimitRefusal) -> M {
        let Self { inner, f } = *self;
        f(inner.refuse(refusal))
    }
}

#[cfg(target_arch = "wasm32")]
impl<A, M> PerformBody<M> for Mapped<A, std::rc::Rc<dyn Fn(A) -> M>>
where
    A: 'static,
    M: 'static,
{
    fn run(self: Box<Self>) -> PerformFuture<M> {
        let Self { inner, f } = *self;
        let fut = inner.run();
        Box::pin(async move { f(fut.await) })
    }

    fn refuse(self: Box<Self>, refusal: LimitRefusal) -> M {
        let Self { inner, f } = *self;
        f(inner.refuse(refusal))
    }
}

/// A test body: `run` starts `start`, `refuse` yields `refused`.
#[cfg(all(test, not(target_arch = "wasm32")))]
struct TestPerform<S, M> {
    start: S,
    refused: M,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl<S, M> PerformBody<M> for TestPerform<S, M>
where
    S: FnOnce() -> PerformFuture<M> + Send + 'static,
    M: Send + 'static,
{
    fn run(self: Box<Self>) -> PerformFuture<M> {
        (self.start)()
    }

    fn refuse(self: Box<Self>, _refusal: LimitRefusal) -> M {
        self.refused
    }
}

/// A test `Perform` whose run arm calls `start` and whose refusal yields `refused`.
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn perform_for_test<S, M>(start: S, refused: M) -> IpeCmd<M>
where
    S: FnOnce() -> PerformFuture<M> + Send + 'static,
    M: Send + 'static,
{
    IpeCmd::Perform(Box::new(TestPerform { start, refused }))
}

/// The future a subscription source asks the loop to run.
#[cfg(not(target_arch = "wasm32"))]
pub type SourceBody = Pin<Box<dyn Future<Output = ()> + Send>>;

/// What a subscription source asks the loop to run, and for how long.
///
/// The loop starts the body itself, inside every scope it runs in, so a source
/// has no task of its own to pick a spawn for.
#[cfg(not(target_arch = "wasm32"))]
pub enum SourceTask {
    /// Runs while the source is requested; stopped on every re-evaluation.
    Tracked(SourceBody),
    /// Started once (the source dedups its own restarts); outlives
    /// re-evaluation and ends on its own.
    Detached(SourceBody),
    /// Nothing to run: the source acted synchronously or is already running.
    Idle,
}

/// A custom subscription event source.
///
/// Given an `emit` callback, it returns the [`SourceTask`] that pushes messages
/// into the loop. Keeps `IpeSub` decoupled from source-specific runtimes (e.g.
/// the WebSocket client builds one of these for `onMessage`).
#[cfg(not(target_arch = "wasm32"))]
pub type SubSpawn<M> =
    Box<dyn FnOnce(std::sync::Arc<dyn Fn(M) + Send + Sync>) -> SourceTask + Send>;
/// wasm: single-threaded, no tokio — a source registers its emit callback and
/// returns a teardown closure the scheduler runs on re-subscribe/unmount (the
/// wasm analogue of stopping a native tracked source). The M4 pub/sub broker
/// (`wasm::pubsub::sub_subscribe_topic`) is the first constructor of this
/// type on wasm; every source MUST return a real unregister thunk (never a
/// no-op) so the scheduler's teardown-then-respawn of sources on every
/// re-evaluation (mirroring native's `SubRuntime`) cannot accumulate duplicate
/// listeners.
#[cfg(target_arch = "wasm32")]
pub type SubSpawn<M> = Box<dyn FnOnce(std::rc::Rc<dyn Fn(M)>) -> Box<dyn FnOnce()>>;

/// A `Tui.Sub.onKey` handler over a key's flat `(kind, value)` pair.
///
/// The emitter builds the `KeyEvent` record inside it. `Send` so the terminal
/// loop's future stays `Send`; called only on the loop's own task, so no `Sync`
/// is needed.
#[cfg(not(target_arch = "wasm32"))]
pub type KeyHandler<M> = Box<dyn Fn(String, String) -> M + Send>;
/// A `Cli.Sub.onLine` handler over one stdin line.
#[cfg(not(target_arch = "wasm32"))]
pub type LineHandler<M> = Box<dyn Fn(String) -> M + Send>;

/// Ipê `Sub msg`.
pub enum IpeSub<M> {
    None,
    Batch(Vec<IpeSub<M>>),
    Every {
        ms: i64,
        msg: M,
    },
    Source(SubSpawn<M>),
    /// `Tui.Sub.onKey`, read by the Tui loop.
    ///
    /// The loop hands each key to every active key handler. Native-only: a
    /// terminal never runs in a browser.
    #[cfg(not(target_arch = "wasm32"))]
    OnKey(KeyHandler<M>),
    /// `Cli.Sub.onLine`, read by the Cli loop.
    ///
    /// The loop hands each stdin line to every active line handler.
    #[cfg(not(target_arch = "wasm32"))]
    OnLine(LineHandler<M>),
}

crate::stringify::show_row!("Sub", Internals, [M] IpeSub<M>, |_| "<Ipe.Sub>".to_owned());

// ─── Cmd kernels ──────────────────────────────────────────────────────────

pub fn cmd_none<M>() -> IpeCmd<M> {
    IpeCmd::None
}
pub fn cmd_batch<M>(list: Vec<IpeCmd<M>>) -> IpeCmd<M> {
    IpeCmd::Batch(list)
}

/// Cmd.perform : Task err a -> (Result err a -> msg) -> Cmd msg.
/// Composes the task and the toMsg decoder (which receives the IpeResult) into a
/// single body the run loop starts, or refuses unstarted with an `Err` of kind
/// `LimitExceeded` through the same decoder.
#[cfg(not(target_arch = "wasm32"))]
pub fn cmd_perform<E, A, M, F>(task: IpeTask<E, A>, to_msg: F) -> IpeCmd<M>
where
    E: FromLimitExceeded + Send + 'static,
    A: Send + 'static,
    M: Send + 'static,
    F: FnOnce(IpeResult<E, A>) -> M + Send + 'static,
{
    IpeCmd::Perform(Box::new(TaskPerform { task, to_msg }))
}

/// wasm: same composition, minus the `Send` bounds (single-threaded browser
/// event loop; the started body is driven by `spawn_local`).
#[cfg(target_arch = "wasm32")]
pub fn cmd_perform<E, A, M, F>(task: IpeTask<E, A>, to_msg: F) -> IpeCmd<M>
where
    E: FromLimitExceeded + 'static,
    A: 'static,
    M: 'static,
    F: FnOnce(IpeResult<E, A>) -> M + 'static,
{
    IpeCmd::Perform(Box::new(TaskPerform { task, to_msg }))
}

/// Cmd.map : (a -> msg) -> Cmd a -> Cmd msg — retag every message a command
/// would produce. Rebuilds the command tree, composing `f` over each leaf's
/// payload: `Perform`'s produced value (started or refused) is fed through `f`; `Batch` maps its
/// children; `None` passes through. `Publish` carries no `M`-typed payload (its
/// thunk yields the subscriber count `i64`; `M` is phantom there), so it is
/// re-tagged by identity — the one leaf where `f` is not applied.
///
/// `f` is shared (`Arc`) because a `Batch` fans it across children and a
/// `Perform` body captures it to run later; the composition stays lazy — no
/// message is produced until the run loop starts or refuses the body.
#[cfg(not(target_arch = "wasm32"))]
pub fn cmd_map<A, M, F>(cmd: IpeCmd<A>, f: F) -> IpeCmd<M>
where
    A: Send + 'static,
    M: Send + 'static,
    F: Fn(A) -> M + Send + Sync + 'static,
{
    cmd_map_arc(cmd, std::sync::Arc::new(f))
}

#[cfg(not(target_arch = "wasm32"))]
fn cmd_map_arc<A, M>(cmd: IpeCmd<A>, f: std::sync::Arc<dyn Fn(A) -> M + Send + Sync>) -> IpeCmd<M>
where
    A: Send + 'static,
    M: Send + 'static,
{
    match cmd {
        IpeCmd::None => IpeCmd::None,
        IpeCmd::Batch(items) => IpeCmd::Batch(
            items
                .into_iter()
                .map(|c| cmd_map_arc(c, f.clone()))
                .collect(),
        ),
        IpeCmd::Perform(inner) => IpeCmd::Perform(Box::new(Mapped { inner, f })),
        IpeCmd::Publish(thunk) => IpeCmd::Publish(thunk),
    }
}

/// wasm: same tree rebuild, `Rc`-shared `f`, no `Send`/`Sync` bounds
/// (single-threaded browser event loop). `Publish` re-tags by identity, as on
/// native.
#[cfg(target_arch = "wasm32")]
pub fn cmd_map<A, M, F>(cmd: IpeCmd<A>, f: F) -> IpeCmd<M>
where
    A: 'static,
    M: 'static,
    F: Fn(A) -> M + 'static,
{
    cmd_map_rc(cmd, std::rc::Rc::new(f))
}

#[cfg(target_arch = "wasm32")]
fn cmd_map_rc<A, M>(cmd: IpeCmd<A>, f: std::rc::Rc<dyn Fn(A) -> M>) -> IpeCmd<M>
where
    A: 'static,
    M: 'static,
{
    match cmd {
        IpeCmd::None => IpeCmd::None,
        IpeCmd::Batch(items) => IpeCmd::Batch(
            items
                .into_iter()
                .map(|c| cmd_map_rc(c, f.clone()))
                .collect(),
        ),
        IpeCmd::Perform(inner) => IpeCmd::Perform(Box::new(Mapped { inner, f })),
        IpeCmd::Publish(thunk) => IpeCmd::Publish(thunk),
    }
}

// ─── Sub kernels ──────────────────────────────────────────────────────────

pub fn sub_none<M>() -> IpeSub<M> {
    IpeSub::None
}
pub fn sub_batch<M>(list: Vec<IpeSub<M>>) -> IpeSub<M> {
    IpeSub::Batch(list)
}

/// Sub.every : Int -> msg -> Sub msg — dispatch `msg` every `ms` milliseconds.
pub fn sub_every<M>(ms: i64, msg: M) -> IpeSub<M> {
    IpeSub::Every { ms, msg }
}

/// `Tui.Sub.onKey : (KeyEvent -> msg) -> Sub msg` — subscribe to terminal keys.
///
/// `on_key` receives the key's `(kind, value)`; the emitter wraps the user's
/// `KeyEvent -> msg` handler so the record is built there.
#[cfg(not(target_arch = "wasm32"))]
pub fn tui_sub_on_key<M, F>(on_key: F) -> IpeSub<M>
where
    F: Fn(String, String) -> M + Send + 'static,
{
    IpeSub::OnKey(Box::new(on_key))
}

/// `Cli.Sub.onLine : (String -> msg) -> Sub msg` — subscribe to stdin lines.
#[cfg(not(target_arch = "wasm32"))]
pub fn cli_sub_on_line<M, F>(on_line: F) -> IpeSub<M>
where
    F: Fn(String) -> M + Send + 'static,
{
    IpeSub::OnLine(Box::new(on_line))
}

/// Time.every : Int -> msg -> Sub msg — alias of `Sub.every` (matches
/// `Time_every`, which delegates to `Sub_every`). The `Time_every` kernel name
/// lowers to this.
pub fn time_every<M>(ms: i64, msg: M) -> IpeSub<M> {
    sub_every(ms, msg)
}

/// Sub.map : (a -> msg) -> Sub a -> Sub msg — retag every message a
/// subscription would deliver. Rebuilds the subscription tree: `Every`'s stored
/// `msg` is retagged eagerly (`f msg`); `Batch` maps its children; `None`
/// passes through; a `Source` is rewrapped so the emit callback it receives
/// first pushes each `a` through `f` before handing the resulting `msg` to the
/// scheduler's real emit — the source stays oblivious to the retagging and its
/// teardown handle is preserved unchanged. A terminal input handler is composed
/// with `f`, so each key / line it maps yields the retagged message.
#[cfg(not(target_arch = "wasm32"))]
pub fn sub_map<A, M, F>(sub: IpeSub<A>, f: F) -> IpeSub<M>
where
    A: Send + 'static,
    M: Send + 'static,
    F: Fn(A) -> M + Send + Sync + 'static,
{
    sub_map_arc(sub, std::sync::Arc::new(f))
}

#[cfg(not(target_arch = "wasm32"))]
fn sub_map_arc<A, M>(sub: IpeSub<A>, f: std::sync::Arc<dyn Fn(A) -> M + Send + Sync>) -> IpeSub<M>
where
    A: Send + 'static,
    M: Send + 'static,
{
    match sub {
        IpeSub::None => IpeSub::None,
        IpeSub::Batch(items) => IpeSub::Batch(
            items
                .into_iter()
                .map(|s| sub_map_arc(s, f.clone()))
                .collect(),
        ),
        IpeSub::Every { ms, msg } => IpeSub::Every { ms, msg: f(msg) },
        IpeSub::Source(spawn) => IpeSub::Source(Box::new(
            move |emit_outer: std::sync::Arc<dyn Fn(M) + Send + Sync>| {
                let emit_inner: std::sync::Arc<dyn Fn(A) + Send + Sync> =
                    std::sync::Arc::new(move |a| emit_outer(f(a)));
                spawn(emit_inner)
            },
        )),
        IpeSub::OnKey(on_key) => IpeSub::OnKey(Box::new(move |kind: String, value: String| {
            f(on_key(kind, value))
        })),
        IpeSub::OnLine(on_line) => IpeSub::OnLine(Box::new(move |line: String| f(on_line(line)))),
    }
}

/// wasm: same tree rebuild, `Rc`-shared `f`, no `Send`/`Sync` bounds. The
/// `Source` rewrap preserves the source's teardown thunk unchanged.
#[cfg(target_arch = "wasm32")]
pub fn sub_map<A, M, F>(sub: IpeSub<A>, f: F) -> IpeSub<M>
where
    A: 'static,
    M: 'static,
    F: Fn(A) -> M + 'static,
{
    sub_map_rc(sub, std::rc::Rc::new(f))
}

#[cfg(target_arch = "wasm32")]
fn sub_map_rc<A, M>(sub: IpeSub<A>, f: std::rc::Rc<dyn Fn(A) -> M>) -> IpeSub<M>
where
    A: 'static,
    M: 'static,
{
    match sub {
        IpeSub::None => IpeSub::None,
        IpeSub::Batch(items) => IpeSub::Batch(
            items
                .into_iter()
                .map(|s| sub_map_rc(s, f.clone()))
                .collect(),
        ),
        IpeSub::Every { ms, msg } => IpeSub::Every { ms, msg: f(msg) },
        IpeSub::Source(spawn) => {
            IpeSub::Source(Box::new(move |emit_outer: std::rc::Rc<dyn Fn(M)>| {
                let emit_inner: std::rc::Rc<dyn Fn(A)> =
                    std::rc::Rc::new(move |a| emit_outer(f(a)));
                spawn(emit_inner)
            }))
        }
    }
}

// `Ipe.Http.Stream.chunks` → `Sub_subscribeStream` lives in `http_stream.rs`
// now (alongside the stream registry it drains + the bridged `ChunkEvent` enum).
// It returns a `IpeSub::Source` driven by this module's `SubRuntime`.

// ─── Subscription reconciliation (shared by every TEA loop) ─────────────────

/// A `Sub.every` period in milliseconds, always positive.
///
/// The key a running timer persists under while its interval stays requested.
#[cfg(any(
    all(feature = "tokio", not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "wasm-client")
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct EveryInterval(std::num::NonZeroU64);

#[cfg(any(
    all(feature = "tokio", not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "wasm-client")
))]
impl EveryInterval {
    /// The period of `Sub.every ms`, or `None` for a non-positive `ms` that never fires.
    pub(crate) fn from_millis(ms: i64) -> Option<Self> {
        u64::try_from(ms)
            .ok()
            .and_then(std::num::NonZeroU64::new)
            .map(Self)
    }

    /// The period in milliseconds.
    pub(crate) const fn millis(self) -> u64 {
        self.0.get()
    }

    /// The period as a browser timer delay, saturated at the largest one browsers honour.
    ///
    /// `setInterval` treats a delay past `i32::MAX` milliseconds as 1 ms, so an
    /// unsaturated long period would fire continuously.
    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn browser_delay_ms(self) -> u32 {
        use crate::narrow::BROWSER_TIMER_MAX_MS;
        u32::try_from(self.millis()).map_or(BROWSER_TIMER_MAX_MS, |ms| ms.min(BROWSER_TIMER_MAX_MS))
    }
}

/// The `Sub.every` messages requested per interval, in subscription order.
#[cfg(any(
    all(feature = "tokio", not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub(crate) type EveryPlan<M> = std::collections::BTreeMap<EveryInterval, Vec<M>>;

/// One evaluation of `subscriptions(model)`, flattened.
///
/// `Sub.every` messages are grouped by interval, so one timer per interval
/// delivers every message requested at that period.
#[cfg(any(
    all(feature = "tokio", not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub(crate) struct SubPlan<M> {
    pub(crate) every: EveryPlan<M>,
    pub(crate) sources: Vec<SubSpawn<M>>,
    #[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
    pub(crate) key_handlers: Vec<KeyHandler<M>>,
    #[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
    pub(crate) line_handlers: Vec<LineHandler<M>>,
}

#[cfg(any(
    all(feature = "tokio", not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "wasm-client")
))]
impl<M> SubPlan<M> {
    /// Flatten a `Sub` tree into the subscriptions it requests.
    pub(crate) fn of(sub: IpeSub<M>) -> Self {
        let mut plan = Self {
            every: EveryPlan::new(),
            sources: Vec::new(),
            #[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
            key_handlers: Vec::new(),
            #[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
            line_handlers: Vec::new(),
        };
        plan.add(sub);
        plan
    }

    fn add(&mut self, sub: IpeSub<M>) {
        match sub {
            IpeSub::None => {}
            IpeSub::Batch(items) => {
                for item in items {
                    self.add(item);
                }
            }
            IpeSub::Every { ms, msg } => {
                // A non-positive interval never fires (no busy loop).
                if let Some(interval) = EveryInterval::from_millis(ms) {
                    self.every.entry(interval).or_default().push(msg);
                }
            }
            IpeSub::Source(spawn) => self.sources.push(spawn),
            #[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
            IpeSub::OnKey(on_key) => self.key_handlers.push(on_key),
            #[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
            IpeSub::OnLine(on_line) => self.line_handlers.push(on_line),
            // Terminal input exists only in a terminal app, so a loop built
            // without one has no input to hand these handlers.
            #[cfg(all(not(target_arch = "wasm32"), not(feature = "tui")))]
            IpeSub::OnKey(_) | IpeSub::OnLine(_) => {}
        }
    }
}

/// A running `Sub.every` timer whose delivered messages can be swapped in place.
#[cfg(any(
    all(feature = "tokio", not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub(crate) trait EveryTimer<M> {
    /// Replace the messages each later tick delivers, keeping the timer's phase.
    fn retarget(&self, msgs: Vec<M>);
}

/// The running `Sub.every` timers, one per requested interval.
///
/// Dropping a timer stops it. [`EveryTimers::reconcile`] is the one rule every
/// TEA loop re-evaluates subscriptions through: a still-requested interval keeps
/// its timer and phase and only swaps the messages it delivers, a newly
/// requested one starts, and one no longer requested stops. Re-evaluating
/// faster than an interval therefore never starves it.
#[cfg(any(
    all(feature = "tokio", not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "wasm-client")
))]
pub(crate) struct EveryTimers<T> {
    running: std::collections::BTreeMap<EveryInterval, T>,
}

#[cfg(any(
    all(feature = "tokio", not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "wasm-client")
))]
impl<T> Default for EveryTimers<T> {
    fn default() -> Self {
        Self {
            running: std::collections::BTreeMap::new(),
        }
    }
}

#[cfg(any(
    all(feature = "tokio", not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "wasm-client")
))]
impl<T> EveryTimers<T> {
    /// Bring the running timers in line with `wanted`, starting new intervals through `start`.
    pub(crate) fn reconcile<M>(
        &mut self,
        wanted: EveryPlan<M>,
        mut start: impl FnMut(EveryInterval, Vec<M>) -> T,
    ) where
        T: EveryTimer<M>,
    {
        self.running
            .retain(|interval, _| wanted.contains_key(interval));
        for (interval, msgs) in wanted {
            match self.running.entry(interval) {
                std::collections::btree_map::Entry::Occupied(timer) => {
                    timer.get().retarget(msgs);
                }
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(start(interval, msgs));
                }
            }
        }
    }

    /// The number of running timers.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn len(&self) -> usize {
        self.running.len()
    }
}

/// Where a native TEA loop's subscriptions deliver their messages.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
pub(crate) trait SubSink<M>: Clone + Send + Sync + 'static {
    /// Deliver one timer message, resolving to `false` once the loop is gone.
    fn deliver(&self, msg: M) -> impl Future<Output = bool> + Send;
    /// Deliver one subscription-source message without waiting.
    fn emit(&self, msg: M);
}

/// A subscription source the loop has started.
///
/// Every requested source is kept, so [`SubRuntime::live`] counts it whether or
/// not the loop owns its task.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
pub(crate) enum RunningSource {
    /// A tracked body, stopped when this is dropped.
    Tracked { _task: crate::task::AbortOnDrop },
    /// A detached body or an idle source: nothing for the loop to stop.
    Untracked,
}

/// The work a subscription source's task does.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
const SOURCE_ROLE: &str = "subscription source";

/// Start a loop-owned task that `ends` answers for.
///
/// Its trip or panic, or a refused start, is delivered to the owner of `ends`.
/// Dropping the returned guard stops it; `None` when the start was refused.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
fn start_answered<F>(
    role: &'static str,
    body: F,
    ends: &crate::threads::TripSink,
) -> Option<crate::task::AbortOnDrop>
where
    F: Future<Output = ()> + Send + 'static,
{
    match crate::threads::spawn_task(role, crate::threads::TaskScope::Caller, body) {
        Ok(started) => {
            let stop = crate::task::AbortOnDrop::new(started.abort_handle());
            started.detach(crate::threads::Detached::IpeOwned(ends.clone()));
            Some(stop)
        }
        Err(refused) => {
            ends.end(crate::threads::OwnerEnd::Refused(refused));
            None
        }
    }
}

/// Start `task` inside every scope the caller runs in.
///
/// The body runs Ipê code, so its trip or panic, or a refused start, is
/// delivered to the owner of `ends`, which ends its loop with the typed error.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
#[must_use]
pub(crate) fn start_source(task: SourceTask, ends: &crate::threads::TripSink) -> RunningSource {
    let (body, tracked) = match task {
        SourceTask::Tracked(body) => (body, true),
        SourceTask::Detached(body) => (body, false),
        SourceTask::Idle => return RunningSource::Untracked,
    };
    match start_answered(SOURCE_ROLE, body, ends) {
        Some(stop) if tracked => RunningSource::Tracked { _task: stop },
        Some(stop) => {
            stop.defuse();
            RunningSource::Untracked
        }
        None => RunningSource::Untracked,
    }
}

/// The messages a native timer delivers per tick, shared with its task.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
type TickMsgs<M> = std::sync::Arc<std::sync::Mutex<Vec<M>>>;

/// A native `Sub.every` ticker task, stopped when this is dropped.
///
/// `None` when its start was refused; the refusal ended the loop.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
struct NativeEvery<M> {
    msgs: TickMsgs<M>,
    _task: Option<crate::task::AbortOnDrop>,
}

#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
impl<M> EveryTimer<M> for NativeEvery<M> {
    fn retarget(&self, msgs: Vec<M>) {
        *self
            .msgs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = msgs;
    }
}

/// The running subscriptions of one native TEA loop.
///
/// Timers persist across re-evaluation through [`EveryTimers`]. A subscription
/// source has no identity to match a re-evaluated one against, so every
/// re-evaluation stops the running tracked sources and starts the requested
/// ones; a detached source body outlives it. Dropping the runtime stops every
/// timer and tracked source.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
pub(crate) struct SubRuntime<M, S> {
    sink: S,
    ends: crate::threads::TripSink,
    every: EveryTimers<NativeEvery<M>>,
    sources: Vec<RunningSource>,
}

#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
impl<M: Clone + Send + 'static, S: SubSink<M>> SubRuntime<M, S> {
    /// A runtime with nothing subscribed, delivering into `sink`.
    ///
    /// A source's trip or panic, or a refused start, is delivered to the
    /// owner of `ends`.
    pub(crate) fn new(sink: S, ends: crate::threads::TripSink) -> Self {
        Self {
            sink,
            ends,
            every: EveryTimers::default(),
            sources: Vec::new(),
        }
    }

    /// Re-evaluate the loop's subscriptions against a fresh `subscriptions(model)`.
    pub(crate) fn reconcile(&mut self, sub: IpeSub<M>) {
        let SubPlan { every, sources, .. } = SubPlan::of(sub);
        self.apply(every, sources);
    }

    /// Re-evaluate against the timers and sources of an already flattened plan.
    pub(crate) fn apply(&mut self, every: EveryPlan<M>, sources: Vec<SubSpawn<M>>) {
        let sink = &self.sink;
        let ends = &self.ends;
        self.every.reconcile(every, |interval, msgs| {
            let msgs: TickMsgs<M> = std::sync::Arc::new(std::sync::Mutex::new(msgs));
            let tick_msgs = std::sync::Arc::clone(&msgs);
            let sink = sink.clone();
            let period = std::time::Duration::from_millis(interval.millis());
            // First tick one period after the interval is first requested.
            let ticker = async move {
                loop {
                    tokio::time::sleep(period).await;
                    let batch = tick_msgs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    for msg in batch {
                        if !sink.deliver(msg).await {
                            return;
                        }
                    }
                }
            };
            let task = start_answered("Sub.every timer", ticker, ends);
            NativeEvery { msgs, _task: task }
        });
        self.sources.clear();
        for spawn in sources {
            let sink = self.sink.clone();
            let emit: std::sync::Arc<dyn Fn(M) + Send + Sync> =
                std::sync::Arc::new(move |msg| sink.emit(msg));
            self.sources.push(start_source(spawn(emit), &self.ends));
        }
    }

    /// The number of running timers and requested sources, each of which can
    /// still deliver.
    pub(crate) fn live(&self) -> usize {
        self.every.len().saturating_add(self.sources.len())
    }
}

// ─── TEA event loop plumbing (Sub.every tickers + Cmd firing) ───────────────

/// Internal loop event: a raw stdin line (Cli), a decoded key as (kind, value)
/// (Tui — Strings keep this free of the feature-gated TuiKey type), a ticker or
/// subscription Msg, a resolved `Cmd.perform`/`Task.attempt` result, or EOF.
/// Shared by `console_app` and `tui_app` so both reuse `SubManager` (Tick) +
/// `cli_run_cmd`.
///
/// `PerformDone` and `Msg` carry the same payload but are kept distinct so the
/// Cli loop can tell a one-shot effect's result apart from an unbounded ticker
/// or subscription emission: only `PerformDone` counts toward the outstanding
/// one-shot effects that must be delivered before EOF may terminate the loop. A
/// ticker `Msg` can arrive forever and so must never keep the loop alive.
///
/// Terminal-loop-only: both drivers that consume it (`console_app`, `tui_app`)
/// are `feature = "tui"`-gated, so a tui-less `tokio` build (web/server) drops
/// the shared TEA event plumbing rather than carrying it as dead code.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) enum CliEvent<M> {
    /// A stdin line and how it ended, holding its share of the reader's
    /// [`InputBudget`].
    Line(String, crate::tui::InputEnd, InputPermit),
    /// A stdin line the reader dropped (past [`MAX_LINE_BYTES`]) and how it
    /// ended: never delivered, but its echo moved the cursor like any line's.
    LineClosed(crate::tui::InputEnd, InputPermit),
    // Constructed only by the `tui` raw-key reader; console_app matches it
    // defensively (keys are ignored under Cli).
    Key(String, String, InputPermit),
    /// The terminal interrupt (Ctrl-C) read as a key in raw mode, where the OS
    /// no longer turns it into a signal; it ends the program with
    /// [`ProcessStatus::INTERRUPTED`](crate::system::ProcessStatus::INTERRUPTED). Constructed only by the `tui` raw-key reader.
    Interrupt,
    /// A task asks the loop that owns stdin for a line (`Io.readLine`,
    /// `Io.readSecret`). Sent to the Tui loop; the Cli loop's reader thread
    /// serves requests itself.
    Request(crate::io::LineRequest),
    Msg(M),
    PerformDone(M),
    Eof,
    /// A task the loop started tripped, panicked or could not start: the
    /// loop ends with its typed error.
    Ended(crate::threads::OwnerEnd),
}

/// The loop's next event, the first end its tasks delivered taking precedence.
///
/// `None` once every sender is gone.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) async fn next_cli_event<M>(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<CliEvent<M>>,
    ends: &crate::threads::TripOwner,
) -> Option<CliEvent<M>> {
    tokio::select! {
        biased;
        end = ends.ended() => Some(CliEvent::Ended(end)),
        ev = rx.recv() => ev,
    }
}

/// The most terminal input events the loop may hold queued but not yet taken.
///
/// Past it the blocking reader waits (backpressure), so a flood of piped stdin
/// or held-down keys can never outrun the loop into an unbounded queue.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) const MAX_QUEUED_INPUT: usize = 256;

/// The longest stdin line the Cli loop delivers, in bytes without its terminator.
///
/// A longer line is dropped whole (never truncated: a prefix of a line can mean
/// something different from the line), and at most this many bytes of it are
/// ever buffered.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) const MAX_LINE_BYTES: usize = 64 * 1024;

/// The shared count of queued input events behind an [`InputBudget`].
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
type QueuedInput = std::sync::Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>;

/// A ceiling on the terminal input events queued for the loop.
///
/// The blocking reader takes one [`InputPermit`] per event before queuing it and
/// waits while `capacity` are outstanding; the loop returns a permit by dropping
/// it when it takes the event.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) struct InputBudget {
    queued: QueuedInput,
    capacity: usize,
}

/// One queued input event's share of an [`InputBudget`], returned on drop.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) struct InputPermit {
    queued: QueuedInput,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
impl InputBudget {
    /// A budget of `capacity` queued events (at least one).
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            queued: std::sync::Arc::new((std::sync::Mutex::new(0), std::sync::Condvar::new())),
            capacity: capacity.max(1),
        }
    }

    /// Wait until one more event may be queued, or `None` once `closed` reports the loop gone.
    ///
    /// `closed` is polled while waiting, so a reader parked on a full budget
    /// still exits after the loop drops its receiver.
    pub(crate) fn acquire(&self, closed: impl Fn() -> bool) -> Option<InputPermit> {
        let (lock, ready) = &*self.queued;
        let mut queued = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *queued >= self.capacity {
            if closed() {
                return None;
            }
            let (guard, _timeout) = ready
                .wait_timeout(queued, std::time::Duration::from_millis(50))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            queued = guard;
        }
        *queued = queued.saturating_add(1);
        Some(InputPermit {
            queued: std::sync::Arc::clone(&self.queued),
        })
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
impl Drop for InputPermit {
    fn drop(&mut self) {
        let (lock, ready) = &*self.queued;
        let mut queued = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *queued = queued.saturating_sub(1);
        ready.notify_one();
    }
}

/// One stdin line read under [`MAX_LINE_BYTES`].
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BoundedLine {
    /// A complete line within the ceiling, its `\n` / `\r\n` terminator
    /// removed, and how it ended.
    Line(String, crate::tui::InputEnd),
    /// A line past the ceiling, consumed through its terminator and dropped,
    /// and how it ended.
    TooLong(crate::tui::InputEnd),
    /// A line within the ceiling that is not UTF-8, and how it ended.
    NotUtf8(crate::tui::InputEnd),
}

/// A line [`pump_stdin_lines`] read, before it takes its budget permit.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
enum ReadLine {
    /// A line the loop delivers to the line handlers.
    Deliver(String, crate::tui::InputEnd),
    /// A line the reader dropped: never delivered, but echoed like any line.
    Dropped(crate::tui::InputEnd),
}

/// The line requests the Cli stdin reader serves between lines.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) struct StdinRequests {
    rx: std::sync::mpsc::Receiver<crate::io::LineRequest>,
    /// Readable once a request is queued, so a reader waiting on stdin wakes.
    #[cfg(unix)]
    wake: std::os::unix::net::UnixStream,
}

/// Makes the calling loop the owner of stdin, handing its reader the requests.
#[cfg(all(unix, feature = "tui"))]
fn claim_line_requests() -> Result<StdinRequests, crate::IpeError> {
    use std::io::Write;
    let (tx, rx) = std::sync::mpsc::channel();
    let pair = std::os::unix::net::UnixStream::pair().and_then(|(wake, waker)| {
        wake.set_nonblocking(true)?;
        waker.set_nonblocking(true)?;
        Ok((wake, waker))
    });
    let (wake, waker) = pair.map_err(|e| {
        crate::IpeError::from_io_kind(
            e.kind(),
            format!("the stdin reader could not start: {}", e.kind()),
        )
    })?;
    crate::io::claim_stdin(move |request| {
        if tx.send(request).is_ok() {
            // A full buffer already holds a wake the reader has not taken.
            let _ = (&waker).write(&[1]);
        }
    })?;
    Ok(StdinRequests { rx, wake })
}

/// Makes the calling loop the owner of stdin, handing its reader the requests.
///
/// With no way to wake a blocked read, a request takes the next line, and a
/// terminal, whose echo cannot be turned off here, refuses a hidden read.
#[cfg(all(not(unix), not(target_arch = "wasm32"), feature = "tui"))]
fn claim_line_requests() -> Result<StdinRequests, crate::IpeError> {
    let (tx, rx) = std::sync::mpsc::channel();
    crate::io::claim_stdin(move |request| {
        #[cfg(feature = "secret")]
        if let crate::io::LineRequest::Hidden { .. } = request {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() {
                request.answer_ended(Err(crate::io::LineRefusal::EchoUnavailable));
                return;
            }
        }
        // A failed send drops the request, and the asking read refuses.
        let _ = tx.send(request);
    })?;
    Ok(StdinRequests { rx })
}

/// `inner`, counting the bytes it holds buffered: bytes a wait on the
/// descriptor cannot see.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
struct Lookahead<'r, R> {
    inner: &'r mut R,
    buffered: usize,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
impl<R: std::io::BufRead> std::io::Read for Lookahead<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let read = std::io::Read::read(&mut std::io::BufRead::fill_buf(self)?, out)?;
        std::io::BufRead::consume(self, read);
        Ok(read)
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
impl<R: std::io::BufRead> std::io::BufRead for Lookahead<'_, R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        let available = self.inner.fill_buf()?;
        self.buffered = available.len();
        Ok(available)
    }

    fn consume(&mut self, amount: usize) {
        self.buffered = self.buffered.saturating_sub(amount);
        self.inner.consume(amount);
    }
}

/// What ended a reader's wait.
#[cfg(all(unix, feature = "tui"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Waited {
    Input,
    Request,
}

/// Waits until stdin is readable or a request is queued.
///
/// A failed wait reports input, so the read that follows surfaces the fault.
#[cfg(all(unix, feature = "tui"))]
fn wait_for_input(wake: &std::os::unix::net::UnixStream) -> Waited {
    use rustix::event::{PollFd, PollFlags, poll};
    let stdin = std::io::stdin();
    loop {
        let mut fds = [
            PollFd::new(&stdin, PollFlags::IN),
            PollFd::new(wake, PollFlags::IN),
        ];
        match poll(&mut fds, None) {
            Ok(_) => {
                break if fds.get(1).is_some_and(|fd| !fd.revents().is_empty()) {
                    drain_wake(wake)
                } else {
                    Waited::Input
                };
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => break Waited::Input,
        }
    }
}

/// Empties the wake stream. A closed one reports input, never a spin.
#[cfg(all(unix, feature = "tui"))]
fn drain_wake(mut wake: &std::os::unix::net::UnixStream) -> Waited {
    let mut sink = [0_u8; 64];
    loop {
        match std::io::Read::read(&mut wake, &mut sink) {
            Ok(0) => return Waited::Input,
            Ok(_) => {}
            Err(_) => return Waited::Request,
        }
    }
}

/// Reports to the loop a line it must not see, so it knows the cursor moved.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
fn report_closed_line<M>(
    end: crate::tui::InputEnd,
    budget: &InputBudget,
    line_tx: &tokio::sync::mpsc::UnboundedSender<CliEvent<M>>,
) {
    if let Some(permit) = budget.acquire(|| line_tx.is_closed()) {
        // A loop that is gone has no cursor state left to update.
        let _ = line_tx.send(CliEvent::LineClosed(end, permit));
    }
}

/// Reads the line one request asks for; it reaches the asker alone.
#[cfg(all(unix, feature = "tui"))]
fn serve_request<R: std::io::BufRead, M>(
    request: crate::io::LineRequest,
    reader: &mut R,
    budget: &InputBudget,
    line_tx: &tokio::sync::mpsc::UnboundedSender<CliEvent<M>>,
) {
    use crate::io::{LINE_CAP_BYTES, LineRefusal, LineRequest};
    match request {
        LineRequest::Shown(reply) => {
            let cap = usize::try_from(LINE_CAP_BYTES).unwrap_or(MAX_LINE_BYTES);
            let (read, end) = match read_bounded_line(reader, cap) {
                Ok(Some(BoundedLine::Line(line, end))) => (Ok(line), Some(end)),
                Ok(Some(BoundedLine::TooLong(end))) => (
                    Err(LineRefusal::TooLong {
                        cap: LINE_CAP_BYTES,
                    }),
                    Some(end),
                ),
                Ok(Some(BoundedLine::NotUtf8(end))) => (Err(LineRefusal::NotUtf8), Some(end)),
                Ok(None) => (Ok(String::new()), None),
                Err(e) => (Err(LineRefusal::Io(e.kind())), None),
            };
            // Reported before the reply, so the loop hears of the line before
            // it hears the asking task's result.
            if let Some(end) = end {
                report_closed_line(end, budget, line_tx);
            }
            let _ = reply.send(read);
        }
        #[cfg(feature = "secret")]
        LineRequest::Hidden { prompt, reply } => {
            let (read, ended_line) = crate::io::read_hidden_stdin(reader, &prompt);
            if ended_line {
                report_closed_line(crate::tui::InputEnd::Newline, budget, line_tx);
            }
            let _ = reply.send(read);
        }
    }
}

/// Answers a pending request with a line already read.
#[cfg(all(not(unix), not(target_arch = "wasm32"), feature = "tui"))]
fn answer_with(request: crate::io::LineRequest, read: Result<String, crate::io::LineRefusal>) {
    use crate::io::LineRequest;
    match request {
        LineRequest::Shown(reply) => {
            let _ = reply.send(read);
        }
        #[cfg(feature = "secret")]
        LineRequest::Hidden { reply, .. } => {
            let _ = reply.send(read.map(crate::secret::secret_from_string));
        }
    }
}

/// Read `reader`'s lines into `line_tx` until input ends, then send `Eof`.
///
/// Every line read is reported, so the loop knows when an echoed Enter ended
/// the open prompt line: a line within the ceiling as [`CliEvent::Line`], and a
/// dropped one (over-long, or the non-UTF-8 line that ends input) or one read
/// for a request as [`CliEvent::LineClosed`]. End of input or a read error ends
/// input with no line. Once the loop is gone nothing more is sent, and only
/// `requests` are still served.
///
/// Returns how input ended, which answers any later request.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) fn pump_stdin_lines<R: std::io::BufRead, M>(
    reader: &mut R,
    max_bytes: usize,
    budget: &InputBudget,
    line_tx: &tokio::sync::mpsc::UnboundedSender<CliEvent<M>>,
    requests: Option<&StdinRequests>,
) -> Result<(), crate::io::LineRefusal> {
    use crate::io::LineRefusal;
    let mut reader = Lookahead {
        inner: reader,
        buffered: 0,
    };
    let ended = loop {
        #[cfg(unix)]
        if let Some(requests) = requests
            && let Ok(request) = requests.rx.try_recv()
        {
            serve_request(request, &mut reader, budget, line_tx);
            continue;
        }
        // A requested read that could not drain its line left stdin inside it.
        if requests.is_some() && crate::io::stdin_desynced() {
            break Err(LineRefusal::Desynced);
        }
        #[cfg(unix)]
        if let Some(requests) = requests
            && reader.buffered == 0
            && wait_for_input(&requests.wake) == Waited::Request
        {
            continue;
        }
        // Without a wake, a request takes whichever line is read next, so the
        // read admits the longer line a request may ask for.
        #[cfg(not(unix))]
        let cap = requests.map_or(max_bytes, |_| {
            usize::try_from(crate::io::LINE_CAP_BYTES).unwrap_or(max_bytes)
        });
        #[cfg(unix)]
        let cap = max_bytes;
        let next = read_bounded_line(&mut reader, cap);
        #[cfg(not(unix))]
        if let Some(request) = requests.and_then(|requests| requests.rx.try_recv().ok()) {
            let (read, end) = match next {
                Ok(Some(BoundedLine::Line(line, end))) => (Ok(line), Some(end)),
                Ok(Some(BoundedLine::TooLong(end))) => (
                    Err(LineRefusal::TooLong {
                        cap: crate::io::LINE_CAP_BYTES,
                    }),
                    Some(end),
                ),
                Ok(Some(BoundedLine::NotUtf8(end))) => (Err(LineRefusal::NotUtf8), Some(end)),
                Ok(None) => (Ok(String::new()), None),
                Err(e) => (Err(LineRefusal::Io(e.kind())), None),
            };
            if let Some(end) = end {
                report_closed_line(end, budget, line_tx);
            }
            let ended = end.is_none();
            answer_with(request, read);
            if ended {
                break Ok(());
            }
            continue;
        }
        let (read, ends_input) = match next {
            Ok(Some(BoundedLine::Line(line, end))) if line.len() <= max_bytes => {
                (ReadLine::Deliver(line, end), false)
            }
            Ok(Some(BoundedLine::Line(_, end) | BoundedLine::TooLong(end))) => {
                (ReadLine::Dropped(end), false)
            }
            Ok(Some(BoundedLine::NotUtf8(end))) => (ReadLine::Dropped(end), true),
            Ok(None) => break Ok(()),
            Err(e) => break Err(LineRefusal::Io(e.kind())),
        };
        let delivered = budget
            .acquire(|| line_tx.is_closed())
            .is_some_and(|permit| {
                let event = match read {
                    ReadLine::Deliver(line, end) => CliEvent::Line(line, end, permit),
                    ReadLine::Dropped(end) => CliEvent::LineClosed(end, permit),
                };
                line_tx.send(event).is_ok()
            });
        if !delivered {
            // The loop is gone; a later task may still ask for a line.
            #[cfg(unix)]
            if let Some(requests) = requests {
                while let Ok(request) = requests.rx.recv() {
                    serve_request(request, &mut reader, budget, line_tx);
                }
            }
            return Ok(());
        }
        if ends_input {
            break Err(LineRefusal::NotUtf8);
        }
    };
    let _ = line_tx.send(CliEvent::Eof);
    ended
}

/// Read the next line from `reader`, buffering at most `max_bytes` of it.
///
/// Returns `Ok(None)` at end of input. A final line without a terminator is
/// still a line. A line longer than `max_bytes` is consumed through its
/// terminator without being buffered past the ceiling and reported as
/// [`BoundedLine::TooLong`].
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<BoundedLine>> {
    let mut line: Vec<u8> = Vec::new();
    let mut too_long = false;
    let mut read_any = false;
    let mut terminated = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !read_any {
                return Ok(None);
            }
            break;
        }
        read_any = true;
        let newline = available.iter().position(|b| *b == b'\n');
        let chunk = match newline {
            Some(at) => available.get(..at).unwrap_or(available),
            None => available,
        };
        if !too_long {
            if line.len().saturating_add(chunk.len()) > max_bytes.saturating_add(1) {
                // One byte of slack admits a `\r` of a `\r\n` terminator.
                too_long = true;
                line = Vec::new();
            } else {
                line.extend_from_slice(chunk);
            }
        }
        let consumed = chunk.len().saturating_add(usize::from(newline.is_some()));
        reader.consume(consumed);
        if newline.is_some() {
            terminated = true;
            break;
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let end = if terminated {
        crate::tui::InputEnd::Newline
    } else {
        crate::tui::InputEnd::Eof
    };
    if too_long || line.len() > max_bytes {
        return Ok(Some(BoundedLine::TooLong(end)));
    }
    Ok(Some(
        String::from_utf8(line).map_or(BoundedLine::NotUtf8(end), |text| {
            BoundedLine::Line(text, end)
        }),
    ))
}

/// The terminal loop as a subscription sink.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
impl<M: Send + 'static> SubSink<M> for tokio::sync::mpsc::UnboundedSender<CliEvent<M>> {
    fn deliver(&self, msg: M) -> impl Future<Output = bool> + Send {
        std::future::ready(self.send(CliEvent::Msg(msg)).is_ok())
    }
    fn emit(&self, msg: M) {
        // A closed loop drops the message; the source is stopped with the loop.
        let _ = self.send(CliEvent::Msg(msg));
    }
}

/// Tracks the running subscriptions and the active terminal input handlers.
///
/// Timers and sources run in a [`SubRuntime`]; the handlers are the
/// `Tui.Sub.onKey` / `Cli.Sub.onLine` ones. `update` re-evaluates against the
/// new Sub (one program, one model, re-evaluated each update), so an input
/// event is always dispatched against the handlers the CURRENT model
/// subscribes to while a still-requested `Sub.every` keeps its phase.
///
/// Terminal-loop-only (see [`CliEvent`]): both consuming drivers are
/// `feature = "tui"`-gated.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) struct SubManager<M> {
    subs: SubRuntime<M, tokio::sync::mpsc::UnboundedSender<CliEvent<M>>>,
    key_handlers: Vec<KeyHandler<M>>,
    line_handlers: Vec<LineHandler<M>>,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
impl<M: Clone + Send + 'static> SubManager<M> {
    pub(crate) fn new(
        tx: tokio::sync::mpsc::UnboundedSender<CliEvent<M>>,
        ends: crate::threads::TripSink,
    ) -> Self {
        SubManager {
            subs: SubRuntime::new(tx, ends),
            key_handlers: Vec::new(),
            line_handlers: Vec::new(),
        }
    }
    pub(crate) fn stop_all(&mut self) {
        self.subs.reconcile(IpeSub::None);
        self.key_handlers.clear();
        self.line_handlers.clear();
    }
    /// The messages every active `Tui.Sub.onKey` handler maps one key to.
    ///
    /// In subscription order; empty when no key subscription is active (the key
    /// is then unobserved).
    pub(crate) fn key_msgs(&self, kind: &str, value: &str) -> Vec<M> {
        self.key_handlers
            .iter()
            .map(|on_key| on_key(kind.to_owned(), value.to_owned()))
            .collect()
    }
    /// The messages every active `Cli.Sub.onLine` handler maps one stdin line to.
    ///
    /// In subscription order; empty when no line subscription is active.
    pub(crate) fn line_msgs(&self, line: &str) -> Vec<M> {
        self.line_handlers
            .iter()
            .map(|on_line| on_line(line.to_owned()))
            .collect()
    }
    pub(crate) fn update(&mut self, sub: IpeSub<M>) {
        let SubPlan {
            every,
            sources,
            key_handlers,
            line_handlers,
        } = SubPlan::of(sub);
        self.subs.apply(every, sources);
        self.key_handlers = key_handlers;
        self.line_handlers = line_handlers;
    }
}

/// Fire a Cmd: None/Batch recurse; Perform spawns the composed task→toMsg thunk
/// and pushes the resulting Msg back into the loop channel. The Tui driver
/// (which exits on a quit key, not stdin EOF) does not track outstanding
/// effects, so it fires without a counter.
// Only the Tui driver fires Cmds untracked; the Cli loop uses the tracked
// variant directly. Gate this wrapper on the same feature as its sole caller so
// a Tui-less feature combo does not see it as dead code.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) fn cli_run_cmd<M: Send + 'static>(
    cmd: IpeCmd<M>,
    tx: &tokio::sync::mpsc::UnboundedSender<CliEvent<M>>,
    ends: &crate::threads::TripSink,
) {
    cli_run_cmd_tracked(cmd, tx, None, ends);
}

/// As `cli_run_cmd`, but when `outstanding` is `Some`, each spawned `Perform`
/// increments it before spawning and its result is delivered as a
/// `CliEvent::PerformDone` (the Cli loop decrements the counter on dequeue).
/// This lets the Cli loop keep running past stdin EOF until every one-shot
/// effect an `init`/`update` issued has delivered its Msg — without letting
/// unbounded ticker/subscription `Msg`s (which never touch the counter) keep
/// the loop alive.
///
/// A `Perform` whose task trips, panics or cannot start delivers that end to
/// the owner of `ends`, which ends the loop with the typed error. Such an
/// effect stays outstanding, so EOF never ends the loop ahead of its end.
///
/// Both callers (`cli_run_cmd`, the Tui driver's untracked wrapper, and
/// `console_app`) are `feature = "tui"`-gated, so this shares the gate — a
/// tui-less `tokio` build would otherwise flag it as dead code under
/// `-D warnings`.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub(crate) fn cli_run_cmd_tracked<M: Send + 'static>(
    cmd: IpeCmd<M>,
    tx: &tokio::sync::mpsc::UnboundedSender<CliEvent<M>>,
    outstanding: Option<&std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    ends: &crate::threads::TripSink,
) {
    match cmd {
        IpeCmd::None => {}
        IpeCmd::Batch(items) => {
            for c in items {
                cli_run_cmd_tracked(c, tx, outstanding, ends);
            }
        }
        IpeCmd::Perform(body) => {
            let tx = tx.clone();
            // A tracked Perform is counted as outstanding at spawn and delivers a
            // `PerformDone`, the loop decrementing the count as it takes it; an
            // untracked one (Tui) delivers a plain `Msg`.
            let tracked = outstanding.is_some();
            if let Some(c) = outstanding {
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let effect = async move {
                let msg = body.run().await;
                // A send failure means the loop already ended.
                let _ = tx.send(if tracked {
                    CliEvent::PerformDone(msg)
                } else {
                    CliEvent::Msg(msg)
                });
            };
            start_cmd(effect, ends);
        }
        IpeCmd::Publish(thunk) => {
            // No Web session in a Cli program; publish with an empty origin
            // (no subscriber's owner_sid matches "" → echo-default no-op).
            let _ = thunk("");
        }
    }
}

/// Starts a `Cmd.perform` effect in its caller's scopes, detached to the
/// owner of `ends`: the effect runs Ipê code, so its trip or panic, or a
/// refused start, ends that owner's loop with the typed error.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
fn start_cmd<F>(effect: F, ends: &crate::threads::TripSink)
where
    F: Future<Output = ()> + Send + 'static,
{
    match crate::threads::spawn_task("Cmd.perform", crate::threads::TaskScope::Caller, effect) {
        Ok(task) => task.detach(crate::threads::Detached::IpeOwned(ends.clone())),
        Err(refused) => ends.end(crate::threads::OwnerEnd::Refused(refused)),
    }
}

/// A loop's own trip sink and its one owner.
///
/// # Errors
///
/// Never for a fresh sink; a taken one is refused as unavailable.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
pub(crate) fn loop_ends()
-> Result<(crate::threads::TripSink, crate::threads::TripOwner), crate::IpeError> {
    let ends = crate::threads::TripSink::new();
    let owner = ends
        .owner()
        .map_err(|taken| crate::IpeError::unavailable(taken.to_string()))?;
    Ok((ends, owner))
}

/// The run's result: `Ok` unless a task it started ended it.
///
/// An end recorded after the loop last looked still ends the run typed.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
pub(crate) fn run_result<E: crate::FromIpeError>(
    ended: Option<crate::threads::OwnerEnd>,
    owner: &crate::threads::TripOwner,
) -> IpeResult<E, ()> {
    ended.or_else(|| owner.recorded()).map_or_else(
        || ok_res(()),
        |end| IpeResult::Err(E::from_ipe_error(end.to_ipe_error())),
    )
}

// ─── Ipe.Terminal — line-oriented TEA loop ─────────────────────────────────────

/// The name of the `console_app` stdin reader thread.
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
const STDIN_READER_THREAD: &str = "ipe-stdin-reader";

/// Cli.tea { init, update, view, subscriptions } : Task Error ().
///
/// init -> fire cmd -> subs -> view; then fold each event (a stdin line through
/// every active `Cli.Sub.onLine` handler, a ticker/Cmd.perform Msg) through
/// update -> re-fire cmd -> re-subs -> view, until stdin EOF. A line no handler
/// subscribes to is unobserved (no update, no render). Stdin is read on a blocking task; tickers + perform
/// results merge into the same single-threaded update sequence via one channel.
///
/// Gated on `feature = "tui"`: the `Lines msg` view serializes through
/// `crate::tui::write_frame`, which shares the terminal runtime module with
/// `tui_app`. A `Cli.tea` program selects the `tui` feature, so a plain
/// `tokio` program (web/server, no terminal shape) never compiles this entry.
///
/// A `--debugger` build takes the program's session `codec` too: the recorder
/// dumps the trace and typed log through it when the run ends, normally or
/// through `System.exit`, and with
/// `IPE_DEBUGGER_REPLAY` set the loop never starts — the named log is replayed
/// instead (see [`crate::debugger::session_log`]).
#[cfg(all(not(target_arch = "wasm32"), feature = "tui"))]
pub fn console_app<
    Model,
    Msg,
    E,
    FInit,
    FUpdate,
    FView,
    FSubs,
    #[cfg(feature = "debugger")] Codec: crate::debugger::session_log::SessionCodec<Msg, Model> + Send + 'static,
>(
    init: FInit,
    update: FUpdate,
    view: FView,
    subscriptions: FSubs,
    #[cfg(feature = "debugger")] codec: Codec,
) -> IpeTask<E, ()>
where
    E: From<String> + crate::FromUnavailable + crate::FromIpeError + Send + 'static,
    Model: Clone + Send + crate::stringify::IpeStringify + 'static,
    Msg: Clone + Send + crate::stringify::IpeStringify + 'static,
    FInit: Fn(()) -> (Model, IpeCmd<Msg>) + Send + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + 'static,
    FView: Fn(Model) -> crate::tui::LinesView<Msg> + Send + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + 'static,
{
    Box::pin(async move {
        // A replay run folds the recorded log and never starts the live loop:
        // no stdin is read, no `Cmd` (not even `init`'s) and no `Sub` runs.
        #[cfg(feature = "debugger")]
        if let Some(log) = crate::debugger::session_log::replay_request() {
            let (init_model, _unrun) = init(());
            return match crate::debugger::session_log::replay_file(
                &codec, &log, init_model, &update,
            ) {
                Ok(()) => ok_res(()),
                Err(refusal) => IpeResult::Err(E::from(refusal.to_string())),
            };
        }
        // A stop signal runs the pre-exit stages, then exits `128 + signo`; a
        // refused relay is logged once and leaves each signal its default.
        let _ = crate::system::exit_signals::install();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<CliEvent<Msg>>();
        // The loop's tasks deliver a trip, a panic or a refused start here.
        let (ends, owner) = match loop_ends() {
            Ok(pair) => pair,
            Err(taken) => return IpeResult::Err(E::from_ipe_error(taken)),
        };

        // Blocking stdin reader → raw Line events, then Eof. The line handlers are
        // applied in the main task (keeps them off the blocking thread).
        //
        // Bounded by construction: each line is read under `MAX_LINE_BYTES` (an
        // over-long line is dropped whole) and queued only with an
        // `InputBudget` permit, so at most `MAX_QUEUED_INPUT` lines wait for the
        // loop; past that the reader blocks until the loop catches up.
        //
        // KNOWN LEAK (intentional, bounded): this detached thread is never joined
        // or signalled — if the returned future is dropped/cancelled the thread
        // stays parked on its stdin read until the next line (or process exit).
        // Benign for a one-shot Cli `main` (the process is exiting anyway); a
        // shutdown flag wouldn't help since the read blocks until the next line
        // regardless. Do NOT compose `console_app` under a cancelling parent or
        // invoke it twice in one process without first accounting for this.
        //
        // A refused reader thread ends the app with an `Unavailable` error
        // before any input is read.
        // This loop owns stdin from here on: `Io.readLine` and `Io.readSecret`
        // ask its reader, and no other code reads the descriptor.
        let requests = match claim_line_requests() {
            Ok(requests) => requests,
            Err(refused) => return IpeResult::Err(E::from_ipe_error(refused)),
        };
        let line_tx = tx.clone();
        let started = crate::threads::spawn_named(STDIN_READER_THREAD, move || {
            let budget = InputBudget::new(MAX_QUEUED_INPUT);
            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            let ended = pump_stdin_lines(
                &mut reader,
                MAX_LINE_BYTES,
                &budget,
                &line_tx,
                Some(&requests),
            );
            drop(reader);
            while let Ok(request) = requests.rx.recv() {
                request.answer_ended(ended);
            }
        });
        if let Err(e) = started {
            return IpeResult::Err(
                crate::threads::ThreadRefused::os(STDIN_READER_THREAD, &e).into_error(),
            );
        }

        // Count of one-shot `Perform` effects that were issued but whose Msg has
        // not yet been folded through `update`. EOF must not terminate the loop
        // while this is non-zero, or an init/update-issued effect's result would
        // be silently dropped on empty/early-closing stdin.
        let outstanding = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut eof_seen = false;

        let (mut model, cmd0) = init(());
        // Time-travel recorder above the sink: cfg-gated, runs each `update`
        // as a recorded step (in flight before, settled after) while
        // `IPE_DEBUGGER_RECORD` names a destination. Bounded ring (`DEFAULT_HISTORY_CAP`); zero code when the
        // feature is off.
        #[cfg(feature = "debugger")]
        let recorder = crate::debugger::record_sink::start(model.clone(), codec);
        cli_run_cmd_tracked(cmd0, &tx, Some(&outstanding), &ends);
        let mut submgr = SubManager::new(tx.clone(), ends.clone());
        submgr.update(subscriptions(model.clone()));
        // Inline render (a closure borrowing `view` would make the future non-Send).
        // Fallible writes (NOT print!/println!, which panic on a broken pipe).
        //
        // Every frame byte and the closing byte are serialized over the ONE
        // `surface` decided here from both stdin's and stdout's facts, by
        // `write_frame` and `LineState::close` (or, on `System.exit`, the
        // registered `close_open_line_on_exit`). On one echoing terminal a
        // frame's last line stays open, so a view whose last line ends `"> "`
        // keeps the cursor on the prompt line; the next frame (unless an
        // echoed input line moved the cursor) and the close end it. Anywhere
        // else (a pipe or file on either side, a non-echoing stdin, another
        // terminal) every frame line ends in its own newline, so the output is
        // line-oriented text a script can read; a non-terminal stdout or
        // `TERM=dumb` also writes no styling.
        //
        // The initial render is skipped when `init` issued an outstanding
        // effect: that effect's Msg folds through `update` and renders the
        // settled model below, so an eager render here would paint the
        // pre-effect model and duplicate the frame. An effect-free `init`
        // (`Cmd.none`) has nothing to settle, so its initial model renders now
        // (the `lines: 0` frame the separator fixture pins).
        // A line-close stage another driver holds leaves no exit path to end
        // an open line, so the decision then ends every frame in `\n`.
        let line_ticket = crate::system::pre_exit::register(
            crate::system::pre_exit::Registration::LineClose(crate::tui::close_open_line_on_exit),
        )
        .ok();
        let exit_close = if line_ticket.is_some() {
            crate::terminal_access::ExitClose::Registered
        } else {
            crate::terminal_access::ExitClose::Unavailable
        };
        let surface =
            crate::terminal_access::decide_line(&crate::terminal_access::probe_line(exit_close));
        let mut line_state = if line_ticket.is_some() {
            crate::tui::LineState::for_exit_stage()
        } else {
            crate::tui::LineState::new()
        };
        if outstanding.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            let frame = crate::tui::write_frame(&view(model.clone()), &surface, &mut line_state);
            line_state.emit(&mut std::io::stdout().lock(), &frame);
        }

        let mut ended = None;
        while let Some(ev) = next_cli_event(&mut rx, &owner).await {
            let msgs: Vec<Msg> = match ev {
                CliEvent::Ended(end) => {
                    ended = Some(end);
                    break;
                }
                // Every active line handler sees the line; none → unobserved.
                // The permit returns to the reader's budget as the line is taken.
                // A newline-ended line's echo ended the open prompt line,
                // observed or not.
                CliEvent::Line(l, end, _permit) => {
                    line_state.input_line(end);
                    submgr.line_msgs(&l)
                }
                // A dropped over-long line is never delivered, but its echo
                // ended the open prompt line all the same.
                CliEvent::LineClosed(end, _permit) => {
                    line_state.input_line(end);
                    continue;
                }
                CliEvent::Key(..) => continue, // Cli has no keys
                // The reader thread takes requests itself; one sent here is
                // dropped, and the asking read refuses.
                CliEvent::Request(_) => continue,
                CliEvent::Interrupt => {
                    submgr.stop_all();
                    crate::system::exit_process(crate::system::ProcessStatus::INTERRUPTED)
                }
                CliEvent::Msg(m) => vec![m],
                CliEvent::PerformDone(m) => {
                    // A one-shot effect delivered its result: this effect is no
                    // longer outstanding. If EOF already arrived and this was the
                    // last outstanding effect, fold it and then let EOF terminate.
                    outstanding.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    vec![m]
                }
                CliEvent::Eof => {
                    // EOF terminates only once every outstanding one-shot effect
                    // has delivered. If effects are still in flight, remember EOF
                    // and keep folding their results; the check after each fold
                    // (below) breaks once the count reaches zero.
                    if outstanding.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                        break;
                    }
                    eof_seen = true;
                    continue;
                }
            };
            if msgs.is_empty() {
                continue;
            }
            // Fold each message in order; the subscriptions are re-evaluated
            // after each, so the next message meets the model it produced.
            // The folded messages' commands start only once their frame is on
            // stdout, so an effect (a `System.exit` inside a task) can never
            // race the frame of the update that issued it.
            let mut cmds = Vec::with_capacity(msgs.len());
            for msg in msgs {
                #[cfg(feature = "debugger")]
                let (next, cmd) = match &recorder {
                    Some(recording) => recording.step(msg, model, &update),
                    None => update(msg, model),
                };
                #[cfg(not(feature = "debugger"))]
                let (next, cmd) = update(msg, model);
                model = next;
                cmds.push(cmd);
                submgr.update(subscriptions(model.clone()));
            }
            let frame = crate::tui::write_frame(&view(model.clone()), &surface, &mut line_state);
            line_state.emit(&mut std::io::stdout().lock(), &frame);
            for cmd in cmds {
                cli_run_cmd_tracked(cmd, &tx, Some(&outstanding), &ends);
            }
            // After folding an effect's result, if EOF was already seen and no
            // effects remain outstanding, terminate as EOF would have.
            if eof_seen && outstanding.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                break;
            }
        }
        submgr.stop_all();
        let close = line_state.close();
        line_state.emit(&mut std::io::stdout().lock(), close);
        if let Some(ticket) = line_ticket {
            ticket.retire();
        }
        // Dump the recorded session (plain trace + typed log) to the
        // `IPE_DEBUGGER_RECORD` destination.
        #[cfg(feature = "debugger")]
        if let Some(recording) = recorder {
            recording.finish();
        }
        run_result(ended, &owner)
    })
}

// ─── Shape opaque app-leaf types ──────────────────────────────────────────
//
// Each entry builder (`Web.tea`, `Tui.tea`, `Cli.tea`) returns one of these
// opaque handles instead of
// `IpeTask<E, ()>`. The handle wraps the underlying task and is driven only
// through its `ShapeApp` entry, which the emitted `fn main()` reaches by
// `run_blocking_entry(ipe_main)`. This erases the
// msg/model type parameters from the program's `main` type signature while
// keeping the emit path concrete (no `dyn`).

/// A concrete-erased builder that, given the app's parsed mount base, produces
/// the embedded web app's fully-layered router beside its `Allow` oracle (the
/// same served router the standalone `serve_web` binds). Boxed so `WebApp` stays non-generic — the box
/// is over the *builder*, NOT the app's handlers: `init`/`update`/`view`/`subs`
/// are concrete monomorphised closures captured inside, so the mounted app is
/// erased-free at the handler level (§9: no `dyn` over the app / handlers).
#[cfg(all(not(target_arch = "wasm32"), feature = "web"))]
pub type MountBuilder = Box<
    dyn FnOnce(
            crate::encoding::MountBase,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::server::ServedRouter> + Send>,
        > + Send,
>;

/// Opaque app handle returned by `Web.tea` / `Web.appWith`
/// (standalone) or `Web.embed` (mountable). The `WebApp(...)` tuple form is the
/// leaf-constructor the backend's shape-app entry switch detects; the inner
/// [`WebAppKind`] selects the run mode.
#[cfg(not(target_arch = "wasm32"))]
pub struct WebApp(pub WebAppKind);

#[cfg(not(target_arch = "wasm32"))]
crate::stringify::show_row!("WebApp", Internals, [] WebApp, |_| "<Ipe.Web.App>".to_owned());

/// The two run modes a `WebApp` leaf can carry.
///
/// * `Standalone` — from `Web.tea`: a fully-built server task that binds its
///   own listener. Its `ShapeApp` entry drives it.
/// * `Mountable` — from `Web.embed`: carries BOTH a standalone `serve` task (so
///   a top-level `main = Web.embed { … }` still runs on its own port) AND a
///   `router` builder that `Server.mountApp` nests under a prefix on the shared
///   server port (one listener).
#[cfg(not(target_arch = "wasm32"))]
pub enum WebAppKind {
    Standalone(IpeTask<crate::error::IpeError, ()>),
    #[cfg(feature = "web")]
    Mountable {
        serve: IpeTask<crate::error::IpeError, ()>,
        router: MountBuilder,
    },
}

/// A shape-app leaf the process entry drives.
///
/// `fn main` of a shape app calls [`run_blocking_entry`] with `ipe_main` itself,
/// so the leaf is built inside the catch of the entry that drives it: a runtime
/// trip raised while `ipe_main` builds the leaf ends as its typed error and
/// exit 1, never a raw panic on the bare main thread.
#[cfg(not(target_arch = "wasm32"))]
pub trait ShapeApp: Sized + 'static {
    /// Build the leaf `entry` returns and drive its task, both inside one catch.
    fn run_blocking_entry<F>(entry: F) -> crate::IpeResult<crate::error::IpeError, ()>
    where
        F: FnOnce() -> Self + Send + 'static;
}

/// The shape-app process entry: build the leaf `entry` returns and drive it.
///
/// The one entry spelling a shape app's `fn main` uses; the leaf type picks the
/// driver (a spawned entry thread, or the main thread for the webview).
#[cfg(not(target_arch = "wasm32"))]
pub fn run_blocking_entry<S, F>(entry: F) -> crate::IpeResult<crate::error::IpeError, ()>
where
    S: ShapeApp,
    F: FnOnce() -> S + Send + 'static,
{
    S::run_blocking_entry(entry)
}

#[cfg(not(target_arch = "wasm32"))]
impl ShapeApp for WebApp {
    /// Drives the leaf's task on the entry thread. A mountable handle used
    /// top-level runs its standalone `serve` task (binds its own port).
    fn run_blocking_entry<F>(entry: F) -> crate::IpeResult<crate::error::IpeError, ()>
    where
        F: FnOnce() -> Self + Send + 'static,
    {
        crate::task::block_on_entry(move || entry().into_serve_task())
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl WebApp {
    /// The task a top-level run of this handle drives.
    fn into_serve_task(self) -> IpeTask<crate::error::IpeError, ()> {
        match self.0 {
            WebAppKind::Standalone(task) => task,
            #[cfg(feature = "web")]
            WebAppKind::Mountable { serve, .. } => serve,
        }
    }

    /// Take the mount router-builder, if this is an embedded (mountable) handle.
    /// `Server.mountApp` calls this; a `Web.tea` (standalone) handle yields
    /// `None`, which the mount path turns into a fail-closed diagnostic route
    /// (unreachable for well-typed source: `mountApp` only accepts `Web.embed`
    /// / `Web.tea` handles, and `Web.tea` handles are still mountable-capable
    /// only via `embed`).
    #[cfg(feature = "web")]
    pub fn into_mount_builder(self) -> Option<MountBuilder> {
        match self.0 {
            WebAppKind::Mountable { router, .. } => Some(router),
            WebAppKind::Standalone(_) => None,
        }
    }
}

/// Opaque app handle for the webview-native host of a `Web.tea` (a `web desktop`
/// delivery). Backed by a boxed `IpeTask<IpeError, ()>`; run via its `ShapeApp` entry on
/// the current thread (tao/Cocoa mandates the process main thread on macOS).
#[cfg(not(target_arch = "wasm32"))]
pub struct WebViewApp(pub IpeTask<crate::error::IpeError, ()>);

#[cfg(not(target_arch = "wasm32"))]
crate::stringify::show_row!("WebApp", Internals, [] WebViewApp, |_| "<Ipe.Web.App>".to_owned());

#[cfg(not(target_arch = "wasm32"))]
impl ShapeApp for WebViewApp {
    /// Drives the leaf on the CURRENT thread (required by tao/Cocoa on macOS).
    fn run_blocking_entry<F>(entry: F) -> crate::IpeResult<crate::error::IpeError, ()>
    where
        F: FnOnce() -> Self + Send + 'static,
    {
        crate::task::block_on_current_thread_entry(move || entry().0)
    }
}

/// Opaque app handle returned by `Tui.tea`.
/// Backed by a boxed `IpeTask<IpeError, ()>`; run via its `ShapeApp` entry.
#[cfg(not(target_arch = "wasm32"))]
pub struct TuiApp(pub IpeTask<crate::error::IpeError, ()>);

#[cfg(not(target_arch = "wasm32"))]
crate::stringify::show_row!("TuiApp", Internals, [] TuiApp, |_| "<Ipe.Tui.App>".to_owned());

#[cfg(not(target_arch = "wasm32"))]
impl ShapeApp for TuiApp {
    /// Drives the leaf's task on the entry thread.
    fn run_blocking_entry<F>(entry: F) -> crate::IpeResult<crate::error::IpeError, ()>
    where
        F: FnOnce() -> Self + Send + 'static,
    {
        crate::task::block_on_entry(move || entry().0)
    }
}

/// Opaque app handle returned by `Cli.tea`.
/// Backed by a boxed `IpeTask<IpeError, ()>`; run via its `ShapeApp` entry.
#[cfg(not(target_arch = "wasm32"))]
pub struct CliApp(pub IpeTask<crate::error::IpeError, ()>);

#[cfg(not(target_arch = "wasm32"))]
crate::stringify::show_row!("CliApp", Internals, [] CliApp, |_| "<Ipe.Cli.App>".to_owned());

#[cfg(not(target_arch = "wasm32"))]
impl ShapeApp for CliApp {
    /// Drives the leaf's task on the entry thread.
    fn run_blocking_entry<F>(entry: F) -> crate::IpeResult<crate::error::IpeError, ()>
    where
        F: FnOnce() -> Self + Send + 'static,
    {
        crate::task::block_on_entry(move || entry().0)
    }
}

// ─── Ipe.Tea.Worker.tea — view-less co-located TEA loop ────────────────────────────

/// The event a view-less worker's run loop folds. A worker has no input stream
/// (no stdin, no keys): its only events are the messages its own `Cmd`s and
/// `Sub`s produce, so the enum is exactly those two shapes.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
enum WorkerEvent<M> {
    /// A message from a `Sub` (a ticker or a source).
    Msg(M),
    /// A one-shot `Cmd.perform` effect delivered its result.
    PerformDone(M),
    /// A task the loop started tripped, panicked or could not start: the
    /// loop ends with its typed error.
    Ended(crate::threads::OwnerEnd),
}

/// The worker's next event, the first end its tasks delivered taking precedence.
///
/// `None` once every sender is gone.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
async fn next_worker_event<M>(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<WorkerEvent<M>>,
    ends: &crate::threads::TripOwner,
) -> Option<WorkerEvent<M>> {
    tokio::select! {
        biased;
        end = ends.ended() => Some(WorkerEvent::Ended(end)),
        ev = rx.recv() => ev,
    }
}

/// Fire a worker `Cmd`: None/Batch recurse; Perform spawns the composed
/// task→toMsg thunk and delivers a `PerformDone`. Every spawned `Perform` is
/// counted as outstanding so an effect-only worker (empty `Sub`) still folds its
/// results before the loop terminates. `Publish` has no Web session here, so it
/// fires with an empty origin (no subscriber matches → no-op), matching the Cli
/// loop's co-located behaviour.
///
/// A `Perform` whose task trips, panics or cannot start delivers that end to
/// the owner of `ends` and stays outstanding, so the worker never settles
/// ahead of its end.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
fn worker_run_cmd<M: Send + 'static>(
    cmd: IpeCmd<M>,
    tx: &tokio::sync::mpsc::UnboundedSender<WorkerEvent<M>>,
    outstanding: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ends: &crate::threads::TripSink,
) {
    match cmd {
        IpeCmd::None => {}
        IpeCmd::Batch(items) => {
            for c in items {
                worker_run_cmd(c, tx, outstanding, ends);
            }
        }
        IpeCmd::Perform(body) => {
            let tx = tx.clone();
            outstanding.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let effect = async move {
                let msg = body.run().await;
                // A send failure means the loop already ended.
                let _ = tx.send(WorkerEvent::PerformDone(msg));
            };
            start_cmd(effect, ends);
        }
        IpeCmd::Publish(thunk) => {
            let _ = thunk("");
        }
    }
}

/// The worker loop as a subscription sink.
///
/// Terminal input handlers in a worker's `Sub` are dropped by
/// [`SubRuntime::reconcile`]: a worker reads no stream, so they never deliver
/// and never keep the worker alive.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
impl<M: Send + 'static> SubSink<M> for tokio::sync::mpsc::UnboundedSender<WorkerEvent<M>> {
    fn deliver(&self, msg: M) -> impl Future<Output = bool> + Send {
        std::future::ready(self.send(WorkerEvent::Msg(msg)).is_ok())
    }
    fn emit(&self, msg: M) {
        // A closed loop drops the message; the source is stopped with the loop.
        let _ = self.send(WorkerEvent::Msg(msg));
    }
}

/// `Ipe.Tea.Worker.tea { init, update, subscriptions } : Task Error ()`.
///
/// A view-less TEA loop (Elm `Platform.worker` shape): `init` yields the first
/// model and `Cmd`; each `Sub` message and each `Cmd.perform` result folds
/// through `update`, re-firing its `Cmd` and re-evaluating `subscriptions`. No
/// view is rendered and no input stream is read — a worker's only inputs are its
/// own effects and subscriptions.
///
/// The loop holds the single sender the whole time, so it never wedges: it
/// terminates deterministically once the model has settled with NO active
/// subscription (no ticker / source can deliver again) AND no outstanding
/// one-shot effect. An effect-only worker runs until its effects drain; a
/// subscription worker runs until its subscriptions become `Sub.none`. A worker
/// whose `init` issues neither an effect nor a subscription completes at once.
///
/// A `--debugger` build takes the program's session `codec` too, exactly as
/// `console_app` does: record on exit, or replay instead of running when
/// `IPE_DEBUGGER_REPLAY` is set.
#[cfg(all(feature = "tokio", not(target_arch = "wasm32")))]
pub fn worker_app<
    Model,
    Msg,
    E,
    FInit,
    FUpdate,
    FSubs,
    #[cfg(feature = "debugger")] Codec: crate::debugger::session_log::SessionCodec<Msg, Model> + Send + 'static,
>(
    init: FInit,
    update: FUpdate,
    subscriptions: FSubs,
    #[cfg(feature = "debugger")] codec: Codec,
) -> IpeTask<E, ()>
where
    E: From<String> + crate::FromIpeError + Send + 'static,
    Model: Clone + Send + crate::stringify::IpeStringify + 'static,
    Msg: Clone + Send + crate::stringify::IpeStringify + 'static,
    FInit: Fn(()) -> (Model, IpeCmd<Msg>) + Send + 'static,
    FUpdate: Fn(Msg, Model) -> (Model, IpeCmd<Msg>) + Send + 'static,
    FSubs: Fn(Model) -> IpeSub<Msg> + Send + 'static,
{
    Box::pin(async move {
        // A replay run folds the recorded log and never starts the live loop:
        // no `Cmd` (not even `init`'s) and no `Sub` runs.
        #[cfg(feature = "debugger")]
        if let Some(log) = crate::debugger::session_log::replay_request() {
            let (init_model, _unrun) = init(());
            return match crate::debugger::session_log::replay_file(
                &codec, &log, init_model, &update,
            ) {
                Ok(()) => ok_res(()),
                Err(refusal) => IpeResult::Err(E::from(refusal.to_string())),
            };
        }
        // A stop signal runs the pre-exit stages, then exits `128 + signo`; a
        // refused relay is logged once and leaves each signal its default.
        let _ = crate::system::exit_signals::install();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WorkerEvent<Msg>>();
        let outstanding = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // The worker's tasks deliver a trip, a panic or a refused start here.
        let (ends, owner) = match loop_ends() {
            Ok(pair) => pair,
            Err(taken) => return IpeResult::Err(E::from_ipe_error(taken)),
        };

        let (mut model, cmd0) = init(());
        // Time-travel recorder above the view-less worker sink: cfg-gated,
        // runs each `update` as a recorded step (in flight before, settled
        // after). Bounded ring (`DEFAULT_HISTORY_CAP`); zero code when the feature is off. A worker has
        // no view surface, so no appearance hot-swap applies — the recorder is
        // for replay/inspection only.
        #[cfg(feature = "debugger")]
        let recorder = crate::debugger::record_sink::start(model.clone(), codec);
        worker_run_cmd(cmd0, &tx, &outstanding, &ends);
        let mut subs = SubRuntime::new(tx.clone(), ends.clone());
        subs.reconcile(subscriptions(model.clone()));
        let mut live_subs = subs.live();

        // Settled at start: `init` issued no effect and no subscription, so no
        // event can ever arrive — terminate rather than block forever on `recv`.
        if live_subs == 0 && outstanding.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            #[cfg(feature = "debugger")]
            if let Some(recording) = recorder {
                recording.finish();
            }
            return run_result(None, &owner);
        }

        let mut ended = None;
        while let Some(ev) = next_worker_event(&mut rx, &owner).await {
            let msg = match ev {
                WorkerEvent::Ended(end) => {
                    ended = Some(end);
                    break;
                }
                WorkerEvent::Msg(m) => m,
                WorkerEvent::PerformDone(m) => {
                    outstanding.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    m
                }
            };
            #[cfg(feature = "debugger")]
            let (next, cmd) = match &recorder {
                Some(recording) => recording.step(msg, model, &update),
                None => update(msg, model),
            };
            #[cfg(not(feature = "debugger"))]
            let (next, cmd) = update(msg, model);
            model = next;
            worker_run_cmd(cmd, &tx, &outstanding, &ends);
            subs.reconcile(subscriptions(model.clone()));
            live_subs = subs.live();
            // The model has settled: no live subscription can deliver again and no
            // one-shot effect is in flight, so no further event will arrive.
            // Terminate rather than block on a channel only this loop still holds.
            if live_subs == 0 && outstanding.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                break;
            }
        }
        drop(subs);
        // Dump the recorded session (plain trace + typed log) to the
        // `IPE_DEBUGGER_RECORD` destination. A worker has no view surface, so
        // this dump is its only debugger output.
        #[cfg(feature = "debugger")]
        if let Some(recording) = recorder {
            recording.finish();
        }
        run_result(ended, &owner)
    })
}

/// Opaque app handle returned by `Ipe.Tea.Worker.tea`.
/// Backed by a boxed `IpeTask<IpeError, ()>`; run via its `ShapeApp` entry.
#[cfg(not(target_arch = "wasm32"))]
pub struct WorkerApp(pub IpeTask<crate::error::IpeError, ()>);

#[cfg(not(target_arch = "wasm32"))]
crate::stringify::show_row!("WorkerApp", Internals, [] WorkerApp, |_| "<Ipe.Worker.App>".to_owned());

#[cfg(not(target_arch = "wasm32"))]
impl ShapeApp for WorkerApp {
    /// Drives the leaf's task on the entry thread.
    fn run_blocking_entry<F>(entry: F) -> crate::IpeResult<crate::error::IpeError, ()>
    where
        F: FnOnce() -> Self + Send + 'static,
    {
        crate::task::block_on_entry(move || entry().0)
    }
}

// ─── Cmd.map / Sub.map unit tests ──────────────────────────────────────────

#[cfg(all(test, not(target_arch = "wasm32")))]
mod map_tests {
    use super::*;

    // Two distinct message types so the retag is observable at the type level:
    // `sub_map`/`cmd_map` carry `Child` into `Parent`.
    #[derive(Clone, Debug, PartialEq)]
    enum Child {
        Tick(i64),
        Key(String),
        Line(String),
    }
    #[derive(Clone, Debug, PartialEq)]
    enum Parent {
        FromChild(Child),
    }

    fn wrap(c: Child) -> Parent {
        Parent::FromChild(c)
    }

    #[test]
    fn sub_map_every_retags_stored_msg() {
        let mapped = sub_map(sub_every(50, Child::Tick(7)), wrap);
        match mapped {
            IpeSub::Every { ms, msg } => {
                assert_eq!(ms, 50);
                assert_eq!(msg, Parent::FromChild(Child::Tick(7)));
            }
            _ => panic!("expected Every"),
        }
    }

    #[test]
    fn sub_map_batch_and_none_recurse() {
        let mapped = sub_map(
            sub_batch(vec![sub_every(1, Child::Tick(1)), sub_none()]),
            wrap,
        );
        match mapped {
            IpeSub::Batch(items) => {
                assert_eq!(items.len(), 2);
                assert!(matches!(items[0], IpeSub::Every { ms: 1, .. }));
                assert!(matches!(items[1], IpeSub::None));
            }
            _ => panic!("expected Batch"),
        }
    }

    #[test]
    fn sub_map_source_retags_emitted_value() {
        // A source that emits one Child::Tick(9); after mapping, the emit
        // callback must receive Parent::FromChild(Child::Tick(9)).
        let src: IpeSub<Child> = IpeSub::Source(Box::new(
            |emit: std::sync::Arc<dyn Fn(Child) + Send + Sync>| {
                SourceTask::Tracked(Box::pin(async move {
                    emit(Child::Tick(9));
                }))
            },
        ));
        let mapped = sub_map(src, wrap);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let got = rt.block_on(async move {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Parent>();
            let emit: std::sync::Arc<dyn Fn(Parent) + Send + Sync> =
                std::sync::Arc::new(move |m| {
                    let _ = tx.send(m);
                });
            let IpeSub::Source(spawn) = mapped else {
                return None;
            };
            let _running = start_source(spawn(emit), &crate::threads::TripSink::new());
            tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
                .await
                .ok()
                .flatten()
        });
        assert_eq!(got, Some(Parent::FromChild(Child::Tick(9))));
    }

    #[test]
    fn sub_map_composes_terminal_input_handlers() {
        let key = sub_map(
            tui_sub_on_key(|kind, value| Child::Key(format!("{kind}:{value}"))),
            wrap,
        );
        assert!(matches!(key, IpeSub::OnKey(_)));
        if let IpeSub::OnKey(on_key) = key {
            assert_eq!(
                on_key("char".into(), "q".into()),
                Parent::FromChild(Child::Key("char:q".into()))
            );
        }
        let line = sub_map(cli_sub_on_line(Child::Line), wrap);
        assert!(matches!(line, IpeSub::OnLine(_)));
        if let IpeSub::OnLine(on_line) = line {
            assert_eq!(
                on_line("hi".into()),
                Parent::FromChild(Child::Line("hi".into()))
            );
        }
    }

    #[test]
    fn cmd_map_perform_retags_produced_msg() {
        let cmd: IpeCmd<Child> =
            perform_for_test(|| Box::pin(async { Child::Tick(4) }), Child::Tick(0));
        let mapped = cmd_map(cmd, wrap);
        assert!(
            matches!(mapped, IpeCmd::Perform(_)),
            "a mapped Perform stays a Perform"
        );
        let IpeCmd::Perform(body) = mapped else {
            return;
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let got = rt.block_on(body.run());
        assert_eq!(got, Parent::FromChild(Child::Tick(4)));
    }

    /// The decoder a `Cmd.perform` test body feeds its task's result through.
    fn decode(result: IpeResult<IpeError, i64>) -> Child {
        match result {
            IpeResult::Ok(n) => Child::Tick(n),
            IpeResult::Err(e) => Child::Line(format!(
                "{}: {}",
                ipe_error_kind_name(ipe_error_kind(e.clone())),
                ipe_error_message(e)
            )),
        }
    }

    /// `Cmd.map f` over a refused `Cmd.perform` yields `f` of the refusal's
    /// `LimitExceeded` message and never starts the task; the control run
    /// of the same shape starts it.
    #[test]
    fn cmd_map_maps_refusal() {
        let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task_of =
            |flag: std::sync::Arc<std::sync::atomic::AtomicBool>| -> IpeTask<IpeError, i64> {
                Box::pin(async move {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    IpeResult::Ok(7)
                })
            };
        let mapped = cmd_map(cmd_perform(task_of(started.clone()), decode), wrap);
        assert!(
            matches!(mapped, IpeCmd::Perform(_)),
            "a mapped Perform stays a Perform"
        );
        let IpeCmd::Perform(body) = mapped else {
            return;
        };
        let refused = body.refuse(LimitRefusal::new("over 1 command"));
        assert_eq!(
            refused,
            Parent::FromChild(Child::Line("LimitExceeded: over 1 command".to_owned()))
        );
        assert!(
            !started.load(std::sync::atomic::Ordering::SeqCst),
            "a refused body never starts its task"
        );

        let control = cmd_map(cmd_perform(task_of(started.clone()), decode), wrap);
        assert!(
            matches!(control, IpeCmd::Perform(_)),
            "a mapped Perform stays a Perform"
        );
        let IpeCmd::Perform(body) = control else {
            return;
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        assert_eq!(rt.block_on(body.run()), Parent::FromChild(Child::Tick(7)));
        assert!(
            started.load(std::sync::atomic::Ordering::SeqCst),
            "a started body runs its task"
        );
    }

    #[test]
    fn cmd_map_batch_and_none_recurse() {
        let cmd: IpeCmd<Child> = cmd_batch(vec![
            perform_for_test(|| Box::pin(async { Child::Tick(2) }), Child::Tick(0)),
            cmd_none(),
        ]);
        let mapped = cmd_map(cmd, wrap);
        match mapped {
            IpeCmd::Batch(items) => {
                assert_eq!(items.len(), 2);
                assert!(matches!(items[0], IpeCmd::Perform(_)));
                assert!(matches!(items[1], IpeCmd::None));
            }
            _ => panic!("expected Batch"),
        }
    }

    #[test]
    fn cmd_map_publish_retags_by_identity() {
        // Publish yields the subscriber count (i64), not an M — mapping keeps
        // the thunk intact and only changes the phantom M in the type.
        let cmd: IpeCmd<Child> = IpeCmd::Publish(Box::new(|_origin| 3));
        let mapped: IpeCmd<Parent> = cmd_map(cmd, wrap);
        match mapped {
            IpeCmd::Publish(thunk) => assert_eq!(thunk("sid"), 3),
            _ => panic!("expected Publish"),
        }
    }
}

// ─── Worker shape: appearance hot-swap is N/A by construction ───────────────
//
// A worker (`worker_app`) has no view surface, so the watch-mode appearance
// hot-swap (a `ViewPatch` per changed view; `HotSwap.views`) cannot apply to
// it — there is no view to patch. This is excluded by construction, not
// silently attempted: `worker_app`'s config is exactly `(init, update,
// subscriptions)` with NO `view` argument, and `WorkerApp` exposes only
// its `ShapeApp` entry (no appearance-apply entry). The recorder above the worker
// sink still applies for replay/inspection; update/subscription edits are a
// structural rebuild by definition.
#[cfg(all(test, feature = "tokio", not(target_arch = "wasm32")))]
mod worker_appearance_na_tests {
    use super::*;

    use crate::stringify::IpeStringify;

    #[derive(Clone)]
    struct WModel;
    #[derive(Clone)]
    enum WMsg {}

    // The recorder above the worker sink renders `(msg, model)` through
    // `IpeStringify::ipe_show` for its replay log, so both types carry the bound
    // the emitter derives for every real worker's Model/Msg.
    impl IpeStringify for WModel {
        fn ipe_show(&self) -> String {
            "WModel".to_owned()
        }
    }
    impl IpeStringify for WMsg {
        fn ipe_show(&self) -> String {
            // `WMsg` is uninhabited: no value can reach this arm.
            match *self {}
        }
    }

    fn w_init(_: ()) -> (WModel, IpeCmd<WMsg>) {
        (WModel, IpeCmd::None)
    }
    fn w_update(msg: WMsg, _m: WModel) -> (WModel, IpeCmd<WMsg>) {
        // `WMsg` is uninhabited: a worker with no reachable message. The empty
        // match is the total handling — no arm, no wildcard, no unreachable tail.
        match msg {}
    }
    fn w_subs(_: WModel) -> IpeSub<WMsg> {
        IpeSub::None
    }

    // `worker_app` binds to a 3-argument (view-less) shape. If a `view`
    // parameter — the only thing an appearance patch could target — were added
    // to the worker entry, this binding would fail to type-check. The absence of
    // a view is thus pinned at compile time, not merely by convention.
    #[test]
    fn worker_entry_has_no_view_or_appearance_argument() {
        // The exact view-less arity the worker entry must keep, named so the
        // shape is a single declaration rather than an inline complex type.
        #[cfg(not(feature = "debugger"))]
        type WorkerEntry = fn(
            fn(()) -> (WModel, IpeCmd<WMsg>),
            fn(WMsg, WModel) -> (WModel, IpeCmd<WMsg>),
            fn(WModel) -> IpeSub<WMsg>,
        ) -> IpeTask<crate::error::IpeError, ()>;
        // With the debugger the only extra argument is the session codec.
        #[cfg(feature = "debugger")]
        type WorkerEntry = fn(
            fn(()) -> (WModel, IpeCmd<WMsg>),
            fn(WMsg, WModel) -> (WModel, IpeCmd<WMsg>),
            fn(WModel) -> IpeSub<WMsg>,
            crate::debugger::session_log::TraceOnly,
        ) -> IpeTask<crate::error::IpeError, ()>;
        // A fn item of that arity: binding `worker_app` to it is the assertion.
        let entry: WorkerEntry = worker_app;
        // Referencing the fn item is the assertion; do NOT drive the loop (it
        // would block on the worker's own effects/subs).
        let _ = entry;
        let _ = (w_init, w_update, w_subs);
    }

    // The worker's opaque app handle exposes exactly one entry — its
    // `ShapeApp` entry — and NO appearance-apply surface. Naming that entry as
    // the only way to drive the handle pins that no hot-appearance path exists
    // on the worker handle.
    #[test]
    fn worker_app_handle_has_only_its_shape_entry() {
        let handle: WorkerApp = WorkerApp(Box::pin(async { ok_res(()) }));
        // The sole driver. If an appearance-apply method were added it would be
        // a second consumer; there is none.
        type WorkerDriver = fn(fn() -> WorkerApp) -> crate::IpeResult<crate::error::IpeError, ()>;
        let _run: WorkerDriver = <WorkerApp as ShapeApp>::run_blocking_entry::<fn() -> WorkerApp>;
        let _ = handle;
    }
}

// A Cmd's task that trips ends its run with the trip's typed error, rather than
// settling the run as if the effect had finished.
#[cfg(all(test, feature = "tokio", not(target_arch = "wasm32")))]
mod cmd_trip_tests {
    use super::*;

    use crate::core::RuntimeTrip;
    use crate::error::IpeError;
    use crate::stringify::IpeStringify;

    #[derive(Clone)]
    struct TModel;
    #[derive(Clone)]
    struct TMsg;

    impl IpeStringify for TModel {
        fn ipe_show(&self) -> String {
            "TModel".to_owned()
        }
    }
    impl IpeStringify for TMsg {
        fn ipe_show(&self) -> String {
            "TMsg".to_owned()
        }
    }

    /// A task whose first poll trips.
    fn tripping_task() -> IpeTask<IpeError, ()> {
        Box::pin(std::future::poll_fn(
            |_| -> std::task::Poll<IpeResult<IpeError, ()>> {
                crate::core::trip(RuntimeTrip::RecursionLimit)
            },
        ))
    }

    fn t_init((): ()) -> (TModel, IpeCmd<TMsg>) {
        (TModel, cmd_perform(tripping_task(), |_| TMsg))
    }
    fn t_update(_: TMsg, model: TModel) -> (TModel, IpeCmd<TMsg>) {
        (model, IpeCmd::None)
    }
    fn t_subs(_: TModel) -> IpeSub<TMsg> {
        IpeSub::None
    }

    #[test]
    fn a_cmd_whose_task_trips_ends_the_worker_run_with_the_typed_error() {
        let worker: IpeTask<IpeError, ()> = worker_app(
            t_init,
            t_update,
            t_subs,
            #[cfg(feature = "debugger")]
            crate::debugger::session_log::TraceOnly(
                crate::debugger::session_log::Unreplayable::MsgNotEncodable,
            ),
        );
        let bounded: IpeTask<IpeError, ()> = Box::pin(async move {
            tokio::time::timeout(std::time::Duration::from_secs(30), worker)
                .await
                .unwrap_or_else(|_| {
                    IpeResult::Err(IpeError::unavailable("the run never ended".to_owned()))
                })
        });
        let result = crate::task::block_on(bounded);
        let expected = RuntimeTrip::RecursionLimit.to_ipe_error();
        assert!(
            matches!(&result, IpeResult::Err(err) if *err == expected),
            "a tripped Cmd must end the run with the trip's typed error: {result:?}"
        );
    }
}

// A shape app's `fn main` hands `ipe_main` to `run_blocking_entry` unbuilt, so
// a trip raised while `ipe_main` builds the leaf ends typed, on every leaf.
#[cfg(all(test, feature = "tokio", not(target_arch = "wasm32")))]
mod shape_entry_tests {
    use super::*;
    use crate::core::{RuntimeTrip, trip};

    fn assert_recursion_limit(got: IpeResult<crate::error::IpeError, ()>) {
        assert!(matches!(got, IpeResult::Err(_)), "a trip must end as Err");
        let IpeResult::Err(err) = got else { return };
        assert_eq!(
            crate::ipe_error_kind(err.clone()),
            crate::IpeErrorKind::LimitExceeded
        );
        assert_eq!(
            crate::ipe_error_message(err),
            RuntimeTrip::RECURSION_LIMIT_MESSAGE
        );
    }

    fn cli_trips_while_built() -> CliApp {
        trip(RuntimeTrip::RecursionLimit)
    }

    fn tui_trips_while_built() -> TuiApp {
        trip(RuntimeTrip::RecursionLimit)
    }

    fn worker_trips_while_built() -> WorkerApp {
        trip(RuntimeTrip::RecursionLimit)
    }

    fn web_trips_while_built() -> WebApp {
        trip(RuntimeTrip::RecursionLimit)
    }

    fn webview_trips_while_built() -> WebViewApp {
        trip(RuntimeTrip::RecursionLimit)
    }

    #[test]
    fn every_shape_leaf_types_a_trip_raised_while_it_is_built() {
        assert_recursion_limit(run_blocking_entry(cli_trips_while_built));
        assert_recursion_limit(run_blocking_entry(tui_trips_while_built));
        assert_recursion_limit(run_blocking_entry(worker_trips_while_built));
        assert_recursion_limit(run_blocking_entry(web_trips_while_built));
        assert_recursion_limit(run_blocking_entry(webview_trips_while_built));
    }

    #[test]
    fn a_built_leaf_runs_its_task() {
        let ran = run_blocking_entry(|| CliApp(Box::pin(async { ok_res(()) })));
        assert!(matches!(ran, IpeResult::Ok(())), "a built leaf runs to Ok");
        let ran = run_blocking_entry(|| WebViewApp(Box::pin(async { ok_res(()) })));
        assert!(matches!(ran, IpeResult::Ok(())), "a built leaf runs to Ok");
    }
}

// ─── Subscription reconcile unit tests ──────────────────────────────────────

// Every TEA loop re-evaluates `subscriptions(model)` after each update (and the
// Web session driver on each page entry). A still-requested `Sub.every` must
// keep its timer and phase across those re-evaluations, or a loop updating
// faster than the interval never sees a tick. Paused tokio time makes each
// expected tick instant exact.
#[cfg(all(test, feature = "tokio", not(target_arch = "wasm32")))]
mod sub_reconcile_tests {
    use super::*;

    use std::time::Duration;
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Tick {
        Fast,
        Slow,
        A,
        B,
    }

    type Runtime = SubRuntime<Tick, UnboundedSender<WorkerEvent<Tick>>>;

    fn runtime() -> (Runtime, UnboundedReceiver<WorkerEvent<Tick>>) {
        let (tx, rx) = unbounded_channel();
        (SubRuntime::new(tx, crate::threads::TripSink::new()), rx)
    }

    fn every(ms: i64, msg: Tick) -> IpeSub<Tick> {
        IpeSub::Every { ms, msg }
    }

    /// Every message already delivered, in delivery order.
    fn drain(rx: &mut UnboundedReceiver<WorkerEvent<Tick>>) -> Vec<Tick> {
        let mut out = Vec::new();
        while let Ok(WorkerEvent::Msg(msg)) = rx.try_recv() {
            out.push(msg);
        }
        out
    }

    async fn sleep_ms(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    /// A sink whose delivery crashes the task that calls it.
    #[derive(Clone)]
    struct PanickingSink;

    impl SubSink<Tick> for PanickingSink {
        #[allow(clippy::panic, clippy::manual_async_fn)] // the ticker's own crash
        fn deliver(&self, _msg: Tick) -> impl std::future::Future<Output = bool> + Send {
            async { panic!("ticker crash") }
        }

        fn emit(&self, _msg: Tick) {}
    }

    #[tokio::test(start_paused = true)]
    async fn a_crashed_ticker_ends_its_owner() {
        let ends = crate::threads::TripSink::new();
        let mut subs = SubRuntime::new(PanickingSink, ends.clone());
        subs.reconcile(every(100, Tick::A));
        let end = match ends.owner() {
            Ok(owner) => tokio::time::timeout(Duration::from_secs(10), owner.ended())
                .await
                .ok(),
            Err(_) => None,
        };
        assert!(
            matches!(
                end,
                Some(crate::threads::OwnerEnd::Panicked {
                    role: "Sub.every timer",
                    ..
                })
            ),
            "{end:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn re_evaluating_faster_than_the_interval_still_ticks() {
        let (mut subs, mut rx) = runtime();
        for _ in 0..20 {
            subs.reconcile(every(100, Tick::A));
            sleep_ms(50).await;
        }
        sleep_ms(10).await;
        // Ticks at 100, 200, …, 1000 ms; a reset per re-evaluation yields none.
        assert_eq!(drain(&mut rx), vec![Tick::A; 10]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_interval_fires_while_a_fast_one_drives_updates() {
        let (mut subs, mut rx) = runtime();
        let both = || IpeSub::Batch(vec![every(100, Tick::Fast), every(1000, Tick::Slow)]);
        subs.reconcile(both());
        let (mut fast, mut slow) = (0_u32, 0_u32);
        while fast < 25 {
            let received = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await;
            let Ok(Some(WorkerEvent::Msg(msg))) = received else {
                break;
            };
            match msg {
                Tick::Fast => fast += 1,
                Tick::Slow => slow += 1,
                Tick::A | Tick::B => {}
            }
            // Each delivered message is an update, which re-evaluates.
            subs.reconcile(both());
        }
        assert_eq!(fast, 25);
        // The 1000 ms timer fired at 1000 and 2000 ms, before the 25th fast tick.
        assert_eq!(slow, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_interval_stops_its_timer() {
        let (mut subs, mut rx) = runtime();
        subs.reconcile(IpeSub::Batch(vec![
            every(100, Tick::A),
            every(300, Tick::B),
        ]));
        assert_eq!(subs.live(), 2);
        subs.reconcile(every(100, Tick::A));
        assert_eq!(subs.live(), 1);
        sleep_ms(1010).await;
        assert_eq!(drain(&mut rx), vec![Tick::A; 10]);
        subs.reconcile(IpeSub::None);
        assert_eq!(subs.live(), 0);
        sleep_ms(1000).await;
        assert_eq!(drain(&mut rx), Vec::<Tick>::new());
    }

    #[tokio::test(start_paused = true)]
    async fn a_kept_interval_delivers_its_new_msg_without_a_phase_reset() {
        let (mut subs, mut rx) = runtime();
        subs.reconcile(every(100, Tick::A));
        sleep_ms(150).await;
        subs.reconcile(every(100, Tick::B));
        sleep_ms(60).await;
        // B is due at 200 ms, on the original phase; a restarted timer would
        // fire at 250 ms instead.
        assert_eq!(drain(&mut rx), vec![Tick::A, Tick::B]);
    }

    #[tokio::test(start_paused = true)]
    async fn one_interval_delivers_every_msg_requested_at_it() {
        let (mut subs, mut rx) = runtime();
        subs.reconcile(IpeSub::Batch(vec![
            every(100, Tick::A),
            every(100, Tick::B),
        ]));
        assert_eq!(subs.live(), 1);
        sleep_ms(110).await;
        assert_eq!(drain(&mut rx), vec![Tick::A, Tick::B]);
    }

    #[test]
    fn a_non_positive_interval_never_runs() {
        assert_eq!(EveryInterval::from_millis(0), None);
        assert_eq!(EveryInterval::from_millis(-5), None);
        let plan = SubPlan::of(IpeSub::Batch(vec![every(0, Tick::A), every(-1, Tick::B)]));
        assert!(plan.every.is_empty());
    }

    #[test]
    fn a_browser_delay_saturates_at_the_largest_honoured_one() {
        let delay = |ms| EveryInterval::from_millis(ms).map(EveryInterval::browser_delay_ms);
        assert_eq!(delay(1000), Some(1000));
        assert_eq!(delay(2_147_483_647), Some(2_147_483_647));
        assert_eq!(delay(2_147_483_648), Some(2_147_483_647));
        assert_eq!(delay(i64::MAX), Some(2_147_483_647));
    }
}

// ─── Terminal input dispatch unit tests ────────────────────────────────────

#[cfg(all(test, not(target_arch = "wasm32"), feature = "tui"))]
mod input_dispatch_tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    enum Msg {
        Key(String),
        Line(String),
    }

    fn manager() -> SubManager<Msg> {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<CliEvent<Msg>>();
        SubManager::new(tx, crate::threads::TripSink::new())
    }

    #[test]
    fn every_active_handler_sees_the_input_in_subscription_order() {
        let mut mgr = manager();
        mgr.update(sub_batch(vec![
            tui_sub_on_key(|kind, _value| Msg::Key(kind)),
            tui_sub_on_key(|_kind, value| Msg::Key(value)),
            cli_sub_on_line(Msg::Line),
        ]));
        assert_eq!(
            mgr.key_msgs("char", "x"),
            vec![Msg::Key("char".into()), Msg::Key("x".into())]
        );
        assert_eq!(mgr.line_msgs("hello"), vec![Msg::Line("hello".into())]);
    }

    #[test]
    fn input_with_no_active_handler_is_unobserved() {
        let mut mgr = manager();
        mgr.update(sub_none());
        assert!(mgr.key_msgs("char", "x").is_empty());
        assert!(mgr.line_msgs("hello").is_empty());
    }

    #[test]
    fn resubscribing_replaces_the_handler_set() {
        // A model whose `subscriptions` stops listening drops every handler.
        let mut mgr = manager();
        mgr.update(cli_sub_on_line(Msg::Line));
        assert_eq!(mgr.line_msgs("a").len(), 1);
        mgr.update(sub_none());
        assert!(mgr.line_msgs("a").is_empty());
        mgr.stop_all();
        assert!(mgr.key_msgs("char", "x").is_empty());
    }
}

// ─── Bounded terminal input unit tests ─────────────────────────────────────

#[cfg(all(test, not(target_arch = "wasm32"), feature = "tui"))]
mod bounded_input_tests {
    use super::*;
    use crate::tui::InputEnd;

    fn lines(input: &[u8], max: usize) -> Vec<BoundedLine> {
        let mut reader = std::io::BufReader::with_capacity(4, input);
        let mut out = Vec::new();
        while let Ok(Some(line)) = read_bounded_line(&mut reader, max) {
            out.push(line);
        }
        out
    }

    #[test]
    fn lines_within_the_cap_are_delivered_without_terminators() {
        assert_eq!(
            lines(b"ab\r\ncd\nef", 8),
            vec![
                BoundedLine::Line("ab".into(), InputEnd::Newline),
                BoundedLine::Line("cd".into(), InputEnd::Newline),
                BoundedLine::Line("ef".into(), InputEnd::Eof),
            ]
        );
    }

    #[test]
    fn a_line_at_exactly_the_cap_is_delivered() {
        assert_eq!(
            lines(b"abcd\n", 4),
            vec![BoundedLine::Line("abcd".into(), InputEnd::Newline)]
        );
        assert_eq!(
            lines(b"abcd\r\n", 4),
            vec![BoundedLine::Line("abcd".into(), InputEnd::Newline)]
        );
    }

    #[test]
    fn a_line_one_byte_past_the_cap_is_dropped_whole() {
        // The over-long line is consumed through its terminator; the next line
        // is read intact, never a truncated prefix of the dropped one.
        assert_eq!(
            lines(b"abcde\nok\n", 4),
            vec![
                BoundedLine::TooLong(InputEnd::Newline),
                BoundedLine::Line("ok".into(), InputEnd::Newline)
            ]
        );
        assert_eq!(
            lines(b"abcde", 4),
            vec![BoundedLine::TooLong(InputEnd::Eof)]
        );
    }

    #[test]
    fn a_non_utf8_line_is_reported() {
        assert_eq!(
            lines(&[0xff, b'\n'], 4),
            vec![BoundedLine::NotUtf8(InputEnd::Newline)]
        );
        assert_eq!(lines(&[0xff], 4), vec![BoundedLine::NotUtf8(InputEnd::Eof)]);
    }

    /// The events `pump_stdin_lines` sends for `input`, as `(kind, end)`.
    fn pumped(input: &[u8], max: usize) -> Vec<(&'static str, Option<InputEnd>)> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<CliEvent<()>>();
        let budget = InputBudget::new(16);
        let mut reader = std::io::BufReader::with_capacity(4, input);
        let _ = pump_stdin_lines(&mut reader, max, &budget, &tx, None);
        let mut out = Vec::new();
        while let Ok(event) = rx.try_recv() {
            out.push(match event {
                CliEvent::Line(_, end, _permit) => ("line", Some(end)),
                CliEvent::LineClosed(end, _permit) => ("closed", Some(end)),
                CliEvent::Eof => ("eof", None),
                CliEvent::Key(..)
                | CliEvent::Request(_)
                | CliEvent::Interrupt
                | CliEvent::Msg(())
                | CliEvent::PerformDone(())
                | CliEvent::Ended(_) => ("other", None),
            });
        }
        out
    }

    // Every line read reaches the loop, the dropped ones as `LineClosed`, so
    // an echoed Enter always ends the open prompt line. The non-UTF-8 line
    // that ends input is reported before `Eof`, and nothing after it is read.
    #[test]
    fn every_line_read_is_reported_before_input_ends() {
        assert_eq!(
            pumped(b"ok\nabcde\n\xff\nlater\n", 4),
            vec![
                ("line", Some(InputEnd::Newline)),
                ("closed", Some(InputEnd::Newline)),
                ("closed", Some(InputEnd::Newline)),
                ("eof", None),
            ]
        );
        // One step past: a non-UTF-8 last line ended by end of input echoed no
        // newline, and is reported so.
        assert_eq!(
            pumped(b"\xff", 4),
            vec![("closed", Some(InputEnd::Eof)), ("eof", None)]
        );
        assert_eq!(pumped(b"", 4), vec![("eof", None)]);
    }

    #[test]
    fn the_budget_blocks_past_its_capacity_until_a_permit_returns() {
        let budget = InputBudget::new(2);
        let first = budget.acquire(|| false);
        let second = budget.acquire(|| false);
        assert!(first.is_some() && second.is_some());
        // Full: a closed loop makes the waiting reader give up instead of queuing.
        assert!(budget.acquire(|| true).is_none());
        drop(first);
        assert!(budget.acquire(|| true).is_some());
    }
}

// A subscription source runs inside the scopes of the loop that starts it: a
// tracked body only while requested, a detached body past every re-evaluation.
#[cfg(all(test, feature = "web", feature = "jwt", not(target_arch = "wasm32")))]
mod source_scope_tests {
    use super::*;
    use crate::revocation::SessionBindings;
    use crate::web::pubsub::{
        SessionScope, broker, current_session_sid, session_bindings, sub_subscribe_topic,
        with_session,
    };
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

    /// The session sid and credential set a source body observes.
    type Seen = (String, Option<Arc<Mutex<SessionBindings>>>);

    type Runtime = SubRuntime<Seen, UnboundedSender<WorkerEvent<Seen>>>;

    /// How long a test waits before it counts a source as hung.
    const DEADLINE: Duration = Duration::from_secs(10);

    fn observe() -> Seen {
        (current_session_sid(), session_bindings())
    }

    /// Whether `seen` is the session `sid` with exactly the credential set `bindings`.
    fn binds_to(seen: &Seen, sid: &str, bindings: &Arc<Mutex<SessionBindings>>) -> bool {
        seen.0 == sid
            && seen
                .1
                .as_ref()
                .is_some_and(|set| Arc::ptr_eq(set, bindings))
    }

    fn runtime() -> (Runtime, UnboundedReceiver<WorkerEvent<Seen>>) {
        let (tx, rx) = unbounded_channel();
        (SubRuntime::new(tx, crate::threads::TripSink::new()), rx)
    }

    /// A source whose body waits for `gate`, then emits what it observes.
    fn observing(lifetime: fn(SourceBody) -> SourceTask, gate: Arc<Notify>) -> IpeSub<Seen> {
        IpeSub::Source(Box::new(move |emit: Arc<dyn Fn(Seen) + Send + Sync>| {
            lifetime(Box::pin(async move {
                gate.notified().await;
                emit(observe());
            }))
        }))
    }

    /// The next message the loop receives, or `None` once `within` passes.
    async fn next_msg(
        rx: &mut UnboundedReceiver<WorkerEvent<Seen>>,
        within: Duration,
    ) -> Option<Seen> {
        let Ok(Some(WorkerEvent::Msg(seen))) = tokio::time::timeout(within, rx.recv()).await else {
            return None;
        };
        Some(seen)
    }

    #[tokio::test]
    async fn tracked_source_runs_in_owner_scope() {
        let scope = SessionScope::new("sid-tracked".to_owned());
        let bindings = Arc::clone(scope.bindings());
        let gate = Arc::new(Notify::new());
        let (mut subs, mut rx) = runtime();
        with_session(&scope, || {
            subs.reconcile(observing(SourceTask::Tracked, Arc::clone(&gate)));
        });
        gate.notify_one();
        let seen = next_msg(&mut rx, DEADLINE).await;
        assert!(
            seen.is_some_and(|seen| binds_to(&seen, "sid-tracked", &bindings)),
            "a tracked source body runs inside the owning session's scope"
        );
    }

    #[tokio::test]
    async fn detached_source_outlives_reconcile_in_owner_scope() {
        let scope = SessionScope::new("sid-detached".to_owned());
        let bindings = Arc::clone(scope.bindings());
        let gate = Arc::new(Notify::new());
        let (mut subs, mut rx) = runtime();
        with_session(&scope, || {
            subs.reconcile(observing(SourceTask::Detached, Arc::clone(&gate)));
        });
        with_session(&scope, || subs.reconcile(IpeSub::None));
        gate.notify_one();
        let seen = next_msg(&mut rx, DEADLINE).await;
        assert!(
            seen.is_some_and(|seen| binds_to(&seen, "sid-detached", &bindings)),
            "a detached source body survives re-evaluation inside the owning session's scope"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tracked_source_stops_on_reconcile() {
        let scope = SessionScope::new("sid-stopped".to_owned());
        let gate = Arc::new(Notify::new());
        let (mut subs, mut rx) = runtime();
        with_session(&scope, || {
            subs.reconcile(observing(SourceTask::Tracked, Arc::clone(&gate)));
        });
        with_session(&scope, || subs.reconcile(IpeSub::None));
        gate.notify_one();
        let late = next_msg(&mut rx, Duration::from_millis(100)).await;
        assert!(late.is_none(), "re-evaluation stops a tracked source body");
    }

    #[tokio::test]
    async fn idle_and_detached_sources_count_as_live() {
        let gate = Arc::new(Notify::new());
        let (mut subs, _rx) = runtime();
        let idle: IpeSub<Seen> =
            IpeSub::Source(Box::new(|_emit: Arc<dyn Fn(Seen) + Send + Sync>| {
                SourceTask::Idle
            }));
        subs.reconcile(IpeSub::Batch(vec![
            observing(SourceTask::Tracked, Arc::clone(&gate)),
            observing(SourceTask::Detached, Arc::clone(&gate)),
            idle,
        ]));
        assert_eq!(
            subs.live(),
            3,
            "every requested source counts, whatever its lifetime"
        );
        subs.reconcile(IpeSub::None);
        assert_eq!(subs.live(), 0);
    }

    /// Reconciles `sub` in `scope`, publishes once on `topic`, and returns what
    /// the subscriber's `to_msg` observed.
    async fn topic_delivery(scope: &SessionScope, topic: &str, sub: IpeSub<Seen>) -> Option<Seen> {
        let (mut subs, mut rx) = runtime();
        with_session(scope, || subs.reconcile(sub));
        let receivers = broker::<u8>().publish(topic, 1, "sid-publisher", false);
        assert_eq!(receivers, 1, "the subscription is live before the publish");
        next_msg(&mut rx, DEADLINE).await
    }

    #[tokio::test]
    async fn sub_to_msg_binds_to_web_session() {
        let scope = SessionScope::new("sid-topic".to_owned());
        let bindings = Arc::clone(scope.bindings());
        let topic = "source-scope-topic";
        let sub = with_session(&scope, || {
            sub_subscribe_topic::<u8, Seen, _>(topic.to_owned(), |_| observe())
        });
        let seen = topic_delivery(&scope, topic, sub).await;
        assert!(
            seen.is_some_and(|seen| binds_to(&seen, "sid-topic", &bindings)),
            "a topic subscription's toMsg runs inside the owning session's scope"
        );
    }

    #[tokio::test]
    async fn sub_map_inherits_source_scope() {
        let scope = SessionScope::new("sid-mapped".to_owned());
        let bindings = Arc::clone(scope.bindings());
        let topic = "source-scope-mapped-topic";
        let sub = with_session(&scope, || {
            sub_map(
                sub_subscribe_topic::<u8, Seen, _>(topic.to_owned(), |_| observe()),
                |seen: Seen| seen,
            )
        });
        let seen = topic_delivery(&scope, topic, sub).await;
        assert!(
            seen.is_some_and(|seen| binds_to(&seen, "sid-mapped", &bindings)),
            "a mapped source runs inside the owning session's scope"
        );
    }
}

// Every subscription source returns its body as a `SourceTask`; only the loop
// starts it, through the scope carrier. Scans the production text of the
// runtime files that build a source.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod source_spawn_scan_tests {
    use std::iter::Peekable;
    use std::str::Chars;

    /// The runtime files that build a subscription source, by path under `src/`.
    const SOURCE_FILES: [(&str, &str); 5] = [
        ("web/pubsub.rs", include_str!("web/pubsub.rs")),
        ("http_stream.rs", include_str!("http_stream.rs")),
        ("ws_client.rs", include_str!("ws_client.rs")),
        ("js_port.rs", include_str!("js_port.rs")),
        ("tea.rs", include_str!("tea.rs")),
    ];

    /// Every task-starting name the production text of these files may hold,
    /// by file, enclosing fn and name: the loop's own starts through the task
    /// funnel, its stdin reader thread, the source closure the loop and
    /// `sub_map` invoke (a binding named `spawn`), and the one service task a
    /// socket runs on, which runs no user code. Sorted.
    const ADMITTED_SPAWNS: [(&str, &str, &str); 12] = [
        ("tea.rs", "add", "spawn"),
        ("tea.rs", "add", "spawn"),
        ("tea.rs", "apply", "spawn"),
        ("tea.rs", "apply", "spawn"),
        ("tea.rs", "console_app", "spawn_named"),
        ("tea.rs", "start_answered", "spawn_task"),
        ("tea.rs", "start_cmd", "spawn_task"),
        ("tea.rs", "sub_map_arc", "spawn"),
        ("tea.rs", "sub_map_arc", "spawn"),
        ("tea.rs", "sub_map_rc", "spawn"),
        ("tea.rs", "sub_map_rc", "spawn"),
        ("ws_client.rs", "start_socket", "spawn_service"),
    ];

    /// Source files under `src/` that build a subscription source and are not
    /// scanned: the browser broker, which has no tokio task to start.
    const UNSCANNED_SOURCE_FILES: [&str; 1] = ["wasm/pubsub.rs"];

    fn is_ident(c: char) -> bool {
        c.is_alphanumeric() || c == '_'
    }

    /// Skips a string literal's body, closing quote included.
    fn skip_string(chars: &mut Peekable<Chars<'_>>) {
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => return,
                _ => {}
            }
        }
    }

    /// Skips a raw string literal's body, closed by a quote and `hashes` hash signs.
    fn skip_raw_string(chars: &mut Peekable<Chars<'_>>, hashes: usize) {
        while let Some(c) = chars.next() {
            if c == '"' {
                let mut ahead = chars.clone();
                if (0..hashes).all(|_| ahead.next() == Some('#')) {
                    *chars = ahead;
                    return;
                }
            }
        }
    }

    /// Skips a block comment's body, nested comments included.
    fn skip_block_comment(chars: &mut Peekable<Chars<'_>>) {
        let mut depth = 1_usize;
        let mut last = ' ';
        while depth > 0 {
            let Some(c) = chars.next() else {
                return;
            };
            match (last, c) {
                ('/', '*') => {
                    depth = depth.saturating_add(1);
                    last = ' ';
                }
                ('*', '/') => {
                    depth = depth.saturating_sub(1);
                    last = ' ';
                }
                _ => last = c,
            }
        }
    }

    /// `src` with every comment blanked and every string or char literal emptied.
    fn code_only(src: &str) -> String {
        let mut out = String::with_capacity(src.len());
        let mut chars = src.chars().peekable();
        // The length and first char of the identifier the cursor is inside.
        let mut word = (0_usize, ' ');
        while let Some(c) = chars.next() {
            // `r"`, `br"` and `cr"` open a raw literal; `xr"` is an identifier.
            let raw_prefix = word.0 == 0 || (word.0 == 1 && matches!(word.1, 'b' | 'c'));
            word = match (c, chars.peek().copied()) {
                ('/', Some('/')) => {
                    if chars.by_ref().any(|skipped| skipped == '\n') {
                        out.push('\n');
                    }
                    (0, ' ')
                }
                ('/', Some('*')) => {
                    chars.next();
                    skip_block_comment(&mut chars);
                    out.push(' ');
                    (0, ' ')
                }
                ('"', _) => {
                    skip_string(&mut chars);
                    out.push_str("\"\"");
                    (0, ' ')
                }
                ('r', Some('#' | '"')) if raw_prefix => {
                    let mut hashes = 0_usize;
                    while chars.next_if_eq(&'#').is_some() {
                        hashes = hashes.saturating_add(1);
                    }
                    if chars.next_if_eq(&'"').is_some() {
                        skip_raw_string(&mut chars, hashes);
                        out.push_str("\"\"");
                    } else {
                        out.push('r');
                        out.extend(std::iter::repeat_n('#', hashes));
                    }
                    (0, ' ')
                }
                ('\'', Some('\\')) => {
                    chars.next();
                    chars.next();
                    let _closed = chars.by_ref().any(|skipped| skipped == '\'');
                    out.push_str("' '");
                    (0, ' ')
                }
                ('\'', Some(_)) if chars.clone().nth(1) == Some('\'') => {
                    chars.next();
                    chars.next();
                    out.push_str("' '");
                    (0, ' ')
                }
                _ => {
                    out.push(c);
                    match (is_ident(c), word.0) {
                        (false, _) => (0, ' '),
                        (true, 0) => (1, c),
                        (true, len) => (len.saturating_add(1), word.1),
                    }
                }
            };
        }
        out
    }

    /// The byte length of the bracketed attribute `s` starts with.
    fn bracket_span(s: &str) -> usize {
        let mut depth = 0_usize;
        for (at, c) in s.char_indices() {
            match c {
                '[' => depth = depth.saturating_add(1),
                ']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return at.saturating_add(1);
                    }
                }
                _ => {}
            }
        }
        s.len()
    }

    /// The byte length of the item `s` starts with.
    ///
    /// The item ends at its first top-level `;` or at the end of its first
    /// braced block.
    fn item_span(s: &str) -> usize {
        let mut depth = 0_usize;
        for (at, c) in s.char_indices() {
            match c {
                '{' => depth = depth.saturating_add(1),
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return at.saturating_add(1);
                    }
                }
                ';' if depth == 0 => return at.saturating_add(1),
                _ => {}
            }
        }
        s.len()
    }

    /// The comma-separated items of `list` at bracket depth zero.
    fn top_level_items(list: &str) -> Vec<&str> {
        let mut items = Vec::new();
        let mut depth = 0_usize;
        let mut start = 0_usize;
        for (at, c) in list.char_indices() {
            match c {
                '(' => depth = depth.saturating_add(1),
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    items.push(list.get(start..at).unwrap_or_default());
                    start = at.saturating_add(1);
                }
                _ => {}
            }
        }
        items.push(list.get(start..).unwrap_or_default());
        items
    }

    /// Whether the `cfg` attribute `attr` compiles its item only under test.
    ///
    /// Only a `test` predicate, or an `all(..)` with `test` among its own
    /// conjuncts, does; any other predicate (`any(test, ..)`, `not(test)`)
    /// keeps the item in production.
    fn gates_test(attr: &str) -> bool {
        let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
        let Some(predicate) = compact
            .strip_prefix("#[cfg(")
            .and_then(|rest| rest.strip_suffix(")]"))
        else {
            return false;
        };
        predicate == "test"
            || predicate
                .strip_prefix("all(")
                .and_then(|rest| rest.strip_suffix(')'))
                .is_some_and(|conjuncts| top_level_items(conjuncts).contains(&"test"))
    }

    /// `code` without the items a test-only `cfg` attribute gates.
    fn production(code: &str) -> String {
        let mut out = String::with_capacity(code.len());
        let mut rest = code;
        while let Some(at) = rest.find("#[cfg(") {
            let Some((before, attr_on)) = rest.split_at_checked(at) else {
                break;
            };
            out.push_str(before);
            let Some((attr, after)) = attr_on.split_at_checked(bracket_span(attr_on)) else {
                break;
            };
            if gates_test(attr) {
                rest = after.get(item_span(after)..).unwrap_or_default();
            } else {
                out.push_str(attr);
                rest = after;
            }
        }
        out.push_str(rest);
        out
    }

    /// The name of the last `fn` declared before byte `at` of `code`.
    fn enclosing_fn(code: &str, at: usize) -> &str {
        let head = code.get(..at).unwrap_or_default();
        let mut end = head.len();
        while let Some(found) = head.get(..end).and_then(|h| h.rfind("fn")) {
            end = found;
            let before = head.get(..found).and_then(|h| h.chars().next_back());
            let after = head.get(found.saturating_add(2)..).unwrap_or_default();
            if before.is_none_or(|c| !is_ident(c)) && after.starts_with(char::is_whitespace) {
                let name = after.trim_start();
                let len = name.find(|c: char| !is_ident(c)).unwrap_or(name.len());
                if len > 0 {
                    return name.get(..len).unwrap_or_default();
                }
            }
        }
        ""
    }

    /// Whether `ident` names a way to start a task or thread: `spawn` (a free
    /// fn, a method, a re-export, an alias source) or any `spawn_*`.
    fn starts_a_task(ident: &str) -> bool {
        ident == "spawn" || ident.starts_with("spawn_")
    }

    /// Every task-starting identifier of `code` with its enclosing fn.
    fn spawn_idents(code: &str) -> Vec<(&str, &str)> {
        let mut found = Vec::new();
        let mut start: Option<usize> = None;
        let mut prev_ident = false;
        for (at, c) in code
            .char_indices()
            .chain(std::iter::once((code.len(), ' ')))
        {
            let ident = is_ident(c);
            match (ident, prev_ident, start) {
                (true, false, _) => start = Some(at),
                (false, true, Some(from)) => {
                    let word = code.get(from..at).unwrap_or_default();
                    if starts_a_task(word) {
                        found.push((enclosing_fn(code, from), word));
                    }
                    start = None;
                }
                _ => {}
            }
            prev_ident = ident;
        }
        found
    }

    /// Every production task-starting identifier in `files`, by file, enclosing
    /// fn and name, sorted.
    fn spawn_sites(files: &[(&str, &str)]) -> Vec<(String, String, String)> {
        let mut found: Vec<(String, String, String)> = files
            .iter()
            .flat_map(|&(file, src)| {
                let code = production(&code_only(src));
                spawn_idents(&code)
                    .into_iter()
                    .map(|(name, word)| (file.to_owned(), name.to_owned(), word.to_owned()))
                    .collect::<Vec<_>>()
            })
            .collect();
        found.sort();
        found
    }

    /// Every runtime source file, by path under `src/` with `/` separators.
    fn runtime_sources() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut pending = vec![root.clone()];
        let mut files = Vec::new();
        while let Some(dir) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for path in entries.flatten().map(|entry| entry.path()) {
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs")
                    && let (Ok(rel), Ok(src)) =
                        (path.strip_prefix(&root), std::fs::read_to_string(&path))
                {
                    let rel: Vec<String> = rel
                        .components()
                        .map(|part| part.as_os_str().to_string_lossy().into_owned())
                        .collect();
                    files.push((rel.join("/"), src));
                }
            }
        }
        files
    }

    #[test]
    fn sub_sources_never_spawn() {
        let admitted: Vec<(String, String, String)> = ADMITTED_SPAWNS
            .iter()
            .map(|&(file, name, word)| (file.to_owned(), name.to_owned(), word.to_owned()))
            .collect();
        assert_eq!(
            spawn_sites(&SOURCE_FILES),
            admitted,
            "a subscription source returns its body; only the loop starts it"
        );

        let tea = production(&code_only(include_str!("tea.rs")));
        let scoped: Vec<&str> = spawn_idents(&tea)
            .into_iter()
            .filter(|&(_, word)| word == "spawn_task")
            .map(|(name, _)| name)
            .collect();
        assert!(
            scoped.contains(&"start_answered"),
            "the loop starts sources and timers through the task funnel: {scoped:?}"
        );

        let source_types: Vec<&str> = tea
            .match_indices("type SubSpawn<M>")
            .filter_map(|(at, _)| tea.get(at..))
            .filter_map(|decl| decl.split(';').next())
            .collect();
        assert!(
            source_types.iter().any(|decl| decl.contains("SourceTask")),
            "the native source returns a typed task: {source_types:?}"
        );
        assert!(
            source_types.iter().all(|decl| !decl.contains("JoinHandle")),
            "no source returns a task handle: {source_types:?}"
        );
    }

    #[test]
    fn every_source_building_file_is_scanned() {
        let sources = runtime_sources();
        assert!(sources.len() > 3, "the scan walked the runtime sources");
        let unscanned: Vec<String> = sources
            .iter()
            .filter(|(_, src)| production(&code_only(src)).contains("IpeSub::Source("))
            .map(|(file, _)| file.clone())
            .filter(|file| {
                !SOURCE_FILES
                    .iter()
                    .any(|&(scanned, _)| scanned == file.as_str())
                    && !UNSCANNED_SOURCE_FILES.contains(&file.as_str())
            })
            .collect();
        assert!(
            unscanned.is_empty(),
            "a file that builds a subscription source joins `SOURCE_FILES`: {unscanned:?}"
        );
    }

    #[test]
    fn spawn_scan_sees_through_literals_and_test_modules() {
        let bare = "pub fn sub_fake() { IpeSub::Source(Box::new(move |emit| { \
                    tokio::spawn(async move {}); SourceTask::Idle })) }";
        assert_eq!(
            spawn_sites(&[("fake.rs", bare)]),
            vec![(
                "fake.rs".to_owned(),
                "sub_fake".to_owned(),
                "spawn".to_owned()
            )],
            "a bare spawn in a source constructor is found"
        );
        let quoted = r##"pub fn sub_quoted() {
    let s = "tokio::spawn(";
    let r = r#"tokio::spawn("#;
    let c = '"';
    // tokio::spawn(
    /* tokio::spawn( */
}
#[cfg(test)]
mod tests {
    fn t() { tokio::spawn(async {}); }
}
#[cfg(all(feature = "x", test))]
fn u() { tokio::spawn(async {}); }
"##;
        assert!(
            spawn_sites(&[("fake.rs", quoted)]).is_empty(),
            "a spawn in a literal, a comment, or a test-only item is not production code"
        );
    }

    #[test]
    fn spawn_scan_finds_every_way_to_start_a_task() {
        let starts = r##"
fn by_byte_raw() { let b = br#"x"y"#; tokio::spawn(async {}); }
fn by_c_raw() { let c = cr#"x"y"#; tokio::spawn(async {}); }
fn by_path() { tokio::task::spawn(async {}); }
fn by_alias() { use tokio::spawn as go; go(async {}); }
fn by_handle() { tokio::runtime::Handle::current().spawn(async {}); }
fn by_blocking() { tokio::task::spawn_blocking(|| ()); }
fn by_thread() { std::thread::spawn(|| ()); }
#[cfg(any(test, feature = "x"))]
fn by_any_test() { tokio::spawn(async {}); }
#[cfg(not(test))]
fn by_not_test() { tokio::spawn(async {}); }
"##;
        let found: Vec<(String, String)> = spawn_sites(&[("fake.rs", starts)])
            .into_iter()
            .map(|(_, name, word)| (name, word))
            .collect();
        let expected: Vec<(String, String)> = [
            ("by_alias", "spawn"),
            ("by_any_test", "spawn"),
            ("by_blocking", "spawn_blocking"),
            ("by_byte_raw", "spawn"),
            ("by_c_raw", "spawn"),
            ("by_handle", "spawn"),
            ("by_not_test", "spawn"),
            ("by_path", "spawn"),
            ("by_thread", "spawn"),
        ]
        .iter()
        .map(|&(name, word)| (name.to_owned(), word.to_owned()))
        .collect();
        assert_eq!(
            found, expected,
            "a task started by any path, alias, method or production cfg is found"
        );
    }

    /// One task abort guard, crate-private: nothing outside the runtime arms
    /// or stops a task.
    #[test]
    fn the_runtime_declares_one_crate_private_abort_guard() {
        let declared: Vec<(String, String)> = runtime_sources()
            .iter()
            .flat_map(|(file, src)| {
                production(&code_only(src))
                    .lines()
                    .filter(|line| line.contains("struct AbortOnDrop"))
                    .map(|line| (file.clone(), line.trim().to_owned()))
                    .collect::<Vec<_>>()
            })
            .collect();
        assert!(
            matches!(
                declared.as_slice(),
                [(file, line)] if file == "task.rs" && line.starts_with("pub(crate) struct")
            ),
            "{declared:?}"
        );
    }
}

#[cfg(all(test, not(target_arch = "wasm32"), feature = "tui"))]
mod field_ceiling_tests {
    const FORM: &str = include_str!("../../../stdlib/Ipe/Ui/Form.ipe");

    // A field a form accepts fits one terminal line at four UTF-8 bytes a
    // character, and a line the loop reads is within the task readers' ceiling,
    // so no accepted value is dropped by either reader.
    #[test]
    fn a_field_at_its_ceiling_fits_one_line() {
        let field_ceiling = FORM
            .split_once("\nfieldCeiling =\n")
            .and_then(|(_, body)| body.split_whitespace().next())
            .and_then(|digits| digits.parse::<usize>().ok());
        assert!(
            field_ceiling
                .and_then(|chars| chars.checked_mul(4))
                .is_some_and(|bytes| bytes <= super::MAX_LINE_BYTES),
            "Form.ipe fieldCeiling {field_ceiling:?} does not fit MAX_LINE_BYTES"
        );
        assert!(
            u64::try_from(super::MAX_LINE_BYTES)
                .is_ok_and(|bytes| bytes <= crate::io::LINE_CAP_BYTES),
            "a loop line is longer than the task readers accept"
        );
    }
}
