//! Ipe.Http.Server.Stream — server-side streaming HTTP responses (chunked / SSE).
//!
//! Mirror of `http_stream.rs`. Where `http_stream.rs` reads an upstream body
//! chunk-by-chunk, this writes a response body chunk-by-chunk to the client
//! over a long-lived connection.
//!
//! Integration with the axum server (server.rs):
//!
//!   1. `stream ct handler` registers the (E-erased) handler in the
//!      [`RequestStreams`] table of the `Server` request it runs in, under a
//!      fresh ticket, and returns a normal `ServerResponse` whose body is the
//!      sentinel `__ipe_stream:<ticket>`. This survives the `ServerResponse`
//!      bridge (which has no handler field).
//!
//!   2. `to_axum_response` (server.rs) hands the response body and that same
//!      request's table to `claim_streaming_sentinel`. A ticket resolves only
//!      in the table of the request that minted it, so a sentinel copied into
//!      another request's body names nothing there. On a hit it takes the
//!      handler, builds the response head through the one assembler every
//!      response goes through (`ServerResponseHead`), and only then
//!      `ServerPendingStream::serve`s: open a bounded mpsc channel, register
//!      the sender under a stream id, spawn the handler driving a
//!      `StreamWriter(id)`, and return the response whose body streams the
//!      channel (`Body::from_stream`). The head is held until the handler
//!      first emits, finishes, waits or ends, and is sent before the first
//!      chunk, as SSE requires. A refused head answers 500 and the handler
//!      never runs.
//!
//!   3. `emit chunk writer` resolves the id → sender and `send(chunk).await`s
//!      (bounded → backpressure). `finish writer` drops the sender (ends the
//!      stream). `withContentType` sets the content type of a head still held
//!      and fails once it is sent, so it comes before the handler emits or
//!      waits.
//!
//! `StreamWriter` is bridged (runtimeOpaqueTypes) so the runtime can construct
//! it and the stdlib's `case writer of StreamWriter raw` lowers onto it.
//!
//! The table lives and dies with its request: a handler the response never
//! claims (a middleware replaced the stream response) drops with it.

use super::*;
use std::collections::HashMap;
use std::future::Future;
use std::num::NonZeroU128;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// Ipe.Http.Server.Stream.StreamWriter — opaque writer handle. The variant name
/// matches the Ipê constructor so `case w of StreamWriter raw` lowers onto it.
#[derive(Clone, Copy, Debug)]
pub enum StreamWriter {
    StreamWriter(i64),
}

crate::stringify::show_row!("StreamWriter", Internals, [] StreamWriter, |_| "<Ipe.Http.Server.StreamWriter>".to_owned());

/// Handler with its Ipê error type E erased: the effect IS the emits, the
/// IpeResult is discarded (await`).
type ErasedStreamHandler =
    Arc<dyn Fn(StreamWriter) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// A `stream()`-registered handler waiting for its request to claim it.
struct PendingHandler {
    handler: ErasedStreamHandler,
    /// The credentials of the request that called `stream()`, which the
    /// served body inherits.
    credentials: crate::server::ChannelCredentials,
}

/// The content type a released head takes over the one it was built with.
type ReleasedHead = tokio::sync::oneshot::Receiver<Option<axum::http::HeaderValue>>;

/// A streamed response's head while it can still change.
struct HeldHead {
    content_type: Option<axum::http::HeaderValue>,
    release: tokio::sync::oneshot::Sender<Option<axum::http::HeaderValue>>,
}

/// A served stream as its writer reaches it. Dropping it releases the head, so
/// no way of ending a stream leaves its response unsent.
struct OpenStream {
    chunks: tokio::sync::mpsc::Sender<String>,
    /// `None` once the head was released.
    held_head: Option<HeldHead>,
}

impl OpenStream {
    /// Let the response head be sent; later calls do nothing.
    fn release_head(&mut self) {
        if let Some(head) = self.held_head.take() {
            // The receiver is gone only when the request was abandoned.
            let _ = head.release.send(head.content_type);
        }
    }
}

impl Drop for OpenStream {
    fn drop(&mut self) {
        self.release_head();
    }
}

fn stream_senders() -> &'static Mutex<HashMap<i64, OpenStream>> {
    static R: OnceLock<Mutex<HashMap<i64, OpenStream>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Release the head of stream `id`, when it is still open.
fn release_head(id: i64) {
    let mut streams = stream_senders()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(open) = streams.get_mut(&id) {
        open.release_head();
    }
    drop(streams);
}

static NEXT_STREAM_ID: AtomicI64 = AtomicI64::new(1);

const SENTINEL_PREFIX: &str = "__ipe_stream:";

/// Hex digits in the wire form of a ticket (128 bits, 4 per digit).
const TICKET_HEX_LEN: usize = 32;

/// Draws a mint makes before giving up on a zero or colliding ticket.
const MINT_ATTEMPTS: usize = 4;

/// Streams one request may hold pending at once.
const MAX_PENDING_STREAMS: usize = 4;

const OUTSIDE_REQUEST: &str = "Server.Stream.stream: called outside a Server request";
const AFTER_RESPONSE: &str = "Server.Stream.stream: called after its response was sent";
const MINT_EXHAUSTED: &str = "Server.Stream.stream: ticket mint exhausted";
const ENTROPY_UNAVAILABLE: &str = "Server.Stream.stream: entropy unavailable";
const CLIENT_DISCONNECTED: &str = "server.stream emit: client disconnected";
const CONTENT_TYPE_REFUSED: &str =
    "Server.Stream.withContentType: the content type is not a header value";
const HEAD_SENT: &str = "Server.Stream.withContentType: the response head is already sent; \
     call it before the handler emits or waits";

/// The refusal of a request registering one stream past the ceiling.
fn too_many_streams() -> String {
    format!("Server.Stream.stream: a request holds at most {MAX_PENDING_STREAMS} pending streams")
}

// Bounded channel — matches the streamChanBuffer (16). emit's
// `send().await` blocks when full → backpressure to the producer/relay.
const STREAM_CHAN_BUFFER: usize = 16;

/// The name a stream response body gives its pending handler.
///
/// Drawn from the OS CSPRNG and meaningful only in the table of the request
/// that minted it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct StreamTicket(NonZeroU128);

impl StreamTicket {
    /// Parses the exact wire form: 32 lowercase hex digits, value nonzero.
    fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != TICKET_HEX_LEN {
            return None;
        }
        let mut acc: u128 = 0;
        for &b in bytes {
            let digit = match b {
                b'0'..=b'9' | b'a'..=b'f' => char::from(b).to_digit(16)?,
                _ => return None,
            };
            acc = (acc << 4) | u128::from(digit);
        }
        NonZeroU128::new(acc).map(Self)
    }

    /// The response body that names this ticket.
    fn sentinel(self) -> String {
        format!("{SENTINEL_PREFIX}{:032x}", self.0.get())
    }
}

impl std::fmt::Debug for StreamTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamTicket(<opaque>)")
    }
}

/// Mints a fresh ticket from `source`, redrawing a zero or a `live` collision.
///
/// At most `MINT_ATTEMPTS` draws; then `Unavailable`. A failing source is
/// `Unavailable` at once.
fn mint_with<S, L>(mut source: S, live: L) -> Result<StreamTicket, IpeError>
where
    S: FnMut(&mut [u8; 16]) -> Result<(), crate::entropy::EntropyError>,
    L: Fn(StreamTicket) -> bool,
{
    for _ in 0..MINT_ATTEMPTS {
        let mut buf = [0u8; 16];
        source(&mut buf).map_err(|_| IpeError::unavailable(ENTROPY_UNAVAILABLE.to_owned()))?;
        if let Some(raw) = NonZeroU128::new(u128::from_le_bytes(buf)) {
            let ticket = StreamTicket(raw);
            if !live(ticket) {
                return Ok(ticket);
            }
        }
    }
    Err(IpeError::unavailable(MINT_EXHAUSTED.to_owned()))
}

/// The OS CSPRNG, the production ticket source.
fn os_entropy(buf: &mut [u8; 16]) -> Result<(), crate::entropy::EntropyError> {
    crate::entropy::fill_entropy(buf)
}

/// A request's stream table: open while its handler runs, served once its
/// response is claimed.
enum TableState {
    Open(HashMap<StreamTicket, PendingHandler>),
    Served,
}

/// The table one request and the tasks spawned on its behalf share.
type SharedTable = Arc<Mutex<TableState>>;

tokio::task_local! {
    /// The stream table of the `Server` request the current task handles.
    static REQUEST_STREAMS: SharedTable;
}

/// The stream handlers one `Server` request registered.
///
/// Created by the one request dispatch and consumed by the one claim of its
/// response, so a request claims at most once.
#[must_use]
pub struct RequestStreams(SharedTable);

impl RequestStreams {
    /// An open, empty table.
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(TableState::Open(HashMap::new()))))
    }

    /// Mark the table served and take the handlers it held.
    ///
    /// A `stream` call after this is refused.
    fn into_pending(self) -> HashMap<StreamTicket, PendingHandler> {
        let state = std::mem::replace(
            &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner),
            TableState::Served,
        );
        match state {
            TableState::Open(pending) => pending,
            TableState::Served => HashMap::new(),
        }
    }
}

impl Drop for RequestStreams {
    /// A request that ends without claiming its response (an upgraded
    /// socket, a failed handler, a dropped connection) serves its table too:
    /// a sub-task still carrying it registers nothing, and every handler it
    /// held drops here.
    fn drop(&mut self) {
        let unclaimed = std::mem::replace(
            &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner),
            TableState::Served,
        );
        drop(unclaimed);
    }
}

/// Run `request` with a fresh stream table in scope.
///
/// Returns the request's output beside the table it registered into.
pub(crate) async fn in_stream_scope<F: Future>(request: F) -> (F::Output, RequestStreams) {
    let streams = RequestStreams::new();
    let output = REQUEST_STREAMS.scope(Arc::clone(&streams.0), request).await;
    (output, streams)
}

/// `task`, run inside the stream table of the `Server` request its caller
/// handles, so a stream it registers belongs to that request.
///
/// The table is read when this is called, on the caller's task.
pub(crate) fn inherit_stream_scope<F: Future>(task: F) -> impl Future<Output = F::Output> {
    let table = REQUEST_STREAMS.try_with(Arc::clone).ok();
    async move {
        match table {
            Some(table) => REQUEST_STREAMS.scope(table, task).await,
            None => task.await,
        }
    }
}

/// Register `handler` in the current request's table under a fresh ticket.
///
/// Refused outside a request, after the request's response was claimed, and
/// past `MAX_PENDING_STREAMS`.
fn register(handler: ErasedStreamHandler) -> Result<StreamTicket, IpeError> {
    let table = REQUEST_STREAMS
        .try_with(Arc::clone)
        .map_err(|_| IpeError::invalid_input(OUTSIDE_REQUEST.to_owned()))?;
    let credentials = crate::server::ChannelCredentials::of_request();
    let mut state = table.lock().unwrap_or_else(PoisonError::into_inner);
    let TableState::Open(pending) = &mut *state else {
        return Err(IpeError::invalid_input(AFTER_RESPONSE.to_owned()));
    };
    if pending.len() >= MAX_PENDING_STREAMS {
        return Err(IpeError::invalid_input(too_many_streams()));
    }
    let ticket = mint_with(os_entropy, |t| pending.contains_key(&t))?;
    pending.insert(
        ticket,
        PendingHandler {
            handler,
            credentials,
        },
    );
    drop(state);
    Ok(ticket)
}

/// `content_type`, or the binary default for an empty one.
fn content_type_or_default(content_type: String) -> String {
    if content_type.is_empty() {
        "application/octet-stream".to_owned()
    } else {
        content_type
    }
}

/// Ipe.Http.Server.Stream.stream
///   : String -> (StreamWriter -> Task Error ()) -> Task Error Response
///
/// The Ipê codegen (Rust backend) lowers the handler argument as `StreamWriter`
/// because the HM type scheme uses the `StreamWriter` opaque type for
/// `Stream.emit` / `Stream.finish` / `Stream.withContentType`.  The user
/// closure receives a `StreamWriter` and passes it directly to those kernels.
///
/// The handler belongs to the `Server` request the task runs in. Outside one,
/// after that request's response was sent, or past `MAX_PENDING_STREAMS`
/// pending streams, the task fails `InvalidInput`; a ticket the OS CSPRNG
/// cannot mint fails `Unavailable`.
pub fn server_stream_stream<E, H>(content_type: String, handler: H) -> IpeTask<E, ServerResponse>
where
    E: crate::FromIpeError + Send + 'static,
    H: Fn(StreamWriter) -> IpeTask<E, ()> + Send + Sync + 'static,
{
    // Erase E: the table can't name the project's error type. The handler's
    // returned task is driven to completion; its result is dropped.
    let erased: ErasedStreamHandler = Arc::new(move |w: StreamWriter| {
        let task = handler(w);
        Box::pin(async move {
            let _ = task.await;
        }) as Pin<Box<dyn Future<Output = ()> + Send>>
    });
    let ct = content_type_or_default(content_type);
    Box::pin(async move {
        // Registered when the task runs, inside the request it answers, so the
        // handler is captured with that request's table and credentials.
        match register(erased) {
            Ok(ticket) => IpeResult::Ok(ServerResponse {
                status: 200,
                body: ticket.sentinel(),
                headers: HashMap::new(),
                contentType: ct,
                cookies: Vec::new(),
            }),
            Err(refusal) => IpeResult::Err(E::from_ipe_error(refusal)),
        }
    })
}

/// Ipe.Http.Server.Stream.emit : String -> StreamWriter -> Task Error ()
/// Sends the chunk + flushes (the channel feeds an unbuffered axum body).
/// emit-after-finish is a no-op.
pub fn server_stream_emit<E: From<String> + crate::FromUnavailable + Send + 'static>(
    chunk: String,
    writer: StreamWriter,
) -> IpeTask<E, ()> {
    let StreamWriter::StreamWriter(id) = writer;
    Box::pin(async move {
        let sender = stream_senders()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&id)
            .map(|open| {
                open.release_head();
                open.chunks.clone()
            });
        match sender {
            Some(tx) => match tx.send(chunk).await {
                Ok(()) => IpeResult::Ok(()),
                // Receiver dropped — client disconnected. Surface as an error so
                // a relay's forEachChunk fail-fast stops pulling the upstream.
                Err(_) => IpeResult::Err(E::from_unavailable(CLIENT_DISCONNECTED.to_owned())),
            },
            None => IpeResult::Ok(()),
        }
    })
}

/// Ipe.Http.Server.Stream.finish : StreamWriter -> Task Error ()
/// Idempotent — drops the sender (ends the body stream). Implicit at handler
/// return; explicit when the handler wants to release the connection early.
pub fn server_stream_finish<E: From<String> + Send + 'static>(
    writer: StreamWriter,
) -> IpeTask<E, ()> {
    let StreamWriter::StreamWriter(id) = writer;
    Box::pin(async move {
        stream_senders()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        IpeResult::Ok(())
    })
}

/// Set the content type of stream `id` while its head is held.
///
/// # Errors
///
/// `InvalidInput` for a value no header carries (non-ASCII, or a CR, LF or
/// other control byte than a tab), and once the head is sent.
fn set_content_type(id: i64, content_type: String) -> Result<(), IpeError> {
    let value = crate::server::parse_content_type(&content_type_or_default(content_type))
        .ok_or_else(|| IpeError::invalid_input(CONTENT_TYPE_REFUSED.to_owned()))?;
    let mut streams = stream_senders()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let Some(head) = streams
        .get_mut(&id)
        .and_then(|open| open.held_head.as_mut())
    else {
        return Err(IpeError::invalid_input(HEAD_SENT.to_owned()));
    };
    head.content_type = Some(value);
    drop(streams);
    Ok(())
}

/// Ipe.Http.Server.Stream.withContentType : String -> StreamWriter -> Task Error ()
///
/// Sets the response's `Content-Type`, over the one `stream` was given and any
/// header the response carries. The head is sent once the handler emits,
/// finishes or waits, so this comes first; afterwards, or for a value no header
/// carries, the task fails `InvalidInput`. An empty value means
/// `application/octet-stream`, as for `stream`.
pub fn server_stream_with_content_type<E: crate::FromIpeError + Send + 'static>(
    content_type: String,
    writer: StreamWriter,
) -> IpeTask<E, ()> {
    let StreamWriter::StreamWriter(id) = writer;
    Box::pin(async move {
        match set_content_type(id, content_type) {
            Ok(()) => IpeResult::Ok(()),
            Err(refusal) => IpeResult::Err(E::from_ipe_error(refusal)),
        }
    })
}

/// What a response body is to its request's stream table.
pub enum ServerStreamClaim {
    /// Names no stream: the body is served as it is.
    Buffered,
    /// The exact sentinel of a ticket the request held, whose handler this
    /// claim now holds.
    Stream(ServerPendingStream),
    /// Sentinel text the request cannot serve: a ticket it does not hold, or
    /// a held ticket's sentinel wrapped in other text. It has no body to send.
    Refused,
}

/// A claimed stream handler, run only by [`ServerPendingStream::serve`].
pub struct ServerPendingStream {
    handler: ErasedStreamHandler,
    credentials: crate::server::ChannelCredentials,
}

/// Claim the stream handler `body` names from the table of the request that
/// answers with it.
///
/// The claim marks the table served first, so every handler it does not claim
/// drops here. A body that starts with the sentinel prefix is
/// [`ServerStreamClaim::Stream`] only when the rest is exactly a ticket this
/// table held; any other prefixed body (malformed, foreign, already served) is
/// [`ServerStreamClaim::Refused`]. A body without the prefix that still
/// contains a held ticket's sentinel is [`ServerStreamClaim::Refused`] too, so
/// a live ticket never reaches the client.
#[must_use]
pub fn claim_streaming_sentinel(body: &str, streams: RequestStreams) -> ServerStreamClaim {
    let mut pending = streams.into_pending();
    if let Some(ticket_text) = body.strip_prefix(SENTINEL_PREFIX) {
        return StreamTicket::parse(ticket_text)
            .and_then(|ticket| pending.remove(&ticket))
            .map_or(ServerStreamClaim::Refused, |claimed| {
                ServerStreamClaim::Stream(ServerPendingStream {
                    handler: claimed.handler,
                    credentials: claimed.credentials,
                })
            });
    }
    if pending
        .keys()
        .any(|ticket| body.contains(&ticket.sentinel()))
    {
        ServerStreamClaim::Refused
    } else {
        ServerStreamClaim::Buffered
    }
}

impl ServerPendingStream {
    /// Serve the stream under `head`, which the shared response assembler built.
    ///
    /// The response is returned once the handler releases its head: at its
    /// first emit, finish or wait, or when it ends. A content type the handler
    /// set by then replaces the head's.
    ///
    /// Opens the bounded channel, registers its sender under a fresh stream id,
    /// spawns the handler driving a `StreamWriter(id)`, and returns the response
    /// whose body streams the channel. The head is sent before the first chunk,
    /// as SSE requires.
    ///
    /// A body opened under the credentials the request bound ends on a
    /// coalesced revocation and at the earliest deadline; the body ends and its
    /// handler is cancelled. A gate that
    /// cannot prove those credentials now answers 401 and never runs the
    /// handler (fail closed).
    ///
    /// The body ends once the server drains, and counts as live until it
    /// ends. The handler is one unit of shutdown work: it may finish within the
    /// grace, and is cancelled once the shutdown closes. A server already past
    /// its live or work ceiling answers 503 and never runs the handler. The
    /// handler lives no longer than its body, save that a body the drain ends
    /// leaves it to the grace.
    #[must_use]
    pub async fn serve(self, head: ServerResponseHead) -> axum::response::Response {
        use axum::response::IntoResponse;
        let (released, body) = match self.open(crate::server::shutdown::drain()) {
            Ok(opened) => opened,
            Err(refused) => return refused.into_response(),
        };
        // A stream that ended without releasing its head set no content type.
        let head = match released.await.ok().flatten() {
            Some(content_type) => head.with_content_type(content_type),
            None => Ok(head),
        };
        match head {
            Ok(head) => head.into_response(axum::body::Body::from_stream(body)),
            Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    /// Spawn the handler under `drain` and return the release of its head and
    /// the body that streams it.
    ///
    /// # Errors
    ///
    /// 401 for a gate that cannot prove the credentials; 503 past the live or
    /// work ceiling. Neither runs the handler.
    fn open(
        self,
        drain: crate::server::shutdown::Drain,
    ) -> Result<
        (
            ReleasedHead,
            impl futures_util::Stream<Item = Result<String, std::io::Error>> + Send + 'static,
        ),
        axum::http::StatusCode,
    > {
        let Self {
            handler,
            credentials,
        } = self;
        let Some(gate) = crate::server::ChannelGate::open(&credentials).ok() else {
            return Err(axum::http::StatusCode::UNAUTHORIZED);
        };
        let Some(live) = drain.hold() else {
            return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
        };
        let Ok(work) = drain.work() else {
            return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
        };
        let (tx, rx) = tokio::sync::mpsc::channel::<String>(STREAM_CHAN_BUFFER);
        let id = loop {
            let n = NEXT_STREAM_ID.fetch_add(1, Ordering::Relaxed);
            if n != 0 {
                break n;
            }
        };
        let (release, released) = tokio::sync::oneshot::channel();
        stream_senders()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                OpenStream {
                    chunks: tx,
                    held_head: Some(HeldHead {
                        content_type: None,
                        release,
                    }),
                },
            );
        let slot = StreamSlot(id);
        let Ok(handler) = spawn_stream_handler(handler, credentials, slot, work) else {
            return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
        };
        Ok((released, stream_body(rx, gate, drain, live, handler)))
    }
}

/// The stream table entry for one stream id, removed when the slot drops.
struct StreamSlot(i64);

impl Drop for StreamSlot {
    fn drop(&mut self) {
        stream_senders()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// Drive the stream handler `slot` names in its own task, under `work`.
///
/// The task runs inside the request's binding set, so a token the handler
/// verifies binds to this stream; on completion, once the shutdown cancels
/// it, or once the task is aborted, the slot's sender drops so the body
/// stream terminates even if the handler forgot to call `finish`. The task
/// runs outside the request's stream table, so a `stream` call inside the
/// handler is refused.
///
/// # Errors
///
/// No tokio runtime is running on the calling thread.
fn spawn_stream_handler(
    handler: ErasedStreamHandler,
    credentials: crate::server::ChannelCredentials,
    slot: StreamSlot,
    mut work: crate::server::shutdown::WorkGuard,
) -> Result<StreamHandler, crate::threads::ThreadRefused> {
    crate::threads::spawn_task(
        "stream handler",
        crate::threads::TaskScope::RuntimeOwned(
            "the handler runs in the credentials it is handed, outside the request's stream table",
        ),
        async move {
            let id = slot.0;
            let _ =
                work.unless_cancelled(credentials.scoped(|| {
                    releasing_head_on_wait(id, handler(StreamWriter::StreamWriter(id)))
                }))
                .await;
            drop(work);
            drop(slot);
        },
    )
}

/// `run`, releasing the head of stream `id` the first time it waits, so a
/// handler that waits for its first chunk never holds the response back.
fn releasing_head_on_wait(
    id: i64,
    mut run: Pin<Box<dyn Future<Output = ()> + Send>>,
) -> impl Future<Output = ()> + Send {
    let mut held = true;
    std::future::poll_fn(move |cx| {
        let polled = run.as_mut().poll(cx);
        if held && polled.is_pending() {
            held = false;
            release_head(id);
        }
        polled
    })
}

/// A running stream handler: aborted when dropped, joined when its body ends.
type StreamHandler = crate::threads::TaskHandle<()>;

/// The body's error for a handler that ended by a trip, a panic or a cancel.
fn handler_failed(unjoined: crate::threads::Unjoined) -> std::io::Error {
    let error = match unjoined {
        crate::threads::Unjoined::Trip(fault) => fault.to_ipe_error(),
        crate::threads::Unjoined::Ended(ended) => ended.into_error::<IpeError>("stream handler"),
    };
    std::io::Error::other(crate::ipe_error_message(error))
}

/// Leave `handler` to the shutdown's grace, its end joined and logged.
///
/// With no runtime to join on, the handler is aborted.
fn leave_to_grace(handler: StreamHandler) {
    let joiner = crate::threads::spawn_task(
        "stream handler grace",
        crate::threads::TaskScope::RuntimeOwned("a draining server's stream outlives its body"),
        async move {
            if let Err(unjoined) = handler.join_contained().await {
                crate::system::emit_runtime_log(
                    "stream",
                    &format!(
                        "a draining stream's handler failed: {}",
                        handler_failed(unjoined)
                    ),
                );
            }
        },
    );
    if let Ok(joiner) = joiner {
        joiner.detach(crate::threads::Detached::NoIpeCode(
            "it joins the stream handler and logs its end",
        ));
    }
}

/// A served stream's body: the handler's chunks until it ends, the gate denies, or the server drains.
///
/// `None` ends the body once every sender has dropped (finish / handler
/// exit), once the gate denies, or once the server drains; each drops the
/// receiver, and the end drops `live`. A body the drain ends leaves `handler`
/// to the grace; a denial, or a drop unended, aborts it; a handler that
/// ended by a trip, a panic or a cancel ends the body with an error, so the
/// stream never reads as complete. A chunk is
/// written only after the gate settles, so a credential the handler bound, or
/// a revocation already due, is proved before the chunk leaves.
fn stream_body(
    rx: tokio::sync::mpsc::Receiver<String>,
    gate: Option<crate::server::ChannelGate>,
    drain: crate::server::shutdown::Drain,
    live: crate::server::shutdown::LiveGuard,
    handler: StreamHandler,
) -> impl futures_util::Stream<Item = Result<String, std::io::Error>> + Send + 'static {
    futures_util::stream::unfold(
        (rx, gate, drain, live, Some(handler)),
        |(mut rx, mut gate, mut drain, live, handler)| async move {
            let handler = handler?;
            tokio::select! {
                biased;
                () = crate::server::channel_denial(&mut gate) => None,
                () = drain.wait() => {
                    leave_to_grace(handler);
                    None
                }
                chunk = rx.recv() => match chunk {
                    Some(chunk) if !crate::server::channel_unsettled(&mut gate) => {
                        Some((Ok(chunk), (rx, gate, drain, live, Some(handler))))
                    }
                    Some(_) => None,
                    None => match handler.join_contained().await {
                        Ok(()) => None,
                        Err(unjoined) => {
                            Some((Err(handler_failed(unjoined)), (rx, gate, drain, live, None)))
                        }
                    },
                },
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt as _;

    /// A served stream's body ends once the server drains, and its live count clears.
    #[tokio::test]
    async fn a_stream_body_ends_on_the_drain_and_releases_its_live_count() {
        let (armed, signals) = crate::server::shutdown::tests::armed_with(
            crate::server::shutdown::ShutdownPlan::bare("test"),
            std::time::Duration::from_secs(5),
            Arc::new(std::sync::atomic::AtomicI32::new(0)),
        );
        let drain = armed.drain();
        let live = drain.hold();
        assert!(live.is_some(), "a serving server admits the stream");
        let Some(live) = live else {
            return;
        };
        let (tx, rx) = tokio::sync::mpsc::channel::<String>(STREAM_CHAN_BUFFER);
        let handler = crate::threads::spawn_task(
            "ipe-test-idle",
            crate::threads::TaskScope::RuntimeOwned("test"),
            std::future::pending::<()>(),
        );
        assert!(handler.is_ok(), "a runtime is running");
        let Ok(handler) = handler else {
            return;
        };
        let idle = handler.abort_handle();
        let mut body = Box::pin(stream_body(rx, None, drain, live, handler));
        assert!(tx.send("chunk".to_owned()).await.is_ok());
        let first = body.next().await;
        assert!(matches!(first, Some(Ok(ref c)) if c == "chunk"));
        assert_eq!(armed.live_count(), 1, "an open body is live");
        assert!(
            signals
                .send(crate::server::shutdown::Signal::Terminate)
                .await
                .is_ok()
        );
        let end = tokio::time::timeout(std::time::Duration::from_secs(5), body.next()).await;
        assert!(matches!(end, Ok(None)), "the body ends on the drain");
        drop(body);
        assert_eq!(armed.live_count(), 0, "the ended body is no longer live");
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(
            !idle.is_finished(),
            "a body the drain ends leaves its handler to the grace"
        );
        drop(tx);
    }

    /// Raises the runtime's typed trip.
    fn tripped() {
        crate::core::trip(crate::core::RuntimeTrip::RecursionLimit)
    }

    /// A body whose handler tripped ends with an error, never as complete.
    #[tokio::test]
    async fn a_tripped_handler_ends_its_body_with_an_error() {
        let (armed, _signals) = crate::server::shutdown::tests::armed_with(
            crate::server::shutdown::ShutdownPlan::bare("test"),
            std::time::Duration::from_secs(5),
            Arc::new(std::sync::atomic::AtomicI32::new(0)),
        );
        let drain = armed.drain();
        let live = drain.hold();
        assert!(live.is_some(), "a serving server admits the stream");
        let Some(live) = live else {
            return;
        };
        let (tx, rx) = tokio::sync::mpsc::channel::<String>(STREAM_CHAN_BUFFER);
        let handler = crate::threads::spawn_task(
            "ipe-test-tripping",
            crate::threads::TaskScope::RuntimeOwned("test"),
            async move {
                let _sender = tx;
                tripped();
            },
        );
        assert!(handler.is_ok(), "a runtime is running");
        let Ok(handler) = handler else {
            return;
        };
        let mut body = Box::pin(stream_body(rx, None, drain, live, handler));
        let end = tokio::time::timeout(std::time::Duration::from_secs(5), body.next()).await;
        assert!(
            matches!(end, Ok(Some(Err(_)))),
            "a tripped handler ends its body with an error: {end:?}"
        );
        let after = tokio::time::timeout(std::time::Duration::from_secs(5), body.next()).await;
        assert!(matches!(after, Ok(None)), "the errored body then ends");
    }

    /// The kind and message of a refused task, or `None` when it succeeded.
    fn refusal<A>(result: IpeResult<IpeError, A>) -> Option<(IpeErrorKind, String)> {
        match result {
            IpeResult::Ok(_) => None,
            IpeResult::Err(e) => Some((
                crate::ipe_error_kind(e.clone()),
                crate::ipe_error_message(e),
            )),
        }
    }

    /// A stream handler still running when the shutdown closes is cancelled,
    /// and its sender is unregistered.
    #[tokio::test(start_paused = true)]
    async fn a_stream_handler_running_past_the_grace_is_cancelled_by_the_close() {
        let (armed, _signals) = crate::server::shutdown::tests::armed_with(
            crate::server::shutdown::ShutdownPlan::bare("test"),
            std::time::Duration::ZERO,
            Arc::new(std::sync::atomic::AtomicI32::new(0)),
        );
        let work = armed.drain().work();
        assert!(work.is_ok(), "an idle owner counts the handler");
        let Ok(work) = work else {
            return;
        };
        let entered = Arc::new(tokio::sync::Notify::new());
        let entering = Arc::clone(&entered);
        let handler: ErasedStreamHandler = Arc::new(move |_w: StreamWriter| {
            let entering = Arc::clone(&entering);
            Box::pin(async move {
                entering.notify_one();
                std::future::pending::<()>().await;
            }) as Pin<Box<dyn Future<Output = ()> + Send>>
        });
        let (tx, _rx) = tokio::sync::mpsc::channel::<String>(STREAM_CHAN_BUFFER);
        let id = loop {
            let n = NEXT_STREAM_ID.fetch_add(1, Ordering::Relaxed);
            if n != 0 {
                break n;
            }
        };
        stream_senders()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                OpenStream {
                    chunks: tx,
                    held_head: None,
                },
            );
        let task = spawn_stream_handler(
            handler,
            crate::server::ChannelCredentials::of_request(),
            StreamSlot(id),
            work,
        );
        assert!(task.is_ok(), "a runtime is running");
        let Ok(task) = task else {
            return;
        };
        let began =
            tokio::time::timeout(std::time::Duration::from_secs(1), entered.notified()).await;
        assert!(began.is_ok(), "the handler runs");
        let started = tokio::time::Instant::now();
        let _settled = armed.cancel_work().await;
        assert!(
            started.elapsed() < crate::server::shutdown::WORK_CANCEL_DEADLINE,
            "the cancelled handler releases its unit before the cancel deadline"
        );
        let ended = tokio::time::timeout(std::time::Duration::from_secs(1), task.joined()).await;
        assert!(
            matches!(ended, Ok(Ok(()))),
            "the close ends the handler task"
        );
        assert!(
            !stream_senders()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&id),
            "the cancelled handler's sender is unregistered"
        );
    }

    /// Sets its flag when the future holding it is dropped.
    struct DropFlag(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A handler that flags `entered` when it runs and `dropped` when its
    /// future drops, and otherwise never ends.
    fn pending_handler(
        entered: &Arc<std::sync::atomic::AtomicBool>,
        dropped: &Arc<std::sync::atomic::AtomicBool>,
    ) -> ErasedStreamHandler {
        let (entered, dropped) = (Arc::clone(entered), Arc::clone(dropped));
        Arc::new(move |_w: StreamWriter| {
            let entered = Arc::clone(&entered);
            let flag = DropFlag(Arc::clone(&dropped));
            Box::pin(async move {
                let _flag = flag;
                entered.store(true, Ordering::SeqCst);
                std::future::pending::<()>().await;
            }) as Pin<Box<dyn Future<Output = ()> + Send>>
        })
    }

    /// A dropped body aborts its handler: the handler's future drops, its
    /// work unit and its sender are released.
    #[tokio::test]
    async fn a_dropped_stream_body_aborts_its_handler() {
        use std::sync::atomic::AtomicBool;
        let (armed, _signals) = crate::server::shutdown::tests::armed_with(
            crate::server::shutdown::ShutdownPlan::bare("test"),
            std::time::Duration::from_secs(30),
            Arc::new(std::sync::atomic::AtomicI32::new(0)),
        );
        let entered = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let pending = ServerPendingStream {
            handler: pending_handler(&entered, &dropped),
            credentials: crate::server::ChannelCredentials::of_request(),
        };
        let opened = pending.open(armed.drain());
        assert!(opened.is_ok(), "a serving owner opens the stream");
        let Ok((_released, body)) = opened else {
            return;
        };
        let budget = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !entered.load(Ordering::SeqCst) {
            assert!(tokio::time::Instant::now() < budget, "the handler runs");
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(armed.work_in_flight(), 1, "the running handler is counted");
        drop(body);
        while !(dropped.load(Ordering::SeqCst) && armed.work_in_flight() == 0) {
            assert!(
                tokio::time::Instant::now() < budget,
                "a dropped body aborts its handler and releases its unit"
            );
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(armed.live_count(), 0, "the dropped body is no longer live");
    }

    /// A stream past the work ceiling answers 503 and never runs its handler.
    #[tokio::test]
    async fn a_stream_past_the_work_ceiling_is_refused_before_its_handler() {
        use std::sync::atomic::AtomicBool;
        let (armed, _signals) = crate::server::shutdown::tests::armed_with(
            crate::server::shutdown::ShutdownPlan::bare("test"),
            std::time::Duration::from_secs(30),
            Arc::new(std::sync::atomic::AtomicI32::new(0)),
        );
        armed.force_work_state(crate::server::shutdown::WORK_CEILING);
        let entered = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let pending = ServerPendingStream {
            handler: pending_handler(&entered, &dropped),
            credentials: crate::server::ChannelCredentials::of_request(),
        };
        let refused = pending.open(armed.drain()).err();
        assert_eq!(
            refused,
            Some(axum::http::StatusCode::SERVICE_UNAVAILABLE),
            "a full owner answers 503"
        );
        tokio::task::yield_now().await;
        assert!(!entered.load(Ordering::SeqCst), "the handler never runs");
        assert_eq!(armed.live_count(), 0, "a refused stream holds nothing");
    }

    /// A stream handler that emits nothing.
    fn idle(_w: StreamWriter) -> IpeTask<IpeError, ()> {
        Box::pin(async { IpeResult::Ok(()) })
    }

    /// A `stream` task with an idle handler.
    fn stream_idle() -> IpeTask<IpeError, ServerResponse> {
        server_stream_stream::<IpeError, _>("text/event-stream".to_owned(), idle)
    }

    /// The ticket whose value is `n`, or `None` for zero.
    fn ticket(n: u128) -> Option<StreamTicket> {
        NonZeroU128::new(n).map(StreamTicket)
    }

    /// `stream` refuses to register outside any `Server` request; inside one
    /// it registers.
    #[tokio::test]
    async fn stream_outside_a_server_request_is_refused() {
        assert_eq!(
            refusal(stream_idle().await),
            Some((IpeErrorKind::InvalidInput, OUTSIDE_REQUEST.to_owned()))
        );
        let (inside, streams) = in_stream_scope(stream_idle()).await;
        assert_eq!(refusal(inside), None);
        drop(streams);
    }

    /// A sub-task carried from a request registers before its response is
    /// claimed and is refused after.
    #[tokio::test]
    async fn a_stream_after_its_response_was_sent_is_refused() {
        let ((early, late), streams) = in_stream_scope(async {
            (
                inherit_stream_scope(stream_idle()),
                inherit_stream_scope(stream_idle()),
            )
        })
        .await;
        let early = early.await;
        assert!(
            matches!(early, IpeResult::Ok(_)),
            "a carried sub-task registers before the claim"
        );
        let IpeResult::Ok(registered) = early else {
            return;
        };
        assert!(registered.body.starts_with(SENTINEL_PREFIX));
        assert!(matches!(
            claim_streaming_sentinel("ok", streams),
            ServerStreamClaim::Buffered
        ));
        assert_eq!(
            refusal(late.await),
            Some((IpeErrorKind::InvalidInput, AFTER_RESPONSE.to_owned()))
        );
    }

    /// A request dropped without claiming its response releases every
    /// handler it held and refuses a sub-task still carrying its table.
    #[tokio::test]
    async fn a_request_dropped_unclaimed_serves_its_table() {
        let held = Arc::new(());
        let captured = Arc::clone(&held);
        let ((registered, late), streams) = in_stream_scope(async move {
            let registered = server_stream_stream::<IpeError, _>(
                "text/plain".to_owned(),
                move |_w: StreamWriter| {
                    let _keep = Arc::clone(&captured);
                    Box::pin(async { IpeResult::Ok(()) }) as IpeTask<IpeError, ()>
                },
            )
            .await;
            (registered, inherit_stream_scope(stream_idle()))
        })
        .await;
        assert_eq!(refusal(registered), None);
        assert_eq!(Arc::strong_count(&held), 2, "the pending handler holds it");
        drop(streams);
        assert_eq!(Arc::strong_count(&held), 1, "the unclaimed handler dropped");
        assert_eq!(
            refusal(late.await),
            Some((IpeErrorKind::InvalidInput, AFTER_RESPONSE.to_owned()))
        );
    }

    /// A request registers `MAX_PENDING_STREAMS` streams; the next is refused.
    #[tokio::test]
    async fn the_pending_stream_ceiling_refuses_one_past_the_limit() {
        let (outcomes, streams) = in_stream_scope(async {
            let mut outcomes = Vec::new();
            for _ in 0..=MAX_PENDING_STREAMS {
                outcomes.push(refusal(stream_idle().await));
            }
            outcomes
        })
        .await;
        drop(streams);
        let (allowed, past) = outcomes.split_at(MAX_PENDING_STREAMS);
        assert!(allowed.iter().all(Option::is_none), "{allowed:?}");
        assert_eq!(
            past,
            [Some((IpeErrorKind::InvalidInput, too_many_streams()))]
        );
    }

    /// The mint redraws a zero and a collision, refuses once its draws run
    /// out, and refuses a failing source at once.
    #[test]
    fn ticket_mint_redraws_zero_and_collisions_and_refuses_a_dead_source() {
        let draws = [0u128, 3, 9];
        let mut i = 0;
        let source = |buf: &mut [u8; 16]| {
            *buf = draws.get(i).copied().unwrap_or(0).to_le_bytes();
            i += 1;
            Ok(())
        };
        let minted = mint_with(source, |t| Some(t) == ticket(3));
        assert!(matches!(minted, Ok(t) if Some(t) == ticket(9)));

        let mut zero_draws = 0;
        let zeros = |buf: &mut [u8; 16]| {
            zero_draws += 1;
            *buf = [0; 16];
            Ok(())
        };
        let exhausted = mint_with(zeros, |_| false).map(|_| ());
        assert_eq!(zero_draws, MINT_ATTEMPTS);
        assert!(
            matches!(&exhausted, Err(e) if crate::ipe_error_kind(e.clone()) == IpeErrorKind::Unavailable)
        );
        assert!(
            matches!(&exhausted, Err(e) if crate::ipe_error_message(e.clone()) == MINT_EXHAUSTED)
        );

        let ones = |buf: &mut [u8; 16]| {
            *buf = [1; 16];
            Ok(())
        };
        let colliding = mint_with(ones, |_| true).map(|_| ());
        assert!(
            matches!(&colliding, Err(e) if crate::ipe_error_message(e.clone()) == MINT_EXHAUSTED)
        );

        let broken = |_: &mut [u8; 16]| Err(crate::entropy::EntropyError);
        let dead = mint_with(broken, |_| false).map(|_| ());
        assert!(
            matches!(&dead, Err(e) if crate::ipe_error_kind(e.clone()) == IpeErrorKind::Unavailable)
        );
        assert!(
            matches!(&dead, Err(e) if crate::ipe_error_message(e.clone()) == ENTROPY_UNAVAILABLE)
        );
    }

    /// A ticket parses only from exactly 32 lowercase hex digits naming a
    /// nonzero value; a minted ticket round-trips through its sentinel.
    #[test]
    fn ticket_parse_accepts_only_the_canonical_form() {
        let digits = "0123456789abcdef0123456789abcdef";
        assert!(StreamTicket::parse(digits).is_some());
        for refused in [
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "00000000000000000000000000000000",
            "+123456789abcdef0123456789abcdef",
            " 123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdeg",
            "",
        ] {
            assert!(StreamTicket::parse(refused).is_none(), "{refused:?}");
        }
        assert_eq!(
            StreamTicket::parse("00000000000000000000000000000001"),
            ticket(1)
        );
        let minted = mint_with(os_entropy, |_| false).ok();
        let back = minted.and_then(|t| {
            t.sentinel()
                .strip_prefix(SENTINEL_PREFIX)
                .and_then(StreamTicket::parse)
        });
        assert!(minted.is_some());
        assert_eq!(back, minted);
    }

    /// A ticket's `Debug` names no digit of its value.
    #[test]
    fn a_ticket_debug_renders_opaque() {
        let cd = |buf: &mut [u8; 16]| {
            *buf = [0xcd; 16];
            Ok(())
        };
        let minted = mint_with(cd, |_| false).ok();
        assert!(minted.is_some());
        let shown = format!("{minted:?}");
        assert_eq!(shown, "Some(StreamTicket(<opaque>))");
        assert!(!shown.contains("cdcd"));
    }

    /// `emit` to a writer whose client is gone fails `Unavailable`; to a live
    /// client it sends the chunk.
    #[tokio::test]
    async fn emit_after_client_disconnect_is_unavailable() {
        let id = NEXT_STREAM_ID.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(STREAM_CHAN_BUFFER);
        stream_senders()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                OpenStream {
                    chunks: tx,
                    held_head: None,
                },
            );
        let writer = StreamWriter::StreamWriter(id);
        let sent = server_stream_emit::<IpeError>("a".to_owned(), writer).await;
        assert_eq!(refusal(sent), None);
        assert_eq!(rx.recv().await.as_deref(), Some("a"));
        drop(rx);
        let gone = server_stream_emit::<IpeError>("b".to_owned(), writer).await;
        stream_senders()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        assert_eq!(
            refusal(gone),
            Some((IpeErrorKind::Unavailable, CLIENT_DISCONNECTED.to_owned()))
        );
    }

    /// An open stream whose head is still held, and that head's release.
    fn held_stream() -> (StreamWriter, ReleasedHead) {
        let id = NEXT_STREAM_ID.fetch_add(1, Ordering::Relaxed);
        let (tx, _rx) = tokio::sync::mpsc::channel::<String>(STREAM_CHAN_BUFFER);
        let (release, released) = tokio::sync::oneshot::channel();
        stream_senders()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                OpenStream {
                    chunks: tx,
                    held_head: Some(HeldHead {
                        content_type: None,
                        release,
                    }),
                },
            );
        (StreamWriter::StreamWriter(id), released)
    }

    /// `withContentType` refuses a value that could split or add a header, and
    /// keeps nothing of it.
    #[tokio::test]
    async fn with_content_type_refuses_a_value_no_header_can_carry() {
        let (writer, mut released) = held_stream();
        for refused in [
            "text/plain\r\nSet-Cookie: sid=forged",
            "text/plain\n",
            "text/plain\r",
            "text/\0plain",
            "text/\u{7f}",
            "text/\u{1b}",
            "text/\u{e9}",
        ] {
            let outcome =
                server_stream_with_content_type::<IpeError>(refused.to_owned(), writer).await;
            assert_eq!(
                refusal(outcome),
                Some((IpeErrorKind::InvalidInput, CONTENT_TYPE_REFUSED.to_owned())),
                "{refused:?}"
            );
        }
        let StreamWriter::StreamWriter(id) = writer;
        release_head(id);
        assert!(matches!(released.try_recv(), Ok(None)));
        drop(StreamSlot(id));
    }

    /// The content type set before the head is released travels with it; after
    /// that `withContentType` fails instead of doing nothing.
    #[tokio::test]
    async fn with_content_type_is_refused_once_the_head_is_sent() {
        let (writer, mut released) = held_stream();
        let StreamWriter::StreamWriter(id) = writer;
        let set = server_stream_with_content_type::<IpeError>("text/csv".to_owned(), writer).await;
        assert_eq!(refusal(set), None);
        release_head(id);
        assert!(matches!(released.try_recv(), Ok(Some(ref value)) if value == "text/csv"));
        let late =
            server_stream_with_content_type::<IpeError>("text/html".to_owned(), writer).await;
        assert_eq!(
            refusal(late),
            Some((IpeErrorKind::InvalidInput, HEAD_SENT.to_owned()))
        );
        drop(StreamSlot(id));
        let gone =
            server_stream_with_content_type::<IpeError>("text/html".to_owned(), writer).await;
        assert_eq!(
            refusal(gone),
            Some((IpeErrorKind::InvalidInput, HEAD_SENT.to_owned()))
        );
    }
}
