use crate::csp::{STYLE_NONCE_BYTES, StyleNonce};
use crate::dom::diff::{Patch, diff};
use crate::entropy::{EntropyError, fill_entropy};
use crate::frames::{EscapedPopups, PageAuthority};
use crate::html::{
    Attribute, Event, FormData, Html, RenderCtx, SessionMarks, StampedHtml, render_stamped,
};
use crate::inbound_authority::Authority;
use crate::retained::{Bytes, RetainedBytes, hash_table};
use std::collections::{HashMap, VecDeque};
use std::num::{NonZeroU64, NonZeroUsize};

/// Per-session handler index: maps `ipe-id` → (`event-name` → the cloneable
/// `Event` that owns the handler closure, via `Arc`).
///
/// Built once per `view` commit via [`build_index`]; thrown away and rebuilt
/// on every update cycle (the view function is the single source of truth).
///
/// The two-level shape lets [`Self::resolve`] / [`Self::resolve_form`] look up
/// by `&str` (`HashMap<String, _>: get(&str)` via `Borrow<str>`) without
/// heap-allocating throwaway key Strings on the wire-event hot path.
pub struct HandlerIndex<M> {
    map: HashMap<String, HashMap<String, Event<M>>>,
}

impl<M: Clone> HandlerIndex<M> {
    /// Resolve a wire event from the browser.
    ///
    /// - `OnMsg`   — returns the message directly (args ignored).
    /// - `OnString`— calls the closure with `args[0]` (or `""` if absent).
    /// - `OnBool`  — calls the closure with `args[0] == "true"` (or `false`).
    /// - `OnForm`  — dispatched via [`Self::resolve_form`]; returns `None` here.
    /// - `OnWidget`— a `CustomElement.node` up-event: runs the generated fail-closed seal
    ///   decode over `args[0]` (the posted encoded `up` value) and returns the
    ///   typed msg, or `None` when the payload does not decode to the declared
    ///   `up` type (the seal boundary's fail-closed drop — no partial value).
    ///
    /// Returns `None` when the ipe-id is unknown or the event name doesn't
    /// match any registered handler.
    #[must_use]
    pub fn resolve(&self, ipe_id: &str, event: &str, args: &[String]) -> Option<M> {
        match self.map.get(ipe_id)?.get(event)? {
            Event::OnMsg(_, m) => Some(M::clone(m)),
            Event::OnString(_, f) => Some(f(args.first().cloned().unwrap_or_default())),
            Event::OnBool(_, f) => Some(f(args.first().is_some_and(|s| s == "true"))),
            Event::OnForm(_, _) => None, // dispatched via resolve_form
            // `f` already returns `Option<M>` (`None` on a fail-closed seal
            // decode); a missing `args[0]` decodes the empty string, which the
            // total decoder rejects — still a clean drop, never a panic.
            Event::OnWidget(_, f) => f(args.first().cloned().unwrap_or_default()),
        }
    }

    /// Resolve a form-submit event. Distinct from [`Self::resolve`] because
    /// the `FormData` map arrives via the form-submission wire path, not the
    /// positional `args` slice.
    #[must_use]
    pub fn resolve_form(&self, ipe_id: &str, event: &str, fd: FormData) -> Option<M> {
        match self.map.get(ipe_id)?.get(event)? {
            Event::OnForm(_, f) => f(fd), // f already returns Option<M> (None on decode failure)
            _ => None,
        }
    }
}

impl<M: RetainedBytes> HandlerIndex<M> {
    /// The bytes this index keeps resident, each handler counted as a
    /// committed view counts it.
    fn resident_bytes(&self) -> Option<Bytes> {
        let table = Bytes::inline::<Self>()?
            .checked_add(hash_table::<(String, HashMap<String, Event<M>>)>(
                self.map.capacity(),
            )?)?;
        self.map.iter().try_fold(table, |acc, (id, events)| {
            let inner = acc
                .plus(id)?
                .checked_add(Bytes::inline::<HashMap<String, Event<M>>>()?)?
                .checked_add(hash_table::<(String, Event<M>)>(events.capacity())?)?;
            events.iter().try_fold(inner, |acc, (name, event)| {
                acc.plus(name)?.checked_add(event.handler_floor()?)
            })
        })
    }
}

/// Build a [`HandlerIndex`] by walking `root` and collecting every
/// `Attribute::Event` keyed by its element's `ipe-id` + event name.
///
/// Precondition: `assign_ipe_ids` must have been called on `root` first.
/// Elements without a `ipe-id` attribute (shouldn't happen after assignment)
/// are indexed under the empty-string key, which is harmless — no browser
/// event will carry an empty ipe-id.
#[must_use]
pub fn build_index<M: Clone>(root: &Html<M>) -> HandlerIndex<M> {
    let mut map = HashMap::new();
    walk(root, &mut map);
    HandlerIndex { map }
}

/// Walk the view tree iteratively with an explicit heap work-stack.
///
/// Native recursion here would overflow the (uncatchable) thread stack on a
/// deeply nested view — e.g. a comment/thread tree whose nesting depth scales
/// with attacker-influenced data. An explicit `Vec` work-list keeps
/// index-building O(nodes) in heap memory, bounded only by allocation.
fn walk<M: Clone>(root: &Html<M>, map: &mut HashMap<String, HashMap<String, Event<M>>>) {
    let mut stack: Vec<&Html<M>> = vec![root];
    while let Some(n) = stack.pop() {
        if let Html::HElement(_, attrs, kids) = n {
            let id = attrs
                .iter()
                .find_map(|a| match a {
                    Attribute::Attr(k, v) if k == "ipe-id" => Some(v.as_str()),
                    _ => None,
                })
                .unwrap_or_default();

            for a in attrs {
                if let Attribute::EventAttr(e) = a {
                    map.entry(id.to_string())
                        .or_default()
                        .insert(e.name().to_string(), e.clone());
                }
            }

            for c in kids {
                stack.push(c);
            }
        }
    }
}

// ─── render epochs ────────────────────────────────────────────────────────────

/// The renders every session keeps; a tab's pin keeps older ones in the soft tier.
///
/// An event resolves only against the handler index of the render its epoch
/// names, so one naming a render in neither refuses.
pub const RENDER_HISTORY_DEPTH: NonZeroUsize = NonZeroUsize::MIN.saturating_add(7);

/// The most renders the pinned soft tier keeps beyond the ring.
pub const PINNED_HISTORY_MAX: NonZeroUsize = NonZeroUsize::MIN.saturating_add(55);

/// The most renders one session keeps, the ring and the pinned tier together.
pub const RETAINED_MAX: NonZeroUsize =
    RENDER_HISTORY_DEPTH.saturating_add(PINNED_HISTORY_MAX.get());

/// The most browser tabs one session tracks, the least recent forgotten first.
pub const TAB_CAP: NonZeroUsize = NonZeroUsize::MIN.saturating_add(15);

/// The most handler-index bytes the pinned soft tier may hold.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PinnedRoom(pub Bytes);

/// A browser tab's identity: 128 random bits its page mints once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TabId(pub(crate) u128);

impl TabId {
    /// Read exactly 32 lowercase hex digits; anything else is `None`.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        let canonical = token.len() == 32
            && token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !canonical {
            return None;
        }
        u128::from_str_radix(token, 16).ok().map(Self)
    }

    /// The token [`Self::parse`] reads back: 32 lowercase hex digits.
    #[must_use]
    pub fn to_token(self) -> String {
        format!("{:032x}", self.0)
    }
}

/// The byte length of the longest well-formed epoch token.
///
/// That is 32 hex characters, a `.`, and at most 20 counter digits.
const EPOCH_TOKEN_MAX_LEN: usize = 53;

/// The number of hex characters that spell an [`Incarnation`].
const INCARNATION_HEX_LEN: usize = 32;

/// The random identity of one render history, minted when it starts.
///
/// The render counter restarts at 1 whenever a history is rebuilt (a store
/// restore, a process restart, a hot reload); the incarnation keeps a token
/// from an earlier history from aliasing a counter of the new one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Incarnation(u128);

/// The keys a new render history is born with.
///
/// They are its [`Incarnation`] and the [`StyleNonce`] its renders are
/// stamped with. [`Self::mint`] is the one place either is drawn, and it draws
/// them separately, so neither value says anything about the other. The keys
/// also carry the mount base the history's page links are joined to, the root
/// unless [`Self::under`] names another, the authority its page is served on,
/// unknown unless [`Self::serving`] names it, and whether a trusted frame's
/// popups may leave its sandbox, dropped unless [`Self::escaping`] holds them.
#[derive(Debug)]
pub struct SessionKeys {
    incarnation: Incarnation,
    style_nonce: StyleNonce,
    #[cfg(feature = "web-core")]
    base: crate::encoding::EncodedBase,
    page: PageAuthority,
    popups: EscapedPopups,
}

impl SessionKeys {
    /// Fresh keys from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`EntropyError`] when the OS yields no entropy; the caller
    /// refuses the session and never falls back to a fixed value.
    pub fn mint() -> Result<Self, EntropyError> {
        Self::mint_with(|buf| fill_entropy(buf))
    }

    /// Keys from two draws of `fill`: the incarnation first, then the nonce.
    fn mint_with(
        mut fill: impl FnMut(&mut [u8; STYLE_NONCE_BYTES]) -> Result<(), EntropyError>,
    ) -> Result<Self, EntropyError> {
        let mut incarnation = [0; STYLE_NONCE_BYTES];
        fill(&mut incarnation)?;
        let mut style_nonce = [0; STYLE_NONCE_BYTES];
        fill(&mut style_nonce)?;
        Ok(Self {
            incarnation: Incarnation(u128::from_be_bytes(incarnation)),
            style_nonce: StyleNonce::from_random_bytes(style_nonce),
            #[cfg(feature = "web-core")]
            base: crate::encoding::MountBase::root().encoded(),
            page: PageAuthority::Unknown,
            popups: EscapedPopups::Dropped,
        })
    }

    /// These keys, with the history's page links joined to `base`.
    #[cfg(feature = "web-core")]
    #[must_use]
    pub fn under(self, base: crate::encoding::EncodedBase) -> Self {
        Self { base, ..self }
    }

    /// These keys, with the history's page served on `page`.
    #[must_use]
    pub fn serving(self, page: PageAuthority) -> Self {
        Self { page, ..self }
    }

    /// These keys, with a trusted frame's popups held or dropped.
    #[must_use]
    pub fn escaping(self, popups: EscapedPopups) -> Self {
        Self { popups, ..self }
    }

    /// The marks every render of the history carries.
    fn marks(self) -> (Incarnation, SessionMarks) {
        let marks = SessionMarks::new(self.style_nonce).serving(self.page, self.popups);
        #[cfg(feature = "web-core")]
        let marks = marks.under(self.base);
        (self.incarnation, marks)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl SessionKeys {
    /// Keys no earlier call returned, from a counter instead of the CSPRNG.
    pub fn distinct() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = u128::from(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        Self {
            incarnation: Incarnation((n << 64) | 0x00c0_ffee),
            style_nonce: StyleNonce::from_random_bytes(
                (n.rotate_left(32) ^ 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c834).to_be_bytes(),
            ),
            #[cfg(feature = "web-core")]
            base: crate::encoding::MountBase::root().encoded(),
            page: PageAuthority::Unknown,
            popups: EscapedPopups::Dropped,
        }
    }
}

/// The server-minted identity of one committed render.
///
/// The client echoes it with every event, and the event resolves only against
/// the handler index of that render.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RenderEpoch {
    incarnation: Incarnation,
    n: NonZeroU64,
}

/// Why a client-echoed epoch token is not a [`RenderEpoch`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EpochParseError {
    /// The token is the empty string.
    Empty,
    /// The token is longer than any well-formed token.
    TooLong,
    /// The token is not 32 characters, a `.`, and a counter.
    BadShape,
    /// The incarnation is not 32 lowercase hex characters.
    BadHex,
    /// The counter is not a canonical decimal in `1..=u64::MAX`.
    BadCounter,
}

impl RenderEpoch {
    /// Parse a client-echoed `"<32 lowercase hex>.<decimal counter>"` token.
    ///
    /// # Errors
    ///
    /// Returns the [`EpochParseError`] naming the first rule the token breaks;
    /// the length ceiling is checked before any other work.
    pub fn parse(token: &str) -> Result<Self, EpochParseError> {
        if token.is_empty() {
            return Err(EpochParseError::Empty);
        }
        if token.len() > EPOCH_TOKEN_MAX_LEN {
            return Err(EpochParseError::TooLong);
        }
        let Some((hex, counter)) = token.split_once('.') else {
            return Err(EpochParseError::BadShape);
        };
        if hex.len() != INCARNATION_HEX_LEN {
            return Err(EpochParseError::BadShape);
        }
        if !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(EpochParseError::BadHex);
        }
        let bits = u128::from_str_radix(hex, 16).map_err(|_| EpochParseError::BadHex)?;
        let canonical = !counter.is_empty()
            && !counter.starts_with('0')
            && counter.bytes().all(|b| b.is_ascii_digit());
        if !canonical {
            return Err(EpochParseError::BadCounter);
        }
        let n = counter
            .parse::<u64>()
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or(EpochParseError::BadCounter)?;
        Ok(Self {
            incarnation: Incarnation(bits),
            n,
        })
    }

    /// The wire token, `"<32 lowercase hex>.<decimal counter>"`.
    #[must_use]
    pub fn to_token(&self) -> String {
        format!("{:032x}.{}", self.incarnation.0, self.n)
    }
}

/// The render counter would pass `u64::MAX`; the history must be dropped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EpochExhausted;

/// Why an epoch the client echoed has no handler index to resolve against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StaleEpoch {
    /// The epoch belongs to another render history.
    OtherIncarnation,
    /// The epoch is older than the retained history.
    Evicted,
    /// The epoch names a render that has not been committed.
    Future,
}

/// Why a page has no URL its own route table reads back to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderRefusal {
    /// The rendered path is claimed by an earlier route, so it would not
    /// read back to this page's route.
    Shadowed,
    /// A text param is empty, so its segment would vanish from the path.
    EmptySegment,
    /// A text param is `.` or `..`, which a client normalizes away.
    DotSegment,
    /// A float param is NaN or infinite, which no route param reads back.
    NonFinite,
    /// The rendered path is longer than `MAX_URL_COMPONENT_LEN`.
    TooLong,
    /// The route index or param count does not fit the table: the emitted
    /// renderer and the table disagree.
    NoRoute,
}

impl std::fmt::Display for RenderRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Shadowed => "the page's path is claimed by an earlier route",
            Self::EmptySegment => "an empty text cannot be a path segment",
            Self::DotSegment => "`.` and `..` cannot be path segments",
            Self::NonFinite => "a NaN or infinite float cannot be a path segment",
            Self::TooLong => "the page's path is too long",
            Self::NoRoute => "the page's route is not in the route table",
        })
    }
}

/// A routed page's path in the browser: the mount base, then the page's route.
///
/// Built only by `BrowserPath::of`, the one join of a base and a route path,
/// which the canonical redirect shares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserPath(String);

impl BrowserPath {
    /// The path text: the base, then the route's encoded segments.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(feature = "web-core")]
impl BrowserPath {
    /// The one join of a mount base and a page's route path.
    ///
    /// The base is empty or `/seg…` with no trailing `/`, and the route path
    /// starts with `/`, so the join never doubles a `/`.
    #[must_use]
    pub fn of(base: &crate::encoding::EncodedBase, route: &crate::web::route::RoutePath) -> Self {
        let mut text =
            String::with_capacity(base.as_str().len().saturating_add(route.as_str().len()));
        text.push_str(base.as_str());
        text.push_str(route.as_str());
        Self(text)
    }
}

/// The URL a committed page answers to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageUrl {
    /// A routed page whose route renders: the browser shows this path.
    Routed(BrowserPath),
    /// A single-page app: the browser's URL is never written.
    Unrouted,
    /// A routed page whose route does not render: the URL is left as it is.
    Unrenderable(RenderRefusal),
}

impl PageUrl {
    /// The path the browser is to show, when the page has one.
    ///
    /// The one serializer of a page's URL: every carrier the client reads
    /// takes the route from here.
    #[must_use]
    pub fn path(&self) -> Option<&str> {
        match self {
            Self::Routed(path) => Some(path.as_str()),
            Self::Unrouted | Self::Unrenderable(_) => None,
        }
    }
}

/// The epochs one [`Rendered::commit`] moved between, and the page's URL.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EpochStep {
    /// The epoch the client held before the commit.
    pub from: RenderEpoch,
    /// The epoch the commit minted.
    pub to: RenderEpoch,
    /// The URL of the committed page, minted with `to`.
    route: PageUrl,
}

impl EpochStep {
    /// The URL of the committed page.
    #[must_use]
    pub const fn route(&self) -> &PageUrl {
        &self.route
    }
}

/// One retained render: its counter, its handler index, and the index's
/// measure taken when the render was committed.
type RetainedRender<M> = (NonZeroU64, HandlerIndex<M>, Option<Bytes>);

/// The newest render each recent tab has posted an accepted event against.
///
/// Holds at most [`TAB_CAP`] tabs, the least recent first.
struct TabPins {
    pins: VecDeque<(TabId, NonZeroU64)>,
}

impl TabPins {
    fn new() -> Self {
        Self {
            pins: VecDeque::with_capacity(TAB_CAP.get()),
        }
    }

    /// Raise `tab`'s pin to `n`, never lowering it, and make `tab` the most recent.
    fn raise(&mut self, tab: TabId, n: NonZeroU64) {
        let held = self
            .pins
            .iter()
            .position(|(t, _)| *t == tab)
            .and_then(|at| self.pins.remove(at));
        let n = held.map_or(n, |(_, old)| old.max(n));
        while self.pins.len() >= TAB_CAP.get() {
            self.pins.pop_front();
        }
        self.pins.push_back((tab, n));
    }

    /// The oldest render any tab pins.
    fn floor(&self) -> Option<NonZeroU64> {
        self.pins.iter().map(|(_, n)| *n).min()
    }

    /// Forget every pin on a render older than `oldest`.
    fn drop_below(&mut self, oldest: NonZeroU64) {
        self.pins.retain(|(_, n)| *n >= oldest);
    }

    fn clear(&mut self) {
        self.pins.clear();
    }
}

/// The last committed view and the handler indexes of the retained renders.
///
/// The only way to install a new view is [`Self::commit`], which builds its
/// index and mints its epoch together, so no index can change without a new
/// epoch. A view and an index are immutable once committed, so each is
/// measured once, where it is installed, and the measure is kept beside it:
/// [`Self::resident_bytes`] reads those measures and walks no tree.
pub struct Rendered<M> {
    incarnation: Incarnation,
    marks: SessionMarks,
    current: NonZeroU64,
    last_view: Html<M>,
    /// The measure of `last_view`, written only where `last_view` is.
    view_bytes: Option<Bytes>,
    /// The ring of the last [`RENDER_HISTORY_DEPTH`] renders, preceded by the
    /// pinned soft tier; never longer than [`RETAINED_MAX`].
    history: VecDeque<RetainedRender<M>>,
    pins: TabPins,
    /// The URL of the current view, minted with its epoch.
    route: PageUrl,
}

impl<M: RetainedBytes> Rendered<M> {
    /// The bytes the current view and every retained handler index keep resident.
    ///
    /// Reads the measures taken at commit, so its cost is the retained render
    /// count, never the size of a view; a part with no measure makes it `None`.
    #[must_use]
    pub fn resident_bytes(&self) -> Option<Bytes> {
        self.resident_from(self.view_bytes, |(_, _, bytes)| *bytes)
    }

    /// The bytes [`Self::resident_bytes`] charges, measured afresh.
    ///
    /// Walks the current view and every retained index: the reference the
    /// commit-time measures are checked against.
    #[doc(hidden)]
    #[must_use]
    pub fn measured_fresh(&self) -> Option<Bytes> {
        self.resident_from(self.last_view.view_bytes(), |(_, index, _)| {
            index.resident_bytes()
        })
    }

    /// The resident total, given the current view's measure and how to
    /// measure each retained render's index.
    fn resident_from(
        &self,
        view: Option<Bytes>,
        index: impl Fn(&RetainedRender<M>) -> Option<Bytes>,
    ) -> Option<Bytes> {
        let spare = self.history.capacity().checked_sub(self.history.len())?;
        let base = Bytes::inline::<Self>()?
            .checked_add(self.marks.held_bytes()?)?
            .checked_add(Bytes::slots::<RetainedRender<M>>(spare)?)?
            .checked_add(Bytes::slots::<(TabId, NonZeroU64)>(
                self.pins.pins.capacity(),
            )?)?
            .checked_add(view?)?;
        self.history.iter().try_fold(base, |acc, render| {
            acc.checked_add(Bytes::inline::<NonZeroU64>()?)?
                .checked_add(Bytes::inline::<Option<Bytes>>()?)?
                .checked_add(index(render)?)
        })
    }
}

#[cfg(all(test, feature = "web", not(target_arch = "wasm32")))]
impl<M> Rendered<M> {
    /// Move the counter to its last value, so the next commit is exhausted.
    pub(crate) const fn exhaust(&mut self) {
        self.current = NonZeroU64::MAX;
    }
}

impl<M> Rendered<M> {
    /// The count of retained renders older than the ring.
    fn beyond_ring(&self) -> usize {
        self.history
            .len()
            .saturating_sub(RENDER_HISTORY_DEPTH.get())
    }

    /// Drop the pinned soft tier and every pin, leaving the ring.
    pub fn shed_pinned(&mut self) {
        for _ in 0..self.beyond_ring() {
            self.history.pop_front();
        }
        self.pins.clear();
    }
}

impl<M: Clone + RetainedBytes> Rendered<M> {
    /// The first render of a new history, at counter 1.
    ///
    /// `keys` are the history's for its whole life: no method replaces them.
    #[must_use]
    pub fn first(keys: SessionKeys, tree: Html<M>, route: PageUrl) -> Self {
        Self::starting_at(keys, NonZeroU64::MIN, tree, route)
    }

    fn starting_at(keys: SessionKeys, n: NonZeroU64, tree: Html<M>, route: PageUrl) -> Self {
        let (incarnation, marks) = keys.marks();
        let index = build_index(&tree);
        let index_bytes = index.resident_bytes();
        let mut history = VecDeque::with_capacity(RETAINED_MAX.get());
        history.push_back((n, index, index_bytes));
        Self {
            incarnation,
            marks,
            current: n,
            view_bytes: tree.view_bytes(),
            last_view: tree,
            history,
            pins: TabPins::new(),
            route,
        }
    }

    /// Install `tree` as the current view under a newly minted epoch.
    ///
    /// `route` is the committed page's URL: it is minted with the epoch, so
    /// no view is committed without one.
    ///
    /// Past the last [`RENDER_HISTORY_DEPTH`] renders, the oldest is kept only
    /// while it is the lowest tab pin or newer and the indexes beyond the ring
    /// fit `room`. The history never holds more than [`RETAINED_MAX`] renders,
    /// so it never grows past the capacity it starts with.
    ///
    /// # Errors
    ///
    /// Returns [`EpochExhausted`] when the counter would overflow; the view is
    /// left unchanged and the caller drops the whole history.
    pub fn commit(
        &mut self,
        tree: Html<M>,
        route: PageUrl,
        room: PinnedRoom,
    ) -> Result<EpochStep, EpochExhausted> {
        let from = self.epoch();
        let next = self.current.checked_add(1).ok_or(EpochExhausted)?;
        let index = build_index(&tree);
        let index_bytes = index.resident_bytes();
        while self.history.len() >= RETAINED_MAX.get() {
            self.history.pop_front();
        }
        self.history.push_back((next, index, index_bytes));
        self.evict_unpinned(room);
        self.current = next;
        self.view_bytes = tree.view_bytes();
        self.last_view = tree;
        self.route = route;
        Ok(EpochStep {
            from,
            to: self.epoch(),
            route: self.route.clone(),
        })
    }

    /// Evict from the oldest end until the ring and the pinned tier both hold.
    ///
    /// Every pin left names a retained render.
    fn evict_unpinned(&mut self, room: PinnedRoom) {
        while let Some(oldest) = self.history.front().map(|(n, _, _)| *n) {
            self.pins.drop_below(oldest);
            let beyond = self.beyond_ring();
            if beyond == 0 {
                break;
            }
            let pinned = self.pins.floor().is_some_and(|floor| oldest >= floor);
            if pinned && self.tier_bytes(beyond).is_some_and(|held| held <= room.0) {
                break;
            }
            self.history.pop_front();
        }
    }

    /// The measured bytes of the `beyond` oldest indexes; `None` when one has
    /// no measure.
    fn tier_bytes(&self, beyond: usize) -> Option<Bytes> {
        self.history
            .iter()
            .take(beyond)
            .try_fold(Bytes::ZERO, |acc, (_, _, bytes)| acc.checked_add((*bytes)?))
    }
}

impl<M: Clone> Rendered<M> {
    /// The epoch of the current view.
    #[must_use]
    pub const fn epoch(&self) -> RenderEpoch {
        RenderEpoch {
            incarnation: self.incarnation,
            n: self.current,
        }
    }

    /// The URL of the current view.
    #[must_use]
    pub const fn route(&self) -> &PageUrl {
        &self.route
    }

    /// The current view.
    #[must_use]
    pub const fn last_view(&self) -> &Html<M> {
        &self.last_view
    }

    /// A copy of the history's style nonce, for a render made before its
    /// commit takes the session lock again.
    #[must_use]
    pub fn stamp(&self) -> StyleNonce {
        self.marks.nonce.clone()
    }

    /// A copy of the history's render marks, for a render made before its
    /// commit takes the session lock again.
    #[must_use]
    pub fn marks(&self) -> SessionMarks {
        self.marks.clone()
    }

    /// The current view as the session's stamped markup.
    #[must_use]
    pub fn page(&self) -> StampedHtml {
        render_stamped(&self.last_view, &self.marks)
    }

    /// Withdraw the history's page authority unless `admitted`, the
    /// authority a rejoin was admitted under, names it; never widens.
    pub fn narrow_page(&mut self, admitted: Option<&Authority>) {
        self.marks.narrow_page(admitted);
    }

    /// The patches from the current view to `tree`, stamped for this session.
    #[must_use]
    pub fn diff_to(&self, tree: &Html<M>) -> Vec<Patch> {
        diff(&self.last_view, tree, &RenderCtx::Session(&self.marks))
    }

    fn index_at(&self, at: &RenderEpoch) -> Result<&HandlerIndex<M>, StaleEpoch> {
        if at.incarnation != self.incarnation {
            return Err(StaleEpoch::OtherIncarnation);
        }
        if at.n > self.current {
            return Err(StaleEpoch::Future);
        }
        self.history
            .iter()
            .find(|(n, _, _)| *n == at.n)
            .map(|(_, index, _)| index)
            .ok_or(StaleEpoch::Evicted)
    }

    /// Resolve a wire event against the handler index of the render `at`, and
    /// pin that render for `tab`.
    ///
    /// # Errors
    ///
    /// Returns the [`StaleEpoch`] variant when `at` names no retained render;
    /// it never falls back to the current index, and it pins nothing.
    pub fn resolve(
        &mut self,
        at: &RenderEpoch,
        tab: Option<TabId>,
        ipe_id: &str,
        event: &str,
        args: &[String],
    ) -> Result<Option<M>, StaleEpoch> {
        let msg = self.index_at(at)?.resolve(ipe_id, event, args);
        self.pin(tab, at);
        Ok(msg)
    }

    /// Resolve a form submit against the handler index of the render `at`, and
    /// pin that render for `tab`.
    ///
    /// # Errors
    ///
    /// Returns the [`StaleEpoch`] variant when `at` names no retained render;
    /// it never falls back to the current index, and it pins nothing.
    pub fn resolve_form(
        &mut self,
        at: &RenderEpoch,
        tab: Option<TabId>,
        ipe_id: &str,
        event: &str,
        fd: FormData,
    ) -> Result<Option<M>, StaleEpoch> {
        let msg = self.index_at(at)?.resolve_form(ipe_id, event, fd);
        self.pin(tab, at);
        Ok(msg)
    }

    /// Raise `tab`'s pin to `at`, which the caller has found retained.
    fn pin(&mut self, tab: Option<TabId>, at: &RenderEpoch) {
        if let Some(tab) = tab {
            self.pins.raise(tab, at.n);
        }
    }
}

// ─── tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;
    use crate::assign_ipe_ids;
    use crate::html::drawn_shape::{DRAWN_LEVELS, DrawnShape, Wide};

    #[derive(Clone, Debug, PartialEq)]
    enum Msg {
        Inc,
        Typed(String),
    }

    impl RetainedBytes for Msg {
        fn retained_bytes(&self) -> Option<Bytes> {
            let inline = Bytes::inline::<Self>()?;
            match self {
                Self::Inc => Some(inline),
                Self::Typed(text) => inline.plus_count(text.capacity()),
            }
        }
    }

    // A view with handlers is charged, and so is each retained handler
    // index, up to the history depth and no further.
    #[test]
    fn a_rendered_history_counts_its_view_and_every_index() {
        let mut rendered = Rendered::first(keys(), tree(), PageUrl::Unrouted);
        let first = rendered.resident_bytes().map(Bytes::get);
        let view = tree().view_bytes().map(Bytes::get);
        assert!(
            first.zip(view).is_some_and(|(all, v)| all > v),
            "{first:?} {view:?}"
        );
        let mut seen = Vec::new();
        for _ in 0..RENDER_HISTORY_DEPTH.get() + 4 {
            assert!(rendered.commit(tree(), PageUrl::Unrouted, ROOM).is_ok());
            seen.push(rendered.resident_bytes().map(Bytes::get));
        }
        let depth = RENDER_HISTORY_DEPTH.get();
        assert!(
            first < seen.first().copied().flatten(),
            "{first:?} {seen:?}"
        );
        assert!(seen.iter().all(Option::is_some), "{seen:?}");
        assert!(
            seen.iter()
                .skip(depth)
                .all(|n| *n == seen.get(depth - 1).copied().flatten()),
            "a full history holds steady: {seen:?}"
        );
    }

    /// The shared drawn source view of `lines` lines, one coloured run each;
    /// each line carries a click handler when `handlers` holds.
    fn drawn(lines: usize, handlers: bool) -> Html<Wide> {
        DrawnShape {
            depth: DRAWN_LEVELS,
            lines,
            runs: 1,
            escapes: 1,
            handlers,
            spare: false,
        }
        .build()
    }

    /// The bytes a full render history of `drawn(lines, handlers)` keeps
    /// resident beyond its current view.
    fn history_bytes(lines: usize, handlers: bool) -> Option<u64> {
        let mut rendered = Rendered::first(keys(), drawn(lines, handlers), PageUrl::Unrouted);
        for _ in 0..RENDER_HISTORY_DEPTH.get() {
            rendered
                .commit(drawn(lines, handlers), PageUrl::Unrouted, ROOM)
                .ok()?;
        }
        let all = rendered.resident_bytes()?.get();
        all.checked_sub(rendered.last_view().view_bytes()?.get())
    }

    // A full history evicts before it keeps, so it never reallocates past the
    // capacity it started with, and every slot it is charged for holds a render.
    #[test]
    fn a_full_history_keeps_its_starting_capacity() {
        let mut rendered = Rendered::first(keys(), tree(), PageUrl::Unrouted);
        let start = rendered.history.capacity();
        for _ in 0..RENDER_HISTORY_DEPTH.get() + 4 {
            assert!(rendered.commit(tree(), PageUrl::Unrouted, ROOM).is_ok());
        }
        assert_eq!(rendered.history.len(), RENDER_HISTORY_DEPTH.get());
        assert_eq!(rendered.history.capacity(), start);
    }

    // An element with no handler costs the render history nothing, so a drawn
    // view of handler-free elements is bounded by its view bytes alone.
    #[test]
    fn a_handler_free_element_adds_nothing_to_the_history() {
        let few = history_bytes(10, false);
        let many = history_bytes(1000, false);
        assert!(few.is_some(), "{few:?}");
        assert_eq!(few, many);
    }

    // Each retained render holds its own copy of every handler's message, so
    // an element with a handler costs the history at least the history depth
    // times the message's width: a per-element bound measured on the view
    // alone does not cover it.
    #[test]
    fn a_handler_element_costs_the_history_its_message_per_render() {
        let n = 100_usize;
        let held = history_bytes(n, true);
        let floor = n
            .checked_mul(RENDER_HISTORY_DEPTH.get())
            .and_then(|k| k.checked_mul(size_of::<Wide>()))
            .and_then(|f| u64::try_from(f).ok());
        assert!(
            held.zip(floor).is_some_and(|(h, f)| h >= f),
            "{held:?} < {floor:?}"
        );
    }

    fn tree() -> Html<Msg> {
        let mut t = Html::HElement(
            "div".into(),
            vec![],
            vec![
                Html::HElement(
                    "button".into(),
                    vec![Attribute::EventAttr(Event::OnMsg(
                        "click".into(),
                        Box::new(Msg::Inc),
                    ))],
                    vec![],
                ),
                Html::HElement(
                    "input".into(),
                    vec![Attribute::EventAttr(Event::OnString(
                        "input".into(),
                        std::sync::Arc::new(Msg::Typed),
                    ))],
                    vec![],
                ),
            ],
        );
        assign_ipe_ids(&mut t, "r");
        t
    }

    #[test]
    fn resolves_onmsg_and_onstring() {
        let idx = build_index(&tree());
        assert_eq!(idx.resolve("r_0_button", "click", &[]), Some(Msg::Inc));
        assert_eq!(
            idx.resolve("r_1_input", "input", &["hi".into()]),
            Some(Msg::Typed("hi".into()))
        );
        assert_eq!(idx.resolve("r_0_button", "input", &[]), None); // wrong event
        assert_eq!(idx.resolve("nope", "click", &[]), None); // unknown id
    }

    #[test]
    fn resolves_onbool() {
        let mut t = Html::HElement(
            "input".into(),
            vec![Attribute::EventAttr(Event::OnBool(
                "change".into(),
                std::sync::Arc::new(|b| {
                    if b {
                        Msg::Inc
                    } else {
                        Msg::Typed("off".into())
                    }
                }),
            ))],
            vec![],
        );
        assign_ipe_ids(&mut t, "r");
        let idx = build_index(&t);
        assert_eq!(idx.resolve("r", "change", &["true".into()]), Some(Msg::Inc));
        assert_eq!(
            idx.resolve("r", "change", &["false".into()]),
            Some(Msg::Typed("off".into()))
        );
    }

    #[test]
    fn resolves_onform() {
        let mut t = Html::HElement(
            "form".into(),
            vec![Attribute::EventAttr(Event::OnForm(
                "submit".into(),
                std::sync::Arc::new(|fd: FormData| {
                    Some(Msg::Typed(fd.get("name").cloned().unwrap_or_default()))
                }),
            ))],
            vec![],
        );
        assign_ipe_ids(&mut t, "r");
        let idx = build_index(&t);

        // resolve() returns None for OnForm; resolve_form() dispatches it.
        assert_eq!(idx.resolve("r", "submit", &[]), None);

        let mut fd = FormData::new();
        fd.insert("name".into(), "alice".into());
        assert_eq!(
            idx.resolve_form("r", "submit", fd),
            Some(Msg::Typed("alice".into()))
        );
    }

    // ui_on_submit_ only has a real impl under the `live` or `wasm-client`
    // feature; without it the stub returns NoAttribute and the test would panic.
    #[cfg(any(feature = "web", feature = "wasm-client"))]
    #[test]
    fn ui_on_submit_dispatches_via_onform_not_onraw() {
        use crate::ui::element::Attribute as UiAttribute;

        #[derive(serde::Deserialize, Default, PartialEq, Debug)]
        #[serde(default)]
        struct Creds {
            email: String,
            password: String,
        }

        let attr = crate::ui::helpers::ui_on_submit_(|c: Creds| {
            Msg::Typed(format!("{}:{}", c.email, c.password))
        });
        let html_attr = match attr {
            UiAttribute::AttrEvent(a) => a,
            other => panic!("expected AttrEvent, got {other:?}"),
        };
        let mut t = Html::HElement("form".into(), vec![html_attr], vec![]);
        assign_ipe_ids(&mut t, "r");
        let idx = build_index(&t);

        // Must dispatch via resolve_form (Event::OnForm), NOT resolve()
        // (which returns None for a submit event with no positional args).
        assert_eq!(idx.resolve("r", "submit", &[]), None);

        let mut fd = FormData::new();
        fd.insert("email".into(), "a@b.com".into());
        fd.insert("password".into(), "hunter2".into());
        assert_eq!(
            idx.resolve_form("r", "submit", fd),
            Some(Msg::Typed("a@b.com:hunter2".into()))
        );
    }

    // The `CustomElement.node` up-event: an `OnWidget` handler composes the fail-closed
    // seal decode over the posted string. A payload that decodes to the declared
    // `up` type dispatches the typed msg; one that does NOT is dropped whole
    // (`None`) — no partial value, no panic. This is the runtime proof of the
    // up-event seam's fail-closed contract (WP4, Security #2).
    #[cfg(feature = "json")]
    #[test]
    fn onwidget_up_event_decodes_fail_closed() {
        use crate::seal_codec::{SealLimits, seal_decode_serde};

        // A closed-ADT up type with serde derives (what a seal-legal type emits
        // in a Web program).
        #[derive(serde::Deserialize, Clone, Debug, PartialEq)]
        enum Up {
            Changed(String),
            Saved,
        }

        // The generated `OnWidget` closure shape: decode fail-closed, then map.
        let handler: std::sync::Arc<dyn Fn(String) -> Option<Msg> + Send + Sync> =
            std::sync::Arc::new(|payload: String| {
                match seal_decode_serde::<Up>(&payload, SealLimits::default()) {
                    Ok(Up::Changed(s)) => Some(Msg::Typed(s)),
                    Ok(Up::Saved) => Some(Msg::Inc),
                    Err(_) => None,
                }
            });

        let mut t = Html::HElement(
            "ipe-ce-deadbeef".into(),
            vec![Attribute::EventAttr(Event::OnWidget(
                "ipe-widget".into(),
                handler,
            ))],
            vec![],
        );
        assign_ipe_ids(&mut t, "r");
        let idx = build_index(&t);

        // A well-formed `Changed "hi"` payload decodes and dispatches.
        assert_eq!(
            idx.resolve("r", "ipe-widget", &[r#"{"Changed":"hi"}"#.into()]),
            Some(Msg::Typed("hi".into()))
        );
        // The nullary `Saved` variant.
        assert_eq!(
            idx.resolve("r", "ipe-widget", &[r#""Saved""#.into()]),
            Some(Msg::Inc)
        );
        // A payload that does NOT decode to `Up` is DROPPED — no partial value,
        // no panic. (Wrong tag, wrong shape, and a non-JSON string all drop.)
        assert_eq!(
            idx.resolve("r", "ipe-widget", &[r#"{"Bogus":1}"#.into()]),
            None
        );
        assert_eq!(idx.resolve("r", "ipe-widget", &["not json".into()]), None);
        assert_eq!(idx.resolve("r", "ipe-widget", &["{".into()]), None);
        // A missing arg decodes the empty string — still a clean drop.
        assert_eq!(idx.resolve("r", "ipe-widget", &[]), None);
    }

    #[test]
    fn onstring_empty_args_gives_default() {
        let mut t = Html::HElement(
            "input".into(),
            vec![Attribute::EventAttr(Event::OnString(
                "input".into(),
                std::sync::Arc::new(Msg::Typed),
            ))],
            vec![],
        );
        assign_ipe_ids(&mut t, "r");
        let idx = build_index(&t);
        // No args → closure receives ""
        assert_eq!(
            idx.resolve("r", "input", &[]),
            Some(Msg::Typed(String::new()))
        );
    }

    const INCARNATION: Incarnation = Incarnation(0x0123_4567_89ab_cdef_0011_2233_4455_6677);

    /// Keys with the fixed [`INCARNATION`].
    fn keys() -> SessionKeys {
        SessionKeys {
            incarnation: INCARNATION,
            style_nonce: StyleNonce::from_random_bytes([0x5c; STYLE_NONCE_BYTES]),
            #[cfg(feature = "web-core")]
            base: crate::encoding::MountBase::root().encoded(),
            page: PageAuthority::Unknown,
            popups: EscapedPopups::Dropped,
        }
    }

    /// A view whose first child button dispatches `Typed(label)` on click.
    fn labelled(label: &str) -> Html<Msg> {
        let mut t = Html::HElement(
            "div".into(),
            vec![],
            vec![Html::HElement(
                "button".into(),
                vec![Attribute::EventAttr(Event::OnMsg(
                    "click".into(),
                    Box::new(Msg::Typed(label.into())),
                ))],
                vec![],
            )],
        );
        assign_ipe_ids(&mut t, "r");
        t
    }

    const ROOM: PinnedRoom = PinnedRoom(Bytes::mib(2));
    const TAB: TabId = TabId(0xa);

    /// A click on the button of [`labelled`], rendered at `at`, by `tab`.
    fn click(
        r: &mut Rendered<Msg>,
        at: RenderEpoch,
        tab: Option<TabId>,
    ) -> Result<Option<Msg>, StaleEpoch> {
        r.resolve(&at, tab, "r_0_button", "click", &[])
    }

    /// Commit `count` further renders of [`labelled`], each within [`ROOM`].
    fn commits(r: &mut Rendered<Msg>, count: usize) {
        for _ in 0..count {
            assert!(r.commit(labelled("later"), PageUrl::Unrouted, ROOM).is_ok());
        }
    }

    /// The message a click on a render labelled `label` dispatches.
    fn typed(label: &str) -> Msg {
        Msg::Typed(label.into())
    }

    #[test]
    fn a_tabs_pin_keeps_its_render_past_the_ring() {
        let mut r = Rendered::first(keys(), labelled("e1"), PageUrl::Unrouted);
        let e1 = r.epoch();
        assert_eq!(click(&mut r, e1, Some(TAB)), Ok(Some(typed("e1"))));
        commits(&mut r, RENDER_HISTORY_DEPTH.get() + 4);
        assert_eq!(click(&mut r, e1, Some(TAB)), Ok(Some(typed("e1"))));
    }

    #[test]
    fn an_unpinned_render_leaves_at_the_ring() {
        let mut r = Rendered::first(keys(), labelled("e1"), PageUrl::Unrouted);
        let e1 = r.epoch();
        assert_eq!(click(&mut r, e1, None), Ok(Some(typed("e1"))));
        commits(&mut r, RENDER_HISTORY_DEPTH.get());
        assert_eq!(click(&mut r, e1, None), Err(StaleEpoch::Evicted));
        assert_eq!(r.history.len(), RENDER_HISTORY_DEPTH.get());
    }

    #[test]
    fn a_pin_never_resurrects_an_evicted_render() {
        let mut r = Rendered::first(keys(), labelled("e1"), PageUrl::Unrouted);
        let e1 = r.epoch();
        commits(&mut r, RENDER_HISTORY_DEPTH.get());
        assert_eq!(click(&mut r, e1, Some(TAB)), Err(StaleEpoch::Evicted));
        assert_eq!(r.pins.floor(), None);
        commits(&mut r, 1);
        assert_eq!(r.history.len(), RENDER_HISTORY_DEPTH.get());
    }

    #[test]
    fn the_pinned_tier_stops_at_its_count() {
        let mut r = Rendered::first(keys(), labelled("e1"), PageUrl::Unrouted);
        let e1 = r.epoch();
        let start = r.history.capacity();
        assert_eq!(click(&mut r, e1, Some(TAB)), Ok(Some(typed("e1"))));
        commits(&mut r, RETAINED_MAX.get() - 1);
        assert_eq!(r.history.len(), RETAINED_MAX.get());
        assert_eq!(click(&mut r, e1, None), Ok(Some(typed("e1"))));
        commits(&mut r, 1);
        assert_eq!(click(&mut r, e1, Some(TAB)), Err(StaleEpoch::Evicted));
        assert_eq!(r.pins.floor(), None);
        assert_eq!(r.history.len(), RENDER_HISTORY_DEPTH.get());
        assert_eq!(r.history.capacity(), start);
    }

    #[test]
    #[allow(clippy::expect_used)] // the view is measured and commits mint epochs
    fn the_pinned_tier_stops_at_its_bytes() {
        let lines = 50;
        let one = build_index(&drawn(lines, true))
            .resident_bytes()
            .expect("a measured index");
        let room = PinnedRoom(
            one.checked_add(one)
                .and_then(|two| two.checked_add(one))
                .expect("three indexes fit the count"),
        );
        let mut r = Rendered::first(keys(), drawn(lines, true), PageUrl::Unrouted);
        let e1 = r.epoch();
        assert!(matches!(
            r.resolve(&e1, Some(TAB), "x", "click", &[]),
            Ok(None)
        ));
        for _ in 0..RENDER_HISTORY_DEPTH.get() + 2 {
            r.commit(drawn(lines, true), PageUrl::Unrouted, room)
                .expect("commit");
            let held = r.tier_bytes(r.beyond_ring()).expect("measured");
            assert!(held <= room.0, "{held:?} > {:?}", room.0);
        }
        assert!(matches!(r.resolve(&e1, None, "x", "click", &[]), Ok(None)));
        r.commit(drawn(lines, true), PageUrl::Unrouted, room)
            .expect("commit");
        assert!(matches!(
            r.resolve(&e1, None, "x", "click", &[]),
            Err(StaleEpoch::Evicted)
        ));
        assert_eq!(r.history.len(), RENDER_HISTORY_DEPTH.get());
    }

    /// A message no measure walks.
    #[derive(Clone, Debug, PartialEq)]
    struct Unmeasured;

    impl RetainedBytes for Unmeasured {
        fn retained_bytes(&self) -> Option<Bytes> {
            None
        }
    }

    #[test]
    #[allow(clippy::expect_used)] // a commit below u64::MAX always mints an epoch
    fn an_unmeasured_render_never_enters_the_tier() {
        let view = || {
            let mut t: Html<Unmeasured> = Html::HElement(
                "button".into(),
                vec![Attribute::EventAttr(Event::OnMsg(
                    "click".into(),
                    Box::new(Unmeasured),
                ))],
                vec![],
            );
            assign_ipe_ids(&mut t, "r");
            t
        };
        let mut r = Rendered::first(keys(), view(), PageUrl::Unrouted);
        let e1 = r.epoch();
        assert_eq!(
            r.resolve(&e1, Some(TAB), "r", "click", &[]),
            Ok(Some(Unmeasured))
        );
        for _ in 0..RENDER_HISTORY_DEPTH.get() {
            r.commit(view(), PageUrl::Unrouted, ROOM).expect("commit");
        }
        assert_eq!(
            r.resolve(&e1, None, "r", "click", &[]),
            Err(StaleEpoch::Evicted)
        );
        assert_eq!(r.history.len(), RENDER_HISTORY_DEPTH.get());
    }

    #[test]
    fn a_pin_only_rises() {
        let mut r = Rendered::first(keys(), labelled("e1"), PageUrl::Unrouted);
        let e1 = r.epoch();
        commits(&mut r, 3);
        let e4 = r.epoch();
        assert_eq!(click(&mut r, e4, Some(TAB)), Ok(Some(typed("later"))));
        assert_eq!(click(&mut r, e1, Some(TAB)), Ok(Some(typed("e1"))));
        commits(&mut r, RENDER_HISTORY_DEPTH.get() + 4);
        assert_eq!(click(&mut r, e1, Some(TAB)), Err(StaleEpoch::Evicted));
        assert_eq!(r.history.front().map(|(n, _, _)| *n), Some(e4.n));
        assert_eq!(click(&mut r, e4, Some(TAB)), Ok(Some(typed("later"))));
    }

    #[test]
    fn the_pin_table_holds_at_most_tab_cap_tabs() {
        let mut r = Rendered::first(keys(), labelled("e1"), PageUrl::Unrouted);
        let e1 = r.epoch();
        assert_eq!(click(&mut r, e1, Some(TabId(0))), Ok(Some(typed("e1"))));
        commits(&mut r, 1);
        let e2 = r.epoch();
        for tab in (1_u128..).take(TAB_CAP.get()) {
            assert_eq!(
                click(&mut r, e2, Some(TabId(tab))),
                Ok(Some(typed("later")))
            );
        }
        assert_eq!(r.pins.pins.len(), TAB_CAP.get());
        commits(&mut r, RENDER_HISTORY_DEPTH.get() - 1);
        assert_eq!(click(&mut r, e1, None), Err(StaleEpoch::Evicted));
        assert_eq!(click(&mut r, e2, None), Ok(Some(typed("later"))));
    }

    #[test]
    fn shedding_returns_the_history_to_the_ring() {
        let mut r = Rendered::first(keys(), labelled("e1"), PageUrl::Unrouted);
        let e1 = r.epoch();
        assert_eq!(click(&mut r, e1, Some(TAB)), Ok(Some(typed("e1"))));
        commits(&mut r, RENDER_HISTORY_DEPTH.get() + 4);
        assert!(r.history.len() > RENDER_HISTORY_DEPTH.get());
        r.shed_pinned();
        assert_eq!(r.history.len(), RENDER_HISTORY_DEPTH.get());
        assert_eq!(r.pins.floor(), None);
        assert!(r.resident_bytes().is_some());
        assert_eq!(r.resident_bytes(), r.measured_fresh());
        assert_eq!(click(&mut r, e1, None), Err(StaleEpoch::Evicted));
    }

    fn token_with_counter(counter: &str) -> String {
        format!("{:032x}.{counter}", 0xabc_u128)
    }

    #[test]
    #[allow(clippy::expect_used)] // a commit below u64::MAX always mints an epoch
    fn ring_evicts_the_oldest_render_and_keeps_the_rest() {
        let mut r = Rendered::first(keys(), labelled("e1"), PageUrl::Unrouted);
        let e1 = r.epoch();
        let e2 = r
            .commit(labelled("e2"), PageUrl::Unrouted, ROOM)
            .expect("second commit")
            .to;
        for k in 3..=RENDER_HISTORY_DEPTH.get() + 1 {
            r.commit(labelled(&format!("e{k}")), PageUrl::Unrouted, ROOM)
                .expect("commit");
        }
        assert_eq!(
            r.resolve(&e1, None, "r_0_button", "click", &[]),
            Err(StaleEpoch::Evicted)
        );
        assert_eq!(
            r.resolve(&e2, None, "r_0_button", "click", &[]),
            Ok(Some(Msg::Typed("e2".into())))
        );
        let current = r.epoch();
        let latest = format!("e{}", RENDER_HISTORY_DEPTH.get() + 1);
        assert_eq!(
            r.resolve(&current, None, "r_0_button", "click", &[]),
            Ok(Some(Msg::Typed(latest)))
        );
    }

    #[test]
    #[allow(clippy::expect_used)] // the tokens are built well-formed
    fn future_and_other_incarnation_refuse_with_their_own_variant() {
        let mut r = Rendered::first(keys(), labelled("only"), PageUrl::Unrouted);
        let current = r.epoch().to_token();
        let (hex, _) = current.split_once('.').expect("a token has a dot");
        let future = RenderEpoch::parse(&format!("{hex}.2")).expect("future token");
        assert_eq!(
            r.resolve(&future, None, "r_0_button", "click", &[]),
            Err(StaleEpoch::Future)
        );
        let foreign = RenderEpoch::parse(&format!("{:032x}.1", 0xdead_u128)).expect("foreign");
        assert_eq!(
            r.resolve(&foreign, None, "r_0_button", "click", &[]),
            Err(StaleEpoch::OtherIncarnation)
        );
        assert_eq!(
            r.resolve_form(&foreign, None, "r_0_button", "submit", FormData::new()),
            Err(StaleEpoch::OtherIncarnation)
        );
    }

    #[test]
    fn epoch_parse_refuses_every_malformed_token_with_its_variant() {
        let hex = format!("{:032x}", 0xabc_u128);
        let cases: Vec<(String, EpochParseError)> = vec![
            (String::new(), EpochParseError::Empty),
            (format!("{}.1", hex.to_uppercase()), EpochParseError::BadHex),
            (format!("{:031x}A.1", 0xabc_u128), EpochParseError::BadHex),
            (format!("{:031x}.1", 0xabc_u128), EpochParseError::BadShape),
            (format!("{hex}0.1"), EpochParseError::BadShape),
            (format!("{hex}1"), EpochParseError::BadShape),
            (token_with_counter("0"), EpochParseError::BadCounter),
            (token_with_counter("01"), EpochParseError::BadCounter),
            (token_with_counter("+1"), EpochParseError::BadCounter),
            (token_with_counter(""), EpochParseError::BadCounter),
            (
                token_with_counter("18446744073709551616"),
                EpochParseError::BadCounter,
            ),
            (
                format!("{hex}.{}", "1".repeat(21)),
                EpochParseError::TooLong,
            ),
        ];
        for (token, want) in cases {
            assert_eq!(RenderEpoch::parse(&token), Err(want), "token {token:?}");
        }
        let longest = token_with_counter("18446744073709551615");
        assert_eq!(longest.len(), EPOCH_TOKEN_MAX_LEN);
        assert!(RenderEpoch::parse(&longest).is_ok());
    }

    #[test]
    #[allow(clippy::expect_used)] // the token was minted by `to_token`
    fn epoch_token_round_trips() {
        let mut r = Rendered::first(keys(), labelled("a"), PageUrl::Unrouted);
        let first = r.epoch();
        assert_eq!(RenderEpoch::parse(&first.to_token()), Ok(first));
        let step = r
            .commit(labelled("b"), PageUrl::Unrouted, ROOM)
            .expect("commit");
        assert_eq!(step.from, first);
        assert_eq!(RenderEpoch::parse(&step.to.to_token()), Ok(step.to));
        assert_ne!(step.from, step.to);
    }

    /// A commit takes the page's URL and hands it back with the epoch it
    /// mints; the step's route has no setter, so no step carries another.
    #[test]
    #[allow(clippy::expect_used)] // a fresh history commits
    fn commit_without_route_is_unconstructible() {
        let refused = PageUrl::Unrenderable(RenderRefusal::EmptySegment);
        let mut r = Rendered::first(keys(), labelled("a"), PageUrl::Unrouted);
        assert_eq!(r.route(), &PageUrl::Unrouted);
        let step = r
            .commit(labelled("b"), refused.clone(), ROOM)
            .expect("commit");
        assert_eq!(step.route(), &refused);
        assert_eq!(r.route(), &refused);
        assert_eq!(
            step.route().path(),
            None,
            "an unrenderable page has no path"
        );
        assert_eq!(
            PageUrl::Unrouted.path(),
            None,
            "an unrouted page has no path"
        );
    }

    /// The wasm client renders every frame of a mounted app, live, navigated
    /// or scrubbed by the debugger, through `render_frame`, which takes the
    /// page URL from the model it renders; `commit_view` commits that frame
    /// and writes its URL, and the location has one writer. A page-link click
    /// enters its path through `navigate_to`, whose frame pushes the URL, and
    /// popstate rewrites the entry the browser moved to.
    ///
    /// The wasm module compiles only for the browser, so its source is read.
    #[test]
    fn wasm_writes_the_url_of_every_frame_it_commits() {
        let src = include_str!("../wasm/mod.rs");
        let body_of = |sig: &str| {
            src.split_once(sig)
                .and_then(|(_, rest)| rest.split_once("\n}\n"))
                .map(|(body, _)| body)
                .unwrap_or_default()
        };
        // Fragments are matched with whitespace runs collapsed, so a re-format
        // that changes no meaning keeps every needle.
        let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let has = |hay: &str, needle: &str| flat(hay).contains(&flat(needle));
        assert_eq!(
            src.matches("(app.view)(").count(),
            1,
            "a mounted app's view is rendered only by `render_frame`"
        );
        let render = body_of("fn render_frame<");
        assert!(
            render.contains("(app.view)(model)") && render.contains("(router.url_of)(&model)"),
            "`render_frame` renders the model it takes the URL of"
        );
        assert!(
            !render.contains("app.model"),
            "`render_frame` never reads the committed model in place of the one it shows"
        );
        assert_eq!(
            src.matches("(router.url_of)(").count(),
            2,
            "a page URL is taken by `render_frame` and the mount only"
        );
        assert!(
            has(
                src,
                "frame: Frame<Msg>, target: Option<&StampedId>, push: bool,"
            ),
            "`commit_view` commits a rendered frame, never a bare tree"
        );
        assert!(
            body_of("fn commit_view<").contains("write_url(&url, push);"),
            "`commit_view` writes the URL of the frame it commits"
        );
        assert_eq!(
            src.matches("write_url(").count(),
            3,
            "the location is written by the committer and the mount only"
        );
        let writer = body_of("fn write_url(");
        for api in ["push_state_with_url(", "replace_state_with_url("] {
            assert_eq!(src.matches(api).count(), 1, "{api} has one caller");
            assert!(writer.contains(api), "{api} is called by `write_url`");
        }
        assert!(
            body_of("fn frozen_step<")
                .contains("app.overlay.as_ref().and_then(|ov| ov.scrub_step())"),
            "`frozen_step` reads the scrubber's held step"
        );
        assert!(
            has(
                body_of("fn flush<"),
                "if frozen_step(app).is_none() { let frame = render_frame(app, model);"
            ),
            "`flush` renders the live model only while no step is scrubbed"
        );
        let navigate = body_of("fn navigate_to<");
        assert!(
            has(
                navigate,
                "match frozen_step(app) { None => commit_view(app, render_frame(app, new_model), None, push),"
            ),
            "a navigation commits the live page only while no step is scrubbed"
        );
        assert_eq!(
            src.matches("navigate_to(").count(),
            2,
            "a navigation is entered by the popstate and page-link listeners only"
        );
        let link = body_of("fn attach_page_link_listener<");
        assert!(
            has(
                link,
                "if navigate_to(&app, &crate::web::route::located(Some(&href), &base), true) { ev.prevent_default(); }"
            ),
            "a page-link click enters its href as a pushed navigation, and takes the click from the browser only when a route entered it"
        );
        assert!(
            !link.contains("history") && !link.contains("_state"),
            "a page-link click writes no URL of its own"
        );
        assert!(
            has(
                body_of("fn attach_popstate_listener<"),
                "&crate::web::route::located(raw.as_deref(), &base), false,"
            ),
            "popstate rewrites the entry the browser moved to"
        );
        assert!(
            navigate.contains("Some(step) => flush_overlay_scrub(app, Some(step)),"),
            "a navigation during a scrub re-commits the scrubbed step and its URL"
        );
    }

    #[test]
    fn commit_at_the_last_counter_is_exhausted_and_keeps_the_view() {
        let mut r =
            Rendered::starting_at(keys(), NonZeroU64::MAX, labelled("last"), PageUrl::Unrouted);
        let before = r.epoch();
        assert_eq!(
            r.commit(labelled("past"), PageUrl::Unrouted, ROOM),
            Err(EpochExhausted)
        );
        assert_eq!(r.epoch(), before);
        assert_eq!(
            r.resolve(&before, None, "r_0_button", "click", &[]),
            Ok(Some(Msg::Typed("last".into())))
        );
    }

    /// The incarnation and the nonce come from two separate draws, and a
    /// failure of either draw refuses the keys.
    #[test]
    fn session_keys_are_two_draws() {
        assert!(SessionKeys::mint_with(|_| Err(EntropyError)).is_err());
        let mut calls = 0_u8;
        let second_fails = SessionKeys::mint_with(|buf| {
            calls += 1;
            buf.fill(calls);
            if calls == 2 {
                Err(EntropyError)
            } else {
                Ok(())
            }
        });
        assert!(second_fails.is_err(), "{second_fails:?}");

        let mut calls = 0_u8;
        let keys = SessionKeys::mint_with(|buf| {
            calls += 1;
            buf.fill(calls);
            Ok(())
        });
        assert_eq!(calls, 2);
        assert!(keys.is_ok(), "{keys:?}");
        let Ok(keys) = keys else {
            return;
        };
        assert_eq!(keys.incarnation, Incarnation(u128::from_be_bytes([1; 16])));
        assert_eq!(keys.style_nonce.as_token(), "02".repeat(16));

        let minted = SessionKeys::mint();
        assert!(minted.is_ok(), "{minted:?}");
        let Ok(minted) = minted else {
            return;
        };
        assert_ne!(
            format!("{:032x}", minted.incarnation.0),
            minted.style_nonce.as_token()
        );
    }
}
