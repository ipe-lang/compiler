//! Which builtin type a constructor head names, for every lowering path.
//!
//! [`Lowerer::head_kind`] is the one table: the annotation lowering
//! ([`Lowerer::ir_type_from_canon`]), the solved-type lowering
//! ([`Lowerer::ir_type_from_ty`]) and its JSON-payload form all match its
//! answer, so an annotated type and its solved form cannot name different heads.

use ipe_canon::ast as canon;
use ipe_diagnostics::{DResult, Feature, Span};
use ipe_intern::Symbol;
use ipe_ir::{IrType, ModPath, UiCtor, UiPlain};
use ipe_types::Ty;

use super::ui_msg_slots::{MsgArg, UiSlotCtor};
use super::{
    Lowerer, PROGRAM_CARRIER, ProgramShapeTag, bug, flip_fun_in_storage_element,
    float_key_rejected, unsupported,
};

/// What the head table reads of a type argument.
#[derive(Clone, Copy, Debug)]
pub(super) enum ArgShape {
    /// A constructor application, by its name.
    Con(Symbol),
    /// A type variable or a wildcard.
    Open,
    /// Any other form.
    Other,
}

/// A type representation the head table classifies.
pub(super) trait HeadArg {
    /// The shape of this type as a constructor argument.
    fn shape(&self) -> ArgShape;
}

impl HeadArg for Ty {
    fn shape(&self) -> ArgShape {
        match self {
            Self::Con { name, .. } => ArgShape::Con(*name),
            Self::Var(_) | Self::Wildcard => ArgShape::Open,
            Self::Unit | Self::Fun(..) | Self::Tuple(_) | Self::Record(..) => ArgShape::Other,
        }
    }
}

impl HeadArg for canon::Type {
    fn shape(&self) -> ArgShape {
        match self {
            Self::Con { name, .. } => ArgShape::Con(*name),
            Self::Var(_) | Self::Wildcard => ArgShape::Open,
            Self::Unit
            | Self::Lambda(..)
            | Self::Tuple(_)
            | Self::Record(_)
            | Self::RecordOpen(..) => ArgShape::Other,
        }
    }
}

/// A builtin head that lowers over its arguments, holding those it reads.
#[derive(Debug)]
pub(super) enum Container<'a, A> {
    Maybe(&'a A),
    Result(&'a A, &'a A),
    List(&'a A),
    Dict(&'a A, &'a A),
    Set(&'a A),
    /// `Task a` / `Task Error a`: the success type.
    Task(&'a A),
    Decoder(&'a A),
    Cmd(&'a A),
    Sub(&'a A),
    WebRoute(&'a A),
    CustomElement(&'a A, &'a A),
}

// Manual impls: a derive would demand `A: Copy` for held references.
impl<A> Clone for Container<'_, A> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<A> Copy for Container<'_, A> {}

/// What a constructor head lowers to.
#[derive(Debug)]
pub(super) enum HeadKind<'a, A> {
    /// A declared union, lowered by its `(home, name)` identity.
    ProgramUnion,
    /// A builtin whose arguments are erased.
    Erased(IrType),
    /// A UI type holding a message slot.
    Ui(UiCtor, MsgArg<'a, A>),
    /// A builtin lowered over its arguments.
    Container(Container<'a, A>),
}

/// Lower `container`, reading each argument with `lower`.
pub(super) fn container_ir<'a, A>(
    container: Container<'a, A>,
    at: Span,
    lower: impl Fn(&'a A) -> DResult<IrType>,
) -> DResult<IrType> {
    Ok(match container {
        Container::Maybe(elem) => IrType::Maybe(Box::new(lower(elem)?)),
        Container::Result(err, ok) => {
            let err = lower(err)?;
            IrType::Result(Box::new(err), Box::new(lower(ok)?))
        }
        // A list element is a storage position: a function is carried on `Arc`.
        Container::List(elem) => IrType::List(Box::new(flip_fun_in_storage_element(lower(elem)?))),
        // A `Dict` value is a storage position; the key stays `Ord`/`Hash`,
        // and `f64` is neither.
        Container::Dict(key, value) => {
            let key = lower(key)?;
            let value = lower(value)?;
            if float_key_rejected(&key) {
                return Err(unsupported(at, Feature::FloatKeyedCollection));
            }
            IrType::Dict(Box::new(key), Box::new(flip_fun_in_storage_element(value)))
        }
        Container::Set(elem) => {
            let elem = lower(elem)?;
            if float_key_rejected(&elem) {
                return Err(unsupported(at, Feature::FloatKeyedCollection));
            }
            IrType::Set(Box::new(elem))
        }
        Container::Task(ok) => IrType::Task(Box::new(lower(ok)?)),
        Container::Decoder(elem) => IrType::decoder(lower(elem)?),
        Container::Cmd(msg) => IrType::Cmd(Box::new(lower(msg)?)),
        Container::Sub(msg) => IrType::Sub(Box::new(lower(msg)?)),
        Container::WebRoute(page) => IrType::WebRoute(Box::new(lower(page)?)),
        // The handle carries both seal types: the down-state encode and the
        // up-event decode are generated against them.
        Container::CustomElement(down, up) => {
            let down = lower(down)?;
            IrType::CustomElement {
                down: Box::new(down),
                up: Box::new(lower(up)?),
            }
        }
    })
}

impl Lowerer<'_> {
    /// The [`UiCtor`] a UI slot row selects for `(home, args)`.
    fn ui_ctor<A: HeadArg>(
        &self,
        ctor: UiSlotCtor,
        home: &[Symbol],
        args: &[A],
    ) -> DResult<UiCtor> {
        match ctor {
            UiSlotCtor::Fixed(ctor) => Ok(ctor),
            // `View engine msg`: the engine tag selects the ctor and erases.
            UiSlotCtor::ByEngineTag => {
                let Some(ArgShape::Con(tag)) = args.first().map(HeadArg::shape) else {
                    return Err(bug(
                        "ipe_lower::head_kind",
                        "View carrier without a settled engine tag",
                    ));
                };
                match self.resolve(tag)? {
                    "Web" => Ok(UiCtor::Element),
                    "Tui" => Ok(UiCtor::Cells),
                    "Cli" => Ok(UiCtor::CliLines),
                    other => Err(bug(
                        "ipe_lower::head_kind",
                        format!("View carrier with unknown engine tag `{other}`"),
                    )),
                }
            }
            // `Attribute` exists in both `Ipe.Ui` and `Ipe.Html`.
            UiSlotCtor::ByAttributeHome => Ok(
                if home.iter().any(|s| self.resolve(*s).ok() == Some("Html")) {
                    UiCtor::HtmlAttribute
                } else {
                    UiCtor::UiAttribute
                },
            ),
        }
    }

    /// Classify the constructor `(home, name)` applied to `args`.
    ///
    /// A head with no lowering is refused at `at`. Precedence: a union distinct
    /// from the same-named builtin, then the builtin heads, then any declared
    /// union, then the opaque names a declared union may shadow.
    // One arm per builtin head: the table is one match by design.
    #[allow(clippy::too_many_lines)]
    pub(super) fn head_kind<'a, A: HeadArg>(
        &self,
        home: &[Symbol],
        name: Symbol,
        args: &'a [A],
        at: Span,
    ) -> DResult<HeadKind<'a, A>> {
        // `Ipe.Remote`'s endpoint types have no lowering: fail closed before
        // their compiled-source union would lower as a program enum.
        if self.is_remote_head(home, name)? {
            return Err(unsupported(at, Feature::Kernels));
        }
        if self.is_distinct_program_union(home, name) {
            return Ok(HeadKind::ProgramUnion);
        }
        if let Some((row, msg)) = self.ui_msg_slot(home, name, args) {
            return Ok(HeadKind::Ui(self.ui_ctor(row.ctor(), home, args)?, msg));
        }
        let erased = |ir: IrType| Ok(HeadKind::Erased(ir));
        let over = |container: Container<'a, A>| Ok(HeadKind::Container(container));
        let plain = |ty: UiPlain| Ok(HeadKind::Erased(IrType::UiPlain(ty)));
        match (self.resolve(name)?, args) {
            // The closed config-tag ADTs erase to the `Int` tag their
            // constructor kernels project to.
            ("Int" | "HostMode" | "LogLevel" | "CsrfMode" | "RevocationMode", _) => {
                erased(IrType::Int)
            }
            ("Float", _) => erased(IrType::Float),
            ("Bool", _) => erased(IrType::Bool),
            ("BackoffStrategy", _) => erased(IrType::BackoffStrategy),
            ("Order", _) => erased(IrType::Order),
            ("HttpMethod", _) => erased(IrType::HttpMethod),
            ("Decimal", _) => erased(IrType::Decimal),
            // No Ipê constructor: minted only by the auth middleware.
            ("Principal", _) => erased(IrType::Principal),
            ("AuthConfig", _) => erased(IrType::AuthConfig),
            ("TokenSource", _) => erased(IrType::TokenSource),
            ("SqlFragment", _) => erased(IrType::SqlFragment),
            // `Algorithm` (the JWT signing-key descriptor) shares the sealed
            // no-stringify representation.
            ("Secret" | "Algorithm", _) => erased(IrType::Secret),
            ("Path", _) => erased(IrType::Path),
            ("Regex", _) => erased(IrType::Regex),
            ("Key", _) => erased(IrType::CryptoKey),
            ("Mac", _) => erased(IrType::CryptoMac),
            ("Digest", _) => erased(IrType::CryptoDigest),
            ("Aad", _) => erased(IrType::CryptoAad),
            ("Ciphertext", _) => erased(IrType::CryptoCiphertext),
            ("PublicKey", _) => erased(IrType::CryptoPublicKey),
            ("Signature", _) => erased(IrType::CryptoSignature),
            ("EmailAddress", _) => erased(IrType::EmailAddress),
            ("Url", _) => erased(IrType::Url),
            ("Relative", _) => erased(IrType::UrlRelative),
            ("Dsn", _) => erased(IrType::Dsn),
            ("DbLocation", _) => erased(IrType::DbLocation),
            // The phantom access mode, shape marker and topic payload erase.
            ("Connection", [_]) => erased(IrType::Connection),
            ("ReadOnly", _) => erased(IrType::ConnReadOnly),
            ("ReadWrite", _) => erased(IrType::ConnReadWrite),
            ("Setting", [_]) => erased(IrType::Setting),
            ("Locale", _) => erased(IrType::Locale),
            ("String", _) | ("Topic", [_]) => erased(IrType::Str),
            ("Error", _) => erased(IrType::Error),
            ("ErrorKind", _) => erased(IrType::ErrorKind),
            ("ErrorDetails", _) => erased(IrType::ErrorDetails),
            ("ErrorInfo", _) => erased(IrType::ErrorInfo),
            ("PanicInfo", _) => erased(IrType::PanicInfo),
            ("TypeInfo", _) => erased(IrType::TypeInfo),
            ("Char", _) => erased(IrType::Char),
            ("Bytes", _) => erased(IrType::Bytes),
            ("Db", _) => erased(IrType::Db),
            ("Maybe", [elem]) => over(Container::Maybe(elem)),
            ("Result", [err, ok]) => over(Container::Result(err, ok)),
            ("List", [elem]) => over(Container::List(elem)),
            ("Dict", [key, value]) => over(Container::Dict(key, value)),
            ("Set", [elem]) => over(Container::Set(elem)),
            // The error type of `Task Error a` is fixed, so the IR drops it.
            ("Task", [ok] | [_, ok]) => over(Container::Task(ok)),
            ("Task", _) => Err(bug(
                "ipe_lower::head_kind",
                format!(
                    "Task applied to {} type argument(s); expected 1 or 2",
                    args.len()
                ),
            )),
            ("Decoder", [elem]) => over(Container::Decoder(elem)),
            ("Cmd", [msg]) => over(Container::Cmd(msg)),
            ("Sub", [msg]) => over(Container::Sub(msg)),
            ("WebRoute", [page]) => over(Container::WebRoute(page)),
            ("CustomElement", [down, up]) => over(Container::CustomElement(down, up)),
            // Home-guarded opaques: a user union of the name has its own home
            // and reaches the declared-union arm below.
            ("Request", _) if self.is_server_opaque_con(home, name) => {
                erased(IrType::ServerRequest)
            }
            ("Response", _) if self.is_server_opaque_con(home, name) => {
                erased(IrType::ServerResponse)
            }
            ("Route", _) if self.is_server_opaque_con(home, name) => erased(IrType::ServerRoute),
            ("Cookie", _) if self.is_server_opaque_con(home, name) => erased(IrType::ServerCookie),
            ("StreamWriter", _) if self.is_stream_ws_opaque_con(home, name) => {
                erased(IrType::StreamWriter)
            }
            ("WebSocketServer", _) if self.is_stream_ws_opaque_con(home, name) => {
                erased(IrType::WebSocketServer)
            }
            ("WebSocketServerCfg", _) if self.is_stream_ws_opaque_con(home, name) => {
                erased(IrType::WebSocketServerCfg)
            }
            ("EmailProvider", _) if self.is_email_provider_con(home, name) => {
                erased(IrType::EmailProvider)
            }
            ("HttpRequest", _) => erased(IrType::HttpRequest),
            // The record alias `{ name : String, sql : String }`.
            ("Migration", _) => erased(self.migration_record_ir()),
            ("WebReq", _) => erased(IrType::WebReq),
            ("SessionHandle", _) => erased(IrType::SessionHandle),
            ("WebApp", _) if self.is_shape_app_leaf_con(home, name) => erased(IrType::WebApp),
            ("TuiApp", _) if self.is_shape_app_leaf_con(home, name) => erased(IrType::TuiApp),
            ("CliApp", _) if self.is_shape_app_leaf_con(home, name) => erased(IrType::CliApp),
            // `Program shape msg`: the phantom shape tag selects the app leaf
            // and `msg` is dropped. A variable tag names no single leaf.
            (PROGRAM_CARRIER, _) if home.is_empty() => match args.first().map(HeadArg::shape) {
                Some(ArgShape::Con(tag)) => {
                    let spelled = self.resolve(tag)?;
                    ProgramShapeTag::parse(spelled)
                        .map(|shape| HeadKind::Erased(shape.app_leaf()))
                        .ok_or_else(|| {
                            bug(
                                "ipe_lower::head_kind",
                                format!("Program carrier with unknown shape tag `{spelled}`"),
                            )
                        })
                }
                Some(ArgShape::Open) => Err(unsupported(at, Feature::Polymorphism)),
                Some(ArgShape::Other) | None => Err(bug(
                    "ipe_lower::head_kind",
                    "Program carrier without a shape tag",
                )),
            },
            // Builtin ADTs whose `EnumDef` is injected after lowering or never:
            // the empty-home enum matches the synthetic definition.
            (
                "SqlValue" | "SqlField" | "StreamId" | "ChunkEvent" | "ProjectionTerm"
                | "ProjectionOperand" | "ArithOp",
                _,
            ) => erased(IrType::Enum {
                home: ModPath(Vec::new()),
                name,
                args: Vec::new(),
            }),
            _ if self
                .enum_variants
                .contains_key(&(ModPath(home.to_vec()), name)) =>
            {
                Ok(HeadKind::ProgramUnion)
            }
            // Opaque JSON-backed names. A declared union of one of these names
            // (`Ipe.Db.Store`'s `Store`, a user `Value`) was taken above.
            ("Value" | "Claims" | "Handler" | "Middleware" | "Session" | "Store" | "VNode", _) => {
                erased(IrType::Json)
            }
            ("Length", _) => plain(UiPlain::Length),
            ("Color", _) => plain(UiPlain::Color),
            ("ColorError", _) => plain(UiPlain::ColorError),
            ("TermProfile", _) => plain(UiPlain::TermProfile),
            ("AnsiColor", _) => plain(UiPlain::AnsiColor),
            ("WcagLevel", _) => plain(UiPlain::WcagLevel),
            ("TextSize", _) => plain(UiPlain::TextSize),
            ("Deficiency", _) => plain(UiPlain::Deficiency),
            ("HAlign", _) => plain(UiPlain::HAlign),
            ("VAlign", _) => plain(UiPlain::VAlign),
            ("Location", _) => plain(UiPlain::Location),
            ("PseudoClass", _) => plain(UiPlain::PseudoClass),
            ("Description", _) => plain(UiPlain::Description),
            ("LayoutContext", _) => plain(UiPlain::LayoutContext),
            // Canon rejects an unknown type name (IPE-N0002) before this.
            (other, _) => Err(bug(
                "ipe_lower::head_kind",
                format!(
                    "type constructor `{other}` with empty home reached the lowerer — should \
                     have been caught by canon TypeNotFound (IPE-N0002)"
                ),
            )),
        }
    }
}
