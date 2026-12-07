#[cfg(test)]
mod registry_phase_c_tests {
    use super::super::{
        Builder, Builtins, Content, Diagnostic, Feature, KernelScheme, KernelSchemeTable,
        LowerError, Ty, UnionFind, UntypedDef, kernel_type_table,
    };
    use ipe_diagnostics::Span;
    use ipe_intern::Interner;
    use ipe_kernels::{FieldTag, StdlibKernel};

    /// Kernels RELOCATED into `stdlib_scheme` from the legacy `kernel_ty` table
    /// (String / List / Math plus the remaining backed families). Each carries
    /// a byte-faithful legacy oracle, so `stdlib_scheme_matches_legacy`
    /// proves the relocation changed no type. Monotone burndown anchor: GROWS
    /// per family, never shrinks, and must exactly match the RELOCATED slice of
    /// what `stdlib_scheme` returns `Some` for.
    ///
    /// `Math.min` / `Math.max` are RELOCATED here as their *base* scheme
    /// (`a -> a -> a`); the `Comparable` obligation is layered separately in
    /// `constrain_var_kernel`, so their base is parity-checked like any
    /// other relocation while the bound still fires in production.
    const RELOCATED: &[StdlibKernel] = {
        use StdlibKernel as K;
        &[
            // String (2)
            K::StringFromInt,
            K::StringFromFloat,
            // List (10)
            K::ListMap,
            K::ListFilter,
            K::ListFoldl,
            K::ListFoldr,
            K::ListLength,
            K::ListHead,
            K::ListTail,
            K::ListMember,
            K::ListRange,
            K::ListReverse,
            // Math including min/max base (38)
            K::MathPi,
            K::MathE,
            K::MathPhi,
            K::MathSqrt2,
            K::MathInf,
            K::MathNan,
            K::MathIsNaN,
            K::MathAbs,
            K::MathSqrt,
            K::MathCbrt,
            K::MathExp,
            K::MathExp2,
            K::MathLog,
            K::MathLog2,
            K::MathLog10,
            K::MathSin,
            K::MathCos,
            K::MathTan,
            K::MathAsin,
            K::MathAcos,
            K::MathAtan,
            K::MathSinh,
            K::MathCosh,
            K::MathTanh,
            K::MathAsinh,
            K::MathAcosh,
            K::MathAtanh,
            K::MathFloor,
            K::MathCeil,
            K::MathRound,
            K::MathTrunc,
            K::MathPow,
            K::MathHypot,
            K::MathAtan2,
            K::MathMod,
            K::MathRemainder,
            K::MathMin,
            K::MathMax,
            // Maybe (3)
            K::MaybeWithDefault,
            K::MaybeMap,
            K::MaybeAndThen,
            // Result (2)
            K::ResultWithDefault,
            K::ResultMap,
            // Bytes (17)
            K::BytesEmpty,
            K::BytesLength,
            K::BytesIsEmpty,
            K::BytesFromString,
            K::BytesToString,
            K::BytesFromHex,
            K::BytesToHex,
            K::BytesFromBase64,
            K::BytesToBase64,
            K::BytesFromBase32,
            K::BytesToBase32,
            K::BytesFromList,
            K::BytesToList,
            K::BytesGet,
            K::BytesAppend,
            K::BytesConcat,
            K::BytesSlice,
            // Task (13)
            K::TaskSucceed,
            K::TaskFail,
            K::TaskMap,
            K::TaskAndThen,
            K::TaskMapError,
            K::TaskOnError,
            K::TaskFromResult,
            K::TaskAndThenResult,
            K::TaskSequence,
            K::TaskParallel,
            K::TaskRun,
            K::TaskPerform,
            K::TaskLazy,
            K::TaskRetryWith,
            K::TaskLinearBackoff,
            K::TaskExponentialBackoff,
            K::TaskWithJitter,
            K::TaskRetryOn,
            K::TaskWithRetryOn,
            K::TaskDefaultRetryPolicy,
            K::TaskWithMaxAttempts,
            K::TaskWithBaseMs,
            // Io (3)
            K::IoReadLine,
            K::IoWriteStdout,
            K::IoWriteStderr,
            // Time (5)
            K::TimeNow,
            K::TimeUnixMillis,
            K::TimeSleep,
            K::TimeTimeString,
            K::TimeIsLeapYear,
            K::TimeDaysInMonth,
            K::TimeFormat,
            K::TimeFormatHTTP,
            K::TimeFormatISO8601,
            K::TimeFormatRFC3339,
            K::TimeAddMillis,
            K::TimeDiffMillis,
            K::TimeEvery,
            // System (11)
            K::SystemArgs,
            K::SystemGetenv,
            K::SystemGetenvOr,
            K::SystemGetArg,
            K::SystemGetenvInt,
            K::SystemGetenvBool,
            K::SystemSetenv,
            K::SystemUnsetenv,
            K::SystemCwd,
            K::SystemGetcwd,
            K::SystemLoadEnv,
            K::SystemExit,
            // Random (6)
            K::RandomInt,
            K::RandomFloat,
            K::RandomChoice,
            K::RandomChoiceMaybe,
            K::RandomShuffle,
            K::RandomWeighted,
            // File (20)
            K::FileReadFile,
            K::FileWriteFile,
            K::FileExists,
            K::FileRemove,
            K::FileMkdirAll,
            K::FileReadFileLimit,
            K::FileReadBytes,
            K::FileReadBytesBeneath,
            K::FileAppend,
            K::FileWriteBytes,
            K::FileAppendBytes,
            K::FileReadDir,
            K::FileIsDir,
            K::FileTempFile,
            K::FileTempDir,
            K::FileCopy,
            K::FileRename,
            K::FileDelete,
            K::FileWalk,
            K::FileWalkMatching,
            // Http (13)
            K::HttpGet,
            K::HttpPost,
            K::HttpRequest,
            K::HttpParseQuery,
            K::HttpDefaultRequest,
            K::HttpDefaultRequestFromString,
            K::HttpWithMethod,
            K::HttpWithTimeout,
            K::HttpWithBody,
            K::HttpWithHeader,
            K::HttpWithUrl,
            K::HttpWithRedirects,
            // Cmd (3)
            K::CmdNone,
            K::CmdBatch,
            K::CmdPerform,
            // Sub (4)
            K::SubNone,
            K::SubBatch,
            K::SubEvery,
            K::SubSubscribeTopic,
            // Middleware (5)
            K::MiddlewareWithCors,
            K::MiddlewareWithLogging,
            K::MiddlewareWithBasicAuth,
            K::MiddlewareWithRateLimit,
            K::MiddlewareWithCsrf,
            // RateLimit (1)
            K::RateLimitAllow,
            // Server (30)
            K::ServerGet,
            K::ServerPost,
            K::ServerPut,
            K::ServerDelete,
            K::ServerAny,
            K::ServerApi,
            K::ServerStatic,
            K::ServerListen,
            K::ServerText,
            K::ServerJson,
            K::ServerHtml,
            K::ServerWithStatus,
            K::ServerWithHeader,
            K::ServerRedirect,
            K::ServerParam,
            K::ServerQueryParam,
            K::ServerHeader,
            K::ServerGetCookie,
            K::ServerBody,
            K::ServerPath,
            K::ServerMethod,
            K::ServerCookieNew,
            K::ServerWithCookie,
            K::ServerAuthConfig,
            K::ServerTokenBearer,
            K::ServerCookieToken,
            K::ServerGetAuthed,
            K::ServerPostAuthed,
            K::ServerPutAuthed,
            K::ServerDeleteAuthed,
            // Db (22 — `unsafeFindWhere` removed; its
            // replacements `findWhere`/`deleteWhere` are FIRST_SCHEMED below,
            // never having existed in the legacy `kernel_ty` table)
            K::DbConnect,
            K::DbOpen,
            K::DbClose,
            // External Connection — read-only-by-type foreign-DB connect (3)
            K::DbConnOpen,
            K::DbConnClose,
            K::DbConnUnsafeExecRawOn,
            // External read path — `…On` reads over a `Connection a` (3)
            K::DbConnFindWhere,
            K::DbConnQueryDecode,
            K::DbConnGetById,
            // Ipe.Db.Dsn — parse-don't-validate descriptor (9)
            K::DsnParse,
            K::DsnBuild,
            K::DsnDriverTag,
            K::DsnHost,
            K::DsnPort,
            K::DsnDatabase,
            K::DsnUser,
            K::DsnTlsTag,
            K::DsnRedacted,
            K::DbExecRaw,
            K::DbExec,
            K::DbQuery,
            K::DbQueryDecode,
            K::DbGetString,
            K::DbGetInt,
            K::DbGetBool,
            K::DbGetField,
            K::DbInsertRow,
            K::DbGetById,
            K::DbUpdateById,
            K::DbDeleteById,
            K::DbFindOneByField,
            K::DbFindManyByField,
            K::DbFindByConditions,
            K::DbInsertFields,
            K::DbUpdateFields,
            K::DbInsertFieldsReturning,
            K::DbWithTransaction,
            K::DbMigrate,
            K::DbDefaultMigration,
            // Db.Decode (15)
            K::DbDecString,
            K::DbDecInt,
            K::DbDecFloat,
            K::DbDecBool,
            K::DbDecNullable,
            K::DbDecMap,
            K::DbDecAndThen,
            K::DbDecSucceed,
            K::DbDecFail,
            K::DbDecMap2,
            K::DbDecMap3,
            K::DbDecMap4,
            K::DbDecRequired,
            K::DbDecOptional,
            // `DbDecMoney` is FIRST_SCHEMED, not relocated — it is Ipê-new,
            // so no byte-faithful legacy `kernel_ty` oracle ever existed for it.
            // Set (10) — base scheme; set_elem obligation layered in constrain_var_kernel
            K::SetEmpty,
            K::SetSize,
            K::SetToList,
            K::SetFromList,
            K::SetMember,
            K::SetInsert,
            K::SetRemove,
            K::SetUnion,
            K::SetIntersect,
            K::SetDiff,
            K::SetIsEmpty,
            K::SetSingleton,
            K::SetFoldl,
            K::SetFoldr,
            K::SetMap,
            K::SetFilter,
            K::SetPartition,
            // Dict (14) — base scheme; dict_key obligation layered in constrain_var_kernel
            K::DictEmpty,
            K::DictIsEmpty,
            K::DictSize,
            K::DictKeys,
            K::DictValues,
            K::DictToList,
            K::DictFromList,
            K::DictGet,
            K::DictMember,
            K::DictRemove,
            K::DictUnion,
            K::DictMap,
            K::DictInsert,
            K::DictFoldl,
            K::DictSingleton,
            K::DictFoldr,
            K::DictFilter,
            K::DictPartition,
            K::DictIntersect,
            K::DictDiff,
            K::DictUpdate,
            // Ipe.Ui layout / element / event
            K::UiLayout,
            K::UiLayoutWith,
            K::UiAbove,
            K::UiBelow,
            K::UiOnLeft,
            K::UiOnRight,
            K::UiInFront,
            K::UiBehind,
            K::UiButton,
            K::UiOnClick,
            K::UiOnFocus,
            K::UiOnBlur,
            K::UiOnMouseOver,
            K::UiOnMouseOut,
            K::UiOnInput,
            K::UiOnChange,
            K::UiOnKeyDown,
            K::UiOnKeyUp,
            K::UiOnBool,
            K::UiOnSubmit,
            // Ipe.Web app-entry (3)
            K::WebApp,
            K::WebRoute,
            K::WebRenderStatic,
            // Ipe.Terminal app-entry (1)
            K::TerminalAppScreen,
            // Ipe.Html styleNode (1 — F7; parity checked by
            // stdlib_scheme_matches_legacy).
            K::HtmlStyleNode,
        ]
    };

    /// Families that have NO legacy scheme (`kernel_ty` → `Ty::Var(u32::MAX)`)
    /// and receive their scheme directly from their runtime + `.ipe`
    /// signatures. No parity oracle exists; correctness is pinned by
    /// `first_schemed_were_holes` (the scheme closes a genuine hole) plus the
    /// ipe→cargo build fixtures. GROWS per family; never shrinks.
    ///
    /// Notable members:
    /// - Crypto AEAD (`aesGcm*`/`chacha20*`) and Jwt ENCODE
    ///   (`encodeHs256`/`encodeRs256`): registry `decl().arity` is 2 to match
    ///   the Rust runtime (the AEAD nonce is internal; encode takes secret +
    ///   claims-JSON), so the arrow-count == arity invariant holds.
    /// - Ipe.Ui `Length` builders (`px`/`fill`/`content`/`shrink`/
    ///   `fillPortion`/`vh`/`vw`/`minimum`/`maximum`), Ipe.Ui `Color` builders
    ///   (`rgb`/`rgba`/`white`/`black`/`transparent`), and the
    ///   `Ipe.Json.Encode` encoders: `Length` / `Color` lower to
    ///   `IrType::UiPlain(_)` and the JSON `Value` type to `IrType::Json`.
    /// - `Ipe.Uuid` (`v4`/`v7` as `() -> Task Error String` — entropy is
    ///   an effect; `parse` as the pure `String -> Maybe String` parser).
    /// - The `List` combinators and the `Encoding` codecs (UTF-8 text path,
    ///   parity).
    /// - `PubSub.publish` / `PubSub.publishNoEcho`
    ///   (`String -> a -> Task Error Int`): the runtime `pubsub_publish` /
    ///   `pubsub_publish_no_echo` exist; the emit arm emits
    ///   `pubsub_publish::<_, IpeError>(topic, payload)`.
    const FIRST_SCHEMED: &[StdlibKernel] = {
        use StdlibKernel as K;
        &[
            // Http method ADT accessors (Ipê-new, no legacy oracle).
            K::HttpMethodFromString,
            K::HttpMethodToString,
            // String (33 — beyond the relocated `fromInt`/`fromFloat`)
            K::StringLength,
            K::StringIsEmpty,
            K::StringReverse,
            K::StringToUpper,
            K::StringToLower,
            K::StringCasefold,
            K::StringTrim,
            K::StringTrimStart,
            K::StringTrimEnd,
            K::StringToInt,
            K::StringToFloat,
            K::StringFromChar,
            K::StringFromBool,
            K::StringFromList,
            K::StringConcat,
            K::StringWords,
            K::StringLines,
            K::StringToList,
            K::StringIsEmail,
            K::StringIsUrl,
            K::StringAppend,
            K::StringContains,
            K::StringStartsWith,
            K::StringEndsWith,
            K::StringEqualFold,
            K::StringJoin,
            K::StringSplit,
            K::StringRepeat,
            K::StringDropLeft,
            K::StringDropRight,
            K::StringReplace,
            K::StringSlice,
            K::StringPadLeft,
            K::StringPadRight,
            K::StringContainsIn,
            K::StringStartsWithIn,
            K::StringEndsWithIn,
            K::StringLeft,
            K::StringRight,
            K::StringCons,
            K::StringUncons,
            K::StringPad,
            K::StringIndexes,
            K::StringMap,
            K::StringFilter,
            K::StringFoldl,
            K::StringFoldr,
            K::StringAny,
            K::StringAll,
            // Char (12)
            K::CharIsAlpha,
            K::CharIsDigit,
            K::CharIsLower,
            K::CharIsUpper,
            K::CharToLower,
            K::CharToUpper,
            K::CharToCode,
            K::CharFromCode,
            K::CharIsAlphaNum,
            K::CharIsHexDigit,
            K::CharIsOctDigit,
            K::CharIsUnicodeDigit,
            // Error (19 — Ipe.Error real `Error ErrorKind ErrorInfo` ADT:
            // constructors, modifiers, render, classification, inspectors)
            K::ErrorUnexpected,
            K::ErrorInvalidInput,
            K::ErrorIo,
            K::ErrorNetwork,
            K::ErrorFfi,
            K::ErrorDecode,
            K::ErrorConflict,
            K::ErrorUnavailable,
            K::ErrorLimitExceeded,
            K::ErrorTimeout,
            K::ErrorNotFound,
            K::ErrorPermissionDenied,
            K::ErrorToString,
            K::ErrorWithMessage,
            K::ErrorIsRetryable,
            K::ErrorWithDetails,
            K::ErrorKind,
            K::ErrorMessage,
            K::ErrorKindName,
            // CssSafety (4 — Ipe.Css leaf security kernels). Each is a hole
            // (`kernel_ty` has no CssSafety arm → `Ty::Var(u32::MAX)`) unless
            // schemed above; the three parsers are `String -> Maybe String`,
            // `stripStyleClose` is `String -> String`.
            K::CssSafetySafeValue,
            K::CssSafetySafePropName,
            K::CssSafetySafeSelector,
            K::CssSafetyStripStyleClose,
            // Crypto (17 — AEAD included after the arity 3→2 correction)
            K::CryptoSha256,
            K::CryptoSha512,
            K::CryptoSha1,
            K::CryptoMd5,
            K::CryptoRsaSha256Sign,
            K::CryptoRsaSha256Verify,
            K::CryptoConstantTimeEqual,
            K::CryptoAesKeyFromPassword,
            K::CryptoChachaKeyFromPassword,
            K::CryptoAesGcmEncrypt,
            K::CryptoAesGcmDecrypt,
            K::CryptoChacha20Encrypt,
            K::CryptoChacha20Decrypt,
            K::CryptoRandomBytes,
            K::CryptoRandomToken,
            // Jwt (4 — encode included after the arity 3→2 correction)
            K::JwtDecodeHs256,
            K::JwtDecodeRs256,
            K::JwtEncodeHs256,
            K::JwtEncodeRs256,
            // Jwt builder API (13 — D-00): `claims` / `hs256` / `rs256` /
            // `subject` / `issuer` / `audience` / `expiresAt` / `notBefore` /
            // `issuedAt` / `jwtId` / `withClaim` / `encode` / `decode`.
            // All genuine holes (no legacy `kernel_ty` arm).
            K::JwtClaims,
            K::JwtHs256,
            K::JwtRs256,
            K::JwtSubject,
            K::JwtIssuer,
            K::JwtAudience,
            K::JwtExpiresAt,
            K::JwtNotBefore,
            K::JwtIssuedAt,
            K::JwtJwtId,
            K::JwtWithClaim,
            K::JwtEncode,
            K::JwtDecode,
            // Json.Decode (18)
            K::JsonDecString,
            K::JsonDecInt,
            K::JsonDecFloat,
            K::JsonDecBool,
            K::JsonDecDecodeString,
            K::JsonDecField,
            K::JsonDecAt,
            K::JsonDecIndex,
            K::JsonDecList,
            K::JsonDecNullable,
            K::JsonDecMap,
            K::JsonDecAndThen,
            K::JsonDecSucceed,
            K::JsonDecFail,
            K::JsonDecOneOf,
            K::JsonDecMap2,
            K::JsonDecMap3,
            K::JsonDecMap4,
            // Json.Decode.Pipeline (4)
            K::JsonDecPRequired,
            K::JsonDecPOptional,
            K::JsonDecPCustom,
            K::JsonDecPRequiredAt,
            // Result internal okDefault (1)
            K::ResultOkDefault,
            // Ipe.Ui Length builders (9) — result type `Length`
            K::UiPx,
            K::UiFill,
            K::UiContent,
            K::UiShrink,
            K::UiFillPortion,
            K::UiVh,
            K::UiVw,
            K::UiMinimum,
            K::UiMaximum,
            // Ipe.Ui Color builders (6) — result type `Color`
            K::UiRgb,
            K::UiRgba,
            K::UiWhite,
            K::UiBlack,
            K::UiTransparent,
            K::UiColorCss,
            // Ipe.Json.Encode (8) — `Value` positions map to `IrType::Json`
            K::JsonEncString,
            K::JsonEncInt,
            K::JsonEncFloat,
            K::JsonEncBool,
            K::JsonEncNull,
            K::JsonEncList,
            K::JsonEncObject,
            K::JsonEncEncode,
            // Ipe.Json.Decode (2) — the in-memory `Value` seam: `value` (the
            // identity `Decoder Value`) and `decodeValue` (run a decoder against
            // a `Value`). Both are Ipê-new with no legacy oracle; `Value`
            // positions map to `IrType::Json`.
            K::JsonDecValue,
            K::JsonDecDecodeValue,
            // Uuid (3): `v4`/`v7` are `() -> Task Error String`
            // (entropy is an effect, not a memoizable pure String); `parse` is
            // the pure `String -> Maybe String` parser. Each is a hole
            // (`kernel_ty` has no Uuid arm → `Ty::Var(u32::MAX)`), confirmed by
            // `first_schemed_were_holes`.
            K::UuidV4,
            K::UuidV7,
            K::UuidParse,
            // List (9): the non-HOF combinators `append`/`concat`/
            // `take`/`drop`/`zip`/`cons`/`isEmpty` plus the two HOFs
            // `concatMap`/`indexedMap`. Canon anchored every `List.x` to
            // `VarHome::Kernel`, but only 10 had a `KernelFn`+scheme — these nine
            // were holes (`kernel_ty` had no arm → `Ty::Var(u32::MAX)`) and
            // emitted IPE-L0108 at lower. Now schemed from their runtime + `.ipe`
            // signatures; confirmed holes by `first_schemed_were_holes`.
            K::ListAppend,
            K::ListConcat,
            K::ListTake,
            K::ListDrop,
            K::ListZip,
            K::ListCons,
            K::ListIsEmpty,
            K::ListConcatMap,
            K::ListIndexedMap,
            // List HOFs any/all/find (3).
            K::ListAny,
            K::ListAll,
            K::ListFind,
            // List filterMap/sortBy (2).
            K::ListFilterMap,
            K::ListSortBy,
            K::ListSort,
            K::ListSortWith,
            K::ListSingleton,
            K::ListRepeat,
            K::ListSum,
            K::ListProduct,
            K::ListMaximum,
            K::ListMinimum,
            K::ListUnique,
            K::ListIntersperse,
            K::ListPartition,
            K::ListUnzip,
            K::ListMap2,
            K::ListMap3,
            K::ListMap4,
            K::ListMap5,
            // Basics core Prelude (6 — slice).
            K::BasicsNot,
            K::BasicsIdentity,
            K::BasicsAlways,
            K::BasicsFst,
            K::BasicsSnd,
            K::BasicsModBy,
            // Log info/debug/warn/error (4 — slice).
            K::LogInfo,
            K::LogDebug,
            K::LogWarn,
            K::LogError,
            // Log *With (4 — Interpolable obligation on the attr list element).
            K::LogInfoWith,
            K::LogDebugWith,
            K::LogWarnWith,
            K::LogErrorWith,
            // Io line-printers (Ipê-new — no legacy oracle).
            K::IoPrintln,
            K::IoEprintln,
            // Io echo-suppressed line read (Ipê-new — no legacy oracle).
            K::IoReadSecret,
            // Debug.log (Ipê-new — dev-only; Stringify obligation on `a`).
            K::DebugLog,
            // Debug.todo / Debug.explain — Ipê-new dev-only; no legacy oracle.
            K::DebugTodo,
            K::DebugExplain,
            // `Basics.clamp` — first-schemed hole; carries the `Comparable a`
            // (Ord) obligation, base scheme in `stdlib_scheme`.
            K::BasicsClamp,
            // `{{expr}}` interpolation renderer — `Interpolable` obligation on `a`.
            K::Interpolate,
            // ── Basics numerics — negate/abs/sqrt/min/max ────────────
            K::BasicsNegate,
            K::BasicsAbs,
            K::BasicsSqrt,
            K::BasicsToFloat,
            K::BasicsMin,
            K::BasicsMax,
            K::BasicsCompare,
            // ── end Basics numerics ──────────────────────────────────
            // Bitwise — Ipê-new (no legacy oracle); Int-only, runtime fns in
            // `bitwise.rs`.
            K::BitwiseAnd,
            K::BitwiseOr,
            K::BitwiseXor,
            K::BitwiseComplement,
            K::BitwiseShiftLeftBy,
            K::BitwiseShiftRightBy,
            K::BitwiseShiftRightZfBy,
            // Random seeded (Generator primitives) — pure/reproducible draws in
            // `random.rs` (`random_seeded_int`/`random_seeded_float`/
            // `random_seeded_choice`).
            K::RandomSeededInt,
            K::RandomSeededFloat,
            K::RandomSeededChoice,
            // Result combinators that are first-schemed holes; `withDefault` /
            // `map` are the RELOCATED pair, these two are first-schemed.
            K::ResultAndThen,
            K::ResultMapError,
            // Result / Maybe applicative combinators (mapN / andMap /
            // combine / traverse). All genuine holes (no legacy `kernel_ty`
            // arm); runtime fns in `core.rs` (`result_map2` .. `result_traverse`,
            // `maybe_map2` .. `maybe_combine`; `result_traverse` pre-existed).
            K::ResultMap2,
            K::ResultMap3,
            K::ResultMap4,
            K::ResultMap5,
            K::ResultAndMap,
            K::ResultCombine,
            K::ResultTraverse,
            K::ResultToMaybe,
            K::ResultFromMaybe,
            K::MaybeMap2,
            K::MaybeMap3,
            K::MaybeMap4,
            K::MaybeMap5,
            K::MaybeAndMap,
            K::MaybeCombine,
            K::MaybeIsJust,
            K::MaybeIsNothing,
            // Encoding (7): base64/url/percent/hex text codecs. Encoders
            // `String -> String`, decoders `String -> Result Error String`.
            // Each is a `Ty::Var(u32::MAX)` hole (`kernel_ty` has no Encoding
            // arm), confirmed by `first_schemed_were_holes`. The runtime text
            // path is UTF-8 (parity); byte round-tripping lives in
            // `Ipe.Bytes`.
            K::EncodingBase64Encode,
            K::EncodingBase64Decode,
            K::EncodingUrlEncode,
            K::EncodingUrlDecode,
            K::EncodingPercentDecode,
            K::EncodingHexEncode,
            K::EncodingHexDecode,
            // Ipe.Html / Ipe.Ui / Ipe.Web rendering family (42).
            // All genuine `Ty::Var(u32::MAX)` holes (legacy `kernel_ty` has no
            // Html/Ui/Background/Border/Font arm). Verified vs runtime + lower
            // `callee_arity` in docs/adr/0002-codegen-soundness-and-the-seal.md.
            // `WebAppRouted` is EXCLUDED here — it is `REACHABLE_BUT_UNLOWERED`.
            K::HtmlRender,
            K::HtmlEscapeText,
            K::HtmlEscapeAttr,
            K::HtmlAttrToString,
            K::UiNone,
            K::UiText,
            K::UiHtml,
            K::UiCells,
            K::UiCellsNone,
            K::UiCellsText,
            K::UiCellsEl,
            K::UiCellsRow,
            K::UiCellsColumn,
            K::UiCellsCells,
            K::TuiUiSpacing,
            K::TuiUiPadding,
            K::TuiUiAlignLeft,
            K::TuiUiAlignRight,
            K::TuiUiCenter,
            K::TuiUiBold,
            K::TuiUiUnderline,
            K::TuiUiDim,
            K::TuiUiReverse,
            K::TuiUiColor,
            K::TuiUiBg,
            K::CliUiNone,
            K::CliUiText,
            K::CliUiLine,
            K::CliUiLines,
            K::CliUiBold,
            K::CliUiUnderline,
            K::CliUiDim,
            K::CliUiReverse,
            K::CliUiColor,
            K::CliUiBg,
            K::TermColorBlack,
            K::TermColorRed,
            K::TermColorGreen,
            K::TermColorYellow,
            K::TermColorBlue,
            K::TermColorMagenta,
            K::TermColorCyan,
            K::TermColorWhite,
            K::TermColorBrightBlack,
            K::TermColorBrightRed,
            K::TermColorBrightGreen,
            K::TermColorBrightYellow,
            K::TermColorBrightBlue,
            K::TermColorBrightMagenta,
            K::TermColorBrightCyan,
            K::TermColorBrightWhite,
            K::TermColorDefault,
            K::TermColorRgb,
            K::TermColorRgba,
            K::UiWidget,
            // The container / tagged-element primitives (first-schemed — no
            // legacy). The layout / flow builders are pure Ipê over them.
            K::UiNode,
            K::UiTaggedNode,
            K::UiSpacing,
            K::UiPadding,
            K::UiPaddingXY,
            K::UiWidth,
            K::UiHeight,
            K::UiCenterX,
            K::UiCenterY,
            K::UiAlignLeft,
            K::UiAlignRight,
            K::UiAlignTop,
            K::UiAlignBottom,
            K::UiPointer,
            K::UiClip,
            K::UiScrollbars,
            K::UiGridColumns,
            K::BackgroundColor,
            K::BackgroundImage,
            K::BorderWidth,
            K::BorderRounded,
            K::BorderColor,
            K::FontSize,
            K::FontColor,
            K::FontFamily,
            K::FontBold,
            K::FontItalic,
            K::HtmlTextNode,
            K::HtmlRawNode,
            K::HtmlNode,
            // Ipe.Html.Attributes retained primitives (first-schemed — no legacy).
            K::HtmlAttribute,
            K::HtmlBoolAttribute,
            K::HtmlNoAttr,
            // Ipe.Html.Events builders (first-schemed — no legacy).
            K::HtmlOnClick,
            K::HtmlOnFocus,
            K::HtmlOnBlur,
            K::HtmlOnMouseOver,
            K::HtmlOnMouseOut,
            K::HtmlOnSubmit,
            K::HtmlOnInput,
            K::HtmlOnChange,
            K::HtmlOnKeyDown,
            K::HtmlOnKeyUp,
            K::HtmlOnBool,
            // `Html.Unsafe.unsafeScript` — Ipê-new inline-`<script>` escape hatch,
            // no legacy oracle, so it is FIRST_SCHEMED (schemed in `stdlib_scheme`).
            K::HtmlScriptNode,
            // `CssSafety.sanitizeRawBody` — Ipê-new raw/keyframes-body gate over
            // the audited `css_safety` policy (`css_unescape` + whitespace-strip),
            // no legacy oracle, so it is FIRST_SCHEMED (schemed in `stdlib_scheme`).
            K::CssSafetySanitizeRawBody,
            // NB: HtmlStyleNode is NOT here — it is RELOCATED (`Html.styleNode`
            // is schemed in the legacy `kernel_ty` table, F7), so its parity is
            // checked by `stdlib_scheme_matches_legacy`.
            // ── Tier 1: extended Ipe.Ui / Font / Background / Border builders ──
            K::UiSquare,
            K::UiWidescreen,
            K::UiCinemascope,
            K::UiAspectRatio,
            K::UiAspectRatioWH,
            K::UiHtmlAttribute,
            K::UiName,
            K::UiStyle,
            K::UiTransitionRaw,
            K::UiGridTracksRaw,
            K::UiAnimateRaw,
            // Breakpoint
            K::UiBreakpoint,
            // `Ui.mediaQuery` — routes through the `style_inject::build_mq`
            // consumer.
            K::UiMediaQuery,
            K::UiMobile,
            K::UiTablet,
            K::UiDesktop,
            K::UiDarkMode,
            K::UiLightMode,
            K::UiReducedMotion,
            K::BackgroundHoverColor,
            K::BackgroundFocusColor,
            K::BackgroundActiveColor,
            K::BackgroundDisabledColor,
            K::BorderSolid,
            K::BorderDashed,
            K::BorderDotted,
            K::BorderHoverColor,
            K::BorderFocusColor,
            K::BorderActiveColor,
            K::BorderHoverWidth,
            K::BorderHoverRounded,
            K::FontWeight,
            K::FontSemiBold,
            K::FontRegular,
            K::FontLight,
            K::FontExtraBold,
            K::FontBlack,
            K::FontUnderline,
            K::FontNoDecoration,
            K::FontLineThrough,
            K::FontLetterSpacing,
            K::FontWordSpacing,
            K::FontAlignLeft,
            K::FontAlignRight,
            K::FontAlignCenter,
            K::FontCenter,
            K::FontJustify,
            K::FontSansSerif,
            K::FontSerif,
            K::FontMonospace,
            K::FontHoverColor,
            K::FontFocusColor,
            K::FontActiveColor,
            K::FontDisabledColor,
            K::FontHoverSize,
            // Ipe.Terminal line-oriented app-entry.
            K::TerminalAppLines,
            // Ipe.Tea view-less worker app-entry (const-schemed via `WORKER_APP`).
            K::TeaWorker,
            // ── Ipe.Auth (13 kernels) — schemed + lowered ──
            K::AuthHashPassword,
            K::AuthHashPasswordCost,
            K::AuthVerifyPassword,
            K::AuthPasswordStrength,
            K::AuthSignToken,
            K::AuthVerifyToken,
            K::AuthRegister,
            K::AuthLogin,
            K::AuthSetRole,
            K::AuthSubject,
            K::AuthClaim,
            K::AuthHasRole,
            K::AuthMemberOf,
            // ── Ipe.Http.Server.Stream (4 kernels) ─────────────────────────
            K::StreamStream,
            K::StreamEmit,
            K::StreamFinish,
            K::StreamWithContentType,
            // ── Ipe.Http.Stream (4 kernels) ───────────────────────────
            K::HttpStreamOpen,
            K::HttpStreamForEachChunk,
            K::HttpStreamClose,
            K::HttpStreamChunks,
            // ── Ipe.Http.Server.WebSocket (12 kernels) ─────────────────────
            K::WsDefaultCfg,
            K::WsWithOnConnect,
            K::WsWithOnMessage,
            K::WsWithOnClose,
            K::WsWithOnError,
            K::WsWithMaxMessageBytes,
            K::WsWithOriginPatterns,
            K::WsUpgrade,
            K::WsSendToClient,
            K::WsSendBinaryToClient,
            K::WsBroadcast,
            K::WsCloseClient,
            // ── Ipe.WebSocket — outbound WebSocket client (7 kernels) ──
            K::WebSocketConnect,
            K::WebSocketConnectWith,
            K::WebSocketSend,
            K::WebSocketSendBinary,
            K::WebSocketClose,
            K::WebSocketCloseWithCode,
            K::SubSubscribeWebSocket,
            // ── Ipe.Ffi.Js — the raw typed transport across the Ipê↔JS seam ──
            K::JsSend,
            K::JsSubscribe,
            K::JsRequest,
            K::JsOpenSession,
            K::JsSessionFrames,
            K::JsSendToSession,
            K::JsCloseSession,
            // ── Ipe.Process — subprocess execution (no shell) ──
            K::ProcessRun,
            K::ProcessRunWith,
            K::ProcessRunInPty,
            // ── Ipe.Env — build-time-embedded public config ──
            K::EnvPublic,
            // ── Ipe.Ui.Region — all 8 landmark/live-region attrs ──
            K::RegionMainContent,
            K::RegionNavigation,
            K::RegionFooter,
            K::RegionAside,
            K::RegionHeading,
            K::RegionLabel,
            K::RegionAnnounce,
            K::RegionAnnounceUrgently,
            // ── Ui.describe + desc* batch ──
            K::UiDescribe,
            K::UiDescNone,
            K::UiDescParagraph,
            K::UiDescMain,
            K::UiDescNavigation,
            K::UiDescContentInfo,
            K::UiDescComplementary,
            K::UiDescLivePolite,
            K::UiDescLiveAssertive,
            K::UiDescHeading,
            K::UiDescLabel,
            // ── Ipe.Ui.Input ───────────────────────────────────────────
            K::InputLabelAbove,
            K::InputLabelBelow,
            K::InputLabelLeft,
            K::InputLabelRight,
            K::InputLabelHidden,
            K::InputPlaceholder,
            K::InputText,
            K::InputMultiline,
            K::InputEmail,
            K::InputUsername,
            K::InputSearch,
            K::InputCurrentPassword,
            K::InputNewPassword,
            K::InputCheckbox,
            K::InputSlider,
            K::InputOption,
            K::InputRadio,
            K::InputRadioRow,
            // ── Ipe.Ui.Lazy ────────────────────────────────────────────
            K::LazyLazy,
            K::LazyLazy2,
            K::LazyLazy3,
            K::LazyLazy4,
            K::LazyLazy5,
            // ── TEA pub/sub: Cmd.publish / Cmd.publishNoEcho ──────────────
            // Genuine holes — no legacy `kernel_ty` arm. `"publish"` /
            // `"publishNoEcho"` are registered in canon QUALIFIERS ("Cmd"
            // entry) and flow through lower + emit.
            K::CmdPublish,
            K::CmdPublishNoEcho,
            // ── PubSub.topic — Ipê-new typed-topic constructor (`String -> Topic
            // a`); no legacy `kernel_ty` arm. Erases to the name String at emit. ─
            K::PubSubTopic,
            // ── Ui.link + Border.widthEach ────────────────────────────────────
            // No legacy `kernel_ty` entry — pure holes.
            K::UiLink,
            K::BorderWidthEach,
            K::BorderShadow,
            K::BorderGlow,
            K::BorderInnerShadow,
            // ── 20 Ipe.Ui / Ipe.Html / Background kernels — the
            // exhaustiveness gate list. No legacy `kernel_ty` entry — pure
            // holes.
            K::UiImage,
            K::UiPaddingEach,
            K::UiClipX,
            K::UiClipY,
            K::UiScrollbarX,
            K::UiScrollbarY,
            K::UiOnFile,
            K::HtmlToString,
            K::HtmlVoidNode,
            K::HtmlDoctype,
            K::HtmlTitleNode,
            K::BackgroundLinearGradient,
            K::UiOnPseudo,
            K::UiHover,
            K::UiFocus,
            K::UiFocusVisible,
            K::UiActive,
            K::UiDisabled,
            // ── Ipe.Ui.Keyed (column + row) ──────────────────────────────────
            K::KeyedColumn,
            K::KeyedRow,
            // ── Ipe.Decimal (40 kernels) ──────────────────────────────────────
            K::DecZero,
            K::DecOne,
            K::DecOneHundred,
            K::DecFromString,
            K::DecFromInt,
            K::DecFromFloat,
            K::DecFromMinor,
            K::DecToString,
            K::DecToStringFixed,
            K::DecToFloat,
            K::DecToInt,
            K::DecToMinor,
            K::DecAdd,
            K::DecSub,
            K::DecMul,
            K::DecDiv,
            K::DecMod,
            K::DecNeg,
            K::DecAbs,
            K::DecFloor,
            K::DecCeil,
            K::DecRound,
            K::DecRoundHalfUp,
            K::DecTruncate,
            K::DecCompare,
            K::DecEq,
            K::DecNeq,
            K::DecLt,
            K::DecLte,
            K::DecGt,
            K::DecGte,
            K::DecMin,
            K::DecMax,
            K::DecIsZero,
            K::DecIsPositive,
            K::DecIsNegative,
            K::DecPercentOf,
            K::DecAddPercent,
            K::DecSubPercent,
            K::DecFormatWith,
            // ── Ipe.Money (11) ─────────────────────────────────────────────────
            K::MoneyMinorUnits,
            K::MoneySymbol,
            K::MoneyCurrencyName,
            K::MoneyIsKnownCurrency,
            K::MoneyFormat,
            K::MoneyFormatWithCode,
            K::MoneyAllocate,
            K::MoneySetRate,
            K::MoneyGetRate,
            K::MoneyHasRate,
            K::MoneyClearRates,
            // ── Ipe.Db.Sql — SqlFragment builder (23) ──────────────
            K::SqlColumn,
            // Ipe.Db.Unsafe.unsafeFragment — the un-validated anti-`Sql.column`.
            K::SqlUnsafeFragment,
            K::SqlParam,
            K::SqlInt,
            K::SqlString,
            K::SqlFloat,
            K::SqlBool,
            K::SqlEq,
            K::SqlNe,
            K::SqlGt,
            K::SqlLt,
            K::SqlGte,
            K::SqlLte,
            K::SqlAnd,
            K::SqlOr,
            K::SqlNot,
            K::SqlIsNull,
            K::SqlIsNotNull,
            K::SqlInList,
            K::SqlLike,
            K::SqlStartsWith,
            // Correlated-subquery existence test (Ipê-new, no legacy oracle).
            K::SqlExists,
            // Column-masking projection term (Ipê-new, no legacy oracle).
            K::SqlMaskedColumn,
            K::DbFindWhere,
            // NULL-preserving projected read for column masking (Ipê-new).
            K::DbFindWhereMasked,
            K::DbFindJoin,
            K::DbFindProjection,
            K::DbFindJoinOrdered,
            K::DbFindProjectionOrdered,
            K::DbDeleteWhere,
            K::DbUpdateWhere,
            // Cross-backend `ON CONFLICT … DO UPDATE` upsert (Ipê-new, no legacy oracle).
            K::DbUpsertFields,
            // Policy-checked secured writes (Store-private, Ipê-new).
            K::DbInsertFieldsChecked,
            K::DbUpdateWhereChecked,
            // Two-store inner-join constructor (getter-arrow scheme, Ipê-new).
            K::StoreJoin,
            // Single-column projection over a join (getter-arrow scheme, Ipê-new).
            K::StoreSelect,
            // Literal-value projection element (Ipê-new, no legacy oracle).
            K::StoreLiteral,
            // Unary text projection operators (Ipê-new, no legacy oracle).
            K::StoreUpper,
            K::StoreLower,
            // Binary coalesce projection operator (Ipê-new, no legacy oracle).
            K::StoreCoalesce,
            // Binary arithmetic projection operators (Ipê-new, no legacy oracle).
            K::StoreAdd,
            K::StoreSub,
            K::StoreMul,
            // Typed accessor query leaves (getter-arrow schemes, Ipê-new).
            K::StoreEqCol,
            K::StoreEqBy,
            // Accessor-typed comparison leaves (Ipê-new, same burndown family).
            K::StoreNeqCol,
            K::StoreNeqBy,
            K::StoreGtCol,
            K::StoreGtBy,
            K::StoreGteCol,
            K::StoreGteBy,
            K::StoreLtCol,
            K::StoreLtBy,
            K::StoreLteCol,
            K::StoreLteBy,
            K::StoreLike,
            K::StoreStartsWith,
            K::StoreIsNull,
            K::StoreNotNull,
            K::StoreInListCol,
            K::StoreInListBy,
            // Accessor-typed column-spec builders (Ipê-new).
            K::StorePrimaryKey,
            K::StoreSerial,
            K::StoreUnique,
            K::StoreDefaultNow,
            K::StoreTouchOnUpdate,
            K::StoreDefaultText,
            K::StoreDefaultInt,
            K::StoreCompositePrimaryKey2,
            K::StoreCompositePrimaryKey3,
            // Row-security policy builders (Ipê-new).
            K::StoreOwnerColumn,
            K::StoreImmutable,
            // Column-masking policy refinement (Ipê-new, no legacy oracle).
            K::StoreMask,
            // Correlated-subquery row-security (Ipê-new, no legacy oracle).
            K::StoreCorrelate,
            K::StoreExistsIn,
            // ORDER BY modifiers (Ipê-new, no legacy oracle).
            K::StoreOrderByLeft,
            K::StoreOrderByRight,
            // `Db.Decode.money`, `Db.Decode.decimal`, and `Db.Decode.bytes` —
            // Ipê-new kernels (the ancestor has no DbDec money/decimal/bytes
            // routes), closing genuine holes rather than relocating legacy
            // `kernel_ty` schemes. Their DbDec siblings are RELOCATED; these
            // are deliberately not.
            K::DbDecMoney,
            K::DbDecDecimal,
            K::DbDecBytes,
            // ── Ipe.Secret (4) ─────────────────────────────
            K::SecretFromString,
            K::SecretReveal,
            // `Secret.use : Secret -> (String -> a) -> a` — Ipê-new scoped
            // consume (no legacy oracle); the polymorphic higher-order arm.
            K::SecretUse,
            K::SecretRedacted,
            // ── Ipe.Regex (6) ─────────────────────────────────────
            K::RegexCompile,
            K::RegexMatch,
            K::RegexFind,
            K::RegexFindAll,
            K::RegexReplace,
            K::RegexSplit,
            // ── Ipe.Path (8) ──────────────────────────────────────
            K::PathFromString,
            K::PathToString,
            K::PathBase,
            K::PathDir,
            K::PathExt,
            K::PathIsAbsolute,
            K::PathUnder,
            K::PathAbsolute,
            // ── Ipe.Trace (3) ──────────────────────────────────────────
            K::TraceSpan,
            K::TraceEvent,
            K::TraceAttr,
            // ── Ipe.Compression (4) ────────────────────────────────────
            K::CompressionGzip,
            K::CompressionGunzip,
            K::CompressionZstdCompress,
            K::CompressionZstdDecompress,
            // ── Ipe.Csv (5) ────────────────────────────────────────────
            K::CsvParse,
            K::CsvParseWithDelimiter,
            K::CsvEncode,
            K::CsvEncodeWithDelimiter,
            K::CsvParseStreamFromFile,
            // ── Ipe.Cache (8) ──────────────────────────────────────────
            K::CacheNewRaw,
            K::CacheGet,
            K::CachePut,
            K::CacheRemove,
            K::CacheClear,
            K::CacheSize,
            K::CacheStats,
            K::CacheDestroyRaw,
            // ── Ipe.Config (16) ────────────────────────────────────
            K::ConfigString,
            K::ConfigInt,
            K::ConfigFloat,
            K::ConfigBool,
            K::ConfigNullable,
            K::ConfigField,
            K::ConfigAt,
            K::ConfigList,
            K::ConfigSucceed,
            K::ConfigFail,
            K::ConfigMap,
            K::ConfigAndThen,
            K::ConfigMap2,
            K::ConfigMap3,
            K::ConfigMap4,
            K::ConfigMap5,
            K::ConfigMap6,
            K::ConfigMap7,
            K::ConfigMap8,
            K::ConfigOneOf,
            K::ConfigIndex,
            K::ConfigKeyValuePairs,
            K::ConfigMaybe,
            K::ConfigDict,
            K::ConfigDecodeToml,
            K::ConfigDecodeYaml,
            K::ConfigDecodeJson,
            K::ConfigLoadFromFile,
            // ── Ipe.Email (1) ──────────────────────────────────────────
            K::EmailSend,
            // ── Ipe.Crypto typed-key newtypes (9) ──────────────────────
            K::CryptoKeyFromString,
            K::CryptoKeyFromBytes,
            K::CryptoMacToHex,
            K::CryptoMacFromHex,
            K::CryptoDigestToBytes,
            K::CryptoDigestToHex,
            K::CryptoHmacSha256WithKey,
            K::CryptoHmacSha512WithKey,
            K::CryptoVerifyHmacSha256,
            // ── Ipe.Email.EmailAddress (2) ──────────────────────────────
            K::EmailAddressParse,
            K::EmailAddressToString,
            // ── Ipe.Url (15) ────────────────────────────────────────
            K::UrlFromString,
            K::UrlToString,
            K::UrlScheme,
            K::UrlHost,
            K::UrlPort,
            K::UrlPath,
            K::UrlQuery,
            K::UrlFragment,
            K::UrlSchemeShown,
            K::UrlBuildQuery,
            K::UrlRelativeParse,
            K::UrlRelativePath,
            K::UrlRelativeQuery,
            K::UrlRelativeFragment,
            K::UrlRelativeToString,
            // ── Ipe.Locale (4) ──────────────────────────────────────────
            K::LocaleFromTag,
            K::LocaleToTag,
            K::StringToUpperIn,
            K::StringToLowerIn,
            // ── Ipe.PubSub (2) ─────────────────────────────────────
            // Runtime exists, emit arm present (`pubsub_publish::<_, IpeError>`),
            // scheme `String -> a -> Task Error Int`.
            K::PubSubPublish,
            K::PubSubPublishNoEcho,
            // ── TEA: Cmd.map / Sub.map (2) ─────────────────────────
            // Ipê-new (no legacy oracle): `(a -> msg) -> Cmd a -> Cmd msg` and
            // the `Sub` twin. Runtime `cmd_map` / `sub_map`, emit arm in
            // `emit_tea_call`.
            K::CmdMap,
            K::SubMap,
            // ── TEA: shape-owned terminal input subscriptions (2) ─────
            // Ipê-new: `Tui.Sub.onKey : (KeyEvent -> msg) -> Sub msg` and
            // `Cli.Sub.onLine : (String -> msg) -> Sub msg`. Runtime
            // `tui_sub_on_key` / `cli_sub_on_line`, emit arm in `emit_tea_call`.
            K::TuiSubOnKey,
            K::CliSubOnLine,
            // ── Task combinators map2..5 + attempt (Ipê-new) ───────
            // `map2..5` combine independent tasks; `attempt` bridges a Task into
            // a Cmd (emit arm in `emit_tea_call`, runtime `cmd_perform`).
            K::TaskMap2,
            K::TaskMap3,
            K::TaskMap4,
            K::TaskMap5,
            K::TaskAttempt,
            // `loop` runs a step to `Done` under a ceiling (Ipê-new).
            K::TaskLoop,
            // `Web.embed : WebConfig -> WebApp` — Ipê-new (no legacy oracle);
            // a mountable web-app handle sharing `Web.tea`'s cfg scheme.
            K::WebEmbed,
            // `Web.pageLink : List (WebRoute page) -> List (Attribute msg) ->
            // { to : page, current : page, label : Element msg } -> Element msg`
            // — Ipê-new (no legacy oracle); its scheme lives in `stdlib_scheme`.
            K::WebPageLink,
            // ── Ipe.App runtime-config front door (8, Ipê-new) ──────────────
            K::WebAppWith,
            K::AppFromEnv,
            K::AppFromEnvRequired,
            K::HostBind,
            K::LogLevelSetting,
            K::DbUrlSetting,
            K::ConsoleAdminToken,
            K::ConsoleIngestToken,
            K::ConsoleMetricsToken,
            K::WebCsrf,
            K::WebSessionTtl,
            K::WebAuthMaxLifetime,
            K::WebAuthSlideWindow,
            K::WebAuthRevocationMode,
            // Config-tag ADT constructors — nullary values of the
            // closed `HostMode` / `LogLevel` / `CsrfMode` / `RevocationMode` types,
            // projected to a raw `Int` tag at emit.
            K::HostLoopback,
            K::HostAllInterfaces,
            K::HostEnvDriven,
            K::LevelDebug,
            K::LevelInfo,
            K::LevelWarn,
            K::LevelError,
            K::WebCsrfStrict,
            K::WebCsrfInherit,
            K::WebRevocationOff,
            K::WebRevocationStore,
            // `Server.mountApp : String -> WebApp -> Route` — Ipê-new (no legacy
            // oracle); mounts an embedded web app into the shared server router.
            K::ServerMountApp,
            // `Server.withRevocation : RevocationMode -> AuthConfig -> AuthConfig` —
            // Ipê-new (no legacy oracle); arms the revocation gate on an auth config.
            K::ServerWithRevocation,
            // `Auth.Revocation` management kernels (4) — Ipê-new (no legacy oracle):
            // `revokeUser`/`revokeSession`/`restoreUser` are
            // `Principal -> String -> Task Error ()`;
            // `isRevoked` is `String -> Task Error Bool`.
            K::AuthRevocationRevokeUser,
            K::AuthRevocationRevokeSession,
            K::AuthRevocationRestoreUser,
            K::AuthRevocationIsRevoked,
            // ── Ipe.Color constructor kernels (Ipê-new, no legacy oracle) ──
            K::ColorRgb,
            K::ColorRgba,
            K::ColorHsl,
            K::ColorHsla,
            K::ColorWhite,
            K::ColorBlack,
            K::ColorRed,
            K::ColorGreen,
            K::ColorBlue,
            K::ColorTransparent,
            // Ipe.Color accessors + manipulation
            K::ColorToCss,
            K::ColorToCssRgba,
            K::ColorToHex,
            K::ColorLuminance,
            K::ColorWithAlpha,
            K::ColorMix,
            K::ColorBlend,
            K::ColorLighten,
            K::ColorDarken,
            K::ColorSaturate,
            K::ColorDesaturate,
            K::ColorRotateHue,
            K::ColorComplementary,
            K::ColorGrayscale,
            // Ipe.Color a11y / profile / parse kernels (S3)
            K::ColorFromHex,
            K::ColorFromName,
            K::ColorTrueColorProfile,
            K::ColorAnsi256Profile,
            K::ColorAnsi16Profile,
            K::ColorNoColorProfile,
            K::ColorToAnsi,
            K::ColorWcagAa,
            K::ColorWcagAaa,
            K::ColorNormalText,
            K::ColorLargeText,
            K::ColorContrastRatio,
            K::ColorReadableTextOn,
            K::ColorMeetsWcag,
            K::ColorMaximumContrast,
            K::ColorProtanopia,
            K::ColorDeuteranopia,
            K::ColorTritanopia,
            K::ColorSimulate,
            // Ipe.Db.Location — the typed location `Db.open` takes (Ipê-new).
            K::DbLocationFile,
            K::DbLocationMemory,
            K::DbLocationDsn,
        ]
    };

    /// REACHABLE-BUT-UNLOWERED kernels: they HAVE a runtime fn AND a canon
    /// qualifier (so a user program can name them — distinct from
    /// `KNOWN_UNBACKED`, which has no runtime fn), but their LOWERING is not yet
    /// implemented, so `stdlib_scheme` intentionally leaves them un-schemed and a
    /// caller fails closed. `Web.appRouted` lowering is `Feature::RoutedWebApp`
    /// unsupported (`lower.rs`); its type is a closed config record, not a simple
    /// curried `Ty`. When routed-live lowering lands it moves to `FIRST_SCHEMED`
    /// with the dedicated `Ty::Record` arm (design table Option A). Excluded from
    /// `stdlib_scheme_total_over_reachable` until then.
    const REACHABLE_BUT_UNLOWERED: &[StdlibKernel] = {
        use StdlibKernel as K;
        &[K::WebAppRouted]
    };

    /// KNOWN-UNBACKED kernels: present in `StdlibKernel::ALL` (so they carry a
    /// registry index) but deliberately NEVER schemed. These are the
    /// `Ipe.Remote` kernels, read from their SSOT
    /// `StdlibKernel::REMOTE_INTERCEPTED`: none has a lowering, emit arm or
    /// runtime function yet, so every reference is refused (IPE-L0108). Do NOT
    /// scheme a kernel into `FIRST_SCHEMED` before its runtime function and emit
    /// arm exist — that forges an exit-0 path to an unbacked kernel (SEAL
    /// violation). Enforced by `known_unbacked_never_schemed`.
    const KNOWN_UNBACKED: &[StdlibKernel] = &StdlibKernel::REMOTE_INTERCEPTED;

    /// KNOWN-UNBACKED kernels are in `ALL`, are disjoint from the migrated
    /// sets, and `stdlib_scheme` returns `None` for them. Pins the deliberate
    /// unbacked exclusion so a future accidental scheme (an exit-0 path to a
    /// non-existent runtime fn) fails loudly here.
    #[test]
    fn known_unbacked_never_schemed() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        for &k in KNOWN_UNBACKED {
            assert!(
                StdlibKernel::ALL.contains(&k),
                "{k:?} must be in ALL to carry a registry index",
            );
            assert!(
                !RELOCATED.contains(&k) && !FIRST_SCHEMED.contains(&k),
                "{k:?} is KNOWN-UNBACKED and must not be in RELOCATED/FIRST_SCHEMED",
            );
            assert!(
                builder.resolve_scheme(k.def().scheme).is_none(),
                "{k:?} is KNOWN-UNBACKED (no runtime fn, qualifier not in \
                 qual_vars) and must NOT be schemed — a scheme forges an exit-0 \
                 path to an unbacked kernel.",
            );
        }

        // REACHABLE_BUT_UNLOWERED is a bounded escape hatch, not a dumping
        // ground: each entry must be in ALL, return `None` (un-schemed, fails
        // closed for callers), and be disjoint from the other three buckets.
        for &k in REACHABLE_BUT_UNLOWERED {
            assert!(
                StdlibKernel::ALL.contains(&k),
                "{k:?} must be in ALL to carry a registry index",
            );
            assert!(
                builder.resolve_scheme(k.def().scheme).is_none(),
                "{k:?} is REACHABLE_BUT_UNLOWERED and must NOT be schemed until \
                 its lowering lands (a caller must fail closed, not type-check).",
            );
            assert!(
                !RELOCATED.contains(&k)
                    && !FIRST_SCHEMED.contains(&k)
                    && !KNOWN_UNBACKED.contains(&k),
                "{k:?} is REACHABLE_BUT_UNLOWERED and must be disjoint from the \
                 other classification buckets.",
            );
        }
    }

    /// Build a scheme-test `Builder` plus the pre-interned `(qualifier, name)`
    /// symbol for every `StdlibKernel::ALL` variant, in lockstep order.
    ///
    /// Returns the interner + uf by value so the caller owns them for the
    /// `Builder` borrow (the closure-free layout keeps the borrow-checker happy
    /// without `unsafe`).
    fn make_builder(interner: &mut Interner) -> Builtins {
        Builtins::new(interner).expect("Builtins::new must not fail in tests")
    }

    // `kernel_ty` is deleted, so a two-source `stdlib_scheme_matches_legacy`
    // parity check is structurally impossible. `migrated_set_burndown` pins the
    // exact Some set (RELOCATED ∪ FIRST_SCHEMED ⟺ Some), which subsumes both
    // "every RELOCATED kernel is Some" and "every Some scheme is classified
    // RELOCATED or FIRST_SCHEMED". The `first_schemed_were_holes` test below
    // holds the classify guard (RELOCATED ∩ FIRST_SCHEMED = ∅), and the golden
    // suite exercises each RELOCATED scheme's emit.

    /// A was-a-hole oracle (`FIRST_SCHEMED` kernel had NO legacy scheme,
    /// `kernel_ty` → the un-typed sentinel) is not checkable — the legacy
    /// table is deleted. What stays checkable is that `FIRST_SCHEMED` and
    /// `RELOCATED` are DISJOINT (a scheme is a hole XOR a relocation, never
    /// both) and that every `FIRST_SCHEMED` kernel is actually schemed.
    /// Disjointness is NOT implied by `migrated_set_burndown` (an overlapping
    /// kernel still satisfies the union membership), so this is a genuine
    /// independent guard.
    #[test]
    fn first_schemed_were_holes() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        for &k in FIRST_SCHEMED {
            assert!(
                !RELOCATED.contains(&k),
                "FIRST_SCHEMED {k:?} is ALSO in RELOCATED — a kernel is a hole \
                 XOR a relocation, never both; classify it into exactly one \
                 bucket.",
            );
            assert!(
                builder.resolve_scheme(k.def().scheme).is_some(),
                "FIRST_SCHEMED {k:?} does not resolve to a scheme — a \
                 first-schemed kernel must actually be schemed (via its table arm \
                 or, once migrated, its structural `TyShape`).",
            );
        }
    }

    /// The interned `RetryPolicy` field symbols must resolve to exactly the
    /// shared `RETRY_POLICY_FIELDS` set — that const is the single source of
    /// truth the lowering gate matches against, so any drift between the two
    /// (a renamed field, an added/removed field) is a build error here rather
    /// than a silent gate mismatch (an over- or under-broad exemption).
    #[test]
    fn retry_policy_field_symbols_match_ssot() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut field_names: Vec<&str> = [
            builtins.field_symbol(FieldTag::RetryBaseMs),
            builtins.field_symbol(FieldTag::RetryMaxAttempts),
            builtins.field_symbol(FieldTag::RetryShouldRetry),
            builtins.field_symbol(FieldTag::RetryStrategy),
        ]
        .into_iter()
        .filter_map(|s| interner.resolve(s))
        .collect();
        field_names.sort_unstable();
        let mut expected: Vec<&str> = crate::RETRY_POLICY_FIELDS.to_vec();
        expected.sort_unstable();
        assert_eq!(
            field_names, expected,
            "the interned RetryPolicy field symbols drifted from \
             RETRY_POLICY_FIELDS; update the shared const and the lowering gate \
             together.",
        );
    }

    /// The field-name → required-type mapping encoded in `is_retry_policy_record`
    /// (in `ipe_lower`) must stay in sync with the kernel scheme field types.
    /// This test pins the interned type-name strings the scheme uses for each
    /// field so a future rename of `Int`/`Bool` or a field-type change in the
    /// kernel scheme that is not reflected in the lowering predicate becomes a
    /// red test rather than a silent SEAL hole.
    ///
    /// The lowering predicate maps:
    ///   `baseMs`, `kind`, `maxAttempts` → `Int`
    ///   `jitter`                        → `Bool`
    ///   `shouldRetry`                   → kernel arrow (`e -> Bool`)
    #[test]
    fn retry_policy_field_type_mapping_matches_kernel_scheme() {
        let mut interner = Interner::new();
        make_builder(&mut interner);
        // Verify the built-in type names the predicate checks are still correct.
        // If `Int` or `Bool` are renamed, these assertions fail before the SEAL
        // gap appears in emitted code.
        let int_sym = interner.intern("Int").expect("intern Int");
        assert_eq!(
            interner.resolve(int_sym).unwrap(),
            "Int",
            "built-in Int name changed; update is_retry_policy_record in ipe_lower"
        );
        let bool_sym = interner.intern("Bool").expect("intern Bool");
        assert_eq!(
            interner.resolve(bool_sym).unwrap(),
            "Bool",
            "built-in Bool name changed; update is_retry_policy_record in ipe_lower"
        );
        let error_sym = interner.intern("Error").expect("intern Error");
        assert_eq!(
            interner.resolve(error_sym).unwrap(),
            "Error",
            "built-in Error name changed; update is_kernel_shouldretry_ty in ipe_lower"
        );
    }

    /// Condition 4 — monotone burndown. Scheme resolution returns `Some` for
    /// EXACTLY `RELOCATED ∪ FIRST_SCHEMED` and `None` for every other variant.
    /// Pins the migrated set so an accidental over- or under-migration is caught.
    ///
    /// Resolution is read through [`Builder::resolve_scheme`] — the same adapter
    /// inference and [`kernel_type_table`] use, which interprets each schemed
    /// kernel's `TyShape` — so the burndown tracks the true schemed set.
    #[test]
    fn migrated_set_burndown() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        for &k in StdlibKernel::ALL {
            let migrated = builder.resolve_scheme(k.def().scheme).is_some();
            let expected = RELOCATED.contains(&k) || FIRST_SCHEMED.contains(&k);
            assert_eq!(
                migrated, expected,
                "resolve_scheme({k:?}).is_some() = {migrated} but \
                 RELOCATED∪FIRST_SCHEMED membership = {expected}",
            );
        }
    }

    /// The live table carries exactly one row per `StdlibKernel::ALL` member,
    /// in `ALL` order: a filter that drops a row (the absent-means-unschemed
    /// encoding) goes red here.
    #[test]
    fn kernel_type_table_has_one_row_per_wired_kernel_in_all_order() {
        let mut interner = Interner::new();
        let table = kernel_type_table(&mut interner).expect("the kernel table must derive");
        let kernels: Vec<StdlibKernel> = table.rows().map(|(k, _)| k).collect();
        assert_eq!(kernels.as_slice(), StdlibKernel::ALL);
    }

    /// A kernel the resolver does not scheme is an explicit `Unschemed` row,
    /// never a dropped one (injected resolver: holds whatever the registry
    /// currently schemes).
    #[test]
    fn an_unschemed_kernel_is_an_explicit_row() {
        let (schemed, unschemed) = (StdlibKernel::LogInfo, StdlibKernel::ListMap);
        let table = KernelSchemeTable::build(&[schemed, unschemed], |k| {
            (k == schemed).then_some(Ty::Unit)
        });
        let rows: Vec<(StdlibKernel, &KernelScheme)> = table.rows().collect();
        assert_eq!(
            rows,
            [
                (schemed, &KernelScheme::Schemed(Ty::Unit)),
                (unschemed, &KernelScheme::Unschemed),
            ]
        );
        assert_eq!(table.scheme(unschemed), Some(&KernelScheme::Unschemed));
        assert_eq!(table.schemed().count(), 1);
    }

    /// The registry-vs-table boundary: a table row is `Unschemed` exactly when
    /// the registry declares no scheme shape, and every KNOWN-UNBACKED kernel
    /// is an explicit `Unschemed` row.
    #[test]
    fn table_unschemed_iff_registry_shape_absent() {
        let mut interner = Interner::new();
        let table = kernel_type_table(&mut interner).expect("the kernel table must derive");
        for &k in StdlibKernel::ALL {
            let scheme = table.scheme(k);
            assert!(scheme.is_some(), "{k:?} is in ALL and must carry a row");
            assert_eq!(
                matches!(scheme, Some(KernelScheme::Unschemed)),
                k.scheme_shape().is_none(),
                "{k:?}: table row {scheme:?} disagrees with the registry's scheme shape",
            );
        }
        assert!(
            table
                .rows()
                .any(|(_, scheme)| matches!(scheme, KernelScheme::Unschemed)),
            "the live table must carry an Unschemed row (KNOWN_UNBACKED pins one)",
        );
        for &k in KNOWN_UNBACKED {
            assert_eq!(
                table.scheme(k),
                Some(&KernelScheme::Unschemed),
                "{k:?} is KNOWN-UNBACKED and must be an explicit Unschemed row",
            );
        }
    }

    /// An unwired kernel (outside `ALL`) has no row: absence means "not
    /// wired", never "unschemed". The pair mirrors the kernels crate's
    /// test-local `UNWIRED_VARIANTS` (`all_covers_every_variant_except_documented_exclusions`).
    #[test]
    fn an_unwired_kernel_has_no_row() {
        let mut interner = Interner::new();
        let table = kernel_type_table(&mut interner).expect("the kernel table must derive");
        assert_eq!(table.scheme(StdlibKernel::TaskRun), None);
        assert_eq!(table.scheme(StdlibKernel::TaskPerform), None);
    }

    /// The number of leading `->` arrows on a scheme's curried spine — its
    /// Ipê-level argument count.
    ///
    /// Walks ONLY the result (right) branch of each top-level [`Ty::Fun`],
    /// stopping at the first non-`Fun` node. A function that sits in an
    /// *argument* position (a higher-order kernel's callback, e.g. the
    /// `(Char -> Char)` in `String.map : (Char -> Char) -> String -> String`) is
    /// NOT descended into: it is one argument, not two, so `String.map` counts
    /// two arrows, matching its arity of 2. A kernel whose *result* is itself a
    /// function would count that trailing arrow too — which is the point: such a
    /// kernel's declared arity must include it, or the two disagree and the
    /// coherence test fires.
    fn scheme_arrow_count(ty: &Ty) -> u8 {
        let mut n: u8 = 0;
        let mut cur = ty;
        while let Ty::Fun(_, result) = cur {
            n = n.saturating_add(1);
            cur = result;
        }
        n
    }

    /// Kernels whose *result value is itself a function*, so their scheme's
    /// curried spine carries exactly ONE arrow more than `def().arity`.
    ///
    /// A `Middleware.with*` kernel is a handler transformer: applied to its
    /// declared arguments (a config plus, for most, nothing else) it yields a
    /// `Handler` value — and a `Handler` is `Req -> Task Resp`, itself a
    /// one-arrow function type. So `withLogging : Handler -> Handler` has
    /// arity 1 (it is applied to one argument, the wrapped handler) but a
    /// two-arrow scheme `(Req -> Task Resp) -> (Req -> Task Resp)`: the trailing
    /// arrow belongs to the RETURNED handler value, not to an argument position.
    /// The runtime confirms it — `middleware_with_logging(h) -> ServerHandler`
    /// takes one argument and returns a handler closure.
    ///
    /// This is the ONE legitimate non-1:1 arrow-vs-arity class; it is listed
    /// explicitly (with this reason) rather than excluded silently, so a NEW
    /// returns-a-function kernel that forgot to account for its trailing arrow
    /// still trips the coherence test until it is classified here on purpose.
    const RETURNS_HANDLER: &[StdlibKernel] = &[
        StdlibKernel::MiddlewareWithCors,
        StdlibKernel::MiddlewareWithLogging,
        StdlibKernel::MiddlewareWithBasicAuth,
        StdlibKernel::MiddlewareWithRateLimit,
        StdlibKernel::MiddlewareWithCsrf,
    ];

    /// The arity ↔ scheme coherence tripwire (the declared-but-mis-schemed
    /// drift catcher).
    ///
    /// For every schemed kernel in [`StdlibKernel::ALL`], resolve its scheme
    /// THROUGH the [`SchemeKey`] bridge — `def().scheme` -> [`Builder::resolve_scheme`] —
    /// and assert the scheme's leading-arrow count equals `def().arity`, plus one
    /// for the [`RETURNS_HANDLER`] class whose result value is itself a function.
    /// This is the extension of ADR 0002's
    /// `callee_arity`-derives-from-`decl().arity` rule to the *scheme*: a kernel
    /// whose declared arity disagrees with the arrow count of its type is a
    /// coherence failure here, caught pre-cargo, not a silent hole deep in the
    /// emitter — the drift class where a declared member had no coherent scheme
    /// and shipped as an exit-0-then-cargo-fail.
    ///
    /// Routing through [`Builder::resolve_scheme`] (not `stdlib_scheme` directly)
    /// is deliberate: it exercises the scheme-by-key bridge, proving `def().scheme`
    /// is resolvable to the exact same `Ty` the table produces.
    ///
    /// The relationship is 1:1 for every kernel except [`RETURNS_HANDLER`]:
    /// a curried `arg0 -> … -> result` scheme has `arity` leading arrows, and a
    /// nullary value kernel (e.g. `Jwt.claims : Claims`) has arity 0 and a
    /// non-`Fun` scheme (0 arrows). The returns-a-function class carries exactly
    /// one extra trailing arrow (the returned handler's own `Req -> Task Resp`),
    /// encoded above with its reason.
    #[test]
    fn scheme_arrow_count_matches_arity() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let mut mismatches: Vec<(StdlibKernel, u8, u8)> = Vec::new();
        for &k in StdlibKernel::ALL {
            let def = k.def();
            // Only schemed kernels are checked; the un-schemed (routed /
            // unlowered) buckets are gated by `stdlib_scheme_total_over_reachable`
            // and fail closed at their call sites, so there is no scheme to weigh
            // against arity here.
            if let Some(scheme) = builder.resolve_scheme(def.scheme) {
                let arrows = scheme_arrow_count(&scheme);
                // The returns-a-function class carries one arrow for its returned
                // handler value on top of its argument arrows; every other kernel
                // is strictly arrows == arity.
                let extra = u8::from(RETURNS_HANDLER.contains(&k));
                let expected = def.arity.saturating_add(extra);
                if arrows != expected {
                    mismatches.push((k, arrows, expected));
                }
            }
        }
        assert!(
            mismatches.is_empty(),
            "arity <-> scheme coherence broken — these kernels' scheme \
             arrow-count disagrees with the expected count (def().arity, plus \
             one for the returns-a-function class): {mismatches:?} \
             (kernel, scheme_arrows, expected)",
        );
    }

    /// Totality gate. Scheme resolution is TOTAL over the reachable set:
    /// every `StdlibKernel` except the explicit `KNOWN_UNBACKED` exclusions has a
    /// concrete scheme. This is the load-bearing precondition for deleting the
    /// `Ty::Var(u32::MAX)` fallback — only sound if no reachable kernel is
    /// silently riding it. If this fails, it prints the un-schemed variants;
    /// they must be schemed (or classified `KNOWN_UNBACKED`).
    ///
    /// Read through [`Builder::resolve_scheme`], which interprets each schemed
    /// kernel's `TyShape` — exactly as inference does.
    #[test]
    fn stdlib_scheme_total_over_reachable() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let unschemed: Vec<StdlibKernel> = StdlibKernel::ALL
            .iter()
            .copied()
            .filter(|k| {
                !KNOWN_UNBACKED.contains(k)
                    && !REACHABLE_BUT_UNLOWERED.contains(k)
                    && builder.resolve_scheme(k.def().scheme).is_none()
            })
            .collect();
        assert!(
            unschemed.is_empty(),
            "stdlib_scheme is NOT total over the reachable set — these variants \
             are neither schemed nor KNOWN_UNBACKED, so the un-typed sentinel \
             fallback cannot be deleted yet: {unschemed:?}",
        );
    }

    /// SEAL. The banned F1 exit-0 sentinel (`Ty::Var` at the
    /// reserved max id) is GONE from the code: `kernel_ty` and its
    /// `_ => <sentinel>` fallthrough are deleted, and `constrain_var_kernel`
    /// fails closed with IPE-L0108 on a registry miss. This test freezes that by
    /// scanning this very source file: no NON-COMMENT line may contain the
    /// sentinel token, so any reintroduction (a new fallback, a resurrected
    /// legacy arm) is a compile-time-adjacent test failure. Comment/doc lines
    /// are excluded — they legitimately narrate the retired sentinel's history.
    /// The needle is built via `concat!` so this test's own source does not
    /// contain the contiguous banned token and thus never self-matches.
    #[test]
    fn no_ty_var_max_sentinel() {
        let src = concat!(
            include_str!("../mod.rs"),
            include_str!("../builtins.rs"),
            include_str!("../builder_core.rs"),
            include_str!("../constrain_ast.rs"),
            include_str!("../scheme_table.rs"),
            include_str!("../zonk.rs"),
        );
        let needle = concat!("Ty::Var(u32::", "MAX)");
        for (idx, line) in src.lines().enumerate() {
            // Strip the comment tail: everything from the first `//` onward.
            // `///` / `//!` doc lines and inline `// …` trailers thus drop out,
            // leaving only executable code / string literals to inspect.
            let code = line.split("//").next().unwrap_or(line);
            assert!(
                !code.contains(needle),
                "F1 sentinel token reintroduced in CODE at constrain.rs:{} — \
                 the exit-0 un-typed-kernel fallback must stay deleted (Task 1c \
                 seal). Offending line: {line:?}",
                idx + 1,
            );
        }
    }

    /// Condition 2 — the fail-closed path is REACHABLE. When the registry does
    /// not type a kernel, `kernel_scheme_or_unsupported` raises the
    /// IPE-L0108-shaped `Err` (loud), NOT a silent `Ty::Var`. Also checks
    /// registry-first precedence and single-source resolution.
    ///
    /// The legacy string table is DELETED and
    /// `constrain_var_kernel` passes `None` for the legacy slot, so a registry
    /// miss (`None` id, or a `REACHABLE_BUT_UNLOWERED` bucket) reaches this exact
    /// `Err` live in the constrain path — the seal that removed the exit-0 hole.
    #[test]
    fn both_miss_is_fail_closed() {
        let span = Span::DUMMY;
        let a = Ty::Var(0);
        let b = Ty::Var(1);

        // BOTH miss → fail-closed IPE-L0108.
        let err = Builder::kernel_scheme_or_unsupported(None, None, span)
            .expect_err("both-miss must fail closed, not type as Ty::Var");
        assert!(
            matches!(
                err,
                Diagnostic::Lower {
                    msg: LowerError::Unsupported(Feature::Kernels),
                    ..
                }
            ),
            "expected IPE-L0108 (Feature::Kernels), got {err:?}",
        );

        // Registry present → used.
        assert_eq!(
            Builder::kernel_scheme_or_unsupported(Some(a.clone()), None, span),
            Ok(a.clone()),
        );
        // Only legacy present → used.
        assert_eq!(
            Builder::kernel_scheme_or_unsupported(None, Some(b.clone()), span),
            Ok(b.clone()),
        );
        // Both present → registry wins (parse-once precedence).
        assert_eq!(
            Builder::kernel_scheme_or_unsupported(Some(a.clone()), Some(b), span),
            Ok(a),
        );
    }

    /// The `Key` obligation qualifier (`Set`/`Dict`/`Cache`) selects the WHOLE
    /// module in `key_obligation_for`, a SUPERSET of the keyed kernels pinned in
    /// `OBLIGATION_SLOTS`. A non-keyed member (`Dict.size`, `Set.toList`,
    /// `Cache.clear`, …) has no pinned `Key` slot, so it must reach the
    /// no-obligation return and type-check — NOT be turned away with IPE-L0108.
    /// This drives the real `constrain_var_kernel` tie site (not a synthetic
    /// scheme), the exact path a `f d = Dict.size d` reference walks, so a
    /// regression that fails these closed (making the whole Set/Dict stdlib stop
    /// type-checking) breaks the build here. The keyed members must still resolve
    /// too — their `Ord`/`Hash` bound is layered without error.
    #[test]
    fn non_keyed_set_dict_kernels_type_check() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        // `module`/`name` are retained only for diagnostics at the tie site.
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        // A kernel reference is constrained inside a def, so it walks with that
        // def's module as its home.
        builder.current_home = crate::ModuleHome::new(vec![dummy]);

        // Non-keyed Set/Dict/Cache kernels: selected by the module qualifier but
        // absent from OBLIGATION_SLOTS → must return Ok (no key bound), not L0108.
        for k in [
            StdlibKernel::DictSize,
            StdlibKernel::DictMember,
            StdlibKernel::DictKeys,
            StdlibKernel::DictMap,
            StdlibKernel::SetToList,
            StdlibKernel::SetFoldl,
            StdlibKernel::CacheClear,
            StdlibKernel::CacheSize,
        ] {
            let r = builder.constrain_var_kernel(Some(k), dummy, dummy, Span::DUMMY);
            assert!(
                r.is_ok(),
                "{k:?}: non-keyed Set/Dict/Cache kernel must type-check (no pinned \
                 Key slot = no-obligation), got {r:?}",
            );
        }

        // Keyed kernels still resolve — the Ord/Hash key bound is layered without
        // error (its refusal of a non-comparable key is a solve-time property,
        // pinned at the CLI/pipeline level).
        for k in [
            StdlibKernel::DictInsert,
            StdlibKernel::DictGet,
            StdlibKernel::SetInsert,
            StdlibKernel::SetMap,
        ] {
            let r = builder.constrain_var_kernel(Some(k), dummy, dummy, Span::DUMMY);
            assert!(
                r.is_ok(),
                "{k:?}: keyed kernel must still resolve, got {r:?}"
            );
        }
    }

    /// `constrain_def` scopes its home to the walk: once a def is constrained,
    /// a record minted outside any def is refused rather than stamped with the
    /// last def's module, which would frame its span in the wrong file.
    #[test]
    fn home_does_not_outlive_its_def() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let dep = interner.intern("Dep").expect("intern Dep");
        let name = interner.intern("one").expect("intern one");
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        let def = super::super::canon::Def::Untyped {
            home: vec![dep],
            name: ipe_diagnostics::Located {
                span: Span::DUMMY,
                value: name,
            },
            patterns: Vec::new(),
            body: ipe_diagnostics::Located {
                span: Span::DUMMY,
                value: super::super::canon::Expr_::Int(1),
            },
        };
        let shared = builder.flex().expect("mint the binding's shared var");
        builder.untyped.insert(
            (vec![dep], name),
            UntypedDef {
                var: shared,
                name_span: Span::DUMMY,
            },
        );
        builder
            .constrain_def(&def)
            .expect("an Int literal def constrains");
        let err = builder
            .home()
            .expect_err("no def is being constrained once constrain_def returns");
        assert!(
            matches!(
                err,
                Diagnostic::CompilerBug {
                    where_: "ipe_types::Builder::home",
                    ..
                }
            ),
            "expected the homeless-mint refusal, got {err:?}",
        );
    }

    /// The HOF callback-result classifier agrees with every resolved kernel scheme.
    ///
    /// [`StdlibKernel::hof_result_vars`] reads the kernel's `TyShape`; this
    /// oracle re-derives the same set from the scheme [`Builder::resolve_scheme`]
    /// resolves, walking the first `arity` parameters for callbacks whose final
    /// result is a bare variable. Every kernel's classified set equals the
    /// oracle's, whatever its class or result: no kernel is exempt, since every
    /// runtime slot applies its callback at an exact arity. A classifier that
    /// drifted from the schemes would
    /// tie the obligation to the wrong variable, letting the hazard variable
    /// escape unchecked.
    #[test]
    fn hof_result_vars_match_scheme_shapes() {
        use ipe_intern::Symbol;
        use ipe_kernels::BuiltinTag;
        use std::collections::BTreeSet;

        fn arrow_final(mut t: &Ty) -> &Ty {
            while let Ty::Fun(_, r) = t {
                t = r;
            }
            t
        }
        // An opaque boxed wrapper's argument is its payload, not a callback.
        fn collect(t: &Ty, wrappers: &[Symbol], found: &mut BTreeSet<u32>) {
            match t {
                Ty::Fun(..) => {
                    if let Ty::Var(v) = arrow_final(t) {
                        found.insert(*v);
                    }
                }
                Ty::Con { name, .. } if wrappers.contains(name) => {}
                Ty::Con { args, .. } | Ty::Tuple(args) => {
                    for a in args {
                        collect(a, wrappers, found);
                    }
                }
                Ty::Record(fields, _) => {
                    for f in fields.values() {
                        collect(f, wrappers, found);
                    }
                }
                Ty::Var(_) | Ty::Wildcard | Ty::Unit => {}
            }
        }
        fn oracle(scheme: &Ty, arity: u8, wrappers: &[Symbol]) -> BTreeSet<u32> {
            let mut found = BTreeSet::new();
            let mut cur = scheme;
            for _ in 0..arity {
                let Ty::Fun(param, rest) = cur else { break };
                collect(param, wrappers, &mut found);
                cur = rest;
            }
            found
        }

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let wrappers = [
            BuiltinTag::Task,
            BuiltinTag::Cmd,
            BuiltinTag::Sub,
            BuiltinTag::Decoder,
        ]
        .map(|tag| builtins.builtin_symbol(tag));
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        for &k in StdlibKernel::ALL {
            let classified: BTreeSet<u32> = k.hof_result_vars().vars().map(u32::from).collect();
            if k.scheme_shape().is_none() {
                assert!(classified.is_empty(), "{k:?}: unschemed yet obliged");
                continue;
            }
            // An unresolvable kernel fails closed at every reference.
            let Some(scheme) = builder.resolve_scheme(k.def().scheme) else {
                continue;
            };
            let decl = k.decl();
            let derived = oracle(&scheme, decl.arity, &wrappers);
            assert_eq!(
                classified, derived,
                "{k:?}: classifier disagrees with the scheme's callback results",
            );
        }
    }

    /// Obliged kernels sit at their callback's final-result variable, one duty for every class.
    ///
    /// Pins the `Maybe`/`Result` family and the collection HOFs, the
    /// boxed-wrapper and handler-class kernels as obliged alike, and a
    /// structured callback result as unobliged.
    #[test]
    fn hof_result_vars_pins_and_exemptions() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let pins: &[(StdlibKernel, &[u8])] = &[
            (StdlibKernel::MaybeMap, &[1]),
            (StdlibKernel::ResultMap, &[1]),
            (StdlibKernel::ResultMapError, &[1]),
            (StdlibKernel::MaybeAndMap, &[1]),
            (StdlibKernel::ResultAndMap, &[1]),
            (StdlibKernel::MaybeMap2, &[2]),
            (StdlibKernel::ResultMap2, &[2]),
            (StdlibKernel::MaybeMap3, &[3]),
            (StdlibKernel::ResultMap3, &[3]),
            (StdlibKernel::MaybeMap4, &[4]),
            (StdlibKernel::ResultMap4, &[4]),
            (StdlibKernel::MaybeMap5, &[5]),
            (StdlibKernel::ResultMap5, &[5]),
            (StdlibKernel::ListMap, &[1]),
            (StdlibKernel::ListFoldl, &[1]),
            (StdlibKernel::DictMap, &[2]),
            (StdlibKernel::StringFoldl, &[0]),
        ];
        for &(k, want) in pins {
            assert!(
                builder.resolve_scheme(k.def().scheme).is_some(),
                "{k:?}: an obliged kernel must resolve",
            );
            let got: Vec<u8> = k.hof_result_vars().vars().collect();
            assert_eq!(got, want, "{k:?}: callback-result obligation moved");
        }

        for k in [
            StdlibKernel::TaskMap,
            StdlibKernel::CmdMap,
            StdlibKernel::SubMap,
            StdlibKernel::JsonDecMap,
            StdlibKernel::JsonDecMap2,
            StdlibKernel::ConfigMap3,
            StdlibKernel::DbDecMap3,
            StdlibKernel::UiOnInput,
        ] {
            assert!(
                !k.hof_result_vars().is_empty(),
                "{k:?} must owe the callback duty",
            );
        }
        // A structured callback result (`a -> Maybe b`) carries no bare result variable.
        assert!(StdlibKernel::MaybeAndThen.hof_result_vars().is_empty());
        // A pipeline's `Decoder (a -> b)` is the chain payload, not a callback.
        for k in [StdlibKernel::JsonDecPRequired, StdlibKernel::DbDecRequired] {
            assert!(
                k.hof_result_vars().is_empty(),
                "{k:?}: a payload is no callback"
            );
        }
    }

    /// Every pinned kernel-obligation slot's scheme literally contains its
    /// `Ty::Var(slot)` — the coherence tripwire mirroring
    /// `hof_result_vars_match_scheme_shapes` for the shape-(B) obligations
    /// (Dict/Set/Cache key, `Set.map` result, `Db.*` SQL-param, `Log.*With`/
    /// `Debug.log` Show, `Web.tea`/`Web.embed` Model+notFound, `Web.route`
    /// page+builder). The `constrain_var_kernel` tie sites now fail closed on a
    /// missing slot, so a scheme-var reorder that drops the slot would surface
    /// as a loud IPE-L0108 at type-check; this test is the SECOND, independent
    /// boundary (defend-in-depth) that turns the same drift into a build break.
    /// Freezes the covered count so silently removing an entry (obligation
    /// gone → hazard reopened) fails here.
    #[test]
    fn obligation_slots_match_scheme_shapes() {
        use super::super::constrain_ast::{EXPECTED_OBLIGATION_SLOT_COUNT, OBLIGATION_SLOTS};

        // Collect every raw `Ty::Var(n)` id reachable in a scheme (a scheme
        // never carries a solver-space tagged var, so a plain structural walk
        // suffices — the row-tail `Open(n)` carries a var id too).
        fn collect_scheme_var_ids(t: &Ty, out: &mut std::collections::BTreeSet<u32>) {
            match t {
                Ty::Var(n) => {
                    out.insert(*n);
                }
                Ty::Fun(a, b) => {
                    collect_scheme_var_ids(a, out);
                    collect_scheme_var_ids(b, out);
                }
                Ty::Con { args, .. } | Ty::Tuple(args) => {
                    for a in args {
                        collect_scheme_var_ids(a, out);
                    }
                }
                Ty::Record(fields, tail) => {
                    for f in fields.values() {
                        collect_scheme_var_ids(f, out);
                    }
                    if let super::super::RowTail::Open(n) = tail {
                        out.insert(*n);
                    }
                }
                Ty::Wildcard | Ty::Unit => {}
            }
        }

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let mut covered = 0;
        for &(k, slot, kind) in OBLIGATION_SLOTS {
            covered += 1;
            let scheme = builder.resolve_scheme(k.def().scheme);
            assert!(
                scheme.is_some(),
                "{k:?} carries a {kind:?} obligation slot and must be schemed",
            );
            let Some(scheme) = scheme else { continue };

            let mut vars = std::collections::BTreeSet::new();
            collect_scheme_var_ids(&scheme, &mut vars);
            assert!(
                vars.contains(&slot),
                "{k:?} ({kind:?}): OBLIGATION_SLOTS pins raw var {slot} but the \
                 scheme has no Ty::Var({slot}) — a scheme-var reorder would drop \
                 the obligation; re-derive the slot from scheme_table.rs",
            );
        }
        // Freeze the covered count so silently dropping a pinned slot (its
        // obligation removed → hazard reopened) fails loudly here.
        assert_eq!(
            covered, EXPECTED_OBLIGATION_SLOT_COUNT,
            "OBLIGATION_SLOTS must pin exactly {EXPECTED_OBLIGATION_SLOT_COUNT} \
             obligation slots; adding/removing one must update this pin",
        );
    }

    /// Every `Db` kernel taking a `List a` argument carries a `SqlParam` slot on it.
    ///
    /// Walks `StdlibKernel::ALL`: each `Db`-qualified kernel whose scheme has an
    /// argument shaped `List <var>` is a bind-list kernel, and that var must be a
    /// pinned `SqlParam` slot of the kernel in `OBLIGATION_SLOTS`. The converse
    /// holds too (a `SqlParam` row on a kernel with no such argument is stale),
    /// and the walk must find at least one kernel, so it cannot pass vacuously.
    /// A bind list reaching the emitted `Vec<SqlParam>` without the bound would
    /// pass `ipe` and fail `cargo` (E0277).
    #[test]
    fn every_db_list_var_argument_has_a_sql_param_slot() {
        use super::super::constrain_ast::{OBLIGATION_SLOTS, ObligationKind};

        // Raw var ids of every `List <var>` argument along the arrow spine
        // (the result type is not an argument, so `Task (List b)` is skipped).
        fn list_var_arguments(t: &Ty, list: ipe_intern::Symbol) -> Vec<u32> {
            let mut found = Vec::new();
            let mut cur = t;
            while let Ty::Fun(arg, ret) = cur {
                if let Ty::Con { name, args, .. } = arg.as_ref()
                    && *name == list
                    && let [Ty::Var(n)] = args.as_slice()
                {
                    found.push(*n);
                }
                cur = ret.as_ref();
            }
            found
        }

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let list = builtins.list;
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let sql_param_slots = |k: StdlibKernel| -> Vec<u32> {
            OBLIGATION_SLOTS
                .iter()
                .filter(|(kk, _, kind)| *kk == k && matches!(kind, ObligationKind::SqlParam))
                .map(|(_, slot, _)| *slot)
                .collect()
        };

        let mut bind_list_kernels: Vec<StdlibKernel> = Vec::new();
        for &k in StdlibKernel::ALL {
            if k.def().qualifier != "Db" {
                continue;
            }
            let scheme = builder.resolve_scheme(k.def().scheme);
            assert!(
                scheme.is_some(),
                "{k:?} is a Db kernel with no resolvable scheme"
            );
            let Some(scheme) = scheme else { continue };
            let list_vars = list_var_arguments(&scheme, list);
            if list_vars.is_empty() {
                assert!(
                    sql_param_slots(k).is_empty(),
                    "{k:?} pins a SqlParam slot but has no `List a` argument",
                );
                continue;
            }
            bind_list_kernels.push(k);
            let slots = sql_param_slots(k);
            for var in list_vars {
                assert!(
                    slots.contains(&var),
                    "{k:?} takes a `List` of scheme var {var} but OBLIGATION_SLOTS has \
                     no SqlParam row for it: a record or function bind list would pass \
                     `ipe` and fail `cargo` (E0277)",
                );
            }
        }
        // `exec`, `unsafeQuery`, `queryDecode`, `queryDecodeOn`, `findProjection`
        // and `findProjectionOrdered`: a walk that finds fewer has stopped
        // recognising the scheme shape.
        assert!(
            bind_list_kernels.len() >= 6,
            "the walk matched only {} `Db` kernels with a `List a` argument, \
             expected at least 6 — the detection no longer recognises the scheme shape",
            bind_list_kernels.len(),
        );
        for &(k, _, kind) in OBLIGATION_SLOTS {
            if matches!(kind, ObligationKind::SqlParam) {
                assert!(
                    bind_list_kernels.contains(&k),
                    "{k:?} has a SqlParam row but was not found as a bind-list kernel",
                );
            }
        }
    }

    /// Every bound-carrying `OBLIGATION_SLOTS` row reaches the constrained kernel reference.
    ///
    /// Drives the real `constrain_var_kernel` for each kernel with a row whose
    /// kind has a `generic_bound`, finds the row's scheme var in the
    /// instantiated structure by walking the scheme alongside it, and asserts a
    /// recorded constraint ties that var to a super-typed var owing at least the
    /// row's bound. A row the tie site skips fails here. The `List.sortBy` key
    /// and the `List.member` / `List.unique` element must each be checked, so
    /// the walk cannot pass vacuously.
    #[test]
    fn kernel_obligation_rows_reach_constrained_scheme() {
        use super::super::constrain_ast::OBLIGATION_SLOTS;
        use super::super::{FlatType, VarId};

        // The instantiated var at the first aligned occurrence of `Ty::Var(slot)`.
        fn slot_var(
            uf: &mut UnionFind<Content>,
            var: VarId,
            scheme: &Ty,
            slot: u32,
        ) -> Option<VarId> {
            match scheme {
                Ty::Var(n) => (*n == slot).then_some(var),
                Ty::Fun(arg, res) => {
                    let root = uf.find(var).ok()?;
                    let Content::Structure(FlatType::Fun(x, y)) = uf.content(root).ok()? else {
                        return None;
                    };
                    slot_var(uf, x, arg, slot).or_else(|| slot_var(uf, y, res, slot))
                }
                Ty::Con { args, .. } | Ty::Tuple(args) => {
                    let root = uf.find(var).ok()?;
                    let Content::Structure(
                        FlatType::Con { args: items, .. } | FlatType::Tuple(items),
                    ) = uf.content(root).ok()?
                    else {
                        return None;
                    };
                    args.iter()
                        .zip(items)
                        .find_map(|(t, v)| slot_var(uf, v, t, slot))
                }
                Ty::Wildcard | Ty::Record(..) | Ty::Unit => None,
            }
        }

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        builder.current_home = crate::ModuleHome::new(vec![dummy]);

        let mut checked: Vec<StdlibKernel> = Vec::new();
        for &(k, slot, kind) in OBLIGATION_SLOTS {
            let Some(want) = kind.generic_bound() else {
                continue;
            };
            let scheme = builder.resolve_scheme(k.def().scheme);
            assert!(
                scheme.is_some(),
                "{k:?} carries a {kind:?} row and must be schemed"
            );
            let Some(scheme) = scheme else { continue };
            let reference = builder.constrain_var_kernel(Some(k), dummy, dummy, Span::DUMMY);
            assert!(reference.is_ok(), "{k:?} must constrain, got {reference:?}");
            let Ok(reference) = reference else { continue };
            let constraints = std::mem::take(&mut builder.constraints);

            let found = slot_var(builder.uf, reference, &scheme, slot);
            assert!(
                found.is_some(),
                "{k:?} ({kind:?}): raw var {slot} has no aligned position in the \
                 instantiated reference",
            );
            let Some(found) = found else { continue };
            let found_root = builder.uf.find(found).expect("find slot root");
            let tied = constraints.iter().any(|c| {
                let lhs = builder.uf.find(c.lhs).expect("find lhs root");
                let rhs = builder.uf.find(c.rhs).expect("find rhs root");
                let rhs_content = builder.uf.content(rhs).expect("read rhs content");
                lhs == found_root
                    && matches!(
                        rhs_content,
                        Content::Super { bounds, .. } if bounds.union(want) == bounds
                    )
            });
            assert!(
                tied,
                "{k:?} ({kind:?}): raw var {slot} is not tied to a super-typed var \
                 owing {want:?} — the runtime trait bound would reach `cargo` unmet",
            );
            checked.push(k);
        }
        for k in [
            StdlibKernel::ListSortBy,
            StdlibKernel::ListMember,
            StdlibKernel::ListUnique,
        ] {
            assert!(
                checked.contains(&k),
                "{k:?} must carry a checked bound-obligation row",
            );
        }
    }

    /// A stdlib record alias is expanded by `normalize_annotation_ty` keyed on
    /// the RESOLVED identity — the empty-home builtin sentinel — never a bare
    /// name string. Pins both directions of that gate for every stdlib record
    /// alias the normaliser knows: `Migration`, `HttpRequest`, and the server
    /// `Response`.
    ///
    /// * Forward: the genuine builtin (empty `module`) DOES expand to a
    ///   `Ty::Record` — the annotation stays usable.
    /// * Refusal: a user type of the SAME short name carrying a non-empty
    ///   module home is left an opaque `Ty::Con` — a colliding user record is
    ///   NOT hijacked into the stdlib alias's structural record (which would be
    ///   a correctness/soundness hole: the user's own ADT/alias silently
    ///   replaced by the stdlib shape).
    #[test]
    fn stdlib_record_alias_expands_only_on_empty_home_identity() {
        use super::super::RowTail;

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        // Pre-intern each alias name and a user module segment BEFORE the
        // builder borrows the interner immutably.
        let alias_names = ["Migration", "HttpRequest", "Response"];
        let mut name_syms = Vec::new();
        for n in alias_names {
            name_syms.push(interner.intern(n).expect("intern alias name"));
        }
        let user_module = interner.intern("MyApp").expect("intern user module");

        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        for (n, name) in alias_names.iter().zip(name_syms) {
            // Forward: empty-home builtin identity expands to a record.
            let builtin = Ty::Con {
                module: Vec::new(),
                name,
                args: Vec::new(),
            };
            let expanded = builder
                .normalize_annotation_ty(builtin, Span::DUMMY)
                .expect("builtin alias must normalise");
            assert!(
                matches!(expanded, Ty::Record(_, RowTail::Closed)),
                "the builtin `{n}` (empty home) must expand to a closed record, \
                 got {expanded:?}",
            );

            // Refusal: a user type of the same short name, homed in its own
            // module, must NOT be expanded — it stays an opaque `Ty::Con`.
            let user = Ty::Con {
                module: vec![user_module],
                name,
                args: Vec::new(),
            };
            let kept = builder
                .normalize_annotation_ty(user.clone(), Span::DUMMY)
                .expect("user type must normalise");
            assert_eq!(
                kept, user,
                "a user `{n}` (home `MyApp`) must be left an opaque Con, not \
                 hijacked into the stdlib record",
            );
        }
    }
}

#[cfg(test)]
mod wildcard_instantiation_tests {
    use super::super::{Builder, Builtins, Content, Interner, Ty, UnionFind, from_canon};
    use crate::ty::tag_solver_var;
    use std::collections::BTreeMap;

    fn make_builder(interner: &mut Interner) -> Builtins {
        Builtins::new(interner).expect("Builtins::new must not fail in tests")
    }

    /// A variable spelled `any` is an ordinary variable: every occurrence shares one unknown.
    ///
    /// Only [`Ty::Wildcard`] instantiates fresh per occurrence, so an
    /// annotation-space raw equal to the interned `any` symbol, and a tagged
    /// solver raw with the same numeric value, both share through `vars`.
    #[test]
    fn var_spelled_any_shares_one_variable() {
        let mut interner = Interner::new();
        let any_sym = interner
            .intern("any")
            .expect("interning \"any\" must not fail");
        let any_raw = any_sym.as_raw();

        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        for ty in [Ty::Var(any_raw), Ty::Var(tag_solver_var(any_raw))] {
            let mut vars = BTreeMap::new();
            let first = builder
                .instantiate_in(&ty, &mut vars, false)
                .expect("instantiate_in must not fail");
            let second = builder
                .instantiate_in(&ty, &mut vars, false)
                .expect("instantiate_in must not fail");
            assert_eq!(
                first, second,
                "{ty:?} names a variable and must share ONE unknown across occurrences",
            );
        }
    }

    /// The wildcard instantiates to an independent fresh unknown per occurrence.
    #[test]
    fn wildcard_gets_a_fresh_variable_per_occurrence() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let mut vars = BTreeMap::new();
        let first = builder
            .instantiate_in(&Ty::Wildcard, &mut vars, false)
            .expect("instantiate_in must not fail");
        let second = builder
            .instantiate_in(&Ty::Wildcard, &mut vars, false)
            .expect("instantiate_in must not fail");
        assert_ne!(
            first, second,
            "the wildcard must keep independent-fresh-var-per-occurrence semantics",
        );
        assert!(vars.is_empty(), "the wildcard must never enter `vars`");
    }

    /// A union parameter declared as `any` is one variable in the field and the result.
    ///
    /// `type Box any = Box any`'s constructor scheme is `any -> Box any` with
    /// both `any`s the declared parameter, so one instantiation map links the
    /// field to the result's argument.
    #[test]
    fn declared_any_param_ctor_scheme_shares_one_var() {
        let mut interner = Interner::new();
        let src =
            "module Main exposing (main)\n\ntype Box any\n    = Box any\n\nmain =\n    Box 1\n";
        let parsed = ipe_parse::parse_module(src, &mut interner).expect("fixture must parse");
        let module =
            ipe_canon::canonicalise(&parsed, &mut interner).expect("fixture must canonicalise");
        let union = module.unions.first().expect("fixture declares one union");
        let field = union
            .ctors
            .first()
            .and_then(|c| c.args.first())
            .map(from_canon)
            .expect("fixture's constructor has one field");
        let result_arg = union
            .vars
            .first()
            .map(|v| Ty::Var(v.as_raw()))
            .expect("fixture's union declares one parameter");
        assert_eq!(
            field, result_arg,
            "a field written as the declared parameter `any` must be that parameter",
        );

        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        let mut vars = BTreeMap::new();
        let field_var = builder
            .instantiate_in(&field, &mut vars, false)
            .expect("instantiate_in must not fail");
        let result_var = builder
            .instantiate_in(&result_arg, &mut vars, false)
            .expect("instantiate_in must not fail");
        assert_eq!(
            field_var, result_var,
            "the constructor's field and result argument must share one unknown",
        );
    }
}

#[cfg(test)]
mod zonk_sharing_tests {
    use super::super::{Budget, Content, FlatType, Ty, UnionFind, VarId, zonk};

    /// A chain of `pN = (p{N-1}, p{N-1})` shares each variable across both
    /// tuple slots, so the settled solver structure is a DAG whose read-back is
    /// tiny (`depth + 1` distinct nodes) but whose tree unfolding doubles per
    /// level. Read back must walk the shared representative once; without
    /// memoization a 14-deep chain unfolds to `2^13` visits and trips
    /// `ZONK_NODE_LIMIT`, wrongly rejecting a legal program.
    fn build_shared_tuple_chain(uf: &mut UnionFind<Content>, depth: usize) -> VarId {
        let mut cur = uf
            .fresh(Content::Structure(FlatType::Unit))
            .expect("fresh leaf must not fail");
        for _ in 0..depth {
            cur = uf
                .fresh(Content::Structure(FlatType::Tuple(vec![cur, cur])))
                .expect("fresh tuple must not fail");
        }
        cur
    }

    #[test]
    fn zonk_reads_back_a_deep_shared_dag_without_tripping_the_node_limit() -> Result<(), String> {
        // 14 levels of sharing: the tree unfolding (2^14 nodes) far exceeds
        // ZONK_NODE_LIMIT, so this fails pre-fix and succeeds once sharing is
        // preserved.
        let mut uf = UnionFind::<Content>::new();
        let root = build_shared_tuple_chain(&mut uf, 14);
        let mut budget = Budget::unbounded();

        let ty = zonk(&mut uf, &mut budget, root)
            .expect("a legal shared DAG must read back, not hit the node limit");

        // Both slots of every tuple resolve to the identical sub-type: the DAG
        // read back preserves the shape a tree walk would have produced.
        let elems = match &ty {
            Ty::Tuple(elems) => elems,
            other => return Err(format!("expected a tuple at the root, got {other:?}")),
        };
        let (Some(left), Some(right)) = (elems.first(), elems.get(1)) else {
            return Err(format!(
                "each level is a pair, got {} elements",
                elems.len()
            ));
        };
        if left != right {
            return Err("the two shared slots must read back as equal sub-types".to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod type_measure_tests {
    use super::super::{
        Budget, Content, Diagnostic, FlatType, Span, TypeError, TypeMeasures, UnionFind, VarId,
        zonk,
    };
    use ipe_diagnostics::nesting::{TYPE_DEPTH_LIMIT, TYPE_SIZE_LIMIT};

    /// A chain of `levels` arrows `() -> () -> … -> ()`, nested in the result.
    fn arrow_chain(uf: &mut UnionFind<Content>, levels: usize) -> VarId {
        let leaf = uf
            .fresh(Content::Structure(FlatType::Unit))
            .expect("fresh leaf must not fail");
        let mut cur = leaf;
        for _ in 0..levels {
            cur = uf
                .fresh(Content::Structure(FlatType::Fun(leaf, cur)))
                .expect("fresh arrow must not fail");
        }
        cur
    }

    /// `pN = (p{N-1}, p{N-1})` over a `()` leaf: `depth + 1` distinct nodes
    /// that unfold to `2^(depth + 1) - 1`.
    fn doubling_chain(uf: &mut UnionFind<Content>, depth: usize) -> VarId {
        let mut cur = uf
            .fresh(Content::Structure(FlatType::Unit))
            .expect("fresh leaf must not fail");
        for _ in 0..depth {
            cur = uf
                .fresh(Content::Structure(FlatType::Tuple(vec![cur, cur])))
                .expect("fresh tuple must not fail");
        }
        cur
    }

    /// The refusal the measure of `var` earns.
    fn refusal_of(uf: &mut UnionFind<Content>, var: VarId) -> Option<Diagnostic> {
        TypeMeasures::default()
            .measure(uf, &mut Budget::unbounded(), var)
            .expect("a solved acyclic type must measure")
            .refusal(Span::DUMMY)
    }

    /// The ceiling's own depth is accepted; one level more is refused with the
    /// depth it reached.
    #[test]
    fn measure_accepts_the_ceiling_and_refuses_one_level_more() {
        let limit = usize::from(TYPE_DEPTH_LIMIT);
        let mut uf = UnionFind::<Content>::new();
        let at = arrow_chain(&mut uf, limit);
        assert_eq!(refusal_of(&mut uf, at), None);
        let past = arrow_chain(&mut uf, limit + 1);
        assert_eq!(
            refusal_of(&mut uf, past),
            Some(Diagnostic::Type {
                span: Span::DUMMY,
                msg: TypeError::TypeTooDeep {
                    depth: TYPE_DEPTH_LIMIT + 1,
                    limit: TYPE_DEPTH_LIMIT,
                },
            })
        );
    }

    /// A shared sub-type is measured once: the walk visits each tuple's two
    /// slots, and the second visit is a memo hit, never a re-walk.
    #[test]
    fn measure_walks_a_shared_dag_once() {
        let mut uf = UnionFind::<Content>::new();
        let root = doubling_chain(&mut uf, 14);
        let mut budget = Budget::unbounded();
        let measure = TypeMeasures::default()
            .measure(&mut uf, &mut budget, root)
            .expect("a shared DAG must measure");
        assert_eq!(measure.depth, 14);
        assert_eq!(measure.size, (1 << 15) - 1);
        assert_eq!(budget.spent(), 2 * 14 + 1, "one visit per slot");
    }

    /// A chain far past the ceiling is measured on the default test thread's
    /// stack (the walk is iterative), its depth saturating, never overflowing.
    #[test]
    fn measure_of_a_hundred_thousand_levels_needs_no_stack() {
        let mut uf = UnionFind::<Content>::new();
        let root = arrow_chain(&mut uf, 100_000);
        assert_eq!(
            refusal_of(&mut uf, root),
            Some(Diagnostic::Type {
                span: Span::DUMMY,
                msg: TypeError::TypeTooDeep {
                    depth: u16::MAX,
                    limit: TYPE_DEPTH_LIMIT,
                },
            })
        );
    }

    /// A shallow type that unfolds past the size ceiling is refused by the
    /// measure, and its read-back, which clones each reused subtree, refuses it
    /// too; one doubling less fits both.
    #[test]
    fn a_doubling_type_past_the_size_ceiling_is_refused() {
        let too_large = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::TypeTooLarge {
                limit: TYPE_SIZE_LIMIT,
                origin: ipe_diagnostics::TypeSizeOrigin::Value,
            },
        };
        let mut uf = UnionFind::<Content>::new();
        let fits = doubling_chain(&mut uf, 15);
        assert_eq!(refusal_of(&mut uf, fits), None);
        assert!(zonk(&mut uf, &mut Budget::unbounded(), fits).is_ok());
        let past = doubling_chain(&mut uf, 16);
        assert_eq!(refusal_of(&mut uf, past), Some(too_large.clone()));
        assert_eq!(
            zonk(&mut uf, &mut Budget::unbounded(), past),
            Err(too_large)
        );
    }
}

#[cfg(test)]
mod zonk_row_tail_tests {
    use super::super::{
        BTreeMap, Budget, Builder, Content, Diagnostic, FlatType, RowTail, Ty, TyBounds, TypeError,
        UnionFind, VarId, ZONK_NODE_LIMIT, promote_untyped_boundaries, tag_solver_var, zonk,
        zonk_emitted,
    };
    use crate::SolverSteps;
    use ipe_intern::{Interner, Symbol};

    const MAIN_HDR: &str = "module Main exposing (main)\n\n";

    const fn label(n: u32) -> Symbol {
        Symbol::from_raw(n)
    }

    fn unit(uf: &mut UnionFind<Content>) -> VarId {
        uf.fresh(Content::Structure(FlatType::Unit))
            .expect("fresh unit must not fail")
    }

    fn empty_row(uf: &mut UnionFind<Content>) -> VarId {
        uf.fresh(Content::Structure(FlatType::EmptyRecord))
            .expect("fresh empty record must not fail")
    }

    /// The content of a record over `ext` with one fresh `()`-typed field per label.
    fn record_content(uf: &mut UnionFind<Content>, labels: &[u32], ext: VarId) -> Content {
        let mut fields = BTreeMap::new();
        for n in labels {
            let field = unit(uf);
            fields.insert(label(*n), field);
        }
        Content::Structure(FlatType::Record(fields, ext))
    }

    /// A record over `ext` with one `()`-typed field per label.
    fn record_over(uf: &mut UnionFind<Content>, labels: &[u32], ext: VarId) -> VarId {
        let content = record_content(uf, labels, ext);
        uf.fresh(content).expect("fresh record must not fail")
    }

    fn zonk_unbounded(uf: &mut UnionFind<Content>, v: VarId) -> Result<Ty, Diagnostic> {
        zonk(uf, &mut Budget::unbounded(), v)
    }

    fn is_compiler_bug_with(result: &Result<Ty, Diagnostic>, detail_part: &str) -> bool {
        matches!(result, Err(Diagnostic::CompilerBug { detail, .. }) if detail.contains(detail_part))
    }

    /// The labels of a zonked record and its tail, or `None` for any other type.
    fn record_shape(ty: &Ty) -> Option<(Vec<Symbol>, RowTail)> {
        match ty {
            Ty::Record(fields, tail) => Some((fields.keys().copied().collect(), tail.clone())),
            _ => None,
        }
    }

    #[test]
    fn zonk_reads_field_read_row_open() {
        let mut uf = UnionFind::<Content>::new();
        let ext = uf.fresh(Content::Flex).expect("fresh flex must not fail");
        let rec = record_over(&mut uf, &[1], ext);
        let tail = tag_solver_var(uf.find(ext).expect("find must not fail"));
        let ty = zonk_unbounded(&mut uf, rec).expect("an open record must read back");
        assert_eq!(
            record_shape(&ty),
            Some((vec![label(1)], RowTail::Open(tail))),
            "a record over a flexible row must read back open over that row"
        );
    }

    #[test]
    fn zonk_reads_rigid_row_open() {
        let mut uf = UnionFind::<Content>::new();
        let name = crate::ty::SkolemName::of_annotation_var(0).expect("raw 0 is an annotation id");
        let ext = uf
            .fresh(Content::Rigid(name))
            .expect("fresh rigid must not fail");
        let rec = record_over(&mut uf, &[1], ext);
        let tail = tag_solver_var(uf.find(ext).expect("find must not fail"));
        let ty = zonk_unbounded(&mut uf, rec).expect("a rigid-row record must read back");
        assert_eq!(
            record_shape(&ty),
            Some((vec![label(1)], RowTail::Open(tail))),
            "a record over a signature row must read back open over that row"
        );
    }

    #[test]
    fn zonk_reads_empty_record_tail_closed() {
        let mut uf = UnionFind::<Content>::new();
        let ext = empty_row(&mut uf);
        let rec = record_over(&mut uf, &[1], ext);
        let ty = zonk_unbounded(&mut uf, rec).expect("a closed record must read back");
        assert_eq!(
            record_shape(&ty),
            Some((vec![label(1)], RowTail::Closed)),
            "a record ending in the empty row must read back closed"
        );
    }

    /// The emitted read-back closes a residual non-rigid row and keeps every
    /// other terminal as the faithful read-back reads it.
    #[test]
    fn zonk_emitted_closes_only_non_rigid_rows() {
        let name = crate::ty::SkolemName::of_annotation_var(0).expect("raw 0 is an annotation id");
        let terminals = [
            (Content::Flex, true),
            (
                Content::Super {
                    rigid: None,
                    bounds: TyBounds::eq(),
                    origin: None,
                },
                true,
            ),
            (Content::Rigid(name), false),
            (
                Content::Super {
                    rigid: Some(name),
                    bounds: TyBounds::eq(),
                    origin: None,
                },
                false,
            ),
        ];
        for (content, closes) in terminals {
            let mut uf = UnionFind::<Content>::new();
            let ext = uf.fresh(content.clone()).expect("fresh row must not fail");
            let rec = record_over(&mut uf, &[1], ext);
            let tail = tag_solver_var(uf.find(ext).expect("find must not fail"));
            let emitted = zonk_emitted(&mut uf, &mut Budget::unbounded(), rec)
                .expect("an open record must read back");
            let expected = if closes {
                RowTail::Closed
            } else {
                RowTail::Open(tail)
            };
            assert_eq!(
                record_shape(&emitted),
                Some((vec![label(1)], expected)),
                "the emitted read-back of a row ending in {content:?}"
            );
            let faithful = zonk_unbounded(&mut uf, rec).expect("an open record must read back");
            assert_eq!(
                record_shape(&faithful),
                Some((vec![label(1)], RowTail::Open(tail))),
                "the faithful read-back of a row ending in {content:?} stays open"
            );
        }
        let mut uf = UnionFind::<Content>::new();
        let ext = empty_row(&mut uf);
        let rec = record_over(&mut uf, &[1], ext);
        let emitted = zonk_emitted(&mut uf, &mut Budget::unbounded(), rec)
            .expect("a closed record must read back");
        assert_eq!(
            record_shape(&emitted),
            Some((vec![label(1)], RowTail::Closed))
        );
    }

    #[test]
    fn zonk_flattens_row_chain() {
        let mut uf = UnionFind::<Content>::new();
        let empty = empty_row(&mut uf);
        let ext = uf.fresh(Content::Flex).expect("fresh flex must not fail");
        let rec = record_over(&mut uf, &[1], ext);
        // The row variable is later solved to a further record: a chain.
        let inner = record_content(&mut uf, &[2], empty);
        let inner_var = uf.fresh(inner.clone()).expect("fresh record must not fail");
        uf.union(ext, inner_var, inner)
            .expect("union must not fail");
        let ty = zonk_unbounded(&mut uf, rec).expect("a row chain must read back");
        assert_eq!(
            record_shape(&ty),
            Some((vec![label(1), label(2)], RowTail::Closed)),
            "every field along the row chain must be read back, closed by its terminal"
        );
    }

    #[test]
    fn zonk_refuses_non_row_tail() {
        let mut uf = UnionFind::<Content>::new();
        let ext = unit(&mut uf);
        let rec = record_over(&mut uf, &[1], ext);
        let result = zonk_unbounded(&mut uf, rec);
        assert!(
            is_compiler_bug_with(&result, "non-row type"),
            "a row ending in `()` must be a compiler bug, got {result:?}"
        );
    }

    #[test]
    fn zonk_refuses_duplicate_label_in_chain() {
        let mut uf = UnionFind::<Content>::new();
        let empty = empty_row(&mut uf);
        let inner = record_over(&mut uf, &[1], empty);
        let rec = record_over(&mut uf, &[1], inner);
        let result = zonk_unbounded(&mut uf, rec);
        assert!(
            is_compiler_bug_with(&result, "duplicate record label"),
            "a label repeated along the row chain must be a compiler bug, got {result:?}"
        );
    }

    #[test]
    fn zonk_row_chain_charges_budget() {
        // One single-field hop per node past the limit: the chain alone
        // exhausts the read-back node budget.
        let mut uf = UnionFind::<Content>::new();
        let mut long = empty_row(&mut uf);
        for n in 0..ZONK_NODE_LIMIT + 8 {
            long = record_over(&mut uf, &[n], long);
        }
        let result = zonk_unbounded(&mut uf, long);
        assert!(
            is_compiler_bug_with(&result, "node limit"),
            "a row chain longer than the node limit must be refused, got {result:?}"
        );

        // A short chain under a small step budget stops at the budget.
        let mut short = empty_row(&mut uf);
        for n in 0..16 {
            short = record_over(&mut uf, &[n], short);
        }
        let four = SolverSteps::new(4);
        assert!(four.is_some(), "four steps is a ceiling");
        let Some(four) = four else { return };
        let result = zonk(&mut uf, &mut Budget::new(four), short);
        assert!(
            matches!(
                result,
                Err(Diagnostic::Type {
                    msg: TypeError::StepBudgetExceeded { .. },
                    ..
                })
            ),
            "each row hop must tick the shared step budget, got {result:?}"
        );
    }

    #[test]
    fn infer_region_of_row_param_is_open() {
        let src = format!(
            "{MAIN_HDR}getX : {{ a | x : Int }} -> Int\ngetX r =\n    r.x\n\nmain = getX {{ x = 1, y = 2 }}\n"
        );
        let mut i = Interner::new();
        let parsed = ipe_parse::parse_module(&src, &mut i).expect("source must parse");
        let m = ipe_canon::canonicalise(&parsed, &mut i).expect("source must resolve");
        let solved = crate::infer(&m, &mut i).expect("source must type-check");
        let x = i.lookup("x").expect("`x` is interned");
        let open_x_row = solved.regions.values().any(
            |ty| matches!(ty, Ty::Record(fields, RowTail::Open(_)) if fields.contains_key(&x)),
        );
        assert!(
            open_x_row,
            "the row parameter's region must read back as an open `{{ a | x : Int }}` record"
        );
    }

    /// A signature row variable used as a whole type (`a` in
    /// `{ a | x : Int } -> a -> Int`) lets a caller bind the row to a record
    /// that repeats a label of the chain, or to a non-row type. Such a program
    /// is refused, never read back as a record that silently drops the clash.
    #[test]
    fn a_row_variable_bound_outside_a_row_is_refused() {
        for arg in ["{ x = 2 }", "True"] {
            let src = format!(
                "{MAIN_HDR}f : {{ a | x : Int }} -> a -> Int\nf r s =\n    r.x\n\ng r =\n    f r {arg}\n\nmain = 0\n"
            );
            let mut i = Interner::new();
            let parsed = ipe_parse::parse_module(&src, &mut i).expect("source must parse");
            let m = ipe_canon::canonicalise(&parsed, &mut i).expect("source must resolve");
            let solved = crate::infer(&m, &mut i);
            assert!(
                solved.is_err(),
                "binding the row variable to `{arg}` must be refused, got {solved:?}"
            );
        }
    }

    /// Whether the solver-side and the read-back groundness judgments agree on `v`.
    fn ground_parity(uf: &mut UnionFind<Content>, v: VarId) -> Result<bool, String> {
        let mut budget = Budget::unbounded();
        let solved = crate::solved_is_ground(uf, &mut budget, [v]).map_err(|e| format!("{e:?}"))?;
        let zonked = zonk(uf, &mut budget, v).map_err(|e| format!("{e:?}"))?;
        Ok(solved == crate::ty_is_ground(&zonked))
    }

    #[test]
    fn solved_ground_matches_zonked_ground() -> Result<(), String> {
        let mut uf = UnionFind::<Content>::new();
        let flex = uf.fresh(Content::Flex).expect("fresh flex must not fail");
        let name = crate::ty::SkolemName::of_annotation_var(0).expect("raw 0 is an annotation id");
        let rigid = uf
            .fresh(Content::Rigid(name))
            .expect("fresh rigid must not fail");
        let empty = empty_row(&mut uf);
        let open_flex = record_over(&mut uf, &[1], flex);
        let open_rigid = record_over(&mut uf, &[1], rigid);
        let closed = record_over(&mut uf, &[1], empty);
        let chain_tail = uf.fresh(Content::Flex).expect("fresh flex must not fail");
        let chain_mid = record_over(&mut uf, &[2], chain_tail);
        let chain = record_over(&mut uf, &[1], chain_mid);
        for v in [open_flex, open_rigid, closed, chain, empty] {
            if !ground_parity(&mut uf, v)? {
                return Err(format!("groundness disagrees on constructed shape {v:?}"));
            }
        }

        // Every region of a program mixing a signature row, a field-read
        // getter, an update and closed records, read before defaulting.
        let src = format!(
            "{MAIN_HDR}getX : {{ a | x : Int }} -> Int\ngetX r =\n    r.x\n\nname rec =\n    rec.name\n\nbump r =\n    {{ r | x = r.x + 1 }}\n\npair =\n    ( name {{ name = \"a\" }}, 1 )\n\nmain = getX {{ x = 1, y = 2 }} + getX (bump {{ x = 3 }})\n"
        );
        let mut i = Interner::new();
        let parsed = ipe_parse::parse_module(&src, &mut i).map_err(|e| format!("{e:?}"))?;
        let m = ipe_canon::canonicalise(&parsed, &mut i).map_err(|e| format!("{e:?}"))?;
        let mut uf = UnionFind::<Content>::new();
        let mut budget = Budget::unbounded();
        let generated = Builder::run(&mut uf, &mut i, &m).map_err(|e| format!("{e:?}"))?;
        crate::solve::solve_attributed(&mut uf, &mut budget, &i, &generated.constraints)
            .map_err(|e| format!("{e:?}"))?;
        promote_untyped_boundaries(&mut uf, &mut budget, &mut i, &generated)
            .map_err(|e| format!("{e:?}"))?;
        let req = crate::RequestFields::build(&mut i).map_err(|e| format!("{e:?}"))?;
        let web_req = crate::WebReqFields::build(&mut i).map_err(|e| format!("{e:?}"))?;
        let err = crate::ErrorRecordFields::build(&mut i).map_err(|e| format!("{e:?}"))?;
        let tables = crate::BuiltinFieldTables {
            req: &req,
            web_req: &web_req,
            err: &err,
        };
        crate::resolve_deferred(
            &mut uf,
            &mut budget,
            &i,
            &tables,
            &generated.field_accesses,
            &generated.record_updates,
        )
        .map_err(|e| format!("{e:?}"))?;
        if generated.regions.is_empty() {
            return Err("the program must record regions".to_owned());
        }
        for (key, v) in &generated.regions {
            if !ground_parity(&mut uf, *v)? {
                return Err(format!("groundness disagrees on the region at {key:?}"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod scheme_home_and_field_text_tests {
    use super::super::Builtins;
    use ipe_intern::Interner;
    use ipe_kernels::{BUILTIN_TYPES, FieldTag, KernelHome};

    #[allow(clippy::expect_used)] // a test fixture: an exhausted interner is a broken test
    fn builtins(interner: &mut Interner) -> Builtins {
        Builtins::new(interner).expect("Builtins::new must not fail in tests")
    }

    #[test]
    fn field_tag_text_agrees_with_scheme_table() {
        let mut interner = Interner::new();
        let builtins = builtins(&mut interner);
        for tag in FieldTag::all() {
            assert_eq!(
                interner.resolve(builtins.field_symbol(tag)),
                Some(tag.text()),
                "{tag:?}"
            );
        }
    }

    #[test]
    fn every_tag_mints_its_scheme_home() {
        let mut interner = Interner::new();
        let builtins = builtins(&mut interner);
        for tag in BUILTIN_TYPES
            .iter()
            .filter_map(ipe_kernels::BuiltinRow::tag)
        {
            let minted: Vec<&str> = builtins
                .builtin_con_module(tag)
                .iter()
                .filter_map(|s| interner.resolve(*s))
                .collect();
            let expected: Vec<&str> = match tag.scheme_home() {
                KernelHome::Builtin => Vec::new(),
                KernelHome::Module(path) => path.split('.').collect(),
            };
            assert_eq!(minted, expected, "{tag:?}");
        }
    }
}

#[cfg(test)]
mod veneer_class_tests {
    use super::super::{Builder, Builtins, Content, FlatType, UnionFind, VarId};
    use crate::solve::Constraint;
    use crate::{TyBounds, VarName};
    use ipe_diagnostics::{Span, TypeClass};
    use ipe_intern::Interner;
    use ipe_kernels::StdlibKernel;
    use ipe_syntax::{Expr_, TypeAnnotation};
    use std::collections::BTreeMap;

    /// How deep the walk follows one instantiated kernel type.
    const WALK_DEPTH: u8 = 16;

    /// The bits that decide a variable's class: arithmetic, ordering, equality and append.
    fn class_bits(bounds: TyBounds) -> TyBounds {
        [
            (bounds.has_add(), TyBounds::add()),
            (bounds.has_sub(), TyBounds::sub()),
            (bounds.has_mul(), TyBounds::mul()),
            (bounds.has_ord(), TyBounds::ord()),
            (bounds.has_eq(), TyBounds::eq()),
            (bounds.has_append(), TyBounds::appendable()),
        ]
        .into_iter()
        .filter(|(set, _)| *set)
        .fold(TyBounds::EMPTY, |owed, (_, bit)| owed.union(bit))
    }

    /// The bounds `var` carries when it is a super-typed variable.
    fn super_bounds(uf: &mut UnionFind<Content>, var: VarId) -> TyBounds {
        match uf.content(var) {
            Ok(Content::Super { bounds, .. }) => bounds,
            _ => TyBounds::EMPTY,
        }
    }

    /// The class bits `var` owes: its own super bounds and those of every super it is tied to.
    fn owed(uf: &mut UnionFind<Content>, ties: &[Constraint], var: VarId) -> TyBounds {
        let Ok(root) = uf.find(var) else {
            return TyBounds::EMPTY;
        };
        let mut owed = super_bounds(uf, root);
        for tie in ties {
            let (Ok(lhs), Ok(rhs)) = (uf.find(tie.lhs), uf.find(tie.rhs)) else {
                continue;
            };
            if lhs == root {
                owed = owed.union(super_bounds(uf, rhs));
            }
            if rhs == root {
                owed = owed.union(super_bounds(uf, lhs));
            }
        }
        class_bits(owed)
    }

    /// The class bits owed anywhere under `var`.
    fn subtree_owed(
        uf: &mut UnionFind<Content>,
        ties: &[Constraint],
        var: VarId,
        depth: u8,
    ) -> TyBounds {
        let here = owed(uf, ties, var);
        let Some(next) = depth.checked_sub(1) else {
            return here;
        };
        let children: Vec<VarId> = match uf.content(var) {
            Ok(Content::Structure(FlatType::Fun(arg, res))) => vec![arg, res],
            Ok(Content::Structure(FlatType::Con { args, .. } | FlatType::Tuple(args))) => args,
            Ok(Content::Structure(FlatType::Record(fields, ext))) => {
                fields.into_values().chain([ext]).collect()
            }
            _ => Vec::new(),
        };
        children.into_iter().fold(here, |acc, child| {
            acc.union(subtree_owed(uf, ties, child, next))
        })
    }

    /// One veneer annotation walked alongside the kernel reference it stands for.
    struct Walk<'w> {
        uf: &'w mut UnionFind<Content>,
        ties: &'w [Constraint],
        interner: &'w Interner,
        /// Annotation variable spelling → the class bits its positions owe.
        owed: BTreeMap<String, TyBounds>,
        /// Class bits owed under a position the annotation cannot name.
        hidden: TyBounds,
    }

    impl Walk<'_> {
        fn hide(&mut self, var: VarId) {
            let found = subtree_owed(self.uf, self.ties, var, WALK_DEPTH);
            self.hidden = self.hidden.union(found);
        }

        fn walk(&mut self, var: VarId, ann: &TypeAnnotation, depth: u8) {
            let Some(next) = depth.checked_sub(1) else {
                self.hide(var);
                return;
            };
            match ann {
                TypeAnnotation::TVar(sym) => {
                    let name = self.interner.resolve(*sym).unwrap_or_default().to_owned();
                    let found = subtree_owed(self.uf, self.ties, var, WALK_DEPTH);
                    let slot = self.owed.entry(name).or_insert(TyBounds::EMPTY);
                    *slot = slot.union(found);
                }
                TypeAnnotation::TLambda(arg, res) => match self.uf.content(var) {
                    Ok(Content::Structure(FlatType::Fun(x, y))) => {
                        self.walk(x, arg, next);
                        self.walk(y, res, next);
                    }
                    _ => self.hide(var),
                },
                TypeAnnotation::TType(_, _, args) => match self.uf.content(var) {
                    Ok(Content::Structure(FlatType::Con { args: items, .. }))
                        if items.len() == args.len() =>
                    {
                        for (item, arg) in items.into_iter().zip(args) {
                            self.walk(item, arg, next);
                        }
                    }
                    Ok(Content::Structure(_)) => self.hide(var),
                    // A concrete annotation over a kernel variable is the
                    // shape tests' concern, not a class declaration.
                    _ => {}
                },
                TypeAnnotation::TTuple(elems) => match self.uf.content(var) {
                    Ok(Content::Structure(FlatType::Tuple(items)))
                        if items.len() == elems.len() =>
                    {
                        for (item, elem) in items.into_iter().zip(elems) {
                            self.walk(item, elem, next);
                        }
                    }
                    _ => self.hide(var),
                },
                TypeAnnotation::TUnit => {}
                TypeAnnotation::TRecord(_) | TypeAnnotation::TRecordOpen(..) => self.hide(var),
            }
        }
    }

    /// Every type-variable spelling in `ann`, row variables included.
    fn annotation_vars(interner: &Interner, ann: &TypeAnnotation) -> Vec<String> {
        let mut names = Vec::new();
        let mut stack = vec![ann];
        while let Some(node) = stack.pop() {
            match node {
                TypeAnnotation::TVar(sym) => {
                    names.push(interner.resolve(*sym).unwrap_or_default().to_owned());
                }
                TypeAnnotation::TLambda(arg, res) => stack.extend([arg.as_ref(), res.as_ref()]),
                TypeAnnotation::TType(_, _, args) | TypeAnnotation::TTuple(args) => {
                    stack.extend(args);
                }
                TypeAnnotation::TRecord(fields) => stack.extend(fields.iter().map(|(_, t)| t)),
                TypeAnnotation::TRecordOpen(row, fields) => {
                    names.push(interner.resolve(*row).unwrap_or_default().to_owned());
                    stack.extend(fields.iter().map(|(_, t)| t));
                }
                TypeAnnotation::TUnit => {}
            }
        }
        names
    }

    /// What is wrong with the `site` stub of the known-unbacked `kernel`.
    ///
    /// An unbacked kernel has no scheme, so it owes no class: every reference
    /// to it must stay refused until it is backed, and its annotation `ann`
    /// must declare no class.
    fn unbacked_failures(
        builder: &mut Builder<'_>,
        site: &str,
        (kernel, dummy): (StdlibKernel, ipe_intern::Symbol),
        ann: &TypeAnnotation,
    ) -> Vec<String> {
        let mut failures = Vec::new();
        let constrained = builder.constrain_var_kernel(Some(kernel), dummy, dummy, Span::DUMMY);
        builder.constraints.clear();
        if constrained.is_ok() {
            failures.push(format!(
                "{site}: {kernel:?} is unbacked and must stay refused"
            ));
        }
        for name in annotation_vars(builder.interner, ann) {
            if let Some(class) = VarName::of_spelling(&name).class() {
                failures.push(format!(
                    "{site}: `{name}` declares {class:?}, but the unbacked {kernel:?} \
                     owes no class"
                ));
            }
        }
        failures
    }

    /// The kernel a `name = Kernel.kernel "Module_fn"` stub aliases.
    fn aliased_kernel(body: &Expr_) -> Option<StdlibKernel> {
        let Expr_::Call(_, args) = body else {
            return None;
        };
        let [arg] = args.as_slice() else {
            return None;
        };
        let Expr_::Str(raw) = &arg.value else {
            return None;
        };
        let (module, function) = raw.split_once('_')?;
        StdlibKernel::ALL
            .iter()
            .copied()
            .find(|k| k.decl().qualifier == module && k.decl().name == function)
    }

    /// Every parsable stdlib module with its dotted name.
    ///
    /// A module holding kernel stubs that does not parse is a failure, never
    /// a skip.
    fn parse_stdlib_modules(
        interner: &mut Interner,
        failures: &mut Vec<String>,
    ) -> Vec<(&'static str, ipe_syntax::Module)> {
        let mut parsed = Vec::new();
        for module in ipe_stdlib::STDLIB {
            let Some(source) = module.source() else {
                continue;
            };
            match ipe_parse::parse_module(source, interner) {
                Ok(ast) => parsed.push((module.dotted, ast)),
                Err(_) if source.contains("Kernel.kernel") => {
                    failures.push(format!(
                        "{}: a module holding kernel stubs must parse",
                        module.dotted
                    ));
                }
                Err(_) => {}
            }
        }
        parsed
    }

    /// Kernels whose stubs the veneer walk must check with a class, so the
    /// walk cannot pass vacuously.
    const CLASSED_KERNELS: [StdlibKernel; 19] = [
        StdlibKernel::ListSort,
        StdlibKernel::ListSortBy,
        StdlibKernel::ListMaximum,
        StdlibKernel::ListMinimum,
        StdlibKernel::ListSum,
        StdlibKernel::ListProduct,
        StdlibKernel::ListMember,
        StdlibKernel::ListUnique,
        StdlibKernel::BasicsCompare,
        StdlibKernel::BasicsMin,
        StdlibKernel::BasicsMax,
        StdlibKernel::BasicsClamp,
        StdlibKernel::BasicsNegate,
        StdlibKernel::BasicsAbs,
        StdlibKernel::MathMin,
        StdlibKernel::MathMax,
        StdlibKernel::StoreAdd,
        StdlibKernel::StoreSub,
        StdlibKernel::StoreMul,
    ];

    /// Every kernel stub in the stdlib declares exactly the class its kernel owes.
    ///
    /// Each `name = Kernel.kernel "Module_fn"` stub's annotation is walked
    /// alongside the constrained kernel reference. A variable whose positions
    /// owe arithmetic, ordering or equality must be spelled for the narrowest
    /// class covering those bits (`number`, `comparable`, `equatable`), and a
    /// variable that owes none must stay plain, so a stub can neither hide a
    /// duty behind a plain name nor declare one its kernel does not impose.
    /// `Set`, `Dict` and `Cache` keys are out of scope: their key class is its
    /// own design. The listed kernels must each be checked with a class, so
    /// the walk cannot pass vacuously; a stub-bearing module that does not
    /// parse, an unannotated stub, and a kernel that does not constrain are
    /// each a failure, never a skip.
    #[test]
    fn kernel_veneer_declares_the_class_its_kernel_owes() {
        let mut interner = Interner::new();
        let builtins = Builtins::new(&mut interner).expect("Builtins::new must not fail in tests");
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let mut failures: Vec<String> = Vec::new();
        let parsed = parse_stdlib_modules(&mut interner, &mut failures);

        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        builder.current_home = crate::ModuleHome::new(vec![dummy]);

        let mut classed: Vec<StdlibKernel> = Vec::new();
        for (dotted, ast) in &parsed {
            for value in ast.values.iter().map(|loc| &loc.value) {
                let Some(kernel) = aliased_kernel(&value.body.value) else {
                    continue;
                };
                let stub = interner.resolve(value.name.value).unwrap_or_default();
                let Some(ann) = &value.type_annotation else {
                    failures.push(format!(
                        "{dotted}.{stub}: a {kernel:?} stub must be annotated"
                    ));
                    continue;
                };
                if Builder::key_obligation_for(kernel).is_some() {
                    continue;
                }
                if StdlibKernel::REMOTE_INTERCEPTED.contains(&kernel) {
                    let site = format!("{dotted}.{stub}");
                    let found = unbacked_failures(&mut builder, &site, (kernel, dummy), &ann.value);
                    failures.extend(found);
                    continue;
                }
                let Ok(reference) =
                    builder.constrain_var_kernel(Some(kernel), dummy, dummy, Span::DUMMY)
                else {
                    failures.push(format!("{dotted}.{stub}: {kernel:?} must constrain"));
                    continue;
                };
                let ties = std::mem::take(&mut builder.constraints);
                let mut walk = Walk {
                    uf: &mut *builder.uf,
                    ties: &ties,
                    interner: &interner,
                    owed: BTreeMap::new(),
                    hidden: TyBounds::EMPTY,
                };
                walk.walk(reference, &ann.value, WALK_DEPTH);
                if !walk.hidden.is_empty() {
                    failures.push(format!(
                        "{dotted}.{stub}: {kernel:?} owes {:?} under a position its \
                         annotation cannot name",
                        walk.hidden
                    ));
                }
                for (name, owes) in &walk.owed {
                    let declared = VarName::of_spelling(name).class();
                    let narrowest = if owes.is_empty() {
                        None
                    } else {
                        owes.narrowest_class()
                    };
                    if declared != narrowest {
                        failures.push(format!(
                            "{dotted}.{stub}: `{name}` declares {declared:?}, but {kernel:?} \
                             owes {owes:?} there (narrowest class {narrowest:?})"
                        ));
                    }
                    if narrowest.is_some() && !classed.contains(&kernel) {
                        classed.push(kernel);
                    }
                }
            }
        }

        for kernel in CLASSED_KERNELS {
            if !classed.contains(&kernel) {
                failures.push(format!(
                    "{kernel:?} must be checked as a stub owing a class"
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "stdlib stub class / kernel duty divergence:\n{}",
            failures.join("\n")
        );
    }

    /// A stub whose variable is plain while its kernel owes a class is caught.
    ///
    /// Pins the walk's refusal: `sort : List a -> List a` over `List.sort`
    /// owes ordering under `a`, so `a` must be reported, and `comparable`
    /// must not be.
    #[test]
    fn a_plain_name_over_a_classed_kernel_is_caught() {
        let mut interner = Interner::new();
        let builtins = Builtins::new(&mut interner).expect("Builtins::new must not fail in tests");
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let plain = ipe_parse::parse_module(
            "module M exposing (sort)\n\nimport Ipe.Ffi.Kernel as Kernel\n\n\
             sort : List a -> List a\nsort = Kernel.kernel \"List_sort\"\n",
            &mut interner,
        )
        .expect("the plain stub must parse");
        let classed = ipe_parse::parse_module(
            "module M exposing (sort)\n\nimport Ipe.Ffi.Kernel as Kernel\n\n\
             sort : List comparable -> List comparable\nsort = Kernel.kernel \"List_sort\"\n",
            &mut interner,
        )
        .expect("the classed stub must parse");

        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        builder.current_home = crate::ModuleHome::new(vec![dummy]);

        let mut verdicts = Vec::new();
        for ast in [&plain, &classed] {
            let value = ast.values.first().map(|loc| &loc.value);
            let ann = value.and_then(|v| v.type_annotation.as_ref());
            let (Some(value), Some(ann)) = (value, ann) else {
                verdicts.push(None);
                continue;
            };
            assert_eq!(
                aliased_kernel(&value.body.value),
                Some(StdlibKernel::ListSort),
                "the stub must alias `List.sort`"
            );
            let reference = builder
                .constrain_var_kernel(Some(StdlibKernel::ListSort), dummy, dummy, Span::DUMMY)
                .expect("`List.sort` must constrain");
            let ties = std::mem::take(&mut builder.constraints);
            let mut walk = Walk {
                uf: &mut *builder.uf,
                ties: &ties,
                interner: &interner,
                owed: BTreeMap::new(),
                hidden: TyBounds::EMPTY,
            };
            walk.walk(reference, &ann.value, WALK_DEPTH);
            verdicts.push(walk.owed.iter().next().map(|(name, owes)| {
                (
                    VarName::of_spelling(name).class() == owes.narrowest_class(),
                    owes.narrowest_class(),
                )
            }));
        }
        assert_eq!(
            verdicts,
            vec![
                Some((false, Some(TypeClass::Comparable))),
                Some((true, Some(TypeClass::Comparable))),
            ],
            "a plain `a` over `List.sort` must diverge and `comparable` must match"
        );
    }
}
