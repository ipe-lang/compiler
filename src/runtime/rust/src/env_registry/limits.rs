//! The byte, count and time limits the runtime's readers judge where they read them.

use super::{CeilingKey, Class, Doc, EnvEntry, Feature, Lifetime, Subsystem, TextKey};
use crate::system::{EnvCeiling, ZeroCeiling};

/// The `IPE_CONFIG_MAX_BYTES` setting.
pub const CONFIG_MAX_BYTES: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_CONFIG_MAX_BYTES",
        16 * 1024 * 1024,
        ZeroCeiling::Refused,
        "decimal byte count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Config,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Config,
        purpose: "Maximum size (bytes) of a config file loaded via `Config.load*`. \
                  Prevents memory exhaustion from unexpectedly large config files.",
    },
);

/// The `IPE_CSV_MAX_BYTES` setting.
pub const CSV_MAX_BYTES: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_CSV_MAX_BYTES",
        512 * 1024 * 1024,
        ZeroCeiling::Refused,
        "decimal byte count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Csv,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Csv,
        purpose: "Maximum total decoded field bytes parsed from a single CSV input. \
                  Bounds heap use when rows fit the row cap but carry oversized fields.",
    },
);

/// The `IPE_CSV_MAX_ROWS` setting.
pub const CSV_MAX_ROWS: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_CSV_MAX_ROWS",
        10_000_000,
        ZeroCeiling::Refused,
        "decimal row count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Csv,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Csv,
        purpose: "Maximum rows parsed from a single CSV input. Prevents OOM from \
                  unbounded CSV streams.",
    },
);

/// The `IPE_DB_OP` setting.
pub const DB_OP: TextKey = TextKey::new(
    "IPE_DB_OP",
    "unset",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Db,
        purpose: "Database CLI op mode. Set to `migrate` to run pending migrations and \
                  exit. Intended for container entrypoints and deployment pipelines.",
    },
);

/// The `IPE_DECOMPRESS_MAX_BYTES` setting.
pub const DECOMPRESS_MAX_BYTES: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_DECOMPRESS_MAX_BYTES",
        256 * 1024 * 1024,
        ZeroCeiling::Accepted,
        "decimal byte count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Compression,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Compression,
        purpose: "Maximum number of bytes that may be produced by a single decompression \
                  operation. Prevents zip-bomb / decompression-bomb exhaustion of memory.",
    },
);

/// The `IPE_EXPLAIN_VERBOSE` setting.
pub const EXPLAIN_VERBOSE: TextKey = TextKey::new(
    "IPE_EXPLAIN_VERBOSE",
    "unset",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Ui,
        purpose: "Enable the verbose `Debug.explain` dev overlay: each explained \
                  layout box gets a `title` tooltip annotating its type, width, and \
                  padding. Accepts `1`, `true`, or `on` (case-insensitive). \
                  Developer diagnostic, off by default.",
    },
);

/// The `IPE_FILE_READ_MAX` setting.
pub const FILE_READ_MAX: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_FILE_READ_MAX",
        crate::file::READ_FILE_DEFAULT_CEILING,
        ZeroCeiling::Accepted,
        "decimal byte count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::File,
        purpose: "Maximum bytes one `File` read takes in a single call: `File.readFile` \
                  reads at most this, and `File.readFileLimit`, `File.readBytes` and \
                  `File.readBytesBeneath` at most the smaller of this and their own cap; \
                  0 refuses every non-empty file. A value that is not a plain decimal \
                  refuses the program before its first line, and a later read under \
                  such a value fails, naming the variable. Prevents OOM from \
                  unexpectedly large files.",
    },
);

/// The `IPE_HTTP_BIND` setting.
pub const HTTP_BIND: TextKey = TextKey::new(
    "IPE_HTTP_BIND",
    "unset: 127.0.0.1 (set 0.0.0.0 to accept other hosts; a warning is printed)",
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Http,
        purpose: "Override the IP address the HTTP server binds: IPv4 such as \
                  `127.0.0.1`, or bare IPv6 such as `::1`. A hostname, a socket \
                  form (`host:port`), brackets, a scope id, padding, or an empty \
                  value refuses startup. Takes precedence over the `Host.bind` \
                  setting. Unset, every build (release included) binds loopback \
                  unless the app sets `Host.bind Host.allInterfaces`; a container \
                  or PaaS deploy sets `IPE_HTTP_BIND=0.0.0.0`. A non-loopback bind \
                  prints a startup warning naming the address and who opted in.",
    },
);

/// The `IPE_HTTP_DNS_TIMEOUT_MS` setting.
pub const HTTP_DNS_TIMEOUT_MS: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_HTTP_DNS_TIMEOUT_MS",
        5_000,
        ZeroCeiling::Refused,
        "decimal millisecond count",
    )
    .at_most(60_000),
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Dial,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Http,
        purpose: "Deadline (ms) for each SSRF-gate DNS resolve (HTTP, WebSocket, database, \
                  SMTP), through the non-blocking resolver. A host still unresolved at the \
                  deadline is refused, so a slow or stalling resolver cannot hold an \
                  outbound dial.",
    },
);

/// The `IPE_HTTP_MAX_BODY_BYTES` setting.
pub const HTTP_MAX_BODY_BYTES: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_HTTP_MAX_BODY_BYTES",
        100 * 1024 * 1024,
        ZeroCeiling::Refused,
        "decimal byte count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::HttpClient,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Http,
        purpose: "Maximum response-body size (bytes) one outbound `Http.*` call reads. \
                  Prevents OOM from unexpectedly large responses.",
    },
);

/// The `IPE_PROCESS_OUTPUT_MAX` setting.
pub const PROCESS_OUTPUT_MAX: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_PROCESS_OUTPUT_MAX",
        16 * 1024 * 1024,
        ZeroCeiling::Refused,
        "decimal byte count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::File,
        purpose: "Maximum bytes buffered from a subprocess's stdout or stderr by \
                  `Process.run`. Prevents OOM when a child writes without bound.",
    },
);

/// The `IPE_REGEX_MAX_INPUT_BYTES` setting.
pub const REGEX_MAX_INPUT_BYTES: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_REGEX_MAX_INPUT_BYTES",
        16 * 1024 * 1024,
        ZeroCeiling::Refused,
        "decimal byte count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Regex,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Regex,
        purpose: "Maximum subject (input) size in bytes that any `Ipe.Regex` \
                  match/find/findAll/replace/split will scan. Past the ceiling the \
                  operation returns its safe empty result, bounding untrusted-input \
                  work and allocation. Read once, at the first `Regex.compile`; a \
                  value that is not a positive decimal byte count (`0` included) \
                  refuses startup; one set later through `System.setenv` makes \
                  `Regex.compile` return `Err` naming the variable.",
    },
);

/// The `IPE_WS_HEARTBEAT` setting.
pub const WS_HEARTBEAT: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_WS_HEARTBEAT",
        30,
        ZeroCeiling::Refused,
        "decimal second count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Server,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Ws,
        purpose: "WebSocket ping interval (seconds). A peer that does not respond \
                  within two intervals is considered dead and disconnected.",
    },
);

/// The `IPE_WS_MAX_CONNECTIONS` setting.
pub const WS_MAX_CONNECTIONS: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_WS_MAX_CONNECTIONS",
        1024,
        ZeroCeiling::Refused,
        "decimal connection count",
    ),
    Doc {
        class: Class::SecurityTunable,
        feature: Feature::Server,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Ws,
        purpose: "Ceiling on simultaneously live server WebSocket peers. Each peer \
                  pins a registry slot, an mpsc channel, and a heartbeat task; an \
                  upgrade beyond the ceiling is refused with 503 before any slot is \
                  allocated, bounding FD/memory exhaustion by construction.",
    },
);

/// The `IPE_WS_MAX_MESSAGE_BYTES` setting.
pub const WS_MAX_MESSAGE_BYTES: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_WS_MAX_MESSAGE_BYTES",
        1024 * 1024,
        ZeroCeiling::Refused,
        "decimal byte count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::WsClient,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Ws,
        purpose: "Maximum inbound message and frame size (bytes) on an outbound \
                  `WebSocket` client connection; a larger message is rejected. A served \
                  socket's cap is its own `maxMessageBytes` setting, not this variable.",
    },
);

/// The `IPE_WS_SEND_BUFFER` setting.
pub const WS_SEND_BUFFER: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_WS_SEND_BUFFER",
        256,
        ZeroCeiling::Refused,
        "decimal frame count",
    )
    .at_most(super::listen::SEMAPHORE_MAX_PERMITS),
    Doc {
        class: Class::Tunable,
        feature: Feature::Server,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Ws,
        purpose: "Per-connection outbound frame buffer depth. A full buffer applies \
                  backpressure (the send kernel returns `Err`) rather than dropping \
                  frames.",
    },
);

/// The `IPE_YAML_MAX_BYTES` setting.
pub const YAML_MAX_BYTES: CeilingKey = CeilingKey::new(
    EnvCeiling::new(
        "IPE_YAML_MAX_BYTES",
        4 * 1024 * 1024,
        ZeroCeiling::Refused,
        "decimal byte count",
    ),
    Doc {
        class: Class::Tunable,
        feature: Feature::Config,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::Config,
        purpose: "Maximum YAML source size (bytes) that `Config.decodeYaml` will parse, \
                  including a `.yaml`/`.yml` file read by `Config.loadFromFile`. \
                  A separate ceiling from `IPE_CONFIG_MAX_BYTES`.",
    },
);

/// The `IPE_PROCESS_TIMEOUT` setting.
pub const PROCESS_TIMEOUT: TextKey = TextKey::new(
    "IPE_PROCESS_TIMEOUT",
    "3600 (1 h)",
    Doc {
        class: Class::Tunable,
        feature: Feature::Always,
        lifetime: Lifetime::AtUse,
        subsystem: Subsystem::File,
        purpose: "Wall-clock ceiling on one `Process.run`, `runWith` or `runInPty` \
                  call, in whole seconds or `h`/`m`/`s` segments (`30m`, `1h30m`); \
                  at most 24 hours. A child still running when it expires is killed \
                  and the call fails with a `Timeout` error, so a hung child cannot \
                  pin a worker forever.",
    },
);

/// The entries of this subsystem.
pub const ENTRIES: &[EnvEntry] = &[
    CONFIG_MAX_BYTES.entry(),
    CSV_MAX_BYTES.entry(),
    CSV_MAX_ROWS.entry(),
    DB_OP.entry(),
    DECOMPRESS_MAX_BYTES.entry(),
    EXPLAIN_VERBOSE.entry(),
    FILE_READ_MAX.entry(),
    HTTP_BIND.entry(),
    HTTP_DNS_TIMEOUT_MS.entry(),
    HTTP_MAX_BODY_BYTES.entry(),
    PROCESS_OUTPUT_MAX.entry(),
    PROCESS_TIMEOUT.entry(),
    REGEX_MAX_INPUT_BYTES.entry(),
    WS_HEARTBEAT.entry(),
    WS_MAX_CONNECTIONS.entry(),
    WS_MAX_MESSAGE_BYTES.entry(),
    WS_SEND_BUFFER.entry(),
    YAML_MAX_BYTES.entry(),
];
