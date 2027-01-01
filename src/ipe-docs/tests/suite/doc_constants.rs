//! A limit or default a stdlib page states is the one the runtime applies.

/// One stated number: the page's words and the runtime's declaration.
struct Stated {
    page: &'static str,
    words: &'static str,
    runtime: &'static str,
    declaration: &'static str,
}

const WEB_PAGE: &str = include_str!("../../../stdlib/kernel-docs/Web.ipe");
const WS_PAGE: &str = include_str!("../../../stdlib/kernel-docs/Ws.ipe");
const SERVER_PAGE: &str = include_str!("../../../stdlib/kernel-docs/Server.ipe");
const CRYPTO_PAGE: &str = include_str!("../../../stdlib/Ipe/Crypto.ipe");
const WEB_TUNING: &str = include_str!("../../../runtime/rust/src/env_registry/web_tuning.rs");
const WEB_RUNTIME: &str = include_str!("../../../runtime/rust/src/web/mod.rs");
const SERVER_RUNTIME: &str = include_str!("../../../runtime/rust/src/server.rs");
const JWT_RUNTIME: &str = include_str!("../../../runtime/rust/src/jwt.rs");
const CRYPTO_RUNTIME: &str = include_str!("../../../runtime/rust/src/crypto_core.rs");

const STATED: &[Stated] = &[
    Stated {
        page: WEB_PAGE,
        words: "The default is 30 minutes. A value that is not positive, or is over 400 days,",
        runtime: WEB_RUNTIME,
        declaration: "1800, \"duration (whole seconds, or h/m/s segments such as 30m or 1h30m)\", ) .at_most(400 * 24 * 60 * 60);",
    },
    Stated {
        page: WEB_PAGE,
        words: "The default is 8 hours.",
        runtime: WEB_TUNING,
        declaration: "\"IPE_AUTH_MAX_LIFETIME\", 8 * 60 * 60,",
    },
    Stated {
        page: WEB_PAGE,
        words: "is over one year,",
        runtime: WEB_TUNING,
        declaration: "AUTH_SECONDS_BOUND: u64 = 365 * 24 * 60 * 60;",
    },
    Stated {
        page: WEB_PAGE,
        words: "The default is 30 minutes. It must be positive",
        runtime: WEB_TUNING,
        declaration: "\"IPE_AUTH_SLIDE_WINDOW\", 30 * 60,",
    },
    Stated {
        page: WS_PAGE,
        words: "takes messages up to 1 MiB",
        runtime: SERVER_RUNTIME,
        declaration: "1 << 20 // 1 MiB",
    },
    Stated {
        page: SERVER_PAGE,
        words: "The secret must be at least 32 bytes.",
        runtime: JWT_RUNTIME,
        declaration: "HS256_MIN_SECRET_BYTES: usize = 32;",
    },
    Stated {
        page: CRYPTO_PAGE,
        words: "between 1 and 1024",
        runtime: CRYPTO_RUNTIME,
        declaration: "MAX_RANDOM_BYTES: usize = 1024;",
    },
];

/// The text as one line, without comment markers.
fn flatten(text: &str) -> String {
    text.lines()
        .map(|line| {
            let line = line.trim_start();
            line.strip_prefix("--").unwrap_or(line)
        })
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn stated_numbers_match_the_runtime() {
    for stated in STATED {
        let words = stated.words;
        assert!(
            flatten(stated.page).contains(words),
            "the page no longer says: {words}"
        );
        let code = stated
            .runtime
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            code.contains(stated.declaration),
            "the runtime changed under \"{words}\": update the page and `{}`",
            stated.declaration
        );
    }
}
