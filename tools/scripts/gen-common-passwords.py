#!/usr/bin/env python3
"""Generate the common-password blocklist compiled into `Ipe.Auth`.

    tools/scripts/gen-common-passwords.py            write the Rust file
    tools/scripts/gen-common-passwords.py --check    refuse a file that differs
    ... --source FILE --license FILE                 local copies, same checksums

The input is one SecLists file and its licence at a pinned commit, each bound to
a SHA-256. An entry is kept when `lower(NFC(entry))` has `MIN_CHARS..=MAX_CHARS`
characters: shorter and longer passwords are refused by length before the list
is read. Anything unexpected refuses; the list is never truncated.
"""

import argparse
import hashlib
import sys
import time
import unicodedata
import urllib.request
from pathlib import Path

REPOSITORY = "https://github.com/danielmiessler/SecLists"
COMMIT = "2a00d9c9a9aa4055e66d7dd0998dde87bad58e96"
SOURCE_PATH = "Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt"
SOURCE_SHA256 = "424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51"
# The licence endpoint serves the repository's own licence file at `COMMIT`.
LICENSE_URL = (
    f"https://api.github.com/repos/danielmiessler/SecLists/license?ref={COMMIT}"
)
LICENSE_SHA256 = "3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c"

# Equal to `PASSWORD_MIN_CHARS` / `PASSWORD_MAX_CHARS` in `auth/password.rs`;
# the generated file asserts it at build time.
MIN_CHARS = 15
MAX_CHARS = 1024

MAX_OUTPUT_BYTES = 1 << 20
MAX_DOWNLOAD_BYTES = 16 << 20
SOCKET_TIMEOUT_SECONDS = 30
DOWNLOAD_DEADLINE_SECONDS = 180

OUTPUT = (
    Path(__file__).resolve().parents[2]
    / "src/runtime/rust/src/auth/common_passwords.rs"
)


class Refusal(Exception):
    """The inputs or the output do not meet the pinned contract."""


def read_bounded(stream, name):
    """Read all of `stream`, within the byte ceiling and the deadline."""
    deadline = time.monotonic() + DOWNLOAD_DEADLINE_SECONDS
    data = bytearray()
    while True:
        chunk = stream.read1(1 << 16)
        if not chunk:
            return bytes(data)
        data += chunk
        if len(data) > MAX_DOWNLOAD_BYTES:
            raise Refusal(f"{name}: more than {MAX_DOWNLOAD_BYTES} bytes")
        if time.monotonic() > deadline:
            raise Refusal(f"{name}: not read within {DOWNLOAD_DEADLINE_SECONDS}s")


def pinned_input(local, url, name, sha256):
    """The bytes of one pinned input, from `local` or `url`, checksummed."""
    if local is None:
        request = urllib.request.Request(
            url, headers={"Accept": "application/vnd.github.raw+json"}
        )
        with urllib.request.urlopen(request, timeout=SOCKET_TIMEOUT_SECONDS) as response:
            data = read_bounded(response, url)
    else:
        with open(local, "rb") as file:
            data = read_bounded(file, local)
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        raise Refusal(f"{name}: SHA-256 is {actual}, pinned {sha256}")
    return data


def blocklist(source):
    """The sorted, unique lookup keys of the admissible-length entries."""
    keys = set()
    for line in source.decode("utf-8").split("\n"):
        key = unicodedata.normalize("NFC", line.removesuffix("\r")).lower()
        if not MIN_CHARS <= len(key) <= MAX_CHARS:
            continue
        if unicodedata.normalize("NFC", key) != key:
            raise Refusal(f"lowercasing left an entry outside NFC: {key!r}")
        keys.add(key)
    if not keys:
        raise Refusal("no entry has an admissible length")
    # Code-point order equals the UTF-8 byte order `str::cmp` searches by.
    return sorted(keys)


def rust_literal(text):
    """`text` as an ASCII-only Rust string literal."""
    parts = []
    for char in text:
        if char in ('"', "\\"):
            parts.append("\\" + char)
        elif " " <= char <= "~":
            parts.append(char)
        else:
            parts.append(f"\\u{{{ord(char):x}}}")
    return '"' + "".join(parts) + '"'


TESTS = """\
#[cfg(test)]
mod tests {
    use super::super::password::{PASSWORD_MAX_CHARS, PASSWORD_MIN_CHARS};
    use super::COMMON;

    const FILE: &str = include_str!("common_passwords.rs");

    #[test]
    fn list_is_sorted_and_unique() {
        assert!(!COMMON.is_empty());
        assert!(COMMON.windows(2).all(|pair| pair.first() < pair.last()));
    }

    #[test]
    fn entries_are_lowercase_nfc_of_an_admissible_length() {
        let nfc = icu_normalizer::ComposingNormalizerBorrowed::new_nfc();
        for &entry in COMMON {
            assert!(nfc.is_normalized(entry), "not NFC: {entry}");
            assert_eq!(entry.to_lowercase(), entry);
            let chars = entry.chars().count();
            assert!(
                (PASSWORD_MIN_CHARS..=PASSWORD_MAX_CHARS).contains(&chars),
                "{chars} characters: {entry}"
            );
        }
    }

    #[test]
    fn file_is_within_the_size_ceiling() {
        assert!(FILE.len() <= 1 << 20, "{} bytes", FILE.len());
    }

    #[test]
    fn header_names_the_pin_and_the_license() {
        let header = FILE
            .split_once("\\npub(super) static COMMON")
            .map_or("", |(header, _)| header);
        for field in [
            "// Source: https://github.com/danielmiessler/SecLists\\n",
            "// Commit: ",
            "// Path: Passwords/",
            "// SHA-256: ",
            "// MIT License\\n",
            "// Copyright (c) ",
            "// The above copyright notice and this permission notice shall be included",
            "// THE SOFTWARE IS PROVIDED \\"AS IS\\"",
        ] {
            assert!(header.contains(field), "header lacks {field:?}");
        }
    }
}
"""


def render(entries, license_text):
    """The complete generated Rust file."""
    audit = (
        "// IPE-RUST-AUDIT:ACCEPTED \u2014 compile-time `const` assertion (not a runtime"
        " panic); fails the BUILD if the policy bound differs from the filter's"
    )
    lines = [
        "//! Common passwords `Ipe.Auth` refuses, as lowercase NFC, sorted by bytes.",
        "",
        "// Generated by `tools/scripts/gen-common-passwords.py`. Do not edit.",
        f"// Source: {REPOSITORY}",
        f"// Commit: {COMMIT}",
        f"// Path: {SOURCE_PATH}",
        f"// SHA-256: {SOURCE_SHA256}",
        f"// Kept: entries of {MIN_CHARS} to {MAX_CHARS} characters.",
        "//",
    ]
    lines += [f"// {line}".rstrip() for line in license_text.strip().splitlines()]
    lines += [
        "",
        "// The list is filtered to the policy's length bounds.",
        audit,
        f"const _: () = assert!(super::password::PASSWORD_MIN_CHARS == {MIN_CHARS});",
        audit,
        f"const _: () = assert!(super::password::PASSWORD_MAX_CHARS == {MAX_CHARS});",
        "",
        "#[rustfmt::skip]",
        "pub(super) static COMMON: &[&str] = &[",
    ]
    lines += [f"    {rust_literal(entry)}," for entry in entries]
    lines += ["];", "", TESTS]
    text = "\n".join(lines)
    size = len(text.encode("utf-8"))
    if size > MAX_OUTPUT_BYTES:
        raise Refusal(
            f"output is {size} bytes, over {MAX_OUTPUT_BYTES}: pin a smaller list"
        )
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare, write nothing")
    parser.add_argument("--source", help="local copy of the pinned password list")
    parser.add_argument("--license", help="local copy of the pinned licence")
    args = parser.parse_args()
    try:
        raw = REPOSITORY.replace("github.com", "raw.githubusercontent.com")
        source = pinned_input(
            args.source, f"{raw}/{COMMIT}/{SOURCE_PATH}", SOURCE_PATH, SOURCE_SHA256
        )
        license_text = pinned_input(
            args.license, LICENSE_URL, "the pinned licence", LICENSE_SHA256
        )
        text = render(blocklist(source), license_text.decode("utf-8"))
        if args.check:
            if OUTPUT.read_bytes() != text.encode("utf-8"):
                raise Refusal(f"{OUTPUT} differs from the generator's output")
        else:
            OUTPUT.parent.mkdir(parents=True, exist_ok=True)
            partial = OUTPUT.with_suffix(".rs.partial")
            partial.write_bytes(text.encode("utf-8"))
            partial.replace(OUTPUT)
    except (Refusal, OSError, UnicodeDecodeError) as error:
        print(f"gen-common-passwords: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
