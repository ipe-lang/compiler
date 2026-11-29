#!/usr/bin/env bash
# Self-test for tools/scripts/lib/pinned-toolchain.sh, plus the repo scan that
# holds every tracked script to it.
#
# Property: a tracked shell script that launches an `ipe` binary reaches the
# helper (`pin_rust_toolchain`, directly or through `lib/env.sh`) before its
# first launch, so the checkout's `rust-toolchain.toml` channel selects the
# toolchain wherever the launch's cwd lives.
#
# Residual, not scanned: a launch assembled by `eval`, `xargs`, or an array
# expansion (`"${cmd[@]}"`) escapes the launch needle; ipe's own floor check
# (IPE-E0014) is the second gate for those. Python and Rust harnesses run under
# a cargo/rustup proxy, which already exports the resolved toolchain to them.
#
# Exit 0 when every case behaves; prints the failing case(s) and exits 1
# otherwise.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
helper="$repo_root/tools/scripts/lib/pinned-toolchain.sh"

fail=0
check() {
    local desc="$1" got="$2" want="$3"
    if [ "$got" != "$want" ]; then
        echo "FAIL: $desc — got '$got', want '$want'" >&2
        fail=1
    else
        echo "ok: $desc"
    fi
}

fixture_dir="$(mktemp -d)" || exit 2
trap 'rm -rf "$fixture_dir"' EXIT

# ── helper unit cases ───────────────────────────────────────────────────────
# Each case is a fresh checkout-shaped dir holding a copy of the helper at
# tools/scripts/lib and the given rust-toolchain.toml body (no file at all when
# the body is `-`). No `git init`: the helper finds the root from its own path.
make_repo() { # make_repo <toml body | -> → prints the repo dir
    local d
    d="$(mktemp -d "$fixture_dir/repo.XXXXXX")" || return 1
    mkdir -p "$d/tools/scripts/lib" || return 1
    cp "$helper" "$d/tools/scripts/lib/pinned-toolchain.sh" || return 1
    [ "$1" = - ] || printf '%s\n' "$1" > "$d/rust-toolchain.toml"
    printf '%s' "$d"
}
# pin_in <repo> <caller RUSTUP_TOOLCHAIN | -> [VAR=value…] → sets rc, out, err,
# tc. The pin runs in a subshell so no case leaks its environment to the next;
# each extra VAR=value is exported inside that subshell just before the call.
# shellcheck disable=SC2030,SC2031
pin_in() {
    local d="$1" caller="$2"
    shift 2
    out="$( (
        if [ "$caller" = - ]; then unset RUSTUP_TOOLCHAIN; else export RUSTUP_TOOLCHAIN="$caller"; fi
        # shellcheck source=/dev/null
        source "$d/tools/scripts/lib/pinned-toolchain.sh"
        for kv in "$@"; do export "${kv?}"; done
        pin_rust_toolchain
        rc=$?
        printf '%s\n' "rc=$rc tc=${RUSTUP_TOOLCHAIN:-}" > "$d/result"
    ) 2> "$d/stderr")"
    err="$(cat "$d/stderr")"
    read -r rc tc < "$d/result"
    rc="${rc#rc=}"; tc="${tc#tc=}"
}
refused_in() { # refused_in <desc> <repo>
    pin_in "$2" -
    check "$1: exit 2" "$rc" 2
    check "$1: RUSTUP_TOOLCHAIN left unset" "$tc" ""
    case "$err" in pinned-toolchain:*) check "$1: reason named" named named ;;
        *) check "$1: reason named" "$err" named ;; esac
}
refused() { # refused <desc> <toml body | ->
    local d
    d="$(make_repo "$2")" || { check "$1: fixture repo" setup-failed ok; return; }
    refused_in "$1" "$d"
}

# toml_channel <file>: an independent full-TOML read of the channel (the
# differential oracle). The oracle needs python3 with tomllib (3.11+) or tomli;
# without one the check fails by name, never passes silently.
toml_channel() {
    python3 - "$1" <<'ORACLE'
import sys
try:
    import tomllib
except ModuleNotFoundError:
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        sys.exit("oracle needs python3 >= 3.11 (tomllib) or tomli")
with open(sys.argv[1], "rb") as f:
    print(tomllib.load(f)["toolchain"]["channel"])
ORACLE
}
accepted() { # accepted <desc> <toml body> <want channel>
    local d
    d="$(make_repo "$2")" || { check "$1: fixture repo" setup-failed ok; return; }
    pin_in "$d" -
    check "$1: exit 0" "$rc" 0
    check "$1: exported" "$tc" "$3"
    check "$1: full TOML reads the same channel" "$(toml_channel "$d/rust-toolchain.toml" 2>&1)" "$3"
}

d="$(make_repo $'[toolchain]\nchannel = "1.98.1"')"
pin_in "$d" -
check "H1 release channel: exit 0" "$rc" 0
check "H1 release channel: exported" "$tc" 1.98.1
check "H1 release channel: stdout empty" "$out" ""

pin_in "$d" 1.99.0
check "H2 caller channel kept" "$tc" 1.99.0
check "H2 caller channel: exit 0" "$rc" 0
case "$err" in *"keeping caller RUSTUP_TOOLCHAIN=1.99.0"*) check "H2 notice on stderr" named named ;;
    *) check "H2 notice on stderr" "$err" named ;; esac
check "H2 stdout empty" "$out" ""

pin_in "$d" 1.98.1-x86_64-unknown-linux-gnu
check "H3 proxy-resolved pin kept" "$tc" 1.98.1-x86_64-unknown-linux-gnu
check "H3 no notice" "$err" ""

# H12: the pin needs no external command, interpreter, home or git state, so
# a fixture HOME, an empty PATH or a foreign GIT_DIR read the same channel.
pin_in "$d" - PATH=/nonexistent HOME="$fixture_dir/no-home" GIT_DIR=/nonexistent \
    PYTHONNOUSERSITE=1 CDPATH="$fixture_dir"
check "H12 no PATH/HOME/git/python: exit 0" "$rc" 0
check "H12 no PATH/HOME/git/python: exported" "$tc" 1.98.1
check "H12 no PATH/HOME/git/python: stderr empty" "$err" ""

d="$(make_repo -)"
pin_in "$d" -
check "H4 missing toml: exit 2" "$rc" 2
case "$err" in *"$d/rust-toolchain.toml"*) check "H4 reason names the path" named named ;;
    *) check "H4 reason names the path" "$err" named ;; esac

refused "H5 no channel" $'[toolchain]\ncomponents = ["clippy"]'
refused "H6 duplicate channel" $'[toolchain]\nchannel = "1.98.1"\nchannel = "1.97.1"'
refused "H7 named channel" $'[toolchain]\nchannel = "stable"'
refused "H8 dated nightly" $'[toolchain]\nchannel = "nightly-2026-01-01"'
refused "H9 shell payload" $'[toolchain]\nchannel = "1.98.1; rm -rf x"'
refused "H9 trailing newline" $'[toolchain]\nchannel = "1.98.1\\n"'
refused "H10 extra top-level table" $'[toolchain]\nchannel = "1.98.1"\n[other]\nk = 1'
# The reader is a closed TOML subset: each shape outside it is refused, so no
# accepted file can mean something else to rustup.
refused "P1 dotted top-level key" 'toolchain.channel = "1.98.1"'
refused "P2 key before the header" $'channel = "1.98.1"\n[toolchain]'
refused "P3 second header" $'[toolchain]\nchannel = "1.98.1"\n[toolchain]'
refused "P4 array-of-tables header" $'[[toolchain]]\nchannel = "1.98.1"'
refused "P5 sub-table" $'[toolchain]\nchannel = "1.98.1"\n[toolchain.extra]'
refused "P6 quoted key" $'[toolchain]\n"channel" = "1.98.1"'
refused "P7 multi-line string hiding a channel" \
    $'[toolchain]\nprofile = """\nchannel = "9.9.9"\n"""\nchannel = "1.98.1"'
refused "P8 multi-line array hiding a key" \
    $'[toolchain]\nchannel = "1.98.1"\ntargets = [\n  "a",\nchannel = "9.9.9"\n]'
refused "P9 inline table" $'[toolchain]\nchannel = "1.98.1"\nx = { a = "b" }'
refused "P10 bare channel" $'[toolchain]\nchannel = 1.98.1'
refused "P11 escaped channel" $'[toolchain]\nchannel = "1.98\\u002e1"'
refused "P12 text after the value" $'[toolchain]\nchannel = "1.98.1" junk'
refused "P13 duplicate other key" $'[toolchain]\nchannel = "1.98.1"\nprofile = "a"\nprofile = "b"'
refused "P14 array without commas" $'[toolchain]\nchannel = "1.98.1"\ntargets = ["a" "b"]'
refused "P14 leading comma" $'[toolchain]\nchannel = "1.98.1"\ntargets = [, "a"]'
refused "P14 doubled comma" $'[toolchain]\nchannel = "1.98.1"\ntargets = ["a",, "b"]'
refused "P15 unterminated array" $'[toolchain]\nchannel = "1.98.1"\ntargets = [\n  "a",'
refused "P16 CR inside a comment" $'[toolchain]\nchannel = "1.98.1" # a\rb'
refused "P17 control byte inside a comment" $'[toolchain]\nchannel = "1.98.1"\n# a\x01b'
refused "P18 non-ASCII outside a comment" $'[toolchain]\nchannel = "1.98.1"\ntargets = ["\xc3\xa9"]'
refused "P19 text after the header" $'[toolchain] x\nchannel = "1.98.1"'
refused "P20 empty file" ''
refused "P26 truncated UTF-8 in a comment" $'[toolchain]\nchannel = "1.98.1"\n# a \xe2\x80 b'
refused "P26 overlong UTF-8 in a comment" $'[toolchain]\nchannel = "1.98.1" # \xc0\xaf'
refused "P26 surrogate in a comment" $'[toolchain]\nchannel = "1.98.1"\n# \xed\xa0\x80'
refused "P26 past U+10FFFF in a comment" $'[toolchain]\nchannel = "1.98.1"\n# \xf4\x90\x80\x80'
d="$(make_repo -)"
printf '[toolchain]\nchannel = "1.98.1"\n\0\n' > "$d/rust-toolchain.toml"
refused_in "P21 NUL byte" "$d"
d="$(make_repo $'[toolchain]\nchannel = "1.98.1"')"
printf '%070000d\n' 0 | tr 0 '#' >> "$d/rust-toolchain.toml"
refused_in "P22 larger than the cap" "$d"
d="$(make_repo $'[toolchain]\nchannel = "1.98.1"')"
printf '1.97.1\n' > "$d/rust-toolchain"
refused_in "P23 legacy rust-toolchain beside it" "$d"
d="$(make_repo -)"
printf '[toolchain]\nchannel = "1.98.1"\n' > "$d/real.toml"
ln -s real.toml "$d/rust-toolchain.toml"
refused_in "P24 symlinked toml" "$d"
d="$(make_repo $'[toolchain]\nchannel = "1.98.1"')"
printf '#%0300d\n' 0 >> "$d/rust-toolchain.toml"
refused_in "P25 line longer than the line cap" "$d"

# B: the read stays near-linear, so the largest file and the longest line the
# caps admit answer fast, and a far larger file is turned back just as fast.
bounded() { # bounded <desc> <file> <want rc>
    local rc
    # shellcheck disable=SC2016  # the inner shell expands its own arguments
    timeout 10 bash -c 'source "$1" && read_pinned_channel "$2"' _ "$helper" "$2" >/dev/null 2>&1
    rc=$?
    check "$1: answers within 10s" "$rc" "$3"
}
b="$fixture_dir/bounded.toml"
{ printf '[toolchain]\nchannel = "1.98.1"\n'; printf '%08100d' 0 | tr 0 '\n'; } > "$b"
bounded "B1 blank lines up to the size cap" "$b" 0
{ printf '[toolchain]\nchannel = "1.98.1"\n'; printf '%065400d' 0 | tr 0 '\n'; } > "$b"
bounded "B2 blank lines past the size cap" "$b" 2
{
    printf '[toolchain]\nchannel = "1.98.1"\ntargets = [\n'
    for _ in $(seq 1 31); do printf '"a",%.0s' $(seq 1 60); printf '\n'; done
    printf ']\n'
} > "$b"
bounded "B3 array lines up to the line and size caps" "$b" 0
{ printf '[toolchain]\nchannel = "1.98.1"\ntargets = ['; printf '"a",%.0s' $(seq 1 4000); printf ']\n'; } > "$b"
bounded "B4 one array line past the caps" "$b" 2

# Accepted shapes: the full TOML read agrees on each.
accepted "G1 the checkout's shape" "$(cat "$repo_root/rust-toolchain.toml")" \
    "$(toml_channel "$repo_root/rust-toolchain.toml" 2>&1)"
accepted "G2 literal-string channel" $'[toolchain]\nchannel = \'1.98.1\'' 1.98.1
accepted "G3 CRLF line ends" $'[toolchain]\r\nchannel = "1.98.1"\r' 1.98.1
accepted "G4 comments after header, value, elements" \
    $'# top \xe2\x80\x94 note\n[toolchain] # t\nchannel = "1.98.1" # c\ntargets = [ # open\n  "a", # one\n  \'b\',\n] # close' 1.98.1
accepted "G6 four-byte UTF-8 in a comment" $'[toolchain]\nchannel = "1.98.1" # \xf0\x9f\x98\x80' 1.98.1
accepted "G5 one-line array and string" \
    $'[toolchain]\ncomponents = ["clippy", "rustfmt"]\nprofile = "minimal"\nchannel = "1.98.1"' 1.98.1

# H11: the real checkout — the helper's value equals an independent read.
want="$(toml_channel "$repo_root/rust-toolchain.toml" 2>&1)"
# shellcheck disable=SC2031
got="$( (
    unset RUSTUP_TOOLCHAIN
    # shellcheck source-path=SCRIPTDIR source=../lib/pinned-toolchain.sh
    source "$helper"
    pin_rust_toolchain && printf '%s' "${RUSTUP_TOOLCHAIN:-}"
) )"
check "H11 checkout pin equals the toml's channel" "$got" "$want"
[ -n "$want" ] || check "H11 independent read non-empty" "" non-empty

# ── Scan A ──────────────────────────────────────────────────────────────────
# A launch needle over-approximates: an ipe-binary variable anywhere, a bare
# `ipe` at command position, or a cargo-reaching verb spelled out.
needle_var='\$\{?(IPE|IPE_BIN|ipe|ipe_bin)\}?([^A-Za-z0-9_]|$)'
needle_bare='(^|[;&|(`]|\$\()[[:space:]]*((then|do|else|if|while|until|!|exec|command|time)[[:space:]]+|timeout[[:space:]]+[^[:space:]]+[[:space:]]+|env[[:space:]]+|[A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+)*ipe([[:space:]]|[;)&|]|$)'
needle_verb='(dev|release)[[:space:]]+(build|run|watch)|package[[:space:]]+publish'
# The source and the call count only at column 0 (top level, never a function
# body or an indented branch), with nothing after them but `|| exit 2`; a path
# named only in a trailing comment never counts.
or_exit='([[:blank:]]+\|\|[[:blank:]]+exit[[:blank:]]+2)?[[:blank:]]*$'
source_helper='^(source|\.)[[:blank:]]+[^#]*/lib/pinned-toolchain\.sh"?'"$or_exit"
call_pin='^pin_rust_toolchain[[:blank:]]+\|\|[[:blank:]]+exit[[:blank:]]+2[[:blank:]]*$'
source_env='^(source|\.)[[:blank:]]+[^#]*/lib/env\.sh"?'"$or_exit"
# env.sh sources its sibling helper.
env_source_helper='^(source|\.)[[:blank:]]+[^#]*/pinned-toolchain\.sh"?'"$or_exit"

# scan_file <file>: prints nothing when the file reaches the pin before its
# first launch, else one refusal line. Comment lines never count.
scan_file() {
    local f="$1" line n=0 sourced=0 pinned=0 env=0
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        if [[ "$line" =~ $needle_var || "$line" =~ $needle_bare || "$line" =~ $needle_verb ]]; then
            if [ "$env" = 1 ] || { [ "$sourced" = 1 ] && [ "$pinned" = 1 ]; }; then
                return 0
            fi
            printf '%s:%s: launches ipe before pin_rust_toolchain\n' "$f" "$n"
            return 0
        fi
        [[ "$line" =~ $source_helper ]] && sourced=1
        [[ "$line" =~ $call_pin ]] && [ "$sourced" = 1 ] && pinned=1
        [[ "$line" =~ $source_env ]] && env=1
    done < "$f"
}

# shell_scope: tracked `*.sh` or bash/sh-shebang files under the scanned roots,
# NUL-separated. A git failure is a hard error, never an empty scope.
shell_scope() {
    local listing f first
    listing="$(git -C "$repo_root" ls-files -z tools/scripts .github/ci | tr '\0' '\n')" \
        || { echo "test-pinned-toolchain: git ls-files failed" >&2; exit 2; }
    [ -n "$listing" ] || { echo "test-pinned-toolchain: empty scope" >&2; exit 2; }
    while IFS= read -r f; do
        [ -f "$repo_root/$f" ] || continue
        case "$f" in
            *.sh) printf '%s\n' "$f" ;;
            *) IFS= read -r first < "$repo_root/$f" || true
               [[ "$first" =~ ^#!.*[/[:space:]](ba)?sh([[:space:]]|$) ]] && printf '%s\n' "$f" ;;
        esac
    done <<< "$listing"
}

# pins_on_source <file>: lib/env.sh counts as the pin for every script that
# sources it, so it must itself source the helper and then call it at top level.
pins_on_source() {
    local f="$1" line sourced=0
    while IFS= read -r line || [ -n "$line" ]; do
        [[ "$line" =~ $env_source_helper ]] && sourced=1
        if [ "$sourced" = 1 ] && [[ "$line" =~ $call_pin ]]; then return 0; fi
    done < "$f"
    printf '%s: never sources and calls pin_rust_toolchain at top level\n' "$f"
}
check "lib/env.sh pins for its callers" "$(pins_on_source "$repo_root/tools/scripts/lib/env.sh")" ""

scanned=0
while IFS= read -r f; do
    case "$f" in
        tools/scripts/lib/pinned-toolchain.sh | tools/scripts/lib/env.sh \
            | tools/scripts/tests/test-pinned-toolchain.sh) continue ;;
    esac
    scanned=$((scanned + 1))
    got="$(scan_file "$repo_root/$f")"
    check "scan A: $f" "$got" ""
done < <(shell_scope)
[ "$scanned" -gt 0 ] || check "scan A covered files" 0 "> 0"

# Red fixtures: each must be refused by the same scan_file.
red() { # red <desc> <body>
    local f="$fixture_dir/red.sh"
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$f"
    local got
    got="$(scan_file "$f")"
    case "$got" in *"launches ipe before pin_rust_toolchain"*) check "red refused: $1" refused refused ;;
        *) check "red refused: $1" "${got:-accepted}" refused ;; esac
}
green() { # green <desc> <body>
    local f="$fixture_dir/green.sh"
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$f"
    check "green accepted: $1" "$(scan_file "$f")" ""
}
# Fixture bodies are literal script text: `$` must not expand here.
# shellcheck disable=SC2016
scan_fixtures() {
src_helper='source "$(dirname "$0")/lib/pinned-toolchain.sh"'
red "indented ipe_bin launch" '    "$ipe_bin" dev run --out x'
red "braced IPE" '${IPE} release build x'
red "launch inside a cd subshell" '( cd d && "$ipe" dev run --out o ) > f'
red "launch after timeout" 'timeout 600 "$IPE" dev build x'
red "launch after env" 'env FOO=1 $IPE dev run'
red "pin only in a comment" "$src_helper"$'\n# pin_rust_toolchain || exit 2\n"$IPE" dev build x'
red "pin after the first launch" "$src_helper"$'\n"$IPE" dev build x\npin_rust_toolchain || exit 2'
red "helper sourced, never called" "$src_helper"$'\n"$IPE" dev build x'
red "bare ipe at command position" 'cd x && ipe dev build'
red "pin failure ignored" "$src_helper"$'\npin_rust_toolchain || true\n"$IPE" dev build x'
red "pin only inside a function body" "$src_helper"$'\nsetup() {\n  pin_rust_toolchain || exit 2\n}\n"$IPE" dev build x'
red "helper named only in a trailing comment" $'source /dev/null # lib/pinned-toolchain.sh\npin_rust_toolchain || exit 2\n"$IPE" dev build x'
red "env.sh named only in a trailing comment" $'source /dev/null # lib/env.sh\n"$IPE" dev build x'
green "helper sourced and called" "$src_helper"$'\npin_rust_toolchain || exit 2\n"$IPE" dev build x'
green "env.sh sourced" $'source "$(dirname "$0")/lib/env.sh"\n"$IPE_BIN" dev run --out o'
}
scan_fixtures

# env.sh fixtures run through the same pins_on_source.
env_fixture() { # env_fixture <desc> <body> <want: pins | refused>
    local f="$fixture_dir/env.sh" got
    printf '%s\n' "$2" > "$f"
    got="$(pins_on_source "$f")"
    case "$got" in "") got=pins ;; *"never sources and calls"*) got=refused ;; esac
    check "env.sh fixture: $1" "$got" "$3"
}
# shellcheck disable=SC2016
env_src='source "$(dirname "${BASH_SOURCE[0]:-$0}")/pinned-toolchain.sh"'
env_fixture "sources and calls" "$env_src"$'\npin_rust_toolchain || exit 2' pins
env_fixture "call removed" "$env_src" refused
env_fixture "call before the source" $'pin_rust_toolchain || exit 2\n'"$env_src" refused
env_fixture "call in a comment" "$env_src"$'\n# pin_rust_toolchain || exit 2' refused

if [ "$fail" -ne 0 ]; then
    echo "test-pinned-toolchain: FAILED" >&2
    exit 1
fi
echo "test-pinned-toolchain: all cases pass"
