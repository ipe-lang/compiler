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

fixture_dir="$(mktemp -d)"
trap 'rm -rf "$fixture_dir"' EXIT

# ── helper unit cases ───────────────────────────────────────────────────────
# Each case is a fresh git repo holding a copy of the helper and the given
# rust-toolchain.toml body (no file at all when the body is `-`).
make_repo() { # make_repo <toml body | -> → prints the repo dir
    local d
    d="$(mktemp -d "$fixture_dir/repo.XXXXXX")" || return 1
    mkdir -p "$d/lib"
    git -C "$d" init -q || return 1
    cp "$helper" "$d/lib/pinned-toolchain.sh"
    [ "$1" = - ] || printf '%s\n' "$1" > "$d/rust-toolchain.toml"
    printf '%s' "$d"
}
# pin_in <repo> <caller RUSTUP_TOOLCHAIN | -> → sets rc, out, err, tc.
# The pin runs in a subshell so no case leaks its RUSTUP_TOOLCHAIN to the next.
# shellcheck disable=SC2030,SC2031
pin_in() {
    local d="$1" caller="$2"
    out="$( (
        if [ "$caller" = - ]; then unset RUSTUP_TOOLCHAIN; else export RUSTUP_TOOLCHAIN="$caller"; fi
        # shellcheck source=/dev/null
        source "$d/lib/pinned-toolchain.sh"
        pin_rust_toolchain
        rc=$?
        printf '%s\n' "rc=$rc tc=${RUSTUP_TOOLCHAIN:-}" > "$d/result"
    ) 2> "$d/stderr")"
    err="$(cat "$d/stderr")"
    read -r rc tc < "$d/result"
    rc="${rc#rc=}"; tc="${tc#tc=}"
}
refused() { # refused <desc> <toml body | ->
    local d
    d="$(make_repo "$2")" || { check "$1: fixture repo" setup-failed ok; return; }
    pin_in "$d" -
    check "$1: exit 2" "$rc" 2
    check "$1: RUSTUP_TOOLCHAIN left unset" "$tc" ""
    case "$err" in pinned-toolchain:*) check "$1: reason named" named named ;;
        *) check "$1: reason named" "$err" named ;; esac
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

# H11: the real checkout — the helper's value equals an independent read.
want="$(python3 - "$repo_root/rust-toolchain.toml" <<'PY'
import sys
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
with open(sys.argv[1], "rb") as f:
    print(tomllib.load(f)["toolchain"]["channel"])
PY
)"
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
source_helper='^[[:space:]]*(source|\.)[[:space:]]+.*lib/pinned-toolchain\.sh'
call_pin='^[[:space:]]*pin_rust_toolchain([[:space:]]|;|$)'
source_env='^[[:space:]]*(source|\.)[[:space:]]+.*lib/env\.sh'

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
green "helper sourced and called" "$src_helper"$'\npin_rust_toolchain || exit 2\n"$IPE" dev build x'
green "env.sh sourced" $'source "$(dirname "$0")/lib/env.sh"\n"$IPE_BIN" dev run --out o'
}
scan_fixtures

if [ "$fail" -ne 0 ]; then
    echo "test-pinned-toolchain: FAILED" >&2
    exit 1
fi
echo "test-pinned-toolchain: all cases pass"
