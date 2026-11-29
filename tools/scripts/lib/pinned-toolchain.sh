# shellcheck shell=bash
# tools/scripts/lib/pinned-toolchain.sh — the checkout's Rust toolchain pin for
# repo scripts. SOURCE this (never execute it), then call `pin_rust_toolchain`
# before the first launch of an `ipe` binary.
#
# rustup picks a toolchain from `RUSTUP_TOOLCHAIN`, else from a
# `rust-toolchain.toml` above the cwd, else the host default. A script that runs
# `ipe` against a directory outside the checkout (a `mktemp -d` scratch) has no
# toml above its cwd, so the cargo `ipe` spawns would fall to the host default.
# Exporting the pin makes the variable, not the cwd's ancestry, select it.
#
# The channel is read with a real TOML parser under the rules
# `.github/ci/verify-manifest.py` (`toolchain_file_refusal`) applies: one
# top-level `[toolchain]` table, a release `X.Y.Z` channel, no duplicate key.
# A caller-set `RUSTUP_TOOLCHAIN` always wins; a differing one is noted on
# stderr only, so stdout-captured scripts stay byte-clean.
#
# Failure returns 2 with a `pinned-toolchain:` reason; callers write
# `pin_rust_toolchain || exit 2`.
#
# `tools/scripts/tests/test-pinned-toolchain.sh` refuses a tracked script that
# launches `ipe` without reaching this helper first.

# read_pinned_channel <rust-toolchain.toml>: prints the release channel.
read_pinned_channel() {
  python3 - "$1" <<'PY'
import re, sys
try:
    import tomllib
except ModuleNotFoundError:
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        sys.exit("pinned-toolchain: needs python3 >= 3.11 (tomllib) or tomli")
path = sys.argv[1]
try:
    with open(path, "rb") as f:
        doc = tomllib.load(f)          # refuses duplicate keys
except (OSError, tomllib.TOMLDecodeError) as e:
    sys.exit(f"pinned-toolchain: cannot read {path}: {e}")
if set(doc) != {"toolchain"} or not isinstance(doc["toolchain"], dict):
    sys.exit(f"pinned-toolchain: {path}: exactly one [toolchain] table expected")
ch = doc["toolchain"].get("channel")
if not isinstance(ch, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", ch):
    sys.exit(f"pinned-toolchain: {path}: channel must be a release X.Y.Z")
print(ch)
PY
}

# pin_rust_toolchain: export RUSTUP_TOOLCHAIN=<channel> unless the caller set it.
pin_rust_toolchain() {
  local here root channel
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || return 2
  root="$(git -C "$here" rev-parse --show-toplevel)" || return 2
  channel="$(read_pinned_channel "$root/rust-toolchain.toml")" || return 2
  if [[ -z "${RUSTUP_TOOLCHAIN:-}" ]]; then
    export RUSTUP_TOOLCHAIN="$channel"
  elif [[ "$RUSTUP_TOOLCHAIN" != "$channel" && "$RUSTUP_TOOLCHAIN" != "$channel"-* ]]; then
    printf 'pinned-toolchain: keeping caller RUSTUP_TOOLCHAIN=%s (pin is %s)\n' \
      "$RUSTUP_TOOLCHAIN" "$channel" >&2
  fi
}
