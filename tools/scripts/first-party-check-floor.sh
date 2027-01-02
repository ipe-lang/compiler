#!/usr/bin/env bash
# Ipê FIRST-PARTY `ipe check types` FLOOR — the cheap, gating compile floor.
#
# Runs `ipe check types` (type inference + IR lowering, no Rust emission, no cargo)
# over every shipped first-party example (first_party_check_set in
# tools/scripts/lib/examples.sh: examples/shapes/** + examples/wasm/**, minus the
# FFI-gated ones). A shipped example that `check types` refuses FAILS this floor
# LOUD, naming each broken entry — so a compiler change that reddens a canonical example breaks the gate
# instead of rotting silently in the tree.
#
# This is a FLOOR, complementary to (not a duplicate of) the heavier check:
#   • ci.yml's `shapes-examples` build gate — `ipe check types` + `ipe dev build` +
#     cargo over the shape examples. This floor is check-only but WIDER: it also
#     covers examples/wasm/**, which otherwise only reaches `ipe check types` in the
#     non-gating nightly E2E suite.
#
# Exit: 0 = every first-party example type-checks · 1 = one or more failed ·
#       2 = setup (no repo / no ipe binary).
set -uo pipefail

source "$(dirname "$0")/lib/env.sh"
source "$(dirname "$0")/lib/examples.sh"

if [ -z "$REPO" ] || [ ! -f "$REPO/tools/scripts/first-party-check-floor.sh" ]; then
  echo "ERROR: can't locate the repo. cd into it, or set IPE_REPO=/path/to/sky-rust." >&2; exit 2
fi
cd "$REPO" || { echo "ERROR: could not cd into repo '$REPO'." >&2; exit 2; }
if [ ! -x "$IPE_BIN" ]; then
  echo "ERROR: ipe binary not at '$IPE_BIN' — build it: cargo build --release -p ipe (or set IPE_BIN)." >&2; exit 2
fi

# Each example is checked from its own root (cwd = the project root), so the binary must resolve from any directory.
IPE_BIN="$(cd "$(dirname "$IPE_BIN")" && pwd)/$(basename "$IPE_BIN")"

echo "=== Ipê first-party ipe-check floor (repo: $REPO · ipe: $IPE_BIN) ==="

# Capture the producer's output AND exit status up front: a `while read < <(…)`
# process substitution never checks the command it reads from, so a failure
# inside first_party_check_set (a broken glob, a helper it calls hard-exiting)
# would otherwise vanish — the loop just sees zero or partial lines and the
# floor reports PASS over a set it never actually enumerated.
set_output="$(first_party_check_set)"; set_rc=$?
if [ "$set_rc" -ne 0 ]; then
  echo "ERROR: first_party_check_set failed to enumerate the first-party example set (exit $set_rc)." >&2
  exit 2
fi

log="$(mktemp "${TMPDIR:-/tmp}/first-party-check.XXXXXX")" \
  || { echo "ERROR: could not create a private log file." >&2; exit 2; }
trap 'rm -f "$log"' EXIT

failed=()
checked=0
while IFS= read -r dir; do
  [ -z "$dir" ] && continue
  checked=$((checked + 1))
  # `ipe check types` type-checks the source graph reachable from the entry; it emits
  # no Rust and runs no cargo, so the floor stays fast and deterministic.
  if ( cd "$dir" && timeout 120 "$IPE_BIN" check types src/Main.ipe ) >"$log" 2>&1; then
    printf '  ok    %s\n' "$dir"
  else
    printf '  FAIL  %s\n' "$dir"
    sed 's/^/          /' "$log"
    failed+=("$dir")
  fi
done <<< "$set_output"

if [ "$checked" -eq 0 ]; then
  echo "ERROR: first_party_check_set enumerated zero examples — the scan root is missing/empty or the glob drifted; this floor cannot vacuously pass." >&2
  exit 2
fi

echo
if [ "${#failed[@]}" -gt 0 ]; then
  echo "=== VERDICT: FAIL — ${#failed[@]} of $checked first-party example(s) do not 'ipe check types' clean:"
  for d in "${failed[@]}"; do echo "  BROKEN: $d"; done
  echo
  echo "A shipped first-party example must type-check. Fix the compiler regression"
  echo "or the example — never skip it to make this floor green (PRINCIPLES.md §0)."
  exit 1
fi
echo "=== VERDICT: PASS — all $checked first-party example(s) type-check ==="
exit 0
