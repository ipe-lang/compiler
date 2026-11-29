#!/usr/bin/env bash
# Run the browser E2E Playwright specs against locally built binaries.
#
# Usage:
#   bash tools/scripts/browser-e2e/run.sh [GEO_PORT] [LAYOUT_PORT] [FOCUS_PORT] [CSP_STYLES_PORT] [INSTALL_OFFER_PORT] [INSTALL_OFFER_OFF_PORT] [PAGE_NAVIGATION_PORT] [CONTROL_SYNC_PORT]
#
# GEO_PORT defaults to 18080, LAYOUT_PORT to 18081, FOCUS_PORT to 18082,
# CSP_STYLES_PORT to 18083, INSTALL_OFFER_PORT to 18084,
# INSTALL_OFFER_OFF_PORT to 18085, PAGE_NAVIGATION_PORT to 18086 and
# CONTROL_SYNC_PORT to 18087.
# The script:
#   1. Builds the ipe compiler (cargo build -p ipe --release).
#   2. Compiles each example (geo-clipboard, layout-fill, focus-across-patch,
#      csp-styles, install-offer, install-offer-off, page-navigation,
#      control-sync) via
#      `ipe dev build`.
#   3. Cargo-builds each emitted Rust project.
#   4. Spawns each binary on its port.
#   5. Builds the wasm-client-clipboard and page-navigation browser bundles
#      (`ipe dev build … web client`), which the specs serve from their `www/`
#      directories with no server.
#   6. Runs the Playwright specs.
#   7. Kills the binaries on exit.
#
# Prerequisites: node, npx, Rust toolchain with the wasm32-unknown-unknown
# target, the wasm-bindgen CLI, IPE_RUNTIME_DIR set (or run
# from the repo root where scripts/ipe-index wakeup auto-discovers it).
set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=../lib/pinned-toolchain.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/pinned-toolchain.sh"
pin_rust_toolchain || exit 2

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
SPEC_DIR="$(cd "$(dirname "$0")" && pwd)"
GEO_PORT="${1:-18080}"
LAYOUT_PORT="${2:-18081}"
FOCUS_PORT="${3:-18082}"
CSP_STYLES_PORT="${4:-18083}"
INSTALL_OFFER_PORT="${5:-18084}"
INSTALL_OFFER_OFF_PORT="${6:-18085}"
PAGE_NAVIGATION_PORT="${7:-18086}"
CONTROL_SYNC_PORT="${8:-18087}"

export IPE_GEO_CLIPBOARD_PORT="$GEO_PORT"
export IPE_LAYOUT_FILL_PORT="$LAYOUT_PORT"
export IPE_FOCUS_ACROSS_PATCH_PORT="$FOCUS_PORT"
export IPE_CSP_STYLES_PORT="$CSP_STYLES_PORT"
export IPE_INSTALL_OFFER_PORT="$INSTALL_OFFER_PORT"
export IPE_INSTALL_OFFER_OFF_PORT="$INSTALL_OFFER_OFF_PORT"
export IPE_PAGE_NAVIGATION_PORT="$PAGE_NAVIGATION_PORT"
export IPE_CONTROL_SYNC_PORT="$CONTROL_SYNC_PORT"
export IPE_RUNTIME_DIR="${IPE_RUNTIME_DIR:-$REPO_ROOT/src/runtime/rust/src}"

echo "==> Building ipe compiler..."
cargo build --release -p ipe --manifest-path "$REPO_ROOT/Cargo.toml"
IPE="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/ipe"

SERVER_PIDS=()
OUT_DIRS=()
# The `${a[@]+"${a[@]}"}` form: bash before 4.4 treats an empty array as unset
# under `set -u`, and this runs on the earliest exit, before either is filled.
cleanup() {
  local pid dir
  for pid in ${SERVER_PIDS[@]+"${SERVER_PIDS[@]}"}; do kill "$pid" 2>/dev/null || true; done
  for dir in ${OUT_DIRS[@]+"${OUT_DIRS[@]}"}; do rm -rf "$dir"; done
}
trap cleanup EXIT

# serve NAME PORT — compile, cargo-build and spawn examples/shapes/web/NAME,
# then block until it answers on PORT (fail closed on a dead port).
serve() {
  local name="$1" port="$2"
  local out
  out="$(mktemp -d "${TMPDIR:-/tmp}/$name-browser-e2e.XXXXXX")"
  OUT_DIRS+=("$out")

  echo "==> Compiling $name example..."
  "$IPE" dev build "$REPO_ROOT/examples/shapes/web/$name" --out "$out"

  echo "==> Cargo-building emitted $name project..."
  cargo build --release --manifest-path "$out/rust/Cargo.toml"
  # The binary is the emitted `[package] name`, under CARGO_TARGET_DIR when set.
  local pkg binary
  pkg="$(sed -n 's/^name = "\(.*\)"$/\1/p;T;q' "$out/rust/Cargo.toml")"
  binary="${CARGO_TARGET_DIR:-$out/rust/target}/release/$pkg"
  if [ -z "$pkg" ] || [ ! -x "$binary" ]; then
    echo "   $name binary not found at '$binary'" >&2
    exit 1
  fi

  echo "==> Spawning $name server on port $port..."
  IPE_WEB_PORT="$port" IPE_CSRF=off IPE_CONSOLE_EMBED=off "$binary" &
  SERVER_PIDS+=("$!")

  echo "==> Waiting for $name server readiness..."
  local ready="" i
  for i in $(seq 1 40); do
    if curl -sf --max-time 2 "http://127.0.0.1:$port/" >/dev/null 2>&1; then
      echo "   server ready (attempt $i)"
      ready=1
      break
    fi
    sleep 0.5
  done
  # Fail closed: an unready server means Playwright runs against a dead port.
  if [ -z "$ready" ]; then
    echo "   $name server never became ready on port $port" >&2
    exit 1
  fi
}

serve geo-clipboard "$GEO_PORT"
serve layout-fill "$LAYOUT_PORT"
serve focus-across-patch "$FOCUS_PORT"
serve csp-styles "$CSP_STYLES_PORT"
serve install-offer "$INSTALL_OFFER_PORT"
serve install-offer-off "$INSTALL_OFFER_OFF_PORT"
serve page-navigation "$PAGE_NAVIGATION_PORT"
serve control-sync "$CONTROL_SYNC_PORT"

# bundle_client NAME VAR — build examples/shapes/web/NAME as the `web client`
# browser bundle and export its `www/` directory as VAR, which the spec serves
# with no server.
bundle_client() {
  local name="$1" var="$2"
  local out
  out="$(mktemp -d "${TMPDIR:-/tmp}/$name-client-browser-e2e.XXXXXX")"
  OUT_DIRS+=("$out")

  echo "==> Building the $name browser bundle..."
  "$IPE" dev build "$REPO_ROOT/examples/shapes/web/$name" web client --out "$out"
  # Fail closed: a bundle without its shell leaves the spec nothing to serve.
  if [ ! -f "$out/www/index.html" ]; then
    echo "   $name bundle has no www/index.html under '$out'" >&2
    exit 1
  fi
  export "$var=$out/www"
}

bundle_client wasm-client-clipboard IPE_WASM_CLIENT_WWW
bundle_client page-navigation IPE_PAGE_NAVIGATION_WWW

echo "==> Installing Playwright + Chromium (if not cached)..."
cd "$SPEC_DIR"
npm install --save-dev @playwright/test 2>/dev/null || true
npx playwright install chromium 2>/dev/null || true

echo "==> Running Playwright specs..."
npx playwright test --config playwright.config.mjs

echo "==> Done. Screenshots in $SPEC_DIR/artifacts/"
