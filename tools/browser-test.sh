#!/usr/bin/env bash
# Run pv_link's wasm32 browser tests in headless Chrome/Chromium against examples/browser_peer.rs.
# Required environment variables:
#   CHROME_BIN   - path to Chrome, Chromium, or chrome-headless-shell executable
#   CHROMEDRIVER - path to matching chromedriver executable

set -euo pipefail

if [[ -z "${CHROME_BIN:-}" ]]; then
    echo "error: CHROME_BIN is not set (path to Chrome/Chromium or chrome-headless-shell)" >&2
    exit 1
fi
if [[ ! -x "$CHROME_BIN" ]]; then
    echo "error: CHROME_BIN is not executable: $CHROME_BIN" >&2
    exit 1
fi

if [[ -z "${CHROMEDRIVER:-}" ]]; then
    echo "error: CHROMEDRIVER is not set (path to matching chromedriver)" >&2
    exit 1
fi
if [[ ! -x "$CHROMEDRIVER" ]]; then
    echo "error: CHROMEDRIVER is not executable: $CHROMEDRIVER" >&2
    exit 1
fi

RUNNER="$(command -v wasm-bindgen-test-runner || true)"
if [[ -z "$RUNNER" && -x "${CARGO_HOME:-$HOME/.cargo}/bin/wasm-bindgen-test-runner" ]]; then
    RUNNER="${CARGO_HOME:-$HOME/.cargo}/bin/wasm-bindgen-test-runner"
fi
if [[ -z "$RUNNER" ]]; then
    echo "error: wasm-bindgen-test-runner not found on PATH or in \${CARGO_HOME:-\$HOME/.cargo}/bin" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo build --example browser_peer --features server -j 4

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
PEER_BIN="$TARGET_DIR/debug/examples/browser_peer"
if [[ ! -x "$PEER_BIN" ]]; then
    echo "error: built peer binary not found at $PEER_BIN" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
FIFO="$TMP_DIR/peer.fifo"
mkfifo "$FIFO"
PEER_PID=""
WEBDRIVER_JSON="$ROOT/webdriver.json"

cleanup() {
    if [[ -n "$PEER_PID" ]] && kill -0 "$PEER_PID" 2>/dev/null; then
        kill "$PEER_PID" 2>/dev/null || true
        wait "$PEER_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
    rm -f "$WEBDRIVER_JSON"
}
trap cleanup EXIT

"$PEER_BIN" >"$FIFO" &
PEER_PID=$!

if ! read -r -t 10 TAG PEER_ADDR PEER_KEY <"$FIFO"; then
    echo "error: timed out or failed reading peer announcement from browser_peer" >&2
    exit 1
fi
if [[ "$TAG" != "PV_LINK_PEER" || -z "$PEER_ADDR" || -z "$PEER_KEY" ]]; then
    echo "error: unexpected peer announcement: $TAG $PEER_ADDR $PEER_KEY" >&2
    exit 1
fi

CHROME_BIN_ESCAPED="${CHROME_BIN//\\/\\\\}"
CHROME_BIN_ESCAPED="${CHROME_BIN_ESCAPED//\"/\\\"}"
cat >"$WEBDRIVER_JSON" <<EOF
{
  "goog:chromeOptions": {
    "binary": "$CHROME_BIN_ESCAPED",
    "args": ["--headless=new", "--no-sandbox", "--disable-gpu"]
  }
}
EOF

export CHROMEDRIVER
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER="$RUNNER"
export PV_LINK_PEER_ADDR="$PEER_ADDR"
export PV_LINK_PEER_KEY="$PEER_KEY"

cargo test --target wasm32-unknown-unknown --test browser -j 4 "$@"
